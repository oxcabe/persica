//! Single-node filesystem and AES-256-GCM encrypted PostgreSQL HA storage for
//! ACME accounts, certificates, leases, and ephemeral `TLS-ALPN-01` challenges.
//!
//! # Security invariant
//!
//! Single-node storage enforces mode-`0700` directories and atomic mode-`0600`
//! secret files. PostgreSQL HA storage encrypts every stored private key
//! (`acme_account`, `acme_certificate`, and `acme_challenge`) at the
//! application layer with `AES-256-GCM` using `HKDF-SHA256` subkeys derived
//! from a mandatory mode-`0600` 32-byte master key file, binding AAD to
//! `(issuer, table, key)`.

use core::future::Future;
use core::pin::Pin;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aes_gcm::aead::{Aead as _, KeyInit as _, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo::Timestamp;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::postgres::PgPool;
use zeroize::Zeroizing;

use crate::file_mode::PrivateFile;
use crate::secret_file::{ensure_private_dir, write_public_file_atomic, write_secret_file_atomic};

use super::AcmeError;

/// Required byte length of the `tls.storage_key_file` master encryption key.
pub const ACME_MASTER_KEY_BYTES: usize = 32;

/// Nonce length for AES-256-GCM ciphertexts, in bytes (96 bits).
const GCM_NONCE_BYTES: usize = 12;

/// Version prefix byte prepended to every AES-256-GCM ciphertext stored in
/// PostgreSQL so future key-wrapping formats remain distinguishable.
const CIPHERTEXT_VERSION_V1: u8 = 1;

/// Boxed `Send` future used by the internal [`AcmeStorage`] trait.
pub type StorageFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AcmeError>> + Send + 'a>>;

/// Persisted ACME account record.
#[derive(Clone)]
pub struct StoredAcmeAccount {
    /// Directory URL this account belongs to.
    pub directory_url: String,
    /// Account resource URL (`kid`) assigned by the ACME server.
    pub account_url: String,
    /// PKCS#8 PEM-encoded ES256 account private key (zeroized on drop).
    pub key_pem: Zeroizing<String>,
}

/// Persisted ACME issued certificate chain and private key.
#[derive(Clone)]
pub struct StoredAcmeCertificate {
    /// PEM certificate chain (leaf first).
    pub cert_chain_pem: String,
    /// PKCS#8 PEM-encoded leaf private key (zeroized on drop).
    pub key_pem: Zeroizing<String>,
    /// Leaf `notBefore` in Unix milliseconds.
    pub not_before_ms: i64,
    /// Leaf `notAfter` in Unix milliseconds.
    pub not_after_ms: i64,
    /// Optional RFC 9773 ARI `CertID`.
    pub ari_cert_id: Option<String>,
    /// Monotonic update timestamp in Unix milliseconds (used by HA followers).
    pub updated_at_ms: i64,
}

/// Persisted ephemeral RFC 8737 `TLS-ALPN-01` challenge certificate and key.
#[derive(Clone)]
pub struct StoredAcmeChallenge {
    /// PEM self-signed challenge certificate carrying `id-pe-acmeIdentifier`.
    pub cert_pem: String,
    /// PKCS#8 PEM ephemeral private key (zeroized on drop).
    pub key_pem: Zeroizing<String>,
}

/// Application-layer `AES-256-GCM` + `HKDF-SHA256` envelope encryptor for
/// PostgreSQL ACME private key storage.
///
/// # Security invariant
///
/// Holds the 32-byte master key in [`Zeroizing`] memory, derives a
/// table-scoped subkey via `HKDF-SHA256`, mints a fresh 96-bit OS nonce for
/// every encryption, and authenticates `(issuer, table, record_key)` as AAD so
/// ciphertexts cannot be transplanted across tables, domains, or issuers.
#[derive(Clone)]
pub struct AcmeCryptoBox {
    master_key: Zeroizing<[u8; ACME_MASTER_KEY_BYTES]>,
    issuer: String,
}

impl AcmeCryptoBox {
    /// Loads the mode-`0600` 43-character canonical base64url 32-byte master
    /// key file at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError::Storage`] when the file is missing, unreadable,
    /// grants group or world permissions, or is not a canonical 32-byte
    /// base64url key.
    pub fn load_key_file(path: &Path, issuer: &str) -> Result<Self, AcmeError> {
        let file = PrivateFile::open(path).map_err(|_| {
            AcmeError::Storage(format!(
                "{}: cannot open tls.storage_key_file",
                path.display()
            ))
        })?;
        file.refuse_shared_mode(false).map_err(|_| {
            AcmeError::Storage(format!(
                "{}: tls.storage_key_file must have mode 0600 (run chmod 600)",
                path.display()
            ))
        })?;
        let trimmed = file.document().trim();
        let decoded = Zeroizing::new(URL_SAFE_NO_PAD.decode(trimmed).map_err(|_| {
            AcmeError::Storage(format!(
                "{}: tls.storage_key_file is not canonical unpadded base64url",
                path.display()
            ))
        })?);
        if decoded.len() != ACME_MASTER_KEY_BYTES || URL_SAFE_NO_PAD.encode(&*decoded) != trimmed {
            return Err(AcmeError::Storage(format!(
                "{}: tls.storage_key_file must contain a canonical 32-byte base64url key",
                path.display()
            )));
        }
        let mut master = Zeroizing::new([0_u8; ACME_MASTER_KEY_BYTES]);
        master.copy_from_slice(&decoded);
        Ok(Self {
            master_key: master,
            issuer: issuer.to_owned(),
        })
    }

    /// Creates a crypto box directly from an in-memory 32-byte master key (for
    /// deterministic unit and integration tests).
    #[must_use]
    pub fn from_raw_key(master_key: [u8; ACME_MASTER_KEY_BYTES], issuer: &str) -> Self {
        Self {
            master_key: Zeroizing::new(master_key),
            issuer: issuer.to_owned(),
        }
    }

    /// Encrypts `plaintext` for `(table, record_key)` using `AES-256-GCM` with
    /// an `HKDF-SHA256` derived subkey and fresh 96-bit OS nonce.
    ///
    /// Wire layout: `[version: 1 byte][nonce: 12 bytes][ciphertext + 16-byte tag]`.
    pub fn seal(
        &self,
        table: &str,
        record_key: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, AcmeError> {
        let subkey = self.derive_subkey(table)?;
        let key: Key<Aes256Gcm> = (*subkey).into();
        let cipher = Aes256Gcm::new(&key);
        let mut nonce_bytes = [0_u8; GCM_NONCE_BYTES];
        getrandom::fill(&mut nonce_bytes).map_err(|_| AcmeError::Entropy)?;
        let nonce: Nonce<aes_gcm::aead::consts::U12> = nonce_bytes.into();
        let aad = self.build_aad(table, record_key);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| AcmeError::Crypto("AES-256-GCM encryption failed".to_owned()))?;
        let mut out = Vec::with_capacity(1 + GCM_NONCE_BYTES + ciphertext.len());
        out.push(CIPHERTEXT_VERSION_V1);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts `sealed` for `(table, record_key)` and returns a zeroizing
    /// UTF-8 plaintext string.
    pub fn open_utf8(
        &self,
        table: &str,
        record_key: &str,
        sealed: &[u8],
    ) -> Result<Zeroizing<String>, AcmeError> {
        if sealed.len() < 1 + GCM_NONCE_BYTES + 16 || sealed[0] != CIPHERTEXT_VERSION_V1 {
            return Err(AcmeError::Storage(
                "encrypted ACME key record has an invalid format or version".to_owned(),
            ));
        }
        let subkey = self.derive_subkey(table)?;
        let key: Key<Aes256Gcm> = (*subkey).into();
        let cipher = Aes256Gcm::new(&key);
        let nonce_arr: [u8; GCM_NONCE_BYTES] = sealed[1..1 + GCM_NONCE_BYTES]
            .try_into()
            .map_err(|_| AcmeError::Storage("invalid nonce slice length".to_owned()))?;
        let nonce: Nonce<aes_gcm::aead::consts::U12> = nonce_arr.into();
        let ciphertext = &sealed[1 + GCM_NONCE_BYTES..];
        let aad = self.build_aad(table, record_key);
        let mut plain = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    AcmeError::Storage(
                        "AES-256-GCM decryption failed for stored ACME key (wrong storage_key_file or tampered row)".to_owned(),
                    )
                })?,
        );
        let text = String::from_utf8(core::mem::take(&mut *plain)).map_err(|err| {
            use zeroize::Zeroize as _;
            err.into_bytes().zeroize();
            AcmeError::Storage("decrypted ACME key is not valid UTF-8".to_owned())
        })?;
        Ok(Zeroizing::new(text))
    }

    fn derive_subkey(&self, table: &str) -> Result<Zeroizing<[u8; 32]>, AcmeError> {
        let hk = Hkdf::<Sha256>::new(Some(b"persica-acme-v1"), &*self.master_key);
        let info = format!("{}|{}", self.issuer, table);
        let mut out = Zeroizing::new([0_u8; 32]);
        hk.expand(info.as_bytes(), &mut *out)
            .map_err(|_| AcmeError::Crypto("HKDF subkey expansion failed".to_owned()))?;
        Ok(out)
    }

    fn build_aad(&self, table: &str, record_key: &str) -> Vec<u8> {
        format!("persica-acme-v1|{}|{}|{}", self.issuer, table, record_key).into_bytes()
    }
}

/// Internal storage abstraction implemented by [`FileAcmeStorage`] (single
/// node) and [`PostgresAcmeStorage`] (multi-replica HA).
pub trait AcmeStorage: Send + Sync {
    /// Loads the stored ACME account for `directory_url`, if any.
    fn load_account<'a>(
        &'a self,
        directory_url: &'a str,
    ) -> StorageFuture<'a, Option<StoredAcmeAccount>>;

    /// Persists the ACME account for `account.directory_url`.
    fn save_account<'a>(&'a self, account: &'a StoredAcmeAccount) -> StorageFuture<'a, ()>;

    /// Loads the active ACME certificate for `domain`, if any.
    fn load_certificate<'a>(
        &'a self,
        domain: &'a str,
    ) -> StorageFuture<'a, Option<StoredAcmeCertificate>>;

    /// Persists a newly issued ACME certificate for `domain`.
    fn save_certificate<'a>(
        &'a self,
        domain: &'a str,
        cert: &'a StoredAcmeCertificate,
    ) -> StorageFuture<'a, ()>;

    /// Attempts to acquire or renew the exclusive renewal lease for `domain`.
    /// Returns `true` when `owner` holds the lease until `now + ttl_ms`.
    fn try_acquire_lease<'a>(
        &'a self,
        domain: &'a str,
        owner: &'a str,
        now: Timestamp,
        ttl_ms: i64,
    ) -> StorageFuture<'a, bool>;

    /// Releases the renewal lease held by `owner` for `domain`.
    fn release_lease<'a>(&'a self, domain: &'a str, owner: &'a str) -> StorageFuture<'a, ()>;

    /// Publishes an ephemeral `TLS-ALPN-01` challenge certificate so any
    /// replica can answer validation probes for `domain`.
    fn store_challenge<'a>(
        &'a self,
        domain: &'a str,
        challenge: &'a StoredAcmeChallenge,
        expires_at: Timestamp,
    ) -> StorageFuture<'a, ()>;

    /// Looks up a live `TLS-ALPN-01` challenge certificate for `domain`.
    fn load_challenge<'a>(
        &'a self,
        domain: &'a str,
        now: Timestamp,
    ) -> StorageFuture<'a, Option<StoredAcmeChallenge>>;

    /// Removes the ephemeral `TLS-ALPN-01` challenge for `domain`.
    fn clear_challenge<'a>(&'a self, domain: &'a str) -> StorageFuture<'a, ()>;

    /// Removes the ephemeral `TLS-ALPN-01` challenge for `domain` only when
    /// `owner` currently holds the renewal lease for `domain`.
    ///
    /// # Security invariant
    ///
    /// Prevents a shutting-down follower replica from deleting an active
    /// leader's published `TLS-ALPN-01` challenge in multi-replica storage.
    fn clear_challenge_if_lease_owner<'a>(
        &'a self,
        domain: &'a str,
        _owner: &'a str,
    ) -> StorageFuture<'a, ()> {
        self.clear_challenge(domain)
    }
}

/// Metadata sidecar stored alongside PEM files in [`FileAcmeStorage`].
#[derive(Serialize, Deserialize)]
struct FileAccountMeta {
    directory_url: String,
    account_url: String,
}

#[derive(Serialize, Deserialize)]
struct FileCertMeta {
    #[serde(default)]
    domain: String,
    not_before_ms: i64,
    not_after_ms: i64,
    ari_cert_id: Option<String>,
    updated_at_ms: i64,
}

/// Single-node filesystem ACME state store (`mode 0700` directory, atomic
/// `mode 0600` private key writes).
#[derive(Clone, Debug)]
pub struct FileAcmeStorage {
    dir: PathBuf,
}

impl FileAcmeStorage {
    /// Creates or opens `dir`, enforcing mode `0700` on Unix.
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError::Storage`] when directory creation or mode
    /// validation fails.
    pub fn open(dir: &Path) -> Result<Self, AcmeError> {
        ensure_private_dir(dir).map_err(|e| AcmeError::Storage(e.to_string()))?;
        Ok(Self {
            dir: dir.to_path_buf(),
        })
    }

    fn account_meta_path(&self) -> PathBuf {
        self.dir.join("account.json")
    }

    fn account_key_path(&self) -> PathBuf {
        self.dir.join("account-key.pem")
    }

    fn cert_chain_path(&self) -> PathBuf {
        self.dir.join("cert.pem")
    }

    fn cert_key_path(&self) -> PathBuf {
        self.dir.join("key.pem")
    }

    fn cert_meta_path(&self) -> PathBuf {
        self.dir.join("cert.json")
    }
}

impl AcmeStorage for FileAcmeStorage {
    fn load_account<'a>(
        &'a self,
        directory_url: &'a str,
    ) -> StorageFuture<'a, Option<StoredAcmeAccount>> {
        Box::pin(async move {
            let meta_path = self.account_meta_path();
            let key_path = self.account_key_path();
            if !meta_path.exists() || !key_path.exists() {
                return Ok(None);
            }
            let meta_text = fs::read_to_string(&meta_path)
                .map_err(|e| AcmeError::Storage(format!("read account.json: {e}")))?;
            let meta: FileAccountMeta = serde_json::from_str(&meta_text)
                .map_err(|e| AcmeError::Storage(format!("parse account.json: {e}")))?;
            if meta.directory_url != directory_url {
                return Ok(None);
            }
            let key_file = PrivateFile::open(&key_path)
                .map_err(|_| AcmeError::Storage("cannot read account-key.pem".to_owned()))?;
            key_file
                .refuse_shared_mode(false)
                .map_err(|_| AcmeError::Storage("account-key.pem must be mode 0600".to_owned()))?;
            Ok(Some(StoredAcmeAccount {
                directory_url: meta.directory_url,
                account_url: meta.account_url,
                key_pem: Zeroizing::new(key_file.document().to_owned()),
            }))
        })
    }

    fn save_account<'a>(&'a self, account: &'a StoredAcmeAccount) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let meta = FileAccountMeta {
                directory_url: account.directory_url.clone(),
                account_url: account.account_url.clone(),
            };
            let meta_bytes = serde_json::to_vec_pretty(&meta)
                .map_err(|e| AcmeError::Storage(format!("encode account.json: {e}")))?;
            write_secret_file_atomic(&self.account_key_path(), account.key_pem.as_bytes())
                .map_err(|e| AcmeError::Storage(e.to_string()))?;
            write_public_file_atomic(&self.account_meta_path(), &meta_bytes)
                .map_err(|e| AcmeError::Storage(e.to_string()))?;
            Ok(())
        })
    }

    fn load_certificate<'a>(
        &'a self,
        domain: &'a str,
    ) -> StorageFuture<'a, Option<StoredAcmeCertificate>> {
        Box::pin(async move {
            let cert_path = self.cert_chain_path();
            let key_path = self.cert_key_path();
            let meta_path = self.cert_meta_path();
            if !cert_path.exists() || !key_path.exists() || !meta_path.exists() {
                return Ok(None);
            }
            let meta_text = fs::read_to_string(&meta_path)
                .map_err(|e| AcmeError::Storage(format!("read cert.json: {e}")))?;
            let meta: FileCertMeta = serde_json::from_str(&meta_text)
                .map_err(|e| AcmeError::Storage(format!("parse cert.json: {e}")))?;
            if meta.domain != domain {
                return Ok(None);
            }
            let cert_chain_pem = fs::read_to_string(&cert_path)
                .map_err(|e| AcmeError::Storage(format!("read cert.pem: {e}")))?;
            let key_file = PrivateFile::open(&key_path)
                .map_err(|_| AcmeError::Storage("cannot read key.pem".to_owned()))?;
            key_file
                .refuse_shared_mode(false)
                .map_err(|_| AcmeError::Storage("key.pem must be mode 0600".to_owned()))?;
            Ok(Some(StoredAcmeCertificate {
                cert_chain_pem,
                key_pem: Zeroizing::new(key_file.document().to_owned()),
                not_before_ms: meta.not_before_ms,
                not_after_ms: meta.not_after_ms,
                ari_cert_id: meta.ari_cert_id,
                updated_at_ms: meta.updated_at_ms,
            }))
        })
    }

    fn save_certificate<'a>(
        &'a self,
        domain: &'a str,
        cert: &'a StoredAcmeCertificate,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let meta = FileCertMeta {
                domain: domain.to_owned(),
                not_before_ms: cert.not_before_ms,
                not_after_ms: cert.not_after_ms,
                ari_cert_id: cert.ari_cert_id.clone(),
                updated_at_ms: cert.updated_at_ms,
            };
            let meta_bytes = serde_json::to_vec_pretty(&meta)
                .map_err(|e| AcmeError::Storage(format!("encode cert.json: {e}")))?;
            write_secret_file_atomic(&self.cert_key_path(), cert.key_pem.as_bytes())
                .map_err(|e| AcmeError::Storage(e.to_string()))?;
            write_public_file_atomic(&self.cert_chain_path(), cert.cert_chain_pem.as_bytes())
                .map_err(|e| AcmeError::Storage(e.to_string()))?;
            write_public_file_atomic(&self.cert_meta_path(), &meta_bytes)
                .map_err(|e| AcmeError::Storage(e.to_string()))?;
            Ok(())
        })
    }

    fn try_acquire_lease<'a>(
        &'a self,
        _domain: &'a str,
        _owner: &'a str,
        _now: Timestamp,
        _ttl_ms: i64,
    ) -> StorageFuture<'a, bool> {
        // Single-node filesystem mode always owns the renewal lease.
        Box::pin(async { Ok(true) })
    }

    fn release_lease<'a>(&'a self, _domain: &'a str, _owner: &'a str) -> StorageFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn store_challenge<'a>(
        &'a self,
        _domain: &'a str,
        _challenge: &'a StoredAcmeChallenge,
        _expires_at: Timestamp,
    ) -> StorageFuture<'a, ()> {
        // Single-node mode serves the active challenge directly from in-memory slot.
        Box::pin(async { Ok(()) })
    }

    fn load_challenge<'a>(
        &'a self,
        _domain: &'a str,
        _now: Timestamp,
    ) -> StorageFuture<'a, Option<StoredAcmeChallenge>> {
        Box::pin(async { Ok(None) })
    }

    fn clear_challenge<'a>(&'a self, _domain: &'a str) -> StorageFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn clear_challenge_if_lease_owner<'a>(
        &'a self,
        _domain: &'a str,
        _owner: &'a str,
    ) -> StorageFuture<'a, ()> {
        // Single-node filesystem mode owns the sole lease and stores active
        // challenges exclusively in memory.
        Box::pin(async { Ok(()) })
    }
}

/// Multi-replica PostgreSQL ACME storage encrypting all private keys at rest
/// via [`AcmeCryptoBox`] and coordinating renewals with atomic CAS leases.
#[derive(Clone)]
pub struct PostgresAcmeStorage {
    pool: PgPool,
    crypto: Arc<AcmeCryptoBox>,
}

impl PostgresAcmeStorage {
    /// Creates a PostgreSQL ACME storage adapter backed by `store`'s bounded
    /// connection pool and application-layer `crypto`.
    #[must_use]
    pub fn from_store(store: &crate::postgres::PostgresStore, crypto: Arc<AcmeCryptoBox>) -> Self {
        Self {
            pool: store.pool().clone(),
            crypto,
        }
    }

    /// Creates a PostgreSQL ACME storage adapter backed directly by `pool` and
    /// `crypto`.
    #[must_use]
    pub fn new(pool: PgPool, crypto: Arc<AcmeCryptoBox>) -> Self {
        Self { pool, crypto }
    }
}

type AcmeCertRow = (
    Option<String>,
    Option<Vec<u8>>,
    Option<i64>,
    Option<i64>,
    Option<String>,
    i64,
);

impl AcmeStorage for PostgresAcmeStorage {
    fn load_account<'a>(
        &'a self,
        directory_url: &'a str,
    ) -> StorageFuture<'a, Option<StoredAcmeAccount>> {
        Box::pin(async move {
            let row: Option<(String, Vec<u8>)> = sqlx::query_as(
                "SELECT account_url, encrypted_key_pkcs8 \
                   FROM acme_account WHERE directory_url = $1",
            )
            .bind(directory_url)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| AcmeError::Storage("failed to query acme_account".to_owned()))?;
            let Some((account_url, encrypted)) = row else {
                return Ok(None);
            };
            let key_pem = self
                .crypto
                .open_utf8("acme_account", directory_url, &encrypted)?;
            Ok(Some(StoredAcmeAccount {
                directory_url: directory_url.to_owned(),
                account_url,
                key_pem,
            }))
        })
    }

    fn save_account<'a>(&'a self, account: &'a StoredAcmeAccount) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let sealed = self.crypto.seal(
                "acme_account",
                &account.directory_url,
                account.key_pem.as_bytes(),
            )?;
            let now_ms = crate::composition::system_clock().as_millis();
            sqlx::query(
                "INSERT INTO acme_account (directory_url, account_url, encrypted_key_pkcs8, created_at_ms) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (directory_url) DO UPDATE \
                 SET account_url = EXCLUDED.account_url, \
                     encrypted_key_pkcs8 = EXCLUDED.encrypted_key_pkcs8",
            )
            .bind(&account.directory_url)
            .bind(&account.account_url)
            .bind(&sealed)
            .bind(now_ms)
            .execute(&self.pool)
            .await
            .map_err(|_| AcmeError::Storage("failed to save acme_account".to_owned()))?;
            Ok(())
        })
    }

    fn load_certificate<'a>(
        &'a self,
        domain: &'a str,
    ) -> StorageFuture<'a, Option<StoredAcmeCertificate>> {
        Box::pin(async move {
            let row: Option<AcmeCertRow> = sqlx::query_as(
                "SELECT cert_chain_pem, encrypted_key_pkcs8, not_before_ms, not_after_ms, \
                        ari_cert_id, updated_at_ms \
                   FROM acme_certificate WHERE domain = $1",
            )
            .bind(domain)
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| AcmeError::Storage("failed to query acme_certificate".to_owned()))?;
            let Some((
                Some(cert_chain_pem),
                Some(encrypted),
                Some(not_before_ms),
                Some(not_after_ms),
                ari_cert_id,
                updated_at_ms,
            )) = row
            else {
                return Ok(None);
            };
            let key_pem = self
                .crypto
                .open_utf8("acme_certificate", domain, &encrypted)?;
            Ok(Some(StoredAcmeCertificate {
                cert_chain_pem,
                key_pem,
                not_before_ms,
                not_after_ms,
                ari_cert_id,
                updated_at_ms,
            }))
        })
    }

    fn save_certificate<'a>(
        &'a self,
        domain: &'a str,
        cert: &'a StoredAcmeCertificate,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let sealed = self
                .crypto
                .seal("acme_certificate", domain, cert.key_pem.as_bytes())?;
            sqlx::query(
                "INSERT INTO acme_certificate ( \
                     domain, cert_chain_pem, encrypted_key_pkcs8, not_before_ms, \
                     not_after_ms, ari_cert_id, updated_at_ms \
                 ) VALUES ($1, $2, $3, $4, $5, $6, $7) \
                 ON CONFLICT (domain) DO UPDATE \
                 SET cert_chain_pem = EXCLUDED.cert_chain_pem, \
                     encrypted_key_pkcs8 = EXCLUDED.encrypted_key_pkcs8, \
                     not_before_ms = EXCLUDED.not_before_ms, \
                     not_after_ms = EXCLUDED.not_after_ms, \
                     ari_cert_id = EXCLUDED.ari_cert_id, \
                     updated_at_ms = EXCLUDED.updated_at_ms",
            )
            .bind(domain)
            .bind(&cert.cert_chain_pem)
            .bind(&sealed)
            .bind(cert.not_before_ms)
            .bind(cert.not_after_ms)
            .bind(&cert.ari_cert_id)
            .bind(cert.updated_at_ms)
            .execute(&self.pool)
            .await
            .map_err(|_| AcmeError::Storage("failed to save acme_certificate".to_owned()))?;
            Ok(())
        })
    }

    fn try_acquire_lease<'a>(
        &'a self,
        domain: &'a str,
        owner: &'a str,
        now: Timestamp,
        ttl_ms: i64,
    ) -> StorageFuture<'a, bool> {
        Box::pin(async move {
            let now_ms = now.as_millis();
            let expires_at = now_ms.saturating_add(ttl_ms);
            // Seed a placeholder row idempotently so the subsequent atomic CAS
            // UPDATE always has a target row even on cold start.
            sqlx::query(
                "INSERT INTO acme_certificate (domain, lease_owner, lease_expires_at_ms) \
                 VALUES ($1, NULL, 0) \
                 ON CONFLICT (domain) DO NOTHING",
            )
            .bind(domain)
            .execute(&self.pool)
            .await
            .map_err(|_| {
                AcmeError::Storage("failed to ensure acme_certificate lease row".to_owned())
            })?;

            let res = sqlx::query(
                "UPDATE acme_certificate \
                    SET lease_owner = $2, lease_expires_at_ms = $3 \
                  WHERE domain = $1 \
                    AND (lease_expires_at_ms <= $4 OR lease_owner = $2)",
            )
            .bind(domain)
            .bind(owner)
            .bind(expires_at)
            .bind(now_ms)
            .execute(&self.pool)
            .await
            .map_err(|_| {
                AcmeError::Storage("failed to acquire acme_certificate lease".to_owned())
            })?;
            Ok(res.rows_affected() == 1)
        })
    }

    fn release_lease<'a>(&'a self, domain: &'a str, owner: &'a str) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            sqlx::query(
                "UPDATE acme_certificate \
                    SET lease_owner = NULL, lease_expires_at_ms = 0 \
                  WHERE domain = $1 AND lease_owner = $2",
            )
            .bind(domain)
            .bind(owner)
            .execute(&self.pool)
            .await
            .map_err(|_| {
                AcmeError::Storage("failed to release acme_certificate lease".to_owned())
            })?;
            Ok(())
        })
    }

    fn store_challenge<'a>(
        &'a self,
        domain: &'a str,
        challenge: &'a StoredAcmeChallenge,
        expires_at: Timestamp,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            let sealed =
                self.crypto
                    .seal("acme_challenge", domain, challenge.key_pem.as_bytes())?;
            sqlx::query(
                "INSERT INTO acme_challenge (domain, cert_pem, encrypted_key_pkcs8, expires_at_ms) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (domain) DO UPDATE \
                 SET cert_pem = EXCLUDED.cert_pem, \
                     encrypted_key_pkcs8 = EXCLUDED.encrypted_key_pkcs8, \
                     expires_at_ms = EXCLUDED.expires_at_ms",
            )
            .bind(domain)
            .bind(&challenge.cert_pem)
            .bind(&sealed)
            .bind(expires_at.as_millis())
            .execute(&self.pool)
            .await
            .map_err(|_| AcmeError::Storage("failed to store acme_challenge".to_owned()))?;
            Ok(())
        })
    }

    fn load_challenge<'a>(
        &'a self,
        domain: &'a str,
        now: Timestamp,
    ) -> StorageFuture<'a, Option<StoredAcmeChallenge>> {
        Box::pin(async move {
            let row: Option<(String, Vec<u8>)> = sqlx::query_as(
                "SELECT cert_pem, encrypted_key_pkcs8 \
                   FROM acme_challenge \
                  WHERE domain = $1 AND expires_at_ms > $2",
            )
            .bind(domain)
            .bind(now.as_millis())
            .fetch_optional(&self.pool)
            .await
            .map_err(|_| AcmeError::Storage("failed to query acme_challenge".to_owned()))?;
            let Some((cert_pem, encrypted)) = row else {
                return Ok(None);
            };
            let key_pem = self
                .crypto
                .open_utf8("acme_challenge", domain, &encrypted)?;
            Ok(Some(StoredAcmeChallenge { cert_pem, key_pem }))
        })
    }

    fn clear_challenge<'a>(&'a self, domain: &'a str) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            sqlx::query("DELETE FROM acme_challenge WHERE domain = $1")
                .bind(domain)
                .execute(&self.pool)
                .await
                .map_err(|_| AcmeError::Storage("failed to clear acme_challenge".to_owned()))?;
            Ok(())
        })
    }

    fn clear_challenge_if_lease_owner<'a>(
        &'a self,
        domain: &'a str,
        owner: &'a str,
    ) -> StorageFuture<'a, ()> {
        Box::pin(async move {
            sqlx::query(
                "DELETE FROM acme_challenge \
                  WHERE domain = $1 \
                    AND EXISTS ( \
                        SELECT 1 FROM acme_certificate \
                         WHERE domain = $1 AND lease_owner = $2 \
                    )",
            )
            .bind(domain)
            .bind(owner)
            .execute(&self.pool)
            .await
            .map_err(|_| AcmeError::Storage("failed to clear acme_challenge".to_owned()))?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_box_round_trips_and_rejects_wrong_aad_or_tampering() {
        let box_a = AcmeCryptoBox::from_raw_key([0x42_u8; 32], "https://auth.example");
        let box_other_issuer = AcmeCryptoBox::from_raw_key([0x42_u8; 32], "https://other.example");

        let sealed = box_a
            .seal(
                "acme_certificate",
                "auth.example",
                b"-----BEGIN PRIVATE KEY-----\n",
            )
            .expect("seal succeeds");
        let opened = box_a
            .open_utf8("acme_certificate", "auth.example", &sealed)
            .expect("open succeeds");
        assert_eq!(opened.as_str(), "-----BEGIN PRIVATE KEY-----\n");

        // Wrong table, wrong domain, wrong issuer, or flipped bit must fail closed.
        assert!(
            box_a
                .open_utf8("acme_account", "auth.example", &sealed)
                .is_err()
        );
        assert!(
            box_a
                .open_utf8("acme_certificate", "evil.example", &sealed)
                .is_err()
        );
        assert!(
            box_other_issuer
                .open_utf8("acme_certificate", "auth.example", &sealed)
                .is_err()
        );
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(
            box_a
                .open_utf8("acme_certificate", "auth.example", &tampered)
                .is_err()
        );
    }
}
