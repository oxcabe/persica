//! The transport: TLS 1.3 with ALPN `h2`, atomic live certificate rotation,
//! and no other protocol.
//!
//! [`Tls`] builds one engine configuration at startup with a reloadable
//! [`rustls::server::ResolvesServerCert`] handle shared by every listener
//! (public and isolated administrative). The engine is `rustls`, and the
//! provider is [`persica_tls`], so the build compiles no C and no assembly.
//! The configuration admits TLS 1.3 only and offers exactly one application
//! protocol, so a peer that cannot speak HTTP/2 fails the handshake inside
//! `rustls` and reaches no handler.
//!
//! # Security invariant
//!
//! The process has no cleartext mode: a caller cannot build [`Tls`] without a
//! certificate and a key that startup accepted. There is no TLS 1.2 suite in
//! the configuration, so a downgrade has nothing to select. The ALPN list holds
//! `h2` alone, so a peer that offers another protocol receives the fatal
//! `no_application_protocol` alert. Early data stays off, because
//! `max_early_data_size` is zero, so a request cannot be replayed before the
//! handshake completes.
//!
//! Live reloads validate file permissions (`0600`), PKCS#8 `P-256`, `P-384`,
//! or `Ed25519` parsing, fixture thumbprint guards, leaf temporal validity
//! (`notBefore <= now < notAfter`), and certificate-to-key pairing before
//! atomically swapping the active [`CertifiedKey`]. Any rejected reload leaves
//! the previous valid certificate untouched and drops zero active connections.
//!
//! Every [`persica_tls`] signing key implements `SigningKey::public_key()` natively,
//! so [`CertifiedKey::keys_match`] refuses any certificate and key pair that do
//! not match.

use core::fmt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use carozo::Timestamp;
use rustls::crypto::CryptoProvider;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio_rustls::TlsAcceptor;

use crate::acme::AcmeError;
use crate::acme::protocol::ACME_TLS_ALPN;
use crate::certificate::{CertificateError, CertificateMetadata, CertificatePair};
use crate::composition::system_clock;
use crate::config::{FilesTlsConfig, TlsConfig};

pub use persica_tls::{SECP384R1_MLKEM1024_GROUP, secp384r1_mlkem1024_group};

/// The application protocol that the listener serves.
///
/// The list holds this entry and no other, so a peer that cannot negotiate it
/// fails the handshake rather than reaching a handler with a framing that the
/// adapter does not parse.
pub const ALPN: &[u8] = b"h2";

/// The application protocol as the startup record states it.
///
/// # Security invariant
///
/// The value is a constant of this module, so the record states the protocol
/// that this build serves and never a value that a peer chose.
pub const ALPN_NAME: &str = "h2";

/// The transport version as the startup record states it.
///
/// # Security invariant
///
/// The value is a constant of this module, so the record states the version
/// that this build serves and never a value that a peer chose.
pub const VERSION_NAME: &str = "TLS1.3";

/// Atomic pair of the active [`CertifiedKey`] and its non-secret
/// [`CertificateMetadata`].
#[derive(Debug)]
struct TlsSnapshot {
    certified: Arc<CertifiedKey>,
    metadata: CertificateMetadata,
}

/// Closed runtime state of the reloadable TLS certificate resolver.
#[derive(Debug)]
enum TlsState {
    /// Initial ACME cold start before the first leaf certificate is installed.
    PendingBootstrap,
    /// Valid certificate chain and key actively served on handshakes.
    Active(TlsSnapshot),
}

/// Reloadable [`ResolvesServerCert`] reading from the shared [`TlsState`].
#[derive(Debug)]
struct ReloadableCertResolver {
    state: Arc<RwLock<TlsState>>,
}

impl ReloadableCertResolver {
    fn new(state: Arc<RwLock<TlsState>>) -> ReloadableCertResolver {
        ReloadableCertResolver { state }
    }
}

impl ResolvesServerCert for ReloadableCertResolver {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        match &*guard {
            TlsState::Active(snapshot) => Some(Arc::clone(&snapshot.certified)),
            TlsState::PendingBootstrap => None,
        }
    }
}

/// The transport configuration that every connection uses, supporting atomic
/// zero-downtime certificate rotation across both public and administrative
/// listeners.
///
/// # Security invariant
///
/// The configuration admits TLS 1.3 only and offers one application protocol,
/// so no connection can negotiate another version or another framing. A caller
/// cannot reach the private key through this value, and the engine holds the
/// only copy that signs. Live reloads serialize behind a dedicated reload lock,
/// validate every file-mode, validity, and key-pair invariant, and swap the
/// served certificate and metadata together inside one lock.
#[derive(Clone)]
pub struct Tls {
    /// The engine configuration, which the acceptor shares.
    config: Arc<rustls::ServerConfig>,
    /// Shared active certificate and metadata snapshot updated atomically.
    state: Arc<RwLock<TlsState>>,
    /// Serializes concurrent reloads triggered by `SIGHUP` and the admin API.
    reload_lock: Arc<Mutex<()>>,
}

impl Tls {
    /// Builds a [`Tls`] handle starting in [`TlsState::PendingBootstrap`] for
    /// initial ACME issuance.
    ///
    /// Non-challenge handshakes fail closed inside `rustls` until the ACME
    /// manager installs the first validated certificate via
    /// [`Tls::install_pair`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`TlsError`] when the TLS 1.3 engine refuses configuration.
    pub fn pending() -> Result<Tls, TlsError> {
        let state = Arc::new(RwLock::new(TlsState::PendingBootstrap));
        let resolver = Arc::new(ReloadableCertResolver::new(Arc::clone(&state)));
        let provider = Arc::new(provider());
        let mut engine = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(TlsError::engine)?
            .with_no_client_auth()
            .with_cert_resolver(resolver as Arc<dyn ResolvesServerCert>);
        engine.alpn_protocols = vec![ALPN.to_vec()];
        Ok(Tls {
            config: Arc::new(engine),
            state,
            reload_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Builds the transport from the certificate and the key that `config`
    /// names, validating leaf temporal validity against the system clock.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TlsError`] under the same conditions as [`Tls::load_at`].
    pub fn load(config: &TlsConfig) -> Result<Tls, TlsError> {
        Tls::load_at(config, system_clock())
    }

    /// Builds the transport from a validated [`CertificatePair`].
    ///
    /// Every TLS mode (`files`, `internal`, and automated certificate managers)
    /// converges on this constructor so native `keys_match()`, TLS 1.3
    /// enforcement, ALPN `h2`, and hybrid post-quantum key exchange are applied
    /// identically.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TlsError`] when the private key does not match the leaf
    /// certificate or when the TLS engine refuses the configuration.
    pub fn from_pair(pair: &CertificatePair, key_label: &Path) -> Result<Tls, TlsError> {
        let certified = build_certified_key(pair, key_label)?;
        let state = Arc::new(RwLock::new(TlsState::Active(TlsSnapshot {
            certified,
            metadata: pair.metadata().clone(),
        })));
        let resolver = Arc::new(ReloadableCertResolver::new(Arc::clone(&state)));
        let provider = Arc::new(provider());
        let mut engine = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(TlsError::engine)?
            .with_no_client_auth()
            .with_cert_resolver(resolver as Arc<dyn ResolvesServerCert>);
        engine.alpn_protocols = vec![ALPN.to_vec()];
        Ok(Tls {
            config: Arc::new(engine),
            state,
            reload_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Builds the transport from the certificate and the key that `config`
    /// names, validating leaf temporal validity against `now`.
    ///
    /// # Security invariant
    ///
    /// The engine is built for TLS 1.3 only, and the pair reaches it through
    /// [`CertifiedKey::keys_match`], so a certificate and a key that are not a
    /// pair or a certificate outside its validity window fail before binding
    /// any socket. Early data stays off because `max_early_data_size` remains
    /// zero.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TlsError`] when the loader refuses either file, when the leaf
    /// certificate is expired or not yet valid, when the certificate and key
    /// are not a pair, or when the engine refuses the configuration.
    pub fn load_at(config: &TlsConfig, now: Timestamp) -> Result<Tls, TlsError> {
        let pair = CertificatePair::load_at(config, now)?;
        let key_path = config
            .as_files()
            .map_or_else(|| Path::new("tls"), FilesTlsConfig::key);
        Tls::from_pair(&pair, key_path)
    }

    /// Builds the transport from a file-backed [`FilesTlsConfig`] at `now`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TlsError`] under the same conditions as [`Tls::load_at`].
    pub fn load_files_at(config: &FilesTlsConfig, now: Timestamp) -> Result<Tls, TlsError> {
        let pair = CertificatePair::load_files_at(config, now)?;
        Tls::from_pair(&pair, config.key())
    }

    /// Atomically installs a pre-validated replacement [`CertificatePair`].
    ///
    /// Serializes behind `reload_lock`, verifies certificate-to-key pairing
    /// through [`CertifiedKey::keys_match`], and swaps both [`CertifiedKey`]
    /// and [`CertificateMetadata`] under one write lock without interrupting
    /// active HTTP/2 connections.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TlsError`] when the private key does not match the leaf
    /// certificate or cannot be loaded by the TLS provider.
    pub fn install_pair(
        &self,
        pair: &CertificatePair,
        key_label: &Path,
    ) -> Result<CertificateMetadata, TlsError> {
        let _reload_guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let certified = build_certified_key(pair, key_label)?;
        let next_meta = pair.metadata().clone();
        {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            *guard = TlsState::Active(TlsSnapshot {
                certified,
                metadata: next_meta.clone(),
            });
        }
        Ok(next_meta)
    }

    /// Atomically reloads the certificate chain and private key from `config`
    /// using the system clock, keeping the previous certificate active if
    /// validation fails.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TlsError`] under the same conditions as [`Tls::reload_at`].
    pub fn reload(&self, config: &TlsConfig) -> Result<CertificateMetadata, TlsError> {
        self.reload_at(config, system_clock())
    }

    /// Atomically reloads the certificate chain and private key from `config`,
    /// verifying leaf temporal validity against `now`.
    ///
    /// # Security invariant
    ///
    /// Acquires the dedicated reload lock before reading files so concurrent
    /// `SIGHUP` and administrative reloads serialize cleanly. Validates the
    /// replacement chain, mode `0600`, fixture thumbprint guard, leaf validity
    /// window, and certificate-to-key pairing before atomically swapping both
    /// the served [`CertifiedKey`] and its [`CertificateMetadata`] inside one
    /// write lock. A rejected reload leaves the previous certificate and
    /// metadata unchanged and disrupts zero active connections.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TlsError`] when either file cannot be loaded, when the leaf
    /// certificate is outside its validity window at `now`, or when the
    /// replacement certificate and key are not a pair.
    pub fn reload_at(
        &self,
        config: &TlsConfig,
        now: Timestamp,
    ) -> Result<CertificateMetadata, TlsError> {
        let _reload_guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let pair = CertificatePair::load_at(config, now)?;
        let key_path = config
            .as_files()
            .map_or_else(|| Path::new("tls"), FilesTlsConfig::key);
        let certified = build_certified_key(&pair, key_path)?;
        let next_meta = pair.metadata().clone();
        {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            *guard = TlsState::Active(TlsSnapshot {
                certified,
                metadata: next_meta.clone(),
            });
        }
        Ok(next_meta)
    }

    /// Atomically reloads a file-backed [`FilesTlsConfig`] at `now`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TlsError`] under the same conditions as [`Tls::reload_at`].
    pub fn reload_files_at(
        &self,
        config: &FilesTlsConfig,
        now: Timestamp,
    ) -> Result<CertificateMetadata, TlsError> {
        let _reload_guard = self
            .reload_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let pair = CertificatePair::load_files_at(config, now)?;
        let certified = build_certified_key(&pair, config.key())?;
        let next_meta = pair.metadata().clone();
        {
            let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
            *guard = TlsState::Active(TlsSnapshot {
                certified,
                metadata: next_meta.clone(),
            });
        }
        Ok(next_meta)
    }

    /// Reports whether an active validated certificate is currently installed.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        matches!(&*guard, TlsState::Active(_))
    }

    /// Returns a snapshot of the active leaf certificate's public metadata, or
    /// `None` while initial ACME bootstrap is pending.
    #[must_use]
    pub fn metadata(&self) -> Option<CertificateMetadata> {
        let guard = self.state.read().unwrap_or_else(PoisonError::into_inner);
        match &*guard {
            TlsState::Active(snapshot) => Some(snapshot.metadata.clone()),
            TlsState::PendingBootstrap => None,
        }
    }

    /// Returns the shared standard `h2`-only [`rustls::ServerConfig`].
    #[must_use]
    pub(crate) fn server_config(&self) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.config)
    }

    /// Returns an acceptor that carries this reloadable configuration.
    ///
    /// # Security invariant
    ///
    /// Every acceptor shares the one reloadable configuration that [`Tls::load`]
    /// built, so a connection cannot acquire a protocol or an unvalidated pair
    /// while live certificate rotations take effect immediately on new
    /// handshakes.
    #[must_use]
    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(Arc::clone(&self.config))
    }

    /// Builds a TLS 1.3 `h2`-only server configuration that requests and
    /// verifies client certificates using `verifier` while sharing the same
    /// reloadable server certificate state as [`Tls::acceptor`].
    ///
    /// # Security invariant
    ///
    /// Live server certificate rotations take effect immediately on the mutual
    /// TLS listener while the standard public listener continues to run with
    /// zero client-certificate requests.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TlsError`] when the TLS 1.3 engine refuses the configuration.
    pub fn mtls_server_config(
        &self,
        verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    ) -> Result<Arc<rustls::ServerConfig>, TlsError> {
        let resolver = Arc::new(ReloadableCertResolver::new(Arc::clone(&self.state)));
        let provider = Arc::new(provider());
        let mut engine = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(TlsError::engine)?
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver as Arc<dyn ResolvesServerCert>);
        engine.alpn_protocols = vec![ALPN.to_vec()];
        Ok(Arc::new(engine))
    }
}

/// Builds and pair-checks one [`CertifiedKey`] for an ephemeral RFC 8737
/// `TLS-ALPN-01` challenge certificate.
///
/// RFC 8737 section 3 mandates `critical = true` on `id-pe-acmeIdentifier`,
/// which `rustls-webpki` refuses inside [`CertifiedKey::keys_match`] because it
/// is not a WebPKI extension. This helper therefore compares the leaf
/// certificate's DER `SubjectPublicKeyInfo` directly against the loaded private
/// key's SPKI to guarantee pairing without stripping the critical extension.
pub(crate) fn build_certified_key_for_acme(
    pair: &CertificatePair,
) -> Result<Arc<CertifiedKey>, AcmeError> {
    use x509_cert::der::{Decode as _, Encode as _};

    let signing_key = persica_tls::load_private_key(pair.key())
        .map_err(|e| AcmeError::Certificate(e.to_string()))?;
    let expected_spki = signing_key.public_key().ok_or_else(|| {
        AcmeError::Certificate("challenge private key reported no SPKI".to_owned())
    })?;
    let leaf_cert = x509_cert::Certificate::from_der(pair.chain()[0].as_ref())
        .map_err(|e| AcmeError::Certificate(format!("malformed challenge certificate DER: {e}")))?;
    let cert_spki = leaf_cert
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| AcmeError::Certificate(format!("challenge SPKI encode failed: {e}")))?;
    if cert_spki.as_slice() != expected_spki.as_ref() {
        return Err(AcmeError::Certificate(
            "ACME challenge certificate public key does not match private key".to_owned(),
        ));
    }
    Ok(Arc::new(CertifiedKey::new(
        pair.chain().to_vec(),
        signing_key,
    )))
}

/// Builds an ephemeral TLS 1.3 [`rustls::ServerConfig`] advertising exclusively
/// ALPN `acme-tls/1` for one RFC 8737 `TLS-ALPN-01` validation handshake.
pub(crate) fn build_acme_alpn_server_config(
    certified: Arc<CertifiedKey>,
) -> Result<Arc<rustls::ServerConfig>, AcmeError> {
    #[derive(Debug)]
    struct SingleCertResolver(Arc<CertifiedKey>);

    impl ResolvesServerCert for SingleCertResolver {
        fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
            Some(Arc::clone(&self.0))
        }
    }

    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| AcmeError::Crypto(format!("acme-tls/1 server config failed: {e}")))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertResolver(certified)));
    cfg.alpn_protocols = vec![ACME_TLS_ALPN.to_vec()];
    Ok(Arc::new(cfg))
}

/// Builds and pair-checks one [`CertifiedKey`] through [`persica_tls`].
fn build_certified_key(
    pair: &CertificatePair,
    key_path: &Path,
) -> Result<Arc<CertifiedKey>, TlsError> {
    let signing_key = persica_tls::load_private_key(pair.key())
        .map_err(|error| TlsError::from_rustls(error, key_path))?;
    let certified = CertifiedKey::new(pair.chain().to_vec(), signing_key);
    certified
        .keys_match()
        .map_err(|error| TlsError::from_rustls(error, key_path))?;
    Ok(Arc::new(certified))
}

impl fmt::Debug for Tls {
    /// Writes the protocol and active leaf fingerprint without key material.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let meta = self.metadata();
        let fp = meta
            .as_ref()
            .map_or("pending_bootstrap", CertificateMetadata::fingerprint_sha256);
        formatter
            .debug_struct("Tls")
            .field("version", &VERSION_NAME)
            .field("alpn", &ALPN_NAME)
            .field("fingerprint_sha256", &fp)
            .finish_non_exhaustive()
    }
}

/// Returns the pure-Rust TLS 1.3 [`CryptoProvider`] with RFC 10024 hybrid
/// post-quantum key exchange groups (`X25519MLKEM768` and `SecP384r1MLKEM1024`)
/// registered ahead of classical fallback groups, and native multi-algorithm
/// certificate-to-key pair checking (`P-256`, `P-384`, and `Ed25519`).
///
/// # Security invariant
///
/// Compiles zero C code and zero assembly. Negotiates hybrid post-quantum key
/// exchange whenever the peer offers RFC 10024 groups while retaining classical
/// TLS 1.3 ECDHE fallback for older peers.
#[must_use]
pub fn crypto_provider() -> CryptoProvider {
    persica_tls::provider()
}

/// Internal alias used by [`Tls::load_at`] and unit tests.
fn provider() -> CryptoProvider {
    crypto_provider()
}

/// The reason that the transport configuration was refused.
///
/// # Security invariant
///
/// The rendering names the file and the reason, or states that the pair does
/// not match, and it carries no byte of either document. The message is one
/// line, so an operator reads one line at startup.
#[derive(Debug)]
pub struct TlsError {
    /// What is wrong with the transport configuration.
    detail: Detail,
}

impl TlsError {
    /// Builds the refusal that a refused engine configuration produces.
    ///
    /// The engine reports the versions and the suites that it refused, and the
    /// message carries that description.
    fn engine(error: rustls::Error) -> TlsError {
        TlsError {
            detail: Detail::Engine {
                message: error.to_string(),
            },
        }
    }

    /// Classifies the refusal of the certificate and the key.
    ///
    /// # Security invariant
    ///
    /// A pair that does not match becomes the one sentence that an operator
    /// can act on, so the failure names the key file rather than a client-side
    /// certificate error. Every other engine refusal keeps the engine's own
    /// description.
    fn from_rustls(error: rustls::Error, key: &Path) -> TlsError {
        match error {
            rustls::Error::InconsistentKeys(_) => TlsError {
                detail: Detail::NotAPair {
                    key: key.to_path_buf(),
                },
            },
            other => TlsError::engine(other),
        }
    }
}

impl fmt::Display for TlsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Detail::Certificate(error) => write!(formatter, "{error}"),
            Detail::NotAPair { key } => write!(
                formatter,
                "{}: the certificate and the key are not a pair: the public key of the key file differs from the public key of the leaf certificate",
                key.display()
            ),
            Detail::Engine { message } => {
                write!(
                    formatter,
                    "the transport configuration was refused: {message}"
                )
            }
        }
    }
}

impl std::error::Error for TlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.detail {
            Detail::Certificate(error) => Some(error),
            Detail::NotAPair { .. } | Detail::Engine { .. } => None,
        }
    }
}

impl From<CertificateError> for TlsError {
    /// Reports a refused certificate file or key file as a transport failure.
    fn from(error: CertificateError) -> TlsError {
        TlsError {
            detail: Detail::Certificate(error),
        }
    }
}

/// What is wrong with the transport configuration.
#[derive(Debug)]
enum Detail {
    /// The certificate or the key was refused.
    Certificate(CertificateError),
    /// The public key of the key differs from the public key of the
    /// certificate.
    NotAPair {
        /// The path of the key file that does not match.
        key: PathBuf,
    },
    /// The engine refused the configuration for another reason.
    Engine {
        /// The description that the engine reported.
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::{PrivatePkcs8KeyDer, pem::PemObject};

    use super::*;

    /// The provider offers TLS 1.3 suites only, and the three suites that
    /// ADR 0004 names, so a version bump that changes either list fails here
    /// rather than at a handshake.
    #[test]
    fn the_provider_offers_tls13_suites_and_named_groups() {
        let provider = provider();
        let suites: Vec<String> = provider
            .cipher_suites
            .iter()
            .map(|suite| format!("{:?}", suite.suite()))
            .collect();
        assert_eq!(
            suites,
            [
                "TLS13_AES_128_GCM_SHA256",
                "TLS13_AES_256_GCM_SHA384",
                "TLS13_CHACHA20_POLY1305_SHA256",
            ],
            "the provider offers the three TLS 1.3 suites and nothing else"
        );
        for suite in &provider.cipher_suites {
            assert!(
                matches!(suite, rustls::SupportedCipherSuite::Tls13(_)),
                "{:?} is not a TLS 1.3 suite",
                suite.suite()
            );
        }

        let groups: Vec<String> = provider
            .kx_groups
            .iter()
            .map(|group| format!("{:?}", group.name()))
            .collect();
        assert_eq!(
            groups[0], "X25519MLKEM768",
            "hybrid X25519MLKEM768 must lead the offered key-exchange list: {groups:?}"
        );
        assert_eq!(
            provider.kx_groups[1].name(),
            SECP384R1_MLKEM1024_GROUP,
            "hybrid SecP384r1MLKEM1024 must be second in the offered list"
        );
        assert!(
            groups.contains(&"X25519".to_owned()),
            "the groups are {groups:?}"
        );
        assert!(
            groups.contains(&"secp256r1".to_owned()),
            "the groups are {groups:?}"
        );
        assert!(
            groups.contains(&"secp384r1".to_owned()),
            "the groups are {groups:?}"
        );
    }

    /// The key provider reports the derived public key natively, so a pair
    /// comparison happens at startup.
    #[test]
    fn the_provider_reports_the_public_key_of_a_p256_key() {
        use rustls::pki_types::PrivateKeyDer;

        let document = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/tls/dev-key.pem"
        ))
        .expect("the committed fixture key is readable");
        let key = PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from_pem_slice(document.as_bytes())
                .expect("the fixture holds one key and it decodes"),
        );
        let signing = persica_tls::load_private_key(key).expect("the fixture is a P-256 key");
        let spki = signing.public_key().expect("the provider reports the SPKI");
        assert_eq!(spki.len(), 91, "a P-256 SPKI is ninety-one bytes");
        assert!(spki.starts_with(&[0x30, 0x59, 0x30, 0x13]), "the SPKI head");
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_reloads_keep_served_certificate_and_metadata_synchronized() {
        use core::fmt::Write as _;
        use std::fs;
        use std::os::unix::fs::PermissionsExt as _;
        use std::sync::Barrier;
        use std::thread;

        use carozo_crypto::sha256;
        use persica_testkit::cert::mint_p256_certificate;

        use crate::config::Config;

        fn hex_fingerprint(der: &[u8]) -> String {
            let digest = sha256(der);
            let mut hex = String::with_capacity(64);
            for byte in digest {
                let _ = write!(hex, "{byte:02x}");
            }
            hex
        }

        let dir = std::env::temp_dir().join(format!(
            "persica-tls-concurrent-reload-{}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("temp dir created");

        let (cert_a, key_a) = mint_p256_certificate("2026-01-01T00:00:00Z", "2028-01-01T00:00:00Z")
            .expect("cert A mints");
        let (cert_b, key_b) = mint_p256_certificate("2026-01-01T00:00:00Z", "2029-06-01T00:00:00Z")
            .expect("cert B mints");

        let cert_a_path = dir.join("cert-a.pem");
        let key_a_path = dir.join("key-a.pem");
        let cert_b_path = dir.join("cert-b.pem");
        let key_b_path = dir.join("key-b.pem");
        fs::write(&cert_a_path, &cert_a).expect("write cert A");
        fs::write(&key_a_path, &key_a).expect("write key A");
        fs::set_permissions(&key_a_path, fs::Permissions::from_mode(0o600)).expect("chmod key A");
        fs::write(&cert_b_path, &cert_b).expect("write cert B");
        fs::write(&key_b_path, &key_b).expect("write key B");
        fs::set_permissions(&key_b_path, fs::Permissions::from_mode(0o600)).expect("chmod key B");

        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let make_tls_cfg = |cert: &Path, key: &Path| {
            let doc = format!(
                r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8080"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{root}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{cert}"
key = "{key}"
accept_fixture_key = false
"#,
                cert = cert.display(),
                key = key.display(),
            );
            Config::parse(Path::new("concurrent.toml"), &doc)
                .expect("config parses")
                .tls()
                .clone()
        };

        let cfg_a = make_tls_cfg(&cert_a_path, &key_a_path);
        let cfg_b = make_tls_cfg(&cert_b_path, &key_b_path);
        let now = Timestamp::from_millis(1_795_737_600_000);

        let tls = Tls::load_at(&cfg_a, now).expect("initial cert A loads");
        let fp_a = tls
            .metadata()
            .expect("active cert")
            .fingerprint_sha256()
            .to_owned();
        let meta_b = tls.reload_at(&cfg_b, now).expect("cert B loads");
        let fp_b = meta_b.fingerprint_sha256().to_owned();
        assert_ne!(fp_a, fp_b);

        let barrier = Arc::new(Barrier::new(4));
        let mut handles = Vec::new();

        for cfg in [cfg_a, cfg_b] {
            let tls = tls.clone();
            let barrier = Arc::clone(&barrier);
            handles.push(thread::spawn(move || {
                barrier.wait();
                for _ in 0..20 {
                    let meta = tls
                        .reload_at(&cfg, now)
                        .expect("concurrent reload succeeds");
                    assert!(!meta.fingerprint_sha256().is_empty());
                }
            }));
        }

        for _ in 0..2 {
            let tls = tls.clone();
            let barrier = Arc::clone(&barrier);
            let fp_a = fp_a.clone();
            let fp_b = fp_b.clone();
            handles.push(thread::spawn(move || {
                barrier.wait();
                for _ in 0..100 {
                    let guard = tls.state.read().unwrap_or_else(PoisonError::into_inner);
                    let TlsState::Active(snapshot) = &*guard else {
                        panic!("expected active TLS snapshot");
                    };
                    let leaf_fp = hex_fingerprint(snapshot.certified.cert[0].as_ref());
                    assert_eq!(
                        leaf_fp,
                        snapshot.metadata.fingerprint_sha256(),
                        "served certificate and metadata must never desynchronize"
                    );
                    assert!(leaf_fp == fp_a || leaf_fp == fp_b);
                }
            }));
        }

        for handle in handles {
            handle.join().expect("thread completes without panic");
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
