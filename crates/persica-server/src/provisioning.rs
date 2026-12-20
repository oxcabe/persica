//! Offline local artifact, key, password-verifier, and deployment scaffolding
//! generators (`init`, `keygen`, and `hash-password`).
//!
//! All operations in this module run purely locally against the filesystem and
//! operating system entropy source. They never connect to PostgreSQL, never
//! bind sockets, and never bypass `/admin/v1/*` audit controls for live store
//! mutations.
//!
//! # Security invariant
//!
//! Every generated private key, DPoP nonce secret, and verifier file is written
//! atomically at mode `0600` (`O_CREAT | O_EXCL`), refusing to overwrite
//! existing files. Plaintext passwords are read from standard input into a
//! zeroizing buffer and never accepted as command-line arguments. Generated
//! tokens are printed once on standard output and stored on disk exclusively
//! as canonical `sha256$<base64url>` verifiers.

use core::fmt;
use core::net::SocketAddr;
use std::error::Error;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo::{
    AdminTokenHash, Algorithm, ClientSecretHash, CredentialVerifier, DPOP_NONCE_KEY_BYTES,
    DpopNonceKey, Issuer, KeyId, PublicKey, PublicKeySet,
};
use carozo_crypto::{
    Argon2Params, Ed25519SigningKey, Es256SigningKey, Es384SigningKey, MAX_PASSWORD_BYTES,
    MlDsaSigningKey, MlDsaVariant, PemDocument, SALT_FLOOR, hash_password_with_params,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::secret_file::{
    SecretFileError, ensure_parent_dir, ensure_private_dir, write_public_file_exclusive,
    write_secret_file_exclusive,
};

/// Number of random bytes used for minted administrative bearer tokens and
/// confidential client secrets (256 bits).
pub const TOKEN_SECRET_BYTES: usize = 32;

/// Default public listening socket written by `persica init`.
pub const DEFAULT_INIT_LISTEN: &str = "127.0.0.1:8080";

/// Default isolated administrative listening socket written by `persica init`.
pub const DEFAULT_INIT_ADMIN_LISTEN: &str = "127.0.0.1:8443";

/// Storage backend template chosen by `persica init`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitStoreMode {
    /// In-memory adapters (`[store]` omitted).
    Memory,
    /// PostgreSQL persistence (`[store] url_env = "PERSICA_DATABASE_URL"`).
    Postgres,
}

impl InitStoreMode {
    /// Parses a CLI store mode token.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "memory" => Some(Self::Memory),
            "postgres" => Some(Self::Postgres),
            _ => None,
        }
    }

    /// Returns the canonical lowercase CLI token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Memory => "memory",
            Self::Postgres => "postgres",
        }
    }
}

/// TLS configuration mode template chosen by `persica init`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitTlsMode {
    /// Embedded local Root CA and auto-renewing short-lived leaf (`tls.mode = "internal"`).
    Internal,
    /// Built-in pure-Rust ACME `TLS-ALPN-01` (`tls.mode = "acme"`).
    Acme,
    /// Operator-managed PEM files (`tls.certificate` and `tls.key`).
    Files,
}

impl InitTlsMode {
    /// Parses a CLI TLS mode token.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "internal" => Some(Self::Internal),
            "acme" => Some(Self::Acme),
            "files" => Some(Self::Files),
            _ => None,
        }
    }

    /// Returns the canonical lowercase CLI token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Internal => "internal",
            Self::Acme => "acme",
            Self::Files => "files",
        }
    }
}

/// Signing key algorithm accepted by `persica init` and `persica keygen`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// ECDSA P-256 (`ES256`).
    Es256,
    /// ECDSA P-384 (`ES384`).
    Es384,
    /// RFC 9864 `Ed25519`.
    Ed25519,
    /// FIPS 204 / RFC 9964 `ML-DSA-44`.
    MlDsa44,
    /// FIPS 204 / RFC 9964 `ML-DSA-65`.
    MlDsa65,
    /// FIPS 204 / RFC 9964 `ML-DSA-87`.
    MlDsa87,
}

impl KeyAlgorithm {
    /// Parses a CLI key algorithm name (lowercase or canonical JOSE spelling).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "es256" | "ES256" => Some(Self::Es256),
            "es384" | "ES384" => Some(Self::Es384),
            "ed25519" | "Ed25519" => Some(Self::Ed25519),
            "mldsa44" | "ml-dsa-44" | "ML-DSA-44" => Some(Self::MlDsa44),
            "mldsa65" | "ml-dsa-65" | "ML-DSA-65" => Some(Self::MlDsa65),
            "mldsa87" | "ml-dsa-87" | "ML-DSA-87" => Some(Self::MlDsa87),
            _ => None,
        }
    }

    /// Returns the lowercase prefix used for default key identifiers.
    #[must_use]
    pub const fn kid_prefix(self) -> &'static str {
        match self {
            Self::Es256 => "es256",
            Self::Es384 => "es384",
            Self::Ed25519 => "ed25519",
            Self::MlDsa44 => "mldsa44",
            Self::MlDsa65 => "mldsa65",
            Self::MlDsa87 => "mldsa87",
        }
    }

    /// Returns the canonical JOSE algorithm identifier.
    #[must_use]
    pub const fn jose_name(self) -> &'static str {
        self.to_core().name()
    }

    /// Converts to the core closed [`Algorithm`] enum.
    #[must_use]
    pub const fn to_core(self) -> Algorithm {
        match self {
            Self::Es256 => Algorithm::Es256,
            Self::Es384 => Algorithm::Es384,
            Self::Ed25519 => Algorithm::Ed25519,
            Self::MlDsa44 => Algorithm::MlDsa44,
            Self::MlDsa65 => Algorithm::MlDsa65,
            Self::MlDsa87 => Algorithm::MlDsa87,
        }
    }
}

/// Artifact kind accepted by `persica keygen`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeygenKind {
    /// PKCS#8 asymmetric signing key (`P-256`, `P-384`, `Ed25519`, or `ML-DSA`).
    Signing,
    /// 32-byte base64url HMAC key for `[dpop].nonce_secret`.
    Dpop,
    /// 256-bit bearer or confidential client secret with `sha256$` verifier.
    Token,
}

impl KeygenKind {
    /// Parses a CLI `--kind` argument.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "signing" => Some(Self::Signing),
            "dpop" => Some(Self::Dpop),
            "token" => Some(Self::Token),
            _ => None,
        }
    }
}

/// Validated arguments for `persica init`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitOptions {
    /// Target directory that receives `persica.toml`, `keys/`, and `secrets/`.
    pub dir: PathBuf,
    /// Root `https://` issuer identifier.
    pub issuer: Issuer,
    /// Public listener socket address.
    pub listen: SocketAddr,
    /// Store template (`memory` or `postgres`).
    pub store: InitStoreMode,
    /// TLS mode template.
    pub tls: InitTlsMode,
    /// Active signing key algorithm.
    pub key_alg: KeyAlgorithm,
    /// When true, exit cleanly without modifying files if `persica.toml` already exists.
    pub if_missing: bool,
}

/// Validated arguments for `persica keygen`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeygenOptions {
    /// Artifact kind to generate.
    pub kind: KeygenKind,
    /// Signing algorithm (only for `KeygenKind::Signing`).
    pub algorithm: KeyAlgorithm,
    /// Optional explicit `kid` (only for `KeygenKind::Signing`).
    pub kid: Option<KeyId>,
    /// Output path for the generated mode-`0600` secret or verifier file.
    pub out: PathBuf,
}

/// Validated arguments for `persica hash-password`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HashPasswordOptions {
    /// Validated Argon2id cost parameters.
    pub params: Argon2Params,
    /// Optional mode-`0600` output file; prints to standard output when `None`.
    pub out: Option<PathBuf>,
}

/// Failure returned by offline provisioning commands.
///
/// # Security invariant
///
/// Error messages never render plaintext passwords, private key bytes, or raw
/// bearer tokens.
#[derive(Debug)]
pub enum ProvisionError {
    /// Operating system entropy failed.
    Entropy,
    /// Cryptographic key encoding or password hashing failed.
    Crypto(&'static str),
    /// Secret or public file creation failed.
    File(SecretFileError),
    /// Reading standard input failed.
    Stdin(io::Error),
    /// Submitted password was empty or exceeded [`MAX_PASSWORD_BYTES`].
    InvalidPassword(&'static str),
}

impl fmt::Display for ProvisionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProvisionError::Entropy => {
                write!(formatter, "operating system entropy generation failed")
            }
            ProvisionError::Crypto(message) => write!(formatter, "{message}"),
            ProvisionError::File(error) => write!(formatter, "{error}"),
            ProvisionError::Stdin(source) => {
                write!(
                    formatter,
                    "cannot read password from standard input: {source}"
                )
            }
            ProvisionError::InvalidPassword(message) => write!(formatter, "{message}"),
        }
    }
}

impl Error for ProvisionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            ProvisionError::File(error) => Some(error),
            ProvisionError::Stdin(source) => Some(source),
            _ => None,
        }
    }
}

impl From<SecretFileError> for ProvisionError {
    fn from(error: SecretFileError) -> Self {
        Self::File(error)
    }
}

/// Generated signing key material before writing to disk.
struct GeneratedSigningKey {
    pem: PemDocument,
    public_key: PublicKey,
    thumbprint: String,
}

/// Executes `persica init` and returns a structured JSON summary.
///
/// # Security invariant
///
/// Creates `<dir>/keys` and `<dir>/secrets` at mode `0700`, writes every
/// private key and verifier at mode `0600` using `O_CREAT | O_EXCL` so existing
/// files are never clobbered, never sets any `accept_fixture_*` waiver, and
/// emits the one-time raw administrative token only in the returned JSON value.
///
/// # Errors
///
/// Returns [`ProvisionError`] when directory creation fails, any target file
/// already exists, entropy fails, or key encoding fails.
pub fn run_init(options: &InitOptions) -> Result<Value, ProvisionError> {
    let config_path = options.dir.join("persica.toml");
    if options.if_missing && config_path.exists() {
        return Ok(json!({
            "status": "already_initialized",
            "config": config_path.display().to_string(),
        }));
    }
    let keys_dir = options.dir.join("keys");
    let secrets_dir = options.dir.join("secrets");
    ensure_private_dir(&options.dir)?;
    ensure_private_dir(&keys_dir)?;
    ensure_private_dir(&secrets_dir)?;

    let generated_key = generate_signing_key(options.key_alg, None)?;
    let kid = generated_key.public_key.key_id().as_str().to_owned();
    let key_path = keys_dir.join(format!("{kid}.pem"));
    let dpop_path = secrets_dir.join("dpop-nonce.key");
    let admin_verifier_path = secrets_dir.join("admin-token.sha256");

    // Pre-generate all secret material before touching target files so a
    // failure leaves no partial deployment directory behind.
    let dpop_encoded = generate_dpop_key_string()?;
    let (raw_admin_token, admin_verifier) = generate_token_and_verifier()?;

    let acme_key_path = secrets_dir.join("acme-storage.key");
    let acme_storage_key =
        if options.tls == InitTlsMode::Acme && options.store == InitStoreMode::Postgres {
            Some(generate_dpop_key_string()?)
        } else {
            None
        };

    let config_text = render_init_config(
        options,
        &keys_dir,
        &kid,
        &dpop_path,
        &admin_verifier_path,
        &acme_key_path,
    );

    let dpop_line = Zeroizing::new(format!("{}\n", dpop_encoded.as_str()));
    let admin_line = Zeroizing::new(format!("{}\n", admin_verifier.as_str()));
    write_secret_file_exclusive(&key_path, generated_key.pem.as_str().as_bytes())?;
    write_secret_file_exclusive(&dpop_path, dpop_line.as_bytes())?;
    write_secret_file_exclusive(&admin_verifier_path, admin_line.as_bytes())?;
    if let Some(acme_key) = acme_storage_key {
        let acme_line = Zeroizing::new(format!("{}\n", acme_key.as_str()));
        write_secret_file_exclusive(&acme_key_path, acme_line.as_bytes())?;
    }
    write_public_file_exclusive(&config_path, config_text.as_bytes())?;

    let mut summary = json!({
        "config": config_path.display().to_string(),
        "issuer": options.issuer.as_str(),
        "listen": options.listen.to_string(),
        "store": options.store.as_str(),
        "tls": options.tls.as_str(),
        "signing_key": {
            "kid": kid,
            "alg": options.key_alg.jose_name(),
            "path": key_path.display().to_string(),
            "thumbprint": generated_key.thumbprint,
        },
        "dpop_nonce_secret": dpop_path.display().to_string(),
        "admin": {
            "listen": DEFAULT_INIT_ADMIN_LISTEN,
            "token_verifier": admin_verifier_path.display().to_string(),
            "token": raw_admin_token.as_str(),
        },
    });
    match options.tls {
        InitTlsMode::Internal => {
            summary["next_step"] = json!(format!(
                "Start the server with `persica serve --config {}`; trust {} with `curl --cacert`.",
                config_path.display(),
                options.dir.join("tls").join("ca-cert.pem").display(),
            ));
        }
        InitTlsMode::Acme => {
            summary["next_step"] = json!(format!(
                "Verify directory_url and accept_terms_of_service in {} and ensure port 443 reaches server.listen for TLS-ALPN-01 before running serve.",
                config_path.display(),
            ));
        }
        InitTlsMode::Files => {
            summary["next_step"] = json!(
                "Place your TLS 1.3 certificate chain at tls/cert.pem and mode-0600 private key at tls/key.pem before running serve."
            );
        }
    }
    Ok(summary)
}

/// Executes `persica keygen` and returns a structured JSON summary.
///
/// # Security invariant
///
/// Writes every generated secret or verifier to `options.out` at mode `0600`
/// using `O_CREAT | O_EXCL`. For `KeygenKind::Dpop`, never prints key bytes to
/// standard output. For `KeygenKind::Signing`, prints only public metadata and
/// JWK coordinates. For `KeygenKind::Token`, writes only the `sha256$` verifier
/// to disk and returns the one-time raw token once in JSON.
///
/// # Errors
///
/// Returns [`ProvisionError`] when the output file already exists, entropy
/// fails, key encoding fails, or filesystem writes fail.
pub fn run_keygen(options: &KeygenOptions) -> Result<Value, ProvisionError> {
    ensure_parent_dir(&options.out)?;
    match options.kind {
        KeygenKind::Signing => {
            let generated = generate_signing_key(options.algorithm, options.kid.clone())?;
            write_secret_file_exclusive(&options.out, generated.pem.as_str().as_bytes())?;
            let kid = generated.public_key.key_id().as_str().to_owned();
            let jwks_json = PublicKeySet::single(generated.public_key).to_jwks_json();
            let jwks: Value = serde_json::from_str(&jwks_json)
                .map_err(|_| ProvisionError::Crypto("failed to parse rendered public JWKS"))?;
            let jwk = jwks["keys"][0].clone();
            Ok(json!({
                "kind": "signing",
                "alg": options.algorithm.jose_name(),
                "kid": kid,
                "thumbprint": generated.thumbprint,
                "out": options.out.display().to_string(),
                "jwk": jwk,
            }))
        }
        KeygenKind::Dpop => {
            let encoded = generate_dpop_key_string()?;
            let line = Zeroizing::new(format!("{}\n", encoded.as_str()));
            write_secret_file_exclusive(&options.out, line.as_bytes())?;
            Ok(json!({
                "kind": "dpop",
                "out": options.out.display().to_string(),
            }))
        }
        KeygenKind::Token => {
            let (raw_token, verifier) = generate_token_and_verifier()?;
            let line = Zeroizing::new(format!("{}\n", verifier.as_str()));
            write_secret_file_exclusive(&options.out, line.as_bytes())?;
            Ok(json!({
                "kind": "token",
                "verifier_format": "sha256",
                "out": options.out.display().to_string(),
                "token": raw_token.as_str(),
            }))
        }
    }
}

/// Executes `persica hash-password` reading the secret from `input`.
///
/// Trims a single trailing LF or CRLF newline, enforces [`MAX_PASSWORD_BYTES`]
/// and non-emptiness, hashes with a fresh 16-byte OS salt at `options.params`,
/// and validates the resulting PHC string through [`CredentialVerifier::parse`].
///
/// # Security invariant
///
/// Copies password bytes into a [`Zeroizing`] buffer immediately and never
/// echoes the plaintext password in return values or errors. When `options.out`
/// is set, writes the verifier atomically at mode `0600` (`O_CREAT | O_EXCL`).
///
/// # Errors
///
/// Returns [`ProvisionError`] when reading fails, the password is empty or
/// exceeds [`MAX_PASSWORD_BYTES`], entropy fails, hashing fails, or file output
/// fails.
pub fn run_hash_password<R: io::Read>(
    options: &HashPasswordOptions,
    input: R,
) -> Result<String, ProvisionError> {
    let mut raw = Zeroizing::new(Vec::new());
    let mut limited = input.take((MAX_PASSWORD_BYTES + 3) as u64);
    limited
        .read_to_end(&mut raw)
        .map_err(ProvisionError::Stdin)?;
    if raw.ends_with(b"\n") {
        raw.pop();
        if raw.ends_with(b"\r") {
            raw.pop();
        }
    }
    if raw.is_empty() {
        return Err(ProvisionError::InvalidPassword(
            "password read from standard input must not be empty",
        ));
    }
    if raw.len() > MAX_PASSWORD_BYTES {
        return Err(ProvisionError::InvalidPassword(
            "password exceeds the maximum permitted length of 512 bytes",
        ));
    }
    let mut salt = Zeroizing::new([0_u8; SALT_FLOOR]);
    getrandom::fill(&mut *salt).map_err(|_| ProvisionError::Entropy)?;
    let phc = hash_password_with_params(&raw, &*salt, options.params)
        .map_err(|_| ProvisionError::Crypto("Argon2id password hashing failed"))?;
    CredentialVerifier::parse(&phc)
        .map_err(|_| ProvisionError::Crypto("minted Argon2id verifier failed core validation"))?;

    if let Some(out_path) = options.out.as_ref() {
        ensure_parent_dir(out_path)?;
        let line = Zeroizing::new(format!("{phc}\n"));
        write_secret_file_exclusive(out_path, line.as_bytes())?;
    }
    Ok(phc)
}

/// Generates one asymmetric signing key from OS entropy and derives its core
/// [`PublicKey`] and RFC 7638/9964 thumbprint.
fn generate_signing_key(
    algorithm: KeyAlgorithm,
    explicit_kid: Option<KeyId>,
) -> Result<GeneratedSigningKey, ProvisionError> {
    match algorithm {
        KeyAlgorithm::Es256 => {
            let signing = generate_p256_key()?;
            let public = signing.public_key();
            let thumbprint = public.thumbprint();
            let kid = resolve_kid(algorithm, explicit_kid, &thumbprint)?;
            let (x, y) = public.coordinates();
            let core_public = PublicKey::es256(kid, x, y)
                .map_err(|_| ProvisionError::Crypto("generated P-256 public key is invalid"))?;
            let pem = signing
                .to_pkcs8_pem()
                .map_err(|_| ProvisionError::Crypto("failed to encode P-256 PKCS#8 PEM"))?;
            Ok(GeneratedSigningKey {
                pem,
                public_key: core_public,
                thumbprint,
            })
        }
        KeyAlgorithm::Es384 => {
            let signing = generate_p384_key()?;
            let public = signing.public_key();
            let thumbprint = public.thumbprint();
            let kid = resolve_kid(algorithm, explicit_kid, &thumbprint)?;
            let (x, y) = public.coordinates();
            let core_public = PublicKey::es384(kid, x, y)
                .map_err(|_| ProvisionError::Crypto("generated P-384 public key is invalid"))?;
            let pem = signing
                .to_pkcs8_pem()
                .map_err(|_| ProvisionError::Crypto("failed to encode P-384 PKCS#8 PEM"))?;
            Ok(GeneratedSigningKey {
                pem,
                public_key: core_public,
                thumbprint,
            })
        }
        KeyAlgorithm::Ed25519 => {
            let mut seed = Zeroizing::new([0_u8; 32]);
            getrandom::fill(&mut *seed).map_err(|_| ProvisionError::Entropy)?;
            let signing = Ed25519SigningKey::from_seed(*seed);
            let public = signing.public_key();
            let thumbprint = public.thumbprint();
            let kid = resolve_kid(algorithm, explicit_kid, &thumbprint)?;
            let core_public = PublicKey::ed25519(kid, public.as_bytes())
                .map_err(|_| ProvisionError::Crypto("generated Ed25519 public key is invalid"))?;
            let pem = signing
                .to_pkcs8_pem()
                .map_err(|_| ProvisionError::Crypto("failed to encode Ed25519 PKCS#8 PEM"))?;
            Ok(GeneratedSigningKey {
                pem,
                public_key: core_public,
                thumbprint,
            })
        }
        KeyAlgorithm::MlDsa44 | KeyAlgorithm::MlDsa65 | KeyAlgorithm::MlDsa87 => {
            let variant = match algorithm {
                KeyAlgorithm::MlDsa44 => MlDsaVariant::MlDsa44,
                KeyAlgorithm::MlDsa65 => MlDsaVariant::MlDsa65,
                KeyAlgorithm::MlDsa87 => MlDsaVariant::MlDsa87,
                _ => unreachable!("matched only ML-DSA variants"),
            };
            let mut seed = Zeroizing::new([0_u8; 32]);
            getrandom::fill(&mut *seed).map_err(|_| ProvisionError::Entropy)?;
            let signing = MlDsaSigningKey::from_seed(variant, *seed);
            let public = signing.public_key();
            let thumbprint = public.thumbprint();
            let kid = resolve_kid(algorithm, explicit_kid, &thumbprint)?;
            let core_public = PublicKey::ml_dsa(kid, algorithm.to_core(), public.as_bytes())
                .map_err(|_| ProvisionError::Crypto("generated ML-DSA public key is invalid"))?;
            let pem = signing
                .to_pkcs8_pem()
                .map_err(|_| ProvisionError::Crypto("failed to encode ML-DSA PKCS#8 PEM"))?;
            Ok(GeneratedSigningKey {
                pem,
                public_key: core_public,
                thumbprint,
            })
        }
    }
}

fn generate_p256_key() -> Result<Es256SigningKey, ProvisionError> {
    loop {
        let mut scalar = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *scalar).map_err(|_| ProvisionError::Entropy)?;
        if let Ok(key) = Es256SigningKey::from_scalar(*scalar) {
            return Ok(key);
        }
    }
}

fn generate_p384_key() -> Result<Es384SigningKey, ProvisionError> {
    loop {
        let mut scalar = Zeroizing::new([0_u8; 48]);
        getrandom::fill(&mut *scalar).map_err(|_| ProvisionError::Entropy)?;
        if let Ok(key) = Es384SigningKey::from_scalar(*scalar) {
            return Ok(key);
        }
    }
}

fn resolve_kid(
    algorithm: KeyAlgorithm,
    explicit: Option<KeyId>,
    thumbprint: &str,
) -> Result<KeyId, ProvisionError> {
    if let Some(kid) = explicit {
        return Ok(kid);
    }
    let short: String = thumbprint.chars().take(8).collect();
    KeyId::parse(&format!("{}-{short}", algorithm.kid_prefix()))
        .map_err(|_| ProvisionError::Crypto("failed to derive default key identifier"))
}

fn generate_dpop_key_string() -> Result<Zeroizing<String>, ProvisionError> {
    let mut raw = Zeroizing::new([0_u8; DPOP_NONCE_KEY_BYTES]);
    getrandom::fill(&mut *raw).map_err(|_| ProvisionError::Entropy)?;
    let encoded = Zeroizing::new(URL_SAFE_NO_PAD.encode(*raw));
    DpopNonceKey::parse_base64url(&encoded)
        .map_err(|_| ProvisionError::Crypto("minted DPoP nonce key failed core validation"))?;
    Ok(encoded)
}

fn generate_token_and_verifier() -> Result<(Zeroizing<String>, Zeroizing<String>), ProvisionError> {
    let mut raw = Zeroizing::new([0_u8; TOKEN_SECRET_BYTES]);
    getrandom::fill(&mut *raw).map_err(|_| ProvisionError::Entropy)?;
    let token = Zeroizing::new(URL_SAFE_NO_PAD.encode(*raw));
    let verifier = AdminTokenHash::from_token_bytes(token.as_bytes()).encode_verifier();
    AdminTokenHash::parse_verifier(&verifier)
        .map_err(|_| ProvisionError::Crypto("minted admin token verifier failed validation"))?;
    ClientSecretHash::parse_verifier(&verifier)
        .map_err(|_| ProvisionError::Crypto("minted client secret verifier failed validation"))?;
    Ok((token, verifier))
}

fn render_init_config(
    options: &InitOptions,
    keys_dir: &Path,
    kid: &str,
    dpop_path: &Path,
    admin_verifier_path: &Path,
    acme_key_path: &Path,
) -> String {
    let tls_dir = options.dir.join("tls");
    let store_block = match options.store {
        InitStoreMode::Memory => String::new(),
        InitStoreMode::Postgres => String::from("\n[store]\nurl_env = \"PERSICA_DATABASE_URL\"\n"),
    };
    let tls_block = match options.tls {
        InitTlsMode::Internal => format!(
            "[tls]\nmode = \"internal\"\nstorage_dir = {}\n",
            toml_quote(&tls_dir),
        ),
        InitTlsMode::Acme => match options.store {
            InitStoreMode::Memory => format!(
                "[tls]\nmode = \"acme\"\ndirectory_url = \"https://acme-v02.api.letsencrypt.org/directory\"\naccept_terms_of_service = true\nstorage_dir = {}\n",
                toml_quote(&tls_dir),
            ),
            InitStoreMode::Postgres => format!(
                "[tls]\nmode = \"acme\"\ndirectory_url = \"https://acme-v02.api.letsencrypt.org/directory\"\naccept_terms_of_service = true\nstorage_key_file = {}\n",
                toml_quote(acme_key_path),
            ),
        },
        InitTlsMode::Files => format!(
            "[tls]\ncertificate = {}\nkey = {}\n",
            toml_quote(&tls_dir.join("cert.pem")),
            toml_quote(&tls_dir.join("key.pem")),
        ),
    };
    format!(
        "[server]\n\
         listen = {}\n\
         issuer = {}\n\
         \n\
         [policy]\n\
         access_token_lifetime_seconds = 300\n\
         refresh_token_lifetime_seconds = 86400\n\
         authorization_code_lifetime_seconds = 60\n\
         id_token_lifetime_seconds = 300\n\
         \n\
         [dpop]\n\
         nonce_secret = {}\n\
         \n\
         [keys]\n\
         directory = {}\n\
         active = {}\n\
         \n\
         {tls_block}\
         \n\
         [admin]\n\
         listen = \"{DEFAULT_INIT_ADMIN_LISTEN}\"\n\
         token_verifier = {}\n\
         {store_block}",
        toml_quote_str(&options.listen.to_string()),
        toml_quote_str(options.issuer.as_str()),
        toml_quote(dpop_path),
        toml_quote(keys_dir),
        toml_quote_str(kid),
        toml_quote(admin_verifier_path),
    )
}

fn toml_quote(path: &Path) -> String {
    toml_quote_str(&path.to_string_lossy())
}

fn toml_quote_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::io::Cursor;
    use std::os::unix::fs::PermissionsExt as _;

    use carozo_crypto::{PasswordVerdict, verify_password};

    use super::*;
    use crate::admin_auth;
    use crate::config::Config;
    use crate::dpop;
    use crate::keys::FileKeys;

    fn temp_dir(name: &str) -> PathBuf {
        let mut rnd = [0_u8; 8];
        getrandom::fill(&mut rnd).expect("entropy");
        std::env::temp_dir().join(format!(
            "iam-provisioning-{name}-{}",
            URL_SAFE_NO_PAD.encode(rnd)
        ))
    }

    #[test]
    fn keygen_signing_generates_loadable_keys_across_all_algorithms() {
        let dir = temp_dir("signing");
        fs::create_dir_all(&dir).expect("create dir");
        for alg in [
            KeyAlgorithm::Es256,
            KeyAlgorithm::Es384,
            KeyAlgorithm::Ed25519,
            KeyAlgorithm::MlDsa44,
            KeyAlgorithm::MlDsa65,
            KeyAlgorithm::MlDsa87,
        ] {
            let kid = KeyId::parse(&format!("test-{}", alg.kid_prefix())).expect("valid kid");
            let out = dir.join(format!("{}.pem", kid.as_str()));
            let report = run_keygen(&KeygenOptions {
                kind: KeygenKind::Signing,
                algorithm: alg,
                kid: Some(kid.clone()),
                out: out.clone(),
            })
            .expect("keygen succeeds");
            assert_eq!(report["alg"], alg.jose_name());
            assert_eq!(report["kid"], kid.as_str());
            assert_eq!(
                fs::metadata(&out).expect("meta").permissions().mode() & 0o777,
                0o600
            );
            assert!(report["jwk"]["kid"].as_str() == Some(kid.as_str()));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keygen_dpop_and_token_produce_valid_mode_0600_verifiers() {
        let dir = temp_dir("secrets");
        fs::create_dir_all(&dir).expect("create dir");

        let dpop_path = dir.join("dpop.key");
        let dpop_report = run_keygen(&KeygenOptions {
            kind: KeygenKind::Dpop,
            algorithm: KeyAlgorithm::Es256,
            kid: None,
            out: dpop_path.clone(),
        })
        .expect("dpop keygen");
        assert!(dpop_report.get("token").is_none());
        let dpop_key = dpop::read_nonce_key(&dpop_path, false).expect("server loads dpop key");
        let _ = dpop_key;

        let token_path = dir.join("admin.sha256");
        let token_report = run_keygen(&KeygenOptions {
            kind: KeygenKind::Token,
            algorithm: KeyAlgorithm::Es256,
            kid: None,
            out: token_path.clone(),
        })
        .expect("token keygen");
        let raw_token = token_report["token"].as_str().expect("raw token returned");
        let verifier_text = fs::read_to_string(&token_path).expect("read verifier");
        let hash = AdminTokenHash::parse_verifier(verifier_text.trim()).expect("valid hash");
        assert!(hash.matches(&carozo::Secret::new(raw_token.to_owned())));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hash_password_reads_stdin_validates_bounds_and_writes_mode_0600() {
        let dir = temp_dir("password");
        fs::create_dir_all(&dir).expect("create dir");
        let out = dir.join("alice.phc");

        let phc = run_hash_password(
            &HashPasswordOptions {
                params: Argon2Params::floor(),
                out: Some(out.clone()),
            },
            Cursor::new(b"correct-horse-battery-staple\n"),
        )
        .expect("hashes password");
        assert_eq!(
            verify_password(&phc, b"correct-horse-battery-staple"),
            PasswordVerdict::Matched
        );
        assert_eq!(
            fs::metadata(&out).expect("meta").permissions().mode() & 0o777,
            0o600
        );

        let err = run_hash_password(
            &HashPasswordOptions {
                params: Argon2Params::floor(),
                out: None,
            },
            Cursor::new(b"\n"),
        )
        .expect_err("empty password refused");
        assert!(err.to_string().contains("empty"));

        let oversized = vec![b'a'; MAX_PASSWORD_BYTES + 1];
        let err = run_hash_password(
            &HashPasswordOptions {
                params: Argon2Params::floor(),
                out: None,
            },
            Cursor::new(oversized),
        )
        .expect_err("oversized password refused");
        assert!(err.to_string().contains("512"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_scaffolds_parseable_non_fixture_deployment_and_refuses_overwrite() {
        let dir = temp_dir("init");
        let opts = InitOptions {
            dir: dir.clone(),
            issuer: Issuer::parse("https://auth.example").expect("issuer"),
            listen: "127.0.0.1:8080".parse().expect("socket"),
            store: InitStoreMode::Postgres,
            tls: InitTlsMode::Files,
            key_alg: KeyAlgorithm::MlDsa65,
            if_missing: false,
        };
        let summary = run_init(&opts).expect("init succeeds");
        let config_path = PathBuf::from(summary["config"].as_str().expect("config path"));
        let config = Config::load(&config_path).expect("generated TOML parses cleanly");
        assert_eq!(config.issuer().as_str(), "https://auth.example");
        assert!(!config.keys().accept_fixture_key());
        assert!(config.store().is_some());

        let loaded_keys = FileKeys::load(config.keys()).expect("generated signing key loads");
        assert_eq!(
            loaded_keys.active_signing_key().algorithm(),
            Algorithm::MlDsa65
        );
        let admin_cfg = config.admin().expect("admin configured");
        let admin_hash = admin_auth::load(admin_cfg).expect("generated admin verifier loads");
        let raw_token = summary["admin"]["token"].as_str().expect("raw admin token");
        assert!(admin_hash.matches(&carozo::Secret::new(raw_token.to_owned())));

        // Re-running init against the same directory refuses to clobber files.
        let second = run_init(&opts).expect_err("second init refuses overwrite");
        assert!(second.to_string().contains("refusing to overwrite"));

        // Re-running with `--if-missing` exits cleanly without touching keys.
        let mut idempotent = opts.clone();
        idempotent.if_missing = true;
        let skip = run_init(&idempotent).expect("if_missing succeeds");
        assert_eq!(skip["status"], "already_initialized");

        let _ = fs::remove_dir_all(&dir);
    }
}
