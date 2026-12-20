//! Declarative client-only administrative reconciler (`persica reconcile`).
//!
//! Reads a declarative TOML desired-state file and reconciles registered OAuth
//! 2.1 clients and principals idempotently against the isolated `/admin/v1/*`
//! HTTP/2 API over TLS 1.3. Performs zero database access, never reads
//! `[store]` credentials, and leaves every domain invariant and audit record
//! inside the running server.
//!
//! # Security invariant
//!
//! Connects exclusively to `https://` administrative origins over TLS 1.3 and
//! HTTP/2 (`h2`) using [`crate::tls::crypto_provider`] and either
//! `webpki-roots` or an explicit `--ca-bundle` PEM file. Every secret input
//! (`--admin-token-file`, client `secret_verifier`/`secret_verifier_file`, and
//! principal `verifier`/`verifier_file`) is loaded through [`PrivateFile`]
//! enforcing mode `0600` or `0400` with zero fixture waivers, held in
//! [`Zeroizing`] memory, and never printed to stdout, stderr, or error text.

use core::fmt;
use core::time::Duration;
use std::collections::HashSet;
use std::error::Error;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bytes::Bytes;
use carozo::{
    ClientId, MAX_CLIENT_JWKS_BYTES, MAX_EXTERNAL_JWKS_BYTES, MAX_LIST_LIMIT, PrincipalId,
    PrincipalName, TrustedIssuerId, UriError, parse_absolute_uri,
};
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HOST, USER_AGENT};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use crate::admin_control::{
    ClientDraft, DelegationPolicyDraft, IdJagTargetDraft, PrincipalPutDraft, SubjectMatchDraft,
    TrustedIssuerDraft,
};
use crate::admin_service::wire::{DelegationPolicyJson, SubjectMatchJson};
use crate::file_mode::{ModeRefusal, PrivateFile, ReadError};
use crate::http2_transport::{
    AbortOnDrop, BodyCollectError, CaBundleError, RootStorePolicy, TransportConfigError,
    build_h2_tls_connector, collect_bounded_body, verify_alpn_h2,
};
use crate::tls::crypto_provider;

/// Maximum permitted size of one declarative reconcile state TOML file (1 MiB).
const MAX_STATE_FILE_BYTES: usize = 1024 * 1024;

/// Maximum permitted size of one PEM CA certificate bundle file (1 MiB).
const MAX_CA_BUNDLE_BYTES: usize = 1024 * 1024;

/// Maximum permitted size of one administrative HTTP JSON response body (1 MiB).
const MAX_ADMIN_RESPONSE_BYTES: usize = 1024 * 1024;

/// Maximum paginated `GET /admin/v1/*` pages fetched during `--prune`.
const MAX_PRUNE_PAGES: usize = 1_000;

/// Per-request deadline for outbound administrative HTTPS exchanges (15 seconds).
const RECONCILE_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

/// User-Agent sent on outbound reconciler requests.
const RECONCILE_USER_AGENT: &str = concat!("persica-reconcile/", env!("CARGO_PKG_VERSION"));

/// Correction message printed when a secret file grants group or world access.
const MODE_CORRECTION: &str = "run chmod 600 or chmod 400 on the file";

/// Options accepted by `persica reconcile`.
///
/// # Security invariant
///
/// Holds only file paths, the target `https://` administrative base URL, and
/// the `--prune` flag; no raw token or password verifier ever appears on the
/// command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileOptions {
    /// Path to the declarative TOML desired-state document.
    pub file: PathBuf,
    /// Base `https://` URL of the isolated `[admin]` listener.
    pub admin_url: String,
    /// Path to the mode-`0600` or mode-`0400` file holding the raw Bearer token.
    pub admin_token_file: PathBuf,
    /// Optional PEM CA certificate bundle for verifying the admin TLS server.
    pub ca_bundle: Option<PathBuf>,
    /// Whether to delete clients and principals absent from `file`.
    pub prune: bool,
}

/// Structured JSON summary emitted by `persica reconcile` on exit `0`.
///
/// # Security invariant
///
/// Contains only integer counts and never echoes secret values, identifiers,
/// or file paths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileSummary {
    /// Number of trusted issuers newly created via `PUT /admin/v1/trusted-issuers/{id}`.
    #[serde(default)]
    pub trusted_issuers_created: usize,
    /// Number of existing trusted issuers updated via `PUT /admin/v1/trusted-issuers/{id}`.
    #[serde(default)]
    pub trusted_issuers_updated: usize,
    /// Number of unlisted trusted issuers deleted when `--prune` is enabled.
    #[serde(default)]
    pub trusted_issuers_deleted: usize,
    /// Number of OAuth clients newly created via `PUT /admin/v1/clients/{id}`.
    pub clients_created: usize,
    /// Number of existing OAuth clients updated via `PUT /admin/v1/clients/{id}`.
    pub clients_updated: usize,
    /// Number of unlisted OAuth clients deleted when `--prune` is enabled.
    pub clients_deleted: usize,
    /// Number of principals newly created via `PUT /admin/v1/principals/{sub}`.
    pub principals_created: usize,
    /// Number of existing principals updated via `PUT /admin/v1/principals/{sub}`.
    pub principals_updated: usize,
    /// Number of unlisted principals deleted when `--prune` is enabled.
    pub principals_deleted: usize,
}

/// Failure returned by [`run`].
///
/// # Security invariant
///
/// No variant stores raw Bearer tokens, client secret verifiers, or Argon2id
/// credential verifiers, so rendering this error to standard error never
/// discloses secret material.
#[derive(Debug)]
pub enum ReconcileError {
    /// Reading the state TOML file, JWKS file, or CA bundle failed.
    FileRead {
        /// Path that failed to load.
        path: PathBuf,
        /// Underlying IO error.
        source: io::Error,
    },
    /// A required secret file does not exist.
    SecretMissing {
        /// Human-readable role of the file.
        label: &'static str,
        /// Configured path.
        path: PathBuf,
    },
    /// A secret file could not be read or exceeded size bounds.
    SecretUnreadable {
        /// Human-readable role of the file.
        label: &'static str,
        /// Configured path.
        path: PathBuf,
        /// Underlying IO error.
        source: io::Error,
    },
    /// A secret file grants group or world permissions.
    SecretSharedMode {
        /// Human-readable role of the file.
        label: &'static str,
        /// Configured path.
        path: PathBuf,
        /// Observed octal permission bits.
        mode: u32,
    },
    /// The platform cannot report permissions for a secret file.
    SecretUncheckedMode {
        /// Human-readable role of the file.
        label: &'static str,
        /// Configured path.
        path: PathBuf,
    },
    /// A secret file is empty after trimming whitespace.
    SecretEmpty {
        /// Human-readable role of the file.
        label: &'static str,
        /// Configured path.
        path: PathBuf,
    },
    /// State TOML parsing or schema validation failed.
    InvalidState(String),
    /// `--admin-url` or `--ca-bundle` configuration is invalid.
    InvalidConfig(String),
    /// Outbound TLS 1.3 or HTTP/2 transport failure.
    Transport(String),
    /// The administrative API rejected a request or returned an unexpected status.
    Api {
        /// HTTP method and sanitized route path.
        operation: String,
        /// HTTP status code returned by the server.
        status: u16,
        /// Closed server error code when present in the JSON body.
        error_code: Option<String>,
    },
}

impl fmt::Display for ReconcileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReconcileError::FileRead { path, source } => {
                write!(formatter, "{}: cannot read file: {source}", path.display())
            }
            ReconcileError::SecretMissing { label, path } => {
                write!(
                    formatter,
                    "{}: the {label} file does not exist",
                    path.display()
                )
            }
            ReconcileError::SecretUnreadable {
                label,
                path,
                source,
            } => write!(
                formatter,
                "{}: cannot read the {label} file: {source}",
                path.display()
            ),
            ReconcileError::SecretSharedMode { label, path, mode } => write!(
                formatter,
                "{}: the {label} file is at mode {mode:04o}, which a second account can read; {MODE_CORRECTION}",
                path.display()
            ),
            ReconcileError::SecretUncheckedMode { label, path } => write!(
                formatter,
                "{}: the platform cannot report the mode of the {label} file; {MODE_CORRECTION}",
                path.display()
            ),
            ReconcileError::SecretEmpty { label, path } => {
                write!(formatter, "{}: the {label} file is empty", path.display())
            }
            ReconcileError::InvalidState(message) => {
                write!(formatter, "invalid reconcile state file: {message}")
            }
            ReconcileError::InvalidConfig(message) => write!(formatter, "{message}"),
            ReconcileError::Transport(message) => write!(formatter, "{message}"),
            ReconcileError::Api {
                operation,
                status,
                error_code,
            } => match error_code {
                Some(code) => write!(formatter, "{operation} failed with HTTP {status} ({code})"),
                None => write!(formatter, "{operation} failed with HTTP {status}"),
            },
        }
    }
}

impl Error for ReconcileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            ReconcileError::FileRead { source, .. }
            | ReconcileError::SecretUnreadable { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Top-level TOML schema for `persica reconcile --file <path>`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReconcileState {
    #[serde(default)]
    trusted_issuers: Vec<RawReconcileTrustedIssuer>,
    #[serde(default)]
    clients: Vec<RawReconcileClient>,
    #[serde(default)]
    principals: Vec<RawReconcilePrincipal>,
}

/// One `[[trusted_issuers]]` table in the declarative state TOML file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReconcileTrustedIssuer {
    id: String,
    issuer_url: String,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    static_jwks: Option<String>,
    #[serde(default)]
    static_jwks_file: Option<PathBuf>,
    allowed_algorithms: Vec<String>,
    #[serde(default)]
    accepted_audiences: Vec<String>,
    allowed_grants: Vec<String>,
    allowed_scopes: Vec<String>,
    subject_rules: Vec<SubjectMatchJson>,
    #[serde(default)]
    replay_policy: Option<String>,
    #[serde(default)]
    max_token_age_seconds: Option<u64>,
    #[serde(default)]
    enabled: Option<bool>,
}

/// One `[[clients]]` table in the declarative state TOML file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReconcileClient {
    identifier: String,
    client_type: String,
    #[serde(default)]
    redirect_uris: Option<Vec<String>>,
    #[serde(default)]
    post_logout_redirect_uris: Option<Vec<String>>,
    scopes: Vec<String>,
    audience: Vec<String>,
    #[serde(default)]
    access_token_lifetime_seconds: Option<u64>,
    #[serde(default)]
    secret_verifier_file: Option<PathBuf>,
    #[serde(default)]
    secret_verifier: Option<PathBuf>,
    #[serde(default)]
    jwks_file: Option<PathBuf>,
    #[serde(default)]
    tls_client_auth_subject_dn: Option<String>,
    #[serde(default)]
    tls_client_auth_san_dns: Option<String>,
    #[serde(default)]
    tls_client_auth_san_uri: Option<String>,
    #[serde(default)]
    tls_client_auth_san_ip: Option<String>,
    #[serde(default)]
    tls_client_auth_san_email: Option<String>,
    #[serde(default)]
    mtls_cert_thumbprints: Option<Vec<String>>,
    #[serde(default)]
    federated_issuer_id: Option<String>,
    #[serde(default)]
    federated_subject_match: Option<SubjectMatchJson>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    issue_refresh_tokens: Option<bool>,
    #[serde(default)]
    require_pushed_authorization_requests: bool,
    #[serde(default)]
    dpop_bound_access_tokens: bool,
    #[serde(default)]
    tls_client_certificate_bound_access_tokens: bool,
    #[serde(default)]
    introspect_audiences: Option<Vec<String>>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    expires_at_ms: Option<i64>,
    #[serde(default)]
    owner_contact: Option<String>,
    #[serde(default)]
    max_token_lifetime_seconds: Option<u64>,
    #[serde(default)]
    tokens_per_minute: Option<u32>,
    #[serde(default)]
    delegation_policy: Option<DelegationPolicyJson>,
    #[serde(default)]
    authorization_details_types: Vec<String>,
}

/// One `[[principals]]` table in the declarative state TOML file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReconcilePrincipal {
    subject: String,
    name: String,
    #[serde(default)]
    verifier_file: Option<PathBuf>,
    #[serde(default)]
    verifier: Option<PathBuf>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
}

/// Zeroizing string wrapper that serializes as a JSON string without exposing
/// secret bytes in `Debug` output.
struct SecretText(Zeroizing<String>);

impl Serialize for SecretText {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.0.as_str())
    }
}

/// Validated trusted issuer entry ready to be sent to
/// `PUT /admin/v1/trusted-issuers/{id}`.
struct PreparedTrustedIssuer {
    id: TrustedIssuerId,
    payload: TrustedIssuerPutPayload,
}

#[derive(Serialize)]
struct TrustedIssuerPutPayload {
    id: String,
    issuer_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    static_jwks: Option<Value>,
    allowed_algorithms: Vec<String>,
    accepted_audiences: Vec<String>,
    allowed_grants: Vec<String>,
    allowed_scopes: Vec<String>,
    subject_rules: Vec<SubjectMatchJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    replay_policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_token_age_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enabled: Option<bool>,
}

/// Validated client entry ready to be sent to `PUT /admin/v1/clients/{id}`.
struct PreparedClient {
    id: ClientId,
    payload: ClientPutPayload,
}

#[derive(Serialize)]
struct ClientPutPayload {
    identifier: String,
    client_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    redirect_uris: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    post_logout_redirect_uris: Option<Vec<String>>,
    scopes: Vec<String>,
    audience: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_token_lifetime_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_verifier: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_client_auth_subject_dn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_client_auth_san_dns: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_client_auth_san_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_client_auth_san_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_client_auth_san_email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mtls_cert_thumbprints: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    federated_issuer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    federated_subject_match: Option<SubjectMatchJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    grant_types: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issue_refresh_tokens: Option<bool>,
    require_pushed_authorization_requests: bool,
    dpop_bound_access_tokens: bool,
    tls_client_certificate_bound_access_tokens: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    introspect_audiences: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    owner_contact: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_token_lifetime_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tokens_per_minute: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delegation_policy: Option<DelegationPolicyJson>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    authorization_details_types: Vec<String>,
}

/// Validated principal entry ready to be sent to `PUT /admin/v1/principals/{sub}`.
struct PreparedPrincipal {
    subject: PrincipalId,
    payload: PrincipalPutPayload,
}

#[derive(Serialize)]
struct PrincipalPutPayload {
    subject: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    verifier: Option<SecretText>,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    email_verified: bool,
}

#[derive(Deserialize)]
struct TrustedIssuerListPage {
    trusted_issuers: Vec<TrustedIssuerIdOnly>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct TrustedIssuerIdOnly {
    id: String,
}

#[derive(Deserialize)]
struct ClientListPage {
    clients: Vec<ClientIdOnly>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct ClientIdOnly {
    identifier: String,
}

#[derive(Deserialize)]
struct PrincipalListPage {
    principals: Vec<PrincipalSubjectOnly>,
    #[serde(default)]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct PrincipalSubjectOnly {
    subject: String,
}

#[derive(Deserialize)]
struct ApiErrorBody {
    #[serde(default)]
    error: Option<String>,
}

/// Parsed canonical `https://` administrative base origin.
#[derive(Clone, Debug, PartialEq, Eq)]
struct AdminOrigin {
    host: String,
    port: u16,
    is_ipv6: bool,
}

impl AdminOrigin {
    /// Parses an `https://` base URL without userinfo, query, fragment, or
    /// non-root path.
    fn parse(raw: &str) -> Result<Self, ReconcileError> {
        if raw.len() > 2_048 {
            return Err(ReconcileError::InvalidConfig(
                "--admin-url exceeds 2048 bytes".to_owned(),
            ));
        }
        let parsed = parse_absolute_uri(raw).map_err(|error| {
            let message = match error {
                UriError::Empty | UriError::NotAbsolute => {
                    "--admin-url must use the https:// scheme"
                }
                UriError::ForbiddenByte => {
                    "--admin-url must not contain whitespace, query parameters, or fragments"
                }
                UriError::UserInfo => "--admin-url authority must not be empty or carry userinfo",
                UriError::EmptyHost | UriError::MalformedHost => {
                    "--admin-url contains an invalid host"
                }
                UriError::InvalidPort => "--admin-url contains an invalid port",
            };
            ReconcileError::InvalidConfig(message.to_owned())
        })?;
        if parsed.scheme() != "https" {
            return Err(ReconcileError::InvalidConfig(
                "--admin-url must use the https:// scheme".to_owned(),
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(ReconcileError::InvalidConfig(
                "--admin-url must not contain whitespace, query parameters, or fragments"
                    .to_owned(),
            ));
        }
        let path = parsed.path();
        if !path.is_empty() && path != "/" {
            return Err(ReconcileError::InvalidConfig(
                "--admin-url must not include a path segment".to_owned(),
            ));
        }
        let host = parsed.unbracketed_host().to_ascii_lowercase();
        let port = parsed.port().unwrap_or(443);
        let is_ipv6 = parsed.ipv6().is_some();
        let _ = ServerName::try_from(host.clone()).map_err(|_| {
            ReconcileError::InvalidConfig(
                "--admin-url host is not a valid TLS server name".to_owned(),
            )
        })?;
        Ok(Self {
            host,
            port,
            is_ipv6,
        })
    }

    fn authority(&self) -> String {
        if self.is_ipv6 {
            if self.port == 443 {
                format!("[{}]", self.host)
            } else {
                format!("[{}]:{}", self.host, self.port)
            }
        } else if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Validates `--admin-url` syntax during CLI argument parsing.
///
/// # Error Conditions
///
/// Returns an error description when `raw` is not a valid `https://` origin.
pub fn validate_admin_url(raw: &str) -> Result<(), String> {
    AdminOrigin::parse(raw)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Reusable TLS 1.3 + HTTP/2 client bound to one administrative origin.
struct AdminHttpClient {
    origin: AdminOrigin,
    connector: TlsConnector,
    bearer_header: Zeroizing<String>,
    connection: Option<(http2::SendRequest<Full<Bytes>>, AbortOnDrop)>,
}

impl AdminHttpClient {
    fn new(
        origin: AdminOrigin,
        ca_bundle: Option<&Path>,
        token: Zeroizing<String>,
    ) -> Result<Self, ReconcileError> {
        let connector =
            match ca_bundle {
                Some(path) => {
                    let roots = read_ca_bundle(path)?;
                    let mut cfg =
                        rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
                            .with_protocol_versions(&[&rustls::version::TLS13])
                            .map_err(|err| {
                                ReconcileError::Transport(format!("TLS client setup failed: {err}"))
                            })?
                            .with_root_certificates(roots)
                            .with_no_client_auth();
                    cfg.alpn_protocols = vec![b"h2".to_vec()];
                    TlsConnector::from(Arc::new(cfg))
                }
                None => build_h2_tls_connector(RootStorePolicy::BundleOrWebPki(None)).map_err(
                    |error| match error {
                        TransportConfigError::CaBundle(CaBundleError::Read { path, source }) => {
                            ReconcileError::FileRead { path, source }
                        }
                        TransportConfigError::CaBundle(err) => {
                            ReconcileError::InvalidConfig(err.display_with_label("--ca-bundle"))
                        }
                        TransportConfigError::Tls(err) => {
                            ReconcileError::Transport(format!("TLS client setup failed: {err}"))
                        }
                    },
                )?,
            };

        let bearer_header = Zeroizing::new(format!("Bearer {}", token.as_str()));
        if HeaderValue::from_str(bearer_header.as_str()).is_err() {
            return Err(ReconcileError::InvalidConfig(
                "administrative token contains forbidden HTTP header characters".to_owned(),
            ));
        }

        Ok(Self {
            origin,
            connector,
            bearer_header,
            connection: None,
        })
    }

    async fn connect(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<&mut http2::SendRequest<Full<Bytes>>, ReconcileError> {
        let needs_connect = match &self.connection {
            Some((sender, _)) => sender.is_closed(),
            None => true,
        };
        if needs_connect {
            self.connection = None;
            let tcp = tokio::time::timeout_at(
                deadline,
                TcpStream::connect((self.origin.host.as_str(), self.origin.port)),
            )
            .await
            .map_err(|_| {
                ReconcileError::Transport("TCP connect to admin API timed out".to_owned())
            })?
            .map_err(|e| {
                ReconcileError::Transport(format!("TCP connect to admin API failed: {e}"))
            })?;

            let server_name = ServerName::try_from(self.origin.host.clone()).map_err(|_| {
                ReconcileError::InvalidConfig("invalid admin TLS server name".to_owned())
            })?;
            let tls_stream =
                tokio::time::timeout_at(deadline, self.connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| {
                        ReconcileError::Transport(
                            "TLS handshake with admin API timed out".to_owned(),
                        )
                    })?
                    .map_err(|e| {
                        ReconcileError::Transport(format!(
                            "TLS handshake with admin API failed: {e}"
                        ))
                    })?;
            if !verify_alpn_h2(&tls_stream) {
                return Err(ReconcileError::Transport(
                    "admin API did not negotiate h2 ALPN".to_owned(),
                ));
            }

            let (sender, conn) = tokio::time::timeout_at(
                deadline,
                http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream)),
            )
            .await
            .map_err(|_| {
                ReconcileError::Transport("HTTP/2 handshake with admin API timed out".to_owned())
            })?
            .map_err(|e| {
                ReconcileError::Transport(format!("HTTP/2 handshake with admin API failed: {e}"))
            })?;

            let driver = AbortOnDrop::spawn(async move {
                let _ = conn.await;
            });
            self.connection = Some((sender, driver));
        }
        Ok(&mut self.connection.as_mut().expect("connection initialized").0)
    }

    async fn send_json(
        &mut self,
        method: Method,
        path: &str,
        body: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<(StatusCode, Vec<u8>), ReconcileError> {
        let deadline = tokio::time::Instant::now() + RECONCILE_REQUEST_TIMEOUT;
        let authority = self.origin.authority();
        let auth_value = HeaderValue::from_str(self.bearer_header.as_str()).map_err(|_| {
            ReconcileError::InvalidConfig(
                "administrative token contains forbidden HTTP header characters".to_owned(),
            )
        })?;
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("https://{authority}{path}"))
            .header(HOST, authority)
            .header(USER_AGENT, RECONCILE_USER_AGENT)
            .header(ACCEPT, "application/json")
            .header(AUTHORIZATION, auth_value);
        let req_body = match body {
            Some(bytes) => {
                builder = builder.header(CONTENT_TYPE, "application/json");
                Full::new(Bytes::from(bytes.as_slice().to_vec()))
            }
            None => Full::new(Bytes::new()),
        };
        let request = builder.body(req_body).map_err(|e| {
            ReconcileError::Transport(format!("failed to build admin request: {e}"))
        })?;

        let sender = self.connect(deadline).await?;
        let response = tokio::time::timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| ReconcileError::Transport("admin HTTP/2 request timed out".to_owned()))?
            .map_err(|e| ReconcileError::Transport(format!("admin HTTP/2 request failed: {e}")))?;

        let status = response.status();
        let collected = collect_bounded_body(
            response.into_body(),
            MAX_ADMIN_RESPONSE_BYTES,
            Some(deadline),
        )
        .await
        .map_err(|error| match error {
            BodyCollectError::TimedOut => {
                ReconcileError::Transport("admin response body read timed out".to_owned())
            }
            BodyCollectError::TooLarge => {
                ReconcileError::Transport("admin response body exceeded 1 MiB limit".to_owned())
            }
            BodyCollectError::Stream(e) => {
                ReconcileError::Transport(format!("admin response body read failed: {e}"))
            }
        })?;
        Ok((status, collected.data))
    }
}

/// Executes `persica reconcile` against the configured `/admin/v1/*` API.
///
/// Loads and validates the entire declarative state file and all referenced
/// mode-`0600`/`0400` secret files before issuing any mutating HTTP request,
/// applies every client and principal via idempotent `PUT`, and optionally
/// prunes unlisted entries when `options.prune` is `true`.
///
/// # Security invariant
///
/// Performs zero database IO, refuses any non-`https://` admin URL, enforces
/// owner-only file permissions on the Bearer token and every verifier file,
/// and never logs or returns secret bytes.
///
/// # Error Conditions
///
/// Returns [`ReconcileError`] when any input file is missing, unreadable,
/// improperly permissioned, or malformed, when TLS/HTTP/2 transport fails, or
/// when the administrative API rejects a request.
pub async fn run(options: &ReconcileOptions) -> Result<ReconcileSummary, ReconcileError> {
    let origin = AdminOrigin::parse(&options.admin_url)?;
    let token = read_private_secret(&options.admin_token_file, "administrative token")?;
    let (trusted_issuers, clients, principals) = load_and_prepare_state(&options.file)?;

    let mut http = AdminHttpClient::new(origin, options.ca_bundle.as_deref(), token)?;
    let mut summary = ReconcileSummary::default();

    let desired_trusted_issuers: HashSet<String> = trusted_issuers
        .iter()
        .map(|issuer| issuer.id.as_str().to_owned())
        .collect();
    let desired_clients: HashSet<String> = clients
        .iter()
        .map(|client| client.id.as_str().to_owned())
        .collect();
    let desired_principals: HashSet<String> = principals
        .iter()
        .map(|principal| principal.subject.as_str().to_owned())
        .collect();

    // When `--prune` is enabled, delete stale resources in reverse dependency
    // order before upserting desired entries so replacing a principal subject
    // with the same unique name or replacing a trusted issuer identifier with
    // the same unique issuer_url does not collide with HTTP 409 conflicts.
    let mut deferred_issuer_deletes = Vec::new();
    if options.prune {
        let existing_principals = list_all_ids(
            &mut http,
            "/admin/v1/principals",
            "principal",
            |page: PrincipalListPage| {
                (
                    page.principals
                        .into_iter()
                        .map(|item| item.subject)
                        .collect(),
                    page.next_cursor,
                )
            },
        )
        .await?;
        for subject in existing_principals {
            if !desired_principals.contains(&subject) {
                let validated = PrincipalId::parse(&subject).map_err(|_| {
                    ReconcileError::Transport("admin API returned an invalid subject".to_owned())
                })?;
                let path = format!("/admin/v1/principals/{}", validated.as_str());
                let (status, resp_body) = http.send_json(Method::DELETE, &path, None).await?;
                match status {
                    StatusCode::NO_CONTENT => summary.principals_deleted += 1,
                    StatusCode::NOT_FOUND => {}
                    _ => return Err(api_error(format!("DELETE {path}"), status, &resp_body)),
                }
            }
        }

        let existing_clients = list_all_ids(
            &mut http,
            "/admin/v1/clients",
            "client",
            |page: ClientListPage| {
                (
                    page.clients
                        .into_iter()
                        .map(|item| item.identifier)
                        .collect(),
                    page.next_cursor,
                )
            },
        )
        .await?;
        for client_id in existing_clients {
            if !desired_clients.contains(&client_id) {
                let validated = ClientId::parse(&client_id).map_err(|_| {
                    ReconcileError::Transport("admin API returned an invalid client_id".to_owned())
                })?;
                let path = format!("/admin/v1/clients/{}", validated.as_str());
                let (status, resp_body) = http.send_json(Method::DELETE, &path, None).await?;
                match status {
                    StatusCode::NO_CONTENT => summary.clients_deleted += 1,
                    StatusCode::NOT_FOUND => {}
                    _ => return Err(api_error(format!("DELETE {path}"), status, &resp_body)),
                }
            }
        }

        let existing_issuers = list_all_ids(
            &mut http,
            "/admin/v1/trusted-issuers",
            "trusted issuer",
            |page: TrustedIssuerListPage| {
                (
                    page.trusted_issuers
                        .into_iter()
                        .map(|item| item.id)
                        .collect(),
                    page.next_cursor,
                )
            },
        )
        .await?;
        for issuer_id in existing_issuers {
            if !desired_trusted_issuers.contains(&issuer_id) {
                let validated = TrustedIssuerId::parse(&issuer_id).map_err(|_| {
                    ReconcileError::Transport(
                        "admin API returned an invalid trusted_issuer id".to_owned(),
                    )
                })?;
                let path = format!("/admin/v1/trusted-issuers/{}", validated.as_str());
                let (status, resp_body) = http.send_json(Method::DELETE, &path, None).await?;
                match status {
                    StatusCode::NO_CONTENT => summary.trusted_issuers_deleted += 1,
                    StatusCode::NOT_FOUND => {}
                    StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => {
                        deferred_issuer_deletes.push(validated);
                    }
                    _ => return Err(api_error(format!("DELETE {path}"), status, &resp_body)),
                }
            }
        }
    }

    for issuer in trusted_issuers {
        let path = format!("/admin/v1/trusted-issuers/{}", issuer.id.as_str());
        let body = Zeroizing::new(serde_json::to_vec(&issuer.payload).map_err(|e| {
            ReconcileError::InvalidState(format!("cannot encode trusted issuer payload: {e}"))
        })?);
        let (status, resp_body) = http.send_json(Method::PUT, &path, Some(body)).await?;
        match status {
            StatusCode::CREATED => summary.trusted_issuers_created += 1,
            StatusCode::OK => summary.trusted_issuers_updated += 1,
            _ => {
                return Err(api_error(format!("PUT {path}"), status, &resp_body));
            }
        }
    }

    for client in clients {
        let path = format!("/admin/v1/clients/{}", client.id.as_str());
        let body = Zeroizing::new(serde_json::to_vec(&client.payload).map_err(|e| {
            ReconcileError::InvalidState(format!("cannot encode client payload: {e}"))
        })?);
        let (status, resp_body) = http.send_json(Method::PUT, &path, Some(body)).await?;
        match status {
            StatusCode::CREATED => summary.clients_created += 1,
            StatusCode::OK => summary.clients_updated += 1,
            _ => {
                return Err(api_error(format!("PUT {path}"), status, &resp_body));
            }
        }
    }

    for issuer_id in deferred_issuer_deletes {
        let path = format!("/admin/v1/trusted-issuers/{}", issuer_id.as_str());
        let (status, resp_body) = http.send_json(Method::DELETE, &path, None).await?;
        match status {
            StatusCode::NO_CONTENT => summary.trusted_issuers_deleted += 1,
            StatusCode::NOT_FOUND => {}
            _ => return Err(api_error(format!("DELETE {path}"), status, &resp_body)),
        }
    }

    for principal in principals {
        let path = format!("/admin/v1/principals/{}", principal.subject.as_str());
        let body = Zeroizing::new(serde_json::to_vec(&principal.payload).map_err(|e| {
            ReconcileError::InvalidState(format!("cannot encode principal payload: {e}"))
        })?);
        let (status, resp_body) = http.send_json(Method::PUT, &path, Some(body)).await?;
        match status {
            StatusCode::CREATED => summary.principals_created += 1,
            StatusCode::OK => summary.principals_updated += 1,
            _ => {
                return Err(api_error(format!("PUT {path}"), status, &resp_body));
            }
        }
    }

    Ok(summary)
}

async fn list_all_ids<P, F>(
    http: &mut AdminHttpClient,
    endpoint: &str,
    resource_label: &str,
    extract: F,
) -> Result<Vec<String>, ReconcileError>
where
    P: for<'de> Deserialize<'de>,
    F: Fn(P) -> (Vec<String>, Option<String>),
{
    let mut ids = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_PRUNE_PAGES {
        let path = match cursor.as_deref() {
            Some(after) => format!("{endpoint}?limit={MAX_LIST_LIMIT}&after={after}"),
            None => format!("{endpoint}?limit={MAX_LIST_LIMIT}"),
        };
        let (status, body) = http.send_json(Method::GET, &path, None).await?;
        if status != StatusCode::OK {
            return Err(api_error(format!("GET {path}"), status, &body));
        }
        let page: P = serde_json::from_slice(&body).map_err(|e| {
            ReconcileError::Transport(format!(
                "malformed {resource_label} list JSON from admin API: {e}"
            ))
        })?;
        let (page_ids, next_cursor) = extract(page);
        ids.extend(page_ids);
        match next_cursor {
            Some(next) if !next.is_empty() => cursor = Some(next),
            _ => return Ok(ids),
        }
    }
    Err(ReconcileError::Transport(format!(
        "{resource_label} pagination exceeded maximum page count during prune"
    )))
}

fn api_error(operation: String, status: StatusCode, body: &[u8]) -> ReconcileError {
    let error_code = serde_json::from_slice::<ApiErrorBody>(body)
        .ok()
        .and_then(|parsed| parsed.error);
    ReconcileError::Api {
        operation,
        status: status.as_u16(),
        error_code,
    }
}

fn read_private_secret(
    path: &Path,
    label: &'static str,
) -> Result<Zeroizing<String>, ReconcileError> {
    let file = PrivateFile::open(path).map_err(|error| match error {
        ReadError::Missing => ReconcileError::SecretMissing {
            label,
            path: path.to_path_buf(),
        },
        ReadError::Unreadable(source) => ReconcileError::SecretUnreadable {
            label,
            path: path.to_path_buf(),
            source,
        },
    })?;
    file.refuse_shared_mode(false)
        .map_err(|refusal| match refusal {
            ModeRefusal::Shared { mode } => ReconcileError::SecretSharedMode {
                label,
                path: path.to_path_buf(),
                mode,
            },
            ModeRefusal::Unchecked => ReconcileError::SecretUncheckedMode {
                label,
                path: path.to_path_buf(),
            },
        })?;
    let trimmed = file.document().trim();
    if trimmed.is_empty() {
        return Err(ReconcileError::SecretEmpty {
            label,
            path: path.to_path_buf(),
        });
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

/// Opens `path` once, verifies that the open file descriptor names a regular
/// file within `max_bytes`, and reads at most `max_bytes + 1` bytes from that
/// same handle.
fn read_bounded_bytes(
    path: &Path,
    max_bytes: usize,
    oversized_error: impl FnOnce(&Path) -> ReconcileError,
) -> Result<Vec<u8>, ReconcileError> {
    let file = fs::File::open(path).map_err(|source| ReconcileError::FileRead {
        path: path.to_path_buf(),
        source,
    })?;
    let metadata = file.metadata().map_err(|source| ReconcileError::FileRead {
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(ReconcileError::FileRead {
            path: path.to_path_buf(),
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "the path does not name a regular file",
            ),
        });
    }
    if metadata.len() > max_bytes as u64 {
        return Err(oversized_error(path));
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(max_bytes as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|source| ReconcileError::FileRead {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > max_bytes {
        return Err(oversized_error(path));
    }
    Ok(bytes)
}

/// Opens and reads a bounded UTF-8 file from one file descriptor.
fn read_bounded_utf8_file(
    path: &Path,
    max_bytes: usize,
    limit_message: &str,
) -> Result<String, ReconcileError> {
    let bytes = read_bounded_bytes(path, max_bytes, |p| {
        ReconcileError::InvalidState(format!("{}: {limit_message}", p.display()))
    })?;
    String::from_utf8(bytes).map_err(|_| ReconcileError::FileRead {
        path: path.to_path_buf(),
        source: io::Error::new(io::ErrorKind::InvalidData, "file is not valid UTF-8"),
    })
}

/// Opens and reads the declarative state TOML file from one bounded handle.
fn read_state_file(path: &Path) -> Result<String, ReconcileError> {
    read_bounded_utf8_file(path, MAX_STATE_FILE_BYTES, "state file exceeds 1 MiB limit")
}

/// Opens and parses a bounded PEM `--ca-bundle` from one file descriptor into a
/// [`RootCertStore`].
fn read_ca_bundle(path: &Path) -> Result<RootCertStore, ReconcileError> {
    let pem_bytes = read_bounded_bytes(path, MAX_CA_BUNDLE_BYTES, |p| {
        ReconcileError::InvalidConfig(format!("{}: --ca-bundle exceeds 1 MiB limit", p.display()))
    })?;
    let mut roots = RootCertStore::empty();
    let mut added = 0_usize;
    for item in CertificateDer::pem_slice_iter(&pem_bytes) {
        let cert = item.map_err(|_| {
            ReconcileError::InvalidConfig(
                CaBundleError::MalformedPem {
                    path: path.to_path_buf(),
                }
                .display_with_label("--ca-bundle"),
            )
        })?;
        roots.add(cert).map_err(|_| {
            ReconcileError::InvalidConfig(
                CaBundleError::RejectedCertificate {
                    path: path.to_path_buf(),
                }
                .display_with_label("--ca-bundle"),
            )
        })?;
        added += 1;
    }
    if added == 0 {
        return Err(ReconcileError::InvalidConfig(
            CaBundleError::EmptyBundle {
                path: path.to_path_buf(),
            }
            .display_with_label("--ca-bundle"),
        ));
    }
    Ok(roots)
}

fn subject_match_to_draft(rule: &SubjectMatchJson) -> SubjectMatchDraft {
    SubjectMatchDraft {
        kind: rule.kind.clone(),
        value: rule.value.clone(),
    }
}

fn delegation_policy_to_draft(policy: &DelegationPolicyJson) -> DelegationPolicyDraft {
    DelegationPolicyDraft {
        allow_local_subject_tokens: policy.allow_local_subject_tokens,
        allowed_subject_issuers: policy.allowed_subject_issuers.clone(),
        max_actor_depth: policy.max_actor_depth,
        max_token_lifetime_seconds: policy.max_token_lifetime_seconds,
        allowed_target_audiences: policy.allowed_target_audiences.clone(),
        id_jag_targets: policy
            .id_jag_targets
            .iter()
            .map(|target| IdJagTargetDraft {
                target_issuer: target.target_issuer.clone(),
                allowed_resources: target.allowed_resources.clone(),
                target_client_id: target.target_client_id.clone(),
                allowed_scopes: target.allowed_scopes.clone(),
                max_lifetime_seconds: target.max_lifetime_seconds,
            })
            .collect(),
    }
}

type PreparedState = (
    Vec<PreparedTrustedIssuer>,
    Vec<PreparedClient>,
    Vec<PreparedPrincipal>,
);

fn load_and_prepare_state(path: &Path) -> Result<PreparedState, ReconcileError> {
    let text = read_state_file(path)?;
    let raw: RawReconcileState = toml::from_str(&text)
        .map_err(|e| ReconcileError::InvalidState(format!("{}: {e}", path.display())))?;

    let mut seen_issuers = HashSet::with_capacity(raw.trusted_issuers.len());
    let mut seen_issuer_urls = HashSet::with_capacity(raw.trusted_issuers.len());
    let mut prepared_issuers = Vec::with_capacity(raw.trusted_issuers.len());
    for entry in raw.trusted_issuers {
        let id = TrustedIssuerId::parse(&entry.id).map_err(|e| {
            ReconcileError::InvalidState(format!("invalid trusted issuer identifier: {e}"))
        })?;
        if !seen_issuers.insert(id.as_str().to_owned()) {
            return Err(ReconcileError::InvalidState(format!(
                "duplicate trusted issuer identifier {}",
                id.as_str()
            )));
        }
        let key_sources = usize::from(entry.jwks_uri.is_some())
            + usize::from(entry.static_jwks.is_some())
            + usize::from(entry.static_jwks_file.is_some());
        if key_sources != 1 {
            return Err(ReconcileError::InvalidState(format!(
                "trusted issuer {}: specify exactly one of jwks_uri, static_jwks, or static_jwks_file",
                id.as_str()
            )));
        }
        let (static_jwks, static_jwks_json) = match (entry.static_jwks, entry.static_jwks_file) {
            (Some(inline), None) => {
                if inline.len() > MAX_EXTERNAL_JWKS_BYTES {
                    return Err(ReconcileError::InvalidState(format!(
                        "trusted issuer {}: static_jwks exceeds maximum size",
                        id.as_str()
                    )));
                }
                let parsed: Value = serde_json::from_str(&inline).map_err(|e| {
                    ReconcileError::InvalidState(format!(
                        "trusted issuer {}: invalid static_jwks JSON: {e}",
                        id.as_str()
                    ))
                })?;
                (Some(parsed), Some(inline))
            }
            (None, Some(jwks_path)) => {
                let jwks_text = read_bounded_utf8_file(
                    &jwks_path,
                    MAX_EXTERNAL_JWKS_BYTES,
                    "static JWKS file exceeds maximum size",
                )?;
                let parsed: Value = serde_json::from_str(&jwks_text).map_err(|e| {
                    ReconcileError::InvalidState(format!(
                        "{}: invalid static JWKS JSON: {e}",
                        jwks_path.display()
                    ))
                })?;
                (Some(parsed), Some(jwks_text))
            }
            (None, None) => (None, None),
            (Some(_), Some(_)) => unreachable!("checked key_sources == 1 above"),
        };

        let validated_issuer = TrustedIssuerDraft {
            id: id.as_str().to_owned(),
            issuer_url: entry.issuer_url.clone(),
            jwks_uri: entry.jwks_uri.clone(),
            static_jwks_json,
            allowed_algorithms: entry.allowed_algorithms.clone(),
            accepted_audiences: entry.accepted_audiences.clone(),
            allowed_grants: entry.allowed_grants.clone(),
            allowed_scopes: entry.allowed_scopes.clone(),
            subject_rules: entry
                .subject_rules
                .iter()
                .map(subject_match_to_draft)
                .collect(),
            replay_policy: entry.replay_policy.clone(),
            max_token_age_seconds: entry.max_token_age_seconds,
            enabled: entry.enabled,
        }
        .into_domain()
        .map_err(|err| {
            ReconcileError::InvalidState(format!("trusted issuer {}: {}", id.as_str(), err.code()))
        })?;
        if !seen_issuer_urls.insert(validated_issuer.issuer_url().as_str().to_owned()) {
            return Err(ReconcileError::InvalidState(format!(
                "duplicate trusted issuer URL {}",
                validated_issuer.issuer_url().as_str()
            )));
        }

        let id_str = id.as_str().to_owned();
        prepared_issuers.push(PreparedTrustedIssuer {
            id,
            payload: TrustedIssuerPutPayload {
                id: id_str,
                issuer_url: entry.issuer_url,
                jwks_uri: entry.jwks_uri,
                static_jwks,
                allowed_algorithms: entry.allowed_algorithms,
                accepted_audiences: entry.accepted_audiences,
                allowed_grants: entry.allowed_grants,
                allowed_scopes: entry.allowed_scopes,
                subject_rules: entry.subject_rules,
                replay_policy: entry.replay_policy,
                max_token_age_seconds: entry.max_token_age_seconds,
                enabled: entry.enabled,
            },
        });
    }

    let mut seen_clients = HashSet::with_capacity(raw.clients.len());
    let mut prepared_clients = Vec::with_capacity(raw.clients.len());
    for entry in raw.clients {
        let id = ClientId::parse(&entry.identifier)
            .map_err(|e| ReconcileError::InvalidState(format!("invalid client identifier: {e}")))?;
        if !seen_clients.insert(id.as_str().to_owned()) {
            return Err(ReconcileError::InvalidState(format!(
                "duplicate client identifier {}",
                id.as_str()
            )));
        }
        let secret_path = match (entry.secret_verifier_file, entry.secret_verifier) {
            (Some(_), Some(_)) => {
                return Err(ReconcileError::InvalidState(format!(
                    "client {}: specify either secret_verifier_file or secret_verifier, not both",
                    id.as_str()
                )));
            }
            (Some(p), None) | (None, Some(p)) => Some(p),
            (None, None) => None,
        };
        if secret_path.is_some() && entry.jwks_file.is_some() {
            return Err(ReconcileError::InvalidState(format!(
                "client {}: specify either secret_verifier or jwks_file, not both",
                id.as_str()
            )));
        }
        let secret_verifier = match secret_path {
            Some(secret_file) => Some(SecretText(read_private_secret(
                &secret_file,
                "client secret verifier",
            )?)),
            None => None,
        };
        let (jwks, jwks_json) = match entry.jwks_file {
            Some(jwks_path) => {
                let jwks_text = read_bounded_utf8_file(
                    &jwks_path,
                    MAX_CLIENT_JWKS_BYTES,
                    "JWKS file exceeds maximum size",
                )?;
                let parsed: Value = serde_json::from_str(&jwks_text).map_err(|e| {
                    ReconcileError::InvalidState(format!(
                        "{}: invalid JWKS JSON: {e}",
                        jwks_path.display()
                    ))
                })?;
                (Some(parsed), Some(jwks_text))
            }
            None => (None, None),
        };

        ClientDraft {
            identifier: id.as_str().to_owned(),
            client_type: entry.client_type.clone(),
            redirect_uris: entry.redirect_uris.clone(),
            post_logout_redirect_uris: entry.post_logout_redirect_uris.clone(),
            scopes: entry.scopes.clone(),
            audience: entry.audience.clone(),
            access_token_lifetime_seconds: entry.access_token_lifetime_seconds,
            secret_verifier: secret_verifier.as_ref().map(|secret| secret.0.clone()),
            jwks_json,
            tls_client_auth_subject_dn: entry.tls_client_auth_subject_dn.clone(),
            tls_client_auth_san_dns: entry.tls_client_auth_san_dns.clone(),
            tls_client_auth_san_uri: entry.tls_client_auth_san_uri.clone(),
            tls_client_auth_san_ip: entry.tls_client_auth_san_ip.clone(),
            tls_client_auth_san_email: entry.tls_client_auth_san_email.clone(),
            mtls_cert_thumbprints: entry.mtls_cert_thumbprints.clone(),
            federated_issuer_id: entry.federated_issuer_id.clone(),
            federated_subject_match: entry
                .federated_subject_match
                .as_ref()
                .map(subject_match_to_draft),
            grant_types: entry.grant_types.clone(),
            issue_refresh_tokens: entry.issue_refresh_tokens,
            require_pushed_authorization_requests: entry.require_pushed_authorization_requests,
            dpop_bound_access_tokens: entry.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: entry
                .tls_client_certificate_bound_access_tokens,
            introspect_audiences: entry.introspect_audiences.clone(),
            status: entry.status.clone(),
            expires_at_ms: entry.expires_at_ms,
            owner_contact: entry.owner_contact.clone(),
            max_token_lifetime_seconds: entry.max_token_lifetime_seconds,
            tokens_per_minute: entry.tokens_per_minute,
            delegation_policy: entry
                .delegation_policy
                .as_ref()
                .map(delegation_policy_to_draft),
            authorization_details_types: entry.authorization_details_types.clone(),
        }
        .into_domain()
        .map_err(|err| {
            ReconcileError::InvalidState(format!("client {}: {}", id.as_str(), err.code()))
        })?;

        let identifier = id.as_str().to_owned();
        prepared_clients.push(PreparedClient {
            id,
            payload: ClientPutPayload {
                identifier,
                client_type: entry.client_type,
                redirect_uris: entry.redirect_uris,
                post_logout_redirect_uris: entry.post_logout_redirect_uris,
                scopes: entry.scopes,
                audience: entry.audience,
                access_token_lifetime_seconds: entry.access_token_lifetime_seconds,
                secret_verifier,
                jwks,
                tls_client_auth_subject_dn: entry.tls_client_auth_subject_dn,
                tls_client_auth_san_dns: entry.tls_client_auth_san_dns,
                tls_client_auth_san_uri: entry.tls_client_auth_san_uri,
                tls_client_auth_san_ip: entry.tls_client_auth_san_ip,
                tls_client_auth_san_email: entry.tls_client_auth_san_email,
                mtls_cert_thumbprints: entry.mtls_cert_thumbprints,
                federated_issuer_id: entry.federated_issuer_id,
                federated_subject_match: entry.federated_subject_match,
                grant_types: entry.grant_types,
                issue_refresh_tokens: entry.issue_refresh_tokens,
                require_pushed_authorization_requests: entry.require_pushed_authorization_requests,
                dpop_bound_access_tokens: entry.dpop_bound_access_tokens,
                tls_client_certificate_bound_access_tokens: entry
                    .tls_client_certificate_bound_access_tokens,
                introspect_audiences: entry.introspect_audiences,
                status: entry.status,
                expires_at_ms: entry.expires_at_ms,
                owner_contact: entry.owner_contact,
                max_token_lifetime_seconds: entry.max_token_lifetime_seconds,
                tokens_per_minute: entry.tokens_per_minute,
                delegation_policy: entry.delegation_policy,
                authorization_details_types: entry.authorization_details_types,
            },
        });
    }

    let mut seen_subjects = HashSet::with_capacity(raw.principals.len());
    let mut seen_names = HashSet::with_capacity(raw.principals.len());
    let mut prepared_principals = Vec::with_capacity(raw.principals.len());
    for entry in raw.principals {
        let subject = PrincipalId::parse(&entry.subject)
            .map_err(|e| ReconcileError::InvalidState(format!("invalid principal subject: {e}")))?;
        if !seen_subjects.insert(subject.as_str().to_owned()) {
            return Err(ReconcileError::InvalidState(format!(
                "duplicate principal subject {}",
                subject.as_str()
            )));
        }
        let name = PrincipalName::parse(&entry.name)
            .map_err(|e| ReconcileError::InvalidState(format!("invalid principal name: {e}")))?;
        if !seen_names.insert(name.as_str().to_owned()) {
            return Err(ReconcileError::InvalidState(format!(
                "duplicate principal name {}",
                name.as_str()
            )));
        }
        let verifier_path = match (entry.verifier_file, entry.verifier) {
            (Some(_), Some(_)) => {
                return Err(ReconcileError::InvalidState(format!(
                    "principal {}: specify either verifier_file or verifier, not both",
                    subject.as_str()
                )));
            }
            (Some(p), None) | (None, Some(p)) => Some(p),
            (None, None) => None,
        };
        let verifier = match verifier_path {
            Some(vpath) => Some(SecretText(read_private_secret(
                &vpath,
                "principal credential verifier",
            )?)),
            None => None,
        };

        PrincipalPutDraft {
            subject: subject.as_str().to_owned(),
            name: name.as_str().to_owned(),
            verifier: verifier.as_ref().map(|secret| secret.0.clone()),
            display_name: entry.display_name.clone(),
            email: entry.email.clone(),
            email_verified: entry.email_verified,
        }
        .into_domain()
        .map_err(|err| {
            ReconcileError::InvalidState(format!("principal {}: {}", subject.as_str(), err.code()))
        })?;

        let subject_str = subject.as_str().to_owned();
        prepared_principals.push(PreparedPrincipal {
            subject,
            payload: PrincipalPutPayload {
                subject: subject_str,
                name: name.as_str().to_owned(),
                verifier,
                display_name: entry.display_name,
                email: entry.email,
                email_verified: entry.email_verified,
            },
        });
    }

    Ok((prepared_issuers, prepared_clients, prepared_principals))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_origin_accepts_https_hosts_and_ip_literals_and_rejects_http_or_paths() {
        let origin =
            AdminOrigin::parse("https://iam-admin.example.com:8443").expect("valid origin");
        assert_eq!(origin.host, "iam-admin.example.com");
        assert_eq!(origin.port, 8443);
        assert_eq!(origin.authority(), "iam-admin.example.com:8443");

        let default_port = AdminOrigin::parse("https://127.0.0.1/").expect("valid ipv4 origin");
        assert_eq!(default_port.port, 443);
        assert_eq!(default_port.authority(), "127.0.0.1");

        let ipv6 = AdminOrigin::parse("https://[::1]:8443").expect("valid ipv6 origin");
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.port, 8443);
        assert_eq!(ipv6.authority(), "[::1]:8443");

        for bad in [
            "http://127.0.0.1:8443",
            "https://user:pass@127.0.0.1:8443",
            "https://127.0.0.1:8443/admin",
            "https://127.0.0.1:8443?foo=bar",
            "https://127.0.0.1:8443#frag",
            "https://127.0.0.1:0",
            "https://",
        ] {
            assert!(
                AdminOrigin::parse(bad).is_err(),
                "{bad} must be rejected as --admin-url"
            );
        }
    }

    #[test]
    fn load_and_prepare_state_prevalidates_all_drafts_via_into_domain() {
        let dir =
            std::env::temp_dir().join(format!("iam-reconcile-prevalidate-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir created");

        // Valid baseline entry followed by invalid TrustedIssuer at index 1.
        let bad_issuer_path = dir.join("bad-issuer.toml");
        fs::write(
            &bad_issuer_path,
            r#"
[[trusted_issuers]]
id = "ok-idp"
issuer_url = "https://idp.example.test"
jwks_uri = "https://idp.example.test/.well-known/jwks.json"
allowed_algorithms = ["Ed25519"]
accepted_audiences = ["https://iam.example.test"]
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["api:read"]
subject_rules = [{ kind = "any" }]

[[trusted_issuers]]
id = "bad-idp"
issuer_url = "http://not-https.example.test"
jwks_uri = "https://idp2.example.test/jwks"
allowed_algorithms = ["Ed25519"]
accepted_audiences = ["https://iam.example.test"]
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["api:read"]
subject_rules = [{ kind = "any" }]
"#,
        )
        .expect("write bad-issuer.toml");
        let err = load_and_prepare_state(&bad_issuer_path)
            .err()
            .expect("non-https trusted issuer must fail local pre-validation");
        assert!(
            matches!(err, ReconcileError::InvalidState(ref msg) if msg.contains("bad-idp")),
            "expected InvalidState naming bad-idp, got {err:?}"
        );

        // Valid client at index 0 followed by invalid client (bad client_type) at index 1.
        let bad_client_path = dir.join("bad-client.toml");
        fs::write(
            &bad_client_path,
            r#"
[[clients]]
identifier = "good-client"
client_type = "native"
redirect_uris = ["http://127.0.0.1:4000/cb"]
scopes = ["openid"]
audience = ["https://api.example.test"]

[[clients]]
identifier = "bad-client"
client_type = "unknown_profile"
redirect_uris = ["http://127.0.0.1:4000/cb"]
scopes = ["openid"]
audience = ["https://api.example.test"]
"#,
        )
        .expect("write bad-client.toml");
        let err = load_and_prepare_state(&bad_client_path)
            .err()
            .expect("invalid client_type must fail local pre-validation");
        assert!(
            matches!(err, ReconcileError::InvalidState(ref msg) if msg.contains("bad-client")),
            "expected InvalidState naming bad-client, got {err:?}"
        );

        // Valid principal at index 0 followed by invalid principal (email_verified without email) at index 1.
        let bad_principal_path = dir.join("bad-principal.toml");
        fs::write(
            &bad_principal_path,
            r#"
[[principals]]
subject = "sub-1"
name = "alice"
email = "alice@example.test"
email_verified = true

[[principals]]
subject = "sub-2"
name = "bob"
email_verified = true
"#,
        )
        .expect("write bad-principal.toml");
        let err = load_and_prepare_state(&bad_principal_path)
            .err()
            .expect("email_verified without email must fail local pre-validation");
        assert!(
            matches!(err, ReconcileError::InvalidState(ref msg) if msg.contains("sub-2")),
            "expected InvalidState naming sub-2, got {err:?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bounded_single_handle_readers_reject_directories_and_oversized_files() {
        let dir = std::env::temp_dir().join(format!("iam-reconcile-bounds-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir created");

        // Directory is rejected as non-regular for both state file and CA bundle.
        assert!(matches!(
            read_state_file(&dir),
            Err(ReconcileError::FileRead { .. })
        ));
        assert!(matches!(
            read_ca_bundle(&dir),
            Err(ReconcileError::FileRead { .. })
        ));

        // Oversized state file (> 1 MiB) is rejected.
        let big_state = dir.join("big-state.toml");
        fs::write(&big_state, vec![b'#'; MAX_STATE_FILE_BYTES + 1]).expect("write big state");
        assert!(matches!(
            read_state_file(&big_state),
            Err(ReconcileError::InvalidState(_))
        ));

        // Oversized CA bundle (> 1 MiB) is rejected.
        let big_ca = dir.join("big-ca.pem");
        fs::write(&big_ca, vec![b'x'; MAX_CA_BUNDLE_BYTES + 1]).expect("write big ca");
        assert!(matches!(
            read_ca_bundle(&big_ca),
            Err(ReconcileError::InvalidConfig(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn prune_deletes_stale_entries_in_dependency_order_and_retries_deferred_issuers() {
        use std::sync::Mutex;

        use http::Response;
        use http_body_util::BodyExt as _;
        use hyper::body::Incoming;
        use hyper::server::conn::http2 as h2_server;
        use hyper::service::service_fn;
        use rustls::pki_types::PrivateKeyDer;
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let dir =
            std::env::temp_dir().join(format!("iam-reconcile-prune-order-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("temp dir created");

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let cert_path = repo_root.join("fixtures/tls/dev-certificate.pem");
        let key_path = repo_root.join("fixtures/tls/dev-key.pem");
        let cert_pem = fs::read(&cert_path).expect("read dev cert");
        let key_pem = fs::read(&key_path).expect("read dev key");
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .map(|item| item.expect("valid cert PEM"))
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("valid key PEM");

        let mut server_cfg =
            rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("valid server cert");
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();

        // Simulate a server enforcing unique principal names, unique issuer URLs,
        // and a retained client holding a reference to `idp-busy` until updated.
        let ops = Arc::new(Mutex::new(Vec::<String>::new()));
        let client_updated = Arc::new(core::sync::atomic::AtomicBool::new(false));
        let ops_srv = Arc::clone(&ops);
        let client_updated_srv = Arc::clone(&client_updated);

        let server = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let ops_srv = Arc::clone(&ops_srv);
                let client_updated_srv = Arc::clone(&client_updated_srv);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = service_fn(move |req: Request<Incoming>| {
                        let ops_srv = Arc::clone(&ops_srv);
                        let client_updated_srv = Arc::clone(&client_updated_srv);
                        async move {
                            let method = req.method().clone();
                            let path = req.uri().path().to_owned();
                            let _ = req.into_body().collect().await;
                            ops_srv.lock().unwrap().push(format!("{method} {path}"));
                            let resp = match (method.as_str(), path.as_str()) {
                                ("GET", "/admin/v1/principals") => Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(
                                        br#"{"principals":[{"subject":"sub-old"}]}"#,
                                    )))
                                    .unwrap(),
                                ("GET", "/admin/v1/clients") => Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(
                                        br#"{"clients":[{"identifier":"keep-client"},{"identifier":"drop-client"}]}"#,
                                    )))
                                    .unwrap(),
                                ("GET", "/admin/v1/trusted-issuers") => Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(
                                        br#"{"trusted_issuers":[{"id":"idp-old"},{"id":"idp-busy"}]}"#,
                                    )))
                                    .unwrap(),
                                ("DELETE", "/admin/v1/trusted-issuers/idp-busy") => {
                                    if client_updated_srv
                                        .load(core::sync::atomic::Ordering::SeqCst)
                                    {
                                        Response::builder()
                                            .status(StatusCode::NO_CONTENT)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap()
                                    } else {
                                        Response::builder()
                                            .status(StatusCode::CONFLICT)
                                            .body(Full::new(Bytes::from_static(
                                                br#"{"error":"issuer_in_use"}"#,
                                            )))
                                            .unwrap()
                                    }
                                }
                                ("DELETE", _) => Response::builder()
                                    .status(StatusCode::NO_CONTENT)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                                ("PUT", "/admin/v1/clients/keep-client") => {
                                    client_updated_srv
                                        .store(true, core::sync::atomic::Ordering::SeqCst);
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .body(Full::new(Bytes::from_static(b"{}")))
                                        .unwrap()
                                }
                                ("PUT", _) => Response::builder()
                                    .status(StatusCode::CREATED)
                                    .body(Full::new(Bytes::from_static(b"{}")))
                                    .unwrap(),
                                _ => Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            };
                            Ok::<_, core::convert::Infallible>(resp)
                        }
                    });
                    let _ = h2_server::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });

        let token_path = dir.join("admin.token");
        fs::write(&token_path, "test-admin-token\n").expect("write token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).expect("chmod 600");
        }

        let state_path = dir.join("state.toml");
        fs::write(
            &state_path,
            r#"
[[trusted_issuers]]
id = "idp-new"
issuer_url = "https://idp.example.test"
jwks_uri = "https://idp.example.test/jwks"
allowed_algorithms = ["Ed25519"]
accepted_audiences = ["https://iam.example.test"]
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["api:read"]
subject_rules = [{ kind = "any" }]

[[clients]]
identifier = "keep-client"
client_type = "native"
redirect_uris = ["http://127.0.0.1:4100/cb"]
scopes = ["openid"]
audience = ["https://api.example.test"]

[[principals]]
subject = "sub-new"
name = "alice"
"#,
        )
        .expect("write state.toml");

        let summary = run(&ReconcileOptions {
            file: state_path,
            admin_url: format!("https://127.0.0.1:{port}"),
            admin_token_file: token_path,
            ca_bundle: Some(cert_path),
            prune: true,
        })
        .await
        .expect("prune reconcile succeeds cleanly");

        assert_eq!(summary.principals_deleted, 1);
        assert_eq!(summary.principals_created, 1);
        assert_eq!(summary.clients_deleted, 1);
        assert_eq!(summary.clients_updated, 1);
        assert_eq!(summary.trusted_issuers_deleted, 2);
        assert_eq!(summary.trusted_issuers_created, 1);

        let recorded = ops.lock().unwrap().clone();
        let pos = |needle: &str| {
            recorded
                .iter()
                .position(|op| op == needle)
                .unwrap_or_else(|| panic!("missing op {needle} in {recorded:?}"))
        };
        assert!(
            pos("DELETE /admin/v1/principals/sub-old") < pos("PUT /admin/v1/principals/sub-new"),
            "stale principal must be pruned before upserting replacement subject"
        );
        assert!(
            pos("DELETE /admin/v1/clients/drop-client")
                < pos("DELETE /admin/v1/trusted-issuers/idp-old"),
            "stale clients must be pruned before pruning stale trusted issuers"
        );
        assert!(
            pos("DELETE /admin/v1/trusted-issuers/idp-old")
                < pos("PUT /admin/v1/trusted-issuers/idp-new"),
            "unreferenced stale trusted issuer must be pruned before upserting replacement ID"
        );
        let put_keep = pos("PUT /admin/v1/clients/keep-client");
        let last_del_busy = recorded
            .iter()
            .rposition(|op| op == "DELETE /admin/v1/trusted-issuers/idp-busy")
            .expect("deferred delete retried");
        assert!(
            last_del_busy > put_keep,
            "busy trusted issuer delete must be retried after retained client update"
        );

        server.abort();
        let _ = fs::remove_dir_all(&dir);
    }
}
