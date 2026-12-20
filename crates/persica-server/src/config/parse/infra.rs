//! TOML parsers for infrastructure sections: `[tls]`, `[mtls]`, `[store]`,
//! `[admin]`, and `[telemetry]`.

use core::time::Duration;
use std::collections::BTreeMap;
use std::path::PathBuf;

use carozo::{Issuer, MAX_SPIFFE_TRUST_DOMAIN_BYTES};
use toml::{Table, Value};

use crate::acme::protocol::HttpsOrigin;

use super::super::error::{Detail, Problem};
use super::super::types::{
    AcmeStorageConfig, AcmeTlsConfig, AdminConfig, DEFAULT_ACME_POLL_INTERVAL_SECONDS,
    DEFAULT_INTERNAL_LEAF_LIFETIME_SECONDS, DEFAULT_TELEMETRY_EXPORT_INTERVAL_SECONDS,
    DEFAULT_TELEMETRY_MAX_QUEUE_SIZE, DEFAULT_TELEMETRY_SERVICE_NAME, FilesTlsConfig,
    InternalTlsConfig, MAX_ACME_POLL_INTERVAL_SECONDS, MAX_INTERNAL_LEAF_LIFETIME_SECONDS,
    MAX_SERVER_CONNECTIONS, MAX_TELEMETRY_EXPORT_INTERVAL_SECONDS, MAX_TELEMETRY_MAX_QUEUE_SIZE,
    MAX_TELEMETRY_SERVICE_NAME_BYTES, MAX_TLS_RELOAD_INTERVAL_SECONDS,
    MIN_ACME_POLL_INTERVAL_SECONDS, MIN_INTERNAL_LEAF_LIFETIME_SECONDS,
    MIN_TELEMETRY_EXPORT_INTERVAL_SECONDS, MIN_TELEMETRY_MAX_QUEUE_SIZE,
    MIN_TLS_RELOAD_INTERVAL_SECONDS, MtlsConfig, StoreConfig, StoreUrlSource, TelemetryConfig,
    TelemetryProtocol, TlsConfig, TlsKeyType,
};
use super::toml_util::{
    boolean_field, is_env_var_name, optional_bounded_u64, optional_non_empty_text,
    optional_non_empty_text_array, reject_unknown, socket_addr_field, text_field,
};
use super::{ACCEPT_FIXTURE_FIELD, LISTEN_FIELD, SERVER_MAX_CONNECTIONS_FIELD};

/// The table that names the transport certificate and its key.
pub(super) const TLS_TABLE: &str = "tls";

/// The optional mode discriminator for `[tls]` (`"files"`, `"internal"`, or
/// `"acme"`).
const TLS_MODE_FIELD: &str = "mode";

/// The field that names the certificate chain.
const CERTIFICATE_FIELD: &str = "certificate";

/// The field that names the private key of the leaf certificate.
const KEY_FIELD: &str = "key";

/// Optional file-mtime polling interval for `[tls]` in `files` mode.
const TLS_RELOAD_INTERVAL_FIELD: &str = "reload_interval_seconds";

/// Storage directory for `[tls]` in `internal` or single-node `acme` mode.
const TLS_STORAGE_DIR_FIELD: &str = "storage_dir";

/// Leaf certificate validity lifetime in seconds for `[tls]` in `internal`
/// mode.
const TLS_LEAF_LIFETIME_FIELD: &str = "leaf_lifetime_seconds";

/// Asymmetric key algorithm for managed leaf certificates (`"p256"` or
/// `"p384"`).
const TLS_KEY_TYPE_FIELD: &str = "key_type";

/// HTTPS ACME directory URL (`tls.mode = "acme"`).
const TLS_DIRECTORY_URL_FIELD: &str = "directory_url";

/// Optional contact email registered on the ACME account.
const TLS_CONTACT_EMAIL_FIELD: &str = "contact_email";

/// Optional PEM CA bundle overriding built-in `webpki-roots` for outbound ACME
/// HTTPS.
const TLS_CA_BUNDLE_FIELD: &str = "ca_bundle";

/// Mode-`0600` 32-byte base64url master key encrypting PostgreSQL ACME private
/// keys.
const TLS_STORAGE_KEY_FILE_FIELD: &str = "storage_key_file";

/// Explicit operator acceptance of the ACME CA terms of service.
const TLS_ACCEPT_TOS_FIELD: &str = "accept_terms_of_service";

/// Polling interval in seconds for ACME renewal checks and HA follower sync.
const TLS_POLL_INTERVAL_FIELD: &str = "poll_interval_seconds";

/// The fields that the `tls` table accepts in `files` mode.
const TLS_FILES_FIELDS: &[&str] = &[
    TLS_MODE_FIELD,
    CERTIFICATE_FIELD,
    KEY_FIELD,
    ACCEPT_FIXTURE_FIELD,
    TLS_RELOAD_INTERVAL_FIELD,
];

/// The fields that the `tls` table accepts in `internal` mode.
const TLS_INTERNAL_FIELDS: &[&str] = &[
    TLS_MODE_FIELD,
    TLS_STORAGE_DIR_FIELD,
    TLS_LEAF_LIFETIME_FIELD,
    TLS_KEY_TYPE_FIELD,
];

/// The fields that the `tls` table accepts in `acme` mode.
const TLS_ACME_FIELDS: &[&str] = &[
    TLS_MODE_FIELD,
    TLS_DIRECTORY_URL_FIELD,
    TLS_CONTACT_EMAIL_FIELD,
    TLS_KEY_TYPE_FIELD,
    TLS_CA_BUNDLE_FIELD,
    TLS_STORAGE_DIR_FIELD,
    TLS_STORAGE_KEY_FILE_FIELD,
    TLS_ACCEPT_TOS_FIELD,
    TLS_POLL_INTERVAL_FIELD,
];

/// Parses the `[tls]` table into a closed [`TlsConfig`] mode variant.
pub(super) fn parse_tls(table: &Table, has_store: bool) -> Result<TlsConfig, Detail> {
    let mode = match table.get(TLS_MODE_FIELD) {
        None => "files",
        Some(Value::String(value)) => value.as_str(),
        Some(_) => return Err(Detail::field("tls.mode", Problem::NotText)),
    };
    match mode {
        "files" => {
            reject_unknown(table, "tls.", TLS_FILES_FIELDS)?;
            let certificate_text = text_field(table, "tls.", CERTIFICATE_FIELD)?;
            if certificate_text.is_empty() {
                return Err(Detail::field("tls.certificate", Problem::Empty));
            }
            let key_text = text_field(table, "tls.", KEY_FIELD)?;
            if key_text.is_empty() {
                return Err(Detail::field("tls.key", Problem::Empty));
            }
            let reload_interval = match table.get(TLS_RELOAD_INTERVAL_FIELD) {
                None => None,
                Some(_) => {
                    let secs = optional_bounded_u64(
                        table,
                        "tls.",
                        TLS_RELOAD_INTERVAL_FIELD,
                        MIN_TLS_RELOAD_INTERVAL_SECONDS,
                        MAX_TLS_RELOAD_INTERVAL_SECONDS,
                        MIN_TLS_RELOAD_INTERVAL_SECONDS,
                    )?;
                    Some(Duration::from_secs(secs))
                }
            };
            Ok(TlsConfig::Files(FilesTlsConfig {
                certificate: PathBuf::from(certificate_text),
                key: PathBuf::from(key_text),
                accept_fixture_key: boolean_field(table, "tls.", ACCEPT_FIXTURE_FIELD)?,
                reload_interval,
            }))
        }
        "internal" => {
            reject_unknown(table, "tls.", TLS_INTERNAL_FIELDS)?;
            let storage_dir = text_field(table, "tls.", TLS_STORAGE_DIR_FIELD)?;
            if storage_dir.is_empty() {
                return Err(Detail::field("tls.storage_dir", Problem::Empty));
            }
            let leaf_lifetime_secs = optional_bounded_u64(
                table,
                "tls.",
                TLS_LEAF_LIFETIME_FIELD,
                MIN_INTERNAL_LEAF_LIFETIME_SECONDS,
                MAX_INTERNAL_LEAF_LIFETIME_SECONDS,
                DEFAULT_INTERNAL_LEAF_LIFETIME_SECONDS,
            )?;
            let key_type = parse_tls_key_type(table)?;
            Ok(TlsConfig::Internal(InternalTlsConfig {
                storage_dir: PathBuf::from(storage_dir),
                leaf_lifetime: Duration::from_secs(leaf_lifetime_secs),
                key_type,
            }))
        }
        "acme" => {
            reject_unknown(table, "tls.", TLS_ACME_FIELDS)?;
            let directory_url = text_field(table, "tls.", TLS_DIRECTORY_URL_FIELD)?;
            if !is_valid_https_directory_url(directory_url) {
                return Err(Detail::field(
                    "tls.directory_url",
                    Problem::AcmeDirectoryUrl,
                ));
            }
            let contact_email = optional_non_empty_text(table, "tls.", TLS_CONTACT_EMAIL_FIELD)?
                .map(ToOwned::to_owned);
            if let Some(email) = contact_email.as_deref()
                && !is_valid_acme_email(email)
            {
                return Err(Detail::field(
                    "tls.contact_email",
                    Problem::AcmeContactEmail,
                ));
            }
            let key_type = parse_tls_key_type(table)?;
            let ca_bundle =
                optional_non_empty_text(table, "tls.", TLS_CA_BUNDLE_FIELD)?.map(PathBuf::from);
            let storage_dir =
                optional_non_empty_text(table, "tls.", TLS_STORAGE_DIR_FIELD)?.map(PathBuf::from);
            let storage_key_file =
                optional_non_empty_text(table, "tls.", TLS_STORAGE_KEY_FILE_FIELD)?
                    .map(PathBuf::from);
            let accept_tos = boolean_field(table, "tls.", TLS_ACCEPT_TOS_FIELD)?;
            if !accept_tos {
                return Err(Detail::field(
                    "tls.accept_terms_of_service",
                    Problem::AcmeTermsRequired,
                ));
            }
            let storage = if has_store {
                let key_file = storage_key_file.ok_or_else(|| {
                    Detail::field(
                        "tls.storage_key_file",
                        Problem::AcmeStorageMismatch(
                            "tls.storage_key_file is required when [store] and tls.mode = \"acme\" are both configured",
                        ),
                    )
                })?;
                if storage_dir.is_some() {
                    return Err(Detail::field(
                        "tls.storage_dir",
                        Problem::AcmeStorageMismatch(
                            "tls.storage_dir cannot be set when [store] is configured; PostgreSQL stores encrypted ACME state",
                        ),
                    ));
                }
                AcmeStorageConfig::PostgresMasterKey(key_file)
            } else {
                let dir = storage_dir.ok_or_else(|| {
                    Detail::field(
                        "tls.storage_dir",
                        Problem::AcmeStorageMismatch(
                            "tls.storage_dir is required when tls.mode = \"acme\" runs without [store]",
                        ),
                    )
                })?;
                if storage_key_file.is_some() {
                    return Err(Detail::field(
                        "tls.storage_key_file",
                        Problem::AcmeStorageMismatch(
                            "tls.storage_key_file is only used when [store] is configured",
                        ),
                    ));
                }
                AcmeStorageConfig::LocalDir(dir)
            };
            let poll_interval_secs = optional_bounded_u64(
                table,
                "tls.",
                TLS_POLL_INTERVAL_FIELD,
                MIN_ACME_POLL_INTERVAL_SECONDS,
                MAX_ACME_POLL_INTERVAL_SECONDS,
                DEFAULT_ACME_POLL_INTERVAL_SECONDS,
            )?;
            Ok(TlsConfig::Acme(AcmeTlsConfig {
                directory_url: directory_url.to_owned(),
                contact_email,
                key_type,
                ca_bundle,
                storage,
                poll_interval: Duration::from_secs(poll_interval_secs),
            }))
        }
        _ => Err(Detail::field("tls.mode", Problem::TlsMode)),
    }
}

/// Parses the optional `tls.key_type` field, defaulting to [`TlsKeyType::P256`].
fn parse_tls_key_type(table: &Table) -> Result<TlsKeyType, Detail> {
    match table.get(TLS_KEY_TYPE_FIELD) {
        None => Ok(TlsKeyType::P256),
        Some(Value::String(value)) => match value.as_str() {
            "p256" => Ok(TlsKeyType::P256),
            "p384" => Ok(TlsKeyType::P384),
            _ => Err(Detail::field("tls.key_type", Problem::TlsKeyType)),
        },
        Some(_) => Err(Detail::field("tls.key_type", Problem::NotText)),
    }
}

/// Reports whether `url` is a valid `https://` ACME directory URL.
fn is_valid_https_directory_url(url: &str) -> bool {
    HttpsOrigin::parse_url(url).is_ok()
}

/// Reports whether `email` is a syntactically valid ACME contact address.
fn is_valid_acme_email(email: &str) -> bool {
    if email.len() < 3 || email.len() > 254 {
        return false;
    }
    if email.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return false;
    }
    let Some((local, domain)) = email.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@') && domain.contains('.')
}

/// The optional table that configures the dedicated mutual TLS listener.
pub(super) const MTLS_TABLE: &str = "mtls";

/// Public base URL advertised through `mtls_endpoint_aliases`.
const MTLS_PUBLIC_URL_FIELD: &str = "public_url";

/// Optional PEM CA bundle paths for PKI `tls_client_auth`.
const MTLS_CLIENT_CA_CERTS_FIELD: &str = "client_ca_certs";

/// Optional per-trust-domain PEM CA bundle table for SPIFFE X.509-SVIDs.
const MTLS_SPIFFE_BUNDLES_FIELD: &str = "spiffe_trust_bundles";

/// Optional opt-in enabling RFC 8705 section 2.2 `self_signed_tls_client_auth`.
const MTLS_ALLOW_SELF_SIGNED_FIELD: &str = "allow_self_signed";

/// Optional file-polling interval in seconds for automatic mutual TLS
/// trust-bundle reloads.
const MTLS_RELOAD_INTERVAL_FIELD: &str = "reload_interval_seconds";

/// The fields that the `mtls` table accepts.
const MTLS_FIELDS: &[&str] = &[
    LISTEN_FIELD,
    MTLS_PUBLIC_URL_FIELD,
    SERVER_MAX_CONNECTIONS_FIELD,
    MTLS_CLIENT_CA_CERTS_FIELD,
    MTLS_SPIFFE_BUNDLES_FIELD,
    MTLS_ALLOW_SELF_SIGNED_FIELD,
    MTLS_RELOAD_INTERVAL_FIELD,
];

/// Parses the optional `[mtls]` table into an [`MtlsConfig`].
pub(super) fn parse_mtls(
    root: &Table,
    default_max_connections: usize,
) -> Result<Option<MtlsConfig>, Detail> {
    let Some(value) = root.get(MTLS_TABLE) else {
        return Ok(None);
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(MTLS_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "mtls.", MTLS_FIELDS)?;

    let listen = socket_addr_field(table, "mtls.", LISTEN_FIELD)?;
    let public_url_text = text_field(table, "mtls.", MTLS_PUBLIC_URL_FIELD)?;
    let public_url = Issuer::parse(public_url_text)
        .map_err(|error| Detail::field("mtls.public_url", Problem::Issuer { error }))?;
    if !matches!(public_url.path(), "" | "/") {
        return Err(Detail::field("mtls.public_url", Problem::IssuerPath));
    }

    let max_connections = optional_bounded_u64(
        table,
        "mtls.",
        SERVER_MAX_CONNECTIONS_FIELD,
        1,
        MAX_SERVER_CONNECTIONS as u64,
        default_max_connections as u64,
    )?;
    let max_connections =
        usize::try_from(max_connections).expect("bounded by MAX_SERVER_CONNECTIONS");

    let client_ca_certs =
        optional_non_empty_text_array(table, "mtls.", MTLS_CLIENT_CA_CERTS_FIELD)?
            .into_iter()
            .map(PathBuf::from)
            .collect();

    let mut spiffe_trust_bundles = BTreeMap::new();
    if let Some(raw_bundles) = table.get(MTLS_SPIFFE_BUNDLES_FIELD) {
        let Some(bundle_table) = raw_bundles.as_table() else {
            return Err(Detail::field(
                format!("mtls.{MTLS_SPIFFE_BUNDLES_FIELD}"),
                Problem::NotTable,
            ));
        };
        for (domain, path_value) in bundle_table {
            let field = format!("mtls.{MTLS_SPIFFE_BUNDLES_FIELD}.{domain}");
            if domain.is_empty()
                || domain.len() > MAX_SPIFFE_TRUST_DOMAIN_BYTES
                || !domain
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
            {
                return Err(Detail::field(field, Problem::SpiffeTrustDomain));
            }
            match path_value {
                Value::String(path) if !path.is_empty() => {
                    spiffe_trust_bundles.insert(domain.clone(), PathBuf::from(path));
                }
                Value::String(_) => return Err(Detail::field(field, Problem::Empty)),
                _ => return Err(Detail::field(field, Problem::NotText)),
            }
        }
    }

    let allow_self_signed = boolean_field(table, "mtls.", MTLS_ALLOW_SELF_SIGNED_FIELD)?;
    let reload_interval = match table.get(MTLS_RELOAD_INTERVAL_FIELD) {
        None => None,
        Some(_) => {
            let secs = optional_bounded_u64(
                table,
                "mtls.",
                MTLS_RELOAD_INTERVAL_FIELD,
                MIN_TLS_RELOAD_INTERVAL_SECONDS,
                MAX_TLS_RELOAD_INTERVAL_SECONDS,
                MIN_TLS_RELOAD_INTERVAL_SECONDS,
            )?;
            Some(Duration::from_secs(secs))
        }
    };
    Ok(Some(MtlsConfig {
        listen,
        public_url,
        max_connections,
        client_ca_certs,
        spiffe_trust_bundles,
        allow_self_signed,
        reload_interval,
    }))
}

/// The optional table that configures the durable PostgreSQL store.
pub(super) const STORE_TABLE: &str = "store";

/// The field that names a mode `0600` file holding the PostgreSQL connection
/// URI.
const STORE_URL_FILE_FIELD: &str = "url_file";

/// The field that names an environment variable holding the PostgreSQL
/// connection URI.
const STORE_URL_ENV_FIELD: &str = "url_env";

/// The field that sets the maximum connection pool size.
const STORE_MAX_CONNECTIONS_FIELD: &str = "max_connections";

/// The field that sets the connection pool acquisition timeout in seconds.
const STORE_ACQUIRE_TIMEOUT_FIELD: &str = "acquire_timeout_seconds";

/// The field that sets the idle connection timeout in seconds.
const STORE_IDLE_TIMEOUT_FIELD: &str = "idle_timeout_seconds";

/// The field that sets the PostgreSQL statement timeout in seconds.
const STORE_STATEMENT_TIMEOUT_FIELD: &str = "statement_timeout_seconds";

/// The optional field that permits non-loopback cleartext TCP connections to
/// PostgreSQL.
const STORE_ALLOW_INSECURE_TCP_FIELD: &str = "allow_insecure_tcp";

/// Default maximum connection count for the PostgreSQL pool.
const DEFAULT_STORE_MAX_CONNECTIONS: u32 = 16;

/// Upper bound on configured PostgreSQL pool connections.
const MAX_STORE_CONNECTIONS: u32 = 256;

/// Default connection acquisition timeout, in seconds.
const DEFAULT_STORE_ACQUIRE_TIMEOUT_SECONDS: u64 = 5;

/// Default idle connection timeout, in seconds.
const DEFAULT_STORE_IDLE_TIMEOUT_SECONDS: u64 = 300;

/// Default PostgreSQL statement timeout, in seconds.
const DEFAULT_STORE_STATEMENT_TIMEOUT_SECONDS: u64 = 5;

/// Upper bound on acquire and statement timeouts, in seconds.
const MAX_STORE_TIMEOUT_SECONDS: u64 = 300;

/// Upper bound on idle connection timeout, in seconds.
const MAX_STORE_IDLE_TIMEOUT_SECONDS: u64 = 86_400;

/// The fields that the `store` table accepts.
const STORE_FIELDS: &[&str] = &[
    STORE_URL_FILE_FIELD,
    STORE_URL_ENV_FIELD,
    STORE_MAX_CONNECTIONS_FIELD,
    STORE_ACQUIRE_TIMEOUT_FIELD,
    STORE_IDLE_TIMEOUT_FIELD,
    STORE_STATEMENT_TIMEOUT_FIELD,
    STORE_ALLOW_INSECURE_TCP_FIELD,
];

/// Parses the optional `[store]` table into a [`StoreConfig`].
pub(super) fn parse_store(root: &Table) -> Result<Option<StoreConfig>, Detail> {
    let Some(value) = root.get(STORE_TABLE) else {
        return Ok(None);
    };
    let Some(store) = value.as_table() else {
        return Err(Detail::field(STORE_TABLE, Problem::NotTable));
    };
    reject_unknown(store, "store.", STORE_FIELDS)?;

    let url_file = optional_non_empty_text(store, "store.", STORE_URL_FILE_FIELD)?;
    let url_env = optional_non_empty_text(store, "store.", STORE_URL_ENV_FIELD)?;
    let url_source = match (url_file, url_env) {
        (Some(_), Some(_)) => return Err(Detail::field(STORE_TABLE, Problem::StoreUrlConflict)),
        (None, None) => return Err(Detail::field(STORE_TABLE, Problem::StoreUrlMissing)),
        (Some(path), None) => StoreUrlSource::File(PathBuf::from(path)),
        (None, Some(name)) => {
            if !is_env_var_name(name) {
                return Err(Detail::field(
                    format!("store.{STORE_URL_ENV_FIELD}"),
                    Problem::EnvVarName,
                ));
            }
            StoreUrlSource::Env(name.to_owned())
        }
    };

    let max_connections = optional_bounded_u64(
        store,
        "store.",
        STORE_MAX_CONNECTIONS_FIELD,
        1,
        u64::from(MAX_STORE_CONNECTIONS),
        u64::from(DEFAULT_STORE_MAX_CONNECTIONS),
    )?;
    let max_connections = u32::try_from(max_connections).expect("bounded by MAX_STORE_CONNECTIONS");

    let acquire_timeout_secs = optional_bounded_u64(
        store,
        "store.",
        STORE_ACQUIRE_TIMEOUT_FIELD,
        1,
        MAX_STORE_TIMEOUT_SECONDS,
        DEFAULT_STORE_ACQUIRE_TIMEOUT_SECONDS,
    )?;
    let idle_timeout_secs = optional_bounded_u64(
        store,
        "store.",
        STORE_IDLE_TIMEOUT_FIELD,
        1,
        MAX_STORE_IDLE_TIMEOUT_SECONDS,
        DEFAULT_STORE_IDLE_TIMEOUT_SECONDS,
    )?;
    let statement_timeout_secs = optional_bounded_u64(
        store,
        "store.",
        STORE_STATEMENT_TIMEOUT_FIELD,
        1,
        MAX_STORE_TIMEOUT_SECONDS,
        DEFAULT_STORE_STATEMENT_TIMEOUT_SECONDS,
    )?;
    let allow_insecure_tcp = boolean_field(store, "store.", STORE_ALLOW_INSECURE_TCP_FIELD)?;

    Ok(Some(StoreConfig {
        url_source,
        max_connections,
        acquire_timeout: Duration::from_secs(acquire_timeout_secs),
        idle_timeout: Duration::from_secs(idle_timeout_secs),
        statement_timeout: Duration::from_secs(statement_timeout_secs),
        allow_insecure_tcp,
    }))
}

/// The optional table that configures the isolated administrative API listener.
pub(super) const ADMIN_TABLE: &str = "admin";

/// Path to the mode-`0600` SHA-256 verifier file for administrative Bearer
/// tokens.
const ADMIN_TOKEN_VERIFIER_FIELD: &str = "token_verifier";

/// Whether the committed development administrative token fixture is accepted.
const ADMIN_ACCEPT_FIXTURE_FIELD: &str = "accept_fixture_token";

/// Whether the unary administrative gRPC surface is enabled on the `[admin]`
/// listener.
const ADMIN_GRPC_ENABLED_FIELD: &str = "grpc_enabled";

/// The fields that the `admin` table accepts.
const ADMIN_FIELDS: &[&str] = &[
    LISTEN_FIELD,
    ADMIN_TOKEN_VERIFIER_FIELD,
    ADMIN_ACCEPT_FIXTURE_FIELD,
    ADMIN_GRPC_ENABLED_FIELD,
];

/// Parses the optional `[admin]` table into an [`AdminConfig`].
pub(super) fn parse_admin(root: &Table) -> Result<Option<AdminConfig>, Detail> {
    let Some(value) = root.get(ADMIN_TABLE) else {
        return Ok(None);
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(ADMIN_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "admin.", ADMIN_FIELDS)?;

    let listen = socket_addr_field(table, "admin.", LISTEN_FIELD)?;
    let verifier_text = text_field(table, "admin.", ADMIN_TOKEN_VERIFIER_FIELD)?;
    if verifier_text.is_empty() {
        return Err(Detail::field("admin.token_verifier", Problem::Empty));
    }
    let accept_fixture_token = boolean_field(table, "admin.", ADMIN_ACCEPT_FIXTURE_FIELD)?;
    let grpc_enabled = boolean_field(table, "admin.", ADMIN_GRPC_ENABLED_FIELD)?;
    Ok(Some(AdminConfig {
        listen,
        token_verifier: PathBuf::from(verifier_text),
        accept_fixture_token,
        grpc_enabled,
    }))
}

/// The optional table that configures bounded OpenTelemetry OTLP trace export.
pub(super) const TELEMETRY_TABLE: &str = "telemetry";

/// Required OTLP collector endpoint URL.
const TELEMETRY_OTLP_ENDPOINT_FIELD: &str = "otlp_endpoint";

/// Optional OTLP wire transport protocol (`"grpc"` default or `"http"`).
const TELEMETRY_PROTOCOL_FIELD: &str = "protocol";

/// Optional OpenTelemetry `service.name` resource attribute.
const TELEMETRY_SERVICE_NAME_FIELD: &str = "service_name";

/// Optional PEM CA certificate bundle path for verifying `https://` collectors.
const TELEMETRY_CA_BUNDLE_FIELD: &str = "ca_bundle";

/// Optional mode-`0600` or `0400` file holding the outbound `Authorization`
/// header.
const TELEMETRY_AUTH_HEADER_FILE_FIELD: &str = "authorization_header_file";

/// Optional batch flush interval in seconds (`1..=60`).
const TELEMETRY_EXPORT_INTERVAL_FIELD: &str = "export_interval_seconds";

/// Optional bounded span channel capacity (`64..=8192`).
const TELEMETRY_MAX_QUEUE_SIZE_FIELD: &str = "max_queue_size";

/// Optional explicit opt-in permitting non-loopback `http://` OTLP endpoints.
const TELEMETRY_ALLOW_INSECURE_HTTP_FIELD: &str = "allow_insecure_http";

/// The fields that the `telemetry` table accepts.
const TELEMETRY_FIELDS: &[&str] = &[
    TELEMETRY_OTLP_ENDPOINT_FIELD,
    TELEMETRY_PROTOCOL_FIELD,
    TELEMETRY_SERVICE_NAME_FIELD,
    TELEMETRY_CA_BUNDLE_FIELD,
    TELEMETRY_AUTH_HEADER_FILE_FIELD,
    TELEMETRY_EXPORT_INTERVAL_FIELD,
    TELEMETRY_MAX_QUEUE_SIZE_FIELD,
    TELEMETRY_ALLOW_INSECURE_HTTP_FIELD,
];

/// Parses the optional `[telemetry]` table into a validated
/// [`TelemetryConfig`].
pub(super) fn parse_telemetry(root: &Table) -> Result<Option<TelemetryConfig>, Detail> {
    let Some(value) = root.get(TELEMETRY_TABLE) else {
        return Ok(None);
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(TELEMETRY_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "telemetry.", TELEMETRY_FIELDS)?;

    let allow_insecure_http =
        boolean_field(table, "telemetry.", TELEMETRY_ALLOW_INSECURE_HTTP_FIELD)?;
    let otlp_endpoint = text_field(table, "telemetry.", TELEMETRY_OTLP_ENDPOINT_FIELD)?;
    crate::telemetry::OtlpEndpoint::parse(otlp_endpoint, allow_insecure_http).map_err(
        |message| {
            Detail::field(
                "telemetry.otlp_endpoint",
                Problem::TelemetryEndpoint(message),
            )
        },
    )?;

    let protocol = match table.get(TELEMETRY_PROTOCOL_FIELD) {
        None => TelemetryProtocol::Grpc,
        Some(Value::String(raw)) => match raw.as_str() {
            "grpc" => TelemetryProtocol::Grpc,
            "http" => TelemetryProtocol::Http,
            _ => {
                return Err(Detail::field(
                    "telemetry.protocol",
                    Problem::TelemetryProtocol,
                ));
            }
        },
        Some(_) => return Err(Detail::field("telemetry.protocol", Problem::NotText)),
    };

    let service_name = match table.get(TELEMETRY_SERVICE_NAME_FIELD) {
        None => DEFAULT_TELEMETRY_SERVICE_NAME.to_owned(),
        Some(Value::String(raw)) => {
            if raw.is_empty()
                || raw.len() > MAX_TELEMETRY_SERVICE_NAME_BYTES
                || raw.bytes().any(|b| b <= 0x1F || b == 0x7F)
            {
                return Err(Detail::field(
                    "telemetry.service_name",
                    Problem::TelemetryServiceName,
                ));
            }
            raw.clone()
        }
        Some(_) => return Err(Detail::field("telemetry.service_name", Problem::NotText)),
    };

    let ca_bundle =
        optional_non_empty_text(table, "telemetry.", TELEMETRY_CA_BUNDLE_FIELD)?.map(PathBuf::from);
    let authorization_header_file =
        optional_non_empty_text(table, "telemetry.", TELEMETRY_AUTH_HEADER_FILE_FIELD)?
            .map(PathBuf::from);

    let export_interval_secs = optional_bounded_u64(
        table,
        "telemetry.",
        TELEMETRY_EXPORT_INTERVAL_FIELD,
        MIN_TELEMETRY_EXPORT_INTERVAL_SECONDS,
        MAX_TELEMETRY_EXPORT_INTERVAL_SECONDS,
        DEFAULT_TELEMETRY_EXPORT_INTERVAL_SECONDS,
    )?;
    let max_queue_size_u64 = optional_bounded_u64(
        table,
        "telemetry.",
        TELEMETRY_MAX_QUEUE_SIZE_FIELD,
        u64::try_from(MIN_TELEMETRY_MAX_QUEUE_SIZE).expect("constant fits u64"),
        u64::try_from(MAX_TELEMETRY_MAX_QUEUE_SIZE).expect("constant fits u64"),
        u64::try_from(DEFAULT_TELEMETRY_MAX_QUEUE_SIZE).expect("constant fits u64"),
    )?;
    let max_queue_size =
        usize::try_from(max_queue_size_u64).expect("bounded queue size fits usize");

    Ok(Some(TelemetryConfig {
        otlp_endpoint: otlp_endpoint.to_owned(),
        protocol,
        service_name,
        ca_bundle,
        authorization_header_file,
        export_interval: Duration::from_secs(export_interval_secs),
        max_queue_size,
        allow_insecure_http,
    }))
}
