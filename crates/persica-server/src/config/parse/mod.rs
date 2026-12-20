//! Strict TOML configuration parser and core section validators.

mod clients;
mod federation;
mod infra;
mod toml_util;

use std::collections::HashSet;
use std::path::PathBuf;

use carozo::{
    Argon2Params, DEFAULT_DPOP_NONCE_LIFETIME_SECONDS, DEFAULT_LOCKOUT_DURATION_SECONDS,
    DEFAULT_LOCKOUT_MAX_ATTEMPTS, DEFAULT_LOCKOUT_WINDOW_SECONDS,
    DEFAULT_PAR_REQUEST_LIFETIME_SECONDS, Issuer, KeyId, Lifetime, LockoutPolicy,
    MAX_DPOP_NONCE_LIFETIME_SECONDS, MAX_LOCKOUT_MAX_ATTEMPTS, MAX_LOCKOUT_SECONDS,
    MAX_PAR_REQUEST_LIFETIME_SECONDS, MIN_DPOP_NONCE_LIFETIME_SECONDS,
    MIN_PAR_REQUEST_LIFETIME_SECONDS, Policy, PolicyLifetimes, WebAuthnPolicy, WebAuthnPolicyError,
};
use toml::{Table, Value};

use crate::cors::{CorsConfig, Origin};
use crate::rate_limit::{
    DEFAULT_ADMIN_REQUESTS_PER_MINUTE, DEFAULT_PUBLIC_REQUESTS_PER_MINUTE, MAX_REQUESTS_PER_MINUTE,
    RateLimitConfig,
};

use super::error::{Detail, Problem};
use super::types::{
    BrandingConfig, Config, DEFAULT_SERVER_MAX_CONNECTIONS, DpopConfig, EntropySource, KeysConfig,
    MAX_BRANDING_TITLE_BYTES, MAX_SERVER_CONNECTIONS,
};

use clients::{CLIENTS_TABLE, PRINCIPALS_TABLE, parse_clients, parse_principals};
use federation::{
    CIMD_TABLE, FEDERATION_TABLE, TRUSTED_ISSUERS_TABLE, parse_cimd, parse_federation,
    parse_trusted_issuers,
};
use infra::{
    ADMIN_TABLE, MTLS_TABLE, STORE_TABLE, TELEMETRY_TABLE, TLS_TABLE, parse_admin, parse_mtls,
    parse_store, parse_telemetry, parse_tls,
};
use toml_util::{
    ENTROPY_FIELD, boolean_field, boolean_field_with_default, entropy_field, lifetime_field,
    optional_bounded_u64, optional_lifetime_field, optional_non_empty_text, reject_unknown,
    socket_addr_field, table, text_array, text_field,
};

/// The field that names a listening socket address.
pub(super) const LISTEN_FIELD: &str = "listen";

/// The optional field that bounds concurrent connections on a listener.
pub(super) const SERVER_MAX_CONNECTIONS_FIELD: &str = "max_connections";

/// The field that accepts a development key fixture.
pub(super) const ACCEPT_FIXTURE_FIELD: &str = "accept_fixture_key";

/// Maximum number of verify-only keys allowed in `[keys].verify_only`.
pub(in crate::config) const MAX_VERIFY_ONLY_KEYS: usize = crate::keys::MAX_PUBLISHED_KEYS - 1;

/// The field that names the issuer identifier.
const ISSUER_FIELD: &str = "issuer";

/// The field that acknowledges the counting entropy source.
const ACCEPT_COUNTER_ENTROPY_FIELD: &str = "accept_counter_entropy";

/// The fields that the `server` table accepts.
const SERVER_FIELDS: &[&str] = &[
    LISTEN_FIELD,
    ISSUER_FIELD,
    SERVER_MAX_CONNECTIONS_FIELD,
    ENTROPY_FIELD,
    ACCEPT_COUNTER_ENTROPY_FIELD,
];

/// The field that names the access token lifetime.
const ACCESS_TOKEN_FIELD: &str = "access_token_lifetime_seconds";

/// The field that names the refresh token lifetime.
const REFRESH_TOKEN_FIELD: &str = "refresh_token_lifetime_seconds";

/// The field that names the authorization code lifetime.
const AUTHORIZATION_CODE_FIELD: &str = "authorization_code_lifetime_seconds";

/// The field that names the identifier token lifetime.
const ID_TOKEN_FIELD: &str = "id_token_lifetime_seconds";

/// The optional field that names the parked authorization request lifetime.
const PARKED_REQUEST_FIELD: &str = "parked_request_lifetime_seconds";

/// The optional field that names the authenticated session lifetime.
const SESSION_FIELD: &str = "session_lifetime_seconds";

/// The optional field that names the pushed authorization request URI lifetime.
const PAR_REQUEST_LIFETIME_FIELD: &str = "par_request_lifetime_seconds";

/// The optional field that requires Pushed Authorization Requests server-wide.
const REQUIRE_PAR_FIELD: &str = "require_pushed_authorization_requests";

/// The default lifetime of a parked authorization request when omitted from the
/// configuration, in seconds.
const DEFAULT_PARKED_REQUEST_LIFETIME_SECONDS: u64 = 300;

/// The fields that the `policy` table accepts.
const POLICY_FIELDS: &[&str] = &[
    ACCESS_TOKEN_FIELD,
    REFRESH_TOKEN_FIELD,
    AUTHORIZATION_CODE_FIELD,
    ID_TOKEN_FIELD,
    PARKED_REQUEST_FIELD,
    SESSION_FIELD,
    PAR_REQUEST_LIFETIME_FIELD,
    REQUIRE_PAR_FIELD,
];

/// The table that names where the signing key lives.
const KEYS_TABLE: &str = "keys";

/// The field that names the directory that holds the key files.
const DIRECTORY_FIELD: &str = "directory";

/// The field that names the key that the server signs with.
const ACTIVE_FIELD: &str = "active";

/// The optional field that lists staged or retiring verify-only key
/// identifiers.
const VERIFY_ONLY_FIELD: &str = "verify_only";

/// The fields that the `keys` table accepts.
const KEYS_FIELDS: &[&str] = &[
    DIRECTORY_FIELD,
    ACTIVE_FIELD,
    VERIFY_ONLY_FIELD,
    ACCEPT_FIXTURE_FIELD,
];

/// The fields that the document accepts at its root.
const ROOT_FIELDS: &[&str] = &[
    "server",
    "policy",
    DPOP_TABLE,
    PASSWORDS_TABLE,
    WEBAUTHN_TABLE,
    LOCKOUT_TABLE,
    RATE_LIMIT_TABLE,
    ADMIN_TABLE,
    MTLS_TABLE,
    FEDERATION_TABLE,
    CIMD_TABLE,
    BRANDING_TABLE,
    TELEMETRY_TABLE,
    STORE_TABLE,
    KEYS_TABLE,
    TLS_TABLE,
    CLIENTS_TABLE,
    TRUSTED_ISSUERS_TABLE,
    PRINCIPALS_TABLE,
    CORS_TABLE,
];

/// Parses the whole document with no backing file path.
pub(super) fn parse_document(text: &str) -> Result<Config, Detail> {
    let root: Table = text
        .parse()
        .map_err(|error: toml::de::Error| Detail::Malformed {
            message: error.to_string(),
        })?;

    reject_unknown(&root, "", ROOT_FIELDS)?;
    let server = table(&root, "server")?;
    let policy_table = table(&root, "policy")?;
    reject_unknown(server, "server.", SERVER_FIELDS)?;
    reject_unknown(policy_table, "policy.", POLICY_FIELDS)?;

    let keys_table = table(&root, KEYS_TABLE)?;
    reject_unknown(keys_table, "keys.", KEYS_FIELDS)?;

    let listen = socket_addr_field(server, "server.", LISTEN_FIELD)?;

    let issuer_text = text_field(server, "server.", ISSUER_FIELD)?;
    let issuer = Issuer::parse(issuer_text)
        .map_err(|error| Detail::field("server.issuer", Problem::Issuer { error }))?;
    if !matches!(issuer.path(), "" | "/") {
        return Err(Detail::field("server.issuer", Problem::IssuerPath));
    }

    let max_connections = optional_bounded_u64(
        server,
        "server.",
        SERVER_MAX_CONNECTIONS_FIELD,
        1,
        MAX_SERVER_CONNECTIONS as u64,
        DEFAULT_SERVER_MAX_CONNECTIONS as u64,
    )?;
    let max_connections =
        usize::try_from(max_connections).expect("bounded by MAX_SERVER_CONNECTIONS");

    let (dpop, dpop_require_nonce, dpop_nonce_lifetime) = parse_dpop(&root)?;
    let argon2_cost = parse_passwords(&root)?;
    let policy = parse_policy(
        policy_table,
        dpop_require_nonce,
        dpop_nonce_lifetime,
        argon2_cost,
    )?;

    let keys = parse_keys(keys_table)?;
    let store = parse_store(&root)?;
    let tls_table = table(&root, TLS_TABLE)?;
    let tls = parse_tls(tls_table, store.is_some())?;

    let (clients, client_secrets, client_jwks) = parse_clients(&root)?;
    let trusted_issuers = parse_trusted_issuers(&root)?;
    let principals = parse_principals(&root)?;
    let cors = parse_cors(&root)?;
    let webauthn = parse_webauthn(&root)?;
    let lockout = parse_lockout(&root)?;
    let rate_limit = parse_rate_limit(&root)?;
    let admin = parse_admin(&root)?;
    let mtls = parse_mtls(&root, max_connections)?;
    let federation = parse_federation(&root)?;
    let cimd = parse_cimd(&root)?;
    let policy = policy.with_cimd_supported(cimd.is_some());
    let branding = parse_branding(&root)?;
    let telemetry = parse_telemetry(&root)?;
    let entropy = entropy_field(server)?;
    let accept_counter_entropy = boolean_field(server, "server.", ACCEPT_COUNTER_ENTROPY_FIELD)?;
    if entropy == EntropySource::Counter && !accept_counter_entropy {
        return Err(Detail::field(
            format!("server.{ACCEPT_COUNTER_ENTROPY_FIELD}"),
            Problem::PredictableEntropy,
        ));
    }

    Ok(Config {
        listen,
        max_connections,
        issuer,
        policy,
        dpop,
        lockout,
        rate_limit,
        admin,
        mtls,
        federation,
        cimd,
        branding,
        telemetry,
        keys,
        tls,
        clients,
        client_secrets,
        client_jwks,
        trusted_issuers,
        principals,
        cors,
        webauthn,
        store,
        entropy,
        accept_counter_entropy,
    })
}

/// Parses the `[policy]` table and folds in DPoP and Argon2 policy parameters.
fn parse_policy(
    policy: &Table,
    dpop_require_nonce: bool,
    dpop_nonce_lifetime: Lifetime,
    argon2_cost: Argon2Params,
) -> Result<Policy, Detail> {
    let access_token_lifetime = lifetime_field(policy, "policy.", ACCESS_TOKEN_FIELD)?;
    let refresh_token_lifetime = lifetime_field(policy, "policy.", REFRESH_TOKEN_FIELD)?;
    let authorization_code_lifetime = lifetime_field(policy, "policy.", AUTHORIZATION_CODE_FIELD)?;
    let id_token_lifetime = lifetime_field(policy, "policy.", ID_TOKEN_FIELD)?;
    let parked_request_lifetime = optional_lifetime_field(policy, "policy.", PARKED_REQUEST_FIELD)?
        .unwrap_or_else(|| {
            Lifetime::from_secs(DEFAULT_PARKED_REQUEST_LIFETIME_SECONDS)
                .expect("the default parked request lifetime is in range")
        });
    let session_lifetime = optional_lifetime_field(policy, "policy.", SESSION_FIELD)?
        .unwrap_or(refresh_token_lifetime);
    let par_request_lifetime_seconds = optional_bounded_u64(
        policy,
        "policy.",
        PAR_REQUEST_LIFETIME_FIELD,
        MIN_PAR_REQUEST_LIFETIME_SECONDS,
        MAX_PAR_REQUEST_LIFETIME_SECONDS,
        DEFAULT_PAR_REQUEST_LIFETIME_SECONDS,
    )?;
    let par_request_lifetime = Lifetime::from_secs(par_request_lifetime_seconds)
        .expect("bounded PAR lifetime fits Lifetime");
    let require_pushed_authorization_requests =
        boolean_field(policy, "policy.", REQUIRE_PAR_FIELD)?;
    Ok(Policy::new(PolicyLifetimes {
        access_token: access_token_lifetime,
        refresh_token: refresh_token_lifetime,
        authorization_code: authorization_code_lifetime,
        identifier_token: id_token_lifetime,
        parked_request: parked_request_lifetime,
        session: session_lifetime,
    })
    .with_par_request_lifetime(par_request_lifetime)
    .expect("bounded PAR lifetime satisfies Policy bounds")
    .with_require_pushed_authorization_requests(require_pushed_authorization_requests)
    .with_dpop_require_nonce(dpop_require_nonce)
    .with_dpop_nonce_lifetime(dpop_nonce_lifetime)
    .expect("bounded DPoP nonce lifetime satisfies Policy bounds")
    .with_argon2_cost(argon2_cost))
}

/// Parses the `[keys]` table into a validated [`KeysConfig`].
fn parse_keys(keys_table: &Table) -> Result<KeysConfig, Detail> {
    let directory_text = text_field(keys_table, "keys.", DIRECTORY_FIELD)?;
    if directory_text.is_empty() {
        return Err(Detail::field("keys.directory", Problem::Empty));
    }
    let active_text = text_field(keys_table, "keys.", ACTIVE_FIELD)?;
    let active = KeyId::parse(active_text)
        .map_err(|error| Detail::field("keys.active", Problem::KeyId { error }))?;
    let verify_only = parse_verify_only_keys(keys_table, &active)?;
    Ok(KeysConfig {
        directory: PathBuf::from(directory_text),
        active,
        verify_only,
        accept_fixture_key: boolean_field(keys_table, "keys.", ACCEPT_FIXTURE_FIELD)?,
    })
}

/// Parses the optional `keys.verify_only` list of staged or retiring key
/// identifiers, rejecting duplicates, overlap with `active`, or more than
/// [`MAX_VERIFY_ONLY_KEYS`] entries.
fn parse_verify_only_keys(table: &Table, active: &KeyId) -> Result<Vec<KeyId>, Detail> {
    let Some(value) = table.get(VERIFY_ONLY_FIELD) else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(Detail::field("keys.verify_only", Problem::NotTextArray));
    };
    if items.len() > MAX_VERIFY_ONLY_KEYS {
        return Err(Detail::field(
            "keys.verify_only",
            Problem::TooManyVerifyOnlyKeys,
        ));
    }
    let mut keys = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        let field = format!("keys.verify_only[{index}]");
        let Some(raw) = item.as_str() else {
            return Err(Detail::field(field, Problem::NotTextArray));
        };
        let kid = KeyId::parse(raw)
            .map_err(|error| Detail::field(field.clone(), Problem::KeyId { error }))?;
        if &kid == active || keys.contains(&kid) {
            return Err(Detail::field(field, Problem::DuplicateKeyId));
        }
        keys.push(kid);
    }
    Ok(keys)
}

/// The optional table that configures RFC 9449 DPoP nonce rotation.
const DPOP_TABLE: &str = "dpop";

/// Whether DPoP proofs must carry a fresh server-issued `DPoP-Nonce` claim.
const DPOP_REQUIRE_NONCE_FIELD: &str = "require_nonce";

/// Acceptance lifetime of stateless HMAC-SHA256 `DPoP-Nonce` tokens, in
/// seconds.
const DPOP_NONCE_LIFETIME_FIELD: &str = "nonce_lifetime_seconds";

/// Path to an optional mode-`0600` file holding a 43-character base64url
/// 32-byte HMAC-SHA256 key for stateless `DPoP-Nonce` rotation.
const DPOP_NONCE_SECRET_FIELD: &str = "nonce_secret";

/// Whether the committed development fixture DPoP nonce secret is accepted.
const DPOP_ACCEPT_FIXTURE_NONCE_SECRET_FIELD: &str = "accept_fixture_nonce_secret";

/// The fields that the `dpop` table accepts.
const DPOP_FIELDS: &[&str] = &[
    DPOP_REQUIRE_NONCE_FIELD,
    DPOP_NONCE_LIFETIME_FIELD,
    DPOP_NONCE_SECRET_FIELD,
    DPOP_ACCEPT_FIXTURE_NONCE_SECRET_FIELD,
];

/// Parses the optional `[dpop]` table into a [`DpopConfig`] and policy bounds.
fn parse_dpop(root: &Table) -> Result<(DpopConfig, bool, Lifetime), Detail> {
    let default_lifetime = Lifetime::from_secs(DEFAULT_DPOP_NONCE_LIFETIME_SECONDS)
        .expect("default DPoP nonce lifetime fits Lifetime");
    let Some(value) = root.get(DPOP_TABLE) else {
        return Ok((DpopConfig::default(), true, default_lifetime));
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(DPOP_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "dpop.", DPOP_FIELDS)?;

    let require_nonce = boolean_field_with_default(table, "dpop.", DPOP_REQUIRE_NONCE_FIELD, true)?;
    let nonce_lifetime_secs = optional_bounded_u64(
        table,
        "dpop.",
        DPOP_NONCE_LIFETIME_FIELD,
        MIN_DPOP_NONCE_LIFETIME_SECONDS,
        MAX_DPOP_NONCE_LIFETIME_SECONDS,
        DEFAULT_DPOP_NONCE_LIFETIME_SECONDS,
    )?;
    let nonce_lifetime =
        Lifetime::from_secs(nonce_lifetime_secs).expect("bounded DPoP nonce lifetime fits");
    let nonce_secret =
        optional_non_empty_text(table, "dpop.", DPOP_NONCE_SECRET_FIELD)?.map(PathBuf::from);
    let accept_fixture_nonce_secret =
        boolean_field(table, "dpop.", DPOP_ACCEPT_FIXTURE_NONCE_SECRET_FIELD)?;
    if accept_fixture_nonce_secret && nonce_secret.is_none() {
        return Err(Detail::field(
            format!("dpop.{DPOP_ACCEPT_FIXTURE_NONCE_SECRET_FIELD}"),
            Problem::FixtureNonceSecretWithoutPath,
        ));
    }

    Ok((
        DpopConfig {
            nonce_secret,
            accept_fixture_nonce_secret,
        },
        require_nonce,
        nonce_lifetime,
    ))
}

/// The optional table that configures password verification cost parity.
const PASSWORDS_TABLE: &str = "passwords";

/// Memory cost in kibibytes for unknown-account dummy Argon2id verification.
const PASSWORDS_MEMORY_FIELD: &str = "argon2_memory_kib";

/// Time cost in passes for unknown-account dummy Argon2id verification.
const PASSWORDS_TIME_FIELD: &str = "argon2_time_cost";

/// Parallelism in lanes for unknown-account dummy Argon2id verification.
const PASSWORDS_PARALLELISM_FIELD: &str = "argon2_parallelism";

/// The fields that the `passwords` table accepts.
const PASSWORDS_FIELDS: &[&str] = &[
    PASSWORDS_MEMORY_FIELD,
    PASSWORDS_TIME_FIELD,
    PASSWORDS_PARALLELISM_FIELD,
];

/// Parses the optional `[passwords]` table into validated [`Argon2Params`].
fn parse_passwords(root: &Table) -> Result<Argon2Params, Detail> {
    let Some(value) = root.get(PASSWORDS_TABLE) else {
        return Ok(Argon2Params::floor());
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(PASSWORDS_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "passwords.", PASSWORDS_FIELDS)?;
    let memory_kib = optional_bounded_u64(
        table,
        "passwords.",
        PASSWORDS_MEMORY_FIELD,
        u64::from(carozo_crypto::MEMORY_FLOOR_KIB),
        u64::from(carozo_crypto::MEMORY_CEILING_KIB),
        u64::from(carozo_crypto::MEMORY_FLOOR_KIB),
    )?;
    let time_cost = optional_bounded_u64(
        table,
        "passwords.",
        PASSWORDS_TIME_FIELD,
        u64::from(carozo_crypto::TIME_FLOOR),
        u64::from(carozo_crypto::TIME_CEILING),
        u64::from(carozo_crypto::TIME_FLOOR),
    )?;
    let parallelism = optional_bounded_u64(
        table,
        "passwords.",
        PASSWORDS_PARALLELISM_FIELD,
        u64::from(carozo_crypto::PARALLELISM_FLOOR),
        u64::from(carozo_crypto::PARALLELISM_CEILING),
        u64::from(carozo_crypto::PARALLELISM_FLOOR),
    )?;
    let memory_kib = u32::try_from(memory_kib).expect("bounded by MEMORY_CEILING_KIB");
    let time_cost = u32::try_from(time_cost).expect("bounded by TIME_CEILING");
    let parallelism = u32::try_from(parallelism).expect("bounded by PARALLELISM_CEILING");
    Ok(Argon2Params::new(memory_kib, time_cost, parallelism)
        .expect("bounded password fields satisfy Argon2Params invariants"))
}

/// The optional table that configures WebAuthn resident passkey ceremonies.
const WEBAUTHN_TABLE: &str = "webauthn";

/// Relying Party domain identifier (`rp_id`).
const WEBAUTHN_RP_ID_FIELD: &str = "rp_id";

/// Relying Party display name (`rp_name`).
const WEBAUTHN_RP_NAME_FIELD: &str = "rp_name";

/// Exact allowed HTTPS origins for WebAuthn ceremonies.
const WEBAUTHN_ALLOWED_ORIGINS_FIELD: &str = "allowed_origins";

/// The fields that the `webauthn` table accepts.
const WEBAUTHN_FIELDS: &[&str] = &[
    WEBAUTHN_RP_ID_FIELD,
    WEBAUTHN_RP_NAME_FIELD,
    WEBAUTHN_ALLOWED_ORIGINS_FIELD,
];

/// Parses the optional `[webauthn]` table into a validated [`WebAuthnPolicy`].
fn parse_webauthn(root: &Table) -> Result<Option<WebAuthnPolicy>, Detail> {
    let Some(value) = root.get(WEBAUTHN_TABLE) else {
        return Ok(None);
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(WEBAUTHN_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "webauthn.", WEBAUTHN_FIELDS)?;

    let rp_id = text_field(table, "webauthn.", WEBAUTHN_RP_ID_FIELD)?.to_owned();
    let rp_name = text_field(table, "webauthn.", WEBAUTHN_RP_NAME_FIELD)?.to_owned();
    let origins = text_array(table, "webauthn.", WEBAUTHN_ALLOWED_ORIGINS_FIELD)?
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();

    let policy = WebAuthnPolicy::new(rp_id, rp_name, origins).map_err(|error| {
        let field = match error {
            WebAuthnPolicyError::InvalidRpId => "webauthn.rp_id",
            WebAuthnPolicyError::InvalidRpName => "webauthn.rp_name",
            WebAuthnPolicyError::EmptyAllowedOrigins
            | WebAuthnPolicyError::TooManyAllowedOrigins
            | WebAuthnPolicyError::InvalidOrigin
            | WebAuthnPolicyError::DuplicateOrigin
            | WebAuthnPolicyError::OriginHostMismatch => "webauthn.allowed_origins",
        };
        Detail::field(field, Problem::WebAuthn { error })
    })?;
    Ok(Some(policy))
}

/// The optional table that configures sign-in lockout thresholds.
const LOCKOUT_TABLE: &str = "lockout";

/// Maximum failed sign-in attempts admitted within one counting window.
const LOCKOUT_MAX_ATTEMPTS_FIELD: &str = "max_attempts";

/// Counting window for failed sign-in attempts, in seconds.
const LOCKOUT_WINDOW_FIELD: &str = "window_seconds";

/// Lockout cooldown duration after hitting `max_attempts`, in seconds.
const LOCKOUT_DURATION_FIELD: &str = "lockout_seconds";

/// The fields that the `lockout` table accepts.
const LOCKOUT_FIELDS: &[&str] = &[
    LOCKOUT_MAX_ATTEMPTS_FIELD,
    LOCKOUT_WINDOW_FIELD,
    LOCKOUT_DURATION_FIELD,
];

/// Parses the optional `[lockout]` table into a validated [`LockoutPolicy`].
fn parse_lockout(root: &Table) -> Result<LockoutPolicy, Detail> {
    let Some(value) = root.get(LOCKOUT_TABLE) else {
        return Ok(LockoutPolicy::default());
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(LOCKOUT_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "lockout.", LOCKOUT_FIELDS)?;
    let max_attempts = optional_bounded_u64(
        table,
        "lockout.",
        LOCKOUT_MAX_ATTEMPTS_FIELD,
        1,
        u64::from(MAX_LOCKOUT_MAX_ATTEMPTS),
        u64::from(DEFAULT_LOCKOUT_MAX_ATTEMPTS),
    )?;
    let window_secs = optional_bounded_u64(
        table,
        "lockout.",
        LOCKOUT_WINDOW_FIELD,
        1,
        MAX_LOCKOUT_SECONDS,
        DEFAULT_LOCKOUT_WINDOW_SECONDS,
    )?;
    let duration_secs = optional_bounded_u64(
        table,
        "lockout.",
        LOCKOUT_DURATION_FIELD,
        1,
        MAX_LOCKOUT_SECONDS,
        DEFAULT_LOCKOUT_DURATION_SECONDS,
    )?;
    let max_attempts = u32::try_from(max_attempts).expect("bounded by MAX_LOCKOUT_MAX_ATTEMPTS");
    let window = Lifetime::from_secs(window_secs).expect("bounded lockout window fits Lifetime");
    let lockout_duration =
        Lifetime::from_secs(duration_secs).expect("bounded lockout duration fits Lifetime");
    Ok(LockoutPolicy::new(max_attempts, window, lockout_duration)
        .expect("bounded lockout fields satisfy LockoutPolicy invariants"))
}

/// The optional table that configures per-peer HTTP rate limits.
const RATE_LIMIT_TABLE: &str = "rate_limit";

/// Per-peer requests per minute on public protocol endpoints.
const RATE_LIMIT_PUBLIC_FIELD: &str = "public_requests_per_minute";

/// Per-peer requests per minute on administrative endpoints.
const RATE_LIMIT_ADMIN_FIELD: &str = "admin_requests_per_minute";

/// The fields that the `rate_limit` table accepts.
const RATE_LIMIT_FIELDS: &[&str] = &[RATE_LIMIT_PUBLIC_FIELD, RATE_LIMIT_ADMIN_FIELD];

/// Parses the optional `[rate_limit]` table into a [`RateLimitConfig`].
fn parse_rate_limit(root: &Table) -> Result<RateLimitConfig, Detail> {
    let Some(value) = root.get(RATE_LIMIT_TABLE) else {
        return Ok(RateLimitConfig::default());
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(RATE_LIMIT_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "rate_limit.", RATE_LIMIT_FIELDS)?;
    let public = optional_bounded_u64(
        table,
        "rate_limit.",
        RATE_LIMIT_PUBLIC_FIELD,
        1,
        u64::from(MAX_REQUESTS_PER_MINUTE),
        u64::from(DEFAULT_PUBLIC_REQUESTS_PER_MINUTE),
    )?;
    let admin = optional_bounded_u64(
        table,
        "rate_limit.",
        RATE_LIMIT_ADMIN_FIELD,
        1,
        u64::from(MAX_REQUESTS_PER_MINUTE),
        u64::from(DEFAULT_ADMIN_REQUESTS_PER_MINUTE),
    )?;
    Ok(RateLimitConfig::new(
        u32::try_from(public).expect("bounded by MAX_REQUESTS_PER_MINUTE"),
        u32::try_from(admin).expect("bounded by MAX_REQUESTS_PER_MINUTE"),
    ))
}

/// The table that registers the origins that a page can read from.
const CORS_TABLE: &str = "cors";

/// The field that lists the origins that a page can read from.
const ORIGINS_FIELD: &str = "origins";

/// The fields that the `cors` table accepts.
const CORS_FIELDS: &[&str] = &[ORIGINS_FIELD];

/// Parses the `[cors]` table, or returns an empty set when the document omits
/// the table.
///
/// Duplicate origins are refused so the document lists one entry per origin.
fn parse_cors(root: &Table) -> Result<CorsConfig, Detail> {
    let Some(value) = root.get(CORS_TABLE) else {
        return Ok(CorsConfig::empty());
    };
    let Value::Table(table) = value else {
        return Err(Detail::field(CORS_TABLE, Problem::NotTable));
    };
    reject_unknown(table, &format!("{CORS_TABLE}."), CORS_FIELDS)?;
    let texts = text_array(table, &format!("{CORS_TABLE}."), ORIGINS_FIELD)?;
    let mut origins = Vec::with_capacity(texts.len());
    let mut seen: HashSet<String> = HashSet::new();
    for text in texts {
        let origin = Origin::parse(text).map_err(|error| {
            Detail::field(
                format!("{CORS_TABLE}.{ORIGINS_FIELD}"),
                Problem::Origin { error },
            )
        })?;
        if !seen.insert(origin.as_str().to_owned()) {
            return Err(Detail::field(
                format!("{CORS_TABLE}.{ORIGINS_FIELD}"),
                Problem::DuplicateOrigin,
            ));
        }
        origins.push(origin);
    }
    Ok(CorsConfig::new(origins))
}

/// The optional table that configures interactive HTML page branding.
const BRANDING_TABLE: &str = "branding";

/// Optional deployment title rendered inside interactive page `<title>` tags.
const BRANDING_TITLE_FIELD: &str = "title";

/// Optional path to a bounded static CSS override stylesheet.
const BRANDING_OVERRIDE_CSS_FIELD: &str = "override_css";

/// The fields that the `branding` table accepts.
const BRANDING_FIELDS: &[&str] = &[BRANDING_TITLE_FIELD, BRANDING_OVERRIDE_CSS_FIELD];

/// Parses the optional `[branding]` table into a validated [`BrandingConfig`].
fn parse_branding(root: &Table) -> Result<BrandingConfig, Detail> {
    let Some(value) = root.get(BRANDING_TABLE) else {
        return Ok(BrandingConfig::default());
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(BRANDING_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "branding.", BRANDING_FIELDS)?;

    let title = match table.get(BRANDING_TITLE_FIELD) {
        None => None,
        Some(Value::String(raw)) => {
            if raw.is_empty()
                || raw.len() > MAX_BRANDING_TITLE_BYTES
                || raw.bytes().any(|b| b <= 0x1F || b == 0x7F)
            {
                return Err(Detail::field("branding.title", Problem::BrandingTitle));
            }
            Some(raw.clone())
        }
        Some(_) => return Err(Detail::field("branding.title", Problem::NotText)),
    };
    let override_css = optional_non_empty_text(table, "branding.", BRANDING_OVERRIDE_CSS_FIELD)?
        .map(PathBuf::from);
    Ok(BrandingConfig {
        title,
        override_css,
    })
}
