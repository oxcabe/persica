//! TOML parsers for `[federation]`, `[cimd]`, and `[[trusted_issuers]]`.

use core::time::Duration;
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

use carozo::{
    Audience, CimdPolicy, DEFAULT_EXTERNAL_MAX_TOKEN_AGE_SECONDS, ExternalIssuerUrl,
    ExternalKeySet, ExternalKeySource, ExternalReplayPolicy, HttpsEndpointUrl, Lifetime,
    MAX_EXTERNAL_MAX_TOKEN_AGE_SECONDS, MIN_EXTERNAL_MAX_TOKEN_AGE_SECONDS, Scope,
    SubjectMatchRule, TrustedIssuer, TrustedIssuerId, TrustedIssuerSpec,
};
use toml::{Table, Value};

use crate::client_metadata::CimdTrustMode;
use crate::draft_validation::{
    ExternalGrantParseError, SubjectMatchParseError, parse_authorization_details_types,
    parse_external_algorithms, parse_external_allowed_grants,
    parse_subject_match_rule as validate_subject_match_rule,
};

use super::super::error::{Detail, Problem};
use super::super::types::{
    CimdConfig, DEFAULT_FEDERATION_REFRESH_COOLDOWN_SECONDS, FederationConfig,
    MAX_FEDERATION_REFRESH_COOLDOWN_SECONDS, MIN_FEDERATION_REFRESH_COOLDOWN_SECONDS,
    TrustedIssuerConfig, TrustedIssuerKeySourceConfig,
};
use super::toml_util::{
    boolean_field, boolean_field_with_default, optional_bounded_u64, optional_lifetime_field,
    optional_non_empty_text, optional_non_empty_text_array, optional_text_array, reject_unknown,
    text_array, text_field,
};

/// The optional table that configures outbound federated JWKS fetching.
pub(super) const FEDERATION_TABLE: &str = "federation";

/// Optional PEM CA bundle path for outbound JWKS HTTPS connections.
const FEDERATION_JWKS_CA_BUNDLE_FIELD: &str = "jwks_ca_bundle";

/// Optional test-only opt-in permitting non-global JWKS destination IPs.
const FEDERATION_ALLOW_PRIVATE_FIELD: &str = "allow_private_jwks_for_tests";

/// Optional per-issuer minimum refresh cooldown on unknown-`kid` misses.
const FEDERATION_COOLDOWN_FIELD: &str = "jwks_refresh_cooldown_seconds";

/// Optional opt-in permitting TLS 1.3 HTTP/1.1 fallback for outbound JWKS
/// fetches (default `false`).
const FEDERATION_ALLOW_HTTP1_FALLBACK_FIELD: &str = "allow_http1_fallback";

/// The fields that the `federation` table accepts.
const FEDERATION_FIELDS: &[&str] = &[
    FEDERATION_JWKS_CA_BUNDLE_FIELD,
    FEDERATION_ALLOW_PRIVATE_FIELD,
    FEDERATION_COOLDOWN_FIELD,
    FEDERATION_ALLOW_HTTP1_FALLBACK_FIELD,
];

/// Parses the optional `[federation]` table into a [`FederationConfig`].
pub(super) fn parse_federation(root: &Table) -> Result<FederationConfig, Detail> {
    let Some(value) = root.get(FEDERATION_TABLE) else {
        return Ok(FederationConfig::default());
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(FEDERATION_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "federation.", FEDERATION_FIELDS)?;

    let jwks_ca_bundle =
        optional_non_empty_text(table, "federation.", FEDERATION_JWKS_CA_BUNDLE_FIELD)?
            .map(PathBuf::from);
    let allow_private_jwks_for_tests =
        boolean_field(table, "federation.", FEDERATION_ALLOW_PRIVATE_FIELD)?;
    let cooldown_secs = optional_bounded_u64(
        table,
        "federation.",
        FEDERATION_COOLDOWN_FIELD,
        MIN_FEDERATION_REFRESH_COOLDOWN_SECONDS,
        MAX_FEDERATION_REFRESH_COOLDOWN_SECONDS,
        DEFAULT_FEDERATION_REFRESH_COOLDOWN_SECONDS,
    )?;
    let allow_http1_fallback =
        boolean_field(table, "federation.", FEDERATION_ALLOW_HTTP1_FALLBACK_FIELD)?;

    Ok(FederationConfig {
        jwks_ca_bundle,
        allow_private_jwks_for_tests,
        jwks_refresh_cooldown: Duration::from_secs(cooldown_secs),
        allow_http1_fallback,
    })
}

/// The optional table that configures Client ID Metadata Document (CIMD)
/// resolution.
pub(super) const CIMD_TABLE: &str = "cimd";

/// Whether URL-formatted `client_id` metadata document resolution is enabled.
const CIMD_ENABLED_FIELD: &str = "enabled";

/// CIMD host trust mode (`"allowlist"` or `"public"`).
const CIMD_MODE_FIELD: &str = "mode";

/// Allowed hostnames when `[cimd].mode = "allowlist"`.
const CIMD_ALLOWED_HOSTS_FIELD: &str = "allowed_hosts";

/// Explicitly denied hostnames rejected before any outbound fetch.
const CIMD_DENIED_HOSTS_FIELD: &str = "denied_hosts";

/// Allowed resource audiences granted to dynamic CIMD clients.
const CIMD_ALLOWED_AUDIENCES_FIELD: &str = "allowed_audiences";

/// Allowed scope ceiling granted to dynamic CIMD clients.
const CIMD_ALLOWED_SCOPES_FIELD: &str = "allowed_scopes";

/// Allowlisted `authorization_details` types for dynamic CIMD clients.
const CIMD_AUTHORIZATION_DETAILS_TYPES_FIELD: &str = "authorization_details_types";

/// Whether dynamic CIMD clients must submit requests through PAR.
const CIMD_REQUIRE_PAR_FIELD: &str = "require_par";

/// Whether access tokens issued to dynamic CIMD clients must be DPoP-bound.
const CIMD_DPOP_BOUND_FIELD: &str = "dpop_bound_access_tokens";

/// Whether dynamic CIMD clients can authenticate as public PKCE (`"none"`).
const CIMD_ALLOW_PUBLIC_FIELD: &str = "allow_public";

/// Whether dynamic CIMD clients can authenticate with `private_key_jwt`.
const CIMD_ALLOW_PRIVATE_KEY_JWT_FIELD: &str = "allow_private_key_jwt";

/// Optional access-token lifetime ceiling for dynamic CIMD clients, in seconds.
const CIMD_MAX_TOKEN_LIFETIME_FIELD: &str = "max_token_lifetime_seconds";

/// Optional PEM CA bundle path for outbound CIMD HTTPS connections.
const CIMD_CA_BUNDLE_FIELD: &str = "ca_bundle";

/// Explicit test-only opt-in permitting loopback or private IPs for CIMD
/// fetches.
const CIMD_ALLOW_LOOPBACK_FIELD: &str = "allow_loopback_for_tests";

/// Optional opt-in permitting TLS 1.3 HTTP/1.1 fallback for outbound CIMD
/// metadata fetches (default `false`).
const CIMD_ALLOW_HTTP1_FALLBACK_FIELD: &str = "allow_http1_fallback";

/// The fields that the `[cimd]` table accepts.
const CIMD_FIELDS: &[&str] = &[
    CIMD_ENABLED_FIELD,
    CIMD_MODE_FIELD,
    CIMD_ALLOWED_HOSTS_FIELD,
    CIMD_DENIED_HOSTS_FIELD,
    CIMD_ALLOWED_AUDIENCES_FIELD,
    CIMD_ALLOWED_SCOPES_FIELD,
    CIMD_AUTHORIZATION_DETAILS_TYPES_FIELD,
    CIMD_REQUIRE_PAR_FIELD,
    CIMD_DPOP_BOUND_FIELD,
    CIMD_ALLOW_PUBLIC_FIELD,
    CIMD_ALLOW_PRIVATE_KEY_JWT_FIELD,
    CIMD_MAX_TOKEN_LIFETIME_FIELD,
    CIMD_CA_BUNDLE_FIELD,
    CIMD_ALLOW_LOOPBACK_FIELD,
    CIMD_ALLOW_HTTP1_FALLBACK_FIELD,
];

/// Validates and normalizes one hostname or IP literal entry for `[cimd]`.
fn parse_cimd_host(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > 255 {
        return None;
    }
    if let Ok(ip) = raw.parse::<core::net::IpAddr>() {
        return Some(ip.to_string());
    }
    if raw.starts_with('.') || raw.ends_with('.') || raw.contains("..") {
        return None;
    }
    for label in raw.split('.') {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(raw.to_ascii_lowercase())
}

/// Parses an optional array of hostnames into a normalized set.
fn parse_cimd_host_set(table: &Table, key: &'static str) -> Result<BTreeSet<String>, Detail> {
    let raw_hosts = optional_text_array(table, "cimd.", key)?;
    let field = format!("cimd.{key}");
    let mut hosts = BTreeSet::new();
    for raw in raw_hosts {
        let normalized =
            parse_cimd_host(raw).ok_or_else(|| Detail::field(field.clone(), Problem::CimdHost))?;
        hosts.insert(normalized);
    }
    Ok(hosts)
}

/// Parses the optional `[cimd]` table into `Some(CimdConfig)` when enabled or
/// `None` when omitted or disabled.
pub(super) fn parse_cimd(root: &Table) -> Result<Option<CimdConfig>, Detail> {
    let Some(value) = root.get(CIMD_TABLE) else {
        return Ok(None);
    };
    let Some(table) = value.as_table() else {
        return Err(Detail::field(CIMD_TABLE, Problem::NotTable));
    };
    reject_unknown(table, "cimd.", CIMD_FIELDS)?;

    let enabled = boolean_field(table, "cimd.", CIMD_ENABLED_FIELD)?;
    let mode_raw = match table.get(CIMD_MODE_FIELD) {
        None => "allowlist",
        Some(Value::String(raw)) => raw.as_str(),
        Some(_) => return Err(Detail::field("cimd.mode", Problem::NotText)),
    };
    let allowed_hosts = parse_cimd_host_set(table, CIMD_ALLOWED_HOSTS_FIELD)?;
    let denied_hosts = parse_cimd_host_set(table, CIMD_DENIED_HOSTS_FIELD)?;
    let trust_mode = match mode_raw {
        "allowlist" => CimdTrustMode::Allowlist(allowed_hosts),
        "public" => {
            if !allowed_hosts.is_empty() {
                return Err(Detail::field(
                    "cimd.allowed_hosts",
                    Problem::CimdPolicy(
                        "cimd.allowed_hosts cannot be set when cimd.mode is \"public\"",
                    ),
                ));
            }
            CimdTrustMode::Public
        }
        _ => return Err(Detail::field("cimd.mode", Problem::CimdMode)),
    };

    let require_par = boolean_field(table, "cimd.", CIMD_REQUIRE_PAR_FIELD)?;
    let dpop_bound_access_tokens = boolean_field(table, "cimd.", CIMD_DPOP_BOUND_FIELD)?;
    let allow_public = boolean_field_with_default(table, "cimd.", CIMD_ALLOW_PUBLIC_FIELD, true)?;
    let allow_private_key_jwt =
        boolean_field_with_default(table, "cimd.", CIMD_ALLOW_PRIVATE_KEY_JWT_FIELD, true)?;
    let max_token_lifetime =
        optional_lifetime_field(table, "cimd.", CIMD_MAX_TOKEN_LIFETIME_FIELD)?;
    let ca_bundle =
        optional_non_empty_text(table, "cimd.", CIMD_CA_BUNDLE_FIELD)?.map(PathBuf::from);
    let allow_loopback_for_tests = boolean_field(table, "cimd.", CIMD_ALLOW_LOOPBACK_FIELD)?;
    let allow_http1_fallback = boolean_field(table, "cimd.", CIMD_ALLOW_HTTP1_FALLBACK_FIELD)?;

    let raw_auth_detail_types =
        optional_text_array(table, "cimd.", CIMD_AUTHORIZATION_DETAILS_TYPES_FIELD)?;
    let authorization_details_types = if raw_auth_detail_types.is_empty() {
        Vec::new()
    } else {
        parse_authorization_details_types(&raw_auth_detail_types).map_err(|error| {
            Detail::field(
                "cimd.authorization_details_types",
                Problem::AuthorizationDetailsType { error },
            )
        })?
    };

    let audiences = if table.get(CIMD_ALLOWED_AUDIENCES_FIELD).is_some() {
        let raw = text_array(table, "cimd.", CIMD_ALLOWED_AUDIENCES_FIELD)?;
        Some(Audience::parse(&raw).map_err(|error| {
            Detail::field("cimd.allowed_audiences", Problem::Audience { error })
        })?)
    } else {
        None
    };

    let scopes = if table.get(CIMD_ALLOWED_SCOPES_FIELD).is_some() {
        let raw = text_array(table, "cimd.", CIMD_ALLOWED_SCOPES_FIELD)?;
        Some(
            Scope::parse(&raw.join(" "))
                .map_err(|error| Detail::field("cimd.allowed_scopes", Problem::Scope { error }))?,
        )
    } else {
        None
    };

    if !enabled {
        return Ok(None);
    }

    if let CimdTrustMode::Allowlist(ref hosts) = trust_mode
        && hosts.is_empty()
    {
        return Err(Detail::field(
            "cimd.allowed_hosts",
            Problem::CimdPolicy(
                "cimd.allowed_hosts must contain at least one host when cimd.enabled = true and cimd.mode = \"allowlist\"",
            ),
        ));
    }
    if !allow_public && !allow_private_key_jwt {
        return Err(Detail::field(
            "cimd.allow_public",
            Problem::CimdPolicy(
                "at least one of cimd.allow_public or cimd.allow_private_key_jwt must be true when cimd.enabled = true",
            ),
        ));
    }
    let allowed_audiences =
        audiences.ok_or_else(|| Detail::field("cimd.allowed_audiences", Problem::Missing))?;
    let allowed_scopes =
        scopes.ok_or_else(|| Detail::field("cimd.allowed_scopes", Problem::Missing))?;
    let policy = CimdPolicy::new(allowed_audiences, allowed_scopes)
        .with_require_par(require_par)
        .with_dpop_bound_access_tokens(dpop_bound_access_tokens)
        .with_max_token_lifetime(max_token_lifetime)
        .with_authorization_details_types(authorization_details_types)
        .with_allow_public(allow_public)
        .with_allow_private_key_jwt(allow_private_key_jwt);

    Ok(Some(CimdConfig {
        trust_mode,
        denied_hosts,
        policy,
        ca_bundle,
        allow_loopback_for_tests,
        allow_http1_fallback,
    }))
}

/// Subject match rule discriminator field (`"exact"`, `"prefix"`, or `"any"`).
const SUBJECT_MATCH_KIND_FIELD: &str = "kind";

/// Subject match rule pattern value field (required for `"exact"` and
/// `"prefix"`).
const SUBJECT_MATCH_VALUE_FIELD: &str = "value";

/// The fields that one subject match rule table accepts.
const SUBJECT_MATCH_FIELDS: &[&str] = &[SUBJECT_MATCH_KIND_FIELD, SUBJECT_MATCH_VALUE_FIELD];

/// Parses one `{ kind = "exact" | "prefix" | "any", value = "..." }` subject
/// match rule table.
pub(super) fn parse_subject_match_rule(
    table: &Table,
    prefix: &str,
) -> Result<SubjectMatchRule, Detail> {
    reject_unknown(table, prefix, SUBJECT_MATCH_FIELDS)?;
    let kind = text_field(table, prefix, SUBJECT_MATCH_KIND_FIELD)?;
    let value = match table.get(SUBJECT_MATCH_VALUE_FIELD) {
        None => None,
        Some(Value::String(raw)) => Some(raw.as_str()),
        Some(_) => {
            return Err(Detail::field(
                format!("{prefix}{SUBJECT_MATCH_VALUE_FIELD}"),
                Problem::NotText,
            ));
        }
    };
    validate_subject_match_rule(kind, value).map_err(|error| match error {
        SubjectMatchParseError::UnknownKind => Detail::field(
            format!("{prefix}{SUBJECT_MATCH_KIND_FIELD}"),
            Problem::SubjectMatchKind,
        ),
        SubjectMatchParseError::MissingValue => Detail::field(
            format!("{prefix}{SUBJECT_MATCH_VALUE_FIELD}"),
            Problem::Missing,
        ),
        SubjectMatchParseError::UnexpectedValue => Detail::field(
            format!("{prefix}{SUBJECT_MATCH_VALUE_FIELD}"),
            Problem::Unknown {
                allowed: &[SUBJECT_MATCH_KIND_FIELD],
            },
        ),
        SubjectMatchParseError::InvalidValue(error) => Detail::field(
            format!("{prefix}{SUBJECT_MATCH_VALUE_FIELD}"),
            Problem::SubjectMatch { error },
        ),
    })
}

/// The optional array of tables registering external trusted issuers.
pub(super) const TRUSTED_ISSUERS_TABLE: &str = "trusted_issuers";

/// Trusted issuer identifier field.
const TI_ID_FIELD: &str = "id";

/// Trusted issuer exact `iss` URL field.
const TI_ISSUER_URL_FIELD: &str = "issuer_url";

/// Trusted issuer remote `https://` JWKS URI field.
const TI_JWKS_URI_FIELD: &str = "jwks_uri";

/// Trusted issuer inline static JWKS JSON string field.
const TI_STATIC_JWKS_FIELD: &str = "static_jwks";

/// Trusted issuer static JWKS JSON file path field.
const TI_STATIC_JWKS_FILE_FIELD: &str = "static_jwks_file";

/// Trusted issuer allowed verification algorithms array field.
const TI_ALLOWED_ALGORITHMS_FIELD: &str = "allowed_algorithms";

/// Trusted issuer extra accepted audiences array field.
const TI_ACCEPTED_AUDIENCES_FIELD: &str = "accepted_audiences";

/// Trusted issuer authorized external grant types array field.
const TI_ALLOWED_GRANTS_FIELD: &str = "allowed_grants";

/// Trusted issuer maximum allowed scopes array field.
const TI_ALLOWED_SCOPES_FIELD: &str = "allowed_scopes";

/// Trusted issuer subject match rules array of tables field.
const TI_SUBJECT_RULES_FIELD: &str = "subject_rules";

/// Trusted issuer replay protection policy field.
const TI_REPLAY_POLICY_FIELD: &str = "replay_policy";

/// Trusted issuer maximum assertion age in seconds field.
const TI_MAX_TOKEN_AGE_FIELD: &str = "max_token_age_seconds";

/// Trusted issuer enabled flag field.
const TI_ENABLED_FIELD: &str = "enabled";

/// The fields that one `trusted_issuers` entry accepts.
const TRUSTED_ISSUER_FIELDS: &[&str] = &[
    TI_ID_FIELD,
    TI_ISSUER_URL_FIELD,
    TI_JWKS_URI_FIELD,
    TI_STATIC_JWKS_FIELD,
    TI_STATIC_JWKS_FILE_FIELD,
    TI_ALLOWED_ALGORITHMS_FIELD,
    TI_ACCEPTED_AUDIENCES_FIELD,
    TI_ALLOWED_GRANTS_FIELD,
    TI_ALLOWED_SCOPES_FIELD,
    TI_SUBJECT_RULES_FIELD,
    TI_REPLAY_POLICY_FIELD,
    TI_MAX_TOKEN_AGE_FIELD,
    TI_ENABLED_FIELD,
];

/// Parses the optional `[[trusted_issuers]]` array of tables.
pub(super) fn parse_trusted_issuers(root: &Table) -> Result<Vec<TrustedIssuerConfig>, Detail> {
    let Some(value) = root.get(TRUSTED_ISSUERS_TABLE) else {
        return Ok(Vec::new());
    };
    let Value::Array(entries) = value else {
        return Err(Detail::field(TRUSTED_ISSUERS_TABLE, Problem::NotTableArray));
    };
    let mut issuers = Vec::with_capacity(entries.len());
    let mut seen_ids = HashSet::new();
    let mut seen_urls = HashSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let prefix = format!("{TRUSTED_ISSUERS_TABLE}[{index}].");
        let Value::Table(table) = entry else {
            return Err(Detail::field(
                format!("{TRUSTED_ISSUERS_TABLE}[{index}]"),
                Problem::NotTable,
            ));
        };
        reject_unknown(table, &prefix, TRUSTED_ISSUER_FIELDS)?;

        let id_text = text_field(table, &prefix, TI_ID_FIELD)?;
        let id = TrustedIssuerId::parse(id_text).map_err(|error| {
            Detail::field(
                format!("{prefix}{TI_ID_FIELD}"),
                Problem::TrustedIssuerId { error },
            )
        })?;
        if !seen_ids.insert(id.as_str().to_owned()) {
            return Err(Detail::field(
                format!("{prefix}{TI_ID_FIELD}"),
                Problem::DuplicateTrustedIssuer,
            ));
        }

        let url_text = text_field(table, &prefix, TI_ISSUER_URL_FIELD)?;
        let issuer_url = ExternalIssuerUrl::parse(url_text).map_err(|error| {
            Detail::field(
                format!("{prefix}{TI_ISSUER_URL_FIELD}"),
                Problem::ExternalUrl { error },
            )
        })?;
        if !seen_urls.insert(issuer_url.as_str().to_owned()) {
            return Err(Detail::field(
                format!("{prefix}{TI_ISSUER_URL_FIELD}"),
                Problem::DuplicateTrustedIssuerUrl,
            ));
        }

        let jwks_uri_raw = optional_non_empty_text(table, &prefix, TI_JWKS_URI_FIELD)?;
        let static_jwks_raw = optional_non_empty_text(table, &prefix, TI_STATIC_JWKS_FIELD)?;
        let static_jwks_file_raw =
            optional_non_empty_text(table, &prefix, TI_STATIC_JWKS_FILE_FIELD)?;

        let source_count = usize::from(jwks_uri_raw.is_some())
            + usize::from(static_jwks_raw.is_some())
            + usize::from(static_jwks_file_raw.is_some());
        if source_count != 1 {
            return Err(Detail::field(
                format!("{prefix}{TI_JWKS_URI_FIELD}"),
                Problem::TrustedIssuerKeySourceConflict,
            ));
        }

        let (key_source, validation_source) = if let Some(uri_text) = jwks_uri_raw {
            let uri = HttpsEndpointUrl::parse(uri_text).map_err(|error| {
                Detail::field(
                    format!("{prefix}{TI_JWKS_URI_FIELD}"),
                    Problem::ExternalUrl { error },
                )
            })?;
            (
                TrustedIssuerKeySourceConfig::JwksUri(uri.clone()),
                ExternalKeySource::JwksUri(uri),
            )
        } else if let Some(json_text) = static_jwks_raw {
            let keys = ExternalKeySet::parse_jwks_json(json_text).map_err(|error| {
                Detail::field(
                    format!("{prefix}{TI_STATIC_JWKS_FIELD}"),
                    Problem::ExternalJwks { error },
                )
            })?;
            (
                TrustedIssuerKeySourceConfig::StaticKeys(keys.clone()),
                ExternalKeySource::StaticKeys(keys),
            )
        } else {
            let path = PathBuf::from(static_jwks_file_raw.expect("checked count == 1"));
            let placeholder =
                HttpsEndpointUrl::parse("https://placeholder.invalid").expect("valid URL");
            (
                TrustedIssuerKeySourceConfig::StaticKeysFile(path),
                ExternalKeySource::JwksUri(placeholder),
            )
        };

        let raw_algs = text_array(table, &prefix, TI_ALLOWED_ALGORITHMS_FIELD)?;
        let allowed_algorithms = parse_external_algorithms(&raw_algs).map_err(|()| {
            Detail::field(
                format!("{prefix}{TI_ALLOWED_ALGORITHMS_FIELD}"),
                Problem::ExternalAlgorithm,
            )
        })?;

        let accepted_audiences =
            optional_non_empty_text_array(table, &prefix, TI_ACCEPTED_AUDIENCES_FIELD)?
                .into_iter()
                .map(ToOwned::to_owned)
                .collect::<Vec<_>>();

        let raw_grants = text_array(table, &prefix, TI_ALLOWED_GRANTS_FIELD)?;
        let allowed_grants =
            parse_external_allowed_grants(&raw_grants).map_err(|error| match error {
                ExternalGrantParseError::UnknownGrant => Detail::field(
                    format!("{prefix}{TI_ALLOWED_GRANTS_FIELD}"),
                    Problem::ExternalGrantType,
                ),
                ExternalGrantParseError::Domain(error) => Detail::field(
                    format!("{prefix}{TI_ALLOWED_GRANTS_FIELD}"),
                    Problem::TrustedIssuer { error },
                ),
            })?;

        let raw_scopes = text_array(table, &prefix, TI_ALLOWED_SCOPES_FIELD)?;
        let allowed_scopes = Scope::parse(&raw_scopes.join(" ")).map_err(|error| {
            Detail::field(
                format!("{prefix}{TI_ALLOWED_SCOPES_FIELD}"),
                Problem::Scope { error },
            )
        })?;

        let rules_value = table.get(TI_SUBJECT_RULES_FIELD).ok_or_else(|| {
            Detail::field(
                format!("{prefix}{TI_SUBJECT_RULES_FIELD}"),
                Problem::Missing,
            )
        })?;
        let Value::Array(raw_rules) = rules_value else {
            return Err(Detail::field(
                format!("{prefix}{TI_SUBJECT_RULES_FIELD}"),
                Problem::NotTableArray,
            ));
        };
        if raw_rules.is_empty() {
            return Err(Detail::field(
                format!("{prefix}{TI_SUBJECT_RULES_FIELD}"),
                Problem::Empty,
            ));
        }
        let mut subject_rules = Vec::with_capacity(raw_rules.len());
        for (rule_idx, raw_rule) in raw_rules.iter().enumerate() {
            let rule_prefix = format!("{prefix}{TI_SUBJECT_RULES_FIELD}[{rule_idx}].");
            let Value::Table(rule_table) = raw_rule else {
                return Err(Detail::field(
                    format!("{prefix}{TI_SUBJECT_RULES_FIELD}[{rule_idx}]"),
                    Problem::NotTable,
                ));
            };
            subject_rules.push(parse_subject_match_rule(rule_table, &rule_prefix)?);
        }

        let replay_policy = match table.get(TI_REPLAY_POLICY_FIELD) {
            None => ExternalReplayPolicy::default(),
            Some(Value::String(raw)) => ExternalReplayPolicy::parse(raw).ok_or_else(|| {
                Detail::field(
                    format!("{prefix}{TI_REPLAY_POLICY_FIELD}"),
                    Problem::ExternalReplayPolicy,
                )
            })?,
            Some(_) => {
                return Err(Detail::field(
                    format!("{prefix}{TI_REPLAY_POLICY_FIELD}"),
                    Problem::NotText,
                ));
            }
        };

        let max_token_age_secs = optional_bounded_u64(
            table,
            &prefix,
            TI_MAX_TOKEN_AGE_FIELD,
            MIN_EXTERNAL_MAX_TOKEN_AGE_SECONDS,
            MAX_EXTERNAL_MAX_TOKEN_AGE_SECONDS,
            DEFAULT_EXTERNAL_MAX_TOKEN_AGE_SECONDS,
        )?;
        let max_token_age =
            Lifetime::from_secs(max_token_age_secs).expect("bounded max_token_age fits Lifetime");

        let enabled = boolean_field_with_default(table, &prefix, TI_ENABLED_FIELD, true)?;

        // Validate all cross-field invariants eagerly through `TrustedIssuer::build`.
        TrustedIssuer::build(TrustedIssuerSpec {
            id: id.clone(),
            issuer_url: issuer_url.clone(),
            key_source: validation_source,
            allowed_algorithms: allowed_algorithms.clone(),
            accepted_audiences: accepted_audiences.clone(),
            allowed_grants,
            allowed_scopes: allowed_scopes.clone(),
            subject_rules: subject_rules.clone(),
            replay_policy,
            max_token_age,
            enabled,
        })
        .map_err(|error| {
            Detail::field(
                format!("{TRUSTED_ISSUERS_TABLE}[{index}]"),
                Problem::TrustedIssuer { error },
            )
        })?;

        issuers.push(TrustedIssuerConfig {
            id,
            issuer_url,
            key_source,
            allowed_algorithms,
            accepted_audiences,
            allowed_grants,
            allowed_scopes,
            subject_rules,
            replay_policy,
            max_token_age,
            enabled,
        });
    }
    Ok(issuers)
}
