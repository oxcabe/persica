//! TOML parsers for `[[clients]]` and `[principals]` configuration sections.

use std::collections::HashSet;
use std::path::PathBuf;

use carozo::{
    AllowedGrants, Audience, Client, ClientAuth, ClientConfigError, ClientId, ClientSpec,
    DelegationPolicy, FederatedWorkloadBinding, Lifetime, MAX_DELEGATION_ACTOR_DEPTH,
    MAX_ID_JAG_LIFETIME_SECONDS, MAX_WORKLOAD_TOKENS_PER_MINUTE, PrincipalId, PrincipalName,
    RegisteredRedirects, Scope, TrustedIssuerId,
};
use toml::{Table, Value};

use crate::draft_validation::{
    DelegationPolicyParseError, IdJagTargetInput, IdJagTargetParseError, LifecycleParseError,
    MtlsSubjectField, MtlsSubjectFields, MtlsSubjectParseError, PrincipalProfileField,
    ThumbprintSetParseError, WorkloadGovernanceParseError, apply_refresh_override,
    parse_authorization_details_types, parse_client_lifecycle, parse_client_type,
    parse_delegation_policy as validate_delegation_policy, parse_mtls_subject,
    parse_mtls_thumbprints, parse_principal_profile, parse_token_binding_policy,
    parse_workload_governance_secs,
};

use super::super::error::{Detail, Problem};
use super::super::types::{AccountConfig, ClientSecretConfig, PrincipalsConfig};
use super::federation::parse_subject_match_rule;
use super::toml_util::{
    boolean_field, optional_bounded_u64, optional_lifetime_field, optional_non_empty_text,
    optional_text_array, reject_unknown, text_array, text_field,
};

/// The table that registers the clients of this deployment.
pub(super) const CLIENTS_TABLE: &str = "clients";

/// The field that names one client.
const IDENTIFIER_FIELD: &str = "identifier";

/// The field that names the kind of application that a client is.
const CLIENT_TYPE_FIELD: &str = "client_type";

/// The field that lists the redirect values that a client registered.
const REDIRECT_URIS_FIELD: &str = "redirect_uris";

/// The optional field that lists registered post-logout redirect URIs.
const POST_LOGOUT_REDIRECT_URIS_FIELD: &str = "post_logout_redirect_uris";

/// The field that lists the scopes that a client can request.
const SCOPES_FIELD: &str = "scopes";

/// The field that lists the audiences that a token for a client carries.
const AUDIENCE_FIELD: &str = "audience";

/// The field that overrides the access-token lifetime of one client.
const CLIENT_ACCESS_TOKEN_FIELD: &str = "access_token_lifetime_seconds";

/// The optional field that names the SHA-256 secret verifier file of a
/// confidential client.
const CLIENT_SECRET_VERIFIER_FIELD: &str = "secret_verifier";

/// The optional field that accepts the committed development confidential
/// client secret fixture.
const CLIENT_ACCEPT_FIXTURE_SECRET_FIELD: &str = "accept_fixture_secret";

/// The optional field that controls whether authorization-code exchanges issue
/// rotating refresh tokens for one client.
const CLIENT_ISSUE_REFRESH_TOKENS_FIELD: &str = "issue_refresh_tokens";

/// The optional field that lists resource audiences that a confidential client
/// is authorized to introspect.
const CLIENT_INTROSPECT_AUDIENCES_FIELD: &str = "introspect_audiences";

/// The optional field that names a public JWKS file for `private_key_jwt`
/// client authentication.
const CLIENT_JWKS_FILE_FIELD: &str = "jwks_file";

/// The optional field that lists authorized grant types for one client.
const CLIENT_GRANT_TYPES_FIELD: &str = "grant_types";

/// The optional field that requires Pushed Authorization Requests for one
/// client.
const CLIENT_REQUIRE_PAR_FIELD: &str = "require_pushed_authorization_requests";

/// The optional field that requires DPoP sender-constrained access tokens for
/// one client.
const CLIENT_DPOP_BOUND_FIELD: &str = "dpop_bound_access_tokens";

/// The optional field that requires mutual TLS certificate-bound access tokens
/// for one client.
const CLIENT_MTLS_BOUND_FIELD: &str = "tls_client_certificate_bound_access_tokens";

/// Optional RFC 8705 section 2.1 subject DN match for `tls_client_auth`.
const CLIENT_TLS_SUBJECT_DN_FIELD: &str = "tls_client_auth_subject_dn";

/// Optional RFC 8705 section 2.1 DNS SAN match for `tls_client_auth`.
const CLIENT_TLS_SAN_DNS_FIELD: &str = "tls_client_auth_san_dns";

/// Optional RFC 8705 section 2.1 URI SAN match for `tls_client_auth`.
const CLIENT_TLS_SAN_URI_FIELD: &str = "tls_client_auth_san_uri";

/// Optional RFC 8705 section 2.1 IP SAN match for `tls_client_auth`.
const CLIENT_TLS_SAN_IP_FIELD: &str = "tls_client_auth_san_ip";

/// Optional RFC 8705 section 2.1 email SAN match for `tls_client_auth`.
const CLIENT_TLS_SAN_EMAIL_FIELD: &str = "tls_client_auth_san_email";

/// Optional RFC 8705 section 2.2 pinned self-signed certificate thumbprints.
const CLIENT_MTLS_THUMBPRINTS_FIELD: &str = "mtls_cert_thumbprints";

/// Optional trusted issuer identifier for secretless `federated_jwt` clients.
const CLIENT_FEDERATED_ISSUER_ID_FIELD: &str = "federated_issuer_id";

/// Optional subject match rule table for secretless `federated_jwt` clients.
const CLIENT_FEDERATED_SUBJECT_MATCH_FIELD: &str = "federated_subject_match";

/// Optional lifecycle status (`"active"` or `"suspended"`).
const CLIENT_STATUS_FIELD: &str = "status";

/// Optional ephemeral expiration instant in Unix milliseconds.
const CLIENT_EXPIRES_AT_MS_FIELD: &str = "expires_at_ms";

/// Optional operational owner contact string.
const CLIENT_OWNER_CONTACT_FIELD: &str = "owner_contact";

/// Optional hard workload access-token lifetime ceiling in seconds.
const CLIENT_MAX_TOKEN_LIFETIME_FIELD: &str = "max_token_lifetime_seconds";

/// Optional per-minute post-authentication token issuance quota.
const CLIENT_TOKENS_PER_MINUTE_FIELD: &str = "tokens_per_minute";

/// Optional RFC 8693 delegation-only token exchange policy table.
const CLIENT_DELEGATION_POLICY_FIELD: &str = "delegation_policy";

/// Optional RFC 9396 allowlisted `authorization_details` type identifiers.
const CLIENT_AUTHORIZATION_DETAILS_TYPES_FIELD: &str = "authorization_details_types";

/// The fields that one `clients` entry accepts.
const CLIENT_FIELDS: &[&str] = &[
    IDENTIFIER_FIELD,
    CLIENT_TYPE_FIELD,
    REDIRECT_URIS_FIELD,
    POST_LOGOUT_REDIRECT_URIS_FIELD,
    SCOPES_FIELD,
    AUDIENCE_FIELD,
    CLIENT_ACCESS_TOKEN_FIELD,
    CLIENT_SECRET_VERIFIER_FIELD,
    CLIENT_ACCEPT_FIXTURE_SECRET_FIELD,
    CLIENT_JWKS_FILE_FIELD,
    CLIENT_GRANT_TYPES_FIELD,
    CLIENT_ISSUE_REFRESH_TOKENS_FIELD,
    CLIENT_REQUIRE_PAR_FIELD,
    CLIENT_DPOP_BOUND_FIELD,
    CLIENT_MTLS_BOUND_FIELD,
    CLIENT_TLS_SUBJECT_DN_FIELD,
    CLIENT_TLS_SAN_DNS_FIELD,
    CLIENT_TLS_SAN_URI_FIELD,
    CLIENT_TLS_SAN_IP_FIELD,
    CLIENT_TLS_SAN_EMAIL_FIELD,
    CLIENT_MTLS_THUMBPRINTS_FIELD,
    CLIENT_FEDERATED_ISSUER_ID_FIELD,
    CLIENT_FEDERATED_SUBJECT_MATCH_FIELD,
    CLIENT_STATUS_FIELD,
    CLIENT_EXPIRES_AT_MS_FIELD,
    CLIENT_OWNER_CONTACT_FIELD,
    CLIENT_MAX_TOKEN_LIFETIME_FIELD,
    CLIENT_TOKENS_PER_MINUTE_FIELD,
    CLIENT_DELEGATION_POLICY_FIELD,
    CLIENT_AUTHORIZATION_DETAILS_TYPES_FIELD,
    CLIENT_INTROSPECT_AUDIENCES_FIELD,
];

/// Delegation policy flag enabling local subject tokens.
const DELEGATION_ALLOW_LOCAL_FIELD: &str = "allow_local_subject_tokens";

/// Delegation policy list of external subject issuer identifiers.
const DELEGATION_ALLOWED_ISSUERS_FIELD: &str = "allowed_subject_issuers";

/// Delegation policy maximum actor chain depth (`1..=4`).
const DELEGATION_MAX_DEPTH_FIELD: &str = "max_actor_depth";

/// Delegation policy maximum exchanged token lifetime in seconds.
const DELEGATION_MAX_LIFETIME_FIELD: &str = "max_token_lifetime_seconds";

/// Delegation policy optional restricted target audiences list.
const DELEGATION_TARGET_AUDIENCES_FIELD: &str = "allowed_target_audiences";

/// Delegation policy optional list of ID-JAG target Resource AS policies.
const DELEGATION_ID_JAG_TARGETS_FIELD: &str = "id_jag_targets";

/// The fields that one `delegation_policy` table accepts.
const DELEGATION_POLICY_FIELDS: &[&str] = &[
    DELEGATION_ALLOW_LOCAL_FIELD,
    DELEGATION_ALLOWED_ISSUERS_FIELD,
    DELEGATION_MAX_DEPTH_FIELD,
    DELEGATION_MAX_LIFETIME_FIELD,
    DELEGATION_TARGET_AUDIENCES_FIELD,
    DELEGATION_ID_JAG_TARGETS_FIELD,
];

/// ID-JAG target Resource AS issuer URL field.
const ID_JAG_TARGET_ISSUER_FIELD: &str = "target_issuer";

/// ID-JAG target allowed resource URIs array field.
const ID_JAG_ALLOWED_RESOURCES_FIELD: &str = "allowed_resources";

/// ID-JAG target optional mapped `client_id` on the Resource AS.
const ID_JAG_TARGET_CLIENT_ID_FIELD: &str = "target_client_id";

/// ID-JAG target maximum allowed scopes array field.
const ID_JAG_ALLOWED_SCOPES_FIELD: &str = "allowed_scopes";

/// ID-JAG target maximum assertion lifetime in seconds (`1..=300`).
const ID_JAG_MAX_LIFETIME_FIELD: &str = "max_lifetime_seconds";

/// The fields that one `delegation_policy.id_jag_targets` entry accepts.
const ID_JAG_TARGET_FIELDS: &[&str] = &[
    ID_JAG_TARGET_ISSUER_FIELD,
    ID_JAG_ALLOWED_RESOURCES_FIELD,
    ID_JAG_TARGET_CLIENT_ID_FIELD,
    ID_JAG_ALLOWED_SCOPES_FIELD,
    ID_JAG_MAX_LIFETIME_FIELD,
];

/// Parsed client registrations paired with optional secret verifier and public
/// JWKS file locations.
pub(super) type ParsedClients = (
    Vec<ClientSpec>,
    Vec<(ClientId, ClientSecretConfig)>,
    Vec<(ClientId, PathBuf)>,
);

/// Client authentication fields parsed from one `[[clients]]` table.
struct ParsedClientAuth {
    auth: ClientAuth,
    deferred_file_auth: bool,
    secret_config: Option<ClientSecretConfig>,
    jwks_path: Option<PathBuf>,
}

/// Raw ID-JAG target entry collected from TOML before domain validation.
struct RawIdJagTarget<'a> {
    target_issuer: &'a str,
    allowed_resources: Vec<&'a str>,
    target_client_id: Option<&'a str>,
    allowed_scopes: Vec<&'a str>,
    max_lifetime_seconds: u64,
}

/// Parses the mutually exclusive authentication fields of one `[[clients]]`
/// entry.
fn parse_client_auth(table: &Table, prefix: &str) -> Result<ParsedClientAuth, Detail> {
    let secret_verifier = optional_non_empty_text(table, prefix, CLIENT_SECRET_VERIFIER_FIELD)?;
    let accept_fixture_secret = boolean_field(table, prefix, CLIENT_ACCEPT_FIXTURE_SECRET_FIELD)?;
    let jwks_file = optional_non_empty_text(table, prefix, CLIENT_JWKS_FILE_FIELD)?;

    let mtls_subject = parse_mtls_subject(MtlsSubjectFields {
        subject_dn: optional_non_empty_text(table, prefix, CLIENT_TLS_SUBJECT_DN_FIELD)?,
        san_dns: optional_non_empty_text(table, prefix, CLIENT_TLS_SAN_DNS_FIELD)?,
        san_uri: optional_non_empty_text(table, prefix, CLIENT_TLS_SAN_URI_FIELD)?,
        san_ip: optional_non_empty_text(table, prefix, CLIENT_TLS_SAN_IP_FIELD)?,
        san_email: optional_non_empty_text(table, prefix, CLIENT_TLS_SAN_EMAIL_FIELD)?,
    })
    .map_err(|error| match error {
        MtlsSubjectParseError::MultipleAttributes => Detail::field(
            format!("{prefix}{CLIENT_TLS_SUBJECT_DN_FIELD}"),
            Problem::ClientAuthMethodConflict,
        ),
        MtlsSubjectParseError::InvalidIp => Detail::field(
            format!("{prefix}{CLIENT_TLS_SAN_IP_FIELD}"),
            Problem::MtlsSanIp,
        ),
        MtlsSubjectParseError::InvalidText { field, error } => {
            let key = match field {
                MtlsSubjectField::SubjectDn => CLIENT_TLS_SUBJECT_DN_FIELD,
                MtlsSubjectField::SanDns => CLIENT_TLS_SAN_DNS_FIELD,
                MtlsSubjectField::SanUri => CLIENT_TLS_SAN_URI_FIELD,
                MtlsSubjectField::SanEmail => CLIENT_TLS_SAN_EMAIL_FIELD,
            };
            Detail::field(format!("{prefix}{key}"), Problem::MtlsSubject { error })
        }
    })?;

    let mtls_thumbprints = if table.get(CLIENT_MTLS_THUMBPRINTS_FIELD).is_some() {
        let raw_thumbs = text_array(table, prefix, CLIENT_MTLS_THUMBPRINTS_FIELD)?;
        Some(
            parse_mtls_thumbprints(&raw_thumbs).map_err(|error| match error {
                ThumbprintSetParseError::Entry(error) => Detail::field(
                    format!("{prefix}{CLIENT_MTLS_THUMBPRINTS_FIELD}"),
                    Problem::CertThumbprint { error },
                ),
                ThumbprintSetParseError::Set(error) => Detail::field(
                    format!("{prefix}{CLIENT_MTLS_THUMBPRINTS_FIELD}"),
                    Problem::CertThumbprintSet { error },
                ),
            })?,
        )
    } else {
        None
    };

    let federated_issuer_raw =
        optional_non_empty_text(table, prefix, CLIENT_FEDERATED_ISSUER_ID_FIELD)?;
    let federated_subject_raw = table.get(CLIENT_FEDERATED_SUBJECT_MATCH_FIELD);
    let federated_binding = match (federated_issuer_raw, federated_subject_raw) {
        (None, None) => None,
        (Some(_), None) | (None, Some(_)) => {
            return Err(Detail::field(
                format!("{prefix}{CLIENT_FEDERATED_ISSUER_ID_FIELD}"),
                Problem::FederatedBindingIncomplete,
            ));
        }
        (Some(issuer_str), Some(Value::Table(rule_table))) => {
            let issuer_id = TrustedIssuerId::parse(issuer_str).map_err(|error| {
                Detail::field(
                    format!("{prefix}{CLIENT_FEDERATED_ISSUER_ID_FIELD}"),
                    Problem::TrustedIssuerId { error },
                )
            })?;
            let rule_prefix = format!("{prefix}{CLIENT_FEDERATED_SUBJECT_MATCH_FIELD}.");
            let rule = parse_subject_match_rule(rule_table, &rule_prefix)?;
            Some(FederatedWorkloadBinding::new(issuer_id, rule))
        }
        (Some(_), Some(_)) => {
            return Err(Detail::field(
                format!("{prefix}{CLIENT_FEDERATED_SUBJECT_MATCH_FIELD}"),
                Problem::NotTable,
            ));
        }
    };

    let auth_methods_count = usize::from(secret_verifier.is_some())
        + usize::from(jwks_file.is_some())
        + usize::from(mtls_subject.is_some())
        + usize::from(mtls_thumbprints.is_some())
        + usize::from(federated_binding.is_some());
    if auth_methods_count > 1 {
        return Err(Detail::field(
            format!("{prefix}{IDENTIFIER_FIELD}"),
            Problem::ClientAuthMethodConflict,
        ));
    }
    if secret_verifier.is_none() && accept_fixture_secret {
        return Err(Detail::field(
            format!("{prefix}{CLIENT_ACCEPT_FIXTURE_SECRET_FIELD}"),
            Problem::FixtureSecretWithoutVerifier,
        ));
    }

    let deferred_file_auth = secret_verifier.is_some() || jwks_file.is_some();
    let secret_config = secret_verifier.map(|path| ClientSecretConfig {
        verifier: PathBuf::from(path),
        accept_fixture_secret,
    });
    let jwks_path = jwks_file.map(PathBuf::from);
    let auth = if let Some(subject) = mtls_subject {
        ClientAuth::TlsClientAuth(subject)
    } else if let Some(thumbprints) = mtls_thumbprints {
        ClientAuth::SelfSignedTlsClientAuth(thumbprints)
    } else if let Some(binding) = federated_binding {
        ClientAuth::FederatedJwt(binding)
    } else {
        ClientAuth::None
    };

    Ok(ParsedClientAuth {
        auth,
        deferred_file_auth,
        secret_config,
        jwks_path,
    })
}

/// Parses the optional `delegation_policy.id_jag_targets` array of tables.
fn parse_id_jag_targets<'a>(
    dp_table: &'a Table,
    dp_prefix: &str,
) -> Result<Vec<RawIdJagTarget<'a>>, Detail> {
    let Some(raw_targets_val) = dp_table.get(DELEGATION_ID_JAG_TARGETS_FIELD) else {
        return Ok(Vec::new());
    };
    let Value::Array(target_entries) = raw_targets_val else {
        return Err(Detail::field(
            format!("{dp_prefix}{DELEGATION_ID_JAG_TARGETS_FIELD}"),
            Problem::NotTableArray,
        ));
    };
    let mut raw_id_jag_targets = Vec::with_capacity(target_entries.len());
    for (target_idx, target_entry) in target_entries.iter().enumerate() {
        let target_prefix = format!("{dp_prefix}{DELEGATION_ID_JAG_TARGETS_FIELD}[{target_idx}].");
        let Value::Table(target_table) = target_entry else {
            return Err(Detail::field(
                format!("{dp_prefix}{DELEGATION_ID_JAG_TARGETS_FIELD}[{target_idx}]"),
                Problem::NotTable,
            ));
        };
        reject_unknown(target_table, &target_prefix, ID_JAG_TARGET_FIELDS)?;
        let target_issuer = text_field(target_table, &target_prefix, ID_JAG_TARGET_ISSUER_FIELD)?;
        let allowed_resources =
            text_array(target_table, &target_prefix, ID_JAG_ALLOWED_RESOURCES_FIELD)?;
        let target_client_id =
            optional_non_empty_text(target_table, &target_prefix, ID_JAG_TARGET_CLIENT_ID_FIELD)?;
        let allowed_scopes = text_array(target_table, &target_prefix, ID_JAG_ALLOWED_SCOPES_FIELD)?;
        let max_lifetime_seconds = optional_bounded_u64(
            target_table,
            &target_prefix,
            ID_JAG_MAX_LIFETIME_FIELD,
            1,
            MAX_ID_JAG_LIFETIME_SECONDS,
            MAX_ID_JAG_LIFETIME_SECONDS,
        )?;
        raw_id_jag_targets.push(RawIdJagTarget {
            target_issuer,
            allowed_resources,
            target_client_id,
            allowed_scopes,
            max_lifetime_seconds,
        });
    }
    Ok(raw_id_jag_targets)
}

/// Parses the optional `delegation_policy` table of one `[[clients]]` entry.
fn parse_delegation_policy(
    table: &Table,
    prefix: &str,
) -> Result<Option<DelegationPolicy>, Detail> {
    let Some(raw_dp) = table.get(CLIENT_DELEGATION_POLICY_FIELD) else {
        return Ok(None);
    };
    let Value::Table(dp_table) = raw_dp else {
        return Err(Detail::field(
            format!("{prefix}{CLIENT_DELEGATION_POLICY_FIELD}"),
            Problem::NotTable,
        ));
    };
    let dp_prefix = format!("{prefix}{CLIENT_DELEGATION_POLICY_FIELD}.");
    reject_unknown(dp_table, &dp_prefix, DELEGATION_POLICY_FIELDS)?;

    let allow_local = boolean_field(dp_table, &dp_prefix, DELEGATION_ALLOW_LOCAL_FIELD)?;
    let allowed_subject_issuers =
        optional_text_array(dp_table, &dp_prefix, DELEGATION_ALLOWED_ISSUERS_FIELD)?;
    let max_actor_depth_u64 = optional_bounded_u64(
        dp_table,
        &dp_prefix,
        DELEGATION_MAX_DEPTH_FIELD,
        1,
        u64::from(MAX_DELEGATION_ACTOR_DEPTH),
        1,
    )?;
    let max_actor_depth =
        u8::try_from(max_actor_depth_u64).expect("bounded by MAX_DELEGATION_ACTOR_DEPTH");
    let dp_max_lifetime =
        optional_lifetime_field(dp_table, &dp_prefix, DELEGATION_MAX_LIFETIME_FIELD)?;
    let allowed_target_audiences = if dp_table.get(DELEGATION_TARGET_AUDIENCES_FIELD).is_some() {
        Some(text_array(
            dp_table,
            &dp_prefix,
            DELEGATION_TARGET_AUDIENCES_FIELD,
        )?)
    } else {
        None
    };

    let raw_id_jag_targets = parse_id_jag_targets(dp_table, &dp_prefix)?;
    let id_jag_inputs: Vec<IdJagTargetInput<'_>> = raw_id_jag_targets
        .iter()
        .map(|raw| IdJagTargetInput {
            target_issuer: raw.target_issuer,
            allowed_resources: &raw.allowed_resources,
            target_client_id: raw.target_client_id,
            allowed_scopes: &raw.allowed_scopes,
            max_lifetime_seconds: raw.max_lifetime_seconds,
        })
        .collect();

    let policy = validate_delegation_policy(
        allow_local,
        &allowed_subject_issuers,
        max_actor_depth,
        dp_max_lifetime.map(Lifetime::as_secs),
        allowed_target_audiences.as_deref(),
        &id_jag_inputs,
    )
    .map_err(|error| match error {
        DelegationPolicyParseError::InvalidSubjectIssuer(error) => Detail::field(
            format!("{dp_prefix}{DELEGATION_ALLOWED_ISSUERS_FIELD}"),
            Problem::TrustedIssuerId { error },
        ),
        DelegationPolicyParseError::InvalidLifetime => Detail::field(
            format!("{dp_prefix}{DELEGATION_MAX_LIFETIME_FIELD}"),
            Problem::NotPositive,
        ),
        DelegationPolicyParseError::InvalidTargetAudience(error) => Detail::field(
            format!("{dp_prefix}{DELEGATION_TARGET_AUDIENCES_FIELD}"),
            Problem::Audience { error },
        ),
        DelegationPolicyParseError::InvalidIdJagTarget { index, error } => {
            let target_prefix = format!("{dp_prefix}{DELEGATION_ID_JAG_TARGETS_FIELD}[{index}].");
            match error {
                IdJagTargetParseError::InvalidTargetIssuer(error) => Detail::field(
                    format!("{target_prefix}{ID_JAG_TARGET_ISSUER_FIELD}"),
                    Problem::ExternalUrl { error },
                ),
                IdJagTargetParseError::InvalidAllowedResources(error) => Detail::field(
                    format!("{target_prefix}{ID_JAG_ALLOWED_RESOURCES_FIELD}"),
                    Problem::Audience { error },
                ),
                IdJagTargetParseError::InvalidTargetClientId(error) => Detail::field(
                    format!("{target_prefix}{ID_JAG_TARGET_CLIENT_ID_FIELD}"),
                    Problem::ClientIdentifier { error },
                ),
                IdJagTargetParseError::InvalidAllowedScopes(error) => Detail::field(
                    format!("{target_prefix}{ID_JAG_ALLOWED_SCOPES_FIELD}"),
                    Problem::Scope { error },
                ),
                IdJagTargetParseError::InvalidMaxLifetime => Detail::field(
                    format!("{target_prefix}{ID_JAG_MAX_LIFETIME_FIELD}"),
                    Problem::OutOfRange {
                        min: 1,
                        max: MAX_ID_JAG_LIFETIME_SECONDS,
                    },
                ),
                IdJagTargetParseError::Domain(error) => Detail::field(
                    format!("{dp_prefix}{DELEGATION_ID_JAG_TARGETS_FIELD}[{index}]"),
                    Problem::IdJagTarget { error },
                ),
            }
        }
        DelegationPolicyParseError::Domain(error) => Detail::field(
            format!("{prefix}{CLIENT_DELEGATION_POLICY_FIELD}"),
            Problem::DelegationPolicy { message: error },
        ),
    })?;
    Ok(Some(policy))
}

/// Parses the `clients` array of tables, or returns empty sets when the
/// document omits the table.
pub(super) fn parse_clients(root: &Table) -> Result<ParsedClients, Detail> {
    let Some(value) = root.get(CLIENTS_TABLE) else {
        return Ok((Vec::new(), Vec::new(), Vec::new()));
    };
    let Value::Array(entries) = value else {
        return Err(Detail::field(CLIENTS_TABLE, Problem::NotTableArray));
    };
    let mut clients = Vec::with_capacity(entries.len());
    let mut secrets = Vec::new();
    let mut jwks_files = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for (index, entry) in entries.iter().enumerate() {
        let prefix = format!("{CLIENTS_TABLE}[{index}].");
        let Value::Table(table) = entry else {
            return Err(Detail::field(
                format!("{CLIENTS_TABLE}[{index}]"),
                Problem::NotTable,
            ));
        };
        reject_unknown(table, &prefix, CLIENT_FIELDS)?;

        let id_text = text_field(table, &prefix, IDENTIFIER_FIELD)?;
        let id = ClientId::parse(id_text).map_err(|error| {
            Detail::field(
                format!("{prefix}{IDENTIFIER_FIELD}"),
                Problem::ClientId { error },
            )
        })?;
        if !seen.insert(id.as_str().to_owned()) {
            return Err(Detail::field(
                format!("{prefix}{IDENTIFIER_FIELD}"),
                Problem::DuplicateClient,
            ));
        }

        let client_type = parse_client_type(text_field(table, &prefix, CLIENT_TYPE_FIELD)?)
            .ok_or_else(|| {
                Detail::field(format!("{prefix}{CLIENT_TYPE_FIELD}"), Problem::ClientType)
            })?;

        let mut allowed_grants = match table.get(CLIENT_GRANT_TYPES_FIELD) {
            None => AllowedGrants::default_interactive(),
            Some(_) => {
                let raw_grants = text_array(table, &prefix, CLIENT_GRANT_TYPES_FIELD)?;
                AllowedGrants::parse_slice(&raw_grants).map_err(|error| {
                    Detail::field(
                        format!("{prefix}{CLIENT_GRANT_TYPES_FIELD}"),
                        Problem::GrantTypes { error },
                    )
                })?
            }
        };

        if let Some(raw_flag) = table.get(CLIENT_ISSUE_REFRESH_TOKENS_FIELD) {
            let Value::Boolean(issue_refresh_tokens) = raw_flag else {
                return Err(Detail::field(
                    format!("{prefix}{CLIENT_ISSUE_REFRESH_TOKENS_FIELD}"),
                    Problem::NotBoolean,
                ));
            };
            allowed_grants = apply_refresh_override(allowed_grants, Some(*issue_refresh_tokens))
                .map_err(|error| {
                    Detail::field(
                        format!("{prefix}{CLIENT_ISSUE_REFRESH_TOKENS_FIELD}"),
                        Problem::GrantTypes { error },
                    )
                })?;
        }

        let redirects = if allowed_grants.has_authorization_code() {
            let redirect_texts = text_array(table, &prefix, REDIRECT_URIS_FIELD)?;
            Some(
                RegisteredRedirects::new(client_type, &redirect_texts).map_err(|error| {
                    Detail::field(
                        format!("{prefix}{REDIRECT_URIS_FIELD}"),
                        Problem::Redirects { error },
                    )
                })?,
            )
        } else if table.get(REDIRECT_URIS_FIELD).is_some() {
            let redirect_texts = text_array(table, &prefix, REDIRECT_URIS_FIELD)?;
            if redirect_texts.is_empty() {
                None
            } else {
                Some(
                    RegisteredRedirects::new(client_type, &redirect_texts).map_err(|error| {
                        Detail::field(
                            format!("{prefix}{REDIRECT_URIS_FIELD}"),
                            Problem::Redirects { error },
                        )
                    })?,
                )
            }
        } else {
            None
        };

        let scope_texts = text_array(table, &prefix, SCOPES_FIELD)?;
        let scopes = Scope::parse(&scope_texts.join(" ")).map_err(|error| {
            Detail::field(format!("{prefix}{SCOPES_FIELD}"), Problem::Scope { error })
        })?;

        let audience_texts = text_array(table, &prefix, AUDIENCE_FIELD)?;
        let audience = Audience::parse(&audience_texts).map_err(|error| {
            Detail::field(
                format!("{prefix}{AUDIENCE_FIELD}"),
                Problem::Audience { error },
            )
        })?;

        let access_token_lifetime =
            optional_lifetime_field(table, &prefix, CLIENT_ACCESS_TOKEN_FIELD)?;
        let require_pushed_authorization_requests =
            boolean_field(table, &prefix, CLIENT_REQUIRE_PAR_FIELD)?;
        let dpop_bound_access_tokens = boolean_field(table, &prefix, CLIENT_DPOP_BOUND_FIELD)?;
        let tls_client_certificate_bound_access_tokens =
            boolean_field(table, &prefix, CLIENT_MTLS_BOUND_FIELD)?;
        let token_binding = parse_token_binding_policy(
            dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens,
        )
        .map_err(|()| {
            Detail::field(
                format!("{prefix}{CLIENT_MTLS_BOUND_FIELD}"),
                Problem::ConflictingTokenBinding,
            )
        })?;

        let parsed_auth = parse_client_auth(table, &prefix)?;
        if let Some(secret_config) = parsed_auth.secret_config {
            secrets.push((id.clone(), secret_config));
        }
        if let Some(jwks_path) = parsed_auth.jwks_path {
            jwks_files.push((id.clone(), jwks_path));
        }

        let status_raw = match table.get(CLIENT_STATUS_FIELD) {
            None => None,
            Some(Value::String(raw)) => Some(raw.as_str()),
            Some(_) => {
                return Err(Detail::field(
                    format!("{prefix}{CLIENT_STATUS_FIELD}"),
                    Problem::NotText,
                ));
            }
        };
        let expires_at_ms = match table.get(CLIENT_EXPIRES_AT_MS_FIELD) {
            None => None,
            Some(Value::Integer(ms)) => Some(*ms),
            Some(_) => {
                return Err(Detail::field(
                    format!("{prefix}{CLIENT_EXPIRES_AT_MS_FIELD}"),
                    Problem::NotIntegerValue,
                ));
            }
        };
        let owner_contact_raw =
            optional_non_empty_text(table, &prefix, CLIENT_OWNER_CONTACT_FIELD)?;
        let lifecycle = parse_client_lifecycle(status_raw, expires_at_ms, owner_contact_raw)
            .map_err(|error| match error {
                LifecycleParseError::InvalidStatus => Detail::field(
                    format!("{prefix}{CLIENT_STATUS_FIELD}"),
                    Problem::ClientStatus,
                ),
                LifecycleParseError::NonPositiveExpiry => Detail::field(
                    format!("{prefix}{CLIENT_EXPIRES_AT_MS_FIELD}"),
                    Problem::NotPositive,
                ),
                LifecycleParseError::InvalidOwnerContact(message) => Detail::field(
                    format!("{prefix}{CLIENT_OWNER_CONTACT_FIELD}"),
                    Problem::OwnerContact { message },
                ),
            })?;

        let max_token_lifetime =
            optional_lifetime_field(table, &prefix, CLIENT_MAX_TOKEN_LIFETIME_FIELD)?;
        let tokens_per_minute = match table.get(CLIENT_TOKENS_PER_MINUTE_FIELD) {
            None => None,
            Some(_) => {
                let raw = optional_bounded_u64(
                    table,
                    &prefix,
                    CLIENT_TOKENS_PER_MINUTE_FIELD,
                    1,
                    u64::from(MAX_WORKLOAD_TOKENS_PER_MINUTE),
                    1,
                )?;
                Some(u32::try_from(raw).expect("bounded by MAX_WORKLOAD_TOKENS_PER_MINUTE"))
            }
        };
        let workload_governance = parse_workload_governance_secs(
            max_token_lifetime.map(Lifetime::as_secs),
            tokens_per_minute,
        )
        .map_err(|error| {
            let message = match error {
                WorkloadGovernanceParseError::InvalidLifetime => {
                    String::from("max_token_lifetime_seconds must be positive")
                }
                WorkloadGovernanceParseError::Domain(err) => err,
            };
            Detail::field(
                format!("{prefix}{CLIENT_MAX_TOKEN_LIFETIME_FIELD}"),
                Problem::WorkloadGovernance { message },
            )
        })?;

        let delegation_policy = parse_delegation_policy(table, &prefix)?;

        let raw_auth_detail_types =
            optional_text_array(table, &prefix, CLIENT_AUTHORIZATION_DETAILS_TYPES_FIELD)?;
        let authorization_details_types = if raw_auth_detail_types.is_empty() {
            Vec::new()
        } else {
            parse_authorization_details_types(&raw_auth_detail_types).map_err(|error| {
                Detail::field(
                    format!("{prefix}{CLIENT_AUTHORIZATION_DETAILS_TYPES_FIELD}"),
                    Problem::AuthorizationDetailsType { error },
                )
            })?
        };

        let introspect_audiences = if table.get(CLIENT_INTROSPECT_AUDIENCES_FIELD).is_some() {
            let introspect_texts = text_array(table, &prefix, CLIENT_INTROSPECT_AUDIENCES_FIELD)?;
            Some(Audience::parse(&introspect_texts).map_err(|error| {
                Detail::field(
                    format!("{prefix}{CLIENT_INTROSPECT_AUDIENCES_FIELD}"),
                    Problem::Audience { error },
                )
            })?)
        } else {
            None
        };

        let post_logout_redirects = if table.get(POST_LOGOUT_REDIRECT_URIS_FIELD).is_some() {
            let post_logout_texts = text_array(table, &prefix, POST_LOGOUT_REDIRECT_URIS_FIELD)?;
            Some(
                RegisteredRedirects::new(client_type, &post_logout_texts).map_err(|error| {
                    Detail::field(
                        format!("{prefix}{POST_LOGOUT_REDIRECT_URIS_FIELD}"),
                        Problem::Redirects { error },
                    )
                })?,
            )
        } else {
            None
        };

        let spec = ClientSpec {
            id,
            client_type,
            redirects,
            scopes,
            audience,
            access_token_lifetime,
            auth: parsed_auth.auth,
            allowed_grants,
            require_pushed_authorization_requests,
            token_binding,
            introspect_audiences,
            post_logout_redirects,
            lifecycle,
            workload_governance,
            delegation_policy,
            authorization_details_types,
        };

        // Clients whose authentication method is fully known at parse time
        // (public, mTLS, or federated_jwt) validate all cross-field invariants
        // directly through `Client::build`. Clients backed by `secret_verifier`
        // or `jwks_file` receive file-backed `ClientAuth` and pass
        // `Client::build` in the composition root.
        if !parsed_auth.deferred_file_auth {
            Client::build(spec.clone()).map_err(|error| {
                let field = match error {
                    ClientConfigError::AuthorizationCodeRequiresRedirects
                    | ClientConfigError::ClientTypeMismatch => REDIRECT_URIS_FIELD,
                    ClientConfigError::ClientCredentialsRequiresConfidentialAuth
                    | ClientConfigError::TokenExchangeRequiresWorkloadAuth
                    | ClientConfigError::JwtBearerRequiresWorkloadAuth
                    | ClientConfigError::FederatedJwtUnsupportedGrant => CLIENT_GRANT_TYPES_FIELD,
                    ClientConfigError::IntrospectAudiencesRequiresConfidentialAuth => {
                        CLIENT_INTROSPECT_AUDIENCES_FIELD
                    }
                    ClientConfigError::TokenExchangeRequiresDelegationPolicy
                    | ClientConfigError::DelegationAudienceExceedsClientAudience => {
                        CLIENT_DELEGATION_POLICY_FIELD
                    }
                    ClientConfigError::PublicClientQuotaUnsupported => {
                        CLIENT_TOKENS_PER_MINUTE_FIELD
                    }
                    _ => IDENTIFIER_FIELD,
                };
                Detail::field(format!("{prefix}{field}"), Problem::ClientConfig { error })
            })?;
        }

        clients.push(spec);
    }
    Ok((clients, secrets, jwks_files))
}

/// The table that registers the principals of this deployment.
pub(super) const PRINCIPALS_TABLE: &str = "principals";

/// The field that lists the principals that can sign in.
const ACCOUNTS_FIELD: &str = "accounts";

/// The field that accepts the committed development credential.
const ACCEPT_FIXTURE_CREDENTIAL_FIELD: &str = "accept_fixture_credential";

/// The fields that the `principals` table accepts.
const PRINCIPALS_FIELDS: &[&str] = &[ACCOUNTS_FIELD, ACCEPT_FIXTURE_CREDENTIAL_FIELD];

/// The field that names the subject identifier of one principal.
const SUBJECT_FIELD: &str = "subject";

/// The field that names the principal as a person types it.
const NAME_FIELD: &str = "name";

/// The field that names the file that holds one credential verifier.
const VERIFIER_FIELD: &str = "verifier";

/// The optional display name claim (`name`) of one principal.
const DISPLAY_NAME_FIELD: &str = "display_name";

/// The optional email address claim (`email`) of one principal.
const EMAIL_FIELD: &str = "email";

/// The optional boolean indicating whether `email` is verified.
const EMAIL_VERIFIED_FIELD: &str = "email_verified";

/// The fields that one `principals.accounts` entry accepts.
const ACCOUNT_FIELDS: &[&str] = &[
    SUBJECT_FIELD,
    NAME_FIELD,
    VERIFIER_FIELD,
    DISPLAY_NAME_FIELD,
    EMAIL_FIELD,
    EMAIL_VERIFIED_FIELD,
];

/// Parses the `principals` table, or returns an empty set when the document
/// omits the table.
pub(super) fn parse_principals(root: &Table) -> Result<PrincipalsConfig, Detail> {
    let Some(value) = root.get(PRINCIPALS_TABLE) else {
        return Ok(PrincipalsConfig::default());
    };
    let Value::Table(table) = value else {
        return Err(Detail::field(PRINCIPALS_TABLE, Problem::NotTable));
    };
    reject_unknown(table, &format!("{PRINCIPALS_TABLE}."), PRINCIPALS_FIELDS)?;
    let accept_fixture_credential = boolean_field(
        table,
        &format!("{PRINCIPALS_TABLE}."),
        ACCEPT_FIXTURE_CREDENTIAL_FIELD,
    )?;

    let mut accounts = Vec::new();
    let mut identifiers: HashSet<String> = HashSet::new();
    let mut names: HashSet<String> = HashSet::new();
    match table.get(ACCOUNTS_FIELD) {
        None => {}
        Some(Value::Array(entries)) => {
            for (index, entry) in entries.iter().enumerate() {
                let prefix = format!("{PRINCIPALS_TABLE}.{ACCOUNTS_FIELD}[{index}].");
                let Value::Table(account) = entry else {
                    return Err(Detail::field(
                        format!("{PRINCIPALS_TABLE}.{ACCOUNTS_FIELD}[{index}]"),
                        Problem::NotTable,
                    ));
                };
                reject_unknown(account, &prefix, ACCOUNT_FIELDS)?;

                let subject_text = text_field(account, &prefix, SUBJECT_FIELD)?;
                let subject = PrincipalId::parse(subject_text).map_err(|error| {
                    Detail::field(
                        format!("{prefix}{SUBJECT_FIELD}"),
                        Problem::PrincipalId { error },
                    )
                })?;
                if !identifiers.insert(subject.as_str().to_owned()) {
                    return Err(Detail::field(
                        format!("{prefix}{SUBJECT_FIELD}"),
                        Problem::DuplicatePrincipal,
                    ));
                }

                let name_text = text_field(account, &prefix, NAME_FIELD)?;
                let name = PrincipalName::parse(name_text).map_err(|error| {
                    Detail::field(
                        format!("{prefix}{NAME_FIELD}"),
                        Problem::PrincipalName { error },
                    )
                })?;
                if !names.insert(name.as_str().to_owned()) {
                    return Err(Detail::field(
                        format!("{prefix}{NAME_FIELD}"),
                        Problem::DuplicateName,
                    ));
                }

                let verifier_text = text_field(account, &prefix, VERIFIER_FIELD)?;
                if verifier_text.is_empty() {
                    return Err(Detail::field(
                        format!("{prefix}{VERIFIER_FIELD}"),
                        Problem::Empty,
                    ));
                }
                let display_name = optional_non_empty_text(account, &prefix, DISPLAY_NAME_FIELD)?;
                let email = optional_non_empty_text(account, &prefix, EMAIL_FIELD)?;
                let email_verified = boolean_field(account, &prefix, EMAIL_VERIFIED_FIELD)?;
                let profile = parse_principal_profile(display_name, email, email_verified)
                    .map_err(|failure| {
                        let key = match failure.field {
                            PrincipalProfileField::DisplayName => DISPLAY_NAME_FIELD,
                            PrincipalProfileField::Email => EMAIL_FIELD,
                            PrincipalProfileField::EmailVerified => EMAIL_VERIFIED_FIELD,
                        };
                        Detail::field(
                            format!("{prefix}{key}"),
                            Problem::Profile {
                                error: failure.error,
                            },
                        )
                    })?;
                accounts.push(AccountConfig {
                    subject,
                    name,
                    verifier: PathBuf::from(verifier_text),
                    profile,
                });
            }
        }
        Some(_) => {
            return Err(Detail::field(
                format!("{PRINCIPALS_TABLE}.{ACCOUNTS_FIELD}"),
                Problem::NotTableArray,
            ));
        }
    }

    Ok(PrincipalsConfig {
        accounts,
        accept_fixture_credential,
    })
}
