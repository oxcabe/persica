//! PostgreSQL implementations of [`carozo::ClientLookup`] and
//! [`carozo::ClientAdmin`].
//!
//! # Security Invariant
//!
//! Client identifiers are unique primary keys; `register` uses
//! `ON CONFLICT (client_id) DO NOTHING` so existing client policies, secret
//! verifiers, and registered public JWKS sets are never silently overwritten.
//! Confidential client secrets are stored strictly as canonical
//! `sha256$<base64url>` verifiers, and `private_key_jwt` clients store
//! validated public JWKS documents only. Every row reconstructs through
//! [`Client::build`] so tampered database records fail closed, and every
//! listing is strictly bounded by `MAX_LIST_LIMIT`.

use core::net::IpAddr;

use carozo::{
    AllowedGrants, Audience, AuthorizationDetailType, CertThumbprint, Client, ClientAdmin,
    ClientAuth, ClientCertThumbprintSet, ClientId, ClientIdentifier, ClientLifecycle, ClientLookup,
    ClientPublicKeySet, ClientPutOutcome, ClientSecretHash, ClientSpec, ClientStatus, ClientType,
    Creation, DelegationPolicy, Deletion, ExternalIssuerUrl, FederatedWorkloadBinding, IdJagTarget,
    JwksUpdateOutcome, Lifetime, MAX_LIST_LIMIT, OwnerContact, PortFuture, RegisteredRedirects,
    Scope, StatusUpdateOutcome, SubjectMatchRule, SubjectMatchRuleRef, Timestamp,
    TlsClientAuthSubject, TlsClientAuthSubjectRef, TrustedIssuerId, Unavailable,
    WorkloadGovernance,
};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use zeroize::Zeroizing;

use super::{PostgresStore, StoreError, row_decode_error, sanitize_sqlx_error};
use crate::draft_validation::parse_token_binding_policy;

/// Capability name reported on read-only client lookup database failures.
const LOOKUP_CAPABILITY: &str = "client_lookup";

/// Capability name reported on administrative client database failures.
const ADMIN_CAPABILITY: &str = "client_admin";

/// Static `SELECT` query fetching one client row by `client_id`.
const SELECT_CLIENT_BY_ID: &str = "SELECT client_id, client_type, redirect_uris, \
    post_logout_redirect_uris, scopes, audience, access_token_lifetime_ms, auth_method, \
    secret_verifier, public_jwks, grant_types, issue_refresh_tokens, require_par, \
    dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens, introspect_audiences, \
    status, expires_at_ms, owner_contact, mtls_subject_match_kind, mtls_subject_match_value, \
    mtls_cert_thumbprints, federated_issuer_id, federated_subject_match_kind, \
    federated_subject_match_value, max_token_lifetime_ms, tokens_per_minute, \
    delegation_policy_json::text AS delegation_policy_text, authorization_details_types \
    FROM client \
    WHERE client_id = $1";

/// Static `SELECT` query listing clients in ascending `client_id` order.
const LIST_CLIENTS_SQL: &str = "SELECT client_id, client_type, redirect_uris, \
    post_logout_redirect_uris, scopes, audience, access_token_lifetime_ms, auth_method, \
    secret_verifier, public_jwks, grant_types, issue_refresh_tokens, require_par, \
    dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens, introspect_audiences, \
    status, expires_at_ms, owner_contact, mtls_subject_match_kind, mtls_subject_match_value, \
    mtls_cert_thumbprints, federated_issuer_id, federated_subject_match_kind, \
    federated_subject_match_value, max_token_lifetime_ms, tokens_per_minute, \
    delegation_policy_json::text AS delegation_policy_text, authorization_details_types \
    FROM client \
    WHERE ($1::text IS NULL OR client_id > $1) \
    ORDER BY client_id ASC \
    LIMIT $2";

/// Stored JSON representation of one [`IdJagTarget`] inside
/// `client.delegation_policy_json`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredIdJagTarget {
    target_issuer: String,
    allowed_resources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target_client_id: Option<String>,
    allowed_scopes: Vec<String>,
    max_lifetime_ms: i64,
}

impl StoredIdJagTarget {
    fn from_domain(target: &IdJagTarget) -> Result<StoredIdJagTarget, InsertClientError> {
        let max_lifetime_ms = i64::try_from(target.max_lifetime().as_millis()).map_err(|_| {
            InsertClientError::UnsupportedValue("invalid ID-JAG target max_lifetime")
        })?;
        Ok(StoredIdJagTarget {
            target_issuer: target.target_issuer().as_str().to_owned(),
            allowed_resources: target
                .allowed_resources()
                .entries()
                .map(ToOwned::to_owned)
                .collect(),
            target_client_id: target.target_client_id().map(|id| id.as_str().to_owned()),
            allowed_scopes: target
                .allowed_scopes()
                .tokens()
                .map(ToOwned::to_owned)
                .collect(),
            max_lifetime_ms,
        })
    }

    fn into_domain(self, capability: &'static str) -> Result<IdJagTarget, Unavailable> {
        let target_issuer = ExternalIssuerUrl::parse(&self.target_issuer)
            .map_err(|_| row_decode_error("client", "invalid_id_jag_target_issuer", capability))?;
        let resource_refs: Vec<&str> = self.allowed_resources.iter().map(String::as_str).collect();
        let allowed_resources = Audience::parse(&resource_refs).map_err(|_| {
            row_decode_error("client", "invalid_id_jag_allowed_resources", capability)
        })?;
        let target_client_id = match self.target_client_id {
            Some(raw) => Some(ClientIdentifier::parse_protocol(&raw).map_err(|_| {
                row_decode_error("client", "invalid_id_jag_target_client_id", capability)
            })?),
            None => None,
        };
        let scopes_joined = self.allowed_scopes.join(" ");
        let allowed_scopes = Scope::parse(&scopes_joined)
            .map_err(|_| row_decode_error("client", "invalid_id_jag_allowed_scopes", capability))?;
        let max_lifetime_ms = u64::try_from(self.max_lifetime_ms)
            .map_err(|_| row_decode_error("client", "invalid_id_jag_max_lifetime", capability))?;
        IdJagTarget::new(
            target_issuer,
            allowed_resources,
            target_client_id,
            allowed_scopes,
            Lifetime::from_millis(max_lifetime_ms),
        )
        .map_err(|_| row_decode_error("client", "invalid_id_jag_target", capability))
    }
}

/// Stored JSON representation of [`DelegationPolicy`] inside
/// `client.delegation_policy_json`.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredDelegationPolicy {
    allow_local_subject_tokens: bool,
    allowed_subject_issuers: Vec<String>,
    max_actor_depth: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_token_lifetime_ms: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allowed_target_audiences: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    id_jag_targets: Vec<StoredIdJagTarget>,
}

impl StoredDelegationPolicy {
    fn from_domain(policy: &DelegationPolicy) -> Result<StoredDelegationPolicy, InsertClientError> {
        let max_token_lifetime_ms = match policy.max_token_lifetime() {
            Some(ttl) => Some(i64::try_from(ttl.as_millis()).map_err(|_| {
                InsertClientError::UnsupportedValue("invalid delegation max_token_lifetime")
            })?),
            None => None,
        };
        let mut id_jag_targets = Vec::with_capacity(policy.id_jag_targets().len());
        for target in policy.id_jag_targets() {
            id_jag_targets.push(StoredIdJagTarget::from_domain(target)?);
        }
        Ok(StoredDelegationPolicy {
            allow_local_subject_tokens: policy.allow_local_subject_tokens(),
            allowed_subject_issuers: policy
                .allowed_subject_issuers()
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
            max_actor_depth: policy.max_actor_depth(),
            max_token_lifetime_ms,
            allowed_target_audiences: policy
                .allowed_target_audiences()
                .map(|aud| aud.entries().map(ToOwned::to_owned).collect()),
            id_jag_targets,
        })
    }

    fn into_domain(self, capability: &'static str) -> Result<DelegationPolicy, Unavailable> {
        let mut issuers = Vec::with_capacity(self.allowed_subject_issuers.len());
        for raw in self.allowed_subject_issuers {
            issuers.push(TrustedIssuerId::parse(&raw).map_err(|_| {
                row_decode_error("client", "invalid_delegation_subject_issuer", capability)
            })?);
        }
        let max_token_lifetime = match self.max_token_lifetime_ms {
            Some(ms) => {
                let ms = u64::try_from(ms).map_err(|_| {
                    row_decode_error("client", "invalid_delegation_lifetime", capability)
                })?;
                Some(Lifetime::from_millis(ms))
            }
            None => None,
        };
        let allowed_target_audiences = match self.allowed_target_audiences {
            Some(entries) => {
                let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
                Some(Audience::parse(&refs).map_err(|_| {
                    row_decode_error("client", "invalid_delegation_audience", capability)
                })?)
            }
            None => None,
        };
        let mut id_jag_targets = Vec::with_capacity(self.id_jag_targets.len());
        for stored in self.id_jag_targets {
            id_jag_targets.push(stored.into_domain(capability)?);
        }
        DelegationPolicy::new(
            self.allow_local_subject_tokens,
            issuers,
            self.max_actor_depth,
            max_token_lifetime,
            allowed_target_audiences,
        )
        .and_then(|policy| policy.with_id_jag_targets(id_jag_targets))
        .map_err(|_| row_decode_error("client", "invalid_delegation_policy", capability))
    }
}

/// Reconstructs a validated [`Client`] from one `client` row through
/// [`Client::build`].
fn decode_client_row(
    row: &sqlx::postgres::PgRow,
    capability: &'static str,
) -> Result<Client, Unavailable> {
    let raw_id: String = row.get("client_id");
    let raw_type: String = row.get("client_type");
    let redirect_uris: Vec<String> = row.get("redirect_uris");
    let post_logout_uris: Option<Vec<String>> = row.get("post_logout_redirect_uris");
    let raw_scopes: String = row.get("scopes");
    let raw_audience: Vec<String> = row.get("audience");
    let access_lifetime_ms: Option<i64> = row.get("access_token_lifetime_ms");
    let auth_method: String = row.get("auth_method");
    let secret_verifier: Option<Zeroizing<String>> = row
        .get::<Option<String>, _>("secret_verifier")
        .map(Zeroizing::new);
    let public_jwks: Option<String> = row.get("public_jwks");
    let grant_types: Vec<String> = row.get("grant_types");
    let issue_refresh_tokens: bool = row.get("issue_refresh_tokens");
    let require_par: bool = row.get("require_par");
    let dpop_bound_access_tokens: bool = row.get("dpop_bound_access_tokens");
    let tls_client_certificate_bound_access_tokens: bool =
        row.get("tls_client_certificate_bound_access_tokens");
    let introspect_audiences: Option<Vec<String>> = row.get("introspect_audiences");
    let raw_status: String = row.get("status");
    let expires_at_ms: Option<i64> = row.get("expires_at_ms");
    let raw_owner_contact: Option<String> = row.get("owner_contact");
    let mtls_subject_match_kind: Option<String> = row.get("mtls_subject_match_kind");
    let mtls_subject_match_value: Option<String> = row.get("mtls_subject_match_value");
    let mtls_cert_thumbprints: Option<Vec<String>> = row.get("mtls_cert_thumbprints");
    let federated_issuer_id: Option<String> = row.get("federated_issuer_id");
    let federated_subject_match_kind: Option<String> = row.get("federated_subject_match_kind");
    let federated_subject_match_value: Option<String> = row.get("federated_subject_match_value");
    let max_token_lifetime_ms: Option<i64> = row.get("max_token_lifetime_ms");
    let tokens_per_minute: Option<i32> = row.get("tokens_per_minute");
    let delegation_policy_text: Option<String> = row.get("delegation_policy_text");
    let raw_authorization_details_types: Vec<String> = row.get("authorization_details_types");

    let id = ClientId::parse(&raw_id)
        .map_err(|_| row_decode_error("client", "invalid_client_id", capability))?;
    let client_type = match raw_type.as_str() {
        "native" => ClientType::Native,
        "web" => ClientType::Web,
        _ => {
            return Err(row_decode_error(
                "client",
                "invalid_client_type",
                capability,
            ));
        }
    };
    let grant_refs: Vec<&str> = grant_types.iter().map(String::as_str).collect();
    let allowed_grants = AllowedGrants::parse_slice(&grant_refs)
        .map_err(|_| row_decode_error("client", "invalid_grant_types", capability))?;
    if issue_refresh_tokens != allowed_grants.has_refresh_token() {
        return Err(row_decode_error(
            "client",
            "inconsistent_refresh_token_flag",
            capability,
        ));
    }

    let redirects = if redirect_uris.is_empty() {
        None
    } else {
        let redirect_refs: Vec<&str> = redirect_uris.iter().map(String::as_str).collect();
        Some(
            RegisteredRedirects::new(client_type, &redirect_refs)
                .map_err(|_| row_decode_error("client", "invalid_redirect_uris", capability))?,
        )
    };
    let scopes = Scope::parse(&raw_scopes)
        .map_err(|_| row_decode_error("client", "invalid_scopes", capability))?;
    let aud_refs: Vec<&str> = raw_audience.iter().map(String::as_str).collect();
    let audience = Audience::parse(&aud_refs)
        .map_err(|_| row_decode_error("client", "invalid_audience", capability))?;

    let access_token_lifetime = match access_lifetime_ms {
        Some(ms) => {
            let ms = u64::try_from(ms).map_err(|_| {
                row_decode_error("client", "invalid_access_token_lifetime", capability)
            })?;
            Some(Lifetime::from_millis(ms))
        }
        None => None,
    };

    let auth = match auth_method.as_str() {
        "none" => ClientAuth::None,
        "client_secret_basic" => {
            let encoded = secret_verifier
                .ok_or_else(|| row_decode_error("client", "missing_secret_verifier", capability))?;
            let hash = ClientSecretHash::parse_verifier(&encoded)
                .map_err(|_| row_decode_error("client", "invalid_secret_verifier", capability))?;
            ClientAuth::SecretBasic(hash)
        }
        "private_key_jwt" => {
            let jwks_json = public_jwks
                .ok_or_else(|| row_decode_error("client", "missing_public_jwks", capability))?;
            let keys = ClientPublicKeySet::parse_jwks_json(&jwks_json)
                .map_err(|_| row_decode_error("client", "invalid_public_jwks", capability))?;
            ClientAuth::PrivateKeyJwt(keys)
        }
        "tls_client_auth" => {
            let kind = mtls_subject_match_kind
                .ok_or_else(|| row_decode_error("client", "missing_mtls_subject", capability))?;
            let value = mtls_subject_match_value
                .ok_or_else(|| row_decode_error("client", "missing_mtls_subject", capability))?;
            let subject = match kind.as_str() {
                "subject_dn" => TlsClientAuthSubject::subject_dn(&value),
                "san_dns" => TlsClientAuthSubject::san_dns(&value),
                "san_uri" => TlsClientAuthSubject::san_uri(&value),
                "san_ip" => {
                    let ip: IpAddr = value.parse().map_err(|_| {
                        row_decode_error("client", "invalid_mtls_subject", capability)
                    })?;
                    Ok(TlsClientAuthSubject::san_ip(ip))
                }
                "san_email" => TlsClientAuthSubject::san_email(&value),
                _ => {
                    return Err(row_decode_error(
                        "client",
                        "invalid_mtls_subject",
                        capability,
                    ));
                }
            }
            .map_err(|_| row_decode_error("client", "invalid_mtls_subject", capability))?;
            ClientAuth::TlsClientAuth(subject)
        }
        "self_signed_tls_client_auth" => {
            let raw_list = mtls_cert_thumbprints.ok_or_else(|| {
                row_decode_error("client", "missing_mtls_cert_thumbprints", capability)
            })?;
            let mut parsed = Vec::with_capacity(raw_list.len());
            for item in &raw_list {
                parsed.push(CertThumbprint::parse(item).map_err(|_| {
                    row_decode_error("client", "invalid_mtls_cert_thumbprint", capability)
                })?);
            }
            let set = ClientCertThumbprintSet::new(parsed).map_err(|_| {
                row_decode_error("client", "invalid_mtls_cert_thumbprints", capability)
            })?;
            ClientAuth::SelfSignedTlsClientAuth(set)
        }
        "federated_jwt" => {
            let raw_issuer_id = federated_issuer_id.ok_or_else(|| {
                row_decode_error("client", "missing_federated_issuer", capability)
            })?;
            let issuer_id = TrustedIssuerId::parse(&raw_issuer_id)
                .map_err(|_| row_decode_error("client", "invalid_federated_issuer", capability))?;
            let kind = federated_subject_match_kind.ok_or_else(|| {
                row_decode_error("client", "missing_federated_subject", capability)
            })?;
            let rule = match kind.as_str() {
                "exact" => {
                    let val = federated_subject_match_value.ok_or_else(|| {
                        row_decode_error("client", "missing_federated_subject", capability)
                    })?;
                    SubjectMatchRule::exact(&val).map_err(|_| {
                        row_decode_error("client", "invalid_federated_subject", capability)
                    })?
                }
                "prefix" => {
                    let val = federated_subject_match_value.ok_or_else(|| {
                        row_decode_error("client", "missing_federated_subject", capability)
                    })?;
                    SubjectMatchRule::prefix(&val).map_err(|_| {
                        row_decode_error("client", "invalid_federated_subject", capability)
                    })?
                }
                "any" => SubjectMatchRule::any(),
                _ => {
                    return Err(row_decode_error(
                        "client",
                        "invalid_federated_subject",
                        capability,
                    ));
                }
            };
            ClientAuth::FederatedJwt(FederatedWorkloadBinding::new(issuer_id, rule))
        }
        _ => {
            return Err(row_decode_error(
                "client",
                "invalid_auth_method",
                capability,
            ));
        }
    };

    let introspect_audiences = match introspect_audiences {
        Some(list) => {
            let refs: Vec<&str> = list.iter().map(String::as_str).collect();
            Some(Audience::parse(&refs).map_err(|_| {
                row_decode_error("client", "invalid_introspect_audiences", capability)
            })?)
        }
        None => None,
    };

    let post_logout_redirects = match post_logout_uris {
        Some(list) => {
            let refs: Vec<&str> = list.iter().map(String::as_str).collect();
            Some(RegisteredRedirects::new(client_type, &refs).map_err(|_| {
                row_decode_error("client", "invalid_post_logout_redirect_uris", capability)
            })?)
        }
        None => None,
    };

    let status = ClientStatus::parse(&raw_status)
        .ok_or_else(|| row_decode_error("client", "invalid_status", capability))?;
    let owner_contact = match raw_owner_contact {
        Some(raw) => Some(
            OwnerContact::parse(&raw)
                .map_err(|_| row_decode_error("client", "invalid_owner_contact", capability))?,
        ),
        None => None,
    };
    let lifecycle = ClientLifecycle::new(
        status,
        expires_at_ms.map(Timestamp::from_millis),
        owner_contact,
    );

    let max_token_lifetime = match max_token_lifetime_ms {
        Some(ms) => {
            let ms = u64::try_from(ms).map_err(|_| {
                row_decode_error("client", "invalid_max_token_lifetime", capability)
            })?;
            Some(Lifetime::from_millis(ms))
        }
        None => None,
    };
    let tokens_per_minute = match tokens_per_minute {
        Some(raw) => Some(
            u32::try_from(raw)
                .map_err(|_| row_decode_error("client", "invalid_tokens_per_minute", capability))?,
        ),
        None => None,
    };
    let workload_governance = WorkloadGovernance::new(max_token_lifetime, tokens_per_minute)
        .map_err(|_| row_decode_error("client", "invalid_workload_governance", capability))?;

    let delegation_policy = match delegation_policy_text {
        Some(json) => {
            let stored: StoredDelegationPolicy = serde_json::from_str(&json).map_err(|_| {
                row_decode_error("client", "invalid_delegation_policy_json", capability)
            })?;
            Some(stored.into_domain(capability)?)
        }
        None => None,
    };

    let mut authorization_details_types = Vec::with_capacity(raw_authorization_details_types.len());
    for raw in &raw_authorization_details_types {
        authorization_details_types.push(AuthorizationDetailType::parse(raw).map_err(|_| {
            row_decode_error("client", "invalid_authorization_details_type", capability)
        })?);
    }

    let token_binding = parse_token_binding_policy(
        dpop_bound_access_tokens,
        tls_client_certificate_bound_access_tokens,
    )
    .map_err(|()| row_decode_error("client", "invalid_client_config", capability))?;

    Client::build(ClientSpec {
        id,
        client_type,
        redirects,
        scopes,
        audience,
        access_token_lifetime,
        auth,
        allowed_grants,
        require_pushed_authorization_requests: require_par,
        token_binding,
        introspect_audiences,
        post_logout_redirects,
        lifecycle,
        workload_governance,
        delegation_policy,
        authorization_details_types,
    })
    .map_err(|_| row_decode_error("client", "invalid_client_config", capability))
}

/// Encoded authentication material columns extracted from [`ClientAuth`].
struct EncodedAuth {
    auth_method: &'static str,
    secret_verifier: Option<Zeroizing<String>>,
    public_jwks: Option<String>,
    mtls_subject_match_kind: Option<&'static str>,
    mtls_subject_match_value: Option<String>,
    mtls_cert_thumbprints: Option<Vec<String>>,
    federated_issuer_id: Option<String>,
    federated_subject_match_kind: Option<&'static str>,
    federated_subject_match_value: Option<String>,
}

/// Projects a [`ClientAuth`] into its stored relational columns.
///
/// # Security Invariant
///
/// Fails closed for any unrecognized authentication variant rather than
/// downgrading a client to `"none"`. The encoded client secret verifier
/// remains wrapped in [`Zeroizing`] until bound into the query and dropped.
fn encode_auth(auth: &ClientAuth) -> Result<EncodedAuth, InsertClientError> {
    let mut out = EncodedAuth {
        auth_method: "none",
        secret_verifier: None,
        public_jwks: None,
        mtls_subject_match_kind: None,
        mtls_subject_match_value: None,
        mtls_cert_thumbprints: None,
        federated_issuer_id: None,
        federated_subject_match_kind: None,
        federated_subject_match_value: None,
    };
    match auth {
        ClientAuth::None => {}
        ClientAuth::SecretBasic(hash) => {
            out.auth_method = "client_secret_basic";
            out.secret_verifier = Some(hash.encode_verifier());
        }
        ClientAuth::PrivateKeyJwt(keys) => {
            out.auth_method = "private_key_jwt";
            out.public_jwks = Some(keys.to_jwks_json());
        }
        ClientAuth::TlsClientAuth(subject) => {
            out.auth_method = "tls_client_auth";
            let (kind, value) = match subject.as_ref() {
                TlsClientAuthSubjectRef::SubjectDn(v) => ("subject_dn", v.to_owned()),
                TlsClientAuthSubjectRef::SanDns(v) => ("san_dns", v.to_owned()),
                TlsClientAuthSubjectRef::SanUri(v) => ("san_uri", v.to_owned()),
                TlsClientAuthSubjectRef::Spiffe(id) => ("san_uri", id.as_str().to_owned()),
                TlsClientAuthSubjectRef::SanIp(ip) => ("san_ip", ip.to_string()),
                TlsClientAuthSubjectRef::SanEmail(v) => ("san_email", v.to_owned()),
            };
            out.mtls_subject_match_kind = Some(kind);
            out.mtls_subject_match_value = Some(value);
        }
        ClientAuth::SelfSignedTlsClientAuth(set) => {
            out.auth_method = "self_signed_tls_client_auth";
            out.mtls_cert_thumbprints = Some(
                set.thumbprints()
                    .iter()
                    .map(CertThumbprint::encode)
                    .collect(),
            );
        }
        ClientAuth::FederatedJwt(binding) => {
            out.auth_method = "federated_jwt";
            out.federated_issuer_id = Some(binding.issuer_id().as_str().to_owned());
            let (kind, value) = match binding.subject_match().as_ref() {
                SubjectMatchRuleRef::Exact(v) => ("exact", Some(v.to_owned())),
                SubjectMatchRuleRef::Prefix(v) => ("prefix", Some(v.to_owned())),
                SubjectMatchRuleRef::Any => ("any", None),
            };
            out.federated_subject_match_kind = Some(kind);
            out.federated_subject_match_value = value;
        }
        _ => {
            return Err(InsertClientError::UnsupportedValue(
                "unsupported client authentication method",
            ));
        }
    }
    Ok(out)
}

/// Error returned by [`insert_client_if_absent`].
enum InsertClientError {
    /// The client carried an unsupported authentication method or out-of-range
    /// lifetime value.
    UnsupportedValue(&'static str),
    /// Executing the `INSERT INTO client` statement failed.
    Sqlx(sqlx::Error),
}

/// PostgreSQL SQLSTATE code for a `unique_violation`.
const UNIQUE_VIOLATION: &str = "23505";

/// Maximum retry attempts when a concurrent `put` inserts the same `client_id`
/// between the row lock probe and the insert statement.
const MAX_PUT_RETRIES: usize = 8;

/// Reports whether `error` is a PostgreSQL `unique_violation` (`SQLSTATE 23505`).
fn is_unique_violation(error: &sqlx::Error) -> bool {
    match error {
        sqlx::Error::Database(db) => db.code().as_deref() == Some(UNIQUE_VIOLATION),
        _ => false,
    }
}

/// Validated relational columns extracted from a [`Client`] for SQL writes.
///
/// # Security Invariant
///
/// Keeps the encoded client secret verifier inside [`Zeroizing`] until bound
/// into the SQL statement and dropped.
struct EncodedClient {
    client_id: String,
    client_type: String,
    redirect_uris: Vec<String>,
    post_logout_uris: Option<Vec<String>>,
    scopes: String,
    audience: Vec<String>,
    access_lifetime_ms: Option<i64>,
    auth: EncodedAuth,
    grant_types: Vec<&'static str>,
    issue_refresh_tokens: bool,
    require_par: bool,
    dpop_bound_access_tokens: bool,
    tls_client_certificate_bound_access_tokens: bool,
    introspect_audiences: Option<Vec<String>>,
    status: &'static str,
    expires_at_ms: Option<i64>,
    owner_contact: Option<String>,
    max_token_lifetime_ms: Option<i64>,
    tokens_per_minute: Option<i32>,
    delegation_policy_json: Option<String>,
    authorization_details_types: Vec<String>,
}

impl EncodedClient {
    fn encode(client: &Client) -> Result<EncodedClient, InsertClientError> {
        let registered_id = client
            .registered_id()
            .ok_or(InsertClientError::UnsupportedValue(
                "metadata-document clients cannot be stored as registered clients",
            ))?;
        let redirect_uris = client
            .redirects()
            .map(RegisteredRedirects::to_stored_uris)
            .unwrap_or_default();
        let post_logout_uris = client
            .post_logout_redirects()
            .map(RegisteredRedirects::to_stored_uris);
        let scopes = client.scopes().to_string();
        let audience: Vec<String> = client.audience().entries().map(ToOwned::to_owned).collect();
        let access_lifetime_ms = match client.access_token_lifetime_override() {
            Some(lifetime) => Some(i64::try_from(lifetime.as_millis()).map_err(|_| {
                InsertClientError::UnsupportedValue("invalid access token lifetime")
            })?),
            None => None,
        };
        let auth = encode_auth(client.auth())?;
        let grant_types: Vec<&'static str> = client.allowed_grants().as_strs();
        let introspect_audiences = client.introspect_audiences().map(|aud| {
            aud.entries()
                .map(ToOwned::to_owned)
                .collect::<Vec<String>>()
        });
        let max_token_lifetime_ms = match client.workload_governance().max_token_lifetime() {
            Some(ttl) => Some(i64::try_from(ttl.as_millis()).map_err(|_| {
                InsertClientError::UnsupportedValue("invalid workload max_token_lifetime")
            })?),
            None => None,
        };
        let tokens_per_minute = match client.workload_governance().tokens_per_minute() {
            Some(limit) => Some(i32::try_from(limit).map_err(|_| {
                InsertClientError::UnsupportedValue("invalid workload tokens_per_minute")
            })?),
            None => None,
        };
        let delegation_policy_json = match client.delegation_policy() {
            Some(policy) => {
                let stored = StoredDelegationPolicy::from_domain(policy)?;
                Some(serde_json::to_string(&stored).map_err(|_| {
                    InsertClientError::UnsupportedValue("invalid delegation policy")
                })?)
            }
            None => None,
        };
        let authorization_details_types: Vec<String> = client
            .authorization_details_types()
            .iter()
            .map(|ty| ty.as_str().to_owned())
            .collect();

        Ok(EncodedClient {
            client_id: registered_id.as_str().to_owned(),
            client_type: client.client_type().to_string(),
            redirect_uris,
            post_logout_uris,
            scopes,
            audience,
            access_lifetime_ms,
            auth,
            grant_types,
            issue_refresh_tokens: client.issues_refresh_tokens(),
            require_par: client.requires_pushed_authorization_requests(),
            dpop_bound_access_tokens: client.requires_dpop_bound_access_tokens(),
            tls_client_certificate_bound_access_tokens: client
                .requires_tls_client_certificate_bound_access_tokens(),
            introspect_audiences,
            status: client.lifecycle().status().as_str(),
            expires_at_ms: client.lifecycle().expires_at().map(Timestamp::as_millis),
            owner_contact: client
                .lifecycle()
                .owner_contact()
                .map(|c| c.as_str().to_owned()),
            max_token_lifetime_ms,
            tokens_per_minute,
            delegation_policy_json,
            authorization_details_types,
        })
    }
}

/// Inserts one validated [`Client`] row using `ON CONFLICT (client_id) DO NOTHING`
/// and returns the number of inserted rows (`1` if created, `0` if duplicate).
async fn insert_client_if_absent(
    pool: &sqlx::PgPool,
    client: &Client,
    now_ms: i64,
) -> Result<u64, InsertClientError> {
    let encoded = EncodedClient::encode(client)?;

    sqlx::query(
        "INSERT INTO client ( \
             client_id, client_type, redirect_uris, post_logout_redirect_uris, \
             scopes, audience, access_token_lifetime_ms, auth_method, secret_verifier, \
             public_jwks, grant_types, issue_refresh_tokens, require_par, \
             dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens, \
             introspect_audiences, status, expires_at_ms, owner_contact, \
             mtls_subject_match_kind, mtls_subject_match_value, mtls_cert_thumbprints, \
             federated_issuer_id, federated_subject_match_kind, federated_subject_match_value, \
             max_token_lifetime_ms, tokens_per_minute, delegation_policy_json, \
             authorization_details_types, created_at \
         ) VALUES ( \
             $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
             $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28::jsonb, $29, $30 \
         ) \
         ON CONFLICT (client_id) DO NOTHING",
    )
    .bind(&encoded.client_id)
    .bind(&encoded.client_type)
    .bind(&encoded.redirect_uris)
    .bind(&encoded.post_logout_uris)
    .bind(&encoded.scopes)
    .bind(&encoded.audience)
    .bind(encoded.access_lifetime_ms)
    .bind(encoded.auth.auth_method)
    .bind(encoded.auth.secret_verifier.as_deref().map(String::as_str))
    .bind(&encoded.auth.public_jwks)
    .bind(&encoded.grant_types)
    .bind(encoded.issue_refresh_tokens)
    .bind(encoded.require_par)
    .bind(encoded.dpop_bound_access_tokens)
    .bind(encoded.tls_client_certificate_bound_access_tokens)
    .bind(&encoded.introspect_audiences)
    .bind(encoded.status)
    .bind(encoded.expires_at_ms)
    .bind(&encoded.owner_contact)
    .bind(encoded.auth.mtls_subject_match_kind)
    .bind(&encoded.auth.mtls_subject_match_value)
    .bind(&encoded.auth.mtls_cert_thumbprints)
    .bind(&encoded.auth.federated_issuer_id)
    .bind(encoded.auth.federated_subject_match_kind)
    .bind(&encoded.auth.federated_subject_match_value)
    .bind(encoded.max_token_lifetime_ms)
    .bind(encoded.tokens_per_minute)
    .bind(&encoded.delegation_policy_json)
    .bind(&encoded.authorization_details_types)
    .bind(now_ms)
    .execute(pool)
    .await
    .map(|result| result.rows_affected())
    .map_err(InsertClientError::Sqlx)
}

impl PostgresStore {
    /// Seeds startup-configured TOML clients into PostgreSQL using
    /// `ON CONFLICT (client_id) DO NOTHING`, preserving any runtime-managed
    /// clients across restarts.
    pub async fn seed_clients(&self, clients: &[Client], now: Timestamp) -> Result<(), StoreError> {
        let now_ms = now.as_millis();
        for client in clients {
            insert_client_if_absent(&self.pool, client, now_ms)
                .await
                .map_err(|error| match error {
                    InsertClientError::UnsupportedValue(message) => StoreError::Database {
                        message: String::from(message),
                    },
                    InsertClientError::Sqlx(error) => StoreError::Database {
                        message: sanitize_sqlx_error(&error),
                    },
                })?;
        }
        Ok(())
    }
}

impl ClientLookup for PostgresStore {
    fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(SELECT_CLIENT_BY_ID)
                .bind(id.as_str())
                .fetch_optional(&pool)
                .await
                .map_err(|_| Unavailable::new(LOOKUP_CAPABILITY))?;

            match row {
                Some(row) => Ok(Some(decode_client_row(&row, LOOKUP_CAPABILITY)?)),
                None => Ok(None),
            }
        })
    }
}

impl ClientAdmin for PostgresStore {
    fn register(&self, client: Client, now: Timestamp) -> PortFuture<'_, Creation> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let affected = insert_client_if_absent(&pool, &client, now.as_millis())
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

            if affected == 1 {
                Ok(Creation::Created)
            } else {
                Ok(Creation::Duplicate)
            }
        })
    }

    fn put(&self, client: Client, now: Timestamp) -> PortFuture<'_, ClientPutOutcome> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let encoded =
                EncodedClient::encode(&client).map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
            let now_ms = now.as_millis();

            for _ in 0..MAX_PUT_RETRIES {
                let mut tx = pool
                    .begin()
                    .await
                    .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

                let existing: Option<(i32,)> =
                    sqlx::query_as("SELECT 1 FROM client WHERE client_id = $1 FOR UPDATE")
                        .bind(&encoded.client_id)
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

                if existing.is_some() {
                    sqlx::query(
                        "UPDATE client \
                            SET client_type = $2, \
                                redirect_uris = $3, \
                                post_logout_redirect_uris = $4, \
                                scopes = $5, \
                                audience = $6, \
                                access_token_lifetime_ms = $7, \
                                auth_method = $8, \
                                secret_verifier = $9, \
                                public_jwks = $10, \
                                grant_types = $11, \
                                issue_refresh_tokens = $12, \
                                require_par = $13, \
                                dpop_bound_access_tokens = $14, \
                                tls_client_certificate_bound_access_tokens = $15, \
                                introspect_audiences = $16, \
                                status = $17, \
                                expires_at_ms = $18, \
                                owner_contact = $19, \
                                mtls_subject_match_kind = $20, \
                                mtls_subject_match_value = $21, \
                                mtls_cert_thumbprints = $22, \
                                federated_issuer_id = $23, \
                                federated_subject_match_kind = $24, \
                                federated_subject_match_value = $25, \
                                max_token_lifetime_ms = $26, \
                                tokens_per_minute = $27, \
                                delegation_policy_json = $28::jsonb, \
                                authorization_details_types = $29 \
                          WHERE client_id = $1",
                    )
                    .bind(&encoded.client_id)
                    .bind(&encoded.client_type)
                    .bind(&encoded.redirect_uris)
                    .bind(&encoded.post_logout_uris)
                    .bind(&encoded.scopes)
                    .bind(&encoded.audience)
                    .bind(encoded.access_lifetime_ms)
                    .bind(encoded.auth.auth_method)
                    .bind(encoded.auth.secret_verifier.as_deref().map(String::as_str))
                    .bind(&encoded.auth.public_jwks)
                    .bind(&encoded.grant_types)
                    .bind(encoded.issue_refresh_tokens)
                    .bind(encoded.require_par)
                    .bind(encoded.dpop_bound_access_tokens)
                    .bind(encoded.tls_client_certificate_bound_access_tokens)
                    .bind(&encoded.introspect_audiences)
                    .bind(encoded.status)
                    .bind(encoded.expires_at_ms)
                    .bind(&encoded.owner_contact)
                    .bind(encoded.auth.mtls_subject_match_kind)
                    .bind(&encoded.auth.mtls_subject_match_value)
                    .bind(&encoded.auth.mtls_cert_thumbprints)
                    .bind(&encoded.auth.federated_issuer_id)
                    .bind(encoded.auth.federated_subject_match_kind)
                    .bind(&encoded.auth.federated_subject_match_value)
                    .bind(encoded.max_token_lifetime_ms)
                    .bind(encoded.tokens_per_minute)
                    .bind(&encoded.delegation_policy_json)
                    .bind(&encoded.authorization_details_types)
                    .execute(&mut *tx)
                    .await
                    .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

                    tx.commit()
                        .await
                        .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
                    return Ok(ClientPutOutcome::Updated);
                }

                let insert_result = sqlx::query(
                    "INSERT INTO client ( \
                         client_id, client_type, redirect_uris, post_logout_redirect_uris, \
                         scopes, audience, access_token_lifetime_ms, auth_method, secret_verifier, \
                         public_jwks, grant_types, issue_refresh_tokens, require_par, \
                         dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens, \
                         introspect_audiences, status, expires_at_ms, owner_contact, \
                         mtls_subject_match_kind, mtls_subject_match_value, mtls_cert_thumbprints, \
                         federated_issuer_id, federated_subject_match_kind, \
                         federated_subject_match_value, max_token_lifetime_ms, tokens_per_minute, \
                         delegation_policy_json, authorization_details_types, created_at \
                     ) VALUES ( \
                         $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
                         $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28::jsonb, $29, $30 \
                     )",
                )
                .bind(&encoded.client_id)
                .bind(&encoded.client_type)
                .bind(&encoded.redirect_uris)
                .bind(&encoded.post_logout_uris)
                .bind(&encoded.scopes)
                .bind(&encoded.audience)
                .bind(encoded.access_lifetime_ms)
                .bind(encoded.auth.auth_method)
                .bind(encoded.auth.secret_verifier.as_deref().map(String::as_str))
                .bind(&encoded.auth.public_jwks)
                .bind(&encoded.grant_types)
                .bind(encoded.issue_refresh_tokens)
                .bind(encoded.require_par)
                .bind(encoded.dpop_bound_access_tokens)
                .bind(encoded.tls_client_certificate_bound_access_tokens)
                .bind(&encoded.introspect_audiences)
                .bind(encoded.status)
                .bind(encoded.expires_at_ms)
                .bind(&encoded.owner_contact)
                .bind(encoded.auth.mtls_subject_match_kind)
                .bind(&encoded.auth.mtls_subject_match_value)
                .bind(&encoded.auth.mtls_cert_thumbprints)
                .bind(&encoded.auth.federated_issuer_id)
                .bind(encoded.auth.federated_subject_match_kind)
                .bind(&encoded.auth.federated_subject_match_value)
                .bind(encoded.max_token_lifetime_ms)
                .bind(encoded.tokens_per_minute)
                .bind(&encoded.delegation_policy_json)
                .bind(&encoded.authorization_details_types)
                .bind(now_ms)
                .execute(&mut *tx)
                .await;

                match insert_result {
                    Ok(_) => {
                        tx.commit()
                            .await
                            .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
                        return Ok(ClientPutOutcome::Created);
                    }
                    Err(ref error) if is_unique_violation(error) => {
                        // A concurrent caller inserted the same `client_id`
                        // between the row lock check and insert; retry to
                        // acquire the row lock and perform the update.
                        drop(tx);
                    }
                    Err(_) => return Err(Unavailable::new(ADMIN_CAPABILITY)),
                }
            }

            Err(Unavailable::new(ADMIN_CAPABILITY))
        })
    }

    fn update_client_jwks(
        &self,
        id: ClientId,
        keys: ClientPublicKeySet,
    ) -> PortFuture<'_, JwksUpdateOutcome> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let jwks_json = keys.to_jwks_json();
            let mut tx = pool
                .begin()
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

            let row: Option<(String,)> =
                sqlx::query_as("SELECT auth_method FROM client WHERE client_id = $1 FOR UPDATE")
                    .bind(id.as_str())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

            let Some((auth_method,)) = row else {
                return Ok(JwksUpdateOutcome::Unknown);
            };
            if auth_method != "private_key_jwt" {
                return Ok(JwksUpdateOutcome::NotPrivateKeyJwt);
            }

            sqlx::query("UPDATE client SET public_jwks = $1 WHERE client_id = $2")
                .bind(&jwks_json)
                .bind(id.as_str())
                .execute(&mut *tx)
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

            tx.commit()
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
            Ok(JwksUpdateOutcome::Updated)
        })
    }

    fn set_status(
        &self,
        id: ClientId,
        status: ClientStatus,
        _now: Timestamp,
    ) -> PortFuture<'_, StatusUpdateOutcome> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let affected = sqlx::query("UPDATE client SET status = $2 WHERE client_id = $1")
                .bind(id.as_str())
                .bind(status.as_str())
                .execute(&pool)
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?
                .rows_affected();

            if affected == 1 {
                Ok(StatusUpdateOutcome::Updated)
            } else {
                Ok(StatusUpdateOutcome::Unknown)
            }
        })
    }

    fn delete(&self, id: ClientId) -> PortFuture<'_, Deletion> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let affected = sqlx::query("DELETE FROM client WHERE client_id = $1")
                .bind(id.as_str())
                .execute(&pool)
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?
                .rows_affected();

            if affected == 1 {
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }

    fn list(&self, after: Option<ClientId>, limit: u16) -> PortFuture<'_, Vec<Client>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let bounded = i64::from(limit.clamp(1, MAX_LIST_LIMIT));
            let cursor = after.as_ref().map(ClientId::as_str);
            let rows = sqlx::query(LIST_CLIENTS_SQL)
                .bind(cursor)
                .bind(bounded)
                .fetch_all(&pool)
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

            let mut clients = Vec::with_capacity(rows.len());
            for row in &rows {
                clients.push(decode_client_row(row, ADMIN_CAPABILITY)?);
            }
            Ok(clients)
        })
    }
}
