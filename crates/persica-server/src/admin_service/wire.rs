//! JSON wire DTOs and query string parsers for the administrative REST API.
//!
//! Defines the strict `#[serde(deny_unknown_fields)]` request schemas,
//! non-secret response views, and shared JSON sub-DTOs reused by declarative
//! reconciliation in [`crate::reconcile`].
//!
//! # Security invariant
//!
//! Every request struct denies unknown fields without `#[serde(flatten)]`,
//! secret verifier strings convert immediately into [`Zeroizing`] drafts, and
//! every response view omits client secret hashes and Argon2id password
//! verifiers.

use carozo::{
    AuditEventKind, AuditQuery, CertThumbprint, Client, ClientAuth, ClientId,
    DEFAULT_AUDIT_QUERY_LIMIT, DEFAULT_LIST_LIMIT, DelegationPolicy, ExternalKeySource, Form,
    IdJagTarget, KeyEntry, KeyStatus, MAX_ID_JAG_LIFETIME_SECONDS, MAX_LIST_LIMIT, PasskeySummary,
    Principal, PrincipalFactors, PrincipalId, RegisteredRedirects, SubjectMatchRule,
    SubjectMatchRuleRef, Timestamp, TlsClientAuthSubjectRef, TrustedIssuer, TrustedIssuerId,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::admin_control::{
    AdminError, ClientDraft, DelegationPolicyDraft, IdJagTargetDraft, PrincipalDraft,
    PrincipalPutDraft, SubjectMatchDraft, TrustedIssuerDraft,
};
use crate::certificate::CertificateMetadata;
use crate::keys::FileKeysSnapshot;

/// Parses bounded query filters for `GET /admin/v1/audit`.
pub(super) fn parse_audit_query(query: &str) -> Result<AuditQuery, ()> {
    if query.is_empty() {
        return Ok(AuditQuery::default());
    }
    let form = Form::parse(query).map_err(|_| ())?;
    for (name, _) in form.pairs() {
        if !matches!(
            name,
            "limit" | "after_seq" | "event" | "since_ms" | "until_ms"
        ) {
            return Err(());
        }
    }
    let after_seq = match form.value("after_seq") {
        Some(raw) => Some(raw.parse::<u64>().map_err(|_| ())?),
        None => None,
    };
    let kind = match form.value("event") {
        Some(raw) => Some(AuditEventKind::parse(raw).ok_or(())?),
        None => None,
    };
    let since = match form.value("since_ms") {
        Some(raw) => Some(Timestamp::from_millis(raw.parse::<i64>().map_err(|_| ())?)),
        None => None,
    };
    let until = match form.value("until_ms") {
        Some(raw) => Some(Timestamp::from_millis(raw.parse::<i64>().map_err(|_| ())?)),
        None => None,
    };
    let limit = match form.value("limit") {
        Some(raw) => raw.parse::<u16>().map_err(|_| ())?,
        None => DEFAULT_AUDIT_QUERY_LIMIT,
    };
    AuditQuery::new(after_seq, kind, since, until, limit).map_err(|_| ())
}

/// Parses optional `after` and `limit` pagination parameters.
pub(super) fn parse_list_query<T, E>(
    query: &str,
    parse_cursor: fn(&str) -> Result<T, E>,
) -> Result<(Option<T>, u16), ()> {
    if query.is_empty() {
        return Ok((None, DEFAULT_LIST_LIMIT));
    }
    let form = Form::parse(query).map_err(|_| ())?;
    for (name, _) in form.pairs() {
        if name != "after" && name != "limit" {
            return Err(());
        }
    }
    let after = match form.value("after") {
        Some(raw) => Some(parse_cursor(raw).map_err(|_| ())?),
        None => None,
    };
    let limit = match form.value("limit") {
        Some(raw) => {
            let parsed = raw.parse::<u16>().map_err(|_| ())?;
            if parsed == 0 || parsed > MAX_LIST_LIMIT {
                return Err(());
            }
            parsed
        }
        None => DEFAULT_LIST_LIMIT,
    };
    Ok((after, limit))
}

/// JSON request payload for `POST /admin/v1/keys/{stage,promote,retire}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct KeyTransitionRequest {
    pub(super) kid: String,
}

/// Non-secret administrative JSON representation of the active TLS leaf
/// certificate chain.
#[derive(Serialize)]
pub(super) struct TlsCertificateView {
    fingerprint_sha256: String,
    not_before_ms: i64,
    not_after_ms: i64,
    chain_len: usize,
}

impl TlsCertificateView {
    pub(super) fn from_metadata(meta: &CertificateMetadata) -> TlsCertificateView {
        TlsCertificateView {
            fingerprint_sha256: meta.fingerprint_sha256().to_owned(),
            not_before_ms: meta.not_before().as_millis(),
            not_after_ms: meta.not_after().as_millis(),
            chain_len: meta.chain_len(),
        }
    }
}

/// Non-secret administrative JSON representation of one signing key entry.
#[derive(Serialize)]
struct KeyView {
    kid: String,
    alg: &'static str,
    status: &'static str,
    created_at_ms: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    activated_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deactivated_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retire_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retired_at_ms: Option<i64>,
}

impl KeyView {
    fn from_entry(entry: &KeyEntry) -> KeyView {
        let (status, activated_at_ms, deactivated_at_ms, retire_at_ms, retired_at_ms) =
            match entry.status() {
                KeyStatus::Staged => ("staged", None, None, None, None),
                KeyStatus::Active { activated_at } => {
                    ("active", Some(activated_at.as_millis()), None, None, None)
                }
                KeyStatus::VerifyOnly {
                    deactivated_at,
                    retire_at,
                } => (
                    "verify_only",
                    None,
                    Some(deactivated_at.as_millis()),
                    Some(retire_at.as_millis()),
                    None,
                ),
                KeyStatus::Retired { retired_at } => {
                    ("retired", None, None, None, Some(retired_at.as_millis()))
                }
            };
        KeyView {
            kid: entry.key_id().as_str().to_owned(),
            alg: entry.algorithm().name(),
            status,
            created_at_ms: entry.created_at().as_millis(),
            activated_at_ms,
            deactivated_at_ms,
            retire_at_ms,
            retired_at_ms,
        }
    }
}

/// Response payload for `GET /admin/v1/keys` and key transition endpoints.
#[derive(Serialize)]
pub(super) struct KeyListResponse {
    active_kid: String,
    keys: Vec<KeyView>,
}

impl KeyListResponse {
    pub(super) fn from_snapshot(snapshot: &FileKeysSnapshot) -> KeyListResponse {
        KeyListResponse {
            active_kid: snapshot.active().as_str().to_owned(),
            keys: snapshot.entries().iter().map(KeyView::from_entry).collect(),
        }
    }
}

/// Shared wire representation of one external subject match rule for REST JSON
/// and declarative reconcile TOML/JSON payloads.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SubjectMatchJson {
    pub(crate) kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) value: Option<String>,
}

impl SubjectMatchJson {
    pub(super) fn into_draft(self) -> SubjectMatchDraft {
        SubjectMatchDraft {
            kind: self.kind,
            value: self.value,
        }
    }

    pub(super) fn from_domain(rule: &SubjectMatchRule) -> SubjectMatchJson {
        match rule.as_ref() {
            SubjectMatchRuleRef::Exact(v) => SubjectMatchJson {
                kind: "exact".to_owned(),
                value: Some(v.to_owned()),
            },
            SubjectMatchRuleRef::Prefix(v) => SubjectMatchJson {
                kind: "prefix".to_owned(),
                value: Some(v.to_owned()),
            },
            SubjectMatchRuleRef::Any => SubjectMatchJson {
                kind: "any".to_owned(),
                value: None,
            },
        }
    }
}

/// Shared wire representation of one Leg 1 ID-JAG target policy for REST JSON
/// and declarative reconcile TOML/JSON payloads.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IdJagTargetJson {
    pub(crate) target_issuer: String,
    pub(crate) allowed_resources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_client_id: Option<String>,
    pub(crate) allowed_scopes: Vec<String>,
    #[serde(default = "default_id_jag_max_lifetime")]
    pub(crate) max_lifetime_seconds: u64,
}

const fn default_id_jag_max_lifetime() -> u64 {
    MAX_ID_JAG_LIFETIME_SECONDS
}

impl IdJagTargetJson {
    fn into_draft(self) -> IdJagTargetDraft {
        IdJagTargetDraft {
            target_issuer: self.target_issuer,
            allowed_resources: self.allowed_resources,
            target_client_id: self.target_client_id,
            allowed_scopes: self.allowed_scopes,
            max_lifetime_seconds: self.max_lifetime_seconds,
        }
    }

    fn from_domain(target: &IdJagTarget) -> IdJagTargetJson {
        IdJagTargetJson {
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
            max_lifetime_seconds: target.max_lifetime().as_secs(),
        }
    }
}

/// Shared wire representation of an RFC 8693 delegation-only token exchange
/// policy for REST JSON and declarative reconcile TOML/JSON payloads.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DelegationPolicyJson {
    #[serde(default)]
    pub(crate) allow_local_subject_tokens: bool,
    #[serde(default)]
    pub(crate) allowed_subject_issuers: Vec<String>,
    #[serde(default = "default_max_actor_depth")]
    pub(crate) max_actor_depth: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) max_token_lifetime_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) allowed_target_audiences: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) id_jag_targets: Vec<IdJagTargetJson>,
}

const fn default_max_actor_depth() -> u8 {
    1
}

impl DelegationPolicyJson {
    fn into_draft(self) -> DelegationPolicyDraft {
        DelegationPolicyDraft {
            allow_local_subject_tokens: self.allow_local_subject_tokens,
            allowed_subject_issuers: self.allowed_subject_issuers,
            max_actor_depth: self.max_actor_depth,
            max_token_lifetime_seconds: self.max_token_lifetime_seconds,
            allowed_target_audiences: self.allowed_target_audiences,
            id_jag_targets: self
                .id_jag_targets
                .into_iter()
                .map(IdJagTargetJson::into_draft)
                .collect(),
        }
    }

    fn from_domain(policy: &DelegationPolicy) -> DelegationPolicyJson {
        DelegationPolicyJson {
            allow_local_subject_tokens: policy.allow_local_subject_tokens(),
            allowed_subject_issuers: policy
                .allowed_subject_issuers()
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
            max_actor_depth: policy.max_actor_depth(),
            max_token_lifetime_seconds: policy.max_token_lifetime().map(carozo::Lifetime::as_secs),
            allowed_target_audiences: policy
                .allowed_target_audiences()
                .map(|aud| aud.entries().map(ToOwned::to_owned).collect()),
            id_jag_targets: policy
                .id_jag_targets()
                .iter()
                .map(IdJagTargetJson::from_domain)
                .collect(),
        }
    }
}

/// JSON request payload for `PUT /admin/v1/clients/{client_id}/status`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SetClientStatusRequest {
    pub(super) status: String,
}

/// JSON response payload for `PUT /admin/v1/clients/{client_id}/status`.
#[derive(Serialize)]
pub(super) struct ClientStatusResponse {
    pub(super) client_id: String,
    pub(super) status: &'static str,
    pub(super) revoked_grants: u64,
}

/// Unified JSON request payload for `POST /admin/v1/trusted-issuers` and
/// `PUT /admin/v1/trusted-issuers/{id}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TrustedIssuerRequestBody {
    #[serde(default)]
    id: Option<String>,
    issuer_url: String,
    #[serde(default)]
    jwks_uri: Option<String>,
    #[serde(default)]
    static_jwks: Option<serde_json::Value>,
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

impl TrustedIssuerRequestBody {
    pub(super) fn into_create_draft(mut self) -> Result<TrustedIssuerDraft, AdminError> {
        let id = self
            .id
            .take()
            .ok_or(AdminError::InvalidArgument("invalid_request"))?;
        self.into_draft_with_id(id)
    }

    pub(super) fn into_put_draft(
        self,
        path_id: &TrustedIssuerId,
    ) -> Result<TrustedIssuerDraft, AdminError> {
        if let Some(ref body_id) = self.id
            && body_id != path_id.as_str()
        {
            return Err(AdminError::InvalidArgument("invalid_trusted_issuer_id"));
        }
        self.into_draft_with_id(path_id.as_str().to_owned())
    }

    fn into_draft_with_id(self, id: String) -> Result<TrustedIssuerDraft, AdminError> {
        let static_jwks_json = self
            .static_jwks
            .map(|value| {
                serde_json::to_string(&value)
                    .map_err(|_| AdminError::InvalidArgument("invalid_static_jwks"))
            })
            .transpose()?;
        Ok(TrustedIssuerDraft {
            id,
            issuer_url: self.issuer_url,
            jwks_uri: self.jwks_uri,
            static_jwks_json,
            allowed_algorithms: self.allowed_algorithms,
            accepted_audiences: self.accepted_audiences,
            allowed_grants: self.allowed_grants,
            allowed_scopes: self.allowed_scopes,
            subject_rules: self
                .subject_rules
                .into_iter()
                .map(SubjectMatchJson::into_draft)
                .collect(),
            replay_policy: self.replay_policy,
            max_token_age_seconds: self.max_token_age_seconds,
            enabled: self.enabled,
        })
    }
}

/// Non-secret administrative JSON representation of one registered
/// [`TrustedIssuer`].
#[derive(Serialize)]
pub(super) struct TrustedIssuerView {
    id: String,
    issuer_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks_uri: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    static_jwks: Option<serde_json::Value>,
    allowed_algorithms: Vec<&'static str>,
    accepted_audiences: Vec<String>,
    allowed_grants: Vec<&'static str>,
    allowed_scopes: Vec<String>,
    subject_rules: Vec<SubjectMatchJson>,
    replay_policy: &'static str,
    max_token_age_seconds: u64,
    enabled: bool,
}

impl TrustedIssuerView {
    pub(super) fn from_domain(issuer: &TrustedIssuer) -> TrustedIssuerView {
        let (jwks_uri, static_jwks) = match issuer.key_source() {
            ExternalKeySource::JwksUri(uri) => (Some(uri.as_str().to_owned()), None),
            ExternalKeySource::StaticKeys(keys) => {
                (None, serde_json::from_str(&keys.to_jwks_json()).ok())
            }
        };
        let mut allowed_grants = Vec::with_capacity(3);
        if issuer.allowed_grants().allows_token_exchange() {
            allowed_grants.push("urn:ietf:params:oauth:grant-type:token-exchange");
        }
        if issuer.allowed_grants().allows_jwt_bearer() {
            allowed_grants.push("urn:ietf:params:oauth:grant-type:jwt-bearer");
        }
        if issuer.allowed_grants().allows_id_jag() {
            allowed_grants.push("urn:ietf:params:oauth:token-type:id-jag");
        }
        TrustedIssuerView {
            id: issuer.id().as_str().to_owned(),
            issuer_url: issuer.issuer_url().as_str().to_owned(),
            jwks_uri,
            static_jwks,
            allowed_algorithms: issuer
                .allowed_algorithms()
                .iter()
                .map(carozo::ExternalAlgorithm::as_str)
                .collect(),
            accepted_audiences: issuer.accepted_audiences().to_vec(),
            allowed_grants,
            allowed_scopes: issuer
                .allowed_scopes()
                .tokens()
                .map(ToOwned::to_owned)
                .collect(),
            subject_rules: issuer
                .subject_rules()
                .iter()
                .map(SubjectMatchJson::from_domain)
                .collect(),
            replay_policy: issuer.replay_policy().as_str(),
            max_token_age_seconds: issuer.max_token_age().as_secs(),
            enabled: issuer.is_enabled(),
        }
    }
}

/// Paginated response for `GET /admin/v1/trusted-issuers`.
#[derive(Serialize)]
pub(super) struct TrustedIssuerListResponse {
    pub(super) trusted_issuers: Vec<TrustedIssuerView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) next_cursor: Option<String>,
}

/// Unified JSON request payload for `POST /admin/v1/clients` and
/// `PUT /admin/v1/clients/{client_id}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ClientRequestBody {
    #[serde(default)]
    identifier: Option<String>,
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
    secret_verifier: Option<String>,
    #[serde(default)]
    jwks: Option<serde_json::Value>,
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

impl ClientRequestBody {
    pub(super) fn into_create_draft(mut self) -> Result<ClientDraft, AdminError> {
        let identifier = self
            .identifier
            .take()
            .ok_or(AdminError::InvalidArgument("invalid_request"))?;
        self.into_draft_with_id(identifier)
    }

    pub(super) fn into_put_draft(self, path_id: &ClientId) -> Result<ClientDraft, AdminError> {
        if let Some(ref body_id) = self.identifier
            && body_id != path_id.as_str()
        {
            return Err(AdminError::InvalidArgument("invalid_client_id"));
        }
        self.into_draft_with_id(path_id.as_str().to_owned())
    }

    fn into_draft_with_id(self, identifier: String) -> Result<ClientDraft, AdminError> {
        let jwks_json = self
            .jwks
            .map(|value| {
                serde_json::to_string(&value)
                    .map_err(|_| AdminError::InvalidArgument("invalid_jwks"))
            })
            .transpose()?;
        Ok(ClientDraft {
            identifier,
            client_type: self.client_type,
            redirect_uris: self.redirect_uris,
            post_logout_redirect_uris: self.post_logout_redirect_uris,
            scopes: self.scopes,
            audience: self.audience,
            access_token_lifetime_seconds: self.access_token_lifetime_seconds,
            secret_verifier: self.secret_verifier.map(Zeroizing::new),
            jwks_json,
            tls_client_auth_subject_dn: self.tls_client_auth_subject_dn,
            tls_client_auth_san_dns: self.tls_client_auth_san_dns,
            tls_client_auth_san_uri: self.tls_client_auth_san_uri,
            tls_client_auth_san_ip: self.tls_client_auth_san_ip,
            tls_client_auth_san_email: self.tls_client_auth_san_email,
            mtls_cert_thumbprints: self.mtls_cert_thumbprints,
            federated_issuer_id: self.federated_issuer_id,
            federated_subject_match: self
                .federated_subject_match
                .map(SubjectMatchJson::into_draft),
            grant_types: self.grant_types,
            issue_refresh_tokens: self.issue_refresh_tokens,
            require_pushed_authorization_requests: self.require_pushed_authorization_requests,
            dpop_bound_access_tokens: self.dpop_bound_access_tokens,
            tls_client_certificate_bound_access_tokens: self
                .tls_client_certificate_bound_access_tokens,
            introspect_audiences: self.introspect_audiences,
            status: self.status,
            expires_at_ms: self.expires_at_ms,
            owner_contact: self.owner_contact,
            max_token_lifetime_seconds: self.max_token_lifetime_seconds,
            tokens_per_minute: self.tokens_per_minute,
            delegation_policy: self.delegation_policy.map(DelegationPolicyJson::into_draft),
            authorization_details_types: self.authorization_details_types,
        })
    }
}

/// Non-secret administrative JSON representation of one registered [`Client`].
#[derive(Serialize)]
pub(super) struct ClientView {
    identifier: String,
    client_type: String,
    redirect_uris: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    post_logout_redirect_uris: Option<Vec<String>>,
    scopes: Vec<String>,
    audience: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_token_lifetime_seconds: Option<u64>,
    confidential: bool,
    auth_method: &'static str,
    grant_types: Vec<&'static str>,
    issue_refresh_tokens: bool,
    require_pushed_authorization_requests: bool,
    dpop_bound_access_tokens: bool,
    tls_client_certificate_bound_access_tokens: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    jwks: Option<serde_json::Value>,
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
    introspect_audiences: Option<Vec<String>>,
    status: &'static str,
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

impl ClientView {
    pub(super) fn from_domain(client: &Client) -> ClientView {
        let mut jwks = None;
        let mut tls_client_auth_subject_dn = None;
        let mut tls_client_auth_san_dns = None;
        let mut tls_client_auth_san_uri = None;
        let mut tls_client_auth_san_ip = None;
        let mut tls_client_auth_san_email = None;
        let mut mtls_cert_thumbprints = None;
        let mut federated_issuer_id = None;
        let mut federated_subject_match = None;

        match client.auth() {
            ClientAuth::PrivateKeyJwt(keys) => {
                jwks = serde_json::from_str(&keys.to_jwks_json()).ok();
            }
            ClientAuth::TlsClientAuth(subject) => match subject.as_ref() {
                TlsClientAuthSubjectRef::SubjectDn(v) => {
                    tls_client_auth_subject_dn = Some(v.to_owned());
                }
                TlsClientAuthSubjectRef::SanDns(v) => {
                    tls_client_auth_san_dns = Some(v.to_owned());
                }
                TlsClientAuthSubjectRef::SanUri(v) => {
                    tls_client_auth_san_uri = Some(v.to_owned());
                }
                TlsClientAuthSubjectRef::Spiffe(id) => {
                    tls_client_auth_san_uri = Some(id.as_str().to_owned());
                }
                TlsClientAuthSubjectRef::SanIp(ip) => {
                    tls_client_auth_san_ip = Some(ip.to_string());
                }
                TlsClientAuthSubjectRef::SanEmail(v) => {
                    tls_client_auth_san_email = Some(v.to_owned());
                }
            },
            ClientAuth::SelfSignedTlsClientAuth(set) => {
                mtls_cert_thumbprints = Some(
                    set.thumbprints()
                        .iter()
                        .map(CertThumbprint::encode)
                        .collect(),
                );
            }
            ClientAuth::FederatedJwt(binding) => {
                federated_issuer_id = Some(binding.issuer_id().as_str().to_owned());
                federated_subject_match =
                    Some(SubjectMatchJson::from_domain(binding.subject_match()));
            }
            _ => {}
        }

        ClientView {
            identifier: client.id().as_str().to_owned(),
            client_type: client.client_type().to_string(),
            redirect_uris: client
                .redirects()
                .map(RegisteredRedirects::to_stored_uris)
                .unwrap_or_default(),
            post_logout_redirect_uris: client
                .post_logout_redirects()
                .map(RegisteredRedirects::to_stored_uris),
            scopes: client.scopes().tokens().map(ToOwned::to_owned).collect(),
            audience: client.audience().entries().map(ToOwned::to_owned).collect(),
            access_token_lifetime_seconds: client
                .access_token_lifetime_override()
                .map(carozo::Lifetime::as_secs),
            confidential: client.auth().is_confidential(),
            auth_method: client.auth().method_name(),
            grant_types: client.allowed_grants().as_strs(),
            issue_refresh_tokens: client.issues_refresh_tokens(),
            require_pushed_authorization_requests: client.requires_pushed_authorization_requests(),
            dpop_bound_access_tokens: client.requires_dpop_bound_access_tokens(),
            tls_client_certificate_bound_access_tokens: client
                .requires_tls_client_certificate_bound_access_tokens(),
            jwks,
            tls_client_auth_subject_dn,
            tls_client_auth_san_dns,
            tls_client_auth_san_uri,
            tls_client_auth_san_ip,
            tls_client_auth_san_email,
            mtls_cert_thumbprints,
            federated_issuer_id,
            federated_subject_match,
            introspect_audiences: client
                .introspect_audiences()
                .map(|aud| aud.entries().map(ToOwned::to_owned).collect()),
            status: client.lifecycle().status().as_str(),
            expires_at_ms: client
                .lifecycle()
                .expires_at()
                .map(carozo::Timestamp::as_millis),
            owner_contact: client
                .lifecycle()
                .owner_contact()
                .map(|c| c.as_str().to_owned()),
            max_token_lifetime_seconds: client
                .workload_governance()
                .max_token_lifetime()
                .map(carozo::Lifetime::as_secs),
            tokens_per_minute: client.workload_governance().tokens_per_minute(),
            delegation_policy: client
                .delegation_policy()
                .map(DelegationPolicyJson::from_domain),
            authorization_details_types: client
                .authorization_details_types()
                .iter()
                .map(|t| t.as_str().to_owned())
                .collect(),
        }
    }
}

/// Paginated response for `GET /admin/v1/clients`.
#[derive(Serialize)]
pub(super) struct ClientListResponse {
    pub(super) clients: Vec<ClientView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) next_cursor: Option<String>,
}

/// Unified JSON request payload for `POST /admin/v1/principals` and
/// `PUT /admin/v1/principals/{principal_id}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PrincipalRequestBody {
    #[serde(default)]
    subject: Option<String>,
    name: String,
    #[serde(default)]
    verifier: Option<String>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: bool,
}

impl PrincipalRequestBody {
    pub(super) fn into_create_draft(self) -> Result<PrincipalDraft, AdminError> {
        let subject = self
            .subject
            .ok_or(AdminError::InvalidArgument("invalid_request"))?;
        let verifier = self
            .verifier
            .ok_or(AdminError::InvalidArgument("invalid_request"))?;
        Ok(PrincipalDraft {
            subject,
            name: self.name,
            verifier: Zeroizing::new(verifier),
            display_name: self.display_name,
            email: self.email,
            email_verified: self.email_verified,
        })
    }

    pub(super) fn into_put_draft(
        self,
        path_id: &PrincipalId,
    ) -> Result<PrincipalPutDraft, AdminError> {
        if let Some(ref body_sub) = self.subject
            && body_sub != path_id.as_str()
        {
            return Err(AdminError::InvalidArgument("invalid_subject"));
        }
        Ok(PrincipalPutDraft {
            subject: path_id.as_str().to_owned(),
            name: self.name,
            verifier: self.verifier.map(Zeroizing::new),
            display_name: self.display_name,
            email: self.email,
            email_verified: self.email_verified,
        })
    }
}

/// Non-secret administrative JSON representation of one registered [`Principal`].
#[derive(Serialize)]
pub(super) struct PrincipalView {
    subject: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    email_verified: bool,
}

impl PrincipalView {
    pub(super) fn from_domain(principal: &Principal) -> PrincipalView {
        PrincipalView {
            subject: principal.id().as_str().to_owned(),
            name: principal.name().as_str().to_owned(),
            display_name: principal.profile().display_name().map(ToOwned::to_owned),
            email: principal.profile().email().map(ToOwned::to_owned),
            email_verified: principal.profile().email_verified(),
        }
    }
}

/// Paginated response for `GET /admin/v1/principals`.
#[derive(Serialize)]
pub(super) struct PrincipalListResponse {
    pub(super) principals: Vec<PrincipalView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) next_cursor: Option<String>,
}

/// Non-secret administrative JSON representation of one enrolled passkey.
#[derive(Serialize)]
struct PasskeySummaryView<'a> {
    credential_id: &'a str,
    algorithm: &'static str,
    sign_count: u32,
    created_at_ms: i64,
    last_used_at_ms: Option<i64>,
    label: &'a str,
}

impl<'a> PasskeySummaryView<'a> {
    fn from_domain(summary: &'a PasskeySummary) -> PasskeySummaryView<'a> {
        PasskeySummaryView {
            credential_id: &summary.credential_id,
            algorithm: summary.algorithm.as_str(),
            sign_count: summary.sign_count,
            created_at_ms: summary.created_at_ms,
            last_used_at_ms: summary.last_used_at_ms,
            label: &summary.label,
        }
    }
}

/// Non-secret administrative JSON representation of the enrolled factors of a
/// principal (`GET /admin/v1/principals/{id}/factors`).
#[derive(Serialize)]
pub(super) struct PrincipalFactorsView<'a> {
    totp_enrolled: bool,
    totp_algorithm: Option<&'static str>,
    recovery_codes_remaining: u32,
    passkeys: Vec<PasskeySummaryView<'a>>,
}

impl<'a> PrincipalFactorsView<'a> {
    pub(super) fn from_domain(factors: &'a PrincipalFactors) -> PrincipalFactorsView<'a> {
        let (totp_enrolled, totp_algorithm, recovery_codes_remaining) = match factors.totp {
            Some(totp) => (
                true,
                Some(totp.algorithm.as_str()),
                totp.recovery_codes_remaining,
            ),
            None => (false, None, 0),
        };
        PrincipalFactorsView {
            totp_enrolled,
            totp_algorithm,
            recovery_codes_remaining,
            passkeys: factors
                .passkeys
                .iter()
                .map(PasskeySummaryView::from_domain)
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unified_request_bodies_deny_unknown_fields_and_enforce_post_vs_put_identifiers() {
        let unknown_client = r#"{
            "identifier": "c1",
            "client_type": "native",
            "scopes": ["openid"],
            "audience": ["https://api.example.test"],
            "unexpected": true
        }"#;
        assert!(serde_json::from_str::<ClientRequestBody>(unknown_client).is_err());

        let no_id_client = r#"{
            "client_type": "native",
            "scopes": ["openid"],
            "audience": ["https://api.example.test"]
        }"#;
        let parsed: ClientRequestBody =
            serde_json::from_str(no_id_client).expect("put client body without id parses");
        assert_eq!(
            parsed.into_create_draft().unwrap_err(),
            AdminError::InvalidArgument("invalid_request")
        );

        let mismatch_client: ClientRequestBody = serde_json::from_str(
            r#"{
                "identifier": "other",
                "client_type": "native",
                "scopes": ["openid"],
                "audience": ["https://api.example.test"]
            }"#,
        )
        .expect("client body parses");
        let path_client = ClientId::parse("expected").expect("valid client id");
        assert_eq!(
            mismatch_client.into_put_draft(&path_client).unwrap_err(),
            AdminError::InvalidArgument("invalid_client_id")
        );

        let unknown_issuer = r#"{
            "id": "idp-1",
            "issuer_url": "https://idp.example.test",
            "allowed_algorithms": ["ES256"],
            "allowed_grants": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
            "allowed_scopes": ["api.read"],
            "subject_rules": [{"kind": "any"}],
            "unknown_field": 1
        }"#;
        assert!(serde_json::from_str::<TrustedIssuerRequestBody>(unknown_issuer).is_err());

        let unknown_principal = r#"{
            "subject": "sub-1",
            "name": "alice",
            "verifier": "hash",
            "extra": "nope"
        }"#;
        assert!(serde_json::from_str::<PrincipalRequestBody>(unknown_principal).is_err());

        let principal_no_verifier: PrincipalRequestBody = serde_json::from_str(
            r#"{
                "subject": "sub-1",
                "name": "alice"
            }"#,
        )
        .expect("put principal without verifier parses");
        assert_eq!(
            principal_no_verifier.into_create_draft().unwrap_err(),
            AdminError::InvalidArgument("invalid_request")
        );
    }
}
