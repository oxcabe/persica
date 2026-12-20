//! Shared adapter-layer validation helpers for OAuth 2.1 clients and external
//! trusted issuer drafts.
//!
//! Both startup TOML parsing ([`crate::config`]) and runtime administrative
//! payloads ([`crate::admin_control`]) validate identical domain aggregates
//! (`SubjectMatchRule`, `ExternalAllowedGrants`, `ExternalAlgorithm`,
//! `TlsClientAuthSubject`, `ClientCertThumbprintSet`,
//! `FederatedWorkloadBinding`, `DelegationPolicy`, `ClientLifecycle`, and
//! `WorkloadGovernance`). Placing the structural conversion logic in one module
//! ensures startup configuration and administrative APIs enforce identical
//! rules while keeping each surface's diagnostic error format intact.

use core::net::IpAddr;

use carozo::{
    AllowedGrants, AllowedGrantsError, Audience, AudienceError, AuthorizationDetailType,
    AuthorizationDetailsError, CertThumbprint, CertThumbprintError, CertThumbprintSetError,
    ClientCertThumbprintSet, ClientGrant, ClientIdError, ClientIdentifier, ClientLifecycle,
    ClientStatus, ClientType, DelegationPolicy, EmailClaim, ExternalAlgorithm,
    ExternalAllowedGrants, ExternalGrant, ExternalIssuerUrl, ExternalUrlError, IdJagTarget,
    IdJagTargetError, Lifetime, MAX_ID_JAG_LIFETIME_SECONDS, MtlsSubjectError, OwnerContact,
    PrincipalProfile, ProfileError, Scope, ScopeError, SubjectMatchError, SubjectMatchRule,
    Timestamp, TlsClientAuthSubject, TokenBindingPolicy, TrustedIssuerError, TrustedIssuerId,
    TrustedIssuerIdError, WorkloadGovernance,
};

/// Parses a client profile label (`"native"` or `"web"`).
pub(crate) fn parse_client_type(raw: &str) -> Option<ClientType> {
    match raw {
        "native" => Some(ClientType::Native),
        "web" => Some(ClientType::Web),
        _ => None,
    }
}

/// Applies an optional `issue_refresh_tokens` flag override onto an existing
/// [`AllowedGrants`] value.
pub(crate) fn apply_refresh_override(
    base: AllowedGrants,
    issue_refresh_tokens: Option<bool>,
) -> Result<AllowedGrants, AllowedGrantsError> {
    match issue_refresh_tokens {
        None => Ok(base),
        Some(true) => Ok(base.with_grant(ClientGrant::RefreshToken)),
        Some(false) => base.without_grant(ClientGrant::RefreshToken),
    }
}

/// Converts the two wire token-binding booleans into a mutually exclusive
/// [`TokenBindingPolicy`], returning `Err(())` when both flags are enabled.
pub(crate) const fn parse_token_binding_policy(
    dpop_bound_access_tokens: bool,
    tls_client_certificate_bound_access_tokens: bool,
) -> Result<TokenBindingPolicy, ()> {
    match (
        dpop_bound_access_tokens,
        tls_client_certificate_bound_access_tokens,
    ) {
        (true, true) => Err(()),
        (true, false) => Ok(TokenBindingPolicy::Dpop),
        (false, true) => Ok(TokenBindingPolicy::MtlsCertificate),
        (false, false) => Ok(TokenBindingPolicy::Optional),
    }
}

/// Reason a subject match rule input failed validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SubjectMatchParseError {
    /// The `kind` discriminator is not `"exact"`, `"prefix"`, or `"any"`.
    UnknownKind,
    /// `"exact"` or `"prefix"` omitted its required `value` field.
    MissingValue,
    /// `"any"` carried a disallowed `value` field.
    UnexpectedValue,
    /// The `value` pattern violated [`SubjectMatchRule`] invariants.
    InvalidValue(SubjectMatchError),
}

/// Validates a `(kind, value)` pair into a [`SubjectMatchRule`].
pub(crate) fn parse_subject_match_rule(
    kind: &str,
    value: Option<&str>,
) -> Result<SubjectMatchRule, SubjectMatchParseError> {
    match kind {
        "exact" => {
            let raw = value.ok_or(SubjectMatchParseError::MissingValue)?;
            SubjectMatchRule::exact(raw).map_err(SubjectMatchParseError::InvalidValue)
        }
        "prefix" => {
            let raw = value.ok_or(SubjectMatchParseError::MissingValue)?;
            SubjectMatchRule::prefix(raw).map_err(SubjectMatchParseError::InvalidValue)
        }
        "any" => {
            if value.is_some() {
                return Err(SubjectMatchParseError::UnexpectedValue);
            }
            Ok(SubjectMatchRule::any())
        }
        _ => Err(SubjectMatchParseError::UnknownKind),
    }
}

/// Parses a slice of JWS algorithm names into verify-only [`ExternalAlgorithm`]
/// values.
pub(crate) fn parse_external_algorithms<S: AsRef<str>>(
    raw_algs: &[S],
) -> Result<Vec<ExternalAlgorithm>, ()> {
    let mut allowed = Vec::with_capacity(raw_algs.len());
    for raw in raw_algs {
        let alg = ExternalAlgorithm::parse_jws_alg(raw.as_ref()).ok_or(())?;
        allowed.push(alg);
    }
    Ok(allowed)
}

/// Reason an external trusted issuer grant list failed validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExternalGrantParseError {
    /// An entry did not name `token_exchange`, `jwt_bearer`, or `id_jag`.
    UnknownGrant,
    /// The resulting grant set violated [`ExternalAllowedGrants`] invariants.
    Domain(TrustedIssuerError),
}

/// Parses a slice of external grant identifiers into [`ExternalAllowedGrants`].
pub(crate) fn parse_external_allowed_grants<S: AsRef<str>>(
    raw_grants: &[S],
) -> Result<ExternalAllowedGrants, ExternalGrantParseError> {
    let mut grants = Vec::with_capacity(raw_grants.len());
    for raw in raw_grants {
        let grant = match raw.as_ref() {
            "urn:ietf:params:oauth:grant-type:token-exchange" | "token_exchange" => {
                ExternalGrant::TokenExchange
            }
            "urn:ietf:params:oauth:grant-type:jwt-bearer" | "jwt_bearer" => {
                ExternalGrant::JwtBearer
            }
            "urn:ietf:params:oauth:token-type:id-jag" | "id_jag" => ExternalGrant::IdJag,
            _ => return Err(ExternalGrantParseError::UnknownGrant),
        };
        grants.push(grant);
    }
    ExternalAllowedGrants::from_grants(&grants).map_err(ExternalGrantParseError::Domain)
}

/// Parses a slice of RFC 9396 `authorization_details` type names into
/// deduplicated [`AuthorizationDetailType`] values.
pub(crate) fn parse_authorization_details_types<S: AsRef<str>>(
    raw_types: &[S],
) -> Result<Vec<AuthorizationDetailType>, AuthorizationDetailsError> {
    let mut parsed = Vec::with_capacity(raw_types.len());
    for raw in raw_types {
        let detail_type = AuthorizationDetailType::parse(raw.as_ref())?;
        if !parsed.contains(&detail_type) {
            parsed.push(detail_type);
        }
    }
    Ok(parsed)
}

/// Raw optional RFC 8705 section 2.1 `tls_client_auth` subject constraint
/// fields collected from configuration or an administrative payload.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct MtlsSubjectFields<'a> {
    pub(crate) subject_dn: Option<&'a str>,
    pub(crate) san_dns: Option<&'a str>,
    pub(crate) san_uri: Option<&'a str>,
    pub(crate) san_ip: Option<&'a str>,
    pub(crate) san_email: Option<&'a str>,
}

/// Which string-typed `tls_client_auth` subject field failed validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MtlsSubjectField {
    SubjectDn,
    SanDns,
    SanUri,
    SanEmail,
}

/// Reason a set of [`MtlsSubjectFields`] failed validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MtlsSubjectParseError {
    /// More than one `tls_client_auth_*` attribute was specified together.
    MultipleAttributes,
    /// A string-typed subject attribute failed [`TlsClientAuthSubject`] validation.
    InvalidText {
        field: MtlsSubjectField,
        error: MtlsSubjectError,
    },
    /// `tls_client_auth_san_ip` failed IP address parsing.
    InvalidIp,
}

/// Validates that at most one `tls_client_auth_*` field is set and builds the
/// corresponding [`TlsClientAuthSubject`].
pub(crate) fn parse_mtls_subject(
    fields: MtlsSubjectFields<'_>,
) -> Result<Option<TlsClientAuthSubject>, MtlsSubjectParseError> {
    let count = usize::from(fields.subject_dn.is_some())
        + usize::from(fields.san_dns.is_some())
        + usize::from(fields.san_uri.is_some())
        + usize::from(fields.san_ip.is_some())
        + usize::from(fields.san_email.is_some());
    if count > 1 {
        return Err(MtlsSubjectParseError::MultipleAttributes);
    }

    if let Some(dn) = fields.subject_dn {
        return TlsClientAuthSubject::subject_dn(dn)
            .map(Some)
            .map_err(|error| MtlsSubjectParseError::InvalidText {
                field: MtlsSubjectField::SubjectDn,
                error,
            });
    }
    if let Some(dns) = fields.san_dns {
        return TlsClientAuthSubject::san_dns(dns)
            .map(Some)
            .map_err(|error| MtlsSubjectParseError::InvalidText {
                field: MtlsSubjectField::SanDns,
                error,
            });
    }
    if let Some(uri) = fields.san_uri {
        return TlsClientAuthSubject::san_uri(uri)
            .map(Some)
            .map_err(|error| MtlsSubjectParseError::InvalidText {
                field: MtlsSubjectField::SanUri,
                error,
            });
    }
    if let Some(ip_str) = fields.san_ip {
        let addr: IpAddr = ip_str
            .parse()
            .map_err(|_| MtlsSubjectParseError::InvalidIp)?;
        return Ok(Some(TlsClientAuthSubject::san_ip(addr)));
    }
    if let Some(email) = fields.san_email {
        return TlsClientAuthSubject::san_email(email)
            .map(Some)
            .map_err(|error| MtlsSubjectParseError::InvalidText {
                field: MtlsSubjectField::SanEmail,
                error,
            });
    }
    Ok(None)
}

/// Reason a slice of `self_signed_tls_client_auth` thumbprints failed
/// validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ThumbprintSetParseError {
    /// One entry was not a canonical 43-character base64url SHA-256 digest.
    Entry(CertThumbprintError),
    /// The set was empty, oversized, or contained duplicates.
    Set(CertThumbprintSetError),
}

/// Parses a slice of `x5t#S256` strings into a [`ClientCertThumbprintSet`].
pub(crate) fn parse_mtls_thumbprints<S: AsRef<str>>(
    raw_thumbs: &[S],
) -> Result<ClientCertThumbprintSet, ThumbprintSetParseError> {
    let mut parsed = Vec::with_capacity(raw_thumbs.len());
    for raw in raw_thumbs {
        parsed.push(CertThumbprint::parse(raw.as_ref()).map_err(ThumbprintSetParseError::Entry)?);
    }
    ClientCertThumbprintSet::new(parsed).map_err(ThumbprintSetParseError::Set)
}

/// Reason a [`ClientLifecycle`] input failed validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LifecycleParseError {
    /// The `status` string is neither `"active"` nor `"suspended"`.
    InvalidStatus,
    /// `expires_at_ms` is zero or negative.
    NonPositiveExpiry,
    /// `owner_contact` failed [`OwnerContact`] validation.
    InvalidOwnerContact(String),
}

/// Validates lifecycle status, optional expiry timestamp, and optional owner
/// contact into a [`ClientLifecycle`].
pub(crate) fn parse_client_lifecycle(
    status_raw: Option<&str>,
    expires_at_ms: Option<i64>,
    owner_contact_raw: Option<&str>,
) -> Result<ClientLifecycle, LifecycleParseError> {
    let status = match status_raw {
        None => ClientStatus::Active,
        Some(raw) => ClientStatus::parse(raw).ok_or(LifecycleParseError::InvalidStatus)?,
    };
    let expires_at = match expires_at_ms {
        None => None,
        Some(ms) if ms > 0 => Some(Timestamp::from_millis(ms)),
        Some(_) => return Err(LifecycleParseError::NonPositiveExpiry),
    };
    let owner_contact = owner_contact_raw
        .map(|raw| {
            OwnerContact::parse(raw)
                .map_err(|error| LifecycleParseError::InvalidOwnerContact(error.to_string()))
        })
        .transpose()?;
    Ok(ClientLifecycle::new(status, expires_at, owner_contact))
}

/// Reason a [`WorkloadGovernance`] input failed validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WorkloadGovernanceParseError {
    /// `max_token_lifetime_seconds` was zero or overflowed [`Lifetime`].
    InvalidLifetime,
    /// The combination failed [`WorkloadGovernance::new`].
    Domain(String),
}

/// Validates optional `max_token_lifetime_seconds` and `tokens_per_minute`
/// into a [`WorkloadGovernance`].
pub(crate) fn parse_workload_governance_secs(
    max_token_lifetime_seconds: Option<u64>,
    tokens_per_minute: Option<u32>,
) -> Result<WorkloadGovernance, WorkloadGovernanceParseError> {
    let max_token_lifetime = match max_token_lifetime_seconds {
        None => None,
        Some(0) => return Err(WorkloadGovernanceParseError::InvalidLifetime),
        Some(secs) => {
            Some(Lifetime::from_secs(secs).ok_or(WorkloadGovernanceParseError::InvalidLifetime)?)
        }
    };
    WorkloadGovernance::new(max_token_lifetime, tokens_per_minute)
        .map_err(|error| WorkloadGovernanceParseError::Domain(error.to_string()))
}

/// Raw unvalidated ID-JAG target policy input collected from configuration or
/// an administrative payload.
#[derive(Clone, Debug)]
pub(crate) struct IdJagTargetInput<'a> {
    pub(crate) target_issuer: &'a str,
    pub(crate) allowed_resources: &'a [&'a str],
    pub(crate) target_client_id: Option<&'a str>,
    pub(crate) allowed_scopes: &'a [&'a str],
    pub(crate) max_lifetime_seconds: u64,
}

/// Reason an [`IdJagTarget`] input failed validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum IdJagTargetParseError {
    /// `target_issuer` failed [`ExternalIssuerUrl`] parsing.
    InvalidTargetIssuer(ExternalUrlError),
    /// `allowed_resources` failed [`Audience`] parsing.
    InvalidAllowedResources(AudienceError),
    /// `target_client_id` failed [`ClientIdentifier`] parsing.
    InvalidTargetClientId(ClientIdError),
    /// `allowed_scopes` failed [`Scope`] parsing.
    InvalidAllowedScopes(ScopeError),
    /// `max_lifetime_seconds` lay outside `1..=300`.
    InvalidMaxLifetime,
    /// The assembled target violated [`IdJagTarget::new`] invariants.
    Domain(IdJagTargetError),
}

/// Validates one raw ID-JAG target input into an [`IdJagTarget`].
pub(crate) fn parse_id_jag_target(
    input: IdJagTargetInput<'_>,
) -> Result<IdJagTarget, IdJagTargetParseError> {
    let target_issuer = ExternalIssuerUrl::parse(input.target_issuer)
        .map_err(IdJagTargetParseError::InvalidTargetIssuer)?;
    let allowed_resources = Audience::parse(input.allowed_resources)
        .map_err(IdJagTargetParseError::InvalidAllowedResources)?;
    let target_client_id = input
        .target_client_id
        .map(ClientIdentifier::parse_protocol)
        .transpose()
        .map_err(IdJagTargetParseError::InvalidTargetClientId)?;
    let allowed_scopes = Scope::parse(&input.allowed_scopes.join(" "))
        .map_err(IdJagTargetParseError::InvalidAllowedScopes)?;
    if input.max_lifetime_seconds == 0 || input.max_lifetime_seconds > MAX_ID_JAG_LIFETIME_SECONDS {
        return Err(IdJagTargetParseError::InvalidMaxLifetime);
    }
    let max_lifetime = Lifetime::from_secs(input.max_lifetime_seconds)
        .ok_or(IdJagTargetParseError::InvalidMaxLifetime)?;
    IdJagTarget::new(
        target_issuer,
        allowed_resources,
        target_client_id,
        allowed_scopes,
        max_lifetime,
    )
    .map_err(IdJagTargetParseError::Domain)
}

/// Reason a [`DelegationPolicy`] input failed validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DelegationPolicyParseError {
    /// One entry in `allowed_subject_issuers` failed [`TrustedIssuerId`] parsing.
    InvalidSubjectIssuer(TrustedIssuerIdError),
    /// `max_token_lifetime_seconds` was zero or overflowed [`Lifetime`].
    InvalidLifetime,
    /// `allowed_target_audiences` failed [`Audience`] parsing.
    InvalidTargetAudience(AudienceError),
    /// One entry in `id_jag_targets` failed validation.
    InvalidIdJagTarget {
        index: usize,
        error: IdJagTargetParseError,
    },
    /// The assembled policy violated [`DelegationPolicy::new`] invariants.
    Domain(String),
}

/// Validates raw delegation policy inputs into a [`DelegationPolicy`].
pub(crate) fn parse_delegation_policy<S1: AsRef<str>, S2: AsRef<str>>(
    allow_local_subject_tokens: bool,
    allowed_subject_issuers: &[S1],
    max_actor_depth: u8,
    max_token_lifetime_seconds: Option<u64>,
    allowed_target_audiences: Option<&[S2]>,
    id_jag_targets: &[IdJagTargetInput<'_>],
) -> Result<DelegationPolicy, DelegationPolicyParseError> {
    let mut issuers = Vec::with_capacity(allowed_subject_issuers.len());
    for raw in allowed_subject_issuers {
        issuers.push(
            TrustedIssuerId::parse(raw.as_ref())
                .map_err(DelegationPolicyParseError::InvalidSubjectIssuer)?,
        );
    }
    let max_lifetime = match max_token_lifetime_seconds {
        None => None,
        Some(0) => return Err(DelegationPolicyParseError::InvalidLifetime),
        Some(secs) => {
            Some(Lifetime::from_secs(secs).ok_or(DelegationPolicyParseError::InvalidLifetime)?)
        }
    };
    let target_audiences = match allowed_target_audiences {
        None => None,
        Some(list) => {
            let refs: Vec<&str> = list.iter().map(AsRef::as_ref).collect();
            Some(
                Audience::parse(&refs)
                    .map_err(DelegationPolicyParseError::InvalidTargetAudience)?,
            )
        }
    };
    let mut parsed_targets = Vec::with_capacity(id_jag_targets.len());
    for (index, raw_target) in id_jag_targets.iter().enumerate() {
        parsed_targets
            .push(parse_id_jag_target(raw_target.clone()).map_err(|error| {
                DelegationPolicyParseError::InvalidIdJagTarget { index, error }
            })?);
    }
    let policy = DelegationPolicy::new(
        allow_local_subject_tokens,
        issuers,
        max_actor_depth,
        max_lifetime,
        target_audiences,
    )
    .map_err(|error| DelegationPolicyParseError::Domain(error.to_string()))?;
    if parsed_targets.is_empty() {
        Ok(policy)
    } else {
        policy
            .with_id_jag_targets(parsed_targets)
            .map_err(|error| DelegationPolicyParseError::Domain(error.to_string()))
    }
}

/// Identifies the principal profile field that failed validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PrincipalProfileField {
    /// The `display_name` field failed validation.
    DisplayName,
    /// The `email` field failed validation.
    Email,
    /// The `email_verified` flag is true without an email address.
    EmailVerified,
}

/// Failure returned when optional principal profile inputs violate domain
/// invariants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PrincipalProfileParseError {
    /// The input field that caused validation to fail.
    pub(crate) field: PrincipalProfileField,
    /// The underlying domain validation error.
    pub(crate) error: ProfileError,
}

/// Validates and constructs a [`PrincipalProfile`] from optional profile
/// fields.
pub(crate) fn parse_principal_profile(
    display_name: Option<&str>,
    email: Option<&str>,
    email_verified: bool,
) -> Result<PrincipalProfile, PrincipalProfileParseError> {
    let email_claim = match email {
        None => {
            if email_verified {
                return Err(PrincipalProfileParseError {
                    field: PrincipalProfileField::EmailVerified,
                    error: ProfileError::VerifiedWithoutEmail,
                });
            }
            None
        }
        Some(address) => Some(EmailClaim::new(address, email_verified).map_err(|error| {
            PrincipalProfileParseError {
                field: PrincipalProfileField::Email,
                error,
            }
        })?),
    };
    PrincipalProfile::from_parts(display_name, email_claim).map_err(|error| {
        PrincipalProfileParseError {
            field: PrincipalProfileField::DisplayName,
            error,
        }
    })
}
