//! Transport-neutral validated drafts for administrative resource mutations.
//!
//! HTTP JSON handlers in [`crate::admin_service`] and unary gRPC handlers in
//! [`crate::admin_grpc`] translate wire messages into these draft structs so a
//! single validation path enforces every [`carozo`] domain invariant before
//! storage calls run.
//!
//! # Security invariant
//!
//! [`fmt::Debug`] redacts secret verifiers, every secret verifier buffer uses
//! [`Zeroizing`] to wipe heap bytes on drop, and every draft rejects invalid
//! or conflicting fields with closed static [`AdminError`] codes.

use core::fmt;

use carozo::{
    AllowedGrants, Audience, Client, ClientAuth, ClientConfigError, ClientId, ClientPublicKeySet,
    ClientSecretHash, ClientSpec, CredentialVerifier, DEFAULT_EXTERNAL_MAX_TOKEN_AGE_SECONDS,
    DelegationPolicy, ExternalIssuerUrl, ExternalKeySet, ExternalKeySource, ExternalReplayPolicy,
    FederatedWorkloadBinding, HttpsEndpointUrl, Lifetime, MAX_EXTERNAL_MAX_TOKEN_AGE_SECONDS,
    MIN_EXTERNAL_MAX_TOKEN_AGE_SECONDS, Principal, PrincipalId, PrincipalName, PrincipalProfile,
    RegisteredRedirects, Scope, SubjectMatchRule, TrustedIssuer, TrustedIssuerId,
    TrustedIssuerSpec,
};
use zeroize::Zeroizing;

use super::AdminError;
use crate::draft_validation::{
    IdJagTargetInput, LifecycleParseError, MtlsSubjectFields, MtlsSubjectParseError,
    apply_refresh_override, parse_authorization_details_types, parse_client_lifecycle,
    parse_client_type, parse_delegation_policy, parse_external_algorithms,
    parse_external_allowed_grants, parse_mtls_subject, parse_mtls_thumbprints,
    parse_subject_match_rule, parse_token_binding_policy, parse_workload_governance_secs,
};

/// Hard upper bound on a dynamically registered client's per-client
/// `access_token_lifetime_seconds` override (24 hours).
pub const MAX_ACCESS_TOKEN_LIFETIME_SECONDS: u64 = 86_400;

/// Transport-neutral draft for one external subject match rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectMatchDraft {
    /// Match rule kind (`"exact"`, `"prefix"`, or `"any"`).
    pub kind: String,
    /// Pattern string (required for `"exact"` and `"prefix"`, forbidden for `"any"`).
    pub value: Option<String>,
}

impl SubjectMatchDraft {
    /// Validates and builds an [`carozo::SubjectMatchRule`].
    ///
    /// # Security invariant
    ///
    /// Rejects unknown rule kinds, missing required patterns, and forbidden
    /// patterns for `"any"` rules before the rule reaches storage.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] when `kind` or `value` violates
    /// domain rules.
    pub fn into_domain(self) -> Result<SubjectMatchRule, AdminError> {
        parse_subject_match_rule(&self.kind, self.value.as_deref())
            .map_err(|_| AdminError::InvalidArgument("invalid_subject_rule"))
    }
}

/// Transport-neutral draft for one Leg 1 ID-JAG target Resource Authorization
/// Server policy inside [`DelegationPolicyDraft`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdJagTargetDraft {
    /// Target Resource Authorization Server issuer URL (`aud`).
    pub target_issuer: String,
    /// Allowed target resource URIs for this Resource AS.
    pub allowed_resources: Vec<String>,
    /// Optional client identifier mapped on the Resource AS.
    pub target_client_id: Option<String>,
    /// Maximum allowed scope tokens for this target.
    pub allowed_scopes: Vec<String>,
    /// Maximum ID-JAG assertion lifetime in seconds (`1..=300`).
    pub max_lifetime_seconds: u64,
}

/// Transport-neutral draft for an RFC 8693 delegation-only token exchange
/// policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationPolicyDraft {
    /// Whether locally issued access tokens can serve as `subject_token`.
    pub allow_local_subject_tokens: bool,
    /// External trusted issuer identifiers authorized as `subject_token`
    /// issuers.
    pub allowed_subject_issuers: Vec<String>,
    /// Maximum nested `act` chain depth (`1..=4`).
    pub max_actor_depth: u8,
    /// Optional maximum exchanged access token lifetime in seconds.
    pub max_token_lifetime_seconds: Option<u64>,
    /// Optional restricted target audiences for exchanged tokens.
    pub allowed_target_audiences: Option<Vec<String>>,
    /// Optional target Resource AS policies authorized for Leg 1 ID-JAG
    /// issuance.
    pub id_jag_targets: Vec<IdJagTargetDraft>,
}

impl DelegationPolicyDraft {
    /// Validates and builds an [`carozo::DelegationPolicy`].
    ///
    /// # Security invariant
    ///
    /// Enforces bounded actor depth, valid subject issuer identifiers, and
    /// bounded target lifetimes before delegation policy persistence.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] when any field violates
    /// delegation policy invariants.
    pub fn into_domain(self) -> Result<DelegationPolicy, AdminError> {
        let resource_refs: Vec<Vec<&str>> = self
            .id_jag_targets
            .iter()
            .map(|t| t.allowed_resources.iter().map(String::as_str).collect())
            .collect();
        let scope_refs: Vec<Vec<&str>> = self
            .id_jag_targets
            .iter()
            .map(|t| t.allowed_scopes.iter().map(String::as_str).collect())
            .collect();
        let id_jag_inputs: Vec<IdJagTargetInput<'_>> = self
            .id_jag_targets
            .iter()
            .enumerate()
            .map(|(idx, t)| IdJagTargetInput {
                target_issuer: &t.target_issuer,
                allowed_resources: &resource_refs[idx],
                target_client_id: t.target_client_id.as_deref(),
                allowed_scopes: &scope_refs[idx],
                max_lifetime_seconds: t.max_lifetime_seconds,
            })
            .collect();
        parse_delegation_policy(
            self.allow_local_subject_tokens,
            &self.allowed_subject_issuers,
            self.max_actor_depth,
            self.max_token_lifetime_seconds,
            self.allowed_target_audiences.as_deref(),
            &id_jag_inputs,
        )
        .map_err(|_| AdminError::InvalidArgument("invalid_delegation_policy"))
    }
}

/// Transport-neutral draft for registering or replacing one external
/// [`TrustedIssuer`] policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedIssuerDraft {
    /// Unique identifier for this trusted issuer policy.
    pub id: String,
    /// Exact external `https://` `iss` URL.
    pub issuer_url: String,
    /// Optional remote `https://` JWKS URI (mutually exclusive with
    /// `static_jwks_json`).
    pub jwks_uri: Option<String>,
    /// Optional inline static public JWKS JSON document (mutually exclusive
    /// with `jwks_uri`).
    pub static_jwks_json: Option<String>,
    /// Allowed verify-only asymmetric JWS algorithms.
    pub allowed_algorithms: Vec<String>,
    /// Additional accepted `aud` claim values.
    pub accepted_audiences: Vec<String>,
    /// Authorized external grant types.
    pub allowed_grants: Vec<String>,
    /// Maximum allowed scope tokens.
    pub allowed_scopes: Vec<String>,
    /// Non-empty list of subject match rules.
    pub subject_rules: Vec<SubjectMatchDraft>,
    /// Optional replay protection policy label (defaults to
    /// `"enforce_if_jti_present"`).
    pub replay_policy: Option<String>,
    /// Optional maximum assertion age in seconds (defaults to `3600`).
    pub max_token_age_seconds: Option<u64>,
    /// Optional enabled flag (defaults to `true`).
    pub enabled: Option<bool>,
}

impl TrustedIssuerDraft {
    /// Validates every field and builds an [`carozo::TrustedIssuer`].
    ///
    /// # Security invariant
    ///
    /// Enforces mutually exclusive key sources, `https://` issuer and JWKS
    /// endpoints, verify-only asymmetric algorithms, bounded assertion age,
    /// and non-empty subject rules before persistence.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] when any field violates its
    /// domain invariant.
    pub fn into_domain(self) -> Result<TrustedIssuer, AdminError> {
        let id = TrustedIssuerId::parse(&self.id)
            .map_err(|_| AdminError::InvalidArgument("invalid_trusted_issuer_id"))?;
        let issuer_url = ExternalIssuerUrl::parse(&self.issuer_url)
            .map_err(|_| AdminError::InvalidArgument("invalid_issuer_url"))?;
        let key_source = match (self.jwks_uri, self.static_jwks_json) {
            (Some(_), Some(_)) | (None, None) => {
                return Err(AdminError::InvalidArgument("invalid_key_source"));
            }
            (Some(uri), None) => ExternalKeySource::JwksUri(
                HttpsEndpointUrl::parse(&uri)
                    .map_err(|_| AdminError::InvalidArgument("invalid_jwks_uri"))?,
            ),
            (None, Some(json)) => ExternalKeySource::StaticKeys(
                ExternalKeySet::parse_jwks_json(&json)
                    .map_err(|_| AdminError::InvalidArgument("invalid_static_jwks"))?,
            ),
        };
        let allowed_algorithms = parse_external_algorithms(&self.allowed_algorithms)
            .map_err(|()| AdminError::InvalidArgument("invalid_allowed_algorithms"))?;
        let allowed_grants = parse_external_allowed_grants(&self.allowed_grants)
            .map_err(|_| AdminError::InvalidArgument("invalid_allowed_grants"))?;
        let allowed_scopes = Scope::parse(&self.allowed_scopes.join(" "))
            .map_err(|_| AdminError::InvalidArgument("invalid_allowed_scopes"))?;
        let mut subject_rules = Vec::with_capacity(self.subject_rules.len());
        for draft in self.subject_rules {
            subject_rules.push(draft.into_domain()?);
        }
        let replay_policy = match self.replay_policy {
            None => ExternalReplayPolicy::default(),
            Some(raw) => ExternalReplayPolicy::parse(&raw)
                .ok_or(AdminError::InvalidArgument("invalid_replay_policy"))?,
        };
        let max_age_secs = self
            .max_token_age_seconds
            .unwrap_or(DEFAULT_EXTERNAL_MAX_TOKEN_AGE_SECONDS);
        if !(MIN_EXTERNAL_MAX_TOKEN_AGE_SECONDS..=MAX_EXTERNAL_MAX_TOKEN_AGE_SECONDS)
            .contains(&max_age_secs)
        {
            return Err(AdminError::InvalidArgument("invalid_max_token_age"));
        }
        let max_token_age = Lifetime::from_secs(max_age_secs)
            .ok_or(AdminError::InvalidArgument("invalid_max_token_age"))?;
        let enabled = self.enabled.unwrap_or(true);

        TrustedIssuer::build(TrustedIssuerSpec {
            id,
            issuer_url,
            key_source,
            allowed_algorithms,
            accepted_audiences: self.accepted_audiences,
            allowed_grants,
            allowed_scopes,
            subject_rules,
            replay_policy,
            max_token_age,
            enabled,
        })
        .map_err(|_| AdminError::InvalidArgument("invalid_trusted_issuer"))
    }
}

/// Transport-neutral draft for registering one OAuth 2.1 [`Client`].
///
/// Both HTTP JSON and gRPC adapters translate wire messages into this struct
/// so one single-owner validation path builds [`ClientSpec`] and enforces
/// every [`carozo::Client`] invariant.
///
/// # Security invariant
///
/// [`fmt::Debug`] redacts `secret_verifier`, and `secret_verifier` wraps the
/// verifier string in [`Zeroizing`] so drop wipes verifier bytes from memory.
/// Validation rejects conflicting authentication methods before any store call
/// runs.
pub struct ClientDraft {
    /// Proposed OAuth 2.1 client identifier.
    pub identifier: String,
    /// Client profile name (`"native"` or `"web"`).
    pub client_type: String,
    /// Optional registered authorization redirect URIs.
    pub redirect_uris: Option<Vec<String>>,
    /// Optional registered OpenID Connect post-logout redirect URIs.
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// Allowed scope tokens for this client.
    pub scopes: Vec<String>,
    /// Allowed resource server audience identifiers.
    pub audience: Vec<String>,
    /// Optional per-client access token lifetime override, in seconds.
    pub access_token_lifetime_seconds: Option<u64>,
    /// Optional zeroizing SHA-256 client secret verifier for
    /// `client_secret_basic`.
    pub secret_verifier: Option<Zeroizing<String>>,
    /// Optional JSON-encoded public JWKS document for `private_key_jwt`.
    pub jwks_json: Option<String>,
    /// Optional RFC 8705 section 2.1 subject DN match for `tls_client_auth`.
    pub tls_client_auth_subject_dn: Option<String>,
    /// Optional RFC 8705 section 2.1 DNS SAN match for `tls_client_auth`.
    pub tls_client_auth_san_dns: Option<String>,
    /// Optional RFC 8705 section 2.1 URI SAN match for `tls_client_auth`.
    pub tls_client_auth_san_uri: Option<String>,
    /// Optional RFC 8705 section 2.1 IP SAN match for `tls_client_auth`.
    pub tls_client_auth_san_ip: Option<String>,
    /// Optional RFC 8705 section 2.1 email SAN match for `tls_client_auth`.
    pub tls_client_auth_san_email: Option<String>,
    /// Optional RFC 8705 section 2.2 pinned certificate thumbprints for
    /// `self_signed_tls_client_auth`.
    pub mtls_cert_thumbprints: Option<Vec<String>>,
    /// Optional trusted issuer identifier for secretless `federated_jwt` auth.
    pub federated_issuer_id: Option<String>,
    /// Optional subject match rule for secretless `federated_jwt` auth.
    pub federated_subject_match: Option<SubjectMatchDraft>,
    /// Optional explicit list of allowed OAuth grant types.
    pub grant_types: Option<Vec<String>>,
    /// Optional override enabling or disabling refresh token issuance.
    pub issue_refresh_tokens: Option<bool>,
    /// Whether authorization requests must arrive through PAR (RFC 9126).
    pub require_pushed_authorization_requests: bool,
    /// Whether issued access tokens must be DPoP sender-constrained (RFC 9449).
    pub dpop_bound_access_tokens: bool,
    /// Whether issued access tokens must be mutual TLS certificate-bound
    /// (`cnf.x5t#S256`, RFC 8705 section 3).
    pub tls_client_certificate_bound_access_tokens: bool,
    /// Optional audiences that this confidential client can introspect.
    pub introspect_audiences: Option<Vec<String>>,
    /// Optional lifecycle status (`"active"` or `"suspended"`).
    pub status: Option<String>,
    /// Optional ephemeral expiration instant in Unix milliseconds.
    pub expires_at_ms: Option<i64>,
    /// Optional operational owner contact metadata.
    pub owner_contact: Option<String>,
    /// Optional hard workload access token lifetime ceiling in seconds.
    pub max_token_lifetime_seconds: Option<u64>,
    /// Optional per-minute post-authentication token issuance quota.
    pub tokens_per_minute: Option<u32>,
    /// Optional RFC 8693 delegation-only token exchange policy.
    pub delegation_policy: Option<DelegationPolicyDraft>,
    /// Optional allowlisted RFC 9396 `authorization_details` type identifiers.
    pub authorization_details_types: Vec<String>,
}

impl fmt::Debug for ClientDraft {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ClientDraft")
            .field("identifier", &self.identifier)
            .field("client_type", &self.client_type)
            .field(
                "secret_verifier",
                &self.secret_verifier.as_ref().map(|_| "<redacted>"),
            )
            .field("has_jwks", &self.jwks_json.is_some())
            .finish_non_exhaustive()
    }
}

impl ClientDraft {
    /// Validates every field and builds an [`carozo::Client`] aggregate.
    ///
    /// # Security invariant
    ///
    /// Enforces every identifier, redirect URI, scope, audience, lifetime,
    /// authentication method, lifecycle, workload governance, delegation, and
    /// grant-combination invariant inside [`carozo`] before a client can
    /// reach storage.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] with a closed static code when
    /// any field violates its domain or protocol invariant.
    pub fn into_domain(self) -> Result<Client, AdminError> {
        let id = ClientId::parse(&self.identifier)
            .map_err(|_| AdminError::InvalidArgument("invalid_client_id"))?;
        let client_type = parse_client_type(&self.client_type)
            .ok_or(AdminError::InvalidArgument("invalid_client_type"))?;
        let allowed_grants = match &self.grant_types {
            None => AllowedGrants::default_interactive(),
            Some(list) => {
                let refs: Vec<&str> = list.iter().map(String::as_str).collect();
                AllowedGrants::parse_slice(&refs)
                    .map_err(|_| AdminError::InvalidArgument("invalid_grant_types"))?
            }
        };
        let allowed_grants = apply_refresh_override(allowed_grants, self.issue_refresh_tokens)
            .map_err(|_| AdminError::InvalidArgument("invalid_grant_types"))?;
        let redirects = match self.redirect_uris {
            Some(list) if !list.is_empty() => {
                let redirect_refs: Vec<&str> = list.iter().map(String::as_str).collect();
                Some(
                    RegisteredRedirects::new(client_type, &redirect_refs)
                        .map_err(|_| AdminError::InvalidArgument("invalid_redirect_uris"))?,
                )
            }
            _ => None,
        };
        let scopes = Scope::parse(&self.scopes.join(" "))
            .map_err(|_| AdminError::InvalidArgument("invalid_scopes"))?;
        let aud_refs: Vec<&str> = self.audience.iter().map(String::as_str).collect();
        let audience = Audience::parse(&aud_refs)
            .map_err(|_| AdminError::InvalidArgument("invalid_audience"))?;

        let access_token_lifetime = match self.access_token_lifetime_seconds {
            None => None,
            Some(0) => return Err(AdminError::InvalidArgument("invalid_lifetime")),
            Some(secs) if secs > MAX_ACCESS_TOKEN_LIFETIME_SECONDS => {
                return Err(AdminError::InvalidArgument("invalid_lifetime"));
            }
            Some(secs) => Some(
                Lifetime::from_secs(secs).ok_or(AdminError::InvalidArgument("invalid_lifetime"))?,
            ),
        };

        let mtls_subject = parse_mtls_subject(MtlsSubjectFields {
            subject_dn: self.tls_client_auth_subject_dn.as_deref(),
            san_dns: self.tls_client_auth_san_dns.as_deref(),
            san_uri: self.tls_client_auth_san_uri.as_deref(),
            san_ip: self.tls_client_auth_san_ip.as_deref(),
            san_email: self.tls_client_auth_san_email.as_deref(),
        })
        .map_err(|error| match error {
            MtlsSubjectParseError::MultipleAttributes => {
                AdminError::InvalidArgument("conflicting_auth_methods")
            }
            MtlsSubjectParseError::InvalidText { .. } | MtlsSubjectParseError::InvalidIp => {
                AdminError::InvalidArgument("invalid_mtls_subject")
            }
        })?;
        let has_mtls_thumbprints = self
            .mtls_cert_thumbprints
            .as_ref()
            .is_some_and(|v| !v.is_empty());
        let has_federated =
            self.federated_issuer_id.is_some() || self.federated_subject_match.is_some();
        let auth_count = usize::from(self.secret_verifier.is_some())
            + usize::from(self.jwks_json.is_some())
            + usize::from(mtls_subject.is_some())
            + usize::from(has_mtls_thumbprints)
            + usize::from(has_federated);
        if auth_count > 1 {
            return Err(AdminError::InvalidArgument("conflicting_auth_methods"));
        }

        let auth = if let Some(verifier) = self.secret_verifier {
            let hash = ClientSecretHash::parse_verifier(verifier.as_str())
                .map_err(|_| AdminError::InvalidArgument("invalid_secret_verifier"))?;
            ClientAuth::SecretBasic(hash)
        } else if let Some(jwks_json) = self.jwks_json {
            let keys = ClientPublicKeySet::parse_jwks_json(&jwks_json)
                .map_err(|_| AdminError::InvalidArgument("invalid_jwks"))?;
            ClientAuth::PrivateKeyJwt(keys)
        } else if let Some(subject) = mtls_subject {
            ClientAuth::TlsClientAuth(subject)
        } else if let Some(raw_thumbs) = self.mtls_cert_thumbprints
            && !raw_thumbs.is_empty()
        {
            let set = parse_mtls_thumbprints(&raw_thumbs)
                .map_err(|_| AdminError::InvalidArgument("invalid_cert_thumbprints"))?;
            ClientAuth::SelfSignedTlsClientAuth(set)
        } else if has_federated {
            let issuer_raw = self
                .federated_issuer_id
                .ok_or(AdminError::InvalidArgument("invalid_federated_binding"))?;
            let subject_draft = self
                .federated_subject_match
                .ok_or(AdminError::InvalidArgument("invalid_federated_binding"))?;
            let issuer_id = TrustedIssuerId::parse(&issuer_raw)
                .map_err(|_| AdminError::InvalidArgument("invalid_federated_binding"))?;
            let rule = subject_draft.into_domain()?;
            ClientAuth::FederatedJwt(FederatedWorkloadBinding::new(issuer_id, rule))
        } else {
            ClientAuth::None
        };

        let introspect_audiences = match self.introspect_audiences {
            None => None,
            Some(introspect) => {
                let refs: Vec<&str> = introspect.iter().map(String::as_str).collect();
                Some(
                    Audience::parse(&refs)
                        .map_err(|_| AdminError::InvalidArgument("invalid_introspect_audiences"))?,
                )
            }
        };

        let post_logout_redirects = match self.post_logout_redirect_uris {
            None => None,
            Some(post_logout) => {
                let refs: Vec<&str> = post_logout.iter().map(String::as_str).collect();
                Some(RegisteredRedirects::new(client_type, &refs).map_err(|_| {
                    AdminError::InvalidArgument("invalid_post_logout_redirect_uris")
                })?)
            }
        };

        let lifecycle = parse_client_lifecycle(
            self.status.as_deref(),
            self.expires_at_ms,
            self.owner_contact.as_deref(),
        )
        .map_err(|error| match error {
            LifecycleParseError::InvalidStatus => {
                AdminError::InvalidArgument("invalid_client_status")
            }
            LifecycleParseError::NonPositiveExpiry => {
                AdminError::InvalidArgument("invalid_expires_at")
            }
            LifecycleParseError::InvalidOwnerContact(_) => {
                AdminError::InvalidArgument("invalid_owner_contact")
            }
        })?;

        let workload_governance =
            parse_workload_governance_secs(self.max_token_lifetime_seconds, self.tokens_per_minute)
                .map_err(|_| AdminError::InvalidArgument("invalid_workload_governance"))?;

        let delegation_policy = self
            .delegation_policy
            .map(DelegationPolicyDraft::into_domain)
            .transpose()?;

        let authorization_details_types =
            parse_authorization_details_types(&self.authorization_details_types)
                .map_err(|_| AdminError::InvalidArgument("invalid_authorization_details_types"))?;

        let token_binding = parse_token_binding_policy(
            self.dpop_bound_access_tokens,
            self.tls_client_certificate_bound_access_tokens,
        )
        .map_err(|()| AdminError::InvalidArgument("conflicting_token_binding"))?;

        let spec = ClientSpec {
            id,
            client_type,
            redirects,
            scopes,
            audience,
            access_token_lifetime,
            auth,
            allowed_grants,
            require_pushed_authorization_requests: self.require_pushed_authorization_requests,
            token_binding,
            introspect_audiences,
            post_logout_redirects,
            lifecycle,
            workload_governance,
            delegation_policy,
            authorization_details_types,
        };
        Client::build(spec).map_err(|error| {
            let code = match error {
                ClientConfigError::AuthorizationCodeRequiresRedirects
                | ClientConfigError::ClientTypeMismatch => "invalid_redirect_uris",
                ClientConfigError::ClientCredentialsRequiresConfidentialAuth => {
                    "client_credentials_requires_confidential_client"
                }
                ClientConfigError::IntrospectAudiencesRequiresConfidentialAuth => {
                    "introspect_requires_confidential_client"
                }
                ClientConfigError::TokenExchangeRequiresDelegationPolicy => {
                    "token_exchange_requires_delegation_policy"
                }
                ClientConfigError::TokenExchangeRequiresWorkloadAuth
                | ClientConfigError::JwtBearerRequiresWorkloadAuth => {
                    "workload_grant_requires_workload_auth"
                }
                ClientConfigError::FederatedJwtUnsupportedGrant => {
                    "federated_jwt_unsupported_grant"
                }
                ClientConfigError::DelegationAudienceExceedsClientAudience => {
                    "delegation_audience_exceeds_client_audience"
                }
                ClientConfigError::PublicClientQuotaUnsupported => {
                    "public_client_quota_unsupported"
                }
                _ => "invalid_client_config",
            };
            AdminError::InvalidArgument(code)
        })
    }
}

/// Transport-neutral draft for registering one [`Principal`] and its password
/// [`CredentialVerifier`].
///
/// # Security invariant
///
/// [`fmt::Debug`] redacts `verifier`, and `verifier` wraps the Argon2id PHC
/// string in [`Zeroizing`] so drop wipes verifier bytes from memory. Email
/// verification cannot be set when no email address is supplied.
pub struct PrincipalDraft {
    /// Stable subject identifier (`sub` claim).
    pub subject: String,
    /// Unique sign-in principal name.
    pub name: String,
    /// Zeroizing pre-hashed Argon2id PHC password verifier string.
    pub verifier: Zeroizing<String>,
    /// Optional human-readable display name.
    pub display_name: Option<String>,
    /// Optional email address claim.
    pub email: Option<String>,
    /// Whether `email` is verified.
    pub email_verified: bool,
}

impl fmt::Debug for PrincipalDraft {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrincipalDraft")
            .field("subject", &self.subject)
            .field("name", &self.name)
            .field("verifier", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl PrincipalDraft {
    /// Validates every field and builds a [`Principal`] paired with its
    /// [`CredentialVerifier`].
    ///
    /// # Security invariant
    ///
    /// Enforces [`PrincipalId`], [`PrincipalName`], [`CredentialVerifier`],
    /// [`carozo::EmailClaim`], and [`PrincipalProfile`] invariants before any
    /// store mutation runs.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] with a closed static code when
    /// any field is malformed or inconsistent.
    pub fn into_domain(self) -> Result<(Principal, CredentialVerifier), AdminError> {
        let id = PrincipalId::parse(&self.subject)
            .map_err(|_| AdminError::InvalidArgument("invalid_subject"))?;
        let name = PrincipalName::parse(&self.name)
            .map_err(|_| AdminError::InvalidArgument("invalid_name"))?;
        let verifier = CredentialVerifier::parse(self.verifier.as_str())
            .map_err(|_| AdminError::InvalidArgument("invalid_verifier"))?;
        let profile = parse_principal_profile(
            self.display_name.as_deref(),
            self.email.as_deref(),
            self.email_verified,
        )?;
        Ok((Principal::new(id, name).with_profile(profile), verifier))
    }
}

/// Transport-neutral draft for creating or replacing one [`Principal`] with an
/// optional Argon2id [`CredentialVerifier`].
///
/// Leaving `verifier` as `None` updates profile and sign-in name fields while
/// preserving the existing password verifier of an already-registered
/// principal. Creating a new principal requires `verifier` to be `Some`.
///
/// # Security invariant
///
/// [`fmt::Debug`] redacts `verifier`, and any supplied verifier string is
/// wrapped in [`Zeroizing`] so drop erases heap bytes. Email verification
/// cannot be set without an email address.
pub struct PrincipalPutDraft {
    /// Stable subject identifier (`sub` claim).
    pub subject: String,
    /// Unique sign-in principal name.
    pub name: String,
    /// Optional zeroizing pre-hashed Argon2id PHC password verifier string.
    pub verifier: Option<Zeroizing<String>>,
    /// Optional human-readable display name.
    pub display_name: Option<String>,
    /// Optional email address claim.
    pub email: Option<String>,
    /// Whether `email` is verified.
    pub email_verified: bool,
}

impl fmt::Debug for PrincipalPutDraft {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrincipalPutDraft")
            .field("subject", &self.subject)
            .field("name", &self.name)
            .field("verifier", &self.verifier.as_ref().map(|_| "<redacted>"))
            .finish_non_exhaustive()
    }
}

impl PrincipalPutDraft {
    /// Validates every field and builds a [`Principal`] paired with its
    /// optional [`CredentialVerifier`].
    ///
    /// # Security invariant
    ///
    /// Enforces [`PrincipalId`], [`PrincipalName`], optional
    /// [`CredentialVerifier`], [`carozo::EmailClaim`], and [`PrincipalProfile`]
    /// invariants before any store mutation runs.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] with a closed static code when
    /// any field is malformed or inconsistent.
    pub fn into_domain(self) -> Result<(Principal, Option<CredentialVerifier>), AdminError> {
        let id = PrincipalId::parse(&self.subject)
            .map_err(|_| AdminError::InvalidArgument("invalid_subject"))?;
        let name = PrincipalName::parse(&self.name)
            .map_err(|_| AdminError::InvalidArgument("invalid_name"))?;
        let verifier = match self.verifier {
            Some(raw) => Some(
                CredentialVerifier::parse(raw.as_str())
                    .map_err(|_| AdminError::InvalidArgument("invalid_verifier"))?,
            ),
            None => None,
        };
        let profile = parse_principal_profile(
            self.display_name.as_deref(),
            self.email.as_deref(),
            self.email_verified,
        )?;
        Ok((Principal::new(id, name).with_profile(profile), verifier))
    }
}

/// Validates and constructs a [`PrincipalProfile`] from optional wire fields.
fn parse_principal_profile(
    display_name: Option<&str>,
    email: Option<&str>,
    email_verified: bool,
) -> Result<PrincipalProfile, AdminError> {
    crate::draft_validation::parse_principal_profile(display_name, email, email_verified)
        .map_err(|_| AdminError::InvalidArgument("invalid_profile"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_client_draft() -> ClientDraft {
        ClientDraft {
            identifier: "test-client".to_owned(),
            client_type: "native".to_owned(),
            redirect_uris: Some(vec!["http://127.0.0.1:8080/cb".to_owned()]),
            post_logout_redirect_uris: None,
            scopes: vec!["openid".to_owned()],
            audience: vec!["https://api.example.test".to_owned()],
            access_token_lifetime_seconds: None,
            secret_verifier: None,
            jwks_json: None,
            tls_client_auth_subject_dn: None,
            tls_client_auth_san_dns: None,
            tls_client_auth_san_uri: None,
            tls_client_auth_san_ip: None,
            tls_client_auth_san_email: None,
            mtls_cert_thumbprints: None,
            federated_issuer_id: None,
            federated_subject_match: None,
            grant_types: None,
            issue_refresh_tokens: None,
            require_pushed_authorization_requests: false,
            dpop_bound_access_tokens: false,
            tls_client_certificate_bound_access_tokens: false,
            introspect_audiences: None,
            status: None,
            expires_at_ms: None,
            owner_contact: None,
            max_token_lifetime_seconds: None,
            tokens_per_minute: None,
            delegation_policy: None,
            authorization_details_types: Vec::new(),
        }
    }

    #[test]
    fn client_draft_rejects_conflicting_auth_methods_and_redacts_debug() {
        let mut draft = sample_client_draft();
        draft.secret_verifier = Some(Zeroizing::new("sha256:0000".to_owned()));
        draft.jwks_json = Some("{\"keys\":[]}".to_owned());

        let formatted = format!("{draft:?}");
        assert!(!formatted.contains("sha256:0000"));
        assert!(formatted.contains("<redacted>"));

        let err = draft
            .into_domain()
            .expect_err("conflicting auth methods must be rejected");
        assert_eq!(err, AdminError::InvalidArgument("conflicting_auth_methods"));
    }

    #[test]
    fn client_draft_rejects_zero_excessive_lifetime_and_invalid_type() {
        let mut draft = sample_client_draft();
        draft.access_token_lifetime_seconds = Some(0);
        assert_eq!(
            draft.into_domain(),
            Err(AdminError::InvalidArgument("invalid_lifetime"))
        );

        let mut excessive = sample_client_draft();
        excessive.access_token_lifetime_seconds = Some(MAX_ACCESS_TOKEN_LIFETIME_SECONDS + 1);
        assert_eq!(
            excessive.into_domain(),
            Err(AdminError::InvalidArgument("invalid_lifetime"))
        );

        let mut at_ceiling = sample_client_draft();
        at_ceiling.access_token_lifetime_seconds = Some(MAX_ACCESS_TOKEN_LIFETIME_SECONDS);
        assert!(at_ceiling.into_domain().is_ok());

        let mut bad_type = sample_client_draft();
        bad_type.client_type = "desktop".to_owned();
        assert_eq!(
            bad_type.into_domain(),
            Err(AdminError::InvalidArgument("invalid_client_type"))
        );

        let mut public_quota = sample_client_draft();
        public_quota.tokens_per_minute = Some(10);
        assert_eq!(
            public_quota.into_domain(),
            Err(AdminError::InvalidArgument(
                "public_client_quota_unsupported"
            ))
        );
    }

    #[test]
    fn principal_draft_rejects_verified_flag_without_email_and_redacts_debug() {
        let draft = PrincipalDraft {
            subject: "sub-1".to_owned(),
            name: "alice".to_owned(),
            verifier: Zeroizing::new("$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA".to_owned()),
            display_name: None,
            email: None,
            email_verified: true,
        };

        let formatted = format!("{draft:?}");
        assert!(!formatted.contains("$argon2id$"));
        assert!(formatted.contains("<redacted>"));

        let err = draft
            .into_domain()
            .expect_err("email_verified without email must fail");
        assert_eq!(err, AdminError::InvalidArgument("invalid_profile"));
    }
}
