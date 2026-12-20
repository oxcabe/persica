//! RFC 7523 section 2.1 JWT bearer authorization grant (`jwt-bearer`) for
//! federated workload identity exchange.
//!
//! Workloads present a short-lived signed JWT from a registered
//! [`TrustedIssuer`] (such as Kubernetes ServiceAccount OIDC tokens or CI/CD
//! workload identity tokens) and exchange it for a first-party RFC 9068
//! `at+jwt` access token bound to a registered [`crate::Client`].
//!
//! # Security invariant
//!
//! Both confidential clients and secretless [`ClientAuth::FederatedJwt`]
//! clients are supported. For secretless federated clients, the external
//! assertion is verified cryptographically and matched against the client's
//! [`crate::FederatedWorkloadBinding`] before checking client usability or
//! consuming [`crate::QuotaLimiter`], so unauthenticated callers with spoofed
//! `client_id` values cannot exhaust a workload's quota or probe registration
//! state. Replay protection obeys [`ExternalReplayPolicy`], `openid` scope and
//! refresh tokens are never issued, and unknown key identifiers trigger at most
//! one bounded [`KeyFetchMode::RefreshOnUnknownKey`] refresh.

use crate::audience::Audience;
use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::authorization_details::{
    AUTHORIZATION_DETAILS_FIELD, AuthorizationDetails, GrantedPermissions,
};
use crate::caps::TokenCaps;
use crate::client::{ClientAuth, ClientId};
use crate::client_auth::{
    self, AuthPolicy, CLIENT_ASSERTION_FIELD, CLIENT_ASSERTION_TYPE_FIELD, CLIENT_SECRET_FIELD,
    ClientAuthOutcome,
};
use crate::digest::ReplayJtiHash;
use crate::fault::Fault;
use crate::federation::{
    ExternalKeySource, ExternalReplayPolicy, KeyFetchMode, TrustedIssuer, TrustedIssuerId,
};
use crate::grant::{NonInteractiveGrantKind, ReplayJtiKind, ReplayOutcome, TokenSubject};
use crate::jwt::{self, ExternalAssertionError, VerifiedExternalAssertion, VerifiedIdJagAssertion};
use crate::outcome::{ErrorCode, ProtocolError};
use crate::scope::Scope;
use crate::time::Timestamp;
use crate::token::{
    CLIENT_ID_FIELD, GRANT_TYPE_FIELD, NonInteractiveIssuance, RESOURCE_FIELD, SCOPE_FIELD,
    SenderBindingOutcome, TokenOutcome, check_client_quota, issue_non_interactive_token,
    parse_requested_resources, resolve_sender_binding,
};
use crate::wire::{Form, WireError};

/// The RFC 7523 section 2.1 grant type URI for JWT bearer authorization grants.
pub const GRANT_TYPE_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// The form field that carries the compact external JWT assertion (RFC 7521
/// section 4.1).
pub const ASSERTION_FIELD: &str = "assertion";

/// Denial for malformed or incomplete form requests.
const INVALID_REQUEST: ProtocolError = ProtocolError::new(ErrorCode::InvalidRequest);

/// Denial for failed client authentication or unusable clients.
const INVALID_CLIENT: ProtocolError = ProtocolError::new(ErrorCode::InvalidClient);

/// Denial for clients that do not authorize `jwt-bearer`.
const UNAUTHORIZED_CLIENT: ProtocolError = ProtocolError::new(ErrorCode::UnauthorizedClient);

/// Denial for unsupported grant types submitted directly to [`issue_jwt_bearer`].
const UNSUPPORTED_GRANT_TYPE: ProtocolError = ProtocolError::new(ErrorCode::UnsupportedGrantType);

/// Denial for rejected, replayed, expired, or policy-disallowed assertions.
const INVALID_GRANT: ProtocolError = ProtocolError::new(ErrorCode::InvalidGrant);

/// Denial for malformed, `openid`, or out-of-ceiling scope requests.
const INVALID_SCOPE: ProtocolError = ProtocolError::new(ErrorCode::InvalidScope);

/// Denial for malformed or disallowed RFC 8707 `resource` indicators.
const INVALID_TARGET: ProtocolError = ProtocolError::new(ErrorCode::InvalidTarget);

/// Which external federation grant is requesting assertion verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExternalAssertionGrant {
    /// RFC 8693 token exchange (`subject_token` or `actor_token`).
    TokenExchange,
    /// RFC 7523 section 2.1 `jwt-bearer` grant (`assertion`).
    JwtBearer,
}

/// Deferred single-use replay record prepared during external assertion
/// verification and committed only after policy and sender-binding checks
/// succeed.
pub(crate) struct PendingExternalReplay {
    digest: ReplayJtiHash,
    expires_at: Timestamp,
}

/// Verified external assertion paired with its live [`TrustedIssuer`] policy
/// and any deferred replay record.
pub(crate) struct ExternalAssertionCheck {
    /// Live trusted-issuer policy that authorized the assertion.
    pub(crate) issuer: TrustedIssuer,
    /// Unforgeable cryptographic witness for the verified assertion.
    pub(crate) verified: VerifiedExternalAssertion,
    /// Deferred replay entry to commit immediately before token minting.
    pub(crate) pending_replay: Option<PendingExternalReplay>,
}

/// Verifies one external compact JWT against [`crate::TrustedIssuers`] and
/// [`crate::ExternalKeyDirectory`] (with at most one forced refresh on
/// [`ExternalAssertionError::UnknownKey`]) without consuming
/// [`crate::ReplayStore`].
///
/// # Security invariant
///
/// When `required_issuer` is `Some`, binds the unverified `iss` claim to that
/// specific [`TrustedIssuerId`] before invoking [`crate::ExternalKeyDirectory`]
/// so an unauthenticated caller naming a secretless client cannot trigger
/// remote key fetches for unrelated issuers. Enforces issuer enablement, grant
/// authorization, algorithm allowlist, cross-protocol `typ` denylist, RFC 10070
/// Case A `aud`, bounded token age, subject match rules, and
/// [`ExternalReplayPolicy`] presence requirements before returning a witness.
/// Callers must commit [`ExternalAssertionCheck::pending_replay`] via
/// [`commit_external_assertion_replay`] after policy and sender-binding checks
/// succeed and before minting any token. Emits
/// [`AuditEvent::ExternalAssertionRejected`] on every denial.
pub(crate) async fn verify_external_assertion(
    caps: &TokenCaps<'_>,
    compact: &str,
    grant_kind: ExternalAssertionGrant,
    required_issuer: Option<&TrustedIssuerId>,
    audit: &mut AuditTrail,
) -> Result<Option<ExternalAssertionCheck>, Fault> {
    let Ok(issuer_url) = jwt::extract_unverified_external_issuer(compact) else {
        audit.push(AuditEvent::external_assertion_rejected(required_issuer));
        return Ok(None);
    };

    let trusted = match required_issuer {
        Some(expected_id) => {
            let Some(expected) = caps
                .federation
                .trusted_issuers
                .find_by_id(expected_id.clone())
                .await
                .map_err(|_| Fault::unavailable("trusted_issuers"))?
            else {
                audit.push(AuditEvent::external_assertion_rejected(Some(expected_id)));
                return Ok(None);
            };
            if expected.issuer_url() != &issuer_url {
                audit.push(AuditEvent::external_assertion_rejected(Some(expected_id)));
                return Ok(None);
            }
            expected
        }
        None => {
            let Some(found) = caps
                .federation
                .trusted_issuers
                .find_by_issuer(issuer_url)
                .await
                .map_err(|_| Fault::unavailable("trusted_issuers"))?
            else {
                audit.push(AuditEvent::external_assertion_rejected(None));
                return Ok(None);
            };
            found
        }
    };

    if !trusted.is_enabled() {
        audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
        return Ok(None);
    }

    let grant_permitted = match grant_kind {
        ExternalAssertionGrant::TokenExchange => trusted.allowed_grants().allows_token_exchange(),
        ExternalAssertionGrant::JwtBearer => trusted.allowed_grants().allows_jwt_bearer(),
    };
    if !grant_permitted {
        audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
        return Ok(None);
    }

    let verified = match trusted.key_source() {
        ExternalKeySource::StaticKeys(keys) => {
            match VerifiedExternalAssertion::verify(compact, &trusted, keys, caps.issuer, caps.now)
            {
                Ok(verified) => verified,
                Err(_) => {
                    audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
                    return Ok(None);
                }
            }
        }
        ExternalKeySource::JwksUri(_) => {
            let cached_keys = caps
                .federation
                .external_keys
                .keys_for_issuer(trusted.clone(), KeyFetchMode::Cached, caps.now)
                .await
                .map_err(|_| Fault::unavailable("external_key_directory"))?;
            match VerifiedExternalAssertion::verify(
                compact,
                &trusted,
                &cached_keys,
                caps.issuer,
                caps.now,
            ) {
                Ok(verified) => verified,
                Err(ExternalAssertionError::UnknownKey) => {
                    let refreshed_keys = caps
                        .federation
                        .external_keys
                        .keys_for_issuer(
                            trusted.clone(),
                            KeyFetchMode::RefreshOnUnknownKey,
                            caps.now,
                        )
                        .await
                        .map_err(|_| Fault::unavailable("external_key_directory"))?;
                    match VerifiedExternalAssertion::verify(
                        compact,
                        &trusted,
                        &refreshed_keys,
                        caps.issuer,
                        caps.now,
                    ) {
                        Ok(verified) => verified,
                        Err(_) => {
                            audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
                            return Ok(None);
                        }
                    }
                }
                Err(_) => {
                    audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
                    return Ok(None);
                }
            }
        }
    };

    // Prepare the issuer's configured replay slot without consuming it yet so
    // policy rejections and DPoP nonce challenges never burn a valid assertion.
    let pending_replay = match trusted.replay_policy() {
        ExternalReplayPolicy::RequireUniqueJti => {
            let Some(jti) = verified.jti() else {
                audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
                return Ok(None);
            };
            Some(PendingExternalReplay {
                digest: ReplayJtiHash::for_external_assertion_jti(trusted.id(), jti),
                expires_at: verified.expires_at(),
            })
        }
        ExternalReplayPolicy::EnforceIfJtiPresent => {
            verified.jti().map(|jti| PendingExternalReplay {
                digest: ReplayJtiHash::for_external_assertion_jti(trusted.id(), jti),
                expires_at: verified.expires_at(),
            })
        }
        ExternalReplayPolicy::SingleUseTokenDigest => Some(PendingExternalReplay {
            digest: ReplayJtiHash::for_external_assertion_digest(trusted.id(), compact),
            expires_at: verified.expires_at(),
        }),
    };

    Ok(Some(ExternalAssertionCheck {
        issuer: trusted,
        verified,
        pending_replay,
    }))
}

/// Atomically consumes a prepared [`PendingExternalReplay`] slot in
/// [`crate::ReplayStore`].
///
/// # Security invariant
///
/// Runs only after client authentication, policy validation, and sender
/// binding succeed. Emits [`AuditEvent::ExternalAssertionRejected`] and
/// returns `Ok(false)` when [`ReplayOutcome::Replayed`] is observed.
pub(crate) async fn commit_external_assertion_replay(
    caps: &TokenCaps<'_>,
    pending: Option<PendingExternalReplay>,
    issuer_id: &TrustedIssuerId,
    audit: &mut AuditTrail,
) -> Result<bool, Fault> {
    let Some(pending) = pending else {
        return Ok(true);
    };
    match caps
        .replay
        .consume_replay_jti(
            ReplayJtiKind::ExternalAssertion,
            pending.digest,
            caps.now,
            pending.expires_at,
        )
        .await
        .map_err(|_| Fault::unavailable("replay_store"))?
    {
        ReplayOutcome::Accepted => Ok(true),
        ReplayOutcome::Replayed => {
            audit.push(AuditEvent::external_assertion_rejected(Some(issuer_id)));
            Ok(false)
        }
    }
}

/// Issues one RFC 9068 `at+jwt` access token for an RFC 7523 section 2.1
/// `jwt-bearer` grant request.
///
/// # Security invariant
///
/// Verifies the calling confidential or secretless [`ClientAuth::FederatedJwt`]
/// client, validates the external assertion against [`crate::TrustedIssuers`],
/// enforces post-authentication quotas only after cryptographic identity
/// verification, intersects scopes without `openid`, enforces RFC 8707
/// `resource` narrowing, applies mutually exclusive DPoP or mutual TLS sender
/// binding, and signs the access token before storing the grant as
/// [`crate::GrantKind::JwtBearer`]. The function never issues a refresh token
/// or identifier token.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] when any required storage, key directory,
/// quota, entropy, or signing capability cannot be reached, and
/// [`Fault::Invariant`] when arithmetic or digest invariants fail.
pub async fn issue_jwt_bearer(
    caps: &TokenCaps<'_>,
    auth_header: Option<&str>,
    dpop_header: Option<&str>,
    body: &str,
) -> Result<Decision<TokenOutcome>, Fault> {
    let form = match Form::parse_with_multi(body, &[RESOURCE_FIELD]) {
        Ok(form) => form,
        Err(WireError::EmptyMultiValue | WireError::TooManyRepeatedValues) => {
            return Ok(Decision::denied(INVALID_TARGET, AuditTrail::empty()));
        }
        Err(_) => return Ok(Decision::denied(INVALID_REQUEST, AuditTrail::empty())),
    };
    let audit = AuditTrail::empty();

    let Some(grant_type) = form.value(GRANT_TYPE_FIELD) else {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };
    if grant_type != GRANT_TYPE_JWT_BEARER {
        return Ok(Decision::denied(UNSUPPORTED_GRANT_TYPE, audit));
    }

    issue_for_request(caps, auth_header, dpop_header, &form, audit).await
}

/// Executes `jwt-bearer` issuance for an already-parsed token endpoint form.
pub(crate) async fn issue_for_request(
    caps: &TokenCaps<'_>,
    auth_header: Option<&str>,
    dpop_header: Option<&str>,
    form: &Form<'_>,
    mut audit: AuditTrail,
) -> Result<Decision<TokenOutcome>, Fault> {
    let Some(raw_assertion) = form.value(ASSERTION_FIELD) else {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };

    if jwt::extract_unverified_typ_is_id_jag(raw_assertion) {
        return issue_id_jag_for_request(
            caps,
            auth_header,
            dpop_header,
            form,
            raw_assertion,
            audit,
        )
        .await;
    }

    let core_caps = caps.core_caps();
    let has_explicit_auth = auth_header.is_some()
        || form.value(CLIENT_SECRET_FIELD).is_some()
        || form.value(CLIENT_ASSERTION_FIELD).is_some()
        || form.value(CLIENT_ASSERTION_TYPE_FIELD).is_some();

    let (client, assertion_check, deferred_client_auth_audit) = if has_explicit_auth {
        let auth_caps = core_caps.client_auth_caps();
        let client = match client_auth::authenticate(
            &auth_caps,
            auth_header,
            form,
            AuthPolicy::ConfidentialOnly,
            &mut audit,
        )
        .await?
        {
            ClientAuthOutcome::Authenticated(client) => *client,
            ClientAuthOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
        };
        if !client.allowed_grants().has_jwt_bearer() {
            return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
        }
        if let Some(retry_after) = check_client_quota(&core_caps, &client, &mut audit).await? {
            return Ok(Decision::granted(
                TokenOutcome::RateLimited { retry_after },
                audit,
            ));
        }
        let Some(check) = verify_external_assertion(
            caps,
            raw_assertion,
            ExternalAssertionGrant::JwtBearer,
            None,
            &mut audit,
        )
        .await?
        else {
            return Ok(Decision::denied(INVALID_GRANT, audit));
        };
        (client, check, false)
    } else {
        // Resolve `client_id` once to distinguish mutual TLS confidential
        // clients from secretless `ClientAuth::FederatedJwt` workloads.
        let Some(raw_client_id) = form.value(CLIENT_ID_FIELD) else {
            audit.push(AuditEvent::client_auth_failed());
            return Ok(Decision::denied(INVALID_CLIENT, audit));
        };
        let Ok(client_id) = ClientId::parse(raw_client_id) else {
            audit.push(AuditEvent::client_auth_failed());
            return Ok(Decision::denied(INVALID_CLIENT, audit));
        };
        let Some(registered) = caps
            .clients
            .find(client_id)
            .await
            .map_err(|_| Fault::unavailable("client_lookup"))?
        else {
            audit.push(AuditEvent::client_auth_failed());
            return Ok(Decision::denied(INVALID_CLIENT, audit));
        };

        if let ClientAuth::FederatedJwt(binding) = registered.auth() {
            // Bind the unverified `iss` claim to `binding.issuer_id()` before
            // fetching external keys, and verify the assertion cryptographically
            // before checking lifecycle status or touching QuotaLimiter.
            let Some(check) = verify_external_assertion(
                caps,
                raw_assertion,
                ExternalAssertionGrant::JwtBearer,
                Some(binding.issuer_id()),
                &mut audit,
            )
            .await?
            else {
                return Ok(Decision::denied(INVALID_GRANT, audit));
            };
            if !binding.matches(check.issuer.id(), check.verified.subject().as_str()) {
                audit.push(AuditEvent::external_assertion_rejected(Some(
                    check.issuer.id(),
                )));
                return Ok(Decision::denied(INVALID_GRANT, audit));
            }
            if !client_auth::ensure_client_usable(&registered, caps.now, &mut audit) {
                return Ok(Decision::denied(INVALID_CLIENT, audit));
            }
            if !registered.allowed_grants().has_jwt_bearer() {
                return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
            }
            if let Some(retry_after) =
                check_client_quota(&core_caps, &registered, &mut audit).await?
            {
                return Ok(Decision::granted(
                    TokenOutcome::RateLimited { retry_after },
                    audit,
                ));
            }
            (registered, check, true)
        } else {
            let client = match client_auth::authenticate_loaded(
                registered,
                caps.now,
                caps.presented_cert,
                AuthPolicy::ConfidentialOnly,
                &mut audit,
            ) {
                ClientAuthOutcome::Authenticated(client) => *client,
                ClientAuthOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
            };
            if !client.allowed_grants().has_jwt_bearer() {
                return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
            }
            if let Some(retry_after) = check_client_quota(&core_caps, &client, &mut audit).await? {
                return Ok(Decision::granted(
                    TokenOutcome::RateLimited { retry_after },
                    audit,
                ));
            }
            let Some(check) = verify_external_assertion(
                caps,
                raw_assertion,
                ExternalAssertionGrant::JwtBearer,
                None,
                &mut audit,
            )
            .await?
            else {
                return Ok(Decision::denied(INVALID_GRANT, audit));
            };
            (client, check, false)
        }
    };

    // Scope intersection across client registration, trusted issuer ceiling,
    // and optional external assertion scope, strictly excluding `openid`.
    let mut ceiling = client
        .scopes()
        .intersection(assertion_check.issuer.allowed_scopes())
        .without("openid");
    if !assertion_check.verified.scope().is_empty() {
        ceiling = ceiling.intersection(assertion_check.verified.scope());
    }

    let effective_scope = match form.value(SCOPE_FIELD) {
        None => ceiling,
        Some(raw_scope) => {
            let Ok(requested) = Scope::parse(raw_scope) else {
                audit.push(AuditEvent::scope_refused(&client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            };
            if requested.contains("openid") || !requested.is_subset_of(&ceiling) {
                audit.push(AuditEvent::scope_refused(&client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            }
            requested
        }
    };
    let Ok(permissions) = GrantedPermissions::from_scope(effective_scope) else {
        audit.push(AuditEvent::scope_refused(&client));
        return Ok(Decision::denied(INVALID_SCOPE, audit));
    };

    let requested_audience = match parse_requested_resources(form, client.audience()) {
        Ok(audience) => audience,
        Err(error) => return Ok(Decision::denied(error, audit)),
    };
    let effective_audience = requested_audience.unwrap_or_else(|| client.audience().clone());

    let (confirmation, dpop_nonce) =
        match resolve_sender_binding(&core_caps, &client, dpop_header, &mut audit).await? {
            SenderBindingOutcome::Bound {
                confirmation,
                dpop_nonce,
            } => (confirmation, dpop_nonce),
            SenderBindingOutcome::UseDpopNonce(fresh_nonce) => {
                return Ok(Decision::granted(
                    TokenOutcome::UseDpopNonce(fresh_nonce),
                    audit,
                ));
            }
            SenderBindingOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
        };

    // Commit the external assertion replay slot only after client auth,
    // usability, grant policy, quota, scope, audience, and DPoP nonce checks
    // all pass.
    if !commit_external_assertion_replay(
        caps,
        assertion_check.pending_replay,
        assertion_check.issuer.id(),
        &mut audit,
    )
    .await?
    {
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }
    if deferred_client_auth_audit {
        audit.push(AuditEvent::client_authenticated(&client));
    }

    let lifetime = caps.policy.access_token_lifetime_for(&client);
    let expires_at = caps.now.checked_add(lifetime).ok_or(Fault::invariant(
        "the access token expiry leaves the representable range",
    ))?;
    let federated_sub = assertion_check.verified.subject().clone();
    let issuer_id = assertion_check.issuer.id();

    issue_non_interactive_token(
        &core_caps,
        NonInteractiveIssuance {
            client: &client,
            subject: TokenSubject::Federated(federated_sub),
            grant_kind: NonInteractiveGrantKind::JwtBearer,
            permissions,
            audience: effective_audience,
            lifetime,
            expires_at,
            confirmation,
            dpop_nonce,
            actor_chain: None,
            issued_token_type: None,
        },
        audit,
        |grant_id| AuditEvent::jwt_bearer_issued(grant_id, client.id(), issuer_id),
    )
    .await
}

/// Verified Leg 2 Identity Assertion Authorization Grant paired with its
/// [`TrustedIssuer`] and unconditional single-use replay slot.
struct VerifiedIdJagCheck {
    issuer: TrustedIssuer,
    verified: VerifiedIdJagAssertion,
    pending_replay: PendingExternalReplay,
}

/// Verifies a compact `oauth-id-jag+jwt` assertion against
/// [`crate::TrustedIssuers`] and [`crate::ExternalKeyDirectory`] with at most
/// one forced key refresh on [`ExternalAssertionError::UnknownKey`].
async fn verify_id_jag_assertion(
    caps: &TokenCaps<'_>,
    compact: &str,
    audit: &mut AuditTrail,
) -> Result<Option<VerifiedIdJagCheck>, Fault> {
    let Ok(issuer_url) = jwt::extract_unverified_external_issuer(compact) else {
        audit.push(AuditEvent::external_assertion_rejected(None));
        return Ok(None);
    };
    let Some(trusted) = caps
        .federation
        .trusted_issuers
        .find_by_issuer(issuer_url)
        .await
        .map_err(|_| Fault::unavailable("trusted_issuers"))?
    else {
        audit.push(AuditEvent::external_assertion_rejected(None));
        return Ok(None);
    };
    if !trusted.is_enabled() {
        audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
        return Ok(None);
    }
    if !trusted.allowed_grants().allows_id_jag() {
        audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
        return Ok(None);
    }

    let verified = match trusted.key_source() {
        ExternalKeySource::StaticKeys(keys) => {
            match VerifiedIdJagAssertion::verify(compact, &trusted, keys, caps.issuer, caps.now) {
                Ok(verified) => verified,
                Err(_) => {
                    audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
                    return Ok(None);
                }
            }
        }
        ExternalKeySource::JwksUri(_) => {
            let cached_keys = caps
                .federation
                .external_keys
                .keys_for_issuer(trusted.clone(), KeyFetchMode::Cached, caps.now)
                .await
                .map_err(|_| Fault::unavailable("external_key_directory"))?;
            match VerifiedIdJagAssertion::verify(
                compact,
                &trusted,
                &cached_keys,
                caps.issuer,
                caps.now,
            ) {
                Ok(verified) => verified,
                Err(ExternalAssertionError::UnknownKey) => {
                    let refreshed_keys = caps
                        .federation
                        .external_keys
                        .keys_for_issuer(
                            trusted.clone(),
                            KeyFetchMode::RefreshOnUnknownKey,
                            caps.now,
                        )
                        .await
                        .map_err(|_| Fault::unavailable("external_key_directory"))?;
                    match VerifiedIdJagAssertion::verify(
                        compact,
                        &trusted,
                        &refreshed_keys,
                        caps.issuer,
                        caps.now,
                    ) {
                        Ok(verified) => verified,
                        Err(_) => {
                            audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
                            return Ok(None);
                        }
                    }
                }
                Err(_) => {
                    audit.push(AuditEvent::external_assertion_rejected(Some(trusted.id())));
                    return Ok(None);
                }
            }
        }
    };

    // ID-JAG assertions always enforce unconditional single-use `jti` replay
    // protection regardless of the issuer's generic replay policy.
    let pending_replay = PendingExternalReplay {
        digest: ReplayJtiHash::for_external_assertion_jti(trusted.id(), verified.jti()),
        expires_at: verified.expires_at(),
    };

    Ok(Some(VerifiedIdJagCheck {
        issuer: trusted,
        verified,
        pending_replay,
    }))
}

/// Processes a Leg 2 Resource Authorization Server `jwt-bearer` exchange for
/// an `oauth-id-jag+jwt` assertion.
///
/// # Security invariant
///
/// Authenticates the calling confidential client first, requires
/// `has_jwt_bearer()` and `trusted_issuer.allowed_grants().allows_id_jag()`,
/// verifies the ID-JAG through [`VerifiedIdJagAssertion::verify`] (strict
/// single-string `aud == issuer`), enforces exact `verified.client_id() ==
/// client.id()`, binds the issued access token audience to `verified.resource()`
/// (verifying client audience authorization and optional requested `resource`
/// agreement), narrows scopes and optional `authorization_details`, evaluates
/// sender binding (DPoP or mTLS) BEFORE committing the unconditional single-use
/// `jti` replay slot, preserves any `act` delegation chain, and emits
/// [`AuditEvent::IdJagExchanged`].
async fn issue_id_jag_for_request(
    caps: &TokenCaps<'_>,
    auth_header: Option<&str>,
    dpop_header: Option<&str>,
    form: &Form<'_>,
    raw_assertion: &str,
    mut audit: AuditTrail,
) -> Result<Decision<TokenOutcome>, Fault> {
    let core_caps = caps.core_caps();
    let auth_caps = core_caps.client_auth_caps();
    let client = match client_auth::authenticate(
        &auth_caps,
        auth_header,
        form,
        AuthPolicy::ConfidentialOnly,
        &mut audit,
    )
    .await?
    {
        ClientAuthOutcome::Authenticated(client) => *client,
        ClientAuthOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
    };
    if !client.allowed_grants().has_jwt_bearer() {
        return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
    }
    if let Some(retry_after) = check_client_quota(&core_caps, &client, &mut audit).await? {
        return Ok(Decision::granted(
            TokenOutcome::RateLimited { retry_after },
            audit,
        ));
    }

    let Some(check) = verify_id_jag_assertion(caps, raw_assertion, &mut audit).await? else {
        return Ok(Decision::denied(INVALID_GRANT, audit));
    };

    if check.verified.client_id() != client.id() {
        audit.push(AuditEvent::external_assertion_rejected(Some(
            check.issuer.id(),
        )));
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }

    if !client
        .audience()
        .contains_resource(check.verified.resource())
    {
        return Ok(Decision::denied(INVALID_TARGET, audit));
    }
    let effective_audience = Audience::from_resource(check.verified.resource().clone());
    if let Some(requested_audience) = match parse_requested_resources(form, client.audience()) {
        Ok(audience) => audience,
        Err(error) => return Ok(Decision::denied(error, audit)),
    } && requested_audience != effective_audience
    {
        return Ok(Decision::denied(INVALID_TARGET, audit));
    }

    let invalid_authz_details = ProtocolError::new(ErrorCode::InvalidAuthorizationDetails);
    let requested_authorization_details = match form.value(AUTHORIZATION_DETAILS_FIELD) {
        None => None,
        Some(raw_details) => match AuthorizationDetails::parse_json(raw_details) {
            Ok(details) => Some(details),
            Err(_) => {
                audit.push(AuditEvent::authorization_details_refused(client.id()));
                return Ok(Decision::denied(invalid_authz_details, audit));
            }
        },
    };
    let effective_authorization_details = match requested_authorization_details {
        Some(requested) => {
            if requested
                .validate_for_client(client.authorization_details_types(), &effective_audience)
                .is_err()
            {
                audit.push(AuditEvent::authorization_details_refused(client.id()));
                return Ok(Decision::denied(invalid_authz_details, audit));
            }
            let Some(granted) = check.verified.authorization_details() else {
                audit.push(AuditEvent::authorization_details_refused(client.id()));
                return Ok(Decision::denied(invalid_authz_details, audit));
            };
            if !requested.is_subset_of(granted) {
                audit.push(AuditEvent::authorization_details_refused(client.id()));
                return Ok(Decision::denied(invalid_authz_details, audit));
            }
            Some(requested)
        }
        None => check
            .verified
            .authorization_details()
            .filter(|details| {
                details
                    .validate_for_client(client.authorization_details_types(), &effective_audience)
                    .is_ok()
            })
            .cloned(),
    };

    let mut ceiling = client
        .scopes()
        .intersection(check.issuer.allowed_scopes())
        .without("openid");
    if !check.verified.scope().is_empty() {
        ceiling = ceiling.intersection(check.verified.scope());
    } else if check.verified.authorization_details().is_some() {
        // An ID-JAG carrying only `authorization_details` with empty `scope`
        // authorizes no scope tokens unless the IdP granted scopes.
        ceiling = Scope::empty();
    }

    let effective_scope = match form.value(SCOPE_FIELD) {
        None => ceiling,
        Some(raw_scope) => {
            let Ok(requested) = Scope::parse(raw_scope) else {
                audit.push(AuditEvent::scope_refused(&client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            };
            if requested.contains("openid") || !requested.is_subset_of(&ceiling) {
                audit.push(AuditEvent::scope_refused(&client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            }
            requested
        }
    };
    let Ok(permissions) =
        GrantedPermissions::try_new(effective_scope, effective_authorization_details)
    else {
        audit.push(AuditEvent::scope_refused(&client));
        return Ok(Decision::denied(INVALID_SCOPE, audit));
    };

    let (confirmation, dpop_nonce) =
        match resolve_sender_binding(&core_caps, &client, dpop_header, &mut audit).await? {
            SenderBindingOutcome::Bound {
                confirmation,
                dpop_nonce,
            } => (confirmation, dpop_nonce),
            SenderBindingOutcome::UseDpopNonce(fresh_nonce) => {
                return Ok(Decision::granted(
                    TokenOutcome::UseDpopNonce(fresh_nonce),
                    audit,
                ));
            }
            SenderBindingOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
        };

    // Commit unconditional single-use `jti` replay slot only after client auth,
    // binding checks, policy checks, and DPoP nonce checks all pass.
    if !commit_external_assertion_replay(
        caps,
        Some(check.pending_replay),
        check.issuer.id(),
        &mut audit,
    )
    .await?
    {
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }

    let lifetime = caps.policy.access_token_lifetime_for(&client);
    let expires_at = caps.now.checked_add(lifetime).ok_or(Fault::invariant(
        "the access token expiry leaves the representable range",
    ))?;
    let federated_sub = check.verified.subject().clone();
    let issuer_id = check.issuer.id();

    issue_non_interactive_token(
        &core_caps,
        NonInteractiveIssuance {
            client: &client,
            subject: TokenSubject::Federated(federated_sub),
            grant_kind: NonInteractiveGrantKind::JwtBearer,
            permissions,
            audience: effective_audience,
            lifetime,
            expires_at,
            confirmation,
            dpop_nonce,
            actor_chain: check.verified.act().cloned(),
            issued_token_type: None,
        },
        audit,
        |grant_id| AuditEvent::id_jag_exchanged(grant_id, client.id(), issuer_id),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use crate::audience::Audience;
    use crate::caps::FederationCaps;
    use crate::client::{AllowedGrants, Client, ClientSpec, WorkloadGovernance};
    use crate::digest::TokenHash;
    use crate::dpop::DpopNonceKey;
    use crate::entropy::Entropy;
    use crate::external_key::{
        ExternalAlgorithm, ExternalKeyMaterial, ExternalKeySet, ExternalPublicKey,
    };
    use crate::federation::{
        ExternalAllowedGrants, ExternalIssuerUrl, FederatedWorkloadBinding, HttpsEndpointUrl,
        SubjectMatchRule, TrustedIssuerId, TrustedIssuerSpec,
    };
    use crate::grant::GrantKind;
    use crate::issuer::Issuer;
    use crate::key::{
        ActiveSigningKey, Algorithm, KeyId, PublicKey, PublicKeyMaterial, PublicKeySet,
    };
    use crate::port::{Grants as _, PortFuture, Signer};
    use crate::signature::{Signature, SigningInput};
    use crate::test_support::{
        FixtureClients, FixtureExternalKeys, FixtureGrants, FixtureKeys, FixtureQuotaLimiter,
        FixtureTrustedIssuers, SequenceSource, block_on, default_policy,
    };
    use crate::time::{Lifetime, Timestamp};

    const NOW: i64 = 1_700_000_000_000;

    struct Es256Signer(carozo_crypto::Es256SigningKey);
    impl Signer for Es256Signer {
        fn sign(&self, _key: KeyId, input: SigningInput) -> PortFuture<'_, Signature> {
            let sig = self.0.sign(input.as_bytes());
            Box::pin(async move { Ok(Signature::from_bytes(sig)) })
        }
    }

    fn sign_ext_es256(
        key: &carozo_crypto::Es256SigningKey,
        kid: &str,
        typ: Option<&str>,
        iss: &str,
        sub: &str,
        aud: &str,
        jti: Option<&str>,
    ) -> String {
        let header = match typ {
            Some(t) => format!(r#"{{"alg":"ES256","typ":"{t}","kid":"{kid}"}}"#),
            None => format!(r#"{{"alg":"ES256","kid":"{kid}"}}"#),
        };
        let jti_part = match jti {
            Some(j) => format!(r#","jti":"{j}""#),
            None => String::new(),
        };
        let payload = format!(
            r#"{{"iss":"{iss}","sub":"{sub}","aud":"{aud}","iat":1699999950,"exp":1700000300{jti_part}}}"#
        );
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        );
        let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
        format!("{input}.{sig}")
    }

    #[test]
    fn secretless_federated_jwt_bearer_verifies_refreshes_once_enforces_replay_and_protects_quota()
    {
        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([11u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-1").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let old_ext_sk = carozo_crypto::Es256SigningKey::from_scalar([21u8; 32]).unwrap();
        let (ox, oy) = old_ext_sk.public_key().coordinates();
        let old_keys = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("old-k1").unwrap()),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(ox, oy).unwrap()),
                None,
                None,
            )
            .unwrap(),
        ])
        .unwrap();

        let new_ext_sk = carozo_crypto::Es256SigningKey::from_scalar([22u8; 32]).unwrap();
        let (nx, ny) = new_ext_sk.public_key().coordinates();
        let new_keys = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("new-k2").unwrap()),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(nx, ny).unwrap()),
                None,
                None,
            )
            .unwrap(),
        ])
        .unwrap();

        let issuer_id = TrustedIssuerId::parse("k8s-prod").unwrap();
        let ext_iss = ExternalIssuerUrl::parse("https://k8s.example").unwrap();
        let trusted = TrustedIssuer::build(TrustedIssuerSpec {
            id: issuer_id.clone(),
            issuer_url: ext_iss,
            key_source: ExternalKeySource::JwksUri(
                HttpsEndpointUrl::parse("https://k8s.example/openid/v1/jwks").unwrap(),
            ),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: vec![String::from("iam-workload")],
            allowed_grants: ExternalAllowedGrants::both(),
            allowed_scopes: Scope::parse("orders:read orders:write").unwrap(),
            subject_rules: vec![SubjectMatchRule::prefix("system:serviceaccount:prod:").unwrap()],
            replay_policy: ExternalReplayPolicy::SingleUseTokenDigest,
            max_token_age: Lifetime::from_millis(600_000),
            enabled: true,
        })
        .unwrap();

        let mut spec = ClientSpec::service(
            ClientId::parse("k8s-api-workload").unwrap(),
            Scope::parse("orders:read").unwrap(),
            Audience::parse(&[
                "https://orders.example.test",
                "https://billing.example.test",
            ])
            .unwrap(),
            ClientAuth::FederatedJwt(FederatedWorkloadBinding::new(
                issuer_id.clone(),
                SubjectMatchRule::exact("system:serviceaccount:prod:api").unwrap(),
            )),
        );
        spec.allowed_grants = AllowedGrants::jwt_bearer_only();
        spec.workload_governance = WorkloadGovernance::new(None, Some(2)).unwrap();
        let workload = Client::build(spec).unwrap();

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![workload]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk);
        let active_key = ActiveSigningKey::new(server_kid, Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks.clone());
        let trusted_issuers = FixtureTrustedIssuers::new(vec![trusted]);
        let external_keys = FixtureExternalKeys::empty();
        external_keys.insert_cached(issuer_id.clone(), old_keys);
        external_keys.insert_refreshed(issuer_id.clone(), new_keys);
        let quota = FixtureQuotaLimiter::new();
        let source = SequenceSource::default();
        let nonce_key = DpopNonceKey::from_bytes([0x42; 32]);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();

        let caps = TokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            signer: &signer,
            key: &active_key,
            federation: FederationCaps {
                keys: &key_dir,
                trusted_issuers: &trusted_issuers,
                external_keys: &external_keys,
            },
            quota: &quota,
            entropy: Entropy::new(&source),
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };

        // 1. Spoofed client_id with forged assertion fails BEFORE touching QuotaLimiter.
        let bad_body = format!(
            "grant_type={GRANT_TYPE_JWT_BEARER}&client_id=k8s-api-workload&assertion=not.a.jwt"
        );
        let bad_res = block_on(issue_jwt_bearer(&caps, None, None, &bad_body)).unwrap();
        assert_eq!(bad_res.outcome.denial(), Some(INVALID_GRANT));
        assert_eq!(quota.calls(), 0, "spoofed client_id must never touch quota");

        // 2. Assertion signed by rotated key (`new-k2`) triggers single refresh retry and succeeds!
        let assertion = sign_ext_es256(
            &new_ext_sk,
            "new-k2",
            Some("JWT"),
            "https://k8s.example",
            "system:serviceaccount:prod:api",
            "iam-workload",
            None,
        );
        let body = format!(
            "grant_type={GRANT_TYPE_JWT_BEARER}&client_id=k8s-api-workload&assertion={assertion}&resource=https%3A%2F%2Forders.example.test"
        );
        let ok = block_on(issue_jwt_bearer(&caps, None, None, &body)).unwrap();
        let resp = ok
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("jwt-bearer granted");
        assert_eq!(external_keys.refresh_calls(), 1);
        assert_eq!(quota.calls(), 1);
        assert!(resp.refresh_token().is_none());
        let verified = jwt::VerifiedAccessToken::verify(
            resp.access_token().as_str(),
            &issuer,
            &server_jwks,
            Timestamp::from_millis(NOW),
        )
        .unwrap();
        assert_eq!(verified.subject(), "system:serviceaccount:prod:api");
        assert_eq!(
            verified.audience().entries().collect::<Vec<_>>(),
            vec!["https://orders.example.test"]
        );
        let lookup = block_on(grants.resolve(TokenHash::from_token_id(verified.jti()))).unwrap();
        assert!(matches!(
            lookup,
            crate::grant::TokenLookup::Active(r) if r.grant_kind() == GrantKind::JwtBearer
        ));

        // 3. Replaying the exact same assertion fails under SingleUseTokenDigest and mints no second grant.
        let replay = block_on(issue_jwt_bearer(&caps, None, None, &body)).unwrap();
        assert_eq!(replay.outcome.denial(), Some(INVALID_GRANT));
        assert_eq!(grants.client_grant_count(), 1);
    }

    #[test]
    fn jwt_bearer_defers_replay_consumption_across_dpop_nonce_challenge_and_policy_refusals() {
        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([41u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-replay").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let ext_sk = carozo_crypto::Es256SigningKey::from_scalar([42u8; 32]).unwrap();
        let (ex, ey) = ext_sk.public_key().coordinates();
        let ext_keys = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("ext-r1").unwrap()),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(ex, ey).unwrap()),
                None,
                None,
            )
            .unwrap(),
        ])
        .unwrap();

        let issuer_id = TrustedIssuerId::parse("k8s-replay").unwrap();
        let trusted = TrustedIssuer::build(TrustedIssuerSpec {
            id: issuer_id.clone(),
            issuer_url: ExternalIssuerUrl::parse("https://k8s-replay.example").unwrap(),
            key_source: ExternalKeySource::StaticKeys(ext_keys),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: vec![],
            allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
            allowed_scopes: Scope::parse("orders:read orders:write").unwrap(),
            subject_rules: vec![SubjectMatchRule::prefix("system:serviceaccount:prod:").unwrap()],
            replay_policy: ExternalReplayPolicy::RequireUniqueJti,
            max_token_age: Lifetime::from_millis(600_000),
            enabled: true,
        })
        .unwrap();

        let mut workload_a_spec = ClientSpec::service(
            ClientId::parse("workload-a").unwrap(),
            Scope::parse("orders:read").unwrap(),
            Audience::parse(&["https://orders.example.test"]).unwrap(),
            ClientAuth::FederatedJwt(FederatedWorkloadBinding::new(
                issuer_id.clone(),
                SubjectMatchRule::exact("system:serviceaccount:prod:a").unwrap(),
            )),
        );
        workload_a_spec.allowed_grants = AllowedGrants::jwt_bearer_only();
        workload_a_spec.token_binding = crate::client::TokenBindingPolicy::Dpop;
        let workload_a = Client::build(workload_a_spec).unwrap();

        let mut workload_b_spec = ClientSpec::service(
            ClientId::parse("workload-b").unwrap(),
            Scope::parse("orders:read").unwrap(),
            Audience::parse(&["https://orders.example.test"]).unwrap(),
            ClientAuth::FederatedJwt(FederatedWorkloadBinding::new(
                issuer_id,
                SubjectMatchRule::exact("system:serviceaccount:prod:b").unwrap(),
            )),
        );
        workload_b_spec.allowed_grants = AllowedGrants::jwt_bearer_only();
        let workload_b = Client::build(workload_b_spec).unwrap();

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy().with_dpop_require_nonce(true);
        let clients = FixtureClients::new(vec![workload_a, workload_b]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk);
        let active_key = ActiveSigningKey::new(server_kid, Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks);
        let trusted_issuers = FixtureTrustedIssuers::new(vec![trusted]);
        let external_keys = FixtureExternalKeys::empty();
        let quota = FixtureQuotaLimiter::new();
        let source = SequenceSource::default();
        let nonce_key = DpopNonceKey::from_bytes([0x77; 32]);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = TokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            signer: &signer,
            key: &active_key,
            federation: FederationCaps {
                keys: &key_dir,
                trusted_issuers: &trusted_issuers,
                external_keys: &external_keys,
            },
            quota: &quota,
            entropy: Entropy::new(&source),
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };

        let assertion = sign_ext_es256(
            &ext_sk,
            "ext-r1",
            Some("JWT"),
            "https://k8s-replay.example",
            "system:serviceaccount:prod:a",
            "https://issuer.example",
            Some("single-use-jti-1"),
        );

        let dpop_key = carozo_crypto::Es256SigningKey::from_scalar([0x55; 32]).unwrap();
        let dpop_without_nonce = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "dpop-jti-1",
            None,
            None,
        );

        // 1. Mismatched client_id (workload-b presenting workload-a's assertion) must not burn the replay slot.
        let wrong_client_body = format!(
            "grant_type={GRANT_TYPE_JWT_BEARER}&client_id=workload-b&assertion={assertion}"
        );
        let wrong_client_res =
            block_on(issue_jwt_bearer(&caps, None, None, &wrong_client_body)).unwrap();
        assert_eq!(wrong_client_res.outcome.denial(), Some(INVALID_GRANT));

        // 2. Refused scope (`orders:write` exceeds workload-a) must not burn the replay slot.
        let bad_scope_body = format!(
            "grant_type={GRANT_TYPE_JWT_BEARER}&client_id=workload-a&assertion={assertion}&scope=orders:write"
        );
        let bad_scope_res = block_on(issue_jwt_bearer(
            &caps,
            None,
            Some(&dpop_without_nonce),
            &bad_scope_body,
        ))
        .unwrap();
        assert_eq!(bad_scope_res.outcome.denial(), Some(INVALID_SCOPE));

        // 3. First valid request without a DPoP nonce receives UseDpopNonce and preserves the replay slot.
        let good_body = format!(
            "grant_type={GRANT_TYPE_JWT_BEARER}&client_id=workload-a&assertion={assertion}&scope=orders:read"
        );
        let challenge = block_on(issue_jwt_bearer(
            &caps,
            None,
            Some(&dpop_without_nonce),
            &good_body,
        ))
        .unwrap();
        let nonce = match challenge.outcome.granted() {
            Some(TokenOutcome::UseDpopNonce(nonce)) => nonce,
            other => panic!("expected UseDpopNonce challenge, got {other:?}"),
        };

        // 4. Retrying the same assertion with the fresh DPoP nonce succeeds.
        let dpop_with_nonce = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "dpop-jti-2",
            Some(nonce.as_str()),
            None,
        );
        let issued = block_on(issue_jwt_bearer(
            &caps,
            None,
            Some(&dpop_with_nonce),
            &good_body,
        ))
        .unwrap();
        let response = issued
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("retry with fresh DPoP nonce must succeed");
        assert_eq!(response.token_type(), "DPoP");

        // 5. Replaying that same assertion a third time with a new DPoP proof fails as replayed.
        let dpop_third = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "dpop-jti-3",
            Some(nonce.as_str()),
            None,
        );
        let replayed =
            block_on(issue_jwt_bearer(&caps, None, Some(&dpop_third), &good_body)).unwrap();
        assert_eq!(replayed.outcome.denial(), Some(INVALID_GRANT));
    }

    #[test]
    fn mtls_jwt_bearer_authenticates_with_a_single_client_lookup() {
        use crate::mtls::{
            CertThumbprint, CertTrust, GeneralPkiAttrs, PresentedClientCert, TlsClientAuthSubject,
        };

        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([71u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-mtls-jb").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let ext_sk = carozo_crypto::Es256SigningKey::from_scalar([72u8; 32]).unwrap();
        let (ex, ey) = ext_sk.public_key().coordinates();
        let ext_keys = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("ext-mtls-1").unwrap()),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(ex, ey).unwrap()),
                None,
                None,
            )
            .unwrap(),
        ])
        .unwrap();

        let issuer_id = TrustedIssuerId::parse("k8s-mtls").unwrap();
        let trusted = TrustedIssuer::build(TrustedIssuerSpec {
            id: issuer_id,
            issuer_url: ExternalIssuerUrl::parse("https://k8s-mtls.example").unwrap(),
            key_source: ExternalKeySource::StaticKeys(ext_keys),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: vec![],
            allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
            allowed_scopes: Scope::parse("orders:read").unwrap(),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(600_000),
            enabled: true,
        })
        .unwrap();

        let mut mtls_spec = ClientSpec::service(
            ClientId::parse("mtls-jb-client").unwrap(),
            Scope::parse("orders:read").unwrap(),
            Audience::parse(&["https://orders.example.test"]).unwrap(),
            ClientAuth::TlsClientAuth(TlsClientAuthSubject::san_dns("worker.internal").unwrap()),
        );
        mtls_spec.allowed_grants = AllowedGrants::jwt_bearer_only();
        let mtls_client = Client::build(mtls_spec).unwrap();

        let cert = PresentedClientCert::new(
            CertThumbprint::from_bytes([0x99; 32]),
            CertTrust::GeneralCa(
                GeneralPkiAttrs::new().with_san_dns(vec![String::from("worker.internal")]),
            ),
        );
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![mtls_client]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk);
        let active_key = ActiveSigningKey::new(server_kid, Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks);
        let trusted_issuers = FixtureTrustedIssuers::new(vec![trusted]);
        let external_keys = FixtureExternalKeys::empty();
        let quota = FixtureQuotaLimiter::new();
        let source = SequenceSource::default();
        let nonce_key = DpopNonceKey::from_bytes([0x42; 32]);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = TokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            signer: &signer,
            key: &active_key,
            federation: FederationCaps {
                keys: &key_dir,
                trusted_issuers: &trusted_issuers,
                external_keys: &external_keys,
            },
            quota: &quota,
            entropy: Entropy::new(&source),
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: Some(&cert),
        };

        let assertion = sign_ext_es256(
            &ext_sk,
            "ext-mtls-1",
            Some("JWT"),
            "https://k8s-mtls.example",
            "workload-1",
            "https://issuer.example",
            Some("mtls-jb-jti-1"),
        );
        let body = format!(
            "grant_type={GRANT_TYPE_JWT_BEARER}&client_id=mtls-jb-client&assertion={assertion}"
        );
        let res = block_on(issue_jwt_bearer(&caps, None, None, &body)).unwrap();
        assert!(res.outcome.is_granted());
        assert_eq!(
            clients.find_calls(),
            1,
            "mTLS jwt-bearer authentication must perform exactly one client lookup"
        );
    }

    #[test]
    fn two_leg_id_jag_issues_exchanges_and_blocks_replay_mismatch_and_cross_protocol_confusion() {
        use crate::audience::ResourceUri;
        use crate::authorization_details::{AuthorizationDetailType, AuthorizationDetails};
        use crate::client::{ClientIdentifier, ClientSecretHash, DelegationPolicy, IdJagTarget};
        use crate::federation::ExternalAllowedGrants;
        use crate::grant::{ActorChain, ActorClaim, ClientTokenGrant, GrantId};
        use crate::jwt::{AccessTokenClaims, VerifiedAccessToken, VerifiedIdJagAssertion};
        use crate::mfa::AuthStrength;
        use crate::port::{Creation, Grants as _};
        use crate::principal::PrincipalId;
        use crate::time::Lifetime;
        use crate::token::{TOKEN_TYPE_NA, TokenOutcome};
        use crate::token_exchange::{
            GRANT_TYPE_TOKEN_EXCHANGE, TOKEN_TYPE_ACCESS_TOKEN, TOKEN_TYPE_ID_JAG, TOKEN_TYPE_JWT,
            exchange_token,
        };
        use base64::engine::general_purpose::STANDARD;

        // --- Leg 1: Enterprise Identity Provider (IdP) ---
        let idp_issuer = Issuer::parse("https://idp.example").unwrap();
        let idp_sk = carozo_crypto::Es256SigningKey::from_scalar([0x41; 32]).unwrap();
        let (idp_x, idp_y) = idp_sk.public_key().coordinates();
        let idp_kid = KeyId::parse("idp-k1").unwrap();
        let idp_jwks =
            PublicKeySet::single(PublicKey::es256(idp_kid.clone(), idp_x, idp_y).unwrap());

        let ras_issuer = Issuer::parse("https://resource-as.example").unwrap();
        let ras_ext_url = ExternalIssuerUrl::parse("https://resource-as.example").unwrap();
        let mcp_resource = ResourceUri::parse("https://mcp.example.test/tools").unwrap();
        let ras_client_id = ClientIdentifier::parse_protocol("mcp-agent-ras").unwrap();

        let target = IdJagTarget::new(
            ras_ext_url.clone(),
            Audience::from_resource(mcp_resource.clone()),
            Some(ras_client_id.clone()),
            Scope::parse("mcp:read mcp:write").unwrap(),
            Lifetime::from_millis(120_000),
        )
        .unwrap();

        let delegation = DelegationPolicy::new(true, vec![], 3, None, None)
            .unwrap()
            .with_id_jag_targets(vec![target])
            .unwrap();

        let mut idp_client_spec = ClientSpec::service(
            ClientId::parse("agent-idp").unwrap(),
            Scope::parse("openid mcp:read mcp:write").unwrap(),
            Audience::parse(&["https://mcp.example.test/tools"]).unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"idp-secret")),
        );
        idp_client_spec.allowed_grants = AllowedGrants::token_exchange_only();
        idp_client_spec.delegation_policy = Some(delegation);
        idp_client_spec.authorization_details_types =
            vec![AuthorizationDetailType::parse("mcp_tool_call").unwrap()];
        let idp_client = Client::build(idp_client_spec).unwrap();

        let idp_clients = FixtureClients::new(vec![idp_client]);
        let idp_grants = FixtureGrants::new();
        let idp_signer = Es256Signer(idp_sk.clone());
        let idp_active = ActiveSigningKey::new(idp_kid.clone(), Algorithm::Es256);
        let idp_key_dir = FixtureKeys::published(idp_jwks);
        let empty_issuers = FixtureTrustedIssuers::empty();
        let empty_ext_keys = FixtureExternalKeys::empty();
        let quota = FixtureQuotaLimiter::new();
        let source = SequenceSource::default();
        let nonce_key = DpopNonceKey::from_bytes([0x55; 32]);
        let disabled_cimd = crate::test_support::FixtureClientMetadata::disabled();
        let policy = default_policy();

        // Mint an active local access token carrying an `act` chain + `authorization_details`.
        let alice = PrincipalId::parse("alice").unwrap();
        let sub_tid = crate::entropy::TokenId::new([0x33; 16]);
        let initial_act =
            ActorChain::new(vec![ActorClaim::new("orchestrator-1", None).unwrap()]).unwrap();
        let rar = AuthorizationDetails::parse_json(
            r#"[{"type":"mcp_tool_call","locations":["https://mcp.example.test/tools"],"actions":["read","write"]}]"#,
        )
        .unwrap();
        let sub_scope = Scope::parse("mcp:read mcp:write").unwrap();
        let sub_aud = Audience::from_resource(mcp_resource.clone());
        let sub_input = jwt::access_token_signing_input(&AccessTokenClaims {
            subject: &TokenSubject::Principal(alice.clone()),
            client_id: &ClientIdentifier::parse_protocol("agent-idp").unwrap(),
            audience: &sub_aud,
            effective_scope: &sub_scope,
            authorization_details: Some(&rar),
            auth_time: Some(Timestamp::from_millis(NOW - 10_000)),
            auth_strength: Some(AuthStrength::password_and_totp()),
            token_id: sub_tid,
            issuer: &idp_issuer,
            key: &idp_kid,
            algorithm: Algorithm::Es256,
            issued_at: Timestamp::from_millis(NOW - 5_000),
            expires_at: Timestamp::from_millis(NOW + 300_000),
            confirmation: None,
            actor_chain: Some(&initial_act),
        })
        .unwrap();
        let sub_sig = URL_SAFE_NO_PAD.encode(idp_sk.sign(sub_input.as_bytes()));
        let subject_at = format!("{sub_input}.{sub_sig}");
        let stored_sub = ClientTokenGrant::new_non_interactive(
            GrantId::new([0x22; 16]),
            ClientIdentifier::parse_protocol("agent-idp").unwrap(),
            TokenSubject::Principal(alice),
            NonInteractiveGrantKind::TokenExchange,
            GrantedPermissions::try_new(sub_scope, Some(rar)).unwrap(),
            sub_aud,
            crate::digest::TokenHash::from_token_id(&sub_tid),
            Timestamp::from_millis(NOW - 5_000),
            Timestamp::from_millis(NOW + 300_000),
        )
        .with_actor_chain(Some(initial_act));
        assert_eq!(
            block_on(idp_grants.issue_client_token(stored_sub)).unwrap(),
            Creation::Created
        );

        let idp_caps = TokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &idp_issuer,
            clients: &idp_clients,
            client_metadata: &disabled_cimd,
            grants: &idp_grants,
            replay: &idp_grants,
            signer: &idp_signer,
            key: &idp_active,
            federation: FederationCaps {
                keys: &idp_key_dir,
                trusted_issuers: &empty_issuers,
                external_keys: &empty_ext_keys,
            },
            quota: &quota,
            entropy: Entropy::new(&source),
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };
        let idp_basic = format!("Basic {}", STANDARD.encode("agent-idp:idp-secret"));

        // Unknown target is refused with invalid_target.
        let bad_target_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={subject_at}\
             &subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}\
             &requested_token_type={TOKEN_TYPE_ID_JAG}\
             &audience=https://unknown-as.example&resource=https://mcp.example.test/tools"
        );
        let bad_target = block_on(exchange_token(
            &idp_caps,
            Some(&idp_basic),
            None,
            &bad_target_body,
        ))
        .unwrap();
        assert_eq!(
            bad_target.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidTarget)
        );

        // Valid Leg 1 request issues signed `oauth-id-jag+jwt` with token_type = "N_A".
        let leg1_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={subject_at}\
             &subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}\
             &requested_token_type={TOKEN_TYPE_ID_JAG}\
             &audience=https://resource-as.example\
             &resource=https://mcp.example.test/tools\
             &scope=mcp:read"
        );
        let leg1 = block_on(exchange_token(
            &idp_caps,
            Some(&idp_basic),
            None,
            &leg1_body,
        ))
        .unwrap();
        assert!(leg1.audit.events().contains(&AuditEvent::id_jag_issued(
            &ClientIdentifier::parse_protocol("agent-idp").unwrap(),
            &ras_ext_url,
        )));
        let leg1_resp = leg1
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("Leg 1 ID-JAG issued");
        assert_eq!(leg1_resp.token_type(), TOKEN_TYPE_NA);
        assert_eq!(leg1_resp.issued_token_type(), Some(TOKEN_TYPE_ID_JAG));
        let id_jag = leg1_resp.access_token().as_str().to_owned();

        // --- Leg 2: Resource Authorization Server (Resource AS) ---
        let ras_sk = carozo_crypto::Es256SigningKey::from_scalar([0x42; 32]).unwrap();
        let (ras_x, ras_y) = ras_sk.public_key().coordinates();
        let ras_kid = KeyId::parse("ras-k1").unwrap();
        let ras_jwks =
            PublicKeySet::single(PublicKey::es256(ras_kid.clone(), ras_x, ras_y).unwrap());

        let idp_ext_keys = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(idp_kid),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(idp_x, idp_y).unwrap()),
                None,
                None,
            )
            .unwrap(),
        ])
        .unwrap();
        let trusted_idp = TrustedIssuer::build(TrustedIssuerSpec {
            id: TrustedIssuerId::parse("corp-idp").unwrap(),
            issuer_url: ExternalIssuerUrl::parse("https://idp.example").unwrap(),
            key_source: ExternalKeySource::StaticKeys(idp_ext_keys.clone()),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: vec![],
            allowed_grants: ExternalAllowedGrants::id_jag_only(),
            allowed_scopes: Scope::parse("mcp:read mcp:write").unwrap(),
            subject_rules: vec![SubjectMatchRule::exact("alice").unwrap()],
            replay_policy: ExternalReplayPolicy::RequireUniqueJti,
            max_token_age: Lifetime::from_millis(600_000),
            enabled: true,
        })
        .unwrap();

        let mut ras_client_spec = ClientSpec::service(
            ClientId::parse("mcp-agent-ras").unwrap(),
            Scope::parse("mcp:read mcp:write").unwrap(),
            Audience::parse(&["https://mcp.example.test/tools"]).unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"ras-secret")),
        );
        ras_client_spec.allowed_grants = AllowedGrants::jwt_bearer_only();
        ras_client_spec.authorization_details_types =
            vec![AuthorizationDetailType::parse("mcp_tool_call").unwrap()];
        let ras_client = Client::build(ras_client_spec).unwrap();

        let mut other_ras_spec = ClientSpec::service(
            ClientId::parse("other-agent-ras").unwrap(),
            Scope::parse("mcp:read").unwrap(),
            Audience::parse(&["https://mcp.example.test/tools"]).unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"other-secret")),
        );
        other_ras_spec.allowed_grants = AllowedGrants::jwt_bearer_only();
        let other_ras_client = Client::build(other_ras_spec).unwrap();

        let ras_clients = FixtureClients::new(vec![ras_client, other_ras_client]);
        let ras_grants = FixtureGrants::new();
        let ras_signer = Es256Signer(ras_sk);
        let ras_active = ActiveSigningKey::new(ras_kid, Algorithm::Es256);
        let ras_key_dir = FixtureKeys::published(ras_jwks.clone());
        let ras_trusted = FixtureTrustedIssuers::new(vec![trusted_idp.clone()]);
        let ras_caps = TokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &ras_issuer,
            clients: &ras_clients,
            client_metadata: &disabled_cimd,
            grants: &ras_grants,
            replay: &ras_grants,
            signer: &ras_signer,
            key: &ras_active,
            federation: FederationCaps {
                keys: &ras_key_dir,
                trusted_issuers: &ras_trusted,
                external_keys: &empty_ext_keys,
            },
            quota: &quota,
            entropy: Entropy::new(&source),
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };
        let ras_basic = format!("Basic {}", STANDARD.encode("mcp-agent-ras:ras-secret"));
        let other_basic = format!("Basic {}", STANDARD.encode("other-agent-ras:other-secret"));

        // 1. Wrong client_id (different authenticated caller) is refused without burning jti.
        let leg2_body = format!("grant_type={GRANT_TYPE_JWT_BEARER}&assertion={id_jag}");
        let mismatch = block_on(issue_jwt_bearer(
            &ras_caps,
            Some(&other_basic),
            None,
            &leg2_body,
        ))
        .unwrap();
        assert_eq!(
            mismatch.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidGrant)
        );

        // 2. Valid Leg 2 exchange issues resource-bound `at+jwt` preserving `act` & `authorization_details`.
        let leg2 = block_on(issue_jwt_bearer(
            &ras_caps,
            Some(&ras_basic),
            None,
            &leg2_body,
        ))
        .unwrap();
        assert!(
            leg2.audit
                .events()
                .iter()
                .any(|e| matches!(e, AuditEvent::IdJagExchanged { .. }))
        );
        let leg2_resp = leg2
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("Leg 2 Resource AS token issued");
        let verified_at = VerifiedAccessToken::verify(
            leg2_resp.access_token().as_str(),
            &ras_issuer,
            &ras_jwks,
            Timestamp::from_millis(NOW),
        )
        .unwrap();
        assert_eq!(verified_at.subject(), "alice");
        assert_eq!(verified_at.client_id(), &ras_client_id);
        assert_eq!(
            verified_at.audience(),
            &Audience::from_resource(mcp_resource)
        );
        assert_eq!(verified_at.scope().to_string(), "mcp:read");
        assert!(verified_at.authorization_details().is_some());
        assert_eq!(verified_at.act().map(ActorChain::depth), Some(2));

        // 3. Replaying the exact same ID-JAG fails unconditionally with invalid_grant.
        let replay = block_on(issue_jwt_bearer(
            &ras_caps,
            Some(&ras_basic),
            None,
            &leg2_body,
        ))
        .unwrap();
        assert_eq!(
            replay.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidGrant)
        );

        // 4. Cross-protocol confusion: submitting an `oauth-id-jag+jwt` to generic
        //    `token-exchange` (`subject_token_type=jwt`) fails with ForbiddenTokenType -> invalid_grant.
        assert_eq!(
            VerifiedExternalAssertion::verify(
                &id_jag,
                &trusted_idp,
                &idp_ext_keys,
                &ras_issuer,
                Timestamp::from_millis(NOW),
            ),
            Err(ExternalAssertionError::ForbiddenTokenType)
        );
        let te_confusion = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={id_jag}&subject_token_type={TOKEN_TYPE_JWT}"
        );
        let confused = block_on(exchange_token(
            &idp_caps,
            Some(&idp_basic),
            None,
            &te_confusion,
        ))
        .unwrap();
        assert_eq!(
            confused.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidGrant)
        );

        // 5. Draft-06 section 4.4.1 accepts a single-element `aud` array equal
        //    to the Resource AS issuer while still rejecting multi-element
        //    arrays and token-endpoint URLs.
        {
            let h = URL_SAFE_NO_PAD
                .encode(br#"{"alg":"ES256","typ":"oauth-id-jag+jwt","kid":"idp-k1"}"#);
            let p = URL_SAFE_NO_PAD.encode(format!(
                r#"{{"iss":"https://idp.example","sub":"alice","aud":["https://resource-as.example"],"resource":"https://mcp.example.test/tools","client_id":"mcp-agent-ras","jti":"single-arr-aud-jti","iat":{},"exp":{}}}"#,
                NOW / 1_000,
                NOW / 1_000 + 60
            ));
            let si = format!("{h}.{p}");
            let sig = URL_SAFE_NO_PAD.encode(idp_sk.sign(si.as_bytes()));
            let ok_tok = format!("{si}.{sig}");
            assert!(
                VerifiedIdJagAssertion::verify(
                    &ok_tok,
                    &trusted_idp,
                    &idp_ext_keys,
                    &ras_issuer,
                    Timestamp::from_millis(NOW),
                )
                .is_ok(),
                "1-element array aud matching issuer must verify per draft-06 section 4.4.1"
            );
        }
        for bad_aud_json in [
            r#"["https://resource-as.example","https://other.example"]"#,
            r#""https://resource-as.example/oauth2/token""#,
        ] {
            let h = URL_SAFE_NO_PAD
                .encode(br#"{"alg":"ES256","typ":"oauth-id-jag+jwt","kid":"idp-k1"}"#);
            let p = URL_SAFE_NO_PAD.encode(format!(
                r#"{{"iss":"https://idp.example","sub":"alice","aud":{bad_aud_json},"resource":"https://mcp.example.test/tools","client_id":"mcp-agent-ras","jti":"bad-aud-jti","iat":{},"exp":{}}}"#,
                NOW / 1_000,
                NOW / 1_000 + 60
            ));
            let si = format!("{h}.{p}");
            let sig = URL_SAFE_NO_PAD.encode(idp_sk.sign(si.as_bytes()));
            let bad_tok = format!("{si}.{sig}");
            assert_eq!(
                VerifiedIdJagAssertion::verify(
                    &bad_tok,
                    &trusted_idp,
                    &idp_ext_keys,
                    &ras_issuer,
                    Timestamp::from_millis(NOW),
                ),
                Err(ExternalAssertionError::AudienceMismatch)
            );
        }
    }

    #[test]
    fn disabled_trusted_issuer_fails_closed_for_id_jag_without_fetching_jwks() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        use base64::engine::general_purpose::STANDARD;

        use crate::client::ClientSecretHash;
        use crate::fault::Unavailable;
        use crate::port::ExternalKeyDirectory;
        use crate::test_support::FixtureClientMetadata;

        struct CountingExternalKeys(AtomicUsize);
        impl ExternalKeyDirectory for CountingExternalKeys {
            fn keys_for_issuer(
                &self,
                _issuer: TrustedIssuer,
                _mode: KeyFetchMode,
                _now: Timestamp,
            ) -> crate::port::PortFuture<'_, ExternalKeySet> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Err(Unavailable::new("external_key_directory")) })
            }
        }

        let idp_sk = carozo_crypto::Es256SigningKey::from_scalar([63u8; 32]).unwrap();
        let ras_sk = carozo_crypto::Es256SigningKey::from_scalar([64u8; 32]).unwrap();
        let (rx, ry) = ras_sk.public_key().coordinates();
        let ras_kid = KeyId::parse("ras-disabled-test").unwrap();
        let ras_jwks = PublicKeySet::single(PublicKey::es256(ras_kid.clone(), rx, ry).unwrap());

        let disabled_issuer_id = TrustedIssuerId::parse("disabled-enterprise-idp").unwrap();
        let disabled_issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: disabled_issuer_id.clone(),
            issuer_url: ExternalIssuerUrl::parse("https://disabled-idp.example").unwrap(),
            key_source: ExternalKeySource::JwksUri(
                crate::federation::HttpsEndpointUrl::parse("https://disabled-idp.example/jwks")
                    .unwrap(),
            ),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: vec![],
            allowed_grants: ExternalAllowedGrants::id_jag_only(),
            allowed_scopes: Scope::parse("mcp:read").unwrap(),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(300_000),
            enabled: false,
        })
        .unwrap();

        let mut ras_client_spec = ClientSpec::service(
            ClientId::parse("mcp-agent-disabled").unwrap(),
            Scope::parse("mcp:read").unwrap(),
            Audience::parse(&["https://mcp.example.test/tools"]).unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"ras-secret")),
        );
        ras_client_spec.allowed_grants = AllowedGrants::jwt_bearer_only();
        let ras_client = Client::build(ras_client_spec).unwrap();

        let header =
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"oauth-id-jag+jwt","kid":"idp-k1"}"#);
        let payload = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"iss":"https://disabled-idp.example","sub":"alice","aud":"https://resource-as.example","resource":"https://mcp.example.test/tools","client_id":"mcp-agent-disabled","scope":"mcp:read","jti":"disabled-jti-1","iat":{},"exp":{}}}"#,
            NOW / 1_000,
            NOW / 1_000 + 60
        ));
        let signing_input = format!("{header}.{payload}");
        let sig = URL_SAFE_NO_PAD.encode(idp_sk.sign(signing_input.as_bytes()));
        let id_jag = format!("{signing_input}.{sig}");

        let ras_issuer = Issuer::parse("https://resource-as.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![ras_client]);
        let client_metadata = FixtureClientMetadata::disabled();
        let grants = FixtureGrants::new();
        let signer = Es256Signer(ras_sk);
        let active_key = ActiveSigningKey::new(ras_kid, Algorithm::Es256);
        let key_dir = FixtureKeys::published(ras_jwks);
        let trusted_issuers = FixtureTrustedIssuers::new(vec![disabled_issuer]);
        let counting_keys = CountingExternalKeys(AtomicUsize::new(0));
        let quota = FixtureQuotaLimiter::new();
        let source = SequenceSource::default();
        let nonce_key = DpopNonceKey::from_bytes([0x55; 32]);

        let caps = TokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &ras_issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            signer: &signer,
            key: &active_key,
            federation: FederationCaps {
                keys: &key_dir,
                trusted_issuers: &trusted_issuers,
                external_keys: &counting_keys,
            },
            quota: &quota,
            entropy: Entropy::new(&source),
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };

        let basic = format!("Basic {}", STANDARD.encode("mcp-agent-disabled:ras-secret"));
        let body = format!("grant_type={GRANT_TYPE_JWT_BEARER}&assertion={id_jag}");
        let decision = block_on(issue_jwt_bearer(&caps, Some(&basic), None, &body)).unwrap();

        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidGrant)
        );
        assert_eq!(
            counting_keys.0.load(Ordering::SeqCst),
            0,
            "disabled trusted issuer must fail closed before fetching JWKS"
        );
        assert!(
            decision
                .audit
                .events()
                .iter()
                .any(|event| matches!(event, AuditEvent::ExternalAssertionRejected { .. })),
            "disabled trusted issuer must record ExternalAssertionRejected"
        );
    }

    #[test]
    fn federated_jwt_mismatched_issuer_refuses_before_fetching_unrelated_jwks() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        use crate::fault::Unavailable;
        use crate::federation::FederatedWorkloadBinding;
        use crate::port::ExternalKeyDirectory;
        use crate::test_support::FixtureClientMetadata;

        struct CountingExternalKeys(AtomicUsize);
        impl ExternalKeyDirectory for CountingExternalKeys {
            fn keys_for_issuer(
                &self,
                _issuer: TrustedIssuer,
                _mode: KeyFetchMode,
                _now: Timestamp,
            ) -> crate::port::PortFuture<'_, ExternalKeySet> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Err(Unavailable::new("external_key_directory")) })
            }
        }

        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([65u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-fed-iss").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let bound_issuer_id = TrustedIssuerId::parse("bound-idp").unwrap();
        let bound_issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: bound_issuer_id.clone(),
            issuer_url: ExternalIssuerUrl::parse("https://bound-idp.example").unwrap(),
            key_source: ExternalKeySource::JwksUri(
                crate::federation::HttpsEndpointUrl::parse("https://bound-idp.example/jwks")
                    .unwrap(),
            ),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: vec![],
            allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
            allowed_scopes: Scope::parse("orders:read").unwrap(),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(300_000),
            enabled: true,
        })
        .unwrap();

        let other_issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: TrustedIssuerId::parse("other-idp").unwrap(),
            issuer_url: ExternalIssuerUrl::parse("https://other-idp.example").unwrap(),
            key_source: ExternalKeySource::JwksUri(
                crate::federation::HttpsEndpointUrl::parse("https://other-idp.example/jwks")
                    .unwrap(),
            ),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: vec![],
            allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
            allowed_scopes: Scope::parse("orders:read").unwrap(),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(300_000),
            enabled: true,
        })
        .unwrap();

        let mut workload_spec = ClientSpec::service(
            ClientId::parse("fed-bound-worker").unwrap(),
            Scope::parse("orders:read").unwrap(),
            Audience::parse(&["https://orders.example.test"]).unwrap(),
            ClientAuth::FederatedJwt(FederatedWorkloadBinding::new(
                bound_issuer_id,
                SubjectMatchRule::exact("system:serviceaccount:prod:worker").unwrap(),
            )),
        );
        workload_spec.allowed_grants = AllowedGrants::jwt_bearer_only();
        let workload = Client::build(workload_spec).unwrap();

        let other_sk = carozo_crypto::Es256SigningKey::from_scalar([66u8; 32]).unwrap();
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT","kid":"other-k1"}"#);
        let payload = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"iss":"https://other-idp.example","sub":"system:serviceaccount:prod:worker","aud":"https://issuer.example","iat":{},"exp":{}}}"#,
            NOW / 1_000,
            NOW / 1_000 + 60
        ));
        let signing_input = format!("{header}.{payload}");
        let sig = URL_SAFE_NO_PAD.encode(other_sk.sign(signing_input.as_bytes()));
        let wrong_issuer_assertion = format!("{signing_input}.{sig}");

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![workload]);
        let client_metadata = FixtureClientMetadata::disabled();
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk);
        let active_key = ActiveSigningKey::new(server_kid, Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks);
        let trusted_issuers = FixtureTrustedIssuers::new(vec![bound_issuer, other_issuer]);
        let counting_keys = CountingExternalKeys(AtomicUsize::new(0));
        let quota = FixtureQuotaLimiter::new();
        let source = SequenceSource::default();
        let nonce_key = DpopNonceKey::from_bytes([0x55; 32]);

        let caps = TokenCaps {
            now: Timestamp::from_millis(NOW),
            policy: &policy,
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            grants: &grants,
            replay: &grants,
            signer: &signer,
            key: &active_key,
            federation: FederationCaps {
                keys: &key_dir,
                trusted_issuers: &trusted_issuers,
                external_keys: &counting_keys,
            },
            quota: &quota,
            entropy: Entropy::new(&source),
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };

        let body = format!(
            "grant_type={GRANT_TYPE_JWT_BEARER}&client_id=fed-bound-worker&assertion={wrong_issuer_assertion}"
        );
        let decision = block_on(issue_jwt_bearer(&caps, None, None, &body)).unwrap();

        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidGrant)
        );
        assert_eq!(
            counting_keys.0.load(Ordering::SeqCst),
            0,
            "mismatched issuer for FederatedJwt client must not invoke ExternalKeyDirectory"
        );
    }
}
