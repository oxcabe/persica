//! RFC 8693 OAuth 2.0 Token Exchange for strictly delegation-only workload
//! chains.
//!
//! Authenticated workloads exchange a verified local access token, local ID
//! token, or external federated JWT (`subject_token`) — optionally paired with
//! an `actor_token` — for a narrowed, short-lived RFC 9068 `at+jwt` access
//! token carrying an RFC 8693 section 4.1 nested `act` delegation claim.
//!
//! # Security invariant
//!
//! Impersonation is unrepresentable: every exchanged access token carries a
//! non-empty [`ActorChain`] bounded by `min(delegation_policy.max_actor_depth,
//! 4)`. Local `access_token` inputs must be cryptographically valid AND active
//! in [`crate::Grants`] so revoked tokens cannot be exchanged. Scope is
//! strictly intersected and never includes `openid`, target audience is
//! narrowed against the delegation policy, token lifetime never exceeds the
//! remaining lifetime of any input token, and refresh tokens are never issued.

use crate::audience::{Audience, ResourceUri};
use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::authorization_details::{
    AUTHORIZATION_DETAILS_FIELD, AuthorizationDetails, GrantedPermissions,
};
use crate::caps::TokenCaps;
use crate::client::{Client, ClientAuth, ClientId, DelegationPolicy};
use crate::client_auth::{
    self, AuthPolicy, CLIENT_ASSERTION_FIELD, CLIENT_ASSERTION_TYPE_FIELD, CLIENT_SECRET_FIELD,
    ClientAuthOutcome,
};
use crate::digest::TokenHash;
use crate::dpop::{
    AsDpopOutcome, DpopHttpMethod, DpopVerificationContext, verify_and_consume_as_proof,
};
use crate::fault::Fault;
use crate::federation::{ExternalIssuerUrl, TrustedIssuerId};
use crate::grant::{
    ActorChain, ActorClaim, NonInteractiveGrantKind, TokenKind, TokenLookup, TokenSubject,
};
use crate::issuer::Endpoint;
use crate::jwt::{self, IdJagClaims, VerifiedAccessToken, VerifiedIdToken};
use crate::jwt_bearer::{
    ExternalAssertionCheck, ExternalAssertionGrant, PendingExternalReplay,
    commit_external_assertion_replay, verify_external_assertion,
};
use crate::key::JwkThumbprint;
use crate::mtls::ConfirmationClaim;
use crate::outcome::{ErrorCode, ProtocolError};
use crate::scope::Scope;
use crate::signature::SigningInput;
use crate::time::{Lifetime, Timestamp};
use crate::token::{
    AUDIENCE_FIELD, AccessToken, CLIENT_ID_FIELD, GRANT_TYPE_FIELD, NonInteractiveIssuance,
    RESOURCE_FIELD, SCOPE_FIELD, SenderBindingOutcome, TokenOutcome, TokenResponse, TokenType,
    check_client_quota, issue_non_interactive_token, resolve_sender_binding,
};
use crate::wire::{Form, WireError};

/// The RFC 8693 section 2.1 grant type URI for OAuth 2.0 Token Exchange.
pub const GRANT_TYPE_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// The form field that carries the subject security token (RFC 8693 section
/// 2.1).
pub const SUBJECT_TOKEN_FIELD: &str = "subject_token";

/// The form field that carries the subject token type URI (RFC 8693 section
/// 2.1).
pub const SUBJECT_TOKEN_TYPE_FIELD: &str = "subject_token_type";

/// The optional form field that carries the actor security token (RFC 8693
/// section 2.1).
pub const ACTOR_TOKEN_FIELD: &str = "actor_token";

/// The optional form field that carries the actor token type URI (RFC 8693
/// section 2.1).
pub const ACTOR_TOKEN_TYPE_FIELD: &str = "actor_token_type";

/// The optional form field that names the requested output token type URI
/// (RFC 8693 section 2.1).
pub const REQUESTED_TOKEN_TYPE_FIELD: &str = "requested_token_type";

/// RFC 8693 section 3 token type URI for an OAuth 2.0 access token.
pub const TOKEN_TYPE_ACCESS_TOKEN: &str = "urn:ietf:params:oauth:token-type:access_token";

/// RFC 8693 section 3 token type URI for an OpenID Connect ID token.
pub const TOKEN_TYPE_ID_TOKEN: &str = "urn:ietf:params:oauth:token-type:id_token";

/// RFC 8693 section 3 token type URI for a general JSON Web Token.
pub const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";

/// Identity Assertion Authorization Grant (ID-JAG) token type URI requested in
/// Leg 1 RFC 8693 token exchange (`requested_token_type` and
/// `issued_token_type`).
pub const TOKEN_TYPE_ID_JAG: &str = "urn:ietf:params:oauth:token-type:id-jag";

/// Denial for malformed, missing, or unsupported request parameters.
const INVALID_REQUEST: ProtocolError = ProtocolError::new(ErrorCode::InvalidRequest);

/// Denial for failed client authentication or unusable clients.
const INVALID_CLIENT: ProtocolError = ProtocolError::new(ErrorCode::InvalidClient);

/// Denial for clients lacking `token-exchange` grant or delegation policy.
const UNAUTHORIZED_CLIENT: ProtocolError = ProtocolError::new(ErrorCode::UnauthorizedClient);

/// Denial for another grant type submitted directly to [`exchange_token`].
const UNSUPPORTED_GRANT_TYPE: ProtocolError = ProtocolError::new(ErrorCode::UnsupportedGrantType);

/// Denial for rejected, revoked, expired, or overly deep delegation tokens.
const INVALID_GRANT: ProtocolError = ProtocolError::new(ErrorCode::InvalidGrant);

/// Denial for malformed, `openid`, or escalated scopes.
const INVALID_SCOPE: ProtocolError = ProtocolError::new(ErrorCode::InvalidScope);

/// Denial for malformed or disallowed RFC 8707 `resource` or RFC 8693
/// `audience` targets.
const INVALID_TARGET: ProtocolError = ProtocolError::new(ErrorCode::InvalidTarget);

/// Denial for malformed, disallowed, or broadened RFC 9396
/// `authorization_details`.
const INVALID_AUTHORIZATION_DETAILS: ProtocolError =
    ProtocolError::new(ErrorCode::InvalidAuthorizationDetails);

/// Denial for missing, malformed, replayed, or mismatched DPoP proofs.
const INVALID_DPOP_PROOF: ProtocolError = ProtocolError::new(ErrorCode::InvalidDpopProof);

/// Supported RFC 8693 input token types for `subject_token_type` and
/// `actor_token_type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InputTokenType {
    /// First-party OAuth 2.0 access token.
    AccessToken,
    /// Local or external OpenID Connect ID token.
    IdToken,
    /// External general JSON Web Token.
    Jwt,
}

impl InputTokenType {
    /// Parses a wire token type URI into a closed [`InputTokenType`].
    fn parse(value: &str) -> Option<InputTokenType> {
        match value {
            TOKEN_TYPE_ACCESS_TOKEN => Some(InputTokenType::AccessToken),
            TOKEN_TYPE_ID_TOKEN => Some(InputTokenType::IdToken),
            TOKEN_TYPE_JWT => Some(InputTokenType::Jwt),
            _ => None,
        }
    }
}

/// Validated pair of a compact input token and its parsed RFC 8693 token type.
#[derive(Clone, Copy, Debug)]
struct TypedTokenInput<'a> {
    compact: &'a str,
    kind: InputTokenType,
}

/// Verified input subject token metadata.
struct VerifiedSubjectInput {
    subject: TokenSubject,
    expires_at: Timestamp,
    scope_ceiling: Option<Scope>,
    authorization_details: Option<AuthorizationDetails>,
    existing_act: Option<ActorChain>,
    required_dpop_jkt: Option<JwkThumbprint>,
    pending_replay: Option<(PendingExternalReplay, TrustedIssuerId)>,
}

/// Verified input actor token metadata.
struct VerifiedActorInput {
    actor: ActorClaim,
    expires_at: Timestamp,
    required_dpop_jkt: Option<JwkThumbprint>,
    pending_replay: Option<(PendingExternalReplay, TrustedIssuerId)>,
    authenticated_client: bool,
}

/// Constructs the calling workload's infallible [`ActorClaim`] when no
/// `actor_token` is presented, preferring an unexpired verified SPIFFE ID on
/// the presented mutual TLS certificate over the calling client identifier.
fn caller_actor_claim(caps: &TokenCaps<'_>, client: &Client) -> ActorClaim {
    match caps
        .presented_cert
        .filter(|cert| !cert.is_expired_at(caps.now))
        .and_then(|cert| cert.verified_spiffe_id())
    {
        Some(spiffe) => ActorClaim::for_spiffe(spiffe, Some(client.id().clone())),
        None => ActorClaim::for_client(client.id().clone()),
    }
}

/// Processes one RFC 8693 token-exchange request.
///
/// # Security invariant
///
/// Enforces confidential or secretless [`ClientAuth::FederatedJwt`] caller
/// authentication, requires an explicit [`crate::DelegationPolicy`], verifies
/// local tokens against both signing keys and live [`crate::Grants`] state,
/// verifies external tokens against [`crate::TrustedIssuers`] and
/// [`crate::ExternalKeyDirectory`], appends the acting workload to a bounded
/// delegation [`ActorChain`], narrows scope and audience, clamps expiry to
/// `min(now + effective_ttl, input_exp)`, and stores the grant as
/// [`crate::GrantKind::TokenExchange`]. The function never issues a refresh
/// token or identifier token.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] when any required storage, key directory,
/// quota, entropy, or signing capability cannot be reached, and
/// [`Fault::Invariant`] when arithmetic or digest invariants fail.
pub async fn exchange_token(
    caps: &TokenCaps<'_>,
    auth_header: Option<&str>,
    dpop_header: Option<&str>,
    body: &str,
) -> Result<Decision<TokenOutcome>, Fault> {
    let form = match Form::parse_with_multi(body, &[RESOURCE_FIELD, AUDIENCE_FIELD]) {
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
    if grant_type != GRANT_TYPE_TOKEN_EXCHANGE {
        return Ok(Decision::denied(UNSUPPORTED_GRANT_TYPE, audit));
    }

    exchange_for_request(caps, auth_header, dpop_header, &form, audit).await
}

/// Executes RFC 8693 token exchange for an already-parsed token endpoint form.
pub(crate) async fn exchange_for_request(
    caps: &TokenCaps<'_>,
    auth_header: Option<&str>,
    dpop_header: Option<&str>,
    form: &Form<'_>,
    mut audit: AuditTrail,
) -> Result<Decision<TokenOutcome>, Fault> {
    let Some(raw_subject_token) = form.value(SUBJECT_TOKEN_FIELD) else {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };
    let Some(subject_kind) = form
        .value(SUBJECT_TOKEN_TYPE_FIELD)
        .and_then(InputTokenType::parse)
    else {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };
    let subject_token = TypedTokenInput {
        compact: raw_subject_token,
        kind: subject_kind,
    };

    let requested_token_type = form.value(REQUESTED_TOKEN_TYPE_FIELD);
    if let Some(requested_type) = requested_token_type
        && requested_type != TOKEN_TYPE_ACCESS_TOKEN
        && requested_type != TOKEN_TYPE_ID_JAG
    {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    }

    let actor_token = match (
        form.value(ACTOR_TOKEN_FIELD),
        form.value(ACTOR_TOKEN_TYPE_FIELD),
    ) {
        (None, None) => None,
        (Some(compact), Some(raw_type)) => {
            let Some(kind) = InputTokenType::parse(raw_type) else {
                return Ok(Decision::denied(INVALID_REQUEST, audit));
            };
            Some(TypedTokenInput { compact, kind })
        }
        (None, Some(_)) | (Some(_), None) => {
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        }
    };

    let core_caps = caps.core_caps();
    let has_explicit_auth = auth_header.is_some()
        || form.value(CLIENT_SECRET_FIELD).is_some()
        || form.value(CLIENT_ASSERTION_FIELD).is_some()
        || form.value(CLIENT_ASSERTION_TYPE_FIELD).is_some();

    let mut preverified_actor: Option<VerifiedActorInput> = None;
    let client = if has_explicit_auth {
        let auth_caps = core_caps.client_auth_caps();
        match client_auth::authenticate(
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
        }
    } else {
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
            // A secretless workload proves its own identity via an external
            // `actor_token` bound to its registered issuer and subject rule
            // before usability checks or quota consumption.
            let Some(actor_tok) = actor_token else {
                audit.push(AuditEvent::client_auth_failed());
                return Ok(Decision::denied(INVALID_CLIENT, audit));
            };
            if actor_tok.kind == InputTokenType::AccessToken {
                audit.push(AuditEvent::client_auth_failed());
                return Ok(Decision::denied(INVALID_CLIENT, audit));
            }
            let Some(check) = verify_external_assertion(
                caps,
                actor_tok.compact,
                ExternalAssertionGrant::TokenExchange,
                Some(binding.issuer_id()),
                &mut audit,
            )
            .await?
            else {
                return Ok(Decision::denied(INVALID_CLIENT, audit));
            };
            if !binding.matches(check.issuer.id(), check.verified.subject().as_str()) {
                audit.push(AuditEvent::external_assertion_rejected(Some(
                    check.issuer.id(),
                )));
                return Ok(Decision::denied(INVALID_CLIENT, audit));
            }
            if !client_auth::ensure_client_usable(&registered, caps.now, &mut audit) {
                return Ok(Decision::denied(INVALID_CLIENT, audit));
            }
            preverified_actor = Some(VerifiedActorInput {
                actor: ActorClaim::for_federated(
                    check.verified.subject(),
                    Some(registered.id().clone()),
                ),
                expires_at: check.verified.expires_at(),
                required_dpop_jkt: None,
                pending_replay: check
                    .pending_replay
                    .map(|pending| (pending, check.issuer.id().clone())),
                authenticated_client: true,
            });
            registered
        } else {
            match client_auth::authenticate_loaded(
                registered,
                caps.now,
                caps.presented_cert,
                AuthPolicy::ConfidentialOnly,
                &mut audit,
            ) {
                ClientAuthOutcome::Authenticated(client) => *client,
                ClientAuthOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
            }
        }
    };

    if !client.allowed_grants().has_token_exchange() {
        return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
    }
    let Some(delegation) = client.delegation_policy() else {
        return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
    };

    if let Some(retry_after) = check_client_quota(&core_caps, &client, &mut audit).await? {
        return Ok(Decision::granted(
            TokenOutcome::RateLimited { retry_after },
            audit,
        ));
    }

    if requested_token_type == Some(TOKEN_TYPE_ID_JAG) {
        return exchange_for_id_jag(
            caps,
            &client,
            delegation,
            form,
            dpop_header,
            subject_token,
            actor_token,
            preverified_actor,
            audit,
        )
        .await;
    }

    // 1. Verify subject_token according to subject_token_type and delegation policy.
    let Some(subject_input) =
        verify_subject_token(caps, &client, delegation, subject_token, &mut audit).await?
    else {
        return Ok(Decision::denied(INVALID_GRANT, audit));
    };

    // 2. Verify optional actor_token (if not already verified for FederatedJwt)
    //    and construct the strictly delegation-only ActorChain.
    let actor_input = if let Some(verified) = preverified_actor {
        Some(verified)
    } else if let Some(actor_tok) = actor_token {
        let Some(verified) =
            verify_actor_token(caps, &client, delegation, actor_tok, &mut audit).await?
        else {
            return Ok(Decision::denied(INVALID_GRANT, audit));
        };
        Some(verified)
    } else {
        None
    };

    let (
        outer_actor,
        min_input_exp,
        actor_required_dpop_jkt,
        pending_actor_replay,
        actor_authenticated_client,
    ) = match actor_input {
        Some(actor) => {
            let min_exp = if actor.expires_at.as_millis() < subject_input.expires_at.as_millis() {
                actor.expires_at
            } else {
                subject_input.expires_at
            };
            (
                actor.actor,
                min_exp,
                actor.required_dpop_jkt,
                actor.pending_replay,
                actor.authenticated_client,
            )
        }
        None => (
            caller_actor_claim(caps, &client),
            subject_input.expires_at,
            None,
            None,
            false,
        ),
    };

    let actor_chain = match subject_input.existing_act {
        Some(existing) => match existing.prepend(outer_actor, delegation.max_actor_depth()) {
            Ok(chain) => chain,
            Err(_) => return Ok(Decision::denied(INVALID_GRANT, audit)),
        },
        None => ActorChain::single(outer_actor),
    };

    // 3. Validate target audiences (RFC 8707 `resource` + RFC 8693 `audience`).
    let allowed_target_ceiling = delegation
        .allowed_target_audiences()
        .unwrap_or_else(|| client.audience());
    let effective_audience = match parse_exchange_targets(form, allowed_target_ceiling) {
        Ok(audience) => audience,
        Err(error) => return Ok(Decision::denied(error, audit)),
    };

    // 3b. Validate optional RFC 9396 `authorization_details` downscoping.
    let requested_authorization_details = match form.value(AUTHORIZATION_DETAILS_FIELD) {
        None => None,
        Some(raw_details) => match AuthorizationDetails::parse_json(raw_details) {
            Ok(details) => Some(details),
            Err(_) => {
                audit.push(AuditEvent::authorization_details_refused(client.id()));
                return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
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
                return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
            }
            if subject_token.kind == InputTokenType::AccessToken {
                let Some(ref granted) = subject_input.authorization_details else {
                    audit.push(AuditEvent::authorization_details_refused(client.id()));
                    return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
                };
                if !requested.is_subset_of(granted) {
                    audit.push(AuditEvent::authorization_details_refused(client.id()));
                    return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
                }
            }
            Some(requested)
        }
        None => subject_input.authorization_details.filter(|details| {
            details
                .validate_for_client(client.authorization_details_types(), &effective_audience)
                .is_ok()
        }),
    };

    // 4. Intersect scopes across client, input subject token, and requested
    //    scope, strictly excluding `openid`.
    let mut scope_ceiling = client.scopes().without("openid");
    if let Some(subject_scope) = subject_input.scope_ceiling {
        scope_ceiling = scope_ceiling.intersection(&subject_scope);
    }
    let effective_scope = match form.value(SCOPE_FIELD) {
        None => scope_ceiling,
        Some(raw_scope) => {
            let Ok(requested) = Scope::parse(raw_scope) else {
                audit.push(AuditEvent::scope_refused(&client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            };
            if requested.contains("openid") || !requested.is_subset_of(&scope_ceiling) {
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

    // 5. Evaluate mutually exclusive sender confirmation (DPoP or mTLS) and
    //    verify proof of possession for any DPoP-bound local input tokens.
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

    let presented_dpop_jkt = confirmation.as_ref().and_then(ConfirmationClaim::dpop_jkt);
    if let Some(ref bound_jkt) = subject_input.required_dpop_jkt
        && presented_dpop_jkt != Some(bound_jkt)
    {
        audit.push(AuditEvent::dpop_proof_rejected());
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }
    if let Some(ref bound_jkt) = actor_required_dpop_jkt
        && presented_dpop_jkt != Some(bound_jkt)
    {
        audit.push(AuditEvent::dpop_proof_rejected());
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }

    // 6. Clamp output expiry to `min(now + effective_ttl, min_input_exp)`.
    let mut policy_ttl = caps.policy.access_token_lifetime_for(&client);
    if let Some(del_max) = delegation.max_token_lifetime()
        && del_max.as_millis() < policy_ttl.as_millis()
    {
        policy_ttl = del_max;
    }
    let policy_exp = caps.now.checked_add(policy_ttl).ok_or(Fault::invariant(
        "the access token expiry leaves the representable range",
    ))?;
    let expires_at = if policy_exp.as_millis() <= min_input_exp.as_millis() {
        policy_exp
    } else {
        min_input_exp
    };
    let remaining_ms = expires_at.as_millis().saturating_sub(caps.now.as_millis());
    if remaining_ms < 1_000 {
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }
    let effective_lifetime = Lifetime::from_millis(
        u64::try_from(remaining_ms)
            .map_err(|_| Fault::invariant("positive remaining token lifetime did not fit u64"))?,
    );

    // 7. Commit deferred external assertion replay slots only after client
    //    auth, delegation policy, actor depth, target audience, scope, sender
    //    binding (including DPoP nonce checks), and lifetime clamping all pass.
    if let Some((pending, issuer_id)) = pending_actor_replay
        && !commit_external_assertion_replay(caps, Some(pending), &issuer_id, &mut audit).await?
    {
        let denial = if actor_authenticated_client {
            INVALID_CLIENT
        } else {
            INVALID_GRANT
        };
        return Ok(Decision::denied(denial, audit));
    }
    if actor_authenticated_client {
        audit.push(AuditEvent::client_authenticated(&client));
    }
    if let Some((pending, issuer_id)) = subject_input.pending_replay
        && !commit_external_assertion_replay(caps, Some(pending), &issuer_id, &mut audit).await?
    {
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }

    let actor_depth = actor_chain.depth();

    issue_non_interactive_token(
        &core_caps,
        NonInteractiveIssuance {
            client: &client,
            subject: subject_input.subject,
            grant_kind: NonInteractiveGrantKind::TokenExchange,
            permissions,
            audience: effective_audience,
            lifetime: effective_lifetime,
            expires_at,
            confirmation,
            dpop_nonce,
            actor_chain: Some(actor_chain),
            issued_token_type: Some(TOKEN_TYPE_ACCESS_TOKEN),
        },
        audit,
        |grant_id| AuditEvent::token_exchanged(grant_id, client.id(), actor_depth),
    )
    .await
}

/// Executes Leg 1 Identity Provider issuance of a signed
/// `oauth-id-jag+jwt` assertion (`requested_token_type = TOKEN_TYPE_ID_JAG`).
///
/// # Security invariant
///
/// Accepts only local `id_token` or active local `access_token` subject
/// tokens when `delegation.allow_local_subject_tokens()` is enabled, requires
/// an exact `(audience, resource)` match in `delegation.id_jag_targets()`,
/// intersects scopes without `openid`, clamps expiry to
/// `min(now + target.max_lifetime(), min_input_exp)`, preserves optional
/// `act` delegation chains within `delegation.max_actor_depth()`, signs with
/// `typ = "oauth-id-jag+jwt"` and a freshly minted `jti`, and returns
/// `token_type = "N_A"` with `issued_token_type = TOKEN_TYPE_ID_JAG`.
#[allow(clippy::too_many_arguments)]
async fn exchange_for_id_jag(
    caps: &TokenCaps<'_>,
    client: &Client,
    delegation: &DelegationPolicy,
    form: &Form<'_>,
    dpop_header: Option<&str>,
    subject_token: TypedTokenInput<'_>,
    actor_token: Option<TypedTokenInput<'_>>,
    preverified_actor: Option<VerifiedActorInput>,
    mut audit: AuditTrail,
) -> Result<Decision<TokenOutcome>, Fault> {
    if !delegation.allow_local_subject_tokens() {
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }

    // 1. Validate single `audience` (target Resource AS issuer URL) and single
    //    `resource` (target protected resource URI) against `id_jag_targets`.
    let audiences = form.values(AUDIENCE_FIELD);
    let resources = form.values(RESOURCE_FIELD);
    if audiences.len() != 1 || resources.len() != 1 {
        return Ok(Decision::denied(INVALID_TARGET, audit));
    }
    let Ok(target_issuer) = ExternalIssuerUrl::parse(audiences[0]) else {
        return Ok(Decision::denied(INVALID_TARGET, audit));
    };
    let Ok(target_resource) = ResourceUri::parse(resources[0]) else {
        return Ok(Decision::denied(INVALID_TARGET, audit));
    };
    let Some(target) = delegation.find_id_jag_target(&target_issuer, &target_resource) else {
        return Ok(Decision::denied(INVALID_TARGET, audit));
    };

    // 2. Verify local `id_token` or active local `access_token` subject token
    //    bound to the authenticated calling client.
    let subject_input = match subject_token.kind {
        InputTokenType::AccessToken => {
            let Some(verified) = verify_local_access_token(
                caps,
                subject_token.compact,
                LocalAccessTokenBinding::CallerOnly(client.id()),
            )
            .await?
            else {
                return Ok(Decision::denied(INVALID_GRANT, audit));
            };
            verified
        }
        InputTokenType::IdToken => {
            let keys = caps
                .federation
                .keys
                .keys()
                .await
                .map_err(|_| Fault::unavailable("key_directory"))?;
            let Ok(verified) = VerifiedIdToken::verify(
                subject_token.compact,
                caps.issuer,
                client.id(),
                &keys,
                caps.now,
                None,
                None,
            ) else {
                return Ok(Decision::denied(INVALID_GRANT, audit));
            };
            VerifiedSubjectInput {
                subject: TokenSubject::Principal(verified.subject().clone()),
                expires_at: verified.expires_at(),
                scope_ceiling: None,
                authorization_details: None,
                existing_act: None,
                required_dpop_jkt: None,
                pending_replay: None,
            }
        }
        InputTokenType::Jwt => return Ok(Decision::denied(INVALID_GRANT, audit)),
    };

    // 3. Verify optional `actor_token` and preserve/extend any `act` chain.
    let actor_input = if let Some(verified) = preverified_actor {
        Some(verified)
    } else if let Some(actor_tok) = actor_token {
        let Some(verified) =
            verify_actor_token(caps, client, delegation, actor_tok, &mut audit).await?
        else {
            return Ok(Decision::denied(INVALID_GRANT, audit));
        };
        Some(verified)
    } else {
        None
    };

    let (
        min_input_exp,
        actor_required_dpop_jkt,
        pending_actor_replay,
        actor_authenticated_client,
        actor_chain,
    ) = match actor_input {
        Some(actor) => {
            let min_exp = if actor.expires_at.as_millis() < subject_input.expires_at.as_millis() {
                actor.expires_at
            } else {
                subject_input.expires_at
            };
            let chain = match subject_input.existing_act {
                Some(existing) => match existing.prepend(actor.actor, delegation.max_actor_depth())
                {
                    Ok(chain) => chain,
                    Err(_) => return Ok(Decision::denied(INVALID_GRANT, audit)),
                },
                None => ActorChain::single(actor.actor),
            };
            (
                min_exp,
                actor.required_dpop_jkt,
                actor.pending_replay,
                actor.authenticated_client,
                Some(chain),
            )
        }
        None => {
            let chain = match subject_input.existing_act {
                Some(existing) => {
                    let outer = caller_actor_claim(caps, client);
                    match existing.prepend(outer, delegation.max_actor_depth()) {
                        Ok(chain) => Some(chain),
                        Err(_) => return Ok(Decision::denied(INVALID_GRANT, audit)),
                    }
                }
                None => None,
            };
            (subject_input.expires_at, None, None, false, chain)
        }
    };

    // 4. Validate optional RFC 9396 `authorization_details` against the client
    //    allowlist, target resource, and subject token ceiling.
    let target_audience = Audience::from_resource(target_resource.clone());
    let requested_authorization_details = match form.value(AUTHORIZATION_DETAILS_FIELD) {
        None => None,
        Some(raw_details) => match AuthorizationDetails::parse_json(raw_details) {
            Ok(details) => Some(details),
            Err(_) => {
                audit.push(AuditEvent::authorization_details_refused(client.id()));
                return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
            }
        },
    };
    let effective_authorization_details = match requested_authorization_details {
        Some(requested) => {
            if requested
                .validate_for_client(client.authorization_details_types(), &target_audience)
                .is_err()
            {
                audit.push(AuditEvent::authorization_details_refused(client.id()));
                return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
            }
            if subject_token.kind == InputTokenType::AccessToken {
                let Some(ref granted) = subject_input.authorization_details else {
                    audit.push(AuditEvent::authorization_details_refused(client.id()));
                    return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
                };
                if !requested.is_subset_of(granted) {
                    audit.push(AuditEvent::authorization_details_refused(client.id()));
                    return Ok(Decision::denied(INVALID_AUTHORIZATION_DETAILS, audit));
                }
            }
            Some(requested)
        }
        None => subject_input.authorization_details.filter(|details| {
            details
                .validate_for_client(client.authorization_details_types(), &target_audience)
                .is_ok()
        }),
    };

    // 5. Intersect scopes across client, ID-JAG target, optional subject token,
    //    and requested scope, strictly excluding `openid`.
    let mut scope_ceiling = client
        .scopes()
        .intersection(target.allowed_scopes())
        .without("openid");
    if let Some(subject_scope) = subject_input.scope_ceiling {
        scope_ceiling = scope_ceiling.intersection(&subject_scope);
    }
    let effective_scope = match form.value(SCOPE_FIELD) {
        None => {
            if scope_ceiling.is_empty() && effective_authorization_details.is_none() {
                audit.push(AuditEvent::scope_refused(client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            }
            scope_ceiling
        }
        Some(raw_scope) => {
            let Ok(requested) = Scope::parse(raw_scope) else {
                audit.push(AuditEvent::scope_refused(client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            };
            if requested.contains("openid") || !requested.is_subset_of(&scope_ceiling) {
                audit.push(AuditEvent::scope_refused(client));
                return Ok(Decision::denied(INVALID_SCOPE, audit));
            }
            requested
        }
    };

    // 6. Verify proof of possession for any DPoP-bound local input tokens (or
    //    any caller-presented DPoP header) before committing replay slots.
    if subject_input.required_dpop_jkt.is_some()
        || actor_required_dpop_jkt.is_some()
        || dpop_header.is_some()
    {
        let dpop_ctx = DpopVerificationContext::from_policy(
            caps.issuer,
            caps.policy,
            caps.dpop_nonce_key,
            caps.now,
        );
        let presented_dpop_jkt = match verify_and_consume_as_proof(
            dpop_header,
            DpopHttpMethod::Post,
            caps.effective_dpop_origin(),
            Endpoint::Token,
            &dpop_ctx,
            caps.replay,
            &mut audit,
        )
        .await?
        {
            AsDpopOutcome::Absent => None,
            AsDpopOutcome::Accepted { jkt, .. } => Some(jkt),
            AsDpopOutcome::UseDpopNonce(fresh_nonce) => {
                return Ok(Decision::granted(
                    TokenOutcome::UseDpopNonce(fresh_nonce),
                    audit,
                ));
            }
            AsDpopOutcome::InvalidProof => {
                return Ok(Decision::denied(INVALID_DPOP_PROOF, audit));
            }
        };
        if let Some(ref bound_jkt) = subject_input.required_dpop_jkt
            && presented_dpop_jkt.as_ref() != Some(bound_jkt)
        {
            audit.push(AuditEvent::dpop_proof_rejected());
            return Ok(Decision::denied(INVALID_GRANT, audit));
        }
        if let Some(ref bound_jkt) = actor_required_dpop_jkt
            && presented_dpop_jkt.as_ref() != Some(bound_jkt)
        {
            audit.push(AuditEvent::dpop_proof_rejected());
            return Ok(Decision::denied(INVALID_GRANT, audit));
        }
    }

    // 7. Clamp ID-JAG expiry to `min(now + target.max_lifetime(), min_input_exp)`.
    let target_exp = caps
        .now
        .checked_add(target.max_lifetime())
        .ok_or(Fault::invariant(
            "the ID-JAG expiry leaves the representable range",
        ))?;
    let expires_at = if target_exp.as_millis() <= min_input_exp.as_millis() {
        target_exp
    } else {
        min_input_exp
    };
    let remaining_ms = expires_at.as_millis().saturating_sub(caps.now.as_millis());
    if remaining_ms < 1_000 {
        return Ok(Decision::denied(INVALID_GRANT, audit));
    }
    let effective_lifetime = Lifetime::from_millis(
        u64::try_from(remaining_ms)
            .map_err(|_| Fault::invariant("positive remaining ID-JAG lifetime did not fit u64"))?,
    );

    // 7. Commit deferred external actor replay slot after all policy checks pass.
    if let Some((pending, issuer_id)) = pending_actor_replay
        && !commit_external_assertion_replay(caps, Some(pending), &issuer_id, &mut audit).await?
    {
        let denial = if actor_authenticated_client {
            INVALID_CLIENT
        } else {
            INVALID_GRANT
        };
        return Ok(Decision::denied(denial, audit));
    }
    if actor_authenticated_client {
        audit.push(AuditEvent::client_authenticated(client));
    }

    // 8. Mint fresh single-use `jti` and sign `oauth-id-jag+jwt`.
    let token_id = caps.entropy.token_id().map_err(Fault::Unavailable)?;
    let target_client_id = target.target_client_id().unwrap_or_else(|| client.id());
    let input = jwt::id_jag_signing_input(&IdJagClaims {
        issuer: caps.issuer,
        subject: &subject_input.subject,
        target_issuer: &target_issuer,
        resource: &target_resource,
        client_id: target_client_id,
        effective_scope: &effective_scope,
        authorization_details: effective_authorization_details.as_ref(),
        token_id,
        key: caps.key.key_id(),
        algorithm: caps.key.algorithm(),
        issued_at: caps.now,
        expires_at,
        actor_chain: actor_chain.as_ref(),
    })?;
    let signature = caps
        .signer
        .sign(caps.key.key_id().clone(), SigningInput::new(input.clone()))
        .await
        .map_err(|_| Fault::unavailable("signer"))?;
    let compact = format!("{input}.{}", signature.to_base64url());

    audit.push(AuditEvent::id_jag_issued(client.id(), &target_issuer));
    let response = TokenResponse::new(
        AccessToken::new(compact),
        effective_lifetime,
        Some(effective_scope),
        None,
    )
    .with_token_type(TokenType::Na)
    .with_issued_token_type(TOKEN_TYPE_ID_JAG)
    .with_authorization_details(effective_authorization_details);

    Ok(Decision::granted(TokenOutcome::Issued(response), audit))
}

/// Caller-binding policy applied when accepting a local `access_token` during
/// RFC 8693 token exchange.
enum LocalAccessTokenBinding<'a> {
    /// Requires the access token `client_id` to equal the authenticated caller.
    CallerOnly(&'a crate::client::ClientIdentifier),
    /// Accepts either the caller's own access token or a delegated access
    /// token whose `aud` overlaps the caller's registered audience.
    CallerOrAudience {
        client_id: &'a crate::client::ClientIdentifier,
        client_audience: &'a Audience,
    },
}

impl LocalAccessTokenBinding<'_> {
    fn permits(&self, verified: &VerifiedAccessToken) -> bool {
        match *self {
            Self::CallerOnly(expected) => verified.client_id() == expected,
            Self::CallerOrAudience {
                client_id,
                client_audience,
            } => {
                verified.client_id() == client_id
                    || verified
                        .audience()
                        .entries()
                        .any(|aud| client_audience.contains(aud))
            }
        }
    }
}

async fn verify_subject_token(
    caps: &TokenCaps<'_>,
    client: &Client,
    delegation: &crate::client::DelegationPolicy,
    token: TypedTokenInput<'_>,
    audit: &mut AuditTrail,
) -> Result<Option<VerifiedSubjectInput>, Fault> {
    match token.kind {
        InputTokenType::AccessToken => {
            if !delegation.allow_local_subject_tokens() {
                return Ok(None);
            }
            verify_local_access_token(
                caps,
                token.compact,
                LocalAccessTokenBinding::CallerOrAudience {
                    client_id: client.id(),
                    client_audience: client.audience(),
                },
            )
            .await
        }
        InputTokenType::IdToken => {
            let is_local = jwt::extract_unverified_external_issuer(token.compact)
                .is_ok_and(|iss| iss.as_str() == caps.issuer.as_str());
            if is_local {
                if !delegation.allow_local_subject_tokens() {
                    return Ok(None);
                }
                let keys = caps
                    .federation
                    .keys
                    .keys()
                    .await
                    .map_err(|_| Fault::unavailable("key_directory"))?;
                let Ok(verified) = VerifiedIdToken::verify(
                    token.compact,
                    caps.issuer,
                    client.id(),
                    &keys,
                    caps.now,
                    None,
                    None,
                ) else {
                    return Ok(None);
                };
                Ok(Some(VerifiedSubjectInput {
                    subject: TokenSubject::Principal(verified.subject().clone()),
                    expires_at: verified.expires_at(),
                    scope_ceiling: None,
                    authorization_details: None,
                    existing_act: None,
                    required_dpop_jkt: None,
                    pending_replay: None,
                }))
            } else {
                verify_external_subject(caps, delegation, token.compact, audit).await
            }
        }
        InputTokenType::Jwt => {
            verify_external_subject(caps, delegation, token.compact, audit).await
        }
    }
}

async fn verify_local_access_token(
    caps: &TokenCaps<'_>,
    compact: &str,
    binding: LocalAccessTokenBinding<'_>,
) -> Result<Option<VerifiedSubjectInput>, Fault> {
    let keys = caps
        .federation
        .keys
        .keys()
        .await
        .map_err(|_| Fault::unavailable("key_directory"))?;
    let Ok(verified) = VerifiedAccessToken::verify(compact, caps.issuer, &keys, caps.now) else {
        return Ok(None);
    };
    if !binding.permits(&verified) {
        return Ok(None);
    }
    let lookup = caps
        .grants
        .resolve(TokenHash::from_token_id(verified.jti()))
        .await
        .map_err(|_| Fault::unavailable("grants"))?;
    let TokenLookup::Active(record) = lookup else {
        return Ok(None);
    };
    if record.kind() != TokenKind::Access
        || !record.is_live_at(caps.now)
        || record.client() != verified.client_id()
        || record.subject().as_str() != verified.subject()
        || record.confirmation() != verified.confirmation()
    {
        return Ok(None);
    }
    let required_dpop_jkt = match verified.confirmation() {
        Some(ConfirmationClaim::CertThumbprint(bound)) => {
            let matched = caps
                .presented_cert
                .is_some_and(|cert| !cert.is_expired_at(caps.now) && &cert.thumbprint() == bound);
            if !matched {
                return Ok(None);
            }
            None
        }
        Some(ConfirmationClaim::DpopJkt(bound_jkt)) => Some(bound_jkt.clone()),
        None => None,
    };
    Ok(Some(VerifiedSubjectInput {
        subject: record.subject().clone(),
        expires_at: verified.expires_at(),
        scope_ceiling: Some(verified.scope().clone()),
        authorization_details: verified.authorization_details().cloned(),
        existing_act: verified.act().cloned(),
        required_dpop_jkt,
        pending_replay: None,
    }))
}

async fn verify_external_subject(
    caps: &TokenCaps<'_>,
    delegation: &crate::client::DelegationPolicy,
    compact: &str,
    audit: &mut AuditTrail,
) -> Result<Option<VerifiedSubjectInput>, Fault> {
    let Some(ExternalAssertionCheck {
        issuer,
        verified,
        pending_replay,
    }) = verify_external_assertion(
        caps,
        compact,
        ExternalAssertionGrant::TokenExchange,
        None,
        audit,
    )
    .await?
    else {
        return Ok(None);
    };
    if !delegation.allows_subject_issuer(issuer.id()) {
        audit.push(AuditEvent::external_assertion_rejected(Some(issuer.id())));
        return Ok(None);
    }
    let federated_sub = verified.subject().clone();
    let scope_ceiling = if verified.scope().is_empty() {
        issuer.allowed_scopes().clone()
    } else {
        issuer.allowed_scopes().intersection(verified.scope())
    };
    Ok(Some(VerifiedSubjectInput {
        subject: TokenSubject::Federated(federated_sub),
        expires_at: verified.expires_at(),
        scope_ceiling: Some(scope_ceiling),
        authorization_details: None,
        existing_act: None,
        required_dpop_jkt: None,
        pending_replay: pending_replay.map(|pending| (pending, issuer.id().clone())),
    }))
}

async fn verify_external_actor(
    caps: &TokenCaps<'_>,
    client: &Client,
    delegation: &crate::client::DelegationPolicy,
    compact: &str,
    audit: &mut AuditTrail,
) -> Result<Option<VerifiedActorInput>, Fault> {
    let Some(ExternalAssertionCheck {
        issuer,
        verified,
        pending_replay,
    }) = verify_external_assertion(
        caps,
        compact,
        ExternalAssertionGrant::TokenExchange,
        None,
        audit,
    )
    .await?
    else {
        return Ok(None);
    };
    if !delegation.allows_subject_issuer(issuer.id()) {
        audit.push(AuditEvent::external_assertion_rejected(Some(issuer.id())));
        return Ok(None);
    }
    Ok(Some(VerifiedActorInput {
        actor: ActorClaim::for_federated(verified.subject(), Some(client.id().clone())),
        expires_at: verified.expires_at(),
        required_dpop_jkt: None,
        pending_replay: pending_replay.map(|pending| (pending, issuer.id().clone())),
        authenticated_client: false,
    }))
}

async fn verify_actor_token(
    caps: &TokenCaps<'_>,
    client: &Client,
    delegation: &crate::client::DelegationPolicy,
    token: TypedTokenInput<'_>,
    audit: &mut AuditTrail,
) -> Result<Option<VerifiedActorInput>, Fault> {
    match token.kind {
        InputTokenType::AccessToken => {
            if !delegation.allow_local_subject_tokens() {
                return Ok(None);
            }
            let Some(local) = verify_local_access_token(
                caps,
                token.compact,
                LocalAccessTokenBinding::CallerOnly(client.id()),
            )
            .await?
            else {
                return Ok(None);
            };
            Ok(Some(VerifiedActorInput {
                actor: ActorClaim::for_token_subject(&local.subject, Some(client.id().clone())),
                expires_at: local.expires_at,
                required_dpop_jkt: local.required_dpop_jkt,
                pending_replay: None,
                authenticated_client: false,
            }))
        }
        InputTokenType::IdToken => {
            let is_local = jwt::extract_unverified_external_issuer(token.compact)
                .is_ok_and(|iss| iss.as_str() == caps.issuer.as_str());
            if is_local {
                if !delegation.allow_local_subject_tokens() {
                    return Ok(None);
                }
                let keys = caps
                    .federation
                    .keys
                    .keys()
                    .await
                    .map_err(|_| Fault::unavailable("key_directory"))?;
                let Ok(verified) = VerifiedIdToken::verify(
                    token.compact,
                    caps.issuer,
                    client.id(),
                    &keys,
                    caps.now,
                    None,
                    None,
                ) else {
                    return Ok(None);
                };
                Ok(Some(VerifiedActorInput {
                    actor: ActorClaim::for_principal(verified.subject(), Some(client.id().clone())),
                    expires_at: verified.expires_at(),
                    required_dpop_jkt: None,
                    pending_replay: None,
                    authenticated_client: false,
                }))
            } else {
                verify_external_actor(caps, client, delegation, token.compact, audit).await
            }
        }
        InputTokenType::Jwt => {
            verify_external_actor(caps, client, delegation, token.compact, audit).await
        }
    }
}

/// Parses and validates optional RFC 8707 `resource` and RFC 8693 `audience`
/// targets against `allowed_ceiling`.
fn parse_exchange_targets(
    form: &Form<'_>,
    allowed_ceiling: &Audience,
) -> Result<Audience, ProtocolError> {
    let resources = form.values(RESOURCE_FIELD);
    let audiences = form.values(AUDIENCE_FIELD);
    if resources.is_empty() && audiences.is_empty() {
        return Ok(allowed_ceiling.clone());
    }

    let mut combined: Vec<String> = Vec::with_capacity(resources.len() + audiences.len());
    if !resources.is_empty() {
        let parsed = Audience::from_uris(&resources).map_err(|_| INVALID_TARGET)?;
        combined.extend(parsed.entries().map(str::to_owned));
    }
    if !audiences.is_empty() {
        let parsed = Audience::parse(&audiences).map_err(|_| INVALID_TARGET)?;
        combined.extend(parsed.entries().map(str::to_owned));
    }
    let refs: Vec<&str> = combined.iter().map(String::as_str).collect();
    let target = Audience::parse(&refs).map_err(|_| INVALID_TARGET)?;
    if !target.is_subset_of(allowed_ceiling) {
        return Err(INVALID_TARGET);
    }
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    use crate::caps::FederationCaps;
    use crate::client::{AllowedGrants, Client, ClientSecretHash, ClientSpec, DelegationPolicy};
    use crate::dpop::DpopNonceKey;
    use crate::entropy::Entropy;
    use crate::external_key::{
        ExternalAlgorithm, ExternalKeyMaterial, ExternalKeySet, ExternalPublicKey,
    };
    use crate::federation::{
        ExternalAllowedGrants, ExternalIssuerUrl, ExternalKeySource, ExternalReplayPolicy,
        SubjectMatchRule, TrustedIssuer, TrustedIssuerId, TrustedIssuerSpec,
    };
    use crate::grant::ClientTokenGrant;
    use crate::issuer::Issuer;
    use crate::jwt::AccessTokenClaims;
    use crate::key::{
        ActiveSigningKey, Algorithm, KeyId, PublicKey, PublicKeyMaterial, PublicKeySet,
    };
    use crate::port::{Creation, Grants as _, PortFuture, Signer};
    use crate::signature::{Signature, SigningInput};
    use crate::test_support::{
        FixtureClients, FixtureExternalKeys, FixtureGrants, FixtureKeys, FixtureQuotaLimiter,
        FixtureTrustedIssuers, SequenceSource, block_on, default_policy,
    };

    const NOW: i64 = 1_700_000_000_000;

    struct Es256Signer(carozo_crypto::Es256SigningKey);
    impl Signer for Es256Signer {
        fn sign(&self, _key: KeyId, input: SigningInput) -> PortFuture<'_, Signature> {
            let sig = self.0.sign(input.as_bytes());
            Box::pin(async move { Ok(Signature::from_bytes(sig)) })
        }
    }

    fn build_exchanger(id: &str, secret: &str, max_depth: u8, ext_iss: TrustedIssuerId) -> Client {
        let mut spec = ClientSpec::service(
            ClientId::parse(id).unwrap(),
            Scope::parse("orders:read orders:write").unwrap(),
            Audience::parse(&["https://orders.example.test", "https://ledger.example.test"])
                .unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(secret.as_bytes())),
        );
        spec.allowed_grants = AllowedGrants::token_exchange_only();
        spec.delegation_policy = Some(
            DelegationPolicy::new(
                true,
                vec![ext_iss],
                max_depth,
                Some(Lifetime::from_millis(300_000)),
                Some(
                    Audience::parse(&[
                        "https://orders.example.test",
                        "https://ledger.example.test",
                    ])
                    .unwrap(),
                ),
            )
            .unwrap(),
        );
        Client::build(spec).unwrap()
    }

    #[test]
    fn delegation_chain_enforces_depth_1_through_4_refuses_depth_5_clamps_ttl_and_rejects_revoked()
    {
        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([31u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-ex").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let ext_sk = carozo_crypto::Es256SigningKey::from_scalar([32u8; 32]).unwrap();
        let (ex, ey) = ext_sk.public_key().coordinates();
        let ext_keys = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("ext-ex-1").unwrap()),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(ex, ey).unwrap()),
                None,
                None,
            )
            .unwrap(),
        ])
        .unwrap();

        let ext_id = TrustedIssuerId::parse("idp-ext").unwrap();
        let trusted = TrustedIssuer::build(TrustedIssuerSpec {
            id: ext_id.clone(),
            issuer_url: ExternalIssuerUrl::parse("https://ext-idp.example").unwrap(),
            key_source: ExternalKeySource::StaticKeys(ext_keys),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: vec![],
            allowed_grants: ExternalAllowedGrants::both(),
            allowed_scopes: Scope::parse("orders:read orders:write").unwrap(),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(600_000),
            enabled: true,
        })
        .unwrap();

        let hop1 = build_exchanger("hop-1", "s1", 4, ext_id.clone());
        let hop2 = build_exchanger("hop-2", "s2", 4, ext_id.clone());
        let hop3 = build_exchanger("hop-3", "s3", 4, ext_id.clone());
        let hop4 = build_exchanger("hop-4", "s4", 4, ext_id.clone());
        let hop5 = build_exchanger("hop-5", "s5", 4, ext_id);

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![hop1, hop2, hop3, hop4, hop5]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk);
        let active_key = ActiveSigningKey::new(server_kid, Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks.clone());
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
            presented_cert: None,
        };

        // External subject token expires in 120s (< delegation max_token_lifetime of 300s).
        let ext_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT","kid":"ext-ex-1"}"#);
        let ext_payload = URL_SAFE_NO_PAD.encode(
            br#"{"iss":"https://ext-idp.example","sub":"alice@corp.example","aud":"https://issuer.example","iat":1699999990,"exp":1700000120,"scope":"orders:read"}"#,
        );
        let ext_input = format!("{ext_header}.{ext_payload}");
        let ext_sig = URL_SAFE_NO_PAD.encode(ext_sk.sign(ext_input.as_bytes()));
        let ext_jwt = format!("{ext_input}.{ext_sig}");

        // Hop 1: exchange external JWT -> depth 1, clamped exp = NOW + 120s, narrowed audience.
        let basic1 = format!("Basic {}", STANDARD.encode("hop-1:s1"));
        let body1 = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={ext_jwt}&subject_token_type={TOKEN_TYPE_JWT}&resource=https%3A%2F%2Forders.example.test"
        );
        let res1 = block_on(exchange_token(&caps, Some(&basic1), None, &body1)).unwrap();
        let tok1 = res1
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("hop 1 succeeds");
        assert_eq!(tok1.issued_token_type(), Some(TOKEN_TYPE_ACCESS_TOKEN));
        assert_eq!(tok1.expires_in().as_secs(), 120, "clamped to subject_exp");
        assert!(tok1.refresh_token().is_none());
        let v1 = VerifiedAccessToken::verify(
            tok1.access_token().as_str(),
            &issuer,
            &server_jwks,
            Timestamp::from_millis(NOW),
        )
        .unwrap();
        assert_eq!(v1.subject(), "alice@corp.example");
        assert_eq!(v1.act().unwrap().depth(), 1);
        assert_eq!(v1.act().unwrap().actors()[0].sub(), "hop-1");

        // Scope escalation (`orders:write` not in subject token's `orders:read`) must fail!
        let basic2 = format!("Basic {}", STANDARD.encode("hop-2:s2"));
        let esc_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}&scope=orders:write",
            tok1.access_token().as_str()
        );
        let esc_res = block_on(exchange_token(&caps, Some(&basic2), None, &esc_body)).unwrap();
        assert_eq!(esc_res.outcome.denial(), Some(INVALID_SCOPE));

        // Hops 2, 3, and 4 succeed with depth 2, 3, 4!
        let mut current = tok1.access_token().as_str().to_owned();
        for (hop_idx, (cid, sec)) in [
            (2u8, ("hop-2", "s2")),
            (3, ("hop-3", "s3")),
            (4, ("hop-4", "s4")),
        ] {
            let auth = format!("Basic {}", STANDARD.encode(format!("{cid}:{sec}")));
            let b = format!(
                "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={current}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
            );
            let res = block_on(exchange_token(&caps, Some(&auth), None, &b)).unwrap();
            let issued = res
                .outcome
                .granted()
                .and_then(TokenOutcome::into_issued)
                .expect("hop succeeds");
            let v = VerifiedAccessToken::verify(
                issued.access_token().as_str(),
                &issuer,
                &server_jwks,
                Timestamp::from_millis(NOW),
            )
            .unwrap();
            assert_eq!(v.act().unwrap().depth(), hop_idx);
            assert_eq!(v.act().unwrap().actors()[0].sub(), cid);
            current = issued.access_token().as_str().to_owned();
        }

        // Hop 5 exceeds max_actor_depth (4) -> refused with invalid_grant!
        let basic5 = format!("Basic {}", STANDARD.encode("hop-5:s5"));
        let body5 = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={current}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
        );
        let res5 = block_on(exchange_token(&caps, Some(&basic5), None, &body5)).unwrap();
        assert_eq!(res5.outcome.denial(), Some(INVALID_GRANT));

        // Revoking tok1's grant immediately prevents exchanging tok1!
        let lookup = block_on(grants.resolve(TokenHash::from_token_id(v1.jti()))).unwrap();
        let TokenLookup::Active(rec) = lookup else {
            panic!("expected active record");
        };
        block_on(grants.revoke(*rec.grant_id())).unwrap();
        let revoked_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}",
            tok1.access_token().as_str()
        );
        let rev_res = block_on(exchange_token(&caps, Some(&basic2), None, &revoked_body)).unwrap();
        assert_eq!(rev_res.outcome.denial(), Some(INVALID_GRANT));
    }

    #[test]
    fn token_endpoint_dispatches_token_exchange_with_ed25519_external_actor_and_jwt_bearer() {
        use crate::federation::FederatedWorkloadBinding;

        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([41u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-disp").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let ext_ed_sk = carozo_crypto::Ed25519SigningKey::from_seed([42u8; 32]);
        let ext_ed_pk = ext_ed_sk.public_key().as_bytes();
        let ext_keys = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("ed-k1").unwrap()),
                Some(ExternalAlgorithm::Ed25519),
                ExternalKeyMaterial::Native(PublicKeyMaterial::ed25519(ext_ed_pk).unwrap()),
                None,
                None,
            )
            .unwrap(),
        ])
        .unwrap();

        let ext_id = TrustedIssuerId::parse("ci-ed25519").unwrap();
        let trusted = TrustedIssuer::build(TrustedIssuerSpec {
            id: ext_id.clone(),
            issuer_url: ExternalIssuerUrl::parse("https://ci.example").unwrap(),
            key_source: ExternalKeySource::StaticKeys(ext_keys),
            allowed_algorithms: vec![ExternalAlgorithm::Ed25519],
            accepted_audiences: vec![],
            allowed_grants: ExternalAllowedGrants::both(),
            allowed_scopes: Scope::parse("deploy:run").unwrap(),
            subject_rules: vec![SubjectMatchRule::prefix("repo:org/").unwrap()],
            replay_policy: ExternalReplayPolicy::RequireUniqueJti,
            max_token_age: Lifetime::from_millis(600_000),
            enabled: true,
        })
        .unwrap();

        let mut fed_spec = ClientSpec::service(
            ClientId::parse("fed-deployer").unwrap(),
            Scope::parse("deploy:run").unwrap(),
            Audience::parse(&["https://deploy.example.test"]).unwrap(),
            ClientAuth::FederatedJwt(FederatedWorkloadBinding::new(
                ext_id.clone(),
                SubjectMatchRule::exact("repo:org/runner").unwrap(),
            )),
        );
        fed_spec.allowed_grants = AllowedGrants::from_grants(&[
            crate::client::ClientGrant::TokenExchange,
            crate::client::ClientGrant::JwtBearer,
        ])
        .unwrap();
        fed_spec.delegation_policy =
            Some(DelegationPolicy::new(false, vec![ext_id], 2, None, None).unwrap());
        let fed_client = Client::build(fed_spec).unwrap();

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![fed_client]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk);
        let active_key = ActiveSigningKey::new(server_kid, Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks.clone());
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
            presented_cert: None,
        };

        let sign_ed = |sub: &str, jti: &str| {
            let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"Ed25519","typ":"JWT","kid":"ed-k1"}"#);
            let p = URL_SAFE_NO_PAD.encode(format!(
                r#"{{"iss":"https://ci.example","sub":"{sub}","aud":"https://issuer.example/oauth2/token","iat":1699999990,"exp":1700000300,"jti":"{jti}"}}"#
            ));
            let inp = format!("{h}.{p}");
            let sig = URL_SAFE_NO_PAD.encode(ext_ed_sk.sign(inp.as_bytes()));
            format!("{inp}.{sig}")
        };

        // 1. Dispatch jwt-bearer through token::exchange.
        let jb_assertion = sign_ed("repo:org/runner", "jti-jb-1");
        let jb_body = format!(
            "grant_type={}&client_id=fed-deployer&assertion={jb_assertion}",
            crate::jwt_bearer::GRANT_TYPE_JWT_BEARER
        );
        let jb_res = block_on(crate::token::exchange(&caps, None, None, &jb_body)).unwrap();
        assert!(jb_res.outcome.is_granted());

        // 2. Dispatch token-exchange through token::exchange with secretless FederatedJwt actor_token.
        let sub_tok = sign_ed("repo:org/app", "jti-sub-1");
        let act_tok = sign_ed("repo:org/runner", "jti-act-1");
        let te_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&client_id=fed-deployer\
             &subject_token={sub_tok}&subject_token_type={TOKEN_TYPE_JWT}\
             &actor_token={act_tok}&actor_token_type={TOKEN_TYPE_JWT}"
        );
        let te_res = block_on(crate::token::exchange(&caps, None, None, &te_body)).unwrap();
        let issued = te_res
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("secretless federated token exchange succeeds");
        assert_eq!(issued.issued_token_type(), Some(TOKEN_TYPE_ACCESS_TOKEN));
        let verified = VerifiedAccessToken::verify(
            issued.access_token().as_str(),
            &issuer,
            &server_jwks,
            Timestamp::from_millis(NOW),
        )
        .unwrap();
        assert_eq!(verified.subject(), "repo:org/app");
        assert_eq!(verified.act().unwrap().actors()[0].sub(), "repo:org/runner");
        assert_eq!(
            verified.act().unwrap().actors()[0]
                .client_id()
                .map(crate::client::ClientIdentifier::as_str),
            Some("fed-deployer")
        );
    }

    #[test]
    fn local_subject_and_actor_tokens_enforce_audience_confirmation_and_caller_binding() {
        use crate::entropy::TokenId;
        use crate::grant::GrantId;
        use crate::jwt::IdTokenClaims;
        use crate::mfa::AuthStrength;
        use crate::mtls::{CertThumbprint, ConfirmationClaim};
        use crate::principal::PrincipalId;

        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([51u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-local").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let ext_id = TrustedIssuerId::parse("unused-ext").unwrap();
        let client_a = build_exchanger("client-a", "sec-a", 4, ext_id.clone());
        let client_b = build_exchanger("client-b", "sec-b", 4, ext_id.clone());

        let mut no_local_spec = ClientSpec::service(
            ClientId::parse("ext-only").unwrap(),
            Scope::parse("orders:read").unwrap(),
            Audience::parse(&["https://orders.example.test"]).unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"sec-ext")),
        );
        no_local_spec.allowed_grants = AllowedGrants::token_exchange_only();
        no_local_spec.delegation_policy =
            Some(DelegationPolicy::new(false, vec![ext_id], 4, None, None).unwrap());
        let ext_only = Client::build(no_local_spec).unwrap();

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![client_a, client_b, ext_only]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk.clone());
        let active_key = ActiveSigningKey::new(server_kid.clone(), Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks.clone());
        let trusted_issuers = FixtureTrustedIssuers::empty();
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
            presented_cert: None,
        };

        let sign_local = |input: &str| {
            let sig = URL_SAFE_NO_PAD.encode(server_sk.sign(input.as_bytes()));
            format!("{input}.{sig}")
        };

        let alice = PrincipalId::parse("alice").unwrap();
        let bob = PrincipalId::parse("bob").unwrap();
        let cid_a = crate::client::ClientIdentifier::parse_protocol("client-a").unwrap();
        let cid_b = crate::client::ClientIdentifier::parse_protocol("client-b").unwrap();

        let id_for_a = sign_local(
            &jwt::id_token_signing_input(&IdTokenClaims {
                issuer: &issuer,
                subject: &alice,
                client_id: &cid_a,
                key: &server_kid,
                algorithm: Algorithm::Es256,
                issued_at: Timestamp::from_millis(NOW - 5_000),
                expires_at: Timestamp::from_millis(NOW + 120_000),
                auth_time: Timestamp::from_millis(NOW - 5_000),
                auth_strength: AuthStrength::PasswordOnly,
                nonce: None,
                at_hash: None,
            })
            .unwrap(),
        );
        let id_for_b = sign_local(
            &jwt::id_token_signing_input(&IdTokenClaims {
                issuer: &issuer,
                subject: &bob,
                client_id: &cid_b,
                key: &server_kid,
                algorithm: Algorithm::Es256,
                issued_at: Timestamp::from_millis(NOW - 5_000),
                expires_at: Timestamp::from_millis(NOW + 120_000),
                auth_time: Timestamp::from_millis(NOW - 5_000),
                auth_strength: AuthStrength::PasswordOnly,
                nonce: None,
                at_hash: None,
            })
            .unwrap(),
        );

        let basic_a = format!("Basic {}", STANDARD.encode("client-a:sec-a"));
        let basic_b = format!("Basic {}", STANDARD.encode("client-b:sec-b"));
        let basic_ext_only = format!("Basic {}", STANDARD.encode("ext-only:sec-ext"));

        // 1. Cross-client local ID token subject_token exchange fails.
        let cross_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={id_for_a}&subject_token_type={TOKEN_TYPE_ID_TOKEN}"
        );
        let cross_res = block_on(exchange_token(&caps, Some(&basic_b), None, &cross_body)).unwrap();
        assert_eq!(cross_res.outcome.denial(), Some(INVALID_GRANT));

        // 2. Self-audience local ID token subject_token exchange succeeds.
        let self_res = block_on(exchange_token(&caps, Some(&basic_a), None, &cross_body)).unwrap();
        let self_tok = self_res
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("self-audience local ID token exchange succeeds");
        let self_verified = VerifiedAccessToken::verify(
            self_tok.access_token().as_str(),
            &issuer,
            &server_jwks,
            Timestamp::from_millis(NOW),
        )
        .unwrap();
        assert_eq!(self_verified.subject(), "alice");

        // 3. Local access_token subject_token with confirmation mismatch between JWT and store fails.
        let mismatch_tid = TokenId::new([0x99; 16]);
        let stored_cnf = ConfirmationClaim::CertThumbprint(CertThumbprint::from_bytes([0x11; 32]));
        let jwt_cnf = ConfirmationClaim::CertThumbprint(CertThumbprint::from_bytes([0x22; 32]));
        let sub_scope = Scope::parse("orders:read").unwrap();
        let sub_aud = Audience::parse(&["https://orders.example.test"]).unwrap();
        let mismatched_at = sign_local(
            &jwt::access_token_signing_input(&AccessTokenClaims {
                subject: &TokenSubject::Principal(alice.clone()),
                client_id: &cid_a,
                audience: &sub_aud,
                effective_scope: &sub_scope,
                authorization_details: None,
                auth_time: None,
                auth_strength: None,
                token_id: mismatch_tid,
                issuer: &issuer,
                key: &server_kid,
                algorithm: Algorithm::Es256,
                issued_at: Timestamp::from_millis(NOW - 5_000),
                expires_at: Timestamp::from_millis(NOW + 120_000),
                confirmation: Some(&jwt_cnf),
                actor_chain: None,
            })
            .unwrap(),
        );
        let stored_grant = ClientTokenGrant::new_non_interactive(
            GrantId::new([0x88; 16]),
            cid_a.clone(),
            TokenSubject::Principal(alice),
            NonInteractiveGrantKind::TokenExchange,
            GrantedPermissions::from_scope(sub_scope.clone()).unwrap(),
            sub_aud.clone(),
            TokenHash::from_token_id(&mismatch_tid),
            Timestamp::from_millis(NOW - 5_000),
            Timestamp::from_millis(NOW + 120_000),
        )
        .with_confirmation(Some(stored_cnf));
        assert_eq!(
            block_on(grants.issue_client_token(stored_grant)).unwrap(),
            Creation::Created
        );
        let cnf_mismatch_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={mismatched_at}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
        );
        let cnf_res = block_on(exchange_token(
            &caps,
            Some(&basic_b),
            None,
            &cnf_mismatch_body,
        ))
        .unwrap();
        assert_eq!(cnf_res.outcome.denial(), Some(INVALID_GRANT));

        // 4. Third-party local access_token actor_token spoofing fails (`client-b` presenting `client-a`'s token).
        let spoof_at_actor = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={id_for_b}&subject_token_type={TOKEN_TYPE_ID_TOKEN}&actor_token={}&actor_token_type={TOKEN_TYPE_ACCESS_TOKEN}",
            self_tok.access_token().as_str()
        );
        let spoof_at_res =
            block_on(exchange_token(&caps, Some(&basic_b), None, &spoof_at_actor)).unwrap();
        assert_eq!(spoof_at_res.outcome.denial(), Some(INVALID_GRANT));

        // 5. Third-party local id_token actor_token spoofing fails (`client-a` presenting `client-b`'s ID token).
        let spoof_id_actor = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={id_for_a}&subject_token_type={TOKEN_TYPE_ID_TOKEN}&actor_token={id_for_b}&actor_token_type={TOKEN_TYPE_ID_TOKEN}"
        );
        let spoof_id_res =
            block_on(exchange_token(&caps, Some(&basic_a), None, &spoof_id_actor)).unwrap();
        assert_eq!(spoof_id_res.outcome.denial(), Some(INVALID_GRANT));

        // 6. Local actor_token when allow_local_subject_tokens is false fails.
        let ext_only_actor = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={id_for_a}&subject_token_type={TOKEN_TYPE_ID_TOKEN}&actor_token={}&actor_token_type={TOKEN_TYPE_ACCESS_TOKEN}",
            self_tok.access_token().as_str()
        );
        let ext_only_res = block_on(exchange_token(
            &caps,
            Some(&basic_ext_only),
            None,
            &ext_only_actor,
        ))
        .unwrap();
        assert_eq!(ext_only_res.outcome.denial(), Some(INVALID_GRANT));

        // 7. Caller-bound local access_token actor_token succeeds (`client-a` presenting its own access token).
        let valid_actor_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={id_for_a}&subject_token_type={TOKEN_TYPE_ID_TOKEN}&actor_token={}&actor_token_type={TOKEN_TYPE_ACCESS_TOKEN}",
            self_tok.access_token().as_str()
        );
        let valid_actor_res = block_on(exchange_token(
            &caps,
            Some(&basic_a),
            None,
            &valid_actor_body,
        ))
        .unwrap();
        assert!(valid_actor_res.outcome.is_granted());
    }

    #[test]
    fn token_exchange_defers_external_replay_across_dpop_nonce_challenge_and_scope_refusal() {
        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([61u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-te-replay").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let ext_sk = carozo_crypto::Es256SigningKey::from_scalar([62u8; 32]).unwrap();
        let (ex, ey) = ext_sk.public_key().coordinates();
        let ext_keys = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("ext-te-1").unwrap()),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(ex, ey).unwrap()),
                None,
                None,
            )
            .unwrap(),
        ])
        .unwrap();

        let ext_id = TrustedIssuerId::parse("idp-te-replay").unwrap();
        let trusted = TrustedIssuer::build(TrustedIssuerSpec {
            id: ext_id.clone(),
            issuer_url: ExternalIssuerUrl::parse("https://ext-te-replay.example").unwrap(),
            key_source: ExternalKeySource::StaticKeys(ext_keys),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: vec![],
            allowed_grants: ExternalAllowedGrants::token_exchange_only(),
            allowed_scopes: Scope::parse("orders:read").unwrap(),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::RequireUniqueJti,
            max_token_age: Lifetime::from_millis(600_000),
            enabled: true,
        })
        .unwrap();

        let mut exchanger_spec = ClientSpec::service(
            ClientId::parse("dpop-exchanger").unwrap(),
            Scope::parse("orders:read orders:write").unwrap(),
            Audience::parse(&["https://orders.example.test"]).unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"ex-secret")),
        );
        exchanger_spec.allowed_grants = AllowedGrants::token_exchange_only();
        exchanger_spec.token_binding = crate::client::TokenBindingPolicy::Dpop;
        exchanger_spec.delegation_policy =
            Some(DelegationPolicy::new(false, vec![ext_id], 2, None, None).unwrap());
        let exchanger = Client::build(exchanger_spec).unwrap();

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy().with_dpop_require_nonce(true);
        let clients = FixtureClients::new(vec![exchanger]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk);
        let active_key = ActiveSigningKey::new(server_kid, Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks);
        let trusted_issuers = FixtureTrustedIssuers::new(vec![trusted]);
        let external_keys = FixtureExternalKeys::empty();
        let quota = FixtureQuotaLimiter::new();
        let source = SequenceSource::default();
        let nonce_key = DpopNonceKey::from_bytes([0x88; 32]);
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

        let ext_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"JWT","kid":"ext-te-1"}"#);
        let ext_payload = URL_SAFE_NO_PAD.encode(
            br#"{"iss":"https://ext-te-replay.example","sub":"svc-a","aud":"https://issuer.example","iat":1699999990,"exp":1700000300,"jti":"te-single-use-1"}"#,
        );
        let ext_input = format!("{ext_header}.{ext_payload}");
        let ext_sig = URL_SAFE_NO_PAD.encode(ext_sk.sign(ext_input.as_bytes()));
        let ext_jwt = format!("{ext_input}.{ext_sig}");

        let basic = format!("Basic {}", STANDARD.encode("dpop-exchanger:ex-secret"));
        let dpop_key = carozo_crypto::Es256SigningKey::from_scalar([0x66; 32]).unwrap();
        let dpop_no_nonce = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "te-dpop-1",
            None,
            None,
        );

        // 1. Refused scope must not consume the external subject_token replay slot.
        let bad_scope = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={ext_jwt}&subject_token_type={TOKEN_TYPE_JWT}&scope=orders:write"
        );
        let bad_scope_res = block_on(exchange_token(
            &caps,
            Some(&basic),
            Some(&dpop_no_nonce),
            &bad_scope,
        ))
        .unwrap();
        assert_eq!(bad_scope_res.outcome.denial(), Some(INVALID_SCOPE));

        // 2. First valid request without a DPoP nonce receives UseDpopNonce without burning replay slot.
        let good_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={ext_jwt}&subject_token_type={TOKEN_TYPE_JWT}&scope=orders:read"
        );
        let challenge = block_on(exchange_token(
            &caps,
            Some(&basic),
            Some(&dpop_no_nonce),
            &good_body,
        ))
        .unwrap();
        let nonce = match challenge.outcome.granted() {
            Some(TokenOutcome::UseDpopNonce(nonce)) => nonce,
            other => panic!("expected UseDpopNonce challenge, got {other:?}"),
        };

        // 3. Retry with fresh DPoP nonce succeeds.
        let dpop_with_nonce = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "te-dpop-2",
            Some(nonce.as_str()),
            None,
        );
        let issued = block_on(exchange_token(
            &caps,
            Some(&basic),
            Some(&dpop_with_nonce),
            &good_body,
        ))
        .unwrap();
        let response = issued
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("retry with fresh DPoP nonce must issue token");
        assert_eq!(response.token_type(), "DPoP");

        // 4. Replaying the same external subject_token fails with invalid_grant.
        let dpop_third = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "te-dpop-3",
            Some(nonce.as_str()),
            None,
        );
        let replayed = block_on(exchange_token(
            &caps,
            Some(&basic),
            Some(&dpop_third),
            &good_body,
        ))
        .unwrap();
        assert_eq!(replayed.outcome.denial(), Some(INVALID_GRANT));
    }

    #[test]
    fn local_access_token_exchange_enforces_pop_and_id_jag_client_binding() {
        use crate::client::IdJagTarget;
        use crate::entropy::TokenId;
        use crate::grant::GrantId;
        use crate::key::JwkThumbprint;
        use crate::mtls::{
            CertThumbprint, CertTrust, ConfirmationClaim, GeneralPkiAttrs, PresentedClientCert,
        };
        use crate::principal::PrincipalId;

        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([71u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-pop").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let target_issuer = ExternalIssuerUrl::parse("https://resource-as.example").unwrap();
        let target_res = ResourceUri::parse("https://orders.example.test").unwrap();
        let id_jag_target = IdJagTarget::new(
            target_issuer,
            Audience::from_resource(target_res),
            None,
            Scope::parse("orders:read").unwrap(),
            Lifetime::from_millis(60_000),
        )
        .unwrap();

        let make_client = |id: &str, secret: &str| {
            let mut spec = ClientSpec::service(
                ClientId::parse(id).unwrap(),
                Scope::parse("orders:read").unwrap(),
                Audience::parse(&["https://orders.example.test"]).unwrap(),
                ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(secret.as_bytes())),
            );
            spec.allowed_grants = AllowedGrants::token_exchange_only();
            spec.delegation_policy = Some(
                DelegationPolicy::new(true, Vec::new(), 4, None, None)
                    .unwrap()
                    .with_id_jag_targets(vec![id_jag_target.clone()])
                    .unwrap(),
            );
            Client::build(spec).unwrap()
        };

        let client_a = make_client("pop-a", "sec-a");
        let client_b = make_client("pop-b", "sec-b");
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy().with_dpop_require_nonce(true);
        let clients = FixtureClients::new(vec![client_a, client_b]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk.clone());
        let active_key = ActiveSigningKey::new(server_kid.clone(), Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks);
        let trusted_issuers = FixtureTrustedIssuers::empty();
        let external_keys = FixtureExternalKeys::empty();
        let quota = FixtureQuotaLimiter::new();
        let source = SequenceSource::default();
        let nonce_key = DpopNonceKey::from_bytes([0x99; 32]);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();

        let base_caps = TokenCaps {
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

        let sign_at = |cid: &str, tid_byte: u8, cnf: Option<ConfirmationClaim>| {
            let cid_val = crate::client::ClientIdentifier::parse_protocol(cid).unwrap();
            let tid = TokenId::new([tid_byte; 16]);
            let scope = Scope::parse("orders:read").unwrap();
            let aud = Audience::parse(&["https://orders.example.test"]).unwrap();
            let alice = PrincipalId::parse("alice").unwrap();
            let input = jwt::access_token_signing_input(&AccessTokenClaims {
                subject: &TokenSubject::Principal(alice.clone()),
                client_id: &cid_val,
                audience: &aud,
                effective_scope: &scope,
                authorization_details: None,
                auth_time: None,
                auth_strength: None,
                token_id: tid,
                issuer: &issuer,
                key: &server_kid,
                algorithm: Algorithm::Es256,
                issued_at: Timestamp::from_millis(NOW - 5_000),
                expires_at: Timestamp::from_millis(NOW + 120_000),
                confirmation: cnf.as_ref(),
                actor_chain: None,
            })
            .unwrap();
            let sig = URL_SAFE_NO_PAD.encode(server_sk.sign(input.as_bytes()));
            let compact = format!("{input}.{sig}");
            let stored = ClientTokenGrant::new_non_interactive(
                GrantId::new([tid_byte; 16]),
                cid_val,
                TokenSubject::Principal(alice),
                NonInteractiveGrantKind::TokenExchange,
                GrantedPermissions::from_scope(scope).unwrap(),
                aud,
                TokenHash::from_token_id(&tid),
                Timestamp::from_millis(NOW - 5_000),
                Timestamp::from_millis(NOW + 120_000),
            )
            .with_confirmation(cnf);
            assert_eq!(
                block_on(grants.issue_client_token(stored)).unwrap(),
                Creation::Created
            );
            compact
        };

        let basic_a = format!("Basic {}", STANDARD.encode("pop-a:sec-a"));
        let basic_b = format!("Basic {}", STANDARD.encode("pop-b:sec-b"));

        // 1. Leg 1 ID-JAG rejects another client's local access_token (`pop-b` presenting `pop-a`'s token).
        let bearer_a = sign_at("pop-a", 0xA1, None);
        let id_jag_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&requested_token_type={TOKEN_TYPE_ID_JAG}\
             &audience=https%3A%2F%2Fresource-as.example&resource=https%3A%2F%2Forders.example.test\
             &subject_token={bearer_a}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
        );
        let cross_jag = block_on(exchange_token(
            &base_caps,
            Some(&basic_b),
            None,
            &id_jag_body,
        ))
        .unwrap();
        assert_eq!(cross_jag.outcome.denial(), Some(INVALID_GRANT));
        let own_jag = block_on(exchange_token(
            &base_caps,
            Some(&basic_a),
            None,
            &id_jag_body,
        ))
        .unwrap();
        assert!(own_jag.outcome.is_granted());

        // 2. Cert-bound local access_token fails without cert, with wrong cert, or with expired cert;
        //    succeeds with matching unexpired cert.
        let cert_thumb = CertThumbprint::from_bytes([0xC1; 32]);
        let wrong_thumb = CertThumbprint::from_bytes([0xC2; 32]);
        let cert_at = sign_at(
            "pop-a",
            0xA2,
            Some(ConfirmationClaim::CertThumbprint(cert_thumb)),
        );
        let cert_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={cert_at}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
        );
        assert_eq!(
            block_on(exchange_token(&base_caps, Some(&basic_b), None, &cert_body))
                .unwrap()
                .outcome
                .denial(),
            Some(INVALID_GRANT)
        );
        let wrong_cert =
            PresentedClientCert::new(wrong_thumb, CertTrust::GeneralCa(GeneralPkiAttrs::new()))
                .with_not_after(Some(Timestamp::from_millis(NOW + 60_000)));
        let expired_cert =
            PresentedClientCert::new(cert_thumb, CertTrust::GeneralCa(GeneralPkiAttrs::new()))
                .with_not_after(Some(Timestamp::from_millis(NOW)));
        let live_cert =
            PresentedClientCert::new(cert_thumb, CertTrust::GeneralCa(GeneralPkiAttrs::new()))
                .with_not_after(Some(Timestamp::from_millis(NOW + 60_000)));
        assert_eq!(
            block_on(exchange_token(
                &TokenCaps {
                    presented_cert: Some(&wrong_cert),
                    ..base_caps
                },
                Some(&basic_b),
                None,
                &cert_body,
            ))
            .unwrap()
            .outcome
            .denial(),
            Some(INVALID_GRANT)
        );
        assert_eq!(
            block_on(exchange_token(
                &TokenCaps {
                    presented_cert: Some(&expired_cert),
                    ..base_caps
                },
                Some(&basic_b),
                None,
                &cert_body,
            ))
            .unwrap()
            .outcome
            .denial(),
            Some(INVALID_GRANT)
        );
        assert!(
            block_on(exchange_token(
                &TokenCaps {
                    presented_cert: Some(&live_cert),
                    ..base_caps
                },
                Some(&basic_b),
                None,
                &cert_body,
            ))
            .unwrap()
            .outcome
            .is_granted()
        );

        // 3. DPoP-bound local access_token fails without DPoP proof or with wrong key,
        //    and succeeds with matching DPoP proof (including nonce challenge) for both
        //    regular token exchange and Leg 1 ID-JAG.
        let dpop_sk = carozo_crypto::Es256SigningKey::from_scalar([0xD1; 32]).unwrap();
        let (dx, dy) = dpop_sk.public_key().coordinates();
        let bound_jkt = JwkThumbprint::from_material(&PublicKeyMaterial::p256(dx, dy).unwrap());
        let other_dpop_sk = carozo_crypto::Es256SigningKey::from_scalar([0xD2; 32]).unwrap();
        let dpop_at = sign_at("pop-a", 0xA3, Some(ConfirmationClaim::DpopJkt(bound_jkt)));
        let dpop_te_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={dpop_at}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
        );
        assert_eq!(
            block_on(exchange_token(
                &base_caps,
                Some(&basic_a),
                None,
                &dpop_te_body
            ))
            .unwrap()
            .outcome
            .denial(),
            Some(INVALID_GRANT)
        );
        let proof_no_nonce = crate::test_support::sign_es256_dpop_proof(
            &dpop_sk,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "pop-te-1",
            None,
            None,
        );
        let challenge = block_on(exchange_token(
            &base_caps,
            Some(&basic_a),
            Some(&proof_no_nonce),
            &dpop_te_body,
        ))
        .unwrap();
        let nonce = match challenge.outcome.granted() {
            Some(TokenOutcome::UseDpopNonce(nonce)) => nonce,
            other => panic!("expected UseDpopNonce, got {other:?}"),
        };
        let wrong_key_proof = crate::test_support::sign_es256_dpop_proof(
            &other_dpop_sk,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "pop-te-wrong",
            Some(nonce.as_str()),
            None,
        );
        assert_eq!(
            block_on(exchange_token(
                &base_caps,
                Some(&basic_a),
                Some(&wrong_key_proof),
                &dpop_te_body,
            ))
            .unwrap()
            .outcome
            .denial(),
            Some(INVALID_GRANT)
        );
        let right_key_proof = crate::test_support::sign_es256_dpop_proof(
            &dpop_sk,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "pop-te-ok",
            Some(nonce.as_str()),
            None,
        );
        assert!(
            block_on(exchange_token(
                &base_caps,
                Some(&basic_a),
                Some(&right_key_proof),
                &dpop_te_body,
            ))
            .unwrap()
            .outcome
            .is_granted()
        );

        // Leg 1 ID-JAG with DPoP-bound local access_token fails without PoP and succeeds with matching PoP.
        let dpop_jag_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&requested_token_type={TOKEN_TYPE_ID_JAG}\
             &audience=https%3A%2F%2Fresource-as.example&resource=https%3A%2F%2Forders.example.test\
             &subject_token={dpop_at}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
        );
        assert_eq!(
            block_on(exchange_token(
                &base_caps,
                Some(&basic_a),
                None,
                &dpop_jag_body
            ))
            .unwrap()
            .outcome
            .denial(),
            Some(INVALID_GRANT)
        );
        let jag_proof = crate::test_support::sign_es256_dpop_proof(
            &dpop_sk,
            "POST",
            "https://issuer.example/oauth2/token",
            NOW / 1_000,
            "pop-jag-ok",
            Some(nonce.as_str()),
            None,
        );
        let jag_ok = block_on(exchange_token(
            &base_caps,
            Some(&basic_a),
            Some(&jag_proof),
            &dpop_jag_body,
        ))
        .unwrap()
        .outcome
        .granted()
        .and_then(TokenOutcome::into_issued)
        .expect("ID-JAG with matching DPoP PoP must succeed");
        assert_eq!(jag_ok.token_type(), "N_A");
    }

    #[test]
    fn token_exchange_accepts_long_spiffe_and_cimd_actor_subjects_without_fault() {
        use crate::client::{ClientIdentifier, ClientMetadataUrl};
        use crate::entropy::TokenId;
        use crate::grant::GrantId;
        use crate::mtls::{CertThumbprint, CertTrust, PresentedClientCert, SpiffeId};
        use crate::principal::PrincipalId;

        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([81u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-long-act").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let ext_id = TrustedIssuerId::parse("unused-long").unwrap();
        let exchanger = build_exchanger("spiffe-exchanger", "sec-long", 4, ext_id);

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![exchanger]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk.clone());
        let active_key = ActiveSigningKey::new(server_kid.clone(), Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks.clone());
        let trusted_issuers = FixtureTrustedIssuers::empty();
        let external_keys = FixtureExternalKeys::empty();
        let quota = FixtureQuotaLimiter::new();
        let source = SequenceSource::default();
        let nonce_key = DpopNonceKey::from_bytes([0x55; 32]);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();

        // Present a >256-byte SPIFFE ID on the client certificate.
        let long_spiffe_path = "w".repeat(300);
        let long_spiffe = SpiffeId::parse(&format!(
            "spiffe://mesh.example/ns/prod/sa/{long_spiffe_path}"
        ))
        .expect("300-byte SPIFFE ID parses");
        assert!(long_spiffe.as_str().len() > 256);
        let cert = PresentedClientCert::new(
            CertThumbprint::from_bytes([0xAB; 32]),
            CertTrust::SpiffeOnly(long_spiffe.clone()),
        )
        .with_not_after(Some(Timestamp::from_millis(NOW + 60_000)));

        // Carry a >256-byte CIMD URL inside the input token's `act` chain.
        let long_cimd_path = "c".repeat(300);
        let long_cimd_url = ClientMetadataUrl::parse(&format!(
            "https://agent.example.test/{long_cimd_path}/metadata.json"
        ))
        .expect("300-byte CIMD URL parses");
        assert!(long_cimd_url.as_str().len() > 256);
        let inner_actor = ActorClaim::for_client(ClientIdentifier::MetadataUrl(long_cimd_url));
        let existing_chain = ActorChain::single(inner_actor.clone());

        let tid = TokenId::new([0xC1; 16]);
        let scope = Scope::parse("orders:read").unwrap();
        let aud = Audience::parse(&["https://orders.example.test"]).unwrap();
        let alice = PrincipalId::parse("alice").unwrap();
        let exchanger_cid = ClientIdentifier::parse_protocol("spiffe-exchanger").unwrap();
        let input = jwt::access_token_signing_input(&AccessTokenClaims {
            subject: &TokenSubject::Principal(alice.clone()),
            client_id: &exchanger_cid,
            audience: &aud,
            effective_scope: &scope,
            authorization_details: None,
            auth_time: None,
            auth_strength: None,
            token_id: tid,
            issuer: &issuer,
            key: &server_kid,
            algorithm: Algorithm::Es256,
            issued_at: Timestamp::from_millis(NOW - 5_000),
            expires_at: Timestamp::from_millis(NOW + 120_000),
            confirmation: None,
            actor_chain: Some(&existing_chain),
        })
        .unwrap();
        let sig = URL_SAFE_NO_PAD.encode(server_sk.sign(input.as_bytes()));
        let subject_at = format!("{input}.{sig}");

        let stored = ClientTokenGrant::new_non_interactive(
            GrantId::new([0xC2; 16]),
            exchanger_cid,
            TokenSubject::Principal(alice),
            NonInteractiveGrantKind::TokenExchange,
            GrantedPermissions::from_scope(scope).unwrap(),
            aud,
            TokenHash::from_token_id(&tid),
            Timestamp::from_millis(NOW - 5_000),
            Timestamp::from_millis(NOW + 120_000),
        )
        .with_actor_chain(Some(existing_chain));
        assert_eq!(
            block_on(grants.issue_client_token(stored)).unwrap(),
            Creation::Created
        );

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

        let basic = format!("Basic {}", STANDARD.encode("spiffe-exchanger:sec-long"));
        let body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={subject_at}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
        );
        let decision = block_on(exchange_token(&caps, Some(&basic), None, &body))
            .expect("long SPIFFE and CIMD actor subjects must not produce a Fault");
        let issued = decision
            .outcome
            .granted()
            .and_then(TokenOutcome::into_issued)
            .expect("exchange must issue token");

        let verified = VerifiedAccessToken::verify(
            issued.access_token().as_str(),
            &issuer,
            &server_jwks,
            Timestamp::from_millis(NOW),
        )
        .expect("issued access token with >256-byte SPIFFE and CIMD act chain verifies");
        let act = verified.act().expect("act chain present");
        assert_eq!(act.depth(), 2);
        assert_eq!(act.actors()[0].sub(), long_spiffe.as_str());
        assert_eq!(act.actors()[1], inner_actor);
        assert_eq!(
            ActorChain::from_json_value(&act.to_json_value()),
            Ok(act.clone())
        );
    }

    #[test]
    fn local_access_token_subject_rejects_unrelated_client_and_audience() {
        use crate::entropy::TokenId;
        use crate::grant::GrantId;
        use crate::principal::PrincipalId;

        let server_sk = carozo_crypto::Es256SigningKey::from_scalar([91u8; 32]).unwrap();
        let (sx, sy) = server_sk.public_key().coordinates();
        let server_kid = KeyId::parse("srv-aud-bind").unwrap();
        let server_jwks =
            PublicKeySet::single(PublicKey::es256(server_kid.clone(), sx, sy).unwrap());

        let make_workload = |id: &str, secret: &str, aud: &str| {
            let mut spec = ClientSpec::service(
                ClientId::parse(id).unwrap(),
                Scope::parse("orders:read").unwrap(),
                Audience::parse(&[aud]).unwrap(),
                ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(secret.as_bytes())),
            );
            spec.allowed_grants = AllowedGrants::token_exchange_only();
            spec.delegation_policy =
                Some(DelegationPolicy::new(true, Vec::new(), 4, None, None).unwrap());
            Client::build(spec).unwrap()
        };

        let orders_workload = make_workload("orders-svc", "sec-orders", "https://orders.example");
        let billing_workload =
            make_workload("billing-svc", "sec-billing", "https://billing.example");

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let policy = default_policy();
        let clients = FixtureClients::new(vec![orders_workload, billing_workload]);
        let grants = FixtureGrants::new();
        let signer = Es256Signer(server_sk.clone());
        let active_key = ActiveSigningKey::new(server_kid.clone(), Algorithm::Es256);
        let key_dir = FixtureKeys::published(server_jwks);
        let trusted_issuers = FixtureTrustedIssuers::empty();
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

        let sign_at = |cid: &str, aud_str: &str, tid_byte: u8| {
            let cid_val = crate::client::ClientIdentifier::parse_protocol(cid).unwrap();
            let tid = TokenId::new([tid_byte; 16]);
            let scope = Scope::parse("orders:read").unwrap();
            let aud = Audience::parse(&[aud_str]).unwrap();
            let alice = PrincipalId::parse("alice").unwrap();
            let input = jwt::access_token_signing_input(&AccessTokenClaims {
                subject: &TokenSubject::Principal(alice.clone()),
                client_id: &cid_val,
                audience: &aud,
                effective_scope: &scope,
                authorization_details: None,
                auth_time: None,
                auth_strength: None,
                token_id: tid,
                issuer: &issuer,
                key: &server_kid,
                algorithm: Algorithm::Es256,
                issued_at: Timestamp::from_millis(NOW - 5_000),
                expires_at: Timestamp::from_millis(NOW + 120_000),
                confirmation: None,
                actor_chain: None,
            })
            .unwrap();
            let sig = URL_SAFE_NO_PAD.encode(server_sk.sign(input.as_bytes()));
            let compact = format!("{input}.{sig}");
            let stored = ClientTokenGrant::new_non_interactive(
                GrantId::new([tid_byte; 16]),
                cid_val,
                TokenSubject::Principal(alice),
                NonInteractiveGrantKind::TokenExchange,
                GrantedPermissions::from_scope(scope).unwrap(),
                aud,
                TokenHash::from_token_id(&tid),
                Timestamp::from_millis(NOW - 5_000),
                Timestamp::from_millis(NOW + 120_000),
            );
            assert_eq!(
                block_on(grants.issue_client_token(stored)).unwrap(),
                Creation::Created
            );
            compact
        };

        // Token minted for `third-party-app` targeting `https://unrelated.example`.
        let unrelated_at = sign_at("third-party-app", "https://unrelated.example", 0xE1);
        // Token minted for `third-party-app` targeting `https://orders.example`.
        let delegated_orders_at = sign_at("third-party-app", "https://orders.example", 0xE2);
        // Token minted directly for `billing-svc` targeting `https://unrelated.example`.
        let own_client_at = sign_at("billing-svc", "https://unrelated.example", 0xE3);

        let basic_orders = format!("Basic {}", STANDARD.encode("orders-svc:sec-orders"));
        let basic_billing = format!("Basic {}", STANDARD.encode("billing-svc:sec-billing"));

        // 1. Unrelated client + unrelated audience fails closed with invalid_grant.
        let unrelated_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={unrelated_at}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
        );
        let unrelated_res = block_on(exchange_token(
            &caps,
            Some(&basic_orders),
            None,
            &unrelated_body,
        ))
        .unwrap();
        assert_eq!(unrelated_res.outcome.denial(), Some(INVALID_GRANT));

        // 2. Unrelated client whose audience does not overlap `billing-svc` fails closed.
        let cross_aud_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={delegated_orders_at}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
        );
        let cross_aud_res = block_on(exchange_token(
            &caps,
            Some(&basic_billing),
            None,
            &cross_aud_body,
        ))
        .unwrap();
        assert_eq!(cross_aud_res.outcome.denial(), Some(INVALID_GRANT));

        // 3. Service-to-service delegation targeting `orders-svc`'s registered audience succeeds.
        let delegated_res = block_on(exchange_token(
            &caps,
            Some(&basic_orders),
            None,
            &cross_aud_body,
        ))
        .unwrap();
        assert!(delegated_res.outcome.is_granted());

        // 4. Caller exchanging its own access token succeeds even when `aud` differs.
        let own_body = format!(
            "grant_type={GRANT_TYPE_TOKEN_EXCHANGE}&subject_token={own_client_at}&subject_token_type={TOKEN_TYPE_ACCESS_TOKEN}"
        );
        let own_res =
            block_on(exchange_token(&caps, Some(&basic_billing), None, &own_body)).unwrap();
        assert!(own_res.outcome.is_granted());
    }
}
