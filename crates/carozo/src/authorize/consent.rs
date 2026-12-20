//! The consent decision step of the authorization code grant.

use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::caps::{ConsentCaps, ConsentInspectCaps};
use crate::digest::{CodeHash, SessionHash};
use crate::entropy::AuthorizationCode;
use crate::fault::Fault;
use crate::grant::{CodeBinding, Consent, Grant};
use crate::issuer::Issuer;
use crate::outcome::{ErrorCode, ProtocolError};
use crate::port::{Creation, Recognized, Retrieved};
use crate::redirect::Redirect;
use crate::session::{ClientState, ParkedHandle, ParkedStep};
use crate::signin::HANDLE_FIELD;
use crate::wire::Form;

use super::{
    AuthorizationError, ConsentPrompt, INVALID_AUTHORIZATION_DETAILS, INVALID_REQUEST,
    INVALID_SCOPE, INVALID_TARGET, check_client_usable,
};

/// The form field that carries the consent decision.
///
/// The consent form writes this field and the consent use case reads it, so the
/// field that the page writes and the field that the use case reads cannot
/// disagree. The value names a decision, never a permission: the person approves
/// or denies the request as a whole, and this build offers no partial grant.
pub const DECISION_FIELD: &str = "decision";

/// The decision value that approves the request.
const DECISION_APPROVE: &str = "approve";

/// The decision value that denies the request.
const DECISION_DENY: &str = "deny";

/// The decision that the consent form submitted.
///
/// The enum is closed, so a value outside the two spellings names no decision
/// and the use case refuses the body rather than reading it as either one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Choice {
    /// The person approved the request.
    Approve,
    /// The person denied the request.
    Deny,
}

impl Choice {
    /// Parses the submitted value.
    ///
    /// # Security invariant
    ///
    /// The comparison is exact, so no case variant, no prefix, and no decorated
    /// value selects a decision. An unrecognized value produces no choice, so a
    /// misspelling cannot silently approve a request.
    fn parse(value: &str) -> Option<Choice> {
        match value {
            DECISION_APPROVE => Some(Choice::Approve),
            DECISION_DENY => Some(Choice::Deny),
            _ => None,
        }
    }
}

/// The redirect that the browser follows when the person approved.
///
/// The value carries the registered redirect, the code, the client state, and
/// the issuer. The adapter builds the `Location` header from it and answers with
/// status 303.
///
/// # Security invariant
///
/// The redirect is the value that the authorization request matched against the
/// registration, so the response cannot reach a destination that the client did
/// not register. The code is the value that the grant holds the digest of, so
/// the browser receives a value that redeems once. The issuer is the configured
/// identifier, which RFC 9207 section 2 requires in every authorization
/// response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentRedirect {
    redirect: Redirect,
    code: AuthorizationCode,
    state: Option<ClientState>,
    issuer: Issuer,
}

impl ConsentRedirect {
    /// Creates the approved response.
    ///
    /// # Security invariant
    ///
    /// The constructor is crate visible, so a caller outside this crate cannot
    /// assemble a redirect that carries a destination or a code that this
    /// server did not produce.
    fn new(
        redirect: Redirect,
        code: AuthorizationCode,
        state: Option<ClientState>,
        issuer: Issuer,
    ) -> ConsentRedirect {
        ConsentRedirect {
            redirect,
            code,
            state,
            issuer,
        }
    }

    /// Returns the registered redirect that the browser follows.
    ///
    /// # Security invariant
    ///
    /// The value passed the registered matcher, so a response built from it
    /// cannot reach an unregistered host.
    #[must_use]
    pub fn redirect(&self) -> &Redirect {
        &self.redirect
    }

    /// Returns the authorization code that the redirect carries.
    ///
    /// # Security invariant
    ///
    /// The value is minted by the entropy capability and the grant holds only
    /// its digest, so a log line renders a placeholder and the store holds
    /// nothing that redeems.
    #[must_use]
    pub fn code(&self) -> &AuthorizationCode {
        &self.code
    }

    /// Returns the client state, when the authorization request carried one.
    ///
    /// # Security invariant
    ///
    /// The value is the one that the request carried, so the response returns
    /// the state that the client sent and cannot invent one.
    #[must_use]
    pub fn state(&self) -> Option<&ClientState> {
        self.state.as_ref()
    }

    /// Returns the identifier of this deployment.
    ///
    /// # Security invariant
    ///
    /// The value is the configured issuer byte for byte, so the client can
    /// compare it with the issuer that it sent the request to and detect a
    /// mix-up.
    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }
}

/// What the consent endpoint returns.
///
/// One variant carries the approved redirect and the other carries the denied
/// redirect as an [`AuthorizationError`] with `access_denied`. A refusal of the
/// submitted form is a protocol denial on the outcome channel, so it never
/// reaches this type.
///
/// # Security invariant
///
/// Only the approved variant carries a code, so a caller cannot turn a denial
/// into an approval and cannot read one variant as the other. Neither variant
/// carries received text beyond the validated client state, so a rendering layer
/// cannot reflect a submitted value into the `Location` header.
///
/// ```compile_fail,E0308
/// # use carozo::{AuthorizationError, ConsentOutcome, ConsentRedirect};
/// // A denial carries no code, so a caller cannot read one as an approval.
/// fn approved(outcome: ConsentOutcome) -> Option<ConsentRedirect> {
///     match outcome {
///         ConsentOutcome::Denied(denied) => Some(denied),
///         ConsentOutcome::Redirect(redirect) => Some(redirect),
///     }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsentOutcome {
    /// The person approved, and the browser returns to the client with a code.
    Redirect(ConsentRedirect),
    /// The person denied, and the browser returns to the client with an error.
    Denied(AuthorizationError),
}

impl ConsentOutcome {
    /// Returns the approved redirect, and `None` for a denial.
    ///
    /// # Security invariant
    ///
    /// A denial produces no approved response, so an adapter that renders the
    /// result of this method cannot turn a refusal into a code.
    #[must_use]
    pub fn redirect(self) -> Option<ConsentRedirect> {
        match self {
            ConsentOutcome::Redirect(redirect) => Some(redirect),
            ConsentOutcome::Denied(_) => None,
        }
    }

    /// Returns the denied redirect, and `None` for an approval.
    ///
    /// # Security invariant
    ///
    /// An approval produces no denied response, so a caller that renders the
    /// error cannot report an approved grant as refused.
    #[must_use]
    pub fn denial(self) -> Option<AuthorizationError> {
        match self {
            ConsentOutcome::Redirect(_) => None,
            ConsentOutcome::Denied(denied) => Some(denied),
        }
    }

    /// Reports whether the person approved.
    ///
    /// # Security invariant
    ///
    /// The predicate reads the variant and never a field, so a caller selects
    /// the rendering path before it consumes the outcome.
    #[must_use]
    pub const fn is_redirect(&self) -> bool {
        matches!(self, ConsentOutcome::Redirect(_))
    }

    /// Reports whether the person denied.
    ///
    /// # Security invariant
    ///
    /// The predicate names the denial variant, so a caller that records the
    /// refusal cannot miss it by reading an approval.
    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self, ConsentOutcome::Denied(_))
    }
}

/// Answers the consent form with a redirect that carries a code or an error.
///
/// The function reads a parsed consent [`Form`], consumes the parked request,
/// and either creates the grant and mints a code or returns the denial. The
/// module documentation states the check order of both use cases.
///
/// # Security invariant
///
/// The parked request is consumed before the grant is created, so one submitted
/// handle produces at most one grant and a replayed submit names no live
/// request. The client, the scope set, the challenge, and the redirect come from
/// the parked request, and the principal comes from
/// [`ParkedStep::AwaitingConsent`], so the form cannot widen the grant or name
/// another principal. The audience comes from the registration, which is the
/// same value that the authorization request validated. The grant stores the
/// digest of the code and never the code.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with the capability name `sessions`,
/// `client_lookup`, `grants`, or `entropy` when the corresponding capability
/// cannot be reached, and [`Fault::Invariant`] when an expiry leaves the
/// representable range or when the minted code digest already names a grant. A
/// protocol refusal is an outcome and never a fault.
pub async fn decide(
    caps: &ConsentCaps<'_>,
    form: &Form<'_>,
) -> Result<Decision<ConsentOutcome>, Fault> {
    // A value that is not a minted handle names no request.
    let Some(handle) = form
        .value(HANDLE_FIELD)
        .and_then(|raw| ParkedHandle::parse(raw).ok())
    else {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::parked_request_unknown());
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };

    // The decision is read before the request is consumed, so a body that names
    // no decision leaves the parked request for the next submit.
    let Some(choice) = form.value(DECISION_FIELD).and_then(Choice::parse) else {
        return Ok(Decision::denied(INVALID_REQUEST, AuditTrail::empty()));
    };

    let retrieved = caps
        .sessions
        .consume(handle, caps.now)
        .await
        .map_err(|_| Fault::unavailable("sessions"))?;
    let Retrieved::Found(request) = retrieved else {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::parked_request_unknown());
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };

    // Only `ParkedStep::AwaitingConsent` carries an authenticated principal and
    // authentication context, so a request at another step cannot be approved
    // or denied on the principal's behalf.
    let ParkedStep::AwaitingConsent { subject, auth } = request.step() else {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::parked_request_wrong_step(
            request.step().clone(),
        ));
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };

    if choice == Choice::Deny {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::consent_denied(request.client(), subject));
        return Ok(Decision::granted(
            ConsentOutcome::Denied(AuthorizationError::new(
                request.redirect().clone(),
                ProtocolError::new(ErrorCode::AccessDenied),
                request.state().cloned(),
                caps.issuer.clone(),
            )),
            audit,
        ));
    }

    // Resolve the client through the static registry or dynamic CIMD resolver.
    // A client deleted or whose metadata document disappeared between
    // authorization and consent fails closed on the protocol outcome channel.
    let mut audit = AuditTrail::empty();
    let Some(client) = crate::cimd::resolve_client(
        caps.issuer,
        caps.clients,
        caps.client_metadata,
        request.client(),
        caps.now,
        &mut audit,
    )
    .await?
    else {
        audit.push(AuditEvent::client_refused());
        if request.client().is_metadata_url() {
            return Ok(Decision::denied(
                ProtocolError::new(ErrorCode::InvalidClient),
                audit,
            ));
        }
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };
    if !check_client_usable(&client, caps.now, &mut audit) {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    }

    // Re-validate grant type, redirect URI, and scopes against the current
    // client registration so policy changes between authorization and consent
    // never mint a code for an unregistered redirect or revoked scope.
    if !client.allowed_grants().has_authorization_code() {
        audit.push(AuditEvent::client_refused());
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    }
    let Some(redirect) = client
        .redirects()
        .and_then(|registered| registered.matches(request.redirect().as_str()))
    else {
        audit.push(AuditEvent::redirect_refused(&client));
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };
    if !request.scopes().is_subset_of(client.scopes()) {
        audit.push(AuditEvent::scope_refused(&client));
        return Ok(Decision::granted(
            ConsentOutcome::Denied(AuthorizationError::new(
                redirect,
                INVALID_SCOPE,
                request.state().cloned(),
                caps.issuer.clone(),
            )),
            audit,
        ));
    }

    let grant_audience = match request.requested_audience() {
        Some(requested) => {
            if !requested.is_subset_of(client.audience()) {
                audit.push(AuditEvent::consent_denied(request.client(), subject));
                return Ok(Decision::granted(
                    ConsentOutcome::Denied(AuthorizationError::new(
                        request.redirect().clone(),
                        INVALID_TARGET,
                        request.state().cloned(),
                        caps.issuer.clone(),
                    )),
                    audit,
                ));
            }
            requested.clone()
        }
        None => client.audience().clone(),
    };

    if let Some(details) = request.authorization_details()
        && details
            .validate_for_client(client.authorization_details_types(), &grant_audience)
            .is_err()
    {
        audit.push(AuditEvent::authorization_details_refused(request.client()));
        return Ok(Decision::granted(
            ConsentOutcome::Denied(AuthorizationError::new(
                request.redirect().clone(),
                INVALID_AUTHORIZATION_DETAILS,
                request.state().cloned(),
                caps.issuer.clone(),
            )),
            audit,
        ));
    }

    let code = caps
        .entropy
        .authorization_code()
        .map_err(Fault::Unavailable)?;
    let expires_at = caps
        .now
        .checked_add(caps.policy.authorization_code_lifetime())
        .ok_or(Fault::invariant(
            "the code expiry leaves the representable range",
        ))?;
    let consent = Consent::new(
        request.client().clone(),
        subject.clone(),
        request.permissions().clone(),
        grant_audience,
    );
    let grant = Grant::new(
        caps.entropy.grant_id().map_err(Fault::Unavailable)?,
        consent,
        CodeHash::from_code(&code),
        CodeBinding::new(request.challenge().clone(), request.redirect().clone())
            .with_dpop_jkt(request.dpop_jkt().cloned()),
        caps.now,
        expires_at,
    )
    .with_oidc(request.nonce().cloned(), auth.auth_time())
    .with_auth_strength(auth.auth_strength());
    match caps
        .grants
        .create(grant)
        .await
        .map_err(|_| Fault::unavailable("grants"))?
    {
        Creation::Created => {}
        Creation::Duplicate => {
            return Err(Fault::invariant(
                "the minted code names a grant that the store already holds",
            ));
        }
    }

    audit.push(AuditEvent::consent_granted(request.client(), subject));
    Ok(Decision::granted(
        ConsentOutcome::Redirect(ConsentRedirect::new(
            request.redirect().clone(),
            code,
            request.state().cloned(),
            caps.issuer.clone(),
        )),
        audit,
    ))
}

/// Inspects a live parked consent request bound to an authenticated session
/// without consuming the handle or mutating stored state.
///
/// # Security invariant
///
/// Verifies both that `session` names a live session at `caps.now` and that
/// `handle` names a live parked request at [`ParkedStep::AwaitingConsent`]
/// whose recorded subject equals the session principal. Any absence, expiry,
/// wrong step, or principal mismatch fails closed with `invalid_request` and
/// emits [`AuditEvent::parked_request_unknown`]. Never consumes `handle`, never
/// extends the session, and never exposes another principal's consent prompt.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability `"sessions"` when the session
/// store fails, or [`Fault::Invariant`] when the store violates the
/// [`crate::Sessions::parked_consent`] contract by returning a request outside
/// [`ParkedStep::AwaitingConsent`].
pub async fn inspect_consent(
    caps: &ConsentInspectCaps<'_>,
    handle: ParkedHandle,
    session: SessionHash,
) -> Result<Decision<ConsentPrompt>, Fault> {
    let mut audit = AuditTrail::empty();
    let live_session = match caps
        .sessions
        .lookup(session, caps.now)
        .await
        .map_err(|_| Fault::unavailable("sessions"))?
    {
        Recognized::Live(live) => live,
        Recognized::Unknown => {
            audit.push(AuditEvent::parked_request_unknown());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        }
    };

    let Some(request) = caps
        .sessions
        .parked_consent(handle.clone(), caps.now)
        .await
        .map_err(|_| Fault::unavailable("sessions"))?
    else {
        audit.push(AuditEvent::parked_request_unknown());
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };

    let ParkedStep::AwaitingConsent { subject, .. } = request.step() else {
        return Err(Fault::invariant(
            "parked_consent returned a request outside AwaitingConsent",
        ));
    };

    if subject != live_session.principal() {
        audit.push(AuditEvent::parked_request_unknown());
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    }

    Ok(Decision::granted(
        ConsentPrompt::new(
            handle,
            request.client().clone(),
            request.scopes().clone(),
            request.authorization_details().cloned(),
            caps.issuer.clone(),
            subject.clone(),
        ),
        audit,
    ))
}
