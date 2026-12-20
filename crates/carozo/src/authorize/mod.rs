//! The authorization request, and the decision that begins the code flow.
//!
//! This module is the first use case of the authorization code grant. It reads
//! one request, decides whether it can be shown to a person, and either parks
//! the request for the sign-in form or refuses it. It also holds the consent
//! decision, which consumes the parked request and returns the redirect that the
//! browser follows. The sign-in step and the code exchange are separate use
//! cases, and this module implements neither of them.
//!
//! # The Checks and Their Order
//!
//! The use case runs the checks in one order, and the order is part of the
//! decision because the audit trail records it, and because it decides whether
//! the answer can reach the client through the redirect:
//!
//! 1. The wire parser decodes the parameters. Only `resource` can repeat.
//!    A singleton without a value counts as omitted (RFC 6749 section 3.1).
//! 2. `client_id` parses and resolves in the registry. A missing, malformed, or
//!    unknown value is `invalid_request` and carries no redirect.
//! 3. The request is recorded as received, against the registered client.
//! 4. `redirect_uri` matches a registered value, or the request omits it while
//!    the client registered exactly one value. Anything else is
//!    `invalid_request` and carries no redirect. This check runs before every
//!    later one, so no value from the request reaches a redirect before the
//!    client and the redirect have validated.
//! 5. `state` is present or absent, and a present value is well formed. This
//!    check runs first among the values that an error response carries, because
//!    RFC 6749 section 4.1.2.1 makes `state` REQUIRED in an error response when
//!    the request carried one, so the parameter must be parsed before any error
//!    response can be built.
//! 6. `response_type` is `code`. An absent value is `invalid_request` and any
//!    other value is `unsupported_response_type` (RFC 6749 sections 3.1.1 and
//!    4.1.2.1).
//! 7. `code_challenge` is present and well formed, and `code_challenge_method`
//!    is present and equal to `S256`.
//! 8. `scope` is a subset of the registered set. An omitted scope takes the
//!    registered set as the documented default (RFC 6749 section 3.3 permits a
//!    documented default, and the consent step shows the resulting set to the
//!    person who grants it).
//! 9. If the request permits interaction and the session meets the sign-in
//!    requirements, the core extends the session and parks the request at
//!    [`crate::ParkedStep::AwaitingConsent`]. It records
//!    [`AuditEvent::SessionResumed`] and returns [`AuthorizeOutcome::Consent`].
//!    If the principal needs to sign in, the core parks the interactive request
//!    at [`crate::ParkedStep::AwaitingSignIn`] and returns
//!    [`AuthorizeOutcome::Form`].
//!
//! Every parameter that the checks do not name is ignored, and no ignored value
//! reaches a decision or a record. A parameter that appears twice never reaches
//! a check, because the parser refuses the whole input.
//!
//! # The Consent Decision
//!
//! [`decide`] reads a parsed consent [`Form`] and runs a shorter order:
//!
//! 1. The submitted handle parses. A value that is not a minted handle names no
//!    request, and the answer is `invalid_request` with no destination.
//! 2. The submitted decision is `approve` or `deny`, compared exactly. This check
//!    runs before the request is consumed, so a body that names no decision
//!    leaves the parked request for the next submit.
//! 3. The session store consumes the handle. A handle that names no live request
//!    is `invalid_request`, and the trail records it.
//! 4. The consumed request must be at [`crate::ParkedStep::AwaitingConsent`],
//!    which carries the authenticated principal. The core rejects a request at
//!    [`crate::ParkedStep::AwaitingSignIn`] with `invalid_request` and records
//!    that step in the trail.
//! 5. A denial returns [`ConsentOutcome::Denied`] carrying an
//!    [`AuthorizationError`] with `access_denied` and creates no grant.
//! 6. An approval resolves the registration for the audience, mints a code and a
//!    grant identifier, and creates the grant. The grant records the client, the
//!    principal, the granted scope, the audience, the code digest, the challenge,
//!    the redirect value, and the expiry that the policy produced.
//!
//! The store consumes the request in step 3 and the step is read afterwards, so a
//! submit that names a request at another step discards that request. The
//! direction is safe: nothing is granted, and the browser obtains a new parked
//! request by asking for authorization again.
//!
//! # The Two Refusals and Their Answers
//!
//! Two refusal channels exist, matching the distinction that RFC 6749 section
//! 4.1.2.1 draws.
//!
//! [`crate::Outcome::Denied`] holds a [`ProtocolError`] and no destination. It
//! answers the cases that the specification says must not redirect: a malformed
//! query, an unknown client, and a redirect URI that does not match a
//! registered value. In those cases the request supplies the address that a
//! redirect would use, RFC 6749 section 4.1.2.1 states that the server MUST NOT
//! automatically redirect the user-agent to an invalid redirection URI, and RFC
//! 9700 section 2.1 forbids forwarding a browser to an address that the request
//! supplied. An adapter renders this outcome as status 400 with no `Location`
//! header.
//!
//! [`AuthorizeOutcome::Redirected`] holds an [`AuthorizationError`]: the matched
//! [`Redirect`], the closed error code, the validated `ClientState` when the
//! request carried one, and the configured [`Issuer`]. Every refusal that follows
//! the redirect check produces this outcome, because RFC 6749 section 4.1.2.1
//! requires the error in the redirect once the client and the redirect URI have
//! validated. The destination is the value that the registered matcher accepted
//! and never the received text, the state is a value that a parser accepted, the
//! issuer is the configured value, and the error is one closed code, so the
//! redirect carries nothing that could reach an unregistered host or add a
//! parameter.
//!
//! # Security invariant
//!
//! The form holds no received text beyond the validated client state. It holds
//! the registered client identifier, a scope set that is a subset of the
//! registration, the validated client state, the minted handle, and the
//! configured issuer. The 400 refusal holds one closed error code and no
//! destination. The redirecting refusal holds the destination that the
//! registered matcher accepted, the validated client state, the configured
//! issuer, and one closed error code. A value that any parser refused therefore
//! reaches neither the page, the redirect, nor the trail, and the use case
//! consumes no entropy until every check has passed.

mod consent;
#[cfg(test)]
mod tests;

use crate::audience::Audience;
use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::authorization_details::{
    AUTHORIZATION_DETAILS_FIELD, AuthorizationDetails, GrantedPermissions,
};
use crate::caps::AuthorizeCaps;
use crate::client::{Client, ClientIdentifier, ClientStatus};
use crate::digest::{ParHandleHash, SessionHash};
use crate::fault::Fault;
use crate::issuer::Issuer;
use crate::key::JwkThumbprint;
use crate::mfa::{ACR_VALUES_FIELD, Acr, AcrValues};
use crate::outcome::{ErrorCode, ProtocolError};
use crate::par::{DPOP_JKT_FIELD, ParLookup, ParRequestUri, REQUEST_URI_FIELD};
use crate::port::{Creation, Recognized};
use crate::principal::PrincipalId;
use crate::redirect::Redirect;
use crate::scope::Scope;
use crate::session::{
    AuthContext, CODE_CHALLENGE_METHOD_S256, Challenge, ClientState, MaxAge, Nonce, ParkedHandle,
    ParkedRequest, PromptSet,
};
use crate::time::Timestamp;
use crate::token::{CLIENT_ID_FIELD, RESOURCE_FIELD};
use crate::wire::{Form, WireError};

pub use consent::{ConsentOutcome, ConsentRedirect, DECISION_FIELD, decide, inspect_consent};

/// The response type that this build issues.
///
/// RFC 6749 section 3.1.1 defines `code` as the authorization-code response
/// type, and it is the only value that this server understands.
pub(crate) const RESPONSE_TYPE_CODE: &str = "code";

/// The denial that a malformed or incomplete request produces.
///
/// RFC 6749 section 4.1.2.1 defines `invalid_request` as a missing required
/// parameter, an invalid parameter value, a repeated parameter, or a value that
/// the server otherwise cannot read.
pub(super) const INVALID_REQUEST: ProtocolError = ProtocolError::new(ErrorCode::InvalidRequest);

/// The denial that a malformed or unregistered scope produces.
///
/// RFC 6749 section 4.1.2.1 defines `invalid_scope` as a scope that is invalid,
/// unknown, or malformed.
pub(super) const INVALID_SCOPE: ProtocolError = ProtocolError::new(ErrorCode::InvalidScope);

/// The denial that a response type other than `code` produces.
///
/// RFC 6749 section 4.1.2.1 defines `unsupported_response_type` for a response
/// type that the server does not support.
const UNSUPPORTED_RESPONSE_TYPE: ProtocolError =
    ProtocolError::new(ErrorCode::UnsupportedResponseType);

/// The denial that a malformed or unauthorized RFC 8707 `resource` indicator
/// produces.
pub(super) const INVALID_TARGET: ProtocolError = ProtocolError::new(ErrorCode::InvalidTarget);

/// The denial that malformed, unauthorized, or broadening RFC 9396
/// `authorization_details` produce.
pub(super) const INVALID_AUTHORIZATION_DETAILS: ProtocolError =
    ProtocolError::new(ErrorCode::InvalidAuthorizationDetails);

/// The denial that RFC 9470 produces when authentication strength requirements
/// cannot be satisfied.
const UNMET_AUTHENTICATION_REQUIREMENTS: ProtocolError =
    ProtocolError::new(ErrorCode::UnmetAuthenticationRequirements);

/// What the authorization endpoint returns on the granted channel of
/// [`Decision`].
///
/// One variant carries the sign-in form, one carries the consent prompt when an
/// existing session resumed directly at consent, and one carries the error
/// response that redirects to the registered client. Refusals that must not
/// redirect travel on [`crate::Outcome::Denied`] rather than inside this enum.
///
/// # Security invariant
///
/// Every variant holds validated domain values and never raw received text. The
/// redirecting refusal holds the destination that the registered matcher
/// accepted, the validated client state, the configured issuer, and one closed
/// error code, so a caller that renders it reaches a registered host alone.
///
/// ```compile_fail,E0308
/// # use carozo::{AuthorizeForm, AuthorizeOutcome, ConsentPrompt};
/// // An outcome is one of three distinct branches, so a consent prompt cannot
/// // be bound as a sign-in form.
/// fn as_form(outcome: AuthorizeOutcome) -> Option<AuthorizeForm> {
///     match outcome {
///         AuthorizeOutcome::Form(form) => Some(form),
///         AuthorizeOutcome::Consent(prompt) => Some(prompt),
///         AuthorizeOutcome::Redirected(_) => None,
///     }
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthorizeOutcome {
    /// No live session was resumed, and the sign-in page renders this value.
    Form(AuthorizeForm),
    /// A live session was resumed, and the consent page renders this value.
    Consent(ConsentPrompt),
    /// The client and the redirect validated, so the adapter answers with a
    /// redirect that carries this error response.
    Redirected(AuthorizationError),
}

impl AuthorizeOutcome {
    /// Returns the sign-in form when the request parked at sign-in, and `None`
    /// otherwise.
    ///
    /// # Security invariant
    ///
    /// A consent resumption or redirecting refusal produces no sign-in form, so
    /// an adapter that renders the result cannot present the wrong step.
    #[must_use]
    pub fn form(self) -> Option<AuthorizeForm> {
        match self {
            AuthorizeOutcome::Form(form) => Some(form),
            AuthorizeOutcome::Consent(_) | AuthorizeOutcome::Redirected(_) => None,
        }
    }

    /// Returns the consent prompt when a live session resumed directly at
    /// consent, and `None` otherwise.
    ///
    /// # Security invariant
    ///
    /// Only a verified live session produces a [`ConsentPrompt`], carrying the
    /// subject from the session store rather than from request parameters.
    #[must_use]
    pub fn consent(self) -> Option<ConsentPrompt> {
        match self {
            AuthorizeOutcome::Consent(prompt) => Some(prompt),
            AuthorizeOutcome::Form(_) | AuthorizeOutcome::Redirected(_) => None,
        }
    }

    /// Returns the error response when the refusal has a destination, and
    /// `None` otherwise.
    ///
    /// # Security invariant
    ///
    /// The value carries the destination that the registered matcher accepted,
    /// so a caller that redirects with it reaches a host that the operator
    /// registered and no other one. It carries the validated state and the
    /// configured issuer, so the location holds no value that this server did
    /// not check or produce.
    #[must_use]
    pub fn redirected(self) -> Option<AuthorizationError> {
        match self {
            AuthorizeOutcome::Redirected(error) => Some(error),
            AuthorizeOutcome::Form(_) | AuthorizeOutcome::Consent(_) => None,
        }
    }

    /// Reports whether the outcome carries a sign-in form.
    ///
    /// # Security invariant
    ///
    /// The predicate reads the variant and never a field, so a caller selects
    /// the rendering path before it consumes the outcome.
    #[must_use]
    pub const fn is_form(&self) -> bool {
        matches!(self, AuthorizeOutcome::Form(_))
    }

    /// Reports whether the outcome carries a resumed consent prompt.
    ///
    /// # Security invariant
    ///
    /// The predicate reads the variant and never a field, so a caller selects
    /// the consent rendering path before consuming the outcome.
    #[must_use]
    pub const fn is_consent(&self) -> bool {
        matches!(self, AuthorizeOutcome::Consent(_))
    }

    /// Reports whether the outcome carries a refusal that redirects.
    ///
    /// # Security invariant
    ///
    /// The predicate names the redirecting variant, so a caller that builds a
    /// `Location` header cannot miss it and answer status 400 instead.
    #[must_use]
    pub const fn is_redirected(&self) -> bool {
        matches!(self, AuthorizeOutcome::Redirected(_))
    }
}

/// The values that the consent page renders when a live session resumes
/// directly from [`begin`].
///
/// # Security invariant
///
/// Every field is a validated domain value: the handle comes from the entropy
/// capability, the client identifier and scope set come from the validated
/// authorization request, the issuer is the configured deployment identifier,
/// and the subject comes from the live session in the session store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentPrompt {
    handle: ParkedHandle,
    client: ClientIdentifier,
    scopes: Scope,
    authorization_details: Option<AuthorizationDetails>,
    issuer: Issuer,
    subject: PrincipalId,
}

impl ConsentPrompt {
    /// Constructs a validated consent prompt for a live parked request.
    ///
    /// # Security invariant
    ///
    /// Crate-private so only authorization and consent-inspection use cases can
    /// assemble prompts from validated parked requests and authenticated
    /// sessions.
    pub(crate) fn new(
        handle: ParkedHandle,
        client: ClientIdentifier,
        scopes: Scope,
        authorization_details: Option<AuthorizationDetails>,
        issuer: Issuer,
        subject: PrincipalId,
    ) -> ConsentPrompt {
        ConsentPrompt {
            handle,
            client,
            scopes,
            authorization_details,
            issuer,
            subject,
        }
    }

    /// Returns the handle that names the parked request at the consent step.
    ///
    /// # Security invariant
    ///
    /// The entropy capability mints the handle. The session store associates
    /// it with the request at [`crate::ParkedStep::AwaitingConsent`].
    #[must_use]
    pub fn handle(&self) -> &ParkedHandle {
        &self.handle
    }

    /// Returns the identifier of the client that asked.
    ///
    /// # Security invariant
    ///
    /// The value comes from the client registry or metadata resolver rather
    /// than raw request text.
    #[must_use]
    pub fn client(&self) -> &ClientIdentifier {
        &self.client
    }

    /// Returns the scope set that the principal is asked to grant.
    ///
    /// # Security invariant
    ///
    /// Every token belongs to the client's registered scope set.
    #[must_use]
    pub fn scopes(&self) -> &Scope {
        &self.scopes
    }

    /// Returns the validated RFC 9396 `authorization_details` that the
    /// principal is asked to approve, when present.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.authorization_details.as_ref()
    }

    /// Returns the identifier of this deployment.
    ///
    /// # Security invariant
    ///
    /// The value is the configured issuer byte for byte.
    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// Returns the authenticated principal from the resumed session.
    ///
    /// # Security invariant
    ///
    /// The value comes from the live session returned by the session store and
    /// never from request parameters.
    #[must_use]
    pub fn subject(&self) -> &PrincipalId {
        &self.subject
    }
}

/// The authorization error response that the browser returns to the client.
///
/// The value carries the registered redirect, one closed error code, the
/// validated client state, and the issuer. An adapter builds the `Location`
/// header from it and answers with status 303, which RFC 6749 section 4.1.2.1
/// describes for an error that the server sends through the redirect.
///
/// # Security invariant
///
/// The redirect is the value that the authorization request matched against the
/// registration, so the response cannot reach a destination that the client did
/// not register. The state is the validated value that the request carried, so
/// the response returns what the client sent and cannot invent one. The error is
/// one closed code, so the location discloses no reason beyond the code. The
/// issuer is the configured identifier, which RFC 9207 section 2 requires in
/// every authorization response, in the success and in the error alike.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizationError {
    redirect: Redirect,
    error: ProtocolError,
    state: Option<ClientState>,
    issuer: Issuer,
}

impl AuthorizationError {
    /// Creates the error response.
    ///
    /// # Security invariant
    ///
    /// The constructor is private to this module, so the use case is its only
    /// caller, and a caller elsewhere cannot assemble a redirect to a
    /// destination that the registration refused.
    pub(crate) fn new(
        redirect: Redirect,
        error: ProtocolError,
        state: Option<ClientState>,
        issuer: Issuer,
    ) -> AuthorizationError {
        AuthorizationError {
            redirect,
            error,
            state,
            issuer,
        }
    }

    /// Returns the registered redirect that the browser follows.
    ///
    /// # Security invariant
    ///
    /// The value passed the registered matcher, so the error response cannot
    /// reach an unregistered host.
    #[must_use]
    pub fn redirect(&self) -> &Redirect {
        &self.redirect
    }

    /// Returns the error that the response carries.
    ///
    /// # Security invariant
    ///
    /// The value is one code that RFC 6749 section 4.1.2.1 defines for the
    /// authorization endpoint, so the response carries a value that a client
    /// recognizes and no human-readable description.
    #[must_use]
    pub const fn error(&self) -> ProtocolError {
        self.error
    }

    /// Returns the client state, when the authorization request carried one.
    ///
    /// # Security invariant
    ///
    /// The value is the one that the request carried and a parser accepted, so
    /// the error response returns the state that the client sent and cannot
    /// invent one.
    #[must_use]
    pub fn state(&self) -> Option<&ClientState> {
        self.state.as_ref()
    }

    /// Returns the identifier of this deployment.
    ///
    /// # Security invariant
    ///
    /// The value is the configured issuer byte for byte, so a client detects a
    /// mix-up in the error response as well as in the success response.
    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }
}

/// The values that the sign-in page renders.
///
/// # Security invariant
///
/// Every field is a domain value that a parser accepted or that this server
/// produced: the handle comes from the entropy capability, the client
/// identifier and the scope set come from the registration or from a subset of
/// it, the state is the validated `ClientState`, and the issuer is the
/// configured value. The rendering adapter escapes every interpolated value at
/// its own output boundary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorizeForm {
    handle: ParkedHandle,
    client: ClientIdentifier,
    scopes: Scope,
    authorization_details: Option<AuthorizationDetails>,
    state: Option<ClientState>,
    issuer: Issuer,
}

impl AuthorizeForm {
    /// Returns the handle that names the parked request.
    ///
    /// # Security invariant
    ///
    /// The value is the one that the session store accepted, so a form field
    /// that carries it names the request that this decision parked and no
    /// other.
    #[must_use]
    pub fn handle(&self) -> &ParkedHandle {
        &self.handle
    }

    /// Returns the identifier of the client that asked.
    ///
    /// # Security invariant
    ///
    /// The value is the identifier that the registry or metadata resolver
    /// returned, so the page names a resolved application and never an
    /// unverified one.
    #[must_use]
    pub fn client(&self) -> &ClientIdentifier {
        &self.client
    }

    /// Returns the scope set that the person is asked to grant.
    ///
    /// # Security invariant
    ///
    /// Every token is a member of the registered set, and an omitted request
    /// scope produced the registered set itself unless `authorization_details`
    /// was supplied alone.
    #[must_use]
    pub fn scopes(&self) -> &Scope {
        &self.scopes
    }

    /// Returns the validated RFC 9396 `authorization_details`, when present.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.authorization_details.as_ref()
    }

    /// Returns the client state, when the request carried one.
    ///
    /// # Security invariant
    ///
    /// The value is the validated state, so it carries no control byte and no
    /// unbounded text. The page returns it unchanged to the client after the
    /// redirect, and the parked request keeps the same value.
    #[must_use]
    pub fn state(&self) -> Option<&ClientState> {
        self.state.as_ref()
    }

    /// Returns the identifier of this deployment.
    ///
    /// # Security invariant
    ///
    /// The value is the configured issuer byte for byte, so the page names the
    /// deployment that the person is signing in to and not an address that the
    /// request supplied. The same value becomes the `iss` parameter of the
    /// authorization response.
    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }
}

/// Initial authorization parameters from a query or a form body.
///
/// Keep any invalid resource indicator with the parsed fields until the
/// client and redirect checks determine where to send the refusal.
pub struct AuthorizationRequest<'a> {
    form: Form<'a>,
    resource_error: Option<WireError>,
}

impl<'a> AuthorizationRequest<'a> {
    /// Decode the bounded parameters once. Only `resource` can repeat.
    ///
    /// # Errors
    ///
    /// Returns a wire error for malformed fields or duplicate singletons.
    pub fn parse(input: &'a str) -> Result<Self, WireError> {
        let (form, resource_error) = Form::parse_with_deferred_multi(input, &[RESOURCE_FIELD])?;
        Ok(Self {
            form,
            resource_error,
        })
    }

    /// Separate an initial request from a parked sign-in or consent form.
    ///
    /// # Security invariant
    ///
    /// Reserve interaction fields even when their values are empty. Reject
    /// mixed input before looking up a client or consuming a parked request.
    #[must_use]
    pub fn classify_post(self) -> Option<AuthorizationPost<'a>> {
        use crate::signin::{HANDLE_FIELD, PASSWORD_FIELD, TOTP_FIELD, USERNAME_FIELD};
        // A deferred resource error still represents a client parameter.
        let mut initial = self.resource_error.is_some();
        let mut handle = false;
        let mut credential = false;
        let mut decision = false;
        for (name, _) in self.form.pairs() {
            match name {
                HANDLE_FIELD => handle = true,
                USERNAME_FIELD | PASSWORD_FIELD | TOTP_FIELD => credential = true,
                DECISION_FIELD => decision = true,
                _ => initial = true,
            }
        }
        match (initial, handle, credential, decision) {
            (true, false, false, false) => Some(AuthorizationPost::Initial(self)),
            (false, true, true, false) => Some(AuthorizationPost::SignIn(self.form)),
            (false, true, false, true) => Some(AuthorizationPost::Consent(self.form)),
            _ => None,
        }
    }
}

/// Disjoint inputs accepted at the authorization endpoint.
pub enum AuthorizationPost<'a> {
    /// A client request that still requires registration and redirect checks.
    Initial(AuthorizationRequest<'a>),
    /// A credential form that still requires a matching browser correlator.
    SignIn(Form<'a>),
    /// A consent form that still requires a matching browser correlator.
    Consent(Form<'a>),
}

/// Begins the authorization code flow for one request.
///
/// The function reads the encoded authorization parameters, resolves
/// the client, matches the redirect value, validates the state, the response
/// type, the proof key, and the scope. When the function resumes a session,
/// it extends the session expiry, parks the request once at
/// [`crate::ParkedStep::AwaitingConsent`], records
/// [`AuditEvent::SessionResumed`], and returns [`AuthorizeOutcome::Consent`].
/// If the principal needs to sign in and the request permits interaction,
/// the function parks the request at [`crate::ParkedStep::AwaitingSignIn`]
/// and returns [`AuthorizeOutcome::Form`].
///
/// The module documentation states the check order, the two refusal shapes, the
/// scope default, and the treatment of an unknown, empty, or repeated parameter.
///
/// # Security invariant
///
/// The use case resolves the client before it reads any value that the answer
/// depends on, and it matches the redirect value before it validates any other
/// value, so a redirecting refusal is only built for a destination that the
/// registration admits. Refusals before the redirect check travel on
/// [`crate::Outcome::Denied`] with no destination, and every refusal after it
/// carries the matched registered value, the validated state, the configured
/// issuer, and one closed code. The parked request holds only parsed domain
/// values, so later steps cannot widen the scope, the redirect, or the
/// challenge that this decision accepted. No session is touched, no entropy is
/// consumed, and no request is parked until every check passes.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with the capability name `client_lookup`,
/// `sessions`, `par_store`, or `entropy` when the corresponding capability
/// cannot be reached, and [`Fault::Invariant`] when a deadline leaves the
/// representable range or a freshly minted handle collides in the store. A
/// protocol refusal is an outcome and never a fault.
///
/// # Examples
///
/// An unknown client is refused with a code and no destination.
///
/// ```
/// # use carozo::{
/// #     AdmissionRequest, AuthorizeCaps, CimdRejectionReason, Client, ClientId, ClientIdentifier,
/// #     ClientLookup, ClientMetadataResolution, ClientMetadataResolver, ClientMetadataUrl, Creation,
/// #     Entropy, Issuer, Lifetime, ParStore, ParkedSignInStatus, Policy, PolicyLifetimes, PortFuture,
/// #     RandomSource, Recognized, Retrieved, Sessions, Timestamp, Unavailable, begin,
/// # };
/// # struct NoClients;
/// # impl ClientLookup for NoClients {
/// #     fn find(&self, _id: ClientId) -> PortFuture<'_, Option<Client>> {
/// #         Box::pin(async { Ok(None) })
/// #     }
/// # }
/// # impl ClientMetadataResolver for NoClients {
/// #     fn resolve(
/// #         &self,
/// #         _url: ClientMetadataUrl,
/// #         _now: Timestamp,
/// #     ) -> PortFuture<'_, ClientMetadataResolution> {
/// #         Box::pin(async { Ok(ClientMetadataResolution::Rejected(CimdRejectionReason::Disabled)) })
/// #     }
/// # }
/// # struct NoSessions;
/// # impl Sessions for NoSessions {
/// #     fn park(
/// #         &self,
/// #         _h: carozo::ParkedHandle,
/// #         _r: carozo::ParkedRequest,
/// #         _n: Timestamp,
/// #         _e: Timestamp,
/// #     ) -> PortFuture<'_, Creation> { Box::pin(async { Ok(Creation::Created) }) }
/// #     fn parked_sign_in_requirements(
/// #         &self,
/// #         _h: carozo::ParkedHandle,
/// #         _n: Timestamp,
/// #     ) -> PortFuture<'_, ParkedSignInStatus> {
/// #         Box::pin(async { Ok(ParkedSignInStatus::Absent) })
/// #     }
/// #     fn parked_consent(
/// #         &self,
/// #         _h: carozo::ParkedHandle,
/// #         _n: Timestamp,
/// #     ) -> PortFuture<'_, Option<carozo::ParkedRequest>> {
/// #         Box::pin(async { Ok(None) })
/// #     }
/// #     fn lookup(&self, _s: carozo::SessionHash, _n: Timestamp)
/// #         -> PortFuture<'_, Recognized> { Box::pin(async { Ok(Recognized::Unknown) }) }
/// #     fn admit(&self, _req: AdmissionRequest) -> PortFuture<'_, Retrieved> {
/// #         Box::pin(async { Ok(Retrieved::Unknown) })
/// #     }
/// #     fn consume(&self, _h: carozo::ParkedHandle, _n: Timestamp) -> PortFuture<'_, Retrieved> {
/// #         Box::pin(async { Ok(Retrieved::Unknown) })
/// #     }
/// #     fn touch(&self, _s: carozo::SessionHash, _n: Timestamp, _e: Timestamp)
/// #         -> PortFuture<'_, Recognized> { Box::pin(async { Ok(Recognized::Unknown) }) }
/// #     fn destroy(&self, _s: carozo::SessionHash, _n: Timestamp) -> PortFuture<'_, Recognized> {
/// #         Box::pin(async { Ok(Recognized::Unknown) })
/// #     }
/// #     fn destroy_by_principal(&self, _p: carozo::PrincipalId) -> PortFuture<'_, u64> {
/// #         Box::pin(async { Ok(0) })
/// #     }
/// # }
/// # struct NoPar;
/// # impl ParStore for NoPar {
/// #     fn store_par(
/// #         &self,
/// #         _h: carozo::ParHandleHash,
/// #         _r: carozo::PushedAuthorization,
/// #         _n: Timestamp,
/// #         _e: Timestamp,
/// #     ) -> PortFuture<'_, Creation> { Box::pin(async { Ok(Creation::Created) }) }
/// #     fn consume_par(
/// #         &self,
/// #         _h: carozo::ParHandleHash,
/// #         _c: ClientIdentifier,
/// #         _n: Timestamp,
/// #     ) -> PortFuture<'_, carozo::ParLookup> { Box::pin(async { Ok(carozo::ParLookup::Unknown) }) }
/// # }
/// # struct NoRandom;
/// # impl RandomSource for NoRandom {
/// #     fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
/// #         dst.fill(0);
/// #         Ok(())
/// #     }
/// # }
/// # fn block_on<F: core::future::Future>(future: F) -> F::Output {
/// #     let mut future = core::pin::pin!(future);
/// #     let waker = core::task::Waker::noop();
/// #     let mut context = core::task::Context::from_waker(waker);
/// #     loop {
/// #         if let core::task::Poll::Ready(output) = future.as_mut().poll(&mut context) {
/// #             return output;
/// #         }
/// #     }
/// # }
/// let issuer = Issuer::parse("https://issuer.example").unwrap();
/// let policy = Policy::new(PolicyLifetimes {
///     access_token: Lifetime::from_millis(900_000),
///     refresh_token: Lifetime::from_millis(86_400_000),
///     authorization_code: Lifetime::from_millis(600_000),
///     identifier_token: Lifetime::from_millis(300_000),
///     parked_request: Lifetime::from_millis(450_000),
///     session: Lifetime::from_millis(3_600_000),
/// });
/// let clients = NoClients;
/// let sessions = NoSessions;
/// let par = NoPar;
/// let source = NoRandom;
/// let entropy = Entropy::new(&source);
/// let caps = AuthorizeCaps {
///     now: Timestamp::from_millis(1_700_000_000_000),
///     policy: &policy,
///     issuer: &issuer,
///     clients: &clients,
///     client_metadata: &clients,
///     sessions: &sessions,
///     par: &par,
///     entropy,
/// };
/// let query = "response_type=code&client_id=sample-app&redirect_uri=https%3A%2F%2Fclient.example%2Fcb\
///              &scope=example:read&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
///              &code_challenge_method=S256";
/// let decision = block_on(begin(&caps, query, None)).expect("the fixture answers");
/// assert!(decision.outcome.is_denied());
/// assert_eq!(decision.outcome.denial().map(|error| error.code().as_str()), Some("invalid_request"));
/// assert_eq!(decision.audit.len(), 1);
/// ```
pub async fn begin(
    caps: &AuthorizeCaps<'_>,
    query: &str,
    session: Option<SessionHash>,
) -> Result<Decision<AuthorizeOutcome>, Fault> {
    let Ok(request) = AuthorizationRequest::parse(query) else {
        return Ok(Decision::denied(INVALID_REQUEST, AuditTrail::empty()));
    };
    begin_parsed(caps, request, session).await
}

/// Begin authorization with the same client, redirect, and policy checks as
/// [`begin`] when the caller has already decoded the request.
///
/// # Errors
///
/// Returns a fault if a required capability fails.
pub async fn begin_parsed(
    caps: &AuthorizeCaps<'_>,
    request: AuthorizationRequest<'_>,
    session: Option<SessionHash>,
) -> Result<Decision<AuthorizeOutcome>, Fault> {
    let AuthorizationRequest {
        form,
        resource_error: deferred_resource_error,
    } = request;
    let mut audit = AuditTrail::empty();

    if form.pairs().any(|(name, _)| name == REQUEST_URI_FIELD) {
        // RFC 9126 section 4: when `request_uri` is supplied, reject any query
        // parameter outside `client_id` and `request_uri` so an attacker cannot
        // inject or override pushed parameters.
        if deferred_resource_error.is_some()
            || form
                .pairs()
                .any(|(name, _)| name != CLIENT_ID_FIELD && name != REQUEST_URI_FIELD)
        {
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        }

        let Some(raw_uri) = form.value(REQUEST_URI_FIELD) else {
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        };
        let Ok(request_uri) = ParRequestUri::parse(raw_uri) else {
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        };

        let Some(client) = resolve_client(caps, &form, &mut audit).await? else {
            audit.push(AuditEvent::client_refused());
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        };
        if !check_client_usable(&client, caps.now, &mut audit) {
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        }
        if !client.allowed_grants().has_authorization_code() {
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        }

        let handle_hash = ParHandleHash::from_request_uri(&request_uri);
        let lookup = caps
            .par
            .consume_par(handle_hash, client.id().clone(), caps.now)
            .await
            .map_err(|_| Fault::unavailable("par_store"))?;
        let ParLookup::Found(pushed) = lookup else {
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        };
        if pushed.client() != client.id() {
            return Err(Fault::invariant(
                "the session store returned a pushed authorization request bound to another client",
            ));
        }

        audit.push(AuditEvent::authorization_request_received(&client));

        // RFC 9126 section 7.4: re-validate pushed redirect and scopes against
        // the current live client policy in case policy changed since push.
        let Some(redirect) = client
            .redirects()
            .and_then(|registered| registered.matches(pushed.redirect().as_str()))
        else {
            audit.push(AuditEvent::redirect_refused(&client));
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        };
        if pushed
            .scopes()
            .tokens()
            .any(|token| !client.scopes().contains(token))
        {
            audit.push(AuditEvent::scope_refused(&client));
            audit.push(AuditEvent::par_request_refused());
            return Ok(refused(
                &redirect,
                pushed.state().cloned(),
                INVALID_SCOPE,
                caps.issuer,
                audit,
            ));
        }
        if let Some(requested_audience) = pushed.requested_audience()
            && !requested_audience.is_subset_of(client.audience())
        {
            audit.push(AuditEvent::par_request_refused());
            return Ok(refused(
                &redirect,
                pushed.state().cloned(),
                INVALID_TARGET,
                caps.issuer,
                audit,
            ));
        }
        if let Some(details) = pushed.authorization_details() {
            let effective_audience = pushed
                .requested_audience()
                .unwrap_or_else(|| client.audience());
            if details
                .validate_for_client(client.authorization_details_types(), effective_audience)
                .is_err()
            {
                audit.push(AuditEvent::authorization_details_refused(client.id()));
                audit.push(AuditEvent::par_request_refused());
                return Ok(refused(
                    &redirect,
                    pushed.state().cloned(),
                    INVALID_AUTHORIZATION_DETAILS,
                    caps.issuer,
                    audit,
                ));
            }
        }

        audit.push(AuditEvent::par_request_consumed(client.id()));
        let params = ValidatedAuthParams {
            redirect,
            permissions: pushed.permissions().clone(),
            challenge: pushed.challenge().clone(),
            state: pushed.state().cloned(),
            nonce: pushed.nonce().cloned(),
            dpop_jkt: pushed.dpop_jkt().cloned(),
            requested_audience: pushed.requested_audience().cloned(),
            prompt: pushed.prompt(),
            max_age: pushed.max_age(),
            required_acr: pushed.required_acr(),
        };
        return complete_authorize(caps, &client, params, session, audit).await;
    }

    // The client identifier decides which registration every later check reads,
    // so it resolves first and a refusal of it carries no destination.
    let Some(client) = resolve_client(caps, &form, &mut audit).await? else {
        audit.push(AuditEvent::client_refused());
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    };
    if !check_client_usable(&client, caps.now, &mut audit) {
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    }

    // RFC 9126 section 4: refuse direct authorization requests when server or
    // per-client policy requires PAR, failing closed without trusting query
    // redirect parameters.
    if caps.policy.require_pushed_authorization_requests()
        || client.requires_pushed_authorization_requests()
    {
        audit.push(AuditEvent::par_request_refused());
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    }

    audit.push(AuditEvent::authorization_request_received(&client));

    let params = match validate_authorization_params_with_resource_error(
        &client,
        &form,
        deferred_resource_error,
        &mut audit,
    ) {
        Ok(params) => params,
        Err(AuthParamError::RedirectRefused) => {
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        }
        Err(AuthParamError::MalformedState { redirect }) => {
            return Ok(refused(
                &redirect,
                None,
                INVALID_REQUEST,
                caps.issuer,
                audit,
            ));
        }
        Err(AuthParamError::Other {
            redirect,
            state,
            error,
        }) => {
            return Ok(refused(&redirect, state, error, caps.issuer, audit));
        }
    };

    complete_authorize(caps, &client, params, session, audit).await
}

/// Validated authorization request parameters shared between direct
/// authorization requests and pushed requests.
pub(crate) struct ValidatedAuthParams {
    pub(crate) redirect: Redirect,
    pub(crate) permissions: GrantedPermissions,
    pub(crate) challenge: Challenge,
    pub(crate) state: Option<ClientState>,
    pub(crate) nonce: Option<Nonce>,
    pub(crate) dpop_jkt: Option<JwkThumbprint>,
    pub(crate) requested_audience: Option<Audience>,
    pub(crate) prompt: PromptSet,
    pub(crate) max_age: Option<MaxAge>,
    pub(crate) required_acr: Option<Acr>,
}

/// Refusal returned by [`validate_authorization_params`].
pub(crate) enum AuthParamError {
    /// Redirect validation failed; authorization endpoint must not redirect.
    RedirectRefused,
    /// `state` was malformed after redirect validated; redirect carries no
    /// `state` parameter.
    MalformedState { redirect: Redirect },
    /// A parameter check after `state` failed with a closed protocol error.
    Other {
        redirect: Redirect,
        state: Option<ClientState>,
        error: ProtocolError,
    },
}

/// Validates redirect URI, state, response type, PKCE challenge, scope, and
/// OpenID Connect `nonce`, `max_age`, and `prompt` parameters identically for
/// both direct authorization requests and pushed authorization requests.
///
/// # Security invariant
///
/// Runs redirect matching first so no redirect target ever comes from an
/// unvalidated parameter, validates `state` before any redirectable denial,
/// requires `response_type=code` and `code_challenge_method=S256`, restricts
/// `scope` to a subset of `client.scopes()`, and parses OIDC parameters
/// structurally without evaluating interactive prompts (so PAR never returns
/// user-interaction errors per RFC 9126 section 2.3).
pub(crate) fn validate_authorization_params(
    client: &Client,
    form: &Form<'_>,
    audit: &mut AuditTrail,
) -> Result<ValidatedAuthParams, AuthParamError> {
    validate_authorization_params_with_resource_error(client, form, None, audit)
}

fn validate_authorization_params_with_resource_error(
    client: &Client,
    form: &Form<'_>,
    deferred_resource_error: Option<WireError>,
    audit: &mut AuditTrail,
) -> Result<ValidatedAuthParams, AuthParamError> {
    let Some(redirect) = match_redirect(client, form) else {
        audit.push(AuditEvent::redirect_refused(client));
        return Err(AuthParamError::RedirectRefused);
    };

    // The state is parsed before every check that can refuse with a redirect,
    // because RFC 6749 section 4.1.2.1 makes the parameter REQUIRED in an error
    // response when the request carried it, so a value that this server cannot
    // return unchanged must be refused before any error response exists.
    let state = match form.value("state") {
        Some(raw) => match ClientState::parse(raw) {
            Ok(state) => Some(state),
            Err(_) => return Err(AuthParamError::MalformedState { redirect }),
        },
        None => None,
    };

    match form.value("response_type") {
        None => {
            return Err(AuthParamError::Other {
                redirect,
                state,
                error: INVALID_REQUEST,
            });
        }
        Some(RESPONSE_TYPE_CODE) => {}
        Some(_) => {
            return Err(AuthParamError::Other {
                redirect,
                state,
                error: UNSUPPORTED_RESPONSE_TYPE,
            });
        }
    }

    // RFC 7636 section 4.4.1 requires `invalid_request` for a request that
    // carries no challenge.
    let Some(challenge) = form.value("code_challenge") else {
        return Err(AuthParamError::Other {
            redirect,
            state,
            error: INVALID_REQUEST,
        });
    };
    let Ok(challenge) = Challenge::parse(challenge) else {
        return Err(AuthParamError::Other {
            redirect,
            state,
            error: INVALID_REQUEST,
        });
    };

    // RFC 7636 section 4.3 makes the method OPTIONAL with the default `plain`,
    // and this server accepts `S256` alone.
    if form.value("code_challenge_method") != Some(CODE_CHALLENGE_METHOD_S256) {
        return Err(AuthParamError::Other {
            redirect,
            state,
            error: INVALID_REQUEST,
        });
    }

    let authorization_details = match form.value(AUTHORIZATION_DETAILS_FIELD) {
        None => None,
        Some(raw) => match AuthorizationDetails::parse_json(raw) {
            Ok(parsed) => Some(parsed),
            Err(_) => {
                audit.push(AuditEvent::authorization_details_refused(client.id()));
                return Err(AuthParamError::Other {
                    redirect,
                    state,
                    error: INVALID_AUTHORIZATION_DETAILS,
                });
            }
        },
    };

    // RFC 6749 section 3.3 lets the server apply a documented default when
    // `scope` is omitted. Per RFC 9396 section 3.1, when `authorization_details`
    // is present and `scope` is omitted, resolve to an empty scope rather than
    // auto-defaulting to `client.scopes()`.
    let scopes = match form.value("scope") {
        None => {
            if authorization_details.is_some() {
                Scope::empty()
            } else {
                client.scopes().clone()
            }
        }
        Some(raw) => {
            let Ok(scopes) = Scope::parse(raw) else {
                audit.push(AuditEvent::scope_refused(client));
                return Err(AuthParamError::Other {
                    redirect,
                    state,
                    error: INVALID_SCOPE,
                });
            };
            if scopes
                .tokens()
                .any(|token| !client.scopes().contains(token))
            {
                audit.push(AuditEvent::scope_refused(client));
                return Err(AuthParamError::Other {
                    redirect,
                    state,
                    error: INVALID_SCOPE,
                });
            }
            scopes
        }
    };
    let Ok(permissions) = GrantedPermissions::try_new(scopes, authorization_details) else {
        audit.push(AuditEvent::scope_refused(client));
        return Err(AuthParamError::Other {
            redirect,
            state,
            error: INVALID_SCOPE,
        });
    };

    let nonce = match form.value("nonce") {
        None => None,
        Some(raw) => match Nonce::parse(raw) {
            Ok(parsed) => Some(parsed),
            Err(_) => {
                return Err(AuthParamError::Other {
                    redirect,
                    state,
                    error: INVALID_REQUEST,
                });
            }
        },
    };
    let max_age = match form.value("max_age") {
        None => None,
        Some(raw) => match MaxAge::parse(raw) {
            Ok(parsed) => Some(parsed),
            Err(_) => {
                return Err(AuthParamError::Other {
                    redirect,
                    state,
                    error: INVALID_REQUEST,
                });
            }
        },
    };
    let required_acr = match form.value(ACR_VALUES_FIELD) {
        None => None,
        Some(raw) => {
            let Ok(parsed) = AcrValues::parse(raw) else {
                return Err(AuthParamError::Other {
                    redirect,
                    state,
                    error: INVALID_REQUEST,
                });
            };
            match parsed.resolve_supported() {
                Some(acr) => Some(acr),
                None => {
                    return Err(AuthParamError::Other {
                        redirect,
                        state,
                        error: UNMET_AUTHENTICATION_REQUIREMENTS,
                    });
                }
            }
        }
    };
    let prompt = match form.value("prompt") {
        None => PromptSet::default(),
        Some(raw) => match PromptSet::parse(raw) {
            Ok(parsed) => parsed,
            Err(_) => {
                return Err(AuthParamError::Other {
                    redirect,
                    state,
                    error: INVALID_REQUEST,
                });
            }
        },
    };

    let dpop_jkt = match form.value(DPOP_JKT_FIELD) {
        None => None,
        Some(raw) => match JwkThumbprint::parse(raw) {
            Ok(parsed) => Some(parsed),
            Err(_) => {
                return Err(AuthParamError::Other {
                    redirect,
                    state,
                    error: INVALID_REQUEST,
                });
            }
        },
    };

    if deferred_resource_error.is_some() {
        return Err(AuthParamError::Other {
            redirect,
            state,
            error: INVALID_TARGET,
        });
    }

    let resources = form.values(RESOURCE_FIELD);
    let requested_audience = if resources.is_empty() {
        None
    } else {
        let Ok(audience) = Audience::from_uris(&resources) else {
            return Err(AuthParamError::Other {
                redirect,
                state,
                error: INVALID_TARGET,
            });
        };
        if !audience.is_subset_of(client.audience()) {
            return Err(AuthParamError::Other {
                redirect,
                state,
                error: INVALID_TARGET,
            });
        }
        Some(audience)
    };

    if let Some(details) = permissions.authorization_details() {
        let effective_audience = requested_audience
            .as_ref()
            .unwrap_or_else(|| client.audience());
        if details
            .validate_for_client(client.authorization_details_types(), effective_audience)
            .is_err()
        {
            audit.push(AuditEvent::authorization_details_refused(client.id()));
            return Err(AuthParamError::Other {
                redirect,
                state,
                error: INVALID_AUTHORIZATION_DETAILS,
            });
        }
    }

    Ok(ValidatedAuthParams {
        redirect,
        permissions,
        challenge,
        state,
        nonce,
        dpop_jkt,
        requested_audience,
        prompt,
        max_age,
        required_acr,
    })
}

/// Evaluates OpenID Connect `prompt` and `max_age`, optionally resumes a live
/// session, and parks the validated authorization request in `caps.sessions`.
async fn complete_authorize(
    caps: &AuthorizeCaps<'_>,
    client: &Client,
    params: ValidatedAuthParams,
    session: Option<SessionHash>,
    mut audit: AuditTrail,
) -> Result<Decision<AuthorizeOutcome>, Fault> {
    let ValidatedAuthParams {
        redirect,
        permissions,
        challenge,
        state,
        nonce,
        dpop_jkt,
        requested_audience,
        prompt,
        max_age,
        required_acr,
    } = params;

    if prompt.has_select_account() {
        return Ok(refused(
            &redirect,
            state,
            ProtocolError::new(ErrorCode::AccountSelectionRequired),
            caps.issuer,
            audit,
        ));
    }

    let mut insufficient_acr_for_prompt_none: Option<Acr> = None;
    let resumed = if prompt.has_login() {
        None
    } else if let Some(hash) = session {
        match caps
            .sessions
            .lookup(hash, caps.now)
            .await
            .map_err(|_| Fault::unavailable("sessions"))?
        {
            Recognized::Live(live) => {
                let stale = max_age.is_some_and(|limit| {
                    limit.as_seconds() == 0
                        || caps
                            .now
                            .as_millis()
                            .saturating_sub(live.issued_at().as_millis())
                            > limit.as_millis()
                });
                if stale {
                    None
                } else if let Some(req_acr) = required_acr
                    && live.auth_strength().acr() < req_acr
                {
                    insufficient_acr_for_prompt_none = Some(req_acr);
                    None
                } else if prompt.is_none() {
                    // `prompt=none` always refuses without interactive sign-in
                    // or consent; inspect the session read-only so refusals
                    // never extend idle session lifetimes.
                    Some((
                        live.principal().clone(),
                        AuthContext::new(live.issued_at(), live.auth_strength()),
                    ))
                } else {
                    let session_expires_at =
                        caps.now.checked_add(caps.policy.session_lifetime()).ok_or(
                            Fault::invariant("the session expiry leaves the representable range"),
                        )?;
                    match caps
                        .sessions
                        .touch(hash, caps.now, session_expires_at)
                        .await
                        .map_err(|_| Fault::unavailable("sessions"))?
                    {
                        Recognized::Live(touched) => Some((
                            touched.principal().clone(),
                            AuthContext::new(touched.issued_at(), touched.auth_strength()),
                        )),
                        Recognized::Unknown => None,
                    }
                }
            }
            Recognized::Unknown => None,
        }
    } else {
        None
    };

    if prompt.is_none() {
        let code = if resumed.is_some() {
            ErrorCode::ConsentRequired
        } else if let Some(req_acr) = insufficient_acr_for_prompt_none {
            audit.push(AuditEvent::step_up_unmet(client.id(), req_acr));
            ErrorCode::UnmetAuthenticationRequirements
        } else {
            ErrorCode::LoginRequired
        };
        return Ok(refused(
            &redirect,
            state,
            ProtocolError::new(code),
            caps.issuer,
            audit,
        ));
    }

    let handle = caps.entropy.parked_handle().map_err(Fault::Unavailable)?;
    let expires_at = caps
        .now
        .checked_add(caps.policy.parked_request_lifetime())
        .ok_or(Fault::invariant(
            "the parked request expiry leaves the representable range",
        ))?;
    let base_request = ParkedRequest::new(
        client.id().clone(),
        permissions.clone(),
        challenge,
        redirect,
        state.clone(),
    )
    .with_nonce(nonce)
    .with_dpop_jkt(dpop_jkt)
    .with_requested_audience(requested_audience)
    .with_required_acr(required_acr);
    let request = match &resumed {
        Some((subject, auth)) => base_request.awaiting_consent(subject.clone(), *auth),
        None => base_request,
    };
    match caps
        .sessions
        .park(handle.clone(), request, caps.now, expires_at)
        .await
        .map_err(|_| Fault::unavailable("sessions"))?
    {
        Creation::Created => {}
        Creation::Duplicate => {
            return Err(Fault::invariant(
                "the minted handle names a parked request that the store already holds",
            ));
        }
    }

    let (scopes, authorization_details) = permissions.into_parts();
    if let Some((subject, _)) = resumed {
        audit.push(AuditEvent::session_resumed(&subject));
        let prompt = ConsentPrompt {
            handle,
            client: client.id().clone(),
            scopes,
            authorization_details,
            issuer: caps.issuer.clone(),
            subject,
        };
        return Ok(Decision::granted(AuthorizeOutcome::Consent(prompt), audit));
    }

    let form = AuthorizeForm {
        handle,
        client: client.id().clone(),
        scopes,
        authorization_details,
        state,
        issuer: caps.issuer.clone(),
    };
    Ok(Decision::granted(AuthorizeOutcome::Form(form), audit))
}

/// Answers a refusal that follows the client and the redirect check.
///
/// RFC 6749 section 4.1.2.1 requires the error in the redirect once the client
/// and the redirect URI have validated, so every refusal after those two checks
/// produces [`AuthorizeOutcome::Redirected`].
///
/// # Security invariant
///
/// The destination is the value that the registered matcher accepted, the state
/// is a value that a parser accepted, the issuer is the configured value, and
/// the error is one closed code, so the redirect carries nothing that a request
/// supplied beyond the state that the client sent.
fn refused(
    redirect: &Redirect,
    state: Option<ClientState>,
    error: ProtocolError,
    issuer: &Issuer,
    audit: AuditTrail,
) -> Decision<AuthorizeOutcome> {
    Decision::granted(
        AuthorizeOutcome::Redirected(AuthorizationError::new(
            redirect.clone(),
            error,
            state,
            issuer.clone(),
        )),
        audit,
    )
}

/// Checks whether `client` is active and unexpired at `now`, appending the
/// matching refusal audit event when unusable.
pub(super) fn check_client_usable(client: &Client, now: Timestamp, audit: &mut AuditTrail) -> bool {
    if client.lifecycle().is_usable_at(now) {
        return true;
    }
    if client.lifecycle().status() == ClientStatus::Suspended {
        audit.push(AuditEvent::client_refused());
    } else {
        audit.push(AuditEvent::client_expired_rejected(client.id()));
    }
    false
}

/// Resolves the client that the request names.
///
/// A missing identifier, an identifier outside the accepted alphabet, and an
/// identifier that names no registration all report `None`, so the caller
/// answers one refusal for all three and the answer does not disclose which
/// case applied.
async fn resolve_client(
    caps: &AuthorizeCaps<'_>,
    form: &Form<'_>,
    audit: &mut AuditTrail,
) -> Result<Option<Client>, Fault> {
    let Some(raw) = form.value("client_id") else {
        return Ok(None);
    };
    let Ok(id) = ClientIdentifier::parse_protocol(raw) else {
        return Ok(None);
    };
    crate::cimd::resolve_client(
        caps.issuer,
        caps.clients,
        caps.client_metadata,
        &id,
        caps.now,
        audit,
    )
    .await
}

/// Returns the redirect value that the registration admits.
///
/// A request that carries the parameter matches it against the registered set.
/// A request that omits it takes the registered value when the client
/// registered exactly one, which OAuth 2.1 draft section 2.3.2 permits, and is
/// refused when the client registered several. A matched value is the received
/// text that the matcher accepted; an omitted parameter produces the registered
/// text, which the request did not supply.
fn match_redirect(client: &Client, form: &Form<'_>) -> Option<Redirect> {
    if !client.allowed_grants().has_authorization_code() {
        return None;
    }
    let redirects = client.redirects()?;
    match form.value("redirect_uri") {
        Some(received) => redirects.matches(received),
        None => redirects.sole(),
    }
}
