//! The authorization endpoint: the sign-in form, the consent submission, the
//! posted credential, and the two refusal shapes.
//!
//! This module reads a query or form body, hands every protocol decision to
//! `carozo`, emits the returned audit trail, and renders the resulting HTML
//! page or redirect. It performs no protocol decision of its own: session
//! resumption, parked request transitions, credential verification, attempt
//! counting, and grant creation belong to the core use cases.
//!
//! # Security invariant
//!
//! Every value rendered into a page comes from a validated domain value and is
//! HTML-escaped at the rendering boundary in [`crate::pages`]. Submissions
//! require `Content-Type: application/x-www-form-urlencoded`, a single parse
//! through [`Form::parse`], and an exact constant-time match between the
//! submitted correlator field and the correlator cookie before the core runs.
//! Every driving-port decision emits its [`carozo::AuditTrail`] through
//! [`crate::diagnostics::persist_decision`]. Redirecting responses answer `303`
//! using the matched registered redirect URI alone.

use bytes::Bytes;
use carozo::{
    AuthorizationDetails, AuthorizeCaps, AuthorizeOutcome, ClientIdentifier, ClientState,
    ConsentCaps, ConsentInspectCaps, ConsentOutcome, Endpoint, Entropy, ErrorCode, Form, Issuer,
    Lifetime, Outcome, ParkedHandle, ProtocolError, Redirect, Scope, SigninCaps, SigninOutcome,
    Timestamp, begin, decide, inspect_consent, submit,
};
use http::header::{HeaderValue, LOCATION, RETRY_AFTER, SET_COOKIE};
use http::{HeaderMap, StatusCode};
use http_body_util::Full;
use zeroize::Zeroizing;

use crate::composition::Adapters;
use crate::config::{EndpointConfig, PageBranding};
use crate::cookie::{self, CORRELATOR_COOKIE};
use crate::diagnostics;
use crate::http_util;
use crate::pages::{self, ConsentPageView, SignInView};

/// The path that the sign-in form and the consent prompt post to.
///
/// The pages carry this value in their form action, and the route table holds
/// the same path. A test asserts that the action resolves to the route that
/// answers it, so the two cannot drift.
pub const AUTHORIZE_PATH: &str = Endpoint::Authorize.path();

/// The fixed path that renders the consent prompt for an authenticated parked
/// authorization request using cookie-bound session and correlator state.
pub const AUTHORIZE_CONSENT_PATH: &str = "/oauth2/authorize/consent";

/// The registered code that the error page carries when a credential attempt is
/// refused.
///
/// RFC 6749 section 4.1.2.1 defines `access_denied` as the denial of the
/// authorization request, and no stored specification defines a code for a
/// sign-in form. The page carries this registered code with no description so
/// a refused attempt learns nothing about which check ran.
const REFUSED: ErrorCode = ErrorCode::AccessDenied;

/// The registered code that the error page carries when the attempt window
/// refuses the attempt.
///
/// RFC 6749 section 4.1.2.1 defines `temporarily_unavailable` for a server that
/// cannot serve the request at this instant, which is what a fixed window does.
const LIMITED: ErrorCode = ErrorCode::TemporarilyUnavailable;

/// The field that tells the two submissions of this endpoint apart.
///
/// The consent page submits a decision and no credential, and the sign-in form
/// submits a credential and no decision. A body that carries both or neither
/// is refused so one submission can never be read as the other.
const DECISION_FIELD: &str = carozo::DECISION_FIELD;

/// The field that carries the name that a person types.
const USERNAME_FIELD: &str = carozo::USERNAME_FIELD;

/// The field that carries the password that a person types.
const PASSWORD_FIELD: &str = carozo::PASSWORD_FIELD;

/// One answer of the authorization endpoint.
pub type Response = http::Response<Full<Bytes>>;

/// Answers an authorization request that arrived in the query component.
///
/// This function extracts an optional session digest from the session cookie,
/// invokes [`carozo::begin`], emits the returned audit trail, and renders
/// the sign-in form, resumed consent prompt, redirecting error, or error page.
///
/// # Security invariant
///
/// Session resumption runs inside [`carozo::begin`] rather than in this HTTP
/// adapter. A malformed, unknown, or expired session cookie reaches the
/// sign-in form, and a live session renders the consent prompt directly from
/// the validated [`carozo::ConsentPrompt`] without reading request fields.
pub async fn serve_request(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    query: &str,
    now: Timestamp,
) -> Response {
    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = AuthorizeCaps {
        now,
        policy: &policy,
        issuer: endpoint.issuer(),
        clients: adapters.client_lookup().as_ref(),
        client_metadata: adapters.client_metadata().as_ref(),
        sessions: adapters.sessions().as_ref(),
        par: adapters.par_store().as_ref(),
        entropy,
    };
    let session_hash = http_util::session_hash_from(headers);
    let decision = match begin(&caps, query, session_hash).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    match diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await {
        Outcome::Granted(AuthorizeOutcome::Form(form)) => {
            let handle = form.handle().encode();
            with_cookie(
                pages::sign_in_page(&SignInView {
                    branding: endpoint.branding(),
                    handle: &handle,
                    client: form.client(),
                    scopes: form.scopes(),
                    authorization_details: form.authorization_details(),
                    issuer: form.issuer().as_str(),
                    webauthn_enabled: endpoint.webauthn().is_some(),
                    notice: None,
                }),
                &cookie::correlator_cookie(&handle),
            )
        }
        Outcome::Granted(AuthorizeOutcome::Consent(prompt)) => {
            let handle = prompt.handle().encode();
            render_consent_page(
                endpoint.branding(),
                &handle,
                prompt.client(),
                prompt.scopes(),
                prompt.authorization_details(),
                prompt.issuer().as_str(),
                prompt.subject().as_str(),
            )
        }
        // The client and the redirect validated, so RFC 6749 section 4.1.2.1
        // requires the denial to reach the client in the redirect rather than
        // on a page of this origin.
        Outcome::Granted(AuthorizeOutcome::Redirected(denial)) => branded_refusal_response(
            endpoint.branding(),
            denial.error(),
            Some(RefusalRedirect {
                redirect: denial.redirect(),
                state: denial.state(),
                issuer: denial.issuer(),
            }),
        ),
        Outcome::Denied(denial) => branded_refusal_response(endpoint.branding(), denial, None),
    }
}

/// Renders the server-side consent prompt at `GET /oauth2/authorize/consent`
/// for a live authenticated session and matching parked correlator handle.
///
/// # Security invariant
///
/// Rejects any non-empty query string with `400 Bad Request` so parked handles
/// never traverse browser URLs, logs, or `Referer` headers. Delegates session
/// liveness, `AwaitingConsent` step verification, and principal ownership
/// checks to [`carozo::inspect_consent`] without consuming the parked handle,
/// persists the returned [`carozo::AuditTrail`], and renders the prompt through
/// the shared [`render_consent_page`] helper.
pub async fn serve_consent_page(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    query: &str,
    now: Timestamp,
) -> Response {
    if !query.is_empty() {
        return branded_refusal_response(
            endpoint.branding(),
            ProtocolError::new(ErrorCode::InvalidRequest),
            None,
        );
    }
    let Some(session_hash) = http_util::session_hash_from(headers) else {
        return branded_refusal_response(
            endpoint.branding(),
            ProtocolError::new(ErrorCode::InvalidRequest),
            None,
        );
    };
    let Some(handle) =
        cookie::value(headers, CORRELATOR_COOKIE).and_then(|raw| ParkedHandle::parse(raw).ok())
    else {
        return branded_refusal_response(
            endpoint.branding(),
            ProtocolError::new(ErrorCode::InvalidRequest),
            None,
        );
    };
    let caps = ConsentInspectCaps {
        now,
        issuer: endpoint.issuer(),
        sessions: adapters.sessions().as_ref(),
    };
    let decision = match inspect_consent(&caps, handle, session_hash).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    match diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await {
        Outcome::Granted(prompt) => {
            let handle = prompt.handle().encode();
            render_consent_page(
                endpoint.branding(),
                &handle,
                prompt.client(),
                prompt.scopes(),
                prompt.authorization_details(),
                prompt.issuer().as_str(),
                prompt.subject().as_str(),
            )
        }
        Outcome::Denied(denial) => branded_refusal_response(endpoint.branding(), denial, None),
    }
}

/// Answers an authorization form that arrived in the request body.
///
/// This function checks `Content-Type: application/x-www-form-urlencoded`,
/// parses the body once with [`Form::parse`], verifies the double-submitted
/// correlator cookie in constant time, and dispatches the parsed [`Form`] to
/// sign-in or consent.
///
/// # Security invariant
///
/// The body reaches this function inside the adapter body limit and read
/// deadline. Missing or wrong `Content-Type`, non-UTF-8 bytes, a malformed
/// form, a missing or mismatched correlator, or an ambiguous submission all
/// answer `400` before the core runs. The parsed [`Form`] passes directly to
/// the core without reparsing.
pub async fn serve_submission(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    body: &[u8],
    now: Timestamp,
) -> Response {
    if !http_util::is_form_urlencoded(headers) {
        return branded_refusal_response(
            endpoint.branding(),
            ProtocolError::new(ErrorCode::InvalidRequest),
            None,
        );
    }
    let Ok(text) = core::str::from_utf8(body) else {
        return branded_refusal_response(
            endpoint.branding(),
            ProtocolError::new(ErrorCode::InvalidRequest),
            None,
        );
    };
    let Ok(form) = Form::parse(text) else {
        return branded_refusal_response(
            endpoint.branding(),
            ProtocolError::new(ErrorCode::InvalidRequest),
            None,
        );
    };
    let Some(submitted) = form.value(carozo::HANDLE_FIELD) else {
        return branded_refusal_response(
            endpoint.branding(),
            ProtocolError::new(ErrorCode::InvalidRequest),
            None,
        );
    };
    if !http_util::validate_double_submit_cookie(headers, CORRELATOR_COOKIE, submitted) {
        return branded_refusal_response(
            endpoint.branding(),
            ProtocolError::new(ErrorCode::InvalidRequest),
            None,
        );
    }

    match classify(&form) {
        Some(Submission::SignIn) => sign_in(endpoint, adapters, now, form).await,
        Some(Submission::Consent) => consent(endpoint, adapters, now, &form).await,
        None => branded_refusal_response(
            endpoint.branding(),
            ProtocolError::new(ErrorCode::InvalidRequest),
            None,
        ),
    }
}

/// One of the two forms that the authorization endpoint answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Submission {
    /// The sign-in form, which carries a credential.
    SignIn,
    /// The consent prompt, which carries a decision.
    Consent,
}

/// Returns which submission the body carries.
///
/// The classification reads the names of the fields alone. An empty value is
/// absent, because [`Form::value`] applies the RFC 6749 section 3.1 rule, so a
/// field that the page left blank does not select a submission.
///
/// # Security invariant
///
/// The two kinds are exclusive, so a body that carries a field of each selects
/// neither and reaches no use case. A received value never selects a kind, so a
/// body cannot reach the consent decision by writing a credential field.
fn classify(form: &Form<'_>) -> Option<Submission> {
    let credential = form.value(USERNAME_FIELD).is_some() || form.value(PASSWORD_FIELD).is_some();
    let decision = form.value(DECISION_FIELD).is_some();
    match (credential, decision) {
        (true, false) => Some(Submission::SignIn),
        (false, true) => Some(Submission::Consent),
        (true, true) | (false, false) => None,
    }
}

/// Answers a sign-in form and renders the consent prompt on a match.
///
/// # Security invariant
///
/// The decision comes from [`carozo::submit`], its audit trail is emitted
/// through [`diagnostics::persist_decision`], and the consent page renders only
/// domain values from the returned [`carozo::ConsentView`]. Both cookies
/// carry freshly minted identifiers from the core. A saturated credential
/// check answers `429` with `Retry-After` rather than a credential refusal.
async fn sign_in(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    now: Timestamp,
    form: Form<'_>,
) -> Response {
    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = SigninCaps {
        now,
        policy: &policy,
        issuer: endpoint.issuer(),
        principals: adapters.principal_lookup().as_ref(),
        credential_store: adapters.credential_store().as_ref(),
        totp: adapters.totp_store().as_ref(),
        credentials: adapters.credentials().as_ref(),
        sessions: adapters.sessions().as_ref(),
        attempts: adapters.attempts().as_ref(),
        entropy,
    };
    let decision = match submit(&caps, form).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    match diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await {
        Outcome::Granted(SigninOutcome::Consent(view)) => {
            let handle = view.handle().encode();
            let session = view.session().encode();
            let response = render_consent_page(
                endpoint.branding(),
                &handle,
                view.client(),
                view.scopes(),
                view.authorization_details(),
                endpoint.issuer().as_str(),
                view.subject().as_str(),
            );
            with_cookie(response, &cookie::session_cookie(&session))
        }
        Outcome::Granted(SigninOutcome::Redirected(denial)) => branded_refusal_response(
            endpoint.branding(),
            denial.error(),
            Some(RefusalRedirect {
                redirect: denial.redirect(),
                state: denial.state(),
                issuer: denial.issuer(),
            }),
        ),
        Outcome::Granted(SigninOutcome::Refused) => {
            branded_refusal_response(endpoint.branding(), ProtocolError::new(REFUSED), None)
        }
        Outcome::Granted(SigninOutcome::Limited { until }) => {
            limited_response(endpoint.branding(), until, now)
        }
        Outcome::Granted(SigninOutcome::Busy { retry_after }) => {
            denied_response(endpoint.branding(), retry_after, now)
        }
        Outcome::Denied(denial) => branded_refusal_response(endpoint.branding(), denial, None),
    }
}

/// Answers a consent submission and redirects to the registered value.
///
/// The core consumes the parked request, creates the grant, and returns the
/// registered destination with the code or the denial. This function emits the
/// audit trail and renders the `303` redirect from that answer alone.
///
/// # Security invariant
///
/// The destination is the value that the registered matcher accepted, so the
/// answer reaches the host that the operator registered and no other one. The
/// location builder appends the parameters to that value and encodes every
/// value that it adds, so a state cannot add a parameter. The answer is `303`,
/// so a browser repeats the request as a `GET` against the registered value,
/// and never `307`, so no browser replays the body that created the grant.
async fn consent(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    now: Timestamp,
    form: &Form<'_>,
) -> Response {
    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = ConsentCaps {
        now,
        policy: &policy,
        issuer: endpoint.issuer(),
        clients: adapters.client_lookup().as_ref(),
        client_metadata: adapters.client_metadata().as_ref(),
        sessions: adapters.sessions().as_ref(),
        grants: adapters.grants().as_ref(),
        entropy,
    };
    let decision = match decide(&caps, form).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    match diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await {
        Outcome::Granted(outcome) => {
            let location = consent_location(&outcome);
            see_other(&location)
        }
        Outcome::Denied(denial) => branded_refusal_response(endpoint.branding(), denial, None),
    }
}

/// Renders the consent prompt page and sets the correlator cookie for `handle`.
///
/// Session resumption in [`serve_request`], fresh authentication in [`sign_in`],
/// and post-passkey consent inspection in [`serve_consent_page`] share this
/// helper so all three paths emit identical headers, CSP, HTML escaping, and
/// correlator cookies.
fn render_consent_page(
    branding: &PageBranding,
    handle: &str,
    client: &ClientIdentifier,
    scopes: &Scope,
    authorization_details: Option<&AuthorizationDetails>,
    issuer: &str,
    subject: &str,
) -> Response {
    with_cookie(
        pages::consent_page(&ConsentPageView {
            branding,
            handle,
            client,
            scopes,
            authorization_details,
            issuer,
            subject,
        }),
        &cookie::correlator_cookie(handle),
    )
}

/// Builds the location of the answer that a consent decision produced.
///
/// # Security invariant
///
/// Every value reaches the builder from the decision alone: the destination is
/// a value that the matcher accepted, the code was minted for this grant, the
/// state was validated when the request was parked, and the issuer is the
/// configured one. A denial carries a registered error code and no description,
/// so the location discloses neither a reason nor a received value.
fn consent_location(outcome: &ConsentOutcome) -> Zeroizing<String> {
    let location = match outcome {
        ConsentOutcome::Redirect(granted) => {
            let code = granted.code().encode();
            authorization_location(
                &RedirectValues {
                    redirect: granted.redirect(),
                    state: granted.state(),
                    issuer: granted.issuer(),
                },
                AuthorizationAnswer::Code(&code),
            )
        }
        ConsentOutcome::Denied(denied) => authorization_location(
            &RedirectValues {
                redirect: denied.redirect(),
                state: denied.state(),
                issuer: denied.issuer(),
            },
            AuthorizationAnswer::Denial(denied.error()),
        ),
    };
    Zeroizing::new(location)
}

/// Returns the answer for a refusal.
///
/// # Security invariant
///
/// A refusal without a destination carries one registered error code and no
/// received value, and the answer carries no `Location` header, so it cannot
/// redirect a browser to an address that the request supplied. A refusal with a
/// destination builds the location from the registered redirect value alone.
#[must_use]
pub fn refusal_response(denial: ProtocolError, redirect: Option<RefusalRedirect<'_>>) -> Response {
    branded_refusal_response(&PageBranding::default(), denial, redirect)
}

fn branded_refusal_response(
    branding: &PageBranding,
    denial: ProtocolError,
    redirect: Option<RefusalRedirect<'_>>,
) -> Response {
    match redirect {
        None => pages::error_page(StatusCode::BAD_REQUEST, branding, denial.code().as_str()),
        Some(redirect) => see_other(&location(&redirect, denial)),
    }
}

/// Builds the answer that sends a browser to a location.
///
/// # Security invariant
///
/// The status is `303` and never `307`, because a browser that repeats the
/// request with `307` would post the body, and the body of a consent submission
/// names the parked request that the decision already consumed. The location is
/// the value that one of the builders in this module produced, and a value that
/// cannot be written as a header answers `503` rather than a partial redirect.
fn see_other(location: &str) -> Response {
    let mut response = pages::response(StatusCode::SEE_OTHER, String::new());
    match HeaderValue::from_str(location) {
        Ok(value) => {
            response.headers_mut().insert(LOCATION, value);
            response
        }
        Err(_) => http_util::unavailable(),
    }
}

/// The values that an authorization response needs to reach a destination.
///
/// # Security invariant
///
/// The redirect is a value that the registered matcher accepted, the state is
/// the validated client value, and the issuer is the configured one, so the
/// response can only reach a destination that the registration admits and can
/// only describe an answer that this deployment decided.
#[derive(Clone, Copy, Debug)]
pub struct RedirectValues<'a> {
    /// The destination that the matcher accepted.
    pub redirect: &'a Redirect,
    /// The client state that the parked request carried, when it carried one.
    pub state: Option<&'a ClientState>,
    /// The identifier of this deployment.
    pub issuer: &'a Issuer,
}

/// The name that the refusal shape uses for the values of a redirect.
///
/// A denial and a code travel to the client in the same three values, so one
/// type describes both. The alias keeps the name that the refusal helpers and
/// their tests state.
pub type RefusalRedirect<'a> = RedirectValues<'a>;

/// What an authorization response tells the client.
///
/// # Security invariant
///
/// The code variant carries the encoding of the code that the core minted for
/// one grant, and the denial variant carries one registered error code and no
/// description, so a client learns which of two outcomes occurred and no reason
/// behind it.
#[derive(Clone, Copy, Debug)]
pub enum AuthorizationAnswer<'a> {
    /// The resource owner granted the request, and this encoded code names the
    /// grant.
    Code(&'a str),
    /// The resource owner denied the request, or the server refused it.
    Denial(ProtocolError),
}

/// Builds the location of an authorization response.
///
/// RFC 6749 section 4.1.2 adds `code` to the query component of the registered
/// redirect value and RFC 6749 section 4.1.2.1 adds `error` instead, and both
/// add `state` when the request carried one. RFC 9207 section 2 adds `iss` to
/// both answers. The registered value can already carry a query, so the
/// function chooses the separator from the value that it holds and appends
/// rather than rebuilds, which preserves every parameter that the operator
/// registered.
///
/// # Security invariant
///
/// Every value is fully encoded, so a state that carries a delimiter cannot add
/// a parameter and an issuer that carries a query cannot change the destination.
/// The destination is the registered value byte for byte, so the answer reaches
/// the host that the operator registered and no other one.
#[must_use]
pub fn authorization_location(
    values: &RedirectValues<'_>,
    answer: AuthorizationAnswer<'_>,
) -> String {
    let mut location = String::with_capacity(values.redirect.as_str().len() + 128);
    location.push_str(values.redirect.as_str());
    match answer {
        AuthorizationAnswer::Code(code) => {
            http_util::append_query_parameter(&mut location, "code", code)
        }
        AuthorizationAnswer::Denial(denial) => {
            http_util::append_query_parameter(&mut location, "error", denial.code().as_str());
        }
    }
    if let Some(state) = values.state {
        http_util::append_query_parameter(&mut location, "state", state.as_str());
    }
    http_util::append_query_parameter(&mut location, "iss", values.issuer.as_str());
    location
}

/// Builds the location of an authorization error response.
///
/// # Security invariant
///
/// The function delegates to [`authorization_location`], so a denial and a grant
/// share one construction and neither can reach a destination that the other
/// one refuses.
#[must_use]
pub fn location(redirect: &RefusalRedirect<'_>, denial: ProtocolError) -> String {
    authorization_location(redirect, AuthorizationAnswer::Denial(denial))
}

/// Returns the answer to an attempt that the credential capability could not
/// start within its permit deadline.
///
/// # Security invariant
///
/// The answer carries the delay that the capability stated and no count and no
/// reason, so it tells an attacker that the process is saturated and nothing
/// about a credential. The page names the registered code that a fixed window
/// uses, because no stored specification defines a code for a capacity refusal
/// either. The delay is at least [`http_util::MINIMUM_RETRY_SECONDS`], so a
/// capability that reports a delay of zero cannot produce an answer that a
/// client reads as an invitation.
fn denied_response(branding: &PageBranding, retry_after: Lifetime, now: Timestamp) -> Response {
    let until = now.checked_add(retry_after).unwrap_or(now);
    limited_response(branding, until, now)
}

/// Returns the answer to an attempt that the window refused.
///
/// # Security invariant
///
/// The answer carries the instant that the limiter reported and no count, so it
/// cannot tell an attacker how many guesses remain. The delay is at least
/// [`http_util::MINIMUM_RETRY_SECONDS`], so a clock that moves backwards cannot
/// produce a delay that a client reads as an invitation.
fn limited_response(branding: &PageBranding, until: Timestamp, now: Timestamp) -> Response {
    let seconds = http_util::retry_after_seconds(until, now);
    let mut response = pages::error_page(StatusCode::TOO_MANY_REQUESTS, branding, LIMITED.as_str());
    if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
        response.headers_mut().insert(RETRY_AFTER, value);
    }
    response
}

/// Appends one `Set-Cookie` header to a response.
fn with_cookie(mut response: Response, cookie: &str) -> Response {
    match HeaderValue::from_str(cookie) {
        Ok(value) => {
            response.headers_mut().append(SET_COOKIE, value);
            response
        }
        Err(_) => http_util::unavailable(),
    }
}
