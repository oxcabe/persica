//! OpenID Connect RP-Initiated Logout endpoint (`GET` and `POST
//! /oauth2/session/end`).
//!
//! Decodes query or form parameters, enforces stateless double-submit CSRF
//! protection on confirmation submissions, invokes [`carozo::begin_logout`],
//! [`carozo::begin_logout_form`], or [`carozo::confirm_logout`], emits the
//! returned [`carozo::AuditTrail`], and renders redirects or compiled HTML
//! pages.
//!
//! # Security invariant
//!
//! Validation failures never redirect to any caller-supplied URI. Confirmation
//! submissions require `Content-Type: application/x-www-form-urlencoded` and an
//! exact constant-time match between the submitted `token` field and the
//! `__Host-persica-logout` cookie before destroying any session. Completed logouts
//! clear `__Host-persica-session` with `Max-Age=0`.

use bytes::Bytes;
use carozo::{
    AuditEvent, AuditTrail, Endpoint, Entropy, ErrorCode, Form, KeyDirectory,
    LOGOUT_DECISION_FIELD, LOGOUT_TOKEN_FIELD, LogoutCaps, LogoutOutcome, LogoutRedirect, Outcome,
    ProtocolError, Timestamp, begin_logout, begin_logout_form, confirm_logout,
};
use http::header::{HeaderValue, LOCATION, SET_COOKIE};
use http::{HeaderMap, StatusCode};
use http_body_util::Full;

use crate::composition::Adapters;
use crate::config::{EndpointConfig, PageBranding};
use crate::cookie::{self, LOGOUT_COOKIE};
use crate::diagnostics;
use crate::http_util;
use crate::pages::{self, LogoutConfirmView};

/// Fixed path of the RP-initiated end-session endpoint.
pub const END_SESSION_PATH: &str = Endpoint::EndSession.path();

/// One HTTP response from the end-session endpoint.
pub type Response = http::Response<Full<Bytes>>;

/// Handles `GET /oauth2/session/end`.
///
/// # Security invariant
///
/// Extracts the optional session digest from `__Host-persica-session` and hands
/// every protocol and redirect check to [`carozo::begin_logout`].
pub async fn serve_get(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    keys: &dyn KeyDirectory,
    headers: &HeaderMap,
    query: &str,
    now: Timestamp,
) -> Response {
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = LogoutCaps {
        now,
        issuer: endpoint.issuer(),
        clients: adapters.client_lookup().as_ref(),
        client_metadata: adapters.client_metadata().as_ref(),
        sessions: adapters.sessions().as_ref(),
        keys,
        entropy,
    };
    let session_hash = http_util::session_hash_from(headers);
    let decision = match begin_logout(&caps, query, session_hash).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    render_outcome(
        endpoint.issuer().as_str(),
        endpoint.branding(),
        diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await,
        false,
    )
}

/// Handles `POST /oauth2/session/end`, covering both RP-initiated form POSTs
/// and browser confirmation form submissions.
///
/// # Security invariant
///
/// Requires `Content-Type: application/x-www-form-urlencoded` and parses the
/// body once with [`Form::parse`]. Submissions that carry a confirmation
/// `decision` field must match the `__Host-persica-logout` double-submit cookie in
/// constant time before reaching [`carozo::confirm_logout`].
pub async fn serve_post(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    keys: &dyn KeyDirectory,
    headers: &HeaderMap,
    body: &[u8],
    now: Timestamp,
) -> Response {
    if !http_util::is_form_urlencoded(headers) {
        return refuse_unvalidated(endpoint.branding(), adapters, now).await;
    }
    let Ok(text) = core::str::from_utf8(body) else {
        return refuse_unvalidated(endpoint.branding(), adapters, now).await;
    };
    let Ok(form) = Form::parse(text) else {
        return refuse_unvalidated(endpoint.branding(), adapters, now).await;
    };

    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = LogoutCaps {
        now,
        issuer: endpoint.issuer(),
        clients: adapters.client_lookup().as_ref(),
        client_metadata: adapters.client_metadata().as_ref(),
        sessions: adapters.sessions().as_ref(),
        keys,
        entropy,
    };
    let session_hash = http_util::session_hash_from(headers);

    if form.value(LOGOUT_DECISION_FIELD).is_some() {
        let Some(form_token) = form.value(LOGOUT_TOKEN_FIELD) else {
            return refuse_unvalidated(endpoint.branding(), adapters, now).await;
        };
        if !http_util::validate_double_submit_cookie(headers, LOGOUT_COOKIE, form_token) {
            return refuse_unvalidated(endpoint.branding(), adapters, now).await;
        }
        let decision = match confirm_logout(&caps, &form, session_hash).await {
            Ok(decision) => decision,
            Err(fault) => return http_util::fault_response(fault),
        };
        render_outcome(
            endpoint.issuer().as_str(),
            endpoint.branding(),
            diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await,
            true,
        )
    } else {
        let decision = match begin_logout_form(&caps, &form, session_hash).await {
            Ok(decision) => decision,
            Err(fault) => return http_util::fault_response(fault),
        };
        render_outcome(
            endpoint.issuer().as_str(),
            endpoint.branding(),
            diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await,
            false,
        )
    }
}

/// Renders one [`Outcome<LogoutOutcome>`] into an HTTP response.
fn render_outcome(
    issuer: &str,
    branding: &PageBranding,
    outcome: Outcome<LogoutOutcome>,
    clear_logout: bool,
) -> Response {
    match outcome {
        Outcome::Granted(LogoutOutcome::Completed { redirect }) => {
            let mut response = match redirect {
                Some(target) => see_other(&post_logout_location(&target)),
                None => pages::signed_out_page(branding, issuer, "You have signed out."),
            };
            append_cookie(&mut response, cookie::clear_session_cookie());
            if clear_logout {
                append_cookie(&mut response, cookie::clear_logout_cookie());
            }
            response
        }
        Outcome::Granted(LogoutOutcome::Confirm(prompt)) => {
            let token = prompt.token().encode();
            let client = prompt.client().map_or("", carozo::ClientIdentifier::as_str);
            let redirect = prompt.redirect().map_or("", |r| r.redirect().as_str());
            let state = prompt
                .redirect()
                .and_then(|r| r.state().map(carozo::ClientState::as_str))
                .unwrap_or("");
            let mut response = pages::logout_confirm_page(&LogoutConfirmView {
                branding,
                subject: prompt.principal().as_str(),
                issuer: prompt.issuer().as_str(),
                token: &token,
                client,
                redirect,
                state,
            });
            append_cookie(&mut response, &cookie::logout_cookie(&token));
            response
        }
        Outcome::Granted(LogoutOutcome::Cancelled) => {
            let mut response = pages::signed_out_page(
                branding,
                issuer,
                "Sign-out was cancelled. Your session remains active.",
            );
            if clear_logout {
                append_cookie(&mut response, cookie::clear_logout_cookie());
            }
            response
        }
        Outcome::Denied(denial) => error_page(branding, denial),
    }
}

/// Emits `LogoutRefused` and returns a non-redirecting `400` error page.
async fn refuse_unvalidated(
    branding: &PageBranding,
    adapters: &Adapters,
    now: Timestamp,
) -> Response {
    let mut audit = AuditTrail::empty();
    audit.push(AuditEvent::logout_refused());
    diagnostics::persist_audit(adapters.audit().as_ref(), now, audit).await;
    error_page(branding, ProtocolError::new(ErrorCode::InvalidRequest))
}

/// Renders a non-redirecting `400 Bad Request` error page.
fn error_page(branding: &PageBranding, denial: ProtocolError) -> Response {
    pages::error_page(StatusCode::BAD_REQUEST, branding, denial.code().as_str())
}

/// Builds a `303 See Other` redirect to a validated post-logout destination.
fn see_other(location: &str) -> Response {
    let mut response = http_util::empty_no_store(StatusCode::SEE_OTHER);
    response.headers_mut().insert(
        LOCATION,
        HeaderValue::from_str(location).expect("validated redirect URI is visible ASCII"),
    );
    response
}

/// Appends one `Set-Cookie` header to `response`.
fn append_cookie(response: &mut Response, value: &str) {
    response.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_str(value).expect("server-minted cookie is visible ASCII"),
    );
}

/// Formats the post-logout `Location` header, appending percent-encoded
/// `state` when present.
fn post_logout_location(target: &LogoutRedirect) -> String {
    let mut location = target.redirect().as_str().to_owned();
    if let Some(state) = target.state() {
        http_util::append_query_parameter(&mut location, "state", state.as_str());
    }
    location
}
