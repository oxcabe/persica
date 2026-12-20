//! WebAuthn resident passkey ceremony HTTP endpoints (`/oauth2/webauthn/*`).
//!
//! Serves zero-inline-script ceremony pages for passkey authentication and
//! enrollment together with their same-origin JSON options and finish routes.
//! All six routes return `404 Not Found` when `[webauthn]` is absent from
//! configuration, emit zero CORS headers, and carry `Cache-Control: no-store`,
//! `Referrer-Policy: no-referrer`, and `X-Content-Type-Options: nosniff`.
//!
//! # Security invariant
//!
//! Every registration and authentication decision executes inside `carozo`
//! (`begin_registration`, `finish_registration`, `begin_authentication`, and
//! `finish_authentication`) and persists its returned [`carozo::AuditTrail`]
//! before answering. Enrollment endpoints require both a live
//! `__Host-persica-session` cookie and constant-time double-submit CSRF validation
//! via `__Host-persica-csrf` and `X-CSRF-Token`. Every HTML ceremony page loads
//! only the static `/assets/webauthn.js` asset under
//! [`crate::pages::WEBAUTHN_CONTENT_SECURITY_POLICY`] with zero inline scripts.

use bytes::Bytes;
use carozo::{
    AuthorizationDetails, COSE_ALG_EDDSA, COSE_ALG_ES256, Entropy, Fault, Form, HANDLE_FIELD,
    Outcome, ParkedHandle, ParkedSignInStatus, Recognized, Timestamp, WebAuthnAuthBeginOutcome,
    WebAuthnAuthCaps, WebAuthnAuthFinishInput, WebAuthnAuthFinishOutcome, WebAuthnEnrollCaps,
    WebAuthnRegBeginOutcome, WebAuthnRegFinishInput, WebAuthnRegFinishOutcome,
    begin_authentication, begin_registration, finish_authentication, finish_registration,
};
use http::header::{HeaderValue, RETRY_AFTER, SET_COOKIE};
use http::{HeaderMap, StatusCode};
use http_body_util::Full;
use serde::{Deserialize, Serialize};

use crate::authorize::{
    AUTHORIZE_CONSENT_PATH, AUTHORIZE_PATH, RefusalRedirect, location as refusal_location,
};
use crate::composition::Adapters;
use crate::config::{EndpointConfig, PageBranding};
use crate::cookie::{self, CORRELATOR_COOKIE};
use crate::diagnostics;
use crate::http_util;
use crate::pages;

/// Fixed path of the isolated passkey authentication ceremony page.
pub const WEBAUTHN_AUTH_PATH: &str = "/oauth2/webauthn/authenticate";

/// Fixed path that starts a discoverable passkey authentication challenge.
pub const WEBAUTHN_AUTH_OPTIONS_PATH: &str = "/oauth2/webauthn/authenticate/options";

/// Fixed path that verifies a passkey authentication assertion.
pub const WEBAUTHN_AUTH_FINISH_PATH: &str = "/oauth2/webauthn/authenticate/finish";

/// Fixed path of the isolated passkey enrollment ceremony page.
pub const WEBAUTHN_ENROLL_PATH: &str = "/oauth2/webauthn/enroll";

/// Fixed path that starts a passkey registration challenge.
pub const WEBAUTHN_ENROLL_OPTIONS_PATH: &str = "/oauth2/webauthn/enroll/options";

/// Fixed path that verifies and persists a passkey registration response.
pub const WEBAUTHN_ENROLL_FINISH_PATH: &str = "/oauth2/webauthn/enroll/finish";

/// One HTTP response from the WebAuthn ceremony endpoints.
pub type Response = http::Response<Full<Bytes>>;

/// JSON request payload for `POST /oauth2/webauthn/authenticate/options`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthOptionsRequest {
    handle: String,
}

/// JSON response payload for `POST /oauth2/webauthn/authenticate/options`.
#[derive(Serialize)]
struct AuthOptionsResponse<'a> {
    challenge_id: String,
    challenge: String,
    rp_id: &'a str,
    user_verification: &'static str,
}

/// JSON request payload for `POST /oauth2/webauthn/authenticate/finish`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthFinishRequest {
    #[serde(default)]
    handle: Option<String>,
    challenge_id: String,
    credential_id: String,
    authenticator_data: String,
    client_data_json: String,
    signature: String,
}

/// JSON response payload for `POST /oauth2/webauthn/authenticate/finish`.
#[derive(Serialize)]
struct AuthFinishResponse<'a> {
    ok: bool,
    handle: String,
    client: &'a str,
    scopes: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    authorization_details_summary: Vec<String>,
    subject: &'a str,
    consent_action: &'static str,
    consent_url: &'static str,
}

/// JSON redirect payload returned when passkey authentication verified a
/// principal whose authentication strength failed the RFC 9470 `acr_values`
/// requirement of the parked request.
#[derive(Serialize)]
struct AuthFinishRedirectResponse {
    redirect_to: String,
}

/// JSON response payload for `GET /oauth2/webauthn/enroll` when JSON is
/// requested.
#[derive(Serialize)]
struct EnrollPageJson<'a> {
    subject: &'a str,
    csrf_token: &'a str,
}

/// Relying Party JSON sub-object inside WebAuthn registration options.
#[derive(Serialize)]
struct RpEntity<'a> {
    id: &'a str,
    name: &'a str,
}

/// User entity JSON sub-object inside WebAuthn registration options.
#[derive(Serialize)]
struct UserEntity<'a> {
    id: String,
    name: &'a str,
    #[serde(rename = "displayName")]
    display_name: &'a str,
}

/// Supported public-key credential parameter entry (`ES256` or `EdDSA`).
#[derive(Serialize)]
struct PubKeyCredParam {
    #[serde(rename = "type")]
    kind: &'static str,
    alg: i64,
}

/// Resident-key authenticator selection criteria for passkey registration.
#[derive(Serialize)]
struct AuthenticatorSelection {
    #[serde(rename = "residentKey")]
    resident_key: &'static str,
    #[serde(rename = "requireResidentKey")]
    require_resident_key: bool,
    #[serde(rename = "userVerification")]
    user_verification: &'static str,
}

/// Credential descriptor entry inside `excludeCredentials`.
#[derive(Serialize)]
struct CredentialDescriptor {
    #[serde(rename = "type")]
    kind: &'static str,
    id: String,
}

/// JSON response payload for `POST /oauth2/webauthn/enroll/options`.
#[derive(Serialize)]
struct EnrollOptionsResponse<'a> {
    challenge_id: String,
    challenge: String,
    rp: RpEntity<'a>,
    user: UserEntity<'a>,
    #[serde(rename = "pubKeyCredParams")]
    pub_key_cred_params: [PubKeyCredParam; 2],
    #[serde(rename = "authenticatorSelection")]
    authenticator_selection: AuthenticatorSelection,
    attestation: &'static str,
    #[serde(rename = "excludeCredentials")]
    exclude_credentials: Vec<CredentialDescriptor>,
}

/// JSON request payload for `POST /oauth2/webauthn/enroll/finish`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollFinishRequest {
    challenge_id: String,
    attestation_object: String,
    client_data_json: String,
    #[serde(default)]
    label: String,
}

/// JSON response payload for `POST /oauth2/webauthn/enroll/finish`.
#[derive(Serialize)]
struct EnrollFinishResponse {
    enrolled: bool,
    credential_id: String,
}

/// Handles `GET /oauth2/webauthn/authenticate`.
///
/// # Security invariant
///
/// Returns `404 Not Found` when `[webauthn]` is not configured, validates the
/// `handle` query parameter through [`ParkedHandle::parse`], and renders
/// `Page::PasskeySignIn` under
/// [`crate::pages::WEBAUTHN_CONTENT_SECURITY_POLICY`] with `form-action 'self'`
/// and zero inline scripts.
pub fn serve_auth_page(endpoint: &EndpointConfig, query: &str) -> Response {
    if endpoint.webauthn().is_none() {
        return not_found(false);
    }
    let branding = endpoint.branding();
    let Ok(form) = Form::parse(query) else {
        return bad_request(false, branding, "invalid_request");
    };
    let Some(handle) = form
        .value(HANDLE_FIELD)
        .and_then(|raw| ParkedHandle::parse(raw).ok())
    else {
        return bad_request(false, branding, "invalid_request");
    };

    let handle_text = handle.encode();
    pages::passkey_sign_in_page(branding, endpoint.issuer().as_str(), &handle_text)
}

/// Handles `POST /oauth2/webauthn/authenticate/options`.
///
/// # Security invariant
///
/// Requires `[webauthn]` configuration, `Content-Type: application/json`, and
/// an exact constant-time match between `handle` and the
/// `__Host-persica-correlator` cookie before delegating challenge issuance to
/// [`begin_authentication`]. Persists the returned [`carozo::AuditTrail`]
/// before answering and returns `400 Bad Request` (`invalid_request`) with
/// `Cache-Control: no-store` when the handle is missing, expired, or refused.
pub async fn serve_auth_options(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    body: &[u8],
    now: Timestamp,
) -> Response {
    let Some(webauthn) = endpoint.webauthn() else {
        return not_found(true);
    };
    let branding = endpoint.branding();
    if !http_util::is_json(headers) {
        return bad_request(true, branding, "invalid_request");
    }
    let Ok(request) = serde_json::from_slice::<AuthOptionsRequest>(body) else {
        return bad_request(true, branding, "invalid_request");
    };
    if !http_util::validate_double_submit_cookie(headers, CORRELATOR_COOKIE, &request.handle) {
        return bad_request(true, branding, "invalid_request");
    }
    let Ok(handle) = ParkedHandle::parse(&request.handle) else {
        return bad_request(true, branding, "invalid_request");
    };

    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = WebAuthnAuthCaps {
        now,
        policy: &policy,
        issuer: endpoint.issuer(),
        webauthn,
        principals: adapters.principal_lookup().as_ref(),
        passkeys: adapters.passkey_store().as_ref(),
        sessions: adapters.sessions().as_ref(),
        challenges: adapters.challenges().as_ref(),
        attempts: adapters.attempts().as_ref(),
        entropy,
    };
    let decision = match begin_authentication(&caps, handle).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    let outcome = diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await;
    match outcome {
        Outcome::Granted(WebAuthnAuthBeginOutcome::Options(options)) => {
            let payload = AuthOptionsResponse {
                challenge_id: options.challenge_id().encode(),
                challenge: options.challenge().encode(),
                rp_id: options.rp_id(),
                user_verification: options.user_verification().as_str(),
            };
            http_util::json_no_store(StatusCode::OK, &payload)
        }
        Outcome::Granted(WebAuthnAuthBeginOutcome::Refused) => {
            bad_request(true, branding, "invalid_request")
        }
        Outcome::Denied(denial) => bad_request(true, branding, denial.code().as_str()),
    }
}

/// Handles `POST /oauth2/webauthn/authenticate/finish`.
///
/// # Security invariant
///
/// Decodes bounded base64url assertion fields, delegates cryptographic
/// verification, monotonic counter advancement, lockout enforcement, and atomic
/// session admission to [`finish_authentication`], persists the audit trail,
/// and sets both `__Host-persica-session` and `__Host-persica-correlator` cookies on
/// admission so the subsequent consent submission reaches `/oauth2/authorize`.
pub async fn serve_auth_finish(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    body: &[u8],
    now: Timestamp,
) -> Response {
    let Some(webauthn) = endpoint.webauthn() else {
        return not_found(true);
    };
    let branding = endpoint.branding();
    if !http_util::is_json(headers) {
        return bad_request(true, branding, "invalid_request");
    }
    let Ok(request) = serde_json::from_slice::<AuthFinishRequest>(body) else {
        return bad_request(true, branding, "invalid_request");
    };
    if let Some(submitted_handle) = request.handle.as_deref()
        && !http_util::validate_double_submit_cookie(headers, CORRELATOR_COOKIE, submitted_handle)
    {
        return bad_request(true, branding, "invalid_request");
    }
    if let Some(correlator_raw) = cookie::value(headers, CORRELATOR_COOKIE) {
        let Ok(correlator_handle) = ParkedHandle::parse(correlator_raw) else {
            return bad_request(true, branding, "invalid_request");
        };
        match adapters
            .sessions()
            .parked_sign_in_requirements(correlator_handle, now)
            .await
        {
            Ok(ParkedSignInStatus::Awaiting { .. }) => {}
            Ok(_) => return bad_request(true, branding, "invalid_request"),
            Err(unavailable) => {
                return http_util::fault_response(Fault::Unavailable(unavailable));
            }
        }
    }
    let Some(input) = WebAuthnAuthFinishInput::from_base64url(
        &request.challenge_id,
        &request.credential_id,
        &request.authenticator_data,
        &request.client_data_json,
        &request.signature,
    ) else {
        return bad_request(true, branding, "invalid_request");
    };

    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = WebAuthnAuthCaps {
        now,
        policy: &policy,
        issuer: endpoint.issuer(),
        webauthn,
        principals: adapters.principal_lookup().as_ref(),
        passkeys: adapters.passkey_store().as_ref(),
        sessions: adapters.sessions().as_ref(),
        challenges: adapters.challenges().as_ref(),
        attempts: adapters.attempts().as_ref(),
        entropy,
    };
    let decision = match finish_authentication(&caps, input).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    let outcome = diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await;
    match outcome {
        Outcome::Granted(WebAuthnAuthFinishOutcome::Consent(view)) => {
            let handle = view.handle().encode();
            let session = view.session().encode();
            let authorization_details_summary = view
                .authorization_details()
                .map(AuthorizationDetails::summary_lines)
                .unwrap_or_default();
            let payload = AuthFinishResponse {
                ok: true,
                handle: handle.clone(),
                client: view.client().as_str(),
                scopes: view.scopes().to_string(),
                authorization_details_summary,
                subject: view.subject().as_str(),
                consent_action: AUTHORIZE_PATH,
                consent_url: AUTHORIZE_CONSENT_PATH,
            };
            let mut response = http_util::json_no_store(StatusCode::OK, &payload);
            let headers = response.headers_mut();
            headers.append(
                SET_COOKIE,
                HeaderValue::from_str(&cookie::session_cookie(&session))
                    .expect("minted session cookie is visible ASCII"),
            );
            headers.append(
                SET_COOKIE,
                HeaderValue::from_str(&cookie::correlator_cookie(&handle))
                    .expect("minted correlator cookie is visible ASCII"),
            );
            response
        }
        Outcome::Granted(WebAuthnAuthFinishOutcome::Redirected(denial)) => {
            let redirect_to = refusal_location(
                &RefusalRedirect {
                    redirect: denial.redirect(),
                    state: denial.state(),
                    issuer: denial.issuer(),
                },
                denial.error(),
            );
            http_util::json_no_store(StatusCode::OK, &AuthFinishRedirectResponse { redirect_to })
        }
        Outcome::Granted(WebAuthnAuthFinishOutcome::Refused) => {
            http_util::error_json(StatusCode::UNAUTHORIZED, "access_denied")
        }
        Outcome::Granted(WebAuthnAuthFinishOutcome::Limited { until }) => {
            limited_json_response(until, now)
        }
        Outcome::Denied(denial) => bad_request(true, branding, denial.code().as_str()),
    }
}

/// Handles `GET /oauth2/webauthn/enroll`.
///
/// # Security invariant
///
/// Requires `[webauthn]` configuration and a live `__Host-persica-session` cookie,
/// mints a fresh double-submit CSRF token (`__Host-persica-csrf` and
/// `X-CSRF-Token`), and serves `Page::PasskeyEnroll` under
/// [`crate::pages::WEBAUTHN_CONTENT_SECURITY_POLICY`] with zero inline scripts.
pub async fn serve_enroll_page(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    now: Timestamp,
) -> Response {
    let wants_json = http_util::prefers_json(headers);
    let branding = endpoint.branding();
    if endpoint.webauthn().is_none() {
        return not_found(wants_json);
    }
    let Some(session_hash) = http_util::session_hash_from(headers) else {
        return unauthorized(wants_json, branding);
    };
    let Some(session_expires_at) = now.checked_add(endpoint.policy().session_lifetime()) else {
        return http_util::fault_response(Fault::invariant("session expiry timestamp overflowed"));
    };
    let live = match adapters
        .sessions()
        .touch(session_hash, now, session_expires_at)
        .await
    {
        Ok(Recognized::Live(live)) => live,
        Ok(Recognized::Unknown) | Ok(_) => return unauthorized(wants_json, branding),
        Err(unavailable) => return http_util::fault_response(Fault::Unavailable(unavailable)),
    };

    let entropy = Entropy::new(adapters.source().as_ref());
    let csrf_token = match entropy.csrf_token() {
        Ok(token) => token.encode(),
        Err(unavailable) => return http_util::fault_response(Fault::Unavailable(unavailable)),
    };

    let mut response = if wants_json {
        let payload = EnrollPageJson {
            subject: live.principal().as_str(),
            csrf_token: &csrf_token,
        };
        http_util::json_no_store(StatusCode::OK, &payload)
    } else {
        pages::passkey_enroll_page(
            branding,
            endpoint.issuer().as_str(),
            live.principal().as_str(),
            &csrf_token,
        )
    };
    http_util::attach_csrf(&mut response, &csrf_token);
    response
}

/// Handles `POST /oauth2/webauthn/enroll/options`.
///
/// # Security invariant
///
/// Requires `[webauthn]` configuration, a live `__Host-persica-session` cookie,
/// and constant-time double-submit CSRF matching between `__Host-persica-csrf` and
/// `X-CSRF-Token`. Delegates challenge minting and existing-passkey exclusion
/// to [`begin_registration`].
pub async fn serve_enroll_options(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    now: Timestamp,
) -> Response {
    let Some(webauthn) = endpoint.webauthn() else {
        return not_found(true);
    };
    let branding = endpoint.branding();
    let Some(session_hash) = http_util::session_hash_from(headers) else {
        return unauthorized(true, branding);
    };
    if http_util::validate_csrf(headers, None).is_none() {
        return forbidden(true, branding);
    }

    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = WebAuthnEnrollCaps {
        now,
        policy: &policy,
        webauthn,
        principals: adapters.principal_lookup().as_ref(),
        passkeys: adapters.passkey_store().as_ref(),
        sessions: adapters.sessions().as_ref(),
        challenges: adapters.challenges().as_ref(),
        entropy,
    };
    let decision = match begin_registration(&caps, session_hash).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    let outcome = diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await;
    match outcome {
        Outcome::Granted(WebAuthnRegBeginOutcome::Unauthenticated) => unauthorized(true, branding),
        Outcome::Granted(WebAuthnRegBeginOutcome::Options(options)) => {
            let exclude_credentials = options
                .exclude_credential_ids()
                .iter()
                .map(|id| CredentialDescriptor {
                    kind: "public-key",
                    id: id.encode_base64url(),
                })
                .collect();
            let payload = EnrollOptionsResponse {
                challenge_id: options.challenge_id().encode(),
                challenge: options.challenge().encode(),
                rp: RpEntity {
                    id: options.rp_id(),
                    name: options.rp_name(),
                },
                user: UserEntity {
                    id: options.user_id_base64url(),
                    name: options.user_name().as_str(),
                    display_name: options.user_display_name(),
                },
                pub_key_cred_params: [
                    PubKeyCredParam {
                        kind: "public-key",
                        alg: COSE_ALG_ES256,
                    },
                    PubKeyCredParam {
                        kind: "public-key",
                        alg: COSE_ALG_EDDSA,
                    },
                ],
                authenticator_selection: AuthenticatorSelection {
                    resident_key: "required",
                    require_resident_key: true,
                    user_verification: "preferred",
                },
                attestation: "none",
                exclude_credentials,
            };
            http_util::json_no_store(StatusCode::OK, &payload)
        }
        Outcome::Denied(denial) => bad_request(true, branding, denial.code().as_str()),
    }
}

/// Handles `POST /oauth2/webauthn/enroll/finish`.
///
/// # Security invariant
///
/// Requires `[webauthn]` configuration, a live `__Host-persica-session` cookie,
/// constant-time double-submit CSRF matching, and `Content-Type:
/// application/json`. Delegates verification and atomic passkey persistence to
/// [`finish_registration`] and persists the returned audit trail.
pub async fn serve_enroll_finish(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    body: &[u8],
    now: Timestamp,
) -> Response {
    let Some(webauthn) = endpoint.webauthn() else {
        return not_found(true);
    };
    let branding = endpoint.branding();
    let Some(session_hash) = http_util::session_hash_from(headers) else {
        return unauthorized(true, branding);
    };
    if http_util::validate_csrf(headers, None).is_none() {
        return forbidden(true, branding);
    }
    if !http_util::is_json(headers) {
        return bad_request(true, branding, "invalid_request");
    }
    let Ok(request) = serde_json::from_slice::<EnrollFinishRequest>(body) else {
        return bad_request(true, branding, "invalid_request");
    };
    let Some(input) = WebAuthnRegFinishInput::from_base64url(
        &request.challenge_id,
        &request.attestation_object,
        &request.client_data_json,
        request.label,
    ) else {
        return bad_request(true, branding, "invalid_request");
    };

    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = WebAuthnEnrollCaps {
        now,
        policy: &policy,
        webauthn,
        principals: adapters.principal_lookup().as_ref(),
        passkeys: adapters.passkey_store().as_ref(),
        sessions: adapters.sessions().as_ref(),
        challenges: adapters.challenges().as_ref(),
        entropy,
    };
    let decision = match finish_registration(&caps, session_hash, input).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    let outcome = diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await;
    match outcome {
        Outcome::Granted(WebAuthnRegFinishOutcome::Unauthenticated) => unauthorized(true, branding),
        Outcome::Granted(WebAuthnRegFinishOutcome::Refused) => {
            bad_request(true, branding, "passkey_refused")
        }
        Outcome::Granted(WebAuthnRegFinishOutcome::Enrolled { credential_id }) => {
            let payload = EnrollFinishResponse {
                enrolled: true,
                credential_id: credential_id.encode_base64url(),
            };
            http_util::json_no_store(StatusCode::OK, &payload)
        }
        Outcome::Denied(denial) => bad_request(true, branding, denial.code().as_str()),
    }
}

/// Builds a `429 Too Many Requests` response with `Retry-After` derived from
/// `until - now`.
fn limited_json_response(until: Timestamp, now: Timestamp) -> Response {
    let wait_secs = http_util::retry_after_seconds(until, now);
    let mut response =
        http_util::error_json(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
    if let Ok(value) = HeaderValue::from_str(&wait_secs.to_string()) {
        response.headers_mut().insert(RETRY_AFTER, value);
    }
    response
}

/// Builds a `404 Not Found` response when `[webauthn]` is not configured.
fn not_found(wants_json: bool) -> Response {
    if wants_json {
        http_util::error_json(StatusCode::NOT_FOUND, "not_found")
    } else {
        http_util::empty_no_store(StatusCode::NOT_FOUND)
    }
}

/// Builds a `401 Unauthorized` response.
fn unauthorized(wants_json: bool, branding: &PageBranding) -> Response {
    if wants_json {
        http_util::error_json(StatusCode::UNAUTHORIZED, "unauthorized")
    } else {
        pages::error_page(StatusCode::UNAUTHORIZED, branding, "unauthorized")
    }
}

/// Builds a `403 Forbidden` response for missing or mismatched CSRF tokens.
fn forbidden(wants_json: bool, branding: &PageBranding) -> Response {
    if wants_json {
        http_util::error_json(StatusCode::FORBIDDEN, "invalid_csrf")
    } else {
        pages::error_page(StatusCode::FORBIDDEN, branding, "invalid_csrf")
    }
}

/// Builds a `400 Bad Request` response with a closed error code.
fn bad_request(wants_json: bool, branding: &PageBranding, code: &str) -> Response {
    if wants_json {
        http_util::error_json(StatusCode::BAD_REQUEST, code)
    } else {
        pages::error_page(StatusCode::BAD_REQUEST, branding, code)
    }
}
