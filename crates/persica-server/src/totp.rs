//! Principal-authenticated RFC 6238 TOTP enrollment endpoints (`GET
//! /oauth2/totp/enroll`, `POST /oauth2/totp/enroll/begin`, and `POST
//! /oauth2/totp/enroll/confirm`).
//!
//! Enforces a live `__Host-persica-session` cookie and double-submit CSRF
//! protection via `__Host-persica-csrf` on every mutating enrollment step. Every
//! response carries `Cache-Control: no-store` and `X-Content-Type-Options:
//! nosniff` so provisioning secrets and one-time recovery codes are never
//! cached.
//!
//! # Security invariant
//!
//! Every enrollment transition delegates session validation, challenge
//! lifecycle, TOTP verification, and atomic persistence to
//! [`carozo::begin_enrollment`] and [`carozo::confirm_enrollment`], and
//! persists every returned [`carozo::AuditTrail`] before writing a response.
//! Submitted 6-digit codes move into [`carozo::Secret`] immediately after
//! parsing and are never logged.

use bytes::Bytes;
use carozo::{
    ChallengeId, Entropy, Fault, Form, Outcome, Recognized, RecoveryCode, Secret, Timestamp,
    TotpEnrollBeginOutcome, TotpEnrollCaps, TotpEnrollConfirmOutcome, TotpHash, begin_enrollment,
    confirm_enrollment,
};
use http::{HeaderMap, StatusCode};
use http_body_util::Full;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::composition::Adapters;
use crate::config::{EndpointConfig, PageBranding};
use crate::diagnostics;
use crate::http_util;
use crate::pages::{self, TotpEnrollmentView, TotpPageView};

/// Fixed path of the TOTP enrollment page.
pub const TOTP_ENROLL_PATH: &str = "/oauth2/totp/enroll";

/// Fixed path that starts a single-use TOTP enrollment challenge.
pub const TOTP_ENROLL_BEGIN_PATH: &str = "/oauth2/totp/enroll/begin";

/// Fixed path that confirms a single-use TOTP enrollment challenge.
pub const TOTP_ENROLL_CONFIRM_PATH: &str = "/oauth2/totp/enroll/confirm";

/// Request and response header carrying the double-submit CSRF token.
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Form field carrying the double-submit CSRF token.
pub const CSRF_FIELD: &str = "csrf";

/// Form field selecting the TOTP HMAC algorithm (`SHA1` or `SHA256`).
pub const ALGORITHM_FIELD: &str = "algorithm";

/// Form field carrying the single-use enrollment challenge identifier.
pub const CHALLENGE_ID_FIELD: &str = "challenge_id";

/// Form field carrying the 6-digit confirmation TOTP code.
pub const CODE_FIELD: &str = "code";

/// One HTTP response from the TOTP enrollment endpoints.
pub type Response = http::Response<Full<Bytes>>;

/// JSON request payload for `POST /oauth2/totp/enroll/begin`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BeginJsonRequest {
    algorithm: Option<String>,
}

/// JSON request payload for `POST /oauth2/totp/enroll/confirm`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmJsonRequest {
    challenge_id: String,
    code: String,
}

/// JSON response payload for `GET /oauth2/totp/enroll`.
#[derive(Serialize)]
struct EnrollPageJson<'a> {
    subject: &'a str,
    csrf_token: &'a str,
}

/// JSON response payload for `POST /oauth2/totp/enroll/begin`.
#[derive(Serialize)]
struct BeginJsonResponse<'a> {
    challenge_id: String,
    algorithm: &'a str,
    secret_base32: &'a str,
    otpauth_uri: &'a str,
}

/// JSON response payload for `POST /oauth2/totp/enroll/confirm`.
#[derive(Serialize)]
struct ConfirmJsonResponse<'a> {
    enrolled: bool,
    recovery_codes: Vec<&'a str>,
}

/// Handles `GET /oauth2/totp/enroll`.
///
/// # Security invariant
///
/// Validates a live `__Host-persica-session` cookie before minting a fresh 128-bit
/// double-submit CSRF token via [`Entropy`]. Sets `__Host-persica-csrf` with
/// `Secure; HttpOnly; SameSite=Lax; Path=/` and mirrors the token in the
/// `X-CSRF-Token` header and hidden form field.
pub async fn serve_enroll_page(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    now: Timestamp,
) -> Response {
    let wants_json = http_util::prefers_json(headers);
    let branding = endpoint.branding();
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
        pages::totp_enroll_page(&TotpPageView {
            branding: endpoint.branding(),
            issuer: endpoint.issuer().as_str(),
            subject: live.principal().as_str(),
            status: "Generate a secret key to enroll an authenticator application.",
            csrf: &csrf_token,
            enrollment: None,
            recovery_codes: None,
        })
    };
    http_util::attach_csrf(&mut response, &csrf_token);
    response
}

/// Handles `POST /oauth2/totp/enroll/begin`.
///
/// # Security invariant
///
/// Requires a live `__Host-persica-session` cookie and an exact constant-time match
/// between `__Host-persica-csrf` and either the `csrf` form field or the
/// `X-CSRF-Token` header. Returns provisioning secrets with
/// `Cache-Control: no-store`.
pub async fn serve_enroll_begin(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    body: &[u8],
    now: Timestamp,
) -> Response {
    let wants_json = http_util::prefers_json(headers);
    let branding = endpoint.branding();
    let Some(session_hash) = http_util::session_hash_from(headers) else {
        return unauthorized(wants_json, branding);
    };

    let (csrf_token, algorithm) = if http_util::is_form_urlencoded(headers) {
        let Ok(text) = core::str::from_utf8(body) else {
            return bad_request(wants_json, branding, "invalid_request");
        };
        let Ok(form) = Form::parse(text) else {
            return bad_request(wants_json, branding, "invalid_request");
        };
        let Some(token) = http_util::validate_csrf(headers, form.value(CSRF_FIELD)) else {
            return forbidden(wants_json, branding);
        };
        let algorithm = match form.value(ALGORITHM_FIELD) {
            None | Some("") => TotpHash::Sha1,
            Some(raw) => match TotpHash::parse(raw) {
                Some(alg) => alg,
                None => return bad_request(wants_json, branding, "invalid_request"),
            },
        };
        (token, algorithm)
    } else if http_util::is_json(headers) || (body.is_empty() && wants_json) {
        let Some(token) = http_util::validate_csrf(headers, None) else {
            return forbidden(wants_json, branding);
        };
        let algorithm = if body.is_empty() {
            TotpHash::Sha1
        } else {
            let Ok(parsed) = serde_json::from_slice::<BeginJsonRequest>(body) else {
                return bad_request(wants_json, branding, "invalid_request");
            };
            match parsed.algorithm.as_deref() {
                None | Some("") => TotpHash::Sha1,
                Some(raw) => match TotpHash::parse(raw) {
                    Some(alg) => alg,
                    None => return bad_request(wants_json, branding, "invalid_request"),
                },
            }
        };
        (token, algorithm)
    } else {
        return bad_request(wants_json, branding, "invalid_request");
    };

    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = TotpEnrollCaps {
        now,
        policy: &policy,
        issuer: endpoint.issuer(),
        principals: adapters.principal_lookup().as_ref(),
        totp: adapters.totp_store().as_ref(),
        sessions: adapters.sessions().as_ref(),
        challenges: adapters.challenges().as_ref(),
        entropy,
    };
    let decision = match begin_enrollment(&caps, session_hash, algorithm).await {
        Ok(decision) => decision,
        Err(fault) => return http_util::fault_response(fault),
    };
    let outcome = diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await;
    match outcome {
        Outcome::Granted(TotpEnrollBeginOutcome::Unauthenticated) => {
            unauthorized(wants_json, branding)
        }
        Outcome::Granted(TotpEnrollBeginOutcome::Challenge(challenge)) => {
            if wants_json {
                let payload = BeginJsonResponse {
                    challenge_id: challenge.challenge_id().encode(),
                    algorithm: challenge.algorithm().as_str(),
                    secret_base32: challenge.secret_base32(),
                    otpauth_uri: challenge.otpauth_uri(),
                };
                http_util::json_no_store(StatusCode::OK, &payload)
            } else {
                let challenge_id = challenge.challenge_id().encode();
                pages::totp_enroll_page(&TotpPageView {
                    branding,
                    issuer: endpoint.issuer().as_str(),
                    subject: challenge.subject().as_str(),
                    status: "Add the secret to your authenticator application and submit a 6-digit code to confirm enrollment.",
                    csrf: &csrf_token,
                    enrollment: Some(TotpEnrollmentView {
                        challenge_id: &challenge_id,
                        secret_base32: challenge.secret_base32(),
                        otpauth_uri: challenge.otpauth_uri(),
                    }),
                    recovery_codes: None,
                })
            }
        }
        Outcome::Denied(denial) => bad_request(wants_json, branding, denial.code().as_str()),
    }
}

/// Handles `POST /oauth2/totp/enroll/confirm`.
///
/// # Security invariant
///
/// Requires a live `__Host-persica-session` cookie and an exact constant-time match
/// between `__Host-persica-csrf` and either the `csrf` form field or the
/// `X-CSRF-Token` header. Persists the returned [`carozo::AuditTrail`] and
/// returns one-time plaintext recovery codes with `Cache-Control: no-store`.
pub async fn serve_enroll_confirm(
    endpoint: &EndpointConfig,
    adapters: &Adapters,
    headers: &HeaderMap,
    body: &[u8],
    now: Timestamp,
) -> Response {
    let wants_json = http_util::prefers_json(headers);
    let branding = endpoint.branding();
    let Some(session_hash) = http_util::session_hash_from(headers) else {
        return unauthorized(wants_json, branding);
    };

    let (csrf_token, raw_challenge_id, code_secret) = if http_util::is_form_urlencoded(headers) {
        let Ok(text) = core::str::from_utf8(body) else {
            return bad_request(wants_json, branding, "invalid_request");
        };
        let Ok(mut form) = Form::parse(text) else {
            return bad_request(wants_json, branding, "invalid_request");
        };
        let Some(token) = http_util::validate_csrf(headers, form.value(CSRF_FIELD)) else {
            return forbidden(wants_json, branding);
        };
        let Some(challenge_id) = form.value(CHALLENGE_ID_FIELD).map(ToOwned::to_owned) else {
            return bad_request(wants_json, branding, "invalid_request");
        };
        let Some(code) = form.take_secret(CODE_FIELD) else {
            return bad_request(wants_json, branding, "invalid_request");
        };
        (token, challenge_id, code)
    } else if http_util::is_json(headers) {
        let Some(token) = http_util::validate_csrf(headers, None) else {
            return forbidden(wants_json, branding);
        };
        let Ok(parsed) = serde_json::from_slice::<ConfirmJsonRequest>(body) else {
            return bad_request(wants_json, branding, "invalid_request");
        };
        (token, parsed.challenge_id, Secret::new(parsed.code))
    } else {
        return bad_request(wants_json, branding, "invalid_request");
    };

    let Some(challenge_id) = ChallengeId::parse(&raw_challenge_id) else {
        return bad_request(wants_json, branding, "invalid_challenge");
    };

    let policy = endpoint.policy();
    let entropy = Entropy::new(adapters.source().as_ref());
    let caps = TotpEnrollCaps {
        now,
        policy: &policy,
        issuer: endpoint.issuer(),
        principals: adapters.principal_lookup().as_ref(),
        totp: adapters.totp_store().as_ref(),
        sessions: adapters.sessions().as_ref(),
        challenges: adapters.challenges().as_ref(),
        entropy,
    };
    let decision =
        match confirm_enrollment(&caps, session_hash, challenge_id, code_secret.expose()).await {
            Ok(decision) => decision,
            Err(fault) => return http_util::fault_response(fault),
        };
    drop(code_secret);
    let outcome = diagnostics::persist_decision(adapters.audit().as_ref(), now, decision).await;
    match outcome {
        Outcome::Granted(TotpEnrollConfirmOutcome::Unauthenticated) => {
            unauthorized(wants_json, branding)
        }
        Outcome::Granted(TotpEnrollConfirmOutcome::InvalidChallenge) => {
            bad_request(wants_json, branding, "invalid_challenge")
        }
        Outcome::Granted(TotpEnrollConfirmOutcome::InvalidCode) => {
            bad_request(wants_json, branding, "invalid_code")
        }
        Outcome::Granted(TotpEnrollConfirmOutcome::Enrolled {
            subject,
            recovery_codes,
        }) => {
            let formatted: Vec<Zeroizing<String>> = recovery_codes
                .iter()
                .map(RecoveryCode::format_display)
                .collect();
            if wants_json {
                let code_refs: Vec<&str> = formatted.iter().map(|code| code.as_str()).collect();
                let payload = ConfirmJsonResponse {
                    enrolled: true,
                    recovery_codes: code_refs,
                };
                http_util::json_no_store(StatusCode::OK, &payload)
            } else {
                let mut joined = Zeroizing::new(String::new());
                for (index, code) in formatted.iter().enumerate() {
                    if index > 0 {
                        joined.push('\n');
                    }
                    joined.push_str(code);
                }
                pages::totp_enroll_page(&TotpPageView {
                    branding,
                    issuer: endpoint.issuer().as_str(),
                    subject: subject.as_str(),
                    status: "Authenticator enrollment is complete. Store these single-use recovery codes in a secure location.",
                    csrf: &csrf_token,
                    enrollment: None,
                    recovery_codes: Some(joined.as_str()),
                })
            }
        }
        Outcome::Denied(denial) => bad_request(wants_json, branding, denial.code().as_str()),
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

/// Builds a `400 Bad Request` response with a closed error identifier.
fn bad_request(wants_json: bool, branding: &PageBranding, code: &str) -> Response {
    if wants_json {
        http_util::error_json(StatusCode::BAD_REQUEST, code)
    } else {
        pages::error_page(StatusCode::BAD_REQUEST, branding, code)
    }
}
