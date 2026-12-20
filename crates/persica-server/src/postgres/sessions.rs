//! PostgreSQL implementations of [`carozo::Sessions`],
//! [`carozo::ChallengeStore`], and [`carozo::ParStore`].
//!
//! # Security Invariant
//!
//! Parked handles are stored as 16-byte binary keys, and sessions are keyed
//! strictly by their 32-byte SHA-256 [`SessionHash`]. Plaintext session
//! identifiers and pushed authorization request handles never reach
//! PostgreSQL. [`Sessions::admit`] runs inside a single database transaction
//! so consuming the sign-in handle, creating the session, and parking the
//! consent handle commit together or roll back completely. [`Sessions::lookup`]
//! performs a read-only `SELECT` without mutating session expiry, and
//! [`Sessions::destroy`] atomically deletes and returns any live session.

use carozo::{
    Acr, AdmissionRequest, Audience, AuthContext, AuthStrength, AuthorizationDetails, Challenge,
    ChallengeId, ChallengeStore, ClientIdentifier, ClientState, Creation, GrantedPermissions,
    IDENTIFIER_LENGTH, JwkThumbprint, MaxAge, Nonce, ParHandleHash, ParLookup, ParStore,
    ParkedHandle, ParkedRequest, ParkedSignInStatus, ParkedStep, PendingChallenge, PortFuture,
    PrincipalId, PromptSet, PushedAuthorization, Recognized, Redirect, Retrieved, Scope, Secret,
    Session, SessionHash, Sessions, Timestamp, TotpHash, TotpSecret, Unavailable,
    WebAuthnChallenge,
};
use serde::{Deserialize, Serialize};
use sqlx::Row as _;
use zeroize::Zeroizing;

use super::{PostgresStore, parse_auth_strength, row_decode_error};

/// Capability name reported when the sessions store fails.
const SESSIONS_CAPABILITY: &str = "sessions";

/// Capability name reported when the ceremony challenge store fails.
const CHALLENGE_CAPABILITY: &str = "challenge_store";

/// Capability name reported when the pushed authorization request store fails.
const PAR_CAPABILITY: &str = "par_store";

/// Step marker stored in `parked_request.step` for [`ParkedStep::AwaitingSignIn`].
const STEP_SIGN_IN: &str = "awaiting_sign_in";

/// Step marker stored in `parked_request.step` for [`ParkedStep::AwaitingConsent`].
const STEP_CONSENT: &str = "awaiting_consent";

/// Challenge kind marker for [`PendingChallenge::TotpEnrollment`].
const CHALLENGE_TOTP_ENROLLMENT: &str = "totp_enrollment";

/// Challenge kind marker for [`PendingChallenge::WebAuthnRegistration`].
const CHALLENGE_WEBAUTHN_REGISTRATION: &str = "webauthn_registration";

/// Challenge kind marker for [`PendingChallenge::WebAuthnAuthentication`].
const CHALLENGE_WEBAUTHN_AUTHENTICATION: &str = "webauthn_authentication";

/// Decodes a validated [`Session`] from a `session` row.
fn decode_session_row(
    session: SessionHash,
    row: &sqlx::postgres::PgRow,
) -> Result<Session, Unavailable> {
    let principal_text: String = row.get("principal_id");
    let issued_at: i64 = row.get("issued_at");
    let stored_expires_at: i64 = row.get("expires_at");
    let acr_text: String = row.get("acr");
    let amr_vec: Vec<String> = row.get("amr");
    let principal = PrincipalId::parse(&principal_text)
        .map_err(|_| row_decode_error("session", "invalid_principal_id", SESSIONS_CAPABILITY))?;
    let auth_strength = parse_auth_strength("session", &acr_text, &amr_vec, SESSIONS_CAPABILITY)?;
    Ok(Session::new(
        session,
        principal,
        Timestamp::from_millis(issued_at),
        Timestamp::from_millis(stored_expires_at),
    )
    .with_auth_strength(auth_strength))
}

impl Sessions for PostgresStore {
    fn park(
        &self,
        handle: ParkedHandle,
        request: ParkedRequest,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let (step, principal_id, auth_time, strength): (
                &str,
                Option<&str>,
                Option<i64>,
                AuthStrength,
            ) = match request.step() {
                ParkedStep::AwaitingSignIn => {
                    (STEP_SIGN_IN, None, None, AuthStrength::password_only())
                }
                ParkedStep::AwaitingConsent { subject, auth } => (
                    STEP_CONSENT,
                    Some(subject.as_str()),
                    Some(auth.auth_time().as_millis()),
                    auth.auth_strength(),
                ),
                _ => return Err(Unavailable::new(SESSIONS_CAPABILITY)),
            };
            let amr = strength.amr().as_strs();
            let requested_audience: Option<Vec<&str>> = request
                .requested_audience()
                .map(|aud| aud.entries().collect());
            let required_acr = request.required_acr().map(Acr::as_str);
            let authorization_details_json = request
                .authorization_details()
                .map(AuthorizationDetails::to_json_string);
            let stored: Option<(Vec<u8>,)> = sqlx::query_as(
                "INSERT INTO parked_request \
                     (handle, client_id, scopes, authorization_details_json, required_acr, challenge, redirect_uri, client_state, nonce, auth_time, acr, amr, dpop_jkt, requested_audience, step, principal_id, expires_at) \
                 VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) \
                 ON CONFLICT (handle) DO UPDATE SET \
                     client_id = EXCLUDED.client_id, \
                     scopes = EXCLUDED.scopes, \
                     authorization_details_json = EXCLUDED.authorization_details_json, \
                     required_acr = EXCLUDED.required_acr, \
                     challenge = EXCLUDED.challenge, \
                     redirect_uri = EXCLUDED.redirect_uri, \
                     client_state = EXCLUDED.client_state, \
                     nonce = EXCLUDED.nonce, \
                     auth_time = EXCLUDED.auth_time, \
                     acr = EXCLUDED.acr, \
                     amr = EXCLUDED.amr, \
                     dpop_jkt = EXCLUDED.dpop_jkt, \
                     requested_audience = EXCLUDED.requested_audience, \
                     step = EXCLUDED.step, \
                     principal_id = EXCLUDED.principal_id, \
                     expires_at = EXCLUDED.expires_at \
                   WHERE parked_request.expires_at <= $18 \
                 RETURNING handle",
            )
            .bind(handle.as_bytes().as_slice())
            .bind(request.client().as_str())
            .bind(request.scopes().to_string())
            .bind(authorization_details_json.as_deref())
            .bind(required_acr)
            .bind(request.challenge().as_str())
            .bind(request.redirect().as_str())
            .bind(request.state().map(ClientState::as_str))
            .bind(request.nonce().map(Nonce::as_str))
            .bind(auth_time)
            .bind(strength.acr().as_str())
            .bind(&amr)
            .bind(request.dpop_jkt().map(JwkThumbprint::as_str))
            .bind(&requested_audience)
            .bind(step)
            .bind(principal_id)
            .bind(expires_at.as_millis())
            .bind(now.as_millis())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;

            if stored.is_some() {
                Ok(Creation::Created)
            } else {
                Ok(Creation::Duplicate)
            }
        })
    }

    fn parked_sign_in_requirements(
        &self,
        handle: ParkedHandle,
        now: Timestamp,
    ) -> PortFuture<'_, ParkedSignInStatus> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row: Option<(Option<String>,)> = sqlx::query_as(
                "SELECT required_acr \
                   FROM parked_request \
                  WHERE handle = $1 \
                    AND step = $2 \
                    AND expires_at > $3",
            )
            .bind(handle.as_bytes().as_slice())
            .bind(STEP_SIGN_IN)
            .bind(now.as_millis())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;

            let Some((raw_acr,)) = row else {
                return Ok(ParkedSignInStatus::Absent);
            };
            let required_acr = match raw_acr {
                Some(text) => Some(Acr::parse(&text).ok_or_else(|| {
                    row_decode_error(
                        "parked_request",
                        "invalid_required_acr",
                        SESSIONS_CAPABILITY,
                    )
                })?),
                None => None,
            };
            Ok(ParkedSignInStatus::Awaiting { required_acr })
        })
    }

    fn parked_consent(
        &self,
        handle: ParkedHandle,
        now: Timestamp,
    ) -> PortFuture<'_, Option<ParkedRequest>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT client_id, scopes, authorization_details_json::text AS authorization_details_text, required_acr, challenge, redirect_uri, client_state, nonce, auth_time, acr, amr, dpop_jkt, requested_audience, principal_id \
                   FROM parked_request \
                  WHERE handle = $1 \
                    AND step = $2 \
                    AND expires_at > $3",
            )
            .bind(handle.as_bytes().as_slice())
            .bind(STEP_CONSENT)
            .bind(now.as_millis())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(None);
            };
            let request = reconstruct_parked(
                row.get::<String, _>("client_id"),
                row.get::<String, _>("scopes"),
                row.get::<Option<String>, _>("authorization_details_text"),
                row.get::<Option<String>, _>("required_acr"),
                row.get::<String, _>("challenge"),
                row.get::<String, _>("redirect_uri"),
                row.get::<Option<String>, _>("client_state"),
                row.get::<Option<String>, _>("nonce"),
                row.get::<Option<i64>, _>("auth_time"),
                row.get::<String, _>("acr"),
                row.get::<Vec<String>, _>("amr"),
                row.get::<Option<String>, _>("dpop_jkt"),
                row.get::<Option<Vec<String>>, _>("requested_audience"),
                STEP_CONSENT,
                row.get::<Option<String>, _>("principal_id"),
            )?;
            Ok(Some(request))
        })
    }

    fn lookup(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT principal_id, issued_at, expires_at, acr, amr \
                   FROM session \
                  WHERE session_hash = $1 \
                    AND expires_at > $2",
            )
            .bind(session.as_bytes().as_slice())
            .bind(now.as_millis())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(Recognized::Unknown);
            };
            Ok(Recognized::Live(decode_session_row(session, &row)?))
        })
    }

    fn admit(&self, request: AdmissionRequest) -> PortFuture<'_, Retrieved> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let mut tx = pool
                .begin()
                .await
                .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;

            let row = sqlx::query(
                "DELETE FROM parked_request \
                  WHERE handle = $1 \
                    AND expires_at > $2 \
                    AND step = $3 \
                 RETURNING client_id, scopes, authorization_details_json::text AS authorization_details_text, required_acr, challenge, redirect_uri, client_state, nonce, auth_time, acr, amr, dpop_jkt, requested_audience",
            )
            .bind(request.handle.as_bytes().as_slice())
            .bind(request.now.as_millis())
            .bind(STEP_SIGN_IN)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(Retrieved::Unknown);
            };

            let base = reconstruct_parked(
                row.get::<String, _>("client_id"),
                row.get::<String, _>("scopes"),
                row.get::<Option<String>, _>("authorization_details_text"),
                row.get::<Option<String>, _>("required_acr"),
                row.get::<String, _>("challenge"),
                row.get::<String, _>("redirect_uri"),
                row.get::<Option<String>, _>("client_state"),
                row.get::<Option<String>, _>("nonce"),
                row.get::<Option<i64>, _>("auth_time"),
                row.get::<String, _>("acr"),
                row.get::<Vec<String>, _>("amr"),
                row.get::<Option<String>, _>("dpop_jkt"),
                row.get::<Option<Vec<String>>, _>("requested_audience"),
                STEP_SIGN_IN,
                None,
            )?;

            if let Some(required_acr) = base.required_acr()
                && request.auth_strength.acr() < required_acr
            {
                tx.commit()
                    .await
                    .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;
                return Ok(Retrieved::InsufficientAcr {
                    request: Box::new(base),
                    required_acr,
                });
            }

            let advanced = base.awaiting_consent(
                request.principal.clone(),
                AuthContext::new(request.now, request.auth_strength),
            );
            let amr = request.auth_strength.amr().as_strs();
            let requested_audience: Option<Vec<&str>> = advanced
                .requested_audience()
                .map(|aud| aud.entries().collect());
            let required_acr = advanced.required_acr().map(Acr::as_str);
            let authorization_details_json = advanced
                .authorization_details()
                .map(AuthorizationDetails::to_json_string);

            let session_stored: Option<(Vec<u8>,)> = sqlx::query_as(
                "INSERT INTO session (session_hash, principal_id, issued_at, expires_at, acr, amr) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (session_hash) DO UPDATE SET \
                     principal_id = EXCLUDED.principal_id, \
                     issued_at = EXCLUDED.issued_at, \
                     expires_at = EXCLUDED.expires_at, \
                     acr = EXCLUDED.acr, \
                     amr = EXCLUDED.amr \
                   WHERE session.expires_at <= $7 \
                 RETURNING session_hash",
            )
            .bind(request.session.as_bytes().as_slice())
            .bind(request.principal.as_str())
            .bind(request.now.as_millis())
            .bind(request.session_expires_at.as_millis())
            .bind(request.auth_strength.acr().as_str())
            .bind(&amr)
            .bind(request.now.as_millis())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;
            if session_stored.is_none() {
                return Err(Unavailable::new(SESSIONS_CAPABILITY));
            }

            let parked_stored: Option<(Vec<u8>,)> = sqlx::query_as(
                "INSERT INTO parked_request \
                     (handle, client_id, scopes, authorization_details_json, required_acr, challenge, redirect_uri, client_state, nonce, auth_time, acr, amr, dpop_jkt, requested_audience, step, principal_id, expires_at) \
                 VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17) \
                 ON CONFLICT (handle) DO UPDATE SET \
                     client_id = EXCLUDED.client_id, \
                     scopes = EXCLUDED.scopes, \
                     authorization_details_json = EXCLUDED.authorization_details_json, \
                     required_acr = EXCLUDED.required_acr, \
                     challenge = EXCLUDED.challenge, \
                     redirect_uri = EXCLUDED.redirect_uri, \
                     client_state = EXCLUDED.client_state, \
                     nonce = EXCLUDED.nonce, \
                     auth_time = EXCLUDED.auth_time, \
                     acr = EXCLUDED.acr, \
                     amr = EXCLUDED.amr, \
                     dpop_jkt = EXCLUDED.dpop_jkt, \
                     requested_audience = EXCLUDED.requested_audience, \
                     step = EXCLUDED.step, \
                     principal_id = EXCLUDED.principal_id, \
                     expires_at = EXCLUDED.expires_at \
                   WHERE parked_request.expires_at <= $18 \
                 RETURNING handle",
            )
            .bind(request.next_handle.as_bytes().as_slice())
            .bind(advanced.client().as_str())
            .bind(advanced.scopes().to_string())
            .bind(authorization_details_json.as_deref())
            .bind(required_acr)
            .bind(advanced.challenge().as_str())
            .bind(advanced.redirect().as_str())
            .bind(advanced.state().map(ClientState::as_str))
            .bind(advanced.nonce().map(Nonce::as_str))
            .bind(advanced.auth_time().map(Timestamp::as_millis))
            .bind(request.auth_strength.acr().as_str())
            .bind(&amr)
            .bind(advanced.dpop_jkt().map(JwkThumbprint::as_str))
            .bind(&requested_audience)
            .bind(STEP_CONSENT)
            .bind(request.principal.as_str())
            .bind(request.parked_expires_at.as_millis())
            .bind(request.now.as_millis())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;
            if parked_stored.is_none() {
                return Err(Unavailable::new(SESSIONS_CAPABILITY));
            }

            tx.commit()
                .await
                .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;
            Ok(Retrieved::Found(advanced))
        })
    }

    fn consume(&self, handle: ParkedHandle, now: Timestamp) -> PortFuture<'_, Retrieved> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "DELETE FROM parked_request \
                  WHERE handle = $1 \
                    AND expires_at > $2 \
                 RETURNING client_id, scopes, authorization_details_json::text AS authorization_details_text, required_acr, challenge, redirect_uri, client_state, nonce, auth_time, acr, amr, dpop_jkt, requested_audience, step, principal_id",
            )
            .bind(handle.as_bytes().as_slice())
            .bind(now.as_millis())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(Retrieved::Unknown);
            };

            let step: String = row.get("step");
            let request = reconstruct_parked(
                row.get::<String, _>("client_id"),
                row.get::<String, _>("scopes"),
                row.get::<Option<String>, _>("authorization_details_text"),
                row.get::<Option<String>, _>("required_acr"),
                row.get::<String, _>("challenge"),
                row.get::<String, _>("redirect_uri"),
                row.get::<Option<String>, _>("client_state"),
                row.get::<Option<String>, _>("nonce"),
                row.get::<Option<i64>, _>("auth_time"),
                row.get::<String, _>("acr"),
                row.get::<Vec<String>, _>("amr"),
                row.get::<Option<String>, _>("dpop_jkt"),
                row.get::<Option<Vec<String>>, _>("requested_audience"),
                &step,
                row.get::<Option<String>, _>("principal_id"),
            )?;
            Ok(Retrieved::Found(request))
        })
    }

    fn touch(
        &self,
        session: SessionHash,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Recognized> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "UPDATE session \
                    SET expires_at = GREATEST(expires_at, $3) \
                  WHERE session_hash = $1 \
                    AND expires_at > $2 \
                 RETURNING principal_id, issued_at, expires_at, acr, amr",
            )
            .bind(session.as_bytes().as_slice())
            .bind(now.as_millis())
            .bind(expires_at.as_millis())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(Recognized::Unknown);
            };

            Ok(Recognized::Live(decode_session_row(session, &row)?))
        })
    }

    fn destroy(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "DELETE FROM session \
                  WHERE session_hash = $1 \
                 RETURNING principal_id, issued_at, expires_at, acr, amr",
            )
            .bind(session.as_bytes().as_slice())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(Recognized::Unknown);
            };
            let stored_expires_at: i64 = row.get("expires_at");
            if now.as_millis() >= stored_expires_at {
                return Ok(Recognized::Unknown);
            }
            Ok(Recognized::Live(decode_session_row(session, &row)?))
        })
    }

    fn destroy_by_principal(&self, principal: PrincipalId) -> PortFuture<'_, u64> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let destroyed = sqlx::query("DELETE FROM session WHERE principal_id = $1")
                .bind(principal.as_str())
                .execute(&pool)
                .await
                .map_err(|_| Unavailable::new(SESSIONS_CAPABILITY))?
                .rows_affected();
            Ok(destroyed)
        })
    }
}

impl ChallengeStore for PostgresStore {
    fn store_challenge(
        &self,
        id: ChallengeId,
        challenge: PendingChallenge,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let (kind, principal_id, parked_handle, payload) = encode_challenge(&challenge)?;
            let stored: Option<(Vec<u8>,)> = sqlx::query_as(
                "INSERT INTO auth_challenge \
                     (challenge_id, kind, principal_id, parked_handle, payload_bytes, expires_at_ms) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (challenge_id) DO UPDATE SET \
                     kind = EXCLUDED.kind, \
                     principal_id = EXCLUDED.principal_id, \
                     parked_handle = EXCLUDED.parked_handle, \
                     payload_bytes = EXCLUDED.payload_bytes, \
                     expires_at_ms = EXCLUDED.expires_at_ms \
                   WHERE auth_challenge.expires_at_ms <= $7 \
                 RETURNING challenge_id",
            )
            .bind(id.as_bytes().as_slice())
            .bind(kind)
            .bind(principal_id.as_deref())
            .bind(parked_handle.as_deref())
            .bind(payload.expose().as_slice())
            .bind(expires_at.as_millis())
            .bind(now.as_millis())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(CHALLENGE_CAPABILITY))?;

            if stored.is_some() {
                Ok(Creation::Created)
            } else {
                Ok(Creation::Duplicate)
            }
        })
    }

    fn consume_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> PortFuture<'_, Option<PendingChallenge>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "DELETE FROM auth_challenge \
                  WHERE challenge_id = $1 \
                 RETURNING kind, principal_id, parked_handle, payload_bytes, expires_at_ms",
            )
            .bind(id.as_bytes().as_slice())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(CHALLENGE_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(None);
            };
            let expires_at_ms: i64 = row.get("expires_at_ms");
            if now.as_millis() >= expires_at_ms {
                return Ok(None);
            }
            let kind: String = row.get("kind");
            let principal_id: Option<String> = row.get("principal_id");
            let parked_handle: Option<Vec<u8>> = row.get("parked_handle");
            let payload_bytes = Zeroizing::new(row.get::<Vec<u8>, _>("payload_bytes"));
            let challenge = decode_challenge(&kind, principal_id, parked_handle, payload_bytes)?;
            Ok(Some(challenge))
        })
    }
}

impl ParStore for PostgresStore {
    fn store_par(
        &self,
        handle: ParHandleHash,
        request: PushedAuthorization,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let payload = StoredParPayload::from_domain(&request);
            let payload_json =
                serde_json::to_string(&payload).map_err(|_| Unavailable::new(PAR_CAPABILITY))?;
            let requested_audience: Option<Vec<&str>> = request
                .requested_audience()
                .map(|aud| aud.entries().collect());
            let stored: Option<(Vec<u8>,)> = sqlx::query_as(
                "INSERT INTO par_request (request_uri_hash, client_id, payload_json, requested_audience, expires_at) \
                 VALUES ($1, $2, $3::jsonb, $4, $5) \
                 ON CONFLICT (request_uri_hash) DO UPDATE SET \
                     client_id = EXCLUDED.client_id, \
                     payload_json = EXCLUDED.payload_json, \
                     requested_audience = EXCLUDED.requested_audience, \
                     expires_at = EXCLUDED.expires_at \
                   WHERE par_request.expires_at <= $6 \
                 RETURNING request_uri_hash",
            )
            .bind(handle.as_bytes().as_slice())
            .bind(request.client().as_str())
            .bind(payload_json)
            .bind(&requested_audience)
            .bind(expires_at.as_millis())
            .bind(now.as_millis())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(PAR_CAPABILITY))?;

            if stored.is_some() {
                Ok(Creation::Created)
            } else {
                Ok(Creation::Duplicate)
            }
        })
    }

    fn consume_par(
        &self,
        handle: ParHandleHash,
        client: ClientIdentifier,
        now: Timestamp,
    ) -> PortFuture<'_, ParLookup> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "DELETE FROM par_request \
                  WHERE request_uri_hash = $1 \
                    AND client_id = $2 \
                    AND expires_at > $3 \
                 RETURNING payload_json::text AS payload_text, requested_audience",
            )
            .bind(handle.as_bytes().as_slice())
            .bind(client.as_str())
            .bind(now.as_millis())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(PAR_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(ParLookup::Unknown);
            };
            let payload_text: String = row.get("payload_text");
            let requested_audience_vec: Option<Vec<String>> = row.get("requested_audience");
            let stored: StoredParPayload = serde_json::from_str(&payload_text)
                .map_err(|_| row_decode_error("par_request", "invalid_par_json", PAR_CAPABILITY))?;
            let pushed = stored.into_domain(client, requested_audience_vec)?;
            Ok(ParLookup::Found(Box::new(pushed)))
        })
    }
}

/// Serialized representation of [`PushedAuthorization`] stored in
/// `par_request.payload_json`.
///
/// # Security invariant
///
/// Every field is serialized from validated domain values and reconstructed
/// strictly through domain parsers on read so tampered database rows fail
/// closed as [`Unavailable`].
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredParPayload {
    redirect_uri: String,
    scopes: String,
    challenge: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prompt: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_age: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    required_acr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authorization_details: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dpop_jkt: Option<String>,
}

impl StoredParPayload {
    fn from_domain(request: &PushedAuthorization) -> StoredParPayload {
        StoredParPayload {
            redirect_uri: request.redirect().as_str().to_owned(),
            scopes: request.scopes().to_string(),
            challenge: request.challenge().as_str().to_owned(),
            state: request.state().map(|s| s.as_str().to_owned()),
            nonce: request.nonce().map(|n| n.as_str().to_owned()),
            prompt: request.prompt().to_wire_string(),
            max_age: request.max_age().map(MaxAge::as_seconds),
            required_acr: request.required_acr().map(|acr| acr.as_str().to_owned()),
            authorization_details: request
                .authorization_details()
                .map(AuthorizationDetails::to_json_value),
            dpop_jkt: request.dpop_jkt().map(|jkt| jkt.as_str().to_owned()),
        }
    }

    fn into_domain(
        self,
        client: ClientIdentifier,
        requested_audience_vec: Option<Vec<String>>,
    ) -> Result<PushedAuthorization, Unavailable> {
        let redirect = Redirect::parse_stored(&self.redirect_uri)
            .map_err(|_| row_decode_error("par_request", "invalid_redirect_uri", PAR_CAPABILITY))?;
        let authorization_details = match self.authorization_details {
            Some(value) => Some(AuthorizationDetails::from_json_value(&value).map_err(|_| {
                row_decode_error(
                    "par_request",
                    "invalid_authorization_details",
                    PAR_CAPABILITY,
                )
            })?),
            None => None,
        };
        let scopes = if authorization_details.is_some() {
            Scope::parse_optional(&self.scopes)
        } else {
            Scope::parse(&self.scopes)
        }
        .map_err(|_| row_decode_error("par_request", "invalid_scopes", PAR_CAPABILITY))?;
        let challenge = Challenge::parse(&self.challenge)
            .map_err(|_| row_decode_error("par_request", "invalid_challenge", PAR_CAPABILITY))?;
        let state = match self.state {
            Some(raw) => Some(ClientState::parse(&raw).map_err(|_| {
                row_decode_error("par_request", "invalid_client_state", PAR_CAPABILITY)
            })?),
            None => None,
        };
        let nonce =
            match self.nonce {
                Some(raw) => Some(Nonce::parse(&raw).map_err(|_| {
                    row_decode_error("par_request", "invalid_nonce", PAR_CAPABILITY)
                })?),
                None => None,
            };
        let prompt = match self.prompt {
            Some(raw) => PromptSet::parse(&raw)
                .map_err(|_| row_decode_error("par_request", "invalid_prompt", PAR_CAPABILITY))?,
            None => PromptSet::default(),
        };
        let max_age =
            match self.max_age {
                Some(secs) => Some(MaxAge::parse(&secs.to_string()).map_err(|_| {
                    row_decode_error("par_request", "invalid_max_age", PAR_CAPABILITY)
                })?),
                None => None,
            };
        let required_acr = match self.required_acr {
            Some(raw) => Some(Acr::parse(&raw).ok_or_else(|| {
                row_decode_error("par_request", "invalid_required_acr", PAR_CAPABILITY)
            })?),
            None => None,
        };
        let dpop_jkt = match self.dpop_jkt {
            Some(raw) => Some(JwkThumbprint::parse(&raw).map_err(|_| {
                row_decode_error("par_request", "invalid_dpop_jkt", PAR_CAPABILITY)
            })?),
            None => None,
        };
        let requested_audience = match requested_audience_vec {
            Some(entries) => {
                let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
                Some(Audience::parse(&refs).map_err(|_| {
                    row_decode_error("par_request", "invalid_requested_audience", PAR_CAPABILITY)
                })?)
            }
            None => None,
        };
        let permissions = GrantedPermissions::try_new(scopes, authorization_details)
            .map_err(|_| row_decode_error("par_request", "empty_authorization", PAR_CAPABILITY))?;
        Ok(
            PushedAuthorization::new(client, redirect, permissions, challenge)
                .with_state(state)
                .with_nonce(nonce)
                .with_prompt(prompt)
                .with_max_age(max_age)
                .with_required_acr(required_acr)
                .with_dpop_jkt(dpop_jkt)
                .with_requested_audience(requested_audience),
        )
    }
}

/// Encodes one [`PendingChallenge`] into typed PostgreSQL column values.
#[allow(clippy::type_complexity)]
fn encode_challenge(
    challenge: &PendingChallenge,
) -> Result<
    (
        &'static str,
        Option<String>,
        Option<Vec<u8>>,
        Secret<Vec<u8>>,
    ),
    Unavailable,
> {
    match challenge {
        PendingChallenge::TotpEnrollment {
            principal,
            algorithm,
            secret,
        } => {
            let tag = match algorithm {
                TotpHash::Sha1 => 1_u8,
                TotpHash::Sha256 => 2_u8,
            };
            let mut buf = Vec::with_capacity(1 + secret.expose().len());
            buf.push(tag);
            buf.extend_from_slice(secret.expose());
            Ok((
                CHALLENGE_TOTP_ENROLLMENT,
                Some(principal.as_str().to_owned()),
                None,
                Secret::new(buf),
            ))
        }
        PendingChallenge::WebAuthnRegistration {
            principal,
            challenge,
        } => Ok((
            CHALLENGE_WEBAUTHN_REGISTRATION,
            Some(principal.as_str().to_owned()),
            None,
            Secret::new(challenge.as_bytes().to_vec()),
        )),
        PendingChallenge::WebAuthnAuthentication {
            parked_handle,
            challenge,
        } => Ok((
            CHALLENGE_WEBAUTHN_AUTHENTICATION,
            None,
            Some(parked_handle.as_bytes().to_vec()),
            Secret::new(challenge.as_bytes().to_vec()),
        )),
        _ => Err(Unavailable::new(CHALLENGE_CAPABILITY)),
    }
}

/// Decodes one `auth_challenge` row into a validated [`PendingChallenge`].
fn decode_challenge(
    kind: &str,
    principal_id: Option<String>,
    parked_handle: Option<Vec<u8>>,
    payload_bytes: Zeroizing<Vec<u8>>,
) -> Result<PendingChallenge, Unavailable> {
    match kind {
        CHALLENGE_TOTP_ENROLLMENT => {
            let principal_text = principal_id.ok_or_else(|| {
                row_decode_error(
                    "auth_challenge",
                    "missing_principal_id",
                    CHALLENGE_CAPABILITY,
                )
            })?;
            let principal = PrincipalId::parse(&principal_text).map_err(|_| {
                row_decode_error(
                    "auth_challenge",
                    "invalid_principal_id",
                    CHALLENGE_CAPABILITY,
                )
            })?;
            let (&tag, rest) = payload_bytes.split_first().ok_or_else(|| {
                row_decode_error("auth_challenge", "empty_totp_payload", CHALLENGE_CAPABILITY)
            })?;
            let algorithm = match tag {
                1 => TotpHash::Sha1,
                2 => TotpHash::Sha256,
                _ => {
                    return Err(row_decode_error(
                        "auth_challenge",
                        "invalid_totp_algorithm",
                        CHALLENGE_CAPABILITY,
                    ));
                }
            };
            if !(carozo_crypto::TOTP_MIN_SECRET_BYTES..=carozo_crypto::TOTP_MAX_SECRET_BYTES)
                .contains(&rest.len())
            {
                return Err(row_decode_error(
                    "auth_challenge",
                    "invalid_totp_secret",
                    CHALLENGE_CAPABILITY,
                ));
            }
            let secret = TotpSecret::from_bytes(rest.to_vec()).ok_or_else(|| {
                row_decode_error(
                    "auth_challenge",
                    "invalid_totp_secret",
                    CHALLENGE_CAPABILITY,
                )
            })?;
            Ok(PendingChallenge::TotpEnrollment {
                principal,
                algorithm,
                secret,
            })
        }
        CHALLENGE_WEBAUTHN_REGISTRATION => {
            let principal_text = principal_id.ok_or_else(|| {
                row_decode_error(
                    "auth_challenge",
                    "missing_principal_id",
                    CHALLENGE_CAPABILITY,
                )
            })?;
            let principal = PrincipalId::parse(&principal_text).map_err(|_| {
                row_decode_error(
                    "auth_challenge",
                    "invalid_principal_id",
                    CHALLENGE_CAPABILITY,
                )
            })?;
            let bytes: [u8; 32] = payload_bytes.as_slice().try_into().map_err(|_| {
                row_decode_error(
                    "auth_challenge",
                    "invalid_webauthn_challenge",
                    CHALLENGE_CAPABILITY,
                )
            })?;
            Ok(PendingChallenge::WebAuthnRegistration {
                principal,
                challenge: WebAuthnChallenge::from_bytes(bytes),
            })
        }
        CHALLENGE_WEBAUTHN_AUTHENTICATION => {
            let handle_bytes = parked_handle.ok_or_else(|| {
                row_decode_error(
                    "auth_challenge",
                    "missing_parked_handle",
                    CHALLENGE_CAPABILITY,
                )
            })?;
            let handle_arr: [u8; IDENTIFIER_LENGTH] =
                handle_bytes.as_slice().try_into().map_err(|_| {
                    row_decode_error(
                        "auth_challenge",
                        "invalid_parked_handle",
                        CHALLENGE_CAPABILITY,
                    )
                })?;
            let bytes: [u8; 32] = payload_bytes.as_slice().try_into().map_err(|_| {
                row_decode_error(
                    "auth_challenge",
                    "invalid_webauthn_challenge",
                    CHALLENGE_CAPABILITY,
                )
            })?;
            Ok(PendingChallenge::WebAuthnAuthentication {
                parked_handle: ParkedHandle::from_bytes(handle_arr),
                challenge: WebAuthnChallenge::from_bytes(bytes),
            })
        }
        _ => Err(row_decode_error(
            "auth_challenge",
            "invalid_challenge_kind",
            CHALLENGE_CAPABILITY,
        )),
    }
}

/// Reconstructs a validated [`ParkedRequest`] from stored database columns.
///
/// Any corrupted or tampered stored value fails closed as [`Unavailable`].
#[allow(clippy::too_many_arguments)]
fn reconstruct_parked(
    client_id: String,
    scopes: String,
    authorization_details_text: Option<String>,
    required_acr_text: Option<String>,
    challenge: String,
    redirect_uri: String,
    client_state: Option<String>,
    nonce_text: Option<String>,
    auth_time_ms: Option<i64>,
    acr_text: String,
    amr_vec: Vec<String>,
    dpop_jkt_text: Option<String>,
    requested_audience_vec: Option<Vec<String>>,
    step: &str,
    principal_id: Option<String>,
) -> Result<ParkedRequest, Unavailable> {
    let client = ClientIdentifier::parse_protocol(&client_id).map_err(|_| {
        row_decode_error("parked_request", "invalid_client_id", SESSIONS_CAPABILITY)
    })?;
    let authorization_details = match authorization_details_text {
        Some(text) => Some(AuthorizationDetails::parse_json(&text).map_err(|_| {
            row_decode_error(
                "parked_request",
                "invalid_authorization_details",
                SESSIONS_CAPABILITY,
            )
        })?),
        None => None,
    };
    let required_acr = match required_acr_text {
        Some(text) => Some(Acr::parse(&text).ok_or_else(|| {
            row_decode_error(
                "parked_request",
                "invalid_required_acr",
                SESSIONS_CAPABILITY,
            )
        })?),
        None => None,
    };
    let scope = if authorization_details.is_some() {
        Scope::parse_optional(&scopes)
    } else {
        Scope::parse(&scopes)
    }
    .map_err(|_| row_decode_error("parked_request", "invalid_scopes", SESSIONS_CAPABILITY))?;
    let challenge = Challenge::parse(&challenge).map_err(|_| {
        row_decode_error("parked_request", "invalid_challenge", SESSIONS_CAPABILITY)
    })?;
    let redirect = Redirect::parse_stored(&redirect_uri).map_err(|_| {
        row_decode_error(
            "parked_request",
            "invalid_redirect_uri",
            SESSIONS_CAPABILITY,
        )
    })?;
    let state = match client_state {
        Some(text) => Some(ClientState::parse(&text).map_err(|_| {
            row_decode_error(
                "parked_request",
                "invalid_client_state",
                SESSIONS_CAPABILITY,
            )
        })?),
        None => None,
    };
    let nonce = match nonce_text {
        Some(text) => Some(Nonce::parse(&text).map_err(|_| {
            row_decode_error("parked_request", "invalid_nonce", SESSIONS_CAPABILITY)
        })?),
        None => None,
    };
    let dpop_jkt = match dpop_jkt_text {
        Some(text) => Some(JwkThumbprint::parse(&text).map_err(|_| {
            row_decode_error("parked_request", "invalid_dpop_jkt", SESSIONS_CAPABILITY)
        })?),
        None => None,
    };
    let requested_audience = match requested_audience_vec {
        Some(entries) => {
            let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
            Some(Audience::parse(&refs).map_err(|_| {
                row_decode_error(
                    "parked_request",
                    "invalid_requested_audience",
                    SESSIONS_CAPABILITY,
                )
            })?)
        }
        None => None,
    };
    let permissions = GrantedPermissions::try_new(scope, authorization_details).map_err(|_| {
        row_decode_error("parked_request", "empty_authorization", SESSIONS_CAPABILITY)
    })?;
    let request = ParkedRequest::new(client, permissions, challenge, redirect, state)
        .with_required_acr(required_acr)
        .with_nonce(nonce)
        .with_dpop_jkt(dpop_jkt)
        .with_requested_audience(requested_audience);
    match (step, principal_id) {
        (STEP_SIGN_IN, None) => Ok(request),
        (STEP_CONSENT, Some(subject)) => {
            let principal = PrincipalId::parse(&subject).map_err(|_| {
                row_decode_error(
                    "parked_request",
                    "invalid_principal_id",
                    SESSIONS_CAPABILITY,
                )
            })?;
            let auth_time = auth_time_ms.map(Timestamp::from_millis).ok_or_else(|| {
                row_decode_error("parked_request", "missing_auth_time", SESSIONS_CAPABILITY)
            })?;
            let strength =
                parse_auth_strength("parked_request", &acr_text, &amr_vec, SESSIONS_CAPABILITY)?;
            Ok(request.awaiting_consent(principal, AuthContext::new(auth_time, strength)))
        }
        _ => Err(row_decode_error(
            "parked_request",
            "invalid_parked_step",
            SESSIONS_CAPABILITY,
        )),
    }
}
