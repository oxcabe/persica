//! OpenID Connect RP-Initiated Logout 1.0 use case.
//!
//! Implements the server-side logout decision for `/oauth2/session/end` per
//! OpenID Connect RP-Initiated Logout 1.0 sections 2 and 3.
//!
//! # Security invariant
//!
//! Logout validation failures never redirect to any supplied URI, preventing
//! open redirects. Automatic logout without confirmation occurs only when no
//! live browser session exists or when a verified [`VerifiedIdTokenHint`]
//! issued by this provider names the exact subject of the active session.
//! Otherwise, the core mints a fresh high-entropy [`CsrfToken`] so the HTTP
//! adapter renders an explicit confirmation form protected by a double-submit
//! cookie. Confirmation submissions re-validate any `post_logout_redirect_uri`
//! against the client lookup store before redirecting.

use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::caps::LogoutCaps;
use crate::client::ClientIdentifier;
use crate::digest::SessionHash;
use crate::entropy::CsrfToken;
use crate::fault::Fault;
use crate::issuer::Issuer;
use crate::jwt::VerifiedIdTokenHint;
use crate::outcome::{ErrorCode, ProtocolError};
use crate::port::Recognized;
use crate::principal::PrincipalId;
use crate::redirect::Redirect;
use crate::session::ClientState;
use crate::wire::Form;

/// Wire parameter naming the previously issued ID token hint.
pub const ID_TOKEN_HINT_FIELD: &str = "id_token_hint";

/// Wire parameter naming the relying party client identifier.
pub const CLIENT_ID_FIELD: &str = "client_id";

/// Wire parameter naming the post-logout redirect destination.
pub const POST_LOGOUT_REDIRECT_URI_FIELD: &str = "post_logout_redirect_uri";

/// Wire parameter carrying opaque relying-party state across logout.
pub const STATE_FIELD: &str = "state";

/// Wire field carrying the stateless double-submit CSRF token on logout
/// confirmation submissions.
pub const LOGOUT_TOKEN_FIELD: &str = "token";

/// Wire field carrying the principal's decision on the logout confirmation
/// form (`approve` or `cancel`).
pub const LOGOUT_DECISION_FIELD: &str = "decision";

/// Decision value that confirms signing out.
const APPROVE: &str = "approve";

/// Decision value that cancels signing out.
const CANCEL: &str = "cancel";

/// A validated post-logout redirect destination and optional opaque state.
///
/// # Security invariant
///
/// Constructed only after exact matching against a registered client's
/// `post_logout_redirect_uris`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogoutRedirect {
    redirect: Redirect,
    state: Option<ClientState>,
}

impl LogoutRedirect {
    /// Returns the matched registered post-logout redirect URI.
    #[must_use]
    pub fn redirect(&self) -> &Redirect {
        &self.redirect
    }

    /// Returns the optional validated opaque `state` parameter.
    #[must_use]
    pub fn state(&self) -> Option<&ClientState> {
        self.state.as_ref()
    }
}

/// Data rendered into the logout confirmation form when automatic logout is
/// not permitted.
///
/// # Security invariant
///
/// Every value comes from validated domain types or server-minted entropy and
/// carries no raw request text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogoutPrompt {
    token: CsrfToken,
    principal: PrincipalId,
    client: Option<ClientIdentifier>,
    redirect: Option<LogoutRedirect>,
    issuer: Issuer,
}

impl LogoutPrompt {
    /// Returns the server-minted CSRF token placed in the confirmation form and
    /// double-submit cookie.
    #[must_use]
    pub const fn token(&self) -> &CsrfToken {
        &self.token
    }

    /// Returns the authenticated principal who must confirm sign-out.
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Returns the identified relying party, if any.
    #[must_use]
    pub fn client(&self) -> Option<&ClientIdentifier> {
        self.client.as_ref()
    }

    /// Returns the validated post-logout redirect, if requested.
    #[must_use]
    pub fn redirect(&self) -> Option<&LogoutRedirect> {
        self.redirect.as_ref()
    }

    /// Returns the issuer identifier displayed on the confirmation page.
    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }
}

/// Closed outcome of an RP-initiated logout request or confirmation.
///
/// # Security invariant
///
/// Validation failures return `Outcome::Denied` so the HTTP adapter never
/// redirects on an invalid request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogoutOutcome {
    /// Logout completed: any active session was destroyed and the adapter must
    /// clear the session cookie and redirect (if `redirect` is `Some`) or
    /// render the signed-out page.
    Completed {
        /// Optional validated post-logout redirect destination.
        redirect: Option<LogoutRedirect>,
    },
    /// A live session exists without a matching `id_token_hint`; render the
    /// confirmation page and bind it with the double-submit cookie.
    Confirm(LogoutPrompt),
    /// The principal cancelled logout; keep the session intact and render a
    /// status page.
    Cancelled,
}

/// Handles an initial RP-initiated logout request (`GET` query or `POST` form
/// without a confirmation `decision` field).
///
/// # Security invariant
///
/// Verifies `id_token_hint` through [`VerifiedIdTokenHint::verify`] (which
/// accepts expired provider-issued ID tokens while rejecting access tokens and
/// forged signatures), requires exact matching of `post_logout_redirect_uri`
/// against the identified client's registered post-logout redirects, inspects
/// session liveness via read-only [`crate::Sessions::lookup`] without extending
/// expiry, and requires explicit confirmation whenever a live session exists
/// without a subject-matching `id_token_hint`.
///
/// # Error Conditions
///
/// Returns [`Fault::Unavailable`] with `key_directory`, `client_lookup`,
/// `sessions`, or `entropy` when a driven port fails, and [`Decision::denied`]
/// with `invalid_request` when parameters or redirects are invalid.
pub async fn begin_logout(
    caps: &LogoutCaps<'_>,
    raw_params: &str,
    session_hash: Option<SessionHash>,
) -> Result<Decision<LogoutOutcome>, Fault> {
    let Ok(form) = Form::parse(raw_params) else {
        return Ok(refuse());
    };
    begin_logout_form(caps, &form, session_hash).await
}

/// Handles an initial RP-initiated logout request from an already-parsed
/// [`Form`].
///
/// # Security invariant
///
/// Enforces the same invariants as [`begin_logout`] without parsing the form a
/// second time.
///
/// # Error Conditions
///
/// Returns [`Fault::Unavailable`] with `key_directory`, `client_lookup`,
/// `sessions`, or `entropy` when a driven port fails, and [`Decision::denied`]
/// with `invalid_request` when parameters or redirects are invalid.
pub async fn begin_logout_form(
    caps: &LogoutCaps<'_>,
    form: &Form<'_>,
    session_hash: Option<SessionHash>,
) -> Result<Decision<LogoutOutcome>, Fault> {
    let state = match parse_optional_state(form) {
        Ok(state) => state,
        Err(()) => return Ok(refuse()),
    };

    let explicit_client = match form.value(CLIENT_ID_FIELD) {
        None => None,
        Some(raw) => match ClientIdentifier::parse_protocol(raw) {
            Ok(id) => Some(id),
            Err(_) => return Ok(refuse()),
        },
    };

    let hint = match form.value(ID_TOKEN_HINT_FIELD) {
        None => None,
        Some(raw) => {
            let keys = caps
                .keys
                .keys()
                .await
                .map_err(|_| Fault::unavailable("key_directory"))?;
            match VerifiedIdTokenHint::verify(raw, caps.issuer, &keys) {
                Ok(verified) => Some(verified),
                Err(_) => return Ok(refuse()),
            }
        }
    };

    if let (Some(explicit), Some(verified)) = (&explicit_client, &hint)
        && explicit != verified.client_id()
    {
        return Ok(refuse());
    }

    let effective_client = explicit_client
        .clone()
        .or_else(|| hint.as_ref().map(|h| h.client_id().clone()));

    let raw_redirect = form.value(POST_LOGOUT_REDIRECT_URI_FIELD);

    let mut audit = AuditTrail::empty();
    let validated_redirect = match resolve_redirect(
        caps,
        effective_client.as_ref(),
        explicit_client.is_some(),
        raw_redirect,
        state,
        &mut audit,
    )
    .await?
    {
        Ok(redirect) => redirect,
        Err(()) => return Ok(refuse_with(audit)),
    };

    let live_session = match session_hash {
        Some(hash) => match caps
            .sessions
            .lookup(hash, caps.now)
            .await
            .map_err(|_| Fault::unavailable("sessions"))?
        {
            Recognized::Live(session) => Some(session),
            Recognized::Unknown => None,
        },
        None => None,
    };

    let auto_logout = match (&live_session, &hint) {
        (None, _) => true,
        (Some(session), Some(verified)) => session.principal() == verified.subject(),
        (Some(_), None) => false,
    };

    if auto_logout {
        let principal = if let Some(session) = live_session {
            match caps
                .sessions
                .destroy(session.hash(), caps.now)
                .await
                .map_err(|_| Fault::unavailable("sessions"))?
            {
                Recognized::Live(destroyed) => Some(destroyed.principal().clone()),
                Recognized::Unknown => None,
            }
        } else {
            None
        };
        audit.push(AuditEvent::session_ended(
            principal.as_ref(),
            effective_client.as_ref(),
        ));
        return Ok(Decision::granted(
            LogoutOutcome::Completed {
                redirect: validated_redirect,
            },
            audit,
        ));
    }

    let session = live_session.expect("auto_logout is true whenever no live session exists");
    let token = caps.entropy.csrf_token().map_err(Fault::Unavailable)?;
    Ok(Decision::granted(
        LogoutOutcome::Confirm(LogoutPrompt {
            token,
            principal: session.principal().clone(),
            client: effective_client,
            redirect: validated_redirect,
            issuer: caps.issuer.clone(),
        }),
        audit,
    ))
}

/// Handles a logout confirmation form submission after the HTTP adapter has
/// verified the double-submit CSRF cookie in constant time.
///
/// # Security invariant
///
/// Re-validates `client_id`, `post_logout_redirect_uri`, and `state` from the
/// submitted form against [`crate::ClientLookup`] so hidden-field tampering
/// can never redirect to an unregistered destination, and atomically removes
/// any live session via [`crate::Sessions::destroy`] without first extending
/// its lifetime.
///
/// # Error Conditions
///
/// Returns [`Fault::Unavailable`] with `client_lookup` or `sessions` when a
/// driven port fails, and [`Decision::denied`] with `invalid_request` when the
/// decision or redirect parameters are invalid.
pub async fn confirm_logout(
    caps: &LogoutCaps<'_>,
    form: &Form<'_>,
    session_hash: Option<SessionHash>,
) -> Result<Decision<LogoutOutcome>, Fault> {
    let approve = match form.value(LOGOUT_DECISION_FIELD) {
        Some(APPROVE) => true,
        Some(CANCEL) => false,
        _ => return Ok(refuse()),
    };

    let state = match parse_optional_state(form) {
        Ok(state) => state,
        Err(()) => return Ok(refuse()),
    };

    let client_id = match form.value(CLIENT_ID_FIELD) {
        None => None,
        Some(raw) => match ClientIdentifier::parse_protocol(raw) {
            Ok(id) => Some(id),
            Err(_) => return Ok(refuse()),
        },
    };

    let raw_redirect = form.value(POST_LOGOUT_REDIRECT_URI_FIELD);

    let mut audit = AuditTrail::empty();
    let validated_redirect = match resolve_redirect(
        caps,
        client_id.as_ref(),
        client_id.is_some(),
        raw_redirect,
        state,
        &mut audit,
    )
    .await?
    {
        Ok(redirect) => redirect,
        Err(()) => return Ok(refuse_with(audit)),
    };

    if !approve {
        return Ok(Decision::granted(LogoutOutcome::Cancelled, audit));
    }

    let principal = match session_hash {
        Some(hash) => match caps
            .sessions
            .destroy(hash, caps.now)
            .await
            .map_err(|_| Fault::unavailable("sessions"))?
        {
            Recognized::Live(session) => Some(session.principal().clone()),
            Recognized::Unknown => None,
        },
        None => None,
    };

    audit.push(AuditEvent::session_ended(
        principal.as_ref(),
        client_id.as_ref(),
    ));
    Ok(Decision::granted(
        LogoutOutcome::Completed {
            redirect: validated_redirect,
        },
        audit,
    ))
}

/// Parses an optional `state` parameter.
fn parse_optional_state(form: &Form<'_>) -> Result<Option<ClientState>, ()> {
    match form.value(STATE_FIELD) {
        None => Ok(None),
        Some(raw) => ClientState::parse(raw).map(Some).map_err(|_| ()),
    }
}

/// Resolves and validates an optional `post_logout_redirect_uri` against the
/// registered client.
async fn resolve_redirect(
    caps: &LogoutCaps<'_>,
    effective_client: Option<&ClientIdentifier>,
    explicit_client: bool,
    raw_redirect: Option<&str>,
    state: Option<ClientState>,
    audit: &mut AuditTrail,
) -> Result<Result<Option<LogoutRedirect>, ()>, Fault> {
    match (raw_redirect, effective_client) {
        (Some(_), None) => Ok(Err(())),
        (Some(raw_uri), Some(client_id)) => {
            let Some(client) = crate::cimd::resolve_client(
                caps.issuer,
                caps.clients,
                caps.client_metadata,
                client_id,
                caps.now,
                audit,
            )
            .await?
            else {
                return Ok(Err(()));
            };
            let Some(post_logout) = client.post_logout_redirects() else {
                return Ok(Err(()));
            };
            let Some(redirect) = post_logout.matches(raw_uri) else {
                return Ok(Err(()));
            };
            Ok(Ok(Some(LogoutRedirect { redirect, state })))
        }
        (None, Some(client_id)) if explicit_client => {
            let Some(_) = crate::cimd::resolve_client(
                caps.issuer,
                caps.clients,
                caps.client_metadata,
                client_id,
                caps.now,
                audit,
            )
            .await?
            else {
                return Ok(Err(()));
            };
            Ok(Ok(None))
        }
        (None, _) => Ok(Ok(None)),
    }
}

/// Builds a non-redirecting `invalid_request` refusal with a `LogoutRefused`
/// audit event.
fn refuse() -> Decision<LogoutOutcome> {
    refuse_with(AuditTrail::empty())
}

/// Appends [`AuditEvent::LogoutRefused`] to `audit` and builds a
/// non-redirecting `invalid_request` refusal.
fn refuse_with(mut audit: AuditTrail) -> Decision<LogoutOutcome> {
    audit.push(AuditEvent::logout_refused());
    Decision::denied(ProtocolError::new(ErrorCode::InvalidRequest), audit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audience::Audience;
    use crate::client::{Client, ClientId, ClientSpec, ClientType};
    use crate::entropy::Entropy;
    use crate::key::{Algorithm, KeyId, PublicKey, PublicKeySet};
    use crate::outcome::Outcome;
    use crate::port::{
        AdmissionRequest, Creation, ParkedSignInStatus, PortFuture, Retrieved, Sessions,
    };
    use crate::redirect::RegisteredRedirects;
    use crate::scope::Scope;
    use crate::session::{ParkedHandle, ParkedRequest, Session};
    use crate::test_support::{
        FixtureClientMetadata, FixtureClients, FixtureKeys, SequenceSource, block_on,
    };
    use crate::time::Timestamp;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use std::sync::Mutex;

    const ISSUER: &str = "https://issuer.example";
    const NOW: i64 = 1_763_856_100_000;

    fn test_signing_key() -> (carozo_crypto::Es256SigningKey, PublicKey) {
        let signing = carozo_crypto::Es256SigningKey::from_scalar([11u8; 32]).unwrap();
        let (x, y) = signing.public_key().coordinates();
        let pubkey = PublicKey::es256(KeyId::parse("k1").unwrap(), x, y).unwrap();
        (signing, pubkey)
    }

    struct MemoryTestSessions {
        sessions: Mutex<Vec<Session>>,
    }

    impl MemoryTestSessions {
        fn with_session(session: Session) -> Self {
            Self {
                sessions: Mutex::new(vec![session]),
            }
        }

        fn is_empty(&self) -> bool {
            self.sessions.lock().unwrap().is_empty()
        }
    }

    impl Sessions for MemoryTestSessions {
        fn park(
            &self,
            _handle: ParkedHandle,
            _request: ParkedRequest,
            _now: Timestamp,
            _expires_at: Timestamp,
        ) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Created) })
        }

        fn parked_sign_in_requirements(
            &self,
            _handle: ParkedHandle,
            _now: Timestamp,
        ) -> PortFuture<'_, ParkedSignInStatus> {
            Box::pin(async { Ok(ParkedSignInStatus::Absent) })
        }

        fn parked_consent(
            &self,
            _handle: ParkedHandle,
            _now: Timestamp,
        ) -> PortFuture<'_, Option<ParkedRequest>> {
            Box::pin(async { Ok(None) })
        }

        fn lookup(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized> {
            let found = self
                .sessions
                .lock()
                .unwrap()
                .iter()
                .find(|s| s.hash() == session && s.is_live_at(now))
                .cloned();
            Box::pin(async move {
                Ok(match found {
                    Some(s) => Recognized::Live(s),
                    None => Recognized::Unknown,
                })
            })
        }

        fn admit(&self, _request: AdmissionRequest) -> PortFuture<'_, Retrieved> {
            Box::pin(async { Ok(Retrieved::Unknown) })
        }

        fn consume(&self, _handle: ParkedHandle, _now: Timestamp) -> PortFuture<'_, Retrieved> {
            Box::pin(async { Ok(Retrieved::Unknown) })
        }

        fn touch(
            &self,
            _session: SessionHash,
            _now: Timestamp,
            _expires_at: Timestamp,
        ) -> PortFuture<'_, Recognized> {
            panic!("logout must never call Sessions::touch");
        }

        fn destroy(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized> {
            let mut guard = self.sessions.lock().unwrap();
            let removed = guard
                .iter()
                .position(|s| s.hash() == session)
                .map(|index| guard.remove(index));
            let outcome = match removed {
                Some(s) if s.is_live_at(now) => Recognized::Live(s),
                _ => Recognized::Unknown,
            };
            Box::pin(async move { Ok(outcome) })
        }

        fn destroy_by_principal(&self, _principal: PrincipalId) -> PortFuture<'_, u64> {
            Box::pin(async { Ok(0) })
        }
    }

    fn sign_jwt(
        signer: &carozo_crypto::Es256SigningKey,
        header_json: &str,
        payload_json: &str,
    ) -> String {
        let h = URL_SAFE_NO_PAD.encode(header_json);
        let p = URL_SAFE_NO_PAD.encode(payload_json);
        let input = format!("{h}.{p}");
        let sig = signer.sign(input.as_bytes());
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    fn test_client() -> Client {
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://rp.example/cb"]).unwrap();
        let post_logout =
            RegisteredRedirects::new(ClientType::Web, &["https://rp.example/signed-out"]).unwrap();
        let mut spec = ClientSpec::interactive(
            ClientId::parse("rp-app").unwrap(),
            redirects,
            Scope::parse("openid").unwrap(),
            Audience::parse(&["https://api.example"]).unwrap(),
        );
        spec.post_logout_redirects = Some(post_logout);
        Client::build(spec).unwrap()
    }

    #[test]
    fn expired_matching_id_token_hint_auto_logouts_and_redirects_with_state() {
        let (signer, pubkey) = test_signing_key();
        let keys = FixtureKeys::published(PublicKeySet::single(pubkey));
        let clients = FixtureClients::new(vec![test_client()]);
        let hash = SessionHash::from_bytes([7u8; 32]);
        let session = Session::new(
            hash,
            PrincipalId::parse("demo").unwrap(),
            Timestamp::from_millis(NOW - 10_000),
            Timestamp::from_millis(NOW + 60_000),
        );
        let sessions = MemoryTestSessions::with_session(session);
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let issuer = Issuer::parse(ISSUER).unwrap();

        let expired_hint = sign_jwt(
            &signer,
            r#"{"alg":"ES256","typ":"JWT","kid":"k1"}"#,
            r#"{"iss":"https://issuer.example","sub":"demo","aud":"rp-app","iat":1700000000,"exp":1700000300}"#,
        );
        assert_eq!(Algorithm::Es256.name(), "ES256");

        let client_metadata = FixtureClientMetadata::disabled();
        let caps = LogoutCaps {
            now: Timestamp::from_millis(NOW),
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            sessions: &sessions,
            keys: &keys,
            entropy,
        };
        let query = format!(
            "id_token_hint={expired_hint}&post_logout_redirect_uri=https%3A%2F%2Frp.example%2Fsigned-out&state=xyz123"
        );
        let decision = block_on(begin_logout(&caps, &query, Some(hash))).unwrap();
        assert!(sessions.is_empty(), "live session must be destroyed");
        match decision.outcome {
            Outcome::Granted(LogoutOutcome::Completed { redirect: Some(r) }) => {
                assert_eq!(r.redirect().as_str(), "https://rp.example/signed-out");
                assert_eq!(r.state().map(ClientState::as_str), Some("xyz123"));
            }
            other => panic!("expected Completed redirect, got {other:?}"),
        }
        assert!(
            decision
                .audit
                .events()
                .iter()
                .any(|e| e.kind() == "session_ended")
        );
    }

    #[test]
    fn missing_id_token_hint_with_live_session_requires_confirmation() {
        let (_signer, pubkey) = test_signing_key();
        let keys = FixtureKeys::published(PublicKeySet::single(pubkey));
        let clients = FixtureClients::new(vec![test_client()]);
        let hash = SessionHash::from_bytes([8u8; 32]);
        let session = Session::new(
            hash,
            PrincipalId::parse("demo").unwrap(),
            Timestamp::from_millis(NOW - 10_000),
            Timestamp::from_millis(NOW + 60_000),
        );
        let sessions = MemoryTestSessions::with_session(session);
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let issuer = Issuer::parse(ISSUER).unwrap();

        let client_metadata = FixtureClientMetadata::disabled();
        let caps = LogoutCaps {
            now: Timestamp::from_millis(NOW),
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            sessions: &sessions,
            keys: &keys,
            entropy,
        };
        let query = "client_id=rp-app&post_logout_redirect_uri=https%3A%2F%2Frp.example%2Fsigned-out&state=s1";
        let decision = block_on(begin_logout(&caps, query, Some(hash))).unwrap();
        assert!(
            !sessions.is_empty(),
            "session must stay intact until confirmed"
        );
        match decision.outcome {
            Outcome::Granted(LogoutOutcome::Confirm(prompt)) => {
                assert_eq!(prompt.principal().as_str(), "demo");
                assert_eq!(
                    prompt.client().map(ClientIdentifier::as_str),
                    Some("rp-app")
                );
                assert_eq!(
                    prompt.redirect().map(|r| r.redirect().as_str()),
                    Some("https://rp.example/signed-out")
                );
                assert_eq!(prompt.token().encode().len(), 22);
            }
            other => panic!("expected Confirm prompt, got {other:?}"),
        }

        // Approving destroys the session and redirects.
        let form = Form::parse(
            "decision=approve&client_id=rp-app&post_logout_redirect_uri=https%3A%2F%2Frp.example%2Fsigned-out&state=s1",
        )
        .unwrap();
        let confirmed = block_on(confirm_logout(&caps, &form, Some(hash))).unwrap();
        assert!(sessions.is_empty(), "confirmed logout destroys session");
        assert!(matches!(
            confirmed.outcome,
            Outcome::Granted(LogoutOutcome::Completed { redirect: Some(_) })
        ));
    }

    #[test]
    fn unregistered_post_logout_redirect_and_access_token_hint_are_refused() {
        let (signer, pubkey) = test_signing_key();
        let keys = FixtureKeys::published(PublicKeySet::single(pubkey));
        let clients = FixtureClients::new(vec![test_client()]);
        let sessions = MemoryTestSessions {
            sessions: Mutex::new(Vec::new()),
        };
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let issuer = Issuer::parse(ISSUER).unwrap();
        let client_metadata = FixtureClientMetadata::disabled();
        let caps = LogoutCaps {
            now: Timestamp::from_millis(NOW),
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            sessions: &sessions,
            keys: &keys,
            entropy,
        };

        let evil = "client_id=rp-app&post_logout_redirect_uri=https%3A%2F%2Fevil.example%2Fphish";
        let denied = block_on(begin_logout(&caps, evil, None)).unwrap();
        assert!(matches!(denied.outcome, Outcome::Denied(_)));

        let access_token_as_hint = sign_jwt(
            &signer,
            r#"{"alg":"ES256","typ":"at+jwt","kid":"k1"}"#,
            r#"{"iss":"https://issuer.example","sub":"demo","aud":"https://api.example","client_id":"rp-app","iat":1700000000,"exp":1700000300,"jti":"j1","scope":"openid"}"#,
        );
        let denied_hint = block_on(begin_logout(
            &caps,
            &format!("id_token_hint={access_token_as_hint}"),
            None,
        ))
        .unwrap();
        assert!(matches!(denied_hint.outcome, Outcome::Denied(_)));
    }
}
