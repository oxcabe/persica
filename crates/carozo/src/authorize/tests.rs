use super::*;
use crate::audience::Audience;
use crate::caps::ConsentCaps;
use crate::client::{ClientId, ClientType};
use crate::digest::{CodeHash, DIGEST_LENGTH, SessionHash};
use crate::entropy::{Entropy, IDENTIFIER_LENGTH};
use crate::fault::Unavailable;
use crate::mfa::AuthStrength;
use crate::policy::Policy;
use crate::port::Sessions;
use crate::principal::PrincipalId;
use crate::redirect::RegisteredRedirects;
use crate::session::{AuthContext, ParkedStep, Session};
use crate::signin::HANDLE_FIELD;
use crate::test_support::{
    FixtureClients, FixtureGrants, FixtureSessions, SequenceSource, block_on, default_policy,
};
use crate::time::Timestamp;
use proptest::prelude::*;

/// The instant that every test runs at.
const NOW: i64 = 1_700_000_000_000;

/// The registered identifier of the fixture client.
const CLIENT_ID: &str = "sample-app";

/// The one registered redirect value of the fixture client.
const REDIRECT: &str = "https://client.example/callback";

/// The verifier and the challenge of RFC 7636 appendix B.
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// The fixture that one test runs against.
struct Harness {
    issuer: Issuer,
    policy: Policy,
    clients: FixtureClients,
    sessions: FixtureSessions,
    grants: FixtureGrants,
    source: SequenceSource,
}

impl Harness {
    fn new(clients: Vec<Client>) -> Harness {
        Harness {
            issuer: Issuer::parse("https://issuer.example").expect("an https issuer"),
            policy: default_policy(),
            clients: FixtureClients::new(clients),
            sessions: FixtureSessions::new(),
            grants: FixtureGrants::new(),
            source: SequenceSource::default(),
        }
    }

    fn run(&self, query: &str) -> Result<Decision<AuthorizeOutcome>, Fault> {
        self.run_with_session(query, None)
    }

    fn run_with_session(
        &self,
        query: &str,
        session: Option<SessionHash>,
    ) -> Result<Decision<AuthorizeOutcome>, Fault> {
        let entropy = Entropy::new(&self.source);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = AuthorizeCaps {
            now: Timestamp::from_millis(NOW),
            policy: &self.policy,
            issuer: &self.issuer,
            clients: &self.clients,
            client_metadata: &client_metadata,
            sessions: &self.sessions,
            par: &self.sessions,
            entropy,
        };
        block_on(begin(&caps, query, session))
    }

    fn decide(&self, body: &str) -> Result<Decision<ConsentOutcome>, Fault> {
        let form = Form::parse(body).expect("the fixture body is a valid form");
        let entropy = Entropy::new(&self.source);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = ConsentCaps {
            now: Timestamp::from_millis(NOW),
            policy: &self.policy,
            issuer: &self.issuer,
            clients: &self.clients,
            client_metadata: &client_metadata,
            sessions: &self.sessions,
            grants: &self.grants,
            entropy,
        };
        block_on(decide(&caps, &form))
    }

    fn minted(&self) -> usize {
        self.source.calls()
    }

    /// Parks the request that the authorization request parked, at the
    /// consent step, with the subject that the sign-in transition records.
    fn park_at_consent(&self) -> ParkedHandle {
        let handle = ParkedHandle::new([21u8; IDENTIFIER_LENGTH]);
        let now = Timestamp::from_millis(NOW);
        let request = parked_request().awaiting_consent(
            PrincipalId::parse(PRINCIPAL).expect("a valid identifier"),
            AuthContext::new(now, AuthStrength::password_only()),
        );
        let expires_at = now
            .checked_add(self.policy.parked_request_lifetime())
            .expect("the fixture window is in range");
        assert_eq!(
            block_on(self.sessions.park(handle.clone(), request, now, expires_at))
                .expect("the fixture parks"),
            Creation::Created
        );
        handle
    }
}

/// Returns the form that a decision parked, and `None` otherwise.
fn form_of(decision: &Decision<AuthorizeOutcome>) -> Option<AuthorizeForm> {
    decision
        .outcome
        .clone()
        .granted()
        .and_then(AuthorizeOutcome::form)
}

/// Returns the consent prompt that a resumed decision parked, and `None` otherwise.
fn consent_prompt_of(decision: &Decision<AuthorizeOutcome>) -> Option<ConsentPrompt> {
    decision
        .outcome
        .clone()
        .granted()
        .and_then(AuthorizeOutcome::consent)
}

/// Returns the error response that a refusal redirects with, and `None` when
/// the outcome is a form, a consent prompt, or a refusal without a destination.
fn redirected_of(decision: &Decision<AuthorizeOutcome>) -> Option<AuthorizationError> {
    decision
        .outcome
        .clone()
        .granted()
        .and_then(AuthorizeOutcome::redirected)
}

/// Returns the fixture client, which registers one redirect value and two
/// scopes.
fn client() -> Client {
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("a registered redirect");
    Client::new(
        ClientId::parse(CLIENT_ID).expect("a valid identifier"),
        redirects,
        Scope::parse("example:read example:write").expect("a valid scope"),
        Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
    )
}

/// Returns a client that registers two redirect values.
fn client_with_two_redirects() -> Client {
    let redirects = RegisteredRedirects::new(
        ClientType::Web,
        &["https://client.example/a", "https://client.example/b"],
    )
    .expect("two registered redirects");
    Client::new(
        ClientId::parse(CLIENT_ID).expect("a valid identifier"),
        redirects,
        Scope::parse("example:read").expect("a valid scope"),
        Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
    )
}

/// Returns a complete and otherwise valid query.
fn query() -> String {
    format!(
        "response_type=code&client_id={CLIENT_ID}&redirect_uri={REDIRECT}\
         &scope=example:read&state=state-1&code_challenge={CHALLENGE}\
         &code_challenge_method=S256"
    )
}

/// Removes one parameter from the complete query.
fn without(name: &str) -> String {
    query()
        .split('&')
        .filter(|field| !field.starts_with(&format!("{name}=")))
        .collect::<Vec<&str>>()
        .join("&")
}

/// Replaces one parameter in the complete query.
fn with(name: &str, value: &str) -> String {
    query()
        .split('&')
        .map(|field| {
            if field.starts_with(&format!("{name}=")) {
                format!("{name}={value}")
            } else {
                field.to_owned()
            }
        })
        .collect::<Vec<String>>()
        .join("&")
}

/// Returns the registered identifier of the fixture client.
fn client_id() -> ClientIdentifier {
    ClientIdentifier::parse_protocol(CLIENT_ID).expect("a valid identifier")
}

/// Returns the received event that a refused-after-resolution request
/// records first.
fn received_event() -> AuditEvent {
    AuditEvent::authorization_request_received(&client())
}

#[test]
fn a_registered_request_parks_and_returns_the_form() {
    let harness = Harness::new(vec![client()]);
    let decision = harness.run(&query()).expect("the fixture answers");

    let form = form_of(&decision).expect("a registered request produces a form");
    assert_eq!(form.client(), &client_id());
    assert_eq!(form.scopes().to_string(), "example:read");
    assert_eq!(form.state().map(ClientState::as_str), Some("state-1"));
    assert_eq!(form.issuer().as_str(), "https://issuer.example");
    assert_eq!(form.handle().encode().len(), 22);

    assert_eq!(
        decision.audit.events(),
        [AuditEvent::AuthorizationRequestReceived {
            client: client_id()
        }],
        "the trail records the receipt and nothing else"
    );

    let parked = harness.sessions.parked_entries();
    assert_eq!(parked.len(), 1);
    let (handle, request, expires_at) = &parked[0];
    assert_eq!(handle.encode(), form.handle().encode());
    assert_eq!(request.client(), &client_id());
    assert_eq!(request.scopes().to_string(), "example:read");
    assert_eq!(request.state().map(ClientState::as_str), Some("state-1"));
    assert_eq!(request.redirect().as_str(), REDIRECT);
    assert_eq!(request.challenge().as_str(), CHALLENGE);
    assert_eq!(request.step(), &ParkedStep::AwaitingSignIn);
    assert_eq!(
        *expires_at,
        Timestamp::from_millis(NOW)
            .checked_add(harness.policy.parked_request_lifetime())
            .expect("the fixture window is in range"),
        "the parked request uses the configured parked request lifetime"
    );
    assert_eq!(harness.minted(), 1, "one handle is minted");
}

#[test]
fn a_live_session_resumes_directly_at_consent_with_one_park() {
    let harness = Harness::new(vec![client()]);
    let subject = PrincipalId::parse(PRINCIPAL).expect("a valid identifier");
    let hash = SessionHash::from_bytes([9u8; DIGEST_LENGTH]);
    harness.sessions.insert_session(Session::new(
        hash,
        subject.clone(),
        Timestamp::from_millis(NOW - 5_000),
        Timestamp::from_millis(NOW + 10_000),
    ));

    let decision = harness
        .run_with_session(&query(), Some(hash))
        .expect("the fixture answers");
    let prompt = consent_prompt_of(&decision).expect("a live session resumes at consent");
    assert_eq!(prompt.client(), &client_id());
    assert_eq!(prompt.scopes().to_string(), "example:read");
    assert_eq!(prompt.issuer().as_str(), "https://issuer.example");
    assert_eq!(prompt.subject(), &subject);
    assert_eq!(
        decision.audit.events(),
        [received_event(), AuditEvent::session_resumed(&subject),]
    );

    let parked = harness.sessions.parked_entries();
    assert_eq!(parked.len(), 1, "session resumption parks once");
    assert_eq!(parked[0].0, *prompt.handle());
    assert_eq!(
        parked[0].1.step(),
        &ParkedStep::AwaitingConsent {
            subject,
            auth: AuthContext::new(
                Timestamp::from_millis(NOW - 5_000),
                AuthStrength::password_only(),
            ),
        }
    );
    assert_eq!(
        parked[0].2,
        Timestamp::from_millis(NOW)
            .checked_add(harness.policy.parked_request_lifetime())
            .expect("in range")
    );
    let touched = harness
        .sessions
        .session(hash)
        .expect("the session stays stored");
    assert_eq!(
        touched.expires_at(),
        Timestamp::from_millis(NOW)
            .checked_add(harness.policy.session_lifetime())
            .expect("in range")
    );
    assert_eq!(harness.minted(), 1, "one handle is minted");
}

#[test]
fn an_unknown_or_expired_session_falls_back_to_sign_in() {
    let harness = Harness::new(vec![client()]);
    let unknown = SessionHash::from_bytes([3u8; DIGEST_LENGTH]);
    let decision = harness
        .run_with_session(&query(), Some(unknown))
        .expect("the fixture answers");
    assert!(form_of(&decision).is_some());
    assert_eq!(decision.audit.events(), [received_event()]);

    let expired_hash = SessionHash::from_bytes([4u8; DIGEST_LENGTH]);
    harness.sessions.insert_session(Session::new(
        expired_hash,
        PrincipalId::parse(PRINCIPAL).expect("a valid identifier"),
        Timestamp::from_millis(NOW - 10_000),
        Timestamp::from_millis(NOW),
    ));
    let decision = harness
        .run_with_session(&query(), Some(expired_hash))
        .expect("the fixture answers");
    assert!(form_of(&decision).is_some());
}

#[test]
fn a_duplicate_parked_handle_is_a_core_invariant() {
    let harness = Harness {
        sessions: FixtureSessions::duplicate_park(),
        ..Harness::new(vec![client()])
    };
    assert_eq!(
        harness
            .run(&query())
            .expect_err("a duplicate handle is an invariant fault"),
        Fault::invariant("the minted handle names a parked request that the store already holds")
    );
}

#[test]
fn an_unknown_client_is_refused_and_creates_no_state() {
    for identifier in ["other-app", "", "sample app", "sample-app "] {
        let harness = Harness::new(vec![client()]);
        let decision = harness
            .run(&with("client_id", identifier))
            .expect("the fixture answers");
        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidRequest),
            "the identifier {identifier:?} is refused"
        );
        assert!(
            form_of(&decision).is_none(),
            "a refused request yields no form"
        );
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::ClientRefused],
            "the trail names no received value"
        );
        assert!(harness.sessions.parked_entries().is_empty());
        assert_eq!(harness.minted(), 0, "a refusal consumes no entropy");
    }
}

#[test]
fn a_redirect_that_does_not_match_is_refused() {
    for received in [
        "https://client.example/other",
        "https://client.example/callback/extra",
        "https://client.example/callbac",
        "http://client.example/callback",
        "https://CLIENT.example/callback",
    ] {
        let harness = Harness::new(vec![client()]);
        let decision = harness
            .run(&with("redirect_uri", received))
            .expect("the fixture answers");
        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidRequest),
            "the value {received} is refused"
        );
        assert_eq!(
            decision.audit.events(),
            [
                received_event(),
                AuditEvent::RedirectRefused {
                    client: client_id()
                }
            ],
            "the received value never reaches the trail"
        );
        assert!(harness.sessions.parked_entries().is_empty());
        assert_eq!(harness.minted(), 0);
    }
}

#[test]
fn a_prefix_of_a_registered_redirect_never_matches() {
    let harness = Harness::new(vec![client()]);
    let decision = harness
        .run(&with("redirect_uri", "https://client.example/callbac"))
        .expect("the fixture answers");
    assert!(decision.outcome.is_denied());
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
}

#[test]
fn pkce_missing_challenge_is_refused_with_the_redirect() {
    // Erratum 5687 corrects RFC 7636 section 5, which named the verifier at
    // this endpoint. The authorization request carries the challenge, so a
    // missing challenge is the case that this endpoint refuses.
    let harness = Harness::new(vec![client()]);
    let decision = harness
        .run(&without("code_challenge"))
        .expect("the fixture answers");
    assert!(decision.outcome.is_granted());
    assert!(
        decision.outcome.denial().is_none(),
        "the client and the redirect validated, so the answer redirects"
    );
    let error = redirected_of(&decision).expect("the refusal redirects");
    assert_eq!(error.error().code(), ErrorCode::InvalidRequest);
    assert_eq!(error.redirect().as_str(), REDIRECT);
    assert_eq!(error.state().map(ClientState::as_str), Some("state-1"));
    assert_eq!(error.issuer().as_str(), "https://issuer.example");
    assert_eq!(decision.audit.events(), [received_event()]);
    assert!(harness.sessions.parked_entries().is_empty());
    assert_eq!(harness.minted(), 0);
}

#[test]
fn pkce_plain_or_absent_challenge_method_is_refused() {
    for request in [
        with("code_challenge_method", "plain"),
        with("code_challenge_method", "s256"),
        without("code_challenge_method"),
    ] {
        let harness = Harness::new(vec![client()]);
        let decision = harness.run(&request).expect("the fixture answers");
        assert_eq!(
            redirected_of(&decision).map(|error| error.error().code()),
            Some(ErrorCode::InvalidRequest),
            "the request {request} is refused with the error in the redirect"
        );
        assert!(harness.sessions.parked_entries().is_empty());
    }
}

#[test]
fn a_malformed_challenge_is_refused() {
    let too_long = "a".repeat(44);
    let too_short = "a".repeat(42);
    for value in ["short", too_long.as_str(), too_short.as_str()] {
        let harness = Harness::new(vec![client()]);
        let decision = harness
            .run(&with("code_challenge", value))
            .expect("the fixture answers");
        assert_eq!(
            redirected_of(&decision).map(|error| error.error().code()),
            Some(ErrorCode::InvalidRequest)
        );
    }
}

#[test]
fn a_scope_outside_the_registration_is_refused() {
    let harness = Harness::new(vec![client()]);
    let decision = harness
        .run(&with("scope", "example:read%20admin:all"))
        .expect("the fixture answers");
    assert_eq!(
        redirected_of(&decision).map(|error| error.error().code()),
        Some(ErrorCode::InvalidScope)
    );
    assert_eq!(
        decision.audit.events(),
        [
            received_event(),
            AuditEvent::ScopeRefused {
                client: client_id()
            }
        ]
    );
    assert!(harness.sessions.parked_entries().is_empty());
}

#[test]
fn authorization_requires_the_registered_scope_spelling() {
    let registered = Client::new(
        ClientId::parse(CLIENT_ID).unwrap(),
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).unwrap(),
        Scope::parse("Example:Read").unwrap(),
        Audience::parse_single("https://api.example.test").unwrap(),
    );
    let harness = Harness::new(vec![registered]);
    let denied = harness.run(&with("scope", "example:read")).unwrap();
    assert_eq!(
        redirected_of(&denied).map(|error| error.error().code()),
        Some(ErrorCode::InvalidScope)
    );
    assert!(harness.sessions.parked_entries().is_empty());

    let accepted = harness.run(&with("scope", "Example:Read")).unwrap();
    let form = form_of(&accepted).expect("the registered scope matches");
    assert_eq!(form.scopes().to_string(), "Example:Read");
    assert_eq!(
        harness.sessions.parked_entries()[0].1.scopes(),
        form.scopes()
    );
}

#[test]
fn a_malformed_scope_is_refused() {
    for value in ["example:read%20%20example:write", "%22", "read%22write"] {
        let harness = Harness::new(vec![client()]);
        let decision = harness
            .run(&with("scope", value))
            .expect("the fixture answers");
        assert_eq!(
            redirected_of(&decision).map(|error| error.error().code()),
            Some(ErrorCode::InvalidScope),
            "the scope {value} is refused"
        );
        assert_eq!(
            decision.audit.events().last(),
            Some(&AuditEvent::ScopeRefused {
                client: client_id()
            })
        );
    }
}

#[test]
fn a_duplicate_parameter_is_refused_before_any_check_runs() {
    let harness = Harness::new(vec![client()]);
    let request = format!("{}&client_id=other-app", query());
    let decision = harness.run(&request).expect("the fixture answers");
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
    assert!(
        decision.audit.events().is_empty(),
        "the parser refused the input, so no check ran"
    );
    assert!(harness.sessions.parked_entries().is_empty());
    assert_eq!(harness.minted(), 0);
}

#[test]
fn an_omitted_scope_takes_the_registered_set() {
    let harness = Harness::new(vec![client()]);
    let decision = harness.run(&without("scope")).expect("the fixture answers");
    let form = form_of(&decision).expect("the documented default applies");
    assert_eq!(form.scopes().to_string(), "example:read example:write");
    assert_eq!(
        harness.sessions.parked_entries()[0].1.scopes().to_string(),
        "example:read example:write"
    );
}

#[test]
fn an_empty_scope_value_counts_as_omitted() {
    let harness = Harness::new(vec![client()]);
    let decision = harness
        .run(&with("scope", ""))
        .expect("the fixture answers");
    let form = form_of(&decision).expect("the default applies");
    assert_eq!(form.scopes().to_string(), "example:read example:write");
}

#[test]
fn an_omitted_redirect_takes_the_single_registration() {
    let harness = Harness::new(vec![client()]);
    let decision = harness
        .run(&without("redirect_uri"))
        .expect("the fixture answers");
    assert!(form_of(&decision).is_some());
    assert_eq!(
        harness.sessions.parked_entries()[0].1.redirect().as_str(),
        REDIRECT
    );
}

#[test]
fn an_omitted_redirect_is_refused_when_several_are_registered() {
    let harness = Harness::new(vec![client_with_two_redirects()]);
    let decision = harness
        .run(&without("redirect_uri"))
        .expect("the fixture answers");
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
    assert_eq!(
        decision.audit.events(),
        [
            received_event(),
            AuditEvent::RedirectRefused {
                client: client_id()
            }
        ]
    );
}

#[test]
fn an_unsupported_response_type_is_refused_after_the_redirect_check() {
    let harness = Harness::new(vec![client()]);
    let decision = harness
        .run(&with("response_type", "token"))
        .expect("the fixture answers");
    let error = redirected_of(&decision).expect("the refusal redirects");
    assert_eq!(error.error().code(), ErrorCode::UnsupportedResponseType);
    assert_eq!(error.redirect().as_str(), REDIRECT);
    assert_eq!(decision.audit.events(), [received_event()]);

    // A bad redirect is decided first, so the answer names the redirect and
    // never the response type, and it carries no destination at all.
    let harness = Harness::new(vec![client()]);
    let request = with("response_type", "token").replace(
        "redirect_uri=https://client.example/callback",
        "redirect_uri=https://client.example/other",
    );
    let decision = harness.run(&request).expect("the fixture answers");
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
    assert!(
        redirected_of(&decision).is_none(),
        "a redirect that did not match is answered with status 400"
    );

    // A missing response type is a missing required parameter, which is a
    // different denial from an unsupported value.
    let harness = Harness::new(vec![client()]);
    let decision = harness
        .run(&without("response_type"))
        .expect("the fixture answers");
    assert_eq!(
        redirected_of(&decision).map(|error| error.error().code()),
        Some(ErrorCode::InvalidRequest)
    );
}

// RFC 6749 section 4.1.2.1 makes `state` REQUIRED in an error response when
// the request carried it, so a state that a parser accepted reaches every
// redirecting refusal, and a state that it refused reaches none.
#[test]
fn a_parsed_state_reaches_every_redirecting_refusal() {
    for request in [
        without("code_challenge"),
        with("response_type", "token"),
        without("code_challenge_method"),
        with("scope", "admin:all"),
    ] {
        let harness = Harness::new(vec![client()]);
        let decision = harness.run(&request).expect("the fixture answers");
        let error = redirected_of(&decision).expect("the refusal redirects");
        assert_eq!(
            error.state().map(ClientState::as_str),
            Some("state-1"),
            "the request {request} returns the state that it carried"
        );
    }
}

#[test]
fn a_malformed_state_is_refused_with_the_redirect_and_no_state() {
    // The wire parser refuses a control byte before this check runs, so the
    // reachable malformed state is one that is longer than the state bound
    // and short enough for the value bound of the form.
    for value in ["a".repeat(513), "a".repeat(600)] {
        let harness = Harness::new(vec![client()]);
        let decision = harness
            .run(&with("state", &value))
            .expect("the fixture answers");
        assert!(form_of(&decision).is_none(), "the request is refused");
        let error = redirected_of(&decision).expect("the refusal redirects");
        assert_eq!(error.error().code(), ErrorCode::InvalidRequest);
        assert_eq!(error.redirect().as_str(), REDIRECT);
        assert!(
            error.state().is_none(),
            "a value that the parser refused never reaches the location"
        );
        assert!(
            !format!("{decision:?}").contains(&value),
            "the refused value reaches neither the answer nor the trail"
        );
        assert!(harness.sessions.parked_entries().is_empty());
        assert_eq!(harness.minted(), 0);
    }
}

// The redirect of a refusal is the value that the registered matcher
// accepted, so no received text can move the browser to another host.
#[test]
fn a_redirecting_refusal_never_reaches_an_unregistered_destination() {
    let harness = Harness::new(vec![client()]);
    for request in [
        with("code_challenge", "short"),
        with("response_type", "token"),
        with("scope", "admin:all"),
    ] {
        let decision = harness.run(&request).expect("the fixture answers");
        let error = redirected_of(&decision).expect("the refusal redirects");
        assert_eq!(
            error.redirect().as_str(),
            REDIRECT,
            "the destination is the registered value and never the received one"
        );
        assert_eq!(error.issuer().as_str(), "https://issuer.example");
    }
}

#[test]
fn an_unknown_parameter_is_ignored_and_never_reaches_a_decision() {
    let sentinel = "IGNORED-SENTINEL-42";
    let harness = Harness::new(vec![client()]);
    let request = format!("{}&response_mode=fragment&extra={sentinel}", query());
    let decision = harness.run(&request).expect("the fixture answers");
    assert!(form_of(&decision).is_some());

    let trail = format!("{:?}", decision.audit);
    let form = format!("{:?}", decision.outcome);
    let parked = format!("{:?}", harness.sessions.parked_entries());
    for rendered in [trail, form, parked] {
        assert!(
            !rendered.contains(sentinel),
            "an ignored parameter reached {rendered}"
        );
    }
}

#[test]
fn a_refused_request_carries_no_form() {
    let sentinel = "RECEIVED-SENTINEL";
    let harness = Harness::new(vec![client()]);
    for request in [
        with("client_id", sentinel),
        with("redirect_uri", sentinel),
        with("code_challenge", sentinel),
        with("code_challenge_method", sentinel),
        with("scope", sentinel),
        format!("{}&state={sentinel}&state={sentinel}", query()),
    ] {
        let decision = harness.run(&request).expect("the fixture answers");
        assert!(
            form_of(&decision).is_none(),
            "a refused request yields no form"
        );
        let trail = format!("{:?}", decision.audit);
        let rendered = format!("{:?}", decision.outcome);
        assert!(
            !trail.contains(sentinel) && !rendered.contains(sentinel),
            "the received value reached the trail or the answer"
        );
    }
}

#[test]
fn the_trail_order_matches_the_checks_that_ran() {
    let cases: [(&str, ErrorCode, Vec<AuditEvent>); 7] = [
        (
            "an unknown client",
            ErrorCode::InvalidRequest,
            vec![AuditEvent::ClientRefused],
        ),
        (
            "a redirect refusal",
            ErrorCode::InvalidRequest,
            vec![
                AuditEvent::AuthorizationRequestReceived {
                    client: client_id(),
                },
                AuditEvent::RedirectRefused {
                    client: client_id(),
                },
            ],
        ),
        (
            "a duplicate parameter",
            ErrorCode::InvalidRequest,
            Vec::new(),
        ),
        (
            "a missing challenge",
            ErrorCode::InvalidRequest,
            vec![AuditEvent::AuthorizationRequestReceived {
                client: client_id(),
            }],
        ),
        (
            "a scope refusal",
            ErrorCode::InvalidScope,
            vec![
                AuditEvent::AuthorizationRequestReceived {
                    client: client_id(),
                },
                AuditEvent::ScopeRefused {
                    client: client_id(),
                },
            ],
        ),
        (
            "an unsupported response type",
            ErrorCode::UnsupportedResponseType,
            vec![AuditEvent::AuthorizationRequestReceived {
                client: client_id(),
            }],
        ),
        (
            "a registered request",
            ErrorCode::InvalidRequest,
            vec![AuditEvent::AuthorizationRequestReceived {
                client: client_id(),
            }],
        ),
    ];

    let requests = [
        with("client_id", "unknown-app"),
        with("redirect_uri", "https://client.example/other"),
        format!("{}&client_id=other-app", query()),
        without("code_challenge"),
        with("scope", "admin:all"),
        with("response_type", "token"),
        query(),
    ];

    for ((label, code, expected), request) in cases.iter().zip(requests.iter()) {
        let harness = Harness::new(vec![client()]);
        let decision = harness.run(request).expect("the fixture answers");
        if *label == "a registered request" {
            assert!(form_of(&decision).is_some(), "{label}");
        } else if let Some(error) = redirected_of(&decision) {
            assert_eq!(error.error().code(), *code, "{label}");
        } else {
            assert_eq!(
                decision.outcome.denial().map(ProtocolError::code),
                Some(*code),
                "{label}"
            );
        }
        assert_eq!(decision.audit.events(), expected.as_slice(), "{label}");
    }
}

#[test]
fn an_unavailable_capability_is_a_fault_that_names_it() {
    let unavailable_registry = Harness {
        clients: FixtureClients::unavailable(),
        ..Harness::new(vec![client()])
    };
    let fault = unavailable_registry
        .run(&query())
        .expect_err("a fault is not a decision");
    assert_eq!(fault, Fault::Unavailable(Unavailable::new("client_lookup")));

    let unavailable_store = Harness {
        sessions: FixtureSessions::unavailable(),
        ..Harness::new(vec![client()])
    };
    let fault = unavailable_store
        .run(&query())
        .expect_err("a fault is not a decision");
    assert_eq!(fault, Fault::Unavailable(Unavailable::new("sessions")));

    let fault = unavailable_store
        .run_with_session(
            &query(),
            Some(SessionHash::from_bytes([1u8; DIGEST_LENGTH])),
        )
        .expect_err("touch failure is a fault");
    assert_eq!(fault, Fault::Unavailable(Unavailable::new("sessions")));
}

/// The identifier of the fixture principal.
const PRINCIPAL: &str = "demo";

/// Returns the request that the authorization use case parks, at the step
/// that the sign-in transition leaves it.
fn parked_request() -> ParkedRequest {
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("a registered redirect");
    let redirect = redirects
        .matches(REDIRECT)
        .expect("the registered value matches itself");
    ParkedRequest::new(
        client_id(),
        crate::authorization_details::GrantedPermissions::from_scope(
            Scope::parse("example:read").expect("a valid scope"),
        )
        .expect("non-empty scope"),
        Challenge::parse(CHALLENGE).expect("the published challenge"),
        redirect,
        Some(ClientState::parse("state-1").expect("a valid state")),
    )
}

/// Returns the consent body for one handle and one decision.
fn consent_body(handle: &ParkedHandle, decision: &str) -> String {
    format!(
        "{HANDLE_FIELD}={}&{DECISION_FIELD}={decision}",
        handle.encode()
    )
}

#[test]
fn an_approval_creates_the_grant_and_redirects_with_a_code() {
    let harness = Harness::new(vec![client()]);
    let handle = harness.park_at_consent();
    let decision = harness
        .decide(&consent_body(&handle, "approve"))
        .expect("the fixture answers");

    let redirect = decision
        .outcome
        .clone()
        .granted()
        .and_then(ConsentOutcome::redirect)
        .expect("the person approved");
    assert_eq!(redirect.redirect().as_str(), REDIRECT);
    assert_eq!(redirect.state().map(ClientState::as_str), Some("state-1"));
    assert_eq!(redirect.issuer().as_str(), "https://issuer.example");
    assert_eq!(redirect.code().encode().len(), 43);
    assert_eq!(
        decision.audit.events(),
        [AuditEvent::consent_granted(
            &client_id(),
            &PrincipalId::parse(PRINCIPAL).expect("a valid identifier")
        )]
    );

    // The grant records every value that the token endpoint compares.
    let grants = harness.grants.created();
    assert_eq!(grants.len(), 1);
    let grant = &grants[0];
    assert_eq!(grant.consent().client(), &client_id());
    assert_eq!(grant.consent().principal().as_str(), PRINCIPAL);
    assert_eq!(grant.consent().scopes().to_string(), "example:read");
    assert_eq!(
        grant.consent().audience().to_string(),
        "https://api.example.test",
        "the audience comes from the registration"
    );
    assert_eq!(grant.binding().challenge().as_str(), CHALLENGE);
    assert_eq!(grant.binding().redirect().as_str(), REDIRECT);
    assert_eq!(grant.code(), CodeHash::from_code(redirect.code()));
    assert_eq!(grant.issued_at(), Timestamp::from_millis(NOW));
    assert_eq!(
        grant.code_expires_at(),
        Timestamp::from_millis(NOW)
            .checked_add(harness.policy.authorization_code_lifetime())
            .expect("the fixture window is in range")
    );

    // The handle was consumed, so a second submit names no request.
    assert!(harness.sessions.parked_entries().is_empty());
    let second = harness
        .decide(&consent_body(&handle, "approve"))
        .expect("the fixture answers");
    assert!(second.outcome.is_denied());
    assert_eq!(
        second.audit.events(),
        [AuditEvent::parked_request_unknown()],
        "a replayed submit names no live request"
    );
}

#[test]
fn a_denial_redirects_with_the_error_and_creates_no_grant() {
    let harness = Harness::new(vec![client()]);
    let handle = harness.park_at_consent();
    let decision = harness
        .decide(&consent_body(&handle, "deny"))
        .expect("the fixture answers");

    let denied = decision
        .outcome
        .clone()
        .granted()
        .and_then(ConsentOutcome::denial)
        .expect("the person denied");
    assert_eq!(denied.redirect().as_str(), REDIRECT);
    assert_eq!(denied.state().map(ClientState::as_str), Some("state-1"));
    assert_eq!(denied.issuer().as_str(), "https://issuer.example");
    assert_eq!(denied.error().code(), ErrorCode::AccessDenied);
    assert!(
        harness.grants.created().is_empty(),
        "a denial creates no grant"
    );
    assert!(
        harness.sessions.parked_entries().is_empty(),
        "the request is consumed"
    );
    assert_eq!(
        decision.audit.events(),
        [AuditEvent::consent_denied(
            &client_id(),
            &PrincipalId::parse(PRINCIPAL).expect("a valid identifier")
        )]
    );
}

#[test]
fn an_unknown_handle_is_refused_and_creates_no_grant() {
    let harness = Harness::new(vec![client()]);
    for body in [
        format!("{HANDLE_FIELD}=AAAAAAAAAAAAAAAAAAAAAA&{DECISION_FIELD}=approve"),
        format!("{HANDLE_FIELD}=not-a-handle&{DECISION_FIELD}=approve"),
        format!("{DECISION_FIELD}=approve"),
    ] {
        let decision = harness.decide(&body).expect("the fixture answers");
        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidRequest)
        );
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::parked_request_unknown()]
        );
    }
    assert!(harness.grants.created().is_empty());
    assert_eq!(harness.minted(), 0, "a refusal consumes no entropy");
}

#[test]
fn a_request_at_the_sign_in_step_is_refused() {
    let harness = Harness::new(vec![client()]);
    let handle = ParkedHandle::new([22u8; IDENTIFIER_LENGTH]);
    let now = Timestamp::from_millis(NOW);
    let expires_at = now
        .checked_add(harness.policy.authorization_code_lifetime())
        .expect("the fixture window is in range");
    block_on(
        harness
            .sessions
            .park(handle.clone(), parked_request(), now, expires_at),
    )
    .expect("the fixture parks");

    let decision = harness
        .decide(&consent_body(&handle, "approve"))
        .expect("the fixture answers");
    assert_eq!(
        decision.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
    assert_eq!(
        decision.audit.events(),
        [AuditEvent::parked_request_wrong_step(
            ParkedStep::AwaitingSignIn
        )]
    );
    assert!(harness.grants.created().is_empty());
}

#[test]
fn a_body_that_names_no_decision_leaves_the_request_parked() {
    let harness = Harness::new(vec![client()]);
    let handle = harness.park_at_consent();
    for decision in ["", "Approved", "approve ", "yes"] {
        let decision = harness
            .decide(&consent_body(&handle, decision))
            .expect("the fixture answers");
        assert_eq!(
            decision.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidRequest),
            "the decision {decision:?} names nothing"
        );
        assert!(decision.audit.is_empty());
        assert_eq!(
            harness.sessions.parked_entries().len(),
            1,
            "the request is still parked"
        );
    }
    assert!(harness.grants.created().is_empty());
}

#[test]
fn a_duplicate_creation_is_a_core_invariant() {
    let harness = Harness {
        grants: FixtureGrants::duplicate(),
        ..Harness::new(vec![client()])
    };
    let handle = harness.park_at_consent();
    assert_eq!(
        harness
            .decide(&consent_body(&handle, "approve"))
            .expect_err("a fault is not a decision"),
        Fault::invariant("the minted code names a grant that the store already holds")
    );
}

#[test]
fn the_consent_decision_reports_an_unavailable_capability_by_name() {
    let harness = Harness::new(vec![client()]);
    let handle = harness.park_at_consent();
    let unavailable = Harness {
        sessions: FixtureSessions::unavailable(),
        ..Harness::new(vec![client()])
    };
    assert_eq!(
        unavailable
            .decide(&consent_body(&handle, "approve"))
            .expect_err("a fault is not a decision"),
        Fault::Unavailable(Unavailable::new("sessions"))
    );

    let unavailable = Harness {
        grants: FixtureGrants::unavailable(),
        ..Harness::new(vec![client()])
    };
    let handle = unavailable.park_at_consent();
    assert_eq!(
        unavailable
            .decide(&consent_body(&handle, "approve"))
            .expect_err("a fault is not a decision"),
        Fault::Unavailable(Unavailable::new("grants"))
    );

    let unavailable = Harness {
        clients: FixtureClients::unavailable(),
        ..Harness::new(vec![client()])
    };
    let handle = unavailable.park_at_consent();
    assert_eq!(
        unavailable
            .decide(&consent_body(&handle, "approve"))
            .expect_err("a fault is not a decision"),
        Fault::Unavailable(Unavailable::new("client_lookup"))
    );

    let harness = Harness::new(vec![client()]);
    let handle = harness.park_at_consent();
    assert!(
        harness
            .decide(&consent_body(&handle, "deny"))
            .expect("the fixture answers")
            .outcome
            .is_granted(),
        "a denial reaches no capability beyond the session store"
    );
}

proptest! {
    // Whatever the handle and the decision carry, the trail holds domain
    // values only and a refusal creates no grant.
    #[test]
    fn a_received_value_never_reaches_a_grant_or_a_denial(
        handle in "[A-Za-z0-9_-]{1,48}",
        decision in "[A-Za-z0-9_ -]{0,16}",
    ) {
        let harness = Harness::new(vec![client()]);
        // The prefix makes the value unrepresentable in every domain value
        // that a rendering could carry, so a hit measures the refusal path
        // and not the generator.
        let received = format!("!{handle}");
        let body = format!("{HANDLE_FIELD}={received}&{DECISION_FIELD}={decision}");
        let answer = harness.decide(&body).expect("the fixture answers");
        let rendered = format!("{answer:?}");
        prop_assert!(!rendered.contains(&received));
        prop_assert!(harness.grants.created().is_empty());
    }
}

proptest! {
    // A request that any check refuses never yields a form, whatever value
    // the refused field carries.
    #[test]
    fn a_refused_request_never_yields_a_form(
        choice in 0usize..6,
        received in "[A-Za-z0-9:/._-]{1,48}",
    ) {
        let harness = Harness::new(vec![client()]);
        // The prefix makes the value unacceptable to every parser, so the
        // property measures the refusal path and not the generator.
        let received = format!("!{received}");
        let request = match choice {
            0 => with("client_id", &received),
            1 => with("redirect_uri", &received),
            2 => with("code_challenge", &received),
            3 => with("code_challenge_method", &received),
            4 => with("scope", &received),
            _ => format!("{}&client_id={received}&client_id={received}", query()),
        };
        let decision = harness.run(&request).expect("the fixture answers");
        // A refusal either carries no destination or carries the
        // registered one, so no generated value can move the browser.
        prop_assert!(form_of(&decision).is_none());
        if let Some(error) = redirected_of(&decision) {
            prop_assert_eq!(error.redirect().as_str(), REDIRECT);
            prop_assert_eq!(error.issuer().as_str(), "https://issuer.example");
        }
        prop_assert!(harness.sessions.parked_entries().is_empty());
    }

    // The registered client identifier is the only request text that an
    // audit event carries, and it is the value that the registration
    // supplied. Every other received value stays out of the trail.
    #[test]
    fn no_received_value_reaches_the_trail(
        state in "[A-Za-z0-9._~-]{1,32}",
    ) {
        let harness = Harness::new(vec![client()]);
        let state = format!("!{state}");
        let request = format!("{}&extra={state}", with("state", &state));
        let decision = harness.run(&request).expect("the fixture answers");
        let trail = format!("{:?}", decision.audit);
        prop_assert!(!trail.contains(&state));
        prop_assert!(trail.contains(CLIENT_ID));
    }
}

#[test]
fn oidc_nonce_prompt_and_max_age_enforce_spec_rules() {
    let harness = Harness::new(vec![client()]);
    let session_hash = SessionHash::from_bytes([0x5au8; DIGEST_LENGTH]);
    // Session authenticated 60 seconds before NOW.
    let auth_instant = Timestamp::from_millis(NOW - 60_000);
    harness
        .sessions
        .insert_session(crate::session::Session::new(
            session_hash,
            PrincipalId::parse("demo").unwrap(),
            auth_instant,
            Timestamp::from_millis(NOW + 3_600_000),
        ));

    // 1. nonce is stored on parked request and copied into grant with auth_time.
    let with_nonce = format!("{}&nonce=n-0S6_WzA2Mj", query());
    let decision = harness
        .run_with_session(&with_nonce, Some(session_hash))
        .expect("answers");
    let prompt = decision
        .outcome
        .granted()
        .and_then(AuthorizeOutcome::consent)
        .expect("resumed at consent");
    let parked = harness.sessions.request(prompt.handle()).expect("parked");
    assert_eq!(parked.nonce().map(Nonce::as_str), Some("n-0S6_WzA2Mj"));
    assert_eq!(parked.auth_time(), Some(auth_instant));

    let approve_body = format!(
        "{HANDLE_FIELD}={}&{DECISION_FIELD}=approve",
        prompt.handle().encode()
    );
    let consent_decision = harness.decide(&approve_body).expect("consent answers");
    assert!(consent_decision.outcome.is_granted());
    let grant = harness.grants.only_grant();
    assert_eq!(grant.nonce().map(Nonce::as_str), Some("n-0S6_WzA2Mj"));
    assert_eq!(grant.auth_time(), auth_instant);

    // 2. prompt=login forces fresh sign-in even with a live session.
    let login_q = format!("{}&prompt=login", query());
    let decision = harness
        .run_with_session(&login_q, Some(session_hash))
        .expect("answers");
    assert!(
        decision.outcome.granted().is_some_and(|o| o.is_form()),
        "prompt=login must not resume live session"
    );

    // 3. max_age=30 (< 60s elapsed) and max_age=0 both force fresh sign-in.
    for limit in ["30", "0"] {
        let max_age_q = format!("{}&max_age={limit}", query());
        let decision = harness
            .run_with_session(&max_age_q, Some(session_hash))
            .expect("answers");
        assert!(
            decision.outcome.granted().is_some_and(|o| o.is_form()),
            "max_age={limit} must force sign-in when session is 60s old"
        );
    }

    // 4. max_age=120 (>= 60s elapsed) resumes live session cleanly.
    let fresh_q = format!("{}&max_age=120", query());
    let decision = harness
        .run_with_session(&fresh_q, Some(session_hash))
        .expect("answers");
    assert!(decision.outcome.granted().is_some_and(|o| o.is_consent()));

    // 5. prompt=none without session -> login_required; with stale max_age -> login_required;
    //    with live session -> consent_required.
    let none_q = format!("{}&prompt=none", query());
    let no_sess = harness.run_with_session(&none_q, None).expect("answers");
    assert_eq!(
        redirected_of(&no_sess).map(|e| e.error().code()),
        Some(ErrorCode::LoginRequired)
    );
    let stale_none = harness
        .run_with_session(&format!("{none_q}&max_age=30"), Some(session_hash))
        .expect("answers");
    assert_eq!(
        redirected_of(&stale_none).map(|e| e.error().code()),
        Some(ErrorCode::LoginRequired)
    );
    let live_none = harness
        .run_with_session(&none_q, Some(session_hash))
        .expect("answers");
    assert_eq!(
        redirected_of(&live_none).map(|e| e.error().code()),
        Some(ErrorCode::ConsentRequired)
    );

    // 6. prompt=select_account -> account_selection_required; prompt=none login -> invalid_request.
    let select_q = format!("{}&prompt=select_account", query());
    let sel = harness.run(&select_q).expect("answers");
    assert_eq!(
        redirected_of(&sel).map(|e| e.error().code()),
        Some(ErrorCode::AccountSelectionRequired)
    );
    let combo_q = format!("{}&prompt=none%20login", query());
    let combo = harness.run(&combo_q).expect("answers");
    assert_eq!(
        redirected_of(&combo).map(|e| e.error().code()),
        Some(ErrorCode::InvalidRequest)
    );
}

#[test]
fn par_request_uri_consumes_once_enforces_client_binding_and_rejects_extra_params() {
    use crate::caps::ParCaps;
    use crate::par;
    use crate::test_support::FixtureGrants;

    let now = Timestamp::from_millis(NOW);
    let c1 = client();
    let c2 = Client::new(
        ClientId::parse("other-app").unwrap(),
        RegisteredRedirects::new(ClientType::Web, &["https://other.example/cb"]).unwrap(),
        Scope::parse("example:read").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    let clients = FixtureClients::new(vec![c1.clone(), c2]);
    let sessions = FixtureSessions::new();
    let grants = FixtureGrants::new();
    let source = SequenceSource::default();
    let entropy = Entropy::new(&source);
    let policy = default_policy();
    let iss = Issuer::parse("https://issuer.example").unwrap();
    let nonce_key = crate::dpop::DpopNonceKey::from_bytes([0x42_u8; 32]);
    let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
    let par_caps = ParCaps {
        now,
        policy: &policy,
        issuer: &iss,
        clients: &clients,
        client_metadata: &client_metadata,
        par: &sessions,
        replay: &grants,
        entropy,
        dpop_nonce_key: &nonce_key,
        dpop_origin: None,
        presented_cert: None,
    };
    let push_body = format!(
        "client_id={CLIENT_ID}&response_type=code&redirect_uri={REDIRECT}\
         &scope=example%3Aread&code_challenge={CHALLENGE}&code_challenge_method=S256&state=st-par"
    );
    let pushed = block_on(par::push(&par_caps, None, None, &push_body))
        .unwrap()
        .outcome
        .granted()
        .and_then(par::ParOutcome::into_pushed)
        .unwrap();
    let encoded_uri = pushed.request_uri().encode();

    let auth_caps = AuthorizeCaps {
        now,
        policy: &policy,
        issuer: &iss,
        clients: &clients,
        client_metadata: &client_metadata,
        sessions: &sessions,
        par: &sessions,
        entropy,
    };

    // Extra query parameter alongside request_uri is refused without consuming handle.
    let extra_q = format!("client_id={CLIENT_ID}&request_uri={encoded_uri}&scope=example:read");
    let extra_d = block_on(begin(&auth_caps, &extra_q, None)).unwrap();
    assert_eq!(
        extra_d.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
    assert!(
        extra_d
            .audit
            .events()
            .contains(&AuditEvent::par_request_refused())
    );

    // Wrong client_id is refused without consuming the rightful client's handle.
    let wrong_q = format!("client_id=other-app&request_uri={encoded_uri}");
    let wrong_d = block_on(begin(&auth_caps, &wrong_q, None)).unwrap();
    assert_eq!(
        wrong_d.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );

    // Rightful client succeeds once.
    let ok_q = format!("client_id={CLIENT_ID}&request_uri={encoded_uri}");
    let ok_d = block_on(begin(&auth_caps, &ok_q, None)).unwrap();
    let form = ok_d.outcome.granted().and_then(|o| o.form()).unwrap();
    assert_eq!(form.client().as_str(), CLIENT_ID);
    assert_eq!(form.state().map(ClientState::as_str), Some("st-par"));
    assert!(
        ok_d.audit
            .events()
            .contains(&AuditEvent::par_request_consumed(c1.id()))
    );

    // Second presentation of the same request_uri fails closed (single-use).
    let replay_d = block_on(begin(&auth_caps, &ok_q, None)).unwrap();
    assert_eq!(
        replay_d.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
}

#[test]
fn par_enforcement_blocks_direct_requests_for_per_client_and_server_policy() {
    use crate::client::ClientSpec;

    let now = Timestamp::from_millis(NOW);
    let redirects =
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).expect("a registered redirect");
    let mut spec = ClientSpec::interactive(
        ClientId::parse(CLIENT_ID).expect("a valid identifier"),
        redirects,
        Scope::parse("example:read example:write").expect("a valid scope"),
        Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
    );
    spec.require_pushed_authorization_requests = true;
    let par_client = Client::build(spec).expect("valid client");
    let clients = FixtureClients::new(vec![par_client]);
    let sessions = FixtureSessions::new();
    let source = SequenceSource::default();
    let entropy = Entropy::new(&source);
    let policy = default_policy();
    let iss = Issuer::parse("https://issuer.example").unwrap();
    let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
    let caps = AuthorizeCaps {
        now,
        policy: &policy,
        issuer: &iss,
        clients: &clients,
        client_metadata: &client_metadata,
        sessions: &sessions,
        par: &sessions,
        entropy,
    };
    let direct = block_on(begin(&caps, &query(), None)).unwrap();
    assert_eq!(
        direct.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
    assert!(
        direct
            .audit
            .events()
            .contains(&AuditEvent::par_request_refused())
    );

    // Server-wide policy enforcement also blocks clients whose own flag is false.
    let normal_client = client();
    let clients2 = FixtureClients::new(vec![normal_client]);
    let strict_policy = default_policy().with_require_pushed_authorization_requests(true);
    let caps2 = AuthorizeCaps {
        now,
        policy: &strict_policy,
        issuer: &iss,
        clients: &clients2,
        client_metadata: &client_metadata,
        sessions: &sessions,
        par: &sessions,
        entropy,
    };
    let direct2 = block_on(begin(&caps2, &query(), None)).unwrap();
    assert_eq!(
        direct2.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
}

#[test]
fn par_revalidates_client_redirect_and_scope_changes_per_rfc_9126_section_7_4() {
    use crate::caps::ParCaps;
    use crate::par;
    use crate::test_support::FixtureGrants;

    let now = Timestamp::from_millis(NOW);
    let orig_client = client();
    let clients_push = FixtureClients::new(vec![orig_client]);
    let sessions = FixtureSessions::new();
    let grants = FixtureGrants::new();
    let source = SequenceSource::default();
    let entropy = Entropy::new(&source);
    let policy = default_policy();
    let iss = Issuer::parse("https://issuer.example").unwrap();
    let nonce_key = crate::dpop::DpopNonceKey::from_bytes([0x42_u8; 32]);
    let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
    let par_caps = ParCaps {
        now,
        policy: &policy,
        issuer: &iss,
        clients: &clients_push,
        client_metadata: &client_metadata,
        par: &sessions,
        replay: &grants,
        entropy,
        dpop_nonce_key: &nonce_key,
        dpop_origin: None,
        presented_cert: None,
    };
    let push_body = format!(
        "client_id={CLIENT_ID}&response_type=code&redirect_uri={REDIRECT}\
         &scope=example%3Aread%20example%3Awrite&code_challenge={CHALLENGE}&code_challenge_method=S256"
    );
    let uri1 = block_on(par::push(&par_caps, None, None, &push_body))
        .unwrap()
        .outcome
        .granted()
        .and_then(par::ParOutcome::into_pushed)
        .unwrap()
        .request_uri()
        .encode();
    let uri2 = block_on(par::push(&par_caps, None, None, &push_body))
        .unwrap()
        .outcome
        .granted()
        .and_then(par::ParOutcome::into_pushed)
        .unwrap()
        .request_uri()
        .encode();

    // Case 1: Redirect URI was removed from client policy after push -> 400 invalid_request (no redirect).
    let changed_redirect_client = Client::new(
        ClientId::parse(CLIENT_ID).unwrap(),
        RegisteredRedirects::new(ClientType::Web, &["https://client.example/new-cb"]).unwrap(),
        Scope::parse("example:read example:write").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    let clients_after_redirect = FixtureClients::new(vec![changed_redirect_client]);
    let auth_caps_1 = AuthorizeCaps {
        now,
        policy: &policy,
        issuer: &iss,
        clients: &clients_after_redirect,
        client_metadata: &client_metadata,
        sessions: &sessions,
        par: &sessions,
        entropy,
    };
    let d1 = block_on(begin(
        &auth_caps_1,
        &format!("client_id={CLIENT_ID}&request_uri={uri1}"),
        None,
    ))
    .unwrap();
    assert_eq!(
        d1.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );

    // Case 2: Scope was narrowed after push -> redirected invalid_scope.
    let narrowed_scope_client = Client::new(
        ClientId::parse(CLIENT_ID).unwrap(),
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).unwrap(),
        Scope::parse("example:read").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    let clients_after_scope = FixtureClients::new(vec![narrowed_scope_client]);
    let auth_caps_2 = AuthorizeCaps {
        now,
        policy: &policy,
        issuer: &iss,
        clients: &clients_after_scope,
        client_metadata: &client_metadata,
        sessions: &sessions,
        par: &sessions,
        entropy,
    };
    let d2 = block_on(begin(
        &auth_caps_2,
        &format!("client_id={CLIENT_ID}&request_uri={uri2}"),
        None,
    ))
    .unwrap();
    assert_eq!(
        redirected_of(&d2).map(|e| e.error().code()),
        Some(ErrorCode::InvalidScope)
    );
}

#[test]
fn rar_authorization_details_enforces_type_location_empty_scope_and_consent() {
    use crate::authorization_details::{AuthorizationDetailType, AuthorizationDetails};
    use crate::client::ClientSpec;

    let mut spec = ClientSpec::interactive(
        ClientId::parse(CLIENT_ID).unwrap(),
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).unwrap(),
        Scope::parse("example:read").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    spec.authorization_details_types =
        vec![AuthorizationDetailType::parse("mcp_tool_call").unwrap()];
    let rar_client = Client::build(spec).unwrap();
    let harness = Harness::new(vec![rar_client]);
    let session_hash = SessionHash::from_bytes([0x66u8; DIGEST_LENGTH]);
    harness
        .sessions
        .insert_session(crate::session::Session::new(
            session_hash,
            PrincipalId::parse("demo").unwrap(),
            Timestamp::from_millis(NOW - 10_000),
            Timestamp::from_millis(NOW + 3_600_000),
        ));

    // 1. Valid RAR with omitted scope resolves to Scope::empty() (never defaults to client.scopes()).
    let raw_rar = r#"[{"type":"mcp_tool_call","locations":["https://api.example.test"],"actions":["read","search"]}]"#;
    let encoded_rar = form_encode(raw_rar);
    let q = format!(
        "response_type=code&client_id={CLIENT_ID}&redirect_uri={REDIRECT}\
         &code_challenge={CHALLENGE}&code_challenge_method=S256\
         &authorization_details={encoded_rar}"
    );
    let decision = harness.run_with_session(&q, Some(session_hash)).unwrap();
    let prompt = decision
        .outcome
        .granted()
        .and_then(AuthorizeOutcome::consent)
        .expect("resumes at consent");
    assert!(
        prompt.scopes().is_empty(),
        "omitted scope with authorization_details must resolve to Scope::empty()"
    );
    assert_eq!(
        prompt.authorization_details(),
        Some(&AuthorizationDetails::parse_json(raw_rar).unwrap())
    );

    let approve_body = format!(
        "{HANDLE_FIELD}={}&{DECISION_FIELD}=approve",
        prompt.handle().encode()
    );
    let consent_decision = harness.decide(&approve_body).unwrap();
    assert!(consent_decision.outcome.is_granted());
    let grant = harness.grants.only_grant();
    assert!(grant.consent().scopes().is_empty());
    assert_eq!(
        grant.consent().authorization_details(),
        Some(&AuthorizationDetails::parse_json(raw_rar).unwrap())
    );

    // 2. Disallowed type -> redirect invalid_authorization_details + audit event.
    let bad_type = form_encode(r#"[{"type":"payment_initiation"}]"#);
    let bad_type_q = format!(
        "response_type=code&client_id={CLIENT_ID}&redirect_uri={REDIRECT}\
         &code_challenge={CHALLENGE}&code_challenge_method=S256\
         &authorization_details={bad_type}"
    );
    let denied_type = harness.run(&bad_type_q).unwrap();
    assert_eq!(
        redirected_of(&denied_type).map(|e| e.error().code()),
        Some(ErrorCode::InvalidAuthorizationDetails)
    );
    assert!(
        denied_type
            .audit
            .events()
            .contains(&AuditEvent::authorization_details_refused(
                &ClientIdentifier::parse_protocol(CLIENT_ID).unwrap()
            ))
    );

    // 3. Unauthorized location -> redirect invalid_authorization_details.
    let bad_loc =
        form_encode(r#"[{"type":"mcp_tool_call","locations":["https://forbidden.example.test"]}]"#);
    let bad_loc_q = format!(
        "response_type=code&client_id={CLIENT_ID}&redirect_uri={REDIRECT}\
         &code_challenge={CHALLENGE}&code_challenge_method=S256\
         &authorization_details={bad_loc}"
    );
    let denied_loc = harness.run(&bad_loc_q).unwrap();
    assert_eq!(
        redirected_of(&denied_loc).map(|e| e.error().code()),
        Some(ErrorCode::InvalidAuthorizationDetails)
    );
}

#[test]
fn rfc9470_step_up_acr_values_enforces_session_strength_and_prompt_none() {
    use crate::mfa::{Acr, AuthStrength};

    let harness = Harness::new(vec![client()]);
    let low_session = SessionHash::from_bytes([0x71u8; DIGEST_LENGTH]);
    let high_session = SessionHash::from_bytes([0x72u8; DIGEST_LENGTH]);
    harness
        .sessions
        .insert_session(crate::session::Session::new(
            low_session,
            PrincipalId::parse("demo").unwrap(),
            Timestamp::from_millis(NOW - 10_000),
            Timestamp::from_millis(NOW + 3_600_000),
        ));
    harness.sessions.insert_session(
        crate::session::Session::new(
            high_session,
            PrincipalId::parse("demo").unwrap(),
            Timestamp::from_millis(NOW - 10_000),
            Timestamp::from_millis(NOW + 3_600_000),
        )
        .with_auth_strength(AuthStrength::password_and_totp()),
    );

    // 1. Unsupported acr_values redirects immediately with unmet_authentication_requirements.
    let unsupported_q = format!("{}&acr_values=urn:unknown:acr", query());
    let unsupported = harness
        .run_with_session(&unsupported_q, Some(high_session))
        .unwrap();
    assert_eq!(
        redirected_of(&unsupported).map(|e| e.error().code()),
        Some(ErrorCode::UnmetAuthenticationRequirements)
    );

    // 2. Live Level1 session with acr_values="urn:carozo:acr:2 urn:carozo:acr:1" picks Level2
    //    and forces fresh sign-in instead of resuming.
    let step_up_q = format!("{}&acr_values=urn:carozo:acr:2%20urn:carozo:acr:1", query());
    let forced = harness
        .run_with_session(&step_up_q, Some(low_session))
        .unwrap();
    let form = forced
        .outcome
        .granted()
        .and_then(AuthorizeOutcome::form)
        .expect("Level1 session must be stepped up via sign-in form");
    let parked = harness.sessions.request(form.handle()).unwrap();
    assert_eq!(parked.required_acr(), Some(Acr::Level2));

    // 3. Same Level1 session with prompt=none returns unmet_authentication_requirements
    //    (distinct from login_required for stale max_age) and emits StepUpUnmet.
    let none_step_up = harness
        .run_with_session(&format!("{step_up_q}&prompt=none"), Some(low_session))
        .unwrap();
    assert_eq!(
        redirected_of(&none_step_up).map(|e| e.error().code()),
        Some(ErrorCode::UnmetAuthenticationRequirements)
    );
    assert!(
        none_step_up
            .audit
            .events()
            .contains(&AuditEvent::step_up_unmet(
                &ClientIdentifier::parse_protocol(CLIENT_ID).unwrap(),
                Acr::Level2
            ))
    );

    // 4. Live Level2 session with acr_values=urn:carozo:acr:2 resumes directly to consent.
    let resumed = harness
        .run_with_session(&step_up_q, Some(high_session))
        .unwrap();
    assert!(resumed.outcome.granted().is_some_and(|o| o.is_consent()));
}

fn form_encode(raw: &str) -> String {
    let mut out = String::new();
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            use core::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[test]
fn cimd_authorize_and_consent_resolve_metadata_and_return_invalid_client_never_fault() {
    use crate::cimd::{CimdPolicy, parse_metadata_document};
    use crate::client::ClientMetadataUrl;
    use crate::port::CimdRejectionReason;
    use crate::test_support::FixtureClientMetadata;

    let url = ClientMetadataUrl::parse("https://agent.example.test/oauth/client.json").unwrap();
    let doc = r#"{
        "client_id": "https://agent.example.test/oauth/client.json",
        "redirect_uris": ["https://agent.example.test/cb"],
        "grant_types": ["authorization_code"],
        "response_types": ["code"]
    }"#;
    let cimd_policy = CimdPolicy::new(
        Audience::parse(&["https://mcp.example.test"]).unwrap(),
        Scope::parse("mcp:read").unwrap(),
    );
    let cimd_client = parse_metadata_document(
        &url,
        doc.as_bytes(),
        &cimd_policy,
        Timestamp::from_millis(NOW),
    )
    .unwrap();

    let harness = Harness::new(vec![]);
    let session_hash = SessionHash::from_bytes([0x88u8; DIGEST_LENGTH]);
    harness.sessions.insert_session(Session::new(
        session_hash,
        PrincipalId::parse("demo").unwrap(),
        Timestamp::from_millis(NOW - 5_000),
        Timestamp::from_millis(NOW + 3_600_000),
    ));

    let cimd_resolver = FixtureClientMetadata::enabled();
    cimd_resolver.insert(
        url.clone(),
        crate::port::ClientMetadataResolution::Resolved(Box::new(cimd_client)),
    );
    let auth_caps = AuthorizeCaps {
        now: Timestamp::from_millis(NOW),
        policy: &harness.policy,
        issuer: &harness.issuer,
        clients: &harness.clients,
        client_metadata: &cimd_resolver,
        sessions: &harness.sessions,
        par: &harness.sessions,
        entropy: Entropy::new(&harness.source),
    };
    let q = format!(
        "response_type=code&client_id={}&redirect_uri={}&scope=mcp:read\
         &code_challenge={CHALLENGE}&code_challenge_method=S256",
        form_encode(url.as_str()),
        form_encode("https://agent.example.test/cb")
    );

    // 1. Live session + CIMD client resolves, emits ClientMetadataResolved, and reaches consent.
    let begin_dec = block_on(begin(&auth_caps, &q, Some(session_hash))).unwrap();
    assert!(
        begin_dec
            .audit
            .events()
            .contains(&AuditEvent::client_metadata_resolved(&url))
    );
    let prompt = begin_dec
        .outcome
        .granted()
        .and_then(AuthorizeOutcome::consent)
        .expect("CIMD client reaches consent");
    assert_eq!(prompt.client().as_str(), url.as_str());

    // 2. Approving consent with live CIMD resolver creates grant bound to MetadataUrl.
    let consent_caps_ok = ConsentCaps {
        now: Timestamp::from_millis(NOW),
        policy: &harness.policy,
        issuer: &harness.issuer,
        clients: &harness.clients,
        client_metadata: &cimd_resolver,
        sessions: &harness.sessions,
        grants: &harness.grants,
        entropy: Entropy::new(&harness.source),
    };
    let approve_body = format!(
        "{HANDLE_FIELD}={}&{DECISION_FIELD}=approve",
        prompt.handle().encode()
    );
    let consent_ok = block_on(decide(
        &consent_caps_ok,
        &Form::parse(&approve_body).unwrap(),
    ))
    .unwrap();
    assert!(consent_ok.outcome.is_granted());
    let grant = harness.grants.only_grant();
    assert_eq!(grant.consent().client().as_str(), url.as_str());

    // 3. When CIMD resolver returns Rejected or NotFound at consent time, decide returns
    //    Ok(Decision::denied(INVALID_CLIENT)) — NEVER Fault::Invariant!
    let rejecting_resolver = FixtureClientMetadata::enabled();
    rejecting_resolver.insert(
        url.clone(),
        crate::port::ClientMetadataResolution::Rejected(CimdRejectionReason::DisallowedOrigin),
    );
    let empty_resolver = FixtureClientMetadata::enabled();
    for resolver in [&rejecting_resolver, &empty_resolver] {
        let begin_again = block_on(begin(&auth_caps, &q, Some(session_hash))).unwrap();
        let prompt2 = begin_again
            .outcome
            .granted()
            .and_then(AuthorizeOutcome::consent)
            .unwrap();
        let body2 = format!(
            "{HANDLE_FIELD}={}&{DECISION_FIELD}=approve",
            prompt2.handle().encode()
        );
        let consent_caps_fail = ConsentCaps {
            client_metadata: resolver,
            ..consent_caps_ok
        };
        let decided = block_on(decide(&consent_caps_fail, &Form::parse(&body2).unwrap()))
            .expect("CIMD NotFound/Rejected must be a protocol denial, never a Fault");
        assert_eq!(
            decided.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidClient)
        );
    }

    // 4. When CIMD resolver returns Unavailable at consent time, decide propagates
    //    Fault::unavailable("client_metadata").
    let begin_unavail = block_on(begin(&auth_caps, &q, Some(session_hash))).unwrap();
    let prompt3 = begin_unavail
        .outcome
        .granted()
        .and_then(AuthorizeOutcome::consent)
        .unwrap();
    let body3 = format!(
        "{HANDLE_FIELD}={}&{DECISION_FIELD}=approve",
        prompt3.handle().encode()
    );
    let unavail = FixtureClientMetadata::unavailable();
    let consent_caps_unavail = ConsentCaps {
        client_metadata: &unavail,
        ..consent_caps_ok
    };
    assert_eq!(
        block_on(decide(&consent_caps_unavail, &Form::parse(&body3).unwrap())),
        Err(Fault::unavailable("client_metadata"))
    );
}

#[test]
fn rar_only_cimd_without_scope_or_details_returns_invalid_scope_not_fault() {
    use crate::authorization_details::AuthorizationDetailType;
    use crate::cimd::{CimdPolicy, parse_metadata_document};
    use crate::client::ClientMetadataUrl;
    use crate::port::ClientMetadataResolution;
    use crate::test_support::FixtureClientMetadata;

    let url = ClientMetadataUrl::parse("https://rar-only.example.test/client.json").unwrap();
    let policy = CimdPolicy::new(
        Audience::parse(&["https://mcp.example.test"]).unwrap(),
        Scope::parse("mcp:read").unwrap(),
    )
    .with_authorization_details_types(vec![
        AuthorizationDetailType::parse("mcp_tool_call").unwrap(),
    ]);
    // Document requests only an unknown scope -> effective scopes empty, RAR-only CIMD client.
    let doc = r#"{
        "client_id": "https://rar-only.example.test/client.json",
        "redirect_uris": ["https://rar-only.example.test/cb"],
        "scope": "other:ungranted"
    }"#;
    let rar_only_client =
        parse_metadata_document(&url, doc.as_bytes(), &policy, Timestamp::from_millis(NOW))
            .expect("RAR-only CIMD document parses");
    assert!(rar_only_client.scopes().is_empty());

    let cimd_resolver = FixtureClientMetadata::enabled();
    cimd_resolver.insert(
        url.clone(),
        ClientMetadataResolution::Resolved(Box::new(rar_only_client)),
    );

    let harness = Harness::new(Vec::new());
    let auth_caps = AuthorizeCaps {
        now: Timestamp::from_millis(NOW),
        policy: &harness.policy,
        issuer: &harness.issuer,
        clients: &harness.clients,
        client_metadata: &cimd_resolver,
        sessions: &harness.sessions,
        par: &harness.sessions,
        entropy: Entropy::new(&harness.source),
    };
    let q = format!(
        "response_type=code&client_id={}&redirect_uri={}&code_challenge={CHALLENGE}&code_challenge_method=S256&state=s1",
        "https%3A%2F%2Frar-only.example.test%2Fclient.json",
        "https%3A%2F%2Frar-only.example.test%2Fcb"
    );
    let decision = block_on(begin(&auth_caps, &q, None))
        .expect("missing scope and authorization_details must be a protocol denial, never Fault");
    let err = decision
        .outcome
        .granted()
        .and_then(AuthorizeOutcome::redirected)
        .expect("must redirect with invalid_scope");
    assert_eq!(err.error().code(), ErrorCode::InvalidScope);
}

#[test]
fn decide_revalidates_deleted_client_grants_redirect_and_scopes() {
    let harness = Harness::new(vec![client()]);
    let session_hash = SessionHash::from_bytes([0x61; DIGEST_LENGTH]);
    harness.sessions.insert_session(Session::new(
        session_hash,
        PrincipalId::parse(PRINCIPAL).unwrap(),
        Timestamp::from_millis(NOW),
        Timestamp::from_millis(NOW + 300_000),
    ));

    let park_consent = || {
        let dec = harness
            .run_with_session(&query(), Some(session_hash))
            .unwrap();
        let prompt = dec
            .outcome
            .granted()
            .and_then(AuthorizeOutcome::consent)
            .unwrap();
        format!(
            "{HANDLE_FIELD}={}&{DECISION_FIELD}=approve",
            prompt.handle().encode()
        )
    };

    // 1. Registered client deleted mid-consent -> Decision::denied(INVALID_REQUEST) + client_refused, never Fault::Invariant.
    let body_deleted = park_consent();
    let empty_clients = FixtureClients::new(Vec::new());
    let cimd_disabled = crate::test_support::FixtureClientMetadata::disabled();
    let caps_deleted = ConsentCaps {
        now: Timestamp::from_millis(NOW),
        policy: &harness.policy,
        issuer: &harness.issuer,
        clients: &empty_clients,
        client_metadata: &cimd_disabled,
        sessions: &harness.sessions,
        grants: &harness.grants,
        entropy: Entropy::new(&harness.source),
    };
    let res_deleted = block_on(decide(&caps_deleted, &Form::parse(&body_deleted).unwrap()))
        .expect("deleted registered client must return protocol denial, not Fault");
    assert_eq!(
        res_deleted.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );
    assert!(
        res_deleted
            .audit
            .events()
            .contains(&AuditEvent::client_refused())
    );

    // 2. Redirect removed mid-consent -> Decision::denied(INVALID_REQUEST) with NO redirect!
    let body_bad_redirect = park_consent();
    let moved_client = Client::new(
        ClientId::parse(CLIENT_ID).unwrap(),
        RegisteredRedirects::new(ClientType::Web, &["https://other.example/cb"]).unwrap(),
        Scope::parse("example:read example:write").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    let moved_clients = FixtureClients::new(vec![moved_client]);
    let caps_moved = ConsentCaps {
        clients: &moved_clients,
        ..caps_deleted
    };
    let res_moved = block_on(decide(
        &caps_moved,
        &Form::parse(&body_bad_redirect).unwrap(),
    ))
    .expect("unregistered redirect returns denial");
    assert_eq!(
        res_moved.outcome.denial().map(ProtocolError::code),
        Some(ErrorCode::InvalidRequest)
    );

    // 3. Scope removed mid-consent -> ConsentOutcome::Denied with INVALID_SCOPE.
    let body_bad_scope = park_consent();
    let narrowed_client = Client::new(
        ClientId::parse(CLIENT_ID).unwrap(),
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT]).unwrap(),
        Scope::parse("example:write").unwrap(),
        Audience::parse(&["https://api.example.test"]).unwrap(),
    );
    let narrowed_clients = FixtureClients::new(vec![narrowed_client]);
    let caps_narrowed = ConsentCaps {
        clients: &narrowed_clients,
        ..caps_deleted
    };
    let res_narrowed = block_on(decide(
        &caps_narrowed,
        &Form::parse(&body_bad_scope).unwrap(),
    ))
    .expect("narrowed scope redirects with invalid_scope");
    let denied = res_narrowed
        .outcome
        .granted()
        .and_then(ConsentOutcome::denial)
        .expect("must redirect with ConsentOutcome::Denied");
    assert_eq!(denied.error().code(), ErrorCode::InvalidScope);
    assert_eq!(harness.grants.created().len(), 0);
}

#[test]
fn begin_does_not_extend_session_ttl_when_max_age_or_required_acr_forces_reauth() {
    let harness = Harness::new(vec![client()]);
    let session_hash = SessionHash::from_bytes([0x62; DIGEST_LENGTH]);
    let initial_issued_at = Timestamp::from_millis(NOW - 600_000);
    let initial_expires_at = Timestamp::from_millis(NOW + 60_000);
    harness.sessions.insert_session(Session::new(
        session_hash,
        PrincipalId::parse(PRINCIPAL).unwrap(),
        initial_issued_at,
        initial_expires_at,
    ));

    // 1. Stale session (`max_age=60` while session is 600s old) forces sign-in WITHOUT touching TTL.
    let stale_q = format!("{}&max_age=60", query());
    let stale_res = harness
        .run_with_session(&stale_q, Some(session_hash))
        .unwrap();
    assert!(stale_res.outcome.granted().is_some_and(|o| o.is_form()));
    assert_eq!(
        harness
            .sessions
            .session(session_hash)
            .expect("session still exists")
            .expires_at(),
        initial_expires_at,
        "stale session must not have its idle TTL extended"
    );

    // 2. Low-ACR session (`acr_values=urn:carozo:acr:2` on PasswordOnly session) forces sign-in WITHOUT touching TTL.
    let stepup_q = format!("{}&acr_values=urn%3Acarozo%3Aacr%3A2", query());
    let stepup_res = harness
        .run_with_session(&stepup_q, Some(session_hash))
        .unwrap();
    assert!(stepup_res.outcome.granted().is_some_and(|o| o.is_form()));
    assert_eq!(
        harness
            .sessions
            .session(session_hash)
            .expect("session still exists")
            .expires_at(),
        initial_expires_at,
        "low-ACR session must not have its idle TTL extended"
    );

    // 3. Qualifying request (no max_age/acr mismatch) DOES extend TTL and resumes to consent.
    let ok_res = harness
        .run_with_session(&query(), Some(session_hash))
        .unwrap();
    assert!(ok_res.outcome.granted().is_some_and(|o| o.is_consent()));
    assert!(
        harness
            .sessions
            .session(session_hash)
            .expect("session still exists")
            .expires_at()
            .as_millis()
            > initial_expires_at.as_millis(),
        "qualifying session must have its idle TTL extended"
    );
}

#[test]
fn prompt_none_refusal_never_extends_session_ttl() {
    let harness = Harness::new(vec![client()]);
    let session_hash = SessionHash::from_bytes([0x63; DIGEST_LENGTH]);
    let initial_issued_at = Timestamp::from_millis(NOW - 5_000);
    let initial_expires_at = Timestamp::from_millis(NOW + 60_000);
    harness.sessions.insert_session(Session::new(
        session_hash,
        PrincipalId::parse(PRINCIPAL).unwrap(),
        initial_issued_at,
        initial_expires_at,
    ));

    let none_q = format!("{}&prompt=none", query());
    let decision = harness
        .run_with_session(&none_q, Some(session_hash))
        .unwrap();
    assert_eq!(
        redirected_of(&decision).map(|e| e.error().code()),
        Some(ErrorCode::ConsentRequired)
    );
    assert_eq!(
        harness
            .sessions
            .session(session_hash)
            .expect("session still exists")
            .expires_at(),
        initial_expires_at,
        "prompt=none refusal must not extend idle session TTL"
    );
}

#[test]
fn empty_or_excess_resource_parameters_redirect_invalid_target_after_client_and_redirect_validate()
{
    let harness = Harness::new(vec![client()]);

    // 1. Valid client + redirect + state with empty `resource=` redirects `invalid_target` with state and iss.
    let empty_res_q = format!("{}&resource=", query());
    let empty_dec = harness.run(&empty_res_q).unwrap();
    let empty_redirect = redirected_of(&empty_dec).expect("must redirect invalid_target");
    assert_eq!(empty_redirect.error().code(), ErrorCode::InvalidTarget);
    assert_eq!(
        empty_redirect.state().map(ClientState::as_str),
        Some("state-1")
    );
    assert_eq!(empty_redirect.issuer().as_str(), harness.issuer.as_str());

    // 2. Valid client + redirect + state with >8 `resource` values redirects `invalid_target` with state and iss.
    let mut excess_q = query();
    for idx in 0..9 {
        use core::fmt::Write as _;
        let _ = write!(excess_q, "&resource=https%3A%2F%2Fapi-{idx}.example.test");
    }
    let excess_dec = harness.run(&excess_q).unwrap();
    let excess_redirect = redirected_of(&excess_dec).expect("must redirect invalid_target");
    assert_eq!(excess_redirect.error().code(), ErrorCode::InvalidTarget);
    assert_eq!(
        excess_redirect.state().map(ClientState::as_str),
        Some("state-1")
    );
    assert_eq!(excess_redirect.issuer().as_str(), harness.issuer.as_str());

    // 3. Unregistered redirect with empty `resource=` MUST NOT redirect (fails closed directly).
    let bad_redirect_q = format!(
        "response_type=code&client_id={CLIENT_ID}&redirect_uri=https%3A%2F%2Fevil.example%2Fcb\
         &scope=example%3Aread&code_challenge={CHALLENGE}&code_challenge_method=S256&state=s&resource="
    );
    let bad_redirect_dec = harness.run(&bad_redirect_q).unwrap();
    assert!(
        bad_redirect_dec.outcome.is_denied(),
        "unvalidated redirect_uri must never receive an invalid_target redirect"
    );
}

#[test]
fn inspect_consent_enforces_live_session_and_principal_ownership_without_consuming() {
    let harness = Harness::new(vec![client()]);
    let now = Timestamp::from_millis(NOW);
    let principal = PrincipalId::parse(PRINCIPAL).unwrap();
    let other_principal = PrincipalId::parse("other-principal").unwrap();
    let session_a = SessionHash::from_bytes([0x41; DIGEST_LENGTH]);
    let session_b = SessionHash::from_bytes([0x42; DIGEST_LENGTH]);
    let expires_at = Timestamp::from_millis(NOW + 60_000);
    harness
        .sessions
        .insert_session(Session::new(session_a, principal.clone(), now, expires_at));
    harness
        .sessions
        .insert_session(Session::new(session_b, other_principal, now, expires_at));

    // Park a live AwaitingConsent request for principal via session_a.
    let begin_dec = harness.run_with_session(&query(), Some(session_a)).unwrap();
    let AuthorizeOutcome::Consent(prompt) = begin_dec.outcome.granted().unwrap() else {
        panic!("expected consent prompt on resumed session");
    };
    let handle = prompt.handle().clone();

    let caps = crate::ConsentInspectCaps {
        now,
        issuer: &harness.issuer,
        sessions: &harness.sessions,
    };

    // Matching live session succeeds and is non-consuming across repeat reads.
    let first = block_on(inspect_consent(&caps, handle.clone(), session_a)).unwrap();
    assert_eq!(first.outcome.granted().unwrap(), prompt);
    let second = block_on(inspect_consent(&caps, handle.clone(), session_a)).unwrap();
    assert_eq!(second.outcome.granted().unwrap(), prompt);

    // Mismatched principal session fails closed without consuming the handle.
    let wrong_principal = block_on(inspect_consent(&caps, handle.clone(), session_b)).unwrap();
    assert!(wrong_principal.outcome.is_denied());
    assert!(
        wrong_principal
            .audit
            .events()
            .contains(&AuditEvent::parked_request_unknown())
    );

    // Unknown session fails closed.
    let unknown_session = SessionHash::from_bytes([0x43; DIGEST_LENGTH]);
    let missing_session =
        block_on(inspect_consent(&caps, handle.clone(), unknown_session)).unwrap();
    assert!(missing_session.outcome.is_denied());

    // AwaitingSignIn handle fails closed.
    let sign_in_dec = harness.run(&query()).unwrap();
    let AuthorizeOutcome::Form(sign_in_form) = sign_in_dec.outcome.granted().unwrap() else {
        panic!("expected sign-in form");
    };
    let wrong_step = block_on(inspect_consent(
        &caps,
        sign_in_form.handle().clone(),
        session_a,
    ))
    .unwrap();
    assert!(wrong_step.outcome.is_denied());

    // Handle remains live and inspectable after all denied probes.
    let still_live = block_on(inspect_consent(&caps, handle, session_a)).unwrap();
    assert_eq!(still_live.outcome.granted().unwrap(), prompt);
}
