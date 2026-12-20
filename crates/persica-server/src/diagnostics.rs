//! Diagnostic subscriber setup and structured audit event emission.
//!
//! Diagnostics belong to the server adapter rather than the protocol core. The
//! core returns security events as values inside [`Decision`], and this module
//! emits each event as one structured JSON record alongside process lifecycle
//! records.

use std::error::Error;

use carozo::{AuditEvent, AuditSink, AuditTrail, Decision, KeyId, Outcome, Timestamp};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::fmt;

/// Installs the JSON subscriber on standard output.
///
/// The record level is fixed at `INFO`, because the process reads no filter
/// from the environment. The `env-filter` feature is excluded from the
/// dependency set, so a directive that names a module cannot arrive from
/// outside the process.
///
/// # Security invariant
///
/// Every record is one JSON object on one line, so a value cannot split one
/// record into two. The subscriber never renders a header value or a request
/// body, so a credential that arrives in those positions does not reach the
/// output.
///
/// # Error Conditions
///
/// Returns an error when a subscriber is already installed for this process,
/// which happens only when a caller installs one first.
pub fn init() -> Result<(), Box<dyn Error + Send + Sync>> {
    fmt().json().with_max_level(LevelFilter::INFO).try_init()
}

/// Emits one structured `tracing` event for each security event in `trail`.
///
/// Every server handler that invokes a driving port must emit the returned
/// [`AuditTrail`] through this function, [`persist_audit`], [`persist_decision`],
/// or [`record_decision`]. Each event records the stable `event` identifier from
/// [`AuditEvent::kind`] together with its non-secret domain fields.
///
/// # Security invariant
///
/// Every [`AuditEvent`] holds validated domain values and never a password,
/// session identifier, authorization code, proof-key verifier, or raw request
/// string. This function records only those typed domain fields, so emitted
/// audit records never disclose credentials or attacker-controlled text.
pub fn record_audit(trail: &AuditTrail) {
    for event in trail.events() {
        emit_event(event);
    }
}

/// Emits the [`AuditTrail`] of `decision` and returns its [`Outcome`].
///
/// Calling this function at every driving-port boundary guarantees that no
/// handler drops security events while unwrapping the protocol outcome.
///
/// # Security invariant
///
/// The audit trail is emitted in full before the caller inspects or renders
/// the outcome, so a granted answer and a protocol denial both preserve their
/// complete security record.
#[must_use]
pub fn record_decision<T>(decision: Decision<T>) -> Outcome<T> {
    record_audit(&decision.audit);
    decision.outcome
}

/// Emits every event in `trail` to structured JSON diagnostics and persists it
/// to `sink` at `recorded_at`.
///
/// Takes ownership of `trail` so non-empty trails move directly into `sink`
/// without cloning per request.
///
/// # Security invariant
///
/// Persistence failures are logged as operational errors and never alter the
/// already-decided protocol outcome or disclose secret request values.
pub async fn persist_audit(sink: &dyn AuditSink, recorded_at: Timestamp, trail: AuditTrail) {
    record_audit(&trail);
    let count = trail.len();
    if count > 0 && sink.record(recorded_at, trail).await.is_err() {
        tracing::error!(
            capability = "audit_sink",
            events = count,
            "failed to persist security audit trail"
        );
    }
}

/// Emits and persists `decision.audit` and returns `decision.outcome`.
///
/// # Security invariant
///
/// Every event in `decision.audit` reaches both structured JSON diagnostics
/// and the configured [`AuditSink`] before the HTTP handler renders the
/// protocol outcome. A sink outage never alters the protocol decision.
#[must_use]
pub async fn persist_decision<T>(
    sink: &dyn AuditSink,
    recorded_at: Timestamp,
    decision: Decision<T>,
) -> Outcome<T> {
    persist_audit(sink, recorded_at, decision.audit).await;
    decision.outcome
}

/// Formats a list of published key identifiers for one structured audit field.
fn join_key_ids(keys: &[KeyId]) -> String {
    let mut joined = String::new();
    for (index, key) in keys.iter().enumerate() {
        if index > 0 {
            joined.push(',');
        }
        joined.push_str(key.as_str());
    }
    joined
}

/// Emits one structured `tracing` event for a single [`AuditEvent`].
fn emit_event(event: &AuditEvent) {
    let kind = event.kind();
    match event {
        AuditEvent::KeySetPublished { keys, .. } => {
            let keys = join_key_ids(keys);
            tracing::info!(event = kind, keys = %keys, "audit");
        }
        AuditEvent::AuthorizationRequestReceived { client, .. }
        | AuditEvent::RedirectRefused { client, .. }
        | AuditEvent::ScopeRefused { client, .. }
        | AuditEvent::ClientAuthenticated { client, .. }
        | AuditEvent::ClientAssertionReplayed { client, .. }
        | AuditEvent::ParRequestPushed { client, .. }
        | AuditEvent::ParRequestConsumed { client, .. } => {
            tracing::info!(event = kind, client = %client, "audit");
        }
        AuditEvent::AdminClientRegistered { client, .. }
        | AuditEvent::AdminClientUpdated { client, .. }
        | AuditEvent::AdminClientDeleted { client, .. }
        | AuditEvent::AdminClientJwksUpdated { client, .. } => {
            tracing::info!(event = kind, client = %client, "audit");
        }
        AuditEvent::ClientRefused
        | AuditEvent::ParkedRequestUnknown
        | AuditEvent::ClientAuthFailed
        | AuditEvent::UserinfoDenied
        | AuditEvent::LogoutRefused
        | AuditEvent::AdminAuthFailed
        | AuditEvent::AdminLockoutCleared
        | AuditEvent::AdminTlsCertificateReloaded
        | AuditEvent::AdminTokenVerifierReloaded
        | AuditEvent::PasskeyRefused
        | AuditEvent::ParRequestRefused
        | AuditEvent::DpopProofRejected
        | AuditEvent::DpopProofReplayed
        | AuditEvent::DpopNonceRequired => {
            tracing::info!(event = kind, "audit");
        }
        AuditEvent::SigninSucceeded { principal, .. }
        | AuditEvent::SessionResumed { principal, .. }
        | AuditEvent::AdminPrincipalRegistered { principal, .. }
        | AuditEvent::AdminPrincipalUpdated { principal, .. }
        | AuditEvent::AdminPrincipalDeleted { principal, .. }
        | AuditEvent::TotpEnrolled { principal, .. }
        | AuditEvent::TotpDeleted { principal, .. }
        | AuditEvent::TotpVerified { principal, .. }
        | AuditEvent::TotpRefused { principal, .. }
        | AuditEvent::TotpReplayed { principal, .. }
        | AuditEvent::RecoveryCodeUsed { principal, .. }
        | AuditEvent::PasskeyEnrolled { principal, .. }
        | AuditEvent::PasskeyDeleted { principal, .. }
        | AuditEvent::PasskeyVerified { principal, .. }
        | AuditEvent::PasskeyCloned { principal, .. } => {
            tracing::info!(event = kind, principal = %principal, "audit");
        }
        AuditEvent::SigninRefused { reason, .. } => {
            tracing::info!(event = kind, reason = reason.as_str(), "audit");
        }
        AuditEvent::AttemptLimited { until, .. } => {
            tracing::info!(event = kind, until_ms = until.as_millis(), "audit");
        }
        AuditEvent::CredentialCheckBusy { retry_after, .. } => {
            tracing::info!(
                event = kind,
                retry_after_ms = retry_after.as_millis(),
                "audit"
            );
        }
        AuditEvent::ParkedRequestWrongStep { step, .. } => {
            tracing::info!(event = kind, step = %step, "audit");
        }
        AuditEvent::ConsentGranted {
            client, principal, ..
        }
        | AuditEvent::ConsentDenied {
            client, principal, ..
        }
        | AuditEvent::UserinfoServed {
            client, principal, ..
        } => {
            tracing::info!(event = kind, client = %client, principal = %principal, "audit");
        }
        AuditEvent::CodeRedeemed { grant, client, .. }
        | AuditEvent::TokenIssued { grant, client, .. }
        | AuditEvent::ClientCredentialsIssued { grant, client, .. }
        | AuditEvent::IdTokenIssued { grant, client, .. }
        | AuditEvent::RefreshTokenRotated { grant, client, .. } => {
            tracing::info!(event = kind, grant = %grant, client = %client, "audit");
        }
        AuditEvent::CodeReplayed { grant, .. }
        | AuditEvent::ClientMismatch { grant, .. }
        | AuditEvent::RedirectMismatch { grant, .. }
        | AuditEvent::CodeExpired { grant, .. }
        | AuditEvent::VerifierMissing { grant, .. }
        | AuditEvent::VerifierMismatch { grant, .. }
        | AuditEvent::RefreshTokenReplayed { grant, .. }
        | AuditEvent::RefreshTokenExpired { grant, .. }
        | AuditEvent::ScopeExceeded { grant, .. } => {
            tracing::info!(event = kind, grant = %grant, "audit");
        }
        AuditEvent::GrantRevoked { grant, reason, .. } => {
            tracing::info!(event = kind, grant = %grant, reason = reason.as_str(), "audit");
        }
        AuditEvent::TokenRevoked {
            grant,
            client,
            kind: token_kind,
            ..
        } => {
            tracing::info!(
                event = kind,
                grant = %grant,
                client = %client,
                token_kind = %token_kind,
                "audit"
            );
        }
        AuditEvent::RevocationClientMismatch { grant, caller, .. } => {
            tracing::info!(event = kind, grant = %grant, caller = %caller, "audit");
        }
        AuditEvent::TokenIntrospected { active, caller, .. } => {
            tracing::info!(event = kind, active = *active, caller = %caller, "audit");
        }
        AuditEvent::SessionEnded {
            principal, client, ..
        } => {
            tracing::info!(
                event = kind,
                principal = principal.as_ref().map(carozo::PrincipalId::as_str),
                client = client.as_ref().map(carozo::ClientIdentifier::as_str),
                "audit"
            );
        }
        AuditEvent::RateLimited { surface, .. } => {
            tracing::info!(event = kind, surface = surface.as_str(), "audit");
        }
        AuditEvent::AdminKeyStaged { key, .. }
        | AuditEvent::AdminKeyPromoted { key, .. }
        | AuditEvent::AdminKeyRetired { key, .. } => {
            tracing::info!(event = kind, key = %key, "audit");
        }
        AuditEvent::TokenExchanged {
            grant,
            client,
            actor_depth,
            ..
        } => {
            tracing::info!(
                event = kind,
                grant = %grant,
                client = %client,
                actor_depth = *actor_depth,
                "audit"
            );
        }
        AuditEvent::JwtBearerIssued {
            grant,
            client,
            issuer,
            ..
        } => {
            tracing::info!(
                event = kind,
                grant = %grant,
                client = %client,
                issuer = %issuer,
                "audit"
            );
        }
        AuditEvent::ExternalAssertionRejected { issuer, .. } => {
            tracing::info!(
                event = kind,
                issuer = issuer.as_ref().map(carozo::TrustedIssuerId::as_str),
                "audit"
            );
        }
        AuditEvent::MtlsClientAuthFailed | AuditEvent::MtlsTrustBundlesReloaded => {
            tracing::info!(event = kind, "audit");
        }
        AuditEvent::ClientStatusChanged {
            client,
            status,
            revoked_grants,
            ..
        } => {
            tracing::info!(
                event = kind,
                client = %client,
                status = status.as_str(),
                revoked_grants = *revoked_grants,
                "audit"
            );
        }
        AuditEvent::ClientExpiredRejected { client, .. }
        | AuditEvent::ClientRateLimited { client, .. } => {
            tracing::info!(event = kind, client = %client, "audit");
        }
        AuditEvent::TrustedIssuerRegistered { issuer, .. }
        | AuditEvent::TrustedIssuerUpdated { issuer, .. }
        | AuditEvent::TrustedIssuerDeleted { issuer, .. } => {
            tracing::info!(event = kind, issuer = %issuer, "audit");
        }
        AuditEvent::ClientMetadataResolved { client, .. } => {
            tracing::info!(event = kind, client = %client, "audit");
        }
        AuditEvent::ClientMetadataRejected { reason, .. } => {
            tracing::info!(event = kind, reason = reason.as_str(), "audit");
        }
        AuditEvent::IdJagIssued {
            client,
            target_issuer,
            ..
        } => {
            tracing::info!(
                event = kind,
                client = %client,
                target_issuer = %target_issuer,
                "audit"
            );
        }
        AuditEvent::IdJagExchanged {
            grant,
            client,
            issuer,
            ..
        } => {
            tracing::info!(
                event = kind,
                grant = %grant,
                client = %client,
                issuer = %issuer,
                "audit"
            );
        }
        AuditEvent::StepUpUnmet {
            client,
            required_acr,
            ..
        } => {
            tracing::info!(
                event = kind,
                client = %client,
                required_acr = required_acr.as_str(),
                "audit"
            );
        }
        AuditEvent::AuthorizationDetailsRefused { client, .. } => {
            tracing::info!(event = kind, client = %client, "audit");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use carozo::{
        AuditEvent, AuditTrail, ClientId, Decision, KeyId, Lifetime, ParkedStep, PrincipalId,
        PublicKey, PublicKeySet, RefusalReason, Timestamp,
    };
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    /// Shared buffer that captures JSON tracing records written during a test.
    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl Buffer {
        fn text(&self) -> String {
            let guard = self.0.lock().expect("buffer lock");
            String::from_utf8(guard.clone()).expect("UTF-8 JSON output")
        }
    }

    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut guard = self.0.lock().expect("buffer lock");
            guard.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Buffer {
        type Writer = BufferWriter;

        fn make_writer(&'a self) -> Self::Writer {
            BufferWriter(Arc::clone(&self.0))
        }
    }

    /// Serializes `diagnostics` unit tests so `tracing` global callsite
    /// interest caching never races between a test with a thread-local
    /// subscriber and a concurrent test running without a subscriber.
    static SUBSCRIBER_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[test]
    fn record_decision_emits_structured_json_for_every_event_in_order() {
        let _guard = SUBSCRIBER_TEST_LOCK.blocking_lock();
        let buffer = Buffer::default();
        let subscriber = fmt()
            .json()
            .with_max_level(LevelFilter::INFO)
            .with_writer(buffer.clone())
            .finish();

        let key = PublicKey::es256(
            KeyId::parse("2026-11-signing").expect("valid key id"),
            [
                0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
                0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
                0xd8, 0x98, 0xc2, 0x96,
            ],
            [
                0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f,
                0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
                0x37, 0xbf, 0x51, 0xf5,
            ],
        )
        .expect("generator point is a valid P-256 key");
        let keys = PublicKeySet::single(key);
        let client = ClientId::parse("sample-app").expect("valid client id");
        let principal = PrincipalId::parse("demo").expect("valid principal id");

        let mut trail = AuditTrail::empty();
        trail.push(AuditEvent::key_set_published(&keys));
        trail.push(AuditEvent::client_refused());
        trail.push(AuditEvent::signin_refused(RefusalReason::CredentialRefused));
        trail.push(AuditEvent::attempt_limited(Timestamp::from_millis(60_000)));
        trail.push(AuditEvent::credential_check_busy(Lifetime::from_millis(
            1_000,
        )));
        trail.push(AuditEvent::session_resumed(&principal));
        trail.push(AuditEvent::parked_request_unknown());
        trail.push(AuditEvent::parked_request_wrong_step(
            ParkedStep::AwaitingSignIn,
        ));
        let client_ident = carozo::ClientIdentifier::from(client.clone());
        trail.push(AuditEvent::consent_granted(&client_ident, &principal));
        trail.push(AuditEvent::consent_denied(&client_ident, &principal));
        trail.push(AuditEvent::admin_client_updated(&client));
        trail.push(AuditEvent::admin_principal_updated(&principal));
        trail.push(AuditEvent::admin_token_verifier_reloaded());

        let outcome = tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            record_decision(Decision::granted("ok", trail))
        });
        assert_eq!(outcome.granted(), Some("ok"));

        let output = buffer.text();
        let lines: Vec<serde_json::Value> = output
            .lines()
            .map(|line| serde_json::from_str(line).expect("each line is valid JSON"))
            .collect();
        assert_eq!(lines.len(), 13);

        let events: Vec<&str> = lines
            .iter()
            .map(|entry| entry["fields"]["event"].as_str().expect("event field"))
            .collect();
        assert_eq!(
            events,
            vec![
                "key_set_published",
                "client_refused",
                "signin_refused",
                "attempt_limited",
                "credential_check_busy",
                "session_resumed",
                "parked_request_unknown",
                "parked_request_wrong_step",
                "consent_granted",
                "consent_denied",
                "admin_client_updated",
                "admin_principal_updated",
                "admin_token_verifier_reloaded",
            ]
        );
        assert_eq!(lines[10]["fields"]["client"].as_str(), Some("sample-app"));
        assert_eq!(lines[11]["fields"]["principal"].as_str(), Some("demo"));
        assert_eq!(lines[0]["fields"]["keys"].as_str(), Some("2026-11-signing"));
        assert_eq!(
            lines[2]["fields"]["reason"].as_str(),
            Some("credential_refused")
        );
        assert_eq!(lines[3]["fields"]["until_ms"].as_i64(), Some(60_000));
        assert_eq!(lines[4]["fields"]["retry_after_ms"].as_u64(), Some(1_000));
        assert_eq!(lines[5]["fields"]["principal"].as_str(), Some("demo"));
        assert_eq!(
            lines[7]["fields"]["step"].as_str(),
            Some("awaiting_sign_in")
        );
        assert_eq!(lines[8]["fields"]["client"].as_str(), Some("sample-app"));
        assert_eq!(lines[8]["fields"]["principal"].as_str(), Some("demo"));
    }

    struct FailingSink;

    impl AuditSink for FailingSink {
        fn record(
            &self,
            _recorded_at: Timestamp,
            _trail: AuditTrail,
        ) -> carozo::PortFuture<'_, ()> {
            Box::pin(async { Err(carozo::Unavailable::new("audit_sink")) })
        }

        fn query(&self, _query: carozo::AuditQuery) -> carozo::PortFuture<'_, carozo::AuditPage> {
            Box::pin(async { Err(carozo::Unavailable::new("audit_sink")) })
        }
    }

    #[tokio::test]
    async fn audit_sink_failure_never_alters_protocol_outcome() {
        let _guard = SUBSCRIBER_TEST_LOCK.lock().await;
        let mut trail = AuditTrail::empty();
        trail.push(AuditEvent::signin_refused(RefusalReason::CredentialRefused));
        let outcome = persist_decision(
            &FailingSink,
            Timestamp::from_millis(1_000),
            Decision::granted("preserved", trail),
        )
        .await;
        assert_eq!(outcome.granted(), Some("preserved"));
    }
}
