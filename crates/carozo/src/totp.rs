//! Principal-authenticated RFC 6238 TOTP enrollment and recovery-code
//! generation.
//!
//! # Security invariant
//!
//! Enrollment requires a live authenticated session and commits only after the
//! principal proves possession of the newly minted shared secret by submitting
//! a valid 6-digit TOTP code for a single-use challenge bound to that
//! principal. Plaintext recovery codes and Base32 shared secrets are returned
//! once on enrollment and never stored in plaintext.

use zeroize::Zeroizing;

use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::caps::TotpEnrollCaps;
use crate::digest::SessionHash;
use crate::fault::Fault;
use crate::mfa::{
    Acr, ChallengeId, PendingChallenge, RecoveryCode, RecoveryCodeHash, TotpCode, TotpFactor,
    TotpHash, TotpStoreOutcome,
};
use crate::port::{Creation, Recognized};
use crate::principal::PrincipalId;

/// Outcome of starting an RFC 6238 TOTP enrollment ceremony.
///
/// # Security invariant
///
/// Separates unauthenticated sessions from an active single-use enrollment
/// challenge carrying the newly minted secret for one-time authenticator
/// provisioning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TotpEnrollBeginOutcome {
    /// The session cookie named no live authenticated session.
    Unauthenticated,
    /// A fresh enrollment challenge was stored and awaits 6-digit verification.
    Challenge(TotpEnrollmentChallenge),
}

/// One-time TOTP enrollment provisioning material returned by
/// [`begin_enrollment`].
///
/// # Security invariant
///
/// The Base32 secret and `otpauth://` URI are stored inside [`Zeroizing`]
/// buffers so provisioning secrets erase themselves on drop. The
/// [`core::fmt::Debug`] representation redacts both fields so provisioning
/// secrets cannot enter logs.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpEnrollmentChallenge {
    subject: PrincipalId,
    challenge_id: ChallengeId,
    algorithm: TotpHash,
    secret_base32: Zeroizing<String>,
    otpauth_uri: Zeroizing<String>,
}

impl TotpEnrollmentChallenge {
    /// Returns the authenticated principal who started this enrollment.
    #[must_use]
    pub fn subject(&self) -> &PrincipalId {
        &self.subject
    }

    /// Returns the single-use challenge identifier required to confirm
    /// enrollment.
    #[must_use]
    pub fn challenge_id(&self) -> &ChallengeId {
        &self.challenge_id
    }

    /// Returns the chosen TOTP hash algorithm (`SHA1` or `SHA256`).
    #[must_use]
    pub const fn algorithm(&self) -> TotpHash {
        self.algorithm
    }

    /// Returns the unpadded uppercase RFC 4648 Base32 secret for manual entry
    /// into an authenticator application.
    #[must_use]
    pub fn secret_base32(&self) -> &str {
        &self.secret_base32
    }

    /// Returns the `otpauth://totp/...` provisioning URI for authenticator
    /// enrollment.
    #[must_use]
    pub fn otpauth_uri(&self) -> &str {
        &self.otpauth_uri
    }
}

impl core::fmt::Debug for TotpEnrollmentChallenge {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TotpEnrollmentChallenge")
            .field("subject", &self.subject)
            .field("challenge_id", &self.challenge_id)
            .field("algorithm", &self.algorithm)
            .field("secret_base32", &"<redacted>")
            .field("otpauth_uri", &"<redacted>")
            .finish()
    }
}

/// Outcome of confirming an RFC 6238 TOTP enrollment ceremony.
///
/// # Security invariant
///
/// Plaintext recovery codes exist only in [`TotpEnrollConfirmOutcome::Enrolled`]
/// after atomic persistence of the TOTP factor and hashed recovery codes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TotpEnrollConfirmOutcome {
    /// The caller holds no live authenticated session.
    Unauthenticated,
    /// The submitted challenge identifier is unknown, expired, or bound to
    /// another ceremony or principal.
    InvalidChallenge,
    /// The submitted 6-digit TOTP code was malformed or did not match the
    /// pending enrollment secret.
    InvalidCode,
    /// The TOTP factor and single-use recovery codes committed atomically.
    Enrolled {
        /// The authenticated principal whose TOTP factor committed.
        subject: PrincipalId,
        /// Plaintext single-use recovery codes displayed once to the principal.
        recovery_codes: Vec<RecoveryCode>,
    },
}

/// Begins RFC 6238 TOTP enrollment for the principal owning `session`.
///
/// # Security invariant
///
/// Validates the live session first. If the principal already holds an
/// enrolled TOTP factor, requires an `Acr::Level2` session before minting a
/// replacement enrollment challenge and emits [`AuditEvent::TotpRefused`] on
/// unmet step-up. Mints a fresh secret and single-use challenge identifier from
/// [`crate::Entropy`], and stores the pending challenge bound strictly to the
/// authenticated principal without modifying any active TOTP factor until
/// [`confirm_enrollment`] succeeds.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] if `sessions`, `principal_lookup`,
/// `totp_store`, `challenge_store`, or `entropy` fails, or [`Fault::Invariant`]
/// if a timestamp overflows or a minted challenge identifier collides.
pub async fn begin_enrollment(
    caps: &TotpEnrollCaps<'_>,
    session: SessionHash,
    algorithm: TotpHash,
) -> Result<Decision<TotpEnrollBeginOutcome>, Fault> {
    let session_expires_at =
        caps.now
            .checked_add(caps.policy.session_lifetime())
            .ok_or(Fault::invariant(
                "the session expiry leaves the representable range",
            ))?;
    let Recognized::Live(live) = caps
        .sessions
        .touch(session, caps.now, session_expires_at)
        .await
        .map_err(|_| Fault::unavailable("sessions"))?
    else {
        return Ok(Decision::granted(
            TotpEnrollBeginOutcome::Unauthenticated,
            AuditTrail::empty(),
        ));
    };

    let Some(principal) = caps
        .principals
        .find(live.principal().clone())
        .await
        .map_err(|_| Fault::unavailable("principal_lookup"))?
    else {
        return Ok(Decision::granted(
            TotpEnrollBeginOutcome::Unauthenticated,
            AuditTrail::empty(),
        ));
    };

    let existing_totp = caps
        .totp
        .totp_factor(principal.id().clone())
        .await
        .map_err(|_| Fault::unavailable("totp_store"))?;
    if existing_totp.is_some() && live.auth_strength().acr() < Acr::Level2 {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::totp_refused(principal.id()));
        return Ok(Decision::granted(
            TotpEnrollBeginOutcome::Unauthenticated,
            audit,
        ));
    }

    let challenge_id = caps.entropy.challenge_id().map_err(Fault::Unavailable)?;
    let secret = caps
        .entropy
        .totp_secret(algorithm)
        .map_err(Fault::Unavailable)?;
    let challenge_expires_at = caps
        .now
        .checked_add(caps.policy.parked_request_lifetime())
        .ok_or(Fault::invariant(
            "the enrollment challenge expiry leaves the representable range",
        ))?;

    let secret_base32 = secret.encode_base32();
    let otpauth_uri = build_otpauth_uri(
        caps.issuer.as_str(),
        principal.name().as_str(),
        &secret_base32,
        algorithm,
    );

    let subject = principal.id().clone();
    let pending = PendingChallenge::TotpEnrollment {
        principal: subject.clone(),
        algorithm,
        secret,
    };
    match caps
        .challenges
        .store_challenge(
            challenge_id.clone(),
            pending,
            caps.now,
            challenge_expires_at,
        )
        .await
        .map_err(|_| Fault::unavailable("challenge_store"))?
    {
        Creation::Created => {}
        Creation::Duplicate => {
            return Err(Fault::invariant(
                "a freshly minted enrollment challenge identifier collided",
            ));
        }
    }

    Ok(Decision::granted(
        TotpEnrollBeginOutcome::Challenge(TotpEnrollmentChallenge {
            subject,
            challenge_id,
            algorithm,
            secret_base32,
            otpauth_uri,
        }),
        AuditTrail::empty(),
    ))
}

/// Confirms RFC 6238 TOTP enrollment by verifying one live 6-digit code
/// against the single-use challenge and atomically storing the factor and
/// single-use recovery code digests.
///
/// # Security invariant
///
/// Requires an `Acr::Level2` session when the principal already holds an
/// enrolled TOTP factor and refuses unmet step-up with
/// [`AuditEvent::TotpRefused`] before consuming the challenge. Consumes the
/// challenge atomically so each minted secret gets at most one confirmation
/// attempt, binds the challenge strictly to the authenticated session
/// principal, records the verified time step as `last_used_step` to prevent
/// immediate sign-in replay of the enrollment code, and stores only
/// domain-separated SHA-256 digests of the issued recovery codes.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] if `sessions`, `challenge_store`,
/// `totp_store`, or `entropy` fails, or [`Fault::Invariant`] if a timestamp
/// leaves the representable range.
pub async fn confirm_enrollment(
    caps: &TotpEnrollCaps<'_>,
    session: SessionHash,
    challenge_id: ChallengeId,
    raw_code: &str,
) -> Result<Decision<TotpEnrollConfirmOutcome>, Fault> {
    let session_expires_at =
        caps.now
            .checked_add(caps.policy.session_lifetime())
            .ok_or(Fault::invariant(
                "the session expiry leaves the representable range",
            ))?;
    let Recognized::Live(live) = caps
        .sessions
        .touch(session, caps.now, session_expires_at)
        .await
        .map_err(|_| Fault::unavailable("sessions"))?
    else {
        return Ok(Decision::granted(
            TotpEnrollConfirmOutcome::Unauthenticated,
            AuditTrail::empty(),
        ));
    };

    let existing_totp = caps
        .totp
        .totp_factor(live.principal().clone())
        .await
        .map_err(|_| Fault::unavailable("totp_store"))?;
    if existing_totp.is_some() && live.auth_strength().acr() < Acr::Level2 {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::totp_refused(live.principal()));
        return Ok(Decision::granted(
            TotpEnrollConfirmOutcome::Unauthenticated,
            audit,
        ));
    }

    let Some(code) = TotpCode::parse(raw_code) else {
        return Ok(Decision::granted(
            TotpEnrollConfirmOutcome::InvalidCode,
            AuditTrail::empty(),
        ));
    };

    let Some(PendingChallenge::TotpEnrollment {
        principal,
        algorithm,
        secret,
    }) = caps
        .challenges
        .consume_challenge(challenge_id, caps.now)
        .await
        .map_err(|_| Fault::unavailable("challenge_store"))?
    else {
        return Ok(Decision::granted(
            TotpEnrollConfirmOutcome::InvalidChallenge,
            AuditTrail::empty(),
        ));
    };

    if &principal != live.principal() {
        return Ok(Decision::granted(
            TotpEnrollConfirmOutcome::InvalidChallenge,
            AuditTrail::empty(),
        ));
    }

    let Ok(unix_seconds) = u64::try_from(caps.now.as_millis() / 1_000) else {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::totp_refused(&principal));
        return Ok(Decision::granted(
            TotpEnrollConfirmOutcome::InvalidCode,
            audit,
        ));
    };
    let Some(matched_step) = carozo_crypto::verify_totp_6(
        algorithm.to_crypto(),
        secret.expose(),
        unix_seconds,
        code.as_bytes(),
        crate::mfa::TOTP_SKEW_STEPS,
    ) else {
        let mut audit = AuditTrail::empty();
        audit.push(AuditEvent::totp_refused(&principal));
        return Ok(Decision::granted(
            TotpEnrollConfirmOutcome::InvalidCode,
            audit,
        ));
    };

    let recovery_codes = caps.entropy.recovery_codes().map_err(Fault::Unavailable)?;
    let hashes: Vec<RecoveryCodeHash> = recovery_codes
        .iter()
        .map(RecoveryCodeHash::from_code)
        .collect();
    let factor = TotpFactor::new(algorithm, secret, Some(matched_step), caps.now);

    match caps
        .totp
        .set_totp(principal.clone(), factor, hashes)
        .await
        .map_err(|_| Fault::unavailable("totp_store"))?
    {
        TotpStoreOutcome::Stored => {}
        TotpStoreOutcome::PrincipalUnknown => {
            return Ok(Decision::granted(
                TotpEnrollConfirmOutcome::Unauthenticated,
                AuditTrail::empty(),
            ));
        }
    }

    let mut audit = AuditTrail::empty();
    audit.push(AuditEvent::totp_enrolled(&principal));
    Ok(Decision::granted(
        TotpEnrollConfirmOutcome::Enrolled {
            subject: principal,
            recovery_codes,
        },
        audit,
    ))
}

/// Builds a canonical `otpauth://totp/...` URI with percent-encoded issuer and
/// account label inside a zeroizing buffer.
fn build_otpauth_uri(
    issuer: &str,
    principal_name: &str,
    secret_base32: &str,
    algorithm: TotpHash,
) -> Zeroizing<String> {
    let encoded_issuer = percent_encode_component(issuer);
    let encoded_name = percent_encode_component(principal_name);
    let alg = algorithm.as_str();
    let mut uri = Zeroizing::new(String::with_capacity(
        "otpauth://totp/".len()
            + encoded_issuer.len()
            + 1
            + encoded_name.len()
            + "?secret=".len()
            + secret_base32.len()
            + "&issuer=".len()
            + encoded_issuer.len()
            + "&algorithm=".len()
            + alg.len()
            + "&digits=6&period=30".len(),
    ));
    uri.push_str("otpauth://totp/");
    uri.push_str(&encoded_issuer);
    uri.push(':');
    uri.push_str(&encoded_name);
    uri.push_str("?secret=");
    uri.push_str(secret_base32);
    uri.push_str("&issuer=");
    uri.push_str(&encoded_issuer);
    uri.push_str("&algorithm=");
    uri.push_str(alg);
    uri.push_str("&digits=6&period=30");
    uri
}

/// Percent-encodes any byte outside RFC 3986 unreserved characters.
fn percent_encode_component(value: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    use super::*;
    use crate::entropy::Entropy;
    use crate::issuer::Issuer;
    use crate::mfa::{
        RECOVERY_CODE_COUNT, RecoveryCodeOutcome, TotpFactorSummary, TotpStepOutcome,
    };
    use crate::port::{Deletion, PortFuture, PrincipalLookup, TotpStore};
    use crate::principal::{Principal, PrincipalId, PrincipalName};
    use crate::session::Session;
    use crate::test_support::{FixtureSessions, SequenceSource, block_on, default_policy};
    use crate::time::Timestamp;

    #[derive(Default)]
    struct TotpFixtureDirectory {
        principals: Mutex<HashMap<PrincipalId, Principal>>,
        totp: Mutex<HashMap<PrincipalId, TotpFactor>>,
        recovery: Mutex<HashMap<PrincipalId, HashSet<RecoveryCodeHash>>>,
    }

    impl TotpFixtureDirectory {
        fn with_principal(principal: Principal) -> TotpFixtureDirectory {
            let dir = TotpFixtureDirectory::default();
            dir.principals
                .lock()
                .expect("lock")
                .insert(principal.id().clone(), principal);
            dir
        }
    }

    impl PrincipalLookup for TotpFixtureDirectory {
        fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
            let found = self
                .principals
                .lock()
                .expect("lock")
                .values()
                .find(|p| p.name() == &name)
                .cloned();
            Box::pin(async move { Ok(found) })
        }

        fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
            let found = self.principals.lock().expect("lock").get(&id).cloned();
            Box::pin(async move { Ok(found) })
        }
    }

    impl TotpStore for TotpFixtureDirectory {
        fn set_totp(
            &self,
            principal: PrincipalId,
            factor: TotpFactor,
            recovery_codes: Vec<RecoveryCodeHash>,
        ) -> PortFuture<'_, TotpStoreOutcome> {
            if !self
                .principals
                .lock()
                .expect("lock")
                .contains_key(&principal)
            {
                return Box::pin(async { Ok(TotpStoreOutcome::PrincipalUnknown) });
            }
            self.totp
                .lock()
                .expect("lock")
                .insert(principal.clone(), factor);
            self.recovery
                .lock()
                .expect("lock")
                .insert(principal, recovery_codes.into_iter().collect());
            Box::pin(async { Ok(TotpStoreOutcome::Stored) })
        }

        fn totp_factor(&self, principal: PrincipalId) -> PortFuture<'_, Option<TotpFactor>> {
            let found = self.totp.lock().expect("lock").get(&principal).cloned();
            Box::pin(async move { Ok(found) })
        }

        fn totp_summary(
            &self,
            principal: PrincipalId,
        ) -> PortFuture<'_, Option<TotpFactorSummary>> {
            let summary = self
                .totp
                .lock()
                .expect("lock")
                .get(&principal)
                .map(|factor| {
                    let count = self
                        .recovery
                        .lock()
                        .expect("lock")
                        .get(&principal)
                        .map_or(0, |set| u32::try_from(set.len()).unwrap_or(u32::MAX));
                    TotpFactorSummary {
                        algorithm: factor.algorithm(),
                        recovery_codes_remaining: count,
                    }
                });
            Box::pin(async move { Ok(summary) })
        }

        fn consume_totp_step(
            &self,
            principal: PrincipalId,
            step: i64,
        ) -> PortFuture<'_, TotpStepOutcome> {
            let mut guard = self.totp.lock().expect("lock");
            let Some(factor) = guard.get_mut(&principal) else {
                return Box::pin(async { Ok(TotpStepOutcome::Unknown) });
            };
            if factor.last_used_step().is_some_and(|last| step <= last) {
                return Box::pin(async { Ok(TotpStepOutcome::Replayed) });
            }
            *factor = TotpFactor::new(
                factor.algorithm(),
                factor.secret().clone(),
                Some(step),
                factor.created_at(),
            );
            Box::pin(async { Ok(TotpStepOutcome::Accepted) })
        }

        fn has_recovery_code(
            &self,
            principal: PrincipalId,
            hash: RecoveryCodeHash,
        ) -> PortFuture<'_, bool> {
            let present = self
                .recovery
                .lock()
                .expect("lock")
                .get(&principal)
                .is_some_and(|set| set.contains(&hash));
            Box::pin(async move { Ok(present) })
        }

        fn consume_recovery_code(
            &self,
            principal: PrincipalId,
            hash: RecoveryCodeHash,
        ) -> PortFuture<'_, RecoveryCodeOutcome> {
            let removed = self
                .recovery
                .lock()
                .expect("lock")
                .get_mut(&principal)
                .is_some_and(|set| set.remove(&hash));
            let outcome = if removed {
                RecoveryCodeOutcome::Consumed
            } else {
                RecoveryCodeOutcome::Unknown
            };
            Box::pin(async move { Ok(outcome) })
        }

        fn recovery_code_count(&self, principal: PrincipalId) -> PortFuture<'_, u32> {
            let count = self
                .recovery
                .lock()
                .expect("lock")
                .get(&principal)
                .map_or(0, |set| u32::try_from(set.len()).unwrap_or(u32::MAX));
            Box::pin(async move { Ok(count) })
        }

        fn delete_totp(&self, principal: PrincipalId) -> PortFuture<'_, Deletion> {
            let removed = self.totp.lock().expect("lock").remove(&principal).is_some();
            self.recovery.lock().expect("lock").remove(&principal);
            let outcome = if removed {
                Deletion::Deleted
            } else {
                Deletion::Unknown
            };
            Box::pin(async move { Ok(outcome) })
        }
    }

    #[test]
    fn enrollment_issues_secret_verifies_live_code_and_persists_recovery_hashes() {
        let now = Timestamp::from_millis(1_700_000_000_000);
        let policy = default_policy();
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let principal = Principal::new(
            PrincipalId::parse("demo").unwrap(),
            PrincipalName::parse("demo").unwrap(),
        );
        let principals = TotpFixtureDirectory::with_principal(principal.clone());
        let sessions = FixtureSessions::new();
        let session_hash = SessionHash::from_bytes([7u8; 32]);
        sessions.insert_session(Session::new(
            session_hash,
            principal.id().clone(),
            now,
            Timestamp::from_millis(now.as_millis() + 600_000),
        ));
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let caps = TotpEnrollCaps {
            now,
            policy: &policy,
            issuer: &issuer,
            principals: &principals,
            totp: &principals,
            sessions: &sessions,
            challenges: &sessions,
            entropy,
        };

        let begin = block_on(begin_enrollment(&caps, session_hash, TotpHash::Sha1))
            .expect("begin succeeds");
        let TotpEnrollBeginOutcome::Challenge(challenge) = begin.outcome.granted().unwrap() else {
            panic!("expected challenge");
        };
        assert_eq!(challenge.subject(), principal.id());
        assert!(challenge.otpauth_uri().starts_with("otpauth://totp/"));
        assert!(challenge.otpauth_uri().contains("algorithm=SHA1"));
        assert!(format!("{challenge:?}").contains("<redacted>"));

        // Derive the live 6-digit code from the deterministic SequenceSource output.
        let mut expected_secret = [0u8; 20];
        expected_secret[..8].copy_from_slice(&1_u64.to_be_bytes());
        let code = carozo_crypto::totp_code_6(
            carozo_crypto::TotpAlgorithm::Sha1,
            &expected_secret,
            1_700_000_000,
        )
        .expect("code computes");
        let code_str = core::str::from_utf8(&code)
            .expect("ASCII digits")
            .to_owned();

        let confirm = block_on(confirm_enrollment(
            &caps,
            session_hash,
            challenge.challenge_id().clone(),
            &code_str,
        ))
        .expect("confirm succeeds");
        assert_eq!(confirm.audit.len(), 1);
        assert_eq!(confirm.audit.events()[0].kind(), "totp_enrolled");
        let TotpEnrollConfirmOutcome::Enrolled {
            subject,
            recovery_codes,
        } = confirm.outcome.granted().unwrap()
        else {
            panic!("expected enrolled");
        };
        assert_eq!(&subject, principal.id());
        assert_eq!(recovery_codes.len(), RECOVERY_CODE_COUNT);
        assert_eq!(
            block_on(principals.recovery_code_count(principal.id().clone())).unwrap(),
            u32::try_from(RECOVERY_CODE_COUNT).unwrap()
        );
        let stored = block_on(principals.totp_factor(principal.id().clone()))
            .unwrap()
            .expect("totp stored");
        assert_eq!(stored.last_used_step(), Some(1_700_000_000 / 30));

        // Once enrolled, the Level-1 session cannot re-confirm or start a replacement enrollment.
        let level1_confirm = block_on(confirm_enrollment(
            &caps,
            session_hash,
            challenge.challenge_id().clone(),
            &code_str,
        ))
        .expect("level-1 confirm answers");
        assert_eq!(
            level1_confirm.outcome.granted(),
            Some(TotpEnrollConfirmOutcome::Unauthenticated)
        );
        assert_eq!(level1_confirm.audit.events()[0].kind(), "totp_refused");

        let level1_begin = block_on(begin_enrollment(&caps, session_hash, TotpHash::Sha256))
            .expect("level-1 begin answers");
        assert_eq!(
            level1_begin.outcome.granted(),
            Some(TotpEnrollBeginOutcome::Unauthenticated)
        );
        assert_eq!(level1_begin.audit.events()[0].kind(), "totp_refused");

        // Replaying the consumed challenge ID even on a Level-2 session fails with InvalidChallenge.
        let level2_session = SessionHash::from_bytes([8u8; 32]);
        sessions.insert_session(
            Session::new(
                level2_session,
                principal.id().clone(),
                now,
                Timestamp::from_millis(now.as_millis() + 600_000),
            )
            .with_auth_strength(crate::mfa::AuthStrength::password_and_totp()),
        );
        let replay = block_on(confirm_enrollment(
            &caps,
            level2_session,
            challenge.challenge_id().clone(),
            &code_str,
        ))
        .expect("replay answers");
        assert_eq!(
            replay.outcome.granted(),
            Some(TotpEnrollConfirmOutcome::InvalidChallenge)
        );

        // A Level-2 session can begin and confirm a replacement TOTP factor.
        let replace_begin = block_on(begin_enrollment(&caps, level2_session, TotpHash::Sha256))
            .expect("level-2 begin succeeds");
        let TotpEnrollBeginOutcome::Challenge(replace_challenge) =
            replace_begin.outcome.granted().unwrap()
        else {
            panic!("expected replacement challenge");
        };
        assert_eq!(replace_challenge.algorithm(), TotpHash::Sha256);

        // Confirming a replacement challenge with a Level-1 session fails without burning it.
        let mut replace_secret = [0u8; 32];
        // SequenceSource counter: 0 = challenge1, 1 = secret1, 2..10 = 8 recovery codes, 10 = challenge2, 11 = secret2 (dst[31] = 8 for 32-byte buffers).
        replace_secret[..8].copy_from_slice(&11_u64.to_be_bytes());
        replace_secret[31] = 8;
        let replace_code = carozo_crypto::totp_code_6(
            carozo_crypto::TotpAlgorithm::Sha256,
            &replace_secret,
            1_700_000_000,
        )
        .expect("replacement code computes");
        let replace_code_str = core::str::from_utf8(&replace_code)
            .expect("ASCII digits")
            .to_owned();
        let downgrade_confirm = block_on(confirm_enrollment(
            &caps,
            session_hash,
            replace_challenge.challenge_id().clone(),
            &replace_code_str,
        ))
        .expect("level-1 confirm answers");
        assert_eq!(
            downgrade_confirm.outcome.granted(),
            Some(TotpEnrollConfirmOutcome::Unauthenticated)
        );

        // Confirming with the Level-2 session succeeds and replaces the factor.
        let replace_confirm = block_on(confirm_enrollment(
            &caps,
            level2_session,
            replace_challenge.challenge_id().clone(),
            &replace_code_str,
        ))
        .expect("level-2 confirm succeeds");
        assert!(matches!(
            replace_confirm.outcome.granted(),
            Some(TotpEnrollConfirmOutcome::Enrolled { .. })
        ));
        let replaced = block_on(principals.totp_factor(principal.id().clone()))
            .unwrap()
            .expect("replacement totp stored");
        assert_eq!(replaced.algorithm(), TotpHash::Sha256);
    }
}
