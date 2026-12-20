//! The credential check, bounded and off the thread that serves requests.
//!
//! The server acquires a permit before it sends password verification to the
//! blocking pool. Other requests can use the async runtime while the verifier
//! runs. See ADR 0008 for the concurrency policy.
//!
//! # Security invariant
//!
//! Each admitted check holds a permit until the blocking closure finishes or
//! unwinds. Dropping the waiting request cannot free a running check's permit.
//! A timeout returns [`Verdict::Busy`] without starting the comparison. The
//! password moves in a [`Secret`] that erases itself on drop.

use core::time::Duration;
use std::sync::Arc;

use carozo::{
    CredentialCheck, CredentialVerifier, Lifetime, PortFuture, Secret, Unavailable, Verdict,
};
use tokio::sync::Semaphore;

/// The number of credential checks that this process runs at one time.
///
/// Four checks can request up to 256 MiB of Argon2 memory at the 64 MiB
/// parameter ceiling. The process also needs memory for the runtime, stacks,
/// and other request state.
pub const MAX_CONCURRENT_VERIFICATIONS: usize = 4;

/// How long a request waits for a verification permit before it is refused.
///
/// The deadline bounds the wait for admission. Once admitted, the check
/// holds its permit for the duration of the comparison.
pub const VERIFICATION_PERMIT_TIMEOUT: Duration = Duration::from_millis(100);

/// The delay that a refused request is told to wait, rounded up to a second.
///
/// The value is the smallest whole second above
/// [`VERIFICATION_PERMIT_TIMEOUT`], so a client that retries after the stated
/// delay finds a permit if the queue drained at the rate that the permits
/// admit.
pub const VERIFICATION_RETRY_AFTER: Lifetime = Lifetime::from_millis(1_000);

/// The capability name that a broken permit pool reports.
///
/// The value is the name of the port, so a fault discloses neither the
/// mechanism nor the component that implements it.
const CAPABILITY: &str = "credential_check";

/// A credential check that runs under a permit pool on the blocking pool.
///
/// # Security invariant
///
/// The pool is shared by every request that the process answers, so the bound
/// is a property of the process and not of one connection. The deadline is
/// fixed at construction, so no request can extend it, and a request that the
/// deadline refuses never reaches the comparison.
#[derive(Clone, Debug)]
pub struct BlockingCredentialCheck {
    /// The permits, which one request holds for the length of one check.
    permits: Arc<Semaphore>,
    /// How long a request waits for a permit.
    deadline: Duration,
}

impl BlockingCredentialCheck {
    /// Creates the check that serves this process.
    ///
    /// # Security invariant
    ///
    /// The pool holds [`MAX_CONCURRENT_VERIFICATIONS`] permits and the deadline
    /// is [`VERIFICATION_PERMIT_TIMEOUT`] across all requests.
    #[must_use]
    pub fn new() -> BlockingCredentialCheck {
        BlockingCredentialCheck {
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_VERIFICATIONS)),
            deadline: VERIFICATION_PERMIT_TIMEOUT,
        }
    }

    /// Creates the check with a deadline that the caller chose.
    ///
    /// A test uses this constructor to reach the refusal in a time that a test
    /// can wait for. The pool keeps the permit count fixed by ADR 0008,
    /// because a test that widened the pool would stop exercising the bound.
    ///
    /// # Security invariant
    ///
    /// The constructor changes the wait and never the number of checks in
    /// flight, so a caller cannot widen the memory bound. A deadline of zero
    /// admits a check only when a permit is free at the instant of the call.
    #[must_use]
    pub fn with_deadline(deadline: Duration) -> BlockingCredentialCheck {
        BlockingCredentialCheck {
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_VERIFICATIONS)),
            deadline,
        }
    }

    /// Returns the number of permits that no check holds.
    ///
    /// # Security invariant
    ///
    /// The value reports the pool and never a credential, so a test can assert
    /// that a completed check returned its permit without reading the state of
    /// a request.
    #[must_use]
    pub fn available_permits(&self) -> usize {
        self.permits.available_permits()
    }
}

impl Default for BlockingCredentialCheck {
    /// Creates the check that [`BlockingCredentialCheck::new`] describes.
    fn default() -> BlockingCredentialCheck {
        BlockingCredentialCheck::new()
    }
}

impl CredentialCheck for BlockingCredentialCheck {
    /// Checks one password against one verifier under the bounded pool.
    ///
    /// # Security invariant
    ///
    /// The permit is acquired before the comparison starts, so no comparison
    /// runs outside the bounded pool sized in ADR 0008. The comparison runs on the
    /// blocking pool, so the runtime thread that awaited it serves other
    /// requests, and the permit moves into the closure that performs the
    /// comparison, so it is released when that comparison ends and not before.
    /// A request that the deadline refuses receives [`Verdict::Busy`] and no
    /// comparison, and a request whose comparison the blocking pool could not
    /// run receives [`Unavailable`] and no verdict.
    fn check(
        &self,
        verifier: CredentialVerifier,
        password: Secret<String>,
    ) -> PortFuture<'_, Verdict> {
        let permits = Arc::clone(&self.permits);
        let deadline = self.deadline;
        Box::pin(async move {
            let permit = match tokio::time::timeout(deadline, permits.acquire_owned()).await {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) => return Err(Unavailable::new(CAPABILITY)),
                Err(_) => {
                    return Ok(Verdict::Busy {
                        retry_after: VERIFICATION_RETRY_AFTER,
                    });
                }
            };
            let checked = tokio::task::spawn_blocking(move || {
                let verdict = compare(&verifier, &password);
                drop(permit);
                verdict
            })
            .await
            .map_err(|_| Unavailable::new(CAPABILITY))?;
            Ok(checked)
        })
    }
}

/// Compares one password with one verifier and maps the result.
///
/// # Security invariant
///
/// The comparison reads the verifier and the password and nothing else, so it
/// holds no state across calls. A rejected password and an unusable verifier
/// stay two verdicts that the use case renders as one refusal, so the trail can
/// record which check failed while the answer states neither.
fn compare(verifier: &CredentialVerifier, password: &Secret<String>) -> Verdict {
    match carozo_crypto::verify_password(verifier.expose(), password.expose().as_bytes()) {
        carozo_crypto::PasswordVerdict::Matched => Verdict::Matched,
        carozo_crypto::PasswordVerdict::Rejected => Verdict::Rejected,
        carozo_crypto::PasswordVerdict::Unusable => Verdict::Unusable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The password that the fixture verifier accepts.
    const PASSWORD: &str = "correct horse battery staple";

    /// Returns a verifier that holds [`PASSWORD`].
    fn verifier() -> CredentialVerifier {
        let verifier = carozo_crypto::hash_password(PASSWORD.as_bytes(), &[7u8; 16])
            .expect("the crate mints a verifier");
        CredentialVerifier::parse(&verifier).expect("the value is a stored verifier")
    }

    fn secret(password: &str) -> Secret<String> {
        Secret::new(password.to_owned())
    }

    #[tokio::test]
    async fn a_matching_password_is_the_matching_verdict() {
        let check = BlockingCredentialCheck::new();
        let verdict = check
            .check(verifier(), secret(PASSWORD))
            .await
            .expect("the pool answers");
        assert!(matches!(verdict, Verdict::Matched));
    }

    #[tokio::test]
    async fn a_wrong_password_is_rejected_and_returns_its_permit() {
        let check = BlockingCredentialCheck::new();
        for password in ["wrong", ""] {
            let verdict = check
                .check(verifier(), secret(password))
                .await
                .expect("the pool answers");
            assert!(matches!(verdict, Verdict::Rejected), "{password}");
        }
        assert_eq!(check.available_permits(), MAX_CONCURRENT_VERIFICATIONS);
    }

    #[tokio::test]
    async fn a_verifier_that_no_password_matches_is_unusable() {
        let check = BlockingCredentialCheck::new();
        let unusable =
            CredentialVerifier::parse("$argon2id$fixture").expect("the value is a stored verifier");
        let verdict = check
            .check(unusable, secret(PASSWORD))
            .await
            .expect("the pool answers");
        assert!(matches!(verdict, Verdict::Unusable));
    }

    #[tokio::test]
    async fn a_full_pool_refuses_rather_than_queues_without_a_bound() {
        // A deadline of zero refuses every check that finds no free permit, so
        // the test reaches the refusal without waiting for a verification.
        let check = BlockingCredentialCheck::with_deadline(Duration::from_millis(0));
        let held: Vec<_> = (0..MAX_CONCURRENT_VERIFICATIONS)
            .map(|_| {
                Arc::clone(&check.permits)
                    .try_acquire_owned()
                    .expect("a free permit")
            })
            .collect();
        assert_eq!(check.available_permits(), 0);

        let verdict = check
            .check(verifier(), secret(PASSWORD))
            .await
            .expect("the pool answers");
        assert!(matches!(verdict, Verdict::Busy { .. }), "{verdict:?}");
        drop(held);
        assert_eq!(check.available_permits(), MAX_CONCURRENT_VERIFICATIONS);
    }

    #[test]
    fn the_pool_and_the_deadline_are_the_values_that_the_record_states() {
        assert_eq!(MAX_CONCURRENT_VERIFICATIONS, 4);
        assert_eq!(VERIFICATION_PERMIT_TIMEOUT, Duration::from_millis(100));
        assert_eq!(VERIFICATION_RETRY_AFTER.as_millis(), 1_000);
    }
}
