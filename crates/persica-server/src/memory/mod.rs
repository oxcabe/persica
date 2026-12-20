//! In-memory implementations of the server capability ports.
//!
//! These implementations back the single-node in-memory mode:
//! [`MemoryClientRegistry`], [`MemoryPrincipalDirectory`], [`MemorySessions`],
//! [`MemoryChallengeStore`], [`MemoryParStore`], [`MemoryGrants`],
//! [`MemoryReplayStore`], [`MemoryAttemptLimiter`], and [`MemoryAuditSink`].
//! [`MemoryRandomSource`] is a deterministic counting source used in tests or
//! when the operator explicitly opts in.
//!
//! Each mutating async method returns a lazy future that acquires and drops its
//! lock only when polled, so no lock guard crosses an await point and dropping
//! an unpolled future leaves stored state unchanged.
//!
//! # Module Layout
//!
//! | Module | Contents |
//! | --- | --- |
//! | `attempt_limiter` | `MemoryAttemptLimiter`, the bounded fixed-window attempt limiter |
//! | `audit_sink` | `MemoryAuditSink`, the bounded append-only audit log |
//! | `challenge_store` | `MemoryChallengeStore`, the bounded interactive ceremony challenge store |
//! | `client_registry` | `MemoryClientRegistry`, the registered clients |
//! | `grants` | `MemoryGrants`, the bounded grant aggregate and token digest index |
//! | `par_store` | `MemoryParStore`, the bounded pushed authorization request store |
//! | `principal_directory` | `MemoryPrincipalDirectory`, the principals, credentials, and factors |
//! | `random_source` | `MemoryRandomSource`, the deterministic counting byte source |
//! | `replay_store` | `MemoryReplayStore`, the bounded single-use `jti` replay store |
//! | `sessions` | `MemorySessions`, the bounded parked requests and authenticated sessions |
//!
//! # Security Invariant
//!
//! Every mutable store enforces an explicit entry cap and commits each
//! transition inside one lock acquisition. A method that reports a missing
//! entry creates nothing, and a method that refuses an insert leaves stored
//! state unchanged, so a refused call cannot leave a half-applied transition
//! behind. The capability name in a reported [`carozo::Unavailable`] is the
//! name of the port and never a caller-supplied value.

use core::fmt;
use std::error::Error;

use carozo::{ClientId, ExternalIssuerUrl, PrincipalId, TrustedIssuerId};

mod attempt_limiter;
mod audit_sink;
mod challenge_store;
mod client_registry;
mod grants;
mod par_store;
mod principal_directory;
mod quota_limiter;
mod random_source;
mod replay_store;
mod sessions;
mod trusted_issuers;

pub use attempt_limiter::{
    ATTEMPT_LIMIT, ATTEMPT_LOCKOUT_DURATION, ATTEMPT_SWEEP_INTERVAL, ATTEMPT_WINDOW,
    MAX_TRACKED_ATTEMPTS, MemoryAttemptLimiter,
};
pub use audit_sink::{MAX_AUDIT_RECORDS, MemoryAuditSink};
pub use challenge_store::{MAX_CHALLENGES, MemoryChallengeStore};
pub use client_registry::{MAX_CLIENTS, MemoryClientRegistry};
pub use grants::{MAX_GRANTS, MAX_TOKENS, MemoryGrants};
pub use par_store::{MAX_PAR_REQUESTS, MemoryParStore};
pub use principal_directory::{
    MAX_PASSKEYS, MAX_PASSKEYS_PER_PRINCIPAL, MAX_PRINCIPALS, MemoryPrincipalDirectory,
};
pub use quota_limiter::{MAX_TRACKED_CLIENTS, MemoryQuotaLimiter};
pub use random_source::MemoryRandomSource;
pub use replay_store::{MAX_REPLAY_JTIS, MemoryReplayStore};
pub use sessions::{MAX_PARKED_REQUESTS, MAX_SESSIONS, MemorySessions};
pub use trusted_issuers::{MAX_TRUSTED_ISSUERS, MemoryTrustedIssuerRegistry};

/// The reason that a registry refused the values that the constructor received.
///
/// The enum is closed, so a caller cannot ignore a registration fault with a
/// boolean test on a value that it did not read.
///
/// # Security Invariant
///
/// The value names only the identifier that collided or the limit, so a
/// diagnostic that renders it discloses no credential and no policy. A
/// registry that receives a duplicate identifier refuses the whole
/// registration, so a later registration can never shadow a client or a
/// principal that an operator already registered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistrationError {
    /// Two clients carried one identifier.
    DuplicateClient(ClientId),
    /// The registry exceeds the maximum number of registered clients.
    TooManyClients,
    /// The registered clients require more scope tokens than discovery supports.
    TooManyClientScopes,
    /// Two principals carried one identifier, or two principals carried one
    /// name.
    DuplicatePrincipal(PrincipalId),
    /// Two trusted issuer policies carried one identifier.
    DuplicateTrustedIssuer(TrustedIssuerId),
    /// Two trusted issuer policies carried one external issuer URL.
    DuplicateTrustedIssuerUrl(ExternalIssuerUrl),
}

impl fmt::Display for RegistrationError {
    /// Writes the reason for the registration failure.
    ///
    /// # Security Invariant
    ///
    /// The message discloses no credentials or registered policies.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RegistrationError::DuplicateClient(id) => {
                write!(formatter, "the client identifier {id} is registered twice")
            }
            RegistrationError::TooManyClients => {
                write!(
                    formatter,
                    "the registry exceeds the limit of {MAX_CLIENTS} clients"
                )
            }
            RegistrationError::TooManyClientScopes => write!(
                formatter,
                "the registry exceeds the limit of {} distinct scope tokens",
                carozo::MAX_DISCOVERY_TOKENS
            ),
            RegistrationError::DuplicatePrincipal(id) => {
                write!(
                    formatter,
                    "the principal identifier {id} is registered twice"
                )
            }
            RegistrationError::DuplicateTrustedIssuer(id) => {
                write!(
                    formatter,
                    "the trusted issuer identifier {id} is registered twice"
                )
            }
            RegistrationError::DuplicateTrustedIssuerUrl(url) => {
                write!(
                    formatter,
                    "the trusted issuer URL {url} is registered twice"
                )
            }
        }
    }
}

impl Error for RegistrationError {}
