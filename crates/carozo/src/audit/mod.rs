//! The security events that a use case produced, and the decision that carries
//! them.
//!
//! A security event is a requirement rather than a diagnostic. The core returns
//! the events as values, and an adapter writes them.
//!
//! A driving port returns a [`Decision`] or a [`crate::Fault`]. A protocol
//! denial is an outcome and never a fault, and an unreachable capability is a
//! fault and never an outcome.

mod event;
mod query;
#[cfg(test)]
mod tests;

use crate::outcome::{Outcome, ProtocolError};

pub use event::{AuditEvent, AuditEventKind};
pub use query::{
    AuditPage, AuditQuery, AuditQueryError, AuditRecord, DEFAULT_AUDIT_QUERY_LIMIT,
    MAX_AUDIT_QUERY_LIMIT,
};

/// The listener surface that enforced an HTTP per-peer rate limit.
///
/// # Security invariant
///
/// Closed enum carrying no peer address or untrusted request string.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum RateLimitSurface {
    /// Public OAuth 2.1 and OpenID Connect listener surface.
    Public,
    /// Isolated administrative listener surface.
    Admin,
}

impl RateLimitSurface {
    /// Returns the stable lowercase label for this rate-limit surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RateLimitSurface::Public => "public",
            RateLimitSurface::Admin => "admin",
        }
    }
}

/// The closed reason that caused a grant to be revoked.
///
/// # Security invariant
///
/// Carries no request text or token bytes so audit records stay strictly typed.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum RevocationReason {
    /// A consumed authorization code was presented a second time.
    CodeReplayed,
    /// A rotated refresh token was presented a second time.
    RefreshTokenReplayed,
    /// The owning client invoked the token revocation endpoint.
    ClientRevocation,
}

impl RevocationReason {
    /// Returns a stable identifier for the revocation reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RevocationReason::CodeReplayed => "code_replayed",
            RevocationReason::RefreshTokenReplayed => "refresh_token_replayed",
            RevocationReason::ClientRevocation => "client_revocation",
        }
    }
}

/// The check that refused a sign-in attempt.
///
/// # Security invariant
///
/// The enum is closed and carries no text, so a record of a refusal names the
/// check that ran and never the value that the check received. The variants
/// distinguish the cases that a reviewer must be able to count, and the refusal
/// that a browser reads is one value for every variant, so the record cannot
/// become the answer.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum RefusalReason {
    /// The submitted form is not a well-formed form-encoded body.
    FormMalformed,
    /// The submitted name is empty, is too long, or carries a byte outside the
    /// accepted alphabet.
    NameMalformed,
    /// The submitted handle is not the encoding of one minted handle.
    HandleMalformed,
    /// The name is well formed and names no principal in the directory.
    PrincipalUnknown,
    /// The principal holds no verifier, or the password did not match the
    /// verifier that it holds.
    CredentialRefused,
    /// The stored verifier is unusable, so the cryptographic crate could not
    /// decide the password.
    VerifierUnusable,
    /// The submitted password exceeded the 512-byte length ceiling.
    PasswordTooLong,
    /// The principal has TOTP enrolled and the submitted TOTP or recovery code
    /// was missing, malformed, or did not match.
    TotpRefused,
    /// The submitted TOTP code matched an already-consumed time step.
    TotpReplayed,
}

impl RefusalReason {
    /// Returns a stable identifier for the reason.
    ///
    /// An audit sink stores this value, so the spelling is part of the storage
    /// contract and changes only with a migration.
    ///
    /// # Security invariant
    ///
    /// The value is a fixed literal per variant and carries no received value,
    /// so a stored record names the check that ran and nothing that the request
    /// supplied.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            RefusalReason::FormMalformed => "form_malformed",
            RefusalReason::NameMalformed => "name_malformed",
            RefusalReason::HandleMalformed => "handle_malformed",
            RefusalReason::PrincipalUnknown => "principal_unknown",
            RefusalReason::CredentialRefused => "credential_refused",
            RefusalReason::VerifierUnusable => "verifier_unusable",
            RefusalReason::PasswordTooLong => "password_too_long",
            RefusalReason::TotpRefused => "totp_refused",
            RefusalReason::TotpReplayed => "totp_replayed",
        }
    }
}

/// The security events that a use case produced, in the order that it produced
/// them.
///
/// # Security invariant
///
/// The trail is ordered and the core only appends to it, so a reader can rely
/// on the sequence of events that led to a decision. The core never writes the
/// trail, and a failure to write it is a server fault that never changes the
/// protocol outcome.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq)]
pub struct AuditTrail(Vec<AuditEvent>);

impl AuditTrail {
    /// Creates an empty trail.
    ///
    /// # Security invariant
    ///
    /// An empty trail records that the use case produced no security event. A
    /// caller must not treat an empty trail as permission to skip the write,
    /// because the absence of an event is itself a fact that the sink records.
    #[must_use]
    pub const fn empty() -> AuditTrail {
        AuditTrail(Vec::new())
    }

    /// Appends an event.
    ///
    /// # Security invariant
    ///
    /// The method appends at the end, so the trail preserves the order in which
    /// the use case established each fact.
    pub fn push(&mut self, event: AuditEvent) {
        self.0.push(event);
    }

    /// Returns the events in the order that they were appended.
    ///
    /// # Security invariant
    ///
    /// The slice holds domain values only and keeps the append order, so a sink
    /// that writes it writes the sequence that the use case established and
    /// nothing that a request supplied.
    #[must_use]
    pub fn events(&self) -> &[AuditEvent] {
        &self.0
    }

    /// Returns the number of recorded events.
    ///
    /// # Security invariant
    ///
    /// The count is the number of events in the trail, so a caller cannot
    /// report a total that differs from the number of events that a sink
    /// receives.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Reports whether the trail holds no event.
    ///
    /// # Security invariant
    ///
    /// An empty trail records that the use case produced no security event. The
    /// core has no path that removes an appended event, so emptiness never
    /// means that an event was suppressed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Extend<AuditEvent> for AuditTrail {
    fn extend<T: IntoIterator<Item = AuditEvent>>(&mut self, events: T) {
        self.0.extend(events);
    }
}

impl FromIterator<AuditEvent> for AuditTrail {
    fn from_iter<T: IntoIterator<Item = AuditEvent>>(events: T) -> AuditTrail {
        AuditTrail(events.into_iter().collect())
    }
}

/// What a driving port returns: the protocol result and the events that
/// produced it.
///
/// A driving port returns a decision or a [`crate::Fault`]. A protocol denial is
/// an outcome and never a fault, and an unreachable capability is a fault and
/// never an outcome, so a caller that matches both channels cannot render an
/// outage as a protocol answer or record a denial as a server failure.
///
/// # Security invariant
///
/// The outcome and the trail travel together, so a caller cannot render a
/// result while losing the events that justify it. The core never writes the
/// trail, so a decision is a value that a test can assert on and an adapter can
/// persist.
///
/// ```
/// # use carozo::{
/// #     AuditEvent, AuditTrail, Decision, KeyId, Outcome, PublicKey, PublicKeySet,
/// # };
/// const P256_GX: [u8; 32] = [
///     0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
///     0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
///     0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
///     0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
/// ];
/// const P256_GY: [u8; 32] = [
///     0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
///     0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
///     0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
///     0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
/// ];
/// let key = PublicKey::es256(
///     KeyId::parse("2026-11-signing").unwrap(),
///     P256_GX,
///     P256_GY,
/// )
/// .unwrap();
/// let keys = PublicKeySet::single(key);
/// let mut audit = AuditTrail::empty();
/// audit.push(AuditEvent::key_set_published(&keys));
/// let decision = Decision::granted("published", audit);
/// assert!(decision.outcome.is_granted());
/// assert_eq!(decision.audit.len(), 1);
/// ```
#[must_use = "a decision carries the outcome and the audit trail that the server must emit"]
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Decision<T> {
    /// The protocol result.
    ///
    /// # Security invariant
    ///
    /// The value is one channel, so a granted value carries no denial and a
    /// denial carries no granted value.
    pub outcome: Outcome<T>,
    /// The security events that produced the result, in order.
    ///
    /// # Security invariant
    ///
    /// The trail is the one that the use case produced with this outcome, so a
    /// sink that writes it writes the events that justify the result.
    pub audit: AuditTrail,
}

impl<T> Decision<T> {
    /// Creates a decision from an outcome and a trail.
    ///
    /// # Security invariant
    ///
    /// The outcome and the trail are the two halves of one use case result, so
    /// a caller that builds a decision by hand must take both from the same
    /// decision. The fields are public, so the type documents the pairing
    /// rather than enforcing it.
    pub const fn new(outcome: Outcome<T>, audit: AuditTrail) -> Decision<T> {
        Decision { outcome, audit }
    }

    /// Creates a granted decision.
    ///
    /// # Security invariant
    ///
    /// The outcome is granted and carries no denial, so a caller that renders
    /// this decision has no error code to explain and cannot report a refusal
    /// as a success.
    pub const fn granted(value: T, audit: AuditTrail) -> Decision<T> {
        Decision {
            outcome: Outcome::Granted(value),
            audit,
        }
    }

    /// Creates a denied decision.
    ///
    /// # Security invariant
    ///
    /// The denial is the protocol error alone, so the decision keeps the trail
    /// that explains it without adding a second, unstructured error.
    pub const fn denied(error: ProtocolError, audit: AuditTrail) -> Decision<T> {
        Decision {
            outcome: Outcome::Denied(error),
            audit,
        }
    }

    /// Transforms the granted value, and keeps the trail and the denial.
    ///
    /// # Security invariant
    ///
    /// The transformation reaches the granted value only, so a denial and the
    /// trail that explains it survive unchanged and the produced value cannot
    /// replace either.
    pub fn map<U>(self, transform: impl FnOnce(T) -> U) -> Decision<U> {
        Decision {
            outcome: self.outcome.map(transform),
            audit: self.audit,
        }
    }
}
