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

/// The security events for a [`Decision`], in the order they occurred.
///
/// # Security Invariant
///
/// The core appends events and returns the trail to the caller. Emit every
/// event in order, even when the operation refuses the request. Report a
/// failure to record the trail separately from the protocol outcome.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq)]
pub struct AuditTrail(Vec<AuditEvent>);

impl AuditTrail {
    /// Creates an empty trail.
    ///
    /// # Security invariant
    ///
    /// An empty trail contains no events. [`crate::AuditSink::record`]
    /// succeeds without writing records for an empty trail.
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
    /// The slice preserves the order of the typed events. Keep the details
    /// internal, including the reasons for any refusals.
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

/// A protocol [`Outcome`] and the ordered [`AuditTrail`] for the same operation.
///
/// Operations such as [`crate::submit`] return `Result<Decision<T>, Fault>`.
/// Handle [`crate::Fault`] as an internal failure. On a decision, emit the
/// trail before responding, then match the outcome.
///
/// # Security Invariant
///
/// [`Outcome::Granted`] can contain a refusal. Only the operation-specific
/// value tells you how to respond. Keep audit details internal and handle
/// the trail for both [`Outcome::Granted`] and [`Outcome::Denied`].
///
/// # Record a Denial
///
/// This example uses a vector as an in-memory event log. An application can
/// pass the full trail to [`crate::AuditSink::record`].
///
/// ```
/// use carozo::{AuditEvent, AuditTrail, Decision, ErrorCode, Outcome, ProtocolError};
///
/// let mut audit = AuditTrail::empty();
/// audit.push(AuditEvent::client_refused());
/// let error = ProtocolError::new(ErrorCode::InvalidRequest);
/// let decision = Decision::<()>::denied(error, audit);
///
/// let Decision { outcome, audit } = decision;
/// let mut log = Vec::new();
/// log.extend_from_slice(audit.events());
/// assert_eq!(log, [AuditEvent::client_refused()]);
/// assert_eq!(outcome, Outcome::Denied(error));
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

    /// Pairs an operation-specific value with its audit trail.
    ///
    /// # Security Invariant
    ///
    /// The caller must inspect the value. For example, [`crate::submit`]
    /// returns [`crate::SigninOutcome::Refused`] through this constructor.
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
