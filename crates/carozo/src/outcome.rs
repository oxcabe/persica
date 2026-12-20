//! An operation-specific answer or a protocol error. Internal failures use
//! [`crate::Fault`].

use core::fmt;

/// The protocol result inside a [`crate::Decision`].
///
/// [`Outcome::Granted`] contains a value of type `T`. Inspect the value to
/// decide how to respond. For example, [`crate::submit`] can return
/// [`crate::SigninOutcome::Refused`] inside [`Outcome::Granted`].
///
/// # Security Invariant
///
/// [`Outcome::Denied`] contains a [`ProtocolError`] with a closed error code
/// and no free text. Emit the accompanying [`crate::AuditTrail`] in order for
/// either variant. Never include the trail in a client response.
///
/// ```
/// # use carozo::{ErrorCode, Outcome, ProtocolError};
/// let denied: Outcome<&str> = Outcome::Denied(ProtocolError::new(ErrorCode::InvalidGrant));
/// assert!(denied.is_denied());
/// assert_eq!(denied.denial().map(ProtocolError::code), Some(ErrorCode::InvalidGrant));
/// ```
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Outcome<T> {
    /// The operation produced a value. Its type determines how to respond.
    Granted(T),
    /// The operation returned a protocol error code.
    Denied(ProtocolError),
}

impl<T> Outcome<T> {
    /// Returns `true` if the outcome contains a value of type `T`.
    ///
    /// # Security Invariant
    ///
    /// This method checks only the outer variant. A sign-in refusal or a
    /// request to retry can also return `true`. Inspect the value before
    /// granting access and handle the audit trail in either case.
    ///
    /// ```
    /// use carozo::{Outcome, SigninOutcome};
    ///
    /// let result = Outcome::Granted(SigninOutcome::Refused);
    /// assert!(result.is_granted());
    /// assert!(!result.is_denied());
    /// assert_eq!(result.granted(), Some(SigninOutcome::Refused));
    /// ```
    #[must_use]
    pub const fn is_granted(&self) -> bool {
        matches!(self, Outcome::Granted(_))
    }

    /// Returns `true` if the outcome contains a [`ProtocolError`].
    ///
    /// # Security Invariant
    ///
    /// This check excludes refusals carried inside [`Outcome::Granted`].
    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self, Outcome::Denied(_))
    }

    /// Returns the protocol error, or `None` for [`Outcome::Granted`].
    ///
    /// # Security Invariant
    ///
    /// The error contains only the code. A missing code does not establish
    /// that the operation succeeded.
    #[must_use]
    pub const fn denial(&self) -> Option<ProtocolError> {
        match self {
            Outcome::Granted(_) => None,
            Outcome::Denied(error) => Some(*error),
        }
    }

    /// Returns the operation-specific value, or `None` for [`Outcome::Denied`].
    ///
    /// # Security Invariant
    ///
    /// This method consumes the outcome and discards any denial code. Match
    /// the variants directly when you need the code to answer the client.
    #[must_use]
    pub fn granted(self) -> Option<T> {
        match self {
            Outcome::Granted(value) => Some(value),
            Outcome::Denied(_) => None,
        }
    }

    /// Transforms a granted value, and leaves a denial unchanged.
    ///
    /// # Security invariant
    ///
    /// The transformation reaches the granted value only, so a denial code
    /// survives unchanged and cannot be replaced by a value that the
    /// transformation produced.
    #[must_use]
    pub fn map<U>(self, transform: impl FnOnce(T) -> U) -> Outcome<U> {
        match self {
            Outcome::Granted(value) => Outcome::Granted(transform(value)),
            Outcome::Denied(error) => Outcome::Denied(error),
        }
    }
}

/// An OAuth or OpenID Connect error with a single [`ErrorCode`].
///
/// # Security Invariant
///
/// The error carries no free text or request values. Render the code as
/// required by the operation. Keep internal failures on the [`crate::Fault`]
/// channel.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct ProtocolError {
    code: ErrorCode,
}

impl ProtocolError {
    /// Creates a denial from an error code.
    ///
    /// # Security invariant
    ///
    /// The argument is the closed enum, so construction cannot introduce a code
    /// outside the registered vocabulary and cannot attach free text to one.
    #[must_use]
    pub const fn new(code: ErrorCode) -> ProtocolError {
        ProtocolError { code }
    }

    /// Returns the error code.
    ///
    /// # Security invariant
    ///
    /// The code is the whole content of the denial, so a caller that logs or
    /// renders it discloses nothing beyond the value that the specification
    /// defines.
    #[must_use]
    pub const fn code(self) -> ErrorCode {
        self.code
    }
}

impl fmt::Display for ProtocolError {
    /// Writes the error code, which is the value that a response carries.
    ///
    /// # Security invariant
    ///
    /// The output contains only the code returned by [`ErrorCode::as_str`].
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.as_str())
    }
}

/// Protocol error codes for OAuth, OpenID Connect, and supported extensions.
///
/// # Security Invariant
///
/// Each variant has a fixed wire value. The caller cannot attach a string
/// from the request or an internal diagnostic to the code.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum ErrorCode {
    /// The request is missing a required parameter, carries an unsupported
    /// parameter, repeats a parameter, or is otherwise malformed. RFC 6749
    /// section 4.1.2.1 and section 5.2.
    InvalidRequest,
    /// Client authentication failed, or the client is not authenticated at all.
    /// RFC 6749 section 5.2.
    InvalidClient,
    /// The grant, the code, or the refresh token is invalid, expired, revoked,
    /// or was issued to another client. RFC 6749 section 5.2.
    InvalidGrant,
    /// The client is not authorized to use this response type or this grant
    /// type. RFC 6749 section 4.1.2.1 and section 5.2.
    UnauthorizedClient,
    /// The authorization grant type is not supported by this server. RFC 6749
    /// section 5.2.
    UnsupportedGrantType,
    /// The scope is invalid, unknown, or malformed. RFC 6749 section 4.1.2.1
    /// and section 5.2.
    InvalidScope,
    /// The resource owner or the authorization server denied the request. RFC
    /// 6749 section 4.1.2.1.
    AccessDenied,
    /// The authorization server does not support this response type. RFC 6749
    /// section 4.1.2.1.
    UnsupportedResponseType,
    /// The authorization server encountered an unexpected condition. RFC 6749
    /// section 4.1.2.1.
    ServerError,
    /// The authorization server is temporarily unable to handle the request.
    /// RFC 6749 section 4.1.2.1.
    TemporarilyUnavailable,
    /// The authorization server requires end-user authentication, which
    /// `prompt=none` forbade (OpenID Connect Core 1.0 section 3.1.2.6).
    LoginRequired,
    /// The authorization server requires end-user consent, which `prompt=none`
    /// forbade (OpenID Connect Core 1.0 section 3.1.2.6).
    ConsentRequired,
    /// The authorization server requires end-user interaction of a form other
    /// than login or consent (OpenID Connect Core 1.0 section 3.1.2.6).
    InteractionRequired,
    /// The end-user is required to select a session, which `prompt=none` or
    /// single-account support forbade (OpenID Connect Core 1.0 section 3.1.2.6).
    AccountSelectionRequired,
    /// The presented DPoP proof is missing when required, malformed, replayed,
    /// or fails sender-binding verification (RFC 9449 section 5).
    InvalidDpopProof,
    /// The client must retry with the server nonce in the `nonce` claim
    /// of its DPoP proof (RFC 9449 section 8).
    UseDpopNonce,
    /// The requested RFC 8707 `resource` or RFC 8693 `audience` target is
    /// malformed, unknown, or outside the authorized audience set (RFC 8707
    /// section 2).
    InvalidTarget,
    /// The requested RFC 9396 `authorization_details` parameter is malformed,
    /// names an unrecognized or disallowed `type`, names an unauthorized
    /// resource `location`, or broadens a granted authorization (RFC 9396
    /// section 5).
    InvalidAuthorizationDetails,
    /// The authorization server cannot satisfy the requested RFC 9470
    /// `acr_values` or `max_age` authentication requirements (RFC 9470
    /// section 4).
    UnmetAuthenticationRequirements,
}

impl ErrorCode {
    /// Returns the protocol spelling of the code.
    ///
    /// # Security Invariant
    ///
    /// The returned identifier is a static string independent of request text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidRequest => "invalid_request",
            ErrorCode::InvalidClient => "invalid_client",
            ErrorCode::InvalidGrant => "invalid_grant",
            ErrorCode::UnauthorizedClient => "unauthorized_client",
            ErrorCode::UnsupportedGrantType => "unsupported_grant_type",
            ErrorCode::InvalidScope => "invalid_scope",
            ErrorCode::AccessDenied => "access_denied",
            ErrorCode::UnsupportedResponseType => "unsupported_response_type",
            ErrorCode::ServerError => "server_error",
            ErrorCode::TemporarilyUnavailable => "temporarily_unavailable",
            ErrorCode::LoginRequired => "login_required",
            ErrorCode::ConsentRequired => "consent_required",
            ErrorCode::InteractionRequired => "interaction_required",
            ErrorCode::AccountSelectionRequired => "account_selection_required",
            ErrorCode::InvalidDpopProof => "invalid_dpop_proof",
            ErrorCode::UseDpopNonce => "use_dpop_nonce",
            ErrorCode::InvalidTarget => "invalid_target",
            ErrorCode::InvalidAuthorizationDetails => "invalid_authorization_details",
            ErrorCode::UnmetAuthenticationRequirements => "unmet_authentication_requirements",
        }
    }
}

impl fmt::Display for ErrorCode {
    /// Writes the wire value of the code.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const ALL_CODES: [ErrorCode; 19] = [
        ErrorCode::InvalidRequest,
        ErrorCode::InvalidClient,
        ErrorCode::InvalidGrant,
        ErrorCode::UnauthorizedClient,
        ErrorCode::UnsupportedGrantType,
        ErrorCode::InvalidScope,
        ErrorCode::AccessDenied,
        ErrorCode::UnsupportedResponseType,
        ErrorCode::ServerError,
        ErrorCode::TemporarilyUnavailable,
        ErrorCode::LoginRequired,
        ErrorCode::ConsentRequired,
        ErrorCode::InteractionRequired,
        ErrorCode::AccountSelectionRequired,
        ErrorCode::InvalidDpopProof,
        ErrorCode::UseDpopNonce,
        ErrorCode::InvalidTarget,
        ErrorCode::InvalidAuthorizationDetails,
        ErrorCode::UnmetAuthenticationRequirements,
    ];

    #[test]
    fn every_code_carries_a_registered_wire_value() {
        let mut seen: Vec<&str> = ALL_CODES.iter().map(|code| code.as_str()).collect();
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), ALL_CODES.len(), "each wire value is distinct");
        for code in ALL_CODES {
            let wire = code.as_str();
            assert!(!wire.is_empty());
            assert!(
                wire.bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
            );
            assert_eq!(code.to_string(), wire);
            assert_eq!(ProtocolError::new(code).to_string(), wire);
        }
    }

    proptest! {
        // A denial survives the outcome channel with its code intact, and a
        // granted value survives with its content intact.
        #[test]
        fn an_outcome_preserves_the_denial_code(index in 0usize..ALL_CODES.len()) {
            let code = ALL_CODES[index];
            let outcome: Outcome<u32> = Outcome::Denied(ProtocolError::new(code));
            prop_assert!(outcome.is_denied());
            prop_assert!(!outcome.is_granted());
            prop_assert_eq!(outcome.denial().map(ProtocolError::code), Some(code));
            prop_assert_eq!(outcome.granted(), None);
            prop_assert_eq!(outcome.map(|value| value + 1).denial().map(ProtocolError::code), Some(code));
        }

        // Mapping a granted value leaves the outcome granted.
        #[test]
        fn a_granted_outcome_survives_a_map(value in any::<u32>()) {
            let outcome = Outcome::Granted(value);
            prop_assert!(outcome.is_granted());
            prop_assert_eq!(outcome.granted(), Some(value));
            prop_assert_eq!(outcome.map(|inner| inner.to_string()).granted(), Some(value.to_string()));
        }
    }
}
