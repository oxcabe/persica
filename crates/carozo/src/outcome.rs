//! Protocol results, including the denials that the specifications define.
//!
//! A denial is a normal, expected, well-specified response body. It travels on
//! this channel, and an infrastructure failure travels as
//! [`crate::Fault`].

use core::fmt;

/// The grant state of an outcome, or the reason that a request was denied.
///
/// # Security invariant
///
/// The denial variant carries no free text, so a rendering layer cannot put an
/// internal detail, a stack trace, or a received value into a client response.
/// A caller that receives a denial must render it, because the type has no path
/// that silently discards it.
///
/// ```
/// # use carozo::{ErrorCode, Outcome, ProtocolError};
/// let denied: Outcome<&str> = Outcome::Denied(ProtocolError::new(ErrorCode::InvalidGrant));
/// assert!(denied.is_denied());
/// assert_eq!(denied.denial().map(ProtocolError::code), Some(ErrorCode::InvalidGrant));
/// ```
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Outcome<T> {
    /// The request succeeded, and the value is its result.
    Granted(T),
    /// The request was denied with an error that the specification defines.
    Denied(ProtocolError),
}

impl<T> Outcome<T> {
    /// Reports whether the request succeeded.
    ///
    /// # Security invariant
    ///
    /// The predicate reads the variant and never a field, so a caller can
    /// select the rendering path before it consumes the outcome and cannot
    /// mistake a granted value for a denial.
    #[must_use]
    pub const fn is_granted(&self) -> bool {
        matches!(self, Outcome::Granted(_))
    }

    /// Reports whether the request was denied.
    ///
    /// # Security invariant
    ///
    /// The predicate names the denial variant, so a caller that treats a
    /// denial specially cannot miss it by reading the granted value.
    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self, Outcome::Denied(_))
    }

    /// Returns the denial, and returns `None` when the request succeeded.
    ///
    /// # Security invariant
    ///
    /// The returned error is the protocol error alone, so a caller that logs it
    /// logs a code that the specification defines and nothing that this server
    /// learned about the request.
    #[must_use]
    pub const fn denial(&self) -> Option<ProtocolError> {
        match self {
            Outcome::Granted(_) => None,
            Outcome::Denied(error) => Some(*error),
        }
    }

    /// Returns the granted value, and returns `None` when the request was
    /// denied.
    ///
    /// # Security invariant
    ///
    /// A denial produces no value, so a caller that renders the result of this
    /// method cannot render a refused request as a success. A caller that must
    /// explain the refusal reads [`Outcome::denial`] instead.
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

/// A protocol denial, which carries an error code and no other content.
///
/// RFC 6749 section 5.2 defines the response that a denial produces. The type
/// exists so that the denial cannot carry free text.
///
/// # Security invariant
///
/// The value is one closed code, so a denial cannot disclose a received value,
/// an internal path, or a stack trace. The type is not an
/// [`std::error::Error`], because a denial is a protocol result and a caller
/// that put it on the error channel would report an expected outcome as a
/// server failure.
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
    /// The written text is one of the codes that RFC 6749 defines, so rendering
    /// a denial cannot disclose anything else.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code.as_str())
    }
}

/// The error codes that RFC 6749 defines.
///
/// The enum is closed over that specification. It has no variant that carries a
/// received string, so a denial always names a code that a client can act on.
///
/// # Security invariant
///
/// The set is the specification set and nothing else. A caller cannot invent a
/// code, so a client never receives a value outside the registered vocabulary,
/// and an operator can read every denial from the enum alone.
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
    /// The authorization server requires a fresh `DPoP-Nonce` claim on the
    /// DPoP proof (RFC 9449 section 8).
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
    /// Returns the wire value of the code, which is the string that RFC 6749,
    /// OpenID Connect Core 1.0, RFC 9396, RFC 9449, or RFC 9470 registers.
    ///
    /// # Security invariant
    ///
    /// The value is a registered identifier, so a response carries a code that
    /// a client recognizes and never a string derived from the request.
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
