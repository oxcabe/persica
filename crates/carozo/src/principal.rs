//! The principal, the name that a person types, and the stored credential
//! verifier.

use core::fmt;
use core::str::FromStr;

use thiserror::Error;

use crate::client::{IdentifierFault, identifier_fault};
use crate::secret::Secret;

/// The longest accepted principal name, in bytes.
const NAME_MAX_LENGTH: usize = 64;

/// The longest accepted credential verifier, in bytes.
const VERIFIER_MAX_LENGTH: usize = 512;

/// The identifier of a principal.
///
/// RFC 7519 section 4.1.2 defines the subject identifier that a token carries,
/// and the `Principal` aggregate requires it to be unique within the issuer and
/// never reassigned. The value is operator text for the principal that a
/// deployment registers, so it shares the alphabet and the bound of
/// [`crate::ClientId`]: one to sixty-four bytes from the unreserved set of
/// RFC 3986 section 2.3.
///
/// # Security invariant
///
/// The type is distinct from every other identifier, so a client identifier
/// cannot stand where a subject identifier belongs and a session hash cannot
/// stand where a principal identifier belongs. Case is preserved and no folding
/// applies, so two principals whose identifiers differ in case are two
/// principals.
///
/// ```
/// # use carozo::PrincipalId;
/// assert!(PrincipalId::parse("demo").is_ok());
/// assert!(PrincipalId::parse("demo principal").is_err());
/// ```
///
/// ```compile_fail,E0308
/// # use carozo::{ClientId, PrincipalId};
/// let client = ClientId::parse("sample-app").expect("a valid identifier");
/// // A client identifier is not a principal identifier, and the compiler
/// // refuses the assignment even though the two have the same shape.
/// let _: PrincipalId = client;
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrincipalId(String);

impl PrincipalId {
    /// Parses a principal identifier.
    ///
    /// # Security invariant
    ///
    /// The scan is linear in a bounded value and refuses the empty value, so a
    /// hostile identifier cannot cause a length-dependent slowdown. A refused
    /// value produces no identifier and carries no copy of the received text.
    ///
    /// # Error Conditions
    ///
    /// Returns [`PrincipalIdError`] when the value is empty, is longer than
    /// sixty-four bytes, or carries a byte outside the accepted alphabet.
    pub fn parse(value: &str) -> Result<PrincipalId, PrincipalIdError> {
        match identifier_fault(value) {
            None => Ok(PrincipalId(value.to_owned())),
            Some(IdentifierFault::Empty) => Err(PrincipalIdError::Empty),
            Some(IdentifierFault::TooLong) => Err(PrincipalIdError::TooLong),
            Some(IdentifierFault::ForbiddenCharacter) => Err(PrincipalIdError::ForbiddenCharacter),
        }
    }

    /// Returns the identifier as a string slice.
    ///
    /// # Security invariant
    ///
    /// The slice is the accepted text, so a token claim and a stored record
    /// carry the same bytes for the same principal.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PrincipalId {
    /// Writes the identifier exactly as it was accepted.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for PrincipalId {
    type Err = PrincipalIdError;

    /// Parses a principal identifier, with the rules of [`PrincipalId::parse`].
    fn from_str(value: &str) -> Result<PrincipalId, PrincipalIdError> {
        PrincipalId::parse(value)
    }
}

/// The reason that a principal identifier was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the received value, so a
/// rendering layer cannot disclose the value through the error.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum PrincipalIdError {
    /// The value is empty.
    #[error("the principal identifier is empty")]
    Empty,
    /// The value is longer than sixty-four bytes.
    #[error("the principal identifier is longer than sixty-four bytes")]
    TooLong,
    /// The value carries a byte outside the accepted alphabet.
    #[error("the principal identifier carries a character outside the accepted alphabet")]
    ForbiddenCharacter,
}

/// The name that a person types at the sign-in form.
///
/// The value is the domain term for the field that the wire calls `username`,
/// which belongs to the protocol module that reads it. It is one to sixty-four
/// bytes from the printable part of ASCII, `%x21` to `%x7E`, so it carries no
/// space, no control character, and no non-ASCII byte.
///
/// # Security invariant
///
/// The alphabet excludes every control character and every space, so the value
/// cannot carry a line break into a log line, a form value, or an audit record.
/// The value is compared byte for byte and never folded, because a name is
/// operator text that identifies one principal and a case variant of it
/// identifies nothing. The type is distinct from [`crate::PrincipalId`], so a
/// submitted name cannot stand where a resolved identifier belongs.
///
/// ```
/// # use carozo::PrincipalName;
/// assert!(PrincipalName::parse("demo").is_ok());
/// assert!(PrincipalName::parse("two words").is_err());
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrincipalName(String);

impl PrincipalName {
    /// Parses the name that a person typed.
    ///
    /// # Security invariant
    ///
    /// The scan is linear in a bounded value and refuses an empty value, so a
    /// submitted name cannot become an empty key that matches another empty
    /// key. The constructor stores a copy and never the received buffer, so a
    /// longer request body cannot change the value after the check.
    ///
    /// # Error Conditions
    ///
    /// Returns [`PrincipalNameError`] when the value is empty, is longer than
    /// sixty-four bytes, or carries a byte outside the accepted alphabet.
    pub fn parse(value: &str) -> Result<PrincipalName, PrincipalNameError> {
        if value.is_empty() {
            return Err(PrincipalNameError::Empty);
        }
        if value.len() > NAME_MAX_LENGTH {
            return Err(PrincipalNameError::TooLong);
        }
        for byte in value.bytes() {
            if !(0x21..=0x7e).contains(&byte) {
                return Err(PrincipalNameError::ForbiddenCharacter);
            }
        }
        Ok(PrincipalName(value.to_owned()))
    }

    /// Returns the name as a string slice.
    ///
    /// # Security invariant
    ///
    /// The slice is the accepted text, so the key that counts an attempt and
    /// the key that resolves a principal are the same bytes.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PrincipalName {
    /// Writes the name exactly as it was accepted.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for PrincipalName {
    type Err = PrincipalNameError;

    /// Parses a principal name, with the rules of [`PrincipalName::parse`].
    fn from_str(value: &str) -> Result<PrincipalName, PrincipalNameError> {
        PrincipalName::parse(value)
    }
}

/// The reason that a principal name was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the received value, so a
/// rendering layer cannot disclose the submitted name through the error.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum PrincipalNameError {
    /// The value is empty.
    #[error("the principal name is empty")]
    Empty,
    /// The value is longer than sixty-four bytes.
    #[error("the principal name is longer than sixty-four bytes")]
    TooLong,
    /// The value carries a byte outside the accepted alphabet.
    #[error("the principal name carries a character outside the accepted alphabet")]
    ForbiddenCharacter,
}

/// The stored verifier of a principal credential.
///
/// The value holds the verifier exactly as the store keeps it, and the
/// password, the salt, and the parameters stay inside the cryptographic crate
/// that computes and parses them. The type renders no material in its
/// [`fmt::Debug`] form, so a log line or a panic message cannot disclose it.
///
/// # Security invariant
///
/// The type wraps [`Secret`], which implements no [`fmt::Display`] and no
/// serialization and erases its contents on drop, and it implements
/// [`fmt::Debug`] by writing a fixed placeholder. The value is read only
/// through [`CredentialVerifier::expose`], so every read site is one that a
/// reviewer can find. The constructor bounds the length and the alphabet, so a
/// received value cannot grow the stored record without limit.
pub struct CredentialVerifier(Secret<String>);

/// The copy holds its own erased buffer, so a clone is zeroized on drop like
/// the value it came from. A read-only lookup hands out a copy, which keeps the
/// exposed text on the comparison path alone.
impl Clone for CredentialVerifier {
    fn clone(&self) -> CredentialVerifier {
        CredentialVerifier(Secret::new(self.0.expose().clone()))
    }
}

impl CredentialVerifier {
    /// Wraps a stored verifier.
    ///
    /// The check is structural: a bounded length and the printable part of
    /// ASCII. The parameter range, the salt, and the tag belong to the
    /// cryptographic crate that consumes the value, because they are a
    /// property of the algorithm and not of the store.
    ///
    /// # Security invariant
    ///
    /// The value moves into a [`Secret`], so the caller cannot read it again
    /// without calling [`CredentialVerifier::expose`]. The alphabet excludes
    /// every control character and every space, so the verifier cannot carry a
    /// line break into a diagnostic. The value is not parsed into parameters
    /// here, so a malformed verifier fails at the comparison and not at a place
    /// that would silently accept it.
    ///
    /// # Error Conditions
    ///
    /// Returns [`VerifierError`] when the value is empty, is longer than five
    /// hundred and twelve bytes, or carries a byte outside the accepted
    /// alphabet.
    pub fn parse(value: &str) -> Result<CredentialVerifier, VerifierError> {
        if value.is_empty() {
            return Err(VerifierError::Empty);
        }
        if value.len() > VERIFIER_MAX_LENGTH {
            return Err(VerifierError::TooLong);
        }
        for byte in value.bytes() {
            if !(0x21..=0x7e).contains(&byte) {
                return Err(VerifierError::ForbiddenCharacter);
            }
        }
        Ok(CredentialVerifier(Secret::new(value.to_owned())))
    }

    /// Returns the stored verifier.
    ///
    /// # Security invariant
    ///
    /// The slice is the only way to read the value, and the caller must pass it
    /// to the verification that needs it and must not copy it into a buffer
    /// that does not erase itself.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose()
    }
}

impl fmt::Debug for CredentialVerifier {
    /// Writes a placeholder and never the stored verifier.
    ///
    /// # Security invariant
    ///
    /// The written text is constant, so a derived `Debug` on a container cannot
    /// place the verifier in a log line, a trace, or a panic message.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CredentialVerifier(<redacted>)")
    }
}

/// The reason that a credential verifier was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the received value, so a
/// rendering layer cannot disclose the verifier through the error.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum VerifierError {
    /// The value is empty.
    #[error("the credential verifier is empty")]
    Empty,
    /// The value is longer than five hundred and twelve bytes.
    #[error("the credential verifier is longer than five hundred and twelve bytes")]
    TooLong,
    /// The value carries a byte outside the accepted alphabet.
    #[error("the credential verifier carries a character outside the accepted alphabet")]
    ForbiddenCharacter,
}

/// Maximum length of a principal display name, in bytes.
const DISPLAY_NAME_MAX_LENGTH: usize = 128;

/// Maximum length of a principal email address, in bytes (RFC 5321).
const EMAIL_MAX_LENGTH: usize = 254;

/// A validated principal email address paired with its verification state.
///
/// # Security invariant
///
/// Binding the verification flag inside [`EmailClaim`] makes a verified flag
/// without an email address unrepresentable at the type level. Every accepted
/// address passes a bounded linear scan rejecting empty strings, lengths above
/// 254 bytes, non-printable ASCII bytes, and missing or repeated `@`
/// delimiters.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct EmailClaim {
    address: String,
    verified: bool,
}

impl EmailClaim {
    /// Creates a validated [`EmailClaim`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProfileError::InvalidEmail`] when `address` is empty, exceeds
    /// 254 bytes, contains a byte outside visible ASCII, or does not contain a
    /// single `@` separating non-empty local and domain parts.
    pub fn new(address: &str, verified: bool) -> Result<EmailClaim, ProfileError> {
        if address.is_empty() || address.len() > EMAIL_MAX_LENGTH {
            return Err(ProfileError::InvalidEmail);
        }
        if address.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
            return Err(ProfileError::InvalidEmail);
        }
        let Some((local, domain)) = address.split_once('@') else {
            return Err(ProfileError::InvalidEmail);
        };
        if local.is_empty() || domain.is_empty() || domain.contains('@') {
            return Err(ProfileError::InvalidEmail);
        }
        Ok(EmailClaim {
            address: address.to_owned(),
            verified,
        })
    }

    /// Returns the validated email address.
    #[must_use]
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Reports whether this email address is verified.
    #[must_use]
    pub const fn is_verified(&self) -> bool {
        self.verified
    }
}

/// Optional OpenID Connect standard profile claims held on a [`Principal`].
///
/// # Security invariant
///
/// Every string field is validated by a bounded linear scan rejecting ASCII
/// control characters, so claims rendered in JSON responses cannot carry
/// control bytes. Storing `email` as `Option<EmailClaim>` makes
/// `email_verified = true` without an email address unrepresentable. Absent
/// claims stay `None` and are omitted from UserInfo responses per OpenID
/// Connect Core 1.0 section 5.3.2.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq)]
pub struct PrincipalProfile {
    display_name: Option<String>,
    email: Option<EmailClaim>,
}

impl PrincipalProfile {
    /// Creates an empty profile carrying no optional claims.
    #[must_use]
    pub const fn empty() -> PrincipalProfile {
        PrincipalProfile {
            display_name: None,
            email: None,
        }
    }

    /// Creates a validated principal profile from an optional display name and
    /// an already-validated [`EmailClaim`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProfileError::InvalidDisplayName`] when `display_name` is
    /// empty, exceeds 128 bytes, or carries an ASCII control byte.
    pub fn from_parts(
        display_name: Option<&str>,
        email: Option<EmailClaim>,
    ) -> Result<PrincipalProfile, ProfileError> {
        let display_name = parse_display_name(display_name)?;
        Ok(PrincipalProfile {
            display_name,
            email,
        })
    }

    /// Creates a validated principal profile.
    ///
    /// # Security invariant
    ///
    /// Rejects empty or overlong values, control characters, malformed email
    /// shapes, and `email_verified = true` when no `email` is configured.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ProfileError`] when any supplied claim breaks its bound or
    /// syntax rule.
    pub fn new(
        display_name: Option<&str>,
        email: Option<&str>,
        email_verified: bool,
    ) -> Result<PrincipalProfile, ProfileError> {
        let display_name = parse_display_name(display_name)?;
        let email = match email {
            None => {
                if email_verified {
                    return Err(ProfileError::VerifiedWithoutEmail);
                }
                None
            }
            Some(value) => Some(EmailClaim::new(value, email_verified)?),
        };
        Ok(PrincipalProfile {
            display_name,
            email,
        })
    }

    /// Returns the display name (`name` claim), when configured.
    #[must_use]
    pub fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }

    /// Returns the validated [`EmailClaim`], when configured.
    #[must_use]
    pub const fn email_claim(&self) -> Option<&EmailClaim> {
        self.email.as_ref()
    }

    /// Returns the email address (`email` claim), when configured.
    #[must_use]
    pub fn email(&self) -> Option<&str> {
        self.email.as_ref().map(EmailClaim::address)
    }

    /// Reports whether the configured email address is verified.
    #[must_use]
    pub const fn email_verified(&self) -> bool {
        match &self.email {
            Some(claim) => claim.verified,
            None => false,
        }
    }
}

fn parse_display_name(display_name: Option<&str>) -> Result<Option<String>, ProfileError> {
    match display_name {
        None => Ok(None),
        Some(value) => {
            if value.is_empty() || value.len() > DISPLAY_NAME_MAX_LENGTH {
                return Err(ProfileError::InvalidDisplayName);
            }
            if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(ProfileError::InvalidDisplayName);
            }
            Ok(Some(value.to_owned()))
        }
    }
}

/// The reason that a [`PrincipalProfile`] value was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ProfileError {
    /// The display name is empty, overlong, or carries a control byte.
    #[error("the principal display name is empty, overlong, or carries a control character")]
    InvalidDisplayName,
    /// The email address is empty, overlong, or malformed.
    #[error("the principal email address is malformed or overlong")]
    InvalidEmail,
    /// `email_verified` was set without an email address.
    #[error("email_verified cannot be true when email is omitted")]
    VerifiedWithoutEmail,
}

/// The subject that an authorization is about.
///
/// # Security invariant
///
/// The identifier is immutable, so a principal cannot be reassigned to a name
/// that a token or a stored grant still refers to. The type carries no
/// credential, because the credential has a different load path and a different
/// change rate, and a value that held both would read a verifier on a path that
/// needs only an identity.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct Principal {
    id: PrincipalId,
    name: PrincipalName,
    profile: PrincipalProfile,
}

impl Principal {
    /// Creates a principal from its identifier and its name with an empty
    /// profile.
    ///
    /// # Security invariant
    ///
    /// Both arguments are validated domain values, so a principal cannot be
    /// constructed from received text.
    #[must_use]
    pub fn new(id: PrincipalId, name: PrincipalName) -> Principal {
        Principal {
            id,
            name,
            profile: PrincipalProfile::empty(),
        }
    }

    /// Attaches a validated [`PrincipalProfile`] to this principal.
    #[must_use]
    pub fn with_profile(mut self, profile: PrincipalProfile) -> Principal {
        self.profile = profile;
        self
    }

    /// Returns the identifier that a token carries as its subject.
    ///
    /// # Security invariant
    ///
    /// The value is the one that the directory holds, so a token cannot carry a
    /// subject identifier that the directory does not know.
    #[must_use]
    pub fn id(&self) -> &PrincipalId {
        &self.id
    }

    /// Returns the name that a person types at the sign-in form.
    ///
    /// # Security invariant
    ///
    /// The value is the registered name, so a caller that renders it cannot
    /// render the text that a request submitted.
    #[must_use]
    pub fn name(&self) -> &PrincipalName {
        &self.name
    }

    /// Returns the optional OpenID Connect profile claims of this principal.
    #[must_use]
    pub fn profile(&self) -> &PrincipalProfile {
        &self.profile
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn name_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(0x21u8..=0x7e, 1..=NAME_MAX_LENGTH)
            .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    fn short_name_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(0x21u8..=0x7e, 1..=4)
            .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    fn verifier_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(0x21u8..=0x7e, 1..=VERIFIER_MAX_LENGTH)
            .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    #[test]
    fn principal_profile_validates_bounds_and_control_bytes() {
        let profile = PrincipalProfile::new(Some("Demo User"), Some("demo@example.test"), true)
            .expect("valid profile");
        assert_eq!(profile.display_name(), Some("Demo User"));
        assert_eq!(profile.email(), Some("demo@example.test"));
        assert!(profile.email_verified());

        assert_eq!(
            PrincipalProfile::new(Some("bad\nname"), None, false),
            Err(ProfileError::InvalidDisplayName)
        );
        assert_eq!(
            PrincipalProfile::new(None, Some("not-an-email"), false),
            Err(ProfileError::InvalidEmail)
        );
        assert_eq!(
            PrincipalProfile::new(None, None, true),
            Err(ProfileError::VerifiedWithoutEmail)
        );
    }

    proptest! {
        // Every value in the name alphabet parses and returns its own text,
        // and every byte outside the alphabet is refused.
        #[test]
        fn the_name_alphabet_round_trips(value in name_strategy()) {
            let name = PrincipalName::parse(&value).expect("the value is in the alphabet");
            prop_assert_eq!(name.as_str(), value.as_str());
            prop_assert_eq!(name.to_string(), value);
        }

        #[test]
        fn a_name_byte_outside_the_alphabet_is_refused(
            head in short_name_strategy(),
            tail in short_name_strategy(),
            outsider in 0u8..=0xff,
        ) {
            prop_assume!(!(0x21..=0x7e).contains(&outsider));
            let value = format!("{head}{}{tail}", char::from(outsider));
            prop_assert_eq!(
                PrincipalName::parse(&value),
                Err(PrincipalNameError::ForbiddenCharacter)
            );
        }

        // The verifier parses a bounded printable value, and its debug form
        // carries none of it.
        #[test]
        fn the_verifier_renders_no_material(value in verifier_strategy()) {
            let verifier = CredentialVerifier::parse(&value).expect("the value is in the alphabet");
            prop_assert_eq!(verifier.expose(), value.as_str());
            let rendered = format!("{verifier:?}");
            // The exact equality is the property. A `contains` check would
            // fail for a one-byte value that occurs in the placeholder text,
            // and it proves nothing that the equality does not.
            prop_assert_eq!(&rendered, "CredentialVerifier(<redacted>)");
        }

        // The identifier alphabet is the same set that the client identifier
        // accepts, and the bound is exact.
        #[test]
        fn the_identifier_alphabet_round_trips(value in name_strategy()) {
            let parsed = PrincipalId::parse(&value);
            if ClientIdProbe::check(&value) {
                prop_assert!(parsed.is_ok());
            } else {
                prop_assert!(parsed.is_err());
            }
        }
    }

    /// Mirrors the shared alphabet so the test states it independently.
    struct ClientIdProbe;

    impl ClientIdProbe {
        fn check(value: &str) -> bool {
            !value.is_empty()
                && value.len() <= 64
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || byte == b'-'
                        || byte == b'.'
                        || byte == b'_'
                        || byte == b'~'
                })
        }
    }

    #[test]
    fn an_empty_name_and_an_empty_identifier_are_refused() {
        assert_eq!(PrincipalName::parse(""), Err(PrincipalNameError::Empty));
        assert_eq!(PrincipalId::parse(""), Err(PrincipalIdError::Empty));
    }

    #[test]
    fn a_name_carries_no_space_and_no_control_character() {
        for value in ["two words", "tab\there", "line\nbreak", "nul\0"] {
            assert_eq!(
                PrincipalName::parse(value),
                Err(PrincipalNameError::ForbiddenCharacter),
                "{value}"
            );
        }
    }

    #[test]
    fn a_verifier_carries_no_space_and_no_control_character() {
        for value in ["two words", "line\nbreak"] {
            assert_eq!(
                CredentialVerifier::parse(value).unwrap_err(),
                VerifierError::ForbiddenCharacter,
                "{value}"
            );
        }
        assert_eq!(
            CredentialVerifier::parse("").unwrap_err(),
            VerifierError::Empty
        );
        let long = "a".repeat(VERIFIER_MAX_LENGTH + 1);
        assert_eq!(
            CredentialVerifier::parse(&long).unwrap_err(),
            VerifierError::TooLong
        );
    }

    #[test]
    fn the_verifier_is_redacted_and_exposes_only_on_request() {
        let verifier = CredentialVerifier::parse("$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA")
            .expect("a stored verifier");
        assert_eq!(
            verifier.expose(),
            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA"
        );
        assert_eq!(format!("{verifier:?}"), "CredentialVerifier(<redacted>)");
    }

    #[test]
    fn a_principal_holds_its_identifier_and_its_name() {
        let principal = Principal::new(
            PrincipalId::parse("demo").expect("a valid identifier"),
            PrincipalName::parse("demo").expect("a valid name"),
        );
        assert_eq!(principal.id().as_str(), "demo");
        assert_eq!(principal.name().as_str(), "demo");
    }
}
