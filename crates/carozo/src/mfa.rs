//! Multi-factor authentication domain types: authentication strength (`acr`
//! and `amr`), TOTP factors, single-use recovery codes, and pending ceremony
//! challenges.
//!
//! # Security invariant
//!
//! All assurance levels (`Acr`), authentication methods (`AuthMethod`), and
//! verification outcomes are closed enums with zero free-text fields. TOTP
//! shared secrets, 6-digit TOTP codes, and plaintext recovery codes erase
//! themselves on drop and redact their [`core::fmt::Debug`] representation.
//! Recovery codes cross storage boundaries strictly as domain-separated
//! SHA-256 digests ([`RecoveryCodeHash`]).

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

use crate::digest::{DIGEST_LENGTH, decode_canonical_base64url_secret};
use crate::entropy::IDENTIFIER_LENGTH;
use crate::principal::PrincipalId;
use crate::secret::Secret;
use crate::session::ParkedHandle;
use crate::time::Timestamp;

/// Domain separation prefix hashed before canonical recovery code bytes.
const RECOVERY_CODE_DOMAIN: &[u8] = b"carozo-recovery-code\0";

/// Number of single-use recovery codes issued per TOTP enrollment.
pub const RECOVERY_CODE_COUNT: usize = 8;

/// Default RFC 6238 clock-skew tolerance in 30-second steps (`+/- 1` step).
pub(crate) const TOTP_SKEW_STEPS: u64 = 1;

/// Number of canonical characters in one recovery code (16 x 5 bits = 80 bits).
const RECOVERY_CODE_CHARS: usize = 16;

/// Unambiguous 32-character alphabet for human-transcribable recovery codes
/// (omits `0`, `1`, `I`, and `O`).
const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// RFC 4648 Base32 alphabet for TOTP `otpauth://` secret display.
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encoded length of a 16-byte [`ChallengeId`] in unpadded base64url.
const CHALLENGE_ID_ENCODED_LENGTH: usize = 22;

/// Authentication Context Class Reference (`acr`) advertised in discovery
/// metadata and emitted on OpenID Connect ID tokens.
///
/// # Security invariant
///
/// Closed two-level assurance enum preventing arbitrary or misspelled `acr`
/// strings from entering sessions, grants, or signed ID tokens.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum Acr {
    /// Single-factor authentication (password only or presence-only passkey).
    #[default]
    Level1,
    /// Password with a second factor or a passkey with user verification.
    Level2,
}

impl Acr {
    /// Canonical URN for level-1 assurance.
    pub const LEVEL_1_URN: &str = "urn:carozo:acr:1";

    /// Canonical URN for level-2 assurance.
    pub const LEVEL_2_URN: &str = "urn:carozo:acr:2";

    /// All supported `acr` values in publication order for discovery metadata.
    pub const SUPPORTED: &[&str] = &[Acr::LEVEL_1_URN, Acr::LEVEL_2_URN];

    /// Parses a canonical `acr` URN.
    #[must_use]
    pub fn parse(value: &str) -> Option<Acr> {
        match value {
            Acr::LEVEL_1_URN => Some(Acr::Level1),
            Acr::LEVEL_2_URN => Some(Acr::Level2),
            _ => None,
        }
    }

    /// Returns the canonical `acr` URN string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Acr::Level1 => Acr::LEVEL_1_URN,
            Acr::Level2 => Acr::LEVEL_2_URN,
        }
    }
}

impl fmt::Display for Acr {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Query and form parameter name for RFC 9470 `acr_values`.
pub const ACR_VALUES_FIELD: &str = "acr_values";

/// Maximum accepted byte length of an `acr_values` parameter.
pub const MAX_ACR_VALUES_BYTES: usize = 512;

/// Maximum number of space-separated tokens permitted in `acr_values`.
pub const MAX_ACR_VALUES_COUNT: usize = 8;

/// Parsed RFC 9470 and OpenID Connect `acr_values` preference list.
///
/// # Security invariant
///
/// Enforces a linear byte scan bounded to at most 8 visible-ASCII tokens and
/// 512 total bytes. Empty, overlong, or control-character-bearing inputs fail
/// closed before step-up evaluation runs.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct AcrValues {
    values: Vec<String>,
}

impl AcrValues {
    /// Parses a space-delimited `acr_values` preference list.
    ///
    /// # Security invariant
    ///
    /// Rejects empty values, leading, trailing, or repeated spaces, more than
    /// 8 tokens, values longer than 512 bytes, and bytes outside visible ASCII
    /// (`0x21..=0x7E`) in a single linear scan.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AcrValuesError`] when any length, count, or alphabet rule
    /// fails.
    pub fn parse(value: &str) -> Result<AcrValues, AcrValuesError> {
        if value.is_empty() {
            return Err(AcrValuesError::Empty);
        }
        if value.len() > MAX_ACR_VALUES_BYTES {
            return Err(AcrValuesError::TooLong);
        }
        let mut values = Vec::new();
        for token in value.split(' ') {
            if token.is_empty() {
                return Err(AcrValuesError::EmptyToken);
            }
            if values.len() == MAX_ACR_VALUES_COUNT {
                return Err(AcrValuesError::TooManyValues);
            }
            if token.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
                return Err(AcrValuesError::ForbiddenCharacter);
            }
            values.push(token.to_owned());
        }
        Ok(AcrValues { values })
    }

    /// Returns the requested `acr` tokens in client preference order.
    #[must_use]
    pub fn values(&self) -> &[String] {
        &self.values
    }

    /// Selects the first supported [`Acr`] in client preference order, or
    /// returns `None` when this server supports none of the requested values.
    ///
    /// # Security invariant
    ///
    /// Matches strictly against [`Acr::parse`], so an unrecognized `acr` URN
    /// never silently downgrades to [`Acr::Level1`].
    #[must_use]
    pub fn resolve_supported(&self) -> Option<Acr> {
        self.values.iter().find_map(|raw| Acr::parse(raw))
    }
}

/// Reason that an `acr_values` parameter was refused.
///
/// # Security invariant
///
/// Carries zero input bytes so error messages never echo untrusted strings.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum AcrValuesError {
    /// The parameter is empty.
    #[error("the acr_values parameter is empty")]
    Empty,
    /// The parameter exceeds [`MAX_ACR_VALUES_BYTES`].
    #[error("the acr_values parameter exceeds 512 bytes")]
    TooLong,
    /// The parameter contains a leading, trailing, or repeated space.
    #[error("the acr_values parameter contains an empty token")]
    EmptyToken,
    /// The parameter contains more than [`MAX_ACR_VALUES_COUNT`] values.
    #[error("the acr_values parameter contains more than 8 values")]
    TooManyValues,
    /// The parameter contains a byte outside visible ASCII.
    #[error("the acr_values parameter contains a forbidden character")]
    ForbiddenCharacter,
}

/// One registered Authentication Method Reference (`amr`) value.
///
/// # Security invariant
///
/// Closed enum covering only authentication methods implemented by this server.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthMethod {
    /// Password authentication (`pwd`).
    Pwd,
    /// Time-based one-time password (`otp`).
    Otp,
    /// Proof of key possession (`pop`). OpenID Connect EAP ACR Values 1.0,
    /// section 3, leaves the key protection mechanism unspecified.
    Pop,
    /// User presence test (`user`) under RFC 8176, section 2.
    User,
    /// Multiple-factor authentication (`mfa`).
    Mfa,
}

impl AuthMethod {
    /// Parses one supported `amr` token.
    #[must_use]
    pub fn parse(value: &str) -> Option<AuthMethod> {
        match value {
            "pwd" => Some(AuthMethod::Pwd),
            "otp" => Some(AuthMethod::Otp),
            "pop" => Some(AuthMethod::Pop),
            "user" => Some(AuthMethod::User),
            "mfa" => Some(AuthMethod::Mfa),
            _ => None,
        }
    }

    /// Returns the registered token string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            AuthMethod::Pwd => "pwd",
            AuthMethod::Otp => "otp",
            AuthMethod::Pop => "pop",
            AuthMethod::User => "user",
            AuthMethod::Mfa => "mfa",
        }
    }

    const fn bit(self) -> u8 {
        match self {
            AuthMethod::Pwd => 1 << 0,
            AuthMethod::Otp => 1 << 1,
            AuthMethod::Pop => 1 << 2,
            AuthMethod::User => 1 << 3,
            AuthMethod::Mfa => 1 << 4,
        }
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Ordered list of every [`AuthMethod`] variant for canonical iteration.
const ALL_AUTH_METHODS: [AuthMethod; 5] = [
    AuthMethod::Pwd,
    AuthMethod::Otp,
    AuthMethod::Pop,
    AuthMethod::User,
    AuthMethod::Mfa,
];

/// Non-empty, deduplicated, canonically ordered set of registered `amr` values.
///
/// # Security invariant
///
/// Guaranteed non-empty and free of duplicate or unrecognized method names, so
/// an empty `amr` array is unrepresentable in sessions, grants, and ID tokens.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct Amr(u8);

impl Amr {
    /// Builds a validated `Amr` set, sorting and deduplicating entries.
    ///
    /// Returns `None` when `methods` is empty.
    #[must_use]
    pub fn new(methods: &[AuthMethod]) -> Option<Amr> {
        let mut bits = 0_u8;
        for &method in methods {
            bits |= method.bit();
        }
        (bits != 0).then_some(Amr(bits))
    }

    /// Parses one method set from a token or a stored authentication context.
    /// Rejects empty, unknown, and repeated methods before matching the level.
    #[must_use]
    pub fn parse_slice(values: &[&str]) -> Option<Amr> {
        if values.is_empty() || values.len() > ALL_AUTH_METHODS.len() {
            return None;
        }
        let mut bits = 0_u8;
        for value in values {
            let bit = AuthMethod::parse(value)?.bit();
            if bits & bit != 0 {
                return None;
            }
            bits |= bit;
        }
        Some(Amr(bits))
    }

    /// Returns the canonical method list.
    #[must_use]
    pub fn methods(self) -> Vec<AuthMethod> {
        ALL_AUTH_METHODS
            .into_iter()
            .filter(|m| self.contains(*m))
            .collect()
    }

    /// Returns the registered name of each method in canonical order.
    #[must_use]
    pub fn as_strs(self) -> Vec<&'static str> {
        ALL_AUTH_METHODS
            .into_iter()
            .filter(|m| self.contains(*m))
            .map(AuthMethod::as_str)
            .collect()
    }

    /// Reports whether `method` is present in this `amr` set.
    #[must_use]
    pub const fn contains(self, method: AuthMethod) -> bool {
        (self.0 & method.bit()) != 0
    }
}

/// Combined authentication assurance (`acr`) and method set (`amr`) established
/// when a principal authenticates.
///
/// # Security invariant
///
/// Closed five-variant enum so impossible `acr`/`amr` pairings (such as
/// level-2 assurance paired with password-only `amr`) are unrepresentable in
/// sessions, grants, and signed ID tokens.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub enum AuthStrength {
    /// Single-factor password authentication (`urn:carozo:acr:1`, `["pwd"]`).
    #[default]
    PasswordOnly,
    /// Password plus RFC 6238 TOTP (`urn:carozo:acr:2`, `["pwd", "otp", "mfa"]`).
    PasswordAndTotp,
    /// Password plus single-use recovery code (`urn:carozo:acr:2`, `["pwd", "mfa"]`).
    PasswordAndRecoveryCode,
    /// Passkey with user presence only (`urn:carozo:acr:1`, `["pop", "user"]`).
    PasskeyPresenceOnly,
    /// Passkey with user verification (`urn:carozo:acr:2`, `["pop", "user", "mfa"]`).
    PasskeyUserVerified,
}

impl AuthStrength {
    const AMR_PASSWORD_ONLY: u8 = AuthMethod::Pwd.bit();
    const AMR_PASSWORD_AND_TOTP: u8 =
        AuthMethod::Pwd.bit() | AuthMethod::Otp.bit() | AuthMethod::Mfa.bit();
    const AMR_PASSWORD_AND_RECOVERY: u8 = AuthMethod::Pwd.bit() | AuthMethod::Mfa.bit();
    const AMR_PASSKEY_PRESENCE: u8 = AuthMethod::Pop.bit() | AuthMethod::User.bit();
    const AMR_PASSKEY_USER_VERIFIED: u8 = Self::AMR_PASSKEY_PRESENCE | AuthMethod::Mfa.bit();

    /// Reconstructs an [`AuthStrength`] from persisted `acr` and `amr` parts
    /// when they match one of the five closed authentication combinations.
    ///
    /// # Security invariant
    ///
    /// Rejects any contradictory `acr`/`amr` pair by returning `None`, so
    /// corrupted or tampered storage rows cannot forge level-2 assurance from
    /// single-factor methods.
    #[must_use]
    pub const fn try_from_parts(acr: Acr, amr: Amr) -> Option<AuthStrength> {
        match (acr, amr.0) {
            (Acr::Level1, Self::AMR_PASSWORD_ONLY) => Some(AuthStrength::PasswordOnly),
            (Acr::Level2, Self::AMR_PASSWORD_AND_TOTP) => Some(AuthStrength::PasswordAndTotp),
            (Acr::Level2, Self::AMR_PASSWORD_AND_RECOVERY) => {
                Some(AuthStrength::PasswordAndRecoveryCode)
            }
            (Acr::Level1, Self::AMR_PASSKEY_PRESENCE) => Some(AuthStrength::PasskeyPresenceOnly),
            (Acr::Level2, Self::AMR_PASSKEY_USER_VERIFIED) => {
                Some(AuthStrength::PasskeyUserVerified)
            }
            _ => None,
        }
    }

    /// Single-factor password authentication (`urn:carozo:acr:1`, `["pwd"]`).
    #[must_use]
    pub const fn password_only() -> AuthStrength {
        AuthStrength::PasswordOnly
    }

    /// Password plus RFC 6238 TOTP (`urn:carozo:acr:2`, `["pwd", "otp", "mfa"]`).
    #[must_use]
    pub const fn password_and_totp() -> AuthStrength {
        AuthStrength::PasswordAndTotp
    }

    /// Password plus single-use recovery code (`urn:carozo:acr:2`, `["pwd", "mfa"]`).
    #[must_use]
    pub const fn password_and_recovery_code() -> AuthStrength {
        AuthStrength::PasswordAndRecoveryCode
    }

    /// Returns level 2 for a signed passkey assertion with user presence and verification.
    #[must_use]
    pub const fn passkey_user_verified() -> AuthStrength {
        AuthStrength::PasskeyUserVerified
    }

    /// Returns level 1 for a signed passkey assertion with user presence only.
    #[must_use]
    pub const fn passkey_presence_only() -> AuthStrength {
        AuthStrength::PasskeyPresenceOnly
    }

    /// Returns the authentication context class reference (`acr`).
    #[must_use]
    pub const fn acr(self) -> Acr {
        match self {
            AuthStrength::PasswordOnly | AuthStrength::PasskeyPresenceOnly => Acr::Level1,
            AuthStrength::PasswordAndTotp
            | AuthStrength::PasswordAndRecoveryCode
            | AuthStrength::PasskeyUserVerified => Acr::Level2,
        }
    }

    /// Returns the authentication method references (`amr`).
    #[must_use]
    pub const fn amr(self) -> Amr {
        Amr(match self {
            AuthStrength::PasswordOnly => Self::AMR_PASSWORD_ONLY,
            AuthStrength::PasswordAndTotp => Self::AMR_PASSWORD_AND_TOTP,
            AuthStrength::PasswordAndRecoveryCode => Self::AMR_PASSWORD_AND_RECOVERY,
            AuthStrength::PasskeyPresenceOnly => Self::AMR_PASSKEY_PRESENCE,
            AuthStrength::PasskeyUserVerified => Self::AMR_PASSKEY_USER_VERIFIED,
        })
    }
}

/// Hash algorithm bound to an enrolled RFC 6238 TOTP factor.
///
/// # Security invariant
///
/// Closed enum matching `carozo-crypto` without exposing cryptographic crate types
/// in core port traits.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub enum TotpHash {
    /// HMAC-SHA1 (RFC 6238 default for authenticator compatibility).
    #[default]
    Sha1,
    /// HMAC-SHA256 (RFC 6238).
    Sha256,
}

impl TotpHash {
    /// Parses a stored or configured TOTP hash algorithm label.
    #[must_use]
    pub fn parse(value: &str) -> Option<TotpHash> {
        if value.eq_ignore_ascii_case("SHA1") {
            Some(TotpHash::Sha1)
        } else if value.eq_ignore_ascii_case("SHA256") {
            Some(TotpHash::Sha256)
        } else {
            None
        }
    }

    /// Returns the canonical uppercase label (`"SHA1"` or `"SHA256"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            TotpHash::Sha1 => "SHA1",
            TotpHash::Sha256 => "SHA256",
        }
    }

    /// Returns the recommended fresh secret length in bytes for this hash.
    #[must_use]
    pub const fn secret_length(self) -> usize {
        match self {
            TotpHash::Sha1 => 20,
            TotpHash::Sha256 => 32,
        }
    }

    /// Maps to the `carozo-crypto` TOTP algorithm enum.
    pub(crate) const fn to_crypto(self) -> carozo_crypto::TotpAlgorithm {
        match self {
            TotpHash::Sha1 => carozo_crypto::TotpAlgorithm::Sha1,
            TotpHash::Sha256 => carozo_crypto::TotpAlgorithm::Sha256,
        }
    }
}

/// Shared HMAC key material for one enrolled RFC 6238 TOTP factor.
///
/// # Security invariant
///
/// Length is strictly bounded to `20..=64` bytes, raw bytes live inside a
/// zeroizing [`Secret`], [`fmt::Debug`] writes a constant placeholder, and no
/// [`fmt::Display`] or `Serialize` implementation exists.
pub struct TotpSecret(Secret<Vec<u8>>);

impl Clone for TotpSecret {
    fn clone(&self) -> TotpSecret {
        TotpSecret(Secret::new(self.0.expose().clone()))
    }
}

impl PartialEq for TotpSecret {
    fn eq(&self, other: &Self) -> bool {
        use subtle::ConstantTimeEq as _;
        self.0.expose().ct_eq(other.0.expose()).into()
    }
}

impl Eq for TotpSecret {}

impl TotpSecret {
    /// Wraps raw shared secret bytes within the accepted length range.
    ///
    /// Returns `None` when `bytes.len()` lies outside `20..=64`.
    #[must_use]
    pub fn from_bytes(bytes: Vec<u8>) -> Option<TotpSecret> {
        if !(carozo_crypto::TOTP_MIN_SECRET_BYTES..=carozo_crypto::TOTP_MAX_SECRET_BYTES)
            .contains(&bytes.len())
        {
            return None;
        }
        Some(TotpSecret(Secret::new(bytes)))
    }

    /// Returns the raw secret bytes for verification or durable storage.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.0.expose().as_slice()
    }

    /// Encodes the secret in unpadded uppercase RFC 4648 Base32 inside a
    /// zeroizing buffer for one-time enrollment display (`otpauth://totp/...`).
    ///
    /// # Security invariant
    ///
    /// Wraps the Base32 string in [`Zeroizing`] so the encoded shared secret
    /// erases itself from memory on drop.
    #[must_use]
    pub fn encode_base32(&self) -> Zeroizing<String> {
        encode_base32_no_pad(self.0.expose())
    }
}

impl fmt::Debug for TotpSecret {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TotpSecret(<redacted>)")
    }
}

/// Enrolled RFC 6238 TOTP factor belonging to one principal.
///
/// # Security invariant
///
/// Carries the hash algorithm, zeroizing shared secret, creation timestamp,
/// and optional monotonic `last_used_step` to prevent same-window replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TotpFactor {
    algorithm: TotpHash,
    secret: TotpSecret,
    last_used_step: Option<i64>,
    created_at: Timestamp,
}

impl TotpFactor {
    /// Creates an enrolled TOTP factor.
    #[must_use]
    pub const fn new(
        algorithm: TotpHash,
        secret: TotpSecret,
        last_used_step: Option<i64>,
        created_at: Timestamp,
    ) -> TotpFactor {
        TotpFactor {
            algorithm,
            secret,
            last_used_step,
            created_at,
        }
    }

    /// Returns the TOTP HMAC algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> TotpHash {
        self.algorithm
    }

    /// Returns the zeroizing shared secret.
    #[must_use]
    pub const fn secret(&self) -> &TotpSecret {
        &self.secret
    }

    /// Returns the highest already-consumed 30-second time step, when any.
    #[must_use]
    pub const fn last_used_step(&self) -> Option<i64> {
        self.last_used_step
    }

    /// Returns the enrollment timestamp.
    #[must_use]
    pub const fn created_at(&self) -> Timestamp {
        self.created_at
    }
}

/// A parsed 6-digit RFC 6238 TOTP submission.
///
/// # Security invariant
///
/// Guaranteed to hold exactly 6 ASCII decimal digits, erases itself on drop,
/// and writes a constant redacted placeholder in [`fmt::Debug`].
#[derive(Clone, PartialEq, Eq)]
pub struct TotpCode([u8; 6]);

impl TotpCode {
    /// Parses a 6-digit TOTP string (ignoring optional leading/trailing ASCII
    /// spaces and rejecting any non-digit byte or wrong length).
    #[must_use]
    pub fn parse(raw: &str) -> Option<TotpCode> {
        let trimmed = raw.trim();
        let bytes = trimmed.as_bytes();
        if bytes.len() != 6 || !bytes.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let mut digits = [0_u8; 6];
        digits.copy_from_slice(bytes);
        Some(TotpCode(digits))
    }

    /// Returns the 6 ASCII decimal digit bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }
}

impl fmt::Debug for TotpCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TotpCode(<redacted>)")
    }
}

impl Drop for TotpCode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// One single-use account recovery code (80 bits of entropy).
///
/// # Security invariant
///
/// Formatted canonically as `XXXX-XXXX-XXXX-XXXX` from an unambiguous 32-symbol
/// alphabet, erases itself on drop, redacts [`fmt::Debug`], and crosses storage
/// boundaries strictly as [`RecoveryCodeHash`].
#[derive(Clone, PartialEq, Eq)]
pub struct RecoveryCode([u8; RECOVERY_CODE_CHARS]);

impl RecoveryCode {
    /// Mints a recovery code from 16 random bytes inside this crate.
    pub(crate) fn from_random_bytes(bytes: &[u8; IDENTIFIER_LENGTH]) -> RecoveryCode {
        let mut chars = [0_u8; RECOVERY_CODE_CHARS];
        for (dst, &byte) in chars.iter_mut().zip(bytes.iter()) {
            *dst = RECOVERY_ALPHABET[usize::from(byte & 0x1f)];
        }
        RecoveryCode(chars)
    }

    /// Parses a user-submitted recovery code (case-insensitive, allowing
    /// hyphens or spaces between groups).
    #[must_use]
    pub fn parse(raw: &str) -> Option<RecoveryCode> {
        if raw.len() > 32 {
            return None;
        }
        let mut chars = [0_u8; RECOVERY_CODE_CHARS];
        let mut count = 0usize;
        for byte in raw.bytes() {
            if byte == b'-' || byte == b' ' {
                continue;
            }
            if count >= RECOVERY_CODE_CHARS {
                return None;
            }
            let upper = byte.to_ascii_uppercase();
            if !RECOVERY_ALPHABET.contains(&upper) {
                return None;
            }
            chars[count] = upper;
            count += 1;
        }
        if count != RECOVERY_CODE_CHARS {
            return None;
        }
        Some(RecoveryCode(chars))
    }

    /// Formats the recovery code for one-time enrollment display
    /// (`XXXX-XXXX-XXXX-XXXX`) inside a zeroizing buffer.
    ///
    /// # Security invariant
    ///
    /// Wraps the display string in [`Zeroizing`] so the plaintext recovery
    /// code erases itself from memory on drop.
    #[must_use]
    pub fn format_display(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(19));
        for (idx, &ch) in self.0.iter().enumerate() {
            if idx > 0 && idx % 4 == 0 {
                out.push('-');
            }
            out.push(char::from(ch));
        }
        out
    }

    /// Returns the canonical 16-byte uppercase symbol array.
    pub(crate) const fn canonical_bytes(&self) -> &[u8; RECOVERY_CODE_CHARS] {
        &self.0
    }
}

impl fmt::Debug for RecoveryCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RecoveryCode(<redacted>)")
    }
}

impl Drop for RecoveryCode {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Domain-separated SHA-256 digest of a single-use [`RecoveryCode`].
///
/// # Security invariant
///
/// Stores only a one-way digest so reading persistent storage never discloses
/// usable recovery codes.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct RecoveryCodeHash([u8; DIGEST_LENGTH]);

impl RecoveryCodeHash {
    /// Reconstructs a recovery-code digest from fixed-length stored bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; DIGEST_LENGTH]) -> RecoveryCodeHash {
        RecoveryCodeHash(bytes)
    }

    /// Computes the domain-separated SHA-256 digest of `code`.
    #[must_use]
    pub fn from_code(code: &RecoveryCode) -> RecoveryCodeHash {
        RecoveryCodeHash(carozo_crypto::sha256_chunks(&[
            RECOVERY_CODE_DOMAIN,
            code.canonical_bytes(),
        ]))
    }

    /// Returns the 32-byte digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; DIGEST_LENGTH] {
        &self.0
    }
}

/// Single-use identifier keying a pending MFA or passkey ceremony challenge in
/// [`crate::ChallengeStore`].
///
/// # Security invariant
///
/// Distinct newtype from [`ParkedHandle`] and [`crate::SessionId`] so an
/// authorization handle or session cookie cannot stand where a ceremony
/// challenge identifier belongs. Erases itself on drop.
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct ChallengeId([u8; IDENTIFIER_LENGTH]);

impl ChallengeId {
    /// Wraps minted entropy bytes inside this crate.
    pub(crate) const fn new(bytes: [u8; IDENTIFIER_LENGTH]) -> ChallengeId {
        ChallengeId(bytes)
    }

    /// Reconstructs a challenge identifier from stored bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; IDENTIFIER_LENGTH]) -> ChallengeId {
        ChallengeId(bytes)
    }

    /// Parses a canonical 22-character unpadded base64url challenge identifier.
    #[must_use]
    pub fn parse(value: &str) -> Option<ChallengeId> {
        let bytes = decode_canonical_base64url_secret::<
            IDENTIFIER_LENGTH,
            CHALLENGE_ID_ENCODED_LENGTH,
        >(value)?;
        Some(ChallengeId(*bytes))
    }

    /// Returns the 16-byte identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; IDENTIFIER_LENGTH] {
        &self.0
    }

    /// Encodes the identifier as canonical unpadded base64url.
    #[must_use]
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl fmt::Debug for ChallengeId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChallengeId(<redacted>)")
    }
}

impl Drop for ChallengeId {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// A 256-bit cryptographic challenge value issued for a WebAuthn ceremony.
///
/// # Security invariant
///
/// Fixed at 32 bytes (256 bits) to satisfy W3C WebAuthn minimum challenge
/// entropy, zeroized on drop, and redacted in [`fmt::Debug`].
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct WebAuthnChallenge([u8; 32]);

impl WebAuthnChallenge {
    /// Wraps minted 32-byte challenge entropy inside this crate.
    pub(crate) const fn new(bytes: [u8; 32]) -> WebAuthnChallenge {
        WebAuthnChallenge(bytes)
    }

    /// Reconstructs a challenge from 32 stored bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> WebAuthnChallenge {
        WebAuthnChallenge(bytes)
    }

    /// Returns the 32 raw challenge bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Encodes the challenge as canonical unpadded base64url.
    #[must_use]
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl fmt::Debug for WebAuthnChallenge {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("WebAuthnChallenge(<redacted>)")
    }
}

impl Drop for WebAuthnChallenge {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// One short-lived, single-use interactive challenge stored by
/// [`crate::ChallengeStore`].
///
/// # Security invariant
///
/// Every variant binds the challenge strictly to its intended ceremony and
/// subject or parked authorization request, preventing cross-ceremony replay.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PendingChallenge {
    /// Pending RFC 6238 TOTP enrollment awaiting proof of one live 6-digit code.
    TotpEnrollment {
        /// Principal enrolling the TOTP factor.
        principal: PrincipalId,
        /// Hash algorithm chosen for the factor.
        algorithm: TotpHash,
        /// Newly minted zeroizing shared secret.
        secret: TotpSecret,
    },
    /// Pending WebAuthn passkey registration bound to one authenticated principal.
    WebAuthnRegistration {
        /// Principal enrolling the passkey.
        principal: PrincipalId,
        /// Single-use 256-bit WebAuthn challenge.
        challenge: WebAuthnChallenge,
    },
    /// Pending WebAuthn passkey authentication bound to one parked request.
    WebAuthnAuthentication {
        /// Parked authorization handle awaiting sign-in.
        parked_handle: ParkedHandle,
        /// Single-use 256-bit WebAuthn challenge.
        challenge: WebAuthnChallenge,
    },
}

/// Closed outcome of storing a TOTP factor and its hashed recovery codes.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum TotpStoreOutcome {
    /// The TOTP factor and recovery code hashes committed atomically.
    Stored,
    /// No principal exists with the requested identifier.
    PrincipalUnknown,
}

/// Closed outcome of atomically advancing a principal's TOTP monotonic time step.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum TotpStepOutcome {
    /// The submitted step exceeded the previous `last_used_step` and committed.
    Accepted,
    /// A code at or after this step was already consumed (same-window replay).
    Replayed,
    /// No TOTP factor is enrolled for this principal.
    Unknown,
}

/// Non-secret summary of an enrolled RFC 6238 TOTP factor.
///
/// # Security invariant
///
/// Pairs the enrolled hash algorithm with the remaining recovery code count so
/// an enrolled TOTP factor without a hash algorithm is unrepresentable and
/// administrative listing paths never load plaintext [`TotpSecret`] material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotpFactorSummary {
    /// Hash algorithm of the enrolled TOTP factor.
    pub algorithm: TotpHash,
    /// Number of unused single-use recovery codes remaining.
    pub recovery_codes_remaining: u32,
}

/// Closed outcome of atomically consuming one single-use recovery code hash.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum RecoveryCodeOutcome {
    /// The recovery code existed and was atomically removed.
    Consumed,
    /// No active recovery code matched the submitted digest.
    Unknown,
}

/// Encodes arbitrary bytes into unpadded uppercase RFC 4648 Base32 inside a
/// zeroizing buffer.
fn encode_base32_no_pad(input: &[u8]) -> Zeroizing<String> {
    let mut output = Zeroizing::new(String::with_capacity((input.len() * 8).div_ceil(5)));
    let mut buffer: u32 = 0;
    let mut bits: u32 = 0;
    for &byte in input {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1f) as usize;
            output.push(char::from(BASE32_ALPHABET[idx]));
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1f) as usize;
        output.push(char::from(BASE32_ALPHABET[idx]));
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc_4648_vectors() {
        assert_eq!(encode_base32_no_pad(b"").as_str(), "");
        assert_eq!(encode_base32_no_pad(b"f").as_str(), "MY");
        assert_eq!(encode_base32_no_pad(b"fo").as_str(), "MZXQ");
        assert_eq!(encode_base32_no_pad(b"foo").as_str(), "MZXW6");
        assert_eq!(encode_base32_no_pad(b"foob").as_str(), "MZXW6YQ");
        assert_eq!(encode_base32_no_pad(b"fooba").as_str(), "MZXW6YTB");
        assert_eq!(encode_base32_no_pad(b"foobar").as_str(), "MZXW6YTBOI");
        assert_eq!(
            encode_base32_no_pad(b"12345678901234567890").as_str(),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
    }

    #[test]
    fn recovery_code_round_trips_case_and_dash_insensitively_and_redacts_debug() {
        let code = RecoveryCode::from_random_bytes(&[
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        ]);
        let display = code.format_display();
        assert_eq!(display.len(), 19);
        assert_eq!(format!("{code:?}"), "RecoveryCode(<redacted>)");
        let reparsed = RecoveryCode::parse(&display.to_ascii_lowercase()).expect("parses");
        assert_eq!(reparsed, code);
        assert_eq!(
            RecoveryCodeHash::from_code(&reparsed),
            RecoveryCodeHash::from_code(&code)
        );
        assert!(RecoveryCode::parse("0000-0000-0000-0000").is_none());
        assert!(RecoveryCode::parse("ABCD-EFGH").is_none());
    }

    #[test]
    fn acr_and_amr_require_known_distinct_methods() {
        assert_eq!(Acr::parse("urn:carozo:acr:1"), Some(Acr::Level1));
        assert_eq!(Acr::parse("urn:carozo:acr:2"), Some(Acr::Level2));
        assert_eq!(Acr::parse("urn:carozo:acr:3"), None);

        let amr = Amr::parse_slice(&["mfa", "pwd", "otp"]).expect("valid amr");
        assert!(Amr::parse_slice(&["mfa", "pwd", "otp", "pwd"]).is_none());
        assert_eq!(amr.as_strs(), vec!["pwd", "otp", "mfa"]);
        assert!(Amr::parse_slice(&[]).is_none());
        assert!(Amr::parse_slice(&["unknown"]).is_none());
        assert!(Amr::parse_slice(&["hwk", "user", "mfa"]).is_none());
        assert!(Amr::parse_slice(&["swk", "user"]).is_none());
    }

    #[test]
    fn auth_strength_requires_the_exact_assurance_and_method_pair() {
        for (strength, acr, methods) in [
            (AuthStrength::PasswordOnly, Acr::Level1, &["pwd"][..]),
            (
                AuthStrength::PasswordAndTotp,
                Acr::Level2,
                &["pwd", "otp", "mfa"],
            ),
            (
                AuthStrength::PasswordAndRecoveryCode,
                Acr::Level2,
                &["pwd", "mfa"],
            ),
            (
                AuthStrength::PasskeyPresenceOnly,
                Acr::Level1,
                &["pop", "user"],
            ),
            (
                AuthStrength::PasskeyUserVerified,
                Acr::Level2,
                &["pop", "user", "mfa"],
            ),
        ] {
            assert_eq!(strength.acr(), acr);
            assert_eq!(strength.amr().as_strs(), methods);
            let amr = Amr::parse_slice(methods).expect("stored method set");
            assert_eq!(AuthStrength::try_from_parts(acr, amr), Some(strength));
            let other = if acr == Acr::Level1 {
                Acr::Level2
            } else {
                Acr::Level1
            };
            assert_eq!(AuthStrength::try_from_parts(other, amr), None);
        }

        for methods in [&["pop"][..], &["pop", "mfa"], &["user"], &["user", "mfa"]] {
            let incomplete = Amr::parse_slice(methods).expect("known methods");
            assert_eq!(AuthStrength::try_from_parts(Acr::Level1, incomplete), None);
            assert_eq!(AuthStrength::try_from_parts(Acr::Level2, incomplete), None);
        }
    }
}
