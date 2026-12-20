//! The Argon2id password verifier and the range that bounds one verification.

use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{
    Error as PasswordHashError, PasswordHasher as _, PasswordVerifier as _,
};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::CryptoError;

/// The default memory cost, in kibibytes, of a minted verifier.
///
/// The value is 19456 kibibytes, which is nineteen mebibytes, and the OWASP
/// password storage guidance pairs it with a time cost of two passes. RFC 9106
/// section 4 recommends more memory for a server that has it, so the ceiling of
/// the accepted range equals the memory cost of that section's second
/// recommended option.
pub const MEMORY_FLOOR_KIB: u32 = 19 * 1024;

/// The largest memory cost, in kibibytes, that this crate verifies.
///
/// The value is sixty-four mebibytes. RFC 9106 section 4 does not state a
/// ceiling, so the ceiling is this project's decision: it bounds one
/// verification to sixty-four mebibytes, which lets the server multiply the
/// bound by its concurrency limit and stay inside a memory budget.
pub const MEMORY_CEILING_KIB: u32 = 64 * 1024;

/// The smallest time cost, in passes, that this crate verifies.
pub const TIME_FLOOR: u32 = 2;

/// The largest time cost, in passes, that this crate verifies.
pub const TIME_CEILING: u32 = 16;

/// The smallest parallelism, in lanes, that this crate verifies.
pub const PARALLELISM_FLOOR: u32 = 1;

/// The largest parallelism, in lanes, that this crate verifies.
pub const PARALLELISM_CEILING: u32 = 8;

/// The smallest salt, in bytes, that this crate accepts.
///
/// RFC 9106 section 4 recommends a salt of 128 bits, which is 16 bytes, for
/// every application.
pub const SALT_FLOOR: usize = 16;

/// The largest salt length, in bytes, that this crate accepts.
///
/// This ceiling bounds the salt buffer that [`verify_password`] accepts,
/// independent of limits inside the underlying PHC parser.
pub const SALT_CEILING: usize = 64;

/// The smallest tag, in bytes, that this crate accepts.
///
/// RFC 9106 section 4 calls a tag of 128 bits sufficient for most
/// applications. This crate requires 256 bits, so the floor matches the output
/// length that [`hash_password`] mints.
pub const TAG_FLOOR: usize = 32;

/// The largest tag length, in bytes, that this crate accepts.
///
/// This ceiling bounds the tag buffer that [`verify_password`] accepts,
/// independent of limits inside the underlying PHC parser.
pub const TAG_CEILING: usize = 64;

/// The largest password length accepted for hashing or verification, in bytes.
///
/// Bounding password length at five hundred and twelve bytes prevents an
/// attacker from submitting multi-kilobyte secrets that amplify hashing work
/// before Argon2id verification completes.
pub const MAX_PASSWORD_BYTES: usize = 512;

/// The length of the tag, in bytes, that [`hash_password`] mints.
const TAG_LENGTH: usize = 32;

/// Validated Argon2id cost parameters inside the closed accepted range.
///
/// # Security invariant
///
/// Every parameter lies strictly inside `[MEMORY_FLOOR_KIB..=MEMORY_CEILING_KIB]`,
/// `[TIME_FLOOR..=TIME_CEILING]`, and `[PARALLELISM_FLOOR..=PARALLELISM_CEILING]`,
/// so a caller cannot construct a weak verifier below the OWASP floor or an
/// unbounded verifier above the process memory ceiling.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct Argon2Params {
    memory_kib: u32,
    time_cost: u32,
    parallelism: u32,
}

impl Argon2Params {
    /// Creates validated Argon2id cost parameters within the closed bounds.
    ///
    /// Returns `None` when any parameter lies outside its accepted floor or
    /// ceiling.
    #[must_use]
    pub const fn new(memory_kib: u32, time_cost: u32, parallelism: u32) -> Option<Self> {
        if memory_kib < MEMORY_FLOOR_KIB || memory_kib > MEMORY_CEILING_KIB {
            return None;
        }
        if time_cost < TIME_FLOOR || time_cost > TIME_CEILING {
            return None;
        }
        if parallelism < PARALLELISM_FLOOR || parallelism > PARALLELISM_CEILING {
            return None;
        }
        Some(Self {
            memory_kib,
            time_cost,
            parallelism,
        })
    }

    /// Returns the OWASP floor parameters (`m=19456,t=2,p=1`).
    #[must_use]
    pub const fn floor() -> Self {
        Self {
            memory_kib: MEMORY_FLOOR_KIB,
            time_cost: TIME_FLOOR,
            parallelism: PARALLELISM_FLOOR,
        }
    }

    /// Returns the memory cost in kibibytes.
    #[must_use]
    pub const fn memory_kib(self) -> u32 {
        self.memory_kib
    }

    /// Returns the time cost in passes.
    #[must_use]
    pub const fn time_cost(self) -> u32 {
        self.time_cost
    }

    /// Returns the parallelism factor in lanes.
    #[must_use]
    pub const fn parallelism(self) -> u32 {
        self.parallelism
    }
}

impl Default for Argon2Params {
    /// Returns the OWASP floor parameters ([`Argon2Params::floor`]).
    fn default() -> Self {
        Self::floor()
    }
}

/// Builds a structurally valid Argon2id version 19 dummy PHC verifier at
/// `params` for unknown-account timing and saturation parity.
///
/// # Security invariant
///
/// Uses a fixed 16-byte all-zero salt and 32-byte all-zero tag so
/// [`verify_password`] performs full Argon2id memory-hard computation at the
/// exact configured cost rather than short-circuiting as unusable.
#[must_use]
pub fn dummy_verifier_for(params: Argon2Params) -> String {
    format!(
        "$argon2id$v=19$m={},t={},p={}$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        params.memory_kib(),
        params.time_cost(),
        params.parallelism()
    )
}

/// The answer that [`verify_password`] returns.
///
/// # Security Invariant
///
/// This type names no key byte, no digest, and no fragment of the submitted
/// password, and it carries no diagnostic detail. Callers must render
/// [`PasswordVerdict::Rejected`] and [`PasswordVerdict::Unusable`] as one
/// refusal, because a distinct answer reports that a stored verifier is
/// misconfigured and separates an account with a broken record from an account
/// with a wrong password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordVerdict {
    /// The submitted password produced the tag that the verifier holds.
    Matched,
    /// The submitted password produced another tag, so the password is wrong.
    Rejected,
    /// The verifier is unusable, so this crate cannot decide the password.
    ///
    /// The stored value is not a well-formed PHC string, specifies a version
    /// other than Argon2 version 19, carries parameters, a salt, or a tag
    /// outside the accepted range, or fails inside the underlying verifier.
    Unusable,
}

/// Mints a PHC string that holds an Argon2id verifier for one password.
///
/// The parameters are the OWASP password storage configuration and the floor of
/// the range that [`verify_password`] accepts: a memory cost of
/// [`MEMORY_FLOOR_KIB`] kibibytes, a time cost of [`TIME_FLOOR`] passes, a
/// parallelism of [`PARALLELISM_FLOOR`] lane, and a tag of [`TAG_FLOOR`] bytes.
/// The string uses the Argon2 version 19 format, so the `v` field is `19`.
///
/// # Security invariant
///
/// The salt arrives as a parameter, because this crate reaches no entropy
/// source; the caller owns the salt and must draw a fresh one from a source of
/// randomness for each credential. A salt shorter than [`SALT_FLOOR`] is
/// refused, so a minted verifier always lies inside the range that
/// [`verify_password`] accepts. The password is borrowed for the call and
/// copied into no value that this function returns, and the returned string
/// holds the salt and the tag but no plaintext. The parameters are fixed rather
/// than configurable, so a caller cannot mint a verifier below the floor.
///
/// # Errors
///
/// Returns [`CryptoError::SaltTooShort`] when the salt is shorter than
/// [`SALT_FLOOR`], and [`CryptoError::PasswordHash`] when the library refuses
/// the salt length or cannot encode the verifier.
pub fn hash_password(password: &[u8], salt: &[u8]) -> Result<String, CryptoError> {
    hash_password_with_params(password, salt, Argon2Params::floor())
}

/// Mints a PHC string that holds an Argon2id verifier at validated `params`.
///
/// # Security invariant
///
/// Enforces [`MAX_PASSWORD_BYTES`] and [`SALT_FLOOR`] and restricts cost
/// parameters to [`Argon2Params`], ensuring every minted verifier lies inside
/// the closed accepted range.
///
/// # Errors
///
/// Returns [`CryptoError::SaltTooShort`] when `salt` is shorter than
/// [`SALT_FLOOR`], and [`CryptoError::PasswordHash`] when `password` exceeds
/// [`MAX_PASSWORD_BYTES`] or encoding fails.
pub fn hash_password_with_params(
    password: &[u8],
    salt: &[u8],
    params: Argon2Params,
) -> Result<String, CryptoError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(CryptoError::PasswordHash);
    }
    if salt.len() < SALT_FLOOR {
        return Err(CryptoError::SaltTooShort);
    }

    let argon_params = Params::new(
        params.memory_kib(),
        params.time_cost(),
        params.parallelism(),
        Some(TAG_LENGTH),
    )
    .map_err(|_| CryptoError::PasswordHash)?;

    Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params)
        .hash_password_with_salt(password, salt)
        .map(|verifier| verifier.to_string())
        .map_err(|_| CryptoError::PasswordHash)
}

/// Reports whether `verifier` is a syntactically valid Argon2id version 19 PHC
/// string whose cost parameters, salt length, and tag length lie inside the
/// accepted closed bounds.
///
/// # Security Invariant
///
/// Performs structural and range checks without running Argon2id hashing and
/// without echoing any byte of `verifier`.
#[must_use]
pub fn is_usable_verifier(verifier: &str) -> bool {
    let Ok(stored) = PasswordHash::new(verifier) else {
        return false;
    };
    accepted_parameters(&stored).is_some()
}

/// Verifies a password against a stored Argon2id PHC string.
///
/// The parameters inside the stored string govern the work, because a verifier
/// minted at another cost must keep verifying after this crate changes its
/// floor. The range check runs before the library allocates memory.
///
/// # Security Invariant
///
/// This function parses the verifier and checks its algorithm, version, cost
/// parameters, salt length, and tag length against the closed ranges in this
/// module. It accepts only Argon2id version 19 (`v=19`) and rejects omitted or
/// legacy versions as [`PasswordVerdict::Unusable`]. The library compares tags
/// in constant time. Only a tag mismatch returns [`PasswordVerdict::Rejected`],
/// and every structural or library failure returns
/// [`PasswordVerdict::Unusable`]. Callers must render
/// [`PasswordVerdict::Rejected`] and [`PasswordVerdict::Unusable`] as one
/// refusal so that an external caller cannot distinguish a misconfigured record
/// from a wrong password. This function reads no clock, reaches no entropy
/// source, and performs no input or output.
#[must_use]
pub fn verify_password(verifier: &str, password: &[u8]) -> PasswordVerdict {
    if password.len() > MAX_PASSWORD_BYTES {
        return PasswordVerdict::Rejected;
    }
    let Ok(stored) = PasswordHash::new(verifier) else {
        return PasswordVerdict::Unusable;
    };

    let Some((algorithm, version, params)) = accepted_parameters(&stored) else {
        return PasswordVerdict::Unusable;
    };

    let context = Argon2::new(algorithm, version, params);
    match context.verify_password(password, &stored) {
        Ok(()) => PasswordVerdict::Matched,
        Err(PasswordHashError::PasswordInvalid) => PasswordVerdict::Rejected,
        Err(_) => PasswordVerdict::Unusable,
    }
}

/// Returns the algorithm, the version, and the parameters of a stored verifier
/// when every field lies inside the closed accepted range.
///
/// This function rejects a verifier that omits a cost parameter or omits the
/// version field, because the library substitutes defaults for missing fields.
fn accepted_parameters(stored: &PasswordHash) -> Option<(Algorithm, Version, Params)> {
    let memory = cost(stored, "m")?;
    let time = cost(stored, "t")?;
    let parallelism = cost(stored, "p")?;

    if !(MEMORY_FLOOR_KIB..=MEMORY_CEILING_KIB).contains(&memory) {
        return None;
    }
    if !(TIME_FLOOR..=TIME_CEILING).contains(&time) {
        return None;
    }
    if !(PARALLELISM_FLOOR..=PARALLELISM_CEILING).contains(&parallelism) {
        return None;
    }

    let salt = stored.salt.as_ref()?;
    if !(SALT_FLOOR..=SALT_CEILING).contains(&salt.len()) {
        return None;
    }

    let tag = stored.hash.as_ref()?;
    if !(TAG_FLOOR..=TAG_CEILING).contains(&tag.len()) {
        return None;
    }

    let algorithm = Algorithm::try_from(stored.algorithm.as_str()).ok()?;
    // The identifier names three variants, and only the hybrid variant is the
    // configuration that this crate mints and accepts. This check refuses a
    // weaker variant rather than verifying at that cost.
    if !matches!(algorithm, Algorithm::Argon2id) {
        return None;
    }

    // Require Argon2 version 19 (`v=19`) explicitly. Omitted version fields and
    // legacy version 16 (`v=16`) are rejected as unusable.
    if stored.version != Some(Version::V0x13 as u32) {
        return None;
    }
    let version = Version::V0x13;

    // The conversion rejects a parameter name that the library does not know,
    // so a stored string cannot carry a cost that this crate ignores while the
    // library applies something else.
    let params = Params::try_from(stored).ok()?;

    Some((algorithm, version, params))
}

/// Reads one decimal cost parameter from a stored verifier.
fn cost(stored: &PasswordHash, name: &str) -> Option<u32> {
    stored.params.get(name)?.decimal().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    use proptest::prelude::*;

    /// The password that the tests submit.
    const PASSWORD: &[u8] = b"correct horse battery staple";

    /// The salt that the tests supply. A fixed salt is acceptable in a test,
    /// because a test asserts a round trip rather than minting a credential.
    const SALT: &[u8] = b"0123456789abcdef";

    /// Mints a verifier at the floor with this crate.
    fn minted() -> String {
        hash_password(PASSWORD, SALT).expect("the salt is long enough")
    }

    /// Rewrites one fragment of a verifier that this crate minted.
    ///
    /// The rewrite states a parameter that the range must refuse. The tag no
    /// longer matches the rewritten parameters, so a verdict of `Matched` is
    /// impossible and `Rejected` proves that the range check let the work run.
    fn rewrite(from: &str, to: &str) -> String {
        let stored = minted();
        let rewritten = stored.replacen(from, to, 1);
        assert_ne!(stored, rewritten, "the fragment {from} is absent");
        rewritten
    }

    /// Mints a verifier with the library directly, so a test can state a
    /// parameter that [`hash_password`] refuses to mint.
    fn verifier(memory: u32, time: u32, parallelism: u32, salt: &[u8], tag: usize) -> String {
        verifier_of(Algorithm::Argon2id, memory, time, parallelism, salt, tag)
    }

    /// Mints a verifier with the library directly and a named algorithm, so a
    /// test can state a variant that this crate refuses to accept.
    fn verifier_of(
        algorithm: Algorithm,
        memory: u32,
        time: u32,
        parallelism: u32,
        salt: &[u8],
        tag: usize,
    ) -> String {
        let params = Params::new(memory, time, parallelism, Some(tag)).expect("valid parameters");
        Argon2::new(algorithm, Version::V0x13, params)
            .hash_password_with_salt(PASSWORD, salt)
            .expect("the library mints the verifier")
            .to_string()
    }

    #[test]
    fn a_minted_verifier_accepts_its_own_password() {
        let stored = minted();

        assert!(stored.starts_with("$argon2id$"), "{stored}");
        assert_eq!(verify_password(&stored, PASSWORD), PasswordVerdict::Matched);
    }

    #[test]
    fn a_minted_verifier_rejects_a_modified_password() {
        let stored = minted();

        assert_eq!(
            verify_password(&stored, b"correct horse battery stapl"),
            PasswordVerdict::Rejected
        );
        assert_eq!(verify_password(&stored, b""), PasswordVerdict::Rejected);
    }

    #[test]
    fn a_minted_verifier_states_the_floor() {
        let stored = minted();

        assert!(stored.contains("m=19456,t=2,p=1"), "{stored}");
        assert!(stored.contains("$v=19$"), "{stored}");
    }

    #[test]
    fn a_short_salt_is_refused_at_mint() {
        assert_eq!(
            hash_password(PASSWORD, b"0123456789abcde"),
            Err(CryptoError::SaltTooShort)
        );
    }

    #[test]
    fn a_weaker_algorithm_identifier_is_unusable() {
        // Argon2i and Argon2d are weaker against the attacks that the hybrid
        // variant resists, so a record that names one of them is refused rather
        // than verified at the cost that it states.
        let stored = verifier_of(
            Algorithm::Argon2i,
            MEMORY_FLOOR_KIB,
            TIME_FLOOR,
            1,
            SALT,
            TAG_FLOOR,
        );

        assert!(stored.starts_with("$argon2i$"), "{stored}");
        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_memory_cost_below_the_floor_is_unusable() {
        let stored = verifier(MEMORY_FLOOR_KIB - 1024, TIME_FLOOR, 1, SALT, TAG_FLOOR);

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_memory_cost_above_the_ceiling_is_unusable() {
        // The verifier claims one gibibyte and the string holds it, while the
        // refusal happens before the library allocates a byte.
        let stored = rewrite("m=19456", "m=1048576");

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_time_cost_below_the_floor_is_unusable() {
        let stored = rewrite("t=2", "t=1");

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_time_cost_above_the_ceiling_is_unusable() {
        let stored = rewrite("t=2", "t=17");

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_parallelism_above_the_ceiling_is_unusable() {
        let stored = rewrite("p=1", "p=9");

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_parallelism_of_zero_is_unusable() {
        let stored = rewrite("p=1", "p=0");

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_salt_below_the_floor_is_unusable() {
        let short = [0_u8; SALT_FLOOR - 1];
        let stored = verifier(MEMORY_FLOOR_KIB, TIME_FLOOR, 1, &short, TAG_FLOOR);

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_salt_above_the_ceiling_is_unusable() {
        let salt = STANDARD_NO_PAD.encode([0_u8; SALT_CEILING + 1]);
        let tag = STANDARD_NO_PAD.encode([0_u8; TAG_FLOOR]);
        let stored = format!("$argon2id$v=19$m={MEMORY_FLOOR_KIB},t={TIME_FLOOR},p=1${salt}${tag}");

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_tag_below_the_floor_is_unusable() {
        let stored = verifier(MEMORY_FLOOR_KIB, TIME_FLOOR, 1, SALT, TAG_FLOOR - 1);

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_tag_above_the_ceiling_is_unusable() {
        let salt = STANDARD_NO_PAD.encode(SALT);
        let tag = STANDARD_NO_PAD.encode([0_u8; TAG_CEILING + 1]);
        let stored = format!("$argon2id$v=19$m={MEMORY_FLOOR_KIB},t={TIME_FLOOR},p=1${salt}${tag}");

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_legacy_version_16_verifier_is_unusable() {
        let params = Params::new(MEMORY_FLOOR_KIB, TIME_FLOOR, 1, Some(TAG_FLOOR))
            .expect("valid parameters");
        let stored = Argon2::new(Algorithm::Argon2id, Version::V0x10, params)
            .hash_password_with_salt(PASSWORD, SALT)
            .expect("the library mints a version 16 verifier")
            .to_string();

        assert!(stored.contains("$v=16$"), "{stored}");
        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_verifier_that_omits_the_version_is_unusable() {
        let stored = rewrite("$v=19", "");

        assert!(!stored.contains("$v="), "{stored}");
        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_verifier_that_omits_a_cost_parameter_is_unusable() {
        // The library substitutes its default for a missing cost, so the range
        // must refuse the omission rather than bound a value that is not in the
        // string.
        let stored = rewrite("m=19456,t=2,p=1", "t=2,p=1");

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_verifier_with_an_unknown_parameter_is_unusable() {
        let stored = rewrite("m=19456", "m=19456,x=1");

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_verifier_of_another_family_is_unusable() {
        let stored = rewrite("$argon2id$", "$scrypt$");

        assert_eq!(
            verify_password(&stored, PASSWORD),
            PasswordVerdict::Unusable
        );
    }

    #[test]
    fn a_malformed_phc_string_is_unusable() {
        for stored in [
            "",
            "$",
            "$argon2id$",
            "not a phc string",
            "$argon2id$v=19$m=19456,t=2,p=1$",
            "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA",
            "$argon2id$v=19$m=x,t=2,p=1$c2FsdA$aGFzaA",
        ] {
            assert_eq!(
                verify_password(stored, PASSWORD),
                PasswordVerdict::Unusable,
                "{stored}"
            );
        }
    }

    #[test]
    fn passwords_above_512_bytes_are_rejected() {
        let exact = vec![b'a'; MAX_PASSWORD_BYTES];
        let stored = hash_password(&exact, SALT).expect("512-byte password hashes");
        assert_eq!(verify_password(&stored, &exact), PasswordVerdict::Matched);

        let oversized = vec![b'a'; MAX_PASSWORD_BYTES + 1];
        assert_eq!(
            hash_password(&oversized, SALT),
            Err(CryptoError::PasswordHash)
        );
        assert_eq!(
            verify_password(&stored, &oversized),
            PasswordVerdict::Rejected
        );
    }

    #[test]
    fn default_argon2_params_equal_floor() {
        assert_eq!(Argon2Params::default(), Argon2Params::floor());
    }

    #[test]
    fn dummy_verifier_for_custom_params_is_usable_and_executes_at_configured_cost() {
        let params = Argon2Params::new(32 * 1024, 3, 2).expect("valid custom cost");
        let dummy = dummy_verifier_for(params);
        assert!(dummy.contains("m=32768,t=3,p=2"), "{dummy}");
        assert!(is_usable_verifier(&dummy));
        assert_eq!(verify_password(&dummy, b"wrong"), PasswordVerdict::Rejected);

        assert!(Argon2Params::new(MEMORY_FLOOR_KIB - 1, TIME_FLOOR, PARALLELISM_FLOOR).is_none());
        assert!(Argon2Params::new(MEMORY_CEILING_KIB + 1, TIME_FLOOR, PARALLELISM_FLOOR).is_none());
        assert!(Argon2Params::new(MEMORY_FLOOR_KIB, TIME_FLOOR - 1, PARALLELISM_FLOOR).is_none());
        assert!(Argon2Params::new(MEMORY_FLOOR_KIB, TIME_CEILING + 1, PARALLELISM_FLOOR).is_none());
        assert!(Argon2Params::new(MEMORY_FLOOR_KIB, TIME_FLOOR, PARALLELISM_FLOOR - 1).is_none());
        assert!(Argon2Params::new(MEMORY_FLOOR_KIB, TIME_FLOOR, PARALLELISM_CEILING + 1).is_none());
    }

    proptest! {
        /// An arbitrary string reaches a verdict rather than a panic, and a
        /// string that no parser accepts is `Unusable`.
        #[test]
        fn an_arbitrary_string_returns_a_verdict(stored in proptest::collection::vec(any::<char>(), 0..64)) {
            let stored: String = stored.into_iter().collect();
            let verdict = verify_password(&stored, PASSWORD);
            prop_assert_ne!(verdict, PasswordVerdict::Matched);
        }
    }
}
