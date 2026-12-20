//! Pure-Rust RFC 4226 HOTP and RFC 6238 TOTP generation and verification over
//! HMAC-SHA1 and HMAC-SHA256.
//!
//! # Security invariant
//!
//! Performs zero input or output, reads no host clock, and accesses no entropy
//! source. Callers pass the current Unix timestamp and shared secret explicitly.
//! Verification checks every step in the configured clock-skew window in
//! constant time without short-circuiting on the first digit mismatch.

use hmac::{Hmac, KeyInit as _, Mac as _};
use sha1::Sha1;
use sha2::Sha256;
use subtle::{Choice, ConditionallySelectable as _, ConstantTimeEq as _};

/// Default RFC 6238 time-step duration in seconds.
pub const TOTP_PERIOD_SECONDS: u64 = 30;

/// Standard RFC 6238 code digit count emitted for interactive authentication.
pub const TOTP_DIGITS: u32 = 6;

/// Maximum accepted clock-skew radius in time steps (2 steps, plus or minus 60
/// seconds).
///
/// # Security invariant
///
/// Bounding the skew radius caps the number of valid TOTP windows around any
/// timestamp, limiting offline brute-force and replay exposure to at most five
/// consecutive 30-second steps.
pub const TOTP_MAX_SKEW_STEPS: u64 = 2;

/// Minimum accepted shared secret length in bytes (160 bits per RFC 4226 §4).
pub const TOTP_MIN_SECRET_BYTES: usize = 20;

/// Maximum accepted shared secret length in bytes (512 bits).
pub const TOTP_MAX_SECRET_BYTES: usize = 64;

/// Hash algorithm selected for RFC 6238 TOTP HMAC computation.
///
/// # Security invariant
///
/// Closed enum admitting only RFC 6238 HMAC-SHA1 (for compatibility with
/// standard authenticator applications) and HMAC-SHA256.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum TotpAlgorithm {
    /// HMAC-SHA1 (RFC 4226 and RFC 6238 default).
    Sha1,
    /// HMAC-SHA256 (RFC 6238).
    Sha256,
}

impl TotpAlgorithm {
    /// Returns the uppercase RFC 6238 / `otpauth` algorithm label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            TotpAlgorithm::Sha1 => "SHA1",
            TotpAlgorithm::Sha256 => "SHA256",
        }
    }
}

/// Computes one RFC 4226 HOTP / RFC 6238 TOTP integer value for `counter` and
/// `digits` (6 to 8).
///
/// Returns `None` when `secret` length lies outside
/// `[TOTP_MIN_SECRET_BYTES..=TOTP_MAX_SECRET_BYTES]` or `digits` lies outside
/// `6..=8`.
///
/// # Security invariant
///
/// Implements RFC 4226 section 5.4 dynamic truncation deterministically with
/// zero ambient state and zero panics on arbitrary inputs.
#[must_use]
pub fn hotp_code(
    algorithm: TotpAlgorithm,
    secret: &[u8],
    counter: u64,
    digits: u32,
) -> Option<u32> {
    if !(TOTP_MIN_SECRET_BYTES..=TOTP_MAX_SECRET_BYTES).contains(&secret.len()) {
        return None;
    }
    if !(6..=8).contains(&digits) {
        return None;
    }

    let msg = counter.to_be_bytes();
    let binary = match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(secret).ok()?;
            mac.update(&msg);
            let digest = mac.finalize().into_bytes();
            dynamic_truncate(digest.as_slice())?
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(secret).ok()?;
            mac.update(&msg);
            let digest = mac.finalize().into_bytes();
            dynamic_truncate(digest.as_slice())?
        }
    };

    let modulus = 10_u32.checked_pow(digits)?;
    Some(binary % modulus)
}

/// Computes the 6-digit RFC 6238 TOTP code at `unix_seconds` using the 30-second
/// time step.
///
/// # Security invariant
///
/// Uses caller-supplied `unix_seconds` and never reads a system clock.
#[must_use]
pub fn totp_code_6(algorithm: TotpAlgorithm, secret: &[u8], unix_seconds: u64) -> Option<[u8; 6]> {
    let step = unix_seconds / TOTP_PERIOD_SECONDS;
    let code = hotp_code(algorithm, secret, step, TOTP_DIGITS)?;
    Some(format_6_digits(code))
}

/// Verifies a 6-digit ASCII TOTP code across `[step - bounded_skew ..= step + bounded_skew]`.
///
/// The `skew_steps` parameter is capped at [`TOTP_MAX_SKEW_STEPS`] (2 steps,
/// plus or minus 60 seconds). Values greater than [`TOTP_MAX_SKEW_STEPS`]
/// behave identically to [`TOTP_MAX_SKEW_STEPS`].
///
/// Returns `Some(matched_step)` for the earliest matching time step in the
/// window, or `None` when the secret is invalid, `submitted` is not 6 ASCII
/// digits, or no step in the window matches.
///
/// # Security invariant
///
/// Evaluates every candidate step in the bounded skew window without early exit
/// and tracks both match status and the earliest matching step with
/// constant-time selection (`subtle::Choice` and `conditional_select`). Neither
/// per-digit comparison nor step selection branches on secret-derived equality.
/// Callers must persist and monotonically advance `matched_step` to prevent
/// same-window replay.
#[must_use]
pub fn verify_totp_6(
    algorithm: TotpAlgorithm,
    secret: &[u8],
    unix_seconds: u64,
    submitted: &[u8; 6],
    skew_steps: u64,
) -> Option<i64> {
    if !submitted.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if !(TOTP_MIN_SECRET_BYTES..=TOTP_MAX_SECRET_BYTES).contains(&secret.len()) {
        return None;
    }

    let bounded_skew = skew_steps.min(TOTP_MAX_SKEW_STEPS);
    let base_step = unix_seconds / TOTP_PERIOD_SECONDS;
    let start = base_step.saturating_sub(bounded_skew);
    let end = base_step.saturating_add(bounded_skew);

    let mut found = Choice::from(0);
    let mut matched_step: u64 = 0;

    for step in start..=end {
        if let Some(code) = hotp_code(algorithm, secret, step, TOTP_DIGITS) {
            let expected = format_6_digits(code);
            let is_eq = expected.ct_eq(submitted);
            let record = is_eq & !found;
            matched_step = u64::conditional_select(&matched_step, &step, record);
            found |= is_eq;
        }
    }

    if bool::from(found) {
        i64::try_from(matched_step).ok()
    } else {
        None
    }
}

/// RFC 4226 section 5.4 dynamic truncation.
fn dynamic_truncate(digest: &[u8]) -> Option<u32> {
    let last = *digest.last()?;
    let offset = usize::from(last & 0x0f);
    let slice = digest.get(offset..offset + 4)?;
    let raw = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
    Some(raw & 0x7fff_ffff)
}

/// Formats a `0..1_000_000` integer into 6 zero-padded ASCII digit bytes.
const fn format_6_digits(mut value: u32) -> [u8; 6] {
    let mut out = [b'0'; 6];
    let mut idx = 6;
    while idx > 0 {
        idx -= 1;
        out[idx] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4226 Appendix D / RFC 6238 Appendix B SHA-1 test seed (20 bytes).
    const SHA1_SEED: &[u8] = b"12345678901234567890";

    /// RFC 6238 Appendix B SHA-256 test seed (32 bytes).
    const SHA256_SEED: &[u8] = b"12345678901234567890123456789012";

    #[test]
    fn rfc_4226_appendix_d_hotp_sha1_vectors() {
        let expected = [
            755_224_u32,
            287_082,
            359_152,
            969_429,
            338_314,
            254_676,
            287_922,
            162_583,
            399_871,
            520_489,
        ];
        for (counter, want) in expected.iter().enumerate() {
            let got = hotp_code(TotpAlgorithm::Sha1, SHA1_SEED, counter as u64, 6)
                .expect("valid RFC 4226 vector");
            assert_eq!(got, *want, "counter={counter}");
        }
    }

    #[test]
    fn rfc_6238_appendix_b_totp_sha1_and_sha256_vectors() {
        let sha1_vectors: [(u64, u32); 6] = [
            (59, 94_287_082),
            (1_111_111_109, 7_081_804),
            (1_111_111_111, 14_050_471),
            (1_234_567_890, 89_005_924),
            (2_000_000_000, 69_279_037),
            (20_000_000_000, 65_353_130),
        ];
        for (unix_seconds, want) in sha1_vectors {
            let step = unix_seconds / TOTP_PERIOD_SECONDS;
            let got = hotp_code(TotpAlgorithm::Sha1, SHA1_SEED, step, 8)
                .expect("valid RFC 6238 SHA-1 vector");
            assert_eq!(got, want, "SHA1 t={unix_seconds}");
        }

        let sha256_vectors: [(u64, u32); 6] = [
            (59, 46_119_246),
            (1_111_111_109, 68_084_774),
            (1_111_111_111, 67_062_674),
            (1_234_567_890, 91_819_424),
            (2_000_000_000, 90_698_825),
            (20_000_000_000, 77_737_706),
        ];
        for (unix_seconds, want) in sha256_vectors {
            let step = unix_seconds / TOTP_PERIOD_SECONDS;
            let got = hotp_code(TotpAlgorithm::Sha256, SHA256_SEED, step, 8)
                .expect("valid RFC 6238 SHA-256 vector");
            assert_eq!(got, want, "SHA256 t={unix_seconds}");
        }
    }

    #[test]
    fn verify_totp_6_enforces_skew_window_and_rejects_bad_secrets_and_digits() {
        let code_step_10 = totp_code_6(TotpAlgorithm::Sha256, SHA256_SEED, 300).unwrap();
        assert_eq!(
            verify_totp_6(TotpAlgorithm::Sha256, SHA256_SEED, 300, &code_step_10, 1),
            Some(10)
        );
        // One step ahead (+30s) still verifies with skew=1, returning matched step 10.
        assert_eq!(
            verify_totp_6(TotpAlgorithm::Sha256, SHA256_SEED, 330, &code_step_10, 1),
            Some(10)
        );
        // Two steps ahead (+60s) fails with skew=1.
        assert_eq!(
            verify_totp_6(TotpAlgorithm::Sha256, SHA256_SEED, 360, &code_step_10, 1),
            None
        );
        // Non-digit bytes and short secrets fail closed.
        assert_eq!(
            verify_totp_6(TotpAlgorithm::Sha1, SHA1_SEED, 300, b"12345a", 1),
            None
        );
        assert_eq!(
            verify_totp_6(TotpAlgorithm::Sha1, b"too-short", 300, &code_step_10, 1),
            None
        );
    }

    #[test]
    fn verify_totp_6_accepts_matching_code_and_rejects_single_digit_mismatches() {
        for (algorithm, secret) in [
            (TotpAlgorithm::Sha1, SHA1_SEED),
            (TotpAlgorithm::Sha256, SHA256_SEED),
        ] {
            let unix_seconds = 300;
            let expected_step = i64::try_from(unix_seconds / TOTP_PERIOD_SECONDS).unwrap();
            let valid_code = totp_code_6(algorithm, secret, unix_seconds).unwrap();

            assert_eq!(
                verify_totp_6(algorithm, secret, unix_seconds, &valid_code, 0),
                Some(expected_step)
            );
            assert_eq!(
                verify_totp_6(algorithm, secret, unix_seconds, &valid_code, 1),
                Some(expected_step)
            );

            for position in 0..valid_code.len() {
                let mut mismatched = valid_code;
                mismatched[position] = if mismatched[position] == b'9' {
                    b'0'
                } else {
                    mismatched[position] + 1
                };
                assert_eq!(
                    verify_totp_6(algorithm, secret, unix_seconds, &mismatched, 1),
                    None,
                    "single-digit mismatch at position {position} fails verification"
                );
            }
        }
    }

    #[test]
    fn verify_totp_6_caps_skew_at_totp_max_skew_steps() {
        let base_step: u64 = 100;
        let base_unix = base_step * TOTP_PERIOD_SECONDS;

        // Codes within +/- TOTP_MAX_SKEW_STEPS verify even when skew_steps exceeds the cap.
        for offset in [-2_i64, -1, 0, 1, 2] {
            let step = base_step.checked_add_signed(offset).unwrap();
            let code = totp_code_6(
                TotpAlgorithm::Sha256,
                SHA256_SEED,
                step * TOTP_PERIOD_SECONDS,
            )
            .unwrap();
            assert_eq!(
                verify_totp_6(TotpAlgorithm::Sha256, SHA256_SEED, base_unix, &code, 5),
                Some(i64::try_from(step).unwrap())
            );
        }

        // Codes 3 steps behind or 3 steps ahead are rejected even with skew_steps = 5 or u64::MAX.
        for offset in [-3_i64, 3] {
            let step = base_step.checked_add_signed(offset).unwrap();
            let code = totp_code_6(
                TotpAlgorithm::Sha256,
                SHA256_SEED,
                step * TOTP_PERIOD_SECONDS,
            )
            .unwrap();
            assert_eq!(
                verify_totp_6(TotpAlgorithm::Sha256, SHA256_SEED, base_unix, &code, 5),
                None
            );
            assert_eq!(
                verify_totp_6(
                    TotpAlgorithm::Sha256,
                    SHA256_SEED,
                    base_unix,
                    &code,
                    u64::MAX
                ),
                None
            );
        }
    }

    #[test]
    fn verify_totp_6_returns_earliest_matching_step_and_handles_step_zero() {
        // Step 0 match is distinguishable from the zero-initialized step register.
        let code_step_0 = totp_code_6(TotpAlgorithm::Sha1, SHA1_SEED, 0).unwrap();
        assert_eq!(
            verify_totp_6(
                TotpAlgorithm::Sha1,
                SHA1_SEED,
                0,
                &code_step_0,
                TOTP_MAX_SKEW_STEPS
            ),
            Some(0)
        );

        // For SHA1_SEED, steps 103424 and 103427 both produce 6-digit code "746629".
        // At base_step = 103426 with skew_steps = 2, the window [103424..=103428]
        // contains both colliding steps and must return the earliest match (103424).
        let earlier_step: u64 = 103_424;
        let later_step: u64 = 103_427;
        let colliding_code = totp_code_6(
            TotpAlgorithm::Sha1,
            SHA1_SEED,
            earlier_step * TOTP_PERIOD_SECONDS,
        )
        .unwrap();
        assert_eq!(
            colliding_code,
            totp_code_6(
                TotpAlgorithm::Sha1,
                SHA1_SEED,
                later_step * TOTP_PERIOD_SECONDS,
            )
            .unwrap()
        );

        let base_unix = 103_426 * TOTP_PERIOD_SECONDS;
        assert_eq!(
            verify_totp_6(
                TotpAlgorithm::Sha1,
                SHA1_SEED,
                base_unix,
                &colliding_code,
                TOTP_MAX_SKEW_STEPS
            ),
            Some(i64::try_from(earlier_step).unwrap())
        );
        // Narrowing skew to 1 excludes earlier_step (103424) and matches later_step (103427).
        assert_eq!(
            verify_totp_6(
                TotpAlgorithm::Sha1,
                SHA1_SEED,
                base_unix,
                &colliding_code,
                1
            ),
            Some(i64::try_from(later_step).unwrap())
        );
    }
}
