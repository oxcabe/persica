//! Operating system randomness adapter for `rustls`.

use rustls::crypto::{GetRandomFailed, SecureRandom};

/// Operating system randomness provider backed by `getrandom`.
#[derive(Debug)]
pub(crate) struct OsRandom;

/// Static [`SecureRandom`] handle backed by the operating system entropy source.
pub(crate) static SECURE_RANDOM: OsRandom = OsRandom;

impl SecureRandom for OsRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        getrandom::fill(buf).map_err(|_| GetRandomFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_random_fills_non_zero_bytes() {
        let mut buf = [0_u8; 32];
        SECURE_RANDOM.fill(&mut buf).expect("entropy source fills");
        assert_ne!(buf, [0_u8; 32]);
    }
}
