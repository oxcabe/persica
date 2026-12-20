//! The operating system source of minted bytes.
//!
//! The source satisfies the [`carozo::RandomSource`] contract of a distinct
//! value per call, filling the exact caller-supplied buffer with unpredictable
//! operating system entropy. It is the source that a deployment serves, and the
//! counting source in [`crate::memory`] stays in tests and in the development
//! override for development sessions (ADR 0001).
//!
//! # Security invariant
//!
//! Every byte of every value comes from the entropy source of the operating
//! system, so an attacker who observes one value learns nothing about the next
//! one and no value repeats. The source holds no state, so a value cannot be
//! derived from a counter, a clock, or a seed that a caller supplied. A failure
//! of the operating system source reports [`Unavailable`] with the capability
//! name `entropy`, so the caller refuses the request rather than minting a
//! predictable value.

use carozo::{RandomSource, Unavailable};

/// The capability name that a failed draw reports.
///
/// The value is the name of the port and never the name of the source, so a
/// fault cannot disclose which component produces the randomness.
const ENTROPY_CAPABILITY: &str = "entropy";

/// A random source that draws from the operating system.
///
/// # Security invariant
///
/// The type holds no field, so two processes and two calls share no state and a
/// value cannot be predicted from another one. Every call fills the target
/// buffer from the system source synchronously, so a partial fill returns
/// [`Unavailable`] instead of exposing uninitialized or zeroed bytes.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRandomSource;

impl SystemRandomSource {
    /// Creates a source that draws from the operating system.
    ///
    /// # Security invariant
    ///
    /// The constructor reads no entropy, so building a process costs one system
    /// call fewer and the first value that a request needs is drawn when that
    /// request needs it.
    #[must_use]
    pub const fn new() -> SystemRandomSource {
        SystemRandomSource
    }
}

impl RandomSource for SystemRandomSource {
    /// Fills `dst` synchronously with operating system entropy.
    ///
    /// # Security invariant
    ///
    /// Every byte in `dst` comes from the operating system CSPRNG with zero
    /// heap allocation. A failed draw reports [`Unavailable`] so the caller
    /// never continues with uninitialized or predictable bytes.
    fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
        getrandom::fill(dst).map_err(|_| Unavailable::new(ENTROPY_CAPABILITY))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carozo::Entropy;

    #[test]
    fn two_draws_of_one_kind_differ() {
        let source = SystemRandomSource::new();
        let mut first = [0u8; 16];
        let mut second = [0u8; 16];
        source.fill(&mut first).expect("the system source answers");
        source.fill(&mut second).expect("the system source answers");
        assert_ne!(first, second);

        let mut code_a = [0u8; 32];
        let mut code_b = [0u8; 32];
        source.fill(&mut code_a).expect("the system source answers");
        source.fill(&mut code_b).expect("the system source answers");
        assert_ne!(code_a, code_b);
    }

    #[test]
    fn the_entropy_value_mints_a_handle_and_a_code_of_the_minted_length() {
        let source = SystemRandomSource::new();
        let entropy = Entropy::new(&source);
        let handle = entropy.parked_handle().expect("the system source answers");
        assert_eq!(handle.encode().len(), 22);
        let code = entropy
            .authorization_code()
            .expect("the system source answers");
        assert_eq!(code.encode().len(), 43);
    }
}
