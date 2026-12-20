//! The counting source of minted bytes.
//!
//! The source satisfies the [`carozo::RandomSource`] contract of a distinct
//! value per call and fills the exact caller-supplied buffer. It does not
//! satisfy the contract of unpredictability, and ADR 0001 records why the
//! build carries it for a test and for a development session alone. The binary
//! serves [`crate::random_source::SystemRandomSource`] unless the configuration
//! selects this source and acknowledges that it is predictable.

use std::sync::atomic::{AtomicU64, Ordering};

use carozo::{RandomSource, Unavailable};

/// The constant that the mixing function starts from.
///
/// The value is the fractional part of the golden ratio, which spreads the
/// counter across the whole word before the mixing rounds multiply it.
const SEED: u64 = 0x9e37_79b9_7f4a_7c15;

/// The length of one mixed 64-bit block, in bytes.
const BLOCK_LEN: usize = 8;

/// Mixes one counter value across a word.
///
/// The function is the finalizer of the `SplitMix64` generator. It is a
/// bijection on sixty-four bits, so two different inputs produce two different
/// outputs, and no round depends on a table or on a clock.
///
/// # Security Invariant
///
/// The function is deterministic and carries no secret, so its output is not
/// unpredictable. It exists to spread a counter, and the caller states that
/// limit wherever it uses the value.
const fn mix(value: u64) -> u64 {
    let mut mixed = value;
    mixed ^= mixed >> 30;
    mixed = mixed.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    mixed ^= mixed >> 27;
    mixed = mixed.wrapping_mul(0x94d0_49bb_1331_11eb);
    mixed ^ (mixed >> 31)
}

/// A random source that counts, for tests and for the acknowledged development
/// override.
///
/// # Security Invariant
///
/// Every call of eight bytes or more writes the unique atomic count into the
/// trailing eight bytes, so two calls never return identical slices within one
/// process. The count is not secret and the mix carries no key, so an attacker
/// who sees one value predicts the next one. **The source is not unpredictable,
/// and a deployment that issues real credentials must never hold it**: such a
/// deployment serves the operating system source, which is the default, and
/// this type stays in tests and in the development override that
/// `server.accept_counter_entropy` acknowledges.
pub struct MemoryRandomSource {
    /// The number of values that this source produced.
    calls: AtomicU64,
}

impl MemoryRandomSource {
    /// Creates a source whose counter starts at zero.
    ///
    /// # Security Invariant
    ///
    /// The counter starts at zero on every process, so a value that this source
    /// produced before a restart does not reappear by chance within one
    /// process. A value that reappears after a restart is the reason that the
    /// source must never issue a real credential.
    #[must_use]
    pub const fn new() -> MemoryRandomSource {
        MemoryRandomSource {
            calls: AtomicU64::new(0),
        }
    }

    /// Returns the next count and advances the counter.
    ///
    /// # Security Invariant
    ///
    /// The fetch and the addition are one atomic operation, so two threads
    /// receive two counts and no value repeats. The ordering is relaxed,
    /// because the value needs a unique count and no ordering against another
    /// memory location.
    fn next(&self) -> u64 {
        self.calls.fetch_add(1, Ordering::Relaxed)
    }
}

impl Default for MemoryRandomSource {
    /// Creates the source that [`MemoryRandomSource::new`] describes.
    fn default() -> MemoryRandomSource {
        MemoryRandomSource::new()
    }
}

impl RandomSource for MemoryRandomSource {
    /// Fills `dst` deterministically from a monotonic atomic counter.
    ///
    /// # Security Invariant
    ///
    /// Executes synchronously with zero heap allocation and fills every byte of
    /// `dst`. The output is predictable from one observation and must never
    /// issue credentials in production deployments.
    fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
        let count = self.next();
        if dst.is_empty() {
            return Ok(());
        }

        let len = dst.len();
        let prefix_len = len.saturating_sub(BLOCK_LEN);
        let mut offset = 0usize;
        let mut block = 0u64;
        while offset < prefix_len {
            let word = mix(count.wrapping_add(SEED.wrapping_mul(block.wrapping_add(1))));
            let bytes = word.to_le_bytes();
            let take = (prefix_len - offset).min(BLOCK_LEN);
            dst[offset..offset + take].copy_from_slice(&bytes[..take]);
            offset += take;
            block = block.wrapping_add(1);
        }

        if len >= BLOCK_LEN {
            dst[prefix_len..].copy_from_slice(&count.to_le_bytes());
        } else {
            let word = mix(SEED ^ count).to_le_bytes();
            dst.copy_from_slice(&word[..len]);
        }
        Ok(())
    }
}
