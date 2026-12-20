//! Conformance suite for [`RandomSource`].

use std::collections::BTreeSet;
use std::sync::Barrier;

use carozo::{
    AUTHORIZATION_CODE_LENGTH, Entropy, IDENTIFIER_LENGTH, REFRESH_TOKEN_LENGTH, RandomSource,
};

/// The number of concurrent callers in one entropy contention round.
const SOURCES: usize = 4;

/// The number of values that each concurrent entropy caller mints.
const MINTED: usize = 256;

/// Asserts the contract of a synchronous [`RandomSource`].
///
/// This suite verifies zero-length buffer handling, sequential distinctness for
/// 128-bit, 160-bit, and 256-bit fills, typed minting through [`Entropy`], and
/// multi-threaded distinctness across OS threads.
///
/// # Security Invariant
///
/// This suite never prints any minted bytes. A failure proves that two outputs
/// collided, which would enable guessing live secrets.
///
/// # Panics
///
/// Panics when the source reports an outage or emits duplicate bytes.
pub fn random_source(source: &dyn RandomSource) {
    source
        .fill(&mut [])
        .expect("filling a zero-length slice succeeds without a fault");
    random_source_sequential(source);
    random_source_entropy_minting(source);
    random_source_concurrent_fills::<IDENTIFIER_LENGTH>(source, "128-bit identifier");
    random_source_concurrent_fills::<20>(source, "160-bit secret");
    random_source_concurrent_fills::<AUTHORIZATION_CODE_LENGTH>(source, "256-bit secret");
}

/// Verifies sequential distinctness for 16-byte, 20-byte, and 32-byte fills.
fn random_source_sequential(source: &dyn RandomSource) {
    let mut identifiers: BTreeSet<[u8; IDENTIFIER_LENGTH]> = BTreeSet::new();
    for round in 0..4_096 {
        let mut buf = [0_u8; IDENTIFIER_LENGTH];
        source
            .fill(&mut buf)
            .expect("the source fills 16 bytes without a fault");
        assert!(
            identifiers.insert(buf),
            "the source repeated a 16-byte output at call {round}"
        );
    }

    let mut totp_secrets: BTreeSet<[u8; 20]> = BTreeSet::new();
    for round in 0..256 {
        let mut buf = [0_u8; 20];
        source
            .fill(&mut buf)
            .expect("the source fills 20 bytes without a fault");
        assert!(
            totp_secrets.insert(buf),
            "the source repeated a 20-byte output at call {round}"
        );
    }

    let mut secrets: BTreeSet<[u8; REFRESH_TOKEN_LENGTH]> = BTreeSet::new();
    for round in 0..1_024 {
        let mut buf = [0_u8; REFRESH_TOKEN_LENGTH];
        source
            .fill(&mut buf)
            .expect("the source fills 32 bytes without a fault");
        assert!(
            secrets.insert(buf),
            "the source repeated a 32-byte output at call {round}"
        );
    }
}

/// Verifies synchronous typed minting through [`Entropy`].
fn random_source_entropy_minting(source: &dyn RandomSource) {
    let entropy = Entropy::new(source);
    let mut handles = BTreeSet::new();
    let mut grants = BTreeSet::new();
    let mut codes = BTreeSet::new();
    let mut refreshes = BTreeSet::new();
    let mut csrf = BTreeSet::new();

    for round in 0..128 {
        let h = entropy
            .parked_handle()
            .expect("entropy mints a parked handle");
        assert!(
            handles.insert(*h.as_bytes()),
            "entropy repeated a parked handle at call {round}"
        );
        let g = entropy.grant_id().expect("entropy mints a grant id");
        assert!(
            grants.insert(*g.as_bytes()),
            "entropy repeated a grant id at call {round}"
        );
        let c = entropy
            .authorization_code()
            .expect("entropy mints an authorization code");
        assert!(
            codes.insert(*c.as_bytes()),
            "entropy repeated an authorization code at call {round}"
        );
        let r = entropy
            .refresh_token()
            .expect("entropy mints a refresh token");
        assert!(
            refreshes.insert(*r.as_bytes()),
            "entropy repeated a refresh token at call {round}"
        );
        let t = entropy.csrf_token().expect("entropy mints a CSRF token");
        assert!(
            csrf.insert(*t.as_bytes()),
            "entropy repeated a CSRF token at call {round}"
        );
    }
}

/// Verifies concurrent distinctness for `N`-byte fills across OS threads.
fn random_source_concurrent_fills<const N: usize>(source: &dyn RandomSource, label: &str) {
    let barrier = Barrier::new(SOURCES);
    let collected = std::thread::scope(|scope| {
        let mut threads = Vec::with_capacity(SOURCES);
        for _ in 0..SOURCES {
            let barrier = &barrier;
            threads.push(scope.spawn(move || {
                barrier.wait();
                let mut minted = BTreeSet::new();
                for _ in 0..MINTED {
                    let mut buf = [0_u8; N];
                    source
                        .fill(&mut buf)
                        .expect("the source fills bytes for a concurrent caller");
                    minted.insert(buf);
                }
                minted
            }));
        }
        let mut all = BTreeSet::new();
        for thread in threads {
            let minted = thread.join().expect("the caller completes");
            assert_eq!(
                minted.len(),
                MINTED,
                "each caller must receive a distinct {label} on every call"
            );
            all.extend(minted);
        }
        all
    });
    assert_eq!(
        collected.len(),
        SOURCES * MINTED,
        "concurrent callers must never receive colliding {label} outputs"
    );
}
