//! Conformance suites for [`KeyDirectory`] and [`Signer`].

use std::collections::BTreeSet;

use carozo::{Algorithm, KeyDirectory, KeyId, PublicKey, PublicKeySet, Signer, SigningInput};

use super::helpers::require_send;

/// The capability name that a signer reports for an identifier that is not
/// active.
const SIGNER_CAPABILITY: &str = "signer";

/// The bytes that the signer suite signs.
const INPUT: &[u8] = b"the conformance suite covers these exact bytes";

/// Candidate identifiers that differ from every active signing key identifier.
const INACTIVE: [&str; 2] = ["conformance-inactive", "conformance-other"];

/// Asserts the contract of a [`KeyDirectory`] against `expected`.
///
/// This suite verifies that the directory returns one entry per identifier in
/// publication order, equals `expected`, returns an identical set on repeated
/// calls, and produces `Send` futures.
///
/// # Security Invariant
///
/// The comparison inspects the entire public key set, so a directory that
/// reorders, omits, duplicates, or injects a key fails. This function inspects
/// public material only.
///
/// # Panics
///
/// Panics when an assertion fails or when the directory reports an outage.
pub async fn key_directory(directory: &dyn KeyDirectory, expected: &PublicKeySet) {
    let first = require_send(directory.keys())
        .await
        .expect("the directory publishes the key set");
    let second = require_send(directory.keys())
        .await
        .expect("the directory publishes the key set on a second call");

    assert_eq!(
        first.keys().len(),
        expected.keys().len(),
        "the directory publishes one entry per expected key"
    );
    assert_eq!(
        first.keys(),
        expected.keys(),
        "the set holds the expected keys in publication order"
    );
    assert_eq!(first, second, "two calls return an identical set");

    let identifiers: BTreeSet<&str> = first
        .keys()
        .iter()
        .map(|key| key.key_id().as_str())
        .collect();
    assert_eq!(
        identifiers.len(),
        first.keys().len(),
        "the set holds one entry per identifier"
    );
}

/// Asserts the contract of a [`Signer`] against the published `directory`.
///
/// This suite verifies that a signature over a fixed input verifies under the
/// `ES256`, `Ed25519`, `ES384`, or `ML-DSA` public key that `directory`
/// publishes for `active`, that repeated signing over identical input is
/// deterministic for classical algorithms (`ES256`, `Ed25519`, and `ES384`) and
/// produces a valid verifying signature for `ML-DSA` (supporting both FIPS 204
/// hedged and deterministic modes), that an unknown key identifier returns
/// [`carozo::Unavailable`] with capability name `signer`, and that every
/// returned future is `Send`.
///
/// # Security Invariant
///
/// The verification key is rebuilt from published public key material rather
/// than borrowed from the signer, so a signer and directory that disagree fail.
/// This function reads and prints no private key material.
///
/// # Panics
///
/// Panics when `directory` does not publish exactly one key for `active`, when
/// the published material is not a valid `ES256`, `Ed25519`, `ES384`, or
/// `ML-DSA` public key, or when an assertion fails.
pub async fn signer(signer: &dyn Signer, active: KeyId, directory: &dyn KeyDirectory) {
    let set = require_send(directory.keys())
        .await
        .expect("the directory publishes the key set");
    let candidates: Vec<&PublicKey> = set
        .keys()
        .iter()
        .filter(|key| key.key_id() == &active)
        .collect();
    assert_eq!(
        candidates.len(),
        1,
        "the directory publishes exactly one key for the active identifier"
    );
    let published = candidates[0];

    let first = require_send(signer.sign(active.clone(), SigningInput::new(INPUT)))
        .await
        .expect("the signer signs with its active identifier");
    assert_eq!(
        first.as_bytes().len(),
        published.algorithm().signature_length(),
        "the signature length matches the published algorithm"
    );
    assert!(
        published.verify_jws_signature(INPUT, first.as_bytes()),
        "the signature verifies under the key that the directory publishes"
    );

    let second = require_send(signer.sign(active.clone(), SigningInput::new(INPUT)))
        .await
        .expect("the signer signs with its active identifier");
    match published.algorithm() {
        Algorithm::Es256 | Algorithm::Ed25519 | Algorithm::Es384 => {
            assert_eq!(
                first, second,
                "deterministic signing produces identical bytes for identical input"
            );
        }
        _ => {
            assert_eq!(
                second.as_bytes().len(),
                published.algorithm().signature_length(),
                "repeated hedged signing produces the algorithm signature length"
            );
            assert!(
                published.verify_jws_signature(INPUT, second.as_bytes()),
                "repeated hedged signing verifies under the published public key"
            );
        }
    }

    let refused = require_send(signer.sign(inactive(&active), SigningInput::new(INPUT)))
        .await
        .expect_err("an identifier that names no active key reports unavailable");
    assert_eq!(
        refused.capability, SIGNER_CAPABILITY,
        "the reported capability name equals the port name"
    );
}

/// Returns a key identifier distinct from `active`.
fn inactive(active: &KeyId) -> KeyId {
    INACTIVE
        .iter()
        .filter_map(|name| KeyId::parse(name).ok())
        .find(|candidate| candidate != active)
        .expect("the suite names an identifier that differs from the active one")
}
