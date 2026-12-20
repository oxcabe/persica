//! The shared async key conformance suite run against the in-memory
//! implementations.

use carozo::{KeyId, PublicKey, PublicKeySet, Signer, SigningInput};
use carozo_crypto::{Ed25519PublicKey, Ed25519SigningKey, Es256PublicKey, Es256SigningKey};
use persica_testkit::conformance;
use persica_testkit::memory::{MemoryKeyDirectory, MemorySigner};

/// The committed fixture key, read at compile time so the test performs no IO.
const FIXTURE_PEM: &str = include_str!("../../../fixtures/keys/es256-fixture.pem");

/// The identifier of the committed fixture key.
const ACTIVE: &str = "es256-fixture";

/// The identifier of the key that the two-key fixture publishes first.
const RETIRED: &str = "es256-retired";

/// The identifier of the Ed25519 test signing key.
const ED25519_ACTIVE: &str = "ed25519-fixture";

/// The scalar of the second test key.
const RETIRED_SCALAR: [u8; 32] = [0x03; 32];

/// The seed of the Ed25519 test key.
const ED25519_SEED: [u8; 32] = [0x09; 32];

/// Returns the identifier that the fixture signs with.
fn active() -> KeyId {
    KeyId::parse(ACTIVE).expect("the fixture identifier is valid")
}

/// Returns the fixture signing key.
fn signing_key() -> Es256SigningKey {
    Es256SigningKey::from_pkcs8_pem(FIXTURE_PEM).expect("the committed fixture parses")
}

/// Returns the public key derived from `key` under `identifier`.
fn published(identifier: &str, key: &Es256SigningKey) -> PublicKey {
    let (x, y) = key.public_key().coordinates();
    PublicKey::es256(
        KeyId::parse(identifier).expect("the identifier is valid"),
        x,
        y,
    )
    .expect("on-curve P-256 coordinates construct PublicKey")
}

/// Builds the one-key pair that the suite runs against.
fn one_key() -> (MemorySigner, MemoryKeyDirectory) {
    let key = signing_key();
    let set = PublicKeySet::new(vec![published(ACTIVE, &key)]).expect("one key is a non-empty set");
    (
        MemorySigner::new(active(), key),
        MemoryKeyDirectory::new(set),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_in_memory_capabilities_satisfy_the_conformance_suite() {
    let (signer, directory) = one_key();
    let expected = directory.publication().clone();

    conformance::key_directory(&directory, &expected).await;
    conformance::signer(&signer, active(), &directory).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_in_memory_directory_keeps_the_publication_order() {
    let signing = signing_key();
    let retired = Es256SigningKey::from_scalar(RETIRED_SCALAR).expect("the scalar is in range");
    let set = PublicKeySet::new(vec![
        published(RETIRED, &retired),
        published(ACTIVE, &signing),
    ])
    .expect("two keys with distinct identifiers");
    let directory = MemoryKeyDirectory::new(set.clone());
    let signer = MemorySigner::new(active(), signing);

    conformance::key_directory(&directory, &set).await;
    conformance::signer(&signer, active(), &directory).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_in_memory_signer_produces_a_signature_of_the_published_key() {
    let (signer, directory) = one_key();
    let published = &directory.publication().keys()[0];
    let (px, py) = published.p256_coordinates().expect("P-256 key");
    let mut point = [0_u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(&px);
    point[33..].copy_from_slice(&py);
    let public = Es256PublicKey::from_sec1_uncompressed(&point)
        .expect("the published coordinates name a point on the curve");
    let message = b"the in-memory signer covers these bytes";
    let signature = signer
        .sign(active(), SigningInput::new(message))
        .await
        .expect("the active key signs");

    assert!(
        public.verify(message, signature.as_bytes().try_into().unwrap()),
        "the signature verifies under the published key"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_in_memory_ed25519_signer_satisfies_the_conformance_suite() {
    let key = Ed25519SigningKey::from_seed(ED25519_SEED);
    let key_id = KeyId::parse(ED25519_ACTIVE).expect("the Ed25519 identifier is valid");
    let published_ed = PublicKey::ed25519(key_id.clone(), key.public_key().as_bytes())
        .expect("a valid Ed25519 public key constructs PublicKey");
    let es_key = signing_key();
    let set = PublicKeySet::new(vec![published(RETIRED, &es_key), published_ed])
        .expect("mixed ES256 and Ed25519 keys with distinct identifiers");
    let directory = MemoryKeyDirectory::new(set.clone());
    let signer = MemorySigner::ed25519(key_id.clone(), key);

    conformance::key_directory(&directory, &set).await;
    conformance::signer(&signer, key_id.clone(), &directory).await;

    let published_bytes = directory.publication().keys()[1]
        .ed25519_bytes()
        .expect("the second published key is Ed25519");
    let public = Ed25519PublicKey::from_bytes(&published_bytes)
        .expect("the published bytes decode to a valid Ed25519 public key");
    let message = b"the in-memory Ed25519 signer covers these bytes";
    let signature = signer
        .sign(key_id, SigningInput::new(message))
        .await
        .expect("the active Ed25519 key signs");

    assert!(
        public.verify(message, signature.as_bytes().try_into().unwrap()),
        "the Ed25519 signature verifies under the published key"
    );
}
