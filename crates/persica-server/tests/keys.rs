//! The key file adapter: loading, the two refusals, and the two capabilities.

mod support;

use std::path::Path;

use carozo::{Algorithm, KeyDirectory, KeyId, PublicKey, Signer, SigningInput};
use carozo_crypto::{Ed25519PublicKey, Es256PublicKey, Es256SigningKey};
use persica_server::keys::{FIXTURE_THUMBPRINT, FileKeys, KeyError};
use support::{TempDir, block_on, config_with_keys, fixture_directory};

/// The identifier of the committed fixture key.
const FIXTURE_ID: &str = "es256-fixture";

/// The committed fixture, in the form that a key file holds.
const FIXTURE_PEM: &str = include_str!("../../../fixtures/keys/es256-fixture.pem");

/// A valid PKCS#8 Ed25519 private key.
const ED25519_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIJZSiG1u3S0A1ls9end+ihnupzW9PbQlA3Q7MDFnu6cI
-----END PRIVATE KEY-----
";

/// A valid PKCS#8 X25519 private key (neither P-256 nor Ed25519), which the
/// adapter must refuse.
const X25519_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VuBCIEIJZSiG1u3S0A1ls9end+ihnupzW9PbQlA3Q7MDFnu6cI
-----END PRIVATE KEY-----
";

/// Loads the key that a directory, an identifier, and the opt-in name.
fn load(directory: &Path, active: &str, accept_fixture_key: bool) -> Result<FileKeys, KeyError> {
    let config = config_with_keys(directory, active, accept_fixture_key);
    FileKeys::load(config.keys())
}

/// Returns the refusal message of a load that must not succeed.
fn refusal(directory: &Path, active: &str, accept_fixture_key: bool) -> String {
    load(directory, active, accept_fixture_key)
        .expect_err("the key file must be refused")
        .to_string()
}

/// Returns a P-256 private key that is not the committed fixture.
///
/// The scalar is the one that RFC 6979 Appendix A.2.5 publishes, so the value
/// is a test vector rather than a secret.
fn other_key_pem() -> String {
    let scalar: [u8; 32] = [
        0xc9, 0xaf, 0xa9, 0xd8, 0x45, 0xba, 0x75, 0x16, 0x6b, 0x5c, 0x21, 0x57, 0x67, 0xb1, 0xd6,
        0x93, 0x4e, 0x50, 0xc3, 0xdb, 0x36, 0xe8, 0x9b, 0x12, 0x7b, 0x8a, 0x62, 0x2b, 0x12, 0x0f,
        0x67, 0x21,
    ];
    Es256SigningKey::from_scalar(scalar)
        .expect("RFC 6979 Appendix A.2.5 supplies a valid scalar")
        .to_pkcs8_pem()
        .expect("the key encodes")
        .as_str()
        .to_owned()
}

/// Rebuilds the uncompressed SEC1 point from a published key.
fn sec1(key: &PublicKey) -> [u8; 65] {
    let (x, y) = key.p256_coordinates().expect("P-256 key");
    let mut point = [0_u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(&x);
    point[33..].copy_from_slice(&y);
    point
}

#[test]
fn staging_respects_the_configured_publication_limit() {
    let dir = TempDir::new("signing-capacity");
    dir.write("first.pem", FIXTURE_PEM, 0o600);
    let keys = load(dir.path(), "first", true).unwrap();
    let now = carozo::Timestamp::from_millis(100);
    for index in 0..17 {
        let kid = KeyId::parse(&format!("next-{index}")).unwrap();
        dir.write(&format!("{kid}.pem"), ED25519_PEM, 0o600);
        let prepared = keys.prepare_stage(dir.path(), &kid, false, now);
        if index < 16 {
            keys.commit_reload(prepared.unwrap());
        } else {
            assert!(matches!(
                prepared,
                Err(persica_server::keys::ReloadError::Capacity)
            ));
        }
    }
    assert_eq!(keys.public_key_set().keys().len(), 17);
}

#[test]
fn the_committed_fixture_loads_with_the_opt_in() {
    let keys = load(&fixture_directory(), FIXTURE_ID, true)
        .expect("the committed fixture loads when the configuration accepts it");

    assert_eq!(keys.active().as_str(), FIXTURE_ID);
    assert_eq!(keys.active_thumbprint(), FIXTURE_THUMBPRINT);
    let body = keys.jwks().bytes();
    assert!(body.starts_with(b"{\"keys\":["), "the body is {body:?}");
}

#[test]
fn the_committed_fixture_loads_from_a_copy_at_mode_0600() {
    let directory = TempDir::new("fixture-copy");
    directory.write("es256-fixture.pem", FIXTURE_PEM, 0o600);

    let keys = load(directory.path(), FIXTURE_ID, true).expect("the copy loads with the opt-in");
    assert_eq!(keys.active_thumbprint(), FIXTURE_THUMBPRINT);
}

#[cfg(unix)]
#[test]
fn a_group_readable_key_is_refused_without_the_opt_in() {
    let directory = TempDir::new("mode-refused");
    let path = directory.write("es256-fixture.pem", FIXTURE_PEM, 0o644);

    let message = refusal(directory.path(), FIXTURE_ID, false);
    assert!(
        message.starts_with(&format!("{}: ", path.display())),
        "the message names the file: {message}"
    );
    assert!(message.contains("0644"), "the message is {message}");
    assert!(
        message.contains("group or a world permission"),
        "the message is {message}"
    );
    assert!(message.contains("chmod 600"), "the message is {message}");
}

#[cfg(unix)]
#[test]
fn a_group_readable_key_is_accepted_with_the_opt_in() {
    let directory = TempDir::new("mode-accepted");
    directory.write("es256-fixture.pem", FIXTURE_PEM, 0o644);

    let keys = load(directory.path(), FIXTURE_ID, true).expect("the opt-in accepts the mode");
    assert_eq!(keys.active_thumbprint(), FIXTURE_THUMBPRINT);
}

#[cfg(unix)]
#[test]
fn a_group_readable_key_that_is_not_the_fixture_is_refused_with_the_opt_in() {
    let directory = TempDir::new("mode-production");
    let path = directory.write("signing-key.pem", &other_key_pem(), 0o644);

    let message = refusal(directory.path(), "signing-key", true);
    assert!(
        message.starts_with(&format!("{}: ", path.display())),
        "the message names the file: {message}"
    );
    assert!(message.contains("0644"), "the message is {message}");
    assert!(
        message.contains("group or a world permission"),
        "the opt-in waives the mode rule for the fixture key alone: {message}"
    );
}

#[cfg(unix)]
#[test]
fn every_shared_permission_bit_refuses_the_key() {
    for mode in [0o604, 0o640, 0o606, 0o660, 0o701, 0o444, 0o777, 0o470] {
        let directory = TempDir::new("mode-bits");
        directory.write("es256-fixture.pem", FIXTURE_PEM, mode);
        let message = refusal(directory.path(), FIXTURE_ID, false);
        assert!(
            message.contains(&format!("{mode:04o}")),
            "the mode {mode:04o} is refused by the mode rule: {message}"
        );
        assert!(
            message.contains("group or a world permission"),
            "the mode {mode:04o} reaches the mode rule and not the fixture guard: {message}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_non_fixture_key_at_mode_0600_loads_without_the_opt_in() {
    let directory = TempDir::new("private-key");
    directory.write("es256-fixture.pem", &other_key_pem(), 0o600);

    let keys = load(directory.path(), FIXTURE_ID, false)
        .expect("a private key that is not the fixture loads");
    assert_ne!(
        keys.active_thumbprint(),
        FIXTURE_THUMBPRINT,
        "the key is not the committed fixture"
    );
}

#[cfg(unix)]
#[test]
fn the_fixture_at_mode_0600_is_refused_by_its_thumbprint() {
    let directory = TempDir::new("fixture-refused");
    let path = directory.write("es256-fixture.pem", FIXTURE_PEM, 0o600);

    let message = refusal(directory.path(), FIXTURE_ID, false);
    assert!(
        message.starts_with(&format!("{}: ", path.display())),
        "the message names the file: {message}"
    );
    assert!(
        message.contains(FIXTURE_THUMBPRINT),
        "the message names the thumbprint: {message}"
    );
    assert!(
        message.contains("keys.accept_fixture_key"),
        "the message names the setting: {message}"
    );
}

#[cfg(unix)]
#[test]
fn the_fixture_is_refused_at_a_path_that_the_configuration_names() {
    let directory = TempDir::new("fixture-copied");
    directory.write("a-copied-key.pem", FIXTURE_PEM, 0o600);

    let message = refusal(directory.path(), "a-copied-key", false);
    assert!(
        message.contains(FIXTURE_THUMBPRINT),
        "the guard reads the key and not the path: {message}"
    );
}

#[test]
fn a_missing_directory_is_refused_with_its_path() {
    let directory = TempDir::new("missing-directory");
    let absent = directory.path().join("keys");

    let message = refusal(&absent, FIXTURE_ID, true);
    assert!(
        message.starts_with(&format!("{}: ", absent.join("es256-fixture.pem").display())),
        "the message names the file: {message}"
    );
    assert!(
        message.contains("does not exist"),
        "the message is {message}"
    );
}

#[test]
fn an_unknown_active_identifier_is_refused_with_its_path() {
    let directory = TempDir::new("unknown-active");
    directory.write("es256-fixture.pem", FIXTURE_PEM, 0o600);

    let message = refusal(directory.path(), "no-such-key", true);
    assert!(
        message.contains("no-such-key.pem"),
        "the message names the file: {message}"
    );
    assert!(
        message.contains("does not exist"),
        "the message is {message}"
    );
}

#[test]
fn a_malformed_document_is_refused_by_name() {
    let directory = TempDir::new("malformed");
    directory.write("es256-fixture.pem", "not a PKCS#8 document", 0o600);

    let message = refusal(directory.path(), FIXTURE_ID, true);
    assert!(
        message.contains("PKCS#8 PEM document"),
        "the message is {message}"
    );
}

#[test]
fn an_ed25519_key_loads_signs_and_publishes_okp_jwk() {
    let directory = TempDir::new("ed25519");
    directory.write("ed25519-key.pem", ED25519_PEM, 0o600);

    let keys = load(directory.path(), "ed25519-key", false).expect("Ed25519 key loads");
    assert_eq!(keys.active_signing_key().algorithm(), Algorithm::Ed25519);

    let set = block_on(keys.keys()).expect("publishes key set");
    assert_eq!(set.keys().len(), 1);
    let published_bytes = set.keys()[0]
        .ed25519_bytes()
        .expect("published Ed25519 public key");
    let verifier = Ed25519PublicKey::from_bytes(&published_bytes).expect("valid Ed25519 key");

    let input = b"header.payload";
    let signature = block_on(keys.sign(
        KeyId::parse("ed25519-key").expect("valid kid"),
        SigningInput::new(*input),
    ))
    .expect("Ed25519 key signs");
    assert!(
        verifier.verify(input, signature.as_bytes().try_into().unwrap()),
        "Ed25519 signature verifies against published key"
    );
}

#[test]
fn an_unsupported_algorithm_key_is_refused_by_name() {
    let directory = TempDir::new("x25519");
    directory.write("x25519-key.pem", X25519_PEM, 0o600);

    let message = refusal(directory.path(), "x25519-key", true);
    assert!(
        message.contains("P-256, P-384, Ed25519, or ML-DSA"),
        "the message is {message}"
    );
}

#[test]
fn es384_and_mldsa65_keys_load_sign_and_publish_jwks() {
    let directory = TempDir::new("pqc-keys");
    let es384_pem = carozo_crypto::Es384SigningKey::from_scalar([0x41_u8; 48])
        .expect("valid P-384 scalar")
        .to_pkcs8_pem()
        .expect("P-384 PEM");
    let ml65_pem = carozo_crypto::MlDsaSigningKey::from_seed(
        carozo_crypto::MlDsaVariant::MlDsa65,
        [0x42_u8; 32],
    )
    .to_pkcs8_pem()
    .expect("ML-DSA-65 PEM");
    directory.write("es384-key.pem", es384_pem.as_str(), 0o600);
    directory.write("mldsa65-key.pem", ml65_pem.as_str(), 0o600);

    let es384_keys = load(directory.path(), "es384-key", false).expect("ES384 key loads");
    assert_eq!(
        es384_keys.active_signing_key().algorithm(),
        Algorithm::Es384
    );
    let es384_set = block_on(es384_keys.keys()).expect("ES384 JWKS");
    let es384_sig = block_on(es384_keys.sign(
        KeyId::parse("es384-key").unwrap(),
        SigningInput::new(b"header.payload".as_slice()),
    ))
    .expect("ES384 signs");
    assert!(es384_set.keys()[0].verify_jws_signature(b"header.payload", es384_sig.as_bytes()));

    let ml65_keys = load(directory.path(), "mldsa65-key", false).expect("ML-DSA-65 key loads");
    assert_eq!(
        ml65_keys.active_signing_key().algorithm(),
        Algorithm::MlDsa65
    );
    let ml65_set = block_on(ml65_keys.keys()).expect("ML-DSA-65 JWKS");
    let ml65_json: serde_json::Value =
        serde_json::from_slice(&ml65_keys.jwks().bytes()).expect("valid AKP JWKS");
    assert_eq!(ml65_json["keys"][0]["kty"], "AKP");
    assert_eq!(ml65_json["keys"][0]["alg"], "ML-DSA-65");
    let ml65_sig = block_on(ml65_keys.sign(
        KeyId::parse("mldsa65-key").unwrap(),
        SigningInput::new(b"header.payload".as_slice()),
    ))
    .expect("ML-DSA-65 signs");
    assert!(ml65_set.keys()[0].verify_jws_signature(b"header.payload", ml65_sig.as_bytes()));
}

#[test]
fn a_key_path_that_cannot_be_read_is_refused_by_name() {
    let directory = TempDir::new("unreadable");
    directory.directory("es256-fixture.pem");

    let message = refusal(directory.path(), FIXTURE_ID, true);
    assert!(
        message.contains("cannot be read"),
        "the message is {message}"
    );
}

#[test]
fn a_second_unrelated_file_in_the_directory_is_ignored() {
    let directory = TempDir::new("second-file");
    directory.write("signing-key.pem", &other_key_pem(), 0o600);
    directory.write("es256-fixture.pem", FIXTURE_PEM, 0o644);

    let keys = load(directory.path(), "signing-key", false)
        .expect("only the active file is read, so the fixture copy does not refuse the load");
    assert_eq!(keys.active().as_str(), "signing-key");
    assert_ne!(keys.active_thumbprint(), FIXTURE_THUMBPRINT);
}

#[test]
fn the_key_directory_publishes_one_key_with_the_configured_identifier() {
    let keys = load(&fixture_directory(), FIXTURE_ID, true).expect("the fixture loads");
    let set = block_on(keys.keys()).expect("the directory publishes the set");

    assert_eq!(set.keys().len(), 1, "one key is published");
    assert_eq!(set.keys()[0].key_id().as_str(), FIXTURE_ID);
    let active_pub = keys.active_public_key();
    let (x, y) = active_pub.p256_coordinates().expect("P-256 key");
    let (pub_x, pub_y) = set.keys()[0].p256_coordinates().expect("P-256 key");
    assert_eq!(pub_x.as_slice(), x.as_slice());
    assert_eq!(pub_y.as_slice(), y.as_slice());
}

#[test]
fn the_signer_produces_a_signature_that_the_published_key_verifies() {
    let keys = load(&fixture_directory(), FIXTURE_ID, true).expect("the fixture loads");
    let set = block_on(keys.keys()).expect("the directory publishes the set");
    let public = Es256PublicKey::from_sec1_uncompressed(&sec1(&set.keys()[0]))
        .expect("the published key is a point on the curve");

    let input = b"header.payload";
    let signature = block_on(keys.sign(
        KeyId::parse(FIXTURE_ID).expect("a valid identifier"),
        SigningInput::new(*input),
    ))
    .expect("the active key signs");

    assert!(
        public.verify(input, signature.as_bytes().try_into().unwrap()),
        "the signature verifies against the published key"
    );
}

#[test]
fn the_signer_reports_unavailable_for_another_identifier() {
    let keys = load(&fixture_directory(), FIXTURE_ID, true).expect("the fixture loads");

    let error = block_on(keys.sign(
        KeyId::parse("another-key").expect("a valid identifier"),
        SigningInput::new(*b"header.payload"),
    ))
    .expect_err("the adapter holds one key");

    assert_eq!(error.capability, "signer");
    assert_eq!(error.to_string(), "the signer capability is unavailable");
}

#[test]
fn the_signer_accepts_every_identifier_that_the_alphabet_admits() {
    // An identifier that names no key reports a capability fault and never a
    // panic, whatever the alphabet allows.
    let keys = load(&fixture_directory(), FIXTURE_ID, true).expect("the fixture loads");
    for identifier in ["", "a", "..", "a.b", &"k".repeat(64)] {
        let Ok(key) = KeyId::parse(identifier) else {
            continue;
        };
        if key.as_str() == FIXTURE_ID {
            continue;
        }
        let result = block_on(keys.sign(key, SigningInput::new(*b"probe")));
        assert_eq!(
            result.expect_err("no such key").capability,
            "signer",
            "the identifier {identifier:?} reports a capability fault"
        );
    }
}

#[cfg(not(unix))]
#[test]
fn a_key_file_on_a_platform_that_cannot_check_the_mode_is_refused() {
    let directory = TempDir::new("unchecked");
    directory.write("es256-fixture.pem", FIXTURE_PEM, 0o600);

    let message = refusal(directory.path(), FIXTURE_ID, false);
    assert!(
        message.contains("cannot be checked"),
        "the message is {message}"
    );
    assert!(
        message.contains("keys.accept_fixture_key"),
        "the message names the setting: {message}"
    );
}

/// The fields that one startup key table carries.
const KEY_TABLE_FIELDS: usize = 3;

#[test]
fn the_two_startup_tables_accept_and_refuse_the_development_key() {
    let mut outcomes = Vec::new();
    for (name, text) in persica_testkit::corpus::key_configurations() {
        let table: toml::Table = text
            .parse()
            .unwrap_or_else(|error| panic!("the startup file {name} is not TOML: {error}"));
        let keys = table
            .get("keys")
            .and_then(toml::Value::as_table)
            .unwrap_or_else(|| panic!("the startup file {name} holds a keys table"));
        assert_eq!(
            keys.len(),
            KEY_TABLE_FIELDS,
            "the startup file {name} holds only the three key fields"
        );

        let directory = keys
            .get("directory")
            .and_then(toml::Value::as_str)
            .unwrap_or_else(|| panic!("the startup file {name} names a directory"));
        let active = keys
            .get("active")
            .and_then(toml::Value::as_str)
            .unwrap_or_else(|| panic!("the startup file {name} names an active key"));
        let accept = keys
            .get("accept_fixture_key")
            .and_then(toml::Value::as_bool)
            .unwrap_or_else(|| panic!("the startup file {name} states the opt-in"));

        assert_eq!(active, FIXTURE_ID, "the table names the fixture key");
        let expected_name = if accept {
            "accepts-the-development-key.toml"
        } else {
            "refuses-the-development-key.toml"
        };
        assert_eq!(name, expected_name, "the file name states the outcome");

        // The table names the directory that holds the committed fixture.
        let named = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(directory);
        assert_eq!(
            named,
            fixture_directory(),
            "the table names the committed fixture directory"
        );

        // A checkout stores only the executable bit, so the mode of the
        // committed file varies with the operator's umask. The test copies the
        // committed document to the mode that a private key file must carry,
        // so the refusal that it asserts is the fixture guard and not the mode
        // rule that another test already covers.
        let copies = TempDir::new("startup-table");
        copies.write(&format!("{active}.pem"), FIXTURE_PEM, 0o600);
        let config = config_with_keys(copies.path(), active, accept);
        match FileKeys::load(config.keys()) {
            Ok(loaded) => {
                assert!(accept, "{name} must refuse the development key");
                assert_eq!(loaded.active_thumbprint(), FIXTURE_THUMBPRINT);
            }
            Err(error) => {
                assert!(!accept, "{name} must accept the development key: {error}");
                let message = error.to_string();
                assert!(
                    message.contains(FIXTURE_THUMBPRINT),
                    "the refusal names the thumbprint: {message}"
                );
                assert!(
                    message.contains("keys.accept_fixture_key"),
                    "the refusal names the setting: {message}"
                );
            }
        }
        outcomes.push(accept);
    }
    assert_eq!(
        outcomes,
        vec![true, false],
        "the pair holds the accept and the refusal"
    );
}
