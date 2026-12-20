//! The verifier files that the principal table names.

mod support;

use std::path::Path;

use persica_server::accounts::{self, AccountError};
use persica_server::memory::MemoryPrincipalDirectory;
use support::TempDir;

/// The password that the fixture verifier accepts.
const PASSWORD: &str = "correct horse battery staple";

/// The salt of the fixture verifier.
const SALT: &[u8] = b"the fixture salt";

/// Returns a PHC verifier for the fixture password.
fn verifier() -> String {
    carozo_crypto::hash_password(PASSWORD.as_bytes(), SALT).expect("the fixture verifier mints")
}

/// Returns a document that registers one principal whose verifier is `path`.
fn document(path: &Path, accept: bool) -> String {
    format!(
        "[server]\nlisten = \"127.0.0.1:0\"\nissuer = \"https://127.0.0.1:8080\"\n\
         \n[policy]\naccess_token_lifetime_seconds = 300\nrefresh_token_lifetime_seconds = 86400\n\
         authorization_code_lifetime_seconds = 60\nid_token_lifetime_seconds = 300\n\
         \n[keys]\ndirectory = \"unused-keys\"\nactive = \"es256-fixture\"\n\
         accept_fixture_key = false\n\
         \n[tls]\ncertificate = \"fixtures/tls/dev-certificate.pem\"\n\
         key = \"fixtures/tls/dev-key.pem\"\naccept_fixture_key = true\n\
         \n[principals]\naccept_fixture_credential = {accept}\n\
         \n[[principals.accounts]]\nsubject = \"demo\"\nname = \"demo\"\n\
         verifier = \"{}\"\n",
        path.display()
    )
}

/// Returns the principals configuration of one account at one mode.
fn account(directory: &TempDir, mode: u32, accept: bool) -> persica_server::config::Config {
    let path = directory.write("demo.phc", &format!("{}\n", verifier()), mode);
    persica_server::config::Config::parse(Path::new("test.toml"), &document(&path, accept))
        .expect("the document is valid")
}

#[test]
fn a_verifier_at_owner_only_mode_loads() {
    let directory = TempDir::new("accounts-0600");
    let config = account(&directory, 0o600, true);
    let records = accounts::load(config.principals()).expect("the verifier loads");

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0.id().as_str(), "demo");
    assert_eq!(records[0].0.name().as_str(), "demo");
    let directory = MemoryPrincipalDirectory::new(records).expect("the directory accepts one");
    let _ = directory;
}

#[test]
fn a_verifier_that_a_second_account_can_read_is_refused() {
    for mode in [0o644, 0o640, 0o604, 0o666] {
        let directory = TempDir::new("accounts-shared");
        let config = account(&directory, mode, true);
        let error = accounts::load(config.principals()).expect_err("the mode is refused");
        match &error {
            AccountError::Shared { mode: refused, .. } => assert_eq!(*refused, mode),
            other => panic!("the refusal is {other:?}"),
        }
        let message = error.to_string();
        assert!(message.contains(&format!("{mode:04o}")), "{message}");
        assert!(message.contains("chmod 600"), "{message}");
    }
}

#[test]
fn the_opt_in_does_not_waive_the_mode_rule() {
    let directory = TempDir::new("accounts-opt-in");
    let config = account(&directory, 0o644, true);
    assert!(
        matches!(
            accounts::load(config.principals()),
            Err(AccountError::Shared { .. })
        ),
        "the third opt-in permits the fixture and does not waive the mode"
    );
}

/// The committed development fixture verifier.
const FIXTURE_VERIFIER: &str = include_str!("../../../fixtures/credentials/demo.phc");

#[test]
fn a_non_fixture_verifier_at_0600_loads_without_the_fixture_opt_in() {
    let directory = TempDir::new("accounts-non-fixture-opt-out");
    let config = account(&directory, 0o600, false);
    let records = accounts::load(config.principals())
        .expect("a non-fixture verifier at 0600 loads without accept_fixture_credential");
    assert_eq!(records.len(), 1);
}

#[test]
fn the_committed_fixture_requires_the_opt_in_and_waives_shared_mode() {
    let directory = TempDir::new("accounts-fixture-opt-out");
    for (name, mode) in [("demo-0600.phc", 0o600), ("demo-0644.phc", 0o644)] {
        let path = directory.write(name, FIXTURE_VERIFIER, mode);
        let refused =
            persica_server::config::Config::parse(Path::new("test.toml"), &document(&path, false))
                .expect("the document is valid");
        let error = accounts::load(refused.principals())
            .expect_err("the committed fixture is refused when the opt-in is false");
        assert!(
            matches!(error, AccountError::FixtureNotAccepted { .. }),
            "mode {mode:04o} produced {error:?}"
        );
        let message = error.to_string();
        assert!(
            message.contains("principals.accept_fixture_credential"),
            "{message}"
        );
        assert!(message.contains(name), "{message}");
    }

    let shared_path = directory.write("demo-shared.phc", FIXTURE_VERIFIER, 0o644);
    let accepted = persica_server::config::Config::parse(
        Path::new("test.toml"),
        &document(&shared_path, true),
    )
    .expect("the document is valid");
    let records = accounts::load(accepted.principals())
        .expect("the committed fixture loads at 0644 when accepted");
    assert_eq!(records.len(), 1);
}

#[test]
fn a_missing_verifier_file_is_refused_by_path() {
    let directory = TempDir::new("accounts-missing");
    let path = directory.path().join("absent.phc");
    let error = accounts::read_verifier(&path).expect_err("the file is missing");
    assert!(matches!(error, AccountError::Missing { .. }));
    assert!(error.to_string().contains("does not exist"), "{error}");
}

#[test]
fn a_document_that_is_not_a_verifier_is_refused_by_path() {
    let directory = TempDir::new("accounts-malformed");
    let path = directory.write("demo.phc", "not a phc string\n", 0o600);
    let error = accounts::read_verifier(&path).expect_err("the value is refused");
    assert!(matches!(error, AccountError::Malformed { .. }));
    assert!(error.to_string().contains("unusable"), "{error}");
}

#[test]
fn the_refusal_carries_no_verifier_byte() {
    let directory = TempDir::new("accounts-redaction");
    let path = directory.write("demo.phc", "not a verifier\n", 0o600);
    let error = accounts::read_verifier(&path).expect_err("the value is refused");
    let rendered = format!("{error} {error:?}");
    assert!(!rendered.contains("not a verifier"), "{rendered}");
}
