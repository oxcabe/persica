//! Independent client interoperability tests.
//!
//! The library in this file is not the implementation under test. It parses the
//! served bytes into its own types and compares every typed field with the
//! expected discovery and key set contract.
//!
//! The live check delegates to [`persica_testkit::suites::interop::run`] and
//! remains ignored during offline unit test runs. The wrong-type test reads no
//! socket and runs in the default test suite.

use std::env;
use std::path::Path;

use openidconnect::core::CoreProviderMetadata;
use persica_testkit::suites::interop;

#[test]
#[ignore = "needs PERSICA_TEST_BASE_URL and PERSICA_TEST_CA"]
fn an_independent_client_parses_the_document_and_the_key_set() {
    let base = env::var("PERSICA_TEST_BASE_URL")
        .expect("the runner sets PERSICA_TEST_BASE_URL before running this test");
    let trust = env::var("PERSICA_TEST_CA")
        .expect("the runner sets PERSICA_TEST_CA to the certificate to trust");
    interop::run(&base, Path::new(&trust))
        .expect("the independent client verifies the discovery document and key set");
}

#[test]
fn the_independent_client_refuses_a_document_with_a_member_of_the_wrong_type() {
    let text = include_str!("../corpus/metadata-wrong-type.json");
    let outcome = serde_json::from_str::<CoreProviderMetadata>(text);
    assert!(
        outcome.is_err(),
        "the client refuses a document whose response_types_supported is a string"
    );
}
