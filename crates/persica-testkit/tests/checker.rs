//! The positive direction of the checker, and the rules that a document
//! without a socket can exercise.

use persica_testkit::check::{
    DOCUMENT_CONTENT_TYPE, DOCUMENT_STATUS, JWKS_COORDINATE, METADATA_ENDPOINT_ORIGIN,
    METADATA_ENDPOINT_UNDEFINED, METADATA_ISSUER_SCHEME, METADATA_MEMBER_TYPE,
    METADATA_WELL_KNOWN_MISMATCH, check_document_response, check_endpoint_status, check_key_set,
    check_metadata, check_well_known, metadata_assertions,
};
use serde_json::Value;

/// The issuer that the sample configuration publishes.
const ISSUER: &str = "https://127.0.0.1:8080";

/// The document that the server publishes, member for member and in the order
/// that the core renders it.
const PUBLISHED_METADATA: &str = concat!(
    r#"{"issuer":"https://127.0.0.1:8080","#,
    r#""authorization_endpoint":"https://127.0.0.1:8080/oauth2/authorize","#,
    r#""pushed_authorization_request_endpoint":"https://127.0.0.1:8080/oauth2/par","#,
    r#""token_endpoint":"https://127.0.0.1:8080/oauth2/token","#,
    r#""revocation_endpoint":"https://127.0.0.1:8080/oauth2/revoke","#,
    r#""introspection_endpoint":"https://127.0.0.1:8080/oauth2/introspect","#,
    r#""userinfo_endpoint":"https://127.0.0.1:8080/oauth2/userinfo","#,
    r#""end_session_endpoint":"https://127.0.0.1:8080/oauth2/session/end","#,
    r#""jwks_uri":"https://127.0.0.1:8080/oauth2/jwks","#,
    r#""response_types_supported":["code"],"#,
    r#""response_modes_supported":["query"],"#,
    r#""grant_types_supported":["authorization_code","refresh_token","client_credentials"],"#,
    r#""token_endpoint_auth_methods_supported":["none","client_secret_basic","private_key_jwt"],"#,
    r#""token_endpoint_auth_signing_alg_values_supported":["ES256","Ed25519"],"#,
    r#""revocation_endpoint_auth_methods_supported":["none","client_secret_basic","private_key_jwt"],"#,
    r#""revocation_endpoint_auth_signing_alg_values_supported":["ES256","Ed25519"],"#,
    r#""introspection_endpoint_auth_methods_supported":["client_secret_basic","private_key_jwt"],"#,
    r#""introspection_endpoint_auth_signing_alg_values_supported":["ES256","Ed25519"],"#,
    r#""dpop_signing_alg_values_supported":["ES256","Ed25519"],"#,
    r#""require_pushed_authorization_requests":false,"#,
    r#""code_challenge_methods_supported":["S256"],"#,
    r#""scopes_supported":["openid"],"#,
    r#""claims_supported":["sub","iss","aud","exp","iat","name","email","email_verified","auth_time","nonce","acr","amr"],"#,
    r#""acr_values_supported":["urn:carozo:acr:1","urn:carozo:acr:2"],"#,
    r#""subject_types_supported":["public"],"#,
    r#""id_token_signing_alg_values_supported":["ES256"],"#,
    r#""authorization_response_iss_parameter_supported":true}"#,
);

/// The key set that the server publishes, with the fixture key as its one
/// entry. The coordinates are public material and they are the values that the
/// committed fixture key derives.
const PUBLISHED_KEY_SET: &str = concat!(
    r#"{"keys":[{"kty":"EC","crv":"P-256","#,
    r#""x":"HH1esLMp-8NVFtsLzMloyRgY_WZgskdiJJKz4fx00E4","#,
    r#""y":"jS7lzj34LsVp-23cPAWoL3BIqecEHfyoIWXJ3CXlepk","#,
    r#""use":"sig","alg":"ES256","kid":"es256-fixture"}]}"#,
);

#[test]
fn the_checker_accepts_the_document_that_the_server_publishes() {
    let document: Value =
        serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
    assert_eq!(check_metadata(&document, ISSUER), Vec::new());
    let assertions = metadata_assertions(&document, ISSUER);
    assert!(
        assertions.iter().all(|assertion| assertion.passed()),
        "every metadata assertion passes for the published document"
    );
}

#[test]
fn the_checker_accepts_the_key_set_that_the_server_publishes() {
    let set: Value = serde_json::from_str(PUBLISHED_KEY_SET).expect("the published set is JSON");
    assert_eq!(check_key_set(&set, &["ES256"]), Vec::new());
}

#[test]
fn the_checker_reports_a_key_algorithm_that_the_document_does_not_list() {
    let set: Value = serde_json::from_str(PUBLISHED_KEY_SET).expect("the published set is JSON");
    let failures = check_key_set(&set, &["RS256"]);
    assert!(
        failures
            .iter()
            .any(|failure| failure.rule() == "jwks.member-value"),
        "a key whose algorithm the document does not list fails"
    );
}

#[test]
fn the_checker_reports_a_list_member_with_the_wrong_type() {
    let mut document: Value =
        serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
    document["scopes_supported"] = Value::String("openid".to_owned());
    let failures = check_metadata(&document, ISSUER);
    assert!(
        failures
            .iter()
            .any(|failure| failure.rule() == METADATA_MEMBER_TYPE)
    );
}

#[test]
fn the_checker_reports_an_issuer_with_a_query() {
    let mut document: Value =
        serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
    document["issuer"] = Value::String(format!("{ISSUER}?tenant=one"));
    let failures = check_metadata(&document, &format!("{ISSUER}?tenant=one"));
    assert!(
        failures
            .iter()
            .any(|failure| failure.rule() == "metadata.issuer-form"),
        "an issuer with a query fails the form rule"
    );
}

#[test]
fn the_checker_accepts_an_https_issuer_off_loopback() {
    let mut document: Value =
        serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
    let issuer = "https://issuer.example.com";
    document["issuer"] = Value::String(issuer.to_owned());
    document["authorization_endpoint"] = Value::String(format!("{issuer}/oauth2/authorize"));
    document["pushed_authorization_request_endpoint"] =
        Value::String(format!("{issuer}/oauth2/par"));
    document["token_endpoint"] = Value::String(format!("{issuer}/oauth2/token"));
    document["revocation_endpoint"] = Value::String(format!("{issuer}/oauth2/revoke"));
    document["introspection_endpoint"] = Value::String(format!("{issuer}/oauth2/introspect"));
    document["userinfo_endpoint"] = Value::String(format!("{issuer}/oauth2/userinfo"));
    document["end_session_endpoint"] = Value::String(format!("{issuer}/oauth2/session/end"));
    document["jwks_uri"] = Value::String(format!("{issuer}/oauth2/jwks"));
    assert_eq!(check_metadata(&document, issuer), Vec::new());
}

#[test]
fn the_checker_reports_a_document_from_another_issuer() {
    let document: Value =
        serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
    let failures = check_metadata(&document, "https://127.0.0.1:9090");
    assert!(
        failures
            .iter()
            .any(|failure| failure.rule() == "metadata.issuer-mismatch"),
        "the mix-up rule compares the published issuer with the requested issuer"
    );
}

#[test]
fn the_checker_reports_two_well_known_paths_that_disagree() {
    assert_eq!(check_well_known(b"{}", b"{}"), Vec::new());
    let failures = check_well_known(b"{}", b"[]");
    assert_eq!(
        failures
            .iter()
            .map(|failure| failure.rule())
            .collect::<Vec<_>>(),
        vec![METADATA_WELL_KNOWN_MISMATCH]
    );
}

#[test]
fn the_checker_accepts_the_defined_endpoint_answers() {
    assert_eq!(
        check_endpoint_status("authorization_endpoint", 400),
        Vec::new()
    );
    assert_eq!(check_endpoint_status("token_endpoint", 405), Vec::new());
    assert_eq!(check_endpoint_status("jwks_uri", 200), Vec::new());
}

#[test]
fn the_checker_reports_an_undefined_endpoint_answer() {
    for status in [404, 500, 503] {
        let failures = check_endpoint_status("authorization_endpoint", status);
        assert_eq!(
            failures
                .iter()
                .map(|failure| failure.rule())
                .collect::<Vec<_>>(),
            vec![METADATA_ENDPOINT_UNDEFINED],
            "status {status} is not a defined answer"
        );
    }
}

#[test]
fn the_checker_requires_a_json_media_type() {
    assert_eq!(
        check_document_response("the document", 200, Some("application/json; charset=utf-8")),
        Vec::new()
    );
    let failures = check_document_response("the document", 200, Some("text/html"));
    assert_eq!(
        failures
            .iter()
            .map(|failure| failure.rule())
            .collect::<Vec<_>>(),
        vec![DOCUMENT_CONTENT_TYPE]
    );
    let failures = check_document_response("the document", 404, None);
    assert_eq!(
        failures
            .iter()
            .map(|failure| failure.rule())
            .collect::<Vec<_>>(),
        vec![DOCUMENT_STATUS, DOCUMENT_CONTENT_TYPE]
    );
}

#[test]
fn the_checker_refuses_a_cleartext_issuer() {
    // The server refuses every `http` issuer, so the check must refuse one on
    // every host too. A loopback host carries no exception.
    for cleartext in ["http://127.0.0.1:8080", "http://localhost:8080"] {
        let mut document: Value =
            serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
        document["issuer"] = Value::String(cleartext.to_owned());
        let failures = check_metadata(&document, cleartext);
        assert!(
            failures
                .iter()
                .any(|failure| failure.rule() == METADATA_ISSUER_SCHEME),
            "the issuer {cleartext} is cleartext, so the scheme rule fails: {:?}",
            failures
                .iter()
                .map(|failure| failure.rule())
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn endpoint_origins_compares_against_the_requested_issuer_not_the_document_issuer() {
    let mut document: Value =
        serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
    let foreign = "https://attacker.example";
    document["issuer"] = Value::String(foreign.to_owned());
    document["authorization_endpoint"] = Value::String(format!("{foreign}/oauth2/authorize"));
    document["token_endpoint"] = Value::String(format!("{foreign}/oauth2/token"));
    document["jwks_uri"] = Value::String(format!("{foreign}/oauth2/jwks"));

    let failures = check_metadata(&document, ISSUER);
    assert!(
        failures
            .iter()
            .any(|failure| failure.rule() == METADATA_ENDPOINT_ORIGIN),
        "endpoints matching a spoofed document issuer must still fail origin validation against the requested issuer"
    );
}

#[test]
fn the_checker_validates_pkce_and_iss_parameter_metadata_types() {
    let mut bad_pkce: Value =
        serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
    bad_pkce["code_challenge_methods_supported"] = Value::String("S256".to_owned());
    assert!(
        check_metadata(&bad_pkce, ISSUER)
            .iter()
            .any(|failure| failure.rule() == METADATA_MEMBER_TYPE)
    );

    let mut bad_iss_flag: Value =
        serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
    bad_iss_flag["authorization_response_iss_parameter_supported"] =
        Value::String("true".to_owned());
    assert!(
        check_metadata(&bad_iss_flag, ISSUER)
            .iter()
            .any(|failure| failure.rule() == METADATA_MEMBER_TYPE)
    );

    let mut bad_par_flag: Value =
        serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
    bad_par_flag["require_pushed_authorization_requests"] = Value::String("false".to_owned());
    assert!(
        check_metadata(&bad_par_flag, ISSUER)
            .iter()
            .any(|failure| failure.rule() == METADATA_MEMBER_TYPE)
    );

    let mut bad_dpop_algs: Value =
        serde_json::from_str(PUBLISHED_METADATA).expect("the published document is JSON");
    bad_dpop_algs["dpop_signing_alg_values_supported"] = Value::Array(Vec::new());
    assert!(
        check_metadata(&bad_dpop_algs, ISSUER)
            .iter()
            .any(|failure| failure.rule() == METADATA_MEMBER_TYPE)
    );
}

#[test]
fn the_checker_refuses_an_off_curve_p256_point_in_jwks() {
    let mut set: Value =
        serde_json::from_str(PUBLISHED_KEY_SET).expect("the published set is JSON");
    set["keys"][0]["y"] = Value::String("jS7lzj34LsVp-23cPAWoL3BIqecEHfyoIWXJ3CXlepo".to_owned());
    let failures = check_key_set(&set, &["ES256"]);
    assert!(
        failures
            .iter()
            .any(|failure| failure.rule() == JWKS_COORDINATE),
        "an off-curve P-256 coordinate pair must fail jwks.coordinate"
    );
}
