//! The independent token reader in both directions.
//!
//! Every case builds a token in memory with the committed fixture key and asks
//! the reader to state its assertions, so a rule is exercised without a socket
//! and without a committed token for the positive direction.

use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey};
use persica_testkit::token::{self, Expected};
use serde_json::Value;

/// The issuer that the sample configuration publishes.
const ISSUER: &str = "https://127.0.0.1:8080";

/// The client that the sample configuration registers.
const CLIENT_ID: &str = "sample-app";

/// The scope that the sample configuration registers.
const SCOPE: &str = "example:read";

/// The audience that the sample configuration registers.
const AUDIENCE: &[&str] = &["https://api.example.test"];

/// The lifetime that the sample configuration sets, in seconds.
const LIFETIME_SECONDS: u64 = 300;

/// The identifier that the committed fixture key carries.
const KEY_ID: &str = "es256-fixture";

/// The issue instant that the cases record.
const ISSUED: u64 = 1_763_856_000;

/// The identifier that the cases record.
const JTI: &str = "token-identifier";

/// Returns the committed fixture key.
fn fixture() -> Es256SigningKey {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/keys/es256-fixture.pem");
    let pem = fs::read_to_string(path).expect("the committed fixture key is readable");
    Es256SigningKey::from_pkcs8_pem(&pem).expect("the committed fixture key parses")
}

/// Returns the key set that the fixture key publishes.
fn key_set(key: &Es256SigningKey) -> Value {
    let (x, y) = key.public_key().coordinates();
    serde_json::json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(x),
            "y": URL_SAFE_NO_PAD.encode(y),
            "use": "sig",
            "alg": "ES256",
            "kid": KEY_ID,
        }],
    })
}

/// Returns the expected values of the sample configuration.
fn expected() -> Expected<'static> {
    Expected {
        issuer: ISSUER,
        audience: AUDIENCE,
        scope: SCOPE,
        client_id: CLIENT_ID,
        lifetime_seconds: LIFETIME_SECONDS,
        now: Some(ISSUED + 10),
        subject: Some("demo"),
    }
}

/// Returns the header that a correct token carries.
fn header() -> String {
    format!(r#"{{"alg":"ES256","kid":"{KEY_ID}","typ":"at+jwt"}}"#)
}

/// Returns the payload that a correct token carries, with one substitution.
fn payload(issue: u64, expires: u64, jti: &str, scope: &str) -> String {
    format!(
        concat!(
            r#"{{"aud":"https://api.example.test","client_id":"{client}","#,
            r#""exp":{expires},"iat":{issue},"iss":"{issuer}","#,
            r#""jti":"{jti}","scope":"{scope}","sub":"demo"}}"#,
        ),
        client = CLIENT_ID,
        issuer = ISSUER,
        expires = expires,
        issue = issue,
        jti = jti,
        scope = scope,
    )
}

/// Builds one compact token from a header and a payload.
fn compact(header: &str, payload: &str, key: &Es256SigningKey) -> String {
    let header = URL_SAFE_NO_PAD.encode(header);
    let payload = URL_SAFE_NO_PAD.encode(payload);
    let input = format!("{header}.{payload}");
    let signature = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// Returns the rules that the reader reported for one token.
fn rules(compact: &str, key: &Es256SigningKey) -> Vec<&'static str> {
    token::check_token(compact, &expected(), &key_set(key))
        .iter()
        .flat_map(|assertion| assertion.failures())
        .map(|failure| failure.rule())
        .collect()
}

#[test]
fn a_correct_token_passes_every_assertion() {
    let key = fixture();
    let token = compact(
        &header(),
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    let assertions = token::check_token(&token, &expected(), &key_set(&key));
    assert_eq!(assertions.len(), 7);
    for assertion in &assertions {
        assert!(
            assertion.passed(),
            "the token must pass {}: {:?}",
            assertion.description(),
            assertion.failures()
        );
    }
}

#[test]
fn an_algorithm_that_is_not_es256_is_refused() {
    let key = fixture();
    let token = compact(
        "{\"alg\":\"none\",\"kid\":\"es256-fixture\",\"typ\":\"at+jwt\"}",
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    assert!(rules(&token, &key).contains(&token::TOKEN_ALG));
}

#[test]
fn a_type_that_is_not_an_access_token_is_refused() {
    let key = fixture();
    let token = compact(
        "{\"alg\":\"ES256\",\"kid\":\"es256-fixture\",\"typ\":\"JWT\"}",
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    assert!(rules(&token, &key).contains(&token::TOKEN_TYPE));
}

#[test]
fn a_key_that_the_set_does_not_publish_is_refused() {
    let key = fixture();
    let token = compact(
        "{\"alg\":\"ES256\",\"kid\":\"another-key\",\"typ\":\"at+jwt\"}",
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    assert!(rules(&token, &key).contains(&token::TOKEN_KID));
}

#[test]
fn a_signature_from_another_key_is_refused() {
    let published = fixture();
    let foreign = Es256SigningKey::from_scalar([7_u8; 32]).expect("a scalar below the order");
    let token = compact(
        &header(),
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &foreign,
    );
    assert!(rules(&token, &published).contains(&token::TOKEN_SIGNATURE));
}

#[test]
fn a_payload_that_signing_did_not_cover_is_refused() {
    let key = fixture();
    let signed = payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE);
    let token = compact(&header(), &signed, &key);
    // Replace the payload with a re-encoding of the same value. The signature
    // covers the received bytes, so a reader that rebuilds the input from the
    // parsed form is the only reader that accepts this token.
    let mut parts = token.split('.');
    let header = parts.next().expect("a header segment");
    let payload = parts.next().expect("a payload segment");
    let signature = parts.next().expect("a signature segment");
    let re_encoded = signed.replacen("\"jti\":", "\"jti\": ", 1);
    let re_encoded = URL_SAFE_NO_PAD.encode(re_encoded);
    assert_ne!(re_encoded, payload);
    let altered = format!("{header}.{re_encoded}.{signature}");
    assert!(rules(&altered, &key).contains(&token::TOKEN_PAYLOAD_ENCODING));
}

#[test]
fn a_padded_segment_is_refused() {
    let key = fixture();
    let token = compact(
        &header(),
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    let padded = format!("{token}=");
    assert!(rules(&padded, &key).contains(&token::TOKEN_FORM));
}

#[test]
fn a_claim_that_differs_from_the_configuration_is_refused() {
    let key = fixture();
    let cases: [(&str, String, &'static str); 4] = [
        (
            "another issuer",
            payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE)
                .replace(ISSUER, "https://issuer.example"),
            token::TOKEN_ISSUER,
        ),
        (
            "another audience",
            payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE)
                .replace(AUDIENCE[0], "https://other.example.test"),
            token::TOKEN_AUDIENCE,
        ),
        (
            "another scope",
            payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, "example:write"),
            token::TOKEN_SCOPE,
        ),
        (
            "another lifetime",
            payload(ISSUED, ISSUED + LIFETIME_SECONDS + 1, JTI, SCOPE),
            token::TOKEN_LIFETIME,
        ),
    ];
    for (label, claims, rule) in cases {
        let token = compact(&header(), &claims, &key);
        let reported = rules(&token, &key);
        assert!(reported.contains(&rule), "{label}: {reported:?}");
    }
}

#[test]
fn a_token_without_an_identifier_is_refused() {
    let key = fixture();
    let token = compact(
        &header(),
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, "", SCOPE),
        &key,
    );
    assert!(rules(&token, &key).contains(&token::TOKEN_JTI));
}

#[test]
fn the_claims_reader_returns_the_payload_of_a_correct_token() {
    let key = fixture();
    let token = compact(
        &header(),
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    let claims = token::parse_claims(&token).expect("the payload is a JSON object");
    assert_eq!(claims.get("jti").and_then(Value::as_str), Some(JTI));
}

#[test]
fn missing_or_invalid_header_and_claims_fail_every_dependent_assertion() {
    let key = fixture();
    let bad_header_and_claims = compact("not-json", "[]", &key);
    let assertions = token::check_token(&bad_header_and_claims, &expected(), &key_set(&key));
    assert_eq!(assertions.len(), 7);
    assert!(assertions[0].passed(), "the segment framing itself passed");
    for assertion in &assertions[1..] {
        assert!(
            !assertion.passed(),
            "dependent assertion '{}' must not false-pass when header or claims fail to parse",
            assertion.description()
        );
    }

    let missing_kid = compact(
        r#"{"alg":"ES256","typ":"at+jwt"}"#,
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    let assertions = token::check_token(&missing_kid, &expected(), &key_set(&key));
    assert!(
        !assertions[3].passed(),
        "the signature assertion must fail explicitly when kid is absent"
    );
}

#[test]
fn duplicate_json_keys_in_header_or_payload_are_refused() {
    let key = fixture();
    let dup_header = compact(
        r#"{"alg":"ES256","alg":"none","kid":"es256-fixture","typ":"at+jwt"}"#,
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    assert!(rules(&dup_header, &key).contains(&token::TOKEN_HEADER));

    let escaped_dup_header = compact(
        r#"{"alg":"ES256","\u0061lg":"ES256","kid":"es256-fixture","typ":"at+jwt"}"#,
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    assert!(rules(&escaped_dup_header, &key).contains(&token::TOKEN_HEADER));

    let dup_payload = compact(
        &header(),
        &format!(
            r#"{{"aud":"https://api.example.test","client_id":"{CLIENT_ID}","exp":{},"iat":{ISSUED},"iss":"{ISSUER}","jti":"{JTI}","scope":"{SCOPE}","sub":"attacker","sub":"demo"}}"#,
            ISSUED + LIFETIME_SECONDS
        ),
        &key,
    );
    assert!(rules(&dup_payload, &key).contains(&token::TOKEN_CLAIMS));
    assert!(token::parse_claims(&dup_payload).is_none());
}

#[test]
fn b64_false_and_embedded_key_headers_are_refused() {
    let key = fixture();
    let claims = payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE);
    for bad_header in [
        r#"{"alg":"ES256","b64":false,"kid":"es256-fixture","typ":"at+jwt"}"#,
        r#"{"alg":"ES256","jwk":{"kty":"EC"},"kid":"es256-fixture","typ":"at+jwt"}"#,
        r#"{"alg":"ES256","jku":"https://attacker.example/jwks","kid":"es256-fixture","typ":"at+jwt"}"#,
        r#"{"alg":"ES256","x5u":"https://attacker.example/cert","kid":"es256-fixture","typ":"at+jwt"}"#,
        r#"{"alg":"ES256","x5c":["AAAA"],"kid":"es256-fixture","typ":"at+jwt"}"#,
    ] {
        let token = compact(bad_header, &claims, &key);
        assert!(
            rules(&token, &key).contains(&token::TOKEN_HEADER),
            "header {bad_header} must fail token.header"
        );
    }
}

#[test]
fn freshness_and_subject_expectations_are_enforced() {
    let key = fixture();
    let token = compact(
        &header(),
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );

    let expired_expected = Expected {
        now: Some(ISSUED + LIFETIME_SECONDS),
        ..expected()
    };
    let failures: Vec<&'static str> = token::check_token(&token, &expired_expected, &key_set(&key))
        .iter()
        .flat_map(|assertion| assertion.failures())
        .map(|failure| failure.rule())
        .collect();
    assert!(failures.contains(&token::TOKEN_LIFETIME));

    let future_iat_expected = Expected {
        now: Some(ISSUED - 61),
        ..expected()
    };
    let failures: Vec<&'static str> =
        token::check_token(&token, &future_iat_expected, &key_set(&key))
            .iter()
            .flat_map(|assertion| assertion.failures())
            .map(|failure| failure.rule())
            .collect();
    assert!(failures.contains(&token::TOKEN_LIFETIME));

    let wrong_subject_expected = Expected {
        subject: Some("another-principal"),
        ..expected()
    };
    let failures: Vec<&'static str> =
        token::check_token(&token, &wrong_subject_expected, &key_set(&key))
            .iter()
            .flat_map(|assertion| assertion.failures())
            .map(|failure| failure.rule())
            .collect();
    assert!(failures.contains(&token::TOKEN_SUBJECT));
}

#[test]
fn duplicate_kid_and_malformed_jwks_entries_are_refused() {
    let key = fixture();
    let token = compact(
        &header(),
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    let (x, y) = key.public_key().coordinates();
    let base_entry = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
        "use": "sig",
        "alg": "ES256",
        "kid": KEY_ID,
    });

    let duplicate_kid_jwks =
        serde_json::json!({ "keys": [base_entry.clone(), base_entry.clone()] });
    let failures: Vec<&'static str> = token::check_token(&token, &expected(), &duplicate_kid_jwks)
        .iter()
        .flat_map(|assertion| assertion.failures())
        .map(|failure| failure.rule())
        .collect();
    assert!(failures.contains(&token::TOKEN_KID));

    let mut private_entry = base_entry.clone();
    private_entry["d"] = Value::String("AA".to_owned());
    let private_jwks = serde_json::json!({ "keys": [private_entry] });
    let failures: Vec<&'static str> = token::check_token(&token, &expected(), &private_jwks)
        .iter()
        .flat_map(|assertion| assertion.failures())
        .map(|failure| failure.rule())
        .collect();
    assert!(failures.contains(&token::TOKEN_KEY));

    let mut wrong_kty = base_entry.clone();
    wrong_kty["kty"] = Value::String("RSA".to_owned());
    let wrong_kty_jwks = serde_json::json!({ "keys": [wrong_kty] });
    let failures: Vec<&'static str> = token::check_token(&token, &expected(), &wrong_kty_jwks)
        .iter()
        .flat_map(|assertion| assertion.failures())
        .map(|failure| failure.rule())
        .collect();
    assert!(failures.contains(&token::TOKEN_KEY));
}

/// The identifier that the Ed25519 test key carries.
const ED25519_KEY_ID: &str = "ed25519-fixture";

/// Returns the Ed25519 test signing key.
fn ed25519_fixture() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed([0x2A; 32])
}

/// Returns the key set that the Ed25519 key publishes.
fn ed25519_key_set(key: &Ed25519SigningKey) -> Value {
    let x = key.public_key().as_bytes();
    serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "x": URL_SAFE_NO_PAD.encode(x),
            "use": "sig",
            "alg": "Ed25519",
            "kid": ED25519_KEY_ID,
        }],
    })
}

/// Returns the header that a correct Ed25519 access token carries.
fn ed25519_header() -> String {
    format!(r#"{{"alg":"Ed25519","kid":"{ED25519_KEY_ID}","typ":"at+jwt"}}"#)
}

/// Builds one compact Ed25519 token from a header and a payload.
fn compact_ed25519(header: &str, payload: &str, key: &Ed25519SigningKey) -> String {
    let header = URL_SAFE_NO_PAD.encode(header);
    let payload = URL_SAFE_NO_PAD.encode(payload);
    let input = format!("{header}.{payload}");
    let signature = key.sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// Returns the failure rules reported for `compact` against `jwks`.
fn rules_for(compact: &str, jwks: &Value) -> Vec<&'static str> {
    token::check_token(compact, &expected(), jwks)
        .iter()
        .flat_map(|assertion| assertion.failures())
        .map(|failure| failure.rule())
        .collect()
}

#[test]
fn a_correct_ed25519_token_passes_every_assertion() {
    let key = ed25519_fixture();
    let token = compact_ed25519(
        &ed25519_header(),
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    let assertions = token::check_token(&token, &expected(), &ed25519_key_set(&key));
    assert_eq!(assertions.len(), 7);
    for assertion in &assertions {
        assert!(
            assertion.passed(),
            "the Ed25519 token must pass {}: {:?}",
            assertion.description(),
            assertion.failures()
        );
    }
}

#[test]
fn deprecated_polymorphic_eddsa_header_is_refused() {
    let key = ed25519_fixture();
    let token = compact_ed25519(
        &format!(r#"{{"alg":"EdDSA","kid":"{ED25519_KEY_ID}","typ":"at+jwt"}}"#),
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );
    let assertions = token::check_token(&token, &expected(), &ed25519_key_set(&key));
    assert!(
        !assertions[1].passed(),
        "the algorithm assertion must reject deprecated EdDSA"
    );
    assert!(
        !assertions[3].passed(),
        "the signature assertion must not pass when header alg is deprecated EdDSA"
    );
    assert!(rules_for(&token, &ed25519_key_set(&key)).contains(&token::TOKEN_ALG));
}

#[test]
fn algorithm_and_jwk_mismatches_are_refused() {
    let es_key = fixture();
    let ed_key = ed25519_fixture();
    let claims = payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE);

    // ES256 header paired with an OKP JWK under the same kid.
    let es_token = compact(
        &format!(r#"{{"alg":"ES256","kid":"{ED25519_KEY_ID}","typ":"at+jwt"}}"#),
        &claims,
        &es_key,
    );
    assert!(rules_for(&es_token, &ed25519_key_set(&ed_key)).contains(&token::TOKEN_KEY));

    // Ed25519 header paired with an EC P-256 JWK under the same kid.
    let ed_token = compact_ed25519(
        &format!(r#"{{"alg":"Ed25519","kid":"{KEY_ID}","typ":"at+jwt"}}"#),
        &claims,
        &ed_key,
    );
    assert!(rules_for(&ed_token, &key_set(&es_key)).contains(&token::TOKEN_KEY));

    // Ed25519 header paired with an OKP JWK that declares alg EdDSA.
    let mut mismatched_jwk_alg = ed25519_key_set(&ed_key);
    mismatched_jwk_alg["keys"][0]["alg"] = Value::String("EdDSA".to_owned());
    let valid_ed_token = compact_ed25519(&ed25519_header(), &claims, &ed_key);
    assert!(rules_for(&valid_ed_token, &mismatched_jwk_alg).contains(&token::TOKEN_KEY));
}

#[test]
fn okp_jwk_with_forbidden_y_or_private_member_is_refused() {
    let key = ed25519_fixture();
    let token = compact_ed25519(
        &ed25519_header(),
        &payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE),
        &key,
    );

    let mut with_y = ed25519_key_set(&key);
    with_y["keys"][0]["y"] = Value::String(URL_SAFE_NO_PAD.encode([0x11_u8; 32]));
    assert!(rules_for(&token, &with_y).contains(&token::TOKEN_KEY));

    let mut with_d = ed25519_key_set(&key);
    with_d["keys"][0]["d"] = Value::String(URL_SAFE_NO_PAD.encode([0x22_u8; 32]));
    assert!(rules_for(&token, &with_d).contains(&token::TOKEN_KEY));
}

#[test]
fn corrupted_or_foreign_ed25519_signatures_are_refused() {
    let published = ed25519_fixture();
    let foreign = Ed25519SigningKey::from_seed([0x7B; 32]);
    let claims = payload(ISSUED, ISSUED + LIFETIME_SECONDS, JTI, SCOPE);

    let foreign_token = compact_ed25519(&ed25519_header(), &claims, &foreign);
    assert!(
        rules_for(&foreign_token, &ed25519_key_set(&published)).contains(&token::TOKEN_SIGNATURE)
    );

    let valid_token = compact_ed25519(&ed25519_header(), &claims, &published);
    let mut parts = valid_token.split('.');
    let h = parts.next().expect("header");
    let p = parts.next().expect("payload");
    let sig_b64 = parts.next().expect("signature");
    let mut sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).expect("valid signature");
    sig_bytes[0] ^= 0x01;
    let corrupted = format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig_bytes));
    assert!(rules_for(&corrupted, &ed25519_key_set(&published)).contains(&token::TOKEN_SIGNATURE));

    let re_encoded = claims.replacen("\"jti\":", "\"jti\": ", 1);
    let re_encoded_b64 = URL_SAFE_NO_PAD.encode(re_encoded);
    assert_ne!(re_encoded_b64, p);
    let altered = format!("{h}.{re_encoded_b64}.{sig_b64}");
    assert!(
        rules_for(&altered, &ed25519_key_set(&published)).contains(&token::TOKEN_PAYLOAD_ENCODING)
    );
}
