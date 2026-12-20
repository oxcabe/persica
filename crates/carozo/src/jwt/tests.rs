use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::audience::Audience;
use crate::authorization_details::AuthorizationDetails;
use crate::client::ClientIdentifier;
use crate::entropy::TokenId;
use crate::external_key::{ExternalAlgorithm, ExternalKeySet};
use crate::federation::{ExternalIssuerUrl, TrustedIssuer, TrustedIssuerId};
use crate::grant::{ActorChain, TokenSubject};
use crate::issuer::Issuer;
use crate::key::{Algorithm, ClientPublicKeySet, JwkThumbprint, KeyId, PublicKey, PublicKeySet};
use crate::mfa::{Acr, AuthStrength};
use crate::mtls::{CertThumbprint, ConfirmationClaim};
use crate::principal::PrincipalId;
use crate::scope::Scope;
use crate::session::Nonce;
use crate::time::{Lifetime, Timestamp};

use super::external::is_forbidden_external_typ;
use super::*;

fn sign_sample_access(
    key: &carozo_crypto::Es256SigningKey,
    kid: &KeyId,
    issuer: &Issuer,
) -> (String, PublicKeySet, TokenId, Timestamp) {
    let (x, y) = key.public_key().coordinates();
    let keys = PublicKeySet::single(PublicKey::es256(kid.clone(), x, y).unwrap());
    let token_id = TokenId::from_bytes([7u8; 16]);
    let client_id = ClientIdentifier::parse_protocol("sample-app").unwrap();
    let subject = TokenSubject::Principal(PrincipalId::parse("demo").unwrap());
    let scope = Scope::parse("example:read").unwrap();
    let audience = Audience::parse(&["https://api.example.test"]).unwrap();
    let iat = Timestamp::from_millis(1_700_000_000_000);
    let exp = iat.checked_add(Lifetime::from_millis(300_000)).unwrap();
    let input = access_token_signing_input(&AccessTokenClaims {
        subject: &subject,
        client_id: &client_id,
        audience: &audience,
        effective_scope: &scope,
        authorization_details: None,
        auth_time: None,
        auth_strength: None,
        token_id,
        issuer,
        key: kid,
        algorithm: Algorithm::Es256,
        issued_at: iat,
        expires_at: exp,
        confirmation: None,
        actor_chain: None,
    })
    .unwrap();
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    (format!("{input}.{sig}"), keys, token_id, iat)
}

#[test]
fn verify_access_token_enforces_expiry_and_rejects_forgeries() {
    let signing = carozo_crypto::Es256SigningKey::from_scalar([9u8; 32]).unwrap();
    let kid = KeyId::parse("test-key").unwrap();
    let issuer = Issuer::parse("https://issuer.example").unwrap();
    let (compact, keys, token_id, iat) = sign_sample_access(&signing, &kid, &issuer);

    let now = Timestamp::from_millis(iat.as_millis() + 60_000);
    let verified = VerifiedAccessToken::verify(&compact, &issuer, &keys, now).expect("valid");
    assert_eq!(verified.jti(), &token_id);
    assert_eq!(verified.subject(), "demo");
    assert_eq!(verified.client_id().as_str(), "sample-app");
    assert_eq!(verified.scope().to_string(), "example:read");
    assert_eq!(verified.cnf_jkt(), None);

    // Access token with `cnf.jkt` verifies and exposes the thumbprint.
    let jkt = JwkThumbprint::parse("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I").unwrap();
    let client_id = ClientIdentifier::parse_protocol("sample-app").unwrap();
    let subject = TokenSubject::Principal(PrincipalId::parse("demo").unwrap());
    let scope = Scope::parse("example:read").unwrap();
    let audience = Audience::parse(&["https://api.example.test"]).unwrap();
    let exp = iat.checked_add(Lifetime::from_millis(300_000)).unwrap();
    let bound_cnf = ConfirmationClaim::DpopJkt(jkt.clone());
    let bound_input = access_token_signing_input(&AccessTokenClaims {
        subject: &subject,
        client_id: &client_id,
        audience: &audience,
        effective_scope: &scope,
        authorization_details: None,
        auth_time: None,
        auth_strength: None,
        token_id,
        issuer: &issuer,
        key: &kid,
        algorithm: Algorithm::Es256,
        issued_at: iat,
        expires_at: exp,
        confirmation: Some(&bound_cnf),
        actor_chain: None,
    })
    .unwrap();
    let bound_sig = URL_SAFE_NO_PAD.encode(signing.sign(bound_input.as_bytes()));
    let bound_token =
        VerifiedAccessToken::verify(&format!("{bound_input}.{bound_sig}"), &issuer, &keys, now)
            .expect("valid bound access token");
    assert_eq!(bound_token.cnf_jkt(), Some(&jkt));

    // Malformed `cnf` claim (non-object or invalid jkt) fails with MalformedClaims.
    let bad_cnf_payload = URL_SAFE_NO_PAD.encode(
        br#"{"iss":"https://issuer.example","exp":1700000300,"aud":"https://api.example.test","sub":"demo","client_id":"sample-app","iat":1700000000,"jti":"BwcHBwcHBwcHBwcHBwcHBw","cnf":{"jkt":"not-a-thumbprint"}}"#,
    );
    let bad_cnf_input = format!("{}.{bad_cnf_payload}", compact.split('.').next().unwrap());
    let bad_cnf_sig = URL_SAFE_NO_PAD.encode(signing.sign(bad_cnf_input.as_bytes()));
    assert_eq!(
        VerifiedAccessToken::verify(
            &format!("{bad_cnf_input}.{bad_cnf_sig}"),
            &issuer,
            &keys,
            now
        ),
        Err(TokenVerificationError::MalformedClaims)
    );

    // Expired token is rejected by live verify.
    let after_exp = Timestamp::from_millis(iat.as_millis() + 300_000);
    assert_eq!(
        VerifiedAccessToken::verify(&compact, &issuer, &keys, after_exp),
        Err(TokenVerificationError::Expired)
    );

    // Wrong issuer is rejected.
    let other_issuer = Issuer::parse("https://other.example").unwrap();
    assert_eq!(
        VerifiedAccessToken::verify(&compact, &other_issuer, &keys, now),
        Err(TokenVerificationError::IssuerMismatch)
    );

    // Tampered payload is rejected.
    let parts: Vec<&str> = compact.split('.').collect();
    let tampered_payload = URL_SAFE_NO_PAD.encode(
        br#"{"iss":"https://issuer.example","exp":1700000300,"aud":"https://api.example.test","sub":"admin","client_id":"sample-app","iat":1700000000,"jti":"BwcHBwcHBwcHBwcHBwcHBw"}"#,
    );
    let tampered = format!("{}.{}.{}", parts[0], tampered_payload, parts[2]);
    assert_eq!(
        VerifiedAccessToken::verify(&tampered, &issuer, &keys, now),
        Err(TokenVerificationError::SignatureInvalid)
    );

    // alg: none is rejected.
    let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"at+jwt","kid":"test-key"}"#);
    let alg_none = format!("{none_header}.{}.{}", parts[1], parts[2]);
    assert_eq!(
        VerifiedAccessToken::verify(&alg_none, &issuer, &keys, now),
        Err(TokenVerificationError::UnsupportedAlgorithm)
    );

    // Duplicate JSON keys in signed payload are rejected.
    let dup_payload = URL_SAFE_NO_PAD.encode(
        br#"{"iss":"https://issuer.example","iss":"https://issuer.example","exp":1700000300,"aud":"https://api.example.test","sub":"demo","client_id":"sample-app","iat":1700000000,"jti":"BwcHBwcHBwcHBwcHBwcHBw"}"#,
    );
    let dup_input = format!("{}.{dup_payload}", parts[0]);
    let dup_sig = URL_SAFE_NO_PAD.encode(signing.sign(dup_input.as_bytes()));
    assert_eq!(
        VerifiedAccessToken::verify(&format!("{dup_input}.{dup_sig}"), &issuer, &keys, now),
        Err(TokenVerificationError::MalformedClaims)
    );

    // Access token cannot be substituted for an ID token or ID token hint.
    let client = ClientIdentifier::parse_protocol("sample-app").unwrap();
    assert_eq!(
        VerifiedIdToken::verify(&compact, &issuer, &client, &keys, now, None, None),
        Err(TokenVerificationError::WrongTokenType)
    );
    assert_eq!(
        VerifiedIdTokenHint::verify(&compact, &issuer, &keys),
        Err(TokenVerificationError::WrongTokenType)
    );
}

#[test]
fn id_token_witness_validates_ed25519_nonce_at_hash_and_hint_expiry() {
    let ed_key = carozo_crypto::Ed25519SigningKey::from_seed([42u8; 32]);
    let kid = KeyId::parse("ed-2026").unwrap();
    let keys = PublicKeySet::single(
        PublicKey::ed25519(kid.clone(), ed_key.public_key().as_bytes()).unwrap(),
    );
    let issuer = Issuer::parse("https://issuer.example").unwrap();
    let sub = PrincipalId::parse("demo").unwrap();
    let client = ClientIdentifier::parse_protocol("sample-app").unwrap();
    let nonce = Nonce::parse("nonce-12345").unwrap();
    let access_token = "sample.access.token";
    let at_hash = compute_at_hash(Algorithm::Ed25519, access_token);
    let iat = Timestamp::from_millis(1_700_000_000_000);
    let exp = iat.checked_add(Lifetime::from_millis(300_000)).unwrap();
    let auth_time = Timestamp::from_millis(1_699_999_990_000);

    let input = id_token_signing_input(&IdTokenClaims {
        issuer: &issuer,
        subject: &sub,
        client_id: &client,
        key: &kid,
        algorithm: Algorithm::Ed25519,
        issued_at: iat,
        expires_at: exp,
        auth_time,
        auth_strength: AuthStrength::password_and_totp(),
        nonce: Some(&nonce),
        at_hash: Some(&at_hash),
    })
    .unwrap();
    let sig = URL_SAFE_NO_PAD.encode(ed_key.sign(input.as_bytes()));
    let compact = format!("{input}.{sig}");

    let now = Timestamp::from_millis(iat.as_millis() + 5_000);
    let live = VerifiedIdToken::verify(
        &compact,
        &issuer,
        &client,
        &keys,
        now,
        Some(&nonce),
        Some(access_token),
    )
    .expect("valid Ed25519 ID token");
    assert_eq!(live.subject(), &sub);
    assert_eq!(live.client_id(), &client);
    assert_eq!(live.nonce(), Some(&nonce));
    assert_eq!(live.auth_time(), Some(auth_time));
    assert_eq!(live.acr(), Some(Acr::Level2));
    assert_eq!(live.amr(), Some(AuthStrength::password_and_totp().amr()));
    assert_eq!(live.algorithm(), Algorithm::Ed25519);

    // Wrong nonce, wrong access token, and wrong client are rejected.
    let wrong_nonce = Nonce::parse("wrong-nonce").unwrap();
    assert_eq!(
        VerifiedIdToken::verify(
            &compact,
            &issuer,
            &client,
            &keys,
            now,
            Some(&wrong_nonce),
            Some(access_token),
        ),
        Err(TokenVerificationError::NonceMismatch)
    );
    assert_eq!(
        VerifiedIdToken::verify(
            &compact,
            &issuer,
            &client,
            &keys,
            now,
            Some(&nonce),
            Some("different.access.token"),
        ),
        Err(TokenVerificationError::AccessTokenHashMismatch)
    );
    let other_client = ClientIdentifier::parse_protocol("other-app").unwrap();
    assert_eq!(
        VerifiedIdToken::verify(&compact, &issuer, &other_client, &keys, now, None, None),
        Err(TokenVerificationError::AudienceMismatch)
    );

    // After expiry, live ID token verification fails while VerifiedIdTokenHint succeeds.
    let expired_now = Timestamp::from_millis(exp.as_millis() + 60_000);
    assert_eq!(
        VerifiedIdToken::verify(&compact, &issuer, &client, &keys, expired_now, None, None),
        Err(TokenVerificationError::Expired)
    );
    let hint = VerifiedIdTokenHint::verify(&compact, &issuer, &keys)
        .expect("expired OP-issued ID token accepted as logout hint");
    assert_eq!(hint.subject(), &sub);
    assert_eq!(hint.client_id(), &client);
}

#[test]
fn id_token_requires_a_consistent_pair_when_authentication_claims_are_present() {
    let key = carozo_crypto::Es256SigningKey::from_scalar([0x21; 32]).unwrap();
    let (x, y) = key.public_key().coordinates();
    let keys =
        PublicKeySet::single(PublicKey::es256(KeyId::parse("test-key").unwrap(), x, y).unwrap());
    let issuer = Issuer::parse("https://issuer.example").unwrap();
    let client = ClientIdentifier::parse_protocol("sample-app").unwrap();
    let now = Timestamp::from_millis(1_700_000_050_000);
    let verify = |extra: &str| {
        let payload = format!(
            r#"{{"iss":"https://issuer.example","sub":"demo","aud":"sample-app","iat":1700000000,"exp":1700000300{extra}}}"#,
        );
        let token = sign_es256_assertion(
            &key,
            r#"{"alg":"ES256","typ":"JWT","kid":"test-key"}"#,
            &payload,
        );
        VerifiedIdToken::verify(&token, &issuer, &client, &keys, now, None, None)
    };

    let absent = verify("").expect("authentication claims are optional");
    assert_eq!(absent.acr(), None);
    assert_eq!(absent.amr(), None);
    let up = verify(r#","acr":"urn:carozo:acr:1","amr":["user","pop"]"#)
        .expect("method order does not affect the assurance level");
    assert_eq!(
        up.auth_strength(),
        Some(AuthStrength::passkey_presence_only())
    );
    for extra in [
        r#","acr":"urn:carozo:acr:2""#,
        r#","amr":["pwd"]"#,
        r#","acr":"urn:carozo:acr:2","amr":["pwd"]"#,
        r#","acr":"urn:carozo:acr:2","amr":["pop","user"]"#,
        r#","acr":"urn:carozo:acr:1","amr":["pop","user","mfa"]"#,
        r#","acr":"urn:carozo:acr:2","amr":["pop","mfa"]"#,
        r#","acr":"urn:carozo:acr:1","amr":["pop","user","pop"]"#,
    ] {
        assert_eq!(
            verify(extra),
            Err(TokenVerificationError::MalformedClaims),
            "{extra}"
        );
    }
}

#[test]
fn legacy_eddsa_alg_verifies_while_issuance_uses_ed25519() {
    let ed_key = carozo_crypto::Ed25519SigningKey::from_seed([99u8; 32]);
    let kid = KeyId::parse("ed-legacy").unwrap();
    let keys = PublicKeySet::single(
        PublicKey::ed25519(kid.clone(), ed_key.public_key().as_bytes()).unwrap(),
    );
    let issuer = Issuer::parse("https://issuer.example").unwrap();
    let client = ClientIdentifier::parse_protocol("sample-app").unwrap();
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","typ":"JWT","kid":"ed-legacy"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        br#"{"iss":"https://issuer.example","sub":"demo","aud":"sample-app","iat":1700000000,"exp":1700000300}"#,
    );
    let input = format!("{header}.{payload}");
    let sig = URL_SAFE_NO_PAD.encode(ed_key.sign(input.as_bytes()));
    let compact = format!("{input}.{sig}");

    let now = Timestamp::from_millis(1_700_000_050_000);
    let verified = VerifiedIdToken::verify(&compact, &issuer, &client, &keys, now, None, None)
        .expect("legacy EdDSA verifies per RFC 9864");
    assert_eq!(verified.algorithm(), Algorithm::Ed25519);
}

fn sign_es256_assertion(
    key: &carozo_crypto::Es256SigningKey,
    header_json: &str,
    payload_json: &str,
) -> String {
    let h = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
    let p = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let input = format!("{h}.{p}");
    let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
    format!("{input}.{sig}")
}

#[test]
fn client_assertion_verifies_es256_ed25519_legacy_eddsa_and_enforces_rfc10070() {
    let es_key = carozo_crypto::Es256SigningKey::from_scalar([13u8; 32]).unwrap();
    let (x, y) = es_key.public_key().coordinates();
    let es_kid = KeyId::parse("svc-es-1").unwrap();
    let ed_key = carozo_crypto::Ed25519SigningKey::from_seed([14u8; 32]);
    let ed_kid = KeyId::parse("svc-ed-1").unwrap();
    let keys = ClientPublicKeySet::new(vec![
        PublicKey::es256(es_kid.clone(), x, y).unwrap(),
        PublicKey::ed25519(ed_kid.clone(), ed_key.public_key().as_bytes()).unwrap(),
    ])
    .unwrap();

    let client = ClientIdentifier::parse_protocol("billing-worker").unwrap();
    let issuer = Issuer::parse("https://issuer.example").unwrap();
    let now = Timestamp::from_millis(1_700_000_000_000);

    // Valid ES256 with RFC 10070 explicit typ and issuer aud.
    let compact = sign_es256_assertion(
        &es_key,
        r#"{"alg":"ES256","typ":"client-authentication+jwt","kid":"svc-es-1"}"#,
        r#"{"iss":"billing-worker","sub":"billing-worker","aud":"https://issuer.example","jti":"jti-001","iat":1700000000,"exp":1700000120}"#,
    );
    assert_eq!(
        extract_unverified_client_assertion_subject(&compact),
        Ok(client.clone())
    );
    let verified = VerifiedClientAssertion::verify(&compact, &client, &issuer, &keys, now)
        .expect("valid ES256 assertion");
    assert_eq!(verified.client_id(), &client);
    assert_eq!(verified.jti(), "jti-001");
    assert_eq!(verified.algorithm(), Algorithm::Es256);
    assert_eq!(verified.key_id(), Some(&es_kid));

    // Valid omitted kid when sole key matches algorithm.
    let no_kid = sign_es256_assertion(
        &es_key,
        r#"{"alg":"ES256"}"#,
        r#"{"iss":"billing-worker","sub":"billing-worker","aud":["https://issuer.example"],"jti":"jti-002","exp":1700000120}"#,
    );
    let verified_no_kid = VerifiedClientAssertion::verify(&no_kid, &client, &issuer, &keys, now)
        .expect("omitted kid resolves sole ES256 key");
    assert_eq!(verified_no_kid.key_id(), None);

    // Valid Ed25519 and legacy EdDSA.
    for alg in ["Ed25519", "EdDSA"] {
        let h = URL_SAFE_NO_PAD
            .encode(format!(r#"{{"alg":"{alg}","typ":"JWT","kid":"svc-ed-1"}}"#).as_bytes());
        let p = URL_SAFE_NO_PAD.encode(
            br#"{"iss":"billing-worker","sub":"billing-worker","aud":"https://issuer.example","jti":"jti-ed","exp":1700000120}"#,
        );
        let input = format!("{h}.{p}");
        let sig = URL_SAFE_NO_PAD.encode(ed_key.sign(input.as_bytes()));
        let ed_compact = format!("{input}.{sig}");
        let v = VerifiedClientAssertion::verify(&ed_compact, &client, &issuer, &keys, now)
            .expect("Ed25519 assertion");
        assert_eq!(v.algorithm(), Algorithm::Ed25519);
    }

    // RFC 10070 rejects token endpoint URL as aud.
    let endpoint_aud = sign_es256_assertion(
        &es_key,
        r#"{"alg":"ES256","typ":"client-authentication+jwt","kid":"svc-es-1"}"#,
        r#"{"iss":"billing-worker","sub":"billing-worker","aud":"https://issuer.example/oauth2/token","jti":"jti-003","exp":1700000120}"#,
    );
    assert_eq!(
        VerifiedClientAssertion::verify(&endpoint_aud, &client, &issuer, &keys, now),
        Err(TokenVerificationError::AudienceMismatch)
    );

    // RFC 10070 rejects multi-element aud arrays.
    let multi_aud = sign_es256_assertion(
        &es_key,
        r#"{"alg":"ES256","typ":"client-authentication+jwt","kid":"svc-es-1"}"#,
        r#"{"iss":"billing-worker","sub":"billing-worker","aud":["https://issuer.example","https://other.example"],"jti":"jti-004","exp":1700000120}"#,
    );
    assert_eq!(
        VerifiedClientAssertion::verify(&multi_aud, &client, &issuer, &keys, now),
        Err(TokenVerificationError::AudienceMismatch)
    );

    // Rejects cross-purpose typ headers such as at+jwt or dpop+jwt.
    for bad_typ in ["at+jwt", "dpop+jwt", "logout+jwt"] {
        let bad = sign_es256_assertion(
            &es_key,
            &format!(r#"{{"alg":"ES256","typ":"{bad_typ}","kid":"svc-es-1"}}"#),
            r#"{"iss":"billing-worker","sub":"billing-worker","aud":"https://issuer.example","jti":"jti-005","exp":1700000120}"#,
        );
        assert_eq!(
            VerifiedClientAssertion::verify(&bad, &client, &issuer, &keys, now),
            Err(TokenVerificationError::WrongTokenType)
        );
    }

    // Rejects missing jti and overly long lifetime (> 300s).
    let no_jti = sign_es256_assertion(
        &es_key,
        r#"{"alg":"ES256","kid":"svc-es-1"}"#,
        r#"{"iss":"billing-worker","sub":"billing-worker","aud":"https://issuer.example","exp":1700000120}"#,
    );
    assert_eq!(
        VerifiedClientAssertion::verify(&no_jti, &client, &issuer, &keys, now),
        Err(TokenVerificationError::MalformedClaims)
    );

    let too_long = sign_es256_assertion(
        &es_key,
        r#"{"alg":"ES256","kid":"svc-es-1"}"#,
        r#"{"iss":"billing-worker","sub":"billing-worker","aud":"https://issuer.example","jti":"jti-006","exp":1700000301}"#,
    );
    assert_eq!(
        VerifiedClientAssertion::verify(&too_long, &client, &issuer, &keys, now),
        Err(TokenVerificationError::MalformedClaims)
    );

    // Rejects omitted kid when multiple keys share the same algorithm.
    let es_key2 = carozo_crypto::Es256SigningKey::from_scalar([15u8; 32]).unwrap();
    let (x2, y2) = es_key2.public_key().coordinates();
    let ambiguous_keys = ClientPublicKeySet::new(vec![
        PublicKey::es256(es_kid, x, y).unwrap(),
        PublicKey::es256(KeyId::parse("svc-es-2").unwrap(), x2, y2).unwrap(),
    ])
    .unwrap();
    assert_eq!(
        VerifiedClientAssertion::verify(&no_kid, &client, &issuer, &ambiguous_keys, now),
        Err(TokenVerificationError::UnknownKey)
    );
}

#[test]
fn es384_and_mldsa65_tokens_id_tokens_and_client_assertions_verify() {
    use crate::signature::Signature;

    let issuer = Issuer::parse("https://issuer.example").unwrap();
    let client = ClientIdentifier::parse_protocol("pqc-service").unwrap();
    let audience = Audience::parse(&["https://api.example"]).unwrap();
    let scope = Scope::parse("openid profile").unwrap();
    let now = Timestamp::from_millis(1_700_000_000_000);
    let exp = Timestamp::from_millis(1_700_000_300_000);
    let jti = TokenId::from_bytes([0x44_u8; 16]);

    // ES384 access token + ID token with SHA-384 at_hash
    let es384_sk = carozo_crypto::Es384SigningKey::from_scalar([0x51_u8; 48]).unwrap();
    let (x384, y384) = es384_sk.public_key().coordinates();
    let es384_kid = KeyId::parse("es384-active").unwrap();
    let es384_pk = PublicKey::es384(es384_kid.clone(), x384, y384).unwrap();

    // ML-DSA-65 access token + ID token with SHAKE256 at_hash + private_key_jwt
    let ml65_sk =
        carozo_crypto::MlDsaSigningKey::from_seed(carozo_crypto::MlDsaVariant::MlDsa65, [0x61; 32]);
    let ml65_kid = KeyId::parse("mldsa65-active").unwrap();
    let ml65_pk = PublicKey::ml_dsa(
        ml65_kid.clone(),
        Algorithm::MlDsa65,
        ml65_sk.public_key().as_bytes(),
    )
    .unwrap();

    let key_set = PublicKeySet::new(vec![es384_pk.clone(), ml65_pk.clone()]).unwrap();
    let subject = TokenSubject::Client(client.as_registered().unwrap().clone());

    // Mint and verify ES384 at+jwt
    let es384_at_input = access_token_signing_input(&AccessTokenClaims {
        issuer: &issuer,
        subject: &subject,
        audience: &audience,
        client_id: &client,
        effective_scope: &scope,
        authorization_details: None,
        auth_time: None,
        auth_strength: None,
        token_id: jti,
        key: &es384_kid,
        algorithm: Algorithm::Es384,
        issued_at: now,
        expires_at: exp,
        confirmation: None,
        actor_chain: None,
    })
    .unwrap();
    let es384_at_sig = Signature::from_es384(es384_sk.sign(es384_at_input.as_bytes()));
    let es384_at = format!("{es384_at_input}.{}", es384_at_sig.to_base64url());
    let verified_es384_at = VerifiedAccessToken::verify(&es384_at, &issuer, &key_set, now)
        .expect("ES384 access token verifies");
    assert_eq!(verified_es384_at.algorithm(), Algorithm::Es384);

    let es384_at_hash = compute_at_hash(Algorithm::Es384, &es384_at);
    assert_eq!(
        es384_at_hash.len(),
        32,
        "192-bit SHA-384 half is 32 b64url chars"
    );

    // Mint and verify ML-DSA-65 at+jwt + ID token (SHAKE256 256-bit at_hash)
    let ml65_at_input = access_token_signing_input(&AccessTokenClaims {
        issuer: &issuer,
        subject: &subject,
        audience: &audience,
        client_id: &client,
        effective_scope: &scope,
        authorization_details: None,
        auth_time: None,
        auth_strength: None,
        token_id: jti,
        key: &ml65_kid,
        algorithm: Algorithm::MlDsa65,
        issued_at: now,
        expires_at: exp,
        confirmation: None,
        actor_chain: None,
    })
    .unwrap();
    let ml65_at_sig =
        Signature::from_slice_for(Algorithm::MlDsa65, &ml65_sk.sign(ml65_at_input.as_bytes()))
            .unwrap();
    let ml65_at = format!("{ml65_at_input}.{}", ml65_at_sig.to_base64url());
    let verified_ml65_at = VerifiedAccessToken::verify(&ml65_at, &issuer, &key_set, now)
        .expect("ML-DSA-65 access token verifies");
    assert_eq!(verified_ml65_at.algorithm(), Algorithm::MlDsa65);

    let ml65_at_hash = compute_at_hash(Algorithm::MlDsa65, &ml65_at);
    assert_eq!(
        ml65_at_hash.len(),
        43,
        "256-bit SHAKE256 half is 43 b64url chars"
    );

    let principal = PrincipalId::parse("principal-pqc").unwrap();
    let id_input = id_token_signing_input(&IdTokenClaims {
        issuer: &issuer,
        subject: &principal,
        client_id: &client,
        key: &ml65_kid,
        algorithm: Algorithm::MlDsa65,
        issued_at: now,
        expires_at: exp,
        auth_time: now,
        auth_strength: AuthStrength::password_only(),
        nonce: None,
        at_hash: Some(&ml65_at_hash),
    })
    .unwrap();
    let id_sig =
        Signature::from_slice_for(Algorithm::MlDsa65, &ml65_sk.sign(id_input.as_bytes())).unwrap();
    let ml65_id = format!("{id_input}.{}", id_sig.to_base64url());
    let verified_id = VerifiedIdToken::verify(
        &ml65_id,
        &issuer,
        &client,
        &key_set,
        now,
        None,
        Some(&ml65_at),
    )
    .expect("ML-DSA-65 ID token with SHAKE256 at_hash verifies");
    assert_eq!(verified_id.algorithm(), Algorithm::MlDsa65);

    // Verify ML-DSA-65 private_key_jwt client assertion
    let client_keys = ClientPublicKeySet::new(vec![ml65_pk]).unwrap();
    let header_b64 = URL_SAFE_NO_PAD
        .encode(br#"{"alg":"ML-DSA-65","typ":"client-authentication+jwt","kid":"mldsa65-active"}"#);
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        br#"{"iss":"pqc-service","sub":"pqc-service","aud":"https://issuer.example","jti":"pqc-jti-1","exp":1700000120}"#,
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let assertion_sig = ml65_sk.sign(signing_input.as_bytes());
    let assertion = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(assertion_sig));
    let verified_assertion =
        VerifiedClientAssertion::verify(&assertion, &client, &issuer, &client_keys, now)
            .expect("ML-DSA-65 private_key_jwt verifies");
    assert_eq!(verified_assertion.algorithm(), Algorithm::MlDsa65);
}

#[test]
fn access_token_supports_mtls_confirmation_actor_chain_and_federated_subject() {
    use crate::grant::{ActorClaim, FederatedSubject};

    let signing = carozo_crypto::Es256SigningKey::from_scalar([11u8; 32]).unwrap();
    let kid = KeyId::parse("mtls-key").unwrap();
    let (x, y) = signing.public_key().coordinates();
    let keys = PublicKeySet::single(PublicKey::es256(kid.clone(), x, y).unwrap());
    let issuer = Issuer::parse("https://issuer.example").unwrap();
    let now = Timestamp::from_millis(1_700_000_000_000);
    let exp = Timestamp::from_millis(1_700_000_300_000);
    let thumbprint = CertThumbprint::from_bytes([0xAB; 32]);
    let confirmation = ConfirmationClaim::CertThumbprint(thumbprint);
    let actor_chain = ActorChain::new(vec![
        ActorClaim::new(
            "spiffe://prod.example/ns/api/sa/gateway",
            Some(ClientIdentifier::parse_protocol("gateway-svc").unwrap()),
        )
        .unwrap(),
        ActorClaim::new("spiffe://prod.example/ns/edge/sa/ingress", None).unwrap(),
    ])
    .unwrap();
    let subject =
        TokenSubject::Federated(FederatedSubject::parse("system:serviceaccount:prod:web").unwrap());
    let client_id = ClientIdentifier::parse_protocol("gateway-svc").unwrap();
    let audience = Audience::parse(&["https://orders.example.test"]).unwrap();
    let scope = Scope::parse("orders:read").unwrap();
    let token_id = TokenId::from_bytes([0x33; 16]);

    let input = access_token_signing_input(&AccessTokenClaims {
        subject: &subject,
        client_id: &client_id,
        audience: &audience,
        effective_scope: &scope,
        authorization_details: None,
        auth_time: None,
        auth_strength: None,
        token_id,
        issuer: &issuer,
        key: &kid,
        algorithm: Algorithm::Es256,
        issued_at: now,
        expires_at: exp,
        confirmation: Some(&confirmation),
        actor_chain: Some(&actor_chain),
    })
    .unwrap();
    let sig = URL_SAFE_NO_PAD.encode(signing.sign(input.as_bytes()));
    let compact = format!("{input}.{sig}");

    let verified = VerifiedAccessToken::verify(&compact, &issuer, &keys, now).unwrap();
    assert_eq!(verified.subject(), "system:serviceaccount:prod:web");
    assert_eq!(verified.confirmation(), Some(&confirmation));
    assert_eq!(verified.cert_thumbprint(), Some(&thumbprint));
    assert_eq!(verified.cnf_jkt(), None);
    assert_eq!(verified.act(), Some(&actor_chain));

    // Conflicting cnf carrying both `jkt` and `x5t#S256` must be refused.
    let header_b64 = compact.split('.').next().unwrap();
    let dual_cnf_payload = URL_SAFE_NO_PAD.encode(format!(
        r#"{{"iss":"https://issuer.example","exp":1700000300,"aud":"https://orders.example.test","sub":"demo","client_id":"gateway-svc","iat":1700000000,"jti":"{}","cnf":{{"jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I","x5t#S256":"{}"}}}}"#,
        token_id.encode(),
        thumbprint.encode()
    ));
    let dual_input = format!("{header_b64}.{dual_cnf_payload}");
    let dual_sig = URL_SAFE_NO_PAD.encode(signing.sign(dual_input.as_bytes()));
    assert_eq!(
        VerifiedAccessToken::verify(&format!("{dual_input}.{dual_sig}"), &issuer, &keys, now),
        Err(TokenVerificationError::MalformedClaims)
    );
}

#[test]
fn verified_external_assertion_enforces_typ_denylist_aud_rules_and_age_bounds() {
    use crate::external_key::{ExternalKeyMaterial, ExternalPublicKey};
    use crate::federation::{
        ExternalAllowedGrants, ExternalKeySource, ExternalReplayPolicy, SubjectMatchRule,
        TrustedIssuerSpec,
    };
    use crate::key::PublicKeyMaterial;
    use crate::time::Lifetime;

    let ext_sk = carozo_crypto::Es256SigningKey::from_scalar([0x44; 32]).unwrap();
    let (x, y) = ext_sk.public_key().coordinates();
    let ext_pk = ExternalPublicKey::new(
        Some(KeyId::parse("ext-k1").unwrap()),
        Some(ExternalAlgorithm::Es256),
        ExternalKeyMaterial::Native(PublicKeyMaterial::p256(x, y).unwrap()),
        None,
        None,
    )
    .unwrap();
    let ext_keys = ExternalKeySet::new(vec![ext_pk]).unwrap();

    let issuer_url = ExternalIssuerUrl::parse("https://k8s.cluster.example").unwrap();
    let spec = TrustedIssuerSpec {
        id: TrustedIssuerId::parse("k8s-prod").unwrap(),
        issuer_url,
        key_source: ExternalKeySource::StaticKeys(ext_keys.clone()),
        allowed_algorithms: vec![ExternalAlgorithm::Es256],
        accepted_audiences: vec![String::from("iam-workload-federation")],
        allowed_grants: ExternalAllowedGrants::both(),
        allowed_scopes: Scope::parse("orders:read").unwrap(),
        subject_rules: vec![SubjectMatchRule::prefix("system:serviceaccount:prod:").unwrap()],
        replay_policy: ExternalReplayPolicy::RequireUniqueJti,
        max_token_age: Lifetime::from_millis(600_000),
        enabled: true,
    };
    let trusted = TrustedIssuer::build(spec).unwrap();

    let as_issuer = Issuer::parse("https://issuer.example").unwrap();
    let now = Timestamp::from_millis(1_700_000_000_000);

    let sign = |header: &str, payload: &str| {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        );
        let sig = URL_SAFE_NO_PAD.encode(ext_sk.sign(input.as_bytes()));
        format!("{input}.{sig}")
    };

    // 1. Accepted via issuer, token endpoint, and configured accepted_audiences.
    for aud in [
        "https://issuer.example",
        "https://issuer.example/oauth2/token",
        "iam-workload-federation",
    ] {
        let tok = sign(
            r#"{"alg":"ES256","typ":"JWT","kid":"ext-k1"}"#,
            &format!(
                r#"{{"iss":"https://k8s.cluster.example","sub":"system:serviceaccount:prod:api","aud":"{aud}","iat":1699999950,"exp":1700000300,"jti":"jti-1"}}"#
            ),
        );
        let verified =
            VerifiedExternalAssertion::verify(&tok, &trusted, &ext_keys, &as_issuer, now)
                .expect("valid external assertion");
        assert_eq!(
            verified.subject().as_str(),
            "system:serviceaccount:prod:api"
        );
        assert_eq!(verified.jti(), Some("jti-1"));
    }

    // 2. Cross-protocol typ denylist unconditionally rejects every forbidden typ.
    for forbidden_typ in [
        "at+jwt",
        "AT+JWT",
        "application/dpop+jwt",
        "client-authentication+jwt",
        "secevent+jwt",
    ] {
        let tok = sign(
            &format!(r#"{{"alg":"ES256","typ":"{forbidden_typ}","kid":"ext-k1"}}"#),
            r#"{"iss":"https://k8s.cluster.example","sub":"system:serviceaccount:prod:api","aud":"https://issuer.example","iat":1699999950,"exp":1700000300}"#,
        );
        assert_eq!(
            VerifiedExternalAssertion::verify(&tok, &trusted, &ext_keys, &as_issuer, now),
            Err(ExternalAssertionError::ForbiddenTokenType)
        );
    }

    // 3. Unknown kid returns UnknownKey (enabling single refresh retry).
    let unknown_kid = sign(
        r#"{"alg":"ES256","kid":"rotated-k2"}"#,
        r#"{"iss":"https://k8s.cluster.example","sub":"system:serviceaccount:prod:api","aud":"https://issuer.example","iat":1699999950,"exp":1700000300}"#,
    );
    assert_eq!(
        VerifiedExternalAssertion::verify(&unknown_kid, &trusted, &ext_keys, &as_issuer, now),
        Err(ExternalAssertionError::UnknownKey)
    );

    // 4. Subject outside prefix rule fails with SubjectMismatch.
    let bad_sub = sign(
        r#"{"alg":"ES256","kid":"ext-k1"}"#,
        r#"{"iss":"https://k8s.cluster.example","sub":"system:serviceaccount:dev:api","aud":"https://issuer.example","iat":1699999950,"exp":1700000300}"#,
    );
    assert_eq!(
        VerifiedExternalAssertion::verify(&bad_sub, &trusted, &ext_keys, &as_issuer, now),
        Err(ExternalAssertionError::SubjectMismatch)
    );

    // 5. Token older than max_token_age fails with TokenTooOld.
    let too_old = sign(
        r#"{"alg":"ES256","kid":"ext-k1"}"#,
        r#"{"iss":"https://k8s.cluster.example","sub":"system:serviceaccount:prod:api","aud":"https://issuer.example","iat":1699999000,"exp":1700000300}"#,
    );
    assert_eq!(
        VerifiedExternalAssertion::verify(&too_old, &trusted, &ext_keys, &as_issuer, now),
        Err(ExternalAssertionError::TokenTooOld)
    );
}

#[test]
fn forbidden_external_typ_handles_utf8_boundaries_and_application_prefix() {
    // Multi-byte UTF-8 characters straddling byte index 12 must never panic.
    assert!(!is_forbidden_external_typ("aaaaaaaaaaa😀"));
    assert!(!is_forbidden_external_typ("😀😀😀😀"));
    assert!(!is_forbidden_external_typ("aaaaaaaaaaéat+jwt"));
    assert!(!is_forbidden_external_typ("JWT"));
    assert!(!is_forbidden_external_typ("application/jwt"));

    assert!(is_forbidden_external_typ("at+jwt"));
    assert!(is_forbidden_external_typ("application/at+jwt"));
    assert!(is_forbidden_external_typ("APPLICATION/DPOP+JWT"));
    assert!(is_forbidden_external_typ(
        "Application/client-authentication+jwt"
    ));
    assert!(is_forbidden_external_typ("APPLICATION/SECEVENT+JWT"));
}

proptest::proptest! {
    #[test]
    fn forbidden_external_typ_never_panics_on_arbitrary_utf8(raw in ".*") {
        let _ = is_forbidden_external_typ(&raw);
        let prefixed = format!("application/{raw}");
        let _ = is_forbidden_external_typ(&prefixed);
    }
}

#[test]
fn access_token_round_trips_rar_and_step_up_claims_and_rejects_mismatched_acr_amr() {
    let signing = carozo_crypto::Es256SigningKey::from_scalar([0x21u8; 32]).unwrap();
    let kid = KeyId::parse("rar-key").unwrap();
    let (x, y) = signing.public_key().coordinates();
    let keys = PublicKeySet::single(PublicKey::es256(kid.clone(), x, y).unwrap());
    let issuer = Issuer::parse("https://issuer.example").unwrap();
    let now = Timestamp::from_millis(1_700_000_000_000);
    let auth_time = Timestamp::from_millis(1_699_999_940_000);
    let exp = Timestamp::from_millis(1_700_000_300_000);
    let details = AuthorizationDetails::parse_json(
        r#"[{"type":"mcp_tool_call","locations":["https://mcp.example.test"],"actions":["read"]}]"#,
    )
    .unwrap();
    let client_id = ClientIdentifier::parse_protocol("sample-app").unwrap();
    let subject = TokenSubject::Principal(PrincipalId::parse("demo").unwrap());
    let audience = Audience::parse(&["https://mcp.example.test"]).unwrap();
    let token_id = TokenId::from_bytes([0x44; 16]);

    let input = access_token_signing_input(&AccessTokenClaims {
        subject: &subject,
        client_id: &client_id,
        audience: &audience,
        effective_scope: &Scope::empty(),
        authorization_details: Some(&details),
        auth_time: Some(auth_time),
        auth_strength: Some(AuthStrength::password_and_totp()),
        token_id,
        issuer: &issuer,
        key: &kid,
        algorithm: Algorithm::Es256,
        issued_at: now,
        expires_at: exp,
        confirmation: None,
        actor_chain: None,
    })
    .unwrap();
    let sig = URL_SAFE_NO_PAD.encode(signing.sign(input.as_bytes()));
    let compact = format!("{input}.{sig}");

    let verified = VerifiedAccessToken::verify(&compact, &issuer, &keys, now).unwrap();
    assert!(verified.scope().is_empty());
    assert_eq!(verified.authorization_details(), Some(&details));
    assert_eq!(verified.auth_time(), Some(auth_time));
    assert_eq!(
        verified.auth_strength(),
        Some(AuthStrength::password_and_totp())
    );
    assert_eq!(verified.acr(), Some(Acr::Level2));

    // Mismatched acr/amr pairing (Level2 with pwd-only) must be rejected.
    let header_b64 = compact.split('.').next().unwrap();
    let bad_payload = URL_SAFE_NO_PAD.encode(format!(
        r#"{{"iss":"https://issuer.example","exp":1700000300,"aud":"https://mcp.example.test","sub":"demo","client_id":"sample-app","iat":1700000000,"jti":"{}","acr":"urn:carozo:acr:2","amr":["pwd"]}}"#,
        token_id.encode()
    ));
    let bad_input = format!("{header_b64}.{bad_payload}");
    let bad_sig = URL_SAFE_NO_PAD.encode(signing.sign(bad_input.as_bytes()));
    assert_eq!(
        VerifiedAccessToken::verify(&format!("{bad_input}.{bad_sig}"), &issuer, &keys, now),
        Err(TokenVerificationError::MalformedClaims)
    );
}
