//! Deterministic stable-Rust fuzz harnesses for every untrusted parser and
//! verification entry point in `carozo`.
//!
//! Runs automatically inside `cargo test --workspace --locked` (default 256
//! cases per target) and under deep sweeps via `cargo xtask fuzz`
//! (`PROPTEST_CASES=2000+`), guaranteeing termination, panic-freedom, and
//! security invariants on arbitrary and seed-mutated byte streams without
//! requiring a nightly compiler.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo::{
    Acr, AcrValues, ActorChain, ActorChainError, AdminTokenHash, Audience, AuthorizationDetailType,
    AuthorizationDetails, AuthorizationDetailsError, CERT_THUMBPRINT_ENCODED_LEN,
    CLIENT_ASSERTION_TYPE_JWT_BEARER, CborValue, CertThumbprint, CertTrust, Challenge, CimdPolicy,
    CimdRejectionReason, Client, ClientAuth, ClientAuthCaps, ClientAuthPolicy, ClientId,
    ClientIdentifier, ClientLookup, ClientMetadataUrl, ClientMetadataUrlError, ClientOrigin,
    ClientPublicKeySet, ClientSecretHash, ClientSpec, ClientState, ClientType, CodeVerifier,
    CredentialVerifier, DiscoveryScopes, DiscoveryScopesError, DpopHttpMethod, DpopNonceKey,
    DpopNonceSurface, DpopVerificationContext, ExternalAlgorithm, ExternalAllowedGrants,
    ExternalAssertionError, ExternalIssuerUrl, ExternalKeyError, ExternalKeyMaterial,
    ExternalKeySet, ExternalKeySource, ExternalPublicKey, ExternalReplayPolicy, Form,
    GeneralPkiAttrs, ID_JAG_TYPE_HEADER, Issuer, JWK_THUMBPRINT_LENGTH, JwkError, JwkThumbprint,
    KeyId, Lifetime, MAX_ACR_VALUES_BYTES, MAX_ACR_VALUES_COUNT, MAX_ACTOR_DEPTH,
    MAX_AUTHZ_DETAILS_BYTES, MAX_AUTHZ_DETAILS_ITEMS, MAX_CLIENT_JWKS_KEYS,
    MAX_CLIENT_METADATA_URL_BYTES, MAX_CREDENTIAL_ID_BYTES, MAX_DISCOVERY_TOKENS,
    MAX_EXTERNAL_JWKS_KEYS, MAX_EXTERNAL_URL_BYTES, MAX_NAME_LENGTH, MAX_ORIGIN_BYTES, MAX_PAIRS,
    MAX_REPEATED_VALUES, MAX_SPIFFE_ID_BYTES, MAX_SPIFFE_TRUST_DOMAIN_BYTES, MAX_VALUE_LENGTH,
    MaxAge, Nonce, PRIVATE_JWK_MEMBERS, PasskeyCredentialId, PasskeyPublicKey, PortFuture,
    PresentedClientCert, PrincipalId, PrincipalName, PromptSet, PublicKey, PublicKeyMaterial,
    PublicKeySet, RSA_MAX_EXPONENT, RSA_MAX_MODULUS_BITS, RSA_MIN_EXPONENT, RSA_MIN_MODULUS_BITS,
    RegisteredRedirects, ReplayJtiHash, ReplayJtiKind, ReplayOutcome, ReplayStore, RsaVerifyingKey,
    Scope, SpiffeId, SubjectMatchRule, Timestamp, TlsClientAuthSubject, TokenVerificationError,
    TrustedIssuer, TrustedIssuerId, TrustedIssuerSpec, VerifiedAccessToken,
    VerifiedClientAssertion, VerifiedDpopProof, VerifiedExternalAssertion, VerifiedIdJagAssertion,
    VerifiedIdToken, VerifiedIdTokenHint, WebAuthnAuthFinishInput, WebAuthnChallenge,
    WebAuthnPolicy, WebAuthnRegFinishInput, WireError, authenticate_client, compute_ath,
    decode_cbor_exact, decode_cbor_prefix, encode_cbor, mint_dpop_nonce, nonce_bucket_seconds,
    normalize_htu, parse_canonical_origin, parse_cose_key, parse_cose_key_prefix,
    parse_metadata_document, verify_authentication_response, verify_client_data, verify_dpop_nonce,
    verify_registration_response,
};
use persica_testkit::memory::MemoryClientMetadataResolver;
use proptest::prelude::*;

fn corpus_keys() -> PublicKeySet {
    let pem = include_str!("../../../fixtures/keys/es256-fixture.pem");
    let es256 = carozo_crypto::Es256SigningKey::from_pkcs8_pem(pem).expect("fixture key");
    let (x, y) = es256.public_key().coordinates();
    let ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x5a; 32]);
    PublicKeySet::new(vec![
        PublicKey::es256(KeyId::parse("es256-fixture").unwrap(), x, y)
            .expect("on-curve fixture key"),
        PublicKey::ed25519(
            KeyId::parse("ed25519-corpus").unwrap(),
            ed25519.public_key().as_bytes(),
        )
        .expect("valid Ed25519 key"),
    ])
    .expect("two keys")
}

/// Strategy blending completely random UTF-8 strings with structured token/URI
/// alphabet strings to maximize parser branch coverage.
fn adversarial_string() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[a-zA-Z0-9._~:/?#\\[\\]@!$&'()*+,;=%-]{0,512}",
        "[a-zA-Z0-9_-]{0,96}\\.[a-zA-Z0-9_-]{0,192}\\.[a-zA-Z0-9_-]{0,96}",
    ]
}

proptest! {
    #[test]
    fn fuzz_form_parser_terminates_and_enforces_bounds(input in adversarial_string()) {
        if let Ok(form) = Form::parse(&input) {
            let mut count = 0usize;
            for (name, value) in form.pairs() {
                count += 1;
                prop_assert!(name.len() <= MAX_NAME_LENGTH);
                prop_assert!(value.len() <= MAX_VALUE_LENGTH);
                prop_assert!(!name.bytes().any(|b| b < 0x20 || b == 0x7f));
                prop_assert!(!value.bytes().any(|b| b < 0x20 || b == 0x7f));
            }
            prop_assert!(count <= MAX_PAIRS);
        }
    }

    #[test]
    fn fuzz_issuer_parser_accepts_only_https_without_query_or_fragment(input in adversarial_string()) {
        if let Ok(issuer) = Issuer::parse(&input) {
            let rendered = issuer.to_string();
            prop_assert!(rendered.starts_with("https://"));
            prop_assert!(!rendered.contains('?'));
            prop_assert!(!rendered.contains('#'));
            prop_assert!(!rendered.contains('@'));
        }
    }

    #[test]
    fn fuzz_scope_parser_produces_canonical_idempotent_output(input in adversarial_string()) {
        if let Ok(scope) = Scope::parse(&input) {
            let canonical = scope.to_string();
            let reparsed = Scope::parse(&canonical).expect("canonical scope must reparse");
            prop_assert_eq!(scope, reparsed);
            prop_assert!(!canonical.contains('"'));
            prop_assert!(!canonical.contains('\\'));
            prop_assert!(canonical.bytes().all(|b| (0x20..=0x7e).contains(&b) && !b.is_ascii_uppercase()));
        }
    }

    #[test]
    fn fuzz_audience_parser_never_panics_and_round_trips(
        entries in proptest::collection::vec(adversarial_string(), 0..=8)
    ) {
        let refs: Vec<&str> = entries.iter().map(String::as_str).collect();
        if let Ok(aud) = Audience::parse(&refs) {
            for entry in &refs {
                prop_assert!(aud.contains(entry));
            }
        }
    }

    #[test]
    fn fuzz_redirect_uri_scanner_enforces_client_type_invariants(
        raw in adversarial_string(),
        candidate in adversarial_string(),
        is_web in any::<bool>(),
    ) {
        let client_type = if is_web { ClientType::Web } else { ClientType::Native };
        if let Ok(registered) = RegisteredRedirects::new(client_type, &[raw.as_str()]) {
            if is_web {
                prop_assert!(raw.to_ascii_lowercase().starts_with("https://"));
            }
            let _ = registered.matches(&candidate);
        }
    }

    #[test]
    fn fuzz_domain_identifiers_and_oidc_parameters(input in adversarial_string()) {
        let _ = ClientId::parse(&input);
        let _ = PrincipalId::parse(&input);
        let _ = PrincipalName::parse(&input);
        let _ = KeyId::parse(&input);
        let _ = Challenge::parse(&input);
        let _ = CodeVerifier::parse(&input);
        let _ = ClientState::parse(&input);
        let _ = Nonce::parse(&input);
        let _ = PromptSet::parse(&input);
        let _ = MaxAge::parse(&input);
    }

    #[test]
    fn fuzz_credential_and_secret_verifier_parsers(input in adversarial_string()) {
        let _ = CredentialVerifier::parse(&input);
        let _ = ClientSecretHash::parse_verifier(&input);
        let _ = AdminTokenHash::parse_verifier(&input);
    }

    #[test]
    fn fuzz_jwt_access_id_and_hint_verifiers_reject_untrusted_bytes(input in adversarial_string()) {
        let keys = corpus_keys();
        let issuer = Issuer::parse("https://127.0.0.1:8080").unwrap();
        let client = ClientIdentifier::Registered(ClientId::parse("sample-app").unwrap());
        let nonce = Nonce::parse("fuzz-nonce").unwrap();
        let now = Timestamp::from_millis(1_763_856_050_000);

        // Random strings can never forge a valid cryptographic signature under
        // the published P-256 or Ed25519 keys.
        prop_assert!(VerifiedAccessToken::verify(&input, &issuer, &keys, now).is_err());
        prop_assert!(
            VerifiedIdToken::verify(&input, &issuer, &client, &keys, now, Some(&nonce), None)
                .is_err()
        );
        prop_assert!(VerifiedIdTokenHint::verify(&input, &issuer, &keys).is_err());
    }

    #[test]
    fn fuzz_mutated_valid_jwt_never_verifies_after_any_bit_flip(
        bit_index in 0usize..1600,
    ) {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let pem = include_str!("../../../fixtures/keys/es256-fixture.pem");
        let es256 = carozo_crypto::Es256SigningKey::from_pkcs8_pem(pem).expect("fixture key");
        let keys = corpus_keys();
        let issuer = Issuer::parse("https://127.0.0.1:8080").unwrap();
        let now = Timestamp::from_millis(1_763_856_050_000);

        let header = URL_SAFE_NO_PAD
            .encode(r#"{"alg":"ES256","typ":"at+jwt","kid":"es256-fixture"}"#);
        let payload = URL_SAFE_NO_PAD.encode(
            r#"{"iss":"https://127.0.0.1:8080","sub":"demo","aud":"https://api.example.test","client_id":"sample-app","scope":"example:read","jti":"AAAAAAAAAAAAAAAAAAAAAA","iat":1763856000,"exp":1763856300}"#,
        );
        let signing_input = format!("{header}.{payload}");
        let sig = URL_SAFE_NO_PAD.encode(es256.sign(signing_input.as_bytes()));
        let compact = format!("{signing_input}.{sig}");

        // Baseline valid token verifies cleanly.
        prop_assert!(VerifiedAccessToken::verify(&compact, &issuer, &keys, now).is_ok());

        // Flipping any byte in the compact serialization must cause rejection.
        let mut bytes = compact.into_bytes();
        let pos = bit_index % bytes.len();
        bytes[pos] = if bytes[pos] == b'A' { b'B' } else { b'A' };
        let mutated = String::from_utf8(bytes).expect("ASCII mutation");
        prop_assert!(VerifiedAccessToken::verify(&mutated, &issuer, &keys, now).is_err());
    }

    #[test]
    fn fuzz_cbor_decoder_never_panics_and_round_trips_canonical(bytes in adversarial_cbor_bytes()) {
        if let Ok(value) = decode_cbor_exact(&bytes) {
            let encoded = encode_cbor(&value).expect("every decoded CborValue re-encodes");
            let reparsed = decode_cbor_exact(&encoded).expect("canonical CBOR decodes");
            prop_assert!(
                cbor_semantically_equal(&value, &reparsed),
                "decoded CBOR value must preserve semantics after canonical re-encoding"
            );
            let reencoded = encode_cbor(&reparsed).expect("canonical CBOR re-encodes");
            prop_assert_eq!(reencoded, encoded);
        }

        if let Ok((value, rest)) = decode_cbor_prefix(&bytes) {
            let consumed = bytes.len() - rest.len();
            prop_assert!(consumed >= 1);
            prop_assert_eq!(decode_cbor_exact(&bytes[..consumed]), Ok(value));
        }
    }

    #[test]
    fn fuzz_cose_key_parser_never_panics_and_round_trips(bytes in adversarial_cose_bytes()) {
        if let Ok(key) = parse_cose_key(&bytes) {
            let encoded = key.encode_cose();
            let reparsed = parse_cose_key(&encoded).expect("canonical COSE key must reparse");
            prop_assert_eq!(&key, &reparsed);
            prop_assert_eq!(reparsed.encode_cose(), encoded);
        }

        if let Ok((key, rest)) = parse_cose_key_prefix(&bytes) {
            prop_assert!(rest.len() < bytes.len());
            let encoded = key.encode_cose();
            prop_assert_eq!(parse_cose_key(&encoded), Ok(key));
        }
    }

    #[test]
    fn fuzz_webauthn_parsers_never_panic(
        attestation_object in adversarial_cbor_bytes(),
        authenticator_data in proptest::collection::vec(any::<u8>(), 0..=512),
        client_data_json in proptest::collection::vec(any::<u8>(), 0..=512),
        signature in proptest::collection::vec(any::<u8>(), 0..=256),
        cred_id in adversarial_string(),
        challenge_id in adversarial_string(),
    ) {
        let policy = WebAuthnPolicy::new(
            String::from("localhost"),
            String::from("Fuzz RP"),
            vec![String::from("https://localhost:8080")],
        )
        .expect("valid policy");
        let expected_challenge = WebAuthnChallenge::from_bytes([0x44; 32]);
        let es256 = carozo_crypto::Es256SigningKey::from_scalar([0x21; 32]).expect("es256 key");
        let (x, y) = es256.public_key().coordinates();
        let es256_pub = PasskeyPublicKey::es256(x, y).expect("valid P-256 passkey key");
        let ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x22; 32]);
        let ed25519_pub =
            PasskeyPublicKey::ed25519(ed25519.public_key().as_bytes())
                .expect("valid Ed25519 passkey key");

        let _ = verify_client_data(&client_data_json, "webauthn.get", &expected_challenge, &policy);
        let _ = verify_registration_response(
            &attestation_object,
            &client_data_json,
            &expected_challenge,
            &policy,
        );

        // Arbitrary untrusted bytes can never forge an ES256 or Ed25519 WebAuthn assertion.
        prop_assert!(
            verify_authentication_response(
                &authenticator_data,
                &client_data_json,
                &signature,
                &expected_challenge,
                &policy,
                &es256_pub,
            )
            .is_err()
        );
        prop_assert!(
            verify_authentication_response(
                &authenticator_data,
                &client_data_json,
                &signature,
                &expected_challenge,
                &policy,
                &ed25519_pub,
            )
            .is_err()
        );

        if let Some(parsed_id) = PasskeyCredentialId::parse_base64url(&cred_id) {
            prop_assert!(!parsed_id.as_bytes().is_empty());
            prop_assert!(parsed_id.as_bytes().len() <= MAX_CREDENTIAL_ID_BYTES);
            let encoded_id = parsed_id.encode_base64url();
            prop_assert_eq!(encoded_id.as_str(), cred_id.as_str());
        }

        let _ = WebAuthnRegFinishInput::from_base64url(
            &challenge_id,
            &cred_id,
            &cred_id,
            cred_id.clone(),
        );
        let _ = WebAuthnAuthFinishInput::from_base64url(
            &challenge_id,
            &cred_id,
            &cred_id,
            &cred_id,
            &cred_id,
        );
    }

    #[test]
    fn fuzz_client_jwks_parser(
        input in adversarial_client_jwks_json(),
        private_member in proptest::sample::select(PRIVATE_JWK_MEMBERS.to_vec()),
    ) {
        if let Ok(set) = ClientPublicKeySet::parse_jwks_json(&input) {
            prop_assert!(!set.keys().is_empty());
            prop_assert!(set.keys().len() <= MAX_CLIENT_JWKS_KEYS);

            let rendered = set.to_jwks_json();
            prop_assert_eq!(ClientPublicKeySet::parse_jwks_json(&rendered), Ok(set.clone()));

            let mut document: serde_json::Value =
                serde_json::from_str(&rendered).expect("rendered client JWKS is valid JSON");
            let entries = document["keys"]
                .as_array_mut()
                .expect("rendered client JWKS carries a keys array");
            prop_assert_eq!(entries.len(), set.keys().len());

            for (entry, key) in entries.iter().zip(set.keys().iter()) {
                let obj = entry.as_object().expect("JWK entry is a JSON object");
                for forbidden in PRIVATE_JWK_MEMBERS {
                    prop_assert!(
                        !obj.contains_key(forbidden),
                        "serialized client JWKS must never contain private member {forbidden}"
                    );
                }
                let jkt = JwkThumbprint::from_public_key(key);
                prop_assert_eq!(jkt.as_str().len(), JWK_THUMBPRINT_LENGTH);
            }

            // Injecting any RFC 7518 private member into a valid JWK must fail closed.
            entries[0]
                .as_object_mut()
                .expect("first JWK entry is a JSON object")
                .insert(
                    private_member.to_owned(),
                    serde_json::Value::String(URL_SAFE_NO_PAD.encode([0x11_u8; 32])),
                );
            let poisoned = serde_json::to_string(&document).expect("poisoned JWKS serializes");
            prop_assert_eq!(
                ClientPublicKeySet::parse_jwks_json(&poisoned),
                Err(JwkError::PrivateMemberPresent)
            );
        }
    }

    #[test]
    fn fuzz_client_assertion_verifier(
        raw_assertion in adversarial_string(),
        bad_aud in adversarial_string(),
        bit_index in 0usize..2048,
        use_ed25519 in any::<bool>(),
    ) {
        let es256 = carozo_crypto::Es256SigningKey::from_scalar([0x31; 32]).expect("valid scalar");
        let (x, y) = es256.public_key().coordinates();
        let ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x32; 32]);
        let client_keys = ClientPublicKeySet::new(vec![
            PublicKey::es256(KeyId::parse("fuzz-es256").unwrap(), x, y)
                .expect("valid P-256 client key"),
            PublicKey::ed25519(
                KeyId::parse("fuzz-ed25519").unwrap(),
                ed25519.public_key().as_bytes(),
            )
            .expect("valid Ed25519 client key"),
        ])
        .expect("valid client key set");

        let client_id = ClientId::parse("fuzz-service").unwrap();
        let client_identifier = ClientIdentifier::Registered(client_id.clone());
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let now = Timestamp::from_millis(1_763_856_050_000);

        // Arbitrary strings must never verify as a client assertion.
        prop_assert!(
            VerifiedClientAssertion::verify(
                &raw_assertion,
                &client_identifier,
                &issuer,
                &client_keys,
                now,
            )
            .is_err()
        );

        let service_client = Client::build(ClientSpec::service(
            client_id,
            Scope::parse("service:read").unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
            ClientAuth::PrivateKeyJwt(client_keys.clone()),
        ))
        .expect("valid service client");
        let clients = FuzzClients(service_client);
        let client_metadata = MemoryClientMetadataResolver::disabled();
        let replay = FuzzReplay;
        let caps = ClientAuthCaps {
            now,
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            replay: &replay,
            presented_cert: None,
        };

        // Drive authenticate_client to exercise unverified subject extraction
        // and full verification without panicking on untrusted input.
        let raw_body = format!(
            "client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={raw_assertion}"
        );
        let raw_decision = fuzz_runtime()
            .block_on(authenticate_client(
                &caps,
                None,
                &raw_body,
                ClientAuthPolicy::ConfidentialOnly,
            ))
            .expect("no infrastructure fault");
        prop_assert!(!raw_decision.outcome.is_granted());

        // Construct a validly signed baseline assertion and verify that any
        // byte mutation fails closed.
        let valid_compact = sign_fuzz_client_assertion(
            &es256,
            &ed25519,
            use_ed25519,
            issuer.as_str(),
        );
        prop_assert!(
            VerifiedClientAssertion::verify(
                &valid_compact,
                &client_identifier,
                &issuer,
                &client_keys,
                now,
            )
            .is_ok()
        );

        let mut bytes = valid_compact.into_bytes();
        let pos = bit_index % bytes.len();
        bytes[pos] = if bytes[pos] == b'A' { b'B' } else { b'A' };
        let mutated = String::from_utf8(bytes).expect("ASCII mutation");
        prop_assert!(
            VerifiedClientAssertion::verify(
                &mutated,
                &client_identifier,
                &issuer,
                &client_keys,
                now,
            )
            .is_err()
        );
        let mutated_body = format!(
            "client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={mutated}"
        );
        let mutated_decision = fuzz_runtime()
            .block_on(authenticate_client(
                &caps,
                None,
                &mutated_body,
                ClientAuthPolicy::ConfidentialOnly,
            ))
            .expect("no infrastructure fault");
        prop_assert!(!mutated_decision.outcome.is_granted());

        // Any signed assertion whose sole aud differs from the issuer must fail
        // closed with AudienceMismatch per RFC 10070.
        if bad_aud != issuer.as_str() {
            let wrong_aud_compact =
                sign_fuzz_client_assertion(&es256, &ed25519, use_ed25519, &bad_aud);
            prop_assert_eq!(
                VerifiedClientAssertion::verify(
                    &wrong_aud_compact,
                    &client_identifier,
                    &issuer,
                    &client_keys,
                    now,
                ),
                Err(TokenVerificationError::AudienceMismatch)
            );
        }
    }

    #[test]
    fn fuzz_dpop_proof_verifier(
        raw_proof in adversarial_string(),
        raw_uri in adversarial_string(),
        raw_nonce_or_key in adversarial_string(),
        bit_index in 0usize..2048,
        use_ed25519 in any::<bool>(),
    ) {
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let nonce_key = DpopNonceKey::from_bytes([0x44; 32]);
        let lifetime = Lifetime::from_secs(120).unwrap();
        let bucket_seconds = nonce_bucket_seconds(lifetime);
        let now = Timestamp::from_millis(1_763_856_050_000);

        let es256 = carozo_crypto::Es256SigningKey::from_scalar([0x41; 32]).expect("valid scalar");
        let (x, y) = es256.public_key().coordinates();
        let ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x42; 32]);
        let expected_jkt = if use_ed25519 {
            let material = PublicKeyMaterial::ed25519(ed25519.public_key().as_bytes())
                .expect("valid Ed25519 material");
            JwkThumbprint::from_material(&material)
        } else {
            let material = PublicKeyMaterial::p256(x, y).expect("valid P-256 material");
            JwkThumbprint::from_material(&material)
        };

        let ctx_require_nonce = DpopVerificationContext {
            issuer: &issuer,
            nonce_key: &nonce_key,
            require_nonce: true,
            nonce_lifetime: lifetime,
            now,
        };
        let ctx_optional_nonce = DpopVerificationContext {
            issuer: &issuer,
            nonce_key: &nonce_key,
            require_nonce: false,
            nonce_lifetime: lifetime,
            now,
        };

        let token_endpoint = "https://issuer.example/oauth2/token";
        let userinfo_endpoint = "https://issuer.example/oauth2/userinfo";
        let access_token = "fuzz-dpop-access-token";

        // Arbitrary strings cannot forge a valid nonce-bearing AS proof or a
        // key-bound RS proof.
        prop_assert!(
            VerifiedDpopProof::verify_for_as(
                &raw_proof,
                DpopHttpMethod::Post,
                token_endpoint,
                &ctx_require_nonce,
            )
            .is_err()
        );
        let _ = VerifiedDpopProof::verify_for_as(
            &raw_proof,
            DpopHttpMethod::Post,
            &raw_uri,
            &ctx_optional_nonce,
        );
        prop_assert!(
            VerifiedDpopProof::verify_for_resource(
                &raw_proof,
                DpopHttpMethod::Get,
                userinfo_endpoint,
                access_token,
                &expected_jkt,
                &ctx_optional_nonce,
            )
            .is_err()
        );
        prop_assert!(
            VerifiedDpopProof::verify_for_resource(
                &raw_proof,
                DpopHttpMethod::Get,
                &raw_uri,
                &raw_proof,
                &expected_jkt,
                &ctx_require_nonce,
            )
            .is_err()
        );

        // Baseline AS proof with a minted AS nonce verifies, and any byte flip
        // fails closed.
        let as_nonce = mint_dpop_nonce(
            &nonce_key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            now,
            bucket_seconds,
        );
        let valid_as = sign_fuzz_dpop_proof(
            &es256,
            &ed25519,
            use_ed25519,
            "POST",
            token_endpoint,
            Some(as_nonce.as_str()),
            None,
        );
        prop_assert!(
            VerifiedDpopProof::verify_for_as(
                &valid_as,
                DpopHttpMethod::Post,
                token_endpoint,
                &ctx_require_nonce,
            )
            .is_ok()
        );
        let mut as_bytes = valid_as.into_bytes();
        let as_pos = bit_index % as_bytes.len();
        as_bytes[as_pos] = if as_bytes[as_pos] == b'A' { b'B' } else { b'A' };
        let mutated_as = String::from_utf8(as_bytes).expect("ASCII mutation");
        prop_assert!(
            VerifiedDpopProof::verify_for_as(
                &mutated_as,
                DpopHttpMethod::Post,
                token_endpoint,
                &ctx_require_nonce,
            )
            .is_err()
        );

        // Baseline RS proof with a minted RS nonce and ath verifies, and any
        // byte flip fails closed.
        let rs_nonce = mint_dpop_nonce(
            &nonce_key,
            &issuer,
            DpopNonceSurface::ResourceServer,
            now,
            bucket_seconds,
        );
        let ath = compute_ath(access_token);
        let valid_rs = sign_fuzz_dpop_proof(
            &es256,
            &ed25519,
            use_ed25519,
            "GET",
            userinfo_endpoint,
            Some(rs_nonce.as_str()),
            Some(ath.as_str()),
        );
        prop_assert!(
            VerifiedDpopProof::verify_for_resource(
                &valid_rs,
                DpopHttpMethod::Get,
                userinfo_endpoint,
                access_token,
                &expected_jkt,
                &ctx_require_nonce,
            )
            .is_ok()
        );
        let mut rs_bytes = valid_rs.into_bytes();
        let rs_pos = bit_index % rs_bytes.len();
        rs_bytes[rs_pos] = if rs_bytes[rs_pos] == b'A' { b'B' } else { b'A' };
        let mutated_rs = String::from_utf8(rs_bytes).expect("ASCII mutation");
        prop_assert!(
            VerifiedDpopProof::verify_for_resource(
                &mutated_rs,
                DpopHttpMethod::Get,
                userinfo_endpoint,
                access_token,
                &expected_jkt,
                &ctx_require_nonce,
            )
            .is_err()
        );

        // URI normalization must never panic and must remain idempotent with no
        // query, fragment, or userinfo components.
        if let Some(normalized) = normalize_htu(&raw_uri) {
            prop_assert!(normalized.starts_with("https://") || normalized.starts_with("http://"));
            prop_assert!(!normalized.contains('?'));
            prop_assert!(!normalized.contains('#'));
            prop_assert!(!normalized.contains('@'));
            prop_assert_eq!(normalize_htu(&normalized), Some(normalized));
        }

        // DPoP nonce key parsing must enforce canonical base64url round-tripping.
        if let Ok(parsed_key) = DpopNonceKey::parse_base64url(&raw_nonce_or_key) {
            let encoded = parsed_key.encode_base64url();
            prop_assert_eq!(encoded.as_str(), raw_nonce_or_key.as_str());
        }

        // Arbitrary strings cannot forge a stateless HMAC-SHA256 DPoP-Nonce on
        // either surface, and cross-surface or mutated nonces must fail closed.
        prop_assert!(!verify_dpop_nonce(
            &raw_nonce_or_key,
            &nonce_key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            now,
            bucket_seconds,
        ));
        prop_assert!(!verify_dpop_nonce(
            &raw_nonce_or_key,
            &nonce_key,
            &issuer,
            DpopNonceSurface::ResourceServer,
            now,
            bucket_seconds,
        ));
        prop_assert!(!verify_dpop_nonce(
            as_nonce.as_str(),
            &nonce_key,
            &issuer,
            DpopNonceSurface::ResourceServer,
            now,
            bucket_seconds,
        ));
        prop_assert!(!verify_dpop_nonce(
            rs_nonce.as_str(),
            &nonce_key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            now,
            bucket_seconds,
        ));

        let mut nonce_bytes = as_nonce.as_str().as_bytes().to_vec();
        let nonce_pos = bit_index % nonce_bytes.len();
        nonce_bytes[nonce_pos] = if nonce_bytes[nonce_pos] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let mutated_nonce = String::from_utf8(nonce_bytes).expect("ASCII nonce mutation");
        prop_assert!(!verify_dpop_nonce(
            &mutated_nonce,
            &nonce_key,
            &issuer,
            DpopNonceSurface::AuthorizationServer,
            now,
            bucket_seconds,
        ));
    }

    #[test]
    fn fuzz_canonical_origin_parser_terminates_and_is_idempotent(
        input in adversarial_origin_string()
    ) {
        if let Ok(canonical) = parse_canonical_origin(&input) {
            prop_assert!(!canonical.is_empty());
            prop_assert!(canonical.len() <= MAX_ORIGIN_BYTES);
            prop_assert!(
                canonical.starts_with("https://") || canonical.starts_with("http://")
            );
            prop_assert!(!canonical.contains('?'));
            prop_assert!(!canonical.contains('#'));
            prop_assert!(!canonical.contains('@'));
            let after_scheme = canonical
                .split_once("://")
                .map(|(_, rest)| rest)
                .expect("canonical origin carries scheme delimiter");
            prop_assert!(!after_scheme.contains('/'));
            prop_assert!(!(canonical.starts_with("https://") && canonical.ends_with(":443")));
            prop_assert!(!(canonical.starts_with("http://") && canonical.ends_with(":80")));
            prop_assert_eq!(parse_canonical_origin(&canonical), Ok(canonical));
        }
    }

    #[test]
    fn fuzz_discovery_scopes_union_is_canonical_and_order_independent(
        raw_scopes in proptest::collection::vec(adversarial_scope_input(), 0..=40)
    ) {
        let parsed: Vec<Scope> = raw_scopes
            .iter()
            .filter_map(|raw| Scope::parse(raw).ok())
            .collect();
        if let Ok(union) = DiscoveryScopes::from_scopes(parsed.iter()) {
            prop_assert!(union.len() <= MAX_DISCOVERY_TOKENS);
            let collected: Vec<&str> = union.tokens().collect();
            prop_assert_eq!(collected.len(), union.len());
            for pair in collected.windows(2) {
                prop_assert!(pair[0] < pair[1], "discovery scope tokens must be strictly sorted");
            }
            for scope in &parsed {
                for token in scope.tokens() {
                    prop_assert!(
                        collected.binary_search(&token).is_ok(),
                        "every input scope token must appear in the union"
                    );
                }
                prop_assert_eq!(
                    DiscoveryScopes::from_scope(scope),
                    DiscoveryScopes::from_scopes([scope]).expect("single scope fits within cap")
                );
            }
            let reversed = DiscoveryScopes::from_scopes(parsed.iter().rev())
                .expect("reversing valid scopes cannot exceed token cap");
            prop_assert_eq!(union, reversed);
        }
    }

    #[test]
    fn fuzz_mldsa_pkcs8_choice_parser(
        variant_idx in 0_usize..4,
        use_both_envelope in any::<bool>(),
        mutation in 0_u8..5,
        offset in 0_usize..4096,
        xor_mask in 1_u8..=255,
        extra in proptest::collection::vec(any::<u8>(), 0..=64),
        raw_pem in adversarial_string(),
    ) {
        let pem_to_der = |pem: &str| -> Vec<u8> {
            let body: String = pem
                .lines()
                .filter(|line| !line.starts_with("-----"))
                .collect();
            base64::engine::general_purpose::STANDARD
                .decode(body)
                .expect("valid PKCS#8 PEM base64")
        };
        let mut der = match variant_idx {
            0..=2 => {
                let (variant, oid, expanded_len) = [
                    (
                        carozo_crypto::MlDsaVariant::MlDsa44,
                        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11][..],
                        2_560_usize,
                    ),
                    (
                        carozo_crypto::MlDsaVariant::MlDsa65,
                        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12][..],
                        4_032_usize,
                    ),
                    (
                        carozo_crypto::MlDsaVariant::MlDsa87,
                        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13][..],
                        4_896_usize,
                    ),
                ][variant_idx];
                let key = carozo_crypto::MlDsaSigningKey::from_seed(variant, [0x42; 32]);
                if use_both_envelope {
                    // Build a structurally valid RFC 9881 `both` PrivateKeyInfo
                    // envelope (SEQUENCE { OCTET STRING seed, OCTET STRING expanded })
                    // so the `both` ASN.1 parser and constant-time comparison
                    // path are exercised under mutation.
                    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
                        let mut out = Vec::with_capacity(body.len() + 4);
                        out.push(tag);
                        if body.len() < 128 {
                            out.push(body.len() as u8);
                        } else if body.len() < 256 {
                            out.push(0x81);
                            out.push(body.len() as u8);
                        } else {
                            out.push(0x82);
                            out.push((body.len() >> 8) as u8);
                            out.push((body.len() & 0xff) as u8);
                        }
                        out.extend_from_slice(body);
                        out
                    }
                    let mut inner_seq = der_tlv(0x04, &[0x42; 32]);
                    inner_seq.extend_from_slice(&der_tlv(0x04, &vec![0x11; expanded_len]));
                    let choice_both = der_tlv(0x30, &inner_seq);
                    let mut pki_body = vec![0x02, 0x01, 0x00];
                    pki_body.extend_from_slice(&der_tlv(0x30, oid));
                    pki_body.extend_from_slice(&der_tlv(0x04, &choice_both));
                    der_tlv(0x30, &pki_body)
                } else {
                    pem_to_der(key.to_pkcs8_pem().expect("RFC 9881 seed PEM encodes").as_str())
                }
            }
            _ => pem_to_der(
                carozo_crypto::Es384SigningKey::from_scalar([0x38; 48])
                    .expect("valid P-384 scalar")
                    .to_pkcs8_pem()
                    .expect("P-384 PEM encodes")
                    .as_str(),
            ),
        };
        match mutation {
            0 => {
                // Single-byte corruption at a valid DER offset.
                if !der.is_empty() {
                    let idx = offset % der.len();
                    der[idx] ^= xor_mask;
                }
            }
            1 => {
                // Truncation to a random prefix.
                if !der.is_empty() {
                    der.truncate(offset % der.len());
                }
            }
            2 => {
                // Trailing garbage bytes after a valid DER document.
                der.extend_from_slice(&extra);
            }
            3 => {
                // Completely arbitrary bytes.
                der = extra;
            }
            _ => {
                // Unmutated valid seed / P-384 DER must round-trip cleanly;
                // synthetic `both` with mismatched expanded bytes must fail closed.
                if variant_idx < 3 {
                    if use_both_envelope {
                        prop_assert!(carozo_crypto::MlDsaSigningKey::from_pkcs8_der(&der).is_err());
                    } else {
                        prop_assert!(carozo_crypto::MlDsaSigningKey::from_pkcs8_der(&der).is_ok());
                    }
                } else {
                    prop_assert!(carozo_crypto::Es384SigningKey::from_pkcs8_der(&der).is_ok());
                }
            }
        }
        let _ = carozo_crypto::MlDsaSigningKey::from_pkcs8_der(&der);
        let _ = carozo_crypto::MlDsaSigningKey::from_pkcs8_pem(&raw_pem);
        let _ = carozo_crypto::Es384SigningKey::from_pkcs8_der(&der);
        let _ = carozo_crypto::Es384SigningKey::from_pkcs8_pem(&raw_pem);
    }

    #[test]
    fn fuzz_pqc_akp_and_p384_jwk_parser(
        mode in 0_u8..6,
        seed_byte in any::<u8>(),
        include_priv in any::<bool>(),
        key_ops_mode in 0_u8..4,
        corrupt_material in any::<bool>(),
        extra_bytes in proptest::collection::vec(any::<u8>(), 0..=64),
    ) {
        let mut obj = serde_json::Map::new();
        obj.insert("kid".to_owned(), serde_json::Value::String("fuzz-pqc-1".to_owned()));
        match mode {
            0..=2 => {
                let variant = [
                    carozo_crypto::MlDsaVariant::MlDsa44,
                    carozo_crypto::MlDsaVariant::MlDsa65,
                    carozo_crypto::MlDsaVariant::MlDsa87,
                ][usize::from(mode)];
                obj.insert("kty".to_owned(), serde_json::Value::String("AKP".to_owned()));
                obj.insert("alg".to_owned(), serde_json::Value::String(variant.jose_name().to_owned()));
                let pub_b64 = if corrupt_material {
                    URL_SAFE_NO_PAD.encode(&extra_bytes)
                } else {
                    let key = carozo_crypto::MlDsaSigningKey::from_seed(variant, [seed_byte; 32]);
                    URL_SAFE_NO_PAD.encode(key.public_key().as_bytes())
                };
                obj.insert("pub".to_owned(), serde_json::Value::String(pub_b64));
            }
            3 => {
                obj.insert("kty".to_owned(), serde_json::Value::String("EC".to_owned()));
                obj.insert("crv".to_owned(), serde_json::Value::String("P-384".to_owned()));
                obj.insert("alg".to_owned(), serde_json::Value::String("ES384".to_owned()));
                if corrupt_material {
                    let bad = URL_SAFE_NO_PAD.encode(&extra_bytes);
                    obj.insert("x".to_owned(), serde_json::Value::String(bad.clone()));
                    obj.insert("y".to_owned(), serde_json::Value::String(bad));
                } else {
                    let scalar = [seed_byte.clamp(1, 0xfe); 48];
                    let key = carozo_crypto::Es384SigningKey::from_scalar(scalar)
                        .expect("clamped nonzero repeated byte is a valid P-384 scalar");
                    let (x, y) = key.public_key().coordinates();
                    obj.insert("x".to_owned(), serde_json::Value::String(URL_SAFE_NO_PAD.encode(x)));
                    obj.insert("y".to_owned(), serde_json::Value::String(URL_SAFE_NO_PAD.encode(y)));
                }
            }
            4 => {
                // Cross-type confusion: AKP with EC members.
                obj.insert("kty".to_owned(), serde_json::Value::String("AKP".to_owned()));
                obj.insert("alg".to_owned(), serde_json::Value::String("ML-DSA-65".to_owned()));
                obj.insert("crv".to_owned(), serde_json::Value::String("P-384".to_owned()));
                obj.insert("pub".to_owned(), serde_json::Value::String(URL_SAFE_NO_PAD.encode(&extra_bytes)));
            }
            _ => {
                // Forbidden symmetric or none algorithm.
                obj.insert("kty".to_owned(), serde_json::Value::String("oct".to_owned()));
                obj.insert("alg".to_owned(), serde_json::Value::String("HS256".to_owned()));
            }
        }
        match key_ops_mode {
            1 => {
                obj.insert("key_ops".to_owned(), serde_json::json!(["verify"]));
            }
            2 => {
                obj.insert("key_ops".to_owned(), serde_json::json!(["sign"]));
            }
            3 => {
                obj.insert("key_ops".to_owned(), serde_json::json!(["encrypt"]));
            }
            _ => {}
        }
        if include_priv {
            obj.insert(
                "priv".to_owned(),
                serde_json::Value::String(URL_SAFE_NO_PAD.encode([0x22_u8; 32])),
            );
        }
        let doc = serde_json::json!({ "keys": [serde_json::Value::Object(obj)] }).to_string();
        let parsed = ClientPublicKeySet::parse_jwks_json(&doc);
        if include_priv {
            prop_assert_eq!(parsed, Err(JwkError::PrivateMemberPresent));
        } else if key_ops_mode >= 2 && mode <= 3 {
            prop_assert_eq!(parsed, Err(JwkError::UnsupportedUse));
        } else if !corrupt_material && mode <= 3 {
            let set = parsed.expect("valid AKP or P-384 JWK must parse cleanly");
            let rendered = set.to_jwks_json();
            prop_assert_eq!(ClientPublicKeySet::parse_jwks_json(&rendered), Ok(set));
        } else if let Ok(set) = parsed {
            let rendered = set.to_jwks_json();
            prop_assert_eq!(ClientPublicKeySet::parse_jwks_json(&rendered), Ok(set));
        }
    }

    #[test]
    fn fuzz_multi_value_resource_form_parser(
        raw in adversarial_multi_form_string(),
        repeat_count in 0_usize..=12,
        dup_key in "[a-z_]{1,12}",
    ) {
        let multi = ["resource", "audience"];
        if let Ok(form) = Form::parse_with_multi(&raw, &multi) {
            prop_assert!(form.len() <= MAX_PAIRS);
            let mut single_seen = std::collections::BTreeSet::new();
            for (name, value) in form.pairs() {
                prop_assert!(name.len() <= MAX_NAME_LENGTH);
                prop_assert!(value.len() <= MAX_VALUE_LENGTH);
                prop_assert!(!name.bytes().any(|b| b < 0x20 || b == 0x7f));
                prop_assert!(!value.bytes().any(|b| b < 0x20 || b == 0x7f));
                if multi.contains(&name) {
                    prop_assert!(!value.is_empty());
                } else {
                    prop_assert!(
                        single_seen.insert(name.to_owned()),
                        "non-allowlisted form key must never repeat"
                    );
                }
            }
            for key in multi {
                let vals = form.values(key);
                prop_assert!(vals.len() <= MAX_REPEATED_VALUES);
                if vals.len() > 1 {
                    prop_assert_eq!(form.value(key), None);
                }
            }
        }

        // Repeating `resource` above MAX_REPEATED_VALUES must fail closed.
        let repeated: String = (0..repeat_count)
            .map(|idx| format!("resource=https%3A%2F%2Fr{idx}.example.test"))
            .collect::<Vec<_>>()
            .join("&");
        let parsed = Form::parse_with_multi(&repeated, &multi);
        if repeat_count <= MAX_REPEATED_VALUES {
            let form = parsed.expect("bounded repeated resource parses");
            prop_assert_eq!(form.values("resource").len(), repeat_count);
        } else {
            prop_assert_eq!(parsed, Err(WireError::TooManyRepeatedValues));
        }

        // Empty multi-value parameter fails closed.
        prop_assert_eq!(
            Form::parse_with_multi("resource=", &multi),
            Err(WireError::EmptyMultiValue)
        );
        prop_assert_eq!(
            Form::parse_with_multi("audience=", &multi),
            Err(WireError::EmptyMultiValue)
        );

        // Non-allowlisted duplicate keys always fail closed with DuplicateName.
        if !multi.contains(&dup_key.as_str()) {
            let duplicated = format!("{dup_key}=a&{dup_key}=b");
            prop_assert_eq!(
                Form::parse_with_multi(&duplicated, &multi),
                Err(WireError::DuplicateName)
            );
        }
    }

    #[test]
    fn fuzz_external_jwks_and_rsa_parser(
        input in adversarial_external_jwks_json(),
        private_member in proptest::sample::select(PRIVATE_JWK_MEMBERS.to_vec()),
        n_bytes in proptest::collection::vec(any::<u8>(), 0..=540),
        e_bytes in proptest::collection::vec(any::<u8>(), 0..=12),
    ) {
        if let Ok(set) = ExternalKeySet::parse_jwks_json(&input) {
            prop_assert!(!set.keys().is_empty());
            prop_assert!(set.keys().len() <= MAX_EXTERNAL_JWKS_KEYS);
            let mut kids = std::collections::BTreeSet::new();
            for key in set.keys() {
                if let Some(kid) = key.key_id() {
                    prop_assert!(kids.insert(kid.as_str().to_owned()));
                }
            }

            // Injecting any RFC 7518 private member into a parsed valid JWKS
            // document must fail closed with PrivateMemberPresent.
            if let Ok(mut doc) = serde_json::from_str::<serde_json::Value>(&input)
                && let Some(keys) = doc.get_mut("keys").and_then(serde_json::Value::as_array_mut)
                && let Some(first) = keys.first_mut().and_then(serde_json::Value::as_object_mut)
            {
                first.insert(
                    private_member.to_owned(),
                    serde_json::Value::String(URL_SAFE_NO_PAD.encode([0x11_u8; 32])),
                );
                let poisoned = serde_json::to_string(&doc).expect("poisoned JWKS serializes");
                prop_assert_eq!(
                    ExternalKeySet::parse_jwks_json(&poisoned),
                    Err(ExternalKeyError::PrivateMemberPresent)
                );
            }
        }

        // Direct RSA component validation enforces bit bounds, minimal
        // big-endian representation, odd modulus, and odd e in [65537, MAX].
        if let Ok(rsa_key) = RsaVerifyingKey::from_components_be(&n_bytes, &e_bytes) {
            prop_assert!(!n_bytes.is_empty() && !e_bytes.is_empty());
            prop_assert!(n_bytes[0] != 0 && e_bytes[0] != 0);
            prop_assert_eq!(n_bytes[n_bytes.len() - 1] & 1, 1);
            let bits = rsa_key.modulus_bits();
            prop_assert!((RSA_MIN_MODULUS_BITS..=RSA_MAX_MODULUS_BITS).contains(&bits));
            prop_assert!(e_bytes.len() <= 8);
            let mut e_u64 = 0_u64;
            for &byte in &e_bytes {
                e_u64 = (e_u64 << 8) | u64::from(byte);
            }
            prop_assert!((RSA_MIN_EXPONENT..=RSA_MAX_EXPONENT).contains(&e_u64));
            prop_assert_eq!(e_u64 & 1, 1);
        }
    }

    #[test]
    fn fuzz_actor_chain_parser_and_depth_cap(
        raw_json in adversarial_actor_json(),
        depth in 1_usize..=10,
    ) {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&raw_json)
            && let Ok(chain) = ActorChain::from_json_value(&value)
        {
            prop_assert!(chain.depth() >= 1);
            prop_assert!(usize::from(chain.depth()) <= MAX_ACTOR_DEPTH);
            let rendered = chain.to_json_value();
            prop_assert_eq!(ActorChain::from_json_value(&rendered), Ok(chain));
        }

        // Build a synthetic nested `act` JSON object of exact `depth` and
        // confirm hard cap enforcement at MAX_ACTOR_DEPTH = 4.
        let mut nested: Option<serde_json::Value> = None;
        for hop in (1..=depth).rev() {
            let mut obj = serde_json::Map::new();
            obj.insert(
                String::from("sub"),
                serde_json::Value::String(format!("workload-{hop}")),
            );
            obj.insert(
                String::from("client_id"),
                serde_json::Value::String(format!("client-{hop}")),
            );
            if let Some(inner) = nested {
                obj.insert(String::from("act"), inner);
            }
            nested = Some(serde_json::Value::Object(obj));
        }
        let root = nested.expect("depth >= 1");
        let parsed = ActorChain::from_json_value(&root);
        if depth <= MAX_ACTOR_DEPTH {
            let chain = parsed.expect("depth within MAX_ACTOR_DEPTH parses");
            prop_assert_eq!(usize::from(chain.depth()), depth);
            prop_assert_eq!(ActorChain::from_json_value(&chain.to_json_value()), Ok(chain));
        } else {
            prop_assert_eq!(parsed, Err(ActorChainError::DepthExceeded));
        }
    }

    #[test]
    fn fuzz_spiffe_id_and_cert_thumbprint_parser(
        raw_spiffe in adversarial_spiffe_string(),
        raw_thumbprint in adversarial_string(),
        raw_issuer_url in adversarial_origin_string(),
        raw_issuer_id in adversarial_string(),
    ) {
        if let Ok(spiffe) = SpiffeId::parse(&raw_spiffe) {
            prop_assert!(spiffe.as_str().len() <= MAX_SPIFFE_ID_BYTES);
            prop_assert!(spiffe.as_str().starts_with("spiffe://"));
            prop_assert!(!spiffe.trust_domain().is_empty());
            prop_assert!(spiffe.trust_domain().len() <= MAX_SPIFFE_TRUST_DOMAIN_BYTES);
            prop_assert!(
                spiffe
                    .trust_domain()
                    .bytes()
                    .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_'))
            );
            prop_assert!(spiffe.workload_path().starts_with('/'));
            prop_assert!(!spiffe.as_str().contains('?'));
            prop_assert!(!spiffe.as_str().contains('#'));
            prop_assert!(!spiffe.as_str().contains('%'));
            prop_assert_eq!(SpiffeId::parse(spiffe.as_str()), Ok(spiffe));
        }

        if let Ok(tp) = CertThumbprint::parse(&raw_thumbprint) {
            let encoded = tp.encode();
            prop_assert_eq!(encoded.len(), CERT_THUMBPRINT_ENCODED_LEN);
            prop_assert_eq!(encoded.as_str(), raw_thumbprint.as_str());
            prop_assert_eq!(CertThumbprint::parse(&encoded), Ok(tp));
        }

        if let Ok(url) = ExternalIssuerUrl::parse(&raw_issuer_url) {
            prop_assert!(url.as_str().len() <= MAX_EXTERNAL_URL_BYTES);
            prop_assert!(url.as_str().to_ascii_lowercase().starts_with("https://"));
            prop_assert!(!url.as_str().contains('?'));
            prop_assert!(!url.as_str().contains('#'));
            let authority = url.as_str()["https://".len()..]
                .split('/')
                .next()
                .unwrap_or("");
            prop_assert!(!authority.contains('@'));
            prop_assert_eq!(ExternalIssuerUrl::parse(url.as_str()), Ok(url));
        }

        if let Ok(id) = TrustedIssuerId::parse(&raw_issuer_id) {
            prop_assert!(!id.as_str().is_empty());
            prop_assert!(id.as_str().len() <= 64);
            prop_assert_eq!(TrustedIssuerId::parse(id.as_str()), Ok(id));
        }
    }

    #[test]
    fn fuzz_external_assertion_verifier(
        raw_assertion in adversarial_string(),
        arbitrary_typ in prop_oneof![
            any::<String>(),
            Just(String::from("aaaaaaaaaaa😀")),
            Just(String::from("aaaaaaaaaa😀")),
            Just(String::from("application/😀")),
            Just(String::from("ééééééé")),
        ],
        forbidden_typ in proptest::sample::select(vec![
            "at+jwt",
            "AT+JWT",
            "application/at+jwt",
            "dpop+jwt",
            "application/dpop+jwt",
            "client-authentication+jwt",
            "application/client-authentication+jwt",
            "secevent+jwt",
            "application/secevent+jwt",
        ]),
        bit_index in 0_usize..2048,
        use_ed25519 in any::<bool>(),
    ) {
        let ext_es256 = carozo_crypto::Es256SigningKey::from_scalar([0x61; 32]).expect("valid scalar");
        let (x, y) = ext_es256.public_key().coordinates();
        let ext_ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x62; 32]);
        let keys = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("ext-es256").unwrap()),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(x, y).unwrap()),
                None,
                None,
            )
            .unwrap(),
            ExternalPublicKey::new(
                Some(KeyId::parse("ext-ed25519").unwrap()),
                Some(ExternalAlgorithm::Ed25519),
                ExternalKeyMaterial::Native(
                    PublicKeyMaterial::ed25519(ext_ed25519.public_key().as_bytes()).unwrap(),
                ),
                None,
                None,
            )
            .unwrap(),
        ])
        .unwrap();

        let es256_only_issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: TrustedIssuerId::parse("fuzz-idp").unwrap(),
            issuer_url: ExternalIssuerUrl::parse("https://idp.fuzz.example").unwrap(),
            key_source: ExternalKeySource::StaticKeys(keys.clone()),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: vec![String::from("workload-api")],
            allowed_grants: ExternalAllowedGrants::both(),
            allowed_scopes: Scope::parse("workloads:read").unwrap(),
            subject_rules: vec![SubjectMatchRule::prefix("system:serviceaccount:prod:").unwrap()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_secs(600).unwrap(),
            enabled: true,
        })
        .unwrap();

        let as_issuer = Issuer::parse("https://issuer.example").unwrap();
        let now = Timestamp::from_millis(1_763_856_050_000);

        // Arbitrary strings must never verify.
        prop_assert!(
            VerifiedExternalAssertion::verify(
                &raw_assertion,
                &es256_only_issuer,
                &keys,
                &as_issuer,
                now,
            )
            .is_err()
        );

        // Valid baseline assertion signed with allowed ES256 verifies cleanly,
        // and any single-byte mutation fails closed.
        let valid = sign_fuzz_external_assertion(
            &ext_es256,
            &ext_ed25519,
            false,
            Some("JWT"),
            "ES256",
        );
        prop_assert!(
            VerifiedExternalAssertion::verify(&valid, &es256_only_issuer, &keys, &as_issuer, now)
                .is_ok()
        );
        let mut bytes = valid.into_bytes();
        let pos = bit_index % bytes.len();
        bytes[pos] = if bytes[pos] == b'A' { b'B' } else { b'A' };
        let mutated = String::from_utf8(bytes).expect("ASCII mutation");
        prop_assert!(
            VerifiedExternalAssertion::verify(
                &mutated,
                &es256_only_issuer,
                &keys,
                &as_issuer,
                now,
            )
            .is_err()
        );

        // Cross-protocol `typ` values unconditionally fail with ForbiddenTokenType.
        let cross_typ = sign_fuzz_external_assertion(
            &ext_es256,
            &ext_ed25519,
            false,
            Some(forbidden_typ),
            "ES256",
        );
        prop_assert_eq!(
            VerifiedExternalAssertion::verify(
                &cross_typ,
                &es256_only_issuer,
                &keys,
                &as_issuer,
                now,
            ),
            Err(ExternalAssertionError::ForbiddenTokenType)
        );

        // Arbitrary UTF-8 `typ` values (including multi-byte characters crossing
        // byte index 12) must never panic inside `is_forbidden_external_typ`.
        let utf8_typ_assertion = sign_fuzz_external_assertion(
            &ext_es256,
            &ext_ed25519,
            false,
            Some(arbitrary_typ.as_str()),
            "ES256",
        );
        let utf8_outcome = VerifiedExternalAssertion::verify(
            &utf8_typ_assertion,
            &es256_only_issuer,
            &keys,
            &as_issuer,
            now,
        );
        prop_assert!(
            matches!(
                utf8_outcome,
                Ok(_) | Err(ExternalAssertionError::ForbiddenTokenType)
            ),
            "arbitrary UTF-8 typ must either verify or fail closed with ForbiddenTokenType, got {utf8_outcome:?}"
        );

        // Disallowed algorithms (Ed25519 when policy allows ES256 only, or none)
        // unconditionally fail with UnsupportedAlgorithm.
        let disallowed_alg = if use_ed25519 {
            sign_fuzz_external_assertion(&ext_es256, &ext_ed25519, true, Some("JWT"), "Ed25519")
        } else {
            sign_fuzz_external_assertion(&ext_es256, &ext_ed25519, false, Some("JWT"), "none")
        };
        prop_assert_eq!(
            VerifiedExternalAssertion::verify(
                &disallowed_alg,
                &es256_only_issuer,
                &keys,
                &as_issuer,
                now,
            ),
            Err(ExternalAssertionError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn fuzz_presented_client_cert_spiffe_only_never_matches_general_pki(
        raw_dn in "[a-zA-Z0-9=,._ -]{1,48}",
        raw_dns in "[a-z0-9.-]{1,32}",
        raw_email_local in "[a-z0-9._-]{1,16}",
        raw_email_domain in "[a-z0-9.-]{1,16}",
        octets in any::<[u8; 4]>(),
    ) {
        let verified_spiffe =
            SpiffeId::parse("spiffe://prod.example/ns/payments/sa/checkout").expect("valid SPIFFE");
        let spoofed_spiffe =
            SpiffeId::parse("spiffe://prod.example/ns/payments/sa/admin").expect("valid SPIFFE");
        let non_spiffe_uri = format!("https://{raw_dns}/workload");
        let email = format!("{raw_email_local}@{raw_email_domain}");
        let ip = IpAddr::V4(Ipv4Addr::from(octets));

        let cert = PresentedClientCert::new(
            CertThumbprint::from_bytes([0x77; 32]),
            CertTrust::SpiffeOnly(verified_spiffe.clone()),
        );

        prop_assert!(cert.is_ca_verified());
        prop_assert!(!cert.is_general_ca_verified());
        prop_assert_eq!(cert.verified_spiffe_id(), Some(&verified_spiffe));

        prop_assert!(cert.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri(verified_spiffe.as_str()).expect("valid SPIFFE SAN URI"),
        ));
        prop_assert!(!cert.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri(spoofed_spiffe.as_str()).expect("valid SPIFFE SAN URI"),
        ));
        prop_assert!(!cert.matches_tls_client_auth(
            &TlsClientAuthSubject::subject_dn(&raw_dn).expect("valid DN"),
        ));
        prop_assert!(!cert.matches_tls_client_auth(
            &TlsClientAuthSubject::san_dns(&raw_dns).expect("valid DNS SAN"),
        ));
        prop_assert!(!cert.matches_tls_client_auth(
            &TlsClientAuthSubject::san_uri(&non_spiffe_uri).expect("valid URI SAN"),
        ));
        prop_assert!(!cert.matches_tls_client_auth(&TlsClientAuthSubject::san_ip(ip)));
        prop_assert!(!cert.matches_tls_client_auth(
            &TlsClientAuthSubject::san_email(&email).expect("valid email SAN"),
        ));
    }

    #[test]
    fn fuzz_cimd_url_and_document_parser(
        raw_url in adversarial_cimd_url(),
        raw_doc in adversarial_cimd_document(),
    ) {
        let now = Timestamp::from_millis(1_763_856_050_000);
        let policy = CimdPolicy::new(
            Audience::parse(&["https://mcp.example.test"]).expect("valid audience"),
            Scope::parse("openid mcp:read").expect("valid scope"),
        );

        // 1. Fuzz ClientMetadataUrl::parse and ClientIdentifier::parse_protocol.
        if let Ok(url) = ClientMetadataUrl::parse(&raw_url) {
            let s = url.as_str();
            prop_assert!(s.len() <= MAX_CLIENT_METADATA_URL_BYTES);
            prop_assert!(s.starts_with("https://"));
            prop_assert!(!s.contains('#'));
            prop_assert!(!s.contains('@'));
            // Non-root path without dot segments.
            let authority_and_rest = &s["https://".len()..];
            let slash = authority_and_rest.find('/').expect("accepted CIMD URL has path");
            let authority = &authority_and_rest[..slash];
            let host = if let Some(rest) = authority.strip_prefix('[') {
                rest.split_once(']')
                    .map(|(ipv6, _)| ipv6)
                    .expect("bracketed IPv6 literal closes")
            } else {
                authority.split_once(':').map_or(authority, |(h, _)| h)
            };
            if host.parse::<Ipv4Addr>().is_err() && host.parse::<Ipv6Addr>().is_err() {
                prop_assert!(!host.is_empty() && host.len() <= 255);
                for label in host.split('.') {
                    prop_assert!(!label.is_empty() && label.len() <= 63);
                    prop_assert!(!label.starts_with('-') && !label.ends_with('-'));
                    prop_assert!(
                        label
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    );
                }
            }
            let path = &authority_and_rest[slash..];
            let path_no_query = path.split('?').next().unwrap_or(path);
            prop_assert!(path_no_query.len() > 1);
            for seg in path_no_query.split('/') {
                prop_assert!(seg != "." && seg != "..");
            }
            prop_assert_eq!(ClientMetadataUrl::parse(s), Ok(url.clone()));
            prop_assert_eq!(
                ClientIdentifier::parse_protocol(s),
                Ok(ClientIdentifier::MetadataUrl(url))
            );
        }
        let _ = ClientIdentifier::parse_protocol(&raw_url);

        // Non-LDH DNS hostnames must always fail closed with MalformedHost.
        for bad_host_url in [
            "https://bad!host/oauth/client.json",
            "https://-leading.fuzz.example/oauth/client.json",
            "https://trailing-.fuzz.example/oauth/client.json",
            "https://bad_underscore.fuzz.example/oauth/client.json",
            "https://.fuzz.example/oauth/client.json",
            "https://fuzz.example./oauth/client.json",
            "https://a..b.fuzz.example/oauth/client.json",
        ] {
            prop_assert_eq!(
                ClientMetadataUrl::parse(bad_host_url),
                Err(ClientMetadataUrlError::MalformedHost)
            );
        }

        // 2. Fuzz parse_metadata_document on arbitrary and mutated JSON payloads.
        let expected_url =
            ClientMetadataUrl::parse("https://agent.fuzz.example/oauth/client.json")
                .expect("valid metadata url");
        if let Ok(client) =
            parse_metadata_document(&expected_url, raw_doc.as_bytes(), &policy, now)
        {
            prop_assert_eq!(client.origin(), ClientOrigin::MetadataDocument);
            prop_assert_eq!(
                client.id(),
                &ClientIdentifier::MetadataUrl(expected_url.clone())
            );
            prop_assert!(client.scopes().is_subset_of(policy.allowed_scopes()));
            prop_assert_eq!(client.audience(), policy.allowed_audiences());
            prop_assert!(!client.allowed_grants().has_client_credentials());
            prop_assert!(!client.allowed_grants().has_token_exchange());
            prop_assert!(!client.allowed_grants().has_jwt_bearer());
            if let Ok(serde_json::Value::Object(map)) = serde_json::from_str(&raw_doc)
                && let Some(serde_json::Value::Array(methods)) =
                    map.get("token_endpoint_auth_methods_supported")
                && !methods.iter().any(|entry| entry.as_str() == Some("none"))
            {
                prop_assert!(
                    !matches!(client.auth(), ClientAuth::None),
                    "draft-03 CIMD document excluding \"none\" must never downgrade to ClientAuth::None"
                );
            }
        }

        // 3. Targeted security invariants always fail closed with exact reasons.
        let with_secret = r#"{"client_id":"https://agent.fuzz.example/oauth/client.json","client_secret":"s","redirect_uris":["http://127.0.0.1:42100/cb"],"grant_types":["authorization_code"],"response_types":["code"]}"#;
        prop_assert_eq!(
            parse_metadata_document(&expected_url, with_secret.as_bytes(), &policy, now),
            Err(CimdRejectionReason::ForbiddenSecret)
        );
        let with_jwks_uri = r#"{"client_id":"https://agent.fuzz.example/oauth/client.json","token_endpoint_auth_method":"private_key_jwt","jwks_uri":"https://agent.fuzz.example/jwks.json","redirect_uris":["http://127.0.0.1:42100/cb"],"grant_types":["authorization_code"],"response_types":["code"]}"#;
        prop_assert_eq!(
            parse_metadata_document(&expected_url, with_jwks_uri.as_bytes(), &policy, now),
            Err(CimdRejectionReason::UnsupportedAuthMethod)
        );
        let with_supported_secret = r#"{"client_id":"https://agent.fuzz.example/oauth/client.json","token_endpoint_auth_methods_supported":["client_secret_basic"],"redirect_uris":["http://127.0.0.1:42100/cb"],"grant_types":["authorization_code"],"response_types":["code"]}"#;
        prop_assert_eq!(
            parse_metadata_document(&expected_url, with_supported_secret.as_bytes(), &policy, now),
            Err(CimdRejectionReason::UnsupportedAuthMethod)
        );
        let mismatched_id = r#"{"client_id":"https://other.fuzz.example/oauth/client.json","redirect_uris":["http://127.0.0.1:42100/cb"],"grant_types":["authorization_code"],"response_types":["code"]}"#;
        prop_assert_eq!(
            parse_metadata_document(&expected_url, mismatched_id.as_bytes(), &policy, now),
            Err(CimdRejectionReason::ClientIdMismatch)
        );
    }

    #[test]
    fn fuzz_id_jag_assertion_verifier(
        raw_assertion in adversarial_string(),
        wrong_typ in proptest::sample::select(vec![
            "JWT",
            "at+jwt",
            "dpop+jwt",
            "client-authentication+jwt",
            "secevent+jwt",
            "application/jwt",
        ]),
        bad_aud in prop_oneof![
            Just(String::from("https://issuer.example/oauth2/token")),
            Just(String::from("workload-api")),
            Just(String::from("https://other.example")),
            "[a-zA-Z0-9:/._-]{1,48}",
        ],
        bit_index in 0_usize..2048,
        use_ed25519 in any::<bool>(),
    ) {
        let ext_es256 = carozo_crypto::Es256SigningKey::from_scalar([0x71; 32]).expect("valid scalar");
        let (x, y) = ext_es256.public_key().coordinates();
        let ext_ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x72; 32]);
        let keys = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("jag-es256").unwrap()),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(x, y).unwrap()),
                None,
                None,
            )
            .unwrap(),
            ExternalPublicKey::new(
                Some(KeyId::parse("jag-ed25519").unwrap()),
                Some(ExternalAlgorithm::Ed25519),
                ExternalKeyMaterial::Native(
                    PublicKeyMaterial::ed25519(ext_ed25519.public_key().as_bytes()).unwrap(),
                ),
                None,
                None,
            )
            .unwrap(),
        ])
        .unwrap();

        let trusted_issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: TrustedIssuerId::parse("fuzz-jag-idp").unwrap(),
            issuer_url: ExternalIssuerUrl::parse("https://idp.fuzz.example").unwrap(),
            key_source: ExternalKeySource::StaticKeys(keys.clone()),
            allowed_algorithms: vec![ExternalAlgorithm::Es256, ExternalAlgorithm::Ed25519],
            accepted_audiences: vec![String::from("workload-api")],
            allowed_grants: ExternalAllowedGrants::both(),
            allowed_scopes: Scope::parse("workloads:read").unwrap(),
            subject_rules: vec![SubjectMatchRule::prefix("system:serviceaccount:prod:").unwrap()],
            replay_policy: ExternalReplayPolicy::RequireUniqueJti,
            max_token_age: Lifetime::from_secs(600).unwrap(),
            enabled: true,
        })
        .unwrap();

        let as_issuer = Issuer::parse("https://issuer.example").unwrap();
        let now = Timestamp::from_millis(1_763_856_050_000);

        // Arbitrary strings must never verify as an ID-JAG assertion.
        prop_assert!(
            VerifiedIdJagAssertion::verify(
                &raw_assertion,
                &trusted_issuer,
                &keys,
                &as_issuer,
                now,
            )
            .is_err()
        );

        // Valid ES256/Ed25519 ID-JAG verifies cleanly under VerifiedIdJagAssertion
        // and is always rejected as ForbiddenTokenType by VerifiedExternalAssertion.
        let valid = sign_fuzz_id_jag_assertion(
            &ext_es256,
            &ext_ed25519,
            use_ed25519,
            Some(ID_JAG_TYPE_HEADER),
            serde_json::Value::String(as_issuer.as_str().to_owned()),
        );
        prop_assert!(
            VerifiedIdJagAssertion::verify(&valid, &trusted_issuer, &keys, &as_issuer, now).is_ok()
        );
        prop_assert_eq!(
            VerifiedExternalAssertion::verify(&valid, &trusted_issuer, &keys, &as_issuer, now),
            Err(ExternalAssertionError::ForbiddenTokenType)
        );

        // Any single-byte mutation fails closed.
        let mut bytes = valid.into_bytes();
        let pos = bit_index % bytes.len();
        bytes[pos] = if bytes[pos] == b'A' { b'B' } else { b'A' };
        let mutated = String::from_utf8(bytes).expect("ASCII mutation");
        prop_assert!(
            VerifiedIdJagAssertion::verify(&mutated, &trusted_issuer, &keys, &as_issuer, now)
                .is_err()
        );

        // Wrong or missing typ fails with ForbiddenTokenType.
        let bad_typ_jwt = sign_fuzz_id_jag_assertion(
            &ext_es256,
            &ext_ed25519,
            use_ed25519,
            Some(wrong_typ),
            serde_json::Value::String(as_issuer.as_str().to_owned()),
        );
        prop_assert_eq!(
            VerifiedIdJagAssertion::verify(&bad_typ_jwt, &trusted_issuer, &keys, &as_issuer, now),
            Err(ExternalAssertionError::ForbiddenTokenType)
        );

        // Single-element array aud matching as_issuer succeeds per ID-JAG draft-06
        // section 4.4.1 and RFC 10070, while multi-element array aud fails with
        // AudienceMismatch.
        let single_array_aud_jwt = sign_fuzz_id_jag_assertion(
            &ext_es256,
            &ext_ed25519,
            use_ed25519,
            Some(ID_JAG_TYPE_HEADER),
            serde_json::json!([as_issuer.as_str()]),
        );
        prop_assert!(
            VerifiedIdJagAssertion::verify(
                &single_array_aud_jwt,
                &trusted_issuer,
                &keys,
                &as_issuer,
                now,
            )
            .is_ok()
        );
        let multi_array_aud_jwt = sign_fuzz_id_jag_assertion(
            &ext_es256,
            &ext_ed25519,
            use_ed25519,
            Some(ID_JAG_TYPE_HEADER),
            serde_json::json!([as_issuer.as_str(), "https://other.example"]),
        );
        prop_assert_eq!(
            VerifiedIdJagAssertion::verify(
                &multi_array_aud_jwt,
                &trusted_issuer,
                &keys,
                &as_issuer,
                now,
            ),
            Err(ExternalAssertionError::AudienceMismatch)
        );

        // Non-issuer string aud (including accepted_audiences and token endpoint)
        // fails with AudienceMismatch.
        if bad_aud != as_issuer.as_str() {
            let wrong_aud_jwt = sign_fuzz_id_jag_assertion(
                &ext_es256,
                &ext_ed25519,
                use_ed25519,
                Some(ID_JAG_TYPE_HEADER),
                serde_json::Value::String(bad_aud),
            );
            prop_assert_eq!(
                VerifiedIdJagAssertion::verify(
                    &wrong_aud_jwt,
                    &trusted_issuer,
                    &keys,
                    &as_issuer,
                    now,
                ),
                Err(ExternalAssertionError::AudienceMismatch)
            );
        }
    }

    #[test]
    fn fuzz_acr_values_parser(raw in adversarial_acr_values()) {
        if let Ok(parsed) = AcrValues::parse(&raw) {
            prop_assert!(!raw.is_empty());
            prop_assert!(raw.len() <= MAX_ACR_VALUES_BYTES);
            prop_assert!(!parsed.values().is_empty());
            prop_assert!(parsed.values().len() <= MAX_ACR_VALUES_COUNT);
            for token in parsed.values() {
                prop_assert!(!token.is_empty());
                prop_assert!(token.bytes().all(|b| (0x21..=0x7e).contains(&b)));
            }
            // Preference-order resolution matches the first supported token and
            // never downgrades unknown URNs to Acr::Level1.
            let expected = parsed.values().iter().find_map(|token| Acr::parse(token));
            prop_assert_eq!(parsed.resolve_supported(), expected);
            if parsed
                .values()
                .iter()
                .all(|token| token != Acr::Level1.as_str() && token != Acr::Level2.as_str())
            {
                prop_assert_eq!(parsed.resolve_supported(), None);
            }
            let rejoined = parsed.values().join(" ");
            prop_assert_eq!(AcrValues::parse(&rejoined), Ok(parsed));
        }
    }

    #[test]
    fn fuzz_authorization_details_parser_and_subset(
        raw in adversarial_authorization_details_json(),
        extra_action in "[a-z/_-]{1,16}",
    ) {
        let allowed_types = vec![
            AuthorizationDetailType::parse("mcp_tool").expect("valid type"),
            AuthorizationDetailType::parse("payment_initiation").expect("valid type"),
        ];
        let allowed_audience =
            Audience::parse(&["https://mcp.example.test", "https://api.example.test"])
                .expect("valid audience");

        if let Ok(details) = AuthorizationDetails::parse_json(&raw) {
            prop_assert!(!details.is_empty());
            prop_assert!(details.len() <= MAX_AUTHZ_DETAILS_ITEMS);

            // Canonical JSON serialization round-trips idempotently within bounds.
            let canonical = details.to_json_string();
            prop_assert!(canonical.len() <= MAX_AUTHZ_DETAILS_BYTES);
            prop_assert_eq!(AuthorizationDetails::parse_json(&canonical), Ok(details.clone()));

            // Plain-text summary rendering never panics and produces at least
            // one non-empty line per authorization detail entry.
            let lines = details.summary_lines();
            prop_assert!(lines.len() >= details.len());
            prop_assert!(lines.iter().all(|line| !line.is_empty()));

            // Reflexivity of deterministic RFC 9396 subset checking.
            prop_assert!(details.is_subset_of(&details));

            // Policy validation fails closed whenever allowed_types is empty.
            prop_assert_eq!(
                details.validate_for_client(&[], &allowed_audience),
                Err(AuthorizationDetailsError::DisallowedType)
            );
            let _ = details.validate_for_client(&allowed_types, &allowed_audience);
        }

        // Targeted subset invariants: narrowing actions succeeds, adding a new
        // action fails, and changing an opaque extension fails.
        let granted = AuthorizationDetails::parse_json(
            r#"[{"type":"mcp_tool","locations":["https://mcp.example.test"],"actions":["tools/list","tools/call"],"server":"fs"}]"#,
        )
        .expect("valid granted details");
        let narrowed = AuthorizationDetails::parse_json(
            r#"[{"type":"mcp_tool","locations":["https://mcp.example.test"],"actions":["tools/call"],"server":"fs"}]"#,
        )
        .expect("valid narrowed details");
        let altered_ext = AuthorizationDetails::parse_json(
            r#"[{"type":"mcp_tool","locations":["https://mcp.example.test"],"actions":["tools/call"],"server":"shell"}]"#,
        )
        .expect("valid altered extension details");
        prop_assert!(narrowed.is_subset_of(&granted));
        prop_assert!(!granted.is_subset_of(&narrowed));
        prop_assert!(!altered_ext.is_subset_of(&granted));

        if extra_action != "tools/list" && extra_action != "tools/call" {
            let widened_json = format!(
                r#"[{{"type":"mcp_tool","locations":["https://mcp.example.test"],"actions":["{extra_action}"],"server":"fs"}}]"#
            );
            if let Ok(widened) = AuthorizationDetails::parse_json(&widened_json) {
                prop_assert!(!widened.is_subset_of(&granted));
            }
        }
    }
}

#[test]
fn external_assertion_typ_utf8_boundary_never_panics() {
    let ext_es256 = carozo_crypto::Es256SigningKey::from_scalar([0x61; 32]).expect("valid scalar");
    let (x, y) = ext_es256.public_key().coordinates();
    let ext_ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x62; 32]);
    let keys = ExternalKeySet::new(vec![
        ExternalPublicKey::new(
            Some(KeyId::parse("ext-es256").expect("valid kid")),
            Some(ExternalAlgorithm::Es256),
            ExternalKeyMaterial::Native(PublicKeyMaterial::p256(x, y).expect("valid P-256")),
            None,
            None,
        )
        .expect("valid external key"),
    ])
    .expect("valid key set");
    let trusted_issuer = TrustedIssuer::build(TrustedIssuerSpec {
        id: TrustedIssuerId::parse("utf8-typ-idp").expect("valid issuer id"),
        issuer_url: ExternalIssuerUrl::parse("https://idp.fuzz.example").expect("valid URL"),
        key_source: ExternalKeySource::StaticKeys(keys.clone()),
        allowed_algorithms: vec![ExternalAlgorithm::Es256],
        accepted_audiences: vec![String::from("workload-api")],
        allowed_grants: ExternalAllowedGrants::both(),
        allowed_scopes: Scope::parse("workloads:read").expect("valid scope"),
        subject_rules: vec![
            SubjectMatchRule::prefix("system:serviceaccount:prod:").expect("valid prefix"),
        ],
        replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
        max_token_age: Lifetime::from_secs(600).expect("valid lifetime"),
        enabled: true,
    })
    .expect("valid trusted issuer");
    let as_issuer = Issuer::parse("https://issuer.example").expect("valid issuer");
    let now = Timestamp::from_millis(1_763_856_050_000);

    // Every non-forbidden UTF-8 `typ` straddling byte index 12 must verify
    // cleanly without panicking on a non-character boundary.
    for safe_typ in [
        "aaaaaaaaaaa😀",
        "aaaaaaaaaa😀",
        "aaaaaaaaaaaa😀",
        "application/😀",
        "ééééééé",
    ] {
        let compact =
            sign_fuzz_external_assertion(&ext_es256, &ext_ed25519, false, Some(safe_typ), "ES256");
        assert!(
            VerifiedExternalAssertion::verify(&compact, &trusted_issuer, &keys, &as_issuer, now)
                .is_ok(),
            "non-forbidden UTF-8 typ {safe_typ:?} must verify without panicking"
        );
    }

    // Forbidden prefixed `typ` values still fail closed with ForbiddenTokenType.
    let forbidden = sign_fuzz_external_assertion(
        &ext_es256,
        &ext_ed25519,
        false,
        Some("application/at+jwt"),
        "ES256",
    );
    assert_eq!(
        VerifiedExternalAssertion::verify(&forbidden, &trusted_issuer, &keys, &as_issuer, now),
        Err(ExternalAssertionError::ForbiddenTokenType)
    );
}

#[test]
fn presented_client_cert_spiffe_only_isolates_general_pki_attributes() {
    let thumbprint = CertThumbprint::from_bytes([0x99; 32]);
    let verified_spiffe =
        SpiffeId::parse("spiffe://prod.example/ns/payments/sa/checkout").expect("valid SPIFFE");
    let sibling_spiffe =
        SpiffeId::parse("spiffe://prod.example/ns/payments/sa/admin").expect("valid SPIFFE");
    let dn = TlsClientAuthSubject::subject_dn("CN=billing,O=Example").expect("valid DN");
    let dns = TlsClientAuthSubject::san_dns("billing.internal.example").expect("valid DNS");
    let https_uri =
        TlsClientAuthSubject::san_uri("https://billing.internal.example/id").expect("valid URI");
    let verified_uri =
        TlsClientAuthSubject::san_uri(verified_spiffe.as_str()).expect("valid SPIFFE URI");
    let sibling_uri =
        TlsClientAuthSubject::san_uri(sibling_spiffe.as_str()).expect("valid SPIFFE URI");
    let ip_v4 = TlsClientAuthSubject::san_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42)));
    let ip_v6 = TlsClientAuthSubject::san_ip(IpAddr::V6(Ipv6Addr::LOCALHOST));
    let email = TlsClientAuthSubject::san_email("billing@example.test").expect("valid email");

    let pki = GeneralPkiAttrs::new()
        .with_subject_dn(Some(String::from("CN=billing,O=Example")))
        .with_san_dns(vec![String::from("billing.internal.example")])
        .with_san_uri(vec![
            String::from("https://billing.internal.example/id"),
            verified_spiffe.as_str().to_owned(),
            sibling_spiffe.as_str().to_owned(),
        ])
        .with_san_ip(vec![
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 42)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ])
        .with_san_email(vec![String::from("billing@example.test")]);

    // SpiffeOnly matches ONLY the verified SPIFFE identifier and carries no
    // general PKI attributes.
    let spiffe_only =
        PresentedClientCert::new(thumbprint, CertTrust::SpiffeOnly(verified_spiffe.clone()));
    assert!(spiffe_only.is_ca_verified());
    assert!(!spiffe_only.is_general_ca_verified());
    assert_eq!(spiffe_only.verified_spiffe_id(), Some(&verified_spiffe));
    assert!(spiffe_only.matches_tls_client_auth(&verified_uri));
    for disallowed in [&dn, &dns, &https_uri, &sibling_uri, &ip_v4, &ip_v6, &email] {
        assert!(
            !spiffe_only.matches_tls_client_auth(disallowed),
            "CertTrust::SpiffeOnly must reject general PKI or unverified subject {disallowed:?}"
        );
    }

    // SelfSigned matches zero tls_client_auth constraints.
    let self_signed = PresentedClientCert::new(thumbprint, CertTrust::SelfSigned);
    assert!(!self_signed.is_ca_verified());
    assert!(!self_signed.is_general_ca_verified());
    assert_eq!(self_signed.verified_spiffe_id(), None);
    for subject in [
        &dn,
        &dns,
        &https_uri,
        &verified_uri,
        &sibling_uri,
        &ip_v4,
        &ip_v6,
        &email,
    ] {
        assert!(!self_signed.matches_tls_client_auth(subject));
    }

    // GeneralCa matches general PKI attributes and SAN URIs.
    let general_ca = PresentedClientCert::new(thumbprint, CertTrust::GeneralCa(pki.clone()));
    assert!(general_ca.is_ca_verified());
    assert!(general_ca.is_general_ca_verified());
    assert_eq!(general_ca.verified_spiffe_id(), None);
    for allowed in [&dn, &dns, &https_uri, &verified_uri, &ip_v4, &ip_v6, &email] {
        assert!(general_ca.matches_tls_client_auth(allowed));
    }

    // GeneralAndSpiffe permits general PKI attributes and the verified SPIFFE
    // identifier while still rejecting an unverified sibling SPIFFE SAN URI.
    let both = PresentedClientCert::new(
        thumbprint,
        CertTrust::GeneralAndSpiffe {
            spiffe: verified_spiffe.clone(),
            pki,
        },
    );
    assert!(both.is_ca_verified());
    assert!(both.is_general_ca_verified());
    assert_eq!(both.verified_spiffe_id(), Some(&verified_spiffe));
    for allowed in [&dn, &dns, &https_uri, &verified_uri, &ip_v4, &ip_v6, &email] {
        assert!(both.matches_tls_client_auth(allowed));
    }
    assert!(!both.matches_tls_client_auth(&sibling_uri));
}

#[test]
fn canonical_origin_and_discovery_scopes_enforce_hard_bounds() {
    for bad_origin in [
        "https://[::::::]",
        "https://[127.0.0.1]",
        "https://[::1]:0",
        "https://[::1]:0443",
        "https://[::1]/",
        "https://user@example.com",
    ] {
        assert!(
            parse_canonical_origin(bad_origin).is_err(),
            "malformed origin {bad_origin} must be refused"
        );
    }
    assert_eq!(
        parse_canonical_origin("HTTPS://[::01]:443"),
        Ok(String::from("https://[::1]"))
    );
    assert_eq!(
        parse_canonical_origin("HTTP://EXAMPLE.TEST:80"),
        Ok(String::from("http://example.test"))
    );

    // Building 1,025 distinct scope tokens across valid 32-token Scope values
    // must fail closed with DiscoveryScopesError::TooManyTokens.
    let mut scopes = Vec::new();
    let total = MAX_DISCOVERY_TOKENS + 1;
    let mut index = 0usize;
    while index < total {
        let end = (index + 32).min(total);
        let raw = (index..end)
            .map(|n| format!("scope:{n:04}"))
            .collect::<Vec<_>>()
            .join(" ");
        scopes.push(Scope::parse(&raw).expect("valid 32-token scope"));
        index = end;
    }
    assert_eq!(
        DiscoveryScopes::from_scopes(scopes.iter()),
        Err(DiscoveryScopesError::TooManyTokens)
    );
}

/// Strategy blending arbitrary strings with structured HTTP/HTTPS origin
/// spellings including IPv6 literals, uppercase hosts, and default or invalid
/// ports.
fn adversarial_origin_string() -> impl Strategy<Value = String> {
    prop_oneof![
        adversarial_string(),
        "(https?|HTTPS?|ftp)://([a-zA-Z0-9.-]{0,32}|\\[[0-9a-fA-F:.]{0,45}\\])(:[0-9]{0,6})?(/[a-zA-Z0-9._~/?#@-]{0,24})?",
    ]
}

/// Strategy blending arbitrary strings with valid mixed-case space-separated
/// scope tokens to exercise [`DiscoveryScopes::from_scopes`].
fn adversarial_scope_input() -> impl Strategy<Value = String> {
    prop_oneof![
        adversarial_string(),
        proptest::collection::vec("[a-zA-Z0-9:._-]{1,16}", 1..=8)
            .prop_map(|tokens| tokens.join(" ")),
    ]
}

/// Strategy generating bounded valid [`CborValue`] trees to feed canonical
/// round-trip and mutation fuzzing.
fn arb_cbor_value() -> impl Strategy<Value = CborValue> {
    let leaf = prop_oneof![
        any::<u64>().prop_map(CborValue::Unsigned),
        (0_u64..=u64::MAX).prop_map(|n| CborValue::Negative(-1_i128 - i128::from(n))),
        proptest::collection::vec(any::<u8>(), 0..=48).prop_map(CborValue::Bytes),
        "[a-zA-Z0-9_-]{0,32}".prop_map(CborValue::Text),
        any::<bool>().prop_map(CborValue::Bool),
        Just(CborValue::Null),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..=4).prop_map(CborValue::Array),
            proptest::collection::vec((inner.clone(), inner), 0..=4).prop_map(|pairs| {
                let mut unique = Vec::new();
                for (k, v) in pairs {
                    if !unique.iter().any(|(ek, _)| ek == &k) {
                        unique.push((k, v));
                    }
                }
                CborValue::Map(unique)
            }),
        ]
    })
}

/// Strategy blending raw random bytes with canonically encoded and slightly
/// mutated CBOR items.
fn adversarial_cbor_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..=512),
        arb_cbor_value().prop_map(|v| encode_cbor(&v).unwrap_or_default()),
        (
            arb_cbor_value(),
            any::<usize>(),
            any::<u8>(),
            proptest::collection::vec(any::<u8>(), 0..=8),
        )
            .prop_map(|(v, pos, xor, tail)| {
                let mut bytes = encode_cbor(&v).unwrap_or_default();
                if !bytes.is_empty() {
                    let idx = pos % bytes.len();
                    bytes[idx] ^= xor;
                }
                bytes.extend_from_slice(&tail);
                bytes
            }),
    ]
}

/// Strategy blending raw random bytes with valid and mutated ES256 and Ed25519
/// `COSE_Key` encodings.
fn adversarial_cose_bytes() -> impl Strategy<Value = Vec<u8>> {
    let valid_key = prop_oneof![
        (1_u8..=250_u8).prop_map(|seed| {
            let sk = carozo_crypto::Es256SigningKey::from_scalar([seed; 32]).expect("valid scalar");
            let (x, y) = sk.public_key().coordinates();
            PasskeyPublicKey::es256(x, y)
                .expect("on-curve P-256 passkey key")
                .encode_cose()
        }),
        any::<u8>().prop_map(|seed| {
            let sk = carozo_crypto::Ed25519SigningKey::from_seed([seed; 32]);
            PasskeyPublicKey::ed25519(sk.public_key().as_bytes())
                .expect("valid Ed25519 passkey key")
                .encode_cose()
        }),
    ];
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..=512),
        valid_key.clone(),
        (
            valid_key,
            any::<usize>(),
            any::<u8>(),
            proptest::collection::vec(any::<u8>(), 0..=16),
        )
            .prop_map(|(mut bytes, pos, xor, tail)| {
                if !bytes.is_empty() && xor != 0 {
                    let idx = pos % bytes.len();
                    bytes[idx] ^= xor;
                }
                bytes.extend_from_slice(&tail);
                bytes
            }),
    ]
}

/// Compares two [`CborValue`] trees up to map entry ordering, verifying that
/// canonical re-encoding preserves every key and value without mutation.
fn cbor_semantically_equal(left: &CborValue, right: &CborValue) -> bool {
    match (left, right) {
        (CborValue::Unsigned(a), CborValue::Unsigned(b)) => a == b,
        (CborValue::Negative(a), CborValue::Negative(b)) => a == b,
        (CborValue::Bytes(a), CborValue::Bytes(b)) => a == b,
        (CborValue::Text(a), CborValue::Text(b)) => a == b,
        (CborValue::Bool(a), CborValue::Bool(b)) => a == b,
        (CborValue::Null, CborValue::Null) => true,
        (CborValue::Array(a), CborValue::Array(b)) => {
            a.len() == b.len()
                && a.iter()
                    .zip(b.iter())
                    .all(|(x, y)| cbor_semantically_equal(x, y))
        }
        (CborValue::Map(a), CborValue::Map(b)) => {
            a.len() == b.len()
                && a.iter().all(|(ak, av)| {
                    b.iter()
                        .find(|(bk, _)| cbor_semantically_equal(ak, bk))
                        .is_some_and(|(_, bv)| cbor_semantically_equal(av, bv))
                })
        }
        _ => false,
    }
}

/// Returns a shared single-threaded Tokio runtime for driving async port
/// verification paths inside deterministic property tests.
fn fuzz_runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("single-threaded Tokio runtime builds")
    })
}

/// Minimal in-memory `ClientLookup` serving one registered `private_key_jwt`
/// client for assertion verifier fuzzing.
struct FuzzClients(Client);

impl ClientLookup for FuzzClients {
    fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>> {
        let matched = (*self.0.id() == ClientIdentifier::Registered(id)).then(|| self.0.clone());
        Box::pin(async move { Ok(matched) })
    }
}

/// Minimal in-memory `ReplayStore` accepting single-use `jti` checks for
/// assertion verifier fuzzing.
struct FuzzReplay;

impl ReplayStore for FuzzReplay {
    fn consume_replay_jti(
        &self,
        _: ReplayJtiKind,
        _: ReplayJtiHash,
        _: Timestamp,
        _: Timestamp,
    ) -> PortFuture<'_, ReplayOutcome> {
        Box::pin(async { Ok(ReplayOutcome::Accepted) })
    }
}

/// Strategy blending arbitrary UTF-8 strings, valid 1-to-4-key client JWKS
/// documents, mutated valid JWKS documents, and targeted adversarial JWK JSON
/// payloads (private members, duplicate `kid`, duplicate JSON keys, off-curve
/// points, and symmetric `oct` keys).
fn adversarial_client_jwks_json() -> impl Strategy<Value = String> {
    let valid_jwks =
        proptest::collection::vec((1_u8..=250_u8, any::<bool>()), 1..=4).prop_map(|specs| {
            let mut keys = Vec::with_capacity(specs.len());
            for (idx, (seed, is_ed25519)) in specs.into_iter().enumerate() {
                let kid = KeyId::parse(&format!("k-{idx}-{seed}")).expect("valid key id");
                if is_ed25519 {
                    let sk = carozo_crypto::Ed25519SigningKey::from_seed([seed; 32]);
                    keys.push(
                        PublicKey::ed25519(kid, sk.public_key().as_bytes())
                            .expect("valid Ed25519 key"),
                    );
                } else {
                    let sk = carozo_crypto::Es256SigningKey::from_scalar([seed; 32])
                        .expect("valid scalar");
                    let (x, y) = sk.public_key().coordinates();
                    keys.push(PublicKey::es256(kid, x, y).expect("on-curve P-256 key"));
                }
            }
            ClientPublicKeySet::new(keys)
                .expect("valid key set")
                .to_jwks_json()
        });

    let mutated_valid = (
        valid_jwks.clone(),
        any::<usize>(),
        any::<u8>(),
        "[a-zA-Z0-9{}\\[\\]:,\"_-]{0,16}",
    )
        .prop_map(|(text, pos, byte, tail)| {
            let mut bytes = text.into_bytes();
            if !bytes.is_empty() {
                let idx = pos % bytes.len();
                bytes[idx] = 0x20 + (byte % 95);
            }
            bytes.extend_from_slice(tail.as_bytes());
            String::from_utf8_lossy(&bytes).into_owned()
        });

    let adversarial_structured = (1_u8..=250_u8, 0_u8..5_u8).prop_map(|(seed, mode)| {
        let sk = carozo_crypto::Es256SigningKey::from_scalar([seed; 32]).expect("valid scalar");
        let (x, mut y) = sk.public_key().coordinates();
        let x_b64 = URL_SAFE_NO_PAD.encode(x);
        let y_b64 = URL_SAFE_NO_PAD.encode(y);
        match mode {
            0 => format!(
                r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","d":"{x_b64}","use":"sig","alg":"ES256","kid":"k1"}}]}}"#
            ),
            1 => format!(
                r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","use":"sig","alg":"ES256","kid":"dup"}},{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","use":"sig","alg":"ES256","kid":"dup"}}]}}"#
            ),
            2 => {
                y[31] ^= 0x01;
                let bad_y = URL_SAFE_NO_PAD.encode(y);
                format!(
                    r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{bad_y}","use":"sig","alg":"ES256","kid":"off"}}]}}"#
                )
            }
            3 => format!(
                r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{x_b64}","y":"{y_b64}","use":"sig","alg":"ES256","kid":"k1","kid":"k2"}}]}}"#
            ),
            _ => r#"{"keys":[{"kty":"oct","use":"sig","alg":"HS256","kid":"sym"}]}"#.to_owned(),
        }
    });

    prop_oneof![
        adversarial_string(),
        valid_jwks,
        mutated_valid,
        adversarial_structured,
    ]
}

/// Signs one compact `private_key_jwt` client assertion using either ES256 or
/// Ed25519 for fuzz testing.
fn sign_fuzz_client_assertion(
    es256: &carozo_crypto::Es256SigningKey,
    ed25519: &carozo_crypto::Ed25519SigningKey,
    use_ed25519: bool,
    aud: &str,
) -> String {
    let header = if use_ed25519 {
        serde_json::json!({
            "alg": "Ed25519",
            "typ": "client-authentication+jwt",
            "kid": "fuzz-ed25519",
        })
    } else {
        serde_json::json!({
            "alg": "ES256",
            "typ": "client-authentication+jwt",
            "kid": "fuzz-es256",
        })
    };
    let payload = serde_json::json!({
        "iss": "fuzz-service",
        "sub": "fuzz-service",
        "aud": aud,
        "jti": "fuzz-assertion-jti",
        "iat": 1_763_856_000_i64,
        "exp": 1_763_856_200_i64,
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload"));
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = if use_ed25519 {
        ed25519.sign(signing_input.as_bytes())
    } else {
        es256.sign(signing_input.as_bytes())
    };
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

/// Signs one compact `dpop+jwt` proof using either ES256 or Ed25519 for fuzz
/// testing.
fn sign_fuzz_dpop_proof(
    es256: &carozo_crypto::Es256SigningKey,
    ed25519: &carozo_crypto::Ed25519SigningKey,
    use_ed25519: bool,
    htm: &str,
    htu: &str,
    nonce: Option<&str>,
    ath: Option<&str>,
) -> String {
    let header = if use_ed25519 {
        serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "Ed25519",
            "jwk": {
                "kty": "OKP",
                "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(ed25519.public_key().as_bytes()),
            },
        })
    } else {
        let (x, y) = es256.public_key().coordinates();
        serde_json::json!({
            "typ": "dpop+jwt",
            "alg": "ES256",
            "jwk": {
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(x),
                "y": URL_SAFE_NO_PAD.encode(y),
            },
        })
    };

    let mut payload = serde_json::Map::new();
    payload.insert(
        String::from("jti"),
        serde_json::Value::String(String::from("fuzz-dpop-jti")),
    );
    payload.insert(
        String::from("htm"),
        serde_json::Value::String(htm.to_owned()),
    );
    payload.insert(
        String::from("htu"),
        serde_json::Value::String(htu.to_owned()),
    );
    payload.insert(
        String::from("iat"),
        serde_json::Value::from(1_763_856_050_i64),
    );
    if let Some(n) = nonce {
        payload.insert(
            String::from("nonce"),
            serde_json::Value::String(n.to_owned()),
        );
    }
    if let Some(a) = ath {
        payload.insert(String::from("ath"), serde_json::Value::String(a.to_owned()));
    }

    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let payload_b64 = URL_SAFE_NO_PAD
        .encode(serde_json::to_vec(&serde_json::Value::Object(payload)).expect("payload"));
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = if use_ed25519 {
        ed25519.sign(signing_input.as_bytes())
    } else {
        es256.sign(signing_input.as_bytes())
    };
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

/// Strategy blending arbitrary strings with structured multi-value RFC 8707 /
/// RFC 8693 form encodings.
fn adversarial_multi_form_string() -> impl Strategy<Value = String> {
    prop_oneof![
        adversarial_string(),
        proptest::collection::vec(
            (
                prop_oneof![
                    Just(String::from("resource")),
                    Just(String::from("audience")),
                    Just(String::from("grant_type")),
                    Just(String::from("client_id")),
                    Just(String::from("scope")),
                ],
                "[a-zA-Z0-9._~:/?#%=-]{0,48}",
            ),
            0..=14,
        )
        .prop_map(|pairs| {
            pairs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&")
        }),
    ]
}

/// Strategy blending arbitrary strings, valid external RSA/ES256/Ed25519 JWKS
/// documents, and targeted adversarial external JWKS JSON payloads.
fn adversarial_external_jwks_json() -> impl Strategy<Value = String> {
    let valid_jwks = (1_u8..=250_u8, 0_u8..3_u8).prop_map(|(seed, mode)| match mode {
        0 => {
            let sk = carozo_crypto::Es256SigningKey::from_scalar([seed; 32]).expect("valid scalar");
            let (x, y) = sk.public_key().coordinates();
            serde_json::json!({
                "keys": [{
                    "kty": "EC",
                    "crv": "P-256",
                    "x": URL_SAFE_NO_PAD.encode(x),
                    "y": URL_SAFE_NO_PAD.encode(y),
                    "use": "sig",
                    "alg": "ES256",
                    "kid": format!("ext-ec-{seed}"),
                }]
            })
            .to_string()
        }
        1 => {
            let sk = carozo_crypto::Ed25519SigningKey::from_seed([seed; 32]);
            serde_json::json!({
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": URL_SAFE_NO_PAD.encode(sk.public_key().as_bytes()),
                    "use": "sig",
                    "alg": "Ed25519",
                    "kid": format!("ext-okp-{seed}"),
                }]
            })
            .to_string()
        }
        _ => {
            let mut n = vec![0x80_u8 | (seed & 0x7f); 256];
            n[255] |= 0x01;
            serde_json::json!({
                "keys": [{
                    "kty": "RSA",
                    "n": URL_SAFE_NO_PAD.encode(&n),
                    "e": "AQAB",
                    "use": "sig",
                    "alg": "RS256",
                    "kid": format!("ext-rsa-{seed}"),
                }]
            })
            .to_string()
        }
    });

    let adversarial_structured = (0_u8..5_u8).prop_map(|mode| match mode {
        0 => r#"{"keys":[{"kty":"oct","use":"sig","kid":"sym"}]}"#.to_owned(),
        1 => r#"{"keys":[{"kty":"RSA","n":"gAE","e":"AQAB","alg":"none","kid":"k"}]}"#.to_owned(),
        2 => r#"{"keys":[{"kty":"RSA","n":"gAE","e":"Aw","alg":"RS256","kid":"k"}]}"#.to_owned(),
        3 => r#"{"keys":[{"kty":"RSA","n":"gAE","e":"AQAB","alg":"HS256","kid":"k"}]}"#.to_owned(),
        _ => r#"{"keys":[{"kty":"EC","crv":"P-256","use":"enc","kid":"enc-only"}]}"#.to_owned(),
    });

    prop_oneof![adversarial_string(), valid_jwks, adversarial_structured,]
}

/// Strategy generating arbitrary strings and nested JSON objects resembling
/// RFC 8693 `act` chains.
fn adversarial_actor_json() -> impl Strategy<Value = String> {
    let leaf = prop_oneof![
        Just(r#"{"sub":"svc-a"}"#.to_owned()),
        Just(r#"{"sub":"svc-a","client_id":"svc-a"}"#.to_owned()),
        Just(r#"{"sub":""}"#.to_owned()),
        Just(r#"{"sub":"svc-a","extra":1}"#.to_owned()),
        Just(r#"{"client_id":"missing-sub"}"#.to_owned()),
    ];
    prop_oneof![
        adversarial_string(),
        leaf,
        (1_usize..=7, "[a-zA-Z0-9:_-]{0,24}").prop_map(|(depth, sub)| {
            let mut acc = format!(r#"{{"sub":"{sub}"}}"#);
            for hop in 1..depth {
                acc = format!(r#"{{"sub":"hop-{hop}","act":{acc}}}"#);
            }
            acc
        }),
    ]
}

/// Strategy blending arbitrary strings with structured SPIFFE URI variations.
fn adversarial_spiffe_string() -> impl Strategy<Value = String> {
    prop_oneof![
        adversarial_string(),
        "(spiffe|SPIFFE|https)://[a-zA-Z0-9._-]{0,32}(/[a-zA-Z0-9._%?-]{0,24}){0,5}(#[a-z]{0,8})?",
    ]
}

/// Signs one compact external assertion using either ES256 or Ed25519 for fuzz
/// testing.
fn sign_fuzz_external_assertion(
    es256: &carozo_crypto::Es256SigningKey,
    ed25519: &carozo_crypto::Ed25519SigningKey,
    use_ed25519: bool,
    typ: Option<&str>,
    alg_header: &str,
) -> String {
    let mut header = serde_json::Map::new();
    header.insert(
        String::from("alg"),
        serde_json::Value::String(alg_header.to_owned()),
    );
    header.insert(
        String::from("kid"),
        serde_json::Value::String(
            if use_ed25519 {
                "ext-ed25519"
            } else {
                "ext-es256"
            }
            .to_owned(),
        ),
    );
    if let Some(t) = typ {
        header.insert(String::from("typ"), serde_json::Value::String(t.to_owned()));
    }
    let payload = serde_json::json!({
        "iss": "https://idp.fuzz.example",
        "sub": "system:serviceaccount:prod:worker",
        "aud": "https://issuer.example",
        "jti": "fuzz-ext-jti",
        "iat": 1_763_856_000_i64,
        "exp": 1_763_856_200_i64,
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload"));
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = if use_ed25519 {
        ed25519.sign(signing_input.as_bytes())
    } else {
        es256.sign(signing_input.as_bytes())
    };
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
}

/// Strategy blending arbitrary strings with structured Client ID Metadata URL
/// variations (schemes, non-LDH hosts, paths, dot segments, queries, fragments,
/// and userinfo).
fn adversarial_cimd_url() -> impl Strategy<Value = String> {
    prop_oneof![
        adversarial_string(),
        "(https|http|HTTPS)://([a-z0-9._-]+@)?[a-z0-9.!_$-]{1,32}(:[0-9]{1,5})?(/[a-zA-Z0-9._-]{0,16}){0,4}(\\?[a-z=0-9&]{0,16})?(#[a-z]{0,8})?",
        Just(String::from("https://agent.fuzz.example/")),
        Just(String::from(
            "https://agent.fuzz.example/oauth/../client.json"
        )),
        Just(String::from(
            "https://agent.fuzz.example/oauth/./client.json"
        )),
        Just(String::from(
            "https://agent.fuzz.example/oauth/client.json#frag"
        )),
        Just(String::from(
            "https://user@agent.fuzz.example/oauth/client.json"
        )),
        Just(String::from("https://bad!host/oauth/client.json")),
        Just(String::from(
            "https://-leading.fuzz.example/oauth/client.json"
        )),
        Just(String::from(
            "https://trailing-.fuzz.example/oauth/client.json"
        )),
        Just(String::from(
            "https://bad_underscore.fuzz.example/oauth/client.json"
        )),
        Just(String::from("https://a..b.fuzz.example/oauth/client.json")),
        Just(String::from("http://agent.fuzz.example/oauth/client.json")),
        Just(String::from("https://agent.fuzz.example/oauth/client.json")),
    ]
}

/// Strategy blending arbitrary JSON strings with valid and mutated Client ID
/// Metadata Documents, including draft-03 `token_endpoint_auth_methods_supported`
/// arrays.
fn adversarial_cimd_document() -> impl Strategy<Value = String> {
    let valid_doc = (
        proptest::sample::select(vec![
            None,
            Some("none"),
            Some("private_key_jwt"),
            Some("client_secret_basic"),
        ]),
        proptest::sample::select(vec![
            None,
            Some(vec!["none"]),
            Some(vec!["private_key_jwt"]),
            Some(vec!["none", "private_key_jwt"]),
            Some(vec!["client_secret_basic"]),
            Some(vec!["client_secret_post", "private_key_jwt"]),
            Some(vec!["unknown_method"]),
            Some(vec![]),
        ]),
        proptest::sample::select(vec![
            "https://agent.fuzz.example/oauth/client.json",
            "https://other.fuzz.example/oauth/client.json",
        ]),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        proptest::sample::select(vec![
            "openid mcp:read",
            "admin:all",
            "openid mcp:read admin:all",
        ]),
    )
        .prop_map(
            |(
                auth_method,
                auth_methods_supported,
                client_id,
                include_inline_jwks,
                inject_secret,
                inject_jwks_uri,
                scope,
            )| {
                let mut obj = serde_json::Map::new();
                obj.insert(
                    String::from("client_id"),
                    serde_json::Value::String(client_id.to_owned()),
                );
                obj.insert(
                    String::from("redirect_uris"),
                    serde_json::json!(["http://127.0.0.1:42100/callback"]),
                );
                obj.insert(
                    String::from("grant_types"),
                    serde_json::json!(["authorization_code", "refresh_token"]),
                );
                obj.insert(String::from("response_types"), serde_json::json!(["code"]));
                if let Some(method) = auth_method {
                    obj.insert(
                        String::from("token_endpoint_auth_method"),
                        serde_json::Value::String(method.to_owned()),
                    );
                }
                if let Some(methods) = auth_methods_supported {
                    obj.insert(
                        String::from("token_endpoint_auth_methods_supported"),
                        serde_json::json!(methods),
                    );
                }
                obj.insert(
                    String::from("scope"),
                    serde_json::Value::String(scope.to_owned()),
                );
                if include_inline_jwks {
                    let sk = carozo_crypto::Es256SigningKey::from_scalar([0x45_u8; 32])
                        .expect("valid scalar");
                    let (x, y) = sk.public_key().coordinates();
                    obj.insert(
                        String::from("jwks"),
                        serde_json::json!({
                            "keys": [{
                                "kty": "EC",
                                "crv": "P-256",
                                "alg": "ES256",
                                "use": "sig",
                                "kid": "fuzz-cimd-k1",
                                "x": URL_SAFE_NO_PAD.encode(x),
                                "y": URL_SAFE_NO_PAD.encode(y),
                            }]
                        }),
                    );
                }
                if inject_secret {
                    obj.insert(
                        String::from("client_secret"),
                        serde_json::Value::String(String::from("forbidden")),
                    );
                }
                if inject_jwks_uri {
                    obj.insert(
                        String::from("jwks_uri"),
                        serde_json::Value::String(String::from(
                            "https://agent.fuzz.example/jwks.json",
                        )),
                    );
                }
                serde_json::Value::Object(obj).to_string()
            },
        );

    prop_oneof![
        adversarial_string(),
        valid_doc,
        Just(String::from(
            r#"{"client_id":"https://agent.fuzz.example/oauth/client.json","client_id":"https://agent.fuzz.example/oauth/client.json","redirect_uris":["http://127.0.0.1:42100/cb"],"grant_types":["authorization_code"],"response_types":["code"]}"#
        )),
    ]
}

/// Strategy blending arbitrary strings with structured `acr_values` preference
/// lists, boundary counts, and forbidden whitespace/control bytes.
fn adversarial_acr_values() -> impl Strategy<Value = String> {
    let token = prop_oneof![
        Just(String::from("urn:carozo:acr:1")),
        Just(String::from("urn:carozo:acr:2")),
        Just(String::from("urn:carozo:acr:3")),
        Just(String::from("urn:nist:800-63-3:aal:2")),
        "[a-zA-Z0-9:._-]{1,32}",
    ];
    prop_oneof![
        adversarial_string(),
        proptest::collection::vec(token, 1..=10).prop_map(|tokens| tokens.join(" ")),
        Just(String::from(" urn:carozo:acr:2")),
        Just(String::from("urn:carozo:acr:2 ")),
        Just(String::from("urn:carozo:acr:2  urn:carozo:acr:1")),
        Just(String::from("urn:carozo:acr:2\turn:carozo:acr:1")),
        Just(String::from("a").repeat(MAX_ACR_VALUES_BYTES + 1)),
    ]
}

/// Strategy blending arbitrary strings with structured, deeply nested, and
/// duplicate-key RFC 9396 `authorization_details` JSON payloads.
fn adversarial_authorization_details_json() -> impl Strategy<Value = String> {
    let valid_or_deep = (
        proptest::sample::select(vec!["mcp_tool", "payment_initiation", "unknown_type"]),
        proptest::sample::select(vec![
            "https://mcp.example.test",
            "https://api.example.test",
            "https://forbidden.example.test",
        ]),
        proptest::collection::vec("[a-z/_-]{1,12}", 1..=4),
        0_usize..=6,
    )
        .prop_map(|(detail_type, location, actions, depth)| {
            let mut ext = serde_json::Value::String(String::from("leaf"));
            for level in 0..depth {
                let mut m = serde_json::Map::new();
                m.insert(format!("d{level}"), ext);
                ext = serde_json::Value::Object(m);
            }
            serde_json::json!([{
                "type": detail_type,
                "locations": [location],
                "actions": actions,
                "ext": ext,
            }])
            .to_string()
        });

    prop_oneof![
        adversarial_string(),
        valid_or_deep,
        Just(String::from("[]")),
        Just(String::from(
            r#"[{"type":"mcp_tool","actions":["tools/list"],"actions":["tools/call"]}]"#
        )),
        Just(String::from(r#"[{"type":"mcp_tool","ext":{"a":1,"a":2}}]"#)),
    ]
}

/// Signs one compact `oauth-id-jag+jwt` assertion using either ES256 or
/// Ed25519 for fuzz testing.
fn sign_fuzz_id_jag_assertion(
    es256: &carozo_crypto::Es256SigningKey,
    ed25519: &carozo_crypto::Ed25519SigningKey,
    use_ed25519: bool,
    typ: Option<&str>,
    aud: serde_json::Value,
) -> String {
    let mut header = serde_json::Map::new();
    header.insert(
        String::from("alg"),
        serde_json::Value::String(if use_ed25519 { "Ed25519" } else { "ES256" }.to_owned()),
    );
    header.insert(
        String::from("kid"),
        serde_json::Value::String(
            if use_ed25519 {
                "jag-ed25519"
            } else {
                "jag-es256"
            }
            .to_owned(),
        ),
    );
    if let Some(t) = typ {
        header.insert(String::from("typ"), serde_json::Value::String(t.to_owned()));
    }
    let payload = serde_json::json!({
        "iss": "https://idp.fuzz.example",
        "sub": "system:serviceaccount:prod:agent",
        "aud": aud,
        "client_id": "fuzz-agent-client",
        "resource": "https://mcp.example.test",
        "scope": "workloads:read",
        "jti": "fuzz-id-jag-jti-1",
        "iat": 1_763_856_000_i64,
        "exp": 1_763_856_200_i64,
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).expect("header"));
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).expect("payload"));
    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig = if use_ed25519 {
        ed25519.sign(signing_input.as_bytes())
    } else {
        es256.sign(signing_input.as_bytes())
    };
    format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
}
