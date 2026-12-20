//! Offline Project Wycheproof and RFC test vector verification for
//! `carozo-crypto`.
//!
//! Runs unconditionally inside `cargo test --workspace --locked` (the
//! per-change gate) to verify both P-256 ECDSA (P1363 format used by JWS
//! `ES256`) and strict Ed25519 verification against attack-derived edge cases.

use std::collections::BTreeSet;

use carozo_crypto::{Ed25519PublicKey, Es256PublicKey};
use serde_json::Value;

const ECDSA_P256_VECTORS: &str = include_str!("vectors/ecdsa_secp256r1_sha256_p1363_test.json");
const ED25519_VECTORS: &str = include_str!("vectors/ed25519_test.json");

fn decode_hex(hex: &str) -> Vec<u8> {
    assert!(
        hex.len().is_multiple_of(2),
        "vector hex must have even length"
    );
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

#[test]
fn wycheproof_ecdsa_p256_p1363_vectors() {
    let doc: Value = serde_json::from_str(ECDSA_P256_VECTORS).expect("valid JSON");
    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;
    let mut seen_flags = BTreeSet::new();

    for group in doc["testGroups"].as_array().expect("testGroups array") {
        let pk_bytes: [u8; 65] = decode_hex(group["uncompressed"].as_str().expect("pk hex"))
            .try_into()
            .expect("65-byte uncompressed SEC1 point");
        let public = Es256PublicKey::from_sec1_uncompressed(&pk_bytes).expect("valid P-256 point");

        for test in group["tests"].as_array().expect("tests array") {
            let tc_id = test["tcId"].as_u64().expect("tcId");
            let comment = test["comment"].as_str().unwrap_or("");
            let msg = decode_hex(test["msg"].as_str().expect("msg hex"));
            let sig = decode_hex(test["sig"].as_str().expect("sig hex"));
            let expected = test["result"].as_str().expect("result");
            for flag in test["flags"].as_array().expect("flags") {
                seen_flags.insert(flag.as_str().expect("flag str").to_owned());
            }

            let verified =
                <[u8; 64]>::try_from(sig.as_slice()).is_ok_and(|fixed| public.verify(&msg, &fixed));

            match expected {
                "valid" => {
                    assert!(
                        verified,
                        "P-256 tcId {tc_id} ({comment}) must verify as valid"
                    );
                    valid_count += 1;
                }
                "invalid" => {
                    assert!(
                        !verified,
                        "P-256 tcId {tc_id} ({comment}) must be rejected as invalid"
                    );
                    invalid_count += 1;
                }
                other => panic!("unexpected Wycheproof result {other:?} on tcId {tc_id}"),
            }
        }
    }

    for invalid_pk in doc["invalidPublicKeys"]
        .as_array()
        .expect("invalidPublicKeys")
    {
        let tc_id = invalid_pk["tcId"].as_u64().expect("tcId");
        let comment = invalid_pk["comment"].as_str().unwrap_or("");
        let pk_bytes: [u8; 65] = decode_hex(invalid_pk["uncompressed"].as_str().expect("pk hex"))
            .try_into()
            .expect("65-byte buffer");
        for flag in invalid_pk["flags"].as_array().expect("flags") {
            seen_flags.insert(flag.as_str().expect("flag str").to_owned());
        }
        assert!(
            Es256PublicKey::from_sec1_uncompressed(&pk_bytes).is_err(),
            "P-256 invalidPublicKey tcId {tc_id} ({comment}) must be refused"
        );
    }

    assert!(valid_count >= 3, "expected valid P-256 vectors");
    assert!(invalid_count >= 10, "expected invalid P-256 attack vectors");
    for required in [
        "ZeroComponent",
        "OrderOverflow",
        "BitFlip",
        "InvalidLength",
        "OffCurvePoint",
        "NonCanonicalPoint",
    ] {
        assert!(
            seen_flags.contains(required),
            "missing required P-256 Wycheproof attack flag {required}"
        );
    }
}

#[test]
fn wycheproof_ed25519_vectors() {
    let doc: Value = serde_json::from_str(ED25519_VECTORS).expect("valid JSON");
    let mut valid_count = 0usize;
    let mut invalid_count = 0usize;
    let mut seen_flags = BTreeSet::new();

    for group in doc["testGroups"].as_array().expect("testGroups array") {
        let pk_bytes: [u8; 32] = decode_hex(group["pk"].as_str().expect("pk hex"))
            .try_into()
            .expect("32-byte Ed25519 public key");
        let public = Ed25519PublicKey::from_bytes(&pk_bytes).expect("valid Ed25519 public key");

        for test in group["tests"].as_array().expect("tests array") {
            let tc_id = test["tcId"].as_u64().expect("tcId");
            let comment = test["comment"].as_str().unwrap_or("");
            let msg = decode_hex(test["msg"].as_str().expect("msg hex"));
            let sig = decode_hex(test["sig"].as_str().expect("sig hex"));
            let expected = test["result"].as_str().expect("result");
            for flag in test["flags"].as_array().expect("flags") {
                seen_flags.insert(flag.as_str().expect("flag str").to_owned());
            }

            let verified =
                <[u8; 64]>::try_from(sig.as_slice()).is_ok_and(|fixed| public.verify(&msg, &fixed));

            match expected {
                "valid" => {
                    assert!(
                        verified,
                        "Ed25519 tcId {tc_id} ({comment}) must verify as valid"
                    );
                    valid_count += 1;
                }
                "invalid" => {
                    assert!(
                        !verified,
                        "Ed25519 tcId {tc_id} ({comment}) must be rejected as invalid"
                    );
                    invalid_count += 1;
                }
                other => panic!("unexpected Wycheproof result {other:?} on tcId {tc_id}"),
            }
        }
    }

    for invalid_pk in doc["invalidPublicKeys"]
        .as_array()
        .expect("invalidPublicKeys")
    {
        let tc_id = invalid_pk["tcId"].as_u64().expect("tcId");
        let comment = invalid_pk["comment"].as_str().unwrap_or("");
        let pk_bytes: [u8; 32] = decode_hex(invalid_pk["pk"].as_str().expect("pk hex"))
            .try_into()
            .expect("32-byte Ed25519 buffer");
        for flag in invalid_pk["flags"].as_array().expect("flags") {
            seen_flags.insert(flag.as_str().expect("flag str").to_owned());
        }
        assert!(
            Ed25519PublicKey::from_bytes(&pk_bytes).is_err(),
            "Ed25519 invalidPublicKey tcId {tc_id} ({comment}) must be refused"
        );
    }

    assert!(valid_count >= 3, "expected valid Ed25519 vectors");
    assert!(
        invalid_count >= 10,
        "expected invalid Ed25519 attack vectors"
    );
    for required in [
        "SignatureMalleability",
        "OrderOverflow",
        "ZeroComponent",
        "SmallOrderKey",
        "NonCanonicalPoint",
        "InvalidLength",
        "BitFlip",
    ] {
        assert!(
            seen_flags.contains(required),
            "missing required Ed25519 Wycheproof attack flag {required}"
        );
    }
}
