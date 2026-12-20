//! Concurrent live key-ring rotation tests covering staging, promotion,
//! premature-retirement refusal, retirement, and cross-algorithm (`ES256` to
//! `Ed25519`) rotation with zero failed requests under load.

mod support;

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use carozo::{KeyDirectory as _, KeyRingError, Lifetime, Timestamp, VerifiedAccessToken};
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey};
use http::{Method, StatusCode};
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::keys::{FileKeys, ReloadError};
use persica_server::service::{KeyReloadError, Routes};
use support::{
    DEMO_PASSWORD, DEMO_SALT, ISSUER, SAMPLE_CLIENT, SAMPLE_REDIRECT, TempDir, VERIFIER, ask,
    ask_with, fixture_certificate, fixture_key, headers, location_parameter, sign_in,
    submit_consent,
};

/// Fixed deterministic test clock.
fn epoch() -> Timestamp {
    Timestamp::from_millis(1_700_000_000_000)
}

/// Builds a server configuration pointing at `keys_dir` with `active` and
/// optional `verify_only` key identifiers and one demo principal.
fn rotation_config(keys_dir: &Path, verifier: &Path, active: &str, verify_only: &[&str]) -> Config {
    let verify_line = if verify_only.is_empty() {
        String::new()
    } else {
        let quoted: Vec<String> = verify_only.iter().map(|k| format!("\"{k}\"")).collect();
        format!("verify_only = [{}]\n", quoted.join(", "))
    };
    let document = format!(
        "[server]\n\
         listen = \"127.0.0.1:0\"\n\
         issuer = \"{ISSUER}\"\n\
         \n\
         [policy]\n\
         access_token_lifetime_seconds = 300\n\
         refresh_token_lifetime_seconds = 86400\n\
         authorization_code_lifetime_seconds = 60\n\
         id_token_lifetime_seconds = 300\n\
         \n\
         [keys]\n\
         directory = \"{keys_dir}\"\n\
         active = \"{active}\"\n\
         {verify_line}\
         accept_fixture_key = false\n\
         \n\
         [tls]\n\
         certificate = \"{cert}\"\n\
         key = \"{tls_key}\"\n\
         accept_fixture_key = true\n\
         \n\
         [[clients]]\n\
         identifier = \"{SAMPLE_CLIENT}\"\n\
         client_type = \"native\"\n\
         redirect_uris = [\"{SAMPLE_REDIRECT}\"]\n\
         scopes = [\"example:read\"]\n\
         audience = [\"https://api.example.test\"]\n\
         \n\
         [principals]\n\
         accept_fixture_credential = false\n\
         \n\
         [[principals.accounts]]\n\
         subject = \"demo\"\n\
         name = \"demo\"\n\
         verifier = \"{verifier}\"\n",
        keys_dir = keys_dir.display(),
        cert = fixture_certificate().display(),
        tls_key = fixture_key().display(),
        verifier = verifier.display(),
    );
    Config::parse(Path::new("rotation-test.toml"), &document).expect("rotation config parses")
}

/// Completes one authorization-code exchange and returns `(access_token, refresh_token)`.
async fn initial_tokens(routes: &Routes) -> (String, String) {
    let prompt = sign_in(routes, DEMO_PASSWORD).await;
    assert_eq!(prompt.status, StatusCode::OK, "sign-in renders consent");
    let redirect = submit_consent(routes, &prompt, "approve").await;
    assert_eq!(redirect.status, StatusCode::SEE_OTHER, "consent redirects");
    let code = location_parameter(&redirect, "code").expect("authorization code");
    let body = format!(
        "grant_type=authorization_code&code={code}&client_id={SAMPLE_CLIENT}\
         &redirect_uri={SAMPLE_REDIRECT}&code_verifier={VERIFIER}"
    );
    let answer = ask_with(
        routes,
        Method::POST,
        "/oauth2/token",
        headers(&[("content-type", "application/x-www-form-urlencoded")]),
        body.as_bytes(),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "code exchange succeeds");
    let json: serde_json::Value = serde_json::from_str(&answer.body).expect("token JSON");
    (
        json["access_token"]
            .as_str()
            .expect("access_token")
            .to_owned(),
        json["refresh_token"]
            .as_str()
            .expect("refresh_token")
            .to_owned(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_key_rotation_under_concurrent_load_fails_zero_requests_and_enforces_retention() {
    let dir = TempDir::new("key-rotation-load");

    let es256_1 = Es256SigningKey::from_scalar([0x11u8; 32])
        .expect("scalar 1")
        .to_pkcs8_pem()
        .expect("pem 1");
    let es256_2 = Es256SigningKey::from_scalar([0x22u8; 32])
        .expect("scalar 2")
        .to_pkcs8_pem()
        .expect("pem 2");
    let ed25519_1 = Ed25519SigningKey::from_seed([0x33u8; 32])
        .to_pkcs8_pem()
        .expect("ed25519 pem");

    dir.write("es256-k1.pem", es256_1.as_str(), 0o600);
    dir.write("es256-k2.pem", es256_2.as_str(), 0o600);
    dir.write("ed25519-k3.pem", ed25519_1.as_str(), 0o600);

    let phc =
        carozo_crypto::hash_password(DEMO_PASSWORD.as_bytes(), DEMO_SALT).expect("hash password");
    let verifier = dir.write("demo.phc", phc.as_str(), 0o600);

    let cfg0 = rotation_config(dir.path(), &verifier, "es256-k1", &[]);
    let t0 = epoch();
    let max_lifetime = cfg0.longest_token_lifetime();
    assert_eq!(max_lifetime, Lifetime::from_secs(86_400).unwrap());
    let retention_ms = i64::try_from(max_lifetime.as_millis()).expect("fits i64");

    let file_keys =
        Arc::new(FileKeys::load_at(cfg0.keys(), t0, max_lifetime).expect("initial keys load"));
    let adapters = Adapters::from_config(&cfg0, epoch).expect("adapters build");
    let routes = Arc::new(
        Routes::new(&cfg0, file_keys.clone(), file_keys.clone(), adapters)
            .await
            .expect("routes build"),
    );

    // Mint an initial token signed by es256-k1 that must keep verifying across staging and promotion.
    let (token_k1, _) = initial_tokens(&routes).await;

    // Seed 4 independent refresh-token workers running concurrently across rotations.
    let mut seed_refresh_tokens = Vec::new();
    for _ in 0..4 {
        let (_, rt) = initial_tokens(&routes).await;
        seed_refresh_tokens.push(rt);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let total_tokens = Arc::new(AtomicUsize::new(0));
    let total_metadata = Arc::new(AtomicUsize::new(0));
    let failures = Arc::new(AtomicUsize::new(0));
    let seen_k1 = Arc::new(AtomicUsize::new(0));
    let seen_k2 = Arc::new(AtomicUsize::new(0));
    let seen_k3 = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for initial_rt in seed_refresh_tokens {
        let routes = Arc::clone(&routes);
        let file_keys = Arc::clone(&file_keys);
        let stop = Arc::clone(&stop);
        let total_tokens = Arc::clone(&total_tokens);
        let failures = Arc::clone(&failures);
        let seen_k1 = Arc::clone(&seen_k1);
        let seen_k2 = Arc::clone(&seen_k2);
        let seen_k3 = Arc::clone(&seen_k3);

        handles.push(tokio::spawn(async move {
            let issuer = carozo::Issuer::parse(ISSUER).expect("issuer");
            let mut rt = initial_rt;
            while !stop.load(Ordering::Acquire) {
                let body = format!(
                    "grant_type=refresh_token&refresh_token={rt}&client_id={SAMPLE_CLIENT}"
                );
                let answer = ask_with(
                    &routes,
                    Method::POST,
                    "/oauth2/token",
                    headers(&[("content-type", "application/x-www-form-urlencoded")]),
                    body.as_bytes(),
                )
                .await;
                if answer.status != StatusCode::OK {
                    eprintln!(
                        "worker token HTTP failure: status={} body={}",
                        answer.status, answer.body
                    );
                    failures.fetch_add(1, Ordering::AcqRel);
                    break;
                }
                let json: serde_json::Value = match serde_json::from_str(&answer.body) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("worker JSON parse failure: {e}");
                        failures.fetch_add(1, Ordering::AcqRel);
                        break;
                    }
                };
                let at = json["access_token"].as_str().unwrap_or_default();
                let next_rt = json["refresh_token"].as_str().unwrap_or_default();
                let key_set = file_keys.keys().await.expect("keys available");
                match VerifiedAccessToken::verify(at, &issuer, &key_set, epoch()) {
                    Ok(verified) => {
                        match verified.key_id().as_str() {
                            "es256-k1" => {
                                seen_k1.fetch_add(1, Ordering::Relaxed);
                            }
                            "es256-k2" => {
                                seen_k2.fetch_add(1, Ordering::Relaxed);
                            }
                            "ed25519-k3" => {
                                seen_k3.fetch_add(1, Ordering::Relaxed);
                            }
                            other => {
                                eprintln!("worker unexpected kid: {other}");
                                failures.fetch_add(1, Ordering::AcqRel);
                            }
                        }
                        total_tokens.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(e) => {
                        eprintln!("worker verify failure: {e:?}");
                        failures.fetch_add(1, Ordering::AcqRel);
                        break;
                    }
                }
                rt = next_rt.to_owned();
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        }));
    }

    // Metadata reader hammering /oauth2/jwks and /.well-known/openid-configuration.
    {
        let routes = Arc::clone(&routes);
        let stop = Arc::clone(&stop);
        let total_metadata = Arc::clone(&total_metadata);
        let failures = Arc::clone(&failures);
        handles.push(tokio::spawn(async move {
            while !stop.load(Ordering::Acquire) {
                let jwks = ask(&routes, Method::GET, "/oauth2/jwks").await;
                let disc = ask(&routes, Method::GET, "/.well-known/openid-configuration").await;
                if jwks.status != StatusCode::OK || disc.status != StatusCode::OK {
                    failures.fetch_add(1, Ordering::AcqRel);
                    break;
                }
                total_metadata.fetch_add(2, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        }));
    }

    // Let workers accumulate traffic on es256-k1.
    tokio::time::sleep(Duration::from_millis(40)).await;

    // Step 1: Stage es256-k2 in verify_only while keeping es256-k1 active.
    let cfg_stage_k2 = rotation_config(dir.path(), &verifier, "es256-k1", &["es256-k2"]);
    let t1 = Timestamp::from_millis(t0.as_millis() + 10_000);
    let active = routes
        .reload_keys(&file_keys, cfg_stage_k2.keys(), t1, max_lifetime)
        .await
        .expect("staging es256-k2 succeeds");
    assert_eq!(active.key_id().as_str(), "es256-k1");
    let jwks_staged: serde_json::Value =
        serde_json::from_str(&ask(&routes, Method::GET, "/oauth2/jwks").await.body).unwrap();
    assert_eq!(jwks_staged["keys"].as_array().unwrap().len(), 2);

    tokio::time::sleep(Duration::from_millis(30)).await;

    // Step 2: Promote es256-k2 to active, demoting es256-k1 into verify_only.
    let cfg_promote_k2 = rotation_config(dir.path(), &verifier, "es256-k2", &["es256-k1"]);
    let t2 = Timestamp::from_millis(t1.as_millis() + 10_000);
    let active = routes
        .reload_keys(&file_keys, cfg_promote_k2.keys(), t2, max_lifetime)
        .await
        .expect("promoting es256-k2 succeeds");
    assert_eq!(active.key_id().as_str(), "es256-k2");

    // Step 3: Prematurely retiring es256-k1 before t2 + 300s MUST be refused and keep es256-k1 live!
    let cfg_retire_k1 = rotation_config(dir.path(), &verifier, "es256-k2", &[]);
    let t_early = Timestamp::from_millis(t2.as_millis() + 100_000);
    let err = routes
        .reload_keys(&file_keys, cfg_retire_k1.keys(), t_early, max_lifetime)
        .await
        .expect_err("premature retirement must be refused");
    assert!(
        matches!(
            err,
            KeyReloadError::KeyRing(ReloadError::Ring(KeyRingError::RetentionNotElapsed { .. }))
        ),
        "expected RetentionNotElapsed, got: {err:?}"
    );
    // Token minted by es256-k1 still verifies after refused premature retirement.
    let issuer = carozo::Issuer::parse(ISSUER).expect("issuer");
    let live_keys = file_keys.keys().await.expect("keys");
    assert!(
        VerifiedAccessToken::verify(&token_k1, &issuer, &live_keys, epoch()).is_ok(),
        "token signed by es256-k1 still verifies while retained"
    );

    tokio::time::sleep(Duration::from_millis(40)).await;

    // Step 4: Retire es256-k1 at t2 + retention_ms and simultaneously stage ed25519-k3.
    let cfg_retire_k1_stage_k3 =
        rotation_config(dir.path(), &verifier, "es256-k2", &["ed25519-k3"]);
    let t3 = Timestamp::from_millis(t2.as_millis() + retention_ms);
    routes
        .reload_keys(&file_keys, cfg_retire_k1_stage_k3.keys(), t3, max_lifetime)
        .await
        .expect("retiring es256-k1 after retention window and staging ed25519-k3 succeeds");
    let disc_both: serde_json::Value = serde_json::from_str(
        &ask(&routes, Method::GET, "/.well-known/openid-configuration")
            .await
            .body,
    )
    .unwrap();
    assert_eq!(
        disc_both["id_token_signing_alg_values_supported"],
        serde_json::json!(["ES256", "Ed25519"])
    );

    // Step 5: Promote ed25519-k3 (cross-algorithm rotation ES256 -> Ed25519) with es256-k2 in verify_only.
    let cfg_promote_k3 = rotation_config(dir.path(), &verifier, "ed25519-k3", &["es256-k2"]);
    let t4 = Timestamp::from_millis(t3.as_millis() + 10_000);
    let active = routes
        .reload_keys(&file_keys, cfg_promote_k3.keys(), t4, max_lifetime)
        .await
        .expect("cross-algorithm promotion to ed25519-k3 succeeds");
    assert_eq!(active.key_id().as_str(), "ed25519-k3");
    assert_eq!(active.algorithm(), carozo::Algorithm::Ed25519);

    tokio::time::sleep(Duration::from_millis(40)).await;

    // Stop workers cleanly BEFORE retiring es256-k2 (otherwise in-flight tokens just minted by
    // es256-k2 milliseconds ago at test clock `epoch()` would be checked against a retired key).
    stop.store(true, Ordering::Release);
    for handle in handles {
        handle.await.expect("worker task joined cleanly");
    }

    // Step 6: Retire es256-k2 after its retention deadline t4 + retention_ms and confirm discovery drops ES256.
    let cfg_only_k3 = rotation_config(dir.path(), &verifier, "ed25519-k3", &[]);
    let t5_early = Timestamp::from_millis(t4.as_millis() + retention_ms - 1_000);
    assert!(
        routes
            .reload_keys(&file_keys, cfg_only_k3.keys(), t5_early, max_lifetime)
            .await
            .is_err(),
        "cross-algorithm deactivated ES256 key is also protected by retention window"
    );
    let t5 = Timestamp::from_millis(t4.as_millis() + retention_ms);
    routes
        .reload_keys(&file_keys, cfg_only_k3.keys(), t5, max_lifetime)
        .await
        .expect("retiring es256-k2 after retention window succeeds");
    let disc_ed25519: serde_json::Value = serde_json::from_str(
        &ask(&routes, Method::GET, "/.well-known/openid-configuration")
            .await
            .body,
    )
    .unwrap();
    assert_eq!(
        disc_ed25519["id_token_signing_alg_values_supported"],
        serde_json::json!(["Ed25519"])
    );

    assert_eq!(
        failures.load(Ordering::Acquire),
        0,
        "zero requests failed during concurrent multi-stage and cross-algorithm key rotation"
    );
    assert!(
        total_tokens.load(Ordering::Relaxed) >= 20,
        "workers exercised token issuance under load"
    );
    assert!(
        total_metadata.load(Ordering::Relaxed) >= 20,
        "metadata reader exercised JWKS and discovery under load"
    );
    assert!(
        seen_k1.load(Ordering::Relaxed) > 0
            && seen_k2.load(Ordering::Relaxed) > 0
            && seen_k3.load(Ordering::Relaxed) > 0,
        "workers observed tokens signed by all three keys (k1={}, k2={}, k3={})",
        seen_k1.load(Ordering::Relaxed),
        seen_k2.load(Ordering::Relaxed),
        seen_k3.load(Ordering::Relaxed)
    );
}
