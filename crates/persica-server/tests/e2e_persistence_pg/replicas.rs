//! Two independent processes share one issuer, with separate local key files.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use carozo::{ClientPublicKeySet, Issuer, PublicKeySet, VerifiedAccessToken};
use persica_server::composition::system_clock;
use serde_json::json;

use super::*;

const FIRST: &str = "es256-ops-1";
const SECOND: &str = "ed25519-ops-2";

fn get(server: &TestServer, path: &str) -> Response {
    wire::get(
        &format!("{}{path}", server.public_url()),
        Some(&fixture_certificate()),
    )
    .unwrap()
}

fn keys(server: &TestServer) -> Value {
    let list = admin_get(
        &format!("{}/admin/v1/keys", server.admin_url().unwrap()),
        &fixture_certificate(),
    );
    assert_eq!(list.status(), 200);
    serde_json::from_slice(list.body()).unwrap()
}

fn change(server: &TestServer, path: &str, body: Value, status: u16) {
    let req = Request::new(Method::POST)
        .with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {ADMIN_TOKEN}")).unwrap(),
        )
        .with_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .with_body(body.to_string().into_bytes());
    let url = format!("{}/admin/v1/{path}", server.admin_url().unwrap());
    assert_eq!(
        wire::send(&url, Some(&fixture_certificate()), &req)
            .unwrap()
            .status(),
        status,
        "{path}"
    );
}

fn issue(server: &TestServer, status: u16) -> String {
    let auth = STANDARD.encode("sample-confidential:sample-confidential-secret-for-development");
    let req = Request::new(Method::POST)
        .with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {auth}")).unwrap(),
        )
        .with_header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .with_body(b"grant_type=client_credentials&scope=example%3Aread".to_vec());
    let url = format!("{}/oauth2/token", server.public_url());
    let response = wire::send(&url, Some(&fixture_certificate()), &req).unwrap();
    assert_eq!(
        response.status(),
        status,
        "unexpected token endpoint status"
    );
    if status != 200 {
        return String::new();
    }
    let body: Value = serde_json::from_slice(response.body()).unwrap();
    body["access_token"]
        .as_str()
        .expect("signed access token")
        .to_owned()
}

fn verify(server: &TestServer, issuer: &Issuer, token: &str, expected: &str) {
    assert_eq!(verified_kid(server, issuer, token), expected);
}

fn verified_kid(server: &TestServer, issuer: &Issuer, token: &str) -> String {
    let response = get(server, "/oauth2/jwks");
    assert_eq!(response.status(), 200);
    let jwks =
        ClientPublicKeySet::parse_jwks_json(std::str::from_utf8(response.body()).unwrap()).unwrap();
    let published = PublicKeySet::new(jwks.keys().to_vec()).unwrap();
    let verified = VerifiedAccessToken::verify(token, issuer, &published, system_clock())
        .expect("a peer must verify the access token using its own current JWKS");
    verified.key_id().as_str().to_owned()
}

fn configure_pair(
    dir: &TempDir,
    db: &DatabaseResetGuard,
    short_lifetime: bool,
) -> (PathBuf, PathBuf) {
    let ports = probe_ports(4);
    let configure = |name: &str, port: u16, admin: u16| {
        let local = dir.directory(name);
        suites::operations::mint_keys(&local).unwrap();
        let text = render_postgres_example_config(ports[0], admin)
            .replace(&format!("listen = \"127.0.0.1:{}\"", ports[0]), &format!("listen = \"127.0.0.1:{port}\""))
            .replace("fixtures/keys", &local.display().to_string())
            .replace("es256-fixture", FIRST)
            .replace("accept_fixture_secret = true", "accept_fixture_secret = true\ngrant_types = [\"authorization_code\", \"refresh_token\", \"client_credentials\"]");
        let text = if short_lifetime {
            text.replace("token_lifetime_seconds = 300", "token_lifetime_seconds = 2")
                .replace(
                    "token_lifetime_seconds = 86400",
                    "token_lifetime_seconds = 2",
                )
        } else {
            text
        };
        dir.write(&format!("{name}.toml"), &text, 0o600)
    };
    let a_config = configure("a", ports[0], ports[1]);
    let b_config = configure("b", ports[2], ports[3]);
    let (ok, log) = run_persica_command(&["migrate", "--config"], &a_config, Some(db.url()));
    assert!(ok, "migration failed: {log}");
    (a_config, b_config)
}

fn start(db: &DatabaseResetGuard, path: &Path) -> TestServer {
    TestServer::builder()
        .binary(persica_binary())
        .config(path)
        .env("PERSICA_DATABASE_URL", db.url())
        .spawn()
}

#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn postgres_coordinates_live_signing_and_discovery_across_replicas() {
    let db = DatabaseResetGuard::acquire();
    let dir = TempDir::new("e2e-pg-replicas");
    let (a_config, b_config) = configure_pair(&dir, &db, false);
    let a = start(&db, &a_config);
    let b = start(&db, &b_config);
    let issuer = Issuer::parse(&a.public_url()).unwrap();
    let original = issue(&b, 200);
    verify(&a, &issuer, &original, FIRST);

    change(
        &a,
        "clients",
        json!({
            "identifier": "replica-client", "client_type": "native",
            "redirect_uris": [SAMPLE_REDIRECT], "scopes": ["replica:read"],
            "audience": ["https://api.example.test"]
        }),
        201,
    );
    let metadata = get(&b, "/.well-known/openid-configuration");
    let body: Value = serde_json::from_slice(metadata.body()).unwrap();
    assert!(
        body["scopes_supported"]
            .as_array()
            .unwrap()
            .contains(&json!("replica:read"))
    );

    // A replica missing staged material cannot report ready, publish stale
    // metadata, or issue a token even through an already routed connection.
    let replacement = dir.path().join("b/ed25519-ops-2.pem");
    fs::remove_file(&replacement).unwrap();
    change(&a, "keys/stage", json!({"kid": SECOND}), 200);
    assert_eq!(get(&b, "/healthz").status(), 200);
    assert_eq!(get(&b, "/readyz").status(), 503);
    assert_eq!(get(&b, "/oauth2/jwks").status(), 503);
    issue(&b, 503);
    fs::copy(dir.path().join("b/es256-ops-1.pem"), &replacement).unwrap();
    assert_eq!(get(&b, "/readyz").status(), 503, "wrong local material");
    fs::copy(dir.path().join("a/ed25519-ops-2.pem"), &replacement).unwrap();
    assert_eq!(get(&b, "/readyz").status(), 200, "recover without restart");
    assert_eq!(keys(&a), keys(&b));
    assert_eq!(
        get(&a, "/oauth2/jwks").body(),
        get(&b, "/oauth2/jwks").body()
    );
    verify(&b, &issuer, &issue(&a, 200), FIRST);

    // Promote on a different node. The first request on the original node
    // must use the new key without a readiness probe or a propagation sleep.
    let barrier = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        let issued = scope.spawn(|| {
            barrier.wait();
            (0..8).map(|_| issue(&b, 200)).collect::<Vec<_>>()
        });
        barrier.wait();
        change(&b, "keys/promote", json!({"kid": SECOND}), 200);
        let promoted = issue(&a, 200);
        verify(&b, &issuer, &promoted, SECOND);
        for token in issued.join().unwrap() {
            let kid = verified_kid(&a, &issuer, &token);
            assert!(matches!(kid.as_str(), FIRST | SECOND));
        }
    });
    verify(&a, &issuer, &original, FIRST);
    assert_eq!(keys(&a), keys(&b));
    let committed = keys(&a);
    assert_eq!(committed["active_kid"], SECOND);
    change(&a, "keys/retire", json!({"kid": FIRST}), 409);
    change(&a, "keys/promote", json!({"kid": FIRST}), 409);

    // A stale startup file must neither reactivate the previous signer nor
    // reset its deadline. Verification needs only the public key.
    let _ = a.shutdown_graceful(Duration::from_secs(5));
    fs::remove_file(dir.path().join("a/es256-ops-1.pem")).unwrap();
    let a = start(&db, &a_config);
    assert_eq!(keys(&a), committed);
    verify(&a, &issuer, &original, FIRST);
    verify(&b, &issuer, &issue(&a, 200), SECOND);
    let _ = a.shutdown_graceful(Duration::from_secs(5));
    let _ = b.shutdown_graceful(Duration::from_secs(5));
}

#[cfg(unix)]
#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn postgres_signal_rotation_retires_only_after_the_shared_deadline() {
    fn wait_for(mut condition: impl FnMut() -> bool) {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !condition() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for publication"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    let db = DatabaseResetGuard::acquire();
    let dir = TempDir::new("e2e-pg-signal");
    let (a_config, b_config) = configure_pair(&dir, &db, true);
    let a = start(&db, &a_config);
    let b = start(&db, &b_config);
    let base = fs::read_to_string(&a_config).unwrap();
    let reload = |active, other| {
        let text = base.replace(
            &format!("active = \"{FIRST}\""),
            &format!("active = \"{active}\"\nverify_only = [\"{other}\"]"),
        );
        fs::write(&a_config, text).unwrap();
        a.send_sighup().unwrap();
    };
    reload(FIRST, SECOND);
    wait_for(|| keys(&b)["keys"].as_array().unwrap().len() == 2);
    assert_eq!(keys(&b)["active_kid"], FIRST);
    reload(SECOND, FIRST);
    wait_for(|| keys(&b)["active_kid"] == SECOND);
    let list = keys(&b);
    let old = list["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|k| k["kid"] == FIRST)
        .unwrap();
    let deadline = old["retire_at_ms"].as_i64().unwrap();
    assert_eq!(deadline - old["deactivated_at_ms"].as_i64().unwrap(), 2000);
    wait_for(|| system_clock().as_millis() >= deadline);
    change(&b, "keys/retire", json!({"kid": FIRST}), 200);
    assert_eq!(keys(&a), keys(&b));
    let jwks: Value = serde_json::from_slice(get(&a, "/oauth2/jwks").body()).unwrap();
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 1);
    assert_eq!(jwks["keys"][0]["kid"], SECOND);
    change(&a, "keys/stage", json!({"kid": FIRST}), 409);
    let _ = a.shutdown_graceful(Duration::from_secs(5));
    let _ = b.shutdown_graceful(Duration::from_secs(5));
}
