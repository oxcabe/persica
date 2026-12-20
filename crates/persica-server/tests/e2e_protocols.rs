//! End-to-end OAuth 2.1, OpenID Connect, interoperability, and conformance
//! tests against live `persica` processes over TLS 1.3 and HTTP/2 (`h2`).
//!
//! Each test binds isolated ephemeral loopback ports so the full suite runs in
//! parallel with zero port collisions or residual processes.

#![forbid(unsafe_code)]

mod support;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use persica_testkit::{suites, wire};
use serde_json::Value;
use support::{TestServer, fixture_certificate, workspace_root};

/// Returns the `persica` binary path, honoring `PERSICA_E2E_BIN` when set.
fn persica_binary() -> PathBuf {
    env::var_os("PERSICA_E2E_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_persica")))
}

/// Renders a committed example configuration file with isolated ephemeral
/// public and administrative loopback ports.
fn render_example_config(relative_path: &str, public_port: u16, admin_port: u16) -> String {
    let source_path = workspace_root().join(relative_path);
    let template = fs::read_to_string(&source_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", source_path.display()));
    let rendered = template
        .replace("127.0.0.1:8080", &format!("127.0.0.1:{public_port}"))
        .replace("127.0.0.1:8443", &format!("127.0.0.1:{admin_port}"));
    assert!(
        rendered.contains(&format!("127.0.0.1:{public_port}")),
        "rendered {relative_path} must bind the ephemeral public port"
    );
    assert!(
        rendered.contains(&format!("127.0.0.1:{admin_port}")),
        "rendered {relative_path} must bind the ephemeral admin port"
    );
    rendered
}

/// Spawns `persica` from `config/example.toml` on ephemeral public and
/// administrative loopback ports.
fn spawn_example_server(label: &str) -> TestServer {
    TestServer::builder()
        .binary(persica_binary())
        .spawn_with_ephemeral_ports(label, 2, |_dir, ports| {
            render_example_config("config/example.toml", ports[0], ports[1])
        })
}

/// Renders the OIDC live `SIGHUP` key-rotation configuration for one stage.
fn render_oidc_rotation_config(
    port: u16,
    keys_dir: &Path,
    active_kid: &str,
    verify_only_line: &str,
) -> String {
    let root = workspace_root();
    let cert = root.join("fixtures/tls/dev-certificate.pem");
    let key = root.join("fixtures/tls/dev-key.pem");
    let verifier = root.join("fixtures/credentials/demo.phc");
    format!(
        r#"[server]
listen = "127.0.0.1:{port}"
issuer = "https://127.0.0.1:{port}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{keys_dir}"
active = "{active_kid}"
{verify_only_line}

[tls]
certificate = "{cert}"
key = "{key}"
accept_fixture_key = true

[[clients]]
identifier = "sample-app"
client_type = "native"
redirect_uris = ["http://127.0.0.1:5173/callback"]
post_logout_redirect_uris = ["http://127.0.0.1:5173/signed-out"]
scopes = ["openid", "profile", "email", "example:read"]
audience = ["https://api.example.test"]

[principals]
accept_fixture_credential = true

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "{verifier}"
display_name = "Demo User"
email = "demo@example.test"
email_verified = true

[cors]
origins = ["http://127.0.0.1:5173"]
"#,
        keys_dir = keys_dir.display(),
        cert = cert.display(),
        key = key.display(),
        verifier = verifier.display(),
    )
}

/// Atomically replaces `path` with `contents` so `SIGHUP` reloads never read a
/// partially written configuration file.
fn atomic_replace_file(path: &Path, contents: &str) {
    let staged = path.with_extension("toml.next");
    fs::write(&staged, contents).expect("write staged configuration file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&staged, fs::Permissions::from_mode(0o600))
            .expect("set mode 0600 on staged configuration file");
    }
    fs::rename(&staged, path).expect("atomically replace configuration file");
}

#[test]
fn discovery_metadata_and_http1_refusal() {
    let server = spawn_example_server("e2e-discovery");
    let cert = fixture_certificate();
    let url = server.public_url();

    wire::assert_http1_refused(&url, &cert)
        .expect("public listener must refuse an http/1.1 ALPN offer");
    let assertions = suites::metadata::run(&url, &cert)
        .unwrap_or_else(|error| panic!("metadata suite failed: {error}"));
    assert!(assertions > 0, "metadata suite must execute assertions");
}

#[test]
fn interop_independent_openidconnect_client() {
    let server = spawn_example_server("e2e-interop");
    let cert = fixture_certificate();
    let url = server.public_url();

    suites::interop::run(&url, &cert)
        .unwrap_or_else(|error| panic!("interop suite failed: {error}"));
}

#[test]
fn authorization_code_flow_pkce_and_race() {
    let server = spawn_example_server("e2e-authz-code");
    let cert = fixture_certificate();
    let url = server.public_url();

    wire::assert_http1_refused(&url, &cert)
        .expect("public listener must refuse an http/1.1 ALPN offer");
    let report = suites::authorization_code::run(&url, &cert)
        .unwrap_or_else(|error| panic!("authorization_code suite failed: {error}"));
    assert!(
        report.assertions > 0,
        "authorization_code suite must execute assertions"
    );
}

#[test]
fn token_lifecycle_rotation_replay_revoke_introspect() {
    let server = spawn_example_server("e2e-token-lifecycle");
    let cert = fixture_certificate();
    let url = server.public_url();

    wire::assert_http1_refused(&url, &cert)
        .expect("public listener must refuse an http/1.1 ALPN offer");
    let assertions = suites::token_lifecycle::run(&url, &cert)
        .unwrap_or_else(|error| panic!("token_lifecycle suite failed: {error}"));
    assert!(
        assertions > 0,
        "token_lifecycle suite must execute assertions"
    );
}

#[test]
fn oidc_flows_and_live_sighup_key_rotation_under_load() {
    let cert = fixture_certificate();

    // Part 1: full OpenID Connect protocol verification against config/example.toml.
    {
        let server = spawn_example_server("e2e-oidc");
        let url = server.public_url();

        wire::assert_http1_refused(&url, &cert)
            .expect("public listener must refuse an http/1.1 ALPN offer");
        let assertions = suites::oidc::run(&url, &cert)
            .unwrap_or_else(|error| panic!("oidc suite failed: {error}"));
        assert!(assertions > 0, "oidc suite must execute assertions");
    }

    // Part 2: live SIGHUP ES256 -> Ed25519 key rotation under concurrent HTTP/2 load.
    let server = TestServer::builder()
        .binary(persica_binary())
        .spawn_with_ephemeral_ports("e2e-oidc-rotate", 1, |dir, ports| {
            let keys_dir = dir.directory("keys");
            suites::oidc::mint_rotation_keys(&keys_dir)
                .expect("mint ES256 and Ed25519 rotation keys");
            render_oidc_rotation_config(ports[0], &keys_dir, "es256-rot-1", "")
        });

    let url = server.public_url();
    let port = server.public_addr().port();
    let owned_dir = server
        .owned_dir()
        .expect("ephemeral server owns its temporary directory")
        .to_path_buf();
    let config_path = owned_dir.join("persica.toml");
    let keys_dir = owned_dir.join("keys");

    let load_url = url.clone();
    let load_cert = cert.clone();
    let load_handle =
        thread::spawn(move || suites::oidc::run_rotate_load(&load_url, &load_cert, 6));

    // Stage 1: publish ed25519-rot-2 in verify_only and trigger SIGHUP.
    thread::sleep(Duration::from_millis(1_500));
    atomic_replace_file(
        &config_path,
        &render_oidc_rotation_config(
            port,
            &keys_dir,
            "es256-rot-1",
            "verify_only = [\"ed25519-rot-2\"]",
        ),
    );
    server
        .send_sighup()
        .expect("deliver stage 1 SIGHUP to persica");

    // Stage 2: promote ed25519-rot-2 to active while retaining es256-rot-1 in verify_only.
    thread::sleep(Duration::from_millis(1_500));
    atomic_replace_file(
        &config_path,
        &render_oidc_rotation_config(
            port,
            &keys_dir,
            "ed25519-rot-2",
            "verify_only = [\"es256-rot-1\"]",
        ),
    );
    server
        .send_sighup()
        .expect("deliver stage 2 SIGHUP to persica");

    let load_result = load_handle.join().expect("rotate load thread finishes");
    load_result.unwrap_or_else(|error| {
        panic!(
            "SIGHUP key rotation under load failed: {error}\nstdout:\n{}\nstderr:\n{}",
            server.stdout_log(),
            server.stderr_log()
        )
    });

    // Verify discovery advertises both Ed25519 and ES256 after rotation.
    let discovery_resp = wire::get(
        &format!("{url}/.well-known/openid-configuration"),
        Some(&cert),
    )
    .expect("fetch discovery document after rotation");
    assert_eq!(discovery_resp.status(), 200);
    let discovery: Value =
        serde_json::from_slice(discovery_resp.body()).expect("parse discovery JSON");
    let algs = discovery["id_token_signing_alg_values_supported"]
        .as_array()
        .expect("id_token_signing_alg_values_supported is an array");
    let alg_names: Vec<&str> = algs.iter().filter_map(Value::as_str).collect();
    assert!(
        alg_names.contains(&"Ed25519") && alg_names.contains(&"ES256"),
        "discovery after rotation must list both Ed25519 and ES256: {alg_names:?}"
    );

    let jwks_resp = wire::get(&format!("{url}/oauth2/jwks"), Some(&cert))
        .expect("fetch JWKS document after rotation");
    assert_eq!(jwks_resp.status(), 200);
    let jwks: Value = serde_json::from_slice(jwks_resp.body()).expect("parse JWKS JSON");
    let kids: Vec<&str> = jwks["keys"]
        .as_array()
        .expect("JWKS keys is an array")
        .iter()
        .filter_map(|entry| entry["kid"].as_str())
        .collect();
    assert!(
        kids.contains(&"ed25519-rot-2") && kids.contains(&"es256-rot-1"),
        "rotated JWKS must publish both ed25519-rot-2 and es256-rot-1: {kids:?}"
    );
}

#[test]
fn conformance_basic_op_logout_pkjwt_par_dpop() {
    let server = TestServer::builder()
        .binary(persica_binary())
        .spawn_with_ephemeral_ports("e2e-conformance", 2, |_dir, ports| {
            render_example_config("config/services-dpop.example.toml", ports[0], ports[1])
        });
    let cert = fixture_certificate();
    let client_key = workspace_root().join("fixtures/credentials/sample-service-es256.pem");
    let url = server.public_url();

    wire::assert_http1_refused(&url, &cert)
        .expect("public listener must refuse an http/1.1 ALPN offer");
    let assertions = suites::conformance::run(&url, &cert, &client_key)
        .unwrap_or_else(|error| panic!("conformance suite failed: {error}"));
    assert!(assertions > 0, "conformance suite must execute assertions");
}
