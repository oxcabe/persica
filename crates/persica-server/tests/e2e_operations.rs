//! End-to-end operational controls test against a live `persica` process over
//! TLS 1.3 and HTTP/2 (`h2`).
//!
//! Exercises the isolated administrative listener, Bearer token authentication,
//! zero-CORS policy, runtime client and principal provisioning, live signing
//! key staging and promotion, audit queries, principal lockout and unlock, and
//! Prometheus `/metrics` exposition parsing.

#![forbid(unsafe_code)]

mod support;

use std::env;
use std::path::{Path, PathBuf};

use persica_testkit::suites::operations::{self, OperationsConfig};
use persica_testkit::wire;
use support::{TestServer, fixture_certificate, workspace_root};

/// Committed development fixture administrative Bearer token.
const ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";

/// Returns the `persica` binary path, honoring `PERSICA_E2E_BIN` when set.
fn persica_binary() -> PathBuf {
    env::var_os("PERSICA_E2E_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_persica")))
}

/// Renders the operational verification configuration with isolated ephemeral
/// public and administrative loopback ports.
fn render_operations_config(public_port: u16, admin_port: u16, keys_dir: &Path) -> String {
    let root = workspace_root();
    let cert = root.join("fixtures/tls/dev-certificate.pem");
    let key = root.join("fixtures/tls/dev-key.pem");
    let admin_verifier = root.join("fixtures/credentials/admin-token.sha256");
    let demo_verifier = root.join("fixtures/credentials/demo.phc");

    format!(
        r#"[server]
listen = "127.0.0.1:{public_port}"
issuer = "https://127.0.0.1:{public_port}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[lockout]
max_attempts = 3
window_seconds = 60
lockout_seconds = 300

[rate_limit]
public_requests_per_minute = 600
admin_requests_per_minute = 300

[keys]
directory = "{keys_dir}"
active = "es256-ops-1"

[tls]
certificate = "{cert}"
key = "{key}"
accept_fixture_key = true

[admin]
listen = "127.0.0.1:{admin_port}"
token_verifier = "{admin_verifier}"
accept_fixture_token = true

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
verifier = "{demo_verifier}"
display_name = "Demo User"
email = "demo@example.test"
email_verified = true

[cors]
origins = ["http://127.0.0.1:5173"]
"#,
        keys_dir = keys_dir.display(),
        cert = cert.display(),
        key = key.display(),
        admin_verifier = admin_verifier.display(),
        demo_verifier = demo_verifier.display(),
    )
}

#[test]
fn operations_admin_key_rotation_audit_lockout_and_metrics() {
    let server = TestServer::builder()
        .binary(persica_binary())
        .spawn_with_ephemeral_ports("e2e-operations", 2, |dir, ports| {
            let keys_dir = dir.directory("keys");
            operations::mint_keys(&keys_dir).expect("mint operational signing keys");
            render_operations_config(ports[0], ports[1], &keys_dir)
        });

    let cert = fixture_certificate();
    let public_url = server.public_url();
    let admin_url = server
        .admin_url()
        .expect("operations server binds an administrative listener");

    wire::assert_http1_refused(&public_url, &cert)
        .expect("public listener must refuse an http/1.1 ALPN offer");
    wire::assert_http1_refused(&admin_url, &cert)
        .expect("administrative listener must refuse an http/1.1 ALPN offer");

    let assertions = operations::run(&OperationsConfig {
        public_base: &public_url,
        admin_base: &admin_url,
        trust_cert: &cert,
        admin_token: ADMIN_TOKEN,
        rotate_kid: Some("ed25519-ops-2"),
        lockout_max: 3,
        keep_entities: false,
    })
    .unwrap_or_else(|error| {
        panic!(
            "operations suite failed: {error}\nstdout:\n{}\nstderr:\n{}",
            server.stdout_log(),
            server.stderr_log()
        )
    });

    assert!(
        assertions >= 33,
        "expected at least 33 operational assertions, got {assertions}"
    );
}
