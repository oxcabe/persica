//! End-to-end multi-factor authentication (WebAuthn resident passkeys, RFC 6238
//! TOTP, single-use recovery codes, strict CSP nonces, and administrative
//! factor inspection and reset) tests against live `persica` processes.

#![forbid(unsafe_code)]

mod support;

use std::env;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;

use persica_testkit::suites::mfa::{self, MfaConfig};
use persica_testkit::wire;
use serde_json::Value;
use support::{TempDir, TestServer, fixture_certificate, workspace_root};

/// Environment variable supplying the PostgreSQL connection URI for live tests.
const DATABASE_ENV: &str = "PERSICA_TEST_DATABASE_URL";

/// Committed development fixture administrative Bearer token.
const ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";

/// Returns the `persica` binary path, honoring `PERSICA_E2E_BIN` when set.
fn persica_binary() -> PathBuf {
    env::var_os("PERSICA_E2E_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_persica")))
}

/// Probes `count` distinct free loopback ports on `127.0.0.1`.
fn probe_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port"))
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().expect("local addr").port())
        .collect()
}

/// Renders the MFA verification configuration for either in-memory or
/// PostgreSQL storage on ephemeral ports.
fn render_mfa_config(public_port: u16, admin_port: u16, postgres: bool) -> String {
    let root = workspace_root();
    let public_url = format!("https://localhost:{public_port}");
    let store_block = if postgres {
        r#"
[store]
url_env = "PERSICA_DATABASE_URL"
max_connections = 8
acquire_timeout_seconds = 5
idle_timeout_seconds = 300
statement_timeout_seconds = 5
"#
    } else {
        ""
    };

    format!(
        r#"[server]
listen = "127.0.0.1:{public_port}"
issuer = "{public_url}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300
parked_request_lifetime_seconds = 300
session_lifetime_seconds = 86400

[webauthn]
rp_id = "localhost"
rp_name = "Local IAM MFA Check"
allowed_origins = ["{public_url}"]
{store_block}
[keys]
directory = "{keys_dir}"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{tls_cert}"
key = "{tls_key}"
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
verifier = "{demo_verifier}"
display_name = "Demo User"
email = "demo@example.test"
email_verified = true

[cors]
origins = ["http://127.0.0.1:5173"]

[admin]
listen = "127.0.0.1:{admin_port}"
token_verifier = "{admin_verifier}"
accept_fixture_token = true
"#,
        keys_dir = root.join("fixtures/keys").display(),
        tls_cert = root.join("fixtures/tls/dev-certificate.pem").display(),
        tls_key = root.join("fixtures/tls/dev-key.pem").display(),
        demo_verifier = root.join("fixtures/credentials/demo.phc").display(),
        admin_verifier = root
            .join("fixtures/credentials/admin-token.sha256")
            .display(),
    )
}

/// Verifies the JSON passkey ID token artifact written by `suites::mfa::run`.
fn assert_passkey_artifact(artifact_path: &Path, expected_issuer: &str) {
    let raw = std::fs::read_to_string(artifact_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", artifact_path.display()));
    let data: Value = serde_json::from_str(&raw).expect("parse passkey ID token artifact JSON");
    assert_eq!(data["issuer"].as_str(), Some(expected_issuer));
    assert_eq!(data["client_id"].as_str(), Some("sample-app"));
    assert!(
        data["id_token"]
            .as_str()
            .is_some_and(|token| token.split('.').count() == 3),
        "artifact must contain a compact three-part ID token"
    );
    assert!(
        data["nonce"]
            .as_str()
            .is_some_and(|nonce| !nonce.is_empty()),
        "artifact must contain a non-empty nonce"
    );
    assert!(
        data["jwks"]["keys"]
            .as_array()
            .is_some_and(|keys| !keys.is_empty()),
        "artifact must contain the server JWKS"
    );
}

/// Drops and recreates the `public` schema in PostgreSQL so each test runs
/// against a clean database regardless of prior issuer bindings.
fn reset_postgres_schema(db_url: &str) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current-thread runtime for PostgreSQL reset");
    runtime.block_on(async {
        let pool = sqlx::PgPool::connect(db_url)
            .await
            .unwrap_or_else(|error| panic!("connect to PostgreSQL for schema reset: {error}"));
        sqlx::query("DROP SCHEMA IF EXISTS public CASCADE")
            .execute(&pool)
            .await
            .expect("drop public schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("recreate public schema");
        pool.close().await;
    });
}

/// RAII guard that resets PostgreSQL schema on entry and exit so subsequent
/// serialized PostgreSQL tests start from a clean slate.
struct DatabaseResetGuard {
    db_url: String,
}

impl DatabaseResetGuard {
    fn acquire() -> Self {
        let db_url = env::var(DATABASE_ENV).unwrap_or_else(|_| {
            panic!("{DATABASE_ENV} must be set to a writable PostgreSQL URI before running ignored PostgreSQL tests")
        });
        assert!(
            !db_url.trim().is_empty(),
            "{DATABASE_ENV} must not be empty"
        );
        reset_postgres_schema(&db_url);
        Self { db_url }
    }

    fn url(&self) -> &str {
        &self.db_url
    }
}

impl Drop for DatabaseResetGuard {
    fn drop(&mut self) {
        reset_postgres_schema(&self.db_url);
    }
}

#[test]
fn mfa_passkey_totp_csp_admin_memory() {
    let server = TestServer::builder()
        .binary(persica_binary())
        .spawn_with_ephemeral_ports("e2e-mfa-memory", 2, |_dir, ports| {
            render_mfa_config(ports[0], ports[1], false)
        });
    assert_eq!(server.info().store, "memory");

    let cert = fixture_certificate();
    let public_url = server.public_localhost_url();
    let admin_url = server
        .admin_url()
        .expect("MFA server binds an administrative listener");
    let dump_path = server
        .owned_dir()
        .expect("owned directory is present")
        .join("passkey-id-token-memory.json");

    wire::assert_http1_refused(&public_url, &cert)
        .expect("public listener must refuse an http/1.1 ALPN offer");

    let assertions = mfa::run(&MfaConfig {
        public_base: &public_url,
        admin_base: &admin_url,
        ca_cert: &cert,
        admin_token: ADMIN_TOKEN,
        dump_passkey_id_token: Some(&dump_path),
    })
    .unwrap_or_else(|error| {
        panic!(
            "MFA memory suite failed: {error}\nstdout:\n{}\nstderr:\n{}",
            server.stdout_log(),
            server.stderr_log()
        )
    });
    assert!(assertions > 0, "MFA suite must execute assertions");
    assert_passkey_artifact(&dump_path, &public_url);
}

#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn mfa_passkey_totp_csp_admin_postgres() {
    let db = DatabaseResetGuard::acquire();
    let dir = TempDir::new("e2e-mfa-postgres");
    let ports = probe_ports(2);
    let config_text = render_mfa_config(ports[0], ports[1], true);
    let config_path = dir.write("postgres.toml", &config_text, 0o600);

    let migrate_output = Command::new(persica_binary())
        .args(["migrate", "--config"])
        .arg(&config_path)
        .current_dir(workspace_root())
        .env("PERSICA_DATABASE_URL", db.url())
        .output()
        .expect("run persica migrate");
    let migrate_stdout = String::from_utf8_lossy(&migrate_output.stdout);
    let migrate_stderr = String::from_utf8_lossy(&migrate_output.stderr);
    assert!(
        migrate_output.status.success(),
        "persica migrate failed:\nstdout:\n{migrate_stdout}\nstderr:\n{migrate_stderr}"
    );
    assert!(
        migrate_stdout.contains("\"schema_version\":12")
            || migrate_stderr.contains("\"schema_version\":12"),
        "migrate output must report schema_version=12:\nstdout:\n{migrate_stdout}\nstderr:\n{migrate_stderr}"
    );

    let server = TestServer::builder()
        .binary(persica_binary())
        .config(&config_path)
        .env("PERSICA_DATABASE_URL", db.url())
        .spawn();
    assert_eq!(server.info().store, "postgres");

    let cert = fixture_certificate();
    let public_url = server.public_localhost_url();
    let admin_url = server
        .admin_url()
        .expect("MFA PostgreSQL server binds an administrative listener");
    let dump_path = dir.path().join("passkey-id-token-postgres.json");

    wire::assert_http1_refused(&public_url, &cert)
        .expect("public listener must refuse an http/1.1 ALPN offer");

    let assertions = mfa::run(&MfaConfig {
        public_base: &public_url,
        admin_base: &admin_url,
        ca_cert: &cert,
        admin_token: ADMIN_TOKEN,
        dump_passkey_id_token: Some(&dump_path),
    })
    .unwrap_or_else(|error| {
        panic!(
            "MFA PostgreSQL suite failed: {error}\nstdout:\n{}\nstderr:\n{}",
            server.stdout_log(),
            server.stderr_log()
        )
    });
    assert!(
        assertions > 0,
        "MFA PostgreSQL suite must execute assertions"
    );
    assert_passkey_artifact(&dump_path, &public_url);
}
