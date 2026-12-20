//! End-to-end service accounts (`client_credentials` + `private_key_jwt`),
//! Pushed Authorization Requests (RFC 9126), DPoP sender-bound tokens with
//! stateless HMAC-SHA256 `DPoP-Nonce` rotation (RFC 9449), and stateless
//! two-replica PostgreSQL 18 tests against live `persica` processes.

#![forbid(unsafe_code)]

mod support;

use std::env;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use persica_server::config::Config;
use persica_testkit::suites::services_dpop::{self, ReplicasConfig, SingleConfig};
use persica_testkit::wire;
use support::{TempDir, TestServer, fixture_certificate, workspace_root};

/// Environment variable supplying the PostgreSQL connection URI for live tests.
const DATABASE_ENV: &str = "PERSICA_TEST_DATABASE_URL";

/// Committed development fixture administrative Bearer token.
const ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";

/// Maximum resident set size budget (50 MiB in KiB) enforced for release
/// replica binaries.
const RELEASE_RSS_BUDGET_KIB: u64 = 51_200;

/// Returns the `persica` binary path, honoring `PERSICA_E2E_BIN` when set.
fn persica_binary() -> PathBuf {
    env::var_os("PERSICA_E2E_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_persica")))
}

/// Returns whether `PERSICA_E2E_BIN` points to an explicit non-debug binary so
/// resident memory budgets are verified on release runs.
fn is_release_e2e_binary() -> bool {
    env::var_os("PERSICA_E2E_BIN").is_some_and(|value| {
        let rendered = Path::new(&value).to_string_lossy();
        !rendered.contains("/debug/")
    })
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

/// Renders the services, PAR, and DPoP configuration for single-node or
/// two-replica runs.
fn render_services_dpop_config(
    listen_port: u16,
    admin_port: u16,
    issuer_url: &str,
    par_ttl_secs: u64,
    postgres: bool,
    rate_limit_rpm: u64,
) -> String {
    let root = workspace_root();
    let store_block = if postgres {
        r#"
[store]
url_env = "PERSICA_DATABASE_URL"
max_connections = 16
acquire_timeout_seconds = 5
idle_timeout_seconds = 300
statement_timeout_seconds = 5
"#
    } else {
        ""
    };

    format!(
        r#"[server]
listen = "127.0.0.1:{listen_port}"
issuer = "{issuer_url}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300
parked_request_lifetime_seconds = 300
session_lifetime_seconds = 86400
par_request_lifetime_seconds = {par_ttl_secs}
require_pushed_authorization_requests = false

[dpop]
require_nonce = true
nonce_lifetime_seconds = 120
nonce_secret = "{dpop_nonce_key}"
accept_fixture_nonce_secret = true

[rate_limit]
public_requests_per_minute = {rate_limit_rpm}
admin_requests_per_minute = 1000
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

[[clients]]
identifier = "sample-confidential"
client_type = "web"
redirect_uris = ["https://127.0.0.1:5174/callback"]
post_logout_redirect_uris = ["https://127.0.0.1:5174/signed-out"]
scopes = ["openid", "profile", "email", "example:read"]
audience = ["https://api.example.test"]
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
introspect_audiences = ["https://api.example.test"]

[[clients]]
identifier = "sample-service"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["example:read"]
audience = ["https://api.example.test"]
jwks_file = "{service_jwks}"
dpop_bound_access_tokens = true
introspect_audiences = ["https://api.example.test"]

[[clients]]
identifier = "sample-par-client"
client_type = "web"
grant_types = ["authorization_code", "refresh_token", "client_credentials"]
redirect_uris = ["https://127.0.0.1:5174/callback"]
post_logout_redirect_uris = ["https://127.0.0.1:5174/signed-out"]
scopes = ["openid", "profile", "email", "example:read"]
audience = ["https://api.example.test"]
jwks_file = "{service_jwks}"
require_pushed_authorization_requests = true
introspect_audiences = ["https://api.example.test"]

[[clients]]
identifier = "sample-dpop-client"
client_type = "web"
grant_types = ["authorization_code", "refresh_token"]
redirect_uris = ["https://127.0.0.1:5174/callback"]
post_logout_redirect_uris = ["https://127.0.0.1:5174/signed-out"]
scopes = ["openid", "profile", "email", "example:read"]
audience = ["https://api.example.test"]
jwks_file = "{service_jwks}"
require_pushed_authorization_requests = true
dpop_bound_access_tokens = true
introspect_audiences = ["https://api.example.test"]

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
        dpop_nonce_key = root.join("fixtures/credentials/dpop-nonce.key").display(),
        keys_dir = root.join("fixtures/keys").display(),
        tls_cert = root.join("fixtures/tls/dev-certificate.pem").display(),
        tls_key = root.join("fixtures/tls/dev-key.pem").display(),
        conf_verifier = root
            .join("fixtures/credentials/sample-confidential.sha256")
            .display(),
        service_jwks = root
            .join("fixtures/credentials/sample-service-jwks.json")
            .display(),
        demo_verifier = root.join("fixtures/credentials/demo.phc").display(),
        admin_verifier = root
            .join("fixtures/credentials/admin-token.sha256")
            .display(),
    )
}

/// Runs `persica migrate` against `config_path` and asserts schema version 13.
fn run_migrate(config_path: &Path, db_url: &str) {
    let output = Command::new(persica_binary())
        .args(["migrate", "--config"])
        .arg(config_path)
        .current_dir(workspace_root())
        .env("PERSICA_DATABASE_URL", db_url)
        .output()
        .expect("run persica migrate");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "persica migrate failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("\"schema_version\":13") || stderr.contains("\"schema_version\":13"),
        "migrate output must report schema_version=13:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

/// Verifies that a running process stays below the 50 MiB resident memory
/// budget using `ps -o rss= -p <pid>`.
fn assert_rss_under_budget(pid: u32, label: &str) {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .expect("invoke ps to inspect process RSS");
    assert!(
        output.status.success(),
        "ps -o rss= failed for {label} (pid {pid})"
    );
    let raw = String::from_utf8_lossy(&output.stdout);
    let rss_kib: u64 = raw
        .trim()
        .parse()
        .unwrap_or_else(|error| panic!("parse RSS '{raw}' for {label}: {error}"));
    assert!(
        rss_kib < RELEASE_RSS_BUDGET_KIB,
        "{label} RSS {rss_kib} KiB exceeded {RELEASE_RSS_BUDGET_KIB} KiB (50 MiB) budget"
    );
}

/// Drops and recreates the `public` schema in PostgreSQL.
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

/// RAII guard that resets PostgreSQL schema on entry and exit.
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
fn services_dpop_example_config_and_memory_mode() {
    let root = workspace_root();
    let cert = fixture_certificate();
    let es256_key = root.join("fixtures/credentials/sample-service-es256.pem");
    let ed25519_key = root.join("fixtures/credentials/sample-service-ed25519.pem");

    // Validate committed config/services-dpop.example.toml parses cleanly as-is
    // and boots cleanly on ephemeral ports.
    let example_path = root.join("config/services-dpop.example.toml");
    let example_text = fs::read_to_string(&example_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", example_path.display()));
    let _parsed = Config::parse(&example_path, &example_text)
        .expect("committed config/services-dpop.example.toml must parse cleanly");

    {
        let example_server = TestServer::builder()
            .binary(persica_binary())
            .spawn_with_ephemeral_ports("e2e-services-dpop-example", 2, |_dir, ports| {
                example_text
                    .replace("127.0.0.1:8080", &format!("127.0.0.1:{}", ports[0]))
                    .replace("127.0.0.1:8443", &format!("127.0.0.1:{}", ports[1]))
            });
        assert_eq!(example_server.info().store, "memory");
        let url = example_server.public_url();
        wire::assert_http1_refused(&url, &cert)
            .expect("example server must refuse an http/1.1 ALPN offer");
        let discovery = wire::get(
            &format!("{url}/.well-known/openid-configuration"),
            Some(&cert),
        )
        .expect("fetch example discovery document");
        assert_eq!(discovery.status(), 200);
        let body = String::from_utf8_lossy(discovery.body());
        assert!(
            body.contains("\"dpop_signing_alg_values_supported\""),
            "discovery must advertise dpop_signing_alg_values_supported: {body}"
        );
    }

    // Mode 1: In-memory store with par_request_lifetime_seconds = 5 for live expiry proof.
    let server = TestServer::builder()
        .binary(persica_binary())
        .spawn_with_ephemeral_ports("e2e-services-dpop-memory", 2, |_dir, ports| {
            let issuer = format!("https://127.0.0.1:{}", ports[0]);
            render_services_dpop_config(ports[0], ports[1], &issuer, 5, false, 2000)
        });
    assert_eq!(server.info().store, "memory");

    let public_url = server.public_url();
    let admin_url = server
        .admin_url()
        .expect("services-dpop server binds an administrative listener");

    wire::assert_http1_refused(&public_url, &cert)
        .expect("public listener must refuse an http/1.1 ALPN offer");

    let assertions = services_dpop::run_single(&SingleConfig {
        public_base: &public_url,
        admin_base: &admin_url,
        issuer: &public_url,
        ca_cert: &cert,
        admin_token: ADMIN_TOKEN,
        es256_key: &es256_key,
        ed25519_key: &ed25519_key,
        par_ttl_secs: Some(5),
    })
    .unwrap_or_else(|error| {
        panic!(
            "services_dpop memory suite failed: {error}\nstdout:\n{}\nstderr:\n{}",
            server.stdout_log(),
            server.stderr_log()
        )
    });
    assert!(
        assertions > 0,
        "services_dpop memory suite must execute assertions"
    );
}

#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn services_dpop_single_and_two_replicas_postgres() {
    let db = DatabaseResetGuard::acquire();
    let root = workspace_root();
    let cert = fixture_certificate();
    let es256_key = root.join("fixtures/credentials/sample-service-es256.pem");
    let ed25519_key = root.join("fixtures/credentials/sample-service-ed25519.pem");
    let dir = TempDir::new("e2e-services-dpop-pg");

    // Mode 2: Single-node PostgreSQL 18.
    {
        let ports = probe_ports(2);
        let issuer = format!("https://127.0.0.1:{}", ports[0]);
        let single_cfg_text =
            render_services_dpop_config(ports[0], ports[1], &issuer, 60, true, 2000);
        let single_cfg_path = dir.write("postgres-single.toml", &single_cfg_text, 0o600);
        run_migrate(&single_cfg_path, db.url());

        let server = TestServer::builder()
            .binary(persica_binary())
            .config(&single_cfg_path)
            .env("PERSICA_DATABASE_URL", db.url())
            .spawn();
        assert_eq!(server.info().store, "postgres");

        let public_url = server.public_url();
        let admin_url = server
            .admin_url()
            .expect("single-node PostgreSQL server binds an administrative listener");

        let assertions = services_dpop::run_single(&SingleConfig {
            public_base: &public_url,
            admin_base: &admin_url,
            issuer: &public_url,
            ca_cert: &cert,
            admin_token: ADMIN_TOKEN,
            es256_key: &es256_key,
            ed25519_key: &ed25519_key,
            par_ttl_secs: None,
        })
        .unwrap_or_else(|error| {
            panic!(
                "services_dpop single-node PostgreSQL suite failed: {error}\nstdout:\n{}\nstderr:\n{}",
                server.stdout_log(),
                server.stderr_log()
            )
        });
        assert!(
            assertions > 0,
            "services_dpop single-node PostgreSQL suite must execute assertions"
        );
        let _ = server.shutdown_graceful(Duration::from_secs(5));
    }

    // Mode 3: Two stateless PostgreSQL 18 replicas sharing one database and one
    // [dpop].nonce_secret.
    reset_postgres_schema(db.url());
    let ports = probe_ports(4);
    let replica_issuer = format!("https://127.0.0.1:{}", ports[0]);
    let replica_a_cfg_text =
        render_services_dpop_config(ports[0], ports[1], &replica_issuer, 60, true, 5000);
    let replica_b_cfg_text =
        render_services_dpop_config(ports[2], ports[3], &replica_issuer, 60, true, 5000);
    let replica_a_cfg_path = dir.write("replica-a.toml", &replica_a_cfg_text, 0o600);
    let replica_b_cfg_path = dir.write("replica-b.toml", &replica_b_cfg_text, 0o600);

    run_migrate(&replica_a_cfg_path, db.url());

    let replica_a = TestServer::builder()
        .binary(persica_binary())
        .config(&replica_a_cfg_path)
        .env("PERSICA_DATABASE_URL", db.url())
        .spawn();
    assert_eq!(replica_a.info().store, "postgres");

    let replica_b = TestServer::builder()
        .binary(persica_binary())
        .config(&replica_b_cfg_path)
        .env("PERSICA_DATABASE_URL", db.url())
        .spawn();
    assert_eq!(replica_b.info().store, "postgres");

    let replica_a_public = replica_a.public_url();
    let replica_a_admin = replica_a
        .admin_url()
        .expect("replica A binds an administrative listener");
    let replica_b_public = replica_b.public_url();
    let replica_b_admin = replica_b
        .admin_url()
        .expect("replica B binds an administrative listener");

    wire::assert_http1_refused(&replica_a_public, &cert)
        .expect("replica A must refuse an http/1.1 ALPN offer");
    wire::assert_http1_refused(&replica_b_public, &cert)
        .expect("replica B must refuse an http/1.1 ALPN offer");

    let assertions = services_dpop::run_replicas(&ReplicasConfig {
        replica_a_public: &replica_a_public,
        replica_a_admin: &replica_a_admin,
        replica_b_public: &replica_b_public,
        replica_b_admin: &replica_b_admin,
        issuer: &replica_issuer,
        ca_cert: &cert,
        admin_token: ADMIN_TOKEN,
        es256_key: &es256_key,
        ed25519_key: &ed25519_key,
        token_burst: 100,
        par_burst: 50,
    })
    .unwrap_or_else(|error| {
        panic!(
            "services_dpop two-replica PostgreSQL suite failed: {error}\n\
             replica A stdout:\n{}\nreplica A stderr:\n{}\n\
             replica B stdout:\n{}\nreplica B stderr:\n{}",
            replica_a.stdout_log(),
            replica_a.stderr_log(),
            replica_b.stdout_log(),
            replica_b.stderr_log()
        )
    });
    assert!(
        assertions > 0,
        "services_dpop two-replica suite must execute assertions"
    );

    if is_release_e2e_binary() {
        assert_rss_under_budget(replica_a.pid(), "Replica A");
        assert_rss_under_budget(replica_b.pid(), "Replica B");
    }
}
