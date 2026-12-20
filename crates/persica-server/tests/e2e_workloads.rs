//! End-to-end cloud workload federation, mutual TLS (RFC 8705), resource
//! indicator narrowing (RFC 8707), delegation-only token exchange (RFC 8693),
//! JWT bearer grants (RFC 7523), non-human identity governance, and declarative
//! `persica reconcile` tests against live `persica` processes.

#![forbid(unsafe_code)]

mod support;

use std::env;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use http::Method;
use http::header::{AUTHORIZATION, HeaderValue};
use persica_server::reconcile::ReconcileSummary;
use persica_testkit::suites::workloads::{self, WorkloadsVerifyConfig};
use persica_testkit::wire::{self, Request};
use support::{TempDir, TestServer, workspace_root};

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

/// Sets Unix permissions on `path` when running on Unix platforms.
fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("set mode {mode:#o} on {}: {error}", path.display()));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

/// Renders the workloads federation, mTLS, and NHI server configuration.
#[allow(clippy::too_many_arguments)]
fn render_workloads_config(
    public_port: u16,
    mtls_port: u16,
    admin_port: u16,
    mock_jwks_port: u16,
    fixtures_dir: &Path,
    self_signed_thumbprint: &str,
    rsa_static_jwks: &str,
    pg_url_file: Option<&Path>,
) -> String {
    let root = workspace_root();
    let public_url = format!("https://127.0.0.1:{public_port}");
    let mtls_url = format!("https://127.0.0.1:{mtls_port}");
    let mock_jwks_addr = format!("127.0.0.1:{mock_jwks_port}");
    let store_block = pg_url_file.map_or_else(String::new, |url_file| {
        format!(
            r#"
[store]
url_file = "{url_file}"
max_connections = 16
acquire_timeout_seconds = 5
idle_timeout_seconds = 300
statement_timeout_seconds = 5
"#,
            url_file = url_file.display()
        )
    });

    format!(
        r#"[server]
listen = "127.0.0.1:{public_port}"
issuer = "{public_url}"

[mtls]
listen = "127.0.0.1:{mtls_port}"
public_url = "{mtls_url}"
max_connections = 64
client_ca_certs = ["{pki_ca}"]
allow_self_signed = true

[mtls.spiffe_trust_bundles]
"prod.example" = "{spiffe_prod_ca}"
"staging.example" = "{spiffe_staging_ca}"

[federation]
jwks_ca_bundle = "{jwks_ca}"
allow_private_jwks_for_tests = true
jwks_refresh_cooldown_seconds = 1

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300
parked_request_lifetime_seconds = 300
session_lifetime_seconds = 86400
par_request_lifetime_seconds = 60

[rate_limit]
public_requests_per_minute = 2000
admin_requests_per_minute = 2000
{store_block}
[keys]
directory = "{keys_dir}"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{server_leaf_cert}"
key = "{server_leaf_key}"

[dpop]
nonce_secret = "{dpop_nonce_key}"
accept_fixture_nonce_secret = true

[admin]
listen = "127.0.0.1:{admin_port}"
token_verifier = "{admin_verifier}"
accept_fixture_token = true

[principals]
accept_fixture_credential = true

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "{demo_verifier}"
display_name = "Demo User"
email = "demo@example.test"
email_verified = true

[[trusted_issuers]]
id = "k8s-static"
issuer_url = "https://k8s-static.external.example"
static_jwks = '{rsa_static_jwks}'
allowed_algorithms = ["RS256", "PS256"]
accepted_audiences = []
allowed_grants = ["jwt_bearer", "token_exchange"]
allowed_scopes = ["orders:read"]
subject_rules = [{{ kind = "prefix", value = "system:serviceaccount:prod:" }}]
replay_policy = "require_unique_jti"
max_token_age_seconds = 600
enabled = true

[[trusted_issuers]]
id = "live-oidc-idp"
issuer_url = "https://{mock_jwks_addr}"
jwks_uri = "https://{mock_jwks_addr}/openid/v1/jwks"
allowed_algorithms = ["ES256", "Ed25519"]
accepted_audiences = []
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["orders:read"]
subject_rules = [{{ kind = "exact", value = "system:serviceaccount:prod:live-worker" }}]
replay_policy = "enforce_if_jti_present"
max_token_age_seconds = 600
enabled = true

[[trusted_issuers]]
id = "redirect-idp"
issuer_url = "https://redirect.external.example"
jwks_uri = "https://{mock_jwks_addr}/redirect-jwks"
allowed_algorithms = ["Ed25519"]
accepted_audiences = []
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["orders:read"]
subject_rules = [{{ kind = "any" }}]
replay_policy = "enforce_if_jti_present"
max_token_age_seconds = 600
enabled = true

[[clients]]
identifier = "resource-service"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["orders:read", "orders:write"]
audience = ["https://orders.example.test", "https://billing.example.test"]
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
introspect_audiences = ["https://orders.example.test", "https://billing.example.test"]

[[clients]]
identifier = "resource-interactive"
client_type = "web"
grant_types = ["authorization_code", "refresh_token"]
redirect_uris = ["https://127.0.0.1:5174/callback"]
post_logout_redirect_uris = ["https://127.0.0.1:5174/signed-out"]
scopes = ["openid", "profile", "email", "orders:read", "orders:write"]
audience = ["https://orders.example.test", "https://billing.example.test"]
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
require_pushed_authorization_requests = true

[[clients]]
identifier = "resource-direct"
client_type = "web"
grant_types = ["authorization_code", "refresh_token"]
redirect_uris = ["https://127.0.0.1:5174/callback"]
post_logout_redirect_uris = ["https://127.0.0.1:5174/signed-out"]
scopes = ["openid", "profile", "email", "orders:read", "orders:write"]
audience = ["https://orders.example.test", "https://billing.example.test"]
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true

[[clients]]
identifier = "mtls-pki-worker"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["orders:read"]
audience = ["https://orders.example.test"]
tls_client_auth_san_dns = "pki-workload.example.test"
tls_client_certificate_bound_access_tokens = true

[[clients]]
identifier = "mtls-spiffe-worker"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["orders:read"]
audience = ["https://orders.example.test"]
tls_client_auth_san_uri = "spiffe://prod.example/ns/payments/sa/checkout"
tls_client_certificate_bound_access_tokens = true

[[clients]]
identifier = "mtls-selfsigned-worker"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["orders:read"]
audience = ["https://orders.example.test"]
mtls_cert_thumbprints = ["{self_signed_thumbprint}"]
tls_client_certificate_bound_access_tokens = true

[[clients]]
identifier = "mtls-oidc-client"
client_type = "web"
grant_types = ["authorization_code"]
redirect_uris = ["https://127.0.0.1:5174/callback"]
scopes = ["openid", "profile", "email"]
audience = ["https://orders.example.test"]
tls_client_auth_san_dns = "pki-workload.example.test"
tls_client_certificate_bound_access_tokens = true

[[clients]]
identifier = "jwt-bearer-conf"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
scopes = ["orders:read"]
audience = ["https://orders.example.test", "https://billing.example.test"]
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true

[[clients]]
identifier = "jwt-bearer-secretless"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
scopes = ["orders:read"]
audience = ["https://orders.example.test", "https://billing.example.test"]
federated_issuer_id = "k8s-static"
federated_subject_match = {{ kind = "exact", value = "system:serviceaccount:prod:rsa-worker" }}

[[clients]]
identifier = "jwt-bearer-live"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
scopes = ["orders:read"]
audience = ["https://orders.example.test"]
federated_issuer_id = "live-oidc-idp"
federated_subject_match = {{ kind = "exact", value = "system:serviceaccount:prod:live-worker" }}

[[clients]]
identifier = "delegate-hop1"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:token-exchange"]
scopes = ["orders:read", "orders:write"]
audience = ["https://orders.example.test", "https://billing.example.test"]
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
delegation_policy = {{ allow_local_subject_tokens = true, max_actor_depth = 2, max_token_lifetime_seconds = 60, allowed_target_audiences = ["https://orders.example.test"] }}

[[clients]]
identifier = "delegate-hop2"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:token-exchange"]
scopes = ["orders:read", "orders:write"]
audience = ["https://orders.example.test"]
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
delegation_policy = {{ allow_local_subject_tokens = true, max_actor_depth = 2, max_token_lifetime_seconds = 60, allowed_target_audiences = ["https://orders.example.test"] }}

[[clients]]
identifier = "suspendable-worker"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["orders:read"]
audience = ["https://orders.example.test"]
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true

[[clients]]
identifier = "expired-ephemeral-worker"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["orders:read"]
audience = ["https://orders.example.test"]
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
expires_at_ms = 1577836800000

[[clients]]
identifier = "expired-jwk-worker"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["orders:read"]
audience = ["https://orders.example.test"]
jwks_file = "{expired_jwk_file}"

[[clients]]
identifier = "quota-worker"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["orders:read"]
audience = ["https://orders.example.test"]
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
tokens_per_minute = 2
"#,
        pki_ca = fixtures_dir.join("pki-ca.pem").display(),
        spiffe_prod_ca = fixtures_dir.join("spiffe-prod-ca.pem").display(),
        spiffe_staging_ca = fixtures_dir.join("spiffe-staging-ca.pem").display(),
        jwks_ca = fixtures_dir.join("jwks-server-ca.pem").display(),
        keys_dir = root.join("fixtures/keys").display(),
        server_leaf_cert = fixtures_dir.join("server-leaf.pem").display(),
        server_leaf_key = fixtures_dir.join("server-leaf.key").display(),
        dpop_nonce_key = root.join("fixtures/credentials/dpop-nonce.key").display(),
        admin_verifier = root
            .join("fixtures/credentials/admin-token.sha256")
            .display(),
        demo_verifier = root.join("fixtures/credentials/demo.phc").display(),
        conf_verifier = root
            .join("fixtures/credentials/sample-confidential.sha256")
            .display(),
        expired_jwk_file = fixtures_dir.join("expired-jwk-client-jwks.json").display(),
    )
}

/// Invokes `persica reconcile` and parses its structured JSON summary.
fn run_reconcile(
    state_file: &Path,
    admin_url: &str,
    admin_token_file: &Path,
    ca_bundle: &Path,
    prune: bool,
) -> ReconcileSummary {
    let mut cmd = Command::new(persica_binary());
    cmd.args(["reconcile", "--file"])
        .arg(state_file)
        .args(["--admin-url", admin_url, "--admin-token-file"])
        .arg(admin_token_file)
        .arg("--ca-bundle")
        .arg(ca_bundle)
        .current_dir(workspace_root());
    if prune {
        cmd.arg("--prune");
    }
    let output = cmd.output().expect("run persica reconcile");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "persica reconcile (prune={prune}) failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout).unwrap_or_else(|error| {
        panic!("parse persica reconcile JSON summary: {error}\nstdout:\n{stdout}")
    })
}

/// Verifies declarative `persica reconcile` create, idempotent update, and
/// `--prune` deletion against a live administrative endpoint.
fn verify_reconcile_create_update_prune(
    dir: &TempDir,
    admin_url: &str,
    admin_token_file: &Path,
    server_ca: &Path,
    rsa_static_jwks: &str,
) {
    let create_state = format!(
        r#"[[trusted_issuers]]
id = "reconciled-ci-idp"
issuer_url = "https://ci.reconcile.example"
static_jwks = '{rsa_static_jwks}'
allowed_algorithms = ["RS256", "PS256"]
accepted_audiences = []
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["orders:read"]
subject_rules = [{{ kind = "prefix", value = "repo:acme/" }}]
replay_policy = "require_unique_jti"
max_token_age_seconds = 300
enabled = true
"#
    );
    let state_1_path = dir.write("reconcile-create.toml", &create_state, 0o600);

    let first = run_reconcile(&state_1_path, admin_url, admin_token_file, server_ca, false);
    assert_eq!(first.trusted_issuers_created, 1, "{first:?}");
    assert_eq!(first.trusted_issuers_updated, 0, "{first:?}");
    assert_eq!(first.trusted_issuers_deleted, 0, "{first:?}");

    let second = run_reconcile(&state_1_path, admin_url, admin_token_file, server_ca, false);
    assert_eq!(second.trusted_issuers_created, 0, "{second:?}");
    assert_eq!(second.trusted_issuers_updated, 1, "{second:?}");
    assert_eq!(second.trusted_issuers_deleted, 0, "{second:?}");

    let prune_state = format!(
        r#"[[trusted_issuers]]
id = "reconciled-ci-idp-next"
issuer_url = "https://ci-next.reconcile.example"
static_jwks = '{rsa_static_jwks}'
allowed_algorithms = ["RS256", "PS256"]
accepted_audiences = []
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["orders:read"]
subject_rules = [{{ kind = "prefix", value = "repo:acme/" }}]
replay_policy = "require_unique_jti"
max_token_age_seconds = 300
enabled = true
"#
    );
    let state_2_path = dir.write("reconcile-prune.toml", &prune_state, 0o600);

    let pruned = run_reconcile(&state_2_path, admin_url, admin_token_file, server_ca, true);
    assert_eq!(pruned.trusted_issuers_created, 1, "{pruned:?}");
    assert!(
        pruned.trusted_issuers_deleted >= 1,
        "prune must delete unlisted trusted issuers: {pruned:?}"
    );

    let check_req = Request::new(Method::GET).with_header(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {ADMIN_TOKEN}")).expect("valid auth header"),
    );
    let deleted_resp = wire::send(
        &format!("{admin_url}/admin/v1/trusted-issuers/reconciled-ci-idp"),
        Some(server_ca),
        &check_req,
    )
    .expect("query pruned trusted issuer");
    assert_eq!(
        deleted_resp.status(),
        404,
        "pruned trusted issuer must return 404"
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

/// Executes the complete workloads verification suite and declarative
/// reconciliation against either in-memory or PostgreSQL storage.
fn run_workloads_mode(label: &str, pg_url: Option<&str>) {
    let dir = TempDir::new(label);
    let fixtures_dir = dir.directory("fixtures");
    let secrets_dir = dir.directory("secrets");
    set_mode(&fixtures_dir, 0o700);
    set_mode(&secrets_dir, 0o700);

    let admin_token_file = secrets_dir.join("admin-client.token");
    fs::write(&admin_token_file, format!("{ADMIN_TOKEN}\n")).expect("write admin token file");
    set_mode(&admin_token_file, 0o400);

    let ports = probe_ports(4);
    let (public_port, mtls_port, admin_port, mock_jwks_port) =
        (ports[0], ports[1], ports[2], ports[3]);
    let public_url = format!("https://127.0.0.1:{public_port}");
    let mtls_url = format!("https://127.0.0.1:{mtls_port}");
    let admin_url = format!("https://127.0.0.1:{admin_port}");

    let fixtures = workloads::mint_fixtures(&fixtures_dir)
        .unwrap_or_else(|error| panic!("mint workloads fixtures failed: {error}"));
    let server_ca = fixtures_dir.join("server-ca.pem");
    let now_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after UNIX_EPOCH")
        .as_secs();
    let rsa = workloads::mint_rsa2048_assertions(
        "https://k8s-static.external.example",
        &public_url,
        "system:serviceaccount:prod:rsa-worker",
        now_epoch,
    )
    .unwrap_or_else(|error| panic!("mint RSA-2048 assertions failed: {error}"));

    let pg_url_file = pg_url.map(|url| {
        let path = secrets_dir.join("database.url");
        fs::write(&path, format!("{url}\n")).expect("write database url_file");
        set_mode(&path, 0o600);
        path
    });

    let cfg_text = render_workloads_config(
        public_port,
        mtls_port,
        admin_port,
        mock_jwks_port,
        &fixtures_dir,
        &fixtures.self_signed_thumbprint,
        &rsa.static_jwks_json,
        pg_url_file.as_deref(),
    );
    let cfg_path = dir.write("workloads.toml", &cfg_text, 0o600);

    if pg_url_file.is_some() {
        let migrate_output = Command::new(persica_binary())
            .args(["migrate", "--config"])
            .arg(&cfg_path)
            .current_dir(workspace_root())
            .output()
            .expect("run persica migrate");
        let stdout = String::from_utf8_lossy(&migrate_output.stdout);
        let stderr = String::from_utf8_lossy(&migrate_output.stderr);
        assert!(
            migrate_output.status.success(),
            "persica migrate failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("\"schema_version\":12") || stderr.contains("\"schema_version\":12"),
            "migrate must report schema_version=12:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    let server = TestServer::builder()
        .binary(persica_binary())
        .config(&cfg_path)
        .spawn();
    let expected_store = if pg_url_file.is_some() {
        "postgres"
    } else {
        "memory"
    };
    assert_eq!(server.info().store, expected_store);

    wire::assert_http1_refused(&public_url, &server_ca)
        .expect("public listener must refuse an http/1.1 ALPN offer");
    wire::assert_http1_refused(&admin_url, &server_ca)
        .expect("administrative listener must refuse an http/1.1 ALPN offer");

    let assertions = workloads::verify(&WorkloadsVerifyConfig {
        public_url: public_url.clone(),
        mtls_url,
        admin_url: admin_url.clone(),
        issuer: public_url,
        fixtures_dir,
        admin_token: ADMIN_TOKEN.to_owned(),
        mock_jwks_listen: SocketAddr::from(([127, 0, 0, 1], mock_jwks_port)),
        es256_key_path: workspace_root().join("fixtures/credentials/sample-service-es256.pem"),
        rs256_assertion: rsa.rs256_assertion,
        ps256_assertion: rsa.ps256_assertion,
    })
    .unwrap_or_else(|error| {
        panic!(
            "workloads suite ({expected_store}) failed: {error}\nstdout:\n{}\nstderr:\n{}",
            server.stdout_log(),
            server.stderr_log()
        )
    });
    assert!(
        assertions > 0,
        "workloads suite ({expected_store}) must execute assertions"
    );

    verify_reconcile_create_update_prune(
        &dir,
        &admin_url,
        &admin_token_file,
        &server_ca,
        &rsa.static_jwks_json,
    );
}

#[test]
fn workloads_federation_mtls_token_exchange_nhi_memory() {
    run_workloads_mode("e2e-workloads-memory", None);
}

#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn workloads_federation_mtls_token_exchange_nhi_postgres() {
    let db = DatabaseResetGuard::acquire();
    run_workloads_mode("e2e-workloads-postgres", Some(db.url()));
}
