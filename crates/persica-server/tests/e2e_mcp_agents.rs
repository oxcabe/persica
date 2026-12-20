//! End-to-end AI agent and Model Context Protocol (MCP) authorization tests
//! against live `persica` processes over TLS 1.3 and HTTP/2 (`h2`).
//!
//! Covers disabled-by-default Client ID Metadata Documents (CIMD), private-IP
//! SSRF loopback blocking, RFC 9728 Protected Resource Metadata, interactive
//! MCP with CIMD, PAR, PKCE S256, RFC 8707 `resource`, RFC 9396 Rich
//! Authorization Requests (RAR), two-leg ID-JAG federation across Enterprise
//! IdP and Resource AS processes, RFC 9470 step-up authentication, and
//! idempotent declarative `persica reconcile`.

#![forbid(unsafe_code)]

mod support;

use std::env;
use std::fs;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;

use persica_server::reconcile::ReconcileSummary;
use persica_testkit::suites::mcp_agents::{self, McpVerifyConfig};
use persica_testkit::wire;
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

/// Renders a minimal server configuration with CIMD omitted (disabled by
/// default).
fn render_disabled_cimd_config(public_port: u16) -> String {
    let root = workspace_root();
    format!(
        r#"[server]
listen = "127.0.0.1:{public_port}"
issuer = "https://127.0.0.1:{public_port}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 3600
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{keys_dir}"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{tls_cert}"
key = "{tls_key}"
accept_fixture_key = true
"#,
        keys_dir = root.join("fixtures/keys").display(),
        tls_cert = root.join("fixtures/tls/dev-certificate.pem").display(),
        tls_key = root.join("fixtures/tls/dev-key.pem").display(),
    )
}

/// Renders a server configuration with CIMD enabled in allowlist mode and
/// `allow_loopback_for_tests = false` to verify private-IP SSRF blocking.
fn render_ssrf_cimd_config(public_port: u16, mcp_resource: &str) -> String {
    let root = workspace_root();
    format!(
        r#"[server]
listen = "127.0.0.1:{public_port}"
issuer = "https://127.0.0.1:{public_port}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 3600
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[cimd]
enabled = true
mode = "allowlist"
allowed_hosts = ["127.0.0.1"]
allowed_audiences = ["{mcp_resource}"]
allowed_scopes = ["mcp:read"]
ca_bundle = "{tls_cert}"
allow_loopback_for_tests = false

[keys]
directory = "{keys_dir}"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{tls_cert}"
key = "{tls_key}"
accept_fixture_key = true
"#,
        keys_dir = root.join("fixtures/keys").display(),
        tls_cert = root.join("fixtures/tls/dev-certificate.pem").display(),
        tls_key = root.join("fixtures/tls/dev-key.pem").display(),
    )
}

/// Renders the Enterprise IdP role configuration for two-leg ID-JAG checks.
fn render_idp_config(
    idp_port: u16,
    idp_admin_port: u16,
    resource_as_url: &str,
    mcp_resource: &str,
) -> String {
    let root = workspace_root();
    format!(
        r#"[server]
listen = "127.0.0.1:{idp_port}"
issuer = "https://127.0.0.1:{idp_port}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 3600
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300
parked_request_lifetime_seconds = 300
session_lifetime_seconds = 86400

[rate_limit]
public_requests_per_minute = 2000
admin_requests_per_minute = 2000

[keys]
directory = "{keys_dir}"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{tls_cert}"
key = "{tls_key}"
accept_fixture_key = true

[admin]
listen = "127.0.0.1:{idp_admin_port}"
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

[[clients]]
identifier = "id-jag-idp-agent"
client_type = "web"
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
redirect_uris = ["https://127.0.0.1:5174/callback"]
scopes = ["openid", "mcp:read"]
audience = ["{mcp_resource}"]
authorization_details_types = ["mcp_tool"]
grant_types = [
    "authorization_code",
    "client_credentials",
    "urn:ietf:params:oauth:grant-type:token-exchange",
]

[clients.delegation_policy]
allow_local_subject_tokens = true
max_actor_depth = 2

[[clients.delegation_policy.id_jag_targets]]
target_issuer = "{resource_as_url}"
allowed_resources = ["{mcp_resource}"]
target_client_id = "id-jag-rs-agent"
allowed_scopes = ["mcp:read"]
max_lifetime_seconds = 120

[[clients.delegation_policy.id_jag_targets]]
target_issuer = "https://other-resource-as.example.test"
allowed_resources = ["{mcp_resource}"]
target_client_id = "id-jag-rs-agent"
allowed_scopes = ["mcp:read"]
max_lifetime_seconds = 120
"#,
        keys_dir = root.join("fixtures/keys").display(),
        tls_cert = root.join("fixtures/tls/dev-certificate.pem").display(),
        tls_key = root.join("fixtures/tls/dev-key.pem").display(),
        admin_verifier = root
            .join("fixtures/credentials/admin-token.sha256")
            .display(),
        demo_verifier = root.join("fixtures/credentials/demo.phc").display(),
        conf_verifier = root
            .join("fixtures/credentials/sample-confidential.sha256")
            .display(),
    )
}

/// Renders the primary Resource Authorization Server configuration for either
/// in-memory or PostgreSQL storage.
fn render_resource_as_config(
    public_port: u16,
    admin_port: u16,
    idp_url: &str,
    mcp_resource: &str,
    pg_url_file: Option<&Path>,
) -> String {
    let root = workspace_root();
    let public_url = format!("https://127.0.0.1:{public_port}");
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

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300
parked_request_lifetime_seconds = 300
session_lifetime_seconds = 86400
par_request_lifetime_seconds = 60

[cimd]
enabled = true
mode = "allowlist"
allowed_hosts = ["127.0.0.1"]
allowed_audiences = ["{mcp_resource}"]
allowed_scopes = ["openid", "mcp:read", "mcp:delete"]
authorization_details_types = ["mcp_tool"]
require_par = false
dpop_bound_access_tokens = true
allow_public = true
allow_private_key_jwt = true
ca_bundle = "{tls_cert}"
allow_loopback_for_tests = true

[federation]
jwks_ca_bundle = "{tls_cert}"
allow_private_jwks_for_tests = true
jwks_refresh_cooldown_seconds = 1

[dpop]
require_nonce = true
nonce_lifetime_seconds = 120
nonce_secret = "{dpop_nonce_key}"
accept_fixture_nonce_secret = true

[rate_limit]
public_requests_per_minute = 2000
admin_requests_per_minute = 2000
{store_block}
[keys]
directory = "{keys_dir}"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{tls_cert}"
key = "{tls_key}"
accept_fixture_key = true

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
id = "enterprise-idp"
issuer_url = "{idp_url}"
jwks_uri = "{idp_url}/oauth2/jwks"
allowed_algorithms = ["ES256"]
accepted_audiences = ["{public_url}"]
allowed_grants = ["id_jag"]
allowed_scopes = ["mcp:read"]
subject_rules = [{{ kind = "any" }}]
replay_policy = "require_unique_jti"
max_token_age_seconds = 300
enabled = true

[[clients]]
identifier = "id-jag-rs-agent"
client_type = "web"
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
scopes = ["mcp:read"]
audience = ["{mcp_resource}"]
authorization_details_types = ["mcp_tool"]
grant_types = [
    "urn:ietf:params:oauth:grant-type:jwt-bearer",
    "urn:ietf:params:oauth:grant-type:token-exchange",
]

[clients.delegation_policy]
allow_local_subject_tokens = false
allowed_subject_issuers = ["enterprise-idp"]
max_actor_depth = 2

[[clients]]
identifier = "other-rs-agent"
client_type = "web"
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
scopes = ["mcp:read"]
audience = ["{mcp_resource}"]
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]

[[clients]]
identifier = "rar-refresh-agent"
client_type = "web"
secret_verifier = "{conf_verifier}"
accept_fixture_secret = true
redirect_uris = ["https://127.0.0.1:5174/callback"]
scopes = ["openid", "mcp:read", "mcp:delete"]
audience = ["{mcp_resource}"]
introspect_audiences = ["{mcp_resource}"]
authorization_details_types = ["mcp_tool"]
issue_refresh_tokens = true
grant_types = ["authorization_code", "refresh_token"]
"#,
        keys_dir = root.join("fixtures/keys").display(),
        tls_cert = root.join("fixtures/tls/dev-certificate.pem").display(),
        tls_key = root.join("fixtures/tls/dev-key.pem").display(),
        dpop_nonce_key = root.join("fixtures/credentials/dpop-nonce.key").display(),
        admin_verifier = root
            .join("fixtures/credentials/admin-token.sha256")
            .display(),
        demo_verifier = root.join("fixtures/credentials/demo.phc").display(),
        conf_verifier = root
            .join("fixtures/credentials/sample-confidential.sha256")
            .display(),
    )
}

/// Runs `persica reconcile` and parses its structured JSON summary.
fn run_reconcile(
    state_file: &Path,
    admin_url: &str,
    admin_token_file: &Path,
    ca_bundle: &Path,
) -> ReconcileSummary {
    let output = Command::new(persica_binary())
        .args(["reconcile", "--file"])
        .arg(state_file)
        .args(["--admin-url", admin_url, "--admin-token-file"])
        .arg(admin_token_file)
        .arg("--ca-bundle")
        .arg(ca_bundle)
        .current_dir(workspace_root())
        .output()
        .expect("run persica reconcile");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "persica reconcile failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    serde_json::from_str(&stdout).unwrap_or_else(|error| {
        panic!("parse persica reconcile JSON summary: {error}\nstdout:\n{stdout}")
    })
}

/// Verifies idempotent declarative `persica reconcile` for RAR and ID-JAG
/// clients and trusted issuers.
#[allow(clippy::too_many_arguments)]
fn verify_reconcile_idempotent(
    dir: &TempDir,
    idp_url: &str,
    public_url: &str,
    admin_url: &str,
    mcp_resource: &str,
    admin_token_file: &Path,
    reconcile_secret_file: &Path,
    tls_cert: &Path,
) {
    let jwks_resp = wire::get(&format!("{idp_url}/oauth2/jwks"), Some(tls_cert))
        .expect("fetch Enterprise IdP JWKS");
    assert_eq!(jwks_resp.status(), 200);
    let jwks_text = String::from_utf8(jwks_resp.body().to_vec()).expect("JWKS is UTF-8 JSON");
    let jwks_file = dir.write("reconcile-jwks.json", &jwks_text, 0o600);

    let state_text = format!(
        r#"[[trusted_issuers]]
id = "reconciled-id-jag-idp"
issuer_url = "https://reconciled-idp.example.test"
static_jwks_file = "{jwks_file}"
allowed_algorithms = ["ES256"]
accepted_audiences = ["{public_url}"]
allowed_grants = ["id_jag"]
allowed_scopes = ["mcp:read"]
subject_rules = [{{ kind = "any" }}]
replay_policy = "require_unique_jti"
max_token_age_seconds = 300
enabled = true

[[clients]]
identifier = "reconciled-mcp-agent"
client_type = "web"
secret_verifier_file = "{reconcile_secret_file}"
redirect_uris = ["https://127.0.0.1:5174/callback"]
scopes = ["mcp:read"]
audience = ["{mcp_resource}"]
authorization_details_types = ["mcp_tool"]
grant_types = ["authorization_code", "urn:ietf:params:oauth:grant-type:token-exchange"]

[clients.delegation_policy]
allow_local_subject_tokens = true
max_actor_depth = 2

[[clients.delegation_policy.id_jag_targets]]
target_issuer = "https://downstream-as.example.test"
allowed_resources = ["{mcp_resource}"]
target_client_id = "downstream-mcp-client"
allowed_scopes = ["mcp:read"]
max_lifetime_seconds = 120
"#,
        jwks_file = jwks_file.display(),
        reconcile_secret_file = reconcile_secret_file.display(),
    );
    let state_path = dir.write("reconcile.toml", &state_text, 0o600);

    let first = run_reconcile(&state_path, admin_url, admin_token_file, tls_cert);
    assert_eq!(first.trusted_issuers_created, 1, "{first:?}");
    assert_eq!(first.clients_created, 1, "{first:?}");

    let second = run_reconcile(&state_path, admin_url, admin_token_file, tls_cert);
    assert_eq!(second.trusted_issuers_created, 0, "{second:?}");
    assert_eq!(second.trusted_issuers_updated, 1, "{second:?}");
    assert_eq!(second.clients_created, 0, "{second:?}");
    assert_eq!(second.clients_updated, 1, "{second:?}");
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

/// Runs the two-server Enterprise IdP + Resource AS MCP/agent verification
/// suite and declarative reconciliation against memory or PostgreSQL storage.
fn run_mcp_agents_mode(label: &str, pg_url: Option<&str>) {
    let root = workspace_root();
    let tls_cert = root.join("fixtures/tls/dev-certificate.pem");
    let tls_key = root.join("fixtures/tls/dev-key.pem");
    let demo_verifier = root.join("fixtures/credentials/demo.phc");
    let conf_verifier = root.join("fixtures/credentials/sample-confidential.sha256");

    let dir = TempDir::new(label);
    let secrets_dir = dir.directory("secrets");
    set_mode(&secrets_dir, 0o700);

    let admin_token_file = secrets_dir.join("admin-client.token");
    fs::write(&admin_token_file, format!("{ADMIN_TOKEN}\n")).expect("write admin token file");
    set_mode(&admin_token_file, 0o400);

    let reconcile_secret_file = secrets_dir.join("reconcile-client.sha256");
    fs::copy(&conf_verifier, &reconcile_secret_file).expect("copy confidential verifier");
    set_mode(&reconcile_secret_file, 0o400);

    let ports = probe_ports(6);
    let (public_port, admin_port, idp_port, idp_admin_port, cimd_port, mcp_rs_port) =
        (ports[0], ports[1], ports[2], ports[3], ports[4], ports[5]);
    let public_url = format!("https://127.0.0.1:{public_port}");
    let admin_url = format!("https://127.0.0.1:{admin_port}");
    let idp_url = format!("https://127.0.0.1:{idp_port}");
    let mcp_resource = format!("https://127.0.0.1:{mcp_rs_port}");

    // Start Enterprise IdP role persica.
    let idp_cfg_text = render_idp_config(idp_port, idp_admin_port, &public_url, &mcp_resource);
    let idp_cfg_path = dir.write("idp.toml", &idp_cfg_text, 0o600);
    let idp_server = TestServer::builder()
        .binary(persica_binary())
        .config(&idp_cfg_path)
        .spawn();
    assert_eq!(idp_server.info().store, "memory");

    // Prepare optional PostgreSQL url_file and migrate when running PG mode.
    let pg_url_file = pg_url.map(|url| {
        let path = secrets_dir.join("database.url");
        fs::write(&path, format!("{url}\n")).expect("write database url_file");
        set_mode(&path, 0o600);
        path
    });

    let rs_cfg_text = render_resource_as_config(
        public_port,
        admin_port,
        &idp_url,
        &mcp_resource,
        pg_url_file.as_deref(),
    );
    let rs_cfg_path = dir.write("resource-as.toml", &rs_cfg_text, 0o600);

    if pg_url_file.is_some() {
        let migrate_output = Command::new(persica_binary())
            .args(["migrate", "--config"])
            .arg(&rs_cfg_path)
            .current_dir(&root)
            .output()
            .expect("run persica migrate");
        let stdout = String::from_utf8_lossy(&migrate_output.stdout);
        let stderr = String::from_utf8_lossy(&migrate_output.stderr);
        assert!(
            migrate_output.status.success(),
            "persica migrate failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(
            stdout.contains("\"schema_version\":13") || stderr.contains("\"schema_version\":13"),
            "migrate must report schema_version=13:\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }

    let resource_as = TestServer::builder()
        .binary(persica_binary())
        .config(&rs_cfg_path)
        .spawn();
    let expected_store = if pg_url_file.is_some() {
        "postgres"
    } else {
        "memory"
    };
    assert_eq!(resource_as.info().store, expected_store);

    wire::assert_http1_refused(&public_url, &tls_cert)
        .expect("Resource AS public listener must refuse an http/1.1 ALPN offer");
    wire::assert_http1_refused(&admin_url, &tls_cert)
        .expect("Resource AS administrative listener must refuse an http/1.1 ALPN offer");

    let assertions = mcp_agents::verify(&McpVerifyConfig {
        public_url: public_url.clone(),
        admin_url: admin_url.clone(),
        idp_url: idp_url.clone(),
        ca_cert: tls_cert.clone(),
        cert_path: tls_cert.clone(),
        key_path: tls_key,
        admin_token: ADMIN_TOKEN.to_owned(),
        demo_verifier_path: demo_verifier,
        conf_verifier_path: conf_verifier,
        cimd_listen: SocketAddr::from(([127, 0, 0, 1], cimd_port)),
        mcp_rs_listen: SocketAddr::from(([127, 0, 0, 1], mcp_rs_port)),
    })
    .unwrap_or_else(|error| {
        panic!(
            "mcp_agents suite ({expected_store}) failed: {error}\n\
             Resource AS stdout:\n{}\nResource AS stderr:\n{}\n\
             Enterprise IdP stdout:\n{}\nEnterprise IdP stderr:\n{}",
            resource_as.stdout_log(),
            resource_as.stderr_log(),
            idp_server.stdout_log(),
            idp_server.stderr_log()
        )
    });
    assert!(
        assertions > 0,
        "mcp_agents suite ({expected_store}) must execute assertions"
    );

    verify_reconcile_idempotent(
        &dir,
        &idp_url,
        &public_url,
        &admin_url,
        &mcp_resource,
        &admin_token_file,
        &reconcile_secret_file,
        &tls_cert,
    );
}

#[test]
fn mcp_agents_cimd_disabled_ssrf_id_jag_stepup_rar_memory() {
    let root = workspace_root();
    let tls_cert = root.join("fixtures/tls/dev-certificate.pem");
    let tls_key = root.join("fixtures/tls/dev-key.pem");

    // Pre-check A: CIMD disabled by default fails closed.
    {
        let server = TestServer::builder()
            .binary(persica_binary())
            .spawn_with_ephemeral_ports("e2e-mcp-disabled", 1, |_dir, ports| {
                render_disabled_cimd_config(ports[0])
            });
        assert_eq!(server.info().store, "memory");
        let assertions = mcp_agents::verify_disabled(&server.public_url(), &tls_cert)
            .unwrap_or_else(|error| panic!("CIMD disabled check failed: {error}"));
        assert!(
            assertions > 0,
            "CIMD disabled check must execute assertions"
        );
    }

    // Pre-check B: Private-IP SSRF blocks loopback CIMD fetch before connecting.
    {
        let ports = probe_ports(2);
        let cimd_addr = SocketAddr::from(([127, 0, 0, 1], ports[0]));
        let mcp_resource = format!("https://127.0.0.1:{}", ports[1]);
        let server = TestServer::builder()
            .binary(persica_binary())
            .spawn_with_ephemeral_ports("e2e-mcp-ssrf", 1, |_dir, server_ports| {
                render_ssrf_cimd_config(server_ports[0], &mcp_resource)
            });
        assert_eq!(server.info().store, "memory");
        let assertions = mcp_agents::verify_ssrf(
            &server.public_url(),
            &tls_cert,
            cimd_addr,
            &tls_cert,
            &tls_key,
        )
        .unwrap_or_else(|error| panic!("CIMD SSRF check failed: {error}"));
        assert!(assertions > 0, "CIMD SSRF check must execute assertions");
    }

    // Mode 1: Full in-memory MCP, CIMD, ID-JAG, step-up, RAR, and reconcile suite.
    run_mcp_agents_mode("e2e-mcp-memory", None);
}

#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn mcp_agents_id_jag_stepup_rar_postgres() {
    let db = DatabaseResetGuard::acquire();
    run_mcp_agents_mode("e2e-mcp-postgres", Some(db.url()));
}
