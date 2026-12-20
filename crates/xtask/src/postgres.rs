//! PostgreSQL persistence, ignored integration test runner, backup/restore,
//! and readiness probe verification (`cargo xtask verify-postgres`).
//!
//! Launches one ephemeral PostgreSQL 18 cluster over a short local Unix socket
//! path, creates isolated databases for each ignored PostgreSQL test binary,
//! runs all six PostgreSQL integration test suites, verifies `pg_dump` /
//! `psql` backup and restore across grants, TOTP factors, recovery codes,
//! pending challenges, PAR requests, and `private_key_jwt` service accounts,
//! and asserts that `/readyz` transitions to HTTP `503` when PostgreSQL stops.
//!
//! # Security Invariant
//!
//! Connects to PostgreSQL over an owner-only Unix socket. Uses separate
//! migration and application logins. Both server runs use the same issuer,
//! signing key and internal CA over TLS 1.3 with ALPN `h2`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo_crypto::{TotpAlgorithm, totp_code_6};
use http::Method;
use http::header::{
    ACCEPT, AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderValue, LOCATION, SET_COOKIE,
};
use persica_testkit::scan::{form, hidden_field, parameter};
use persica_testkit::wire::{self, Request, Response};
use serde_json::{Value, json};

use crate::cargo_meta::workspace_bin;
use crate::process::{
    DEFAULT_STARTUP_TIMEOUT, EphemeralPostgres, PersicaProcess, TempWorkDir, has_tool,
    probe_free_ports, require_tool, run_checked, run_checked_async, run_streaming_async,
};

const PG_TEST_BINARIES: &[&str] = &[
    "postgres_conformance",
    "e2e_persistence_pg",
    "e2e_mfa",
    "e2e_services_dpop",
    "e2e_workloads",
    "e2e_mcp_agents",
];

const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const REDIRECT_URI: &str = "http://127.0.0.1:5173/callback";
const LOGOUT_URI: &str = "http://127.0.0.1:5173/signed-out";
const BOOTSTRAP_SCOPES: &[&str] = &["openid", "profile", "email"];
const FORM_CT: &str = "application/x-www-form-urlencoded";
const JSON_CT: &str = "application/json";

/// Executes all PostgreSQL integration suites, `pg_dump` / `psql` backup and
/// restore verification, and `/readyz` unavailability proof.
///
/// # Errors
///
/// Returns an error string when any required tool is absent, any test binary
/// fails, backup/restore assertions fail, or `/readyz` does not report `503`
/// after stopping PostgreSQL.
pub async fn run(root: &Path) -> Result<(), String> {
    for tool in ["initdb", "pg_ctl", "createdb", "pg_dump", "psql"] {
        require_tool(tool)?;
    }

    let mut build = Command::new("cargo");
    build
        .current_dir(root)
        .args(["build", "-p", "persica-server", "--locked"]);
    run_streaming_async(&mut build, "cargo build -p persica-server").await?;
    let server_bin = workspace_bin(root, "persica", false);

    let mut pg = EphemeralPostgres::start("pg", 128)?;
    println!(
        "ok: started ephemeral PostgreSQL 18 cluster on Unix socket {}",
        pg.socket_dir().display()
    );

    // 1. Run all six ignored PostgreSQL integration test binaries against dedicated DBs.
    let use_nextest = has_tool("cargo-nextest");
    for bin in PG_TEST_BINARIES {
        let db_name = format!("iam_{bin}");
        let db_url = pg.create_db(&db_name)?;
        let mut cmd = Command::new("cargo");
        cmd.current_dir(root)
            .env("PERSICA_TEST_DATABASE_URL", &db_url);
        if use_nextest {
            cmd.args([
                "nextest",
                "run",
                "-p",
                "persica-server",
                "--test",
                bin,
                "--locked",
                "--run-ignored",
                "ignored-only",
            ]);
        } else {
            cmd.args([
                "test",
                "-p",
                "persica-server",
                "--test",
                bin,
                "--locked",
                "--",
                "--ignored",
                "--test-threads=1",
            ]);
        }
        run_streaming_async(&mut cmd, &format!("postgres test binary {bin}")).await?;
        println!("ok: PostgreSQL test binary {bin} passed");
    }

    // 2. End-to-end pg_dump -> psql restore verification across grants, MFA, PAR, and service accounts.
    let socket = pg.socket_dir();
    psql_scalar(
        socket,
        "postgres",
        "CREATE ROLE persica_migrator LOGIN; CREATE ROLE persica_app LOGIN",
    )?;
    create_owned_database(socket, "iam_backup_live")?;
    let migration_url = format!(
        "postgres:///iam_backup_live?host={}&user=persica_migrator",
        socket.display()
    );
    let work = TempWorkDir::new("pg-backup")?;
    let Deployment {
        public_url,
        admin,
        cfg_path,
        key_id,
    } = initialize_deployment(&server_bin, &work).await?;

    // Migrate iam_backup_live and verify idempotency.
    let mut mig1 = Command::new(&server_bin);
    mig1.current_dir(root)
        .env("PERSICA_DATABASE_URL", &migration_url)
        .args(["migrate", "--config"])
        .arg(&cfg_path);
    let mig1_out = run_checked_async(&mut mig1, "persica migrate (initial)").await?;
    if !mig1_out.contains("\"schema_version\":13")
        || !mig1_out.contains("\"newly_applied\":13")
        || !mig1_out.contains("\"total_migrations\":13")
    {
        return Err(format!(
            "verify-postgres: unexpected initial migrate output:\n{mig1_out}"
        ));
    }

    let mut mig2 = Command::new(&server_bin);
    mig2.current_dir(root)
        .env("PERSICA_DATABASE_URL", &migration_url)
        .args(["migrate", "--config"])
        .arg(&cfg_path);
    let mig2_out = run_checked_async(&mut mig2, "persica migrate (idempotent)").await?;
    if !mig2_out.contains("\"newly_applied\":0") || !mig2_out.contains("\"schema_version\":13") {
        return Err(format!(
            "verify-postgres: repeated migrate was not idempotent:\n{mig2_out}"
        ));
    }
    println!("ok: persica migrate initialized schema_version=13 and proved idempotent");

    let mut server = serve_as_application(root, &server_bin, &cfg_path, socket, "iam_backup_live")?;

    // Pin the original CA even if a later startup replaces the exported file.
    let cert_path = work.path().join("original-ca.pem");
    fs::copy(work.path().join("tls/ca-cert.pem"), &cert_path)
        .map_err(|e| format!("Cannot copy the original CA certificate. {e}"))?;
    wire::assert_http1_refused_async(&public_url, &cert_path)
        .await
        .map_err(|err| format!("verify-postgres: HTTP/1.1 refusal failed: {err}"))?;

    let ready = wire::send_async(
        &format!("{public_url}/readyz"),
        Some(&cert_path),
        &Request::get(),
    )
    .await
    .map_err(|err| format!("verify-postgres: /readyz failed: {err}"))?;
    let ready_body = String::from_utf8_lossy(ready.body());
    if ready.status() != 200
        || ready_body != r#"{"status":"ready","checks":{"signing":"ok","store":"ok"}}"#
    {
        return Err(format!(
            "verify-postgres: unexpected /readyz response ({}): {ready_body}",
            ready.status()
        ));
    }
    println!("ok: /readyz reported signing=ok and store=ok against live PostgreSQL");

    // Keep the original scopes in persica.toml. The deployment now has a
    // different registration in PostgreSQL for the same client ID.
    check_read_scope(&public_url, &cert_path, false).await?;
    let mut scopes = BOOTSTRAP_SCOPES.to_vec();
    scopes.push("example:read");
    admin.put_sample_client(&cert_path, &scopes).await?;

    // Mint authorization code `code2` to redeem after backup and restore.
    let code2 = mint_demo_auth_code(&public_url, &cert_path, "backup-2").await?;

    // Register principal `mfa-persist-sub`, enroll TOTP + recovery codes + pending auth_challenge.
    let mfa_recovery_code = enroll_mfa_principal(root, &public_url, &admin, &cert_path).await?;
    println!("ok: enrolled live TOTP factor, recovery codes, and pending auth_challenge");

    // Register private_key_jwt service account and push a live PAR request.
    seed_service_account(&public_url, &admin, &cert_path).await?;
    check_read_scope(&public_url, &cert_path, true).await?;
    println!("ok: registered private_key_jwt service account and pushed live PAR request");

    // Stop server before taking consistent backup.
    server.stop();

    // Dump iam_backup_live and restore cleanly into iam_backup_restored.
    let backup_sql = work.path().join("backup.sql");
    let mut dump_cmd = local_postgres("pg_dump", socket);
    dump_cmd
        .args([
            "-U",
            "persica_migrator",
            "--no-owner",
            "--no-privileges",
            "--file",
        ])
        .arg(&backup_sql)
        .arg("iam_backup_live");
    run_checked_async(&mut dump_cmd, "pg_dump iam_backup_live").await?;

    create_owned_database(socket, "iam_backup_restored")?;
    let mut restore = psql_as_owner(socket, "iam_backup_restored");
    restore
        .args(["--single-transaction", "-f"])
        .arg(&backup_sql);
    run_checked_async(&mut restore, "psql restore iam_backup_restored").await?;
    assert_restored_sql_counts(socket, &public_url)?;
    println!(
        "ok: pg_dump and psql restored all MFA, PAR, service-account, and grant tables cleanly"
    );

    let mut restored_server =
        serve_as_application(root, &server_bin, &cfg_path, socket, "iam_backup_restored")?;

    wait_for_store(&public_url, &cert_path, true).await?;
    verify_restored_code2(&public_url, &cert_path, &code2, &key_id).await?;
    println!("ok: authorization code minted pre-backup exchanged cleanly on restored database");

    verify_restored_mfa_and_service_account(&public_url, &admin, &cert_path, &mfa_recovery_code)
        .await?;
    println!(
        "ok: restored TOTP/recovery-code sign-in emitted acr=urn:carozo:acr:2 and amr=[\"pwd\",\"mfa\"] and service account served cleanly"
    );

    // A restart with the original file keeps the restored client. An explicit
    // administrative update changes the outcome of the same new request.
    check_read_scope(&public_url, &cert_path, true).await?;
    admin
        .put_sample_client(&cert_path, BOOTSTRAP_SCOPES)
        .await?;
    check_read_scope(&public_url, &cert_path, false).await?;
    println!("ok: the restored client allowed example:read until the administrative update");

    // Exercise a live pool across a read-only transition, recovery, and loss.
    verify_writable_failover(socket, &public_url, &cert_path).await?;
    pg.stop_now()?;
    wait_for_store(&public_url, &cert_path, false).await?;
    println!("ok: /readyz reported store=unavailable after PostgreSQL stopped");

    restored_server.stop();
    println!(
        "verify-postgres: ok: all PostgreSQL suites, backup/restore, and readiness checks passed"
    );
    Ok(())
}

/// Keep role creation, grants and backups on the private socket even if the
/// caller has configured a libpq service or a separate host address.
fn local_postgres(tool: &str, socket: &Path) -> Command {
    let mut cmd = Command::new(tool);
    cmd.env_remove("PGSERVICE")
        .env_remove("PGHOSTADDR")
        .arg("-h")
        .arg(socket);
    cmd
}

/// Create an empty target as the cluster administrator and assign its owner.
fn create_owned_database(socket: &Path, name: &str) -> Result<(), String> {
    let mut create = local_postgres("createdb", socket);
    create.args(["-O", "persica_migrator", name]);
    run_checked(&mut create, &format!("createdb {name}"))?;
    Ok(())
}

fn psql_as_owner(socket: &Path, db: &str) -> Command {
    let mut cmd = local_postgres("psql", socket);
    cmd.args([
        "-U",
        "persica_migrator",
        "-d",
        db,
        "-X",
        "-v",
        "ON_ERROR_STOP=1",
    ]);
    cmd
}

/// Apply the grants before either startup. Verify the login on the actual
/// server connections so a default connection as the cluster owner cannot pass.
fn serve_as_application(
    root: &Path,
    binary: &Path,
    config: &Path,
    socket: &Path,
    db: &str,
) -> Result<PersicaProcess, String> {
    grant_runtime_access(root, socket, db)?;
    let url = format!(
        "postgres:///{db}?host={}&user=persica_app",
        socket.display()
    );
    let server = PersicaProcess::spawn(
        binary,
        config,
        root,
        &[("PERSICA_DATABASE_URL", &url)],
        DEFAULT_STARTUP_TIMEOUT,
    )?;
    let login = psql_scalar(
        socket,
        db,
        "SELECT bool_and(usename = 'persica_app') FROM pg_stat_activity \
         WHERE datname = current_database() AND backend_type = 'client backend' \
         AND pid <> pg_backend_pid()",
    )?;
    if server.info().store != "postgres" || login != "t" {
        return Err(format!(
            "Expected Persica to connect to {db} as persica_app."
        ));
    }
    println!("ok: Persica connected to {db} as persica_app after applying runtime grants");
    Ok(server)
}

/// Check the ownership and missing runtime privileges before applying the
/// operator's SQL to both a new schema and a dump without access grants.
fn grant_runtime_access(root: &Path, socket: &Path, db: &str) -> Result<(), String> {
    let owned = psql_scalar(
        socket,
        db,
        "SELECT bool_and(tableowner = 'persica_migrator') \
            AND NOT has_table_privilege('persica_app', 'public.instance', 'SELECT') \
         FROM pg_tables WHERE schemaname = 'public'",
    )?;
    if owned != "t" {
        return Err(format!(
            "Expected persica_migrator to own {db} tables without runtime grants."
        ));
    }

    let mut grant = psql_as_owner(socket, db);
    grant
        .args(["-v", "runtime_role=persica_app", "-f"])
        .arg(root.join("deploy/postgres/grant-runtime.sql"));
    run_checked(&mut grant, &format!("grant runtime access to {db}"))?;
    let protected = psql_scalar(
        socket,
        db,
        "SELECT NOT has_column_privilege('persica_app', 'public.instance', 'issuer', 'UPDATE') \
            AND NOT has_column_privilege('persica_app', 'public.instance', 'schema_version', 'UPDATE') \
            AND NOT has_table_privilege('persica_app', 'public.instance', 'INSERT,DELETE') \
            AND NOT has_table_privilege('persica_app', 'public._sqlx_migrations', 'INSERT,UPDATE,DELETE') \
            AND NOT has_table_privilege('persica_app', 'public.audit_event', 'UPDATE,DELETE') \
            AND NOT has_table_privilege('persica_app', 'public.signing_key', 'DELETE')",
    )?;
    if protected != "t" {
        return Err(format!(
            "The runtime role has unexpected write privileges in {db}."
        ));
    }
    Ok(())
}

/// Change defaults only on the disposable restore database. Recycle the
/// server connections because ALTER DATABASE affects new sessions.
async fn verify_writable_failover(socket: &Path, origin: &str, cert: &Path) -> Result<(), String> {
    for (setting, writable) in [
        (
            "ALTER DATABASE iam_backup_restored SET default_transaction_read_only TO on",
            false,
        ),
        (
            "ALTER DATABASE iam_backup_restored RESET default_transaction_read_only",
            true,
        ),
    ] {
        psql_scalar(socket, "postgres", setting)?;
        psql_scalar(
            socket,
            "postgres",
            "SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity \
             WHERE datname = 'iam_backup_restored' AND backend_type = 'client backend'",
        )?;
        let read_only = psql_scalar(socket, "iam_backup_restored", "SHOW transaction_read_only")?;
        if read_only != if writable { "off" } else { "on" } {
            return Err("unexpected transaction mode on the restored database".to_owned());
        }
        wait_for_store(origin, cert, writable).await?;
        let health = wire::send_async(&format!("{origin}/healthz"), Some(cert), &Request::get())
            .await
            .map_err(|e| format!("probe liveness during store transition: {e}"))?;
        if health.status() != 200 {
            return Err("store transition affected process liveness".to_owned());
        }
    }
    println!("ok: /readyz refused a read-only database and recovered without a server restart");
    Ok(())
}

/// Require two fresh checks so a stale cache entry or a closed connection
/// cannot stand in for the steady-state result.
async fn wait_for_store(origin: &str, cert: &Path, writable: bool) -> Result<(), String> {
    let (status, body) = if writable {
        (
            200,
            r#"{"status":"ready","checks":{"signing":"ok","store":"ok"}}"#,
        )
    } else {
        (
            503,
            r#"{"status":"unready","checks":{"signing":"ok","store":"unavailable"}}"#,
        )
    };
    let mut matched = false;
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_millis(550)).await;
        let response = wire::send_async(&format!("{origin}/readyz"), Some(cert), &Request::get())
            .await
            .map_err(|e| format!("probe store readiness: {e}"))?;
        let ok = response.status() == status && response.body() == body.as_bytes();
        if matched && ok {
            return Ok(());
        }
        matched = ok;
    }
    Err(format!("store readiness did not settle on HTTP {status}"))
}

struct Deployment {
    public_url: String,
    admin: Admin,
    cfg_path: PathBuf,
    key_id: String,
}

struct Admin {
    url: String,
    bearer: HeaderValue,
}

impl Admin {
    fn request(&self, method: Method) -> Request {
        Request::new(method).with_header(AUTHORIZATION, self.bearer.clone())
    }

    /// Require an update. A 201 response means the client was missing.
    async fn put_sample_client(&self, cert: &Path, scopes: &[&str]) -> Result<(), String> {
        let body = json!({
            "client_type": "native",
            "redirect_uris": [REDIRECT_URI],
            "post_logout_redirect_uris": [LOGOUT_URI],
            "scopes": scopes,
            "audience": ["https://api.example.test"],
        });
        let response = wire::send_async(
            &format!("{}/admin/v1/clients/sample-app", self.url),
            Some(cert),
            &self
                .request(Method::PUT)
                .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON_CT))
                .with_body(body.to_string().into_bytes()),
        )
        .await
        .map_err(|e| format!("Cannot update sample-app. {e}"))?;
        if response.status() != 200 {
            return Err(format!(
                "Updating sample-app returned HTTP {}.",
                response.status()
            ));
        }
        Ok(())
    }
}

/// Generate one deployment. Only the database URL changes for the restore.
async fn initialize_deployment(binary: &Path, work: &TempWorkDir) -> Result<Deployment, String> {
    let ports = probe_free_ports(2)?;
    let public = format!("127.0.0.1:{}", ports[0]);
    let public_url = format!("https://{public}");
    let admin = format!("127.0.0.1:{}", ports[1]);
    let mut init = Command::new(binary);
    init.args([
        "init",
        "--listen",
        &public,
        "--issuer",
        &public_url,
        "--store",
        "postgres",
        "--tls",
        "internal",
        "--dir",
    ])
    .arg(work.path());

    // The summary contains the one-time token. Never print it on failure.
    let output = run_checked_async(&mut init, "persica init")
        .await
        .map_err(|_| "Cannot initialize the temporary PostgreSQL deployment.")?;
    let summary: Value = serde_json::from_str(&output)
        .map_err(|e| format!("Cannot parse the initialization summary. {e}"))?;
    let token = summary["admin"]["token"]
        .as_str()
        .ok_or("Missing admin token.")?;
    let mut bearer =
        HeaderValue::from_str(&format!("Bearer {token}")).map_err(|_| "Invalid admin token.")?;
    bearer.set_sensitive(true);
    let key_id = summary["signing_key"]["kid"]
        .as_str()
        .ok_or("Missing signing key ID.")?;

    // Move the generated admin listener to a free port and seed the demo account.
    let config = fs::read_to_string(work.path().join("persica.toml"))
        .map_err(|e| format!("Cannot read persica.toml. {e}"))?;
    let listener = format!("[admin]\nlisten = {}", summary["admin"]["listen"]);
    let (before, after) = config
        .split_once(&listener)
        .ok_or("Missing admin listener.")?;
    let text = format!(
        r#"{before}[admin]
listen = "{admin}"{after}

[[clients]]
identifier = "sample-app"
client_type = "native"
redirect_uris = ["{REDIRECT_URI}"]
post_logout_redirect_uris = ["{LOGOUT_URI}"]
scopes = {}
audience = ["https://api.example.test"]

[principals]
accept_fixture_credential = true

[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "fixtures/credentials/demo.phc"
display_name = "Demo User"
email = "demo@example.test"
email_verified = true
"#,
        json!(BOOTSTRAP_SCOPES)
    );
    Ok(Deployment {
        public_url,
        admin: Admin {
            url: format!("https://{admin}"),
            bearer,
        },
        cfg_path: work.write_file("persica.toml", text.as_bytes(), 0o600)?,
        key_id: key_id.to_owned(),
    })
}

#[derive(Default)]
struct CookieJar {
    cookies: BTreeMap<String, String>,
}

impl CookieJar {
    fn absorb(&mut self, resp: &Response) {
        for raw in resp.header_values(&SET_COOKIE) {
            if let Some(pair) = raw.split(';').next()
                && let Some((name, val)) = pair.split_once('=')
            {
                self.cookies
                    .insert(name.trim().to_owned(), val.trim().to_owned());
            }
        }
    }

    fn header_value(&self) -> Option<HeaderValue> {
        if self.cookies.is_empty() {
            return None;
        }
        let joined = self
            .cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        HeaderValue::from_str(&joined).ok()
    }
}

fn with_jar(mut req: Request, jar: &CookieJar) -> Request {
    if let Some(val) = jar.header_value() {
        req = req.with_header(COOKIE, val);
    }
    req
}

async fn mint_demo_auth_code(public_url: &str, cert: &Path, state: &str) -> Result<String, String> {
    let mut jar = CookieJar::default();
    let query = form(&[
        ("response_type", "code"),
        ("client_id", "sample-app"),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "example:read"),
        ("state", state),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let r1 = wire::send_async(
        &format!("{public_url}/oauth2/authorize?{query}"),
        Some(cert),
        &Request::new(Method::GET),
    )
    .await
    .map_err(|e| format!("GET /oauth2/authorize failed: {e}"))?;
    if r1.status() != 200 {
        return Err(format!("GET /oauth2/authorize returned {}", r1.status()));
    }
    jar.absorb(&r1);
    let handle = hidden_field(r1.body(), "handle")
        .ok_or_else(|| "missing handle on sign-in form".to_owned())?
        .to_owned();

    let body = form(&[
        ("handle", &handle),
        ("username", "demo"),
        ("password", "demo-password-for-development"),
    ]);
    let r2 = wire::send_async(
        &format!("{public_url}/oauth2/authorize"),
        Some(cert),
        &with_jar(
            Request::new(Method::POST)
                .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM_CT))
                .with_body(body.into_bytes()),
            &jar,
        ),
    )
    .await
    .map_err(|e| format!("POST sign-in failed: {e}"))?;
    if r2.status() != 200 {
        return Err(format!("POST sign-in returned {}", r2.status()));
    }
    jar.absorb(&r2);
    let consent_handle = hidden_field(r2.body(), "handle")
        .ok_or_else(|| "missing handle on consent form".to_owned())?
        .to_owned();

    let approve_body = form(&[("handle", &consent_handle), ("decision", "approve")]);
    let r3 = wire::send_async(
        &format!("{public_url}/oauth2/authorize"),
        Some(cert),
        &with_jar(
            Request::new(Method::POST)
                .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM_CT))
                .with_body(approve_body.into_bytes()),
            &jar,
        ),
    )
    .await
    .map_err(|e| format!("POST consent approve failed: {e}"))?;
    let location = r3.header(&LOCATION).ok_or_else(|| {
        format!(
            "missing Location header on consent redirect ({})",
            r3.status()
        )
    })?;
    if parameter(location, "state").as_deref() != Some(state) {
        return Err(format!("unexpected state in redirect location: {location}"));
    }
    parameter(location, "code").ok_or_else(|| format!("missing code in redirect: {location}"))
}

async fn enroll_mfa_principal(
    root: &Path,
    public_url: &str,
    admin: &Admin,
    cert: &Path,
) -> Result<String, String> {
    let demo_verifier = fs::read_to_string(root.join("fixtures/credentials/demo.phc"))
        .map_err(|e| format!("read demo.phc: {e}"))?
        .trim()
        .to_owned();
    let payload = json!({
        "subject": "mfa-persist-sub",
        "name": "mfa-persist",
        "verifier": demo_verifier,
        "display_name": "MFA Persistence Check"
    });
    let create_resp = wire::send_async(
        &format!("{}/admin/v1/principals", admin.url),
        Some(cert),
        &admin
            .request(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON_CT))
            .with_body(serde_json::to_vec(&payload).expect("json")),
    )
    .await
    .map_err(|e| format!("create mfa-persist principal failed: {e}"))?;
    if create_resp.status() != 201 && create_resp.status() != 200 {
        return Err(format!(
            "create mfa-persist principal returned {}",
            create_resp.status()
        ));
    }

    let mut jar = CookieJar::default();
    let query = form(&[
        ("response_type", "code"),
        ("client_id", "sample-app"),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "example:read"),
        ("state", "mfa-enroll"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let r1 = wire::send_async(
        &format!("{public_url}/oauth2/authorize?{query}"),
        Some(cert),
        &Request::new(Method::GET),
    )
    .await
    .map_err(|e| format!("mfa authorize GET failed: {e}"))?;
    jar.absorb(&r1);
    let handle = hidden_field(r1.body(), "handle")
        .ok_or_else(|| "missing handle for mfa sign-in".to_owned())?
        .to_owned();

    let sign_in_body = form(&[
        ("handle", &handle),
        ("username", "mfa-persist"),
        ("password", "demo-password-for-development"),
    ]);
    let r2 = wire::send_async(
        &format!("{public_url}/oauth2/authorize"),
        Some(cert),
        &with_jar(
            Request::new(Method::POST)
                .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM_CT))
                .with_body(sign_in_body.into_bytes()),
            &jar,
        ),
    )
    .await
    .map_err(|e| format!("mfa sign-in POST failed: {e}"))?;
    jar.absorb(&r2);

    let enroll_page = wire::send_async(
        &format!("{public_url}/oauth2/totp/enroll"),
        Some(cert),
        &with_jar(
            Request::new(Method::GET).with_header(ACCEPT, HeaderValue::from_static(JSON_CT)),
            &jar,
        ),
    )
    .await
    .map_err(|e| format!("GET /oauth2/totp/enroll failed: {e}"))?;
    jar.absorb(&enroll_page);
    let page_json: Value = serde_json::from_slice(enroll_page.body())
        .map_err(|e| format!("parse totp enroll JSON: {e}"))?;
    if page_json.get("subject").and_then(Value::as_str) != Some("mfa-persist-sub") {
        return Err(format!("unexpected totp enroll subject: {page_json}"));
    }
    let csrf = page_json
        .get("csrf_token")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing csrf_token on totp enroll".to_owned())?
        .to_owned();
    let csrf_header = http::header::HeaderName::from_static("x-csrf-token");

    // Begin SHA1 TOTP enrollment.
    let begin1 = wire::send_async(
        &format!("{public_url}/oauth2/totp/enroll/begin"),
        Some(cert),
        &with_jar(
            Request::new(Method::POST)
                .with_header(ACCEPT, HeaderValue::from_static(JSON_CT))
                .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON_CT))
                .with_header(
                    csrf_header.clone(),
                    HeaderValue::from_str(&csrf).expect("csrf header"),
                )
                .with_body(br#"{"algorithm":"SHA1"}"#.to_vec()),
            &jar,
        ),
    )
    .await
    .map_err(|e| format!("POST /oauth2/totp/enroll/begin (SHA1) failed: {e}"))?;
    jar.absorb(&begin1);
    let begin_json: Value =
        serde_json::from_slice(begin1.body()).map_err(|e| format!("parse totp begin JSON: {e}"))?;

    // Mint a second unconfirmed SHA256 enrollment challenge so auth_challenge retains a row during backup.
    let begin2 = wire::send_async(
        &format!("{public_url}/oauth2/totp/enroll/begin"),
        Some(cert),
        &with_jar(
            Request::new(Method::POST)
                .with_header(ACCEPT, HeaderValue::from_static(JSON_CT))
                .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON_CT))
                .with_header(
                    csrf_header.clone(),
                    HeaderValue::from_str(&csrf).expect("csrf header"),
                )
                .with_body(br#"{"algorithm":"SHA256"}"#.to_vec()),
            &jar,
        ),
    )
    .await
    .map_err(|e| format!("POST /oauth2/totp/enroll/begin (SHA256) failed: {e}"))?;
    if begin2.status() != 200 {
        return Err(format!(
            "unconfirmed TOTP begin returned {}",
            begin2.status()
        ));
    }

    let secret_b32 = begin_json
        .get("secret_base32")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing secret_base32".to_owned())?;
    let challenge_id = begin_json
        .get("challenge_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing challenge_id".to_owned())?;
    let key = decode_base32_rfc4648(secret_b32)?;
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock error: {e}"))?
        .as_secs();
    let code_bytes = totp_code_6(TotpAlgorithm::Sha1, &key, now_secs)
        .ok_or_else(|| "totp_code_6 failed".to_owned())?;
    let code_str = std::str::from_utf8(&code_bytes).expect("ASCII digits");

    let confirm_body = json!({"challenge_id": challenge_id, "code": code_str});
    let confirm = wire::send_async(
        &format!("{public_url}/oauth2/totp/enroll/confirm"),
        Some(cert),
        &with_jar(
            Request::new(Method::POST)
                .with_header(ACCEPT, HeaderValue::from_static(JSON_CT))
                .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON_CT))
                .with_header(
                    csrf_header.clone(),
                    HeaderValue::from_str(&csrf).expect("csrf header"),
                )
                .with_body(serde_json::to_vec(&confirm_body).expect("json")),
            &jar,
        ),
    )
    .await
    .map_err(|e| format!("POST /oauth2/totp/enroll/confirm failed: {e}"))?;
    let done: Value = serde_json::from_slice(confirm.body())
        .map_err(|e| format!("parse totp confirm JSON: {e}"))?;
    let codes = done
        .get("recovery_codes")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing recovery_codes in {done}"))?;
    if done.get("enrolled").and_then(Value::as_bool) != Some(true) || codes.len() != 8 {
        return Err(format!("unexpected totp confirm response: {done}"));
    }
    let first_recovery = codes[0]
        .as_str()
        .ok_or_else(|| "recovery code not string".to_owned())?
        .to_owned();

    // Level-1 overwrite attempt must fail closed with 401.
    let re_enroll = wire::send_async(
        &format!("{public_url}/oauth2/totp/enroll/begin"),
        Some(cert),
        &with_jar(
            Request::new(Method::POST)
                .with_header(ACCEPT, HeaderValue::from_static(JSON_CT))
                .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON_CT))
                .with_header(
                    csrf_header,
                    HeaderValue::from_str(&csrf).expect("csrf header"),
                )
                .with_body(br#"{"algorithm":"SHA256"}"#.to_vec()),
            &jar,
        ),
    )
    .await
    .map_err(|e| format!("re-enroll check failed: {e}"))?;
    if re_enroll.status() != 401 {
        return Err(format!(
            "Level-1 TOTP overwrite returned {} instead of 401",
            re_enroll.status()
        ));
    }

    Ok(first_recovery)
}

async fn seed_service_account(public_url: &str, admin: &Admin, cert: &Path) -> Result<(), String> {
    let jwks_resp = wire::send_async(
        &format!("{public_url}/oauth2/jwks"),
        Some(cert),
        &Request::get(),
    )
    .await
    .map_err(|e| format!("GET /oauth2/jwks failed: {e}"))?;
    let jwks: Value = serde_json::from_slice(jwks_resp.body())
        .map_err(|e| format!("parse /oauth2/jwks JSON: {e}"))?;

    let svc_payload = json!({
        "identifier": "svc-persist-worker",
        "client_type": "web",
        "scopes": ["example:read"],
        "audience": ["https://api.example.test"],
        "grant_types": ["client_credentials"],
        "require_pushed_authorization_requests": true,
        "dpop_bound_access_tokens": true,
        "introspect_audiences": ["https://api.example.test"],
        "jwks": jwks
    });
    let svc_resp = wire::send_async(
        &format!("{}/admin/v1/clients", admin.url),
        Some(cert),
        &admin
            .request(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(JSON_CT))
            .with_body(serde_json::to_vec(&svc_payload).expect("json")),
    )
    .await
    .map_err(|e| format!("create svc-persist-worker failed: {e}"))?;
    if svc_resp.status() != 201 && svc_resp.status() != 200 {
        return Err(format!(
            "create svc-persist-worker returned {}",
            svc_resp.status()
        ));
    }

    Ok(())
}

/// Exercise the effective client policy through a fresh pushed authorization request.
async fn check_read_scope(public_url: &str, cert: &Path, allowed: bool) -> Result<(), String> {
    let par_body = form(&[
        ("client_id", "sample-app"),
        ("response_type", "code"),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "example:read"),
        ("state", "par-backup-1"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
        ("dpop_jkt", "DOvxvJiAdIqVWIkFt5hDtCunXLF0BV4-JGv4f-ALSm0"),
    ]);
    let par_resp = wire::send_async(
        &format!("{public_url}/oauth2/par"),
        Some(cert),
        &Request::new(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM_CT))
            .with_body(par_body.into_bytes()),
    )
    .await
    .map_err(|e| format!("POST /oauth2/par failed: {e}"))?;
    let par_json: Value = serde_json::from_slice(par_resp.body())
        .map_err(|e| format!("parse /oauth2/par JSON: {e}"))?;
    let status = par_resp.status();
    if allowed {
        let uri = par_json["request_uri"].as_str().unwrap_or("");
        if status != 201 || !uri.starts_with("urn:ietf:params:oauth:request_uri:") {
            return Err(format!(
                "Expected PAR to accept example:read. Received HTTP {status}."
            ));
        }
    } else if status != 400 || par_json["error"] != "invalid_scope" {
        return Err(format!(
            "Expected PAR to reject example:read with invalid_scope. Received HTTP {status}."
        ));
    }
    Ok(())
}

fn psql_scalar(socket_dir: &Path, db: &str, sql: &str) -> Result<String, String> {
    let mut cmd = local_postgres("psql", socket_dir);
    cmd.args(["-X", "-v", "ON_ERROR_STOP=1", "-d", db, "-tAc", sql]);
    let out = run_checked(&mut cmd, "psql query")?;
    Ok(out.trim().to_owned())
}

fn assert_restored_sql_counts(socket_dir: &Path, issuer: &str) -> Result<(), String> {
    let db = "iam_backup_restored";
    let instance = psql_scalar(
        socket_dir,
        db,
        "SELECT id, issuer, schema_version FROM instance",
    )?;
    if instance != format!("1|{issuer}|13") {
        return Err(format!(
            "Unexpected restored instance row. Received {instance}."
        ));
    }
    let totp = psql_scalar(
        socket_dir,
        db,
        "SELECT count(*) FROM principal_totp WHERE principal_id = 'mfa-persist-sub'",
    )?;
    let recovery = psql_scalar(
        socket_dir,
        db,
        "SELECT count(*) FROM principal_recovery_code WHERE principal_id = 'mfa-persist-sub'",
    )?;
    let challenge: u64 = psql_scalar(
        socket_dir,
        db,
        "SELECT count(*) FROM auth_challenge WHERE principal_id = 'mfa-persist-sub'",
    )?
    .parse()
    .unwrap_or(0);
    let svc = psql_scalar(
        socket_dir,
        db,
        "SELECT count(*) FROM client WHERE client_id = 'svc-persist-worker' AND auth_method = 'private_key_jwt' AND public_jwks IS NOT NULL AND grant_types = ARRAY['client_credentials']::TEXT[] AND require_par = TRUE AND dpop_bound_access_tokens = TRUE",
    )?;
    let par: u64 = psql_scalar(
        socket_dir,
        db,
        "SELECT count(*) FROM par_request WHERE client_id = 'sample-app'",
    )?
    .parse()
    .unwrap_or(0);
    if totp != "1" || recovery != "8" || challenge < 1 || svc != "1" || par < 1 {
        return Err(format!(
            "restored DB rows mismatch (totp={totp} recovery={recovery} challenge={challenge} svc={svc} par={par})"
        ));
    }
    Ok(())
}

async fn verify_restored_code2(
    public_url: &str,
    cert: &Path,
    code2: &str,
    key_id: &str,
) -> Result<(), String> {
    let body = form(&[
        ("grant_type", "authorization_code"),
        ("code", code2),
        ("client_id", "sample-app"),
        ("redirect_uri", REDIRECT_URI),
        ("code_verifier", PKCE_VERIFIER),
    ]);
    let resp = wire::send_async(
        &format!("{public_url}/oauth2/token"),
        Some(cert),
        &Request::new(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM_CT))
            .with_body(body.into_bytes()),
    )
    .await
    .map_err(|e| format!("POST /oauth2/token (code2) failed: {e}"))?;
    let json: Value =
        serde_json::from_slice(resp.body()).map_err(|e| format!("parse token2 JSON: {e}"))?;
    if resp.status() != 200 || json.get("token_type").and_then(Value::as_str) != Some("Bearer") {
        return Err(format!("code2 exchange failed ({}): {json}", resp.status()));
    }
    let at = json
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing access_token in token2".to_owned())?;
    let (hdr, claims) = decode_jwt_parts(at)?;
    if hdr.get("typ").and_then(Value::as_str) != Some("at+jwt")
        || hdr.get("alg").and_then(Value::as_str) != Some("ES256")
        || hdr.get("kid").and_then(Value::as_str) != Some(key_id)
    {
        return Err(format!("unexpected restored access_token header: {hdr}"));
    }
    if claims.get("iss").and_then(Value::as_str) != Some(public_url)
        || claims.get("aud").and_then(Value::as_str) != Some("https://api.example.test")
        || claims.get("sub").and_then(Value::as_str) != Some("demo")
    {
        return Err(format!("unexpected restored access_token claims: {claims}"));
    }
    Ok(())
}

async fn verify_restored_mfa_and_service_account(
    public_url: &str,
    admin: &Admin,
    cert: &Path,
    recovery_code: &str,
) -> Result<(), String> {
    let factors_resp = wire::send_async(
        &format!("{}/admin/v1/principals/mfa-persist-sub/factors", admin.url),
        Some(cert),
        &admin.request(Method::GET),
    )
    .await
    .map_err(|e| format!("GET restored factors failed: {e}"))?;
    let factors: Value = serde_json::from_slice(factors_resp.body())
        .map_err(|e| format!("parse restored factors JSON: {e}"))?;
    if factors.get("totp_enrolled").and_then(Value::as_bool) != Some(true)
        || factors.get("totp_algorithm").and_then(Value::as_str) != Some("SHA1")
        || factors
            .get("recovery_codes_remaining")
            .and_then(Value::as_u64)
            != Some(8)
    {
        return Err(format!("unexpected restored factors: {factors}"));
    }

    let mut jar = CookieJar::default();
    let query = form(&[
        ("response_type", "code"),
        ("client_id", "sample-app"),
        ("redirect_uri", REDIRECT_URI),
        ("scope", "openid example:read"),
        ("state", "mfa-restored"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let r1 = wire::send_async(
        &format!("{public_url}/oauth2/authorize?{query}"),
        Some(cert),
        &Request::new(Method::GET),
    )
    .await
    .map_err(|e| format!("restored mfa GET failed: {e}"))?;
    jar.absorb(&r1);
    let handle = hidden_field(r1.body(), "handle")
        .ok_or_else(|| "missing handle on restored mfa form".to_owned())?
        .to_owned();

    let sign_in = form(&[
        ("handle", &handle),
        ("username", "mfa-persist"),
        ("password", "demo-password-for-development"),
        ("totp", recovery_code),
    ]);
    let r2 = wire::send_async(
        &format!("{public_url}/oauth2/authorize"),
        Some(cert),
        &with_jar(
            Request::new(Method::POST)
                .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM_CT))
                .with_body(sign_in.into_bytes()),
            &jar,
        ),
    )
    .await
    .map_err(|e| format!("restored mfa sign-in failed: {e}"))?;
    jar.absorb(&r2);
    let consent_handle = hidden_field(r2.body(), "handle")
        .ok_or_else(|| "missing consent handle after restored recovery-code sign-in".to_owned())?
        .to_owned();

    let approve = form(&[("handle", &consent_handle), ("decision", "approve")]);
    let r3 = wire::send_async(
        &format!("{public_url}/oauth2/authorize"),
        Some(cert),
        &with_jar(
            Request::new(Method::POST)
                .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM_CT))
                .with_body(approve.into_bytes()),
            &jar,
        ),
    )
    .await
    .map_err(|e| format!("restored mfa approve failed: {e}"))?;
    let loc = r3
        .header(&LOCATION)
        .ok_or_else(|| "missing Location on restored mfa approve".to_owned())?;
    let code = parameter(loc, "code")
        .ok_or_else(|| format!("missing code in restored mfa redirect: {loc}"))?;

    let token_body = form(&[
        ("grant_type", "authorization_code"),
        ("code", &code),
        ("client_id", "sample-app"),
        ("redirect_uri", REDIRECT_URI),
        ("code_verifier", PKCE_VERIFIER),
    ]);
    let token_resp = wire::send_async(
        &format!("{public_url}/oauth2/token"),
        Some(cert),
        &Request::new(Method::POST)
            .with_header(CONTENT_TYPE, HeaderValue::from_static(FORM_CT))
            .with_body(token_body.into_bytes()),
    )
    .await
    .map_err(|e| format!("restored mfa token exchange failed: {e}"))?;
    let token_json: Value = serde_json::from_slice(token_resp.body())
        .map_err(|e| format!("parse restored mfa token JSON: {e}"))?;
    let id_token = token_json
        .get("id_token")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing id_token in {token_json}"))?;
    let (_, id_claims) = decode_jwt_parts(id_token)?;
    if id_claims.get("sub").and_then(Value::as_str) != Some("mfa-persist-sub")
        || id_claims.get("acr").and_then(Value::as_str) != Some("urn:carozo:acr:2")
        || id_claims.get("amr") != Some(&json!(["pwd", "mfa"]))
    {
        return Err(format!("unexpected restored ID token claims: {id_claims}"));
    }

    let after_resp = wire::send_async(
        &format!("{}/admin/v1/principals/mfa-persist-sub/factors", admin.url),
        Some(cert),
        &admin.request(Method::GET),
    )
    .await
    .map_err(|e| format!("GET factors after recovery failed: {e}"))?;
    let after: Value = serde_json::from_slice(after_resp.body())
        .map_err(|e| format!("parse factors after JSON: {e}"))?;
    if after
        .get("recovery_codes_remaining")
        .and_then(Value::as_u64)
        != Some(7)
    {
        return Err(format!("expected 7 recovery codes remaining: {after}"));
    }

    let svc_resp = wire::send_async(
        &format!("{}/admin/v1/clients/svc-persist-worker", admin.url),
        Some(cert),
        &admin.request(Method::GET),
    )
    .await
    .map_err(|e| format!("GET restored service account failed: {e}"))?;
    let svc: Value = serde_json::from_slice(svc_resp.body())
        .map_err(|e| format!("parse restored service account JSON: {e}"))?;
    if svc.get("identifier").and_then(Value::as_str) != Some("svc-persist-worker")
        || svc.get("grant_types") != Some(&json!(["client_credentials"]))
        || svc
            .get("require_pushed_authorization_requests")
            .and_then(Value::as_bool)
            != Some(true)
        || svc.get("dpop_bound_access_tokens").and_then(Value::as_bool) != Some(true)
    {
        return Err(format!("unexpected restored service account: {svc}"));
    }
    Ok(())
}

fn decode_jwt_parts(jwt: &str) -> Result<(Value, Value), String> {
    let mut parts = jwt.split('.');
    let h = parts
        .next()
        .ok_or_else(|| "JWT missing header".to_owned())?;
    let p = parts
        .next()
        .ok_or_else(|| "JWT missing payload".to_owned())?;
    let _s = parts
        .next()
        .ok_or_else(|| "JWT missing signature".to_owned())?;
    let h_bytes = URL_SAFE_NO_PAD
        .decode(h)
        .map_err(|e| format!("decode JWT header: {e}"))?;
    let p_bytes = URL_SAFE_NO_PAD
        .decode(p)
        .map_err(|e| format!("decode JWT payload: {e}"))?;
    let hdr: Value =
        serde_json::from_slice(&h_bytes).map_err(|e| format!("parse JWT header JSON: {e}"))?;
    let claims: Value =
        serde_json::from_slice(&p_bytes).map_err(|e| format!("parse JWT payload JSON: {e}"))?;
    Ok((hdr, claims))
}

/// Decodes an unpadded or padded RFC 4648 base32 string into raw secret bytes.
fn decode_base32_rfc4648(input: &str) -> Result<Vec<u8>, String> {
    let mut buffer: u32 = 0;
    let mut bits: u8 = 0;
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    for ch in input.bytes() {
        if ch == b'=' || ch.is_ascii_whitespace() {
            continue;
        }
        let val: u32 = match ch {
            b'A'..=b'Z' => u32::from(ch - b'A'),
            b'a'..=b'z' => u32::from(ch - b'a'),
            b'2'..=b'7' => u32::from(ch - b'2' + 26),
            _ => return Err(format!("invalid base32 byte: {ch}")),
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}
