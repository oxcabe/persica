//! End-to-end PostgreSQL persistence, startup refusal, idempotent migration,
//! process restart survival, code-replay revocation, protocol suite, audit
//! immutability trigger, and post-quantum signing-key persistence tests.
//!
//! All tests in this file require a writable PostgreSQL URI in
//! `PERSICA_TEST_DATABASE_URL` and are tagged with `#[ignore]` so offline test
//! runs stay self-contained. Under `cargo-nextest`, `.config/nextest.toml`
//! serializes this binary in `[test-groups.postgres]` (`max-threads = 1`).

#![forbid(unsafe_code)]

#[path = "e2e_persistence_pg/replicas.rs"]
mod replicas;
mod support;

use std::env;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use carozo_crypto::{Es384SigningKey, MlDsaSigningKey, MlDsaVariant};
use http::Method;
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HeaderValue, LOCATION, SET_COOKIE};
use persica_testkit::cert::mint_p384_certificate;
use persica_testkit::scan::{form, hidden_field, parameter};
use persica_testkit::suites;
use persica_testkit::suites::operations::OperationsConfig;
use persica_testkit::wire::{self, Request, Response};
use serde_json::Value;
use support::{TempDir, TestServer, fixture_certificate, workspace_root};

/// Environment variable supplying the PostgreSQL connection URI for live tests.
const DATABASE_ENV: &str = "PERSICA_TEST_DATABASE_URL";

/// Committed development fixture administrative Bearer token.
const ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";

/// Committed development fixture principal password.
const DEMO_PASSWORD: &str = "demo-password-for-development";

/// RFC 7636 Appendix B PKCE verifier and matching S256 challenge.
const PKCE_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const PKCE_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// Sample client redirect URI registered in `config/postgres.example.toml`.
const SAMPLE_REDIRECT: &str = "http://127.0.0.1:5173/callback";

/// Session and CSRF correlator cookie names emitted by `persica`.
const CORRELATOR_COOKIE: &str = "__Host-persica-correlator";
const SESSION_COOKIE: &str = "__Host-persica-session";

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

/// Renders `config/postgres.example.toml` with isolated ephemeral public and
/// administrative loopback ports.
fn render_postgres_example_config(public_port: u16, admin_port: u16) -> String {
    let source_path = workspace_root().join("config/postgres.example.toml");
    let template = fs::read_to_string(&source_path)
        .unwrap_or_else(|error| panic!("read {}: {error}", source_path.display()));
    template
        .replace("127.0.0.1:8080", &format!("127.0.0.1:{public_port}"))
        .replace("127.0.0.1:8443", &format!("127.0.0.1:{admin_port}"))
}

/// Executes an async SQL closure on a temporary current-thread Tokio runtime.
fn with_pg_pool<F, Fut, T>(db_url: &str, f: F) -> T
where
    F: FnOnce(sqlx::PgPool) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build current-thread runtime for PostgreSQL query");
    runtime.block_on(async move {
        let pool = sqlx::PgPool::connect(db_url)
            .await
            .unwrap_or_else(|error| panic!("connect to PostgreSQL: {error}"));
        let output = f(pool.clone()).await;
        pool.close().await;
        output
    })
}

/// Drops and recreates the `public` schema in PostgreSQL.
fn reset_postgres_schema(db_url: &str) {
    with_pg_pool(db_url, |pool| async move {
        sqlx::query("DROP SCHEMA IF EXISTS public CASCADE")
            .execute(&pool)
            .await
            .expect("drop public schema");
        sqlx::query("CREATE SCHEMA public")
            .execute(&pool)
            .await
            .expect("recreate public schema");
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

/// Runs `persica` with `args` and optional `PERSICA_DATABASE_URL`, returning
/// `(success, combined_output)`.
fn run_persica_command(args: &[&str], config_path: &Path, db_url: Option<&str>) -> (bool, String) {
    let mut cmd = Command::new(persica_binary());
    cmd.args(args)
        .arg(config_path)
        .current_dir(workspace_root());
    if let Some(url) = db_url {
        cmd.env("PERSICA_DATABASE_URL", url);
    } else {
        cmd.env_remove("PERSICA_DATABASE_URL");
    }
    let output = cmd.output().expect("run persica command");
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), combined)
}

/// Extracts a named cookie value from `Set-Cookie` headers on `response`.
fn find_cookie(response: &Response, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    response.header_values(&SET_COOKIE).find_map(|header| {
        let rest = header.strip_prefix(&prefix)?;
        let value = rest.split(';').next()?;
        (!value.is_empty()).then(|| value.to_owned())
    })
}

/// Sends an authenticated `GET` request to the administrative listener.
fn admin_get(url: &str, cert: &Path) -> Response {
    let req = Request::new(Method::GET).with_header(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {ADMIN_TOKEN}")).expect("valid auth header"),
    );
    wire::send(url, Some(cert), &req).expect("admin GET succeeds")
}

/// Concurrent migrations bind the database exactly once. Both startup and
/// migration must refuse an inconsistent restore without attempting repairs.
#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn postgres_checks_the_issuer_and_migration_history_together() {
    use persica_server::config::Config;
    use persica_server::postgres::{EXPECTED_SCHEMA_VERSION, PostgresStore, StoreError};

    let db = DatabaseResetGuard::acquire();
    let config_text =
        render_postgres_example_config(8080, 8443).replace("PERSICA_DATABASE_URL", DATABASE_ENV);
    let config = Config::parse(Path::new("postgres.toml"), &config_text).unwrap();
    let store = config.store().unwrap();
    let issuer = config.issuer();
    with_pg_pool(db.url(), |pool| async move {
        // A failure in a later migration must roll back earlier DDL and
        // the ledger so a retry starts from an unbound database.
        sqlx::query("CREATE TABLE principal_totp (placeholder int)")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(
            PostgresStore::migrate(store, issuer).await,
            Err(StoreError::Migrate { .. })
        ));
        let rolled_back: bool = sqlx::query_scalar(
            "SELECT to_regclass('instance') IS NULL AND to_regclass('_sqlx_migrations') IS NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(rolled_back);
        sqlx::query("DROP TABLE principal_totp")
            .execute(&pool)
            .await
            .unwrap();

        let (one, two) = tokio::join!(
            PostgresStore::migrate(store, issuer),
            PostgresStore::migrate(store, issuer)
        );
        let mut counts = [one.unwrap().newly_applied, two.unwrap().newly_applied];
        counts.sort();
        assert_eq!(counts, [0, EXPECTED_SCHEMA_VERSION as usize]);

        // Each fixture alters the isolated test database and then restores
        // the exact ledger or binding before the next case.
        sqlx::query("CREATE TABLE saved_migrations AS TABLE _sqlx_migrations")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("CREATE TABLE saved_instance AS TABLE instance")
            .execute(&pool)
            .await
            .unwrap();

        for change in [
            "UPDATE instance SET schema_version = schema_version + 1",
            "UPDATE instance SET schema_version = schema_version - 1",
            "UPDATE _sqlx_migrations SET success = false WHERE version = 3",
            "UPDATE _sqlx_migrations SET checksum = 'changed' WHERE version = 1",
            "DELETE FROM _sqlx_migrations WHERE version = 5",
            "UPDATE _sqlx_migrations SET version = 999 WHERE version = 13",
            "DELETE FROM instance",
        ] {
            sqlx::query(change).execute(&pool).await.unwrap();
            let connect = PostgresStore::connect(store, issuer).await;
            assert!(
                matches!(connect, Err(StoreError::Database { .. })),
                "connect accepted {change}"
            );
            let migrate = PostgresStore::migrate(store, issuer).await;
            assert!(
                matches!(migrate, Err(StoreError::Database { .. })),
                "migrate accepted {change}"
            );

            sqlx::raw_sql(
                "DELETE FROM instance;
                 INSERT INTO instance TABLE saved_instance;
                 DELETE FROM _sqlx_migrations;
                 INSERT INTO _sqlx_migrations TABLE saved_migrations;",
            )
            .execute(&pool)
            .await
            .unwrap();
        }
        PostgresStore::connect(store, issuer)
            .await
            .unwrap()
            .close()
            .await;
    });
}

#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn postgres_startup_refusals_and_idempotent_migrate() {
    let db = DatabaseResetGuard::acquire();
    let dir = TempDir::new("e2e-pg-refusals");
    let ports = probe_ports(2);
    let config_text = render_postgres_example_config(ports[0], ports[1]);
    let config_path = dir.write("postgres.toml", &config_text, 0o600);

    // 1. Startup refuses an unmigrated database and names `persica migrate`.
    let (ok, unmigrated_out) =
        run_persica_command(&["serve", "--config"], &config_path, Some(db.url()));
    assert!(
        !ok,
        "serve must refuse an unmigrated database:\n{unmigrated_out}"
    );
    assert!(
        unmigrated_out.contains("persica migrate"),
        "unmigrated startup refusal must name persica migrate:\n{unmigrated_out}"
    );

    // 2. `migrate` initializes an empty database to schema_version=13 and is idempotent.
    let (ok, migrate_1) =
        run_persica_command(&["migrate", "--config"], &config_path, Some(db.url()));
    assert!(ok, "initial migrate must succeed:\n{migrate_1}");
    assert!(
        migrate_1.contains("\"newly_applied\":13")
            && migrate_1.contains("\"schema_version\":13")
            && migrate_1.contains("\"total_migrations\":13"),
        "initial migrate must report newly_applied=13, schema_version=13, total_migrations=13:\n{migrate_1}"
    );

    let (ok, migrate_2) =
        run_persica_command(&["migrate", "--config"], &config_path, Some(db.url()));
    assert!(ok, "repeated migrate must succeed:\n{migrate_2}");
    assert!(
        migrate_2.contains("\"newly_applied\":0") && migrate_2.contains("\"schema_version\":13"),
        "repeated migrate must be idempotent at schema_version=13:\n{migrate_2}"
    );

    // Verify expected schema tables, columns, and schema_version directly in PostgreSQL.
    with_pg_pool(db.url(), |pool| async move {
        let mfa_tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables \
             WHERE table_schema = 'public' \
               AND table_name IN ('principal_totp', 'principal_recovery_code', 'principal_passkey', 'auth_challenge')",
        )
        .fetch_one(&pool)
        .await
        .expect("query MFA tables");
        assert_eq!(mfa_tables, 4, "expected 4 migration 0005 MFA tables");

        let m8_tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables \
             WHERE table_schema = 'public' \
               AND table_name IN ('par_request', 'replay_jti')",
        )
        .fetch_one(&pool)
        .await
        .expect("query migration 0006 tables");
        assert_eq!(m8_tables, 2, "expected 2 migration 0006 tables");

        let m8_columns: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.columns \
             WHERE table_schema = 'public' AND ( \
                 (table_name = 'client' AND column_name IN ('auth_method', 'public_jwks', 'grant_types', 'require_par', 'dpop_bound_access_tokens')) OR \
                 (table_name = 'grant' AND column_name IN ('grant_kind', 'dpop_jkt')) OR \
                 (table_name = 'parked_request' AND column_name = 'dpop_jkt') OR \
                 (table_name = 'grant_code' AND column_name = 'dpop_jkt') OR \
                 (table_name = 'grant_token' AND column_name = 'dpop_jkt') \
             )",
        )
        .fetch_one(&pool)
        .await
        .expect("query migration 0006 columns");
        assert_eq!(m8_columns, 10, "expected 10 migration 0006 columns");

        let m10_tables: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.tables \
             WHERE table_schema = 'public' AND table_name = 'trusted_issuer'",
        )
        .fetch_one(&pool)
        .await
        .expect("query migration 0010 table");
        assert_eq!(m10_tables, 1, "expected trusted_issuer table");

        let m11_columns: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.columns \
             WHERE table_schema = 'public' AND ( \
                 (table_name = 'client' AND column_name = 'authorization_details_types') OR \
                 (table_name = 'parked_request' AND column_name IN ('required_acr', 'authorization_details_json')) OR \
                 (table_name = 'grant' AND column_name = 'authorization_details_json') OR \
                 (table_name = 'grant_token' AND column_name = 'authorization_details_json') \
             )",
        )
        .fetch_one(&pool)
        .await
        .expect("query migration 0011 columns");
        assert_eq!(m11_columns, 5, "expected 5 migration 0011 columns");

        let schema_version: i32 =
            sqlx::query_scalar("SELECT schema_version FROM instance WHERE id = 1")
                .fetch_one(&pool)
                .await
                .expect("query instance schema_version");
        assert_eq!(schema_version, 13);
    });

    // 3. Startup refuses a mismatched issuer against the migrated database.
    let wrong_issuer_text = config_text.replace(
        &format!("issuer = \"https://127.0.0.1:{}\"", ports[0]),
        "issuer = \"https://other.example.test\"",
    );
    let wrong_issuer_path = dir.write("wrong-issuer.toml", &wrong_issuer_text, 0o600);
    let (ok, wrong_issuer_out) =
        run_persica_command(&["serve", "--config"], &wrong_issuer_path, Some(db.url()));
    assert!(
        !ok,
        "serve must refuse a database bound to another issuer:\n{wrong_issuer_out}"
    );
    assert!(
        wrong_issuer_out.contains("issuer"),
        "cross-issuer refusal must mention issuer:\n{wrong_issuer_out}"
    );

    // 4. Startup refuses a mode-0644 `store.url_file` and never discloses credentials.
    let shared_url_file = dir.write(
        "db-shared.url",
        "postgres://postgres:secret-redaction-check@127.0.0.1:5432/iam_live\n",
        0o644,
    );
    let url_file_cfg_text = config_text.replace(
        "url_env = \"PERSICA_DATABASE_URL\"",
        &format!("url_file = \"{}\"", shared_url_file.display()),
    );
    let url_file_cfg_path = dir.write("url-file.toml", &url_file_cfg_text, 0o600);
    let (ok, url_file_out) = run_persica_command(&["serve", "--config"], &url_file_cfg_path, None);
    assert!(
        !ok,
        "serve must refuse a mode 0644 store.url_file:\n{url_file_out}"
    );
    assert!(
        url_file_out.contains("0644")
            && url_file_out.contains("chmod 600")
            && url_file_out.contains("db-shared.url"),
        "mode 0644 url_file refusal must name mode, chmod 600, and file path:\n{url_file_out}"
    );
    assert!(
        !url_file_out.contains("secret-redaction-check"),
        "url_file refusal must never disclose credentials:\n{url_file_out}"
    );
}

#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn postgres_client_capacity_preserves_discovery_at_restart() {
    use carozo::{
        Audience, Client, ClientAdmin, ClientId, ClientLookup, ClientPutOutcome, ClientType,
        Creation, MAX_DISCOVERY_TOKENS, RegisteredRedirects, Scope, Timestamp, Unavailable,
    };
    use persica_server::{
        config::Config, discovery::MAX_DISCOVERY_CLIENTS, postgres::PostgresStore,
    };

    fn client(id: &str, scope: &str) -> Client {
        Client::new(
            ClientId::parse(id).unwrap(),
            RegisteredRedirects::new(ClientType::Native, &[SAMPLE_REDIRECT]).unwrap(),
            Scope::parse(scope).unwrap(),
            Audience::parse_single("https://api.example.test").unwrap(),
        )
    }

    let db = DatabaseResetGuard::acquire();
    let dir = TempDir::new("e2e-pg-client-capacity");
    let ports = probe_ports(2);
    let config_text = render_postgres_example_config(ports[0], ports[1])
        .replace("PERSICA_DATABASE_URL", DATABASE_ENV);
    let config_path = dir.write("postgres.toml", &config_text, 0o600);
    let config = Config::parse(&config_path, &config_text).unwrap();
    let store_cfg = config.store().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        PostgresStore::migrate(store_cfg, config.issuer()).await.unwrap();
        let store = PostgresStore::connect(store_cfg, config.issuer()).await.unwrap();
        let now = Timestamp::from_millis(1_700_000_000_000);
        persica_testkit::conformance::client_scope_capacity(&store, &store, now).await;

        // The first policy fits alone. The extra scope in the second policy
        // must roll back both additions.
        let seed = [client("seed-one", "scope:0"), client("seed-two", "overflow")];
        let error = store.seed_clients(&seed, now).await.expect_err("scope overflow");
        assert!(error.to_string().contains("distinct scope tokens"));
        for policy in seed {
            assert_eq!(store.find(policy.registered_id().unwrap().clone()).await, Ok(None));
        }

        // Existing runtime policies override both configured policies. Their
        // configured scopes would otherwise exceed the discovery limit.
        store.seed_clients(&[
            client("sample-app", "scope:0"),
            client("sample-confidential", "scope:0"),
        ], now).await.unwrap();

        let pool = sqlx::PgPool::connect(db.url()).await.unwrap();
        sqlx::query(
            "INSERT INTO client (client_id, client_type, redirect_uris, scopes, audience, created_at)
             SELECT 'bulk-' || i, client_type, redirect_uris, scopes, audience, created_at
             FROM client CROSS JOIN generate_series(1, $1 - (SELECT count(*) FROM client)) AS i
             WHERE client_id = 'sample-app'",
        )
        .bind(MAX_DISCOVERY_CLIENTS as i64 - 1)
        .execute(&pool)
        .await
        .expect("fill all but one registration slot");
        let (first, second) = tokio::join!(
            store.register(client("race-a", "scope:0"), now),
            store.put(client("race-b", "scope:0"), now)
        );
        let full = Unavailable::new("client_admin");
        assert!(
            (first == Ok(Creation::Created) && second == Err(full)) ||
            (first == Err(full) && second == Ok(ClientPutOutcome::Created))
        );
        assert_eq!(
            store.put(client("sample-app", "scope:1"), now).await,
            Ok(ClientPutOutcome::Updated)
        );
        assert_eq!(
            store.register(client("sample-app", "overflow"), now).await,
            Ok(Creation::Duplicate)
        );
        let error = store.seed_clients(&[client("overflow", "scope:0")], now)
            .await.expect_err("client overflow");
        assert!(error.to_string().contains(&MAX_DISCOVERY_CLIENTS.to_string()));
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM client")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(count, MAX_DISCOVERY_CLIENTS as i64);
        pool.close().await;
        store.close().await;
    });

    let server = TestServer::builder()
        .binary(persica_binary())
        .config(&config_path)
        .env(DATABASE_ENV, db.url())
        .spawn();
    let cert = fixture_certificate();
    let client_url = format!("https://127.0.0.1:{}/admin/v1/clients/sample-app", ports[1]);
    let request = Request::new(Method::PUT)
        .with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {ADMIN_TOKEN}")).unwrap(),
        )
        .with_header(CONTENT_TYPE, HeaderValue::from_static("application/json"))
        .with_body(
            serde_json::json!({
                "client_type": "native",
                "redirect_uris": [SAMPLE_REDIRECT],
                "scopes": ["overflow"],
                "audience": ["https://api.example.test"]
            })
            .to_string()
            .into_bytes(),
        );
    let refused = wire::send(&client_url, Some(&cert), &request).unwrap();
    assert_eq!(refused.status(), 503);
    let stored: Value = serde_json::from_slice(admin_get(&client_url, &cert).body()).unwrap();
    assert_eq!(stored["scopes"], serde_json::json!(["scope:1"]));

    let response = wire::get(
        &format!(
            "https://127.0.0.1:{}/.well-known/openid-configuration",
            ports[0]
        ),
        Some(&cert),
    )
    .expect("discovery at both limits");
    assert_eq!(response.status(), 200);
    let metadata: Value = serde_json::from_slice(response.body()).unwrap();
    let scopes = metadata["scopes_supported"].as_array().unwrap();
    assert_eq!(scopes.len(), MAX_DISCOVERY_TOKENS);
    assert!(scopes.iter().any(|scope| scope == "scope:0"));
    assert!(scopes.iter().any(|scope| scope == "Scope:0"));
    let _ = server.shutdown_graceful(Duration::from_secs(5));
}

#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn postgres_process_restarts_code_replay_and_protocol_suites() {
    let db = DatabaseResetGuard::acquire();
    let cert = fixture_certificate();
    let dir = TempDir::new("e2e-pg-restarts");
    let ports = probe_ports(2);
    let config_text = render_postgres_example_config(ports[0], ports[1]);
    let config_path = dir.write("postgres.toml", &config_text, 0o600);

    let (ok, migrate_out) =
        run_persica_command(&["migrate", "--config"], &config_path, Some(db.url()));
    assert!(ok, "migrate failed:\n{migrate_out}");
    assert!(migrate_out.contains("\"schema_version\":13"));

    let spawn_pg_server = || {
        let server = TestServer::builder()
            .binary(persica_binary())
            .config(&config_path)
            .env("PERSICA_DATABASE_URL", db.url())
            .spawn();
        assert_eq!(server.info().store, "postgres");
        server
    };

    let public_url = format!("https://127.0.0.1:{}", ports[0]);
    let admin_url = format!("https://127.0.0.1:{}", ports[1]);

    // Process 1: verify HTTP/1.1 refusal, /readyz, and park consent mid-authorization.
    let server_1 = spawn_pg_server();
    wire::assert_http1_refused(&public_url, &cert)
        .expect("public listener must refuse an http/1.1 ALPN offer");

    let ready_resp =
        wire::get(&format!("{public_url}/readyz"), Some(&cert)).expect("GET /readyz succeeds");
    assert_eq!(ready_resp.status(), 200);
    assert_eq!(
        String::from_utf8_lossy(ready_resp.body()),
        r#"{"status":"ready","checks":{"signing":"ok","store":"ok"}}"#
    );

    let auth_query = form(&[
        ("response_type", "code"),
        ("client_id", "sample-app"),
        ("redirect_uri", SAMPLE_REDIRECT),
        ("scope", "example:read"),
        ("state", "persist-1"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let auth_get = wire::get(
        &format!("{public_url}/oauth2/authorize?{auth_query}"),
        Some(&cert),
    )
    .expect("GET /oauth2/authorize succeeds");
    assert_eq!(auth_get.status(), 200);
    let correlator_1 =
        find_cookie(&auth_get, CORRELATOR_COOKIE).expect("correlator cookie on sign-in form");
    let handle_1 = hidden_field(auth_get.body(), "handle").expect("hidden handle on sign-in form");

    let signin_req = Request::new(Method::POST)
        .with_header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .with_header(
            COOKIE,
            HeaderValue::from_str(&format!("{CORRELATOR_COOKIE}={correlator_1}"))
                .expect("valid cookie header"),
        )
        .with_body(
            form(&[
                ("handle", handle_1),
                ("username", "demo"),
                ("password", DEMO_PASSWORD),
            ])
            .into_bytes(),
        );
    let signin_resp = wire::send(
        &format!("{public_url}/oauth2/authorize"),
        Some(&cert),
        &signin_req,
    )
    .expect("POST sign-in succeeds");
    assert_eq!(signin_resp.status(), 200);
    let session_cookie =
        find_cookie(&signin_resp, SESSION_COOKIE).expect("session cookie after sign-in");
    let correlator_2 =
        find_cookie(&signin_resp, CORRELATOR_COOKIE).expect("rotated correlator after sign-in");
    let consent_handle_1 = hidden_field(signin_resp.body(), "handle")
        .expect("hidden handle on consent prompt")
        .to_owned();

    // Restart #1: terminate Process 1 while consent is parked in PostgreSQL.
    let _ = server_1.shutdown_graceful(Duration::from_secs(5));
    let server_2 = spawn_pg_server();

    // Flow 1 Step B (Process 2): approve parked consent after restart #1.
    let approve_1_req = Request::new(Method::POST)
        .with_header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .with_header(
            COOKIE,
            HeaderValue::from_str(&format!(
                "{CORRELATOR_COOKIE}={correlator_2}; {SESSION_COOKIE}={session_cookie}"
            ))
            .expect("valid cookie header"),
        )
        .with_body(form(&[("handle", &consent_handle_1), ("decision", "approve")]).into_bytes());
    let approve_1_resp = wire::send(
        &format!("{public_url}/oauth2/authorize"),
        Some(&cert),
        &approve_1_req,
    )
    .expect("POST consent approval succeeds");
    assert_eq!(approve_1_resp.status(), 303);
    let loc_1 = approve_1_resp
        .header(&LOCATION)
        .expect("Location header on consent approval");
    assert_eq!(parameter(loc_1, "state").as_deref(), Some("persist-1"));
    assert_eq!(
        parameter(loc_1, "iss").as_deref(),
        Some(public_url.as_str())
    );
    let code_1 = parameter(loc_1, "code").expect("authorization code in Location");

    // Flow 2 (Process 2): resume the live session directly at consent without re-entering password.
    let auth_2_query = form(&[
        ("response_type", "code"),
        ("client_id", "sample-app"),
        ("redirect_uri", SAMPLE_REDIRECT),
        ("scope", "example:read"),
        ("state", "persist-2"),
        ("code_challenge", PKCE_CHALLENGE),
        ("code_challenge_method", "S256"),
    ]);
    let resume_req = Request::new(Method::GET).with_header(
        COOKIE,
        HeaderValue::from_str(&format!("{SESSION_COOKIE}={session_cookie}"))
            .expect("valid session cookie header"),
    );
    let resume_resp = wire::send(
        &format!("{public_url}/oauth2/authorize?{auth_2_query}"),
        Some(&cert),
        &resume_req,
    )
    .expect("GET resumed session consent succeeds");
    assert_eq!(resume_resp.status(), 200);
    let resume_html = String::from_utf8_lossy(resume_resp.body());
    assert!(
        resume_html.contains("Approve") && !resume_html.contains("password"),
        "resumed session must skip sign-in and render consent prompt"
    );

    // Restart #2: stop Process 2 before redeeming code_1.
    let _ = server_2.shutdown_graceful(Duration::from_secs(5));
    let server_3 = spawn_pg_server();

    // Process 3: exchange code_1 for access + refresh tokens.
    let exchange_req = Request::new(Method::POST)
        .with_header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .with_body(
            form(&[
                ("grant_type", "authorization_code"),
                ("code", &code_1),
                ("client_id", "sample-app"),
                ("redirect_uri", SAMPLE_REDIRECT),
                ("code_verifier", PKCE_VERIFIER),
            ])
            .into_bytes(),
        );
    let token_resp = wire::send(
        &format!("{public_url}/oauth2/token"),
        Some(&cert),
        &exchange_req,
    )
    .expect("POST /oauth2/token succeeds");
    assert_eq!(token_resp.status(), 200);
    let token_json: Value = serde_json::from_slice(token_resp.body()).expect("parse token JSON");
    assert_eq!(token_json["token_type"].as_str(), Some("Bearer"));
    assert_eq!(token_json["scope"].as_str(), Some("example:read"));
    assert_eq!(
        token_json["access_token"]
            .as_str()
            .expect("access_token")
            .split('.')
            .count(),
        3
    );
    let rt_initial = token_json["refresh_token"]
        .as_str()
        .expect("refresh_token")
        .to_owned();
    assert_eq!(rt_initial.len(), 43);

    // Restart #3: stop Process 3 and verify refresh rotation + durable code-replay revocation.
    let _ = server_3.shutdown_graceful(Duration::from_secs(5));
    let server_4 = spawn_pg_server();

    let refresh_req = Request::new(Method::POST)
        .with_header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .with_body(
            form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rt_initial),
                ("client_id", "sample-app"),
            ])
            .into_bytes(),
        );
    let refresh_resp = wire::send(
        &format!("{public_url}/oauth2/token"),
        Some(&cert),
        &refresh_req,
    )
    .expect("POST refresh succeeds");
    assert_eq!(refresh_resp.status(), 200);
    let refresh_json: Value =
        serde_json::from_slice(refresh_resp.body()).expect("parse refresh JSON");
    let rt_rotated = refresh_json["refresh_token"]
        .as_str()
        .expect("rotated refresh_token")
        .to_owned();
    assert_eq!(rt_rotated.len(), 43);
    assert_ne!(
        rt_rotated, rt_initial,
        "refresh rotation must issue a fresh token"
    );

    // Replay code_1 -> must return 400 invalid_grant and durably revoke the grant family.
    let replay_resp = wire::send(
        &format!("{public_url}/oauth2/token"),
        Some(&cert),
        &exchange_req,
    )
    .expect("code replay request completes");
    assert_eq!(replay_resp.status(), 400);
    assert!(
        String::from_utf8_lossy(replay_resp.body()).contains("\"invalid_grant\""),
        "replayed authorization code must return invalid_grant"
    );

    let after_replay_req = Request::new(Method::POST)
        .with_header(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        )
        .with_body(
            form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rt_rotated),
                ("client_id", "sample-app"),
            ])
            .into_bytes(),
        );
    let after_replay_resp = wire::send(
        &format!("{public_url}/oauth2/token"),
        Some(&cert),
        &after_replay_req,
    )
    .expect("refresh after code replay completes");
    assert_eq!(after_replay_resp.status(), 400);
    assert!(
        String::from_utf8_lossy(after_replay_resp.body()).contains("\"invalid_grant\""),
        "code replay must durably revoke rotated refresh token"
    );

    // Run full authorization_code, token_lifecycle, oidc, and operations (--keep-entities) suites.
    let authz_report = suites::authorization_code::run(&public_url, &cert)
        .unwrap_or_else(|error| panic!("authorization_code suite on PG failed: {error}"));
    assert!(authz_report.assertions > 0);

    let lifecycle_assertions = suites::token_lifecycle::run(&public_url, &cert)
        .unwrap_or_else(|error| panic!("token_lifecycle suite on PG failed: {error}"));
    assert!(lifecycle_assertions > 0);

    let oidc_assertions = suites::oidc::run(&public_url, &cert)
        .unwrap_or_else(|error| panic!("oidc suite on PG failed: {error}"));
    assert!(oidc_assertions > 0);

    let ops_assertions = suites::operations::run(&OperationsConfig {
        public_base: &public_url,
        admin_base: &admin_url,
        trust_cert: &cert,
        admin_token: ADMIN_TOKEN,
        rotate_kid: None,
        lockout_max: 5,
        keep_entities: true,
    })
    .unwrap_or_else(|error| panic!("operations suite (--keep-entities) on PG failed: {error}"));
    assert!(ops_assertions > 0);

    // Verify PostgreSQL audit_event immutability trigger refuses UPDATE and DELETE.
    with_pg_pool(db.url(), |pool| async move {
        let update_res =
            sqlx::query("UPDATE audit_event SET event_kind = 'tampered' WHERE seq = 1")
                .execute(&pool)
                .await;
        assert!(
            update_res.is_err(),
            "UPDATE on audit_event must be refused by immutability trigger"
        );

        let delete_res = sqlx::query("DELETE FROM audit_event WHERE seq = 1")
            .execute(&pool)
            .await;
        assert!(
            delete_res.is_err(),
            "DELETE on audit_event must be refused by immutability trigger"
        );
    });

    // Restart #4: verify runtime-added client, principal, and audit records survive restart.
    let _ = server_4.shutdown_graceful(Duration::from_secs(5));
    let _server_5 = spawn_pg_server();

    let client_resp = admin_get(
        &format!("{admin_url}/admin/v1/clients/ops-runtime-client"),
        &cert,
    );
    assert_eq!(client_resp.status(), 200);
    assert!(String::from_utf8_lossy(client_resp.body()).contains("\"ops-runtime-client\""));

    let principal_resp = admin_get(
        &format!("{admin_url}/admin/v1/principals/ops-runtime-sub"),
        &cert,
    );
    assert_eq!(principal_resp.status(), 200);
    assert!(String::from_utf8_lossy(principal_resp.body()).contains("\"ops-runtime-sub\""));

    let audit_resp = admin_get(
        &format!("{admin_url}/admin/v1/audit?event=signin_succeeded&limit=50"),
        &cert,
    );
    assert_eq!(audit_resp.status(), 200);
    assert!(String::from_utf8_lossy(audit_resp.body()).contains("\"ops-runtime-sub\""));

    // Verify signing_key metadata table persisted the active signing key row.
    with_pg_pool(db.url(), |pool| async move {
        let key_rows: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM signing_key WHERE kid = 'es256-fixture' AND status = 'active'",
        )
        .fetch_one(&pool)
        .await
        .expect("query signing_key active row");
        assert_eq!(
            key_rows, 1,
            "signing_key must record active es256-fixture row"
        );
    });
}

#[test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL"]
fn postgres_pqc_mldsa65_and_es384_signing_key_persistence() {
    let db = DatabaseResetGuard::acquire();
    let dir = TempDir::new("e2e-pg-pqc");
    let keys_dir = dir.directory("keys");

    // Mint pure-Rust P-384 TLS leaf certificate, ML-DSA-65 active key, and
    // ES384 staged verify-only key at mode 0600.
    let (tls_cert_pem, tls_key_pem) =
        mint_p384_certificate("2025-01-01T00:00:00Z", "2035-01-01T00:00:00Z")
            .expect("mint P-384 TLS leaf certificate");
    let tls_cert_path = dir.write("tls-p384.pem", &tls_cert_pem, 0o600);
    let tls_key_path = dir.write("tls-p384.key", &tls_key_pem, 0o600);

    let mut mldsa_seed = [0_u8; 32];
    getrandom::fill(&mut mldsa_seed).expect("OS entropy for ML-DSA-65 seed");
    let mldsa_pem = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa65, mldsa_seed)
        .to_pkcs8_pem()
        .expect("encode ML-DSA-65 PKCS#8 PEM");
    let _mldsa_path = dir.write("keys/mldsa65-live.pem", mldsa_pem.as_str(), 0o600);

    let mut es384_scalar = [0_u8; 48];
    getrandom::fill(&mut es384_scalar).expect("OS entropy for ES384 scalar");
    let es384_pem = Es384SigningKey::from_scalar(es384_scalar)
        .expect("valid ES384 scalar")
        .to_pkcs8_pem()
        .expect("encode ES384 PKCS#8 PEM");
    let _es384_path = dir.write("keys/es384-verify.pem", es384_pem.as_str(), 0o600);

    let ports = probe_ports(1);
    let public_port = ports[0];
    let public_url = format!("https://127.0.0.1:{public_port}");
    let cfg_text = format!(
        r#"[server]
listen = "127.0.0.1:{public_port}"
issuer = "{public_url}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[store]
url_env = "PERSICA_DATABASE_URL"
max_connections = 8
acquire_timeout_seconds = 5
idle_timeout_seconds = 300
statement_timeout_seconds = 5

[keys]
directory = "{keys_dir}"
active = "mldsa65-live"
verify_only = ["es384-verify"]
accept_fixture_key = false

[tls]
certificate = "{tls_cert}"
key = "{tls_key}"
accept_fixture_key = false
"#,
        keys_dir = keys_dir.display(),
        tls_cert = tls_cert_path.display(),
        tls_key = tls_key_path.display(),
    );
    let cfg_path = dir.write("pqc-postgres.toml", &cfg_text, 0o600);

    let (ok, migrate_out) =
        run_persica_command(&["migrate", "--config"], &cfg_path, Some(db.url()));
    assert!(ok, "PQC migrate failed:\n{migrate_out}");
    assert!(
        migrate_out.contains("\"schema_version\":13"),
        "migrate must report schema_version=13:\n{migrate_out}"
    );

    let server = TestServer::builder()
        .binary(persica_binary())
        .config(&cfg_path)
        .env("PERSICA_DATABASE_URL", db.url())
        .spawn();
    assert_eq!(server.info().store, "postgres");

    // Verify RFC 9964 AKP (ML-DSA-65) and EC P-384 (ES384) JWKS and discovery over HTTP/2.
    let disc_resp = wire::get(
        &format!("{public_url}/.well-known/oauth-authorization-server"),
        Some(&tls_cert_path),
    )
    .expect("fetch PQC discovery");
    assert_eq!(disc_resp.status(), 200);
    let disc: Value = serde_json::from_slice(disc_resp.body()).expect("parse discovery JSON");
    assert_eq!(
        disc["id_token_signing_alg_values_supported"],
        serde_json::json!(["ML-DSA-65", "ES384"])
    );

    let jwks_resp = wire::get(&format!("{public_url}/oauth2/jwks"), Some(&tls_cert_path))
        .expect("fetch PQC JWKS");
    assert_eq!(jwks_resp.status(), 200);
    let jwks: Value = serde_json::from_slice(jwks_resp.body()).expect("parse JWKS JSON");
    let keys = jwks["keys"].as_array().expect("JWKS keys array");
    let mldsa_jwk = keys
        .iter()
        .find(|entry| entry["kid"].as_str() == Some("mldsa65-live"))
        .expect("mldsa65-live JWK present");
    assert_eq!(mldsa_jwk["kty"].as_str(), Some("AKP"));
    assert_eq!(mldsa_jwk["alg"].as_str(), Some("ML-DSA-65"));
    assert_eq!(mldsa_jwk["use"].as_str(), Some("sig"));
    assert!(
        mldsa_jwk["pub"]
            .as_str()
            .is_some_and(|pub_val| pub_val.len() > 2000),
        "AKP pub must carry encoded ML-DSA-65 public key"
    );
    for forbidden in ["crv", "x", "y", "d", "priv"] {
        assert!(
            mldsa_jwk.get(forbidden).is_none(),
            "AKP JWK must not contain {forbidden}"
        );
    }

    let es384_jwk = keys
        .iter()
        .find(|entry| entry["kid"].as_str() == Some("es384-verify"))
        .expect("es384-verify JWK present");
    assert_eq!(es384_jwk["kty"].as_str(), Some("EC"));
    assert_eq!(es384_jwk["crv"].as_str(), Some("P-384"));
    assert_eq!(es384_jwk["alg"].as_str(), Some("ES384"));

    // Verify signing_key rows in PostgreSQL.
    with_pg_pool(db.url(), |pool| async move {
        let mldsa_row: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM signing_key \
             WHERE kid = 'mldsa65-live' AND algorithm = 'ML-DSA-65' AND status = 'active'",
        )
        .fetch_one(&pool)
        .await
        .expect("query ML-DSA-65 signing_key row");
        assert_eq!(
            mldsa_row, 1,
            "signing_key must persist ML-DSA-65 active row"
        );

        let es384_row: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM signing_key \
             WHERE kid = 'es384-verify' AND algorithm = 'ES384' AND status = 'staged'",
        )
        .fetch_one(&pool)
        .await
        .expect("query ES384 signing_key row");
        assert_eq!(es384_row, 1, "signing_key must persist ES384 staged row");
    });
}
