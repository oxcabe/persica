//! Shared async port conformance and migration guard tests against a live
//! PostgreSQL instance.
//!
//! These tests are gated with `#[ignore]` so `cargo test --workspace --locked`
//! runs without a database, matching the live `interop` test (ADR 0014).
//! Under `cargo-nextest`, `.config/nextest.toml` assigns every test in this
//! binary to `[test-groups.postgres]` with `max-threads = 1` so live tests
//! never race on shared schema state. Under `cargo test`, pass
//! `--test-threads=1` to enforce the same serialization.
//!
//! Set `PERSICA_TEST_DATABASE_URL` to a writable empty PostgreSQL database and run:
//!
//! ```sh
//! cargo test -p persica-server --test postgres_conformance --locked -- --ignored --test-threads=1
//! ```

mod support;

use std::env;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use carozo::{
    AuditEvent, AuditQuery, AuditSink, AuditTrail, Challenge, ClientId, Creation, Issuer, KeyId,
    KeyStatus, Lifetime, ParHandleHash, ParLookup, ParStore, PrincipalName, PublicKey,
    PublicKeySet, PushedAuthorization, Redirect, ReplayJtiHash, ReplayJtiKind, ReplayOutcome,
    ReplayStore, Scope, Timestamp,
};
use http::header::{CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt as _;
use persica_server::acme::storage::{
    StoredAcmeAccount, StoredAcmeCertificate, StoredAcmeChallenge,
};
use persica_server::acme::{AcmeCryptoBox, AcmeStorage as _, PostgresAcmeStorage};
use persica_server::composition::{self, Adapters};
use persica_server::config::Config;
use persica_server::memory::{
    ATTEMPT_LIMIT, ATTEMPT_LOCKOUT_DURATION, MemoryAttemptLimiter, MemoryChallengeStore,
    MemoryClientRegistry, MemoryGrants, MemoryParStore, MemoryPrincipalDirectory,
    MemoryQuotaLimiter, MemoryRandomSource, MemoryReplayStore, MemorySessions,
};
use persica_server::postgres::{
    EXPECTED_SCHEMA_VERSION, KeySyncError, PostgresStore, PublicationRevisions, StoreError,
    migrator,
};
use persica_server::service::Routes;
use persica_testkit::conformance::{self, LazyFuturePorts};
use persica_testkit::scan;

/// Environment variable supplying the PostgreSQL connection URI for live tests.
const DATABASE_ENV: &str = "PERSICA_TEST_DATABASE_URL";

/// Builds a [`Config`] pointing `[store]` at [`DATABASE_ENV`] with `issuer`.
fn postgres_config(issuer: &str) -> Config {
    postgres_config_with_source(issuer, &format!("url_env = \"{DATABASE_ENV}\""))
}

/// Configures a connection source without changing the environment of other tests.
fn postgres_config_with_source(issuer: &str, source: &str) -> Config {
    let doc = format!(
        r#"
[server]
listen = "127.0.0.1:8080"
issuer = "{issuer}"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[store]
{source}
max_connections = 16
acquire_timeout_seconds = 5
idle_timeout_seconds = 300
statement_timeout_seconds = 5

[keys]
directory = "fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "fixtures/tls/dev-certificate.pem"
key = "fixtures/tls/dev-key.pem"
accept_fixture_key = true
"#
    );
    Config::parse(Path::new("postgres-test.toml"), &doc).expect("test config parses")
}

/// Ensures `PERSICA_TEST_DATABASE_URL` is configured when running ignored tests.
fn require_database_env() {
    assert!(
        env::var(DATABASE_ENV).is_ok_and(|value| !value.trim().is_empty()),
        "{DATABASE_ENV} must be set to a writable PostgreSQL URI before running ignored PostgreSQL tests"
    );
}

#[test]
fn embedded_migrations_include_0007_through_0013() {
    assert_eq!(EXPECTED_SCHEMA_VERSION, 13);
    let m = migrator();
    assert_eq!(m.migrations.len(), EXPECTED_SCHEMA_VERSION as usize);
    let migration_7 = m
        .migrations
        .iter()
        .find(|item| item.version == 7)
        .expect("migration 0007 is embedded");
    assert_eq!(migration_7.description, "client_invariants");
    let migration_8 = m
        .migrations
        .iter()
        .find(|item| item.version == 8)
        .expect("migration 0008 is embedded");
    assert_eq!(migration_8.description, "post_quantum_algorithms");
    let migration_9 = m
        .migrations
        .iter()
        .find(|item| item.version == 9)
        .expect("migration 0009 is embedded");
    assert_eq!(migration_9.description, "acme_tls");
    let migration_10 = m
        .migrations
        .iter()
        .find(|item| item.version == 10)
        .expect("migration 0010 is embedded");
    assert_eq!(migration_10.description, "workloads_nhi");
    let migration_11 = m
        .migrations
        .iter()
        .find(|item| item.version == 11)
        .expect("migration 0011 is embedded");
    assert_eq!(migration_11.description, "mcp_agents");
    let migration_12 = m
        .migrations
        .iter()
        .find(|item| item.version == 12)
        .expect("migration 0012 is embedded");
    assert_eq!(migration_12.description, "hardening_indexes_and_scopes");
    let migration_13 = m.iter().find(|item| item.version == 13).unwrap();
    assert_eq!(migration_13.description, "publication_revisions");
    let sql = include_str!("../migrations/0007_client_invariants.sql");
    assert!(
        sql.contains("client_credentials_requires_confidential_check"),
        "migration 0007 must define client_credentials_requires_confidential_check"
    );
    assert!(
        sql.contains("client_introspect_requires_confidential_check"),
        "migration 0007 must define client_introspect_requires_confidential_check"
    );
    assert!(
        sql.contains("client_refresh_token_consistency_check"),
        "migration 0007 must define client_refresh_token_consistency_check"
    );
    let sql_8 = include_str!("../migrations/0008_post_quantum_algorithms.sql");
    assert!(
        sql_8.contains("ML-DSA-65") && sql_8.contains("ES384"),
        "migration 0008 must admit ES384 and ML-DSA algorithms in signing_key"
    );
    let sql_9 = include_str!("../migrations/0009_acme_tls.sql");
    assert!(
        sql_9.contains("CREATE TABLE acme_account")
            && sql_9.contains("CREATE TABLE acme_certificate")
            && sql_9.contains("CREATE TABLE acme_challenge"),
        "migration 0009 must define acme_account, acme_certificate, and acme_challenge"
    );
    let sql_10 = include_str!("../migrations/0010_workloads_nhi.sql");
    assert!(
        sql_10.contains("CREATE TABLE trusted_issuer")
            && sql_10.contains("client_token_binding_exclusive_check")
            && sql_10.contains("grant_confirmation_exclusive_check")
            && sql_10.contains("idx_grant_active_client"),
        "migration 0010 must define trusted_issuer, mutual-exclusion checks, and idx_grant_active_client"
    );
    let sql_11 = include_str!("../migrations/0011_mcp_agents.sql");
    assert!(
        sql_11.contains("authorization_details_types")
            && sql_11.contains("parked_request_scope_or_rar_check")
            && sql_11.contains("grant_scope_or_rar_check")
            && sql_11.contains("'id_jag'"),
        "migration 0011 must define RAR columns, scope-or-RAR checks, and id_jag grant"
    );
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL instance in PERSICA_TEST_DATABASE_URL"]
async fn readiness_rejects_read_only_transactions_and_recovers_on_writable_reconnect() {
    require_database_env();
    let issuer = "https://127.0.0.1:8080";
    let config = postgres_config(issuer);
    let writable = config.store().unwrap();
    PostgresStore::migrate(writable, config.issuer())
        .await
        .unwrap();

    // Restrict only this pool. Other tests share the same database and role.
    let url = carozo::Secret::new(env::var(DATABASE_ENV).unwrap());
    let base = url.expose().trim();
    let separator = if base.contains('?') { '&' } else { '?' };
    let read_only = carozo::Secret::new(format!(
        "{base}{separator}options[default_transaction_read_only]=on"
    ));
    let dir = support::TempDir::new("postgres-read-only");
    let path = dir.write("store.url", read_only.expose(), 0o600);
    let restricted =
        postgres_config_with_source(issuer, &format!("url_file = \"{}\"", path.display()));
    let store = PostgresStore::connect(restricted.store().unwrap(), config.issuer())
        .await
        .expect("read-only connections can verify the schema and issuer");
    assert!(store.publication_revisions().await.is_err());
    assert!(store.signing_revisions().await.is_err());
    assert!(store.signing_keys().await.is_err());
    store.close().await;

    let store = PostgresStore::connect(writable, config.issuer())
        .await
        .unwrap();
    store
        .publication_revisions()
        .await
        .expect("writable connection is ready");
    store.close().await;
}

/// Appends a fixture event and leaves the transaction open to test cursor visibility.
async fn insert_audit_event(conn: &mut sqlx::PgConnection, now: Timestamp) -> u64 {
    let seq: i64 = sqlx::query_scalar(
        "INSERT INTO audit_event (recorded_at, event_kind, fields) \
         VALUES ($1, 'client_refused', '{}') RETURNING seq",
    )
    .bind(now.as_millis())
    .fetch_one(conn)
    .await
    .unwrap();
    u64::try_from(seq).unwrap()
}

/// Waits for PostgreSQL to confirm contention on this writer's lock.
async fn wait_for_blocked_request(conn: &mut sqlx::PgConnection) {
    while !sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM pg_locks WHERE NOT granted \
          AND pg_backend_pid() = ANY(pg_blocking_pids(pid)))",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap()
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL instance in PERSICA_TEST_DATABASE_URL"]
async fn audit_cursor_cannot_advance_past_an_uncommitted_trail() {
    require_database_env();
    let config = postgres_config("https://127.0.0.1:8080");
    let cfg = config.store().unwrap();
    PostgresStore::migrate(cfg, config.issuer()).await.unwrap();
    let store = PostgresStore::connect(cfg, config.issuer()).await.unwrap();

    // Keep the first trail open while the store tries to append a second one.
    let pool = sqlx::PgPool::connect(&env::var(DATABASE_ENV).unwrap())
        .await
        .unwrap();
    let mut first = pool.begin().await.unwrap();
    sqlx::query(
        "SELECT pg_advisory_xact_lock(hashtext('persica.audit'), 'audit_event'::regclass::int)",
    )
    .execute(&mut *first)
    .await
    .unwrap();
    let now = Timestamp::from_millis(1_700_000_100_000);
    let first_seq = insert_audit_event(&mut first, now).await;
    let page = AuditQuery::new(Some(first_seq - 1), None, None, None, 2).unwrap();
    let mut trail = AuditTrail::empty();
    trail.push(AuditEvent::admin_auth_failed());
    let mut second = store.record(now, trail);

    tokio::select! {
        result = &mut second => panic!("second writer returned {result:?} before the first commit"),
        () = tokio::time::sleep(Duration::from_secs(3)) => panic!("no writer requested the lock"),
        () = wait_for_blocked_request(&mut first) => {}
    }
    assert!(store.query(page).await.unwrap().records.is_empty());

    // The waiting writer must not reserve a sequence number between these events.
    let last_seq = insert_audit_event(&mut first, now).await;
    first.commit().await.unwrap();
    second.await.unwrap();

    let older = store.query(page).await.unwrap();
    assert_eq!(older.records.len(), 2);
    assert_eq!(older.records[0].seq, first_seq);
    assert_eq!(older.records[1].seq, last_seq);
    assert_eq!(older.next_cursor, Some(last_seq));
    let next = AuditQuery::new(older.next_cursor, None, None, None, 2).unwrap();
    let newer = store.query(next).await.unwrap();
    assert_eq!(newer.records.len(), 1);
    assert_eq!(newer.records[0].event, "admin_auth_failed");
    assert_eq!(newer.next_cursor, None);
    store.close().await;
    pool.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires a live PostgreSQL instance in PERSICA_TEST_DATABASE_URL"]
async fn postgres_migration_guards_and_dual_adapter_conformance_pass() {
    require_database_env();

    let issuer_a = "https://127.0.0.1:8080";
    let issuer_b = "https://other.example.test";
    let config_a = postgres_config(issuer_a);
    let config_b = postgres_config(issuer_b);
    let store_cfg = config_a.store().expect("store configured");

    // 1. Connecting to an unmigrated database must fail closed.
    let before = PostgresStore::connect(store_cfg, config_a.issuer()).await;
    if let Err(error) = before {
        assert!(
            matches!(error, StoreError::PendingMigrations { .. }),
            "unexpected pre-migration refusal: {error:?}"
        );
        assert!(error.to_string().contains("persica migrate"), "{error}");
    }

    // 2. Running migrate installs the schema and binds the issuer; a second run
    //    is idempotent with zero newly applied migrations.
    let first = PostgresStore::migrate(store_cfg, config_a.issuer())
        .await
        .expect("initial migration succeeds");
    assert_eq!(first.issuer, issuer_a);
    assert!(first.total_migrations >= EXPECTED_SCHEMA_VERSION as usize);
    assert_eq!(first.schema_version, EXPECTED_SCHEMA_VERSION);

    let second = PostgresStore::migrate(store_cfg, config_a.issuer())
        .await
        .expect("repeated migration is idempotent");
    assert_eq!(second.newly_applied, 0);
    assert_eq!(second.issuer, issuer_a);

    // 3. A different issuer must be refused by both migrate and connect.
    let wrong_issuer = Issuer::parse(issuer_b).expect("valid issuer");
    let migrate_refused = PostgresStore::migrate(store_cfg, &wrong_issuer)
        .await
        .expect_err("migrate refuses mismatched issuer");
    assert!(
        matches!(migrate_refused, StoreError::IssuerMismatch { .. }),
        "{migrate_refused:?}"
    );
    let connect_refused = PostgresStore::connect(config_b.store().unwrap(), config_b.issuer())
        .await
        .expect_err("connect refuses mismatched issuer");
    assert!(
        matches!(connect_refused, StoreError::IssuerMismatch { .. }),
        "{connect_refused:?}"
    );

    // 4. Connect cleanly and read the revisions before the port conformance suites.
    let store = PostgresStore::connect(store_cfg, config_a.issuer())
        .await
        .expect("connect succeeds after migration");
    store
        .publication_revisions()
        .await
        .expect("the live store can publish metadata");

    let source = MemoryRandomSource::new();
    let now = Timestamp::from_millis(1_700_000_000_000);
    conformance::clients(&store, &store, &[], now).await;
    conformance::principals(&store, &store, &store, &store, &store, &[], now).await;
    conformance::sessions(&store, &source, now).await;
    conformance::challenge_store(&store, now).await;
    conformance::par_store(&store, now).await;
    conformance::attempt_limiter(
        &store,
        PrincipalName::parse("demo").expect("valid principal name"),
        ATTEMPT_LIMIT,
        ATTEMPT_LOCKOUT_DURATION,
        now,
    )
    .await;
    let custom_lockout = carozo::LockoutPolicy::new(
        3,
        carozo::Lifetime::from_millis(10_000),
        carozo::Lifetime::from_millis(45_000),
    )
    .expect("valid custom lockout policy");
    let custom_store = store.with_lockout(custom_lockout);
    conformance::attempt_limiter_with_policy(
        &custom_store,
        PrincipalName::parse("custom-pg-demo").expect("valid principal name"),
        custom_lockout,
        now,
    )
    .await;
    conformance::grants(&store, &source).await;
    conformance::replay_store(&store, now).await;
    conformance::audit_sink(&store, now).await;
    conformance::trusted_issuers(&store, &store, now).await;
    let quota = MemoryQuotaLimiter::new();
    conformance::quota_limiter(&quota, now).await;
    conformance::assert_lazy_future_conformance(
        LazyFuturePorts {
            client_lookup: &store,
            client_admin: &store,
            principal_lookup: &store,
            principal_admin: &store,
            totp: &store,
            passkeys: &store,
            sessions: &store,
            challenges: &store,
            par: &store,
            grants: &store,
            replay: &store,
            limiter: &store,
            trusted_issuer_lookup: &store,
            trusted_issuer_admin: &store,
            quota: &quota,
        },
        ATTEMPT_LIMIT,
        now,
    )
    .await;

    // 4a. Verify migration 0007 CHECK constraints enforce client invariants directly in SQL.
    let db_url = env::var(DATABASE_ENV).expect("database URL is set");
    let check_pool = sqlx::PgPool::connect(&db_url)
        .await
        .expect("direct SQL check pool connects");

    let cc_public_err = sqlx::query(
        "INSERT INTO client (
             client_id, client_type, redirect_uris, scopes, audience,
             auth_method, grant_types, issue_refresh_tokens, created_at
         ) VALUES (
             'check-cc-public', 'web', ARRAY[]::TEXT[], 'api:read', ARRAY['https://api.example'],
             'none', ARRAY['client_credentials'], FALSE, 1700000000000
         )",
    )
    .execute(&check_pool)
    .await
    .expect_err("public client_credentials must fail CHECK constraint");
    assert!(
        cc_public_err
            .to_string()
            .contains("client_credentials_requires_confidential_check"),
        "expected client_credentials_requires_confidential_check, got: {cc_public_err}"
    );

    let introspect_public_err = sqlx::query(
        "INSERT INTO client (
             client_id, client_type, redirect_uris, scopes, audience,
             auth_method, grant_types, issue_refresh_tokens, introspect_audiences, created_at
         ) VALUES (
             'check-introspect-public', 'web', ARRAY['https://app.example/cb'], 'api:read', ARRAY['https://api.example'],
             'none', ARRAY['authorization_code'], FALSE, ARRAY['https://api.example'], 1700000000000
         )",
    )
    .execute(&check_pool)
    .await
    .expect_err("public introspect_audiences must fail CHECK constraint");
    assert!(
        introspect_public_err
            .to_string()
            .contains("client_introspect_requires_confidential_check"),
        "expected client_introspect_requires_confidential_check, got: {introspect_public_err}"
    );

    let refresh_mismatch_err = sqlx::query(
        "INSERT INTO client (
             client_id, client_type, redirect_uris, scopes, audience,
             auth_method, grant_types, issue_refresh_tokens, created_at
         ) VALUES (
             'check-refresh-mismatch', 'web', ARRAY['https://app.example/cb'], 'api:read', ARRAY['https://api.example'],
             'none', ARRAY['authorization_code', 'refresh_token'], FALSE, 1700000000000
         )",
    )
    .execute(&check_pool)
    .await
    .expect_err("mismatched issue_refresh_tokens must fail CHECK constraint");
    assert!(
        refresh_mismatch_err
            .to_string()
            .contains("client_refresh_token_consistency_check"),
        "expected client_refresh_token_consistency_check, got: {refresh_mismatch_err}"
    );

    // 4a-ii. Verify migration 0010 CHECK constraints enforce mTLS/DPoP exclusivity
    // and trusted_issuer key-source exclusivity directly in SQL.
    let binding_conflict_err = sqlx::query(
        "INSERT INTO client (
             client_id, client_type, redirect_uris, scopes, audience,
             auth_method, grant_types, issue_refresh_tokens,
             dpop_bound_access_tokens, tls_client_certificate_bound_access_tokens, created_at
         ) VALUES (
             'check-binding-conflict', 'web', ARRAY['https://app.example/cb'], 'api:read', ARRAY['https://api.example'],
             'none', ARRAY['authorization_code'], FALSE, TRUE, TRUE, 1700000000000
         )",
    )
    .execute(&check_pool)
    .await
    .expect_err("combining DPoP and mTLS token binding must fail CHECK constraint");
    assert!(
        binding_conflict_err
            .to_string()
            .contains("client_token_binding_exclusive_check"),
        "expected client_token_binding_exclusive_check, got: {binding_conflict_err}"
    );

    let grant_cnf_conflict_err = sqlx::query(
        "INSERT INTO \"grant\" (
             grant_id, client_id, principal_id, scopes, audience,
             grant_kind, subject_kind, dpop_jkt, cert_thumbprint, issued_at
         ) VALUES (
             decode('0102030405060708090a0b0c0d0e0f10', 'hex'), 'check-client', 'check-sub',
             'api:read', ARRAY['https://api.example'],
             'authorization_code', 'principal', 'dpop-jkt-val', 'cert-x5t-val', 1700000000000
         )",
    )
    .execute(&check_pool)
    .await
    .expect_err("combining dpop_jkt and cert_thumbprint on grant must fail CHECK constraint");
    assert!(
        grant_cnf_conflict_err
            .to_string()
            .contains("grant_confirmation_exclusive_check"),
        "expected grant_confirmation_exclusive_check, got: {grant_cnf_conflict_err}"
    );

    let issuer_key_source_err = sqlx::query(
        "INSERT INTO trusted_issuer (
             id, issuer_url, key_source_kind, jwks_uri, static_jwks_json,
             allowed_algorithms, accepted_audiences, allowed_grants, allowed_scopes,
             subject_rules_json, replay_policy, max_token_age_ms, enabled, updated_at_ms
         ) VALUES (
             'check-ti-conflict', 'https://conflict.issuer.example', 'jwks_uri',
             'https://conflict.issuer.example/jwks', '{\"keys\":[]}'::jsonb,
             ARRAY['ES256'], ARRAY['https://iam.example'],
             ARRAY['jwt_bearer'], ARRAY['api:read'],
             '[{\"kind\":\"any\"}]'::jsonb, 'require_unique_jti', 60000, TRUE, 1700000000000
         )",
    )
    .execute(&check_pool)
    .await
    .expect_err(
        "trusted_issuer with both jwks_uri and static_jwks_json must fail CHECK constraint",
    );
    assert!(
        issuer_key_source_err
            .to_string()
            .contains("trusted_issuer_key_source_exclusive_check"),
        "expected trusted_issuer_key_source_exclusive_check, got: {issuer_key_source_err}"
    );

    let issuer_bad_grant_err = sqlx::query(
        "INSERT INTO trusted_issuer (
             id, issuer_url, key_source_kind, jwks_uri, static_jwks_json,
             allowed_algorithms, accepted_audiences, allowed_grants, allowed_scopes,
             subject_rules_json, replay_policy, max_token_age_ms, enabled, updated_at_ms
         ) VALUES (
             'check-ti-bad-grant', 'https://badgrant.issuer.example', 'jwks_uri',
             'https://badgrant.issuer.example/jwks', NULL,
             ARRAY['ES256'], ARRAY['https://iam.example'],
             ARRAY['unknown_grant'], ARRAY['api:read'],
             '[{\"kind\":\"any\"}]'::jsonb, 'require_unique_jti', 60000, TRUE, 1700000000000
         )",
    )
    .execute(&check_pool)
    .await
    .expect_err("trusted_issuer with unknown allowed_grants token must fail CHECK constraint");
    assert!(
        issuer_bad_grant_err
            .to_string()
            .contains("trusted_issuer_allowed_grants_check"),
        "expected trusted_issuer_allowed_grants_check, got: {issuer_bad_grant_err}"
    );

    let public_quota_err = sqlx::query(
        "INSERT INTO client (
             client_id, client_type, redirect_uris, scopes, audience,
             auth_method, grant_types, issue_refresh_tokens,
             tokens_per_minute, created_at
         ) VALUES (
             'check-public-quota', 'web', ARRAY['https://app.example/cb'], 'api:read', ARRAY['https://api.example'],
             'none', ARRAY['authorization_code'], FALSE, 30, 1700000000000
         )",
    )
    .execute(&check_pool)
    .await
    .expect_err("public client with tokens_per_minute must fail CHECK constraint");
    assert!(
        public_quota_err
            .to_string()
            .contains("client_public_quota_unsupported_check"),
        "expected client_public_quota_unsupported_check, got: {public_quota_err}"
    );

    let issuer_empty_scopes_err = sqlx::query(
        "INSERT INTO trusted_issuer (
             id, issuer_url, key_source_kind, jwks_uri, static_jwks_json,
             allowed_algorithms, accepted_audiences, allowed_grants, allowed_scopes,
             subject_rules_json, replay_policy, max_token_age_ms, enabled, updated_at_ms
         ) VALUES (
             'check-ti-empty-scopes', 'https://empty-scopes.issuer.example', 'jwks_uri',
             'https://empty-scopes.issuer.example/jwks', NULL,
             ARRAY['ES256'], ARRAY['https://iam.example'],
             ARRAY['jwt_bearer'], ARRAY[]::TEXT[],
             '[{\"kind\":\"any\"}]'::jsonb, 'require_unique_jti', 60000, TRUE, 1700000000000
         )",
    )
    .execute(&check_pool)
    .await
    .expect_err("trusted_issuer with empty allowed_scopes must fail CHECK constraint");
    assert!(
        issuer_empty_scopes_err
            .to_string()
            .contains("trusted_issuer_allowed_scopes_check"),
        "expected trusted_issuer_allowed_scopes_check, got: {issuer_empty_scopes_err}"
    );
    check_pool.close().await;

    // 5. Pruning expired ephemeral rows removes expired sessions, parked
    //    requests, and attempt windows without failing.
    let far_future = Timestamp::from_millis(1_900_000_000_000);
    let pruned = store
        .prune_expired(far_future)
        .await
        .expect("prune_expired succeeds");
    assert!(
        pruned.parked_requests + pruned.sessions + pruned.attempt_windows > 0,
        "conformance run leaves expired ephemeral rows that pruning reclaims"
    );

    store.close().await;
}

/// Builds a [`Routes`] instance backed by `config/postgres.example.toml` with
/// `[store].url_env` pointing at [`DATABASE_ENV`].
async fn build_postgres_routes() -> (Routes, Arc<PostgresStore>) {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let raw = std::fs::read_to_string(repo_root.join("config/postgres.example.toml"))
        .expect("postgres example config exists");
    let config_text = raw
        .replace(
            "directory = \"fixtures/keys\"",
            &format!(
                "directory = \"{}\"",
                repo_root.join("fixtures/keys").display()
            ),
        )
        .replace(
            "certificate = \"fixtures/tls/dev-certificate.pem\"",
            &format!(
                "certificate = \"{}\"",
                repo_root.join("fixtures/tls/dev-certificate.pem").display()
            ),
        )
        .replace(
            "key = \"fixtures/tls/dev-key.pem\"",
            &format!(
                "key = \"{}\"",
                repo_root.join("fixtures/tls/dev-key.pem").display()
            ),
        )
        .replace(
            "verifier = \"fixtures/credentials/demo.phc\"",
            &format!(
                "verifier = \"{}\"",
                repo_root.join("fixtures/credentials/demo.phc").display()
            ),
        )
        .replace(
            "secret_verifier = \"fixtures/credentials/sample-confidential.sha256\"",
            &format!(
                "secret_verifier = \"{}\"",
                repo_root
                    .join("fixtures/credentials/sample-confidential.sha256")
                    .display()
            ),
        )
        .replace(
            "token_verifier = \"fixtures/credentials/admin-token.sha256\"",
            &format!(
                "token_verifier = \"{}\"",
                repo_root
                    .join("fixtures/credentials/admin-token.sha256")
                    .display()
            ),
        )
        .replace(
            "url_env = \"PERSICA_DATABASE_URL\"",
            &format!("url_env = \"{DATABASE_ENV}\""),
        );
    let config =
        Config::parse(Path::new("postgres-routes.toml"), &config_text).expect("config parses");
    let adapters = Adapters::connect_from_config(&config, composition::system_clock)
        .await
        .expect("postgres adapters connect");
    let store = adapters.store().cloned().expect("postgres store present");
    let (routes, _) = Routes::from_config(&config, adapters)
        .await
        .expect("routes build");
    (routes, store)
}

/// Extracts `name=value` cookie pairs from `Set-Cookie` headers into a `Cookie`
/// header value.
fn cookie_pairs(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|raw| raw.split(';').next())
        .map(str::to_owned)
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a live PostgreSQL instance in PERSICA_TEST_DATABASE_URL"]
async fn live_authorization_and_code_exchange_survive_store_restarts_and_readyz_tracks_store() {
    require_database_env();

    // Ensure schema is migrated.
    let cfg = postgres_config("https://127.0.0.1:8080");
    PostgresStore::migrate(cfg.store().unwrap(), cfg.issuer())
        .await
        .expect("migrate succeeds");

    // Process 1: verify /readyz, start authorization, and submit sign-in.
    let (routes_1, store_1) = build_postgres_routes().await;
    let ready = routes_1.answer(Method::GET, "/readyz").await;
    assert_eq!(ready.status(), StatusCode::OK);
    let ready_bytes = ready.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        ready_bytes.as_ref(),
        b"{\"status\":\"ready\",\"checks\":{\"signing\":\"ok\",\"store\":\"ok\"}}"
    );

    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let query = format!(
        "/oauth2/authorize?response_type=code&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &scope=example%3Aread&state=restart-state-1\
         &code_challenge={challenge}&code_challenge_method=S256"
    );
    let auth_resp = routes_1.answer(Method::GET, &query).await;
    assert_eq!(auth_resp.status(), StatusCode::OK);
    let sign_in_cookies = cookie_pairs(auth_resp.headers());
    let sign_in_html = String::from_utf8(
        auth_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8 html");
    let handle = scan::hidden_field(sign_in_html.as_bytes(), "handle")
        .expect("request handle")
        .to_owned();

    let mut sign_in_headers = HeaderMap::new();
    sign_in_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    sign_in_headers.insert(
        COOKIE,
        HeaderValue::from_str(&sign_in_cookies.join("; ")).unwrap(),
    );
    let sign_in_body =
        format!("handle={handle}&username=demo&password=demo-password-for-development");
    let consent_resp = routes_1
        .answer_with(
            Method::POST,
            "/oauth2/authorize",
            sign_in_headers,
            Bytes::from(sign_in_body),
        )
        .await;
    assert_eq!(consent_resp.status(), StatusCode::OK);
    let consent_cookies = cookie_pairs(consent_resp.headers());
    let consent_html = String::from_utf8(
        consent_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .expect("utf8 html");
    let consent_handle = scan::hidden_field(consent_html.as_bytes(), "handle")
        .expect("consent handle")
        .to_owned();

    // Simulate process restart #1 mid-authorization: close pool and drop Routes 1.
    store_1.close().await;
    drop(routes_1);

    // Process 2: approve consent using the handle and cookies from Process 1.
    let (routes_2, store_2) = build_postgres_routes().await;
    let mut consent_headers = HeaderMap::new();
    consent_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    consent_headers.insert(
        COOKIE,
        HeaderValue::from_str(&consent_cookies.join("; ")).unwrap(),
    );
    let approve_resp = routes_2
        .answer_with(
            Method::POST,
            "/oauth2/authorize",
            consent_headers,
            Bytes::from(format!("handle={consent_handle}&decision=approve")),
        )
        .await;
    assert_eq!(approve_resp.status(), StatusCode::SEE_OTHER);
    let location = approve_resp
        .headers()
        .get(LOCATION)
        .expect("redirect location")
        .to_str()
        .unwrap();
    let code = scan::parameter(location, "code").expect("authorization code");
    assert_eq!(
        scan::parameter(location, "state").as_deref(),
        Some("restart-state-1")
    );

    // Simulate process restart #2 between code issuance and token exchange.
    store_2.close().await;
    drop(routes_2);

    // Process 3: exchange the code, verify replay refusal, and verify /readyz
    // transitions to 503 when the pool closes.
    let (routes_3, store_3) = build_postgres_routes().await;
    let mut token_headers = HeaderMap::new();
    token_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    let token_body = format!(
        "grant_type=authorization_code&code={code}&client_id=sample-app\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
         &code_verifier={verifier}"
    );
    let token_resp = routes_3
        .answer_with(
            Method::POST,
            "/oauth2/token",
            token_headers.clone(),
            Bytes::from(token_body.clone()),
        )
        .await;
    assert_eq!(token_resp.status(), StatusCode::OK);
    let token_json: serde_json::Value =
        serde_json::from_slice(&token_resp.into_body().collect().await.unwrap().to_bytes())
            .expect("json token response");
    assert_eq!(token_json["token_type"], "Bearer");
    assert!(
        token_json["access_token"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // Replay must fail with invalid_grant.
    let replay_resp = routes_3
        .answer_with(
            Method::POST,
            "/oauth2/token",
            token_headers,
            Bytes::from(token_body),
        )
        .await;
    assert_eq!(replay_resp.status(), StatusCode::BAD_REQUEST);
    let replay_json: serde_json::Value =
        serde_json::from_slice(&replay_resp.into_body().collect().await.unwrap().to_bytes())
            .expect("json denial");
    assert_eq!(replay_json["error"], "invalid_grant");

    // Closing the store pool makes /readyz report 503 store unavailable.
    store_3.close().await;
    let unready = routes_3.answer(Method::GET, "/readyz").await;
    assert_eq!(unready.status(), StatusCode::SERVICE_UNAVAILABLE);
    let unready_bytes = unready.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(
        unready_bytes.as_ref(),
        b"{\"status\":\"unready\",\"checks\":{\"signing\":\"ok\",\"store\":\"unavailable\"}}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_adapters_satisfy_split_port_conformance() {
    let now = Timestamp::from_millis(1_700_000_000_000);
    let clients =
        MemoryClientRegistry::new(std::iter::empty()).expect("empty memory client registry");
    let principals =
        MemoryPrincipalDirectory::new(std::iter::empty()).expect("empty principal directory");
    let sessions = MemorySessions::new();
    let challenges = MemoryChallengeStore::new();
    let par = MemoryParStore::new();
    let grants = MemoryGrants::new();
    let replay = MemoryReplayStore::new();
    let limiter = MemoryAttemptLimiter::new();
    let source = MemoryRandomSource::new();

    conformance::clients(&clients, &clients, &[], now).await;
    conformance::principals(
        &principals,
        &principals,
        &principals,
        &principals,
        &principals,
        &[],
        now,
    )
    .await;
    conformance::sessions(&sessions, &source, now).await;
    conformance::challenge_store(&challenges, now).await;
    conformance::par_store(&par, now).await;
    conformance::grants(&grants, &source).await;
    conformance::replay_store(&replay, now).await;
    let trusted_issuers =
        persica_server::memory::MemoryTrustedIssuerRegistry::new(std::iter::empty())
            .expect("empty issuer registry");
    let quota = MemoryQuotaLimiter::new();
    conformance::trusted_issuers(&trusted_issuers, &trusted_issuers, now).await;
    conformance::quota_limiter(&quota, now).await;
    conformance::assert_lazy_future_conformance(
        LazyFuturePorts {
            client_lookup: &clients,
            client_admin: &clients,
            principal_lookup: &principals,
            principal_admin: &principals,
            totp: &principals,
            passkeys: &principals,
            sessions: &sessions,
            challenges: &challenges,
            par: &par,
            grants: &grants,
            replay: &replay,
            limiter: &limiter,
            trusted_issuer_lookup: &trusted_issuers,
            trusted_issuer_admin: &trusted_issuers,
            quota: &quota,
        },
        ATTEMPT_LIMIT,
        now,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a live PostgreSQL instance in PERSICA_TEST_DATABASE_URL"]
async fn postgres_prune_expired_removes_expired_par_and_replay_jti_preserving_live_rows() {
    require_database_env();

    let cfg = postgres_config("https://127.0.0.1:8080");
    let store_cfg = cfg.store().expect("store configured");
    PostgresStore::migrate(store_cfg, cfg.issuer())
        .await
        .expect("migrate succeeds");
    let store = PostgresStore::connect(store_cfg, cfg.issuer())
        .await
        .expect("connect succeeds");

    let prune_now = Timestamp::from_millis(1_750_000_000_000);
    let insert_at = Timestamp::from_millis(prune_now.as_millis() - 10_000);
    let expired_before = Timestamp::from_millis(prune_now.as_millis() - 1);
    let live_until = Timestamp::from_millis(prune_now.as_millis() + 60_000);
    let later = Timestamp::from_millis(live_until.as_millis() + 1);

    let client = carozo::ClientIdentifier::from(
        ClientId::parse("pg-prune-client").expect("valid client id"),
    );
    let pushed = PushedAuthorization::new(
        client.clone(),
        Redirect::parse_stored("https://prune.example.test/cb").expect("valid redirect"),
        carozo::GrantedPermissions::from_scope(
            Scope::parse("openid example:read").expect("valid scope"),
        )
        .expect("non-empty scope"),
        Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").expect("valid challenge"),
    );

    let expired_par = ParHandleHash::from_bytes([0xe1_u8; 32]);
    let live_par = ParHandleHash::from_bytes([0xe2_u8; 32]);
    assert_eq!(
        store
            .store_par(expired_par.clone(), pushed.clone(), insert_at, prune_now)
            .await
            .expect("storing expired PAR succeeds"),
        Creation::Created
    );
    assert_eq!(
        store
            .store_par(live_par.clone(), pushed.clone(), insert_at, live_until)
            .await
            .expect("storing live PAR succeeds"),
        Creation::Created
    );

    let expired_ca_jti = ReplayJtiHash::from_bytes([0xe3_u8; 32]);
    let expired_dpop_jti = ReplayJtiHash::from_bytes([0xe4_u8; 32]);
    let live_ca_jti = ReplayJtiHash::from_bytes([0xe5_u8; 32]);
    let live_dpop_jti = ReplayJtiHash::from_bytes([0xe6_u8; 32]);

    assert_eq!(
        store
            .consume_replay_jti(
                ReplayJtiKind::ClientAssertion,
                expired_ca_jti,
                insert_at,
                expired_before,
            )
            .await
            .expect("inserting expired client_assertion jti succeeds"),
        ReplayOutcome::Accepted
    );
    assert_eq!(
        store
            .consume_replay_jti(
                ReplayJtiKind::DpopProof,
                expired_dpop_jti,
                insert_at,
                prune_now,
            )
            .await
            .expect("inserting boundary-expired dpop_proof jti succeeds"),
        ReplayOutcome::Accepted
    );
    assert_eq!(
        store
            .consume_replay_jti(
                ReplayJtiKind::ClientAssertion,
                live_ca_jti,
                insert_at,
                live_until,
            )
            .await
            .expect("inserting live client_assertion jti succeeds"),
        ReplayOutcome::Accepted
    );
    assert_eq!(
        store
            .consume_replay_jti(
                ReplayJtiKind::DpopProof,
                live_dpop_jti,
                insert_at,
                live_until,
            )
            .await
            .expect("inserting live dpop_proof jti succeeds"),
        ReplayOutcome::Accepted
    );

    // Prune at `prune_now`: expired rows are physically deleted, live rows survive.
    let report = store
        .prune_expired(prune_now)
        .await
        .expect("prune_expired succeeds");
    assert!(
        report.par_requests >= 1,
        "prune_expired must remove at least the expired par_request row, got {report:?}"
    );
    assert!(
        report.replay_jtis >= 2,
        "prune_expired must remove at least the two expired replay_jti rows, got {report:?}"
    );

    // Physical deletion of `expired_par` allows re-inserting the exact same digest.
    assert_eq!(
        store
            .store_par(expired_par.clone(), pushed.clone(), prune_now, live_until)
            .await
            .expect("re-inserting pruned PAR handle answers without a fault"),
        Creation::Created,
        "expired par_request row must be deleted by prune_expired"
    );

    // Live PAR row survived pruning: duplicate insert fails, and consume returns the payload.
    assert_eq!(
        store
            .store_par(live_par.clone(), pushed.clone(), prune_now, live_until)
            .await
            .expect("duplicate check on surviving live PAR answers without a fault"),
        Creation::Duplicate,
        "live par_request row must survive prune_expired"
    );
    assert_eq!(
        store
            .consume_par(live_par, client.clone(), prune_now)
            .await
            .expect("consuming surviving live PAR answers without a fault"),
        ParLookup::Found(Box::new(pushed)),
        "live par_request row must remain consumable after prune_expired"
    );

    // Live replay_jti rows survived pruning and still reject replays at `prune_now`.
    assert_eq!(
        store
            .consume_replay_jti(
                ReplayJtiKind::ClientAssertion,
                live_ca_jti,
                prune_now,
                later,
            )
            .await
            .expect("replay check on surviving ClientAssertion jti succeeds"),
        ReplayOutcome::Replayed,
        "live ClientAssertion replay_jti row must survive prune_expired"
    );
    assert_eq!(
        store
            .consume_replay_jti(ReplayJtiKind::DpopProof, live_dpop_jti, prune_now, later)
            .await
            .expect("replay check on surviving DpopProof jti succeeds"),
        ReplayOutcome::Replayed,
        "live DpopProof replay_jti row must survive prune_expired"
    );

    // Advancing past `live_until` lets prune_expired clean up the remaining test rows.
    let cleanup_report = store
        .prune_expired(later)
        .await
        .expect("cleanup prune_expired succeeds");
    assert!(
        cleanup_report.par_requests >= 1 && cleanup_report.replay_jtis >= 2,
        "cleanup prune_expired must reclaim the remaining expired par_request and replay_jti rows, got {cleanup_report:?}"
    );

    store.close().await;
}

#[tokio::test]
#[ignore = "requires PERSICA_TEST_DATABASE_URL pointing at a live PostgreSQL instance"]
async fn postgres_acme_storage_round_trip_leases_and_pruning() {
    require_database_env();
    let issuer = "https://127.0.0.1:8080";
    let config = postgres_config(issuer);
    let store_config = config.store().expect("[store] configured");

    PostgresStore::migrate(store_config, config.issuer())
        .await
        .expect("migration succeeds");
    let store = PostgresStore::connect(store_config, config.issuer())
        .await
        .expect("connect succeeds");

    let master_key = [0x42_u8; 32];
    let crypto = Arc::new(AcmeCryptoBox::from_raw_key(master_key, issuer));
    let acme = PostgresAcmeStorage::from_store(&store, crypto);
    let wrong_issuer_crypto = Arc::new(AcmeCryptoBox::from_raw_key(
        master_key,
        "https://other.example",
    ));
    let wrong_issuer_acme = PostgresAcmeStorage::from_store(&store, wrong_issuer_crypto);

    let dir_url = "https://acme.test.example/directory";
    let account = StoredAcmeAccount {
        directory_url: dir_url.to_owned(),
        account_url: "https://acme.test.example/acct/1".to_owned(),
        key_pem: zeroize::Zeroizing::new(
            "-----BEGIN PRIVATE KEY-----\nACCOUNT-KEY-MATERIAL\n-----END PRIVATE KEY-----\n"
                .to_owned(),
        ),
    };
    acme.save_account(&account)
        .await
        .expect("save encrypted ACME account");
    let loaded_account = acme
        .load_account(dir_url)
        .await
        .expect("load encrypted ACME account")
        .expect("ACME account exists");
    assert_eq!(loaded_account.account_url, account.account_url);
    assert_eq!(*loaded_account.key_pem, *account.key_pem);
    assert!(
        wrong_issuer_acme.load_account(dir_url).await.is_err(),
        "wrong issuer AAD must fail AEAD decryption of acme_account"
    );

    let domain = "auth.acme-pg-test.example";
    let now = Timestamp::from_millis(1_800_000_000_000);
    let lease_until = Timestamp::from_millis(1_800_000_120_000);
    let after_lease = Timestamp::from_millis(1_800_000_180_000);
    let lease_ttl_ms = 120_000;

    assert!(
        acme.try_acquire_lease(domain, "node-a", now, lease_ttl_ms)
            .await
            .expect("node-a acquires lease")
    );
    assert!(
        !acme
            .try_acquire_lease(domain, "node-b", now, lease_ttl_ms)
            .await
            .expect("node-b blocked by active lease")
    );
    assert!(
        acme.try_acquire_lease(domain, "node-b", after_lease, lease_ttl_ms)
            .await
            .expect("node-b takes over expired lease")
    );
    acme.release_lease(domain, "node-b")
        .await
        .expect("node-b releases lease");

    let cert = StoredAcmeCertificate {
        cert_chain_pem: "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----\n".to_owned(),
        key_pem: zeroize::Zeroizing::new(
            "-----BEGIN PRIVATE KEY-----\nLEAF-KEY-MATERIAL\n-----END PRIVATE KEY-----\n"
                .to_owned(),
        ),
        not_before_ms: 1_800_000_000_000,
        not_after_ms: 1_807_776_000_000,
        ari_cert_id: Some("test-ari-cert-id".to_owned()),
        updated_at_ms: 1_800_000_000_500,
    };
    acme.save_certificate(domain, &cert)
        .await
        .expect("save encrypted ACME certificate");
    let loaded_cert = acme
        .load_certificate(domain)
        .await
        .expect("load encrypted ACME certificate")
        .expect("ACME certificate exists");
    assert_eq!(loaded_cert.cert_chain_pem, cert.cert_chain_pem);
    assert_eq!(*loaded_cert.key_pem, *cert.key_pem);
    assert_eq!(loaded_cert.ari_cert_id, cert.ari_cert_id);
    assert!(
        wrong_issuer_acme.load_certificate(domain).await.is_err(),
        "wrong issuer AAD must fail AEAD decryption of acme_certificate"
    );

    let challenge = StoredAcmeChallenge {
        cert_pem: "-----BEGIN CERTIFICATE-----\nCHALLENGE\n-----END CERTIFICATE-----\n".to_owned(),
        key_pem: zeroize::Zeroizing::new(
            "-----BEGIN PRIVATE KEY-----\nCHALLENGE-KEY\n-----END PRIVATE KEY-----\n".to_owned(),
        ),
    };
    acme.store_challenge(domain, &challenge, lease_until)
        .await
        .expect("store encrypted ACME challenge");
    let loaded_challenge = acme
        .load_challenge(domain, now)
        .await
        .expect("load active ACME challenge")
        .expect("active ACME challenge exists");
    assert_eq!(loaded_challenge.cert_pem, challenge.cert_pem);
    assert_eq!(*loaded_challenge.key_pem, *challenge.key_pem);
    assert!(
        acme.load_challenge(domain, after_lease)
            .await
            .expect("expired challenge query succeeds")
            .is_none(),
        "expired ACME challenge must not be returned"
    );

    let prune_report = store
        .prune_expired(after_lease)
        .await
        .expect("prune_expired removes expired acme_challenge rows");
    assert!(
        prune_report.acme_challenges >= 1,
        "prune_expired must remove expired acme_challenge rows, got {prune_report:?}"
    );

    store.close().await;
}

/// Isolate signing history from the route fixtures in the shared test database.
async fn publication_schema() -> (support::TempDir, Config, sqlx::PgPool) {
    require_database_env();
    let url = carozo::Secret::new(env::var(DATABASE_ENV).unwrap());
    let base = url.expose().trim();
    let separator = if base.contains('?') { '&' } else { '?' };
    let scoped = carozo::Secret::new(format!(
        "{base}{separator}options[search_path]=publication_test"
    ));
    let dir = support::TempDir::new("postgres-publication");
    let path = dir.write("store.url", scoped.expose(), 0o600);
    let config = postgres_config_with_source(
        "https://publication.example.test",
        &format!("url_file = \"{}\"", path.display()),
    );
    let pool = sqlx::PgPool::connect(scoped.expose()).await.unwrap();
    sqlx::query("CREATE SCHEMA publication_test")
        .execute(&pool)
        .await
        .unwrap();
    (dir, config, pool)
}

async fn drop_publication_schema(pool: sqlx::PgPool) {
    sqlx::query("DROP SCHEMA publication_test CASCADE")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
}

fn publication_key(kid: &str, seed: u8) -> PublicKey {
    let (x, y) = carozo_crypto::Es256SigningKey::from_scalar([seed; 32])
        .unwrap()
        .public_key()
        .coordinates();
    PublicKey::es256(KeyId::parse(kid).unwrap(), x, y).unwrap()
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL instance in PERSICA_TEST_DATABASE_URL"]
async fn signing_admission_waits_for_the_publisher_but_metadata_reads_do_not() {
    let (_dir, config, pool) = publication_schema().await;
    let cfg = config.store().unwrap();
    PostgresStore::migrate(cfg, config.issuer()).await.unwrap();
    let store = PostgresStore::connect(cfg, config.issuer()).await.unwrap();
    assert!(store.signing_revisions().await.is_err());
    let key = publication_key("admission", 1);
    let set = PublicKeySet::single(key.clone());
    store
        .sync_signing_keys(0, key.key_id(), &set, Lifetime::from_millis(1000))
        .await
        .unwrap();
    let (previous, floor) = store.signing_revisions().await.unwrap();
    assert_eq!(floor, Lifetime::from_millis(1000));

    let mut writer = pool.begin().await.unwrap();
    sqlx::query("SELECT key_revision FROM instance WHERE id = 1 FOR UPDATE")
        .execute(&mut *writer)
        .await
        .unwrap();
    sqlx::query("UPDATE instance SET key_revision = key_revision + 1")
        .execute(&mut *writer)
        .await
        .unwrap();
    let mut admission = std::pin::pin!(store.signing_revisions());
    tokio::select! {
        result = &mut admission => panic!("premature signing admission {result:?}"),
        () = tokio::time::sleep(Duration::from_secs(3)) => panic!("no signing request waited"),
        () = wait_for_blocked_request(&mut writer) => {}
    }
    assert_eq!(store.publication_revisions().await.unwrap(), previous);
    writer.commit().await.unwrap();
    let (after, _) = admission.await.unwrap();
    assert_eq!(after.keys, previous.keys + 1);

    // Refuse the same pool after a restore changes its issuer binding.
    sqlx::query("UPDATE instance SET issuer = 'https://other.example.test'")
        .execute(&pool)
        .await
        .unwrap();
    assert!(store.publication_revisions().await.is_err());
    assert!(store.signing_revisions().await.is_err());
    assert!(store.signing_keys().await.is_err());
    assert!(
        store
            .sync_signing_keys(2, key.key_id(), &set, Lifetime::from_millis(1))
            .await
            .is_err()
    );
    assert!(
        store
            .record_signing_lifetime(Lifetime::from_millis(1))
            .await
            .is_err()
    );
    store.close().await;
    drop_publication_schema(pool).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a live PostgreSQL instance in PERSICA_TEST_DATABASE_URL"]
async fn signing_publication_serializes_bootstrap_and_promotions_across_replicas() {
    let (_dir, config, pool) = publication_schema().await;
    let cfg = config.store().unwrap();
    PostgresStore::migrate(cfg, config.issuer()).await.unwrap();
    let first = PostgresStore::connect(cfg, config.issuer()).await.unwrap();
    let second = PostgresStore::connect(cfg, config.issuer()).await.unwrap();
    let keys = [
        publication_key("a", 1),
        publication_key("b", 2),
        publication_key("c", 3),
    ];
    let [a, b, c] = keys.each_ref().map(PublicKey::key_id);
    let initial = PublicKeySet::new(vec![keys[2].clone(), keys[0].clone()]).unwrap();
    let all = PublicKeySet::new(keys.to_vec()).unwrap();
    let short = Lifetime::from_millis(500);
    let long = Lifetime::from_millis(120_000);
    assert_eq!(
        first.publication_revisions().await.unwrap(),
        PublicationRevisions {
            keys: 0,
            clients: 0
        }
    );
    assert!(first.signing_keys().await.is_err());
    assert_eq!(
        first.sync_signing_keys(0, b, &initial, short).await,
        Err(KeySyncError::InvalidPublication)
    );

    let starts = tokio::join!(
        first.sync_signing_keys(0, a, &initial, short),
        second.sync_signing_keys(0, a, &initial, short),
    );
    let ring = match starts {
        (Ok((1, ring)), Err(KeySyncError::Conflict))
        | (Err(KeySyncError::Conflict), Ok((1, ring))) => ring,
        other => panic!("expected exactly one bootstrap {other:?}"),
    };
    assert_eq!(ring.entries()[0].key_id(), a);
    assert!(matches!(
        ring.entries()[0].status(),
        KeyStatus::Active { .. }
    ));
    assert_eq!(ring.entries()[1].key_id(), c);
    assert_eq!(ring.entries()[1].status(), KeyStatus::Staged);

    let swapped = PublicKeySet::single(publication_key("a", 4));
    assert!(matches!(
        first.sync_signing_keys(1, a, &swapped, short).await,
        Err(KeySyncError::KeyMaterialMismatch { .. })
    ));
    assert_eq!(
        first.sync_signing_keys(1, b, &all, short).await,
        Err(KeySyncError::NotStaged)
    );
    assert_eq!(second.signing_keys().await.unwrap(), (1, ring.clone()));

    let (revision, staged) = first.sync_signing_keys(1, a, &all, short).await.unwrap();
    assert_eq!(revision, 2);
    assert_eq!(staged.entries()[0], ring.entries()[0]);
    assert_eq!(staged.entries()[1].status(), KeyStatus::Staged);
    assert_eq!(staged.entries()[2], ring.entries()[1]);
    // A longer configured lifetime survives that replica going offline.
    second.record_signing_lifetime(long).await.unwrap();
    second.close().await;
    let second = PostgresStore::connect(cfg, config.issuer()).await.unwrap();
    second.record_signing_lifetime(short).await.unwrap();

    let promotions = tokio::join!(
        first.sync_signing_keys(2, b, &all, short),
        second.sync_signing_keys(2, c, &all, short),
    );
    let (winner, active) = match promotions {
        (Ok((3, ring)), Err(KeySyncError::Conflict)) => (ring, b),
        (Err(KeySyncError::Conflict), Ok((3, ring))) => (ring, c),
        other => panic!("expected exactly one promotion {other:?}"),
    };
    let KeyStatus::VerifyOnly {
        deactivated_at,
        retire_at,
    } = winner.entries()[1].status()
    else {
        panic!("old key must remain published");
    };
    assert_eq!(deactivated_at.checked_add(long), Some(retire_at));
    assert_eq!(
        winner.entries()[1].created_at(),
        ring.entries()[0].created_at()
    );
    assert_eq!(winner.entries()[0].key_id(), active);
    assert_eq!(
        winner.entries()[0].status(),
        KeyStatus::Active {
            activated_at: deactivated_at
        }
    );
    assert!(matches!(
        first.sync_signing_keys(3, a, &all, short).await,
        Err(KeySyncError::CannotReactivateVerifyOnly { .. })
    ));
    let reduced = PublicKeySet::new(keys[1..].to_vec()).unwrap();
    assert_eq!(
        second.sync_signing_keys(3, active, &reduced, short).await,
        Err(KeySyncError::RetentionNotElapsed {
            kid: "a".into(),
            retire_at
        })
    );
    assert_eq!(first.signing_keys().await.unwrap(), (3, winner.clone()));
    assert_eq!(
        second
            .sync_signing_keys(3, active, &all, short)
            .await
            .unwrap(),
        (4, winner)
    );

    let mut many = keys.to_vec();
    many.extend((4..=18).map(|i| publication_key(&format!("extra-{i}"), i)));
    let oversized = PublicKeySet::new(many.clone()).unwrap();
    assert_eq!(
        first.sync_signing_keys(4, active, &oversized, short).await,
        Err(KeySyncError::InvalidPublication)
    );
    many.pop();
    let full = PublicKeySet::new(many).unwrap();
    assert_eq!(
        first
            .sync_signing_keys(4, active, &full, short)
            .await
            .unwrap()
            .1
            .entries()
            .len(),
        17
    );
    first
        .sync_signing_keys(5, active, &all, short)
        .await
        .unwrap();
    assert!(matches!(
        second.sync_signing_keys(6, active, &full, short).await,
        Err(KeySyncError::KeyAlreadyRetired { .. })
    ));
    assert_eq!(second.signing_keys().await.unwrap().1.entries().len(), 3);

    first.close().await;
    second.close().await;
    drop_publication_schema(pool).await;
}

#[tokio::test]
#[ignore = "requires a live PostgreSQL instance in PERSICA_TEST_DATABASE_URL"]
async fn upgrade_preserves_signing_history_and_client_changes_raise_the_retention_floor() {
    let (_dir, config, pool) = publication_schema().await;
    let cfg = config.store().unwrap();
    let old =
        sqlx::migrate::Migrator::with_migrations(migrator().iter().take(12).cloned().collect());
    old.run(&pool).await.unwrap();
    sqlx::query("INSERT INTO instance (id, issuer, schema_version) VALUES (1, $1, 12)")
        .bind(config.issuer().as_str())
        .execute(&pool)
        .await
        .unwrap();
    let keys = [
        publication_key("a", 1),
        publication_key("b", 2),
        publication_key("c", 3),
    ];
    let sets = keys
        .clone()
        .map(|key| PublicKeySet::single(key).to_jwks_json());
    sqlx::query(
        "INSERT INTO signing_key (kid, algorithm, public_jwk, status, created_at, activated_at, deactivated_at, retire_at)
         VALUES ('a', 'ES256', $1, 'verify_only', 1, 2, 3, 90003),
                ('b', 'ES256', $2, 'active', 2, 3, NULL, NULL),
                ('c', 'ES256', $3, 'staged', 4, NULL, NULL, NULL)",
    )
    .bind(&sets[0]).bind(&sets[1]).bind(&sets[2]).execute(&pool).await.unwrap();
    const CLIENT: &str =
        "INSERT INTO client (client_id, client_type, redirect_uris, scopes, audience, created_at, access_token_lifetime_ms)
         VALUES ('registry', 'web', ARRAY['https://app.example/cb'], 'api', ARRAY['https://api.example'], 1, 80000)
         ON CONFLICT DO NOTHING";
    sqlx::query(CLIENT).execute(&pool).await.unwrap();
    let migration = PostgresStore::migrate(cfg, config.issuer()).await.unwrap();
    assert_eq!(migration.newly_applied, 1);
    let store = PostgresStore::connect(cfg, config.issuer()).await.unwrap();
    let initial = PublicationRevisions {
        keys: 1,
        clients: 1,
    };
    assert_eq!(store.publication_revisions().await.unwrap(), initial);
    let (_, ring) = store.signing_keys().await.unwrap();
    assert_eq!(ring.entries().len(), 3);
    assert_eq!(
        ring.entries()[1].status(),
        KeyStatus::VerifyOnly {
            deactivated_at: Timestamp::from_millis(3),
            retire_at: Timestamp::from_millis(90003),
        }
    );
    assert_eq!(
        ring.entries()[0].status(),
        KeyStatus::Active {
            activated_at: Timestamp::from_millis(3)
        }
    );
    assert_eq!(ring.entries()[2].status(), KeyStatus::Staged);

    sqlx::query(CLIENT).execute(&pool).await.unwrap();
    let mut pending = pool.begin().await.unwrap();
    sqlx::query("UPDATE client SET access_token_lifetime_ms = 999999")
        .execute(&mut *pending)
        .await
        .unwrap();
    assert_eq!(store.publication_revisions().await.unwrap(), initial);
    pending.rollback().await.unwrap();
    assert_eq!(store.publication_revisions().await.unwrap(), initial);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT max_signing_lifetime_ms FROM instance")
            .fetch_one(&pool)
            .await
            .unwrap(),
        90000
    );

    // Check changes through SQL independently of any administrative path.
    for (revision, query) in [
        (2, "UPDATE client SET access_token_lifetime_ms = 180000"),
        (
            3,
            r#"UPDATE client SET delegation_policy_json = '{"id_jag_targets":[{"max_lifetime_ms":240000}]}'"#,
        ),
        (4, "DELETE FROM client"),
        (5, CLIENT),
        (6, "TRUNCATE client"),
    ] {
        sqlx::query(query).execute(&pool).await.unwrap();
        assert_eq!(
            store.publication_revisions().await.unwrap(),
            PublicationRevisions {
                keys: 1,
                clients: revision
            }
        );
    }
    let published = PublicKeySet::new(keys[1..].to_vec()).unwrap();
    let short = Lifetime::from_millis(1000);
    let rotated = store
        .sync_signing_keys(1, keys[2].key_id(), &published, short)
        .await
        .unwrap();
    assert_eq!(rotated.0, 2);
    assert_eq!(rotated.1.entries().len(), 2);
    let KeyStatus::VerifyOnly {
        deactivated_at,
        retire_at,
    } = rotated.1.entries()[1].status()
    else {
        panic!("previous signer must remain published");
    };
    assert_eq!(
        deactivated_at.checked_add(Lifetime::from_millis(240000)),
        Some(retire_at)
    );

    for query in [
        "UPDATE signing_key SET status = 'staged', retired_at = NULL WHERE kid = 'a'",
        "UPDATE signing_key SET retire_at = deactivated_at WHERE kid = 'b'",
        "UPDATE signing_key SET created_at = 0 WHERE kid = 'c'",
        "UPDATE signing_key SET public_jwk = '{}' WHERE kid = 'c'",
        "DELETE FROM signing_key WHERE kid = 'a'",
        "TRUNCATE signing_key",
    ] {
        assert!(sqlx::query(query).execute(&pool).await.is_err(), "{query}");
    }
    let all = PublicKeySet::new(keys.to_vec()).unwrap();
    assert!(matches!(
        store
            .sync_signing_keys(2, keys[2].key_id(), &all, short)
            .await,
        Err(KeySyncError::KeyAlreadyRetired { .. })
    ));
    assert_eq!(store.signing_keys().await.unwrap(), rotated);
    sqlx::query(
        "INSERT INTO signing_key (kid, algorithm, public_jwk, status, created_at)
                 VALUES ('invalid', 'ES256', '{}', 'staged', 1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        store.signing_keys().await,
        Err(KeySyncError::InvalidPublication)
    );
    store.close().await;
    drop_publication_schema(pool).await;
}
