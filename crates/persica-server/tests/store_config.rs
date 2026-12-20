//! Configuration and secret-file validation for the optional `[store]` table.

mod support;

use core::time::Duration;
use std::path::Path;

use persica_server::config::{Config, StoreUrlSource};
use persica_server::postgres::{PostgresStore, StoreError};
use support::TempDir;

/// Base valid configuration without a `[store]` table.
const BASE_CONFIG: &str = r#"
[server]
listen = "127.0.0.1:8080"
issuer = "https://127.0.0.1:8080"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "fixtures/tls/dev-certificate.pem"
key = "fixtures/tls/dev-key.pem"
accept_fixture_key = true
"#;

#[test]
fn sample_postgres_config_parses_cleanly() {
    let path = Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/postgres.example.toml"
    ));
    let config = Config::load(path).expect("config/postgres.example.toml must parse");
    let store = config.store().expect("[store] table must be present");
    assert_eq!(
        store.url_source(),
        &StoreUrlSource::Env(String::from("PERSICA_DATABASE_URL"))
    );
    assert_eq!(store.max_connections(), 16);
    assert_eq!(store.acquire_timeout(), Duration::from_secs(5));
    assert_eq!(store.idle_timeout(), Duration::from_secs(300));
    assert_eq!(store.statement_timeout(), Duration::from_secs(5));
    assert!(!store.allow_insecure_tcp());
}

#[test]
fn omitted_store_table_selects_in_memory_mode() {
    let config = Config::parse(Path::new("test.toml"), BASE_CONFIG).expect("valid config");
    assert!(config.store().is_none());
}

#[test]
fn store_accepts_url_file_and_applies_safe_defaults() {
    let text = format!("{BASE_CONFIG}\n[store]\nurl_file = \"/run/secrets/db.url\"\n");
    let config = Config::parse(Path::new("test.toml"), &text).expect("valid config");
    let store = config.store().expect("store present");
    assert_eq!(
        store.url_source(),
        &StoreUrlSource::File("/run/secrets/db.url".into())
    );
    assert_eq!(store.max_connections(), 16);
    assert_eq!(store.acquire_timeout(), Duration::from_secs(5));
    assert_eq!(store.idle_timeout(), Duration::from_secs(300));
    assert_eq!(store.statement_timeout(), Duration::from_secs(5));
    assert!(!store.allow_insecure_tcp());
}

#[test]
fn store_parses_allow_insecure_tcp_boolean() {
    let text = format!(
        "{BASE_CONFIG}\n[store]\nurl_file = \"/run/secrets/db.url\"\nallow_insecure_tcp = true\n"
    );
    let config = Config::parse(Path::new("test.toml"), &text).expect("valid config");
    assert!(config.store().expect("store present").allow_insecure_tcp());

    let bad = format!(
        "{BASE_CONFIG}\n[store]\nurl_file = \"/run/secrets/db.url\"\nallow_insecure_tcp = \"yes\"\n"
    );
    assert!(
        Config::parse(Path::new("test.toml"), &bad).is_err(),
        "non-boolean allow_insecure_tcp must be refused"
    );
}

#[tokio::test]
async fn store_refuses_non_loopback_cleartext_tcp_in_connect_and_migrate() {
    let dir = TempDir::new("store-url-remote-tcp");
    let secret_url = "postgres://iam:top-secret-db-pass@db.internal:5432/iam";
    let path = dir.write("db.url", secret_url, 0o600);
    let doc = format!(
        "{BASE_CONFIG}\n[store]\nurl_file = \"{}\"\n",
        path.display()
    );
    let config = Config::parse(Path::new("test.toml"), &doc).expect("config parses");
    let store = config.store().expect("store present");

    let connect_err = PostgresStore::connect(store, config.issuer())
        .await
        .expect_err("connect must refuse remote cleartext TCP");
    assert!(matches!(connect_err, StoreError::InsecureRemoteTcp));
    let rendered = format!("{connect_err} {connect_err:?}");
    assert!(rendered.contains("store.allow_insecure_tcp"), "{rendered}");
    assert!(
        !rendered.contains("top-secret-db-pass") && !rendered.contains("db.internal"),
        "error must never echo URL, hostname, or credentials: {rendered}"
    );

    let migrate_err = PostgresStore::migrate(store, config.issuer())
        .await
        .expect_err("migrate must refuse remote cleartext TCP");
    assert!(matches!(migrate_err, StoreError::InsecureRemoteTcp));
}

#[test]
fn store_refuses_inline_url_conflict_missing_and_invalid_env_names() {
    let inline = format!("{BASE_CONFIG}\n[store]\nurl = \"postgres://user:pass@localhost/db\"\n");
    let error = Config::parse(Path::new("test.toml"), &inline)
        .expect_err("inline store.url must be refused");
    assert!(error.to_string().contains("store.url"), "{error}");

    let both = format!(
        "{BASE_CONFIG}\n[store]\nurl_file = \"/tmp/db\"\nurl_env = \"PERSICA_DATABASE_URL\"\n"
    );
    let error = Config::parse(Path::new("test.toml"), &both)
        .expect_err("both url_file and url_env must be refused");
    assert!(error.to_string().contains("not both"), "{error}");

    let neither = format!("{BASE_CONFIG}\n[store]\nmax_connections = 8\n");
    let error = Config::parse(Path::new("test.toml"), &neither)
        .expect_err("neither url_file nor url_env must be refused");
    assert!(error.to_string().contains("store.url_file"), "{error}");

    for bad_env in ["", "1BAD", "BAD-NAME", "BAD NAME", "BAD=VAL"] {
        let doc = format!("{BASE_CONFIG}\n[store]\nurl_env = \"{bad_env}\"\n");
        assert!(
            Config::parse(Path::new("test.toml"), &doc).is_err(),
            "env name {bad_env:?} must be refused"
        );
    }
}

#[test]
fn store_enforces_pool_and_timeout_bounds() {
    for bad in [
        "max_connections = 0",
        "max_connections = 257",
        "acquire_timeout_seconds = 0",
        "acquire_timeout_seconds = 301",
        "idle_timeout_seconds = 0",
        "idle_timeout_seconds = 86401",
        "statement_timeout_seconds = 0",
        "statement_timeout_seconds = 301",
    ] {
        let doc = format!("{BASE_CONFIG}\n[store]\nurl_env = \"PERSICA_DATABASE_URL\"\n{bad}\n");
        assert!(
            Config::parse(Path::new("test.toml"), &doc).is_err(),
            "{bad} must be refused"
        );
    }
}

#[tokio::test]
async fn store_url_file_refuses_shared_mode_and_never_leaks_secret_bytes() {
    let dir = TempDir::new("store-url-mode");
    let secret_url = "postgres://demo:super-secret-password-999@127.0.0.1:5432/iam";
    let path = dir.write("db.url", secret_url, 0o644);
    let doc = format!(
        "{BASE_CONFIG}\n[store]\nurl_file = \"{}\"\n",
        path.display()
    );
    let config = Config::parse(Path::new("test.toml"), &doc).expect("config parses");
    let error = PostgresStore::connect(config.store().unwrap(), config.issuer())
        .await
        .expect_err("mode 0644 url_file must be refused");
    assert!(matches!(
        error,
        StoreError::UrlFileShared { mode: 0o644, .. }
    ));
    let rendered = format!("{error} {error:?}");
    assert!(rendered.contains("0644"), "{rendered}");
    assert!(rendered.contains("chmod 600"), "{rendered}");
    assert!(rendered.contains("db.url"), "{rendered}");
    assert!(
        !rendered.contains("super-secret-password-999"),
        "error output must never disclose database credentials: {rendered}"
    );
}

#[tokio::test]
async fn store_invalid_url_redacts_secret_bytes() {
    let dir = TempDir::new("store-url-invalid");
    let secret_bad = "not-a-valid-url-with-super-secret-token-777";
    let path = dir.write("db.url", secret_bad, 0o600);
    let doc = format!(
        "{BASE_CONFIG}\n[store]\nurl_file = \"{}\"\n",
        path.display()
    );
    let config = Config::parse(Path::new("test.toml"), &doc).expect("config parses");
    let error = PostgresStore::connect(config.store().unwrap(), config.issuer())
        .await
        .expect_err("invalid URL must be refused");
    assert!(matches!(error, StoreError::InvalidUrl));
    let rendered = format!("{error} {error:?}");
    assert!(
        !rendered.contains("super-secret-token-777"),
        "invalid URL error must never echo raw URI bytes: {rendered}"
    );
}
