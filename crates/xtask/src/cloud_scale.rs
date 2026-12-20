//! Cloud-scale operational verification (`cargo xtask verify-cloud-scale`).
//!
//! Exercises the full cloud-scale operational surface against live `persica`,
//! PostgreSQL 18, `otelcol`, and `prometheus` processes using ephemeral ports
//! and pure-Rust TLS / HTTP/2 clients (`persica_testkit::wire` and
//! `persica_testkit::cert`):
//! 1. Kubernetes base and managed manifest validation with no rendered Secrets.
//! 2. Non-loopback cleartext PostgreSQL URL startup refusal without leaking
//!    credentials.
//! 3. Ephemeral PostgreSQL 18 over a short local Unix socket + `otelcol` OTLP
//!    gRPC collector + live `persica`.
//! 4. Idempotent `persica reconcile` (create, update, audit events, `--prune`).
//! 5. Live `SIGHUP` `admin.token_verifier` rotation, audit verification, and
//!    fail-closed rollback on malformed / mode-`0644` verifier files.
//! 6. Live file-mtime (`cert-manager` compatible) and `SIGHUP` TLS 1.3
//!    certificate rotation verified via `/admin/v1/tls` using
//!    `std::fs::File::set_times`.
//! 7. Bounded `/assets/override.css` and HTML-escaped title branding under
//!    strict CSP.
//! 8. W3C `traceparent` OTLP span ingestion with zero secret leakage,
//!    `promtool`, and live `prometheus` scraping of `/metrics`.
//!
//! # Security Invariant
//!
//! Mints ephemeral CA and leaf certificates in pure Rust, writes private keys
//! and token files with mode `0600`/`0400`, and tears down every managed
//! subprocess and temporary directory via RAII `Drop`.

use std::collections::BTreeSet;
use std::fs::{self, File, FileTimes};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use http::Method;
use http::header::{
    AUTHORIZATION, CONTENT_SECURITY_POLICY, CONTENT_TYPE, HeaderName, HeaderValue, ORIGIN,
};
use persica_testkit::cert::MintedCa;
use persica_testkit::wire::{self, Request};
use serde_json::Value;

use crate::cargo_meta::workspace_bin;
use crate::process::{
    DEFAULT_STARTUP_TIMEOUT, EphemeralPostgres, ManagedProcess, PersicaProcess, TempWorkDir,
    has_tool, loopback_http_get, probe_free_ports, require_tool, run_checked, run_checked_async,
    run_streaming_async, run_with_stdin, set_mode,
};

/// Executes the full cloud-scale operational verification suite against `root`.
///
/// # Errors
///
/// Returns an error string when any required tool is absent or any manifest,
/// reconciliation, rotation, branding, tracing, or Prometheus assertion fails.
pub async fn run(root: &Path) -> Result<(), String> {
    for tool in [
        "initdb",
        "pg_ctl",
        "createdb",
        "otelcol",
        "promtool",
        "prometheus",
    ] {
        require_tool(tool)?;
    }

    // 1. Render manifests without a cluster connection.
    verify_k8s_manifests(root)?;

    let mut build = Command::new("cargo");
    build
        .current_dir(root)
        .args(["build", "-p", "persica-server", "--locked"]);
    run_streaming_async(&mut build, "cargo build -p persica-server").await?;
    let server_bin = workspace_bin(root, "persica", false);

    let work = TempWorkDir::new("cloud-scale")?;
    let keys_dir = work.create_subdir("keys", 0o700)?;
    let secrets_dir = work.create_subdir("secrets", 0o700)?;
    let tls_dir = work.create_subdir("tls", 0o700)?;

    // Mint ephemeral CA and three distinct leaf server certificates in pure Rust.
    let ca = MintedCa::generate(
        "CN=iam-cloud-scale-test-ca",
        "2025-01-01T00:00:00Z",
        "2035-01-01T00:00:00Z",
    )?;
    let ca_cert = tls_dir.join("ca.crt");
    fs::write(&ca_cert, ca.cert_pem()).map_err(|e| format!("write ca.crt: {e}"))?;

    let leaf1 = ca.sign_server_cert(
        "CN=127.0.0.1",
        &["localhost"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        "2025-01-01T00:00:00Z",
        "2035-01-01T00:00:00Z",
    )?;
    let leaf2 = ca.sign_server_cert(
        "CN=127.0.0.1",
        &["localhost"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        "2025-01-01T00:00:00Z",
        "2035-01-01T00:00:00Z",
    )?;
    let leaf3 = ca.sign_server_cert(
        "CN=127.0.0.1",
        &["localhost"],
        &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        "2025-01-01T00:00:00Z",
        "2035-01-01T00:00:00Z",
    )?;

    let tls_cert = tls_dir.join("server.crt");
    let tls_key = tls_dir.join("server.key");
    fs::write(&tls_cert, leaf1.cert_pem()).map_err(|e| format!("write server.crt: {e}"))?;
    fs::write(&tls_key, leaf1.key_pem()).map_err(|e| format!("write server.key: {e}"))?;
    set_mode(&tls_key, 0o600)?;

    // Mint signing key, DPoP nonce key, and initial admin token.
    let mut kg_sign = Command::new(&server_bin);
    kg_sign.current_dir(root).args([
        "keygen",
        "--kind",
        "signing",
        "--alg",
        "es256",
        "--kid",
        "cs-es256-1",
        "--out",
        &keys_dir.join("cs-es256-1.pem").to_string_lossy(),
    ]);
    run_checked(&mut kg_sign, "persica keygen signing")?;

    let mut kg_dpop = Command::new(&server_bin);
    kg_dpop.current_dir(root).args([
        "keygen",
        "--kind",
        "dpop",
        "--out",
        &secrets_dir.join("dpop-nonce.key").to_string_lossy(),
    ]);
    run_checked(&mut kg_dpop, "persica keygen dpop")?;

    let admin_verifier = secrets_dir.join("admin-token.sha256");
    let initial_token = mint_admin_token(&server_bin, root, &admin_verifier)?;
    let admin_token_file = secrets_dir.join("admin-client.token");
    fs::write(&admin_token_file, format!("{initial_token}\n"))
        .map_err(|e| format!("write admin token file: {e}"))?;
    set_mode(&admin_token_file, 0o400)?;

    let ports = probe_free_ports(4)?;
    let public_port = ports[0];
    let admin_port = ports[1];
    let otel_port = ports[2];
    let prom_port = ports[3];
    let public_url = format!("https://127.0.0.1:{public_port}");
    let admin_url = format!("https://127.0.0.1:{admin_port}");
    let admin_addr = format!("127.0.0.1:{admin_port}");

    // 2. Non-loopback cleartext PostgreSQL URL guard without store.allow_insecure_tcp.
    let guard_cfg_text = format!(
        "[server]\n\
         listen = \"127.0.0.1:{public_port}\"\n\
         issuer = \"{public_url}\"\n\n\
         [policy]\n\
         access_token_lifetime_seconds = 300\n\
         refresh_token_lifetime_seconds = 86400\n\
         authorization_code_lifetime_seconds = 60\n\
         id_token_lifetime_seconds = 300\n\n\
         [store]\n\
         url_env = \"PERSICA_DATABASE_URL\"\n\n\
         [keys]\n\
         directory = \"{}\"\n\
         active = \"cs-es256-1\"\n\n\
         [tls]\n\
         mode = \"files\"\n\
         certificate = \"{}\"\n\
         key = \"{}\"\n\n\
         [dpop]\n\
         nonce_secret = \"{}\"\n",
        keys_dir.display(),
        tls_cert.display(),
        tls_key.display(),
        secrets_dir.join("dpop-nonce.key").display(),
    );
    let guard_cfg = work.write_file("guard.toml", guard_cfg_text.as_bytes(), 0o600)?;
    let guard_out = Command::new(&server_bin)
        .current_dir(root)
        .env(
            "PERSICA_DATABASE_URL",
            "postgres://iam:secret@10.0.0.5:5432/iam",
        )
        .args(["serve", "--config"])
        .arg(&guard_cfg)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to run cleartext PG guard test: {e}"))?;
    let guard_text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&guard_out.stdout),
        String::from_utf8_lossy(&guard_out.stderr)
    );
    if guard_out.status.success() {
        return Err(
            "verify-cloud-scale: persica accepted a non-loopback cleartext PostgreSQL URL"
                .to_owned(),
        );
    }
    if !guard_text.contains("store.allow_insecure_tcp") {
        return Err(format!(
            "verify-cloud-scale: non-loopback PG refusal did not name store.allow_insecure_tcp:\n{guard_text}"
        ));
    }
    for forbidden in ["secret", "10.0.0.5", "postgres://iam:"] {
        if guard_text.contains(forbidden) {
            return Err(format!(
                "verify-cloud-scale: non-loopback PG refusal leaked '{forbidden}'"
            ));
        }
    }
    println!(
        "ok: serve refuses non-loopback cleartext PostgreSQL URLs without leaking credentials"
    );

    // 3. Start real otelcol OTLP gRPC collector on ephemeral port.
    let otel_traces = work.path().join("otel-traces.json");
    let otel_cfg_text = format!(
        "receivers:\n\
         \x20\x20otlp:\n\
         \x20\x20\x20\x20protocols:\n\
         \x20\x20\x20\x20\x20\x20grpc:\n\
         \x20\x20\x20\x20\x20\x20\x20\x20endpoint: 127.0.0.1:{otel_port}\n\
         exporters:\n\
         \x20\x20file:\n\
         \x20\x20\x20\x20path: {}\n\
         \x20\x20\x20\x20flush_interval: 1s\n\
         service:\n\
         \x20\x20telemetry:\n\
         \x20\x20\x20\x20metrics:\n\
         \x20\x20\x20\x20\x20\x20level: none\n\
         \x20\x20pipelines:\n\
         \x20\x20\x20\x20traces:\n\
         \x20\x20\x20\x20\x20\x20receivers: [otlp]\n\
         \x20\x20\x20\x20\x20\x20exporters: [file]\n",
        otel_traces.display()
    );
    let otel_cfg = work.write_file("otelcol.yaml", otel_cfg_text.as_bytes(), 0o600)?;

    let mut otel_val_cmd = Command::new("otelcol");
    otel_val_cmd.args(["validate", &format!("--config={}", otel_cfg.display())]);
    run_checked(&mut otel_val_cmd, "otelcol validate")?;

    let mut otel_cmd = Command::new("otelcol");
    otel_cmd.arg(format!("--config={}", otel_cfg.display()));
    let mut otel = ManagedProcess::spawn(&mut otel_cmd, "otelcol")?;

    let otel_sock = SocketAddr::from(([127, 0, 0, 1], otel_port));
    let mut otel_ready = false;
    for _ in 0..60 {
        if !otel.is_running() {
            return Err(format!(
                "otelcol exited early:\nstdout:\n{}\nstderr:\n{}",
                otel.stdout_log(),
                otel.stderr_log()
            ));
        }
        if TcpStream::connect_timeout(&otel_sock, Duration::from_millis(200)).is_ok() {
            otel_ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    if !otel_ready {
        return Err(format!(
            "otelcol did not open 127.0.0.1:{otel_port}:\n{}",
            otel.stderr_log()
        ));
    }
    println!("ok: started real otelcol OTLP gRPC collector on 127.0.0.1:{otel_port}");

    // Start ephemeral PostgreSQL 18 over short Unix socket.
    let _pg = EphemeralPostgres::start("cs", 64)?;
    let pg_url = _pg.create_db("iam_cloud")?;
    let pg_url_file = secrets_dir.join("database.url");
    fs::write(&pg_url_file, format!("{pg_url}\n"))
        .map_err(|e| format!("write database.url: {e}"))?;
    set_mode(&pg_url_file, 0o600)?;
    println!(
        "ok: started ephemeral PostgreSQL 18 over Unix socket {}",
        _pg.socket_dir().display()
    );

    // Override CSS + cloud-scale config.
    let css_content =
        ":root {\n  --iam-accent: #0f4c81;\n}\nbody {\n  background-color: #f5f7fa;\n}\n";
    let override_css = work.write_file("override.css", css_content.as_bytes(), 0o644)?;

    let server_cfg_text = format!(
        "[server]\n\
         listen = \"127.0.0.1:{public_port}\"\n\
         issuer = \"{public_url}\"\n\n\
         [policy]\n\
         access_token_lifetime_seconds = 300\n\
         refresh_token_lifetime_seconds = 86400\n\
         authorization_code_lifetime_seconds = 60\n\
         id_token_lifetime_seconds = 300\n\n\
         [rate_limit]\n\
         public_requests_per_minute = 600\n\
         admin_requests_per_minute = 600\n\n\
         [store]\n\
         url_file = \"{}\"\n\
         max_connections = 16\n\
         acquire_timeout_seconds = 5\n\
         idle_timeout_seconds = 300\n\
         statement_timeout_seconds = 5\n\n\
         [keys]\n\
         directory = \"{}\"\n\
         active = \"cs-es256-1\"\n\n\
         [tls]\n\
         mode = \"files\"\n\
         certificate = \"{}\"\n\
         key = \"{}\"\n\
         reload_interval_seconds = 1\n\n\
         [admin]\n\
         listen = \"{admin_addr}\"\n\
         token_verifier = \"{}\"\n\
         grpc_enabled = true\n\n\
         [branding]\n\
         title = \"Acme <Cloud> & Co\"\n\
         override_css = \"{}\"\n\n\
         [telemetry]\n\
         otlp_endpoint = \"http://127.0.0.1:{otel_port}\"\n\
         protocol = \"grpc\"\n\
         service_name = \"persica-cloud-scale\"\n\
         export_interval_seconds = 1\n\n\
         [dpop]\n\
         nonce_secret = \"{}\"\n",
        pg_url_file.display(),
        keys_dir.display(),
        tls_cert.display(),
        tls_key.display(),
        admin_verifier.display(),
        override_css.display(),
        secrets_dir.join("dpop-nonce.key").display(),
    );
    let server_cfg = work.write_file("cloud-scale.toml", server_cfg_text.as_bytes(), 0o600)?;

    // Migrate and start persica.
    let mut migrate_cmd = Command::new(&server_bin);
    migrate_cmd
        .current_dir(root)
        .args(["migrate", "--config"])
        .arg(&server_cfg);
    run_checked_async(&mut migrate_cmd, "persica migrate").await?;

    let mut server =
        PersicaProcess::spawn(&server_bin, &server_cfg, root, &[], DEFAULT_STARTUP_TIMEOUT)?;

    for path in ["healthz", "readyz"] {
        let mut probe = Command::new(&server_bin);
        probe
            .args([
                "probe",
                "--url",
                &format!("{public_url}/{path}"),
                "--ca-bundle",
            ])
            .arg(&ca_cert);
        run_checked_async(&mut probe, "persica probe").await?;
    }

    let ready = wire::send_async(
        &format!("{public_url}/readyz"),
        Some(&ca_cert),
        &Request::get(),
    )
    .await
    .map_err(|e| format!("GET /readyz failed: {e}"))?;
    if ready.status() != 200
        || String::from_utf8_lossy(ready.body())
            != r#"{"status":"ready","checks":{"signing":"ok","store":"ok"}}"#
    {
        return Err(format!(
            "unexpected /readyz response ({}): {}",
            ready.status(),
            String::from_utf8_lossy(ready.body())
        ));
    }
    wire::assert_http1_refused_async(&public_url, &ca_cert)
        .await
        .map_err(|e| format!("public HTTP/1.1 refusal failed: {e}"))?;
    wire::assert_http1_refused_async(&admin_url, &ca_cert)
        .await
        .map_err(|e| format!("admin HTTP/1.1 refusal failed: {e}"))?;
    println!("ok: migrated PostgreSQL 18 and booted persica over TLS 1.3 and HTTP/2");

    // 4. Declarative reconciliation (`persica reconcile`).
    let alice_phc = secrets_dir.join("alice.phc");
    let mut hash_cmd = Command::new(&server_bin);
    hash_cmd
        .current_dir(root)
        .args(["hash-password", "--out"])
        .arg(&alice_phc);
    run_with_stdin(
        &mut hash_cmd,
        b"cloud-scale-passphrase-2026\n",
        "hash-password",
    )?;

    let state_v1_text = format!(
        "[[clients]]\n\
         identifier = \"cloud-web\"\n\
         client_type = \"web\"\n\
         redirect_uris = [\"https://portal.example.test/callback\"]\n\
         post_logout_redirect_uris = [\"https://portal.example.test/signed-out\"]\n\
         scopes = [\"openid\", \"profile\", \"email\"]\n\
         audience = [\"https://api.example.test\"]\n\
         grant_types = [\"authorization_code\", \"refresh_token\"]\n\
         require_pushed_authorization_requests = true\n\
         dpop_bound_access_tokens = true\n\n\
         [[clients]]\n\
         identifier = \"cloud-native\"\n\
         client_type = \"native\"\n\
         redirect_uris = [\"http://127.0.0.1:5173/callback\"]\n\
         post_logout_redirect_uris = [\"http://127.0.0.1:5173/signed-out\"]\n\
         scopes = [\"openid\", \"profile\"]\n\
         audience = [\"https://api.example.test\"]\n\
         grant_types = [\"authorization_code\", \"refresh_token\"]\n\n\
         [[principals]]\n\
         subject = \"operator-alice\"\n\
         name = \"alice\"\n\
         verifier_file = \"{}\"\n\
         display_name = \"Alice Cloud\"\n\
         email = \"alice@example.test\"\n\
         email_verified = true\n",
        alice_phc.display()
    );
    let state_v1 = work.write_file("state-v1.toml", state_v1_text.as_bytes(), 0o600)?;

    let r1 = run_reconcile(
        &server_bin,
        root,
        &state_v1,
        &admin_url,
        &admin_token_file,
        &ca_cert,
        false,
    )
    .await?;
    assert_reconcile_counts(&r1, 2, 0, 0, 1, 0, 0)?;

    let r2 = run_reconcile(
        &server_bin,
        root,
        &state_v1,
        &admin_url,
        &admin_token_file,
        &ca_cert,
        false,
    )
    .await?;
    assert_reconcile_counts(&r2, 0, 2, 0, 0, 1, 0)?;

    for ev in [
        "admin_client_registered",
        "admin_client_updated",
        "admin_principal_registered",
        "admin_principal_updated",
    ] {
        let audit_resp = wire::send_async(
            &format!("{admin_url}/admin/v1/audit?event={ev}&limit=20"),
            Some(&ca_cert),
            &bearer_req(Method::GET, &initial_token),
        )
        .await
        .map_err(|e| format!("audit query {ev} failed: {e}"))?;
        let audit: Value = serde_json::from_slice(audit_resp.body())
            .map_err(|e| format!("parse audit JSON ({ev}): {e}"))?;
        let records = audit
            .get("records")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("missing records for {ev}: {audit}"))?;
        if records.is_empty()
            || !records
                .iter()
                .all(|r| r.get("event").and_then(Value::as_str) == Some(ev))
        {
            return Err(format!("unexpected audit records for {ev}: {audit}"));
        }
    }

    let state_v2_text = "\
[[clients]]
identifier = \"cloud-native\"
client_type = \"native\"
redirect_uris = [\"http://127.0.0.1:5173/callback\"]
post_logout_redirect_uris = [\"http://127.0.0.1:5173/signed-out\"]
scopes = [\"openid\", \"profile\"]
audience = [\"https://api.example.test\"]
grant_types = [\"authorization_code\", \"refresh_token\"]

[[principals]]
subject = \"operator-alice\"
name = \"alice\"
display_name = \"Alice Cloud Updated\"
email = \"alice@example.test\"
email_verified = true
";
    // A name collision must preserve both the old principal and the client
    // missing from the new desired state, even when creation has a verifier.
    let replacement = state_v2_text.replace("operator-alice", "replacement-alice");
    let with_verifier = format!("{replacement}verifier_file = \"{}\"\n", alice_phc.display());
    for (file, text, expected) in [
        (
            "missing-verifier.toml",
            &replacement,
            "requires a verifier file",
        ),
        ("name-conflict.toml", &with_verifier, "HTTP 409"),
    ] {
        let state = work.write_file(file, text.as_bytes(), 0o600)?;
        let result = run_reconcile(
            &server_bin,
            root,
            &state,
            &admin_url,
            &admin_token_file,
            &ca_cert,
            true,
        )
        .await;
        match result {
            Err(message) if message.contains(expected) => {}
            Err(message) => {
                return Err(format!(
                    "unexpected reconciliation failure for {file}: {message}"
                ));
            }
            Ok(_) => return Err(format!("reconciliation accepted {file}")),
        }
        for path in ["principals/operator-alice", "clients/cloud-web"] {
            let response = wire::send_async(
                &format!("{admin_url}/admin/v1/{path}"),
                Some(&ca_cert),
                &bearer_req(Method::GET, &initial_token),
            )
            .await
            .map_err(|e| format!("read {path} after failed reconciliation: {e}"))?;
            if response.status() != 200 {
                return Err(format!(
                    "expected {path} to survive {file}, got HTTP {}",
                    response.status()
                ));
            }
        }
    }
    println!("ok: rejected replacements preserved the original principal and client");

    let state_v2 = work.write_file("state-v2.toml", state_v2_text.as_bytes(), 0o600)?;
    let r3 = run_reconcile(
        &server_bin,
        root,
        &state_v2,
        &admin_url,
        &admin_token_file,
        &ca_cert,
        true,
    )
    .await?;
    assert_reconcile_counts(&r3, 0, 1, 1, 0, 1, 0)?;

    let pruned = wire::send_async(
        &format!("{admin_url}/admin/v1/clients/cloud-web"),
        Some(&ca_cert),
        &bearer_req(Method::GET, &initial_token),
    )
    .await
    .map_err(|e| format!("check pruned client failed: {e}"))?;
    if pruned.status() != 404 {
        return Err(format!(
            "expected 404 for pruned client cloud-web, got {}",
            pruned.status()
        ));
    }
    println!("ok: persica reconcile create, idempotent update, audit events, and --prune passed");

    // 5. Live SIGHUP rotation of admin.token_verifier + fail-closed rollback.
    let verifier_new = secrets_dir.join("admin-token.sha256.new");
    let rotated_token = mint_admin_token(&server_bin, root, &verifier_new)?;
    fs::rename(&verifier_new, &admin_verifier).map_err(|e| format!("swap admin verifier: {e}"))?;
    server.send_sighup()?;

    let mut rot_ok = false;
    for _ in 0..60 {
        if let Ok(resp) = wire::send_async(
            &format!("{admin_url}/admin/v1/clients"),
            Some(&ca_cert),
            &bearer_req(Method::GET, &rotated_token),
        )
        .await
            && resp.status() == 200
        {
            rot_ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    if !rot_ok {
        return Err(format!(
            "rotated admin token was not accepted after SIGHUP\nstdout:\n{}\nstderr:\n{}",
            server.stdout_log(),
            server.stderr_log()
        ));
    }

    let old_resp = wire::send_async(
        &format!("{admin_url}/admin/v1/clients"),
        Some(&ca_cert),
        &bearer_req(Method::GET, &initial_token),
    )
    .await
    .map_err(|e| format!("old admin token probe failed: {e}"))?;
    if old_resp.status() != 401 {
        return Err(format!(
            "expected 401 for previous admin token after SIGHUP, got {}",
            old_resp.status()
        ));
    }

    let tok_audit_resp = wire::send_async(
        &format!("{admin_url}/admin/v1/audit?event=admin_token_verifier_reloaded&limit=10"),
        Some(&ca_cert),
        &bearer_req(Method::GET, &rotated_token),
    )
    .await
    .map_err(|e| format!("audit query token reload failed: {e}"))?;
    let tok_audit: Value = serde_json::from_slice(tok_audit_resp.body())
        .map_err(|e| format!("parse token reload audit JSON: {e}"))?;
    if tok_audit
        .get("records")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
    {
        return Err(format!(
            "missing admin_token_verifier_reloaded audit record: {tok_audit}"
        ));
    }

    // Fail-closed rollback with malformed mode-0644 verifier.
    let verifier_bak = secrets_dir.join("admin-token.sha256.bak");
    fs::copy(&admin_verifier, &verifier_bak).map_err(|e| format!("backup admin verifier: {e}"))?;
    fs::write(&admin_verifier, b"malformed-token-verifier\n")
        .map_err(|e| format!("write malformed verifier: {e}"))?;
    set_mode(&admin_verifier, 0o644)?;
    server.send_sighup()?;

    let mut rollback_logged = false;
    for _ in 0..40 {
        let combined = format!("{}\n{}", server.stdout_log(), server.stderr_log());
        if combined.contains("administrative token verifier reload refused on SIGHUP") {
            rollback_logged = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    if !rollback_logged {
        return Err(format!(
            "SIGHUP refusal warning did not appear for malformed verifier\nstdout:\n{}\nstderr:\n{}",
            server.stdout_log(),
            server.stderr_log()
        ));
    }

    let still_ok = wire::send_async(
        &format!("{admin_url}/admin/v1/clients"),
        Some(&ca_cert),
        &bearer_req(Method::GET, &rotated_token),
    )
    .await
    .map_err(|e| format!("verify rotated token after rollback failed: {e}"))?;
    if still_ok.status() != 200 {
        return Err(format!(
            "valid admin token stopped working after failed SIGHUP reload ({})",
            still_ok.status()
        ));
    }

    set_mode(&verifier_bak, 0o600)?;
    fs::rename(&verifier_bak, &admin_verifier)
        .map_err(|e| format!("restore admin verifier: {e}"))?;
    println!(
        "ok: live SIGHUP admin.token_verifier rotation, audit event, and fail-closed rollback passed"
    );

    // 6. Live file-mtime + SIGHUP TLS certificate rotation.
    let fp1 = fetch_tls_fingerprint(&admin_url, &ca_cert, &rotated_token).await?;

    // Advance mtime by +5s via File::set_times and swap leaf2 WITHOUT SIGHUP.
    let future_mtime = SystemTime::now() + Duration::from_secs(5);
    let cert_tmp = tls_dir.join("server.crt.tmp");
    let key_tmp = tls_dir.join("server.key.tmp");
    write_with_mtime(&cert_tmp, leaf2.cert_pem().as_bytes(), 0o644, future_mtime)?;
    write_with_mtime(&key_tmp, leaf2.key_pem().as_bytes(), 0o600, future_mtime)?;
    fs::rename(&cert_tmp, &tls_cert).map_err(|e| format!("swap leaf2 cert: {e}"))?;
    fs::rename(&key_tmp, &tls_key).map_err(|e| format!("swap leaf2 key: {e}"))?;

    let mut fp2 = fp1.clone();
    for _ in 0..30 {
        fp2 = fetch_tls_fingerprint(&admin_url, &ca_cert, &rotated_token).await?;
        if fp2 != fp1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if fp2 == fp1 {
        return Err("TLS fingerprint did not rotate automatically via file mtime".to_owned());
    }
    println!(
        "ok: file-mtime TLS rotation updated certificate fingerprint automatically without SIGHUP"
    );

    // Swap leaf3 preserving leaf2's exact mtime so ONLY SIGHUP triggers reload.
    let preserved_cert_mtime = fs::metadata(&tls_cert)
        .and_then(|m| m.modified())
        .map_err(|e| format!("stat tls_cert mtime: {e}"))?;
    let preserved_key_mtime = fs::metadata(&tls_key)
        .and_then(|m| m.modified())
        .map_err(|e| format!("stat tls_key mtime: {e}"))?;
    write_with_mtime(
        &cert_tmp,
        leaf3.cert_pem().as_bytes(),
        0o644,
        preserved_cert_mtime,
    )?;
    write_with_mtime(
        &key_tmp,
        leaf3.key_pem().as_bytes(),
        0o600,
        preserved_key_mtime,
    )?;
    fs::rename(&cert_tmp, &tls_cert).map_err(|e| format!("swap leaf3 cert: {e}"))?;
    fs::rename(&key_tmp, &tls_key).map_err(|e| format!("swap leaf3 key: {e}"))?;
    server.send_sighup()?;

    let mut fp3 = fp2.clone();
    for _ in 0..30 {
        fp3 = fetch_tls_fingerprint(&admin_url, &ca_cert, &rotated_token).await?;
        if fp3 != fp2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if fp3 == fp2 || fp3 == fp1 {
        return Err("TLS fingerprint did not rotate on SIGHUP".to_owned());
    }
    println!("ok: SIGHUP TLS rotation updated certificate fingerprint cleanly");

    // 7. Bounded /assets/override.css and HTML-escaped title branding under strict CSP.
    let css_resp = wire::send_async(
        &format!("{public_url}/assets/override.css"),
        Some(&ca_cert),
        &Request::new(Method::GET)
            .with_header(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173")),
    )
    .await
    .map_err(|e| format!("GET /assets/override.css failed: {e}"))?;
    if css_resp.status() != 200 || css_resp.body() != css_content.as_bytes() {
        return Err(format!(
            "/assets/override.css mismatch (status={})",
            css_resp.status()
        ));
    }
    if css_resp.header(&CONTENT_TYPE) != Some("text/css; charset=utf-8")
        || css_resp.header(&HeaderName::from_static("x-content-type-options")) != Some("nosniff")
        || css_resp.header(&HeaderName::from_static("referrer-policy")) != Some("no-referrer")
        || css_resp
            .header(&HeaderName::from_static("access-control-allow-origin"))
            .is_some()
    {
        return Err("unexpected headers on /assets/override.css".to_owned());
    }

    let base_css_resp = wire::send_async(
        &format!("{public_url}/assets/persica.css"),
        Some(&ca_cert),
        &Request::new(Method::GET),
    )
    .await
    .map_err(|e| format!("GET /assets/persica.css failed: {e}"))?;
    if base_css_resp.status() != 200
        || base_css_resp.header(&CONTENT_TYPE) != Some("text/css; charset=utf-8")
        || base_css_resp.header(&HeaderName::from_static("x-content-type-options"))
            != Some("nosniff")
        || base_css_resp.header(&HeaderName::from_static("referrer-policy")) != Some("no-referrer")
    {
        return Err(format!(
            "unexpected /assets/persica.css response (status={})",
            base_css_resp.status()
        ));
    }

    let authz_query = "response_type=code&client_id=cloud-native&redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
    let authz_resp = wire::send_async(
        &format!("{public_url}/oauth2/authorize?{authz_query}"),
        Some(&ca_cert),
        &Request::new(Method::GET),
    )
    .await
    .map_err(|e| format!("GET /oauth2/authorize branding check failed: {e}"))?;
    if authz_resp.status() != 200 {
        return Err(format!(
            "GET /oauth2/authorize returned {}",
            authz_resp.status()
        ));
    }
    let csp = authz_resp.header(&CONTENT_SECURITY_POLICY).unwrap_or("");
    if !csp.contains("default-src 'none'")
        || !csp.contains("style-src 'self'")
        || csp.contains("unsafe-inline")
        || csp.contains("script-src")
    {
        return Err(format!("unexpected CSP header: {csp}"));
    }
    let html = String::from_utf8_lossy(authz_resp.body());
    if !html.contains("Acme &lt;Cloud&gt; &amp; Co")
        || html.contains("Acme <Cloud>")
        || !html.contains(r#"<link rel="stylesheet" href="/assets/persica.css">"#)
        || !html.contains(r#"<link rel="stylesheet" href="/assets/override.css">"#)
        || authz_resp.header(&HeaderName::from_static("referrer-policy")) != Some("no-referrer")
    {
        return Err(format!("unexpected branding HTML:\n{html}"));
    }
    println!(
        "ok: bounded /assets/override.css and HTML-escaped title branding passed under strict CSP"
    );

    // 8. W3C traceparent OTLP span verification, promtool, and live Prometheus scrape.
    let known_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    let known_parent_span_id = "00f067aa0ba902b7";
    let trace_req = bearer_req(Method::GET, &rotated_token).with_header(
        HeaderName::from_static("traceparent"),
        HeaderValue::from_str(&format!("00-{known_trace_id}-{known_parent_span_id}-01"))
            .expect("valid traceparent"),
    );
    let trace_resp = wire::send_async(
        &format!("{admin_url}/admin/v1/clients"),
        Some(&ca_cert),
        &trace_req,
    )
    .await
    .map_err(|e| format!("traceparent request failed: {e}"))?;
    if trace_resp.status() != 200 {
        return Err(format!(
            "traceparent request returned {}",
            trace_resp.status()
        ));
    }

    let mut raw_traces = String::new();
    let mut found_trace = false;
    for _ in 0..40 {
        if let Ok(content) = fs::read_to_string(&otel_traces)
            && content.to_ascii_lowercase().contains(known_trace_id)
        {
            raw_traces = content;
            found_trace = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if !found_trace {
        return Err(format!(
            "otelcol did not record trace_id {known_trace_id}:\n{}",
            otel.stderr_log()
        ));
    }

    for secret in [
        initial_token.as_str(),
        rotated_token.as_str(),
        "$argon2id$",
        "cloud-scale-passphrase-2026",
        "sha256$",
    ] {
        if raw_traces.contains(secret) {
            return Err("exported OTLP trace leaked forbidden secret marker".to_owned());
        }
    }
    if !otlp_file_contains_span(
        &raw_traces,
        "persica-cloud-scale",
        known_trace_id,
        known_parent_span_id,
    )? {
        return Err(format!(
            "expected span with traceId={known_trace_id} parentSpanId={known_parent_span_id} and service.name=persica-cloud-scale"
        ));
    }
    println!(
        "ok: real otelcol ingested OTLP gRPC span with exact traceparent and zero secret leakage"
    );

    let metrics_resp = wire::send_async(
        &format!("{admin_url}/metrics"),
        Some(&ca_cert),
        &bearer_req(Method::GET, &rotated_token),
    )
    .await
    .map_err(|e| format!("GET /metrics failed: {e}"))?;
    let mut pt = Command::new("promtool");
    pt.args(["check", "metrics"]);
    run_with_stdin(&mut pt, metrics_resp.body(), "promtool check metrics")?;
    let metrics_text = String::from_utf8_lossy(metrics_resp.body());
    if !metrics_text
        .lines()
        .any(|l| l == "persica_telemetry_dropped_spans_total 0")
    {
        return Err("expected persica_telemetry_dropped_spans_total 0 in /metrics".to_owned());
    }
    if !metrics_text
        .lines()
        .any(|l| l == "persica_audit_sink_errors_total 0")
    {
        return Err("expected persica_audit_sink_errors_total 0 in /metrics".to_owned());
    }
    println!("ok: promtool validated /metrics with zero dropped spans and zero audit sink errors");

    // Live Prometheus scrape.
    let prom_cfg_text = format!(
        "global:\n\
         \x20\x20scrape_interval: 1s\n\
         \x20\x20scrape_timeout: 1s\n\
         scrape_configs:\n\
         \x20\x20- job_name: persica-cloud-scale\n\
         \x20\x20\x20\x20scheme: https\n\
         \x20\x20\x20\x20metrics_path: /metrics\n\
         \x20\x20\x20\x20enable_http2: true\n\
         \x20\x20\x20\x20authorization:\n\
         \x20\x20\x20\x20\x20\x20type: Bearer\n\
         \x20\x20\x20\x20\x20\x20credentials: \"{rotated_token}\"\n\
         \x20\x20\x20\x20tls_config:\n\
         \x20\x20\x20\x20\x20\x20ca_file: \"{}\"\n\
         \x20\x20\x20\x20\x20\x20server_name: \"127.0.0.1\"\n\
         \x20\x20\x20\x20static_configs:\n\
         \x20\x20\x20\x20\x20\x20- targets: [\"{admin_addr}\"]\n",
        ca_cert.display()
    );
    let prom_cfg = work.write_file("prometheus.yml", prom_cfg_text.as_bytes(), 0o600)?;
    let prom_data = work.create_subdir("promdata", 0o700)?;
    let mut prom_cmd = Command::new("prometheus");
    prom_cmd.args([
        &format!("--config.file={}", prom_cfg.display()),
        &format!("--storage.tsdb.path={}", prom_data.display()),
        &format!("--web.listen-address=127.0.0.1:{prom_port}"),
    ]);
    let mut prom = ManagedProcess::spawn(&mut prom_cmd, "prometheus")?;

    let mut scraped = false;
    for _ in 0..40 {
        if !prom.is_running() {
            return Err(format!("prometheus exited early:\n{}", prom.stderr_log()));
        }
        if let Ok(body) = loopback_http_get(prom_port, "/api/v1/query?query=persica_ready")
            && body.contains("\"persica_ready\"")
        {
            scraped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if !scraped {
        return Err(format!(
            "live Prometheus did not scrape persica_ready:\n{}",
            prom.stderr_log()
        ));
    }
    let dropped_q = loopback_http_get(
        prom_port,
        "/api/v1/query?query=persica_telemetry_dropped_spans_total",
    )?;
    if !dropped_q.contains("\"persica_telemetry_dropped_spans_total\"") {
        return Err(format!(
            "Prometheus query missing persica_telemetry_dropped_spans_total: {dropped_q}"
        ));
    }

    prom.stop();
    otel.stop();
    server.stop();
    println!("ok: live Prometheus server scraped /metrics over TLS 1.3 and HTTP/2 cleanly");
    println!("verify-cloud-scale: ok: all cloud-scale operational checks passed");
    Ok(())
}

fn verify_k8s_manifests(root: &Path) -> Result<(), String> {
    let deploy = root.join("deploy/kubernetes");
    let kubectl = has_tool("kubectl");
    let base = render_manifests(&deploy.join("base"), None, kubectl)?;
    validate_manifests(&base, false)?;
    let managed = render_manifests(&deploy.join("managed"), Some(&base), kubectl)?;
    validate_manifests(&managed, true)?;
    let mode = if kubectl {
        "kubectl kustomize"
    } else {
        "local resource lists"
    };
    println!(
        "ok: verified Kubernetes base and managed resources with {mode} and no rendered Secrets"
    );
    Ok(())
}

/// Render offline. On hosts without kubectl, inspect only the local resources
/// listed by these two Kustomizations and reuse the validated base.
fn render_manifests(directory: &Path, base: Option<&str>, kubectl: bool) -> Result<String, String> {
    if kubectl {
        let mut cmd = Command::new("kubectl");
        cmd.env("KUBECONFIG", "/dev/null")
            .args(["kustomize"])
            .arg(directory);
        run_checked(&mut cmd, "kubectl kustomize")
    } else {
        let kust_path = directory.join("kustomization.yaml");
        let text = fs::read_to_string(&kust_path)
            .map_err(|e| format!("read {}: {e}", kust_path.display()))?;
        let mut resources = Vec::new();
        let mut in_resources = false;
        for raw_line in text.lines() {
            let trimmed = raw_line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed == "resources:" {
                in_resources = true;
                continue;
            }
            if in_resources {
                if raw_line.starts_with(' ') || raw_line.starts_with('-') {
                    if let Some(item) = trimmed.strip_prefix("- ") {
                        resources.push(item.trim().to_owned());
                    }
                } else {
                    in_resources = false;
                }
            }
        }
        if resources.is_empty() {
            return Err("kustomization.yaml declares no resources".to_owned());
        }
        let mut docs = Vec::new();
        for rel in resources {
            if rel == "../base"
                && let Some(base) = base
            {
                docs.push(base.to_owned());
                continue;
            }
            if rel.contains('/') || !rel.ends_with(".yaml") {
                return Err(format!("unsupported local Kubernetes resource {rel}"));
            }
            let path = directory.join(&rel);
            let doc = fs::read_to_string(&path)
                .map_err(|e| format!("missing kustomize resource {}: {e}", path.display()))?;
            docs.push(doc);
        }
        Ok(docs.join("\n---\n"))
    }
}

/// Keep optional controllers out of the base and verify the rollout order,
/// local probes, and credential boundaries in both sets of resources.
fn validate_manifests(rendered: &str, managed: bool) -> Result<(), String> {
    let mut objects: BTreeSet<(String, String)> = BTreeSet::new();
    let mut kinds: BTreeSet<String> = BTreeSet::new();
    for raw_doc in rendered.split("\n---") {
        let mut kind: Option<String> = None;
        let mut name: Option<String> = None;
        let mut in_metadata = false;
        for line in raw_doc.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "---" {
                continue;
            }
            if !line.starts_with(' ') {
                in_metadata = line.starts_with("metadata:");
                if let Some(rest) = line.strip_prefix("kind:") {
                    kind = Some(rest.trim().to_owned());
                }
            } else if in_metadata
                && name.is_none()
                && let Some(rest) = line.strip_prefix("  name:")
            {
                name = Some(rest.trim().to_owned());
            }
        }
        if let Some(k) = kind {
            if matches!(k.as_str(), "Deployment" | "Job") {
                validate_workload(name.as_deref().unwrap_or_default(), raw_doc)?;
            }
            kinds.insert(k.clone());
            objects.insert((k, name.unwrap_or_default()));
        }
    }

    for (req_kind, req_name) in [
        ("Deployment", "persica"),
        ("Job", "persica-migrate"),
        ("Job", "persica-reconcile"),
        ("Service", "persica"),
        ("Service", "persica-admin"),
    ] {
        if !objects.contains(&(req_kind.to_owned(), req_name.to_owned())) {
            return Err(format!(
                "missing {req_kind}/{req_name} in Kubernetes manifests: {objects:?}"
            ));
        }
    }
    for req_kind in ["Certificate", "ServiceMonitor"] {
        if kinds.contains(req_kind) != managed {
            return Err(format!("only the managed overlay must include {req_kind}"));
        }
    }
    for req_kind in ["PodDisruptionBudget", "NetworkPolicy"] {
        if !kinds.contains(req_kind) {
            return Err(format!(
                "missing kind {req_kind} in Kubernetes manifests: {kinds:?}"
            ));
        }
    }
    if kinds.contains("Secret") {
        return Err("rendered kustomize base must not contain Secret objects".to_owned());
    }
    Ok(())
}

fn validate_workload(name: &str, document: &str) -> Result<(), String> {
    let phase = match name {
        "persica" => "serve",
        "persica-migrate" => "migrate",
        "persica-reconcile" => "reconcile",
        _ => return Err(format!("unexpected workload {name}")),
    };
    if !document.contains(&format!("persica.io/phase: {phase}"))
        || !document.contains("automountServiceAccountToken: false")
        || !document.contains("runAsNonRoot: true")
        || !document.contains("medium: Memory")
        || !document.contains("stage-credentials")
        || document.contains("ghcr.io/example/")
    {
        return Err(format!(
            "check the rollout phase, image, and private volumes for {name}"
        ));
    }
    if phase == "reconcile" {
        if document.contains("database-url") || document.contains("pg-client-tls") {
            return Err("the reconcile Job must not mount database credentials".to_owned());
        }
    } else if !document.contains("restartPolicy: Always")
        || !document.contains("pg-tls-sidecar")
        || document.contains("tcpSocket:")
    {
        return Err(format!("check the native loopback sidecar for {name}"));
    }
    if phase == "serve"
        && (document.contains("httpGet:")
            || document.matches("- probe\n").count() != 3
            || !document.contains("/readyz")
            || !document.contains("/healthz"))
    {
        return Err("configure all three HTTP/2 probes on the server".to_owned());
    }
    Ok(())
}

fn mint_admin_token(server_bin: &Path, root: &Path, out_path: &Path) -> Result<String, String> {
    let mut cmd = Command::new(server_bin);
    cmd.current_dir(root)
        .args(["keygen", "--kind", "token", "--out"])
        .arg(out_path);
    let stdout = run_checked(&mut cmd, "persica keygen --kind token")?;
    let val: Value =
        serde_json::from_str(&stdout).map_err(|e| format!("parse token keygen JSON: {e}"))?;
    val.get("token")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "missing token field in keygen output".to_owned())
}

fn bearer_req(method: Method, token: &str) -> Request {
    Request::new(method).with_header(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("valid auth header"),
    )
}

async fn run_reconcile(
    server_bin: &Path,
    root: &Path,
    state_file: &Path,
    admin_url: &str,
    admin_token_file: &Path,
    ca_cert: &Path,
    prune: bool,
) -> Result<Value, String> {
    let mut cmd = Command::new(server_bin);
    cmd.current_dir(root)
        .arg("reconcile")
        .arg("--file")
        .arg(state_file)
        .args(["--admin-url", admin_url])
        .arg("--admin-token-file")
        .arg(admin_token_file)
        .arg("--ca-bundle")
        .arg(ca_cert);
    if prune {
        cmd.arg("--prune");
    }
    let out = run_checked_async(&mut cmd, "persica reconcile").await?;
    serde_json::from_str(&out).map_err(|e| format!("parse reconcile JSON: {e}\noutput:\n{out}"))
}

fn assert_reconcile_counts(
    val: &Value,
    cc: u64,
    cu: u64,
    cd: u64,
    pc: u64,
    pu: u64,
    pd: u64,
) -> Result<(), String> {
    let get = |k: &str| val.get(k).and_then(Value::as_u64);
    if get("clients_created") == Some(cc)
        && get("clients_updated") == Some(cu)
        && get("clients_deleted") == Some(cd)
        && get("principals_created") == Some(pc)
        && get("principals_updated") == Some(pu)
        && get("principals_deleted") == Some(pd)
    {
        Ok(())
    } else {
        Err(format!("unexpected reconcile counts: {val}"))
    }
}

async fn fetch_tls_fingerprint(
    admin_url: &str,
    ca_cert: &Path,
    token: &str,
) -> Result<String, String> {
    let resp = wire::send_async(
        &format!("{admin_url}/admin/v1/tls"),
        Some(ca_cert),
        &bearer_req(Method::GET, token),
    )
    .await
    .map_err(|e| format!("GET /admin/v1/tls failed: {e}"))?;
    let val: Value = serde_json::from_slice(resp.body())
        .map_err(|e| format!("parse /admin/v1/tls JSON: {e}"))?;
    val.get("fingerprint_sha256")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("missing fingerprint_sha256 in {val}"))
}

fn write_with_mtime(path: &Path, bytes: &[u8], mode: u32, mtime: SystemTime) -> Result<(), String> {
    fs::write(path, bytes).map_err(|e| format!("write {}: {e}", path.display()))?;
    set_mode(path, mode)?;
    let file = File::options()
        .write(true)
        .open(path)
        .map_err(|e| format!("open {} for set_times: {e}", path.display()))?;
    file.set_times(FileTimes::new().set_modified(mtime))
        .map_err(|e| format!("set_times {}: {e}", path.display()))?;
    Ok(())
}

fn otlp_file_contains_span(
    raw: &str,
    expected_service: &str,
    expected_tid: &str,
    expected_parent: &str,
) -> Result<bool, String> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let doc: Value =
            serde_json::from_str(trimmed).map_err(|e| format!("parse OTLP JSON line: {e}"))?;
        let Some(rspans) = doc.get("resourceSpans").and_then(Value::as_array) else {
            continue;
        };
        for rs in rspans {
            let service_matches = rs
                .get("resource")
                .and_then(|r| r.get("attributes"))
                .and_then(Value::as_array)
                .is_some_and(|attrs| {
                    attrs.iter().any(|a| {
                        a.get("key").and_then(Value::as_str) == Some("service.name")
                            && a.get("value")
                                .and_then(|v| v.get("stringValue"))
                                .and_then(Value::as_str)
                                == Some(expected_service)
                    })
                });
            if !service_matches {
                continue;
            }
            let Some(sspans) = rs.get("scopeSpans").and_then(Value::as_array) else {
                continue;
            };
            for ss in sspans {
                let Some(spans) = ss.get("spans").and_then(Value::as_array) else {
                    continue;
                };
                for span in spans {
                    let tid = span
                        .get("traceId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    let pid = span
                        .get("parentSpanId")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if tid == expected_tid && pid == expected_parent {
                        return Ok(true);
                    }
                }
            }
        }
    }
    Ok(false)
}
