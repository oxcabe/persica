//! Release-mode TLS 1.3 and HTTP/2 load test runner
//! (`cargo xtask load [--skip-postgres]`).
//!
//! Builds the release `persica` and `load-test` binaries, optionally launches
//! an ephemeral PostgreSQL 18 cluster over a short local Unix socket, raises
//! the soft file-descriptor limit where the host permits, and runs the
//! benchmark harness.
//!
//! # Security Invariant
//!
//! Ephemeral PostgreSQL clusters bind only a private Unix domain socket under
//! `/tmp/px-<pid>-<seq>/s` and shut down cleanly on drop or signal
//! cancellation.

use std::env;
use std::path::Path;
use std::process::Command;

use crate::cargo_meta::workspace_bin;
use crate::process::{EphemeralPostgres, has_tool, run_streaming_async};

/// Executes the release-mode load test against `root`.
///
/// # Errors
///
/// Returns an error string when argument parsing, compilation, PostgreSQL
/// startup, or the load test fails.
pub async fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let mut skip_postgres = env::var("LOAD_SKIP_POSTGRES").as_deref() == Ok("1");
    for arg in args {
        match arg.as_str() {
            "--skip-postgres" => skip_postgres = true,
            other => return Err(format!("load: unrecognized argument '{other}'")),
        }
    }

    let idle_conns = env_or("LOAD_IDLE_CONNECTIONS", "1000");
    let token_rps = env_or("LOAD_TOKEN_RPS", "1000");
    let token_secs = env_or("LOAD_TOKEN_SECS", "3");
    let jwks_reqs = env_or("LOAD_JWKS_REQS", "20000");
    let pg_rps = env_or("LOAD_PG_RPS", "250");
    let pg_secs = env_or("LOAD_PG_SECS", "3");

    let mut build = Command::new("cargo");
    build.current_dir(root).args([
        "build",
        "--release",
        "-p",
        "persica-server",
        "-p",
        "persica-testkit",
        "--bin",
        "persica",
        "--bin",
        "load-test",
        "--locked",
    ]);
    run_streaming_async(&mut build, "cargo build --release persica load-test").await?;

    let server_bin = workspace_bin(root, "persica", true);
    let load_bin = workspace_bin(root, "load-test", true);

    let mut _pg_guard: Option<EphemeralPostgres> = None;
    let pg_url = if skip_postgres {
        println!("load: notice: PostgreSQL skipped; running in-memory baseline only");
        None
    } else if has_tool("initdb") && has_tool("pg_ctl") && has_tool("createdb") {
        let pg = EphemeralPostgres::start("ld", 128)?;
        let url = pg.create_db("iam_load")?;
        _pg_guard = Some(pg);
        Some(url)
    } else {
        println!(
            "load: notice: PostgreSQL tooling (initdb, pg_ctl, createdb) is absent on PATH; running in-memory baseline only"
        );
        None
    };

    let mut load_args: Vec<String> = vec![
        load_bin.to_string_lossy().into_owned(),
        server_bin.to_string_lossy().into_owned(),
        root.join("fixtures/tls/dev-certificate.pem")
            .to_string_lossy()
            .into_owned(),
        root.join("fixtures/tls/dev-key.pem")
            .to_string_lossy()
            .into_owned(),
        root.join("fixtures/keys").to_string_lossy().into_owned(),
        root.join("fixtures/credentials/demo.phc")
            .to_string_lossy()
            .into_owned(),
        "--token-rps".to_owned(),
        token_rps,
        "--token-secs".to_owned(),
        token_secs,
        "--jwks-reqs".to_owned(),
        jwks_reqs,
        "--idle".to_owned(),
        idle_conns,
    ];
    if let Some(url) = pg_url {
        load_args.push("--postgres-url".to_owned());
        load_args.push(url);
        load_args.push("--pg-rps".to_owned());
        load_args.push(pg_rps);
        load_args.push("--pg-secs".to_owned());
        load_args.push(pg_secs);
    }

    // Raise soft open-file limit safely via shell wrapper without unsafe code.
    let mut cmd = Command::new("sh");
    cmd.current_dir(root)
        .args([
            "-c",
            "ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true; exec \"$@\"",
            "--",
        ])
        .args(&load_args);
    run_streaming_async(&mut cmd, "load-test").await
}

fn env_or(name: &str, default: &str) -> String {
    env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| default.to_owned())
}
