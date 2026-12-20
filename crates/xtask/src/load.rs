//! Release-mode TLS 1.3 and HTTP/2 load test runner
//! (`cargo xtask load [--skip-postgres | --enforce-targets]`).
//!
//! Builds the release `persica` and `load-test` binaries, optionally launches
//! an ephemeral PostgreSQL 18 cluster over a short local Unix socket, raises
//! the soft file-descriptor limit where the host permits, and runs the
//! benchmark harness.
//!
//! # Security Invariant
//!
//! Ephemeral PostgreSQL clusters bind only a private Unix domain socket under
//! a private temporary directory and shut down on drop or cancellation.

use std::env;
use std::path::Path;
use std::process::Command;

use crate::cargo_meta::workspace_bin;
use crate::process::{EphemeralPostgres, run_streaming_async};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Workload {
    InMemory,
    Both,
    Release,
}

impl Workload {
    fn parse(args: &[String], skip_postgres: bool) -> Result<Self, String> {
        match args {
            [] if skip_postgres => Ok(Self::InMemory),
            [] => Ok(Self::Both),
            [flag] if flag == "--skip-postgres" => Ok(Self::InMemory),
            [flag] if flag == "--enforce-targets" => Ok(Self::Release),
            _ => Err("load: expected --skip-postgres or --enforce-targets".to_owned()),
        }
    }

    // Only the standalone measurements accept local workload overrides.
    // The release run uses the defaults in the benchmark binary.
    fn options(self, lookup: impl Fn(&str) -> Option<String>) -> Vec<String> {
        if self == Self::Release {
            return vec!["--enforce-targets".to_owned()];
        }
        let mut options = Vec::new();
        for (name, flag) in [
            ("LOAD_IDLE_CONNECTIONS", "--idle"),
            ("LOAD_TOKEN_RPS", "--token-rps"),
            ("LOAD_TOKEN_SECS", "--token-secs"),
            ("LOAD_JWKS_REQS", "--jwks-reqs"),
            ("LOAD_PG_RPS", "--pg-rps"),
            ("LOAD_PG_SECS", "--pg-secs"),
        ] {
            if let Some(value) = lookup(name).filter(|v| !v.is_empty()) {
                options.extend([flag.to_owned(), value]);
            }
        }
        options
    }
}

/// Executes the release-mode load test against `root`.
///
/// # Errors
///
/// Returns an error string when argument parsing, compilation, PostgreSQL
/// startup, or the load test fails.
pub async fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let workload = Workload::parse(args, env::var("LOAD_SKIP_POSTGRES").as_deref() == Ok("1"))?;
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

    let postgres = if workload == Workload::InMemory {
        println!("load: running the in-memory workload only");
        None
    } else {
        Some(EphemeralPostgres::start("ld", 128)?)
    };

    // Raise soft open-file limit safely via shell wrapper without unsafe code.
    let mut cmd = Command::new("sh");
    cmd.current_dir(root)
        .args([
            "-c",
            "ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true; exec \"$@\"",
            "--",
        ])
        .arg(load_bin)
        .arg(server_bin)
        .arg(root.join("fixtures/tls/dev-certificate.pem"))
        .arg(root.join("fixtures/tls/dev-key.pem"))
        .arg(root.join("fixtures/keys"))
        .arg(root.join("fixtures/credentials/demo.phc"))
        .args(workload.options(|name| env::var(name).ok()));
    if let Some(pg) = &postgres {
        cmd.arg("--postgres-url").arg(pg.create_db("iam_load")?);
    }
    run_streaming_async(&mut cmd, "load-test").await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_requires_postgres_and_the_default_load_even_in_a_tuned_shell() {
        let workload = Workload::parse(&["--enforce-targets".into()], true).unwrap();
        assert_eq!(workload, Workload::Release);
        assert_eq!(
            workload.options(|_| Some("1".into())),
            ["--enforce-targets"]
        );
        assert!(
            Workload::parse(
                &["--enforce-targets".into(), "--skip-postgres".into()],
                false
            )
            .is_err()
        );
    }

    #[test]
    fn local_measurements_require_an_explicit_opt_out_to_skip_postgres() {
        assert_eq!(Workload::parse(&[], false).unwrap(), Workload::Both);
        assert_eq!(Workload::parse(&[], true).unwrap(), Workload::InMemory);
        let local = Workload::parse(&["--skip-postgres".into()], false).unwrap();
        assert_eq!(local, Workload::InMemory);
        assert_eq!(
            local.options(|key| (key == "LOAD_TOKEN_RPS").then(|| "2".into())),
            ["--token-rps", "2"]
        );
    }
}
