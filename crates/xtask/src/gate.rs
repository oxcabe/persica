//! Per-change verification gate (`cargo xtask gate`).
//!
//! Runs formatting, Clippy, rustdoc, workspace tests, offline `cargo-deny`,
//! dependency checks, and living documentation checks. The gate runs doc
//! tests separately when it uses `cargo-nextest`.
//!
//! # Security Invariant
//!
//! Cargo keeps the lockfile fixed during builds, tests, and dependency checks.
//! Clippy and rustdoc treat warnings as errors. The dependency policy checks
//! run offline.

use std::path::Path;
use std::process::Command;

use crate::process::{has_tool, run_streaming_async};
use crate::{docs, gate_deps};

/// Executes the full per-change verification gate suite against `root`.
///
/// # Errors
///
/// Returns an error string naming the first failing verification step.
pub async fn run(root: &Path) -> Result<(), String> {
    let mut fmt = Command::new("cargo");
    fmt.current_dir(root).args(["fmt", "--all", "--check"]);
    run_streaming_async(&mut fmt, "cargo fmt --all --check").await?;

    let mut clippy = Command::new("cargo");
    clippy.current_dir(root).args([
        "clippy",
        "--workspace",
        "--all-targets",
        "--locked",
        "--",
        "-D",
        "warnings",
    ]);
    run_streaming_async(&mut clippy, "cargo clippy").await?;

    let mut rustdoc = Command::new("cargo");
    rustdoc
        .current_dir(root)
        // Cargo gives the encoded options precedence over RUSTDOCFLAGS.
        .env("CARGO_ENCODED_RUSTDOCFLAGS", "-Dwarnings")
        .args(["doc", "--workspace", "--no-deps", "--locked"]);
    run_streaming_async(&mut rustdoc, "cargo doc --workspace --no-deps --locked").await?;

    if has_tool("cargo-nextest") {
        let mut nextest = Command::new("cargo");
        nextest
            .current_dir(root)
            .args(["nextest", "run", "--workspace", "--locked"]);
        run_streaming_async(&mut nextest, "cargo nextest run").await?;

        let mut doctests = Command::new("cargo");
        doctests
            .current_dir(root)
            .args(["test", "--workspace", "--doc", "--locked"]);
        run_streaming_async(&mut doctests, "cargo test --doc").await?;
    } else {
        let mut tests = Command::new("cargo");
        tests
            .current_dir(root)
            .args(["test", "--workspace", "--locked"]);
        run_streaming_async(&mut tests, "cargo test --workspace").await?;
    }

    let mut deny = Command::new("cargo");
    deny.current_dir(root).args([
        "deny",
        "--locked",
        "--offline",
        "check",
        "bans",
        "licenses",
        "sources",
    ]);
    run_streaming_async(&mut deny, "cargo deny check bans licenses sources").await?;

    gate_deps::run(root)?;
    docs::run(root)?;

    println!(
        "gate: ok: formatting, Clippy, rustdoc, tests, cargo-deny, gate-deps, and docs passed"
    );
    Ok(())
}
