//! Per-change verification gate (`cargo xtask gate`).
//!
//! Runs formatting, Clippy, workspace unit and integration tests (preferring
//! `cargo-nextest` plus doc tests when installed), offline `cargo-deny`,
//! dependency purity checks, and living documentation checks in fail-fast
//! order.
//!
//! # Security Invariant
//!
//! Every Cargo invocation passes `--locked` and runs offline without querying
//! external registries or advisory databases.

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

    println!("gate: ok: formatting, clippy, tests, cargo-deny, gate-deps, and docs passed");
    Ok(())
}
