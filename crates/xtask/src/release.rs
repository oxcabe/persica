//! Release dependency and advisory audit (`cargo xtask release`).
//!
//! Runs `gate-deps` before `cargo deny --locked check` and `cargo audit`.
//! The unpublished `persica-testkit` crate declares `openidconnect` as a
//! normal dependency. The client brings `rsa` 0.9 and `chrono` into both
//! `persica-testkit` and `xtask`.
//!
//! # Security Invariant
//!
//! Verifies that the two advisory exceptions in `deny.toml` apply only to
//! verification tools. Reports both audit outcomes even if the first fails.

use std::path::Path;
use std::process::Command;

use crate::gate_deps;
use crate::process::{run_checked, run_streaming_async};

/// Executes the release dependency and vulnerability checks against `root`.
///
/// # Errors
///
/// Returns an error string if a dependency check fails or an audit tool is
/// missing.
pub async fn run(root: &Path) -> Result<(), String> {
    gate_deps::run(root)?;

    let mut deny_ver = Command::new("cargo");
    deny_ver.current_dir(root).args(["deny", "--version"]);
    if run_checked(&mut deny_ver, "cargo deny --version").is_err() {
        return Err(
            "release: cargo-deny is not installed; run: cargo install --locked cargo-deny --version 0.21.0"
                .to_owned(),
        );
    }

    let mut audit_ver = Command::new("cargo");
    audit_ver.current_dir(root).args(["audit", "--version"]);
    if run_checked(&mut audit_ver, "cargo audit --version").is_err() {
        return Err(
            "release: cargo-audit is not installed; run: cargo install --locked cargo-audit"
                .to_owned(),
        );
    }

    let mut failures = Vec::new();

    let mut deny = Command::new("cargo");
    deny.current_dir(root).args(["deny", "--locked", "check"]);
    match run_streaming_async(&mut deny, "cargo deny check").await {
        Ok(()) => println!("release: cargo deny check: ok"),
        Err(err) => {
            eprintln!("release: cargo deny check: failed");
            failures.push(err);
        }
    }

    let mut audit = Command::new("cargo");
    audit.current_dir(root).args([
        "audit",
        "--ignore",
        gate_deps::RSA_ADVISORY,
        "--ignore",
        gate_deps::CHRONO_ADVISORY,
    ]);
    match run_streaming_async(&mut audit, "cargo audit").await {
        Ok(()) => println!("release: cargo audit: ok"),
        Err(err) => {
            eprintln!("release: cargo audit: failed");
            failures.push(err);
        }
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}
