//! Release dependency and advisory audit (`cargo xtask release`).
//!
//! Runs full `cargo deny --locked check` against `deny.toml` and `cargo audit`
//! against the RustSec advisory database with the two explicitly documented
//! dev-only advisory ignores (`RUSTSEC-2023-0071` and `RUSTSEC-2026-0543`).
//!
//! # Security Invariant
//!
//! Reports both check outcomes before exiting non-zero so a failure in one
//! audit never hides findings from the other.

use std::path::Path;
use std::process::Command;

use crate::process::{run_checked, run_streaming_async};

/// Executes the release dependency and vulnerability checks against `root`.
///
/// # Errors
///
/// Returns an error string when `cargo-deny` or `cargo-audit` is missing or
/// reports a policy or advisory violation.
pub async fn run(root: &Path) -> Result<(), String> {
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
        "RUSTSEC-2023-0071",
        "--ignore",
        "RUSTSEC-2026-0543",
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
