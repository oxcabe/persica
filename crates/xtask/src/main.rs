//! Pure-Rust workspace automation, gate, and evidence runner (`cargo xtask`).
//!
//! Replaces shell-based verification scripts with typed, cross-platform Rust
//! subcommands sharing RAII subprocess, temporary directory, and ephemeral
//! PostgreSQL cleanup primitives.
//!
//! # Security Invariant
//!
//! Enforces `#![forbid(unsafe_code)]`, runs every managed subprocess in its
//! own Unix process group, and selects the active subcommand future against
//! `SIGINT`, `SIGTERM`, and `SIGHUP` so cancellation always unwinds RAII
//! `Drop` guards cleanly.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod browser;
mod cargo_meta;
mod cloud_scale;
mod docs;
mod fuzz;
mod gate;
mod gate_deps;
mod interop;
mod load;
mod package;
mod postgres;
mod process;
mod release;
mod serve_cimd;
mod verify_all;

use std::env;
use std::process::ExitCode;

use cargo_meta::workspace_root;

const HELP_TEXT: &str = "\
Persica workspace verification and automation runner (cargo xtask)

Usage:
  cargo xtask <command> [options]

Commands:
  browser             Open the local sign-in example in a temporary Firefox profile
  gate                Run fmt, Clippy, rustdoc, tests, offline cargo-deny, gate-deps, and docs
  gate-deps           Verify the core allowlist, purity, ports, HTTP/2 isolation, publishability, and release dependencies [--root <path>]
  docs                Verify living Markdown links, GFM anchors, ADRs, Red Hat style, and undercover hygiene [--root <path>]
  verify-postgres     Run all 6 ignored PostgreSQL test suites, pg_dump/psql restore, and /readyz 503 proof
  verify-interop      Run external-tool interop checks [--client] [--pqc] [--grpc] [--prometheus] [--node]
  verify-cloud-scale  Run Kubernetes, otelcol, PostgreSQL, reconcile, SIGHUP/mtime rotation, branding, and Prometheus checks
  package             Verify publishability, offline cargo package, zero C/asm tree, and live TLS rotation [--cargo-only]
  load                Run release-mode TLS 1.3 and HTTP/2 load benchmarks [--skip-postgres | --enforce-targets]
  fuzz                Run parser property tests and regressions [--cases 2000]
  release             Run gate-deps, cargo-deny, and cargo-audit release checks
  serve-cimd          Serve a local TLS 1.3 h2 CIMD document (--listen <addr> --cert <path> --key <path>)
  verify-all          Run gate, verify-postgres, verify-interop, verify-cloud-scale, package, load with targets, and fuzz
";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print!("{HELP_TEXT}");
        return ExitCode::SUCCESS;
    }

    let command = args[0].clone();
    let rest = args[1..].to_vec();

    // Select the subcommand future against Unix termination signals so Ctrl-C,
    // SIGTERM, or SIGHUP drops the active future and runs every RAII Drop guard.
    let result = tokio::select! {
        outcome = dispatch(&command, &rest) => outcome,
        code = wait_for_termination_signal() => {
            eprintln!("xtask: interrupted by signal; cleaned up managed processes");
            return ExitCode::from(code);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{err}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(command: &str, args: &[String]) -> Result<(), String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{HELP_TEXT}");
        return Ok(());
    }
    let root = workspace_root();
    match command {
        "browser" => {
            reject_extra_args("browser", args)?;
            browser::run(&root).await
        }
        "gate" => {
            reject_extra_args("gate", args)?;
            gate::run(&root).await
        }
        "gate-deps" => {
            let gate_root = parse_optional_root("gate-deps", args)?.unwrap_or(root);
            gate_deps::run(&gate_root)
        }
        "docs" => {
            let docs_root = parse_optional_root("docs", args)?.unwrap_or(root);
            docs::run(&docs_root)
        }
        "verify-postgres" => {
            reject_extra_args("verify-postgres", args)?;
            postgres::run(&root).await
        }
        "verify-interop" => interop::run(&root, args).await,
        "verify-cloud-scale" => {
            reject_extra_args("verify-cloud-scale", args)?;
            cloud_scale::run(&root).await
        }
        "package" => package::run(&root, args).await,
        "load" => load::run(&root, args).await,
        "fuzz" => fuzz::run(&root, args).await,
        "release" => {
            reject_extra_args("release", args)?;
            release::run(&root).await
        }
        "serve-cimd" => serve_cimd::run(args).await,
        "verify-all" => {
            reject_extra_args("verify-all", args)?;
            verify_all::run(&root).await
        }
        other => Err(format!(
            "xtask: unknown command '{other}'\nRun `cargo xtask --help` for usage."
        )),
    }
}

fn parse_optional_root(
    command: &str,
    args: &[String],
) -> Result<Option<std::path::PathBuf>, String> {
    match args {
        [] => Ok(None),
        [flag, path] if flag == "--root" => Ok(Some(std::path::PathBuf::from(path))),
        _ => Err(format!(
            "{command}: expected optional `--root <path>`, got: {}",
            args.join(" ")
        )),
    }
}

fn reject_extra_args(command: &str, args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{command}: unexpected arguments: {}",
            args.join(" ")
        ))
    }
}

#[cfg(unix)]
async fn wait_for_termination_signal() -> u8 {
    use tokio::signal::unix::{SignalKind, signal};

    let mut sigint = signal(SignalKind::interrupt()).ok();
    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sighup = signal(SignalKind::hangup()).ok();

    tokio::select! {
        _ = async {
            if let Some(ref mut s) = sigint {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => 130,
        _ = async {
            if let Some(ref mut s) = sigterm {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => 143,
        _ = async {
            if let Some(ref mut s) = sighup {
                s.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => 129,
    }
}

#[cfg(not(unix))]
async fn wait_for_termination_signal() -> u8 {
    let _ = tokio::signal::ctrl_c().await;
    130
}
