//! Local Client ID Metadata Document (CIMD) server wrapper
//! (`cargo xtask serve-cimd --listen <addr> --cert <path> --key <path>`).
//!
//! Delegates directly to [`persica_testkit::suites::mcp_agents::serve_cimd`] so
//! interactive AI agent and MCP tutorials serve a local TLS 1.3 `h2` metadata
//! document without a standalone helper binary.
//!
//! # Security Invariant
//!
//! Binds strictly the caller-specified socket address and TLS keypair without
//! reading ambient environment variables.

use std::net::SocketAddr;
use std::path::PathBuf;

/// Parses CLI arguments and serves the local CIMD metadata document.
///
/// # Errors
///
/// Returns an error string when required flags are missing or invalid, or when
/// the TLS listener fails.
pub async fn run(args: &[String]) -> Result<(), String> {
    let mut listen: Option<SocketAddr> = None;
    let mut cert: Option<PathBuf> = None;
    let mut key: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--listen" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "serve-cimd: --listen requires a socket address".to_owned())?;
                listen = Some(
                    raw.parse::<SocketAddr>()
                        .map_err(|err| format!("serve-cimd: invalid --listen '{raw}': {err}"))?,
                );
                i += 2;
            }
            "--cert" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "serve-cimd: --cert requires a file path".to_owned())?;
                cert = Some(PathBuf::from(raw));
                i += 2;
            }
            "--key" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "serve-cimd: --key requires a file path".to_owned())?;
                key = Some(PathBuf::from(raw));
                i += 2;
            }
            other => {
                return Err(format!("serve-cimd: unrecognized argument '{other}'"));
            }
        }
    }

    let listen = listen.ok_or_else(|| {
        "serve-cimd: missing required --listen <addr> (example: 127.0.0.1:8444)".to_owned()
    })?;
    let cert = cert.ok_or_else(|| "serve-cimd: missing required --cert <path>".to_owned())?;
    let key = key.ok_or_else(|| "serve-cimd: missing required --key <path>".to_owned())?;

    tokio::task::spawn_blocking(move || {
        persica_testkit::suites::mcp_agents::serve_cimd(listen, &cert, &key)
    })
    .await
    .map_err(|err| format!("serve-cimd task failed: {err}"))?
}
