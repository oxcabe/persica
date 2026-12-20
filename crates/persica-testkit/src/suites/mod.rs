//! End-to-end protocol and operational verification suites.
//!
//! Each submodule encapsulates one live verification suite that drives a
//! running `persica-server` instance over TLS 1.3 and HTTP/2 (`h2`). Callers
//! invoke these suites directly from Rust tests or runner commands without
//! spawning standalone checker binaries.
//!
//! # Security Invariant
//!
//! Every suite trusts only the explicit CA certificate path that its caller
//! supplies, follows zero redirects automatically, and returns structured
//! verdicts without printing raw tokens, cookies, private keys, or secrets.

pub mod authorization_code;
pub mod conformance;
pub mod interop;
pub mod mcp_agents;
pub mod metadata;
pub mod mfa;
pub mod oidc;
pub mod operations;
pub mod services_dpop;
pub mod token_lifecycle;
pub mod workloads;

/// Runs an async future on a Tokio runtime without panicking when the caller
/// already executes inside a Tokio runtime context.
///
/// # Security Invariant
///
/// The temporary runtime executes only the supplied future and shuts down
/// cleanly when that future finishes, so background tasks cannot outlive one
/// verification suite invocation.
pub(crate) fn run_async<F, T>(future: F) -> Result<T, String>
where
    F: std::future::Future<Output = Result<T, String>> + Send + 'static,
    T: Send + 'static,
{
    let exec = move || -> Result<T, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|error| format!("Tokio runtime build failed: {error}"))?;
        runtime.block_on(future)
    };
    if tokio::runtime::Handle::try_current().is_ok() {
        std::thread::spawn(exec)
            .join()
            .map_err(|_| String::from("suite runtime worker thread panicked"))?
    } else {
        exec()
    }
}
