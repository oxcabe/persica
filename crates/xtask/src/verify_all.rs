//! Full evidence and gate pipeline (`cargo xtask verify-all`).
//!
//! Runs `gate`, `verify-postgres`, `verify-interop`, `verify-cloud-scale`,
//! `package`, `load`, and `fuzz` sequentially, recording per-stage wall-clock
//! durations and printing a summary table upon completion or failure.
//!
//! # Security Invariant
//!
//! Runs inside the top-level signal-cancellation `tokio::select!` scope so
//! `SIGINT`, `SIGTERM`, or `SIGHUP` immediately unwinds active stage futures
//! and tears down every managed subprocess and temporary directory via RAII.

use std::path::Path;
use std::time::{Duration, Instant};

use crate::{cloud_scale, fuzz, gate, interop, load, package, postgres};

/// Runs all verification stages sequentially and prints stage timing totals.
///
/// # Errors
///
/// Returns the error from the first failing stage after printing the timing
/// summary for completed stages.
pub async fn run(root: &Path) -> Result<(), String> {
    let total_start = Instant::now();
    let mut timings: Vec<(&'static str, Duration, &'static str)> = Vec::new();

    let stages: &[&str] = &[
        "gate",
        "verify-postgres",
        "verify-interop",
        "verify-cloud-scale",
        "package",
        "load",
        "fuzz",
    ];

    for &stage in stages {
        println!("\n=== xtask stage: {stage} ===");
        let started = Instant::now();
        let outcome = match stage {
            "gate" => gate::run(root).await,
            "verify-postgres" => postgres::run(root).await,
            "verify-interop" => interop::run(root, &[]).await,
            "verify-cloud-scale" => cloud_scale::run(root).await,
            "package" => package::run(root, &[]).await,
            "load" => load::run(root, &["--enforce-targets".into()]).await,
            "fuzz" => fuzz::run(root, &["--cases".into(), fuzz::RELEASE_CASES.to_string()]).await,
            _ => unreachable!("unknown stage"),
        };
        let elapsed = started.elapsed();
        match outcome {
            Ok(()) => {
                timings.push((stage, elapsed, "ok"));
            }
            Err(err) => {
                timings.push((stage, elapsed, "FAILED"));
                print_summary(&timings, total_start.elapsed());
                return Err(format!("verify-all failed at stage '{stage}': {err}"));
            }
        }
    }

    print_summary(&timings, total_start.elapsed());
    println!("verify-all: ok: all verification stages passed");
    Ok(())
}

fn print_summary(timings: &[(&'static str, Duration, &'static str)], total: Duration) {
    println!("\n=== xtask verify-all timing summary ===");
    for (stage, dur, status) in timings {
        println!("  {stage:<20} {:>7.2}s  {status}", dur.as_secs_f64());
    }
    println!("  {:<20} {:>7.2}s", "total", total.as_secs_f64());
}
