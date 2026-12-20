//! Deterministic parser fuzzing sweep (`cargo xtask fuzz [--cases 2000]`).
//!
//! Runs all twenty-two named `proptest` parser fuzz targets across
//! `persica-testkit` and `persica-server` and verifies that every expected
//! target remains registered.
//!
//! # Security Invariant
//!
//! Fails closed if any named untrusted-input parser fuzz target disappears or
//! panics under adversarial generated input.

use std::env;
use std::path::Path;
use std::process::Command;

use crate::process::{run_checked_async, run_streaming_async};

const TESTKIT_TARGETS: &[&str] = &[
    "fuzz_client_jwks_parser",
    "fuzz_client_assertion_verifier",
    "fuzz_dpop_proof_verifier",
    "fuzz_mldsa_pkcs8_choice_parser",
    "fuzz_pqc_akp_and_p384_jwk_parser",
    "fuzz_multi_value_resource_form_parser",
    "fuzz_external_jwks_and_rsa_parser",
    "fuzz_actor_chain_parser_and_depth_cap",
    "fuzz_spiffe_id_and_cert_thumbprint_parser",
    "fuzz_external_assertion_verifier",
    "fuzz_cimd_url_and_document_parser",
    "fuzz_id_jag_assertion_verifier",
    "fuzz_acr_values_parser",
    "fuzz_authorization_details_parser_and_subset",
];

const SERVER_TARGETS: &[&str] = &[
    "fuzz_hybrid_tls_kx_shares",
    "fuzz_proto_wire_reader_never_panics_and_enforces_bounds",
    "fuzz_grpc_framing_and_timeout_parser_never_panics_and_enforces_bounds",
    "fuzz_admin_grpc_request_decoders_never_panics_across_all_methods",
    "fuzz_traceparent_parser_never_panics_and_enforces_w3c_format",
    "fuzz_override_css_validator_never_panics_and_enforces_bounds",
    "fuzz_x509_presented_cert_extractor_never_panics",
    "fuzz_outbound_ip_ssrf_guard_denies_all_non_global",
];

/// Runs deterministic parser fuzzing across all 22 named targets.
///
/// # Errors
///
/// Returns an error string when argument parsing fails, any target fails, or
/// any expected fuzz target is absent from `--list`.
pub async fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let cases = parse_cases(args)?;
    let cases_str = cases.to_string();

    let mut tk_run = Command::new("cargo");
    tk_run
        .current_dir(root)
        .env("PROPTEST_CASES", &cases_str)
        .args([
            "test",
            "-p",
            "persica-testkit",
            "--test",
            "fuzz_targets",
            "--locked",
        ]);
    run_streaming_async(&mut tk_run, "persica-testkit fuzz_targets").await?;

    let mut srv_run = Command::new("cargo");
    srv_run
        .current_dir(root)
        .env("PROPTEST_CASES", &cases_str)
        .args([
            "test",
            "-p",
            "persica-server",
            "--test",
            "fuzz_targets",
            "--locked",
        ]);
    run_streaming_async(&mut srv_run, "persica-server fuzz_targets").await?;

    let mut tk_list_cmd = Command::new("cargo");
    tk_list_cmd.current_dir(root).args([
        "test",
        "-p",
        "persica-testkit",
        "--test",
        "fuzz_targets",
        "--locked",
        "--",
        "--list",
    ]);
    let tk_list = run_checked_async(&mut tk_list_cmd, "list persica-testkit fuzz_targets").await?;

    let mut srv_list_cmd = Command::new("cargo");
    srv_list_cmd.current_dir(root).args([
        "test",
        "-p",
        "persica-server",
        "--test",
        "fuzz_targets",
        "--locked",
        "--",
        "--list",
    ]);
    let srv_list = run_checked_async(&mut srv_list_cmd, "list persica-server fuzz_targets").await?;

    for target in TESTKIT_TARGETS {
        let expected = format!("{target}: test");
        if !tk_list.lines().any(|line| line.trim() == expected) {
            return Err(format!("fuzz: missing expected fuzz target: {target}"));
        }
    }
    for target in SERVER_TARGETS {
        let expected = format!("{target}: test");
        if !srv_list.lines().any(|line| line.trim() == expected) {
            return Err(format!(
                "fuzz: missing expected server fuzz target: {target}"
            ));
        }
    }

    let tk_count = tk_list
        .lines()
        .filter(|line| line.trim().ends_with(": test"))
        .count();
    let srv_count = srv_list
        .lines()
        .filter(|line| line.trim().ends_with(": test"))
        .count();
    let total = tk_count + srv_count;
    println!(
        "fuzz: ok: all {total} deterministic parser fuzz targets passed ({cases} cases per target)"
    );
    Ok(())
}

fn parse_cases(args: &[String]) -> Result<u32, String> {
    let mut cases: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cases" => {
                let raw = args
                    .get(i + 1)
                    .ok_or_else(|| "fuzz: --cases requires a positive integer value".to_owned())?;
                let parsed: u32 = raw
                    .parse()
                    .map_err(|_| format!("fuzz: invalid --cases value '{raw}'"))?;
                if parsed == 0 {
                    return Err("fuzz: --cases must be greater than zero".to_owned());
                }
                cases = Some(parsed);
                i += 2;
            }
            other => {
                return Err(format!("fuzz: unrecognized argument '{other}'"));
            }
        }
    }
    if let Some(c) = cases {
        return Ok(c);
    }
    if let Ok(raw) = env::var("FUZZ_CASES")
        && !raw.is_empty()
    {
        return raw
            .parse::<u32>()
            .map_err(|_| format!("fuzz: invalid FUZZ_CASES value '{raw}'"));
    }
    Ok(2000)
}
