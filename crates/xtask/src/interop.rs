//! Interoperability checks for `cargo xtask verify-interop`.
//!
//! By default, the command runs every check against live `persica` processes
//! on ephemeral loopback ports. Use one or more options to select checks.
//! - `--pqc` checks hybrid TLS negotiation with OpenSSL 3.5 or later and
//!   verifies the ML-DSA-65 and ES384 keys in the JSON Web Key Set (JWKS).
//! - `--grpc` compiles the schemas with `protoc` and uses `grpcurl` to check
//!   health, reflection refusal, and the administrative RPCs.
//! - `--prometheus` validates metrics with `promtool` and verifies that
//!   Prometheus scrapes `/metrics` over TLS 1.3 and HTTP/2.
//! - `--client` verifies both discovery documents and the JWKS
//!   with the independent `openidconnect` client.
//! - `--node` runs the browser client in Node.js to verify a passkey ID token.
//!
//! # Security Invariant
//!
//! Every live server uses ephemeral ports and isolated mode-`0700` temporary
//! directories, trusts only its explicit CA certificate path, and tears down
//! cleanly via RAII `Drop` guards.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use http::Method;
use http::header::{AUTHORIZATION, HeaderValue};
use persica_testkit::suites::interop;
use persica_testkit::suites::mfa::{self, MfaConfig};
use persica_testkit::suites::operations::{self, OperationsConfig};
use persica_testkit::wire::{self, Request};
use serde_json::Value;

use crate::cargo_meta::workspace_bin;
use crate::process::{
    ManagedProcess, PersicaProcess, TempWorkDir, has_tool, loopback_http_get, probe_free_port,
    require_tool, run_checked, run_checked_async, run_streaming_async, run_with_stdin, set_mode,
};

const ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";

struct Checks {
    pqc: bool,
    grpc: bool,
    prometheus: bool,
    client: bool,
    node: bool,
}

/// Selects every check by default. Repeated options run the check once.
fn selected_checks(args: &[String]) -> Result<Checks, String> {
    let all = args.is_empty();
    let mut checks = Checks {
        pqc: all,
        grpc: all,
        prometheus: all,
        client: all,
        node: all,
    };
    for arg in args {
        match arg.as_str() {
            "--pqc" => checks.pqc = true,
            "--grpc" => checks.grpc = true,
            "--prometheus" => checks.prometheus = true,
            "--client" => checks.client = true,
            "--node" => checks.node = true,
            other => return Err(format!("verify-interop: unrecognized argument '{other}'")),
        }
    }
    Ok(checks)
}

/// Runs the selected checks against temporary loopback servers.
///
/// # Errors
///
/// Returns an error if an option is unknown, a required tool is missing,
/// or a check fails.
pub async fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let checks = selected_checks(args)?;
    if checks.node {
        require_tool("node")?;
    }

    let mut build = Command::new("cargo");
    build
        .current_dir(root)
        .args(["build", "-p", "persica-server", "--locked"]);
    run_streaming_async(&mut build, "cargo build -p persica-server").await?;
    let server_bin = workspace_bin(root, "persica", false);

    if checks.pqc {
        verify_pqc(root, &server_bin).await?;
    }
    if checks.grpc {
        verify_grpc(root, &server_bin).await?;
    }
    if checks.prometheus {
        verify_prometheus(root, &server_bin).await?;
    }
    if checks.client || checks.node {
        verify_clients(root, &server_bin, &checks).await?;
    }

    println!("verify-interop: ok: requested interoperability checks passed");
    Ok(())
}

/// OpenSSL 3.5+ P-384 + ML-DSA-65 + ES384 + hybrid PQ TLS 1.3 negotiation check.
async fn verify_pqc(root: &Path, server_bin: &Path) -> Result<(), String> {
    require_tool("openssl")?;
    let work = TempWorkDir::new("interop-pqc")?;
    let keys_dir = work.create_subdir("keys", 0o700)?;
    let ca_key = work.path().join("ca-p384.key");
    let ca_cert = work.path().join("ca-p384.pem");
    let tls_key = work.path().join("tls-p384.key");
    let tls_csr = work.path().join("tls-p384.csr");
    let tls_cert = work.path().join("tls-p384.pem");
    let leaf_ext = work.path().join("leaf.ext");
    let mldsa_key = keys_dir.join("mldsa65-live.pem");
    let es384_key = keys_dir.join("es384-verify.pem");

    let mut gen_ca_key = Command::new("openssl");
    gen_ca_key.args([
        "genpkey",
        "-algorithm",
        "EC",
        "-pkeyopt",
        "ec_paramgen_curve:P-384",
        "-out",
        &ca_key.to_string_lossy(),
    ]);
    run_checked(&mut gen_ca_key, "openssl genpkey P-384 CA key")?;
    set_mode(&ca_key, 0o600)?;

    let mut gen_ca = Command::new("openssl");
    gen_ca.args([
        "req",
        "-new",
        "-x509",
        "-key",
        &ca_key.to_string_lossy(),
        "-out",
        &ca_cert.to_string_lossy(),
        "-days",
        "30",
        "-subj",
        "/CN=persica-pqc-test-ca",
        "-addext",
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    run_checked(&mut gen_ca, "openssl req P-384 test CA")?;

    let mut gen_tls = Command::new("openssl");
    gen_tls.args([
        "genpkey",
        "-algorithm",
        "EC",
        "-pkeyopt",
        "ec_paramgen_curve:P-384",
        "-out",
        &tls_key.to_string_lossy(),
    ]);
    run_checked(&mut gen_tls, "openssl genpkey P-384 TLS key")?;
    set_mode(&tls_key, 0o600)?;

    fs::write(
        &leaf_ext,
        "basicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature\n\
         extendedKeyUsage=serverAuth\n\
         subjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .map_err(|e| format!("write P-384 leaf ext file: {e}"))?;

    let mut gen_csr = Command::new("openssl");
    gen_csr.args([
        "req",
        "-new",
        "-key",
        &tls_key.to_string_lossy(),
        "-subj",
        "/CN=localhost",
        "-out",
        &tls_csr.to_string_lossy(),
    ]);
    run_checked(&mut gen_csr, "openssl req P-384 leaf CSR")?;

    let mut sign_leaf = Command::new("openssl");
    sign_leaf.args([
        "x509",
        "-req",
        "-in",
        &tls_csr.to_string_lossy(),
        "-CA",
        &ca_cert.to_string_lossy(),
        "-CAkey",
        &ca_key.to_string_lossy(),
        "-set_serial",
        "42",
        "-days",
        "30",
        "-sha384",
        "-extfile",
        &leaf_ext.to_string_lossy(),
        "-out",
        &tls_cert.to_string_lossy(),
    ]);
    run_checked(&mut sign_leaf, "openssl x509 sign P-384 leaf cert")?;

    let mut gen_mldsa = Command::new("openssl");
    gen_mldsa.args([
        "genpkey",
        "-algorithm",
        "ML-DSA-65",
        "-out",
        &mldsa_key.to_string_lossy(),
    ]);
    run_checked(
        &mut gen_mldsa,
        "openssl genpkey ML-DSA-65 (requires OpenSSL 3.5+)",
    )?;
    set_mode(&mldsa_key, 0o600)?;

    let mut gen_es384 = Command::new("openssl");
    gen_es384.args([
        "genpkey",
        "-algorithm",
        "EC",
        "-pkeyopt",
        "ec_paramgen_curve:P-384",
        "-out",
        &es384_key.to_string_lossy(),
    ]);
    run_checked(&mut gen_es384, "openssl genpkey ES384 verify-only key")?;
    set_mode(&es384_key, 0o600)?;
    println!(
        "ok: generated OpenSSL P-384 TLS leaf certificate, RFC 9881 ML-DSA-65 key, and ES384 key"
    );

    let keys_dir_c = keys_dir.clone();
    let tls_cert_c = tls_cert.clone();
    let tls_key_c = tls_key.clone();
    let mut server = PersicaProcess::spawn_ephemeral(
        server_bin,
        root,
        "pqc-srv",
        1,
        &[],
        move |_dir, ports| {
            let port = ports[0];
            Ok(format!(
                "[server]\n\
                 listen = \"127.0.0.1:{port}\"\n\
                 issuer = \"https://127.0.0.1:{port}\"\n\n\
                 [policy]\n\
                 access_token_lifetime_seconds = 300\n\
                 refresh_token_lifetime_seconds = 86400\n\
                 authorization_code_lifetime_seconds = 60\n\
                 id_token_lifetime_seconds = 300\n\n\
                 [keys]\n\
                 directory = \"{}\"\n\
                 active = \"mldsa65-live\"\n\
                 verify_only = [\"es384-verify\"]\n\
                 accept_fixture_key = false\n\n\
                 [tls]\n\
                 certificate = \"{}\"\n\
                 key = \"{}\"\n\
                 accept_fixture_key = false\n",
                keys_dir_c.display(),
                tls_cert_c.display(),
                tls_key_c.display(),
            ))
        },
    )?;

    let port = server.info().public_addr.port();
    for group in ["X25519MLKEM768", "SecP384r1MLKEM1024"] {
        let output = Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-servername",
                "localhost",
                "-CAfile",
                &ca_cert.to_string_lossy(),
                "-tls1_3",
                "-alpn",
                "h2",
                "-groups",
                group,
            ])
            .stdin(Stdio::null())
            .output()
            .map_err(|err| format!("openssl s_client ({group}) failed to run: {err}"))?;
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if !combined.contains(&format!("Negotiated TLS1.3 group: {group}"))
            || !combined.contains("Verification: OK")
            || !combined.contains("ALPN protocol: h2")
        {
            return Err(format!(
                "verify-interop (--pqc): OpenSSL s_client did not negotiate {group} with Verification: OK and ALPN h2:\n{combined}"
            ));
        }
        println!(
            "ok: OpenSSL s_client negotiated TLS 1.3 {group} over P-384 leaf cert with ALPN h2"
        );
    }

    let base = server.public_url();
    let disc_resp = wire::send_async(
        &format!("{base}/.well-known/oauth-authorization-server"),
        Some(&ca_cert),
        &Request::get(),
    )
    .await
    .map_err(|e| format!("PQC discovery fetch failed: {e}"))?;
    let jwks_resp = wire::send_async(
        &format!("{base}/oauth2/jwks"),
        Some(&ca_cert),
        &Request::get(),
    )
    .await
    .map_err(|e| format!("PQC JWKS fetch failed: {e}"))?;

    let disc: Value = serde_json::from_slice(disc_resp.body())
        .map_err(|e| format!("parse PQC discovery JSON: {e}"))?;
    let jwks: Value = serde_json::from_slice(jwks_resp.body())
        .map_err(|e| format!("parse PQC JWKS JSON: {e}"))?;

    let expected_algs = serde_json::json!([
        "ES256",
        "Ed25519",
        "ES384",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87"
    ]);
    if disc.get("id_token_signing_alg_values_supported")
        != Some(&serde_json::json!(["ML-DSA-65", "ES384"]))
        || disc.get("dpop_signing_alg_values_supported") != Some(&expected_algs)
        || disc.get("token_endpoint_auth_signing_alg_values_supported") != Some(&expected_algs)
    {
        return Err(format!("unexpected PQC discovery metadata: {disc}"));
    }

    let keys = jwks
        .get("keys")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("missing keys array in {jwks}"))?;
    if keys.len() != 2 {
        return Err(format!("expected 2 JWKS entries, got: {jwks}"));
    }
    let akp = keys
        .iter()
        .find(|k| k.get("kid").and_then(Value::as_str) == Some("mldsa65-live"))
        .ok_or_else(|| format!("missing mldsa65-live in {jwks}"))?;
    let pub_b64 = akp.get("pub").and_then(Value::as_str).unwrap_or("");
    if akp.get("kty").and_then(Value::as_str) != Some("AKP")
        || akp.get("alg").and_then(Value::as_str) != Some("ML-DSA-65")
        || akp.get("use").and_then(Value::as_str) != Some("sig")
        || pub_b64.len() <= 2000
    {
        return Err(format!("unexpected RFC 9964 AKP JWK: {akp}"));
    }
    for forbidden in ["crv", "x", "y", "d", "priv"] {
        if akp.get(forbidden).is_some() {
            return Err(format!("forbidden field '{forbidden}' in AKP JWK: {akp}"));
        }
    }
    let es = keys
        .iter()
        .find(|k| k.get("kid").and_then(Value::as_str) == Some("es384-verify"))
        .ok_or_else(|| format!("missing es384-verify in {jwks}"))?;
    if es.get("kty").and_then(Value::as_str) != Some("EC")
        || es.get("crv").and_then(Value::as_str) != Some("P-384")
        || es.get("alg").and_then(Value::as_str) != Some("ES384")
    {
        return Err(format!("unexpected ES384 JWK: {es}"));
    }

    server.stop();
    println!(
        "ok: live persica published RFC 9964 AKP (ML-DSA-65) and EC P-384 (ES384) JWKS and discovery metadata"
    );
    Ok(())
}

/// `protoc` + `grpcurl` administrative gRPC interop check (all 22 RPCs + Health/Check).
async fn verify_grpc(root: &Path, server_bin: &Path) -> Result<(), String> {
    require_tool("protoc")?;
    require_tool("grpcurl")?;

    let mut protoc = Command::new("protoc");
    protoc.current_dir(root).args([
        "--descriptor_set_out=/dev/null",
        "-I",
        "proto",
        "proto/persica/admin/v1/admin.proto",
        "proto/grpc/health/v1/health.proto",
    ]);
    run_checked(&mut protoc, "protoc schema validation")?;
    println!("ok: protoc compiled admin.proto and health.proto cleanly offline");

    let work = TempWorkDir::new("interop-grpc")?;
    let keys_dir = work.create_subdir("keys", 0o700)?;
    let cert_path = root.join("fixtures/tls/dev-certificate.pem");

    let mut kg1 = Command::new(server_bin);
    kg1.current_dir(root).args([
        "keygen",
        "--kind",
        "signing",
        "--alg",
        "es256",
        "--kid",
        "es256-grpc-1",
        "--out",
        &keys_dir.join("es256-grpc-1.pem").to_string_lossy(),
    ]);
    run_checked(&mut kg1, "persica keygen es256-grpc-1")?;

    let mut kg2 = Command::new(server_bin);
    kg2.current_dir(root).args([
        "keygen",
        "--kind",
        "signing",
        "--alg",
        "ed25519",
        "--kid",
        "ed25519-grpc-2",
        "--out",
        &keys_dir.join("ed25519-grpc-2.pem").to_string_lossy(),
    ]);
    run_checked(&mut kg2, "persica keygen ed25519-grpc-2")?;

    let keys_dir_c = keys_dir.clone();
    let root_c = root.to_path_buf();
    let mut server = PersicaProcess::spawn_ephemeral(
        server_bin,
        root,
        "grpc-srv",
        2,
        &[],
        move |_dir, ports| {
            let public_port = ports[0];
            let admin_port = ports[1];
            Ok(format!(
                "[server]\n\
                 listen = \"127.0.0.1:{public_port}\"\n\
                 issuer = \"https://127.0.0.1:{public_port}\"\n\n\
                 [policy]\n\
                 access_token_lifetime_seconds = 300\n\
                 refresh_token_lifetime_seconds = 86400\n\
                 authorization_code_lifetime_seconds = 60\n\
                 id_token_lifetime_seconds = 300\n\n\
                 [rate_limit]\n\
                 public_requests_per_minute = 600\n\
                 admin_requests_per_minute = 600\n\n\
                 [keys]\n\
                 directory = \"{}\"\n\
                 active = \"es256-grpc-1\"\n\n\
                 [tls]\n\
                 certificate = \"{}\"\n\
                 key = \"{}\"\n\
                 accept_fixture_key = true\n\n\
                 [admin]\n\
                 listen = \"127.0.0.1:{admin_port}\"\n\
                 token_verifier = \"{}\"\n\
                 accept_fixture_token = true\n\
                 grpc_enabled = true\n\n\
                 [principals]\n\
                 accept_fixture_credential = true\n\n\
                 [[principals.accounts]]\n\
                 subject = \"demo\"\n\
                 name = \"demo\"\n\
                 verifier = \"{}\"\n\
                 display_name = \"Demo User\"\n\
                 email = \"demo@example.test\"\n\
                 email_verified = true\n",
                keys_dir_c.display(),
                root_c.join("fixtures/tls/dev-certificate.pem").display(),
                root_c.join("fixtures/tls/dev-key.pem").display(),
                root_c
                    .join("fixtures/credentials/admin-token.sha256")
                    .display(),
                root_c.join("fixtures/credentials/demo.phc").display(),
            ))
        },
    )?;

    let public_url = server.public_url();
    let admin_addr = server
        .admin_addr()
        .ok_or_else(|| "missing admin_addr on grpc server".to_owned())?
        .to_string();
    let admin_url = server
        .admin_url()
        .ok_or_else(|| "missing admin_url on grpc server".to_owned())?;

    wire::assert_http1_refused_async(&public_url, &cert_path)
        .await
        .map_err(|e| format!("grpc public HTTP/1.1 refusal failed: {e}"))?;
    wire::assert_http1_refused_async(&admin_url, &cert_path)
        .await
        .map_err(|e| format!("grpc admin HTTP/1.1 refusal failed: {e}"))?;

    // Health/Check tests.
    let out = grpcurl_call(
        root,
        &cert_path,
        "grpc/health/v1/health.proto",
        Some(ADMIN_TOKEN),
        &admin_addr,
        "grpc.health.v1.Health/Check",
        "{}",
    )?;
    assert_contains(&out, "\"SERVING\"", "Health/Check empty")?;

    let out = grpcurl_call(
        root,
        &cert_path,
        "grpc/health/v1/health.proto",
        Some(ADMIN_TOKEN),
        &admin_addr,
        "grpc.health.v1.Health/Check",
        r#"{"service":"persica.admin.v1.AdminService"}"#,
    )?;
    assert_contains(&out, "\"SERVING\"", "Health/Check named")?;

    expect_grpcurl_err(
        root,
        &cert_path,
        "grpc/health/v1/health.proto",
        Some(ADMIN_TOKEN),
        &admin_addr,
        "grpc.health.v1.Health/Check",
        r#"{"service":"unknown.Service"}"#,
        "NotFound",
        "Health/Check unknown service",
    )?;
    expect_grpcurl_err(
        root,
        &cert_path,
        "grpc/health/v1/health.proto",
        None,
        &admin_addr,
        "grpc.health.v1.Health/Check",
        "{}",
        "Unauthenticated",
        "Health/Check unauthenticated",
    )?;
    println!("ok: grpc.health.v1.Health/Check authenticated, serving, and error semantics passed");

    // Reflection refusal.
    let refl = Command::new("grpcurl")
        .current_dir(root)
        .args([
            "-cacert",
            &cert_path.to_string_lossy(),
            "-H",
            &format!("authorization: Bearer {ADMIN_TOKEN}"),
            &admin_addr,
            "list",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("grpcurl reflection probe failed: {e}"))?;
    let refl_text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&refl.stdout),
        String::from_utf8_lossy(&refl.stderr)
    );
    if refl.status.success()
        || (!refl_text.contains("Unimplemented")
            && !refl_text.contains("does not support the reflection API"))
    {
        return Err(format!("unexpected reflection probe outcome: {refl_text}"));
    }
    println!("ok: server reflection probe refused cleanly");

    // Client lifecycle RPCs.
    let proto = "persica/admin/v1/admin.proto";
    let secret_verifier =
        fs::read_to_string(root.join("fixtures/credentials/sample-confidential.sha256"))
            .map_err(|e| format!("read sample-confidential.sha256: {e}"))?
            .trim()
            .to_owned();
    let jwks_v1 = r#"{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"Ed25519\",\"use\":\"sig\",\"kid\":\"grpc-k1\",\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}"#;
    let jwks_v2 = r#"{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"Ed25519\",\"use\":\"sig\",\"kid\":\"grpc-k2\",\"x\":\"PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw\"}]}"#;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "CreateClient",
        r#"{"identifier":"cli-pub","clientType":"CLIENT_TYPE_NATIVE","redirectUris":["http://127.0.0.1:5173/cb"],"scopes":["openid","profile"],"audience":["https://api.example.test"],"grantTypes":["GRANT_TYPE_AUTHORIZATION_CODE","GRANT_TYPE_REFRESH_TOKEN"],"requirePushedAuthorizationRequests":true,"dpopBoundAccessTokens":true}"#,
    )?;
    assert_contains(&out, "\"cli-pub\"", "CreateClient public")?;
    assert_contains(
        &out,
        "\"CLIENT_AUTH_METHOD_NONE\"",
        "CreateClient authMethod",
    )?;

    expect_grpcurl_err(
        root,
        &cert_path,
        proto,
        Some(ADMIN_TOKEN),
        &admin_addr,
        "persica.admin.v1.AdminService/CreateClient",
        r#"{"identifier":"cli-pub","clientType":"CLIENT_TYPE_NATIVE","redirectUris":["http://127.0.0.1:5173/cb"],"scopes":["openid"],"audience":["https://api.example.test"]}"#,
        "AlreadyExists",
        "CreateClient duplicate",
    )?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "CreateClient",
        &format!(
            r#"{{"identifier":"cli-secret","clientType":"CLIENT_TYPE_WEB","scopes":["example:read"],"audience":["https://api.example.test"],"grantTypes":["GRANT_TYPE_CLIENT_CREDENTIALS"],"secretVerifier":"{secret_verifier}","introspectAudiences":["https://api.example.test"]}}"#
        ),
    )?;
    assert_contains(&out, "\"cli-secret\"", "CreateClient secret")?;
    assert_contains(
        &out,
        "\"CLIENT_AUTH_METHOD_CLIENT_SECRET_BASIC\"",
        "CreateClient secret authMethod",
    )?;
    assert_not_contains(&out, "sha256$", "CreateClient secret non-disclosure")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "CreateClient",
        &format!(
            r#"{{"identifier":"cli-jwt","clientType":"CLIENT_TYPE_WEB","scopes":["example:read"],"audience":["https://api.example.test"],"grantTypes":["GRANT_TYPE_CLIENT_CREDENTIALS"],"jwksJson":"{jwks_v1}"}}"#
        ),
    )?;
    assert_contains(&out, "\"cli-jwt\"", "CreateClient jwt")?;
    assert_contains(
        &out,
        "\"CLIENT_AUTH_METHOD_PRIVATE_KEY_JWT\"",
        "CreateClient jwt authMethod",
    )?;
    assert_contains(&out, "grpc-k1", "CreateClient jwt jwks")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "GetClient",
        r#"{"identifier":"cli-pub"}"#,
    )?;
    assert_contains(&out, "\"cli-pub\"", "GetClient")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "ListClients",
        r#"{"limit":2}"#,
    )?;
    assert_contains(&out, "\"cli-jwt\"", "ListClients page 1")?;
    assert_contains(&out, "\"nextCursor\"", "ListClients nextCursor")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "UpdateClientJwks",
        &format!(r#"{{"identifier":"cli-jwt","jwksJson":"{jwks_v2}"}}"#),
    )?;
    assert_contains(&out, "grpc-k2", "UpdateClientJwks")?;

    expect_grpcurl_err(
        root,
        &cert_path,
        proto,
        Some(ADMIN_TOKEN),
        &admin_addr,
        "persica.admin.v1.AdminService/UpdateClientJwks",
        &format!(r#"{{"identifier":"cli-pub","jwksJson":"{jwks_v2}"}}"#),
        "FailedPrecondition",
        "UpdateClientJwks non-jwt",
    )?;

    for cid in ["cli-pub", "cli-secret", "cli-jwt"] {
        grpcurl_admin(
            root,
            &cert_path,
            &admin_addr,
            "DeleteClient",
            &format!(r#"{{"identifier":"{cid}"}}"#),
        )?;
    }

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "PutClient",
        r#"{"identifier":"cli-put","clientType":"CLIENT_TYPE_NATIVE","redirectUris":["http://127.0.0.1:5173/cb"],"scopes":["openid"],"audience":["https://api.example.test"]}"#,
    )?;
    assert_contains(&out, "\"cli-put\"", "PutClient create")?;
    assert_contains(&out, "\"created\": true", "PutClient create flag")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "PutClient",
        r#"{"identifier":"cli-put","clientType":"CLIENT_TYPE_NATIVE","redirectUris":["http://127.0.0.1:5173/cb"],"scopes":["openid","profile"],"audience":["https://api.example.test"]}"#,
    )?;
    assert_contains(&out, "\"profile\"", "PutClient update")?;
    assert_not_contains(&out, "\"created\": true", "PutClient update flag")?;

    grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "DeleteClient",
        r#"{"identifier":"cli-put"}"#,
    )?;
    expect_grpcurl_err(
        root,
        &cert_path,
        proto,
        Some(ADMIN_TOKEN),
        &admin_addr,
        "persica.admin.v1.AdminService/GetClient",
        r#"{"identifier":"cli-pub"}"#,
        "NotFound",
        "GetClient missing",
    )?;
    println!("ok: client lifecycle RPCs passed via grpcurl");

    // Principal, factor, and lockout RPCs.
    let mut hash_cmd = Command::new(server_bin);
    hash_cmd.current_dir(root).arg("hash-password");
    let principal_phc = run_with_stdin(
        &mut hash_cmd,
        b"correct horse battery staple\n",
        "hash-password",
    )?
    .trim()
    .to_owned();

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "CreatePrincipal",
        &format!(
            r#"{{"subject":"sub-grpcurl","name":"grpcurl-user","verifier":"{principal_phc}","displayName":"gRPC Test","email":"grpc@example.test","emailVerified":true}}"#
        ),
    )?;
    assert_contains(&out, "\"sub-grpcurl\"", "CreatePrincipal")?;
    assert_not_contains(&out, "$argon2id$", "CreatePrincipal non-disclosure")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "GetPrincipal",
        r#"{"subject":"sub-grpcurl"}"#,
    )?;
    assert_contains(&out, "\"grpcurl-user\"", "GetPrincipal")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "ListPrincipals",
        r#"{"limit":10}"#,
    )?;
    assert_contains(&out, "\"sub-grpcurl\"", "ListPrincipals")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "ListPrincipalFactors",
        r#"{"subject":"sub-grpcurl"}"#,
    )?;
    assert_contains(&out, "\"factors\"", "ListPrincipalFactors")?;

    expect_grpcurl_err(
        root,
        &cert_path,
        proto,
        Some(ADMIN_TOKEN),
        &admin_addr,
        "persica.admin.v1.AdminService/DeletePrincipalTotp",
        r#"{"subject":"sub-grpcurl"}"#,
        "NotFound",
        "DeletePrincipalTotp missing",
    )?;
    expect_grpcurl_err(
        root,
        &cert_path,
        proto,
        Some(ADMIN_TOKEN),
        &admin_addr,
        "persica.admin.v1.AdminService/DeletePrincipalPasskey",
        r#"{"subject":"sub-grpcurl","credentialId":"qrvM3e4"}"#,
        "NotFound",
        "DeletePrincipalPasskey missing",
    )?;

    grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "ClearLockout",
        r#"{"name":"grpcurl-user"}"#,
    )?;
    grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "DeletePrincipal",
        r#"{"subject":"sub-grpcurl"}"#,
    )?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "PutPrincipal",
        &format!(
            r#"{{"subject":"sub-put","name":"put-user","verifier":"{principal_phc}","displayName":"Initial Put","email":"put@example.test","emailVerified":true}}"#
        ),
    )?;
    assert_contains(&out, "\"created\": true", "PutPrincipal create")?;
    assert_not_contains(&out, "$argon2id$", "PutPrincipal non-disclosure")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "PutPrincipal",
        r#"{"subject":"sub-put","name":"put-user","displayName":"Updated Put","email":"put@example.test","emailVerified":true}"#,
    )?;
    assert_contains(&out, "\"Updated Put\"", "PutPrincipal update")?;
    assert_not_contains(&out, "\"created\": true", "PutPrincipal update flag")?;

    expect_grpcurl_err(
        root,
        &cert_path,
        proto,
        Some(ADMIN_TOKEN),
        &admin_addr,
        "persica.admin.v1.AdminService/PutPrincipal",
        r#"{"subject":"sub-put-new","name":"put-new-user"}"#,
        "InvalidArgument",
        "PutPrincipal missing verifier",
    )?;

    grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "DeletePrincipal",
        r#"{"subject":"sub-put"}"#,
    )?;
    expect_grpcurl_err(
        root,
        &cert_path,
        proto,
        Some(ADMIN_TOKEN),
        &admin_addr,
        "persica.admin.v1.AdminService/GetPrincipal",
        r#"{"subject":"sub-grpcurl"}"#,
        "NotFound",
        "GetPrincipal deleted",
    )?;
    println!("ok: principal, factor, and lockout RPCs passed via grpcurl");

    // Signing key lifecycle RPCs.
    let out = grpcurl_admin(root, &cert_path, &admin_addr, "ListKeys", "{}")?;
    assert_contains(&out, "\"es256-grpc-1\"", "ListKeys")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "StageKey",
        r#"{"kid":"ed25519-grpc-2"}"#,
    )?;
    assert_contains(&out, "\"KEY_STATUS_STAGED\"", "StageKey")?;

    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "PromoteKey",
        r#"{"kid":"ed25519-grpc-2"}"#,
    )?;
    assert_contains(
        &out,
        "\"activeKid\": \"ed25519-grpc-2\"",
        "PromoteKey active",
    )?;
    assert_contains(&out, "\"KEY_STATUS_VERIFY_ONLY\"", "PromoteKey prior")?;

    expect_grpcurl_err(
        root,
        &cert_path,
        proto,
        Some(ADMIN_TOKEN),
        &admin_addr,
        "persica.admin.v1.AdminService/RetireKey",
        r#"{"kid":"es256-grpc-1"}"#,
        "FailedPrecondition",
        "RetireKey premature",
    )?;
    println!("ok: signing key lifecycle RPCs passed via grpcurl");

    // TLS inspection and reload RPCs.
    let out = grpcurl_admin(root, &cert_path, &admin_addr, "GetTlsCertificate", "{}")?;
    assert_contains(&out, "\"fingerprintSha256\"", "GetTlsCertificate")?;
    assert_contains(&out, "\"chainLen\": 1", "GetTlsCertificate chainLen")?;

    let out = grpcurl_admin(root, &cert_path, &admin_addr, "ReloadTlsCertificate", "{}")?;
    assert_contains(&out, "\"fingerprintSha256\"", "ReloadTlsCertificate")?;
    println!("ok: TLS certificate inspection and reload RPCs passed via grpcurl");

    // QueryAudit RPC.
    let out = grpcurl_admin(
        root,
        &cert_path,
        &admin_addr,
        "QueryAudit",
        r#"{"event":"admin_key_promoted","limit":10}"#,
    )?;
    assert_contains(&out, "\"admin_key_promoted\"", "QueryAudit event")?;
    assert_contains(&out, "\"fieldsJson\"", "QueryAudit fieldsJson")?;
    assert_contains(&out, "ed25519-grpc-2", "QueryAudit key")?;
    println!("ok: QueryAudit RPC passed via grpcurl");

    // Prometheus /metrics check.
    let metrics_resp = wire::send_async(
        &format!("{admin_url}/metrics"),
        Some(&cert_path),
        &Request::new(Method::GET).with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {ADMIN_TOKEN}")).expect("auth header"),
        ),
    )
    .await
    .map_err(|e| format!("GET /metrics failed: {e}"))?;
    let metrics_body = String::from_utf8_lossy(metrics_resp.body());
    for expected in [
        "# TYPE persica_grpc_requests_total counter",
        r#"persica_grpc_requests_total{method="create_client",code="ok"}"#,
        r#"persica_grpc_requests_total{method="put_client",code="ok"}"#,
        r#"persica_grpc_requests_total{method="put_principal",code="ok"}"#,
        r#"persica_grpc_requests_total{method="promote_key",code="ok"}"#,
        r#"persica_grpc_requests_total{method="query_audit",code="ok"}"#,
        "# TYPE persica_grpc_request_duration_seconds histogram",
    ] {
        assert_contains(&metrics_body, expected, "gRPC /metrics series")?;
    }
    if has_tool("promtool") {
        let mut pt = Command::new("promtool");
        pt.args(["check", "metrics"]);
        run_with_stdin(&mut pt, metrics_resp.body(), "promtool check metrics")?;
        println!("ok: promtool check metrics accepted gRPC /metrics exposition");
    }

    server.stop();
    Ok(())
}

/// Live `promtool` + `prometheus` TLS 1.3 `h2` `/metrics` scraping check.
async fn verify_prometheus(root: &Path, server_bin: &Path) -> Result<(), String> {
    require_tool("promtool")?;
    require_tool("prometheus")?;

    let work = TempWorkDir::new("interop-prom")?;
    let keys_dir = work.create_subdir("keys", 0o700)?;
    operations::mint_keys(&keys_dir)?;
    let cert_path = root.join("fixtures/tls/dev-certificate.pem");

    let keys_dir_c = keys_dir.clone();
    let root_c = root.to_path_buf();
    let mut server = PersicaProcess::spawn_ephemeral(
        server_bin,
        root,
        "prom-srv",
        2,
        &[],
        move |_dir, ports| {
            let public_port = ports[0];
            let admin_port = ports[1];
            Ok(format!(
                "[server]\n\
                 listen = \"127.0.0.1:{public_port}\"\n\
                 issuer = \"https://127.0.0.1:{public_port}\"\n\n\
                 [policy]\n\
                 access_token_lifetime_seconds = 300\n\
                 refresh_token_lifetime_seconds = 86400\n\
                 authorization_code_lifetime_seconds = 60\n\
                 id_token_lifetime_seconds = 300\n\n\
                 [lockout]\n\
                 max_attempts = 3\n\
                 window_seconds = 60\n\
                 lockout_seconds = 300\n\n\
                 [rate_limit]\n\
                 public_requests_per_minute = 600\n\
                 admin_requests_per_minute = 300\n\n\
                 [keys]\n\
                 directory = \"{}\"\n\
                 active = \"es256-ops-1\"\n\n\
                 [tls]\n\
                 certificate = \"{}\"\n\
                 key = \"{}\"\n\
                 accept_fixture_key = true\n\n\
                 [admin]\n\
                 listen = \"127.0.0.1:{admin_port}\"\n\
                 token_verifier = \"{}\"\n\
                 accept_fixture_token = true\n\n\
                 [[clients]]\n\
                 identifier = \"sample-app\"\n\
                 client_type = \"native\"\n\
                 redirect_uris = [\"http://127.0.0.1:5173/callback\"]\n\
                 post_logout_redirect_uris = [\"http://127.0.0.1:5173/signed-out\"]\n\
                 scopes = [\"openid\", \"profile\", \"email\", \"example:read\"]\n\
                 audience = [\"https://api.example.test\"]\n\n\
                 [principals]\n\
                 accept_fixture_credential = true\n\n\
                 [[principals.accounts]]\n\
                 subject = \"demo\"\n\
                 name = \"demo\"\n\
                 verifier = \"{}\"\n\
                 display_name = \"Demo User\"\n\
                 email = \"demo@example.test\"\n\
                 email_verified = true\n\n\
                 [cors]\n\
                 origins = [\"http://127.0.0.1:5173\"]\n",
                keys_dir_c.display(),
                root_c.join("fixtures/tls/dev-certificate.pem").display(),
                root_c.join("fixtures/tls/dev-key.pem").display(),
                root_c
                    .join("fixtures/credentials/admin-token.sha256")
                    .display(),
                root_c.join("fixtures/credentials/demo.phc").display(),
            ))
        },
    )?;

    let public_url = server.public_url();
    let admin_addr = server
        .admin_addr()
        .ok_or_else(|| "missing admin_addr on prometheus server".to_owned())?
        .to_string();
    let admin_url = server
        .admin_url()
        .ok_or_else(|| "missing admin_url on prometheus server".to_owned())?;

    // Drive operations suite so persica_auth_attempts_total has both succeeded and refused labels.
    let pub_c = public_url.clone();
    let adm_c = admin_url.clone();
    let cert_c = cert_path.clone();
    tokio::task::spawn_blocking(move || {
        operations::run(&OperationsConfig {
            public_base: &pub_c,
            admin_base: &adm_c,
            trust_cert: &cert_c,
            admin_token: ADMIN_TOKEN,
            rotate_kid: Some("ed25519-ops-2"),
            lockout_max: 3,
            keep_entities: false,
        })
    })
    .await
    .map_err(|e| format!("operations suite task failed: {e}"))??;

    let metrics_resp = wire::send_async(
        &format!("{admin_url}/metrics"),
        Some(&cert_path),
        &Request::new(Method::GET).with_header(
            AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {ADMIN_TOKEN}")).expect("auth header"),
        ),
    )
    .await
    .map_err(|e| format!("GET /metrics failed: {e}"))?;
    let mut pt = Command::new("promtool");
    pt.args(["check", "metrics"]);
    run_with_stdin(&mut pt, metrics_resp.body(), "promtool check metrics")?;
    println!("ok: promtool check metrics accepted /metrics exposition");

    let prom_port = probe_free_port()?;
    let prom_cfg_text = format!(
        "global:\n\
         \x20\x20scrape_interval: 1s\n\
         \x20\x20scrape_timeout: 1s\n\
         scrape_configs:\n\
         \x20\x20- job_name: persica\n\
         \x20\x20\x20\x20scheme: https\n\
         \x20\x20\x20\x20metrics_path: /metrics\n\
         \x20\x20\x20\x20enable_http2: true\n\
         \x20\x20\x20\x20authorization:\n\
         \x20\x20\x20\x20\x20\x20type: Bearer\n\
         \x20\x20\x20\x20\x20\x20credentials: \"{ADMIN_TOKEN}\"\n\
         \x20\x20\x20\x20tls_config:\n\
         \x20\x20\x20\x20\x20\x20ca_file: \"{}\"\n\
         \x20\x20\x20\x20\x20\x20server_name: \"127.0.0.1\"\n\
         \x20\x20\x20\x20static_configs:\n\
         \x20\x20\x20\x20\x20\x20- targets: [\"{admin_addr}\"]\n",
        cert_path.display()
    );
    let prom_cfg = work.write_file("prometheus.yml", prom_cfg_text.as_bytes(), 0o600)?;
    let prom_data = work.create_subdir("promdata", 0o700)?;

    let mut prom_cmd = Command::new("prometheus");
    prom_cmd.args([
        &format!("--config.file={}", prom_cfg.display()),
        &format!("--storage.tsdb.path={}", prom_data.display()),
        &format!("--web.listen-address=127.0.0.1:{prom_port}"),
    ]);
    let mut prom = ManagedProcess::spawn(&mut prom_cmd, "prometheus")?;

    let mut scraped = false;
    for _ in 0..40 {
        if !prom.is_running() {
            return Err(format!(
                "prometheus exited early:\nstdout:\n{}\nstderr:\n{}",
                prom.stdout_log(),
                prom.stderr_log()
            ));
        }
        if let Ok(body) = loopback_http_get(prom_port, "/api/v1/query?query=persica_ready")
            && body.contains("\"persica_ready\"")
        {
            scraped = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if !scraped {
        return Err(format!(
            "live Prometheus did not scrape persica_ready:\nstdout:\n{}\nstderr:\n{}",
            prom.stdout_log(),
            prom.stderr_log()
        ));
    }

    let auth_query =
        loopback_http_get(prom_port, "/api/v1/query?query=persica_auth_attempts_total")?;
    if !auth_query.contains("\"succeeded\"") || !auth_query.contains("\"refused\"") {
        return Err(format!(
            "Prometheus query for persica_auth_attempts_total missing outcomes: {auth_query}"
        ));
    }

    prom.stop();
    server.stop();
    println!(
        "ok: live Prometheus server scraped /metrics over TLS 1.3 and HTTP/2 and stored persica_* series"
    );
    Ok(())
}

/// Shares one temporary ES256 issuer between the two independent client checks.
async fn verify_clients(root: &Path, server_bin: &Path, checks: &Checks) -> Result<(), String> {
    let cert_path = root.join("fixtures/tls/dev-certificate.pem");
    let mut server = PersicaProcess::spawn_ephemeral(
        server_bin,
        root,
        "interop-clients",
        2,
        &[],
        |_dir, ports| {
            let public_port = ports[0];
            let admin_port = ports[1];
            Ok(format!(
                "[server]\n\
                 listen = \"127.0.0.1:{public_port}\"\n\
                 issuer = \"https://localhost:{public_port}\"\n\n\
                 [policy]\n\
                 access_token_lifetime_seconds = 300\n\
                 refresh_token_lifetime_seconds = 86400\n\
                 authorization_code_lifetime_seconds = 60\n\
                 id_token_lifetime_seconds = 300\n\n\
                 [webauthn]\n\
                 rp_id = \"localhost\"\n\
                 rp_name = \"Persica Interop\"\n\
                 allowed_origins = [\"https://localhost:{public_port}\"]\n\n\
                 [keys]\n\
                 directory = \"{}\"\n\
                 active = \"es256-fixture\"\n\
                 accept_fixture_key = true\n\n\
                 [tls]\n\
                 certificate = \"{}\"\n\
                 key = \"{}\"\n\
                 accept_fixture_key = true\n\n\
                 [admin]\n\
                 listen = \"127.0.0.1:{admin_port}\"\n\
                 token_verifier = \"{}\"\n\
                 accept_fixture_token = true\n\n\
                 [[clients]]\n\
                 identifier = \"sample-app\"\n\
                 client_type = \"native\"\n\
                 redirect_uris = [\"http://127.0.0.1:5173/callback\"]\n\
                 post_logout_redirect_uris = [\"http://127.0.0.1:5173/signed-out\"]\n\
                 scopes = [\"openid\", \"profile\", \"email\", \"example:read\"]\n\
                 audience = [\"https://api.example.test\"]\n\n\
                 [principals]\n\
                 accept_fixture_credential = true\n\n\
                 [[principals.accounts]]\n\
                 subject = \"demo\"\n\
                 name = \"demo\"\n\
                 verifier = \"{}\"\n\
                 display_name = \"Demo User\"\n\
                 email = \"demo@example.test\"\n\
                 email_verified = true\n",
                root.join("fixtures/keys").display(),
                cert_path.display(),
                root.join("fixtures/tls/dev-key.pem").display(),
                root.join("fixtures/credentials/admin-token.sha256")
                    .display(),
                root.join("fixtures/credentials/demo.phc").display(),
            ))
        },
    )?;

    if checks.client {
        let public_url = server.public_localhost_url();
        let cert = cert_path.clone();
        tokio::task::spawn_blocking(move || interop::run(&public_url, &cert))
            .await
            .map_err(|e| format!("OpenID Connect client task failed: {e}"))?
            .map_err(|e| format!("verify-interop (--client): {e}"))?;
        println!("ok: the independent OpenID Connect client verified discovery and JWKS");
    }
    if checks.node {
        verify_node(root, &server, cert_path).await?;
    }
    server.stop();
    Ok(())
}

/// Verifies a passkey ID token with the sample browser client in Node.js.
async fn verify_node(
    root: &Path,
    server: &PersicaProcess,
    cert_path: PathBuf,
) -> Result<(), String> {
    let work = TempWorkDir::new("interop-node")?;
    let public_url = server.public_localhost_url();
    let admin_url = server
        .admin_url()
        .ok_or_else(|| "the client test server has no administrative listener".to_owned())?;
    let artifact_path = work.path().join("passkey-id-token.json");
    let artifact_c = artifact_path.clone();
    tokio::task::spawn_blocking(move || {
        mfa::run(&MfaConfig {
            public_base: &public_url,
            admin_base: &admin_url,
            ca_cert: &cert_path,
            admin_token: ADMIN_TOKEN,
            dump_passkey_id_token: Some(&artifact_c),
        })
    })
    .await
    .map_err(|e| format!("mfa suite task failed: {e}"))??;

    let js_script = r#"
const assert = require("node:assert/strict");
const fs = require("fs");
const path = require("path");
const { describeAuthStrength, verifyIdToken } = require(path.resolve(process.argv[1]));
const data = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
(async () => {
  const result = await verifyIdToken(data.id_token, {
    expectedIssuer: data.issuer,
    expectedClientId: data.client_id,
    expectedNonce: data.nonce,
    jwks: data.jwks,
  });
  if (result.verified !== true) throw new Error("verifyIdToken did not return verified=true");
  if (result.claims.sub !== "demo") throw new Error("unexpected subject: " + result.claims.sub);
  const level1 = "urn:carozo:acr:1";
  const level2 = "urn:carozo:acr:2";
  assert.equal(result.claims.acr, level2);
  assert.deepEqual(result.claims.amr, ["pop", "user", "mfa"]);
  assert.equal(result.authStrength, "Key possession with user verification (MFA) at " + level2);
  assert.equal(describeAuthStrength(level1, ["user", "pop"]), "Key possession with user presence only at " + level1);
  for (const [acr, amr] of [
    [level1, ["pwd"]], [level2, ["pwd", "otp", "mfa"]], [level2, ["pwd", "mfa"]],
  ]) {
    assert.doesNotThrow(() => describeAuthStrength(acr, amr));
  }
  for (const [acr, amr] of [
    [level2, ["pwd"]], [level1, ["pop", "user", "mfa"]], [level2, ["pop", "user"]],
    [level1, ["pop"]], [level2, ["pop", "mfa"]], [level2, ["hwk", "user", "mfa"]],
    [level1, ["pop", "pop"]], [level2, ["pop", "user", "mfa", "mfa"]],
  ]) {
    assert.throws(() => describeAuthStrength(acr, amr), /acr and amr/);
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"#;
    let mut node_cmd = Command::new("node");
    node_cmd
        .current_dir(root)
        .args(["-e", js_script])
        .arg(root.join("examples/browser-client/app.js"))
        .arg(&artifact_path);
    run_checked_async(&mut node_cmd, "node browser-client verifyIdToken").await?;

    println!("ok: sample browser client verifyIdToken verified server-minted passkey ID token");
    Ok(())
}

fn grpcurl_call(
    root: &Path,
    cert: &Path,
    proto: &str,
    token: Option<&str>,
    addr: &str,
    method: &str,
    payload: &str,
) -> Result<String, String> {
    let mut cmd = Command::new("grpcurl");
    cmd.current_dir(root)
        .args(["-cacert", &cert.to_string_lossy()])
        .args(["-import-path", "proto", "-proto", proto]);
    if let Some(tok) = token {
        cmd.args(["-H", &format!("authorization: Bearer {tok}")]);
    }
    cmd.args(["-d", payload, addr, method]);
    run_checked(&mut cmd, &format!("grpcurl {method}"))
}

fn grpcurl_admin(
    root: &Path,
    cert: &Path,
    addr: &str,
    method: &str,
    payload: &str,
) -> Result<String, String> {
    grpcurl_call(
        root,
        cert,
        "persica/admin/v1/admin.proto",
        Some(ADMIN_TOKEN),
        addr,
        &format!("persica.admin.v1.AdminService/{method}"),
        payload,
    )
}

#[allow(clippy::too_many_arguments)]
fn expect_grpcurl_err(
    root: &Path,
    cert: &Path,
    proto: &str,
    token: Option<&str>,
    addr: &str,
    method: &str,
    payload: &str,
    expected_code: &str,
    label: &str,
) -> Result<(), String> {
    let mut cmd = Command::new("grpcurl");
    cmd.current_dir(root)
        .args(["-cacert", &cert.to_string_lossy()])
        .args(["-import-path", "proto", "-proto", proto]);
    if let Some(tok) = token {
        cmd.args(["-H", &format!("authorization: Bearer {tok}")]);
    }
    cmd.args(["-d", payload, addr, method]);
    let output = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{label}: failed to execute grpcurl: {e}"))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if output.status.success() {
        return Err(format!(
            "verify-interop ({label}): command succeeded unexpectedly:\n{combined}"
        ));
    }
    assert_contains(&combined, &format!("Code: {expected_code}"), label)
}

fn assert_contains(haystack: &str, needle: &str, label: &str) -> Result<(), String> {
    if haystack.contains(needle) {
        Ok(())
    } else {
        Err(format!(
            "verify-interop ({label}): expected substring '{needle}' in:\n{haystack}"
        ))
    }
}

fn assert_not_contains(haystack: &str, needle: &str, label: &str) -> Result<(), String> {
    if !haystack.contains(needle) {
        Ok(())
    } else {
        Err(format!(
            "verify-interop ({label}): forbidden substring '{needle}' leaked in:\n{haystack}"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::selected_checks;

    #[test]
    fn default_includes_both_clients_and_all_external_checks() {
        let checks = selected_checks(&[]).unwrap();
        assert!(checks.client && checks.node);
        assert!(checks.pqc && checks.grpc && checks.prometheus);
    }

    #[test]
    fn client_checks_can_run_separately_or_together() {
        let client = selected_checks(&["--client".into()]).unwrap();
        assert!(client.client && !client.node);
        assert!(!client.pqc && !client.grpc && !client.prometheus);

        let node = selected_checks(&["--node".into()]).unwrap();
        assert!(node.node && !node.client);

        let both = selected_checks(&["--node".into(), "--client".into()]).unwrap();
        assert!(both.node && both.client);
        assert!(!both.pqc && !both.grpc && !both.prometheus);
    }
}
