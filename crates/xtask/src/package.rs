//! Local release packaging and live TLS rotation smoke check
//! (`cargo xtask package [--cargo-only]`).
//!
//! Verifies workspace publishability policy, runs offline `cargo package` for
//! `carozo-crypto` and `carozo`, verifies zero C or assembly crates in the
//! `persica-server` build graph, builds the packaged release binary (via
//! `nix build .#persica` when available, or `cargo build --release`), and
//! proves live `/healthz`, `/readyz`, HTTP/1.1 refusal, `SIGHUP` TLS
//! certificate rotation, and clean `SIGTERM` shutdown.
//!
//! # Security Invariant
//!
//! Fresh loopback TLS certificates and signing keys are minted inside a
//! mode-`0700` temporary work directory with mode-`0600` private keys and
//! removed automatically on drop.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use persica_testkit::cert::mint_p256_certificate;
use persica_testkit::suites::operations::mint_keys;
use persica_testkit::wire::{self, Request};

use crate::cargo_meta::{
    WorkspaceMetadata, cargo_tree_packages, load_workspace_metadata, workspace_bin,
};
use crate::gate_deps;
use crate::process::{
    DEFAULT_STARTUP_TIMEOUT, PersicaProcess, TempWorkDir, has_tool, probe_free_port,
    run_checked_async, run_streaming_async, set_mode,
};

const BANNED_NATIVE_CRATES: &[&str] = &[
    "cc",
    "cmake",
    "bindgen",
    "ring",
    "aws-lc-sys",
    "aws-lc-rs",
    "openssl-sys",
    "native-tls",
    "pq-sys",
    "libsqlite3-sys",
];

/// Runs the local release packaging and live binary verification checks.
///
/// # Errors
///
/// Returns an error string when any packaging, dependency purity, TLS
/// handshake, rotation, or clean shutdown assertion fails.
pub async fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let mut cargo_only = env::var("PERSICA_PACKAGE_CARGO_ONLY").as_deref() == Ok("1");
    for arg in args {
        match arg.as_str() {
            "--cargo-only" => cargo_only = true,
            other => return Err(format!("package: unrecognized argument '{other}'")),
        }
    }

    // 1. Verify publishability split across the exact expected workspace crates.
    let meta = load_workspace_metadata(root)?;
    gate_deps::check_workspace_publishability(&meta)?;
    let expected: BTreeSet<&str> = [
        "carozo",
        "carozo-crypto",
        "persica-tls",
        "persica-server",
        "persica-testkit",
        "xtask",
    ]
    .into_iter()
    .collect();
    let actual: BTreeSet<&str> = meta.packages.iter().map(|p| p.name.as_str()).collect();
    if actual != expected {
        return Err(format!(
            "package: FAILED: workspace crate mismatch: expected {expected:?}, got {actual:?}"
        ));
    }
    println!(
        "ok: carozo and carozo-crypto are publishable and persica-tls, persica-server, persica-testkit, and xtask keep publish = false"
    );

    package_libraries(Command::new("cargo").current_dir(root), &meta).await?;
    println!("ok: cargo package verified carozo-crypto and carozo offline");

    // 2. Verify zero C or assembly crates in persica-server default build graph.
    let server_tree = cargo_tree_packages(root, "persica-server", "normal,build", false, false)?;
    for banned in BANNED_NATIVE_CRATES {
        if server_tree.contains(*banned) {
            return Err(format!(
                "package: FAILED: forbidden C or assembly crate found in persica-server tree: {banned}"
            ));
        }
    }
    println!(
        "ok: cargo tree -p persica-server --edges normal,build contains zero C or assembly crates"
    );

    // 3. Build packaged release binary.
    let pkg_bin: PathBuf = if !cargo_only && has_tool("nix") {
        let mut nix_cmd = Command::new("nix");
        nix_cmd
            .current_dir(root)
            .args(["build", "--no-link", "--print-out-paths", ".#persica"]);
        let out = run_checked_async(&mut nix_cmd, "nix build .#persica").await?;
        let store_path = out
            .lines()
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "package: nix build .#persica returned empty path".to_owned())?;
        let bin = PathBuf::from(store_path).join("bin/persica");
        println!("ok: nix build .#persica produced {}", bin.display());
        bin
    } else {
        let mut build = Command::new("cargo");
        build.current_dir(root).args([
            "build",
            "--release",
            "-p",
            "persica-server",
            "--bin",
            "persica",
            "--locked",
        ]);
        run_streaming_async(&mut build, "cargo build --release persica").await?;
        let bin = workspace_bin(root, "persica", true);
        println!(
            "ok: cargo build --release -p persica-server --bin persica produced {}",
            bin.display()
        );
        bin
    };

    if !pkg_bin.is_file() {
        return Err(format!(
            "package: FAILED: packaged binary is absent: {}",
            pkg_bin.display()
        ));
    }

    // 4. Smoke test live /healthz, /readyz, HTTP/1.1 refusal, SIGHUP TLS swap, and SIGTERM exit 0.
    let work = TempWorkDir::new("package")?;
    let active_tls = work.create_subdir("tls-active", 0o700)?;
    let keys_dir = work.create_subdir("keys", 0o700)?;
    mint_keys(&keys_dir)?;

    let (cert1_pem, key1_pem) =
        mint_p256_certificate("2025-01-01T00:00:00Z", "2035-01-01T00:00:00Z")?;
    let (cert2_pem, key2_pem) =
        mint_p256_certificate("2025-01-01T00:00:00Z", "2035-01-01T00:00:00Z")?;

    let cert1_ref = work.write_file("cert1.pem", cert1_pem.as_bytes(), 0o644)?;
    let cert2_ref = work.write_file("cert2.pem", cert2_pem.as_bytes(), 0o644)?;
    let active_cert = active_tls.join("cert.pem");
    let active_key = active_tls.join("key.pem");
    fs::write(&active_cert, &cert1_pem).map_err(|err| format!("write active cert: {err}"))?;
    fs::write(&active_key, &key1_pem).map_err(|err| format!("write active key: {err}"))?;
    set_mode(&active_cert, 0o644)?;
    set_mode(&active_key, 0o600)?;

    let port = probe_free_port()?;
    let base_url = format!("https://127.0.0.1:{port}");
    let cfg_text = format!(
        "[server]\n\
         listen = \"127.0.0.1:{port}\"\n\
         issuer = \"{base_url}\"\n\n\
         [policy]\n\
         access_token_lifetime_seconds = 300\n\
         refresh_token_lifetime_seconds = 86400\n\
         authorization_code_lifetime_seconds = 60\n\
         id_token_lifetime_seconds = 300\n\n\
         [keys]\n\
         directory = \"{}\"\n\
         active = \"es256-ops-1\"\n\n\
         [tls]\n\
         certificate = \"{}\"\n\
         key = \"{}\"\n",
        keys_dir.display(),
        active_cert.display(),
        active_key.display()
    );
    let cfg_path = work.write_file("package.toml", cfg_text.as_bytes(), 0o600)?;

    let mut server =
        PersicaProcess::spawn(&pkg_bin, &cfg_path, root, &[], DEFAULT_STARTUP_TIMEOUT)?;

    let health = wire::send_async(
        &format!("{base_url}/healthz"),
        Some(&cert1_ref),
        &Request::get(),
    )
    .await
    .map_err(|err| format!("package: /healthz failed: {err}"))?;
    if health.status() != 200 {
        return Err(format!(
            "package: FAILED: /healthz returned {}",
            health.status()
        ));
    }

    let ready = wire::send_async(
        &format!("{base_url}/readyz"),
        Some(&cert1_ref),
        &Request::get(),
    )
    .await
    .map_err(|err| format!("package: /readyz failed: {err}"))?;
    let ready_body = String::from_utf8_lossy(ready.body());
    if ready.status() != 200 || !ready_body.contains("\"status\":\"ready\"") {
        return Err(format!(
            "package: FAILED: unexpected /readyz response ({}): {ready_body}",
            ready.status()
        ));
    }

    wire::assert_http1_refused_async(&base_url, &cert1_ref)
        .await
        .map_err(|err| format!("package: HTTP/1.1 refusal failed: {err}"))?;
    println!("ok: packaged binary served /healthz and /readyz over TLS 1.3 + h2 with cert 1");

    // Atomically replace certificate and key and send SIGHUP.
    let next_cert = active_tls.join("cert.pem.next");
    let next_key = active_tls.join("key.pem.next");
    fs::write(&next_cert, &cert2_pem).map_err(|err| format!("write cert2: {err}"))?;
    fs::write(&next_key, &key2_pem).map_err(|err| format!("write key2: {err}"))?;
    set_mode(&next_cert, 0o644)?;
    set_mode(&next_key, 0o600)?;
    fs::rename(&next_key, &active_key).map_err(|err| format!("rename key2: {err}"))?;
    fs::rename(&next_cert, &active_cert).map_err(|err| format!("rename cert2: {err}"))?;

    server.send_sighup()?;

    let mut rotated = false;
    for _ in 0..40 {
        if let Ok(resp) = wire::send_async(
            &format!("{base_url}/readyz"),
            Some(&cert2_ref),
            &Request::get(),
        )
        .await
            && resp.status() == 200
        {
            rotated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    if !rotated {
        return Err(format!(
            "package: FAILED: packaged binary did not serve rotated cert 2 after SIGHUP\nstdout:\n{}\nstderr:\n{}",
            server.stdout_log(),
            server.stderr_log()
        ));
    }

    if wire::send_async(
        &format!("{base_url}/readyz"),
        Some(&cert1_ref),
        &Request::get(),
    )
    .await
    .is_ok()
    {
        return Err(
            "package: FAILED: packaged binary still accepted old cert 1 after rotation".to_owned(),
        );
    }
    println!(
        "ok: packaged binary rotated TLS 1.3 transport certificate live on SIGHUP without restart"
    );

    let exit_status = server
        .stop()
        .ok_or_else(|| "package: FAILED: missing exit status on SIGTERM".to_owned())?;
    if !exit_status.success() {
        return Err(format!(
            "package: FAILED: packaged binary did not exit 0 on SIGTERM (got {exit_status})"
        ));
    }
    println!(
        "package: ok: local release packaging, purity, TLS rotation, and clean shutdown passed"
    );
    Ok(())
}

/// Replaces each library archive only after Cargo verifies both packages offline.
async fn package_libraries(cmd: &mut Command, meta: &WorkspaceMetadata) -> Result<(), String> {
    let output = meta.target_directory.join("package");
    fs::create_dir_all(&output).map_err(|err| format!("create {}: {err}", output.display()))?;
    // Cargo 1.94.1 can leave old bytes at the end of a shorter archive in
    // both the temporary registry and the output directory. Isolate both.
    let work = TempWorkDir::new_in(&output, "libraries")?;
    cmd.env("CARGO_BUILD_BUILD_DIR", work.path())
        .args([
            "package",
            "--locked",
            "--offline",
            "--allow-dirty",
            "--target-dir",
        ])
        .arg(work.path());
    let mut archives = Vec::new();
    for lib in meta.packages.iter().filter(|pkg| pkg.publish.is_none()) {
        cmd.arg("-p").arg(&lib.name);
        archives.push(format!("{}-{}.crate", lib.name, lib.version));
    }
    run_checked_async(cmd, "cargo package carozo-crypto carozo").await?;
    for name in archives {
        fs::rename(work.path().join("package").join(&name), output.join(&name))
            .map_err(|err| format!("replace {name}: {err}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Both crates are local. An empty Cargo home keeps the build's vendored
    // registry from replacing the temporary registry that Cargo creates here.
    fn fixture_cargo(root: &Path) -> Command {
        let mut cargo = Command::new("cargo");
        cargo
            .current_dir(root)
            .env("CARGO_HOME", root.join("cargo-home"));
        cargo
    }

    // Keep the path dependency so Cargo must verify the temporary registry.
    async fn libraries() -> Result<(TempWorkDir, WorkspaceMetadata), String> {
        // Keep nested builds under the same cache root when it is writable.
        let target = crate::cargo_meta::target_dir(&crate::cargo_meta::workspace_root());
        let project =
            TempWorkDir::new_in(&target, "repackage").or_else(|_| TempWorkDir::new("repackage"))?;
        project.write_file(
            "Cargo.toml",
            r#"[workspace]
members = ["carozo", "carozo-crypto"]
resolver = "3"
"#,
            0o600,
        )?;
        for name in ["carozo", "carozo-crypto"] {
            let mut manifest = format!(
                r#"[package]
name = "{name}"
version = "1.2.3"
edition = "2024"
"#
            );
            if name == "carozo" {
                manifest.push_str(
                    r#"[dependencies]
carozo-crypto = { path = "../carozo-crypto", version = "1.2.3" }
"#,
                );
            }
            project.write_file(&format!("{name}/Cargo.toml"), manifest, 0o600)?;
            project.write_file(&format!("{name}/src/lib.rs"), "", 0o600)?;
        }
        let root = project.path();
        run_checked_async(
            fixture_cargo(root).args(["generate-lockfile", "--offline"]),
            "generate test lockfile",
        )
        .await?;
        let mut meta = load_workspace_metadata(root)?;
        // A shared target directory must never receive the test archives.
        meta.target_directory = root.join("isolated-target");
        Ok((project, meta))
    }

    #[tokio::test]
    async fn repackaging_replaces_longer_archives_exactly() -> Result<(), String> {
        let (project, meta) = libraries().await?;
        let root = project.path();
        let package = meta.target_directory.join("package");
        package_libraries(&mut fixture_cargo(root), &meta).await?;
        let registry = package.join("tmp-registry/carozo-crypto-1.2.3.crate");
        fs::create_dir_all(package.join("tmp-registry")).unwrap();
        let stale = vec![0; 8192];
        fs::write(&registry, &stale).unwrap();
        let archive = package.join("carozo-1.2.3.crate");
        let expected = fs::read(&archive).unwrap();
        assert!(!expected.is_empty());
        fs::write(&archive, vec![0; expected.len() + 100]).unwrap();
        package_libraries(&mut fixture_cargo(root), &meta).await?;
        let actual = fs::read(&archive).unwrap();
        assert_eq!(actual.len(), expected.len());
        assert_eq!(actual, expected);
        assert_eq!(fs::read(registry).unwrap(), stale);
        Ok(())
    }

    #[tokio::test]
    async fn failed_verification_preserves_both_previous_archives() -> Result<(), String> {
        let (project, meta) = libraries().await?;
        let package = meta.target_directory.join("package");
        fs::create_dir_all(&package).unwrap();
        let archives = ["carozo-1.2.3.crate", "carozo-crypto-1.2.3.crate"];
        for name in archives {
            fs::write(package.join(name), name).unwrap();
        }
        project.write_file(
            "carozo/src/lib.rs",
            r#"compile_error!("verification sentinel");"#,
            0o600,
        )?;
        let error = package_libraries(&mut fixture_cargo(project.path()), &meta)
            .await
            .unwrap_err();
        assert!(error.contains("verification sentinel"), "{error}");
        for name in archives {
            assert_eq!(fs::read_to_string(package.join(name)).unwrap(), name);
        }
        assert_eq!(fs::read_dir(package).unwrap().count(), archives.len());
        Ok(())
    }
}
