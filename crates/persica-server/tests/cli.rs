//! The command line surface.

mod support;

use std::ffi::OsString;
use std::path::PathBuf;

use persica_server::cli::{CliError, Invocation, parse};

/// Builds the argument vector from string literals.
fn arguments(values: &[&str]) -> Vec<OsString> {
    values.iter().map(OsString::from).collect()
}

#[test]
fn the_config_option_names_the_file() {
    assert_eq!(
        parse(arguments(&["--config", "config/example.toml"])),
        Ok(Invocation::Serve(PathBuf::from("config/example.toml")))
    );
}

#[test]
fn the_config_option_accepts_a_joined_value() {
    assert_eq!(
        parse(arguments(&["--config=config/example.toml"])),
        Ok(Invocation::Serve(PathBuf::from("config/example.toml")))
    );
}

#[test]
fn help_and_version_are_recognised() {
    assert_eq!(parse(arguments(&["--help"])), Ok(Invocation::Help));
    assert_eq!(parse(arguments(&["--version"])), Ok(Invocation::Version));
}

#[test]
fn an_unknown_argument_is_refused() {
    let error = parse(arguments(&["--port", "8080"])).expect_err("the argument is not known");
    assert_eq!(error, CliError::Unknown(OsString::from("--port")));
    assert!(error.to_string().contains("--port"));
}

#[test]
fn a_config_option_without_a_value_is_refused() {
    assert_eq!(parse(arguments(&["--config"])), Err(CliError::MissingValue));
    assert_eq!(
        parse(arguments(&["--config="])),
        Err(CliError::MissingValue)
    );
}

#[test]
fn a_repeated_config_option_is_refused() {
    assert_eq!(
        parse(arguments(&["--config", "one.toml", "--config", "two.toml"])),
        Err(CliError::Duplicate)
    );
}

#[test]
fn a_missing_config_option_is_refused() {
    assert_eq!(parse(arguments(&[])), Err(CliError::MissingConfig));
    assert!(CliError::MissingConfig.to_string().contains("--config"));
}

#[test]
fn explicit_serve_and_migrate_verbs_are_recognised() {
    assert_eq!(
        parse(arguments(&["serve", "--config", "config/example.toml"])),
        Ok(Invocation::Serve(PathBuf::from("config/example.toml")))
    );
    assert_eq!(
        parse(arguments(&[
            "migrate",
            "--config",
            "config/postgres.example.toml"
        ])),
        Ok(Invocation::Migrate(PathBuf::from(
            "config/postgres.example.toml"
        )))
    );
    assert_eq!(
        parse(arguments(&[
            "--config=config/postgres.example.toml",
            "migrate"
        ])),
        Ok(Invocation::Migrate(PathBuf::from(
            "config/postgres.example.toml"
        )))
    );
    assert_eq!(
        parse(arguments(&["migrate", "--help"])),
        Ok(Invocation::Help)
    );
}

#[test]
fn duplicate_or_unknown_verbs_are_refused() {
    assert_eq!(
        parse(arguments(&[
            "serve",
            "migrate",
            "--config",
            "config/example.toml"
        ])),
        Err(CliError::Unknown(OsString::from("migrate")))
    );
    assert_eq!(
        parse(arguments(&["bootstrap", "--config", "config/example.toml"])),
        Err(CliError::Unknown(OsString::from("bootstrap")))
    );
    assert_eq!(parse(arguments(&["migrate"])), Err(CliError::MissingConfig));
}

#[test]
fn offline_provisioning_verbs_parse_and_validate_options() {
    use carozo::{Issuer, KeyId};
    use carozo_crypto::Argon2Params;
    use persica_server::provisioning::{
        HashPasswordOptions, InitOptions, InitStoreMode, InitTlsMode, KeyAlgorithm, KeygenKind,
        KeygenOptions,
    };

    assert_eq!(
        parse(arguments(&[
            "init",
            "--dir",
            "/tmp/iam",
            "--issuer",
            "https://auth.example",
            "--store=postgres",
            "--key-alg",
            "mldsa65",
        ])),
        Ok(Invocation::Init(InitOptions {
            dir: PathBuf::from("/tmp/iam"),
            issuer: Issuer::parse("https://auth.example").expect("valid issuer"),
            listen: "127.0.0.1:8080".parse().expect("default listen"),
            store: InitStoreMode::Postgres,
            tls: InitTlsMode::Internal,
            key_alg: KeyAlgorithm::MlDsa65,
            if_missing: false,
        }))
    );

    assert_eq!(
        parse(arguments(&[
            "keygen",
            "--kind=signing",
            "--alg",
            "es384",
            "--kid",
            "k-2026",
            "--out",
            "/tmp/k.pem",
        ])),
        Ok(Invocation::Keygen(KeygenOptions {
            kind: KeygenKind::Signing,
            algorithm: KeyAlgorithm::Es384,
            kid: Some(KeyId::parse("k-2026").expect("valid kid")),
            out: PathBuf::from("/tmp/k.pem"),
        }))
    );

    assert_eq!(
        parse(arguments(&[
            "hash-password",
            "--memory-kib",
            "32768",
            "--time-cost",
            "3",
            "--parallelism",
            "2",
            "--out=/tmp/alice.phc",
        ])),
        Ok(Invocation::HashPassword(HashPasswordOptions {
            params: Argon2Params::new(32768, 3, 2).expect("valid params"),
            out: Some(PathBuf::from("/tmp/alice.phc")),
        }))
    );

    // Reject plaintext password flags, conflicting flags, and out-of-bounds costs.
    assert!(matches!(
        parse(arguments(&["hash-password", "--password", "secret"])),
        Err(CliError::Unknown(_))
    ));
    assert!(matches!(
        parse(arguments(&[
            "keygen",
            "--kind",
            "dpop",
            "--alg",
            "es256",
            "--out",
            "/tmp/d.key",
        ])),
        Err(CliError::ConflictingOption(_))
    ));
    assert!(matches!(
        parse(arguments(&["hash-password", "--memory-kib", "1024"])),
        Err(CliError::InvalidValue { .. })
    ));
}

#[test]
fn parses_reconcile_subcommand_and_refuses_insecure_or_incomplete_flags() {
    use persica_server::reconcile::ReconcileOptions;

    let parsed = parse(arguments(&[
        "reconcile",
        "--file",
        "/etc/persica/reconcile-state.toml",
        "--admin-url",
        "https://iam-admin.example.com:8443",
        "--admin-token-file",
        "/run/secrets/admin/token",
        "--ca-bundle",
        "/etc/persica/tls/ca.crt",
        "--prune",
    ]))
    .expect("valid reconcile invocation");
    assert_eq!(
        parsed,
        Invocation::Reconcile(ReconcileOptions {
            file: PathBuf::from("/etc/persica/reconcile-state.toml"),
            admin_url: "https://iam-admin.example.com:8443".to_owned(),
            admin_token_file: PathBuf::from("/run/secrets/admin/token"),
            ca_bundle: Some(PathBuf::from("/etc/persica/tls/ca.crt")),
            prune: true,
        })
    );

    assert!(matches!(
        parse(arguments(&[
            "reconcile",
            "--file",
            "state.toml",
            "--admin-url",
            "http://127.0.0.1:8443",
            "--admin-token-file",
            "token",
        ])),
        Err(CliError::InvalidValue {
            flag: "--admin-url",
            ..
        })
    ));
    assert!(matches!(
        parse(arguments(&[
            "reconcile",
            "--file",
            "state.toml",
            "--admin-url",
            "https://127.0.0.1:8443",
        ])),
        Err(CliError::MissingOption("--admin-token-file"))
    ));
    assert!(matches!(
        parse(arguments(&[
            "reconcile",
            "--file",
            "state.toml",
            "--admin-url",
            "https://127.0.0.1:8443",
            "--admin-token-file",
            "token",
            "--prune",
            "--prune",
        ])),
        Err(CliError::DuplicateOption("--prune"))
    ));
}

#[cfg(unix)]
#[test]
fn binary_executes_init_keygen_and_hash_password_end_to_end() {
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::{Command, Stdio};

    let bin = env!("CARGO_BIN_EXE_persica");
    let work = support::TempDir::new("cli-e2e");

    // 1. init
    let init_dir = work.path().join("deploy");
    let init_out = Command::new(bin)
        .args([
            "init",
            "--dir",
            init_dir.to_str().expect("utf8 path"),
            "--issuer",
            "https://localhost:8080",
            "--key-alg",
            "es256",
        ])
        .output()
        .expect("run persica init");
    assert!(
        init_out.status.success(),
        "init stderr: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_json: serde_json::Value =
        serde_json::from_slice(&init_out.stdout).expect("valid JSON output");
    assert_eq!(init_json["issuer"], "https://localhost:8080");
    assert!(init_dir.join("persica.toml").is_file());

    // 2. keygen --kind signing
    let key_out_path = work.path().join("extra-key.pem");
    let keygen_out = Command::new(bin)
        .args([
            "keygen",
            "--kind",
            "signing",
            "--alg",
            "ed25519",
            "--kid",
            "svc-1",
            "--out",
            key_out_path.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("run persica keygen");
    assert!(
        keygen_out.status.success(),
        "keygen stderr: {}",
        String::from_utf8_lossy(&keygen_out.stderr)
    );
    assert_eq!(
        fs::metadata(&key_out_path)
            .expect("key metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // 3. hash-password via stdin
    let phc_path = work.path().join("alice.phc");
    let mut child = Command::new(bin)
        .args([
            "hash-password",
            "--out",
            phc_path.to_str().expect("utf8 path"),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hash-password");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(b"super-secret-passphrase\n")
        .expect("write stdin");
    let hash_out = child.wait_with_output().expect("wait hash-password");
    assert!(
        hash_out.status.success(),
        "hash-password stderr: {}",
        String::from_utf8_lossy(&hash_out.stderr)
    );
    let phc = fs::read_to_string(&phc_path).expect("read phc");
    assert!(phc.starts_with("$argon2id$v=19$"));
    assert_eq!(
        fs::metadata(&phc_path)
            .expect("phc metadata")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
}
