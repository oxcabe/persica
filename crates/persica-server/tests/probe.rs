//! Health probes authenticate the local process without resolving its public name.

mod support;

use std::ffi::OsString;
use std::process::Command;

use persica_server::cli::parse;
use support::TestServer;

#[test]
fn probe_accepts_only_explicit_local_health_checks() {
    let url = "https://persica.test:8080/healthz";
    for bad in [
        "http://persica.test:8080/healthz",
        "https://persica.test/healthz",
        "https://persica.test:0/healthz",
        "https://persica.test:8080/admin/v1/keys",
        "https://persica.test:8080/readyz?x=1",
        "https://persica.test:8080/readyz#foo",
        "https://user@persica.test:8080/readyz",
    ] {
        assert!(parse(["probe", "--url", bad, "--ca-bundle=ca.pem"].map(OsString::from)).is_err());
    }
    for bad in [
        vec!["probe", "--url", url],
        vec!["probe", "--ca-bundle=ca.pem"],
        vec!["probe", "--url", url, "--ca-bundle="],
        vec!["probe", "--url", url, "--ca-bundle=ca.pem", "--url", url],
        vec![
            "probe",
            "--url",
            url,
            "--ca-bundle=ca.pem",
            "--ca-bundle=b.pem",
        ],
    ] {
        assert!(parse(bad.into_iter().map(OsString::from)).is_err());
    }
}

#[test]
fn probe_verifies_the_replica_certificate_over_loopback() {
    let server = TestServer::builder().spawn_with_ephemeral_ports("probe", 2, |dir, ports| {
        format!(
            r#"[server]
listen = "127.0.0.1:{}"
issuer = "https://persica.test"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
mode = "internal"
storage_dir = "{}"

[admin]
listen = "127.0.0.1:{}"
token_verifier = "fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
"#,
            ports[0],
            dir.path().join("tls").display(),
            ports[1]
        )
    });
    let port = server.public_addr().port();
    let ca = server.ca_certificate().expect("internal CA");
    let call = |name, port, path, ca: &std::path::Path| {
        Command::new(env!("CARGO_BIN_EXE_persica"))
            .args([
                "probe",
                "--url",
                &format!("https://{name}:{port}/{path}"),
                "--ca-bundle",
            ])
            .arg(ca)
            .output()
            .expect("run probe")
    };
    for path in ["healthz", "readyz"] {
        let output = call("persica.test", port, path, ca);
        assert!(output.status.success(), "{output:?}");
        assert!(output.stdout.is_empty());
    }
    assert!(!call("other.test", port, "readyz", ca).status.success());
    assert!(
        !call(
            "persica.test",
            port,
            "readyz",
            &support::fixture_certificate()
        )
        .status
        .success()
    );
    let admin = server.admin_addr().expect("isolated listener");
    assert!(
        !call("persica.test", admin.port(), "readyz", ca)
            .status
            .success()
    );
}
