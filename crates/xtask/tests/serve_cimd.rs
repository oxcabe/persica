//! Check that the metadata host releases its listener on each xtask shutdown signal.

#![cfg(unix)]

use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

struct Host(Child);

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn termination_releases_the_metadata_listener() {
    for (signal, code) in [("TERM", 143), ("HUP", 129), ("INT", 130)] {
        let addr = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let mut host = Host(
            Command::new(env!("CARGO_BIN_EXE_xtask"))
                .process_group(0)
                .current_dir("../..")
                .args([
                    "serve-cimd",
                    "--listen",
                    &addr.to_string(),
                    "--cert",
                    "fixtures/tls/dev-certificate.pem",
                    "--key",
                    "fixtures/tls/dev-key.pem",
                ])
                .spawn()
                .expect("start the metadata host"),
        );

        // Keep a client waiting in the TLS handshake during shutdown.
        let _client = timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(stream) = TcpStream::connect(addr).await {
                    break stream;
                }
                assert!(host.0.try_wait().unwrap().is_none(), "host exited early");
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("metadata host did not start");
        let status = Command::new("kill")
            .args(["-s", signal, "--", &host.0.id().to_string()])
            .status()
            .expect("send shutdown signal");
        assert!(status.success());

        let exit = timeout(Duration::from_secs(5), async {
            loop {
                if let Some(status) = host.0.try_wait().unwrap() {
                    break status;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("metadata host did not exit on SIG{signal}"));
        assert_eq!(exit.code(), Some(code));
        TcpListener::bind(addr).await.expect("reuse metadata port");
    }
}
