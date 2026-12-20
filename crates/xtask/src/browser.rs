//! Local sign-in exercise with fresh server keys and a disposable Firefox profile.
//!
//! Only the new profile trusts the temporary CA. The callback listener serves
//! three fixed assets and never writes authorization responses to a log.

use std::env;
use std::fs;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

use crate::cargo_meta::workspace_bin;
use crate::process::{
    DEFAULT_STARTUP_TIMEOUT, PersicaProcess, TempWorkDir, require_tool, run_checked_async,
    run_streaming_async,
};

const ISSUER: &str = "https://localhost:8080";
const CALLBACK_HOST: &str = "127.0.0.1:5173";

/// Starts Persica and the sample callback listener on loopback.
/// Closing Firefox or interrupting the command drops the server and temporary files.
pub(super) async fn run(root: &Path) -> Result<(), String> {
    let certutil = require_tool("certutil").map_err(
        |_| "Cannot find certutil. Run nix develop .#browser, then run cargo xtask browser.",
    )?;
    let firefox = env::var_os("PERSICA_FIREFOX").unwrap_or_else(|| "firefox".into());
    let example = root.join("examples/browser-client");
    let read = |file: &str| {
        fs::read_to_string(example.join(file))
            .map_err(|err| format!("Cannot read examples/browser-client/{file}. {err}"))
    };
    let assets = Assets {
        page: read("index.html")?,
        script: read("app.js")?,
        style: read("client.css")?,
    };
    let listener = TcpListener::bind(CALLBACK_HOST)
        .await
        .map_err(|err| format!("Cannot bind the callback listener to {CALLBACK_HOST}. {err}"))?;

    let mut build = Command::new("cargo");
    build
        .current_dir(root)
        .args(["build", "-p", "persica-server", "--locked"]);
    run_streaming_async(&mut build, "cargo build -p persica-server").await?;

    let work = TempWorkDir::new("browser")?;
    let binary = workspace_bin(root, "persica", false);
    let mut init = Command::new(&binary);
    init.args(["init", "--issuer", ISSUER, "--tls", "internal", "--dir"])
        .arg(work.path());
    // The initialization summary contains a one-time admin token. Keep it off the terminal.
    run_checked_async(&mut init, "persica init").await?;
    let config = work.path().join("persica.toml");
    let demo = read("demo.toml")?;
    fs::OpenOptions::new()
        .append(true)
        .open(&config)
        .and_then(|mut file| writeln!(file, "\n{demo}"))
        .map_err(|err| {
            format!("Cannot add the sample client to the temporary configuration. {err}")
        })?;
    let server = PersicaProcess::spawn(&binary, &config, root, &[], DEFAULT_STARTUP_TIMEOUT)?;
    let ca = server
        .info()
        .ca_certificate
        .as_deref()
        .ok_or("Persica did not export a CA certificate.")?;

    let profile = work.create_subdir("firefox", 0o700)?;
    // Keep first-run and password-saving prompts out of this disposable profile.
    work.write_file(
        "firefox/user.js",
        r#"user_pref("browser.aboutwelcome.enabled", false);
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("signon.rememberSignons", false);
"#,
        0o600,
    )?;
    let db = format!("sql:{}", profile.display());
    let mut create = Command::new(&certutil);
    create.args(["-N", "-d", &db, "--empty-password"]);
    run_checked_async(&mut create, "certutil -N").await?;
    let mut import = Command::new(&certutil);
    import
        .args(["-A", "-d", &db, "-t", "C,,", "-n", "Persica tutorial", "-i"])
        .arg(ca);
    run_checked_async(&mut import, "certutil -A").await?;

    let url = format!("http://{CALLBACK_HOST}/");
    println!("Opening {url} in a temporary Firefox profile. Press Ctrl+C to stop.");
    let mut browser = Command::new(firefox);
    browser
        .env("HOME", &profile)
        .env("XDG_CONFIG_HOME", profile.join(".config"))
        .env("XDG_CACHE_HOME", profile.join(".cache"))
        .args(["--new-instance", "--profile"])
        .arg(&profile)
        .arg(url);
    tokio::select! {
        result = run_checked_async(&mut browser, "Firefox") => result.map(|_| ()),
        result = serve(listener, Arc::new(assets)) => result,
    }
}

/// Serves a bounded number of short connections, including speculative browser connections.
async fn serve(listener: TcpListener, assets: Arc<Assets>) -> Result<(), String> {
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept(), if requests.len() < 8 => {
                let (stream, _) = result.map_err(|err| format!("Cannot accept a callback connection. {err}"))?;
                let assets = Arc::clone(&assets);
                requests.spawn(async move {
                    let _ = tokio::time::timeout(Duration::from_secs(5), assets.respond(stream)).await;
                });
            }
            _ = requests.join_next(), if !requests.is_empty() => {}
        }
    }
}

/// All files come from the checkout before the listener starts.
struct Assets {
    page: String,
    script: String,
    style: String,
}

impl Assets {
    /// Handles one HTTP/1.1 request. The browser reads the query from its address bar.
    async fn respond(&self, mut stream: TcpStream) -> io::Result<()> {
        let mut lines = BufReader::new((&mut stream).take(16_384)).lines();
        let Some(request) = lines.next_line().await? else {
            return Ok(());
        };
        let mut host = None;
        loop {
            let Some(line) = lines.next_line().await? else {
                return Ok(());
            };
            if line.is_empty() {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                return Ok(());
            };
            if name.eq_ignore_ascii_case("host") {
                if host.is_some() {
                    return Ok(());
                }
                host = Some(value.trim().to_owned());
            }
        }
        let path = request
            .strip_prefix("GET ")
            .and_then(|s| s.strip_suffix(" HTTP/1.1"))
            .map(|s| s.split('?').next().unwrap_or_default());
        let (status, mime, body) = match (host.as_deref(), path) {
            (Some(CALLBACK_HOST), Some("/" | "/callback" | "/callback/")) => {
                ("200 OK", "text/html", self.page.as_str())
            }
            (Some(CALLBACK_HOST), Some("/app.js")) => {
                ("200 OK", "text/javascript", self.script.as_str())
            }
            (Some(CALLBACK_HOST), Some("/client.css")) => {
                ("200 OK", "text/css", self.style.as_str())
            }
            _ => ("404 Not Found", "text/plain", ""),
        };
        let headers = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {mime}; charset=utf-8\r\n\
             Content-Length: {}\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\n\
             X-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(headers.as_bytes()).await?;
        stream.write_all(body.as_bytes()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn request(method: &str, path: &str, host: &str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        client.write_all(req.as_bytes()).await.unwrap();
        client.shutdown().await.unwrap();
        let assets = Assets {
            page: "page".into(),
            script: "script".into(),
            style: "style".into(),
        };
        assets.respond(server).await.unwrap();
        let mut response = String::new();
        client.read_to_string(&mut response).await.unwrap();
        response
    }

    #[tokio::test]
    async fn callback_returns_the_page_without_reflecting_the_query() {
        let page = request("GET", "/", CALLBACK_HOST).await;
        assert!(page.starts_with("HTTP/1.1 200 OK"));
        assert!(page.ends_with("\r\n\r\npage"));
        assert!(page.contains("Cache-Control: no-store"));
        for path in [
            "/callback?code=example&state=state",
            "/callback/?error=access_denied",
        ] {
            assert_eq!(request("GET", path, CALLBACK_HOST).await, page);
        }
        let script = request("GET", "/app.js", CALLBACK_HOST).await;
        assert!(script.contains("Content-Type: text/javascript"));
        assert!(script.ends_with("\r\n\r\nscript"));
        let style = request("GET", "/client.css", CALLBACK_HOST).await;
        assert!(style.contains("Content-Type: text/css"));
        assert!(style.ends_with("\r\n\r\nstyle"));
    }

    #[tokio::test]
    async fn callback_does_not_serve_other_hosts_methods_or_files() {
        for (method, path, host) in [
            ("POST", "/callback", CALLBACK_HOST),
            ("GET", "/demo.toml", CALLBACK_HOST),
            ("GET", "/../persica.toml", CALLBACK_HOST),
            ("GET", "/", "localhost:5173"),
        ] {
            assert!(
                request(method, path, host)
                    .await
                    .starts_with("HTTP/1.1 404")
            );
        }
        assert!(
            request("GET", "/", "other\r\nHost: 127.0.0.1:5173")
                .await
                .is_empty()
        );
    }
}
