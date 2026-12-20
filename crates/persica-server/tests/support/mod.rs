//! Fixtures that the integration tests share.
//!
//! The module holds one stub per key capability, one temporary directory that
//! removes itself, and one helper that builds a configuration document. Each
//! test crate uses a part of it, so an unused item in one crate is not a
//! defect.
#![allow(dead_code)]

use core::fmt;
use core::future::Future;
use core::net::SocketAddr;
use core::pin::pin;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead as _, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use carozo::{
    CredentialCheck, CredentialVerifier, KeyDirectory, KeyId, Lifetime, PortFuture, PublicKey,
    PublicKeySet, Secret, Signature, Signer, SigningInput, Timestamp, Unavailable, Verdict,
};
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::BodyExt as _;
use persica_server::composition::{Adapters, Clock};
use persica_server::config::Config;
use persica_server::service::Routes;
use persica_server::tls::Tls;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;

/// The key identifier that the stub fixtures publish.
pub const ACTIVE: &str = "test-key";

/// The issuer that the stub configuration publishes.
pub const ISSUER: &str = "https://127.0.0.1:8080";

/// The number that names a temporary directory.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Returns the identifier that the stub fixtures sign with.
pub fn active() -> KeyId {
    KeyId::parse(ACTIVE).expect("the stub identifier is valid")
}

/// Returns a key set that a stub can publish.
fn stub_set() -> PublicKeySet {
    let key = PublicKey::es256(
        active(),
        [
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
            0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
            0xd8, 0x98, 0xc2, 0x96,
        ],
        [
            0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f,
            0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
            0x37, 0xbf, 0x51, 0xf5,
        ],
    )
    .expect("generator point is a valid P-256 public key");
    PublicKeySet::single(key)
}

/// Polls a future once and returns its output, panicking immediately if the
/// future returns [`Poll::Pending`].
pub fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("synchronous test helper future returned Poll::Pending"),
    }
}

/// A key directory that publishes a fixed set, and can report that it cannot.
///
/// The directory is reachable through a shared reference, so a test can withdraw
/// the capability after the surface was built. That is the state that the key
/// set route answers `503` for: a directory that published a set at startup and
/// cannot produce one at the instant of the request.
pub struct StubKeys {
    /// Whether the directory reports its set.
    available: AtomicBool,
    /// The set that the directory reports when it is available.
    set: PublicKeySet,
}

impl StubKeys {
    /// Returns a directory that publishes the stub set.
    pub fn available() -> Arc<StubKeys> {
        Arc::new(StubKeys {
            available: AtomicBool::new(true),
            set: stub_set(),
        })
    }

    /// Returns a directory that reports an unreachable capability.
    pub fn unavailable() -> Arc<StubKeys> {
        Arc::new(StubKeys {
            available: AtomicBool::new(false),
            set: stub_set(),
        })
    }

    /// Withdraws the set that the directory reports.
    pub fn set_unavailable(&self) {
        self.available.store(false, Ordering::SeqCst);
    }
}

impl KeyDirectory for StubKeys {
    fn keys(&self) -> PortFuture<'_, PublicKeySet> {
        let set = self
            .available
            .load(Ordering::SeqCst)
            .then(|| self.set.clone());
        Box::pin(async move { set.ok_or_else(|| Unavailable::new("key_directory")) })
    }
}

/// A signer that returns a fixed signature, counts its calls, and can fail.
pub struct StubSigner {
    /// Whether the signer reports an unreachable capability.
    fail: AtomicBool,
    /// How many signatures the signer produced or refused.
    calls: AtomicUsize,
}

impl StubSigner {
    /// Returns a signer that produces a signature.
    pub fn working() -> StubSigner {
        StubSigner {
            fail: AtomicBool::new(false),
            calls: AtomicUsize::new(0),
        }
    }

    /// Returns a signer that reports an unreachable capability.
    pub fn failing() -> StubSigner {
        StubSigner {
            fail: AtomicBool::new(true),
            calls: AtomicUsize::new(0),
        }
    }

    /// Changes whether the signer reports an unreachable capability.
    pub fn set_failing(&self, fail: bool) {
        self.fail.store(fail, Ordering::SeqCst);
    }

    /// Returns how many calls the signer received.
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Signer for StubSigner {
    fn sign(&self, key: KeyId, _input: SigningInput) -> PortFuture<'_, Signature> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail.load(Ordering::SeqCst) || key != active() {
            return Box::pin(async { Err(Unavailable::new("signer")) });
        }
        Box::pin(async { Ok(Signature::from_bytes([0_u8; 64])) })
    }
}

/// Builds the route surface from a stub directory and a stub signer.
///
/// The constructor renders both documents from the capabilities that it
/// receives, so a test supplies one configuration, one directory, and one
/// signer and the surface holds the documents that those capabilities produce.
/// The configuration names the issuer and the active key that the stubs answer
/// for, and it reads no key file.
pub fn routes(keys: Arc<StubKeys>, signer: &Arc<StubSigner>) -> Routes {
    let config = config_with_keys(Path::new("unused-keys"), ACTIVE, false);
    build(&config, keys, signer, epoch)
}

/// The instant that a test route reads when it names no clock.
///
/// The value is a fixed instant rather than the host clock, so a test that parks
/// a request and a test that expires it state the window themselves.
pub fn epoch() -> Timestamp {
    Timestamp::from_millis(1_700_000_000_000)
}

/// Builds the route surface from a configuration that the caller chose.
pub fn build(
    config: &Config,
    keys: Arc<StubKeys>,
    signer: &Arc<StubSigner>,
    clock: Clock,
) -> Routes {
    let adapters = Adapters::from_config(config, clock).expect("the configuration composes");
    build_with(config, keys, signer, adapters)
}

/// Builds the route surface from a configuration and an adapter set.
///
/// A test uses this helper when it replaces one capability of the set that
/// [`Adapters::from_config`] built, so the rest of the surface stays the one
/// that the binary serves.
///
/// # Security invariant
///
/// The capabilities reach the surface unchanged, so a test that replaces one
/// adapter states exactly the behaviour that it exercises and no other.
pub fn build_with(
    config: &Config,
    keys: Arc<StubKeys>,
    signer: &Arc<StubSigner>,
    adapters: Adapters,
) -> Routes {
    let directory: Arc<dyn KeyDirectory> = keys;
    let signer: Arc<dyn Signer> = signer.clone();
    block_on(Routes::new(config, directory, signer, adapters))
        .expect("the stub capabilities publish both documents")
}

/// A credential check that reports that its bound admitted no check.
///
/// The fixture stands in for a pool that a burst has filled, so a test reaches
/// the answer that a saturated process serves without running four
/// verifications of eleven milliseconds each.
///
/// # Security invariant
///
/// The fixture runs no comparison, so a test that uses it cannot observe a
/// verdict. It reports the delay that [`persica_server::credential_check`] states,
/// so the answer under test carries the value that the binary produces.
pub struct BusyCheck;

impl CredentialCheck for BusyCheck {
    fn check(
        &self,
        _verifier: CredentialVerifier,
        _password: Secret<String>,
    ) -> PortFuture<'_, Verdict> {
        Box::pin(async {
            Ok(Verdict::Busy {
                retry_after: Lifetime::from_millis(1_000),
            })
        })
    }
}

/// Returns the adapter set of `config` with [`BusyCheck`] in place of the
/// bounded credential check.
pub fn busy_adapters(config: &Config, clock: Clock) -> Adapters {
    Adapters::from_config(config, clock)
        .expect("the configuration composes")
        .with_credentials(Arc::new(BusyCheck))
}

/// The registered identifier, redirect, scope, and audience of the sample client.
pub const SAMPLE_CLIENT: &str = "sample-app";
/// The one redirect value that the sample client registers.
pub const SAMPLE_REDIRECT: &str = "http://127.0.0.1:5173/callback";
/// The one scope that the sample client registers.
pub const SAMPLE_SCOPE: &str = "example:read";
/// The one audience that the sample client registers.
pub const SAMPLE_AUDIENCE: &str = "https://api.example.test";

/// The proof key challenge of RFC 7636 appendix B.
pub const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// The proof key verifier that produces [`CHALLENGE`].
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// The password that the fixture verifier accepts.
pub const DEMO_PASSWORD: &str = "correct horse battery staple";

/// The salt of the fixture verifier.
pub const DEMO_SALT: &[u8] = b"the fixture salt";

/// The origin that the sample browser page serves from.
pub const SAMPLE_ORIGIN: &str = "http://127.0.0.1:5173";

/// Parses a document whose `[server]` table names an entropy source.
pub fn parse_config_with_entropy(
    source: Option<&str>,
    accept_counter_entropy: bool,
) -> Result<Config, persica_server::config::ConfigError> {
    let source = source
        .map(|value| format!("entropy = \"{value}\"\n"))
        .unwrap_or_default();
    let accept = if source.is_empty() {
        String::new()
    } else {
        format!("accept_counter_entropy = {accept_counter_entropy}\n")
    };
    let document = format!(
        "[server]\n\
         listen = \"127.0.0.1:0\"\n\
         issuer = \"{ISSUER}\"\n\
         {source}{accept}\n\
         [policy]\n\
         access_token_lifetime_seconds = 300\n\
         refresh_token_lifetime_seconds = 86400\n\
         authorization_code_lifetime_seconds = 60\n\
         id_token_lifetime_seconds = 300\n\
         \n\
         [keys]\n\
         directory = \"unused-keys\"\n\
         active = \"{ACTIVE}\"\n\
         accept_fixture_key = false\n\
         \n\
         [tls]\n\
         certificate = \"unused-certificate.pem\"\n\
         key = \"unused-key.pem\"\n\
         accept_fixture_key = false\n"
    );
    Config::parse(Path::new("test.toml"), &document)
}

/// Returns a document whose `[server]` table names an entropy source.
pub fn config_with_entropy(source: Option<&str>, accept_counter_entropy: bool) -> Config {
    parse_config_with_entropy(source, accept_counter_entropy).expect("the document is valid")
}

/// Returns a document that registers the sample client and no principal.
pub fn config_with_client() -> Config {
    let certificate = fixture_certificate();
    let certificate = certificate.display();
    let key = fixture_key();
    let key = key.display();
    let document = format!(
        "{HEADER}\n\
         [keys]\n\
         directory = \"unused-keys\"\n\
         active = \"{ACTIVE}\"\n\
         accept_fixture_key = false\n\
         \n\
         [tls]\n\
         certificate = \"{certificate}\"\n\
         key = \"{key}\"\n\
         accept_fixture_key = true\n\
         \n\
         [[clients]]\n\
         identifier = \"{SAMPLE_CLIENT}\"\n\
         client_type = \"native\"\n\
         redirect_uris = [\"{SAMPLE_REDIRECT}\"]\n\
         scopes = [\"{SAMPLE_SCOPE}\"]\n\
         audience = [\"{SAMPLE_AUDIENCE}\"]\n"
    );
    Config::parse(Path::new("test.toml"), &document).expect("the document is valid")
}

/// Returns a document that registers the sample client and one principal.
///
/// The verifier path and the opt-in are the values that the caller chose, so a
/// test states the mode refusal and the missing opt-in itself.
pub fn config_with_principal(verifier: &Path, accept_fixture_credential: bool) -> Config {
    let certificate = fixture_certificate();
    let certificate = certificate.display();
    let key = fixture_key();
    let key = key.display();
    let verifier = verifier.display();
    let document = format!(
        "{HEADER}\n\
         [keys]\n\
         directory = \"unused-keys\"\n\
         active = \"{ACTIVE}\"\n\
         accept_fixture_key = false\n\
         \n\
         [tls]\n\
         certificate = \"{certificate}\"\n\
         key = \"{key}\"\n\
         accept_fixture_key = true\n\
         \n\
         [[clients]]\n\
         identifier = \"{SAMPLE_CLIENT}\"\n\
         client_type = \"native\"\n\
         redirect_uris = [\"{SAMPLE_REDIRECT}\"]\n\
         scopes = [\"{SAMPLE_SCOPE}\"]\n\
         audience = [\"{SAMPLE_AUDIENCE}\"]\n\
         \n\
         [principals]\n\
         accept_fixture_credential = {accept_fixture_credential}\n\
         \n\
         [[principals.accounts]]\n\
         subject = \"demo\"\n\
         name = \"demo\"\n\
         verifier = \"{verifier}\"\n"
    );
    Config::parse(Path::new("test.toml"), &document).expect("the document is valid")
}

/// Returns a document that registers the sample client, one principal, and the
/// origins that the caller names.
///
/// The `cors` table is present only when the caller names an origin, so a test
/// that states the absent table exercises the document that a deployment serves
/// without one.
pub fn config_with_origins(verifier: &Path, accept: bool, origins: &[&str]) -> Config {
    let certificate = fixture_certificate();
    let certificate = certificate.display();
    let key = fixture_key();
    let key = key.display();
    let verifier = verifier.display();
    let mut document = format!(
        "{HEADER}\n\
         [keys]\n\
         directory = \"unused-keys\"\n\
         active = \"{ACTIVE}\"\n\
         accept_fixture_key = false\n\
         \n\
         [tls]\n\
         certificate = \"{certificate}\"\n\
         key = \"{key}\"\n\
         accept_fixture_key = true\n\
         \n\
         [[clients]]\n\
         identifier = \"{SAMPLE_CLIENT}\"\n\
         client_type = \"native\"\n\
         redirect_uris = [\"{SAMPLE_REDIRECT}\"]\n\
         scopes = [\"{SAMPLE_SCOPE}\"]\n\
         audience = [\"{SAMPLE_AUDIENCE}\"]\n\
         \n\
         [principals]\n\
         accept_fixture_credential = {accept}\n\
         \n\
         [[principals.accounts]]\n\
         subject = \"demo\"\n\
         name = \"demo\"\n\
         verifier = \"{verifier}\"\n"
    );
    if !origins.is_empty() {
        document.push_str("\n[cors]\norigins = [");
        for (index, origin) in origins.iter().enumerate() {
            if index > 0 {
                document.push_str(", ");
            }
            document.push('"');
            document.push_str(origin);
            document.push('"');
        }
        document.push_str("]\n");
    }
    Config::parse(Path::new("test.toml"), &document).expect("the document is valid")
}

/// Builds a header map from the pairs that the caller names.
pub fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.append(
            http::header::HeaderName::from_bytes(name.as_bytes()).expect("a header name"),
            http::header::HeaderValue::from_str(value).expect("a header value"),
        );
    }
    headers
}

/// Returns the parked handle that a rendered page carries in its form.
///
/// The page double-submits the correlator cookie, so the value in the hidden
/// field is the value that the next submission must carry in both places.
pub fn handle_field(answer: &Answer) -> String {
    answer
        .body
        .split_once("name=\"handle\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(handle, _)| handle.to_owned())
        .unwrap_or_else(|| panic!("the page carries a handle: {}", answer.body))
}

/// Drives the authorization request and the sign-in submission.
///
/// The returned answer is the consent prompt when the credential matched, and
/// the error page when it did not.
pub async fn sign_in(routes: &Routes, password: &str) -> Answer {
    let target = format!(
        "{}?{}",
        persica_server::authorize::AUTHORIZE_PATH,
        authorization_query()
    );
    let form = ask(routes, Method::GET, &target).await;
    assert_eq!(form.status, StatusCode::OK, "the sign-in form renders");
    let handle = handle_field(&form);
    let body = format!("handle={handle}&username=demo&password={password}");
    ask_with(
        routes,
        Method::POST,
        persica_server::authorize::AUTHORIZE_PATH,
        headers(&[
            (
                http::header::CONTENT_TYPE.as_str(),
                "application/x-www-form-urlencoded",
            ),
            (
                http::header::COOKIE.as_str(),
                &format!("{}={handle}", persica_server::cookie::CORRELATOR_COOKIE),
            ),
        ]),
        body.as_bytes(),
    )
    .await
}

/// Submits a decision on the consent prompt that [`sign_in`] returned.
///
/// The submission carries the fresh handle in the field and in the correlator
/// cookie, and the session cookie that the sign-in set, exactly as the page
/// makes a browser do.
pub async fn submit_consent(routes: &Routes, prompt: &Answer, decision: &str) -> Answer {
    submit_consent_with(routes, prompt, decision, None).await
}

/// Submits a decision with a correlator that the caller can replace.
///
/// A caller that names `correlator` sends that value in the cookie while the
/// field keeps the page value, which is the mismatched submission that the
/// endpoint must refuse.
pub async fn submit_consent_with(
    routes: &Routes,
    prompt: &Answer,
    decision: &str,
    correlator: Option<&str>,
) -> Answer {
    let handle = handle_field(prompt);
    let correlator = correlator.unwrap_or(&handle);
    let session = set_cookies(prompt, persica_server::cookie::SESSION_COOKIE)
        .into_iter()
        .next()
        .map(|value| cookie_value(&value).to_owned())
        .expect("the consent prompt carries a session cookie");
    let body = format!("handle={handle}&decision={decision}");
    ask_with(
        routes,
        Method::POST,
        persica_server::authorize::AUTHORIZE_PATH,
        headers(&[
            (
                http::header::CONTENT_TYPE.as_str(),
                "application/x-www-form-urlencoded",
            ),
            (
                http::header::COOKIE.as_str(),
                &format!(
                    "{}={correlator}; {}={session}",
                    persica_server::cookie::CORRELATOR_COOKIE,
                    persica_server::cookie::SESSION_COOKIE
                ),
            ),
        ]),
        body.as_bytes(),
    )
    .await
}

/// Returns one decoded query parameter of a `Location` header.
pub fn location_parameter(answer: &Answer, name: &str) -> Option<String> {
    let location = answer.headers.get(http::header::LOCATION)?.to_str().ok()?;
    let query = location.split_once('?')?.1;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| decode(value))
    })
}

/// Decodes the form encoding of one value.
pub fn decode(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let high = char::from(bytes[index + 1]).to_digit(16);
            let low = char::from(bytes[index + 2]).to_digit(16);
            if let (Some(high), Some(low)) = (high, low) {
                decoded.push((high * 16 + low) as u8);
                index += 3;
                continue;
            }
        }
        decoded.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(decoded).expect("the encoder produces text")
}

/// Returns the authorization query that the sample client sends.
pub fn authorization_query() -> String {
    format!(
        "response_type=code&client_id={SAMPLE_CLIENT}&redirect_uri={SAMPLE_REDIRECT}\
         &scope={SAMPLE_SCOPE}&state=state-1&code_challenge={CHALLENGE}\
         &code_challenge_method=S256"
    )
}

/// Returns one answer for a request that carries headers and a body.
pub async fn ask_with(
    routes: &Routes,
    method: Method,
    target: &str,
    headers: HeaderMap,
    body: &[u8],
) -> Answer {
    let response: Response<http_body_util::Full<bytes::Bytes>> = routes
        .answer_with(method, target, headers, bytes::Bytes::copy_from_slice(body))
        .await;
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("the body of an answer is never in error")
        .to_bytes();
    Answer {
        status,
        headers,
        body: String::from_utf8(body.to_vec()).expect("an answer body is text"),
    }
}

/// Returns the value of every `Set-Cookie` header whose name matches.
pub fn set_cookies(answer: &Answer, name: &str) -> Vec<String> {
    answer
        .headers
        .get_all(http::header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter(|value| value.starts_with(&format!("{name}=")))
        .map(str::to_owned)
        .collect()
}

/// Returns the value of one cookie from a `Set-Cookie` value.
pub fn cookie_value(set_cookie: &str) -> &str {
    set_cookie
        .split_once('=')
        .and_then(|(_, rest)| rest.split_once(';').map(|(value, _)| value))
        .expect("a set-cookie value carries a value")
}

/// One answer, split into the parts that a test asserts on.
pub struct Answer {
    /// The status of the response.
    pub status: StatusCode,
    /// The headers of the response.
    pub headers: HeaderMap,
    /// The body of the response as text.
    pub body: String,
}

/// Sends one request through the route surface and reads the answer out.
pub async fn ask(routes: &Routes, method: Method, path: &str) -> Answer {
    let response: Response<http_body_util::Full<bytes::Bytes>> = routes.answer(method, path).await;
    let status = response.status();
    let headers = response.headers().clone();
    let body = response
        .into_body()
        .collect()
        .await
        .expect("the body of an answer is never in error")
        .to_bytes();
    Answer {
        status,
        headers,
        body: String::from_utf8(body.to_vec()).expect("an answer body is text"),
    }
}

/// A directory that the test removes when the value drops.
pub struct TempDir {
    /// The path of the directory.
    path: PathBuf,
}

impl TempDir {
    /// Creates a directory with a name that no other test uses.
    ///
    /// The test owns the clock that names the directory, because nothing in the
    /// server does: the adapter reads no clock and writes no file.
    pub fn new(label: &str) -> TempDir {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        let pid = std::process::id();
        for _ in 0..64 {
            let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let path = env::temp_dir().join(format!("persica-{label}-{pid}-{stamp}-{sequence}"));
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            match builder.create(&path) {
                Ok(()) => return TempDir { path },
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!(
                    "the temporary directory {} is created: {err}",
                    path.display()
                ),
            }
        }
        panic!("failed to allocate unique temporary directory for {label} after 64 attempts");
    }

    /// Returns the path of the directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes a file and sets its mode.
    ///
    /// The test writes the key file that the adapter reads, so the adapter
    /// keeps its own read path and this helper owns the write.
    pub fn write(&self, name: &str, contents: &str, mode: u32) -> PathBuf {
        let path = self.path.join(name);
        fs::write(&path, contents).expect("the file is written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("the mode is set");
        }
        #[cfg(not(unix))]
        {
            let _ = mode;
        }
        path
    }

    /// Creates a directory of the given name.
    pub fn directory(&self, name: &str) -> PathBuf {
        let path = self.path.join(name);
        fs::create_dir_all(&path).expect("the directory is created");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Returns the directory that holds the committed fixture key.
pub fn fixture_directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/keys")
}

/// Returns the directory that holds the committed development pair.
pub fn fixture_tls_directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/tls")
}

/// Returns the path of the committed development certificate.
pub fn fixture_certificate() -> PathBuf {
    fixture_tls_directory().join("dev-certificate.pem")
}

/// Returns the path of the committed development key.
pub fn fixture_key() -> PathBuf {
    fixture_tls_directory().join("dev-key.pem")
}

/// Parses a document that names the transport pair and the opt-in.
///
/// The document also names the committed signing key with its opt-in, so a test
/// that loads only the transport exercises one table and no other.
pub fn config_with_tls(certificate: &Path, key: &Path, accept_fixture_key: bool) -> Config {
    let directory = fixture_directory();
    let directory = directory.display();
    let certificate = certificate.display();
    let key = key.display();
    let document = format!(
        "{HEADER}\n\
         [keys]\n\
         directory = \"{directory}\"\n\
         active = \"es256-fixture\"\n\
         accept_fixture_key = true\n\
         \n\
         [tls]\n\
         certificate = \"{certificate}\"\n\
         key = \"{key}\"\n\
         accept_fixture_key = {accept_fixture_key}\n"
    );
    Config::parse(Path::new("test.toml"), &document).expect("the document is valid")
}

/// The tables of a document that every helper below shares.
const HEADER: &str = "[server]\n\
     listen = \"127.0.0.1:0\"\n\
     issuer = \"https://127.0.0.1:8080\"\n\
     \n\
     [policy]\n\
     access_token_lifetime_seconds = 300\n\
     refresh_token_lifetime_seconds = 86400\n\
     authorization_code_lifetime_seconds = 60\n\
     id_token_lifetime_seconds = 300\n";

/// Parses a document that names a key directory, a key, and the opt-in.
pub fn config_with_keys(directory: &Path, active: &str, accept_fixture_key: bool) -> Config {
    let directory = directory.display();
    let certificate = fixture_certificate();
    let certificate = certificate.display();
    let key = fixture_key();
    let key = key.display();
    let document = format!(
        "{HEADER}\n\
         [keys]\n\
         directory = \"{directory}\"\n\
         active = \"{active}\"\n\
         accept_fixture_key = {accept_fixture_key}\n\
         \n\
         [tls]\n\
         certificate = \"{certificate}\"\n\
         key = \"{key}\"\n\
         accept_fixture_key = true\n"
    );
    Config::parse(Path::new("test.toml"), &document).expect("the document is valid")
}

/// Returns the transport that the committed pair produces with the opt-in.
pub fn tls() -> Tls {
    let config = config_with_keys(&fixture_directory(), ACTIVE, true);
    Tls::load(config.tls()).expect("the committed pair loads with the opt-in")
}

/// Builds a client configuration that trusts exactly the committed certificate.
///
/// The client offers the application protocols that the caller names and no
/// other, so a test states which list the listener refuses.
pub fn client_config(alpn: &[&[u8]]) -> ClientConfig {
    let certificate =
        fs::read(fixture_certificate()).expect("the committed certificate is readable");
    let mut roots = RootCertStore::empty();
    for entry in CertificateDer::pem_slice_iter(&certificate) {
        roots
            .add(entry.expect("the committed certificate decodes"))
            .expect("the committed certificate is a trust anchor");
    }
    let provider = Arc::new(persica_tls::provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("the provider offers TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|entry| (*entry).to_vec()).collect();
    config
}

/// Completes a TLS 1.3 handshake with the application protocols that the
/// caller names.
pub async fn handshake(
    address: std::net::SocketAddr,
    alpn: &[&[u8]],
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    let connector = TlsConnector::from(Arc::new(client_config(alpn)));
    let stream = tokio::net::TcpStream::connect(address).await?;
    let name = ServerName::try_from("127.0.0.1").expect("the address is a server name");
    connector.connect(name, stream).await
}

/// Fetches one path through the client that the testkit provides.
///
/// The client is blocking, so the call runs on a blocking thread and the test
/// runtime keeps serving the connection.
pub async fn get(address: std::net::SocketAddr, path: &str) -> persica_testkit::wire::Response {
    let url = format!("https://{address}{path}");
    tokio::task::spawn_blocking(move || {
        persica_testkit::wire::get(&url, Some(&fixture_certificate()))
    })
    .await
    .expect("the client task ends")
    .unwrap_or_else(|error| panic!("the exchange succeeds: {error}"))
}

/// Opens an HTTP/2 connection that the caller keeps open.
///
/// The connection task runs beside the caller, so the connection stays open
/// until the returned sender is dropped. A caller that needs a connection to
/// hold a permit uses this function rather than [`get`], which closes its
/// connection when it returns.
pub async fn connect(address: std::net::SocketAddr) -> h2::client::SendRequest<bytes::Bytes> {
    let stream = handshake(address, &[b"h2"])
        .await
        .expect("the committed pair completes a handshake");
    assert_eq!(
        stream.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice()),
        "the listener negotiates h2"
    );
    let (sender, connection) = h2::client::handshake(stream)
        .await
        .expect("the HTTP/2 preface succeeds");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender
}

/// Sends one request over HTTP/2 and reads the status and the body.
pub async fn request(
    address: std::net::SocketAddr,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut sender = connect(address).await;
    let request = http::Request::builder()
        .method(method)
        .uri(format!("https://{address}{path}"))
        .header(
            http::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .body(())
        .expect("the request builds");
    let (response, mut stream) = sender
        .send_request(request, body.is_empty())
        .expect("the request is sent");
    if !body.is_empty() {
        stream
            .send_data(bytes::Bytes::from(body), true)
            .expect("the body fits the window and is sent");
    }
    let response = response.await.expect("the answer arrives");
    let status = response.status();
    let mut answer = Vec::new();
    let mut received = response.into_body();
    // A peer that answers before it reads the whole body resets the stream, so
    // an error after the head ends the body rather than failing the request.
    while let Some(Ok(frame)) = received.data().await {
        let _ = received.flow_control().release_capacity(frame.len());
        answer.extend_from_slice(&frame);
    }
    (status, answer)
}

/// Default deadline for a `persica` subprocess to emit its `listening` record.
const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(15);

/// Graceful stop budget inside [`TestServer`]'s `Drop` implementation before
/// escalating to `SIGKILL`.
const DROP_GRACE_PERIOD: Duration = Duration::from_millis(500);

/// Maximum number of attempts when probing ephemeral ports and retrying on
/// `AddrInUse` races.
const EPHEMERAL_PORT_ATTEMPTS: usize = 5;

/// Polling cadence while waiting for a child process to exit.
const EXIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Returns the workspace root directory for the repository.
pub fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Structured startup metadata parsed from the `listening` log record.
#[derive(Debug, Clone)]
pub struct ListeningInfo {
    /// Bound socket address of the public TLS 1.3 HTTP/2 listener.
    pub public_addr: SocketAddr,
    /// Bound socket address of the isolated administrative listener, when enabled.
    pub admin_addr: Option<SocketAddr>,
    /// Bound socket address of the mutual TLS listener, when enabled.
    pub mtls_addr: Option<SocketAddr>,
    /// Exported root CA certificate path when internal PKI mode is active.
    pub ca_certificate: Option<PathBuf>,
    /// Active storage backend label, such as `memory` or `postgres`.
    pub store: String,
    /// Negotiated ALPN protocol label, such as `h2`.
    pub alpn: String,
    /// Active TLS protocol version label, such as `TLS1.3`.
    pub tls: String,
    /// Raw JSON log line emitted when the process entered the listening state.
    pub raw_record: String,
}

/// Failure modes observed while launching a `persica` subprocess.
#[derive(Debug)]
pub enum SpawnError {
    /// No configuration file path was provided before launching.
    MissingConfig,
    /// The operating system refused to start the subprocess.
    Launch(io::Error),
    /// Another process bound a configured port before startup completed.
    AddrInUse {
        /// Captured standard output before exit.
        stdout: String,
        /// Captured standard error before exit.
        stderr: String,
    },
    /// The subprocess closed standard output before emitting a `listening` record.
    ExitedEarly {
        /// Exit status observed after waiting for the subprocess, when available.
        status: Option<ExitStatus>,
        /// Captured standard output before exit.
        stdout: String,
        /// Captured standard error before exit.
        stderr: String,
    },
    /// The subprocess did not emit a `listening` record before the deadline.
    TimedOut {
        /// Configured startup deadline that elapsed.
        timeout: Duration,
        /// Captured standard output at the deadline.
        stdout: String,
        /// Captured standard error at the deadline.
        stderr: String,
    },
}

impl fmt::Display for SpawnError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpawnError::MissingConfig => {
                write!(
                    formatter,
                    "TestServerBuilder requires a configuration path before spawning"
                )
            }
            SpawnError::Launch(error) => {
                write!(formatter, "failed to launch persica subprocess: {error}")
            }
            SpawnError::AddrInUse { stdout, stderr } => write!(
                formatter,
                "persica subprocess failed to bind port (AddrInUse)\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ),
            SpawnError::ExitedEarly {
                status,
                stdout,
                stderr,
            } => write!(
                formatter,
                "persica subprocess exited before listening (status: {status:?})\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ),
            SpawnError::TimedOut {
                timeout,
                stdout,
                stderr,
            } => write!(
                formatter,
                "persica subprocess did not emit listening within {timeout:?}\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ),
        }
    }
}

impl std::error::Error for SpawnError {}

/// Configures and launches a managed `persica` subprocess.
pub struct TestServerBuilder {
    binary: PathBuf,
    config: Option<PathBuf>,
    current_dir: PathBuf,
    envs: Vec<(OsString, OsString)>,
    env_removals: Vec<OsString>,
    startup_timeout: Duration,
    owned_dir: Option<TempDir>,
}

impl Default for TestServerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl TestServerBuilder {
    /// Creates a builder targeting the workspace `persica` binary from the
    /// repository root.
    pub fn new() -> Self {
        Self {
            binary: PathBuf::from(env!("CARGO_BIN_EXE_persica")),
            config: None,
            current_dir: workspace_root(),
            envs: Vec::new(),
            env_removals: Vec::new(),
            startup_timeout: DEFAULT_STARTUP_TIMEOUT,
            owned_dir: None,
        }
    }

    /// Overrides the executable path that the builder launches.
    pub fn binary(mut self, path: impl Into<PathBuf>) -> Self {
        self.binary = path.into();
        self
    }

    /// Sets the TOML configuration path passed to `persica serve --config`.
    pub fn config(mut self, path: impl Into<PathBuf>) -> Self {
        self.config = Some(path.into());
        self
    }

    /// Overrides the working directory for the subprocess.
    pub fn current_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.current_dir = path.into();
        self
    }

    /// Adds or overrides an environment variable for the subprocess.
    pub fn env(mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> Self {
        self.envs.push((key.into(), value.into()));
        self
    }

    /// Removes an inherited environment variable from the subprocess.
    pub fn env_remove(mut self, key: impl Into<OsString>) -> Self {
        self.env_removals.push(key.into());
        self
    }

    /// Overrides the startup deadline for observing the `listening` record.
    pub fn startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    /// Transfers ownership of a temporary directory to the running [`TestServer`].
    ///
    /// The directory stays on disk until after the subprocess exits and its
    /// pipe-draining threads finish.
    pub fn owned_dir(mut self, dir: TempDir) -> Self {
        self.owned_dir = Some(dir);
        self
    }

    /// Launches `persica serve` and waits for its `listening` log record.
    ///
    /// # Security invariant
    ///
    /// On Unix, the child executes in its own process group (`pgid == pid`) so
    /// teardown signals never escape into the test runner's process group. Both
    /// standard output and standard error drain continuously on dedicated
    /// threads so the child cannot deadlock on full pipes.
    pub fn try_spawn(self) -> Result<TestServer, SpawnError> {
        let Some(config) = self.config else {
            return Err(SpawnError::MissingConfig);
        };

        let mut command = Command::new(&self.binary);
        command
            .arg("serve")
            .arg("--config")
            .arg(&config)
            .current_dir(&self.current_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for key in &self.env_removals {
            command.env_remove(key);
        }
        for (key, value) in &self.envs {
            command.env(key, value);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt as _;
            command.process_group(0);
        }

        let mut child = command.spawn().map_err(SpawnError::Launch)?;
        let pid = child.id();
        let stdout = child.stdout.take().expect("stdout pipe is captured");
        let stderr = child.stderr.take().expect("stderr pipe is captured");

        let stdout_log = Arc::new(Mutex::new(String::new()));
        let stderr_log = Arc::new(Mutex::new(String::new()));
        let (ready_tx, ready_rx) = mpsc::sync_channel::<ListeningInfo>(1);

        let stdout_buf = Arc::clone(&stdout_log);
        let stdout_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut raw = Vec::new();
            let mut ready_tx = Some(ready_tx);
            loop {
                raw.clear();
                match reader.read_until(b'\n', &mut raw) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&raw);
                        if let Some(sender) = ready_tx.as_ref()
                            && let Some(info) = parse_listening_info(&line)
                        {
                            let _ = sender.send(info);
                            ready_tx = None;
                        }
                        lock_unpoison(&stdout_buf).push_str(&line);
                    }
                }
            }
        });

        let stderr_buf = Arc::clone(&stderr_log);
        let stderr_thread = thread::spawn(move || {
            let mut reader = BufReader::new(stderr);
            let mut raw = Vec::new();
            loop {
                raw.clear();
                match reader.read_until(b'\n', &mut raw) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        let line = String::from_utf8_lossy(&raw);
                        lock_unpoison(&stderr_buf).push_str(&line);
                    }
                }
            }
        });

        match ready_rx.recv_timeout(self.startup_timeout) {
            Ok(info) => Ok(TestServer {
                child: Mutex::new(ChildState::Running(child)),
                pid,
                info,
                stdout_log,
                stderr_log,
                stdout_thread: Some(stdout_thread),
                stderr_thread: Some(stderr_thread),
                _owned_dir: self.owned_dir,
            }),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let status = wait_or_terminate(&mut child, pid, Duration::from_secs(2));
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                let stdout_text = lock_unpoison(&stdout_log).clone();
                let stderr_text = lock_unpoison(&stderr_log).clone();
                if is_addr_in_use(&stderr_text) {
                    Err(SpawnError::AddrInUse {
                        stdout: stdout_text,
                        stderr: stderr_text,
                    })
                } else {
                    Err(SpawnError::ExitedEarly {
                        status,
                        stdout: stdout_text,
                        stderr: stderr_text,
                    })
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = terminate_process(&mut child, pid, DROP_GRACE_PERIOD);
                let _ = stdout_thread.join();
                let _ = stderr_thread.join();
                let stdout_text = lock_unpoison(&stdout_log).clone();
                let stderr_text = lock_unpoison(&stderr_log).clone();
                Err(SpawnError::TimedOut {
                    timeout: self.startup_timeout,
                    stdout: stdout_text,
                    stderr: stderr_text,
                })
            }
        }
    }

    /// Launches `persica serve` and panics with full stdout and stderr output
    /// if startup fails.
    pub fn spawn(self) -> TestServer {
        self.try_spawn().unwrap_or_else(|error| panic!("{error}"))
    }

    /// Probes `count` distinct free loopback ports, calls `prepare` with an
    /// owned temporary directory and the probed ports to render the TOML
    /// configuration, and launches `persica`.
    ///
    /// Retries up to five times if another process binds one of the probed
    /// ports before `persica` emits its `listening` record.
    pub fn spawn_with_ephemeral_ports(
        self,
        label: &str,
        count: usize,
        prepare: impl Fn(&TempDir, &[u16]) -> String,
    ) -> TestServer {
        let mut last_error: Option<SpawnError> = None;
        for attempt in 1..=EPHEMERAL_PORT_ATTEMPTS {
            let ports = probe_ephemeral_ports(count);
            let dir = TempDir::new(label);
            let toml_text = prepare(&dir, &ports);
            let config_path = dir.write("persica.toml", &toml_text, 0o600);

            let builder = TestServerBuilder {
                binary: self.binary.clone(),
                config: Some(config_path),
                current_dir: self.current_dir.clone(),
                envs: self.envs.clone(),
                env_removals: self.env_removals.clone(),
                startup_timeout: self.startup_timeout,
                owned_dir: Some(dir),
            };
            match builder.try_spawn() {
                Ok(server) => return server,
                Err(error @ SpawnError::AddrInUse { .. }) if attempt < EPHEMERAL_PORT_ATTEMPTS => {
                    last_error = Some(error);
                }
                Err(error) => panic!("{error}"),
            }
        }
        panic!(
            "failed to spawn persica after {EPHEMERAL_PORT_ATTEMPTS} ephemeral-port attempts: {}",
            last_error.expect("at least one attempt failed")
        );
    }
}

/// Lifecycle state of the child process managed by [`TestServer`].
enum ChildState {
    Running(Child),
    Exited(ExitStatus),
}

/// RAII handle for a running `persica` subprocess.
///
/// Dropping a [`TestServer`] terminates the child's process group cleanly,
/// waits for the child to exit, joins both pipe-draining threads, and only then
/// removes any owned [`TempDir`].
pub struct TestServer {
    child: Mutex<ChildState>,
    pid: u32,
    info: ListeningInfo,
    stdout_log: Arc<Mutex<String>>,
    stderr_log: Arc<Mutex<String>>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
    _owned_dir: Option<TempDir>,
}

impl TestServer {
    /// Returns a [`TestServerBuilder`] configured with workspace defaults.
    pub fn builder() -> TestServerBuilder {
        TestServerBuilder::new()
    }

    /// Probes `count` distinct free loopback ports, renders the configuration
    /// through `render_toml`, writes it into an owned temporary directory, and
    /// spawns `persica` with up to five retries on `AddrInUse` races.
    pub fn spawn_with_ephemeral_ports(
        label: &str,
        count: usize,
        render_toml: impl Fn(&[u16]) -> String,
    ) -> TestServer {
        Self::builder().spawn_with_ephemeral_ports(label, count, |_dir, ports| render_toml(ports))
    }

    /// Returns the bound public TLS 1.3 HTTP/2 socket address.
    pub fn public_addr(&self) -> SocketAddr {
        self.info.public_addr
    }

    /// Returns the `https://127.0.0.1:<port>` base URL of the public listener.
    pub fn public_url(&self) -> String {
        format!("https://{}", self.info.public_addr)
    }

    /// Returns the `https://localhost:<port>` base URL of the public listener.
    pub fn public_localhost_url(&self) -> String {
        format!("https://localhost:{}", self.info.public_addr.port())
    }

    /// Returns the bound administrative listener address, when enabled.
    pub fn admin_addr(&self) -> Option<SocketAddr> {
        self.info.admin_addr
    }

    /// Returns the `https://<admin_addr>` base URL, when enabled.
    pub fn admin_url(&self) -> Option<String> {
        self.info.admin_addr.map(|addr| format!("https://{addr}"))
    }

    /// Returns the bound mutual TLS listener address, when enabled.
    pub fn mtls_addr(&self) -> Option<SocketAddr> {
        self.info.mtls_addr
    }

    /// Returns the exported internal PKI root CA path, when enabled.
    pub fn ca_certificate(&self) -> Option<&Path> {
        self.info.ca_certificate.as_deref()
    }

    /// Returns the parsed startup [`ListeningInfo`] record.
    pub fn info(&self) -> &ListeningInfo {
        &self.info
    }

    /// Returns the path of the owned temporary directory, when present.
    pub fn owned_dir(&self) -> Option<&Path> {
        self._owned_dir.as_ref().map(TempDir::path)
    }

    /// Returns the operating system process identifier of the child.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Returns whether the subprocess is still running.
    pub fn is_running(&self) -> bool {
        let mut guard = lock_unpoison(&self.child);
        match &mut *guard {
            ChildState::Running(child) => match child.try_wait() {
                Ok(None) => true,
                Ok(Some(status)) => {
                    *guard = ChildState::Exited(status);
                    false
                }
                Err(_) => false,
            },
            ChildState::Exited(_) => false,
        }
    }

    /// Returns a snapshot of all standard output captured so far.
    pub fn stdout_log(&self) -> String {
        lock_unpoison(&self.stdout_log).clone()
    }

    /// Returns a snapshot of all standard error captured so far.
    pub fn stderr_log(&self) -> String {
        lock_unpoison(&self.stderr_log).clone()
    }

    /// Delivers `SIGHUP` to the running subprocess to trigger live reload.
    pub fn send_sighup(&self) -> io::Result<()> {
        let guard = lock_unpoison(&self.child);
        if matches!(&*guard, ChildState::Exited(_)) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "cannot send SIGHUP after subprocess has exited",
            ));
        }
        #[cfg(unix)]
        {
            let status = Command::new("kill")
                .args(["-s", "HUP", "--", &self.pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            if status.success() {
                Ok(())
            } else {
                Err(io::Error::other(format!(
                    "kill -s HUP -- {} exited with {status}",
                    self.pid
                )))
            }
        }
        #[cfg(not(unix))]
        {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SIGHUP is supported only on Unix platforms",
            ))
        }
    }

    /// Requests graceful shutdown with `SIGTERM`, escalates to `SIGKILL` after
    /// `timeout`, joins both pipe-draining threads, and returns the exit status.
    pub fn shutdown_graceful(mut self, timeout: Duration) -> ExitStatus {
        let status = {
            let mut guard = lock_unpoison(&self.child);
            match &mut *guard {
                ChildState::Exited(status) => *status,
                ChildState::Running(child) => {
                    let status = terminate_process(child, self.pid, timeout);
                    *guard = ChildState::Exited(status);
                    status
                }
            }
        };
        self.join_drainers();
        status
    }

    /// Joins both background pipe-draining threads if they are still attached.
    fn join_drainers(&mut self) {
        if let Some(handle) = self.stdout_thread.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        {
            let mut guard = lock_unpoison(&self.child);
            if let ChildState::Running(child) = &mut *guard {
                let status = terminate_process(child, self.pid, DROP_GRACE_PERIOD);
                *guard = ChildState::Exited(status);
            }
        }
        self.join_drainers();
    }
}

/// Acquires a mutex lock even if another thread panicked while holding it.
fn lock_unpoison<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Binds `count` simultaneous loopback listeners on port `0` so all returned
/// ports are guaranteed distinct, then drops the probe listeners.
fn probe_ephemeral_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port"))
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().expect("probe local addr").port())
        .collect()
}

/// Parses one JSON diagnostic line into [`ListeningInfo`] when its message is
/// `"listening"`.
fn parse_listening_info(line: &str) -> Option<ListeningInfo> {
    let json: serde_json::Value = serde_json::from_str(line).ok()?;
    let fields = json.get("fields")?;
    if fields.get("message").and_then(serde_json::Value::as_str) != Some("listening") {
        return None;
    }
    let public_addr: SocketAddr = fields
        .get("address")
        .and_then(serde_json::Value::as_str)?
        .parse()
        .ok()?;
    let admin_addr = fields
        .get("admin_address")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse().ok());
    let mtls_addr = fields
        .get("mtls_address")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .and_then(|value| value.parse().ok());
    let ca_certificate = fields
        .get("ca_certificate")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let store = fields
        .get("store")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let alpn = fields
        .get("alpn")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    let tls = fields
        .get("tls")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_owned();
    Some(ListeningInfo {
        public_addr,
        admin_addr,
        mtls_addr,
        ca_certificate,
        store,
        alpn,
        tls,
        raw_record: line.trim_end_matches(['\r', '\n']).to_owned(),
    })
}

/// Returns whether captured standard error reports a port-bind collision.
fn is_addr_in_use(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("address already in use") || lower.contains("addrinuse")
}

/// Sends a Unix signal to the child's process group (`-pgid`).
#[cfg(unix)]
fn signal_process_group(pgid: u32, signal: &str) {
    let target = format!("-{pgid}");
    let _ = Command::new("kill")
        .args(["-s", signal, "--", &target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// Polls `child.try_wait()` until the process exits or `deadline` passes.
fn poll_until_exit(child: &mut Child, deadline: Instant) -> Option<ExitStatus> {
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(EXIT_POLL_INTERVAL);
    }
}

/// Waits briefly for a process that closed stdout to exit naturally, then
/// escalates to [`terminate_process`] if it remains alive.
fn wait_or_terminate(child: &mut Child, pgid: u32, wait_budget: Duration) -> Option<ExitStatus> {
    if let Some(status) = poll_until_exit(child, Instant::now() + wait_budget) {
        return Some(status);
    }
    Some(terminate_process(child, pgid, DROP_GRACE_PERIOD))
}

/// Terminates the process group with `SIGTERM`, escalates to `SIGKILL` after
/// `grace_period`, and reaps the child.
fn terminate_process(child: &mut Child, pgid: u32, grace_period: Duration) -> ExitStatus {
    #[cfg(not(unix))]
    let _ = pgid;
    if let Ok(Some(status)) = child.try_wait() {
        return status;
    }
    #[cfg(unix)]
    {
        signal_process_group(pgid, "TERM");
    }
    if let Some(status) = poll_until_exit(child, Instant::now() + grace_period) {
        return status;
    }
    #[cfg(unix)]
    {
        signal_process_group(pgid, "KILL");
    }
    let _ = child.kill();
    child.wait().expect("reap terminated subprocess")
}
