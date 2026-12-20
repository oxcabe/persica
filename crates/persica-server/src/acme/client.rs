//! Pure-Rust outbound HTTP/2 (`h2`) over TLS 1.3 ACME client (RFC 8555 and
//! RFC 9773).
//!
//! Built directly on `hyper` (`client` + `http2`, zero `http1` parser) and
//! `rustls` + `persica-tls` (`webpki-roots` or explicit `ca_bundle`).
//!
//! # Security invariant
//!
//! Every request targets the exact [`HttpsOrigin`] parsed from
//! `tls.directory_url`, preventing directory-response and `Location` SSRF.
//! HTTP redirects (`3xx`) are refused, response bodies are capped at 64 KiB,
//! and every connection and request is bounded at 10 seconds.

use core::time::Duration;
use std::path::Path;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use carozo::Timestamp;
use carozo_crypto::Es256SigningKey;
use http::header::{ACCEPT, CONTENT_TYPE, HOST, LOCATION, RETRY_AFTER, USER_AGENT};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::http2_transport::{
    AbortOnDrop, BodyCollectError, RootStorePolicy, TransportConfigError, build_h2_tls_connector,
    collect_bounded_body, verify_alpn_h2,
};

use super::AcmeError;
use super::protocol::{AriRenewalWindow, HttpsOrigin, sign_acme_jws};

/// Maximum permitted ACME HTTP response body size (64 KiB).
const MAX_ACME_RESPONSE_BYTES: usize = 65_536;

/// Per-request deadline for outbound ACME HTTPS exchanges (10 seconds).
const ACME_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Content-Type required by RFC 8555 section 6.2 for JWS request bodies.
const JOSE_JSON_CONTENT_TYPE: &str = "application/jose+json";

/// User-Agent sent on outbound ACME requests per RFC 8555 section 6.1.
const ACME_USER_AGENT: &str = concat!("persica/", env!("CARGO_PKG_VERSION"));

/// Parsed RFC 8555 directory resource URLs (all origin-pinned).
#[derive(Clone, Debug)]
pub struct AcmeDirectory {
    /// Endpoint that issues fresh `Replay-Nonce` headers.
    pub new_nonce: String,
    /// Account registration endpoint.
    pub new_account: String,
    /// Order creation endpoint.
    pub new_order: String,
    /// Optional RFC 9773 ACME Renewal Information base URL.
    pub renewal_info: Option<String>,
}

/// Parsed ACME order resource (RFC 8555 section 7.1.3).
#[derive(Clone, Debug, Deserialize)]
pub struct AcmeOrder {
    /// Order status (`pending`, `ready`, `processing`, `valid`, `invalid`).
    pub status: String,
    /// Authorization resource URLs.
    #[serde(default)]
    pub authorizations: Vec<String>,
    /// Finalization URL expecting a DER CSR.
    pub finalize: String,
    /// Issued certificate chain download URL (present when `status == "valid"`).
    pub certificate: Option<String>,
}

/// Parsed ACME authorization resource (RFC 8555 section 7.1.4).
#[derive(Clone, Debug, Deserialize)]
pub struct AcmeAuthorization {
    /// Authorization status (`pending`, `valid`, `invalid`, ...).
    pub status: String,
    /// Offered validation challenges.
    #[serde(default)]
    pub challenges: Vec<AcmeChallengeObj>,
}

/// One challenge entry inside an ACME authorization.
#[derive(Clone, Debug, Deserialize)]
pub struct AcmeChallengeObj {
    /// Challenge type (`"tls-alpn-01"`, `"http-01"`, `"dns-01"`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Challenge trigger resource URL.
    pub url: String,
    /// Challenge status.
    pub status: String,
    /// Random token for key authorization.
    pub token: String,
}

#[derive(Deserialize)]
struct RawDirectory {
    #[serde(rename = "newNonce")]
    new_nonce: String,
    #[serde(rename = "newAccount")]
    new_account: String,
    #[serde(rename = "newOrder")]
    new_order: String,
    #[serde(rename = "renewalInfo")]
    renewal_info: Option<String>,
}

#[derive(Deserialize)]
struct RawRenewalInfo {
    #[serde(rename = "suggestedWindow")]
    suggested_window: RawSuggestedWindow,
}

#[derive(Deserialize)]
struct RawSuggestedWindow {
    start: String,
    end: String,
}

/// Result of one bounded ACME HTTP/2 response.
struct RawResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// Pure-Rust HTTP/2 over TLS 1.3 ACME protocol client.
#[derive(Clone)]
pub struct AcmeClient {
    origin: HttpsOrigin,
    directory_url: String,
    connector: TlsConnector,
    nonce_cache: Arc<Mutex<Option<String>>>,
}

impl AcmeClient {
    /// Builds an outbound ACME client pinned to `directory_url`'s origin.
    ///
    /// Uses `ca_bundle` when supplied (for private CAs such as `step-ca`,
    /// Vault, Pebble, and offline tests); otherwise loads built-in pure-Rust
    /// `webpki-roots`.
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError::InvalidConfig`] when `directory_url` is invalid or
    /// `ca_bundle` cannot be parsed.
    pub fn new(directory_url: &str, ca_bundle: Option<&Path>) -> Result<Self, AcmeError> {
        let (origin, _) = HttpsOrigin::parse_url(directory_url)?;
        let connector = build_h2_tls_connector(RootStorePolicy::BundleOrWebPki(ca_bundle))
            .map_err(|error| match error {
                TransportConfigError::CaBundle(err) => {
                    AcmeError::InvalidConfig(err.display_with_label("tls.ca_bundle"))
                }
                TransportConfigError::Tls(err) => {
                    AcmeError::Crypto(format!("ACME TLS client config failed: {err}"))
                }
            })?;

        Ok(Self {
            origin,
            directory_url: directory_url.to_owned(),
            connector,
            nonce_cache: Arc::new(Mutex::new(None)),
        })
    }

    /// Fetches and origin-pins the ACME directory document.
    pub async fn fetch_directory(&self) -> Result<AcmeDirectory, AcmeError> {
        let resp = self
            .send_raw(Method::GET, &self.directory_url, None, "application/json")
            .await?;
        if resp.status != StatusCode::OK {
            return Err(AcmeError::Protocol(format!(
                "directory returned HTTP {}",
                resp.status.as_u16()
            )));
        }
        let raw: RawDirectory = serde_json::from_slice(&resp.body)
            .map_err(|e| AcmeError::Protocol(format!("malformed directory JSON: {e}")))?;
        // Pin every directory URL to the configured origin before storing.
        let _ = self.origin.verify_same_origin(&raw.new_nonce)?;
        let _ = self.origin.verify_same_origin(&raw.new_account)?;
        let _ = self.origin.verify_same_origin(&raw.new_order)?;
        if let Some(ari) = raw.renewal_info.as_deref() {
            let _ = self.origin.verify_same_origin(ari)?;
        }
        Ok(AcmeDirectory {
            new_nonce: raw.new_nonce,
            new_account: raw.new_account,
            new_order: raw.new_order,
            renewal_info: raw.renewal_info,
        })
    }

    /// Registers or resolves an ACME account (`newAccount`) and returns its
    /// origin-pinned account URL (`kid`).
    pub async fn register_account(
        &self,
        dir: &AcmeDirectory,
        account_key: &Es256SigningKey,
        contact_email: Option<&str>,
    ) -> Result<String, AcmeError> {
        let mut payload = json!({
            "termsOfServiceAgreed": true,
        });
        if let Some(email) = contact_email {
            payload["contact"] = json!([format!("mailto:{email}")]);
        }
        let resp = self
            .post_jws(dir, &dir.new_account, account_key, None, Some(&payload))
            .await?;
        if resp.status != StatusCode::OK && resp.status != StatusCode::CREATED {
            return Err(AcmeError::Protocol(format!(
                "newAccount failed with HTTP {}",
                resp.status.as_u16()
            )));
        }
        let location = extract_location(&resp.headers)?;
        let _ = self.origin.verify_same_origin(&location)?;
        Ok(location)
    }

    /// Creates a new certificate order for one identifier (`dns` or `ip`) and
    /// returns `(order_url, AcmeOrder)`.
    pub async fn create_order(
        &self,
        dir: &AcmeDirectory,
        account_key: &Es256SigningKey,
        account_url: &str,
        id_type: &str,
        id_value: &str,
    ) -> Result<(String, AcmeOrder), AcmeError> {
        let payload = json!({
            "identifiers": [{
                "type": id_type,
                "value": id_value,
            }]
        });
        let resp = self
            .post_jws(
                dir,
                &dir.new_order,
                account_key,
                Some(account_url),
                Some(&payload),
            )
            .await?;
        if resp.status != StatusCode::CREATED && resp.status != StatusCode::OK {
            return Err(AcmeError::Protocol(format!(
                "newOrder failed with HTTP {}",
                resp.status.as_u16()
            )));
        }
        let order_url = extract_location(&resp.headers)?;
        let _ = self.origin.verify_same_origin(&order_url)?;
        let order: AcmeOrder = serde_json::from_slice(&resp.body)
            .map_err(|e| AcmeError::Protocol(format!("malformed order JSON: {e}")))?;
        self.pin_order_urls(&order)?;
        Ok((order_url, order))
    }

    /// Fetches one authorization resource via POST-as-GET.
    pub async fn fetch_authorization(
        &self,
        dir: &AcmeDirectory,
        account_key: &Es256SigningKey,
        account_url: &str,
        authz_url: &str,
    ) -> Result<AcmeAuthorization, AcmeError> {
        let resp = self
            .post_jws(dir, authz_url, account_key, Some(account_url), None)
            .await?;
        if resp.status != StatusCode::OK {
            return Err(AcmeError::Protocol(format!(
                "authorization fetch failed with HTTP {}",
                resp.status.as_u16()
            )));
        }
        let authz: AcmeAuthorization = serde_json::from_slice(&resp.body)
            .map_err(|e| AcmeError::Protocol(format!("malformed authorization JSON: {e}")))?;
        for ch in &authz.challenges {
            let _ = self.origin.verify_same_origin(&ch.url)?;
        }
        Ok(authz)
    }

    /// Signals to the ACME server that the `TLS-ALPN-01` challenge is armed.
    pub async fn trigger_challenge(
        &self,
        dir: &AcmeDirectory,
        account_key: &Es256SigningKey,
        account_url: &str,
        challenge_url: &str,
    ) -> Result<(), AcmeError> {
        let payload = json!({});
        let resp = self
            .post_jws(
                dir,
                challenge_url,
                account_key,
                Some(account_url),
                Some(&payload),
            )
            .await?;
        if resp.status != StatusCode::OK && resp.status != StatusCode::ACCEPTED {
            return Err(AcmeError::Protocol(format!(
                "challenge trigger failed with HTTP {}",
                resp.status.as_u16()
            )));
        }
        Ok(())
    }

    /// Fetches the current status of an order via POST-as-GET, returning the
    /// order and an optional server `Retry-After` delay.
    pub async fn poll_order(
        &self,
        dir: &AcmeDirectory,
        account_key: &Es256SigningKey,
        account_url: &str,
        order_url: &str,
    ) -> Result<(AcmeOrder, Option<Duration>), AcmeError> {
        let resp = self
            .post_jws(dir, order_url, account_key, Some(account_url), None)
            .await?;
        if resp.status != StatusCode::OK {
            return Err(AcmeError::Protocol(format!(
                "order poll failed with HTTP {}",
                resp.status.as_u16()
            )));
        }
        let retry_after = parse_retry_after(&resp.headers);
        let order: AcmeOrder = serde_json::from_slice(&resp.body)
            .map_err(|e| AcmeError::Protocol(format!("malformed order JSON: {e}")))?;
        self.pin_order_urls(&order)?;
        Ok((order, retry_after))
    }

    /// Submits a base64url-encoded DER PKCS#10 CSR to `finalize_url`.
    pub async fn finalize_order(
        &self,
        dir: &AcmeDirectory,
        account_key: &Es256SigningKey,
        account_url: &str,
        finalize_url: &str,
        csr_der: &[u8],
    ) -> Result<AcmeOrder, AcmeError> {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let payload = json!({
            "csr": URL_SAFE_NO_PAD.encode(csr_der),
        });
        let resp = self
            .post_jws(
                dir,
                finalize_url,
                account_key,
                Some(account_url),
                Some(&payload),
            )
            .await?;
        if resp.status != StatusCode::OK {
            return Err(AcmeError::Protocol(format!(
                "order finalize failed with HTTP {}",
                resp.status.as_u16()
            )));
        }
        let order: AcmeOrder = serde_json::from_slice(&resp.body)
            .map_err(|e| AcmeError::Protocol(format!("malformed finalized order JSON: {e}")))?;
        self.pin_order_urls(&order)?;
        Ok(order)
    }

    /// Downloads the issued PEM certificate chain via POST-as-GET.
    pub async fn download_certificate(
        &self,
        dir: &AcmeDirectory,
        account_key: &Es256SigningKey,
        account_url: &str,
        cert_url: &str,
    ) -> Result<String, AcmeError> {
        let resp = self
            .post_jws(dir, cert_url, account_key, Some(account_url), None)
            .await?;
        if resp.status != StatusCode::OK {
            return Err(AcmeError::Protocol(format!(
                "certificate download failed with HTTP {}",
                resp.status.as_u16()
            )));
        }
        String::from_utf8(resp.body).map_err(|_| {
            AcmeError::Protocol("downloaded certificate chain is not UTF-8".to_owned())
        })
    }

    /// Queries RFC 9773 ARI `renewalInfo/<CertID>`, returning `Ok(None)` when
    /// the CA does not advertise `renewalInfo` or responds with `404`.
    pub async fn fetch_renewal_info(
        &self,
        dir: &AcmeDirectory,
        cert_id: &str,
    ) -> Result<Option<AriRenewalWindow>, AcmeError> {
        let Some(base) = dir.renewal_info.as_deref() else {
            return Ok(None);
        };
        let url = format!("{}/{}", base.trim_end_matches('/'), cert_id);
        let resp = self
            .send_raw(Method::GET, &url, None, "application/json")
            .await?;
        if resp.status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if resp.status != StatusCode::OK {
            return Ok(None);
        }
        let parsed: RawRenewalInfo = match serde_json::from_slice(&resp.body) {
            Ok(info) => info,
            Err(_) => return Ok(None),
        };
        let start = parse_rfc3339_to_timestamp(&parsed.suggested_window.start);
        let end = parse_rfc3339_to_timestamp(&parsed.suggested_window.end);
        match (start, end) {
            (Some(start), Some(end)) if start.as_millis() <= end.as_millis() => {
                Ok(Some(AriRenewalWindow { start, end }))
            }
            _ => Ok(None),
        }
    }

    fn pin_order_urls(&self, order: &AcmeOrder) -> Result<(), AcmeError> {
        let _ = self.origin.verify_same_origin(&order.finalize)?;
        for authz in &order.authorizations {
            let _ = self.origin.verify_same_origin(authz)?;
        }
        if let Some(cert_url) = order.certificate.as_deref() {
            let _ = self.origin.verify_same_origin(cert_url)?;
        }
        Ok(())
    }

    async fn fetch_fresh_nonce(&self, dir: &AcmeDirectory) -> Result<String, AcmeError> {
        let resp = self
            .send_raw(Method::HEAD, &dir.new_nonce, None, "*/*")
            .await?;
        if !resp.status.is_success() {
            return Err(AcmeError::Protocol(format!(
                "newNonce returned HTTP {}",
                resp.status.as_u16()
            )));
        }
        extract_nonce(&resp.headers).ok_or_else(|| {
            AcmeError::Protocol("newNonce response omitted Replay-Nonce header".to_owned())
        })
    }

    fn take_cached_nonce(&self) -> Option<String> {
        let mut guard = self
            .nonce_cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.take()
    }

    fn store_nonce(&self, headers: &HeaderMap) {
        if let Some(nonce) = extract_nonce(headers) {
            let mut guard = self
                .nonce_cache
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(nonce);
        }
    }

    async fn post_jws(
        &self,
        dir: &AcmeDirectory,
        url: &str,
        account_key: &Es256SigningKey,
        account_kid: Option<&str>,
        payload: Option<&Value>,
    ) -> Result<RawResponse, AcmeError> {
        let _ = self.origin.verify_same_origin(url)?;
        // RFC 8555 section 6.5: retry once on `badNonce` using the fresh
        // Replay-Nonce carried on the error response.
        for attempt in 0..2_u8 {
            let nonce = match self.take_cached_nonce() {
                Some(n) => n,
                None => self.fetch_fresh_nonce(dir).await?,
            };
            let jws_body = sign_acme_jws(account_key, account_kid, &nonce, url, payload)?;
            let resp = self
                .send_raw(
                    Method::POST,
                    url,
                    Some(jws_body),
                    "application/pem-certificate-chain, application/json",
                )
                .await?;
            if resp.status == StatusCode::BAD_REQUEST
                && attempt == 0
                && is_bad_nonce_problem(&resp.body)
            {
                continue;
            }
            return Ok(resp);
        }
        Err(AcmeError::Protocol(
            "ACME server repeatedly rejected Replay-Nonce".to_owned(),
        ))
    }

    async fn send_raw(
        &self,
        method: Method,
        url: &str,
        body: Option<Vec<u8>>,
        accept: &str,
    ) -> Result<RawResponse, AcmeError> {
        let path = self.origin.verify_same_origin(url)?;
        let deadline = tokio::time::Instant::now() + ACME_REQUEST_TIMEOUT;

        let tcp = tokio::time::timeout_at(
            deadline,
            TcpStream::connect((self.origin.host(), self.origin.port())),
        )
        .await
        .map_err(|_| AcmeError::Protocol("TCP connect to ACME directory timed out".to_owned()))?
        .map_err(|e| AcmeError::Protocol(format!("TCP connect to ACME directory failed: {e}")))?;

        let server_name = ServerName::try_from(self.origin.host().to_owned())
            .map_err(|_| AcmeError::InvalidConfig("invalid ACME TLS server name".to_owned()))?;
        let tls_stream =
            tokio::time::timeout_at(deadline, self.connector.connect(server_name, tcp))
                .await
                .map_err(|_| {
                    AcmeError::Protocol("TLS handshake with ACME directory timed out".to_owned())
                })?
                .map_err(|e| {
                    AcmeError::Protocol(format!("TLS handshake with ACME directory failed: {e}"))
                })?;
        if !verify_alpn_h2(&tls_stream) {
            return Err(AcmeError::Protocol(
                "ACME directory did not negotiate h2 ALPN".to_owned(),
            ));
        }

        let (mut sender, conn) = tokio::time::timeout_at(
            deadline,
            http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream)),
        )
        .await
        .map_err(|_| {
            AcmeError::Protocol("HTTP/2 handshake with ACME directory timed out".to_owned())
        })?
        .map_err(|e| {
            AcmeError::Protocol(format!("HTTP/2 handshake with ACME directory failed: {e}"))
        })?;

        let _conn_guard = AbortOnDrop::spawn(async move {
            let _ = conn.await;
        });

        let mut req_builder = Request::builder()
            .method(method)
            .uri(format!(
                "https://{}{}",
                self.origin.authority_header(),
                path
            ))
            .header(HOST, self.origin.authority_header())
            .header(USER_AGENT, ACME_USER_AGENT)
            .header(ACCEPT, accept);
        let req_body = match body {
            Some(bytes) => {
                req_builder = req_builder.header(CONTENT_TYPE, JOSE_JSON_CONTENT_TYPE);
                Full::new(Bytes::from(bytes))
            }
            None => Full::new(Bytes::new()),
        };
        let request = req_builder
            .body(req_body)
            .map_err(|e| AcmeError::Protocol(format!("failed to build ACME request: {e}")))?;

        let response = tokio::time::timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| AcmeError::Protocol("ACME HTTP/2 request timed out".to_owned()))?
            .map_err(|e| AcmeError::Protocol(format!("ACME HTTP/2 request failed: {e}")))?;

        let status = response.status();
        let headers = response.headers().clone();
        self.store_nonce(&headers);

        if status.is_redirection() {
            return Err(AcmeError::Protocol(format!(
                "ACME server returned forbidden redirect HTTP {}",
                status.as_u16()
            )));
        }

        let collected = collect_bounded_body(
            response.into_body(),
            MAX_ACME_RESPONSE_BYTES,
            Some(deadline),
        )
        .await
        .map_err(|error| match error {
            BodyCollectError::TimedOut => {
                AcmeError::Protocol("ACME response body read timed out".to_owned())
            }
            BodyCollectError::TooLarge => {
                AcmeError::Protocol("ACME response body exceeded 64 KiB limit".to_owned())
            }
            BodyCollectError::Stream(e) => {
                AcmeError::Protocol(format!("ACME response body read failed: {e}"))
            }
        })?;
        Ok(RawResponse {
            status,
            headers,
            body: collected.data,
        })
    }
}

fn extract_nonce(headers: &HeaderMap) -> Option<String> {
    let val = headers.get("replay-nonce")?.to_str().ok()?.trim();
    if val.is_empty() || val.len() > 512 {
        return None;
    }
    Some(val.to_owned())
}

fn extract_location(headers: &HeaderMap) -> Result<String, AcmeError> {
    let val = headers
        .get(LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| AcmeError::Protocol("ACME response omitted Location header".to_owned()))?;
    Ok(val.to_owned())
}

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    let raw = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs.clamp(1, 300)))
}

fn is_bad_nonce_problem(body: &[u8]) -> bool {
    let Ok(val) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    val.get("type").and_then(Value::as_str) == Some("urn:ietf:params:acme:error:badNonce")
}

/// Parses a fixed-width unsigned ASCII digit field into `i64`.
fn parse_fixed_digits(text: &str, expected_len: usize) -> Option<i64> {
    if text.len() != expected_len || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<i64>().ok()
}

/// Returns the number of calendar days in `(year, month)` under the proleptic
/// Gregorian calendar.
const fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Parses a UTC RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`, ignoring optional
/// ASCII-digit fractional seconds) into [`Timestamp`] with strict calendar
/// bounds and overflow-checked arithmetic.
fn parse_rfc3339_to_timestamp(input: &str) -> Option<Timestamp> {
    let trimmed = input.trim();
    let body = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))?;
    let (date, time_full) = body.split_once('T').or_else(|| body.split_once('t'))?;
    let (time, frac) = match time_full.split_once('.') {
        Some((t, f)) => (t, Some(f)),
        None => (time_full, None),
    };
    if let Some(f) = frac
        && (f.is_empty() || f.len() > 9 || !f.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let mut d = date.split('-');
    let year = parse_fixed_digits(d.next()?, 4)?;
    let month = parse_fixed_digits(d.next()?, 2)?;
    let day = parse_fixed_digits(d.next()?, 2)?;
    if d.next().is_some()
        || !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
    {
        return None;
    }
    let mut t = time.split(':');
    let hour = parse_fixed_digits(t.next()?, 2)?;
    let min = parse_fixed_digits(t.next()?, 2)?;
    let sec = parse_fixed_digits(t.next()?, 2)?;
    if t.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let y = year.checked_sub(i64::from(month <= 2))?;
    let era = y.div_euclid(400);
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let adj_month = month.checked_add(if month > 2 { -3 } else { 9 })?;
    let doy = adj_month
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    let days = era
        .checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)?;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(min.checked_mul(60)?)?
        .checked_add(sec)?;
    Some(Timestamp::from_millis(secs.checked_mul(1_000)?))
}

#[cfg(test)]
mod tests {
    use super::parse_rfc3339_to_timestamp;

    #[test]
    fn rfc3339_parser_rejects_overflow_negative_and_invalid_calendar_dates() {
        assert_eq!(
            parse_rfc3339_to_timestamp("1970-01-01T00:00:00Z").map(|t| t.as_millis()),
            Some(0)
        );
        assert!(parse_rfc3339_to_timestamp("2026-12-05T12:00:00.123456Z").is_some());
        assert!(parse_rfc3339_to_timestamp("9223372036854775807-01-01T00:00:00Z").is_none());
        assert!(parse_rfc3339_to_timestamp("-9223372036854775808-01-01T00:00:00Z").is_none());
        assert!(parse_rfc3339_to_timestamp("2026-01-01T-1:00:00Z").is_none());
        assert!(parse_rfc3339_to_timestamp("2026-01-01T00:-5:00Z").is_none());
        assert!(parse_rfc3339_to_timestamp("2026-02-29T00:00:00Z").is_none());
        assert!(parse_rfc3339_to_timestamp("2024-02-29T00:00:00Z").is_some());
        assert!(parse_rfc3339_to_timestamp("2026-04-31T00:00:00Z").is_none());
        assert!(parse_rfc3339_to_timestamp("2026-01-01T00:00:00.abcZ").is_none());
    }
}
