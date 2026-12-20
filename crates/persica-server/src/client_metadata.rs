//! SSRF-hardened implementations of [`carozo::ClientMetadataResolver`].
//!
//! Provides [`DisabledClientMetadataResolver`] (the default fail-closed adapter
//! that performs zero network IO) and [`HttpClientMetadataResolver`], which
//! resolves Client ID Metadata Documents over [`OutboundHttpClient`] (TLS 1.3,
//! `h2` default with opt-in HTTP/1.1 fallback, DNS-resolve-then-pin SSRF
//! defense, zero `3xx` redirects, 32 KiB maximum body size, and 5-second total
//! deadline).
//!
//! # Security Invariant
//!
//! Every host allowlist and denylist rule executes before any network socket
//! opens. Positive cache entries clamp `Cache-Control: max-age` to `60s..=3600s`
//! (default `300s`), negative cache entries retain `NotFound` and `Rejected`
//! outcomes for `30s` to prevent fetch storms against hostile URLs, per-host
//! circuit breakers open for `30s` after 5 consecutive transport, HTTP error,
//! or metadata validation failures, and singleflight coalescing spawns one
//! detached bounded task per URL so caller cancellation never breaks coalesced
//! followers.

use core::time::Duration;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, PoisonError};

use carozo::{
    CimdPolicy, CimdRejectionReason, Client, ClientMetadataResolution, ClientMetadataResolver,
    ClientMetadataUrl, Lifetime, PortFuture, Timestamp, Unavailable, parse_metadata_document,
};
use http::StatusCode;

use crate::outbound_http::{CachePolicy, OutboundHttpClient, OutboundHttpError};
use crate::singleflight::{SingleflightMap, SingleflightOutcome, SingleflightRole, await_outcome};

/// Capability name reported when outbound client metadata resolution suffers a
/// transient transport or circuit-breaker outage.
const CAPABILITY: &str = "client_metadata";

/// Maximum number of validated CIMD clients held in the positive cache.
pub const MAX_CACHED_CIMD_CLIENTS: usize = 256;

/// Maximum number of negative CIMD outcomes cached concurrently.
pub const MAX_NEGATIVE_CIMD_ENTRIES: usize = 512;

/// Maximum number of distinct CIMD URLs permitted in flight concurrently.
pub const MAX_INFLIGHT_CIMD: usize = 128;

/// Minimum positive cache TTL enforced on fetched CIMD documents (60 seconds).
pub const MIN_CIMD_CACHE_TTL: Duration = Duration::from_secs(60);

/// Maximum positive cache TTL enforced on fetched CIMD documents (1 hour).
pub const MAX_CIMD_CACHE_TTL: Duration = Duration::from_secs(3_600);

/// Default positive cache TTL applied when a CIMD response omits
/// `Cache-Control: max-age` (5 minutes).
pub const DEFAULT_CIMD_CACHE_TTL: Duration = Duration::from_secs(300);

/// Cache TTL for negative `NotFound` and `Rejected` outcomes (30 seconds).
pub const NEGATIVE_CIMD_CACHE_TTL: Duration = Duration::from_secs(30);

/// Consecutive transport, HTTP `4xx`/`5xx`, or metadata validation failures
/// required to open a per-host circuit breaker.
pub const CIRCUIT_BREAKER_THRESHOLD: u32 = 5;

/// Duration for which an open per-host circuit breaker fast-fails requests
/// (30 seconds).
pub const CIRCUIT_BREAKER_OPEN_DURATION: Duration = Duration::from_secs(30);

/// Host origin trust mode enforced by [`HttpClientMetadataResolver`].
///
/// # Security Invariant
///
/// [`CimdTrustMode::Allowlist`] permits only explicitly listed hostnames
/// (compared case-insensitively on the unbracketed host).
/// [`CimdTrustMode::Public`] permits any host not listed in `denied_hosts`
/// subject to the outbound DNS-resolve-then-pin global-routability guard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CimdTrustMode {
    /// Permit fetches only from hostnames in this normalized lowercase set.
    Allowlist(BTreeSet<String>),
    /// Permit fetches from any globally routable host not listed in
    /// `denied_hosts`.
    Public,
}

/// Canonicalizes a CIMD hostname or IP literal for allowlist, denylist, and
/// circuit-breaker keying.
///
/// IP literals are normalized through [`core::net::IpAddr`] (producing RFC 5952
/// canonical IPv6 strings), and DNS hostnames are folded to ASCII lowercase
/// with any trailing root-zone dots stripped.
fn canonical_cimd_host(raw: &str) -> String {
    let trimmed = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw);
    if let Ok(ip) = trimmed.parse::<core::net::IpAddr>() {
        return ip.to_string();
    }
    trimmed.trim_end_matches('.').to_ascii_lowercase()
}

impl CimdTrustMode {
    /// Creates an allowlist mode with all hostnames canonicalized.
    #[must_use]
    pub fn allowlist(hosts: impl IntoIterator<Item = String>) -> CimdTrustMode {
        CimdTrustMode::Allowlist(
            hosts
                .into_iter()
                .map(|host| canonical_cimd_host(&host))
                .collect(),
        )
    }
}

/// Fail-closed [`ClientMetadataResolver`] used when `[cimd].enabled` is false.
///
/// # Security Invariant
///
/// Performs zero network IO, allocates zero caches, and lazily returns
/// [`ClientMetadataResolution::Rejected`] with
/// [`CimdRejectionReason::Disabled`] on every polled call.
#[derive(Clone, Copy, Debug, Default)]
pub struct DisabledClientMetadataResolver;

impl DisabledClientMetadataResolver {
    /// Creates a disabled metadata resolver.
    #[must_use]
    pub const fn new() -> DisabledClientMetadataResolver {
        DisabledClientMetadataResolver
    }
}

impl ClientMetadataResolver for DisabledClientMetadataResolver {
    fn resolve(
        &self,
        _url: ClientMetadataUrl,
        _now: Timestamp,
    ) -> PortFuture<'_, ClientMetadataResolution> {
        Box::pin(async move {
            Ok(ClientMetadataResolution::Rejected(
                CimdRejectionReason::Disabled,
            ))
        })
    }
}

/// One positively cached dynamic CIMD client and its freshness timestamps.
struct PositiveCacheEntry {
    client: Client,
    cached_at: Timestamp,
    expires_at: Timestamp,
}

/// Closed negative resolution outcome stored in the bounded negative cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NegativeOutcome {
    NotFound,
    Rejected(CimdRejectionReason),
}

impl NegativeOutcome {
    const fn into_resolution(self) -> ClientMetadataResolution {
        match self {
            NegativeOutcome::NotFound => ClientMetadataResolution::NotFound,
            NegativeOutcome::Rejected(reason) => ClientMetadataResolution::Rejected(reason),
        }
    }
}

/// One negatively cached CIMD resolution outcome and its expiry instant.
struct NegativeCacheEntry {
    outcome: NegativeOutcome,
    cached_at: Timestamp,
    expires_at: Timestamp,
}

/// Per-host failure counter and circuit-breaker open deadline.
#[derive(Clone, Copy, Debug)]
struct HostBreaker {
    consecutive_failures: u32,
    open_until: Option<Timestamp>,
    last_updated: Timestamp,
}

impl Default for HostBreaker {
    fn default() -> HostBreaker {
        HostBreaker {
            consecutive_failures: 0,
            open_until: None,
            last_updated: Timestamp::from_millis(0),
        }
    }
}

/// Adds a bounded [`Duration`] to `now`, saturating cleanly if the timestamp
/// leaves the representable range.
fn add_duration(now: Timestamp, duration: Duration) -> Timestamp {
    let millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    now.checked_add(Lifetime::from_millis(millis))
        .unwrap_or(now)
}

/// Shared state moved into detached singleflight fetch tasks so dropping a
/// leader HTTP request never cancels a bounded outbound metadata fetch.
struct Inner {
    client: OutboundHttpClient,
    mode: CimdTrustMode,
    denied_hosts: BTreeSet<String>,
    policy: CimdPolicy,
    positive_cache: Mutex<HashMap<ClientMetadataUrl, PositiveCacheEntry>>,
    negative_cache: Mutex<HashMap<ClientMetadataUrl, NegativeCacheEntry>>,
    breakers: Mutex<HashMap<String, HostBreaker>>,
    inflight: SingleflightMap<ClientMetadataUrl, ClientMetadataResolution>,
}

impl Inner {
    /// Reports whether `unbracketed_host` passes denylist and trust-mode checks.
    fn host_allowed(&self, unbracketed_host: &str) -> bool {
        let normalized = canonical_cimd_host(unbracketed_host);
        if self.denied_hosts.contains(&normalized) {
            return false;
        }
        match &self.mode {
            CimdTrustMode::Allowlist(allowed) => allowed.contains(&normalized),
            CimdTrustMode::Public => true,
        }
    }

    /// Reads a live positive cache entry at `now`, if present.
    fn lookup_positive(&self, url: &ClientMetadataUrl, now: Timestamp) -> Option<Client> {
        let cache = self
            .positive_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = cache.get(url)?;
        (now.as_millis() < entry.expires_at.as_millis()).then(|| entry.client.clone())
    }

    /// Reads a live negative cache entry at `now`, if present.
    fn lookup_negative(&self, url: &ClientMetadataUrl, now: Timestamp) -> Option<NegativeOutcome> {
        let cache = self
            .negative_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = cache.get(url)?;
        (now.as_millis() < entry.expires_at.as_millis()).then_some(entry.outcome)
    }

    /// Stores a validated client in the bounded positive cache and clears any
    /// stale negative entry for `url`.
    fn store_positive(
        &self,
        url: ClientMetadataUrl,
        client: Client,
        ttl: Duration,
        now: Timestamp,
    ) {
        {
            let mut neg = self
                .negative_cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            neg.remove(&url);
        }
        let mut cache = self
            .positive_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !cache.contains_key(&url) && cache.len() >= MAX_CACHED_CIMD_CLIENTS {
            cache.retain(|_, entry| now.as_millis() < entry.expires_at.as_millis());
            if cache.len() >= MAX_CACHED_CIMD_CLIENTS
                && let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.cached_at.as_millis())
                    .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(
            url,
            PositiveCacheEntry {
                client,
                cached_at: now,
                expires_at: add_duration(now, ttl),
            },
        );
    }

    /// Stores a negative resolution outcome in the bounded negative cache.
    fn store_negative(&self, url: ClientMetadataUrl, outcome: NegativeOutcome, now: Timestamp) {
        let mut cache = self
            .negative_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !cache.contains_key(&url) && cache.len() >= MAX_NEGATIVE_CIMD_ENTRIES {
            cache.retain(|_, entry| now.as_millis() < entry.expires_at.as_millis());
            if cache.len() >= MAX_NEGATIVE_CIMD_ENTRIES
                && let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.cached_at.as_millis())
                    .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(
            url,
            NegativeCacheEntry {
                outcome,
                cached_at: now,
                expires_at: add_duration(now, NEGATIVE_CIMD_CACHE_TTL),
            },
        );
    }

    /// Reports whether the per-host circuit breaker is open at `now`.
    fn is_circuit_open(&self, host: &str, now: Timestamp) -> bool {
        let breakers = self.breakers.lock().unwrap_or_else(PoisonError::into_inner);
        breakers.get(host).is_some_and(|breaker| {
            breaker
                .open_until
                .is_some_and(|until| now.as_millis() < until.as_millis())
        })
    }

    /// Clears consecutive failure state after a host returns a validated
    /// metadata document.
    fn record_host_success(&self, host: &str) {
        let mut breakers = self.breakers.lock().unwrap_or_else(PoisonError::into_inner);
        breakers.remove(host);
    }

    /// Records one consecutive transport, HTTP error, or metadata validation
    /// failure for `host` and opens the circuit breaker once failures reach
    /// [`CIRCUIT_BREAKER_THRESHOLD`].
    fn record_host_failure(&self, host: &str, now: Timestamp) {
        let mut breakers = self.breakers.lock().unwrap_or_else(PoisonError::into_inner);
        if !breakers.contains_key(host) && breakers.len() >= MAX_NEGATIVE_CIMD_ENTRIES {
            breakers.retain(|_, b| {
                b.open_until
                    .is_some_and(|until| now.as_millis() < until.as_millis())
            });
            if breakers.len() >= MAX_NEGATIVE_CIMD_ENTRIES
                && let Some(oldest) = breakers
                    .iter()
                    .min_by_key(|(_, b)| b.last_updated.as_millis())
                    .map(|(k, _)| k.clone())
            {
                breakers.remove(&oldest);
            }
        }
        let entry = breakers.entry(host.to_owned()).or_insert(HostBreaker {
            consecutive_failures: 0,
            open_until: None,
            last_updated: now,
        });
        // If a previous open window already elapsed, start a fresh count.
        if entry
            .open_until
            .is_some_and(|until| now.as_millis() >= until.as_millis())
        {
            entry.consecutive_failures = 0;
            entry.open_until = None;
        }
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_updated = now;
        if entry.consecutive_failures >= CIRCUIT_BREAKER_THRESHOLD {
            entry.open_until = Some(add_duration(now, CIRCUIT_BREAKER_OPEN_DURATION));
        }
    }
}

/// SSRF-hardened, bounded, singleflight-coalesced [`ClientMetadataResolver`]
/// backed by [`OutboundHttpClient`].
///
/// # Security Invariant
///
/// Enforces `denied_hosts` and [`CimdTrustMode`] before any outbound socket
/// opens, delegates TLS 1.3 `h2` transport and DNS-resolve-then-pin global IP
/// filtering to [`OutboundHttpClient`], enforces [`CimdPolicy`] ceilings via
/// [`parse_metadata_document`], bounds both positive and negative caches and
/// concurrent in-flight URLs ([`MAX_INFLIGHT_CIMD`]), honors
/// `Cache-Control: no-store` and `no-cache`, trips a per-host circuit breaker
/// after repeated transport, HTTP `4xx`/`5xx`, SSRF, redirect, oversized-body,
/// or metadata validation failures, and evaluates every freshness and breaker
/// window against the caller-supplied [`Timestamp`].
#[derive(Clone)]
pub struct HttpClientMetadataResolver {
    inner: Arc<Inner>,
}

impl HttpClientMetadataResolver {
    /// Creates a new HTTP/2 Client ID Metadata Document resolver.
    ///
    /// Hostnames in `mode` and `denied_hosts` undergo full canonicalization:
    /// IP literals (including bracketed IPv6 literals) normalize to canonical
    /// RFC 5952 strings, and DNS hostnames fold to ASCII lowercase with any
    /// trailing root-zone dots stripped.
    #[must_use]
    pub fn new(
        client: OutboundHttpClient,
        mode: CimdTrustMode,
        denied_hosts: impl IntoIterator<Item = String>,
        policy: CimdPolicy,
    ) -> HttpClientMetadataResolver {
        HttpClientMetadataResolver::with_max_inflight(
            client,
            mode,
            denied_hosts,
            policy,
            MAX_INFLIGHT_CIMD,
        )
    }

    fn with_max_inflight(
        client: OutboundHttpClient,
        mode: CimdTrustMode,
        denied_hosts: impl IntoIterator<Item = String>,
        policy: CimdPolicy,
        max_inflight: usize,
    ) -> HttpClientMetadataResolver {
        let normalized_mode = match mode {
            CimdTrustMode::Allowlist(hosts) => CimdTrustMode::allowlist(hosts),
            CimdTrustMode::Public => CimdTrustMode::Public,
        };
        let normalized_denied: BTreeSet<String> = denied_hosts
            .into_iter()
            .map(|host| canonical_cimd_host(&host))
            .collect();
        HttpClientMetadataResolver {
            inner: Arc::new(Inner {
                client,
                mode: normalized_mode,
                denied_hosts: normalized_denied,
                policy,
                positive_cache: Mutex::new(HashMap::new()),
                negative_cache: Mutex::new(HashMap::new()),
                breakers: Mutex::new(HashMap::new()),
                inflight: SingleflightMap::new(max_inflight),
            }),
        }
    }

    /// Acquires singleflight leadership for `url`, subscribes as a follower,
    /// or reports saturation when [`MAX_INFLIGHT_CIMD`] distinct URLs are
    /// already in flight.
    fn acquire_singleflight(
        &self,
        url: ClientMetadataUrl,
    ) -> SingleflightRole<ClientMetadataUrl, ClientMetadataResolution> {
        self.inner.inflight.enter(url)
    }
}

impl ClientMetadataResolver for HttpClientMetadataResolver {
    fn resolve(
        &self,
        url: ClientMetadataUrl,
        now: Timestamp,
    ) -> PortFuture<'_, ClientMetadataResolution> {
        Box::pin(async move {
            let host = canonical_cimd_host(url.unbracketed_host());
            if !self.inner.host_allowed(&host) {
                return Ok(ClientMetadataResolution::Rejected(
                    CimdRejectionReason::DisallowedOrigin,
                ));
            }
            if let Some(client) = self.inner.lookup_positive(&url, now) {
                return Ok(ClientMetadataResolution::Resolved(Box::new(client)));
            }
            if let Some(negative) = self.inner.lookup_negative(&url, now) {
                return Ok(negative.into_resolution());
            }
            if self.inner.is_circuit_open(&host, now) {
                return Err(Unavailable::new(CAPABILITY));
            }

            let mut rx = match self.acquire_singleflight(url.clone()) {
                SingleflightRole::Leader(guard, rx) => {
                    // Re-check caches and circuit breaker after acquiring
                    // leadership so a completed prior flight is reused.
                    if let Some(client) = self.inner.lookup_positive(&url, now) {
                        let outcome = ClientMetadataResolution::Resolved(Box::new(client));
                        guard.finish(SingleflightOutcome::Ready(outcome.clone()));
                        return Ok(outcome);
                    }
                    if let Some(negative) = self.inner.lookup_negative(&url, now) {
                        let outcome = negative.into_resolution();
                        guard.finish(SingleflightOutcome::Ready(outcome.clone()));
                        return Ok(outcome);
                    }
                    if self.inner.is_circuit_open(&host, now) {
                        guard.finish(SingleflightOutcome::Failed);
                        return Err(Unavailable::new(CAPABILITY));
                    }

                    let inner = Arc::clone(&self.inner);
                    let fetch_url = url.clone();
                    let fetch_host = host.clone();
                    tokio::spawn(async move {
                        match inner.client.get_client_metadata(&fetch_url).await {
                            Ok(response) => {
                                match parse_metadata_document(
                                    &fetch_url,
                                    response.body.as_bytes(),
                                    &inner.policy,
                                    now,
                                ) {
                                    Ok(client) => {
                                        inner.record_host_success(&fetch_host);
                                        if let CachePolicy::Cacheable { max_age } =
                                            response.cache_policy
                                        {
                                            let ttl = max_age
                                                .unwrap_or(DEFAULT_CIMD_CACHE_TTL)
                                                .clamp(MIN_CIMD_CACHE_TTL, MAX_CIMD_CACHE_TTL);
                                            inner.store_positive(
                                                fetch_url,
                                                client.clone(),
                                                ttl,
                                                now,
                                            );
                                        }
                                        guard.finish(SingleflightOutcome::Ready(
                                            ClientMetadataResolution::Resolved(Box::new(client)),
                                        ));
                                    }
                                    Err(reason) => {
                                        inner.record_host_failure(&fetch_host, now);
                                        inner.store_negative(
                                            fetch_url,
                                            NegativeOutcome::Rejected(reason),
                                            now,
                                        );
                                        guard.finish(SingleflightOutcome::Ready(
                                            ClientMetadataResolution::Rejected(reason),
                                        ));
                                    }
                                }
                            }
                            Err(
                                OutboundHttpError::BlockedAddress
                                | OutboundHttpError::RedirectRefused(_),
                            ) => {
                                inner.record_host_failure(&fetch_host, now);
                                inner.store_negative(
                                    fetch_url,
                                    NegativeOutcome::Rejected(
                                        CimdRejectionReason::DisallowedOrigin,
                                    ),
                                    now,
                                );
                                guard.finish(SingleflightOutcome::Ready(
                                    ClientMetadataResolution::Rejected(
                                        CimdRejectionReason::DisallowedOrigin,
                                    ),
                                ));
                            }
                            Err(OutboundHttpError::InvalidUrl) => {
                                inner.store_negative(
                                    fetch_url,
                                    NegativeOutcome::Rejected(
                                        CimdRejectionReason::DisallowedOrigin,
                                    ),
                                    now,
                                );
                                guard.finish(SingleflightOutcome::Ready(
                                    ClientMetadataResolution::Rejected(
                                        CimdRejectionReason::DisallowedOrigin,
                                    ),
                                ));
                            }
                            Err(OutboundHttpError::UnexpectedStatus(
                                StatusCode::NOT_FOUND | StatusCode::GONE,
                            )) => {
                                inner.record_host_failure(&fetch_host, now);
                                inner.store_negative(fetch_url, NegativeOutcome::NotFound, now);
                                guard.finish(SingleflightOutcome::Ready(
                                    ClientMetadataResolution::NotFound,
                                ));
                            }
                            Err(OutboundHttpError::UnexpectedStatus(status))
                                if status.is_client_error()
                                    && status != StatusCode::TOO_MANY_REQUESTS =>
                            {
                                inner.record_host_failure(&fetch_host, now);
                                inner.store_negative(
                                    fetch_url,
                                    NegativeOutcome::Rejected(
                                        CimdRejectionReason::MalformedDocument,
                                    ),
                                    now,
                                );
                                guard.finish(SingleflightOutcome::Ready(
                                    ClientMetadataResolution::Rejected(
                                        CimdRejectionReason::MalformedDocument,
                                    ),
                                ));
                            }
                            Err(OutboundHttpError::BodyTooLargeOrInvalid) => {
                                inner.record_host_failure(&fetch_host, now);
                                inner.store_negative(
                                    fetch_url,
                                    NegativeOutcome::Rejected(
                                        CimdRejectionReason::MalformedDocument,
                                    ),
                                    now,
                                );
                                guard.finish(SingleflightOutcome::Ready(
                                    ClientMetadataResolution::Rejected(
                                        CimdRejectionReason::MalformedDocument,
                                    ),
                                ));
                            }
                            Err(OutboundHttpError::CapacityExhausted) => {
                                guard.finish(SingleflightOutcome::Failed);
                            }
                            Err(_) => {
                                inner.record_host_failure(&fetch_host, now);
                                guard.finish(SingleflightOutcome::Failed);
                            }
                        }
                    });
                    rx
                }
                SingleflightRole::Follower(rx) => rx,
                SingleflightRole::Saturated => return Err(Unavailable::new(CAPABILITY)),
            };

            await_outcome(&mut rx)
                .await
                .ok_or_else(|| Unavailable::new(CAPABILITY))
        })
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::path::{Path, PathBuf};

    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use bytes::Bytes;
    use carozo::{Audience, AuthorizationDetailType, ClientAuth, ClientOrigin, KeyId, Scope};
    use http::{Request, Response, StatusCode};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use hyper::server::conn::http2;
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio::net::TcpListener;
    use tokio::sync::{Mutex as AsyncMutex, oneshot};
    use tokio_rustls::TlsAcceptor;

    use super::*;

    const NOW: Timestamp = Timestamp::from_millis(1_700_000_000_000);

    fn dev_tls_paths() -> (PathBuf, PathBuf) {
        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        (
            repo_root.join("fixtures/tls/dev-certificate.pem"),
            repo_root.join("fixtures/tls/dev-key.pem"),
        )
    }

    fn test_policy() -> CimdPolicy {
        CimdPolicy::new(
            Audience::parse(&["https://mcp.example.test"]).expect("valid audience"),
            Scope::parse("openid mcp:read mcp:write").expect("valid scope"),
        )
        .with_require_par(true)
        .with_dpop_bound_access_tokens(true)
        .with_authorization_details_types(vec![
            AuthorizationDetailType::parse("mcp_tool_call").expect("valid detail type"),
        ])
    }

    async fn spawn_h2_cimd_server<F, Fut>(handler: F) -> (u16, tokio::task::JoinHandle<()>)
    where
        F: Fn(Request<Incoming>) -> Fut + Send + Sync + 'static,
        Fut: core::future::Future<Output = Response<Full<Bytes>>> + Send + 'static,
    {
        let (cert_path, key_path) = dev_tls_paths();
        let cert_pem = std::fs::read(&cert_path).expect("dev cert readable");
        let key_pem = std::fs::read(&key_path).expect("dev key readable");
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .map(|item| item.expect("valid cert PEM"))
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("valid key PEM");

        let mut server_cfg =
            rustls::ServerConfig::builder_with_provider(Arc::new(crate::tls::crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("valid server cert");
        server_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("loopback listener binds");
        let port = listener.local_addr().expect("local addr").port();
        let handler = Arc::new(handler);

        let task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = service_fn(move |req| {
                        let handler = Arc::clone(&handler);
                        async move { Ok::<_, core::convert::Infallible>(handler(req).await) }
                    });
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });
        (port, task)
    }

    #[tokio::test]
    async fn disabled_resolver_rejects_without_io() {
        let resolver = DisabledClientMetadataResolver::new();
        let url = ClientMetadataUrl::parse("https://agent.example.test/oauth/client.json").unwrap();
        let res = resolver.resolve(url, NOW).await.unwrap();
        assert_eq!(
            res,
            ClientMetadataResolution::Rejected(CimdRejectionReason::Disabled)
        );
    }

    #[tokio::test]
    async fn allowlist_and_denylist_reject_before_network_io() {
        let client = OutboundHttpClient::new(None, false).unwrap();
        let allowlist_resolver = HttpClientMetadataResolver::new(
            client.clone(),
            CimdTrustMode::allowlist([String::from("allowed.example.test")]),
            [String::from("blocked.example.test")],
            test_policy(),
        );

        let unlisted = ClientMetadataUrl::parse("https://other.example.test/client.json").unwrap();
        assert_eq!(
            allowlist_resolver.resolve(unlisted, NOW).await.unwrap(),
            ClientMetadataResolution::Rejected(CimdRejectionReason::DisallowedOrigin)
        );

        let public_with_deny = HttpClientMetadataResolver::new(
            client,
            CimdTrustMode::Public,
            [String::from("Blocked.Example.Test")],
            test_policy(),
        );
        let denied = ClientMetadataUrl::parse("https://blocked.example.test/client.json").unwrap();
        assert_eq!(
            public_with_deny.resolve(denied, NOW).await.unwrap(),
            ClientMetadataResolution::Rejected(CimdRejectionReason::DisallowedOrigin)
        );
    }

    #[tokio::test]
    async fn live_h2_fetches_public_pkj_rejects_secret_mismatch_redirect_and_caches() {
        let (cert_path, _) = dev_tls_paths();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let sk = carozo_crypto::Es256SigningKey::from_scalar([0x44_u8; 32]).unwrap();
        let (x, y) = sk.public_key().coordinates();
        let x_b64 = URL_SAFE_NO_PAD.encode(x);
        let y_b64 = URL_SAFE_NO_PAD.encode(y);

        let (port, server) = spawn_h2_cimd_server(move |req| {
            let hits_srv = Arc::clone(&hits_srv);
            let x_b64 = x_b64.clone();
            let y_b64 = y_b64.clone();
            async move {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let host = req
                    .uri()
                    .authority()
                    .map(|a| a.as_str())
                    .or_else(|| req.headers().get("host").and_then(|v| v.to_str().ok()))
                    .unwrap_or("127.0.0.1")
                    .to_owned();
                match req.uri().path() {
                    "/public.json" => {
                        let body = serde_json::json!({
                            "client_id": format!("https://{host}/public.json"),
                            "redirect_uris": ["http://127.0.0.1:42100/cb"],
                            "grant_types": ["authorization_code", "refresh_token"],
                            "response_types": ["code"],
                            "scope": "mcp:read"
                        })
                        .to_string();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .header("cache-control", "max-age=120")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap()
                    }
                    "/pkj.json" => {
                        let body = serde_json::json!({
                            "client_id": format!("https://{host}/pkj.json"),
                            "redirect_uris": ["https://agent.example.test/cb"],
                            "token_endpoint_auth_method": "private_key_jwt",
                            "jwks": {
                                "keys": [{
                                    "kty": "EC",
                                    "crv": "P-256",
                                    "alg": "ES256",
                                    "use": "sig",
                                    "kid": "cimd-k1",
                                    "x": x_b64,
                                    "y": y_b64
                                }]
                            }
                        })
                        .to_string();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap()
                    }
                    "/secret.json" => {
                        let body = serde_json::json!({
                            "client_id": format!("https://{host}/secret.json"),
                            "client_secret": "forbidden",
                            "redirect_uris": ["https://agent.example.test/cb"]
                        })
                        .to_string();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap()
                    }
                    "/mismatch.json" => {
                        let body = serde_json::json!({
                            "client_id": "https://other.example.test/mismatch.json",
                            "redirect_uris": ["https://agent.example.test/cb"]
                        })
                        .to_string();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap()
                    }
                    "/redirect.json" => Response::builder()
                        .status(StatusCode::FOUND)
                        .header("location", "https://127.0.0.1/public.json")
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                    _ => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                }
            }
        })
        .await;

        let client = OutboundHttpClient::new(Some(&cert_path), true).unwrap();
        let resolver = HttpClientMetadataResolver::new(
            client,
            CimdTrustMode::allowlist([String::from("127.0.0.1")]),
            [],
            test_policy(),
        );

        // 1. Public client resolves and caches positively.
        let public_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/public.json")).unwrap();
        let first = resolver.resolve(public_url.clone(), NOW).await.unwrap();
        let ClientMetadataResolution::Resolved(resolved_client) = first else {
            panic!("expected Resolved, got {first:?}");
        };
        assert_eq!(resolved_client.origin(), ClientOrigin::MetadataDocument);
        assert!(matches!(resolved_client.auth(), ClientAuth::None));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Repeat within 120s TTL hits positive cache with zero extra requests.
        let second = resolver
            .resolve(
                public_url.clone(),
                Timestamp::from_millis(NOW.as_millis() + 60_000),
            )
            .await
            .unwrap();
        assert_eq!(second, ClientMetadataResolution::Resolved(resolved_client));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // After 120s TTL expires, resolver refetches.
        let third = resolver
            .resolve(
                public_url,
                Timestamp::from_millis(NOW.as_millis() + 121_000),
            )
            .await
            .unwrap();
        assert!(matches!(third, ClientMetadataResolution::Resolved(_)));
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // 2. private_key_jwt with inline JWKS resolves cleanly.
        let pkj_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/pkj.json")).unwrap();
        let pkj_res = resolver.resolve(pkj_url, NOW).await.unwrap();
        let ClientMetadataResolution::Resolved(pkj_client) = pkj_res else {
            panic!("expected Resolved pkj client, got {pkj_res:?}");
        };
        let ClientAuth::PrivateKeyJwt(keys) = pkj_client.auth() else {
            panic!("expected PrivateKeyJwt auth");
        };
        let expected_kid = KeyId::parse("cimd-k1").unwrap();
        assert!(keys.keys().iter().any(|k| k.key_id() == &expected_kid));

        // 3. client_secret rejection is negatively cached for 30s.
        let hits_before_secret = hits.load(Ordering::SeqCst);
        let secret_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/secret.json")).unwrap();
        assert_eq!(
            resolver.resolve(secret_url.clone(), NOW).await.unwrap(),
            ClientMetadataResolution::Rejected(CimdRejectionReason::ForbiddenSecret)
        );
        assert_eq!(hits.load(Ordering::SeqCst), hits_before_secret + 1);
        assert_eq!(
            resolver
                .resolve(secret_url, Timestamp::from_millis(NOW.as_millis() + 10_000))
                .await
                .unwrap(),
            ClientMetadataResolution::Rejected(CimdRejectionReason::ForbiddenSecret)
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            hits_before_secret + 1,
            "negative cache must prevent repeated fetches within 30s"
        );

        // 4. client_id mismatch returns ClientIdMismatch.
        let mismatch_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/mismatch.json")).unwrap();
        assert_eq!(
            resolver.resolve(mismatch_url, NOW).await.unwrap(),
            ClientMetadataResolution::Rejected(CimdRejectionReason::ClientIdMismatch)
        );

        // 5. 3xx redirect returns DisallowedOrigin.
        let redirect_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/redirect.json")).unwrap();
        assert_eq!(
            resolver.resolve(redirect_url, NOW).await.unwrap(),
            ClientMetadataResolution::Rejected(CimdRejectionReason::DisallowedOrigin)
        );

        // 6. 404 returns NotFound and is negatively cached.
        let missing_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/missing.json")).unwrap();
        let hits_before_404 = hits.load(Ordering::SeqCst);
        assert_eq!(
            resolver.resolve(missing_url.clone(), NOW).await.unwrap(),
            ClientMetadataResolution::NotFound
        );
        assert_eq!(
            resolver
                .resolve(missing_url, Timestamp::from_millis(NOW.as_millis() + 5_000))
                .await
                .unwrap(),
            ClientMetadataResolution::NotFound
        );
        assert_eq!(hits.load(Ordering::SeqCst), hits_before_404 + 1);

        // 7. SSRF guard without allow_private_ips_for_tests refuses 127.0.0.1.
        let strict_client = OutboundHttpClient::new(Some(&cert_path), false).unwrap();
        let strict_resolver = HttpClientMetadataResolver::new(
            strict_client,
            CimdTrustMode::Public,
            [],
            test_policy(),
        );
        let loopback_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/public.json")).unwrap();
        assert_eq!(
            strict_resolver.resolve(loopback_url, NOW).await.unwrap(),
            ClientMetadataResolution::Rejected(CimdRejectionReason::DisallowedOrigin)
        );

        server.abort();
    }

    #[tokio::test]
    async fn circuit_breaker_opens_after_five_failures_and_recovers_after_cooldown() {
        let (cert_path, _) = dev_tls_paths();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let (port, server) = spawn_h2_cimd_server(move |_req| {
            let hits_srv = Arc::clone(&hits_srv);
            async move {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(StatusCode::INTERNAL_SERVER_ERROR)
                    .body(Full::new(Bytes::from_static(b"upstream failure")))
                    .unwrap()
            }
        })
        .await;

        let client = OutboundHttpClient::new(Some(&cert_path), true).unwrap();
        let resolver = HttpClientMetadataResolver::new(
            client,
            CimdTrustMode::allowlist([String::from("127.0.0.1")]),
            [],
            test_policy(),
        );
        let url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/failing.json")).unwrap();

        for i in 0..CIRCUIT_BREAKER_THRESHOLD {
            let err = resolver
                .resolve(
                    url.clone(),
                    Timestamp::from_millis(NOW.as_millis() + i64::from(i) * 100),
                )
                .await
                .expect_err("500 must return Unavailable");
            assert_eq!(err.capability, CAPABILITY);
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            CIRCUIT_BREAKER_THRESHOLD as usize
        );

        // Sixth call inside 30s open window must fast-fail without hitting server.
        let fast_fail = resolver
            .resolve(url.clone(), Timestamp::from_millis(NOW.as_millis() + 5_000))
            .await
            .expect_err("open circuit breaker must fast-fail");
        assert_eq!(fast_fail.capability, CAPABILITY);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            CIRCUIT_BREAKER_THRESHOLD as usize,
            "open circuit breaker must not issue outbound network requests"
        );

        // After 30s cooldown elapses, the breaker probes the host again.
        let _ = resolver
            .resolve(url, Timestamp::from_millis(NOW.as_millis() + 35_000))
            .await
            .expect_err("probe still sees 500");
        assert_eq!(
            hits.load(Ordering::SeqCst),
            CIRCUIT_BREAKER_THRESHOLD as usize + 1
        );

        server.abort();
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_requests_and_survives_leader_cancellation() {
        let (cert_path, _) = dev_tls_paths();
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let started_tx = Arc::new(AsyncMutex::new(Some(started_tx)));
        let release_rx = Arc::new(AsyncMutex::new(Some(release_rx)));
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let (port, server) = spawn_h2_cimd_server(move |req| {
            let started_tx = Arc::clone(&started_tx);
            let release_rx = Arc::clone(&release_rx);
            let hits_srv = Arc::clone(&hits_srv);
            async move {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                if let Some(tx) = started_tx.lock().await.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_rx.lock().await.take() {
                    let _ = rx.await;
                }
                let host = req
                    .uri()
                    .authority()
                    .map(|a| a.as_str())
                    .or_else(|| req.headers().get("host").and_then(|v| v.to_str().ok()))
                    .unwrap_or("127.0.0.1");
                let body = serde_json::json!({
                    "client_id": format!("https://{host}/singleflight.json"),
                    "redirect_uris": ["https://agent.example.test/cb"]
                })
                .to_string();
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap()
            }
        })
        .await;

        let client = OutboundHttpClient::new(Some(&cert_path), true).unwrap();
        let resolver = Arc::new(HttpClientMetadataResolver::new(
            client,
            CimdTrustMode::allowlist([String::from("127.0.0.1")]),
            [],
            test_policy(),
        ));
        let url = ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/singleflight.json"))
            .unwrap();

        let r_leader = Arc::clone(&resolver);
        let u_leader = url.clone();
        let leader = tokio::spawn(async move { r_leader.resolve(u_leader, NOW).await });
        tokio::time::timeout(Duration::from_secs(3), started_rx)
            .await
            .expect("leader request reaches server")
            .expect("started signal");

        let r_follower = Arc::clone(&resolver);
        let u_follower = url.clone();
        let follower = tokio::spawn(async move { r_follower.resolve(u_follower, NOW).await });
        tokio::time::sleep(Duration::from_millis(25)).await;

        leader.abort();
        let _ = leader.await;

        let _ = release_tx.send(());
        let outcome = tokio::time::timeout(Duration::from_secs(3), follower)
            .await
            .expect("follower finishes")
            .expect("follower joins")
            .expect("coalesced follower succeeds despite leader drop");
        assert!(matches!(outcome, ClientMetadataResolution::Resolved(_)));
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        server.abort();
    }

    #[tokio::test]
    async fn denied_hosts_and_circuit_breaker_canonicalize_ipv6_and_trailing_dots() {
        let client = OutboundHttpClient::new(None, false).unwrap();
        let resolver = HttpClientMetadataResolver::new(
            client,
            CimdTrustMode::Public,
            [
                String::from("blocked.example.test"),
                String::from("2606:4700:4700::1111"),
            ],
            test_policy(),
        );

        assert!(!resolver.inner.host_allowed("blocked.example.test."));
        assert!(!resolver.inner.host_allowed("BLOCKED.EXAMPLE.TEST."));
        assert!(!resolver.inner.host_allowed("2606:4700:4700:0:0:0:0:1111"));
        assert!(!resolver.inner.host_allowed("[2606:4700:4700:0:0:0:0:1111]"));
        assert!(resolver.inner.host_allowed("allowed.example.test"));

        let expanded_ipv6_url =
            ClientMetadataUrl::parse("https://[2606:4700:4700:0:0:0:0:1111]/oauth/client.json")
                .expect("valid IPv6 metadata url");
        let denied = resolver
            .resolve(expanded_ipv6_url, NOW)
            .await
            .expect("denied IPv6 host returns Rejected without network IO");
        assert_eq!(
            denied,
            ClientMetadataResolution::Rejected(CimdRejectionReason::DisallowedOrigin)
        );

        // Verify circuit breaker shares one canonical key across IPv6 spellings.
        let canonical_host = canonical_cimd_host("2606:4700:4700:0:0:0:0:2222");
        assert_eq!(canonical_host, "2606:4700:4700::2222");
        for _ in 0..CIRCUIT_BREAKER_THRESHOLD {
            resolver.inner.record_host_failure(&canonical_host, NOW);
        }
        assert!(
            resolver
                .inner
                .is_circuit_open(&canonical_cimd_host("2606:4700:4700::2222"), NOW)
        );
    }

    #[tokio::test]
    async fn client_errors_and_malformed_json_trip_breaker_while_nostore_and_saturation_hold() {
        let (cert_path, _) = dev_tls_paths();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);

        let (port, server) = spawn_h2_cimd_server(move |req| {
            let hits_srv = Arc::clone(&hits_srv);
            async move {
                hits_srv.fetch_add(1, Ordering::SeqCst);
                let host = req
                    .uri()
                    .authority()
                    .map(|a| a.as_str())
                    .unwrap_or("127.0.0.1")
                    .to_owned();
                match req.uri().path() {
                    path if path.starts_with("/forbidden-") => Response::builder()
                        .status(StatusCode::FORBIDDEN)
                        .body(Full::new(Bytes::from_static(b"forbidden")))
                        .unwrap(),
                    path if path.starts_with("/malformed-") => Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from_static(b"{not-valid-json")))
                        .unwrap(),
                    "/nostore.json" => {
                        let body = serde_json::json!({
                            "client_id": format!("https://{host}/nostore.json"),
                            "redirect_uris": ["https://agent.example.test/cb"]
                        })
                        .to_string();
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .header("cache-control", "no-store, max-age=300")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap()
                    }
                    "/html.json" => Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/html")
                        .body(Full::new(Bytes::from_static(b"<html>bad</html>")))
                        .unwrap(),
                    _ => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Full::new(Bytes::new()))
                        .unwrap(),
                }
            }
        })
        .await;

        let client = OutboundHttpClient::new(Some(&cert_path), true).unwrap();

        // 1. Repeated 403 responses across distinct URLs map to MalformedDocument
        //    and open the per-host circuit breaker at CIRCUIT_BREAKER_THRESHOLD.
        let forbidden_resolver = HttpClientMetadataResolver::new(
            client.clone(),
            CimdTrustMode::Public,
            [],
            test_policy(),
        );
        for i in 0..CIRCUIT_BREAKER_THRESHOLD {
            let ts = Timestamp::from_millis(NOW.as_millis() + i64::from(i) * 100);
            let forbidden_url =
                ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/forbidden-{i}.json"))
                    .unwrap();
            assert_eq!(
                forbidden_resolver.resolve(forbidden_url, ts).await.unwrap(),
                ClientMetadataResolution::Rejected(CimdRejectionReason::MalformedDocument)
            );
        }
        let open_ts = Timestamp::from_millis(NOW.as_millis() + 1_000);
        assert!(
            forbidden_resolver
                .inner
                .is_circuit_open("127.0.0.1", open_ts),
            "repeated 403 responses must open the per-host circuit breaker"
        );
        let probe_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/nostore.json")).unwrap();
        assert_eq!(
            forbidden_resolver
                .resolve(probe_url.clone(), open_ts)
                .await
                .expect_err("open circuit breaker must fast-fail")
                .capability,
            CAPABILITY
        );

        // 2. Repeated 404 floods across distinct URLs open the per-host circuit breaker.
        let not_found_resolver = HttpClientMetadataResolver::new(
            client.clone(),
            CimdTrustMode::Public,
            [],
            test_policy(),
        );
        for i in 0..CIRCUIT_BREAKER_THRESHOLD {
            let ts = Timestamp::from_millis(NOW.as_millis() + i64::from(i) * 100);
            let missing_url =
                ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/missing-{i}.json"))
                    .unwrap();
            assert_eq!(
                not_found_resolver.resolve(missing_url, ts).await.unwrap(),
                ClientMetadataResolution::NotFound
            );
        }
        assert!(
            not_found_resolver
                .inner
                .is_circuit_open("127.0.0.1", open_ts),
            "repeated 404 floods must open the per-host circuit breaker"
        );

        // 3. Malformed 200 OK JSON cannot reset failure count and trips the breaker;
        //    only a validated document resets the failure counter.
        let malformed_resolver = HttpClientMetadataResolver::new(
            client.clone(),
            CimdTrustMode::Public,
            [],
            test_policy(),
        );
        for i in 0..(CIRCUIT_BREAKER_THRESHOLD - 1) {
            let ts = Timestamp::from_millis(NOW.as_millis() + i64::from(i) * 100);
            let bad_url =
                ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/malformed-{i}.json"))
                    .unwrap();
            assert_eq!(
                malformed_resolver.resolve(bad_url, ts).await.unwrap(),
                ClientMetadataResolution::Rejected(CimdRejectionReason::MalformedDocument)
            );
        }
        assert!(
            !malformed_resolver
                .inner
                .is_circuit_open("127.0.0.1", open_ts),
            "four failures must stay below CIRCUIT_BREAKER_THRESHOLD"
        );
        // A valid 200 OK document resets the consecutive failure counter.
        assert!(matches!(
            malformed_resolver
                .resolve(probe_url.clone(), open_ts)
                .await
                .unwrap(),
            ClientMetadataResolution::Resolved(_)
        ));
        // Now 5 fresh malformed 200 OK responses must open the circuit breaker.
        for i in 0..CIRCUIT_BREAKER_THRESHOLD {
            let ts = Timestamp::from_millis(open_ts.as_millis() + i64::from(i) * 100);
            let bad_url = ClientMetadataUrl::parse(&format!(
                "https://127.0.0.1:{port}/malformed-after-reset-{i}.json"
            ))
            .unwrap();
            assert_eq!(
                malformed_resolver.resolve(bad_url, ts).await.unwrap(),
                ClientMetadataResolution::Rejected(CimdRejectionReason::MalformedDocument)
            );
        }
        let after_malformed = Timestamp::from_millis(open_ts.as_millis() + 1_000);
        assert!(
            malformed_resolver
                .inner
                .is_circuit_open("127.0.0.1", after_malformed),
            "malformed 200 OK JSON rejections must open the per-host circuit breaker"
        );

        let resolver = HttpClientMetadataResolver::with_max_inflight(
            client.clone(),
            CimdTrustMode::allowlist([String::from("127.0.0.1")]),
            [],
            test_policy(),
            1,
        );

        // 4. Cache-Control: no-store skips positive cache insertion so a second
        //    resolve immediately refetches.
        let hits_before_nostore = hits.load(Ordering::SeqCst);
        let nostore_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/nostore.json")).unwrap();
        assert!(matches!(
            resolver.resolve(nostore_url.clone(), NOW).await.unwrap(),
            ClientMetadataResolution::Resolved(_)
        ));
        assert!(matches!(
            resolver
                .resolve(
                    nostore_url.clone(),
                    Timestamp::from_millis(NOW.as_millis() + 1_000),
                )
                .await
                .unwrap(),
            ClientMetadataResolution::Resolved(_)
        ));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            hits_before_nostore + 2,
            "no-store must prevent positive caching"
        );

        // 5. SingleflightMap saturation returns Unavailable without opening the
        //    per-host circuit breaker.
        let occupied_url =
            ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/occupied.json")).unwrap();
        let _occupied_guard = match resolver.acquire_singleflight(occupied_url) {
            SingleflightRole::Leader(guard, _rx) => guard,
            _ => panic!("expected leader slot"),
        };
        let err = resolver
            .resolve(nostore_url.clone(), NOW)
            .await
            .expect_err("saturated singleflight must return Unavailable");
        assert_eq!(err.capability, CAPABILITY);
        assert!(
            !resolver.inner.is_circuit_open("127.0.0.1", NOW),
            "singleflight saturation must not pollute per-host breaker"
        );
        drop(_occupied_guard);

        // 6. OutboundHttpError::CapacityExhausted returns Unavailable without
        //    polluting the per-host circuit breaker.
        let cap_resolver = HttpClientMetadataResolver::new(
            client.with_max_concurrent_requests(0),
            CimdTrustMode::allowlist([String::from("127.0.0.1")]),
            [],
            test_policy(),
        );
        for _ in 0..(CIRCUIT_BREAKER_THRESHOLD + 1) {
            let cap_err = cap_resolver
                .resolve(nostore_url.clone(), NOW)
                .await
                .expect_err("capacity exhaustion must return Unavailable");
            assert_eq!(cap_err.capability, CAPABILITY);
        }
        assert!(
            !cap_resolver.inner.is_circuit_open("127.0.0.1", NOW),
            "outbound capacity exhaustion must not trip per-host breaker"
        );

        // 7. Repeated non-JSON responses (BodyTooLargeOrInvalid) trip the
        //    per-host circuit breaker.
        let abuse_resolver = HttpClientMetadataResolver::new(
            OutboundHttpClient::new(Some(&cert_path), true).unwrap(),
            CimdTrustMode::allowlist([String::from("127.0.0.1")]),
            [],
            test_policy(),
        );
        for i in 0..CIRCUIT_BREAKER_THRESHOLD {
            let ts = Timestamp::from_millis(NOW.as_millis() + i64::from(i) * 40_000);
            let html_url =
                ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/html.json")).unwrap();
            assert_eq!(
                abuse_resolver.resolve(html_url, ts).await.unwrap(),
                ClientMetadataResolution::Rejected(CimdRejectionReason::MalformedDocument)
            );
        }
        let after_abuse = Timestamp::from_millis(
            NOW.as_millis() + i64::from(CIRCUIT_BREAKER_THRESHOLD - 1) * 40_000 + 1_000,
        );
        assert!(
            abuse_resolver
                .inner
                .is_circuit_open("127.0.0.1", after_abuse),
            "repeated BodyTooLargeOrInvalid abuse must open the per-host breaker"
        );

        server.abort();
    }
}
