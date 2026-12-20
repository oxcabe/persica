//! Bounded, singleflight, cooldown-protected implementation of
//! [`carozo::ExternalKeyDirectory`].
//!
//! Resolves pinned [`ExternalKeySource::StaticKeys`] without network IO and
//! fetches remote [`ExternalKeySource::JwksUri`] endpoints over
//! [`OutboundHttpClient`] (TLS 1.3, `h2` default with opt-in HTTP/1.1
//! fallback, and DNS-pinned SSRF defense).

use core::time::Duration;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use carozo::{
    ExternalKeyDirectory, ExternalKeySet, ExternalKeySource, HttpsEndpointUrl, KeyFetchMode,
    Lifetime, PortFuture, Timestamp, TrustedIssuer, TrustedIssuerId, Unavailable,
};

use crate::outbound_http::{CachePolicy, OutboundHttpClient};
use crate::singleflight::{SingleflightMap, SingleflightOutcome, SingleflightRole, await_outcome};

/// Capability name reported when external verification key resolution fails.
const CAPABILITY: &str = "external_key_directory";

/// Maximum number of external issuer JWK Sets cached concurrently in memory.
pub const MAX_CACHED_ISSUERS: usize = 64;

/// Maximum number of distinct `(issuer, jwks_uri)` singleflight fetches
/// permitted concurrently.
pub const MAX_INFLIGHT_JWKS: usize = 64;

/// Minimum cache TTL enforced on remote JWK Sets (60 seconds).
pub const MIN_JWKS_CACHE_TTL: Duration = Duration::from_secs(60);

/// Maximum cache TTL enforced on remote JWK Sets (1 hour).
pub const MAX_JWKS_CACHE_TTL: Duration = Duration::from_secs(3_600);

/// Default cache TTL applied when the remote JWKS endpoint omits
/// `Cache-Control: max-age` (5 minutes).
pub const DEFAULT_JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

/// Default minimum cooldown between forced refreshes on unknown `kid`
/// assertions (30 seconds).
pub const DEFAULT_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);

/// Singleflight key pairing an issuer identifier with its active JWKS endpoint.
type InflightKey = (TrustedIssuerId, HttpsEndpointUrl);

/// Adds a bounded [`Duration`] to `now`, saturating cleanly if the timestamp
/// leaves the representable range.
fn add_duration(now: Timestamp, duration: Duration) -> Timestamp {
    let millis = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
    now.checked_add(Lifetime::from_millis(millis))
        .unwrap_or(now)
}

/// One cached external issuer key set, its source endpoint URL, and its
/// freshness timestamps.
struct CachedEntry {
    uri: HttpsEndpointUrl,
    keys: ExternalKeySet,
    fetched_at: Timestamp,
    expires_at: Timestamp,
}

/// Outcome of checking local cache and per-issuer forced-refresh cooldown state
/// before issuing an outbound JWKS fetch.
enum CacheLookup {
    /// A reusable cached key set satisfies the lookup without network IO.
    Hit(ExternalKeySet),
    /// A forced unknown-`kid` refresh already ran within the per-issuer
    /// cooldown window and no cached key set is available to return.
    RefreshCooldownActive,
    /// No local hit or active cooldown applies; perform an outbound fetch.
    Miss,
}

/// Shared state moved into detached singleflight fetch tasks so dropping a
/// leader HTTP request never cancels an active bounded JWKS fetch.
struct Inner {
    client: OutboundHttpClient,
    cache: Mutex<HashMap<TrustedIssuerId, CachedEntry>>,
    forced_refresh_at: Mutex<HashMap<TrustedIssuerId, (HttpsEndpointUrl, Timestamp)>>,
    inflight: SingleflightMap<InflightKey, ExternalKeySet>,
    refresh_cooldown: Duration,
}

impl Inner {
    /// Reports whether `id` at `uri` is inside its forced-refresh cooldown
    /// window at `now`.
    fn is_refresh_cooldown_active(
        &self,
        id: &TrustedIssuerId,
        uri: &HttpsEndpointUrl,
        now: Timestamp,
    ) -> bool {
        let cooldown_ms = i64::try_from(self.refresh_cooldown.as_millis()).unwrap_or(i64::MAX);
        let forced = self
            .forced_refresh_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        forced.get(id).is_some_and(|(recorded_uri, last)| {
            recorded_uri == uri && now.as_millis().saturating_sub(last.as_millis()) < cooldown_ms
        })
    }

    /// Records a forced unknown-`kid` refresh attempt for `(id, uri)` at `now`
    /// inside the bounded cooldown map regardless of whether the fetch succeeds,
    /// parses, or is cacheable.
    fn record_forced_refresh(&self, id: TrustedIssuerId, uri: HttpsEndpointUrl, now: Timestamp) {
        let cooldown_ms = i64::try_from(self.refresh_cooldown.as_millis()).unwrap_or(i64::MAX);
        let mut forced = self
            .forced_refresh_at
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !forced.contains_key(&id) && forced.len() >= MAX_CACHED_ISSUERS {
            forced.retain(|_, (_, last)| {
                now.as_millis().saturating_sub(last.as_millis()) < cooldown_ms
            });
            if forced.len() >= MAX_CACHED_ISSUERS
                && let Some(oldest_id) = forced
                    .iter()
                    .min_by_key(|(_, (_, last))| last.as_millis())
                    .map(|(key, _)| key.clone())
            {
                forced.remove(&oldest_id);
            }
        }
        forced.insert(id, (uri, now));
    }

    /// Evaluates the local cache and forced-refresh cooldown window for
    /// `(id, uri)` under `mode` at `now`.
    fn lookup_for_mode(
        &self,
        id: &TrustedIssuerId,
        uri: &HttpsEndpointUrl,
        mode: KeyFetchMode,
        now: Timestamp,
    ) -> CacheLookup {
        match mode {
            KeyFetchMode::Cached => {
                let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                match cache.get(id) {
                    Some(entry)
                        if entry.uri == *uri && now.as_millis() < entry.expires_at.as_millis() =>
                    {
                        CacheLookup::Hit(entry.keys.clone())
                    }
                    _ => CacheLookup::Miss,
                }
            }
            KeyFetchMode::RefreshOnUnknownKey => {
                if !self.is_refresh_cooldown_active(id, uri, now) {
                    return CacheLookup::Miss;
                }
                let cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
                match cache.get(id) {
                    Some(entry) if entry.uri == *uri => CacheLookup::Hit(entry.keys.clone()),
                    _ => CacheLookup::RefreshCooldownActive,
                }
            }
        }
    }

    /// Inserts a freshly fetched and validated key set into the bounded cache.
    fn store_cached(
        &self,
        id: TrustedIssuerId,
        uri: HttpsEndpointUrl,
        keys: ExternalKeySet,
        ttl: Duration,
        mode: KeyFetchMode,
        now: Timestamp,
    ) {
        if mode == KeyFetchMode::RefreshOnUnknownKey {
            self.record_forced_refresh(id.clone(), uri.clone(), now);
        }
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        if !cache.contains_key(&id) && cache.len() >= MAX_CACHED_ISSUERS {
            cache.retain(|_, entry| now.as_millis() < entry.expires_at.as_millis());
            if cache.len() >= MAX_CACHED_ISSUERS
                && let Some(oldest_id) = cache
                    .iter()
                    .min_by_key(|(_, entry)| entry.fetched_at.as_millis())
                    .map(|(key, _)| key.clone())
            {
                cache.remove(&oldest_id);
            }
        }
        cache.insert(
            id,
            CachedEntry {
                uri,
                keys,
                fetched_at: now,
                expires_at: add_duration(now, ttl),
            },
        );
    }
}

/// Bounded, singleflight-coalesced external JWK Set directory implementing
/// [`ExternalKeyDirectory`].
///
/// # Security Invariant
///
/// Caches at most [`MAX_CACHED_ISSUERS`] validated [`ExternalKeySet`] entries,
/// invalidates stale entries immediately when an issuer `jwks_uri` changes,
/// clamps remote cache TTLs strictly to `60s..=3600s`, honors
/// `Cache-Control: no-store` and `no-cache` by skipping cache insertion,
/// coalesces concurrent misses per `(issuer, jwks_uri)` behind at most
/// [`MAX_INFLIGHT_JWKS`] detached bounded outbound fetches with race-free
/// `watch` wakeups so leader cancellation cannot break coalesced followers,
/// evaluates all TTL and cooldown windows against caller-supplied [`Timestamp`]
/// values with zero ambient clock reads, and enforces a per-issuer minimum
/// refresh cooldown on [`KeyFetchMode::RefreshOnUnknownKey`] so unknown-`kid`
/// bursts cannot trigger an outbound JWKS storm.
pub struct CachedExternalKeyDirectory {
    inner: Arc<Inner>,
}

impl CachedExternalKeyDirectory {
    /// Creates a new cached external key directory over `client` with
    /// `refresh_cooldown` applied to unknown-`kid` refreshes.
    #[must_use]
    pub fn new(
        client: OutboundHttpClient,
        refresh_cooldown: Duration,
    ) -> CachedExternalKeyDirectory {
        CachedExternalKeyDirectory::with_max_inflight(client, refresh_cooldown, MAX_INFLIGHT_JWKS)
    }

    fn with_max_inflight(
        client: OutboundHttpClient,
        refresh_cooldown: Duration,
        max_inflight: usize,
    ) -> CachedExternalKeyDirectory {
        CachedExternalKeyDirectory {
            inner: Arc::new(Inner {
                client,
                cache: Mutex::new(HashMap::new()),
                forced_refresh_at: Mutex::new(HashMap::new()),
                inflight: SingleflightMap::new(max_inflight),
                refresh_cooldown,
            }),
        }
    }

    /// Reads a reusable cached key set when permitted by endpoint match,
    /// `mode`, TTL, and `refresh_cooldown`.
    #[cfg(test)]
    fn lookup_cached(
        &self,
        id: &TrustedIssuerId,
        uri: &HttpsEndpointUrl,
        mode: KeyFetchMode,
        now: Timestamp,
    ) -> Option<ExternalKeySet> {
        match self.inner.lookup_for_mode(id, uri, mode, now) {
            CacheLookup::Hit(keys) => Some(keys),
            CacheLookup::RefreshCooldownActive | CacheLookup::Miss => None,
        }
    }

    /// Inserts a freshly fetched and validated key set into the bounded cache.
    #[cfg(test)]
    fn store_cached(
        &self,
        id: TrustedIssuerId,
        uri: HttpsEndpointUrl,
        keys: ExternalKeySet,
        ttl: Duration,
        mode: KeyFetchMode,
        now: Timestamp,
    ) {
        self.inner.store_cached(id, uri, keys, ttl, mode, now);
    }

    /// Acquires singleflight leadership for `(id, uri)`, subscribes as a
    /// follower, or reports saturation when [`MAX_INFLIGHT_JWKS`] distinct
    /// endpoints are already in flight.
    fn acquire_singleflight(
        &self,
        id: TrustedIssuerId,
        uri: HttpsEndpointUrl,
    ) -> SingleflightRole<InflightKey, ExternalKeySet> {
        self.inner.inflight.enter((id, uri))
    }
}

impl ExternalKeyDirectory for CachedExternalKeyDirectory {
    fn keys_for_issuer(
        &self,
        issuer: TrustedIssuer,
        mode: KeyFetchMode,
        now: Timestamp,
    ) -> PortFuture<'_, ExternalKeySet> {
        Box::pin(async move {
            let uri = match issuer.key_source() {
                ExternalKeySource::StaticKeys(keys) => return Ok(keys.clone()),
                ExternalKeySource::JwksUri(uri) => uri.clone(),
            };

            let id = issuer.id().clone();
            match self.inner.lookup_for_mode(&id, &uri, mode, now) {
                CacheLookup::Hit(hit) => return Ok(hit),
                CacheLookup::RefreshCooldownActive => return Err(Unavailable::new(CAPABILITY)),
                CacheLookup::Miss => {}
            }

            // Singleflight coalescing: subscribe while holding the inflight
            // lock so completion cannot lose a wakeup. The leader spawns the
            // bounded outbound fetch into a detached task and waits on the
            // same watch channel as followers so dropping the leader request
            // mid-flight cannot fail coalesced followers.
            let mut rx = match self.acquire_singleflight(id.clone(), uri.clone()) {
                SingleflightRole::Leader(guard, rx) => {
                    match self.inner.lookup_for_mode(&id, &uri, mode, now) {
                        CacheLookup::Hit(hit) => {
                            guard.finish(SingleflightOutcome::Ready(hit.clone()));
                            return Ok(hit);
                        }
                        CacheLookup::RefreshCooldownActive => {
                            guard.finish(SingleflightOutcome::Failed);
                            return Err(Unavailable::new(CAPABILITY));
                        }
                        CacheLookup::Miss => {}
                    }
                    let inner = Arc::clone(&self.inner);
                    let fetch_id = id.clone();
                    let fetch_uri = uri.clone();
                    tokio::spawn(async move {
                        let fetched = inner.client.get_json(&fetch_uri).await;
                        if mode == KeyFetchMode::RefreshOnUnknownKey {
                            inner.record_forced_refresh(fetch_id.clone(), fetch_uri.clone(), now);
                        }
                        let Ok(response) = fetched else {
                            return;
                        };
                        let Ok(keys) = ExternalKeySet::parse_jwks_json(&response.body) else {
                            return;
                        };
                        if let CachePolicy::Cacheable { max_age } = response.cache_policy {
                            let ttl = max_age
                                .unwrap_or(DEFAULT_JWKS_CACHE_TTL)
                                .clamp(MIN_JWKS_CACHE_TTL, MAX_JWKS_CACHE_TTL);
                            inner.store_cached(fetch_id, fetch_uri, keys.clone(), ttl, mode, now);
                        }
                        guard.finish(SingleflightOutcome::Ready(keys));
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
    use super::*;

    const NOW: Timestamp = Timestamp::from_millis(1_700_000_000_000);

    fn sample_key_set(kid: &str, seed: u8) -> ExternalKeySet {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let key = carozo_crypto::Ed25519SigningKey::from_seed([seed; 32]);
        let jwks = serde_json::json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "use": "sig",
                "alg": "EdDSA",
                "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(key.public_key().as_bytes()),
            }]
        })
        .to_string();
        ExternalKeySet::parse_jwks_json(&jwks).expect("valid Ed25519 JWKS")
    }

    #[tokio::test]
    async fn singleflight_follower_wakes_when_leader_completes_before_poll() {
        let client = OutboundHttpClient::new(None, true).expect("outbound client builds");
        let dir = CachedExternalKeyDirectory::new(client, Duration::from_secs(60));
        let id = TrustedIssuerId::parse("k8s-prod").expect("valid id");
        let uri = HttpsEndpointUrl::parse("https://idp.example.test/jwks").expect("valid uri");
        let keys = sample_key_set("k1", 0x11);

        let (guard, _leader_rx) = match dir.acquire_singleflight(id.clone(), uri.clone()) {
            SingleflightRole::Leader(guard, rx) => (guard, rx),
            SingleflightRole::Follower(_) | SingleflightRole::Saturated => {
                panic!("first caller must become leader")
            }
        };

        // Follower subscribes while the leader holds the slot, without polling yet.
        let mut follower_rx = match dir.acquire_singleflight(id.clone(), uri.clone()) {
            SingleflightRole::Follower(rx) => rx,
            SingleflightRole::Leader(_, _) | SingleflightRole::Saturated => {
                panic!("second caller must follow active leader")
            }
        };

        // Leader finishes and broadcasts keys before the follower polls.
        dir.store_cached(
            id.clone(),
            uri.clone(),
            keys.clone(),
            Duration::from_secs(300),
            KeyFetchMode::Cached,
            NOW,
        );
        guard.finish(SingleflightOutcome::Ready(keys.clone()));

        // Follower must observe completion immediately rather than hanging.
        let wait_result = tokio::time::timeout(
            Duration::from_millis(200),
            follower_rx.wait_for(|state| !matches!(state, SingleflightOutcome::Pending)),
        )
        .await
        .expect("follower must not hang when leader finishes before poll");
        assert!(wait_result.is_ok(), "watch channel must deliver outcome");
        assert!(matches!(
            &*wait_result.expect("outcome"),
            SingleflightOutcome::Ready(delivered) if *delivered == keys
        ));

        let cached = dir
            .lookup_cached(&id, &uri, KeyFetchMode::Cached, NOW)
            .expect("cached keys must be readable after wakeup");
        assert_eq!(cached, keys);
    }

    #[test]
    fn changing_jwks_uri_invalidates_cache_and_bypasses_old_cooldown() {
        let client = OutboundHttpClient::new(None, true).expect("outbound client builds");
        let dir = CachedExternalKeyDirectory::new(client, Duration::from_secs(60));
        let id = TrustedIssuerId::parse("k8s-prod").expect("valid id");
        let uri_old =
            HttpsEndpointUrl::parse("https://idp.example.test/v1/jwks").expect("valid uri");
        let uri_new =
            HttpsEndpointUrl::parse("https://idp.example.test/v2/jwks").expect("valid uri");
        let keys_old = sample_key_set("k-old", 0x21);
        let keys_new = sample_key_set("k-new", 0x22);

        // Populate old URI with an active forced-refresh cooldown.
        dir.store_cached(
            id.clone(),
            uri_old.clone(),
            keys_old.clone(),
            Duration::from_secs(300),
            KeyFetchMode::RefreshOnUnknownKey,
            NOW,
        );

        assert_eq!(
            dir.lookup_cached(&id, &uri_old, KeyFetchMode::Cached, NOW),
            Some(keys_old.clone())
        );
        assert_eq!(
            dir.lookup_cached(&id, &uri_old, KeyFetchMode::RefreshOnUnknownKey, NOW),
            Some(keys_old)
        );
        // After 60s cooldown elapses, RefreshOnUnknownKey misses deterministically.
        assert_eq!(
            dir.lookup_cached(
                &id,
                &uri_old,
                KeyFetchMode::RefreshOnUnknownKey,
                Timestamp::from_millis(NOW.as_millis() + 60_000),
            ),
            None
        );

        // Switching to uri_new must miss immediately in both modes.
        assert_eq!(
            dir.lookup_cached(&id, &uri_new, KeyFetchMode::Cached, NOW),
            None
        );
        assert_eq!(
            dir.lookup_cached(&id, &uri_new, KeyFetchMode::RefreshOnUnknownKey, NOW),
            None
        );

        // Storing keys for uri_new under Cached mode must not inherit uri_old's cooldown.
        dir.store_cached(
            id.clone(),
            uri_new.clone(),
            keys_new.clone(),
            Duration::from_secs(300),
            KeyFetchMode::Cached,
            NOW,
        );
        assert_eq!(
            dir.lookup_cached(&id, &uri_new, KeyFetchMode::Cached, NOW),
            Some(keys_new)
        );
        assert_eq!(
            dir.lookup_cached(&id, &uri_new, KeyFetchMode::RefreshOnUnknownKey, NOW),
            None
        );
    }

    #[tokio::test]
    async fn dropping_leader_future_mid_flight_still_delivers_keys_to_coalesced_follower() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::path::Path;

        use bytes::Bytes;
        use carozo::{
            ExternalAlgorithm, ExternalAllowedGrants, ExternalIssuerUrl, ExternalReplayPolicy,
            Lifetime, Scope, SubjectMatchRule, TrustedIssuerSpec,
        };
        use http::{Response, StatusCode};
        use http_body_util::Full;
        use hyper::server::conn::http2;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::net::TcpListener;
        use tokio::sync::{Mutex as AsyncMutex, oneshot};
        use tokio_rustls::TlsAcceptor;

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let cert_path = repo_root.join("fixtures/tls/dev-certificate.pem");
        let key_path = repo_root.join("fixtures/tls/dev-key.pem");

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
        let addr = listener.local_addr().expect("local addr");

        let key_signing = carozo_crypto::Ed25519SigningKey::from_seed([0x55; 32]);
        let jwks_body = {
            use base64::Engine as _;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            serde_json::json!({
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": "k-cancel-safe",
                    "x": URL_SAFE_NO_PAD.encode(key_signing.public_key().as_bytes()),
                }]
            })
            .to_string()
        };
        let expected_keys = ExternalKeySet::parse_jwks_json(&jwks_body).expect("valid JWKS");

        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let started_tx = Arc::new(AsyncMutex::new(Some(started_tx)));
        let release_rx = Arc::new(AsyncMutex::new(Some(release_rx)));
        let request_count = Arc::new(AtomicUsize::new(0));
        let request_count_srv = Arc::clone(&request_count);
        let body_srv = jwks_body.clone();

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept client");
            let tls = acceptor.accept(tcp).await.expect("TLS accept");
            let service = service_fn(move |_req| {
                let started_tx = Arc::clone(&started_tx);
                let release_rx = Arc::clone(&release_rx);
                let request_count_srv = Arc::clone(&request_count_srv);
                let body_srv = body_srv.clone();
                async move {
                    request_count_srv.fetch_add(1, Ordering::SeqCst);
                    if let Some(tx) = started_tx.lock().await.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                    Ok::<_, core::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .header("cache-control", "max-age=120")
                            .body(Full::new(Bytes::from(body_srv)))
                            .expect("valid response"),
                    )
                }
            });
            let _ = http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });

        let client = OutboundHttpClient::new(Some(&cert_path), true).expect("outbound client");
        let dir = Arc::new(CachedExternalKeyDirectory::new(
            client,
            Duration::from_secs(30),
        ));
        let jwks_url = format!("https://127.0.0.1:{}/jwks", addr.port());
        let issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: TrustedIssuerId::parse("cancel-safe-idp").expect("valid id"),
            issuer_url: ExternalIssuerUrl::parse("https://cancel-safe.example.test")
                .expect("valid issuer url"),
            key_source: ExternalKeySource::JwksUri(
                HttpsEndpointUrl::parse(&jwks_url).expect("valid jwks url"),
            ),
            allowed_algorithms: vec![ExternalAlgorithm::Ed25519],
            accepted_audiences: vec!["https://iam.example.test".to_owned()],
            allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
            allowed_scopes: Scope::parse("api:read").expect("valid scope"),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(300_000),
            enabled: true,
        })
        .expect("valid trusted issuer");

        // Start leader fetch and wait until the outbound HTTP/2 request reaches the server.
        let dir_leader = Arc::clone(&dir);
        let issuer_leader = issuer.clone();
        let leader_task = tokio::spawn(async move {
            dir_leader
                .keys_for_issuer(issuer_leader, KeyFetchMode::Cached, NOW)
                .await
        });
        tokio::time::timeout(Duration::from_secs(3), started_rx)
            .await
            .expect("outbound JWKS request must reach server")
            .expect("started signal delivered");

        // Start a coalesced follower while the singleflight fetch is in flight.
        let dir_follower = Arc::clone(&dir);
        let issuer_follower = issuer.clone();
        let follower_task = tokio::spawn(async move {
            dir_follower
                .keys_for_issuer(issuer_follower, KeyFetchMode::Cached, NOW)
                .await
        });
        // Give the follower a scheduling turn to enter acquire_singleflight.
        tokio::time::sleep(Duration::from_millis(25)).await;

        // Cancel the leader caller mid-flight before the remote server replies.
        leader_task.abort();
        let _ = leader_task.await;

        // Release the remote server response; the detached task must finish
        // populating the cache and wake the coalesced follower cleanly.
        let _ = release_tx.send(());
        let follower_keys = tokio::time::timeout(Duration::from_secs(3), follower_task)
            .await
            .expect("follower completes promptly")
            .expect("follower task joins")
            .expect("coalesced follower must succeed despite leader cancellation");
        assert_eq!(follower_keys, expected_keys);
        assert_eq!(
            request_count.load(Ordering::SeqCst),
            1,
            "singleflight must issue exactly one outbound JWKS request"
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn failed_refresh_on_unknown_key_returns_unavailable_despite_unexpired_cache() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::path::Path;

        use bytes::Bytes;
        use carozo::{
            ExternalAlgorithm, ExternalAllowedGrants, ExternalIssuerUrl, ExternalKeySource,
            ExternalReplayPolicy, Lifetime, Scope, SubjectMatchRule, TrustedIssuerSpec,
        };
        use http::{Response, StatusCode};
        use http_body_util::Full;
        use hyper::server::conn::http2;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::net::TcpListener;
        use tokio::sync::{Mutex as AsyncMutex, oneshot};
        use tokio_rustls::TlsAcceptor;

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let cert_path = repo_root.join("fixtures/tls/dev-certificate.pem");
        let key_path = repo_root.join("fixtures/tls/dev-key.pem");

        let cert_pem = std::fs::read(&cert_path).expect("dev cert readable");
        let key_pem = std::fs::read(&key_path).expect("dev key readable");
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .map(|item| item.expect("valid cert PEM"))
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("valid key PEM");

        let mut server_tls =
            rustls::ServerConfig::builder_with_provider(Arc::new(crate::tls::crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("valid server cert");
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_tls));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let started_tx = Arc::new(AsyncMutex::new(Some(started_tx)));
        let release_rx = Arc::new(AsyncMutex::new(Some(release_rx)));
        let request_count = Arc::new(AtomicUsize::new(0));
        let request_count_srv = Arc::clone(&request_count);

        let server_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept client");
            let tls = acceptor.accept(tcp).await.expect("TLS accept");
            let service = service_fn(move |_req| {
                let started_tx = Arc::clone(&started_tx);
                let release_rx = Arc::clone(&release_rx);
                let request_count_srv = Arc::clone(&request_count_srv);
                async move {
                    request_count_srv.fetch_add(1, Ordering::SeqCst);
                    if let Some(tx) = started_tx.lock().await.take() {
                        let _ = tx.send(());
                    }
                    if let Some(rx) = release_rx.lock().await.take() {
                        let _ = rx.await;
                    }
                    Ok::<_, core::convert::Infallible>(
                        Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(b"{\"error\":\"upstream\"}")))
                            .expect("valid response"),
                    )
                }
            });
            let _ = http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });

        let client = OutboundHttpClient::new(Some(&cert_path), true).expect("outbound client");
        let dir = Arc::new(CachedExternalKeyDirectory::new(
            client,
            Duration::from_secs(30),
        ));
        let jwks_url = format!("https://127.0.0.1:{}/jwks", addr.port());
        let id = TrustedIssuerId::parse("refresh-fail-idp").expect("valid id");
        let uri = HttpsEndpointUrl::parse(&jwks_url).expect("valid jwks url");
        let stale_keys = sample_key_set("stale-k1", 31);
        dir.store_cached(
            id.clone(),
            uri.clone(),
            stale_keys.clone(),
            Duration::from_secs(600),
            KeyFetchMode::Cached,
            NOW,
        );

        let issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id,
            issuer_url: ExternalIssuerUrl::parse("https://refresh-fail.example.test")
                .expect("valid issuer url"),
            key_source: ExternalKeySource::JwksUri(uri),
            allowed_algorithms: vec![ExternalAlgorithm::Ed25519],
            accepted_audiences: vec!["https://iam.example.test".to_owned()],
            allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
            allowed_scopes: Scope::parse("api:read").expect("valid scope"),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(300_000),
            enabled: true,
        })
        .expect("valid trusted issuer");

        // Trigger a RefreshOnUnknownKey leader while an unexpired stale entry exists.
        let dir_leader = Arc::clone(&dir);
        let issuer_leader = issuer.clone();
        let leader_task = tokio::spawn(async move {
            dir_leader
                .keys_for_issuer(issuer_leader, KeyFetchMode::RefreshOnUnknownKey, NOW)
                .await
        });
        tokio::time::timeout(Duration::from_secs(3), started_rx)
            .await
            .expect("refresh request must reach server")
            .expect("started signal delivered");

        // Join a coalesced follower while the failing refresh is in flight.
        let dir_follower = Arc::clone(&dir);
        let issuer_follower = issuer.clone();
        let follower_task = tokio::spawn(async move {
            dir_follower
                .keys_for_issuer(issuer_follower, KeyFetchMode::RefreshOnUnknownKey, NOW)
                .await
        });
        tokio::time::sleep(Duration::from_millis(25)).await;

        let _ = release_tx.send(());
        let leader_res = tokio::time::timeout(Duration::from_secs(3), leader_task)
            .await
            .expect("leader completes promptly")
            .expect("leader task joins");
        let follower_res = tokio::time::timeout(Duration::from_secs(3), follower_task)
            .await
            .expect("follower completes promptly")
            .expect("follower task joins");

        assert!(
            leader_res.is_err(),
            "failed RefreshOnUnknownKey leader must return Unavailable instead of stale cache"
        );
        assert!(
            follower_res.is_err(),
            "failed RefreshOnUnknownKey follower must return Unavailable instead of stale cache"
        );
        assert_eq!(request_count.load(Ordering::SeqCst), 1);

        // Normal cached reads still observe the existing unexpired cache entry.
        let cached = dir
            .keys_for_issuer(issuer, KeyFetchMode::Cached, NOW)
            .await
            .expect("cached lookup remains available");
        assert_eq!(cached, stale_keys);
        server_task.abort();
    }

    #[tokio::test]
    async fn no_store_skips_cache_and_singleflight_saturation_returns_unavailable() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::path::Path;

        use bytes::Bytes;
        use carozo::{
            ExternalAlgorithm, ExternalAllowedGrants, ExternalIssuerUrl, ExternalKeySource,
            ExternalReplayPolicy, Lifetime, Scope, SubjectMatchRule, TrustedIssuerSpec,
        };
        use http::{Response, StatusCode};
        use http_body_util::Full;
        use hyper::server::conn::http2;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let cert_path = repo_root.join("fixtures/tls/dev-certificate.pem");
        let key_path = repo_root.join("fixtures/tls/dev-key.pem");
        let cert_pem = std::fs::read(&cert_path).expect("dev cert readable");
        let key_pem = std::fs::read(&key_path).expect("dev key readable");
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .map(|item| item.expect("valid cert PEM"))
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("valid key PEM");

        let mut server_tls =
            rustls::ServerConfig::builder_with_provider(Arc::new(crate::tls::crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("valid server cert");
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_tls));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let key_signing = carozo_crypto::Ed25519SigningKey::from_seed([0x77; 32]);
        let jwks_body = {
            use base64::Engine as _;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            serde_json::json!({
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": "k-no-store",
                    "x": URL_SAFE_NO_PAD.encode(key_signing.public_key().as_bytes()),
                }]
            })
            .to_string()
        };
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let body_srv = jwks_body.clone();
        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let hits_srv = Arc::clone(&hits_srv);
                let body_srv = body_srv.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = service_fn(move |_req| {
                        let hits_srv = Arc::clone(&hits_srv);
                        let body_srv = body_srv.clone();
                        async move {
                            hits_srv.fetch_add(1, Ordering::SeqCst);
                            Ok::<_, core::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header("content-type", "application/json")
                                    .header("cache-control", "no-store, max-age=300")
                                    .body(Full::new(Bytes::from(body_srv)))
                                    .expect("valid response"),
                            )
                        }
                    });
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });

        let client = OutboundHttpClient::new(Some(&cert_path), true).expect("outbound client");
        let dir = CachedExternalKeyDirectory::with_max_inflight(client, Duration::from_secs(30), 1);
        let jwks_url = format!("https://127.0.0.1:{}/jwks", addr.port());
        let id = TrustedIssuerId::parse("no-store-idp").expect("valid id");
        let uri = HttpsEndpointUrl::parse(&jwks_url).expect("valid jwks url");
        let issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: id.clone(),
            issuer_url: ExternalIssuerUrl::parse("https://no-store.example.test")
                .expect("valid issuer url"),
            key_source: ExternalKeySource::JwksUri(uri.clone()),
            allowed_algorithms: vec![ExternalAlgorithm::Ed25519],
            accepted_audiences: vec!["https://iam.example.test".to_owned()],
            allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
            allowed_scopes: Scope::parse("api:read").expect("valid scope"),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
            max_token_age: Lifetime::from_millis(300_000),
            enabled: true,
        })
        .expect("valid trusted issuer");

        // Cache-Control: no-store must prevent caching so a second call refetches.
        let _ = dir
            .keys_for_issuer(issuer.clone(), KeyFetchMode::Cached, NOW)
            .await
            .expect("first fetch succeeds");
        let _ = dir
            .keys_for_issuer(issuer.clone(), KeyFetchMode::Cached, NOW)
            .await
            .expect("second fetch succeeds");
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            dir.lookup_cached(&id, &uri, KeyFetchMode::Cached, NOW),
            None
        );

        // Singleflight saturation returns Unavailable cleanly.
        let other_id = TrustedIssuerId::parse("occupied-idp").expect("valid id");
        let other_uri =
            HttpsEndpointUrl::parse("https://occupied.example.test/jwks").expect("valid uri");
        let _occupied = match dir.acquire_singleflight(other_id, other_uri) {
            SingleflightRole::Leader(guard, _rx) => guard,
            _ => panic!("expected leader slot"),
        };
        let err = dir
            .keys_for_issuer(issuer, KeyFetchMode::Cached, NOW)
            .await
            .expect_err("saturated singleflight must return Unavailable");
        assert_eq!(err.capability, CAPABILITY);

        server_task.abort();
    }

    #[tokio::test]
    async fn forced_refresh_cooldown_holds_after_failed_parse_and_no_store_responses() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use std::path::Path;

        use bytes::Bytes;
        use carozo::{
            ExternalAlgorithm, ExternalAllowedGrants, ExternalIssuerUrl, ExternalKeySource,
            ExternalReplayPolicy, Lifetime, Scope, SubjectMatchRule, TrustedIssuerSpec,
        };
        use http::{Response, StatusCode};
        use http_body_util::Full;
        use hyper::server::conn::http2;
        use hyper::service::service_fn;
        use hyper_util::rt::{TokioExecutor, TokioIo};
        use rustls::pki_types::pem::PemObject as _;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .expect("workspace root");
        let cert_path = repo_root.join("fixtures/tls/dev-certificate.pem");
        let key_path = repo_root.join("fixtures/tls/dev-key.pem");
        let cert_pem = std::fs::read(&cert_path).expect("dev cert readable");
        let key_pem = std::fs::read(&key_path).expect("dev key readable");
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
            .map(|item| item.expect("valid cert PEM"))
            .collect();
        let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("valid key PEM");

        let mut server_tls =
            rustls::ServerConfig::builder_with_provider(Arc::new(crate::tls::crypto_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3")
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("valid server cert");
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_tls));

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();

        let key_signing = carozo_crypto::Ed25519SigningKey::from_seed([0x88; 32]);
        let valid_jwks = {
            use base64::Engine as _;
            use base64::engine::general_purpose::URL_SAFE_NO_PAD;
            serde_json::json!({
                "keys": [{
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "use": "sig",
                    "alg": "EdDSA",
                    "kid": "k-cooldown",
                    "x": URL_SAFE_NO_PAD.encode(key_signing.public_key().as_bytes()),
                }]
            })
            .to_string()
        };

        let hits_fail = Arc::new(AtomicUsize::new(0));
        let hits_malformed = Arc::new(AtomicUsize::new(0));
        let hits_no_store = Arc::new(AtomicUsize::new(0));
        let hf = Arc::clone(&hits_fail);
        let hm = Arc::clone(&hits_malformed);
        let hn = Arc::clone(&hits_no_store);
        let body_srv = valid_jwks.clone();

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acceptor = acceptor.clone();
                let hf = Arc::clone(&hf);
                let hm = Arc::clone(&hm);
                let hn = Arc::clone(&hn);
                let body_srv = body_srv.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                        let hf = Arc::clone(&hf);
                        let hm = Arc::clone(&hm);
                        let hn = Arc::clone(&hn);
                        let body_srv = body_srv.clone();
                        async move {
                            let resp = match req.uri().path() {
                                "/fail" => {
                                    hf.fetch_add(1, Ordering::SeqCst);
                                    Response::builder()
                                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from_static(
                                            b"{\"error\":\"down\"}",
                                        )))
                                        .unwrap()
                                }
                                "/malformed" => {
                                    hm.fetch_add(1, Ordering::SeqCst);
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .body(Full::new(Bytes::from_static(b"{\"keys\":\"bad\"}")))
                                        .unwrap()
                                }
                                "/no-store" => {
                                    hn.fetch_add(1, Ordering::SeqCst);
                                    Response::builder()
                                        .status(StatusCode::OK)
                                        .header("content-type", "application/json")
                                        .header("cache-control", "no-store")
                                        .body(Full::new(Bytes::from(body_srv)))
                                        .unwrap()
                                }
                                _ => Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            };
                            Ok::<_, core::convert::Infallible>(resp)
                        }
                    });
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                });
            }
        });

        let make_issuer = |name: &str, path: &str| {
            TrustedIssuer::build(TrustedIssuerSpec {
                id: TrustedIssuerId::parse(name).expect("valid id"),
                issuer_url: ExternalIssuerUrl::parse(&format!("https://{name}.example.test"))
                    .expect("valid issuer url"),
                key_source: ExternalKeySource::JwksUri(
                    HttpsEndpointUrl::parse(&format!("https://127.0.0.1:{port}{path}"))
                        .expect("valid jwks url"),
                ),
                allowed_algorithms: vec![ExternalAlgorithm::Ed25519],
                accepted_audiences: vec!["https://iam.example.test".to_owned()],
                allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
                allowed_scopes: Scope::parse("api:read").expect("valid scope"),
                subject_rules: vec![SubjectMatchRule::any()],
                replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
                max_token_age: Lifetime::from_millis(300_000),
                enabled: true,
            })
            .expect("valid trusted issuer")
        };

        let client = OutboundHttpClient::new(Some(&cert_path), true).expect("outbound client");
        let dir = CachedExternalKeyDirectory::new(client, Duration::from_secs(30));

        // 1. Failing 500 response enforces cooldown with zero repeat fetches inside 30s.
        let fail_issuer = make_issuer("fail-cooldown-idp", "/fail");
        assert!(
            dir.keys_for_issuer(fail_issuer.clone(), KeyFetchMode::RefreshOnUnknownKey, NOW)
                .await
                .is_err()
        );
        assert_eq!(hits_fail.load(Ordering::SeqCst), 1);
        assert!(
            dir.keys_for_issuer(
                fail_issuer.clone(),
                KeyFetchMode::RefreshOnUnknownKey,
                Timestamp::from_millis(NOW.as_millis() + 5_000),
            )
            .await
            .is_err()
        );
        assert_eq!(
            hits_fail.load(Ordering::SeqCst),
            1,
            "cooldown must suppress repeat RefreshOnUnknownKey after HTTP 500"
        );
        assert!(
            dir.keys_for_issuer(
                fail_issuer,
                KeyFetchMode::RefreshOnUnknownKey,
                Timestamp::from_millis(NOW.as_millis() + 31_000),
            )
            .await
            .is_err()
        );
        assert_eq!(
            hits_fail.load(Ordering::SeqCst),
            2,
            "RefreshOnUnknownKey must retry once cooldown elapses"
        );

        // 2. Malformed JWKS response enforces cooldown even when parse_jwks_json fails.
        let bad_issuer = make_issuer("malformed-cooldown-idp", "/malformed");
        assert!(
            dir.keys_for_issuer(bad_issuer.clone(), KeyFetchMode::RefreshOnUnknownKey, NOW)
                .await
                .is_err()
        );
        assert_eq!(hits_malformed.load(Ordering::SeqCst), 1);
        assert!(
            dir.keys_for_issuer(
                bad_issuer,
                KeyFetchMode::RefreshOnUnknownKey,
                Timestamp::from_millis(NOW.as_millis() + 10_000),
            )
            .await
            .is_err()
        );
        assert_eq!(
            hits_malformed.load(Ordering::SeqCst),
            1,
            "cooldown must suppress repeat RefreshOnUnknownKey after parse_jwks_json failure"
        );

        // 3. Cache-Control: no-store still enforces forced-refresh cooldown while uncached.
        let ns_issuer = make_issuer("nostore-cooldown-idp", "/no-store");
        assert!(
            dir.keys_for_issuer(ns_issuer.clone(), KeyFetchMode::RefreshOnUnknownKey, NOW)
                .await
                .is_ok()
        );
        assert_eq!(hits_no_store.load(Ordering::SeqCst), 1);
        assert!(
            dir.keys_for_issuer(
                ns_issuer.clone(),
                KeyFetchMode::RefreshOnUnknownKey,
                Timestamp::from_millis(NOW.as_millis() + 5_000),
            )
            .await
            .is_err(),
            "RefreshOnUnknownKey during cooldown without cached entry must fail closed"
        );
        assert_eq!(
            hits_no_store.load(Ordering::SeqCst),
            1,
            "cooldown must hold after Cache-Control: no-store JWKS response"
        );
        assert!(
            dir.keys_for_issuer(
                ns_issuer,
                KeyFetchMode::RefreshOnUnknownKey,
                Timestamp::from_millis(NOW.as_millis() + 31_000),
            )
            .await
            .is_ok()
        );
        assert_eq!(hits_no_store.load(Ordering::SeqCst), 2);

        server_task.abort();
    }
}
