//! Supervised ACME renewal actor and `TLS-ALPN-01` handshake responder.
//!
//! Coordinates single-node and multi-replica PostgreSQL HA certificate
//! issuance, challenge publication, ARI renewal checks, follower hot-reloads,
//! and atomic [`Tls::install_pair`] swaps.
//!
//! # Security invariant
//!
//! [`AcmeChallengeResponder`] answers `acme-tls/1` handshakes exclusively for
//! the configured `server.issuer` host when an active challenge is armed,
//! holding zero locks across `.await`. Ephemeral challenge certificates are
//! cleared immediately after order completion and carry a 5-minute TTL in
//! PostgreSQL.

use core::time::Duration;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo::{Issuer, Timestamp};
use carozo_crypto::Es256SigningKey;
use rustls::sign::CertifiedKey;
use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::certificate::CertificatePair;
use crate::composition::system_clock;
use crate::config::AcmeTlsConfig;
use crate::metrics::Metrics;
use crate::singleflight::{SingleflightMap, SingleflightOutcome, SingleflightRole, await_outcome};
use crate::tls::{Tls, build_acme_alpn_server_config};
use crate::tls_internal::IssuerHost;

use super::AcmeError;
use super::client::AcmeClient;
use super::protocol::{
    compute_ari_cert_id, generate_account_key, generate_leaf_key_and_csr, key_authorization,
    mint_tls_alpn01_challenge_cert, should_renew_at,
};
use super::storage::{AcmeStorage, StoredAcmeAccount, StoredAcmeCertificate, StoredAcmeChallenge};

/// Renewal lease duration in PostgreSQL HA mode (5 minutes).
const LEASE_TTL_MS: i64 = 300_000;

/// Ephemeral `acme_challenge` TTL in PostgreSQL HA mode (5 minutes).
const CHALLENGE_TTL_MS: i64 = 300_000;

/// Maximum order polling iterations before aborting one issuance attempt.
const MAX_ORDER_POLL_ATTEMPTS: usize = 30;

/// Default delay between order status polls when the CA omits `Retry-After`.
const DEFAULT_POLL_DELAY: Duration = Duration::from_secs(1);

/// Maximum bounded lookup timeout when a follower checks `acme_challenge` in
/// PostgreSQL during an incoming `acme-tls/1` TLS handshake.
const CHALLENGE_DB_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// Negative cache TTL for absent `acme_challenge` lookups so unauthenticated
/// `ALPN: acme-tls/1` ClientHello floods cannot saturate storage (250 ms).
const CHALLENGE_NEGATIVE_CACHE_TTL_MS: i64 = 250;

/// Maximum bounded time spent clearing ephemeral challenges and releasing the
/// renewal lease when shutdown cancels an active ACME cycle.
const SHUTDOWN_CLEANUP_TIMEOUT: Duration = Duration::from_secs(1);

/// Public-listener responder that resolves an ephemeral `acme-tls/1`
/// [`rustls::ServerConfig`] exclusively when a `TLS-ALPN-01` challenge is
/// active for `server.issuer`'s exact host.
///
/// # Security invariant
///
/// Coalesces remote storage lookups through a single-slot singleflight
/// registry and caches negative misses for 250 ms so unauthenticated
/// `acme-tls/1` ClientHello floods cannot exhaust the storage connection pool.
#[derive(Clone)]
pub struct AcmeChallengeResponder {
    expected_host: String,
    local_armed: Arc<RwLock<Option<Arc<rustls::ServerConfig>>>>,
    storage: Arc<dyn AcmeStorage>,
    negative_until_ms: Arc<Mutex<Option<i64>>>,
    inflight: Arc<SingleflightMap<(), Option<Arc<rustls::ServerConfig>>>>,
}

impl AcmeChallengeResponder {
    /// Creates a new responder pinned to `expected_host`.
    #[must_use]
    pub fn new(expected_host: String, storage: Arc<dyn AcmeStorage>) -> Self {
        Self {
            expected_host: expected_host.to_ascii_lowercase(),
            local_armed: Arc::new(RwLock::new(None)),
            storage,
            negative_until_ms: Arc::new(Mutex::new(None)),
            inflight: Arc::new(SingleflightMap::new(1)),
        }
    }

    /// Arms a local in-memory `acme-tls/1` challenge configuration.
    pub fn arm_local(&self, cfg: Arc<rustls::ServerConfig>) {
        {
            let mut guard = self
                .local_armed
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = Some(cfg);
        }
        let mut neg = self
            .negative_until_ms
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *neg = None;
    }

    /// Clears the local in-memory challenge configuration.
    pub fn disarm_local(&self) {
        let mut guard = self
            .local_armed
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = None;
    }

    fn read_local(&self) -> Option<Arc<rustls::ServerConfig>> {
        let guard = self
            .local_armed
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        guard.as_ref().map(Arc::clone)
    }

    fn is_negatively_cached(&self, now: Timestamp) -> bool {
        let neg = self
            .negative_until_ms
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        neg.is_some_and(|until| now.as_millis() < until)
    }

    /// Resolves the ephemeral `acme-tls/1` `ServerConfig` for `sni_host` if it
    /// matches `expected_host` and a challenge is currently armed locally or
    /// stored in PostgreSQL HA storage.
    pub async fn resolve(&self, sni_host: &str) -> Option<Arc<rustls::ServerConfig>> {
        if !sni_host.eq_ignore_ascii_case(&self.expected_host) {
            return None;
        }
        if let Some(cfg) = self.read_local() {
            return Some(cfg);
        }
        let now = system_clock();
        if self.is_negatively_cached(now) {
            return None;
        }

        let mut rx = match self.inflight.enter(()) {
            SingleflightRole::Leader(guard, rx) => {
                if let Some(cfg) = self.read_local() {
                    guard.finish(SingleflightOutcome::Ready(Some(Arc::clone(&cfg))));
                    return Some(cfg);
                }
                let check_now = system_clock();
                if self.is_negatively_cached(check_now) {
                    guard.finish(SingleflightOutcome::Ready(None));
                    return None;
                }
                let storage = Arc::clone(&self.storage);
                let expected_host = self.expected_host.clone();
                let negative_until_ms = Arc::clone(&self.negative_until_ms);
                tokio::spawn(async move {
                    let lookup_now = system_clock();
                    let result = match tokio::time::timeout(
                        CHALLENGE_DB_LOOKUP_TIMEOUT,
                        storage.load_challenge(&expected_host, lookup_now),
                    )
                    .await
                    {
                        Ok(Ok(Some(stored))) => build_challenge_server_config(
                            &stored.cert_pem,
                            &stored.key_pem,
                            lookup_now,
                        )
                        .ok(),
                        _ => None,
                    };
                    if result.is_none() {
                        let until = system_clock()
                            .as_millis()
                            .saturating_add(CHALLENGE_NEGATIVE_CACHE_TTL_MS);
                        let mut neg = negative_until_ms
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        *neg = Some(until);
                    }
                    guard.finish(SingleflightOutcome::Ready(result));
                });
                rx
            }
            SingleflightRole::Follower(rx) => rx,
            SingleflightRole::Saturated => return None,
        };

        await_outcome(&mut rx).await.flatten()
    }
}

/// Supervised ACME issuance, ARI renewal, and HA follower sync coordinator.
#[derive(Clone)]
pub struct AcmeManager {
    config: AcmeTlsConfig,
    host: IssuerHost,
    domain: String,
    replica_id: String,
    client: AcmeClient,
    storage: Arc<dyn AcmeStorage>,
    responder: AcmeChallengeResponder,
    tls: Tls,
    metrics: Arc<Metrics>,
}

impl AcmeManager {
    /// Builds an [`AcmeManager`] and loads any previously cached valid
    /// certificate into `tls` before returning.
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError`] when `issuer` cannot yield a valid host or the
    /// outbound ACME TLS client configuration fails.
    pub async fn new(
        config: AcmeTlsConfig,
        issuer: &Issuer,
        storage: Arc<dyn AcmeStorage>,
        tls: Tls,
        metrics: Arc<Metrics>,
    ) -> Result<Self, AcmeError> {
        let host = IssuerHost::from_issuer(issuer)
            .map_err(|_| AcmeError::InvalidConfig("invalid server.issuer host".to_owned()))?;
        let domain = match &host {
            IssuerHost::Dns(d) => d.clone(),
            IssuerHost::Ip(ip) => ip.to_string(),
        };
        let mut rnd = [0_u8; 12];
        getrandom::fill(&mut rnd).map_err(|_| AcmeError::Entropy)?;
        let replica_id = URL_SAFE_NO_PAD.encode(rnd);
        let client = AcmeClient::new(config.directory_url(), config.ca_bundle())?;
        let responder = AcmeChallengeResponder::new(domain.clone(), Arc::clone(&storage));

        let manager = Self {
            config,
            host,
            domain,
            replica_id,
            client,
            storage,
            responder,
            tls,
            metrics,
        };

        // Warm-load any existing valid cached certificate immediately so
        // restarts never drop readiness while awaiting the first poll tick.
        let now = system_clock();
        if let Ok(Some(cached)) = manager.storage.load_certificate(&manager.domain).await
            && let Ok(pair) = CertificatePair::from_pem_at(
                Path::new("acme-cached"),
                &cached.cert_chain_pem,
                &cached.key_pem,
                now,
            )
            && let Ok(meta) = manager.tls.install_pair(&pair, Path::new("acme-cached"))
        {
            manager
                .metrics
                .set_tls_certificate_not_after(meta.not_after());
        }

        Ok(manager)
    }

    /// Returns the public-listener `TLS-ALPN-01` challenge responder.
    #[must_use]
    pub fn responder(&self) -> AcmeChallengeResponder {
        self.responder.clone()
    }

    /// Executes one renewal/sync cycle (exposed publicly for deterministic
    /// integration tests and triggered periodically by [`Self::spawn`]).
    ///
    /// Returns `Ok(true)` when a new certificate was installed into `tls`.
    pub async fn sync_once(&self) -> Result<bool, AcmeError> {
        let now = system_clock();
        // 1. Check whether shared storage already holds a newer valid cert
        //    (follower hot-reload path in multi-replica PostgreSQL HA).
        let stored = self.storage.load_certificate(&self.domain).await?;
        let mut active_cert_meta = self.tls.metadata();
        if let Some(ref cert) = stored
            && let Ok(pair) = CertificatePair::from_pem_at(
                Path::new("acme-stored"),
                &cert.cert_chain_pem,
                &cert.key_pem,
                now,
            )
        {
            let needs_swap = active_cert_meta
                .as_ref()
                .is_none_or(|m| m.fingerprint_sha256() != pair.metadata().fingerprint_sha256());
            if needs_swap {
                let meta = self
                    .tls
                    .install_pair(&pair, Path::new("acme-stored"))
                    .map_err(|e| AcmeError::Certificate(e.to_string()))?;
                self.metrics.record_tls_reload(meta.not_after());
                tracing::info!(
                    trigger = "acme-sync",
                    fingerprint = %meta.fingerprint_sha256(),
                    not_after_ms = meta.not_after().as_millis(),
                    "installed ACME transport certificate from storage"
                );
                active_cert_meta = Some(meta);
            }
        }

        // 2. Decide whether issuance or renewal is needed (using ARI if
        //    supported by the CA, falling back to two thirds of lifetime).
        let dir = self.client.fetch_directory().await?;
        let needs_issue = match (&stored, &active_cert_meta) {
            (Some(cert), Some(meta)) => {
                let ari = match cert.ari_cert_id.as_deref() {
                    Some(cert_id) => self
                        .client
                        .fetch_renewal_info(&dir, cert_id)
                        .await
                        .ok()
                        .flatten(),
                    None => None,
                };
                should_renew_at(meta.not_before(), meta.not_after(), ari, now)
            }
            _ => true,
        };

        if !needs_issue {
            return Ok(false);
        }

        // 3. Acquire exclusive renewal lease (in PG HA mode only one replica
        //    runs the order; followers skip and pick up the cert on next tick).
        if !self
            .storage
            .try_acquire_lease(&self.domain, &self.replica_id, now, LEASE_TTL_MS)
            .await?
        {
            return Ok(false);
        }

        // Re-check shared storage under the lease to avoid a cold-start or
        // renewal TOCTOU double-issuance when a previous leader just finished.
        let recheck_now = system_clock();
        let issue_result: Result<bool, AcmeError> =
            match self.storage.load_certificate(&self.domain).await {
                Ok(Some(ref latest)) => {
                    if let Ok(pair) = CertificatePair::from_pem_at(
                        Path::new("acme-stored"),
                        &latest.cert_chain_pem,
                        &latest.key_pem,
                        recheck_now,
                    ) {
                        let meta = pair.metadata();
                        let ari = match latest.ari_cert_id.as_deref() {
                            Some(cert_id) => self
                                .client
                                .fetch_renewal_info(&dir, cert_id)
                                .await
                                .ok()
                                .flatten(),
                            None => None,
                        };
                        if !should_renew_at(meta.not_before(), meta.not_after(), ari, recheck_now) {
                            self.tls
                                .install_pair(&pair, Path::new("acme-stored"))
                                .map_err(|e| AcmeError::Certificate(e.to_string()))
                                .map(|installed_meta| {
                                    self.metrics.record_tls_reload(installed_meta.not_after());
                                    false
                                })
                        } else {
                            self.execute_order(&dir).await.map(|()| true)
                        }
                    } else {
                        self.execute_order(&dir).await.map(|()| true)
                    }
                }
                Ok(None) => self.execute_order(&dir).await.map(|()| true),
                Err(e) => Err(e),
            };
        // Always disarm challenge and release lease on both success and error.
        self.responder.disarm_local();
        let _ = self
            .storage
            .clear_challenge_if_lease_owner(&self.domain, &self.replica_id)
            .await;
        let _ = self
            .storage
            .release_lease(&self.domain, &self.replica_id)
            .await;

        issue_result
    }

    /// Spawns the supervised ACME issuance and renewal background loop.
    #[must_use]
    pub fn spawn(self) -> (watch::Sender<bool>, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = watch::channel(false);
        let handle = tokio::spawn(async move {
            let mut backoff = Duration::from_secs(2);
            loop {
                let sync_outcome = tokio::select! {
                    biased;
                    _ = rx.changed() => {
                        self.responder.disarm_local();
                        let _ = tokio::time::timeout(SHUTDOWN_CLEANUP_TIMEOUT, async {
                            let _ = self
                                .storage
                                .clear_challenge_if_lease_owner(&self.domain, &self.replica_id)
                                .await;
                            let _ = self
                                .storage
                                .release_lease(&self.domain, &self.replica_id)
                                .await;
                        })
                        .await;
                        break;
                    }
                    res = self.sync_once() => res,
                };
                let next_wait = match sync_outcome {
                    Ok(_) => {
                        backoff = Duration::from_secs(2);
                        if self.tls.is_ready() {
                            self.config.poll_interval()
                        } else {
                            // Another replica held the lease during cold boot;
                            // poll quickly until the issued cert appears.
                            Duration::from_secs(2)
                        }
                    }
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            retry_seconds = backoff.as_secs(),
                            "ACME certificate issuance or renewal attempt failed"
                        );
                        let wait = backoff;
                        backoff = (backoff * 2).min(Duration::from_secs(300));
                        wait
                    }
                };
                tokio::select! {
                    biased;
                    _ = rx.changed() => break,
                    _ = tokio::time::sleep(next_wait) => {}
                }
            }
        });
        (tx, handle)
    }

    async fn execute_order(&self, dir: &super::client::AcmeDirectory) -> Result<(), AcmeError> {
        let (account_key, account_url) = self.ensure_account(dir).await?;
        let id_type = match &self.host {
            IssuerHost::Dns(_) => "dns",
            IssuerHost::Ip(_) => "ip",
        };
        let (order_url, mut order) = self
            .client
            .create_order(dir, &account_key, &account_url, id_type, &self.domain)
            .await?;

        if order.status == "pending" {
            for authz_url in &order.authorizations {
                let authz = self
                    .client
                    .fetch_authorization(dir, &account_key, &account_url, authz_url)
                    .await?;
                if authz.status == "valid" {
                    continue;
                }
                let challenge = authz
                    .challenges
                    .iter()
                    .find(|c| c.kind == "tls-alpn-01")
                    .ok_or_else(|| {
                        AcmeError::Protocol(
                            "ACME authorization did not offer a tls-alpn-01 challenge".to_owned(),
                        )
                    })?;
                let key_auth = key_authorization(&challenge.token, &account_key);
                let now = system_clock();
                let (cert_pem, key_pem) =
                    mint_tls_alpn01_challenge_cert(&self.host, &key_auth, now)?;
                let challenge_cfg = build_challenge_server_config(&cert_pem, &key_pem, now)?;
                self.responder.arm_local(challenge_cfg);
                self.storage
                    .store_challenge(
                        &self.domain,
                        &StoredAcmeChallenge { cert_pem, key_pem },
                        Timestamp::from_millis(now.as_millis().saturating_add(CHALLENGE_TTL_MS)),
                    )
                    .await?;
                self.client
                    .trigger_challenge(dir, &account_key, &account_url, &challenge.url)
                    .await?;
            }

            // Poll until order transitions to `ready` or `valid`.
            for _ in 0..MAX_ORDER_POLL_ATTEMPTS {
                let (polled, retry_after) = self
                    .client
                    .poll_order(dir, &account_key, &account_url, &order_url)
                    .await?;
                order = polled;
                match order.status.as_str() {
                    "ready" | "valid" => break,
                    "invalid" => {
                        return Err(AcmeError::Protocol(
                            "ACME order transitioned to invalid during TLS-ALPN-01 validation"
                                .to_owned(),
                        ));
                    }
                    _ => {
                        tokio::time::sleep(retry_after.unwrap_or(DEFAULT_POLL_DELAY)).await;
                    }
                }
            }
        }

        if order.status != "ready" && order.status != "valid" {
            return Err(AcmeError::Protocol(format!(
                "ACME order did not become ready (last status: {})",
                order.status
            )));
        }

        let (leaf_key_pem, csr_der) =
            generate_leaf_key_and_csr(self.config.key_type(), &self.host)?;
        if order.status == "ready" {
            order = self
                .client
                .finalize_order(dir, &account_key, &account_url, &order.finalize, &csr_der)
                .await?;
            let mut delay = DEFAULT_POLL_DELAY;
            for _ in 0..MAX_ORDER_POLL_ATTEMPTS {
                if order.status == "valid" && order.certificate.is_some() {
                    break;
                }
                if order.status == "invalid" {
                    return Err(AcmeError::Protocol(
                        "ACME order became invalid during finalization".to_owned(),
                    ));
                }
                tokio::time::sleep(delay).await;
                let (polled, retry_after) = self
                    .client
                    .poll_order(dir, &account_key, &account_url, &order_url)
                    .await?;
                order = polled;
                delay = retry_after.unwrap_or(DEFAULT_POLL_DELAY);
            }
        }

        let cert_url = order.certificate.as_deref().ok_or_else(|| {
            AcmeError::Protocol("valid ACME order omitted certificate download URL".to_owned())
        })?;
        let cert_chain_pem = self
            .client
            .download_certificate(dir, &account_key, &account_url, cert_url)
            .await?;

        let now = system_clock();
        let pair = CertificatePair::from_pem_at(
            Path::new("acme-issued"),
            &cert_chain_pem,
            &leaf_key_pem,
            now,
        )
        .map_err(|e| AcmeError::Certificate(e.to_string()))?;
        let ari_cert_id = compute_ari_cert_id(pair.chain()[0].as_ref());
        let meta = self
            .tls
            .install_pair(&pair, Path::new("acme-issued"))
            .map_err(|e| AcmeError::Certificate(e.to_string()))?;

        let stored = StoredAcmeCertificate {
            cert_chain_pem,
            key_pem: leaf_key_pem,
            not_before_ms: meta.not_before().as_millis(),
            not_after_ms: meta.not_after().as_millis(),
            ari_cert_id,
            updated_at_ms: now.as_millis(),
        };
        self.storage.save_certificate(&self.domain, &stored).await?;
        self.metrics.record_tls_reload(meta.not_after());
        tracing::info!(
            trigger = "acme-issued",
            domain = %self.domain,
            fingerprint = %meta.fingerprint_sha256(),
            not_after_ms = meta.not_after().as_millis(),
            "installed newly issued ACME transport certificate"
        );
        Ok(())
    }

    async fn ensure_account(
        &self,
        dir: &super::client::AcmeDirectory,
    ) -> Result<(Es256SigningKey, String), AcmeError> {
        if let Some(stored) = self
            .storage
            .load_account(self.config.directory_url())
            .await?
        {
            let key = Es256SigningKey::from_pkcs8_pem(&stored.key_pem)
                .map_err(|_| AcmeError::Crypto("stored ACME account key is invalid".to_owned()))?;
            return Ok((key, stored.account_url));
        }
        let key = generate_account_key()?;
        let key_pem = key
            .to_pkcs8_pem()
            .map_err(|_| AcmeError::Crypto("failed to encode ACME account key PEM".to_owned()))?;
        let account_url = self
            .client
            .register_account(dir, &key, self.config.contact_email())
            .await?;
        self.storage
            .save_account(&StoredAcmeAccount {
                directory_url: self.config.directory_url().to_owned(),
                account_url: account_url.clone(),
                key_pem: Zeroizing::new(key_pem.as_str().to_owned()),
            })
            .await?;
        Ok((key, account_url))
    }
}

/// Builds an isolated ephemeral TLS 1.3 `ServerConfig` serving ONLY
/// `alpn_protocols = [b"acme-tls/1"]` and the single `TLS-ALPN-01` challenge
/// certificate.
fn build_challenge_server_config(
    cert_pem: &str,
    key_pem: &str,
    now: Timestamp,
) -> Result<Arc<rustls::ServerConfig>, AcmeError> {
    let pair = CertificatePair::from_pem_at(Path::new("acme-challenge"), cert_pem, key_pem, now)
        .map_err(|e| AcmeError::Certificate(e.to_string()))?;
    let certified: Arc<CertifiedKey> = crate::tls::build_certified_key_for_acme(&pair)?;
    build_acme_alpn_server_config(certified)
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use std::collections::HashMap;

    use tokio::sync::{Mutex as AsyncMutex, oneshot};

    use super::*;
    use crate::acme::storage::StorageFuture;

    #[derive(Default)]
    struct MockHaStorage {
        load_calls: AtomicUsize,
        gate_started: AsyncMutex<Option<oneshot::Sender<()>>>,
        gate_release: AsyncMutex<Option<oneshot::Receiver<()>>>,
        challenges: Mutex<HashMap<String, (StoredAcmeChallenge, i64)>>,
        leases: Mutex<HashMap<String, (String, i64)>>,
    }

    impl AcmeStorage for MockHaStorage {
        fn load_account<'a>(
            &'a self,
            _directory_url: &'a str,
        ) -> StorageFuture<'a, Option<StoredAcmeAccount>> {
            Box::pin(async { Ok(None) })
        }

        fn save_account<'a>(&'a self, _account: &'a StoredAcmeAccount) -> StorageFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn load_certificate<'a>(
            &'a self,
            _domain: &'a str,
        ) -> StorageFuture<'a, Option<StoredAcmeCertificate>> {
            Box::pin(async { Ok(None) })
        }

        fn save_certificate<'a>(
            &'a self,
            _domain: &'a str,
            _cert: &'a StoredAcmeCertificate,
        ) -> StorageFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }

        fn try_acquire_lease<'a>(
            &'a self,
            domain: &'a str,
            owner: &'a str,
            now: Timestamp,
            ttl_ms: i64,
        ) -> StorageFuture<'a, bool> {
            let mut leases = self.leases.lock().unwrap();
            let acquired = match leases.get(domain) {
                Some((cur, exp)) if *exp > now.as_millis() && cur != owner => false,
                _ => {
                    leases.insert(
                        domain.to_owned(),
                        (owner.to_owned(), now.as_millis() + ttl_ms),
                    );
                    true
                }
            };
            Box::pin(async move { Ok(acquired) })
        }

        fn release_lease<'a>(&'a self, domain: &'a str, owner: &'a str) -> StorageFuture<'a, ()> {
            let mut leases = self.leases.lock().unwrap();
            if leases.get(domain).is_some_and(|(cur, _)| cur == owner) {
                leases.remove(domain);
            }
            Box::pin(async { Ok(()) })
        }

        fn store_challenge<'a>(
            &'a self,
            domain: &'a str,
            challenge: &'a StoredAcmeChallenge,
            expires_at: Timestamp,
        ) -> StorageFuture<'a, ()> {
            self.challenges.lock().unwrap().insert(
                domain.to_owned(),
                (challenge.clone(), expires_at.as_millis()),
            );
            Box::pin(async { Ok(()) })
        }

        fn load_challenge<'a>(
            &'a self,
            domain: &'a str,
            now: Timestamp,
        ) -> StorageFuture<'a, Option<StoredAcmeChallenge>> {
            Box::pin(async move {
                self.load_calls.fetch_add(1, Ordering::SeqCst);
                if let Some(tx) = self.gate_started.lock().await.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = self.gate_release.lock().await.take() {
                    let _ = rx.await;
                }
                let res = self
                    .challenges
                    .lock()
                    .unwrap()
                    .get(domain)
                    .and_then(|(c, exp)| (*exp > now.as_millis()).then(|| c.clone()));
                Ok(res)
            })
        }

        fn clear_challenge<'a>(&'a self, domain: &'a str) -> StorageFuture<'a, ()> {
            self.challenges.lock().unwrap().remove(domain);
            Box::pin(async { Ok(()) })
        }

        fn clear_challenge_if_lease_owner<'a>(
            &'a self,
            domain: &'a str,
            owner: &'a str,
        ) -> StorageFuture<'a, ()> {
            let owns_lease = self
                .leases
                .lock()
                .unwrap()
                .get(domain)
                .is_some_and(|(cur, _)| cur == owner);
            if owns_lease {
                self.challenges.lock().unwrap().remove(domain);
            }
            Box::pin(async { Ok(()) })
        }
    }

    #[tokio::test]
    async fn challenge_responder_coalesces_concurrent_misses_and_caches_negative_ttl() {
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let storage = Arc::new(MockHaStorage {
            gate_started: AsyncMutex::new(Some(started_tx)),
            gate_release: AsyncMutex::new(Some(release_rx)),
            ..MockHaStorage::default()
        });
        let responder = AcmeChallengeResponder::new(
            "auth.example.test".to_owned(),
            Arc::clone(&storage) as Arc<dyn AcmeStorage>,
        );

        // Launch leader lookup and hold it inside load_challenge.
        let r0 = responder.clone();
        let leader = tokio::spawn(async move { r0.resolve("auth.example.test").await });
        tokio::time::timeout(Duration::from_secs(2), started_rx)
            .await
            .expect("first lookup reaches storage")
            .expect("started signal");

        // Launch 15 concurrent followers while the first lookup is in flight.
        let mut followers = Vec::with_capacity(15);
        for _ in 0..15 {
            let r = responder.clone();
            followers.push(tokio::spawn(
                async move { r.resolve("auth.example.test").await },
            ));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;

        let _ = release_tx.send(());
        assert!(leader.await.expect("leader joins").is_none());
        for handle in followers {
            assert!(handle.await.expect("follower joins").is_none());
        }
        assert_eq!(
            storage.load_calls.load(Ordering::SeqCst),
            1,
            "all 16 concurrent misses must coalesce into one storage lookup"
        );

        // Immediate follow-up misses within 250 ms hit the negative cache.
        for _ in 0..8 {
            assert!(responder.resolve("auth.example.test").await.is_none());
        }
        assert_eq!(
            storage.load_calls.load(Ordering::SeqCst),
            1,
            "negative cache must suppress storage lookups for 250 ms"
        );

        // Publish a real challenge and wait past the 250 ms negative TTL.
        let now = system_clock();
        let host = IssuerHost::Dns("auth.example.test".to_owned());
        let (cert_pem, key_pem) =
            mint_tls_alpn01_challenge_cert(&host, "token.thumbprint", now).expect("challenge cert");
        storage
            .store_challenge(
                "auth.example.test",
                &StoredAcmeChallenge { cert_pem, key_pem },
                Timestamp::from_millis(now.as_millis() + 60_000),
            )
            .await
            .expect("store challenge");

        tokio::time::sleep(Duration::from_millis(275)).await;
        assert!(
            responder.resolve("auth.example.test").await.is_some(),
            "lookup must resume after 250 ms negative TTL elapses"
        );
        assert_eq!(storage.load_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn follower_shutdown_never_wipes_active_leader_challenge() {
        let storage = Arc::new(MockHaStorage::default());
        let now = system_clock();
        let domain = "auth.example.test";

        // Leader acquires lease and publishes an active TLS-ALPN-01 challenge.
        assert!(
            storage
                .try_acquire_lease(domain, "leader-replica", now, LEASE_TTL_MS)
                .await
                .expect("leader acquires lease")
        );
        storage
            .store_challenge(
                domain,
                &StoredAcmeChallenge {
                    cert_pem: "-----BEGIN CERTIFICATE-----\nCHALLENGE\n-----END CERTIFICATE-----\n"
                        .to_owned(),
                    key_pem: Zeroizing::new(
                        "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n".to_owned(),
                    ),
                },
                Timestamp::from_millis(now.as_millis() + CHALLENGE_TTL_MS),
            )
            .await
            .expect("leader stores challenge");

        // Follower shuts down and runs its cleanup sequence.
        storage
            .clear_challenge_if_lease_owner(domain, "follower-replica")
            .await
            .expect("follower clear returns ok");
        storage
            .release_lease(domain, "follower-replica")
            .await
            .expect("follower release returns ok");

        // Active leader's challenge and lease must remain untouched.
        assert!(
            storage
                .load_challenge(domain, now)
                .await
                .expect("load succeeds")
                .is_some(),
            "shutting-down follower must not wipe active leader challenge"
        );
        assert!(
            !storage
                .try_acquire_lease(domain, "other-replica", now, LEASE_TTL_MS)
                .await
                .expect("lease check succeeds"),
            "shutting-down follower must not release active leader lease"
        );

        // Leader clearing its own challenge removes it cleanly.
        storage
            .clear_challenge_if_lease_owner(domain, "leader-replica")
            .await
            .expect("leader clear succeeds");
        assert!(
            storage
                .load_challenge(domain, now)
                .await
                .expect("load succeeds")
                .is_none(),
            "lease owner must still clear its own challenge"
        );
    }
}
