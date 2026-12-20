//! Transport-neutral administrative control plane for `persica-server`.
//!
//! [`AdminControl`] owns authentication, per-peer administrative rate limiting,
//! input validation into [`carozo`] domain aggregates, audit trail
//! persistence, discovery scope refresh, signing-key lifecycle transitions,
//! TLS certificate inspection and rotation, and readiness probes. Both HTTP
//! JSON handlers in [`crate::admin_service`] and gRPC handlers in
//! [`crate::admin_grpc`] share this single orchestration boundary without
//! duplicating domain validation or audit logic.
//!
//! # Security invariant
//!
//! Every administrative operation enforces per-peer rate limiting and
//! constant-time Bearer token verification via [`AdminControl::authorize`]
//! before mutating or disclosing state. [`AdminError`] carries only closed
//! static codes and never echoes attacker-supplied strings, filesystem paths,
//! or secret material. Every [`carozo::Decision`] audit trail is persisted
//! through [`diagnostics::persist_decision`], and no synchronous lock guard is
//! held across an `.await` point.

mod drafts;
mod token_ring;

use core::fmt;
use core::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};

use carozo::{
    AdminAuditCaps, AdminClientStatusCaps, AdminClientsCaps, AdminLockoutCaps, AdminPrincipalsCaps,
    AdminTokenHash, AdminTrustedIssuersCaps, AuditEvent, AuditPage, AuditQuery, AuditTrail, Client,
    ClientId, ClientPublicKeySet, ClientPutResult, ClientStatus, ClientStatusUpdateResult,
    ClientWriteOutcome, Deletion, JwksUpdateOutcome, KeyId, KeyRingError, Lifetime,
    MAX_CLIENT_JWKS_BYTES, MAX_LIST_LIMIT, Outcome, PasskeyCredentialId, Principal,
    PrincipalFactors, PrincipalId, PrincipalName, PrincipalPutResult, PrincipalWriteOutcome,
    RateLimitSurface, Secret, Timestamp, TrustedIssuer, TrustedIssuerId, TrustedIssuerPutResult,
    TrustedIssuerWriteOutcome, clear_lockout, delete_client, delete_passkey, delete_principal,
    delete_totp, delete_trusted_issuer, get_client, get_principal, get_trusted_issuer,
    list_clients, list_factors, list_principals, list_trusted_issuers, put_client, put_principal,
    put_trusted_issuer, query_audit, register_client, register_principal, register_trusted_issuer,
    set_client_status, update_client_jwks,
};
use tokio::sync::Mutex as AsyncMutex;

pub use self::drafts::{
    ClientDraft, DelegationPolicyDraft, IdJagTargetDraft, MAX_ACCESS_TOKEN_LIFETIME_SECONDS,
    PrincipalDraft, PrincipalPutDraft, SubjectMatchDraft, TrustedIssuerDraft,
};
pub use self::token_ring::{AdminTokenReloadError, AdminTokenRing};

use crate::certificate::CertificateMetadata;
use crate::composition::Adapters;
use crate::config::{Config, FilesTlsConfig, TlsConfig};
use crate::diagnostics;
use crate::http_util::RateLimitAuditCoalescer;
use crate::keys::{FileKeys, FileKeysSnapshot, ReloadError};
use crate::metrics::Metrics;
use crate::mtls::{MtlsTrust, StagedMtlsReload};
use crate::postgres::KeySyncError;
use crate::rate_limit::{RateLimitVerdict, RateLimiter};
use crate::service::{KeyReloadError, Routes};
use crate::tls::Tls;
use crate::tls_internal::InternalPki;

/// Closed administrative failure channel returned by [`AdminControl`].
///
/// # Security invariant
///
/// Every variant carries only closed static string literals or integer bounds.
/// No variant can hold attacker-supplied input, filesystem paths, database
/// diagnostics, or secret material, so transport adapters can surface
/// [`AdminError::code`] directly to clients without risking data leakage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminError {
    /// Per-peer administrative request quota is exhausted.
    RateLimited {
        /// Minimum whole seconds the peer must wait before retrying.
        retry_after_secs: u64,
    },
    /// Administrative Bearer authentication failed or was omitted.
    Unauthorized,
    /// Caller supplied an invalid identifier, query filter, or domain payload.
    InvalidArgument(&'static str),
    /// Named client, principal, factor, or signing key does not exist.
    NotFound,
    /// Client identifier, principal identity, or signing key already exists.
    AlreadyExists,
    /// Resource state forbids the requested mutation or lifecycle transition.
    FailedPrecondition(&'static str),
    /// Caller supplied a payload larger than the configured domain ceiling.
    PayloadTooLarge,
    /// Backing store, key publication, or TLS bootstrap is unavailable.
    Unavailable(&'static str),
}

impl AdminError {
    /// Returns the closed machine-readable error code for this failure.
    ///
    /// # Security invariant
    ///
    /// Always returns a compile-time static ASCII identifier containing zero
    /// attacker-controlled bytes and zero secret material.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            AdminError::RateLimited { .. } => "temporarily_unavailable",
            AdminError::Unauthorized => "unauthorized",
            AdminError::InvalidArgument(code)
            | AdminError::FailedPrecondition(code)
            | AdminError::Unavailable(code) => code,
            AdminError::NotFound => "not_found",
            AdminError::AlreadyExists => "already_exists",
            AdminError::PayloadTooLarge => "payload_too_large",
        }
    }
}

impl fmt::Display for AdminError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdminError::RateLimited { retry_after_secs } => {
                write!(
                    formatter,
                    "administrative rate limit exceeded; retry after {retry_after_secs}s"
                )
            }
            AdminError::Unauthorized => formatter.write_str("administrative authentication failed"),
            AdminError::InvalidArgument(code) => {
                write!(formatter, "invalid administrative argument: {code}")
            }
            AdminError::NotFound => formatter.write_str("administrative resource not found"),
            AdminError::AlreadyExists => {
                formatter.write_str("administrative resource already exists")
            }
            AdminError::FailedPrecondition(code) => {
                write!(formatter, "administrative precondition failed: {code}")
            }
            AdminError::PayloadTooLarge => {
                formatter.write_str("administrative payload exceeds maximum allowed size")
            }
            AdminError::Unavailable(code) => {
                write!(formatter, "administrative capability unavailable: {code}")
            }
        }
    }
}

impl std::error::Error for AdminError {}

/// Keyset-paginated administrative list result.
///
/// # Security invariant
///
/// Holds only bounded page entries returned by a single core list call and an
/// optional opaque next-page cursor derived from the final item identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Page<T, C> {
    /// Domain records returned in this page.
    pub items: Vec<T>,
    /// Inclusive cursor of the last returned item when the page reached the
    /// requested limit.
    pub next_cursor: Option<C>,
}

/// Reloadable `[tls]` and `[keys]` settings shared between [`AdminControl`] and
/// the `SIGHUP` configuration reloader.
///
/// # Security invariant
///
/// Holds only filesystem paths, the development fixture opt-in flag, and the
/// key retention duration, never private key material. Reads and writes acquire
/// a brief synchronous lock with zero I/O inside the lock.
#[derive(Clone)]
pub struct AdminReloadConfig {
    state: Arc<RwLock<AdminReloadSnapshot>>,
}

/// Immutable snapshot of reloadable `[tls]` and `[keys]` settings.
#[derive(Clone)]
struct AdminReloadSnapshot {
    tls_files: Option<FilesTlsConfig>,
    keys_directory: PathBuf,
    accept_fixture_key: bool,
    max_token_lifetime: Lifetime,
}

impl AdminReloadConfig {
    /// Constructs a reloadable configuration handle from startup `config`.
    fn from_config(config: &Config) -> AdminReloadConfig {
        let tls_files = match config.tls() {
            TlsConfig::Files(files) => Some(files.clone()),
            TlsConfig::Internal(_) | TlsConfig::Acme(_) => None,
        };
        AdminReloadConfig {
            state: Arc::new(RwLock::new(AdminReloadSnapshot {
                tls_files,
                keys_directory: config.keys().directory().to_path_buf(),
                accept_fixture_key: config.keys().accept_fixture_key(),
                max_token_lifetime: config.longest_token_lifetime(),
            })),
        }
    }

    /// Updates the `[keys]` directory, fixture opt-in flag, and key retention
    /// floor after a successful `SIGHUP` key reload.
    pub fn update_keys(
        &self,
        keys_directory: PathBuf,
        accept_fixture_key: bool,
        max_token_lifetime: Lifetime,
    ) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        guard.keys_directory = keys_directory;
        guard.accept_fixture_key = accept_fixture_key;
        guard.max_token_lifetime = max_token_lifetime;
    }

    /// Updates the `[tls]` file paths after a successful `SIGHUP` certificate
    /// reload in `files` mode.
    pub fn update_tls_files(&self, tls_files: FilesTlsConfig) {
        let mut guard = self.state.write().unwrap_or_else(PoisonError::into_inner);
        guard.tls_files = Some(tls_files);
    }

    /// Clones the current reloadable configuration snapshot without holding the
    /// lock across callers or `.await` points.
    fn snapshot(&self) -> AdminReloadSnapshot {
        self.state
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Closed TLS reload capability carried by [`AdminControl`].
///
/// Couples the configured TLS mode with its reload handle so `Files` and `Acme`
/// modes cannot hold an [`InternalPki`] handle.
#[derive(Clone)]
enum TlsReloadMode {
    Files,
    Internal(Arc<InternalPki>),
    InternalUnattached,
    Acme,
}

impl TlsReloadMode {
    fn from_config(config: &TlsConfig) -> Self {
        match config {
            TlsConfig::Files(_) => TlsReloadMode::Files,
            TlsConfig::Internal(_) => TlsReloadMode::InternalUnattached,
            TlsConfig::Acme(_) => TlsReloadMode::Acme,
        }
    }

    const fn mode_name(&self) -> &'static str {
        match self {
            TlsReloadMode::Files => "files",
            TlsReloadMode::Internal(_) | TlsReloadMode::InternalUnattached => "internal",
            TlsReloadMode::Acme => "acme",
        }
    }
}

/// Transport-neutral administrative control plane shared by REST and gRPC
/// adapters on the isolated `[admin]` listener.
///
/// # Security invariant
///
/// Encapsulates [`AdminTokenRing`], [`RateLimiter`], capability [`Adapters`],
/// live signing keys, and TLS certificate handles behind explicit authorized
/// operations. Every mutating operation persists its [`AuditTrail`] before
/// returning, and no method exposes client secret hashes, Argon2id verifiers,
/// or private key material.
pub struct AdminControl {
    token_ring: AdminTokenRing,
    adapters: Adapters,
    public_routes: Arc<Routes>,
    file_keys: Arc<FileKeys>,
    tls: Tls,
    tls_reload: TlsReloadMode,
    tls_reload_lock: AsyncMutex<()>,
    mtls_trust: Option<MtlsTrust>,
    reload_config: AdminReloadConfig,
    rate_limiter: RateLimiter,
    rate_limit_audit_coalescer: RateLimitAuditCoalescer,
}

impl fmt::Debug for AdminControl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdminControl")
            .field("tls_mode", &self.tls_reload.mode_name())
            .field("mtls_trust_configured", &self.mtls_trust.is_some())
            .finish_non_exhaustive()
    }
}

impl AdminControl {
    /// Builds the administrative control plane bound to `token_hash`,
    /// `adapters`, `public_routes`, `file_keys`, `tls`, and startup `config`.
    ///
    /// # Security invariant
    ///
    /// Initializes the per-peer administrative rate limiter from `config` and
    /// records the startup TLS leaf expiration timestamp in metrics without
    /// exposing key material.
    #[must_use]
    pub fn new(
        token_hash: AdminTokenHash,
        adapters: Adapters,
        public_routes: Arc<Routes>,
        file_keys: Arc<FileKeys>,
        tls: Tls,
        config: &Config,
    ) -> AdminControl {
        if let Some(meta) = tls.metadata() {
            adapters
                .metrics()
                .set_tls_certificate_not_after(meta.not_after());
        }
        AdminControl {
            token_ring: AdminTokenRing::new(token_hash),
            adapters,
            public_routes,
            file_keys,
            tls,
            tls_reload: TlsReloadMode::from_config(config.tls()),
            tls_reload_lock: AsyncMutex::new(()),
            mtls_trust: None,
            reload_config: AdminReloadConfig::from_config(config),
            rate_limiter: RateLimiter::new(config.rate_limit().admin_requests_per_minute()),
            rate_limit_audit_coalescer: RateLimitAuditCoalescer::new(),
        }
    }

    /// Returns a cloned handle to the shared live administrative token ring
    /// used by `SIGHUP` reloaders.
    ///
    /// # Security invariant
    ///
    /// Exposes only atomic verification and replacement operations without
    /// disclosing digest bytes.
    #[must_use]
    pub fn token_ring(&self) -> AdminTokenRing {
        self.token_ring.clone()
    }

    /// Returns a cloned handle to the reloadable `[tls]` and `[keys]` settings
    /// synchronized by `SIGHUP` reloaders.
    ///
    /// # Security invariant
    ///
    /// Exposes only filesystem paths, the fixture opt-in flag, and the key
    /// retention duration, never private key material.
    #[must_use]
    pub fn reload_config(&self) -> AdminReloadConfig {
        self.reload_config.clone()
    }

    /// Attaches an embedded local PKI manager so
    /// [`AdminControl::reload_tls_certificate`] rotates the active leaf
    /// certificate immediately in `internal` mode.
    ///
    /// # Security invariant
    ///
    /// Only transitions `internal` TLS mode; `files` and `acme` modes ignore
    /// the handle so non-internal modes never retain an [`InternalPki`].
    #[must_use]
    pub fn with_internal_pki(mut self, pki: Arc<InternalPki>) -> Self {
        if matches!(
            self.tls_reload,
            TlsReloadMode::InternalUnattached | TlsReloadMode::Internal(_)
        ) {
            self.tls_reload = TlsReloadMode::Internal(pki);
        }
        self
    }

    /// Attaches the live mutual TLS trust manager so
    /// [`AdminControl::reload_tls_certificate`] validates and reloads general
    /// CA and SPIFFE trust bundles atomically alongside server leaf reloads.
    ///
    /// # Security invariant
    ///
    /// Retains only the atomic trust-bundle handle with zero private-key
    /// access.
    #[must_use]
    pub fn with_mtls_trust(mut self, trust: MtlsTrust) -> Self {
        self.mtls_trust = Some(trust);
        self
    }

    /// Reads the configured adapter clock once for an incoming request.
    ///
    /// # Security invariant
    ///
    /// Delegates to the single injected clock in [`Adapters`] so every
    /// decision and audit record in a request shares one timestamp.
    #[must_use]
    pub fn now(&self) -> Timestamp {
        self.adapters.now()
    }

    /// Returns the shared lock-free Prometheus metrics registry.
    ///
    /// # Security invariant
    ///
    /// Exposes only bounded, closed-label counters and gauges with zero
    /// credential or peer-address dimensions.
    #[must_use]
    pub fn metrics(&self) -> &Arc<Metrics> {
        self.adapters.metrics()
    }

    /// Renders all Prometheus `0.0.4` metric families including the live count
    /// of published signing verification keys.
    ///
    /// # Security invariant
    ///
    /// Emits only bounded metric families and never reads private key material
    /// or per-principal identifiers.
    #[must_use]
    pub fn render_prometheus_metrics(&self) -> String {
        let published_keys = self.file_keys.public_key_set().keys().len();
        self.adapters.metrics().render_prometheus(published_keys)
    }

    /// Reports whether the server is ready to serve traffic.
    ///
    /// Reuses the public readiness check, including the publication revisions
    /// and the writable primary in durable deployments.
    ///
    /// # Security invariant
    ///
    /// Only a new key publication requires signing a fixed probe message.
    pub async fn check_readiness(&self) -> bool {
        self.public_routes.is_ready().await
    }

    /// Enforces per-peer administrative rate limiting and constant-time Bearer
    /// token verification, persisting an audit record on refusal.
    ///
    /// # Security invariant
    ///
    /// Evaluates the per-peer rate limit before credential comparison so
    /// abusive peers are throttled early, verifies `bearer_token` in constant
    /// time against [`AdminTokenHash`], and persists
    /// [`AuditEvent::rate_limited`] or [`AuditEvent::admin_auth_failed`] on
    /// every denial.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::RateLimited`] when the peer exceeds its quota and
    /// [`AdminError::Unauthorized`] when the Bearer token is absent or invalid.
    pub async fn authorize(
        &self,
        peer_ip: IpAddr,
        bearer_token: Option<&Secret<String>>,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        if let RateLimitVerdict::Limited { retry_after_secs } =
            self.rate_limiter.check(peer_ip, now)
        {
            let mut trail = AuditTrail::empty();
            trail.push(AuditEvent::rate_limited(RateLimitSurface::Admin));
            if self
                .rate_limit_audit_coalescer
                .should_emit(peer_ip, now, retry_after_secs)
            {
                diagnostics::persist_audit(self.adapters.audit().as_ref(), now, trail).await;
            } else {
                self.adapters.metrics().record_audit_trail(&trail);
            }
            return Err(AdminError::RateLimited { retry_after_secs });
        }

        let authenticated = bearer_token.is_some_and(|token| self.token_ring.matches(token));
        if !authenticated {
            let mut trail = AuditTrail::empty();
            trail.push(AuditEvent::admin_auth_failed());
            diagnostics::persist_audit(self.adapters.audit().as_ref(), now, trail).await;
            return Err(AdminError::Unauthorized);
        }

        Ok(())
    }

    /// Registers a new OAuth 2.1 client and refreshes published discovery
    /// scopes on success.
    ///
    /// # Security invariant
    ///
    /// Validates `draft` through [`ClientDraft::into_domain`], persists the
    /// core [`AuditTrail`], and refreshes discovery metadata so advertised
    /// scopes stay consistent with registered clients.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] for invalid client fields,
    /// [`AdminError::AlreadyExists`] on duplicate identifiers, and
    /// [`AdminError::Unavailable`] when storage fails.
    pub async fn create_client(
        &self,
        draft: ClientDraft,
        now: Timestamp,
    ) -> Result<Client, AdminError> {
        let client = draft.into_domain()?;
        self.check_client_lifetime(&client)?;
        let caps = self.client_caps(now);
        let decision = register_client(&caps, client)
            .await
            .map_err(|_| AdminError::Unavailable("client_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(ClientWriteOutcome::Created(created)) => {
                if let Err(error) = self.public_routes.refresh_discovery_scopes().await {
                    tracing::warn!(
                        %error,
                        client_id = %created.id(),
                        "failed to refresh discovery scopes after registering client"
                    );
                }
                Ok(*created)
            }
            Outcome::Granted(ClientWriteOutcome::Duplicate) => Err(AdminError::AlreadyExists),
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Creates a new OAuth 2.1 client or replaces an existing one atomically,
    /// returning `(client, created)` and refreshing published discovery scopes.
    ///
    /// # Security invariant
    ///
    /// Validates `draft` through [`ClientDraft::into_domain`], persists the
    /// core [`AuditTrail`] (`admin_client_registered` on insert or
    /// `admin_client_updated` on update, plus `client_status_changed` after
    /// revoking active grants when persisting `ClientStatus::Suspended`), and
    /// refreshes discovery metadata.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] for invalid client fields and
    /// [`AdminError::Unavailable`] when storage fails.
    pub async fn put_client(
        &self,
        draft: ClientDraft,
        now: Timestamp,
    ) -> Result<(Client, bool), AdminError> {
        let client = draft.into_domain()?;
        self.check_client_lifetime(&client)?;
        let caps = self.client_caps(now);
        let decision = put_client(&caps, client)
            .await
            .map_err(|_| AdminError::Unavailable("client_store_unavailable"))?;
        let (stored, created) = match diagnostics::persist_decision(
            self.adapters.audit().as_ref(),
            now,
            decision,
        )
        .await
        {
            Outcome::Granted(ClientPutResult::Created(client)) => (*client, true),
            Outcome::Granted(ClientPutResult::Updated(client)) => (*client, false),
            Outcome::Granted(_) | Outcome::Denied(_) => {
                return Err(AdminError::InvalidArgument("invalid_request"));
            }
        };
        if let Err(error) = self.public_routes.refresh_discovery_scopes().await {
            tracing::warn!(
                %error,
                client_id = %stored.id(),
                "failed to refresh discovery scopes after putting client"
            );
        }
        Ok((stored, created))
    }

    /// Fetches one registered client by `id`.
    ///
    /// # Security invariant
    ///
    /// Reads through [`carozo::get_client`] and leaves secret redaction to
    /// transport view serializers.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`] when `id` is absent and
    /// [`AdminError::Unavailable`] when storage fails.
    pub async fn get_client(&self, id: ClientId, now: Timestamp) -> Result<Client, AdminError> {
        let caps = self.client_caps(now);
        match get_client(&caps, id).await {
            Ok(Some(client)) => Ok(client),
            Ok(None) => Err(AdminError::NotFound),
            Err(_) => Err(AdminError::Unavailable("client_store_unavailable")),
        }
    }

    /// Lists registered clients in deterministic keyset order.
    ///
    /// # Security invariant
    ///
    /// Rejects `limit == 0` or `limit > MAX_LIST_LIMIT` so callers cannot
    /// force unbounded scans or allocations.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] when `limit` is out of bounds
    /// and [`AdminError::Unavailable`] when storage fails.
    pub async fn list_clients(
        &self,
        after: Option<ClientId>,
        limit: u16,
        now: Timestamp,
    ) -> Result<Page<Client, ClientId>, AdminError> {
        if limit == 0 || limit > MAX_LIST_LIMIT {
            return Err(AdminError::InvalidArgument("invalid_query"));
        }
        let caps = self.client_caps(now);
        let items = list_clients(&caps, after, limit)
            .await
            .map_err(|_| AdminError::Unavailable("client_store_unavailable"))?;
        let next_cursor = (items.len() == usize::from(limit))
            .then(|| {
                items
                    .last()
                    .and_then(|client| client.registered_id().cloned())
            })
            .flatten();
        Ok(Page { items, next_cursor })
    }

    /// Deletes one registered client by `id` and refreshes published discovery
    /// scopes on success.
    ///
    /// # Security invariant
    ///
    /// Persists the core deletion [`AuditTrail`] and refreshes discovery
    /// metadata so scopes unique to the deleted client are no longer
    /// advertised.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`] when `id` does not exist and
    /// [`AdminError::Unavailable`] when storage fails.
    pub async fn delete_client(&self, id: ClientId, now: Timestamp) -> Result<(), AdminError> {
        let client_id = id.clone();
        let caps = self.client_caps(now);
        let decision = delete_client(&caps, id)
            .await
            .map_err(|_| AdminError::Unavailable("client_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(Deletion::Deleted) => {
                if let Err(error) = self.public_routes.refresh_discovery_scopes().await {
                    tracing::warn!(
                        %error,
                        %client_id,
                        "failed to refresh discovery scopes after deleting client"
                    );
                }
                Ok(())
            }
            Outcome::Granted(Deletion::Unknown) => Err(AdminError::NotFound),
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Replaces the public JWKS document of a `private_key_jwt` client and
    /// returns the updated client record.
    ///
    /// # Security invariant
    ///
    /// Enforces [`MAX_CLIENT_JWKS_BYTES`], validates UTF-8 and JWKS key
    /// invariants through [`ClientPublicKeySet::parse_jwks_json`], refuses
    /// clients that do not use `private_key_jwt`, and persists the core
    /// rotation [`AuditTrail`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::PayloadTooLarge`] when `jwks_json` exceeds
    /// [`MAX_CLIENT_JWKS_BYTES`], [`AdminError::InvalidArgument`] when the
    /// JWKS document is malformed, [`AdminError::NotFound`] when `id` is
    /// absent, [`AdminError::FailedPrecondition`] when `id` is not a
    /// `private_key_jwt` client, and [`AdminError::Unavailable`] when storage
    /// fails.
    pub async fn update_client_jwks(
        &self,
        id: ClientId,
        jwks_json: &[u8],
        now: Timestamp,
    ) -> Result<Client, AdminError> {
        if jwks_json.len() > MAX_CLIENT_JWKS_BYTES {
            return Err(AdminError::PayloadTooLarge);
        }
        let text = core::str::from_utf8(jwks_json)
            .map_err(|_| AdminError::InvalidArgument("invalid_jwks"))?;
        let keys = ClientPublicKeySet::parse_jwks_json(text)
            .map_err(|_| AdminError::InvalidArgument("invalid_jwks"))?;

        let caps = self.client_caps(now);
        let decision = update_client_jwks(&caps, id.clone(), keys)
            .await
            .map_err(|_| AdminError::Unavailable("client_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(JwksUpdateOutcome::Updated) => match get_client(&caps, id).await {
                Ok(Some(client)) => Ok(client),
                Ok(None) => Err(AdminError::NotFound),
                Err(_) => Err(AdminError::Unavailable("client_store_unavailable")),
            },
            Outcome::Granted(JwksUpdateOutcome::Unknown) => Err(AdminError::NotFound),
            Outcome::Granted(JwksUpdateOutcome::NotPrivateKeyJwt) => {
                Err(AdminError::FailedPrecondition("not_private_key_jwt"))
            }
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Updates a registered client's operational lifecycle status (`Active` or
    /// `Suspended`), atomically revoking active grants upon suspension and
    /// returning `(status, revoked_grants)`.
    ///
    /// # Security invariant
    ///
    /// Persists the core status-change [`AuditTrail`] and revokes active grants
    /// atomically when transitioning to `ClientStatus::Suspended`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`] when `id` does not exist and
    /// [`AdminError::Unavailable`] when client or grant storage fails.
    pub async fn set_client_status(
        &self,
        id: ClientId,
        status: ClientStatus,
        now: Timestamp,
    ) -> Result<(ClientStatus, u64), AdminError> {
        let caps = self.client_status_caps(now);
        let decision = set_client_status(&caps, id, status)
            .await
            .map_err(|_| AdminError::Unavailable("client_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(ClientStatusUpdateResult::Updated {
                status,
                revoked_grants,
            }) => Ok((status, revoked_grants)),
            Outcome::Granted(ClientStatusUpdateResult::Unknown) => Err(AdminError::NotFound),
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Registers a new external [`TrustedIssuer`] policy atomically.
    ///
    /// # Security invariant
    ///
    /// Validates `draft` through [`TrustedIssuerDraft::into_domain`] and
    /// persists the core [`AuditTrail`] before returning.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] for invalid fields,
    /// [`AdminError::AlreadyExists`] on duplicate identifier or issuer URL,
    /// and [`AdminError::Unavailable`] when storage fails.
    pub async fn create_trusted_issuer(
        &self,
        draft: TrustedIssuerDraft,
        now: Timestamp,
    ) -> Result<TrustedIssuer, AdminError> {
        let issuer = draft.into_domain()?;
        let caps = self.trusted_issuer_caps(now);
        let decision = register_trusted_issuer(&caps, issuer)
            .await
            .map_err(|_| AdminError::Unavailable("trusted_issuer_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(TrustedIssuerWriteOutcome::Created(created)) => Ok(*created),
            Outcome::Granted(TrustedIssuerWriteOutcome::Duplicate) => {
                Err(AdminError::AlreadyExists)
            }
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Creates a new external [`TrustedIssuer`] policy or replaces an existing
    /// one atomically, returning `(issuer, created)`.
    ///
    /// # Security invariant
    ///
    /// Validates `draft` through [`TrustedIssuerDraft::into_domain`], rejects
    /// `issuer_url` conflicts across distinct identifiers, and persists the
    /// core [`AuditTrail`] before returning.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] for invalid fields,
    /// [`AdminError::AlreadyExists`] when `issuer_url` conflicts with another
    /// registered issuer, and [`AdminError::Unavailable`] when storage fails.
    pub async fn put_trusted_issuer(
        &self,
        draft: TrustedIssuerDraft,
        now: Timestamp,
    ) -> Result<(TrustedIssuer, bool), AdminError> {
        let issuer = draft.into_domain()?;
        let caps = self.trusted_issuer_caps(now);
        let decision = put_trusted_issuer(&caps, issuer)
            .await
            .map_err(|_| AdminError::Unavailable("trusted_issuer_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(TrustedIssuerPutResult::Created(created)) => Ok((*created, true)),
            Outcome::Granted(TrustedIssuerPutResult::Updated(updated)) => Ok((*updated, false)),
            Outcome::Granted(TrustedIssuerPutResult::IssuerUrlConflict) => {
                Err(AdminError::AlreadyExists)
            }
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Fetches one registered external [`TrustedIssuer`] by exact `id`.
    ///
    /// # Security invariant
    ///
    /// Reads only non-secret public verification configuration through
    /// [`carozo::get_trusted_issuer`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`] when `id` is absent and
    /// [`AdminError::Unavailable`] when storage fails.
    pub async fn get_trusted_issuer(
        &self,
        id: TrustedIssuerId,
        now: Timestamp,
    ) -> Result<TrustedIssuer, AdminError> {
        let caps = self.trusted_issuer_caps(now);
        match get_trusted_issuer(&caps, id).await {
            Ok(Some(issuer)) => Ok(issuer),
            Ok(None) => Err(AdminError::NotFound),
            Err(_) => Err(AdminError::Unavailable("trusted_issuer_store_unavailable")),
        }
    }

    /// Lists registered external [`TrustedIssuer`] policies in ascending
    /// keyset order.
    ///
    /// # Security invariant
    ///
    /// Rejects `limit == 0` or `limit > MAX_LIST_LIMIT` to bound scan size and
    /// memory usage.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] when `limit` is out of bounds
    /// and [`AdminError::Unavailable`] when storage fails.
    pub async fn list_trusted_issuers(
        &self,
        after: Option<TrustedIssuerId>,
        limit: u16,
        now: Timestamp,
    ) -> Result<Page<TrustedIssuer, TrustedIssuerId>, AdminError> {
        if limit == 0 || limit > MAX_LIST_LIMIT {
            return Err(AdminError::InvalidArgument("invalid_query"));
        }
        let caps = self.trusted_issuer_caps(now);
        let items = list_trusted_issuers(&caps, after, limit)
            .await
            .map_err(|_| AdminError::Unavailable("trusted_issuer_store_unavailable"))?;
        let next_cursor = (items.len() == usize::from(limit))
            .then(|| items.last().map(|issuer| issuer.id().clone()))
            .flatten();
        Ok(Page { items, next_cursor })
    }

    /// Deletes one registered external [`TrustedIssuer`] policy by `id`.
    ///
    /// # Security invariant
    ///
    /// Persists the core deletion [`AuditTrail`] before returning.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`] when `id` does not exist and
    /// [`AdminError::Unavailable`] when storage fails.
    pub async fn delete_trusted_issuer(
        &self,
        id: TrustedIssuerId,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        let caps = self.trusted_issuer_caps(now);
        let decision = delete_trusted_issuer(&caps, id)
            .await
            .map_err(|_| AdminError::Unavailable("trusted_issuer_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(Deletion::Deleted) => Ok(()),
            Outcome::Granted(Deletion::Unknown) => Err(AdminError::NotFound),
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Registers a new principal and its Argon2id password verifier.
    ///
    /// # Security invariant
    ///
    /// Validates `draft` through [`PrincipalDraft::into_domain`], persists the
    /// core [`AuditTrail`], and returns only the non-secret [`Principal`]
    /// identity without the verifier.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] for malformed fields or
    /// verifiers, [`AdminError::AlreadyExists`] on duplicate subject or name,
    /// and [`AdminError::Unavailable`] when storage fails.
    pub async fn create_principal(
        &self,
        draft: PrincipalDraft,
        now: Timestamp,
    ) -> Result<Principal, AdminError> {
        let (principal, verifier) = draft.into_domain()?;
        let caps = self.principal_caps(now);
        let decision = register_principal(&caps, principal, verifier)
            .await
            .map_err(|_| AdminError::Unavailable("principal_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(PrincipalWriteOutcome::Created(created)) => Ok(created),
            Outcome::Granted(PrincipalWriteOutcome::Duplicate) => Err(AdminError::AlreadyExists),
            Outcome::Granted(PrincipalWriteOutcome::InvalidVerifier) => {
                Err(AdminError::InvalidArgument("invalid_verifier"))
            }
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Creates a new principal or updates an existing principal atomically,
    /// returning `(principal, created)`.
    ///
    /// Omitting `verifier` in `draft` preserves the existing Argon2id password
    /// verifier on update while failing with `verifier_required` on insert.
    ///
    /// # Security invariant
    ///
    /// Validates `draft` through [`PrincipalPutDraft::into_domain`], persists
    /// the core [`AuditTrail`] (`admin_principal_registered` on insert or
    /// `admin_principal_updated` on update), preserves enrolled multi-factor
    /// credentials on update, and returns only the non-secret [`Principal`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] for invalid fields, missing
    /// initial verifier (`verifier_required`), or unusable Argon2id parameters
    /// (`invalid_verifier`), [`AdminError::AlreadyExists`] on sign-in name
    /// conflict, and [`AdminError::Unavailable`] when storage fails.
    pub async fn put_principal(
        &self,
        draft: PrincipalPutDraft,
        now: Timestamp,
    ) -> Result<(Principal, bool), AdminError> {
        let (principal, verifier) = draft.into_domain()?;
        let caps = self.principal_caps(now);
        let decision = put_principal(&caps, principal, verifier)
            .await
            .map_err(|_| AdminError::Unavailable("principal_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(PrincipalPutResult::Created(created)) => Ok((created, true)),
            Outcome::Granted(PrincipalPutResult::Updated(updated)) => Ok((updated, false)),
            Outcome::Granted(PrincipalPutResult::NameConflict) => Err(AdminError::AlreadyExists),
            Outcome::Granted(PrincipalPutResult::VerifierRequired) => {
                Err(AdminError::InvalidArgument("verifier_required"))
            }
            Outcome::Granted(PrincipalPutResult::InvalidVerifier) => {
                Err(AdminError::InvalidArgument("invalid_verifier"))
            }
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Fetches one registered principal by `id`.
    ///
    /// # Security invariant
    ///
    /// Returns only [`Principal`] identity and profile metadata, never
    /// password verifiers or MFA secrets.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`] when `id` is absent and
    /// [`AdminError::Unavailable`] when storage fails.
    pub async fn get_principal(
        &self,
        id: PrincipalId,
        now: Timestamp,
    ) -> Result<Principal, AdminError> {
        let caps = self.principal_caps(now);
        match get_principal(&caps, id).await {
            Ok(Some(principal)) => Ok(principal),
            Ok(None) => Err(AdminError::NotFound),
            Err(_) => Err(AdminError::Unavailable("principal_store_unavailable")),
        }
    }

    /// Lists registered principals in deterministic keyset order.
    ///
    /// # Security invariant
    ///
    /// Rejects `limit == 0` or `limit > MAX_LIST_LIMIT` to bound scan size and
    /// memory usage.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] when `limit` is out of bounds
    /// and [`AdminError::Unavailable`] when storage fails.
    pub async fn list_principals(
        &self,
        after: Option<PrincipalId>,
        limit: u16,
        now: Timestamp,
    ) -> Result<Page<Principal, PrincipalId>, AdminError> {
        if limit == 0 || limit > MAX_LIST_LIMIT {
            return Err(AdminError::InvalidArgument("invalid_query"));
        }
        let caps = self.principal_caps(now);
        let items = list_principals(&caps, after, limit)
            .await
            .map_err(|_| AdminError::Unavailable("principal_store_unavailable"))?;
        let next_cursor = (items.len() == usize::from(limit))
            .then(|| items.last().map(|principal| principal.id().clone()))
            .flatten();
        Ok(Page { items, next_cursor })
    }

    /// Deletes one registered principal by `id`.
    ///
    /// # Security invariant
    ///
    /// Persists the core deletion [`AuditTrail`] before returning.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`] when `id` does not exist and
    /// [`AdminError::Unavailable`] when storage fails.
    pub async fn delete_principal(
        &self,
        id: PrincipalId,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        let caps = self.principal_caps(now);
        let decision = delete_principal(&caps, id)
            .await
            .map_err(|_| AdminError::Unavailable("principal_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(Deletion::Deleted) => Ok(()),
            Outcome::Granted(Deletion::Unknown) => Err(AdminError::NotFound),
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Returns non-secret metadata that describes the enrolled MFA factors of
    /// a principal.
    ///
    /// # Security invariant
    ///
    /// Persists the core [`AuditTrail`] and returns only non-secret TOTP and
    /// passkey summaries.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`] when `id` does not exist and
    /// [`AdminError::Unavailable`] when storage fails.
    pub async fn list_factors(
        &self,
        id: PrincipalId,
        now: Timestamp,
    ) -> Result<PrincipalFactors, AdminError> {
        let caps = self.principal_caps(now);
        let decision = list_factors(&caps, id)
            .await
            .map_err(|_| AdminError::Unavailable("principal_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(Some(factors)) => Ok(factors),
            Outcome::Granted(None) => Err(AdminError::NotFound),
            Outcome::Denied(_) => Err(AdminError::InvalidArgument("invalid_request")),
        }
    }

    /// Removes one enrolled WebAuthn passkey from principal `id`.
    ///
    /// # Security invariant
    ///
    /// Persists the core passkey removal [`AuditTrail`] before returning.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`] when the principal or passkey does not
    /// exist and [`AdminError::Unavailable`] when storage fails.
    pub async fn delete_passkey(
        &self,
        id: PrincipalId,
        credential_id: PasskeyCredentialId,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        let caps = self.principal_caps(now);
        let decision = delete_passkey(&caps, id, credential_id)
            .await
            .map_err(|_| AdminError::Unavailable("principal_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(Deletion::Deleted) => Ok(()),
            Outcome::Granted(Deletion::Unknown) => Err(AdminError::NotFound),
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Disables TOTP and removes remaining recovery codes for principal `id`.
    ///
    /// # Security invariant
    ///
    /// Persists the core TOTP removal [`AuditTrail`] before returning.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`] when the principal or TOTP enrollment
    /// does not exist and [`AdminError::Unavailable`] when storage fails.
    pub async fn delete_totp(&self, id: PrincipalId, now: Timestamp) -> Result<(), AdminError> {
        let caps = self.principal_caps(now);
        let decision = delete_totp(&caps, id)
            .await
            .map_err(|_| AdminError::Unavailable("principal_store_unavailable"))?;
        match diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await {
            Outcome::Granted(Deletion::Deleted) => Ok(()),
            Outcome::Granted(Deletion::Unknown) => Err(AdminError::NotFound),
            Outcome::Granted(_) | Outcome::Denied(_) => {
                Err(AdminError::InvalidArgument("invalid_request"))
            }
        }
    }

    /// Clears the failed sign-in attempt lockout for `name`.
    ///
    /// # Security invariant
    ///
    /// Persists the core lockout-clearance [`AuditTrail`] before returning.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::Unavailable`] when the attempt limiter fails.
    pub async fn clear_lockout(
        &self,
        name: PrincipalName,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        let caps = AdminLockoutCaps {
            attempts: self.adapters.attempts().as_ref(),
        };
        let decision = clear_lockout(&caps, name)
            .await
            .map_err(|_| AdminError::Unavailable("attempt_store_unavailable"))?;
        let _ = diagnostics::persist_decision(self.adapters.audit().as_ref(), now, decision).await;
        Ok(())
    }

    /// Returns an owned atomic snapshot of the active signing key ring.
    ///
    /// # Security invariant
    ///
    /// Clones only non-secret key identifiers, algorithms, and lifecycle
    /// timestamps; no lock guard or private key material leaves this call.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::Unavailable`] if the local keys cannot match
    /// the current durable publication.
    pub async fn list_keys(&self) -> Result<FileKeysSnapshot, AdminError> {
        self.public_routes
            .sync_publication()
            .await
            .map_err(|_| AdminError::Unavailable("signing_publication"))?;
        Ok(self.file_keys.snapshot())
    }

    /// Stages a new signing key file named `kid` into the live key ring.
    ///
    /// # Security invariant
    ///
    /// Delegates file mode checks, thumbprint verification, and atomic
    /// publication to [`Routes::stage_key`], persists
    /// [`AuditEvent::admin_key_staged`], and returns only the non-secret
    /// [`FileKeysSnapshot`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`], [`AdminError::AlreadyExists`],
    /// [`AdminError::FailedPrecondition`], or [`AdminError::Unavailable`]
    /// according to the key-ring and store validation outcome.
    pub async fn stage_key(
        &self,
        kid: KeyId,
        now: Timestamp,
    ) -> Result<FileKeysSnapshot, AdminError> {
        let cfg = self.reload_config.snapshot();
        self.public_routes
            .stage_key(
                &self.file_keys,
                &cfg.keys_directory,
                &kid,
                cfg.accept_fixture_key,
                now,
                cfg.max_token_lifetime,
            )
            .await
            .map_err(|error| map_key_reload_error(&error))?;
        let mut trail = AuditTrail::empty();
        trail.push(AuditEvent::admin_key_staged(&kid));
        diagnostics::persist_audit(self.adapters.audit().as_ref(), now, trail).await;
        Ok(self.file_keys.snapshot())
    }

    /// Promotes a staged signing key named `kid` to active signing duty.
    ///
    /// # Security invariant
    ///
    /// Atomically transitions the previous active key to verify-only retention
    /// through [`Routes::promote_key`] and persists
    /// [`AuditEvent::admin_key_promoted`] before returning the updated
    /// snapshot.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`], [`AdminError::InvalidArgument`],
    /// [`AdminError::FailedPrecondition`], or [`AdminError::Unavailable`] when
    /// the key cannot be promoted.
    pub async fn promote_key(
        &self,
        kid: KeyId,
        now: Timestamp,
    ) -> Result<FileKeysSnapshot, AdminError> {
        let cfg = self.reload_config.snapshot();
        self.public_routes
            .promote_key(&self.file_keys, &kid, now, cfg.max_token_lifetime)
            .await
            .map_err(|error| map_key_reload_error(&error))?;
        let mut trail = AuditTrail::empty();
        trail.push(AuditEvent::admin_key_promoted(&kid));
        diagnostics::persist_audit(self.adapters.audit().as_ref(), now, trail).await;
        Ok(self.file_keys.snapshot())
    }

    /// Retires a verify-only signing key named `kid` after its retention
    /// window has elapsed.
    ///
    /// # Security invariant
    ///
    /// Refuses to retire the active key or any verify-only key whose retention
    /// deadline has not elapsed, and persists
    /// [`AuditEvent::admin_key_retired`] on success.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::NotFound`], [`AdminError::FailedPrecondition`],
    /// [`AdminError::InvalidArgument`], or [`AdminError::Unavailable`] when
    /// the key cannot be retired.
    pub async fn retire_key(
        &self,
        kid: KeyId,
        now: Timestamp,
    ) -> Result<FileKeysSnapshot, AdminError> {
        let cfg = self.reload_config.snapshot();
        self.public_routes
            .retire_key(&self.file_keys, &kid, now, cfg.max_token_lifetime)
            .await
            .map_err(|error| map_key_reload_error(&error))?;
        let mut trail = AuditTrail::empty();
        trail.push(AuditEvent::admin_key_retired(&kid));
        diagnostics::persist_audit(self.adapters.audit().as_ref(), now, trail).await;
        Ok(self.file_keys.snapshot())
    }

    /// Queries persisted security audit events matching `query`.
    ///
    /// # Security invariant
    ///
    /// Bounded pagination and filter invariants are enforced by [`AuditQuery`]
    /// and [`carozo::query_audit`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::Unavailable`] when the audit sink cannot serve
    /// the query.
    pub async fn query_audit(&self, query: AuditQuery) -> Result<AuditPage, AdminError> {
        let caps = AdminAuditCaps {
            audit: self.adapters.audit().as_ref(),
        };
        query_audit(&caps, query)
            .await
            .map_err(|_| AdminError::Unavailable("audit_store_unavailable"))
    }

    /// Returns non-secret metadata for the currently active TLS leaf
    /// certificate chain.
    ///
    /// # Security invariant
    ///
    /// Exposes only the SHA-256 fingerprint, validity window, and chain length
    /// without touching private key bytes.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::Unavailable`] with code `"tls_bootstrap_pending"`
    /// while ACME cold start has not yet installed a certificate.
    pub fn get_tls_certificate(&self) -> Result<CertificateMetadata, AdminError> {
        self.tls
            .metadata()
            .ok_or(AdminError::Unavailable("tls_bootstrap_pending"))
    }

    /// Reloads or rotates the active TLS certificate and any attached mutual
    /// TLS trust bundles according to the configured TLS mode.
    ///
    /// # Security invariant
    ///
    /// Executes filesystem and cryptographic validation inside one blocking
    /// task as a staged all-or-nothing transition. Stages mutual TLS trust
    /// bundles before touching `[tls]`, drops staged trust bundles if `[tls]`
    /// fails, commits atomically only after every validation step succeeds,
    /// updates Prometheus metrics, and persists the corresponding audit events.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminError::InvalidArgument`] with code
    /// `"invalid_mtls_trust_bundle"` when mutual TLS bundle validation fails,
    /// [`AdminError::InvalidArgument`] with code `"invalid_tls_certificate"`
    /// when server certificate reloading fails or is unsupported without
    /// `[mtls]`, [`AdminError::Unavailable`] with code
    /// `"tls_bootstrap_pending"` when ACME bootstrap has not installed a leaf
    /// yet, and [`AdminError::Unavailable`] when the blocking worker task fails
    /// to join.
    pub async fn reload_tls_certificate(
        &self,
        now: Timestamp,
    ) -> Result<CertificateMetadata, AdminError> {
        struct TlsReloadOutcome {
            metadata: CertificateMetadata,
            leaf_reloaded: bool,
            mtls_reloaded: bool,
        }

        enum TlsReloadFailure {
            InvalidMtlsTrustBundle,
            InvalidTlsCertificate,
            TlsBootstrapPending,
        }

        let _reload_guard = self.tls_reload_lock.lock().await;
        let tls = self.tls.clone();
        let tls_reload = self.tls_reload.clone();
        let tls_files = self.reload_config.snapshot().tls_files;
        let mtls_trust = self.mtls_trust.clone();
        let result =
            tokio::task::spawn_blocking(move || -> Result<TlsReloadOutcome, TlsReloadFailure> {
                let staged_mtls = match mtls_trust.as_ref() {
                    Some(trust) => Some(
                        trust
                            .begin_reload()
                            .map_err(|_| TlsReloadFailure::InvalidMtlsTrustBundle)?,
                    ),
                    None => None,
                };
                match tls_reload {
                    TlsReloadMode::Files => {
                        let files = tls_files.ok_or(TlsReloadFailure::InvalidTlsCertificate)?;
                        let metadata = tls
                            .reload_files_at(&files, now)
                            .map_err(|_| TlsReloadFailure::InvalidTlsCertificate)?;
                        let mtls_reloaded = staged_mtls.map(StagedMtlsReload::commit).is_some();
                        Ok(TlsReloadOutcome {
                            metadata,
                            leaf_reloaded: true,
                            mtls_reloaded,
                        })
                    }
                    TlsReloadMode::Internal(pki) => {
                        let pair = pki
                            .rotate_leaf(now)
                            .map_err(|_| TlsReloadFailure::InvalidTlsCertificate)?;
                        let metadata = tls
                            .install_pair(&pair, pki.leaf_key_path())
                            .map_err(|_| TlsReloadFailure::InvalidTlsCertificate)?;
                        let mtls_reloaded = staged_mtls.map(StagedMtlsReload::commit).is_some();
                        Ok(TlsReloadOutcome {
                            metadata,
                            leaf_reloaded: true,
                            mtls_reloaded,
                        })
                    }
                    TlsReloadMode::InternalUnattached => {
                        Err(TlsReloadFailure::InvalidTlsCertificate)
                    }
                    TlsReloadMode::Acme => {
                        let Some(staged) = staged_mtls else {
                            return Err(TlsReloadFailure::InvalidTlsCertificate);
                        };
                        let metadata = tls
                            .metadata()
                            .ok_or(TlsReloadFailure::TlsBootstrapPending)?;
                        let _ = staged.commit();
                        Ok(TlsReloadOutcome {
                            metadata,
                            leaf_reloaded: false,
                            mtls_reloaded: true,
                        })
                    }
                }
            })
            .await;
        match result {
            Ok(Ok(outcome)) => {
                let mut trail = AuditTrail::empty();
                if outcome.leaf_reloaded {
                    self.adapters
                        .metrics()
                        .record_tls_reload(outcome.metadata.not_after());
                    trail.push(AuditEvent::admin_tls_certificate_reloaded());
                }
                if outcome.mtls_reloaded {
                    self.adapters.metrics().record_mtls_trust_reload();
                    trail.push(AuditEvent::mtls_trust_bundles_reloaded());
                }
                diagnostics::persist_audit(self.adapters.audit().as_ref(), now, trail).await;
                Ok(outcome.metadata)
            }
            Ok(Err(TlsReloadFailure::InvalidMtlsTrustBundle)) => {
                self.adapters.metrics().record_mtls_trust_reload_error();
                Err(AdminError::InvalidArgument("invalid_mtls_trust_bundle"))
            }
            Ok(Err(TlsReloadFailure::InvalidTlsCertificate)) => {
                Err(AdminError::InvalidArgument("invalid_tls_certificate"))
            }
            Ok(Err(TlsReloadFailure::TlsBootstrapPending)) => {
                Err(AdminError::Unavailable("tls_bootstrap_pending"))
            }
            Err(_) => Err(AdminError::Unavailable("tls_reload_unavailable")),
        }
    }

    fn check_client_lifetime(&self, client: &Client) -> Result<(), AdminError> {
        let max_retention = self.reload_config.snapshot().max_token_lifetime;
        if !crate::clients::fits_retention(client, max_retention) {
            return Err(AdminError::InvalidArgument("invalid_lifetime"));
        }
        Ok(())
    }

    fn client_caps(&self, now: Timestamp) -> AdminClientsCaps<'_> {
        AdminClientsCaps {
            now,
            clients: self.adapters.client_lookup().as_ref(),
            admin: self.adapters.client_admin().as_ref(),
            grants: self.adapters.grants().as_ref(),
        }
    }

    fn client_status_caps(&self, now: Timestamp) -> AdminClientStatusCaps<'_> {
        AdminClientStatusCaps {
            now,
            admin: self.adapters.client_admin().as_ref(),
            grants: self.adapters.grants().as_ref(),
        }
    }

    fn trusted_issuer_caps(&self, now: Timestamp) -> AdminTrustedIssuersCaps<'_> {
        AdminTrustedIssuersCaps {
            now,
            issuers: self.adapters.trusted_issuers().as_ref(),
            admin: self.adapters.trusted_issuer_admin().as_ref(),
        }
    }

    fn principal_caps(&self, now: Timestamp) -> AdminPrincipalsCaps<'_> {
        AdminPrincipalsCaps {
            now,
            principals: self.adapters.principal_lookup().as_ref(),
            admin: self.adapters.principal_admin().as_ref(),
            totp: self.adapters.totp_store().as_ref(),
            passkeys: self.adapters.passkey_store().as_ref(),
            sessions: self.adapters.sessions().as_ref(),
            grants: self.adapters.grants().as_ref(),
        }
    }
}

/// Maps key-ring lifecycle, file, and store errors to closed [`AdminError`]
/// values without echoing filesystem paths or private material.
fn map_key_reload_error(error: &KeyReloadError) -> AdminError {
    match error {
        KeyReloadError::KeyRing(ReloadError::Capacity) => {
            AdminError::FailedPrecondition("key_capacity")
        }
        KeyReloadError::KeyRing(ReloadError::Key(_)) => {
            AdminError::InvalidArgument("invalid_key_file")
        }
        KeyReloadError::KeyRing(ReloadError::KeyMaterialMismatch { .. })
        | KeyReloadError::Store(KeySyncError::KeyMaterialMismatch { .. }) => {
            AdminError::FailedPrecondition("key_material_mismatch")
        }
        KeyReloadError::KeyRing(ReloadError::Ring(KeyRingError::DuplicateKeyId)) => {
            AdminError::AlreadyExists
        }
        KeyReloadError::KeyRing(ReloadError::Ring(KeyRingError::KeyAlreadyRetired))
        | KeyReloadError::Store(KeySyncError::KeyAlreadyRetired { .. }) => {
            AdminError::FailedPrecondition("key_already_retired")
        }
        KeyReloadError::KeyRing(ReloadError::Ring(KeyRingError::UnknownKey)) => {
            AdminError::NotFound
        }
        KeyReloadError::KeyRing(ReloadError::Ring(KeyRingError::CannotRetireActive)) => {
            AdminError::FailedPrecondition("cannot_retire_active_key")
        }
        KeyReloadError::KeyRing(ReloadError::Ring(KeyRingError::RetentionNotElapsed {
            ..
        })) => AdminError::FailedPrecondition("retention_not_elapsed"),
        KeyReloadError::KeyRing(ReloadError::Ring(_)) => {
            AdminError::InvalidArgument("invalid_key_transition")
        }
        KeyReloadError::Store(KeySyncError::Conflict) => {
            AdminError::FailedPrecondition("publication_changed")
        }
        KeyReloadError::Store(KeySyncError::NotStaged) => {
            AdminError::FailedPrecondition("key_not_staged")
        }
        KeyReloadError::Store(KeySyncError::CannotReactivateVerifyOnly { .. }) => {
            AdminError::FailedPrecondition("invalid_key_transition")
        }
        KeyReloadError::Store(KeySyncError::RetentionNotElapsed { .. }) => {
            AdminError::FailedPrecondition("retention_not_elapsed")
        }
        KeyReloadError::Store(_) | KeyReloadError::Publish(_) => {
            AdminError::Unavailable("key_store_unavailable")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admin_error_codes_are_closed_and_static() {
        assert_eq!(
            AdminError::RateLimited {
                retry_after_secs: 10
            }
            .code(),
            "temporarily_unavailable"
        );
        assert_eq!(AdminError::Unauthorized.code(), "unauthorized");
        assert_eq!(AdminError::NotFound.code(), "not_found");
        assert_eq!(AdminError::AlreadyExists.code(), "already_exists");
        assert_eq!(AdminError::PayloadTooLarge.code(), "payload_too_large");
        assert_eq!(
            AdminError::FailedPrecondition("retention_not_elapsed").code(),
            "retention_not_elapsed"
        );
        assert_eq!(
            AdminError::Unavailable("tls_bootstrap_pending").code(),
            "tls_bootstrap_pending"
        );
    }

    #[tokio::test]
    async fn admin_control_authorize_readiness_and_list_limits() {
        use core::net::Ipv4Addr;
        use std::path::Path;

        use carozo::{KeyDirectory, Signer};

        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let document = format!(
            r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8443"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{root}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{root}/fixtures/tls/dev-certificate.pem"
key = "{root}/fixtures/tls/dev-key.pem"
accept_fixture_key = true

[admin]
listen = "127.0.0.1:0"
token_verifier = "{root}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true

[rate_limit]
admin_requests_per_minute = 2
"#
        );
        let config = Config::parse(Path::new("admin-control-test.toml"), &document)
            .expect("fixture configuration parses");
        let token_hash = crate::admin_auth::load(config.admin().expect("admin table"))
            .expect("fixture admin token loads");
        let file_keys = Arc::new(FileKeys::load(config.keys()).expect("fixture keys load"));
        let directory: Arc<dyn KeyDirectory> = file_keys.clone();
        let signer: Arc<dyn Signer> = file_keys.clone();
        let now = Timestamp::from_millis(1_700_000_000_000);
        let adapters = Adapters::from_config(&config, || Timestamp::from_millis(1_700_000_000_000))
            .expect("adapters initialize");
        let public_routes = Arc::new(
            Routes::new(&config, directory, signer, adapters.clone())
                .await
                .expect("public routes initialize"),
        );
        let tls = Tls::load(config.tls()).expect("fixture TLS loads");
        let control =
            AdminControl::new(token_hash, adapters, public_routes, file_keys, tls, &config);

        assert!(control.check_readiness().await);
        assert!(matches!(control.tls_reload, TlsReloadMode::Files));
        assert!(format!("{control:?}").contains("files"));

        let peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        assert_eq!(
            control.authorize(peer, None, now).await,
            Err(AdminError::Unauthorized)
        );
        let valid = Secret::new("iam-dev-admin-token-for-local-testing".to_owned());
        assert_eq!(control.authorize(peer, Some(&valid), now).await, Ok(()));
        for _ in 0..5 {
            assert!(matches!(
                control.authorize(peer, Some(&valid), now).await,
                Err(AdminError::RateLimited { .. })
            ));
        }
        let audit_page = control
            .query_audit(AuditQuery::default())
            .await
            .expect("audit query succeeds");
        let rate_limited_count = audit_page
            .records
            .iter()
            .filter(|r| r.event == carozo::AuditEventKind::RateLimited.as_str())
            .count();
        assert_eq!(
            rate_limited_count, 1,
            "repeated admin 429s in one window must coalesce to one audit record"
        );

        assert_eq!(
            control.list_clients(None, 0, now).await,
            Err(AdminError::InvalidArgument("invalid_query"))
        );
        assert_eq!(
            control.list_principals(None, MAX_LIST_LIMIT + 1, now).await,
            Err(AdminError::InvalidArgument("invalid_query"))
        );
    }

    #[tokio::test]
    async fn reload_tls_certificate_enforces_two_way_rollback_and_acme_mtls_semantics() {
        use std::collections::BTreeMap;
        use std::fs;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt as _;
        use std::path::Path;

        use carozo::{AuditEventKind, AuditQuery, KeyDirectory, Signer};
        use persica_testkit::cert::mint_p256_certificate;

        use crate::mtls::MtlsTrustSpec;

        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let dir = std::env::temp_dir().join(format!(
            "iam-admin-control-mtls-reload-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let (cert_a, key_a) =
            mint_p256_certificate("2026-01-01T00:00:00Z", "2028-01-01T00:00:00Z").expect("cert A");
        let (cert_b, key_b) =
            mint_p256_certificate("2026-01-01T00:00:00Z", "2029-01-01T00:00:00Z").expect("cert B");
        let (ca_1, _) =
            mint_p256_certificate("2026-01-01T00:00:00Z", "2028-01-01T00:00:00Z").expect("ca 1");
        let (ca_2, _) =
            mint_p256_certificate("2026-01-01T00:00:00Z", "2029-01-01T00:00:00Z").expect("ca 2");

        let cert_path = dir.join("server.pem");
        let key_path = dir.join("server.key");
        let ca_path = dir.join("client-ca.pem");
        fs::write(&cert_path, &cert_a).expect("write cert A");
        fs::write(&key_path, &key_a).expect("write key A");
        #[cfg(unix)]
        fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600)).expect("chmod key A");
        fs::write(&ca_path, &ca_1).expect("write ca 1");

        // 2026-11-27T00:00:00Z
        fn fixed_now() -> Timestamp {
            Timestamp::from_millis(1_795_737_600_000)
        }
        let now = fixed_now();
        let files_doc = format!(
            r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8443"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{root}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
certificate = "{cert}"
key = "{key}"

[mtls]
listen = "127.0.0.1:0"
public_url = "https://mtls.example.test"
client_ca_certs = ["{ca}"]

[admin]
listen = "127.0.0.1:0"
token_verifier = "{root}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
"#,
            cert = cert_path.display(),
            key = key_path.display(),
            ca = ca_path.display(),
        );
        let files_cfg =
            Config::parse(Path::new("files-mtls.toml"), &files_doc).expect("files config parses");
        let token_hash =
            crate::admin_auth::load(files_cfg.admin().expect("admin")).expect("admin token loads");
        let file_keys = Arc::new(FileKeys::load(files_cfg.keys()).expect("keys load"));
        let directory: Arc<dyn KeyDirectory> = file_keys.clone();
        let signer: Arc<dyn Signer> = file_keys.clone();
        let adapters = Adapters::from_config(&files_cfg, fixed_now).expect("adapters build");
        let public_routes = Arc::new(
            Routes::new(&files_cfg, directory, signer, adapters.clone())
                .await
                .expect("routes build"),
        );
        let tls = Tls::load_at(files_cfg.tls(), now).expect("TLS loads");
        let fp_a = tls
            .metadata()
            .expect("active cert")
            .fingerprint_sha256()
            .to_owned();
        let mtls_trust = MtlsTrust::load(
            tls.clone(),
            MtlsTrustSpec::from_config(files_cfg.mtls().expect("mtls")),
        )
        .expect("mTLS trust loads");
        let control = AdminControl::new(
            token_hash.clone(),
            adapters.clone(),
            Arc::clone(&public_routes),
            Arc::clone(&file_keys),
            tls.clone(),
            &files_cfg,
        )
        .with_mtls_trust(mtls_trust.clone());

        // Direction 1 rollback: corrupt mTLS bundle + valid replacement leaf B.
        // Leaf must remain A, and failed mTLS reload metric must increment.
        fs::write(&cert_path, &cert_b).expect("write cert B");
        fs::write(&key_path, &key_b).expect("write key B");
        fs::write(&ca_path, "corrupt pem").expect("corrupt client CA");
        assert_eq!(
            control.reload_tls_certificate(now).await,
            Err(AdminError::InvalidArgument("invalid_mtls_trust_bundle"))
        );
        assert_eq!(
            tls.metadata().expect("leaf").fingerprint_sha256(),
            fp_a,
            "corrupt mTLS bundle must leave server leaf untouched"
        );
        assert!(
            adapters
                .metrics()
                .render_prometheus(0)
                .contains("persica_mtls_trust_bundle_reloads_total{outcome=\"failed\"} 1\n")
        );

        // Direction 2 rollback: valid replacement mTLS bundle (2 certs) + corrupt server cert.
        // Staged mTLS reload must be dropped without committing.
        fs::write(&ca_path, format!("{ca_1}\n{ca_2}")).expect("write 2 client CAs");
        fs::write(&cert_path, "corrupt server cert").expect("corrupt server cert");
        assert_eq!(
            control.reload_tls_certificate(now).await,
            Err(AdminError::InvalidArgument("invalid_tls_certificate"))
        );
        assert_eq!(
            mtls_trust.summary().general_ca_certs,
            1,
            "failed server leaf reload must roll back staged mTLS reload"
        );
        assert_eq!(tls.metadata().expect("leaf").fingerprint_sha256(), fp_a);

        // Both valid: commits both atomically and emits both audit events.
        fs::write(&cert_path, &cert_b).expect("restore cert B");
        let reloaded_meta = control
            .reload_tls_certificate(now)
            .await
            .expect("atomic reload succeeds");
        assert_ne!(reloaded_meta.fingerprint_sha256(), fp_a);
        assert_eq!(mtls_trust.summary().general_ca_certs, 2);
        let audit_page = adapters
            .audit()
            .query(AuditQuery::default())
            .await
            .expect("audit query");
        assert!(
            audit_page
                .records
                .iter()
                .any(|r| r.event == AuditEventKind::AdminTlsCertificateReloaded.as_str())
        );
        assert!(
            audit_page
                .records
                .iter()
                .any(|r| r.event == AuditEventKind::MtlsTrustBundlesReloaded.as_str())
        );

        // ACME mode semantics:
        let acme_doc = format!(
            r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://auth.example.test"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 86400
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{root}/fixtures/keys"
active = "es256-fixture"
accept_fixture_key = true

[tls]
mode = "acme"
directory_url = "https://acme.example.test/directory"
storage_dir = "{acme_dir}"
accept_terms_of_service = true

[admin]
listen = "127.0.0.1:0"
token_verifier = "{root}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
"#,
            acme_dir = dir.join("acme").display(),
        );
        let acme_cfg =
            Config::parse(Path::new("acme-mtls.toml"), &acme_doc).expect("acme config parses");
        let acme_tls = Tls::pending().expect("pending ACME TLS");
        let acme_adapters = Adapters::from_config(&acme_cfg, fixed_now).expect("acme adapters");
        let acme_without_mtls = AdminControl::new(
            token_hash.clone(),
            acme_adapters.clone(),
            Arc::clone(&public_routes),
            Arc::clone(&file_keys),
            acme_tls.clone(),
            &acme_cfg,
        );
        assert_eq!(
            acme_without_mtls.reload_tls_certificate(now).await,
            Err(AdminError::InvalidArgument("invalid_tls_certificate")),
            "ACME without [mtls] must preserve invalid_tls_certificate refusal"
        );

        // ACME with [mtls] while pending bootstrap returns tls_bootstrap_pending without committing.
        fs::write(&ca_path, &ca_1).expect("reset ca 1");
        let acme_mtls_trust = MtlsTrust::load(
            acme_tls.clone(),
            MtlsTrustSpec::new(vec![ca_path.clone()], BTreeMap::new(), false),
        )
        .expect("acme mTLS trust loads");
        let acme_with_mtls = AdminControl::new(
            token_hash,
            acme_adapters.clone(),
            public_routes,
            file_keys,
            acme_tls.clone(),
            &acme_cfg,
        )
        .with_mtls_trust(acme_mtls_trust.clone());

        fs::write(&ca_path, format!("{ca_1}\n{ca_2}")).expect("stage 2 CAs for acme");
        assert_eq!(
            acme_with_mtls.reload_tls_certificate(now).await,
            Err(AdminError::Unavailable("tls_bootstrap_pending"))
        );
        assert_eq!(
            acme_mtls_trust.summary().general_ca_certs,
            1,
            "pending ACME bootstrap must not commit staged mTLS reload"
        );

        // Install an ACME leaf pair, then reload_tls_certificate commits [mtls] without rotating leaf.
        let pair = crate::certificate::CertificatePair::load_at(files_cfg.tls(), now)
            .expect("load leaf pair for acme");
        let installed_meta = acme_tls
            .install_pair(&pair, &key_path)
            .expect("install leaf into acme tls");
        let acme_reloaded = acme_with_mtls
            .reload_tls_certificate(now)
            .await
            .expect("ACME with [mtls] and active leaf reloads mTLS trust");
        assert_eq!(
            acme_reloaded.fingerprint_sha256(),
            installed_meta.fingerprint_sha256()
        );
        assert_eq!(acme_mtls_trust.summary().general_ca_certs, 2);
        let acme_metrics = acme_adapters.metrics().render_prometheus(0);
        assert!(acme_metrics.contains("persica_tls_certificate_reloads_total 0\n"));
        assert!(
            acme_metrics
                .contains("persica_mtls_trust_bundle_reloads_total{outcome=\"succeeded\"} 1\n")
        );
        let acme_audit = acme_adapters
            .audit()
            .query(AuditQuery::default())
            .await
            .expect("acme audit");
        assert!(
            acme_audit
                .records
                .iter()
                .any(|r| r.event == AuditEventKind::MtlsTrustBundlesReloaded.as_str())
        );
        assert!(
            !acme_audit
                .records
                .iter()
                .any(|r| r.event == AuditEventKind::AdminTlsCertificateReloaded.as_str())
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
