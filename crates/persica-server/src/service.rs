//! The HTTP adapter: one request in, one response out.
//!
//! The adapter resolves the request against the fixed route table in
//! [`crate::router`], builds the answer for the route that it found from the
//! capabilities and cached documents that it holds, and records the result. It
//! performs no protocol decision, and it answers every request that reaches it,
//! so a handler cannot fail with an internal error that a client would read.
//!
//! # Security invariant
//!
//! A request body is read only through [`collect_body`], which refuses a body
//! above [`MAX_BODY_BYTES`] with `413` and bounds the read with
//! [`BODY_READ_TIMEOUT`], answering `408` and raising the close signal on a
//! stalled stream. [`Routes`] holds a narrowed [`EndpointConfig`] instead of
//! the full startup [`Config`], so request handlers cannot see filesystem
//! paths, TLS files, or entropy settings. Every JSON answer carries
//! `X-Content-Type-Options: nosniff`.
//!
//! The token route, the two metadata paths, and the key set route add the
//! cross-origin headers through [`cors::answer`], so a page on a registered
//! origin can read the answer and a page on any other origin cannot. The
//! authorization routes never call [`cors::answer`], because RFC 9700 section
//! 2.6 forbids a cross-origin read of the endpoint that a client reaches by
//! redirection.

use core::convert::Infallible;
use core::fmt;
use core::net::{IpAddr, Ipv4Addr};
use core::time::Duration;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Instant;

use bytes::Bytes;
use carozo::{
    ActiveSigningKey, AuditEvent, AuditTrail, AuthorizationDetailType, ClientAdmin,
    DiscoveryScopes, DiscoveryScopesError, ErrorCode, Fault, Issuer, KeyDirectory, KeyId, Lifetime,
    MAX_LIST_LIMIT, MetadataCaps, PortFuture, PresentedClientCert, ProtocolError, PublicKeySet,
    RateLimitSurface, Scope, Signer, SigningInput, Timestamp,
};
use http::header::{ALLOW, RETRY_AFTER};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper::body::Incoming;
use tokio::sync::{Mutex as AsyncMutex, Notify};

use crate::authorize;
use crate::composition::Adapters;
use crate::config::{Config, EndpointConfig, KeysConfig};
use crate::cors;
use crate::diagnostics;
use crate::discovery::{self, DiscoveryBody, PublishError};
use crate::http_util;
use crate::introspect;
use crate::keys::{
    FileKeys, KeySetBody, PreparedKeyReload, ReloadError, load_reload_files, load_stage_file,
};
use crate::logout;
use crate::metrics::{MetricRoute, MetricSurface, Metrics};
use crate::pages::{self, BrandingAssets};
use crate::par;
use crate::postgres::KeySyncError;
use crate::rate_limit::{RateLimitVerdict, RateLimiter};
use crate::revoke;
use crate::router::{self, Resolution, Route};
use crate::telemetry::{self, SpanContext, SpanRecord, TelemetryExporter};
use crate::token;
use crate::totp;
use crate::userinfo;
use crate::webauthn;

/// The largest request body that this server reads, in bytes.
///
/// The limit bounds the memory that one connection can claim and nothing more,
/// so it is larger than any form body that the protocol defines.
pub const MAX_BODY_BYTES: usize = 65_536;

/// How long one request body read can take, in seconds.
///
/// A token body is a form of a few hundred bytes, so even a slow link delivers
/// it well inside the deadline. The value is half the interval at which an idle
/// connection is probed, so a peer that stalls a body is closed before the
/// connection would be probed as idle.
pub const BODY_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// The exact body of a healthy answer.
const HEALTH_BODY: &[u8] = b"{\"status\":\"ok\"}";

/// The exact body of a ready answer in in-memory mode.
const READY_BODY: &[u8] = b"{\"status\":\"ready\",\"checks\":{\"signing\":\"ok\"}}";

/// The exact body of an unready answer in in-memory mode.
const UNREADY_BODY: &[u8] = b"{\"status\":\"unready\",\"checks\":{\"signing\":\"unavailable\"}}";

/// The exact body when both signing and the durable store are ready.
const READY_WITH_STORE_BODY: &[u8] =
    b"{\"status\":\"ready\",\"checks\":{\"signing\":\"ok\",\"store\":\"ok\"}}";

/// The exact body when signing is ready and the durable store is unavailable.
const UNREADY_STORE_BODY: &[u8] =
    b"{\"status\":\"unready\",\"checks\":{\"signing\":\"ok\",\"store\":\"unavailable\"}}";

/// The exact body when signing is unavailable and the durable store is ready.
const UNREADY_SIGNING_WITH_STORE_BODY: &[u8] =
    b"{\"status\":\"unready\",\"checks\":{\"signing\":\"unavailable\",\"store\":\"ok\"}}";

/// The exact body when both signing and the durable store are unavailable.
const UNREADY_BOTH_BODY: &[u8] =
    b"{\"status\":\"unready\",\"checks\":{\"signing\":\"unavailable\",\"store\":\"unavailable\"}}";

/// The message that the readiness probe signs.
///
/// The value is fixed, so the check reports whether the signer works and never
/// whether a clock or a request value changed. The signature itself is
/// discarded, because a client must not receive a signature over a message that
/// a client chose.
const READINESS_PROBE: &[u8] = b"persica readiness probe";

/// Why a request body could not be read.
///
/// # Security invariant
///
/// The type carries no part of the body, so an error message cannot echo
/// attacker-controlled text into a log or a response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyError {
    /// The body exceeds [`MAX_BODY_BYTES`].
    TooLarge,
    /// The body did not arrive within the deadline that the reader applied.
    Timeout,
    /// The body stream ended without a complete body.
    Unreadable,
}

impl fmt::Display for BodyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyError::TooLarge => {
                write!(formatter, "the request body exceeds {MAX_BODY_BYTES} bytes")
            }
            BodyError::Timeout => {
                formatter.write_str("the request body did not arrive within the read deadline")
            }
            BodyError::Unreadable => formatter.write_str("the request body could not be read"),
        }
    }
}

impl std::error::Error for BodyError {}

/// The signal that ends the connection which carried a request.
///
/// A route raises this value when a body does not arrive within the deadline,
/// so a peer that stalls a body cannot keep the connection alive after the
/// answer. The connection task watches this value and closes the connection
/// once the answer is written.
///
/// # Security invariant
///
/// The value is created once per connection and travels with the connection
/// task, so a request ends the connection that carried it and no other one. A
/// signal that no request raised never resolves, so holding this value cannot
/// end a connection that behaved.
#[derive(Clone, Debug, Default)]
pub struct CloseSignal(Arc<Notify>);

impl CloseSignal {
    /// Returns a signal that no request has raised.
    #[must_use]
    pub fn new() -> CloseSignal {
        CloseSignal::default()
    }

    /// Raises the signal, which ends the connection after the answer.
    ///
    /// The second and every later call changes nothing, so a request that
    /// raises the signal twice ends the connection once.
    pub fn raise(&self) {
        self.0.notify_one();
    }

    /// Resolves when a request raises the signal.
    pub async fn raised(&self) {
        self.0.notified().await;
    }
}

/// Reads a request body in full, within a size limit and a time limit.
///
/// # Security invariant
///
/// The body passes through [`Limited`], so at most [`MAX_BODY_BYTES`] bytes
/// are buffered whatever the request declares and whatever the peer sends. The
/// read runs under `deadline`, so a peer that sends a complete request head and
/// then no body holds one connection for the deadline and no longer. A route
/// that reads a body calls this function rather than collecting the stream
/// itself, so no route can forget either bound.
///
/// # Error Conditions
///
/// Returns [`BodyError::TooLarge`] when the body exceeds the limit,
/// [`BodyError::Timeout`] when the deadline expires before the body is
/// complete, and [`BodyError::Unreadable`] when the stream ends or fails before
/// the body is complete.
pub async fn collect_body<B>(body: B, deadline: Duration) -> Result<Bytes, BodyError>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    match tokio::time::timeout(deadline, Limited::new(body, MAX_BODY_BYTES).collect()).await {
        Err(_) => Err(BodyError::Timeout),
        Ok(Ok(collected)) => Ok(collected.to_bytes()),
        Ok(Err(error)) if error.downcast_ref::<LengthLimitError>().is_some() => {
            Err(BodyError::TooLarge)
        }
        Ok(Err(_)) => Err(BodyError::Unreadable),
    }
}

/// Reads a request body within `deadline` and [`MAX_BODY_BYTES`], mapping
/// [`BodyError`] into the appropriate HTTP refusal response.
///
/// # Security invariant
///
/// Oversized bodies always return `413 Payload Too Large`, stalled streams
/// always raise `close` and return `408 Request Timeout`, and unreadable
/// streams invoke `on_unreadable` so each endpoint emits its exact
/// protocol-appropriate refusal response.
pub(crate) async fn collect_body_or_reply<B, E, U>(
    body: B,
    deadline: Duration,
    close: &CloseSignal,
    empty_status: E,
    on_unreadable: U,
) -> Result<Bytes, Response<Full<Bytes>>>
where
    B: hyper::body::Body<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    E: FnOnce(StatusCode) -> Response<Full<Bytes>>,
    U: FnOnce() -> Response<Full<Bytes>>,
{
    match collect_body(body, deadline).await {
        Ok(bytes) => Ok(bytes),
        Err(BodyError::TooLarge) => Err(empty_status(StatusCode::PAYLOAD_TOO_LARGE)),
        Err(BodyError::Timeout) => {
            close.raise();
            Err(empty_status(StatusCode::REQUEST_TIMEOUT))
        }
        Err(BodyError::Unreadable) => Err(on_unreadable()),
    }
}

/// Identifies which HTTP listener received a request so back-channel route
/// isolation and DPoP `htu` origin verification stay bound to the transport
/// surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListenerSurface {
    /// Primary public HTTPS listener (`[server].listen`).
    Public,
    /// Dedicated RFC 8705 mutual TLS alias listener (`[mtls].listen`).
    Mtls,
}

/// Reports whether `route` is exposed on the dedicated `[mtls]` listener.
///
/// Permits only the five RFC 8705 `mtls_endpoint_aliases` (`Par`, `Token`,
/// `Revoke`, `Introspect`, `Userinfo`) plus liveness and readiness probes.
/// Browser-facing routes, static assets, and discovery endpoints stay isolated
/// to the primary public listener.
const fn allowed_on_mtls(route: Route) -> bool {
    matches!(
        route,
        Route::Par
            | Route::Token
            | Route::Revoke
            | Route::Introspect
            | Route::Userinfo
            | Route::Healthz
            | Route::Readyz
    )
}

/// The signing readiness verdict captured once at startup.
///
/// # Security invariant
///
/// Signing is probed once at startup so `/readyz` can never be used as a
/// per-request signing oracle (ADR 0003). When a durable store is
/// configured, store reachability is probed live with a bounded timeout on
/// each `/readyz` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SigningReadiness {
    /// Whether the startup signing probe succeeded.
    ok: bool,
}

/// Atomic snapshot of the active signing key and the two rendered metadata
/// documents that depend on the published key ring.
///
/// # Security invariant
///
/// `active`, `jwks`, and `discovery` are produced from the same validated
/// [`PublicKeySet`] and swapped together under one `Arc` pointer, so no
/// request can observe a JWKS document and discovery document from different
/// key-ring generations.
struct PublishedMetadata {
    /// Active signing key identifier and algorithm for newly issued tokens.
    active: ActiveSigningKey,
    /// Union of scopes registered across all active clients (for discovery).
    registered_scopes: DiscoveryScopes,
    /// Union of RFC 9396 `authorization_details` types across all active
    /// clients and `[cimd]` policy (for discovery).
    authorization_details_types: Vec<AuthorizationDetailType>,
    /// Rendered JWKS document matching the current published key ring.
    jwks: KeySetBody,
    /// Rendered discovery document matching the current published key ring and
    /// registered client scopes.
    discovery: DiscoveryBody,
}

/// Static key directory wrapper used to render discovery from a prepared key
/// set before committing the live reload.
struct PreparedKeyDirectory<'a>(&'a PublicKeySet);

impl KeyDirectory for PreparedKeyDirectory<'_> {
    fn keys(&self) -> PortFuture<'_, PublicKeySet> {
        let cloned = self.0.clone();
        Box::pin(async move { Ok(cloned) })
    }
}

/// Why [`Routes::reload_keys`] refused a live signing-key reload.
///
/// # Security invariant
///
/// Every variant leaves the live signing key, JWKS document, and discovery
/// document unchanged.
#[derive(Debug)]
pub enum KeyReloadError {
    /// Reading, validating, or checking retention on disk key files failed.
    KeyRing(ReloadError),
    /// Synchronizing public key metadata or retention deadlines in PostgreSQL failed.
    Store(KeySyncError),
    /// Re-rendering the discovery document from the new key set failed.
    Publish(PublishError),
}

impl fmt::Display for KeyReloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyReloadError::KeyRing(error) => write!(formatter, "{error}"),
            KeyReloadError::Store(error) => write!(formatter, "{error}"),
            KeyReloadError::Publish(error) => write!(formatter, "{error}"),
        }
    }
}

impl std::error::Error for KeyReloadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            KeyReloadError::KeyRing(error) => Some(error),
            KeyReloadError::Store(error) => Some(error),
            KeyReloadError::Publish(error) => Some(error),
        }
    }
}

/// The route surface and the capabilities that answer it.
///
/// This value is built once when the process starts, and every connection
/// shares it. It holds an atomically swappable snapshot of the active signing
/// key, rendered JWKS document, and rendered discovery document, alongside the
/// cached startup signing readiness verdict, the narrowed [`EndpointConfig`],
/// and the endpoint capabilities.
///
/// # Security invariant
///
/// This bundle holds [`EndpointConfig`] rather than the full [`Config`], so
/// request handlers cannot read startup-only paths, TLS file locations, or
/// entropy configuration. The active signing key, JWKS document, and discovery
/// document always come from one atomic published metadata snapshot.
pub struct Routes {
    /// The narrowed configuration reachable from HTTP handlers.
    endpoint: EndpointConfig,
    /// Serializes metadata republishing across key reloads and client mutations.
    publish_lock: AsyncMutex<()>,
    /// Atomically swapped active signing key, scopes, JWKS, and discovery snapshot.
    published: RwLock<Arc<PublishedMetadata>>,
    /// The cached signing readiness verdict prepared once at startup.
    readiness: SigningReadiness,
    /// How long one request body read can take.
    body_read_timeout: Duration,
    /// The capabilities that the authorization and token endpoints reach.
    adapters: Adapters,
    /// The verification key directory for revocation and introspection.
    keys: Arc<dyn KeyDirectory>,
    /// The capability that signs the access token.
    signer: Arc<dyn Signer>,
    /// Per-peer HTTP rate limiter applied to non-cached public endpoints.
    rate_limiter: RateLimiter,
    /// Per-peer coalescer bounding `rate_limited` audit writes to once per window.
    rate_limit_audit_coalescer: http_util::RateLimitAuditCoalescer,
    /// Allowlisted `authorization_details` types configured under `[cimd]`.
    cimd_authorization_details_types: Vec<AuthorizationDetailType>,
    /// Optional startup-loaded static CSS override served at `/assets/override.css`.
    override_css: Option<Bytes>,
    /// Optional bounded OTLP trace exporter attached when `[telemetry]` is configured.
    telemetry: Option<TelemetryExporter>,
}

impl fmt::Debug for Routes {
    /// Writes the active key identifier, document lengths, and readiness
    /// status.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let published = self.published_snapshot();
        formatter
            .debug_struct("Routes")
            .field("active", published.active.key_id())
            .field("jwks_bytes", &published.jwks.bytes().len())
            .field("discovery_bytes", &published.discovery.bytes().len())
            .field("readiness", &self.readiness.ok)
            .finish_non_exhaustive()
    }
}

impl Routes {
    /// Builds the route surface from the configuration and the key
    /// capabilities.
    ///
    /// This constructor reads the key set once, renders the JWKS document and
    /// discovery document from that directory, signs the startup readiness
    /// probe, and narrows [`Config`] into [`EndpointConfig`].
    ///
    /// # Security invariant
    ///
    /// Both published documents derive from the same startup key directory, so
    /// the discovery metadata and JWKS endpoint cannot disagree. The token
    /// route signs with the active key named in the atomic snapshot.
    ///
    /// # Error Conditions
    ///
    /// Returns [`PublishError`] when the directory reports that the key set is
    /// unavailable, when the core reports a violated invariant, or when the
    /// core denies the publication.
    pub async fn new(
        config: &Config,
        keys: Arc<dyn KeyDirectory>,
        signer: Arc<dyn Signer>,
        adapters: Adapters,
    ) -> Result<Routes, PublishError> {
        let set = keys.keys().await.map_err(Fault::Unavailable)?;
        let jwks = KeySetBody::render(&set);
        let cimd_authorization_details_types = config
            .cimd()
            .map(|cimd| cimd.authorization_details_types().to_vec())
            .unwrap_or_default();
        let (scopes, authorization_details_types) = collect_registered_metadata(
            adapters.client_admin().as_ref(),
            &cimd_authorization_details_types,
        )
        .await?;
        let policy = config.policy();
        let endpoint = config.endpoint_config();
        let caps = MetadataCaps {
            issuer: config.issuer(),
            keys: keys.as_ref(),
            scopes: &scopes,
            authorization_details_types: &authorization_details_types,
            policy: &policy,
            mtls_issuer: endpoint.mtls_issuer(),
        };
        let discovery = discovery::publish(&caps).await?;
        let active_key_id = config.keys().active();
        let active_alg = set
            .keys()
            .iter()
            .find(|key| key.key_id() == active_key_id)
            .map(carozo::PublicKey::algorithm)
            .ok_or_else(|| {
                Fault::invariant("the configured active signing key is absent from the key set")
            })?;
        let active = ActiveSigningKey::new(active_key_id.clone(), active_alg);
        let readiness = probe(signer.as_ref(), active.key_id()).await;
        adapters.metrics().set_ready(readiness.ok);
        let rate_limiter = RateLimiter::new(config.rate_limit().public_requests_per_minute());

        Ok(Routes {
            endpoint,
            publish_lock: AsyncMutex::new(()),
            published: RwLock::new(Arc::new(PublishedMetadata {
                active,
                registered_scopes: scopes,
                authorization_details_types,
                jwks,
                discovery,
            })),
            readiness,
            body_read_timeout: BODY_READ_TIMEOUT,
            adapters,
            keys,
            signer,
            rate_limiter,
            rate_limit_audit_coalescer: http_util::RateLimitAuditCoalescer::new(),
            cimd_authorization_details_types,
            override_css: None,
            telemetry: None,
        })
    }

    /// Attaches startup-validated branding assets (`[branding].title` and
    /// optional `/assets/override.css` bytes) to this route surface.
    ///
    /// # Security invariant
    ///
    /// `branding` was validated once at startup through
    /// [`BrandingAssets::load`], so request handlers perform zero filesystem
    /// IO when serving `/assets/override.css` or emitting stylesheet links.
    #[must_use]
    pub fn with_branding(mut self, branding: BrandingAssets) -> Self {
        self.endpoint.set_branding(branding.page_branding());
        self.override_css = branding.override_css();
        self
    }

    /// Attaches a bounded OTLP trace exporter to this public route surface.
    ///
    /// # Security invariant
    ///
    /// Enqueues closed-attribute spans strictly via non-blocking `try_send` so
    /// trace export never blocks or fails authentication requests.
    #[must_use]
    pub fn with_telemetry(mut self, telemetry: TelemetryExporter) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    /// Validates, synchronizes, and atomically swaps the live signing key ring,
    /// `/oauth2/jwks` body, and discovery document.
    ///
    /// # Security invariant
    ///
    /// Every file-mode check, key-ring retention guard, optional PostgreSQL
    /// `signing_key` synchronization, and discovery document render must
    /// succeed before either `file_keys` or `self.published` mutates. Commits
    /// `file_keys` (which retains verify-only signing material for in-flight
    /// token requests) before swapping `self.published` so concurrent traffic
    /// experiences zero failed requests during rotation.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyReloadError`] without modifying the live key ring or
    /// published metadata when any file, retention, database, or publication
    /// check fails.
    pub async fn reload_keys(
        &self,
        file_keys: &FileKeys,
        keys_config: &KeysConfig,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<ActiveSigningKey, KeyReloadError> {
        let config_owned = keys_config.clone();
        let loaded = tokio::task::spawn_blocking(move || load_reload_files(&config_owned))
            .await
            .map_err(|_| {
                KeyReloadError::Publish(PublishError::from(Fault::unavailable("key_loader")))
            })?
            .map_err(KeyReloadError::KeyRing)?;
        let _publish_guard = self.publish_lock.lock().await;
        let prepared = file_keys
            .prepare_reload_from_loaded(loaded, now, max_token_lifetime)
            .map_err(KeyReloadError::KeyRing)?;
        self.commit_prepared_keys(file_keys, prepared, now, max_token_lifetime)
            .await
    }

    /// Validates, synchronizes, and atomically stages a new signing key from
    /// `<directory>/<kid>.pem` into JWKS without switching active signing.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyReloadError`] without modifying the live key ring or
    /// published metadata when validation, store sync, or discovery publish
    /// fails.
    pub async fn stage_key(
        &self,
        file_keys: &FileKeys,
        directory: &Path,
        kid: &KeyId,
        accept_fixture_key: bool,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<ActiveSigningKey, KeyReloadError> {
        let directory_owned = directory.to_path_buf();
        let kid_owned = kid.clone();
        let loaded = tokio::task::spawn_blocking(move || {
            load_stage_file(&directory_owned, &kid_owned, accept_fixture_key)
        })
        .await
        .map_err(|_| KeyReloadError::Publish(PublishError::from(Fault::unavailable("key_loader"))))?
        .map_err(KeyReloadError::KeyRing)?;
        let _publish_guard = self.publish_lock.lock().await;
        let prepared = file_keys
            .prepare_stage_from_loaded(loaded, now)
            .map_err(KeyReloadError::KeyRing)?;
        self.commit_prepared_keys(file_keys, prepared, now, max_token_lifetime)
            .await
    }

    /// Validates, synchronizes, and atomically promotes a staged key to active
    /// signing, moving the previous active key into its retention window.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyReloadError`] without modifying the live key ring or
    /// published metadata on any lifecycle, store, or publication error.
    pub async fn promote_key(
        &self,
        file_keys: &FileKeys,
        kid: &KeyId,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<ActiveSigningKey, KeyReloadError> {
        let _publish_guard = self.publish_lock.lock().await;
        let prepared = file_keys
            .prepare_promote(kid, now, max_token_lifetime)
            .map_err(KeyReloadError::KeyRing)?;
        self.commit_prepared_keys(file_keys, prepared, now, max_token_lifetime)
            .await
    }

    /// Validates, synchronizes, and atomically retires `kid` from JWKS once its
    /// retention window has elapsed.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyReloadError`] without modifying the live key ring or
    /// published metadata when `kid` is active, still in retention, unknown, or
    /// store synchronization fails.
    pub async fn retire_key(
        &self,
        file_keys: &FileKeys,
        kid: &KeyId,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<ActiveSigningKey, KeyReloadError> {
        let _publish_guard = self.publish_lock.lock().await;
        let prepared = file_keys
            .prepare_retire(kid, now)
            .map_err(KeyReloadError::KeyRing)?;
        self.commit_prepared_keys(file_keys, prepared, now, max_token_lifetime)
            .await
    }

    /// Shared commit path for `SIGHUP` reloads and administrative key
    /// transitions. Callers must hold `self.publish_lock`.
    async fn commit_prepared_keys(
        &self,
        file_keys: &FileKeys,
        prepared: PreparedKeyReload,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<ActiveSigningKey, KeyReloadError> {
        // Compute pure discovery publication before committing to the durable
        // store so a publication error never leaves PostgreSQL ahead of memory.
        let current = self.published_snapshot();
        let directory = PreparedKeyDirectory(prepared.public_key_set());
        let policy = self.endpoint.policy();
        let caps = MetadataCaps {
            issuer: self.endpoint.issuer(),
            keys: &directory,
            scopes: &current.registered_scopes,
            authorization_details_types: &current.authorization_details_types,
            policy: &policy,
            mtls_issuer: self.endpoint.mtls_issuer(),
        };
        let discovery = discovery::publish(&caps)
            .await
            .map_err(KeyReloadError::Publish)?;

        if let Some(store) = self.adapters.store() {
            store
                .sync_signing_keys(
                    prepared.active().key_id(),
                    prepared.public_key_set(),
                    now,
                    max_token_lifetime,
                )
                .await
                .map_err(KeyReloadError::Store)?;
        }

        let active = prepared.active().clone();
        let jwks = prepared.jwks();

        file_keys.commit_reload(prepared);

        let next = Arc::new(PublishedMetadata {
            active: active.clone(),
            registered_scopes: current.registered_scopes.clone(),
            authorization_details_types: current.authorization_details_types.clone(),
            jwks,
            discovery,
        });
        let mut guard = self
            .published
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = next;
        Ok(active)
    }

    /// Recomputes `scopes_supported` from the live [`ClientAdmin`] capability
    /// and atomically swaps the cached discovery document without disturbing
    /// the active signing key or JWKS snapshot.
    ///
    /// # Security invariant
    ///
    /// Serialized with [`Routes::reload_keys`] under `publish_lock`, so
    /// concurrent client mutations and key rotations never lose an update or
    /// publish mismatched metadata documents.
    ///
    /// # Error Conditions
    ///
    /// Returns [`PublishError`] when listing clients, reading the verification
    /// key set, or rendering discovery metadata fails.
    pub async fn refresh_discovery_scopes(&self) -> Result<(), PublishError> {
        let _publish_guard = self.publish_lock.lock().await;
        let (scopes, authorization_details_types) = collect_registered_metadata(
            self.adapters.client_admin().as_ref(),
            &self.cimd_authorization_details_types,
        )
        .await?;
        let set = self.keys.keys().await.map_err(Fault::Unavailable)?;
        let directory = PreparedKeyDirectory(&set);
        let policy = self.endpoint.policy();
        let caps = MetadataCaps {
            issuer: self.endpoint.issuer(),
            keys: &directory,
            scopes: &scopes,
            authorization_details_types: &authorization_details_types,
            policy: &policy,
            mtls_issuer: self.endpoint.mtls_issuer(),
        };
        let discovery = discovery::publish(&caps).await?;
        let current = self.published_snapshot();
        let next = Arc::new(PublishedMetadata {
            active: current.active.clone(),
            registered_scopes: scopes,
            authorization_details_types,
            jwks: current.jwks.clone(),
            discovery,
        });
        let mut guard = self
            .published
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = next;
        Ok(())
    }

    /// Returns the shared lock-free Prometheus metrics registry.
    #[must_use]
    pub fn metrics(&self) -> &Arc<Metrics> {
        self.adapters.metrics()
    }

    /// Returns a cloned pointer to the current atomic published metadata
    /// snapshot without holding the lock across caller work.
    fn published_snapshot(&self) -> Arc<PublishedMetadata> {
        let guard = self
            .published
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(&guard)
    }

    /// Returns the surface with a different body read deadline.
    ///
    /// # Security invariant
    ///
    /// The deadline bounds how long one peer can make a form route wait for a
    /// body, and a caller cannot remove this bound.
    #[must_use]
    pub const fn with_body_read_timeout(mut self, body_read_timeout: Duration) -> Self {
        self.body_read_timeout = body_read_timeout;
        self
    }

    /// Answers one request and records the result.
    ///
    /// # Security invariant
    ///
    /// The recorded fields are the method, the path, and the status, and no
    /// field carries a header value, a query, or a body, so a diagnostic record
    /// cannot disclose a credential.
    pub async fn handle(
        &self,
        request: Request<Incoming>,
        close: &CloseSignal,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        self.handle_from(request, IpAddr::V4(Ipv4Addr::LOCALHOST), close)
            .await
    }

    /// Answers one request from connected socket address `peer_ip` and records
    /// the result.
    ///
    /// # Security invariant
    ///
    /// Rate limiting keys strictly on `peer_ip` from the accepted socket and
    /// ignores forwarding headers. Diagnostic records contain only method,
    /// path, and status.
    pub async fn handle_from(
        &self,
        request: Request<Incoming>,
        peer_ip: IpAddr,
        close: &CloseSignal,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        self.handle_on_surface(
            request,
            peer_ip,
            ListenerSurface::Public,
            Arc::new(None),
            close,
        )
        .await
    }

    /// Answers one request from connected socket address `peer_ip` carrying an
    /// optional verified mutual TLS peer certificate extracted once at the TLS
    /// handshake boundary.
    ///
    /// # Security invariant
    ///
    /// Rate limiting keys strictly on `peer_ip` from the accepted socket and
    /// ignores forwarding headers. Mutual TLS identity comes exclusively from
    /// `presented_cert` extracted on `[mtls].listen` and never from HTTP
    /// headers. Only the RFC 8705 mutual TLS alias routes plus liveness and
    /// readiness probes are served on this surface; browser-facing routes
    /// answer `404 Not Found`.
    pub async fn handle_from_with_cert(
        &self,
        request: Request<Incoming>,
        peer_ip: IpAddr,
        presented_cert: Arc<Option<PresentedClientCert>>,
        close: &CloseSignal,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        self.handle_on_surface(
            request,
            peer_ip,
            ListenerSurface::Mtls,
            presented_cert,
            close,
        )
        .await
    }

    async fn handle_on_surface(
        &self,
        request: Request<Incoming>,
        peer_ip: IpAddr,
        surface: ListenerSurface,
        presented_cert: Arc<Option<PresentedClientCert>>,
        close: &CloseSignal,
    ) -> Result<Response<Full<Bytes>>, Infallible> {
        let (parts, body) = request.into_parts();
        let method = parts.method;
        let path = parts.uri.path().to_owned();
        let response = self
            .route(
                surface,
                &method,
                &parts.uri,
                parts.headers,
                body,
                peer_ip,
                presented_cert.as_ref().as_ref(),
                close,
            )
            .await;
        tracing::info!(
            method = %method,
            path = %path,
            status = response.status().as_u16(),
            "request served"
        );
        Ok(response)
    }

    /// Answers one method and one path for a request that carries no body.
    ///
    /// # Security invariant
    ///
    /// The answer travels through the same path that a served request uses, so
    /// a test verifies the exact behavior that a client receives.
    pub async fn answer(&self, method: Method, path: &str) -> Response<Full<Bytes>> {
        self.answer_with(method, path, HeaderMap::new(), Bytes::new())
            .await
    }

    /// Answers one request that carries headers and a body.
    ///
    /// # Security invariant
    ///
    /// The answer travels through the same path and body reader that a served
    /// request uses, so tests exercise the same limits and header checks.
    pub async fn answer_with(
        &self,
        method: Method,
        target: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response<Full<Bytes>> {
        self.answer_from(
            method,
            target,
            headers,
            body,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .await
    }

    /// Answers one request from an explicit peer IP address (for rate-limit
    /// tests).
    pub async fn answer_from(
        &self,
        method: Method,
        target: &str,
        headers: HeaderMap,
        body: Bytes,
        peer_ip: IpAddr,
    ) -> Response<Full<Bytes>> {
        let close = CloseSignal::new();
        let uri: Uri = target.parse().unwrap_or_else(|_| Uri::from_static("/"));
        self.route(
            ListenerSurface::Public,
            &method,
            &uri,
            headers,
            Full::new(body),
            peer_ip,
            None,
            &close,
        )
        .await
    }

    /// Answers one request on the mutual TLS listener surface carrying an
    /// explicit verified mutual TLS peer certificate (for direct handler
    /// tests).
    pub async fn answer_with_cert(
        &self,
        method: Method,
        target: &str,
        headers: HeaderMap,
        body: Bytes,
        presented_cert: Option<&PresentedClientCert>,
    ) -> Response<Full<Bytes>> {
        let close = CloseSignal::new();
        let uri: Uri = target.parse().unwrap_or_else(|_| Uri::from_static("/"));
        self.route(
            ListenerSurface::Mtls,
            &method,
            &uri,
            headers,
            Full::new(body),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            presented_cert,
            &close,
        )
        .await
    }

    /// Builds the answer for one method, one path, and one body.
    #[allow(clippy::too_many_arguments)]
    async fn route<B>(
        &self,
        surface: ListenerSurface,
        method: &Method,
        uri: &Uri,
        headers: HeaderMap,
        body: B,
        peer_ip: IpAddr,
        presented_cert: Option<&PresentedClientCert>,
        close: &CloseSignal,
    ) -> Response<Full<Bytes>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let started = Instant::now();
        let span_start = self.telemetry.as_ref().map(|_| {
            (
                SpanContext::from_headers(&headers),
                telemetry::unix_nanos_now(),
            )
        });
        // The core reads no clock, so the adapter reads it once for the whole
        // request and hands the same instant to every use case that runs.
        let now = self.adapters.now();
        let resolved = match (surface, router::resolve(method, uri.path())) {
            (ListenerSurface::Mtls, Resolution::Found(route)) if !allowed_on_mtls(route) => {
                Resolution::NotFound
            }
            (ListenerSurface::Mtls, Resolution::MethodNotAllowed(route))
                if !allowed_on_mtls(route) =>
            {
                Resolution::NotFound
            }
            (_, resolution) => resolution,
        };
        let metric_route = match resolved {
            Resolution::Found(route) | Resolution::MethodNotAllowed(route) => {
                MetricRoute::from_public(route)
            }
            Resolution::NotFound => MetricRoute::Unknown,
        };
        let response = self
            .dispatch(
                surface,
                resolved,
                method,
                uri,
                headers,
                body,
                peer_ip,
                presented_cert,
                close,
                now,
            )
            .await;
        let elapsed = started.elapsed();
        self.adapters.metrics().record_http_request(
            MetricSurface::Public,
            metric_route,
            response.status(),
            elapsed,
        );
        if let (Some(exporter), Some((ctx, start_ns))) = (self.telemetry.as_ref(), span_start) {
            exporter.record_span(SpanRecord::http(
                ctx,
                MetricSurface::Public,
                method,
                metric_route,
                response.status(),
                start_ns,
                elapsed,
            ));
        }
        response
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch<B>(
        &self,
        surface: ListenerSurface,
        resolved: Resolution,
        method: &Method,
        uri: &Uri,
        headers: HeaderMap,
        body: B,
        peer_ip: IpAddr,
        presented_cert: Option<&PresentedClientCert>,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<Full<Bytes>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if let Resolution::Found(route) = resolved
            && !matches!(
                route,
                Route::Healthz
                    | Route::Readyz
                    | Route::Jwks
                    | Route::Discovery
                    | Route::PersicaCss
                    | Route::WebAuthnJs
                    | Route::OverrideCss
            )
            && let RateLimitVerdict::Limited { retry_after_secs } =
                self.rate_limiter.check(peer_ip, now)
        {
            let mut trail = AuditTrail::empty();
            trail.push(AuditEvent::rate_limited(RateLimitSurface::Public));
            if self
                .rate_limit_audit_coalescer
                .should_emit(peer_ip, now, retry_after_secs)
            {
                diagnostics::persist_audit(self.adapters.audit().as_ref(), now, trail).await;
            } else {
                self.adapters.metrics().record_audit_trail(&trail);
            }
            let answer = rate_limited_response(retry_after_secs);
            return if route.reads_cross_origin() {
                cors::answer(self.endpoint.cors(), &headers, answer)
            } else {
                answer
            };
        }
        let dpop_origin = match surface {
            ListenerSurface::Public => None,
            ListenerSurface::Mtls => self.endpoint.mtls_issuer(),
        };
        match resolved {
            Resolution::Found(Route::Healthz) => health(),
            Resolution::Found(Route::Readyz) => self.readiness().await,
            Resolution::Found(Route::Jwks) => {
                cors::answer(self.endpoint.cors(), &headers, self.jwks())
            }
            Resolution::Found(Route::Discovery) => {
                cors::answer(self.endpoint.cors(), &headers, self.discovery())
            }
            Resolution::Found(Route::Token) => {
                let answer = self
                    .token(&headers, body, dpop_origin, presented_cert, close, now)
                    .await;
                cors::answer_with_dpop_headers(self.endpoint.cors(), &headers, answer)
            }
            Resolution::Found(Route::Revoke) => {
                let answer = self
                    .revoke(&headers, body, presented_cert, close, now)
                    .await;
                cors::answer(self.endpoint.cors(), &headers, answer)
            }
            Resolution::Found(Route::Introspect) => {
                // RFC 7662 requires confidential server-to-server callers, so
                // `/oauth2/introspect` deliberately omits CORS headers.
                self.introspect(&headers, body, presented_cert, close, now)
                    .await
            }
            Resolution::Found(Route::Par) => {
                // RFC 9126 back-channel endpoint deliberately omits CORS headers.
                self.par(&headers, body, dpop_origin, presented_cert, close, now)
                    .await
            }
            Resolution::Found(Route::Userinfo) => {
                let answer = self
                    .userinfo(
                        method,
                        &headers,
                        body,
                        dpop_origin,
                        presented_cert,
                        close,
                        now,
                    )
                    .await;
                cors::answer_with_dpop_headers(self.endpoint.cors(), &headers, answer)
            }
            Resolution::Found(Route::EndSession) if method == Method::POST => {
                // RP-initiated logout is a browser navigation / form endpoint
                // and never emits CORS headers.
                self.with_bad_request_body(body, close, |bytes| async move {
                    logout::serve_post(
                        &self.endpoint,
                        &self.adapters,
                        self.keys.as_ref(),
                        &headers,
                        &bytes,
                        now,
                    )
                    .await
                })
                .await
            }
            Resolution::Found(Route::EndSession) => {
                logout::serve_get(
                    &self.endpoint,
                    &self.adapters,
                    self.keys.as_ref(),
                    &headers,
                    uri.query().unwrap_or(""),
                    now,
                )
                .await
            }
            Resolution::Found(Route::Authorize) if method == Method::POST => {
                if uri.query().is_some_and(|query| !query.is_empty()) {
                    return authorize::refusal_response(
                        ProtocolError::new(ErrorCode::InvalidRequest),
                        None,
                    );
                }
                self.authorization(headers, body, close, now).await
            }
            Resolution::Found(Route::Authorize) => {
                authorize::serve_request(
                    &self.endpoint,
                    &self.adapters,
                    &headers,
                    uri.query().unwrap_or(""),
                    now,
                )
                .await
            }
            Resolution::Found(Route::AuthorizeConsent) => {
                authorize::serve_consent_page(
                    &self.endpoint,
                    &self.adapters,
                    &headers,
                    uri.query().unwrap_or(""),
                    now,
                )
                .await
            }
            Resolution::Found(Route::TotpEnroll) => {
                totp::serve_enroll_page(&self.endpoint, &self.adapters, &headers, now).await
            }
            Resolution::Found(Route::TotpEnrollBegin) => {
                self.with_bad_request_body(body, close, |bytes| async move {
                    totp::serve_enroll_begin(&self.endpoint, &self.adapters, &headers, &bytes, now)
                        .await
                })
                .await
            }
            Resolution::Found(Route::TotpEnrollConfirm) => {
                self.with_bad_request_body(body, close, |bytes| async move {
                    totp::serve_enroll_confirm(
                        &self.endpoint,
                        &self.adapters,
                        &headers,
                        &bytes,
                        now,
                    )
                    .await
                })
                .await
            }
            Resolution::Found(Route::WebAuthnAuthenticate) => {
                webauthn::serve_auth_page(&self.endpoint, uri.query().unwrap_or(""))
            }
            Resolution::Found(Route::WebAuthnAuthenticateOptions) => {
                self.with_bad_request_body(body, close, |bytes| async move {
                    webauthn::serve_auth_options(
                        &self.endpoint,
                        &self.adapters,
                        &headers,
                        &bytes,
                        now,
                    )
                    .await
                })
                .await
            }
            Resolution::Found(Route::WebAuthnAuthenticateFinish) => {
                self.with_bad_request_body(body, close, |bytes| async move {
                    webauthn::serve_auth_finish(
                        &self.endpoint,
                        &self.adapters,
                        &headers,
                        &bytes,
                        now,
                    )
                    .await
                })
                .await
            }
            Resolution::Found(Route::WebAuthnEnroll) => {
                webauthn::serve_enroll_page(&self.endpoint, &self.adapters, &headers, now).await
            }
            Resolution::Found(Route::WebAuthnEnrollOptions) => {
                self.with_bad_request_body(body, close, |_bytes| async move {
                    webauthn::serve_enroll_options(&self.endpoint, &self.adapters, &headers, now)
                        .await
                })
                .await
            }
            Resolution::Found(Route::WebAuthnEnrollFinish) => {
                self.with_bad_request_body(body, close, |bytes| async move {
                    webauthn::serve_enroll_finish(
                        &self.endpoint,
                        &self.adapters,
                        &headers,
                        &bytes,
                        now,
                    )
                    .await
                })
                .await
            }
            Resolution::Found(Route::PersicaCss) => pages::persica_css_response(),
            Resolution::Found(Route::WebAuthnJs) => {
                if self.endpoint.webauthn().is_some() {
                    pages::webauthn_js_response()
                } else {
                    empty(StatusCode::NOT_FOUND)
                }
            }
            Resolution::Found(Route::OverrideCss) => match self.override_css.as_ref() {
                Some(bytes) => pages::override_css_response(bytes.clone()),
                None => empty(StatusCode::NOT_FOUND),
            },
            Resolution::MethodNotAllowed(Route::WebAuthnJs)
                if self.endpoint.webauthn().is_none() =>
            {
                empty(StatusCode::NOT_FOUND)
            }
            Resolution::MethodNotAllowed(Route::OverrideCss) if self.override_css.is_none() => {
                empty(StatusCode::NOT_FOUND)
            }
            Resolution::MethodNotAllowed(route) => method_not_allowed(route),
            Resolution::NotFound => empty(StatusCode::NOT_FOUND),
        }
    }

    /// Reads a request body within `self.body_read_timeout`, mapping body read
    /// failures into HTTP status responses.
    async fn collect_or_reply<B, F>(
        &self,
        body: B,
        close: &CloseSignal,
        on_unreadable: F,
    ) -> Result<Bytes, Response<Full<Bytes>>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        F: FnOnce() -> Response<Full<Bytes>>,
    {
        collect_body_or_reply(body, self.body_read_timeout, close, empty, on_unreadable).await
    }

    /// Answers an authorization submission within the body limit and deadline.
    async fn authorization<B>(
        &self,
        headers: HeaderMap,
        body: B,
        close: &CloseSignal,
        now: carozo::Timestamp,
    ) -> Response<Full<Bytes>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let body = match self
            .collect_or_reply(body, close, || {
                authorize::refusal_response(ProtocolError::new(ErrorCode::InvalidRequest), None)
            })
            .await
        {
            Ok(body) => body,
            Err(response) => return response,
        };
        authorize::serve_submission(&self.endpoint, &self.adapters, &headers, &body, now).await
    }

    /// Answers a code exchange within the body limit and deadline.
    async fn token<B>(
        &self,
        headers: &HeaderMap,
        body: B,
        dpop_origin: Option<&Issuer>,
        presented_cert: Option<&PresentedClientCert>,
        close: &CloseSignal,
        now: carozo::Timestamp,
    ) -> Response<Full<Bytes>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let body = match self
            .collect_or_reply(body, close, || {
                http_util::oauth_denial(ProtocolError::new(ErrorCode::InvalidRequest), false, None)
            })
            .await
        {
            Ok(body) => body,
            Err(response) => return response,
        };
        let published = self.published_snapshot();
        token::serve(
            &self.endpoint,
            &self.adapters,
            self.keys.as_ref(),
            self.signer.as_ref(),
            &published.active,
            dpop_origin,
            presented_cert,
            headers,
            &body,
            now,
        )
        .await
    }

    /// Answers a token revocation request within the body limit and deadline.
    async fn revoke<B>(
        &self,
        headers: &HeaderMap,
        body: B,
        presented_cert: Option<&PresentedClientCert>,
        close: &CloseSignal,
        now: carozo::Timestamp,
    ) -> Response<Full<Bytes>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let body = match self
            .collect_or_reply(body, close, || {
                http_util::oauth_denial(ProtocolError::new(ErrorCode::InvalidRequest), false, None)
            })
            .await
        {
            Ok(body) => body,
            Err(response) => return response,
        };
        revoke::serve(
            &self.endpoint,
            &self.adapters,
            self.keys.as_ref(),
            presented_cert,
            headers,
            &body,
            now,
        )
        .await
    }

    /// Answers a token introspection request within the body limit and deadline.
    async fn introspect<B>(
        &self,
        headers: &HeaderMap,
        body: B,
        presented_cert: Option<&PresentedClientCert>,
        close: &CloseSignal,
        now: carozo::Timestamp,
    ) -> Response<Full<Bytes>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let body = match self
            .collect_or_reply(body, close, || {
                http_util::oauth_denial(ProtocolError::new(ErrorCode::InvalidRequest), false, None)
            })
            .await
        {
            Ok(body) => body,
            Err(response) => return response,
        };
        introspect::serve(
            &self.endpoint,
            &self.adapters,
            self.keys.as_ref(),
            presented_cert,
            headers,
            &body,
            now,
        )
        .await
    }

    /// Answers a pushed authorization request (`POST /oauth2/par`) within the
    /// body limit and deadline.
    async fn par<B>(
        &self,
        headers: &HeaderMap,
        body: B,
        dpop_origin: Option<&Issuer>,
        presented_cert: Option<&PresentedClientCert>,
        close: &CloseSignal,
        now: carozo::Timestamp,
    ) -> Response<Full<Bytes>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let body = match self
            .collect_or_reply(body, close, || {
                par::denial(ProtocolError::new(ErrorCode::InvalidRequest), false, None)
            })
            .await
        {
            Ok(body) => body,
            Err(response) => return response,
        };
        par::serve(
            &self.endpoint,
            &self.adapters,
            dpop_origin,
            presented_cert,
            headers,
            &body,
            now,
        )
        .await
    }

    /// Answers a UserInfo request (`GET` or `POST /oauth2/userinfo`) within
    /// the body limit and read deadline.
    #[allow(clippy::too_many_arguments)]
    async fn userinfo<B>(
        &self,
        method: &Method,
        headers: &HeaderMap,
        body: B,
        dpop_origin: Option<&Issuer>,
        presented_cert: Option<&PresentedClientCert>,
        close: &CloseSignal,
        now: carozo::Timestamp,
    ) -> Response<Full<Bytes>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let collected = if *method == Method::POST {
            match self
                .collect_or_reply(body, close, || empty(StatusCode::BAD_REQUEST))
                .await
            {
                Ok(bytes) => bytes,
                Err(response) => return response,
            }
        } else {
            Bytes::new()
        };
        userinfo::serve(
            &self.endpoint,
            &self.adapters,
            self.keys.as_ref(),
            dpop_origin,
            presented_cert,
            method,
            headers,
            &collected,
            now,
        )
        .await
    }

    /// Collects a bounded request body within the configured deadline, mapping
    /// stream read failures to `400 Bad Request`, and invokes `handler` with
    /// the collected bytes.
    async fn with_bad_request_body<B, F, Fut>(
        &self,
        body: B,
        close: &CloseSignal,
        handler: F,
    ) -> Response<Full<Bytes>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        F: FnOnce(Bytes) -> Fut,
        Fut: core::future::Future<Output = Response<Full<Bytes>>>,
    {
        match self
            .collect_or_reply(body, close, || empty(StatusCode::BAD_REQUEST))
            .await
        {
            Ok(bytes) => handler(bytes).await,
            Err(response) => response,
        }
    }

    /// Builds the answer for the cached discovery document from the current
    /// atomic key-ring snapshot.
    fn discovery(&self) -> Response<Full<Bytes>> {
        http_util::json_bytes(StatusCode::OK, self.published_snapshot().discovery.bytes())
    }

    /// Builds the answer for the cached verification key set from the current
    /// atomic key-ring snapshot.
    fn jwks(&self) -> Response<Full<Bytes>> {
        http_util::json_bytes(StatusCode::OK, self.published_snapshot().jwks.bytes())
    }

    /// Probes startup signing readiness and optional durable store
    /// reachability, updating the readiness gauge without emitting synthetic
    /// public HTTP request metrics or OTLP spans.
    pub(crate) async fn is_ready(&self) -> bool {
        let (signing_ok, store_ok) = self.probe_readiness().await;
        signing_ok && store_ok.unwrap_or(true)
    }

    /// Evaluates signing and optional durable store readiness and updates the
    /// readiness gauge.
    async fn probe_readiness(&self) -> (bool, Option<bool>) {
        let Some(store) = self.adapters.store() else {
            self.adapters.metrics().set_ready(self.readiness.ok);
            return (self.readiness.ok, None);
        };
        let store_ok = store.ping().await.is_ok();
        self.adapters
            .metrics()
            .set_ready(self.readiness.ok && store_ok);
        (self.readiness.ok, Some(store_ok))
    }

    /// Builds the answer for the readiness probe.
    ///
    /// Signing readiness is cached from startup (ADR 0003). When a durable
    /// store is configured, this handler probes store connectivity live within
    /// [`crate::postgres::READINESS_PING_TIMEOUT`].
    async fn readiness(&self) -> Response<Full<Bytes>> {
        match self.probe_readiness().await {
            (true, None) => http_util::json_bytes(StatusCode::OK, Bytes::from_static(READY_BODY)),
            (false, None) => http_util::json_bytes(
                StatusCode::SERVICE_UNAVAILABLE,
                Bytes::from_static(UNREADY_BODY),
            ),
            (true, Some(true)) => {
                http_util::json_bytes(StatusCode::OK, Bytes::from_static(READY_WITH_STORE_BODY))
            }
            (true, Some(false)) => http_util::json_bytes(
                StatusCode::SERVICE_UNAVAILABLE,
                Bytes::from_static(UNREADY_STORE_BODY),
            ),
            (false, Some(true)) => http_util::json_bytes(
                StatusCode::SERVICE_UNAVAILABLE,
                Bytes::from_static(UNREADY_SIGNING_WITH_STORE_BODY),
            ),
            (false, Some(false)) => http_util::json_bytes(
                StatusCode::SERVICE_UNAVAILABLE,
                Bytes::from_static(UNREADY_BOTH_BODY),
            ),
        }
    }
}

/// Collects the deduplicated union of scopes and RFC 9396
/// `authorization_details` types registered across all clients and `[cimd]`
/// in bounded keyset pages.
async fn collect_registered_metadata(
    clients: &dyn ClientAdmin,
    cimd_types: &[AuthorizationDetailType],
) -> Result<(DiscoveryScopes, Vec<AuthorizationDetailType>), Fault> {
    collect_registered_metadata_bounded(
        clients,
        cimd_types,
        discovery::MAX_CLIENT_PAGES,
        MAX_LIST_LIMIT,
    )
    .await
}

/// Collects the deduplicated union of scopes and `authorization_details` types
/// across at most `max_pages` pages of `page_limit` clients, failing closed
/// with [`Fault::Invariant`] if any client remains beyond the page ceiling.
async fn collect_registered_metadata_bounded(
    clients: &dyn ClientAdmin,
    cimd_types: &[AuthorizationDetailType],
    max_pages: usize,
    page_limit: u16,
) -> Result<(DiscoveryScopes, Vec<AuthorizationDetailType>), Fault> {
    let mut cursor = None;
    let mut scopes: Vec<Scope> = Vec::new();
    let mut authz_types: std::collections::BTreeSet<AuthorizationDetailType> =
        cimd_types.iter().cloned().collect();
    let mut last_page_full = false;
    for _ in 0..max_pages {
        let page = clients
            .list(cursor.clone(), page_limit)
            .await
            .map_err(Fault::Unavailable)?;
        let count = page.len();
        if let Some(last) = page.last() {
            cursor = last.registered_id().cloned();
        }
        for client in page {
            scopes.push(client.scopes().clone());
            for detail_type in client.authorization_details_types() {
                authz_types.insert(detail_type.clone());
            }
        }
        if count < usize::from(page_limit) {
            last_page_full = false;
            break;
        }
        last_page_full = true;
    }
    if last_page_full {
        let probe = clients.list(cursor, 1).await.map_err(Fault::Unavailable)?;
        if !probe.is_empty() {
            return Err(Fault::Invariant(
                "registered clients exceed the maximum number of discovery pages",
            ));
        }
    }
    let discovery_scopes =
        DiscoveryScopes::from_scopes(scopes.iter()).map_err(|error| match error {
            DiscoveryScopesError::TooManyTokens => {
                Fault::Invariant("registered clients exceed the maximum number of discovery scopes")
            }
        })?;
    Ok((discovery_scopes, authz_types.into_iter().collect()))
}

/// Signs the readiness probe once and returns the startup signing verdict.
async fn probe(signer: &dyn Signer, active: &KeyId) -> SigningReadiness {
    let input = SigningInput::new(READINESS_PROBE);
    SigningReadiness {
        ok: signer.sign(active.clone(), input).await.is_ok(),
    }
}

/// Builds the liveness answer.
fn health() -> Response<Full<Bytes>> {
    http_util::json_bytes(StatusCode::OK, Bytes::from_static(HEALTH_BODY))
}

/// Builds the answer for a known path and an unsupported method.
fn method_not_allowed(route: Route) -> Response<Full<Bytes>> {
    let mut response = empty(StatusCode::METHOD_NOT_ALLOWED);
    response
        .headers_mut()
        .insert(ALLOW, HeaderValue::from_static(route.allowed_methods()));
    if route.reads_cross_origin() {
        return cors::vary(response);
    }
    response
}

/// Builds a response with the given status and no body.
fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

/// Builds a `429 Too Many Requests` response with `Retry-After` and no-store
/// cache directives.
pub(crate) fn rate_limited_response(retry_after_secs: u64) -> Response<Full<Bytes>> {
    let mut response =
        http_util::error_json(StatusCode::TOO_MANY_REQUESTS, "temporarily_unavailable");
    if let Ok(value) = HeaderValue::from_str(&retry_after_secs.max(1).to_string()) {
        response.headers_mut().insert(RETRY_AFTER, value);
    }
    response
}

#[cfg(test)]
mod tests {
    use carozo::{Audience, Client, ClientId, ClientType, RegisteredRedirects, Scope};

    use crate::memory::MemoryClientRegistry;

    use super::*;

    fn test_client(id: &str, scope: &str) -> Client {
        Client::new(
            ClientId::parse(id).expect("valid client id"),
            RegisteredRedirects::new(ClientType::Native, &["http://127.0.0.1:5173/cb"])
                .expect("valid loopback redirect"),
            Scope::parse(scope).expect("valid scope"),
            Audience::parse_single("https://api.example.test").expect("valid audience"),
        )
    }

    #[tokio::test]
    async fn scope_collection_succeeds_on_exact_full_last_page_boundary() {
        let registry = MemoryClientRegistry::new([
            test_client("client-1", "scope:a"),
            test_client("client-2", "scope:b"),
            test_client("client-3", "scope:c"),
            test_client("client-4", "scope:d"),
        ])
        .expect("distinct client identifiers");

        let (scopes, _) = collect_registered_metadata_bounded(&registry, &[], 2, 2)
            .await
            .expect("exact full last page with no additional clients succeeds");
        assert_eq!(
            scopes.tokens().collect::<Vec<_>>(),
            vec!["scope:a", "scope:b", "scope:c", "scope:d"]
        );
    }

    #[tokio::test]
    async fn scope_collection_fails_closed_when_clients_exceed_page_cap() {
        let registry = MemoryClientRegistry::new([
            test_client("client-1", "scope:a"),
            test_client("client-2", "scope:b"),
            test_client("client-3", "scope:c"),
            test_client("client-4", "scope:d"),
            test_client("client-5", "scope:e"),
        ])
        .expect("distinct client identifiers");

        let error = collect_registered_metadata_bounded(&registry, &[], 2, 2)
            .await
            .expect_err("extra client past the page cap must fail closed");
        assert_eq!(
            error,
            Fault::Invariant("registered clients exceed the maximum number of discovery pages")
        );
    }
}
