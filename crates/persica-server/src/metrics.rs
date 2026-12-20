//! Zero-dependency Prometheus `0.0.4` metrics registry and exposition writer.
//!
//! # Security invariant
//!
//! Every label dimension is a closed Rust enum with compile-time bounded
//! cardinality. No client identifier, principal identifier, peer IP address,
//! key identifier, or raw request path can ever enter a metric label, so
//! attacker traffic cannot exhaust memory via label cardinality explosions.

use core::fmt::Write as _;
use core::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use core::time::Duration;
use std::sync::Arc;

use carozo::{
    AuditEvent, AuditEventKind, AuditPage, AuditQuery, AuditSink, AuditTrail, PortFuture,
    RateLimitSurface, Timestamp,
};
use http::StatusCode;

use crate::admin_grpc::{GrpcCode, GrpcMethod};
use crate::admin_router::AdminRoute;
use crate::router::Route;

/// Canonical media type for Prometheus text exposition format `0.0.4`.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Fixed upper bounds for `persica_http_request_duration_seconds`, in seconds.
const HISTOGRAM_BUCKETS: &[f64] = &[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 5.0];

/// Closed listener surface label (`"public"` or `"admin"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricSurface {
    /// Public OAuth 2.1 and OpenID Connect listener.
    Public = 0,
    /// Isolated administrative and metrics listener.
    Admin = 1,
}

impl MetricSurface {
    const COUNT: usize = 2;

    /// Returns the closed Prometheus label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            MetricSurface::Public => "public",
            MetricSurface::Admin => "admin",
        }
    }
}

/// Closed HTTP route label covering every public and administrative route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricRoute {
    /// `/healthz`
    Healthz = 0,
    /// `/readyz`
    Readyz = 1,
    /// `/oauth2/jwks`
    Jwks = 2,
    /// `/.well-known/*`
    Discovery = 3,
    /// `/oauth2/authorize`
    Authorize = 4,
    /// `/oauth2/token`
    Token = 5,
    /// `/oauth2/revoke`
    Revoke = 6,
    /// `/oauth2/introspect`
    Introspect = 7,
    /// `/oauth2/userinfo`
    Userinfo = 8,
    /// `/oauth2/session/end`
    EndSession = 9,
    /// `/admin/v1/clients`
    AdminClients = 10,
    /// `/admin/v1/clients/{id}`
    AdminClient = 11,
    /// `/admin/v1/principals`
    AdminPrincipals = 12,
    /// `/admin/v1/principals/{id}`
    AdminPrincipal = 13,
    /// `/admin/v1/lockouts/{name}`
    AdminLockout = 14,
    /// `/admin/v1/keys`
    AdminKeys = 15,
    /// `/admin/v1/keys/stage`
    AdminKeyStage = 16,
    /// `/admin/v1/keys/promote`
    AdminKeyPromote = 17,
    /// `/admin/v1/keys/retire`
    AdminKeyRetire = 18,
    /// `/admin/v1/audit`
    AdminAudit = 19,
    /// `/admin/v1/tls`
    AdminTls = 20,
    /// `/admin/v1/tls/reload`
    AdminTlsReload = 21,
    /// `/metrics`
    AdminMetrics = 22,
    /// `/oauth2/totp/enroll`
    TotpEnroll = 23,
    /// `/oauth2/totp/enroll/begin`
    TotpEnrollBegin = 24,
    /// `/oauth2/totp/enroll/confirm`
    TotpEnrollConfirm = 25,
    /// `/oauth2/webauthn/authenticate`
    WebAuthnAuthenticate = 26,
    /// `/oauth2/webauthn/authenticate/options`
    WebAuthnAuthenticateOptions = 27,
    /// `/oauth2/webauthn/authenticate/finish`
    WebAuthnAuthenticateFinish = 28,
    /// `/oauth2/webauthn/enroll`
    WebAuthnEnroll = 29,
    /// `/oauth2/webauthn/enroll/options`
    WebAuthnEnrollOptions = 30,
    /// `/oauth2/webauthn/enroll/finish`
    WebAuthnEnrollFinish = 31,
    /// `/admin/v1/principals/{id}/factors`
    AdminPrincipalFactors = 32,
    /// `/admin/v1/principals/{id}/passkeys/{credential_id}`
    AdminPrincipalPasskey = 33,
    /// `/admin/v1/principals/{id}/totp`
    AdminPrincipalTotp = 34,
    /// `/admin/v1/clients/{id}/jwks`
    AdminClientJwks = 35,
    /// `/oauth2/par`
    Par = 36,
    /// `/assets/override.css`
    OverrideCss = 37,
    /// `/admin/v1/clients/{id}/status`
    AdminClientStatus = 38,
    /// `/admin/v1/trusted-issuers`
    AdminTrustedIssuers = 39,
    /// `/admin/v1/trusted-issuers/{id}`
    AdminTrustedIssuer = 40,
    /// `/oauth2/authorize/consent`
    AuthorizeConsent = 41,
    /// `/assets/persica.css`
    PersicaCss = 42,
    /// `/assets/webauthn.js`
    WebAuthnJs = 43,
    /// Unmatched path (`404`)
    Unknown = 44,
}

impl MetricRoute {
    const COUNT: usize = 45;

    const ALL: [MetricRoute; MetricRoute::COUNT] = [
        MetricRoute::Healthz,
        MetricRoute::Readyz,
        MetricRoute::Jwks,
        MetricRoute::Discovery,
        MetricRoute::Authorize,
        MetricRoute::Token,
        MetricRoute::Revoke,
        MetricRoute::Introspect,
        MetricRoute::Userinfo,
        MetricRoute::EndSession,
        MetricRoute::AdminClients,
        MetricRoute::AdminClient,
        MetricRoute::AdminPrincipals,
        MetricRoute::AdminPrincipal,
        MetricRoute::AdminLockout,
        MetricRoute::AdminKeys,
        MetricRoute::AdminKeyStage,
        MetricRoute::AdminKeyPromote,
        MetricRoute::AdminKeyRetire,
        MetricRoute::AdminAudit,
        MetricRoute::AdminTls,
        MetricRoute::AdminTlsReload,
        MetricRoute::AdminMetrics,
        MetricRoute::TotpEnroll,
        MetricRoute::TotpEnrollBegin,
        MetricRoute::TotpEnrollConfirm,
        MetricRoute::WebAuthnAuthenticate,
        MetricRoute::WebAuthnAuthenticateOptions,
        MetricRoute::WebAuthnAuthenticateFinish,
        MetricRoute::WebAuthnEnroll,
        MetricRoute::WebAuthnEnrollOptions,
        MetricRoute::WebAuthnEnrollFinish,
        MetricRoute::AdminPrincipalFactors,
        MetricRoute::AdminPrincipalPasskey,
        MetricRoute::AdminPrincipalTotp,
        MetricRoute::AdminClientJwks,
        MetricRoute::Par,
        MetricRoute::OverrideCss,
        MetricRoute::AdminClientStatus,
        MetricRoute::AdminTrustedIssuers,
        MetricRoute::AdminTrustedIssuer,
        MetricRoute::AuthorizeConsent,
        MetricRoute::PersicaCss,
        MetricRoute::WebAuthnJs,
        MetricRoute::Unknown,
    ];

    /// Maps one public [`Route`] to its closed [`MetricRoute`] label.
    #[must_use]
    pub const fn from_public(route: Route) -> MetricRoute {
        match route {
            Route::Healthz => MetricRoute::Healthz,
            Route::Readyz => MetricRoute::Readyz,
            Route::Jwks => MetricRoute::Jwks,
            Route::Discovery => MetricRoute::Discovery,
            Route::Authorize => MetricRoute::Authorize,
            Route::AuthorizeConsent => MetricRoute::AuthorizeConsent,
            Route::Token => MetricRoute::Token,
            Route::Revoke => MetricRoute::Revoke,
            Route::Introspect => MetricRoute::Introspect,
            Route::Par => MetricRoute::Par,
            Route::Userinfo => MetricRoute::Userinfo,
            Route::EndSession => MetricRoute::EndSession,
            Route::TotpEnroll => MetricRoute::TotpEnroll,
            Route::TotpEnrollBegin => MetricRoute::TotpEnrollBegin,
            Route::TotpEnrollConfirm => MetricRoute::TotpEnrollConfirm,
            Route::WebAuthnAuthenticate => MetricRoute::WebAuthnAuthenticate,
            Route::WebAuthnAuthenticateOptions => MetricRoute::WebAuthnAuthenticateOptions,
            Route::WebAuthnAuthenticateFinish => MetricRoute::WebAuthnAuthenticateFinish,
            Route::WebAuthnEnroll => MetricRoute::WebAuthnEnroll,
            Route::WebAuthnEnrollOptions => MetricRoute::WebAuthnEnrollOptions,
            Route::WebAuthnEnrollFinish => MetricRoute::WebAuthnEnrollFinish,
            Route::PersicaCss => MetricRoute::PersicaCss,
            Route::WebAuthnJs => MetricRoute::WebAuthnJs,
            Route::OverrideCss => MetricRoute::OverrideCss,
        }
    }

    /// Maps one [`AdminRoute`] to its closed [`MetricRoute`] label.
    #[must_use]
    pub const fn from_admin(route: &AdminRoute) -> MetricRoute {
        match route {
            AdminRoute::Clients => MetricRoute::AdminClients,
            AdminRoute::Client(_) => MetricRoute::AdminClient,
            AdminRoute::ClientJwks(_) => MetricRoute::AdminClientJwks,
            AdminRoute::ClientStatus(_) => MetricRoute::AdminClientStatus,
            AdminRoute::TrustedIssuers => MetricRoute::AdminTrustedIssuers,
            AdminRoute::TrustedIssuer(_) => MetricRoute::AdminTrustedIssuer,
            AdminRoute::Principals => MetricRoute::AdminPrincipals,
            AdminRoute::Principal(_) => MetricRoute::AdminPrincipal,
            AdminRoute::PrincipalFactors(_) => MetricRoute::AdminPrincipalFactors,
            AdminRoute::PrincipalPasskey(_, _) => MetricRoute::AdminPrincipalPasskey,
            AdminRoute::PrincipalTotp(_) => MetricRoute::AdminPrincipalTotp,
            AdminRoute::Lockout(_) => MetricRoute::AdminLockout,
            AdminRoute::Keys => MetricRoute::AdminKeys,
            AdminRoute::KeyStage => MetricRoute::AdminKeyStage,
            AdminRoute::KeyPromote => MetricRoute::AdminKeyPromote,
            AdminRoute::KeyRetire => MetricRoute::AdminKeyRetire,
            AdminRoute::Audit => MetricRoute::AdminAudit,
            AdminRoute::Tls => MetricRoute::AdminTls,
            AdminRoute::TlsReload => MetricRoute::AdminTlsReload,
            AdminRoute::Metrics => MetricRoute::AdminMetrics,
        }
    }

    /// Returns the closed Prometheus label value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            MetricRoute::Healthz => "healthz",
            MetricRoute::Readyz => "readyz",
            MetricRoute::Jwks => "jwks",
            MetricRoute::Discovery => "discovery",
            MetricRoute::Authorize => "authorize",
            MetricRoute::AuthorizeConsent => "authorize_consent",
            MetricRoute::Token => "token",
            MetricRoute::Revoke => "revoke",
            MetricRoute::Introspect => "introspect",
            MetricRoute::Par => "par",
            MetricRoute::Userinfo => "userinfo",
            MetricRoute::EndSession => "end_session",
            MetricRoute::AdminClients => "admin_clients",
            MetricRoute::AdminClient => "admin_client",
            MetricRoute::AdminClientJwks => "admin_client_jwks",
            MetricRoute::AdminClientStatus => "admin_client_status",
            MetricRoute::AdminTrustedIssuers => "admin_trusted_issuers",
            MetricRoute::AdminTrustedIssuer => "admin_trusted_issuer",
            MetricRoute::AdminPrincipals => "admin_principals",
            MetricRoute::AdminPrincipal => "admin_principal",
            MetricRoute::AdminPrincipalFactors => "admin_principal_factors",
            MetricRoute::AdminPrincipalPasskey => "admin_principal_passkey",
            MetricRoute::AdminPrincipalTotp => "admin_principal_totp",
            MetricRoute::AdminLockout => "admin_lockout",
            MetricRoute::AdminKeys => "admin_keys",
            MetricRoute::AdminKeyStage => "admin_key_stage",
            MetricRoute::AdminKeyPromote => "admin_key_promote",
            MetricRoute::AdminKeyRetire => "admin_key_retire",
            MetricRoute::AdminAudit => "admin_audit",
            MetricRoute::AdminTls => "admin_tls",
            MetricRoute::AdminTlsReload => "admin_tls_reload",
            MetricRoute::AdminMetrics => "admin_metrics",
            MetricRoute::TotpEnroll => "totp_enroll",
            MetricRoute::TotpEnrollBegin => "totp_enroll_begin",
            MetricRoute::TotpEnrollConfirm => "totp_enroll_confirm",
            MetricRoute::WebAuthnAuthenticate => "webauthn_authenticate",
            MetricRoute::WebAuthnAuthenticateOptions => "webauthn_authenticate_options",
            MetricRoute::WebAuthnAuthenticateFinish => "webauthn_authenticate_finish",
            MetricRoute::WebAuthnEnroll => "webauthn_enroll",
            MetricRoute::WebAuthnEnrollOptions => "webauthn_enroll_options",
            MetricRoute::WebAuthnEnrollFinish => "webauthn_enroll_finish",
            MetricRoute::PersicaCss => "persica_css",
            MetricRoute::WebAuthnJs => "webauthn_js",
            MetricRoute::OverrideCss => "override_css",
            MetricRoute::Unknown => "unknown",
        }
    }
}

/// Closed HTTP status-class label (`2xx`, `3xx`, `4xx`, `5xx`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StatusClass {
    Success = 0,
    Redirect = 1,
    ClientError = 2,
    ServerError = 3,
}

impl StatusClass {
    const COUNT: usize = 4;
    const ALL: [StatusClass; StatusClass::COUNT] = [
        StatusClass::Success,
        StatusClass::Redirect,
        StatusClass::ClientError,
        StatusClass::ServerError,
    ];

    const fn from_status(status: StatusCode) -> StatusClass {
        let code = status.as_u16();
        if code < 300 {
            StatusClass::Success
        } else if code < 400 {
            StatusClass::Redirect
        } else if code < 500 {
            StatusClass::ClientError
        } else {
            StatusClass::ServerError
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            StatusClass::Success => "2xx",
            StatusClass::Redirect => "3xx",
            StatusClass::ClientError => "4xx",
            StatusClass::ServerError => "5xx",
        }
    }
}

/// Fixed-bucket latency histogram backed by lock-free atomics.
struct LatencyHistogram {
    /// Non-cumulative per-bucket counts (summed cumulatively at render time).
    buckets: [AtomicU64; HISTOGRAM_BUCKETS.len()],
    /// Overflow observations above the highest finite bucket.
    overflow: AtomicU64,
    /// Total count of observations.
    count: AtomicU64,
    /// Total observed duration in nanoseconds (accumulated via wrapping atomic
    /// addition).
    sum_nanos: AtomicU64,
}

impl LatencyHistogram {
    fn new() -> LatencyHistogram {
        LatencyHistogram {
            buckets: core::array::from_fn(|_| AtomicU64::new(0)),
            overflow: AtomicU64::new(0),
            count: AtomicU64::new(0),
            sum_nanos: AtomicU64::new(0),
        }
    }

    fn observe(&self, duration: Duration) {
        let secs = duration.as_secs_f64();
        let nanos = u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX);
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_nanos.fetch_add(nanos, Ordering::Relaxed);
        for (idx, bound) in HISTOGRAM_BUCKETS.iter().enumerate() {
            if secs <= *bound {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        self.overflow.fetch_add(1, Ordering::Relaxed);
    }

    fn render_http(&self, surface: &str, out: &mut String) {
        let mut cumulative: u64 = 0;
        for (idx, bound) in HISTOGRAM_BUCKETS.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.buckets[idx].load(Ordering::Relaxed));
            let _ = writeln!(
                out,
                "persica_http_request_duration_seconds_bucket{{surface=\"{surface}\",le=\"{bound}\"}} {cumulative}"
            );
        }
        let inf_total = cumulative.saturating_add(self.overflow.load(Ordering::Relaxed));
        let count = self.count.load(Ordering::Relaxed).max(inf_total);
        let sum_secs = self.sum_nanos.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        let _ = writeln!(
            out,
            "persica_http_request_duration_seconds_bucket{{surface=\"{surface}\",le=\"+Inf\"}} {count}"
        );
        let _ = writeln!(
            out,
            "persica_http_request_duration_seconds_sum{{surface=\"{surface}\"}} {sum_secs:.9}"
        );
        let _ = writeln!(
            out,
            "persica_http_request_duration_seconds_count{{surface=\"{surface}\"}} {count}"
        );
    }

    fn render_unlabeled(&self, metric_name: &str, out: &mut String) {
        let mut cumulative: u64 = 0;
        for (idx, bound) in HISTOGRAM_BUCKETS.iter().enumerate() {
            cumulative = cumulative.saturating_add(self.buckets[idx].load(Ordering::Relaxed));
            let _ = writeln!(out, "{metric_name}_bucket{{le=\"{bound}\"}} {cumulative}");
        }
        let inf_total = cumulative.saturating_add(self.overflow.load(Ordering::Relaxed));
        let count = self.count.load(Ordering::Relaxed).max(inf_total);
        let sum_secs = self.sum_nanos.load(Ordering::Relaxed) as f64 / 1_000_000_000.0;
        let _ = writeln!(out, "{metric_name}_bucket{{le=\"+Inf\"}} {count}");
        let _ = writeln!(out, "{metric_name}_sum {sum_secs:.9}");
        let _ = writeln!(out, "{metric_name}_count {count}");
    }
}

/// Lock-free operational metrics registry for `persica-server`.
///
/// # Security invariant
///
/// Fixed-size atomic arrays hold every counter, histogram bucket, and gauge so
/// memory usage is O(1) regardless of traffic volume or distinct callers.
pub struct Metrics {
    http_requests:
        Box<[[[AtomicU64; StatusClass::COUNT]; MetricRoute::COUNT]; MetricSurface::COUNT]>,
    http_latency: [LatencyHistogram; MetricSurface::COUNT],
    grpc_requests: Box<[[AtomicU64; GrpcCode::COUNT]; GrpcMethod::COUNT]>,
    grpc_latency: LatencyHistogram,
    auth_succeeded: AtomicU64,
    auth_refused: AtomicU64,
    auth_locked: AtomicU64,
    auth_busy: AtomicU64,
    tokens_access: AtomicU64,
    tokens_id: AtomicU64,
    tokens_refresh: AtomicU64,
    rate_limited: [AtomicU64; MetricSurface::COUNT],
    audit_events: Box<[AtomicU64; AuditEventKind::COUNT]>,
    audit_sink_errors: AtomicU64,
    active_connections: [AtomicI64; MetricSurface::COUNT],
    ready: AtomicU64,
    tls_not_after_seconds: AtomicI64,
    tls_reloads: AtomicU64,
    mtls_trust_reloads_succeeded: AtomicU64,
    mtls_trust_reloads_failed: AtomicU64,
    telemetry_dropped_spans: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Metrics {
        Metrics::new()
    }
}

impl Metrics {
    /// Allocates a zero-initialized bounded metrics registry.
    #[must_use]
    pub fn new() -> Metrics {
        Metrics {
            http_requests: Box::new(core::array::from_fn(|_| {
                core::array::from_fn(|_| core::array::from_fn(|_| AtomicU64::new(0)))
            })),
            http_latency: core::array::from_fn(|_| LatencyHistogram::new()),
            grpc_requests: Box::new(core::array::from_fn(|_| {
                core::array::from_fn(|_| AtomicU64::new(0))
            })),
            grpc_latency: LatencyHistogram::new(),
            auth_succeeded: AtomicU64::new(0),
            auth_refused: AtomicU64::new(0),
            auth_locked: AtomicU64::new(0),
            auth_busy: AtomicU64::new(0),
            tokens_access: AtomicU64::new(0),
            tokens_id: AtomicU64::new(0),
            tokens_refresh: AtomicU64::new(0),
            rate_limited: core::array::from_fn(|_| AtomicU64::new(0)),
            audit_events: Box::new(core::array::from_fn(|_| AtomicU64::new(0))),
            audit_sink_errors: AtomicU64::new(0),
            active_connections: core::array::from_fn(|_| AtomicI64::new(0)),
            ready: AtomicU64::new(1),
            tls_not_after_seconds: AtomicI64::new(0),
            tls_reloads: AtomicU64::new(0),
            mtls_trust_reloads_succeeded: AtomicU64::new(0),
            mtls_trust_reloads_failed: AtomicU64::new(0),
            telemetry_dropped_spans: AtomicU64::new(0),
        }
    }

    /// Records one completed HTTP request and its latency.
    pub fn record_http_request(
        &self,
        surface: MetricSurface,
        route: MetricRoute,
        status: StatusCode,
        duration: Duration,
    ) {
        let class = StatusClass::from_status(status);
        self.http_requests[surface as usize][route as usize][class as usize]
            .fetch_add(1, Ordering::Relaxed);
        self.http_latency[surface as usize].observe(duration);
    }

    /// Records one completed administrative gRPC request and its latency.
    ///
    /// # Security invariant
    ///
    /// Indexes fixed-size atomic arrays by closed [`GrpcMethod`] and
    /// [`GrpcCode`] enums so untrusted request paths or error strings can
    /// never increase metric cardinality.
    pub fn record_grpc_request(&self, method: GrpcMethod, code: GrpcCode, duration: Duration) {
        self.grpc_requests[method.index()][code.index()].fetch_add(1, Ordering::Relaxed);
        self.grpc_latency.observe(duration);
    }

    /// Records every event in `trail` across audit, authentication, token, and
    /// rate-limit counters.
    pub fn record_audit_trail(&self, trail: &AuditTrail) {
        for event in trail.events() {
            let kind = event.event_kind();
            self.audit_events[kind.index()].fetch_add(1, Ordering::Relaxed);
            match event {
                AuditEvent::SigninSucceeded { .. } => {
                    self.auth_succeeded.fetch_add(1, Ordering::Relaxed);
                }
                AuditEvent::SigninRefused { .. } => {
                    self.auth_refused.fetch_add(1, Ordering::Relaxed);
                }
                AuditEvent::AttemptLimited { .. } => {
                    self.auth_locked.fetch_add(1, Ordering::Relaxed);
                }
                AuditEvent::CredentialCheckBusy { .. } => {
                    self.auth_busy.fetch_add(1, Ordering::Relaxed);
                }
                AuditEvent::TokenIssued { .. }
                | AuditEvent::ClientCredentialsIssued { .. }
                | AuditEvent::TokenExchanged { .. }
                | AuditEvent::JwtBearerIssued { .. } => {
                    self.tokens_access.fetch_add(1, Ordering::Relaxed);
                }
                AuditEvent::IdTokenIssued { .. } => {
                    self.tokens_id.fetch_add(1, Ordering::Relaxed);
                }
                AuditEvent::RefreshTokenRotated { .. } => {
                    self.tokens_refresh.fetch_add(1, Ordering::Relaxed);
                }
                AuditEvent::RateLimited { surface, .. } => {
                    let idx = match surface {
                        RateLimitSurface::Admin => MetricSurface::Admin as usize,
                        _ => MetricSurface::Public as usize,
                    };
                    self.rate_limited[idx].fetch_add(1, Ordering::Relaxed);
                }
                _ => {}
            }
        }
    }

    /// Increments the counter of failed durable audit sink writes.
    pub fn record_audit_sink_error(&self) {
        self.audit_sink_errors.fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the active connection gauge for `surface` and returns an RAII
    /// guard that decrements it on drop.
    #[must_use]
    pub fn enter_connection(self: &Arc<Self>, surface: MetricSurface) -> ActiveConnectionGuard {
        self.active_connections[surface as usize].fetch_add(1, Ordering::Relaxed);
        ActiveConnectionGuard {
            metrics: Arc::clone(self),
            surface,
        }
    }

    /// Updates the readiness gauge (`1` when ready, `0` when unready).
    pub fn set_ready(&self, ready: bool) {
        self.ready.store(u64::from(ready), Ordering::Relaxed);
    }

    /// Sets the active TLS leaf certificate expiration timestamp gauge.
    pub fn set_tls_certificate_not_after(&self, not_after: Timestamp) {
        self.tls_not_after_seconds
            .store(not_after.as_millis() / 1_000, Ordering::Relaxed);
    }

    /// Records one successful live TLS certificate rotation and updates the
    /// active leaf expiration gauge.
    pub fn record_tls_reload(&self, not_after: Timestamp) {
        self.set_tls_certificate_not_after(not_after);
        self.tls_reloads.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one successful live mutual TLS trust-bundle reload.
    ///
    /// # Security invariant
    ///
    /// Increments a fixed-label atomic counter with zero path or trust-domain
    /// dimensions.
    pub fn record_mtls_trust_reload(&self) {
        self.mtls_trust_reloads_succeeded
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records one failed live mutual TLS trust-bundle reload attempt.
    ///
    /// # Security invariant
    ///
    /// Increments a fixed-label atomic counter with zero path or error-text
    /// dimensions.
    pub fn record_mtls_trust_reload_error(&self) {
        self.mtls_trust_reloads_failed
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Increments the counter of dropped OpenTelemetry spans (`count`).
    ///
    /// # Security invariant
    ///
    /// Unlabeled monotonic counter with zero dynamic dimensions so drop bursts
    /// under collector outages never allocate memory.
    pub fn record_telemetry_dropped_spans(&self, count: u64) {
        self.telemetry_dropped_spans
            .fetch_add(count, Ordering::Relaxed);
    }

    /// Returns the total number of dropped OpenTelemetry spans.
    #[must_use]
    pub fn telemetry_dropped_spans(&self) -> u64 {
        self.telemetry_dropped_spans.load(Ordering::Relaxed)
    }

    /// Renders all metric families in Prometheus `0.0.4` text exposition format.
    ///
    /// `published_keys` is the live count of keys published in `/oauth2/jwks`.
    #[must_use]
    pub fn render_prometheus(&self, published_keys: usize) -> String {
        let mut out = String::with_capacity(8_192);

        out.push_str(
            "# HELP persica_http_requests_total Total HTTP requests handled by surface, route, and status class.\n",
        );
        out.push_str("# TYPE persica_http_requests_total counter\n");
        for (s_idx, surface) in [MetricSurface::Public, MetricSurface::Admin]
            .into_iter()
            .enumerate()
        {
            for route in MetricRoute::ALL {
                for class in StatusClass::ALL {
                    let count = self.http_requests[s_idx][route as usize][class as usize]
                        .load(Ordering::Relaxed);
                    let always_emit = (surface == MetricSurface::Public
                        && route == MetricRoute::Healthz
                        && class == StatusClass::Success)
                        || (surface == MetricSurface::Admin
                            && route == MetricRoute::AdminMetrics
                            && class == StatusClass::Success);
                    if count > 0 || always_emit {
                        let _ = writeln!(
                            out,
                            "persica_http_requests_total{{surface=\"{}\",route=\"{}\",status_class=\"{}\"}} {count}",
                            surface.as_str(),
                            route.as_str(),
                            class.as_str()
                        );
                    }
                }
            }
        }

        out.push_str(
            "# HELP persica_http_request_duration_seconds HTTP request duration distribution in seconds by surface.\n",
        );
        out.push_str("# TYPE persica_http_request_duration_seconds histogram\n");
        self.http_latency[MetricSurface::Public as usize].render_http("public", &mut out);
        self.http_latency[MetricSurface::Admin as usize].render_http("admin", &mut out);

        out.push_str(
            "# HELP persica_grpc_requests_total Total administrative gRPC requests handled by method and status code.\n",
        );
        out.push_str("# TYPE persica_grpc_requests_total counter\n");
        for method in GrpcMethod::ALL {
            for code in GrpcCode::ALL {
                let count =
                    self.grpc_requests[method.index()][code.index()].load(Ordering::Relaxed);
                let always_emit = method == GrpcMethod::HealthCheck && code == GrpcCode::Ok;
                if count > 0 || always_emit {
                    let _ = writeln!(
                        out,
                        "persica_grpc_requests_total{{method=\"{}\",code=\"{}\"}} {count}",
                        method.as_str(),
                        code.as_str()
                    );
                }
            }
        }

        out.push_str(
            "# HELP persica_grpc_request_duration_seconds Administrative gRPC request duration distribution in seconds.\n",
        );
        out.push_str("# TYPE persica_grpc_request_duration_seconds histogram\n");
        self.grpc_latency
            .render_unlabeled("persica_grpc_request_duration_seconds", &mut out);

        out.push_str(
            "# HELP persica_auth_attempts_total Total principal sign-in attempts by outcome.\n",
        );
        out.push_str("# TYPE persica_auth_attempts_total counter\n");
        let _ = writeln!(
            out,
            "persica_auth_attempts_total{{outcome=\"succeeded\"}} {}",
            self.auth_succeeded.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "persica_auth_attempts_total{{outcome=\"refused\"}} {}",
            self.auth_refused.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "persica_auth_attempts_total{{outcome=\"locked\"}} {}",
            self.auth_locked.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "persica_auth_attempts_total{{outcome=\"busy\"}} {}",
            self.auth_busy.load(Ordering::Relaxed)
        );

        out.push_str("# HELP persica_tokens_issued_total Total tokens issued by kind.\n");
        out.push_str("# TYPE persica_tokens_issued_total counter\n");
        let _ = writeln!(
            out,
            "persica_tokens_issued_total{{kind=\"access\"}} {}",
            self.tokens_access.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "persica_tokens_issued_total{{kind=\"id\"}} {}",
            self.tokens_id.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "persica_tokens_issued_total{{kind=\"refresh\"}} {}",
            self.tokens_refresh.load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP persica_rate_limited_total Total requests rejected by per-peer rate limiting by surface.\n",
        );
        out.push_str("# TYPE persica_rate_limited_total counter\n");
        let _ = writeln!(
            out,
            "persica_rate_limited_total{{surface=\"public\"}} {}",
            self.rate_limited[MetricSurface::Public as usize].load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "persica_rate_limited_total{{surface=\"admin\"}} {}",
            self.rate_limited[MetricSurface::Admin as usize].load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP persica_audit_events_total Total security audit events recorded by closed event kind.\n",
        );
        out.push_str("# TYPE persica_audit_events_total counter\n");
        for kind in AuditEventKind::ALL {
            let count = self.audit_events[kind.index()].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "persica_audit_events_total{{event=\"{}\"}} {count}",
                kind.as_str()
            );
        }

        out.push_str(
            "# HELP persica_audit_sink_errors_total Total failed attempts to persist audit records to the audit sink.\n",
        );
        out.push_str("# TYPE persica_audit_sink_errors_total counter\n");
        let _ = writeln!(
            out,
            "persica_audit_sink_errors_total {}",
            self.audit_sink_errors.load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP persica_active_connections Currently open TLS HTTP/2 connections by listener surface.\n",
        );
        out.push_str("# TYPE persica_active_connections gauge\n");
        let _ = writeln!(
            out,
            "persica_active_connections{{surface=\"public\"}} {}",
            self.active_connections[MetricSurface::Public as usize]
                .load(Ordering::Relaxed)
                .max(0)
        );
        let _ = writeln!(
            out,
            "persica_active_connections{{surface=\"admin\"}} {}",
            self.active_connections[MetricSurface::Admin as usize]
                .load(Ordering::Relaxed)
                .max(0)
        );

        out.push_str(
            "# HELP persica_signing_keys_published Number of public verification keys currently published in JWKS.\n",
        );
        out.push_str("# TYPE persica_signing_keys_published gauge\n");
        let _ = writeln!(out, "persica_signing_keys_published {published_keys}");

        out.push_str(
            "# HELP persica_ready Readiness status of the server (1 for ready, 0 for unready).\n",
        );
        out.push_str("# TYPE persica_ready gauge\n");
        let _ = writeln!(out, "persica_ready {}", self.ready.load(Ordering::Relaxed));

        out.push_str(
            "# HELP persica_tls_certificate_not_after_timestamp_seconds Unix expiration timestamp of the active TLS leaf certificate.\n",
        );
        out.push_str("# TYPE persica_tls_certificate_not_after_timestamp_seconds gauge\n");
        let _ = writeln!(
            out,
            "persica_tls_certificate_not_after_timestamp_seconds {}",
            self.tls_not_after_seconds.load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP persica_tls_certificate_reloads_total Total successful live TLS transport certificate reloads.\n",
        );
        out.push_str("# TYPE persica_tls_certificate_reloads_total counter\n");
        let _ = writeln!(
            out,
            "persica_tls_certificate_reloads_total {}",
            self.tls_reloads.load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP persica_mtls_trust_bundle_reloads_total Total mutual TLS trust-bundle reload attempts by outcome.\n",
        );
        out.push_str("# TYPE persica_mtls_trust_bundle_reloads_total counter\n");
        let _ = writeln!(
            out,
            "persica_mtls_trust_bundle_reloads_total{{outcome=\"succeeded\"}} {}",
            self.mtls_trust_reloads_succeeded.load(Ordering::Relaxed)
        );
        let _ = writeln!(
            out,
            "persica_mtls_trust_bundle_reloads_total{{outcome=\"failed\"}} {}",
            self.mtls_trust_reloads_failed.load(Ordering::Relaxed)
        );

        out.push_str(
            "# HELP persica_telemetry_dropped_spans_total Total OpenTelemetry trace spans dropped due to queue saturation or export failure.\n",
        );
        out.push_str("# TYPE persica_telemetry_dropped_spans_total counter\n");
        let _ = writeln!(
            out,
            "persica_telemetry_dropped_spans_total {}",
            self.telemetry_dropped_spans.load(Ordering::Relaxed)
        );

        out
    }
}

/// RAII guard decrementing `persica_active_connections` when a connection closes.
pub struct ActiveConnectionGuard {
    metrics: Arc<Metrics>,
    surface: MetricSurface,
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.metrics.active_connections[self.surface as usize].fetch_sub(1, Ordering::Relaxed);
    }
}

/// [`AuditSink`] decorator that meters every recorded [`AuditTrail`] and every
/// sink write fault in [`Metrics`].
///
/// # Security invariant
///
/// Every audit write passing through [`crate::composition::Adapters`] updates
/// Prometheus counters atomically without altering the underlying sink's
/// success or failure return value.
pub(crate) struct MeteredAuditSink {
    inner: Arc<dyn AuditSink>,
    metrics: Arc<Metrics>,
}

impl MeteredAuditSink {
    pub(crate) fn new(inner: Arc<dyn AuditSink>, metrics: Arc<Metrics>) -> MeteredAuditSink {
        MeteredAuditSink { inner, metrics }
    }
}

impl AuditSink for MeteredAuditSink {
    fn record(&self, recorded_at: Timestamp, trail: AuditTrail) -> PortFuture<'_, ()> {
        Box::pin(async move {
            self.metrics.record_audit_trail(&trail);
            let result = self.inner.record(recorded_at, trail).await;
            if result.is_err() {
                self.metrics.record_audit_sink_error();
            }
            result
        })
    }

    fn query(&self, query: AuditQuery) -> PortFuture<'_, AuditPage> {
        self.inner.query(query)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carozo::{Principal, PrincipalId, PrincipalName, RefusalReason};

    #[test]
    fn renders_valid_prometheus_004_exposition_with_monotonic_histogram() {
        let metrics = Arc::new(Metrics::new());
        metrics.record_http_request(
            MetricSurface::Public,
            MetricRoute::Token,
            StatusCode::OK,
            Duration::from_millis(12),
        );
        metrics.record_http_request(
            MetricSurface::Admin,
            MetricRoute::AdminClients,
            StatusCode::CREATED,
            Duration::from_millis(3),
        );
        metrics.record_grpc_request(GrpcMethod::ListKeys, GrpcCode::Ok, Duration::from_millis(7));
        let mut trail = AuditTrail::empty();
        let principal = Principal::new(
            PrincipalId::parse("demo").unwrap(),
            PrincipalName::parse("demo").unwrap(),
        );
        trail.push(AuditEvent::signin_succeeded(&principal));
        trail.push(AuditEvent::signin_refused(RefusalReason::CredentialRefused));
        trail.push(AuditEvent::rate_limited(RateLimitSurface::Public));
        metrics.record_audit_trail(&trail);
        metrics.record_audit_sink_error();

        let _conn = metrics.enter_connection(MetricSurface::Public);
        let body = metrics.render_prometheus(2);

        assert!(body.contains("# TYPE persica_http_requests_total counter\n"));
        assert!(body.contains(
            "persica_http_requests_total{surface=\"public\",route=\"token\",status_class=\"2xx\"} 1\n"
        ));
        assert!(body.contains("# TYPE persica_http_request_duration_seconds histogram\n"));
        assert!(body.contains(
            "persica_http_request_duration_seconds_bucket{surface=\"public\",le=\"0.025\"} 1\n"
        ));
        assert!(body.contains(
            "persica_http_request_duration_seconds_bucket{surface=\"public\",le=\"+Inf\"} 1\n"
        ));
        assert!(
            body.contains("persica_http_request_duration_seconds_count{surface=\"public\"} 1\n")
        );
        assert!(body.contains("# TYPE persica_grpc_requests_total counter\n"));
        assert!(body.contains("persica_grpc_requests_total{method=\"list_keys\",code=\"ok\"} 1\n"));
        assert!(body.contains("# TYPE persica_grpc_request_duration_seconds histogram\n"));
        assert!(body.contains("persica_grpc_request_duration_seconds_bucket{le=\"0.01\"} 1\n"));
        assert!(body.contains("persica_grpc_request_duration_seconds_bucket{le=\"+Inf\"} 1\n"));
        assert!(body.contains("persica_grpc_request_duration_seconds_count 1\n"));
        assert!(body.contains("persica_auth_attempts_total{outcome=\"succeeded\"} 1\n"));
        assert!(body.contains("persica_auth_attempts_total{outcome=\"refused\"} 1\n"));
        assert!(body.contains("persica_rate_limited_total{surface=\"public\"} 1\n"));
        assert!(body.contains("persica_audit_events_total{event=\"signin_succeeded\"} 1\n"));
        assert!(body.contains("persica_audit_sink_errors_total 1\n"));
        assert!(body.contains("persica_active_connections{surface=\"public\"} 1\n"));
        assert!(body.contains("persica_signing_keys_published 2\n"));
        assert!(body.contains("persica_ready 1\n"));

        // Verify no principal, client, or IP values leak into the exposition.
        assert!(!body.contains("demo"));
    }

    #[tokio::test]
    async fn metered_audit_sink_does_not_increment_metrics_until_polled() {
        let metrics = Arc::new(Metrics::new());
        let inner = Arc::new(crate::memory::MemoryAuditSink::new());
        let sink = MeteredAuditSink::new(inner, Arc::clone(&metrics));
        let now = Timestamp::from_millis(1_700_000_000_000);
        let principal = Principal::new(
            PrincipalId::parse("demo").unwrap(),
            PrincipalName::parse("demo").unwrap(),
        );

        let mut unpolled_trail = AuditTrail::empty();
        unpolled_trail.push(AuditEvent::signin_succeeded(&principal));
        let unpolled = sink.record(now, unpolled_trail);
        drop(unpolled);

        let before = metrics.render_prometheus(0);
        assert!(before.contains("persica_auth_attempts_total{outcome=\"succeeded\"} 0\n"));
        assert!(before.contains("persica_audit_events_total{event=\"signin_succeeded\"} 0\n"));

        let mut polled_trail = AuditTrail::empty();
        polled_trail.push(AuditEvent::signin_succeeded(&principal));
        sink.record(now, polled_trail)
            .await
            .expect("recording succeeds");

        let after = metrics.render_prometheus(0);
        assert!(after.contains("persica_auth_attempts_total{outcome=\"succeeded\"} 1\n"));
        assert!(after.contains("persica_audit_events_total{event=\"signin_succeeded\"} 1\n"));
    }

    #[test]
    fn mtls_trust_bundle_reload_metrics_track_succeeded_and_failed_outcomes() {
        let metrics = Metrics::new();
        let initial = metrics.render_prometheus(0);
        assert!(initial.contains("# TYPE persica_mtls_trust_bundle_reloads_total counter\n"));
        assert!(
            initial.contains("persica_mtls_trust_bundle_reloads_total{outcome=\"succeeded\"} 0\n")
        );
        assert!(
            initial.contains("persica_mtls_trust_bundle_reloads_total{outcome=\"failed\"} 0\n")
        );

        metrics.record_mtls_trust_reload();
        metrics.record_mtls_trust_reload();
        metrics.record_mtls_trust_reload_error();

        let updated = metrics.render_prometheus(0);
        assert!(
            updated.contains("persica_mtls_trust_bundle_reloads_total{outcome=\"succeeded\"} 2\n")
        );
        assert!(
            updated.contains("persica_mtls_trust_bundle_reloads_total{outcome=\"failed\"} 1\n")
        );
    }
}
