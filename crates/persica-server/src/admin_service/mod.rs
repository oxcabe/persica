//! HTTP adapter for the isolated `[admin]` listener (`/admin/v1/*`).
//!
//! Translates HTTP/2 JSON requests into [`AdminControl`] operations and
//! serializes non-secret JSON views and Prometheus exposition responses inside
//! [`ResponseBody`], which supports both length-delimited REST payloads and
//! HTTP/2 trailer frames for gRPC responses.
//!
//! # Security invariant
//!
//! Every request passes per-peer rate limiting and constant-time Bearer token
//! verification through [`AdminControl::authorize`] before reaching any
//! handler. Zero CORS headers are ever emitted, every response carries
//! `Cache-Control: no-store`, `Pragma: no-cache`, and
//! `X-Content-Type-Options: nosniff`, JSON payloads deny unknown fields, and
//! returned JSON views never include client secret hashes or Argon2id
//! credential verifiers.

mod body;
pub(crate) mod wire;

use core::convert::Infallible;
use core::net::{IpAddr, Ipv4Addr};
use core::time::Duration;
use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use carozo::{
    AdminTokenHash, ClientId, ClientStatus, KeyId, PasskeyCredentialId, PrincipalId, PrincipalName,
    Timestamp, TrustedIssuerId,
};
use http::header::{ALLOW, CONTENT_TYPE, X_CONTENT_TYPE_OPTIONS};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body_util::Full;
use hyper::body::Incoming;
use serde::Deserialize;

pub use self::body::ResponseBody;
pub(crate) use self::body::extract_bearer_token;

use self::body::{admin_error_response, empty, error_json, json_body, with_no_store};
use self::wire::{
    ClientListResponse, ClientRequestBody, ClientStatusResponse, ClientView, KeyListResponse,
    KeyTransitionRequest, PrincipalFactorsView, PrincipalListResponse, PrincipalRequestBody,
    PrincipalView, SetClientStatusRequest, TlsCertificateView, TrustedIssuerListResponse,
    TrustedIssuerRequestBody, TrustedIssuerView, parse_audit_query, parse_list_query,
};
use crate::admin_control::{AdminControl, AdminTokenRing};
use crate::admin_grpc;
use crate::admin_router::{self, AdminResolution, AdminRoute};
use crate::composition::Adapters;
use crate::config::{AdminConfig, Config};
use crate::http_util;
use crate::keys::FileKeys;
use crate::metrics::{MetricRoute, MetricSurface, Metrics, PROMETHEUS_CONTENT_TYPE};
use crate::mtls::MtlsTrust;
use crate::pages::NOSNIFF;
use crate::service::{BODY_READ_TIMEOUT, BodyError, CloseSignal, Routes, collect_body};
use crate::telemetry::{self, SpanContext, SpanRecord, TelemetryExporter};
use crate::tls::Tls;
use crate::tls_internal::InternalPki;

/// Signing key lifecycle transition dispatched by [`AdminRoutes::key_transition_handler`].
#[derive(Clone, Copy)]
enum KeyTransition {
    Stage,
    Promote,
    Retire,
}

/// Route surface served exclusively on the isolated `[admin]` listener.
///
/// # Security invariant
///
/// Delegates every authentication, rate-limiting, validation, and state
/// mutation decision to [`AdminControl`] while bounding request body size and
/// read duration through [`collect_body`].
pub struct AdminRoutes {
    control: AdminControl,
    body_read_timeout: Duration,
    grpc_enabled: bool,
    telemetry: Option<TelemetryExporter>,
}

impl AdminRoutes {
    /// Builds the administrative route surface bound to `token_hash`, `adapters`,
    /// `public_routes`, `file_keys`, `tls`, and startup `config`.
    ///
    /// # Security invariant
    ///
    /// Enforces [`BODY_READ_TIMEOUT`] by default, enables unary gRPC only when
    /// `admin.grpc_enabled = true`, and initializes the underlying
    /// [`AdminControl`] rate limiter and TLS metrics from `config`.
    #[must_use]
    pub fn new(
        token_hash: AdminTokenHash,
        adapters: Adapters,
        public_routes: Arc<Routes>,
        file_keys: Arc<FileKeys>,
        tls: Tls,
        config: &Config,
    ) -> AdminRoutes {
        let grpc_enabled = config.admin().is_some_and(AdminConfig::grpc_enabled);
        AdminRoutes::from_control(AdminControl::new(
            token_hash,
            adapters,
            public_routes,
            file_keys,
            tls,
            config,
        ))
        .with_grpc_enabled(grpc_enabled)
    }

    /// Builds the administrative route surface around a pre-configured
    /// [`AdminControl`] instance.
    ///
    /// # Security invariant
    ///
    /// Applies [`BODY_READ_TIMEOUT`] to all request body reads and leaves the
    /// unary gRPC surface disabled unless enabled explicitly with
    /// [`AdminRoutes::with_grpc_enabled`].
    #[must_use]
    pub const fn from_control(control: AdminControl) -> AdminRoutes {
        AdminRoutes {
            control,
            body_read_timeout: BODY_READ_TIMEOUT,
            grpc_enabled: false,
            telemetry: None,
        }
    }

    /// Attaches a bounded OTLP trace exporter to this administrative route
    /// surface (covering both REST and unary gRPC requests).
    ///
    /// # Security invariant
    ///
    /// Enqueues closed-attribute spans strictly via non-blocking `try_send` so
    /// trace export never blocks or fails administrative traffic.
    #[must_use]
    pub fn with_telemetry(mut self, telemetry: TelemetryExporter) -> Self {
        self.telemetry = Some(telemetry);
        self
    }

    /// Enables or disables the unary administrative gRPC surface on this
    /// listener.
    ///
    /// # Security invariant
    ///
    /// Defaults to `false` so deployments expose administrative gRPC only by
    /// explicit opt-in.
    #[must_use]
    pub const fn with_grpc_enabled(mut self, grpc_enabled: bool) -> Self {
        self.grpc_enabled = grpc_enabled;
        self
    }

    /// Attaches an embedded local PKI manager so `POST /admin/v1/tls/reload`
    /// rotates the active leaf certificate immediately in `internal` mode.
    ///
    /// # Security invariant
    ///
    /// Forwards the handle to [`AdminControl::with_internal_pki`] without
    /// exposing private key material to request handlers.
    #[must_use]
    pub fn with_internal_pki(mut self, pki: Arc<InternalPki>) -> Self {
        self.control = self.control.with_internal_pki(pki);
        self
    }

    /// Attaches the live mutual TLS trust manager so `POST /admin/v1/tls/reload`
    /// and `ReloadTlsCertificate` reload general CA and SPIFFE trust bundles
    /// atomically alongside server certificate reloads.
    ///
    /// # Security invariant
    ///
    /// Forwards the trust handle to [`AdminControl::with_mtls_trust`] without
    /// exposing private key material to request handlers.
    #[must_use]
    pub fn with_mtls_trust(mut self, trust: MtlsTrust) -> Self {
        self.control = self.control.with_mtls_trust(trust);
        self
    }

    /// Returns a cloned handle to the shared live administrative token ring
    /// used by `SIGHUP` reloaders.
    ///
    /// # Security invariant
    ///
    /// Exposes only atomic verification and replacement operations without
    /// disclosing verifier bytes.
    #[must_use]
    pub fn token_ring(&self) -> AdminTokenRing {
        self.control.token_ring()
    }

    /// Returns the shared transport-neutral [`AdminControl`] instance.
    ///
    /// # Security invariant
    ///
    /// Exposes only the authorized control-plane interface without leaking
    /// internal secret fields.
    #[must_use]
    pub const fn control(&self) -> &AdminControl {
        &self.control
    }

    /// Returns the shared lock-free Prometheus metrics registry.
    ///
    /// # Security invariant
    ///
    /// Exposes only bounded closed-label metrics without peer or credential
    /// dimensions.
    #[must_use]
    pub fn metrics(&self) -> &Arc<Metrics> {
        self.control.metrics()
    }

    /// Returns the administrative route surface with a different body read
    /// deadline.
    ///
    /// # Security invariant
    ///
    /// Bounds how long one peer can hold an administrative handler waiting for
    /// a request body; a caller cannot remove this bound.
    #[must_use]
    pub const fn with_body_read_timeout(mut self, body_read_timeout: Duration) -> Self {
        self.body_read_timeout = body_read_timeout;
        self
    }

    /// Handles one incoming HTTP/2 request from socket address `peer_ip`.
    ///
    /// # Security invariant
    ///
    /// Logs only surface, method, path, and status code without headers,
    /// query strings, or body bytes, and keys rate limiting strictly on
    /// `peer_ip`.
    pub async fn handle_from(
        &self,
        request: Request<Incoming>,
        peer_ip: IpAddr,
        close: &CloseSignal,
    ) -> Result<Response<ResponseBody>, Infallible> {
        let (parts, body) = request.into_parts();
        let method = parts.method;
        let path = parts.uri.path().to_owned();
        let response = self
            .route(&method, &parts.uri, &parts.headers, body, peer_ip, close)
            .await;
        tracing::info!(
            surface = "admin",
            method = %method,
            path = %path,
            status = response.status().as_u16(),
            "admin request served"
        );
        Ok(response)
    }

    /// Direct in-process helper for integration tests with an explicit peer
    /// socket address.
    ///
    /// # Security invariant
    ///
    /// Executes the exact same routing, authorization, rate-limiting, and body
    /// collection path that [`AdminRoutes::handle_from`] uses on live sockets.
    pub async fn answer_from(
        &self,
        method: Method,
        target: &str,
        headers: HeaderMap,
        body: Bytes,
        peer_ip: IpAddr,
    ) -> Response<ResponseBody> {
        let close = CloseSignal::new();
        let uri: Uri = target.parse().unwrap_or_else(|_| Uri::from_static("/"));
        self.route(&method, &uri, &headers, Full::new(body), peer_ip, &close)
            .await
    }

    /// Direct in-process helper using the IPv4 loopback peer address.
    ///
    /// # Security invariant
    ///
    /// Executes the exact same request handling path as
    /// [`AdminRoutes::answer_from`].
    pub async fn answer_with(
        &self,
        method: Method,
        target: &str,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response<ResponseBody> {
        self.answer_from(
            method,
            target,
            headers,
            body,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .await
    }

    async fn route<B>(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: B,
        peer_ip: IpAddr,
        close: &CloseSignal,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let now = self.control.now();
        if self.grpc_enabled && admin_grpc::is_grpc_request(headers) {
            return admin_grpc::handle(
                &self.control,
                method,
                uri.path(),
                headers,
                body,
                peer_ip,
                close,
                self.body_read_timeout,
                now,
                self.telemetry.as_ref(),
            )
            .await;
        }

        let started = Instant::now();
        let span_start = self.telemetry.as_ref().map(|_| {
            (
                SpanContext::from_headers(headers),
                telemetry::unix_nanos_now(),
            )
        });
        let resolved = admin_router::resolve(method, uri.path());
        let metric_route = match &resolved {
            AdminResolution::Found(route) | AdminResolution::MethodNotAllowed(route) => {
                MetricRoute::from_admin(route)
            }
            AdminResolution::NotFound => MetricRoute::Unknown,
        };
        let response = self
            .dispatch(resolved, method, uri, headers, body, peer_ip, close, now)
            .await;
        let elapsed = started.elapsed();
        self.control.metrics().record_http_request(
            MetricSurface::Admin,
            metric_route,
            response.status(),
            elapsed,
        );
        if let (Some(exporter), Some((ctx, start_ns))) = (self.telemetry.as_ref(), span_start) {
            exporter.record_span(SpanRecord::http(
                ctx,
                MetricSurface::Admin,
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
        resolved: AdminResolution,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: B,
        peer_ip: IpAddr,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let bearer = extract_bearer_token(headers);
        if let Err(error) = self.control.authorize(peer_ip, bearer.as_ref(), now).await {
            return admin_error_response(error);
        }

        match resolved {
            AdminResolution::Found(AdminRoute::Clients) if method == Method::POST => {
                self.create_client(headers, body, close, now).await
            }
            AdminResolution::Found(AdminRoute::Clients) => {
                self.list_clients_handler(uri.query().unwrap_or(""), now)
                    .await
            }
            AdminResolution::Found(AdminRoute::Client(id)) if method == Method::GET => {
                self.get_client_handler(id, now).await
            }
            AdminResolution::Found(AdminRoute::Client(id)) if method == Method::PUT => {
                self.put_client_handler(id, headers, body, close, now).await
            }
            AdminResolution::Found(AdminRoute::Client(id)) => {
                self.delete_client_handler(id, now).await
            }
            AdminResolution::Found(AdminRoute::ClientJwks(id)) => {
                self.update_client_jwks_handler(id, headers, body, close, now)
                    .await
            }
            AdminResolution::Found(AdminRoute::ClientStatus(id)) => {
                self.set_client_status_handler(id, headers, body, close, now)
                    .await
            }
            AdminResolution::Found(AdminRoute::TrustedIssuers) if method == Method::POST => {
                self.create_trusted_issuer_handler(headers, body, close, now)
                    .await
            }
            AdminResolution::Found(AdminRoute::TrustedIssuers) => {
                self.list_trusted_issuers_handler(uri.query().unwrap_or(""), now)
                    .await
            }
            AdminResolution::Found(AdminRoute::TrustedIssuer(id)) if method == Method::GET => {
                self.get_trusted_issuer_handler(id, now).await
            }
            AdminResolution::Found(AdminRoute::TrustedIssuer(id)) if method == Method::PUT => {
                self.put_trusted_issuer_handler(id, headers, body, close, now)
                    .await
            }
            AdminResolution::Found(AdminRoute::TrustedIssuer(id)) => {
                self.delete_trusted_issuer_handler(id, now).await
            }
            AdminResolution::Found(AdminRoute::Principals) if method == Method::POST => {
                self.create_principal(headers, body, close, now).await
            }
            AdminResolution::Found(AdminRoute::Principals) => {
                self.list_principals_handler(uri.query().unwrap_or(""), now)
                    .await
            }
            AdminResolution::Found(AdminRoute::Principal(id)) if method == Method::GET => {
                self.get_principal_handler(id, now).await
            }
            AdminResolution::Found(AdminRoute::Principal(id)) if method == Method::PUT => {
                self.put_principal_handler(id, headers, body, close, now)
                    .await
            }
            AdminResolution::Found(AdminRoute::Principal(id)) => {
                self.delete_principal_handler(id, now).await
            }
            AdminResolution::Found(AdminRoute::PrincipalFactors(id)) => {
                self.list_factors_handler(id, now).await
            }
            AdminResolution::Found(AdminRoute::PrincipalPasskey(id, credential_id)) => {
                self.delete_passkey_handler(id, credential_id, now).await
            }
            AdminResolution::Found(AdminRoute::PrincipalTotp(id)) => {
                self.delete_totp_handler(id, now).await
            }
            AdminResolution::Found(AdminRoute::Lockout(name)) => {
                self.clear_lockout_handler(name, now).await
            }
            AdminResolution::Found(AdminRoute::Keys) => self.list_keys_handler().await,
            AdminResolution::Found(AdminRoute::KeyStage) => {
                self.key_transition_handler(KeyTransition::Stage, headers, body, close, now)
                    .await
            }
            AdminResolution::Found(AdminRoute::KeyPromote) => {
                self.key_transition_handler(KeyTransition::Promote, headers, body, close, now)
                    .await
            }
            AdminResolution::Found(AdminRoute::KeyRetire) => {
                self.key_transition_handler(KeyTransition::Retire, headers, body, close, now)
                    .await
            }
            AdminResolution::Found(AdminRoute::Audit) => {
                self.query_audit_handler(uri.query().unwrap_or("")).await
            }
            AdminResolution::Found(AdminRoute::Tls) => self.get_tls_handler(),
            AdminResolution::Found(AdminRoute::TlsReload) => self.reload_tls_handler(now).await,
            AdminResolution::Found(AdminRoute::Metrics) => self.metrics_handler(),
            AdminResolution::MethodNotAllowed(route) => {
                let mut resp = empty(StatusCode::METHOD_NOT_ALLOWED);
                resp.headers_mut()
                    .insert(ALLOW, HeaderValue::from_static(route.allowed_methods()));
                resp
            }
            AdminResolution::NotFound => error_json(StatusCode::NOT_FOUND, "not_found"),
        }
    }

    async fn read_body<B>(
        &self,
        body: B,
        close: &CloseSignal,
    ) -> Result<Bytes, Response<ResponseBody>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        match collect_body(body, self.body_read_timeout).await {
            Ok(bytes) => Ok(bytes),
            Err(BodyError::TooLarge) => Err(empty(StatusCode::PAYLOAD_TOO_LARGE)),
            Err(BodyError::Timeout) => {
                close.raise();
                Err(empty(StatusCode::REQUEST_TIMEOUT))
            }
            Err(BodyError::Unreadable) => {
                Err(error_json(StatusCode::BAD_REQUEST, "invalid_request"))
            }
        }
    }

    async fn read_json_body<B, T>(
        &self,
        headers: &HeaderMap,
        body: B,
        close: &CloseSignal,
    ) -> Result<T, Response<ResponseBody>>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        T: for<'de> Deserialize<'de>,
    {
        if !http_util::is_json(headers) {
            return Err(error_json(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
            ));
        }
        let bytes = self.read_body(body, close).await?;
        serde_json::from_slice(&bytes)
            .map_err(|_| error_json(StatusCode::BAD_REQUEST, "invalid_request"))
    }

    async fn create_client<B>(
        &self,
        headers: &HeaderMap,
        body: B,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let payload: ClientRequestBody = match self.read_json_body(headers, body, close).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
        let draft = match payload.into_create_draft() {
            Ok(draft) => draft,
            Err(error) => return admin_error_response(error),
        };
        match self.control.create_client(draft, now).await {
            Ok(created) => json_body(StatusCode::CREATED, &ClientView::from_domain(&created)),
            Err(error) => admin_error_response(error),
        }
    }

    async fn put_client_handler<B>(
        &self,
        id: ClientId,
        headers: &HeaderMap,
        body: B,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let payload: ClientRequestBody = match self.read_json_body(headers, body, close).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
        let draft = match payload.into_put_draft(&id) {
            Ok(draft) => draft,
            Err(error) => return admin_error_response(error),
        };
        match self.control.put_client(draft, now).await {
            Ok((client, created)) => {
                let status = if created {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                };
                json_body(status, &ClientView::from_domain(&client))
            }
            Err(error) => admin_error_response(error),
        }
    }

    async fn get_client_handler(&self, id: ClientId, now: Timestamp) -> Response<ResponseBody> {
        match self.control.get_client(id, now).await {
            Ok(client) => json_body(StatusCode::OK, &ClientView::from_domain(&client)),
            Err(error) => admin_error_response(error),
        }
    }

    async fn delete_client_handler(&self, id: ClientId, now: Timestamp) -> Response<ResponseBody> {
        match self.control.delete_client(id, now).await {
            Ok(()) => empty(StatusCode::NO_CONTENT),
            Err(error) => admin_error_response(error),
        }
    }

    async fn update_client_jwks_handler<B>(
        &self,
        id: ClientId,
        headers: &HeaderMap,
        body: B,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if !http_util::is_json(headers) {
            return error_json(StatusCode::UNSUPPORTED_MEDIA_TYPE, "unsupported_media_type");
        }
        let bytes = match self.read_body(body, close).await {
            Ok(bytes) => bytes,
            Err(response) => return response,
        };
        match self.control.update_client_jwks(id, &bytes, now).await {
            Ok(client) => json_body(StatusCode::OK, &ClientView::from_domain(&client)),
            Err(error) => admin_error_response(error),
        }
    }

    async fn set_client_status_handler<B>(
        &self,
        id: ClientId,
        headers: &HeaderMap,
        body: B,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let payload: SetClientStatusRequest = match self.read_json_body(headers, body, close).await
        {
            Ok(p) => p,
            Err(resp) => return resp,
        };
        let Some(status) = ClientStatus::parse(&payload.status) else {
            return error_json(StatusCode::BAD_REQUEST, "invalid_client_status");
        };
        let client_id = id.as_str().to_owned();
        match self.control.set_client_status(id, status, now).await {
            Ok((updated_status, revoked_grants)) => json_body(
                StatusCode::OK,
                &ClientStatusResponse {
                    client_id,
                    status: updated_status.as_str(),
                    revoked_grants,
                },
            ),
            Err(error) => admin_error_response(error),
        }
    }

    async fn create_trusted_issuer_handler<B>(
        &self,
        headers: &HeaderMap,
        body: B,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let payload: TrustedIssuerRequestBody =
            match self.read_json_body(headers, body, close).await {
                Ok(p) => p,
                Err(resp) => return resp,
            };
        let draft = match payload.into_create_draft() {
            Ok(draft) => draft,
            Err(error) => return admin_error_response(error),
        };
        match self.control.create_trusted_issuer(draft, now).await {
            Ok(created) => json_body(
                StatusCode::CREATED,
                &TrustedIssuerView::from_domain(&created),
            ),
            Err(error) => admin_error_response(error),
        }
    }

    async fn put_trusted_issuer_handler<B>(
        &self,
        id: TrustedIssuerId,
        headers: &HeaderMap,
        body: B,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let payload: TrustedIssuerRequestBody =
            match self.read_json_body(headers, body, close).await {
                Ok(p) => p,
                Err(resp) => return resp,
            };
        let draft = match payload.into_put_draft(&id) {
            Ok(draft) => draft,
            Err(error) => return admin_error_response(error),
        };
        match self.control.put_trusted_issuer(draft, now).await {
            Ok((issuer, created)) => {
                let status = if created {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                };
                json_body(status, &TrustedIssuerView::from_domain(&issuer))
            }
            Err(error) => admin_error_response(error),
        }
    }

    async fn get_trusted_issuer_handler(
        &self,
        id: TrustedIssuerId,
        now: Timestamp,
    ) -> Response<ResponseBody> {
        match self.control.get_trusted_issuer(id, now).await {
            Ok(issuer) => json_body(StatusCode::OK, &TrustedIssuerView::from_domain(&issuer)),
            Err(error) => admin_error_response(error),
        }
    }

    async fn list_trusted_issuers_handler(
        &self,
        query: &str,
        now: Timestamp,
    ) -> Response<ResponseBody> {
        let (after, limit) = match parse_list_query(query, TrustedIssuerId::parse) {
            Ok(parsed) => parsed,
            Err(()) => return error_json(StatusCode::BAD_REQUEST, "invalid_query"),
        };
        match self.control.list_trusted_issuers(after, limit, now).await {
            Ok(page) => {
                let views: Vec<TrustedIssuerView> = page
                    .items
                    .iter()
                    .map(TrustedIssuerView::from_domain)
                    .collect();
                let next_cursor = page.next_cursor.map(|id| id.as_str().to_owned());
                json_body(
                    StatusCode::OK,
                    &TrustedIssuerListResponse {
                        trusted_issuers: views,
                        next_cursor,
                    },
                )
            }
            Err(error) => admin_error_response(error),
        }
    }

    async fn delete_trusted_issuer_handler(
        &self,
        id: TrustedIssuerId,
        now: Timestamp,
    ) -> Response<ResponseBody> {
        match self.control.delete_trusted_issuer(id, now).await {
            Ok(()) => empty(StatusCode::NO_CONTENT),
            Err(error) => admin_error_response(error),
        }
    }

    async fn list_clients_handler(&self, query: &str, now: Timestamp) -> Response<ResponseBody> {
        let (after, limit) = match parse_list_query(query, ClientId::parse) {
            Ok(parsed) => parsed,
            Err(()) => return error_json(StatusCode::BAD_REQUEST, "invalid_query"),
        };
        match self.control.list_clients(after, limit, now).await {
            Ok(page) => {
                let views: Vec<ClientView> =
                    page.items.iter().map(ClientView::from_domain).collect();
                let next_cursor = page.next_cursor.map(|id| id.as_str().to_owned());
                json_body(
                    StatusCode::OK,
                    &ClientListResponse {
                        clients: views,
                        next_cursor,
                    },
                )
            }
            Err(error) => admin_error_response(error),
        }
    }

    async fn create_principal<B>(
        &self,
        headers: &HeaderMap,
        body: B,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let payload: PrincipalRequestBody = match self.read_json_body(headers, body, close).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
        let draft = match payload.into_create_draft() {
            Ok(draft) => draft,
            Err(error) => return admin_error_response(error),
        };
        match self.control.create_principal(draft, now).await {
            Ok(created) => json_body(StatusCode::CREATED, &PrincipalView::from_domain(&created)),
            Err(error) => admin_error_response(error),
        }
    }

    async fn put_principal_handler<B>(
        &self,
        id: PrincipalId,
        headers: &HeaderMap,
        body: B,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let payload: PrincipalRequestBody = match self.read_json_body(headers, body, close).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
        let draft = match payload.into_put_draft(&id) {
            Ok(draft) => draft,
            Err(error) => return admin_error_response(error),
        };
        match self.control.put_principal(draft, now).await {
            Ok((principal, created)) => {
                let status = if created {
                    StatusCode::CREATED
                } else {
                    StatusCode::OK
                };
                json_body(status, &PrincipalView::from_domain(&principal))
            }
            Err(error) => admin_error_response(error),
        }
    }

    async fn get_principal_handler(
        &self,
        id: PrincipalId,
        now: Timestamp,
    ) -> Response<ResponseBody> {
        match self.control.get_principal(id, now).await {
            Ok(principal) => json_body(StatusCode::OK, &PrincipalView::from_domain(&principal)),
            Err(error) => admin_error_response(error),
        }
    }

    async fn delete_principal_handler(
        &self,
        id: PrincipalId,
        now: Timestamp,
    ) -> Response<ResponseBody> {
        match self.control.delete_principal(id, now).await {
            Ok(()) => empty(StatusCode::NO_CONTENT),
            Err(error) => admin_error_response(error),
        }
    }

    async fn list_factors_handler(
        &self,
        id: PrincipalId,
        now: Timestamp,
    ) -> Response<ResponseBody> {
        match self.control.list_factors(id, now).await {
            Ok(factors) => json_body(StatusCode::OK, &PrincipalFactorsView::from_domain(&factors)),
            Err(error) => admin_error_response(error),
        }
    }

    async fn delete_passkey_handler(
        &self,
        id: PrincipalId,
        credential_id: PasskeyCredentialId,
        now: Timestamp,
    ) -> Response<ResponseBody> {
        match self.control.delete_passkey(id, credential_id, now).await {
            Ok(()) => empty(StatusCode::NO_CONTENT),
            Err(error) => admin_error_response(error),
        }
    }

    async fn delete_totp_handler(&self, id: PrincipalId, now: Timestamp) -> Response<ResponseBody> {
        match self.control.delete_totp(id, now).await {
            Ok(()) => empty(StatusCode::NO_CONTENT),
            Err(error) => admin_error_response(error),
        }
    }

    async fn list_principals_handler(&self, query: &str, now: Timestamp) -> Response<ResponseBody> {
        let (after, limit) = match parse_list_query(query, PrincipalId::parse) {
            Ok(parsed) => parsed,
            Err(()) => return error_json(StatusCode::BAD_REQUEST, "invalid_query"),
        };
        match self.control.list_principals(after, limit, now).await {
            Ok(page) => {
                let views: Vec<PrincipalView> =
                    page.items.iter().map(PrincipalView::from_domain).collect();
                let next_cursor = page.next_cursor.map(|id| id.as_str().to_owned());
                json_body(
                    StatusCode::OK,
                    &PrincipalListResponse {
                        principals: views,
                        next_cursor,
                    },
                )
            }
            Err(error) => admin_error_response(error),
        }
    }

    async fn clear_lockout_handler(
        &self,
        name: PrincipalName,
        now: Timestamp,
    ) -> Response<ResponseBody> {
        match self.control.clear_lockout(name, now).await {
            Ok(()) => empty(StatusCode::NO_CONTENT),
            Err(error) => admin_error_response(error),
        }
    }

    async fn list_keys_handler(&self) -> Response<ResponseBody> {
        match self.control.list_keys().await {
            Ok(snapshot) => json_body(StatusCode::OK, &KeyListResponse::from_snapshot(&snapshot)),
            Err(error) => admin_error_response(error),
        }
    }

    async fn key_transition_handler<B>(
        &self,
        transition: KeyTransition,
        headers: &HeaderMap,
        body: B,
        close: &CloseSignal,
        now: Timestamp,
    ) -> Response<ResponseBody>
    where
        B: hyper::body::Body<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let payload: KeyTransitionRequest = match self.read_json_body(headers, body, close).await {
            Ok(p) => p,
            Err(resp) => return resp,
        };
        let Ok(kid) = KeyId::parse(&payload.kid) else {
            return error_json(StatusCode::BAD_REQUEST, "invalid_key_id");
        };
        let result = match transition {
            KeyTransition::Stage => self.control.stage_key(kid, now).await,
            KeyTransition::Promote => self.control.promote_key(kid, now).await,
            KeyTransition::Retire => self.control.retire_key(kid, now).await,
        };
        match result {
            Ok(snapshot) => json_body(StatusCode::OK, &KeyListResponse::from_snapshot(&snapshot)),
            Err(error) => admin_error_response(error),
        }
    }

    async fn query_audit_handler(&self, query_str: &str) -> Response<ResponseBody> {
        let query = match parse_audit_query(query_str) {
            Ok(q) => q,
            Err(()) => return error_json(StatusCode::BAD_REQUEST, "invalid_query"),
        };
        match self.control.query_audit(query).await {
            Ok(page) => json_body(StatusCode::OK, &page),
            Err(error) => admin_error_response(error),
        }
    }

    fn get_tls_handler(&self) -> Response<ResponseBody> {
        match self.control.get_tls_certificate() {
            Ok(meta) => json_body(StatusCode::OK, &TlsCertificateView::from_metadata(&meta)),
            Err(error) => admin_error_response(error),
        }
    }

    async fn reload_tls_handler(&self, now: Timestamp) -> Response<ResponseBody> {
        match self.control.reload_tls_certificate(now).await {
            Ok(meta) => json_body(StatusCode::OK, &TlsCertificateView::from_metadata(&meta)),
            Err(error) => admin_error_response(error),
        }
    }

    fn metrics_handler(&self) -> Response<ResponseBody> {
        let body = self.control.render_prometheus_metrics();
        let mut response = Response::new(ResponseBody::from_full(Bytes::from(body)));
        *response.status_mut() = StatusCode::OK;
        let headers = response.headers_mut();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static(PROMETHEUS_CONTENT_TYPE),
        );
        headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static(NOSNIFF));
        with_no_store(response)
    }
}
