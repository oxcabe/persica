//! The listening socket, the TLS handshake, the accept loop, and the
//! connection lifecycle.
//!
//! [`Server`] binds an address from the configuration, reports the address that
//! the operating system chose, and serves HTTP/2 over TLS 1.3 until a
//! caller-supplied future resolves. The accept loop continuously reaps
//! completed connection tasks so memory stays bounded across closed
//! connections. Shutdown stops the accept loop, lets every in-flight request
//! finish within the drain deadline, and returns once every connection closes.
//!
//! # Security invariant
//!
//! Every connection completes a TLS 1.3 handshake under [`HANDSHAKE_TIMEOUT`],
//! delivers its first request head within [`FIRST_HEAD_TIMEOUT`], closes when
//! idle for [`IDLE_CONNECTION_TIMEOUT`], and closes when its total lifetime
//! reaches [`MAX_CONNECTION_LIFETIME`]. Concurrent connections are bounded by
//! [`MAX_CONNECTIONS`], and permits are acquired before the TLS handshake so
//! excess peers close with no bytes written. A connection whose negotiated
//! application protocol is not `h2` closes before reading any application
//! frame. Completed tasks are reaped inside the accept loop rather than
//! accumulating until shutdown.

use core::convert::Infallible;
use core::fmt;
use core::future::Future;
use core::net::{IpAddr, SocketAddr};
use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response};
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::AsyncWrite as _;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor};

use crate::acme::AcmeChallengeResponder;
use crate::acme::protocol::ACME_TLS_ALPN;
use crate::admin_service::AdminRoutes;
use crate::composition::system_clock;
use crate::config::Config;
use crate::metrics::MetricSurface;
use crate::mtls::MtlsTrust;
use crate::service::{CloseSignal, Routes};
use crate::tls::{ALPN, Tls};

/// How long a peer has to finish its TLS handshake, in seconds.
///
/// This timeout is short enough that a peer cannot hold a connection open by
/// sending one byte at a time, and long enough that a client on a slow link
/// completes a normal handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the first request head of a connection has to arrive, in seconds.
///
/// This value matches [`HANDSHAKE_TIMEOUT`], so both waits before a request
/// reaches the adapter obey the same bound.
pub const FIRST_HEAD_TIMEOUT: Duration = Duration::from_secs(10);

/// How long an active HTTP/2 connection can remain idle with no in-flight
/// streams before the server initiates graceful shutdown, in seconds.
///
/// This timer resets whenever a request starts or completes, so an active
/// client keeps its connection while an idle peer releases its connection
/// permit within a bounded window.
pub const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Maximum lifetime of a single accepted connection, in seconds.
///
/// Even a peer that sends periodic requests cannot hold one connection task
/// indefinitely across key or deployment rotations.
pub const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(1800);

/// How long the accept loop waits after a failed accept, in milliseconds.
///
/// A persistent accept failure such as an exhausted file descriptor table
/// returns immediately, so this pause prevents a busy spin loop.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// How long a draining connection can delay process shutdown.
const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// How many connections the server serves at once.
///
/// This cap bounds spawned tasks and file descriptors claimed by accepted
/// peers. A connection above this cap closes before the TLS handshake with no
/// bytes written.
pub const MAX_CONNECTIONS: usize = 1024;

/// How many concurrent streams one connection serves.
const MAX_CONCURRENT_STREAMS: u32 = 100;

/// The largest header list that one request can carry, in bytes.
///
/// Sized at 32 KiB so requests carrying both an `ML-DSA-87` DPoP-bound access
/// token and an `ML-DSA-87` DPoP proof (~17 KiB combined) clear HTTP/2 framing
/// limits without relaxing per-connection memory bounds.
const MAX_HEADER_LIST_SIZE: u32 = 32_768;

/// The largest frame that one connection accepts, in bytes.
const MAX_FRAME_SIZE: u32 = 16_384;

/// How often an idle connection is probed with an HTTP/2 PING, in seconds.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// How long a probed connection waits for its PING acknowledgement, in seconds.
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a connection closed for timeout or abandonment has to flush its
/// final frame, in milliseconds.
const ABANDONED_CLOSE_GRACE: Duration = Duration::from_millis(250);

/// Read-only view of how many connection tasks the accept loop currently tracks
/// in its [`JoinSet`].
///
/// # Security invariant
///
/// Exposes only an atomic task count and no peer address, connection handle,
/// or mutating capability.
#[derive(Clone, Debug)]
pub struct TrackedTasks(Arc<AtomicUsize>);

impl TrackedTasks {
    /// Returns the number of connection tasks currently held by the accept
    /// loop's [`JoinSet`].
    ///
    /// # Security invariant
    ///
    /// Reports only the tracked task count so callers and tests can verify
    /// that completed connection tasks are reaped before shutdown.
    #[must_use]
    pub fn count(&self) -> usize {
        self.0.load(Ordering::Acquire)
    }
}

/// TLS handshake strategy for one bound listener.
#[derive(Clone)]
enum HandshakeAcceptor {
    /// Standard TLS 1.3 handshake accepting `h2` connections directly.
    Direct(TlsAcceptor),
    /// Per-connection atomic mutual TLS snapshot coupling one acceptor and its
    /// matching client certificate verifier.
    Mtls(MtlsTrust),
    /// Lazy `ClientHello` inspection that routes `acme-tls/1` to the challenge
    /// responder and all other connections to the standard `h2` configuration.
    AcmeAlpn {
        standard: Arc<rustls::ServerConfig>,
        responder: AcmeChallengeResponder,
    },
}

/// Shared bound listening socket, TLS acceptor, lifecycle limits, and tracked
/// task counter used by [`Server`], [`AdminServer`], and [`MtlsServer`].
struct BoundListener {
    /// The socket that accepts connections.
    listener: TcpListener,
    /// The address that the socket bound.
    address: SocketAddr,
    /// The TLS handshake strategy applied to every accepted connection.
    handshake: HandshakeAcceptor,
    /// Lifecycle deadlines and concurrent connection cap.
    limits: ListenerLimits,
    /// Count of tasks currently tracked in the accept loop's `JoinSet`.
    tracked_tasks: Arc<AtomicUsize>,
}

impl BoundListener {
    async fn bind(listen: SocketAddr, tls: &Tls, max_connections: usize) -> io::Result<Self> {
        let listener = TcpListener::bind(listen).await?;
        let address = listener.local_addr()?;
        Ok(BoundListener {
            listener,
            address,
            handshake: HandshakeAcceptor::Direct(tls.acceptor()),
            limits: ListenerLimits {
                drain_timeout: DEFAULT_DRAIN_TIMEOUT,
                first_head_timeout: FIRST_HEAD_TIMEOUT,
                idle_timeout: IDLE_CONNECTION_TIMEOUT,
                max_lifetime: MAX_CONNECTION_LIFETIME,
                max_connections: max_connections.max(1),
            },
            tracked_tasks: Arc::new(AtomicUsize::new(0)),
        })
    }

    async fn bind_mtls(
        listen: SocketAddr,
        trust: MtlsTrust,
        max_connections: usize,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(listen).await?;
        let address = listener.local_addr()?;
        Ok(BoundListener {
            listener,
            address,
            handshake: HandshakeAcceptor::Mtls(trust),
            limits: ListenerLimits {
                drain_timeout: DEFAULT_DRAIN_TIMEOUT,
                first_head_timeout: FIRST_HEAD_TIMEOUT,
                idle_timeout: IDLE_CONNECTION_TIMEOUT,
                max_lifetime: MAX_CONNECTION_LIFETIME,
                max_connections: max_connections.max(1),
            },
            tracked_tasks: Arc::new(AtomicUsize::new(0)),
        })
    }

    const fn local_addr(&self) -> SocketAddr {
        self.address
    }

    fn tracked_tasks(&self) -> TrackedTasks {
        TrackedTasks(Arc::clone(&self.tracked_tasks))
    }

    async fn serve_listener<F>(self, surface: Surface, shutdown: F)
    where
        F: Future<Output = ()> + Send,
    {
        serve_listener(
            self.listener,
            surface,
            self.handshake,
            self.limits,
            self.tracked_tasks,
            shutdown,
        )
        .await;
    }
}

/// A bound listening socket that has not started to serve.
pub struct Server {
    /// Shared listener state, TLS acceptor, limits, and tracked task counter.
    listener: BoundListener,
    /// Standard `h2` server configuration retained until `run` so
    /// [`Server::with_acme_responder`] can switch the listener to lazy ALPN
    /// dispatch without duplicating configuration on every connection.
    standard_tls_config: Arc<rustls::ServerConfig>,
    /// The route surface that every connection serves.
    routes: Arc<Routes>,
}

impl fmt::Debug for Server {
    /// Writes the bound address and connection cap without exposing key
    /// material.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Server")
            .field("address", &self.listener.address)
            .field("cap", &self.listener.limits.max_connections)
            .finish_non_exhaustive()
    }
}

impl Server {
    /// Binds the address that the configuration names.
    ///
    /// # Security invariant
    ///
    /// The socket binds from a parsed [`SocketAddr`], carries the startup TLS
    /// acceptor with ALPN `h2`, and enforces every connection timeout and
    /// concurrency cap by default.
    ///
    /// # Error Conditions
    ///
    /// Returns [`io::Error`] when the address cannot be bound.
    pub async fn bind(config: &Config, tls: Tls, routes: Routes) -> io::Result<Server> {
        let listener = BoundListener::bind(config.listen(), &tls, config.max_connections()).await?;
        let standard_tls_config = tls.server_config();
        Ok(Server {
            listener,
            standard_tls_config,
            routes: Arc::new(routes),
        })
    }

    /// Attaches an ACME `TLS-ALPN-01` challenge responder to the public
    /// listener.
    ///
    /// # Security invariant
    ///
    /// Only connections that offer `acme-tls/1` for `server.issuer`'s exact
    /// host while a challenge is actively armed receive the ephemeral challenge
    /// certificate, and those connections close immediately after handshake
    /// completion without ever reaching `hyper`.
    #[must_use]
    pub fn with_acme_responder(mut self, responder: AcmeChallengeResponder) -> Self {
        self.listener.handshake = HandshakeAcceptor::AcmeAlpn {
            standard: Arc::clone(&self.standard_tls_config),
            responder,
        };
        self
    }

    /// Returns the server with a different drain deadline.
    ///
    /// # Security invariant
    ///
    /// Bounds how long draining connections can delay operator shutdown; a
    /// caller cannot remove this bound.
    #[must_use]
    pub const fn with_drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.listener.limits.drain_timeout = drain_timeout;
        self
    }

    /// Returns the server with a different deadline for the first request head.
    ///
    /// # Security invariant
    ///
    /// Bounds how long a peer can hold a connection after the TLS handshake
    /// without sending a complete request head.
    #[must_use]
    pub const fn with_first_head_timeout(mut self, first_head_timeout: Duration) -> Self {
        self.listener.limits.first_head_timeout = first_head_timeout;
        self
    }

    /// Returns the server with a different idle-connection timeout.
    ///
    /// # Security invariant
    ///
    /// Bounds how long a connection with no active streams can remain open; a
    /// caller cannot remove this bound.
    #[must_use]
    pub const fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.listener.limits.idle_timeout = idle_timeout;
        self
    }

    /// Returns the server with a different maximum connection lifetime.
    ///
    /// # Security invariant
    ///
    /// Bounds the total duration a single connection can stay open even under
    /// continuous stream traffic.
    #[must_use]
    pub const fn with_max_lifetime(mut self, max_lifetime: Duration) -> Self {
        self.listener.limits.max_lifetime = max_lifetime;
        self
    }

    /// Returns the server with a different cap on concurrent connections.
    ///
    /// A cap of zero is raised to one so the listener admits at least one
    /// connection.
    ///
    /// # Security invariant
    ///
    /// The cap bounds spawned tasks and descriptors before the TLS handshake.
    #[must_use]
    pub fn with_connection_cap(mut self, cap: usize) -> Self {
        self.listener.limits.max_connections = cap.max(1);
        self
    }

    /// Returns the address that the socket bound.
    ///
    /// # Security invariant
    ///
    /// Reports the actual operating-system-assigned address rather than an
    /// unexpanded configuration string.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.listener.local_addr()
    }

    /// Returns a shared handle to the route surface served by this listener.
    ///
    /// # Security invariant
    ///
    /// Allows the composition root to trigger live signing-key reloads on the
    /// same atomic route snapshot that active connections read.
    #[must_use]
    pub fn routes(&self) -> Arc<Routes> {
        Arc::clone(&self.routes)
    }

    /// Returns a read-only handle to the number of connection tasks currently
    /// tracked in the accept loop's [`JoinSet`].
    ///
    /// # Security invariant
    ///
    /// Exposes only the live task count and grants no control over connections.
    #[must_use]
    pub fn tracked_tasks(&self) -> TrackedTasks {
        self.listener.tracked_tasks()
    }

    /// Serves connections until `shutdown` resolves, then drains them.
    ///
    /// # Security invariant
    ///
    /// Completed connection tasks are reaped on every iteration of the accept
    /// loop so closed connections never leak [`JoinSet`] entries. Every
    /// admitted connection holds one semaphore permit for its full lifetime,
    /// and no task outlives this method after draining.
    pub async fn run<F>(self, shutdown: F)
    where
        F: Future<Output = ()> + Send,
    {
        self.listener
            .serve_listener(Surface::Public(self.routes), shutdown)
            .await;
    }
}

/// A bound listening socket serving the isolated administrative API over TLS
/// 1.3 and HTTP/2.
///
/// # Security invariant
///
/// Enforces the exact same TLS 1.3, ALPN `h2`, handshake timeout, first-head
/// timeout, idle timeout, maximum connection lifetime, connection cap, and
/// continuous task reaping as [`Server`], while routing exclusively to
/// [`AdminRoutes`].
pub struct AdminServer {
    listener: BoundListener,
    routes: AdminRoutes,
}

impl fmt::Debug for AdminServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AdminServer")
            .field("address", &self.listener.address)
            .field("cap", &self.listener.limits.max_connections)
            .finish_non_exhaustive()
    }
}

impl AdminServer {
    /// Binds the isolated administrative listener on `listen`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`io::Error`] when `listen` cannot be bound.
    pub async fn bind(
        listen: SocketAddr,
        tls: Tls,
        routes: AdminRoutes,
    ) -> io::Result<AdminServer> {
        AdminServer::bind_with_cap(listen, tls, routes, MAX_CONNECTIONS).await
    }

    /// Binds the isolated administrative listener on `listen` with an explicit
    /// cap on concurrent connections.
    ///
    /// A cap of zero is raised to one so the listener admits at least one
    /// connection.
    ///
    /// # Security invariant
    ///
    /// The cap bounds spawned tasks and file descriptors before the TLS
    /// handshake.
    ///
    /// # Error Conditions
    ///
    /// Returns [`io::Error`] when `listen` cannot be bound.
    pub async fn bind_with_cap(
        listen: SocketAddr,
        tls: Tls,
        routes: AdminRoutes,
        max_connections: usize,
    ) -> io::Result<AdminServer> {
        let listener = BoundListener::bind(listen, &tls, max_connections).await?;
        Ok(AdminServer { listener, routes })
    }

    /// Returns the operating-system-assigned address bound by this listener.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.listener.local_addr()
    }

    /// Returns this listener with a custom shutdown drain deadline.
    #[must_use]
    pub const fn with_drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.listener.limits.drain_timeout = drain_timeout;
        self
    }

    /// Returns this listener with a different deadline for the first request
    /// head.
    #[must_use]
    pub const fn with_first_head_timeout(mut self, first_head_timeout: Duration) -> Self {
        self.listener.limits.first_head_timeout = first_head_timeout;
        self
    }

    /// Returns this listener with a different idle-connection timeout.
    #[must_use]
    pub const fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.listener.limits.idle_timeout = idle_timeout;
        self
    }

    /// Returns this listener with a different maximum connection lifetime.
    #[must_use]
    pub const fn with_max_lifetime(mut self, max_lifetime: Duration) -> Self {
        self.listener.limits.max_lifetime = max_lifetime;
        self
    }

    /// Returns this listener with a different cap on concurrent connections.
    ///
    /// A cap of zero is raised to one so the listener admits at least one
    /// connection.
    #[must_use]
    pub fn with_connection_cap(mut self, cap: usize) -> Self {
        self.listener.limits.max_connections = cap.max(1);
        self
    }

    /// Returns this listener with a different request body read deadline.
    #[must_use]
    pub fn with_body_read_timeout(mut self, body_read_timeout: Duration) -> Self {
        self.routes = self.routes.with_body_read_timeout(body_read_timeout);
        self
    }

    /// Returns a read-only handle to the number of connection tasks currently
    /// tracked in the accept loop's [`JoinSet`].
    #[must_use]
    pub fn tracked_tasks(&self) -> TrackedTasks {
        self.listener.tracked_tasks()
    }

    /// Serves administrative connections until `shutdown` resolves, then drains
    /// them.
    pub async fn run<F>(self, shutdown: F)
    where
        F: Future<Output = ()> + Send,
    {
        self.listener
            .serve_listener(Surface::Admin(Arc::new(self.routes)), shutdown)
            .await;
    }
}

/// A bound listening socket serving the optional dedicated RFC 8705 mutual TLS
/// listener over TLS 1.3 and HTTP/2.
///
/// # Security invariant
///
/// Enforces the exact same TLS 1.3, ALPN `h2`, handshake timeout, first-head
/// timeout, idle timeout, maximum connection lifetime, connection cap, and
/// continuous task reaping as [`Server`], while cloning one atomic
/// [`MtlsTrust`] snapshot per incoming connection so the TLS handshake and
/// [`carozo::PresentedClientCert`] extraction always evaluate the same trust
/// anchors. Standard browser traffic on [`Server`] never shares this acceptor
/// and never receives a `CertificateRequest` handshake frame.
pub struct MtlsServer {
    listener: BoundListener,
    routes: Arc<Routes>,
}

impl fmt::Debug for MtlsServer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MtlsServer")
            .field("address", &self.listener.address)
            .field("cap", &self.listener.limits.max_connections)
            .finish_non_exhaustive()
    }
}

impl MtlsServer {
    /// Binds the dedicated mutual TLS listener on `listen` using a live
    /// [`MtlsTrust`] manager.
    ///
    /// # Error Conditions
    ///
    /// Returns [`io::Error`] when `listen` cannot be bound.
    pub async fn bind_with_cap(
        listen: SocketAddr,
        trust: MtlsTrust,
        routes: Arc<Routes>,
        max_connections: usize,
    ) -> io::Result<MtlsServer> {
        let listener = BoundListener::bind_mtls(listen, trust, max_connections).await?;
        Ok(MtlsServer { listener, routes })
    }

    /// Returns the operating-system-assigned address bound by this listener.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.listener.local_addr()
    }

    /// Returns this listener with a custom shutdown drain deadline.
    #[must_use]
    pub const fn with_drain_timeout(mut self, drain_timeout: Duration) -> Self {
        self.listener.limits.drain_timeout = drain_timeout;
        self
    }

    /// Returns a read-only handle to the number of connection tasks currently
    /// tracked in the accept loop's [`JoinSet`].
    #[must_use]
    pub fn tracked_tasks(&self) -> TrackedTasks {
        self.listener.tracked_tasks()
    }

    /// Serves mutual TLS connections until `shutdown` resolves, then drains
    /// them.
    pub async fn run<F>(self, shutdown: F)
    where
        F: Future<Output = ()> + Send,
    {
        self.listener
            .serve_listener(
                Surface::Mtls {
                    routes: self.routes,
                },
                shutdown,
            )
            .await;
    }
}

/// Which HTTP route surface a listener serves.
#[derive(Clone)]
enum Surface {
    Public(Arc<Routes>),
    Mtls { routes: Arc<Routes> },
    Admin(Arc<AdminRoutes>),
}

/// Connection lifecycle bounds shared by public and admin listeners.
#[derive(Clone, Copy)]
struct ListenerLimits {
    drain_timeout: Duration,
    first_head_timeout: Duration,
    idle_timeout: Duration,
    max_lifetime: Duration,
    max_connections: usize,
}

async fn serve_listener<F>(
    listener: TcpListener,
    surface: Surface,
    handshake: HandshakeAcceptor,
    limits: ListenerLimits,
    tracked_tasks: Arc<AtomicUsize>,
    shutdown: F,
) where
    F: Future<Output = ()> + Send,
{
    let (stop, _) = watch::channel(false);
    let permits = Arc::new(Semaphore::new(limits.max_connections));
    let mut connections = JoinSet::new();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(_) = connections.join_next(), if !connections.is_empty() => {
                tracked_tasks.store(connections.len(), Ordering::Release);
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    match Arc::clone(&permits).try_acquire_owned() {
                        Ok(permit) => {
                            let stop = stop.subscribe();
                            let surface = surface.clone();
                            let handshake = handshake.clone();
                            connections.spawn(serve(ConnectionConfig {
                                stream,
                                peer,
                                stop,
                                surface,
                                handshake,
                                first_head_timeout: limits.first_head_timeout,
                                idle_timeout: limits.idle_timeout,
                                max_lifetime: limits.max_lifetime,
                                drain_timeout: limits.drain_timeout,
                                _permit: permit,
                            }));
                            tracked_tasks.store(connections.len(), Ordering::Release);
                        }
                        Err(_) => {
                            tracing::warn!(
                                peer = %peer,
                                cap = limits.max_connections,
                                "the connection cap is reached, so the connection was closed before the handshake"
                            );
                            drop(stream);
                        }
                    }
                }
                Err(error) => {
                    tracing::warn!(%error, "a connection could not be accepted");
                    tokio::time::sleep(ACCEPT_PAUSE).await;
                }
            },
        }
    }

    drop(listener);
    let _ = stop.send(true);
    if !drain(&mut connections, limits.drain_timeout).await {
        tracing::warn!("the drain deadline expired and the remaining connections were aborted");
    }
    tracked_tasks.store(connections.len(), Ordering::Release);
    tracing::debug!("every connection has closed");
}

/// Parameters moved into one spawned connection task.
struct ConnectionConfig {
    stream: TcpStream,
    peer: SocketAddr,
    stop: watch::Receiver<bool>,
    surface: Surface,
    handshake: HandshakeAcceptor,
    first_head_timeout: Duration,
    idle_timeout: Duration,
    max_lifetime: Duration,
    drain_timeout: Duration,
    _permit: OwnedSemaphorePermit,
}

/// Tracks active streams on one HTTP/2 connection so the idle timer resets
/// whenever a request starts or completes.
struct Activity {
    in_flight: AtomicUsize,
    changed: Notify,
}

impl Activity {
    fn new() -> Arc<Activity> {
        Arc::new(Activity {
            in_flight: AtomicUsize::new(0),
            changed: Notify::new(),
        })
    }

    /// Marks one stream active and returns a guard that decrements the count
    /// when the stream finishes or cancels.
    fn enter(self: &Arc<Self>) -> ActiveStream {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_one();
        ActiveStream(Arc::clone(self))
    }
}

/// RAII guard for one active HTTP/2 stream on a connection.
struct ActiveStream(Arc<Activity>);

impl Drop for ActiveStream {
    fn drop(&mut self) {
        if self.0.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.changed.notify_one();
        }
    }
}

/// How one connection ended.
enum ConnectionEnd {
    /// The connection ended on its own.
    Closed(Result<(), hyper::Error>),
    /// The server asked the connection to shut down.
    Stopped,
    /// No request head arrived within the first-head deadline.
    Unstarted,
    /// No stream was active for the idle timeout.
    Idle,
    /// The connection reached its maximum lifetime.
    LifetimeExpired,
    /// A request body missed its deadline, so the route ended the connection.
    Abandoned,
}

enum AcmeAcceptOutcome {
    Application(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    ChallengeServed,
    Failed(&'static str),
}

async fn accept_with_acme(
    stream: TcpStream,
    standard_config: Arc<rustls::ServerConfig>,
    responder: AcmeChallengeResponder,
    deadline: tokio::time::Instant,
) -> AcmeAcceptOutcome {
    let start = match tokio::time::timeout_at(
        deadline,
        LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream),
    )
    .await
    {
        Ok(Ok(start)) => start,
        Ok(Err(_)) => return AcmeAcceptOutcome::Failed("invalid ClientHello"),
        Err(_) => return AcmeAcceptOutcome::Failed("handshake deadline exceeded"),
    };

    let wants_acme_alpn = start
        .client_hello()
        .alpn()
        .is_some_and(|mut alpn| alpn.any(|proto| proto == ACME_TLS_ALPN));

    if wants_acme_alpn {
        let Some(sni) = start.client_hello().server_name().map(str::to_owned) else {
            return AcmeAcceptOutcome::Failed("acme-tls/1 handshake omitted SNI");
        };
        let challenge_cfg = match tokio::time::timeout_at(deadline, responder.resolve(&sni)).await {
            Ok(Some(cfg)) => cfg,
            Ok(None) => return AcmeAcceptOutcome::Failed("no active ACME challenge for SNI"),
            Err(_) => return AcmeAcceptOutcome::Failed("ACME challenge lookup timed out"),
        };
        let mut challenge_tls =
            match tokio::time::timeout_at(deadline, start.into_stream(challenge_cfg)).await {
                Ok(Ok(tls_stream)) => tls_stream,
                Ok(Err(_)) => return AcmeAcceptOutcome::Failed("acme-tls/1 handshake refused"),
                Err(_) => return AcmeAcceptOutcome::Failed("acme-tls/1 handshake timed out"),
            };
        // RFC 8737 section 3: close immediately after completing the
        // `acme-tls/1` handshake; never pass the stream to `hyper`.
        let _ = tokio::time::timeout_at(
            deadline,
            core::future::poll_fn(|cx| core::pin::Pin::new(&mut challenge_tls).poll_shutdown(cx)),
        )
        .await;
        return AcmeAcceptOutcome::ChallengeServed;
    }

    match tokio::time::timeout_at(deadline, start.into_stream(standard_config)).await {
        Ok(Ok(tls_stream)) => AcmeAcceptOutcome::Application(Box::new(tls_stream)),
        Ok(Err(_)) => AcmeAcceptOutcome::Failed("TLS handshake refused"),
        Err(_) => AcmeAcceptOutcome::Failed("handshake deadline exceeded"),
    }
}

/// Completes the handshake and serves one connection until it closes or hits a
/// lifecycle bound.
async fn serve(config: ConnectionConfig) {
    let ConnectionConfig {
        stream,
        peer,
        mut stop,
        surface,
        handshake,
        first_head_timeout,
        idle_timeout,
        max_lifetime,
        drain_timeout,
        _permit,
    } = config;

    let _connection_metric = match &surface {
        Surface::Public(routes) | Surface::Mtls { routes, .. } => {
            routes.metrics().enter_connection(MetricSurface::Public)
        }
        Surface::Admin(routes) => routes.metrics().enter_connection(MetricSurface::Admin),
    };

    let (stream, active_mtls) = match handshake {
        HandshakeAcceptor::AcmeAlpn {
            standard,
            responder,
        } => {
            let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
            let lazy_outcome = tokio::select! {
                biased;
                () = wait_for_stop(&mut stop) => {
                    tracing::debug!(
                        peer = %peer,
                        "shutdown arrived during the handshake, so the connection was closed"
                    );
                    return;
                }
                outcome = accept_with_acme(stream, standard, responder, deadline) => outcome,
            };
            match lazy_outcome {
                AcmeAcceptOutcome::Application(tls_stream) => (*tls_stream, None),
                AcmeAcceptOutcome::ChallengeServed => return,
                AcmeAcceptOutcome::Failed(reason) => {
                    tracing::debug!(peer = %peer, %reason, "the handshake was refused");
                    return;
                }
            }
        }
        HandshakeAcceptor::Direct(acceptor) => {
            let handshake = tokio::select! {
                biased;
                () = wait_for_stop(&mut stop) => {
                    tracing::debug!(
                        peer = %peer,
                        "shutdown arrived during the handshake, so the connection was closed"
                    );
                    return;
                }
                result = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)) => result,
            };

            match handshake {
                Ok(Ok(stream)) => (stream, None),
                Ok(Err(error)) => {
                    tracing::debug!(peer = %peer, %error, "the handshake was refused");
                    return;
                }
                Err(_) => {
                    tracing::warn!(
                        peer = %peer,
                        timeout_ms = HANDSHAKE_TIMEOUT.as_millis(),
                        "the handshake passed the deadline, so the connection was closed"
                    );
                    return;
                }
            }
        }
        HandshakeAcceptor::Mtls(trust) => {
            let active = trust.snapshot();
            let handshake = tokio::select! {
                biased;
                () = wait_for_stop(&mut stop) => {
                    tracing::debug!(
                        peer = %peer,
                        "shutdown arrived during the handshake, so the connection was closed"
                    );
                    return;
                }
                result = tokio::time::timeout(
                    HANDSHAKE_TIMEOUT,
                    active.acceptor().accept(stream),
                ) => result,
            };

            match handshake {
                Ok(Ok(stream)) => (stream, Some(active)),
                Ok(Err(error)) => {
                    tracing::debug!(peer = %peer, %error, "the handshake was refused");
                    return;
                }
                Err(_) => {
                    tracing::warn!(
                        peer = %peer,
                        timeout_ms = HANDSHAKE_TIMEOUT.as_millis(),
                        "the handshake passed the deadline, so the connection was closed"
                    );
                    return;
                }
            }
        }
    };

    if stream.get_ref().1.alpn_protocol() != Some(ALPN) {
        tracing::warn!(
            peer = %peer,
            "the peer negotiated no h2 application protocol, so the connection was closed"
        );
        return;
    }

    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder.timer(TokioTimer::new());
    builder.max_concurrent_streams(MAX_CONCURRENT_STREAMS);
    builder.max_header_list_size(MAX_HEADER_LIST_SIZE);
    builder.max_frame_size(MAX_FRAME_SIZE);
    builder.keep_alive_interval(Some(KEEP_ALIVE_INTERVAL));
    builder.keep_alive_timeout(KEEP_ALIVE_TIMEOUT);

    let connection_limits = ConnectionDeadlines {
        first_head_timeout,
        idle_timeout,
        max_lifetime,
        drain_timeout,
    };

    match surface {
        Surface::Public(routes) => {
            drive_connection(
                builder,
                stream,
                peer,
                stop,
                connection_limits,
                move |request, peer_ip, close| {
                    let routes = Arc::clone(&routes);
                    async move { routes.handle_from(request, peer_ip, &close).await }
                },
            )
            .await;
        }
        Surface::Mtls { routes } => {
            let extracted = active_mtls.and_then(|active| {
                active
                    .verifier()
                    .extract_verified_peer(stream.get_ref().1.peer_certificates(), system_clock())
            });
            let presented_cert = Arc::new(extracted);
            let empty_cert = Arc::new(None);
            drive_connection(
                builder,
                stream,
                peer,
                stop,
                connection_limits,
                move |request, peer_ip, close| {
                    let routes = Arc::clone(&routes);
                    let active_cert = if presented_cert
                        .as_ref()
                        .as_ref()
                        .is_some_and(|cert| cert.is_expired_at(system_clock()))
                    {
                        Arc::clone(&empty_cert)
                    } else {
                        Arc::clone(&presented_cert)
                    };
                    async move {
                        routes
                            .handle_from_with_cert(request, peer_ip, active_cert, &close)
                            .await
                    }
                },
            )
            .await;
        }
        Surface::Admin(routes) => {
            drive_connection(
                builder,
                stream,
                peer,
                stop,
                connection_limits,
                move |request, peer_ip, close| {
                    let routes = Arc::clone(&routes);
                    async move { routes.handle_from(request, peer_ip, &close).await }
                },
            )
            .await;
        }
    }
}

/// Lifecycle deadlines applied to one accepted HTTP/2 connection.
#[derive(Clone, Copy)]
struct ConnectionDeadlines {
    first_head_timeout: Duration,
    idle_timeout: Duration,
    max_lifetime: Duration,
    drain_timeout: Duration,
}

/// Drives one HTTP/2 connection with a surface-specific response body type
/// until it closes or reaches a lifecycle bound.
async fn drive_connection<B, F, Fut>(
    builder: http2::Builder<TokioExecutor>,
    stream: tokio_rustls::server::TlsStream<TcpStream>,
    peer: SocketAddr,
    mut stop: watch::Receiver<bool>,
    deadlines: ConnectionDeadlines,
    handler: F,
) where
    B: hyper::body::Body<Data = Bytes, Error = Infallible> + Send + 'static,
    F: Fn(Request<Incoming>, IpAddr, CloseSignal) -> Fut + Clone + Send + 'static,
    Fut: Future<Output = Result<Response<B>, Infallible>> + Send + 'static,
{
    let first_head = Arc::new(Notify::new());
    let signalled = Arc::clone(&first_head);
    let activity = Activity::new();
    let stream_activity = Arc::clone(&activity);

    let close = CloseSignal::new();
    let raisable = close.clone();

    let connection = builder.serve_connection(
        TokioIo::new(stream),
        service_fn(move |request| {
            signalled.notify_one();
            let guard = stream_activity.enter();
            let handler = handler.clone();
            let close = raisable.clone();
            let peer_ip = peer.ip();
            async move {
                let response = handler(request, peer_ip, close).await;
                drop(guard);
                response
            }
        }),
    );
    tokio::pin!(connection);

    let end = tokio::select! {
        result = connection.as_mut() => ConnectionEnd::Closed(result),
        () = wait_for_stop(&mut stop) => ConnectionEnd::Stopped,
        () = close.raised() => ConnectionEnd::Abandoned,
        () = wait_for_missing_head(&first_head, deadlines.first_head_timeout) => ConnectionEnd::Unstarted,
        () = wait_for_idle(&activity, deadlines.idle_timeout) => ConnectionEnd::Idle,
        () = tokio::time::sleep(deadlines.max_lifetime) => ConnectionEnd::LifetimeExpired,
    };

    match end {
        ConnectionEnd::Closed(Ok(())) => {}
        ConnectionEnd::Closed(Err(error)) => {
            tracing::debug!(peer = %peer, %error, "a connection ended with an error");
        }
        ConnectionEnd::Stopped => {
            connection.as_mut().graceful_shutdown();
            if let Err(error) = connection.as_mut().await {
                tracing::debug!(peer = %peer, %error, "a draining connection ended with an error");
            }
        }
        ConnectionEnd::Unstarted => {
            tracing::warn!(
                peer = %peer,
                timeout_ms = deadlines.first_head_timeout.as_millis(),
                "no request head arrived within the deadline, so the connection was closed"
            );
            connection.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(ABANDONED_CLOSE_GRACE, connection.as_mut()).await;
        }
        ConnectionEnd::Idle => {
            tracing::debug!(
                peer = %peer,
                timeout_ms = deadlines.idle_timeout.as_millis(),
                "the connection reached the idle timeout, so it was closed"
            );
            connection.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(ABANDONED_CLOSE_GRACE, connection.as_mut()).await;
        }
        ConnectionEnd::LifetimeExpired => {
            tracing::debug!(
                peer = %peer,
                timeout_ms = deadlines.max_lifetime.as_millis(),
                "the connection reached its maximum lifetime, so it was closed"
            );
            connection.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(deadlines.drain_timeout, connection.as_mut()).await;
        }
        ConnectionEnd::Abandoned => {
            tracing::warn!(
                peer = %peer,
                "a request body passed the deadline, so the connection was closed after the answer"
            );
            connection.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(ABANDONED_CLOSE_GRACE, connection.as_mut()).await;
        }
    }
    tracing::debug!(peer = %peer, "a connection has closed");
}

/// Waits for every connection task, and aborts what remains when the deadline
/// expires.
async fn drain(connections: &mut JoinSet<()>, deadline: Duration) -> bool {
    let within_deadline = tokio::time::timeout(deadline, async {
        while connections.join_next().await.is_some() {}
    })
    .await
    .is_ok();

    if !within_deadline {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    within_deadline
}

/// Resolves when the server signals a stop.
async fn wait_for_stop(stop: &mut watch::Receiver<bool>) {
    if *stop.borrow() {
        return;
    }
    let _ = stop.changed().await;
}

/// Resolves when no request head arrives within `deadline`.
async fn wait_for_missing_head(first_head: &Notify, deadline: Duration) {
    tokio::select! {
        () = first_head.notified() => core::future::pending::<()>().await,
        () = tokio::time::sleep(deadline) => {}
    }
}

/// Resolves when a connection stays idle with zero active streams for
/// `idle_timeout`, resetting whenever a stream starts or finishes.
async fn wait_for_idle(activity: &Activity, idle_timeout: Duration) {
    loop {
        let notified = activity.changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        if activity.in_flight.load(Ordering::Acquire) > 0 {
            notified.await;
            continue;
        }

        tokio::select! {
            () = notified => {}
            () = tokio::time::sleep(idle_timeout) => {
                if activity.in_flight.load(Ordering::Acquire) == 0 {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_finished_connection_set_drains_within_the_deadline() {
        let mut connections = JoinSet::new();
        connections.spawn(async {});
        assert!(drain(&mut connections, Duration::from_secs(1)).await);
        assert_eq!(connections.len(), 0, "every task ended");
    }

    #[tokio::test]
    async fn the_deadline_aborts_a_task_that_never_ends() {
        let mut connections = JoinSet::new();
        connections.spawn(core::future::pending::<()>());
        assert!(
            !drain(&mut connections, Duration::from_millis(50)).await,
            "the deadline bounded the drain"
        );
        assert_eq!(connections.len(), 0, "the aborted task was reaped");
    }
}
