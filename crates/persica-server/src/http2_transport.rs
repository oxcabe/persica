//! Shared outbound TLS 1.3 transport primitives.
//!
//! Centralizes PEM CA bundle loading, TLS 1.3 client configuration over
//! [`crate::tls::crypto_provider`], post-handshake `h2` ALPN verification,
//! abort-on-drop connection driver task guards, and bounded response body
//! collection for all outbound clients (`outbound_http`, `acme`, `telemetry`,
//! and `reconcile`).
//!
//! # Security invariant
//!
//! Every outbound TLS configuration pins TLS 1.3 exclusively and loads only
//! pure-Rust `webpki-roots` or explicit PEM CA certificates without reading
//! ambient host trust stores. [`build_h2_tls_connector`] and [`verify_alpn_h2`]
//! enforce `h2` ALPN strictly for `acme`, `telemetry`, and `reconcile`. Only
//! [`build_outbound_tls_connector`] with [`OutboundAlpn::H2OrHttp1`] advertises
//! `http/1.1` as a secondary fallback after `h2`, and response body collection
//! enforces a hard caller-supplied byte cap and optional deadline before
//! buffering frames into memory.

use core::fmt;
use core::future::Future;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use http::HeaderMap;
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject as _;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::tls::crypto_provider;

/// Trust anchor selection policy for outbound TLS 1.3 clients.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RootStorePolicy<'a> {
    /// Trust built-in `webpki-roots` and additionally trust every certificate
    /// in the optional PEM CA bundle.
    WebPkiAndOptionalBundle(Option<&'a Path>),
    /// Trust exclusively the supplied PEM CA bundle, or fall back to built-in
    /// `webpki-roots` when no bundle path is configured.
    BundleOrWebPki(Option<&'a Path>),
}

/// Failure returned when reading or parsing an operator-configured PEM CA
/// certificate bundle.
#[derive(Debug)]
pub(crate) enum CaBundleError {
    /// Reading the PEM bundle file from disk failed.
    Read { path: PathBuf, source: io::Error },
    /// The bundle contains malformed PEM syntax.
    MalformedPem { path: PathBuf },
    /// The bundle contains a certificate that `rustls` refused to add.
    RejectedCertificate { path: PathBuf },
    /// The bundle contains zero PEM certificates.
    EmptyBundle { path: PathBuf },
}

impl CaBundleError {
    /// Formats a human-readable diagnostic naming `label` for the bundle.
    pub(crate) fn display_with_label(&self, label: &str) -> String {
        match self {
            CaBundleError::Read { path, source } => {
                format!("{}: cannot read {label}: {source}", path.display())
            }
            CaBundleError::MalformedPem { path } => {
                format!("{}: malformed PEM certificate in {label}", path.display())
            }
            CaBundleError::RejectedCertificate { path } => {
                format!("{}: invalid X.509 certificate in {label}", path.display())
            }
            CaBundleError::EmptyBundle { path } => {
                format!("{}: {label} contains zero PEM certificates", path.display())
            }
        }
    }
}

/// Failure returned when constructing an outbound TLS 1.3 + `h2` connector.
#[derive(Debug)]
pub(crate) enum TransportConfigError {
    /// Loading the configured PEM CA certificate bundle failed.
    CaBundle(CaBundleError),
    /// Building the `rustls` TLS 1.3 client configuration failed.
    Tls(rustls::Error),
}

/// Loads a [`RootCertStore`] according to `policy`.
///
/// # Error Conditions
///
/// Returns [`CaBundleError`] when a configured PEM bundle cannot be read,
/// contains malformed PEM or X.509 certificates, or contains zero certificates.
pub(crate) fn load_root_cert_store(
    policy: RootStorePolicy<'_>,
) -> Result<RootCertStore, CaBundleError> {
    let mut roots = RootCertStore::empty();
    let bundle_path = match policy {
        RootStorePolicy::WebPkiAndOptionalBundle(bundle) => {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            bundle
        }
        RootStorePolicy::BundleOrWebPki(Some(bundle)) => Some(bundle),
        RootStorePolicy::BundleOrWebPki(None) => {
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            None
        }
    };

    if let Some(path) = bundle_path {
        let pem_bytes = fs::read(path).map_err(|source| CaBundleError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        let mut added = 0_usize;
        for item in CertificateDer::pem_slice_iter(&pem_bytes) {
            let cert = item.map_err(|_| CaBundleError::MalformedPem {
                path: path.to_path_buf(),
            })?;
            roots
                .add(cert)
                .map_err(|_| CaBundleError::RejectedCertificate {
                    path: path.to_path_buf(),
                })?;
            added += 1;
        }
        if added == 0 {
            return Err(CaBundleError::EmptyBundle {
                path: path.to_path_buf(),
            });
        }
    }

    Ok(roots)
}

/// Outbound TLS 1.3 ALPN advertisement policy.
///
/// # Security invariant
///
/// Always places `h2` first so dual-protocol origins negotiate HTTP/2.
/// `acme`, `telemetry`, and `reconcile` never construct
/// [`OutboundAlpn::H2OrHttp1`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OutboundAlpn {
    /// Advertise `h2` exclusively.
    H2Only,
    /// Advertise `h2` first and `http/1.1` second as an opt-in fallback.
    H2OrHttp1,
}

/// Builds a pure-Rust TLS 1.3 [`rustls::ClientConfig`] configured with `alpn`.
///
/// # Security invariant
///
/// Pins `&[&rustls::version::TLS13]` exclusively and never enables TLS 1.2.
///
/// # Error Conditions
///
/// Returns [`rustls::Error`] when TLS 1.3 client initialization fails.
fn build_outbound_tls_client_config(
    roots: RootCertStore,
    alpn: OutboundAlpn,
) -> Result<rustls::ClientConfig, rustls::Error> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = match alpn {
        OutboundAlpn::H2Only => vec![b"h2".to_vec()],
        OutboundAlpn::H2OrHttp1 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    };
    Ok(cfg)
}

/// Builds a [`TlsConnector`] configured for TLS 1.3 and `alpn` using `policy`.
///
/// # Security invariant
///
/// Pins TLS 1.3 exclusively, loads trust anchors strictly from `policy`, and
/// advertises `h2` first whenever `http/1.1` fallback is enabled.
///
/// # Error Conditions
///
/// Returns [`TransportConfigError`] when CA bundle loading or TLS 1.3 client
/// initialization fails.
pub(crate) fn build_outbound_tls_connector(
    policy: RootStorePolicy<'_>,
    alpn: OutboundAlpn,
) -> Result<TlsConnector, TransportConfigError> {
    let roots = load_root_cert_store(policy).map_err(TransportConfigError::CaBundle)?;
    let cfg = build_outbound_tls_client_config(roots, alpn).map_err(TransportConfigError::Tls)?;
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Builds a [`TlsConnector`] configured for TLS 1.3 and `h2` ALPN using
/// `policy`.
///
/// # Error Conditions
///
/// Returns [`TransportConfigError`] when CA bundle loading or TLS 1.3 client
/// initialization fails.
pub(crate) fn build_h2_tls_connector(
    policy: RootStorePolicy<'_>,
) -> Result<TlsConnector, TransportConfigError> {
    build_outbound_tls_connector(policy, OutboundAlpn::H2Only)
}

/// Reports whether a completed client TLS handshake negotiated the `h2`
/// application protocol.
#[must_use]
pub(crate) fn verify_alpn_h2<S>(stream: &TlsStream<S>) -> bool {
    stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice())
}

/// Guard that aborts a spawned connection driver task on every drop path.
///
/// # Security invariant
///
/// Ensures that early request errors, timeouts, or caller cancellation never
/// leave an orphaned connection driver task running in the background.
pub(crate) struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl AbortOnDrop {
    /// Spawns `future` onto the Tokio runtime and wraps the handle in an
    /// abort-on-drop guard.
    pub(crate) fn spawn<F>(future: F) -> AbortOnDrop
    where
        F: Future<Output = ()> + Send + 'static,
    {
        AbortOnDrop(tokio::spawn(future))
    }
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Collected bounded HTTP response payload and optional trailing headers.
pub(crate) struct CollectedBody {
    /// Concatenated response data frames bounded by `max_bytes`.
    pub(crate) data: Vec<u8>,
    /// Trailing header map emitted after data frames, when present.
    pub(crate) trailers: Option<HeaderMap>,
}

/// Failure returned by [`collect_bounded_body`].
#[derive(Debug)]
pub(crate) enum BodyCollectError {
    /// Reading the response stream exceeded the caller deadline.
    TimedOut,
    /// The response body exceeded the caller byte cap.
    TooLarge,
    /// The underlying HTTP body stream returned an error.
    Stream(hyper::Error),
}

impl fmt::Display for BodyCollectError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BodyCollectError::TimedOut => formatter.write_str("response body read timed out"),
            BodyCollectError::TooLarge => formatter.write_str("response body exceeded size limit"),
            BodyCollectError::Stream(error) => {
                write!(formatter, "response body read failed: {error}")
            }
        }
    }
}

/// Streams an HTTP/2 or HTTP/1.1 response body up to `max_bytes` under an
/// optional absolute `deadline`, capturing trailing headers when present.
///
/// # Security invariant
///
/// Rejects any frame that would push total buffered bytes above `max_bytes`
/// before extending the buffer, bounding memory usage regardless of server
/// behavior.
///
/// # Error Conditions
///
/// Returns [`BodyCollectError::TimedOut`] when `deadline` elapses,
/// [`BodyCollectError::TooLarge`] when data frames exceed `max_bytes`, or
/// [`BodyCollectError::Stream`] when the HTTP stream fails.
pub(crate) async fn collect_bounded_body(
    mut incoming: Incoming,
    max_bytes: usize,
    deadline: Option<Instant>,
) -> Result<CollectedBody, BodyCollectError> {
    let mut data = Vec::new();
    let mut trailers: Option<HeaderMap> = None;

    loop {
        let next = match deadline {
            Some(at) => tokio::time::timeout_at(at, incoming.frame())
                .await
                .map_err(|_| BodyCollectError::TimedOut)?,
            None => incoming.frame().await,
        };
        match next {
            None => break,
            Some(Ok(frame)) => {
                if let Some(chunk) = frame.data_ref() {
                    if data.len().saturating_add(chunk.len()) > max_bytes {
                        return Err(BodyCollectError::TooLarge);
                    }
                    data.extend_from_slice(chunk);
                }
                if let Some(frame_trailers) = frame.trailers_ref() {
                    match trailers.as_mut() {
                        Some(existing) => {
                            for (name, value) in frame_trailers {
                                existing.append(name.clone(), value.clone());
                            }
                        }
                        None => trailers = Some(frame_trailers.clone()),
                    }
                }
            }
            Some(Err(error)) => return Err(BodyCollectError::Stream(error)),
        }
    }

    Ok(CollectedBody { data, trailers })
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::*;

    #[tokio::test]
    async fn abort_on_drop_cancels_spawned_driver_task() {
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel::<()>();
        struct NotifyOnDrop(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for NotifyOnDrop {
            fn drop(&mut self) {
                if let Some(tx) = self.0.take() {
                    let _ = tx.send(());
                }
            }
        }

        let guard = AbortOnDrop::spawn(async move {
            let _marker = NotifyOnDrop(Some(dropped_tx));
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        drop(guard);

        tokio::time::timeout(Duration::from_secs(1), dropped_rx)
            .await
            .expect("driver task must abort promptly when AbortOnDrop drops")
            .expect("drop marker must fire on abort");
    }

    #[test]
    fn h2_tls_connector_builds_with_webpki_roots() {
        let _connector = build_h2_tls_connector(RootStorePolicy::BundleOrWebPki(None))
            .expect("webpki-roots connector builds");
        let _combined = build_h2_tls_connector(RootStorePolicy::WebPkiAndOptionalBundle(None))
            .expect("combined connector builds");
    }

    #[test]
    fn outbound_alpn_orders_h2_first_and_gates_http1_opt_in() {
        let roots = load_root_cert_store(RootStorePolicy::BundleOrWebPki(None))
            .expect("webpki-roots store loads");
        let h2_only = build_outbound_tls_client_config(roots.clone(), OutboundAlpn::H2Only)
            .expect("h2-only TLS 1.3 config builds");
        assert_eq!(h2_only.alpn_protocols, vec![b"h2".to_vec()]);

        let fallback = build_outbound_tls_client_config(roots, OutboundAlpn::H2OrHttp1)
            .expect("h2-or-http1 TLS 1.3 config builds");
        assert_eq!(
            fallback.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );

        let _connector = build_outbound_tls_connector(
            RootStorePolicy::WebPkiAndOptionalBundle(None),
            OutboundAlpn::H2OrHttp1,
        )
        .expect("fallback outbound connector builds");
    }
}
