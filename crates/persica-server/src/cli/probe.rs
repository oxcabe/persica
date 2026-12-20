//! A single HTTP/2 health check for hosts and shell-free containers.

use core::net::Ipv4Addr;
use core::time::Duration;
use std::error::Error;
use std::ffi::OsString;
use std::path::PathBuf;

use bytes::Bytes;
use http::{Request, StatusCode, Uri};
use http_body_util::Empty;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::{CliError, Invocation, split_flag, take_os_value, take_str_value};
use crate::http2_transport::{
    AbortOnDrop, RootStorePolicy, TransportConfigError, build_h2_tls_connector,
    collect_bounded_body, verify_alpn_h2,
};

/// A validated health request. The URL host identifies the TLS peer and
/// never controls the socket address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    uri: Uri,
    name: ServerName<'static>,
    port: u16,
    ca_bundle: PathBuf,
}

/// Accepts only the two public, unauthenticated health paths.
pub(super) fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Invocation, CliError> {
    let mut url = None;
    let mut ca = None;
    while let Some(arg) = args.next() {
        match split_flag(&arg) {
            (super::HELP_OPTION, None) => return Ok(Invocation::Help),
            (super::VERSION_OPTION, None) => return Ok(Invocation::Version),
            ("--url", inline) => {
                if url
                    .replace(take_str_value("--url", inline, &mut args)?)
                    .is_some()
                {
                    return Err(CliError::DuplicateOption("--url"));
                }
            }
            ("--ca-bundle", inline) => {
                let path = take_os_value("--ca-bundle", inline, &mut args)?;
                if path.is_empty() {
                    return Err(CliError::InvalidValue {
                        flag: "--ca-bundle",
                        detail: "specify a CA bundle path".to_owned(),
                    });
                }
                if ca.replace(path).is_some() {
                    return Err(CliError::DuplicateOption("--ca-bundle"));
                }
            }
            _ => return Err(CliError::Unknown(arg)),
        }
    }

    let url = url.ok_or(CliError::MissingOption("--url"))?;
    let invalid = || CliError::InvalidValue {
        flag: "--url",
        detail: "specify an HTTPS URL with a host, an explicit port, and /healthz or /readyz"
            .to_owned(),
    };
    let uri = url.parse::<Uri>().map_err(|_| invalid())?;
    if uri.scheme_str() != Some("https")
        || !matches!(uri.path(), "/readyz" | "/healthz")
        || url.contains(['@', '?', '#'])
    {
        return Err(invalid());
    }
    let host = uri.host().ok_or_else(invalid)?;
    let name =
        ServerName::try_from(host.trim_matches(['[', ']']).to_owned()).map_err(|_| invalid())?;
    let port = uri
        .port_u16()
        .filter(|port| *port != 0)
        .ok_or_else(invalid)?;
    Ok(Invocation::Probe(Probe {
        uri,
        name,
        port,
        ca_bundle: ca.ok_or(CliError::MissingOption("--ca-bundle"))?.into(),
    }))
}

impl Probe {
    /// Checks the loopback listener without credentials, redirects, or DNS.
    ///
    /// # Errors
    ///
    /// Fails if the supplied CA cannot authenticate the server, if the
    /// HTTP/2 exchange exceeds two seconds, or if the endpoint does not
    /// return a bounded response with status 200.
    pub async fn run(self) -> Result<(), Box<dyn Error + Send + Sync>> {
        let connector =
            build_h2_tls_connector(RootStorePolicy::BundleOrWebPki(Some(&self.ca_bundle)))
                .map_err(|err| match err {
                    TransportConfigError::CaBundle(err) => err.display_with_label("--ca-bundle"),
                    TransportConfigError::Tls(err) => format!("cannot configure probe TLS: {err}"),
                })?;
        timeout(Duration::from_secs(2), async {
            let tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).await?;
            let tls = connector.connect(self.name, tcp).await?;
            if !verify_alpn_h2(&tls) {
                return Err("the local listener did not negotiate HTTP/2".into());
            }
            let (mut client, connection) =
                http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
            let _driver = AbortOnDrop::spawn(async move {
                let _ = connection.await;
            });
            let request = Request::get(self.uri).body(Empty::<Bytes>::new())?;
            let response = client.send_request(request).await?;
            if response.status() != StatusCode::OK {
                return Err(format!("the health endpoint returned {}", response.status()).into());
            }
            collect_bounded_body(response.into_body(), 4096, None)
                .await
                .map_err(|err| err.to_string())?;
            Ok(())
        })
        .await
        .map_err(|_| "the health probe timed out")?
    }
}
