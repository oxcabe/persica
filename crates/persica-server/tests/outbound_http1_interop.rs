//! Live TLS 1.3 interoperability and security-invariant tests for opt-in
//! outbound HTTP/1.1 fallback in `outbound_http`, `CachedExternalKeyDirectory`,
//! and `HttpClientMetadataResolver`.

#![forbid(unsafe_code)]

use core::time::Duration;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use carozo::{
    Audience, CimdPolicy, ClientMetadataResolution, ClientMetadataResolver as _, ClientMetadataUrl,
    ExternalAlgorithm, ExternalAllowedGrants, ExternalIssuerUrl, ExternalKeyDirectory as _,
    ExternalKeySource, ExternalReplayPolicy, HttpsEndpointUrl, KeyFetchMode, Lifetime, Scope,
    SubjectMatchRule, Timestamp, TrustedIssuer, TrustedIssuerId, TrustedIssuerSpec,
};
use carozo_crypto::Ed25519SigningKey;
use http::header::{CACHE_CONTROL, CONNECTION, CONTENT_TYPE, HOST, LOCATION};
use http::{Request, Response, StatusCode, Version};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use persica_server::client_metadata::{CimdTrustMode, HttpClientMetadataResolver};
use persica_server::external_keys::CachedExternalKeyDirectory;
use persica_server::outbound_http::{
    MAX_OUTBOUND_BODY_BYTES, OutboundHttpClient, OutboundHttpError, OutboundProtocolPolicy,
};
use persica_server::tls::crypto_provider;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::sync::{Mutex as AsyncMutex, oneshot};
use tokio_rustls::TlsAcceptor;

const NOW: Timestamp = Timestamp::from_millis(1_700_000_000_000);

fn dev_cert_and_key_paths() -> (PathBuf, PathBuf) {
    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf();
    (
        repo_root.join("fixtures/tls/dev-certificate.pem"),
        repo_root.join("fixtures/tls/dev-key.pem"),
    )
}

fn tls13_acceptor(alpn_protocols: Vec<Vec<u8>>) -> (PathBuf, TlsAcceptor) {
    let (cert_path, key_path) = dev_cert_and_key_paths();
    let cert_pem = std::fs::read(&cert_path).expect("dev cert readable");
    let key_pem = std::fs::read(&key_path).expect("dev key readable");
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .map(|item| item.expect("valid cert PEM"))
        .collect();
    let key = PrivateKeyDer::from_pem_slice(&key_pem).expect("valid key PEM");

    let mut server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("valid server cert");
    server_cfg.alpn_protocols = alpn_protocols;
    (cert_path, TlsAcceptor::from(Arc::new(server_cfg)))
}

#[derive(Clone, Debug)]
struct ObservedRequest {
    negotiated_alpn: Option<Vec<u8>>,
    version: Version,
    uri: String,
    host: Option<String>,
    connection: Option<String>,
}

async fn spawn_tls_http_server(
    alpn_protocols: Vec<Vec<u8>>,
    handler: Arc<dyn Fn(Request<Incoming>) -> Response<Full<Bytes>> + Send + Sync>,
) -> (
    PathBuf,
    u16,
    Arc<AsyncMutex<Vec<ObservedRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let (cert_path, acceptor) = tls13_acceptor(alpn_protocols);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let port = listener.local_addr().expect("local addr").port();
    let observed = Arc::new(AsyncMutex::new(Vec::<ObservedRequest>::new()));
    let observed_srv = Arc::clone(&observed);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let observed_conn = Arc::clone(&observed_srv);
            let handler_conn = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
                let alpn_for_svc = alpn.clone();
                let service = service_fn(move |req: Request<Incoming>| {
                    let observed_req = Arc::clone(&observed_conn);
                    let handler_req = Arc::clone(&handler_conn);
                    let alpn_req = alpn_for_svc.clone();
                    async move {
                        let host = req
                            .headers()
                            .get(HOST)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let connection = req
                            .headers()
                            .get(CONNECTION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        observed_req.lock().await.push(ObservedRequest {
                            negotiated_alpn: alpn_req,
                            version: req.version(),
                            uri: req.uri().to_string(),
                            host,
                            connection,
                        });
                        Ok::<_, core::convert::Infallible>(handler_req(req))
                    }
                });
                if alpn.as_deref() == Some(b"h2".as_slice()) {
                    let _ = http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                } else {
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(tls), service)
                        .await;
                }
            });
        }
    });

    (cert_path, port, observed, handle)
}

async fn read_http1_request_head<S: tokio::io::AsyncRead + Unpin>(stream: &mut S) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0_u8; 1024];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 8_192 {
        let n = stream.read(&mut chunk).await.expect("read request head");
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn h2_only_policy_fails_closed_against_http1_only_and_no_alpn_origins() {
    let handler: Arc<dyn Fn(Request<Incoming>) -> Response<Full<Bytes>> + Send + Sync> =
        Arc::new(|_req| {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from_static(b"{\"keys\":[]}")))
                .unwrap()
        });

    let (cert_path, h1_port, _obs1, h1_server) =
        spawn_tls_http_server(vec![b"http/1.1".to_vec()], Arc::clone(&handler)).await;
    let (_cert_path2, no_alpn_port, _obs2, no_alpn_server) =
        spawn_tls_http_server(Vec::new(), handler).await;

    let h2_only = OutboundHttpClient::new(Some(&cert_path), true).expect("h2-only client builds");
    assert_eq!(h2_only.protocol_policy(), OutboundProtocolPolicy::H2Only);

    let h1_url = HttpsEndpointUrl::parse(&format!("https://127.0.0.1:{h1_port}/jwks")).unwrap();
    assert_eq!(
        h2_only.get_json(&h1_url).await,
        Err(OutboundHttpError::TransportFailed)
    );

    let no_alpn_url =
        HttpsEndpointUrl::parse(&format!("https://127.0.0.1:{no_alpn_port}/jwks")).unwrap();
    assert_eq!(
        h2_only.get_json(&no_alpn_url).await,
        Err(OutboundHttpError::TransportFailed)
    );

    h1_server.abort();
    no_alpn_server.abort();
}

#[tokio::test]
async fn fallback_policy_prefers_h2_on_dual_alpn_origin() {
    let handler: Arc<dyn Fn(Request<Incoming>) -> Response<Full<Bytes>> + Send + Sync> =
        Arc::new(|_req| {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/jwk-set+json")
                .body(Full::new(Bytes::from_static(b"{\"keys\":[]}")))
                .unwrap()
        });

    let (cert_path, port, observed, server) =
        spawn_tls_http_server(vec![b"h2".to_vec(), b"http/1.1".to_vec()], handler).await;

    let client = OutboundHttpClient::with_protocol_policy(
        Some(&cert_path),
        true,
        OutboundProtocolPolicy::H2WithHttp1Fallback,
    )
    .expect("fallback client builds");

    let url = HttpsEndpointUrl::parse(&format!("https://127.0.0.1:{port}/jwks")).unwrap();
    let res = client.get_json(&url).await.expect("dual-ALPN fetch passes");
    assert_eq!(res.body, "{\"keys\":[]}");

    let records = observed.lock().await;
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].negotiated_alpn.as_deref(),
        Some(b"h2".as_slice()),
        "dual-ALPN origin must negotiate h2 first"
    );
    assert_eq!(records[0].version, Version::HTTP_2);

    server.abort();
}

#[tokio::test]
async fn fallback_policy_succeeds_over_http1_content_length_chunked_and_omitted_alpn() {
    // 1. Standard Content-Length response over ALPN http/1.1.
    let handler: Arc<dyn Fn(Request<Incoming>) -> Response<Full<Bytes>> + Send + Sync> =
        Arc::new(|_req| {
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/jwk-set+json; charset=utf-8")
                .header(CACHE_CONTROL, "public, max-age=120")
                .body(Full::new(Bytes::from_static(b"{\"keys\":[]}")))
                .unwrap()
        });
    let (cert_path, h1_port, observed, h1_server) =
        spawn_tls_http_server(vec![b"http/1.1".to_vec()], Arc::clone(&handler)).await;

    let client = OutboundHttpClient::with_protocol_policy(
        Some(&cert_path),
        true,
        OutboundProtocolPolicy::H2WithHttp1Fallback,
    )
    .expect("fallback client builds");

    let authority = format!("127.0.0.1:{h1_port}");
    let url = HttpsEndpointUrl::parse(&format!("https://{authority}/jwks?v=1")).unwrap();
    let res = client.get_json(&url).await.expect("HTTP/1.1 GET succeeds");
    assert_eq!(res.body, "{\"keys\":[]}");

    let records = observed.lock().await;
    assert_eq!(records.len(), 1);
    assert_eq!(
        records[0].negotiated_alpn.as_deref(),
        Some(b"http/1.1".as_slice())
    );
    assert_eq!(records[0].version, Version::HTTP_11);
    assert_eq!(records[0].uri, "/jwks?v=1");
    assert_eq!(records[0].host.as_deref(), Some(authority.as_str()));
    assert_eq!(records[0].connection.as_deref(), Some("close"));
    drop(records);
    h1_server.abort();

    // 2. Omitted ServerHello ALPN (alpn_protocol() == None) over TLS 1.3.
    let (_cert_path2, no_alpn_port, no_alpn_obs, no_alpn_server) =
        spawn_tls_http_server(Vec::new(), handler).await;
    let no_alpn_authority = format!("127.0.0.1:{no_alpn_port}");
    let no_alpn_url =
        HttpsEndpointUrl::parse(&format!("https://{no_alpn_authority}/jwks")).unwrap();
    let res = client
        .get_json(&no_alpn_url)
        .await
        .expect("omitted ALPN falls back to HTTP/1.1");
    assert_eq!(res.body, "{\"keys\":[]}");
    let records = no_alpn_obs.lock().await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].negotiated_alpn, None);
    assert_eq!(records[0].version, Version::HTTP_11);
    assert_eq!(records[0].host.as_deref(), Some(no_alpn_authority.as_str()));
    assert_eq!(records[0].connection.as_deref(), Some("close"));
    drop(records);
    no_alpn_server.abort();

    // 3. Chunked Transfer-Encoding over raw TLS 1.3 HTTP/1.1 socket.
    let (_cert_path3, raw_acceptor) = tls13_acceptor(vec![b"http/1.1".to_vec()]);
    let raw_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let raw_port = raw_listener.local_addr().expect("local addr").port();
    let (req_tx, req_rx) = oneshot::channel::<String>();
    let raw_server = tokio::spawn(async move {
        let (tcp, _) = raw_listener.accept().await.expect("accept");
        let mut tls = raw_acceptor.accept(tcp).await.expect("tls accept");
        let head = read_http1_request_head(&mut tls).await;
        let _ = req_tx.send(head);
        let raw_response = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: application/jwk-set+json\r\n",
            "Transfer-Encoding: chunked\r\n",
            "Connection: close\r\n",
            "\r\n",
            "8\r\n",
            "{\"keys\":\r\n",
            "3\r\n",
            "[]}\r\n",
            "0\r\n",
            "\r\n",
        );
        tls.write_all(raw_response.as_bytes())
            .await
            .expect("write chunked response");
        let _ = tls.shutdown().await;
    });

    let raw_authority = format!("127.0.0.1:{raw_port}");
    let chunked_url = HttpsEndpointUrl::parse(&format!("https://{raw_authority}/chunked")).unwrap();
    let res = client
        .get_json(&chunked_url)
        .await
        .expect("chunked HTTP/1.1 response succeeds");
    assert_eq!(res.body, "{\"keys\":[]}");

    let raw_head = req_rx.await.expect("raw request head recorded");
    let lower_head = raw_head.to_ascii_lowercase();
    assert!(
        raw_head.starts_with("GET /chunked HTTP/1.1\r\n"),
        "expected origin-form HTTP/1.1 GET, got: {raw_head}"
    );
    assert!(
        lower_head.contains(&format!("host: {raw_authority}\r\n")),
        "missing explicit Host header: {raw_head}"
    );
    assert!(
        lower_head.contains("connection: close\r\n"),
        "missing explicit Connection: close header: {raw_head}"
    );
    raw_server.abort();
}

#[tokio::test]
async fn http1_fallback_enforces_fast_fail_content_length_chunked_cap_redirects_content_type_and_ssrf()
 {
    let (cert_path, raw_acceptor) = tls13_acceptor(vec![b"http/1.1".to_vec()]);
    let client = OutboundHttpClient::with_protocol_policy(
        Some(&cert_path),
        true,
        OutboundProtocolPolicy::H2WithHttp1Fallback,
    )
    .expect("fallback client builds");

    // 1. Oversized declared Content-Length fails fast before any body bytes are transmitted.
    let cl_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let cl_port = cl_listener.local_addr().unwrap().port();
    let cl_acceptor = raw_acceptor.clone();
    let (_hold_tx, hold_rx) = oneshot::channel::<()>();
    let cl_server = tokio::spawn(async move {
        let (tcp, _) = cl_listener.accept().await.expect("accept");
        let mut tls = cl_acceptor.accept(tcp).await.expect("tls accept");
        let _ = read_http1_request_head(&mut tls).await;
        let oversize = MAX_OUTBOUND_BODY_BYTES + 1;
        let headers = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {oversize}\r\n\r\n"
        );
        tls.write_all(headers.as_bytes()).await.expect("write head");
        let _ = tls.flush().await;
        // Never send body frames; client must reject immediately on Content-Length.
        let _ = hold_rx.await;
    });

    let cl_url = HttpsEndpointUrl::parse(&format!("https://127.0.0.1:{cl_port}/oversize")).unwrap();
    let fast_result = tokio::time::timeout(Duration::from_secs(2), client.get_json(&cl_url))
        .await
        .expect("oversized Content-Length must fail fast without waiting for body or timeout");
    assert_eq!(fast_result, Err(OutboundHttpError::BodyTooLargeOrInvalid));
    cl_server.abort();

    // 2. Oversized chunked response body fails closed at the byte cap.
    let chunk_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let chunk_port = chunk_listener.local_addr().unwrap().port();
    let chunk_acceptor = raw_acceptor.clone();
    let chunk_server = tokio::spawn(async move {
        let (tcp, _) = chunk_listener.accept().await.expect("accept");
        let mut tls = chunk_acceptor.accept(tcp).await.expect("tls accept");
        let _ = read_http1_request_head(&mut tls).await;
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
        let _ = tls.write_all(head.as_bytes()).await;
        let payload = vec![b'a'; MAX_OUTBOUND_BODY_BYTES + 16];
        let chunk_header = format!("{:x}\r\n", payload.len());
        let _ = tls.write_all(chunk_header.as_bytes()).await;
        let _ = tls.write_all(&payload).await;
        let _ = tls.write_all(b"\r\n0\r\n\r\n").await;
        let _ = tls.shutdown().await;
    });

    let chunk_url =
        HttpsEndpointUrl::parse(&format!("https://127.0.0.1:{chunk_port}/big-chunk")).unwrap();
    assert_eq!(
        client.get_json(&chunk_url).await,
        Err(OutboundHttpError::BodyTooLargeOrInvalid)
    );
    chunk_server.abort();

    // 3. 3xx redirect and non-JSON Content-Type fail closed over HTTP/1.1.
    let handler: Arc<dyn Fn(Request<Incoming>) -> Response<Full<Bytes>> + Send + Sync> =
        Arc::new(|req| match req.uri().path() {
            "/redirect" => Response::builder()
                .status(StatusCode::FOUND)
                .header(LOCATION, "https://example.test/elsewhere")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            "/html" => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "text/html; charset=utf-8")
                .body(Full::new(Bytes::from_static(b"<html>nope</html>")))
                .unwrap(),
            _ => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        });
    let (_cert_path2, port, _obs, server) =
        spawn_tls_http_server(vec![b"http/1.1".to_vec()], handler).await;

    let redirect_url =
        HttpsEndpointUrl::parse(&format!("https://127.0.0.1:{port}/redirect")).unwrap();
    assert_eq!(
        client.get_json(&redirect_url).await,
        Err(OutboundHttpError::RedirectRefused(StatusCode::FOUND))
    );

    let html_url = HttpsEndpointUrl::parse(&format!("https://127.0.0.1:{port}/html")).unwrap();
    assert_eq!(
        client.get_json(&html_url).await,
        Err(OutboundHttpError::BodyTooLargeOrInvalid)
    );

    // 4. Private/loopback IP refusal remains enforced when HTTP/1.1 fallback is enabled.
    let strict_client = OutboundHttpClient::with_protocol_policy(
        Some(&cert_path),
        false,
        OutboundProtocolPolicy::H2WithHttp1Fallback,
    )
    .expect("strict fallback client builds");
    assert_eq!(
        strict_client.get_json(&html_url).await,
        Err(OutboundHttpError::BlockedAddress)
    );

    server.abort();
}

#[tokio::test]
async fn http_client_metadata_resolver_and_external_key_directory_honor_http1_fallback_opt_in() {
    let signing_key = Ed25519SigningKey::from_seed([0x42; 32]);
    let jwks_body = serde_json::json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "use": "sig",
            "alg": "EdDSA",
            "kid": "http1-fallback-key",
            "x": URL_SAFE_NO_PAD.encode(signing_key.public_key().as_bytes()),
        }]
    })
    .to_string();

    let (cert_path, acceptor) = tls13_acceptor(vec![b"http/1.1".to_vec()]);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let client_id_url = format!("https://127.0.0.1:{port}/client.json");
    let cimd_body = serde_json::json!({
        "client_id": client_id_url,
        "client_name": "HTTP1 Fallback Agent",
        "redirect_uris": ["https://agent.example.test/callback"],
        "token_endpoint_auth_method": "none"
    })
    .to_string();

    let server = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let jwks_body = jwks_body.clone();
            let cimd_body = cimd_body.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let service = service_fn(move |req: Request<Incoming>| {
                    let jwks_body = jwks_body.clone();
                    let cimd_body = cimd_body.clone();
                    async move {
                        let resp = match req.uri().path() {
                            "/jwks.json" => Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/jwk-set+json")
                                .header(CACHE_CONTROL, "public, max-age=120")
                                .body(Full::new(Bytes::from(jwks_body)))
                                .unwrap(),
                            "/client.json" => Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .header(CACHE_CONTROL, "public, max-age=120")
                                .body(Full::new(Bytes::from(cimd_body)))
                                .unwrap(),
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };
                        Ok::<_, core::convert::Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service)
                    .await;
            });
        }
    });

    // 1. External JWKS directory: fails closed under H2Only, succeeds under H2WithHttp1Fallback.
    let jwks_uri = HttpsEndpointUrl::parse(&format!("https://127.0.0.1:{port}/jwks.json")).unwrap();
    let issuer = TrustedIssuer::build(TrustedIssuerSpec {
        id: TrustedIssuerId::parse("http1-idp").unwrap(),
        issuer_url: ExternalIssuerUrl::parse("https://idp.example.test").unwrap(),
        key_source: ExternalKeySource::JwksUri(jwks_uri),
        allowed_algorithms: vec![ExternalAlgorithm::Ed25519],
        accepted_audiences: Vec::new(),
        allowed_grants: ExternalAllowedGrants::jwt_bearer_only(),
        allowed_scopes: Scope::parse("openid").unwrap(),
        subject_rules: vec![SubjectMatchRule::any()],
        replay_policy: ExternalReplayPolicy::EnforceIfJtiPresent,
        max_token_age: Lifetime::from_secs(300).unwrap(),
        enabled: true,
    })
    .expect("valid trusted issuer");

    let h2_only_client = OutboundHttpClient::new(Some(&cert_path), true).unwrap();
    let h2_only_dir = CachedExternalKeyDirectory::new(h2_only_client, Duration::from_secs(30));
    assert!(
        h2_only_dir
            .keys_for_issuer(issuer.clone(), KeyFetchMode::Cached, NOW)
            .await
            .is_err(),
        "H2Only external key directory must fail closed against HTTP/1.1-only origin"
    );

    let fallback_client = OutboundHttpClient::with_protocol_policy(
        Some(&cert_path),
        true,
        OutboundProtocolPolicy::H2WithHttp1Fallback,
    )
    .unwrap();
    let fallback_dir =
        CachedExternalKeyDirectory::new(fallback_client.clone(), Duration::from_secs(30));
    let keys = fallback_dir
        .keys_for_issuer(issuer, KeyFetchMode::Cached, NOW)
        .await
        .expect("H2WithHttp1Fallback external key directory succeeds against HTTP/1.1-only origin");
    assert_eq!(keys.keys().len(), 1);
    assert_eq!(
        keys.keys()[0].key_id().map(carozo::KeyId::as_str),
        Some("http1-fallback-key")
    );

    // 2. CIMD resolver: fails closed under H2Only, resolves under H2WithHttp1Fallback.
    let policy = CimdPolicy::new(
        Audience::parse(&["https://api.example.test"]).unwrap(),
        Scope::parse("openid").unwrap(),
    );
    let cimd_url = ClientMetadataUrl::parse(&format!("https://127.0.0.1:{port}/client.json"))
        .expect("valid CIMD URL");

    let h2_only_cimd = HttpClientMetadataResolver::new(
        OutboundHttpClient::new(Some(&cert_path), true).unwrap(),
        CimdTrustMode::allowlist([String::from("127.0.0.1")]),
        [],
        policy.clone(),
    );
    assert!(
        h2_only_cimd.resolve(cimd_url.clone(), NOW).await.is_err(),
        "H2Only CIMD resolver must fail closed against HTTP/1.1-only origin"
    );

    let fallback_cimd = HttpClientMetadataResolver::new(
        fallback_client,
        CimdTrustMode::allowlist([String::from("127.0.0.1")]),
        [],
        policy,
    );
    let resolution = fallback_cimd
        .resolve(cimd_url, NOW)
        .await
        .expect("H2WithHttp1Fallback CIMD resolver succeeds against HTTP/1.1-only origin");
    let ClientMetadataResolution::Resolved(resolved) = resolution else {
        panic!("expected ClientMetadataResolution::Resolved, got {resolution:?}");
    };
    assert_eq!(resolved.id().as_str(), client_id_url);

    server.abort();
}
