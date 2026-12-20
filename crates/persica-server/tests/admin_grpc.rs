//! Wire-level TLS 1.3 and HTTP/2 (`h2`) integration tests for the opt-in
//! administrative gRPC surface (`grpc.health.v1.Health/Check` and all twenty
//! `persica.admin.v1.AdminService` unary RPCs) including REST-vs-gRPC parity.

mod support;

use core::net::SocketAddr;
use core::sync::atomic::{AtomicI64, Ordering};
use core::time::Duration;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use carozo::{
    ClientSecretHash, Creation, KeyDirectory, KeyId, MAX_CLIENT_JWKS_BYTES, PasskeyCredential,
    PasskeyCredentialId, PasskeyPublicKey, PrincipalId, RecoveryCodeHash, Signer, Timestamp,
    TotpFactor, TotpHash, TotpSecret, TotpStoreOutcome,
};
use carozo_crypto::Ed25519SigningKey;
use http::header::{
    AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderName, HeaderValue, ORIGIN,
    PRAGMA, RETRY_AFTER, TE, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, Method, Request, StatusCode};
use persica_server::admin_auth;
use persica_server::admin_grpc::{GRPC_CONTENT_TYPE_PROTO, decode_unary_frame, encode_unary_frame};
use persica_server::admin_service::AdminRoutes;
use persica_server::composition::{Adapters, Clock};
use persica_server::config::Config;
use persica_server::keys::FileKeys;
use persica_server::proto_wire::{ProtoReader, ProtoWriter, WireType};
use persica_server::provisioning::{KeyAlgorithm, KeygenKind, KeygenOptions, run_keygen};
use persica_server::server::AdminServer;
use persica_server::service::Routes;
use persica_server::tls::Tls;
use tokio::sync::oneshot;

const DEV_ADMIN_TOKEN: &str = "iam-dev-admin-token-for-local-testing";

fn fixed_clock() -> Timestamp {
    Timestamp::from_millis(1_700_000_000_000)
}

fn admin_config(grpc_enabled: bool, extra_toml: &str) -> Config {
    let base = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/example.toml"
    ))
    .expect("example.toml is readable");
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let adjusted = base
        .replace(
            "directory = \"fixtures/keys\"",
            &format!("directory = \"{root}/fixtures/keys\""),
        )
        .replace(
            "certificate = \"fixtures/tls/dev-certificate.pem\"",
            &format!("certificate = \"{root}/fixtures/tls/dev-certificate.pem\""),
        )
        .replace(
            "key = \"fixtures/tls/dev-key.pem\"",
            &format!("key = \"{root}/fixtures/tls/dev-key.pem\""),
        )
        .replace(
            "verifier = \"fixtures/credentials/demo.phc\"",
            &format!("verifier = \"{root}/fixtures/credentials/demo.phc\""),
        )
        .replace(
            "secret_verifier = \"fixtures/credentials/sample-confidential.sha256\"",
            &format!(
                "secret_verifier = \"{root}/fixtures/credentials/sample-confidential.sha256\""
            ),
        )
        .replace(
            "token_verifier = \"fixtures/credentials/admin-token.sha256\"",
            &format!("token_verifier = \"{root}/fixtures/credentials/admin-token.sha256\""),
        )
        .replace(
            "listen = \"127.0.0.1:8443\"",
            &format!("listen = \"127.0.0.1:0\"\ngrpc_enabled = {grpc_enabled}"),
        );
    let combined = format!("{adjusted}\n{extra_toml}\n");
    Config::parse(Path::new("admin-grpc-test.toml"), &combined).expect("valid admin gRPC config")
}

async fn start_admin_server(
    grpc_enabled: bool,
    extra_toml: &str,
    body_read_timeout: Option<Duration>,
) -> (oneshot::Sender<()>, tokio::task::JoinHandle<()>, SocketAddr) {
    let cfg = admin_config(grpc_enabled, extra_toml);
    let admin_cfg = cfg.admin().expect("admin table configured");
    let token_hash = admin_auth::load(admin_cfg).expect("fixture admin token loads");
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture keys load"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, fixed_clock).expect("adapters initialize");
    let public_routes = Arc::new(
        Routes::new(&cfg, directory, signer, adapters.clone())
            .await
            .expect("public routes initialize"),
    );
    let tls = Tls::load(cfg.tls()).expect("fixture TLS loads");
    let admin_routes = AdminRoutes::new(
        token_hash,
        adapters,
        public_routes,
        file_keys,
        tls.clone(),
        &cfg,
    );
    let mut server = AdminServer::bind(admin_cfg.listen(), tls, admin_routes)
        .await
        .expect("admin server binds");
    if let Some(timeout) = body_read_timeout {
        server = server.with_body_read_timeout(timeout);
    }
    let addr = server.local_addr();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server
            .run(async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    (stop_tx, task, addr)
}

async fn stop_server(stop_tx: oneshot::Sender<()>, task: tokio::task::JoinHandle<()>) {
    let _ = stop_tx.send(());
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("server stops within timeout")
        .expect("server task completes cleanly");
}

struct WireGrpcResponse {
    status: StatusCode,
    headers: HeaderMap,
    head_end_stream: bool,
    data_frame_count: usize,
    body: Vec<u8>,
    trailers: Option<HeaderMap>,
}

async fn send_h2_request(
    sender: &mut h2::client::SendRequest<Bytes>,
    addr: SocketAddr,
    method: Method,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<Bytes>,
) -> WireGrpcResponse {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("https://{addr}{path}"));
    for (name, value) in extra_headers {
        builder = builder.header(*name, *value);
    }
    let req = builder.body(()).expect("valid HTTP/2 request");
    let end_stream = body.is_none();
    let (response_fut, mut send_stream) = sender
        .send_request(req, end_stream)
        .expect("HTTP/2 request head sends");
    if let Some(payload) = body {
        send_stream
            .send_data(payload, true)
            .expect("HTTP/2 DATA frame sends");
    }

    let response = response_fut.await.expect("HTTP/2 response head arrives");
    let status = response.status();
    let headers = response.headers().clone();
    let mut recv = response.into_body();
    let head_end_stream = recv.is_end_stream();
    let mut data_frame_count = 0_usize;
    let mut collected = Vec::new();
    while let Some(chunk) = recv.data().await {
        let bytes = chunk.expect("DATA frame reads cleanly");
        let _ = recv.flow_control().release_capacity(bytes.len());
        data_frame_count += 1;
        collected.extend_from_slice(&bytes);
    }
    let trailers = recv.trailers().await.expect("trailers read cleanly");
    WireGrpcResponse {
        status,
        headers,
        head_end_stream,
        data_frame_count,
        body: collected,
        trailers,
    }
}

fn assert_grpc_security_headers(headers: &HeaderMap) {
    assert_eq!(
        headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()),
        Some(GRPC_CONTENT_TYPE_PROTO)
    );
    assert_eq!(
        headers
            .get("grpc-accept-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("identity")
    );
    assert_eq!(
        headers.get(CACHE_CONTROL).and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        headers.get(PRAGMA).and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        headers
            .get(X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert!(!headers.contains_key("access-control-allow-origin"));
    assert!(!headers.contains_key("access-control-allow-credentials"));
}

fn assert_trailers_only_error(resp: &WireGrpcResponse, expected_status: &str) {
    assert_eq!(resp.status, StatusCode::OK);
    assert_grpc_security_headers(&resp.headers);
    assert!(
        resp.head_end_stream,
        "Trailers-Only error must set END_STREAM on initial HEADERS"
    );
    assert_eq!(
        resp.data_frame_count, 0,
        "Trailers-Only sends zero DATA frames"
    );
    assert!(resp.body.is_empty());
    assert!(resp.trailers.is_none());
    assert_eq!(
        resp.headers
            .get("grpc-status")
            .and_then(|v| v.to_str().ok()),
        Some(expected_status)
    );
    assert!(
        resp.headers.contains_key("grpc-message"),
        "error responses carry a static grpc-message"
    );
}

#[tokio::test]
async fn grpc_disabled_by_default_returns_http_404_over_h2() {
    let (stop, task, addr) = start_admin_server(false, "", None).await;
    let mut sender = support::connect(addr).await;

    let auth = format!("Bearer {DEV_ADMIN_TOKEN}");
    let headers = [
        (AUTHORIZATION.as_str(), auth.as_str()),
        (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
        (TE.as_str(), "trailers"),
    ];
    for path in [
        "/grpc.health.v1.Health/Check",
        "/persica.admin.v1.AdminService/ListKeys",
    ] {
        let resp = send_h2_request(
            &mut sender,
            addr,
            Method::POST,
            path,
            &headers,
            Some(encode_unary_frame(&[])),
        )
        .await;
        assert_eq!(resp.status, StatusCode::NOT_FOUND, "path: {path}");
    }

    stop_server(stop, task).await;
}

#[tokio::test]
async fn health_check_list_keys_and_metrics_succeed_over_tls13_h2() {
    let (stop, task, addr) = start_admin_server(true, "", None).await;
    let mut sender = support::connect(addr).await;
    let auth = format!("Bearer {DEV_ADMIN_TOKEN}");

    let grpc_headers = [
        (AUTHORIZATION.as_str(), auth.as_str()),
        (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
        (TE.as_str(), "trailers"),
        (ORIGIN.as_str(), "http://127.0.0.1:5173"),
    ];

    // 1. Health/Check with empty service -> SERVING (1).
    let health_empty = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/grpc.health.v1.Health/Check",
        &grpc_headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_eq!(health_empty.status, StatusCode::OK);
    assert_grpc_security_headers(&health_empty.headers);
    assert!(
        !health_empty.headers.contains_key(CONTENT_LENGTH),
        "trailed gRPC responses must omit content-length"
    );
    assert!(!health_empty.head_end_stream);
    let trailers = health_empty.trailers.as_ref().expect("trailing HEADERS");
    assert_eq!(
        trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let payload = decode_unary_frame(&health_empty.body).expect("valid unary frame");
    let mut reader = ProtoReader::new(payload).expect("valid proto");
    assert_eq!(reader.next_tag(), Ok(Some((1, WireType::Varint))));
    assert_eq!(reader.read_i32(), Ok(1)); // SERVING
    assert_eq!(reader.next_tag(), Ok(None));

    // 2. Health/Check with "persica.admin.v1.AdminService" -> SERVING (1).
    let mut named_req = ProtoWriter::new();
    named_req.write_string(1, "persica.admin.v1.AdminService");
    let health_named = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/grpc.health.v1.Health/Check",
        &grpc_headers,
        Some(encode_unary_frame(named_req.as_slice())),
    )
    .await;
    assert_eq!(health_named.status, StatusCode::OK);
    assert_eq!(
        health_named
            .trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let payload = decode_unary_frame(&health_named.body).expect("valid unary frame");
    let mut reader = ProtoReader::new(payload).expect("valid proto");
    assert_eq!(reader.next_tag(), Ok(Some((1, WireType::Varint))));
    assert_eq!(reader.read_i32(), Ok(1));

    // 3. Health/Check with unknown service -> Trailers-Only NOT_FOUND (5).
    let mut unknown_svc = ProtoWriter::new();
    unknown_svc.write_string(1, "unknown.Service");
    let health_unknown = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/grpc.health.v1.Health/Check",
        &grpc_headers,
        Some(encode_unary_frame(unknown_svc.as_slice())),
    )
    .await;
    assert_trailers_only_error(&health_unknown, "5");

    // 4. Health/Watch -> Trailers-Only UNIMPLEMENTED (12).
    let watch_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/grpc.health.v1.Health/Watch",
        &grpc_headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_trailers_only_error(&watch_resp, "12");

    // 5. AdminService/ListKeys -> exact Proto3 ListKeysResponse.
    let list_keys = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListKeys",
        &grpc_headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_eq!(list_keys.status, StatusCode::OK);
    assert_grpc_security_headers(&list_keys.headers);
    assert!(
        !list_keys.headers.contains_key(CONTENT_LENGTH),
        "trailed gRPC responses must omit content-length"
    );
    assert_eq!(
        list_keys
            .trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );
    let keys_payload = decode_unary_frame(&list_keys.body).expect("valid unary frame");
    let mut reader = ProtoReader::new(keys_payload).expect("valid ListKeysResponse");
    let mut active_kid = None;
    let mut entry_count = 0_usize;
    while let Some((field, wire)) = reader.next_tag().expect("valid tag") {
        match field {
            1 => {
                assert_eq!(wire, WireType::LengthDelimited);
                active_kid = Some(reader.read_str().expect("active_kid utf8").to_owned());
            }
            2 => {
                assert_eq!(wire, WireType::LengthDelimited);
                let mut entry = reader.read_nested().expect("KeyEntry submessage");
                entry_count += 1;
                let mut kid = None;
                let mut alg = None;
                let mut status = None;
                let mut created_at_ms = None;
                let mut activated_at_ms = None;
                while let Some((ef, ew)) = entry.next_tag().expect("entry tag") {
                    match ef {
                        1 => {
                            assert_eq!(ew, WireType::LengthDelimited);
                            kid = Some(entry.read_str().unwrap().to_owned());
                        }
                        2 => {
                            assert_eq!(ew, WireType::LengthDelimited);
                            alg = Some(entry.read_str().unwrap().to_owned());
                        }
                        3 => {
                            assert_eq!(ew, WireType::Varint);
                            status = Some(entry.read_i32().unwrap());
                        }
                        4 => {
                            assert_eq!(ew, WireType::Varint);
                            created_at_ms = Some(entry.read_i64().unwrap());
                        }
                        5 => {
                            assert_eq!(ew, WireType::Varint);
                            activated_at_ms = Some(entry.read_i64().unwrap());
                        }
                        other => panic!("unexpected KeyEntry field {other}"),
                    }
                }
                assert_eq!(kid.as_deref(), Some("es256-fixture"));
                assert_eq!(alg.as_deref(), Some("ES256"));
                assert_eq!(status, Some(2)); // KEY_STATUS_ACTIVE
                assert!(created_at_ms.is_some());
                assert!(activated_at_ms.is_some());
            }
            other => panic!("unexpected ListKeysResponse field {other}"),
        }
    }
    assert_eq!(active_kid.as_deref(), Some("es256-fixture"));
    assert_eq!(entry_count, 1);

    // 6. Scrape GET /metrics and verify closed-label gRPC counters and histogram.
    let metrics_resp = send_h2_request(
        &mut sender,
        addr,
        Method::GET,
        "/metrics",
        &[(AUTHORIZATION.as_str(), auth.as_str())],
        None,
    )
    .await;
    assert_eq!(metrics_resp.status, StatusCode::OK);
    let metrics_text = String::from_utf8(metrics_resp.body).expect("UTF-8 Prometheus text");
    for expected in [
        "# TYPE persica_grpc_requests_total counter",
        "persica_grpc_requests_total{method=\"health_check\",code=\"ok\"} 2",
        "persica_grpc_requests_total{method=\"health_check\",code=\"not_found\"} 1",
        "persica_grpc_requests_total{method=\"unknown\",code=\"unimplemented\"} 1",
        "persica_grpc_requests_total{method=\"list_keys\",code=\"ok\"} 1",
        "# TYPE persica_grpc_request_duration_seconds histogram",
        "persica_grpc_request_duration_seconds_count 5",
        "persica_grpc_request_duration_seconds_bucket{le=\"+Inf\"} 5",
    ] {
        assert!(
            metrics_text.contains(expected),
            "missing `{expected}` in:\n{metrics_text}"
        );
    }

    stop_server(stop, task).await;
}

#[tokio::test]
async fn grpc_enforces_auth_rate_limit_compression_framing_and_strict_proto3_errors() {
    let (stop, task, addr) = start_admin_server(true, "", None).await;
    let mut sender = support::connect(addr).await;
    let auth = format!("Bearer {DEV_ADMIN_TOKEN}");

    // 1. Missing Bearer token on Health/Check and ListKeys -> UNAUTHENTICATED (16).
    let no_auth_headers = [
        (CONTENT_TYPE.as_str(), "application/grpc"),
        (TE.as_str(), "trailers"),
    ];
    for path in [
        "/grpc.health.v1.Health/Check",
        "/persica.admin.v1.AdminService/ListKeys",
    ] {
        let resp = send_h2_request(
            &mut sender,
            addr,
            Method::POST,
            path,
            &no_auth_headers,
            Some(encode_unary_frame(&[])),
        )
        .await;
        assert_trailers_only_error(&resp, "16");
    }

    // 2. Invalid Bearer token -> UNAUTHENTICATED (16).
    let bad_auth_headers = [
        (AUTHORIZATION.as_str(), "Bearer wrong-token"),
        (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
        (TE.as_str(), "trailers"),
    ];
    let bad_auth = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListKeys",
        &bad_auth_headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_trailers_only_error(&bad_auth, "16");

    // 3. grpc-encoding: gzip refused BEFORE reading body (even when stream is not closed yet)
    //    -> UNIMPLEMENTED (12) + grpc-accept-encoding: identity.
    let gzip_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://{addr}/persica.admin.v1.AdminService/ListKeys"
        ))
        .header(AUTHORIZATION, HeaderValue::from_str(&auth).unwrap())
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static(GRPC_CONTENT_TYPE_PROTO),
        )
        .header(TE, HeaderValue::from_static("trailers"))
        .header(
            HeaderName::from_static("grpc-encoding"),
            HeaderValue::from_static("gzip"),
        )
        .body(())
        .expect("valid gzip request");
    let (gzip_fut, _gzip_open_stream) = sender
        .send_request(gzip_req, false)
        .expect("gzip head sends");
    let gzip_head = tokio::time::timeout(Duration::from_secs(2), gzip_fut)
        .await
        .expect("compression gate replies before reading body")
        .expect("gzip response arrives");
    let gzip_resp = WireGrpcResponse {
        status: gzip_head.status(),
        headers: gzip_head.headers().clone(),
        head_end_stream: gzip_head.into_body().is_end_stream(),
        data_frame_count: 0,
        body: Vec::new(),
        trailers: None,
    };
    assert_trailers_only_error(&gzip_resp, "12");
    assert_eq!(
        gzip_resp
            .headers
            .get("grpc-accept-encoding")
            .and_then(|v| v.to_str().ok()),
        Some("identity")
    );

    let authed_headers = [
        (AUTHORIZATION.as_str(), auth.as_str()),
        (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
        (TE.as_str(), "trailers"),
    ];

    // 4. Compressed frame flag byte 1 -> UNIMPLEMENTED (12).
    let compressed_frame = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListKeys",
        &authed_headers,
        Some(Bytes::from_static(&[1, 0, 0, 0, 0])),
    )
    .await;
    assert_trailers_only_error(&compressed_frame, "12");

    // 5. Invalid frame flag byte 2 -> INVALID_ARGUMENT (3).
    let bad_flag = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListKeys",
        &authed_headers,
        Some(Bytes::from_static(&[2, 0, 0, 0, 0])),
    )
    .await;
    assert_trailers_only_error(&bad_flag, "3");

    // 6. Unknown methods and server reflection probes -> UNIMPLEMENTED (12).
    for path in [
        "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
        "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
        "/persica.admin.v1.AdminService/DoesNotExist",
    ] {
        let resp = send_h2_request(
            &mut sender,
            addr,
            Method::POST,
            path,
            &authed_headers,
            Some(encode_unary_frame(&[])),
        )
        .await;
        assert_trailers_only_error(&resp, "12");
    }

    // 7. Truncated frame -> INVALID_ARGUMENT (3).
    let truncated = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListKeys",
        &authed_headers,
        Some(Bytes::from_static(&[0, 0, 0, 0, 4, 1, 2])),
    )
    .await;
    assert_trailers_only_error(&truncated, "3");

    // 8. Trailing bytes (second frame) -> INVALID_ARGUMENT (3).
    let trailing = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListKeys",
        &authed_headers,
        Some(Bytes::from_static(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0])),
    )
    .await;
    assert_trailers_only_error(&trailing, "3");

    // 9. Unknown Proto3 field on ListKeysRequest -> INVALID_ARGUMENT (3).
    let mut unknown_field_proto = ProtoWriter::new();
    unknown_field_proto.write_u32(99, 1);
    let unknown_field = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListKeys",
        &authed_headers,
        Some(encode_unary_frame(unknown_field_proto.as_slice())),
    )
    .await;
    assert_trailers_only_error(&unknown_field, "3");

    // 10. Duplicate singular field 1 on HealthCheckRequest -> INVALID_ARGUMENT (3).
    let mut dup_field_proto = ProtoWriter::new();
    dup_field_proto.write_string(1, "persica.admin.v1.AdminService");
    dup_field_proto.write_string(1, "persica.admin.v1.AdminService");
    let dup_field = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/grpc.health.v1.Health/Check",
        &authed_headers,
        Some(encode_unary_frame(dup_field_proto.as_slice())),
    )
    .await;
    assert_trailers_only_error(&dup_field, "3");

    // 11. Malformed grpc-timeout -> INVALID_ARGUMENT (3).
    let bad_timeout_headers = [
        (AUTHORIZATION.as_str(), auth.as_str()),
        (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
        (TE.as_str(), "trailers"),
        ("grpc-timeout", "not-a-timeout"),
    ];
    let bad_timeout = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListKeys",
        &bad_timeout_headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_trailers_only_error(&bad_timeout, "3");

    // 12. Unsupported gRPC subtype (application/grpc+json) -> UNIMPLEMENTED (12).
    let json_grpc_headers = [
        (AUTHORIZATION.as_str(), auth.as_str()),
        (CONTENT_TYPE.as_str(), "application/grpc+json"),
        (TE.as_str(), "trailers"),
    ];
    let json_grpc = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListKeys",
        &json_grpc_headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_trailers_only_error(&json_grpc, "12");

    // 13. Non-POST HTTP method on gRPC endpoint -> INVALID_ARGUMENT (3).
    let get_grpc = send_h2_request(
        &mut sender,
        addr,
        Method::GET,
        "/persica.admin.v1.AdminService/ListKeys",
        &authed_headers,
        None,
    )
    .await;
    assert_trailers_only_error(&get_grpc, "3");

    stop_server(stop, task).await;
}

#[tokio::test]
async fn grpc_rate_limit_emits_resource_exhausted_and_retry_after() {
    let (stop, task, addr) = start_admin_server(
        true,
        r#"
[rate_limit]
admin_requests_per_minute = 1
"#,
        None,
    )
    .await;
    let mut sender = support::connect(addr).await;
    let auth = format!("Bearer {DEV_ADMIN_TOKEN}");
    let headers = [
        (AUTHORIZATION.as_str(), auth.as_str()),
        (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
        (TE.as_str(), "trailers"),
    ];

    let first = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/grpc.health.v1.Health/Check",
        &headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_eq!(
        first
            .trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );

    let limited = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/grpc.health.v1.Health/Check",
        &headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_trailers_only_error(&limited, "8");
    let retry_after = limited
        .headers
        .get(RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .expect("rate-limited gRPC response carries positive retry-after metadata");
    assert!(retry_after >= 1);

    stop_server(stop, task).await;
}

#[tokio::test]
async fn grpc_tight_client_timeout_preserves_multiplexed_connection_and_server_timeout_closes_it() {
    let (stop, task, addr) = start_admin_server(true, "", Some(Duration::from_millis(250))).await;
    let auth = format!("Bearer {DEV_ADMIN_TOKEN}");

    // 1. Short client grpc-timeout (< body_read_timeout) returns DEADLINE_EXCEEDED
    // without tearing down the multiplexed HTTP/2 connection.
    let mut pooled = support::connect(addr).await;
    let short_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://{addr}/persica.admin.v1.AdminService/ListKeys"
        ))
        .header(AUTHORIZATION, HeaderValue::from_str(&auth).unwrap())
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static(GRPC_CONTENT_TYPE_PROTO),
        )
        .header(TE, HeaderValue::from_static("trailers"))
        .header(
            HeaderName::from_static("grpc-timeout"),
            HeaderValue::from_static("80m"),
        )
        .body(())
        .expect("valid short-timeout request");

    let (short_resp_fut, _stalled_short) = pooled
        .send_request(short_req, false)
        .expect("short-timeout request head sends");

    let short_resp = tokio::time::timeout(Duration::from_secs(3), short_resp_fut)
        .await
        .expect("short-timeout gRPC call times out promptly")
        .expect("DEADLINE_EXCEEDED response arrives");

    let short_wire = WireGrpcResponse {
        status: short_resp.status(),
        headers: short_resp.headers().clone(),
        head_end_stream: short_resp.into_body().is_end_stream(),
        data_frame_count: 0,
        body: Vec::new(),
        trailers: None,
    };
    assert_trailers_only_error(&short_wire, "4");

    // Verify that the same multiplexed HTTP/2 connection still serves follow-up RPCs.
    let followup_headers = [
        ("authorization", auth.as_str()),
        ("content-type", GRPC_CONTENT_TYPE_PROTO),
        ("te", "trailers"),
    ];
    let followup = send_h2_request(
        &mut pooled,
        addr,
        Method::POST,
        "/grpc.health.v1.Health/Check",
        &followup_headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_eq!(
        followup
            .trailers
            .as_ref()
            .and_then(|t| t.get("grpc-status"))
            .and_then(|v| v.to_str().ok()),
        Some("0")
    );

    // 2. Omitting grpc-timeout (reaching server body_read_timeout) returns
    // DEADLINE_EXCEEDED and closes the stalled HTTP/2 connection.
    let mut stalled_conn = support::connect(addr).await;
    let server_req = Request::builder()
        .method(Method::POST)
        .uri(format!(
            "https://{addr}/persica.admin.v1.AdminService/ListKeys"
        ))
        .header(AUTHORIZATION, HeaderValue::from_str(&auth).unwrap())
        .header(
            CONTENT_TYPE,
            HeaderValue::from_static(GRPC_CONTENT_TYPE_PROTO),
        )
        .header(TE, HeaderValue::from_static("trailers"))
        .body(())
        .expect("valid server-timeout request");

    let (server_resp_fut, _stalled_server) = stalled_conn
        .send_request(server_req, false)
        .expect("server-timeout request head sends");

    let server_resp = tokio::time::timeout(Duration::from_secs(3), server_resp_fut)
        .await
        .expect("server-timeout gRPC call times out promptly")
        .expect("DEADLINE_EXCEEDED response arrives");

    let server_wire = WireGrpcResponse {
        status: server_resp.status(),
        headers: server_resp.headers().clone(),
        head_end_stream: server_resp.into_body().is_end_stream(),
        data_frame_count: 0,
        body: Vec::new(),
        trailers: None,
    };
    assert_trailers_only_error(&server_wire, "4");

    // Wait briefly for the server's graceful GOAWAY shutdown to propagate.
    let closed = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            match stalled_conn.clone().ready().await {
                Err(_) => return true,
                Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .expect("server closes stalled connection after body_read_timeout");
    assert!(closed);

    stop_server(stop, task).await;
}

/// Decoded Proto3 `Client` representation used to assert field-for-field
/// parity with REST `/admin/v1/clients`.
#[derive(Debug, Default, PartialEq, Eq)]
struct DecodedClient {
    identifier: String,
    client_type: i32,
    auth_method: i32,
    confidential: bool,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    scopes: Vec<String>,
    audience: Vec<String>,
    grant_types: Vec<i32>,
    access_token_lifetime_seconds: Option<u64>,
    issue_refresh_tokens: bool,
    introspect_audiences: Vec<String>,
    require_pushed_authorization_requests: bool,
    dpop_bound_access_tokens: bool,
    jwks_json: Option<String>,
}

fn decode_client_msg(mut reader: ProtoReader<'_>) -> DecodedClient {
    let mut out = DecodedClient::default();
    while let Some((field, wire)) = reader.next_tag().expect("valid Client tag") {
        match field {
            1 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.identifier = reader.read_str().unwrap().to_owned();
            }
            2 => {
                assert_eq!(wire, WireType::Varint);
                out.client_type = reader.read_i32().unwrap();
            }
            3 => {
                assert_eq!(wire, WireType::Varint);
                out.auth_method = reader.read_i32().unwrap();
            }
            4 => {
                assert_eq!(wire, WireType::Varint);
                out.confidential = reader.read_bool().unwrap();
            }
            5 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.redirect_uris
                    .push(reader.read_str().unwrap().to_owned());
            }
            6 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.post_logout_redirect_uris
                    .push(reader.read_str().unwrap().to_owned());
            }
            7 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.scopes.push(reader.read_str().unwrap().to_owned());
            }
            8 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.audience.push(reader.read_str().unwrap().to_owned());
            }
            9 => match wire {
                WireType::Varint => out.grant_types.push(reader.read_i32().unwrap()),
                WireType::LengthDelimited => {
                    for raw in reader.read_packed_varints().unwrap() {
                        out.grant_types.push(i32::try_from(raw as i64).unwrap());
                    }
                }
                other => panic!("unexpected wire type for grant_types: {other:?}"),
            },
            10 => {
                assert_eq!(wire, WireType::Varint);
                out.access_token_lifetime_seconds = Some(reader.read_u64().unwrap());
            }
            11 => {
                assert_eq!(wire, WireType::Varint);
                out.issue_refresh_tokens = reader.read_bool().unwrap();
            }
            12 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.introspect_audiences
                    .push(reader.read_str().unwrap().to_owned());
            }
            13 => {
                assert_eq!(wire, WireType::Varint);
                out.require_pushed_authorization_requests = reader.read_bool().unwrap();
            }
            14 => {
                assert_eq!(wire, WireType::Varint);
                out.dpop_bound_access_tokens = reader.read_bool().unwrap();
            }
            15 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.jwks_json = Some(reader.read_str().unwrap().to_owned());
            }
            16..=22 | 27 => {
                assert_eq!(wire, WireType::LengthDelimited);
                let _ = reader.read_str().unwrap();
            }
            23 | 30 => {
                assert_eq!(wire, WireType::LengthDelimited);
                let _ = reader.read_bytes().unwrap();
            }
            24 => {
                assert_eq!(wire, WireType::Varint);
                let _ = reader.read_bool().unwrap();
            }
            25 => {
                assert_eq!(wire, WireType::Varint);
                let _ = reader.read_i32().unwrap();
            }
            26 => {
                assert_eq!(wire, WireType::Varint);
                let _ = reader.read_i64().unwrap();
            }
            28 => {
                assert_eq!(wire, WireType::Varint);
                let _ = reader.read_u64().unwrap();
            }
            29 => {
                assert_eq!(wire, WireType::Varint);
                let _ = reader.read_u32().unwrap();
            }
            other => panic!("unexpected Client field {other}"),
        }
    }
    out
}

fn decode_wrapped_client(body: &[u8]) -> DecodedClient {
    let payload = decode_unary_frame(body).expect("valid unary frame");
    let mut reader = ProtoReader::new(payload).expect("valid proto");
    let mut client = None;
    while let Some((field, wire)) = reader.next_tag().expect("valid tag") {
        assert_eq!(field, 1);
        assert_eq!(wire, WireType::LengthDelimited);
        client = Some(decode_client_msg(reader.read_nested().unwrap()));
    }
    client.expect("client message present")
}

#[derive(Debug, Default, PartialEq, Eq)]
struct DecodedPrincipal {
    subject: String,
    name: String,
    display_name: Option<String>,
    email: Option<String>,
    email_verified: bool,
}

fn decode_principal_msg(mut reader: ProtoReader<'_>) -> DecodedPrincipal {
    let mut out = DecodedPrincipal::default();
    while let Some((field, wire)) = reader.next_tag().expect("valid Principal tag") {
        match field {
            1 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.subject = reader.read_str().unwrap().to_owned();
            }
            2 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.name = reader.read_str().unwrap().to_owned();
            }
            3 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.display_name = Some(reader.read_str().unwrap().to_owned());
            }
            4 => {
                assert_eq!(wire, WireType::LengthDelimited);
                out.email = Some(reader.read_str().unwrap().to_owned());
            }
            5 => {
                assert_eq!(wire, WireType::Varint);
                out.email_verified = reader.read_bool().unwrap();
            }
            other => panic!("unexpected Principal field {other}"),
        }
    }
    out
}

fn decode_wrapped_principal(body: &[u8]) -> DecodedPrincipal {
    let payload = decode_unary_frame(body).expect("valid unary frame");
    let mut reader = ProtoReader::new(payload).expect("valid proto");
    let mut principal = None;
    while let Some((field, wire)) = reader.next_tag().expect("valid tag") {
        assert_eq!(field, 1);
        assert_eq!(wire, WireType::LengthDelimited);
        principal = Some(decode_principal_msg(reader.read_nested().unwrap()));
    }
    principal.expect("principal message present")
}

fn assert_grpc_ok(resp: &WireGrpcResponse) {
    assert_eq!(resp.status, StatusCode::OK);
    assert_grpc_security_headers(&resp.headers);
    assert!(
        !resp.headers.contains_key(CONTENT_LENGTH),
        "trailed gRPC OK response must omit content-length"
    );
    let trailers = resp.trailers.as_ref().unwrap_or_else(|| {
        panic!(
            "trailed gRPC OK response carries trailers (got headers: {:?})",
            resp.headers
        )
    });
    assert_eq!(
        trailers.get("grpc-status").and_then(|v| v.to_str().ok()),
        Some("0")
    );
}

fn ed25519_jwks_json(kid: &str, seed_byte: u8) -> String {
    use base64::Engine as _;
    let key = Ed25519SigningKey::from_seed([seed_byte; 32]);
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.public_key().as_bytes());
    format!(
        r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","alg":"Ed25519","use":"sig","kid":"{kid}","x":"{x}"}}]}}"#
    )
}

async fn start_admin_server_with_parts(
    cfg: Config,
    clock: Clock,
) -> (
    oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
    SocketAddr,
    Adapters,
) {
    let admin_cfg = cfg.admin().expect("admin table configured");
    let token_hash = admin_auth::load(admin_cfg).expect("fixture admin token loads");
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("keys load"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, clock).expect("adapters initialize");
    let public_routes = Arc::new(
        Routes::new(&cfg, directory, signer, adapters.clone())
            .await
            .expect("public routes initialize"),
    );
    let tls = Tls::load(cfg.tls()).expect("fixture TLS loads");
    let admin_routes = AdminRoutes::new(
        token_hash,
        adapters.clone(),
        public_routes,
        file_keys,
        tls.clone(),
        &cfg,
    );
    let server = AdminServer::bind(admin_cfg.listen(), tls, admin_routes)
        .await
        .expect("admin server binds");
    let addr = server.local_addr();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        server
            .run(async move {
                let _ = stop_rx.await;
            })
            .await;
    });
    (stop_tx, task, addr, adapters)
}

#[tokio::test]
async fn grpc_client_lifecycle_and_rest_parity_over_tls13_h2() {
    let (stop, task, addr) = start_admin_server(true, "", None).await;
    let mut sender = support::connect(addr).await;
    let auth = format!("Bearer {DEV_ADMIN_TOKEN}");
    let grpc_headers = [
        (AUTHORIZATION.as_str(), auth.as_str()),
        (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
        (TE.as_str(), "trailers"),
    ];
    let rest_headers = [(AUTHORIZATION.as_str(), auth.as_str())];

    // 1. CreateClient (public native client with packed grant_types, PAR, DPoP, lifetime override).
    let mut pub_req = ProtoWriter::new();
    pub_req.write_string(1, "grpc-public");
    pub_req.write_i32(2, 1); // CLIENT_TYPE_NATIVE
    pub_req.write_repeated_string(3, "http://127.0.0.1:5173/cb");
    pub_req.write_repeated_string(4, "http://127.0.0.1:5173/logout");
    pub_req.write_repeated_string(5, "openid");
    pub_req.write_repeated_string(5, "profile");
    pub_req.write_repeated_string(6, "https://api.example.test");
    pub_req.write_bytes(7, &[1, 2]); // packed [AUTHORIZATION_CODE, REFRESH_TOKEN]
    pub_req.write_optional_u64(8, Some(600));
    pub_req.write_optional_bool(9, Some(true));
    pub_req.write_bool(13, true); // require_pushed_authorization_requests
    pub_req.write_bool(14, true); // dpop_bound_access_tokens

    let create_pub = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/CreateClient",
        &grpc_headers,
        Some(encode_unary_frame(pub_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&create_pub);
    let pub_client = decode_wrapped_client(&create_pub.body);
    assert_eq!(pub_client.identifier, "grpc-public");
    assert_eq!(pub_client.client_type, 1);
    assert_eq!(pub_client.auth_method, 1);
    assert!(!pub_client.confidential);
    assert_eq!(pub_client.redirect_uris, vec!["http://127.0.0.1:5173/cb"]);
    assert_eq!(
        pub_client.post_logout_redirect_uris,
        vec!["http://127.0.0.1:5173/logout"]
    );
    assert_eq!(pub_client.scopes, vec!["openid", "profile"]);
    assert_eq!(pub_client.audience, vec!["https://api.example.test"]);
    assert_eq!(pub_client.grant_types, vec![1, 2]);
    assert_eq!(pub_client.access_token_lifetime_seconds, Some(600));
    assert!(pub_client.issue_refresh_tokens);
    assert!(pub_client.require_pushed_authorization_requests);
    assert!(pub_client.dpop_bound_access_tokens);
    assert!(pub_client.jwks_json.is_none());

    // Duplicate CreateClient -> ALREADY_EXISTS (6).
    let dup_pub = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/CreateClient",
        &grpc_headers,
        Some(encode_unary_frame(pub_req.as_slice())),
    )
    .await;
    assert_trailers_only_error(&dup_pub, "6");

    // 2. CreateClient (confidential client_secret_basic with unpacked grant_types and introspect_audiences).
    let secret_verifier =
        ClientSecretHash::from_secret_bytes(b"grpc-super-secret-value").encode_verifier();
    let mut secret_req = ProtoWriter::new();
    secret_req.write_string(1, "grpc-secret");
    secret_req.write_i32(2, 2); // CLIENT_TYPE_WEB
    secret_req.write_repeated_string(5, "example:read");
    secret_req.write_repeated_string(6, "https://api.example.test");
    secret_req.write_varint_field(7, 3); // unpacked CLIENT_CREDENTIALS
    secret_req.write_string(10, secret_verifier.as_str());
    secret_req.write_repeated_string(12, "https://api.example.test");

    let create_secret = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/CreateClient",
        &grpc_headers,
        Some(encode_unary_frame(secret_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&create_secret);
    assert!(
        !create_secret
            .body
            .windows(secret_verifier.len())
            .any(|w| w == secret_verifier.as_bytes()),
        "CreateClient response must never leak secret_verifier"
    );
    let secret_client = decode_wrapped_client(&create_secret.body);
    assert_eq!(secret_client.identifier, "grpc-secret");
    assert_eq!(secret_client.client_type, 2);
    assert_eq!(secret_client.auth_method, 2);
    assert!(secret_client.confidential);
    assert_eq!(secret_client.grant_types, vec![3]);
    assert_eq!(
        secret_client.introspect_audiences,
        vec!["https://api.example.test"]
    );

    // 3. CreateClient (confidential private_key_jwt with jwks_json).
    let jwks_v1 = ed25519_jwks_json("svc-key-1", 11);
    let mut jwt_req = ProtoWriter::new();
    jwt_req.write_string(1, "grpc-jwt");
    jwt_req.write_i32(2, 2); // CLIENT_TYPE_WEB
    jwt_req.write_repeated_string(5, "example:read");
    jwt_req.write_repeated_string(6, "https://api.example.test");
    jwt_req.write_bytes(7, &[3]); // packed CLIENT_CREDENTIALS
    jwt_req.write_string(11, &jwks_v1);

    let create_jwt = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/CreateClient",
        &grpc_headers,
        Some(encode_unary_frame(jwt_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&create_jwt);
    let jwt_client = decode_wrapped_client(&create_jwt.body);
    assert_eq!(jwt_client.identifier, "grpc-jwt");
    assert_eq!(jwt_client.auth_method, 3);
    assert!(jwt_client.confidential);
    let returned_jwks = jwt_client.jwks_json.as_deref().expect("jwks_json present");
    assert!(returned_jwks.contains("svc-key-1"));

    // Conflicting oneof auth (both 10 and 11) -> INVALID_ARGUMENT (3).
    let mut bad_auth = ProtoWriter::new();
    bad_auth.write_string(1, "grpc-bad-auth");
    bad_auth.write_i32(2, 2);
    bad_auth.write_string(10, secret_verifier.as_str());
    bad_auth.write_string(11, &jwks_v1);
    let bad_auth_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/CreateClient",
        &grpc_headers,
        Some(encode_unary_frame(bad_auth.as_slice())),
    )
    .await;
    assert_trailers_only_error(&bad_auth_resp, "3");

    // 4. GetClient vs REST GET /admin/v1/clients/grpc-public parity.
    let mut get_req = ProtoWriter::new();
    get_req.write_string(1, "grpc-public");
    let get_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/GetClient",
        &grpc_headers,
        Some(encode_unary_frame(get_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&get_resp);
    let fetched = decode_wrapped_client(&get_resp.body);
    assert_eq!(fetched, pub_client);

    let rest_get = send_h2_request(
        &mut sender,
        addr,
        Method::GET,
        "/admin/v1/clients/grpc-public",
        &rest_headers,
        None,
    )
    .await;
    assert_eq!(rest_get.status, StatusCode::OK);
    let rest_json: serde_json::Value =
        serde_json::from_slice(&rest_get.body).expect("valid REST client JSON");
    assert_eq!(rest_json["identifier"], fetched.identifier);
    assert_eq!(rest_json["client_type"], "native");
    assert_eq!(rest_json["auth_method"], "none");
    assert_eq!(rest_json["confidential"], fetched.confidential);
    assert_eq!(
        rest_json["access_token_lifetime_seconds"],
        fetched.access_token_lifetime_seconds.unwrap()
    );
    assert_eq!(
        rest_json["require_pushed_authorization_requests"],
        fetched.require_pushed_authorization_requests
    );
    assert_eq!(
        rest_json["dpop_bound_access_tokens"],
        fetched.dpop_bound_access_tokens
    );

    // Missing client -> NOT_FOUND (5).
    let mut missing_req = ProtoWriter::new();
    missing_req.write_string(1, "no-such-client");
    let missing_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/GetClient",
        &grpc_headers,
        Some(encode_unary_frame(missing_req.as_slice())),
    )
    .await;
    assert_trailers_only_error(&missing_resp, "5");

    // 5. ListClients pagination + REST parity.
    let mut page1_req = ProtoWriter::new();
    page1_req.write_optional_u32(2, Some(2));
    let page1 = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListClients",
        &grpc_headers,
        Some(encode_unary_frame(page1_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&page1);
    let mut all_ids = Vec::new();
    let mut next_cursor: Option<String> = None;
    {
        let payload = decode_unary_frame(&page1.body).unwrap();
        let mut r = ProtoReader::new(payload).unwrap();
        while let Some((field, wire)) = r.next_tag().unwrap() {
            match field {
                1 => {
                    assert_eq!(wire, WireType::LengthDelimited);
                    all_ids.push(decode_client_msg(r.read_nested().unwrap()).identifier);
                }
                2 => {
                    assert_eq!(wire, WireType::LengthDelimited);
                    next_cursor = Some(r.read_str().unwrap().to_owned());
                }
                other => panic!("unexpected ListClientsResponse field {other}"),
            }
        }
    }
    assert_eq!(all_ids.len(), 2);
    let cursor = next_cursor.expect("page 1 emits next_cursor");

    let mut page2_req = ProtoWriter::new();
    page2_req.write_optional_string(1, Some(&cursor));
    page2_req.write_optional_u32(2, Some(50));
    let page2 = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListClients",
        &grpc_headers,
        Some(encode_unary_frame(page2_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&page2);
    {
        let payload = decode_unary_frame(&page2.body).unwrap();
        let mut r = ProtoReader::new(payload).unwrap();
        while let Some((field, wire)) = r.next_tag().unwrap() {
            match field {
                1 => {
                    assert_eq!(wire, WireType::LengthDelimited);
                    all_ids.push(decode_client_msg(r.read_nested().unwrap()).identifier);
                }
                2 => panic!("final page must omit next_cursor"),
                other => panic!("unexpected field {other}"),
            }
        }
    }
    let rest_list = send_h2_request(
        &mut sender,
        addr,
        Method::GET,
        "/admin/v1/clients?limit=50",
        &rest_headers,
        None,
    )
    .await;
    assert_eq!(rest_list.status, StatusCode::OK);
    let rest_list_json: serde_json::Value = serde_json::from_slice(&rest_list.body).unwrap();
    let rest_ids: Vec<String> = rest_list_json["clients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["identifier"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(all_ids, rest_ids);

    // Invalid limit 0 -> INVALID_ARGUMENT (3).
    let mut bad_limit = ProtoWriter::new();
    bad_limit.write_optional_u32(2, Some(0));
    let bad_limit_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListClients",
        &grpc_headers,
        Some(encode_unary_frame(bad_limit.as_slice())),
    )
    .await;
    assert_trailers_only_error(&bad_limit_resp, "3");

    // 6. UpdateClientJwks (valid rotation, non-JWT client -> FAILED_PRECONDITION (9),
    //    oversized > MAX_CLIENT_JWKS_BYTES -> RESOURCE_EXHAUSTED (8)).
    let jwks_v2 = ed25519_jwks_json("svc-key-2", 22);
    let mut upd_req = ProtoWriter::new();
    upd_req.write_string(1, "grpc-jwt");
    upd_req.write_string(2, &jwks_v2);
    let upd_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/UpdateClientJwks",
        &grpc_headers,
        Some(encode_unary_frame(upd_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&upd_resp);
    let updated = decode_wrapped_client(&upd_resp.body);
    assert!(updated.jwks_json.as_deref().unwrap().contains("svc-key-2"));

    let mut wrong_kind_upd = ProtoWriter::new();
    wrong_kind_upd.write_string(1, "grpc-public");
    wrong_kind_upd.write_string(2, &jwks_v2);
    let wrong_kind_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/UpdateClientJwks",
        &grpc_headers,
        Some(encode_unary_frame(wrong_kind_upd.as_slice())),
    )
    .await;
    assert_trailers_only_error(&wrong_kind_resp, "9");

    let oversized_jwks = " ".repeat(MAX_CLIENT_JWKS_BYTES + 16);
    let mut huge_upd = ProtoWriter::new();
    huge_upd.write_string(1, "grpc-jwt");
    huge_upd.write_string(2, &oversized_jwks);
    let huge_upd_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/UpdateClientJwks",
        &grpc_headers,
        Some(encode_unary_frame(huge_upd.as_slice())),
    )
    .await;
    assert_trailers_only_error(&huge_upd_resp, "8");

    // 7. DeleteClient -> empty response, second delete -> NOT_FOUND (5).
    for id in ["grpc-public", "grpc-secret", "grpc-jwt"] {
        let mut del_req = ProtoWriter::new();
        del_req.write_string(1, id);
        let del_resp = send_h2_request(
            &mut sender,
            addr,
            Method::POST,
            "/persica.admin.v1.AdminService/DeleteClient",
            &grpc_headers,
            Some(encode_unary_frame(del_req.as_slice())),
        )
        .await;
        assert_grpc_ok(&del_resp);
        assert!(decode_unary_frame(&del_resp.body).unwrap().is_empty());

        let del_again = send_h2_request(
            &mut sender,
            addr,
            Method::POST,
            "/persica.admin.v1.AdminService/DeleteClient",
            &grpc_headers,
            Some(encode_unary_frame(del_req.as_slice())),
        )
        .await;
        assert_trailers_only_error(&del_again, "5");
    }

    stop_server(stop, task).await;
}

#[tokio::test]
async fn grpc_principal_factors_and_lockout_lifecycle_over_tls13_h2() {
    let cfg = admin_config(true, "");
    let (stop, task, addr, adapters) = start_admin_server_with_parts(cfg, fixed_clock).await;
    let mut sender = support::connect(addr).await;
    let auth = format!("Bearer {DEV_ADMIN_TOKEN}");
    let grpc_headers = [
        (AUTHORIZATION.as_str(), auth.as_str()),
        (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
        (TE.as_str(), "trailers"),
    ];
    let rest_headers = [(AUTHORIZATION.as_str(), auth.as_str())];

    let demo_phc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/credentials/demo.phc"
    ))
    .expect("demo.phc readable");
    let demo_phc = demo_phc.trim();

    // 1. CreatePrincipal -> never returns Argon2id verifier; matches REST GET parity.
    let mut create_req = ProtoWriter::new();
    create_req.write_string(1, "sub-grpc-alice");
    create_req.write_string(2, "grpc-alice");
    create_req.write_string(3, demo_phc);
    create_req.write_optional_string(4, Some("Alice Example"));
    create_req.write_optional_string(5, Some("alice@example.test"));
    create_req.write_optional_bool(6, Some(true));

    let created = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/CreatePrincipal",
        &grpc_headers,
        Some(encode_unary_frame(create_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&created);
    assert!(
        !created
            .body
            .windows(b"$argon2id$".len())
            .any(|w| w == b"$argon2id$"),
        "CreatePrincipal response must never expose Argon2id verifier"
    );
    let alice = decode_wrapped_principal(&created.body);
    assert_eq!(alice.subject, "sub-grpc-alice");
    assert_eq!(alice.name, "grpc-alice");
    assert_eq!(alice.display_name.as_deref(), Some("Alice Example"));
    assert_eq!(alice.email.as_deref(), Some("alice@example.test"));
    assert!(alice.email_verified);

    // Duplicate -> ALREADY_EXISTS (6).
    let dup = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/CreatePrincipal",
        &grpc_headers,
        Some(encode_unary_frame(create_req.as_slice())),
    )
    .await;
    assert_trailers_only_error(&dup, "6");

    // 2. GetPrincipal + REST parity.
    let mut get_req = ProtoWriter::new();
    get_req.write_string(1, "sub-grpc-alice");
    let got = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/GetPrincipal",
        &grpc_headers,
        Some(encode_unary_frame(get_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&got);
    assert_eq!(decode_wrapped_principal(&got.body), alice);

    let rest_get = send_h2_request(
        &mut sender,
        addr,
        Method::GET,
        "/admin/v1/principals/sub-grpc-alice",
        &rest_headers,
        None,
    )
    .await;
    assert_eq!(rest_get.status, StatusCode::OK);
    let rest_json: serde_json::Value = serde_json::from_slice(&rest_get.body).unwrap();
    assert_eq!(rest_json["subject"], alice.subject);
    assert_eq!(rest_json["name"], alice.name);
    assert_eq!(rest_json["display_name"], "Alice Example");
    assert_eq!(rest_json["email"], "alice@example.test");
    assert_eq!(rest_json["email_verified"], true);

    // 3. ListPrincipals pagination (limit=1 + after cursor) matches REST list.
    let mut list1_req = ProtoWriter::new();
    list1_req.write_optional_u32(2, Some(1));
    let list1 = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListPrincipals",
        &grpc_headers,
        Some(encode_unary_frame(list1_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&list1);
    let mut subjects = Vec::new();
    let mut next_cursor: Option<String> = None;
    {
        let payload = decode_unary_frame(&list1.body).unwrap();
        let mut r = ProtoReader::new(payload).unwrap();
        while let Some((field, wire)) = r.next_tag().unwrap() {
            match field {
                1 => {
                    assert_eq!(wire, WireType::LengthDelimited);
                    subjects.push(decode_principal_msg(r.read_nested().unwrap()).subject);
                }
                2 => {
                    assert_eq!(wire, WireType::LengthDelimited);
                    next_cursor = Some(r.read_str().unwrap().to_owned());
                }
                other => panic!("unexpected ListPrincipalsResponse field {other}"),
            }
        }
    }
    assert_eq!(subjects.len(), 1);
    let cursor = next_cursor.expect("page 1 emits next_cursor");

    let mut list2_req = ProtoWriter::new();
    list2_req.write_optional_string(1, Some(&cursor));
    list2_req.write_optional_u32(2, Some(50));
    let list2 = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListPrincipals",
        &grpc_headers,
        Some(encode_unary_frame(list2_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&list2);
    {
        let payload = decode_unary_frame(&list2.body).unwrap();
        let mut r = ProtoReader::new(payload).unwrap();
        while let Some((field, wire)) = r.next_tag().unwrap() {
            assert_eq!(field, 1);
            assert_eq!(wire, WireType::LengthDelimited);
            subjects.push(decode_principal_msg(r.read_nested().unwrap()).subject);
        }
    }
    assert_eq!(subjects, vec!["demo", "sub-grpc-alice"]);

    // 4. Enroll TOTP and a WebAuthn passkey via adapters, then verify ListPrincipalFactors
    //    matches REST /admin/v1/principals/sub-grpc-alice/factors, then delete both via gRPC.
    let alice_id = PrincipalId::parse("sub-grpc-alice").unwrap();
    let totp_secret = TotpSecret::from_bytes(vec![0x42_u8; 20]).unwrap();
    let totp_factor = TotpFactor::new(TotpHash::Sha256, totp_secret, None, fixed_clock());
    let recovery = vec![
        RecoveryCodeHash::from_bytes([1_u8; 32]),
        RecoveryCodeHash::from_bytes([2_u8; 32]),
        RecoveryCodeHash::from_bytes([3_u8; 32]),
    ];
    let totp_outcome = adapters
        .totp_store()
        .set_totp(alice_id.clone(), totp_factor, recovery)
        .await
        .expect("TOTP enrolls");
    assert_eq!(totp_outcome, TotpStoreOutcome::Stored);

    let cred_id = PasskeyCredentialId::from_bytes(vec![0xaa, 0xbb, 0xcc, 0xdd, 0xee]).unwrap();
    let cred_b64 = cred_id.encode_base64url();
    let pk_bytes = Ed25519SigningKey::from_seed([7_u8; 32])
        .public_key()
        .as_bytes();
    let passkey = PasskeyCredential::new(
        cred_id,
        alice_id.clone(),
        PasskeyPublicKey::ed25519(pk_bytes).unwrap(),
        4,
        fixed_clock(),
        Some(Timestamp::from_millis(1_700_000_005_000)),
        "Security Key",
    )
    .expect("valid passkey");
    assert_eq!(
        adapters
            .passkey_store()
            .register_passkey(passkey)
            .await
            .unwrap(),
        Creation::Created
    );

    let factors_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ListPrincipalFactors",
        &grpc_headers,
        Some(encode_unary_frame(get_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&factors_resp);
    let factors_payload = decode_unary_frame(&factors_resp.body).unwrap();
    let mut outer = ProtoReader::new(factors_payload).unwrap();
    assert_eq!(outer.next_tag(), Ok(Some((1, WireType::LengthDelimited))));
    let mut factors_msg = outer.read_nested().unwrap();
    assert_eq!(outer.next_tag(), Ok(None));

    let mut totp_alg = None;
    let mut totp_remaining = None;
    let mut passkey_seen = false;
    while let Some((field, wire)) = factors_msg.next_tag().unwrap() {
        assert_eq!(wire, WireType::LengthDelimited);
        match field {
            1 => {
                let mut totp = factors_msg.read_nested().unwrap();
                while let Some((tf, tw)) = totp.next_tag().unwrap() {
                    match tf {
                        1 => {
                            assert_eq!(tw, WireType::LengthDelimited);
                            totp_alg = Some(totp.read_str().unwrap().to_owned());
                        }
                        2 => {
                            assert_eq!(tw, WireType::Varint);
                            totp_remaining = Some(totp.read_u32().unwrap());
                        }
                        other => panic!("unexpected TotpFactorSummary field {other}"),
                    }
                }
            }
            2 => {
                passkey_seen = true;
                let mut pk = factors_msg.read_nested().unwrap();
                let mut cid = None;
                let mut alg = None;
                let mut sign_count = None;
                let mut created_ms = None;
                let mut last_used_ms = None;
                let mut label = None;
                while let Some((pf, pw)) = pk.next_tag().unwrap() {
                    match pf {
                        1 => {
                            assert_eq!(pw, WireType::LengthDelimited);
                            cid = Some(pk.read_str().unwrap().to_owned());
                        }
                        2 => {
                            assert_eq!(pw, WireType::LengthDelimited);
                            alg = Some(pk.read_str().unwrap().to_owned());
                        }
                        3 => {
                            assert_eq!(pw, WireType::Varint);
                            sign_count = Some(pk.read_u32().unwrap());
                        }
                        4 => {
                            assert_eq!(pw, WireType::Varint);
                            created_ms = Some(pk.read_i64().unwrap());
                        }
                        5 => {
                            assert_eq!(pw, WireType::Varint);
                            last_used_ms = Some(pk.read_i64().unwrap());
                        }
                        6 => {
                            assert_eq!(pw, WireType::LengthDelimited);
                            label = Some(pk.read_str().unwrap().to_owned());
                        }
                        other => panic!("unexpected PasskeySummary field {other}"),
                    }
                }
                assert_eq!(cid.as_deref(), Some(cred_b64.as_str()));
                assert_eq!(alg.as_deref(), Some("Ed25519"));
                assert_eq!(sign_count, Some(4));
                assert_eq!(created_ms, Some(1_700_000_000_000));
                assert_eq!(last_used_ms, Some(1_700_000_005_000));
                assert_eq!(label.as_deref(), Some("Security Key"));
            }
            other => panic!("unexpected PrincipalFactors field {other}"),
        }
    }
    assert_eq!(totp_alg.as_deref(), Some("SHA256"));
    assert_eq!(totp_remaining, Some(3));
    assert!(passkey_seen);

    // 5. DeletePrincipalPasskey -> OK, second call -> NOT_FOUND (5).
    let mut del_pk_req = ProtoWriter::new();
    del_pk_req.write_string(1, "sub-grpc-alice");
    del_pk_req.write_string(2, &cred_b64);
    let del_pk = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/DeletePrincipalPasskey",
        &grpc_headers,
        Some(encode_unary_frame(del_pk_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&del_pk);
    assert!(decode_unary_frame(&del_pk.body).unwrap().is_empty());

    let del_pk_again = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/DeletePrincipalPasskey",
        &grpc_headers,
        Some(encode_unary_frame(del_pk_req.as_slice())),
    )
    .await;
    assert_trailers_only_error(&del_pk_again, "5");

    // 6. DeletePrincipalTotp -> OK, second call -> NOT_FOUND (5).
    let del_totp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/DeletePrincipalTotp",
        &grpc_headers,
        Some(encode_unary_frame(get_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&del_totp);
    assert!(decode_unary_frame(&del_totp.body).unwrap().is_empty());

    let del_totp_again = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/DeletePrincipalTotp",
        &grpc_headers,
        Some(encode_unary_frame(get_req.as_slice())),
    )
    .await;
    assert_trailers_only_error(&del_totp_again, "5");

    // 7. ClearLockout -> OK.
    let mut clear_req = ProtoWriter::new();
    clear_req.write_string(1, "grpc-alice");
    let cleared = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ClearLockout",
        &grpc_headers,
        Some(encode_unary_frame(clear_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&cleared);
    assert!(decode_unary_frame(&cleared.body).unwrap().is_empty());

    // 8. DeletePrincipal -> OK, subsequent GetPrincipal -> NOT_FOUND (5).
    let del_principal = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/DeletePrincipal",
        &grpc_headers,
        Some(encode_unary_frame(get_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&del_principal);
    assert!(decode_unary_frame(&del_principal.body).unwrap().is_empty());

    let after_del = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/GetPrincipal",
        &grpc_headers,
        Some(encode_unary_frame(get_req.as_slice())),
    )
    .await;
    assert_trailers_only_error(&after_del, "5");

    stop_server(stop, task).await;
}

static ROTATION_CLOCK_MS: AtomicI64 = AtomicI64::new(1_700_000_000_000);

fn rotation_clock() -> Timestamp {
    Timestamp::from_millis(ROTATION_CLOCK_MS.load(Ordering::SeqCst))
}

#[tokio::test]
async fn grpc_keys_audit_and_tls_lifecycle_over_tls13_h2() {
    let start_ms = persica_server::composition::system_clock().as_millis();
    ROTATION_CLOCK_MS.store(start_ms, Ordering::SeqCst);

    let temp = support::TempDir::new("admin-grpc-keys");
    let keys_dir = temp.directory("keys");
    run_keygen(&KeygenOptions {
        kind: KeygenKind::Signing,
        algorithm: KeyAlgorithm::Es256,
        kid: Some(KeyId::parse("es256-grpc-1").unwrap()),
        out: keys_dir.join("es256-grpc-1.pem"),
    })
    .expect("first signing key mints");
    run_keygen(&KeygenOptions {
        kind: KeygenKind::Signing,
        algorithm: KeyAlgorithm::Ed25519,
        kid: Some(KeyId::parse("ed25519-grpc-2").unwrap()),
        out: keys_dir.join("ed25519-grpc-2.pem"),
    })
    .expect("second signing key mints");

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let toml = format!(
        r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8080"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 3600
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{keys_dir}"
active = "es256-grpc-1"

[tls]
certificate = "{root}/fixtures/tls/dev-certificate.pem"
key = "{root}/fixtures/tls/dev-key.pem"
accept_fixture_key = true

[admin]
listen = "127.0.0.1:0"
token_verifier = "{root}/fixtures/credentials/admin-token.sha256"
accept_fixture_token = true
grpc_enabled = true
"#,
        keys_dir = keys_dir.display()
    );
    let cfg = Config::parse(Path::new("admin-grpc-keys.toml"), &toml).expect("valid config");
    let (stop, task, addr, _adapters) = start_admin_server_with_parts(cfg, rotation_clock).await;
    let mut sender = support::connect(addr).await;
    let auth = format!("Bearer {DEV_ADMIN_TOKEN}");
    let grpc_headers = [
        (AUTHORIZATION.as_str(), auth.as_str()),
        (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
        (TE.as_str(), "trailers"),
    ];
    let rest_headers = [(AUTHORIZATION.as_str(), auth.as_str())];

    // 1. StageKey("ed25519-grpc-2") -> 2 keys, active still es256-grpc-1.
    let mut stage_req = ProtoWriter::new();
    stage_req.write_string(1, "ed25519-grpc-2");
    let staged = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/StageKey",
        &grpc_headers,
        Some(encode_unary_frame(stage_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&staged);
    let staged_payload = decode_unary_frame(&staged.body).unwrap();
    let mut r = ProtoReader::new(staged_payload).unwrap();
    let mut active_kid = None;
    let mut count = 0_usize;
    while let Some((f, w)) = r.next_tag().unwrap() {
        assert_eq!(w, WireType::LengthDelimited);
        match f {
            1 => active_kid = Some(r.read_str().unwrap().to_owned()),
            2 => {
                let _ = r.read_nested().unwrap();
                count += 1;
            }
            other => panic!("unexpected StageKeyResponse field {other}"),
        }
    }
    assert_eq!(active_kid.as_deref(), Some("es256-grpc-1"));
    assert_eq!(count, 2);

    // Duplicate StageKey -> ALREADY_EXISTS (6).
    let dup_stage = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/StageKey",
        &grpc_headers,
        Some(encode_unary_frame(stage_req.as_slice())),
    )
    .await;
    assert_trailers_only_error(&dup_stage, "6");

    // 2. PromoteKey("ed25519-grpc-2") -> active_kid becomes ed25519-grpc-2,
    //    es256-grpc-1 transitions to VERIFY_ONLY (3) with retire_at_ms.
    let promoted = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/PromoteKey",
        &grpc_headers,
        Some(encode_unary_frame(stage_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&promoted);
    let mut retire_at_ms: Option<i64> = None;
    let mut promoted_active = None;
    {
        let payload = decode_unary_frame(&promoted.body).unwrap();
        let mut r = ProtoReader::new(payload).unwrap();
        while let Some((f, w)) = r.next_tag().unwrap() {
            assert_eq!(w, WireType::LengthDelimited);
            match f {
                1 => promoted_active = Some(r.read_str().unwrap().to_owned()),
                2 => {
                    let mut entry = r.read_nested().unwrap();
                    let mut kid = String::new();
                    let mut status = 0_i32;
                    let mut retire_at = None;
                    while let Some((ef, _)) = entry.next_tag().unwrap() {
                        match ef {
                            1 => kid = entry.read_str().unwrap().to_owned(),
                            2 => {
                                let _ = entry.read_str().unwrap();
                            }
                            3 => status = entry.read_i32().unwrap(),
                            4..=6 | 8 => {
                                let _ = entry.read_i64().unwrap();
                            }
                            7 => retire_at = Some(entry.read_i64().unwrap()),
                            other => panic!("unexpected KeyEntry field {other}"),
                        }
                    }
                    if kid == "es256-grpc-1" {
                        assert_eq!(status, 3); // KEY_STATUS_VERIFY_ONLY
                        retire_at_ms = retire_at;
                    }
                }
                other => panic!("unexpected PromoteKeyResponse field {other}"),
            }
        }
    }
    assert_eq!(promoted_active.as_deref(), Some("ed25519-grpc-2"));
    let retire_at = retire_at_ms.expect("verify-only key carries retire_at_ms");

    // 3. Premature RetireKey("es256-grpc-1") -> FAILED_PRECONDITION (9).
    let mut retire_old_req = ProtoWriter::new();
    retire_old_req.write_string(1, "es256-grpc-1");
    let premature = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/RetireKey",
        &grpc_headers,
        Some(encode_unary_frame(retire_old_req.as_slice())),
    )
    .await;
    assert_trailers_only_error(&premature, "9");

    // Advance clock past retention window -> RetireKey("es256-grpc-1") succeeds!
    ROTATION_CLOCK_MS.store(retire_at + 1_000, Ordering::SeqCst);
    let retired = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/RetireKey",
        &grpc_headers,
        Some(encode_unary_frame(retire_old_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&retired);
    let mut saw_retired = false;
    {
        let payload = decode_unary_frame(&retired.body).unwrap();
        let mut r = ProtoReader::new(payload).unwrap();
        while let Some((f, _)) = r.next_tag().unwrap() {
            match f {
                1 => assert_eq!(r.read_str().unwrap(), "ed25519-grpc-2"),
                2 => {
                    let mut entry = r.read_nested().unwrap();
                    let mut kid = String::new();
                    let mut status = 0_i32;
                    let mut retired_at = None;
                    while let Some((ef, _)) = entry.next_tag().unwrap() {
                        match ef {
                            1 => kid = entry.read_str().unwrap().to_owned(),
                            2 => {
                                let _ = entry.read_str().unwrap();
                            }
                            3 => status = entry.read_i32().unwrap(),
                            4..=7 => {
                                let _ = entry.read_i64().unwrap();
                            }
                            8 => retired_at = Some(entry.read_i64().unwrap()),
                            other => panic!("unexpected KeyEntry field {other}"),
                        }
                    }
                    if kid == "es256-grpc-1" {
                        assert_eq!(status, 4); // KEY_STATUS_RETIRED
                        assert!(retired_at.is_some());
                        saw_retired = true;
                    }
                }
                other => panic!("unexpected RetireKeyResponse field {other}"),
            }
        }
    }
    assert!(saw_retired);

    // 4. GetTlsCertificate + ReloadTlsCertificate + REST GET /admin/v1/tls parity.
    let get_tls = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/GetTlsCertificate",
        &grpc_headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_grpc_ok(&get_tls);
    let parse_tls = |body: &[u8]| -> (String, i64, i64, u32) {
        let payload = decode_unary_frame(body).unwrap();
        let mut outer = ProtoReader::new(payload).unwrap();
        assert_eq!(outer.next_tag(), Ok(Some((1, WireType::LengthDelimited))));
        let mut cert = outer.read_nested().unwrap();
        assert_eq!(outer.next_tag(), Ok(None));
        let mut fp = String::new();
        let mut nb = 0_i64;
        let mut na = 0_i64;
        let mut len = 0_u32;
        while let Some((f, w)) = cert.next_tag().unwrap() {
            match f {
                1 => {
                    assert_eq!(w, WireType::LengthDelimited);
                    fp = cert.read_str().unwrap().to_owned();
                }
                2 => {
                    assert_eq!(w, WireType::Varint);
                    nb = cert.read_i64().unwrap();
                }
                3 => {
                    assert_eq!(w, WireType::Varint);
                    na = cert.read_i64().unwrap();
                }
                4 => {
                    assert_eq!(w, WireType::Varint);
                    len = cert.read_u32().unwrap();
                }
                other => panic!("unexpected TlsCertificate field {other}"),
            }
        }
        (fp, nb, na, len)
    };
    let (fp, nb, na, chain_len) = parse_tls(&get_tls.body);
    assert_eq!(fp.len(), 64);
    assert!(nb < na);
    assert_eq!(chain_len, 1);

    let rest_tls = send_h2_request(
        &mut sender,
        addr,
        Method::GET,
        "/admin/v1/tls",
        &rest_headers,
        None,
    )
    .await;
    assert_eq!(rest_tls.status, StatusCode::OK);
    let rest_tls_json: serde_json::Value = serde_json::from_slice(&rest_tls.body).unwrap();
    assert_eq!(rest_tls_json["fingerprint_sha256"], fp);
    assert_eq!(rest_tls_json["not_before_ms"], nb);
    assert_eq!(rest_tls_json["not_after_ms"], na);
    assert_eq!(rest_tls_json["chain_len"], chain_len);

    let reload_tls = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/ReloadTlsCertificate",
        &grpc_headers,
        Some(encode_unary_frame(&[])),
    )
    .await;
    assert_grpc_ok(&reload_tls);
    assert_eq!(parse_tls(&reload_tls.body), (fp, nb, na, chain_len));

    // 5. QueryAudit: filter by event, verify JSON fields_json matches REST /admin/v1/audit.
    let mut audit_req = ProtoWriter::new();
    audit_req.write_optional_string(2, Some("admin_key_promoted"));
    audit_req.write_optional_u32(5, Some(10));
    let audit_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/QueryAudit",
        &grpc_headers,
        Some(encode_unary_frame(audit_req.as_slice())),
    )
    .await;
    assert_grpc_ok(&audit_resp);
    let mut audit_records = Vec::new();
    {
        let payload = decode_unary_frame(&audit_resp.body).unwrap();
        let mut r = ProtoReader::new(payload).unwrap();
        while let Some((f, w)) = r.next_tag().unwrap() {
            match f {
                1 => {
                    assert_eq!(w, WireType::LengthDelimited);
                    let mut rec = r.read_nested().unwrap();
                    let mut seq = 0_u64;
                    let mut ts = 0_i64;
                    let mut event = String::new();
                    let mut fields_json = String::new();
                    while let Some((rf, rw)) = rec.next_tag().unwrap() {
                        match rf {
                            1 => {
                                assert_eq!(rw, WireType::Varint);
                                seq = rec.read_u64().unwrap();
                            }
                            2 => {
                                assert_eq!(rw, WireType::Varint);
                                ts = rec.read_i64().unwrap();
                            }
                            3 => {
                                assert_eq!(rw, WireType::LengthDelimited);
                                event = rec.read_str().unwrap().to_owned();
                            }
                            4 => {
                                assert_eq!(rw, WireType::LengthDelimited);
                                fields_json = rec.read_str().unwrap().to_owned();
                            }
                            other => panic!("unexpected AuditRecord field {other}"),
                        }
                    }
                    audit_records.push((seq, ts, event, fields_json));
                }
                2 => {
                    let _ = r.read_u64().unwrap();
                }
                other => panic!("unexpected QueryAuditResponse field {other}"),
            }
        }
    }
    assert_eq!(audit_records.len(), 1);
    assert_eq!(audit_records[0].2, "admin_key_promoted");
    let fields_val: serde_json::Value =
        serde_json::from_str(&audit_records[0].3).expect("valid fields_json");
    assert_eq!(fields_val["key"], "ed25519-grpc-2");

    // Inverted since_ms > until_ms -> INVALID_ARGUMENT (3).
    let mut bad_audit = ProtoWriter::new();
    bad_audit.write_optional_i64(3, Some(2_000));
    bad_audit.write_optional_i64(4, Some(1_000));
    let bad_audit_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/QueryAudit",
        &grpc_headers,
        Some(encode_unary_frame(bad_audit.as_slice())),
    )
    .await;
    assert_trailers_only_error(&bad_audit_resp, "3");

    stop_server(stop, task).await;
}

#[tokio::test]
async fn admin_grpc_put_client_and_put_principal_are_idempotent_and_preserve_verifiers() {
    const DEMO_PHC: &str = "$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA";

    let (stop, task, addr) = start_admin_server(true, "", None).await;
    let mut sender = support::connect(addr).await;
    let auth = format!("Bearer {DEV_ADMIN_TOKEN}");
    let headers = [
        (AUTHORIZATION.as_str(), auth.as_str()),
        (CONTENT_TYPE.as_str(), GRPC_CONTENT_TYPE_PROTO),
        (TE.as_str(), "trailers"),
    ];

    // 1. PutClient create -> created = true.
    let mut put_cli_1 = ProtoWriter::new();
    put_cli_1.write_string(1, "grpc-put-cli");
    put_cli_1.write_i32(2, 1); // CLIENT_TYPE_NATIVE
    put_cli_1.write_repeated_string(3, "http://127.0.0.1:5173/cb");
    put_cli_1.write_repeated_string(5, "openid");
    put_cli_1.write_repeated_string(6, "https://api.example.test");
    let resp1 = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/PutClient",
        &headers,
        Some(encode_unary_frame(put_cli_1.as_slice())),
    )
    .await;
    assert_grpc_ok(&resp1);
    let parse_put_client = |body: &[u8]| -> (String, Vec<String>, bool) {
        let payload = decode_unary_frame(body).unwrap();
        let mut r = ProtoReader::new(payload).unwrap();
        let mut id = String::new();
        let mut scopes = Vec::new();
        let mut created = false;
        while let Some((f, w)) = r.next_tag().unwrap() {
            match f {
                1 => {
                    assert_eq!(w, WireType::LengthDelimited);
                    let mut c = r.read_nested().unwrap();
                    while let Some((cf, cw)) = c.next_tag().unwrap() {
                        match cf {
                            1 => id = c.read_str().unwrap().to_owned(),
                            7 => scopes.push(c.read_str().unwrap().to_owned()),
                            _ => match cw {
                                WireType::Varint => {
                                    let _ = c.read_varint().unwrap();
                                }
                                WireType::LengthDelimited => {
                                    let _ = c.read_bytes().unwrap();
                                }
                                _ => panic!("unexpected wire type"),
                            },
                        }
                    }
                }
                2 => {
                    assert_eq!(w, WireType::Varint);
                    created = r.read_bool().unwrap();
                }
                other => panic!("unexpected PutClientResponse field {other}"),
            }
        }
        (id, scopes, created)
    };
    assert_eq!(
        parse_put_client(&resp1.body),
        ("grpc-put-cli".to_owned(), vec!["openid".to_owned()], true)
    );

    // 2. PutClient update -> created = false and updated scopes.
    let mut put_cli_2 = ProtoWriter::new();
    put_cli_2.write_string(1, "grpc-put-cli");
    put_cli_2.write_i32(2, 1);
    put_cli_2.write_repeated_string(3, "http://127.0.0.1:5173/cb");
    put_cli_2.write_repeated_string(5, "openid");
    put_cli_2.write_repeated_string(5, "profile");
    put_cli_2.write_repeated_string(6, "https://api.example.test");
    let resp2 = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/PutClient",
        &headers,
        Some(encode_unary_frame(put_cli_2.as_slice())),
    )
    .await;
    assert_grpc_ok(&resp2);
    assert_eq!(
        parse_put_client(&resp2.body),
        (
            "grpc-put-cli".to_owned(),
            vec!["openid".to_owned(), "profile".to_owned()],
            false
        )
    );

    // 3. PutPrincipal missing verifier on create -> INVALID_ARGUMENT (3).
    let mut missing_ver = ProtoWriter::new();
    missing_ver.write_string(1, "grpc-put-sub");
    missing_ver.write_string(2, "grpc-put-user");
    let mv_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/PutPrincipal",
        &headers,
        Some(encode_unary_frame(missing_ver.as_slice())),
    )
    .await;
    assert_trailers_only_error(&mv_resp, "3");

    // 4. PutPrincipal create with verifier -> created = true, zero verifier leak.
    let mut put_p1 = ProtoWriter::new();
    put_p1.write_string(1, "grpc-put-sub");
    put_p1.write_string(2, "grpc-put-user");
    put_p1.write_optional_string(3, Some(DEMO_PHC));
    put_p1.write_optional_string(4, Some("Initial"));
    let p_resp1 = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/PutPrincipal",
        &headers,
        Some(encode_unary_frame(put_p1.as_slice())),
    )
    .await;
    assert_grpc_ok(&p_resp1);
    assert!(!String::from_utf8_lossy(&p_resp1.body).contains("$argon2id$"));

    let parse_put_principal = |body: &[u8]| -> (String, Option<String>, bool) {
        let payload = decode_unary_frame(body).unwrap();
        let mut r = ProtoReader::new(payload).unwrap();
        let mut sub = String::new();
        let mut display = None;
        let mut created = false;
        while let Some((f, w)) = r.next_tag().unwrap() {
            match f {
                1 => {
                    assert_eq!(w, WireType::LengthDelimited);
                    let mut p = r.read_nested().unwrap();
                    while let Some((pf, pw)) = p.next_tag().unwrap() {
                        match pf {
                            1 => sub = p.read_str().unwrap().to_owned(),
                            3 => display = Some(p.read_str().unwrap().to_owned()),
                            _ => match pw {
                                WireType::Varint => {
                                    let _ = p.read_varint().unwrap();
                                }
                                WireType::LengthDelimited => {
                                    let _ = p.read_bytes().unwrap();
                                }
                                _ => panic!("unexpected wire type"),
                            },
                        }
                    }
                }
                2 => {
                    assert_eq!(w, WireType::Varint);
                    created = r.read_bool().unwrap();
                }
                other => panic!("unexpected PutPrincipalResponse field {other}"),
            }
        }
        (sub, display, created)
    };
    assert_eq!(
        parse_put_principal(&p_resp1.body),
        ("grpc-put-sub".to_owned(), Some("Initial".to_owned()), true)
    );

    // 5. PutPrincipal update omitting verifier -> created = false, updated display_name.
    let mut put_p2 = ProtoWriter::new();
    put_p2.write_string(1, "grpc-put-sub");
    put_p2.write_string(2, "grpc-put-user");
    put_p2.write_optional_string(4, Some("Updated"));
    let p_resp2 = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/PutPrincipal",
        &headers,
        Some(encode_unary_frame(put_p2.as_slice())),
    )
    .await;
    assert_grpc_ok(&p_resp2);
    assert_eq!(
        parse_put_principal(&p_resp2.body),
        ("grpc-put-sub".to_owned(), Some("Updated".to_owned()), false)
    );

    // 6. PutPrincipal name conflict -> ALREADY_EXISTS (6).
    let mut conflict = ProtoWriter::new();
    conflict.write_string(1, "grpc-put-sub-other");
    conflict.write_string(2, "grpc-put-user");
    conflict.write_optional_string(3, Some(DEMO_PHC));
    let conflict_resp = send_h2_request(
        &mut sender,
        addr,
        Method::POST,
        "/persica.admin.v1.AdminService/PutPrincipal",
        &headers,
        Some(encode_unary_frame(conflict.as_slice())),
    )
    .await;
    assert_trailers_only_error(&conflict_resp, "6");

    stop_server(stop, task).await;
}
