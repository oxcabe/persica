//! Integration and wire-format tests for zero-dependency bounded OTLP trace
//! export (`[telemetry]`).

mod support;

use core::time::Duration;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use carozo::{KeyDirectory, Signer, Timestamp};
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue, TE};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use persica_server::admin_auth;
use persica_server::admin_grpc::{GrpcCode, GrpcMethod, decode_unary_frame, encode_unary_frame};
use persica_server::admin_service::{AdminRoutes, ResponseBody};
use persica_server::composition::Adapters;
use persica_server::config::{Config, TelemetryProtocol};
use persica_server::keys::FileKeys;
use persica_server::metrics::{MetricRoute, MetricSurface, Metrics};
use persica_server::proto_wire::{ProtoReader, WireType};
use persica_server::service::Routes;
use persica_server::telemetry::{
    OTLP_GRPC_PATH, OTLP_HTTP_PATH, SpanContext, SpanRecord, TRACEPARENT_HEADER, TelemetryError,
    TelemetryExporter, encode_export_trace_request, parse_traceparent,
};
use persica_server::tls::Tls;
use support::TempDir;
use tokio::net::TcpListener;

fn fixed_clock() -> Timestamp {
    Timestamp::from_millis(1_700_000_000_000)
}

fn base_example_toml() -> String {
    let base = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/example.toml"
    ))
    .expect("example.toml is readable");
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    base.replace(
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
        &format!("secret_verifier = \"{root}/fixtures/credentials/sample-confidential.sha256\""),
    )
    .replace(
        "token_verifier = \"fixtures/credentials/admin-token.sha256\"",
        &format!("token_verifier = \"{root}/fixtures/credentials/admin-token.sha256\""),
    )
}

fn parse_with_telemetry(extra_toml: &str) -> Result<Config, String> {
    let combined = format!("{}\n{extra_toml}\n", base_example_toml());
    Config::parse(Path::new("telemetry-test.toml"), &combined).map_err(|e| e.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum DecodedAttrValue {
    String(String),
    Int(i64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DecodedSpan {
    trace_id: Vec<u8>,
    span_id: Vec<u8>,
    parent_span_id: Vec<u8>,
    name: String,
    kind: i32,
    start_ns: u64,
    end_ns: u64,
    attributes: BTreeMap<String, DecodedAttrValue>,
    status_code: Option<i32>,
}

#[derive(Clone, Debug)]
struct DecodedExport {
    resource_attrs: BTreeMap<String, DecodedAttrValue>,
    scope_name: String,
    spans: Vec<DecodedSpan>,
}

fn decode_kv(bytes: &[u8]) -> (String, DecodedAttrValue) {
    let mut r = ProtoReader::new(bytes).expect("kv reader");
    let mut key = String::new();
    let mut val = DecodedAttrValue::String(String::new());
    while let Some((field, wire)) = r.next_tag().expect("valid kv tag") {
        match (field, wire) {
            (1, WireType::LengthDelimited) => key = r.read_str().expect("kv key").to_owned(),
            (2, WireType::LengthDelimited) => {
                let any_bytes = r.read_bytes().expect("any bytes");
                let mut ar = ProtoReader::new(any_bytes).expect("any reader");
                while let Some((af, aw)) = ar.next_tag().expect("any tag") {
                    match (af, aw) {
                        (1, WireType::LengthDelimited) => {
                            val = DecodedAttrValue::String(
                                ar.read_str().expect("any string").to_owned(),
                            );
                        }
                        (3, WireType::Varint) => {
                            val = DecodedAttrValue::Int(ar.read_varint().expect("any int") as i64);
                        }
                        other => panic!("unexpected AnyValue field {other:?}"),
                    }
                }
            }
            other => panic!("unexpected KeyValue field {other:?}"),
        }
    }
    (key, val)
}

fn decode_span(bytes: &[u8]) -> DecodedSpan {
    let mut r = ProtoReader::new(bytes).expect("span reader");
    let mut span = DecodedSpan {
        trace_id: Vec::new(),
        span_id: Vec::new(),
        parent_span_id: Vec::new(),
        name: String::new(),
        kind: 0,
        start_ns: 0,
        end_ns: 0,
        attributes: BTreeMap::new(),
        status_code: None,
    };
    while let Some((field, wire)) = r.next_tag().expect("span tag") {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                span.trace_id = r.read_bytes().expect("trace_id").to_vec();
            }
            (2, WireType::LengthDelimited) => {
                span.span_id = r.read_bytes().expect("span_id").to_vec();
            }
            (4, WireType::LengthDelimited) => {
                span.parent_span_id = r.read_bytes().expect("parent_span_id").to_vec();
            }
            (5, WireType::LengthDelimited) => span.name = r.read_str().expect("name").to_owned(),
            (6, WireType::Varint) => span.kind = r.read_varint().expect("kind") as i32,
            (7, WireType::Fixed64) => span.start_ns = r.read_fixed64().expect("start_ns"),
            (8, WireType::Fixed64) => span.end_ns = r.read_fixed64().expect("end_ns"),
            (9, WireType::LengthDelimited) => {
                let (k, v) = decode_kv(r.read_bytes().expect("attr"));
                span.attributes.insert(k, v);
            }
            (15, WireType::LengthDelimited) => {
                let mut sr =
                    ProtoReader::new(r.read_bytes().expect("status")).expect("status reader");
                while let Some((sf, sw)) = sr.next_tag().expect("status tag") {
                    if sf == 3 && sw == WireType::Varint {
                        span.status_code = Some(sr.read_varint().expect("status code") as i32);
                    } else {
                        panic!("unexpected Status field ({sf}, {sw:?})");
                    }
                }
            }
            other => panic!("unexpected Span field {other:?}"),
        }
    }
    span
}

fn decode_export_request(bytes: &[u8]) -> DecodedExport {
    let mut root = ProtoReader::new(bytes).expect("root reader");
    let mut resource_attrs = BTreeMap::new();
    let mut scope_name = String::new();
    let mut spans = Vec::new();
    while let Some((field, wire)) = root.next_tag().expect("root tag") {
        assert_eq!((field, wire), (1, WireType::LengthDelimited));
        let mut rs =
            ProtoReader::new(root.read_bytes().expect("resource_spans")).expect("rs reader");
        while let Some((rf, rw)) = rs.next_tag().expect("rs tag") {
            match (rf, rw) {
                (1, WireType::LengthDelimited) => {
                    let mut res =
                        ProtoReader::new(rs.read_bytes().expect("resource")).expect("res reader");
                    while let Some((kf, kw)) = res.next_tag().expect("res tag") {
                        assert_eq!((kf, kw), (1, WireType::LengthDelimited));
                        let (k, v) = decode_kv(res.read_bytes().expect("res kv"));
                        resource_attrs.insert(k, v);
                    }
                }
                (2, WireType::LengthDelimited) => {
                    let mut ss =
                        ProtoReader::new(rs.read_bytes().expect("scope_spans")).expect("ss reader");
                    while let Some((sf, sw)) = ss.next_tag().expect("ss tag") {
                        match (sf, sw) {
                            (1, WireType::LengthDelimited) => {
                                let mut sc = ProtoReader::new(ss.read_bytes().expect("scope"))
                                    .expect("scope reader");
                                while let Some((cf, cw)) = sc.next_tag().expect("scope tag") {
                                    match (cf, cw) {
                                        (1, WireType::LengthDelimited) => {
                                            scope_name =
                                                sc.read_str().expect("scope name").to_owned();
                                        }
                                        (2, WireType::LengthDelimited) => {
                                            let _ = sc.read_str().expect("scope version");
                                        }
                                        other => panic!("unexpected scope field {other:?}"),
                                    }
                                }
                            }
                            (2, WireType::LengthDelimited) => {
                                spans.push(decode_span(ss.read_bytes().expect("span")));
                            }
                            other => panic!("unexpected ScopeSpans field {other:?}"),
                        }
                    }
                }
                other => panic!("unexpected ResourceSpans field {other:?}"),
            }
        }
    }
    DecodedExport {
        resource_attrs,
        scope_name,
        spans,
    }
}

#[derive(Clone, Debug)]
struct CapturedRequest {
    path: String,
    content_type: String,
    authorization: Option<String>,
    raw_body: Vec<u8>,
}

async fn spawn_h2c_collector() -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h2c");
    let addr = listener.local_addr().expect("local addr");
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_task = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let captured_conn = Arc::clone(&captured_task);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let captured_req = Arc::clone(&captured_conn);
                    async move {
                        let path = req.uri().path().to_owned();
                        let content_type = req
                            .headers()
                            .get(CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let authorization = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let raw_body = req
                            .into_body()
                            .collect()
                            .await
                            .expect("collect body")
                            .to_bytes()
                            .to_vec();
                        let is_grpc = content_type.starts_with("application/grpc");
                        captured_req.lock().expect("lock").push(CapturedRequest {
                            path,
                            content_type,
                            authorization,
                            raw_body,
                        });
                        if is_grpc {
                            let mut trailers = HeaderMap::new();
                            trailers.insert(
                                HeaderName::from_static("grpc-status"),
                                HeaderValue::from_static("0"),
                            );
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/grpc")
                                    .body(ResponseBody::grpc_message(
                                        encode_unary_frame(&[]),
                                        trailers,
                                    ))
                                    .expect("grpc reply"),
                            )
                        } else {
                            Ok::<_, std::convert::Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(CONTENT_TYPE, "application/x-protobuf")
                                    .body(ResponseBody::empty())
                                    .expect("http reply"),
                            )
                        }
                    }
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    (addr, captured, handle)
}

async fn spawn_tls13_h2_collector(
    tls: &Tls,
) -> (
    SocketAddr,
    Arc<Mutex<Vec<CapturedRequest>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h2 tls");
    let addr = listener.local_addr().expect("local addr");
    let acceptor = tls.acceptor();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_task = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let captured_conn = Arc::clone(&captured_task);
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| {
                    let captured_req = Arc::clone(&captured_conn);
                    async move {
                        let path = req.uri().path().to_owned();
                        let content_type = req
                            .headers()
                            .get(CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        let authorization = req
                            .headers()
                            .get(AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        let raw_body = req
                            .into_body()
                            .collect()
                            .await
                            .expect("collect body")
                            .to_bytes()
                            .to_vec();
                        captured_req.lock().expect("lock").push(CapturedRequest {
                            path,
                            content_type,
                            authorization,
                            raw_body,
                        });
                        Ok::<_, std::convert::Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/x-protobuf")
                                .body(ResponseBody::empty())
                                .expect("http reply"),
                        )
                    }
                });
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(tls_stream), svc)
                    .await;
            });
        }
    });

    (addr, captured, handle)
}

#[tokio::test]
async fn telemetry_config_validates_bounds_cleartext_guard_and_auth_file_mode() {
    let ok_https = parse_with_telemetry(
        r#"
[telemetry]
otlp_endpoint = "https://otel.observability.svc:4317"
protocol = "grpc"
service_name = "iam-prod"
export_interval_seconds = 10
max_queue_size = 512
"#,
    )
    .expect("valid https telemetry config");
    let t = ok_https.telemetry().expect("telemetry table present");
    assert_eq!(t.otlp_endpoint(), "https://otel.observability.svc:4317");
    assert_eq!(t.protocol(), TelemetryProtocol::Grpc);
    assert_eq!(t.service_name(), "iam-prod");
    assert_eq!(t.export_interval(), Duration::from_secs(10));
    assert_eq!(t.max_queue_size(), 512);
    assert!(!t.allow_insecure_http());

    let remote_http_err = parse_with_telemetry(
        r#"
[telemetry]
otlp_endpoint = "http://otel.internal:4317"
"#,
    )
    .expect_err("remote cleartext http must fail by default");
    assert!(remote_http_err.contains("telemetry.allow_insecure_http"));
    assert!(!remote_http_err.contains("otel.internal"));

    parse_with_telemetry(
        r#"
[telemetry]
otlp_endpoint = "http://otel.internal:4317"
allow_insecure_http = true
protocol = "http"
"#,
    )
    .expect("remote http allowed with explicit opt-in");

    for bad_toml in [
        r#"[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
unknown_field = true"#,
        r#"[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
protocol = "udp""#,
        r#"[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
export_interval_seconds = 0"#,
        r#"[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
export_interval_seconds = 61"#,
        r#"[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
max_queue_size = 63"#,
        r#"[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
max_queue_size = 8193"#,
        r#"[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
service_name = """#,
        r#"[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
service_name = "bad\nname""#,
    ] {
        assert!(
            parse_with_telemetry(bad_toml).is_err(),
            "expected config rejection for:\n{bad_toml}"
        );
    }

    // Shared-mode (0644) authorization_header_file must be refused at startup.
    let dir = TempDir::new("telemetry-auth-mode");
    let auth_path = dir.path().join("otlp-auth.txt");
    std::fs::write(&auth_path, "Bearer secret-collector-key\n").expect("write auth file");
    std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");

    let cfg = parse_with_telemetry(&format!(
        r#"
[telemetry]
otlp_endpoint = "http://127.0.0.1:4317"
authorization_header_file = "{}"
"#,
        auth_path.display()
    ))
    .expect("config parses");
    let metrics = Arc::new(Metrics::new());
    let err = TelemetryExporter::start(cfg.telemetry().expect("telemetry"), Arc::clone(&metrics))
        .expect_err("mode 0644 auth header file must fail startup");
    assert!(matches!(
        err,
        TelemetryError::AuthFileSharedMode { mode: 0o644, .. }
    ));
    assert!(!err.to_string().contains("secret-collector-key"));

    // Mode 0600 succeeds cleanly.
    std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let (_exporter, handle) =
        TelemetryExporter::start(cfg.telemetry().expect("telemetry"), metrics)
            .expect("mode 0600 auth header file succeeds");
    handle.shutdown().await;
}

#[test]
fn otlp_wire_encoder_encodes_closed_http_and_grpc_spans_without_secrets() {
    let tp = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
        .expect("traceparent");
    let ctx = SpanContext {
        trace_id: tp.trace_id,
        span_id: [1, 2, 3, 4, 5, 6, 7, 8],
        parent_span_id: Some(tp.parent_span_id),
    };

    let http_ok = SpanRecord::http(
        ctx,
        MetricSurface::Public,
        &Method::POST,
        MetricRoute::Token,
        StatusCode::OK,
        1_700_000_000_000_000_000,
        Duration::from_millis(12),
    );
    let http_err = SpanRecord::http(
        ctx,
        MetricSurface::Public,
        &Method::GET,
        MetricRoute::Readyz,
        StatusCode::SERVICE_UNAVAILABLE,
        1_700_000_000_000_000_000,
        Duration::from_millis(5),
    );
    let grpc_ok = SpanRecord::grpc(
        ctx,
        GrpcMethod::PutClient,
        GrpcCode::Ok,
        1_700_000_000_000_000_000,
        Duration::from_millis(3),
    );
    let grpc_err = SpanRecord::grpc(
        ctx,
        GrpcMethod::PutPrincipal,
        GrpcCode::Internal,
        1_700_000_000_000_000_000,
        Duration::from_millis(4),
    );

    let wire = encode_export_trace_request("iam-test", &[http_ok, http_err, grpc_ok, grpc_err]);
    let decoded = decode_export_request(&wire);
    assert_eq!(
        decoded.resource_attrs.get("service.name"),
        Some(&DecodedAttrValue::String("iam-test".to_owned()))
    );
    assert_eq!(decoded.scope_name, "persica");
    assert_eq!(decoded.spans.len(), 4);

    assert_eq!(decoded.spans[0].name, "token");
    assert_eq!(decoded.spans[0].kind, 2);
    assert_eq!(decoded.spans[0].trace_id, tp.trace_id);
    assert_eq!(decoded.spans[0].parent_span_id, tp.parent_span_id);
    assert_eq!(decoded.spans[0].status_code, None);
    assert_eq!(
        decoded.spans[0].attributes.get("http.response.status_code"),
        Some(&DecodedAttrValue::Int(200))
    );

    assert_eq!(decoded.spans[1].status_code, Some(2));

    assert_eq!(decoded.spans[2].name, "put_client");
    assert_eq!(
        decoded.spans[2].attributes.get("rpc.service"),
        Some(&DecodedAttrValue::String(
            "persica.admin.v1.AdminService".to_owned()
        ))
    );
    assert_eq!(
        decoded.spans[2].attributes.get("rpc.grpc.status_code"),
        Some(&DecodedAttrValue::Int(0))
    );
    assert_eq!(decoded.spans[2].status_code, None);

    assert_eq!(decoded.spans[3].name, "put_principal");
    assert_eq!(
        decoded.spans[3].attributes.get("rpc.grpc.status_code"),
        Some(&DecodedAttrValue::Int(13))
    );
    assert_eq!(decoded.spans[3].status_code, Some(2));
}

#[tokio::test]
async fn otlp_grpc_export_propagates_traceparent_across_public_admin_and_grpc_requests() {
    let (collector_addr, captured, collector_task) = spawn_h2c_collector().await;

    let dir = TempDir::new("telemetry-grpc-e2e");
    let auth_path = dir.path().join("otlp-auth.txt");
    std::fs::write(&auth_path, "Bearer otlp-collector-secret-token\n").expect("write auth");
    std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    let cfg = parse_with_telemetry(&format!(
        r#"
[telemetry]
otlp_endpoint = "http://{collector_addr}"
protocol = "grpc"
service_name = "iam-e2e"
authorization_header_file = "{}"
export_interval_seconds = 60
max_queue_size = 128
"#,
        auth_path.display()
    ))
    .expect("valid telemetry config");

    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("keys"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, fixed_clock).expect("adapters");
    let metrics = Arc::clone(adapters.metrics());
    let admin_adapters = adapters.clone();
    let tls = Tls::load(cfg.tls()).expect("tls");

    let (exporter, telemetry_handle) =
        TelemetryExporter::start(cfg.telemetry().expect("telemetry"), Arc::clone(&metrics))
            .expect("start telemetry");

    let routes = Arc::new(
        Routes::new(&cfg, directory, signer, adapters)
            .await
            .expect("routes")
            .with_telemetry(exporter.clone()),
    );
    let admin_token_hash = admin_auth::load(cfg.admin().expect("admin")).expect("admin token");
    let admin_routes = AdminRoutes::new(
        admin_token_hash,
        admin_adapters,
        Arc::clone(&routes),
        file_keys,
        tls,
        &cfg,
    )
    .with_grpc_enabled(true)
    .with_telemetry(exporter);

    // 1. Public HTTP request with W3C traceparent and an attacker-controlled query parameter.
    let tp_public = "00-11111111111111111111111111111111-aaaaaaaaaaaaaaaa-01";
    let mut pub_headers = HeaderMap::new();
    pub_headers.insert(
        HeaderName::from_static(TRACEPARENT_HEADER),
        HeaderValue::from_static(tp_public),
    );
    let pub_resp = routes
        .answer_with(
            Method::GET,
            "/.well-known/oauth-authorization-server?secret_param=top-secret-leak",
            pub_headers,
            Bytes::new(),
        )
        .await;
    assert_eq!(pub_resp.status(), StatusCode::OK);

    // 2. Admin REST request with Bearer token and second W3C traceparent.
    let admin_bearer = "iam-dev-admin-token-for-local-testing";
    let tp_admin = "00-22222222222222222222222222222222-bbbbbbbbbbbbbbbb-01";
    let mut admin_headers = HeaderMap::new();
    admin_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {admin_bearer}")).expect("bearer"),
    );
    admin_headers.insert(
        HeaderName::from_static(TRACEPARENT_HEADER),
        HeaderValue::from_static(tp_admin),
    );
    let admin_resp = admin_routes
        .answer_with(
            Method::GET,
            "/admin/v1/clients",
            admin_headers,
            Bytes::new(),
        )
        .await;
    assert_eq!(admin_resp.status(), StatusCode::OK);

    // 3. Admin unary gRPC request with third W3C traceparent.
    let tp_grpc = "00-33333333333333333333333333333333-cccccccccccccccc-01";
    let mut grpc_headers = HeaderMap::new();
    grpc_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {admin_bearer}")).expect("bearer"),
    );
    grpc_headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    grpc_headers.insert(TE, HeaderValue::from_static("trailers"));
    grpc_headers.insert(
        HeaderName::from_static(TRACEPARENT_HEADER),
        HeaderValue::from_static(tp_grpc),
    );
    let grpc_resp = admin_routes
        .answer_with(
            Method::POST,
            "/persica.admin.v1.AdminService/ListClients",
            grpc_headers,
            encode_unary_frame(&[]),
        )
        .await;
    assert_eq!(grpc_resp.status(), StatusCode::OK);

    // Graceful shutdown flushes all 3 spans immediately well within 2 seconds.
    let flush_start = Instant::now();
    telemetry_handle.shutdown().await;
    assert!(flush_start.elapsed() < Duration::from_secs(2));
    collector_task.abort();

    assert_eq!(metrics.telemetry_dropped_spans(), 0);
    let requests = captured.lock().expect("lock");
    assert_eq!(requests.len(), 1, "all 3 spans flush in one OTLP batch");
    let req = &requests[0];
    assert_eq!(req.path, OTLP_GRPC_PATH);
    assert_eq!(req.content_type, "application/grpc");
    assert_eq!(
        req.authorization.as_deref(),
        Some("Bearer otlp-collector-secret-token")
    );

    // Verify raw wire bytes never leak secrets or query parameters.
    let raw_str = String::from_utf8_lossy(&req.raw_body);
    assert!(!raw_str.contains(admin_bearer));
    assert!(!raw_str.contains("top-secret-leak"));
    assert!(!raw_str.contains("secret_param"));

    let proto = decode_unary_frame(&req.raw_body).expect("valid 5-byte gRPC frame");
    let decoded = decode_export_request(proto);
    assert_eq!(
        decoded.resource_attrs.get("service.name"),
        Some(&DecodedAttrValue::String("iam-e2e".to_owned()))
    );
    assert_eq!(decoded.spans.len(), 3);

    assert_eq!(decoded.spans[0].trace_id, [0x11; 16]);
    assert_eq!(decoded.spans[0].parent_span_id, [0xaa; 8]);
    assert_eq!(decoded.spans[0].name, "discovery");
    assert_eq!(
        decoded.spans[0].attributes.get("persica.surface"),
        Some(&DecodedAttrValue::String("public".to_owned()))
    );

    assert_eq!(decoded.spans[1].trace_id, [0x22; 16]);
    assert_eq!(decoded.spans[1].parent_span_id, [0xbb; 8]);
    assert_eq!(decoded.spans[1].name, "admin_clients");
    assert_eq!(
        decoded.spans[1].attributes.get("persica.surface"),
        Some(&DecodedAttrValue::String("admin".to_owned()))
    );

    assert_eq!(decoded.spans[2].trace_id, [0x33; 16]);
    assert_eq!(decoded.spans[2].parent_span_id, [0xcc; 8]);
    assert_eq!(decoded.spans[2].name, "list_clients");
    assert_eq!(
        decoded.spans[2].attributes.get("rpc.service"),
        Some(&DecodedAttrValue::String(
            "persica.admin.v1.AdminService".to_owned()
        ))
    );
    assert_eq!(
        decoded.spans[2].attributes.get("rpc.grpc.status_code"),
        Some(&DecodedAttrValue::Int(0))
    );
}

#[tokio::test]
async fn otlp_http_export_over_tls13_delivers_raw_protobuf_batches() {
    let base_cfg = parse_with_telemetry("").expect("base config");
    let tls = Tls::load(base_cfg.tls()).expect("tls");
    let (collector_addr, captured, collector_task) = spawn_tls13_h2_collector(&tls).await;

    let ca_bundle = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/tls/dev-certificate.pem"
    );
    let cfg = parse_with_telemetry(&format!(
        r#"
[telemetry]
otlp_endpoint = "https://127.0.0.1:{}"
protocol = "http"
service_name = "iam-https-otlp"
ca_bundle = "{ca_bundle}"
export_interval_seconds = 60
max_queue_size = 64
"#,
        collector_addr.port()
    ))
    .expect("valid https otlp/http config");

    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("keys"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, fixed_clock).expect("adapters");
    let metrics = Arc::clone(adapters.metrics());
    let (exporter, telemetry_handle) =
        TelemetryExporter::start(cfg.telemetry().expect("telemetry"), Arc::clone(&metrics))
            .expect("start telemetry");
    let routes = Routes::new(&cfg, directory, signer, adapters)
        .await
        .expect("routes")
        .with_telemetry(exporter);

    let resp = routes.answer(Method::GET, "/healthz").await;
    assert_eq!(resp.status(), StatusCode::OK);

    telemetry_handle.shutdown().await;
    collector_task.abort();

    assert_eq!(metrics.telemetry_dropped_spans(), 0);
    let requests = captured.lock().expect("lock");
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, OTLP_HTTP_PATH);
    assert_eq!(requests[0].content_type, "application/x-protobuf");
    let decoded = decode_export_request(&requests[0].raw_body);
    assert_eq!(
        decoded.resource_attrs.get("service.name"),
        Some(&DecodedAttrValue::String("iam-https-otlp".to_owned()))
    );
    assert_eq!(decoded.spans.len(), 1);
    assert_eq!(decoded.spans[0].name, "healthz");
    assert_eq!(decoded.spans[0].trace_id.len(), 16);
    assert!(decoded.spans[0].trace_id.iter().any(|&b| b != 0));
    assert_eq!(decoded.spans[0].span_id.len(), 8);
    assert!(decoded.spans[0].span_id.iter().any(|&b| b != 0));
    assert!(decoded.spans[0].parent_span_id.is_empty());
}

#[tokio::test]
async fn telemetry_drops_spans_on_collector_down_or_full_queue_without_failing_requests() {
    // Part A: Collector port closed -> requests succeed and dropped metric increments.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let closed_addr = closed_listener.local_addr().expect("addr");
    drop(closed_listener);

    let cfg_down = parse_with_telemetry(&format!(
        r#"
[telemetry]
otlp_endpoint = "http://{closed_addr}"
protocol = "grpc"
export_interval_seconds = 1
max_queue_size = 64
"#
    ))
    .expect("valid config");

    let file_keys = Arc::new(FileKeys::load(cfg_down.keys()).expect("keys"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg_down, fixed_clock).expect("adapters");
    let metrics_down = Arc::clone(adapters.metrics());
    let (exporter_down, handle_down) = TelemetryExporter::start(
        cfg_down.telemetry().expect("telemetry"),
        Arc::clone(&metrics_down),
    )
    .expect("start telemetry");
    let routes = Routes::new(&cfg_down, directory, signer, adapters)
        .await
        .expect("routes")
        .with_telemetry(exporter_down);

    for _ in 0..5 {
        let resp = routes.answer(Method::GET, "/healthz").await;
        assert_eq!(resp.status(), StatusCode::OK);
    }
    handle_down.shutdown().await;
    assert_eq!(metrics_down.telemetry_dropped_spans(), 5);
    let prom_down = metrics_down.render_prometheus(1);
    assert!(
        prom_down.contains("persica_telemetry_dropped_spans_total 5"),
        "expected dropped span metric in Prometheus output:\n{prom_down}"
    );

    // Part B: Stalled collector + full queue -> try_send drops immediately and shutdown caps at 2s.
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let stall_addr = stall_listener.local_addr().expect("addr");
    let stall_task = tokio::spawn(async move {
        let mut sockets = Vec::new();
        while let Ok((sock, _)) = stall_listener.accept().await {
            sockets.push(sock);
        }
    });

    let cfg_full = parse_with_telemetry(&format!(
        r#"
[telemetry]
otlp_endpoint = "http://{stall_addr}"
protocol = "grpc"
export_interval_seconds = 60
max_queue_size = 64
"#
    ))
    .expect("valid config");
    let metrics_full = Arc::new(Metrics::new());
    let (exporter_full, handle_full) = TelemetryExporter::start(
        cfg_full.telemetry().expect("telemetry"),
        Arc::clone(&metrics_full),
    )
    .expect("start telemetry");

    let send_start = Instant::now();
    for _ in 0..300 {
        let ctx = SpanContext::from_headers(&HeaderMap::new());
        exporter_full.record_span(SpanRecord::http(
            ctx,
            MetricSurface::Public,
            &Method::GET,
            MetricRoute::Healthz,
            StatusCode::OK,
            1_700_000_000_000_000_000,
            Duration::from_millis(1),
        ));
    }
    assert!(
        send_start.elapsed() < Duration::from_millis(250),
        "record_span must remain non-blocking even when queue overflows"
    );
    assert!(
        metrics_full.telemetry_dropped_spans() > 0,
        "overflowing bounded queue must increment dropped counter immediately"
    );

    let shutdown_start = Instant::now();
    handle_full.shutdown().await;
    assert!(
        shutdown_start.elapsed() < Duration::from_secs(3),
        "shutdown must cap final flush at 2 seconds against a stalled collector"
    );
    stall_task.abort();
}
