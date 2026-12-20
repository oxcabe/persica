//! The discovery document and the endpoints that it advertises.

mod support;

use std::sync::Arc;

use carozo::{DiscoveryScopes, Fault, Issuer, Lifetime, MetadataCaps, Policy, Scope, Unavailable};
use http::{Method, StatusCode};
use persica_server::discovery;
use persica_server::router::{Resolution, resolve};
use persica_server::service::Routes;
use support::{Answer, ISSUER, StubKeys, StubSigner, ask, ask_with, block_on, headers, routes};

/// The exact body that a token request with a missing parameter answers.
///
/// RFC 6749 section 5.2 defines `invalid_request` for a request that omits a
/// required parameter, which is what a body without a code is.
const INVALID_REQUEST: &str = "{\"error\":\"invalid_request\"}";

/// The path of the OAuth 2.0 authorization server metadata document.
const OAUTH_METADATA_PATH: &str = "/.well-known/oauth-authorization-server";

/// The path of the OpenID Connect discovery document.
const OPENID_CONFIGURATION_PATH: &str = "/.well-known/openid-configuration";

/// The endpoint members of the document and the method that each one uses.
///
/// RFC 8414 section 2 assigns the authorization endpoint a request by the
/// client, the token endpoint a request by the client, and the key set a
/// `GET`. The list is the oracle that the route-table test walks.
const ENDPOINT_MEMBERS: [(&str, &str); 8] = [
    ("authorization_endpoint", "GET"),
    ("pushed_authorization_request_endpoint", "POST"),
    ("token_endpoint", "POST"),
    ("revocation_endpoint", "POST"),
    ("introspection_endpoint", "POST"),
    ("userinfo_endpoint", "GET"),
    ("end_session_endpoint", "GET"),
    ("jwks_uri", "GET"),
];

/// Returns the answer from a surface whose capabilities all work.
fn working() -> Routes {
    let signer = Arc::new(StubSigner::working());
    routes(StubKeys::available(), &signer)
}

/// Returns the path component of an absolute URL.
fn url_path(url: &str) -> &str {
    let after_scheme = url
        .split_once("://")
        .unwrap_or_else(|| panic!("the endpoint {url} is not an absolute URL"))
        .1;
    let slash = after_scheme
        .find('/')
        .unwrap_or_else(|| panic!("the endpoint {url} carries no path"));
    &after_scheme[slash..]
}

/// Asserts that an answer carries a JSON content type.
fn assert_json_content_type(answer: &Answer) {
    assert_eq!(
        answer
            .headers
            .get(http::header::CONTENT_TYPE)
            .expect("a content type"),
        "application/json"
    );
}

#[tokio::test]
async fn both_well_known_paths_answer_the_same_document() {
    let routes = working();
    let oauth = ask(&routes, Method::GET, OAUTH_METADATA_PATH).await;
    let openid = ask(&routes, Method::GET, OPENID_CONFIGURATION_PATH).await;

    for answer in [&oauth, &openid] {
        assert_eq!(answer.status, StatusCode::OK);
        assert_json_content_type(answer);
    }
    assert_eq!(
        oauth.body, openid.body,
        "the two well-known paths serve one document"
    );

    serde_json::from_str::<serde_json::Value>(&oauth.body).expect("the body is a JSON document");
}

#[tokio::test]
async fn the_document_names_the_configured_issuer_and_derives_the_endpoints() {
    let routes = working();
    let answer = ask(&routes, Method::GET, OPENID_CONFIGURATION_PATH).await;
    let document: serde_json::Value =
        serde_json::from_str(&answer.body).expect("the body is a JSON document");

    assert_eq!(
        document["issuer"].as_str(),
        Some(ISSUER),
        "the issuer member is the configured value"
    );
    for (member, path) in [
        ("authorization_endpoint", "/oauth2/authorize"),
        ("pushed_authorization_request_endpoint", "/oauth2/par"),
        ("token_endpoint", "/oauth2/token"),
        ("revocation_endpoint", "/oauth2/revoke"),
        ("introspection_endpoint", "/oauth2/introspect"),
        ("userinfo_endpoint", "/oauth2/userinfo"),
        ("end_session_endpoint", "/oauth2/session/end"),
        ("jwks_uri", "/oauth2/jwks"),
    ] {
        let expected = format!("{ISSUER}{path}");
        assert_eq!(
            document[member].as_str(),
            Some(expected.as_str()),
            "the member {member} derives from the issuer"
        );
    }
}

#[tokio::test]
async fn every_advertised_endpoint_resolves_to_a_route_that_accepts_its_method() {
    let routes = working();
    let answer = ask(&routes, Method::GET, OAUTH_METADATA_PATH).await;
    let document: serde_json::Value =
        serde_json::from_str(&answer.body).expect("the body is a JSON document");

    for (member, method) in ENDPOINT_MEMBERS {
        let url = document[member]
            .as_str()
            .unwrap_or_else(|| panic!("the member {member} is not a URL"));
        let method = Method::from_bytes(method.as_bytes()).expect("a valid method");
        let path = url_path(url);
        match resolve(&method, path) {
            Resolution::Found(route) => assert!(
                route.accepts(&method),
                "the route for {path} does not accept {method}"
            ),
            other => panic!("the member {member} names {path}, which resolves to {other:?}"),
        }
    }
}

#[tokio::test]
async fn the_authorization_endpoint_answers_the_error_page() {
    let routes = working();
    let answer = ask(&routes, Method::GET, "/oauth2/authorize").await;

    // The surface registers no client, so the request names no usable one and
    // the answer is the page rather than a redirect.
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        answer
            .headers
            .get(http::header::CONTENT_TYPE)
            .expect("a content type"),
        "text/html; charset=utf-8"
    );
    assert!(
        answer.body.contains("invalid_request"),
        "the page names the code: {}",
        answer.body
    );
    assert!(
        answer.headers.get(http::header::LOCATION).is_none(),
        "a refusal that carries no destination does not redirect"
    );
}

#[tokio::test]
async fn the_token_endpoint_answers_a_denial_for_an_incomplete_request() {
    let routes = working();
    let answer = ask_with(
        &routes,
        Method::POST,
        "/oauth2/token",
        headers(&[(
            http::header::CONTENT_TYPE.as_str(),
            "application/x-www-form-urlencoded",
        )]),
        b"grant_type=authorization_code",
    )
    .await;

    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_json_content_type(&answer);
    assert_eq!(answer.body, INVALID_REQUEST);
}

#[test]
fn an_unreadable_key_set_publishes_no_document() {
    let issuer = Issuer::parse(ISSUER).expect("the stub issuer is accepted");
    let keys = StubKeys::unavailable();
    let scopes = DiscoveryScopes::from_scope(&Scope::parse("example:read").expect("a valid scope"));
    let policy = Policy::new(carozo::PolicyLifetimes {
        access_token: Lifetime::from_millis(300_000),
        refresh_token: Lifetime::from_millis(3_600_000),
        authorization_code: Lifetime::from_millis(60_000),
        identifier_token: Lifetime::from_millis(300_000),
        parked_request: Lifetime::from_millis(300_000),
        session: Lifetime::from_millis(3_600_000),
    });
    let caps = MetadataCaps {
        issuer: &issuer,
        mtls_issuer: None,
        keys: keys.as_ref(),
        scopes: &scopes,
        authorization_details_types: &[],
        policy: &policy,
    };

    let error = block_on(discovery::publish(&caps))
        .expect_err("an unreadable key set publishes no document");
    assert_eq!(
        error.fault(),
        Some(Fault::Unavailable(Unavailable::new("key_directory"))),
        "the refusal reports the capability on the fault channel"
    );
    assert_eq!(
        error.to_string(),
        "the metadata cannot be published: the key_directory capability is unavailable",
        "the message names the capability"
    );
}

#[tokio::test]
async fn the_crossed_methods_are_refused_with_allow() {
    let routes = working();

    // The authorization endpoint answers both methods, so the crossed pair is
    // the token endpoint alone.
    let authorize = ask(&routes, Method::HEAD, "/oauth2/authorize").await;
    assert_eq!(authorize.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        authorize
            .headers
            .get(http::header::ALLOW)
            .expect("an allow header"),
        "GET, POST"
    );
    assert!(
        authorize.body.is_empty(),
        "the body is {:?}",
        authorize.body
    );

    let token = ask(&routes, Method::GET, "/oauth2/token").await;
    assert_eq!(token.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(
        token
            .headers
            .get(http::header::ALLOW)
            .expect("an allow header"),
        "POST"
    );
    assert!(token.body.is_empty(), "the body is {:?}", token.body);
}

#[tokio::test]
async fn more_than_thirty_two_distinct_scopes_publish_and_refresh_without_panicking() {
    use std::path::Path;

    use bytes::Bytes;
    use carozo::{KeyDirectory, Signer, Timestamp};
    use http::header::{AUTHORIZATION, CONTENT_TYPE};
    use http::{HeaderMap, HeaderValue};
    use http_body_util::BodyExt as _;
    use persica_server::admin_auth;
    use persica_server::admin_service::AdminRoutes;
    use persica_server::composition::Adapters;
    use persica_server::config::Config;
    use persica_server::keys::FileKeys;
    use persica_server::tls::Tls;

    fn fixed_clock() -> Timestamp {
        Timestamp::from_millis(1_795_737_600_000)
    }

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let client_a_scopes: Vec<String> = (0..20).map(|i| format!("svc-a:scope-{i:02}")).collect();
    let client_b_scopes: Vec<String> = (20..40).map(|i| format!("svc-b:scope-{i:02}")).collect();
    let format_toml_array = |items: &[String]| {
        items
            .iter()
            .map(|item| format!("\"{item}\""))
            .collect::<Vec<_>>()
            .join(", ")
    };

    let doc = format!(
        r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8080"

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

[[clients]]
identifier = "client-a"
client_type = "native"
redirect_uris = ["http://127.0.0.1:5173/callback"]
scopes = [{scopes_a}]
audience = ["https://api.example"]

[[clients]]
identifier = "client-b"
client_type = "native"
redirect_uris = ["http://127.0.0.1:5174/callback"]
scopes = [{scopes_b}]
audience = ["https://api.example"]
"#,
        scopes_a = format_toml_array(&client_a_scopes),
        scopes_b = format_toml_array(&client_b_scopes),
    );

    let cfg = Config::parse(Path::new("many-scopes.toml"), &doc).expect("config parses");
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture key loads"));
    let tls = Tls::load_at(cfg.tls(), fixed_clock()).expect("fixture tls loads");
    let token_hash = admin_auth::load(cfg.admin().expect("admin config")).expect("admin token");
    let adapters = Adapters::from_config(&cfg, fixed_clock).expect("adapters build");
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let routes = Arc::new(
        Routes::new(&cfg, directory, signer, adapters.clone())
            .await
            .expect("server with 40 scopes starts without panicking"),
    );
    let admin = AdminRoutes::new(
        token_hash,
        adapters,
        Arc::clone(&routes),
        file_keys,
        tls,
        &cfg,
    );

    // Startup discovery publishes all 40 distinct scopes.
    let initial = ask(&routes, Method::GET, OAUTH_METADATA_PATH).await;
    assert_eq!(initial.status, StatusCode::OK);
    let initial_doc: serde_json::Value =
        serde_json::from_str(&initial.body).expect("valid discovery JSON");
    let initial_scopes: Vec<&str> = initial_doc["scopes_supported"]
        .as_array()
        .expect("scopes_supported array")
        .iter()
        .map(|value| value.as_str().expect("scope string"))
        .collect();
    assert_eq!(initial_scopes.len(), 40);
    for scope in client_a_scopes.iter().chain(client_b_scopes.iter()) {
        assert!(
            initial_scopes.contains(&scope.as_str()),
            "missing startup scope {scope}"
        );
    }

    // Adding a third client with 5 more scopes via POST /admin/v1/clients
    // refreshes discovery cleanly to 45 scopes without panicking.
    let mut auth = HeaderMap::new();
    auth.insert(
        AUTHORIZATION,
        HeaderValue::from_static("Bearer iam-dev-admin-token-for-local-testing"),
    );
    auth.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let payload = serde_json::json!({
        "identifier": "client-c",
        "client_type": "native",
        "redirect_uris": ["http://127.0.0.1:5175/callback"],
        "scopes": [
            "Svc-a:scope-00",
            "svc-c:scope-41",
            "svc-c:scope-42",
            "svc-c:scope-43",
            "svc-c:scope-44"
        ],
        "audience": ["https://api.example"]
    });
    let created = admin
        .answer_with(
            Method::POST,
            "/admin/v1/clients",
            auth,
            Bytes::from(serde_json::to_vec(&payload).expect("serialize payload")),
        )
        .await;
    assert_eq!(
        created.status(),
        StatusCode::CREATED,
        "body: {}",
        String::from_utf8_lossy(
            &created
                .into_body()
                .collect()
                .await
                .expect("collect body")
                .to_bytes()
        )
    );

    let refreshed = ask(&routes, Method::GET, OAUTH_METADATA_PATH).await;
    assert_eq!(refreshed.status, StatusCode::OK);
    let refreshed_doc: serde_json::Value =
        serde_json::from_str(&refreshed.body).expect("valid discovery JSON");
    let refreshed_scopes: Vec<&str> = refreshed_doc["scopes_supported"]
        .as_array()
        .expect("scopes_supported array")
        .iter()
        .map(|value| value.as_str().expect("scope string"))
        .collect();
    assert_eq!(refreshed_scopes.len(), 45);
    assert!(refreshed_scopes.contains(&"svc-a:scope-00"));
    assert!(refreshed_scopes.contains(&"Svc-a:scope-00"));
    assert!(refreshed_scopes.contains(&"svc-c:scope-44"));
}
