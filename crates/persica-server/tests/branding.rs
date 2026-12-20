//! End-to-end and adversarial tests for `[branding]` title escaping,
//! startup-loaded bounded `/assets/override.css`, and strict CSP preservation.

mod support;

use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use carozo::{KeyDirectory, Signer, Timestamp};
use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, ORIGIN,
    REFERRER_POLICY as REFERRER_POLICY_HEADER, X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt as _;
use persica_server::composition::Adapters;
use persica_server::config::{Config, MAX_OVERRIDE_CSS_BYTES};
use persica_server::keys::FileKeys;
use persica_server::pages::{
    BrandingAssets, BrandingLoadError, CONTENT_SECURITY_POLICY as STRICT_CSP, CSS_CACHE_CONTROL,
    CSS_CONTENT_TYPE, JS_CONTENT_TYPE, NOSNIFF, OVERRIDE_CSS_PATH, PERSICA_CSS_PATH,
    REFERRER_POLICY, WEBAUTHN_CONTENT_SECURITY_POLICY, WEBAUTHN_JS_PATH,
};
use persica_server::service::Routes;
use support::TempDir;

fn fixed_clock() -> Timestamp {
    Timestamp::from_millis(1_700_000_000_000)
}

fn config_with_branding(extra_toml: &str) -> Config {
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
        );
    let combined = format!("{adjusted}\n{extra_toml}\n");
    Config::parse(Path::new("branding-test.toml"), &combined).expect("valid branding config")
}

async fn build_routes(extra_toml: &str) -> Routes {
    let cfg = config_with_branding(extra_toml);
    let branding = BrandingAssets::load(cfg.branding()).expect("branding loads");
    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("fixture keys"));
    let directory: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let adapters = Adapters::from_config(&cfg, fixed_clock).expect("adapters");
    Routes::new(&cfg, directory, signer, adapters)
        .await
        .expect("routes")
        .with_branding(branding)
}

#[tokio::test]
async fn omitted_branding_preserves_exact_csp_serves_built_in_assets_and_returns_404_for_override_css()
 {
    let routes = build_routes(
        r#"
[webauthn]
rp_id = "auth.example.test"
rp_name = "Auth"
allowed_origins = ["https://auth.example.test"]
"#,
    )
    .await;

    // 1. /assets/override.css returns 404 when unconfigured (GET and POST).
    let css_get = routes.answer(Method::GET, OVERRIDE_CSS_PATH).await;
    assert_eq!(css_get.status(), StatusCode::NOT_FOUND);
    let css_post = routes.answer(Method::POST, OVERRIDE_CSS_PATH).await;
    assert_eq!(css_post.status(), StatusCode::NOT_FOUND);

    // 2. Built-in /assets/persica.css and /assets/webauthn.js serve with hardened headers and 405 on POST.
    let mut origin_headers = HeaderMap::new();
    origin_headers.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173"));
    for (path, expected_ct) in [
        (PERSICA_CSS_PATH, CSS_CONTENT_TYPE),
        (WEBAUTHN_JS_PATH, JS_CONTENT_TYPE),
    ] {
        let resp = routes
            .answer_with(Method::GET, path, origin_headers.clone(), Bytes::new())
            .await;
        assert_eq!(resp.status(), StatusCode::OK, "{path}");
        assert_eq!(resp.headers().get(CONTENT_TYPE).unwrap(), expected_ct);
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            CSS_CACHE_CONTROL
        );
        assert_eq!(
            resp.headers().get(REFERRER_POLICY_HEADER).unwrap(),
            REFERRER_POLICY
        );
        assert_eq!(resp.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(), NOSNIFF);
        assert!(
            !resp.headers().contains_key("access-control-allow-origin"),
            "{path} must emit zero CORS headers"
        );
        let post = routes.answer(Method::POST, path).await;
        assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED, "{path}");
        assert_eq!(post.headers().get(ALLOW).unwrap(), "GET");
    }

    // 3. Sign-in page with [webauthn] configured emits WEBAUTHN_CONTENT_SECURITY_POLICY,
    //    links /assets/persica.css and /assets/webauthn.js, and omits override.css.
    let authz = routes
        .answer(
            Method::GET,
            "/oauth2/authorize?response_type=code&client_id=sample-app&redirect_uri=http://127.0.0.1:5173/callback&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
        )
        .await;
    assert_eq!(authz.status(), StatusCode::OK);
    assert_eq!(
        authz.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
        WEBAUTHN_CONTENT_SECURITY_POLICY
    );
    assert_eq!(
        authz.headers().get(REFERRER_POLICY_HEADER).unwrap(),
        REFERRER_POLICY
    );
    let html = String::from_utf8(
        authz
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("<title>Sign in</title>"), "{html}");
    assert!(
        html.contains("<link rel=\"stylesheet\" href=\"/assets/persica.css\">"),
        "{html}"
    );
    assert!(
        html.contains("<script src=\"/assets/webauthn.js\" defer></script>"),
        "{html}"
    );
    assert!(!html.contains("/assets/override.css"), "{html}");

    // 4. WebAuthn ceremony page uses static WEBAUTHN_CONTENT_SECURITY_POLICY with form-action 'self'.
    let handle = html
        .split_once("name=\"handle\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(h, _)| h.to_owned())
        .expect("handle present");
    let passkey_page = routes
        .answer(
            Method::GET,
            &format!("/oauth2/webauthn/authenticate?handle={handle}"),
        )
        .await;
    assert_eq!(passkey_page.status(), StatusCode::OK);
    assert_eq!(
        passkey_page.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
        WEBAUTHN_CONTENT_SECURITY_POLICY
    );
    assert_eq!(
        passkey_page.headers().get(REFERRER_POLICY_HEADER).unwrap(),
        REFERRER_POLICY
    );

    // 5. Without [webauthn], sign-in emits STRICT_CSP and /assets/webauthn.js returns 404.
    let no_webauthn = build_routes("").await;
    assert_eq!(
        no_webauthn
            .answer(Method::GET, WEBAUTHN_JS_PATH)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        no_webauthn
            .answer(Method::POST, WEBAUTHN_JS_PATH)
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    let no_wa_authz = no_webauthn
        .answer(
            Method::GET,
            "/oauth2/authorize?response_type=code&client_id=sample-app&redirect_uri=http://127.0.0.1:5173/callback&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
        )
        .await;
    assert_eq!(no_wa_authz.status(), StatusCode::OK);
    assert_eq!(
        no_wa_authz.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
        STRICT_CSP
    );
    assert_eq!(
        no_wa_authz.headers().get(REFERRER_POLICY_HEADER).unwrap(),
        REFERRER_POLICY
    );
}

#[tokio::test]
async fn configured_branding_escapes_xss_title_serves_css_and_updates_csp_strictly() {
    let dir = TempDir::new("branding-valid");
    let css_body = ":root { --p-accent: #0f4c81; }\nbody {\tbackground: #fff;\r\n}\n";
    let css_path = dir.write("override.css", css_body, 0o644);
    let xss_title_toml = r#"Acme <script>alert(1)</script> & \"Corp\" 'HQ'"#;

    let routes = build_routes(&format!(
        r#"
[webauthn]
rp_id = "auth.example.test"
rp_name = "Auth"
allowed_origins = ["https://auth.example.test"]

[branding]
title = "{xss_title_toml}"
override_css = "{}"
"#,
        css_path.display()
    ))
    .await;

    // 1. /assets/override.css serves startup-loaded bytes with exact security headers and zero CORS.
    let mut headers = HeaderMap::new();
    headers.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173"));
    let css_resp = routes
        .answer_with(Method::GET, OVERRIDE_CSS_PATH, headers, Bytes::new())
        .await;
    assert_eq!(css_resp.status(), StatusCode::OK);
    assert_eq!(
        css_resp.headers().get(CONTENT_TYPE).unwrap(),
        CSS_CONTENT_TYPE
    );
    assert_eq!(
        css_resp.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
        NOSNIFF
    );
    assert_eq!(
        css_resp.headers().get(REFERRER_POLICY_HEADER).unwrap(),
        REFERRER_POLICY
    );
    assert_eq!(
        css_resp.headers().get(CACHE_CONTROL).unwrap(),
        CSS_CACHE_CONTROL
    );
    assert!(
        !css_resp
            .headers()
            .contains_key("access-control-allow-origin"),
        "override.css must emit zero CORS headers"
    );
    let served_css = css_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(served_css.as_ref(), css_body.as_bytes());

    // Non-GET on configured /assets/override.css answers 405 Allow: GET.
    let css_post = routes.answer(Method::POST, OVERRIDE_CSS_PATH).await;
    assert_eq!(css_post.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(css_post.headers().get(ALLOW).unwrap(), "GET");

    // 2. Sign-in page escapes title, emits stylesheet links, and preserves static WebAuthn CSP.
    let authz = routes
        .answer(
            Method::GET,
            "/oauth2/authorize?response_type=code&client_id=sample-app&redirect_uri=http://127.0.0.1:5173/callback&scope=openid&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
        )
        .await;
    assert_eq!(authz.status(), StatusCode::OK);
    let csp = authz
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(csp, WEBAUTHN_CONTENT_SECURITY_POLICY);
    assert!(!csp.contains("unsafe-inline"));
    let html = String::from_utf8(
        authz
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(
        html.contains(
            "<title>Sign in - Acme &lt;script&gt;alert(1)&lt;/script&gt; &amp; &quot;Corp&quot; &#x27;HQ&#x27;</title>"
        ),
        "title must be HTML-escaped: {html}"
    );
    assert!(!html.contains("<script>alert(1)</script>"), "{html}");
    assert!(
        html.contains("<link rel=\"stylesheet\" href=\"/assets/persica.css\">"),
        "{html}"
    );
    assert!(
        html.contains("<link rel=\"stylesheet\" href=\"/assets/override.css\">"),
        "{html}"
    );

    // 3. Error page also receives escaped title, stylesheet links, and strict zero-JS CSP.
    let err_page = routes.answer(Method::GET, "/oauth2/authorize").await;
    assert_eq!(err_page.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        err_page.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
        STRICT_CSP
    );
    assert_eq!(
        err_page.headers().get(REFERRER_POLICY_HEADER).unwrap(),
        REFERRER_POLICY
    );
    let err_html = String::from_utf8(
        err_page
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(err_html.contains("Authorization error - Acme &lt;script&gt;"));
    assert!(err_html.contains("/assets/override.css"));

    // 4. WebAuthn ceremony page uses static WEBAUTHN_CONTENT_SECURITY_POLICY with zero inline scripts.
    let handle = html
        .split_once("name=\"handle\" value=\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(h, _)| h.to_owned())
        .expect("handle present");
    let pk_resp = routes
        .answer(
            Method::GET,
            &format!("/oauth2/webauthn/authenticate?handle={handle}"),
        )
        .await;
    assert_eq!(pk_resp.status(), StatusCode::OK);
    let pk_csp = pk_resp
        .headers()
        .get(CONTENT_SECURITY_POLICY)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(pk_csp, WEBAUTHN_CONTENT_SECURITY_POLICY);
    assert!(!pk_csp.contains("unsafe-inline"));
    let pk_html = String::from_utf8(
        pk_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec(),
    )
    .unwrap();
    assert!(pk_html.contains("<link rel=\"stylesheet\" href=\"/assets/override.css\">"));
    assert!(pk_html.contains("Sign in with a passkey - Acme &lt;script&gt;"));

    // 5. TOTP and WebAuthn HTML error pages also receive branding and strict zero-JS CSP.
    for (path, expected_status) in [
        ("/oauth2/totp/enroll", StatusCode::UNAUTHORIZED),
        ("/oauth2/webauthn/authenticate", StatusCode::BAD_REQUEST),
        ("/oauth2/webauthn/enroll", StatusCode::UNAUTHORIZED),
    ] {
        let mfa_err = routes.answer(Method::GET, path).await;
        assert_eq!(mfa_err.status(), expected_status, "path {path}");
        assert_eq!(
            mfa_err.headers().get(CONTENT_SECURITY_POLICY).unwrap(),
            STRICT_CSP,
            "path {path}"
        );
        let mfa_err_html = String::from_utf8(
            mfa_err
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(
            mfa_err_html.contains("Authorization error - Acme &lt;script&gt;"),
            "missing branded title for {path}: {mfa_err_html}"
        );
        assert!(
            mfa_err_html.contains("<link rel=\"stylesheet\" href=\"/assets/override.css\">"),
            "missing override stylesheet link for {path}: {mfa_err_html}"
        );
    }
}

#[test]
fn branding_refuses_oversized_malicious_and_control_byte_css_at_startup() {
    let dir = TempDir::new("branding-refusals");

    // Exact ceiling (32,768 bytes) succeeds.
    let exact_css = "a{color:#000}\n".repeat(MAX_OVERRIDE_CSS_BYTES / 14);
    let mut exact = exact_css;
    while exact.len() < MAX_OVERRIDE_CSS_BYTES {
        exact.push(' ');
    }
    assert_eq!(exact.len(), MAX_OVERRIDE_CSS_BYTES);
    let exact_path = dir.write("exact.css", &exact, 0o644);
    let exact_cfg = config_with_branding(&format!(
        "[branding]\noverride_css = \"{}\"\n",
        exact_path.display()
    ));
    assert!(BrandingAssets::load(exact_cfg.branding()).is_ok());

    // 32,769 bytes -> TooLarge.
    let mut oversized = exact;
    oversized.push(' ');
    let oversized_path = dir.write("oversized.css", &oversized, 0o644);
    let oversized_cfg = config_with_branding(&format!(
        "[branding]\noverride_css = \"{}\"\n",
        oversized_path.display()
    ));
    assert!(matches!(
        BrandingAssets::load(oversized_cfg.branding()),
        Err(BrandingLoadError::TooLarge {
            max_bytes: MAX_OVERRIDE_CSS_BYTES,
            ..
        })
    ));

    // Disallowed CSS constructs (mixed case).
    for (name, content, expected) in [
        (
            "import.css",
            "body {} @ImPoRt \"https://evil.example/x.css\";",
            "@import",
        ),
        (
            "url.css",
            "body { background: UrL(https://evil.example/track.png); }",
            "url(",
        ),
        (
            "image-set.css",
            "body { background-image: ImAgE-SeT(\"https://evil.example/x.png\" 1x); }",
            "image-set(",
        ),
        (
            "expr.css",
            "body { width: ExPrEsSiOn(alert(1)); }",
            "expression(",
        ),
        (
            "style-close.css",
            "body {} </StYlE><script>alert(1)</script>",
            "</style",
        ),
    ] {
        let path = dir.write(name, content, 0o644);
        let cfg = config_with_branding(&format!(
            "[branding]\noverride_css = \"{}\"\n",
            path.display()
        ));
        match BrandingAssets::load(cfg.branding()) {
            Err(BrandingLoadError::ForbiddenConstruct { construct, .. }) => {
                assert_eq!(construct, expected, "unexpected token for {name}");
            }
            other => panic!("expected ForbiddenConstruct({expected}) for {name}, got {other:?}"),
        }
    }

    // Backslash CSS escapes that attempt to smuggle disallowed constructs.
    for (name, content) in [
        (
            "escape-hex-import.css",
            "@\\69 mport \"https://evil.example/x.css\";",
        ),
        (
            "escape-slash-import.css",
            "@\\import \"https://evil.example/x.css\";",
        ),
        (
            "escape-url.css",
            "body { background: u\\rl(https://evil.example/track.png); }",
        ),
        (
            "escape-hex-url.css",
            "body { background: \\75 rl(https://evil.example/track.png); }",
        ),
        (
            "escape-expression.css",
            "body { width: e\\xpression(alert(1)); }",
        ),
    ] {
        let path = dir.write(name, content, 0o644);
        let cfg = config_with_branding(&format!(
            "[branding]\noverride_css = \"{}\"\n",
            path.display()
        ));
        let err = BrandingAssets::load(cfg.branding())
            .expect_err("backslash-escaped CSS construct must be refused");
        assert!(
            matches!(err, BrandingLoadError::ForbiddenBackslash { .. }),
            "expected ForbiddenBackslash for {name}, got {err:?}"
        );
        let rendered = err.to_string();
        assert!(rendered.contains("backslash"), "{rendered}");
        assert!(!rendered.contains("evil.example"), "{rendered}");
    }

    // Forbidden ASCII control bytes (NUL, BEL, ESC, DEL).
    for (idx, bad_byte) in [0x00_u8, 0x07, 0x1B, 0x7F].into_iter().enumerate() {
        let path = dir.path().join(format!("ctrl-{idx}.css"));
        std::fs::write(&path, [b'a', b'{', bad_byte, b'}']).expect("write ctrl css");
        let cfg = config_with_branding(&format!(
            "[branding]\noverride_css = \"{}\"\n",
            path.display()
        ));
        assert!(matches!(
            BrandingAssets::load(cfg.branding()),
            Err(BrandingLoadError::ForbiddenControlByte { .. })
        ));
    }

    // Invalid UTF-8 bytes.
    let bad_utf8 = dir.path().join("bad-utf8.css");
    std::fs::write(&bad_utf8, [0xFF_u8, 0xFE, 0xFD]).expect("write bad utf8");
    let bad_utf8_cfg = config_with_branding(&format!(
        "[branding]\noverride_css = \"{}\"\n",
        bad_utf8.display()
    ));
    assert!(matches!(
        BrandingAssets::load(bad_utf8_cfg.branding()),
        Err(BrandingLoadError::InvalidUtf8 { .. })
    ));

    // Missing file.
    let missing_cfg = config_with_branding(&format!(
        "[branding]\noverride_css = \"{}\"\n",
        dir.path().join("does-not-exist.css").display()
    ));
    assert!(matches!(
        BrandingAssets::load(missing_cfg.branding()),
        Err(BrandingLoadError::Missing { .. })
    ));
}

#[test]
fn branding_config_refuses_invalid_titles_and_unknown_keys() {
    let base = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/example.toml"
    ))
    .expect("example.toml is readable");

    let too_long = "A".repeat(129);
    for bad in [
        "[branding]\ntitle = \"\"\n".to_owned(),
        format!("[branding]\ntitle = \"{too_long}\"\n"),
        "[branding]\ntitle = \"Line1\\nLine2\"\n".to_owned(),
        "[branding]\ntitle = \"Tab\\tTitle\"\n".to_owned(),
        "[branding]\ntitle = \"Del\\u007fTitle\"\n".to_owned(),
        "[branding]\nunknown_key = true\n".to_owned(),
    ] {
        let doc = format!("{base}\n{bad}");
        assert!(
            Config::parse(Path::new("bad-branding.toml"), &doc).is_err(),
            "expected config refusal for: {bad}"
        );
    }
}
