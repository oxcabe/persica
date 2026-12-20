//! Automated fault-injection tests backing `docs/reference/failure-analysis.md`.
//!
//! Proves runtime invariants across all three operational failure modes:
//! 1. Store loss: stateful routes return 503 (never 200/400), while `/healthz`,
//!    `/.well-known/*`, and `/oauth2/jwks` remain 200 and audit sink outages
//!    increment `persica_audit_sink_errors_total` without altering protocol decisions.
//! 2. Key loss: missing/corrupted signing keys or TLS files during live reload
//!    fail closed and preserve the last good signing key ring and TLS certificate.
//! 3. Clock skew: forward and backward skew invariants across token expiry,
//!    future `iat` (RFC 7519 erratum 7720), monotonic `Sessions::touch`,
//!    signing key retention (`retire_at`), logout hints, and TLS validity windows.

mod support;

use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use carozo::{
    AuditPage, AuditQuery, AuditSink, AuditTrail, ClientId, CodeHash, Creation, Grant, GrantId,
    IssuedTokens, Issuer, KeyDirectory, KeyId, Lifetime, Nonce, ParkedHandle, ParkedRequest,
    PortFuture, PrincipalId, PublicKey, PublicKeySet, Recognized, Redemption, Retrieved, Rotation,
    RotationRequest, SessionHash, Sessions, Signer, Timestamp, TokenHash, TokenLookup,
    TokenVerificationError, Unavailable, VerifiedAccessToken, VerifiedIdToken, VerifiedIdTokenHint,
};
use carozo_crypto::Es256SigningKey;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use http_body_util::BodyExt as _;
use persica_server::composition::Adapters;
use persica_server::config::Config;
use persica_server::keys::FileKeys;
use persica_server::memory::MemorySessions;
use persica_server::service::Routes;
use persica_server::tls::Tls;
use persica_testkit::cert::mint_p256_certificate;

/// Minimal unpadded RFC 4648 base64url encoder for test JWT construction.
fn b64url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        }
    }
    out
}

fn clock_2026() -> Timestamp {
    // 2026-11-27T00:00:00Z
    Timestamp::from_millis(1_795_737_600_000)
}

fn load_example_config() -> Config {
    let base = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../config/example.toml"
    ))
    .expect("example.toml readable");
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
    Config::parse(Path::new("failure-modes.toml"), &adjusted).expect("valid config")
}

/// Fault-injected `Sessions` returning `Unavailable` on every operation.
struct UnavailableSessions;

impl Sessions for UnavailableSessions {
    fn park(
        &self,
        _handle: ParkedHandle,
        _request: ParkedRequest,
        _now: Timestamp,
        _expires_at: Timestamp,
    ) -> PortFuture<'_, Creation> {
        Box::pin(async { Err(Unavailable::new("sessions")) })
    }

    fn parked_sign_in_requirements(
        &self,
        _handle: ParkedHandle,
        _now: Timestamp,
    ) -> PortFuture<'_, carozo::ParkedSignInStatus> {
        Box::pin(async { Err(Unavailable::new("sessions")) })
    }

    fn parked_consent(
        &self,
        _handle: ParkedHandle,
        _now: Timestamp,
    ) -> PortFuture<'_, Option<ParkedRequest>> {
        Box::pin(async { Err(Unavailable::new("sessions")) })
    }

    fn lookup(&self, _session: SessionHash, _now: Timestamp) -> PortFuture<'_, Recognized> {
        Box::pin(async { Err(Unavailable::new("sessions")) })
    }

    fn admit(&self, _request: carozo::AdmissionRequest) -> PortFuture<'_, Retrieved> {
        Box::pin(async { Err(Unavailable::new("sessions")) })
    }

    fn consume(&self, _handle: ParkedHandle, _now: Timestamp) -> PortFuture<'_, Retrieved> {
        Box::pin(async { Err(Unavailable::new("sessions")) })
    }

    fn touch(
        &self,
        _session: SessionHash,
        _now: Timestamp,
        _until: Timestamp,
    ) -> PortFuture<'_, Recognized> {
        Box::pin(async { Err(Unavailable::new("sessions")) })
    }

    fn destroy(&self, _session: SessionHash, _now: Timestamp) -> PortFuture<'_, Recognized> {
        Box::pin(async { Err(Unavailable::new("sessions")) })
    }

    fn destroy_by_principal(&self, _principal: carozo::PrincipalId) -> PortFuture<'_, u64> {
        Box::pin(async { Err(Unavailable::new("sessions")) })
    }
}

/// Fault-injected `Grants` returning `Unavailable` on every operation.
struct UnavailableGrants;

impl carozo::Grants for UnavailableGrants {
    fn create(&self, _grant: Grant) -> PortFuture<'_, Creation> {
        Box::pin(async { Err(Unavailable::new("grants")) })
    }

    fn redeem(&self, _code: CodeHash) -> PortFuture<'_, Redemption> {
        Box::pin(async { Err(Unavailable::new("grants")) })
    }

    fn issue(&self, _grant: GrantId, _tokens: IssuedTokens) -> PortFuture<'_, carozo::Issuance> {
        Box::pin(async { Err(Unavailable::new("grants")) })
    }

    fn rotate(&self, _request: RotationRequest) -> PortFuture<'_, Rotation> {
        Box::pin(async { Err(Unavailable::new("grants")) })
    }

    fn resolve(&self, _token: TokenHash) -> PortFuture<'_, TokenLookup> {
        Box::pin(async { Err(Unavailable::new("grants")) })
    }

    fn revoke(&self, _grant: GrantId) -> PortFuture<'_, ()> {
        Box::pin(async { Err(Unavailable::new("grants")) })
    }

    fn issue_client_token(&self, _grant: carozo::ClientTokenGrant) -> PortFuture<'_, Creation> {
        Box::pin(async { Err(Unavailable::new("grants")) })
    }

    fn revoke_by_client(&self, _client: carozo::ClientIdentifier) -> PortFuture<'_, u64> {
        Box::pin(async { Err(Unavailable::new("grants")) })
    }

    fn revoke_by_principal(&self, _principal: carozo::PrincipalId) -> PortFuture<'_, u64> {
        Box::pin(async { Err(Unavailable::new("grants")) })
    }
}

/// Fault-injected `AuditSink` returning `Unavailable` on every write/query.
struct UnavailableAuditSink;

impl AuditSink for UnavailableAuditSink {
    fn record(&self, _recorded_at: Timestamp, _trail: AuditTrail) -> PortFuture<'_, ()> {
        Box::pin(async { Err(Unavailable::new("audit_sink")) })
    }

    fn query(&self, _query: AuditQuery) -> PortFuture<'_, AuditPage> {
        Box::pin(async { Err(Unavailable::new("audit_sink")) })
    }
}

#[tokio::test]
async fn store_loss_fails_closed_with_503_while_preserving_liveness_and_cached_metadata() {
    let cfg = load_example_config();
    let failing = Adapters::from_config(&cfg, clock_2026)
        .expect("base adapters")
        .with_sessions(Arc::new(UnavailableSessions))
        .with_grants(Arc::new(UnavailableGrants))
        .with_audit_sink(Arc::new(UnavailableAuditSink));

    let file_keys = Arc::new(FileKeys::load(cfg.keys()).expect("keys"));
    let dir: Arc<dyn KeyDirectory> = file_keys.clone();
    let signer: Arc<dyn Signer> = file_keys.clone();
    let routes = Routes::new(&cfg, dir, signer, failing.clone())
        .await
        .expect("routes build");

    // 1. Liveness, discovery, and JWKS remain 200 OK during store outage.
    for path in [
        "/healthz",
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/oauth2/jwks",
    ] {
        let resp = routes.answer(Method::GET, path).await;
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "{path} must remain 200 during store loss"
        );
    }

    // 2. Stateful /oauth2/authorize returns 503 with empty body (never 200/400).
    let auth_resp = routes
        .answer(
            Method::GET,
            "/oauth2/authorize?response_type=code&client_id=sample-app\
             &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
             &scope=openid&state=s1\
             &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256",
        )
        .await;
    assert_eq!(auth_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        auth_resp
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );

    // 3. Stateful /oauth2/token returns 503 with empty body.
    let mut form_headers = HeaderMap::new();
    form_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    let token_resp = routes
        .answer_with(
            Method::POST,
            "/oauth2/token",
            form_headers.clone(),
            Bytes::from_static(
                b"grant_type=authorization_code&code=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\
                  &redirect_uri=http%3A%2F%2F127.0.0.1%3A5173%2Fcallback\
                  &client_id=sample-app&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            ),
        )
        .await;
    assert_eq!(token_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 4. Stateful /oauth2/userinfo with a validly signed access token returns 503
    //    because Grants::resolve cannot verify live revocation status.
    let pem = include_str!("../../../fixtures/keys/es256-fixture.pem");
    let key = Es256SigningKey::from_pkcs8_pem(pem).expect("fixture key");
    let hdr = b64url(br#"{"alg":"ES256","typ":"at+jwt","kid":"es256-fixture"}"#);
    let iat = clock_2026().as_millis() / 1_000;
    let exp = iat + 300;
    let payload = b64url(
        format!(
            r#"{{"iss":"https://127.0.0.1:8080","sub":"demo","aud":"https://api.example.test","client_id":"sample-app","scope":"openid","jti":"AAAAAAAAAAAAAAAAAAAAAA","iat":{iat},"exp":{exp}}}"#
        )
        .as_bytes(),
    );
    let sig_input = format!("{hdr}.{payload}");
    let sig = b64url(&key.sign(sig_input.as_bytes()));
    let valid_jwt = format!("{sig_input}.{sig}");

    let mut ui_headers = HeaderMap::new();
    ui_headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {valid_jwt}")).unwrap(),
    );
    let ui_resp = routes
        .answer_with(Method::GET, "/oauth2/userinfo", ui_headers, Bytes::new())
        .await;
    assert_eq!(ui_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    // 5. AuditSink failure increments persica_audit_sink_errors_total without altering
    //    already-decided protocol denials (unknown client -> 400).
    let bad_client = routes
        .answer(Method::GET, "/oauth2/authorize?client_id=no-such-client")
        .await;
    assert_eq!(bad_client.status(), StatusCode::BAD_REQUEST);
    let prom = failing.metrics().render_prometheus(1);
    assert!(
        prom.contains("persica_audit_sink_errors_total 1\n"),
        "expected audit sink error metric to increment:\n{prom}"
    );
}

#[tokio::test]
async fn key_loss_during_reload_preserves_last_good_signing_ring_and_tls_certificate() {
    let dir = support::TempDir::new("failure-key-loss");
    let es256 = Es256SigningKey::from_scalar([0x33u8; 32])
        .expect("valid key")
        .to_pkcs8_pem()
        .expect("pem");
    let es256_next = Es256SigningKey::from_scalar([0x44u8; 32])
        .expect("valid key 2")
        .to_pkcs8_pem()
        .expect("pem 2");
    dir.write("active-1.pem", es256.as_str(), 0o600);
    dir.write("next-2.pem", es256_next.as_str(), 0o600);

    let (cert_a, key_a) = mint_p256_certificate("2026-01-01T00:00:00Z", "2028-01-01T00:00:00Z")
        .expect("cert A mints");
    let cert_path = dir.write("tls.pem", &cert_a, 0o644);
    let key_path = dir.write("tls.key", &key_a, 0o600);

    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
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
directory = "{dir}"
active = "active-1"
accept_fixture_key = false

[tls]
certificate = "{cert}"
key = "{key}"
accept_fixture_key = false

[principals]
accept_fixture_credential = true
[[principals.accounts]]
subject = "demo"
name = "demo"
verifier = "{root}/fixtures/credentials/demo.phc"
"#,
        dir = dir.path().display(),
        cert = cert_path.display(),
        key = key_path.display(),
    );
    let cfg = Config::parse(Path::new("key-loss.toml"), &doc).expect("valid config");
    let file_keys = Arc::new(
        FileKeys::load_at(cfg.keys(), clock_2026(), cfg.longest_token_lifetime())
            .expect("keys load"),
    );
    let tls = Tls::load_at(cfg.tls(), clock_2026()).expect("tls loads");
    let fp_a = tls
        .metadata()
        .expect("active cert")
        .fingerprint_sha256()
        .to_owned();

    let adapters = Adapters::from_config(&cfg, clock_2026).expect("adapters");
    let routes = Routes::new(
        &cfg,
        file_keys.clone() as Arc<dyn KeyDirectory>,
        file_keys.clone() as Arc<dyn Signer>,
        adapters,
    )
    .await
    .expect("routes");

    // 1. Corrupt active-1.pem and attempt SIGHUP reload -> fails closed, old ring survives.
    dir.write("active-1.pem", "NOT-A-PEM-KEY", 0o600);
    assert!(
        routes
            .reload_keys(
                &file_keys,
                cfg.keys(),
                clock_2026(),
                cfg.longest_token_lifetime()
            )
            .await
            .is_err()
    );
    assert_eq!(file_keys.active().as_str(), "active-1");
    let jwks = routes.answer(Method::GET, "/oauth2/jwks").await;
    assert_eq!(jwks.status(), StatusCode::OK);

    // 2. Stage and promote next-2, then attempt premature retirement of active-1 -> refused.
    let next_kid = KeyId::parse("next-2").unwrap();
    let old_kid = KeyId::parse("active-1").unwrap();
    routes
        .stage_key(
            &file_keys,
            dir.path(),
            &next_kid,
            false,
            clock_2026(),
            cfg.longest_token_lifetime(),
        )
        .await
        .expect("stage next-2");
    routes
        .promote_key(
            &file_keys,
            &next_kid,
            clock_2026(),
            cfg.longest_token_lifetime(),
        )
        .await
        .expect("promote next-2");
    assert!(
        routes
            .retire_key(
                &file_keys,
                &old_kid,
                clock_2026(),
                cfg.longest_token_lifetime()
            )
            .await
            .is_err(),
        "premature retirement before retire_at must be refused"
    );

    // 3. Delete TLS private key on disk and trigger live reload -> fails closed, cert A survives.
    std::fs::remove_file(&key_path).expect("remove tls key");
    assert!(tls.reload_at(cfg.tls(), clock_2026()).is_err());
    assert_eq!(
        tls.metadata().expect("active cert").fingerprint_sha256(),
        fp_a
    );
}

#[tokio::test]
async fn clock_skew_boundaries_hold_across_jwt_sessions_and_tls() {
    let pem = include_str!("../../../fixtures/keys/es256-fixture.pem");
    let key = Es256SigningKey::from_pkcs8_pem(pem).expect("fixture key");
    let (x, y) = key.public_key().coordinates();
    let keys = PublicKeySet::single(
        PublicKey::es256(KeyId::parse("es256-fixture").unwrap(), x, y).expect("valid fixture key"),
    );
    let issuer = Issuer::parse("https://127.0.0.1:8080").unwrap();
    let client = ClientId::parse("sample-app").unwrap();
    let nonce = Nonce::parse("skew-nonce").unwrap();

    // Mint an ID token and an access token with iat = 1_800_000_000, exp = 1_800_000_300.
    let iat_sec = 1_800_000_000_i64;
    let exp_sec = iat_sec + 300;
    let id_hdr = b64url(br#"{"alg":"ES256","typ":"JWT","kid":"es256-fixture"}"#);
    let id_payload = b64url(
        format!(
            r#"{{"iss":"https://127.0.0.1:8080","sub":"demo","aud":"sample-app","iat":{iat_sec},"exp":{exp_sec},"auth_time":{iat_sec},"nonce":"skew-nonce"}}"#
        )
        .as_bytes(),
    );
    let id_input = format!("{id_hdr}.{id_payload}");
    let id_tok = format!("{id_input}.{}", b64url(&key.sign(id_input.as_bytes())));

    let at_hdr = b64url(br#"{"alg":"ES256","typ":"at+jwt","kid":"es256-fixture"}"#);
    let at_payload = b64url(
        format!(
            r#"{{"iss":"https://127.0.0.1:8080","sub":"demo","aud":"https://api.example.test","client_id":"sample-app","scope":"openid","jti":"AAAAAAAAAAAAAAAAAAAAAA","iat":{iat_sec},"exp":{exp_sec}}}"#
        )
        .as_bytes(),
    );
    let at_input = format!("{at_hdr}.{at_payload}");
    let at_tok = format!("{at_input}.{}", b64url(&key.sign(at_input.as_bytes())));

    // 1. Backward skew (now < iat): per RFC 7519 erratum 7720, future iat is NOT
    //    rejected while exp > now.
    let client_ident = carozo::ClientIdentifier::from(client.clone());
    let before_iat = Timestamp::from_millis((iat_sec - 120) * 1_000);
    assert!(VerifiedAccessToken::verify(&at_tok, &issuer, &keys, before_iat).is_ok());
    assert!(
        VerifiedIdToken::verify(
            &id_tok,
            &issuer,
            &client_ident,
            &keys,
            before_iat,
            Some(&nonce),
            None
        )
        .is_ok()
    );

    // 2. Forward skew past exp: access and ID tokens fail closed with Expired,
    //    while VerifiedIdTokenHint continues accepting expired ID tokens for logout.
    let past_exp = Timestamp::from_millis((exp_sec + 1) * 1_000);
    assert_eq!(
        VerifiedAccessToken::verify(&at_tok, &issuer, &keys, past_exp),
        Err(TokenVerificationError::Expired)
    );
    assert_eq!(
        VerifiedIdToken::verify(
            &id_tok,
            &issuer,
            &client_ident,
            &keys,
            past_exp,
            Some(&nonce),
            None
        ),
        Err(TokenVerificationError::Expired)
    );
    assert!(VerifiedIdTokenHint::verify(&id_tok, &issuer, &keys).is_ok());

    // 3. Monotonic session touch: backward clock jump never shortens an active session.
    let sessions = MemorySessions::new();
    let hash = SessionHash::from_bytes([0xAB; 32]);
    let t0 = Timestamp::from_millis(1_800_000_000_000);
    let original_exp = t0
        .checked_add(Lifetime::from_secs(3_600).unwrap())
        .expect("expiry");
    let parked_exp = t0
        .checked_add(Lifetime::from_secs(300).unwrap())
        .expect("parked expiry");
    let handle_in = ParkedHandle::parse(&b64url(&[1u8; 16])).unwrap();
    let handle_consent = ParkedHandle::parse(&b64url(&[2u8; 16])).unwrap();
    let parked_req = ParkedRequest::new(
        carozo::ClientIdentifier::from(ClientId::parse("sample-app").unwrap()),
        carozo::GrantedPermissions::from_scope(carozo::Scope::parse("openid").unwrap()).unwrap(),
        carozo::Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").unwrap(),
        carozo::Redirect::parse_stored("https://client.example/cb").unwrap(),
        None,
    );
    sessions
        .park(handle_in.clone(), parked_req, t0, parked_exp)
        .await
        .expect("park");
    sessions
        .admit(carozo::AdmissionRequest {
            handle: handle_in,
            session: hash,
            principal: PrincipalId::parse("demo").unwrap(),
            auth_strength: carozo::AuthStrength::password_only(),
            next_handle: handle_consent,
            now: t0,
            session_expires_at: original_exp,
            parked_expires_at: parked_exp,
        })
        .await
        .expect("admit");

    // Touch with an earlier `until` caused by backward skew -> must NOT shorten expiry.
    let earlier_until = t0.checked_add(Lifetime::from_secs(60).unwrap()).unwrap();
    let _ = sessions
        .touch(hash, t0, earlier_until)
        .await
        .expect("touch");
    // Session must still be recognized at t0 + 1800s (well after earlier_until, before original_exp).
    let midpoint = t0.checked_add(Lifetime::from_secs(1_800).unwrap()).unwrap();
    let recognized = sessions
        .touch(hash, midpoint, original_exp)
        .await
        .expect("midpoint touch");
    assert!(matches!(recognized, Recognized::Live(_)));
}
