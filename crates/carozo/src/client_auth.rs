//! Client authentication for the token, revocation, introspection, and pushed
//! authorization endpoints.
//!
//! Confidential clients authenticate through either `private_key_jwt` (RFC
//! 7523 and RFC 10070, preferred) or HTTP `Authorization: Basic` (RFC 6749
//! section 2.3.1, verified in constant time against [`ClientSecretHash`]).
//! Public clients identify themselves with the `client_id` form parameter on
//! endpoints that admit public clients and are refused on endpoints that
//! require confidential authentication.
//!
//! # Security invariant
//!
//! Multiple authentication methods in one request (such as `client_secret` in
//! the form body, combining `Authorization: Basic` with `client_assertion`, or
//! a form `client_id` that disagrees with the authenticated credential) are
//! always refused with `invalid_client`. `private_key_jwt` assertions enforce
//! RFC 10070 strict issuer-only `aud` matching and atomic single-use `jti`
//! replay tracking. Unknown clients on Basic authentication run the same
//! SHA-256 and constant-time comparison work as known clients, and decoded
//! secret buffers erase themselves on drop.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use zeroize::Zeroizing;

use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::caps::ClientAuthCaps;
use crate::client::{
    Client, ClientAuth, ClientId, ClientIdentifier, ClientSecretHash, ClientStatus,
};
use crate::digest::ReplayJtiHash;
use crate::fault::Fault;
use crate::grant::{ReplayJtiKind, ReplayOutcome};
use crate::jwt::{self, VerifiedClientAssertion};
use crate::mtls::PresentedClientCert;
use crate::outcome::{ErrorCode, ProtocolError};
use crate::secret::Secret;
use crate::time::Timestamp;
use crate::token::CLIENT_ID_FIELD;
use crate::wire::{Form, WireError, decode_form_component};

/// The form field that carries a client secret in `client_secret_post`.
///
/// This server never accepts `client_secret_post`, so any request carrying
/// `client_secret` in the form body is refused with `invalid_client`.
pub(crate) const CLIENT_SECRET_FIELD: &str = "client_secret";

/// The form field that carries the assertion type URI (RFC 7521 section 4.2).
pub const CLIENT_ASSERTION_TYPE_FIELD: &str = "client_assertion_type";

/// The form field that carries a compact `private_key_jwt` assertion (RFC 7521
/// section 4.2).
pub const CLIENT_ASSERTION_FIELD: &str = "client_assertion";

/// The RFC 7523 section 2.2 `client_assertion_type` value for JWT bearer
/// client authentication.
pub const CLIENT_ASSERTION_TYPE_JWT_BEARER: &str =
    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Maximum accepted byte length of an `Authorization` header value.
const MAX_AUTH_HEADER_LENGTH: usize = 1024;

/// Maximum accepted byte length of a decoded client secret.
const MAX_CLIENT_SECRET_LENGTH: usize = 512;

/// The denial returned when client authentication fails or is unsupported.
const INVALID_CLIENT: ProtocolError = ProtocolError::new(ErrorCode::InvalidClient);

/// The denial returned when a required unauthenticated client identifier is
/// absent or malformed.
const INVALID_REQUEST: ProtocolError = ProtocolError::new(ErrorCode::InvalidRequest);

/// Fixed dummy verifier material hashed when a Basic credential names an
/// unknown, public, or `private_key_jwt` client so verification performs
/// uniform work.
const DUMMY_SECRET_BYTES: &[u8] = b"carozo-dummy-client-secret-parity";

/// Whether an endpoint requires confidential client authentication or also
/// admits public clients identified by `client_id`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientAuthPolicy {
    /// Admit public clients via form `client_id` and confidential clients via
    /// `private_key_jwt` or HTTP Basic.
    PublicOrConfidential,
    /// Require confidential client authentication (`private_key_jwt` or HTTP
    /// Basic).
    ConfidentialOnly,
}

/// Internal alias kept concise inside crate modules.
pub(crate) use ClientAuthPolicy as AuthPolicy;

/// The closed outcome of client authentication.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientAuthOutcome {
    /// The caller authenticated as this registered client.
    Authenticated(Box<Client>),
    /// The caller failed authentication or omitted a required identifier.
    Denied(ProtocolError),
}

/// Parses a form body and authenticates the calling client according to
/// `policy`.
///
/// # Security invariant
///
/// Enforces single-method client authentication, constant-time Basic secret
/// verification, RFC 10070 issuer-only `private_key_jwt` audience matching,
/// and atomic single-use `jti` replay tracking.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `client_lookup` or
/// `replay_store` when the corresponding capability cannot be reached.
pub async fn authenticate_client(
    caps: &ClientAuthCaps<'_>,
    auth_header: Option<&str>,
    body: &str,
    policy: ClientAuthPolicy,
) -> Result<Decision<Client>, Fault> {
    let form = match Form::parse(body) {
        Ok(form) => form,
        Err(_) => return Ok(Decision::denied(INVALID_REQUEST, AuditTrail::empty())),
    };
    let mut audit = AuditTrail::empty();
    match authenticate(caps, auth_header, &form, policy, &mut audit).await? {
        ClientAuthOutcome::Authenticated(client) => Ok(Decision::granted(*client, audit)),
        ClientAuthOutcome::Denied(error) => Ok(Decision::denied(error, audit)),
    }
}

/// Checks that `client` is active and not expired at `now`, emitting the
/// matching audit event when refused.
pub(crate) fn ensure_client_usable(
    client: &Client,
    now: Timestamp,
    audit: &mut AuditTrail,
) -> bool {
    if client.lifecycle().is_usable_at(now) {
        return true;
    }
    if client.lifecycle().status() == ClientStatus::Suspended {
        audit.push(AuditEvent::client_refused());
    } else {
        audit.push(AuditEvent::client_expired_rejected(client.id()));
    }
    false
}

/// Authenticates the calling client for one already-parsed form request.
///
/// # Security invariant
///
/// Enforces RFC 6749 section 2.3 (single authentication method), constant-time
/// secret verification, RFC 7523 and RFC 10070 `private_key_jwt` verification
/// with single-use `jti` consumption, RFC 8705 mutual TLS (`tls_client_auth`
/// and `self_signed_tls_client_auth`), client lifecycle usability checks, and
/// closed audit emission.
pub(crate) async fn authenticate(
    caps: &ClientAuthCaps<'_>,
    auth_header: Option<&str>,
    form: &Form<'_>,
    policy: AuthPolicy,
    audit: &mut AuditTrail,
) -> Result<ClientAuthOutcome, Fault> {
    // Reject `client_secret_post` and multiple authentication methods per
    // RFC 6749 section 2.3.
    if form.value(CLIENT_SECRET_FIELD).is_some() {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    }

    let assertion = form.value(CLIENT_ASSERTION_FIELD);
    let assertion_type = form.value(CLIENT_ASSERTION_TYPE_FIELD);
    let has_assertion_fields = assertion.is_some() || assertion_type.is_some();

    if auth_header.is_some() && has_assertion_fields {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    }

    if let Some(raw_header) = auth_header {
        return authenticate_basic(caps, raw_header, form, audit).await;
    }

    if has_assertion_fields {
        return authenticate_private_key_jwt(caps, assertion_type, assertion, form, audit).await;
    }

    // No HTTP Basic header and no `client_assertion` parameter: resolve
    // `client_id` to handle mutual TLS authentication (`tls_client_auth` /
    // `self_signed_tls_client_auth`) or public clients when allowed by policy.
    let Some(raw_client) = form.value(CLIENT_ID_FIELD) else {
        return match policy {
            AuthPolicy::ConfidentialOnly => {
                audit.push(AuditEvent::client_auth_failed());
                Ok(ClientAuthOutcome::Denied(INVALID_CLIENT))
            }
            AuthPolicy::PublicOrConfidential => Ok(ClientAuthOutcome::Denied(INVALID_REQUEST)),
        };
    };
    let Ok(client_id) = ClientIdentifier::parse_protocol(raw_client) else {
        return match policy {
            AuthPolicy::ConfidentialOnly => {
                audit.push(AuditEvent::client_auth_failed());
                Ok(ClientAuthOutcome::Denied(INVALID_CLIENT))
            }
            AuthPolicy::PublicOrConfidential => Ok(ClientAuthOutcome::Denied(INVALID_REQUEST)),
        };
    };

    let Some(client) = crate::cimd::resolve_client(
        caps.issuer,
        caps.clients,
        caps.client_metadata,
        &client_id,
        caps.now,
        audit,
    )
    .await?
    else {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    };

    Ok(authenticate_loaded(
        client,
        caps.now,
        caps.presented_cert,
        policy,
        audit,
    ))
}

/// Authenticates an already-loaded client when the request carries neither
/// HTTP Basic credentials nor a `client_assertion` parameter.
///
/// # Security invariant
///
/// Enforces RFC 8705 mutual TLS (`tls_client_auth` and
/// `self_signed_tls_client_auth`), public-client policy boundaries, client
/// lifecycle usability checks, and closed audit emission without performing a
/// second [`crate::ClientLookup::find`] lookup.
pub(crate) fn authenticate_loaded(
    client: Client,
    now: Timestamp,
    presented_cert: Option<&PresentedClientCert>,
    policy: AuthPolicy,
    audit: &mut AuditTrail,
) -> ClientAuthOutcome {
    match client.auth() {
        ClientAuth::TlsClientAuth(subject) => {
            let matched = presented_cert.is_some_and(|cert| {
                !cert.is_expired_at(now) && cert.matches_tls_client_auth(subject)
            });
            if !matched {
                audit.push(AuditEvent::mtls_client_auth_failed());
                audit.push(AuditEvent::client_auth_failed());
                return ClientAuthOutcome::Denied(INVALID_CLIENT);
            }
            if !ensure_client_usable(&client, now, audit) {
                return ClientAuthOutcome::Denied(INVALID_CLIENT);
            }
            audit.push(AuditEvent::client_authenticated(&client));
            ClientAuthOutcome::Authenticated(Box::new(client))
        }
        ClientAuth::SelfSignedTlsClientAuth(thumbprints) => {
            let matched = presented_cert.is_some_and(|cert| {
                !cert.is_expired_at(now) && thumbprints.contains(&cert.thumbprint())
            });
            if !matched {
                audit.push(AuditEvent::mtls_client_auth_failed());
                audit.push(AuditEvent::client_auth_failed());
                return ClientAuthOutcome::Denied(INVALID_CLIENT);
            }
            if !ensure_client_usable(&client, now, audit) {
                return ClientAuthOutcome::Denied(INVALID_CLIENT);
            }
            audit.push(AuditEvent::client_authenticated(&client));
            ClientAuthOutcome::Authenticated(Box::new(client))
        }
        ClientAuth::None => match policy {
            AuthPolicy::ConfidentialOnly => {
                audit.push(AuditEvent::client_auth_failed());
                ClientAuthOutcome::Denied(INVALID_CLIENT)
            }
            AuthPolicy::PublicOrConfidential => {
                if !ensure_client_usable(&client, now, audit) {
                    return ClientAuthOutcome::Denied(INVALID_CLIENT);
                }
                ClientAuthOutcome::Authenticated(Box::new(client))
            }
        },
        ClientAuth::SecretBasic(_) | ClientAuth::PrivateKeyJwt(_) | ClientAuth::FederatedJwt(_) => {
            audit.push(AuditEvent::client_auth_failed());
            ClientAuthOutcome::Denied(INVALID_CLIENT)
        }
    }
}

/// Authenticates a confidential client using HTTP `Authorization: Basic`.
async fn authenticate_basic(
    caps: &ClientAuthCaps<'_>,
    raw_header: &str,
    form: &Form<'_>,
    audit: &mut AuditTrail,
) -> Result<ClientAuthOutcome, Fault> {
    let Some((client_id, secret)) = parse_basic_header(raw_header) else {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    };

    let registered = caps
        .clients
        .find(client_id)
        .await
        .map_err(|_| Fault::unavailable("client_lookup"))?;

    let dummy = ClientSecretHash::from_secret_bytes(DUMMY_SECRET_BYTES);
    let Some(client) = registered else {
        let _ = dummy.matches(&secret);
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    };

    let verified = match client.auth() {
        ClientAuth::SecretBasic(expected) => expected.matches(&secret),
        ClientAuth::None
        | ClientAuth::PrivateKeyJwt(_)
        | ClientAuth::TlsClientAuth(_)
        | ClientAuth::SelfSignedTlsClientAuth(_)
        | ClientAuth::FederatedJwt(_) => {
            let _ = dummy.matches(&secret);
            false
        }
    };
    if !verified {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    }

    // If the client also supplied `client_id` in the form body, require it
    // to match the authenticated Basic credential exactly.
    if let Some(form_client) = form.value(CLIENT_ID_FIELD)
        && form_client != client.id().as_str()
    {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    }

    if !ensure_client_usable(&client, caps.now, audit) {
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    }

    audit.push(AuditEvent::client_authenticated(&client));
    Ok(ClientAuthOutcome::Authenticated(Box::new(client)))
}

/// Authenticates a confidential client using RFC 7523 and RFC 10070
/// `private_key_jwt` assertions with single-use `jti` replay protection.
async fn authenticate_private_key_jwt(
    caps: &ClientAuthCaps<'_>,
    assertion_type: Option<&str>,
    assertion: Option<&str>,
    form: &Form<'_>,
    audit: &mut AuditTrail,
) -> Result<ClientAuthOutcome, Fault> {
    if assertion_type != Some(CLIENT_ASSERTION_TYPE_JWT_BEARER) {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    }
    let Some(compact) = assertion else {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    };

    // RFC 7521 section 4.2 permits omitting the `client_id` form parameter
    // when `client_assertion` identifies the client in `sub`. When `client_id`
    // is present, it must match `sub` exactly.
    let Ok(subject_client_id) = jwt::extract_unverified_client_assertion_subject(compact) else {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    };
    if let Some(form_client) = form.value(CLIENT_ID_FIELD)
        && form_client != subject_client_id.as_str()
    {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    }

    let Some(client) = crate::cimd::resolve_client(
        caps.issuer,
        caps.clients,
        caps.client_metadata,
        &subject_client_id,
        caps.now,
        audit,
    )
    .await?
    else {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    };

    let ClientAuth::PrivateKeyJwt(keys) = client.auth() else {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    };

    let Ok(verified) =
        VerifiedClientAssertion::verify(compact, client.id(), caps.issuer, keys, caps.now)
    else {
        audit.push(AuditEvent::client_auth_failed());
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    };

    if !ensure_client_usable(&client, caps.now, audit) {
        return Ok(ClientAuthOutcome::Denied(INVALID_CLIENT));
    }

    let digest = ReplayJtiHash::for_client_assertion(client.id(), verified.jti());
    let replay = caps
        .replay
        .consume_replay_jti(
            ReplayJtiKind::ClientAssertion,
            digest,
            caps.now,
            verified.expires_at(),
        )
        .await
        .map_err(|_| Fault::unavailable("replay_store"))?;

    match replay {
        ReplayOutcome::Accepted => {
            audit.push(AuditEvent::client_authenticated(&client));
            Ok(ClientAuthOutcome::Authenticated(Box::new(client)))
        }
        ReplayOutcome::Replayed => {
            audit.push(AuditEvent::client_assertion_replayed(client.id()));
            Ok(ClientAuthOutcome::Denied(INVALID_CLIENT))
        }
    }
}

/// Parses an HTTP `Authorization: Basic <base64>` header according to RFC 6749
/// section 2.3.1.
///
/// Both the username (`client_id`) and password (`client_secret`) are decoded
/// using `application/x-www-form-urlencoded` rules before validation.
fn parse_basic_header(header: &str) -> Option<(ClientId, Secret<String>)> {
    if header.len() > MAX_AUTH_HEADER_LENGTH {
        return None;
    }
    let (scheme, rest) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let encoded = rest.trim_start_matches(' ');
    if encoded.is_empty() || encoded.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return None;
    }
    let decoded_bytes = STANDARD.decode(encoded).ok()?;
    let decoded_str = match String::from_utf8(decoded_bytes) {
        Ok(text) => text,
        Err(error) => {
            let _zeroize_on_drop = Zeroizing::new(error.into_bytes());
            return None;
        }
    };
    let decoded = Secret::new(decoded_str);
    let (raw_id, raw_secret) = decoded.expose().split_once(':')?;
    let id_text =
        decode_form_component(raw_id, MAX_AUTH_HEADER_LENGTH, WireError::ValueTooLong).ok()?;
    let client_id = ClientId::parse(&id_text).ok()?;
    let secret_cow =
        decode_form_component(raw_secret, MAX_AUTH_HEADER_LENGTH, WireError::ValueTooLong).ok()?;
    let secret = Secret::new(secret_cow.into_owned());
    if secret.expose().is_empty() || secret.expose().len() > MAX_CLIENT_SECRET_LENGTH {
        return None;
    }
    Some((client_id, secret))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audience::Audience;
    use crate::client::{ClientSpec, ClientType};
    use crate::issuer::Issuer;
    use crate::key::{ClientPublicKeySet, KeyId, PublicKey};
    use crate::redirect::RegisteredRedirects;
    use crate::scope::Scope;
    use crate::test_support::{FixtureClients, FixtureGrants, block_on};
    use crate::time::Timestamp;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    const NOW: i64 = 1_700_000_000_000;

    fn public_client(id: &str) -> Client {
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        Client::new(
            ClientId::parse(id).unwrap(),
            redirects,
            Scope::parse("example:read").unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
        )
    }

    fn confidential_client(id: &str, secret: &str) -> Client {
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let mut spec = ClientSpec::interactive(
            ClientId::parse(id).unwrap(),
            redirects,
            Scope::parse("example:read").unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
        );
        spec.auth = ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(secret.as_bytes()));
        Client::build(spec).unwrap()
    }

    fn basic(id: &str, secret: &str) -> String {
        format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
    }

    fn sign_es256(
        key: &carozo_crypto::Es256SigningKey,
        kid: &str,
        client_id: &str,
        aud: &str,
        jti: &str,
        exp: i64,
    ) -> String {
        let header =
            format!(r#"{{"alg":"ES256","typ":"client-authentication+jwt","kid":"{kid}"}}"#);
        let payload = format!(
            r#"{{"iss":"{client_id}","sub":"{client_id}","aud":"{aud}","jti":"{jti}","exp":{exp}}}"#
        );
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(payload.as_bytes())
        );
        let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
        format!("{input}.{sig}")
    }

    #[test]
    fn basic_header_decodes_form_encoded_credentials_per_rfc_6749() {
        let header = format!("Basic {}", STANDARD.encode("sample-app:sec%3Aret+key"));
        let (id, secret) = parse_basic_header(&header).expect("valid basic header");
        assert_eq!(id.as_str(), "sample-app");
        assert_eq!(secret.expose(), "sec:ret key");

        let lower = format!("basic {}", STANDARD.encode("sample-app:secret"));
        let (id, secret) = parse_basic_header(&lower).expect("case-insensitive scheme");
        assert_eq!(id.as_str(), "sample-app");
        assert_eq!(secret.expose(), "secret");
    }

    #[test]
    fn malformed_basic_headers_are_refused() {
        for bad in [
            "",
            "Bearer abc",
            "Basic ",
            "Basic not-base64!!!",
            &format!("Basic {}", STANDARD.encode("no-colon")),
            &format!("Basic {}", STANDARD.encode("sample-app:")),
            &format!("Basic {}", STANDARD.encode(":secret")),
            &format!("Basic {}", STANDARD.encode("sample-app:%ZZ")),
            &format!("Basic {}", STANDARD.encode("bad id:secret")),
        ] {
            assert!(parse_basic_header(bad).is_none(), "expected failure: {bad}");
        }
    }

    #[test]
    fn confidential_and_public_authentication_enforce_method_rules() {
        let secret = "confidential-secret-value";
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let clients = FixtureClients::new(vec![
            public_client("public-app"),
            confidential_client("conf-app", secret),
        ]);
        let grants = FixtureGrants::new();
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = ClientAuthCaps {
            now: Timestamp::from_millis(NOW),
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            replay: &grants,
            presented_cert: None,
        };
        let empty_form = Form::parse("grant_type=refresh_token").unwrap();

        // Valid confidential Basic succeeds and emits ClientAuthenticated.
        let mut audit = AuditTrail::empty();
        let outcome = block_on(authenticate(
            &caps,
            Some(&basic("conf-app", secret)),
            &empty_form,
            AuthPolicy::PublicOrConfidential,
            &mut audit,
        ))
        .unwrap();
        assert!(
            matches!(outcome, ClientAuthOutcome::Authenticated(ref c) if c.id().as_str() == "conf-app")
        );
        assert_eq!(
            audit.events(),
            [AuditEvent::client_authenticated(&confidential_client(
                "conf-app", secret
            ))]
        );

        // Wrong secret fails with InvalidClient.
        let mut audit = AuditTrail::empty();
        let outcome = block_on(authenticate(
            &caps,
            Some(&basic("conf-app", "wrong-secret")),
            &empty_form,
            AuthPolicy::PublicOrConfidential,
            &mut audit,
        ))
        .unwrap();
        assert_eq!(outcome, ClientAuthOutcome::Denied(INVALID_CLIENT));
        assert_eq!(audit.events(), [AuditEvent::client_auth_failed()]);

        // Confidential client without Basic is refused.
        let form = Form::parse("grant_type=refresh_token&client_id=conf-app").unwrap();
        let mut audit = AuditTrail::empty();
        let outcome = block_on(authenticate(
            &caps,
            None,
            &form,
            AuthPolicy::PublicOrConfidential,
            &mut audit,
        ))
        .unwrap();
        assert_eq!(outcome, ClientAuthOutcome::Denied(INVALID_CLIENT));

        // Public client cannot use Basic auth.
        let mut audit = AuditTrail::empty();
        let outcome = block_on(authenticate(
            &caps,
            Some(&basic("public-app", "anything")),
            &empty_form,
            AuthPolicy::PublicOrConfidential,
            &mut audit,
        ))
        .unwrap();
        assert_eq!(outcome, ClientAuthOutcome::Denied(INVALID_CLIENT));

        // Public client cannot pass ConfidentialOnly policy.
        let form = Form::parse("client_id=public-app").unwrap();
        let mut audit = AuditTrail::empty();
        let outcome = block_on(authenticate(
            &caps,
            None,
            &form,
            AuthPolicy::ConfidentialOnly,
            &mut audit,
        ))
        .unwrap();
        assert_eq!(outcome, ClientAuthOutcome::Denied(INVALID_CLIENT));

        // client_secret in form body is always refused even with valid Basic.
        let form =
            Form::parse("client_id=conf-app&client_secret=confidential-secret-value").unwrap();
        let mut audit = AuditTrail::empty();
        let outcome = block_on(authenticate(
            &caps,
            Some(&basic("conf-app", secret)),
            &form,
            AuthPolicy::PublicOrConfidential,
            &mut audit,
        ))
        .unwrap();
        assert_eq!(outcome, ClientAuthOutcome::Denied(INVALID_CLIENT));

        // Form client_id mismatching Basic client_id is refused.
        let form = Form::parse("client_id=public-app").unwrap();
        let mut audit = AuditTrail::empty();
        let outcome = block_on(authenticate(
            &caps,
            Some(&basic("conf-app", secret)),
            &form,
            AuthPolicy::PublicOrConfidential,
            &mut audit,
        ))
        .unwrap();
        assert_eq!(outcome, ClientAuthOutcome::Denied(INVALID_CLIENT));
    }

    #[test]
    fn private_key_jwt_authenticates_enforces_replay_and_rejects_dual_auth() {
        let es_key = carozo_crypto::Es256SigningKey::from_scalar([23u8; 32]).unwrap();
        let (x, y) = es_key.public_key().coordinates();
        let jwks = ClientPublicKeySet::new(vec![
            PublicKey::es256(KeyId::parse("svc-k1").unwrap(), x, y).unwrap(),
        ])
        .unwrap();
        let svc = Client::build(ClientSpec::service(
            ClientId::parse("billing-svc").unwrap(),
            Scope::parse("billing:write").unwrap(),
            Audience::parse(&["https://billing.example.test"]).unwrap(),
            ClientAuth::PrivateKeyJwt(jwks),
        ))
        .unwrap();

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let clients = FixtureClients::new(vec![svc.clone()]);
        let grants = FixtureGrants::new();
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = ClientAuthCaps {
            now: Timestamp::from_millis(NOW),
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            replay: &grants,
            presented_cert: None,
        };

        let assertion = sign_es256(
            &es_key,
            "svc-k1",
            "billing-svc",
            "https://issuer.example",
            "jti-unique-1",
            1_700_000_120,
        );
        let body = format!(
            "client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={assertion}"
        );

        // First use succeeds without form client_id.
        let decision = block_on(authenticate_client(
            &caps,
            None,
            &body,
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(decision.outcome.granted(), Some(svc.clone()));
        assert_eq!(
            decision.audit.events(),
            [AuditEvent::client_authenticated(&svc)]
        );

        // Replaying the exact same assertion is refused with ClientAssertionReplayed.
        let replay = block_on(authenticate_client(
            &caps,
            None,
            &body,
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(replay.outcome.denial(), Some(INVALID_CLIENT));
        assert_eq!(
            replay.audit.events(),
            [AuditEvent::client_assertion_replayed(svc.id())]
        );

        // Matching form client_id succeeds with fresh jti; mismatched client_id fails.
        let fresh = sign_es256(
            &es_key,
            "svc-k1",
            "billing-svc",
            "https://issuer.example",
            "jti-unique-2",
            1_700_000_120,
        );
        let mismatch_body = format!(
            "client_id=other-svc&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={fresh}"
        );
        let denied = block_on(authenticate_client(
            &caps,
            None,
            &mismatch_body,
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(denied.outcome.denial(), Some(INVALID_CLIENT));

        let matching_body = format!(
            "client_id=billing-svc&client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={fresh}"
        );
        let ok = block_on(authenticate_client(
            &caps,
            None,
            &matching_body,
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert!(ok.outcome.is_granted());

        // Combining Authorization: Basic with client_assertion is refused.
        let dual_assertion = sign_es256(
            &es_key,
            "svc-k1",
            "billing-svc",
            "https://issuer.example",
            "jti-unique-3",
            1_700_000_120,
        );
        let dual_body = format!(
            "client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={dual_assertion}"
        );
        let dual = block_on(authenticate_client(
            &caps,
            Some(&basic("billing-svc", "ignored")),
            &dual_body,
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(dual.outcome.denial(), Some(INVALID_CLIENT));

        // RFC 10070 rejects token endpoint URL as aud.
        let bad_aud = sign_es256(
            &es_key,
            "svc-k1",
            "billing-svc",
            "https://issuer.example/oauth2/token",
            "jti-unique-4",
            1_700_000_120,
        );
        let bad_aud_body = format!(
            "client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}&client_assertion={bad_aud}"
        );
        let aud_denied = block_on(authenticate_client(
            &caps,
            None,
            &bad_aud_body,
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(aud_denied.outcome.denial(), Some(INVALID_CLIENT));
    }

    #[test]
    fn mtls_client_auth_and_lifecycle_usability_enforce_strict_checks() {
        use crate::client::ClientLifecycle;
        use crate::mtls::{
            CertThumbprint, CertTrust, ClientCertThumbprintSet, PresentedClientCert, SpiffeId,
            TlsClientAuthSubject,
        };

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let tp_good = CertThumbprint::from_bytes([0x11; 32]);
        let tp_bad = CertThumbprint::from_bytes([0x22; 32]);
        let spiffe = SpiffeId::parse("spiffe://prod.example/ns/payments/sa/worker").unwrap();

        let pki_client = Client::build(ClientSpec::service(
            ClientId::parse("pki-worker").unwrap(),
            Scope::parse("payments:write").unwrap(),
            Audience::parse(&["https://payments.example.test"]).unwrap(),
            ClientAuth::TlsClientAuth(TlsClientAuthSubject::san_uri(spiffe.as_str()).unwrap()),
        ))
        .unwrap();

        let self_signed_client = Client::build(ClientSpec::service(
            ClientId::parse("ss-worker").unwrap(),
            Scope::parse("payments:write").unwrap(),
            Audience::parse(&["https://payments.example.test"]).unwrap(),
            ClientAuth::SelfSignedTlsClientAuth(
                ClientCertThumbprintSet::new(vec![tp_good]).unwrap(),
            ),
        ))
        .unwrap();

        let mut expired_spec = ClientSpec::service(
            ClientId::parse("expired-svc").unwrap(),
            Scope::parse("payments:write").unwrap(),
            Audience::parse(&["https://payments.example.test"]).unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"s3cr3t")),
        );
        expired_spec.lifecycle =
            ClientLifecycle::active().with_expires_at(Some(Timestamp::from_millis(NOW)));
        let expired_client = Client::build(expired_spec).unwrap();

        let suspended_client =
            confidential_client("suspended-svc", "s3cr3t").with_status(ClientStatus::Suspended);

        let clients = FixtureClients::new(vec![
            pki_client.clone(),
            self_signed_client.clone(),
            expired_client,
            suspended_client,
        ]);
        let grants = FixtureGrants::new();

        // PKI mTLS with CA-verified matching SPIFFE cert succeeds.
        let ca_cert = PresentedClientCert::new(tp_good, CertTrust::SpiffeOnly(spiffe.clone()));
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps_ca = ClientAuthCaps {
            now: Timestamp::from_millis(NOW),
            issuer: &issuer,
            clients: &clients,
            client_metadata: &client_metadata,
            replay: &grants,
            presented_cert: Some(&ca_cert),
        };
        let ok = block_on(authenticate_client(
            &caps_ca,
            None,
            "client_id=pki-worker",
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(ok.outcome.granted(), Some(pki_client));

        // Unverified CA cert fails tls_client_auth with MtlsClientAuthFailed.
        let unverified_cert = PresentedClientCert::new(tp_good, CertTrust::SelfSigned);
        let caps_unverified = ClientAuthCaps {
            presented_cert: Some(&unverified_cert),
            ..caps_ca
        };
        let denied = block_on(authenticate_client(
            &caps_unverified,
            None,
            "client_id=pki-worker",
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(denied.outcome.denial(), Some(INVALID_CLIENT));
        assert!(
            denied
                .audit
                .events()
                .contains(&AuditEvent::mtls_client_auth_failed())
        );

        // Self-signed mTLS succeeds with matching thumbprint (even when SelfSigned).
        let ok_ss = block_on(authenticate_client(
            &caps_unverified,
            None,
            "client_id=ss-worker",
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(ok_ss.outcome.granted(), Some(self_signed_client));

        // Wrong thumbprint fails self_signed_tls_client_auth.
        let wrong_cert = PresentedClientCert::new(tp_bad, CertTrust::SelfSigned);
        let caps_wrong = ClientAuthCaps {
            presented_cert: Some(&wrong_cert),
            ..caps_ca
        };
        let bad_ss = block_on(authenticate_client(
            &caps_wrong,
            None,
            "client_id=ss-worker",
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(bad_ss.outcome.denial(), Some(INVALID_CLIENT));
        assert!(
            bad_ss
                .audit
                .events()
                .contains(&AuditEvent::mtls_client_auth_failed())
        );

        // Expired client is refused with ClientExpiredRejected.
        let exp_res = block_on(authenticate_client(
            &caps_ca,
            Some(&basic("expired-svc", "s3cr3t")),
            "",
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(exp_res.outcome.denial(), Some(INVALID_CLIENT));
        assert!(
            exp_res
                .audit
                .events()
                .contains(&AuditEvent::client_expired_rejected(
                    &crate::client::ClientIdentifier::parse_protocol("expired-svc").unwrap()
                ))
        );

        // Suspended client is refused with ClientRefused.
        let susp_res = block_on(authenticate_client(
            &caps_ca,
            Some(&basic("suspended-svc", "s3cr3t")),
            "",
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(susp_res.outcome.denial(), Some(INVALID_CLIENT));
        assert!(
            susp_res
                .audit
                .events()
                .contains(&AuditEvent::client_refused())
        );
    }

    #[test]
    fn cimd_clients_authenticate_with_none_and_private_key_jwt() {
        use crate::cimd::{CimdPolicy, parse_metadata_document};
        use crate::client::ClientMetadataUrl;
        use crate::test_support::FixtureClientMetadata;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        let pub_url = ClientMetadataUrl::parse("https://pub.agent.test/oauth/client.json").unwrap();
        let pkj_url = ClientMetadataUrl::parse("https://pkj.agent.test/oauth/client.json").unwrap();
        let cimd_policy = CimdPolicy::new(
            Audience::parse(&["https://mcp.example.test"]).unwrap(),
            Scope::parse("mcp:read").unwrap(),
        );
        let pub_client = parse_metadata_document(
            &pub_url,
            br#"{"client_id":"https://pub.agent.test/oauth/client.json","redirect_uris":["http://127.0.0.1:4100/cb"]}"#,
            &cimd_policy,
            Timestamp::from_millis(NOW),
        )
        .unwrap();

        let sk = carozo_crypto::Es256SigningKey::from_scalar([0x77_u8; 32]).unwrap();
        let (x, y) = sk.public_key().coordinates();
        let pkj_doc = format!(
            r#"{{"client_id":"https://pkj.agent.test/oauth/client.json","redirect_uris":["https://pkj.agent.test/cb"],"token_endpoint_auth_method":"private_key_jwt","jwks":{{"keys":[{{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","kid":"cimd-k1","x":"{}","y":"{}"}}]}}}}"#,
            URL_SAFE_NO_PAD.encode(x),
            URL_SAFE_NO_PAD.encode(y)
        );
        let pkj_client = parse_metadata_document(
            &pkj_url,
            pkj_doc.as_bytes(),
            &cimd_policy,
            Timestamp::from_millis(NOW),
        )
        .unwrap();

        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let clients = FixtureClients::new(vec![]);
        let grants = FixtureGrants::new();
        let metadata = FixtureClientMetadata::enabled();
        metadata.insert(
            pub_url.clone(),
            crate::port::ClientMetadataResolution::Resolved(Box::new(pub_client.clone())),
        );
        metadata.insert(
            pkj_url.clone(),
            crate::port::ClientMetadataResolution::Resolved(Box::new(pkj_client.clone())),
        );
        let caps = ClientAuthCaps {
            now: Timestamp::from_millis(NOW),
            issuer: &issuer,
            clients: &clients,
            client_metadata: &metadata,
            replay: &grants,
            presented_cert: None,
        };

        // 1. Public CIMD client authenticates on PublicOrConfidential and is denied on ConfidentialOnly.
        let pub_body = format!("client_id={}", pub_url.as_str());
        let pub_ok = block_on(authenticate_client(
            &caps,
            None,
            &pub_body,
            ClientAuthPolicy::PublicOrConfidential,
        ))
        .unwrap();
        assert_eq!(pub_ok.outcome.granted(), Some(pub_client));

        let pub_conf = block_on(authenticate_client(
            &caps,
            None,
            &pub_body,
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(pub_conf.outcome.denial(), Some(INVALID_CLIENT));

        // 2. private_key_jwt CIMD client authenticates on ConfidentialOnly and blocks jti replay.
        let header_b64 = URL_SAFE_NO_PAD
            .encode(br#"{"alg":"ES256","typ":"client-authentication+jwt","kid":"cimd-k1"}"#);
        let payload_b64 = URL_SAFE_NO_PAD.encode(format!(
            r#"{{"iss":"{}","sub":"{}","aud":"https://issuer.example","jti":"cimd-jti-1","exp":{}}}"#,
            pkj_url.as_str(),
            pkj_url.as_str(),
            NOW / 1_000 + 60
        ));
        let signing_input = format!("{header_b64}.{payload_b64}");
        let sig_b64 = URL_SAFE_NO_PAD.encode(sk.sign(signing_input.as_bytes()));
        let assertion = format!("{signing_input}.{sig_b64}");
        let pkj_body = format!(
            "{CLIENT_ASSERTION_TYPE_FIELD}={CLIENT_ASSERTION_TYPE_JWT_BEARER}&{CLIENT_ASSERTION_FIELD}={assertion}"
        );
        let pkj_ok = block_on(authenticate_client(
            &caps,
            None,
            &pkj_body,
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(pkj_ok.outcome.granted(), Some(pkj_client));

        let pkj_replay = block_on(authenticate_client(
            &caps,
            None,
            &pkj_body,
            ClientAuthPolicy::ConfidentialOnly,
        ))
        .unwrap();
        assert_eq!(pkj_replay.outcome.denial(), Some(INVALID_CLIENT));
    }
}
