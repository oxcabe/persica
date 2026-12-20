//! Pushed Authorization Requests (RFC 9126 and RFC 10070 section 5).
//!
//! Clients submit authorization request parameters directly to the server over
//! a back-channel `POST` request, authenticate using the same rules as the
//! token endpoint (including RFC 10070 strict issuer-only `aud` matching and
//! single-use `jti` replay protection for `private_key_jwt`), and receive a
//! short-lived, single-use `request_uri` handle.
//!
//! # Security invariant
//!
//! Every minted `request_uri` carries 256 bits of entropy formatted under the
//! RFC 9126 section 9.3 `urn:ietf:params:oauth:request_uri:` sub-namespace.
//! Storage adapters receive only a domain-separated SHA-256 [`ParHandleHash`]
//! and never the plaintext handle. Authorization request validation reuses the
//! single shared validator in [`crate::authorize`] so direct and pushed
//! requests enforce identical redirect, PKCE, scope, and OpenID Connect rules.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use thiserror::Error;
use zeroize::Zeroize;

use crate::audience::Audience;
use crate::audit::{AuditEvent, AuditTrail, Decision};
use crate::authorization_details::{AuthorizationDetails, GrantedPermissions};
use crate::authorize::{AuthParamError, validate_authorization_params};
use crate::caps::{ClientAuthCaps, ParCaps};
use crate::client::ClientIdentifier;
use crate::client_auth::{self, AuthPolicy, ClientAuthOutcome};
use crate::digest::{ParHandleHash, decode_canonical_base64url_secret};
use crate::dpop::{
    AsDpopOutcome, DpopHttpMethod, DpopNonce, DpopVerificationContext, verify_and_consume_as_proof,
};
use crate::fault::Fault;
use crate::issuer::Endpoint;
use crate::key::JwkThumbprint;
use crate::mfa::Acr;
use crate::outcome::{ErrorCode, ProtocolError};
use crate::port::Creation;
use crate::redirect::Redirect;
use crate::scope::Scope;
use crate::session::{Challenge, ClientState, MaxAge, Nonce, PromptSet};
use crate::time::Lifetime;
use crate::token::RESOURCE_FIELD;
use crate::wire::{Form, WireError};

/// The RFC 9126 section 9.3 URN prefix for pushed authorization request URIs.
pub const PAR_REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// The raw entropy length of one pushed authorization request handle, in bytes.
///
/// 256 bits exceeds both the RFC 6749 section 10.10 160-bit and RFC 9101
/// section 10.2(d) 128-bit entropy floors.
pub const PAR_HANDLE_BYTES: usize = 32;

/// The length of a base64url-encoded 32-byte handle without padding.
const PAR_HANDLE_ENCODED_LENGTH: usize = 43;

/// The exact byte length of one canonical pushed authorization request URI.
const PAR_REQUEST_URI_LENGTH: usize = PAR_REQUEST_URI_PREFIX.len() + PAR_HANDLE_ENCODED_LENGTH;

/// The form and query parameter name carrying a pushed request URI.
pub const REQUEST_URI_FIELD: &str = "request_uri";

/// The JAR request-object parameter refused by this build (RFC 9126 section 3).
pub const REQUEST_OBJECT_FIELD: &str = "request";

/// The optional RFC 9449 section 10.1 DPoP JWK thumbprint parameter.
pub const DPOP_JKT_FIELD: &str = "dpop_jkt";

/// Denial code for malformed, missing, or prohibited PAR parameters.
const INVALID_REQUEST: ProtocolError = ProtocolError::new(ErrorCode::InvalidRequest);

/// Denial code for clients that are not authorized for `authorization_code`.
const UNAUTHORIZED_CLIENT: ProtocolError = ProtocolError::new(ErrorCode::UnauthorizedClient);

/// Denial code for malformed, replayed, or mismatched DPoP proofs.
const INVALID_DPOP_PROOF: ProtocolError = ProtocolError::new(ErrorCode::InvalidDpopProof);

/// Denial code for malformed or disallowed RFC 8707 `resource` indicators.
const INVALID_TARGET: ProtocolError = ProtocolError::new(ErrorCode::InvalidTarget);

/// A 256-bit pushed authorization request URI minted by [`crate::Entropy`] or
/// parsed at the authorization endpoint.
///
/// # Security invariant
///
/// Always carries 256 bits of unpadded base64url randomness under the
/// `urn:ietf:params:oauth:request_uri:` prefix. Redacts [`fmt::Debug`],
/// erases its raw bytes on drop, and crosses storage ports only as a one-way
/// [`ParHandleHash`].
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct ParRequestUri([u8; PAR_HANDLE_BYTES]);

impl ParRequestUri {
    /// Wraps 32 bytes minted by the entropy capability.
    pub(crate) const fn new(bytes: [u8; PAR_HANDLE_BYTES]) -> ParRequestUri {
        ParRequestUri(bytes)
    }

    /// Parses a `request_uri` value presented at the authorization endpoint.
    ///
    /// # Security invariant
    ///
    /// Rejects any value whose length differs from the exact 77-byte canonical
    /// form before base64url decoding, enforces the RFC 9126 section 9.3
    /// prefix, enforces canonical base64url re-encoding so one handle has one
    /// accepted spelling, and zeroizes temporary decoded buffers.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ParRequestUriError::Malformed`] when the value is not a
    /// canonical `urn:ietf:params:oauth:request_uri:<43-char base64url>` URI.
    pub fn parse(value: &str) -> Result<ParRequestUri, ParRequestUriError> {
        if value.len() != PAR_REQUEST_URI_LENGTH {
            return Err(ParRequestUriError::Malformed);
        }
        let Some(suffix) = value.strip_prefix(PAR_REQUEST_URI_PREFIX) else {
            return Err(ParRequestUriError::Malformed);
        };
        let bytes =
            decode_canonical_base64url_secret::<PAR_HANDLE_BYTES, PAR_HANDLE_ENCODED_LENGTH>(
                suffix,
            )
            .ok_or(ParRequestUriError::Malformed)?;
        Ok(ParRequestUri::new(*bytes))
    }

    /// Returns the raw 32-byte handle.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; PAR_HANDLE_BYTES] {
        &self.0
    }

    /// Encodes the handle as its canonical RFC 9126 URN string.
    ///
    /// # Security invariant
    ///
    /// Emits only ASCII characters from `[A-Za-z0-9:_-]`, requiring no JSON
    /// escaping when returned in the PAR response body.
    #[must_use]
    pub fn encode(&self) -> String {
        let mut out = String::with_capacity(PAR_REQUEST_URI_LENGTH);
        out.push_str(PAR_REQUEST_URI_PREFIX);
        URL_SAFE_NO_PAD.encode_string(self.0, &mut out);
        out
    }
}

impl fmt::Debug for ParRequestUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ParRequestUri(<redacted>)")
    }
}

impl Drop for ParRequestUri {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The reason a presented pushed authorization request URI was refused.
///
/// # Security invariant
///
/// Carries no input bytes so callers cannot echo untrusted text.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ParRequestUriError {
    /// The value does not match the canonical PAR URN format.
    #[error("the pushed authorization request URI is malformed")]
    Malformed,
}

/// One validated authorization request payload stored in [`crate::Sessions`]
/// under a [`ParHandleHash`].
///
/// # Security invariant
///
/// Every field is a validated domain value bound to the authenticated client
/// that pushed the request. Storage adapters reconstruct this type exclusively
/// through domain parsers so tampered stored records fail closed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushedAuthorization {
    client: ClientIdentifier,
    redirect: Redirect,
    permissions: GrantedPermissions,
    challenge: Challenge,
    state: Option<ClientState>,
    nonce: Option<Nonce>,
    prompt: PromptSet,
    max_age: Option<MaxAge>,
    required_acr: Option<Acr>,
    dpop_jkt: Option<JwkThumbprint>,
    requested_audience: Option<Audience>,
}

impl PushedAuthorization {
    /// Creates a pushed authorization payload from its required validated
    /// fields and non-empty authorization bounds.
    ///
    /// # Security invariant
    ///
    /// Accepts [`GrantedPermissions`] so zero-authorization pushed requests
    /// are unrepresentable without panicking or returning an error.
    #[must_use]
    pub fn new(
        client: ClientIdentifier,
        redirect: Redirect,
        permissions: GrantedPermissions,
        challenge: Challenge,
    ) -> PushedAuthorization {
        PushedAuthorization {
            client,
            redirect,
            permissions,
            challenge,
            state: None,
            nonce: None,
            prompt: PromptSet::default(),
            max_age: None,
            required_acr: None,
            dpop_jkt: None,
            requested_audience: None,
        }
    }

    /// Attaches an optional RFC 9470 minimum [`Acr`] requirement.
    #[must_use]
    pub const fn with_required_acr(mut self, required_acr: Option<Acr>) -> PushedAuthorization {
        self.required_acr = required_acr;
        self
    }

    /// Attaches an optional validated client `state`.
    #[must_use]
    pub fn with_state(mut self, state: Option<ClientState>) -> PushedAuthorization {
        self.state = state;
        self
    }

    /// Attaches an optional validated OpenID Connect `nonce`.
    #[must_use]
    pub fn with_nonce(mut self, nonce: Option<Nonce>) -> PushedAuthorization {
        self.nonce = nonce;
        self
    }

    /// Attaches a validated OpenID Connect `prompt` set.
    #[must_use]
    pub const fn with_prompt(mut self, prompt: PromptSet) -> PushedAuthorization {
        self.prompt = prompt;
        self
    }

    /// Attaches an optional validated OpenID Connect `max_age`.
    #[must_use]
    pub const fn with_max_age(mut self, max_age: Option<MaxAge>) -> PushedAuthorization {
        self.max_age = max_age;
        self
    }

    /// Attaches an optional validated DPoP JWK thumbprint (`dpop_jkt`).
    #[must_use]
    pub fn with_dpop_jkt(mut self, dpop_jkt: Option<JwkThumbprint>) -> PushedAuthorization {
        self.dpop_jkt = dpop_jkt;
        self
    }

    /// Attaches an optional validated RFC 8707 narrowed resource indicator
    /// audience.
    #[must_use]
    pub fn with_requested_audience(mut self, audience: Option<Audience>) -> PushedAuthorization {
        self.requested_audience = audience;
        self
    }

    /// Returns the authenticated client bound to this pushed request.
    #[must_use]
    pub fn client(&self) -> &ClientIdentifier {
        &self.client
    }

    /// Returns the validated redirect URI matched at push time.
    #[must_use]
    pub fn redirect(&self) -> &Redirect {
        &self.redirect
    }

    /// Returns the validated authorization bounds (`scope` and optional
    /// `authorization_details`) requested at push time.
    #[must_use]
    pub const fn permissions(&self) -> &GrantedPermissions {
        &self.permissions
    }

    /// Returns the validated scope set requested at push time.
    #[must_use]
    pub const fn scopes(&self) -> &Scope {
        self.permissions.scopes()
    }

    /// Returns the optional validated RFC 9396 `authorization_details`.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.permissions.authorization_details()
    }

    /// Returns the optional RFC 9470 minimum [`Acr`] requirement.
    #[must_use]
    pub const fn required_acr(&self) -> Option<Acr> {
        self.required_acr
    }

    /// Returns the validated `S256` PKCE challenge.
    #[must_use]
    pub fn challenge(&self) -> &Challenge {
        &self.challenge
    }

    /// Returns the optional client `state`.
    #[must_use]
    pub fn state(&self) -> Option<&ClientState> {
        self.state.as_ref()
    }

    /// Returns the optional OpenID Connect `nonce`.
    #[must_use]
    pub fn nonce(&self) -> Option<&Nonce> {
        self.nonce.as_ref()
    }

    /// Returns the OpenID Connect `prompt` directives.
    #[must_use]
    pub const fn prompt(&self) -> PromptSet {
        self.prompt
    }

    /// Returns the optional OpenID Connect `max_age`.
    #[must_use]
    pub const fn max_age(&self) -> Option<MaxAge> {
        self.max_age
    }

    /// Returns the optional RFC 9449 section 10.1 DPoP JWK thumbprint.
    #[must_use]
    pub fn dpop_jkt(&self) -> Option<&JwkThumbprint> {
        self.dpop_jkt.as_ref()
    }

    /// Returns the optional RFC 8707 narrowed resource indicator audience
    /// requested at push time.
    #[must_use]
    pub fn requested_audience(&self) -> Option<&Audience> {
        self.requested_audience.as_ref()
    }
}

/// The closed result of consuming a pushed authorization request from
/// [`crate::Sessions`].
///
/// # Security invariant
///
/// Collapses missing, expired, already-consumed, and wrong-client handles into
/// [`ParLookup::Unknown`] so callers cannot leak handle existence.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParLookup {
    /// The handle named a live pushed authorization request bound to the
    /// presented client, and the entry has been atomically consumed.
    Found(Box<PushedAuthorization>),
    /// No live entry matched both the handle and the presented client.
    Unknown,
}

/// Successful response body produced by [`push`] (RFC 9126 section 2.2).
///
/// # Security invariant
///
/// Carries only the freshly minted [`ParRequestUri`] and its positive integer
/// lifetime in seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParResponse {
    request_uri: ParRequestUri,
    expires_in: Lifetime,
    dpop_nonce: Option<DpopNonce>,
}

impl ParResponse {
    /// Returns the freshly minted pushed authorization request URI.
    #[must_use]
    pub fn request_uri(&self) -> &ParRequestUri {
        &self.request_uri
    }

    /// Returns the lifetime of the request URI.
    #[must_use]
    pub const fn expires_in(&self) -> Lifetime {
        self.expires_in
    }

    /// Returns a proactive server-issued `DPoP-Nonce` header value when a DPoP
    /// proof accompanied the pushed authorization request.
    #[must_use]
    pub fn dpop_nonce(&self) -> Option<&DpopNonce> {
        self.dpop_nonce.as_ref()
    }

    /// Serializes this response as an RFC 9126 section 2.2 JSON object.
    ///
    /// # Security invariant
    ///
    /// Both `request_uri` (canonical URN over `[A-Za-z0-9:_-]`) and
    /// `expires_in` (unsigned integer seconds) are strictly bounded domain
    /// values containing no untrusted text.
    #[must_use]
    pub fn to_json(&self) -> String {
        let mut encoded = self.request_uri.encode();
        let json = format!(
            "{{\"request_uri\":\"{encoded}\",\"expires_in\":{}}}",
            self.expires_in.as_secs()
        );
        encoded.zeroize();
        json
    }
}

/// Closed outcome of pushing an authorization request.
///
/// # Security invariant
///
/// Carries the minted authorization-server `DPoP-Nonce` directly inside
/// [`ParOutcome::UseDpopNonce`] so HTTP adapters emit the exact server-issued
/// challenge nonce without minting a second nonce independently.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParOutcome {
    /// The pushed authorization request was stored and awaits single-use
    /// redemption at the authorization endpoint.
    Pushed(ParResponse),
    /// A fresh authorization-server `DPoP-Nonce` retry challenge is required
    /// before the request can be stored.
    UseDpopNonce(DpopNonce),
}

impl ParOutcome {
    /// Returns the stored [`ParResponse`] when the request succeeded.
    #[must_use]
    pub fn as_pushed(&self) -> Option<&ParResponse> {
        match self {
            ParOutcome::Pushed(response) => Some(response),
            ParOutcome::UseDpopNonce(_) => None,
        }
    }

    /// Consumes this outcome and returns the [`ParResponse`] when the request
    /// succeeded.
    #[must_use]
    pub fn into_pushed(self) -> Option<ParResponse> {
        match self {
            ParOutcome::Pushed(response) => Some(response),
            ParOutcome::UseDpopNonce(_) => None,
        }
    }
}

/// Validates and stores one pushed authorization request (RFC 9126 section 2.1,
/// RFC 9449 section 10.1, and RFC 10070 section 5).
///
/// # Security invariant
///
/// Refuses any request carrying `request_uri` or `request`, authenticates the
/// calling client with RFC 10070 issuer-only `aud` and single-use `jti` replay
/// protection, verifies that the client authorizes `authorization_code`, runs
/// the shared authorization parameter validator without evaluating user
/// interaction prompts, mints a 256-bit handle, and persists only its
/// domain-separated [`ParHandleHash`] in [`crate::ParStore`]. When a `DPoP`
/// proof header is present, verifies `POST <issuer>/oauth2/par`, consumes the
/// proof `(jkt, jti)` in `caps.replay`, refuses mismatched `dpop_jkt` form
/// parameters with `invalid_dpop_proof`, binds the pushed request to the
/// verified thumbprint, and returns a proactive authorization-server
/// `DPoP-Nonce` or [`ParOutcome::UseDpopNonce`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `client_lookup`,
/// `replay_store`, `par_store`, or `entropy` when a capability cannot be
/// reached, and [`Fault::Invariant`] when the expiry timestamp overflows or a
/// minted handle collides in storage.
pub async fn push(
    caps: &ParCaps<'_>,
    auth_header: Option<&str>,
    dpop_header: Option<&str>,
    body: &str,
) -> Result<Decision<ParOutcome>, Fault> {
    let form = match Form::parse_with_multi(body, &[RESOURCE_FIELD]) {
        Ok(form) => form,
        Err(WireError::EmptyMultiValue | WireError::TooManyRepeatedValues) => {
            let mut audit = AuditTrail::empty();
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_TARGET, audit));
        }
        Err(_) => {
            let mut audit = AuditTrail::empty();
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        }
    };
    let mut audit = AuditTrail::empty();

    // RFC 9126 section 2.1 forbids `request_uri` in a pushed authorization
    // request, and this build refuses JAR `request` objects (section 3).
    if form
        .pairs()
        .any(|(name, _)| name == REQUEST_URI_FIELD || name == REQUEST_OBJECT_FIELD)
    {
        audit.push(AuditEvent::par_request_refused());
        return Ok(Decision::denied(INVALID_REQUEST, audit));
    }

    // Authenticate the client identically to the token endpoint, including
    // RFC 10070 section 5 strict issuer-only `aud` enforcement for
    // `private_key_jwt`.
    let auth_caps = ClientAuthCaps {
        now: caps.now,
        issuer: caps.issuer,
        clients: caps.clients,
        client_metadata: caps.client_metadata,
        replay: caps.replay,
        presented_cert: caps.presented_cert,
    };
    let client = match client_auth::authenticate(
        &auth_caps,
        auth_header,
        &form,
        AuthPolicy::PublicOrConfidential,
        &mut audit,
    )
    .await?
    {
        ClientAuthOutcome::Authenticated(client) => client,
        ClientAuthOutcome::Denied(error) => return Ok(Decision::denied(error, audit)),
    };

    if !client.allowed_grants().has_authorization_code() {
        audit.push(AuditEvent::par_request_refused());
        return Ok(Decision::denied(UNAUTHORIZED_CLIENT, audit));
    }

    let validated = match validate_authorization_params(&client, &form, &mut audit) {
        Ok(params) => params,
        Err(AuthParamError::RedirectRefused | AuthParamError::MalformedState { .. }) => {
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(INVALID_REQUEST, audit));
        }
        Err(AuthParamError::Other { error, .. }) => {
            audit.push(AuditEvent::par_request_refused());
            return Ok(Decision::denied(error, audit));
        }
    };

    let dpop_ctx = DpopVerificationContext::from_policy(
        caps.issuer,
        caps.policy,
        caps.dpop_nonce_key,
        caps.now,
    );
    let dpop_verified = match verify_and_consume_as_proof(
        dpop_header,
        DpopHttpMethod::Post,
        caps.effective_dpop_origin(),
        Endpoint::Par,
        &dpop_ctx,
        caps.replay,
        &mut audit,
    )
    .await?
    {
        AsDpopOutcome::Absent => None,
        AsDpopOutcome::Accepted { jkt, fresh_nonce } => Some((jkt, fresh_nonce)),
        AsDpopOutcome::UseDpopNonce(fresh_nonce) => {
            return Ok(Decision::granted(
                ParOutcome::UseDpopNonce(fresh_nonce),
                audit,
            ));
        }
        AsDpopOutcome::InvalidProof => {
            return Ok(Decision::denied(INVALID_DPOP_PROOF, audit));
        }
    };

    let (dpop_jkt, dpop_nonce) = match (validated.dpop_jkt, dpop_verified) {
        (Some(param_jkt), Some((proof_jkt, fresh_nonce))) => {
            if param_jkt != proof_jkt {
                audit.push(AuditEvent::dpop_proof_rejected());
                return Ok(Decision::denied(INVALID_DPOP_PROOF, audit));
            }
            (Some(proof_jkt), Some(fresh_nonce))
        }
        (None, Some((proof_jkt, fresh_nonce))) => (Some(proof_jkt), Some(fresh_nonce)),
        (Some(param_jkt), None) => (Some(param_jkt), None),
        (None, None) => (None, None),
    };

    let request_uri = caps.entropy.par_request_uri().map_err(Fault::Unavailable)?;
    let handle_hash = ParHandleHash::from_request_uri(&request_uri);
    let lifetime = caps.policy.par_request_lifetime();
    let expires_at = caps.now.checked_add(lifetime).ok_or(Fault::invariant(
        "the pushed authorization request expiry leaves the representable range",
    ))?;

    let pushed = PushedAuthorization::new(
        client.id().clone(),
        validated.redirect,
        validated.permissions,
        validated.challenge,
    )
    .with_state(validated.state)
    .with_nonce(validated.nonce)
    .with_prompt(validated.prompt)
    .with_max_age(validated.max_age)
    .with_required_acr(validated.required_acr)
    .with_dpop_jkt(dpop_jkt)
    .with_requested_audience(validated.requested_audience);

    match caps
        .par
        .store_par(handle_hash, pushed, caps.now, expires_at)
        .await
        .map_err(|_| Fault::unavailable("par_store"))?
    {
        Creation::Created => {}
        Creation::Duplicate => {
            return Err(Fault::invariant(
                "the minted pushed authorization request URI collided with a stored entry",
            ));
        }
    }

    audit.push(AuditEvent::par_request_pushed(client.id()));
    Ok(Decision::granted(
        ParOutcome::Pushed(ParResponse {
            request_uri,
            expires_in: lifetime,
            dpop_nonce,
        }),
        audit,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use proptest::prelude::*;

    use crate::audience::Audience;
    use crate::client::{
        AllowedGrants, Client, ClientAuth, ClientId, ClientSecretHash, ClientSpec, ClientType,
    };
    use crate::client_auth::CLIENT_ASSERTION_TYPE_JWT_BEARER;
    use crate::dpop::DpopNonceKey;
    use crate::entropy::Entropy;
    use crate::issuer::Issuer;
    use crate::key::{ClientPublicKeySet, KeyId, PublicKey};
    use crate::redirect::RegisteredRedirects;
    use crate::scope::Scope;
    use crate::test_support::{
        FixtureClients, FixtureGrants, FixtureSessions, SequenceSource, block_on, default_policy,
    };
    use crate::time::Timestamp;

    const NOW: Timestamp = Timestamp::from_millis(1_700_000_000_000);
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const VALID_JKT: &str = "DOvxvJiAdIqVWIkFt5hDtCunXLF0BV4-JGv4f-ALSm0";

    fn issuer() -> Issuer {
        Issuer::parse("https://issuer.example").expect("valid issuer")
    }

    fn public_client() -> Client {
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        Client::new(
            ClientId::parse("public-app").unwrap(),
            redirects,
            Scope::parse("openid example:read").unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
        )
    }

    fn basic_client() -> Client {
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://conf.example/cb"]).unwrap();
        let mut spec = ClientSpec::interactive(
            ClientId::parse("basic-app").unwrap(),
            redirects,
            Scope::parse("openid example:read").unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
        );
        spec.auth = ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"s3cr3t-value"));
        Client::build(spec).unwrap()
    }

    fn jwt_client() -> (Client, carozo_crypto::Es256SigningKey) {
        let key = carozo_crypto::Es256SigningKey::from_scalar([7u8; 32]).unwrap();
        let (x, y) = key.public_key().coordinates();
        let pk = PublicKey::es256(KeyId::parse("k1").unwrap(), x, y).unwrap();
        let jwks = ClientPublicKeySet::new(vec![pk]).unwrap();
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://jwt.example/cb"]).unwrap();
        let mut spec = ClientSpec::interactive(
            ClientId::parse("jwt-app").unwrap(),
            redirects,
            Scope::parse("openid example:read").unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
        );
        spec.auth = ClientAuth::PrivateKeyJwt(jwks);
        let client = Client::build(spec).unwrap();
        (client, key)
    }

    fn service_client() -> Client {
        Client::build(ClientSpec::service(
            ClientId::parse("svc-only").unwrap(),
            Scope::parse("example:read").unwrap(),
            Audience::parse(&["https://api.example.test"]).unwrap(),
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"svc-secret")),
        ))
        .unwrap()
    }

    fn sign_assertion(
        key: &carozo_crypto::Es256SigningKey,
        client_id: &str,
        aud: &str,
        jti: &str,
    ) -> String {
        let header = serde_json::json!({
            "alg": "ES256",
            "typ": "client-authentication+jwt",
            "kid": "k1",
        });
        let payload = serde_json::json!({
            "iss": client_id,
            "sub": client_id,
            "aud": aud,
            "jti": jti,
            "iat": NOW.as_millis() / 1_000,
            "exp": NOW.as_millis() / 1_000 + 120,
        });
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap()),
        );
        let sig = URL_SAFE_NO_PAD.encode(key.sign(input.as_bytes()));
        format!("{input}.{sig}")
    }

    proptest! {
        #[test]
        fn par_request_uri_round_trips_every_256_bit_handle(bytes in proptest::array::uniform32(any::<u8>())) {
            let uri = ParRequestUri::new(bytes);
            let encoded = uri.encode();
            prop_assert!(encoded.starts_with(PAR_REQUEST_URI_PREFIX));
            prop_assert_eq!(encoded.len(), PAR_REQUEST_URI_LENGTH);
            let parsed = ParRequestUri::parse(&encoded).expect("canonical encoding parses");
            prop_assert_eq!(&parsed, &uri);
            prop_assert_eq!(format!("{parsed:?}"), "ParRequestUri(<redacted>)");
        }

        #[test]
        fn par_request_uri_rejects_arbitrary_non_canonical_strings(raw in ".*") {
            if let Ok(parsed) = ParRequestUri::parse(&raw) {
                prop_assert_eq!(parsed.encode(), raw);
            }
        }
    }

    #[test]
    fn push_succeeds_for_public_basic_and_private_key_jwt_clients() {
        let (jwt_c, es_key) = jwt_client();
        let clients = FixtureClients::new(vec![public_client(), basic_client(), jwt_c]);
        let sessions = FixtureSessions::new();
        let grants = FixtureGrants::new();
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let policy = default_policy();
        let iss = issuer();
        let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = ParCaps {
            now: NOW,
            policy: &policy,
            issuer: &iss,
            clients: &clients,
            client_metadata: &client_metadata,
            par: &sessions,
            replay: &grants,
            entropy,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };

        // Public client
        let public_body = format!(
            "client_id=public-app&response_type=code&redirect_uri=https%3A%2F%2Fclient.example%2Fcb\
             &scope=openid+example%3Aread&code_challenge={CHALLENGE}&code_challenge_method=S256\
             &state=xyz&nonce=n-1&prompt=none&max_age=60&dpop_jkt={VALID_JKT}"
        );
        let decision = block_on(push(&caps, None, None, &public_body)).expect("succeeds");
        let response = decision
            .outcome
            .granted()
            .and_then(ParOutcome::into_pushed)
            .expect("pushed");
        assert_eq!(response.expires_in().as_secs(), 60);
        let json: serde_json::Value = serde_json::from_str(&response.to_json()).unwrap();
        assert_eq!(json["expires_in"], 60);
        assert!(
            json["request_uri"]
                .as_str()
                .unwrap()
                .starts_with(PAR_REQUEST_URI_PREFIX)
        );
        assert!(
            decision
                .audit
                .events()
                .contains(&AuditEvent::par_request_pushed(
                    &ClientIdentifier::parse_protocol("public-app").unwrap()
                ))
        );

        // Basic confidential client
        let basic_auth = format!("Basic {}", STANDARD.encode("basic-app:s3cr3t-value"));
        let basic_body = format!(
            "response_type=code&redirect_uri=https%3A%2F%2Fconf.example%2Fcb\
             &code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let decision =
            block_on(push(&caps, Some(&basic_auth), None, &basic_body)).expect("succeeds");
        assert!(decision.outcome.is_granted());

        // private_key_jwt confidential client with issuer aud (RFC 10070 §5)
        let assertion = sign_assertion(&es_key, "jwt-app", "https://issuer.example", "jti-par-1");
        let jwt_body = format!(
            "response_type=code&redirect_uri=https%3A%2F%2Fjwt.example%2Fcb\
             &code_challenge={CHALLENGE}&code_challenge_method=S256\
             &client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}\
             &client_assertion={assertion}"
        );
        let decision = block_on(push(&caps, None, None, &jwt_body)).expect("succeeds");
        assert!(decision.outcome.is_granted());
    }

    #[test]
    fn push_rejects_par_endpoint_url_as_aud_per_rfc_10070_section_5() {
        let (jwt_c, es_key) = jwt_client();
        let clients = FixtureClients::new(vec![jwt_c]);
        let sessions = FixtureSessions::new();
        let grants = FixtureGrants::new();
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let policy = default_policy();
        let iss = issuer();
        let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = ParCaps {
            now: NOW,
            policy: &policy,
            issuer: &iss,
            clients: &clients,
            client_metadata: &client_metadata,
            par: &sessions,
            replay: &grants,
            entropy,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };

        for bad_aud in [
            "https://issuer.example/oauth2/par",
            "https://issuer.example/oauth2/token",
        ] {
            let assertion = sign_assertion(&es_key, "jwt-app", bad_aud, "jti-bad-aud");
            let body = format!(
                "response_type=code&redirect_uri=https%3A%2F%2Fjwt.example%2Fcb\
                 &code_challenge={CHALLENGE}&code_challenge_method=S256\
                 &client_assertion_type={CLIENT_ASSERTION_TYPE_JWT_BEARER}\
                 &client_assertion={assertion}"
            );
            let decision = block_on(push(&caps, None, None, &body)).expect("no fault");
            assert_eq!(
                decision.outcome.denial().map(ProtocolError::code),
                Some(ErrorCode::InvalidClient)
            );
        }
    }

    #[test]
    fn push_rejects_prohibited_parameters_service_accounts_and_bad_dpop_jkt() {
        let clients = FixtureClients::new(vec![public_client(), service_client()]);
        let sessions = FixtureSessions::new();
        let grants = FixtureGrants::new();
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let policy = default_policy();
        let iss = issuer();
        let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = ParCaps {
            now: NOW,
            policy: &policy,
            issuer: &iss,
            clients: &clients,
            client_metadata: &client_metadata,
            par: &sessions,
            replay: &grants,
            entropy,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };

        // request_uri prohibited inside PAR (RFC 9126 §2.1)
        let with_request_uri = format!(
            "client_id=public-app&response_type=code&request_uri=urn%3Aexample%3A1\
             &code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let d = block_on(push(&caps, None, None, &with_request_uri)).unwrap();
        assert_eq!(
            d.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidRequest)
        );

        // JAR request object refused
        let with_jar = format!(
            "client_id=public-app&response_type=code&request=a.b.c\
             &code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let d = block_on(push(&caps, None, None, &with_jar)).unwrap();
        assert_eq!(
            d.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidRequest)
        );

        // Pure client_credentials service account cannot push authorization requests
        let svc_auth = format!("Basic {}", STANDARD.encode("svc-only:svc-secret"));
        let svc_body =
            format!("response_type=code&code_challenge={CHALLENGE}&code_challenge_method=S256");
        let d = block_on(push(&caps, Some(&svc_auth), None, &svc_body)).unwrap();
        assert_eq!(
            d.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::UnauthorizedClient)
        );

        // Malformed dpop_jkt refused
        let bad_jkt = format!(
            "client_id=public-app&response_type=code&redirect_uri=https%3A%2F%2Fclient.example%2Fcb\
             &code_challenge={CHALLENGE}&code_challenge_method=S256&dpop_jkt=not-valid"
        );
        let d = block_on(push(&caps, None, None, &bad_jkt)).unwrap();
        assert_eq!(
            d.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidRequest)
        );

        // Unsupported response_type
        let bad_rt = format!(
            "client_id=public-app&response_type=token&redirect_uri=https%3A%2F%2Fclient.example%2Fcb\
             &code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let d = block_on(push(&caps, None, None, &bad_rt)).unwrap();
        assert_eq!(
            d.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::UnsupportedResponseType)
        );

        // Invalid scope
        let bad_scope = format!(
            "client_id=public-app&response_type=code&redirect_uri=https%3A%2F%2Fclient.example%2Fcb\
             &scope=admin:write&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let d = block_on(push(&caps, None, None, &bad_scope)).unwrap();
        assert_eq!(
            d.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidScope)
        );

        // Ensure no entropy was consumed on any refused request.
        assert_eq!(source.calls(), 0);
        // Silence unused import warning for AllowedGrants when only used in client builder tests
        let _ = AllowedGrants::default_interactive();
    }

    #[test]
    fn push_verifies_dpop_proof_against_trailing_slash_issuer_without_double_slash() {
        let clients = FixtureClients::new(vec![public_client()]);
        let sessions = FixtureSessions::new();
        let grants = FixtureGrants::new();
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let policy = default_policy().with_dpop_require_nonce(false);
        let iss = Issuer::parse("https://issuer.example/").expect("valid trailing-slash issuer");
        let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = ParCaps {
            now: NOW,
            policy: &policy,
            issuer: &iss,
            clients: &clients,
            client_metadata: &client_metadata,
            par: &sessions,
            replay: &grants,
            entropy,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };
        let dpop_key = carozo_crypto::Es256SigningKey::from_scalar([0x55_u8; 32]).unwrap();
        let iat = NOW.as_millis() / 1_000;
        let body = format!(
            "client_id=public-app&response_type=code&redirect_uri=https%3A%2F%2Fclient.example%2Fcb\
             &scope=openid+example%3Aread&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );

        let double_slash_proof = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example//oauth2/par",
            iat,
            "jti-double-slash",
            None,
            None,
        );
        let rejected =
            block_on(push(&caps, None, Some(&double_slash_proof), &body)).expect("no fault");
        assert_eq!(
            rejected.outcome.denial().map(ProtocolError::code),
            Some(ErrorCode::InvalidDpopProof)
        );

        let canonical_proof = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example/oauth2/par",
            iat,
            "jti-canonical-par",
            None,
            None,
        );
        let granted = block_on(push(&caps, None, Some(&canonical_proof), &body)).expect("no fault");
        let response = granted
            .outcome
            .granted()
            .and_then(ParOutcome::into_pushed)
            .expect("trailing-slash issuer accepts canonical /oauth2/par htu");
        assert!(response.dpop_nonce().is_some());
    }

    #[test]
    fn push_returns_minted_nonce_on_use_dpop_nonce_challenge() {
        let clients = FixtureClients::new(vec![public_client()]);
        let sessions = FixtureSessions::new();
        let grants = FixtureGrants::new();
        let source = SequenceSource::default();
        let entropy = Entropy::new(&source);
        let policy = default_policy().with_dpop_require_nonce(true);
        let iss = issuer();
        let nonce_key = DpopNonceKey::from_bytes([0x42_u8; 32]);
        let client_metadata = crate::test_support::FixtureClientMetadata::disabled();
        let caps = ParCaps {
            now: NOW,
            policy: &policy,
            issuer: &iss,
            clients: &clients,
            client_metadata: &client_metadata,
            par: &sessions,
            replay: &grants,
            entropy,
            dpop_nonce_key: &nonce_key,
            dpop_origin: None,
            presented_cert: None,
        };
        let dpop_key = carozo_crypto::Es256SigningKey::from_scalar([0x55_u8; 32]).unwrap();
        let iat = NOW.as_millis() / 1_000;
        let body = format!(
            "client_id=public-app&response_type=code&redirect_uri=https%3A%2F%2Fclient.example%2Fcb\
             &scope=openid+example%3Aread&code_challenge={CHALLENGE}&code_challenge_method=S256"
        );
        let proof_without_nonce = crate::test_support::sign_es256_dpop_proof(
            &dpop_key,
            "POST",
            "https://issuer.example/oauth2/par",
            iat,
            "jti-needs-nonce",
            None,
            None,
        );
        let challenge =
            block_on(push(&caps, None, Some(&proof_without_nonce), &body)).expect("no fault");
        let ParOutcome::UseDpopNonce(nonce) = challenge.outcome.granted().expect("granted outcome")
        else {
            panic!("expected UseDpopNonce outcome");
        };
        assert_eq!(nonce.as_str().len(), crate::dpop::DPOP_NONCE_ENCODED_LEN);
    }
}
