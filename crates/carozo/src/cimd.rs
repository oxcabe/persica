//! Client ID Metadata Document (CIMD) policy validation and client resolution.
//!
//! This module parses and policy-checks untrusted Client ID Metadata Document
//! JSON payloads after an outbound adapter fetches the document bytes from a
//! validated [`ClientMetadataUrl`]. The core performs zero input or output; it
//! enforces byte bounds, duplicate-key rejection, strict `client_id` equality,
//! static secret prohibition, inline `jwks` bounds, redirect URI rules, and
//! operator-governed ceilings before producing a dynamic [`Client`].
//!
//! # Security invariant
//!
//! A metadata document cannot declare static client secrets, cannot enable
//! non-interactive grants (`client_credentials`, `token-exchange`, or
//! `jwt-bearer`), cannot use remote `jwks_uri` key fetching, and cannot exceed
//! the operator's [`CimdPolicy`] ceilings for audiences, scopes, token
//! lifetime, PAR enforcement, DPoP binding, or `authorization_details` types.

use serde_json::Value;

use crate::audience::Audience;
use crate::audit::{AuditEvent, AuditTrail};
use crate::authorization_details::AuthorizationDetailType;
use crate::client::{
    AllowedGrants, Client, ClientAuth, ClientGrant, ClientIdentifier, ClientMetadataUrl,
    ClientType, TokenBindingPolicy,
};
use crate::fault::Fault;
use crate::issuer::Issuer;
use crate::json_strict::parse_unique_json_object;
use crate::key::ClientPublicKeySet;
use crate::port::{
    CimdRejectionReason, ClientLookup, ClientMetadataResolution, ClientMetadataResolver,
};
use crate::redirect::RegisteredRedirects;
use crate::scope::Scope;
use crate::time::{Lifetime, Timestamp};

/// Maximum accepted Client ID Metadata Document size, in bytes (32 KiB).
pub const MAX_CIMD_DOCUMENT_BYTES: usize = 32_768;

/// Operator-governed policy ceilings applied to every client constructed from
/// a Client ID Metadata Document.
///
/// # Security invariant
///
/// Dynamic clients never choose their own resource audiences, never exceed
/// `allowed_scopes`, never exceed `max_token_lifetime`, and inherit the
/// operator's PAR, DPoP, authentication-method, and `authorization_details`
/// allowlists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CimdPolicy {
    allowed_audiences: Audience,
    allowed_scopes: Scope,
    require_par: bool,
    dpop_bound_access_tokens: bool,
    max_token_lifetime: Option<Lifetime>,
    authorization_details_types: Vec<AuthorizationDetailType>,
    allow_public: bool,
    allow_private_key_jwt: bool,
}

impl CimdPolicy {
    /// Creates a [`CimdPolicy`] with operator-governed audience and scope
    /// ceilings.
    ///
    /// Both `none` (public PKCE clients) and `private_key_jwt` (inline `jwks`)
    /// are permitted by default, while PAR enforcement, DPoP binding, custom
    /// access-token lifetimes, and `authorization_details` types start
    /// disabled or empty.
    #[must_use]
    pub fn new(allowed_audiences: Audience, allowed_scopes: Scope) -> CimdPolicy {
        CimdPolicy {
            allowed_audiences,
            allowed_scopes,
            require_par: false,
            dpop_bound_access_tokens: false,
            max_token_lifetime: None,
            authorization_details_types: Vec::new(),
            allow_public: true,
            allow_private_key_jwt: true,
        }
    }

    /// Sets whether dynamic CIMD clients must submit authorization requests
    /// through Pushed Authorization Requests (RFC 9126).
    #[must_use]
    pub const fn with_require_par(mut self, require_par: bool) -> CimdPolicy {
        self.require_par = require_par;
        self
    }

    /// Sets whether access tokens issued to dynamic CIMD clients must be
    /// DPoP-bound (RFC 9449).
    #[must_use]
    pub const fn with_dpop_bound_access_tokens(
        mut self,
        dpop_bound_access_tokens: bool,
    ) -> CimdPolicy {
        self.dpop_bound_access_tokens = dpop_bound_access_tokens;
        self
    }

    /// Sets the optional access-token lifetime ceiling applied to dynamic CIMD
    /// clients.
    #[must_use]
    pub const fn with_max_token_lifetime(
        mut self,
        max_token_lifetime: Option<Lifetime>,
    ) -> CimdPolicy {
        self.max_token_lifetime = max_token_lifetime;
        self
    }

    /// Sets the deduplicated allowlist of RFC 9396 `authorization_details`
    /// type identifiers granted to dynamic CIMD clients.
    #[must_use]
    pub fn with_authorization_details_types(
        mut self,
        types: Vec<AuthorizationDetailType>,
    ) -> CimdPolicy {
        let mut unique = Vec::with_capacity(types.len());
        for entry in types {
            if !unique.contains(&entry) {
                unique.push(entry);
            }
        }
        self.authorization_details_types = unique;
        self
    }

    /// Sets whether dynamic CIMD clients can authenticate with `none` (public
    /// PKCE).
    #[must_use]
    pub const fn with_allow_public(mut self, allow_public: bool) -> CimdPolicy {
        self.allow_public = allow_public;
        self
    }

    /// Sets whether dynamic CIMD clients can authenticate with
    /// `private_key_jwt` using inline `jwks`.
    #[must_use]
    pub const fn with_allow_private_key_jwt(mut self, allow_private_key_jwt: bool) -> CimdPolicy {
        self.allow_private_key_jwt = allow_private_key_jwt;
        self
    }

    /// Returns the operator-allowed resource audiences for dynamic CIMD
    /// clients.
    #[must_use]
    pub fn allowed_audiences(&self) -> &Audience {
        &self.allowed_audiences
    }

    /// Returns the operator-allowed scope ceiling for dynamic CIMD clients.
    #[must_use]
    pub fn allowed_scopes(&self) -> &Scope {
        &self.allowed_scopes
    }

    /// Reports whether dynamic CIMD clients must use Pushed Authorization
    /// Requests.
    #[must_use]
    pub const fn require_par(&self) -> bool {
        self.require_par
    }

    /// Reports whether access tokens for dynamic CIMD clients must be
    /// DPoP-bound.
    #[must_use]
    pub const fn dpop_bound_access_tokens(&self) -> bool {
        self.dpop_bound_access_tokens
    }

    /// Returns the optional access-token lifetime ceiling for dynamic CIMD
    /// clients.
    #[must_use]
    pub const fn max_token_lifetime(&self) -> Option<Lifetime> {
        self.max_token_lifetime
    }

    /// Returns the allowlisted RFC 9396 `authorization_details` types for
    /// dynamic CIMD clients.
    #[must_use]
    pub fn authorization_details_types(&self) -> &[AuthorizationDetailType] {
        &self.authorization_details_types
    }

    /// Reports whether dynamic CIMD clients can use `token_endpoint_auth_method`
    /// equal to `"none"`.
    #[must_use]
    pub const fn allow_public(&self) -> bool {
        self.allow_public
    }

    /// Reports whether dynamic CIMD clients can use `token_endpoint_auth_method`
    /// equal to `"private_key_jwt"` with inline `jwks`.
    #[must_use]
    pub const fn allow_private_key_jwt(&self) -> bool {
        self.allow_private_key_jwt
    }
}

/// Parses and validates a fetched Client ID Metadata Document JSON payload
/// against `expected_url` and `policy`.
///
/// # Security invariant
///
/// Enforces [`MAX_CIMD_DOCUMENT_BYTES`], duplicate-key-free JSON parsing,
/// exact `client_id` equality with `expected_url`, rejection of static secret
/// members (`client_secret` and `client_secret_expires_at`), rejection of
/// `jwks_uri`, bounded inline `jwks` validation for `private_key_jwt`,
/// interactive-only `grant_types` and `response_types`, validated
/// `redirect_uris`, and scope intersection against `policy.allowed_scopes()`.
///
/// # Error Conditions
///
/// Returns [`CimdRejectionReason`] naming the closed policy or structural
/// violation without retaining untrusted document bytes.
pub fn parse_metadata_document(
    expected_url: &ClientMetadataUrl,
    json_bytes: &[u8],
    policy: &CimdPolicy,
    _now: Timestamp,
) -> Result<Client, CimdRejectionReason> {
    // Reject Client Identifier URLs that match any configured resource audience
    // in exact or normalized HTTPS URI form per
    // draft-ietf-oauth-client-id-metadata-document-03 section 10.1.
    if policy
        .allowed_audiences()
        .entries()
        .any(|audience| audience == expected_url.as_str())
        || policy.allowed_audiences().contains(expected_url.as_str())
    {
        return Err(CimdRejectionReason::DisallowedOrigin);
    }

    if json_bytes.len() > MAX_CIMD_DOCUMENT_BYTES {
        return Err(CimdRejectionReason::MalformedDocument);
    }

    let map = parse_unique_json_object(json_bytes).ok_or(CimdRejectionReason::MalformedDocument)?;

    // Reject forbidden static secret fields before inspecting other members.
    if map.contains_key("client_secret") || map.contains_key("client_secret_expires_at") {
        return Err(CimdRejectionReason::ForbiddenSecret);
    }

    let declared_client_id = map
        .get("client_id")
        .and_then(Value::as_str)
        .ok_or(CimdRejectionReason::MalformedDocument)?;
    if declared_client_id != expected_url.as_str() {
        return Err(CimdRejectionReason::ClientIdMismatch);
    }

    // Remote `jwks_uri` second-hop fetching is deferred; only inline `jwks` is
    // accepted for `private_key_jwt` CIMD clients.
    if map.contains_key("jwks_uri") {
        return Err(CimdRejectionReason::UnsupportedAuthMethod);
    }

    let auth = resolve_cimd_auth(&map, policy)?;

    let redirects = parse_redirect_uris(map.get("redirect_uris"))?;
    let allowed_grants = parse_grant_types(map.get("grant_types"))?;
    validate_response_types(map.get("response_types"))?;

    let effective_scopes = match map.get("scope") {
        None => policy.allowed_scopes.clone(),
        Some(Value::String(raw_scope)) => {
            let parsed =
                Scope::parse(raw_scope).map_err(|_| CimdRejectionReason::MalformedDocument)?;
            parsed.intersection(&policy.allowed_scopes)
        }
        Some(_) => return Err(CimdRejectionReason::MalformedDocument),
    };
    if effective_scopes.is_empty() && policy.authorization_details_types.is_empty() {
        return Err(CimdRejectionReason::PolicyViolation);
    }

    let token_binding = if policy.dpop_bound_access_tokens {
        TokenBindingPolicy::Dpop
    } else {
        TokenBindingPolicy::Optional
    };
    Ok(Client::from_metadata_document(
        expected_url.clone(),
        redirects,
        effective_scopes,
        policy.allowed_audiences.clone(),
        auth,
        allowed_grants,
        policy.require_par,
        token_binding,
        policy.max_token_lifetime,
        policy.authorization_details_types.clone(),
    ))
}

/// Reports whether `method` is a shared-secret authentication method forbidden
/// in Client ID Metadata Documents per draft-03 section 4.1.
fn is_forbidden_symmetric_auth_method(method: &str) -> bool {
    matches!(
        method,
        "client_secret_basic" | "client_secret_post" | "client_secret_jwt"
    ) || method.starts_with("client_secret_")
}

/// Resolves client authentication from `token_endpoint_auth_methods_supported`
/// and optional legacy `token_endpoint_auth_method` per draft-03 sections 4.1
/// and 5 without downgrading confidential clients.
fn resolve_cimd_auth(
    map: &serde_json::Map<String, Value>,
    policy: &CimdPolicy,
) -> Result<ClientAuth, CimdRejectionReason> {
    let supported_methods = match map.get("token_endpoint_auth_methods_supported") {
        None => None,
        Some(Value::Array(items)) if !items.is_empty() => {
            let mut methods = Vec::with_capacity(items.len());
            for item in items {
                let method = item
                    .as_str()
                    .ok_or(CimdRejectionReason::MalformedDocument)?;
                if is_forbidden_symmetric_auth_method(method) {
                    return Err(CimdRejectionReason::UnsupportedAuthMethod);
                }
                methods.push(method);
            }
            Some(methods)
        }
        Some(_) => return Err(CimdRejectionReason::MalformedDocument),
    };

    let singular_method = match map.get("token_endpoint_auth_method") {
        None => None,
        Some(Value::String(method)) => {
            if is_forbidden_symmetric_auth_method(method) {
                return Err(CimdRejectionReason::UnsupportedAuthMethod);
            }
            Some(method.as_str())
        }
        Some(_) => return Err(CimdRejectionReason::MalformedDocument),
    };

    if let (Some(methods), Some(singular)) = (&supported_methods, singular_method)
        && !methods.contains(&singular)
    {
        return Err(CimdRejectionReason::MalformedDocument);
    }

    let candidates: Vec<&str> = match (supported_methods, singular_method) {
        (Some(methods), _) => methods,
        (None, Some(singular)) => vec![singular],
        (None, None) => vec!["none"],
    };

    if candidates.contains(&"private_key_jwt") && policy.allow_private_key_jwt {
        let jwks_val = map
            .get("jwks")
            .filter(|value| value.is_object())
            .ok_or(CimdRejectionReason::MalformedDocument)?;
        let jwks_str =
            serde_json::to_string(jwks_val).map_err(|_| CimdRejectionReason::MalformedDocument)?;
        let key_set = ClientPublicKeySet::parse_jwks_json(&jwks_str)
            .map_err(|_| CimdRejectionReason::MalformedDocument)?;
        return Ok(ClientAuth::PrivateKeyJwt(key_set));
    }

    if candidates.contains(&"none") && policy.allow_public {
        return Ok(ClientAuth::None);
    }

    Err(CimdRejectionReason::UnsupportedAuthMethod)
}

/// Parses and validates `redirect_uris` from a CIMD JSON document.
fn parse_redirect_uris(raw: Option<&Value>) -> Result<RegisteredRedirects, CimdRejectionReason> {
    let items = raw
        .and_then(Value::as_array)
        .ok_or(CimdRejectionReason::MalformedDocument)?;
    if items.is_empty() {
        return Err(CimdRejectionReason::MalformedDocument);
    }
    let mut uris = Vec::with_capacity(items.len());
    for item in items {
        let uri = item
            .as_str()
            .ok_or(CimdRejectionReason::MalformedDocument)?;
        uris.push(uri);
    }
    if let Ok(web) = RegisteredRedirects::new(ClientType::Web, &uris) {
        return Ok(web);
    }
    RegisteredRedirects::new(ClientType::Native, &uris)
        .map_err(|_| CimdRejectionReason::MalformedDocument)
}

/// Intersects optional `grant_types` with server-supported interactive CIMD
/// grants (`authorization_code` and `refresh_token`) per draft-03 section 6.
fn parse_grant_types(raw: Option<&Value>) -> Result<AllowedGrants, CimdRejectionReason> {
    let Some(value) = raw else {
        return AllowedGrants::from_grants(&[ClientGrant::AuthorizationCode])
            .map_err(|_| CimdRejectionReason::PolicyViolation);
    };
    let items = value
        .as_array()
        .ok_or(CimdRejectionReason::MalformedDocument)?;
    let mut has_code = false;
    let mut has_refresh = false;
    for item in items {
        let grant = item
            .as_str()
            .ok_or(CimdRejectionReason::MalformedDocument)?;
        match grant {
            "authorization_code" => has_code = true,
            "refresh_token" => has_refresh = true,
            _ => {}
        }
    }
    if !has_code {
        return Err(CimdRejectionReason::PolicyViolation);
    }
    if has_refresh {
        Ok(AllowedGrants::default_interactive())
    } else {
        AllowedGrants::from_grants(&[ClientGrant::AuthorizationCode])
            .map_err(|_| CimdRejectionReason::PolicyViolation)
    }
}

/// Intersects optional `response_types` with server-supported response types
/// (`["code"]`) per draft-03 section 6, requiring `"code"` in the intersection.
fn validate_response_types(raw: Option<&Value>) -> Result<(), CimdRejectionReason> {
    let Some(value) = raw else {
        return Ok(());
    };
    let items = value
        .as_array()
        .ok_or(CimdRejectionReason::MalformedDocument)?;
    let mut has_code = false;
    for item in items {
        let response_type = item
            .as_str()
            .ok_or(CimdRejectionReason::MalformedDocument)?;
        if response_type == "code" {
            has_code = true;
        }
    }
    if !has_code {
        return Err(CimdRejectionReason::PolicyViolation);
    }
    Ok(())
}

/// Reports whether two HTTPS URIs match either byte for byte or after
/// canonical URI normalization (lowercase scheme and host, canonical IPv6,
/// and default port elision).
fn urls_match_normalized(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    match (Audience::parse_single(left), Audience::parse_single(right)) {
        (Ok(left_norm), Ok(right_norm)) => left_norm == right_norm,
        _ => false,
    }
}

/// Resolves a runtime [`ClientIdentifier`] from either static [`ClientLookup`]
/// or dynamic [`ClientMetadataResolver`].
///
/// # Security invariant
///
/// Keeps `"client_lookup"` and `"client_metadata"` fault namespaces strictly
/// separate, rejects any [`ClientMetadataUrl`] equal to the local authorization
/// server `issuer` (exact or normalized HTTPS URI) with
/// [`CimdRejectionReason::DisallowedOrigin`] per draft-03 section 10.1,
/// verifies that a resolved metadata client matches `id` (which also
/// guarantees metadata-document provenance), and records
/// [`AuditEvent::ClientMetadataResolved`] or
/// [`AuditEvent::ClientMetadataRejected`] on the audit trail.
pub(crate) async fn resolve_client(
    issuer: &Issuer,
    clients: &dyn ClientLookup,
    client_metadata: &dyn ClientMetadataResolver,
    id: &ClientIdentifier,
    now: Timestamp,
    audit: &mut AuditTrail,
) -> Result<Option<Client>, Fault> {
    match id {
        ClientIdentifier::Registered(registered_id) => clients
            .find(registered_id.clone())
            .await
            .map_err(|_| Fault::unavailable("client_lookup")),
        ClientIdentifier::MetadataUrl(url) => {
            if urls_match_normalized(url.as_str(), issuer.as_str()) {
                audit.push(AuditEvent::client_metadata_rejected(
                    CimdRejectionReason::DisallowedOrigin,
                ));
                return Ok(None);
            }
            match client_metadata
                .resolve(url.clone(), now)
                .await
                .map_err(|_| Fault::unavailable("client_metadata"))?
            {
                ClientMetadataResolution::Resolved(client) => {
                    if client.id() != id {
                        return Err(Fault::invariant(
                            "the client metadata resolver returned a client with a mismatched identifier",
                        ));
                    }
                    audit.push(AuditEvent::client_metadata_resolved(url));
                    Ok(Some(*client))
                }
                ClientMetadataResolution::NotFound => Ok(None),
                ClientMetadataResolution::Rejected(reason) => {
                    audit.push(AuditEvent::client_metadata_rejected(reason));
                    Ok(None)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ClientOrigin;
    use crate::key::KeyId;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    const NOW: Timestamp = Timestamp::from_millis(1_700_000_000_000);

    fn policy() -> CimdPolicy {
        CimdPolicy::new(
            Audience::parse(&["https://mcp.example.test"]).unwrap(),
            Scope::parse("openid mcp:read mcp:write").unwrap(),
        )
        .with_dpop_bound_access_tokens(true)
        .with_require_par(true)
        .with_authorization_details_types(vec![
            AuthorizationDetailType::parse("mcp_tool_call").unwrap(),
        ])
    }

    fn url() -> ClientMetadataUrl {
        ClientMetadataUrl::parse("https://agent.example.test/oauth/client.json").unwrap()
    }

    #[test]
    fn parses_public_and_private_key_jwt_cimd_documents_and_enforces_ceilings() {
        let u = url();
        let pol = policy();

        // 1. Public MCP agent with loopback redirect and narrowed scope.
        let public_doc = r#"{
            "client_id": "https://agent.example.test/oauth/client.json",
            "redirect_uris": ["http://127.0.0.1:42100/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "mcp:read unknown:scope"
        }"#;
        let client = parse_metadata_document(&u, public_doc.as_bytes(), &pol, NOW).unwrap();
        assert_eq!(client.origin(), ClientOrigin::MetadataDocument);
        assert_eq!(client.id().as_str(), u.as_str());
        assert_eq!(client.client_type(), ClientType::Native);
        assert!(matches!(client.auth(), ClientAuth::None));
        assert!(client.allowed_grants().has_authorization_code());
        assert!(client.allowed_grants().has_refresh_token());
        assert!(!client.allowed_grants().has_client_credentials());
        assert!(client.requires_pushed_authorization_requests());
        assert!(client.requires_dpop_bound_access_tokens());
        assert_eq!(client.scopes().to_string(), "mcp:read");
        assert_eq!(client.authorization_details_types().len(), 1);

        // 2. private_key_jwt CIMD client with inline JWKS.
        let sk = carozo_crypto::Es256SigningKey::from_scalar([0x42_u8; 32]).unwrap();
        let (x, y) = sk.public_key().coordinates();
        let pkj_doc = format!(
            r#"{{
                "client_id": "https://agent.example.test/oauth/client.json",
                "redirect_uris": ["https://agent.example.test/cb"],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks": {{
                    "keys": [{{
                        "kty": "EC",
                        "crv": "P-256",
                        "alg": "ES256",
                        "use": "sig",
                        "kid": "agent-k1",
                        "x": "{}",
                        "y": "{}"
                    }}]
                }}
            }}"#,
            URL_SAFE_NO_PAD.encode(x),
            URL_SAFE_NO_PAD.encode(y)
        );
        let pkj_client = parse_metadata_document(&u, pkj_doc.as_bytes(), &pol, NOW).unwrap();
        assert_eq!(pkj_client.client_type(), ClientType::Web);
        let ClientAuth::PrivateKeyJwt(keys) = pkj_client.auth() else {
            panic!("expected PrivateKeyJwt");
        };
        let expected_kid = KeyId::parse("agent-k1").unwrap();
        assert!(keys.keys().iter().any(|k| k.key_id() == &expected_kid));
    }

    #[test]
    fn rejects_forbidden_secrets_mismatched_client_id_jwks_uri_and_policy_violations() {
        let u = url();
        let pol = policy();

        // Forbidden client_secret.
        let with_secret = r#"{
            "client_id": "https://agent.example.test/oauth/client.json",
            "client_secret": "should-never-exist",
            "redirect_uris": ["https://agent.example.test/cb"]
        }"#;
        assert_eq!(
            parse_metadata_document(&u, with_secret.as_bytes(), &pol, NOW),
            Err(CimdRejectionReason::ForbiddenSecret)
        );

        // Mismatched client_id.
        let mismatch = r#"{
            "client_id": "https://other.example.test/oauth/client.json",
            "redirect_uris": ["https://agent.example.test/cb"]
        }"#;
        assert_eq!(
            parse_metadata_document(&u, mismatch.as_bytes(), &pol, NOW),
            Err(CimdRejectionReason::ClientIdMismatch)
        );

        // Disallowed client_secret_basic auth method.
        let basic_auth = r#"{
            "client_id": "https://agent.example.test/oauth/client.json",
            "token_endpoint_auth_method": "client_secret_basic",
            "redirect_uris": ["https://agent.example.test/cb"]
        }"#;
        assert_eq!(
            parse_metadata_document(&u, basic_auth.as_bytes(), &pol, NOW),
            Err(CimdRejectionReason::UnsupportedAuthMethod)
        );

        // Deferred jwks_uri is refused.
        let jwks_uri = r#"{
            "client_id": "https://agent.example.test/oauth/client.json",
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks_uri": "https://agent.example.test/jwks.json",
            "redirect_uris": ["https://agent.example.test/cb"]
        }"#;
        assert_eq!(
            parse_metadata_document(&u, jwks_uri.as_bytes(), &pol, NOW),
            Err(CimdRejectionReason::UnsupportedAuthMethod)
        );

        // Grant types without authorization_code are refused.
        let cc_only = r#"{
            "client_id": "https://agent.example.test/oauth/client.json",
            "redirect_uris": ["https://agent.example.test/cb"],
            "grant_types": ["client_credentials"]
        }"#;
        assert_eq!(
            parse_metadata_document(&u, cc_only.as_bytes(), &pol, NOW),
            Err(CimdRejectionReason::PolicyViolation)
        );

        // Grant types with extra unrecognized/non-interactive values intersect to interactive-only grants.
        let mixed_grants = r#"{
            "client_id": "https://agent.example.test/oauth/client.json",
            "redirect_uris": ["https://agent.example.test/cb"],
            "grant_types": ["authorization_code", "client_credentials"],
            "response_types": ["code", "token"]
        }"#;
        let intersected = parse_metadata_document(&u, mixed_grants.as_bytes(), &pol, NOW).unwrap();
        assert!(intersected.allowed_grants().has_authorization_code());
        assert!(!intersected.allowed_grants().has_refresh_token());
        assert!(!intersected.allowed_grants().has_client_credentials());

        // Implicit-only response_type is refused.
        let implicit = r#"{
            "client_id": "https://agent.example.test/oauth/client.json",
            "redirect_uris": ["https://agent.example.test/cb"],
            "response_types": ["token"]
        }"#;
        assert_eq!(
            parse_metadata_document(&u, implicit.as_bytes(), &pol, NOW),
            Err(CimdRejectionReason::PolicyViolation)
        );

        // Oversized document (> 32 KiB) is refused.
        let oversized = vec![b' '; MAX_CIMD_DOCUMENT_BYTES + 1];
        assert_eq!(
            parse_metadata_document(&u, &oversized, &pol, NOW),
            Err(CimdRejectionReason::MalformedDocument)
        );

        // Duplicate JSON keys are refused.
        let dup_keys = r#"{
            "client_id": "https://agent.example.test/oauth/client.json",
            "client_id": "https://agent.example.test/oauth/client.json",
            "redirect_uris": ["https://agent.example.test/cb"]
        }"#;
        assert_eq!(
            parse_metadata_document(&u, dup_keys.as_bytes(), &pol, NOW),
            Err(CimdRejectionReason::MalformedDocument)
        );
    }

    #[test]
    fn enforces_draft_03_auth_methods_supported_negotiation_and_confusion_checks() {
        use crate::test_support::{FixtureClientMetadata, FixtureClients, block_on};

        let u = url();
        let pol = policy();
        let sk = carozo_crypto::Es256SigningKey::from_scalar([0x43_u8; 32]).unwrap();
        let (x, y) = sk.public_key().coordinates();
        let jwks_json = format!(
            r#"{{"keys":[{{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","kid":"k1","x":"{}","y":"{}"}}]}}"#,
            URL_SAFE_NO_PAD.encode(x),
            URL_SAFE_NO_PAD.encode(y)
        );

        // 1. Draft-03 `token_endpoint_auth_methods_supported: ["private_key_jwt"]`
        //    without legacy `token_endpoint_auth_method` resolves to PrivateKeyJwt.
        let plural_only = format!(
            r#"{{
                "client_id": "https://agent.example.test/oauth/client.json",
                "redirect_uris": ["https://agent.example.test/cb"],
                "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                "jwks": {jwks_json}
            }}"#
        );
        let parsed = parse_metadata_document(&u, plural_only.as_bytes(), &pol, NOW).unwrap();
        assert!(matches!(parsed.auth(), ClientAuth::PrivateKeyJwt(_)));

        // Disallowing private_key_jwt refuses instead of silently downgrading to None.
        let public_only_pol = pol.clone().with_allow_private_key_jwt(false);
        assert_eq!(
            parse_metadata_document(&u, plural_only.as_bytes(), &public_only_pol, NOW),
            Err(CimdRejectionReason::UnsupportedAuthMethod)
        );

        // 2. Advertising both `["private_key_jwt", "none"]` prefers `private_key_jwt`
        //    when policy supports both, and selects `none` when policy disallows private_key_jwt.
        let both_methods = format!(
            r#"{{
                "client_id": "https://agent.example.test/oauth/client.json",
                "redirect_uris": ["https://agent.example.test/cb"],
                "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
                "jwks": {jwks_json}
            }}"#
        );
        let preferred = parse_metadata_document(&u, both_methods.as_bytes(), &pol, NOW).unwrap();
        assert!(matches!(preferred.auth(), ClientAuth::PrivateKeyJwt(_)));
        let fallback_public =
            parse_metadata_document(&u, both_methods.as_bytes(), &public_only_pol, NOW).unwrap();
        assert!(matches!(fallback_public.auth(), ClientAuth::None));

        // 3. Forbidden symmetric methods in `token_endpoint_auth_methods_supported` are rejected.
        for bad_methods in [
            r#"["client_secret_basic"]"#,
            r#"["client_secret_post", "private_key_jwt"]"#,
            r#"["client_secret_custom"]"#,
        ] {
            let doc = format!(
                r#"{{
                    "client_id": "https://agent.example.test/oauth/client.json",
                    "redirect_uris": ["https://agent.example.test/cb"],
                    "token_endpoint_auth_methods_supported": {bad_methods},
                    "jwks": {jwks_json}
                }}"#
            );
            assert_eq!(
                parse_metadata_document(&u, doc.as_bytes(), &pol, NOW),
                Err(CimdRejectionReason::UnsupportedAuthMethod)
            );
        }

        // 4. Conflicting singular + plural auth methods are rejected as MalformedDocument.
        let conflicting = format!(
            r#"{{
                "client_id": "https://agent.example.test/oauth/client.json",
                "redirect_uris": ["https://agent.example.test/cb"],
                "token_endpoint_auth_methods_supported": ["private_key_jwt"],
                "token_endpoint_auth_method": "none",
                "jwks": {jwks_json}
            }}"#
        );
        assert_eq!(
            parse_metadata_document(&u, conflicting.as_bytes(), &pol, NOW),
            Err(CimdRejectionReason::MalformedDocument)
        );

        // 5. Section 10.1: `client_id` matching an allowed audience returns DisallowedOrigin.
        let aud_url = ClientMetadataUrl::parse("https://mcp.example.test/api").unwrap();
        let aud_pol = CimdPolicy::new(
            Audience::parse(&["https://mcp.example.test/api"]).unwrap(),
            Scope::parse("mcp:read").unwrap(),
        );
        let aud_doc = r#"{
            "client_id": "https://mcp.example.test/api",
            "redirect_uris": ["https://agent.example.test/cb"]
        }"#;
        assert_eq!(
            parse_metadata_document(&aud_url, aud_doc.as_bytes(), &aud_pol, NOW),
            Err(CimdRejectionReason::DisallowedOrigin)
        );

        // 6. Section 10.1: `resolve_client` rejects a ClientMetadataUrl equal to the local AS issuer.
        let issuer = Issuer::parse("https://issuer.example/tenant").unwrap();
        let issuer_url = ClientMetadataUrl::parse("https://issuer.example/tenant").unwrap();
        let clients = FixtureClients::new(Vec::new());
        let metadata = FixtureClientMetadata::enabled();
        let mut audit = AuditTrail::empty();
        let resolved = block_on(resolve_client(
            &issuer,
            &clients,
            &metadata,
            &ClientIdentifier::MetadataUrl(issuer_url),
            NOW,
            &mut audit,
        ))
        .unwrap();
        assert!(resolved.is_none());
        assert_eq!(metadata.calls(), 0, "issuer URL must never be fetched");
        assert_eq!(
            audit.events(),
            &[AuditEvent::client_metadata_rejected(
                CimdRejectionReason::DisallowedOrigin
            )]
        );

        // 7. Section 10.1 normalization: uppercase host and explicit `:443`
        //    cannot bypass allowed-audience or issuer origin-confusion checks.
        let non_canon_aud_url =
            ClientMetadataUrl::parse("https://API.EXAMPLE.TEST:443/resource").unwrap();
        let canon_aud_pol = CimdPolicy::new(
            Audience::parse(&["https://api.example.test/resource"]).unwrap(),
            Scope::parse("mcp:read").unwrap(),
        );
        let non_canon_aud_doc = r#"{
            "client_id": "https://API.EXAMPLE.TEST:443/resource",
            "redirect_uris": ["https://agent.example.test/cb"]
        }"#;
        assert_eq!(
            parse_metadata_document(
                &non_canon_aud_url,
                non_canon_aud_doc.as_bytes(),
                &canon_aud_pol,
                NOW,
            ),
            Err(CimdRejectionReason::DisallowedOrigin)
        );

        let ipv6_aud_url = ClientMetadataUrl::parse("https://[::01]:443/resource").unwrap();
        let ipv6_aud_pol = CimdPolicy::new(
            Audience::parse(&["https://[::1]/resource"]).unwrap(),
            Scope::parse("mcp:read").unwrap(),
        );
        let ipv6_aud_doc = r#"{
            "client_id": "https://[::01]:443/resource",
            "redirect_uris": ["https://agent.example.test/cb"]
        }"#;
        assert_eq!(
            parse_metadata_document(&ipv6_aud_url, ipv6_aud_doc.as_bytes(), &ipv6_aud_pol, NOW),
            Err(CimdRejectionReason::DisallowedOrigin)
        );

        let non_canon_issuer_url =
            ClientMetadataUrl::parse("https://ISSUER.EXAMPLE:443/tenant").unwrap();
        let mut norm_audit = AuditTrail::empty();
        let norm_resolved = block_on(resolve_client(
            &issuer,
            &clients,
            &metadata,
            &ClientIdentifier::MetadataUrl(non_canon_issuer_url),
            NOW,
            &mut norm_audit,
        ))
        .unwrap();
        assert!(norm_resolved.is_none());
        assert_eq!(
            metadata.calls(),
            0,
            "normalized issuer match must never trigger metadata fetch"
        );
        assert_eq!(
            norm_audit.events(),
            &[AuditEvent::client_metadata_rejected(
                CimdRejectionReason::DisallowedOrigin
            )]
        );
    }
}
