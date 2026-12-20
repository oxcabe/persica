//! The discovery document that this deployment publishes.
//!
//! A client reads the document before it calls any endpoint. Every member names
//! a capability that this build has, a route that it serves, or a value that
//! the specification requires before the flow that it names exists. A member
//! that the deployment cannot honour is absent rather than empty or invented.
//! The document publishes the one proof-key method that the authorization
//! endpoint accepts, so a client can detect PKCE support from the document
//! alone, as OAuth 2.1 draft section 7.10 requires. It publishes the scopes that
//! the configuration registers, and it publishes the boolean member that admits
//! the `iss` parameter of every authorization response, as RFC 9207 section 3
//! defines it.
//!
//! Metadata is a reading use case, so it has no protocol denial. A denial is an
//! outcome, and it exists only where the specification defines a rendering for
//! it. A metadata document has no such rendering, because a client that cannot
//! read the key set has no request to correct. [`discover`] therefore returns a
//! [`Decision`] or a [`Fault`], and a capability that cannot be reached is the
//! fault.

use serde::Serialize;

use crate::audit::{AuditTrail, Decision};
use crate::authorization_details::AuthorizationDetailType;
use crate::authorize::RESPONSE_TYPE_CODE;
use crate::caps::MetadataCaps;
use crate::client_credentials::GRANT_TYPE_CLIENT_CREDENTIALS;
use crate::fault::Fault;
use crate::issuer::{Endpoint, Issuer};
use crate::jwt_bearer::GRANT_TYPE_JWT_BEARER;
use crate::key::{Algorithm, PublicKeySet};
use crate::mfa::Acr;
use crate::scope::DiscoveryScopes;
use crate::session::CODE_CHALLENGE_METHOD_S256;
use crate::token::{GRANT_TYPE_AUTHORIZATION_CODE, GRANT_TYPE_REFRESH_TOKEN};
use crate::token_exchange::GRANT_TYPE_TOKEN_EXCHANGE;

/// The response types that this build issues.
///
/// The authorization-code grant is the only flow, so `code` is the only value.
/// RFC 8414 section 2 makes this member required, and a value that the build
/// cannot serve must not appear in it.
const RESPONSE_TYPES: &[&str] = &[RESPONSE_TYPE_CODE];

/// The response modes that this build applies.
///
/// The code is returned in the query component of the redirect, which is the
/// default mode for the authorization-code grant.
const RESPONSE_MODES: &[&str] = &["query"];

/// The grant types that this build supports.
///
/// The implicit grant and the password grant are absent by design, so the
/// default value of this member would be a false claim and the explicit list
/// states what the build honours.
const GRANT_TYPES: &[&str] = &[
    GRANT_TYPE_AUTHORIZATION_CODE,
    GRANT_TYPE_REFRESH_TOKEN,
    GRANT_TYPE_CLIENT_CREDENTIALS,
    GRANT_TYPE_TOKEN_EXCHANGE,
    GRANT_TYPE_JWT_BEARER,
];

/// The client authentication methods that the token endpoint applies.
///
/// Public clients identify themselves by `client_id` (`none`), and confidential
/// clients authenticate through HTTP Basic (`client_secret_basic`) or
/// `private_key_jwt` (RFC 7523 and RFC 10070).
const TOKEN_ENDPOINT_AUTH_METHODS: &[&str] = &["none", "client_secret_basic", "private_key_jwt"];

/// Client authentication methods published for the token endpoint when a mutual
/// TLS alias origin is configured (RFC 8705 section 2).
const TOKEN_ENDPOINT_AUTH_METHODS_MTLS: &[&str] = &[
    "none",
    "client_secret_basic",
    "private_key_jwt",
    "tls_client_auth",
    "self_signed_tls_client_auth",
];

/// The client authentication methods that the revocation endpoint applies.
///
/// Matches RFC 7009 section 2.1 and prevents RFC 8414's default
/// (`["client_secret_basic"]`) from hiding public-client or `private_key_jwt`
/// support.
const REVOCATION_ENDPOINT_AUTH_METHODS: &[&str] =
    &["none", "client_secret_basic", "private_key_jwt"];

/// Client authentication methods published for the revocation endpoint when a
/// mutual TLS alias origin is configured.
const REVOCATION_ENDPOINT_AUTH_METHODS_MTLS: &[&str] = &[
    "none",
    "client_secret_basic",
    "private_key_jwt",
    "tls_client_auth",
    "self_signed_tls_client_auth",
];

/// The client authentication methods that the introspection endpoint applies.
///
/// RFC 7662 sections 2.1 and 4 require authenticated confidential callers.
const INTROSPECTION_ENDPOINT_AUTH_METHODS: &[&str] = &["client_secret_basic", "private_key_jwt"];

/// Client authentication methods published for the introspection endpoint when
/// a mutual TLS alias origin is configured.
const INTROSPECTION_ENDPOINT_AUTH_METHODS_MTLS: &[&str] = &[
    "client_secret_basic",
    "private_key_jwt",
    "tls_client_auth",
    "self_signed_tls_client_auth",
];

/// Asymmetric JWS signing algorithms accepted for `private_key_jwt` client
/// authentication assertions and DPoP proofs (RFC 7518, RFC 9864, and RFC 9964).
const ASYMMETRIC_SIGNING_ALGS: &[&str] = &[
    "ES256",
    "Ed25519",
    "ES384",
    "ML-DSA-44",
    "ML-DSA-65",
    "ML-DSA-87",
];

/// The proof-key code challenge methods that this build accepts.
///
/// RFC 7636 section 4.2 defines `S256` and `plain`, and this server accepts
/// `S256` alone, because `plain` sends the verifier in the authorization
/// request and gives up the protection that PKCE exists to provide. RFC 9700
/// section 2.1.1 requires the server to support PKCE and recommends that it
/// publish the methods, and OAuth 2.1 draft section 7.10 makes detection a
/// requirement. The list states the method that the authorization endpoint
/// enforces, so a client that reads it cannot select `plain`.
const CODE_CHALLENGE_METHODS: &[&str] = &[CODE_CHALLENGE_METHOD_S256];

/// The subject identifier types that this build issues.
///
/// A public subject identifier is the same value for every client, which is the
/// only policy this build implements. A pairwise identifier needs a
/// per-client derivation that does not exist yet.
const SUBJECT_TYPES: &[&str] = &["public"];

/// The standard OpenID Connect claims that this provider can return in ID
/// tokens or from the UserInfo endpoint.
const CLAIMS_SUPPORTED: &[&str] = &[
    "sub",
    "name",
    "preferred_username",
    "email",
    "email_verified",
    "auth_time",
    "nonce",
    "acr",
    "amr",
];

/// Back-channel mutual TLS endpoint aliases published under RFC 8705
/// section 5 (`mtls_endpoint_aliases`).
///
/// # Security invariant
///
/// Contains only back-channel OAuth endpoints plus `userinfo_endpoint`, and
/// never contains `authorization_endpoint` or `end_session_endpoint`, keeping
/// browser-facing endpoints strictly off the mutual TLS listener.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MtlsEndpointAliases {
    /// Mutual TLS alias URL for the pushed authorization request endpoint.
    pushed_authorization_request_endpoint: String,
    /// Mutual TLS alias URL for the token endpoint.
    token_endpoint: String,
    /// Mutual TLS alias URL for the revocation endpoint.
    revocation_endpoint: String,
    /// Mutual TLS alias URL for the introspection endpoint.
    introspection_endpoint: String,
    /// Mutual TLS alias URL for the OpenID Connect UserInfo endpoint.
    userinfo_endpoint: String,
}

impl MtlsEndpointAliases {
    /// Derives canonical mutual TLS endpoint aliases from `mtls_issuer`.
    #[must_use]
    pub fn from_issuer(mtls_issuer: &Issuer) -> MtlsEndpointAliases {
        MtlsEndpointAliases {
            pushed_authorization_request_endpoint: mtls_issuer.endpoint_url(Endpoint::Par),
            token_endpoint: mtls_issuer.endpoint_url(Endpoint::Token),
            revocation_endpoint: mtls_issuer.endpoint_url(Endpoint::Revocation),
            introspection_endpoint: mtls_issuer.endpoint_url(Endpoint::Introspection),
            userinfo_endpoint: mtls_issuer.endpoint_url(Endpoint::Userinfo),
        }
    }

    /// Returns the mutual TLS pushed authorization request endpoint URL.
    #[must_use]
    pub fn pushed_authorization_request_endpoint(&self) -> &str {
        &self.pushed_authorization_request_endpoint
    }

    /// Returns the mutual TLS token endpoint URL.
    #[must_use]
    pub fn token_endpoint(&self) -> &str {
        &self.token_endpoint
    }

    /// Returns the mutual TLS revocation endpoint URL.
    #[must_use]
    pub fn revocation_endpoint(&self) -> &str {
        &self.revocation_endpoint
    }

    /// Returns the mutual TLS introspection endpoint URL.
    #[must_use]
    pub fn introspection_endpoint(&self) -> &str {
        &self.introspection_endpoint
    }

    /// Returns the mutual TLS UserInfo endpoint URL.
    #[must_use]
    pub fn userinfo_endpoint(&self) -> &str {
        &self.userinfo_endpoint
    }
}

/// The discovery document that this deployment publishes.
///
/// The value is a snapshot of one deployment: the issuer, the three endpoint
/// URLs that are derived from it, the scopes that the configuration registers,
/// and the signing algorithms that the published key set names. The fixed
/// capability lists are the constants that this build honours, and the two
/// values that vary per deployment are supplied by the caller, so the typed
/// value and the serialized form cannot disagree.
///
/// # Security invariant
///
/// Every member states one of three facts: a capability that this build has, a
/// route that it serves, or a value that the specification requires. The
/// authorization endpoint serves the flow that `response_types_supported`,
/// `response_modes_supported`, and `grant_types_supported` name, and it accepts
/// the proof-key method and the scopes that the document publishes, so a client
/// cannot select a flow, a mode, a scope, or a method that the server would
/// refuse. The issuer member is the configured value byte for byte, so a client
/// that compares it against the `iss` parameter of an authorization response
/// and the `iss` claim of a token compares one value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryDocument {
    issuer: Issuer,
    authorization_endpoint: String,
    pushed_authorization_request_endpoint: String,
    token_endpoint: String,
    revocation_endpoint: String,
    introspection_endpoint: String,
    userinfo_endpoint: String,
    end_session_endpoint: String,
    jwks_uri: String,
    scopes: DiscoveryScopes,
    id_token_signing_alg_values_supported: Vec<Algorithm>,
    require_pushed_authorization_requests: bool,
    mtls_endpoint_aliases: Option<MtlsEndpointAliases>,
    authorization_details_types_supported: Vec<AuthorizationDetailType>,
    client_id_metadata_document_supported: bool,
}

impl DiscoveryDocument {
    /// Returns the issuer identifier that this deployment publishes.
    ///
    /// # Security invariant
    ///
    /// The value is the configured issuer byte for byte, never a normalized or
    /// re-rendered form, so the mix-up defence and the token claim compare one
    /// string.
    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// Returns the URL of the authorization endpoint.
    ///
    /// # Security invariant
    ///
    /// The URL is the configured issuer with one fixed path appended, so a
    /// client reaches the route that this server serves and never a route on
    /// another origin.
    #[must_use]
    pub fn authorization_endpoint(&self) -> &str {
        &self.authorization_endpoint
    }

    /// Returns the URL of the pushed authorization request endpoint (RFC 9126).
    ///
    /// # Security invariant
    ///
    /// The URL is the configured issuer with one fixed path appended, so a
    /// client reaches the route that this server serves and never a route on
    /// another origin.
    #[must_use]
    pub fn pushed_authorization_request_endpoint(&self) -> &str {
        &self.pushed_authorization_request_endpoint
    }

    /// Returns the URL of the token endpoint.
    ///
    /// # Security invariant
    ///
    /// The URL is the configured issuer with one fixed path appended, so a
    /// client reaches the route that this server serves and never a route on
    /// another origin.
    #[must_use]
    pub fn token_endpoint(&self) -> &str {
        &self.token_endpoint
    }

    /// Returns the URL of the token revocation endpoint.
    ///
    /// # Security invariant
    ///
    /// The URL is the configured issuer with one fixed path appended, so a
    /// client reaches the route that this server serves and never a route on
    /// another origin.
    #[must_use]
    pub fn revocation_endpoint(&self) -> &str {
        &self.revocation_endpoint
    }

    /// Returns the URL of the token introspection endpoint.
    ///
    /// # Security invariant
    ///
    /// The URL is the configured issuer with one fixed path appended, so a
    /// client reaches the route that this server serves and never a route on
    /// another origin.
    #[must_use]
    pub fn introspection_endpoint(&self) -> &str {
        &self.introspection_endpoint
    }

    /// Returns the URL of the OpenID Connect UserInfo endpoint.
    ///
    /// # Security invariant
    ///
    /// The URL is the configured issuer with one fixed path appended, so a
    /// client reaches the route that this server serves and never a route on
    /// another origin.
    #[must_use]
    pub fn userinfo_endpoint(&self) -> &str {
        &self.userinfo_endpoint
    }

    /// Returns the URL of the OpenID Connect RP-initiated end-session endpoint.
    ///
    /// # Security invariant
    ///
    /// The URL is the configured issuer with one fixed path appended, so a
    /// client reaches the route that this server serves and never a route on
    /// another origin.
    #[must_use]
    pub fn end_session_endpoint(&self) -> &str {
        &self.end_session_endpoint
    }

    /// Returns the standard OpenID Connect claims supported by this provider.
    #[must_use]
    pub fn claims_supported(&self) -> &'static [&'static str] {
        CLAIMS_SUPPORTED
    }

    /// Returns the closed Authentication Context Class Reference (`acr`) values
    /// that this provider emits on OpenID Connect ID tokens.
    #[must_use]
    pub fn acr_values_supported(&self) -> &'static [&'static str] {
        Acr::SUPPORTED
    }

    /// Returns the URL of the key set document.
    ///
    /// # Security invariant
    ///
    /// The URL is the configured issuer with one fixed path appended, and the
    /// document publishes a key set that the key directory reported, so a
    /// client that fetches it can predict the content from the same decision.
    #[must_use]
    pub fn jwks_uri(&self) -> &str {
        &self.jwks_uri
    }

    /// Returns the response types that this build issues.
    ///
    /// # Security invariant
    ///
    /// The list holds only the response type that the authorization endpoint
    /// implements, so a client cannot request an implicit response and receive
    /// a token from the fragment.
    #[must_use]
    pub fn response_types_supported(&self) -> &'static [&'static str] {
        RESPONSE_TYPES
    }

    /// Returns the response modes that this build applies.
    ///
    /// # Security invariant
    ///
    /// The list holds only the mode that the authorization endpoint implements,
    /// so a client cannot select a mode that would move the response out of the
    /// query component.
    #[must_use]
    pub fn response_modes_supported(&self) -> &'static [&'static str] {
        RESPONSE_MODES
    }

    /// Returns the grant types that this build supports.
    ///
    /// # Security invariant
    ///
    /// The list is explicit and holds only the implemented grant, so the
    /// specification default, which includes the implicit grant, never becomes
    /// a claim of this document.
    #[must_use]
    pub fn grant_types_supported(&self) -> &'static [&'static str] {
        GRANT_TYPES
    }

    /// Returns the client authentication methods that the token endpoint
    /// applies.
    ///
    /// # Security invariant
    ///
    /// The list holds only the method that the token endpoint enforces, so a
    /// client cannot select a method that no route checks. The explicit `none`
    /// entry states that no client authenticates at the token endpoint and
    /// prevents the RFC 8414 default of `client_secret_basic` from applying.
    #[must_use]
    pub fn token_endpoint_auth_methods_supported(&self) -> &'static [&'static str] {
        if self.mtls_endpoint_aliases.is_some() {
            TOKEN_ENDPOINT_AUTH_METHODS_MTLS
        } else {
            TOKEN_ENDPOINT_AUTH_METHODS
        }
    }

    /// Returns the JWS signing algorithms accepted for `private_key_jwt`
    /// authentication at the token endpoint.
    #[must_use]
    pub fn token_endpoint_auth_signing_alg_values_supported(&self) -> &'static [&'static str] {
        ASYMMETRIC_SIGNING_ALGS
    }

    /// Returns the client authentication methods that the revocation endpoint
    /// applies.
    ///
    /// # Security invariant
    ///
    /// Publishes `none`, `client_secret_basic`, and `private_key_jwt`
    /// explicitly (and mutual TLS methods when a mutual TLS alias origin is
    /// configured) so callers do not fall back to RFC 8414's default.
    #[must_use]
    pub fn revocation_endpoint_auth_methods_supported(&self) -> &'static [&'static str] {
        if self.mtls_endpoint_aliases.is_some() {
            REVOCATION_ENDPOINT_AUTH_METHODS_MTLS
        } else {
            REVOCATION_ENDPOINT_AUTH_METHODS
        }
    }

    /// Returns the JWS signing algorithms accepted for `private_key_jwt`
    /// authentication at the revocation endpoint.
    #[must_use]
    pub fn revocation_endpoint_auth_signing_alg_values_supported(&self) -> &'static [&'static str] {
        ASYMMETRIC_SIGNING_ALGS
    }

    /// Returns the client authentication methods that the introspection
    /// endpoint applies.
    ///
    /// # Security invariant
    ///
    /// Publishes `client_secret_basic` and `private_key_jwt` (and mutual TLS
    /// methods when a mutual TLS alias origin is configured) so public clients
    /// cannot assume unauthenticated introspection is permitted.
    #[must_use]
    pub fn introspection_endpoint_auth_methods_supported(&self) -> &'static [&'static str] {
        if self.mtls_endpoint_aliases.is_some() {
            INTROSPECTION_ENDPOINT_AUTH_METHODS_MTLS
        } else {
            INTROSPECTION_ENDPOINT_AUTH_METHODS
        }
    }

    /// Returns the RFC 8705 section 5 mutual TLS endpoint aliases when a
    /// mutual TLS listener origin is configured.
    #[must_use]
    pub fn mtls_endpoint_aliases(&self) -> Option<&MtlsEndpointAliases> {
        self.mtls_endpoint_aliases.as_ref()
    }

    /// Reports whether the deployment advertises RFC 8705 section 3
    /// certificate-bound access tokens (`Some(true)` when a mutual TLS alias
    /// origin is configured, `None` otherwise).
    #[must_use]
    pub const fn tls_client_certificate_bound_access_tokens(&self) -> Option<bool> {
        if self.mtls_endpoint_aliases.is_some() {
            Some(true)
        } else {
            None
        }
    }

    /// Returns the JWS signing algorithms accepted for `private_key_jwt`
    /// authentication at the introspection endpoint.
    #[must_use]
    pub fn introspection_endpoint_auth_signing_alg_values_supported(
        &self,
    ) -> &'static [&'static str] {
        ASYMMETRIC_SIGNING_ALGS
    }

    /// Returns the JWS signing algorithms accepted for RFC 9449 DPoP proofs.
    #[must_use]
    pub fn dpop_signing_alg_values_supported(&self) -> &'static [&'static str] {
        ASYMMETRIC_SIGNING_ALGS
    }

    /// Reports whether the deployment requires every authorization request to
    /// arrive through Pushed Authorization Requests (RFC 9126 section 5).
    #[must_use]
    pub const fn require_pushed_authorization_requests(&self) -> bool {
        self.require_pushed_authorization_requests
    }

    /// Returns the proof-key code challenge methods that this build accepts.
    ///
    /// # Security invariant
    ///
    /// The list holds only the method that the authorization endpoint accepts,
    /// so a client that reads it cannot select a method that the endpoint
    /// refuses. `plain` is absent, so the document never invites the request
    /// that sends the verifier in the clear.
    #[must_use]
    pub fn code_challenge_methods_supported(&self) -> &'static [&'static str] {
        CODE_CHALLENGE_METHODS
    }

    /// Returns the scopes that this build recognizes.
    ///
    /// The set is the union of the scope sets that the configuration registers,
    /// which the caller supplied. An empty set is a real value, and the
    /// renderer omits the member rather than publishing an empty array, because
    /// an empty array states that the deployment supports no scope at all.
    ///
    /// # Security invariant
    ///
    /// Every token is a value that the configuration registered, and the
    /// authorization endpoint refuses a request outside a client's registered
    /// set, so a client cannot widen an authorization from the document. The
    /// set is a [`DiscoveryScopes`], so a value that was not validated through
    /// [`crate::Scope`] cannot reach the member.
    #[must_use]
    pub fn scopes_supported(&self) -> &DiscoveryScopes {
        &self.scopes
    }

    /// Reports whether the authorization response carries `iss`.
    ///
    /// RFC 9207 section 3 defines the member, and it states that an omitted
    /// boolean is `false`. This server adds the `iss` parameter to every
    /// authorization response, in the success and in the error, so the member
    /// states `true` and never the default.
    ///
    /// # Security invariant
    ///
    /// The value is a constant of the build, and the parameter that it admits
    /// is added by the location builder that both authorization answers use.
    /// The document therefore cannot claim support that no response exercises,
    /// and a client that reads the member can rely on the parameter in a
    /// response that the server did not expect it to send.
    #[must_use]
    pub const fn authorization_response_iss_parameter_supported(&self) -> bool {
        true
    }

    /// Returns the subject identifier types that this build issues.
    ///
    /// # Security invariant
    ///
    /// The list holds only the public subject type, so a client cannot assume a
    /// per-client identifier derivation that the server does not perform.
    #[must_use]
    pub fn subject_types_supported(&self) -> &'static [&'static str] {
        SUBJECT_TYPES
    }

    /// Returns the signature algorithms of the published key set.
    ///
    /// The list holds one entry per distinct algorithm in publication order, so
    /// the first entry is the algorithm of the first published key.
    ///
    /// # Security invariant
    ///
    /// Every entry is the algorithm of a key that the key directory reported,
    /// so a client that selects an algorithm from this list selects one whose
    /// verification key the key set publishes. The list cannot name an
    /// algorithm that this build does not sign with.
    #[must_use]
    pub fn id_token_signing_alg_values_supported(&self) -> &[Algorithm] {
        &self.id_token_signing_alg_values_supported
    }

    /// Returns the sorted, deduplicated RFC 9396 `authorization_details` type
    /// identifiers configured for this deployment.
    #[must_use]
    pub fn authorization_details_types_supported(&self) -> &[AuthorizationDetailType] {
        &self.authorization_details_types_supported
    }

    /// Reports whether the deployment enables Client ID Metadata Documents
    /// (`client_id_metadata_document_supported`).
    #[must_use]
    pub const fn client_id_metadata_document_supported(&self) -> bool {
        self.client_id_metadata_document_supported
    }

    /// Renders the document as a JSON object.
    ///
    /// The member order is the publication order, so two deployments differ
    /// only where their values differ.
    ///
    /// # Security invariant
    ///
    /// The projection lists every member and no other, so a member cannot reach
    /// the document without an edit that a reviewer sees. The renderer reads no
    /// clock, no file, and no environment, so the bytes depend only on the
    /// decision that produced the value. An empty scope set leaves
    /// `scopes_supported` out of the object rather than publishing an empty
    /// array, so the document never states that the deployment supports no
    /// scope.
    #[must_use]
    pub fn to_json(&self) -> String {
        let scopes = if self.scopes.is_empty() {
            None
        } else {
            Some(self.scopes.tokens().collect::<Vec<&str>>())
        };
        let authorization_details_types = if self.authorization_details_types_supported.is_empty() {
            None
        } else {
            Some(
                self.authorization_details_types_supported
                    .iter()
                    .map(AuthorizationDetailType::as_str)
                    .collect::<Vec<&str>>(),
            )
        };
        let document = Document {
            issuer: self.issuer.as_str(),
            authorization_endpoint: &self.authorization_endpoint,
            pushed_authorization_request_endpoint: &self.pushed_authorization_request_endpoint,
            token_endpoint: &self.token_endpoint,
            revocation_endpoint: &self.revocation_endpoint,
            introspection_endpoint: &self.introspection_endpoint,
            userinfo_endpoint: &self.userinfo_endpoint,
            end_session_endpoint: &self.end_session_endpoint,
            jwks_uri: &self.jwks_uri,
            response_types_supported: self.response_types_supported(),
            response_modes_supported: self.response_modes_supported(),
            grant_types_supported: self.grant_types_supported(),
            token_endpoint_auth_methods_supported: self.token_endpoint_auth_methods_supported(),
            token_endpoint_auth_signing_alg_values_supported: self
                .token_endpoint_auth_signing_alg_values_supported(),
            revocation_endpoint_auth_methods_supported: self
                .revocation_endpoint_auth_methods_supported(),
            revocation_endpoint_auth_signing_alg_values_supported: self
                .revocation_endpoint_auth_signing_alg_values_supported(),
            introspection_endpoint_auth_methods_supported: self
                .introspection_endpoint_auth_methods_supported(),
            introspection_endpoint_auth_signing_alg_values_supported: self
                .introspection_endpoint_auth_signing_alg_values_supported(),
            code_challenge_methods_supported: self.code_challenge_methods_supported(),
            dpop_signing_alg_values_supported: self.dpop_signing_alg_values_supported(),
            scopes_supported: scopes,
            claims_supported: self.claims_supported(),
            acr_values_supported: self.acr_values_supported(),
            subject_types_supported: self.subject_types_supported(),
            id_token_signing_alg_values_supported: self
                .id_token_signing_alg_values_supported
                .iter()
                .map(|algorithm| algorithm.name())
                .collect(),
            authorization_response_iss_parameter_supported: self
                .authorization_response_iss_parameter_supported(),
            require_pushed_authorization_requests: self.require_pushed_authorization_requests(),
            tls_client_certificate_bound_access_tokens: self
                .tls_client_certificate_bound_access_tokens(),
            mtls_endpoint_aliases: self.mtls_endpoint_aliases.as_ref(),
            authorization_details_types_supported: authorization_details_types,
            client_id_metadata_document_supported: self
                .client_id_metadata_document_supported
                .then_some(true),
        };
        serde_json::to_string(&document).expect("a fixed structure of strings serializes")
    }
}

/// Builds the discovery document that this deployment publishes.
///
/// The document is built from the capability context: the issuer, the scope set
/// that the caller supplies, the deployment policy, and the algorithm list that
/// the key directory reports, so the document and the key set cannot disagree
/// about the signature algorithm. The caller supplies the scope set because the
/// union of the registered sets is a configuration value and no capability
/// enumerates the registrations.
///
/// A driving port returns a decision or a fault. A protocol denial is an
/// outcome and never a fault, and an unreachable capability is a fault and
/// never an outcome. This use case has no denial path, because a metadata
/// document has no protocol denial: the specification defines no error body for
/// it, and a client that cannot read it has no request to correct.
///
/// # Security invariant
///
/// A document whose key set is unknown would publish a `jwks_uri` whose content
/// no client can predict, so a key directory that cannot be reached produces no
/// document and returns [`Fault::Unavailable`] with the capability name that the
/// adapter reported. The audit trail is empty on both paths, because publishing
/// metadata is not a security event. The issuer, the endpoints, and the scope
/// set are the values in the document that derive from configuration, and each
/// one is copied unchanged.
///
/// # Error Conditions
///
/// Returns [`Fault::Unavailable`] when the key directory cannot be reached. The
/// fault names the capability and never the component that implements it.
///
/// # Examples
///
/// ```
/// # use carozo::{
/// #     Algorithm, DiscoveryScopes, Issuer, KeyDirectory, KeyId, Lifetime, MetadataCaps, Policy,
/// #     PolicyLifetimes, PortFuture, PublicKey, PublicKeySet, Scope, discover,
/// # };
/// # struct FixtureKeys(PublicKeySet);
/// # impl KeyDirectory for FixtureKeys {
/// #     fn keys(&self) -> PortFuture<'_, PublicKeySet> {
/// #         let keys = self.0.clone();
/// #         Box::pin(async move { Ok(keys) })
/// #     }
/// # }
/// # fn block_on<F: core::future::Future>(future: F) -> F::Output {
/// #     let mut future = core::pin::pin!(future);
/// #     let waker = core::task::Waker::noop();
/// #     let mut context = core::task::Context::from_waker(waker);
/// #     loop {
/// #         if let core::task::Poll::Ready(output) = future.as_mut().poll(&mut context) {
/// #             return output;
/// #         }
/// #     }
/// # }
/// const P256_GX: [u8; 32] = [
///     0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
///     0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
///     0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
///     0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
/// ];
/// const P256_GY: [u8; 32] = [
///     0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
///     0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
///     0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
///     0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
/// ];
/// let key = PublicKey::es256(
///     KeyId::parse("2026-11-signing").unwrap(),
///     P256_GX,
///     P256_GY,
/// )
/// .unwrap();
/// let keys = PublicKeySet::single(key);
/// let issuer = Issuer::parse("https://example.com/tenant").unwrap();
/// let directory = FixtureKeys(keys);
/// let scopes = DiscoveryScopes::from_scope(&Scope::parse("example:read").unwrap());
/// let policy = Policy::new(PolicyLifetimes {
///     access_token: Lifetime::from_millis(900_000),
///     refresh_token: Lifetime::from_millis(86_400_000),
///     authorization_code: Lifetime::from_millis(60_000),
///     parked_request: Lifetime::from_millis(300_000),
///     identifier_token: Lifetime::from_millis(300_000),
///     session: Lifetime::from_millis(3_600_000),
/// });
/// let caps = MetadataCaps {
///     issuer: &issuer,
///     keys: &directory,
///     scopes: &scopes,
///     policy: &policy,
///     mtls_issuer: None,
///     authorization_details_types: &[],
/// };
///
/// let decision = block_on(discover(&caps)).expect("the key set is published");
/// let document = decision.outcome.granted().expect("the decision is granted");
/// assert_eq!(
///     document.authorization_endpoint(),
///     "https://example.com/tenant/oauth2/authorize",
/// );
///
/// let rendered: serde_json::Value = serde_json::from_str(&document.to_json()).unwrap();
/// assert_eq!(rendered["issuer"], "https://example.com/tenant");
/// assert_eq!(rendered["scopes_supported"], serde_json::json!(["example:read"]));
/// assert_eq!(rendered["authorization_response_iss_parameter_supported"], true);
/// assert_eq!(
///     rendered["id_token_signing_alg_values_supported"],
///     serde_json::json!(["ES256"]),
/// );
/// ```
pub async fn discover(caps: &MetadataCaps<'_>) -> Result<Decision<DiscoveryDocument>, Fault> {
    let keys = caps.keys.keys().await.map_err(Fault::Unavailable)?;
    let mut authorization_details_types_supported = caps.authorization_details_types.to_vec();
    authorization_details_types_supported.sort();
    authorization_details_types_supported.dedup();
    let document = DiscoveryDocument {
        issuer: caps.issuer.clone(),
        authorization_endpoint: caps.issuer.endpoint_url(Endpoint::Authorize),
        pushed_authorization_request_endpoint: caps.issuer.endpoint_url(Endpoint::Par),
        token_endpoint: caps.issuer.endpoint_url(Endpoint::Token),
        revocation_endpoint: caps.issuer.endpoint_url(Endpoint::Revocation),
        introspection_endpoint: caps.issuer.endpoint_url(Endpoint::Introspection),
        userinfo_endpoint: caps.issuer.endpoint_url(Endpoint::Userinfo),
        end_session_endpoint: caps.issuer.endpoint_url(Endpoint::EndSession),
        jwks_uri: caps.issuer.endpoint_url(Endpoint::Jwks),
        scopes: caps.scopes.clone(),
        id_token_signing_alg_values_supported: published_algorithms(&keys),
        require_pushed_authorization_requests: caps.policy.require_pushed_authorization_requests(),
        mtls_endpoint_aliases: caps.mtls_issuer.map(MtlsEndpointAliases::from_issuer),
        authorization_details_types_supported,
        client_id_metadata_document_supported: caps.policy.cimd_supported(),
    };
    Ok(Decision::granted(document, AuditTrail::empty()))
}

/// Collects the distinct algorithms of a published key set, in publication
/// order.
///
/// The set holds at least one key, so the result holds at least one algorithm.
/// The document therefore never publishes an empty algorithm list, which would
/// leave a client unable to select a signature algorithm.
fn published_algorithms(keys: &PublicKeySet) -> Vec<Algorithm> {
    let mut algorithms = Vec::new();
    for key in keys.keys() {
        let algorithm = key.algorithm();
        if !algorithms.contains(&algorithm) {
            algorithms.push(algorithm);
        }
    }
    algorithms
}

/// The published document, which is the projection that the serializer sees.
///
/// The struct lists every member in the publication order, so the serializer
/// cannot emit a member that is not written here and cannot reorder the members
/// that are.
#[derive(Serialize)]
struct Document<'a> {
    /// The issuer identifier, unchanged.
    issuer: &'a str,
    /// The authorization endpoint URL.
    authorization_endpoint: &'a str,
    /// The pushed authorization request endpoint URL.
    pushed_authorization_request_endpoint: &'a str,
    /// The token endpoint URL.
    token_endpoint: &'a str,
    /// The token revocation endpoint URL.
    revocation_endpoint: &'a str,
    /// The token introspection endpoint URL.
    introspection_endpoint: &'a str,
    /// The OpenID Connect UserInfo endpoint URL.
    userinfo_endpoint: &'a str,
    /// The OpenID Connect RP-initiated end-session endpoint URL.
    end_session_endpoint: &'a str,
    /// The key set URL.
    jwks_uri: &'a str,
    /// The response types that this build issues.
    response_types_supported: &'static [&'static str],
    /// The response modes that this build applies.
    response_modes_supported: &'static [&'static str],
    /// The grant types that this build supports.
    grant_types_supported: &'static [&'static str],
    /// The client authentication methods that the token endpoint applies.
    token_endpoint_auth_methods_supported: &'static [&'static str],
    /// The JWS signing algorithms accepted for `private_key_jwt` at the token
    /// endpoint.
    token_endpoint_auth_signing_alg_values_supported: &'static [&'static str],
    /// The client authentication methods that the revocation endpoint applies.
    revocation_endpoint_auth_methods_supported: &'static [&'static str],
    /// The JWS signing algorithms accepted for `private_key_jwt` at the
    /// revocation endpoint.
    revocation_endpoint_auth_signing_alg_values_supported: &'static [&'static str],
    /// The client authentication methods that the introspection endpoint applies.
    introspection_endpoint_auth_methods_supported: &'static [&'static str],
    /// The JWS signing algorithms accepted for `private_key_jwt` at the
    /// introspection endpoint.
    introspection_endpoint_auth_signing_alg_values_supported: &'static [&'static str],
    /// The proof-key code challenge methods that this build accepts.
    code_challenge_methods_supported: &'static [&'static str],
    /// The JWS signing algorithms accepted for DPoP proofs (RFC 9449).
    dpop_signing_alg_values_supported: &'static [&'static str],
    /// The scopes that this build recognizes.
    ///
    /// The member is absent when the deployment registers no scope, so the
    /// omission is the value and never an empty array.
    #[serde(skip_serializing_if = "Option::is_none")]
    scopes_supported: Option<Vec<&'a str>>,
    /// The standard OpenID Connect claims supported by this provider.
    claims_supported: &'static [&'static str],
    /// The Authentication Context Class Reference (`acr`) values supported by
    /// this provider.
    acr_values_supported: &'static [&'static str],
    /// The subject identifier types that this build issues.
    subject_types_supported: &'static [&'static str],
    /// The signature algorithms of the published key set.
    id_token_signing_alg_values_supported: Vec<&'static str>,
    /// Whether the authorization response carries the `iss` parameter.
    authorization_response_iss_parameter_supported: bool,
    /// Whether the authorization endpoint requires Pushed Authorization
    /// Requests for every client (RFC 9126 section 5).
    require_pushed_authorization_requests: bool,
    /// Whether mutual-TLS certificate-bound access tokens are supported
    /// (RFC 8705 section 3.3).
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_client_certificate_bound_access_tokens: Option<bool>,
    /// Back-channel mutual TLS endpoint aliases (RFC 8705 section 5).
    #[serde(skip_serializing_if = "Option::is_none")]
    mtls_endpoint_aliases: Option<&'a MtlsEndpointAliases>,
    /// Supported RFC 9396 `authorization_details` type identifiers, omitted
    /// when none are configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    authorization_details_types_supported: Option<Vec<&'a str>>,
    /// Whether Client ID Metadata Documents are enabled, omitted when
    /// disabled.
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id_metadata_document_supported: Option<bool>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault::Unavailable;
    use crate::key::{KeyId, PublicKey};
    use crate::scope::Scope;
    use crate::test_support::{FixtureKeys, block_on, default_policy};
    use proptest::prelude::*;

    /// The member set that the document publishes, in the published order.
    ///
    /// Adding a member to the document requires an edit to this list, so a new
    /// claim is a deliberate change that a reviewer sees. `scopes_supported` is
    /// present when the deployment registers a scope and absent when it
    /// registers none, so the omission is measured by its own test.
    const EXPECTED_MEMBERS: [&str; 27] = [
        "issuer",
        "authorization_endpoint",
        "pushed_authorization_request_endpoint",
        "token_endpoint",
        "revocation_endpoint",
        "introspection_endpoint",
        "userinfo_endpoint",
        "end_session_endpoint",
        "jwks_uri",
        "response_types_supported",
        "response_modes_supported",
        "grant_types_supported",
        "token_endpoint_auth_methods_supported",
        "token_endpoint_auth_signing_alg_values_supported",
        "revocation_endpoint_auth_methods_supported",
        "revocation_endpoint_auth_signing_alg_values_supported",
        "introspection_endpoint_auth_methods_supported",
        "introspection_endpoint_auth_signing_alg_values_supported",
        "code_challenge_methods_supported",
        "dpop_signing_alg_values_supported",
        "scopes_supported",
        "claims_supported",
        "acr_values_supported",
        "subject_types_supported",
        "id_token_signing_alg_values_supported",
        "authorization_response_iss_parameter_supported",
        "require_pushed_authorization_requests",
    ];

    /// The members whose published value is a JSON string.
    const STRING_MEMBERS: [&str; 9] = [
        "issuer",
        "authorization_endpoint",
        "pushed_authorization_request_endpoint",
        "token_endpoint",
        "revocation_endpoint",
        "introspection_endpoint",
        "userinfo_endpoint",
        "end_session_endpoint",
        "jwks_uri",
    ];

    /// The members whose published value is a JSON boolean.
    const BOOLEAN_MEMBERS: [&str; 2] = [
        "authorization_response_iss_parameter_supported",
        "require_pushed_authorization_requests",
    ];

    /// The scope set that a test supplies, which stands for the union that the
    /// configuration registers.
    fn fixture_scopes() -> DiscoveryScopes {
        DiscoveryScopes::from_scope(
            &Scope::parse("example:read example:write").expect("a valid scope"),
        )
    }

    /// The members that the stored specification text requires.
    ///
    /// RFC 8414 section 2 makes `issuer`, `authorization_endpoint`,
    /// `token_endpoint`, and `response_types_supported` required, and it makes
    /// `jwks_uri` optional. OpenID Connect Discovery section 3 makes the same
    /// four members required and adds `jwks_uri`, `subject_types_supported`,
    /// and `id_token_signing_alg_values_supported`. `userinfo_endpoint` and
    /// `registration_endpoint` are recommended there, and this build does not
    /// implement them, so they are absent.
    const REQUIRED_BY_SPECIFICATION: [&str; 7] = [
        "issuer",
        "authorization_endpoint",
        "token_endpoint",
        "jwks_uri",
        "response_types_supported",
        "subject_types_supported",
        "id_token_signing_alg_values_supported",
    ];

    /// The members that this build must not publish.
    ///
    /// Dynamic client registration is not implemented, so
    /// `registration_endpoint` remains absent.
    const FORBIDDEN_MEMBERS: [&str; 1] = ["registration_endpoint"];

    /// The algorithms that this build signs with, as the test oracle.
    ///
    /// A new algorithm variant requires an entry here, so the document and the
    /// key set are checked against the same list.
    const SIGNING_ALGORITHMS: [Algorithm; 2] = [Algorithm::Es256, Algorithm::Ed25519];

    /// The key directory state that a test supplies.
    enum KeyFixture {
        /// The directory reports this set.
        Published(PublicKeySet),
        /// The directory reports that the capability is unavailable.
        Unavailable,
    }

    fn issuer(value: &str) -> Issuer {
        Issuer::parse(value).expect("the test value is an accepted issuer")
    }

    fn fixture_keys(algorithm: Algorithm) -> PublicKeySet {
        let kid = KeyId::parse("2026-11-signing").expect("a valid identifier");
        let key = match algorithm {
            Algorithm::Es256 => {
                let (x, y) = carozo_crypto::Es256SigningKey::from_scalar([1_u8; 32])
                    .expect("valid P-256 scalar")
                    .public_key()
                    .coordinates();
                PublicKey::es256(kid, x, y).expect("valid P-256 public key")
            }
            Algorithm::Ed25519 => {
                let bytes = carozo_crypto::Ed25519SigningKey::from_seed([1_u8; 32])
                    .public_key()
                    .as_bytes();
                PublicKey::ed25519(kid, bytes).expect("valid Ed25519 public key")
            }
            Algorithm::Es384 => {
                let (x, y) = carozo_crypto::Es384SigningKey::from_scalar([1_u8; 48])
                    .expect("valid P-384 scalar")
                    .public_key()
                    .coordinates();
                PublicKey::es384(kid, x, y).expect("valid P-384 public key")
            }
            Algorithm::MlDsa44 | Algorithm::MlDsa65 | Algorithm::MlDsa87 => {
                let variant = match algorithm {
                    Algorithm::MlDsa44 => carozo_crypto::MlDsaVariant::MlDsa44,
                    Algorithm::MlDsa65 => carozo_crypto::MlDsaVariant::MlDsa65,
                    _ => carozo_crypto::MlDsaVariant::MlDsa87,
                };
                let pub_key =
                    carozo_crypto::MlDsaSigningKey::from_seed(variant, [1_u8; 32]).public_key();
                PublicKey::ml_dsa(kid, algorithm, pub_key.as_bytes())
                    .expect("valid ML-DSA public key")
            }
        };
        PublicKeySet::single(key)
    }

    fn publish_with(
        issuer: &Issuer,
        keys: KeyFixture,
    ) -> Result<Decision<DiscoveryDocument>, Fault> {
        let directory = match keys {
            KeyFixture::Published(keys) => FixtureKeys::published(keys),
            KeyFixture::Unavailable => FixtureKeys::unavailable(),
        };
        let scopes = fixture_scopes();
        let policy = default_policy();
        let caps = MetadataCaps {
            issuer,
            keys: &directory,
            scopes: &scopes,
            policy: &policy,
            mtls_issuer: None,
            authorization_details_types: &[],
        };
        block_on(discover(&caps))
    }

    /// Publishes a document with one published ES256 key and the fixture scope
    /// set, and asserts the invariant that every served document carries an
    /// empty trail.
    fn publish_for(issuer: &Issuer) -> DiscoveryDocument {
        let decision = publish_with(
            issuer,
            KeyFixture::Published(fixture_keys(Algorithm::Es256)),
        )
        .expect("the key set is published");
        assert!(
            decision.audit.is_empty(),
            "publishing metadata is not a security event"
        );
        decision
            .outcome
            .granted()
            .expect("the use case has no denial")
    }

    /// Publishes a document for one supplied scope set.
    fn publish_with_scopes(issuer: &Issuer, scopes: &DiscoveryScopes) -> DiscoveryDocument {
        let directory = FixtureKeys::published(fixture_keys(Algorithm::Es256));
        let policy = default_policy();
        let caps = MetadataCaps {
            issuer,
            keys: &directory,
            scopes,
            policy: &policy,
            mtls_issuer: None,
            authorization_details_types: &[],
        };
        block_on(discover(&caps))
            .expect("the key set is published")
            .outcome
            .granted()
            .expect("the use case has no denial")
    }

    fn rendered(document: &DiscoveryDocument) -> serde_json::Value {
        serde_json::from_str(&document.to_json()).expect("the rendered document is JSON")
    }

    /// The path segments of a generated issuer.
    fn segment_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            proptest::sample::select(b"abcdefghijklmnopqrstuvwxyz0123456789._~-".to_vec()),
            1..=8,
        )
        .prop_map(|bytes| String::from_utf8(bytes).expect("the alphabet is ASCII"))
    }

    /// An accepted issuer, which never carries an empty path segment.
    ///
    /// An issuer that an operator configured with two adjacent slashes keeps
    /// both slashes in the issuer member, so a doubled slash in the path is the
    /// operator value and not a property of the join. The generator omits that
    /// case so the property below measures the join.
    fn issuer_strategy() -> impl Strategy<Value = Issuer> {
        (
            proptest::sample::select(vec![
                "example.com",
                "localhost",
                "127.0.0.1",
                "auth.example.org",
            ]),
            proptest::option::of(1u16..=65_535),
            proptest::collection::vec(segment_strategy(), 0..=3),
            any::<bool>(),
        )
            .prop_map(|(host, port, segments, trailing_slash)| {
                let mut value = String::from("https://");
                value.push_str(host);
                if let Some(port) = port {
                    value.push(':');
                    value.push_str(&port.to_string());
                }
                for segment in &segments {
                    value.push('/');
                    value.push_str(segment);
                }
                if trailing_slash {
                    value.push('/');
                }
                issuer(&value)
            })
    }

    proptest! {
        // Every endpoint starts with the configured issuer after its trailing
        // slash run, and the join adds exactly one separator before the fixed
        // path.
        #[test]
        fn every_endpoint_is_built_from_the_issuer(issuer in issuer_strategy()) {
            let document = publish_for(&issuer);
            prop_assert_eq!(document.issuer().as_str(), issuer.as_str());

            let base = issuer.as_str().trim_end_matches('/');
            for (url, endpoint) in [
                (document.authorization_endpoint(), Endpoint::Authorize),
                (document.pushed_authorization_request_endpoint(), Endpoint::Par),
                (document.token_endpoint(), Endpoint::Token),
                (document.revocation_endpoint(), Endpoint::Revocation),
                (document.introspection_endpoint(), Endpoint::Introspection),
                (document.userinfo_endpoint(), Endpoint::Userinfo),
                (document.end_session_endpoint(), Endpoint::EndSession),
                (document.jwks_uri(), Endpoint::Jwks),
            ] {
                prop_assert!(url.starts_with(base));
                prop_assert_eq!(url.strip_prefix(base), Some(endpoint.path()));
            }
        }

        // The join introduces no doubled slash for an issuer whose path holds
        // no empty segment.
        #[test]
        fn the_join_introduces_no_doubled_slash(issuer in issuer_strategy()) {
            let document = publish_for(&issuer);
            for endpoint in [
                document.authorization_endpoint(),
                document.token_endpoint(),
                document.jwks_uri(),
            ] {
                let after_scheme = &endpoint[endpoint.find("://").expect("an absolute URL") + 3..];
                prop_assert!(
                    !after_scheme.contains("//"),
                    "the endpoint {} carries a doubled slash",
                    endpoint,
                );
            }
        }

        // The serialized document parses back, keeps the publication order, and
        // agrees with every typed member.
        #[test]
        fn the_serialized_form_agrees_with_the_typed_value(issuer in issuer_strategy()) {
            let document = publish_for(&issuer);
            let json = rendered(&document);
            let object = json.as_object().expect("the document is a JSON object");

            prop_assert_eq!(object.len(), EXPECTED_MEMBERS.len());
            prop_assert_eq!(object["issuer"].as_str(), Some(document.issuer().as_str()));
            prop_assert_eq!(
                object["authorization_endpoint"].as_str(),
                Some(document.authorization_endpoint()),
            );
            prop_assert_eq!(
                object["token_endpoint"].as_str(),
                Some(document.token_endpoint()),
            );
            prop_assert_eq!(object["jwks_uri"].as_str(), Some(document.jwks_uri()));
            prop_assert_eq!(
                &object["response_types_supported"],
                &serde_json::json!(document.response_types_supported()),
            );
            prop_assert_eq!(
                &object["response_modes_supported"],
                &serde_json::json!(document.response_modes_supported()),
            );
            prop_assert_eq!(
                &object["grant_types_supported"],
                &serde_json::json!(document.grant_types_supported()),
            );
            prop_assert_eq!(
                &object["token_endpoint_auth_methods_supported"],
                &serde_json::json!(document.token_endpoint_auth_methods_supported()),
            );
            prop_assert_eq!(
                &object["code_challenge_methods_supported"],
                &serde_json::json!(document.code_challenge_methods_supported()),
            );
            prop_assert_eq!(
                &object["scopes_supported"],
                &serde_json::json!(document
                    .scopes_supported()
                    .tokens()
                    .collect::<Vec<&str>>()),
            );
            prop_assert_eq!(
                &object["subject_types_supported"],
                &serde_json::json!(document.subject_types_supported()),
            );
            let algorithms: Vec<&str> = document
                .id_token_signing_alg_values_supported()
                .iter()
                .map(|algorithm| algorithm.name())
                .collect();
            prop_assert_eq!(
                &object["id_token_signing_alg_values_supported"],
                &serde_json::json!(algorithms),
            );
        }
    }

    #[test]
    fn the_document_carries_exactly_the_published_members() {
        let document = publish_for(&issuer("https://example.com/tenant"));
        let json = rendered(&document);
        let object = json.as_object().expect("the document is a JSON object");

        let mut members: Vec<&str> = object.keys().map(String::as_str).collect();
        members.sort_unstable();
        let mut expected = EXPECTED_MEMBERS.to_vec();
        expected.sort_unstable();
        assert_eq!(members, expected);
        assert_eq!(object.len(), EXPECTED_MEMBERS.len());

        for member in STRING_MEMBERS {
            assert!(
                object[member].is_string(),
                "the member {member} is not a JSON string"
            );
        }
        for member in BOOLEAN_MEMBERS {
            assert!(
                object[member].is_boolean(),
                "the member {member} is not a JSON boolean"
            );
        }
        for member in FORBIDDEN_MEMBERS {
            assert!(
                !object.contains_key(member),
                "the document publishes the unimplemented member {member}"
            );
        }
        for member in EXPECTED_MEMBERS {
            if STRING_MEMBERS.contains(&member) || BOOLEAN_MEMBERS.contains(&member) {
                continue;
            }
            let array = object[member]
                .as_array()
                .unwrap_or_else(|| panic!("the member {member} is not a JSON array"));
            assert!(
                array.iter().all(serde_json::Value::is_string),
                "the member {member} does not hold strings"
            );
        }
    }

    #[test]
    fn the_members_appear_in_the_published_order() {
        let document = publish_for(&issuer("https://example.com/tenant"));
        let rendered = document.to_json();
        let mut previous = 0;
        for member in EXPECTED_MEMBERS {
            let needle = format!("\"{member}\":");
            let position = rendered
                .find(&needle)
                .unwrap_or_else(|| panic!("the member {member} is absent"));
            assert!(
                position >= previous,
                "the member {member} appears before the member that precedes it"
            );
            previous = position;
        }
    }

    #[test]
    fn every_published_value_is_the_one_this_build_honours() {
        let document = publish_for(&issuer("https://example.com/tenant"));
        let json = rendered(&document);

        assert_eq!(json["issuer"], "https://example.com/tenant");
        assert_eq!(
            json["authorization_endpoint"],
            "https://example.com/tenant/oauth2/authorize"
        );
        assert_eq!(
            json["pushed_authorization_request_endpoint"],
            "https://example.com/tenant/oauth2/par"
        );
        assert_eq!(
            json["token_endpoint"],
            "https://example.com/tenant/oauth2/token"
        );
        assert_eq!(
            json["revocation_endpoint"],
            "https://example.com/tenant/oauth2/revoke"
        );
        assert_eq!(
            json["introspection_endpoint"],
            "https://example.com/tenant/oauth2/introspect"
        );
        assert_eq!(
            json["userinfo_endpoint"],
            "https://example.com/tenant/oauth2/userinfo"
        );
        assert_eq!(
            json["end_session_endpoint"],
            "https://example.com/tenant/oauth2/session/end"
        );
        assert_eq!(json["jwks_uri"], "https://example.com/tenant/oauth2/jwks");
        assert_eq!(
            json["response_types_supported"],
            serde_json::json!(["code"])
        );
        assert_eq!(
            json["response_modes_supported"],
            serde_json::json!(["query"])
        );
        assert_eq!(
            json["grant_types_supported"],
            serde_json::json!([
                "authorization_code",
                "refresh_token",
                "client_credentials",
                "urn:ietf:params:oauth:grant-type:token-exchange",
                "urn:ietf:params:oauth:grant-type:jwt-bearer",
            ])
        );
        assert_eq!(
            json["token_endpoint_auth_methods_supported"],
            serde_json::json!(["none", "client_secret_basic", "private_key_jwt"])
        );
        let expected_algs = serde_json::json!([
            "ES256",
            "Ed25519",
            "ES384",
            "ML-DSA-44",
            "ML-DSA-65",
            "ML-DSA-87"
        ]);
        assert_eq!(
            json["token_endpoint_auth_signing_alg_values_supported"],
            expected_algs
        );
        assert_eq!(
            json["revocation_endpoint_auth_methods_supported"],
            serde_json::json!(["none", "client_secret_basic", "private_key_jwt"])
        );
        assert_eq!(
            json["revocation_endpoint_auth_signing_alg_values_supported"],
            expected_algs
        );
        assert_eq!(
            json["introspection_endpoint_auth_methods_supported"],
            serde_json::json!(["client_secret_basic", "private_key_jwt"])
        );
        assert_eq!(
            json["introspection_endpoint_auth_signing_alg_values_supported"],
            expected_algs
        );
        assert_eq!(
            json["code_challenge_methods_supported"],
            serde_json::json!(["S256"])
        );
        assert_eq!(json["dpop_signing_alg_values_supported"], expected_algs);
        assert_eq!(
            json["scopes_supported"],
            serde_json::json!(["example:read", "example:write"])
        );
        assert_eq!(
            json["subject_types_supported"],
            serde_json::json!(["public"])
        );
        assert_eq!(
            json["authorization_response_iss_parameter_supported"],
            serde_json::json!(true)
        );
        assert_eq!(
            json["require_pushed_authorization_requests"],
            serde_json::json!(false)
        );
    }

    #[test]
    fn the_client_authentication_default_never_applies() {
        let document = publish_for(&issuer("https://example.com/tenant"));
        let json = rendered(&document);

        assert_eq!(
            document.token_endpoint_auth_methods_supported(),
            &["none", "client_secret_basic", "private_key_jwt"],
            "the document states public, basic, and private_key_jwt token auth methods",
        );
        assert_eq!(
            json["token_endpoint_auth_methods_supported"],
            serde_json::json!(["none", "client_secret_basic", "private_key_jwt"]),
            "the explicit list publishes all three supported methods",
        );
        assert_ne!(
            json["token_endpoint_auth_methods_supported"],
            serde_json::json!(["client_secret_basic"]),
            "the RFC 8414 default alone would hide public-client support",
        );
    }

    #[test]
    fn the_document_publishes_the_pkce_method_that_the_endpoint_accepts() {
        let document = publish_for(&issuer("https://example.com/tenant"));
        let json = rendered(&document);

        assert_eq!(
            document.code_challenge_methods_supported(),
            &["S256"],
            "the authorization endpoint accepts S256 alone",
        );
        assert_eq!(
            json["code_challenge_methods_supported"],
            serde_json::json!(["S256"]),
        );
        assert!(
            !json["code_challenge_methods_supported"]
                .as_array()
                .expect("a JSON array")
                .contains(&serde_json::json!("plain")),
            "the document never invites the plain transformation",
        );
    }

    // The member is the union that the configuration registers, and the sample
    // configuration registers a scope that the endpoint accepts. A fixed list
    // published a scope that the endpoint refused and omitted the one that it
    // served.
    #[test]
    fn the_published_scopes_are_the_registered_set() {
        let scopes = Scope::parse("example:read example:write").expect("a valid scope");
        let discovery_scopes = DiscoveryScopes::from_scope(&scopes);
        let document =
            publish_with_scopes(&issuer("https://example.com/tenant"), &discovery_scopes);
        let json = rendered(&document);

        assert_eq!(document.scopes_supported(), &discovery_scopes);
        assert_eq!(
            json["scopes_supported"],
            serde_json::json!(["example:read", "example:write"]),
            "the document publishes the registered set in its canonical order",
        );
        assert!(
            json["scopes_supported"]
                .as_array()
                .expect("a JSON array")
                .iter()
                .all(|scope| scopes.contains(scope.as_str().unwrap_or_default())),
            "every published scope is one that the endpoint accepts",
        );
    }

    // An empty union omits the member, because an empty array states that the
    // deployment supports no scope and a checker refuses that shape.
    #[test]
    fn an_empty_scope_set_omits_the_member() {
        let document = publish_with_scopes(
            &issuer("https://example.com/tenant"),
            &DiscoveryScopes::empty(),
        );
        let json = rendered(&document);
        let object = json.as_object().expect("the document is a JSON object");

        assert!(document.scopes_supported().is_empty());
        assert!(
            !object.contains_key("scopes_supported"),
            "an empty union leaves the member out",
        );
        assert_eq!(
            object.len(),
            EXPECTED_MEMBERS.len() - 1,
            "the omitted member is the only absent one",
        );
        for member in EXPECTED_MEMBERS {
            if member == "scopes_supported" {
                continue;
            }
            assert!(
                object.contains_key(member),
                "the omission removed the member {member}"
            );
        }
    }

    // RFC 9207 section 3 makes an omitted boolean `false`, and every
    // authorization response carries the `iss` parameter, so the document must
    // publish the member as true or contradict the endpoint.
    #[test]
    fn the_issuer_parameter_member_is_published_as_true() {
        let document = publish_for(&issuer("https://example.com/tenant"));
        let json = rendered(&document);

        assert!(
            document.authorization_response_iss_parameter_supported(),
            "the endpoint adds the iss parameter to every authorization response",
        );
        assert_eq!(
            json["authorization_response_iss_parameter_supported"],
            serde_json::json!(true),
            "the member states the support that the endpoint has",
        );
        assert_ne!(
            json["authorization_response_iss_parameter_supported"],
            serde_json::json!(false),
            "an omitted boolean would read as false",
        );
    }

    #[test]
    fn an_issuer_with_a_path_carries_the_path_into_every_endpoint() {
        let document = publish_for(&issuer("https://example.com/tenant"));
        assert_eq!(document.issuer().as_str(), "https://example.com/tenant");
        assert_eq!(
            document.authorization_endpoint(),
            "https://example.com/tenant/oauth2/authorize"
        );
        assert_eq!(
            document.token_endpoint(),
            "https://example.com/tenant/oauth2/token"
        );
        assert_eq!(
            document.jwks_uri(),
            "https://example.com/tenant/oauth2/jwks"
        );
    }

    #[test]
    fn a_trailing_slash_does_not_double_the_separator() {
        for (configured, endpoint_prefix) in [
            (
                "https://example.com/tenant/",
                "https://example.com/tenant/oauth2/authorize",
            ),
            (
                "https://example.com/",
                "https://example.com/oauth2/authorize",
            ),
            (
                "https://example.com/tenant//",
                "https://example.com/tenant/oauth2/authorize",
            ),
        ] {
            let document = publish_for(&issuer(configured));
            assert_eq!(
                document.issuer().as_str(),
                configured,
                "the issuer member keeps the configured bytes"
            );
            assert_eq!(document.authorization_endpoint(), endpoint_prefix);
            let endpoint = document.authorization_endpoint();
            let after_scheme = &endpoint[endpoint.find("://").expect("an absolute URL") + 3..];
            assert!(
                !after_scheme.contains("//"),
                "the endpoint carries a doubled slash"
            );
        }
    }

    #[test]
    fn an_https_issuer_is_published_unchanged() {
        let document = publish_for(&issuer("https://issuer.example"));
        let json = rendered(&document);
        assert_eq!(json["issuer"], "https://issuer.example");
        assert_eq!(
            json["authorization_endpoint"],
            "https://issuer.example/oauth2/authorize"
        );
        assert_eq!(json["jwks_uri"], "https://issuer.example/oauth2/jwks");
    }

    #[test]
    fn the_signing_algorithm_is_the_algorithm_of_the_published_key() {
        for algorithm in SIGNING_ALGORITHMS {
            let decision = publish_with(
                &issuer("https://example.com"),
                KeyFixture::Published(fixture_keys(algorithm)),
            )
            .expect("the key set is published");
            let document = decision
                .outcome
                .granted()
                .expect("the use case has no denial");
            assert_eq!(
                document.id_token_signing_alg_values_supported(),
                &[algorithm],
                "the document names the algorithm of the one published key"
            );
            let json = rendered(&document);
            assert_eq!(
                json["id_token_signing_alg_values_supported"],
                serde_json::json!([algorithm.name()])
            );
        }
    }

    #[test]
    fn the_algorithm_list_names_each_algorithm_once() {
        let keys: Vec<PublicKey> = ["first", "second"]
            .iter()
            .enumerate()
            .map(|(index, identifier)| {
                let scalar = [u8::try_from(index + 1).expect("small index"); 32];
                let (x, y) = carozo_crypto::Es256SigningKey::from_scalar(scalar)
                    .expect("valid P-256 scalar")
                    .public_key()
                    .coordinates();
                PublicKey::es256(KeyId::parse(identifier).expect("a valid identifier"), x, y)
                    .expect("valid P-256 public key")
            })
            .collect();
        let set = PublicKeySet::new(keys).expect("a non-empty set of distinct identifiers");
        let decision = publish_with(&issuer("https://example.com"), KeyFixture::Published(set))
            .expect("the key set is published");
        let document = decision
            .outcome
            .granted()
            .expect("the use case has no denial");

        assert_eq!(
            document.id_token_signing_alg_values_supported(),
            &[Algorithm::Es256],
            "two keys of one algorithm produce one list entry"
        );
    }

    #[test]
    fn an_unavailable_key_directory_returns_a_fault_that_names_the_capability() {
        let fault = publish_with(&issuer("https://example.com"), KeyFixture::Unavailable)
            .expect_err("an unreachable key directory is a fault and not a denial");
        assert_eq!(fault, Fault::Unavailable(Unavailable::new("key_directory")));
        assert_eq!(
            fault.to_string(),
            "the key_directory capability is unavailable",
            "the fault names the capability and never the adapter"
        );
    }

    #[test]
    fn every_required_member_is_present() {
        let document = publish_for(&issuer("https://example.com/tenant"));
        let json = rendered(&document);
        let object = json.as_object().expect("the document is a JSON object");

        for member in REQUIRED_BY_SPECIFICATION {
            assert!(
                object.contains_key(member),
                "the document omits the required member {member}"
            );
            assert!(
                EXPECTED_MEMBERS.contains(&member),
                "the required member {member} is outside the published set"
            );
        }
    }

    #[test]
    fn mtls_issuer_publishes_backchannel_aliases_and_excludes_authorization_endpoint() {
        let iss = issuer("https://auth.example");
        let mtls_iss = issuer("https://mtls.auth.example");
        let directory = FixtureKeys::published(fixture_keys(Algorithm::Es256));
        let scopes = fixture_scopes();
        let policy = default_policy();
        let caps = MetadataCaps {
            issuer: &iss,
            keys: &directory,
            scopes: &scopes,
            policy: &policy,
            mtls_issuer: Some(&mtls_iss),
            authorization_details_types: &[],
        };
        let document = block_on(discover(&caps))
            .expect("discovery succeeds")
            .outcome
            .granted()
            .expect("granted");
        let json = rendered(&document);
        assert_eq!(json["tls_client_certificate_bound_access_tokens"], true);
        let aliases = json["mtls_endpoint_aliases"]
            .as_object()
            .expect("mtls_endpoint_aliases object present");
        assert_eq!(
            aliases["token_endpoint"],
            "https://mtls.auth.example/oauth2/token"
        );
        assert_eq!(
            aliases["revocation_endpoint"],
            "https://mtls.auth.example/oauth2/revoke"
        );
        assert_eq!(
            aliases["introspection_endpoint"],
            "https://mtls.auth.example/oauth2/introspect"
        );
        assert_eq!(
            aliases["pushed_authorization_request_endpoint"],
            "https://mtls.auth.example/oauth2/par"
        );
        assert_eq!(
            aliases["userinfo_endpoint"],
            "https://mtls.auth.example/oauth2/userinfo"
        );
        assert!(
            !aliases.contains_key("authorization_endpoint"),
            "authorization_endpoint must never appear in mtls_endpoint_aliases"
        );
        assert!(
            document
                .token_endpoint_auth_methods_supported()
                .contains(&"tls_client_auth")
        );
        assert!(
            document
                .token_endpoint_auth_methods_supported()
                .contains(&"self_signed_tls_client_auth")
        );
    }

    #[test]
    fn discovery_publishes_sorted_deduped_rar_types_and_cimd_flag() {
        use crate::authorization_details::AuthorizationDetailType;

        let keys = FixtureKeys::published(fixture_keys(Algorithm::Es256));
        let issuer = Issuer::parse("https://issuer.example").unwrap();
        let scopes = DiscoveryScopes::empty();
        let policy = default_policy().with_cimd_supported(true);
        let types = vec![
            AuthorizationDetailType::parse("payment_initiation").unwrap(),
            AuthorizationDetailType::parse("mcp_tool_call").unwrap(),
            AuthorizationDetailType::parse("payment_initiation").unwrap(),
        ];
        let caps = MetadataCaps {
            issuer: &issuer,
            keys: &keys,
            scopes: &scopes,
            policy: &policy,
            mtls_issuer: None,
            authorization_details_types: &types,
        };
        let document = block_on(discover(&caps))
            .unwrap()
            .outcome
            .granted()
            .unwrap();
        assert!(document.client_id_metadata_document_supported());
        let json = rendered(&document);
        assert_eq!(json["client_id_metadata_document_supported"], true);
        assert_eq!(
            json["authorization_details_types_supported"],
            serde_json::json!(["mcp_tool_call", "payment_initiation"])
        );

        // When disabled / empty, both members are omitted.
        let default_pol = default_policy();
        let empty_caps = MetadataCaps {
            issuer: &issuer,
            keys: &keys,
            scopes: &scopes,
            policy: &default_pol,
            mtls_issuer: None,
            authorization_details_types: &[],
        };
        let plain_doc = block_on(discover(&empty_caps))
            .unwrap()
            .outcome
            .granted()
            .unwrap();
        let plain_json = rendered(&plain_doc);
        assert!(
            plain_json
                .get("authorization_details_types_supported")
                .is_none()
        );
        assert!(
            plain_json
                .get("client_id_metadata_document_supported")
                .is_none()
        );
    }
}
