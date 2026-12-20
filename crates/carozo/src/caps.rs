//! The capability context that a driving port receives.

use crate::authorization_details::AuthorizationDetailType;
use crate::dpop::DpopNonceKey;
use crate::entropy::Entropy;
use crate::issuer::Issuer;
use crate::key::ActiveSigningKey;
use crate::mtls::PresentedClientCert;
use crate::policy::Policy;
use crate::port::{
    AttemptLimiter, AuditSink, ChallengeStore, ClientAdmin, ClientLookup, ClientMetadataResolver,
    CredentialCheck, CredentialStore, ExternalKeyDirectory, Grants, KeyDirectory, ParStore,
    PasskeyStore, PrincipalAdmin, PrincipalLookup, QuotaLimiter, ReplayStore, Sessions, Signer,
    TotpStore, TrustedIssuerAdmin, TrustedIssuers,
};
use crate::scope::DiscoveryScopes;
use crate::time::Timestamp;
use crate::webauthn::WebAuthnPolicy;

/// The capabilities that the metadata use case can reach.
///
/// One context exists per driving port, so a use case reaches only the
/// capabilities that it needs. The metadata use case reads the issuer, the key
/// directory, the scope set that the deployment registers, and the deployment
/// policy.
///
/// The scope set is a value and not a capability. A port resolves one client by
/// identifier, so no capability can enumerate registrations and no capability
/// can derive the union that the document publishes, which is why the caller
/// supplies the union that its configuration registered.
///
/// # Security invariant
///
/// Every field is a shared reference, so the context derives [`Copy`] and a
/// callee cannot mutate or replace a capability. A capability absent from this
/// context is unreachable. The scope set is the union that the configuration
/// registered, so the document publishes only scopes that the authorization
/// endpoint accepts.
#[derive(Clone, Copy)]
pub struct MetadataCaps<'a> {
    /// The identifier that this deployment publishes.
    pub issuer: &'a Issuer,
    /// The verification key set that the server publishes.
    pub keys: &'a dyn KeyDirectory,
    /// The deployment-wide scope union that the configuration registers and
    /// that the discovery document publishes.
    pub scopes: &'a DiscoveryScopes,
    /// The deployment policy read for publication flags such as
    /// `require_pushed_authorization_requests`.
    pub policy: &'a Policy,
    /// Optional mutual TLS endpoint alias base URL (`https://...`), enabling
    /// RFC 8705 `mtls_endpoint_aliases`,
    /// `tls_client_certificate_bound_access_tokens`, and mutual TLS client
    /// authentication advertisement when configured.
    pub mtls_issuer: Option<&'a Issuer>,
    /// Deployment-wide union of allowlisted RFC 9396 `authorization_details`
    /// `type` identifiers advertised as `authorization_details_types_supported`
    /// when non-empty.
    pub authorization_details_types: &'a [AuthorizationDetailType],
}

/// The capabilities that the pushed authorization request use case can reach.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, so the context
/// derives [`Copy`] and holds no signer, key directory, principal directory,
/// session store, or attempt limiter. The type has no `Default` and no builder,
/// so a caller cannot omit a required capability.
///
/// ```compile_fail,E0063
/// # use carozo::{ParCaps, Timestamp};
/// let caps = ParCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct ParCaps<'a> {
    /// The instant at which the decision runs.
    pub now: Timestamp,
    /// The lifetimes and enforcement flags that bound the pushed request.
    pub policy: &'a Policy,
    /// The configured issuer identifier enforced as the sole RFC 10070 `aud`.
    pub issuer: &'a Issuer,
    /// The read-only lookup capability that resolves and authenticates the
    /// calling client.
    pub clients: &'a dyn ClientLookup,
    /// The read-only capability that resolves dynamic Client ID Metadata
    /// Document URLs.
    pub client_metadata: &'a dyn ClientMetadataResolver,
    /// The store that parks single-use hashed pushed authorization requests.
    pub par: &'a dyn ParStore,
    /// The store that enforces single-use `jti` replay tracking for client
    /// assertions and DPoP proofs.
    pub replay: &'a dyn ReplayStore,
    /// The capability that mints the 256-bit pushed authorization request URI.
    pub entropy: Entropy<'a>,
    /// The secret key that authenticates stateless `DPoP-Nonce` tokens.
    pub dpop_nonce_key: &'a DpopNonceKey,
    /// Optional alternate endpoint origin verified in DPoP `htu` claims (for
    /// example, the mutual TLS alias listener origin), defaulting to
    /// [`Self::issuer`].
    pub dpop_origin: Option<&'a Issuer>,
    /// Optional client certificate verified on the mutual TLS listener.
    pub presented_cert: Option<&'a PresentedClientCert>,
}

impl<'a> ParCaps<'a> {
    /// Returns the origin verified in DPoP `htu` claims, defaulting to
    /// [`Self::issuer`] when no alternate listener origin is configured.
    ///
    /// # Security invariant
    ///
    /// Keeps [`Self::issuer`] authoritative for client assertion `aud` and
    /// stateless `DPoP-Nonce` domain separation while enabling DPoP proofs on
    /// mutual TLS alias listeners to match their transport `htu` origin.
    #[must_use]
    pub const fn effective_dpop_origin(&self) -> &'a Issuer {
        match self.dpop_origin {
            Some(origin) => origin,
            None => self.issuer,
        }
    }
}

/// The capabilities that the authorization use case can reach.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, so the context
/// derives [`Copy`] and a callee cannot mutate or replace a capability. The use
/// case reads the clock from `now` and never from the host, so a decision is
/// reproducible from its context. The context cannot reach grants, principals,
/// signing keys, or administrative mutation ports.
///
/// ```compile_fail,E0063
/// # use carozo::{AuthorizeCaps, Timestamp};
/// let caps = AuthorizeCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct AuthorizeCaps<'a> {
    /// The instant at which the decision runs.
    pub now: Timestamp,
    /// The lifetimes that bound the parked request and the flow it starts.
    pub policy: &'a Policy,
    /// The identifier that this deployment publishes.
    pub issuer: &'a Issuer,
    /// The read-only lookup capability that resolves a received client
    /// identifier.
    pub clients: &'a dyn ClientLookup,
    /// The read-only capability that resolves dynamic Client ID Metadata
    /// Document URLs.
    pub client_metadata: &'a dyn ClientMetadataResolver,
    /// The store that holds the parked authorization request and active
    /// sessions.
    pub sessions: &'a dyn Sessions,
    /// The store that redeems single-use pushed authorization request handles.
    pub par: &'a dyn ParStore,
    /// The capability that mints the parked handle.
    pub entropy: Entropy<'a>,
}

/// The capabilities that the sign-in use case can reach.
///
/// The context holds no client lookup, no grant store, and no administrative
/// mutation port. The client that asked arrives from the parked request that
/// the session store returns, and a grant is created by the consent decision
/// rather than by sign-in.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, so the context
/// derives [`Copy`] and a callee cannot mutate or replace a capability. The use
/// case reads the clock from `now` and never from the host, so a decision is
/// reproducible from its context. The type has no `Default` and no builder, so
/// a caller cannot omit a required capability.
///
/// ```compile_fail,E0063
/// # use carozo::{SigninCaps, Timestamp};
/// let caps = SigninCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct SigninCaps<'a> {
    /// The instant at which the decision runs.
    pub now: Timestamp,
    /// The lifetimes that bound the session and the parked request.
    pub policy: &'a Policy,
    /// The configured issuer identifier emitted in RFC 9207 step-up error
    /// redirects.
    pub issuer: &'a Issuer,
    /// The read-only lookup capability that resolves a submitted principal
    /// name.
    pub principals: &'a dyn PrincipalLookup,
    /// The store that retrieves a principal's password verifier.
    pub credential_store: &'a dyn CredentialStore,
    /// The store that verifies enrolled TOTP factors and single-use recovery
    /// codes.
    pub totp: &'a dyn TotpStore,
    /// The capability that verifies a password against a stored verifier.
    pub credentials: &'a dyn CredentialCheck,
    /// The store that transitions the parked handle and holds the session.
    pub sessions: &'a dyn Sessions,
    /// The limiter that counts the attempt before the lookup runs.
    pub attempts: &'a dyn AttemptLimiter,
    /// The capability that mints the session identifier and the next handle.
    pub entropy: Entropy<'a>,
}

/// The capabilities that the consent use case can reach.
///
/// The context holds no principal lookup, because the consent decision reads
/// the subject from the parked request that the session store returns.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, so the context
/// derives [`Copy`] and a callee cannot mutate or replace a capability. The use
/// case reads the clock from `now` and never from the host, so a decision is
/// reproducible from its context. The type has no `Default` and no builder, so
/// a caller cannot omit a required capability.
///
/// ```compile_fail,E0063
/// # use carozo::{ConsentCaps, Timestamp};
/// let caps = ConsentCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct ConsentCaps<'a> {
    /// The instant at which the decision runs.
    pub now: Timestamp,
    /// The lifetimes that bound the code that the decision mints.
    pub policy: &'a Policy,
    /// The identifier that this deployment publishes.
    pub issuer: &'a Issuer,
    /// The read-only lookup capability that resolves the client whose audience
    /// the grant carries.
    pub clients: &'a dyn ClientLookup,
    /// The read-only capability that resolves dynamic Client ID Metadata
    /// Document URLs.
    pub client_metadata: &'a dyn ClientMetadataResolver,
    /// The store that consumes the parked request.
    pub sessions: &'a dyn Sessions,
    /// The store that holds the grant that the decision creates.
    pub grants: &'a dyn Grants,
    /// The capability that mints the code and the grant identifier.
    pub entropy: Entropy<'a>,
}

/// The read-only capabilities that canonical consent-page inspection can reach.
///
/// The context holds no grant store, no client lookup, no signer, and no
/// entropy capability because inspecting an already-parked consent request
/// verifies only session liveness and principal ownership against the session
/// store.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, so the context
/// derives [`Copy`] and a callee cannot mutate or replace a capability. The
/// type has no `Default` and no builder, so a caller cannot omit a required
/// capability.
///
/// ```compile_fail,E0063
/// # use carozo::{ConsentInspectCaps, Timestamp};
/// let caps = ConsentInspectCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct ConsentInspectCaps<'a> {
    /// The instant at which session and parked-request expiry are evaluated.
    pub now: Timestamp,
    /// The identifier that this deployment publishes.
    pub issuer: &'a Issuer,
    /// The session store holding the live session and parked consent request.
    pub sessions: &'a dyn Sessions,
}

/// The capabilities that client authentication can reach across token,
/// revocation, introspection, and pushed authorization endpoints.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, so the context
/// derives [`Copy`] and holds no signer, session store, grant store, or entropy
/// capability.
///
/// ```compile_fail,E0063
/// # use carozo::{ClientAuthCaps, Timestamp};
/// let caps = ClientAuthCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct ClientAuthCaps<'a> {
    /// The instant at which assertion expiry and replay windows are evaluated.
    pub now: Timestamp,
    /// The configured issuer identifier enforced as the sole RFC 10070 `aud`.
    pub issuer: &'a Issuer,
    /// The read-only lookup capability that resolves client authentication
    /// configurations.
    pub clients: &'a dyn ClientLookup,
    /// The read-only capability that resolves dynamic Client ID Metadata
    /// Document URLs.
    pub client_metadata: &'a dyn ClientMetadataResolver,
    /// The store that atomically consumes single-use assertion `jti` digests.
    pub replay: &'a dyn ReplayStore,
    /// Optional client certificate verified on the mutual TLS listener.
    pub presented_cert: Option<&'a PresentedClientCert>,
}

/// The federation verification capabilities reachable only by federated grant
/// flows (`token-exchange` and `jwt-bearer`).
///
/// # Security invariant
///
/// Every field is a shared reference, so the context derives [`Copy`] and
/// isolates external issuer policies, external JWKS directories, and local
/// verification keys away from non-federated grant flows. The type has no
/// `Default` and no builder, so callers cannot omit a required capability.
///
/// ```compile_fail,E0063
/// # use carozo::FederationCaps;
/// let caps = FederationCaps {};
/// ```
#[derive(Clone, Copy)]
pub struct FederationCaps<'a> {
    /// The published local verification key directory used to validate local
    /// subject and actor tokens during RFC 8693 token exchange.
    pub keys: &'a dyn KeyDirectory,
    /// The read-only lookup capability for external trusted-issuer policies.
    pub trusted_issuers: &'a dyn TrustedIssuers,
    /// The external verification key directory for federated assertions.
    pub external_keys: &'a dyn ExternalKeyDirectory,
}

/// The core token issuance capabilities reachable by non-federated grant flows
/// (`authorization_code`, `refresh_token`, and `client_credentials`).
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, so the context
/// derives [`Copy`] and holds no session store, principal lookup,
/// administrative mutation port, key directory, trusted-issuer directory, or
/// external key directory. Non-federated grant handlers physically cannot
/// reach federation verification capabilities. The type has no `Default` and
/// no builder, so a caller cannot omit a required capability.
///
/// ```compile_fail,E0063
/// # use carozo::{CoreTokenCaps, Timestamp};
/// let caps = CoreTokenCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct CoreTokenCaps<'a> {
    /// The instant at which the decision runs.
    pub now: Timestamp,
    /// The lifetimes that resolve access-token and refresh-token lifetimes.
    pub policy: &'a Policy,
    /// The identifier that this deployment publishes.
    pub issuer: &'a Issuer,
    /// The read-only lookup capability that resolves and authenticates the
    /// calling client.
    pub clients: &'a dyn ClientLookup,
    /// The read-only capability that resolves dynamic Client ID Metadata
    /// Document URLs.
    pub client_metadata: &'a dyn ClientMetadataResolver,
    /// The store that redeems codes, records token families, and rotates
    /// refresh tokens.
    pub grants: &'a dyn Grants,
    /// The store that enforces single-use `jti` replay tracking for client
    /// assertions, DPoP proofs, and external workload assertions.
    pub replay: &'a dyn ReplayStore,
    /// The capability that covers the token bytes.
    pub signer: &'a dyn Signer,
    /// The active signing key identifier and algorithm that the signer uses.
    pub key: &'a ActiveSigningKey,
    /// The per-client post-authentication token issuance quota limiter.
    pub quota: &'a dyn QuotaLimiter,
    /// The capability that mints per-token `jti` identifiers, grant
    /// identifiers, and rotating refresh tokens.
    pub entropy: Entropy<'a>,
    /// The secret key that authenticates stateless `DPoP-Nonce` tokens.
    pub dpop_nonce_key: &'a DpopNonceKey,
    /// Optional alternate endpoint origin verified in DPoP `htu` claims (for
    /// example, the mutual TLS alias listener origin), defaulting to
    /// [`Self::issuer`].
    pub dpop_origin: Option<&'a Issuer>,
    /// Optional client certificate verified on the mutual TLS listener.
    pub presented_cert: Option<&'a PresentedClientCert>,
}

impl<'a> CoreTokenCaps<'a> {
    /// Returns the origin verified in DPoP `htu` claims, defaulting to
    /// [`Self::issuer`] when no alternate listener origin is configured.
    ///
    /// # Security invariant
    ///
    /// Keeps [`Self::issuer`] authoritative for issued token `iss` and
    /// stateless `DPoP-Nonce` domain separation while enabling DPoP proofs on
    /// mutual TLS alias listeners to match their transport `htu` origin.
    #[must_use]
    pub const fn effective_dpop_origin(&self) -> &'a Issuer {
        match self.dpop_origin {
            Some(origin) => origin,
            None => self.issuer,
        }
    }

    /// Narrows this context into the client-authentication capability view.
    #[must_use]
    pub const fn client_auth_caps(&self) -> ClientAuthCaps<'a> {
        ClientAuthCaps {
            now: self.now,
            issuer: self.issuer,
            clients: self.clients,
            client_metadata: self.client_metadata,
            replay: self.replay,
            presented_cert: self.presented_cert,
        }
    }
}

/// The capabilities that the token endpoint dispatcher (`authorization_code`,
/// `refresh_token`, `client_credentials`, `token-exchange`, and `jwt-bearer`)
/// can reach.
///
/// Non-federated grant flows narrow this context through
/// [`TokenCaps::core_caps`] so `authorization_code`, `refresh_token`, and
/// `client_credentials` handlers physically cannot reach [`FederationCaps`].
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, so the context
/// derives [`Copy`] and holds no session store, principal lookup, or
/// administrative mutation port. The type has no `Default` and no builder, so a
/// caller cannot omit a required capability.
///
/// ```compile_fail,E0063
/// # use carozo::{Timestamp, TokenCaps};
/// let caps = TokenCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct TokenCaps<'a> {
    /// The instant at which the decision runs.
    pub now: Timestamp,
    /// The lifetimes that resolve access-token and refresh-token lifetimes.
    pub policy: &'a Policy,
    /// The identifier that this deployment publishes.
    pub issuer: &'a Issuer,
    /// The read-only lookup capability that resolves and authenticates the
    /// calling client.
    pub clients: &'a dyn ClientLookup,
    /// The read-only capability that resolves dynamic Client ID Metadata
    /// Document URLs.
    pub client_metadata: &'a dyn ClientMetadataResolver,
    /// The store that redeems codes, records token families, and rotates
    /// refresh tokens.
    pub grants: &'a dyn Grants,
    /// The store that enforces single-use `jti` replay tracking for client
    /// assertions, DPoP proofs, and external workload assertions.
    pub replay: &'a dyn ReplayStore,
    /// The capability that covers the token bytes.
    pub signer: &'a dyn Signer,
    /// The active signing key identifier and algorithm that the signer uses.
    pub key: &'a ActiveSigningKey,
    /// The federation verification capabilities reachable only by
    /// `token-exchange` and `jwt-bearer` grants.
    pub federation: FederationCaps<'a>,
    /// The per-client post-authentication token issuance quota limiter.
    pub quota: &'a dyn QuotaLimiter,
    /// The capability that mints per-token `jti` identifiers, grant
    /// identifiers, and rotating refresh tokens.
    pub entropy: Entropy<'a>,
    /// The secret key that authenticates stateless `DPoP-Nonce` tokens.
    pub dpop_nonce_key: &'a DpopNonceKey,
    /// Optional alternate endpoint origin verified in DPoP `htu` claims (for
    /// example, the mutual TLS alias listener origin), defaulting to
    /// [`Self::issuer`].
    pub dpop_origin: Option<&'a Issuer>,
    /// Optional client certificate verified on the mutual TLS listener.
    pub presented_cert: Option<&'a PresentedClientCert>,
}

impl<'a> TokenCaps<'a> {
    /// Returns the origin verified in DPoP `htu` claims, defaulting to
    /// [`Self::issuer`] when no alternate listener origin is configured.
    ///
    /// # Security invariant
    ///
    /// Keeps [`Self::issuer`] authoritative for issued token `iss` and
    /// stateless `DPoP-Nonce` domain separation while enabling DPoP proofs on
    /// mutual TLS alias listeners to match their transport `htu` origin.
    #[must_use]
    pub const fn effective_dpop_origin(&self) -> &'a Issuer {
        match self.dpop_origin {
            Some(origin) => origin,
            None => self.issuer,
        }
    }

    /// Narrows this context into [`CoreTokenCaps`], dropping all federation
    /// verification capabilities before invoking non-federated grant flows.
    #[must_use]
    pub const fn core_caps(&self) -> CoreTokenCaps<'a> {
        CoreTokenCaps {
            now: self.now,
            policy: self.policy,
            issuer: self.issuer,
            clients: self.clients,
            client_metadata: self.client_metadata,
            grants: self.grants,
            replay: self.replay,
            signer: self.signer,
            key: self.key,
            quota: self.quota,
            entropy: self.entropy,
            dpop_nonce_key: self.dpop_nonce_key,
            dpop_origin: self.dpop_origin,
            presented_cert: self.presented_cert,
        }
    }

    /// Narrows this context into the client-authentication capability view.
    #[must_use]
    pub const fn client_auth_caps(&self) -> ClientAuthCaps<'a> {
        self.core_caps().client_auth_caps()
    }
}

/// The capabilities shared by token revocation and token introspection use
/// cases.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, so the context
/// derives [`Copy`] and holds no signer and no entropy capability. The type has
/// no `Default` and no builder, so a caller cannot omit a required capability.
///
/// ```compile_fail,E0063
/// # use carozo::{Timestamp, TokenValidationCaps};
/// let caps = TokenValidationCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct TokenValidationCaps<'a> {
    /// The instant at which token liveness and client assertion replay windows
    /// are evaluated.
    pub now: Timestamp,
    /// The identifier that this deployment publishes.
    pub issuer: &'a Issuer,
    /// The read-only lookup capability that authenticates calling clients.
    pub clients: &'a dyn ClientLookup,
    /// The read-only capability that resolves dynamic Client ID Metadata
    /// Document URLs.
    pub client_metadata: &'a dyn ClientMetadataResolver,
    /// The store that resolves token hashes and revokes owning grants.
    pub grants: &'a dyn Grants,
    /// The store that enforces single-use client assertion `jti` replay
    /// tracking.
    pub replay: &'a dyn ReplayStore,
    /// The verification key directory used to verify presented access tokens.
    pub keys: &'a dyn KeyDirectory,
    /// Optional client certificate verified on the mutual TLS listener.
    pub presented_cert: Option<&'a PresentedClientCert>,
}

/// The capabilities that the OpenID Connect UserInfo use case can reach.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, and the type has no
/// `Default`, so callers cannot omit any required capability. The context holds
/// no signer, no credential store, and no mutation capability on principals.
///
/// ```compile_fail,E0063
/// # use carozo::{Timestamp, UserinfoCaps};
/// let caps = UserinfoCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct UserinfoCaps<'a> {
    /// The instant at which access-token expiry and DPoP freshness are
    /// evaluated.
    pub now: Timestamp,
    /// The deployment policy governing DPoP nonce enforcement and lifetime.
    pub policy: &'a Policy,
    /// The configured issuer identifier verified on the access token.
    pub issuer: &'a Issuer,
    /// The grant store queried to confirm that the access token's grant is
    /// active.
    pub grants: &'a dyn Grants,
    /// The store that records single-use DPoP proof identifiers.
    pub replay: &'a dyn ReplayStore,
    /// The read-only lookup capability queried by subject for standard OIDC
    /// claims.
    pub principals: &'a dyn PrincipalLookup,
    /// The published key directory used to verify the signed access token.
    pub keys: &'a dyn KeyDirectory,
    /// The secret key that authenticates stateless `DPoP-Nonce` tokens.
    pub dpop_nonce_key: &'a DpopNonceKey,
    /// Optional alternate endpoint origin verified in DPoP `htu` claims (for
    /// example, the mutual TLS alias listener origin), defaulting to
    /// [`Self::issuer`].
    pub dpop_origin: Option<&'a Issuer>,
    /// Optional client certificate verified on the mutual TLS listener.
    pub presented_cert: Option<&'a PresentedClientCert>,
}

impl<'a> UserinfoCaps<'a> {
    /// Returns the origin verified in DPoP `htu` claims, defaulting to
    /// [`Self::issuer`] when no alternate listener origin is configured.
    ///
    /// # Security invariant
    ///
    /// Keeps [`Self::issuer`] authoritative for access-token `iss` verification
    /// and stateless `DPoP-Nonce` domain separation while enabling DPoP proofs
    /// on mutual TLS alias listeners to match their transport `htu` origin.
    #[must_use]
    pub const fn effective_dpop_origin(&self) -> &'a Issuer {
        match self.dpop_origin {
            Some(origin) => origin,
            None => self.issuer,
        }
    }
}

/// The capabilities that the OpenID Connect RP-Initiated Logout use case can
/// reach.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, and the type has no
/// `Default`, so callers cannot omit any required capability.
///
/// ```compile_fail,E0063
/// # use carozo::{LogoutCaps, Timestamp};
/// let caps = LogoutCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct LogoutCaps<'a> {
    /// The instant at which session liveness is evaluated.
    pub now: Timestamp,
    /// The configured issuer identifier verified on `id_token_hint`.
    pub issuer: &'a Issuer,
    /// The read-only lookup capability consulted to validate
    /// `post_logout_redirect_uri`.
    pub clients: &'a dyn ClientLookup,
    /// The read-only capability that resolves dynamic Client ID Metadata
    /// Document URLs.
    pub client_metadata: &'a dyn ClientMetadataResolver,
    /// The session store queried and cleared when ending a session.
    pub sessions: &'a dyn Sessions,
    /// The published key directory used to verify `id_token_hint`.
    pub keys: &'a dyn KeyDirectory,
    /// The entropy capability used to mint logout confirmation CSRF tokens.
    pub entropy: Entropy<'a>,
}

/// Capabilities required by administrative client lifecycle use cases.
///
/// # Security invariant
///
/// Reaches only [`ClientLookup`], [`ClientAdmin`], and [`Grants`]; cannot read
/// credentials, principals, or signing keys.
///
/// ```compile_fail,E0063
/// # use carozo::{AdminClientsCaps, Timestamp};
/// let caps = AdminClientsCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct AdminClientsCaps<'a> {
    /// The instant recorded for administrative registration operations.
    pub now: Timestamp,
    /// The read-only lookup capability for reading client records.
    pub clients: &'a dyn ClientLookup,
    /// The administrative capability for registering, updating, deleting, and
    /// listing clients.
    pub admin: &'a dyn ClientAdmin,
    /// The grant store invoked to revoke active grants when an administrative
    /// client replacement persists [`crate::ClientStatus::Suspended`].
    pub grants: &'a dyn Grants,
}

/// Capabilities required to suspend or reactivate one client and atomically
/// revoke active grants upon suspension.
///
/// # Security invariant
///
/// Reaches only [`ClientAdmin`] and [`Grants`]; cannot read credentials,
/// principals, or signing keys.
///
/// ```compile_fail,E0063
/// # use carozo::{AdminClientStatusCaps, Timestamp};
/// let caps = AdminClientStatusCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct AdminClientStatusCaps<'a> {
    /// The instant recorded for the status transition.
    pub now: Timestamp,
    /// The administrative client capability that updates lifecycle status.
    pub admin: &'a dyn ClientAdmin,
    /// The grant store invoked to revoke active grants when suspending a
    /// client.
    pub grants: &'a dyn Grants,
}

/// Capabilities required by administrative external trusted-issuer lifecycle
/// use cases.
///
/// # Security invariant
///
/// Reaches only [`TrustedIssuers`] and [`TrustedIssuerAdmin`]; cannot read
/// clients, credentials, grants, or signing keys.
///
/// ```compile_fail,E0063
/// # use carozo::{AdminTrustedIssuersCaps, Timestamp};
/// let caps = AdminTrustedIssuersCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct AdminTrustedIssuersCaps<'a> {
    /// The instant recorded for administrative registration operations.
    pub now: Timestamp,
    /// Read-only lookup capability for reading trusted issuer policies.
    pub issuers: &'a dyn TrustedIssuers,
    /// Administrative capability for registering, replacing, deleting, and
    /// listing trusted issuer policies.
    pub admin: &'a dyn TrustedIssuerAdmin,
}

/// Capabilities required by administrative principal lifecycle and MFA factor
/// inspection use cases.
///
/// # Security invariant
///
/// Reaches only [`PrincipalLookup`], [`PrincipalAdmin`], [`TotpStore`],
/// [`PasskeyStore`], [`Sessions`], and [`Grants`]; cannot reach password
/// verifiers, clients, or signing keys.
///
/// ```compile_fail,E0063
/// # use carozo::{AdminPrincipalsCaps, Timestamp};
/// let caps = AdminPrincipalsCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct AdminPrincipalsCaps<'a> {
    /// The instant recorded for administrative registration operations.
    pub now: Timestamp,
    /// The read-only lookup capability for reading principal records.
    pub principals: &'a dyn PrincipalLookup,
    /// The administrative capability for registering, deleting, and listing
    /// principals.
    pub admin: &'a dyn PrincipalAdmin,
    /// The TOTP store queried for non-secret summaries and administrative TOTP
    /// deletion.
    pub totp: &'a dyn TotpStore,
    /// The passkey store queried for passkey summaries and administrative
    /// passkey deletion.
    pub passkeys: &'a dyn PasskeyStore,
    /// The session store invoked to destroy every session belonging to a
    /// deleted principal.
    pub sessions: &'a dyn Sessions,
    /// The grant store invoked to revoke every active grant belonging to a
    /// deleted principal.
    pub grants: &'a dyn Grants,
}

/// Capabilities required to clear sign-in lockouts administratively.
///
/// # Security invariant
///
/// Reaches only [`AttemptLimiter`].
#[derive(Clone, Copy)]
pub struct AdminLockoutCaps<'a> {
    /// The attempt limiter holding active sign-in lockout windows.
    pub attempts: &'a dyn AttemptLimiter,
}

/// Capabilities required to query persisted audit records administratively.
///
/// # Security invariant
///
/// Reaches only [`AuditSink`].
#[derive(Clone, Copy)]
pub struct AdminAuditCaps<'a> {
    /// The append-only audit sink.
    pub audit: &'a dyn AuditSink,
}

/// Capabilities required by principal-authenticated RFC 6238 TOTP enrollment.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, and the type has no
/// `Default`, so callers cannot omit any required capability. Reaches only
/// principal lookup, TOTP storage, session validation, challenge storage, and
/// entropy; cannot reach password verifiers, grants, clients, or signing keys.
///
/// ```compile_fail,E0063
/// # use carozo::{Timestamp, TotpEnrollCaps};
/// let caps = TotpEnrollCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct TotpEnrollCaps<'a> {
    /// The instant at which the enrollment step runs.
    pub now: Timestamp,
    /// Policy bounding challenge and session lifetimes.
    pub policy: &'a Policy,
    /// Configured issuer label embedded in `otpauth://` provisioning URIs.
    pub issuer: &'a Issuer,
    /// Read-only lookup resolving the live principal name for provisioning
    /// URIs.
    pub principals: &'a dyn PrincipalLookup,
    /// TOTP store persisting newly enrolled factors and recovery-code hashes.
    pub totp: &'a dyn TotpStore,
    /// Session store validating the caller's live session.
    pub sessions: &'a dyn Sessions,
    /// Challenge store holding the single-use enrollment challenge.
    pub challenges: &'a dyn ChallengeStore,
    /// Entropy source minting challenge identifiers, TOTP secrets, and
    /// single-use recovery codes.
    pub entropy: Entropy<'a>,
}

/// Capabilities required by principal-authenticated WebAuthn passkey
/// registration.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, and the type has no
/// `Default`, so callers cannot omit any required capability. The use case
/// cannot reach password verifiers, grants, clients, or signing keys.
///
/// ```compile_fail,E0063
/// # use carozo::{Timestamp, WebAuthnEnrollCaps};
/// let caps = WebAuthnEnrollCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct WebAuthnEnrollCaps<'a> {
    /// The instant at which the registration ceremony step runs.
    pub now: Timestamp,
    /// Policy bounding challenge and session lifetimes.
    pub policy: &'a Policy,
    /// Validated Relying Party identifier, name, and exact HTTPS origin policy.
    pub webauthn: &'a WebAuthnPolicy,
    /// Read-only lookup resolving principal metadata for WebAuthn options.
    pub principals: &'a dyn PrincipalLookup,
    /// Passkey store listing and registering enrolled passkeys.
    pub passkeys: &'a dyn PasskeyStore,
    /// Session store validating live sessions.
    pub sessions: &'a dyn Sessions,
    /// Challenge store holding single-use ceremony challenges.
    pub challenges: &'a dyn ChallengeStore,
    /// Entropy source minting challenge identifiers and 256-bit WebAuthn
    /// challenges.
    pub entropy: Entropy<'a>,
}

/// Capabilities required by discoverable WebAuthn passkey authentication.
///
/// # Security invariant
///
/// Every field is a shared reference or a [`Copy`] value, and the type has no
/// `Default`, so callers cannot omit any required capability. Failed passkey
/// assertions count against `attempts` alongside password failures, and the
/// use case cannot reach password verifiers, grants, clients, or signing keys.
///
/// ```compile_fail,E0063
/// # use carozo::{Timestamp, WebAuthnAuthCaps};
/// let caps = WebAuthnAuthCaps { now: Timestamp::UNIX_EPOCH };
/// ```
#[derive(Clone, Copy)]
pub struct WebAuthnAuthCaps<'a> {
    /// The instant at which the authentication ceremony step runs.
    pub now: Timestamp,
    /// Policy bounding challenge, parked-request, and session lifetimes.
    pub policy: &'a Policy,
    /// The configured issuer identifier emitted in RFC 9207 step-up error
    /// redirects.
    pub issuer: &'a Issuer,
    /// Validated Relying Party identifier, name, and exact HTTPS origin policy.
    pub webauthn: &'a WebAuthnPolicy,
    /// Read-only lookup resolving the principal bound to a discovered passkey.
    pub principals: &'a dyn PrincipalLookup,
    /// Passkey store resolving enrolled passkeys and advancing monotonic
    /// signature counters.
    pub passkeys: &'a dyn PasskeyStore,
    /// Session store holding parked requests and admitted sessions.
    pub sessions: &'a dyn Sessions,
    /// Challenge store holding single-use authentication ceremony challenges.
    pub challenges: &'a dyn ChallengeStore,
    /// Unified attempt limiter counting failed passkey assertions and clearing
    /// lockouts after admission commits.
    pub attempts: &'a dyn AttemptLimiter,
    /// Entropy source minting challenge identifiers, 256-bit challenges,
    /// session identifiers, and consent handles.
    pub entropy: Entropy<'a>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::{KeyId, PublicKey, PublicKeySet};
    use crate::policy::PolicyLifetimes;
    use crate::port::PortFuture;

    struct FixtureKeys(PublicKeySet);

    impl KeyDirectory for FixtureKeys {
        fn keys(&self) -> PortFuture<'_, PublicKeySet> {
            let keys = self.0.clone();
            Box::pin(async move { Ok(keys) })
        }
    }

    fn fixture() -> (Issuer, FixtureKeys) {
        let issuer = Issuer::parse("https://issuer.example").expect("an https issuer");
        let key_id = KeyId::parse("2026-11-signing").expect("a valid identifier");
        let (x, y) = carozo_crypto::Es256SigningKey::from_scalar([1_u8; 32])
            .expect("valid P-256 scalar")
            .public_key()
            .coordinates();
        let key = PublicKey::es256(key_id, x, y).expect("valid P-256 public key");
        (issuer, FixtureKeys(PublicKeySet::single(key)))
    }

    #[test]
    fn the_context_is_copy_and_shares_every_capability() {
        use crate::scope::Scope;
        use crate::time::Lifetime;

        let (issuer, keys) = fixture();
        let scopes =
            DiscoveryScopes::from_scope(&Scope::parse("example:read").expect("a valid scope"));
        let policy = Policy::new(PolicyLifetimes {
            access_token: Lifetime::from_millis(900_000),
            refresh_token: Lifetime::from_millis(86_400_000),
            authorization_code: Lifetime::from_millis(60_000),
            identifier_token: Lifetime::from_millis(300_000),
            parked_request: Lifetime::from_millis(300_000),
            session: Lifetime::from_millis(3_600_000),
        });
        let caps = MetadataCaps {
            issuer: &issuer,
            keys: &keys,
            scopes: &scopes,
            policy: &policy,
            mtls_issuer: None,
            authorization_details_types: &[],
        };
        let copy = caps;

        assert_eq!(copy.issuer.as_str(), "https://issuer.example");
        assert_eq!(copy.scopes.to_string(), "example:read");
        assert!(core::ptr::eq(caps.issuer, copy.issuer));
        assert!(core::ptr::eq(caps.keys, copy.keys));
        assert!(core::ptr::eq(caps.scopes, copy.scopes));
        assert!(core::ptr::eq(caps.policy, copy.policy));
    }
}
