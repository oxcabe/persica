//! Closed security audit events and their stable event-kind identifiers.

use crate::client::{Client, ClientId, ClientIdentifier, ClientMetadataUrl, ClientStatus};
use crate::federation::{ExternalIssuerUrl, TrustedIssuerId};
use crate::grant::{Grant, GrantId, TokenKind};
use crate::key::{KeyId, PublicKeySet};
use crate::mfa::Acr;
use crate::port::CimdRejectionReason;
use crate::principal::{Principal, PrincipalId};
use crate::session::ParkedStep;
use crate::time::{Lifetime, Timestamp};

use super::{RateLimitSurface, RefusalReason, RevocationReason};

/// Defines [`AuditEventKind`], its ordered `ALL` slice, `COUNT`, and `as_str()`
/// mapping from one single table so variant lists and storage names cannot
/// drift apart.
macro_rules! define_audit_event_kinds {
    (
        $(
            $variant:ident => $label:literal,
        )*
    ) => {
        /// Closed identifier for every [`AuditEvent`] variant.
        ///
        /// # Security invariant
        ///
        /// Enumerating event kinds as a closed `Copy` type makes unbounded
        /// filter strings and unbounded metric labels unrepresentable.
        #[non_exhaustive]
        #[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
        pub enum AuditEventKind {
            $(
                #[doc = concat!("`", $label, "`")]
                $variant,
            )*
        }

        impl AuditEventKind {
            /// Complete ordered list of every [`AuditEventKind`] variant.
            pub const ALL: &'static [AuditEventKind] = &[
                $(
                    AuditEventKind::$variant,
                )*
            ];

            /// Number of closed [`AuditEventKind`] variants.
            pub const COUNT: usize = AuditEventKind::ALL.len();

            /// Returns the stable storage and API identifier for this event kind.
            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(
                        AuditEventKind::$variant => $label,
                    )*
                }
            }

            /// Returns a dense index in `0..AuditEventKind::COUNT` for
            /// fixed-array metric counters.
            #[must_use]
            pub const fn index(self) -> usize {
                self as usize
            }

            /// Parses a stored or queried event kind identifier.
            #[must_use]
            pub fn parse(value: &str) -> Option<AuditEventKind> {
                let mut idx = 0;
                while idx < AuditEventKind::ALL.len() {
                    let candidate = AuditEventKind::ALL[idx];
                    if candidate.as_str().as_bytes() == value.as_bytes() {
                        return Some(candidate);
                    }
                    idx += 1;
                }
                None
            }
        }
    };
}

/// One security-relevant fact.
///
/// An event names what happened and the domain values that identify it. It
/// carries no free text and no request payload.
///
/// # Security invariant
///
/// The type holds domain values and never a received string, so a record that
/// an adapter writes cannot carry injected text, a credential, or a payload.
/// Every variant is a fact that a reviewer can enumerate, so the audit surface
/// has no untyped extension point.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub enum AuditEvent {
    /// The verification key set was published.
    ///
    /// The event carries every identifier that the published set holds, in
    /// publication order, so a later rotation can be compared against the set
    /// that a client actually received.
    #[non_exhaustive]
    KeySetPublished {
        /// The identifiers of the published keys, in publication order.
        keys: Vec<KeyId>,
    },
    /// A resolved client's authorization request reached the endpoint.
    ///
    /// The event carries the identifier that the registry or metadata resolver
    /// returned, so the value names a resolved client and never an unverified
    /// string.
    #[non_exhaustive]
    AuthorizationRequestReceived {
        /// The identifier of the client that asked.
        client: ClientIdentifier,
    },
    /// A client identifier did not name a registered client.
    ///
    /// The event carries no field, because the received identifier names
    /// nothing and a record of a value that the registry refused would put
    /// attacker-controlled text into the audit trail.
    ClientRefused,
    /// A received redirect value did not match the registered set, or the
    /// request omitted the parameter while the client registered several.
    ///
    /// The event carries the resolved identifier and never the received
    /// value, so the refusal cannot reflect a destination into a
    /// record or a response.
    #[non_exhaustive]
    RedirectRefused {
        /// The identifier of the client that asked.
        client: ClientIdentifier,
    },
    /// A requested scope was malformed or wider than the permitted set.
    ///
    /// The event carries the resolved identifier and never the requested
    /// text, so a refused scope cannot widen the record.
    #[non_exhaustive]
    ScopeRefused {
        /// The identifier of the client that asked.
        client: ClientIdentifier,
    },
    /// A principal signed in, so the consent step is the next answer.
    ///
    /// The event carries the identifier of the principal whose credential
    /// matched, and never the submitted name, so the record names a principal
    /// that the directory holds.
    #[non_exhaustive]
    SigninSucceeded {
        /// The identifier of the principal that signed in.
        principal: PrincipalId,
    },
    /// A sign-in attempt was refused.
    ///
    /// The event carries the check that failed and never the submitted name or
    /// password, so a record of a guess cannot carry the guess. The rendered
    /// refusal carries no reason, so a record and an answer differ here on
    /// purpose: the operator learns which check ran, and the browser learns
    /// nothing.
    #[non_exhaustive]
    SigninRefused {
        /// The check that refused the attempt.
        reason: RefusalReason,
    },
    /// The attempt window refused an attempt.
    ///
    /// The event carries the instant at which the window admits an attempt
    /// again, so an operator can read how long a lockout lasts. It carries no
    /// count and no name, so the record cannot disclose how many guesses remain
    /// or which name was guessed.
    #[non_exhaustive]
    AttemptLimited {
        /// The instant at which the window admits an attempt again.
        until: Timestamp,
    },
    /// The credential check capability refused to start verification within its
    /// concurrency bound.
    ///
    /// The event carries the delay after which the capability expects to admit
    /// a verification again and carries no principal or credential text.
    #[non_exhaustive]
    CredentialCheckBusy {
        /// The delay after which the capability expects to admit a check.
        retry_after: Lifetime,
    },
    /// An existing authenticated session resumed an authorization request
    /// directly at the consent step.
    ///
    /// The event carries the identifier of the authenticated principal and
    /// carries no session identifier or received value.
    #[non_exhaustive]
    SessionResumed {
        /// The identifier of the authenticated principal.
        principal: PrincipalId,
    },
    /// A submitted handle named no live parked request.
    ///
    /// The event carries no field, because a handle names a request rather than
    /// a principal, and a record of a value that the store refused would place a
    /// guessed value in the audit trail.
    ParkedRequestUnknown,
    /// A parked request existed and had not reached the step that the submitted
    /// step requires.
    ///
    /// The event carries the step that the request reached, so an operator can
    /// read which transition the browser skipped. It carries no handle and no
    /// received value.
    #[non_exhaustive]
    ParkedRequestWrongStep {
        /// The step that the stored request reached.
        step: ParkedStep,
    },
    /// A principal approved the access that a client asked for.
    ///
    /// The event carries the resolved client and the authenticated principal,
    /// so a record names the two parties of the grant and no received value.
    #[non_exhaustive]
    ConsentGranted {
        /// The identifier of the client that asked.
        client: ClientIdentifier,
        /// The identifier of the principal that approved the access.
        principal: PrincipalId,
    },
    /// A principal denied the access that a client asked for.
    ///
    /// The event carries the resolved client and the authenticated principal
    /// and no reason, because the person grants or refuses and states nothing
    /// that this server interprets.
    #[non_exhaustive]
    ConsentDenied {
        /// The identifier of the client that asked.
        client: ClientIdentifier,
        /// The identifier of the principal that denied the access.
        principal: PrincipalId,
    },
    /// The token endpoint redeemed a live code.
    ///
    /// The event carries the grant that the code belonged to and the resolved
    /// client that the grant names, so a record of a redemption names a stored
    /// grant and never the presented code.
    #[non_exhaustive]
    CodeRedeemed {
        /// The identifier of the grant whose code was redeemed.
        grant: GrantId,
        /// The identifier of the client that the grant names.
        client: ClientIdentifier,
    },
    /// The token endpoint received a code that was already redeemed.
    ///
    /// The event carries the identifier of the grant whose history the replay
    /// compromises, so an operator can revoke that grant and read which one it
    /// was. It carries no code and no presented client identifier.
    #[non_exhaustive]
    CodeReplayed {
        /// The identifier of the grant that the replay compromised.
        grant: GrantId,
    },
    /// The client identifier at the token endpoint disagreed with the grant.
    ///
    /// The event carries the grant and never the presented identifier, because
    /// that value names no registered client and a record of it would place
    /// attacker-controlled text in the audit trail.
    #[non_exhaustive]
    ClientMismatch {
        /// The identifier of the grant whose client disagreed.
        grant: GrantId,
    },
    /// The redirect value at the token endpoint disagreed with the grant.
    ///
    /// The event carries the grant and never the presented value, for the same
    /// reason as [`AuditEvent::ClientMismatch`].
    #[non_exhaustive]
    RedirectMismatch {
        /// The identifier of the grant whose redirect disagreed.
        grant: GrantId,
    },
    /// The authorization code expired before it was exchanged.
    ///
    /// The event carries the grant identifier and never the presented code.
    #[non_exhaustive]
    CodeExpired {
        /// The identifier of the grant whose code expired.
        grant: GrantId,
    },
    /// The proof-key verifier was absent or malformed at the token endpoint.
    ///
    /// The event carries the grant identifier and never the received text.
    #[non_exhaustive]
    VerifierMissing {
        /// The identifier of the grant whose verifier was absent or malformed.
        grant: GrantId,
    },
    /// The proof-key verifier did not produce the challenge that the grant
    /// holds.
    ///
    /// The event carries the grant and never the verifier, so a record of a
    /// failed proof of possession cannot disclose the value that a successful
    /// one would need.
    #[non_exhaustive]
    VerifierMismatch {
        /// The identifier of the grant whose challenge disagreed.
        grant: GrantId,
    },
    /// The token endpoint issued an access token for a grant.
    ///
    /// The event carries the grant and the resolved client, so a record names
    /// the grant that the token descends from and the client that received it.
    #[non_exhaustive]
    TokenIssued {
        /// The identifier of the grant that the token descends from.
        grant: GrantId,
        /// The identifier of the client that received the token.
        client: ClientIdentifier,
    },
    /// A confidential client authenticated with a verified credential.
    ///
    /// The event carries only the resolved client identifier and never the
    /// presented secret or header bytes.
    #[non_exhaustive]
    ClientAuthenticated {
        /// The identifier of the authenticated confidential client.
        client: ClientIdentifier,
    },
    /// Client authentication failed at a token, revocation, or introspection
    /// endpoint.
    ///
    /// The event carries no field so an unverified or attacker-supplied client
    /// identifier never enters the audit trail.
    ClientAuthFailed,
    /// A `private_key_jwt` client authentication assertion presented a `jti`
    /// that was already consumed within its validity window.
    ///
    /// Carries only the resolved client identifier and never the raw
    /// assertion or `jti` text.
    #[non_exhaustive]
    ClientAssertionReplayed {
        /// The identifier of the client whose assertion was replayed.
        client: ClientIdentifier,
    },
    /// The token endpoint issued an access token through the
    /// `client_credentials` grant for a confidential service account.
    ///
    /// Carries only the persisted grant identifier and client identifier.
    #[non_exhaustive]
    ClientCredentialsIssued {
        /// The identifier of the persisted service-account grant.
        grant: GrantId,
        /// The identifier of the service account client.
        client: ClientIdentifier,
    },
    /// A refresh token rotated cleanly into a new generation.
    ///
    /// The event carries the grant and resolved client and never either
    /// refresh token value.
    #[non_exhaustive]
    RefreshTokenRotated {
        /// The identifier of the grant whose token family rotated.
        grant: GrantId,
        /// The identifier of the client that rotated the token.
        client: ClientIdentifier,
    },
    /// A rotated refresh token was presented a second time.
    ///
    /// The event carries the compromised grant identifier and never the
    /// presented token.
    #[non_exhaustive]
    RefreshTokenReplayed {
        /// The identifier of the compromised grant.
        grant: GrantId,
    },
    /// A refresh token reached its absolute expiry deadline.
    ///
    /// The event carries the grant identifier and never the presented token.
    #[non_exhaustive]
    RefreshTokenExpired {
        /// The identifier of the grant whose refresh token expired.
        grant: GrantId,
    },
    /// A refresh request asked for a scope wider than the grant's consented
    /// scope set.
    ///
    /// The event carries the grant identifier and never the requested scope
    /// text.
    #[non_exhaustive]
    ScopeExceeded {
        /// The identifier of the grant whose scope was exceeded.
        grant: GrantId,
    },
    /// A grant was revoked, invalidating its refresh family and tracked access
    /// tokens.
    ///
    /// The event carries the grant identifier and a closed revocation reason.
    #[non_exhaustive]
    GrantRevoked {
        /// The identifier of the revoked grant.
        grant: GrantId,
        /// The closed reason that caused revocation.
        reason: RevocationReason,
    },
    /// A client revoked one of its own refresh or access tokens at
    /// `/oauth2/revoke`.
    #[non_exhaustive]
    TokenRevoked {
        /// The identifier of the revoked grant.
        grant: GrantId,
        /// The identifier of the calling client.
        client: ClientIdentifier,
        /// Whether the submitted token was a refresh token or an access token.
        kind: TokenKind,
    },
    /// A client attempted to revoke a token owned by another client.
    ///
    /// No revocation took place, and the endpoint returned HTTP 200 to avoid
    /// acting as a token-existence oracle.
    #[non_exhaustive]
    RevocationClientMismatch {
        /// The identifier of the grant that the token belongs to.
        grant: GrantId,
        /// The identifier of the caller that submitted the token.
        caller: ClientIdentifier,
    },
    /// A confidential caller introspected a token at `/oauth2/introspect`.
    ///
    /// Carries only the boolean active verdict and the caller
    /// identifier, never raw token bytes or claims.
    #[non_exhaustive]
    TokenIntrospected {
        /// Whether the introspection response reported `"active":true`.
        active: bool,
        /// The identifier of the authenticated confidential caller.
        caller: ClientIdentifier,
    },
    /// The token endpoint issued an OpenID Connect identifier token for a grant.
    ///
    /// Carries only the stored grant identifier and client identifier, never
    /// any token bytes or claims.
    #[non_exhaustive]
    IdTokenIssued {
        /// The identifier of the grant that the ID token descends from.
        grant: GrantId,
        /// The identifier of the client that received the ID token.
        client: ClientIdentifier,
    },
    /// The UserInfo endpoint returned claims for an authenticated principal.
    ///
    /// Carries only the principal and client identifiers, never any profile
    /// claim values or bearer token bytes.
    #[non_exhaustive]
    UserinfoServed {
        /// The authenticated subject whose claims were returned.
        principal: PrincipalId,
        /// The client to which the access token was issued.
        client: ClientIdentifier,
    },
    /// The UserInfo endpoint refused a bearer token request.
    ///
    /// Carries no token bytes or caller-supplied text.
    UserinfoDenied,
    /// An OpenID Connect RP-initiated logout ended a browser session.
    ///
    /// Carries only the optional authenticated principal and client
    /// identifiers, never session identifiers or token bytes.
    #[non_exhaustive]
    SessionEnded {
        /// The principal whose session ended, when a live session existed.
        principal: Option<PrincipalId>,
        /// The relying party that initiated logout, when identified.
        client: Option<ClientIdentifier>,
    },
    /// An OpenID Connect RP-initiated logout request was refused.
    ///
    /// Carries no hint bytes, redirect URI, or caller-supplied text.
    LogoutRefused,
    /// A per-peer HTTP rate limit refused a request on `surface`.
    ///
    /// Carries only the closed surface enum and never a peer address or raw
    /// header text.
    #[non_exhaustive]
    RateLimited {
        /// Whether the public or administrative surface enforced the limit.
        surface: RateLimitSurface,
    },
    /// An administrative request failed Bearer token authentication.
    ///
    /// Carries no token bytes or caller-supplied text.
    AdminAuthFailed,
    /// An administrator registered a new OAuth client at runtime.
    #[non_exhaustive]
    AdminClientRegistered {
        /// The registered identifier of the newly added client.
        client: ClientId,
    },
    /// An administrator replaced an existing OAuth client registration at
    /// runtime.
    #[non_exhaustive]
    AdminClientUpdated {
        /// The registered identifier of the replaced client.
        client: ClientId,
    },
    /// An administrator deleted a registered OAuth client at runtime.
    #[non_exhaustive]
    AdminClientDeleted {
        /// The identifier of the removed client.
        client: ClientId,
    },
    /// An administrator rotated the registered public JWKS of a
    /// `private_key_jwt` confidential client.
    #[non_exhaustive]
    AdminClientJwksUpdated {
        /// The identifier of the client whose public key set was replaced.
        client: ClientId,
    },
    /// An administrator registered a new principal and credential at runtime.
    #[non_exhaustive]
    AdminPrincipalRegistered {
        /// The subject identifier of the newly added principal.
        principal: PrincipalId,
    },
    /// An administrator updated an existing principal registration at runtime.
    #[non_exhaustive]
    AdminPrincipalUpdated {
        /// The subject identifier of the updated principal.
        principal: PrincipalId,
    },
    /// An administrator deleted a principal and its credential at runtime.
    #[non_exhaustive]
    AdminPrincipalDeleted {
        /// The subject identifier of the removed principal.
        principal: PrincipalId,
    },
    /// An administrator cleared a sign-in lockout window.
    ///
    /// Carries no submitted principal name so audit records never carry
    /// unverified names.
    AdminLockoutCleared,
    /// An administrator staged a new signing key into `/oauth2/jwks`.
    #[non_exhaustive]
    AdminKeyStaged {
        /// The validated identifier of the staged signing key.
        key: KeyId,
    },
    /// An administrator promoted a signing key to active signing status.
    #[non_exhaustive]
    AdminKeyPromoted {
        /// The validated identifier of the newly active signing key.
        key: KeyId,
    },
    /// An administrator retired a signing key after its retention deadline.
    #[non_exhaustive]
    AdminKeyRetired {
        /// The validated identifier of the retired signing key.
        key: KeyId,
    },
    /// An administrator reloaded the TLS 1.3 transport certificate pair.
    ///
    /// Carries no filesystem path or private key bytes.
    AdminTlsCertificateReloaded,
    /// An administrator reloaded the isolated administrative bearer token
    /// verifier.
    ///
    /// Carries no filesystem path, token bytes, or verifier digest.
    AdminTokenVerifierReloaded,
    /// A principal enrolled an RFC 6238 TOTP second factor.
    #[non_exhaustive]
    TotpEnrolled {
        /// The identifier of the principal that enrolled TOTP.
        principal: PrincipalId,
    },
    /// A TOTP second factor and its recovery codes were deleted.
    #[non_exhaustive]
    TotpDeleted {
        /// The identifier of the principal whose TOTP factor was removed.
        principal: PrincipalId,
    },
    /// A principal verified a valid RFC 6238 TOTP code during sign-in.
    #[non_exhaustive]
    TotpVerified {
        /// The identifier of the principal whose TOTP code matched.
        principal: PrincipalId,
    },
    /// A submitted TOTP or recovery code failed verification.
    #[non_exhaustive]
    TotpRefused {
        /// The identifier of the principal whose second factor failed.
        principal: PrincipalId,
    },
    /// A previously consumed TOTP time step was replayed.
    #[non_exhaustive]
    TotpReplayed {
        /// The identifier of the principal whose TOTP code was replayed.
        principal: PrincipalId,
    },
    /// A principal authenticated using one single-use recovery code.
    #[non_exhaustive]
    RecoveryCodeUsed {
        /// The identifier of the principal that consumed a recovery code.
        principal: PrincipalId,
    },
    /// A principal enrolled a WebAuthn passkey credential.
    #[non_exhaustive]
    PasskeyEnrolled {
        /// The identifier of the principal that enrolled the passkey.
        principal: PrincipalId,
    },
    /// A WebAuthn passkey credential was deleted.
    #[non_exhaustive]
    PasskeyDeleted {
        /// The identifier of the principal whose passkey was removed.
        principal: PrincipalId,
    },
    /// A principal signed in with a verified WebAuthn passkey assertion.
    #[non_exhaustive]
    PasskeyVerified {
        /// The identifier of the principal authenticated by the passkey.
        principal: PrincipalId,
    },
    /// A WebAuthn passkey registration or authentication attempt was refused.
    ///
    /// Carries no credential bytes or caller-supplied text.
    PasskeyRefused,
    /// A WebAuthn authenticator sign count failed monotonic verification,
    /// indicating a possible cloned authenticator.
    #[non_exhaustive]
    PasskeyCloned {
        /// The identifier of the principal whose passkey sign count regressed.
        principal: PrincipalId,
    },
    /// A client pushed an authorization request and received a short-lived
    /// `request_uri` handle.
    ///
    /// Carries only the resolved client identifier and never the handle or
    /// pushed request parameters.
    #[non_exhaustive]
    ParRequestPushed {
        /// The identifier of the client that pushed the request.
        client: ClientIdentifier,
    },
    /// The authorization endpoint consumed a single-use pushed authorization
    /// request handle.
    ///
    /// Carries only the resolved client identifier and never the handle.
    #[non_exhaustive]
    ParRequestConsumed {
        /// The identifier of the client bound to the consumed handle.
        client: ClientIdentifier,
    },
    /// A pushed authorization request or a `request_uri` presentation at the
    /// authorization endpoint was refused.
    ///
    /// Carries no client text, no handle bytes, and no request payload.
    ParRequestRefused,
    /// A DPoP proof failed structural, cryptographic, URI, method, `ath`, or
    /// key-binding verification.
    ///
    /// Carries no raw proof bytes, `jti`, or header text.
    DpopProofRejected,
    /// A DPoP proof presented a `(jkt, jti)` pair that was already consumed
    /// within its freshness window.
    ///
    /// Carries no raw proof bytes or `jti` text.
    DpopProofReplayed,
    /// A DPoP proof lacked a valid server-issued `DPoP-Nonce` claim on the
    /// requested endpoint surface, prompting a `use_dpop_nonce` challenge.
    ///
    /// Carries no raw proof bytes or nonce text.
    DpopNonceRequired,
    /// The token endpoint completed an RFC 8693 delegation token exchange.
    ///
    /// Carries only the persisted grant identifier, calling client identifier,
    /// and bounded actor chain depth.
    #[non_exhaustive]
    TokenExchanged {
        /// The identifier of the persisted token-exchange grant.
        grant: GrantId,
        /// The identifier of the calling workload client.
        client: ClientIdentifier,
        /// The depth (`1..=4`) of the resulting `act` delegation chain.
        actor_depth: u8,
    },
    /// The token endpoint issued an access token through an RFC 7523 section
    /// 2.1 `jwt-bearer` external assertion.
    ///
    /// Carries only the persisted grant identifier, client identifier, and
    /// registered trusted issuer identifier.
    #[non_exhaustive]
    JwtBearerIssued {
        /// The identifier of the persisted `jwt-bearer` grant.
        grant: GrantId,
        /// The identifier of the workload client.
        client: ClientIdentifier,
        /// The registered identifier of the verifying trusted issuer.
        issuer: TrustedIssuerId,
    },
    /// An external federated assertion failed structural, cryptographic,
    /// policy, or replay validation.
    ///
    /// Carries only the optional registered [`TrustedIssuerId`] when the
    /// issuer matched a registration and zero assertion bytes or claim text.
    #[non_exhaustive]
    ExternalAssertionRejected {
        /// The registered trusted issuer identifier, when resolved.
        issuer: Option<TrustedIssuerId>,
    },
    /// Mutual TLS client authentication or certificate-bound token
    /// presentation failed.
    ///
    /// Carries zero certificate subject, SAN, or thumbprint bytes from
    /// untrusted callers.
    MtlsClientAuthFailed,
    /// The server reloaded mutual TLS client CA or SPIFFE trust bundles live.
    ///
    /// Carries zero filesystem paths, trust-domain names, or PEM certificate
    /// bytes.
    MtlsTrustBundlesReloaded,
    /// An administrator updated a client's operational lifecycle status.
    ///
    /// Carries the registered client identifier, new closed [`ClientStatus`],
    /// and count of active grants revoked atomically upon suspension.
    #[non_exhaustive]
    ClientStatusChanged {
        /// The registered identifier of the updated client.
        client: ClientId,
        /// The new lifecycle status (`active` or `suspended`).
        status: ClientStatus,
        /// Number of active grants revoked during this transition.
        revoked_grants: u64,
    },
    /// A request naming a client was rejected because the client reached or
    /// passed its ephemeral `expires_at` instant.
    #[non_exhaustive]
    ClientExpiredRejected {
        /// The identifier of the expired client.
        client: ClientIdentifier,
    },
    /// A post-authentication per-client token issuance quota refused a
    /// workload token request.
    #[non_exhaustive]
    ClientRateLimited {
        /// The identifier of the rate-limited client.
        client: ClientIdentifier,
    },
    /// An administrator registered a new external trusted issuer policy.
    #[non_exhaustive]
    TrustedIssuerRegistered {
        /// The registered identifier of the newly added trusted issuer.
        issuer: TrustedIssuerId,
    },
    /// An administrator replaced an existing external trusted issuer policy.
    #[non_exhaustive]
    TrustedIssuerUpdated {
        /// The registered identifier of the updated trusted issuer.
        issuer: TrustedIssuerId,
    },
    /// An administrator deleted a registered external trusted issuer policy.
    #[non_exhaustive]
    TrustedIssuerDeleted {
        /// The identifier of the removed trusted issuer.
        issuer: TrustedIssuerId,
    },
    /// The server resolved and validated a Client ID Metadata Document.
    ///
    /// Carries only the validated HTTPS [`ClientMetadataUrl`] and never raw
    /// document bytes.
    #[non_exhaustive]
    ClientMetadataResolved {
        /// The validated metadata document URL that resolved cleanly.
        client: ClientMetadataUrl,
    },
    /// The server refused a Client ID Metadata Document fetch or document.
    ///
    /// Carries only the closed [`CimdRejectionReason`] and never an untrusted
    /// URL or document payload.
    #[non_exhaustive]
    ClientMetadataRejected {
        /// The closed reason that caused the metadata document refusal.
        reason: CimdRejectionReason,
    },
    /// The token endpoint issued an Identity Assertion Authorization Grant.
    ///
    /// Carries only the calling client identifier and the allowlisted target
    /// authorization server issuer URL.
    #[non_exhaustive]
    IdJagIssued {
        /// The identifier of the client that requested the ID-JAG.
        client: ClientIdentifier,
        /// The target authorization server issuer URL bound in `aud`.
        target_issuer: ExternalIssuerUrl,
    },
    /// The token endpoint exchanged a verified Identity Assertion Authorization
    /// Grant for a local access token.
    #[non_exhaustive]
    IdJagExchanged {
        /// The identifier of the persisted grant.
        grant: GrantId,
        /// The identifier of the client bound in `client_id`.
        client: ClientIdentifier,
        /// The registered trusted issuer that signed the ID-JAG.
        issuer: TrustedIssuerId,
    },
    /// A request failed to satisfy a required step-up authentication strength.
    #[non_exhaustive]
    StepUpUnmet {
        /// The identifier of the client whose request required step-up.
        client: ClientIdentifier,
        /// The required authentication context class reference.
        required_acr: Acr,
    },
    /// A request carried malformed, unauthorized, or broadening
    /// `authorization_details`.
    ///
    /// Carries only the resolved client identifier and never untrusted JSON
    /// payload bytes.
    #[non_exhaustive]
    AuthorizationDetailsRefused {
        /// The identifier of the client whose `authorization_details` failed.
        client: ClientIdentifier,
    },
}

define_audit_event_kinds! {
    KeySetPublished => "key_set_published",
    AuthorizationRequestReceived => "authorization_request_received",
    ClientRefused => "client_refused",
    RedirectRefused => "redirect_refused",
    ScopeRefused => "scope_refused",
    SigninSucceeded => "signin_succeeded",
    SigninRefused => "signin_refused",
    AttemptLimited => "attempt_limited",
    CredentialCheckBusy => "credential_check_busy",
    SessionResumed => "session_resumed",
    ParkedRequestUnknown => "parked_request_unknown",
    ParkedRequestWrongStep => "parked_request_wrong_step",
    ConsentGranted => "consent_granted",
    ConsentDenied => "consent_denied",
    CodeRedeemed => "code_redeemed",
    CodeReplayed => "code_replayed",
    ClientMismatch => "client_mismatch",
    RedirectMismatch => "redirect_mismatch",
    CodeExpired => "code_expired",
    VerifierMissing => "verifier_missing",
    VerifierMismatch => "verifier_mismatch",
    TokenIssued => "token_issued",
    ClientAuthenticated => "client_authenticated",
    ClientAuthFailed => "client_auth_failed",
    RefreshTokenRotated => "refresh_token_rotated",
    RefreshTokenReplayed => "refresh_token_replayed",
    RefreshTokenExpired => "refresh_token_expired",
    ScopeExceeded => "scope_exceeded",
    GrantRevoked => "grant_revoked",
    TokenRevoked => "token_revoked",
    RevocationClientMismatch => "revocation_client_mismatch",
    TokenIntrospected => "token_introspected",
    IdTokenIssued => "id_token_issued",
    UserinfoServed => "userinfo_served",
    UserinfoDenied => "userinfo_denied",
    SessionEnded => "session_ended",
    LogoutRefused => "logout_refused",
    RateLimited => "rate_limited",
    AdminAuthFailed => "admin_auth_failed",
    AdminClientRegistered => "admin_client_registered",
    AdminClientDeleted => "admin_client_deleted",
    AdminPrincipalRegistered => "admin_principal_registered",
    AdminPrincipalDeleted => "admin_principal_deleted",
    AdminLockoutCleared => "admin_lockout_cleared",
    AdminKeyStaged => "admin_key_staged",
    AdminKeyPromoted => "admin_key_promoted",
    AdminKeyRetired => "admin_key_retired",
    AdminTlsCertificateReloaded => "admin_tls_certificate_reloaded",
    TotpEnrolled => "totp_enrolled",
    TotpDeleted => "totp_deleted",
    TotpVerified => "totp_verified",
    TotpRefused => "totp_refused",
    TotpReplayed => "totp_replayed",
    RecoveryCodeUsed => "recovery_code_used",
    PasskeyEnrolled => "passkey_enrolled",
    PasskeyDeleted => "passkey_deleted",
    PasskeyVerified => "passkey_verified",
    PasskeyRefused => "passkey_refused",
    PasskeyCloned => "passkey_cloned",
    ClientAssertionReplayed => "client_assertion_replayed",
    ClientCredentialsIssued => "client_credentials_issued",
    AdminClientJwksUpdated => "admin_client_jwks_updated",
    ParRequestPushed => "par_request_pushed",
    ParRequestConsumed => "par_request_consumed",
    ParRequestRefused => "par_request_refused",
    DpopProofRejected => "dpop_proof_rejected",
    DpopProofReplayed => "dpop_proof_replayed",
    DpopNonceRequired => "dpop_nonce_required",
    AdminClientUpdated => "admin_client_updated",
    AdminPrincipalUpdated => "admin_principal_updated",
    AdminTokenVerifierReloaded => "admin_token_verifier_reloaded",
    TokenExchanged => "token_exchanged",
    JwtBearerIssued => "jwt_bearer_issued",
    ExternalAssertionRejected => "external_assertion_rejected",
    MtlsClientAuthFailed => "mtls_client_auth_failed",
    ClientStatusChanged => "client_status_changed",
    ClientExpiredRejected => "client_expired_rejected",
    ClientRateLimited => "client_rate_limited",
    TrustedIssuerRegistered => "trusted_issuer_registered",
    TrustedIssuerUpdated => "trusted_issuer_updated",
    TrustedIssuerDeleted => "trusted_issuer_deleted",
    ClientMetadataResolved => "client_metadata_resolved",
    ClientMetadataRejected => "client_metadata_rejected",
    IdJagIssued => "id_jag_issued",
    IdJagExchanged => "id_jag_exchanged",
    StepUpUnmet => "step_up_unmet",
    AuthorizationDetailsRefused => "authorization_details_refused",
    MtlsTrustBundlesReloaded => "mtls_trust_bundles_reloaded",
}

impl AuditEvent {
    /// Creates the event that reports a published key set.
    ///
    /// # Security invariant
    ///
    /// The event derives its identifiers from the set that the server actually
    /// published, so it cannot name a key that a client did not receive, and it
    /// cannot be empty. The variant is not constructible outside this crate, so
    /// this method is the only way to produce the event.
    ///
    /// ```
    /// # use carozo::{AuditEvent, KeyId, PublicKey, PublicKeySet};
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
    /// let event = AuditEvent::key_set_published(&keys);
    /// assert_eq!(event.kind(), "key_set_published");
    /// ```
    #[must_use]
    pub fn key_set_published(keys: &PublicKeySet) -> AuditEvent {
        AuditEvent::KeySetPublished {
            keys: keys.keys().iter().map(|key| key.key_id().clone()).collect(),
        }
    }

    /// Creates the event that reports a registered client's authorization
    /// request.
    ///
    /// # Security invariant
    ///
    /// The identifier is read from the client that the registry returned, so
    /// the event names a registration and never the received text. The variant
    /// is not constructible outside this crate, so this method is the only way
    /// to produce the event from a client.
    ///
    /// ```
    /// # use carozo::{
    /// #     Audience, AuditEvent, Client, ClientId, ClientType, RegisteredRedirects, Scope,
    /// # };
    /// let redirects = RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"])
    ///     .expect("a registered redirect");
    /// let client = Client::new(
    ///     ClientId::parse("sample-app").unwrap(),
    ///     redirects,
    ///     Scope::parse("example:read").unwrap(),
    ///     Audience::parse(&["https://api.example.test"]).unwrap(),
    /// );
    /// let event = AuditEvent::authorization_request_received(&client);
    /// assert_eq!(event.kind(), "authorization_request_received");
    /// ```
    #[must_use]
    pub fn authorization_request_received(client: &Client) -> AuditEvent {
        AuditEvent::AuthorizationRequestReceived {
            client: client.id().clone(),
        }
    }

    /// Creates the event that reports a client identifier that named no
    /// registered client.
    ///
    /// # Security invariant
    ///
    /// The event carries no field, so it cannot carry the received identifier
    /// or any other text that the request supplied. The variant is not
    /// constructible outside this crate.
    #[must_use]
    pub const fn client_refused() -> AuditEvent {
        AuditEvent::ClientRefused
    }

    /// Creates the event that reports a redirect refusal for a registered
    /// client.
    ///
    /// # Security invariant
    ///
    /// The identifier is read from the registered client, so the event cannot
    /// carry the received redirect value. The variant is not constructible
    /// outside this crate.
    #[must_use]
    pub fn redirect_refused(client: &Client) -> AuditEvent {
        AuditEvent::RedirectRefused {
            client: client.id().clone(),
        }
    }

    /// Creates the event that reports a scope refusal for a registered client.
    ///
    /// # Security invariant
    ///
    /// The identifier is read from the registered client, so the event cannot
    /// carry the requested scope text. The variant is not constructible outside
    /// this crate.
    #[must_use]
    pub fn scope_refused(client: &Client) -> AuditEvent {
        AuditEvent::ScopeRefused {
            client: client.id().clone(),
        }
    }

    /// Creates the event that reports a sign-in that reached the consent step.
    ///
    /// # Security invariant
    ///
    /// The identifier is read from the principal that the directory returned, so
    /// the event names a principal and never the submitted name. The variant is
    /// not constructible outside this crate, so this method is the only way to
    /// produce the event from a principal.
    #[must_use]
    pub fn signin_succeeded(principal: &Principal) -> AuditEvent {
        AuditEvent::SigninSucceeded {
            principal: principal.id().clone(),
        }
    }

    /// Creates the event that reports a refused sign-in attempt.
    ///
    /// # Security invariant
    ///
    /// The reason is a closed value that names the check which ran, so the event
    /// cannot carry the submitted name, the submitted password, or any other
    /// received text.
    #[must_use]
    pub const fn signin_refused(reason: RefusalReason) -> AuditEvent {
        AuditEvent::SigninRefused { reason }
    }

    /// Creates the event that reports an attempt that the window refused.
    ///
    /// # Security invariant
    ///
    /// The instant comes from the attempt limiter, so the event records the
    /// window that the limiter applied and cannot invent one.
    #[must_use]
    pub const fn attempt_limited(until: Timestamp) -> AuditEvent {
        AuditEvent::AttemptLimited { until }
    }

    /// Creates the event that reports a saturated credential check capability.
    ///
    /// # Security invariant
    ///
    /// The delay comes from the credential check capability and carries no
    /// principal or credential text.
    #[must_use]
    pub const fn credential_check_busy(retry_after: Lifetime) -> AuditEvent {
        AuditEvent::CredentialCheckBusy { retry_after }
    }

    /// Creates the event that reports a resumed authenticated session.
    ///
    /// # Security invariant
    ///
    /// The identifier comes from the live session returned by the session
    /// store, so the event names an authenticated principal and never received
    /// text.
    #[must_use]
    pub fn session_resumed(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::SessionResumed {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports a request at another step.
    ///
    /// # Security invariant
    ///
    /// The step is a closed enum that the store stored, so the event cannot
    /// carry a submitted value or a handle.
    #[must_use]
    pub fn parked_request_wrong_step(step: ParkedStep) -> AuditEvent {
        AuditEvent::ParkedRequestWrongStep { step }
    }

    /// Creates the event that reports an approval.
    ///
    /// # Security invariant
    ///
    /// Both identifiers are read from domain values that this server resolved,
    /// so the event cannot carry submitted text.
    #[must_use]
    pub fn consent_granted(client: &ClientIdentifier, principal: &PrincipalId) -> AuditEvent {
        AuditEvent::ConsentGranted {
            client: client.clone(),
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports a denial.
    ///
    /// # Security invariant
    ///
    /// Both identifiers are read from domain values that this server resolved,
    /// so the event cannot carry submitted text.
    #[must_use]
    pub fn consent_denied(client: &ClientIdentifier, principal: &PrincipalId) -> AuditEvent {
        AuditEvent::ConsentDenied {
            client: client.clone(),
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports a redeemed code.
    ///
    /// # Security invariant
    ///
    /// The identifiers are read from the grant that the store returned, so the
    /// event names the stored grant and never the presented code.
    #[must_use]
    pub fn code_redeemed(grant: &Grant) -> AuditEvent {
        AuditEvent::CodeRedeemed {
            grant: *grant.id(),
            client: grant.consent().client().clone(),
        }
    }

    /// Creates the event that reports a replayed code.
    ///
    /// # Security invariant
    ///
    /// The identifier is the one that the store reported as compromised, so the
    /// event names the grant that a revocation must reach.
    #[must_use]
    pub fn code_replayed(grant: &GrantId) -> AuditEvent {
        AuditEvent::CodeReplayed { grant: *grant }
    }

    /// Creates the event that reports a client mismatch.
    ///
    /// # Security invariant
    ///
    /// The identifier is read from the stored grant, so the event cannot carry
    /// the presented client identifier.
    #[must_use]
    pub fn client_mismatch(grant: &GrantId) -> AuditEvent {
        AuditEvent::ClientMismatch { grant: *grant }
    }

    /// Creates the event that reports a redirect mismatch.
    ///
    /// # Security invariant
    ///
    /// The identifier is read from the stored grant, so the event cannot carry
    /// the presented redirect value.
    #[must_use]
    pub fn redirect_mismatch(grant: &GrantId) -> AuditEvent {
        AuditEvent::RedirectMismatch { grant: *grant }
    }

    /// Creates the event that reports an expired authorization code.
    ///
    /// # Security invariant
    ///
    /// The identifier is read from the stored grant, so the event cannot carry
    /// the presented code.
    #[must_use]
    pub fn code_expired(grant: &GrantId) -> AuditEvent {
        AuditEvent::CodeExpired { grant: *grant }
    }

    /// Creates the event that reports a missing or malformed proof-key verifier.
    ///
    /// # Security invariant
    ///
    /// The identifier is read from the stored grant, so the event cannot carry
    /// the received verifier text.
    #[must_use]
    pub fn verifier_missing(grant: &GrantId) -> AuditEvent {
        AuditEvent::VerifierMissing { grant: *grant }
    }

    /// Creates the event that reports a verifier mismatch.
    ///
    /// # Security invariant
    ///
    /// The identifier is read from the stored grant, so the event cannot carry
    /// the presented verifier.
    #[must_use]
    pub fn verifier_mismatch(grant: &GrantId) -> AuditEvent {
        AuditEvent::VerifierMismatch { grant: *grant }
    }

    /// Creates the event that reports an issued token.
    ///
    /// # Security invariant
    ///
    /// The identifiers are read from the grant that the store returned, so the
    /// event names the grant and the client and never the token.
    #[must_use]
    pub fn token_issued(grant: &Grant) -> AuditEvent {
        AuditEvent::token_issued_for(grant.id(), grant.consent().client())
    }

    /// Creates the event that reports an issued token from grant and client
    /// identifiers.
    ///
    /// # Security invariant
    ///
    /// Both identifiers come from stored grant state rather than request text.
    #[must_use]
    pub fn token_issued_for(grant: &GrantId, client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::TokenIssued {
            grant: *grant,
            client: client.clone(),
        }
    }

    /// Creates the event that reports verified confidential client
    /// authentication.
    ///
    /// # Security invariant
    ///
    /// The identifier comes from the resolved client rather than raw header
    /// bytes.
    #[must_use]
    pub fn client_authenticated(client: &Client) -> AuditEvent {
        AuditEvent::ClientAuthenticated {
            client: client.id().clone(),
        }
    }

    /// Creates the event that reports failed client authentication.
    ///
    /// # Security invariant
    ///
    /// Carries no field so attacker-supplied identifiers or secrets cannot
    /// enter the audit trail.
    #[must_use]
    pub const fn client_auth_failed() -> AuditEvent {
        AuditEvent::ClientAuthFailed
    }

    /// Creates the event that reports a replayed `private_key_jwt` client
    /// assertion `jti`.
    #[must_use]
    pub fn client_assertion_replayed(client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::ClientAssertionReplayed {
            client: client.clone(),
        }
    }

    /// Creates the event that reports issuing a `client_credentials` access
    /// token for `grant` and `client`.
    #[must_use]
    pub fn client_credentials_issued(grant: &GrantId, client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::ClientCredentialsIssued {
            grant: *grant,
            client: client.clone(),
        }
    }

    /// Creates the event that reports replacing a client's registered public
    /// JWKS administratively.
    #[must_use]
    pub fn admin_client_jwks_updated(client: &ClientId) -> AuditEvent {
        AuditEvent::AdminClientJwksUpdated {
            client: client.clone(),
        }
    }

    /// Creates the event that reports a rotated refresh token.
    ///
    /// # Security invariant
    ///
    /// Carries only the stored grant and resolved client identifiers.
    #[must_use]
    pub fn refresh_token_rotated(grant: &GrantId, client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::RefreshTokenRotated {
            grant: *grant,
            client: client.clone(),
        }
    }

    /// Creates the event that reports a replayed refresh token.
    ///
    /// # Security invariant
    ///
    /// Carries only the compromised grant identifier.
    #[must_use]
    pub fn refresh_token_replayed(grant: &GrantId) -> AuditEvent {
        AuditEvent::RefreshTokenReplayed { grant: *grant }
    }

    /// Creates the event that reports an expired refresh token.
    ///
    /// # Security invariant
    ///
    /// Carries only the owning grant identifier.
    #[must_use]
    pub fn refresh_token_expired(grant: &GrantId) -> AuditEvent {
        AuditEvent::RefreshTokenExpired { grant: *grant }
    }

    /// Creates the event that reports a refresh request whose scope exceeded
    /// the grant.
    ///
    /// # Security invariant
    ///
    /// Carries only the owning grant identifier and never the requested scope
    /// text.
    #[must_use]
    pub fn scope_exceeded(grant: &GrantId) -> AuditEvent {
        AuditEvent::ScopeExceeded { grant: *grant }
    }

    /// Creates the event that reports a revoked grant.
    ///
    /// # Security invariant
    ///
    /// Carries only the revoked grant identifier and a closed revocation
    /// reason.
    #[must_use]
    pub fn grant_revoked(grant: &GrantId, reason: RevocationReason) -> AuditEvent {
        AuditEvent::GrantRevoked {
            grant: *grant,
            reason,
        }
    }

    /// Creates the event that reports a client-initiated token revocation.
    ///
    /// # Security invariant
    ///
    /// Carries only the stored grant identifier, resolved client identifier,
    /// and closed [`TokenKind`].
    #[must_use]
    pub fn token_revoked(
        grant: &GrantId,
        client: &ClientIdentifier,
        kind: TokenKind,
    ) -> AuditEvent {
        AuditEvent::TokenRevoked {
            grant: *grant,
            client: client.clone(),
            kind,
        }
    }

    /// Creates the event that reports a cross-client revocation attempt.
    ///
    /// # Security invariant
    ///
    /// Carries only the stored grant identifier and authenticated caller
    /// identifier, never raw token bytes.
    #[must_use]
    pub fn revocation_client_mismatch(grant: &GrantId, caller: &ClientIdentifier) -> AuditEvent {
        AuditEvent::RevocationClientMismatch {
            grant: *grant,
            caller: caller.clone(),
        }
    }

    /// Creates the event that reports a completed token introspection call.
    ///
    /// # Security invariant
    ///
    /// Carries only the active verdict and the authenticated caller identifier,
    /// never any token bytes.
    #[must_use]
    pub fn token_introspected(active: bool, caller: &ClientIdentifier) -> AuditEvent {
        AuditEvent::TokenIntrospected {
            active,
            caller: caller.clone(),
        }
    }

    /// Creates the event that reports issuing an OpenID Connect identifier
    /// token for `grant`.
    #[must_use]
    pub fn id_token_issued(grant: &Grant) -> AuditEvent {
        AuditEvent::IdTokenIssued {
            grant: *grant.id(),
            client: grant.consent().client().clone(),
        }
    }

    /// Creates the event that reports issuing a refreshed OpenID Connect
    /// identifier token for `grant` and `client`.
    #[must_use]
    pub fn id_token_issued_for(grant: &GrantId, client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::IdTokenIssued {
            grant: *grant,
            client: client.clone(),
        }
    }

    /// Creates the event that reports a served UserInfo claims response.
    #[must_use]
    pub fn userinfo_served(principal: &PrincipalId, client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::UserinfoServed {
            principal: principal.clone(),
            client: client.clone(),
        }
    }

    /// Creates the event that reports a denied UserInfo request.
    #[must_use]
    pub const fn userinfo_denied() -> AuditEvent {
        AuditEvent::UserinfoDenied
    }

    /// Creates the event that reports a completed RP-initiated logout.
    #[must_use]
    pub fn session_ended(
        principal: Option<&PrincipalId>,
        client: Option<&ClientIdentifier>,
    ) -> AuditEvent {
        AuditEvent::SessionEnded {
            principal: principal.cloned(),
            client: client.cloned(),
        }
    }

    /// Creates the event that reports a refused RP-initiated logout request.
    #[must_use]
    pub const fn logout_refused() -> AuditEvent {
        AuditEvent::LogoutRefused
    }

    /// Creates the event that reports a per-peer HTTP rate-limit refusal.
    #[must_use]
    pub const fn rate_limited(surface: RateLimitSurface) -> AuditEvent {
        AuditEvent::RateLimited { surface }
    }

    /// Creates the event that reports failed administrative authentication.
    #[must_use]
    pub const fn admin_auth_failed() -> AuditEvent {
        AuditEvent::AdminAuthFailed
    }

    /// Creates the event that reports an administrator registering a client.
    #[must_use]
    pub fn admin_client_registered(client: &ClientId) -> AuditEvent {
        AuditEvent::AdminClientRegistered {
            client: client.clone(),
        }
    }

    /// Creates the event that reports an administrator replacing an existing
    /// client registration.
    #[must_use]
    pub fn admin_client_updated(client: &ClientId) -> AuditEvent {
        AuditEvent::AdminClientUpdated {
            client: client.clone(),
        }
    }

    /// Creates the event that reports an administrator deleting a client.
    #[must_use]
    pub fn admin_client_deleted(client: &ClientId) -> AuditEvent {
        AuditEvent::AdminClientDeleted {
            client: client.clone(),
        }
    }

    /// Creates the event that reports an administrator registering a principal.
    #[must_use]
    pub fn admin_principal_registered(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::AdminPrincipalRegistered {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports an administrator updating an existing
    /// principal registration.
    #[must_use]
    pub fn admin_principal_updated(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::AdminPrincipalUpdated {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports an administrator deleting a principal.
    #[must_use]
    pub fn admin_principal_deleted(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::AdminPrincipalDeleted {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports an administrator clearing a sign-in lockout.
    #[must_use]
    pub const fn admin_lockout_cleared() -> AuditEvent {
        AuditEvent::AdminLockoutCleared
    }

    /// Creates the event that reports an administrator staging a signing key.
    #[must_use]
    pub fn admin_key_staged(key: &KeyId) -> AuditEvent {
        AuditEvent::AdminKeyStaged { key: key.clone() }
    }

    /// Creates the event that reports an administrator promoting a signing key.
    #[must_use]
    pub fn admin_key_promoted(key: &KeyId) -> AuditEvent {
        AuditEvent::AdminKeyPromoted { key: key.clone() }
    }

    /// Creates the event that reports an administrator retiring a signing key.
    #[must_use]
    pub fn admin_key_retired(key: &KeyId) -> AuditEvent {
        AuditEvent::AdminKeyRetired { key: key.clone() }
    }

    /// Creates the event that reports an administrator reloading the TLS 1.3
    /// transport certificate pair.
    #[must_use]
    pub const fn admin_tls_certificate_reloaded() -> AuditEvent {
        AuditEvent::AdminTlsCertificateReloaded
    }

    /// Creates the event that reports an administrator reloading the isolated
    /// administrative bearer token verifier.
    #[must_use]
    pub const fn admin_token_verifier_reloaded() -> AuditEvent {
        AuditEvent::AdminTokenVerifierReloaded
    }

    /// Creates the event that reports enrolling a TOTP second factor.
    #[must_use]
    pub fn totp_enrolled(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::TotpEnrolled {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports deleting a TOTP second factor.
    #[must_use]
    pub fn totp_deleted(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::TotpDeleted {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports a verified TOTP second factor.
    #[must_use]
    pub fn totp_verified(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::TotpVerified {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports a refused TOTP or recovery code.
    #[must_use]
    pub fn totp_refused(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::TotpRefused {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports a replayed TOTP time step.
    #[must_use]
    pub fn totp_replayed(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::TotpReplayed {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports consumption of one recovery code.
    #[must_use]
    pub fn recovery_code_used(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::RecoveryCodeUsed {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports enrolling a WebAuthn passkey.
    #[must_use]
    pub fn passkey_enrolled(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::PasskeyEnrolled {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports deleting a WebAuthn passkey.
    #[must_use]
    pub fn passkey_deleted(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::PasskeyDeleted {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports a verified WebAuthn passkey sign-in.
    #[must_use]
    pub fn passkey_verified(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::PasskeyVerified {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports a refused WebAuthn passkey ceremony.
    #[must_use]
    pub const fn passkey_refused() -> AuditEvent {
        AuditEvent::PasskeyRefused
    }

    /// Creates the event that reports a regressed WebAuthn passkey sign count.
    #[must_use]
    pub fn passkey_cloned(principal: &PrincipalId) -> AuditEvent {
        AuditEvent::PasskeyCloned {
            principal: principal.clone(),
        }
    }

    /// Creates the event that reports a client pushing an authorization
    /// request.
    #[must_use]
    pub fn par_request_pushed(client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::ParRequestPushed {
            client: client.clone(),
        }
    }

    /// Creates the event that reports consumption of a pushed authorization
    /// request handle at the authorization endpoint.
    #[must_use]
    pub fn par_request_consumed(client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::ParRequestConsumed {
            client: client.clone(),
        }
    }

    /// Creates the event that reports a refused pushed authorization request or
    /// `request_uri` presentation.
    #[must_use]
    pub const fn par_request_refused() -> AuditEvent {
        AuditEvent::ParRequestRefused
    }

    /// Creates the event that reports a handle that named no live request.
    ///
    /// # Security invariant
    ///
    /// The event carries no field, so it cannot carry a guessed handle or any
    /// other text that the request supplied. The variant is not constructible
    /// outside this crate.
    #[must_use]
    pub const fn parked_request_unknown() -> AuditEvent {
        AuditEvent::ParkedRequestUnknown
    }

    /// Creates the event that reports a rejected DPoP proof.
    #[must_use]
    pub const fn dpop_proof_rejected() -> AuditEvent {
        AuditEvent::DpopProofRejected
    }

    /// Creates the event that reports a replayed DPoP proof identifier.
    #[must_use]
    pub const fn dpop_proof_replayed() -> AuditEvent {
        AuditEvent::DpopProofReplayed
    }

    /// Creates the event that reports a `use_dpop_nonce` challenge.
    #[must_use]
    pub const fn dpop_nonce_required() -> AuditEvent {
        AuditEvent::DpopNonceRequired
    }

    /// Creates the event that reports a completed RFC 8693 delegation exchange.
    #[must_use]
    pub fn token_exchanged(
        grant: &GrantId,
        client: &ClientIdentifier,
        actor_depth: u8,
    ) -> AuditEvent {
        AuditEvent::TokenExchanged {
            grant: *grant,
            client: client.clone(),
            actor_depth,
        }
    }

    /// Creates the event that reports issuing an RFC 7523 section 2.1
    /// `jwt-bearer` access token.
    #[must_use]
    pub fn jwt_bearer_issued(
        grant: &GrantId,
        client: &ClientIdentifier,
        issuer: &TrustedIssuerId,
    ) -> AuditEvent {
        AuditEvent::JwtBearerIssued {
            grant: *grant,
            client: client.clone(),
            issuer: issuer.clone(),
        }
    }

    /// Creates the event that reports a rejected external federated assertion.
    #[must_use]
    pub fn external_assertion_rejected(issuer: Option<&TrustedIssuerId>) -> AuditEvent {
        AuditEvent::ExternalAssertionRejected {
            issuer: issuer.cloned(),
        }
    }

    /// Creates the event that reports failed mutual TLS client authentication
    /// or certificate confirmation matching.
    #[must_use]
    pub const fn mtls_client_auth_failed() -> AuditEvent {
        AuditEvent::MtlsClientAuthFailed
    }

    /// Creates the event that reports a live reload of mutual TLS client CA or
    /// SPIFFE trust bundles.
    ///
    /// # Security invariant
    ///
    /// Carries no field so filesystem paths, trust-domain names, and PEM
    /// certificate bytes never enter the audit trail.
    #[must_use]
    pub const fn mtls_trust_bundles_reloaded() -> AuditEvent {
        AuditEvent::MtlsTrustBundlesReloaded
    }

    /// Creates the event that reports an administrative client status change
    /// and any atomic grant revocations performed on suspension.
    #[must_use]
    pub fn client_status_changed(
        client: &ClientId,
        status: ClientStatus,
        revoked_grants: u64,
    ) -> AuditEvent {
        AuditEvent::ClientStatusChanged {
            client: client.clone(),
            status,
            revoked_grants,
        }
    }

    /// Creates the event that reports refusing an expired ephemeral client.
    #[must_use]
    pub fn client_expired_rejected(client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::ClientExpiredRejected {
            client: client.clone(),
        }
    }

    /// Creates the event that reports refusing a workload token request due to
    /// its post-authentication per-minute issuance quota.
    #[must_use]
    pub fn client_rate_limited(client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::ClientRateLimited {
            client: client.clone(),
        }
    }

    /// Creates the event that reports registering a new external trusted
    /// issuer policy.
    #[must_use]
    pub fn trusted_issuer_registered(issuer: &TrustedIssuerId) -> AuditEvent {
        AuditEvent::TrustedIssuerRegistered {
            issuer: issuer.clone(),
        }
    }

    /// Creates the event that reports replacing an existing external trusted
    /// issuer policy.
    #[must_use]
    pub fn trusted_issuer_updated(issuer: &TrustedIssuerId) -> AuditEvent {
        AuditEvent::TrustedIssuerUpdated {
            issuer: issuer.clone(),
        }
    }

    /// Creates the event that reports deleting a registered external trusted
    /// issuer policy.
    #[must_use]
    pub fn trusted_issuer_deleted(issuer: &TrustedIssuerId) -> AuditEvent {
        AuditEvent::TrustedIssuerDeleted {
            issuer: issuer.clone(),
        }
    }

    /// Creates the event that reports resolving a Client ID Metadata Document.
    #[must_use]
    pub fn client_metadata_resolved(client: &ClientMetadataUrl) -> AuditEvent {
        AuditEvent::ClientMetadataResolved {
            client: client.clone(),
        }
    }

    /// Creates the event that reports refusing a Client ID Metadata Document.
    #[must_use]
    pub const fn client_metadata_rejected(reason: CimdRejectionReason) -> AuditEvent {
        AuditEvent::ClientMetadataRejected { reason }
    }

    /// Creates the event that reports issuing an Identity Assertion
    /// Authorization Grant.
    #[must_use]
    pub fn id_jag_issued(
        client: &ClientIdentifier,
        target_issuer: &ExternalIssuerUrl,
    ) -> AuditEvent {
        AuditEvent::IdJagIssued {
            client: client.clone(),
            target_issuer: target_issuer.clone(),
        }
    }

    /// Creates the event that reports exchanging an Identity Assertion
    /// Authorization Grant for a local access token.
    #[must_use]
    pub fn id_jag_exchanged(
        grant: &GrantId,
        client: &ClientIdentifier,
        issuer: &TrustedIssuerId,
    ) -> AuditEvent {
        AuditEvent::IdJagExchanged {
            grant: *grant,
            client: client.clone(),
            issuer: issuer.clone(),
        }
    }

    /// Creates the event that reports an unmet step-up authentication
    /// requirement.
    #[must_use]
    pub fn step_up_unmet(client: &ClientIdentifier, required_acr: Acr) -> AuditEvent {
        AuditEvent::StepUpUnmet {
            client: client.clone(),
            required_acr,
        }
    }

    /// Creates the event that reports refused `authorization_details`.
    #[must_use]
    pub fn authorization_details_refused(client: &ClientIdentifier) -> AuditEvent {
        AuditEvent::AuthorizationDetailsRefused {
            client: client.clone(),
        }
    }

    /// Returns the closed [`AuditEventKind`] for this event.
    #[must_use]
    pub const fn event_kind(&self) -> AuditEventKind {
        match self {
            AuditEvent::KeySetPublished { .. } => AuditEventKind::KeySetPublished,
            AuditEvent::AuthorizationRequestReceived { .. } => {
                AuditEventKind::AuthorizationRequestReceived
            }
            AuditEvent::ClientRefused => AuditEventKind::ClientRefused,
            AuditEvent::RedirectRefused { .. } => AuditEventKind::RedirectRefused,
            AuditEvent::ScopeRefused { .. } => AuditEventKind::ScopeRefused,
            AuditEvent::SigninSucceeded { .. } => AuditEventKind::SigninSucceeded,
            AuditEvent::SigninRefused { .. } => AuditEventKind::SigninRefused,
            AuditEvent::AttemptLimited { .. } => AuditEventKind::AttemptLimited,
            AuditEvent::CredentialCheckBusy { .. } => AuditEventKind::CredentialCheckBusy,
            AuditEvent::SessionResumed { .. } => AuditEventKind::SessionResumed,
            AuditEvent::ParkedRequestUnknown => AuditEventKind::ParkedRequestUnknown,
            AuditEvent::ParkedRequestWrongStep { .. } => AuditEventKind::ParkedRequestWrongStep,
            AuditEvent::ConsentGranted { .. } => AuditEventKind::ConsentGranted,
            AuditEvent::ConsentDenied { .. } => AuditEventKind::ConsentDenied,
            AuditEvent::CodeRedeemed { .. } => AuditEventKind::CodeRedeemed,
            AuditEvent::CodeReplayed { .. } => AuditEventKind::CodeReplayed,
            AuditEvent::ClientMismatch { .. } => AuditEventKind::ClientMismatch,
            AuditEvent::RedirectMismatch { .. } => AuditEventKind::RedirectMismatch,
            AuditEvent::CodeExpired { .. } => AuditEventKind::CodeExpired,
            AuditEvent::VerifierMissing { .. } => AuditEventKind::VerifierMissing,
            AuditEvent::VerifierMismatch { .. } => AuditEventKind::VerifierMismatch,
            AuditEvent::TokenIssued { .. } => AuditEventKind::TokenIssued,
            AuditEvent::ClientAuthenticated { .. } => AuditEventKind::ClientAuthenticated,
            AuditEvent::ClientAuthFailed => AuditEventKind::ClientAuthFailed,
            AuditEvent::RefreshTokenRotated { .. } => AuditEventKind::RefreshTokenRotated,
            AuditEvent::RefreshTokenReplayed { .. } => AuditEventKind::RefreshTokenReplayed,
            AuditEvent::RefreshTokenExpired { .. } => AuditEventKind::RefreshTokenExpired,
            AuditEvent::ScopeExceeded { .. } => AuditEventKind::ScopeExceeded,
            AuditEvent::GrantRevoked { .. } => AuditEventKind::GrantRevoked,
            AuditEvent::TokenRevoked { .. } => AuditEventKind::TokenRevoked,
            AuditEvent::RevocationClientMismatch { .. } => AuditEventKind::RevocationClientMismatch,
            AuditEvent::TokenIntrospected { .. } => AuditEventKind::TokenIntrospected,
            AuditEvent::IdTokenIssued { .. } => AuditEventKind::IdTokenIssued,
            AuditEvent::UserinfoServed { .. } => AuditEventKind::UserinfoServed,
            AuditEvent::UserinfoDenied => AuditEventKind::UserinfoDenied,
            AuditEvent::SessionEnded { .. } => AuditEventKind::SessionEnded,
            AuditEvent::LogoutRefused => AuditEventKind::LogoutRefused,
            AuditEvent::RateLimited { .. } => AuditEventKind::RateLimited,
            AuditEvent::AdminAuthFailed => AuditEventKind::AdminAuthFailed,
            AuditEvent::AdminClientRegistered { .. } => AuditEventKind::AdminClientRegistered,
            AuditEvent::AdminClientUpdated { .. } => AuditEventKind::AdminClientUpdated,
            AuditEvent::AdminClientDeleted { .. } => AuditEventKind::AdminClientDeleted,
            AuditEvent::AdminPrincipalRegistered { .. } => AuditEventKind::AdminPrincipalRegistered,
            AuditEvent::AdminPrincipalUpdated { .. } => AuditEventKind::AdminPrincipalUpdated,
            AuditEvent::AdminPrincipalDeleted { .. } => AuditEventKind::AdminPrincipalDeleted,
            AuditEvent::AdminLockoutCleared => AuditEventKind::AdminLockoutCleared,
            AuditEvent::AdminKeyStaged { .. } => AuditEventKind::AdminKeyStaged,
            AuditEvent::AdminKeyPromoted { .. } => AuditEventKind::AdminKeyPromoted,
            AuditEvent::AdminKeyRetired { .. } => AuditEventKind::AdminKeyRetired,
            AuditEvent::AdminTlsCertificateReloaded => AuditEventKind::AdminTlsCertificateReloaded,
            AuditEvent::AdminTokenVerifierReloaded => AuditEventKind::AdminTokenVerifierReloaded,
            AuditEvent::TotpEnrolled { .. } => AuditEventKind::TotpEnrolled,
            AuditEvent::TotpDeleted { .. } => AuditEventKind::TotpDeleted,
            AuditEvent::TotpVerified { .. } => AuditEventKind::TotpVerified,
            AuditEvent::TotpRefused { .. } => AuditEventKind::TotpRefused,
            AuditEvent::TotpReplayed { .. } => AuditEventKind::TotpReplayed,
            AuditEvent::RecoveryCodeUsed { .. } => AuditEventKind::RecoveryCodeUsed,
            AuditEvent::PasskeyEnrolled { .. } => AuditEventKind::PasskeyEnrolled,
            AuditEvent::PasskeyDeleted { .. } => AuditEventKind::PasskeyDeleted,
            AuditEvent::PasskeyVerified { .. } => AuditEventKind::PasskeyVerified,
            AuditEvent::PasskeyRefused => AuditEventKind::PasskeyRefused,
            AuditEvent::PasskeyCloned { .. } => AuditEventKind::PasskeyCloned,
            AuditEvent::ClientAssertionReplayed { .. } => AuditEventKind::ClientAssertionReplayed,
            AuditEvent::ClientCredentialsIssued { .. } => AuditEventKind::ClientCredentialsIssued,
            AuditEvent::AdminClientJwksUpdated { .. } => AuditEventKind::AdminClientJwksUpdated,
            AuditEvent::ParRequestPushed { .. } => AuditEventKind::ParRequestPushed,
            AuditEvent::ParRequestConsumed { .. } => AuditEventKind::ParRequestConsumed,
            AuditEvent::ParRequestRefused => AuditEventKind::ParRequestRefused,
            AuditEvent::DpopProofRejected => AuditEventKind::DpopProofRejected,
            AuditEvent::DpopProofReplayed => AuditEventKind::DpopProofReplayed,
            AuditEvent::DpopNonceRequired => AuditEventKind::DpopNonceRequired,
            AuditEvent::TokenExchanged { .. } => AuditEventKind::TokenExchanged,
            AuditEvent::JwtBearerIssued { .. } => AuditEventKind::JwtBearerIssued,
            AuditEvent::ExternalAssertionRejected { .. } => {
                AuditEventKind::ExternalAssertionRejected
            }
            AuditEvent::MtlsClientAuthFailed => AuditEventKind::MtlsClientAuthFailed,
            AuditEvent::MtlsTrustBundlesReloaded => AuditEventKind::MtlsTrustBundlesReloaded,
            AuditEvent::ClientStatusChanged { .. } => AuditEventKind::ClientStatusChanged,
            AuditEvent::ClientExpiredRejected { .. } => AuditEventKind::ClientExpiredRejected,
            AuditEvent::ClientRateLimited { .. } => AuditEventKind::ClientRateLimited,
            AuditEvent::TrustedIssuerRegistered { .. } => AuditEventKind::TrustedIssuerRegistered,
            AuditEvent::TrustedIssuerUpdated { .. } => AuditEventKind::TrustedIssuerUpdated,
            AuditEvent::TrustedIssuerDeleted { .. } => AuditEventKind::TrustedIssuerDeleted,
            AuditEvent::ClientMetadataResolved { .. } => AuditEventKind::ClientMetadataResolved,
            AuditEvent::ClientMetadataRejected { .. } => AuditEventKind::ClientMetadataRejected,
            AuditEvent::IdJagIssued { .. } => AuditEventKind::IdJagIssued,
            AuditEvent::IdJagExchanged { .. } => AuditEventKind::IdJagExchanged,
            AuditEvent::StepUpUnmet { .. } => AuditEventKind::StepUpUnmet,
            AuditEvent::AuthorizationDetailsRefused { .. } => {
                AuditEventKind::AuthorizationDetailsRefused
            }
        }
    }

    /// Returns a stable identifier for the kind of event.
    ///
    /// An audit sink stores this value, so the spelling is part of the storage
    /// contract and changes only with a migration.
    ///
    /// # Security invariant
    ///
    /// The value is a fixed literal per variant, so a sink can group and store
    /// an event without parsing a message, and the stored kind cannot carry a
    /// received value.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        self.event_kind().as_str()
    }

    /// Projects the typed domain fields of this event into a canonical JSON
    /// object map.
    ///
    /// # Security invariant
    ///
    /// Single source of truth for structured audit persistence and rendering.
    /// Emits only validated domain identifiers, closed enums, booleans, and
    /// timestamps, never passwords, tokens, or attacker-supplied text.
    #[must_use]
    pub fn to_fields_map(&self) -> serde_json::Map<String, serde_json::Value> {
        let mut map = serde_json::Map::new();
        match self {
            AuditEvent::KeySetPublished { keys } => {
                let list = keys
                    .iter()
                    .map(|k| serde_json::Value::String(k.as_str().to_owned()))
                    .collect();
                map.insert(String::from("keys"), serde_json::Value::Array(list));
            }
            AuditEvent::AuthorizationRequestReceived { client }
            | AuditEvent::RedirectRefused { client }
            | AuditEvent::ScopeRefused { client }
            | AuditEvent::ClientAuthenticated { client }
            | AuditEvent::ClientAssertionReplayed { client }
            | AuditEvent::ParRequestPushed { client }
            | AuditEvent::ParRequestConsumed { client }
            | AuditEvent::ClientExpiredRejected { client }
            | AuditEvent::ClientRateLimited { client }
            | AuditEvent::AuthorizationDetailsRefused { client } => {
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
            }
            AuditEvent::AdminClientRegistered { client }
            | AuditEvent::AdminClientUpdated { client }
            | AuditEvent::AdminClientDeleted { client }
            | AuditEvent::AdminClientJwksUpdated { client } => {
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
            }
            AuditEvent::ClientRefused
            | AuditEvent::ParkedRequestUnknown
            | AuditEvent::ClientAuthFailed
            | AuditEvent::UserinfoDenied
            | AuditEvent::LogoutRefused
            | AuditEvent::AdminAuthFailed
            | AuditEvent::AdminLockoutCleared
            | AuditEvent::AdminTlsCertificateReloaded
            | AuditEvent::AdminTokenVerifierReloaded
            | AuditEvent::PasskeyRefused
            | AuditEvent::ParRequestRefused
            | AuditEvent::DpopProofRejected
            | AuditEvent::DpopProofReplayed
            | AuditEvent::DpopNonceRequired
            | AuditEvent::MtlsClientAuthFailed
            | AuditEvent::MtlsTrustBundlesReloaded => {}
            AuditEvent::SigninSucceeded { principal }
            | AuditEvent::SessionResumed { principal }
            | AuditEvent::AdminPrincipalRegistered { principal }
            | AuditEvent::AdminPrincipalUpdated { principal }
            | AuditEvent::AdminPrincipalDeleted { principal }
            | AuditEvent::TotpEnrolled { principal }
            | AuditEvent::TotpDeleted { principal }
            | AuditEvent::TotpVerified { principal }
            | AuditEvent::TotpRefused { principal }
            | AuditEvent::TotpReplayed { principal }
            | AuditEvent::RecoveryCodeUsed { principal }
            | AuditEvent::PasskeyEnrolled { principal }
            | AuditEvent::PasskeyDeleted { principal }
            | AuditEvent::PasskeyVerified { principal }
            | AuditEvent::PasskeyCloned { principal } => {
                map.insert(
                    String::from("principal"),
                    serde_json::Value::String(principal.as_str().to_owned()),
                );
            }
            AuditEvent::SigninRefused { reason } => {
                map.insert(
                    String::from("reason"),
                    serde_json::Value::String(reason.as_str().to_owned()),
                );
            }
            AuditEvent::AttemptLimited { until } => {
                map.insert(
                    String::from("until_ms"),
                    serde_json::Value::Number(until.as_millis().into()),
                );
            }
            AuditEvent::CredentialCheckBusy { retry_after } => {
                map.insert(
                    String::from("retry_after_ms"),
                    serde_json::Value::Number(retry_after.as_millis().into()),
                );
            }
            AuditEvent::ParkedRequestWrongStep { step } => {
                map.insert(
                    String::from("step"),
                    serde_json::Value::String(step.to_string()),
                );
            }
            AuditEvent::ConsentGranted { client, principal }
            | AuditEvent::ConsentDenied { client, principal }
            | AuditEvent::UserinfoServed { client, principal } => {
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
                map.insert(
                    String::from("principal"),
                    serde_json::Value::String(principal.as_str().to_owned()),
                );
            }
            AuditEvent::CodeRedeemed { grant, client }
            | AuditEvent::TokenIssued { grant, client }
            | AuditEvent::ClientCredentialsIssued { grant, client }
            | AuditEvent::IdTokenIssued { grant, client }
            | AuditEvent::RefreshTokenRotated { grant, client } => {
                map.insert(
                    String::from("grant"),
                    serde_json::Value::String(grant.to_string()),
                );
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
            }
            AuditEvent::CodeReplayed { grant }
            | AuditEvent::ClientMismatch { grant }
            | AuditEvent::RedirectMismatch { grant }
            | AuditEvent::CodeExpired { grant }
            | AuditEvent::VerifierMissing { grant }
            | AuditEvent::VerifierMismatch { grant }
            | AuditEvent::RefreshTokenReplayed { grant }
            | AuditEvent::RefreshTokenExpired { grant }
            | AuditEvent::ScopeExceeded { grant } => {
                map.insert(
                    String::from("grant"),
                    serde_json::Value::String(grant.to_string()),
                );
            }
            AuditEvent::GrantRevoked { grant, reason } => {
                map.insert(
                    String::from("grant"),
                    serde_json::Value::String(grant.to_string()),
                );
                map.insert(
                    String::from("reason"),
                    serde_json::Value::String(reason.as_str().to_owned()),
                );
            }
            AuditEvent::TokenRevoked {
                grant,
                client,
                kind,
            } => {
                map.insert(
                    String::from("grant"),
                    serde_json::Value::String(grant.to_string()),
                );
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
                map.insert(
                    String::from("token_kind"),
                    serde_json::Value::String(kind.to_string()),
                );
            }
            AuditEvent::RevocationClientMismatch { grant, caller } => {
                map.insert(
                    String::from("grant"),
                    serde_json::Value::String(grant.to_string()),
                );
                map.insert(
                    String::from("caller"),
                    serde_json::Value::String(caller.as_str().to_owned()),
                );
            }
            AuditEvent::TokenIntrospected { active, caller } => {
                map.insert(String::from("active"), serde_json::Value::Bool(*active));
                map.insert(
                    String::from("caller"),
                    serde_json::Value::String(caller.as_str().to_owned()),
                );
            }
            AuditEvent::SessionEnded { principal, client } => {
                if let Some(principal) = principal {
                    map.insert(
                        String::from("principal"),
                        serde_json::Value::String(principal.as_str().to_owned()),
                    );
                }
                if let Some(client) = client {
                    map.insert(
                        String::from("client"),
                        serde_json::Value::String(client.as_str().to_owned()),
                    );
                }
            }
            AuditEvent::RateLimited { surface } => {
                map.insert(
                    String::from("surface"),
                    serde_json::Value::String(surface.as_str().to_owned()),
                );
            }
            AuditEvent::AdminKeyStaged { key }
            | AuditEvent::AdminKeyPromoted { key }
            | AuditEvent::AdminKeyRetired { key } => {
                map.insert(
                    String::from("key"),
                    serde_json::Value::String(key.as_str().to_owned()),
                );
            }
            AuditEvent::TokenExchanged {
                grant,
                client,
                actor_depth,
            } => {
                map.insert(
                    String::from("grant"),
                    serde_json::Value::String(grant.to_string()),
                );
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
                map.insert(
                    String::from("actor_depth"),
                    serde_json::Value::Number(u64::from(*actor_depth).into()),
                );
            }
            AuditEvent::JwtBearerIssued {
                grant,
                client,
                issuer,
            } => {
                map.insert(
                    String::from("grant"),
                    serde_json::Value::String(grant.to_string()),
                );
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
                map.insert(
                    String::from("issuer"),
                    serde_json::Value::String(issuer.as_str().to_owned()),
                );
            }
            AuditEvent::ExternalAssertionRejected { issuer } => {
                if let Some(issuer) = issuer {
                    map.insert(
                        String::from("issuer"),
                        serde_json::Value::String(issuer.as_str().to_owned()),
                    );
                }
            }
            AuditEvent::ClientStatusChanged {
                client,
                status,
                revoked_grants,
            } => {
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
                map.insert(
                    String::from("status"),
                    serde_json::Value::String(status.as_str().to_owned()),
                );
                map.insert(
                    String::from("revoked_grants"),
                    serde_json::Value::Number((*revoked_grants).into()),
                );
            }
            AuditEvent::TrustedIssuerRegistered { issuer }
            | AuditEvent::TrustedIssuerUpdated { issuer }
            | AuditEvent::TrustedIssuerDeleted { issuer } => {
                map.insert(
                    String::from("issuer"),
                    serde_json::Value::String(issuer.as_str().to_owned()),
                );
            }
            AuditEvent::ClientMetadataResolved { client } => {
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
            }
            AuditEvent::ClientMetadataRejected { reason } => {
                map.insert(
                    String::from("reason"),
                    serde_json::Value::String(reason.as_str().to_owned()),
                );
            }
            AuditEvent::IdJagIssued {
                client,
                target_issuer,
            } => {
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
                map.insert(
                    String::from("target_issuer"),
                    serde_json::Value::String(target_issuer.as_str().to_owned()),
                );
            }
            AuditEvent::IdJagExchanged {
                grant,
                client,
                issuer,
            } => {
                map.insert(
                    String::from("grant"),
                    serde_json::Value::String(grant.to_string()),
                );
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
                map.insert(
                    String::from("issuer"),
                    serde_json::Value::String(issuer.as_str().to_owned()),
                );
            }
            AuditEvent::StepUpUnmet {
                client,
                required_acr,
            } => {
                map.insert(
                    String::from("client"),
                    serde_json::Value::String(client.as_str().to_owned()),
                );
                map.insert(
                    String::from("required_acr"),
                    serde_json::Value::String(required_acr.as_str().to_owned()),
                );
            }
        }
        map
    }
}
