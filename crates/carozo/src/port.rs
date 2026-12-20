//! The capabilities that the core needs from outside the process, and the
//! erased future that every asynchronous port returns.
//!
//! A port is a capability that the core needs from outside the process. The
//! core declares the trait, an adapter implements it, and the core never names
//! the adapter. A method is one state transition of one aggregate or one value
//! that a capability produces, and a mutating method is the transaction
//! boundary.

use core::future::Future;
use core::pin::Pin;

use crate::audit::{AuditPage, AuditQuery, AuditTrail};
use crate::client::{Client, ClientId, ClientIdentifier, ClientMetadataUrl, ClientStatus};
use crate::digest::{CodeHash, ParHandleHash, ReplayJtiHash, SessionHash, TokenHash};
use crate::external_key::ExternalKeySet;
use crate::fault::Unavailable;
use crate::federation::{ExternalIssuerUrl, KeyFetchMode, TrustedIssuer, TrustedIssuerId};
use crate::grant::{
    ClientTokenGrant, Grant, GrantId, Issuance, IssuedTokens, Redemption, ReplayJtiKind,
    ReplayOutcome, Rotation, RotationRequest, TokenLookup,
};
use crate::key::{ClientPublicKeySet, KeyId, PublicKeySet};
use crate::mfa::{
    Acr, AuthStrength, ChallengeId, PendingChallenge, RecoveryCodeHash, RecoveryCodeOutcome,
    TotpFactor, TotpFactorSummary, TotpStepOutcome, TotpStoreOutcome,
};
use crate::par::{ParLookup, PushedAuthorization};
use crate::principal::{CredentialVerifier, Principal, PrincipalId, PrincipalName};
use crate::secret::Secret;
use crate::session::{ParkedHandle, ParkedRequest, Session};
use crate::signature::{Signature, SigningInput};
use crate::time::{Lifetime, Timestamp};
use crate::webauthn::{PasskeyCredential, PasskeyCredentialId, SignCountOutcome};

/// Default page limit for bounded administrative listing operations.
pub const DEFAULT_LIST_LIMIT: u16 = 50;

/// Maximum page limit for bounded administrative listing operations.
pub const MAX_LIST_LIMIT: u16 = 200;

/// The future that every asynchronous port method returns.
///
/// A method that is `async fn` or returns `impl Future` is not callable through
/// a trait object, and every port is held as a trait object in a capability
/// context. The alias erases the future, which costs one small allocation per
/// call.
///
/// # Security invariant
///
/// The output carries [`Unavailable`] rather than [`crate::Fault`], so an
/// adapter cannot report a core invariant violation, and a caller cannot
/// mistake an outage for a protocol denial. The lifetime ties the future to the
/// capability alone, because every argument is owned, so a caller never holds
/// a borrowed input across an await.
pub type PortFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Unavailable>> + Send + 'a>>;

/// The capability to produce a signature over a byte string with a named key.
///
/// # Security invariant
///
/// The capability signs and never discloses key material. A caller names a key
/// identifier and supplies the exact bytes to cover, and the adapter holds the
/// private key behind its own isolation boundary. The method returns a future
/// because an implementation can hold the key in a hardware module or behind a
/// remote call. Deterministic signing requires no external entropy source and
/// produces a consistent signature for an identical input and key.
pub trait Signer: Send + Sync {
    /// Signs the input with the named key.
    ///
    /// # Security invariant
    ///
    /// The method covers the exact bytes that it receives and never a
    /// re-serialization, so the signed text equals the received text. An
    /// identifier that names no active key reports [`Unavailable`] with a
    /// capability name of `signer`, so a caller cannot mistake a missing key for
    /// a signature.
    fn sign(&self, key: KeyId, input: SigningInput) -> PortFuture<'_, Signature>;
}

/// The capability to publish the verification key set.
///
/// # Security invariant
///
/// The capability publishes every key that is not retired, including a key that
/// no longer signs, because a token that a retired key issued stays valid until
/// it expires. It publishes public material only, so a disclosure through the
/// published document exposes no signing capability. The order is the
/// publication order, so an operator can read which key the server signs with
/// first.
pub trait KeyDirectory: Send + Sync {
    /// Returns the verification key set.
    ///
    /// # Security invariant
    ///
    /// The returned set holds at least one key and one entry per identifier,
    /// and every entry carries public material only. A caller can publish the
    /// result and verify with it, and a client that selects a key by identifier
    /// finds exactly one candidate. A failure to reach the keys reports
    /// [`Unavailable`] with a capability name of `key_directory`.
    fn keys(&self) -> PortFuture<'_, PublicKeySet>;
}

/// The capability to fill a caller-supplied buffer with unpredictable bytes.
///
/// The core wraps this trait inside [`crate::Entropy`] so callers mint typed
/// domain identifiers and secrets of fixed length without allocating futures.
///
/// # Security invariant
///
/// Implementations fill every byte of `dst` with unpredictable output or
/// return [`Unavailable`]. [`crate::Entropy`] replaces any source-supplied
/// capability name with `entropy`, so a fault never discloses the underlying
/// source implementation.
pub trait RandomSource: Send + Sync {
    /// Fills `dst` completely with unpredictable bytes.
    ///
    /// # Security invariant
    ///
    /// Succeeds only after filling the entire slice. Partial fills must return
    /// [`Unavailable`] so truncated randomness never produces a secret or
    /// identifier.
    fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable>;
}

/// The read-only capability to look up a registered client by identifier.
///
/// Protocol use cases receive this trait rather than [`ClientAdmin`] so
/// request handlers cannot mutate or enumerate client registrations.
///
/// # Security invariant
///
/// A resolution returns only a client whose redirect set, scope set, and
/// audience the operator registered, so a caller cannot construct a client from
/// received text. An unknown identifier reports `None`, never a default.
pub trait ClientLookup: Send + Sync {
    /// Finds the client that `id` names.
    ///
    /// # Security invariant
    ///
    /// The lookup is keyed by the identifier and is bounded to one entry, so it
    /// cannot read beyond the named client. A missing client reports `None`
    /// and never a default.
    fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>>;
}

/// Closed reason that a Client ID Metadata Document resolution was refused.
///
/// # Security invariant
///
/// Carries zero untrusted URL or document bytes so audit trails and diagnostics
/// name the violated policy rule without echoing attacker input.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum CimdRejectionReason {
    /// Dynamic client metadata resolution is disabled in deployment policy.
    Disabled,
    /// The metadata URL host or origin is disallowed by policy or address
    /// filtering.
    DisallowedOrigin,
    /// The fetched metadata payload is not valid bounded JSON or misses
    /// required fields.
    MalformedDocument,
    /// The document `client_id` field does not match the requested URL byte
    /// for byte.
    ClientIdMismatch,
    /// The metadata document carries a forbidden `client_secret` or
    /// `client_secret_expires_at` field.
    ForbiddenSecret,
    /// The metadata document requests an unsupported authentication method or
    /// remote `jwks_uri`.
    UnsupportedAuthMethod,
    /// The metadata document violates operator-configured scope, grant,
    /// redirect, or authentication policy ceilings.
    PolicyViolation,
}

impl CimdRejectionReason {
    /// Returns the stable lowercase label for this rejection reason.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            CimdRejectionReason::Disabled => "disabled",
            CimdRejectionReason::DisallowedOrigin => "disallowed_origin",
            CimdRejectionReason::MalformedDocument => "malformed_document",
            CimdRejectionReason::ClientIdMismatch => "client_id_mismatch",
            CimdRejectionReason::ForbiddenSecret => "forbidden_secret",
            CimdRejectionReason::UnsupportedAuthMethod => "unsupported_auth_method",
            CimdRejectionReason::PolicyViolation => "policy_violation",
        }
    }
}

/// Closed outcome of resolving one [`ClientMetadataUrl`] through
/// [`ClientMetadataResolver`].
///
/// # Security invariant
///
/// Separates validated clients, missing documents, and policy rejections from
/// transient capability outages (`Err(Unavailable)`), so policy refusals never
/// surface as internal server faults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientMetadataResolution {
    /// The metadata document passed validation and produced this dynamic
    /// client.
    Resolved(Box<Client>),
    /// No metadata document existed at the requested URL.
    NotFound,
    /// Resolution was refused for a closed policy or structural reason.
    Rejected(CimdRejectionReason),
}

/// Read-only capability to resolve a validated [`Client`] from an HTTPS
/// [`ClientMetadataUrl`].
///
/// # Security invariant
///
/// Isolates outbound retrieval, address filtering, positive and negative
/// caching, and per-host circuit breaking outside the core crate. Explicit
/// `now` keeps cache freshness evaluation free of ambient host clocks.
pub trait ClientMetadataResolver: Send + Sync {
    /// Resolves and validates the client metadata document named by `url` at
    /// `now`.
    ///
    /// # Security invariant
    ///
    /// Returns [`ClientMetadataResolution::Resolved`] only after validating
    /// the document against operator policy ceilings. Reports [`Unavailable`]
    /// with capability name `client_metadata` only on transient transport or
    /// circuit-breaker outages.
    fn resolve(
        &self,
        url: ClientMetadataUrl,
        now: Timestamp,
    ) -> PortFuture<'_, ClientMetadataResolution>;
}

/// The administrative capability to register, rotate keys for, delete, and
/// list clients in bounded pages.
///
/// # Security invariant
///
/// Separated from [`ClientLookup`] so protocol flows never hold administrative
/// mutation or enumeration authority. Every write is atomic and every list
/// call is strictly bounded. If a write would exceed the registry client limit
/// or [`crate::MAX_DISCOVERY_TOKENS`] distinct scope tokens across all clients,
/// it returns [`Unavailable`] without changing any registration.
pub trait ClientAdmin: Send + Sync {
    /// Atomically registers a new client at `now` if its identifier is not
    /// already taken.
    ///
    /// # Security invariant
    ///
    /// Duplicate identifiers return [`Creation::Duplicate`] without overwriting
    /// existing client policies, redirect sets, or secret verifiers. Explicit
    /// `now` keeps durable metadata free of ambient host clocks.
    fn register(&self, client: Client, now: Timestamp) -> PortFuture<'_, Creation>;

    /// Atomically creates a new client at `now` or replaces an existing client
    /// carrying the same identifier.
    ///
    /// When no client matches `client.id()`, the store inserts the registration
    /// with creation instant `now` and returns [`ClientPutOutcome::Created`].
    /// When a client with the same identifier already exists, the store
    /// replaces its registration policy atomically while preserving its
    /// original creation metadata and returns [`ClientPutOutcome::Updated`].
    ///
    /// # Security invariant
    ///
    /// Replaces only the single client matching `client.id()` and never alters
    /// any other client registration. Replacing a client at the client count
    /// limit succeeds if the resulting scope union fits. Explicit `now` keeps
    /// durable metadata free of ambient host clocks.
    fn put(&self, client: Client, now: Timestamp) -> PortFuture<'_, ClientPutOutcome>;

    /// Atomically replaces the registered public verification key set for a
    /// confidential client that authenticates with asymmetric assertions.
    ///
    /// # Security invariant
    ///
    /// Updates only the named client and only when that client uses asymmetric
    /// public-key authentication. Never downgrades or alters the authentication
    /// method of a public or shared-secret client.
    fn update_client_jwks(
        &self,
        id: ClientId,
        jwks: ClientPublicKeySet,
    ) -> PortFuture<'_, JwksUpdateOutcome>;

    /// Atomically updates the lifecycle status (`Active` or `Suspended`) of
    /// the client named by `id` at `now`.
    ///
    /// # Security invariant
    ///
    /// Updates only the single client matching `id` and never alters any other
    /// registration field, authentication material, or unrelated client.
    /// Reports [`StatusUpdateOutcome::Unknown`] when no client matches `id`.
    fn set_status(
        &self,
        id: ClientId,
        status: ClientStatus,
        now: Timestamp,
    ) -> PortFuture<'_, StatusUpdateOutcome>;

    /// Atomically removes the client named by `id`.
    ///
    /// # Security invariant
    ///
    /// Deletion is keyed to one identifier, reports [`Deletion::Unknown`] when
    /// absent, and never alters another client registration.
    fn delete(&self, id: ClientId) -> PortFuture<'_, Deletion>;

    /// Returns a bounded, keyset-paginated slice of registered clients ordered
    /// ascending by [`ClientId`].
    ///
    /// # Security invariant
    ///
    /// Every read is strictly bounded by `limit.clamp(1, MAX_LIST_LIMIT)` so
    /// callers cannot request an unbounded scan.
    fn list(&self, after: Option<ClientId>, limit: u16) -> PortFuture<'_, Vec<Client>>;
}

/// The result of atomically creating or replacing a client registration.
///
/// # Security invariant
///
/// Closed enum distinguishing creation from replacement without disclosing
/// existing client credentials or key material.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ClientPutOutcome {
    /// No client carried the identifier, so the registration was created.
    Created,
    /// An existing client carried the identifier and was replaced atomically.
    Updated,
}

/// The result of replacing a client registration public verification key set.
///
/// # Security invariant
///
/// Closed enum distinguishing missing clients from authentication-method
/// mismatches without disclosing existing key material.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum JwksUpdateOutcome {
    /// The client existed, uses public-key assertion authentication, and now
    /// holds the replacement key set.
    Updated,
    /// No registered client matched the requested identifier.
    Unknown,
    /// The client exists but is not configured for public-key assertion
    /// authentication, so nothing changed.
    NotPrivateKeyJwt,
}

/// The result of updating one client's operational lifecycle status.
///
/// # Security invariant
///
/// Closed enum distinguishing updated clients from absent identifiers without
/// disclosing stored client credentials or policies.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum StatusUpdateOutcome {
    /// The client existed and now holds the requested lifecycle status.
    Updated,
    /// No registered client matched the requested identifier.
    Unknown,
}

/// The read-only capability to resolve a registered principal by login name or
/// subject identifier without loading credentials or authentication factors.
///
/// # Security invariant
///
/// Keyed strictly to one name or identifier. Never returns password verifiers,
/// TOTP shared secrets, or passkey material, and never mutates lockout state.
pub trait PrincipalLookup: Send + Sync {
    /// Finds the principal that `name` identifies.
    ///
    /// # Security invariant
    ///
    /// The lookup is keyed by the name and is bounded to one entry. The name is
    /// matched byte for byte and is never folded, so a case variant identifies
    /// nothing. A missing principal reports `None`.
    fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>>;

    /// Finds the principal that `id` identifies.
    ///
    /// # Security invariant
    ///
    /// The lookup is keyed by [`PrincipalId`] and bounded to one entry,
    /// returning no credential verifier. A missing identifier reports `None`,
    /// so claim release cannot invent a principal.
    fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>>;
}

/// The read-only capability to fetch a principal password credential verifier.
///
/// # Security invariant
///
/// Isolated from [`PrincipalLookup`] so only password sign-in can read stored
/// password verifiers. The returned [`CredentialVerifier`] renders redacted in
/// debug output and zeroizes on drop.
pub trait CredentialStore: Send + Sync {
    /// Returns the active password credential verifier for `principal`.
    ///
    /// # Security invariant
    ///
    /// Keyed to one principal identifier and returns at most one verifier. A
    /// missing verifier reports `None`, and the caller refuses the sign-in
    /// after running dummy verification for timing parity.
    fn verifier(&self, principal: PrincipalId) -> PortFuture<'_, Option<CredentialVerifier>>;
}

/// The capability to manage and verify RFC 6238 TOTP factors and single-use
/// recovery code digests for principals.
///
/// # Security invariant
///
/// Administrative inspection uses [`TotpStore::totp_summary`] so plaintext
/// [`TotpFactor`] secrets are loaded only during authentication. Monotonic step
/// advancement and recovery-code consumption execute atomically under
/// concurrency.
pub trait TotpStore: Send + Sync {
    /// Atomically stores or replaces the enrolled TOTP factor and its set of
    /// hashed single-use recovery codes for `principal`.
    ///
    /// # Security invariant
    ///
    /// Factor storage and recovery-code replacement commit together or not at
    /// all. Returns [`TotpStoreOutcome::PrincipalUnknown`] when `principal`
    /// does not exist.
    fn set_totp(
        &self,
        principal: PrincipalId,
        factor: TotpFactor,
        recovery_codes: Vec<RecoveryCodeHash>,
    ) -> PortFuture<'_, TotpStoreOutcome>;

    /// Returns the enrolled TOTP factor (including shared secret) for
    /// `principal`, when present.
    ///
    /// # Security invariant
    ///
    /// Keyed to one principal identifier. Returns `None` when no TOTP factor is
    /// enrolled or when the principal does not exist.
    fn totp_factor(&self, principal: PrincipalId) -> PortFuture<'_, Option<TotpFactor>>;

    /// Returns non-secret metadata and remaining recovery-code count for the
    /// TOTP factor enrolled by `principal`, when present.
    ///
    /// # Security invariant
    ///
    /// Keyed to one principal identifier and never loads or returns plaintext
    /// [`crate::TotpSecret`] material or recovery-code digests.
    fn totp_summary(&self, principal: PrincipalId) -> PortFuture<'_, Option<TotpFactorSummary>>;

    /// Atomically advances the highest consumed TOTP time step for `principal`
    /// when `step` strictly exceeds the stored step.
    ///
    /// # Security invariant
    ///
    /// Under concurrent invocation with the same or older step, at most one
    /// caller receives [`TotpStepOutcome::Accepted`] and every other caller
    /// receives [`TotpStepOutcome::Replayed`].
    fn consume_totp_step(
        &self,
        principal: PrincipalId,
        step: i64,
    ) -> PortFuture<'_, TotpStepOutcome>;

    /// Reports whether `hash` matches an unused recovery code for `principal`
    /// without consuming it.
    ///
    /// # Security invariant
    ///
    /// Read-only check keyed to one principal and one digest so a wrong
    /// password never consumes a valid single-use recovery code.
    fn has_recovery_code(
        &self,
        principal: PrincipalId,
        hash: RecoveryCodeHash,
    ) -> PortFuture<'_, bool>;

    /// Atomically removes one matching recovery code digest for `principal`.
    ///
    /// # Security invariant
    ///
    /// Under concurrent invocation with the same recovery code digest, at most
    /// one caller receives [`RecoveryCodeOutcome::Consumed`] and every other
    /// caller receives [`RecoveryCodeOutcome::Unknown`].
    fn consume_recovery_code(
        &self,
        principal: PrincipalId,
        hash: RecoveryCodeHash,
    ) -> PortFuture<'_, RecoveryCodeOutcome>;

    /// Returns the number of unused recovery codes remaining for `principal`.
    ///
    /// # Security invariant
    ///
    /// Bounded count keyed to one principal; exposes no recovery code digests.
    fn recovery_code_count(&self, principal: PrincipalId) -> PortFuture<'_, u32>;

    /// Atomically deletes the TOTP factor and all remaining recovery codes for
    /// `principal`.
    ///
    /// # Security invariant
    ///
    /// Factor and recovery code removal commit together and return
    /// [`Deletion::Unknown`] when no TOTP factor exists for `principal`.
    fn delete_totp(&self, principal: PrincipalId) -> PortFuture<'_, Deletion>;
}

/// The capability to store, look up, advance signature counters for, and remove
/// enrolled WebAuthn passkey credentials.
///
/// # Security invariant
///
/// Duplicate credential identifiers fail closed, non-zero signature counters
/// advance strictly monotonically under concurrency, and deletion scopes
/// strictly to both `principal` and `credential_id`.
pub trait PasskeyStore: Send + Sync {
    /// Atomically registers a new passkey credential if its identifier is not
    /// already stored.
    ///
    /// # Security invariant
    ///
    /// Duplicate credential identifiers return [`Creation::Duplicate`] without
    /// replacing an existing public key or resetting a signature counter.
    fn register_passkey(&self, credential: PasskeyCredential) -> PortFuture<'_, Creation>;

    /// Looks up one enrolled passkey credential by its exact identifier.
    ///
    /// # Security invariant
    ///
    /// Keyed to one credential identifier and returns at most one record.
    /// Absent identifiers report `None` rather than a default.
    fn find_passkey(
        &self,
        credential_id: PasskeyCredentialId,
    ) -> PortFuture<'_, Option<PasskeyCredential>>;

    /// Lists all passkey credentials enrolled for `principal`.
    ///
    /// # Security invariant
    ///
    /// Scoped strictly to one principal identifier and never returns another
    /// principal's credentials.
    fn list_passkeys(&self, principal: PrincipalId) -> PortFuture<'_, Vec<PasskeyCredential>>;

    /// Atomically verifies monotonic progression and updates a passkey
    /// signature counter and last-used timestamp.
    ///
    /// When both the stored counter and `new_sign_count` equal zero, the
    /// authenticator does not implement counters and the transition updates
    /// `last_used_at` and returns [`SignCountOutcome::Updated`]. Otherwise,
    /// `new_sign_count` must strictly exceed the stored counter or the store
    /// leaves the record unchanged and returns [`SignCountOutcome::Cloned`].
    ///
    /// # Security invariant
    ///
    /// Under concurrent assertions for the same credential, at most one caller
    /// advances to a given counter value and any equal or regressed non-zero
    /// counter reports [`SignCountOutcome::Cloned`].
    fn update_passkey_sign_count(
        &self,
        credential_id: PasskeyCredentialId,
        new_sign_count: u32,
        used_at: Timestamp,
    ) -> PortFuture<'_, SignCountOutcome>;

    /// Atomically deletes one passkey credential belonging to `principal`.
    ///
    /// # Security invariant
    ///
    /// Deletion matches both `principal` and `credential_id` so one principal
    /// cannot remove another principal's credential, and returns
    /// [`Deletion::Unknown`] when no matching credential exists.
    fn delete_passkey(
        &self,
        principal: PrincipalId,
        credential_id: PasskeyCredentialId,
    ) -> PortFuture<'_, Deletion>;
}

/// The administrative capability to register, delete, and list principals in
/// bounded pages.
///
/// # Security invariant
///
/// Isolated from [`PrincipalLookup`], [`CredentialStore`], [`TotpStore`], and
/// [`PasskeyStore`] so protocol sign-in and UserInfo flows never hold
/// principal-lifecycle mutation or enumeration authority.
pub trait PrincipalAdmin: Send + Sync {
    /// Atomically registers a new principal together with its credential
    /// verifier at `now`.
    ///
    /// # Security invariant
    ///
    /// Principal and credential creation commit together or not at all. Returns
    /// [`Creation::Duplicate`] when either `principal.id()` or
    /// `principal.name()` is already registered, leaving existing records
    /// untouched. Explicit `now` avoids ambient host clock reads.
    fn register(
        &self,
        principal: Principal,
        verifier: CredentialVerifier,
        now: Timestamp,
    ) -> PortFuture<'_, Creation>;

    /// Atomically creates a new principal at `now` or updates an existing
    /// principal carrying the same identifier.
    ///
    /// When no principal matches `principal.id()`, `verifier` must be `Some`;
    /// otherwise the store leaves state unchanged and returns
    /// [`PrincipalPutOutcome::VerifierRequired`]. When creating a new
    /// principal, the store commits the principal and its initial credential
    /// verifier together and returns [`PrincipalPutOutcome::Created`].
    ///
    /// When a principal matching `principal.id()` already exists, the store
    /// atomically updates its sign-in name and profile and replaces its
    /// credential verifier only when `verifier` is `Some`, preserving the
    /// existing verifier when `verifier` is `None`, and returns
    /// [`PrincipalPutOutcome::Updated`].
    ///
    /// # Security invariant
    ///
    /// Enforces unique sign-in names across principals: when another principal
    /// with a different identifier already owns `principal.name()`, the store
    /// leaves all state unchanged and returns
    /// [`PrincipalPutOutcome::NameConflict`]. Updating an existing principal
    /// never deletes, clears, or modifies enrolled TOTP factors, recovery
    /// codes, or passkey credentials, and succeeds even when a bounded store
    /// is at capacity. Explicit `now` avoids ambient host clock reads.
    fn put(
        &self,
        principal: Principal,
        verifier: Option<CredentialVerifier>,
        now: Timestamp,
    ) -> PortFuture<'_, PrincipalPutOutcome>;

    /// Atomically deletes the principal named by `id` along with its
    /// credentials and enrolled factors.
    ///
    /// # Security invariant
    ///
    /// Deletion commits atomically across identity, credential, and factor
    /// records and returns [`Deletion::Unknown`] when no principal matches
    /// `id`.
    fn delete(&self, id: PrincipalId) -> PortFuture<'_, Deletion>;

    /// Returns a bounded, keyset-paginated slice of registered principals
    /// ordered ascending by [`PrincipalId`].
    ///
    /// # Security invariant
    ///
    /// Every read is strictly bounded by `limit.clamp(1, MAX_LIST_LIMIT)` and
    /// never returns credential verifiers.
    fn list(&self, after: Option<PrincipalId>, limit: u16) -> PortFuture<'_, Vec<Principal>>;
}

/// The result of atomically creating or updating a principal registration.
///
/// # Security invariant
///
/// Closed enum separating creation, replacement, sign-in name conflicts, and
/// missing initial credentials without disclosing existing principal records
/// or credential verifiers.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum PrincipalPutOutcome {
    /// No principal carried the identifier, so the principal and its initial
    /// credential verifier were created atomically.
    Created,
    /// An existing principal carried the identifier, its name and profile were
    /// updated atomically, and its credential verifier was replaced only when
    /// a new verifier was supplied.
    Updated,
    /// Another principal already owns the requested sign-in name, so no record
    /// changed.
    NameConflict,
    /// No principal carried the identifier and no initial credential verifier
    /// was supplied, so no record was created.
    VerifierRequired,
}

/// The capability to persist and query immutable security audit records.
///
/// # Security invariant
///
/// Append-only contract: recorded events receive strictly increasing sequence
/// numbers and cannot be updated or deleted through this port. Every query is
/// strictly bounded by [`AuditQuery`], preventing unbounded scans.
pub trait AuditSink: Send + Sync {
    /// Atomically appends every event in `trail` in order at `recorded_at`.
    ///
    /// An empty trail succeeds without writing records.
    ///
    /// # Security invariant
    ///
    /// Events preserve trail order under monotonic sequence numbers and carry
    /// only typed domain fields from [`AuditTrail`].
    fn record(&self, recorded_at: Timestamp, trail: AuditTrail) -> PortFuture<'_, ()>;

    /// Returns one bounded page of persisted audit records matching `query`.
    ///
    /// # Security invariant
    ///
    /// Results are ordered by ascending sequence number and strictly bounded by
    /// `query.limit()`.
    fn query(&self, query: AuditQuery) -> PortFuture<'_, AuditPage>;
}

/// The capability to check a password against a stored verifier.
///
/// Password verification is memory-hard and CPU-intensive, so this check is a
/// port capability rather than an inline call inside a use case. The adapter
/// that implements this trait owns concurrency bounds and worker isolation so
/// verification work cannot starve unrelated requests.
///
/// # Security invariant
///
/// The method receives a verifier and a password, and it returns one closed
/// verdict. It never returns free text, so a caller cannot separate a wrong
/// password from an unusable verifier without reading the verdict that this
/// crate defines. The password arrives in a [`Secret`], so an implementation
/// cannot format it into a record, and the verdict carries no part of it.
pub trait CredentialCheck: Send + Sync {
    /// Checks one password against one stored verifier.
    ///
    /// # Security invariant
    ///
    /// The comparison runs over the whole verifier and the whole password, and
    /// the verdict states whether they match and nothing about why they do not.
    /// An implementation that cannot start the check within its concurrency
    /// bound reports [`Verdict::Busy`] rather than [`Unavailable`], so a
    /// saturated service answers with backpressure instead of an outage.
    fn check(
        &self,
        verifier: CredentialVerifier,
        password: Secret<String>,
    ) -> PortFuture<'_, Verdict>;
}

/// The result of one credential check.
///
/// The enum is closed, so a caller must handle a saturated capability and
/// cannot unwrap the verdict into the wrong branch. The matching variant
/// carries no value, so a verdict discloses nothing that the check read.
///
/// # Security invariant
///
/// The rejected variant and the unusable variant are separate values that the
/// caller renders as one refusal, so the audit trail can record which check
/// failed while the external response states neither. The busy variant carries
/// the delay after which the capability expects to admit a check again.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The password matches the verifier.
    Matched,
    /// The password does not match the verifier.
    Rejected,
    /// The verifier cannot be used, so no password matches it.
    Unusable,
    /// The capability refused to start the check within its own bound.
    Busy {
        /// The delay after which the capability expects to admit a check.
        retry_after: Lifetime,
    },
}

/// Parameters for one atomic sign-in admission transition in [`Sessions::admit`].
///
/// # Security invariant
///
/// Bundles the sign-in handle, new session digest, authenticated principal,
/// established [`AuthStrength`], rotated consent handle, decision instant, and
/// explicit expiries into one named struct so callers cannot transpose
/// timestamps or handles. Carries only [`SessionHash`] and never plaintext
/// session identifiers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionRequest {
    /// The parked sign-in handle to consume atomically.
    pub handle: ParkedHandle,
    /// The digest of the newly minted session identifier.
    pub session: SessionHash,
    /// The authenticated principal identifier.
    pub principal: PrincipalId,
    /// The authentication assurance established during sign-in.
    pub auth_strength: AuthStrength,
    /// The rotated parked handle issued for the consent step.
    pub next_handle: ParkedHandle,
    /// The instant at which admission runs.
    pub now: Timestamp,
    /// The expiry instant of the newly created session.
    pub session_expires_at: Timestamp,
    /// The expiry instant of the rotated consent-step parked request.
    pub parked_expires_at: Timestamp,
}

/// Closed status returned by [`Sessions::parked_sign_in_requirements`].
///
/// # Security invariant
///
/// Exposes only whether a live parked request awaits sign-in and its optional
/// minimum [`Acr`], never leaking client identifiers, scopes, or redirect URIs
/// before authentication succeeds.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ParkedSignInStatus {
    /// No live parked request at [`crate::ParkedStep::AwaitingSignIn`] exists
    /// for the handle at `now`.
    Absent,
    /// A live parked request awaits sign-in at `now` with an optional minimum
    /// [`Acr`].
    Awaiting {
        /// Optional minimum [`Acr`] required to admit sign-in.
        required_acr: Option<Acr>,
    },
}

/// The capability to hold parked authorization requests and authenticated
/// sessions.
///
/// One capability owns both aggregates because the sign-in transition
/// atomically consumes the sign-in handle, creates the authenticated session,
/// and parks the consent-step request under a fresh handle.
///
/// # Security invariant
///
/// The capability accepts a digest of a session identifier and never the
/// plaintext session secret, so a party that reads stored state cannot present
/// a stored digest as a session identifier. A parked handle names one request,
/// and every mutation is one atomic transition.
pub trait Sessions: Send + Sync {
    /// Parks an authorization request under a handle at `now` expiring at
    /// `expires_at`.
    ///
    /// # Security invariant
    ///
    /// The insert is atomic, so a handle names one request or it names none. A
    /// handle that already exists reports [`Creation::Duplicate`] without
    /// replacing the existing entry. Passing `now` explicitly enables bounded
    /// adapters to evict expired entries without reading an ambient host clock.
    fn park(
        &self,
        handle: ParkedHandle,
        request: ParkedRequest,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation>;

    /// Reports whether `handle` names a live parked authorization request
    /// awaiting sign-in at `now` and returns its optional minimum [`Acr`]
    /// requirement without mutating stored state.
    ///
    /// # Security invariant
    ///
    /// Performs a keyed read-only lookup verifying that `handle` exists, is
    /// live at `now`, and is at [`crate::ParkedStep::AwaitingSignIn`]. The
    /// lookup consumes no parked request and mutates no state, enabling
    /// pre-authentication ceremony challenge creation (such as dynamic
    /// user-verification requirements) without disclosing parked request
    /// details.
    fn parked_sign_in_requirements(
        &self,
        handle: ParkedHandle,
        now: Timestamp,
    ) -> PortFuture<'_, ParkedSignInStatus>;

    /// Looks up a live parked authorization request at
    /// [`crate::ParkedStep::AwaitingConsent`] without consuming or mutating it.
    ///
    /// # Security invariant
    ///
    /// Performs a read-only keyed lookup returning `Some(request)` only when
    /// `handle` exists, is strictly live at `now`, and is at
    /// [`crate::ParkedStep::AwaitingConsent`]. Never consumes the handle or
    /// modifies session state, enabling canonical server-rendered consent
    /// pages after interactive authentication.
    fn parked_consent(
        &self,
        handle: ParkedHandle,
        now: Timestamp,
    ) -> PortFuture<'_, Option<ParkedRequest>>;

    /// Resolves a live session at `now` without mutating stored state or
    /// extending its expiry.
    ///
    /// # Security invariant
    ///
    /// Keyed read-only lookup by [`SessionHash`]. Returns [`Recognized::Live`]
    /// only when the session exists and is strictly before its expiry at
    /// `now`, and [`Recognized::Unknown`] otherwise, so safe read-only paths
    /// such as logout initiation perform zero writes.
    fn lookup(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized>;

    /// Atomically completes the sign-in transition for a parked request.
    ///
    /// The store verifies that `request.handle` exists, is live at
    /// `request.now`, and is at [`crate::ParkedStep::AwaitingSignIn`]. If any
    /// check fails, the store returns [`Retrieved::Unknown`] without mutating
    /// any parked request or session. If the parked request requires a minimum
    /// [`Acr`] strictly greater than `request.auth_strength.acr()`, the store
    /// atomically consumes `request.handle` without creating or overwriting a
    /// session and returns [`Retrieved::InsufficientAcr`] carrying the
    /// consumed request. When all checks pass, the store atomically consumes
    /// `request.handle`, stores the new [`Session`] expiring at
    /// `request.session_expires_at`, parks the request advanced to
    /// [`crate::ParkedStep::AwaitingConsent`] with `request.principal` under
    /// `request.next_handle` expiring at `request.parked_expires_at`, and
    /// returns [`Retrieved::Found`] carrying the advanced request.
    ///
    /// If `request.session` or `request.next_handle` collides with an already
    /// stored entry, the store leaves all state unchanged and reports
    /// [`Unavailable`].
    ///
    /// # Security invariant
    ///
    /// Enforcing `required_acr` inside the atomic admission transaction
    /// eliminates race conditions between sign-in and consent. Consuming the
    /// sign-in handle, creating the session, and parking the consent handle
    /// commit together or not at all, so a crash or concurrent submission
    /// cannot leave an orphaned session or a reused handle. The method
    /// receives the session digest and never the plaintext session identifier.
    fn admit(&self, request: AdmissionRequest) -> PortFuture<'_, Retrieved>;

    /// Consumes a parked request at the consent step without changing any
    /// session.
    ///
    /// # Security invariant
    ///
    /// Consumption is atomic, so one parked request produces at most one grant
    /// and a second submit of the same handle reports [`Retrieved::Unknown`].
    /// The method reads no session state, so a caller cannot use it to extend
    /// a session. The `now` parameter is the instant against which the store
    /// evaluates the deadline, so an expired request is unreachable.
    fn consume(&self, handle: ParkedHandle, now: Timestamp) -> PortFuture<'_, Retrieved>;

    /// Extends the expiry of a live session monotonically forward.
    ///
    /// When `session` exists and is live at `now`, the store updates its expiry
    /// to `max(stored_expires_at, expires_at)` so a touch never shortens an
    /// existing deadline, and returns [`Recognized::Live`] with the updated
    /// session.
    ///
    /// # Security invariant
    ///
    /// The update is atomic and keyed by the digest, so concurrent touches
    /// cannot create duplicate sessions or shorten a live session expiry. A
    /// digest that names no live session at `now` reports
    /// [`Recognized::Unknown`], requiring full authentication.
    fn touch(
        &self,
        session: SessionHash,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Recognized>;

    /// Atomically removes a session and reports whether a live session existed
    /// at `now`.
    ///
    /// # Security invariant
    ///
    /// Removal is atomic and keyed by [`SessionHash`]. Returns
    /// [`Recognized::Live`] with the removed session when it existed and was
    /// live at `now`, and [`Recognized::Unknown`] when absent or already
    /// expired. Calling destroy a second time is idempotent and returns
    /// [`Recognized::Unknown`] without affecting another session.
    fn destroy(&self, session: SessionHash, now: Timestamp) -> PortFuture<'_, Recognized>;

    /// Atomically destroys every session belonging to `principal` and returns
    /// the count of destroyed sessions.
    ///
    /// # Security invariant
    ///
    /// Destruction scopes strictly to `principal` and commits atomically so no
    /// session belonging to `principal` remains live or touchable afterwards.
    /// Calling this method repeatedly is idempotent and returns `0` once no
    /// sessions remain for `principal`.
    fn destroy_by_principal(&self, principal: PrincipalId) -> PortFuture<'_, u64>;
}

/// The capability to store and atomically consume short-lived, single-use
/// interactive MFA and passkey ceremony challenges.
///
/// # Security invariant
///
/// Separated from [`Sessions`] so authorization and logout use cases cannot
/// access ceremony challenges. Every challenge consumes at most once before
/// expiry under concurrent invocation.
pub trait ChallengeStore: Send + Sync {
    /// Stores a short-lived, single-use interactive ceremony challenge under
    /// `id` at `now` expiring at `expires_at`.
    ///
    /// # Security invariant
    ///
    /// Insertion is atomic and returns [`Creation::Duplicate`] without
    /// replacing an existing challenge if `id` already exists. Passing `now`
    /// explicitly enables bounded eviction of expired challenges without
    /// ambient clock access.
    fn store_challenge(
        &self,
        id: ChallengeId,
        challenge: PendingChallenge,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation>;

    /// Atomically consumes a live ceremony challenge keyed by `id` at `now`.
    ///
    /// # Security invariant
    ///
    /// Under concurrent invocation with the same `id`, at most one caller
    /// receives `Some(PendingChallenge)` while every other caller receives
    /// `None`. Expired challenges (`now >= expires_at`) are never returned.
    fn consume_challenge(
        &self,
        id: ChallengeId,
        now: Timestamp,
    ) -> PortFuture<'_, Option<PendingChallenge>>;
}

/// The capability to store and atomically consume single-use hashed pushed
/// authorization requests (RFC 9126).
///
/// # Security invariant
///
/// Separated from [`Sessions`] so sign-in, consent, logout, and ceremony flows
/// cannot read or mutate pushed authorization requests. Plaintext handles
/// never cross this boundary.
pub trait ParStore: Send + Sync {
    /// Atomically stores a validated pushed authorization request under its
    /// one-way digest `handle` at `now` expiring at `expires_at`.
    ///
    /// # Security invariant
    ///
    /// The store receives only [`ParHandleHash`] and never the plaintext
    /// handle presented by clients. Insertion is atomic and returns
    /// [`Creation::Duplicate`] without replacing an existing entry when
    /// `handle` collides. Explicit `now` enables expired-entry reclamation
    /// without ambient clock access.
    fn store_par(
        &self,
        handle: ParHandleHash,
        request: PushedAuthorization,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, Creation>;

    /// Atomically consumes a live pushed authorization request keyed by
    /// `handle` and bound to `client` at `now`.
    ///
    /// # Security invariant
    ///
    /// Under concurrent invocation with the same `handle`, at most one caller
    /// receives [`ParLookup::Found`] while every other caller receives
    /// [`ParLookup::Unknown`]. Expired entries (`now >= expires_at`) and calls
    /// naming a different `client` return [`ParLookup::Unknown`], and a
    /// wrong-client call never consumes another client's live entry.
    fn consume_par(
        &self,
        handle: ParHandleHash,
        client: ClientIdentifier,
        now: Timestamp,
    ) -> PortFuture<'_, ParLookup>;
}

/// The result of admitting or consuming a parked request.
///
/// # Security invariant
///
/// The enum is closed, so a caller must handle the missing handle and
/// insufficient assurance branches and cannot unwrap an `Option` into the wrong
/// branch. The found and insufficient-assurance variants carry only the parked
/// request that the caller stored, so responses cannot disclose another
/// request.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Retrieved {
    /// The handle named a live request, which is returned for the next step.
    Found(ParkedRequest),
    /// The handle named a live sign-in request whose `required_acr` exceeded
    /// the authentication strength achieved. The handle was consumed atomically
    /// without creating or overwriting a session.
    InsufficientAcr {
        /// The consumed parked authorization request.
        request: Box<ParkedRequest>,
        /// The minimum [`Acr`] required by the consumed request.
        required_acr: Acr,
    },
    /// The handle named no eligible live request, so no transition took place.
    Unknown,
}

/// The result of resolving, touching, or destroying a session.
///
/// # Security invariant
///
/// The enum is closed, so a caller must handle an expired or unknown session
/// before acting for a principal. The live variant carries the stored session,
/// which holds a digest and never the plaintext session identifier.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Recognized {
    /// The session existed and was live at `now`.
    Live(Session),
    /// The digest named no live session at `now`.
    Unknown,
}

/// The capability to count sign-in attempts and apply the lockout policy.
///
/// # Security invariant
///
/// An attempt is counted before the credential is checked, so a concurrent
/// burst cannot observe a count below the limit and a refusal reports the same
/// answer whether or not the name is registered. The counter is keyed by the
/// submitted name and never by a resolved identifier, so the answer cannot
/// confirm that a principal exists.
pub trait AttemptLimiter: Send + Sync {
    /// Counts one attempt and reports whether the window still permits it.
    ///
    /// # Security invariant
    ///
    /// The count and the limit evaluation are one atomic operation, so two
    /// concurrent guesses cannot both observe a count below the limit. The
    /// method takes the instant from the caller, so the window is measured
    /// against the time that the core supplies and never against a clock that
    /// the adapter reads. An exhausted window reports the instant at which the
    /// next attempt becomes admissible, so the caller can answer with a delay
    /// and the answer carries no count.
    fn attempt(&self, name: PrincipalName, now: Timestamp) -> PortFuture<'_, Attempts>;

    /// Clears the count for a name after a successful sign-in.
    ///
    /// # Security invariant
    ///
    /// The reset is atomic and keyed by the name, so a success clears the
    /// failures of that principal alone and cannot clear the failures of
    /// another. The call is idempotent, so a repeated success leaves the same
    /// state.
    fn clear(&self, name: PrincipalName) -> PortFuture<'_, ()>;
}

/// The result of counting an attempt.
///
/// # Security invariant
///
/// The enum is closed and carries no count, so a response that it produces
/// cannot tell an attacker how many guesses remain. The exhausted variant
/// carries the instant of admission, which is the only value that the answer
/// needs.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Attempts {
    /// The window still permits the attempt.
    Permitted,
    /// The window is exhausted until the named instant.
    Exhausted {
        /// The instant at which the window admits an attempt again.
        until: Timestamp,
    },
}

/// The capability to hold the grant aggregate and its token family.
///
/// Each method is one atomic state transition of the grant aggregate: consent
/// creates a grant with its authorization code digest, redemption consumes the
/// code once, issuance records the initial token digests after proof-key
/// verification, rotation compare-and-swaps an active refresh token digest
/// while revoking the grant on replay, resolution looks up a stored token by
/// digest, and revocation invalidates the grant and every token descended from
/// it.
///
/// # Security invariant
///
/// A code redeems at most once, and a rotated refresh token succeeds at most
/// once, because both transitions execute atomically inside the store. Any
/// refresh replay revokes the entire owning grant inside the same transition so
/// no concurrent holder of a successor token can continue. Every code and token
/// crosses this boundary as a one-way digest, never in plaintext.
pub trait Grants: Send + Sync {
    /// Creates the grant that a consent decision produced.
    ///
    /// The method is the whole transition, so the grant and the index from its
    /// code digest commit together or neither does.
    ///
    /// # Security invariant
    ///
    /// The insert is atomic and refuses a grant whose code digest or whose
    /// identifier the store already holds, so a code cannot name two grants and
    /// a second creation cannot overwrite the record that a replay revokes. A
    /// refusal reports [`Creation::Duplicate`] and leaves the stored grant
    /// unchanged, so a collision is a value that the caller handles and never a
    /// capability outage. The grant arrives with the digest of its code, so the
    /// store never receives the code.
    fn create(&self, grant: Grant) -> PortFuture<'_, Creation>;

    /// Redeems the code that the digest names.
    ///
    /// The store compares no expiry, because the method carries no instant and
    /// the store reads no clock. The returned grant carries the instant at which
    /// its code stops redeeming, so the caller compares that value against the
    /// instant it holds.
    ///
    /// # Security invariant
    ///
    /// Consumption is atomic under concurrent invocation, so exactly one caller
    /// receives [`Redemption::Open`] and every other caller receives
    /// [`Redemption::Consumed`] with the compromised grant. An unknown digest
    /// reports [`Redemption::Unknown`], which the caller answers with the same
    /// denial as an expired code, so the outcome does not disclose whether a
    /// code ever existed.
    fn redeem(&self, code: CodeHash) -> PortFuture<'_, Redemption>;

    /// Atomically records the initial access token and optional refresh token
    /// digests for a redeemed, non-revoked grant.
    ///
    /// # Security invariant
    ///
    /// Succeeds at most once per grant and only after its authorization code
    /// has been consumed and while the grant is not revoked. Colliding digests
    /// or repeated issuance return [`Issuance::Duplicate`] without mutating
    /// stored state; absent, open, or revoked grants return
    /// [`Issuance::NotEligible`].
    fn issue(&self, grant: GrantId, tokens: IssuedTokens) -> PortFuture<'_, Issuance>;

    /// Atomically compare-and-swaps an active refresh token digest for a fresh
    /// replacement refresh token digest and access token identifier digest.
    ///
    /// # Security invariant
    ///
    /// Under concurrent invocation on the same refresh token digest, at most
    /// one caller receives [`Rotation::Rotated`]. Presenting any already
    /// rotated refresh token digest atomically revokes the entire owning grant
    /// inside the same transition and returns [`Rotation::Replayed`]. Client
    /// mismatch, expiry, scope widening, and digest collisions return closed
    /// outcomes without consuming an active refresh token.
    fn rotate(&self, request: RotationRequest) -> PortFuture<'_, Rotation>;

    /// Resolves a stored access or refresh token record by its digest.
    ///
    /// # Security invariant
    ///
    /// Keyed to one digest with zero unbounded scans. Returns
    /// [`TokenLookup::Unknown`] for unknown digests, [`TokenLookup::Inactive`]
    /// for revoked grants or rotated refresh tokens, and
    /// [`TokenLookup::Active`] for live unrotated records.
    fn resolve(&self, token: TokenHash) -> PortFuture<'_, TokenLookup>;

    /// Revokes a grant and every token that descends from it.
    ///
    /// # Security invariant
    ///
    /// The revocation is atomic, so no code redemption or refresh rotation
    /// commits after it, every later redemption reports
    /// [`Redemption::Unknown`], every later rotation reports
    /// [`Rotation::Unknown`], and every later resolution reports
    /// [`TokenLookup::Inactive`]. The method is idempotent and never affects
    /// another grant.
    fn revoke(&self, grant: GrantId) -> PortFuture<'_, ()>;

    /// Atomically revokes every active grant belonging to `client` and returns
    /// the count of grants transitioned from active to revoked.
    ///
    /// # Security invariant
    ///
    /// Revocation scopes strictly to `client` and commits atomically so no
    /// active grant belonging to `client` remains redeemable, rotatable, or
    /// resolvable as active afterwards. Calling this method repeatedly is
    /// idempotent and returns `0` once no active grants remain.
    fn revoke_by_client(&self, client: ClientIdentifier) -> PortFuture<'_, u64>;

    /// Atomically revokes every active grant belonging to `principal` and
    /// returns the count of grants transitioned from active to revoked.
    ///
    /// # Security invariant
    ///
    /// Revocation scopes strictly to grants whose subject is `principal` and
    /// commits atomically so no active grant belonging to `principal` remains
    /// redeemable, rotatable, or resolvable as active afterwards. Calling this
    /// method repeatedly is idempotent and returns `0` once no active grants
    /// remain.
    fn revoke_by_principal(&self, principal: PrincipalId) -> PortFuture<'_, u64>;

    /// Atomically persists a non-interactive grant and its single access token
    /// digest without an authorization code or refresh token.
    ///
    /// # Security invariant
    ///
    /// Both the grant record and its access token digest commit together or
    /// neither commits. Duplicate grant identifiers or token digests return
    /// [`Creation::Duplicate`] without mutating stored state.
    fn issue_client_token(&self, grant: ClientTokenGrant) -> PortFuture<'_, Creation>;
}

/// Read-only capability to resolve registered external federated issuer
/// policies by exact issuer identifier or exact issuer URL.
///
/// # Security invariant
///
/// Separated from [`TrustedIssuerAdmin`] so protocol token issuance use cases
/// never hold mutation or enumeration authority over federation policies.
/// Lookups match byte for byte and report `None` rather than a default.
pub trait TrustedIssuers: Send + Sync {
    /// Finds the trusted issuer policy matching exact `issuer` URL.
    ///
    /// # Security invariant
    ///
    /// Keyed strictly to one exact issuer URL and bounded to one entry.
    fn find_by_issuer(&self, issuer: ExternalIssuerUrl) -> PortFuture<'_, Option<TrustedIssuer>>;

    /// Finds the trusted issuer policy matching exact `id`.
    ///
    /// # Security invariant
    ///
    /// Keyed strictly to one exact identifier and bounded to one entry.
    fn find_by_id(&self, id: TrustedIssuerId) -> PortFuture<'_, Option<TrustedIssuer>>;
}

/// Administrative capability to register, idempotently replace, delete, and
/// list external federated issuer policies in bounded keyset pages.
///
/// # Security invariant
///
/// Enforces uniqueness of both [`TrustedIssuerId`] and [`ExternalIssuerUrl`]
/// atomically on every mutation and strictly bounds every listing read.
pub trait TrustedIssuerAdmin: Send + Sync {
    /// Atomically registers a new trusted issuer policy at `now` when neither
    /// its identifier nor its issuer URL is already registered.
    ///
    /// # Security invariant
    ///
    /// Returns [`Creation::Duplicate`] without modifying stored records when
    /// either `issuer.id()` or `issuer.issuer_url()` collides with an existing
    /// registration.
    fn register(&self, issuer: TrustedIssuer, now: Timestamp) -> PortFuture<'_, Creation>;

    /// Atomically creates a new trusted issuer policy at `now` or replaces an
    /// existing policy carrying the same identifier.
    ///
    /// # Security invariant
    ///
    /// Enforces unique issuer URLs across all registrations: when another
    /// policy with a different identifier owns `issuer.issuer_url()`, leaves
    /// all stored state unchanged and returns
    /// [`TrustedIssuerPutOutcome::IssuerUrlConflict`].
    fn put(&self, issuer: TrustedIssuer, now: Timestamp)
    -> PortFuture<'_, TrustedIssuerPutOutcome>;

    /// Atomically deletes the trusted issuer policy named by `id`.
    ///
    /// # Security invariant
    ///
    /// Keyed strictly to one identifier and reports [`Deletion::Unknown`] when
    /// absent without altering another policy.
    fn delete(&self, id: TrustedIssuerId) -> PortFuture<'_, Deletion>;

    /// Returns a bounded, keyset-paginated slice of registered trusted issuer
    /// policies ordered ascending by [`TrustedIssuerId`].
    ///
    /// # Security invariant
    ///
    /// Every read is strictly bounded by `limit.clamp(1, MAX_LIST_LIMIT)`.
    fn list(
        &self,
        after: Option<TrustedIssuerId>,
        limit: u16,
    ) -> PortFuture<'_, Vec<TrustedIssuer>>;
}

/// Closed outcome of atomically creating or replacing a trusted issuer policy.
///
/// # Security invariant
///
/// Separates creation, replacement, and issuer URL conflicts without
/// disclosing existing key sets or configuration payloads.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum TrustedIssuerPutOutcome {
    /// No policy carried the identifier, so the policy was created atomically.
    Created,
    /// An existing policy carried the identifier and was replaced atomically.
    Updated,
    /// Another trusted issuer policy already owns the requested issuer URL, so
    /// no record changed.
    IssuerUrlConflict,
}

/// Capability to resolve the validated verify-only public key set for one
/// external [`TrustedIssuer`].
///
/// # Security invariant
///
/// Returns only validated public verification keys inside [`ExternalKeySet`]
/// and isolates outbound network transport, address filtering, caching, and
/// refresh cooldowns strictly outside the core crate.
pub trait ExternalKeyDirectory: Send + Sync {
    /// Resolves the validated public verification key set for `issuer` under
    /// `mode` at explicit instant `now`.
    ///
    /// # Security invariant
    ///
    /// Honors [`KeyFetchMode::Cached`] for normal verification and
    /// [`KeyFetchMode::RefreshOnUnknownKey`] for a single bounded refresh when
    /// an assertion presents an unrecognized key identifier. Cache TTL and
    /// refresh cooldown checks evaluate strictly against caller-supplied `now`
    /// with zero ambient clock access. Reports [`Unavailable`] with capability
    /// name `external_key_directory` when keys cannot be fetched or fail
    /// validation.
    fn keys_for_issuer(
        &self,
        issuer: TrustedIssuer,
        mode: KeyFetchMode,
        now: Timestamp,
    ) -> PortFuture<'_, ExternalKeySet>;
}

/// Post-authentication per-client token issuance rate-limit capability.
///
/// # Security invariant
///
/// Invoked strictly after cryptographic client authentication succeeds so
/// unauthenticated callers presenting spoofed client identifiers cannot
/// exhaust a workload's issuance quota. Window evaluation uses caller-supplied
/// `now` with zero ambient clock access.
pub trait QuotaLimiter: Send + Sync {
    /// Atomically records one token issuance request for `client` against
    /// `limit_per_minute` at `now` and reports whether issuance is permitted.
    ///
    /// # Security invariant
    ///
    /// Under concurrent invocation for the same `client`, at most
    /// `limit_per_minute` requests receive [`QuotaOutcome::Permitted`] in any
    /// 60-second window, and excess requests receive
    /// [`QuotaOutcome::Exceeded`] with a positive retry delay without
    /// disclosing counter values.
    fn check_token_issuance(
        &self,
        client: ClientIdentifier,
        limit_per_minute: u32,
        now: Timestamp,
    ) -> PortFuture<'_, QuotaOutcome>;
}

/// Closed outcome of evaluating a post-authentication client issuance quota.
///
/// # Security invariant
///
/// Carries no remaining counter so responses cannot expose quota internals.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum QuotaOutcome {
    /// The request is within the client's per-minute issuance quota.
    Permitted,
    /// The client exhausted its per-minute issuance quota until `retry_after`
    /// elapses.
    Exceeded {
        /// Positive delay after which issuance can be retried.
        retry_after: Lifetime,
    },
}

/// The capability to record and reject replayed single-use `jti` digests across
/// `private_key_jwt` assertions and DPoP proofs.
///
/// # Security invariant
///
/// Separated from [`Grants`] so client authentication and PAR endpoints never
/// hold authority to create, redeem, rotate, or revoke grants. Every digest is
/// domain-separated and accepted at most once until expiry.
pub trait ReplayStore: Send + Sync {
    /// Atomically records a single-use assertion or proof identifier digest if
    /// no live entry with the same digest exists at `now`.
    ///
    /// # Security invariant
    ///
    /// Under concurrent invocation with the same digest before `expires_at`,
    /// at most one caller receives [`ReplayOutcome::Accepted`] and every other
    /// caller receives [`ReplayOutcome::Replayed`]. Entries whose stored expiry
    /// is at or before `now` are expired and can be replaced atomically.
    fn consume_replay_jti(
        &self,
        kind: ReplayJtiKind,
        digest: ReplayJtiHash,
        now: Timestamp,
        expires_at: Timestamp,
    ) -> PortFuture<'_, ReplayOutcome>;
}

/// The result of inserting a uniquely keyed record into a store.
///
/// The enum is closed, so a caller must handle a duplicate key explicitly
/// rather than treating a collision as a capability outage.
///
/// # Security invariant
///
/// Neither variant carries any stored value, so a caller that handles a
/// duplicate cannot disclose an existing record. The collision travels on the
/// result channel of the port rather than as an infrastructure outage.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Creation {
    /// The store holds the new record because this call created it.
    Created,
    /// The store already holds a record under the same key, and it changed
    /// nothing.
    Duplicate,
}

/// The result of deleting a uniquely keyed record from a store.
///
/// # Security invariant
///
/// Neither variant carries any deleted record payload, and absent keys return
/// [`Deletion::Unknown`] rather than an infrastructure outage.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Deletion {
    /// The named record existed and was removed atomically.
    Deleted,
    /// No record matched the requested key, and nothing changed.
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audience::Audience;
    use crate::client::ClientType;
    use crate::digest::DIGEST_LENGTH;
    use crate::entropy::IDENTIFIER_LENGTH;
    use crate::key::PublicKey;
    use crate::redirect::RegisteredRedirects;
    use crate::scope::Scope;
    use crate::session::Challenge;
    use crate::signature::SIGNATURE_LENGTH;
    use crate::test_support::block_on;

    /// A fixture signer, which returns a fixed signature.
    struct FixedSigner;

    impl Signer for FixedSigner {
        fn sign(&self, _key: KeyId, _input: SigningInput) -> PortFuture<'_, Signature> {
            Box::pin(async { Ok(Signature::from_bytes([0u8; SIGNATURE_LENGTH])) })
        }
    }

    /// A fixture key directory, which returns a fixed key set.
    struct FixedKeys(PublicKeySet);

    impl KeyDirectory for FixedKeys {
        fn keys(&self) -> PortFuture<'_, PublicKeySet> {
            let keys = self.0.clone();
            Box::pin(async move { Ok(keys) })
        }
    }

    fn fixture_key_set() -> PublicKeySet {
        const CURVE_GX: [u8; 32] = [
            0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
            0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45,
            0xd8, 0x98, 0xc2, 0x96,
        ];
        const CURVE_GY: [u8; 32] = [
            0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f,
            0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
            0x37, 0xbf, 0x51, 0xf5,
        ];
        let key_id = KeyId::parse("fixture").expect("a valid identifier");
        let key = PublicKey::es256(key_id, CURVE_GX, CURVE_GY).expect("a valid public key");
        PublicKeySet::single(key)
    }

    /// A fixture random source that fills buffers with a fixed byte.
    struct FixedSource;

    impl RandomSource for FixedSource {
        fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
            dst.fill(1u8);
            Ok(())
        }
    }

    fn fixture_client() -> Client {
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/callback"])
                .expect("a registered redirect");
        Client::new(
            ClientId::parse("sample-app").expect("a valid identifier"),
            redirects,
            Scope::parse("example:read").expect("a valid scope"),
            Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
        )
    }

    fn fixture_principal() -> Principal {
        Principal::new(
            PrincipalId::parse("demo").expect("a valid identifier"),
            PrincipalName::parse("demo").expect("a valid name"),
        )
    }

    fn fixture_parked() -> ParkedRequest {
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/callback"])
                .expect("a registered redirect");
        let redirect = redirects
            .matches("https://client.example/callback")
            .expect("the registered value matches itself");
        ParkedRequest::new(
            ClientIdentifier::from(ClientId::parse("sample-app").expect("a valid identifier")),
            crate::authorization_details::GrantedPermissions::from_scope(
                Scope::parse("example:read").expect("a valid scope"),
            )
            .expect("non-empty scope"),
            Challenge::parse(&"a".repeat(43)).expect("a valid challenge"),
            redirect,
            None,
        )
    }

    fn fixture_session() -> Session {
        Session::new(
            SessionHash::from_bytes([3u8; DIGEST_LENGTH]),
            PrincipalId::parse("demo").expect("a valid identifier"),
            Timestamp::from_millis(0),
            Timestamp::from_millis(1_000),
        )
    }

    fn fixture_grant() -> Grant {
        Grant::new(
            GrantId::new([4u8; IDENTIFIER_LENGTH]),
            crate::grant::Consent::new(
                ClientIdentifier::from(ClientId::parse("sample-app").expect("a valid identifier")),
                PrincipalId::parse("demo").expect("a valid identifier"),
                crate::authorization_details::GrantedPermissions::from_scope(
                    Scope::parse("example:read").expect("a valid scope"),
                )
                .expect("non-empty scope"),
                Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
            ),
            CodeHash::from_bytes([5u8; DIGEST_LENGTH]),
            crate::grant::CodeBinding::new(
                Challenge::parse(&"a".repeat(43)).expect("a valid challenge"),
                fixture_parked().redirect().clone(),
            ),
            Timestamp::from_millis(0),
            Timestamp::from_millis(1_000),
        )
    }

    struct FixedClients(Client);

    impl ClientLookup for FixedClients {
        fn find(&self, _id: ClientId) -> PortFuture<'_, Option<Client>> {
            let client = self.0.clone();
            Box::pin(async move { Ok(Some(client)) })
        }
    }

    impl ClientAdmin for FixedClients {
        fn register(&self, _client: Client, _now: Timestamp) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Duplicate) })
        }

        fn put(&self, _client: Client, _now: Timestamp) -> PortFuture<'_, ClientPutOutcome> {
            Box::pin(async { Ok(ClientPutOutcome::Updated) })
        }

        fn update_client_jwks(
            &self,
            _id: ClientId,
            _jwks: ClientPublicKeySet,
        ) -> PortFuture<'_, JwksUpdateOutcome> {
            Box::pin(async { Ok(JwksUpdateOutcome::Updated) })
        }

        fn set_status(
            &self,
            _id: ClientId,
            _status: ClientStatus,
            _now: Timestamp,
        ) -> PortFuture<'_, StatusUpdateOutcome> {
            Box::pin(async { Ok(StatusUpdateOutcome::Updated) })
        }

        fn delete(&self, _id: ClientId) -> PortFuture<'_, Deletion> {
            Box::pin(async { Ok(Deletion::Unknown) })
        }

        fn list(&self, _after: Option<ClientId>, _limit: u16) -> PortFuture<'_, Vec<Client>> {
            let client = self.0.clone();
            Box::pin(async move { Ok(vec![client]) })
        }
    }

    struct FixedDirectory(Principal);

    impl PrincipalLookup for FixedDirectory {
        fn resolve(&self, _name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
            let principal = self.0.clone();
            Box::pin(async move { Ok(Some(principal)) })
        }

        fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
            let found = (self.0.id() == &id).then(|| self.0.clone());
            Box::pin(async move { Ok(found) })
        }
    }

    impl CredentialStore for FixedDirectory {
        fn verifier(&self, _principal: PrincipalId) -> PortFuture<'_, Option<CredentialVerifier>> {
            Box::pin(async {
                Ok(Some(
                    CredentialVerifier::parse("$argon2id$fixture").expect("a fixture verifier"),
                ))
            })
        }
    }

    impl PrincipalAdmin for FixedDirectory {
        fn register(
            &self,
            _principal: Principal,
            _verifier: CredentialVerifier,
            _now: Timestamp,
        ) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Duplicate) })
        }

        fn put(
            &self,
            _principal: Principal,
            _verifier: Option<CredentialVerifier>,
            _now: Timestamp,
        ) -> PortFuture<'_, PrincipalPutOutcome> {
            Box::pin(async { Ok(PrincipalPutOutcome::Updated) })
        }

        fn delete(&self, _id: PrincipalId) -> PortFuture<'_, Deletion> {
            Box::pin(async { Ok(Deletion::Unknown) })
        }

        fn list(&self, _after: Option<PrincipalId>, _limit: u16) -> PortFuture<'_, Vec<Principal>> {
            let principal = self.0.clone();
            Box::pin(async move { Ok(vec![principal]) })
        }
    }

    impl TotpStore for FixedDirectory {
        fn set_totp(
            &self,
            _principal: PrincipalId,
            _factor: TotpFactor,
            _recovery_codes: Vec<RecoveryCodeHash>,
        ) -> PortFuture<'_, TotpStoreOutcome> {
            Box::pin(async { Ok(TotpStoreOutcome::Stored) })
        }

        fn totp_factor(&self, _principal: PrincipalId) -> PortFuture<'_, Option<TotpFactor>> {
            Box::pin(async { Ok(None) })
        }

        fn totp_summary(
            &self,
            _principal: PrincipalId,
        ) -> PortFuture<'_, Option<TotpFactorSummary>> {
            Box::pin(async { Ok(None) })
        }

        fn consume_totp_step(
            &self,
            _principal: PrincipalId,
            _step: i64,
        ) -> PortFuture<'_, TotpStepOutcome> {
            Box::pin(async { Ok(TotpStepOutcome::Unknown) })
        }

        fn has_recovery_code(
            &self,
            _principal: PrincipalId,
            _hash: RecoveryCodeHash,
        ) -> PortFuture<'_, bool> {
            Box::pin(async { Ok(false) })
        }

        fn consume_recovery_code(
            &self,
            _principal: PrincipalId,
            _hash: RecoveryCodeHash,
        ) -> PortFuture<'_, RecoveryCodeOutcome> {
            Box::pin(async { Ok(RecoveryCodeOutcome::Unknown) })
        }

        fn recovery_code_count(&self, _principal: PrincipalId) -> PortFuture<'_, u32> {
            Box::pin(async { Ok(0) })
        }

        fn delete_totp(&self, _principal: PrincipalId) -> PortFuture<'_, Deletion> {
            Box::pin(async { Ok(Deletion::Unknown) })
        }
    }

    impl PasskeyStore for FixedDirectory {
        fn register_passkey(&self, _credential: PasskeyCredential) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Duplicate) })
        }

        fn find_passkey(
            &self,
            _credential_id: PasskeyCredentialId,
        ) -> PortFuture<'_, Option<PasskeyCredential>> {
            Box::pin(async { Ok(None) })
        }

        fn list_passkeys(&self, _principal: PrincipalId) -> PortFuture<'_, Vec<PasskeyCredential>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn update_passkey_sign_count(
            &self,
            _credential_id: PasskeyCredentialId,
            _new_sign_count: u32,
            _used_at: Timestamp,
        ) -> PortFuture<'_, SignCountOutcome> {
            Box::pin(async { Ok(SignCountOutcome::Unknown) })
        }

        fn delete_passkey(
            &self,
            _principal: PrincipalId,
            _credential_id: PasskeyCredentialId,
        ) -> PortFuture<'_, Deletion> {
            Box::pin(async { Ok(Deletion::Unknown) })
        }
    }

    struct FixedSessions;

    impl Sessions for FixedSessions {
        fn park(
            &self,
            _handle: ParkedHandle,
            _request: ParkedRequest,
            _now: Timestamp,
            _expires_at: Timestamp,
        ) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Created) })
        }

        fn parked_sign_in_requirements(
            &self,
            _handle: ParkedHandle,
            _now: Timestamp,
        ) -> PortFuture<'_, ParkedSignInStatus> {
            Box::pin(async { Ok(ParkedSignInStatus::Awaiting { required_acr: None }) })
        }

        fn parked_consent(
            &self,
            _handle: ParkedHandle,
            _now: Timestamp,
        ) -> PortFuture<'_, Option<ParkedRequest>> {
            Box::pin(async { Ok(None) })
        }

        fn lookup(&self, _session: SessionHash, _now: Timestamp) -> PortFuture<'_, Recognized> {
            Box::pin(async { Ok(Recognized::Live(fixture_session())) })
        }

        fn admit(&self, request: AdmissionRequest) -> PortFuture<'_, Retrieved> {
            let advanced = fixture_parked().awaiting_consent(
                request.principal,
                crate::session::AuthContext::new(request.now, request.auth_strength),
            );
            Box::pin(async move { Ok(Retrieved::Found(advanced)) })
        }

        fn consume(&self, _handle: ParkedHandle, _now: Timestamp) -> PortFuture<'_, Retrieved> {
            Box::pin(async { Ok(Retrieved::Unknown) })
        }

        fn touch(
            &self,
            _session: SessionHash,
            _now: Timestamp,
            _expires_at: Timestamp,
        ) -> PortFuture<'_, Recognized> {
            Box::pin(async { Ok(Recognized::Live(fixture_session())) })
        }

        fn destroy(&self, _session: SessionHash, _now: Timestamp) -> PortFuture<'_, Recognized> {
            Box::pin(async { Ok(Recognized::Live(fixture_session())) })
        }

        fn destroy_by_principal(&self, _principal: PrincipalId) -> PortFuture<'_, u64> {
            Box::pin(async { Ok(0) })
        }
    }

    impl ChallengeStore for FixedSessions {
        fn store_challenge(
            &self,
            _id: ChallengeId,
            _challenge: PendingChallenge,
            _now: Timestamp,
            _expires_at: Timestamp,
        ) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Created) })
        }

        fn consume_challenge(
            &self,
            _id: ChallengeId,
            _now: Timestamp,
        ) -> PortFuture<'_, Option<PendingChallenge>> {
            Box::pin(async { Ok(None) })
        }
    }

    impl ParStore for FixedSessions {
        fn store_par(
            &self,
            _handle: ParHandleHash,
            _request: PushedAuthorization,
            _now: Timestamp,
            _expires_at: Timestamp,
        ) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Created) })
        }

        fn consume_par(
            &self,
            _handle: ParHandleHash,
            _client: ClientIdentifier,
            _now: Timestamp,
        ) -> PortFuture<'_, ParLookup> {
            Box::pin(async { Ok(ParLookup::Unknown) })
        }
    }

    struct FixedLimiter;

    impl AttemptLimiter for FixedLimiter {
        fn attempt(&self, _name: PrincipalName, _now: Timestamp) -> PortFuture<'_, Attempts> {
            Box::pin(async {
                Ok(Attempts::Exhausted {
                    until: Timestamp::from_millis(60_000),
                })
            })
        }

        fn clear(&self, _name: PrincipalName) -> PortFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    struct FixedGrants(Grant);

    impl Grants for FixedGrants {
        fn create(&self, _grant: Grant) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Created) })
        }

        fn redeem(&self, _code: CodeHash) -> PortFuture<'_, Redemption> {
            let grant = self.0.clone();
            Box::pin(async move { Ok(Redemption::Open(Box::new(grant))) })
        }

        fn issue(&self, _grant: GrantId, _tokens: IssuedTokens) -> PortFuture<'_, Issuance> {
            Box::pin(async { Ok(Issuance::Issued) })
        }

        fn rotate(&self, _request: RotationRequest) -> PortFuture<'_, Rotation> {
            Box::pin(async { Ok(Rotation::Unknown) })
        }

        fn resolve(&self, _token: TokenHash) -> PortFuture<'_, TokenLookup> {
            Box::pin(async { Ok(TokenLookup::Unknown) })
        }

        fn revoke(&self, _grant: GrantId) -> PortFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn revoke_by_client(&self, _client: ClientIdentifier) -> PortFuture<'_, u64> {
            Box::pin(async { Ok(0) })
        }

        fn revoke_by_principal(&self, _principal: PrincipalId) -> PortFuture<'_, u64> {
            Box::pin(async { Ok(0) })
        }

        fn issue_client_token(&self, _grant: ClientTokenGrant) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Created) })
        }
    }

    impl ReplayStore for FixedGrants {
        fn consume_replay_jti(
            &self,
            _kind: ReplayJtiKind,
            _digest: ReplayJtiHash,
            _now: Timestamp,
            _expires_at: Timestamp,
        ) -> PortFuture<'_, ReplayOutcome> {
            Box::pin(async { Ok(ReplayOutcome::Accepted) })
        }
    }

    #[test]
    fn a_port_is_usable_through_a_trait_object() {
        let signer: &dyn Signer = &FixedSigner;
        let key_id = KeyId::parse("fixture").expect("a valid identifier");
        let input = SigningInput::new(*b"header.payload");
        let signature = block_on(signer.sign(key_id, input)).expect("the fixture signs");
        assert_eq!(signature.as_bytes(), &[0u8; SIGNATURE_LENGTH]);

        let directory: &dyn KeyDirectory = &FixedKeys(fixture_key_set());
        let keys = block_on(directory.keys()).expect("the fixture publishes");
        assert_eq!(keys.keys().len(), 1);
    }

    #[test]
    fn all_split_capabilities_are_usable_through_trait_objects() {
        let client = fixture_client();
        let clients_fixture = FixedClients(client.clone());
        let client_lookup: &dyn ClientLookup = &clients_fixture;
        let client_admin: &dyn ClientAdmin = &clients_fixture;
        let id = ClientId::parse("sample-app").expect("a valid identifier");
        let found = block_on(client_lookup.find(id)).expect("the fixture resolves");
        assert_eq!(found.as_ref().map(Client::id), Some(client.id()));
        assert_eq!(
            block_on(client_admin.put(client.clone(), Timestamp::from_millis(1_000)))
                .expect("puts"),
            ClientPutOutcome::Updated
        );
        assert_eq!(
            block_on(client_admin.list(None, 10)).expect("lists").len(),
            1
        );

        let principal = fixture_principal();
        let dir_fixture = FixedDirectory(principal.clone());
        let principal_lookup: &dyn PrincipalLookup = &dir_fixture;
        let credential_store: &dyn CredentialStore = &dir_fixture;
        let totp_store: &dyn TotpStore = &dir_fixture;
        let passkey_store: &dyn PasskeyStore = &dir_fixture;
        let principal_admin: &dyn PrincipalAdmin = &dir_fixture;
        let name = PrincipalName::parse("demo").expect("a valid name");
        let resolved = block_on(principal_lookup.resolve(name.clone())).expect("resolves");
        assert_eq!(resolved.as_ref().map(Principal::id), Some(principal.id()));
        let verifier =
            block_on(credential_store.verifier(principal.id().clone())).expect("answers");
        assert_eq!(
            format!("{:?}", verifier.unwrap()),
            "CredentialVerifier(<redacted>)"
        );
        assert!(
            block_on(totp_store.totp_summary(principal.id().clone()))
                .expect("answers")
                .is_none()
        );
        assert!(
            block_on(passkey_store.list_passkeys(principal.id().clone()))
                .expect("answers")
                .is_empty()
        );
        assert_eq!(
            block_on(principal_admin.put(principal.clone(), None, Timestamp::from_millis(1_000)))
                .expect("puts"),
            PrincipalPutOutcome::Updated
        );
        assert_eq!(
            block_on(principal_admin.list(None, 10))
                .expect("lists")
                .len(),
            1
        );

        let source: &dyn RandomSource = &FixedSource;
        let mut buf = [0u8; IDENTIFIER_LENGTH];
        source.fill(&mut buf).expect("fills bytes");
        assert_eq!(buf, [1u8; IDENTIFIER_LENGTH]);

        let sessions_fixture = FixedSessions;
        let sessions: &dyn Sessions = &sessions_fixture;
        let challenges: &dyn ChallengeStore = &sessions_fixture;
        let par: &dyn ParStore = &sessions_fixture;
        let handle = ParkedHandle::new([6u8; IDENTIFIER_LENGTH]);
        let next_handle = ParkedHandle::new([9u8; IDENTIFIER_LENGTH]);
        let parked = block_on(sessions.park(
            handle.clone(),
            fixture_parked(),
            Timestamp::from_millis(1_000),
            Timestamp::from_millis(60_000),
        ))
        .expect("the fixture parks");
        assert_eq!(parked, Creation::Created);
        let digest = SessionHash::from_bytes([7u8; DIGEST_LENGTH]);
        assert!(matches!(
            block_on(sessions.lookup(digest, Timestamp::from_millis(500))).expect("lookup"),
            Recognized::Live(_)
        ));
        let retrieved = block_on(sessions.admit(AdmissionRequest {
            handle: handle.clone(),
            session: digest,
            principal: principal.id().clone(),
            auth_strength: AuthStrength::password_only(),
            next_handle,
            now: Timestamp::from_millis(1_000),
            session_expires_at: Timestamp::from_millis(60_000),
            parked_expires_at: Timestamp::from_millis(30_000),
        }))
        .expect("the fixture admits");
        assert!(matches!(retrieved, Retrieved::Found(_)));
        let consumed = block_on(sessions.consume(handle, Timestamp::from_millis(1_000)))
            .expect("the fixture answers");
        assert_eq!(consumed, Retrieved::Unknown);
        let touched = block_on(sessions.touch(
            digest,
            Timestamp::from_millis(1_000),
            Timestamp::from_millis(2_000),
        ))
        .expect("the fixture answers");
        assert!(matches!(touched, Recognized::Live(_)));
        assert!(matches!(
            block_on(sessions.destroy(digest, Timestamp::from_millis(1_000)))
                .expect("the fixture destroys"),
            Recognized::Live(_)
        ));
        assert!(
            block_on(challenges.consume_challenge(
                ChallengeId::from_bytes([1u8; IDENTIFIER_LENGTH]),
                Timestamp::from_millis(1_000)
            ))
            .expect("answers")
            .is_none()
        );
        assert_eq!(
            block_on(par.consume_par(
                ParHandleHash::from_bytes([2u8; DIGEST_LENGTH]),
                client.id().clone(),
                Timestamp::from_millis(1_000)
            ))
            .expect("answers"),
            ParLookup::Unknown
        );

        let limiter: &dyn AttemptLimiter = &FixedLimiter;
        let verdict = block_on(limiter.attempt(name.clone(), Timestamp::from_millis(1_000)))
            .expect("the fixture answers");
        assert!(matches!(verdict, Attempts::Exhausted { .. }));
        block_on(limiter.clear(name)).expect("the fixture clears");

        let grant = fixture_grant();
        let grants_fixture = FixedGrants(grant.clone());
        let grants: &dyn Grants = &grants_fixture;
        let replay: &dyn ReplayStore = &grants_fixture;
        let created = block_on(grants.create(grant.clone())).expect("the fixture creates");
        assert_eq!(created, Creation::Created);
        let redemption = block_on(grants.redeem(grant.code())).expect("the fixture redeems");
        assert!(matches!(redemption, Redemption::Open(_)));
        block_on(grants.revoke(*grant.id())).expect("the fixture revokes");
        assert_eq!(
            block_on(replay.consume_replay_jti(
                ReplayJtiKind::ClientAssertion,
                ReplayJtiHash::from_bytes([8u8; DIGEST_LENGTH]),
                Timestamp::from_millis(1_000),
                Timestamp::from_millis(2_000),
            ))
            .expect("answers"),
            ReplayOutcome::Accepted
        );
    }

    #[test]
    fn the_port_future_is_send() {
        const fn assert_send<T: Send>() {}
        assert_send::<PortFuture<'static, Signature>>();
        assert_send::<PortFuture<'static, PublicKeySet>>();
        assert_send::<PortFuture<'static, Option<Client>>>();
        assert_send::<PortFuture<'static, Option<Principal>>>();
        assert_send::<PortFuture<'static, Option<CredentialVerifier>>>();
        assert_send::<PortFuture<'static, Option<TotpFactorSummary>>>();
        assert_send::<PortFuture<'static, Retrieved>>();
        assert_send::<PortFuture<'static, Recognized>>();
        assert_send::<PortFuture<'static, Attempts>>();
        assert_send::<PortFuture<'static, Redemption>>();
        assert_send::<PortFuture<'static, Creation>>();
        assert_send::<PortFuture<'static, ClientPutOutcome>>();
        assert_send::<PortFuture<'static, PrincipalPutOutcome>>();
        assert_send::<PortFuture<'static, ReplayOutcome>>();
    }
}
