//! Administrative driving ports and bearer-token verifier type.
//!
//! These pure use cases govern runtime client registration, principal
//! registration, lockout clearance, and bounded audit trail inspection while
//! keeping all HTTP framing and authentication transport in the server adapter.

use core::fmt;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::audit::{AuditEvent, AuditPage, AuditQuery, AuditTrail, Decision};
use crate::caps::{
    AdminAuditCaps, AdminClientStatusCaps, AdminClientsCaps, AdminLockoutCaps, AdminPrincipalsCaps,
    AdminTrustedIssuersCaps,
};
use crate::client::{Client, ClientId, ClientIdentifier, ClientStatus};
use crate::cose::PasskeyAlgorithm;
use crate::digest::Sha256SecretHash;
use crate::fault::Fault;
use crate::federation::{TrustedIssuer, TrustedIssuerId};
use crate::key::ClientPublicKeySet;
use crate::mfa::TotpFactorSummary;
use crate::port::{
    ClientPutOutcome, Creation, Deletion, JwksUpdateOutcome, MAX_LIST_LIMIT, PrincipalPutOutcome,
    StatusUpdateOutcome, TrustedIssuerPutOutcome,
};
use crate::principal::{CredentialVerifier, Principal, PrincipalId, PrincipalName};
use crate::secret::Secret;
use crate::webauthn::PasskeyCredentialId;

/// The SHA-256 digest of a high-entropy administrative bearer token.
///
/// Distinct from [`crate::ClientSecretHash`] so an OAuth confidential client
/// secret verifier cannot be passed where an administrative token verifier is
/// required.
///
/// # Security invariant
///
/// Verification hashes the presented bearer token and compares digests in
/// constant time via [`subtle::ConstantTimeEq`]. The [`fmt::Debug`] output is
/// redacted, no [`fmt::Display`] exists, and digest bytes zeroize on drop.
///
/// ```compile_fail,E0308
/// # use carozo::{AdminTokenHash, ClientSecretHash};
/// let client_secret = ClientSecretHash::from_secret_bytes(b"client-secret-bytes");
/// let _admin: AdminTokenHash = client_secret;
/// ```
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct AdminTokenHash(Sha256SecretHash);

impl AdminTokenHash {
    /// Parses a stored verifier string of the form `sha256$<43-char base64url>`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminTokenError::Malformed`] when the string is not canonical.
    pub fn parse_verifier(value: &str) -> Result<AdminTokenHash, AdminTokenError> {
        Sha256SecretHash::parse_verifier(value)
            .map(AdminTokenHash)
            .ok_or(AdminTokenError::Malformed)
    }

    /// Derives an administrative token hash directly from raw token bytes.
    #[must_use]
    pub fn from_token_bytes(token: &[u8]) -> AdminTokenHash {
        AdminTokenHash(Sha256SecretHash::from_secret_bytes(token))
    }

    /// Formats the verifier in canonical `sha256$<base64url>` form inside a
    /// zeroizing buffer.
    ///
    /// # Security invariant
    ///
    /// Emits only the one-way digest string wrapped in [`Zeroizing`] so the
    /// serialized verifier erases itself from memory on drop.
    #[must_use]
    pub fn encode_verifier(&self) -> Zeroizing<String> {
        self.0.encode_verifier()
    }

    /// Reports whether `presented` hashes to this administrative token digest.
    ///
    /// # Security invariant
    ///
    /// Compares SHA-256 digests in constant time and zeroizes the candidate
    /// digest before returning.
    #[must_use]
    pub fn matches(&self, presented: &Secret<String>) -> bool {
        self.0.verify(presented.expose().as_bytes())
    }
}

impl fmt::Debug for AdminTokenHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AdminTokenHash(<redacted>)")
    }
}

/// The reason an administrative token verifier string was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum AdminTokenError {
    /// The verifier does not match canonical `sha256$<43-char base64url>`.
    #[error("the administrative token verifier is not a canonical sha256 verifier")]
    Malformed,
}

/// Closed outcome of an administrative client registration.
///
/// # Security invariant
///
/// Carries only the outcomes that client registration can produce: atomic
/// creation or duplicate identifier conflict, with no unreachable verifier
/// failure variant and no disclosure of existing client records.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientWriteOutcome {
    /// The new client was persisted atomically.
    Created(Box<Client>),
    /// A client with the same unique identifier already exists.
    Duplicate,
}

/// Closed outcome of an idempotent administrative client put operation.
///
/// # Security invariant
///
/// Distinguishes atomic creation from atomic replacement without disclosing
/// previously stored client credentials or verification keys.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientPutResult {
    /// No client carried the identifier, so the new client was created
    /// atomically.
    Created(Box<Client>),
    /// An existing client carried the identifier and was replaced atomically.
    Updated(Box<Client>),
}

/// Closed outcome of an administrative principal registration.
///
/// # Security invariant
///
/// Separates creation, duplicate conflict, and unusable credential verifier
/// without disclosing existing records or secret material.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrincipalWriteOutcome {
    /// The new principal was persisted atomically.
    Created(Principal),
    /// A principal with the same unique identifier or name already exists.
    Duplicate,
    /// A supplied credential verifier failed Argon2id parameter validation.
    InvalidVerifier,
}

/// Closed outcome of an idempotent administrative principal put operation.
///
/// # Security invariant
///
/// Separates creation, replacement, sign-in name conflicts, missing initial
/// verifiers, and unusable Argon2id verifiers without disclosing existing
/// records or credential material.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrincipalPutResult {
    /// No principal carried the identifier, so the principal and its initial
    /// credential verifier were persisted atomically.
    Created(Principal),
    /// An existing principal carried the identifier and was updated atomically
    /// without altering enrolled multi-factor credentials.
    Updated(Principal),
    /// Another principal already owns the requested sign-in name, so no record
    /// changed.
    NameConflict,
    /// No principal carried the identifier and no initial credential verifier
    /// was supplied, so no record was created.
    VerifierRequired,
    /// A supplied credential verifier failed Argon2id parameter validation.
    InvalidVerifier,
}

/// Closed outcome of updating a client's operational lifecycle status.
///
/// # Security invariant
///
/// Reports the committed status and count of atomically revoked grants without
/// exposing any client credentials or grant identifiers.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ClientStatusUpdateResult {
    /// The client existed, its status updated atomically, and all active
    /// grants were revoked when transitioning to [`ClientStatus::Suspended`].
    Updated {
        /// The committed lifecycle status.
        status: ClientStatus,
        /// Number of active grants revoked during this transition.
        revoked_grants: u64,
    },
    /// No registered client matched the requested identifier.
    Unknown,
}

/// Closed outcome of registering one external [`TrustedIssuer`] policy.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustedIssuerWriteOutcome {
    /// The new trusted issuer policy was persisted atomically.
    Created(Box<TrustedIssuer>),
    /// A trusted issuer with the same identifier or issuer URL already exists.
    Duplicate,
}

/// Closed outcome of an idempotent administrative trusted issuer put
/// operation.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustedIssuerPutResult {
    /// No trusted issuer carried the identifier, so it was created atomically.
    Created(Box<TrustedIssuer>),
    /// An existing trusted issuer carried the identifier and was replaced
    /// atomically.
    Updated(Box<TrustedIssuer>),
    /// Another trusted issuer already owns the requested issuer URL.
    IssuerUrlConflict,
}

/// Registers a new OAuth client atomically and emits [`AuditEvent::AdminClientRegistered`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `client_admin` when the
/// administrative client store is unreachable.
pub async fn register_client(
    caps: &AdminClientsCaps<'_>,
    client: Client,
) -> Result<Decision<ClientWriteOutcome>, Fault> {
    let Some(client_id) = client.registered_id().cloned() else {
        return Err(Fault::invariant(
            "client_admin requires a registered client identifier",
        ));
    };
    let outcome = caps
        .admin
        .register(client.clone(), caps.now)
        .await
        .map_err(|_| Fault::unavailable("client_admin"))?;
    let mut audit = AuditTrail::empty();
    match outcome {
        Creation::Created => {
            audit.push(AuditEvent::admin_client_registered(&client_id));
            Ok(Decision::granted(
                ClientWriteOutcome::Created(Box::new(client)),
                audit,
            ))
        }
        Creation::Duplicate => Ok(Decision::granted(ClientWriteOutcome::Duplicate, audit)),
    }
}

/// Creates a new OAuth client or replaces an existing OAuth client atomically.
///
/// Emits [`AuditEvent::AdminClientRegistered`] when a new client is created
/// and [`AuditEvent::AdminClientUpdated`] when an existing client is replaced.
/// When the persisted client carries [`ClientStatus::Suspended`], immediately
/// revokes every active grant belonging to that client via
/// [`crate::Grants::revoke_by_client`] and emits
/// [`AuditEvent::ClientStatusChanged`] alongside the write event.
///
/// # Security invariant
///
/// Commits [`crate::ClientAdmin::put`] before
/// [`crate::Grants::revoke_by_client`] so no new grant can be minted while
/// active grants are revoked, and keeps suspension and bulk revocation
/// idempotent across retries.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `client_admin` or
/// `grants` when the corresponding store is unreachable.
pub async fn put_client(
    caps: &AdminClientsCaps<'_>,
    client: Client,
) -> Result<Decision<ClientPutResult>, Fault> {
    let Some(client_id) = client.registered_id().cloned() else {
        return Err(Fault::invariant(
            "client_admin requires a registered client identifier",
        ));
    };
    let status = client.lifecycle().status();
    let outcome = caps
        .admin
        .put(client.clone(), caps.now)
        .await
        .map_err(|_| Fault::unavailable("client_admin"))?;
    let mut audit = AuditTrail::empty();
    let result = match outcome {
        ClientPutOutcome::Created => {
            audit.push(AuditEvent::admin_client_registered(&client_id));
            ClientPutResult::Created(Box::new(client))
        }
        ClientPutOutcome::Updated => {
            audit.push(AuditEvent::admin_client_updated(&client_id));
            ClientPutResult::Updated(Box::new(client))
        }
    };
    if status == ClientStatus::Suspended {
        let revoked_grants = caps
            .grants
            .revoke_by_client(ClientIdentifier::Registered(client_id.clone()))
            .await
            .map_err(|_| Fault::unavailable("grants"))?;
        audit.push(AuditEvent::client_status_changed(
            &client_id,
            status,
            revoked_grants,
        ));
    }
    Ok(Decision::granted(result, audit))
}

/// Deletes a registered OAuth client atomically, revokes every active grant
/// belonging to that client, and emits [`AuditEvent::AdminClientDeleted`] when
/// a client was removed.
///
/// # Security invariant
///
/// Commits [`crate::ClientAdmin::delete`] before
/// [`crate::Grants::revoke_by_client`] so no new grant can be minted while
/// active grants are revoked. Invokes [`crate::Grants::revoke_by_client`]
/// unconditionally even when the store reports [`Deletion::Unknown`] so
/// retrying after a transient revocation fault cleans up orphaned grants, while
/// emitting [`AuditEvent::AdminClientDeleted`] only on [`Deletion::Deleted`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `client_admin` or
/// `grants` when the corresponding store is unreachable.
pub async fn delete_client(
    caps: &AdminClientsCaps<'_>,
    id: ClientId,
) -> Result<Decision<Deletion>, Fault> {
    let outcome = caps
        .admin
        .delete(id.clone())
        .await
        .map_err(|_| Fault::unavailable("client_admin"))?;
    let _ = caps
        .grants
        .revoke_by_client(ClientIdentifier::Registered(id.clone()))
        .await
        .map_err(|_| Fault::unavailable("grants"))?;
    let mut audit = AuditTrail::empty();
    if outcome == Deletion::Deleted {
        audit.push(AuditEvent::admin_client_deleted(&id));
    }
    Ok(Decision::granted(outcome, audit))
}

/// Atomically replaces the registered public JWKS of a `private_key_jwt`
/// client and emits [`AuditEvent::AdminClientJwksUpdated`] when updated.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `client_admin` when the
/// administrative client store is unreachable.
pub async fn update_client_jwks(
    caps: &AdminClientsCaps<'_>,
    id: ClientId,
    keys: ClientPublicKeySet,
) -> Result<Decision<JwksUpdateOutcome>, Fault> {
    let outcome = caps
        .admin
        .update_client_jwks(id.clone(), keys)
        .await
        .map_err(|_| Fault::unavailable("client_admin"))?;
    let mut audit = AuditTrail::empty();
    if outcome == JwksUpdateOutcome::Updated {
        audit.push(AuditEvent::admin_client_jwks_updated(&id));
    }
    Ok(Decision::granted(outcome, audit))
}

/// Fetches a single registered client by exact [`ClientId`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `client_lookup` when
/// the client lookup store is unreachable.
pub async fn get_client(
    caps: &AdminClientsCaps<'_>,
    id: ClientId,
) -> Result<Option<Client>, Fault> {
    caps.clients
        .find(id)
        .await
        .map_err(|_| Fault::unavailable("client_lookup"))
}

/// Returns a bounded page of registered clients ordered by [`ClientId`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `client_admin` when the
/// administrative client store is unreachable.
pub async fn list_clients(
    caps: &AdminClientsCaps<'_>,
    after: Option<ClientId>,
    limit: u16,
) -> Result<Vec<Client>, Fault> {
    let bounded = limit.clamp(1, MAX_LIST_LIMIT);
    caps.admin
        .list(after, bounded)
        .await
        .map_err(|_| Fault::unavailable("client_admin"))
}

/// Registers a new principal and Argon2id credential verifier atomically.
///
/// Validates `verifier` against the closed Argon2id version 19 parameter range
/// in `carozo-crypto` before writing to [`crate::PrincipalAdmin`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `principal_admin` when
/// the administrative principal store is unreachable.
pub async fn register_principal(
    caps: &AdminPrincipalsCaps<'_>,
    principal: Principal,
    verifier: CredentialVerifier,
) -> Result<Decision<PrincipalWriteOutcome>, Fault> {
    if !carozo_crypto::is_usable_verifier(verifier.expose()) {
        return Ok(Decision::granted(
            PrincipalWriteOutcome::InvalidVerifier,
            AuditTrail::empty(),
        ));
    }
    let principal_id = principal.id().clone();
    let outcome = caps
        .admin
        .register(principal.clone(), verifier, caps.now)
        .await
        .map_err(|_| Fault::unavailable("principal_admin"))?;
    let mut audit = AuditTrail::empty();
    match outcome {
        Creation::Created => {
            audit.push(AuditEvent::admin_principal_registered(&principal_id));
            Ok(Decision::granted(
                PrincipalWriteOutcome::Created(principal),
                audit,
            ))
        }
        Creation::Duplicate => Ok(Decision::granted(PrincipalWriteOutcome::Duplicate, audit)),
    }
}

/// Creates a new principal or updates an existing principal atomically.
///
/// Validates any supplied `verifier` against the closed Argon2id version 19
/// parameter range in `carozo-crypto` before writing to [`crate::PrincipalAdmin`].
/// Emits [`AuditEvent::AdminPrincipalRegistered`] on creation,
/// [`AuditEvent::AdminPrincipalUpdated`] on replacement, and an empty audit
/// trail when the request is refused for an invalid verifier, missing initial
/// verifier, or sign-in name conflict.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `principal_admin` when
/// the administrative principal store is unreachable.
pub async fn put_principal(
    caps: &AdminPrincipalsCaps<'_>,
    principal: Principal,
    verifier: Option<CredentialVerifier>,
) -> Result<Decision<PrincipalPutResult>, Fault> {
    if let Some(ref candidate) = verifier
        && !carozo_crypto::is_usable_verifier(candidate.expose())
    {
        return Ok(Decision::granted(
            PrincipalPutResult::InvalidVerifier,
            AuditTrail::empty(),
        ));
    }
    let principal_id = principal.id().clone();
    let outcome = caps
        .admin
        .put(principal.clone(), verifier, caps.now)
        .await
        .map_err(|_| Fault::unavailable("principal_admin"))?;
    let mut audit = AuditTrail::empty();
    match outcome {
        PrincipalPutOutcome::Created => {
            audit.push(AuditEvent::admin_principal_registered(&principal_id));
            Ok(Decision::granted(
                PrincipalPutResult::Created(principal),
                audit,
            ))
        }
        PrincipalPutOutcome::Updated => {
            audit.push(AuditEvent::admin_principal_updated(&principal_id));
            Ok(Decision::granted(
                PrincipalPutResult::Updated(principal),
                audit,
            ))
        }
        PrincipalPutOutcome::NameConflict => {
            Ok(Decision::granted(PrincipalPutResult::NameConflict, audit))
        }
        PrincipalPutOutcome::VerifierRequired => Ok(Decision::granted(
            PrincipalPutResult::VerifierRequired,
            audit,
        )),
    }
}

/// Deletes a principal and its credential verifier atomically, destroys every
/// session belonging to that principal, revokes every active grant belonging
/// to that principal, and emits [`AuditEvent::AdminPrincipalDeleted`] when a
/// principal was removed.
///
/// # Security invariant
///
/// Commits [`crate::PrincipalAdmin::delete`] before
/// [`crate::Sessions::destroy_by_principal`] and
/// [`crate::Grants::revoke_by_principal`] so no new session or grant can be
/// minted while existing sessions and grants are invalidated. Invokes session
/// destruction and grant revocation unconditionally even when the store
/// reports [`Deletion::Unknown`] so retrying after a transient failure cleans
/// up orphaned state, while emitting [`AuditEvent::AdminPrincipalDeleted`] only
/// on [`Deletion::Deleted`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `principal_admin`,
/// `sessions`, or `grants` when the corresponding store is unreachable.
pub async fn delete_principal(
    caps: &AdminPrincipalsCaps<'_>,
    id: PrincipalId,
) -> Result<Decision<Deletion>, Fault> {
    let outcome = caps
        .admin
        .delete(id.clone())
        .await
        .map_err(|_| Fault::unavailable("principal_admin"))?;
    let _ = caps
        .sessions
        .destroy_by_principal(id.clone())
        .await
        .map_err(|_| Fault::unavailable("sessions"))?;
    let _ = caps
        .grants
        .revoke_by_principal(id.clone())
        .await
        .map_err(|_| Fault::unavailable("grants"))?;
    let mut audit = AuditTrail::empty();
    if outcome == Deletion::Deleted {
        audit.push(AuditEvent::admin_principal_deleted(&id));
    }
    Ok(Decision::granted(outcome, audit))
}

/// Fetches a single registered principal by exact [`PrincipalId`] without
/// loading its credential verifier.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `principal_lookup` when
/// the principal lookup store is unreachable.
pub async fn get_principal(
    caps: &AdminPrincipalsCaps<'_>,
    id: PrincipalId,
) -> Result<Option<Principal>, Fault> {
    caps.principals
        .find(id)
        .await
        .map_err(|_| Fault::unavailable("principal_lookup"))
}

/// Returns a bounded page of registered principals ordered by [`PrincipalId`]
/// without credential verifiers.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `principal_admin` when
/// the administrative principal store is unreachable.
pub async fn list_principals(
    caps: &AdminPrincipalsCaps<'_>,
    after: Option<PrincipalId>,
    limit: u16,
) -> Result<Vec<Principal>, Fault> {
    let bounded = limit.clamp(1, MAX_LIST_LIMIT);
    caps.admin
        .list(after, bounded)
        .await
        .map_err(|_| Fault::unavailable("principal_admin"))
}

/// Clears any active sign-in lockout window for `name` and emits
/// [`AuditEvent::AdminLockoutCleared`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `attempt_limiter` when
/// the limiter is unreachable.
pub async fn clear_lockout(
    caps: &AdminLockoutCaps<'_>,
    name: PrincipalName,
) -> Result<Decision<()>, Fault> {
    caps.attempts
        .clear(name)
        .await
        .map_err(|_| Fault::unavailable("attempt_limiter"))?;
    let mut audit = AuditTrail::empty();
    audit.push(AuditEvent::admin_lockout_cleared());
    Ok(Decision::granted((), audit))
}

/// Queries one bounded page of persisted audit records from [`crate::AuditSink`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `audit_sink` when the
/// sink is unreachable.
pub async fn query_audit(caps: &AdminAuditCaps<'_>, query: AuditQuery) -> Result<AuditPage, Fault> {
    caps.audit
        .query(query)
        .await
        .map_err(|_| Fault::unavailable("audit_sink"))
}

/// Updates a registered client's operational lifecycle status (`Active` or
/// `Suspended`), revoking every active grant belonging to that client when
/// suspending, and emits [`AuditEvent::ClientStatusChanged`].
///
/// # Security invariant
///
/// Calls [`crate::ClientAdmin::set_status`] before
/// [`crate::Grants::revoke_by_client`] so no new grant can be minted while
/// active grants are revoked, and keeps suspension and bulk revocation
/// idempotent across retries.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `client_admin` or
/// `grants` when the corresponding store is unreachable.
pub async fn set_client_status(
    caps: &AdminClientStatusCaps<'_>,
    id: ClientId,
    status: ClientStatus,
) -> Result<Decision<ClientStatusUpdateResult>, Fault> {
    let outcome = caps
        .admin
        .set_status(id.clone(), status, caps.now)
        .await
        .map_err(|_| Fault::unavailable("client_admin"))?;
    let mut audit = AuditTrail::empty();
    match outcome {
        StatusUpdateOutcome::Unknown => {
            Ok(Decision::granted(ClientStatusUpdateResult::Unknown, audit))
        }
        StatusUpdateOutcome::Updated => {
            let revoked_grants = match status {
                ClientStatus::Suspended => caps
                    .grants
                    .revoke_by_client(ClientIdentifier::Registered(id.clone()))
                    .await
                    .map_err(|_| Fault::unavailable("grants"))?,
                ClientStatus::Active => 0,
            };
            audit.push(AuditEvent::client_status_changed(
                &id,
                status,
                revoked_grants,
            ));
            Ok(Decision::granted(
                ClientStatusUpdateResult::Updated {
                    status,
                    revoked_grants,
                },
                audit,
            ))
        }
    }
}

/// Registers a new external [`TrustedIssuer`] policy atomically and emits
/// [`AuditEvent::TrustedIssuerRegistered`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `trusted_issuer_admin`
/// when the store is unreachable.
pub async fn register_trusted_issuer(
    caps: &AdminTrustedIssuersCaps<'_>,
    issuer: TrustedIssuer,
) -> Result<Decision<TrustedIssuerWriteOutcome>, Fault> {
    let issuer_id = issuer.id().clone();
    let outcome = caps
        .admin
        .register(issuer.clone(), caps.now)
        .await
        .map_err(|_| Fault::unavailable("trusted_issuer_admin"))?;
    let mut audit = AuditTrail::empty();
    match outcome {
        Creation::Created => {
            audit.push(AuditEvent::trusted_issuer_registered(&issuer_id));
            Ok(Decision::granted(
                TrustedIssuerWriteOutcome::Created(Box::new(issuer)),
                audit,
            ))
        }
        Creation::Duplicate => Ok(Decision::granted(
            TrustedIssuerWriteOutcome::Duplicate,
            audit,
        )),
    }
}

/// Creates a new external [`TrustedIssuer`] policy or replaces an existing
/// policy atomically.
///
/// Emits [`AuditEvent::TrustedIssuerRegistered`] on creation and
/// [`AuditEvent::TrustedIssuerUpdated`] on replacement.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `trusted_issuer_admin`
/// when the store is unreachable.
pub async fn put_trusted_issuer(
    caps: &AdminTrustedIssuersCaps<'_>,
    issuer: TrustedIssuer,
) -> Result<Decision<TrustedIssuerPutResult>, Fault> {
    let issuer_id = issuer.id().clone();
    let outcome = caps
        .admin
        .put(issuer.clone(), caps.now)
        .await
        .map_err(|_| Fault::unavailable("trusted_issuer_admin"))?;
    let mut audit = AuditTrail::empty();
    match outcome {
        TrustedIssuerPutOutcome::Created => {
            audit.push(AuditEvent::trusted_issuer_registered(&issuer_id));
            Ok(Decision::granted(
                TrustedIssuerPutResult::Created(Box::new(issuer)),
                audit,
            ))
        }
        TrustedIssuerPutOutcome::Updated => {
            audit.push(AuditEvent::trusted_issuer_updated(&issuer_id));
            Ok(Decision::granted(
                TrustedIssuerPutResult::Updated(Box::new(issuer)),
                audit,
            ))
        }
        TrustedIssuerPutOutcome::IssuerUrlConflict => Ok(Decision::granted(
            TrustedIssuerPutResult::IssuerUrlConflict,
            audit,
        )),
    }
}

/// Fetches a single registered [`TrustedIssuer`] by exact [`TrustedIssuerId`].
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `trusted_issuers` when
/// the lookup store is unreachable.
pub async fn get_trusted_issuer(
    caps: &AdminTrustedIssuersCaps<'_>,
    id: TrustedIssuerId,
) -> Result<Option<TrustedIssuer>, Fault> {
    caps.issuers
        .find_by_id(id)
        .await
        .map_err(|_| Fault::unavailable("trusted_issuers"))
}

/// Lists registered [`TrustedIssuer`] policies in a bounded ascending keyset
/// page.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `trusted_issuer_admin`
/// when the store is unreachable.
pub async fn list_trusted_issuers(
    caps: &AdminTrustedIssuersCaps<'_>,
    after: Option<TrustedIssuerId>,
    limit: u16,
) -> Result<Vec<TrustedIssuer>, Fault> {
    let bounded = limit.clamp(1, MAX_LIST_LIMIT);
    caps.admin
        .list(after, bounded)
        .await
        .map_err(|_| Fault::unavailable("trusted_issuer_admin"))
}

/// Deletes a registered [`TrustedIssuer`] atomically and emits
/// [`AuditEvent::TrustedIssuerDeleted`] when a policy was removed.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `trusted_issuer_admin`
/// when the store is unreachable.
pub async fn delete_trusted_issuer(
    caps: &AdminTrustedIssuersCaps<'_>,
    id: TrustedIssuerId,
) -> Result<Decision<Deletion>, Fault> {
    let outcome = caps
        .admin
        .delete(id.clone())
        .await
        .map_err(|_| Fault::unavailable("trusted_issuer_admin"))?;
    let mut audit = AuditTrail::empty();
    if outcome == Deletion::Deleted {
        audit.push(AuditEvent::trusted_issuer_deleted(&id));
    }
    Ok(Decision::granted(outcome, audit))
}

/// Non-secret administrative metadata describing one enrolled passkey
/// credential.
///
/// # Security invariant
///
/// Exposes only public identifier, algorithm label, signature counter,
/// timestamps, and display label. Never carries raw COSE coordinates or secret
/// material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeySummary {
    /// Canonical base64url-encoded credential identifier.
    pub credential_id: String,
    /// COSE signature algorithm (`ES256` or `Ed25519`).
    pub algorithm: PasskeyAlgorithm,
    /// Highest verified monotonic authenticator signature counter.
    pub sign_count: u32,
    /// Enrollment timestamp in milliseconds since the Unix epoch.
    pub created_at_ms: i64,
    /// Most recent successful assertion timestamp in milliseconds, when used.
    pub last_used_at_ms: Option<i64>,
    /// Human-readable passkey label.
    pub label: String,
}

/// Non-secret administrative summary of all authentication factors enrolled by
/// one principal.
///
/// # Security invariant
///
/// Reports the optional TOTP factor summary and passkey summaries without
/// disclosing TOTP shared secrets, recovery-code digests, or password
/// verifiers. An enrolled TOTP factor without a hash algorithm is
/// unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrincipalFactors {
    /// Enrolled RFC 6238 TOTP factor summary, when TOTP is enrolled.
    pub totp: Option<TotpFactorSummary>,
    /// Enrolled passkey credentials belonging to the principal.
    pub passkeys: Vec<PasskeySummary>,
}

/// Lists non-secret metadata for all authentication factors enrolled by `id`.
///
/// Returns `Ok(Decision::granted(None, AuditTrail::empty()))` when no
/// principal matches `id`.
///
/// # Security invariant
///
/// Calls [`crate::TotpStore::totp_summary`] so plaintext TOTP shared secrets
/// and recovery-code digests never leave the storage adapter during
/// administrative inspection.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `principal_lookup`,
/// `totp_store`, or `passkey_store` when the corresponding store is
/// unreachable.
pub async fn list_factors(
    caps: &AdminPrincipalsCaps<'_>,
    id: PrincipalId,
) -> Result<Decision<Option<PrincipalFactors>>, Fault> {
    let exists = caps
        .principals
        .find(id.clone())
        .await
        .map_err(|_| Fault::unavailable("principal_lookup"))?;
    if exists.is_none() {
        return Ok(Decision::granted(None, AuditTrail::empty()));
    }

    let totp = caps
        .totp
        .totp_summary(id.clone())
        .await
        .map_err(|_| Fault::unavailable("totp_store"))?;
    let passkeys = caps
        .passkeys
        .list_passkeys(id)
        .await
        .map_err(|_| Fault::unavailable("passkey_store"))?
        .into_iter()
        .map(|cred| PasskeySummary {
            credential_id: cred.credential_id().encode_base64url(),
            algorithm: cred.algorithm(),
            sign_count: cred.sign_count(),
            created_at_ms: cred.created_at().as_millis(),
            last_used_at_ms: cred.last_used_at().map(crate::Timestamp::as_millis),
            label: cred.label().to_owned(),
        })
        .collect();

    let summary = PrincipalFactors { totp, passkeys };
    Ok(Decision::granted(Some(summary), AuditTrail::empty()))
}

/// Deletes one passkey credential belonging to `principal` and emits
/// [`AuditEvent::PasskeyDeleted`] when a credential was removed.
///
/// # Security invariant
///
/// Scopes deletion strictly to `principal` and `credential_id`, emitting an
/// audit event only when deletion removes an existing credential.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `passkey_store` when
/// the passkey store is unreachable.
pub async fn delete_passkey(
    caps: &AdminPrincipalsCaps<'_>,
    principal: PrincipalId,
    credential_id: PasskeyCredentialId,
) -> Result<Decision<Deletion>, Fault> {
    let outcome = caps
        .passkeys
        .delete_passkey(principal.clone(), credential_id)
        .await
        .map_err(|_| Fault::unavailable("passkey_store"))?;
    let mut audit = AuditTrail::empty();
    if outcome == Deletion::Deleted {
        audit.push(AuditEvent::passkey_deleted(&principal));
    }
    Ok(Decision::granted(outcome, audit))
}

/// Deletes the TOTP factor and all remaining recovery codes for `principal`
/// and emits [`AuditEvent::TotpDeleted`] when a TOTP factor was removed.
///
/// # Security invariant
///
/// Removes the factor and its recovery codes atomically and emits an audit
/// event only when an enrolled TOTP factor existed.
///
/// # Faults
///
/// Returns [`Fault::Unavailable`] with capability name `totp_store` when the
/// TOTP store is unreachable.
pub async fn delete_totp(
    caps: &AdminPrincipalsCaps<'_>,
    principal: PrincipalId,
) -> Result<Decision<Deletion>, Fault> {
    let outcome = caps
        .totp
        .delete_totp(principal.clone())
        .await
        .map_err(|_| Fault::unavailable("totp_store"))?;
    let mut audit = AuditTrail::empty();
    if outcome == Deletion::Deleted {
        audit.push(AuditEvent::totp_deleted(&principal));
    }
    Ok(Decision::granted(outcome, audit))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::audience::Audience;
    use crate::client::ClientType;
    use crate::fault::Unavailable;
    use crate::mfa::{
        RecoveryCodeHash, RecoveryCodeOutcome, TotpFactor, TotpStepOutcome, TotpStoreOutcome,
    };
    use crate::port::{PasskeyStore, PortFuture, PrincipalAdmin, PrincipalLookup, TotpStore};
    use crate::principal::PrincipalProfile;
    use crate::redirect::RegisteredRedirects;
    use crate::scope::Scope;
    use crate::test_support::{FixtureClients, FixtureGrants, FixtureSessions, block_on};
    use crate::time::Timestamp;
    use crate::webauthn::{PasskeyCredential, SignCountOutcome};

    const VALID_VERIFIER: &str = "$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA";
    const SECOND_VERIFIER: &str = "$argon2id$v=19$m=19456,t=2,p=1$c2Vjb25kc2FsdDEyMzQ1Ng$7u1wA8rL9pM3qN5vX2yZ4bC6dE8fG0hJ1kL2mN3oP4Q";

    struct StubPrincipals {
        state: Mutex<BTreeMap<PrincipalId, (Principal, CredentialVerifier)>>,
        available: bool,
        put_calls: AtomicUsize,
    }

    impl StubPrincipals {
        fn new() -> StubPrincipals {
            StubPrincipals {
                state: Mutex::new(BTreeMap::new()),
                available: true,
                put_calls: AtomicUsize::new(0),
            }
        }

        fn unavailable() -> StubPrincipals {
            StubPrincipals {
                state: Mutex::new(BTreeMap::new()),
                available: false,
                put_calls: AtomicUsize::new(0),
            }
        }

        fn put_calls(&self) -> usize {
            self.put_calls.load(Ordering::Relaxed)
        }
    }

    impl PrincipalLookup for StubPrincipals {
        fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("stub_principals")) });
            }
            let found = self
                .state
                .lock()
                .expect("stub lock")
                .values()
                .find(|(p, _)| p.name() == &name)
                .map(|(p, _)| p.clone());
            Box::pin(async move { Ok(found) })
        }

        fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("stub_principals")) });
            }
            let found = self
                .state
                .lock()
                .expect("stub lock")
                .get(&id)
                .map(|(p, _)| p.clone());
            Box::pin(async move { Ok(found) })
        }
    }

    impl PrincipalAdmin for StubPrincipals {
        fn register(
            &self,
            principal: Principal,
            verifier: CredentialVerifier,
            _now: Timestamp,
        ) -> PortFuture<'_, Creation> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("stub_principals")) });
            }
            let mut map = self.state.lock().expect("stub lock");
            if map.contains_key(principal.id())
                || map.values().any(|(p, _)| p.name() == principal.name())
            {
                return Box::pin(async { Ok(Creation::Duplicate) });
            }
            map.insert(principal.id().clone(), (principal, verifier));
            Box::pin(async { Ok(Creation::Created) })
        }

        fn put(
            &self,
            principal: Principal,
            verifier: Option<CredentialVerifier>,
            _now: Timestamp,
        ) -> PortFuture<'_, PrincipalPutOutcome> {
            self.put_calls.fetch_add(1, Ordering::Relaxed);
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("stub_principals")) });
            }
            let mut map = self.state.lock().expect("stub lock");
            let id = principal.id().clone();
            if map.contains_key(&id) {
                if map.iter().any(|(other_id, (other, _))| {
                    other_id != &id && other.name() == principal.name()
                }) {
                    return Box::pin(async { Ok(PrincipalPutOutcome::NameConflict) });
                }
                let entry = map.get_mut(&id).expect("checked present");
                entry.0 = principal;
                if let Some(next_verifier) = verifier {
                    entry.1 = next_verifier;
                }
                Box::pin(async { Ok(PrincipalPutOutcome::Updated) })
            } else {
                let Some(initial) = verifier else {
                    return Box::pin(async { Ok(PrincipalPutOutcome::VerifierRequired) });
                };
                if map
                    .values()
                    .any(|(other, _)| other.name() == principal.name())
                {
                    return Box::pin(async { Ok(PrincipalPutOutcome::NameConflict) });
                }
                map.insert(id, (principal, initial));
                Box::pin(async { Ok(PrincipalPutOutcome::Created) })
            }
        }

        fn delete(&self, id: PrincipalId) -> PortFuture<'_, Deletion> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("stub_principals")) });
            }
            let removed = self.state.lock().expect("stub lock").remove(&id).is_some();
            Box::pin(async move {
                Ok(if removed {
                    Deletion::Deleted
                } else {
                    Deletion::Unknown
                })
            })
        }

        fn list(&self, _after: Option<PrincipalId>, _limit: u16) -> PortFuture<'_, Vec<Principal>> {
            if !self.available {
                return Box::pin(async { Err(Unavailable::new("stub_principals")) });
            }
            let items: Vec<Principal> = self
                .state
                .lock()
                .expect("stub lock")
                .values()
                .map(|(p, _)| p.clone())
                .collect();
            Box::pin(async move { Ok(items) })
        }
    }

    impl TotpStore for StubPrincipals {
        fn set_totp(
            &self,
            _principal: PrincipalId,
            _factor: TotpFactor,
            _recovery_codes: Vec<RecoveryCodeHash>,
        ) -> PortFuture<'_, TotpStoreOutcome> {
            Box::pin(async { Ok(TotpStoreOutcome::PrincipalUnknown) })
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

    impl PasskeyStore for StubPrincipals {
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

    fn sample_client(id: &str, scope: &str) -> Client {
        Client::new(
            ClientId::parse(id).expect("valid client id"),
            RegisteredRedirects::new(ClientType::Web, &["https://app.example.test/cb"])
                .expect("valid redirect"),
            Scope::parse(scope).expect("valid scope"),
            Audience::parse_single("https://api.example.test").expect("valid audience"),
        )
    }

    #[test]
    fn put_client_emits_registered_then_updated_audit_events_and_propagates_faults() {
        let store = FixtureClients::new(Vec::new());
        let grants = FixtureGrants::new();
        let caps = AdminClientsCaps {
            now: Timestamp::from_millis(1_000),
            clients: &store,
            admin: &store,
            grants: &grants,
        };
        let initial = sample_client("reconciled-app", "openid app:read");
        let created = block_on(put_client(&caps, initial.clone())).expect("put creates client");
        assert_eq!(
            created.outcome.granted(),
            Some(ClientPutResult::Created(Box::new(initial.clone())))
        );
        assert_eq!(
            created.audit.events(),
            &[AuditEvent::admin_client_registered(
                initial.registered_id().unwrap()
            )]
        );

        let replaced = sample_client("reconciled-app", "openid app:read app:write");
        let updated = block_on(put_client(&caps, replaced.clone())).expect("put updates client");
        assert_eq!(
            updated.outcome.granted(),
            Some(ClientPutResult::Updated(Box::new(replaced.clone())))
        );
        assert_eq!(
            updated.audit.events(),
            &[AuditEvent::admin_client_updated(
                replaced.registered_id().unwrap()
            )]
        );

        // Persisting a suspended status revokes active grants and emits ClientStatusChanged.
        let suspended = replaced.with_status(ClientStatus::Suspended);
        let susp_decision =
            block_on(put_client(&caps, suspended.clone())).expect("put suspends client");
        assert_eq!(
            susp_decision.outcome.granted(),
            Some(ClientPutResult::Updated(Box::new(suspended.clone())))
        );
        assert_eq!(
            susp_decision.audit.events(),
            &[
                AuditEvent::admin_client_updated(suspended.registered_id().unwrap()),
                AuditEvent::client_status_changed(
                    suspended.registered_id().unwrap(),
                    ClientStatus::Suspended,
                    0
                ),
            ]
        );

        // Unavailable Grants surfaces Fault::unavailable("grants") when suspending.
        let down_grants = FixtureGrants::unavailable();
        let down_grants_caps = AdminClientsCaps {
            now: Timestamp::from_millis(1_000),
            clients: &store,
            admin: &store,
            grants: &down_grants,
        };
        let grants_fault = block_on(put_client(&down_grants_caps, suspended))
            .expect_err("unavailable grants faults on suspension");
        assert_eq!(grants_fault, Fault::unavailable("grants"));

        let down = FixtureClients::unavailable();
        let down_caps = AdminClientsCaps {
            now: Timestamp::from_millis(1_000),
            clients: &down,
            admin: &down,
            grants: &grants,
        };
        let fault = block_on(put_client(&down_caps, replaced)).expect_err("unavailable faults");
        assert_eq!(fault, Fault::unavailable("client_admin"));
    }

    #[test]
    fn put_principal_validates_verifier_enforces_conflicts_and_emits_exact_audit_events() {
        let store = StubPrincipals::new();
        let sessions = FixtureSessions::new();
        let grants = FixtureGrants::new();
        let caps = AdminPrincipalsCaps {
            now: Timestamp::from_millis(2_000),
            principals: &store,
            admin: &store,
            totp: &store,
            passkeys: &store,
            sessions: &sessions,
            grants: &grants,
        };
        let p1 = Principal::new(
            PrincipalId::parse("sub-1").expect("valid id"),
            PrincipalName::parse("alice").expect("valid name"),
        );
        let p2 = Principal::new(
            PrincipalId::parse("sub-2").expect("valid id"),
            PrincipalName::parse("bob").expect("valid name"),
        );
        let valid_v1 = CredentialVerifier::parse(VALID_VERIFIER).expect("valid PHC");
        let valid_v2 = CredentialVerifier::parse(SECOND_VERIFIER).expect("valid PHC");
        let unusable =
            CredentialVerifier::parse("$argon2id$unusable").expect("syntactically valid");

        // Unusable verifier fails before calling the port and emits no audit event.
        let invalid = block_on(put_principal(&caps, p1.clone(), Some(unusable)))
            .expect("invalid verifier is an outcome, not a fault");
        assert_eq!(
            invalid.outcome.granted(),
            Some(PrincipalPutResult::InvalidVerifier)
        );
        assert!(invalid.audit.is_empty());
        assert_eq!(store.put_calls(), 0);

        // Creating a missing principal without a verifier returns VerifierRequired with empty audit.
        let missing_v = block_on(put_principal(&caps, p1.clone(), None)).expect("put answers");
        assert_eq!(
            missing_v.outcome.granted(),
            Some(PrincipalPutResult::VerifierRequired)
        );
        assert!(missing_v.audit.is_empty());

        // Creating a new principal with a valid verifier emits AdminPrincipalRegistered.
        let created = block_on(put_principal(&caps, p1.clone(), Some(valid_v1.clone())))
            .expect("put creates");
        assert_eq!(
            created.outcome.granted(),
            Some(PrincipalPutResult::Created(p1.clone()))
        );
        assert_eq!(
            created.audit.events(),
            &[AuditEvent::admin_principal_registered(p1.id())]
        );

        // Updating profile without a verifier emits AdminPrincipalUpdated.
        let p1_updated = p1.clone().with_profile(
            PrincipalProfile::new(Some("Alice Example"), Some("alice@example.test"), true)
                .expect("valid profile"),
        );
        let updated =
            block_on(put_principal(&caps, p1_updated.clone(), None)).expect("put updates");
        assert_eq!(
            updated.outcome.granted(),
            Some(PrincipalPutResult::Updated(p1_updated.clone()))
        );
        assert_eq!(
            updated.audit.events(),
            &[AuditEvent::admin_principal_updated(p1_updated.id())]
        );

        // Updating with a valid replacement verifier succeeds and emits AdminPrincipalUpdated.
        let rotated = block_on(put_principal(&caps, p1_updated.clone(), Some(valid_v2)))
            .expect("put rotates verifier");
        assert_eq!(
            rotated.outcome.granted(),
            Some(PrincipalPutResult::Updated(p1_updated))
        );
        assert_eq!(
            rotated.audit.events(),
            &[AuditEvent::admin_principal_updated(p1.id())]
        );

        // Register p2, then collide p1's name with p2's name -> NameConflict with empty audit.
        let created_p2 =
            block_on(put_principal(&caps, p2.clone(), Some(valid_v1))).expect("put creates p2");
        assert_eq!(
            created_p2.outcome.granted(),
            Some(PrincipalPutResult::Created(p2.clone()))
        );
        assert_eq!(
            created_p2.audit.events(),
            &[AuditEvent::admin_principal_registered(p2.id())]
        );
        let colliding = Principal::new(p1.id().clone(), p2.name().clone());
        let conflict = block_on(put_principal(&caps, colliding, None)).expect("put answers");
        assert_eq!(
            conflict.outcome.granted(),
            Some(PrincipalPutResult::NameConflict)
        );
        assert!(conflict.audit.is_empty());

        // Unavailable PrincipalAdmin maps to Fault::Unavailable("principal_admin").
        let down = StubPrincipals::unavailable();
        let down_caps = AdminPrincipalsCaps {
            now: Timestamp::from_millis(2_000),
            principals: &down,
            admin: &down,
            totp: &down,
            passkeys: &down,
            sessions: &sessions,
            grants: &grants,
        };
        let fault = block_on(put_principal(&down_caps, p2, None)).expect_err("unavailable faults");
        assert_eq!(fault, Fault::unavailable("principal_admin"));
    }

    #[test]
    fn delete_client_revokes_all_client_grants_and_self_heals_on_unknown_retry() {
        use crate::digest::TokenHash;
        use crate::grant::{ClientTokenGrant, GrantId, TokenLookup};
        use crate::port::Grants as _;

        let target = sample_client("target-client", "app:read");
        let survivor = sample_client("other-client", "app:read");
        let store = FixtureClients::new(vec![target.clone(), survivor.clone()]);
        let grants = FixtureGrants::new();

        let target_tok = TokenHash::from_bytes([0x11; 32]);
        let survivor_tok = TokenHash::from_bytes([0x22; 32]);
        assert_eq!(
            block_on(
                grants.issue_client_token(ClientTokenGrant::new(
                    GrantId::new([0x01; 16]),
                    target.registered_id().unwrap().clone(),
                    crate::authorization_details::GrantedPermissions::from_scope(
                        Scope::parse("app:read").unwrap(),
                    )
                    .unwrap(),
                    Audience::parse_single("https://api.example.test").unwrap(),
                    target_tok,
                    Timestamp::from_millis(1_000),
                    Timestamp::from_millis(60_000),
                ))
            )
            .unwrap(),
            Creation::Created
        );
        assert_eq!(
            block_on(
                grants.issue_client_token(ClientTokenGrant::new(
                    GrantId::new([0x02; 16]),
                    survivor.registered_id().unwrap().clone(),
                    crate::authorization_details::GrantedPermissions::from_scope(
                        Scope::parse("app:read").unwrap(),
                    )
                    .unwrap(),
                    Audience::parse_single("https://api.example.test").unwrap(),
                    survivor_tok,
                    Timestamp::from_millis(1_000),
                    Timestamp::from_millis(60_000),
                ))
            )
            .unwrap(),
            Creation::Created
        );

        // Simulate a transient grants outage during deletion: the client row
        // is removed, revocation fails with `Fault::unavailable("grants")`, and
        // the grant remains orphaned until retried.
        let down_grants = FixtureGrants::unavailable();
        let failing_caps = AdminClientsCaps {
            now: Timestamp::from_millis(2_000),
            clients: &store,
            admin: &store,
            grants: &down_grants,
        };
        let fault = block_on(delete_client(
            &failing_caps,
            target.registered_id().unwrap().clone(),
        ))
        .expect_err("grants outage must fault");
        assert_eq!(fault, Fault::unavailable("grants"));
        assert!(matches!(
            block_on(grants.resolve(target_tok)).unwrap(),
            TokenLookup::Active(_)
        ));

        // Retrying delete_client after grants recovers observes Deletion::Unknown
        // with an empty audit trail, yet still revokes the orphaned client grants
        // while preserving other clients' grants.
        let caps = AdminClientsCaps {
            now: Timestamp::from_millis(2_000),
            clients: &store,
            admin: &store,
            grants: &grants,
        };
        let retried = block_on(delete_client(
            &caps,
            target.registered_id().unwrap().clone(),
        ))
        .expect("retry deletion self-heals");
        assert_eq!(retried.outcome.granted(), Some(Deletion::Unknown));
        assert!(retried.audit.is_empty());
        assert!(matches!(
            block_on(grants.resolve(target_tok)).unwrap(),
            TokenLookup::Inactive { .. }
        ));
        assert!(matches!(
            block_on(grants.resolve(survivor_tok)).unwrap(),
            TokenLookup::Active(_)
        ));

        // Normal deletion of an existing client emits AdminClientDeleted and revokes its grants.
        let deleted = block_on(delete_client(
            &caps,
            survivor.registered_id().unwrap().clone(),
        ))
        .expect("client deletion succeeds");
        assert_eq!(deleted.outcome.granted(), Some(Deletion::Deleted));
        assert_eq!(
            deleted.audit.events(),
            &[AuditEvent::admin_client_deleted(
                survivor.registered_id().unwrap()
            )]
        );
        assert!(matches!(
            block_on(grants.resolve(survivor_tok)).unwrap(),
            TokenLookup::Inactive { .. }
        ));
    }

    #[test]
    fn delete_principal_destroys_sessions_and_revokes_grants_including_unknown_retry() {
        use crate::digest::{CodeHash, SessionHash, TokenHash};
        use crate::grant::{
            ClientTokenGrant, CodeBinding, Consent, Grant, GrantId, IssuedTokens,
            NonInteractiveGrantKind, TokenLookup, TokenSubject,
        };
        use crate::port::{Grants as _, Recognized, Sessions as _};
        use crate::session::{Challenge, Session};

        let store = StubPrincipals::new();
        let sessions = FixtureSessions::new();
        let grants = FixtureGrants::new();
        let caps = AdminPrincipalsCaps {
            now: Timestamp::from_millis(2_000),
            principals: &store,
            admin: &store,
            totp: &store,
            passkeys: &store,
            sessions: &sessions,
            grants: &grants,
        };

        let alice = Principal::new(
            PrincipalId::parse("alice-id").unwrap(),
            PrincipalName::parse("alice").unwrap(),
        );
        let bob = Principal::new(
            PrincipalId::parse("bob-id").unwrap(),
            PrincipalName::parse("bob").unwrap(),
        );
        let verifier = CredentialVerifier::parse(VALID_VERIFIER).unwrap();
        assert!(
            block_on(register_principal(&caps, alice.clone(), verifier.clone()))
                .unwrap()
                .outcome
                .is_granted()
        );
        assert!(
            block_on(register_principal(&caps, bob.clone(), verifier))
                .unwrap()
                .outcome
                .is_granted()
        );

        // Populate sessions for both Alice and Bob.
        let alice_sess = SessionHash::from_bytes([0xA1; 32]);
        let bob_sess = SessionHash::from_bytes([0xB1; 32]);
        sessions.insert_session(Session::new(
            alice_sess,
            alice.id().clone(),
            Timestamp::from_millis(1_000),
            Timestamp::from_millis(60_000),
        ));
        sessions.insert_session(Session::new(
            bob_sess,
            bob.id().clone(),
            Timestamp::from_millis(1_000),
            Timestamp::from_millis(60_000),
        ));

        // Populate an interactive grant + token for Alice, a token-exchange grant for Alice, and a grant for Bob.
        let client_id = ClientIdentifier::from(ClientId::parse("web-app").unwrap());
        let redirect = RegisteredRedirects::new(ClientType::Web, &["https://app.example.test/cb"])
            .unwrap()
            .matches("https://app.example.test/cb")
            .unwrap();
        let alice_code = CodeHash::from_bytes([0xC1; 32]);
        let alice_grant_id = GrantId::new([0xA2; 16]);
        let alice_grant = Grant::new(
            alice_grant_id,
            Consent::new(
                client_id.clone(),
                alice.id().clone(),
                crate::authorization_details::GrantedPermissions::from_scope(
                    Scope::parse("openid").unwrap(),
                )
                .unwrap(),
                Audience::parse_single("https://api.example.test").unwrap(),
            ),
            alice_code,
            CodeBinding::new(Challenge::parse(&"a".repeat(43)).unwrap(), redirect),
            Timestamp::from_millis(1_000),
            Timestamp::from_millis(60_000),
        );
        block_on(grants.create(alice_grant)).unwrap();
        block_on(grants.redeem(alice_code)).unwrap();
        let alice_at = TokenHash::from_bytes([0xA3; 32]);
        block_on(grants.issue(
            alice_grant_id,
            IssuedTokens::new(
                None,
                alice_at,
                Timestamp::from_millis(60_000),
                Timestamp::from_millis(1_500),
            ),
        ))
        .unwrap();

        let alice_ex_at = TokenHash::from_bytes([0xA4; 32]);
        block_on(
            grants.issue_client_token(ClientTokenGrant::new_non_interactive(
                GrantId::new([0xA5; 16]),
                client_id.clone(),
                TokenSubject::Principal(alice.id().clone()),
                NonInteractiveGrantKind::TokenExchange,
                crate::authorization_details::GrantedPermissions::from_scope(
                    Scope::parse("app:read").unwrap(),
                )
                .unwrap(),
                Audience::parse_single("https://api.example.test").unwrap(),
                alice_ex_at,
                Timestamp::from_millis(1_500),
                Timestamp::from_millis(60_000),
            )),
        )
        .unwrap();

        let bob_ex_at = TokenHash::from_bytes([0xB4; 32]);
        block_on(
            grants.issue_client_token(ClientTokenGrant::new_non_interactive(
                GrantId::new([0xB5; 16]),
                client_id,
                TokenSubject::Principal(bob.id().clone()),
                NonInteractiveGrantKind::TokenExchange,
                crate::authorization_details::GrantedPermissions::from_scope(
                    Scope::parse("app:read").unwrap(),
                )
                .unwrap(),
                Audience::parse_single("https://api.example.test").unwrap(),
                bob_ex_at,
                Timestamp::from_millis(1_500),
                Timestamp::from_millis(60_000),
            )),
        )
        .unwrap();

        // Simulate a transient sessions outage during Alice's deletion:
        // the principal row is deleted, but sessions and grants remain active.
        let down_sessions = FixtureSessions::unavailable();
        let failing_caps = AdminPrincipalsCaps {
            now: Timestamp::from_millis(2_000),
            principals: &store,
            admin: &store,
            totp: &store,
            passkeys: &store,
            sessions: &down_sessions,
            grants: &grants,
        };
        let fault = block_on(delete_principal(&failing_caps, alice.id().clone()))
            .expect_err("sessions outage must fault");
        assert_eq!(fault, Fault::unavailable("sessions"));

        // Retrying delete_principal after recovery observes Deletion::Unknown
        // with an empty audit trail, yet destroys Alice's orphaned sessions and
        // revokes all of Alice's orphaned grants while preserving Bob's.
        let retried = block_on(delete_principal(&caps, alice.id().clone()))
            .expect("retry deletion self-heals");
        assert_eq!(retried.outcome.granted(), Some(Deletion::Unknown));
        assert!(retried.audit.is_empty());
        assert_eq!(
            block_on(sessions.lookup(alice_sess, Timestamp::from_millis(2_000))).unwrap(),
            Recognized::Unknown
        );
        assert!(matches!(
            block_on(sessions.lookup(bob_sess, Timestamp::from_millis(2_000))).unwrap(),
            Recognized::Live(_)
        ));
        assert!(matches!(
            block_on(grants.resolve(alice_at)).unwrap(),
            TokenLookup::Inactive { .. }
        ));
        assert!(matches!(
            block_on(grants.resolve(alice_ex_at)).unwrap(),
            TokenLookup::Inactive { .. }
        ));
        assert!(matches!(
            block_on(grants.resolve(bob_ex_at)).unwrap(),
            TokenLookup::Active(_)
        ));

        // Normal deletion of Bob emits AdminPrincipalDeleted and revokes Bob's state.
        let deleted =
            block_on(delete_principal(&caps, bob.id().clone())).expect("deletion succeeds");
        assert_eq!(deleted.outcome.granted(), Some(Deletion::Deleted));
        assert_eq!(
            deleted.audit.events(),
            &[AuditEvent::admin_principal_deleted(bob.id())]
        );
        assert_eq!(
            block_on(sessions.lookup(bob_sess, Timestamp::from_millis(2_000))).unwrap(),
            Recognized::Unknown
        );
        assert!(matches!(
            block_on(grants.resolve(bob_ex_at)).unwrap(),
            TokenLookup::Inactive { .. }
        ));
    }

    #[test]
    fn admin_token_hash_round_trips_verifies_and_redacts() {
        let hash = AdminTokenHash::from_token_bytes(b"admin-bearer-secret-for-tests-0123456789");
        let encoded = hash.encode_verifier();
        assert!(encoded.starts_with("sha256$"));
        assert_eq!(AdminTokenHash::parse_verifier(&encoded), Ok(hash.clone()));
        assert!(hash.matches(&Secret::new(String::from(
            "admin-bearer-secret-for-tests-0123456789"
        ))));
        assert!(!hash.matches(&Secret::new(String::from("wrong-token"))));
        assert_eq!(format!("{hash:?}"), "AdminTokenHash(<redacted>)");
        assert_eq!(
            AdminTokenHash::parse_verifier("plain$invalid"),
            Err(AdminTokenError::Malformed)
        );
    }

    proptest::proptest! {
        #[test]
        fn put_principal_rejects_unusable_verifiers_before_touching_storage(
            suffix in "[A-Za-z0-9_+/$=,.-]{1,64}",
        ) {
            let candidate = format!("$argon2id$invalid-{suffix}");
            if let Ok(verifier) = CredentialVerifier::parse(&candidate)
                && !carozo_crypto::is_usable_verifier(verifier.expose())
            {
                let store = StubPrincipals::new();
                let sessions = FixtureSessions::new();
                let grants = FixtureGrants::new();
                let caps = AdminPrincipalsCaps {
                    now: Timestamp::from_millis(2_000),
                    principals: &store,
                    admin: &store,
                    totp: &store,
                    passkeys: &store,
                    sessions: &sessions,
                    grants: &grants,
                };
                let principal = Principal::new(
                    PrincipalId::parse("prop-sub").expect("valid id"),
                    PrincipalName::parse("prop-name").expect("valid name"),
                );
                let decision = block_on(put_principal(&caps, principal, Some(verifier)))
                    .expect("unusable verifier returns outcome");
                proptest::prop_assert_eq!(
                    decision.outcome.granted(),
                    Some(PrincipalPutResult::InvalidVerifier)
                );
                proptest::prop_assert!(decision.audit.is_empty());
                proptest::prop_assert_eq!(store.put_calls(), 0);
            }
        }

        #[test]
        fn admin_token_hash_round_trips_and_distinguishes_arbitrary_tokens(
            a in ".{1,128}",
            b in ".{1,128}",
        ) {
            let hash = AdminTokenHash::from_token_bytes(a.as_bytes());
            let encoded = hash.encode_verifier();
            let parsed = AdminTokenHash::parse_verifier(&encoded)
                .expect("encoded admin token verifier must always parse");
            proptest::prop_assert_eq!(parsed, hash.clone());
            proptest::prop_assert!(hash.matches(&Secret::new(a.clone())));
            if a != b {
                proptest::prop_assert!(!hash.matches(&Secret::new(b)));
            }
        }

        #[test]
        fn arbitrary_non_canonical_strings_are_rejected_as_malformed(raw in ".*") {
            if let Ok(parsed) = AdminTokenHash::parse_verifier(&raw) {
                let reencoded = parsed.encode_verifier();
                proptest::prop_assert_eq!(reencoded.as_str(), raw.as_str());
            }
        }
    }
}
