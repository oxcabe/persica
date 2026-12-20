//! In-memory implementations of key, credential, federation, client metadata,
//! and quota capabilities.
//!
//! These implementations answer from values that the constructor receives or
//! from pure cryptographic checks. They open no file and reach no entropy
//! source or wall clock, so tests exercise real signing, verification,
//! federation, client metadata resolution, and quota code without external
//! infrastructure. They are real implementations rather than fakes:
//! [`MemorySigner`] produces a signature that the key set verifies,
//! [`MemoryCredentialCheck`] verifies Argon2id credentials directly, and
//! [`MemoryTrustedIssuers`], [`MemoryExternalKeyDirectory`],
//! [`MemoryClientMetadataResolver`], and [`MemoryQuotaLimiter`] enforce the
//! exact port contracts with lazy async futures.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use carozo::{
    CimdRejectionReason, Client, ClientIdentifier, ClientMetadataResolution,
    ClientMetadataResolver, ClientMetadataUrl, Creation, CredentialCheck, CredentialVerifier,
    Deletion, ExternalIssuerUrl, ExternalKeyDirectory, ExternalKeySet, ExternalKeySource,
    KeyDirectory, KeyFetchMode, KeyId, Lifetime, MAX_LIST_LIMIT, PortFuture, PublicKeySet,
    QuotaLimiter, QuotaOutcome, Secret, Signature, Signer, SigningInput, Timestamp, TrustedIssuer,
    TrustedIssuerAdmin, TrustedIssuerId, TrustedIssuerPutOutcome, TrustedIssuers, Unavailable,
    Verdict,
};
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey, PasswordVerdict, verify_password};

/// The capability name that the signer reports when it holds no named key.
const SIGNER_CAPABILITY: &str = "signer";

/// The capability name reported when external keys cannot be resolved.
const EXTERNAL_KEY_DIRECTORY_CAPABILITY: &str = "external_key_directory";

/// The capability name reported when client metadata cannot be resolved.
const CLIENT_METADATA_CAPABILITY: &str = "client_metadata";

/// The capability name reported when an in-memory lock is poisoned.
const TRUSTED_ISSUERS_CAPABILITY: &str = "trusted_issuers";

/// The capability name reported when an in-memory quota lock is poisoned.
const QUOTA_LIMITER_CAPABILITY: &str = "quota_limiter";

/// Fixed quota window duration in milliseconds (60 seconds).
const QUOTA_WINDOW_MILLIS: i64 = 60_000;

/// The algorithm-specific private key held by [`MemorySigner`].
enum SigningKeyKind {
    /// ECDSA over P-256 with SHA-256 (`ES256`).
    Es256(Es256SigningKey),
    /// Deterministic RFC 8032 `Ed25519` signing key.
    Ed25519(Ed25519SigningKey),
}

impl SigningKeyKind {
    /// Signs `input` with the held private key.
    fn sign(&self, input: &[u8]) -> [u8; 64] {
        match self {
            SigningKeyKind::Es256(key) => key.sign(input),
            SigningKeyKind::Ed25519(key) => key.sign(input),
        }
    }
}

/// A signing capability that holds one key in memory.
///
/// # Security invariant
///
/// The private key is held by [`Es256SigningKey`] or [`Ed25519SigningKey`],
/// each of which renders no key byte in its debug form and erases its secret
/// material on drop. The value signs with the identifier that it received and
/// refuses every other identifier, so a test that holds the value cannot obtain
/// a signature under a key that the value does not own. The signature is the
/// real ES256 or Ed25519 form and not a fixture byte string, so a caller that
/// verifies it exercises the published key.
pub struct MemorySigner {
    /// The identifier that this capability signs with.
    active: KeyId,
    /// The key that signs.
    key: SigningKeyKind,
}

impl MemorySigner {
    /// Creates a signing capability for one active `ES256` key.
    ///
    /// # Security invariant
    ///
    /// The identifier is the accepted value and the key is the caller's key, so
    /// the capability signs with exactly the pair that the caller supplied and
    /// never with a key that it generated.
    #[must_use]
    pub fn new(active: KeyId, key: Es256SigningKey) -> MemorySigner {
        MemorySigner {
            active,
            key: SigningKeyKind::Es256(key),
        }
    }

    /// Creates a signing capability for one active `Ed25519` key.
    ///
    /// # Security invariant
    ///
    /// The identifier is the accepted value and the key is the caller's key, so
    /// the capability signs with exactly the pair that the caller supplied and
    /// never with a key that it generated.
    #[must_use]
    pub fn ed25519(active: KeyId, key: Ed25519SigningKey) -> MemorySigner {
        MemorySigner {
            active,
            key: SigningKeyKind::Ed25519(key),
        }
    }

    /// Returns the identifier that this capability signs with.
    ///
    /// # Security invariant
    ///
    /// The value is the identifier that [`Signer::sign`] accepts, so a test
    /// that compares against it compares against the signing key.
    #[must_use]
    pub const fn active(&self) -> &KeyId {
        &self.active
    }
}

impl Signer for MemorySigner {
    /// Signs the input with the held key.
    ///
    /// # Security invariant
    ///
    /// The signature covers the exact bytes of the input and never a
    /// re-serialization. Key selection and signing run lazily when the returned
    /// future is polled. An identifier other than the active one reports
    /// [`Unavailable`] with a capability name of `signer`, so a caller cannot
    /// mistake a missing key for a signature, and the method never panics
    /// whatever identifier arrives.
    fn sign(&self, key: KeyId, input: SigningInput) -> PortFuture<'_, Signature> {
        Box::pin(async move {
            if key != self.active {
                return Err(Unavailable::new(SIGNER_CAPABILITY));
            }
            let signature = self.key.sign(input.as_bytes());
            Ok(Signature::from_bytes(signature))
        })
    }
}

/// A key directory that holds one key set in memory.
///
/// # Security invariant
///
/// The set carries public material only, and the value returns the same set on
/// every call, so a test that reads it twice compares one publication with
/// itself. The constructor refuses an empty set and a duplicate identifier
/// through [`PublicKeySet`], so the capability can never publish a document
/// that a client cannot verify with.
pub struct MemoryKeyDirectory {
    /// The set that this directory publishes.
    set: PublicKeySet,
}

impl MemoryKeyDirectory {
    /// Creates a directory that publishes `set`.
    ///
    /// # Security invariant
    ///
    /// The set is the value that the caller built, so the published document
    /// carries exactly the keys that the caller supplied and no key that the
    /// directory generated.
    #[must_use]
    pub fn new(set: PublicKeySet) -> MemoryKeyDirectory {
        MemoryKeyDirectory { set }
    }

    /// Returns the set that this directory publishes.
    ///
    /// # Security invariant
    ///
    /// The value is the same set that [`KeyDirectory::keys`] reports, so a test
    /// can compare a published key against the value that it supplied.
    #[must_use]
    pub const fn publication(&self) -> &PublicKeySet {
        &self.set
    }
}

impl KeyDirectory for MemoryKeyDirectory {
    /// Returns the held key set.
    ///
    /// # Security invariant
    ///
    /// The set is a copy of the value that the constructor received, so this
    /// method performs no file read and cannot disclose a private member. Every
    /// call returns the same keys in the same publication order.
    fn keys(&self) -> PortFuture<'_, PublicKeySet> {
        let keys = self.set.clone();
        Box::pin(async move { Ok(keys) })
    }
}

/// A credential checker that verifies Argon2id credentials in memory.
///
/// # Security Invariant
///
/// This implementation delegates verification to [`carozo_crypto::verify_password`]
/// and returns one closed [`Verdict`]. It logs no verifier and no password, and
/// it never reads a clock, a file, or an entropy source.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryCredentialCheck;

impl MemoryCredentialCheck {
    /// Creates an in-memory credential checker.
    ///
    /// # Security Invariant
    ///
    /// This checker holds no secret state and no ambient authority.
    #[must_use]
    pub const fn new() -> MemoryCredentialCheck {
        MemoryCredentialCheck
    }
}

impl CredentialCheck for MemoryCredentialCheck {
    /// Checks one password against one stored Argon2id verifier.
    ///
    /// # Security Invariant
    ///
    /// The comparison runs over the full verifier and password in constant time
    /// through [`carozo_crypto::verify_password`], and the returned [`Verdict`]
    /// carries no password bytes and no verifier material.
    fn check(
        &self,
        verifier: CredentialVerifier,
        password: Secret<String>,
    ) -> PortFuture<'_, Verdict> {
        Box::pin(async move {
            let verdict = match verify_password(verifier.expose(), password.expose().as_bytes()) {
                PasswordVerdict::Matched => Verdict::Matched,
                PasswordVerdict::Rejected => Verdict::Rejected,
                PasswordVerdict::Unusable => Verdict::Unusable,
            };
            Ok(verdict)
        })
    }
}

/// An in-memory store for external federated [`TrustedIssuer`] policies.
///
/// Implements both [`TrustedIssuers`] and [`TrustedIssuerAdmin`] with lazy
/// futures and atomic uniqueness enforcement on both [`TrustedIssuerId`] and
/// [`ExternalIssuerUrl`].
///
/// # Security Invariant
///
/// All state reads and writes execute inside the returned future upon polling,
/// so dropping an unpolled future commits zero mutations. Both issuer
/// identifiers and issuer URLs remain globally unique across concurrent calls.
#[derive(Debug, Default)]
pub struct MemoryTrustedIssuers {
    issuers: Mutex<BTreeMap<TrustedIssuerId, TrustedIssuer>>,
}

impl MemoryTrustedIssuers {
    /// Creates an empty in-memory trusted issuer store.
    ///
    /// # Security Invariant
    ///
    /// Starts with zero trusted external issuers so federation remains closed
    /// until policies are registered explicitly.
    #[must_use]
    pub fn new() -> MemoryTrustedIssuers {
        MemoryTrustedIssuers {
            issuers: Mutex::new(BTreeMap::new()),
        }
    }

    /// Creates an in-memory store pre-populated with `issuers`.
    ///
    /// # Security Invariant
    ///
    /// Rejects duplicate identifiers or duplicate issuer URLs in `issuers` so
    /// test fixtures cannot bypass uniqueness invariants.
    ///
    /// # Panics
    ///
    /// Panics when two entries in `issuers` share an identifier or an issuer
    /// URL.
    #[must_use]
    pub fn with_issuers(issuers: Vec<TrustedIssuer>) -> MemoryTrustedIssuers {
        let mut map: BTreeMap<TrustedIssuerId, TrustedIssuer> = BTreeMap::new();
        for issuer in issuers {
            assert!(
                !map.contains_key(issuer.id()),
                "duplicate trusted issuer identifier in test fixture"
            );
            assert!(
                !map.values()
                    .any(|existing| existing.issuer_url() == issuer.issuer_url()),
                "duplicate trusted issuer URL in test fixture"
            );
            map.insert(issuer.id().clone(), issuer);
        }
        MemoryTrustedIssuers {
            issuers: Mutex::new(map),
        }
    }
}

impl TrustedIssuers for MemoryTrustedIssuers {
    fn find_by_issuer(&self, issuer: ExternalIssuerUrl) -> PortFuture<'_, Option<TrustedIssuer>> {
        Box::pin(async move {
            let guard = self
                .issuers
                .lock()
                .map_err(|_| Unavailable::new(TRUSTED_ISSUERS_CAPABILITY))?;
            Ok(guard
                .values()
                .find(|entry| entry.issuer_url() == &issuer)
                .cloned())
        })
    }

    fn find_by_id(&self, id: TrustedIssuerId) -> PortFuture<'_, Option<TrustedIssuer>> {
        Box::pin(async move {
            let guard = self
                .issuers
                .lock()
                .map_err(|_| Unavailable::new(TRUSTED_ISSUERS_CAPABILITY))?;
            Ok(guard.get(&id).cloned())
        })
    }
}

impl TrustedIssuerAdmin for MemoryTrustedIssuers {
    fn register(&self, issuer: TrustedIssuer, _now: Timestamp) -> PortFuture<'_, Creation> {
        Box::pin(async move {
            let mut guard = self
                .issuers
                .lock()
                .map_err(|_| Unavailable::new(TRUSTED_ISSUERS_CAPABILITY))?;
            if guard.contains_key(issuer.id())
                || guard
                    .values()
                    .any(|existing| existing.issuer_url() == issuer.issuer_url())
            {
                return Ok(Creation::Duplicate);
            }
            guard.insert(issuer.id().clone(), issuer);
            Ok(Creation::Created)
        })
    }

    fn put(
        &self,
        issuer: TrustedIssuer,
        _now: Timestamp,
    ) -> PortFuture<'_, TrustedIssuerPutOutcome> {
        Box::pin(async move {
            let mut guard = self
                .issuers
                .lock()
                .map_err(|_| Unavailable::new(TRUSTED_ISSUERS_CAPABILITY))?;
            if guard.iter().any(|(existing_id, existing)| {
                existing_id != issuer.id() && existing.issuer_url() == issuer.issuer_url()
            }) {
                return Ok(TrustedIssuerPutOutcome::IssuerUrlConflict);
            }
            let outcome = match guard.insert(issuer.id().clone(), issuer) {
                None => TrustedIssuerPutOutcome::Created,
                Some(_) => TrustedIssuerPutOutcome::Updated,
            };
            Ok(outcome)
        })
    }

    fn delete(&self, id: TrustedIssuerId) -> PortFuture<'_, Deletion> {
        Box::pin(async move {
            let mut guard = self
                .issuers
                .lock()
                .map_err(|_| Unavailable::new(TRUSTED_ISSUERS_CAPABILITY))?;
            if guard.remove(&id).is_some() {
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }

    fn list(
        &self,
        after: Option<TrustedIssuerId>,
        limit: u16,
    ) -> PortFuture<'_, Vec<TrustedIssuer>> {
        Box::pin(async move {
            let guard = self
                .issuers
                .lock()
                .map_err(|_| Unavailable::new(TRUSTED_ISSUERS_CAPABILITY))?;
            let bounded = usize::from(limit.clamp(1, MAX_LIST_LIMIT));
            let page = guard
                .iter()
                .filter(|(id, _)| after.as_ref().is_none_or(|cursor| *id > cursor))
                .take(bounded)
                .map(|(_, issuer)| issuer.clone())
                .collect();
            Ok(page)
        })
    }
}

/// Internal state held by [`MemoryExternalKeyDirectory`].
#[derive(Debug, Default)]
struct ExternalKeyDirectoryState {
    cached: BTreeMap<TrustedIssuerId, ExternalKeySet>,
    refreshed: BTreeMap<TrustedIssuerId, ExternalKeySet>,
    refresh_calls: usize,
}

/// An in-memory [`ExternalKeyDirectory`] capability for deterministic tests.
///
/// Serves configured cached and refreshed [`ExternalKeySet`] values per
/// [`TrustedIssuerId`], falls back to inline [`ExternalKeySource::StaticKeys`]
/// when no override is configured, and counts [`KeyFetchMode::RefreshOnUnknownKey`]
/// invocations.
///
/// # Security Invariant
///
/// Performs no network IO and returns only validated public verification keys
/// inside [`ExternalKeySet`]. Missing issuers report [`Unavailable`] with
/// capability name `external_key_directory`.
#[derive(Debug, Default)]
pub struct MemoryExternalKeyDirectory {
    state: Mutex<ExternalKeyDirectoryState>,
}

impl MemoryExternalKeyDirectory {
    /// Creates an empty in-memory external key directory.
    ///
    /// # Security Invariant
    ///
    /// Holds no pre-configured external keys and performs zero network calls.
    #[must_use]
    pub fn new() -> MemoryExternalKeyDirectory {
        MemoryExternalKeyDirectory {
            state: Mutex::new(ExternalKeyDirectoryState::default()),
        }
    }

    /// Registers the cached [`ExternalKeySet`] served for `id`.
    ///
    /// # Security Invariant
    ///
    /// Stores public verification material only inside [`ExternalKeySet`].
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    pub fn insert_cached(&self, id: TrustedIssuerId, keys: ExternalKeySet) {
        self.state
            .lock()
            .expect("external key directory mutex is not poisoned")
            .cached
            .insert(id, keys);
    }

    /// Registers the replacement [`ExternalKeySet`] served for `id` when a
    /// caller requests [`KeyFetchMode::RefreshOnUnknownKey`].
    ///
    /// # Security Invariant
    ///
    /// Stores public verification material only inside [`ExternalKeySet`].
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    pub fn insert_refreshed(&self, id: TrustedIssuerId, keys: ExternalKeySet) {
        self.state
            .lock()
            .expect("external key directory mutex is not poisoned")
            .refreshed
            .insert(id, keys);
    }

    /// Returns the number of [`KeyFetchMode::RefreshOnUnknownKey`] calls
    /// executed by polled futures.
    ///
    /// # Security Invariant
    ///
    /// Enables tests to assert that unknown-key refresh runs at most once per
    /// assertion verification.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    #[must_use]
    pub fn refresh_calls(&self) -> usize {
        self.state
            .lock()
            .expect("external key directory mutex is not poisoned")
            .refresh_calls
    }
}

impl ExternalKeyDirectory for MemoryExternalKeyDirectory {
    fn keys_for_issuer(
        &self,
        issuer: TrustedIssuer,
        mode: KeyFetchMode,
        _now: Timestamp,
    ) -> PortFuture<'_, ExternalKeySet> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| Unavailable::new(EXTERNAL_KEY_DIRECTORY_CAPABILITY))?;
            let configured = match mode {
                KeyFetchMode::Cached => guard.cached.get(issuer.id()).cloned(),
                KeyFetchMode::RefreshOnUnknownKey => {
                    guard.refresh_calls += 1;
                    guard
                        .refreshed
                        .get(issuer.id())
                        .or_else(|| guard.cached.get(issuer.id()))
                        .cloned()
                }
            };
            if let Some(keys) = configured {
                return Ok(keys);
            }
            if let ExternalKeySource::StaticKeys(keys) = issuer.key_source() {
                return Ok(keys.clone());
            }
            Err(Unavailable::new(EXTERNAL_KEY_DIRECTORY_CAPABILITY))
        })
    }
}

/// Internal state held by [`MemoryClientMetadataResolver`].
#[derive(Debug)]
struct ClientMetadataResolverState {
    entries: HashMap<ClientMetadataUrl, ClientMetadataResolution>,
    default_resolution: ClientMetadataResolution,
    resolve_calls: usize,
}

/// An in-memory [`ClientMetadataResolver`] capability for deterministic tests.
///
/// Serves pre-seeded [`ClientMetadataResolution`] entries keyed by exact
/// [`ClientMetadataUrl`] and falls back to a configured default resolution
/// ([`ClientMetadataResolution::NotFound`] or
/// [`ClientMetadataResolution::Rejected`] with [`CimdRejectionReason::Disabled`]).
///
/// # Security Invariant
///
/// Performs zero network IO, evaluates lookups lazily when the returned future
/// is polled, and never alters or fabricates a [`Client`] outside caller-seeded
/// entries. Dropping an unpolled future performs zero resolution work.
#[derive(Debug)]
pub struct MemoryClientMetadataResolver {
    state: Mutex<ClientMetadataResolverState>,
}

impl Default for MemoryClientMetadataResolver {
    fn default() -> MemoryClientMetadataResolver {
        MemoryClientMetadataResolver::new()
    }
}

impl MemoryClientMetadataResolver {
    /// Creates an empty resolver whose default outcome for unseeded URLs is
    /// [`ClientMetadataResolution::NotFound`].
    ///
    /// # Security Invariant
    ///
    /// Performs zero network IO and refuses unseeded metadata URLs with
    /// [`ClientMetadataResolution::NotFound`].
    #[must_use]
    pub fn new() -> MemoryClientMetadataResolver {
        MemoryClientMetadataResolver::with_default(ClientMetadataResolution::NotFound)
    }

    /// Creates an empty resolver whose default outcome for unseeded URLs is
    /// [`ClientMetadataResolution::Rejected`] with
    /// [`CimdRejectionReason::Disabled`].
    ///
    /// # Security Invariant
    ///
    /// Matches fail-closed deployment defaults when dynamic client metadata
    /// resolution is disabled.
    #[must_use]
    pub fn disabled() -> MemoryClientMetadataResolver {
        MemoryClientMetadataResolver::with_default(ClientMetadataResolution::Rejected(
            CimdRejectionReason::Disabled,
        ))
    }

    /// Creates an empty resolver returning `default_resolution` for unseeded
    /// URLs.
    ///
    /// # Security Invariant
    ///
    /// Performs zero network IO and returns only the configured default or
    /// explicitly pre-seeded entries.
    #[must_use]
    pub fn with_default(
        default_resolution: ClientMetadataResolution,
    ) -> MemoryClientMetadataResolver {
        MemoryClientMetadataResolver {
            state: Mutex::new(ClientMetadataResolverState {
                entries: HashMap::new(),
                default_resolution,
                resolve_calls: 0,
            }),
        }
    }

    /// Pre-seeds a [`ClientMetadataResolution`] outcome for `url`.
    ///
    /// # Security Invariant
    ///
    /// Stores the caller-supplied resolution under the exact parsed
    /// [`ClientMetadataUrl`].
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    pub fn insert(&self, url: ClientMetadataUrl, resolution: ClientMetadataResolution) {
        self.state
            .lock()
            .expect("client metadata resolver mutex is not poisoned")
            .entries
            .insert(url, resolution);
    }

    /// Pre-seeds a resolved [`Client`] entry for `url`.
    ///
    /// # Security Invariant
    ///
    /// Wraps `client` in [`ClientMetadataResolution::Resolved`] under the exact
    /// parsed [`ClientMetadataUrl`].
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    pub fn insert_client(&self, url: ClientMetadataUrl, client: Client) {
        self.insert(url, ClientMetadataResolution::Resolved(Box::new(client)));
    }

    /// Removes a pre-seeded entry for `url`, returning the previous resolution
    /// when present.
    ///
    /// # Security Invariant
    ///
    /// Removes only the exact [`ClientMetadataUrl`] entry so subsequent
    /// resolutions fall back to the configured default outcome.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    #[must_use]
    pub fn remove(&self, url: &ClientMetadataUrl) -> Option<ClientMetadataResolution> {
        self.state
            .lock()
            .expect("client metadata resolver mutex is not poisoned")
            .entries
            .remove(url)
    }

    /// Returns the number of [`ClientMetadataResolver::resolve`] futures that
    /// were polled.
    ///
    /// # Security Invariant
    ///
    /// Counts only polled futures so tests can verify lazy deferral and
    /// bounded resolution counts.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    #[must_use]
    pub fn resolve_calls(&self) -> usize {
        self.state
            .lock()
            .expect("client metadata resolver mutex is not poisoned")
            .resolve_calls
    }
}

impl ClientMetadataResolver for MemoryClientMetadataResolver {
    fn resolve(
        &self,
        url: ClientMetadataUrl,
        _now: Timestamp,
    ) -> PortFuture<'_, ClientMetadataResolution> {
        Box::pin(async move {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| Unavailable::new(CLIENT_METADATA_CAPABILITY))?;
            guard.resolve_calls += 1;
            let resolution = guard
                .entries
                .get(&url)
                .cloned()
                .unwrap_or_else(|| guard.default_resolution.clone());
            Ok(resolution)
        })
    }
}

/// Fixed-window state for one client inside [`MemoryQuotaLimiter`].
#[derive(Clone, Copy, Debug)]
struct QuotaWindow {
    window_start_ms: i64,
    count: u32,
}

/// An in-memory post-authentication [`QuotaLimiter`] capability.
///
/// Enforces an atomic fixed 60-second issuance quota window per
/// [`ClientIdentifier`] driven strictly by caller-supplied [`Timestamp`]
/// values.
///
/// # Security Invariant
///
/// All counter checks and updates execute atomically inside the returned future
/// when polled, so dropping an unpolled future consumes zero quota budget and
/// concurrent callers cannot exceed `limit_per_minute` within one 60-second
/// window. Stepping `now` backwards while a window remains active never resets
/// the counter.
#[derive(Debug, Default)]
pub struct MemoryQuotaLimiter {
    windows: Mutex<HashMap<ClientIdentifier, QuotaWindow>>,
}

impl MemoryQuotaLimiter {
    /// Creates an empty in-memory quota limiter.
    ///
    /// # Security Invariant
    ///
    /// Holds no ambient clock authority and isolates counters per
    /// [`ClientIdentifier`].
    #[must_use]
    pub fn new() -> MemoryQuotaLimiter {
        MemoryQuotaLimiter {
            windows: Mutex::new(HashMap::new()),
        }
    }
}

impl QuotaLimiter for MemoryQuotaLimiter {
    fn check_token_issuance(
        &self,
        client: ClientIdentifier,
        limit_per_minute: u32,
        now: Timestamp,
    ) -> PortFuture<'_, QuotaOutcome> {
        Box::pin(async move {
            if limit_per_minute == 0 {
                return Ok(QuotaOutcome::Exceeded {
                    retry_after: Lifetime::from_millis(QUOTA_WINDOW_MILLIS as u64),
                });
            }
            let mut guard = self
                .windows
                .lock()
                .map_err(|_| Unavailable::new(QUOTA_LIMITER_CAPABILITY))?;
            let now_ms = now.as_millis();
            if let Some(window) = guard.get_mut(&client) {
                let window_end_ms = window.window_start_ms.saturating_add(QUOTA_WINDOW_MILLIS);
                if now_ms < window_end_ms {
                    if window.count < limit_per_minute {
                        window.count += 1;
                        return Ok(QuotaOutcome::Permitted);
                    }
                    let remaining_ms = window_end_ms.saturating_sub(now_ms).max(1) as u64;
                    return Ok(QuotaOutcome::Exceeded {
                        retry_after: Lifetime::from_millis(remaining_ms),
                    });
                }
            }
            guard.insert(
                client,
                QuotaWindow {
                    window_start_ms: now_ms,
                    count: 1,
                },
            );
            Ok(QuotaOutcome::Permitted)
        })
    }
}

#[cfg(test)]
mod tests {
    use carozo::{
        Audience, CimdPolicy, CimdRejectionReason, ClientMetadataResolution, ClientMetadataUrl,
        ExternalAlgorithm, ExternalAllowedGrants, ExternalIssuerUrl, ExternalKeyMaterial,
        ExternalKeySet, ExternalKeySource, ExternalPublicKey, ExternalReplayPolicy,
        HttpsEndpointUrl, KeyId, Lifetime, PublicKeyMaterial, Scope, SubjectMatchRule, Timestamp,
        TrustedIssuer, TrustedIssuerId, TrustedIssuerSpec, parse_metadata_document,
    };
    use carozo_crypto::Es256SigningKey;

    use crate::conformance;
    use crate::memory::{
        MemoryClientMetadataResolver, MemoryExternalKeyDirectory, MemoryQuotaLimiter,
        MemoryTrustedIssuers,
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn memory_trusted_issuers_passes_conformance() {
        let store = MemoryTrustedIssuers::new();
        conformance::trusted_issuers(&store, &store, Timestamp::from_millis(1_700_000_000_000))
            .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn memory_external_key_directory_passes_conformance() {
        let directory = MemoryExternalKeyDirectory::new();
        let id = TrustedIssuerId::parse("k8s-conformance").expect("valid issuer id");
        let issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: id.clone(),
            issuer_url: ExternalIssuerUrl::parse("https://k8s.conformance.example.test")
                .expect("valid issuer URL"),
            key_source: ExternalKeySource::JwksUri(
                HttpsEndpointUrl::parse("https://k8s.conformance.example.test/jwks")
                    .expect("valid JWKS URI"),
            ),
            allowed_algorithms: vec![ExternalAlgorithm::Es256],
            accepted_audiences: Vec::new(),
            allowed_grants: ExternalAllowedGrants::both(),
            allowed_scopes: Scope::parse("workloads:read").expect("valid scope"),
            subject_rules: vec![SubjectMatchRule::any()],
            replay_policy: ExternalReplayPolicy::RequireUniqueJti,
            max_token_age: Lifetime::from_millis(300_000),
            enabled: true,
        })
        .expect("valid trusted issuer");

        let cached_key = Es256SigningKey::from_scalar([0x41; 32]).expect("valid scalar");
        let (cx, cy) = cached_key.public_key().coordinates();
        let cached_set = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("k1").expect("valid kid")),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(cx, cy).expect("valid P-256")),
                None,
                None,
            )
            .expect("valid key"),
        ])
        .expect("valid cached key set");

        let refreshed_key = Es256SigningKey::from_scalar([0x42; 32]).expect("valid scalar");
        let (rx, ry) = refreshed_key.public_key().coordinates();
        let refreshed_set = ExternalKeySet::new(vec![
            ExternalPublicKey::new(
                Some(KeyId::parse("k2").expect("valid kid")),
                Some(ExternalAlgorithm::Es256),
                ExternalKeyMaterial::Native(PublicKeyMaterial::p256(rx, ry).expect("valid P-256")),
                None,
                None,
            )
            .expect("valid key"),
        ])
        .expect("valid refreshed key set");

        directory.insert_cached(id.clone(), cached_set);
        directory.insert_refreshed(id, refreshed_set);

        conformance::external_key_directory(&directory, &issuer).await;
        assert_eq!(directory.refresh_calls(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn memory_client_metadata_resolver_passes_conformance() {
        let now = Timestamp::from_millis(1_700_000_000_000);
        let resolved_url =
            ClientMetadataUrl::parse("https://agent.conformance.example.test/oauth/client.json")
                .expect("valid metadata URL");
        let not_found_url =
            ClientMetadataUrl::parse("https://agent.conformance.example.test/oauth/missing.json")
                .expect("valid metadata URL");
        let rejected_url =
            ClientMetadataUrl::parse("https://agent.conformance.example.test/oauth/rejected.json")
                .expect("valid metadata URL");
        let policy = CimdPolicy::new(
            Audience::parse(&["https://mcp.example.test"]).expect("valid audience"),
            Scope::parse("openid mcp:read").expect("valid scope"),
        );
        let doc = r#"{
            "client_id": "https://agent.conformance.example.test/oauth/client.json",
            "redirect_uris": ["http://127.0.0.1:42100/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "openid mcp:read"
        }"#;
        let client = parse_metadata_document(&resolved_url, doc.as_bytes(), &policy, now)
            .expect("valid CIMD document");

        let resolver = MemoryClientMetadataResolver::new();
        resolver.insert_client(resolved_url.clone(), client.clone());
        resolver.insert(
            rejected_url.clone(),
            ClientMetadataResolution::Rejected(CimdRejectionReason::ForbiddenSecret),
        );

        conformance::client_metadata_resolver(
            &resolver,
            &resolved_url,
            &client,
            &not_found_url,
            &rejected_url,
            CimdRejectionReason::ForbiddenSecret,
            now,
        )
        .await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn memory_quota_limiter_passes_conformance() {
        let limiter = MemoryQuotaLimiter::new();
        conformance::quota_limiter(&limiter, Timestamp::from_millis(1_700_000_000_000)).await;
    }
}
