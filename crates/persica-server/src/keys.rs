//! The key adapter: mode-checked private key files and an atomic published key ring.
//!
//! The adapter owns every key file read. It opens each file that the
//! configuration names (`keys.active` and optional `keys.verify_only`), checks
//! the file mode, parses the PKCS#8 `P-256`, `Ed25519`, `P-384`, or RFC 9881
//! `ML-DSA` document with [`carozo_crypto`], derives the public keys, enforces
//! [`KeyRing`] lifecycle and retention invariants, and publishes an atomic
//! snapshot of the rendered key set. The core and the cryptographic crate
//! receive values and reach no file.
//!
//! # Security invariant
//!
//! The adapter refuses a private key file whose mode grants any group or world
//! permission, and it refuses to serve a key that it cannot check the mode of.
//! It refuses the committed development fixture unless the operator sets
//! `keys.accept_fixture_key`, deciding by the RFC 7638 thumbprint rather than
//! by the path. The mode rule is waived only for that one fixture key and only
//! when the opt-in is enabled. During reloads, every new key file is validated
//! and every retention deadline is checked against [`KeyRing`] before swapping
//! the live snapshot, so a rejected reload never disturbs in-flight signing or
//! published verification keys.

use core::fmt;
use core::time::Duration;
use std::collections::HashSet;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use bytes::Bytes;
use carozo::{
    ActiveSigningKey, Algorithm, KeyDirectory, KeyEntry, KeyId, KeyRing, KeyRingError, KeyStatus,
    Lifetime, PortFuture, PublicKey, PublicKeySet, Signature, Signer, SigningInput, Timestamp,
    Unavailable,
};
use carozo_crypto::MlDsaVariant;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::composition::system_clock;
use crate::config::KeysConfig;
use crate::file_mode::{
    LoadedSigningKey, ModeRefusal, PrivateKeyError, ReadError, load_signing_key,
};

/// The RFC 7638 thumbprint of the committed development signing fixture key.
///
/// A test recomputes this value from `fixtures/keys/es256-fixture.pem`, so
/// replacing the file fails the test suite until this constant follows it.
///
/// # Security invariant
///
/// This value is the digest of a public key, so it discloses no private
/// material. It identifies the development fixture key and authenticates
/// nothing.
pub const FIXTURE_THUMBPRINT: &str = "4jDhvRcwTVeYWd5Pjua_aIgr9yjSalPtQejD_11TkQM";

/// One active signer plus at most sixteen staged or retained public keys.
pub(crate) const MAX_PUBLISHED_KEYS: usize = 17;

/// The capability name that the signer reports when it holds no named key.
const SIGNER_CAPABILITY: &str = "signer";

/// Maximum number of concurrent CPU-bound `ML-DSA` signing operations admitted
/// onto the blocking thread pool per [`FileKeys`] instance.
pub const MAX_CONCURRENT_MLDSA_SIGNS: usize = 16;

/// Maximum time an `ML-DSA` signing request waits for a concurrency permit
/// before failing closed with [`Unavailable`].
const MLDSA_SIGN_PERMIT_TIMEOUT: Duration = Duration::from_secs(2);

/// The suffix of a key file, which follows the key identifier.
const KEY_FILE_SUFFIX: &str = ".pem";

/// Conservative default retention window applied to startup `verify_only` keys
/// when callers invoke [`FileKeys::load`] without an explicit policy lifetime
/// (24 hours).
const DEFAULT_STARTUP_VERIFY_ONLY_RETENTION: Lifetime = Lifetime::from_millis(86_400_000);

/// Loaded private and derived public key material for one signing key.
struct SigningMaterial(LoadedSigningKey);

impl SigningMaterial {
    /// Wraps a validated file loader result as signing material.
    fn from_loaded(loaded: LoadedSigningKey) -> SigningMaterial {
        SigningMaterial(loaded)
    }

    /// Returns the JWS algorithm identifier for this key.
    const fn algorithm(&self) -> Algorithm {
        match &self.0 {
            LoadedSigningKey::Es256 { .. } => Algorithm::Es256,
            LoadedSigningKey::Ed25519 { .. } => Algorithm::Ed25519,
            LoadedSigningKey::Es384 { .. } => Algorithm::Es384,
            LoadedSigningKey::MlDsa { public, .. } => match public.variant() {
                MlDsaVariant::MlDsa44 => Algorithm::MlDsa44,
                MlDsaVariant::MlDsa65 => Algorithm::MlDsa65,
                MlDsaVariant::MlDsa87 => Algorithm::MlDsa87,
            },
        }
    }

    /// Reports whether signing uses CPU-bound ML-DSA rejection sampling that
    /// should offload from async worker threads.
    const fn is_ml_dsa(&self) -> bool {
        matches!(&self.0, LoadedSigningKey::MlDsa { .. })
    }

    /// Produces a raw JWS [`Signature`] over `input`.
    ///
    /// Uses deterministic RFC 6979 / RFC 8032 signing for classical keys and
    /// FIPS 204 default hedged signing with fresh OS randomness for `ML-DSA`.
    fn sign(&self, input: &[u8]) -> Result<Signature, Unavailable> {
        match &self.0 {
            LoadedSigningKey::Es256 { signing, .. } => {
                Ok(Signature::from_bytes(signing.sign(input)))
            }
            LoadedSigningKey::Ed25519 { signing, .. } => {
                Ok(Signature::from_bytes(signing.sign(input)))
            }
            LoadedSigningKey::Es384 { signing, .. } => {
                Ok(Signature::from_es384(signing.sign(input)))
            }
            LoadedSigningKey::MlDsa { signing, .. } => {
                let mut rnd = Zeroizing::new([0_u8; 32]);
                getrandom::fill(&mut *rnd).map_err(|_| Unavailable::new(SIGNER_CAPABILITY))?;
                let raw = signing.sign_hedged(input, &rnd);
                Ok(Signature::from_slice_for(self.algorithm(), &raw)
                    .expect("ML-DSA signer always produces exact parameter-set signature width"))
            }
        }
    }

    /// Builds the public-only [`PublicKey`] value for publication.
    fn to_public_key(&self, kid: KeyId) -> PublicKey {
        match &self.0 {
            LoadedSigningKey::Es256 { public, .. } => {
                let (x, y) = public.coordinates();
                PublicKey::es256(kid, x, y)
                    .expect("validated P-256 signing key derives a valid curve point")
            }
            LoadedSigningKey::Ed25519 { public, .. } => PublicKey::ed25519(kid, public.as_bytes())
                .expect("validated Ed25519 signing key derives a valid public key"),
            LoadedSigningKey::Es384 { public, .. } => {
                let (x, y) = public.coordinates();
                PublicKey::es384(kid, x, y)
                    .expect("validated P-384 signing key derives a valid curve point")
            }
            LoadedSigningKey::MlDsa { public, .. } => {
                PublicKey::ml_dsa(kid, self.algorithm(), public.as_bytes())
                    .expect("validated ML-DSA signing key derives a valid public key")
            }
        }
    }

    /// Returns the RFC 7638 or RFC 9964 JWK thumbprint of the public key.
    fn thumbprint(&self) -> String {
        match &self.0 {
            LoadedSigningKey::Es256 { public, .. } => public.thumbprint(),
            LoadedSigningKey::Ed25519 { public, .. } => public.thumbprint(),
            LoadedSigningKey::Es384 { public, .. } => public.thumbprint(),
            LoadedSigningKey::MlDsa { public, .. } => public.thumbprint(),
        }
    }
}

impl fmt::Debug for SigningMaterial {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SigningMaterial")
            .field("algorithm", &self.algorithm().name())
            .finish_non_exhaustive()
    }
}

/// Immutable atomic snapshot of the live signing keys, lifecycle ring, and
/// rendered JWKS document.
#[derive(Debug)]
struct KeyRingSnapshot {
    /// Active signing key identifier and algorithm.
    active: ActiveSigningKey,
    /// Lifecycle ring tracking active, staged, verify-only, and retired keys.
    ring: KeyRing,
    /// Local signers for active and staged keys. In memory mode this also
    /// includes retained keys that can be promoted again.
    signers: Vec<(KeyId, Arc<SigningMaterial>)>,
    /// Published public key set derived from `ring`.
    set: PublicKeySet,
    /// Pre-rendered JWKS JSON bytes matching `set`.
    jwks: KeySetBody,
}

/// Atomic read-only snapshot of the active signing key identifier and all
/// lifecycle key-ring entries captured under one read lock.
///
/// # Security invariant
///
/// Carries public key identifiers, public key metadata, and lifecycle
/// timestamps only, never private key material. Both fields come from the same
/// key-ring generation so administrative listings never observe a torn active
/// key identifier paired with a different ring snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileKeysSnapshot {
    active: KeyId,
    entries: Vec<KeyEntry>,
}

impl FileKeysSnapshot {
    /// Returns the active signing key identifier in this snapshot.
    #[must_use]
    pub fn active(&self) -> &KeyId {
        &self.active
    }

    /// Returns all lifecycle key-ring entries in this snapshot.
    #[must_use]
    pub fn entries(&self) -> &[KeyEntry] {
        &self.entries
    }
}

/// Signing key files loaded and validated off the async runtime before
/// computing a key-ring reload transition.
pub(crate) struct LoadedReloadFiles {
    active: ActiveSigningKey,
    signers: Vec<(KeyId, Arc<SigningMaterial>)>,
}

/// One staged signing key file loaded and validated off the async runtime
/// before computing a staging transition.
pub(crate) struct LoadedStageFile {
    kid: KeyId,
    material: Arc<SigningMaterial>,
}

/// Reads, mode-checks, and parses every key file referenced by `config` for a
/// live reload.
///
/// Intended to run on a blocking thread pool before acquiring `publish_lock`.
pub(crate) fn load_reload_files(config: &KeysConfig) -> Result<LoadedReloadFiles, ReloadError> {
    let mut signers: Vec<(KeyId, Arc<SigningMaterial>)> =
        Vec::with_capacity(1 + config.verify_only().len());

    let active_id = config.active().clone();
    let active_material = load_one(config.directory(), &active_id, config.accept_fixture_key())
        .map_err(ReloadError::Key)?;
    let active = ActiveSigningKey::new(active_id.clone(), active_material.algorithm());
    signers.push((active_id, Arc::new(active_material)));

    for kid in config.verify_only() {
        let material = load_one(config.directory(), kid, config.accept_fixture_key())
            .map_err(ReloadError::Key)?;
        signers.push((kid.clone(), Arc::new(material)));
    }

    Ok(LoadedReloadFiles { active, signers })
}

/// Reads, mode-checks, and parses one staged key file `<directory>/<kid>.pem`.
///
/// Intended to run on a blocking thread pool before acquiring `publish_lock`.
pub(crate) fn load_stage_file(
    directory: &Path,
    kid: &KeyId,
    accept_fixture_key: bool,
) -> Result<LoadedStageFile, ReloadError> {
    let material = load_one(directory, kid, accept_fixture_key).map_err(ReloadError::Key)?;
    Ok(LoadedStageFile {
        kid: kid.clone(),
        material: Arc::new(material),
    })
}

/// A validated reload snapshot ready to be committed atomically after any
/// durable store sync and metadata re-rendering succeed.
///
/// # Security invariant
///
/// Can only be constructed by [`FileKeys::prepare_reload`] after every key
/// file passes mode, parse, fixture, key-immutability, and retention checks.
#[derive(Debug)]
pub struct PreparedKeyReload {
    snapshot: Arc<KeyRingSnapshot>,
}

impl PreparedKeyReload {
    /// Binds a committed publication to the files on this replica. A demoted
    /// key needs only public material. A staged key must be ready to sign
    /// before the replica can report readiness for this generation.
    pub(crate) fn load_replica(config: &KeysConfig, ring: KeyRing) -> Result<Self, ReloadError> {
        Self::bind_ring(ring, |kid| {
            load_one(config.directory(), kid, config.accept_fixture_key())
                .map(Arc::new)
                .map_err(ReloadError::Key)
        })
    }

    /// Preserves the validated files through commit, replacing provisional
    /// timestamps and ordering with the durable values. Never reopen a path
    /// between validation and installation.
    pub(crate) fn committed(&self, ring: KeyRing) -> Result<Self, ReloadError> {
        Self::bind_ring(ring, |kid| {
            self.snapshot
                .signers
                .iter()
                .find(|(id, _)| id == kid)
                .map(|(_, material)| Arc::clone(material))
                .ok_or(ReloadError::Ring(KeyRingError::UnknownKey))
        })
    }

    fn bind_ring(
        ring: KeyRing,
        mut load: impl FnMut(&KeyId) -> Result<Arc<SigningMaterial>, ReloadError>,
    ) -> Result<Self, ReloadError> {
        let mut active = None;
        let mut signers = Vec::new();
        for entry in ring.entries() {
            let kid = entry.key_id();
            match entry.status() {
                KeyStatus::Active { .. } => {
                    if active.is_some() {
                        return Err(ReloadError::Ring(KeyRingError::MultipleActiveKeys));
                    }
                    active = Some(ActiveSigningKey::new(kid.clone(), entry.algorithm()));
                }
                KeyStatus::Staged => {}
                KeyStatus::VerifyOnly { .. } | KeyStatus::Retired { .. } => continue,
            }
            let material = load(kid)?;
            if &material.to_public_key(kid.clone()) != entry.key() {
                return Err(ReloadError::KeyMaterialMismatch { kid: kid.clone() });
            }
            signers.push((kid.clone(), material));
        }
        let active = active.ok_or(ReloadError::Ring(KeyRingError::NoActiveKey))?;
        let set = ring.published_key_set();
        let jwks = KeySetBody::render(&set);
        Ok(Self {
            snapshot: Arc::new(KeyRingSnapshot {
                active,
                ring,
                signers,
                set,
                jwks,
            }),
        })
    }

    /// Pins the signed bytes and verification directory to one publication
    /// while sharing the process-wide signing concurrency limit.
    pub(crate) fn pinned(&self, live: &FileKeys) -> Arc<FileKeys> {
        Arc::new(FileKeys {
            state: RwLock::new(Arc::clone(&self.snapshot)),
            ml_dsa_permits: Arc::clone(&live.ml_dsa_permits),
        })
    }

    /// Creates the live file adapter for the first validated publication.
    pub(crate) fn into_live(self) -> FileKeys {
        FileKeys {
            state: RwLock::new(self.snapshot),
            ml_dsa_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_MLDSA_SIGNS)),
        }
    }

    /// Returns the active signing key that this reload activates.
    #[must_use]
    pub fn active(&self) -> &ActiveSigningKey {
        &self.snapshot.active
    }

    /// Returns the published key set that this reload publishes.
    #[must_use]
    pub fn public_key_set(&self) -> &PublicKeySet {
        &self.snapshot.set
    }

    /// Returns the pre-rendered JWKS body for this reload.
    #[must_use]
    pub fn jwks(&self) -> KeySetBody {
        self.snapshot.jwks.clone()
    }
}

/// Loaded signing keys and the key set that this deployment publishes, backed
/// by an atomic lock-free-for-readers snapshot swap on reload.
///
/// # Security invariant
///
/// Private key material is held by `carozo_crypto` signing key types (`ES256`,
/// `Ed25519`, `ES384`, and `ML-DSA`), which render no key byte in their debug
/// form and zeroize on drop. The published set holds public material only, and
/// the rendered document is produced by [`PublicKeySet::to_jwks_json`], which
/// cannot express a private member.
#[derive(Debug)]
pub struct FileKeys {
    /// Current immutable key-ring snapshot swapped atomically on reload.
    state: RwLock<Arc<KeyRingSnapshot>>,
    /// Global permit pool bounding concurrent `ML-DSA` `spawn_blocking` signs.
    ml_dsa_permits: Arc<Semaphore>,
}

impl FileKeys {
    /// Loads the configured signing key ring (`active` plus optional
    /// `verify_only`) at the current wall clock time.
    ///
    /// # Security invariant
    ///
    /// Every file is opened once, read from that handle, parsed as PKCS#8
    /// `P-256`, `Ed25519`, `P-384`, or RFC 9881 `ML-DSA`, checked for mode
    /// `0600` on the same handle, and checked against the committed fixture
    /// thumbprint. A refusal carries the path and reason and no byte of key
    /// material.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyError`] when any configured key file is missing,
    /// unreadable, malformed, unsupported, group/world accessible, or uses the
    /// committed development fixture without `keys.accept_fixture_key = true`.
    pub fn load(config: &KeysConfig) -> Result<FileKeys, KeyError> {
        FileKeys::load_at(
            config,
            system_clock(),
            DEFAULT_STARTUP_VERIFY_ONLY_RETENTION,
        )
    }

    /// Loads the configured signing key ring using an explicit startup
    /// timestamp `now` and retention floor `max_token_lifetime`.
    ///
    /// Startup `[keys].verify_only` entries enter [`KeyStatus::VerifyOnly`]
    /// with `retire_at = now + max_token_lifetime` so a restart during key
    /// rotation never permits premature key retirement.
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeyError`] under the same conditions as [`FileKeys::load`].
    pub fn load_at(
        config: &KeysConfig,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<FileKeys, KeyError> {
        let mut signers = Vec::with_capacity(1 + config.verify_only().len());
        let mut entries = Vec::with_capacity(1 + config.verify_only().len());

        let active_id = config.active().clone();
        let active_material =
            load_one(config.directory(), &active_id, config.accept_fixture_key())?;
        let active_key = ActiveSigningKey::new(active_id.clone(), active_material.algorithm());
        entries.push(KeyEntry::new(
            active_material.to_public_key(active_id.clone()),
            now,
            KeyStatus::Active { activated_at: now },
        ));
        signers.push((active_id, Arc::new(active_material)));

        let retire_at = now
            .checked_add(max_token_lifetime)
            .unwrap_or(Timestamp::from_millis(i64::MAX));
        for kid in config.verify_only() {
            let material = load_one(config.directory(), kid, config.accept_fixture_key())?;
            entries.push(KeyEntry::new(
                material.to_public_key(kid.clone()),
                now,
                KeyStatus::VerifyOnly {
                    deactivated_at: now,
                    retire_at,
                },
            ));
            signers.push((kid.clone(), Arc::new(material)));
        }

        let ring = KeyRing::new(entries).expect("config guarantees unique kids and one active key");
        let set = ring.published_key_set();
        let jwks = KeySetBody::render(&set);

        Ok(FileKeys {
            state: RwLock::new(Arc::new(KeyRingSnapshot {
                active: active_key,
                ring,
                signers,
                set,
                jwks,
            })),
            ml_dsa_permits: Arc::new(Semaphore::new(MAX_CONCURRENT_MLDSA_SIGNS)),
        })
    }

    /// Validates a new `[keys]` configuration against disk files and
    /// [`KeyRing`] retention invariants without mutating the live snapshot.
    ///
    /// # Security invariant
    ///
    /// Enforces four safety guarantees before returning a [`PreparedKeyReload`]:
    /// 1. Every configured key file passes mode-`0600`, PKCS#8, and fixture
    ///    checks.
    /// 2. An existing `kid` cannot silently swap to different public key
    ///    material.
    /// 3. Promoting a new active key moves the previous active key into
    ///    `VerifyOnly` with `retire_at = now + max_token_lifetime` (including
    ///    cross-algorithm ES256-to-Ed25519 promotions).
    /// 4. Removing a previously active key before `retire_at` elapses fails
    ///    with [`ReloadError::Ring`] containing
    ///    [`KeyRingError::RetentionNotElapsed`], leaving the live ring intact.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ReloadError`] if loading any file fails, a `kid` changes key
    /// material, or a lifecycle/retention invariant is violated.
    pub fn prepare_reload(
        &self,
        config: &KeysConfig,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<PreparedKeyReload, ReloadError> {
        let loaded = load_reload_files(config)?;
        self.prepare_reload_from_loaded(loaded, now, max_token_lifetime)
    }

    /// Computes a validated reload snapshot from key files already loaded and
    /// parsed off the async runtime.
    pub(crate) fn prepare_reload_from_loaded(
        &self,
        loaded_files: LoadedReloadFiles,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<PreparedKeyReload, ReloadError> {
        let LoadedReloadFiles {
            active: next_active,
            signers: loaded,
        } = loaded_files;
        let active_id = next_active.key_id().clone();

        let current = self.current_snapshot();
        let mut next_ring = current.ring.clone();

        // Check immutability of existing kids and stage any newly added keys.
        for (kid, material) in &loaded {
            let candidate_pub = material.to_public_key(kid.clone());
            if let Some(existing) = next_ring.entries().iter().find(|e| e.key_id() == kid) {
                if existing.key() != &candidate_pub {
                    return Err(ReloadError::KeyMaterialMismatch { kid: kid.clone() });
                }
            } else {
                next_ring
                    .stage(candidate_pub, now)
                    .map_err(ReloadError::Ring)?;
            }
        }

        // Promote the new active key and demote the previous active key
        // (including cross-algorithm rotations) into its retention window.
        let prev_active_id = current.active.key_id().clone();
        if prev_active_id != active_id {
            next_ring
                .promote(&active_id, now, max_token_lifetime)
                .map_err(ReloadError::Ring)?;
            next_ring
                .deactivate(&prev_active_id, now, max_token_lifetime)
                .map_err(ReloadError::Ring)?;
        }

        // Attempt to retire any previously published key omitted from config.
        let configured_kids: HashSet<&KeyId> = loaded.iter().map(|(kid, _)| kid).collect();
        let to_retire: Vec<KeyId> = next_ring
            .entries()
            .iter()
            .filter(|entry| entry.is_published() && !configured_kids.contains(entry.key_id()))
            .map(|entry| entry.key_id().clone())
            .collect();
        for kid in to_retire {
            next_ring.retire(&kid, now).map_err(ReloadError::Ring)?;
        }

        let set = next_ring.published_key_set();
        let jwks = KeySetBody::render(&set);

        Ok(PreparedKeyReload {
            snapshot: Arc::new(KeyRingSnapshot {
                active: next_active,
                ring: next_ring,
                signers: loaded,
                set,
                jwks,
            }),
        })
    }

    /// Validates and prepares staging a new key file `<directory>/<kid>.pem`
    /// into [`KeyStatus::Staged`] without mutating the live snapshot.
    ///
    /// # Security invariant
    ///
    /// Enforces mode `0600`, PKCS#8 parsing, fixture guard, and [`KeyRing`]
    /// uniqueness (preventing duplicate or retired `kid` reuse).
    ///
    /// # Error Conditions
    ///
    /// Returns [`ReloadError`] when the key file cannot be loaded or `kid`
    /// already exists in the ring.
    pub fn prepare_stage(
        &self,
        directory: &Path,
        kid: &KeyId,
        accept_fixture_key: bool,
        now: Timestamp,
    ) -> Result<PreparedKeyReload, ReloadError> {
        let loaded = load_stage_file(directory, kid, accept_fixture_key)?;
        self.prepare_stage_from_loaded(loaded, now)
    }

    /// Computes a validated staging snapshot from a key file already loaded and
    /// parsed off the async runtime.
    pub(crate) fn prepare_stage_from_loaded(
        &self,
        loaded: LoadedStageFile,
        now: Timestamp,
    ) -> Result<PreparedKeyReload, ReloadError> {
        let LoadedStageFile { kid, material } = loaded;
        let candidate_pub = material.to_public_key(kid.clone());

        let current = self.current_snapshot();
        let mut next_ring = current.ring.clone();
        next_ring
            .stage(candidate_pub, now)
            .map_err(ReloadError::Ring)?;

        if current.set.keys().len() >= MAX_PUBLISHED_KEYS {
            return Err(ReloadError::Capacity);
        }
        let mut signers = current.signers.clone();
        signers.push((kid, material));

        let set = next_ring.published_key_set();
        let jwks = KeySetBody::render(&set);

        Ok(PreparedKeyReload {
            snapshot: Arc::new(KeyRingSnapshot {
                active: current.active.clone(),
                ring: next_ring,
                signers,
                set,
                jwks,
            }),
        })
    }

    /// Validates and prepares promoting a staged (or verify-only) key to
    /// [`KeyStatus::Active`], demoting the previous active key into
    /// [`KeyStatus::VerifyOnly`] with `retire_at = now + max_token_lifetime`.
    ///
    /// # Security invariant
    ///
    /// Keeps both the promoted and demoted signers loaded in the snapshot so
    /// in-flight token requests suffer zero failures during promotion.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ReloadError`] when `kid` is unknown, already retired, or
    /// computing `retire_at` overflows.
    pub fn prepare_promote(
        &self,
        kid: &KeyId,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<PreparedKeyReload, ReloadError> {
        let current = self.current_snapshot();
        let Some((_, material)) = current.signers.iter().find(|(id, _)| id == kid) else {
            return Err(ReloadError::Ring(KeyRingError::UnknownKey));
        };
        let next_active = ActiveSigningKey::new(kid.clone(), material.algorithm());

        let mut next_ring = current.ring.clone();
        next_ring
            .promote(kid, now, max_token_lifetime)
            .map_err(ReloadError::Ring)?;
        let prev_active_id = current.active.key_id();
        if prev_active_id != kid {
            next_ring
                .deactivate(prev_active_id, now, max_token_lifetime)
                .map_err(ReloadError::Ring)?;
        }

        let set = next_ring.published_key_set();
        let jwks = KeySetBody::render(&set);

        Ok(PreparedKeyReload {
            snapshot: Arc::new(KeyRingSnapshot {
                active: next_active,
                ring: next_ring,
                signers: current.signers.clone(),
                set,
                jwks,
            }),
        })
    }

    /// Validates and prepares retiring `kid` from JWKS publication once its
    /// retention window has elapsed.
    ///
    /// # Security invariant
    ///
    /// Refuses retiring the active key or any `VerifyOnly` key before
    /// `retire_at`, and drops the retired private key reference from the new
    /// snapshot so its material zeroizes once in-flight requests finish.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ReloadError`] when `kid` is unknown, active, or still inside
    /// its retention window.
    pub fn prepare_retire(
        &self,
        kid: &KeyId,
        now: Timestamp,
    ) -> Result<PreparedKeyReload, ReloadError> {
        let current = self.current_snapshot();
        let mut next_ring = current.ring.clone();
        next_ring.retire(kid, now).map_err(ReloadError::Ring)?;

        let signers: Vec<(KeyId, Arc<SigningMaterial>)> = current
            .signers
            .iter()
            .filter(|(id, _)| id != kid)
            .cloned()
            .collect();

        let set = next_ring.published_key_set();
        let jwks = KeySetBody::render(&set);

        Ok(PreparedKeyReload {
            snapshot: Arc::new(KeyRingSnapshot {
                active: current.active.clone(),
                ring: next_ring,
                signers,
                set,
                jwks,
            }),
        })
    }

    /// Atomically installs a validated [`PreparedKeyReload`] snapshot.
    ///
    /// # Security invariant
    ///
    /// Replaces the entire `Arc<KeyRingSnapshot>` under a brief write lock with
    /// no I/O inside the lock, so concurrent readers observe either the complete
    /// previous snapshot or the complete new snapshot.
    pub fn commit_reload(&self, prepared: PreparedKeyReload) {
        let mut guard = self
            .state
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *guard = prepared.snapshot;
    }

    /// Validates and atomically installs a reloaded `[keys]` configuration in
    /// one step (for callers without an external store sync step).
    ///
    /// # Error Conditions
    ///
    /// Returns [`ReloadError`] without modifying the live key ring on any
    /// validation or retention error.
    pub fn reload(
        &self,
        config: &KeysConfig,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<ActiveSigningKey, ReloadError> {
        let prepared = self.prepare_reload(config, now, max_token_lifetime)?;
        let active = prepared.active().clone();
        self.commit_reload(prepared);
        Ok(active)
    }

    /// Returns an atomic snapshot of the active signing key identifier and all
    /// lifecycle ring entries captured under one read lock.
    ///
    /// # Security invariant
    ///
    /// Captures both fields from the same immutable key-ring generation so
    /// administrative listings never report a torn active key identifier paired
    /// with a different ring snapshot.
    #[must_use]
    pub fn snapshot(&self) -> FileKeysSnapshot {
        let current = self.current_snapshot();
        FileKeysSnapshot {
            active: current.active.key_id().clone(),
            entries: current.ring.entries().to_vec(),
        }
    }

    /// Returns the identifier of the key that this adapter signs with.
    #[must_use]
    pub fn active(&self) -> KeyId {
        self.current_snapshot().active.key_id().clone()
    }

    /// Returns the active signing key identifier and algorithm pair.
    #[must_use]
    pub fn active_signing_key(&self) -> ActiveSigningKey {
        self.current_snapshot().active.clone()
    }

    /// Returns the RFC 7638 thumbprint of the currently active public key.
    #[must_use]
    pub fn active_thumbprint(&self) -> String {
        let snap = self.current_snapshot();
        snap.signers
            .iter()
            .find(|(kid, _)| kid == snap.active.key_id())
            .map(|(_, material)| material.thumbprint())
            .expect("active signing key is present in snapshot")
    }

    /// Returns the currently active public key material for verification or
    /// inspection.
    #[must_use]
    pub fn active_public_key(&self) -> PublicKey {
        let snap = self.current_snapshot();
        snap.set
            .keys()
            .iter()
            .find(|key| key.key_id() == snap.active.key_id())
            .cloned()
            .expect("active key is present in published set")
    }

    /// Returns a snapshot clone of the currently published [`PublicKeySet`].
    #[must_use]
    pub fn public_key_set(&self) -> PublicKeySet {
        self.current_snapshot().set.clone()
    }

    /// Returns a snapshot clone of the current lifecycle [`KeyRing`].
    #[must_use]
    pub fn ring(&self) -> KeyRing {
        self.current_snapshot().ring.clone()
    }

    /// Returns the rendered key set that the adapter currently serves.
    ///
    /// # Security invariant
    ///
    /// The document is rendered from the exact [`PublicKeySet`] reported by
    /// [`KeyDirectory::keys`] in the same atomic snapshot.
    #[must_use]
    pub fn jwks(&self) -> KeySetBody {
        self.current_snapshot().jwks.clone()
    }

    /// Keeps the active signer alive until all requests using this
    /// publication finish, even if a concurrent rotation retires its key.
    pub(crate) fn pinned(&self) -> Arc<FileKeys> {
        PreparedKeyReload {
            snapshot: self.current_snapshot(),
        }
        .pinned(self)
    }

    /// Clones the current `Arc<KeyRingSnapshot>` without holding the lock
    /// across callers or `.await` points.
    fn current_snapshot(&self) -> Arc<KeyRingSnapshot> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        Arc::clone(&guard)
    }
}

impl Signer for FileKeys {
    /// Signs the input with the named key from the current atomic snapshot.
    ///
    /// # Security invariant
    ///
    /// The signature covers the exact bytes of the input and never a
    /// re-serialization. Requests pin their signing snapshot during rotation. An
    /// unknown key identifier reports [`Unavailable`] with capability `signer`.
    fn sign(&self, key: KeyId, input: SigningInput) -> PortFuture<'_, Signature> {
        Box::pin(async move {
            let snap = self.current_snapshot();
            let Some((_, material)) = snap.signers.iter().find(|(kid, _)| kid == &key) else {
                return Err(Unavailable::new(SIGNER_CAPABILITY));
            };
            if material.is_ml_dsa() && tokio::runtime::Handle::try_current().is_ok() {
                let permit = tokio::time::timeout(
                    MLDSA_SIGN_PERMIT_TIMEOUT,
                    Arc::clone(&self.ml_dsa_permits).acquire_owned(),
                )
                .await
                .map_err(|_| Unavailable::new(SIGNER_CAPABILITY))?
                .map_err(|_| Unavailable::new(SIGNER_CAPABILITY))?;
                let material = Arc::clone(material);
                tokio::task::spawn_blocking(move || {
                    let result = material.sign(input.as_bytes());
                    drop(permit);
                    result
                })
                .await
                .map_err(|_| Unavailable::new(SIGNER_CAPABILITY))?
            } else {
                material.sign(input.as_bytes())
            }
        })
    }
}

impl KeyDirectory for FileKeys {
    /// Returns the currently published key set from the live atomic snapshot.
    ///
    /// # Security invariant
    ///
    /// Performs no file I/O and cannot disclose private material.
    fn keys(&self) -> PortFuture<'_, PublicKeySet> {
        Box::pin(async move { Ok(self.current_snapshot().set.clone()) })
    }
}

/// Loads one signing key file `<directory>/<kid>.pem` into [`SigningMaterial`].
fn load_one(
    directory: &Path,
    kid: &KeyId,
    accept_fixture_key: bool,
) -> Result<SigningMaterial, KeyError> {
    let path = key_path(directory, kid);
    let loaded =
        load_signing_key(&path, FIXTURE_THUMBPRINT, accept_fixture_key).map_err(|error| {
            KeyError {
                path,
                detail: error.into(),
            }
        })?;
    Ok(SigningMaterial::from_loaded(loaded))
}

/// The rendered key set document, prepared once per key-ring snapshot.
///
/// # Security invariant
///
/// Built solely from a [`PublicKeySet`], so it names public material only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeySetBody(Bytes);

impl KeySetBody {
    /// Renders `set` into the document that the endpoint serves.
    #[must_use]
    pub fn render(set: &PublicKeySet) -> KeySetBody {
        KeySetBody(Bytes::from(set.to_jwks_json()))
    }

    /// Returns the rendered document bytes.
    #[must_use]
    pub fn bytes(&self) -> Bytes {
        self.0.clone()
    }
}

/// Returns `<directory>/<identifier>.pem`.
fn key_path(directory: &Path, active: &KeyId) -> PathBuf {
    let mut name = String::with_capacity(active.as_str().len() + KEY_FILE_SUFFIX.len());
    name.push_str(active.as_str());
    name.push_str(KEY_FILE_SUFFIX);
    directory.join(name)
}

/// Why a live signing-key reload was refused.
///
/// # Security invariant
///
/// Carries no private key material. Every variant leaves the previous active
/// snapshot untouched.
#[derive(Debug)]
pub enum ReloadError {
    /// A staged key would exceed the publication limit.
    Capacity,
    /// Reading, parsing, or mode-checking one configured key file failed.
    Key(KeyError),
    /// An existing `kid` was replaced on disk with different key material.
    KeyMaterialMismatch {
        /// Key identifier whose public key changed.
        kid: KeyId,
    },
    /// A [`KeyRing`] lifecycle or retention invariant refused the transition.
    Ring(KeyRingError),
}

impl fmt::Display for ReloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReloadError::Capacity => write!(
                formatter,
                "publish at most {MAX_PUBLISHED_KEYS} signing keys"
            ),
            ReloadError::Key(error) => write!(formatter, "{error}"),
            ReloadError::KeyMaterialMismatch { kid } => write!(
                formatter,
                "key identifier {kid} changed public key material; rotate using a fresh key identifier"
            ),
            ReloadError::Ring(error) => write!(formatter, "{error}"),
        }
    }
}

impl Error for ReloadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            ReloadError::Key(error) => Some(error),
            ReloadError::KeyMaterialMismatch { .. } | ReloadError::Capacity => None,
            ReloadError::Ring(error) => Some(error),
        }
    }
}

/// The reason that a key file was refused.
///
/// # Security invariant
///
/// The rendering names the file and the reason and carries no byte of the
/// document, so an operator can correct the file and a log line cannot disclose
/// key material.
#[derive(Debug)]
pub struct KeyError {
    /// The path of the refused file.
    path: PathBuf,
    /// What is wrong with the file at that path.
    detail: Detail,
}

impl KeyError {
    /// Returns the path of the refused file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path.display(), self.detail)
    }
}

impl Error for KeyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.detail {
            Detail::Unreadable { source } => Some(source),
            _ => None,
        }
    }
}

/// What is wrong with one key file.
#[derive(Debug)]
enum Detail {
    /// The file does not exist.
    Missing,
    /// The file could not be read.
    Unreadable {
        /// The cause that the file system reported.
        source: io::Error,
    },
    /// The mode grants a group or a world permission.
    Mode {
        /// The mode that the file carries.
        mode: u32,
    },
    /// The platform cannot check the mode.
    #[cfg_attr(unix, allow(dead_code))]
    ModeUnchecked,
    /// The document is not a PKCS#8 document.
    Malformed,
    /// The document holds a key whose algorithm is not a supported signing key
    /// (`P-256`, `Ed25519`, `P-384`, or `ML-DSA`).
    UnsupportedKey,
    /// The key is the committed development fixture.
    Fixture {
        /// The RFC 7638 thumbprint of the fixture key.
        thumbprint: &'static str,
    },
}

impl From<PrivateKeyError> for Detail {
    fn from(error: PrivateKeyError) -> Detail {
        match error {
            PrivateKeyError::Read(error) => error.into(),
            PrivateKeyError::Malformed => Detail::Malformed,
            PrivateKeyError::UnsupportedTlsKey | PrivateKeyError::UnsupportedSigningKey => {
                Detail::UnsupportedKey
            }
            PrivateKeyError::Mode(refusal) => refusal.into(),
            PrivateKeyError::Fixture { thumbprint } => Detail::Fixture { thumbprint },
        }
    }
}

impl From<ModeRefusal> for Detail {
    fn from(refusal: ModeRefusal) -> Detail {
        match refusal {
            ModeRefusal::Shared { mode } => Detail::Mode { mode },
            ModeRefusal::Unchecked => Detail::ModeUnchecked,
        }
    }
}

impl From<ReadError> for Detail {
    fn from(error: ReadError) -> Detail {
        match error {
            ReadError::Missing => Detail::Missing,
            ReadError::Unreadable(source) => Detail::Unreadable { source },
        }
    }
}

impl fmt::Display for Detail {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Detail::Missing => formatter.write_str("the key file does not exist"),
            Detail::Unreadable { source } => {
                write!(formatter, "the key file cannot be read: {source}")
            }
            Detail::Mode { mode } => write!(
                formatter,
                "the key file mode {mode:04o} grants a group or a world permission; restrict it to 0600 with chmod 600"
            ),
            Detail::ModeUnchecked => formatter.write_str(
                "the key file mode cannot be checked on this platform, so the process accepts only the committed development fixture key here, and only when keys.accept_fixture_key is true",
            ),
            Detail::Malformed => {
                formatter.write_str("the key file is not a valid PKCS#8 PEM document")
            }
            Detail::UnsupportedKey => formatter.write_str(
                "the key file holds a key that is not a supported PKCS#8 P-256, P-384, Ed25519, or ML-DSA private key",
            ),
            Detail::Fixture { thumbprint } => write!(
                formatter,
                "the key file holds the committed development fixture key, whose RFC 7638 thumbprint is {thumbprint}; set keys.accept_fixture_key to true to accept a development key, and never on a deployment reachable from a network"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_refusal_names_the_file_and_the_reason() {
        let path = Path::new("keys/example.pem");
        let render = |detail: Detail| {
            KeyError {
                path: path.to_path_buf(),
                detail,
            }
            .to_string()
        };

        let missing = render(Detail::Missing);
        assert!(missing.starts_with("keys/example.pem: "), "{missing}");
        assert!(missing.contains("does not exist"), "{missing}");

        let unreadable = render(Detail::Unreadable {
            source: io::Error::from(io::ErrorKind::PermissionDenied),
        });
        assert!(unreadable.contains("cannot be read"), "{unreadable}");

        let mode = render(Detail::Mode { mode: 0o644 });
        assert!(mode.contains("0644"), "{mode}");
        assert!(mode.contains("group or a world permission"), "{mode}");
        assert!(mode.contains("chmod 600"), "{mode}");

        let unchecked = render(Detail::ModeUnchecked);
        assert!(unchecked.contains("cannot be checked"), "{unchecked}");
        assert!(unchecked.contains("keys.accept_fixture_key"), "{unchecked}");

        let malformed = render(Detail::Malformed);
        assert!(malformed.contains("PKCS#8 PEM"), "{malformed}");

        let unsupported = render(Detail::UnsupportedKey);
        assert!(
            unsupported.contains("P-256, P-384, Ed25519, or ML-DSA"),
            "{unsupported}"
        );

        let fixture = render(Detail::Fixture {
            thumbprint: FIXTURE_THUMBPRINT,
        });
        assert!(fixture.contains(FIXTURE_THUMBPRINT), "{fixture}");
        assert!(fixture.contains("keys.accept_fixture_key"), "{fixture}");
        assert!(fixture.contains("fixture"), "{fixture}");
    }

    #[test]
    fn the_identifier_names_one_file_inside_the_directory() {
        let directory = Path::new("/srv/keys");
        for identifier in ["es256-fixture", "..", ".", ".hidden", "a.b"] {
            let active = KeyId::parse(identifier).expect("a valid identifier");
            let path = key_path(directory, &active);
            assert_eq!(path.parent(), Some(directory), "the path is {path:?}");
        }
    }

    #[test]
    fn startup_verify_only_keys_enforce_retention_window_before_retirement() {
        use std::fs;
        #[cfg(unix)]
        use std::os::unix::fs::PermissionsExt as _;

        use carozo_crypto::Es256SigningKey;

        use crate::config::Config;

        let dir = std::env::temp_dir().join(format!("iam-keys-verify-only-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");

        let k1_pem = Es256SigningKey::from_scalar([0x11; 32])
            .expect("scalar 1")
            .to_pkcs8_pem()
            .expect("pem 1");
        let k2_pem = Es256SigningKey::from_scalar([0x22; 32])
            .expect("scalar 2")
            .to_pkcs8_pem()
            .expect("pem 2");
        let k1_path = dir.join("k1.pem");
        let k2_path = dir.join("k2.pem");
        fs::write(&k1_path, k1_pem.as_str()).expect("write k1");
        fs::write(&k2_path, k2_pem.as_str()).expect("write k2");
        #[cfg(unix)]
        {
            fs::set_permissions(&k1_path, fs::Permissions::from_mode(0o600)).expect("chmod k1");
            fs::set_permissions(&k2_path, fs::Permissions::from_mode(0o600)).expect("chmod k2");
        }

        let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
        let doc = format!(
            r#"
[server]
listen = "127.0.0.1:0"
issuer = "https://127.0.0.1:8443"

[policy]
access_token_lifetime_seconds = 300
refresh_token_lifetime_seconds = 3600
authorization_code_lifetime_seconds = 60
id_token_lifetime_seconds = 300

[keys]
directory = "{dir}"
active = "k1"
verify_only = ["k2"]

[tls]
certificate = "{root}/fixtures/tls/dev-certificate.pem"
key = "{root}/fixtures/tls/dev-key.pem"
accept_fixture_key = true
"#,
            dir = dir.display()
        );
        let config = Config::parse(Path::new("verify-only.toml"), &doc).expect("config parses");
        let t0 = Timestamp::from_millis(1_700_000_000_000);
        let retention = config.longest_token_lifetime();
        let keys = FileKeys::load_at(config.keys(), t0, retention).expect("keys load");
        let k2 = KeyId::parse("k2").expect("valid kid");

        let k2_entry = keys
            .snapshot()
            .entries()
            .iter()
            .find(|entry| entry.key_id() == &k2)
            .cloned()
            .expect("k2 present");
        let expected_retire_at = t0.checked_add(retention).expect("retire_at fits");
        assert_eq!(
            k2_entry.status(),
            KeyStatus::VerifyOnly {
                deactivated_at: t0,
                retire_at: expected_retire_at,
            }
        );

        // Retiring before `t0 + retention` must fail closed with RetentionNotElapsed.
        let before = Timestamp::from_millis(expected_retire_at.as_millis() - 1);
        assert!(matches!(
            keys.prepare_retire(&k2, before),
            Err(ReloadError::Ring(KeyRingError::RetentionNotElapsed { .. }))
        ));

        // Retiring at `t0 + retention` succeeds.
        assert!(keys.prepare_retire(&k2, expected_retire_at).is_ok());

        let _ = fs::remove_dir_all(&dir);
    }
}
