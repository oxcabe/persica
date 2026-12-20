//! The composition root: the adapters that the running binary serves.
//!
//! One function builds the capabilities from the configuration, and the route
//! bundle holds them for the life of the process. The adapters are the serving
//! implementation rather than a test double, so a request that a browser sends
//! reaches them and no mock stands between.
//!
//! # Security invariant
//!
//! Every adapter is built from a parsed configuration value, so a registry
//! cannot hold an unvalidated identifier and a directory cannot hold raw text
//! where a verifier belongs. A set that the loader or a registry refuses ends
//! startup, so a process never serves half of a configuration. The source of
//! minted bytes is the operating system source unless the configuration selects
//! the counting source and acknowledges that it is predictable, so a deployment
//! cannot serve guessable session identifiers by omission. The clock is a
//! function value that the caller supplies, so this module reads no time and
//! the process reads the clock in exactly one place.

use core::fmt;
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::io::{self, Read as _};
use std::path::PathBuf;
use std::sync::Arc;

use carozo::{
    AttemptLimiter, AuditSink, ChallengeStore, Client, ClientAdmin, ClientAuth, ClientConfigError,
    ClientId, ClientLookup, ClientMetadataResolver, ClientPublicKeySet, CredentialCheck,
    CredentialStore, CredentialVerifier, DpopNonceKey, ExternalKeyDirectory, ExternalKeyError,
    ExternalKeySet, ExternalKeySource, Grants, JwkError, MAX_CLIENT_JWKS_BYTES,
    MAX_EXTERNAL_JWKS_BYTES, ParStore, PasskeyStore, Principal, PrincipalAdmin, PrincipalLookup,
    QuotaLimiter, RandomSource, ReplayStore, Sessions, Timestamp, TotpStore, TrustedIssuer,
    TrustedIssuerAdmin, TrustedIssuerError, TrustedIssuerId, TrustedIssuerSpec, TrustedIssuers,
};

use crate::accounts::{self, AccountError};
use crate::client_metadata::{DisabledClientMetadataResolver, HttpClientMetadataResolver};
use crate::clients::{self, ClientSecretLoadError};
use crate::config::{Config, EntropySource, TrustedIssuerKeySourceConfig};
use crate::credential_check::BlockingCredentialCheck;
use crate::dpop::{self, DpopNonceKeyLoadError};
use crate::external_keys::CachedExternalKeyDirectory;
use crate::memory::{
    MemoryAttemptLimiter, MemoryAuditSink, MemoryChallengeStore, MemoryClientRegistry,
    MemoryGrants, MemoryParStore, MemoryPrincipalDirectory, MemoryQuotaLimiter, MemoryRandomSource,
    MemoryReplayStore, MemorySessions, MemoryTrustedIssuerRegistry, RegistrationError,
};
use crate::metrics::{MeteredAuditSink, Metrics};
use crate::outbound_http::{OutboundHttpClient, OutboundHttpError};
use crate::postgres::{PostgresStore, StoreError};
use crate::random_source::SystemRandomSource;

/// The function that a request calls once to read the current instant.
///
/// The core reads no clock, so the adapter supplies the instant. A function
/// value rather than a call at each use case keeps one read per request, which
/// is the property that a decision and its audit record depend on.
pub type Clock = fn() -> Timestamp;

/// The narrow capability ports that the HTTP and administrative endpoints
/// reach, paired with the clock that stamps each request.
///
/// # Security invariant
///
/// Every field is an owned shared reference to one narrow driven port, so a
/// route passes only the minimum authority required by its core capability
/// bundle. In PostgreSQL mode, one [`PostgresStore`] backs every database port;
/// in memory mode, each bounded store owns its own lock behind its narrow
/// trait object.
#[derive(Clone)]
pub struct Adapters {
    /// Read-only client lookup port.
    pub(crate) client_lookup: Arc<dyn ClientLookup>,
    /// Administrative client registration and rotation port.
    pub(crate) client_admin: Arc<dyn ClientAdmin>,
    /// Read-only principal lookup port.
    pub(crate) principal_lookup: Arc<dyn PrincipalLookup>,
    /// Password credential lookup port.
    pub(crate) credential_store: Arc<dyn CredentialStore>,
    /// TOTP factor and recovery code port.
    pub(crate) totp_store: Arc<dyn TotpStore>,
    /// WebAuthn passkey factor port.
    pub(crate) passkey_store: Arc<dyn PasskeyStore>,
    /// Administrative principal lifecycle port.
    pub(crate) principal_admin: Arc<dyn PrincipalAdmin>,
    /// Parked authorization requests and authenticated sessions port.
    pub(crate) sessions: Arc<dyn Sessions>,
    /// Short-lived interactive MFA and passkey ceremony challenge port.
    pub(crate) challenges: Arc<dyn ChallengeStore>,
    /// Short-lived pushed authorization request (PAR) port.
    pub(crate) par_store: Arc<dyn ParStore>,
    /// Failed sign-in attempt limiter port.
    pub(crate) attempts: Arc<dyn AttemptLimiter>,
    /// Grant aggregate and token family port.
    pub(crate) grants: Arc<dyn Grants>,
    /// Single-use assertion and DPoP proof `jti` replay store port.
    pub(crate) replay_store: Arc<dyn ReplayStore>,
    /// Read-only external trusted issuer lookup port.
    pub(crate) trusted_issuers: Arc<dyn TrustedIssuers>,
    /// Administrative external trusted issuer lifecycle port.
    pub(crate) trusted_issuer_admin: Arc<dyn TrustedIssuerAdmin>,
    /// Outbound federated verification key directory port.
    pub(crate) external_keys: Arc<dyn ExternalKeyDirectory>,
    /// Client ID Metadata Document (CIMD) resolver port.
    pub(crate) client_metadata: Arc<dyn ClientMetadataResolver>,
    /// Post-authentication per-client token issuance quota limiter port.
    pub(crate) quota: Arc<dyn QuotaLimiter>,
    /// Synchronous random byte source port.
    pub(crate) source: Arc<dyn RandomSource>,
    /// Bounded password verification worker pool port.
    pub(crate) credentials: Arc<dyn CredentialCheck>,
    /// Append-only security audit sink (metered).
    pub(crate) audit: Arc<dyn AuditSink>,
    /// Lock-free bounded Prometheus metrics registry shared across surfaces.
    pub(crate) metrics: Arc<Metrics>,
    /// Optional durable PostgreSQL store used for live readiness and pruning.
    pub(crate) store: Option<Arc<PostgresStore>>,
    /// Zeroizing 256-bit HMAC-SHA256 key authenticating stateless `DPoP-Nonce` tokens.
    pub(crate) dpop_nonce_key: Arc<DpopNonceKey>,
    /// The function that a request calls once for its instant.
    pub(crate) clock: Clock,
}

impl fmt::Debug for Adapters {
    /// Writes the names of the capabilities and never a registered value.
    ///
    /// # Security invariant
    ///
    /// The written text is constant, so a diagnostic record cannot disclose a
    /// registered client, a principal, or a verifier.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Adapters")
            .field("client_lookup", &"ClientLookup")
            .field("client_admin", &"ClientAdmin")
            .field("principal_lookup", &"PrincipalLookup")
            .field("credential_store", &"CredentialStore")
            .field("totp_store", &"TotpStore")
            .field("passkey_store", &"PasskeyStore")
            .field("principal_admin", &"PrincipalAdmin")
            .field("sessions", &"Sessions")
            .field("challenges", &"ChallengeStore")
            .field("par_store", &"ParStore")
            .field("attempts", &"AttemptLimiter")
            .field("grants", &"Grants")
            .field("replay_store", &"ReplayStore")
            .field("trusted_issuers", &"TrustedIssuers")
            .field("trusted_issuer_admin", &"TrustedIssuerAdmin")
            .field("external_keys", &"ExternalKeyDirectory")
            .field("client_metadata", &"ClientMetadataResolver")
            .field("quota", &"QuotaLimiter")
            .field("source", &"RandomSource")
            .field("credentials", &"CredentialCheck")
            .finish_non_exhaustive()
    }
}

impl Adapters {
    /// Builds the in-memory adapters from the configuration.
    ///
    /// # Security invariant
    ///
    /// The principal directory holds only verifiers that [`accounts::load`]
    /// admitted, so a file at a shared mode never reaches it. A duplicate
    /// identifier refuses the whole set, so a registry cannot shadow a
    /// registration that the operator already made. The source of minted bytes
    /// is the operating system source unless the document selects the counting
    /// source and acknowledges it, and the credential check is the bounded
    /// worker pool, so a deployment cannot serve guessable identifiers or an
    /// unbounded verification burst by omitting a field.
    ///
    /// # Error Conditions
    ///
    /// Returns [`CompositionError`] when a verifier file is refused, when a
    /// client configuration invariant fails, or when a registry refuses a
    /// duplicate identifier.
    pub fn from_config(config: &Config, clock: Clock) -> Result<Adapters, CompositionError> {
        let shared = SharedSetup::load(config)?;
        let client_registry = Arc::new(
            MemoryClientRegistry::new(shared.configured_clients)
                .map_err(CompositionError::Registration)?,
        );
        let principal_directory = Arc::new(
            MemoryPrincipalDirectory::new(shared.records)
                .map_err(CompositionError::Registration)?,
        );
        let trusted_issuer_registry = Arc::new(
            MemoryTrustedIssuerRegistry::new(shared.configured_trusted_issuers)
                .map_err(CompositionError::Registration)?,
        );
        let audit: Arc<dyn AuditSink> = Arc::new(MeteredAuditSink::new(
            Arc::new(MemoryAuditSink::new()),
            Arc::clone(&shared.metrics),
        ));
        Ok(Adapters {
            client_lookup: Arc::clone(&client_registry) as Arc<dyn ClientLookup>,
            client_admin: client_registry as Arc<dyn ClientAdmin>,
            principal_lookup: Arc::clone(&principal_directory) as Arc<dyn PrincipalLookup>,
            credential_store: Arc::clone(&principal_directory) as Arc<dyn CredentialStore>,
            totp_store: Arc::clone(&principal_directory) as Arc<dyn TotpStore>,
            passkey_store: Arc::clone(&principal_directory) as Arc<dyn PasskeyStore>,
            principal_admin: principal_directory as Arc<dyn PrincipalAdmin>,
            sessions: Arc::new(MemorySessions::new()),
            challenges: Arc::new(MemoryChallengeStore::new()),
            par_store: Arc::new(MemoryParStore::new()),
            attempts: Arc::new(MemoryAttemptLimiter::with_policy(config.lockout())),
            grants: Arc::new(MemoryGrants::new()),
            replay_store: Arc::new(MemoryReplayStore::new()),
            trusted_issuers: Arc::clone(&trusted_issuer_registry) as Arc<dyn TrustedIssuers>,
            trusted_issuer_admin: trusted_issuer_registry as Arc<dyn TrustedIssuerAdmin>,
            external_keys: shared.external_keys,
            client_metadata: shared.client_metadata,
            quota: shared.quota,
            source: shared.source,
            credentials: shared.credentials,
            audit,
            metrics: shared.metrics,
            store: None,
            dpop_nonce_key: shared.dpop_nonce_key,
            clock,
        })
    }

    /// Builds the adapters from `config`, connecting to PostgreSQL when
    /// `[store]` is configured and falling back to in-memory adapters when
    /// `[store]` is omitted.
    ///
    /// # Security invariant
    ///
    /// When `[store]` is configured, [`PostgresStore::connect_with_lockout`]
    /// verifies that all embedded migrations are applied and that
    /// `instance.issuer` matches `config.issuer()` before any adapter is
    /// constructed.
    ///
    /// # Error Conditions
    ///
    /// Returns [`CompositionError`] when account loading fails, when a client
    /// configuration invariant fails, when a registry refuses a duplicate
    /// identifier, or when PostgreSQL connection or schema verification fails.
    pub async fn connect_from_config(
        config: &Config,
        clock: Clock,
    ) -> Result<Adapters, CompositionError> {
        let Some(store_config) = config.store() else {
            return Adapters::from_config(config, clock);
        };
        let shared = SharedSetup::load(config)?;
        let store = Arc::new(
            PostgresStore::connect_with_lockout(store_config, config.issuer(), config.lockout())
                .await
                .map_err(CompositionError::Store)?,
        );
        let now = clock();
        store
            .seed_clients(&shared.configured_clients, now)
            .await
            .map_err(CompositionError::Store)?;
        store
            .seed_principals(&shared.records, now)
            .await
            .map_err(CompositionError::Store)?;
        store
            .seed_trusted_issuers(&shared.configured_trusted_issuers, now)
            .await
            .map_err(CompositionError::Store)?;
        let audit: Arc<dyn AuditSink> = Arc::new(MeteredAuditSink::new(
            Arc::clone(&store) as Arc<dyn AuditSink>,
            Arc::clone(&shared.metrics),
        ));
        Ok(Adapters {
            client_lookup: Arc::clone(&store) as Arc<dyn ClientLookup>,
            client_admin: Arc::clone(&store) as Arc<dyn ClientAdmin>,
            principal_lookup: Arc::clone(&store) as Arc<dyn PrincipalLookup>,
            credential_store: Arc::clone(&store) as Arc<dyn CredentialStore>,
            totp_store: Arc::clone(&store) as Arc<dyn TotpStore>,
            passkey_store: Arc::clone(&store) as Arc<dyn PasskeyStore>,
            principal_admin: Arc::clone(&store) as Arc<dyn PrincipalAdmin>,
            sessions: Arc::clone(&store) as Arc<dyn Sessions>,
            challenges: Arc::clone(&store) as Arc<dyn ChallengeStore>,
            par_store: Arc::clone(&store) as Arc<dyn ParStore>,
            attempts: Arc::clone(&store) as Arc<dyn AttemptLimiter>,
            grants: Arc::clone(&store) as Arc<dyn Grants>,
            replay_store: Arc::clone(&store) as Arc<dyn ReplayStore>,
            trusted_issuers: Arc::clone(&store) as Arc<dyn TrustedIssuers>,
            trusted_issuer_admin: Arc::clone(&store) as Arc<dyn TrustedIssuerAdmin>,
            external_keys: shared.external_keys,
            client_metadata: shared.client_metadata,
            quota: shared.quota,
            source: shared.source,
            credentials: shared.credentials,
            audit,
            metrics: shared.metrics,
            store: Some(store),
            dpop_nonce_key: shared.dpop_nonce_key,
            clock,
        })
    }

    /// Replaces the [`ClientLookup`] adapter (for tests injecting a custom or
    /// failing adapter).
    #[must_use]
    pub fn with_client_lookup(mut self, client_lookup: Arc<dyn ClientLookup>) -> Adapters {
        self.client_lookup = client_lookup;
        self
    }

    /// Replaces the [`ClientAdmin`] adapter (for tests injecting a custom or
    /// failing adapter).
    #[must_use]
    pub fn with_client_admin(mut self, client_admin: Arc<dyn ClientAdmin>) -> Adapters {
        self.client_admin = client_admin;
        self
    }

    /// Replaces the [`PrincipalLookup`] adapter (for tests injecting a custom
    /// or failing adapter).
    #[must_use]
    pub fn with_principal_lookup(mut self, principal_lookup: Arc<dyn PrincipalLookup>) -> Adapters {
        self.principal_lookup = principal_lookup;
        self
    }

    /// Replaces the [`CredentialStore`] adapter (for tests injecting a custom
    /// or failing adapter).
    #[must_use]
    pub fn with_credential_store(mut self, credential_store: Arc<dyn CredentialStore>) -> Adapters {
        self.credential_store = credential_store;
        self
    }

    /// Replaces the [`TotpStore`] adapter (for tests injecting a custom or
    /// failing adapter).
    #[must_use]
    pub fn with_totp_store(mut self, totp_store: Arc<dyn TotpStore>) -> Adapters {
        self.totp_store = totp_store;
        self
    }

    /// Replaces the [`PasskeyStore`] adapter (for tests injecting a custom or
    /// failing adapter).
    #[must_use]
    pub fn with_passkey_store(mut self, passkey_store: Arc<dyn PasskeyStore>) -> Adapters {
        self.passkey_store = passkey_store;
        self
    }

    /// Replaces the [`PrincipalAdmin`] adapter (for tests injecting a custom or
    /// failing adapter).
    #[must_use]
    pub fn with_principal_admin(mut self, principal_admin: Arc<dyn PrincipalAdmin>) -> Adapters {
        self.principal_admin = principal_admin;
        self
    }

    /// Replaces the [`Sessions`] adapter (for tests inspecting or faulting
    /// session state).
    #[must_use]
    pub fn with_sessions(mut self, sessions: Arc<dyn Sessions>) -> Adapters {
        self.sessions = sessions;
        self
    }

    /// Replaces the [`ChallengeStore`] adapter (for tests inspecting or
    /// faulting MFA or passkey ceremony state).
    #[must_use]
    pub fn with_challenges(mut self, challenges: Arc<dyn ChallengeStore>) -> Adapters {
        self.challenges = challenges;
        self
    }

    /// Replaces the [`ParStore`] adapter (for tests inspecting or faulting PAR
    /// state).
    #[must_use]
    pub fn with_par_store(mut self, par_store: Arc<dyn ParStore>) -> Adapters {
        self.par_store = par_store;
        self
    }

    /// Replaces the [`AttemptLimiter`] adapter (for tests injecting a custom or
    /// failing limiter).
    #[must_use]
    pub fn with_attempts(mut self, attempts: Arc<dyn AttemptLimiter>) -> Adapters {
        self.attempts = attempts;
        self
    }

    /// Replaces the [`Grants`] adapter (for tests inspecting or faulting grant
    /// state).
    #[must_use]
    pub fn with_grants(mut self, grants: Arc<dyn Grants>) -> Adapters {
        self.grants = grants;
        self
    }

    /// Replaces the [`ReplayStore`] adapter (for tests inspecting or faulting
    /// replay tracking).
    #[must_use]
    pub fn with_replay_store(mut self, replay_store: Arc<dyn ReplayStore>) -> Adapters {
        self.replay_store = replay_store;
        self
    }

    /// Replaces the [`TrustedIssuers`] adapter (for tests injecting custom or
    /// failing federation policies).
    #[must_use]
    pub fn with_trusted_issuers(mut self, trusted_issuers: Arc<dyn TrustedIssuers>) -> Adapters {
        self.trusted_issuers = trusted_issuers;
        self
    }

    /// Replaces the [`TrustedIssuerAdmin`] adapter.
    #[must_use]
    pub fn with_trusted_issuer_admin(
        mut self,
        trusted_issuer_admin: Arc<dyn TrustedIssuerAdmin>,
    ) -> Adapters {
        self.trusted_issuer_admin = trusted_issuer_admin;
        self
    }

    /// Replaces the [`ExternalKeyDirectory`] adapter (for tests injecting a
    /// mock or failing external JWKS directory).
    #[must_use]
    pub fn with_external_keys(mut self, external_keys: Arc<dyn ExternalKeyDirectory>) -> Adapters {
        self.external_keys = external_keys;
        self
    }

    /// Replaces the [`ClientMetadataResolver`] adapter (for tests injecting a
    /// mock or failing CIMD resolver).
    #[must_use]
    pub fn with_client_metadata(
        mut self,
        client_metadata: Arc<dyn ClientMetadataResolver>,
    ) -> Adapters {
        self.client_metadata = client_metadata;
        self
    }

    /// Replaces the [`QuotaLimiter`] adapter.
    #[must_use]
    pub fn with_quota(mut self, quota: Arc<dyn QuotaLimiter>) -> Adapters {
        self.quota = quota;
        self
    }

    /// Replaces the [`RandomSource`] adapter (for tests injecting deterministic
    /// or failing entropy).
    #[must_use]
    pub fn with_source(mut self, source: Arc<dyn RandomSource>) -> Adapters {
        self.source = source;
        self
    }

    /// Replaces the [`CredentialCheck`] adapter (for tests controlling password
    /// verification behavior or saturation).
    #[must_use]
    pub fn with_credentials(mut self, credentials: Arc<dyn CredentialCheck>) -> Adapters {
        self.credentials = credentials;
        self
    }

    /// Replaces the DPoP nonce HMAC key (for deterministic tests).
    #[must_use]
    pub fn with_dpop_nonce_key(mut self, key: DpopNonceKey) -> Adapters {
        self.dpop_nonce_key = Arc::new(key);
        self
    }

    /// Replaces the audit sink adapter (for tests injecting a custom or failing
    /// audit sink) while keeping Prometheus metrics wired.
    #[must_use]
    pub fn with_audit_sink(mut self, audit: Arc<dyn AuditSink>) -> Adapters {
        self.audit = Arc::new(MeteredAuditSink::new(audit, Arc::clone(&self.metrics)));
        self
    }

    /// Returns the 256-bit HMAC-SHA256 key authenticating stateless `DPoP-Nonce`
    /// tokens for this server instance.
    #[must_use]
    pub fn dpop_nonce_key(&self) -> &DpopNonceKey {
        &self.dpop_nonce_key
    }

    /// Returns the shared lock-free Prometheus metrics registry.
    #[must_use]
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.metrics
    }

    /// Returns the append-only security audit sink.
    #[must_use]
    pub fn audit(&self) -> &Arc<dyn AuditSink> {
        &self.audit
    }

    /// Returns the durable PostgreSQL store handle when `[store]` is active.
    #[must_use]
    pub fn store(&self) -> Option<&Arc<PostgresStore>> {
        self.store.as_ref()
    }

    /// Returns the read-only client lookup capability.
    ///
    /// # Security invariant
    ///
    /// Exposes only lookup operations so protocol handlers cannot register,
    /// mutate, or delete clients.
    #[must_use]
    pub fn client_lookup(&self) -> &Arc<dyn ClientLookup> {
        &self.client_lookup
    }

    /// Returns the administrative client lifecycle capability.
    ///
    /// # Security invariant
    ///
    /// Intended for administrative routes and startup metadata collection only.
    #[must_use]
    pub fn client_admin(&self) -> &Arc<dyn ClientAdmin> {
        &self.client_admin
    }

    /// Returns the read-only principal lookup capability.
    ///
    /// # Security invariant
    ///
    /// Exposes only principal identity and profile lookup without password
    /// verifiers or factor secrets.
    #[must_use]
    pub fn principal_lookup(&self) -> &Arc<dyn PrincipalLookup> {
        &self.principal_lookup
    }

    /// Returns the password credential lookup capability.
    ///
    /// # Security invariant
    ///
    /// Scoped to password sign-in so non-authentication routes never read
    /// password verifiers.
    #[must_use]
    pub fn credential_store(&self) -> &Arc<dyn CredentialStore> {
        &self.credential_store
    }

    /// Returns the TOTP authenticator and recovery code capability.
    ///
    /// # Security invariant
    ///
    /// Scoped to sign-in MFA, TOTP enrollment, and administrative factor status.
    #[must_use]
    pub fn totp_store(&self) -> &Arc<dyn TotpStore> {
        &self.totp_store
    }

    /// Returns the WebAuthn passkey capability.
    ///
    /// # Security invariant
    ///
    /// Scoped to passkey ceremonies and administrative factor listing.
    #[must_use]
    pub fn passkey_store(&self) -> &Arc<dyn PasskeyStore> {
        &self.passkey_store
    }

    /// Returns the administrative principal lifecycle capability.
    ///
    /// # Security invariant
    ///
    /// Scoped to administrative routes for principal registration, listing, and
    /// atomic cascade deletion.
    #[must_use]
    pub fn principal_admin(&self) -> &Arc<dyn PrincipalAdmin> {
        &self.principal_admin
    }

    /// Returns the parked requests and authenticated sessions capability.
    ///
    /// # Security invariant
    ///
    /// Holds only parked authorization requests and authenticated sessions;
    /// ceremony challenges and PAR requests live in separate capabilities.
    #[must_use]
    pub fn sessions(&self) -> &Arc<dyn Sessions> {
        &self.sessions
    }

    /// Returns the interactive MFA and passkey ceremony challenge capability.
    ///
    /// # Security invariant
    ///
    /// Isolated from [`Sessions`] so authorization and logout routes cannot
    /// read or consume ceremony challenges.
    #[must_use]
    pub fn challenges(&self) -> &Arc<dyn ChallengeStore> {
        &self.challenges
    }

    /// Returns the pushed authorization request (PAR) capability.
    ///
    /// # Security invariant
    ///
    /// Isolated from [`Sessions`] so sign-in, consent, and logout routes cannot
    /// read or consume pushed authorization requests.
    #[must_use]
    pub fn par_store(&self) -> &Arc<dyn ParStore> {
        &self.par_store
    }

    /// Returns the failed sign-in attempt limiter capability.
    #[must_use]
    pub fn attempts(&self) -> &Arc<dyn AttemptLimiter> {
        &self.attempts
    }

    /// Returns the grant aggregate and token family capability.
    #[must_use]
    pub fn grants(&self) -> &Arc<dyn Grants> {
        &self.grants
    }

    /// Returns the single-use assertion and DPoP proof `jti` replay capability.
    ///
    /// # Security invariant
    ///
    /// Isolated from [`Grants`] so client authentication and PAR endpoints
    /// cannot mutate grants or tokens.
    #[must_use]
    pub fn replay_store(&self) -> &Arc<dyn ReplayStore> {
        &self.replay_store
    }

    /// Returns the read-only external trusted issuer lookup capability.
    #[must_use]
    pub fn trusted_issuers(&self) -> &Arc<dyn TrustedIssuers> {
        &self.trusted_issuers
    }

    /// Returns the administrative external trusted issuer lifecycle capability.
    #[must_use]
    pub fn trusted_issuer_admin(&self) -> &Arc<dyn TrustedIssuerAdmin> {
        &self.trusted_issuer_admin
    }

    /// Returns the outbound external verification key directory capability.
    #[must_use]
    pub fn external_keys(&self) -> &Arc<dyn ExternalKeyDirectory> {
        &self.external_keys
    }

    /// Returns the Client ID Metadata Document (CIMD) resolver capability.
    #[must_use]
    pub fn client_metadata(&self) -> &Arc<dyn ClientMetadataResolver> {
        &self.client_metadata
    }

    /// Returns the post-authentication per-client token issuance quota
    /// capability.
    #[must_use]
    pub fn quota(&self) -> &Arc<dyn QuotaLimiter> {
        &self.quota
    }

    /// Returns the synchronous random byte source capability.
    #[must_use]
    pub fn source(&self) -> &Arc<dyn RandomSource> {
        &self.source
    }

    /// Returns the bounded credential verification worker pool capability.
    #[must_use]
    pub fn credentials(&self) -> &Arc<dyn CredentialCheck> {
        &self.credentials
    }

    /// Returns the instant that this request runs at.
    ///
    /// # Security invariant
    ///
    /// One call produces the instant that a whole request uses, so a decision
    /// and its audit record cannot disagree about the moment.
    #[must_use]
    pub fn now(&self) -> Timestamp {
        (self.clock)()
    }
}

/// Shared non-storage startup state loaded identically for in-memory and
/// PostgreSQL deployments.
struct SharedSetup {
    configured_clients: Vec<Client>,
    configured_trusted_issuers: Vec<TrustedIssuer>,
    records: Vec<(Principal, CredentialVerifier)>,
    dpop_nonce_key: Arc<DpopNonceKey>,
    external_keys: Arc<dyn ExternalKeyDirectory>,
    client_metadata: Arc<dyn ClientMetadataResolver>,
    quota: Arc<dyn QuotaLimiter>,
    source: Arc<dyn RandomSource>,
    credentials: Arc<dyn CredentialCheck>,
    metrics: Arc<Metrics>,
}

impl SharedSetup {
    /// Loads startup clients, trusted issuers, principals, DPoP nonce key,
    /// outbound JWKS directory, CIMD resolver, quota limiter, entropy source,
    /// credential verifier pool, and metrics registry in one place.
    fn load(config: &Config) -> Result<SharedSetup, CompositionError> {
        let configured_clients = load_configured_clients(config)?;
        let configured_trusted_issuers = load_configured_trusted_issuers(config)?;
        let dpop_nonce_key = Arc::new(
            dpop::load_or_generate_nonce_key(config.dpop())
                .map_err(CompositionError::DpopNonceKey)?,
        );
        let outbound = OutboundHttpClient::with_protocol_policy(
            config.federation().jwks_ca_bundle(),
            config.federation().allow_private_jwks_for_tests(),
            config.federation().outbound_protocol_policy(),
        )
        .map_err(CompositionError::OutboundHttp)?;
        let external_keys: Arc<dyn ExternalKeyDirectory> = Arc::new(
            CachedExternalKeyDirectory::new(outbound, config.federation().jwks_refresh_cooldown()),
        );
        let client_metadata: Arc<dyn ClientMetadataResolver> = if let Some(cimd) = config.cimd() {
            let cimd_http = OutboundHttpClient::with_protocol_policy(
                cimd.ca_bundle(),
                cimd.allow_loopback_for_tests(),
                cimd.outbound_protocol_policy(),
            )
            .map_err(CompositionError::OutboundHttp)?;
            Arc::new(HttpClientMetadataResolver::new(
                cimd_http,
                cimd.trust_mode().clone(),
                cimd.denied_hosts().clone(),
                cimd.policy().clone(),
            ))
        } else {
            Arc::new(DisabledClientMetadataResolver::new())
        };
        let quota: Arc<dyn QuotaLimiter> = Arc::new(MemoryQuotaLimiter::new());
        let records = accounts::load(config.principals()).map_err(CompositionError::Account)?;
        let source: Arc<dyn RandomSource> = match config.entropy() {
            EntropySource::System => Arc::new(SystemRandomSource::new()),
            EntropySource::Counter => Arc::new(MemoryRandomSource::new()),
        };
        Ok(SharedSetup {
            configured_clients,
            configured_trusted_issuers,
            records,
            dpop_nonce_key,
            external_keys,
            client_metadata,
            quota,
            source,
            credentials: Arc::new(BlockingCredentialCheck::new()),
            metrics: Arc::new(Metrics::new()),
        })
    }
}

/// Loads configured `[[trusted_issuers]]` entries, reading any file-backed
/// static public JWKS documents within [`MAX_EXTERNAL_JWKS_BYTES`].
fn load_configured_trusted_issuers(
    config: &Config,
) -> Result<Vec<TrustedIssuer>, CompositionError> {
    let mut built = Vec::with_capacity(config.trusted_issuers().len());
    for entry in config.trusted_issuers() {
        let key_source = match entry.key_source() {
            TrustedIssuerKeySourceConfig::JwksUri(uri) => ExternalKeySource::JwksUri(uri.clone()),
            TrustedIssuerKeySourceConfig::StaticKeys(keys) => {
                ExternalKeySource::StaticKeys(keys.clone())
            }
            TrustedIssuerKeySourceConfig::StaticKeysFile(path) => {
                let file = fs::File::open(path).map_err(|source| {
                    CompositionError::TrustedIssuerJwks(TrustedIssuerJwksLoadError::Unreadable {
                        issuer: entry.id().clone(),
                        path: path.clone(),
                        source,
                    })
                })?;
                let metadata = file.metadata().map_err(|source| {
                    CompositionError::TrustedIssuerJwks(TrustedIssuerJwksLoadError::Unreadable {
                        issuer: entry.id().clone(),
                        path: path.clone(),
                        source,
                    })
                })?;
                if !metadata.is_file() {
                    return Err(CompositionError::TrustedIssuerJwks(
                        TrustedIssuerJwksLoadError::Unreadable {
                            issuer: entry.id().clone(),
                            path: path.clone(),
                            source: io::Error::new(
                                io::ErrorKind::InvalidInput,
                                "the path does not name a regular file",
                            ),
                        },
                    ));
                }
                if metadata.len() > MAX_EXTERNAL_JWKS_BYTES as u64 {
                    return Err(CompositionError::TrustedIssuerJwks(
                        TrustedIssuerJwksLoadError::TooLarge {
                            issuer: entry.id().clone(),
                            path: path.clone(),
                        },
                    ));
                }
                let mut bytes = Vec::new();
                file.take(MAX_EXTERNAL_JWKS_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|source| {
                        CompositionError::TrustedIssuerJwks(
                            TrustedIssuerJwksLoadError::Unreadable {
                                issuer: entry.id().clone(),
                                path: path.clone(),
                                source,
                            },
                        )
                    })?;
                if bytes.len() > MAX_EXTERNAL_JWKS_BYTES {
                    return Err(CompositionError::TrustedIssuerJwks(
                        TrustedIssuerJwksLoadError::TooLarge {
                            issuer: entry.id().clone(),
                            path: path.clone(),
                        },
                    ));
                }
                let text = String::from_utf8(bytes).map_err(|_| {
                    CompositionError::TrustedIssuerJwks(TrustedIssuerJwksLoadError::Invalid {
                        issuer: entry.id().clone(),
                        path: path.clone(),
                        error: ExternalKeyError::Malformed,
                    })
                })?;
                let keys = ExternalKeySet::parse_jwks_json(&text).map_err(|error| {
                    CompositionError::TrustedIssuerJwks(TrustedIssuerJwksLoadError::Invalid {
                        issuer: entry.id().clone(),
                        path: path.clone(),
                        error,
                    })
                })?;
                ExternalKeySource::StaticKeys(keys)
            }
        };
        let issuer = TrustedIssuer::build(TrustedIssuerSpec {
            id: entry.id().clone(),
            issuer_url: entry.issuer_url().clone(),
            key_source,
            allowed_algorithms: entry.allowed_algorithms().to_vec(),
            accepted_audiences: entry.accepted_audiences().to_vec(),
            allowed_grants: entry.allowed_grants(),
            allowed_scopes: entry.allowed_scopes().clone(),
            subject_rules: entry.subject_rules().to_vec(),
            replay_policy: entry.replay_policy(),
            max_token_age: entry.max_token_age(),
            enabled: entry.enabled(),
        })
        .map_err(|error| CompositionError::TrustedIssuerConfig(entry.id().clone(), error))?;
        built.push(issuer);
    }
    Ok(built)
}

/// Loads secret verifiers and public JWKS documents for configured client
/// specifications and constructs validated [`Client`] values via
/// [`Client::build`].
fn load_configured_clients(config: &Config) -> Result<Vec<Client>, CompositionError> {
    let mut specs = clients::load(config.clients(), config.client_secrets())
        .map_err(CompositionError::ClientSecret)?;
    let jwks_map: HashMap<&ClientId, &PathBuf> = config
        .client_jwks()
        .iter()
        .map(|(id, path)| (id, path))
        .collect();
    let mut built = Vec::with_capacity(specs.len());
    for spec in &mut specs {
        if let Some(path) = jwks_map.get(&spec.id) {
            let file = fs::File::open(path).map_err(|source| {
                CompositionError::ClientJwks(ClientJwksLoadError::Unreadable {
                    client: spec.id.clone(),
                    path: (*path).clone(),
                    source,
                })
            })?;
            let metadata = file.metadata().map_err(|source| {
                CompositionError::ClientJwks(ClientJwksLoadError::Unreadable {
                    client: spec.id.clone(),
                    path: (*path).clone(),
                    source,
                })
            })?;
            if !metadata.is_file() {
                return Err(CompositionError::ClientJwks(
                    ClientJwksLoadError::Unreadable {
                        client: spec.id.clone(),
                        path: (*path).clone(),
                        source: io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "the path does not name a regular file",
                        ),
                    },
                ));
            }
            if metadata.len() > MAX_CLIENT_JWKS_BYTES as u64 {
                return Err(CompositionError::ClientJwks(
                    ClientJwksLoadError::TooLarge {
                        client: spec.id.clone(),
                        path: (*path).clone(),
                    },
                ));
            }
            let mut bytes = Vec::new();
            file.take(MAX_CLIENT_JWKS_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|source| {
                    CompositionError::ClientJwks(ClientJwksLoadError::Unreadable {
                        client: spec.id.clone(),
                        path: (*path).clone(),
                        source,
                    })
                })?;
            if bytes.len() > MAX_CLIENT_JWKS_BYTES {
                return Err(CompositionError::ClientJwks(
                    ClientJwksLoadError::TooLarge {
                        client: spec.id.clone(),
                        path: (*path).clone(),
                    },
                ));
            }
            let text = String::from_utf8(bytes).map_err(|_| {
                CompositionError::ClientJwks(ClientJwksLoadError::Invalid {
                    client: spec.id.clone(),
                    path: (*path).clone(),
                    error: JwkError::Malformed,
                })
            })?;
            let keys = ClientPublicKeySet::parse_jwks_json(&text).map_err(|error| {
                CompositionError::ClientJwks(ClientJwksLoadError::Invalid {
                    client: spec.id.clone(),
                    path: (*path).clone(),
                    error,
                })
            })?;
            spec.auth = ClientAuth::PrivateKeyJwt(keys);
        }
        let client_id = spec.id.clone();
        let client = Client::build(spec.clone())
            .map_err(|error| CompositionError::ClientConfig(client_id, error))?;
        built.push(client);
    }
    Ok(built)
}

/// The reason a configured client public JWKS file could not be loaded.
#[derive(Debug)]
pub enum ClientJwksLoadError {
    /// Reading the configured public JWKS file failed.
    Unreadable {
        /// The client identifier naming the JWKS file.
        client: ClientId,
        /// The path named in configuration.
        path: PathBuf,
        /// The underlying IO error.
        source: io::Error,
    },
    /// The public JWKS file exceeded [`MAX_CLIENT_JWKS_BYTES`].
    TooLarge {
        /// The client identifier naming the JWKS file.
        client: ClientId,
        /// The path named in configuration.
        path: PathBuf,
    },
    /// The public JWKS document failed strict validation or contained private
    /// key material.
    Invalid {
        /// The client identifier naming the JWKS file.
        client: ClientId,
        /// The path named in configuration.
        path: PathBuf,
        /// The validation refusal from the core.
        error: JwkError,
    },
}

impl fmt::Display for ClientJwksLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientJwksLoadError::Unreadable {
                client,
                path,
                source,
            } => write!(
                formatter,
                "client {client}: cannot read public JWKS file {}: {source}",
                path.display()
            ),
            ClientJwksLoadError::TooLarge { client, path } => write!(
                formatter,
                "client {client}: public JWKS file {} exceeds {MAX_CLIENT_JWKS_BYTES} bytes",
                path.display()
            ),
            ClientJwksLoadError::Invalid {
                client,
                path,
                error,
            } => write!(
                formatter,
                "client {client}: invalid public JWKS file {}: {error}",
                path.display()
            ),
        }
    }
}

impl Error for ClientJwksLoadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            ClientJwksLoadError::Unreadable { source, .. } => Some(source),
            ClientJwksLoadError::Invalid { error, .. } => Some(error),
            ClientJwksLoadError::TooLarge { .. } => None,
        }
    }
}

/// The reason a configured trusted issuer static public JWKS file could not be
/// loaded.
#[derive(Debug)]
pub enum TrustedIssuerJwksLoadError {
    /// Reading the configured static JWKS file failed.
    Unreadable {
        /// The trusted issuer identifier naming the JWKS file.
        issuer: TrustedIssuerId,
        /// The path named in configuration.
        path: PathBuf,
        /// The underlying IO error.
        source: io::Error,
    },
    /// The static JWKS file exceeded [`MAX_EXTERNAL_JWKS_BYTES`].
    TooLarge {
        /// The trusted issuer identifier naming the JWKS file.
        issuer: TrustedIssuerId,
        /// The path named in configuration.
        path: PathBuf,
    },
    /// The static JWKS document failed strict validation or contained private
    /// key material.
    Invalid {
        /// The trusted issuer identifier naming the JWKS file.
        issuer: TrustedIssuerId,
        /// The path named in configuration.
        path: PathBuf,
        /// The validation refusal from the core.
        error: ExternalKeyError,
    },
}

impl fmt::Display for TrustedIssuerJwksLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TrustedIssuerJwksLoadError::Unreadable {
                issuer,
                path,
                source,
            } => write!(
                formatter,
                "trusted issuer {issuer}: cannot read static JWKS file {}: {source}",
                path.display()
            ),
            TrustedIssuerJwksLoadError::TooLarge { issuer, path } => write!(
                formatter,
                "trusted issuer {issuer}: static JWKS file {} exceeds {MAX_EXTERNAL_JWKS_BYTES} bytes",
                path.display()
            ),
            TrustedIssuerJwksLoadError::Invalid {
                issuer,
                path,
                error,
            } => write!(
                formatter,
                "trusted issuer {issuer}: invalid static JWKS file {}: {error}",
                path.display()
            ),
        }
    }
}

impl Error for TrustedIssuerJwksLoadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            TrustedIssuerJwksLoadError::Unreadable { source, .. } => Some(source),
            TrustedIssuerJwksLoadError::Invalid { error, .. } => Some(error),
            TrustedIssuerJwksLoadError::TooLarge { .. } => None,
        }
    }
}

/// The reason that the composition could not build the adapters.
///
/// # Security invariant
///
/// The value carries the refusal of one loader, client invariant check,
/// registry, or store and no verifier byte, so a startup message names the file
/// or identifier that the operator must correct.
#[derive(Debug)]
pub enum CompositionError {
    /// A principal verifier file was refused.
    Account(AccountError),
    /// A confidential client secret verifier file was refused.
    ClientSecret(ClientSecretLoadError),
    /// A confidential client public JWKS file was refused.
    ClientJwks(ClientJwksLoadError),
    /// A configured client violated a registration invariant in [`Client::build`].
    ClientConfig(ClientId, ClientConfigError),
    /// A configured trusted issuer static JWKS file was refused.
    TrustedIssuerJwks(TrustedIssuerJwksLoadError),
    /// A configured trusted issuer violated an invariant in
    /// [`TrustedIssuer::build`].
    TrustedIssuerConfig(TrustedIssuerId, TrustedIssuerError),
    /// Configuring the outbound federated JWKS HTTP client failed.
    OutboundHttp(OutboundHttpError),
    /// The configured `[dpop].nonce_secret` file was refused or entropy failed.
    DpopNonceKey(DpopNonceKeyLoadError),
    /// A registry refused a duplicate identifier.
    Registration(RegistrationError),
    /// Connecting to or verifying the durable store failed.
    Store(StoreError),
}

impl fmt::Display for CompositionError {
    /// Writes the refusal that the loader, registry, or store produced.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompositionError::Account(error) => write!(formatter, "{error}"),
            CompositionError::ClientSecret(error) => write!(formatter, "{error}"),
            CompositionError::ClientJwks(error) => write!(formatter, "{error}"),
            CompositionError::ClientConfig(client, error) => {
                write!(formatter, "client {client}: {error}")
            }
            CompositionError::TrustedIssuerJwks(error) => write!(formatter, "{error}"),
            CompositionError::TrustedIssuerConfig(issuer, error) => {
                write!(formatter, "trusted issuer {issuer}: {error}")
            }
            CompositionError::OutboundHttp(error) => write!(formatter, "{error}"),
            CompositionError::DpopNonceKey(error) => write!(formatter, "{error}"),
            CompositionError::Registration(error) => write!(formatter, "{error}"),
            CompositionError::Store(error) => write!(formatter, "{error}"),
        }
    }
}

impl Error for CompositionError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            CompositionError::Account(error) => Some(error),
            CompositionError::ClientSecret(error) => Some(error),
            CompositionError::ClientJwks(error) => Some(error),
            CompositionError::ClientConfig(_, error) => Some(error),
            CompositionError::TrustedIssuerJwks(error) => Some(error),
            CompositionError::TrustedIssuerConfig(_, error) => Some(error),
            CompositionError::OutboundHttp(error) => Some(error),
            CompositionError::DpopNonceKey(error) => Some(error),
            CompositionError::Registration(error) => Some(error),
            CompositionError::Store(error) => Some(error),
        }
    }
}

/// Returns the instant that the process reads from the operating system clock.
///
/// The binary passes this function to the composition and every request calls it
/// once. A time before the epoch, and a count that a [`Timestamp`] cannot
/// represent, both report [`Timestamp::UNIX_EPOCH`], because a process must not
/// panic on a clock that a host misconfigured.
#[must_use]
pub fn system_clock() -> Timestamp {
    use std::time::{SystemTime, UNIX_EPOCH};

    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0);
    Timestamp::from_millis(millis)
}
