//! The registered client, its identifier, and the type that its redirect rule
//! depends on.

use core::fmt;
use core::str::FromStr;
use std::borrow::Cow;

use thiserror::Error;
use zeroize::Zeroizing;

use crate::audience::{Audience, ResourceUri};
use crate::authorization_details::AuthorizationDetailType;
use crate::digest::Sha256SecretHash;
use crate::federation::{ExternalIssuerUrl, FederatedWorkloadBinding, TrustedIssuerId};
use crate::key::ClientPublicKeySet;
use crate::mtls::{ClientCertThumbprintSet, TlsClientAuthSubject};
use crate::redirect::RegisteredRedirects;
use crate::scope::Scope;
use crate::secret::Secret;
use crate::time::{Lifetime, Timestamp};
use crate::uri::{self, ParsedUri, UriError};

/// The longest accepted client identifier, in bytes.
///
/// RFC 6749 section 2.2 states that the server documents the size of the
/// identifier that it issues, so the bound is stated here and in the operator
/// page rather than left to the adapter.
pub const CLIENT_ID_MAX_LENGTH: usize = 64;

/// Maximum accepted byte length of a [`ClientMetadataUrl`].
pub const MAX_CLIENT_METADATA_URL_BYTES: usize = 512;

/// Maximum number of allowlisted RFC 9396 `authorization_details` types
/// configured on one [`Client`].
pub const MAX_CLIENT_AUTHZ_DETAILS_TYPES: usize = 32;

/// Maximum number of [`IdJagTarget`] entries configured on one
/// [`DelegationPolicy`].
pub const MAX_ID_JAG_TARGETS: usize = 16;

/// Maximum lifetime ceiling for an issued ID-JAG assertion, in seconds.
pub const MAX_ID_JAG_LIFETIME_SECONDS: u64 = 300;

/// Maximum accepted byte length of a [`ClientLifecycle`] owner contact string.
pub const MAX_OWNER_CONTACT_BYTES: usize = 128;

/// Maximum per-client token issuance quota ceiling, in tokens per minute.
pub const MAX_WORKLOAD_TOKENS_PER_MINUTE: u32 = 60_000;

/// Maximum number of external subject issuers authorized in one
/// [`DelegationPolicy`].
pub const MAX_DELEGATION_SUBJECT_ISSUERS: usize = 16;

/// Maximum RFC 8693 delegation actor chain depth permitted by
/// [`DelegationPolicy`].
pub const MAX_DELEGATION_ACTOR_DEPTH: u8 = 4;

/// Operational lifecycle status of one registered OAuth client.
///
/// # Security invariant
///
/// Closed enum separating active clients from suspended clients. Suspended
/// clients fail closed on every protocol endpoint without deleting
/// registration history or audit references.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClientStatus {
    /// The client can authenticate and request tokens within its expiry window.
    #[default]
    Active,
    /// The client is suspended and fails closed on every protocol endpoint.
    Suspended,
}

impl ClientStatus {
    /// Returns the stable lowercase storage and API label for this status.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ClientStatus::Active => "active",
            ClientStatus::Suspended => "suspended",
        }
    }

    /// Parses a stored or configured client status label.
    #[must_use]
    pub fn parse(value: &str) -> Option<ClientStatus> {
        match value {
            "active" => Some(ClientStatus::Active),
            "suspended" => Some(ClientStatus::Suspended),
            _ => None,
        }
    }
}

impl fmt::Display for ClientStatus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Validated operational owner contact metadata for a non-human client
/// registration (`1..=128` printable ASCII bytes).
///
/// # Security invariant
///
/// Rejects empty strings, control characters, and values exceeding
/// [`MAX_OWNER_CONTACT_BYTES`] so operational ownership metadata stays bounded
/// and safe for structured logs and API responses.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnerContact(String);

impl OwnerContact {
    /// Parses a bounded printable-ASCII owner contact string.
    ///
    /// # Error Conditions
    ///
    /// Returns [`OwnerContactError`] when the value is empty, exceeds
    /// [`MAX_OWNER_CONTACT_BYTES`], or carries any byte outside printable
    /// ASCII (`0x20..=0x7E`).
    ///
    /// ```
    /// use carozo::{OwnerContact, OwnerContactError};
    ///
    /// assert_eq!(
    ///     OwnerContact::parse("ops\n"),
    ///     Err(OwnerContactError::ForbiddenCharacter),
    /// );
    /// ```
    pub fn parse(value: &str) -> Result<OwnerContact, OwnerContactError> {
        if value.is_empty() {
            return Err(OwnerContactError::Empty);
        }
        if value.len() > MAX_OWNER_CONTACT_BYTES {
            return Err(OwnerContactError::TooLong);
        }
        if value.bytes().any(|b| !(0x20..=0x7e).contains(&b)) {
            return Err(OwnerContactError::ForbiddenCharacter);
        }
        Ok(OwnerContact(value.to_owned()))
    }

    /// Returns the validated contact string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OwnerContact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for OwnerContact {
    type Err = OwnerContactError;

    fn from_str(value: &str) -> Result<OwnerContact, OwnerContactError> {
        OwnerContact::parse(value)
    }
}

/// The reason [`OwnerContact::parse`] rejects a contact.
///
/// # Security invariant
///
/// The error identifies the failed check without retaining the contact.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum OwnerContactError {
    /// The owner contact string is empty.
    #[error("the owner contact string is empty")]
    Empty,
    /// The owner contact string exceeds [`MAX_OWNER_CONTACT_BYTES`].
    #[error("the owner contact string exceeds 128 bytes")]
    TooLong,
    /// The owner contact string contains a non-printable or control byte.
    #[error("the owner contact string carries a forbidden character")]
    ForbiddenCharacter,
}

/// Lifecycle state governing client suspension, ephemeral expiration, and
/// operational ownership metadata.
///
/// # Security invariant
///
/// Evaluates usability strictly against caller-supplied [`Timestamp`] values
/// with zero ambient clock access. A client is usable only when its status is
/// [`ClientStatus::Active`] and any configured `expires_at` instant lies
/// strictly in the future (`now < expires_at`).
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq)]
pub struct ClientLifecycle {
    status: ClientStatus,
    expires_at: Option<Timestamp>,
    owner_contact: Option<OwnerContact>,
}

impl ClientLifecycle {
    /// Returns a default active lifecycle with no expiry and no owner contact.
    #[must_use]
    pub const fn active() -> ClientLifecycle {
        ClientLifecycle {
            status: ClientStatus::Active,
            expires_at: None,
            owner_contact: None,
        }
    }

    /// Constructs a lifecycle value from explicit fields.
    #[must_use]
    pub const fn new(
        status: ClientStatus,
        expires_at: Option<Timestamp>,
        owner_contact: Option<OwnerContact>,
    ) -> ClientLifecycle {
        ClientLifecycle {
            status,
            expires_at,
            owner_contact,
        }
    }

    /// Sets the operational [`ClientStatus`].
    #[must_use]
    pub const fn with_status(mut self, status: ClientStatus) -> ClientLifecycle {
        self.status = status;
        self
    }

    /// Sets an optional ephemeral expiration instant (`expires_at`).
    #[must_use]
    pub const fn with_expires_at(mut self, expires_at: Option<Timestamp>) -> ClientLifecycle {
        self.expires_at = expires_at;
        self
    }

    /// Sets an optional operational [`OwnerContact`].
    #[must_use]
    pub fn with_owner_contact(mut self, owner_contact: Option<OwnerContact>) -> ClientLifecycle {
        self.owner_contact = owner_contact;
        self
    }

    /// Returns the operational status.
    #[must_use]
    pub const fn status(&self) -> ClientStatus {
        self.status
    }

    /// Returns the optional ephemeral expiration instant.
    #[must_use]
    pub const fn expires_at(&self) -> Option<Timestamp> {
        self.expires_at
    }

    /// Returns the optional owner contact metadata.
    #[must_use]
    pub fn owner_contact(&self) -> Option<&OwnerContact> {
        self.owner_contact.as_ref()
    }

    /// Reports whether the client is administratively suspended.
    #[must_use]
    pub const fn is_suspended(&self) -> bool {
        matches!(self.status, ClientStatus::Suspended)
    }

    /// Reports whether the client reached or passed its ephemeral expiry at
    /// `now`.
    #[must_use]
    pub const fn is_expired_at(&self, now: Timestamp) -> bool {
        match self.expires_at {
            Some(expires_at) => now.as_millis() >= expires_at.as_millis(),
            None => false,
        }
    }

    /// Reports whether the client is both active and unexpired at `now`.
    #[must_use]
    pub const fn is_usable_at(&self, now: Timestamp) -> bool {
        !self.is_suspended() && !self.is_expired_at(now)
    }
}

/// Non-human workload governance limits enforced per registered client.
///
/// # Security invariant
///
/// Bounds `tokens_per_minute` strictly to `1..=60_000` when configured and
/// requires any `max_token_lifetime` ceiling to be at least 1 second so an
/// operator cannot configure a zero-quota or zero-TTL dead state.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub struct WorkloadGovernance {
    max_token_lifetime: Option<Lifetime>,
    tokens_per_minute: Option<u32>,
}

impl WorkloadGovernance {
    /// Returns an unconstrained default governance policy.
    #[must_use]
    pub const fn none() -> WorkloadGovernance {
        WorkloadGovernance {
            max_token_lifetime: None,
            tokens_per_minute: None,
        }
    }

    /// Constructs a validated workload governance policy.
    ///
    /// # Error Conditions
    ///
    /// Returns [`WorkloadGovernanceError`] when `tokens_per_minute` lies
    /// outside `1..=60_000` or when `max_token_lifetime` is shorter than 1
    /// second.
    ///
    /// ```
    /// use carozo::{WorkloadGovernance, WorkloadGovernanceError};
    ///
    /// assert_eq!(
    ///     WorkloadGovernance::new(None, Some(0)),
    ///     Err(WorkloadGovernanceError::TokensPerMinuteOutOfRange),
    /// );
    /// ```
    pub const fn new(
        max_token_lifetime: Option<Lifetime>,
        tokens_per_minute: Option<u32>,
    ) -> Result<WorkloadGovernance, WorkloadGovernanceError> {
        if let Some(limit) = tokens_per_minute
            && (limit == 0 || limit > MAX_WORKLOAD_TOKENS_PER_MINUTE)
        {
            return Err(WorkloadGovernanceError::TokensPerMinuteOutOfRange);
        }
        if let Some(ttl) = max_token_lifetime
            && ttl.as_millis() < 1_000
        {
            return Err(WorkloadGovernanceError::InvalidMaxTokenLifetime);
        }
        Ok(WorkloadGovernance {
            max_token_lifetime,
            tokens_per_minute,
        })
    }

    /// Returns the optional hard ceiling on issued access-token lifetimes.
    #[must_use]
    pub const fn max_token_lifetime(&self) -> Option<Lifetime> {
        self.max_token_lifetime
    }

    /// Returns the optional per-minute token issuance quota.
    #[must_use]
    pub const fn tokens_per_minute(&self) -> Option<u32> {
        self.tokens_per_minute
    }
}

/// The reason [`WorkloadGovernance::new`] rejects a policy.
///
/// # Security invariant
///
/// The error identifies the invalid limit without retaining its value.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum WorkloadGovernanceError {
    /// `tokens_per_minute` is zero or exceeds [`MAX_WORKLOAD_TOKENS_PER_MINUTE`].
    #[error("workload tokens_per_minute must be between 1 and 60000")]
    TokensPerMinuteOutOfRange,
    /// `max_token_lifetime` is shorter than 1 second.
    #[error("workload max_token_lifetime must be at least 1 second")]
    InvalidMaxTokenLifetime,
}

/// Target Resource Authorization Server policy for Identity Assertion
/// Authorization Grant (ID-JAG) issuance inside [`DelegationPolicy`].
///
/// # Security invariant
///
/// Binds one external Resource Authorization Server [`ExternalIssuerUrl`],
/// one non-empty allowed resource [`Audience`], an optional target
/// [`ClientIdentifier`] mapped on the Resource AS, a non-empty allowed
/// [`Scope`] ceiling, and a bounded `max_lifetime` in `1..=300` seconds.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct IdJagTarget {
    target_issuer: ExternalIssuerUrl,
    allowed_resources: Audience,
    target_client_id: Option<ClientIdentifier>,
    allowed_scopes: Scope,
    max_lifetime: Lifetime,
}

impl IdJagTarget {
    /// Constructs a validated ID-JAG issuance target policy.
    ///
    /// # Error Conditions
    ///
    /// Returns [`IdJagTargetError`] when `allowed_scopes` is empty or when
    /// `max_lifetime` lies outside `1..=300` seconds.
    pub fn new(
        target_issuer: ExternalIssuerUrl,
        allowed_resources: Audience,
        target_client_id: Option<ClientIdentifier>,
        allowed_scopes: Scope,
        max_lifetime: Lifetime,
    ) -> Result<IdJagTarget, IdJagTargetError> {
        if allowed_scopes.is_empty() {
            return Err(IdJagTargetError::EmptyAllowedScopes);
        }
        let ms = max_lifetime.as_millis();
        if !(1_000..=MAX_ID_JAG_LIFETIME_SECONDS * 1_000).contains(&ms) {
            return Err(IdJagTargetError::InvalidMaxLifetime);
        }
        Ok(IdJagTarget {
            target_issuer,
            allowed_resources,
            target_client_id,
            allowed_scopes,
            max_lifetime,
        })
    }

    /// Returns the target Resource Authorization Server issuer URL (`aud`).
    #[must_use]
    pub const fn target_issuer(&self) -> &ExternalIssuerUrl {
        &self.target_issuer
    }

    /// Returns the allowed target resource URIs for this Resource AS.
    #[must_use]
    pub const fn allowed_resources(&self) -> &Audience {
        &self.allowed_resources
    }

    /// Returns the optional client identifier mapped on the Resource AS.
    #[must_use]
    pub const fn target_client_id(&self) -> Option<&ClientIdentifier> {
        self.target_client_id.as_ref()
    }

    /// Returns the maximum scope ceiling permitted on ID-JAG assertions for
    /// this target.
    #[must_use]
    pub const fn allowed_scopes(&self) -> &Scope {
        &self.allowed_scopes
    }

    /// Returns the maximum ID-JAG assertion lifetime (`1..=300` seconds).
    #[must_use]
    pub const fn max_lifetime(&self) -> Lifetime {
        self.max_lifetime
    }
}

/// Reason that an [`IdJagTarget`] configuration was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum IdJagTargetError {
    /// `allowed_scopes` holds zero tokens.
    #[error("ID-JAG target allowed_scopes must not be empty")]
    EmptyAllowedScopes,
    /// `max_lifetime` is shorter than 1 second or exceeds 300 seconds.
    #[error("ID-JAG target max_lifetime must be between 1 and 300 seconds")]
    InvalidMaxLifetime,
}

/// Strictly delegation-only RFC 8693 token exchange policy for one workload
/// client.
///
/// # Security invariant
///
/// Impersonation is unrepresentable on this type: every exchange preserves the
/// subject's `sub` claim and records the calling workload inside a bounded
/// nested `act` chain (`1 <= max_actor_depth <= 4`). Construction requires at
/// least one trusted subject source (`allow_local_subject_tokens` or a
/// non-empty `allowed_subject_issuers` list).
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct DelegationPolicy {
    allow_local_subject_tokens: bool,
    allowed_subject_issuers: Vec<TrustedIssuerId>,
    max_actor_depth: u8,
    max_token_lifetime: Option<Lifetime>,
    allowed_target_audiences: Option<Audience>,
    id_jag_targets: Vec<IdJagTarget>,
}

impl DelegationPolicy {
    /// Constructs a validated delegation-only token exchange policy.
    ///
    /// # Error Conditions
    ///
    /// Returns [`DelegationPolicyError`] when `max_actor_depth` lies outside
    /// `1..=4`, when neither local subject tokens nor any external subject
    /// issuers are allowed, when `allowed_subject_issuers` exceeds
    /// [`MAX_DELEGATION_SUBJECT_ISSUERS`], or when `max_token_lifetime` is
    /// shorter than 1 second.
    pub fn new(
        allow_local_subject_tokens: bool,
        allowed_subject_issuers: Vec<TrustedIssuerId>,
        max_actor_depth: u8,
        max_token_lifetime: Option<Lifetime>,
        allowed_target_audiences: Option<Audience>,
    ) -> Result<DelegationPolicy, DelegationPolicyError> {
        if !(1..=MAX_DELEGATION_ACTOR_DEPTH).contains(&max_actor_depth) {
            return Err(DelegationPolicyError::MaxActorDepthOutOfRange);
        }
        let mut unique_issuers = Vec::with_capacity(allowed_subject_issuers.len());
        for issuer in allowed_subject_issuers {
            if !unique_issuers.contains(&issuer) {
                unique_issuers.push(issuer);
            }
        }
        if unique_issuers.len() > MAX_DELEGATION_SUBJECT_ISSUERS {
            return Err(DelegationPolicyError::TooManySubjectIssuers);
        }
        if !allow_local_subject_tokens && unique_issuers.is_empty() {
            return Err(DelegationPolicyError::NoAllowedSubjectSources);
        }
        if let Some(ttl) = max_token_lifetime
            && ttl.as_millis() < 1_000
        {
            return Err(DelegationPolicyError::InvalidMaxTokenLifetime);
        }
        Ok(DelegationPolicy {
            allow_local_subject_tokens,
            allowed_subject_issuers: unique_issuers,
            max_actor_depth,
            max_token_lifetime,
            allowed_target_audiences,
            id_jag_targets: Vec::new(),
        })
    }

    /// Attaches bounded [`IdJagTarget`] entries (at most
    /// [`MAX_ID_JAG_TARGETS`]) authorizing Leg 1 ID-JAG issuance for this
    /// client.
    ///
    /// # Error Conditions
    ///
    /// Returns [`DelegationPolicyError::TooManyIdJagTargets`] when `targets`
    /// exceeds [`MAX_ID_JAG_TARGETS`].
    pub fn with_id_jag_targets(
        mut self,
        targets: Vec<IdJagTarget>,
    ) -> Result<DelegationPolicy, DelegationPolicyError> {
        if targets.len() > MAX_ID_JAG_TARGETS {
            return Err(DelegationPolicyError::TooManyIdJagTargets);
        }
        self.id_jag_targets = targets;
        Ok(self)
    }

    /// Returns the configured ID-JAG target Resource Authorization Server
    /// policies.
    #[must_use]
    pub fn id_jag_targets(&self) -> &[IdJagTarget] {
        &self.id_jag_targets
    }

    /// Finds the configured [`IdJagTarget`] matching both `target_issuer` and
    /// `resource`.
    #[must_use]
    pub fn find_id_jag_target(
        &self,
        target_issuer: &ExternalIssuerUrl,
        resource: &ResourceUri,
    ) -> Option<&IdJagTarget> {
        self.id_jag_targets.iter().find(|target| {
            target.target_issuer() == target_issuer
                && target.allowed_resources().contains_resource(resource)
        })
    }

    /// Reports whether tokens issued by this authorization server can serve as
    /// `subject_token`.
    #[must_use]
    pub const fn allow_local_subject_tokens(&self) -> bool {
        self.allow_local_subject_tokens
    }

    /// Returns the external [`TrustedIssuerId`] values authorized as
    /// `subject_token` issuers.
    #[must_use]
    pub fn allowed_subject_issuers(&self) -> &[TrustedIssuerId] {
        &self.allowed_subject_issuers
    }

    /// Reports whether `issuer_id` is authorized as a `subject_token` issuer.
    #[must_use]
    pub fn allows_subject_issuer(&self, issuer_id: &TrustedIssuerId) -> bool {
        self.allowed_subject_issuers.contains(issuer_id)
    }

    /// Returns the maximum permitted nested `act` chain depth (`1..=4`).
    #[must_use]
    pub const fn max_actor_depth(&self) -> u8 {
        self.max_actor_depth
    }

    /// Returns the optional maximum lifetime of exchanged access tokens.
    #[must_use]
    pub const fn max_token_lifetime(&self) -> Option<Lifetime> {
        self.max_token_lifetime
    }

    /// Returns the optional restricted target audience ceiling for exchanged
    /// access tokens.
    #[must_use]
    pub const fn allowed_target_audiences(&self) -> Option<&Audience> {
        self.allowed_target_audiences.as_ref()
    }
}

/// Reason that a [`DelegationPolicy`] configuration was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum DelegationPolicyError {
    /// `max_actor_depth` lies outside `1..=4`.
    #[error("delegation max_actor_depth must be between 1 and 4")]
    MaxActorDepthOutOfRange,
    /// Neither local subject tokens nor any external subject issuers are
    /// allowed.
    #[error("delegation policy must allow local subject tokens or at least one trusted issuer")]
    NoAllowedSubjectSources,
    /// More than [`MAX_DELEGATION_SUBJECT_ISSUERS`] issuers were listed.
    #[error("delegation policy exceeds the maximum allowed subject issuer count")]
    TooManySubjectIssuers,
    /// `max_token_lifetime` is shorter than 1 second.
    #[error("delegation max_token_lifetime must be at least 1 second")]
    InvalidMaxTokenLifetime,
    /// More than [`MAX_ID_JAG_TARGETS`] ID-JAG targets were configured.
    #[error("delegation policy exceeds the maximum allowed ID-JAG target count")]
    TooManyIdJagTargets,
}

/// The kind of application that a client is.
///
/// RFC 8252 section 8.4 requires the authorization server to record the client
/// type at registration so that it can process a request accordingly. The enum
/// is closed, so no third type can arrive without a change to every rule that
/// reads it.
///
/// # Security invariant
///
/// The type selects the redirect rule at construction, so a cleartext redirect
/// cannot reach a web client and the decision is taken before any request
/// arrives. The enum carries no authentication method, because RFC 8252
/// section 8.4 classifies a native client as public and confidential client
/// authentication is modeled separately on [`ClientAuth`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClientType {
    /// An application that the user installs on a device, which RFC 8252
    /// section 3 defines as distinct from a web app that runs in the browser
    /// context only.
    Native,
    /// An application that the browser runs. It registers no cleartext
    /// redirect, because the loopback exception belongs to a native app.
    Web,
}

impl fmt::Display for ClientType {
    /// Writes the registered name of the type.
    ///
    /// # Security invariant
    ///
    /// The written value is one of two fixed names, so a rendering layer cannot
    /// put a received value into a configuration diagnostic.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            ClientType::Native => "native",
            ClientType::Web => "web",
        })
    }
}

/// The identifier of a registered client.
///
/// The value is one to sixty-four bytes from the unreserved set of RFC 3986
/// section 2.3: `A` to `Z`, `a` to `z`, `0` to `9`, `-`, `.`, `_`, and `~`. The
/// alphabet excludes a delimiter, a quote, and a space, so the identifier can
/// appear in a form field, a query string, and a log line without escaping.
/// The value is operator text, because a deployment registers its clients in
/// configuration, and it is not minted from the random source.
///
/// # Security invariant
///
/// Construction is a linear byte scan of a bounded value, so a hostile
/// identifier cannot cause backtracking or an unbounded comparison. The type
/// has no `From<String>`, so a received string becomes a `ClientId` only
/// through [`ClientId::parse`], and case is preserved, so two identifiers that
/// differ in case are two clients and never one.
///
/// ```
/// # use carozo::ClientId;
/// assert!(ClientId::parse("sample-app").is_ok());
/// assert!(ClientId::parse("sample app").is_err());
/// assert!(ClientId::parse("").is_err());
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClientId(String);

impl ClientId {
    /// Parses a client identifier.
    ///
    /// # Security invariant
    ///
    /// The scan touches each byte once and refuses the empty value and a value
    /// longer than sixty-four bytes, so every accepted identifier fits a form
    /// field and the comparison that a lookup performs is bounded. A refused
    /// value produces no identifier and carries no copy of the received text.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ClientIdError`] when the value is empty, is longer than
    /// sixty-four bytes, or carries a byte outside the accepted alphabet.
    pub fn parse(value: &str) -> Result<ClientId, ClientIdError> {
        match identifier_fault(value) {
            None => Ok(ClientId(value.to_owned())),
            Some(IdentifierFault::Empty) => Err(ClientIdError::Empty),
            Some(IdentifierFault::TooLong) => Err(ClientIdError::TooLong),
            Some(IdentifierFault::ForbiddenCharacter) => Err(ClientIdError::ForbiddenCharacter),
        }
    }

    /// Returns the identifier as a string slice.
    ///
    /// # Security invariant
    ///
    /// The slice is the accepted text, so a comparison against a received
    /// identifier is the exact byte comparison that client resolution
    /// requires.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ClientId {
    /// Writes the identifier exactly as it was accepted.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ClientId {
    type Err = ClientIdError;

    /// Parses a client identifier, with the rules of [`ClientId::parse`].
    fn from_str(value: &str) -> Result<ClientId, ClientIdError> {
        ClientId::parse(value)
    }
}

/// The reason that a client identifier was refused.
///
/// # Security invariant
///
/// Each variant names a structural property of the received value, so a
/// rendering layer cannot disclose the value through the error.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ClientIdError {
    /// The value is empty.
    #[error("the client identifier is empty")]
    Empty,
    /// The value is longer than sixty-four bytes.
    #[error("the client identifier is longer than sixty-four bytes")]
    TooLong,
    /// The value carries a byte outside the accepted alphabet.
    #[error("the client identifier carries a character outside the accepted alphabet")]
    ForbiddenCharacter,
    /// The value begins with a URL scheme but is not a valid Client ID
    /// Metadata Document URL.
    #[error("the client identifier is not a valid HTTPS client metadata URL")]
    InvalidMetadataUrl,
}

/// Validated HTTPS Client ID Metadata Document URL (`https://...`, non-empty
/// non-root path, no dot segments, no fragment, no userinfo, at most 512
/// bytes).
///
/// # Security invariant
///
/// Enforces every structural requirement of OAuth Client ID Metadata Documents
/// using the single URI scanner in `uri.rs`, rejects `.` and `..` path
/// segments (including percent-encoded forms such as `%2e` and `%2e%2e`), and
/// remains compile-time distinct from registered [`ClientId`] values so CIMD
/// URLs cannot enter administrative registration or path routing.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct ClientMetadataUrl(String);

impl ClientMetadataUrl {
    /// Parses a validated Client ID Metadata Document URL.
    ///
    /// # Security invariant
    ///
    /// Requires the `https` scheme, a valid host without userinfo, a non-empty
    /// path that is not `"/"` and carries zero `.` or `..` segments (raw or
    /// percent-encoded), zero fragment component, visible RFC 3986 URL
    /// characters, and total length at most [`MAX_CLIENT_METADATA_URL_BYTES`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`ClientMetadataUrlError`] when any structural or length rule
    /// fails.
    pub fn parse(value: &str) -> Result<ClientMetadataUrl, ClientMetadataUrlError> {
        if value.is_empty() {
            return Err(ClientMetadataUrlError::Empty);
        }
        if value.len() > MAX_CLIENT_METADATA_URL_BYTES {
            return Err(ClientMetadataUrlError::TooLong);
        }
        let parsed = uri::parse(value).map_err(|error| match error {
            UriError::Empty => ClientMetadataUrlError::Empty,
            UriError::ForbiddenByte => ClientMetadataUrlError::ForbiddenCharacter,
            UriError::NotAbsolute => ClientMetadataUrlError::NotAbsolute,
            UriError::UserInfo => ClientMetadataUrlError::UserInfo,
            UriError::EmptyHost => ClientMetadataUrlError::EmptyHost,
            UriError::MalformedHost => ClientMetadataUrlError::MalformedHost,
            UriError::InvalidPort => ClientMetadataUrlError::InvalidPort,
        })?;
        if parsed.scheme() != "https" {
            return Err(ClientMetadataUrlError::InsecureOrUnsupportedScheme);
        }
        let unbracketed_host = parsed.unbracketed_host();
        if parsed.ipv6().is_none()
            && unbracketed_host.parse::<core::net::Ipv4Addr>().is_err()
            && !is_valid_ldh_dns_name(unbracketed_host)
        {
            return Err(ClientMetadataUrlError::MalformedHost);
        }
        if parsed.fragment().is_some() {
            return Err(ClientMetadataUrlError::Fragment);
        }
        let path = parsed.path();
        if path.is_empty() || path == "/" {
            return Err(ClientMetadataUrlError::MissingPath);
        }
        if has_dot_path_segment(path) {
            return Err(ClientMetadataUrlError::DotSegment);
        }
        if !value.bytes().all(is_metadata_url_byte) {
            return Err(ClientMetadataUrlError::ForbiddenCharacter);
        }
        Ok(ClientMetadataUrl(value.to_owned()))
    }

    /// Returns the exact metadata document URL string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Returns the parsed structural URI components of this URL.
    #[must_use]
    pub fn parsed(&self) -> ParsedUri<'_> {
        uri::parse(&self.0).expect("ClientMetadataUrl is validated on construction")
    }

    /// Returns the authority component (`host` or `host:port`) without userinfo.
    #[must_use]
    pub fn authority(&self) -> &str {
        self.parsed().authority()
    }

    /// Returns the host component, retaining square brackets for IPv6 literals.
    #[must_use]
    pub fn host(&self) -> &str {
        self.parsed().host()
    }

    /// Returns the host component with surrounding brackets removed for IPv6
    /// literals.
    #[must_use]
    pub fn unbracketed_host(&self) -> &str {
        self.parsed().unbracketed_host()
    }

    /// Returns the effective TCP port, defaulting to `443` when omitted.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.parsed().port().unwrap_or(443)
    }

    /// Returns the origin-form request target (`path` plus optional `?query`)
    /// guaranteed to begin with `/`.
    #[must_use]
    pub fn path_and_query(&self) -> Cow<'_, str> {
        self.parsed().origin_form_target()
    }
}

impl fmt::Display for ClientMetadataUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ClientMetadataUrl {
    type Err = ClientMetadataUrlError;

    fn from_str(value: &str) -> Result<ClientMetadataUrl, ClientMetadataUrlError> {
        ClientMetadataUrl::parse(value)
    }
}

/// Reports whether `host` consists solely of valid LDH DNS labels (`1..=63`
/// ASCII alphanumeric or hyphen bytes per label, no leading or trailing
/// hyphens, no leading, trailing, or consecutive dots, and at most 255 bytes
/// total).
fn is_valid_ldh_dns_name(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return false;
        }
    }
    true
}

/// Reports whether `path` contains a `.` or `..` path segment in raw or
/// percent-encoded (`%2e` / `%2E`) form.
fn has_dot_path_segment(path: &str) -> bool {
    for segment in path.split('/') {
        if is_dot_segment(segment) {
            return true;
        }
    }
    false
}

/// Reports whether one path segment decodes to `.` or `..`.
fn is_dot_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    let mut i = 0usize;
    let mut dot_count = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'.' {
            dot_count += 1;
            i += 1;
        } else if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && bytes[i + 1] == b'2'
            && matches!(bytes[i + 2], b'e' | b'E')
        {
            dot_count += 1;
            i += 3;
        } else {
            return false;
        }
        if dot_count > 2 {
            return false;
        }
    }
    dot_count == 1 || dot_count == 2
}

/// Reports whether `byte` is permitted inside a Client ID Metadata Document URL.
const fn is_metadata_url_byte(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'!'
            | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b':'
            | b'/'
            | b'?'
            | b'['
            | b']'
            | b'@'
            | b'%'
    )
}

/// Reason that a [`ClientMetadataUrl`] was refused.
///
/// # Security invariant
///
/// Carries zero untrusted URL bytes so errors never echo input.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ClientMetadataUrlError {
    /// The URL is empty.
    #[error("the client metadata URL is empty")]
    Empty,
    /// The URL exceeds [`MAX_CLIENT_METADATA_URL_BYTES`].
    #[error("the client metadata URL exceeds 512 bytes")]
    TooLong,
    /// The URL is not an absolute URL with a scheme and authority.
    #[error("the client metadata URL is not an absolute URL")]
    NotAbsolute,
    /// The URL scheme is not lowercase `https`.
    #[error("the client metadata URL must use the https scheme")]
    InsecureOrUnsupportedScheme,
    /// The URL carries a userinfo component.
    #[error("the client metadata URL must not carry userinfo")]
    UserInfo,
    /// The URL carries no host.
    #[error("the client metadata URL names no host")]
    EmptyHost,
    /// The URL carries a malformed host.
    #[error("the client metadata URL names a malformed host")]
    MalformedHost,
    /// The URL carries an invalid port.
    #[error("the client metadata URL carries an invalid port")]
    InvalidPort,
    /// The URL omits a non-root path component.
    #[error("the client metadata URL must carry a non-empty non-root path")]
    MissingPath,
    /// The URL path carries a single-dot or double-dot segment.
    #[error("the client metadata URL must not carry dot path segments")]
    DotSegment,
    /// The URL carries a fragment component.
    #[error("the client metadata URL must not carry a fragment component")]
    Fragment,
    /// The URL carries a forbidden byte.
    #[error("the client metadata URL carries a forbidden character")]
    ForbiddenCharacter,
}

/// Closed protocol client identifier separating operator-registered
/// [`ClientId`] values from dynamic HTTPS [`ClientMetadataUrl`] identifiers.
///
/// # Security invariant
///
/// Administrative ports (`ClientAdmin`, `ClientLookup`) accept only
/// [`ClientId`], while runtime OAuth protocol surfaces accept
/// [`ClientIdentifier`]. This split prevents slashes inside metadata URLs from
/// colliding with administrative path routes and makes storing secrets on
/// metadata-document clients unrepresentable.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClientIdentifier {
    /// An operator-registered client identifier (`[A-Za-z0-9._~-]{1,64}`).
    Registered(ClientId),
    /// A validated HTTPS Client ID Metadata Document URL.
    MetadataUrl(ClientMetadataUrl),
}

impl ClientIdentifier {
    /// Parses a protocol `client_id` parameter as either a registered
    /// [`ClientId`] or an HTTPS [`ClientMetadataUrl`].
    ///
    /// # Security invariant
    ///
    /// Values containing `"://"` enter [`ClientMetadataUrl::parse`] strictly
    /// and never fall back to [`ClientId::parse`]; all other values enter
    /// [`ClientId::parse`] strictly.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ClientIdError`] when `value` is empty, malformed, overlong,
    /// or an invalid metadata URL.
    pub fn parse_protocol(value: &str) -> Result<ClientIdentifier, ClientIdError> {
        if value.is_empty() {
            return Err(ClientIdError::Empty);
        }
        if value.contains("://") {
            let url =
                ClientMetadataUrl::parse(value).map_err(|_| ClientIdError::InvalidMetadataUrl)?;
            return Ok(ClientIdentifier::MetadataUrl(url));
        }
        ClientId::parse(value).map(ClientIdentifier::Registered)
    }

    /// Returns the exact identifier string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            ClientIdentifier::Registered(id) => id.as_str(),
            ClientIdentifier::MetadataUrl(url) => url.as_str(),
        }
    }

    /// Returns the registered [`ClientId`] when this identifier is registered.
    #[must_use]
    pub const fn as_registered(&self) -> Option<&ClientId> {
        match self {
            ClientIdentifier::Registered(id) => Some(id),
            ClientIdentifier::MetadataUrl(_) => None,
        }
    }

    /// Returns the [`ClientMetadataUrl`] when this identifier is a metadata
    /// document URL.
    #[must_use]
    pub const fn as_metadata_url(&self) -> Option<&ClientMetadataUrl> {
        match self {
            ClientIdentifier::Registered(_) => None,
            ClientIdentifier::MetadataUrl(url) => Some(url),
        }
    }

    /// Reports whether this identifier is a Client ID Metadata Document URL.
    #[must_use]
    pub const fn is_metadata_url(&self) -> bool {
        matches!(self, ClientIdentifier::MetadataUrl(_))
    }
}

impl fmt::Display for ClientIdentifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl From<ClientId> for ClientIdentifier {
    fn from(id: ClientId) -> ClientIdentifier {
        ClientIdentifier::Registered(id)
    }
}

impl From<ClientMetadataUrl> for ClientIdentifier {
    fn from(url: ClientMetadataUrl) -> ClientIdentifier {
        ClientIdentifier::MetadataUrl(url)
    }
}

/// Provenance of a [`Client`] value at runtime.
///
/// # Security invariant
///
/// Distinguishes operator-registered clients from clients resolved dynamically
/// from an HTTPS Client ID Metadata Document so administrative and privileged
/// flows never mistake an external metadata document for a static registration.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub enum ClientOrigin {
    /// Client registered statically or through administrative APIs.
    #[default]
    Registered,
    /// Client resolved dynamically from a Client ID Metadata Document URL.
    MetadataDocument,
}

/// The SHA-256 digest of a confidential client's high-entropy secret.
///
/// Operators store the serialized verifier (`sha256$<base64url>`) in a
/// mode-`0600` file rather than storing plaintext client secrets on disk.
///
/// # Security invariant
///
/// Verification hashes the submitted secret and compares digests in constant
/// time via [`subtle::ConstantTimeEq`], preventing timing side channels. The
/// [`fmt::Debug`] representation is redacted, the type implements no
/// [`fmt::Display`], and the digest bytes zeroize on drop.
#[derive(Clone, Hash, PartialEq, Eq)]
pub struct ClientSecretHash(Sha256SecretHash);

impl ClientSecretHash {
    /// Parses a stored verifier string of the form `sha256$<43-char base64url>`.
    ///
    /// # Security invariant
    ///
    /// The length and prefix checks run before base64url decoding, and
    /// canonical re-encoding is enforced so one digest has one valid spelling.
    /// Error variants carry zero bytes of the rejected input.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ClientSecretError::Malformed`] when the string does not match
    /// the exact `sha256$<canonical-base64url>` format for 32 bytes.
    pub fn parse_verifier(value: &str) -> Result<ClientSecretHash, ClientSecretError> {
        Sha256SecretHash::parse_verifier(value)
            .map(ClientSecretHash)
            .ok_or(ClientSecretError::Malformed)
    }

    /// Derives a client secret hash directly from raw secret bytes.
    ///
    /// # Security invariant
    ///
    /// Uses one-way SHA-256 over the secret bytes and retains no plaintext.
    #[must_use]
    pub fn from_secret_bytes(secret: &[u8]) -> ClientSecretHash {
        ClientSecretHash(Sha256SecretHash::from_secret_bytes(secret))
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

    /// Reports whether `presented` hashes to this stored secret digest.
    ///
    /// # Security invariant
    ///
    /// Computes SHA-256 over `presented` and compares the resulting 32 bytes in
    /// constant time, erasing the candidate digest before returning.
    #[must_use]
    pub fn matches(&self, presented: &Secret<String>) -> bool {
        self.0.verify(presented.expose().as_bytes())
    }
}

impl fmt::Debug for ClientSecretHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ClientSecretHash(<redacted>)")
    }
}

/// The reason that a configured client secret verifier was refused.
///
/// # Security invariant
///
/// Carries no bytes of the verifier string.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ClientSecretError {
    /// The verifier does not match the canonical `sha256$<base64url>` format.
    #[error("the client secret verifier is not a canonical sha256 verifier")]
    Malformed,
}

/// OAuth 2.1 grant type authorized for a registered [`Client`].
///
/// # Security invariant
///
/// Closed enum over the five grant types supported by [`AllowedGrants`] so
/// callers construct grant sets from named variants rather than positional
/// booleans.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ClientGrant {
    /// OAuth 2.1 `authorization_code` grant.
    AuthorizationCode,
    /// OAuth 2.1 `refresh_token` grant.
    RefreshToken,
    /// OAuth 2.1 `client_credentials` grant.
    ClientCredentials,
    /// RFC 8693 `urn:ietf:params:oauth:grant-type:token-exchange` grant.
    TokenExchange,
    /// RFC 7523 section 2.1 `urn:ietf:params:oauth:grant-type:jwt-bearer` grant.
    JwtBearer,
}

/// Closed bitmask of OAuth 2.1 grant types authorized for one registered
/// client.
///
/// # Security invariant
///
/// Every instance enables at least one grant type from the closed set
/// (`authorization_code`, `refresh_token`, `client_credentials`,
/// `token-exchange`, and `jwt-bearer`). Unknown, duplicate, or empty grant
/// lists are rejected at construction so an unrecognized grant string can
/// never authorize token issuance.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct AllowedGrants(u8);

impl AllowedGrants {
    const AUTHORIZATION_CODE: u8 = 0b0000_0001;
    const REFRESH_TOKEN: u8 = 0b0000_0010;
    const CLIENT_CREDENTIALS: u8 = 0b0000_0100;
    const TOKEN_EXCHANGE: u8 = 0b0000_1000;
    const JWT_BEARER: u8 = 0b0001_0000;

    const fn bit_for(grant: ClientGrant) -> u8 {
        match grant {
            ClientGrant::AuthorizationCode => Self::AUTHORIZATION_CODE,
            ClientGrant::RefreshToken => Self::REFRESH_TOKEN,
            ClientGrant::ClientCredentials => Self::CLIENT_CREDENTIALS,
            ClientGrant::TokenExchange => Self::TOKEN_EXCHANGE,
            ClientGrant::JwtBearer => Self::JWT_BEARER,
        }
    }

    /// Returns the default interactive grant set (`authorization_code` and
    /// `refresh_token`).
    #[must_use]
    pub const fn default_interactive() -> AllowedGrants {
        AllowedGrants(Self::AUTHORIZATION_CODE | Self::REFRESH_TOKEN)
    }

    /// Returns the service-account grant set (`client_credentials` only).
    #[must_use]
    pub const fn client_credentials_only() -> AllowedGrants {
        AllowedGrants(Self::CLIENT_CREDENTIALS)
    }

    /// Returns a grant set authorizing RFC 8693 token exchange only.
    #[must_use]
    pub const fn token_exchange_only() -> AllowedGrants {
        AllowedGrants(Self::TOKEN_EXCHANGE)
    }

    /// Returns a grant set authorizing RFC 7523 section 2.1 `jwt-bearer` only.
    #[must_use]
    pub const fn jwt_bearer_only() -> AllowedGrants {
        AllowedGrants(Self::JWT_BEARER)
    }

    /// Enables RFC 8693 token exchange on this grant set.
    #[must_use]
    pub const fn with_token_exchange(self) -> AllowedGrants {
        AllowedGrants(self.0 | Self::TOKEN_EXCHANGE)
    }

    /// Enables RFC 7523 section 2.1 `jwt-bearer` on this grant set.
    #[must_use]
    pub const fn with_jwt_bearer(self) -> AllowedGrants {
        AllowedGrants(self.0 | Self::JWT_BEARER)
    }

    /// Enables `grant` on this grant set.
    #[must_use]
    pub const fn with_grant(self, grant: ClientGrant) -> AllowedGrants {
        AllowedGrants(self.0 | Self::bit_for(grant))
    }

    /// Removes `grant` from this grant set, rejecting removal of the last
    /// remaining grant.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AllowedGrantsError::Empty`] when removing `grant` leaves zero
    /// enabled grant types.
    pub const fn without_grant(
        self,
        grant: ClientGrant,
    ) -> Result<AllowedGrants, AllowedGrantsError> {
        let bits = self.0 & !Self::bit_for(grant);
        if bits == 0 {
            return Err(AllowedGrantsError::Empty);
        }
        Ok(AllowedGrants(bits))
    }

    /// Constructs a validated grant set from a non-empty slice of
    /// [`ClientGrant`] variants.
    ///
    /// Duplicate entries in `grants` are idempotent.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AllowedGrantsError::Empty`] when `grants` is empty.
    pub const fn from_grants(grants: &[ClientGrant]) -> Result<AllowedGrants, AllowedGrantsError> {
        if grants.is_empty() {
            return Err(AllowedGrantsError::Empty);
        }
        let mut bits = 0_u8;
        let mut index = 0;
        while index < grants.len() {
            bits |= Self::bit_for(grants[index]);
            index += 1;
        }
        Ok(AllowedGrants(bits))
    }

    /// Parses a non-empty slice of OAuth 2.1 grant type names, rejecting
    /// empty slices, duplicates, and unknown grant names.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AllowedGrantsError`] when `values` is empty, repeats a grant
    /// type, or contains an unrecognized grant name.
    pub fn parse_slice(values: &[&str]) -> Result<AllowedGrants, AllowedGrantsError> {
        if values.is_empty() {
            return Err(AllowedGrantsError::Empty);
        }
        let mut bits = 0_u8;
        for &raw in values {
            let flag = match raw {
                "authorization_code" => Self::AUTHORIZATION_CODE,
                "refresh_token" => Self::REFRESH_TOKEN,
                "client_credentials" => Self::CLIENT_CREDENTIALS,
                "urn:ietf:params:oauth:grant-type:token-exchange" => Self::TOKEN_EXCHANGE,
                "urn:ietf:params:oauth:grant-type:jwt-bearer" => Self::JWT_BEARER,
                _ => return Err(AllowedGrantsError::Unknown),
            };
            if (bits & flag) != 0 {
                return Err(AllowedGrantsError::Duplicate);
            }
            bits |= flag;
        }
        Ok(AllowedGrants(bits))
    }

    /// Reports whether `authorization_code` is enabled.
    #[must_use]
    pub const fn has_authorization_code(self) -> bool {
        (self.0 & Self::AUTHORIZATION_CODE) != 0
    }

    /// Reports whether `refresh_token` is enabled.
    #[must_use]
    pub const fn has_refresh_token(self) -> bool {
        (self.0 & Self::REFRESH_TOKEN) != 0
    }

    /// Reports whether `client_credentials` is enabled.
    #[must_use]
    pub const fn has_client_credentials(self) -> bool {
        (self.0 & Self::CLIENT_CREDENTIALS) != 0
    }

    /// Reports whether RFC 8693 `token-exchange` is enabled.
    #[must_use]
    pub const fn has_token_exchange(self) -> bool {
        (self.0 & Self::TOKEN_EXCHANGE) != 0
    }

    /// Reports whether RFC 7523 section 2.1 `jwt-bearer` is enabled.
    #[must_use]
    pub const fn has_jwt_bearer(self) -> bool {
        (self.0 & Self::JWT_BEARER) != 0
    }

    /// Returns the enabled grant names in canonical order.
    #[must_use]
    pub fn as_strs(self) -> Vec<&'static str> {
        let mut out = Vec::with_capacity(5);
        if self.has_authorization_code() {
            out.push("authorization_code");
        }
        if self.has_refresh_token() {
            out.push("refresh_token");
        }
        if self.has_client_credentials() {
            out.push("client_credentials");
        }
        if self.has_token_exchange() {
            out.push("urn:ietf:params:oauth:grant-type:token-exchange");
        }
        if self.has_jwt_bearer() {
            out.push("urn:ietf:params:oauth:grant-type:jwt-bearer");
        }
        out
    }
}

/// The reason a client's `grant_types` list was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum AllowedGrantsError {
    /// The grant list is empty.
    #[error("the client must authorize at least one grant type")]
    Empty,
    /// A grant type appeared more than once.
    #[error("the client grant_types list contains a duplicate entry")]
    Duplicate,
    /// An unsupported grant type name was supplied.
    #[error("the client grant_types list contains an unsupported grant type")]
    Unknown,
}

/// The reason a client registration violated a domain invariant.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ClientConfigError {
    /// `authorization_code` is enabled without any registered redirect URIs.
    #[error("authorization_code grant requires at least one registered redirect URI")]
    AuthorizationCodeRequiresRedirects,
    /// `client_credentials` requires a confidential authentication method.
    #[error("client_credentials grant requires confidential client authentication")]
    ClientCredentialsRequiresConfidentialAuth,
    /// `introspect_audiences` requires a confidential authentication method.
    #[error("introspect_audiences requires confidential client authentication")]
    IntrospectAudiencesRequiresConfidentialAuth,
    /// A redirect set client type disagrees with the supplied `ClientType`.
    #[error("the registered redirect set client type disagrees with the client type")]
    ClientTypeMismatch,
    /// `token-exchange` is enabled without a [`DelegationPolicy`].
    #[error("token-exchange grant requires a delegation policy")]
    TokenExchangeRequiresDelegationPolicy,
    /// `token-exchange` requires confidential or `federated_jwt` workload
    /// authentication.
    #[error("token-exchange grant requires confidential or federated workload authentication")]
    TokenExchangeRequiresWorkloadAuth,
    /// `jwt-bearer` requires confidential or `federated_jwt` workload
    /// authentication.
    #[error("jwt-bearer grant requires confidential or federated workload authentication")]
    JwtBearerRequiresWorkloadAuth,
    /// `federated_jwt` clients can authorize only `jwt-bearer` and
    /// `token-exchange`.
    #[error("federated_jwt clients cannot authorize interactive or client_credentials grants")]
    FederatedJwtUnsupportedGrant,
    /// `delegation_policy.allowed_target_audiences` is not a subset of the
    /// client's registered `audience`.
    #[error("delegation allowed_target_audiences must be a subset of client audience")]
    DelegationAudienceExceedsClientAudience,
    /// `tokens_per_minute` is configured on a public [`ClientAuth::None`]
    /// client.
    #[error("tokens_per_minute requires an authenticated confidential or federated_jwt client")]
    PublicClientQuotaUnsupported,
    /// More than [`MAX_CLIENT_AUTHZ_DETAILS_TYPES`] `authorization_details`
    /// types were configured.
    #[error("client exceeds the maximum allowed authorization_details_types count")]
    TooManyAuthorizationDetailsTypes,
}

/// The client authentication method enforced at token, revocation,
/// introspection, and pushed authorization request endpoints.
///
/// # Security invariant
///
/// The enum is closed over public (`None`), HTTP Basic (`SecretBasic`),
/// `private_key_jwt` (`PrivateKeyJwt`), PKI mutual TLS (`TlsClientAuth`),
/// self-signed certificate mutual TLS (`SelfSignedTlsClientAuth`), and
/// secretless external workload federation (`FederatedJwt`). Public clients
/// cannot authenticate to confidential or workload-only endpoints.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientAuth {
    /// A public client that identifies itself by `client_id` without a secret.
    None,
    /// A confidential client authenticated via RFC 6749 section 2.3.1 HTTP Basic.
    SecretBasic(ClientSecretHash),
    /// A confidential client authenticated via RFC 7523 and RFC 10070
    /// `private_key_jwt` assertions verified against a registered public JWK set.
    PrivateKeyJwt(ClientPublicKeySet),
    /// A confidential client authenticated via RFC 8705 section 2.1 PKI mutual
    /// TLS certificate subject or SAN matching.
    TlsClientAuth(TlsClientAuthSubject),
    /// A confidential client authenticated via RFC 8705 section 2.2
    /// self-signed mutual TLS leaf certificate thumbprint matching.
    SelfSignedTlsClientAuth(ClientCertThumbprintSet),
    /// A secretless workload client authenticated through an external
    /// [`crate::TrustedIssuer`] assertion on `jwt-bearer` or `token-exchange`.
    FederatedJwt(FederatedWorkloadBinding),
}

impl ClientAuth {
    /// Reports whether this client authenticates confidentially via a static
    /// secret, `private_key_jwt`, or mutual TLS certificate.
    #[must_use]
    pub const fn is_confidential(&self) -> bool {
        matches!(
            self,
            ClientAuth::SecretBasic(_)
                | ClientAuth::PrivateKeyJwt(_)
                | ClientAuth::TlsClientAuth(_)
                | ClientAuth::SelfSignedTlsClientAuth(_)
        )
    }

    /// Reports whether this client uses secretless external workload
    /// federation (`ClientAuth::FederatedJwt`).
    #[must_use]
    pub const fn is_federated_jwt(&self) -> bool {
        matches!(self, ClientAuth::FederatedJwt(_))
    }

    /// Reports whether this client authenticates with mutual TLS.
    #[must_use]
    pub const fn is_mtls(&self) -> bool {
        matches!(
            self,
            ClientAuth::TlsClientAuth(_) | ClientAuth::SelfSignedTlsClientAuth(_)
        )
    }

    /// Returns the registered OAuth 2.0 authentication method name.
    #[must_use]
    pub const fn method_name(&self) -> &'static str {
        match self {
            ClientAuth::None => "none",
            ClientAuth::SecretBasic(_) => "client_secret_basic",
            ClientAuth::PrivateKeyJwt(_) => "private_key_jwt",
            ClientAuth::TlsClientAuth(_) => "tls_client_auth",
            ClientAuth::SelfSignedTlsClientAuth(_) => "self_signed_tls_client_auth",
            ClientAuth::FederatedJwt(_) => "federated_jwt",
        }
    }
}

/// Sender-constraining requirement enforced on access tokens issued to a
/// [`Client`].
///
/// # Security invariant
///
/// Expresses optional bearer tokens, DPoP binding (RFC 9449), and mutual TLS
/// certificate binding (RFC 8705 section 3) as mutually exclusive variants so
/// a client cannot require conflicting token-binding schemes.
#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
pub enum TokenBindingPolicy {
    /// Issue bearer tokens unless the client presents a valid binding proof.
    #[default]
    Optional,
    /// Require DPoP proof-of-possession binding (`cnf.jkt`, RFC 9449).
    Dpop,
    /// Require mutual TLS client certificate binding (`cnf.x5t#S256`,
    /// RFC 8705 section 3).
    MtlsCertificate,
}

/// Unvalidated client registration parameters submitted to [`Client::build`].
///
/// # Security invariant
///
/// Every cross-field registration invariant is validated atomically inside
/// [`Client::build`] so a partially configured or inconsistent [`Client`]
/// cannot exist. Refresh-token issuance is governed exclusively by
/// [`AllowedGrants::has_refresh_token`] with no separate boolean flag, and
/// access-token sender-constraining uses [`TokenBindingPolicy`] so DPoP and
/// mutual TLS certificate binding cannot conflict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSpec {
    /// Unique client identifier.
    pub id: ClientId,
    /// Application type governing redirect URI rules.
    pub client_type: ClientType,
    /// Registered authorization redirect URIs (required when
    /// `authorization_code` is enabled).
    pub redirects: Option<RegisteredRedirects>,
    /// Maximum scope set that this client can request.
    pub scopes: Scope,
    /// Resource audiences carried on issued access tokens.
    pub audience: Audience,
    /// Optional per-client access-token lifetime override.
    pub access_token_lifetime: Option<Lifetime>,
    /// Client authentication method enforced at back-channel endpoints.
    pub auth: ClientAuth,
    /// Closed set of authorized OAuth 2.1 grant types.
    pub allowed_grants: AllowedGrants,
    /// Whether authorization requests for this client must use PAR (RFC 9126).
    pub require_pushed_authorization_requests: bool,
    /// Sender-constraining policy enforced on access tokens issued to this
    /// client.
    pub token_binding: TokenBindingPolicy,
    /// Optional resource audiences that this confidential client can introspect.
    pub introspect_audiences: Option<Audience>,
    /// Optional registered post-logout redirect URIs for RP-initiated logout.
    pub post_logout_redirects: Option<RegisteredRedirects>,
    /// Lifecycle status, optional ephemeral expiry, and owner contact metadata.
    pub lifecycle: ClientLifecycle,
    /// Optional workload token lifetime ceiling and per-minute issuance quota.
    pub workload_governance: WorkloadGovernance,
    /// Optional delegation-only RFC 8693 token exchange policy.
    pub delegation_policy: Option<DelegationPolicy>,
    /// Allowlisted RFC 9396 `authorization_details` `type` identifiers.
    pub authorization_details_types: Vec<AuthorizationDetailType>,
}

impl ClientSpec {
    /// Creates a specification for a public interactive client authorizing
    /// `authorization_code` and `refresh_token`.
    ///
    /// Callers can adjust fields on the returned [`ClientSpec`] before passing
    /// it to [`Client::build`].
    #[must_use]
    pub fn interactive(
        id: ClientId,
        redirects: RegisteredRedirects,
        scopes: Scope,
        audience: Audience,
    ) -> ClientSpec {
        let client_type = redirects.client_type();
        ClientSpec {
            id,
            client_type,
            redirects: Some(redirects),
            scopes,
            audience,
            access_token_lifetime: None,
            auth: ClientAuth::None,
            allowed_grants: AllowedGrants::default_interactive(),
            require_pushed_authorization_requests: false,
            token_binding: TokenBindingPolicy::Optional,
            introspect_audiences: None,
            post_logout_redirects: None,
            lifecycle: ClientLifecycle::active(),
            workload_governance: WorkloadGovernance::none(),
            delegation_policy: None,
            authorization_details_types: Vec::new(),
        }
    }

    /// Creates a specification for a `client_credentials` service account with
    /// no browser redirects and refresh tokens disabled.
    ///
    /// Pass the returned specification to [`Client::build`] to enforce that
    /// `auth` is confidential.
    #[must_use]
    pub fn service(
        id: ClientId,
        scopes: Scope,
        audience: Audience,
        auth: ClientAuth,
    ) -> ClientSpec {
        ClientSpec {
            id,
            client_type: ClientType::Web,
            redirects: None,
            scopes,
            audience,
            access_token_lifetime: None,
            auth,
            allowed_grants: AllowedGrants::client_credentials_only(),
            require_pushed_authorization_requests: false,
            token_binding: TokenBindingPolicy::Optional,
            introspect_audiences: None,
            post_logout_redirects: None,
            lifecycle: ClientLifecycle::active(),
            workload_governance: WorkloadGovernance::none(),
            delegation_policy: None,
            authorization_details_types: Vec::new(),
        }
    }
}

/// A registered application, dynamically resolved metadata-document client, or
/// backend service that requests tokens.
///
/// The value carries the identifier (from which [`Client::origin`] is derived),
/// client type, optional redirect URIs (required whenever `authorization_code`
/// is enabled), scopes, audience, optional access-token lifetime override,
/// authentication policy, authorized grant types, optional PAR requirement,
/// [`TokenBindingPolicy`], introspection audiences, optional post-logout
/// redirect URIs, lifecycle governance, workload rate and TTL limits, optional
/// delegation-only token exchange policy, and allowlisted RFC 9396
/// `authorization_details` types.
///
/// # Security invariant
///
/// Every registered [`Client`] passes [`Client::build`] at construction, and
/// every dynamic metadata-document [`Client`] passes
/// `cimd::parse_metadata_document`:
///
/// - `authorization_code` always pairs with a validated [`RegisteredRedirects`]
///   set matching `client_type`.
/// - Every supplied redirect set (`redirects` and `post_logout_redirects`)
///   matches `client_type`.
/// - `client_credentials` and `introspect_audiences` always require
///   confidential authentication.
/// - [`TokenBindingPolicy`] makes simultaneous DPoP and mutual TLS
///   certificate-bound access-token requirements unrepresentable.
/// - `token-exchange` always carries a delegation-only [`DelegationPolicy`]
///   and confidential or `federated_jwt` authentication.
/// - `federated_jwt` clients authorize only `jwt-bearer` and `token-exchange`.
/// - `tokens_per_minute` requires an authenticated client (`ClientAuth::None`
///   cannot configure a per-client issuance quota).
/// - Refresh-token issuance is determined solely by
///   `allowed_grants.has_refresh_token()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Client {
    id: ClientIdentifier,
    client_type: ClientType,
    redirects: Option<RegisteredRedirects>,
    scopes: Scope,
    audience: Audience,
    access_token_lifetime: Option<Lifetime>,
    /// Authentication method required for this client.
    auth: ClientAuth,
    /// Authorized OAuth 2.1 grant types for this client.
    allowed_grants: AllowedGrants,
    /// Whether authorization requests for this client must use PAR (RFC 9126).
    require_pushed_authorization_requests: bool,
    /// Sender-constraining policy enforced on access tokens issued to this
    /// client.
    token_binding: TokenBindingPolicy,
    /// Resource audiences this confidential client is authorized to introspect.
    introspect_audiences: Option<Audience>,
    /// Optional registered post-logout redirect URIs for RP-initiated logout.
    post_logout_redirects: Option<RegisteredRedirects>,
    /// Lifecycle status, optional ephemeral expiry, and owner contact metadata.
    lifecycle: ClientLifecycle,
    /// Optional workload token lifetime ceiling and per-minute issuance quota.
    workload_governance: WorkloadGovernance,
    /// Optional delegation-only RFC 8693 token exchange policy.
    delegation_policy: Option<DelegationPolicy>,
    /// Allowlisted RFC 9396 `authorization_details` `type` identifiers.
    authorization_details_types: Vec<AuthorizationDetailType>,
}

impl Client {
    /// Builds a validated [`Client`] from a [`ClientSpec`], enforcing every
    /// cross-field registration invariant atomically.
    ///
    /// # Security invariant
    ///
    /// Refuses interactive grants without redirect URIs, mismatched
    /// [`ClientType`] redirect sets, public
    /// `client_credentials`/`token-exchange`/`jwt-bearer` clients,
    /// `federated_jwt` clients enabling interactive or `client_credentials`
    /// grants, public clients with `introspect_audiences`, and public clients
    /// configuring `tokens_per_minute`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ClientConfigError`] when any registration invariant fails.
    pub fn build(spec: ClientSpec) -> Result<Client, ClientConfigError> {
        if spec.allowed_grants.has_authorization_code() && spec.redirects.is_none() {
            return Err(ClientConfigError::AuthorizationCodeRequiresRedirects);
        }
        if let Some(ref set) = spec.redirects
            && set.client_type() != spec.client_type
        {
            return Err(ClientConfigError::ClientTypeMismatch);
        }
        if let Some(ref set) = spec.post_logout_redirects
            && set.client_type() != spec.client_type
        {
            return Err(ClientConfigError::ClientTypeMismatch);
        }
        if spec.allowed_grants.has_client_credentials() && !spec.auth.is_confidential() {
            return Err(ClientConfigError::ClientCredentialsRequiresConfidentialAuth);
        }
        if spec.introspect_audiences.is_some() && !spec.auth.is_confidential() {
            return Err(ClientConfigError::IntrospectAudiencesRequiresConfidentialAuth);
        }
        if matches!(spec.auth, ClientAuth::None)
            && spec.workload_governance.tokens_per_minute().is_some()
        {
            return Err(ClientConfigError::PublicClientQuotaUnsupported);
        }
        if spec.auth.is_federated_jwt()
            && (spec.allowed_grants.has_authorization_code()
                || spec.allowed_grants.has_refresh_token()
                || spec.allowed_grants.has_client_credentials())
        {
            return Err(ClientConfigError::FederatedJwtUnsupportedGrant);
        }
        if spec.allowed_grants.has_token_exchange() {
            if !spec.auth.is_confidential() && !spec.auth.is_federated_jwt() {
                return Err(ClientConfigError::TokenExchangeRequiresWorkloadAuth);
            }
            if spec.delegation_policy.is_none() {
                return Err(ClientConfigError::TokenExchangeRequiresDelegationPolicy);
            }
        }
        if spec.allowed_grants.has_jwt_bearer()
            && !spec.auth.is_confidential()
            && !spec.auth.is_federated_jwt()
        {
            return Err(ClientConfigError::JwtBearerRequiresWorkloadAuth);
        }
        if let Some(ref delegation) = spec.delegation_policy
            && let Some(target_aud) = delegation.allowed_target_audiences()
            && !target_aud.is_subset_of(&spec.audience)
        {
            return Err(ClientConfigError::DelegationAudienceExceedsClientAudience);
        }
        let mut unique_authz_types = Vec::with_capacity(spec.authorization_details_types.len());
        for detail_type in spec.authorization_details_types {
            if !unique_authz_types.contains(&detail_type) {
                if unique_authz_types.len() == MAX_CLIENT_AUTHZ_DETAILS_TYPES {
                    return Err(ClientConfigError::TooManyAuthorizationDetailsTypes);
                }
                unique_authz_types.push(detail_type);
            }
        }
        Ok(Client {
            id: ClientIdentifier::Registered(spec.id),
            client_type: spec.client_type,
            redirects: spec.redirects,
            scopes: spec.scopes,
            audience: spec.audience,
            access_token_lifetime: spec.access_token_lifetime,
            auth: spec.auth,
            allowed_grants: spec.allowed_grants,
            require_pushed_authorization_requests: spec.require_pushed_authorization_requests,
            token_binding: spec.token_binding,
            introspect_audiences: spec.introspect_audiences,
            post_logout_redirects: spec.post_logout_redirects,
            lifecycle: spec.lifecycle,
            workload_governance: spec.workload_governance,
            delegation_policy: spec.delegation_policy,
            authorization_details_types: unique_authz_types,
        })
    }

    /// Constructs a dynamic [`Client`] validated from a Client ID Metadata
    /// Document URL inside `crate::cimd`.
    ///
    /// # Security invariant
    ///
    /// Crate-private constructor reachable exclusively from CIMD document
    /// validation so dynamic clients always derive
    /// [`ClientOrigin::MetadataDocument`], never carry static client secrets
    /// or `client_credentials`, and inherit operator-governed policy ceilings.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_metadata_document(
        url: ClientMetadataUrl,
        redirects: RegisteredRedirects,
        scopes: Scope,
        audience: Audience,
        auth: ClientAuth,
        allowed_grants: AllowedGrants,
        require_pushed_authorization_requests: bool,
        token_binding: TokenBindingPolicy,
        access_token_lifetime: Option<Lifetime>,
        authorization_details_types: Vec<AuthorizationDetailType>,
    ) -> Client {
        let client_type = redirects.client_type();
        Client {
            id: ClientIdentifier::MetadataUrl(url),
            client_type,
            redirects: Some(redirects),
            scopes,
            audience,
            access_token_lifetime,
            auth,
            allowed_grants,
            require_pushed_authorization_requests,
            token_binding,
            introspect_audiences: None,
            post_logout_redirects: None,
            lifecycle: ClientLifecycle::active(),
            workload_governance: WorkloadGovernance::none(),
            delegation_policy: None,
            authorization_details_types,
        }
    }

    /// Creates a public interactive client that uses the deployment
    /// access-token lifetime and authorizes `authorization_code` and
    /// `refresh_token`.
    ///
    /// The client type is read from the redirect set, which validated that set
    /// against it, so a client cannot hold one type and a rule for another.
    ///
    /// # Security invariant
    ///
    /// Delegates to [`Client::build`] with validated interactive defaults, so
    /// every constructed client obeys the full registration invariant set.
    #[must_use]
    pub fn new(
        id: ClientId,
        redirects: RegisteredRedirects,
        scopes: Scope,
        audience: Audience,
    ) -> Client {
        Client::build(ClientSpec::interactive(id, redirects, scopes, audience))
            .expect("interactive defaults satisfy all client configuration invariants")
    }

    /// Returns a copy of this client with a replaced public verification key
    /// set when the client uses [`ClientAuth::PrivateKeyJwt`], or `None` for
    /// clients using other authentication methods.
    ///
    /// # Security invariant
    ///
    /// Preserves every other client invariant and refuses to change the
    /// authentication method of non-`private_key_jwt` clients.
    #[must_use]
    pub fn replace_jwks(&self, jwks: ClientPublicKeySet) -> Option<Client> {
        if !matches!(self.auth, ClientAuth::PrivateKeyJwt(_)) {
            return None;
        }
        let mut updated = self.clone();
        updated.auth = ClientAuth::PrivateKeyJwt(jwks);
        Some(updated)
    }

    /// Returns a copy of this client with an updated [`ClientStatus`].
    ///
    /// # Security invariant
    ///
    /// Preserves every registration, authentication, expiry, and governance
    /// invariant while toggling operational active/suspended status.
    #[must_use]
    pub fn with_status(&self, status: ClientStatus) -> Client {
        let mut updated = self.clone();
        updated.lifecycle = updated.lifecycle.with_status(status);
        updated
    }

    /// Returns the registered post-logout redirect set, if configured.
    ///
    /// # Security invariant
    ///
    /// Exposes only the [`RegisteredRedirects`] matcher, preventing callers
    /// from iterating or loosening the exact-match rule.
    #[must_use]
    pub fn post_logout_redirects(&self) -> Option<&RegisteredRedirects> {
        self.post_logout_redirects.as_ref()
    }

    /// Returns the protocol identifier (registered [`ClientId`] or dynamic
    /// [`ClientMetadataUrl`]).
    ///
    /// # Security invariant
    ///
    /// The returned value is the exact registered or metadata-document
    /// identifier, so comparisons against received identifiers match byte for
    /// byte.
    #[must_use]
    pub fn id(&self) -> &ClientIdentifier {
        &self.id
    }

    /// Returns the registered [`ClientId`] when this client came from operator
    /// registration, or `None` for a dynamic metadata-document client.
    #[must_use]
    pub const fn registered_id(&self) -> Option<&ClientId> {
        self.id.as_registered()
    }

    /// Returns the provenance of this client (`Registered` or
    /// `MetadataDocument`), derived from [`Client::id`].
    #[must_use]
    pub const fn origin(&self) -> ClientOrigin {
        match self.id {
            ClientIdentifier::Registered(_) => ClientOrigin::Registered,
            ClientIdentifier::MetadataUrl(_) => ClientOrigin::MetadataDocument,
        }
    }

    /// Returns the allowlisted RFC 9396 `authorization_details` `type`
    /// identifiers configured for this client.
    ///
    /// # Security invariant
    ///
    /// Empty by default so RFC 9396 requests fail closed unless an operator
    /// explicitly allowlists specific types.
    #[must_use]
    pub fn authorization_details_types(&self) -> &[AuthorizationDetailType] {
        &self.authorization_details_types
    }

    /// Returns the client type that the redirect set was validated against.
    ///
    /// # Security invariant
    ///
    /// The value decides whether a cleartext redirect is admissible, so it is
    /// the type that the set was built with and not a value that a later caller
    /// supplies.
    #[must_use]
    pub const fn client_type(&self) -> ClientType {
        self.client_type
    }

    /// Returns the registered redirect set, when configured.
    ///
    /// # Security invariant
    ///
    /// Always `Some` when `authorization_code` is enabled; `None` for pure
    /// non-interactive service or workload accounts with no browser redirects.
    #[must_use]
    pub fn redirects(&self) -> Option<&RegisteredRedirects> {
        self.redirects.as_ref()
    }

    /// Returns the authorized OAuth 2.1 grant types for this client.
    #[must_use]
    pub const fn allowed_grants(&self) -> AllowedGrants {
        self.allowed_grants
    }

    /// Reports whether authorization requests for this client must use PAR.
    #[must_use]
    pub const fn requires_pushed_authorization_requests(&self) -> bool {
        self.require_pushed_authorization_requests
    }

    /// Returns the sender-constraining policy enforced on access tokens issued
    /// to this client.
    #[must_use]
    pub const fn token_binding(&self) -> TokenBindingPolicy {
        self.token_binding
    }

    /// Reports whether access tokens issued to this client must be DPoP-bound.
    #[must_use]
    pub const fn requires_dpop_bound_access_tokens(&self) -> bool {
        matches!(self.token_binding, TokenBindingPolicy::Dpop)
    }

    /// Reports whether access tokens issued to this client must be bound to
    /// the presenting mutual TLS client certificate (`cnf.x5t#S256`).
    #[must_use]
    pub const fn requires_tls_client_certificate_bound_access_tokens(&self) -> bool {
        matches!(self.token_binding, TokenBindingPolicy::MtlsCertificate)
    }

    /// Returns the lifecycle status, optional ephemeral expiry, and owner
    /// contact metadata for this client.
    #[must_use]
    pub const fn lifecycle(&self) -> &ClientLifecycle {
        &self.lifecycle
    }

    /// Returns the non-human workload governance limits for this client.
    #[must_use]
    pub const fn workload_governance(&self) -> WorkloadGovernance {
        self.workload_governance
    }

    /// Returns the delegation-only RFC 8693 token exchange policy, when
    /// configured.
    #[must_use]
    pub const fn delegation_policy(&self) -> Option<&DelegationPolicy> {
        self.delegation_policy.as_ref()
    }

    /// Returns the scopes that the client can request.
    ///
    /// # Security invariant
    ///
    /// The set is the registered grant, so a request that asks for a token
    /// outside it is refused rather than narrowed silently.
    #[must_use]
    pub fn scopes(&self) -> &Scope {
        &self.scopes
    }

    /// Returns the audience that a token for this client carries.
    ///
    /// # Security invariant
    ///
    /// The audience is a parsed set, so the token audience and the scope set
    /// form one validated pair and a resource server cannot receive a token
    /// intended for another recipient.
    #[must_use]
    pub fn audience(&self) -> &Audience {
        &self.audience
    }

    /// Returns the access-token lifetime that this client overrides.
    ///
    /// # Security invariant
    ///
    /// The value is absent unless an operator set it, and a caller must resolve
    /// it through [`crate::Policy::access_token_lifetime_for`], which is the one
    /// place that applies the merge.
    #[must_use]
    pub const fn access_token_lifetime_override(&self) -> Option<Lifetime> {
        self.access_token_lifetime
    }

    /// Returns the authentication method configured for this client.
    ///
    /// # Security invariant
    ///
    /// Confidential clients hold a one-way secret hash that renders redacted
    /// in debug output.
    #[must_use]
    pub const fn auth(&self) -> &ClientAuth {
        &self.auth
    }

    /// Reports whether authorization-code exchanges issue rotating refresh
    /// tokens for this client.
    #[must_use]
    pub const fn issues_refresh_tokens(&self) -> bool {
        self.allowed_grants.has_refresh_token()
    }

    /// Returns the optional set of resource audiences that this client is
    /// authorized to introspect.
    #[must_use]
    pub const fn introspect_audiences(&self) -> Option<&Audience> {
        self.introspect_audiences.as_ref()
    }

    /// Reports whether this client is authorized to introspect a token issued
    /// to `token_client` with audience `token_audience`.
    ///
    /// # Security invariant
    ///
    /// Public clients always return `false`. Confidential clients return `true`
    /// only when the token was issued to this client or when at least one entry
    /// of `token_audience` appears in `introspect_audiences`, enforcing RFC 7662
    /// section 4 resource authorization.
    #[must_use]
    pub fn can_introspect(
        &self,
        token_client: &ClientIdentifier,
        token_audience: &Audience,
    ) -> bool {
        if !self.auth.is_confidential() {
            return false;
        }
        if &self.id == token_client {
            return true;
        }
        let Some(allowed) = &self.introspect_audiences else {
            return false;
        };
        token_audience
            .entries()
            .any(|target| allowed.entries().any(|permitted| permitted == target))
    }
}

/// The structural fault that the two operator-written identifiers share.
///
/// The enum is crate visible and each newtype maps it to its own public error,
/// so a caller reads an error that names the value that it parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IdentifierFault {
    /// The value is empty.
    Empty,
    /// The value is longer than the bound.
    TooLong,
    /// The value carries a byte outside the alphabet.
    ForbiddenCharacter,
}

/// Validates the alphabet and the bound that every server-issued identifier
/// that an operator writes shares.
pub(crate) fn identifier_fault(value: &str) -> Option<IdentifierFault> {
    if value.is_empty() {
        return Some(IdentifierFault::Empty);
    }
    if value.len() > CLIENT_ID_MAX_LENGTH {
        return Some(IdentifierFault::TooLong);
    }
    for byte in value.bytes() {
        if !is_identifier_byte(byte) {
            return Some(IdentifierFault::ForbiddenCharacter);
        }
    }
    None
}

/// Reports whether a byte belongs to the unreserved set of RFC 3986 section
/// 2.3.
pub(crate) const fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.' || byte == b'_' || byte == b'~'
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn short_identifier_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(proptest::sample::select(b"abcXYZ019-._~".as_slice()), 1..=4)
            .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    fn identifier_strategy() -> impl Strategy<Value = String> {
        proptest::collection::vec(
            proptest::sample::select(b"abcXYZ019-._~".as_slice()),
            1..=CLIENT_ID_MAX_LENGTH,
        )
        .prop_map(|bytes| String::from_utf8(bytes).expect("ASCII bytes"))
    }

    proptest! {
        // Every value that the alphabet admits parses, and the parse returns
        // the exact text that it received.
        #[test]
        fn the_identifier_alphabet_round_trips(value in identifier_strategy()) {
            let parsed = ClientId::parse(&value).expect("the value is in the alphabet");
            prop_assert_eq!(parsed.as_str(), value.as_str());
            prop_assert_eq!(parsed.to_string(), value.clone());
            prop_assert_eq!(ClientId::from_str(&value), Ok(parsed));
        }

        // Every value that carries a byte outside the alphabet is refused, and
        // the refusal does not depend on the position of the byte.
        #[test]
        fn a_byte_outside_the_alphabet_is_refused(
            head in short_identifier_strategy(),
            tail in short_identifier_strategy(),
            outsider in 0u8..=255,
        ) {
            prop_assume!(!is_identifier_byte(outsider) && outsider.is_ascii());
            let value = format!("{head}{}{tail}", char::from(outsider));
            prop_assert_eq!(ClientId::parse(&value), Err(ClientIdError::ForbiddenCharacter));
        }

        // A value that exceeds the bound is refused, and one that reaches the
        // bound is accepted.
        #[test]
        fn the_length_bound_is_exact(extra in 0usize..=8) {
            let value = "a".repeat(CLIENT_ID_MAX_LENGTH + extra);
            let parsed = ClientId::parse(&value);
            if extra == 0 {
                prop_assert!(parsed.is_ok());
            } else {
                prop_assert_eq!(parsed, Err(ClientIdError::TooLong));
            }
        }
    }

    #[test]
    fn an_empty_identifier_is_refused() {
        assert_eq!(ClientId::parse(""), Err(ClientIdError::Empty));
    }

    #[test]
    fn a_received_value_that_names_a_character_outside_the_alphabet_is_refused() {
        for value in [
            "sample app",
            "sample+app",
            "sample/app",
            "sample:app",
            "sämple",
        ] {
            assert_eq!(
                ClientId::parse(value),
                Err(ClientIdError::ForbiddenCharacter),
                "{value}"
            );
        }
    }

    #[test]
    fn the_alphabet_is_closed_under_the_unreserved_set() {
        for byte in 0u8..=255 {
            let in_set = byte.is_ascii_alphanumeric()
                || byte == b'-'
                || byte == b'.'
                || byte == b'_'
                || byte == b'~';
            assert_eq!(is_identifier_byte(byte), in_set, "{byte}");
        }
    }

    #[test]
    fn client_secret_hash_parses_verifies_and_redacts() {
        let hash = ClientSecretHash::from_secret_bytes(b"super-secret-256-bit-client-key!");
        let encoded = hash.encode_verifier();
        assert!(encoded.starts_with("sha256$"));
        assert_eq!(encoded.len(), crate::digest::SHA256_VERIFIER_LENGTH);
        assert_eq!(ClientSecretHash::parse_verifier(&encoded), Ok(hash.clone()));
        assert!(hash.matches(&Secret::new(String::from(
            "super-secret-256-bit-client-key!"
        ))));
        assert!(!hash.matches(&Secret::new(String::from("wrong-secret"))));
        assert_eq!(format!("{hash:?}"), "ClientSecretHash(<redacted>)");
        assert_eq!(
            ClientSecretHash::parse_verifier("plain$abc"),
            Err(ClientSecretError::Malformed)
        );
        assert_eq!(
            ClientSecretHash::parse_verifier(&format!("{}=", encoded.as_str())),
            Err(ClientSecretError::Malformed)
        );
    }

    #[test]
    fn can_introspect_requires_confidential_auth_and_client_or_audience_match() {
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let scopes = Scope::parse("example:read").unwrap();
        let api_a = Audience::parse(&["https://api-a.example.test"]).unwrap();
        let api_b = Audience::parse(&["https://api-b.example.test"]).unwrap();
        let id_a = ClientId::parse("client-a").unwrap();
        let id_b = ClientId::parse("client-b").unwrap();

        let mut public_spec = ClientSpec::interactive(
            id_a.clone(),
            redirects.clone(),
            scopes.clone(),
            api_a.clone(),
        );
        public_spec.introspect_audiences = Some(api_a.clone());
        assert_eq!(
            Client::build(public_spec),
            Err(ClientConfigError::IntrospectAudiencesRequiresConfidentialAuth)
        );

        let id_a_ident = ClientIdentifier::from(id_a.clone());
        let id_b_ident = ClientIdentifier::from(id_b.clone());
        let public = Client::new(
            id_a.clone(),
            redirects.clone(),
            scopes.clone(),
            api_a.clone(),
        );
        assert!(!public.can_introspect(&id_a_ident, &api_a));

        let secret = ClientSecretHash::from_secret_bytes(b"secret-key-bytes-for-client-a");
        let mut conf_spec = ClientSpec::interactive(id_a.clone(), redirects, scopes, api_a.clone());
        conf_spec.auth = ClientAuth::SecretBasic(secret);
        conf_spec.introspect_audiences = Some(api_a.clone());
        let confidential = Client::build(conf_spec).expect("valid confidential client");
        assert!(confidential.can_introspect(&id_a_ident, &api_b));
        assert!(confidential.can_introspect(&id_b_ident, &api_a));
        assert!(!confidential.can_introspect(&id_b_ident, &api_b));
    }

    #[test]
    fn allowed_grants_parses_valid_sets_and_rejects_invalid_sets() {
        let default = AllowedGrants::default_interactive();
        assert!(default.has_authorization_code());
        assert!(default.has_refresh_token());
        assert!(!default.has_client_credentials());
        assert_eq!(
            default.as_strs(),
            vec!["authorization_code", "refresh_token"]
        );

        let service = AllowedGrants::client_credentials_only();
        assert!(!service.has_authorization_code());
        assert!(!service.has_refresh_token());
        assert!(service.has_client_credentials());
        assert_eq!(service.as_strs(), vec!["client_credentials"]);

        let all = AllowedGrants::parse_slice(&[
            "authorization_code",
            "refresh_token",
            "client_credentials",
        ])
        .unwrap();
        assert_eq!(
            all.as_strs(),
            vec!["authorization_code", "refresh_token", "client_credentials"]
        );

        assert_eq!(
            AllowedGrants::parse_slice(&[]),
            Err(AllowedGrantsError::Empty)
        );
        assert_eq!(
            AllowedGrants::parse_slice(&["client_credentials", "client_credentials"]),
            Err(AllowedGrantsError::Duplicate)
        );
        assert_eq!(
            AllowedGrants::parse_slice(&["password"]),
            Err(AllowedGrantsError::Unknown)
        );

        assert_eq!(
            AllowedGrants::from_grants(&[]),
            Err(AllowedGrantsError::Empty)
        );
        let composed = AllowedGrants::from_grants(&[
            ClientGrant::AuthorizationCode,
            ClientGrant::TokenExchange,
            ClientGrant::TokenExchange,
        ])
        .unwrap();
        assert!(composed.has_authorization_code());
        assert!(!composed.has_refresh_token());
        assert!(composed.has_token_exchange());
        assert!(
            composed
                .with_grant(ClientGrant::RefreshToken)
                .has_refresh_token()
        );
        let narrowed = composed
            .without_grant(ClientGrant::TokenExchange)
            .expect("authorization_code remains");
        assert!(!narrowed.has_token_exchange());
        assert_eq!(
            narrowed.without_grant(ClientGrant::AuthorizationCode),
            Err(AllowedGrantsError::Empty)
        );
    }

    #[test]
    fn client_build_enforces_all_cross_field_invariants() {
        let id = ClientId::parse("billing-worker").unwrap();
        let scopes = Scope::parse("billing:write").unwrap();
        let audience = Audience::parse(&["https://billing.example.test"]).unwrap();

        assert_eq!(
            Client::build(ClientSpec::service(
                id.clone(),
                scopes.clone(),
                audience.clone(),
                ClientAuth::None
            )),
            Err(ClientConfigError::ClientCredentialsRequiresConfidentialAuth)
        );

        let key = carozo_crypto::Es256SigningKey::from_scalar([11u8; 32]).unwrap();
        let (x, y) = key.public_key().coordinates();
        let jwks = ClientPublicKeySet::new(vec![
            crate::key::PublicKey::es256(crate::key::KeyId::parse("svc-k1").unwrap(), x, y)
                .unwrap(),
        ])
        .unwrap();

        let service = Client::build(ClientSpec::service(
            id.clone(),
            scopes.clone(),
            audience.clone(),
            ClientAuth::PrivateKeyJwt(jwks.clone()),
        ))
        .expect("private_key_jwt service account");
        assert!(service.auth().is_confidential());
        assert_eq!(service.auth().method_name(), "private_key_jwt");
        assert!(service.redirects().is_none());
        assert!(!service.issues_refresh_tokens());
        assert!(service.allowed_grants().has_client_credentials());
        assert!(!service.allowed_grants().has_authorization_code());
        assert!(service.can_introspect(&ClientIdentifier::from(id.clone()), &audience));
        assert!(service.replace_jwks(jwks).is_some());

        let mut bad_interactive = ClientSpec::service(
            id.clone(),
            scopes.clone(),
            audience.clone(),
            ClientAuth::None,
        );
        bad_interactive.allowed_grants = AllowedGrants::default_interactive();
        assert_eq!(
            Client::build(bad_interactive),
            Err(ClientConfigError::AuthorizationCodeRequiresRedirects)
        );

        let web_redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/cb"]).unwrap();
        let native_post_logout =
            RegisteredRedirects::new(ClientType::Native, &["http://127.0.0.1:5173/logout"])
                .unwrap();
        let mut mismatched_post_logout = ClientSpec::interactive(
            id.clone(),
            web_redirects.clone(),
            scopes.clone(),
            audience.clone(),
        );
        mismatched_post_logout.post_logout_redirects = Some(native_post_logout);
        assert_eq!(
            Client::build(mismatched_post_logout),
            Err(ClientConfigError::ClientTypeMismatch)
        );

        let mut public_with_quota = ClientSpec::interactive(
            id.clone(),
            web_redirects.clone(),
            scopes.clone(),
            audience.clone(),
        );
        public_with_quota.workload_governance = WorkloadGovernance::new(None, Some(60)).unwrap();
        assert_eq!(
            Client::build(public_with_quota),
            Err(ClientConfigError::PublicClientQuotaUnsupported)
        );

        let mut confidential_with_quota =
            ClientSpec::interactive(id, web_redirects, scopes, audience);
        confidential_with_quota.auth =
            ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"quota-secret-value"));
        confidential_with_quota.workload_governance =
            WorkloadGovernance::new(None, Some(60)).unwrap();
        assert!(Client::build(confidential_with_quota).is_ok());
    }

    #[test]
    fn client_metadata_url_and_identifier_enforce_strict_https_and_path_rules() {
        let url = ClientMetadataUrl::parse("https://agent.example.test/oauth/client.json")
            .expect("valid metadata url");
        assert_eq!(url.host(), "agent.example.test");
        assert_eq!(url.path_and_query(), "/oauth/client.json");

        // Rejects non-https, empty/root path, dot segments, fragments, userinfo, and overlong URLs.
        for bad in [
            "http://agent.example.test/oauth/client.json",
            "https://agent.example.test",
            "https://agent.example.test/",
            "https://agent.example.test/a/../b",
            "https://agent.example.test/./client.json",
            "https://agent.example.test/%2e%2e/client.json",
            "https://agent.example.test/client.json#frag",
            "https://user:pass@agent.example.test/client.json",
            "https://agent.example.test./oauth/client.json",
            "https://.agent.example.test/oauth/client.json",
            "https://agent..example.test/oauth/client.json",
        ] {
            assert!(
                ClientMetadataUrl::parse(bad).is_err(),
                "must reject invalid metadata url {bad}"
            );
        }

        let reg = ClientIdentifier::parse_protocol("sample-app").expect("registered id");
        assert!(reg.as_registered().is_some());
        assert!(!reg.is_metadata_url());

        let meta = ClientIdentifier::parse_protocol("https://agent.example.test/oauth/client.json")
            .expect("metadata url id");
        assert!(meta.is_metadata_url());
        assert!(meta.as_registered().is_none());
        assert_eq!(meta.as_metadata_url(), Some(&url));

        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://agent.example.test/cb"]).unwrap();
        let dynamic = Client::from_metadata_document(
            url,
            redirects,
            Scope::parse("mcp:tools").unwrap(),
            Audience::parse(&["https://mcp.example.test"]).unwrap(),
            ClientAuth::None,
            AllowedGrants::default_interactive(),
            false,
            TokenBindingPolicy::Optional,
            None,
            Vec::new(),
        );
        assert_eq!(dynamic.origin(), ClientOrigin::MetadataDocument);
        assert!(dynamic.registered_id().is_none());
    }

    #[test]
    fn client_metadata_url_enforces_strict_ipv4_ipv6_and_ldh_dns_hosts() {
        for good in [
            "https://sub-1.agent.example.test/client.json",
            "https://192.0.2.1/client.json",
            "https://[2001:db8::1]/client.json",
            "https://localhost/client.json",
        ] {
            assert!(
                ClientMetadataUrl::parse(good).is_ok(),
                "must accept valid host URL {good}"
            );
        }

        let long_label = format!("https://{}.example/client.json", "a".repeat(64));
        let long_host = format!(
            "https://{}.{}.{}.{}.{}/client.json",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60),
            "d".repeat(60),
            "e".repeat(20)
        );
        for bad in [
            "https://bad!host/client.json",
            "https://-leading.example/client.json",
            "https://trailing-.example/client.json",
            "https://bad_underscore.example/client.json",
            "https://.example.test/client.json",
            "https://example.test./client.json",
            "https://a..b.example/client.json",
            long_label.as_str(),
            long_host.as_str(),
        ] {
            assert_eq!(
                ClientMetadataUrl::parse(bad),
                Err(ClientMetadataUrlError::MalformedHost),
                "must reject invalid host URL {bad} with MalformedHost"
            );
        }
    }
}
