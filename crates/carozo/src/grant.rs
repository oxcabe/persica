//! The grant aggregate, the identifier that names it, and the consent decision
//! that creates it.

use core::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::audience::Audience;
use crate::authorization_details::{AuthorizationDetails, GrantedPermissions};
use crate::client::{ClientId, ClientIdentifier};
use crate::digest::{CodeHash, TokenHash};
use crate::entropy::IDENTIFIER_LENGTH;
use crate::federation::validate_external_claim_str;
use crate::key::JwkThumbprint;
use crate::mfa::AuthStrength;
use crate::mtls::{CertThumbprint, ConfirmationClaim, SpiffeId};
use crate::principal::PrincipalId;
use crate::redirect::Redirect;
use crate::scope::Scope;
use crate::session::{AuthContext, Challenge, Nonce};
use crate::time::Timestamp;

/// Maximum permitted RFC 8693 nested `act` delegation chain depth.
pub const MAX_ACTOR_DEPTH: usize = 4;

/// Maximum accepted byte length of an RFC 8693 `act` claim `sub` string.
///
/// Matches [`crate::MAX_SPIFFE_ID_BYTES`] (2,048 bytes) so validated SPIFFE
/// identifiers, Client ID Metadata Document URLs, registered client
/// identifiers, federated subjects, and principal identifiers always fit inside
/// an [`ActorClaim`] and round-trip through [`ActorChain`] JSON encoding.
pub const MAX_ACTOR_SUBJECT_BYTES: usize = 2_048;

/// The identifier of one grant.
///
/// The core mints new identifiers through [`crate::Entropy::grant_id`]. Durable
/// store adapters reconstruct stored identifiers through [`GrantId::from_bytes`].
///
/// # Security invariant
///
/// Request-handling use cases inside `carozo` mint grant identifiers only
/// through entropy, so guessed identifiers name no grant. The identifier is a
/// public audit and storage reference rather than a bearer secret, so it
/// derives [`Copy`] and shows its encoded form in [`fmt::Debug`].
#[derive(Clone, Copy, Hash, PartialEq, Eq)]
pub struct GrantId([u8; IDENTIFIER_LENGTH]);

impl GrantId {
    /// Wraps the bytes that the entropy capability minted.
    ///
    /// # Security invariant
    ///
    /// The argument is a fixed-length array, so a short value is
    /// unrepresentable, and the constructor is not reachable outside this
    /// crate.
    pub(crate) const fn new(bytes: [u8; IDENTIFIER_LENGTH]) -> GrantId {
        GrantId(bytes)
    }

    /// Reconstructs a grant identifier from fixed-length stored bytes.
    ///
    /// Durable store adapters use this constructor when deserializing a stored
    /// grant or replay identifier. Request-handling use cases inside `carozo`
    /// mint new identifiers through [`crate::Entropy::grant_id`] alone.
    ///
    /// # Security invariant
    ///
    /// The argument is a fixed-length 16-byte array, so a short or truncated
    /// stored value is unrepresentable.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; IDENTIFIER_LENGTH]) -> GrantId {
        GrantId(bytes)
    }

    /// Returns the identifier bytes.
    ///
    /// # Security invariant
    ///
    /// The slice is the minted value and not a received one, so a store keyed
    /// by it cannot collide with a value that a request supplied.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; IDENTIFIER_LENGTH] {
        &self.0
    }

    /// Encodes the identifier for a store key and a log line.
    ///
    /// # Security invariant
    ///
    /// The encoding is the unpadded URL-safe base64 form, so the value carries
    /// no character that a log line or a key would escape.
    #[must_use]
    pub fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }
}

impl fmt::Display for GrantId {
    /// Writes the encoded identifier.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.encode())
    }
}

impl fmt::Debug for GrantId {
    /// Writes the encoded identifier.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "GrantId({})", self.encode())
    }
}

/// Validated external federated subject string (`1..=256` visible ASCII bytes)
/// verified from an external [`crate::TrustedIssuer`] assertion.
///
/// # Security invariant
///
/// Rejects empty strings, whitespace, control bytes, and values exceeding 256
/// bytes while accommodating external workload subject formats such as
/// Kubernetes `system:serviceaccount:ns:sa`, SPIFFE `spiffe://...`, and CI
/// OIDC repository subjects without weakening [`PrincipalId`] or [`ClientId`].
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct FederatedSubject(String);

impl FederatedSubject {
    /// Parses a validated federated subject string.
    ///
    /// # Error Conditions
    ///
    /// Returns [`FederatedSubjectError`] when the input is empty, exceeds 256
    /// bytes, or contains whitespace or control bytes.
    pub fn parse(value: &str) -> Result<FederatedSubject, FederatedSubjectError> {
        validate_external_claim_str(value).map_err(|_| FederatedSubjectError::Malformed)?;
        Ok(FederatedSubject(value.to_owned()))
    }

    /// Returns the exact federated subject string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for FederatedSubject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Reason that a [`FederatedSubject`] string was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum FederatedSubjectError {
    /// The subject string is empty, overlong, or carries forbidden bytes.
    #[error("the federated subject identifier is malformed")]
    Malformed,
}

/// Subject identifier (`sub`) carried by a grant or issued token.
///
/// # Security invariant
///
/// Separates interactive principal subjects (`authorization_code`), local
/// service-account client subjects (`client_credentials`), and external
/// federated workload subjects (`token-exchange` and `jwt-bearer`) at the type
/// level so non-interactive grants never coerce an external or client subject
/// into a [`PrincipalId`].
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub enum TokenSubject {
    /// An authenticated principal that authorized an interactive grant.
    Principal(PrincipalId),
    /// A confidential client acting for itself under `client_credentials`.
    Client(ClientId),
    /// An external federated subject verified from a [`crate::TrustedIssuer`].
    Federated(FederatedSubject),
}

impl TokenSubject {
    /// Returns the canonical wire `sub` claim string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            TokenSubject::Principal(id) => id.as_str(),
            TokenSubject::Client(id) => id.as_str(),
            TokenSubject::Federated(sub) => sub.as_str(),
        }
    }

    /// Returns the [`PrincipalId`] when this subject is a principal.
    #[must_use]
    pub const fn as_principal(&self) -> Option<&PrincipalId> {
        match self {
            TokenSubject::Principal(id) => Some(id),
            TokenSubject::Client(_) | TokenSubject::Federated(_) => None,
        }
    }

    /// Returns the [`ClientId`] when this subject is a client.
    #[must_use]
    pub const fn as_client(&self) -> Option<&ClientId> {
        match self {
            TokenSubject::Client(id) => Some(id),
            TokenSubject::Principal(_) | TokenSubject::Federated(_) => None,
        }
    }

    /// Returns the [`FederatedSubject`] when this subject is federated.
    #[must_use]
    pub const fn as_federated(&self) -> Option<&FederatedSubject> {
        match self {
            TokenSubject::Federated(sub) => Some(sub),
            TokenSubject::Principal(_) | TokenSubject::Client(_) => None,
        }
    }
}

impl fmt::Display for TokenSubject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Validates an RFC 8693 `act` claim `sub` string (`1..=2048` visible ASCII
/// bytes).
fn validate_actor_subject(value: &str) -> Result<(), ActorChainError> {
    if value.is_empty()
        || value.len() > MAX_ACTOR_SUBJECT_BYTES
        || value.bytes().any(|b| !(0x21..=0x7e).contains(&b))
    {
        return Err(ActorChainError::MalformedActor);
    }
    Ok(())
}

/// One delegation actor entry inside an RFC 8693 section 4.1 `act` claim.
///
/// # Security invariant
///
/// Carries a validated bounded visible-ASCII `sub` (`1..=2048` bytes) and an
/// optional [`ClientIdentifier`]. Raw attacker strings cannot enter an actor
/// claim without passing structural bounds, and every validated SPIFFE
/// identifier, client identifier, federated subject, and principal identifier
/// fits within this ceiling and round-trips through [`ActorChain`] JSON.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ActorClaim {
    sub: String,
    client_id: Option<ClientIdentifier>,
}

impl ActorClaim {
    /// Builds a validated [`ActorClaim`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`ActorChainError::MalformedActor`] when `sub` is empty,
    /// exceeds [`MAX_ACTOR_SUBJECT_BYTES`], or carries whitespace or control
    /// bytes.
    pub fn new(
        sub: &str,
        client_id: Option<ClientIdentifier>,
    ) -> Result<ActorClaim, ActorChainError> {
        validate_actor_subject(sub)?;
        Ok(ActorClaim {
            sub: sub.to_owned(),
            client_id,
        })
    }

    /// Builds an [`ActorClaim`] identifying a calling client.
    ///
    /// # Security invariant
    ///
    /// Every [`ClientIdentifier`] is non-empty visible ASCII of at most 512
    /// bytes, which lies within [`MAX_ACTOR_SUBJECT_BYTES`].
    #[must_use]
    pub fn for_client(client_id: ClientIdentifier) -> ActorClaim {
        ActorClaim {
            sub: client_id.as_str().to_owned(),
            client_id: Some(client_id),
        }
    }

    /// Builds an [`ActorClaim`] identifying a workload by its verified
    /// [`SpiffeId`].
    ///
    /// # Security invariant
    ///
    /// Every [`SpiffeId`] is non-empty visible ASCII of at most 2,048 bytes,
    /// which equals [`MAX_ACTOR_SUBJECT_BYTES`].
    #[must_use]
    pub fn for_spiffe(spiffe: &SpiffeId, client_id: Option<ClientIdentifier>) -> ActorClaim {
        ActorClaim {
            sub: spiffe.as_str().to_owned(),
            client_id,
        }
    }

    /// Builds an [`ActorClaim`] identifying an external federated subject.
    ///
    /// # Security invariant
    ///
    /// Every [`FederatedSubject`] is non-empty visible ASCII of at most 256
    /// bytes, which lies within [`MAX_ACTOR_SUBJECT_BYTES`].
    #[must_use]
    pub fn for_federated(
        subject: &FederatedSubject,
        client_id: Option<ClientIdentifier>,
    ) -> ActorClaim {
        ActorClaim {
            sub: subject.as_str().to_owned(),
            client_id,
        }
    }

    /// Builds an [`ActorClaim`] identifying a local authenticated principal.
    ///
    /// # Security invariant
    ///
    /// Every [`PrincipalId`] is non-empty visible ASCII of at most 64 bytes,
    /// which lies within [`MAX_ACTOR_SUBJECT_BYTES`].
    #[must_use]
    pub fn for_principal(
        principal: &PrincipalId,
        client_id: Option<ClientIdentifier>,
    ) -> ActorClaim {
        ActorClaim {
            sub: principal.as_str().to_owned(),
            client_id,
        }
    }

    /// Builds an [`ActorClaim`] from a validated [`TokenSubject`].
    ///
    /// # Security invariant
    ///
    /// Every [`TokenSubject`] variant carries a non-empty visible-ASCII string
    /// of at most 256 bytes, which lies within [`MAX_ACTOR_SUBJECT_BYTES`].
    #[must_use]
    pub fn for_token_subject(
        subject: &TokenSubject,
        client_id: Option<ClientIdentifier>,
    ) -> ActorClaim {
        ActorClaim {
            sub: subject.as_str().to_owned(),
            client_id,
        }
    }

    /// Returns the actor's `sub` identifier.
    #[must_use]
    pub fn sub(&self) -> &str {
        &self.sub
    }

    /// Returns the actor's optional `client_id`.
    #[must_use]
    pub fn client_id(&self) -> Option<&ClientIdentifier> {
        self.client_id.as_ref()
    }
}

/// Bounded RFC 8693 section 4.1 nested delegation actor chain (`1..=4` actors,
/// ordered outermost first).
///
/// # Security invariant
///
/// Always holds between 1 and [`MAX_ACTOR_DEPTH`] (4) validated [`ActorClaim`]
/// entries. Serializes as RFC 8693 section 4.1 nested `{"sub":...,"act":{...}}`
/// JSON and parses iteratively with a hard depth ceiling so recursive or
/// unbounded `act` chains fail closed.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct ActorChain {
    actors: Vec<ActorClaim>,
}

impl ActorChain {
    /// Creates a depth-1 actor chain containing `actor`.
    #[must_use]
    pub fn single(actor: ActorClaim) -> ActorChain {
        ActorChain {
            actors: vec![actor],
        }
    }

    /// Constructs a validated actor chain ordered outermost-first (`1..=4`
    /// actors).
    ///
    /// # Error Conditions
    ///
    /// Returns [`ActorChainError::Empty`] or [`ActorChainError::DepthExceeded`]
    /// when `actors` is empty or longer than [`MAX_ACTOR_DEPTH`].
    pub fn new(actors: Vec<ActorClaim>) -> Result<ActorChain, ActorChainError> {
        if actors.is_empty() {
            return Err(ActorChainError::Empty);
        }
        if actors.len() > MAX_ACTOR_DEPTH {
            return Err(ActorChainError::DepthExceeded);
        }
        Ok(ActorChain { actors })
    }

    /// Prepends a new outermost `actor` onto this chain, enforcing
    /// `depth <= min(max_depth, 4)`.
    ///
    /// # Security invariant
    ///
    /// Places the most recent acting workload outermost per RFC 8693 section
    /// 4.1 while strictly capping chain growth at `min(max_depth,
    /// MAX_ACTOR_DEPTH)`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ActorChainError::DepthExceeded`] when prepending would exceed
    /// `max_depth` or [`MAX_ACTOR_DEPTH`].
    pub fn prepend(&self, actor: ActorClaim, max_depth: u8) -> Result<ActorChain, ActorChainError> {
        let cap = usize::from(max_depth).min(MAX_ACTOR_DEPTH);
        if cap == 0 || self.actors.len() + 1 > cap {
            return Err(ActorChainError::DepthExceeded);
        }
        let mut next = Vec::with_capacity(self.actors.len() + 1);
        next.push(actor);
        next.extend(self.actors.iter().cloned());
        Ok(ActorChain { actors: next })
    }

    /// Returns the actors ordered outermost (most recent) first.
    #[must_use]
    pub fn actors(&self) -> &[ActorClaim] {
        &self.actors
    }

    /// Returns the depth of this actor chain (`1..=4`).
    #[must_use]
    pub fn depth(&self) -> u8 {
        u8::try_from(self.actors.len()).expect("ActorChain depth never exceeds MAX_ACTOR_DEPTH")
    }

    /// Serializes this chain into an RFC 8693 section 4.1 nested JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut inner: Option<Value> = None;
        for actor in self.actors.iter().rev() {
            let mut obj = Map::new();
            obj.insert(String::from("sub"), Value::String(actor.sub.clone()));
            if let Some(ref cid) = actor.client_id {
                obj.insert(
                    String::from("client_id"),
                    Value::String(cid.as_str().to_owned()),
                );
            }
            if let Some(nested) = inner {
                obj.insert(String::from("act"), nested);
            }
            inner = Some(Value::Object(obj));
        }
        inner.expect("ActorChain always contains at least one actor")
    }

    /// Parses an RFC 8693 section 4.1 nested `act` JSON object iteratively up
    /// to [`MAX_ACTOR_DEPTH`].
    ///
    /// # Security invariant
    ///
    /// Executes iteratively with zero recursion and rejects depths exceeding
    /// [`MAX_ACTOR_DEPTH`], non-object nodes, missing or invalid `sub`,
    /// malformed `client_id`, and unexpected members.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ActorChainError`] when structure, fields, or depth fail
    /// validation.
    pub fn from_json_value(value: &Value) -> Result<ActorChain, ActorChainError> {
        let mut actors = Vec::new();
        let mut current = Some(value);
        while let Some(node) = current {
            if actors.len() >= MAX_ACTOR_DEPTH {
                return Err(ActorChainError::DepthExceeded);
            }
            let obj = node.as_object().ok_or(ActorChainError::MalformedActor)?;
            for key in obj.keys() {
                if !matches!(key.as_str(), "sub" | "client_id" | "act") {
                    return Err(ActorChainError::MalformedActor);
                }
            }
            let sub = obj
                .get("sub")
                .and_then(Value::as_str)
                .ok_or(ActorChainError::MalformedActor)?;
            let client_id = match obj.get("client_id") {
                None => None,
                Some(raw) => {
                    let s = raw.as_str().ok_or(ActorChainError::MalformedActor)?;
                    Some(
                        ClientIdentifier::parse_protocol(s)
                            .map_err(|_| ActorChainError::MalformedActor)?,
                    )
                }
            };
            actors.push(ActorClaim::new(sub, client_id)?);
            current = obj.get("act");
        }
        ActorChain::new(actors)
    }
}

impl Serialize for ActorChain {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json_value().serialize(serializer)
    }
}

/// Reason that an [`ActorChain`] construction or parse was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ActorChainError {
    /// Zero actor claims were supplied.
    #[error("the delegation actor chain must contain at least one actor")]
    Empty,
    /// The delegation actor chain exceeds the configured or absolute depth
    /// ceiling.
    #[error("the delegation actor chain exceeds the maximum depth")]
    DepthExceeded,
    /// An actor claim carries missing, malformed, or unexpected members.
    #[error("a delegation actor claim is malformed")]
    MalformedActor,
}

/// One authorization from a principal to a client.
///
/// The consent decision names the client, the principal, the scope set, and the
/// audience together, because the grant that the decision creates carries all
/// four and a decision that named three of them would leave the fourth to a
/// later call site.
///
/// # Security invariant
///
/// Every field is a parsed domain value, so a consent decision cannot grant a
/// scope that the client did not register or an audience that the client does
/// not carry. The value carries the principal that signed in, so a grant cannot
/// name a principal that the session did not authenticate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Consent {
    client: ClientIdentifier,
    principal: PrincipalId,
    permissions: GrantedPermissions,
    audience: Audience,
}

impl Consent {
    /// Creates a consent decision from validated non-empty authorization
    /// bounds.
    ///
    /// # Security invariant
    ///
    /// Accepts [`GrantedPermissions`] so zero-authorization consent decisions
    /// are unrepresentable without panicking or returning an error.
    #[must_use]
    pub const fn new(
        client: ClientIdentifier,
        principal: PrincipalId,
        permissions: GrantedPermissions,
        audience: Audience,
    ) -> Consent {
        Consent {
            client,
            principal,
            permissions,
            audience,
        }
    }

    /// Returns the client that receives the grant.
    ///
    /// # Security invariant
    ///
    /// The value is the client that the parked request named, so a grant cannot
    /// name a client that the authorization request did not.
    #[must_use]
    pub fn client(&self) -> &ClientIdentifier {
        &self.client
    }

    /// Returns the principal that grants the access.
    ///
    /// # Security invariant
    ///
    /// The value is the authenticated principal, so a grant cannot be created
    /// for a principal that no session proves.
    #[must_use]
    pub fn principal(&self) -> &PrincipalId {
        &self.principal
    }

    /// Returns the granted authorization bounds (`scope` and optional
    /// `authorization_details`).
    #[must_use]
    pub const fn permissions(&self) -> &GrantedPermissions {
        &self.permissions
    }

    /// Returns the granted scope set.
    ///
    /// # Security invariant
    ///
    /// The set is a canonical scope value, so a grant cannot carry a duplicated
    /// or reordered grant of the same token.
    #[must_use]
    pub const fn scopes(&self) -> &Scope {
        self.permissions.scopes()
    }

    /// Returns the optional granted RFC 9396 `authorization_details`.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.permissions.authorization_details()
    }

    /// Returns the audience that the issued token carries.
    ///
    /// # Security invariant
    ///
    /// The set is a parsed audience value, so the token audience and the scope
    /// set form one validated pair.
    #[must_use]
    pub fn audience(&self) -> &Audience {
        &self.audience
    }
}

/// The values that bind a code to the authorization request that produced it.
///
/// The value carries the proof-key challenge and the redirect value that the
/// authorization request recorded. The token endpoint compares the verifier
/// against the challenge and the presented redirect against the redirect, so
/// the two decisions that decide whether a code redeems travel as one value.
///
/// # Security invariant
///
/// Every field is a parsed domain value, so a grant cannot carry a challenge
/// outside the base64url alphabet or a redirect that the registered set
/// refused. The challenge is present in every binding, so a grant whose code
/// carries no proof key is unrepresentable and the token endpoint therefore
/// never mints a token for a code that a client could redeem without the
/// verifier.
///
/// ```compile_fail,E0061
/// # use carozo::{Challenge, CodeBinding};
/// let challenge = Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
///     .expect("the published challenge");
/// // A binding carries the challenge and the redirect, so a grant whose code
/// // carries no proof key does not compile.
/// let _ = CodeBinding::new(challenge);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeBinding {
    challenge: Challenge,
    redirect: Redirect,
    dpop_jkt: Option<JwkThumbprint>,
}

impl CodeBinding {
    /// Creates the binding from the values that the authorization request
    /// recorded.
    ///
    /// # Security invariant
    ///
    /// Every argument is a validated domain value, and the challenge is a
    /// required argument, so a binding cannot exist without the proof key that
    /// the token endpoint compares.
    #[must_use]
    pub fn new(challenge: Challenge, redirect: Redirect) -> CodeBinding {
        CodeBinding {
            challenge,
            redirect,
            dpop_jkt: None,
        }
    }

    /// Attaches an optional DPoP JWK thumbprint (`dpop_jkt`) committed at
    /// authorization time (RFC 9449 section 10).
    #[must_use]
    pub fn with_dpop_jkt(mut self, dpop_jkt: Option<JwkThumbprint>) -> CodeBinding {
        self.dpop_jkt = dpop_jkt;
        self
    }

    /// Returns the proof-key challenge that the code is bound to.
    ///
    /// # Security invariant
    ///
    /// The value is the challenge that the authorization request carried, so
    /// the token endpoint compares the verifier against the value that the
    /// client committed to before the code existed.
    #[must_use]
    pub fn challenge(&self) -> &Challenge {
        &self.challenge
    }

    /// Returns the redirect value that the authorization request carried.
    ///
    /// # Security invariant
    ///
    /// The value passed the registered matcher, so a token endpoint that
    /// compares a presented redirect against it compares against a destination
    /// that the registration admits.
    #[must_use]
    pub fn redirect(&self) -> &Redirect {
        &self.redirect
    }

    /// Returns the optional DPoP JWK thumbprint bound to this authorization
    /// code (RFC 9449 section 10).
    #[must_use]
    pub fn dpop_jkt(&self) -> Option<&JwkThumbprint> {
        self.dpop_jkt.as_ref()
    }
}

/// One grant, from the consent decision to the token that it descends into.
///
/// The value carries the identifier, the consent decision, the digest of the
/// authorization code that the grant issued, the binding that the code exchange
/// compares against, the instant that the grant was created, and the instant at
/// which the code stops being redeemable.
///
/// # Security invariant
///
/// The grant holds the digest of the code and never the code, so a reader of
/// the grant holds nothing that the token endpoint accepts. The code expiry is
/// a [`Timestamp`], so a comparison in the wrong unit cannot extend the window
/// in which a code redeems. The consent decision and the binding are immutable,
/// so a grant cannot widen its scope, change its audience, or drop the proof
/// key that the client committed to after creation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    id: GrantId,
    consent: Consent,
    code: CodeHash,
    binding: CodeBinding,
    issued_at: Timestamp,
    code_expires_at: Timestamp,
    nonce: Option<Nonce>,
    auth_time: Timestamp,
    auth_strength: AuthStrength,
}

impl Grant {
    /// Creates a grant from a consent decision.
    ///
    /// A grant must exist before its code can be redeemed, so the consent
    /// decision creates it and the redemption consumes it. The transition is
    /// one port call, because a grant that existed without a code, or a code
    /// that existed without a grant, would be a state that no reader could
    /// repair.
    ///
    /// # Security invariant
    ///
    /// Every argument is a validated domain value, and the code enters as a
    /// digest, so the constructor cannot store a redeemable value.
    #[must_use]
    pub const fn new(
        id: GrantId,
        consent: Consent,
        code: CodeHash,
        binding: CodeBinding,
        issued_at: Timestamp,
        code_expires_at: Timestamp,
    ) -> Grant {
        Grant {
            id,
            consent,
            code,
            binding,
            issued_at,
            code_expires_at,
            nonce: None,
            auth_time: issued_at,
            auth_strength: AuthStrength::password_only(),
        }
    }

    /// Attaches OpenID Connect `nonce` and authentication instant (`auth_time`)
    /// metadata to this grant.
    #[must_use]
    pub fn with_oidc(mut self, nonce: Option<Nonce>, auth_time: Timestamp) -> Grant {
        self.nonce = nonce;
        self.auth_time = auth_time;
        self
    }

    /// Attaches the [`AuthStrength`] (`acr` and `amr`) established when the
    /// principal authenticated for this grant.
    #[must_use]
    pub const fn with_auth_strength(mut self, auth_strength: AuthStrength) -> Grant {
        self.auth_strength = auth_strength;
        self
    }

    /// Returns the optional OpenID Connect `nonce` recorded at authorization.
    #[must_use]
    pub fn nonce(&self) -> Option<&Nonce> {
        self.nonce.as_ref()
    }

    /// Returns the authentication instant (`auth_time`) recorded for this grant.
    #[must_use]
    pub const fn auth_time(&self) -> Timestamp {
        self.auth_time
    }

    /// Returns the authentication strength (`acr` and `amr`) recorded for this
    /// grant.
    #[must_use]
    pub const fn auth_strength(&self) -> AuthStrength {
        self.auth_strength
    }

    /// Returns the combined [`AuthContext`] recorded for this grant.
    #[must_use]
    pub const fn auth_context(&self) -> AuthContext {
        AuthContext::new(self.auth_time, self.auth_strength)
    }

    /// Returns the identifier.
    ///
    /// # Security invariant
    ///
    /// The value is the one that the store keyed the grant by, so a revoke
    /// transition names the grant that a replay compromised.
    #[must_use]
    pub const fn id(&self) -> &GrantId {
        &self.id
    }

    /// Returns the consent decision.
    ///
    /// # Security invariant
    ///
    /// The value is the decision that created the grant, so a token that the
    /// grant produces carries the scope and the audience that the principal
    /// approved.
    #[must_use]
    pub const fn consent(&self) -> &Consent {
        &self.consent
    }

    /// Returns the digest of the authorization code.
    ///
    /// # Security invariant
    ///
    /// The value is a digest, so the grant cannot be presented as a code and a
    /// reader of the store cannot redeem it.
    #[must_use]
    pub const fn code(&self) -> CodeHash {
        self.code
    }

    /// Returns the binding that the code exchange compares against.
    ///
    /// # Security invariant
    ///
    /// The value is the one that the consent decision created the grant with,
    /// so the token endpoint compares the verifier and the redirect against the
    /// values that the authorization request recorded and cannot substitute
    /// either.
    #[must_use]
    pub const fn binding(&self) -> &CodeBinding {
        &self.binding
    }

    /// Returns the instant that the grant was created.
    ///
    /// # Security invariant
    ///
    /// The value is the stored instant, so an audit record cannot disagree with
    /// the moment that the decision used.
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.issued_at
    }

    /// Returns the instant at which the code stops being redeemable.
    ///
    /// # Security invariant
    ///
    /// The value bounds the window in which the code redeems, so a caller
    /// cannot widen it without the transition that stores a later expiry.
    #[must_use]
    pub const fn code_expires_at(&self) -> Timestamp {
        self.code_expires_at
    }

    /// Reports whether the code is still redeemable at an instant.
    ///
    /// # Security invariant
    ///
    /// The code is redeemable strictly before its expiry, so a code and the
    /// grant that holds it are both refused at the expiry instant.
    #[must_use]
    pub const fn is_redeemable_at(&self, now: Timestamp) -> bool {
        now.as_millis() < self.code_expires_at.as_millis()
    }
}

/// The result of a redemption attempt.
///
/// RFC 6749 section 4.1.2 requires the server to deny a second use of a code,
/// and the three variants name the three states that the aggregate can be in.
///
/// # Security invariant
///
/// The enum is closed and has no variant that carries raw content, so a caller
/// must handle the unknown code, the consumed code, and the open grant, and it
/// cannot unwrap an `Option` into the wrong branch under deadline pressure. The
/// consumed variant names the grant whose history a replay compromises, so a
/// caller can revoke it, and the open variant carries the grant alone.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Redemption {
    /// No grant holds a digest for the presented code, or the grant was
    /// revoked.
    Unknown,
    /// The code was redeemed before. The identifier names the grant whose
    /// history the replay compromises.
    Consumed(GrantId),
    /// The code is live and the grant is open.
    Open(Box<Grant>),
}

impl fmt::Display for Redemption {
    /// Writes the name of the state and never the grant.
    ///
    /// # Security invariant
    ///
    /// The written text names one of three states, so a log line cannot carry a
    /// code digest or a consent decision.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Redemption::Unknown => "unknown",
            Redemption::Consumed(_) => "consumed",
            Redemption::Open(_) => "open",
        })
    }
}

/// The kind of OAuth 2.1 grant that owns a stored token record.
///
/// # Security invariant
///
/// Distinguishes human-delegated `authorization_code` grants from service
/// `client_credentials` grants so endpoints such as `/oauth2/userinfo` reject
/// service tokens unconditionally per RFC 9700 section 4.15.1.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum GrantKind {
    /// Interactive principal authorization-code grant.
    AuthorizationCode,
    /// Non-interactive confidential-client credentials grant.
    ClientCredentials,
    /// Non-interactive RFC 8693 delegation token-exchange grant.
    TokenExchange,
    /// Non-interactive RFC 7523 section 2.1 `jwt-bearer` federation grant.
    JwtBearer,
}

impl GrantKind {
    /// Returns the stable storage and protocol label for this grant kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            GrantKind::AuthorizationCode => "authorization_code",
            GrantKind::ClientCredentials => "client_credentials",
            GrantKind::TokenExchange => "token_exchange",
            GrantKind::JwtBearer => "jwt_bearer",
        }
    }

    /// Parses a stored grant-kind label.
    #[must_use]
    pub fn parse(value: &str) -> Option<GrantKind> {
        match value {
            "authorization_code" => Some(GrantKind::AuthorizationCode),
            "client_credentials" => Some(GrantKind::ClientCredentials),
            "token_exchange" => Some(GrantKind::TokenExchange),
            "jwt_bearer" => Some(GrantKind::JwtBearer),
            _ => None,
        }
    }
}

impl fmt::Display for GrantKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The non-interactive subset of [`GrantKind`] accepted by non-interactive
/// grant and token-record constructors.
///
/// # Security invariant
///
/// Excludes [`GrantKind::AuthorizationCode`] at the type level so callers
/// cannot construct a [`ClientTokenGrant`] or non-interactive [`TokenRecord`]
/// tagged as an interactive authorization-code grant.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum NonInteractiveGrantKind {
    /// Non-interactive confidential-client credentials grant.
    ClientCredentials,
    /// Non-interactive RFC 8693 delegation token-exchange grant.
    TokenExchange,
    /// Non-interactive RFC 7523 section 2.1 `jwt-bearer` federation grant.
    JwtBearer,
}

impl NonInteractiveGrantKind {
    /// Returns the stable storage and protocol label for this non-interactive
    /// grant kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.into_grant_kind().as_str()
    }

    /// Widens this non-interactive grant kind into its matching [`GrantKind`].
    #[must_use]
    pub const fn into_grant_kind(self) -> GrantKind {
        match self {
            NonInteractiveGrantKind::ClientCredentials => GrantKind::ClientCredentials,
            NonInteractiveGrantKind::TokenExchange => GrantKind::TokenExchange,
            NonInteractiveGrantKind::JwtBearer => GrantKind::JwtBearer,
        }
    }
}

impl From<NonInteractiveGrantKind> for GrantKind {
    fn from(kind: NonInteractiveGrantKind) -> GrantKind {
        kind.into_grant_kind()
    }
}

impl fmt::Display for NonInteractiveGrantKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The category of single-use `jti` tracked for replay protection.
///
/// # Security invariant
///
/// Closed enum separating `private_key_jwt` client authentication assertions,
/// DPoP proof JWTs, and external federated assertions in storage and
/// diagnostics.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ReplayJtiKind {
    /// A `private_key_jwt` client authentication assertion `jti`.
    ClientAssertion,
    /// A DPoP proof JWT `jti`.
    DpopProof,
    /// An external federated assertion `jti` or compact token digest.
    ExternalAssertion,
}

impl ReplayJtiKind {
    /// Returns the stable lowercase storage label for this replay category.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ReplayJtiKind::ClientAssertion => "client_assertion",
            ReplayJtiKind::DpopProof => "dpop_proof",
            ReplayJtiKind::ExternalAssertion => "external_assertion",
        }
    }
}

impl fmt::Display for ReplayJtiKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The closed outcome of an atomic single-use `jti` replay check.
///
/// # Security invariant
///
/// Under concurrent invocation with the same digest while `now < expires_at`,
/// at most one caller receives [`ReplayOutcome::Accepted`] and every other
/// caller receives [`ReplayOutcome::Replayed`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum ReplayOutcome {
    /// The `jti` digest was recorded as consumed for the first time.
    Accepted,
    /// The `jti` digest is already active in the replay window or `expires_at`
    /// has already elapsed.
    Replayed,
}

/// Input to atomically record a non-interactive grant (`client_credentials`,
/// `token_exchange`, or `jwt_bearer`) and its single tracked access token
/// `jti` digest.
///
/// # Security invariant
///
/// Carries only the authenticated [`ClientIdentifier`], validated
/// [`TokenSubject`], [`NonInteractiveGrantKind`], scope, audience, optional
/// mutually exclusive [`ConfirmationClaim`], optional [`ActorChain`], explicit
/// timestamps, and a one-way [`TokenHash`] digest. Plaintext access tokens
/// never cross the port boundary, no refresh token can be attached, and
/// [`GrantKind::AuthorizationCode`] is unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientTokenGrant {
    id: GrantId,
    client: ClientIdentifier,
    subject: TokenSubject,
    grant_kind: NonInteractiveGrantKind,
    permissions: GrantedPermissions,
    audience: Audience,
    access: TokenHash,
    confirmation: Option<ConfirmationClaim>,
    actor_chain: Option<ActorChain>,
    issued_at: Timestamp,
    expires_at: Timestamp,
}

impl ClientTokenGrant {
    /// Constructs a `client_credentials` grant issuance record from validated
    /// non-empty authorization bounds.
    #[must_use]
    pub fn new(
        id: GrantId,
        client: ClientId,
        permissions: GrantedPermissions,
        audience: Audience,
        access: TokenHash,
        issued_at: Timestamp,
        expires_at: Timestamp,
    ) -> ClientTokenGrant {
        let subject = TokenSubject::Client(client.clone());
        ClientTokenGrant {
            id,
            client: ClientIdentifier::Registered(client),
            subject,
            grant_kind: NonInteractiveGrantKind::ClientCredentials,
            permissions,
            audience,
            access,
            confirmation: None,
            actor_chain: None,
            issued_at,
            expires_at,
        }
    }

    /// Constructs a non-interactive grant issuance record for
    /// `client_credentials`, `token_exchange`, or `jwt_bearer` from validated
    /// non-empty authorization bounds.
    ///
    /// # Security invariant
    ///
    /// Accepts [`NonInteractiveGrantKind`] and [`GrantedPermissions`] so both
    /// [`GrantKind::AuthorizationCode`] and zero-authorization grants are
    /// rejected at compile time.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new_non_interactive(
        id: GrantId,
        client: ClientIdentifier,
        subject: TokenSubject,
        grant_kind: NonInteractiveGrantKind,
        permissions: GrantedPermissions,
        audience: Audience,
        access: TokenHash,
        issued_at: Timestamp,
        expires_at: Timestamp,
    ) -> ClientTokenGrant {
        ClientTokenGrant {
            id,
            client,
            subject,
            grant_kind,
            permissions,
            audience,
            access,
            confirmation: None,
            actor_chain: None,
            issued_at,
            expires_at,
        }
    }

    /// Attaches an optional DPoP JWK thumbprint bound to this non-interactive
    /// access token.
    #[must_use]
    pub fn with_dpop_jkt(mut self, dpop_jkt: Option<JwkThumbprint>) -> ClientTokenGrant {
        self.confirmation = dpop_jkt.map(ConfirmationClaim::DpopJkt);
        self
    }

    /// Attaches an optional mutually exclusive [`ConfirmationClaim`] (`cnf.jkt`
    /// or `cnf.x5t#S256`).
    #[must_use]
    pub fn with_confirmation(
        mut self,
        confirmation: Option<ConfirmationClaim>,
    ) -> ClientTokenGrant {
        self.confirmation = confirmation;
        self
    }

    /// Attaches an optional RFC 8693 [`ActorChain`] for delegated exchanges.
    #[must_use]
    pub fn with_actor_chain(mut self, actor_chain: Option<ActorChain>) -> ClientTokenGrant {
        self.actor_chain = actor_chain;
        self
    }

    /// Returns the minted grant identifier.
    #[must_use]
    pub const fn id(&self) -> &GrantId {
        &self.id
    }

    /// Returns the authenticated client identifier.
    #[must_use]
    pub const fn client(&self) -> &ClientIdentifier {
        &self.client
    }

    /// Returns the token subject for this grant.
    #[must_use]
    pub const fn subject(&self) -> &TokenSubject {
        &self.subject
    }

    /// Returns the non-interactive grant kind.
    #[must_use]
    pub const fn grant_kind(&self) -> NonInteractiveGrantKind {
        self.grant_kind
    }

    /// Returns the granted authorization bounds (`scope` and optional
    /// `authorization_details`).
    #[must_use]
    pub const fn permissions(&self) -> &GrantedPermissions {
        &self.permissions
    }

    /// Returns the granted scope set.
    #[must_use]
    pub const fn scopes(&self) -> &Scope {
        self.permissions.scopes()
    }

    /// Returns the optional granted RFC 9396 `authorization_details`.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.permissions.authorization_details()
    }

    /// Returns the target resource audience.
    #[must_use]
    pub const fn audience(&self) -> &Audience {
        &self.audience
    }

    /// Returns the domain-separated digest of the access token `jti`.
    #[must_use]
    pub const fn access(&self) -> TokenHash {
        self.access
    }

    /// Returns the optional mutually exclusive confirmation claim.
    #[must_use]
    pub const fn confirmation(&self) -> Option<&ConfirmationClaim> {
        self.confirmation.as_ref()
    }

    /// Returns the optional DPoP JWK thumbprint bound to this access token.
    #[must_use]
    pub fn dpop_jkt(&self) -> Option<&JwkThumbprint> {
        self.confirmation
            .as_ref()
            .and_then(ConfirmationClaim::dpop_jkt)
    }

    /// Returns the optional mutual TLS certificate thumbprint bound to this
    /// access token.
    #[must_use]
    pub fn cert_thumbprint(&self) -> Option<&CertThumbprint> {
        self.confirmation
            .as_ref()
            .and_then(ConfirmationClaim::cert_thumbprint)
    }

    /// Returns the optional RFC 8693 delegation [`ActorChain`].
    #[must_use]
    pub const fn actor_chain(&self) -> Option<&ActorChain> {
        self.actor_chain.as_ref()
    }

    /// Returns the token issuance instant.
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.issued_at
    }

    /// Returns the token expiry instant.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

/// The kind of stored token record inside a grant's token family.
///
/// # Security invariant
///
/// The enum is closed over access and refresh tokens so a lookup or rotation
/// can never confuse an access token identifier with a refresh token.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum TokenKind {
    /// An access token tracked by the domain-separated digest of its `jti`.
    Access,
    /// A refresh token tracked by its domain-separated SHA-256 digest.
    Refresh,
}

impl fmt::Display for TokenKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            TokenKind::Access => "access",
            TokenKind::Refresh => "refresh",
        })
    }
}

/// The initial refresh token digest, absolute family expiry, and optional
/// sender confirmation committed alongside an access token in [`IssuedTokens`].
///
/// # Security invariant
///
/// Binds the refresh token digest, family expiry ceiling, and optional
/// [`ConfirmationClaim`] into one struct so a grant issued without a refresh
/// token cannot carry an orphaned refresh confirmation claim.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedRefreshToken {
    hash: TokenHash,
    expires_at: Timestamp,
    confirmation: Option<ConfirmationClaim>,
}

impl IssuedRefreshToken {
    /// Builds an issued refresh token record from its digest and family expiry.
    ///
    /// # Security invariant
    ///
    /// Accepts a one-way [`TokenHash`] digest and explicit [`Timestamp`]
    /// ceiling; plaintext refresh tokens never enter this type.
    #[must_use]
    pub const fn new(hash: TokenHash, expires_at: Timestamp) -> IssuedRefreshToken {
        IssuedRefreshToken {
            hash,
            expires_at,
            confirmation: None,
        }
    }

    /// Attaches an optional mutually exclusive [`ConfirmationClaim`] to this
    /// refresh token.
    #[must_use]
    pub fn with_confirmation(
        mut self,
        confirmation: Option<ConfirmationClaim>,
    ) -> IssuedRefreshToken {
        self.confirmation = confirmation;
        self
    }

    /// Attaches an optional DPoP key thumbprint to this refresh token (for
    /// public clients per RFC 9449 section 5).
    #[must_use]
    pub fn with_dpop_jkt(mut self, dpop_jkt: Option<JwkThumbprint>) -> IssuedRefreshToken {
        self.confirmation = dpop_jkt.map(ConfirmationClaim::DpopJkt);
        self
    }

    /// Returns the one-way digest of the issued refresh token.
    #[must_use]
    pub const fn hash(&self) -> TokenHash {
        self.hash
    }

    /// Returns the absolute expiry ceiling of the refresh token family.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// Returns the optional mutually exclusive confirmation claim bound to this
    /// refresh token.
    #[must_use]
    pub const fn confirmation(&self) -> Option<&ConfirmationClaim> {
        self.confirmation.as_ref()
    }

    /// Returns the optional DPoP JWK thumbprint bound to this refresh token.
    #[must_use]
    pub fn dpop_jkt(&self) -> Option<&JwkThumbprint> {
        self.confirmation
            .as_ref()
            .and_then(ConfirmationClaim::dpop_jkt)
    }

    /// Returns the optional mutual TLS certificate thumbprint bound to this
    /// refresh token.
    #[must_use]
    pub fn cert_thumbprint(&self) -> Option<&CertThumbprint> {
        self.confirmation
            .as_ref()
            .and_then(ConfirmationClaim::cert_thumbprint)
    }
}

/// The initial access token and optional refresh token digests committed to a
/// redeemed grant after PKCE verification succeeds.
///
/// # Security invariant
///
/// Carries only one-way [`TokenHash`] digests, mutually exclusive
/// [`ConfirmationClaim`] bindings, optional narrowed RFC 8707 access audience,
/// and [`Timestamp`] deadlines so storage adapters never receive plaintext
/// bearer tokens. Refresh-token confirmation lives inside
/// [`IssuedRefreshToken`], so a non-refreshable grant cannot carry an orphaned
/// refresh confirmation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedTokens {
    refresh: Option<IssuedRefreshToken>,
    access: TokenHash,
    access_audience: Option<Audience>,
    access_confirmation: Option<ConfirmationClaim>,
    access_expires_at: Timestamp,
    issued_at: Timestamp,
}

impl IssuedTokens {
    /// Builds the initial token record set for one redeemed grant.
    ///
    /// # Security invariant
    ///
    /// Every token enters as a [`TokenHash`] digest; plaintext secrets never
    /// cross the port boundary.
    #[must_use]
    pub const fn new(
        refresh: Option<IssuedRefreshToken>,
        access: TokenHash,
        access_expires_at: Timestamp,
        issued_at: Timestamp,
    ) -> IssuedTokens {
        IssuedTokens {
            refresh,
            access,
            access_audience: None,
            access_confirmation: None,
            access_expires_at,
            issued_at,
        }
    }

    /// Attaches an optional narrowed RFC 8707 audience for the initial access
    /// token while keeping the grant's full consented audience on the refresh
    /// token.
    #[must_use]
    pub fn with_access_audience(mut self, audience: Option<Audience>) -> IssuedTokens {
        self.access_audience = audience;
        self
    }

    /// Attaches an optional DPoP key thumbprint for the issued access token.
    #[must_use]
    pub fn with_access_dpop_jkt(mut self, access_dpop_jkt: Option<JwkThumbprint>) -> IssuedTokens {
        self.access_confirmation = access_dpop_jkt.map(ConfirmationClaim::DpopJkt);
        self
    }

    /// Attaches an optional mutually exclusive [`ConfirmationClaim`] binding
    /// for the issued access token.
    #[must_use]
    pub fn with_access_confirmation(
        mut self,
        access_confirmation: Option<ConfirmationClaim>,
    ) -> IssuedTokens {
        self.access_confirmation = access_confirmation;
        self
    }

    /// Returns the optional initial refresh token record.
    #[must_use]
    pub const fn refresh(&self) -> Option<&IssuedRefreshToken> {
        self.refresh.as_ref()
    }

    /// Returns the domain-separated digest of the initial access token `jti`.
    #[must_use]
    pub const fn access(&self) -> TokenHash {
        self.access
    }

    /// Returns the optional narrowed RFC 8707 audience recorded for the initial
    /// access token.
    #[must_use]
    pub const fn access_audience(&self) -> Option<&Audience> {
        self.access_audience.as_ref()
    }

    /// Returns the optional mutually exclusive confirmation claim bound to the
    /// issued access token.
    #[must_use]
    pub const fn access_confirmation(&self) -> Option<&ConfirmationClaim> {
        self.access_confirmation.as_ref()
    }

    /// Returns the optional mutually exclusive confirmation claim bound to the
    /// issued refresh token, when a refresh token was issued.
    #[must_use]
    pub fn refresh_confirmation(&self) -> Option<&ConfirmationClaim> {
        self.refresh
            .as_ref()
            .and_then(IssuedRefreshToken::confirmation)
    }

    /// Returns the optional DPoP JWK thumbprint bound to the issued access
    /// token.
    #[must_use]
    pub fn access_dpop_jkt(&self) -> Option<&JwkThumbprint> {
        self.access_confirmation
            .as_ref()
            .and_then(ConfirmationClaim::dpop_jkt)
    }

    /// Returns the optional DPoP JWK thumbprint bound to the issued refresh
    /// token (present only for public clients per RFC 9449 section 5).
    #[must_use]
    pub fn refresh_dpop_jkt(&self) -> Option<&JwkThumbprint> {
        self.refresh.as_ref().and_then(IssuedRefreshToken::dpop_jkt)
    }

    /// Returns the optional mutual TLS certificate thumbprint bound to the
    /// issued access token.
    #[must_use]
    pub fn access_cert_thumbprint(&self) -> Option<&CertThumbprint> {
        self.access_confirmation
            .as_ref()
            .and_then(ConfirmationClaim::cert_thumbprint)
    }

    /// Returns the optional mutual TLS certificate thumbprint bound to the
    /// issued refresh token.
    #[must_use]
    pub fn refresh_cert_thumbprint(&self) -> Option<&CertThumbprint> {
        self.refresh
            .as_ref()
            .and_then(IssuedRefreshToken::cert_thumbprint)
    }

    /// Returns the expiry timestamp of the initial access token.
    #[must_use]
    pub const fn access_expires_at(&self) -> Timestamp {
        self.access_expires_at
    }

    /// Returns the issuance timestamp of both tokens.
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.issued_at
    }
}

/// The closed outcome of recording initial tokens on a redeemed grant.
///
/// # Security invariant
///
/// Distinguishes successful issuance from hash collisions and ineligible grants
/// (missing, unredeemed, revoked, or already issued) without leaking stored
/// digests.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum Issuance {
    /// The initial token records committed atomically on the grant.
    Issued,
    /// A token digest collided with an existing record, or the grant already
    /// recorded its initial token family.
    Duplicate,
    /// The grant does not exist, its code is not yet consumed, or it is revoked.
    NotEligible,
}

/// The input to one atomic refresh-token compare-and-swap rotation.
///
/// # Security invariant
///
/// Carries only token digests, validated domain identifiers, optional narrowed
/// scope and RFC 8707 audience, sender-binding checks, and explicit timestamps.
/// Client binding, scope subset, audience subset, DPoP key matching, and
/// certificate thumbprint matching run inside the store's atomic lock before
/// consuming the presented refresh token so a failed check never burns a live
/// refresh token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotationRequest {
    presented: TokenHash,
    expected_client: ClientIdentifier,
    requested_scope: Option<Scope>,
    requested_authorization_details: Option<AuthorizationDetails>,
    requested_audience: Option<Audience>,
    presented_dpop_jkt: Option<JwkThumbprint>,
    presented_cert_thumbprint: Option<CertThumbprint>,
    next_access_confirmation: Option<ConfirmationClaim>,
    next_refresh: TokenHash,
    next_access: TokenHash,
    access_expires_at: Timestamp,
    now: Timestamp,
}

impl RotationRequest {
    /// Builds one atomic rotation request.
    ///
    /// # Security invariant
    ///
    /// Every token is supplied as a [`TokenHash`] digest and `now` is supplied
    /// explicitly so the store reads no ambient clock.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        presented: TokenHash,
        expected_client: ClientIdentifier,
        requested_scope: Option<Scope>,
        next_refresh: TokenHash,
        next_access: TokenHash,
        access_expires_at: Timestamp,
        now: Timestamp,
    ) -> RotationRequest {
        RotationRequest {
            presented,
            expected_client,
            requested_scope,
            requested_authorization_details: None,
            requested_audience: None,
            presented_dpop_jkt: None,
            presented_cert_thumbprint: None,
            next_access_confirmation: None,
            next_refresh,
            next_access,
            access_expires_at,
            now,
        }
    }

    /// Attaches optional narrowed RFC 9396 `authorization_details` validated
    /// against the grant's consented `authorization_details` inside the atomic
    /// rotation transaction.
    #[must_use]
    pub fn with_requested_authorization_details(
        mut self,
        authorization_details: Option<AuthorizationDetails>,
    ) -> RotationRequest {
        self.requested_authorization_details = authorization_details;
        self
    }

    /// Attaches an optional narrowed RFC 8707 audience validated against the
    /// grant's original audience inside the atomic rotation transaction.
    #[must_use]
    pub fn with_requested_audience(mut self, audience: Option<Audience>) -> RotationRequest {
        self.requested_audience = audience;
        self
    }

    /// Attaches the verified DPoP JWK thumbprint presented on the refresh
    /// request (checked against any refresh-token DPoP binding).
    #[must_use]
    pub fn with_presented_dpop_jkt(
        mut self,
        presented_dpop_jkt: Option<JwkThumbprint>,
    ) -> RotationRequest {
        self.presented_dpop_jkt = presented_dpop_jkt;
        self
    }

    /// Attaches the verified mutual TLS leaf certificate thumbprint presented
    /// on the refresh request (RFC 8705 section 4, checked against any
    /// refresh-token certificate binding).
    #[must_use]
    pub const fn with_presented_cert_thumbprint(
        mut self,
        presented_cert_thumbprint: Option<CertThumbprint>,
    ) -> RotationRequest {
        self.presented_cert_thumbprint = presented_cert_thumbprint;
        self
    }

    /// Sets the mutually exclusive [`ConfirmationClaim`] recorded on the
    /// replacement access token.
    #[must_use]
    pub fn with_next_access_confirmation(
        mut self,
        confirmation: Option<ConfirmationClaim>,
    ) -> RotationRequest {
        self.next_access_confirmation = confirmation;
        self
    }

    /// Evaluates the pure 9-step refresh-token rotation policy against a live,
    /// unrotated refresh token belonging to `grant_id`.
    ///
    /// # Security invariant
    ///
    /// Centralizes every non-storage rotation check in one deterministic order:
    /// client binding, sender confirmation (DPoP `jkt` or mutual TLS
    /// `x5t#S256`), expiry (`now >= refresh_expires_at`), scope subset,
    /// audience subset, `authorization_details` subset, effective
    /// `authorization_details` location validation against effective audience,
    /// self-collision across `presented`, `next_refresh`, and `next_access`,
    /// and checked `u64` generation increment (`checked_add(1)`). Adapters call
    /// this method inside their atomic rotation lock after verifying that the
    /// refresh token exists, is unrevoked, and has not already been rotated.
    #[must_use]
    pub fn evaluate(
        &self,
        grant_id: GrantId,
        consent: &Consent,
        refresh_expires_at: Timestamp,
        current_generation: u64,
        refresh_confirmation: Option<&ConfirmationClaim>,
    ) -> RotationEvaluation {
        // 1. Client ownership check.
        if consent.client() != &self.expected_client {
            return RotationEvaluation::Denied(Rotation::ClientMismatch(grant_id));
        }

        // 2. Sender-constraint proof-of-possession check (DPoP or mTLS).
        match refresh_confirmation {
            Some(ConfirmationClaim::DpopJkt(bound_jkt))
                if self.presented_dpop_jkt.as_ref() != Some(bound_jkt) =>
            {
                return RotationEvaluation::Denied(Rotation::DpopKeyMismatch(grant_id));
            }
            Some(ConfirmationClaim::CertThumbprint(bound_cert))
                if self.presented_cert_thumbprint.as_ref() != Some(bound_cert) =>
            {
                return RotationEvaluation::Denied(Rotation::CertThumbprintMismatch(grant_id));
            }
            _ => {}
        }

        // 3. Absolute family expiry check.
        if self.now.as_millis() >= refresh_expires_at.as_millis() {
            return RotationEvaluation::Denied(Rotation::Expired(grant_id));
        }

        // 4. Scope downscoping check.
        if let Some(requested_scope) = &self.requested_scope
            && !requested_scope.is_subset_of(consent.scopes())
        {
            return RotationEvaluation::Denied(Rotation::ScopeExceeded(grant_id));
        }

        // 5. Audience (RFC 8707 `resource`) downscoping check.
        if let Some(requested_audience) = &self.requested_audience
            && !requested_audience.is_subset_of(consent.audience())
        {
            return RotationEvaluation::Denied(Rotation::AudienceExceeded(grant_id));
        }

        // 6. RFC 9396 `authorization_details` downscoping check.
        if let Some(requested_details) = &self.requested_authorization_details {
            let covered = consent
                .authorization_details()
                .is_some_and(|granted| requested_details.is_subset_of(granted));
            if !covered {
                return RotationEvaluation::Denied(Rotation::AuthorizationDetailsExceeded(
                    grant_id,
                ));
            }
        }

        // 7. Effective `authorization_details` locations must remain within the
        //    effective audience.
        let effective_audience = self
            .requested_audience
            .as_ref()
            .unwrap_or_else(|| consent.audience());
        let effective_details = self
            .requested_authorization_details
            .as_ref()
            .or_else(|| consent.authorization_details());
        if let Some(details) = effective_details
            && details
                .validate_locations_against(effective_audience)
                .is_err()
        {
            return RotationEvaluation::Denied(Rotation::AuthorizationDetailsExceeded(grant_id));
        }

        // 8. Replacement digest self-collision check.
        if self.next_refresh == self.next_access
            || self.next_refresh == self.presented
            || self.next_access == self.presented
        {
            return RotationEvaluation::Denied(Rotation::Duplicate);
        }

        // 9. Checked monotonic generation increment.
        let Some(next_generation) = current_generation.checked_add(1) else {
            return RotationEvaluation::GenerationOverflow;
        };

        RotationEvaluation::Ready {
            next_generation,
            effective_authorization_details: effective_details.cloned(),
        }
    }

    /// Returns the digest of the presented refresh token.
    #[must_use]
    pub const fn presented(&self) -> TokenHash {
        self.presented
    }

    /// Returns the expected client identifier bound to the refresh token.
    #[must_use]
    pub fn expected_client(&self) -> &ClientIdentifier {
        &self.expected_client
    }

    /// Returns the optional narrowed scope requested for the new access token.
    #[must_use]
    pub fn requested_scope(&self) -> Option<&Scope> {
        self.requested_scope.as_ref()
    }

    /// Returns the optional narrowed RFC 9396 `authorization_details`
    /// requested for the new access token.
    #[must_use]
    pub fn requested_authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.requested_authorization_details.as_ref()
    }

    /// Returns the optional narrowed RFC 8707 audience requested for the new
    /// access token.
    #[must_use]
    pub fn requested_audience(&self) -> Option<&Audience> {
        self.requested_audience.as_ref()
    }

    /// Returns the DPoP key thumbprint presented on this refresh request, when
    /// a verified DPoP proof accompanied the request.
    #[must_use]
    pub fn presented_dpop_jkt(&self) -> Option<&JwkThumbprint> {
        self.presented_dpop_jkt.as_ref()
    }

    /// Returns the mutual TLS certificate thumbprint presented on this refresh
    /// request, when a client certificate accompanied the request.
    #[must_use]
    pub const fn presented_cert_thumbprint(&self) -> Option<&CertThumbprint> {
        self.presented_cert_thumbprint.as_ref()
    }

    /// Returns the optional mutually exclusive confirmation claim to record on
    /// the replacement access token.
    #[must_use]
    pub const fn next_access_confirmation(&self) -> Option<&ConfirmationClaim> {
        self.next_access_confirmation.as_ref()
    }

    /// Returns the DPoP key thumbprint to record on the replacement access
    /// token, when DPoP-bound.
    #[must_use]
    pub fn next_access_dpop_jkt(&self) -> Option<&JwkThumbprint> {
        self.next_access_confirmation
            .as_ref()
            .and_then(ConfirmationClaim::dpop_jkt)
    }

    /// Returns the mutual TLS certificate thumbprint to record on the
    /// replacement access token, when certificate-bound.
    #[must_use]
    pub fn next_access_cert_thumbprint(&self) -> Option<&CertThumbprint> {
        self.next_access_confirmation
            .as_ref()
            .and_then(ConfirmationClaim::cert_thumbprint)
    }

    /// Returns the digest of the freshly minted replacement refresh token.
    #[must_use]
    pub const fn next_refresh(&self) -> TokenHash {
        self.next_refresh
    }

    /// Returns the digest of the freshly minted replacement access token `jti`.
    #[must_use]
    pub const fn next_access(&self) -> TokenHash {
        self.next_access
    }

    /// Returns the expiry timestamp of the replacement access token.
    #[must_use]
    pub const fn access_expires_at(&self) -> Timestamp {
        self.access_expires_at
    }

    /// Returns the current instant at which rotation runs.
    #[must_use]
    pub const fn now(&self) -> Timestamp {
        self.now
    }
}

/// Result of evaluating the pure 9-step refresh-token rotation policy in
/// [`RotationRequest::evaluate`].
///
/// # Security invariant
///
/// Separates a ready rotation (carrying the checked `next_generation` and
/// effective RFC 9396 `authorization_details`), a protocol [`Rotation`]
/// denial, and `u64` generation overflow so every [`crate::Grants`] adapter
/// enforces identical policy semantics in one deterministic order.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RotationEvaluation {
    /// Every policy check passed and the adapter can atomically commit the
    /// replacement refresh and access tokens.
    Ready {
        /// Strictly incremented generation number (`current_generation + 1`).
        next_generation: u64,
        /// Effective RFC 9396 `authorization_details` to record on the
        /// replacement access token.
        effective_authorization_details: Option<AuthorizationDetails>,
    },
    /// One policy check failed; the adapter must return this [`Rotation`]
    /// denial without rotating or revoking the grant.
    Denied(Rotation),
    /// Incrementing `current_generation` overflowed `u64::MAX`; the adapter
    /// must fail closed with [`crate::Unavailable`].
    GenerationOverflow,
}

/// The grant state returned after one refresh-token rotation commits.
///
/// # Security invariant
///
/// Carries the immutable consent decision of the grant, the monotonically
/// increasing generation counter, the inherited absolute family expiry ceiling,
/// and the original [`AuthContext`] so refreshed tokens preserve `auth_time`,
/// `acr`, and `amr` without widening scope or extending grant lifetime.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RotatedGrant {
    grant_id: GrantId,
    consent: Consent,
    generation: u64,
    refresh_expires_at: Timestamp,
    auth: AuthContext,
}

impl RotatedGrant {
    /// Constructs a rotated grant snapshot from stored aggregate fields.
    ///
    /// # Security invariant
    ///
    /// Requires the grant's original [`AuthContext`] explicitly so refreshed
    /// ID tokens cannot default to a future expiry timestamp or a downgraded
    /// authentication strength.
    #[must_use]
    pub const fn new(
        grant_id: GrantId,
        consent: Consent,
        generation: u64,
        refresh_expires_at: Timestamp,
        auth: AuthContext,
    ) -> RotatedGrant {
        RotatedGrant {
            grant_id,
            consent,
            generation,
            refresh_expires_at,
            auth,
        }
    }

    /// Returns the original [`AuthContext`] of the grant.
    #[must_use]
    pub const fn auth_context(&self) -> AuthContext {
        self.auth
    }

    /// Returns the original authentication instant (`auth_time`) of the grant.
    #[must_use]
    pub const fn auth_time(&self) -> Timestamp {
        self.auth.auth_time()
    }

    /// Returns the original authentication strength (`acr` and `amr`) of the
    /// grant.
    #[must_use]
    pub const fn auth_strength(&self) -> AuthStrength {
        self.auth.auth_strength()
    }

    /// Returns the grant identifier.
    #[must_use]
    pub const fn grant_id(&self) -> &GrantId {
        &self.grant_id
    }

    /// Returns the immutable consent decision bound to this grant.
    #[must_use]
    pub const fn consent(&self) -> &Consent {
        &self.consent
    }

    /// Returns the generation number of the newly issued refresh token.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the inherited absolute expiry timestamp of the refresh family.
    #[must_use]
    pub const fn refresh_expires_at(&self) -> Timestamp {
        self.refresh_expires_at
    }
}

/// The closed outcome of an atomic refresh-token compare-and-swap rotation.
///
/// # Security invariant
///
/// Under concurrent presentation of the same refresh token, exactly one caller
/// receives [`Rotation::Rotated`] and every racing loser observes the already
/// rotated token, revokes the entire grant atomically inside the same
/// transaction, and receives [`Rotation::Replayed`].
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rotation {
    /// No active or rotated refresh token matches the digest, or the owning
    /// grant was already revoked.
    Unknown,
    /// The refresh token belongs to another client. Nothing was rotated or
    /// revoked.
    ClientMismatch(GrantId),
    /// The requested scope exceeds the grant's consented scopes. Nothing was
    /// rotated.
    ScopeExceeded(GrantId),
    /// The requested RFC 9396 `authorization_details` exceeds the grant's
    /// consented `authorization_details`. Nothing was rotated.
    AuthorizationDetailsExceeded(GrantId),
    /// The requested RFC 8707 `resource` audience exceeds the grant's
    /// authorized audience. Nothing was rotated.
    AudienceExceeded(GrantId),
    /// The refresh token is DPoP-bound (public client) and the presented DPoP
    /// proof was absent or carried a different key thumbprint. Nothing was
    /// rotated or revoked.
    DpopKeyMismatch(GrantId),
    /// The refresh token is certificate-bound (RFC 8705 section 4) and the
    /// presented client certificate was absent or carried a different
    /// thumbprint. Nothing was rotated or revoked.
    CertThumbprintMismatch(GrantId),
    /// The refresh token reached or passed its absolute expiry deadline.
    /// Nothing was rotated.
    Expired(GrantId),
    /// The presented refresh token was already rotated. The store atomically
    /// revoked the entire owning grant inside the same transaction.
    Replayed(GrantId),
    /// One of the replacement token digests collided with an existing record.
    /// Nothing was rotated.
    Duplicate,
    /// The compare-and-swap succeeded and committed the next generation.
    Rotated(RotatedGrant),
}

/// Metadata resolved from the grant store for an active access or refresh token.
///
/// # Security invariant
///
/// Holds only validated domain metadata and never a plaintext token or digest.
/// Constructors bind [`GrantKind`], [`TokenKind`], and [`TokenSubject`]
/// together so invalid token-grant combinations are unrepresentable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenRecord {
    grant_id: GrantId,
    client: ClientIdentifier,
    subject: TokenSubject,
    permissions: GrantedPermissions,
    audience: Audience,
    kind: TokenKind,
    grant_kind: GrantKind,
    confirmation: Option<ConfirmationClaim>,
    actor_chain: Option<Box<ActorChain>>,
    auth_context: Option<AuthContext>,
    issued_at: Timestamp,
    expires_at: Timestamp,
}

impl TokenRecord {
    /// Constructs a resolved active token record belonging to an
    /// `authorization_code` grant.
    #[must_use]
    pub fn for_principal(
        grant_id: GrantId,
        consent: Consent,
        kind: TokenKind,
        issued_at: Timestamp,
        expires_at: Timestamp,
    ) -> TokenRecord {
        TokenRecord {
            grant_id,
            client: consent.client,
            subject: TokenSubject::Principal(consent.principal),
            permissions: consent.permissions,
            audience: consent.audience,
            kind,
            grant_kind: GrantKind::AuthorizationCode,
            confirmation: None,
            actor_chain: None,
            auth_context: None,
            issued_at,
            expires_at,
        }
    }

    /// Constructs a resolved active access-token record belonging to a
    /// `client_credentials` grant from validated non-empty authorization
    /// bounds.
    #[must_use]
    pub fn for_client(
        grant_id: GrantId,
        client: ClientId,
        permissions: GrantedPermissions,
        audience: Audience,
        issued_at: Timestamp,
        expires_at: Timestamp,
    ) -> TokenRecord {
        TokenRecord {
            grant_id,
            subject: TokenSubject::Client(client.clone()),
            client: ClientIdentifier::Registered(client),
            permissions,
            audience,
            kind: TokenKind::Access,
            grant_kind: GrantKind::ClientCredentials,
            confirmation: None,
            actor_chain: None,
            auth_context: None,
            issued_at,
            expires_at,
        }
    }

    /// Constructs a resolved active access-token record for a non-interactive
    /// grant (`client_credentials`, `token_exchange`, or `jwt_bearer`) from
    /// validated non-empty authorization bounds.
    ///
    /// # Security invariant
    ///
    /// Accepts [`NonInteractiveGrantKind`] and [`GrantedPermissions`] so both
    /// [`GrantKind::AuthorizationCode`] and zero-authorization token records
    /// are rejected at compile time.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub const fn for_non_interactive(
        grant_id: GrantId,
        client: ClientIdentifier,
        subject: TokenSubject,
        grant_kind: NonInteractiveGrantKind,
        permissions: GrantedPermissions,
        audience: Audience,
        issued_at: Timestamp,
        expires_at: Timestamp,
    ) -> TokenRecord {
        TokenRecord {
            grant_id,
            client,
            subject,
            permissions,
            audience,
            kind: TokenKind::Access,
            grant_kind: grant_kind.into_grant_kind(),
            confirmation: None,
            actor_chain: None,
            auth_context: None,
            issued_at,
            expires_at,
        }
    }

    /// Replaces the authorization bounds on this token record.
    #[must_use]
    pub fn with_permissions(mut self, permissions: GrantedPermissions) -> TokenRecord {
        self.permissions = permissions;
        self
    }

    /// Attaches an interactive [`AuthContext`] (`auth_time` and
    /// [`AuthStrength`]) to this token record.
    #[must_use]
    pub const fn with_auth_context(mut self, auth: AuthContext) -> TokenRecord {
        self.auth_context = Some(auth);
        self
    }

    /// Attaches an optional interactive [`AuthContext`] to this token record.
    #[must_use]
    pub const fn with_optional_auth_context(mut self, auth: Option<AuthContext>) -> TokenRecord {
        self.auth_context = auth;
        self
    }

    /// Attaches an optional DPoP JWK thumbprint bound to this token record.
    #[must_use]
    pub fn with_dpop_jkt(mut self, dpop_jkt: Option<JwkThumbprint>) -> TokenRecord {
        self.confirmation = dpop_jkt.map(ConfirmationClaim::DpopJkt);
        self
    }

    /// Attaches an optional mutually exclusive [`ConfirmationClaim`] bound to
    /// this token record.
    #[must_use]
    pub fn with_confirmation(mut self, confirmation: Option<ConfirmationClaim>) -> TokenRecord {
        self.confirmation = confirmation;
        self
    }

    /// Attaches an optional RFC 8693 [`ActorChain`] bound to this token record.
    #[must_use]
    pub fn with_actor_chain(mut self, actor_chain: Option<ActorChain>) -> TokenRecord {
        self.actor_chain = actor_chain.map(Box::new);
        self
    }

    /// Returns the granted authorization bounds (`scope` and optional
    /// `authorization_details`).
    #[must_use]
    pub const fn permissions(&self) -> &GrantedPermissions {
        &self.permissions
    }

    /// Returns the optional RFC 9396 `authorization_details` bound to this
    /// token record.
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.permissions.authorization_details()
    }

    /// Returns the interactive [`AuthContext`], when recorded.
    #[must_use]
    pub const fn auth_context(&self) -> Option<AuthContext> {
        self.auth_context
    }

    /// Returns the interactive authentication instant (`auth_time`), when
    /// recorded.
    #[must_use]
    pub const fn auth_time(&self) -> Option<Timestamp> {
        match self.auth_context {
            Some(auth) => Some(auth.auth_time()),
            None => None,
        }
    }

    /// Returns the interactive [`AuthStrength`] (`acr` and `amr`), when
    /// recorded.
    #[must_use]
    pub const fn auth_strength(&self) -> Option<AuthStrength> {
        match self.auth_context {
            Some(auth) => Some(auth.auth_strength()),
            None => None,
        }
    }

    /// Returns the optional mutually exclusive confirmation claim bound to this
    /// token record.
    #[must_use]
    pub const fn confirmation(&self) -> Option<&ConfirmationClaim> {
        self.confirmation.as_ref()
    }

    /// Returns the optional DPoP JWK thumbprint bound to this token record.
    #[must_use]
    pub fn dpop_jkt(&self) -> Option<&JwkThumbprint> {
        self.confirmation
            .as_ref()
            .and_then(ConfirmationClaim::dpop_jkt)
    }

    /// Returns the optional mutual TLS certificate thumbprint bound to this
    /// token record.
    #[must_use]
    pub fn cert_thumbprint(&self) -> Option<&CertThumbprint> {
        self.confirmation
            .as_ref()
            .and_then(ConfirmationClaim::cert_thumbprint)
    }

    /// Returns the optional RFC 8693 delegation [`ActorChain`] for this token
    /// record.
    #[must_use]
    pub fn actor_chain(&self) -> Option<&ActorChain> {
        self.actor_chain.as_deref()
    }

    /// Returns the owning grant identifier.
    #[must_use]
    pub const fn grant_id(&self) -> &GrantId {
        &self.grant_id
    }

    /// Returns the client identifier that owns this token.
    #[must_use]
    pub const fn client(&self) -> &ClientIdentifier {
        &self.client
    }

    /// Returns the typed token subject (principal or client).
    #[must_use]
    pub const fn subject(&self) -> &TokenSubject {
        &self.subject
    }

    /// Returns the granted scope set.
    #[must_use]
    pub const fn scopes(&self) -> &Scope {
        self.permissions.scopes()
    }

    /// Returns the target resource audience.
    #[must_use]
    pub const fn audience(&self) -> &Audience {
        &self.audience
    }

    /// Returns whether this record is an access token or a refresh token.
    #[must_use]
    pub const fn kind(&self) -> TokenKind {
        self.kind
    }

    /// Returns the owning [`GrantKind`] (`authorization_code` or
    /// `client_credentials`).
    #[must_use]
    pub const fn grant_kind(&self) -> GrantKind {
        self.grant_kind
    }

    /// Returns the issuance timestamp of this token.
    #[must_use]
    pub const fn issued_at(&self) -> Timestamp {
        self.issued_at
    }

    /// Returns the expiry timestamp of this token.
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.expires_at
    }

    /// Reports whether this token is live (strictly before expiry) at `now`.
    #[must_use]
    pub const fn is_live_at(&self, now: Timestamp) -> bool {
        now.as_millis() < self.expires_at.as_millis()
    }
}

/// The closed outcome of looking up a stored token by its [`TokenHash`].
///
/// # Security invariant
///
/// Separates active records from inactive (revoked or already-rotated) records
/// so introspection always renders inactive tokens as `{"active":false}` while
/// revocation can still revoke the owning grant of a rotated refresh token.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenLookup {
    /// No stored token carries this digest.
    Unknown,
    /// The token exists, its owning grant is not revoked, and if it is a
    /// refresh token it has not been rotated.
    Active(TokenRecord),
    /// The token exists, but its owning grant is revoked or (for a refresh
    /// token) it was already rotated.
    Inactive {
        /// The owning grant identifier.
        grant_id: GrantId,
        /// The client that owns the grant.
        client: ClientIdentifier,
        /// Whether the stored token is an access or refresh token.
        kind: TokenKind,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::ClientType;
    use crate::digest::DIGEST_LENGTH;
    use crate::redirect::RegisteredRedirects;
    use crate::time::Lifetime;

    fn consent() -> Consent {
        Consent::new(
            ClientIdentifier::from(ClientId::parse("sample-app").expect("a valid identifier")),
            PrincipalId::parse("demo").expect("a valid identifier"),
            GrantedPermissions::from_scope(Scope::parse("example:read").expect("a valid scope"))
                .expect("non-empty scope"),
            Audience::parse(&["https://api.example.test"]).expect("an absolute URI"),
        )
    }

    fn binding() -> CodeBinding {
        let redirects =
            RegisteredRedirects::new(ClientType::Web, &["https://client.example/callback"])
                .expect("a registered redirect");
        let redirect = redirects
            .matches("https://client.example/callback")
            .expect("the registered value matches itself");
        CodeBinding::new(
            Challenge::parse(&"a".repeat(43)).expect("a valid challenge"),
            redirect,
        )
    }

    fn grant(expires_at: Timestamp) -> Grant {
        Grant::new(
            GrantId::new([9u8; IDENTIFIER_LENGTH]),
            consent(),
            CodeHash::from_bytes([5u8; DIGEST_LENGTH]),
            binding(),
            Timestamp::from_millis(1_000),
            expires_at,
        )
    }

    #[test]
    fn a_grant_carries_the_decision_and_the_digest() {
        let expires = Timestamp::from_millis(61_000);
        let grant = grant(expires);
        assert_eq!(grant.id().as_bytes(), &[9u8; IDENTIFIER_LENGTH]);
        assert_eq!(grant.consent().client().as_str(), "sample-app");
        assert_eq!(grant.consent().principal().as_str(), "demo");
        assert_eq!(grant.consent().scopes().to_string(), "example:read");
        assert_eq!(
            grant.consent().audience().to_string(),
            "https://api.example.test"
        );
        assert_eq!(grant.code(), CodeHash::from_bytes([5u8; DIGEST_LENGTH]));
        assert_eq!(grant.binding(), &binding());
        assert_eq!(grant.binding().challenge().as_str(), "a".repeat(43));
        assert_eq!(
            grant.binding().redirect().as_str(),
            "https://client.example/callback"
        );
        assert_eq!(grant.issued_at(), Timestamp::from_millis(1_000));
        assert_eq!(grant.code_expires_at(), expires);
        assert_eq!(
            grant.code_expires_at(),
            grant
                .issued_at()
                .checked_add(Lifetime::from_millis(60_000))
                .expect("in range")
        );
    }

    #[test]
    fn a_code_redeems_before_its_expiry_alone() {
        let grant = grant(Timestamp::from_millis(61_000));
        assert!(grant.is_redeemable_at(Timestamp::from_millis(60_999)));
        assert!(!grant.is_redeemable_at(Timestamp::from_millis(61_000)));
        assert!(!grant.is_redeemable_at(Timestamp::from_millis(61_001)));
    }

    #[test]
    fn the_redemption_states_are_distinct_and_render_their_names() {
        let states = [
            Redemption::Unknown,
            Redemption::Consumed(GrantId::new([1u8; IDENTIFIER_LENGTH])),
            Redemption::Open(Box::new(grant(Timestamp::from_millis(61_000)))),
        ];
        let names: Vec<String> = states.iter().map(ToString::to_string).collect();
        assert_eq!(names, vec!["unknown", "consumed", "open"]);
        assert_ne!(states[0], states[2]);
    }

    #[test]
    fn a_grant_identifier_renders_its_encoded_form() {
        let id = GrantId::new([2u8; IDENTIFIER_LENGTH]);
        assert_eq!(id.encode(), id.to_string());
        assert_eq!(format!("{id:?}"), format!("GrantId({})", id.encode()));
        assert_eq!(id.encode().len(), 22);
    }

    #[test]
    fn a_grant_identifier_round_trips_through_stored_bytes() {
        let bytes = [0xABu8; IDENTIFIER_LENGTH];
        let id = GrantId::from_bytes(bytes);
        assert_eq!(id.as_bytes(), &bytes);
        assert_eq!(id, GrantId::new(bytes));
    }

    #[test]
    fn rotation_request_evaluate_enforces_all_nine_policy_steps_and_checked_generation() {
        let gid = GrantId::new([0x10; IDENTIFIER_LENGTH]);
        let client_id = ClientIdentifier::from(ClientId::parse("app-1").unwrap());
        let other_client = ClientIdentifier::from(ClientId::parse("app-2").unwrap());
        let details = AuthorizationDetails::parse_json(
            r#"[{"type":"mcp_tool_call","locations":["https://api.example.test"],"actions":["read","write"]}]"#,
        )
        .unwrap();
        let consent = Consent::new(
            client_id.clone(),
            PrincipalId::parse("demo").unwrap(),
            GrantedPermissions::try_new(
                Scope::parse("example:read example:write").unwrap(),
                Some(details.clone()),
            )
            .unwrap(),
            Audience::parse(&["https://api.example.test", "https://extra.example.test"]).unwrap(),
        );

        let presented = TokenHash::from_bytes([0x01; 32]);
        let next_refresh = TokenHash::from_bytes([0x02; 32]);
        let next_access = TokenHash::from_bytes([0x03; 32]);
        let now = Timestamp::from_millis(10_000);
        let refresh_exp = Timestamp::from_millis(20_000);
        let access_exp = Timestamp::from_millis(15_000);

        let base_req = || {
            RotationRequest::new(
                presented,
                client_id.clone(),
                None,
                next_refresh,
                next_access,
                access_exp,
                now,
            )
        };

        // 1. Client mismatch.
        assert_eq!(
            RotationRequest::new(
                presented,
                other_client,
                None,
                next_refresh,
                next_access,
                access_exp,
                now,
            )
            .evaluate(gid, &consent, refresh_exp, 0, None),
            RotationEvaluation::Denied(Rotation::ClientMismatch(gid))
        );

        // 2. DPoP and cert confirmation mismatches.
        let jkt = JwkThumbprint::parse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").unwrap();
        let cert = CertThumbprint::from_bytes([0xAA; 32]);
        assert_eq!(
            base_req().evaluate(
                gid,
                &consent,
                refresh_exp,
                0,
                Some(&ConfirmationClaim::DpopJkt(jkt.clone())),
            ),
            RotationEvaluation::Denied(Rotation::DpopKeyMismatch(gid))
        );
        assert_eq!(
            base_req().evaluate(
                gid,
                &consent,
                refresh_exp,
                0,
                Some(&ConfirmationClaim::CertThumbprint(cert)),
            ),
            RotationEvaluation::Denied(Rotation::CertThumbprintMismatch(gid))
        );

        // 3. Expiry (`now >= refresh_expires_at`).
        assert_eq!(
            base_req().evaluate(gid, &consent, now, 0, None),
            RotationEvaluation::Denied(Rotation::Expired(gid))
        );

        // 4. Scope exceeded.
        assert_eq!(
            RotationRequest::new(
                presented,
                client_id.clone(),
                Some(Scope::parse("example:admin").unwrap()),
                next_refresh,
                next_access,
                access_exp,
                now,
            )
            .evaluate(gid, &consent, refresh_exp, 0, None),
            RotationEvaluation::Denied(Rotation::ScopeExceeded(gid))
        );

        // 5. Audience exceeded.
        assert_eq!(
            base_req()
                .with_requested_audience(Some(
                    Audience::parse(&["https://unregistered.example.test"]).unwrap()
                ))
                .evaluate(gid, &consent, refresh_exp, 0, None),
            RotationEvaluation::Denied(Rotation::AudienceExceeded(gid))
        );

        // 6. RAR exceeded and 7. RAR location outside narrowed audience.
        let broadened = AuthorizationDetails::parse_json(
            r#"[{"type":"mcp_tool_call","locations":["https://api.example.test"],"actions":["read","write","delete"]}]"#,
        )
        .unwrap();
        assert_eq!(
            base_req()
                .with_requested_authorization_details(Some(broadened))
                .evaluate(gid, &consent, refresh_exp, 0, None),
            RotationEvaluation::Denied(Rotation::AuthorizationDetailsExceeded(gid))
        );
        assert_eq!(
            base_req()
                .with_requested_audience(Some(
                    Audience::parse(&["https://extra.example.test"]).unwrap()
                ))
                .evaluate(gid, &consent, refresh_exp, 0, None),
            RotationEvaluation::Denied(Rotation::AuthorizationDetailsExceeded(gid))
        );

        // 8. Replacement digest self-collision.
        assert_eq!(
            RotationRequest::new(
                presented,
                client_id.clone(),
                None,
                next_refresh,
                next_refresh,
                access_exp,
                now,
            )
            .evaluate(gid, &consent, refresh_exp, 0, None),
            RotationEvaluation::Denied(Rotation::Duplicate)
        );

        // 9. Generation overflow at u64::MAX.
        assert_eq!(
            base_req().evaluate(gid, &consent, refresh_exp, u64::MAX, None),
            RotationEvaluation::GenerationOverflow
        );

        // Happy path with matching DPoP confirmation returns checked next_generation = 4.
        assert_eq!(
            base_req()
                .with_presented_dpop_jkt(Some(jkt.clone()))
                .evaluate(
                    gid,
                    &consent,
                    refresh_exp,
                    3,
                    Some(&ConfirmationClaim::DpopJkt(jkt)),
                ),
            RotationEvaluation::Ready {
                next_generation: 4,
                effective_authorization_details: Some(details),
            }
        );
    }

    #[test]
    fn actor_claim_accepts_long_spiffe_and_cimd_subjects_and_round_trips_json() {
        use crate::client::ClientMetadataUrl;

        let long_path = "a".repeat(300);
        let spiffe = SpiffeId::parse(&format!("spiffe://prod.example/ns/edge/sa/{long_path}"))
            .expect("300-byte SPIFFE ID parses");
        assert!(spiffe.as_str().len() > 256);

        let long_url_path = "b".repeat(300);
        let cimd_url = ClientMetadataUrl::parse(&format!(
            "https://agent.example.test/{long_url_path}/c.json"
        ))
        .expect("300-byte CIMD URL parses");
        assert!(cimd_url.as_str().len() > 256);
        let cimd_cid = ClientIdentifier::MetadataUrl(cimd_url);

        let spiffe_actor = ActorClaim::for_spiffe(&spiffe, Some(cimd_cid.clone()));
        let cimd_actor = ActorClaim::for_client(cimd_cid);
        let chain = ActorChain::new(vec![spiffe_actor, cimd_actor]).expect("depth-2 chain");
        assert_eq!(chain.depth(), 2);

        let rendered = chain.to_json_value();
        assert_eq!(ActorChain::from_json_value(&rendered), Ok(chain));

        let exact_max = "x".repeat(MAX_ACTOR_SUBJECT_BYTES);
        assert!(ActorClaim::new(&exact_max, None).is_ok());

        let over_max = "x".repeat(MAX_ACTOR_SUBJECT_BYTES + 1);
        assert_eq!(
            ActorClaim::new(&over_max, None),
            Err(ActorChainError::MalformedActor)
        );
        assert_eq!(
            ActorClaim::new("", None),
            Err(ActorChainError::MalformedActor)
        );
        assert_eq!(
            ActorClaim::new("has space", None),
            Err(ActorChainError::MalformedActor)
        );
    }

    proptest::proptest! {
        #[test]
        fn grant_id_from_bytes_preserves_every_byte(bytes in proptest::array::uniform16(proptest::num::u8::ANY)) {
            let id = GrantId::from_bytes(bytes);
            proptest::prop_assert_eq!(id.as_bytes(), &bytes);
            proptest::prop_assert_eq!(id.encode().len(), 22);
        }
    }
}
