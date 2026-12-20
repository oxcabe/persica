//! Shared constants and deterministic fixture builders for the conformance suite.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo::{
    Audience, AuthorizationDetails, Challenge, ChallengeId, ClientId, ClientIdentifier,
    ClientMetadataUrl, ClientType, CodeBinding, CodeHash, Consent, DIGEST_LENGTH, Entropy, Grant,
    GrantId, GrantedPermissions, IDENTIFIER_LENGTH, JwkThumbprint, KeyId, Lifetime, ParHandleHash,
    ParkedHandle, ParkedRequest, ParkedStep, PrincipalId, PublicKey, RegisteredRedirects,
    ReplayJtiHash, Scope, SessionHash, Timestamp, TokenHash,
};
use carozo_crypto::{Ed25519SigningKey, Es256SigningKey};

/// The number of rounds that each concurrent contention check runs.
pub(super) const ROUNDS: u32 = 32;

/// The number of concurrent callers in one session or grant contention round.
pub(super) const CALLERS: usize = 6;

/// The maximum attempt limit that [`attempt_limiter`] drives concurrently.
pub(super) const MAX_LIMIT: u32 = 64;

/// The client identifier used by session and grant conformance fixtures.
pub(super) const CLIENT: &str = "conformance-client";

/// The principal identifier used by session and grant conformance fixtures.
pub(super) const PRINCIPAL: &str = "conformance-principal";

/// The scope used by session and grant conformance fixtures.
pub(super) const SCOPE: &str = "conformance:read";

/// The audience used by grant conformance fixtures.
pub(super) const AUDIENCE: &str = "https://api.example.test";

/// The redirect URI used by session and grant conformance fixtures.
pub(super) const REDIRECT: &str = "https://client.example/callback";

/// Returns the registered client identifier that the suite names.
pub(super) fn client_id() -> ClientId {
    ClientId::parse(CLIENT).expect("the suite identifier is in the alphabet")
}

/// Returns the registered protocol [`ClientIdentifier`] that the suite names.
pub(super) fn client_identifier() -> ClientIdentifier {
    ClientIdentifier::Registered(client_id())
}

/// Returns a deterministic dynamic [`ClientIdentifier::MetadataUrl`] fixture
/// scoped to `suffix`.
pub(super) fn cimd_client_identifier(suffix: &str) -> ClientIdentifier {
    ClientIdentifier::MetadataUrl(
        ClientMetadataUrl::parse(&format!(
            "https://agent.conformance.example.test/oauth/{suffix}.json"
        ))
        .expect("the suite metadata URL is valid"),
    )
}

/// Returns a sample RFC 9396 [`AuthorizationDetails`] payload for conformance
/// round-trip and downscoping assertions.
pub(super) fn authorization_details() -> AuthorizationDetails {
    AuthorizationDetails::parse_json(
        r#"[{"type":"mcp_tool_call","locations":["https://api.example.test"],"actions":["read","write"],"datatypes":["issues"],"identifier":"repo-42","privileges":["viewer","editor"],"tool":"git_diff"}]"#,
    )
    .expect("conformance authorization_details JSON is valid")
}

/// Returns a strict subset of [`authorization_details`] (narrowed `actions`
/// and `privileges` with matching `extensions`) for refresh-token downscoping
/// assertions.
pub(super) fn narrowed_authorization_details() -> AuthorizationDetails {
    AuthorizationDetails::parse_json(
        r#"[{"type":"mcp_tool_call","locations":["https://api.example.test"],"actions":["read"],"datatypes":["issues"],"identifier":"repo-42","privileges":["viewer"],"tool":"git_diff"}]"#,
    )
    .expect("conformance narrowed authorization_details JSON is valid")
}

/// Returns a broadened [`AuthorizationDetails`] payload (adding an ungranted
/// `"delete"` action) that must fail subset validation.
pub(super) fn broadened_authorization_details() -> AuthorizationDetails {
    AuthorizationDetails::parse_json(
        r#"[{"type":"mcp_tool_call","locations":["https://api.example.test"],"actions":["read","delete"],"datatypes":["issues"],"identifier":"repo-42","privileges":["viewer"],"tool":"git_diff"}]"#,
    )
    .expect("conformance broadened authorization_details JSON is valid")
}

/// Returns the registered principal identifier that the suite names.
pub(super) fn principal_id() -> PrincipalId {
    PrincipalId::parse(PRINCIPAL).expect("the suite identifier is in the alphabet")
}

/// Returns the registered scope that the suite names.
pub(super) fn scope() -> Scope {
    Scope::parse(SCOPE).expect("the suite scope is in the alphabet")
}

/// Returns the registered audience that the suite names.
pub(super) fn audience() -> Audience {
    Audience::parse(&[AUDIENCE]).expect("the suite audience is an absolute URI")
}

/// Returns the non-empty permissions carrying the suite scope.
pub(super) fn permissions() -> GrantedPermissions {
    GrantedPermissions::from_scope(scope()).expect("the suite scope is non-empty")
}

/// Returns a parked request starting at [`ParkedStep::AwaitingSignIn`].
pub(super) fn parked_request() -> ParkedRequest {
    let redirects = RegisteredRedirects::new(ClientType::Web, &[REDIRECT])
        .expect("the suite redirect is a registered value");
    let redirect = redirects
        .matches(REDIRECT)
        .expect("the registered value matches itself");
    let request = ParkedRequest::new(
        client_identifier(),
        permissions(),
        Challenge::parse(&"a".repeat(43)).expect("the suite challenge is in the alphabet"),
        redirect,
        None,
    );
    assert_eq!(request.step(), &ParkedStep::AwaitingSignIn);
    request
}

/// Returns the consent decision that the suite's grant records.
pub(super) fn consent() -> Consent {
    Consent::new(
        client_identifier(),
        principal_id(),
        permissions(),
        audience(),
    )
}

/// Returns the code binding that the authorization request recorded.
pub(super) fn binding() -> CodeBinding {
    CodeBinding::new(
        Challenge::parse(&"a".repeat(43)).expect("the suite challenge is in the alphabet"),
        RegisteredRedirects::new(ClientType::Web, &[REDIRECT])
            .expect("a registered redirect")
            .matches(REDIRECT)
            .expect("the registered value matches itself"),
    )
}

/// Returns a grant that carries one code digest.
pub(super) fn grant(id: GrantId, code: CodeHash) -> Grant {
    Grant::new(
        id,
        consent(),
        code,
        binding(),
        Timestamp::from_millis(0),
        Timestamp::from_millis(60_000),
    )
}

/// Mints one parked handle through the entropy capability.
pub(super) fn mint_handle(entropy: Entropy<'_>) -> ParkedHandle {
    entropy
        .parked_handle()
        .expect("the byte source mints a parked handle")
}

/// Mints one grant identifier through the entropy capability.
pub(super) fn grant_id(entropy: Entropy<'_>) -> GrantId {
    entropy
        .grant_id()
        .expect("the byte source mints a grant identifier")
}

/// Returns a session digest distinct to `(tag, index)`.
pub(super) fn digest(tag: u8, index: u32) -> SessionHash {
    let mut bytes = [0_u8; DIGEST_LENGTH];
    bytes[0] = tag;
    bytes[1..5].copy_from_slice(&index.to_be_bytes());
    SessionHash::from_bytes(bytes)
}

/// Returns a code digest distinct to `(tag, index)`.
pub(super) fn code(tag: u8, index: u32) -> CodeHash {
    let mut bytes = [0_u8; DIGEST_LENGTH];
    bytes[0] = tag;
    bytes[1..5].copy_from_slice(&index.to_be_bytes());
    CodeHash::from_bytes(bytes)
}

/// Returns a token digest distinct to `(tag, index)`.
pub(super) fn token_hash(tag: u8, index: u32) -> TokenHash {
    let mut bytes = [0_u8; DIGEST_LENGTH];
    bytes[0] = tag;
    bytes[1..5].copy_from_slice(&index.to_be_bytes());
    bytes[31] = 0xAA;
    TokenHash::from_bytes(bytes)
}

/// Returns an instant `millis` milliseconds after `base`.
pub(super) fn at(base: Timestamp, millis: u64) -> Timestamp {
    base.checked_add(Lifetime::from_millis(millis))
        .expect("the offset stays inside the timestamp range")
}

/// Returns an instant `millis` milliseconds before `base`.
pub(super) fn before(base: Timestamp, millis: u64) -> Timestamp {
    base.checked_sub(Lifetime::from_millis(millis))
        .expect("the offset stays inside the timestamp range")
}

/// Returns a deterministic [`ChallengeId`] distinct to `(tag, index)`.
pub(super) fn challenge_id(tag: u8, index: u32) -> ChallengeId {
    let mut bytes = [0_u8; IDENTIFIER_LENGTH];
    bytes[0] = tag;
    bytes[1..5].copy_from_slice(&index.to_be_bytes());
    ChallengeId::from_bytes(bytes)
}

/// Returns a deterministic [`ParHandleHash`] distinct to `(tag, index)`.
pub(super) fn par_handle_hash(tag: u8, index: u32) -> ParHandleHash {
    let mut bytes = [0_u8; DIGEST_LENGTH];
    bytes[0] = tag;
    bytes[1..5].copy_from_slice(&index.to_be_bytes());
    bytes[31] = 0x50;
    ParHandleHash::from_bytes(bytes)
}

/// Returns a deterministic [`ReplayJtiHash`] distinct to `(tag, index)`.
pub(super) fn replay_jti_hash(tag: u8, index: u32) -> ReplayJtiHash {
    let mut bytes = [0_u8; DIGEST_LENGTH];
    bytes[0] = tag;
    bytes[1..5].copy_from_slice(&index.to_be_bytes());
    bytes[31] = 0x52;
    ReplayJtiHash::from_bytes(bytes)
}

/// Builds a valid on-curve `ES256` [`PublicKey`] from a deterministic scalar byte.
pub(super) fn es256_public_key(kid: &str, scalar_byte: u8) -> PublicKey {
    let signing =
        Es256SigningKey::from_scalar([scalar_byte; 32]).expect("nonzero P-256 scalar is valid");
    let (x, y) = signing.public_key().coordinates();
    PublicKey::es256(KeyId::parse(kid).expect("valid key id"), x, y)
        .expect("on-curve P-256 coordinates construct PublicKey")
}

/// Builds a valid `Ed25519` [`PublicKey`] from a deterministic seed byte.
pub(super) fn ed25519_public_key(kid: &str, seed_byte: u8) -> PublicKey {
    let signing = Ed25519SigningKey::from_seed([seed_byte; 32]);
    let x = signing.public_key().as_bytes();
    PublicKey::ed25519(KeyId::parse(kid).expect("valid key id"), x)
        .expect("valid Ed25519 key constructs PublicKey")
}

/// Derives a canonical RFC 7638 [`JwkThumbprint`] from a deterministic P-256 scalar.
pub(super) fn jwk_thumbprint(scalar_byte: u8) -> JwkThumbprint {
    let signing =
        Es256SigningKey::from_scalar([scalar_byte; 32]).expect("nonzero P-256 scalar is valid");
    let thumbprint = signing.public_key().thumbprint();
    JwkThumbprint::parse(&thumbprint).expect("canonical RFC 7638 thumbprint parses")
}

/// Returns a deterministic [`ParkedHandle`] distinct to `(tag, index)`.
pub(super) fn deterministic_handle(tag: u8, index: u32) -> ParkedHandle {
    let mut bytes = [0_u8; IDENTIFIER_LENGTH];
    bytes[0] = tag;
    bytes[1..5].copy_from_slice(&index.to_be_bytes());
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    ParkedHandle::parse(&encoded).expect("canonical 16-byte handle parses")
}

/// Returns a deterministic [`GrantId`] distinct to `(tag, index)`.
pub(super) fn deterministic_grant_id(tag: u8, index: u32) -> GrantId {
    let mut bytes = [0_u8; IDENTIFIER_LENGTH];
    bytes[0] = tag;
    bytes[1..5].copy_from_slice(&index.to_be_bytes());
    GrantId::from_bytes(bytes)
}

/// Asserts at compile time that a future implements [`Send`].
pub(super) fn require_send<T: Send>(value: T) -> T {
    value
}
