//! Validated configuration value types and narrowed handler projections.

use core::net::SocketAddr;
use core::time::Duration;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use carozo::{
    AuthorizationDetailType, CimdPolicy, ClientId, ClientSpec, ExternalAlgorithm,
    ExternalAllowedGrants, ExternalIssuerUrl, ExternalKeySet, ExternalReplayPolicy,
    HttpsEndpointUrl, Issuer, KeyId, Lifetime, LockoutPolicy, Policy, PrincipalId, PrincipalName,
    PrincipalProfile, Scope, SubjectMatchRule, TrustedIssuerId, WebAuthnPolicy,
};

use crate::client_metadata::CimdTrustMode;
use crate::cors::CorsConfig;
use crate::outbound_http::OutboundProtocolPolicy;
use crate::rate_limit::RateLimitConfig;

use super::error::{ConfigError, Detail};
use super::parse::parse_document;

/// Default maximum concurrent connections admitted on the public listener.
pub const DEFAULT_SERVER_MAX_CONNECTIONS: usize = 1_024;

/// Upper bound on configured concurrent connections for the public listener.
pub const MAX_SERVER_CONNECTIONS: usize = 16_384;

/// Minimum polling interval for file-mtime automatic TLS reloads, in seconds.
pub const MIN_TLS_RELOAD_INTERVAL_SECONDS: u64 = 1;

/// Maximum polling interval for file-mtime automatic TLS reloads, in seconds.
pub const MAX_TLS_RELOAD_INTERVAL_SECONDS: u64 = 86_400;

/// Minimum lifetime for embedded internal PKI leaf certificates, in seconds.
pub const MIN_INTERNAL_LEAF_LIFETIME_SECONDS: u64 = 60;

/// Default lifetime for embedded internal PKI leaf certificates, in seconds (7 days).
pub const DEFAULT_INTERNAL_LEAF_LIFETIME_SECONDS: u64 = 604_800;

/// Maximum lifetime for embedded internal PKI leaf certificates, in seconds (90 days).
pub const MAX_INTERNAL_LEAF_LIFETIME_SECONDS: u64 = 7_776_000;

/// Minimum polling interval for ACME renewal and HA follower sync, in seconds.
pub const MIN_ACME_POLL_INTERVAL_SECONDS: u64 = 1;

/// Default polling interval for ACME renewal and HA follower sync, in seconds.
pub const DEFAULT_ACME_POLL_INTERVAL_SECONDS: u64 = 300;

/// Maximum polling interval for ACME renewal and HA follower sync, in seconds.
pub const MAX_ACME_POLL_INTERVAL_SECONDS: u64 = 86_400;

/// Maximum UTF-8 byte length permitted for `[branding].title`.
pub const MAX_BRANDING_TITLE_BYTES: usize = 128;

/// Maximum byte size permitted for the startup-loaded `[branding].override_css`
/// stylesheet.
pub const MAX_OVERRIDE_CSS_BYTES: usize = 32_768;

/// Default OpenTelemetry `service.name` resource attribute.
pub const DEFAULT_TELEMETRY_SERVICE_NAME: &str = "persica";

/// Maximum UTF-8 byte length permitted for `[telemetry].service_name`.
pub const MAX_TELEMETRY_SERVICE_NAME_BYTES: usize = 128;

/// Minimum batch flush interval for OTLP trace export, in seconds.
pub const MIN_TELEMETRY_EXPORT_INTERVAL_SECONDS: u64 = 1;

/// Default batch flush interval for OTLP trace export, in seconds.
pub const DEFAULT_TELEMETRY_EXPORT_INTERVAL_SECONDS: u64 = 5;

/// Maximum batch flush interval for OTLP trace export, in seconds.
pub const MAX_TELEMETRY_EXPORT_INTERVAL_SECONDS: u64 = 60;

/// Minimum bounded span queue capacity for OTLP trace export.
pub const MIN_TELEMETRY_MAX_QUEUE_SIZE: usize = 64;

/// Default bounded span queue capacity for OTLP trace export.
pub const DEFAULT_TELEMETRY_MAX_QUEUE_SIZE: usize = 2_048;

/// Maximum bounded span queue capacity for OTLP trace export.
pub const MAX_TELEMETRY_MAX_QUEUE_SIZE: usize = 8_192;

/// Minimum refresh cooldown for external issuer JWKS refreshes, in seconds.
pub const MIN_FEDERATION_REFRESH_COOLDOWN_SECONDS: u64 = 1;

/// Default refresh cooldown for external issuer JWKS refreshes, in seconds.
pub const DEFAULT_FEDERATION_REFRESH_COOLDOWN_SECONDS: u64 = 30;

/// Maximum refresh cooldown for external issuer JWKS refreshes, in seconds.
pub const MAX_FEDERATION_REFRESH_COOLDOWN_SECONDS: u64 = 3_600;

/// The configuration of one process.
///
/// The type holds parsed values and no text, so a mistake in the document
/// cannot reach the server as a string that some later component reinterprets.
///
/// # Security invariant
///
/// The listening address, the issuer identifier, and the transport paths are
/// the only inputs that reach the socket layer, and the first two are parsed
/// types. The issuer is parsed by the core, so its scheme rules live in exactly
/// one place. Every lifetime is a [`Lifetime`], so a second count cannot reach a
/// millisecond field. The signing key is named by a [`KeyId`], so the value that
/// selects a key file carries no path separator. The transport certificate and
/// key are two paths that the loader checks and refuses, so a process that
/// cannot serve TLS never binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The address that the process binds.
    pub(super) listen: SocketAddr,
    /// Maximum concurrent connections admitted by the public listener.
    pub(super) max_connections: usize,
    /// The identifier that this deployment publishes.
    pub(super) issuer: Issuer,
    /// The lifetimes that this deployment applies.
    pub(super) policy: Policy,
    /// The RFC 9449 DPoP nonce secret configuration.
    pub(super) dpop: DpopConfig,
    /// The sign-in lockout policy applied by `AttemptLimiter`.
    pub(super) lockout: LockoutPolicy,
    /// The per-peer HTTP rate-limit ceilings.
    pub(super) rate_limit: RateLimitConfig,
    /// Optional isolated administrative listener configuration.
    pub(super) admin: Option<AdminConfig>,
    /// Optional dedicated RFC 8705 mutual TLS listener configuration.
    pub(super) mtls: Option<MtlsConfig>,
    /// Outbound federation JWKS client and cache settings.
    pub(super) federation: FederationConfig,
    /// Optional Client ID Metadata Document (CIMD) resolution and policy
    /// settings when CIMD is enabled.
    pub(super) cimd: Option<CimdConfig>,
    /// Optional interactive HTML page branding configuration.
    pub(super) branding: BrandingConfig,
    /// Optional bounded OpenTelemetry OTLP trace export configuration.
    pub(super) telemetry: Option<TelemetryConfig>,
    /// Where the signing key lives and which key signs.
    pub(super) keys: KeysConfig,
    /// The certificate and the key that the listener presents.
    pub(super) tls: TlsConfig,
    /// The clients that this deployment registered.
    pub(super) clients: Vec<ClientSpec>,
    /// Secret verifier file locations for configured confidential clients.
    pub(super) client_secrets: Vec<(ClientId, ClientSecretConfig)>,
    /// Public JWKS file locations for configured `private_key_jwt` clients.
    pub(super) client_jwks: Vec<(ClientId, PathBuf)>,
    /// External trusted issuer policies registered in configuration.
    pub(super) trusted_issuers: Vec<TrustedIssuerConfig>,
    /// The principals that this deployment registered.
    pub(super) principals: PrincipalsConfig,
    /// The origins that a page can read from.
    pub(super) cors: CorsConfig,
    /// Optional validated WebAuthn Relying Party policy.
    pub(super) webauthn: Option<WebAuthnPolicy>,
    /// Optional durable PostgreSQL store configuration.
    pub(super) store: Option<StoreConfig>,
    /// The source of the bytes that the process mints.
    pub(super) entropy: EntropySource,
    /// Whether the operator acknowledged the counting source.
    pub(super) accept_counter_entropy: bool,
}

impl Config {
    /// Reads and parses the configuration file at `path`.
    ///
    /// # Security invariant
    ///
    /// The returned value is the only copy of the configuration, so a caller
    /// that holds it serves the values that the operator wrote. The loader
    /// applies the same refusals as [`Config::parse`], and it reports a file
    /// that it cannot read as a startup failure rather than as a default.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ConfigError`] when the file cannot be read, when the document
    /// is not valid TOML, when a required field is missing, when a table
    /// carries a field that it does not know, and when a value is refused.
    pub fn load(path: &Path) -> Result<Config, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| {
            ConfigError::new(path.to_path_buf(), Detail::Unreadable { source })
        })?;
        Config::parse(path, &text)
    }

    /// Parses a configuration document that is already in memory.
    ///
    /// The `path` is recorded in an error message and in nothing else, so a
    /// caller can parse a document that has no file behind it.
    ///
    /// # Security invariant
    ///
    /// Every refusal names the file and the field, and no refusal renders a
    /// stack trace or a default, so an operator sees the value that is wrong.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ConfigError`] under the same conditions as [`Config::load`],
    /// except that the file is already read.
    pub fn parse(path: &Path, text: &str) -> Result<Config, ConfigError> {
        parse_document(text).map_err(|detail| ConfigError::new(path.to_path_buf(), detail))
    }

    /// Returns the address that the process binds.
    ///
    /// # Security invariant
    ///
    /// The address is a parsed [`SocketAddr`], so the listener cannot bind a
    /// name that resolves differently on a second lookup.
    #[must_use]
    pub const fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// Returns the configured maximum concurrent connection cap for the public
    /// listener.
    ///
    /// # Security invariant
    ///
    /// Bounded between `1` and [`MAX_SERVER_CONNECTIONS`], defaulting to
    /// [`DEFAULT_SERVER_MAX_CONNECTIONS`].
    #[must_use]
    pub const fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// Returns the identifier that this deployment publishes.
    ///
    /// # Security invariant
    ///
    /// The identifier is the value that the core accepted without
    /// normalization, so a later comparison against a token claim or a
    /// discovery document compares the configured bytes.
    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// Returns the lifetimes that this deployment applies.
    ///
    /// # Security invariant
    ///
    /// Every lifetime is the configured duration, so a use case cannot apply a
    /// lifetime that the operator did not write.
    #[must_use]
    pub const fn policy(&self) -> Policy {
        self.policy
    }

    /// Returns the RFC 9449 DPoP nonce secret configuration.
    #[must_use]
    pub const fn dpop(&self) -> &DpopConfig {
        &self.dpop
    }

    /// Returns the sign-in lockout policy applied by `AttemptLimiter`.
    #[must_use]
    pub const fn lockout(&self) -> LockoutPolicy {
        self.lockout
    }

    /// Returns the per-peer HTTP rate-limit configuration.
    #[must_use]
    pub const fn rate_limit(&self) -> RateLimitConfig {
        self.rate_limit
    }

    /// Returns the optional isolated administrative listener configuration.
    #[must_use]
    pub const fn admin(&self) -> Option<&AdminConfig> {
        self.admin.as_ref()
    }

    /// Returns the optional dedicated RFC 8705 mutual TLS listener
    /// configuration.
    #[must_use]
    pub const fn mtls(&self) -> Option<&MtlsConfig> {
        self.mtls.as_ref()
    }

    /// Returns outbound federation JWKS fetch and cache settings.
    #[must_use]
    pub const fn federation(&self) -> &FederationConfig {
        &self.federation
    }

    /// Returns the optional Client ID Metadata Document (CIMD) resolution and
    /// policy settings when CIMD is enabled.
    #[must_use]
    pub const fn cimd(&self) -> Option<&CimdConfig> {
        self.cimd.as_ref()
    }

    /// Returns the external trusted issuer registrations declared in
    /// configuration.
    #[must_use]
    pub fn trusted_issuers(&self) -> &[TrustedIssuerConfig] {
        &self.trusted_issuers
    }

    /// Returns the optional interactive HTML page branding configuration.
    #[must_use]
    pub const fn branding(&self) -> &BrandingConfig {
        &self.branding
    }

    /// Returns the optional bounded OpenTelemetry OTLP trace export
    /// configuration.
    #[must_use]
    pub const fn telemetry(&self) -> Option<&TelemetryConfig> {
        self.telemetry.as_ref()
    }

    /// Returns where the signing key lives and which key signs.
    ///
    /// # Security invariant
    ///
    /// The active key is a [`KeyId`] rather than text, so the value that names
    /// a key file cannot carry a path separator, a traversal sequence, or a
    /// quote. The opt-in for a development key is a boolean that the operator
    /// writes, so it cannot arrive from a default that nobody chose.
    #[must_use]
    pub const fn keys(&self) -> &KeysConfig {
        &self.keys
    }

    /// Returns the certificate and the key that the listener presents.
    ///
    /// # Security invariant
    ///
    /// The two paths are the values that the operator wrote, and the loader
    /// opens exactly them. The transport has no other source of a certificate
    /// and no cleartext mode, so a process whose pair the loader refuses exits
    /// rather than listening without TLS.
    #[must_use]
    pub const fn tls(&self) -> &TlsConfig {
        &self.tls
    }

    /// Returns the client specifications that this deployment registered.
    ///
    /// # Security invariant
    ///
    /// Every value is a validated [`ClientSpec`] awaiting file-backed
    /// confidential credentials (if any) before [`carozo::Client::build`]
    /// constructs the immutable [`carozo::Client`] in the composition root.
    /// The set holds one client per identifier, because the parser refused a
    /// duplicate.
    #[must_use]
    pub fn clients(&self) -> &[ClientSpec] {
        &self.clients
    }

    /// Returns the secret verifier file configuration for confidential clients.
    ///
    /// # Security invariant
    ///
    /// Carries file paths and fixture opt-ins only; plaintext secrets never
    /// appear in configuration.
    #[must_use]
    pub fn client_secrets(&self) -> &[(ClientId, ClientSecretConfig)] {
        &self.client_secrets
    }

    /// Returns the public JWKS file paths for configured `private_key_jwt`
    /// confidential clients.
    #[must_use]
    pub fn client_jwks(&self) -> &[(ClientId, PathBuf)] {
        &self.client_jwks
    }

    /// Returns the principals that this deployment registered.
    ///
    /// # Security invariant
    ///
    /// Every account carries a parsed identifier, a parsed name, and a path to
    /// a verifier. The set holds one principal per identifier and per name,
    /// because the parser refused a duplicate, so a resolution cannot reach two
    /// principals.
    #[must_use]
    pub const fn principals(&self) -> &PrincipalsConfig {
        &self.principals
    }

    /// Returns the origins that a page can read from.
    ///
    /// # Security invariant
    ///
    /// Every value is a parsed [`crate::cors::Origin`], so the set that the
    /// answer reads holds canonical serializations and no received text. The
    /// set is closed, so a request origin that the operator did not write
    /// matches nothing.
    #[must_use]
    pub const fn cors(&self) -> &CorsConfig {
        &self.cors
    }

    /// Returns the optional validated WebAuthn Relying Party policy.
    ///
    /// # Security invariant
    ///
    /// When present, the policy is validated at startup and rejects bare IP
    /// literals and non-HTTPS origins. When absent, `/oauth2/webauthn/*` routes
    /// answer `404 Not Found`.
    #[must_use]
    pub const fn webauthn(&self) -> Option<&WebAuthnPolicy> {
        self.webauthn.as_ref()
    }

    /// Returns the optional durable store configuration.
    ///
    /// # Security invariant
    ///
    /// When present, the connection URI comes from a mode-checked file or an
    /// explicit environment variable name and never from inline TOML text.
    /// When absent, the server runs with in-memory runtime adapters.
    #[must_use]
    pub const fn store(&self) -> Option<&StoreConfig> {
        self.store.as_ref()
    }

    /// Returns the source of the bytes that the process mints.
    ///
    /// # Security invariant
    ///
    /// The value is a closed enum that the parser produced, so the composition
    /// root installs one of two known sources and never a source that a
    /// document named. An absent field selects [`EntropySource::System`], so a
    /// deployment that forgets the field serves the operating system source.
    #[must_use]
    pub const fn entropy(&self) -> EntropySource {
        self.entropy
    }

    /// Reports whether the operator acknowledged the counting entropy source.
    ///
    /// # Security invariant
    ///
    /// [`Config::parse`] refuses `server.entropy = "counter"` unless this
    /// field is true, so no valid [`Config`] carries a predictable entropy
    /// source without explicit acknowledgement.
    #[must_use]
    pub const fn accept_counter_entropy(&self) -> bool {
        self.accept_counter_entropy
    }

    /// Returns the longest token lifetime across deployment defaults and all
    /// registered client access-token overrides and delegation targets.
    #[must_use]
    pub fn longest_token_lifetime(&self) -> Lifetime {
        let mut max_ms = self.policy.longest_token_lifetime().as_millis();
        for client in &self.clients {
            if let Some(override_lifetime) = client.access_token_lifetime {
                max_ms = max_ms.max(override_lifetime.as_millis());
            }
            if let Some(policy) = &client.delegation_policy {
                for target in policy.id_jag_targets() {
                    max_ms = max_ms.max(target.max_lifetime().as_millis());
                }
            }
        }
        if let Some(cimd_lifetime) = self
            .cimd
            .as_ref()
            .and_then(|cimd| cimd.policy().max_token_lifetime())
        {
            max_ms = max_ms.max(cimd_lifetime.as_millis());
        }
        Lifetime::from_millis(max_ms)
    }

    /// Returns the narrowed configuration surface needed by HTTP request
    /// handlers.
    ///
    /// # Security invariant
    ///
    /// The returned [`EndpointConfig`] exposes only the issuer, lifetime
    /// policy, CORS allowlist, and optional WebAuthn policy. Request handlers
    /// read the active signing key from the atomic published metadata snapshot
    /// rather than from startup configuration, and they cannot inspect listener
    /// addresses, key directory paths, TLS file paths, principal verifier
    /// paths, or entropy settings.
    #[must_use]
    pub fn endpoint_config(&self) -> EndpointConfig {
        EndpointConfig {
            issuer: self.issuer.clone(),
            mtls_issuer: self.mtls.as_ref().map(|mtls| mtls.public_url.clone()),
            policy: self.policy,
            cors: self.cors.clone(),
            webauthn: self.webauthn.clone(),
            branding: PageBranding::from_title(self.branding.title()),
        }
    }
}

/// Narrowed non-secret branding metadata exposed to HTML page renderers.
///
/// # Security invariant
///
/// Holds only the validated optional title string and a boolean flag reporting
/// whether a validated startup stylesheet is active at `/assets/override.css`.
/// Carries no filesystem paths and no raw CSS bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PageBranding {
    title: Option<String>,
    has_override_css: bool,
}

impl PageBranding {
    /// Creates branding metadata with an optional validated title and no
    /// active override stylesheet.
    #[must_use]
    pub fn from_title(title: Option<&str>) -> PageBranding {
        PageBranding {
            title: title.map(ToOwned::to_owned),
            has_override_css: false,
        }
    }

    /// Creates branding metadata carrying an optional validated title and
    /// explicit stylesheet presence flag.
    #[must_use]
    pub fn new(title: Option<String>, has_override_css: bool) -> PageBranding {
        PageBranding {
            title,
            has_override_css,
        }
    }

    /// Returns the optional deployment title.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Reports whether a validated static stylesheet is active at
    /// `/assets/override.css`.
    #[must_use]
    pub const fn has_override_css(&self) -> bool {
        self.has_override_css
    }
}

/// Optional interactive HTML page branding configuration from `[branding]`.
///
/// # Security invariant
///
/// `title` is bounded to `1..=128` bytes of printable UTF-8 with zero ASCII
/// control bytes and is always HTML-escaped at render time. `override_css`
/// names a static stylesheet loaded and scanned once at startup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BrandingConfig {
    /// Optional printable UTF-8 deployment title appended to interactive page
    /// titles.
    pub(super) title: Option<String>,
    /// Optional filesystem path to a bounded static CSS override stylesheet.
    pub(super) override_css: Option<PathBuf>,
}

impl BrandingConfig {
    /// Returns the optional validated deployment title.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Returns the optional path to the static CSS override stylesheet.
    #[must_use]
    pub fn override_css(&self) -> Option<&Path> {
        self.override_css.as_deref()
    }
}

/// The subset of deployment configuration reachable from HTTP request
/// handlers.
///
/// Holding this value inside the route surface prevents request handlers from
/// reading startup-only settings such as filesystem paths, TLS files, client
/// registration tables, startup key identifiers, or entropy configuration.
///
/// # Security invariant
///
/// Every field is an immutable parsed value copied from a validated [`Config`].
/// Handlers cannot widen their authority, read secret file locations, or read
/// a stale pre-rotation signing key identifier through this type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndpointConfig {
    /// The identifier that this deployment publishes.
    issuer: Issuer,
    /// Optional RFC 8705 mutual TLS public base URL advertised via
    /// `mtls_endpoint_aliases`.
    mtls_issuer: Option<Issuer>,
    /// The lifetimes that this deployment applies.
    policy: Policy,
    /// The origins that a browser page can read from.
    cors: CorsConfig,
    /// Optional validated WebAuthn Relying Party policy.
    webauthn: Option<WebAuthnPolicy>,
    /// Narrowed HTML page branding settings.
    branding: PageBranding,
}

impl EndpointConfig {
    /// Returns the identifier that this deployment publishes.
    ///
    /// # Security invariant
    ///
    /// This value equals the validated issuer identifier byte for byte.
    #[must_use]
    pub fn issuer(&self) -> &Issuer {
        &self.issuer
    }

    /// Returns the optional RFC 8705 mutual TLS alias issuer base URL.
    #[must_use]
    pub fn mtls_issuer(&self) -> Option<&Issuer> {
        self.mtls_issuer.as_ref()
    }

    /// Returns the lifetimes that this deployment applies.
    ///
    /// # Security invariant
    ///
    /// Every duration comes from the validated policy table.
    #[must_use]
    pub const fn policy(&self) -> Policy {
        self.policy
    }

    /// Returns the origins that a browser page can read from.
    ///
    /// # Security invariant
    ///
    /// This allowlist holds only canonical parsed origins.
    #[must_use]
    pub const fn cors(&self) -> &CorsConfig {
        &self.cors
    }

    /// Returns the optional validated WebAuthn Relying Party policy.
    ///
    /// # Security invariant
    ///
    /// When absent, all WebAuthn ceremony endpoints return `404 Not Found`.
    #[must_use]
    pub const fn webauthn(&self) -> Option<&WebAuthnPolicy> {
        self.webauthn.as_ref()
    }

    /// Returns the narrowed HTML page branding settings.
    #[must_use]
    pub const fn branding(&self) -> &PageBranding {
        &self.branding
    }

    /// Updates the narrowed HTML page branding settings once startup CSS
    /// loading completes.
    pub(crate) fn set_branding(&mut self, branding: PageBranding) {
        self.branding = branding;
    }
}

/// The source of the bytes that the process mints.
///
/// The enum is closed, so a document selects one of the sources that this build
/// implements and never a source that a later field names. The two variants are
/// the operating system source, which is unpredictable, and the counting source,
/// which is predictable and exists for tests and for a development override.
///
/// # Security invariant
///
/// [`EntropySource::System`] is the value that an absent field produces, so a
/// deployment that does not state a source serves unpredictability. A document
/// that selects the counting source is refused at startup unless it also carries
/// `server.accept_counter_entropy = true`, so no deployment reaches the counting
/// source by omission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntropySource {
    /// The entropy source of the operating system.
    System,
    /// The counting source, which is predictable.
    Counter,
}

/// The RFC 9449 DPoP nonce secret configuration (`[dpop]`).
///
/// # Security invariant
///
/// Holds an optional filesystem path and an explicit fixture opt-in defaulting
/// to false, never an inline secret key. When `nonce_secret` is omitted, the
/// composition root generates a fresh 256-bit key from operating system
/// entropy at startup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DpopConfig {
    /// Optional path to the mode-`0600` 43-character base64url 32-byte key.
    pub(super) nonce_secret: Option<PathBuf>,
    /// Whether the committed development fixture nonce secret is accepted.
    pub(super) accept_fixture_nonce_secret: bool,
}

impl DpopConfig {
    /// Returns the configured path to the DPoP nonce secret file, when set.
    #[must_use]
    pub fn nonce_secret(&self) -> Option<&Path> {
        self.nonce_secret.as_deref()
    }

    /// Reports whether the committed development fixture nonce secret is
    /// accepted.
    #[must_use]
    pub const fn accept_fixture_nonce_secret(&self) -> bool {
        self.accept_fixture_nonce_secret
    }
}

/// The secret verifier file configuration for one confidential client.
///
/// # Security invariant
///
/// Holds a filesystem path and an explicit fixture opt-in defaulting to false,
/// never an inline plaintext secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientSecretConfig {
    /// Path to the mode-`0600` SHA-256 verifier file.
    pub(super) verifier: PathBuf,
    /// Whether the committed development fixture verifier is accepted.
    pub(super) accept_fixture_secret: bool,
}

impl ClientSecretConfig {
    /// Returns the path to the SHA-256 secret verifier file.
    #[must_use]
    pub fn verifier(&self) -> &Path {
        &self.verifier
    }

    /// Reports whether the committed development fixture verifier is accepted.
    #[must_use]
    pub const fn accept_fixture_secret(&self) -> bool {
        self.accept_fixture_secret
    }
}

/// The principals that this deployment registered.
///
/// # Security invariant
///
/// The opt-in for the committed development credential is false unless the
/// document states it, so a deployment that omits this field refuses the
/// committed fixture verifier while still accepting operator-supplied
/// verifiers at mode `0600`. Every account carries a parsed identifier, a
/// parsed name, and a verifier file path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PrincipalsConfig {
    /// The accounts, one per principal who can sign in.
    pub(super) accounts: Vec<AccountConfig>,
    /// Whether the committed development fixture credential is accepted.
    pub(super) accept_fixture_credential: bool,
}

impl PrincipalsConfig {
    /// Returns the registered accounts.
    ///
    /// # Security invariant
    ///
    /// The slice is the set that the parser accepted, so the directory that the
    /// composition root builds holds one principal per identifier and per name.
    #[must_use]
    pub fn accounts(&self) -> &[AccountConfig] {
        &self.accounts
    }

    /// Reports whether the committed development fixture credential is
    /// accepted.
    ///
    /// # Security invariant
    ///
    /// This flag defaults to false. When true, the verifier loader accepts the
    /// committed development fixture verifier and waives the file-mode check
    /// for that exact fixture verifier alone. Any other verifier file must
    /// still use mode `0600` and loads regardless of this flag.
    #[must_use]
    pub const fn accept_fixture_credential(&self) -> bool {
        self.accept_fixture_credential
    }
}

/// One principal and the file that holds its credential verifier.
///
/// # Security invariant
///
/// The identifier and the name are parsed values, so a directory cannot be
/// built from received text. The path is the value that the operator wrote, so
/// the loader opens the file that the operator names and no other one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountConfig {
    /// The subject identifier that a token carries.
    pub(super) subject: PrincipalId,
    /// The name that a person types at the sign-in form.
    pub(super) name: PrincipalName,
    /// The path of the file that holds the PHC verifier.
    pub(super) verifier: PathBuf,
    /// Optional OpenID Connect standard profile claims.
    pub(super) profile: PrincipalProfile,
}

impl AccountConfig {
    /// Returns the subject identifier.
    ///
    /// # Security invariant
    ///
    /// The value is the accepted identifier, so a token claim and a stored
    /// record carry the same bytes for the same principal.
    #[must_use]
    pub const fn subject(&self) -> &PrincipalId {
        &self.subject
    }

    /// Returns the name that a person types.
    ///
    /// # Security invariant
    ///
    /// The value is the accepted name, and the directory compares a submitted
    /// name against it byte for byte and never folded.
    #[must_use]
    pub const fn name(&self) -> &PrincipalName {
        &self.name
    }

    /// Returns the path of the verifier file.
    ///
    /// # Security invariant
    ///
    /// The path is the value that the operator wrote, so the loader opens the
    /// file that the operator names. The value is not normalized.
    #[must_use]
    pub fn verifier(&self) -> &Path {
        &self.verifier
    }

    /// Returns the optional OpenID Connect standard profile claims.
    #[must_use]
    pub const fn profile(&self) -> &PrincipalProfile {
        &self.profile
    }
}

/// Where the signing key lives and which key signs.
///
/// # Security invariant
///
/// The directory is a path and the active key is a [`KeyId`], and the two are
/// joined into one file name by the key adapter. The identifier alphabet
/// excludes the path separator, so a configured identifier always names a file
/// inside the configured directory. The opt-in for a development key is false
/// unless the file states it, so a deployment that forgets the field refuses
/// the committed fixture rather than serving it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeysConfig {
    /// The directory that holds one key file per identifier.
    pub(super) directory: PathBuf,
    /// The identifier of the key that the server signs with.
    pub(super) active: KeyId,
    /// Optional staged or retiring verify-only key identifiers published in JWKS.
    pub(super) verify_only: Vec<KeyId>,
    /// Whether a development key is accepted.
    pub(super) accept_fixture_key: bool,
}

impl KeysConfig {
    /// Returns the directory that holds one key file per identifier.
    ///
    /// # Security invariant
    ///
    /// The path is the value that the operator wrote, so the adapter opens the
    /// directory that the operator intends. The value is not normalized.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Returns the identifier of the key that the server signs with.
    ///
    /// # Security invariant
    ///
    /// The identifier is the accepted value, so the adapter reads exactly one
    /// file and the signature path compares against the same bytes.
    #[must_use]
    pub const fn active(&self) -> &KeyId {
        &self.active
    }

    /// Returns the staged or retiring verify-only key identifiers published
    /// alongside the active signing key.
    ///
    /// # Security invariant
    ///
    /// Every identifier is validated, deduplicated, disjoint from `active`, and
    /// bounded to at most 16 entries.
    #[must_use]
    pub fn verify_only(&self) -> &[KeyId] {
        &self.verify_only
    }

    /// Reports whether a development key is accepted.
    ///
    /// # Security invariant
    ///
    /// The value is false unless the file states it, and the key adapter reads
    /// it as the single opt-in for a key that a development deployment can
    /// serve and a real deployment must not.
    #[must_use]
    pub const fn accept_fixture_key(&self) -> bool {
        self.accept_fixture_key
    }
}

/// Asymmetric key algorithm used when generating managed TLS leaf certificates.
///
/// # Security invariant
///
/// Restricted to NIST curves (`P-256` and `P-384`) accepted by both `rustls`
/// and public Web PKI certificate authorities.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsKeyType {
    /// ECDSA P-256 leaf key (default).
    #[default]
    P256,
    /// ECDSA P-384 leaf key.
    P384,
}

impl TlsKeyType {
    /// Returns the canonical lowercase configuration string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            TlsKeyType::P256 => "p256",
            TlsKeyType::P384 => "p384",
        }
    }
}

/// Operator-managed PEM certificate chain and private key configuration
/// (`tls.mode = "files"`).
///
/// # Security invariant
///
/// Startup validates both paths before binding any socket, and live reloads
/// through `SIGHUP`, `POST /admin/v1/tls/reload`, or optional file-mtime
/// polling re-validate permissions, temporal validity, and key pairing before
/// atomically swapping the active certificate. The opt-in for a development
/// key defaults to false, refusing the committed fixture unless explicitly set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilesTlsConfig {
    /// The path of the certificate chain, leaf first.
    pub(super) certificate: PathBuf,
    /// The path of the private key of the leaf certificate.
    pub(super) key: PathBuf,
    /// Whether a development key is accepted.
    pub(super) accept_fixture_key: bool,
    /// Optional polling interval for automatic file-mtime reloads.
    pub(super) reload_interval: Option<Duration>,
}

impl FilesTlsConfig {
    /// Returns the path of the certificate chain.
    ///
    /// # Security invariant
    ///
    /// The path is the value that the operator wrote, so the loader reads the
    /// file that the operator names. The value is not normalized.
    #[must_use]
    pub fn certificate(&self) -> &Path {
        &self.certificate
    }

    /// Returns the path of the private key of the leaf certificate.
    ///
    /// # Security invariant
    ///
    /// The path is the value that the operator wrote, and the loader opens it
    /// once so the mode that it checks describes the bytes that it parses.
    #[must_use]
    pub fn key(&self) -> &Path {
        &self.key
    }

    /// Reports whether a development key is accepted.
    ///
    /// # Security invariant
    ///
    /// The value is false unless the file states it, and the loader applies it
    /// to the fixture key alone, so a key that carries another thumbprint is
    /// refused by the mode rule whatever the setting says.
    #[must_use]
    pub const fn accept_fixture_key(&self) -> bool {
        self.accept_fixture_key
    }

    /// Returns the optional polling interval for automatic file-mtime TLS
    /// reloads (for example, when `cert-manager` rotates mounted secrets).
    #[must_use]
    pub const fn reload_interval(&self) -> Option<Duration> {
        self.reload_interval
    }
}

/// Embedded pure-Rust local PKI configuration (`tls.mode = "internal"`).
///
/// Generates and persists a local Root CA inside `storage_dir` (mode `0700`)
/// and automatically signs and renews short-lived leaf certificates for the
/// configured `server.issuer` host without ever modifying operating system
/// trust stores.
///
/// # Security invariant
///
/// Private key files inside `storage_dir` are written atomically at mode
/// `0600`. Leaf validity is strictly bounded to
/// `[MIN_INTERNAL_LEAF_LIFETIME_SECONDS, MAX_INTERNAL_LEAF_LIFETIME_SECONDS]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InternalTlsConfig {
    /// Owner-only directory storing `ca-cert.pem`, `ca-key.pem`, `leaf-cert.pem`,
    /// and `leaf-key.pem`.
    pub(super) storage_dir: PathBuf,
    /// Validity duration of each issued leaf certificate.
    pub(super) leaf_lifetime: Duration,
    /// Asymmetric key algorithm for issued leaf certificates.
    pub(super) key_type: TlsKeyType,
}

impl InternalTlsConfig {
    /// Returns the owner-only directory that stores local CA and leaf files.
    #[must_use]
    pub fn storage_dir(&self) -> &Path {
        &self.storage_dir
    }

    /// Returns the configured leaf certificate validity duration.
    #[must_use]
    pub const fn leaf_lifetime(&self) -> Duration {
        self.leaf_lifetime
    }

    /// Returns the configured leaf key algorithm.
    #[must_use]
    pub const fn key_type(&self) -> TlsKeyType {
        self.key_type
    }
}

/// Storage backend configuration for built-in ACME state (`tls.mode = "acme"`).
///
/// # Security invariant
///
/// Represents single-node filesystem storage and encrypted PostgreSQL storage
/// as mutually exclusive variants so conflicting or missing storage settings
/// are unrepresentable after configuration parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AcmeStorageConfig {
    /// Local filesystem directory for ACME account and certificate storage.
    LocalDir(PathBuf),
    /// Path to the 32-byte master key file encrypting PostgreSQL ACME keys.
    PostgresMasterKey(PathBuf),
}

/// Built-in pure-Rust RFC 8555 ACME configuration (`tls.mode = "acme"`).
///
/// Validates domain ownership over RFC 8737 `TLS-ALPN-01` directly on the
/// TLS 1.3 public listener with zero cleartext port-80 surface, schedules
/// renewals using RFC 9773 ARI (falling back to two thirds of leaf lifetime),
/// and persists account and leaf keys either to a mode-`0700` local directory
/// or AES-256-GCM encrypted in PostgreSQL for multi-replica HA.
///
/// # Security invariant
///
/// `directory_url` is a validated `https://` URL without userinfo, query, or
/// fragment. `storage` encodes the mutually exclusive storage backend as
/// [`AcmeStorageConfig`], guaranteeing [`AcmeStorageConfig::LocalDir`] when
/// `[store]` is absent and [`AcmeStorageConfig::PostgresMasterKey`] when
/// `[store]` is present. Operators must explicitly set
/// `accept_terms_of_service = true`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcmeTlsConfig {
    /// HTTPS ACME directory URL (for example, Let's Encrypt or private `step-ca`).
    pub(super) directory_url: String,
    /// Optional contact email registered on the ACME account (`mailto:<email>`).
    pub(super) contact_email: Option<String>,
    /// Asymmetric leaf key algorithm (`p256` default or `p384`).
    pub(super) key_type: TlsKeyType,
    /// Optional PEM CA bundle overriding built-in `webpki-roots` for outbound
    /// ACME HTTPS requests (private CAs and offline tests).
    pub(super) ca_bundle: Option<PathBuf>,
    /// Mutually exclusive ACME account and certificate storage backend.
    pub(super) storage: AcmeStorageConfig,
    /// Polling interval for renewal checks and HA follower certificate sync.
    pub(super) poll_interval: Duration,
}

impl AcmeTlsConfig {
    /// Returns the validated `https://` ACME directory URL.
    #[must_use]
    pub fn directory_url(&self) -> &str {
        &self.directory_url
    }

    /// Returns the optional ACME account contact email.
    #[must_use]
    pub fn contact_email(&self) -> Option<&str> {
        self.contact_email.as_deref()
    }

    /// Returns the configured ACME leaf key algorithm.
    #[must_use]
    pub const fn key_type(&self) -> TlsKeyType {
        self.key_type
    }

    /// Returns the optional PEM CA bundle path for outbound ACME HTTPS.
    #[must_use]
    pub fn ca_bundle(&self) -> Option<&Path> {
        self.ca_bundle.as_deref()
    }

    /// Returns the validated ACME storage backend configuration.
    #[must_use]
    pub const fn storage(&self) -> &AcmeStorageConfig {
        &self.storage
    }

    /// Returns the polling interval for renewal checks and HA follower sync.
    #[must_use]
    pub const fn poll_interval(&self) -> Duration {
        self.poll_interval
    }
}

/// Closed TLS transport mode configuration parsed from `[tls]`.
///
/// # Security invariant
///
/// Representing each transport provisioning mode as a separate enum variant
/// makes mutually incompatible fields (such as pairing `tls.certificate` with
/// `mode = "acme"`) unrepresentable after configuration parsing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsConfig {
    /// Operator-managed PEM files (`mode = "files"`, default when omitted).
    Files(FilesTlsConfig),
    /// Embedded local Root CA with auto-renewing short-lived leaf (`mode = "internal"`).
    Internal(InternalTlsConfig),
    /// Built-in pure-Rust RFC 8555 ACME with `TLS-ALPN-01` and ARI (`mode = "acme"`).
    Acme(AcmeTlsConfig),
}

impl TlsConfig {
    /// Returns the canonical lowercase mode name (`"files"`, `"internal"`, or `"acme"`).
    #[must_use]
    pub const fn mode_name(&self) -> &'static str {
        match self {
            TlsConfig::Files(_) => "files",
            TlsConfig::Internal(_) => "internal",
            TlsConfig::Acme(_) => "acme",
        }
    }

    /// Returns the file-based configuration when `self` uses `mode = "files"`.
    #[must_use]
    pub const fn as_files(&self) -> Option<&FilesTlsConfig> {
        match self {
            TlsConfig::Files(cfg) => Some(cfg),
            TlsConfig::Internal(_) | TlsConfig::Acme(_) => None,
        }
    }

    /// Returns the internal PKI configuration when `self` uses `mode = "internal"`.
    #[must_use]
    pub const fn as_internal(&self) -> Option<&InternalTlsConfig> {
        match self {
            TlsConfig::Internal(cfg) => Some(cfg),
            TlsConfig::Files(_) | TlsConfig::Acme(_) => None,
        }
    }

    /// Returns the ACME configuration when `self` uses `mode = "acme"`.
    #[must_use]
    pub const fn as_acme(&self) -> Option<&AcmeTlsConfig> {
        match self {
            TlsConfig::Acme(cfg) => Some(cfg),
            TlsConfig::Files(_) | TlsConfig::Internal(_) => None,
        }
    }
}

/// Where the PostgreSQL connection URI is loaded from at startup.
///
/// # Security invariant
///
/// The enum is closed over two secret-delivery mechanisms (an owner-only file
/// or an explicit environment variable name) and has no inline-string variant,
/// so database credentials cannot live inside `config.toml`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreUrlSource {
    /// Path to a mode `0600` file containing the connection URI.
    File(PathBuf),
    /// Name of an environment variable containing the connection URI.
    Env(String),
}

/// Configuration for the optional isolated `[admin]` listener.
///
/// # Security invariant
///
/// Binds a parsed [`SocketAddr`] separate from the public listener and stores
/// only a path to a mode-`0600` SHA-256 verifier file, never an inline token.
/// The unary gRPC surface defaults to `false` so deployments expose it only by
/// explicit opt-in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminConfig {
    /// Socket address bound by the administrative listener.
    pub(super) listen: SocketAddr,
    /// Path to the mode-`0600` SHA-256 administrative bearer-token verifier.
    pub(super) token_verifier: PathBuf,
    /// Whether the committed development fixture admin token is accepted.
    pub(super) accept_fixture_token: bool,
    /// Whether the unary administrative gRPC surface is enabled on this
    /// listener.
    pub(super) grpc_enabled: bool,
}

impl AdminConfig {
    /// Returns the socket address bound by the administrative listener.
    #[must_use]
    pub const fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// Returns the path to the SHA-256 administrative bearer-token verifier file.
    #[must_use]
    pub fn token_verifier(&self) -> &Path {
        &self.token_verifier
    }

    /// Reports whether the committed development fixture admin token is accepted.
    #[must_use]
    pub const fn accept_fixture_token(&self) -> bool {
        self.accept_fixture_token
    }

    /// Reports whether the unary administrative gRPC surface is enabled on this
    /// listener.
    ///
    /// # Security invariant
    ///
    /// Defaults to `false` when omitted from `[admin]` so the administrative
    /// gRPC surface remains closed unless explicitly enabled.
    #[must_use]
    pub const fn grpc_enabled(&self) -> bool {
        self.grpc_enabled
    }
}

/// Configuration for the optional durable PostgreSQL store.
///
/// # Security invariant
///
/// Pool capacity and every timeout are bounded positive values, preventing
/// unbounded connection growth or hung queries. Connection credentials are
/// referenced indirectly through [`StoreUrlSource`] rather than stored inline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreConfig {
    /// Where the database connection URI is loaded from.
    pub(super) url_source: StoreUrlSource,
    /// Maximum number of connections in the pool.
    pub(super) max_connections: u32,
    /// Maximum duration to wait for a pooled connection.
    pub(super) acquire_timeout: Duration,
    /// How long an idle connection stays in the pool.
    pub(super) idle_timeout: Duration,
    /// PostgreSQL statement timeout applied to every connection.
    pub(super) statement_timeout: Duration,
    /// Whether non-loopback cleartext TCP connections are explicitly permitted.
    pub(super) allow_insecure_tcp: bool,
}

impl StoreConfig {
    /// Returns where the database connection URI is loaded from.
    #[must_use]
    pub const fn url_source(&self) -> &StoreUrlSource {
        &self.url_source
    }

    /// Returns the maximum number of connections in the pool.
    #[must_use]
    pub const fn max_connections(&self) -> u32 {
        self.max_connections
    }

    /// Returns the maximum duration to wait for a pooled connection.
    #[must_use]
    pub const fn acquire_timeout(&self) -> Duration {
        self.acquire_timeout
    }

    /// Returns how long an idle connection stays in the pool.
    #[must_use]
    pub const fn idle_timeout(&self) -> Duration {
        self.idle_timeout
    }

    /// Returns the PostgreSQL statement timeout applied to every connection.
    #[must_use]
    pub const fn statement_timeout(&self) -> Duration {
        self.statement_timeout
    }

    /// Reports whether non-loopback cleartext TCP connections are explicitly
    /// permitted.
    ///
    /// # Security invariant
    ///
    /// Defaults to `false` so startup refuses remote cleartext PostgreSQL TCP
    /// targets unless the operator opts in explicitly (for example, inside an
    /// encrypted service mesh or VPC overlay).
    #[must_use]
    pub const fn allow_insecure_tcp(&self) -> bool {
        self.allow_insecure_tcp
    }
}

/// Wire transport protocol selected for `[telemetry]` OTLP trace export.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TelemetryProtocol {
    /// OTLP/gRPC over HTTP/2 (`POST /opentelemetry.proto.collector.trace.v1.TraceService/Export`).
    #[default]
    Grpc,
    /// OTLP/HTTP Protobuf over HTTP/2 (`POST /v1/traces`).
    Http,
}

impl TelemetryProtocol {
    /// Returns the canonical lowercase protocol name (`"grpc"` or `"http"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            TelemetryProtocol::Grpc => "grpc",
            TelemetryProtocol::Http => "http",
        }
    }
}

/// Configuration for optional bounded OpenTelemetry OTLP trace export
/// (`[telemetry]`).
///
/// # Security invariant
///
/// Refuses non-loopback `http://` endpoints unless `allow_insecure_http = true`.
/// Optional authorization headers are loaded from an owner-only (`0600`/`0400`)
/// file rather than inline TOML text, and queue capacity plus export intervals
/// are strictly bounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetryConfig {
    /// Validated OTLP collector endpoint URL (`https://` or permitted `http://`).
    pub(super) otlp_endpoint: String,
    /// OTLP wire transport (`grpc` default or `http`).
    pub(super) protocol: TelemetryProtocol,
    /// OpenTelemetry `service.name` resource attribute (`1..=128` printable UTF-8 bytes).
    pub(super) service_name: String,
    /// Optional PEM CA certificate bundle path for verifying `https://` collectors.
    pub(super) ca_bundle: Option<PathBuf>,
    /// Optional mode-`0600`/`0400` file holding the `Authorization` header value.
    pub(super) authorization_header_file: Option<PathBuf>,
    /// Bounded batch flush interval (`1..=60` seconds).
    pub(super) export_interval: Duration,
    /// Bounded in-memory span channel capacity (`64..=8192`).
    pub(super) max_queue_size: usize,
    /// Whether non-loopback cleartext `http://` endpoints are explicitly permitted.
    pub(super) allow_insecure_http: bool,
}

impl TelemetryConfig {
    /// Returns the validated OTLP collector endpoint URL.
    #[must_use]
    pub fn otlp_endpoint(&self) -> &str {
        &self.otlp_endpoint
    }

    /// Returns the configured OTLP wire protocol.
    #[must_use]
    pub const fn protocol(&self) -> TelemetryProtocol {
        self.protocol
    }

    /// Returns the configured OpenTelemetry `service.name` attribute.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Returns the optional PEM CA bundle path for `https://` endpoints.
    #[must_use]
    pub fn ca_bundle(&self) -> Option<&Path> {
        self.ca_bundle.as_deref()
    }

    /// Returns the optional mode-`0600`/`0400` authorization header file path.
    #[must_use]
    pub fn authorization_header_file(&self) -> Option<&Path> {
        self.authorization_header_file.as_deref()
    }

    /// Returns the bounded batch export interval.
    #[must_use]
    pub const fn export_interval(&self) -> Duration {
        self.export_interval
    }

    /// Returns the bounded in-memory span queue capacity.
    #[must_use]
    pub const fn max_queue_size(&self) -> usize {
        self.max_queue_size
    }

    /// Reports whether non-loopback `http://` endpoints are explicitly allowed.
    #[must_use]
    pub const fn allow_insecure_http(&self) -> bool {
        self.allow_insecure_http
    }
}

/// Configuration for the optional dedicated RFC 8705 mutual TLS listener
/// (`[mtls]`).
///
/// # Security invariant
///
/// Runs on a separate listening socket from `[server].listen` so browsers never
/// receive a TLS `CertificateRequest` prompt. SPIFFE trust bundles are keyed
/// per trust domain to prevent cross-domain identity spoofing, and
/// `allow_self_signed` defaults to `false`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtlsConfig {
    /// Socket address bound by the dedicated mutual TLS listener.
    pub(super) listen: SocketAddr,
    /// Public base URL advertised via `mtls_endpoint_aliases`.
    pub(super) public_url: Issuer,
    /// Maximum concurrent connections admitted on the mutual TLS listener.
    pub(super) max_connections: usize,
    /// PEM CA bundle paths trusted for PKI `tls_client_auth` chains.
    pub(super) client_ca_certs: Vec<PathBuf>,
    /// Per-trust-domain PEM CA bundle paths for SPIFFE `spiffe://` X.509-SVIDs.
    pub(super) spiffe_trust_bundles: BTreeMap<String, PathBuf>,
    /// Whether RFC 8705 section 2.2 `self_signed_tls_client_auth` is enabled.
    pub(super) allow_self_signed: bool,
    /// Optional polling interval for automatic mutual TLS trust-bundle reloads.
    pub(super) reload_interval: Option<Duration>,
}

impl MtlsConfig {
    /// Returns the socket address bound by the dedicated mutual TLS listener.
    #[must_use]
    pub const fn listen(&self) -> SocketAddr {
        self.listen
    }

    /// Returns the public base URL advertised via `mtls_endpoint_aliases`.
    #[must_use]
    pub fn public_url(&self) -> &Issuer {
        &self.public_url
    }

    /// Returns the maximum concurrent connections admitted on the mutual TLS
    /// listener.
    #[must_use]
    pub const fn max_connections(&self) -> usize {
        self.max_connections
    }

    /// Returns the PEM CA bundle paths trusted for PKI `tls_client_auth`.
    #[must_use]
    pub fn client_ca_certs(&self) -> &[PathBuf] {
        &self.client_ca_certs
    }

    /// Returns the per-trust-domain PEM CA bundle map for SPIFFE X.509-SVIDs.
    #[must_use]
    pub const fn spiffe_trust_bundles(&self) -> &BTreeMap<String, PathBuf> {
        &self.spiffe_trust_bundles
    }

    /// Reports whether RFC 8705 section 2.2 `self_signed_tls_client_auth` is
    /// enabled on this listener.
    #[must_use]
    pub const fn allow_self_signed(&self) -> bool {
        self.allow_self_signed
    }

    /// Returns the optional polling interval for automatic mutual TLS
    /// trust-bundle reloads.
    ///
    /// # Security invariant
    ///
    /// When present, the interval is bounded to
    /// [`MIN_TLS_RELOAD_INTERVAL_SECONDS`] through
    /// [`MAX_TLS_RELOAD_INTERVAL_SECONDS`] across every `[tls]` mode.
    #[must_use]
    pub const fn reload_interval(&self) -> Option<Duration> {
        self.reload_interval
    }
}

/// Outbound federated JWKS client and caching configuration (`[federation]`).
///
/// # Security invariant
///
/// `allow_private_jwks_for_tests` defaults to `false` so outbound JWKS fetches
/// reject loopback, RFC 1918, cloud metadata, and private IPv6 destinations
/// unless a test explicitly opts in. `allow_http1_fallback` defaults to
/// `false` so outbound JWKS fetches require TLS 1.3 with ALPN `h2` unless an
/// operator explicitly enables single-use HTTP/1.1 fallback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FederationConfig {
    /// Optional PEM CA bundle path trusted in addition to built-in
    /// `webpki-roots` for outbound JWKS HTTPS connections.
    pub(super) jwks_ca_bundle: Option<PathBuf>,
    /// Explicit test-only opt-in permitting outbound JWKS connections to
    /// non-global IP addresses (default `false`).
    pub(super) allow_private_jwks_for_tests: bool,
    /// Per-issuer minimum cooldown between unknown-`kid` JWKS refreshes.
    pub(super) jwks_refresh_cooldown: Duration,
    /// Explicit opt-in permitting TLS 1.3 HTTP/1.1 fallback when a federated
    /// JWKS origin does not negotiate `h2` (default `false`).
    pub(super) allow_http1_fallback: bool,
}

impl Default for FederationConfig {
    fn default() -> FederationConfig {
        FederationConfig {
            jwks_ca_bundle: None,
            allow_private_jwks_for_tests: false,
            jwks_refresh_cooldown: Duration::from_secs(DEFAULT_FEDERATION_REFRESH_COOLDOWN_SECONDS),
            allow_http1_fallback: false,
        }
    }
}

impl FederationConfig {
    /// Returns the optional PEM CA bundle path for outbound JWKS HTTPS
    /// connections.
    #[must_use]
    pub fn jwks_ca_bundle(&self) -> Option<&Path> {
        self.jwks_ca_bundle.as_deref()
    }

    /// Reports whether non-global destination IP addresses are permitted for
    /// outbound JWKS fetches in local tests.
    #[must_use]
    pub const fn allow_private_jwks_for_tests(&self) -> bool {
        self.allow_private_jwks_for_tests
    }

    /// Returns the per-issuer minimum refresh cooldown on unknown-`kid` misses.
    #[must_use]
    pub const fn jwks_refresh_cooldown(&self) -> Duration {
        self.jwks_refresh_cooldown
    }

    /// Reports whether outbound JWKS fetches can fall back from HTTP/2 to
    /// single-use hardened HTTP/1.1 over TLS 1.3.
    #[must_use]
    pub const fn allow_http1_fallback(&self) -> bool {
        self.allow_http1_fallback
    }

    /// Returns the outbound HTTP protocol negotiation policy for federated
    /// JWKS fetches.
    #[must_use]
    pub const fn outbound_protocol_policy(&self) -> OutboundProtocolPolicy {
        if self.allow_http1_fallback {
            OutboundProtocolPolicy::H2WithHttp1Fallback
        } else {
            OutboundProtocolPolicy::H2Only
        }
    }
}

/// Key source configured for one `[[trusted_issuers]]` entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustedIssuerKeySourceConfig {
    /// Fetch and cache the external JWKS from this validated `https://` URL.
    JwksUri(HttpsEndpointUrl),
    /// Use this inline validated static public JWKS without outbound fetches.
    StaticKeys(ExternalKeySet),
    /// Load a static public JWKS JSON document from this path at startup.
    StaticKeysFile(PathBuf),
}

/// Parsed external trusted issuer entry from `[[trusted_issuers]]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedIssuerConfig {
    /// Unique identifier for this trusted issuer policy.
    pub(super) id: TrustedIssuerId,
    /// Exact external `iss` URL verified byte for byte against assertions.
    pub(super) issuer_url: ExternalIssuerUrl,
    /// Configured verification key source.
    pub(super) key_source: TrustedIssuerKeySourceConfig,
    /// Non-empty set of verify-only asymmetric algorithms accepted from this
    /// issuer.
    pub(super) allowed_algorithms: Vec<ExternalAlgorithm>,
    /// Additional accepted `aud` claim values.
    pub(super) accepted_audiences: Vec<String>,
    /// Grant types permitted for assertions from this issuer.
    pub(super) allowed_grants: ExternalAllowedGrants,
    /// Maximum scope ceiling permitted when exchanging assertions from this
    /// issuer.
    pub(super) allowed_scopes: Scope,
    /// Non-empty list of subject match rules permitted for assertions from
    /// this issuer.
    pub(super) subject_rules: Vec<SubjectMatchRule>,
    /// Replay protection policy applied to assertions from this issuer.
    pub(super) replay_policy: ExternalReplayPolicy,
    /// Maximum accepted assertion age.
    pub(super) max_token_age: Lifetime,
    /// Whether this trusted issuer is enabled for verification.
    pub(super) enabled: bool,
}

impl TrustedIssuerConfig {
    /// Returns the trusted issuer identifier.
    #[must_use]
    pub const fn id(&self) -> &TrustedIssuerId {
        &self.id
    }

    /// Returns the exact external `iss` URL.
    #[must_use]
    pub const fn issuer_url(&self) -> &ExternalIssuerUrl {
        &self.issuer_url
    }

    /// Returns the configured key source.
    #[must_use]
    pub const fn key_source(&self) -> &TrustedIssuerKeySourceConfig {
        &self.key_source
    }

    /// Returns the allowed verify-only signature algorithms.
    #[must_use]
    pub fn allowed_algorithms(&self) -> &[ExternalAlgorithm] {
        &self.allowed_algorithms
    }

    /// Returns the additional accepted audiences.
    #[must_use]
    pub fn accepted_audiences(&self) -> &[String] {
        &self.accepted_audiences
    }

    /// Returns the authorized external grant flags.
    #[must_use]
    pub const fn allowed_grants(&self) -> ExternalAllowedGrants {
        self.allowed_grants
    }

    /// Returns the maximum scope ceiling.
    #[must_use]
    pub const fn allowed_scopes(&self) -> &Scope {
        &self.allowed_scopes
    }

    /// Returns the subject match rules.
    #[must_use]
    pub fn subject_rules(&self) -> &[SubjectMatchRule] {
        &self.subject_rules
    }

    /// Returns the configured replay protection policy.
    #[must_use]
    pub const fn replay_policy(&self) -> ExternalReplayPolicy {
        self.replay_policy
    }

    /// Returns the maximum accepted assertion age.
    #[must_use]
    pub const fn max_token_age(&self) -> Lifetime {
        self.max_token_age
    }

    /// Reports whether this trusted issuer is enabled.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        self.enabled
    }
}

/// Enabled Client ID Metadata Document (CIMD) resolution and policy
/// configuration (`[cimd]`).
///
/// # Security invariant
///
/// Present on [`Config`] only when CIMD resolution is enabled. Every value
/// carries a validated [`CimdPolicy`], an explicit [`CimdTrustMode`]
/// (`Allowlist` or `Public`), an optional host denylist,
/// `allow_loopback_for_tests` defaulting to `false` so production fetches
/// reject private and loopback destinations, and `allow_http1_fallback`
/// defaulting to `false` so outbound CIMD fetches require TLS 1.3 with ALPN
/// `h2` unless explicitly enabled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CimdConfig {
    /// Host trust mode enforced before opening any outbound socket.
    pub(super) trust_mode: CimdTrustMode,
    /// Case-normalized hostnames unconditionally rejected before any fetch.
    pub(super) denied_hosts: BTreeSet<String>,
    /// Validated CIMD policy ceilings.
    pub(super) policy: CimdPolicy,
    /// Optional PEM CA bundle path trusted in addition to built-in
    /// `webpki-roots` for outbound CIMD HTTPS connections.
    pub(super) ca_bundle: Option<PathBuf>,
    /// Explicit test-only opt-in permitting non-global destination IP
    /// addresses (default `false`).
    pub(super) allow_loopback_for_tests: bool,
    /// Explicit opt-in permitting TLS 1.3 HTTP/1.1 fallback when a CIMD origin
    /// does not negotiate `h2` (default `false`).
    pub(super) allow_http1_fallback: bool,
}

impl CimdConfig {
    /// Returns the configured host trust mode.
    #[must_use]
    pub const fn trust_mode(&self) -> &CimdTrustMode {
        &self.trust_mode
    }

    /// Returns the explicitly denied hostnames.
    #[must_use]
    pub const fn denied_hosts(&self) -> &BTreeSet<String> {
        &self.denied_hosts
    }

    /// Returns the validated [`CimdPolicy`].
    #[must_use]
    pub const fn policy(&self) -> &CimdPolicy {
        &self.policy
    }

    /// Returns the allowlisted `authorization_details` types configured for
    /// dynamic CIMD clients.
    #[must_use]
    pub fn authorization_details_types(&self) -> &[AuthorizationDetailType] {
        self.policy.authorization_details_types()
    }

    /// Returns the optional PEM CA bundle path for outbound CIMD HTTPS
    /// connections.
    #[must_use]
    pub fn ca_bundle(&self) -> Option<&Path> {
        self.ca_bundle.as_deref()
    }

    /// Reports whether non-global destination IP addresses are permitted for
    /// local CIMD integration tests.
    #[must_use]
    pub const fn allow_loopback_for_tests(&self) -> bool {
        self.allow_loopback_for_tests
    }

    /// Reports whether outbound CIMD metadata fetches can fall back from
    /// HTTP/2 to single-use hardened HTTP/1.1 over TLS 1.3.
    #[must_use]
    pub const fn allow_http1_fallback(&self) -> bool {
        self.allow_http1_fallback
    }

    /// Returns the outbound HTTP protocol negotiation policy for CIMD metadata
    /// fetches.
    #[must_use]
    pub const fn outbound_protocol_policy(&self) -> OutboundProtocolPolicy {
        if self.allow_http1_fallback {
            OutboundProtocolPolicy::H2WithHttp1Fallback
        } else {
            OutboundProtocolPolicy::H2Only
        }
    }
}
