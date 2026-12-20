//! Configuration parsing and validation error types.

use core::fmt;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};

use carozo::{
    AllowedGrantsError, AudienceError, AuthorizationDetailsError, CertThumbprintError,
    CertThumbprintSetError, ClientConfigError, ClientIdError, ExternalKeyError, ExternalUrlError,
    IdJagTargetError, IssuerError, KeyIdError, MtlsSubjectError, PrincipalIdError,
    PrincipalNameError, ProfileError, RedirectError, ScopeError, SubjectMatchError,
    TrustedIssuerError, TrustedIssuerIdError, WebAuthnPolicyError,
};

use crate::cors::OriginError;

use super::parse::MAX_VERIFY_ONLY_KEYS;

/// The reason that a configuration file was refused.
///
/// # Security invariant
///
/// The rendering names the file and the field and carries the plain text of the
/// cause. It carries no stack trace and no default value, so an operator can
/// act on the message and an attacker learns nothing from it.
#[derive(Debug)]
pub struct ConfigError {
    /// The path that the operator named.
    path: PathBuf,
    /// What is wrong with the document at that path.
    detail: Detail,
}

impl ConfigError {
    /// Creates a new configuration error naming `path` and `detail`.
    pub(super) fn new(path: PathBuf, detail: Detail) -> ConfigError {
        ConfigError { path, detail }
    }

    /// Returns the path that the operator named.
    ///
    /// # Security invariant
    ///
    /// The path is the value that the process received, so a caller that
    /// reports the failure reports the file that the operator must edit.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = self.path.display();
        match &self.detail {
            Detail::Unreadable { source } => {
                write!(formatter, "{path}: cannot read the file: {source}")
            }
            Detail::Malformed { message } => {
                write!(formatter, "{path}: the file is not valid TOML: {message}")
            }
            Detail::Field { field, problem } => write!(formatter, "{path}: {field}: {problem}"),
        }
    }
}

impl Error for ConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.detail {
            Detail::Unreadable { source } => Some(source),
            Detail::Malformed { .. } | Detail::Field { .. } => None,
        }
    }
}

/// What is wrong with one configuration document.
#[derive(Debug)]
pub(super) enum Detail {
    /// The file could not be read.
    Unreadable {
        /// The cause that the file system reported.
        source: io::Error,
    },
    /// The text is not a TOML document.
    Malformed {
        /// The parser message, which carries the line and the column.
        message: String,
    },
    /// One field is missing, unknown, or refused.
    Field {
        /// The dotted name of the field.
        field: String,
        /// What is wrong with the field.
        problem: Problem,
    },
}

impl Detail {
    /// Builds a refusal of one field.
    pub(super) fn field(field: impl Into<String>, problem: Problem) -> Detail {
        Detail::Field {
            field: field.into(),
            problem,
        }
    }
}

/// What is wrong with one field.
#[derive(Debug)]
pub(super) enum Problem {
    /// The field is absent.
    Missing,
    /// The field is present and the table does not accept it.
    Unknown {
        /// The fields that the table accepts.
        allowed: &'static [&'static str],
    },
    /// The value must be a table.
    NotTable,
    /// The value must be an array of tables.
    NotTableArray,
    /// The value must be an array of strings.
    NotTextArray,
    /// The value must be a string.
    NotText,
    /// The value must not be empty.
    Empty,
    /// The value must be a boolean.
    NotBoolean,
    /// The value is not a source of the bytes that the process mints.
    EntropySource,
    /// The document selects the counting entropy source without acknowledging
    /// that its output is predictable.
    PredictableEntropy,
    /// The value is not a key identifier.
    KeyId {
        /// The refusal from the core.
        error: KeyIdError,
    },
    /// The value is not a client identifier.
    ClientId {
        /// The refusal from the core.
        error: ClientIdError,
    },
    /// The value is not a client type.
    ClientType,
    /// The value is not a set of registered redirect values.
    Redirects {
        /// The refusal from the core.
        error: RedirectError,
    },
    /// The value is not a scope set.
    Scope {
        /// The refusal from the core.
        error: ScopeError,
    },
    /// The value is not an audience set.
    Audience {
        /// The refusal from the core.
        error: AudienceError,
    },
    /// The value is not a principal identifier.
    PrincipalId {
        /// The refusal from the core.
        error: PrincipalIdError,
    },
    /// The value is not a principal name.
    PrincipalName {
        /// The refusal from the core.
        error: PrincipalNameError,
    },
    /// The value is not an origin that a browser sends.
    Origin {
        /// The refusal from the origin parser.
        error: OriginError,
    },
    /// The origin is registered twice.
    DuplicateOrigin,
    /// The identifier is registered twice.
    DuplicateClient,
    /// The subject identifier is registered twice.
    DuplicatePrincipal,
    /// The principal name is registered twice.
    DuplicateName,
    /// The value must be an integer count of seconds.
    NotInteger,
    /// The value must be an integer.
    NotIntegerValue,
    /// The value must be a positive count of seconds.
    NotPositive,
    /// The value is too large for a lifetime.
    TooLarge,
    /// The value is not a socket address.
    Address {
        /// The parser message.
        message: String,
    },
    /// The value is not an acceptable issuer identifier.
    Issuer {
        /// The refusal from the core.
        error: IssuerError,
    },
    /// The value carries a path that this deployment does not serve.
    IssuerPath,
    /// Both `store.url_file` and `store.url_env` were configured.
    StoreUrlConflict,
    /// Neither `store.url_file` nor `store.url_env` was configured.
    StoreUrlMissing,
    /// The environment variable name carries invalid bytes.
    EnvVarName,
    /// `accept_fixture_secret = true` was set without `secret_verifier`.
    FixtureSecretWithoutVerifier,
    /// `dpop.accept_fixture_nonce_secret = true` was set without `dpop.nonce_secret`.
    FixtureNonceSecretWithoutPath,
    /// Both `secret_verifier` and `jwks_file` were set on the same client.
    ClientAuthMethodConflict,
    /// `grant_types` failed validation.
    GrantTypes {
        /// The refusal from the core.
        error: AllowedGrantsError,
    },
    /// Client configuration violated an invariant.
    ClientConfig {
        /// The refusal from the core.
        error: ClientConfigError,
    },
    /// Both `dpop_bound_access_tokens` and
    /// `tls_client_certificate_bound_access_tokens` are enabled together.
    ConflictingTokenBinding,
    /// The integer value sits outside the permitted inclusive range.
    OutOfRange {
        /// Inclusive lower bound.
        min: u64,
        /// Inclusive upper bound.
        max: u64,
    },
    /// More than `MAX_VERIFY_ONLY_KEYS` entries were listed in `keys.verify_only`.
    TooManyVerifyOnlyKeys,
    /// A `keys.verify_only` entry duplicates another entry or matches `keys.active`.
    DuplicateKeyId,
    /// A principal profile claim failed validation.
    Profile {
        /// The refusal from the core.
        error: ProfileError,
    },
    /// A WebAuthn Relying Party configuration field failed validation.
    WebAuthn {
        /// The refusal from the core.
        error: WebAuthnPolicyError,
    },
    /// The `[tls].mode` value is not recognized.
    TlsMode,
    /// The `[tls].key_type` value is not recognized.
    TlsKeyType,
    /// The `[tls].directory_url` is not a valid `https://` URL.
    AcmeDirectoryUrl,
    /// The `[tls].contact_email` is malformed.
    AcmeContactEmail,
    /// `[tls].accept_terms_of_service` must be explicitly `true` in `acme` mode.
    AcmeTermsRequired,
    /// `[tls]` ACME storage settings disagree with `[store]`.
    AcmeStorageMismatch(&'static str),
    /// `[branding].title` is empty, exceeds 128 bytes, or carries an ASCII
    /// control character.
    BrandingTitle,
    /// `[telemetry].otlp_endpoint` is malformed or uses `http://` for a
    /// non-loopback host without `telemetry.allow_insecure_http = true`.
    TelemetryEndpoint(&'static str),
    /// `[telemetry].protocol` is neither `"grpc"` nor `"http"`.
    TelemetryProtocol,
    /// `[telemetry].service_name` is empty, exceeds 128 bytes, or carries an
    /// ASCII control character.
    TelemetryServiceName,
    /// `[mtls].spiffe_trust_bundles` contains an invalid SPIFFE trust domain key.
    SpiffeTrustDomain,
    /// Client status is neither `"active"` nor `"suspended"`.
    ClientStatus,
    /// Client owner contact failed validation.
    OwnerContact {
        /// The refusal message from the core.
        message: String,
    },
    /// Client workload governance failed validation.
    WorkloadGovernance {
        /// The refusal message from the core.
        message: String,
    },
    /// Client delegation policy failed validation.
    DelegationPolicy {
        /// The refusal message from the core.
        message: String,
    },
    /// Client mutual TLS subject constraint failed validation.
    MtlsSubject {
        /// The refusal from the core.
        error: MtlsSubjectError,
    },
    /// Client mutual TLS SAN IP failed parsing.
    MtlsSanIp,
    /// Client mutual TLS certificate thumbprint failed parsing.
    CertThumbprint {
        /// The refusal from the core.
        error: CertThumbprintError,
    },
    /// Client mutual TLS thumbprint set failed validation.
    CertThumbprintSet {
        /// The refusal from the core.
        error: CertThumbprintSetError,
    },
    /// A subject match rule failed parsing or validation.
    SubjectMatchKind,
    /// A subject match pattern failed validation.
    SubjectMatch {
        /// The refusal from the core.
        error: SubjectMatchError,
    },
    /// Federated workload auth omitted either `federated_issuer_id` or `federated_subject_match`.
    FederatedBindingIncomplete,
    /// Trusted issuer identifier failed validation.
    TrustedIssuerId {
        /// The refusal from the core.
        error: TrustedIssuerIdError,
    },
    /// Trusted issuer identifier is duplicated.
    DuplicateTrustedIssuer,
    /// Trusted issuer URL is duplicated.
    DuplicateTrustedIssuerUrl,
    /// External HTTPS issuer or JWKS URL failed validation.
    ExternalUrl {
        /// The refusal from the core.
        error: ExternalUrlError,
    },
    /// Trusted issuer key source specification is missing or ambiguous.
    TrustedIssuerKeySourceConflict,
    /// Inline static JWKS document failed validation.
    ExternalJwks {
        /// The refusal from the core.
        error: ExternalKeyError,
    },
    /// External verification algorithm is unrecognized.
    ExternalAlgorithm,
    /// External grant type name is unrecognized.
    ExternalGrantType,
    /// External replay policy name is unrecognized.
    ExternalReplayPolicy,
    /// Trusted issuer cross-field validation failed.
    TrustedIssuer {
        /// The refusal from the core.
        error: TrustedIssuerError,
    },
    /// RFC 9396 `authorization_details` type identifier failed validation.
    AuthorizationDetailsType {
        /// The refusal from the core.
        error: AuthorizationDetailsError,
    },
    /// Client identifier (registered or metadata URL) failed validation.
    ClientIdentifier {
        /// The refusal from the core.
        error: ClientIdError,
    },
    /// ID-JAG target policy violated a core invariant.
    IdJagTarget {
        /// The refusal from the core.
        error: IdJagTargetError,
    },
    /// `[cimd].mode` is neither `"allowlist"` nor `"public"`.
    CimdMode,
    /// `[cimd].allowed_hosts` or `[cimd].denied_hosts` contains an invalid
    /// hostname.
    CimdHost,
    /// `[cimd]` failed a cross-field policy requirement.
    CimdPolicy(&'static str),
}

impl fmt::Display for Problem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::Missing => formatter.write_str("the field is missing"),
            Problem::Unknown { allowed } => {
                write!(
                    formatter,
                    "the field is not known; the table accepts {}",
                    allowed.join(", ")
                )
            }
            Problem::NotTable => formatter.write_str("the value must be a table"),
            Problem::NotTableArray => formatter.write_str("the value must be an array of tables"),
            Problem::NotTextArray => formatter.write_str("the value must be an array of strings"),
            Problem::NotText => formatter.write_str("the value must be a string"),
            Problem::Empty => formatter.write_str("the value must not be empty"),
            Problem::NotBoolean => formatter.write_str("the value must be a boolean"),
            Problem::EntropySource => {
                formatter.write_str("the value must be the string system or the string counter")
            }
            Problem::PredictableEntropy => formatter.write_str(
                "server.entropy selects the counting source, whose output is predictable; \
                 set server.accept_counter_entropy = true only for tests or isolated development, \
                 never on a deployment reachable from a network",
            ),
            Problem::KeyId { error } => {
                write!(formatter, "the value is not a key identifier: {error}")
            }
            Problem::ClientId { error } => {
                write!(formatter, "the value is not a client identifier: {error}")
            }
            Problem::ClientType => formatter.write_str("the value must be native or web"),
            Problem::Redirects { error } => {
                write!(
                    formatter,
                    "the value is not a registered redirect set: {error}"
                )
            }
            Problem::Scope { error } => {
                write!(formatter, "the value is not a scope set: {error}")
            }
            Problem::Audience { error } => {
                write!(formatter, "the value is not an audience set: {error}")
            }
            Problem::PrincipalId { error } => {
                write!(formatter, "the value is not a principal identifier: {error}")
            }
            Problem::PrincipalName { error } => {
                write!(formatter, "the value is not a principal name: {error}")
            }
            Problem::Origin { error } => {
                write!(formatter, "the value is not a browser origin: {error}")
            }
            Problem::DuplicateOrigin => formatter.write_str("the origin is registered twice"),
            Problem::DuplicateClient => {
                formatter.write_str("the client identifier is registered twice")
            }
            Problem::DuplicatePrincipal => {
                formatter.write_str("the principal identifier is registered twice")
            }
            Problem::DuplicateName => {
                formatter.write_str("the principal name is registered twice")
            }
            Problem::NotInteger => {
                formatter.write_str("the value must be an integer count of seconds")
            }
            Problem::NotIntegerValue => formatter.write_str("the value must be an integer"),
            Problem::NotPositive => {
                formatter.write_str("the value must be a positive count of seconds")
            }
            Problem::TooLarge => formatter.write_str("the value is too large for a lifetime"),
            Problem::Address { message } => {
                write!(formatter, "the value is not a socket address: {message}")
            }
            Problem::Issuer { error } => {
                write!(
                    formatter,
                    "the value is not an acceptable issuer identifier: {error}"
                )
            }
            Problem::IssuerPath => formatter.write_str(
                "the value carries a path, and this deployment serves a root issuer only; the path component must be empty or /",
            ),
            Problem::StoreUrlConflict => {
                formatter.write_str("specify either store.url_file or store.url_env, not both")
            }
            Problem::StoreUrlMissing => {
                formatter.write_str("specify either store.url_file or store.url_env")
            }
            Problem::EnvVarName => formatter.write_str(
                "the value must be an ASCII environment variable name (letters, digits, and underscores, starting with a letter or underscore)",
            ),
            Problem::FixtureSecretWithoutVerifier => formatter.write_str(
                "accept_fixture_secret requires secret_verifier on the same client entry",
            ),
            Problem::FixtureNonceSecretWithoutPath => formatter.write_str(
                "accept_fixture_nonce_secret requires dpop.nonce_secret",
            ),
            Problem::ClientAuthMethodConflict => formatter.write_str(
                "specify at most one client authentication method (secret_verifier, jwks_file, one tls_client_auth_* field, mtls_cert_thumbprints, or federated_issuer_id)",
            ),
            Problem::GrantTypes { error } => {
                write!(formatter, "the grant_types set is invalid: {error}")
            }
            Problem::ClientConfig { error } => write!(formatter, "{error}"),
            Problem::ConflictingTokenBinding => formatter.write_str(
                "a client cannot require both DPoP and mutual TLS certificate-bound access tokens",
            ),
            Problem::OutOfRange { min, max } => {
                write!(formatter, "the value must be between {min} and {max}")
            }
            Problem::TooManyVerifyOnlyKeys => write!(
                formatter,
                "at most {MAX_VERIFY_ONLY_KEYS} verify_only keys can be configured"
            ),
            Problem::DuplicateKeyId => formatter.write_str(
                "the key identifier is duplicated or matches keys.active",
            ),
            Problem::Profile { error } => {
                write!(formatter, "the principal profile claim is invalid: {error}")
            }
            Problem::WebAuthn { error } => write!(formatter, "{error}"),
            Problem::TlsMode => formatter.write_str("the value must be files, internal, or acme"),
            Problem::TlsKeyType => formatter.write_str("the value must be p256 or p384"),
            Problem::AcmeDirectoryUrl => formatter.write_str(
                "the value must be an https:// URL without userinfo, query, or fragment",
            ),
            Problem::AcmeContactEmail => {
                formatter.write_str("the value must be a valid ASCII email address")
            }
            Problem::AcmeTermsRequired => formatter.write_str(
                "accept_terms_of_service must be set to true when tls.mode = \"acme\"",
            ),
            Problem::AcmeStorageMismatch(message) => formatter.write_str(message),
            Problem::BrandingTitle => formatter.write_str(
                "the value must be 1 to 128 bytes of printable UTF-8 without ASCII control characters",
            ),
            Problem::TelemetryEndpoint(message) => formatter.write_str(message),
            Problem::TelemetryProtocol => formatter.write_str("the value must be grpc or http"),
            Problem::TelemetryServiceName => formatter.write_str(
                "the value must be 1 to 128 bytes of printable UTF-8 without ASCII control characters",
            ),
            Problem::SpiffeTrustDomain => formatter.write_str(
                "the SPIFFE trust domain must be 1 to 255 lowercase ASCII bytes from [a-z0-9._-]",
            ),
            Problem::ClientStatus => formatter.write_str("the value must be active or suspended"),
            Problem::OwnerContact { message } => formatter.write_str(message),
            Problem::WorkloadGovernance { message } => formatter.write_str(message),
            Problem::DelegationPolicy { message } => formatter.write_str(message),
            Problem::MtlsSubject { error } => write!(formatter, "{error}"),
            Problem::MtlsSanIp => formatter.write_str("the value must be a valid IPv4 or IPv6 address"),
            Problem::CertThumbprint { error } => write!(formatter, "{error}"),
            Problem::CertThumbprintSet { error } => write!(formatter, "{error}"),
            Problem::SubjectMatchKind => {
                formatter.write_str("the kind field must be exact, prefix, or any")
            }
            Problem::SubjectMatch { error } => write!(formatter, "{error}"),
            Problem::FederatedBindingIncomplete => formatter.write_str(
                "federated_issuer_id and federated_subject_match must both be specified together",
            ),
            Problem::TrustedIssuerId { error } => write!(formatter, "{error}"),
            Problem::DuplicateTrustedIssuer => {
                formatter.write_str("the trusted issuer identifier is registered twice")
            }
            Problem::DuplicateTrustedIssuerUrl => {
                formatter.write_str("the trusted issuer URL is registered twice")
            }
            Problem::ExternalUrl { error } => write!(formatter, "{error}"),
            Problem::TrustedIssuerKeySourceConflict => formatter.write_str(
                "specify exactly one of jwks_uri, static_jwks, or static_jwks_file",
            ),
            Problem::ExternalJwks { error } => write!(formatter, "{error}"),
            Problem::ExternalAlgorithm => formatter.write_str(
                "the value must be ES256, ES384, Ed25519, EdDSA, RS256, PS256, ML-DSA-44, ML-DSA-65, or ML-DSA-87",
            ),
            Problem::ExternalGrantType => formatter.write_str(
                "the value must be urn:ietf:params:oauth:grant-type:token-exchange, token_exchange, urn:ietf:params:oauth:grant-type:jwt-bearer, jwt_bearer, urn:ietf:params:oauth:token-type:id-jag, or id_jag",
            ),
            Problem::ExternalReplayPolicy => formatter.write_str(
                "the value must be require_unique_jti, enforce_if_jti_present, or single_use_token_digest",
            ),
            Problem::TrustedIssuer { error } => write!(formatter, "{error}"),
            Problem::AuthorizationDetailsType { error } => write!(formatter, "{error}"),
            Problem::ClientIdentifier { error } => write!(formatter, "{error}"),
            Problem::IdJagTarget { error } => write!(formatter, "{error}"),
            Problem::CimdMode => formatter.write_str("the value must be allowlist or public"),
            Problem::CimdHost => formatter.write_str(
                "the value must be a valid DNS hostname or IP literal without scheme, port, or path",
            ),
            Problem::CimdPolicy(message) => formatter.write_str(message),
        }
    }
}
