//! DPoP HTTP header extraction, `DPoP-Nonce` header helpers, and startup
//! nonce-secret loader (`[dpop]`, RFC 9449).
//!
//! # Security invariant
//!
//! Rejects duplicate or non-ASCII `DPoP` HTTP headers per RFC 9449 section 4.3
//! item 1. Startup secret loading opens the configured file once, enforces
//! mode `0600` and the committed fixture opt-in guard on that open handle, and
//! never includes secret bytes in any diagnostic message. When no secret file
//! is configured, mints a fresh 256-bit key directly from the operating system
//! entropy source.

use core::fmt;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use carozo::{DPOP_NONCE_KEY_BYTES, DpopNonce, DpopNonceKey, DpopNonceKeyError};
use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Response};
use http_body_util::Full;

use crate::config::DpopConfig;
use crate::file_mode::{ModeRefusal, PrivateFile, ReadError};

/// The correction printed when a nonce secret file grants group or world bits.
const MODE_CORRECTION: &str = "run chmod 600 on the file";

/// Canonical 43-character base64url encoding of the committed development DPoP
/// nonce secret (`fixtures/credentials/dpop-nonce.key`).
///
/// This value is public development fixture material stored at mode `0644` in a
/// Git checkout. The `[dpop].accept_fixture_nonce_secret` opt-in recognizes
/// this exact string alone.
pub const FIXTURE_DPOP_NONCE_KEY: &str = "aWFtLWRldi1maXh0dXJlLWRwb3Atbm9uY2Uta2V5MzI";

/// Lowercase HTTP header name for incoming DPoP proof JWTs (RFC 9449 section
/// 4.1).
pub const DPOP_HEADER: HeaderName = HeaderName::from_static("dpop");

/// Lowercase HTTP header name for outgoing stateless `DPoP-Nonce` challenges
/// and proactive rotations (RFC 9449 section 8).
pub const DPOP_NONCE_HEADER: HeaderName = HeaderName::from_static("dpop-nonce");

/// `WWW-Authenticate` header for `401` resource-server `use_dpop_nonce`
/// challenges (RFC 9449 section 9).
pub const WWW_AUTHENTICATE_DPOP_USE_NONCE: &str =
    "DPoP error=\"use_dpop_nonce\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\"";

/// `WWW-Authenticate` header for `401` resource-server `invalid_dpop_proof`
/// refusals (RFC 9449 section 7.1).
pub const WWW_AUTHENTICATE_DPOP_INVALID_PROOF: &str =
    "DPoP error=\"invalid_dpop_proof\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\"";

/// `WWW-Authenticate` header for `401` resource-server `invalid_token`
/// refusals on DPoP requests or Bearer downgrades (RFC 9449 section 7.2).
pub const WWW_AUTHENTICATE_DPOP_INVALID_TOKEN: &str =
    "DPoP error=\"invalid_token\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\"";

/// `WWW-Authenticate` header for `400` resource-server `invalid_request`
/// refusals on DPoP requests.
pub const WWW_AUTHENTICATE_DPOP_INVALID_REQUEST: &str =
    "DPoP error=\"invalid_request\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\"";

/// `WWW-Authenticate` header for `403` resource-server `insufficient_scope`
/// refusals on DPoP requests.
pub const WWW_AUTHENTICATE_DPOP_INSUFFICIENT_SCOPE: &str = "DPoP error=\"insufficient_scope\", scope=\"openid\", algs=\"ES256 Ed25519 ES384 ML-DSA-44 ML-DSA-65 ML-DSA-87\"";

/// Extracts at most one ASCII `DPoP` HTTP header value from `headers`.
///
/// # Security invariant
///
/// RFC 9449 section 4.3 item 1 requires rejecting requests carrying more than
/// one `DPoP` header. Duplicate or non-ASCII headers return `Err(())` so
/// handlers fail closed with `invalid_dpop_proof`.
pub(crate) fn extract_dpop_header(headers: &HeaderMap) -> Result<Option<&str>, ()> {
    let mut values = headers.get_all(DPOP_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    first.to_str().map(Some).map_err(|_| ())
}

/// Inserts a validated [`DpopNonce`] into the `DPoP-Nonce` response header.
///
/// # Security invariant
///
/// [`DpopNonce`] is guaranteed to hold 34 ASCII base64url bytes, so conversion
/// to [`HeaderValue`] is infallible and cannot inject header delimiters.
pub(crate) fn insert_dpop_nonce_header(response: &mut Response<Full<Bytes>>, nonce: &DpopNonce) {
    if let Ok(value) = HeaderValue::from_str(nonce.as_str()) {
        response.headers_mut().insert(DPOP_NONCE_HEADER, value);
    }
}

/// The reason loading or generating the startup [`DpopNonceKey`] failed.
///
/// # Security invariant
///
/// Carries the configured path and cause without any secret key byte.
#[derive(Debug)]
pub enum DpopNonceKeyLoadError {
    /// The configured nonce secret file does not exist.
    Missing {
        /// The path named in `[dpop].nonce_secret`.
        path: PathBuf,
    },
    /// The configured nonce secret file could not be read.
    Unreadable {
        /// The path named in `[dpop].nonce_secret`.
        path: PathBuf,
        /// The operating system error.
        source: io::Error,
    },
    /// The file mode grants group or world permissions.
    Shared {
        /// The path named in `[dpop].nonce_secret`.
        path: PathBuf,
        /// The observed octal mode.
        mode: u32,
    },
    /// The platform cannot report file permissions.
    Unchecked {
        /// The path named in `[dpop].nonce_secret`.
        path: PathBuf,
    },
    /// The file does not hold a canonical 43-character base64url 32-byte key.
    Malformed {
        /// The path named in `[dpop].nonce_secret`.
        path: PathBuf,
        /// The validation refusal from `carozo`.
        error: DpopNonceKeyError,
    },
    /// The file holds the committed development fixture key while
    /// `[dpop].accept_fixture_nonce_secret` is false.
    FixtureNotAccepted {
        /// The path named in `[dpop].nonce_secret`.
        path: PathBuf,
    },
    /// The operating system entropy source failed while generating an
    /// ephemeral key at startup.
    EntropyUnavailable,
}

impl DpopNonceKeyLoadError {
    /// Returns the configured path when this error came from a file read.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match self {
            DpopNonceKeyLoadError::Missing { path }
            | DpopNonceKeyLoadError::Unreadable { path, .. }
            | DpopNonceKeyLoadError::Shared { path, .. }
            | DpopNonceKeyLoadError::Unchecked { path }
            | DpopNonceKeyLoadError::Malformed { path, .. }
            | DpopNonceKeyLoadError::FixtureNotAccepted { path } => Some(path),
            DpopNonceKeyLoadError::EntropyUnavailable => None,
        }
    }
}

impl fmt::Display for DpopNonceKeyLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DpopNonceKeyLoadError::Missing { path } => write!(
                formatter,
                "{}: the DPoP nonce secret file does not exist",
                path.display()
            ),
            DpopNonceKeyLoadError::Unreadable { path, source } => write!(
                formatter,
                "{}: cannot read the DPoP nonce secret file: {source}",
                path.display()
            ),
            DpopNonceKeyLoadError::Shared { path, mode } => write!(
                formatter,
                "{}: the DPoP nonce secret file is at mode {mode:04o}, which a second account can read; {MODE_CORRECTION}",
                path.display()
            ),
            DpopNonceKeyLoadError::Unchecked { path } => write!(
                formatter,
                "{}: the platform cannot report the mode of the DPoP nonce secret file; {MODE_CORRECTION}",
                path.display()
            ),
            DpopNonceKeyLoadError::Malformed { path, error } => write!(
                formatter,
                "{}: the DPoP nonce secret is unusable: {error}",
                path.display()
            ),
            DpopNonceKeyLoadError::FixtureNotAccepted { path } => write!(
                formatter,
                "{}: the DPoP nonce secret file holds the committed development fixture key, and \
                 accept_fixture_nonce_secret is false; set accept_fixture_nonce_secret = true for \
                 a development deployment, or replace the key file",
                path.display()
            ),
            DpopNonceKeyLoadError::EntropyUnavailable => formatter.write_str(
                "cannot generate an ephemeral DPoP nonce secret from the operating system entropy source",
            ),
        }
    }
}

impl Error for DpopNonceKeyLoadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            DpopNonceKeyLoadError::Unreadable { source, .. } => Some(source),
            DpopNonceKeyLoadError::Malformed { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Reads and validates one DPoP nonce secret file from disk.
///
/// # Security invariant
///
/// Opens the file once, enforces the fixture guard and mode `0600` rule on
/// that open handle, and parses the key via [`DpopNonceKey::parse_base64url`].
///
/// # Error Conditions
///
/// Returns [`DpopNonceKeyLoadError`] when the file is missing, unreadable, at
/// a shared mode, unchecked, holds the committed fixture without opt-in, or is
/// malformed.
pub fn read_nonce_key(
    path: &Path,
    accept_fixture: bool,
) -> Result<DpopNonceKey, DpopNonceKeyLoadError> {
    let file = PrivateFile::open(path).map_err(|error| match error {
        ReadError::Missing => DpopNonceKeyLoadError::Missing {
            path: path.to_path_buf(),
        },
        ReadError::Unreadable(source) => DpopNonceKeyLoadError::Unreadable {
            path: path.to_path_buf(),
            source,
        },
    })?;
    let document = file.document().trim();
    let is_fixture = document == FIXTURE_DPOP_NONCE_KEY;
    if is_fixture && !accept_fixture {
        return Err(DpopNonceKeyLoadError::FixtureNotAccepted {
            path: path.to_path_buf(),
        });
    }
    file.refuse_shared_mode(accept_fixture && is_fixture)
        .map_err(|refusal| match refusal {
            ModeRefusal::Shared { mode } => DpopNonceKeyLoadError::Shared {
                path: path.to_path_buf(),
                mode,
            },
            ModeRefusal::Unchecked => DpopNonceKeyLoadError::Unchecked {
                path: path.to_path_buf(),
            },
        })?;
    DpopNonceKey::parse_base64url(document).map_err(|error| DpopNonceKeyLoadError::Malformed {
        path: path.to_path_buf(),
        error,
    })
}

/// Loads the configured `[dpop].nonce_secret` file, or generates a fresh
/// 256-bit ephemeral key from the operating system entropy source when no
/// secret file is configured.
///
/// # Error Conditions
///
/// Returns [`DpopNonceKeyLoadError`] when loading the configured file fails or
/// when operating system entropy is unavailable.
pub fn load_or_generate_nonce_key(
    config: &DpopConfig,
) -> Result<DpopNonceKey, DpopNonceKeyLoadError> {
    match config.nonce_secret() {
        Some(path) => read_nonce_key(path, config.accept_fixture_nonce_secret()),
        None => generate_ephemeral_nonce_key(),
    }
}

/// Generates a fresh 256-bit [`DpopNonceKey`] from the operating system
/// entropy source.
pub(crate) fn generate_ephemeral_nonce_key() -> Result<DpopNonceKey, DpopNonceKeyLoadError> {
    let mut bytes = zeroize::Zeroizing::new([0_u8; DPOP_NONCE_KEY_BYTES]);
    getrandom::fill(&mut *bytes).map_err(|_| DpopNonceKeyLoadError::EntropyUnavailable)?;
    Ok(DpopNonceKey::from_bytes(*bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn committed_fixture_file_matches_constant_and_parses() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/credentials/dpop-nonce.key");
        let loaded = read_nonce_key(&path, true).expect("committed fixture loads with opt-in");
        assert_eq!(loaded.encode_base64url().as_str(), FIXTURE_DPOP_NONCE_KEY);
        assert!(matches!(
            read_nonce_key(&path, false),
            Err(DpopNonceKeyLoadError::FixtureNotAccepted { .. })
        ));
    }

    #[cfg(unix)]
    #[test]
    fn nonce_key_loader_enforces_mode_0600_for_non_fixture_keys() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!("iam-dpop-nonce-key-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");

        let custom = DpopNonceKey::from_bytes([0x77_u8; 32]);
        let custom_path = dir.join("custom.key");
        fs::write(
            &custom_path,
            format!("{}\n", custom.encode_base64url().as_str()),
        )
        .expect("write");
        fs::set_permissions(&custom_path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let err = read_nonce_key(&custom_path, true).expect_err("shared mode refused");
        assert!(matches!(
            err,
            DpopNonceKeyLoadError::Shared { mode: 0o644, .. }
        ));

        fs::set_permissions(&custom_path, fs::Permissions::from_mode(0o600)).expect("chmod");
        let ok = read_nonce_key(&custom_path, false).expect("0600 loads");
        assert_eq!(ok.as_bytes(), custom.as_bytes());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_dpop_header_rejects_duplicate_headers() {
        let mut headers = HeaderMap::new();
        assert_eq!(extract_dpop_header(&headers), Ok(None));
        headers.append(DPOP_HEADER, HeaderValue::from_static("proof-one"));
        assert_eq!(extract_dpop_header(&headers), Ok(Some("proof-one")));
        headers.append(DPOP_HEADER, HeaderValue::from_static("proof-two"));
        assert_eq!(extract_dpop_header(&headers), Err(()));
    }
}
