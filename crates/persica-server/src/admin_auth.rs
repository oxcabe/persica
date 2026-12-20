//! Administrative bearer-token verifier loader.
//!
//! Opens `admin.token_verifier` once, enforces mode `0600` and the committed
//! fixture opt-in guard on that open handle, and parses the canonical
//! `sha256$<43-char base64url>` [`AdminTokenHash`].
//!
//! # Security invariant
//!
//! Refuses any verifier file that grants group or world permissions unless
//! `admin.accept_fixture_token = true` and the file holds the exact committed
//! development fixture verifier. Refusals never echo any byte of the verifier.

use core::fmt;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};

use carozo::{AdminTokenError, AdminTokenHash};

use crate::config::AdminConfig;
use crate::file_mode::{ModeRefusal, PrivateFile, ReadError};

/// Correction message printed when the admin verifier file has shared permissions.
const MODE_CORRECTION: &str = "run chmod 600 on the file";

/// The SHA-256 verifier of the committed development administrative token
/// (`iam-dev-admin-token-for-local-testing`).
pub const FIXTURE_ADMIN_TOKEN_VERIFIER: &str = "sha256$dXBwPxlAihMdPVziX5cmaGm9M8WC0K38Nx31Zmp7G7g";

/// The reason that loading `admin.token_verifier` failed at startup.
#[derive(Debug)]
pub enum AdminTokenLoadError {
    /// The verifier file does not exist.
    Missing {
        /// Configured path.
        path: PathBuf,
    },
    /// The verifier file could not be opened or read as UTF-8.
    Unreadable {
        /// Configured path.
        path: PathBuf,
        /// Underlying IO error.
        source: io::Error,
    },
    /// The verifier file grants group or world permissions.
    Shared {
        /// Configured path.
        path: PathBuf,
        /// Observed octal mode.
        mode: u32,
    },
    /// The platform cannot report file permissions.
    Unchecked {
        /// Configured path.
        path: PathBuf,
    },
    /// The verifier text is not a canonical `sha256$<base64url>` digest.
    Malformed {
        /// Configured path.
        path: PathBuf,
        /// Core validation error.
        error: AdminTokenError,
    },
    /// The file holds the committed fixture verifier while
    /// `admin.accept_fixture_token` is false.
    FixtureNotAccepted {
        /// Configured path.
        path: PathBuf,
    },
}

impl fmt::Display for AdminTokenLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdminTokenLoadError::Missing { path } => write!(
                formatter,
                "{}: the administrative token verifier file does not exist",
                path.display()
            ),
            AdminTokenLoadError::Unreadable { path, source } => write!(
                formatter,
                "{}: cannot read the administrative token verifier file: {source}",
                path.display()
            ),
            AdminTokenLoadError::Shared { path, mode } => write!(
                formatter,
                "{}: the administrative token verifier file is at mode {mode:04o}, which a second account can read; {MODE_CORRECTION}",
                path.display()
            ),
            AdminTokenLoadError::Unchecked { path } => write!(
                formatter,
                "{}: the platform cannot report the mode of the administrative token verifier file; {MODE_CORRECTION}",
                path.display()
            ),
            AdminTokenLoadError::Malformed { path, error } => write!(
                formatter,
                "{}: the administrative token verifier is unusable: {error}",
                path.display()
            ),
            AdminTokenLoadError::FixtureNotAccepted { path } => write!(
                formatter,
                "{}: the administrative token verifier file holds the committed development fixture token, \
                 and admin.accept_fixture_token is false; set admin.accept_fixture_token = true for a \
                 development deployment, or replace the verifier file",
                path.display()
            ),
        }
    }
}

impl Error for AdminTokenLoadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            AdminTokenLoadError::Unreadable { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Reads and validates the administrative bearer-token verifier named by `config`.
///
/// # Error Conditions
///
/// Returns [`AdminTokenLoadError`] when the file is missing, unreadable,
/// improperly permissioned, holds the committed fixture without opt-in, or is
/// malformed.
pub fn load(config: &AdminConfig) -> Result<AdminTokenHash, AdminTokenLoadError> {
    read_token_verifier(config.token_verifier(), config.accept_fixture_token())
}

/// Reads and validates one administrative token verifier file.
pub fn read_token_verifier(
    path: &Path,
    accept_fixture: bool,
) -> Result<AdminTokenHash, AdminTokenLoadError> {
    let file = PrivateFile::open(path).map_err(|error| match error {
        ReadError::Missing => AdminTokenLoadError::Missing {
            path: path.to_path_buf(),
        },
        ReadError::Unreadable(source) => AdminTokenLoadError::Unreadable {
            path: path.to_path_buf(),
            source,
        },
    })?;
    let document = file.document().trim();
    let is_fixture = document == FIXTURE_ADMIN_TOKEN_VERIFIER;
    if is_fixture && !accept_fixture {
        return Err(AdminTokenLoadError::FixtureNotAccepted {
            path: path.to_path_buf(),
        });
    }
    file.refuse_shared_mode(accept_fixture && is_fixture)
        .map_err(|refusal| match refusal {
            ModeRefusal::Shared { mode } => AdminTokenLoadError::Shared {
                path: path.to_path_buf(),
                mode,
            },
            ModeRefusal::Unchecked => AdminTokenLoadError::Unchecked {
                path: path.to_path_buf(),
            },
        })?;
    AdminTokenHash::parse_verifier(document).map_err(|error| AdminTokenLoadError::Malformed {
        path: path.to_path_buf(),
        error,
    })
}
