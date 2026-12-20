//! Confidential client secret verifier loader.
//!
//! Each confidential client entry in configuration names a verifier file
//! containing one canonical `sha256$<43-char base64url>` string. This module
//! opens each file once, enforces the mode `0600` rule and committed fixture
//! guard on that handle, parses the [`ClientSecretHash`], and attaches
//! [`ClientAuth::SecretBasic`] to the registered [`carozo::Client`].
//!
//! # Security invariant
//!
//! A client secret verifier file whose mode grants any group or world
//! permission is refused unless `accept_fixture_secret` is true on that client
//! and the file holds the exact committed development fixture verifier. Every
//! refusal reports the path and reason without any byte of the verifier text.

use core::fmt;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};

use carozo::{ClientAuth, ClientId, ClientSecretError, ClientSecretHash, ClientSpec};

use crate::config::ClientSecretConfig;
use crate::file_mode::{ModeRefusal, PrivateFile, ReadError};

/// The registered policy cannot outlive verification of the key selected
/// for this request. Delegation targets can have independent ID-JAG limits.
pub(crate) fn fits_retention(client: &carozo::Client, retention: carozo::Lifetime) -> bool {
    client
        .access_token_lifetime_override()
        .is_none_or(|ttl| ttl <= retention)
        && client.delegation_policy().is_none_or(|policy| {
            policy
                .id_jag_targets()
                .iter()
                .all(|target| target.max_lifetime() <= retention)
        })
}

/// The correction printed when a verifier file grants group or world bits.
const MODE_CORRECTION: &str = "run chmod 600 on the file";

/// The SHA-256 verifier of the committed development confidential client
/// secret (`sample-confidential-secret-for-development`).
///
/// This value is public development fixture material stored at mode `0644` in a
/// Git checkout. The fixture opt-in recognizes this exact string alone.
pub const FIXTURE_CLIENT_SECRET_VERIFIER: &str =
    "sha256$oARNP-PGgmcRgSVoPG_RrCJ1I1u24GAw1tAkpE8O6yw";

/// The reason that a client secret verifier file was refused at startup.
///
/// # Security invariant
///
/// Carries the configured path and cause without any byte of the verifier
/// document.
#[derive(Debug)]
pub enum ClientSecretLoadError {
    /// The verifier file does not exist.
    Missing {
        /// The path named in configuration.
        path: PathBuf,
    },
    /// The verifier file could not be opened or read as UTF-8 text.
    Unreadable {
        /// The path named in configuration.
        path: PathBuf,
        /// The operating system error.
        source: io::Error,
    },
    /// The file mode grants group or world permissions.
    Shared {
        /// The path named in configuration.
        path: PathBuf,
        /// The observed octal mode.
        mode: u32,
    },
    /// The platform cannot report file permissions.
    Unchecked {
        /// The path named in configuration.
        path: PathBuf,
    },
    /// The file holds a malformed verifier string.
    Malformed {
        /// The path named in configuration.
        path: PathBuf,
        /// The validation error from `carozo`.
        error: ClientSecretError,
    },
    /// The file holds the committed development fixture verifier while
    /// `accept_fixture_secret` is false.
    FixtureNotAccepted {
        /// The path named in configuration.
        path: PathBuf,
    },
}

impl ClientSecretLoadError {
    /// Returns the path named in configuration.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            ClientSecretLoadError::Missing { path }
            | ClientSecretLoadError::Unreadable { path, .. }
            | ClientSecretLoadError::Shared { path, .. }
            | ClientSecretLoadError::Unchecked { path }
            | ClientSecretLoadError::Malformed { path, .. }
            | ClientSecretLoadError::FixtureNotAccepted { path } => path,
        }
    }
}

impl fmt::Display for ClientSecretLoadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ClientSecretLoadError::Missing { path } => write!(
                formatter,
                "{}: the client secret verifier file does not exist",
                path.display()
            ),
            ClientSecretLoadError::Unreadable { path, source } => write!(
                formatter,
                "{}: cannot read the client secret verifier file: {source}",
                path.display()
            ),
            ClientSecretLoadError::Shared { path, mode } => write!(
                formatter,
                "{}: the client secret verifier file is at mode {mode:04o}, which a second account can read; {MODE_CORRECTION}",
                path.display()
            ),
            ClientSecretLoadError::Unchecked { path } => write!(
                formatter,
                "{}: the platform cannot report the mode of the client secret verifier file; {MODE_CORRECTION}",
                path.display()
            ),
            ClientSecretLoadError::Malformed { path, error } => write!(
                formatter,
                "{}: the client secret verifier is unusable: {error}",
                path.display()
            ),
            ClientSecretLoadError::FixtureNotAccepted { path } => write!(
                formatter,
                "{}: the client secret verifier file holds the committed development fixture secret, and \
                 accept_fixture_secret is false; set accept_fixture_secret = true for a development \
                 deployment, or replace the verifier file",
                path.display()
            ),
        }
    }
}

impl Error for ClientSecretLoadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            ClientSecretLoadError::Unreadable { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Reads and validates one client secret verifier file.
///
/// # Security invariant
///
/// Opens the file once, enforces the fixture guard and mode `0600` rule on
/// that open handle, and parses the verifier through [`ClientSecretHash`].
///
/// # Error Conditions
///
/// Returns [`ClientSecretLoadError`] when the file is missing, unreadable, at
/// a shared mode, unchecked, holds the committed fixture without opt-in, or is
/// malformed.
pub fn read_secret_verifier(
    path: &Path,
    accept_fixture: bool,
) -> Result<ClientSecretHash, ClientSecretLoadError> {
    let file = PrivateFile::open(path).map_err(|error| match error {
        ReadError::Missing => ClientSecretLoadError::Missing {
            path: path.to_path_buf(),
        },
        ReadError::Unreadable(source) => ClientSecretLoadError::Unreadable {
            path: path.to_path_buf(),
            source,
        },
    })?;
    let document = file.document().trim();
    let is_fixture = document == FIXTURE_CLIENT_SECRET_VERIFIER;
    if is_fixture && !accept_fixture {
        return Err(ClientSecretLoadError::FixtureNotAccepted {
            path: path.to_path_buf(),
        });
    }
    file.refuse_shared_mode(accept_fixture && is_fixture)
        .map_err(|refusal| match refusal {
            ModeRefusal::Shared { mode } => ClientSecretLoadError::Shared {
                path: path.to_path_buf(),
                mode,
            },
            ModeRefusal::Unchecked => ClientSecretLoadError::Unchecked {
                path: path.to_path_buf(),
            },
        })?;
    ClientSecretHash::parse_verifier(document).map_err(|error| ClientSecretLoadError::Malformed {
        path: path.to_path_buf(),
        error,
    })
}

/// Attaches loaded [`ClientAuth::SecretBasic`] credentials to configured
/// confidential client specifications.
///
/// # Security invariant
///
/// Aborts on the first invalid or improperly permissioned verifier file so the
/// registry never starts with partially authenticated client entries.
///
/// # Error Conditions
///
/// Returns [`ClientSecretLoadError`] if any configured verifier file fails
/// mode, fixture, or syntax validation.
pub fn load(
    clients: &[ClientSpec],
    secrets: &[(ClientId, ClientSecretConfig)],
) -> Result<Vec<ClientSpec>, ClientSecretLoadError> {
    let mut loaded = Vec::with_capacity(clients.len());
    for spec in clients {
        let mut spec = spec.clone();
        if let Some((_, secret_cfg)) = secrets.iter().find(|(id, _)| id == &spec.id) {
            let hash =
                read_secret_verifier(secret_cfg.verifier(), secret_cfg.accept_fixture_secret())?;
            spec.auth = ClientAuth::SecretBasic(hash);
        }
        loaded.push(spec);
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[cfg(unix)]
    #[test]
    fn secret_verifier_loader_enforces_mode_and_fixture_guard() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = std::env::temp_dir().join(format!("iam-client-secret-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("temp dir");

        // Committed fixture at 0644 refused without opt-in, accepted with opt-in.
        let fixture_path = dir.join("fixture.sha256");
        fs::write(&fixture_path, format!("{FIXTURE_CLIENT_SECRET_VERIFIER}\n")).expect("write");
        fs::set_permissions(&fixture_path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let err = read_secret_verifier(&fixture_path, false).expect_err("fixture refused");
        assert!(matches!(
            err,
            ClientSecretLoadError::FixtureNotAccepted { .. }
        ));
        assert!(read_secret_verifier(&fixture_path, true).is_ok());

        // Non-fixture secret at 0644 refused even when accept_fixture = true.
        let custom_hash = ClientSecretHash::from_secret_bytes(b"custom-client-secret-for-test");
        let custom_path = dir.join("custom.sha256");
        fs::write(
            &custom_path,
            format!("{}\n", custom_hash.encode_verifier().as_str()),
        )
        .expect("write");
        fs::set_permissions(&custom_path, fs::Permissions::from_mode(0o644)).expect("chmod");
        let err = read_secret_verifier(&custom_path, true).expect_err("shared mode refused");
        assert!(matches!(
            err,
            ClientSecretLoadError::Shared { mode: 0o644, .. }
        ));
        assert!(err.to_string().contains("chmod 600"));

        // Non-fixture secret at 0600 accepted even when accept_fixture = false.
        fs::set_permissions(&custom_path, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(
            read_secret_verifier(&custom_path, false).expect("0600 loads"),
            custom_hash
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
