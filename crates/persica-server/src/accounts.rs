//! Registered principals and their credential verifiers.
//!
//! The configuration names one verifier file per account, and this module is
//! the only place that reads those files. It opens each file once, reads it
//! from that handle, applies the file-mode rule and the fixture guard to that
//! handle, and parses the PHC string that the file holds.
//!
//! # Security invariant
//!
//! A verifier file whose mode grants any group or world permission is refused
//! unless `principals.accept_fixture_credential` is true and the file holds the
//! exact committed development fixture verifier. Non-fixture verifiers load at
//! mode `0600` even when `principals.accept_fixture_credential` is false, while
//! the committed fixture verifier is refused unless the operator sets that
//! opt-in. Every refusal carries the path and cause without any byte of the
//! verifier document, so startup messages cannot disclose credentials.

use core::fmt;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};

use carozo::{CredentialVerifier, Principal, VerifierError};

use crate::config::{AccountConfig, PrincipalsConfig};
use crate::file_mode::{ModeRefusal, PrivateFile, ReadError};

/// The correction that the refusal prints for a shared mode.
const MODE_CORRECTION: &str = "run chmod 600 on the file";

/// The verifier of the committed development credential.
///
/// This value is a public Argon2id hash of the documented development password,
/// so it is public material rather than a secret. A Git checkout preserves only
/// the executable bit, so a fresh clone stores this file at mode `0644`. The
/// opt-in recognizes this exact string and waives the mode rule and fixture
/// guard for this verifier alone.
const FIXTURE_VERIFIER: &str = "$argon2id$v=19$m=19456,t=2,p=1$2OVFSwAmGsehKanKntqReQ$VCHj2EumyBefSHJ3xJvwYrVNCmmqMUv/A+wt9DI0kAA";

/// The reason that a verifier file was refused.
///
/// # Security invariant
///
/// The value carries the path and the cause of the refusal and no byte of the
/// document, so a message built from it names the file that the operator must
/// correct and never the verifier that the file holds.
#[derive(Debug)]
pub enum AccountError {
    /// The file does not exist.
    Missing {
        /// The path that the configuration named.
        path: PathBuf,
    },
    /// The file could not be opened, read, or decoded as text.
    Unreadable {
        /// The path that the configuration named.
        path: PathBuf,
        /// The cause that the file system reported.
        source: io::Error,
    },
    /// The mode of the file grants a group or world permission.
    Shared {
        /// The path that the configuration named.
        path: PathBuf,
        /// The mode that the file carries.
        mode: u32,
    },
    /// The platform cannot report the mode, so the rule cannot be applied.
    Unchecked {
        /// The path that the configuration named.
        path: PathBuf,
    },
    /// The file holds no verifier, or holds one that its parser refuses.
    Malformed {
        /// The path that the configuration named.
        path: PathBuf,
        /// The refusal from the core.
        error: VerifierError,
    },
    /// A file holds the committed development fixture verifier without
    /// `principals.accept_fixture_credential = true`.
    FixtureNotAccepted {
        /// The path that the configuration named.
        path: PathBuf,
    },
    /// The directory refused the set that the loader produced.
    Registration(crate::memory::RegistrationError),
}

impl AccountError {
    /// Returns the path that the configuration named.
    ///
    /// # Security invariant
    ///
    /// The path is the value that the operator wrote, so a caller that reports
    /// the refusal reports the file that the operator must correct.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match self {
            AccountError::Missing { path }
            | AccountError::Unreadable { path, .. }
            | AccountError::Shared { path, .. }
            | AccountError::Unchecked { path }
            | AccountError::Malformed { path, .. }
            | AccountError::FixtureNotAccepted { path } => Some(path),
            AccountError::Registration(_) => None,
        }
    }
}

impl fmt::Display for AccountError {
    /// Writes the path, the cause, and the correction.
    ///
    /// # Security invariant
    ///
    /// The written text carries no verifier byte and no submitted name, so a
    /// startup message cannot disclose a credential.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AccountError::Missing { path } => {
                write!(
                    formatter,
                    "{}: the verifier file does not exist",
                    path.display()
                )
            }
            AccountError::Unreadable { path, source } => {
                write!(
                    formatter,
                    "{}: cannot read the verifier file: {source}",
                    path.display()
                )
            }
            AccountError::Shared { path, mode } => write!(
                formatter,
                "{}: the verifier file is at mode {mode:04o}, which a second account can read; {MODE_CORRECTION}",
                path.display()
            ),
            AccountError::Unchecked { path } => write!(
                formatter,
                "{}: the platform cannot report the mode of the verifier file; {MODE_CORRECTION}",
                path.display()
            ),
            AccountError::Malformed { path, error } => {
                write!(
                    formatter,
                    "{}: the verifier is unusable: {error}",
                    path.display()
                )
            }
            AccountError::FixtureNotAccepted { path } => write!(
                formatter,
                "{}: the verifier file holds the committed development fixture credential, and \
                 principals.accept_fixture_credential is false; set this field to true for a \
                 development deployment, or replace the verifier file",
                path.display()
            ),
            AccountError::Registration(error) => write!(formatter, "{error}"),
        }
    }
}

impl Error for AccountError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            AccountError::Unreadable { source, .. } => Some(source),
            AccountError::Registration(error) => Some(error),
            _ => None,
        }
    }
}

/// Reads one verifier file and refuses the committed development fixture.
///
/// # Security invariant
///
/// The document and the file mode come from one open handle, so the file whose
/// mode the rule checks is the file whose bytes this function parses. Any
/// group or world permission bit refuses the load, and the committed
/// development fixture verifier is refused.
///
/// # Error Conditions
///
/// Returns [`AccountError`] when the file is missing, unreadable, at a shared
/// mode, unchecked on a non-Unix platform, holds the committed fixture
/// verifier, or holds a value that [`CredentialVerifier::parse`] refuses.
pub fn read_verifier(path: &Path) -> Result<CredentialVerifier, AccountError> {
    read_verifier_accepting(path, false)
}

/// Reads one verifier and applies the fixture guard and file-mode rule.
///
/// When `accept_fixture` is true and the file holds the exact committed
/// fixture verifier, this function waives the shared-mode and unchecked-mode
/// checks for that fixture alone. Non-fixture verifiers always require an
/// owner-only mode and load regardless of `accept_fixture`.
///
/// # Security invariant
///
/// The fixture comparison checks the entire trimmed PHC string, so a re-minted
/// verifier for the same password carries a different salt and receives no
/// mode waiver. The committed fixture is refused whenever `accept_fixture` is
/// false, even at mode `0600`.
///
/// # Error Conditions
///
/// Returns [`AccountError`] under the conditions of [`read_verifier`], except
/// that the committed fixture verifier is accepted when `accept_fixture` is
/// true.
pub fn read_verifier_accepting(
    path: &Path,
    accept_fixture: bool,
) -> Result<CredentialVerifier, AccountError> {
    let file = PrivateFile::open(path).map_err(|error| match error {
        ReadError::Missing => AccountError::Missing {
            path: path.to_path_buf(),
        },
        ReadError::Unreadable(source) => AccountError::Unreadable {
            path: path.to_path_buf(),
            source,
        },
    })?;
    let document = file.document().trim();
    let is_fixture = document == FIXTURE_VERIFIER;
    if is_fixture && !accept_fixture {
        return Err(AccountError::FixtureNotAccepted {
            path: path.to_path_buf(),
        });
    }
    file.refuse_shared_mode(accept_fixture && is_fixture)
        .map_err(|refusal| match refusal {
            ModeRefusal::Shared { mode } => AccountError::Shared {
                path: path.to_path_buf(),
                mode,
            },
            ModeRefusal::Unchecked => AccountError::Unchecked {
                path: path.to_path_buf(),
            },
        })?;
    CredentialVerifier::parse(document).map_err(|error| AccountError::Malformed {
        path: path.to_path_buf(),
        error,
    })
}

/// Reads every account that the configuration registered.
///
/// Each account verifier file passes through [`read_verifier_accepting`] with
/// `config.accept_fixture_credential()`. Operator-supplied verifiers at mode
/// `0600` load with `accept_fixture_credential = false`, while the committed
/// development fixture loads only when `accept_fixture_credential = true`.
///
/// # Security invariant
///
/// Every loaded verifier passes the file-mode rule and the core parser. The
/// returned set is empty when the configuration registers no account, and it
/// is never a partial set because the first refusal aborts the load. The mode
/// waiver applies to the committed fixture verifier alone, so setting
/// `accept_fixture_credential = true` never accepts a non-fixture verifier at
/// a shared mode.
///
/// # Error Conditions
///
/// Returns [`AccountError::FixtureNotAccepted`] when an account references the
/// committed fixture verifier while `accept_fixture_credential` is false, and
/// [`AccountError`] under the conditions of [`read_verifier_accepting`].
pub fn load(
    config: &PrincipalsConfig,
) -> Result<Vec<(Principal, CredentialVerifier)>, AccountError> {
    let accept_fixture = config.accept_fixture_credential();
    let mut records = Vec::with_capacity(config.accounts().len());
    for account in config.accounts() {
        let principal = principal(account);
        let verifier = read_verifier_accepting(account.verifier(), accept_fixture)?;
        records.push((principal, verifier));
    }
    Ok(records)
}

/// Returns the principal that one account registers.
fn principal(account: &AccountConfig) -> Principal {
    Principal::new(account.subject().clone(), account.name().clone())
        .with_profile(account.profile().clone())
}
