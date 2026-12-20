//! Atomic, mode-restricted file and directory writers for secret material.
//!
//! Centralizes creation of owner-only directories (`0700`) and secret files
//! (`0600`) so provisioning commands, embedded local PKI, and automated
//! certificate storage share one audited filesystem boundary.
//!
//! # Security invariant
//!
//! On Unix platforms, secret files are created with mode `0600` directly at
//! `open(2)` time using `create_new(true)` (`O_CREAT | O_EXCL`), eliminating
//! any window in which private key or verifier bytes exist with group or world
//! permissions. Exclusive writes refuse to overwrite existing files, and atomic
//! replacements write and `sync_all` a freshly created `0600` sibling file
//! before renaming it into place. On non-Unix platforms that cannot enforce
//! POSIX mode bits, secret writes fail closed rather than silently writing
//! world-readable material.

use core::fmt;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};

#[cfg(unix)]
use crate::file_mode::SHARED_PERMISSION_BITS;

/// POSIX mode applied to private secret files (`rw-------`).
#[cfg(unix)]
pub const SECRET_FILE_MODE: u32 = 0o600;

/// POSIX mode applied to private key and state directories (`rwx------`).
#[cfg(unix)]
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// POSIX mode applied to non-secret public artifacts such as certificates and
/// TOML configuration (`rw-r--r--`).
#[cfg(unix)]
pub const PUBLIC_FILE_MODE: u32 = 0o644;

/// Failure returned when creating a private directory or writing a managed
/// file.
///
/// # Security invariant
///
/// Diagnostics name the target path and operating system reason and never carry
/// secret content bytes.
#[derive(Debug)]
pub struct SecretFileError {
    path: PathBuf,
    detail: Detail,
}

#[derive(Debug)]
enum Detail {
    AlreadyExists,
    #[cfg(unix)]
    NotADirectory,
    #[cfg(unix)]
    SharedDirectoryMode {
        mode: u32,
    },
    #[cfg(not(unix))]
    UnsupportedPlatform,
    Entropy,
    Io(io::Error),
}

impl SecretFileError {
    fn io(path: &Path, source: io::Error) -> Self {
        let detail = if source.kind() == io::ErrorKind::AlreadyExists {
            Detail::AlreadyExists
        } else {
            Detail::Io(source)
        };
        Self {
            path: path.to_path_buf(),
            detail,
        }
    }

    /// Returns whether this failure occurred because the target file already
    /// existed.
    #[must_use]
    pub const fn is_already_exists(&self) -> bool {
        matches!(self.detail, Detail::AlreadyExists)
    }
}

impl fmt::Display for SecretFileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Detail::AlreadyExists => write!(
                formatter,
                "{}: refusing to overwrite an existing file",
                self.path.display()
            ),
            #[cfg(unix)]
            Detail::NotADirectory => write!(
                formatter,
                "{}: path exists and is not a directory",
                self.path.display()
            ),
            #[cfg(unix)]
            Detail::SharedDirectoryMode { mode } => write!(
                formatter,
                "{}: private directory mode {mode:04o} grants group or world permissions; run chmod 700 on the directory",
                self.path.display()
            ),
            #[cfg(not(unix))]
            Detail::UnsupportedPlatform => write!(
                formatter,
                "{}: this platform cannot enforce owner-only secret file permissions",
                self.path.display()
            ),
            Detail::Entropy => write!(
                formatter,
                "{}: operating system entropy failed while generating a temporary filename",
                self.path.display()
            ),
            Detail::Io(source) => write!(formatter, "{}: {source}", self.path.display()),
        }
    }
}

impl Error for SecretFileError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.detail {
            Detail::Io(source) => Some(source),
            _ => None,
        }
    }
}

/// Ensures the parent directory of `path` exists before creating a file inside
/// it.
///
/// # Errors
///
/// Returns [`SecretFileError`] when creating parent directories fails.
pub fn ensure_parent_dir(path: &Path) -> Result<(), SecretFileError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| SecretFileError::io(parent, source))?;
    }
    Ok(())
}

/// Ensures `path` exists as a private directory restricted to owner-only
/// permissions (`0700` on Unix).
///
/// Creates missing parent directories as needed, creates `path` with mode
/// `0700` when absent, and verifies on Unix that an existing directory grants
/// no group or world permission bits.
///
/// # Security invariant
///
/// Never weakens permissions on an existing directory and fails closed if an
/// existing directory grants any group or world bit or if the platform cannot
/// enforce POSIX mode bits.
///
/// # Errors
///
/// Returns [`SecretFileError`] when `path` is not a directory, grants shared
/// permissions, cannot be created, or runs on an unsupported platform.
pub fn ensure_private_dir(path: &Path) -> Result<(), SecretFileError> {
    #[cfg(not(unix))]
    {
        Err(SecretFileError {
            path: path.to_path_buf(),
            detail: Detail::UnsupportedPlatform,
        })
    }

    #[cfg(unix)]
    {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|source| SecretFileError::io(parent, source))?;
        }
        let mut builder = fs::DirBuilder::new();
        builder.mode(PRIVATE_DIR_MODE);
        match builder.create(path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(source) => return Err(SecretFileError::io(path, source)),
        }
        let metadata = fs::metadata(path).map_err(|source| SecretFileError::io(path, source))?;
        if !metadata.is_dir() {
            return Err(SecretFileError {
                path: path.to_path_buf(),
                detail: Detail::NotADirectory,
            });
        }
        let mode = metadata.permissions().mode() & 0o7777;
        if mode & SHARED_PERMISSION_BITS != 0 {
            return Err(SecretFileError {
                path: path.to_path_buf(),
                detail: Detail::SharedDirectoryMode { mode },
            });
        }
        Ok(())
    }
}

/// Writes `contents` to a brand-new owner-only (`0600`) file at `path`,
/// refusing to overwrite any existing file.
///
/// # Security invariant
///
/// Creates the inode with mode `0600` atomically at open time (`O_CREAT |
/// O_EXCL`), writes all bytes, and calls `sync_all`. Removes any partially
/// written file on write or sync failure.
///
/// # Errors
///
/// Returns [`SecretFileError`] when `path` already exists, when the platform
/// cannot enforce owner-only permissions, or when filesystem I/O fails.
pub fn write_secret_file_exclusive(path: &Path, contents: &[u8]) -> Result<(), SecretFileError> {
    #[cfg(not(unix))]
    {
        let _ = contents;
        Err(SecretFileError {
            path: path.to_path_buf(),
            detail: Detail::UnsupportedPlatform,
        })
    }

    #[cfg(unix)]
    {
        write_file_exclusive_with_mode(path, contents, SECRET_FILE_MODE)
    }
}

/// Atomically writes or replaces an owner-only (`0600`) secret file at `path`.
///
/// # Security invariant
///
/// Creates a unique sibling temporary file with mode `0600` (`O_CREAT |
/// O_EXCL`), writes and flushes all bytes via `sync_all`, and atomically
/// renames the temporary file into `path`. Readers never observe a truncated
/// file or relaxed permissions. Cleans up the temporary file if any step fails.
///
/// # Errors
///
/// Returns [`SecretFileError`] when the platform cannot enforce owner-only
/// permissions, when entropy fails, or when filesystem I/O fails.
pub fn write_secret_file_atomic(path: &Path, contents: &[u8]) -> Result<(), SecretFileError> {
    #[cfg(not(unix))]
    {
        let _ = contents;
        Err(SecretFileError {
            path: path.to_path_buf(),
            detail: Detail::UnsupportedPlatform,
        })
    }

    #[cfg(unix)]
    {
        write_file_atomic_with_mode(path, contents, SECRET_FILE_MODE)
    }
}

/// Writes non-secret `contents` to a brand-new file at `path` (`0644` on
/// Unix), refusing to overwrite any existing file.
///
/// # Errors
///
/// Returns [`SecretFileError`] when `path` already exists or filesystem I/O
/// fails.
pub fn write_public_file_exclusive(path: &Path, contents: &[u8]) -> Result<(), SecretFileError> {
    #[cfg(unix)]
    {
        write_file_exclusive_with_mode(path, contents, PUBLIC_FILE_MODE)
    }

    #[cfg(not(unix))]
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|source| SecretFileError::io(path, source))?;
        if let Err(source) = file.write_all(contents).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(path);
            return Err(SecretFileError::io(path, source));
        }
        Ok(())
    }
}

/// Atomically writes or replaces a non-secret public file at `path` (`0644` on
/// Unix).
///
/// # Errors
///
/// Returns [`SecretFileError`] when entropy fails or filesystem I/O fails.
pub fn write_public_file_atomic(path: &Path, contents: &[u8]) -> Result<(), SecretFileError> {
    #[cfg(unix)]
    {
        write_file_atomic_with_mode(path, contents, PUBLIC_FILE_MODE)
    }

    #[cfg(not(unix))]
    {
        let temp = unique_temp_path(path)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|source| SecretFileError::io(&temp, source))?;
        if let Err(source) = file.write_all(contents).and_then(|()| file.sync_all()) {
            let _ = fs::remove_file(&temp);
            return Err(SecretFileError::io(&temp, source));
        }
        drop(file);
        if let Err(source) = fs::rename(&temp, path) {
            let _ = fs::remove_file(&temp);
            return Err(SecretFileError::io(path, source));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn write_file_exclusive_with_mode(
    path: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<(), SecretFileError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|source| SecretFileError::io(path, source))?;
    if let Err(source) = file.write_all(contents).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(path);
        return Err(SecretFileError::io(path, source));
    }
    Ok(())
}

#[cfg(unix)]
fn write_file_atomic_with_mode(
    path: &Path,
    contents: &[u8],
    mode: u32,
) -> Result<(), SecretFileError> {
    let temp = unique_temp_path(path)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temp)
        .map_err(|source| SecretFileError::io(&temp, source))?;
    if let Err(source) = file.write_all(contents).and_then(|()| file.sync_all()) {
        let _ = fs::remove_file(&temp);
        return Err(SecretFileError::io(&temp, source));
    }
    drop(file);
    if let Err(source) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(SecretFileError::io(path, source));
    }
    Ok(())
}

fn unique_temp_path(target: &Path) -> Result<PathBuf, SecretFileError> {
    let mut random = [0_u8; 12];
    getrandom::fill(&mut random).map_err(|_| SecretFileError {
        path: target.to_path_buf(),
        detail: Detail::Entropy,
    })?;
    let suffix = URL_SAFE_NO_PAD.encode(random);
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stem = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("persica");
    Ok(parent.join(format!(".{stem}.tmp.{suffix}")))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let mut rnd = [0_u8; 8];
        getrandom::fill(&mut rnd).expect("entropy");
        let suffix = URL_SAFE_NO_PAD.encode(rnd);
        let dir = std::env::temp_dir().join(format!("iam-secret-file-{name}-{suffix}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn exclusive_secret_file_enforces_mode_0600_and_refuses_overwrite() {
        let dir = test_dir("exclusive");
        let path = dir.join("key.pem");

        write_secret_file_exclusive(&path, b"secret-bytes").expect("initial write succeeds");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read(&path).expect("read"), b"secret-bytes");

        let err = write_secret_file_exclusive(&path, b"other").expect_err("overwrite refused");
        assert!(err.is_already_exists());
        assert_eq!(fs::read(&path).expect("unchanged"), b"secret-bytes");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_secret_file_replaces_content_while_keeping_mode_0600() {
        let dir = test_dir("atomic");
        let path = dir.join("leaf.key");

        write_secret_file_atomic(&path, b"first").expect("first write");
        write_secret_file_atomic(&path, b"second").expect("atomic replace");
        let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(fs::read(&path).expect("read"), b"second");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ensure_private_dir_creates_0700_and_refuses_shared_directory() {
        let dir = test_dir("dir");
        let private = dir.join("state");
        ensure_private_dir(&private).expect("creates 0700 dir");
        let mode = fs::metadata(&private)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        ensure_private_dir(&private).expect("idempotent on 0700 dir");

        fs::set_permissions(&private, fs::Permissions::from_mode(0o755)).expect("loosen");
        let err = ensure_private_dir(&private).expect_err("shared dir refused");
        assert!(err.to_string().contains("chmod 700"));

        let _ = fs::remove_dir_all(&dir);
    }
}
