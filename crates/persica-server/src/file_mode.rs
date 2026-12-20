//! The mode rule and shared loader for files that hold secret material.
//!
//! Three loaders read a private file: the signing key adapter, the transport
//! certificate adapter, and the credential verifier loader. Every loader opens
//! the file once, reads it from that handle, and checks the mode of the same
//! handle so that the checked file and the parsed bytes match. The shared
//! private-key helper also centralizes PEM decoding, P-256 validation,
//! thumbprint checks, and fixture opt-in enforcement.
//!
//! # Security invariant
//!
//! [`PrivateFile`] wraps the loaded document inside [`carozo::Secret`] so
//! its heap buffer erases itself on drop. A private file whose mode grants any
//! group or world permission is refused, and a platform that cannot report the
//! mode refuses every file unless the caller waives the rule for the committed
//! development fixture. The caller passes that waiver only when the operator
//! accepts a development fixture and the loaded content matches that fixture,
//! so the waiver cannot reach an operator-generated secret.

use core::fmt;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use carozo::Secret;
use carozo_crypto::{
    CryptoError, Ed25519PublicKey, Ed25519SigningKey, Es256PublicKey, Es256SigningKey,
    Es384PublicKey, Es384SigningKey, MlDsaPublicKey, MlDsaSigningKey,
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use rustls::pki_types::pem::PemObject as _;
use zeroize::Zeroizing;

/// Maximum permitted size of one private secret or key file, in bytes.
///
/// Private key PEM documents, verifier files, database URL files, and shared
/// secrets are each a few hundred bytes, so this bound stops an operator typo
/// pointing at a huge file or a special device from exhausting memory.
pub const MAX_PRIVATE_FILE_BYTES: usize = 64 * 1024;

/// The permission bits that a private file must not grant.
///
/// The mask covers every group and world bit. A file whose mode is `0600` or
/// `0400` grants nothing through this mask, and a file whose mode carries any
/// bit in this mask is readable, writable, or executable by a second account.
/// This rule has one exception: the committed development fixture can carry
/// these bits when the operator accepts that fixture, because a Git checkout
/// preserves only the executable bit and the fixture is public material.
#[cfg(unix)]
pub const SHARED_PERMISSION_BITS: u32 = 0o077;

/// One private file, opened once, read once, and checked once.
///
/// The value holds the document in a zeroizing buffer and the metadata of the
/// handle that produced it, so a caller that parses the document and checks
/// the mode inspects the same file.
///
/// # Security invariant
///
/// The document is read from the handle whose metadata the value carries, so a
/// second process cannot swap the file between the read and the check. The
/// document buffer erases itself on drop through [`Secret`], and the debug
/// form writes no document byte.
pub struct PrivateFile {
    /// The path that the caller named.
    path: PathBuf,
    /// The document that the handle held, zeroized on drop.
    document: Secret<String>,
    /// The metadata of the handle that produced the document.
    #[cfg_attr(not(unix), allow(dead_code))]
    metadata: fs::Metadata,
}

impl PrivateFile {
    /// Opens `path` once, verifies that it names a regular file within
    /// [`MAX_PRIVATE_FILE_BYTES`], and reads it in full.
    ///
    /// # Security invariant
    ///
    /// The metadata and the document come from one open handle, so the file
    /// whose mode [`PrivateFile::refuse_shared_mode`] checks is the file whose
    /// bytes the caller parses. Non-regular files such as directories, FIFOs,
    /// and device nodes are rejected before reading. The read passes through
    /// [`io::Read::take`] bounded at `MAX_PRIVATE_FILE_BYTES + 1` bytes into a
    /// zeroizing buffer, so oversized or non-UTF-8 files cannot exhaust memory
    /// and any partial secret bytes erase on error.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ReadError::Missing`] when the file does not exist, and
    /// [`ReadError::Unreadable`] when the file cannot be opened, when its
    /// metadata cannot be read, when the path is not a regular file, when the
    /// content exceeds [`MAX_PRIVATE_FILE_BYTES`], or when its bytes are not
    /// valid UTF-8 text.
    pub fn open(path: &Path) -> Result<PrivateFile, ReadError> {
        let file = fs::File::open(path).map_err(ReadError::from_io)?;
        let metadata = file.metadata().map_err(ReadError::Unreadable)?;
        if !metadata.is_file() {
            return Err(ReadError::Unreadable(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the path does not name a regular file",
            )));
        }
        if metadata.len() > MAX_PRIVATE_FILE_BYTES as u64 {
            return Err(ReadError::Unreadable(io::Error::new(
                io::ErrorKind::InvalidData,
                "the private file exceeds the maximum permitted size",
            )));
        }
        let mut bytes = Zeroizing::new(Vec::new());
        let mut limited = file.take(MAX_PRIVATE_FILE_BYTES as u64 + 1);
        if let Err(source) = limited.read_to_end(&mut bytes) {
            return Err(ReadError::Unreadable(source));
        }
        if bytes.len() > MAX_PRIVATE_FILE_BYTES {
            return Err(ReadError::Unreadable(io::Error::new(
                io::ErrorKind::InvalidData,
                "the private file exceeds the maximum permitted size",
            )));
        }
        let raw = core::mem::take(&mut *bytes);
        let document = match String::from_utf8(raw) {
            Ok(text) => text,
            Err(error) => {
                let _erased = Zeroizing::new(error.into_bytes());
                return Err(ReadError::Unreadable(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the private file is not valid UTF-8",
                )));
            }
        };
        Ok(PrivateFile {
            path: path.to_path_buf(),
            document: Secret::new(document),
            metadata,
        })
    }

    /// Returns the path that the caller named.
    ///
    /// # Security invariant
    ///
    /// The path is the value that the process opened, so a caller that reports
    /// a refusal reports the file that the operator must correct.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the document that the handle held.
    ///
    /// # Security invariant
    ///
    /// The value is the text of the file whose mode the caller checks, so a
    /// caller that parses it reads the checked file.
    #[must_use]
    pub fn document(&self) -> &str {
        self.document.expose().as_str()
    }

    /// Returns the mode that the handle carries, on a platform that reports it.
    ///
    /// # Security invariant
    ///
    /// The value describes the handle that produced the document, so a caller
    /// that reports a refusal reports the mode of the checked file.
    #[cfg(unix)]
    #[must_use]
    pub fn mode(&self) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;

        self.metadata.permissions().mode() & 0o777
    }

    /// Refuses the file when its mode lets a second account read it.
    ///
    /// The caller passes `waived` only when the operator accepts a development
    /// fixture and the parsed content matches that fixture.
    ///
    /// # Security invariant
    ///
    /// The mode is taken from the handle that produced the document, and the
    /// mask covers every group and world bit, so no permission that a second
    /// account can use passes the check. A platform that cannot report the mode
    /// refuses the file unless the caller waives the rule, because an unchecked
    /// file is one whose disclosure the process cannot rule out.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ModeRefusal::Shared`] when the mode grants a bit in
    /// [`SHARED_PERMISSION_BITS`], and [`ModeRefusal::Unchecked`] on a platform
    /// that cannot report the mode.
    #[cfg(unix)]
    pub fn refuse_shared_mode(&self, waived: bool) -> Result<(), ModeRefusal> {
        let mode = self.mode();
        if !waived && mode & SHARED_PERMISSION_BITS != 0 {
            return Err(ModeRefusal::Shared { mode });
        }
        Ok(())
    }

    /// Refuses the file on a platform that cannot report its mode.
    ///
    /// # Security invariant
    ///
    /// The platform accepts only the file that the caller waived, because it
    /// cannot prove that a second account cannot read another file.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ModeRefusal::Unchecked`] unless the caller waives the rule.
    #[cfg(not(unix))]
    pub fn refuse_shared_mode(&self, waived: bool) -> Result<(), ModeRefusal> {
        if waived {
            Ok(())
        } else {
            Err(ModeRefusal::Unchecked)
        }
    }
}

impl fmt::Debug for PrivateFile {
    /// Writes the path and the document length and no document byte.
    ///
    /// The document holds secret material, so a derived debug form would write
    /// that secret into a log line.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PrivateFile")
            .field("path", &self.path)
            .field("bytes", &self.document.expose().len())
            .finish_non_exhaustive()
    }
}

/// Public key derived from a validated PKCS#8 TLS leaf private key (`P-256`,
/// `P-384`, or `Ed25519`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsPublicKey {
    /// NIST P-256 leaf public key.
    P256(Es256PublicKey),
    /// NIST P-384 leaf public key.
    P384(Es384PublicKey),
    /// Ed25519 leaf public key.
    Ed25519(Ed25519PublicKey),
}

impl TlsPublicKey {
    /// Returns the RFC 7638 SHA-256 JWK thumbprint of this TLS leaf public key.
    ///
    /// # Security invariant
    ///
    /// Computes the thumbprint strictly over public key material.
    #[must_use]
    pub fn thumbprint(&self) -> String {
        match self {
            TlsPublicKey::P256(key) => key.thumbprint(),
            TlsPublicKey::P384(key) => key.thumbprint(),
            TlsPublicKey::Ed25519(key) => key.thumbprint(),
        }
    }
}

/// One validated PKCS#8 TLS leaf private key (`P-256`, `P-384`, or `Ed25519`)
/// loaded from a single PEM file.
pub(crate) struct LoadedTlsKey {
    /// The public key derived from the TLS private key.
    pub(crate) public: TlsPublicKey,
    /// The zeroizing PKCS#8 DER bytes decoded from the PEM file.
    pub(crate) der: PrivatePkcs8KeyDer<'static>,
}

/// The reason that a private-key file loader refused a file.
pub(crate) enum PrivateKeyError {
    /// The file could not be opened or read.
    Read(ReadError),
    /// The document is not a valid PKCS#8 PEM document.
    Malformed,
    /// The document holds a key whose algorithm is not supported for TLS leaf
    /// certificates (`P-256`, `P-384`, or `Ed25519`).
    UnsupportedTlsKey,
    /// The document holds a key whose algorithm is not supported for JOSE
    /// signing (`ES256`, `Ed25519`, `ES384`, `ML-DSA-44`, `ML-DSA-65`, or
    /// `ML-DSA-87`).
    UnsupportedSigningKey,
    /// The file mode was refused.
    Mode(ModeRefusal),
    /// The key matches the committed development fixture without the opt-in.
    Fixture {
        /// The RFC 7638 thumbprint of the committed development fixture.
        thumbprint: &'static str,
    },
}

/// Decodes and validates an in-memory PKCS#8 TLS leaf private key PEM document
/// (`P-256`, `P-384`, or `Ed25519`) without performing filesystem IO.
///
/// # Security invariant
///
/// Accepts only unencrypted PKCS#8 `P-256`, `P-384`, or `Ed25519` keys and
/// refuses any other algorithm or malformed document.
pub(crate) fn parse_tls_private_key_pem(pem: &str) -> Result<LoadedTlsKey, PrivateKeyError> {
    let der = PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes())
        .map_err(|_| PrivateKeyError::Malformed)?;
    let raw = der.secret_pkcs8_der();

    let public = match Es256SigningKey::from_pkcs8_der(raw) {
        Ok(signing) => TlsPublicKey::P256(signing.public_key()),
        Err(CryptoError::NotP256Key) => match Es384SigningKey::from_pkcs8_der(raw) {
            Ok(signing) => TlsPublicKey::P384(signing.public_key()),
            Err(CryptoError::NotP384Key) => match Ed25519SigningKey::from_pkcs8_der(raw) {
                Ok(signing) => TlsPublicKey::Ed25519(signing.public_key()),
                Err(CryptoError::NotEd25519Key) => {
                    return Err(PrivateKeyError::UnsupportedTlsKey);
                }
                Err(_) => return Err(PrivateKeyError::Malformed),
            },
            Err(_) => return Err(PrivateKeyError::Malformed),
        },
        Err(_) => return Err(PrivateKeyError::Malformed),
    };

    Ok(LoadedTlsKey { public, der })
}

/// Opens, decodes, validates, and mode-checks one PKCS#8 TLS leaf private key
/// (`P-256`, `P-384`, or `Ed25519`).
///
/// # Security invariant
///
/// Enforces single-handle open and mode `0600` validation. The fixture-mode
/// waiver applies solely to the committed P-256 fixture thumbprint when
/// `accept_fixture_key` is true.
pub(crate) fn load_tls_private_key(
    path: &Path,
    fixture_thumbprint: &'static str,
    accept_fixture_key: bool,
) -> Result<LoadedTlsKey, PrivateKeyError> {
    let file = PrivateFile::open(path).map_err(PrivateKeyError::Read)?;
    let loaded = parse_tls_private_key_pem(file.document())?;

    let is_fixture = matches!(&loaded.public, TlsPublicKey::P256(_))
        && loaded.public.thumbprint() == fixture_thumbprint;

    // The mode rule is waived for the fixture key alone, so the opt-in cannot
    // admit a deployment key at a shared file mode.
    file.refuse_shared_mode(accept_fixture_key && is_fixture)
        .map_err(PrivateKeyError::Mode)?;

    if is_fixture && !accept_fixture_key {
        return Err(PrivateKeyError::Fixture {
            thumbprint: fixture_thumbprint,
        });
    }

    Ok(loaded)
}

/// One validated PKCS#8 private signing key (`ES256`, `Ed25519`, `ES384`, or
/// `ML-DSA-44`/`65`/`87`) loaded from a single PEM file.
pub(crate) enum LoadedSigningKey {
    /// A P-256 private key and its derived public key.
    Es256 {
        signing: Es256SigningKey,
        public: Es256PublicKey,
    },
    /// An Ed25519 private key and its derived public key.
    Ed25519 {
        signing: Box<Ed25519SigningKey>,
        public: Ed25519PublicKey,
    },
    /// A P-384 private key and its derived public key.
    Es384 {
        signing: Box<Es384SigningKey>,
        public: Es384PublicKey,
    },
    /// A FIPS 204 ML-DSA private key and its derived public key.
    MlDsa {
        signing: MlDsaSigningKey,
        public: MlDsaPublicKey,
    },
}

/// Opens, decodes, validates, and mode-checks one PKCS#8 signing key (`ES256`,
/// `Ed25519`, `ES384`, or `ML-DSA-44`/`65`/`87`).
///
/// # Security invariant
///
/// Enforces single-handle open + mode `0600` validation. The fixture-mode
/// waiver applies solely to the committed P-256 fixture thumbprint when
/// `accept_fixture_key` is true.
pub(crate) fn load_signing_key(
    path: &Path,
    fixture_thumbprint: &'static str,
    accept_fixture_key: bool,
) -> Result<LoadedSigningKey, PrivateKeyError> {
    let file = PrivateFile::open(path).map_err(PrivateKeyError::Read)?;
    let der = PrivatePkcs8KeyDer::from_pem_slice(file.document().as_bytes())
        .map_err(|_| PrivateKeyError::Malformed)?;
    let raw = der.secret_pkcs8_der();

    match Es256SigningKey::from_pkcs8_der(raw) {
        Ok(signing) => {
            let public = signing.public_key();
            let is_fixture = public.thumbprint() == fixture_thumbprint;
            file.refuse_shared_mode(accept_fixture_key && is_fixture)
                .map_err(PrivateKeyError::Mode)?;
            if is_fixture && !accept_fixture_key {
                return Err(PrivateKeyError::Fixture {
                    thumbprint: fixture_thumbprint,
                });
            }
            return Ok(LoadedSigningKey::Es256 { signing, public });
        }
        Err(CryptoError::NotP256Key) => {}
        Err(_) => return Err(PrivateKeyError::Malformed),
    }

    match Ed25519SigningKey::from_pkcs8_der(raw) {
        Ok(signing) => {
            let public = signing.public_key();
            file.refuse_shared_mode(false)
                .map_err(PrivateKeyError::Mode)?;
            return Ok(LoadedSigningKey::Ed25519 {
                signing: Box::new(signing),
                public,
            });
        }
        Err(CryptoError::NotEd25519Key) => {}
        Err(_) => return Err(PrivateKeyError::Malformed),
    }

    match Es384SigningKey::from_pkcs8_der(raw) {
        Ok(signing) => {
            let public = signing.public_key();
            file.refuse_shared_mode(false)
                .map_err(PrivateKeyError::Mode)?;
            return Ok(LoadedSigningKey::Es384 {
                signing: Box::new(signing),
                public,
            });
        }
        Err(CryptoError::NotP384Key) => {}
        Err(_) => return Err(PrivateKeyError::Malformed),
    }

    match MlDsaSigningKey::from_pkcs8_der(raw) {
        Ok(signing) => {
            let public = signing.public_key();
            file.refuse_shared_mode(false)
                .map_err(PrivateKeyError::Mode)?;
            Ok(LoadedSigningKey::MlDsa { signing, public })
        }
        Err(CryptoError::NotMlDsaKey) => Err(PrivateKeyError::UnsupportedSigningKey),
        Err(_) => Err(PrivateKeyError::Malformed),
    }
}

/// The reason that a private file could not be read.
///
/// # Security invariant
///
/// The value carries the cause of the failure and no byte of the document, so a
/// message built from it cannot disclose key material.
#[derive(Debug)]
pub enum ReadError {
    /// The file does not exist.
    Missing,
    /// The file could not be opened, read, or decoded as text.
    Unreadable(io::Error),
}

impl ReadError {
    /// Classifies a file system failure.
    ///
    /// A caller that reads a file without a mode check uses this function, so
    /// every loader reports a missing file and an unreadable file the same way.
    ///
    /// # Security invariant
    ///
    /// The classification carries the cause and no path, so a caller adds the
    /// path that it opened and a message cannot name a file twice.
    #[must_use]
    pub fn from_io(source: io::Error) -> ReadError {
        if source.kind() == io::ErrorKind::NotFound {
            ReadError::Missing
        } else {
            ReadError::Unreadable(source)
        }
    }
}

/// The reason that the mode of a private file was refused.
///
/// The caller renders the value, because each loader names its own
/// configuration field and its own opt-in in the correction that it prints.
///
/// # Security invariant
///
/// The value states that the rule was not applied and carries the mode, so a
/// caller cannot render a refusal as an acceptance. It carries no byte of the
/// document.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModeRefusal {
    /// The mode grants a group or a world permission.
    Shared {
        /// The mode that the file carries.
        mode: u32,
    },
    /// The platform cannot report the mode.
    Unchecked,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file at `0600` passes, and a file with any group or world bit is
    /// refused with the mode that it carries.
    #[cfg(unix)]
    #[test]
    fn the_mask_covers_every_group_and_world_bit() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = std::env::temp_dir().join(format!("iam-file-mode-{}", std::process::id()));
        fs::create_dir_all(&directory).expect("the directory is created");
        let path = directory.join("document.pem");
        fs::write(&path, "document").expect("the file is written");

        for (mode, waived, accepted) in [
            (0o600, false, true),
            (0o400, false, true),
            (0o640, false, false),
            (0o604, false, false),
            (0o606, false, false),
            (0o700, false, true),
            (0o644, true, true),
        ] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("the mode is set");
            let file = PrivateFile::open(&path).expect("the file opens");
            let refusal = file.refuse_shared_mode(waived);
            assert_eq!(
                refusal.is_ok(),
                accepted,
                "mode {mode:04o} with a waiver of {waived}"
            );
            if let Err(ModeRefusal::Shared { mode: refused }) = refusal {
                assert_eq!(refused, mode);
            }
        }

        let _ = fs::remove_dir_all(&directory);
    }

    /// Every mode from `0000` to `0777` is refused exactly when it grants a
    /// group or a world bit, and the prediction is written from the three
    /// permission groups rather than from the mask constant.
    #[cfg(unix)]
    #[test]
    fn every_mode_that_grants_a_shared_bit_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory =
            std::env::temp_dir().join(format!("iam-file-mode-mask-{}", std::process::id()));
        fs::create_dir_all(&directory).expect("the directory is created");
        let path = directory.join("document.pem");
        fs::write(&path, "document").expect("the file is written");

        for mode in 0o000..=0o777u32 {
            // A mode without owner read cannot be opened by the test process,
            // so the mask is exercised over the modes that the loader can read.
            if mode & 0o400 == 0 {
                continue;
            }
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("the mode is set");
            let file = PrivateFile::open(&path).expect("the file opens");
            let refused = file.refuse_shared_mode(false).is_err();

            let owner = mode & 0o700;
            let group = mode & 0o070;
            let world = mode & 0o007;
            let shared = group != 0 || world != 0;
            assert_eq!(
                refused, shared,
                "mode {mode:04o} grants owner {owner:03o}, group {group:03o}, world {world:03o}"
            );
            assert!(
                file.refuse_shared_mode(true).is_ok(),
                "mode {mode:04o} is accepted when the caller waives the rule"
            );
        }

        let _ = fs::remove_dir_all(&directory);
    }

    /// A file that does not exist is reported as missing rather than as
    /// unreadable.
    #[test]
    fn a_missing_file_is_missing() {
        let error = PrivateFile::open(Path::new("/nonexistent/persica/document.pem"))
            .expect_err("the file does not exist");
        assert!(matches!(error, ReadError::Missing), "{error:?}");
    }

    #[test]
    fn oversized_and_non_regular_private_files_are_refused() {
        let directory =
            std::env::temp_dir().join(format!("iam-file-mode-bounds-{}", std::process::id()));
        fs::create_dir_all(&directory).expect("the directory is created");

        // A directory is not a regular file and must be rejected.
        let dir_err =
            PrivateFile::open(&directory).expect_err("directories are rejected as non-regular");
        assert!(matches!(dir_err, ReadError::Unreadable(_)), "{dir_err:?}");

        // A file at the exact cap opens cleanly.
        let exact_path = directory.join("exact.key");
        fs::write(&exact_path, vec![b'a'; MAX_PRIVATE_FILE_BYTES]).expect("exact file is written");
        let exact = PrivateFile::open(&exact_path).expect("file at exact cap opens");
        assert_eq!(exact.document().len(), MAX_PRIVATE_FILE_BYTES);

        // A file one byte above the cap is rejected with ReadError::Unreadable.
        let oversized_path = directory.join("oversized.key");
        fs::write(&oversized_path, vec![b'a'; MAX_PRIVATE_FILE_BYTES + 1])
            .expect("oversized file is written");
        let oversized_err =
            PrivateFile::open(&oversized_path).expect_err("oversized file is rejected");
        assert!(
            matches!(oversized_err, ReadError::Unreadable(_)),
            "{oversized_err:?}"
        );

        let _ = fs::remove_dir_all(&directory);
    }
}
