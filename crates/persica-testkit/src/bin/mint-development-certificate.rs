//! Mints the development certificate and key that `fixtures/tls` holds.
//!
//! The binary takes one argument, a directory that exists, and writes two files
//! into it: `dev-certificate.pem`, a self-signed version 3 certificate, and
//! `dev-key.pem`, the PKCS#8 private key that the certificate certifies. The
//! tool writes the key first and the certificate second, so an interrupted run
//! leaves no certificate without its key.
//!
//! The tool is the only writer of the two files, so the pair is always a pair.
//! The validity is fixed rather than derived from the clock, so a test can
//! assert the two instants. The serial number comes from the operating system
//! entropy source, so two runs produce different bytes and no test compares the
//! file contents.
//!
//! # Security invariant
//!
//! The key file carries mode 0600 and the certificate file carries mode 0644,
//! so only the account that runs the tool can read the private scalar. The tool
//! prints the two paths and never the key material, so a transcript of the run
//! discloses no scalar. The certificate is self-signed and names `localhost`,
//! so it authenticates nothing beyond a development loopback listener.

#![forbid(unsafe_code)]

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr as _;

use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::{EncodePrivateKey as _, LineEnding};
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder as _, CertificateBuilder, Error as BuilderError};
use x509_cert::der::EncodePem as _;
use x509_cert::der::asn1::Ia5String;
use x509_cert::der::oid::db::rfc5280::ID_KP_SERVER_AUTH;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};

/// The name of the certificate file that the tool writes.
const CERTIFICATE_FILE: &str = "dev-certificate.pem";

/// The name of the key file that the tool writes.
const KEY_FILE: &str = "dev-key.pem";

/// The mode of the certificate file, which the whole host can read.
const CERTIFICATE_MODE: u32 = 0o644;

/// The mode of the key file, which only the account that runs the tool can
/// read.
const KEY_MODE: u32 = 0o600;

/// The common name that the certificate carries as subject and as issuer.
const COMMON_NAME: &str = "CN=localhost";

/// The name that the certificate asserts as a subject alternative name.
const DNS_NAME: &str = "localhost";

/// The address that the certificate asserts as a subject alternative name.
const IP_ADDRESS: IpAddr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));

/// The first instant of the validity, which is fixed so that a test can assert
/// it.
const NOT_BEFORE: &str = "2026-11-01T00:00:00Z";

/// The last instant of the validity, which is fixed so that a test can assert
/// it.
const NOT_AFTER: &str = "2036-11-01T00:00:00Z";

/// The number of entropy bytes that the serial number carries.
const SERIAL_BYTES: usize = 16;

/// The number of bytes in one P-256 scalar.
const SCALAR_BYTES: usize = 32;

fn main() -> ExitCode {
    let mut arguments = std::env::args().skip(1);
    let Some(directory) = arguments.next() else {
        eprintln!("usage: mint-development-certificate <directory>");
        return ExitCode::from(2);
    };
    if arguments.next().is_some() {
        eprintln!("usage: mint-development-certificate <directory>");
        return ExitCode::from(2);
    }
    match mint(Path::new(&directory)) {
        Ok((certificate, key)) => {
            println!("mint-development-certificate: wrote {}", key.display());
            println!(
                "mint-development-certificate: wrote {}",
                certificate.display()
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("mint-development-certificate: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Writes the key and the certificate into one directory.
///
/// # Security invariant
///
/// The function refuses a directory that does not exist or that is not a
/// directory, so the two files land in a location that the caller named. It
/// writes the key before the certificate, so a failure leaves no certificate
/// whose key is absent.
///
/// # Errors
///
/// Returns an error when the argument names no directory, when the entropy
/// source fails, when the certificate cannot be built, or when either file
/// cannot be written.
fn mint(directory: &Path) -> Result<(PathBuf, PathBuf), Box<dyn Error + Send + Sync>> {
    let metadata = fs::metadata(directory).map_err(|error| {
        format!(
            "the directory {} cannot be read: {error}",
            directory.display()
        )
    })?;
    if !metadata.is_dir() {
        return Err(format!("{} is not a directory", directory.display()).into());
    }
    let certificate_path = directory.join(CERTIFICATE_FILE);
    let key_path = directory.join(KEY_FILE);
    let key = generate_key()?;
    let certificate = build_certificate(&key)?;
    let key_pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|error| format!("the key cannot be encoded: {error}"))?;
    let certificate_pem = certificate
        .to_pem(LineEnding::LF)
        .map_err(|error| format!("the certificate cannot be encoded: {error}"))?;
    write_file(&key_path, key_pem.as_str(), KEY_MODE)?;
    write_file(&certificate_path, &certificate_pem, CERTIFICATE_MODE)?;
    Ok((certificate_path, key_path))
}

/// Draws one P-256 private key from the operating system entropy source.
///
/// # Security invariant
///
/// The scalar is drawn fresh on every run and is never derived from a password,
/// a clock, or a constant. A draw that is zero or that is not below the group
/// order is discarded rather than reduced, so the accepted scalar is always
/// invertible and generates the subgroup of prime order.
///
/// # Errors
///
/// Returns an error when the entropy source fails.
fn generate_key() -> Result<SigningKey, Box<dyn Error + Send + Sync>> {
    loop {
        let mut scalar = [0u8; SCALAR_BYTES];
        getrandom::fill(&mut scalar)
            .map_err(|error| format!("the entropy source failed: {error}"))?;
        if let Ok(key) = SigningKey::from_slice(&scalar) {
            return Ok(key);
        }
    }
}

/// Builds the self-signed certificate for one key.
///
/// # Security invariant
///
/// The certificate carries `basicConstraints: CA:FALSE`, so it cannot sign
/// another certificate, and `extendedKeyUsage: serverAuth`, so it authenticates
/// a listener and no other purpose. The subject alternative name names
/// `localhost` and the loopback address, so a client that reaches the listener
/// through another name refuses the certificate.
///
/// # Errors
///
/// Returns an error when the fixed validity cannot be parsed, when the key
/// cannot be expressed as a subject public key, or when the certificate cannot
/// be signed.
fn build_certificate(
    key: &SigningKey,
) -> Result<x509_cert::Certificate, Box<dyn Error + Send + Sync>> {
    let subject = Name::from_str(COMMON_NAME)?;
    let validity = Validity::new(Time::from_str(NOT_BEFORE)?, Time::from_str(NOT_AFTER)?);
    let mut serial = [0u8; SERIAL_BYTES];
    getrandom::fill(&mut serial).map_err(|error| format!("the entropy source failed: {error}"))?;
    let serial = SerialNumber::new(&serial)?;
    let public_key = SubjectPublicKeyInfo::from_key(key.verifying_key())?;
    let profile = LocalhostProfile { subject };
    let certificate = CertificateBuilder::new(profile, serial, validity, public_key)?
        .build::<_, DerSignature>(key)?;
    Ok(certificate)
}

/// Writes one file with an explicit mode.
///
/// # Security invariant
///
/// The mode is applied to a file that already exists as well as to a file that
/// the call creates, so a key file that a previous run left readable becomes
/// private again. The mode is set before the contents are written, so no window
/// exists in which a reader meets the key at a wider mode.
///
/// # Errors
///
/// Returns an error when the file cannot be created, written, or made durable.
fn write_file(path: &Path, contents: &str, mode: u32) -> Result<(), Box<dyn Error + Send + Sync>> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options
        .open(path)
        .map_err(|error| format!("{} cannot be created: {error}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|error| format!("{} cannot be made {mode:o}: {error}", path.display()))?;
    }
    file.write_all(contents.as_bytes())
        .map_err(|error| format!("{} cannot be written: {error}", path.display()))?;
    file.sync_all()
        .map_err(|error| format!("{} cannot be made durable: {error}", path.display()))?;
    Ok(())
}

/// Appends one encoded extension to the extensions that precede it.
///
/// # Security invariant
///
/// The extension is encoded against the extensions that already exist, so an
/// extension that repeats an earlier one is refused rather than written twice.
/// The order is the order of the calls, so the certificate carries the four
/// extensions in a fixed order.
///
/// # Errors
///
/// Returns an error when the extension cannot be encoded.
fn add<E>(extensions: &mut Vec<Extension>, subject: &Name, extension: E) -> Result<(), BuilderError>
where
    E: ToExtension<Error = x509_cert::der::Error>,
{
    let encoded = extension.to_extension(subject, extensions)?;
    extensions.push(encoded);
    Ok(())
}

/// The profile that states the subject, the issuer, and the four extensions.
///
/// # Security invariant
///
/// The issuer is the subject, so the certificate signs itself and no other
/// certificate can claim the same authority through a different issuer name.
struct LocalhostProfile {
    /// The subject that the certificate carries, and the issuer that signs it.
    subject: Name,
}

impl BuilderProfile for LocalhostProfile {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.subject.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _subject_public_key: SubjectPublicKeyInfoRef<'_>,
        _issuer_public_key: SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, BuilderError> {
        let mut extensions = Vec::new();
        add(
            &mut extensions,
            tbs.subject(),
            &BasicConstraints {
                ca: false,
                path_len_constraint: None,
            },
        )?;
        add(
            &mut extensions,
            tbs.subject(),
            &KeyUsage(KeyUsages::DigitalSignature.into()),
        )?;
        add(
            &mut extensions,
            tbs.subject(),
            &ExtendedKeyUsage(vec![ID_KP_SERVER_AUTH]),
        )?;
        add(
            &mut extensions,
            tbs.subject(),
            &SubjectAltName(vec![
                GeneralName::DnsName(Ia5String::new(DNS_NAME)?),
                GeneralName::from(IP_ADDRESS),
            ]),
        )?;
        Ok(extensions)
    }
}
