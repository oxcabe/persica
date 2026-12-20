//! Built-in pure-Rust RFC 8555 ACME automatic HTTPS subsystem
//! (`tls.mode = "acme"`).
//!
//! Validates domain ownership over RFC 8737 `TLS-ALPN-01` directly on the
//! TLS 1.3 public listener with zero cleartext port-80 listener and zero
//! HTTP/1.1 parser, schedules renewals via RFC 9773 ARI with a two-thirds
//! lifetime fallback, and persists state either in an owner-only (`0700`)
//! directory or AES-256-GCM encrypted in PostgreSQL for multi-replica HA.
//!
//! # Security invariant
//!
//! All outbound ACME requests enforce `https://`, disable redirects, pin every
//! directory URL and `Location` header to the exact configured directory
//! origin, cap response bodies at 64 KiB, and bound every request at 10
//! seconds. Inbound `acme-tls/1` handshakes present only the ephemeral
//! `id-pe-acmeIdentifier` certificate for `server.issuer`'s exact host and
//! close immediately without reaching `hyper`.

pub mod client;
pub mod manager;
pub mod protocol;
pub mod storage;

use core::fmt;
use std::error::Error;

pub use manager::{AcmeChallengeResponder, AcmeManager};
pub use storage::{AcmeCryptoBox, AcmeStorage, FileAcmeStorage, PostgresAcmeStorage};

/// Failure returned by the ACME automatic HTTPS subsystem.
///
/// # Security invariant
///
/// Error messages never render private key material, master encryption keys,
/// or database credentials.
#[derive(Debug)]
pub enum AcmeError {
    /// Invalid issuer host or directory origin configuration.
    InvalidConfig(String),
    /// Operating system entropy failed.
    Entropy,
    /// X.509, CSR, JWS, or cryptographic operation failed.
    Crypto(String),
    /// Outbound ACME HTTP/2 transport or protocol error.
    Protocol(String),
    /// Directory or `Location` URL attempted a cross-origin redirect or SSRF.
    CrossOriginUrl(String),
    /// Local filesystem or encrypted PostgreSQL storage failed.
    Storage(String),
    /// Validating an issued certificate chain failed.
    Certificate(String),
}

impl fmt::Display for AcmeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AcmeError::InvalidConfig(msg) => write!(formatter, "invalid ACME configuration: {msg}"),
            AcmeError::Entropy => write!(formatter, "operating system entropy generation failed"),
            AcmeError::Crypto(msg) => write!(formatter, "ACME cryptographic error: {msg}"),
            AcmeError::Protocol(msg) => write!(formatter, "ACME protocol error: {msg}"),
            AcmeError::CrossOriginUrl(msg) => {
                write!(formatter, "ACME cross-origin URL refused: {msg}")
            }
            AcmeError::Storage(msg) => write!(formatter, "ACME storage error: {msg}"),
            AcmeError::Certificate(msg) => write!(formatter, "ACME certificate error: {msg}"),
        }
    }
}

impl Error for AcmeError {}
