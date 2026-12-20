//! The discovery document that the process publishes, rendered once.
//!
//! The core decides which members the document carries. This adapter supplies
//! the configured issuer and the loaded key directory, and it renders the
//! granted document into the bytes that every answer serves.
//!
//! # Security invariant
//!
//! A deployment whose key set cannot be read publishes no document, because a
//! document whose `jwks_uri` no client can verify with sends every client into
//! a flow that fails later. The rendered bytes are cached at startup and never
//! change, so the body that a client receives is the body that the startup
//! decision produced.

use core::fmt;
use std::error::Error;

use bytes::Bytes;
use carozo::{DiscoveryDocument, Fault, MetadataCaps, Outcome, ProtocolError, discover};

use crate::diagnostics;

/// Maximum number of full client pages that discovery can publish.
pub(crate) const MAX_CLIENT_PAGES: usize = 64;

/// Maximum number of registered clients that fit in a discovery scan.
///
/// # Security invariant
///
/// A registry that accepts more clients can prevent discovery at startup.
pub const MAX_DISCOVERY_CLIENTS: usize = MAX_CLIENT_PAGES * carozo::MAX_LIST_LIMIT as usize;

/// The discovery document, rendered once at startup.
///
/// # Security invariant
///
/// The value is built from a [`DiscoveryDocument`] that the core granted, so it
/// carries only the members and values that this build honours. Every answer
/// clones the stored bytes, so the served body cannot drift from the body that
/// the startup decision produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveryBody(Bytes);

impl DiscoveryBody {
    /// Renders a granted document into the bytes that the process serves.
    ///
    /// # Security invariant
    ///
    /// The rendering is [`DiscoveryDocument::to_json`], whose projection lists
    /// every published member and no other, so a member cannot reach the body
    /// without an edit that a reviewer sees.
    fn render(document: &DiscoveryDocument) -> DiscoveryBody {
        DiscoveryBody(Bytes::from(document.to_json()))
    }

    /// Returns the rendered document.
    ///
    /// # Security invariant
    ///
    /// The bytes are the document that the process rendered once, so every
    /// client reads one value for one deployment.
    #[must_use]
    pub fn bytes(&self) -> Bytes {
        self.0.clone()
    }
}

/// Publishes the discovery document from the capability context.
///
/// The function calls [`discover`] once and renders the granted value, so the
/// bytes that it returns are the bytes that the decision produced.
///
/// # Security invariant
///
/// A fault produces no body and reports [`PublishError`], so a caller that
/// reaches the fault path cannot serve a document that names a key set that no
/// client can read. The error names the capability and never the component that
/// implements it, and a denial carries the protocol code and no free text.
///
/// # Error Conditions
///
/// Returns [`PublishError`] when the key set capability is unavailable, when
/// the core reports a violated invariant, and when the core denies the
/// publication with a protocol error code.
pub async fn publish(caps: &MetadataCaps<'_>) -> Result<DiscoveryBody, PublishError> {
    let decision = discover(caps).await.map_err(PublishError::Fault)?;
    match diagnostics::record_decision(decision) {
        Outcome::Granted(document) => Ok(DiscoveryBody::render(&document)),
        Outcome::Denied(denial) => Err(PublishError::Denied(denial)),
    }
}

/// The reason that the metadata documents were not published.
///
/// # Security invariant
///
/// The value carries the fault that the core reported or the protocol code that
/// the core decided, and no other content. A rendering therefore names a
/// capability or a registered code, never a received value, a path, a stack
/// trace, or a byte of key material.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishError {
    /// The core reported an unreachable capability or a violated invariant.
    Fault(Fault),
    /// The core denied the publication with a protocol error code.
    Denied(ProtocolError),
}

impl PublishError {
    /// Returns the fault that the core reported, or `None` when the core denied
    /// the publication instead.
    ///
    /// # Security invariant
    ///
    /// The value is the fault that the core returned, so a caller that reports
    /// it reports the capability that the core could not reach.
    #[must_use]
    pub const fn fault(self) -> Option<Fault> {
        match self {
            PublishError::Fault(fault) => Some(fault),
            PublishError::Denied(_) => None,
        }
    }
}

impl From<Fault> for PublishError {
    fn from(fault: Fault) -> PublishError {
        PublishError::Fault(fault)
    }
}

impl fmt::Display for PublishError {
    /// Writes the reason that stopped the publication.
    ///
    /// # Security invariant
    ///
    /// The written text is the capability name or the protocol code alone, so a
    /// startup message discloses no key material and no internal path.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PublishError::Fault(fault) => {
                write!(formatter, "the metadata cannot be published: {fault}")
            }
            PublishError::Denied(denial) => {
                write!(formatter, "the metadata cannot be published: {denial}")
            }
        }
    }
}

impl Error for PublishError {}
