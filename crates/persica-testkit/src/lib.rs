//! Fixtures, the adversarial corpus, the differential harness, and live
//! verification suites. This crate is test only and is never published.
//!
//! [`cert`] mints self-signed loopback TLS certificates for tests without
//! external tools. [`check`] states the discovery and key set rules as pure
//! functions over parsed values, so a corpus test exercises a rule without a
//! socket. [`token`] reads one compact access token with an implementation that
//! shares no code with the serializer of the server. [`scan`] holds the bounded
//! scanners for a served page and a redirect location, and the encoder for a
//! posted form. [`wire`] provides async and blocking clients that read one
//! document at a time over TLS 1.3 with ALPN `h2`, trusting only the one
//! certificate whose path the caller provides. [`url`] splits the absolute URLs
//! that metadata publishes, so an origin comparison needs no dependency.
//! [`memory`] holds in-memory implementations of the key and credential
//! capabilities, [`conformance`] holds the async suite that validates every
//! implementation of the port traits, [`corpus`] exposes the startup
//! configurations that the corpus holds, and [`suites`] provides reusable
//! end-to-end verification suites for live servers.
//!
//! # Purity Invariant
//!
//! The fixtures carry no production authority. A unit test that uses them
//! exercises the real core against in-memory values, with no database, no
//! network, and no deployed service. Live suites in [`suites`] open TLS 1.3
//! connections only to the origins and trust anchors that the caller names.

pub mod cert;
pub mod check;
pub mod conformance;
pub mod corpus;
pub mod memory;
pub mod scan;
pub mod suites;
pub mod token;
pub mod url;
pub mod wire;
