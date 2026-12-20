//! The shared async conformance suite for every port capability.
//!
//! One suite runs against every implementation of a port, so production
//! adapters and in-memory implementations must satisfy the exact same contract.
//! Each entry point receives the capability as a trait object and validates the
//! contract stated in `carozo::port` without assuming internal details.
//!
//! # Security Invariant
//!
//! Every assertion compares public material, closed outcome variants, or the
//! reported capability name. A failure prints no verifier, no password, no
//! minted handle, and no authorization code. The suite reads no wall clock:
//! every method that evaluates a deadline receives the instant as an argument.
//! The signer suite verifies signatures under the public key rebuilt from the
//! material that the key directory publishes.
//!
//! # Runtime and Concurrency Model
//!
//! Every public async entry point runs on the caller's Tokio runtime.
//! Concurrent contention rounds capture the active [`tokio::runtime::Handle`]
//! and drive borrowed `&dyn Port` futures from scoped OS threads synchronized
//! on a [`std::sync::Barrier`], so real multi-core lock and database contention
//! runs without requiring `'static` adapters. Callers testing IO-backed
//! adapters must run the suite on a multi-thread Tokio runtime
//! (`#[tokio::test(flavor = "multi_thread", worker_threads = 2)]`).

mod attempt_limiter;
mod audit;
mod challenges;
mod client_metadata;
mod clients;
mod credentials;
mod external_keys;
mod grants;
mod helpers;
mod keys_signer;
mod lazy;
mod par;
mod principals;
mod quota;
mod random;
mod replay;
mod sessions;
mod trusted_issuers;

pub use attempt_limiter::{attempt_limiter, attempt_limiter_with_policy};
pub use audit::audit_sink;
pub use challenges::challenge_store;
pub use client_metadata::client_metadata_resolver;
pub use clients::{client_scope_capacity, clients};
pub use credentials::credential_check;
pub use external_keys::external_key_directory;
pub use grants::grants;
pub use keys_signer::{key_directory, signer};
pub use lazy::{LazyFuturePorts, assert_lazy_future_conformance, client_metadata_lazy_future};
pub use par::par_store;
pub use principals::principals;
pub use quota::quota_limiter;
pub use random::random_source;
pub use replay::replay_store;
pub use sessions::sessions;
pub use trusted_issuers::trusted_issuers;
