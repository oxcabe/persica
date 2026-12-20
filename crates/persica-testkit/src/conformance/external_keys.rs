//! Conformance suite for [`ExternalKeyDirectory`].

use carozo::{ExternalKeyDirectory, KeyFetchMode, Timestamp, TrustedIssuer};

use super::helpers::require_send;

/// Deterministic timestamp passed to [`ExternalKeyDirectory::keys_for_issuer`]
/// during conformance evaluation.
const CONFORMANCE_NOW: Timestamp = Timestamp::from_millis(1_704_067_200_000);

/// Asserts the contract of an [`ExternalKeyDirectory`] capability for a
/// configured `issuer`.
///
/// This suite verifies that both [`KeyFetchMode::Cached`] and
/// [`KeyFetchMode::RefreshOnUnknownKey`] resolve a non-empty, validated
/// [`carozo::ExternalKeySet`] without faulting when evaluated at an explicit
/// [`Timestamp`].
///
/// # Security Invariant
///
/// Every returned key set contains public verification material only inside
/// [`carozo::ExternalKeySet`], which rejects private JWK members and
/// symmetric algorithms at construction time. Passing an explicit timestamp
/// verifies that freshness and cooldown logic require zero ambient wall-clock
/// reads.
///
/// # Panics
///
/// Panics when the directory reports an unexpected fault or returns an empty
/// key set for `issuer`.
pub async fn external_key_directory(directory: &dyn ExternalKeyDirectory, issuer: &TrustedIssuer) {
    let cached = require_send(directory.keys_for_issuer(
        issuer.clone(),
        KeyFetchMode::Cached,
        CONFORMANCE_NOW,
    ))
    .await
    .expect("cached external key resolution answers without a fault");
    assert!(
        !cached.keys().is_empty(),
        "cached external key set must contain at least one validated verification key"
    );

    let refreshed = require_send(directory.keys_for_issuer(
        issuer.clone(),
        KeyFetchMode::RefreshOnUnknownKey,
        CONFORMANCE_NOW,
    ))
    .await
    .expect("refresh-on-unknown-key resolution answers without a fault");
    assert!(
        !refreshed.keys().is_empty(),
        "refreshed external key set must contain at least one validated verification key"
    );
}
