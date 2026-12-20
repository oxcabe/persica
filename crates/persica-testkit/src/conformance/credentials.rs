//! Conformance suite for [`CredentialCheck`].

use carozo::{CredentialCheck, CredentialVerifier, Secret, Verdict};

use super::helpers::require_send;

/// Unusable verifiers that every [`CredentialCheck`] implementation must refuse
/// with [`Verdict::Unusable`].
const UNUSABLE_VERIFIERS: [&str; 3] = [
    "not-a-phc-string",
    "$scrypt$ln=16384,r=8,p=1$c2FsdHlzYWx0eXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
    "$argon2id$v=19$m=1024,t=2,p=1$c2FsdHlzYWx0eXNhbHQ$aGFzaGhhc2hoYXNoaGFzaGhhc2hoYXNoaGFzaGhhc2g",
];

/// Asserts the contract of a [`CredentialCheck`] capability.
///
/// This suite verifies that a matching password returns [`Verdict::Matched`],
/// that modified and empty passwords return [`Verdict::Rejected`], that
/// malformed or out-of-policy verifiers return [`Verdict::Unusable`], and that
/// every returned future is `Send`.
///
/// # Security Invariant
///
/// Every password travels inside [`Secret`] and neither password nor verifier
/// text appears in any assertion message.
///
/// # Panics
///
/// Panics when the checker reports an outage or returns a verdict that
/// disagrees with the credential contract.
pub async fn credential_check(
    checker: &dyn CredentialCheck,
    valid_verifier: CredentialVerifier,
    valid_password: &str,
) {
    let matched = require_send(checker.check(
        valid_verifier.clone(),
        Secret::new(valid_password.to_owned()),
    ))
    .await
    .expect("a valid credential check answers without a fault");
    assert_eq!(
        matched,
        Verdict::Matched,
        "a matching password must return Verdict::Matched"
    );

    let wrong = format!("{valid_password}-wrong");
    let rejected = require_send(checker.check(valid_verifier.clone(), Secret::new(wrong)))
        .await
        .expect("a wrong password check answers without a fault");
    assert_eq!(
        rejected,
        Verdict::Rejected,
        "a wrong password must return Verdict::Rejected"
    );

    if !valid_password.is_empty() {
        let empty = require_send(checker.check(valid_verifier.clone(), Secret::new(String::new())))
            .await
            .expect("an empty password check answers without a fault");
        assert_eq!(
            empty,
            Verdict::Rejected,
            "an empty password against a non-empty credential must return Verdict::Rejected"
        );
    }

    for unusable_text in UNUSABLE_VERIFIERS {
        let unusable = CredentialVerifier::parse(unusable_text)
            .expect("the conformance unusable verifier parses at the wire boundary");
        let verdict = require_send(checker.check(unusable, Secret::new(valid_password.to_owned())))
            .await
            .expect("an unusable verifier answers with a verdict rather than a fault");
        assert_eq!(
            verdict,
            Verdict::Unusable,
            "a malformed or out-of-policy verifier must return Verdict::Unusable"
        );
    }
}
