//! Offline authorization for one example route, GET /reports.
//!
//! The HTTP adapter has already required the DPoP authorization scheme and
//! extracted exactly one token and one proof. It supplies the public keys
//! for the configured issuer and the API's own nonce policy and clock.
//! This example does not check revocation.

use std::collections::HashSet;

use carozo::{
    DpopHttpMethod, DpopNonce, DpopNonceKey, DpopNonceSurface, DpopVerificationContext,
    DpopVerificationError, Issuer, Lifetime, PublicKeySet, ReplayJtiHash, VerifiedAccessToken,
    VerifiedDpopProof, compute_ath, mint_dpop_nonce, nonce_bucket_seconds,
};
use carozo_crypto::Es256SigningKey;

use super::{Report, SERVICE_CLIENT, now_timestamp, sign_es256_dpop};

const AUDIENCE: &str = "https://api.example.test";
const REPORTS: &str = "https://api.example.test/reports";

enum Response {
    Allow(DpopNonce),
    Challenge(DpopNonce),
    InvalidToken,
    InvalidProof,
    Forbidden,
}

/// Authorize the service registered for client credentials only. The caller
/// must atomically record the proof identifier before serving any data.
fn authorize_read(
    access_token: &str,
    proof_header: &str,
    keys: &PublicKeySet,
    context: &DpopVerificationContext<'_>,
    record_once: impl FnOnce(ReplayJtiHash) -> bool,
) -> Response {
    let Ok(token) = VerifiedAccessToken::verify(access_token, context.issuer, keys, context.now)
    else {
        return Response::InvalidToken;
    };
    if !token.audience().contains(AUDIENCE) {
        return Response::InvalidToken;
    }
    let Some(binding) = token.cnf_jkt() else {
        return Response::InvalidToken;
    };

    let nonce = || {
        mint_dpop_nonce(
            context.nonce_key,
            context.issuer,
            DpopNonceSurface::ResourceServer,
            context.now,
            nonce_bucket_seconds(context.nonce_lifetime),
        )
    };
    let proof = match VerifiedDpopProof::verify_for_resource(
        proof_header,
        DpopHttpMethod::Get,
        REPORTS,
        access_token,
        binding,
        context,
    ) {
        Ok(proof) => proof,
        Err(DpopVerificationError::UseDpopNonce) => return Response::Challenge(nonce()),
        Err(_) => return Response::InvalidProof,
    };
    if !record_once(ReplayJtiHash::for_dpop_proof(proof.jkt(), proof.jti())) {
        return Response::InvalidProof;
    }
    if token.client_id().as_str() != SERVICE_CLIENT
        || token.subject() != SERVICE_CLIENT
        || !token.scope().contains("example:read")
    {
        return Response::Forbidden;
    }
    Response::Allow(nonce())
}

/// Exercise one challenge and retry with a real access token from the suite.
pub(super) fn check(
    report: &mut Report,
    issuer: &Issuer,
    keys: &PublicKeySet,
    access_token: &str,
    proof_key: &Es256SigningKey,
) -> Result<(), String> {
    // Test fixture only. Replicas of a real API share a private nonce key
    // and an atomic replay store for the entire proof acceptance window.
    let nonce_key = DpopNonceKey::from_bytes([0x71; 32]);
    let context = DpopVerificationContext {
        issuer,
        nonce_key: &nonce_key,
        require_nonce: true,
        nonce_lifetime: Lifetime::from_millis(120_000),
        now: now_timestamp(),
    };
    let mut seen = HashSet::new();
    let mut request =
        |proof: &str| authorize_read(access_token, proof, keys, &context, |id| seen.insert(id));
    let ath = compute_ath(access_token);
    let sign = |jti, nonce| {
        sign_es256_dpop(
            proof_key,
            "GET",
            REPORTS,
            jti,
            context.now.as_millis() / 1000,
            nonce,
            Some(&ath),
        )
    };

    let Response::Challenge(nonce) = request(&sign("reports-first", None)) else {
        return Err("expected a resource server nonce challenge".into());
    };
    let retry = sign("reports-retry", Some(nonce.as_str()));
    let Response::Allow(next_nonce) = request(&retry) else {
        return Err("expected the API to authorize the service".into());
    };
    report.assert_ok(
        "GET /reports accepts a fresh proof with the API nonce and records it once",
        !next_nonce.as_str().is_empty() && matches!(request(&retry), Response::InvalidProof),
        "expected a response nonce and single-use proof",
    )
}
