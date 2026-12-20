//! RFC 7523 and RFC 10070 `private_key_jwt` client authentication assertion
//! verification.

use serde_json::Value;

use crate::client::ClientIdentifier;
use crate::issuer::Issuer;
use crate::json_strict::parse_unique_json_object;
use crate::key::{Algorithm, ClientPublicKeySet, KeyId};
use crate::time::{Timestamp, from_numeric_date};

use super::{
    CLIENT_ASSERTION_TYPE_HEADER, ID_TOKEN_TYPE, MAX_CLIENT_ASSERTION_LIFETIME_SECS,
    TokenVerificationError, has_forbidden_header_member, is_valid_client_assertion_jti,
    matches_sole_issuer_audience, split_and_decode_compact_jws,
};

/// Unforgeable witness proving that a `private_key_jwt` client authentication
/// assertion passed RFC 7523 and RFC 10070 verification.
///
/// # Security invariant
///
/// Every field is private and construction occurs only through
/// [`VerifiedClientAssertion::verify`]. Enforces asymmetric signature
/// verification under the client's registered [`ClientPublicKeySet`], rejects
/// forbidden header parameters and cross-purpose `typ` values, requires the
/// issuer identifier as the sole `aud` value per RFC 10070 section 4, bounds
/// assertion lifetime to [`MAX_CLIENT_ASSERTION_LIFETIME_SECS`], and requires a
/// bounded `jti` for single-use replay tracking.
///
/// ```compile_fail,E0451
/// # use carozo::VerifiedClientAssertion;
/// // Witness structs cannot be forged via struct literals outside `carozo`.
/// let _forged = VerifiedClientAssertion {
///     client_id: unreachable!(),
///     jti: unreachable!(),
///     exp: unreachable!(),
///     iat: unreachable!(),
///     algorithm: unreachable!(),
///     key_id: unreachable!(),
/// };
/// ```
///
/// ```compile_fail,E0308
/// # use carozo::{VerifiedAccessToken, VerifiedClientAssertion};
/// fn accept_access_token(_token: VerifiedAccessToken) {}
/// fn misuse(assertion: VerifiedClientAssertion) {
///     // A client authentication witness cannot stand for an access token.
///     accept_access_token(assertion);
/// }
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedClientAssertion {
    client_id: ClientIdentifier,
    jti: String,
    exp: Timestamp,
    iat: Option<Timestamp>,
    algorithm: Algorithm,
    key_id: Option<KeyId>,
}

impl VerifiedClientAssertion {
    /// Verifies a compact `private_key_jwt` client authentication assertion
    /// against `expected_client`, `expected_issuer`, `keys`, and `now`.
    ///
    /// # Security invariant
    ///
    /// Rejects embedded key headers, accepts only `ES256`, `Ed25519`, legacy
    /// `EdDSA`, `ES384`, or `ML-DSA-{44,65,87}`, accepts only absent `typ`,
    /// `"JWT"`, or `"client-authentication+jwt"`, verifies the signature over
    /// exact raw octets, requires `iss == sub == expected_client`, requires
    /// `aud` to contain `expected_issuer` as its sole value per RFC 10070
    /// section 4, requires `now < exp` with at most
    /// [`MAX_CLIENT_ASSERTION_LIFETIME_SECS`] remaining lifetime, and requires
    /// a printable ASCII `jti`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`TokenVerificationError`] when any structural, cryptographic,
    /// or claim invariant fails.
    pub fn verify(
        compact: &str,
        expected_client: &ClientIdentifier,
        expected_issuer: &Issuer,
        keys: &ClientPublicKeySet,
        now: Timestamp,
    ) -> Result<VerifiedClientAssertion, TokenVerificationError> {
        let (header_b64, payload_b64, header_bytes, payload_bytes, signature) =
            split_and_decode_compact_jws(compact)?;

        let header =
            parse_unique_json_object(&header_bytes).ok_or(TokenVerificationError::Malformed)?;
        if has_forbidden_header_member(&header) {
            return Err(TokenVerificationError::ForbiddenHeader);
        }

        let alg_str = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or(TokenVerificationError::UnsupportedAlgorithm)?;
        let algorithm = Algorithm::parse_jws_verify(alg_str)
            .ok_or(TokenVerificationError::UnsupportedAlgorithm)?;

        match header.get("typ") {
            None => {}
            Some(Value::String(typ)) if is_valid_client_assertion_typ(typ) => {}
            Some(_) => return Err(TokenVerificationError::WrongTokenType),
        }

        let key_id = match header.get("kid") {
            None => None,
            Some(Value::String(raw)) => {
                Some(KeyId::parse(raw).map_err(|_| TokenVerificationError::UnknownKey)?)
            }
            Some(_) => return Err(TokenVerificationError::UnknownKey),
        };

        let public = match &key_id {
            Some(kid) => {
                let candidate = keys
                    .find_by_kid_at(kid, now)
                    .ok_or(TokenVerificationError::UnknownKey)?;
                if candidate.algorithm() != algorithm {
                    return Err(TokenVerificationError::UnsupportedAlgorithm);
                }
                candidate
            }
            None => keys
                .sole_for_algorithm_at(algorithm, now)
                .ok_or(TokenVerificationError::UnknownKey)?,
        };

        let signing_input_len = header_b64.len() + 1 + payload_b64.len();
        if signature.len() != algorithm.signature_length() {
            return Err(TokenVerificationError::Malformed);
        }
        let signing_input = &compact.as_bytes()[..signing_input_len];
        if !public.verify_jws_signature(signing_input, &signature) {
            return Err(TokenVerificationError::SignatureInvalid);
        }

        let claims = parse_unique_json_object(&payload_bytes)
            .ok_or(TokenVerificationError::MalformedClaims)?;

        let iss = claims
            .get("iss")
            .and_then(Value::as_str)
            .ok_or(TokenVerificationError::IssuerMismatch)?;
        if iss != expected_client.as_str() {
            return Err(TokenVerificationError::IssuerMismatch);
        }

        let sub = claims
            .get("sub")
            .and_then(Value::as_str)
            .ok_or(TokenVerificationError::MalformedClaims)?;
        if sub != expected_client.as_str() {
            return Err(TokenVerificationError::MalformedClaims);
        }

        let aud_value = claims
            .get("aud")
            .ok_or(TokenVerificationError::AudienceMismatch)?;
        if !matches_sole_issuer_audience(aud_value, expected_issuer) {
            return Err(TokenVerificationError::AudienceMismatch);
        }

        let exp_secs = claims
            .get("exp")
            .and_then(Value::as_i64)
            .ok_or(TokenVerificationError::MalformedClaims)?;
        let exp = from_numeric_date(exp_secs).ok_or(TokenVerificationError::MalformedClaims)?;
        if now.as_millis() >= exp.as_millis() {
            return Err(TokenVerificationError::Expired);
        }
        let max_lifetime_ms =
            i64::try_from(MAX_CLIENT_ASSERTION_LIFETIME_SECS.saturating_mul(1_000))
                .expect("client assertion lifetime bound fits in i64");
        if exp.as_millis().saturating_sub(now.as_millis()) > max_lifetime_ms {
            return Err(TokenVerificationError::MalformedClaims);
        }

        let iat = match claims.get("iat") {
            None => None,
            Some(value) => {
                let secs = value
                    .as_i64()
                    .ok_or(TokenVerificationError::MalformedClaims)?;
                let instant =
                    from_numeric_date(secs).ok_or(TokenVerificationError::MalformedClaims)?;
                if exp.as_millis() <= instant.as_millis()
                    || exp.as_millis().saturating_sub(instant.as_millis()) > max_lifetime_ms
                {
                    return Err(TokenVerificationError::MalformedClaims);
                }
                Some(instant)
            }
        };

        if let Some(nbf_val) = claims.get("nbf") {
            let secs = nbf_val
                .as_i64()
                .ok_or(TokenVerificationError::MalformedClaims)?;
            let nbf = from_numeric_date(secs).ok_or(TokenVerificationError::MalformedClaims)?;
            if now.as_millis() < nbf.as_millis() {
                return Err(TokenVerificationError::MalformedClaims);
            }
        }

        let jti = claims
            .get("jti")
            .and_then(Value::as_str)
            .ok_or(TokenVerificationError::MalformedClaims)?;
        if !is_valid_client_assertion_jti(jti) {
            return Err(TokenVerificationError::MalformedClaims);
        }

        Ok(VerifiedClientAssertion {
            client_id: expected_client.clone(),
            jti: jti.to_owned(),
            exp,
            iat,
            algorithm,
            key_id,
        })
    }

    /// Returns the verified client identifier (`iss` and `sub`).
    #[must_use]
    pub fn client_id(&self) -> &ClientIdentifier {
        &self.client_id
    }

    /// Returns the verified single-use JWT identifier (`jti`).
    #[must_use]
    pub fn jti(&self) -> &str {
        &self.jti
    }

    /// Returns the verified expiry instant (`exp`).
    #[must_use]
    pub const fn expires_at(&self) -> Timestamp {
        self.exp
    }

    /// Returns the verified issuance instant (`iat`), when present.
    #[must_use]
    pub const fn issued_at(&self) -> Option<Timestamp> {
        self.iat
    }

    /// Returns the verified signature algorithm.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Returns the key identifier (`kid`) from the protected header, when
    /// present.
    #[must_use]
    pub fn key_id(&self) -> Option<&KeyId> {
        self.key_id.as_ref()
    }
}

/// Extracts the unverified `sub` claim as a [`ClientIdentifier`] from a
/// structurally framed compact client assertion for client lookup before
/// cryptographic verification.
///
/// # Security invariant
///
/// Never grants authentication. Callers must resolve the client and pass its
/// registered [`ClientPublicKeySet`] into [`VerifiedClientAssertion::verify`]
/// before trusting any claim in the assertion.
pub(crate) fn extract_unverified_client_assertion_subject(
    compact: &str,
) -> Result<ClientIdentifier, TokenVerificationError> {
    let (_, _, _, payload_bytes, _) = split_and_decode_compact_jws(compact)?;
    let claims =
        parse_unique_json_object(&payload_bytes).ok_or(TokenVerificationError::MalformedClaims)?;
    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .ok_or(TokenVerificationError::MalformedClaims)?;
    ClientIdentifier::parse_protocol(sub).map_err(|_| TokenVerificationError::MalformedClaims)
}

/// Accepts RFC 10070 `client-authentication+jwt` and RFC 7523 `JWT` media
/// types (with optional `application/` prefix per RFC 7515 section 4.1.9) and
/// rejects every cross-purpose media type such as `at+jwt` or `dpop+jwt`.
fn is_valid_client_assertion_typ(typ: &str) -> bool {
    typ.eq_ignore_ascii_case(CLIENT_ASSERTION_TYPE_HEADER)
        || typ.eq_ignore_ascii_case("application/client-authentication+jwt")
        || typ.eq_ignore_ascii_case(ID_TOKEN_TYPE)
        || typ.eq_ignore_ascii_case("application/jwt")
}
