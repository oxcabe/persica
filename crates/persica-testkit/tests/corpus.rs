//! The adversarial corpus.
//!
//! Every file holds one attack that the protocol surface must refuse, and the
//! test asserts that the checker refuses the file with the named rule. A file
//! that
//! the table does not name fails the test, so a corpus entry cannot land
//! without the rule that catches it.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use persica_testkit::check::{METADATA_ISSUER_SCHEME, check_key_set, check_metadata};
use persica_testkit::token::{self, Expected};
use serde_json::Value;

/// The issuer that the sample configuration publishes.
const ISSUER: &str = "https://127.0.0.1:8080";

/// The algorithm that the published document lists.
const ALGORITHMS: &[&str] = &["ES256"];

/// The client that the sample configuration registers.
const CLIENT_ID: &str = "sample-app";

/// The scope that the sample configuration registers.
const SCOPE: &str = "example:read";

/// The audience that the sample configuration registers.
const AUDIENCE: &[&str] = &["https://api.example.test"];

/// The access token lifetime that the sample configuration sets, in seconds.
const LIFETIME_SECONDS: u64 = 300;

/// The identifier that the committed fixture key carries.
const KEY_ID: &str = "es256-fixture";

/// The issuer used for `private_key_jwt` client assertion and DPoP corpus fixtures.
const SERVICE_ISSUER: &str = "https://issuer.example";

/// The registered service client identifier for `private_key_jwt` corpus fixtures.
const SERVICE_CLIENT_ID: &str = "corpus-service";

/// The key identifier for the deterministic ES256 client assertion corpus key.
const CLIENT_ES256_KID: &str = "client-es256-1";

/// The key identifier for the deterministic Ed25519 client assertion corpus key.
const CLIENT_ED25519_KID: &str = "client-ed25519-1";

/// Fixed millisecond instant inside the valid window of corpus tokens, client
/// assertions, and DPoP proofs.
const CORPUS_NOW_MS: i64 = 1_763_856_050_000;

/// The authorization server token endpoint URI for DPoP corpus fixtures.
const DPOP_TOKEN_ENDPOINT: &str = "https://issuer.example/oauth2/token";

/// The protected resource endpoint URI for DPoP corpus fixtures.
const DPOP_USERINFO_ENDPOINT: &str = "https://issuer.example/oauth2/userinfo";

/// The access token string hashed into resource server DPoP corpus fixtures.
const DPOP_CORPUS_ACCESS_TOKEN: &str = "corpus-dpop-bound-access-token";

/// The endpoint surface used to verify a DPoP proof corpus file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DpopTarget {
    /// Authorization server surface (`/oauth2/token`).
    AuthorizationServer,
    /// Resource server surface (`/oauth2/userinfo`).
    ResourceServer,
}

/// What kind of document a corpus file holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A discovery document.
    Metadata,
    /// An EC P-256 JSON Web Key Set.
    KeySet,
    /// An Ed25519 OKP JSON Web Key Set.
    OkpKeySet,
    /// One compact access token (`typ: "at+jwt"`).
    Token,
    /// One compact OpenID Connect ID token (`typ: "JWT"`).
    IdToken,
    /// One raw hex-encoded CBOR payload.
    Cbor,
    /// One raw hex-encoded `COSE_Key` CBOR map.
    CoseKey,
    /// One JSON-wrapped WebAuthn authentication assertion attack.
    WebAuthnAssertion,
    /// One JSON-wrapped pair of WebAuthn assertions demonstrating a cloned
    /// non-increasing signature counter.
    WebAuthnClonedAssertion,
    /// One JSON-wrapped WebAuthn registration attestation attack.
    WebAuthnRegistration,
    /// One `private_key_jwt` client public JWK Set JSON document.
    ClientJwks,
    /// One compact `private_key_jwt` client authentication assertion.
    ClientAssertion,
    /// One compact `dpop+jwt` proof verified against an AS or RS surface.
    DpopProof(DpopTarget),
    /// One external identity provider public JWK Set JSON document.
    ExternalJwks,
    /// One compact external federated JWT assertion (RFC 7523 / RFC 8693).
    ExternalAssertion,
    /// One RFC 8693 nested `act` delegation claim JSON object.
    ActorChain,
    /// One raw RFC 8707 resource indicator URI string.
    ResourceUri,
    /// One form-encoded request body carrying repeated RFC 8707 `resource` parameters.
    ResourceForm,
    /// One raw SPIFFE workload identifier URI string.
    SpiffeId,
    /// One raw RFC 8705 `x5t#S256` certificate thumbprint string.
    CertThumbprint,
    /// One Client ID Metadata Document JSON payload.
    CimdDocument,
    /// One RFC 9396 `authorization_details` JSON array payload.
    AuthorizationDetails,
}

/// One corpus file and the rule that refuses it.
struct Case {
    /// The file name under `corpus/`.
    file: &'static str,
    /// The attack that the file represents.
    attack: &'static str,
    /// The document kind that the file holds.
    kind: Kind,
    /// The rule that must appear in the failures.
    rule: &'static str,
}

/// Every corpus file and its rule.
const CASES: &[Case] = &[
    Case {
        file: "metadata-missing-jwks-uri.json",
        attack: "a required member is absent",
        kind: Kind::Metadata,
        rule: "metadata.member-absent",
    },
    Case {
        file: "metadata-wrong-type.json",
        attack: "a list member is a string rather than an array",
        kind: Kind::Metadata,
        rule: "metadata.member-type",
    },
    Case {
        file: "metadata-cleartext-issuer.json",
        attack: "a cleartext issuer",
        kind: Kind::Metadata,
        rule: "metadata.issuer-scheme",
    },
    Case {
        file: "metadata-foreign-endpoint.json",
        attack: "an endpoint on another authority than the issuer",
        kind: Kind::Metadata,
        rule: "metadata.endpoint-origin",
    },
    Case {
        file: "metadata-foreign-introspection-endpoint.json",
        attack: "an introspection endpoint on another authority than the issuer",
        kind: Kind::Metadata,
        rule: "metadata.endpoint-origin",
    },
    Case {
        file: "metadata-foreign-revocation-endpoint.json",
        attack: "a revocation endpoint on another authority than the issuer",
        kind: Kind::Metadata,
        rule: "metadata.endpoint-origin",
    },
    Case {
        file: "metadata-issuer-mismatch.json",
        attack: "an otherwise complete document whose issuer differs from the requested origin",
        kind: Kind::Metadata,
        rule: "metadata.issuer-mismatch",
    },
    Case {
        file: "metadata-issuer-form.json",
        attack: "an issuer that carries a query",
        kind: Kind::Metadata,
        rule: "metadata.issuer-form",
    },
    Case {
        file: "metadata-endpoint-form.json",
        attack: "an endpoint URL that carries a fragment",
        kind: Kind::Metadata,
        rule: "metadata.endpoint-form",
    },
    Case {
        file: "jwks-private-member.json",
        attack: "a key that carries a private member",
        kind: Kind::KeySet,
        rule: "jwks.private-member",
    },
    Case {
        file: "jwks-two-keys.json",
        attack: "a set that publishes two keys",
        kind: Kind::KeySet,
        rule: "jwks.key-count",
    },
    Case {
        file: "jwks-missing-kid.json",
        attack: "a key with no identifier",
        kind: Kind::KeySet,
        rule: "jwks.member-absent",
    },
    Case {
        file: "jwks-form.json",
        attack: "a body whose keys member is not an array",
        kind: Kind::KeySet,
        rule: "jwks.form",
    },
    Case {
        file: "jwks-unexpected-member.json",
        attack: "a key that carries a member outside the seven",
        kind: Kind::KeySet,
        rule: "jwks.member-unexpected",
    },
    Case {
        file: "jwks-wrong-type.json",
        attack: "a key whose x member is a number",
        kind: Kind::KeySet,
        rule: "jwks.member-type",
    },
    Case {
        file: "jwks-wrong-value.json",
        attack: "a key whose crv member is not P-256",
        kind: Kind::KeySet,
        rule: "jwks.member-value",
    },
    Case {
        file: "jwks-bad-coordinate.json",
        attack: "a key whose x member does not decode to 32 bytes",
        kind: Kind::KeySet,
        rule: "jwks.coordinate",
    },
    Case {
        file: "jwks-off-curve-point.json",
        attack: "a key whose 32-byte x and y coordinates do not lie on the P-256 curve",
        kind: Kind::KeySet,
        rule: "jwks.coordinate",
    },
    Case {
        file: "token-alg-none.json",
        attack: "a token whose header claims alg none",
        kind: Kind::Token,
        rule: token::TOKEN_ALG,
    },
    Case {
        file: "token-hs256.json",
        attack: "a token whose header claims symmetric alg HS256",
        kind: Kind::Token,
        rule: token::TOKEN_ALG,
    },
    Case {
        file: "token-wrong-typ.json",
        attack: "a token whose header claims typ JWT instead of at+jwt",
        kind: Kind::Token,
        rule: token::TOKEN_TYPE,
    },
    Case {
        file: "token-crit-header.json",
        attack: "a token whose header carries an unsupported crit extension",
        kind: Kind::Token,
        rule: token::TOKEN_HEADER,
    },
    Case {
        file: "token-b64-false.json",
        attack: "a token whose header disables payload encoding with b64 set to false",
        kind: Kind::Token,
        rule: token::TOKEN_HEADER,
    },
    Case {
        file: "token-duplicate-key.json",
        attack: "a token whose payload carries duplicate JSON object keys",
        kind: Kind::Token,
        rule: token::TOKEN_CLAIMS,
    },
    Case {
        file: "token-padded-segment.json",
        attack: "a token carrying base64url padding characters",
        kind: Kind::Token,
        rule: token::TOKEN_FORM,
    },
    Case {
        file: "token-wrong-aud.json",
        attack: "a token minted for an unregistered audience",
        kind: Kind::Token,
        rule: token::TOKEN_AUDIENCE,
    },
    Case {
        file: "token-re-encoded-payload.json",
        attack: "a token whose payload was re-encoded after signing, so a reader that rebuilds the input from the parsed form accepts bytes that the server never sent",
        kind: Kind::Token,
        rule: token::TOKEN_PAYLOAD_ENCODING,
    },
    Case {
        file: "token-foreign-signing-key.json",
        attack: "a token that a key the server never published signed, under the identifier that the key set publishes",
        kind: Kind::Token,
        rule: token::TOKEN_SIGNATURE,
    },
    Case {
        file: "token-jwk-header.json",
        attack: "a token carrying an embedded jwk header parameter",
        kind: Kind::Token,
        rule: token::TOKEN_HEADER,
    },
    Case {
        file: "token-jku-header.json",
        attack: "a token carrying a remote jku header parameter",
        kind: Kind::Token,
        rule: token::TOKEN_HEADER,
    },
    Case {
        file: "token-x5u-header.json",
        attack: "a token carrying a remote x5u header parameter",
        kind: Kind::Token,
        rule: token::TOKEN_HEADER,
    },
    Case {
        file: "token-x5c-header.json",
        attack: "a token carrying an embedded x5c certificate chain header parameter",
        kind: Kind::Token,
        rule: token::TOKEN_HEADER,
    },
    Case {
        file: "token-duplicate-header-key.json",
        attack: "a token whose protected header carries duplicate JSON object keys",
        kind: Kind::Token,
        rule: token::TOKEN_HEADER,
    },
    Case {
        file: "token-deep-json.json",
        attack: "a token whose payload exceeds the maximum JSON nesting depth",
        kind: Kind::Token,
        rule: token::TOKEN_CLAIMS,
    },
    Case {
        file: "token-oversized.json",
        attack: "a compact token exceeding the 8,192-byte maximum length",
        kind: Kind::Token,
        rule: token::TOKEN_FORM,
    },
    Case {
        file: "jwks-okp-private-member.json",
        attack: "an Ed25519 OKP JWK carrying a private d member",
        kind: Kind::OkpKeySet,
        rule: "jwks.private-member",
    },
    Case {
        file: "jwks-okp-wrong-curve.json",
        attack: "an OKP JWK naming curve X25519 instead of Ed25519",
        kind: Kind::OkpKeySet,
        rule: "jwks.member-value",
    },
    Case {
        file: "jwks-okp-bad-length.json",
        attack: "an Ed25519 OKP JWK whose x parameter does not decode to 32 bytes",
        kind: Kind::OkpKeySet,
        rule: "jwks.coordinate",
    },
    Case {
        file: "id-token-wrong-typ-access.json",
        attack: "an access token with typ at+jwt replayed as an ID token",
        kind: Kind::IdToken,
        rule: "id_token.wrong_typ",
    },
    Case {
        file: "id-token-foreign-issuer.json",
        attack: "a validly signed ID token naming an unexpected issuer",
        kind: Kind::IdToken,
        rule: "id_token.issuer_mismatch",
    },
    Case {
        file: "id-token-wrong-aud.json",
        attack: "a validly signed ID token minted for a different client audience",
        kind: Kind::IdToken,
        rule: "id_token.audience_mismatch",
    },
    Case {
        file: "id-token-forged-ed25519.json",
        attack: "an Ed25519 ID token carrying a forged signature",
        kind: Kind::IdToken,
        rule: "id_token.signature_invalid",
    },
    Case {
        file: "id-token-alg-none.json",
        attack: "an unsigned ID token claiming alg none",
        kind: Kind::IdToken,
        rule: "id_token.unsupported_alg",
    },
    Case {
        file: "id-token-missing-sub.json",
        attack: "an ID token omitting the required sub claim",
        kind: Kind::IdToken,
        rule: "id_token.malformed_claims",
    },
    Case {
        file: "id-token-embedded-jwk.json",
        attack: "an ID token carrying a forbidden embedded jwk header parameter",
        kind: Kind::IdToken,
        rule: "id_token.forbidden_header",
    },
    Case {
        file: "id-token-expired.json",
        attack: "an ID token whose exp claim lies in the past",
        kind: Kind::IdToken,
        rule: "id_token.expired",
    },
    Case {
        file: "cbor-non-canonical-integer.hex",
        attack: "an RFC 8949 non-minimal integer encoding",
        kind: Kind::Cbor,
        rule: "cbor.non_canonical_integer",
    },
    Case {
        file: "cbor-indefinite-length.hex",
        attack: "an indefinite-length CBOR container",
        kind: Kind::Cbor,
        rule: "cbor.indefinite_length",
    },
    Case {
        file: "cbor-duplicate-map-key.hex",
        attack: "a CBOR map containing a duplicate key",
        kind: Kind::Cbor,
        rule: "cbor.duplicate_map_key",
    },
    Case {
        file: "cose-unsupported-rs256.hex",
        attack: "a COSE_Key advertising RSA RS256 (alg -257)",
        kind: Kind::CoseKey,
        rule: "cose.invalid_key_type",
    },
    Case {
        file: "cose-off-curve-p256.hex",
        attack: "a P-256 COSE_Key whose affine coordinates do not lie on the curve",
        kind: Kind::CoseKey,
        rule: "cose.invalid_public_key",
    },
    Case {
        file: "cose-weak-ed25519.hex",
        attack: "an Ed25519 COSE_Key carrying the small-order identity point",
        kind: Kind::CoseKey,
        rule: "cose.invalid_public_key",
    },
    Case {
        file: "webauthn-replayed-challenge.json",
        attack: "a WebAuthn assertion carrying a replayed challenge that differs from the expected challenge",
        kind: Kind::WebAuthnAssertion,
        rule: "webauthn.challenge_mismatch",
    },
    Case {
        file: "webauthn-origin-mismatch.json",
        attack: "a WebAuthn assertion naming an origin outside allowed_origins",
        kind: Kind::WebAuthnAssertion,
        rule: "webauthn.origin_mismatch",
    },
    Case {
        file: "webauthn-cross-origin.json",
        attack: "a WebAuthn assertion setting crossOrigin to true",
        kind: Kind::WebAuthnAssertion,
        rule: "webauthn.cross_origin_not_allowed",
    },
    Case {
        file: "webauthn-rpid-mismatch.json",
        attack: "a WebAuthn assertion whose authenticatorData rpIdHash hashes evil.example instead of localhost",
        kind: Kind::WebAuthnAssertion,
        rule: "webauthn.rpid_hash_mismatch",
    },
    Case {
        file: "webauthn-cloned-sign-count.json",
        attack: "two valid WebAuthn assertions whose second signature counter does not increase",
        kind: Kind::WebAuthnClonedAssertion,
        rule: "webauthn.cloned_sign_count",
    },
    Case {
        file: "webauthn-invalid-der-signature.json",
        attack: "an ES256 WebAuthn assertion carrying a non-canonical ASN.1 DER signature",
        kind: Kind::WebAuthnAssertion,
        rule: "webauthn.invalid_signature",
    },
    Case {
        file: "webauthn-tampered-client-data.json",
        attack: "a WebAuthn assertion whose clientDataJSON was mutated after signing",
        kind: Kind::WebAuthnAssertion,
        rule: "webauthn.invalid_signature",
    },
    Case {
        file: "client-jwks-private-d.json",
        attack: "a client P-256 JWK carrying a forbidden private d member",
        kind: Kind::ClientJwks,
        rule: "client_jwks.private_member",
    },
    Case {
        file: "client-jwks-duplicate-kid.json",
        attack: "a client JWK Set containing two keys that share one kid",
        kind: Kind::ClientJwks,
        rule: "client_jwks.duplicate_kid",
    },
    Case {
        file: "client-jwks-off-curve.json",
        attack: "a client P-256 JWK whose coordinates do not lie on the curve",
        kind: Kind::ClientJwks,
        rule: "client_jwks.invalid_key_material",
    },
    Case {
        file: "client-jwks-symmetric-oct.json",
        attack: "a client JWK Set containing a symmetric oct key",
        kind: Kind::ClientJwks,
        rule: "client_jwks.unsupported_key_type",
    },
    Case {
        file: "client-assertion-token-endpoint-aud.jwt",
        attack: "a signed client assertion whose aud names the token endpoint URL instead of the issuer",
        kind: Kind::ClientAssertion,
        rule: "client_assertion.audience_mismatch",
    },
    Case {
        file: "client-assertion-multi-aud.jwt",
        attack: "a signed client assertion carrying a multi-element aud array",
        kind: Kind::ClientAssertion,
        rule: "client_assertion.audience_mismatch",
    },
    Case {
        file: "client-assertion-wrong-typ-dpop.jwt",
        attack: "a signed client assertion carrying cross-purpose typ dpop+jwt",
        kind: Kind::ClientAssertion,
        rule: "client_assertion.wrong_typ",
    },
    Case {
        file: "client-assertion-missing-jti.jwt",
        attack: "a signed client assertion omitting the required jti claim",
        kind: Kind::ClientAssertion,
        rule: "client_assertion.malformed_claims",
    },
    Case {
        file: "client-assertion-excessive-lifetime.jwt",
        attack: "a signed client assertion whose remaining lifetime exceeds 300 seconds",
        kind: Kind::ClientAssertion,
        rule: "client_assertion.malformed_claims",
    },
    Case {
        file: "client-assertion-iss-sub-mismatch.jwt",
        attack: "a signed client assertion whose iss differs from sub",
        kind: Kind::ClientAssertion,
        rule: "client_assertion.issuer_mismatch",
    },
    Case {
        file: "dpop-proof-alg-none.jwt",
        attack: "a DPoP proof whose header claims alg none",
        kind: Kind::DpopProof(DpopTarget::AuthorizationServer),
        rule: "dpop.unsupported_alg",
    },
    Case {
        file: "dpop-proof-private-jwk.jwt",
        attack: "a DPoP proof embedding a private d member inside its header jwk",
        kind: Kind::DpopProof(DpopTarget::AuthorizationServer),
        rule: "dpop.invalid_public_key",
    },
    Case {
        file: "dpop-proof-wrong-typ.jwt",
        attack: "a DPoP proof carrying typ JWT instead of dpop+jwt",
        kind: Kind::DpopProof(DpopTarget::AuthorizationServer),
        rule: "dpop.wrong_typ",
    },
    Case {
        file: "dpop-proof-htm-mismatch.jwt",
        attack: "a validly signed DPoP proof claiming htm GET against POST",
        kind: Kind::DpopProof(DpopTarget::AuthorizationServer),
        rule: "dpop.method_mismatch",
    },
    Case {
        file: "dpop-proof-htu-mismatch.jwt",
        attack: "a validly signed DPoP proof carrying a query string in htu against /oauth2/token",
        kind: Kind::DpopProof(DpopTarget::AuthorizationServer),
        rule: "dpop.uri_mismatch",
    },
    Case {
        file: "dpop-proof-ath-mismatch.jwt",
        attack: "a validly signed DPoP proof claiming a mismatched ath digest",
        kind: Kind::DpopProof(DpopTarget::ResourceServer),
        rule: "dpop.ath_mismatch",
    },
    Case {
        file: "dpop-proof-wrong-key-binding.jwt",
        attack: "a validly signed DPoP proof from an attacker key against a bound cnf.jkt",
        kind: Kind::DpopProof(DpopTarget::ResourceServer),
        rule: "dpop.thumbprint_mismatch",
    },
    Case {
        file: "dpop-proof-malformed-ipv6-htu.jwt",
        attack: "a validly signed DPoP proof whose htu carries a malformed bracketed IPv6 literal",
        kind: Kind::DpopProof(DpopTarget::AuthorizationServer),
        rule: "dpop.uri_mismatch",
    },
    Case {
        file: "dpop-proof-ipv4-bracketed-htu.jwt",
        attack: "a validly signed DPoP proof whose htu wraps an IPv4 literal inside IPv6 brackets",
        kind: Kind::DpopProof(DpopTarget::AuthorizationServer),
        rule: "dpop.uri_mismatch",
    },
    Case {
        file: "webauthn-registration-missing-attstmt.json",
        attack: "a WebAuthn registration attestationObject omitting the required attStmt map",
        kind: Kind::WebAuthnRegistration,
        rule: "webauthn.malformed_attestation_object",
    },
    Case {
        file: "client-jwks-akp-private-member.json",
        attack: "an RFC 9964 AKP JWK carrying a forbidden private seed member priv",
        kind: Kind::ClientJwks,
        rule: "client_jwks.private_member",
    },
    Case {
        file: "client-jwks-akp-missing-alg.json",
        attack: "an RFC 9964 AKP JWK omitting the required alg member",
        kind: Kind::ClientJwks,
        rule: "client_jwks.unsupported_algorithm",
    },
    Case {
        file: "client-jwks-akp-forbidden-crv.json",
        attack: "an RFC 9964 AKP JWK carrying a forbidden crv member",
        kind: Kind::ClientJwks,
        rule: "client_jwks.invalid_key_material",
    },
    Case {
        file: "client-jwks-akp-wrong-pub-length.json",
        attack: "an ML-DSA-65 AKP JWK whose pub value does not decode to 1952 bytes",
        kind: Kind::ClientJwks,
        rule: "client_jwks.invalid_key_material",
    },
    Case {
        file: "client-jwks-akp-encrypt-key-ops.json",
        attack: "an RFC 9964 AKP JWK declaring key_ops [\"encrypt\"] instead of verify",
        kind: Kind::ClientJwks,
        rule: "client_jwks.unsupported_use",
    },
    Case {
        file: "client-jwks-akp-sign-key-ops.json",
        attack: "an RFC 9964 AKP JWK declaring private-key operation key_ops [\"sign\"]",
        kind: Kind::ClientJwks,
        rule: "client_jwks.unsupported_use",
    },
    Case {
        file: "client-jwks-p384-off-curve.json",
        attack: "a P-384 EC JWK whose 48-byte coordinates do not lie on the P-384 curve",
        kind: Kind::ClientJwks,
        rule: "client_jwks.invalid_key_material",
    },
    Case {
        file: "client-assertion-mldsa-truncated-sig.jwt",
        attack: "an ML-DSA-65 client assertion carrying a 64-byte signature instead of 3309 bytes",
        kind: Kind::ClientAssertion,
        rule: "client_assertion.malformed",
    },
    Case {
        file: "external-jwks-rsa-private-d.json",
        attack: "an external RSA JWK carrying a forbidden private exponent d member",
        kind: Kind::ExternalJwks,
        rule: "external_jwks.private_member",
    },
    Case {
        file: "external-jwks-rsa-private-pq.json",
        attack: "an external RSA JWK carrying forbidden private prime factors p and q",
        kind: Kind::ExternalJwks,
        rule: "external_jwks.private_member",
    },
    Case {
        file: "external-jwks-rsa-sub-2048.json",
        attack: "an external RSA JWK with a weak 1024-bit modulus below 2048 bits",
        kind: Kind::ExternalJwks,
        rule: "external_jwks.invalid_key_material",
    },
    Case {
        file: "external-jwks-rsa-over-4096.json",
        attack: "an external RSA JWK with an oversized 4104-bit modulus above 4096 bits",
        kind: Kind::ExternalJwks,
        rule: "external_jwks.invalid_key_material",
    },
    Case {
        file: "external-jwks-rsa-weak-exponent.json",
        attack: "an external RSA JWK with weak low public exponent e=3",
        kind: Kind::ExternalJwks,
        rule: "external_jwks.invalid_key_material",
    },
    Case {
        file: "external-jwks-symmetric-oct.json",
        attack: "an external JWK Set containing a forbidden symmetric oct key",
        kind: Kind::ExternalJwks,
        rule: "external_jwks.private_member",
    },
    Case {
        file: "external-jwks-alg-none.json",
        attack: "an external JWK naming forbidden algorithm none",
        kind: Kind::ExternalJwks,
        rule: "external_jwks.forbidden_algorithm",
    },
    Case {
        file: "external-jwks-alg-hs256.json",
        attack: "an external JWK naming forbidden symmetric algorithm HS256",
        kind: Kind::ExternalJwks,
        rule: "external_jwks.forbidden_algorithm",
    },
    Case {
        file: "external-assertion-typ-at-jwt.jwt",
        attack: "a signed JWT carrying cross-protocol typ at+jwt presented as an external assertion",
        kind: Kind::ExternalAssertion,
        rule: "external_assertion.forbidden_typ",
    },
    Case {
        file: "external-assertion-typ-dpop-jwt.jwt",
        attack: "a signed JWT carrying cross-protocol typ dpop+jwt presented as an external assertion",
        kind: Kind::ExternalAssertion,
        rule: "external_assertion.forbidden_typ",
    },
    Case {
        file: "external-assertion-typ-client-auth-jwt.jwt",
        attack: "a signed JWT carrying cross-protocol typ client-authentication+jwt presented as an external assertion",
        kind: Kind::ExternalAssertion,
        rule: "external_assertion.forbidden_typ",
    },
    Case {
        file: "external-assertion-typ-secevent-jwt.jwt",
        attack: "a signed JWT carrying cross-protocol typ secevent+jwt presented as an external assertion",
        kind: Kind::ExternalAssertion,
        rule: "external_assertion.forbidden_typ",
    },
    Case {
        file: "external-assertion-typ-utf8-boundary.jwt",
        attack: "an external assertion whose typ header places a multi-byte UTF-8 character across byte index 12 with a forged signature",
        kind: Kind::ExternalAssertion,
        rule: "external_assertion.signature_invalid",
    },
    Case {
        file: "actor-chain-exceeds-depth.json",
        attack: "an RFC 8693 nested act chain of depth 5 exceeding MAX_ACTOR_DEPTH (4)",
        kind: Kind::ActorChain,
        rule: "actor_chain.depth_exceeded",
    },
    Case {
        file: "actor-chain-malformed-nested.json",
        attack: "an RFC 8693 nested act object carrying an unexpected escalation claim",
        kind: Kind::ActorChain,
        rule: "actor_chain.malformed_actor",
    },
    Case {
        file: "resource-uri-fragment.txt",
        attack: "an RFC 8707 resource URI carrying a forbidden fragment component",
        kind: Kind::ResourceUri,
        rule: "resource_uri.fragment",
    },
    Case {
        file: "resource-uri-userinfo.txt",
        attack: "an RFC 8707 resource URI carrying a forbidden userinfo component",
        kind: Kind::ResourceUri,
        rule: "resource_uri.userinfo",
    },
    Case {
        file: "resource-uri-relative.txt",
        attack: "a relative path presented as an RFC 8707 resource indicator URI",
        kind: Kind::ResourceUri,
        rule: "resource_uri.not_absolute",
    },
    Case {
        file: "resource-form-empty-repeated.form",
        attack: "a repeated RFC 8707 resource form containing an empty resource parameter",
        kind: Kind::ResourceForm,
        rule: "resource_form.empty_multi_value",
    },
    Case {
        file: "spiffe-id-uppercase-domain.txt",
        attack: "a SPIFFE workload identifier carrying an uppercase trust domain",
        kind: Kind::SpiffeId,
        rule: "spiffe_id.invalid_trust_domain",
    },
    Case {
        file: "spiffe-id-dotdot-escape.txt",
        attack: "a SPIFFE workload identifier carrying a dot-dot path traversal segment",
        kind: Kind::SpiffeId,
        rule: "spiffe_id.invalid_path",
    },
    Case {
        file: "spiffe-id-query.txt",
        attack: "a SPIFFE workload identifier carrying a forbidden query component",
        kind: Kind::SpiffeId,
        rule: "spiffe_id.invalid_path",
    },
    Case {
        file: "spiffe-id-fragment.txt",
        attack: "a SPIFFE workload identifier carrying a forbidden fragment component",
        kind: Kind::SpiffeId,
        rule: "spiffe_id.invalid_path",
    },
    Case {
        file: "cert-thumbprint-padded.txt",
        attack: "an RFC 8705 x5t#S256 certificate thumbprint carrying base64url padding",
        kind: Kind::CertThumbprint,
        rule: "cert_thumbprint.malformed",
    },
    Case {
        file: "cert-thumbprint-non-canonical.txt",
        attack: "an RFC 8705 x5t#S256 certificate thumbprint carrying non-zero trailing bits",
        kind: Kind::CertThumbprint,
        rule: "cert_thumbprint.malformed",
    },
    Case {
        file: "cimd-forbidden-client-secret.json",
        attack: "a Client ID Metadata Document carrying a forbidden client_secret member",
        kind: Kind::CimdDocument,
        rule: "cimd.forbidden_secret",
    },
    Case {
        file: "cimd-client-id-mismatch.json",
        attack: "a Client ID Metadata Document whose client_id does not match the fetched metadata URL",
        kind: Kind::CimdDocument,
        rule: "cimd.client_id_mismatch",
    },
    Case {
        file: "cimd-jwks-uri-refused.json",
        attack: "a private_key_jwt Client ID Metadata Document referencing a remote jwks_uri instead of inline jwks",
        kind: Kind::CimdDocument,
        rule: "cimd.unsupported_auth_method",
    },
    Case {
        file: "cimd-auth-methods-supported-secret.json",
        attack: "a draft-03 Client ID Metadata Document advertising client_secret_basic in token_endpoint_auth_methods_supported",
        kind: Kind::CimdDocument,
        rule: "cimd.unsupported_auth_method",
    },
    Case {
        file: "id-jag-rejected-as-generic-external.jwt",
        attack: "a signed oauth-id-jag+jwt assertion presented to the generic external assertion verifier",
        kind: Kind::ExternalAssertion,
        rule: "external_assertion.forbidden_typ",
    },
    Case {
        file: "authorization-details-deep-nesting.json",
        attack: "an RFC 9396 authorization_details payload nested deeper than MAX_JSON_DEPTH (4)",
        kind: Kind::AuthorizationDetails,
        rule: "authorization_details.too_deep",
    },
    Case {
        file: "authorization-details-duplicate-key.json",
        attack: "an RFC 9396 authorization_details object carrying duplicate JSON keys",
        kind: Kind::AuthorizationDetails,
        rule: "authorization_details.duplicate_key",
    },
];

/// Builds the key set that the committed fixture key publishes.
///
/// The fixture key is public material, and the test derives the coordinates
/// from it rather than repeating them, so a re-minted fixture key cannot leave
/// the corpus cases verifying against a stale point.
fn published_key_set() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/keys/es256-fixture.pem");
    let pem = fs::read_to_string(path).expect("the committed fixture key is readable");
    let key = carozo_crypto::Es256SigningKey::from_pkcs8_pem(&pem)
        .expect("the committed fixture key parses");
    let (x, y) = key.public_key().coordinates();
    let entry = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
        "use": "sig",
        "alg": "ES256",
        "kid": KEY_ID,
    });
    serde_json::json!({ "keys": [entry] })
}

/// Validates one Ed25519 OKP JWKS document against private-member, curve, and
/// 32-byte coordinate rules.
fn check_okp_key_set(value: &Value) -> Vec<persica_testkit::check::Failure> {
    use persica_testkit::check::{
        Failure, JWKS_COORDINATE, JWKS_FORM, JWKS_MEMBER_VALUE, JWKS_PRIVATE_MEMBER,
    };

    let Some(keys) = value.get("keys").and_then(Value::as_array) else {
        return vec![Failure::new(JWKS_FORM, "keys is not an array")];
    };
    let mut failures = Vec::new();
    for (idx, entry) in keys.iter().enumerate() {
        let Some(obj) = entry.as_object() else {
            failures.push(Failure::new(
                JWKS_FORM,
                format!("key {idx} is not an object"),
            ));
            continue;
        };
        for member in carozo::PRIVATE_JWK_MEMBERS {
            if obj.contains_key(member) {
                failures.push(Failure::new(
                    JWKS_PRIVATE_MEMBER,
                    format!("key {idx} carries private member {member}"),
                ));
            }
        }
        if obj.get("kty").and_then(Value::as_str) != Some("OKP")
            || obj.get("crv").and_then(Value::as_str) != Some("Ed25519")
            || obj.get("alg").and_then(Value::as_str) != Some("Ed25519")
        {
            failures.push(Failure::new(
                JWKS_MEMBER_VALUE,
                format!("key {idx} is not an Ed25519 OKP key"),
            ));
        }
        if let Some(x) = obj.get("x").and_then(Value::as_str) {
            match URL_SAFE_NO_PAD.decode(x) {
                Ok(bytes) if bytes.len() == 32 => {
                    let arr: [u8; 32] = bytes.try_into().expect("32 bytes");
                    if carozo_crypto::Ed25519PublicKey::from_bytes(&arr).is_err() {
                        failures.push(Failure::new(
                            JWKS_COORDINATE,
                            format!("key {idx} x is not a valid Ed25519 point"),
                        ));
                    }
                }
                _ => failures.push(Failure::new(
                    JWKS_COORDINATE,
                    format!("key {idx} x does not decode to 32 bytes"),
                )),
            }
        }
    }
    failures
}

/// Validates one compact ID token against `carozo`'s witness verifier and
/// maps the closed [`carozo::TokenVerificationError`] to a corpus rule name.
fn check_id_token_attack(
    compact: &str,
    keys: &carozo::PublicKeySet,
) -> Vec<persica_testkit::check::Failure> {
    use carozo::TokenVerificationError;
    use persica_testkit::check::Failure;

    let issuer = carozo::Issuer::parse(ISSUER).expect("valid issuer");
    let client = carozo::ClientIdentifier::Registered(
        carozo::ClientId::parse(CLIENT_ID).expect("valid client"),
    );
    let nonce = carozo::Nonce::parse("corpus-nonce").expect("valid nonce");
    let now = carozo::Timestamp::from_millis(1_763_856_050_000);

    match carozo::VerifiedIdToken::verify(compact, &issuer, &client, keys, now, Some(&nonce), None)
    {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                TokenVerificationError::WrongTokenType => "id_token.wrong_typ",
                TokenVerificationError::IssuerMismatch => "id_token.issuer_mismatch",
                TokenVerificationError::AudienceMismatch => "id_token.audience_mismatch",
                TokenVerificationError::SignatureInvalid => "id_token.signature_invalid",
                TokenVerificationError::UnsupportedAlgorithm => "id_token.unsupported_alg",
                TokenVerificationError::MalformedClaims => "id_token.malformed_claims",
                TokenVerificationError::ForbiddenHeader => "id_token.forbidden_header",
                TokenVerificationError::Expired => "id_token.expired",
                _ => "id_token.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

fn corpus_core_keys() -> carozo::PublicKeySet {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/keys/es256-fixture.pem");
    let pem = fs::read_to_string(path).expect("the committed fixture key is readable");
    let es256 = carozo_crypto::Es256SigningKey::from_pkcs8_pem(&pem)
        .expect("the committed fixture key parses");
    let (x, y) = es256.public_key().coordinates();
    let ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x5a; 32]);
    carozo::PublicKeySet::new(vec![
        carozo::PublicKey::es256(carozo::KeyId::parse(KEY_ID).unwrap(), x, y)
            .expect("on-curve fixture key"),
        carozo::PublicKey::ed25519(
            carozo::KeyId::parse("ed25519-corpus").unwrap(),
            ed25519.public_key().as_bytes(),
        )
        .expect("valid Ed25519 corpus key"),
    ])
    .expect("two keys")
}

/// Decodes an ASCII hexadecimal string, skipping ASCII whitespace.
fn decode_hex(text: &str) -> Vec<u8> {
    let mut nibbles = Vec::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_whitespace() {
            continue;
        }
        let nibble = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            other => panic!("invalid hex byte 0x{other:02x} in corpus fixture"),
        };
        nibbles.push(nibble);
    }
    assert!(
        nibbles.len().is_multiple_of(2),
        "hex corpus fixture has odd number of nibbles"
    );
    nibbles
        .chunks_exact(2)
        .map(|pair| (pair[0] << 4) | pair[1])
        .collect()
}

/// Validates one raw CBOR byte sequence against `carozo::decode_cbor_exact`
/// and maps the closed [`carozo::CborError`] to a corpus rule name.
fn check_cbor_attack(bytes: &[u8]) -> Vec<persica_testkit::check::Failure> {
    use carozo::CborError;
    use persica_testkit::check::Failure;

    match carozo::decode_cbor_exact(bytes) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                CborError::NonCanonicalInteger => "cbor.non_canonical_integer",
                CborError::IndefiniteLength => "cbor.indefinite_length",
                CborError::DuplicateMapKey => "cbor.duplicate_map_key",
                _ => "cbor.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Validates one raw `COSE_Key` byte sequence against `carozo::parse_cose_key`
/// and maps the closed [`carozo::CoseKeyError`] to a corpus rule name.
fn check_cose_attack(bytes: &[u8]) -> Vec<persica_testkit::check::Failure> {
    use carozo::CoseKeyError;
    use persica_testkit::check::Failure;

    match carozo::parse_cose_key(bytes) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                CoseKeyError::InvalidKeyType => "cose.invalid_key_type",
                CoseKeyError::UnsupportedAlgorithm => "cose.unsupported_algorithm",
                CoseKeyError::InvalidPublicKey => "cose.invalid_public_key",
                _ => "cose.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Parses a `WebAuthnPolicy` and `PasskeyPublicKey` from a WebAuthn corpus JSON
/// fixture.
fn parse_webauthn_fixture_context(
    value: &Value,
) -> (carozo::WebAuthnPolicy, carozo::PasskeyPublicKey) {
    let rp_id = value["rp_id"]
        .as_str()
        .expect("rp_id is a string")
        .to_owned();
    let allowed_origins: Vec<String> = value["allowed_origins"]
        .as_array()
        .expect("allowed_origins is an array")
        .iter()
        .map(|entry| entry.as_str().expect("origin is a string").to_owned())
        .collect();
    let policy = carozo::WebAuthnPolicy::new(rp_id, String::from("Corpus RP"), allowed_origins)
        .expect("corpus WebAuthn policy is valid");
    let key_bytes = decode_hex(
        value["public_key_cose_hex"]
            .as_str()
            .expect("public_key_cose_hex is a string"),
    );
    let public_key = carozo::parse_cose_key(&key_bytes).expect("corpus COSE public key parses");
    (policy, public_key)
}

/// Decodes one WebAuthn assertion tuple `(challenge, auth_data, client_data,
/// signature)` from a corpus JSON object.
fn decode_webauthn_assertion(
    obj: &Value,
) -> (carozo::WebAuthnChallenge, Vec<u8>, Vec<u8>, Vec<u8>) {
    let challenge_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(
            obj["expected_challenge_b64"]
                .as_str()
                .expect("expected_challenge_b64"),
        )
        .expect("valid base64url challenge")
        .try_into()
        .expect("32-byte challenge");
    let challenge = carozo::WebAuthnChallenge::from_bytes(challenge_bytes);
    let auth_data = URL_SAFE_NO_PAD
        .decode(
            obj["authenticator_data_b64"]
                .as_str()
                .expect("authenticator_data_b64"),
        )
        .expect("valid base64url auth_data");
    let client_data = URL_SAFE_NO_PAD
        .decode(
            obj["client_data_json_b64"]
                .as_str()
                .expect("client_data_json_b64"),
        )
        .expect("valid base64url client_data");
    let signature = URL_SAFE_NO_PAD
        .decode(obj["signature_b64"].as_str().expect("signature_b64"))
        .expect("valid base64url signature");
    (challenge, auth_data, client_data, signature)
}

/// Validates one WebAuthn assertion corpus attack via
/// `carozo::verify_authentication_response`.
fn check_webauthn_assertion_attack(value: &Value) -> Vec<persica_testkit::check::Failure> {
    use carozo::WebAuthnError;
    use persica_testkit::check::Failure;

    let (policy, public_key) = parse_webauthn_fixture_context(value);
    let (challenge, auth_data, client_data, signature) = decode_webauthn_assertion(value);

    match carozo::verify_authentication_response(
        &auth_data,
        &client_data,
        &signature,
        &challenge,
        &policy,
        &public_key,
    ) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                WebAuthnError::ChallengeMismatch => "webauthn.challenge_mismatch",
                WebAuthnError::OriginMismatch => "webauthn.origin_mismatch",
                WebAuthnError::CrossOriginNotAllowed => "webauthn.cross_origin_not_allowed",
                WebAuthnError::RpIdHashMismatch => "webauthn.rpid_hash_mismatch",
                WebAuthnError::InvalidSignature => "webauthn.invalid_signature",
                _ => "webauthn.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Validates a pair of cryptographically valid WebAuthn assertions where the
/// second assertion carries a non-increasing `sign_count`.
fn check_webauthn_cloned_assertion_attack(value: &Value) -> Vec<persica_testkit::check::Failure> {
    use persica_testkit::check::Failure;

    let (policy, public_key) = parse_webauthn_fixture_context(value);
    let initial_sign_count = u32::try_from(
        value["initial_sign_count"]
            .as_u64()
            .expect("initial_sign_count is u32"),
    )
    .expect("initial_sign_count fits in u32");

    let (ch1, ad1, cd1, sig1) = decode_webauthn_assertion(&value["first"]);
    let verified1 =
        carozo::verify_authentication_response(&ad1, &cd1, &sig1, &ch1, &policy, &public_key)
            .expect("first assertion in cloned-counter fixture is cryptographically valid");
    assert!(
        verified1.sign_count() > initial_sign_count,
        "first assertion advances counter above initial_sign_count"
    );

    let (ch2, ad2, cd2, sig2) = decode_webauthn_assertion(&value["second"]);
    let verified2 =
        carozo::verify_authentication_response(&ad2, &cd2, &sig2, &ch2, &policy, &public_key)
            .expect("second assertion in cloned-counter fixture is cryptographically valid");

    if verified2.sign_count() <= verified1.sign_count() {
        vec![Failure::new(
            "webauthn.cloned_sign_count",
            format!(
                "sign_count {} did not exceed stored {}",
                verified2.sign_count(),
                verified1.sign_count()
            ),
        )]
    } else {
        Vec::new()
    }
}

/// Validates one WebAuthn registration corpus attack via
/// `carozo::verify_registration_response`.
fn check_webauthn_registration_attack(value: &Value) -> Vec<persica_testkit::check::Failure> {
    use carozo::WebAuthnError;
    use persica_testkit::check::Failure;

    let rp_id = value["rp_id"]
        .as_str()
        .expect("rp_id is a string")
        .to_owned();
    let allowed_origins: Vec<String> = value["allowed_origins"]
        .as_array()
        .expect("allowed_origins is an array")
        .iter()
        .map(|entry| entry.as_str().expect("origin is a string").to_owned())
        .collect();
    let policy = carozo::WebAuthnPolicy::new(rp_id, String::from("Corpus RP"), allowed_origins)
        .expect("corpus WebAuthn policy is valid");
    let challenge_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(
            value["expected_challenge_b64"]
                .as_str()
                .expect("expected_challenge_b64"),
        )
        .expect("valid base64url challenge")
        .try_into()
        .expect("32-byte challenge");
    let challenge = carozo::WebAuthnChallenge::from_bytes(challenge_bytes);
    let attestation_object = URL_SAFE_NO_PAD
        .decode(
            value["attestation_object_b64"]
                .as_str()
                .expect("attestation_object_b64"),
        )
        .expect("valid base64url attestation_object");
    let client_data = URL_SAFE_NO_PAD
        .decode(
            value["client_data_json_b64"]
                .as_str()
                .expect("client_data_json_b64"),
        )
        .expect("valid base64url client_data");

    match carozo::verify_registration_response(
        &attestation_object,
        &client_data,
        &challenge,
        &policy,
    ) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                WebAuthnError::MalformedAttestationObject => {
                    "webauthn.malformed_attestation_object"
                }
                WebAuthnError::UnsupportedAttestationFormat => {
                    "webauthn.unsupported_attestation_format"
                }
                WebAuthnError::MalformedAuthenticatorData => {
                    "webauthn.malformed_authenticator_data"
                }
                WebAuthnError::ChallengeMismatch => "webauthn.challenge_mismatch",
                WebAuthnError::OriginMismatch => "webauthn.origin_mismatch",
                WebAuthnError::CrossOriginNotAllowed => "webauthn.cross_origin_not_allowed",
                WebAuthnError::RpIdHashMismatch => "webauthn.rpid_hash_mismatch",
                _ => "webauthn.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Builds the deterministic client public key set registered for the
/// `private_key_jwt` corpus service client.
fn corpus_client_keys() -> carozo::ClientPublicKeySet {
    let es256 =
        carozo_crypto::Es256SigningKey::from_scalar([0x31; 32]).expect("valid ES256 scalar");
    let (x, y) = es256.public_key().coordinates();
    let ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x32; 32]);
    let mldsa65 =
        carozo_crypto::MlDsaSigningKey::from_seed(carozo_crypto::MlDsaVariant::MlDsa65, [0x33; 32]);
    carozo::ClientPublicKeySet::new(vec![
        carozo::PublicKey::es256(carozo::KeyId::parse(CLIENT_ES256_KID).unwrap(), x, y)
            .expect("on-curve client ES256 key"),
        carozo::PublicKey::ed25519(
            carozo::KeyId::parse(CLIENT_ED25519_KID).unwrap(),
            ed25519.public_key().as_bytes(),
        )
        .expect("valid client Ed25519 key"),
        carozo::PublicKey::ml_dsa(
            carozo::KeyId::parse("client-mldsa65-1").unwrap(),
            carozo::Algorithm::MlDsa65,
            mldsa65.public_key().as_bytes(),
        )
        .expect("valid client ML-DSA-65 key"),
    ])
    .expect("valid client key set")
}

/// Computes the canonical RFC 7638 thumbprint for the legitimate DPoP ES256
/// proof key used by resource server corpus fixtures.
fn corpus_dpop_legitimate_jkt() -> carozo::JwkThumbprint {
    let es256 =
        carozo_crypto::Es256SigningKey::from_scalar([0x41; 32]).expect("valid ES256 scalar");
    let (x, y) = es256.public_key().coordinates();
    let material = carozo::PublicKeyMaterial::p256(x, y).expect("valid P-256 material");
    carozo::JwkThumbprint::from_material(&material)
}

/// Validates one client public JWK Set JSON document through
/// [`carozo::ClientPublicKeySet::parse_jwks_json`] and maps the closed
/// [`carozo::JwkError`] to a corpus rule name.
fn check_client_jwks_attack(raw_json: &str) -> Vec<persica_testkit::check::Failure> {
    use carozo::JwkError;
    use persica_testkit::check::Failure;

    match carozo::ClientPublicKeySet::parse_jwks_json(raw_json) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                JwkError::PrivateMemberPresent => "client_jwks.private_member",
                JwkError::DuplicateKeyId => "client_jwks.duplicate_kid",
                JwkError::InvalidKeyMaterial => "client_jwks.invalid_key_material",
                JwkError::UnsupportedKeyType => "client_jwks.unsupported_key_type",
                JwkError::UnsupportedCurve => "client_jwks.unsupported_curve",
                JwkError::UnsupportedAlgorithm => "client_jwks.unsupported_algorithm",
                JwkError::UnsupportedUse => "client_jwks.unsupported_use",
                JwkError::InvalidKeyId => "client_jwks.invalid_kid",
                JwkError::EmptyKeySet => "client_jwks.empty",
                JwkError::TooManyKeys => "client_jwks.too_many_keys",
                JwkError::Malformed => "client_jwks.malformed",
                _ => "client_jwks.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Validates one compact `private_key_jwt` client assertion against
/// [`carozo::VerifiedClientAssertion::verify`] and maps the closed
/// [`carozo::TokenVerificationError`] to a corpus rule name.
fn check_client_assertion_attack(
    compact: &str,
    keys: &carozo::ClientPublicKeySet,
) -> Vec<persica_testkit::check::Failure> {
    use carozo::TokenVerificationError;
    use persica_testkit::check::Failure;

    let client_id = carozo::ClientIdentifier::Registered(
        carozo::ClientId::parse(SERVICE_CLIENT_ID).expect("valid client id"),
    );
    let issuer = carozo::Issuer::parse(SERVICE_ISSUER).expect("valid issuer");
    let now = carozo::Timestamp::from_millis(CORPUS_NOW_MS);

    match carozo::VerifiedClientAssertion::verify(compact, &client_id, &issuer, keys, now) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                TokenVerificationError::AudienceMismatch => "client_assertion.audience_mismatch",
                TokenVerificationError::WrongTokenType => "client_assertion.wrong_typ",
                TokenVerificationError::MalformedClaims => "client_assertion.malformed_claims",
                TokenVerificationError::IssuerMismatch => "client_assertion.issuer_mismatch",
                TokenVerificationError::SignatureInvalid => "client_assertion.signature_invalid",
                TokenVerificationError::UnsupportedAlgorithm => "client_assertion.unsupported_alg",
                TokenVerificationError::ForbiddenHeader => "client_assertion.forbidden_header",
                TokenVerificationError::UnknownKey => "client_assertion.unknown_key",
                TokenVerificationError::Expired => "client_assertion.expired",
                TokenVerificationError::Malformed => "client_assertion.malformed",
                _ => "client_assertion.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Validates one compact `dpop+jwt` proof against either the authorization
/// server or resource server witness verifier and maps the closed
/// [`carozo::DpopVerificationError`] to a corpus rule name.
fn check_dpop_proof_attack(
    compact: &str,
    target: DpopTarget,
    expected_jkt: &carozo::JwkThumbprint,
) -> Vec<persica_testkit::check::Failure> {
    use carozo::{
        DpopHttpMethod, DpopNonceKey, DpopVerificationContext, DpopVerificationError, Issuer,
        Lifetime, Timestamp, VerifiedDpopProof,
    };
    use persica_testkit::check::Failure;

    let issuer = Issuer::parse(SERVICE_ISSUER).expect("valid issuer");
    let nonce_key = DpopNonceKey::from_bytes([0x44; 32]);
    let nonce_lifetime = Lifetime::from_secs(120).expect("valid nonce lifetime");
    let now = Timestamp::from_millis(CORPUS_NOW_MS);
    let context = DpopVerificationContext {
        issuer: &issuer,
        nonce_key: &nonce_key,
        require_nonce: false,
        nonce_lifetime,
        now,
    };

    let outcome = match target {
        DpopTarget::AuthorizationServer => VerifiedDpopProof::verify_for_as(
            compact,
            DpopHttpMethod::Post,
            DPOP_TOKEN_ENDPOINT,
            &context,
        ),
        DpopTarget::ResourceServer => VerifiedDpopProof::verify_for_resource(
            compact,
            DpopHttpMethod::Get,
            DPOP_USERINFO_ENDPOINT,
            DPOP_CORPUS_ACCESS_TOKEN,
            expected_jkt,
            &context,
        ),
    };

    match outcome {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                DpopVerificationError::UnsupportedAlgorithm => "dpop.unsupported_alg",
                DpopVerificationError::InvalidPublicKey => "dpop.invalid_public_key",
                DpopVerificationError::WrongTokenType => "dpop.wrong_typ",
                DpopVerificationError::MethodMismatch => "dpop.method_mismatch",
                DpopVerificationError::UriMismatch => "dpop.uri_mismatch",
                DpopVerificationError::AccessTokenHashMismatch => "dpop.ath_mismatch",
                DpopVerificationError::ThumbprintMismatch => "dpop.thumbprint_mismatch",
                DpopVerificationError::SignatureInvalid => "dpop.signature_invalid",
                DpopVerificationError::ForbiddenHeader => "dpop.forbidden_header",
                DpopVerificationError::StaleOrFutureIat => "dpop.stale_or_future_iat",
                DpopVerificationError::UseDpopNonce => "dpop.use_dpop_nonce",
                DpopVerificationError::MalformedClaims => "dpop.malformed_claims",
                DpopVerificationError::Malformed => "dpop.malformed",
                _ => "dpop.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Builds the deterministic external [`carozo::TrustedIssuer`] and
/// [`carozo::ExternalKeySet`] used by external assertion corpus fixtures.
fn corpus_external_issuer_and_keys() -> (carozo::TrustedIssuer, carozo::ExternalKeySet) {
    let ext_es256 = carozo_crypto::Es256SigningKey::from_scalar([0x61; 32])
        .expect("valid external ES256 scalar");
    let (x, y) = ext_es256.public_key().coordinates();
    let keys = carozo::ExternalKeySet::new(vec![
        carozo::ExternalPublicKey::new(
            Some(carozo::KeyId::parse("ext-es256-1").expect("valid key id")),
            Some(carozo::ExternalAlgorithm::Es256),
            carozo::ExternalKeyMaterial::Native(
                carozo::PublicKeyMaterial::p256(x, y).expect("on-curve P-256 key"),
            ),
            None,
            None,
        )
        .expect("valid external public key"),
    ])
    .expect("valid external key set");

    let trusted = carozo::TrustedIssuer::build(carozo::TrustedIssuerSpec {
        id: carozo::TrustedIssuerId::parse("corpus-external-idp").expect("valid issuer id"),
        issuer_url: carozo::ExternalIssuerUrl::parse("https://idp.external.example")
            .expect("valid external issuer URL"),
        key_source: carozo::ExternalKeySource::StaticKeys(keys.clone()),
        allowed_algorithms: vec![
            carozo::ExternalAlgorithm::Es256,
            carozo::ExternalAlgorithm::Rs256,
            carozo::ExternalAlgorithm::Ps256,
        ],
        accepted_audiences: vec![String::from("https://issuer.example")],
        allowed_grants: carozo::ExternalAllowedGrants::both(),
        allowed_scopes: carozo::Scope::parse("workloads:read").expect("valid scope"),
        subject_rules: vec![
            carozo::SubjectMatchRule::prefix("system:serviceaccount:prod:")
                .expect("valid subject rule"),
        ],
        replay_policy: carozo::ExternalReplayPolicy::EnforceIfJtiPresent,
        max_token_age: carozo::Lifetime::from_secs(600).expect("valid lifetime"),
        enabled: true,
    })
    .expect("valid trusted issuer");
    (trusted, keys)
}

/// Validates one external JWK Set JSON document through
/// [`carozo::ExternalKeySet::parse_jwks_json`] and maps the closed
/// [`carozo::ExternalKeyError`] to a corpus rule name.
fn check_external_jwks_attack(raw_json: &str) -> Vec<persica_testkit::check::Failure> {
    use carozo::ExternalKeyError;
    use persica_testkit::check::Failure;

    match carozo::ExternalKeySet::parse_jwks_json(raw_json) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                ExternalKeyError::PrivateMemberPresent => "external_jwks.private_member",
                ExternalKeyError::ForbiddenAlgorithm => "external_jwks.forbidden_algorithm",
                ExternalKeyError::InvalidKeyMaterial => "external_jwks.invalid_key_material",
                ExternalKeyError::UnsupportedKeyType => "external_jwks.unsupported_key_type",
                ExternalKeyError::UnsupportedAlgorithm => "external_jwks.unsupported_algorithm",
                ExternalKeyError::Malformed => "external_jwks.malformed",
                _ => "external_jwks.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Validates one compact external assertion through
/// [`carozo::VerifiedExternalAssertion::verify`] and maps the closed
/// [`carozo::ExternalAssertionError`] to a corpus rule name.
fn check_external_assertion_attack(
    compact: &str,
    trusted: &carozo::TrustedIssuer,
    keys: &carozo::ExternalKeySet,
) -> Vec<persica_testkit::check::Failure> {
    use carozo::{ExternalAssertionError, Issuer, Timestamp, VerifiedExternalAssertion};
    use persica_testkit::check::Failure;

    let as_issuer = Issuer::parse(SERVICE_ISSUER).expect("valid AS issuer");
    let now = Timestamp::from_millis(CORPUS_NOW_MS);

    match VerifiedExternalAssertion::verify(compact, trusted, keys, &as_issuer, now) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                ExternalAssertionError::ForbiddenTokenType => "external_assertion.forbidden_typ",
                ExternalAssertionError::UnsupportedAlgorithm => {
                    "external_assertion.unsupported_alg"
                }
                ExternalAssertionError::SignatureInvalid => "external_assertion.signature_invalid",
                ExternalAssertionError::AudienceMismatch => "external_assertion.audience_mismatch",
                ExternalAssertionError::IssuerMismatch => "external_assertion.issuer_mismatch",
                ExternalAssertionError::SubjectMismatch => "external_assertion.subject_mismatch",
                ExternalAssertionError::ForbiddenHeader => "external_assertion.forbidden_header",
                _ => "external_assertion.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Validates one RFC 8693 `act` claim JSON object through
/// [`carozo::ActorChain::from_json_value`].
fn check_actor_chain_attack(value: &Value) -> Vec<persica_testkit::check::Failure> {
    use carozo::{ActorChain, ActorChainError};
    use persica_testkit::check::Failure;

    match ActorChain::from_json_value(value) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                ActorChainError::DepthExceeded => "actor_chain.depth_exceeded",
                ActorChainError::MalformedActor => "actor_chain.malformed_actor",
                ActorChainError::Empty => "actor_chain.empty",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Validates one RFC 8707 `resource` URI through
/// [`carozo::Audience::parse_single`].
fn check_resource_uri_attack(raw: &str) -> Vec<persica_testkit::check::Failure> {
    use carozo::{Audience, AudienceError};
    use persica_testkit::check::Failure;

    match Audience::parse_single(raw) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                AudienceError::Fragment => "resource_uri.fragment",
                AudienceError::UserInfo => "resource_uri.userinfo",
                AudienceError::NotAbsolute => "resource_uri.not_absolute",
                _ => "resource_uri.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Validates one multi-value RFC 8707 form body through
/// [`carozo::Form::parse_with_multi`].
fn check_resource_form_attack(raw: &str) -> Vec<persica_testkit::check::Failure> {
    use carozo::{Form, WireError};
    use persica_testkit::check::Failure;

    match Form::parse_with_multi(raw, &["resource", "audience"]) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                WireError::EmptyMultiValue => "resource_form.empty_multi_value",
                WireError::TooManyRepeatedValues => "resource_form.too_many_repeated_values",
                WireError::DuplicateName => "resource_form.duplicate_name",
                _ => "resource_form.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Validates one SPIFFE workload identifier string through
/// [`carozo::SpiffeId::parse`].
fn check_spiffe_id_attack(raw: &str) -> Vec<persica_testkit::check::Failure> {
    use carozo::{SpiffeId, SpiffeIdError};
    use persica_testkit::check::Failure;

    match SpiffeId::parse(raw) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                SpiffeIdError::InvalidTrustDomain => "spiffe_id.invalid_trust_domain",
                SpiffeIdError::InvalidPath => "spiffe_id.invalid_path",
                SpiffeIdError::InvalidScheme => "spiffe_id.invalid_scheme",
                _ => "spiffe_id.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Validates one RFC 8705 `x5t#S256` thumbprint string through
/// [`carozo::CertThumbprint::parse`].
fn check_cert_thumbprint_attack(raw: &str) -> Vec<persica_testkit::check::Failure> {
    use carozo::{CertThumbprint, CertThumbprintError};
    use persica_testkit::check::Failure;

    match CertThumbprint::parse(raw) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                CertThumbprintError::Malformed => "cert_thumbprint.malformed",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

/// Expected metadata URL used to evaluate committed CIMD corpus documents.
const CIMD_CORPUS_URL: &str = "https://agent.corpus.example/oauth/client.json";

/// Builds the [`carozo::CimdPolicy`] shared by CIMD corpus validation and
/// baseline verification.
fn corpus_cimd_policy() -> carozo::CimdPolicy {
    carozo::CimdPolicy::new(
        carozo::Audience::parse(&["https://mcp.example.test"]).expect("valid audience"),
        carozo::Scope::parse("openid mcp:read").expect("valid scope"),
    )
}

/// Validates one Client ID Metadata Document JSON payload through
/// [`carozo::parse_metadata_document`].
fn check_cimd_document_attack(raw: &str) -> Vec<persica_testkit::check::Failure> {
    use carozo::{CimdRejectionReason, ClientMetadataUrl, Timestamp, parse_metadata_document};
    use persica_testkit::check::Failure;

    let expected_url = ClientMetadataUrl::parse(CIMD_CORPUS_URL).expect("valid corpus CIMD URL");
    let policy = corpus_cimd_policy();
    let now = Timestamp::from_millis(CORPUS_NOW_MS);

    match parse_metadata_document(&expected_url, raw.as_bytes(), &policy, now) {
        Ok(_) => Vec::new(),
        Err(reason) => {
            let rule = match reason {
                CimdRejectionReason::ForbiddenSecret => "cimd.forbidden_secret",
                CimdRejectionReason::ClientIdMismatch => "cimd.client_id_mismatch",
                CimdRejectionReason::UnsupportedAuthMethod => "cimd.unsupported_auth_method",
                CimdRejectionReason::PolicyViolation => "cimd.policy_violation",
                CimdRejectionReason::MalformedDocument => "cimd.malformed_document",
                _ => "cimd.other",
            };
            vec![Failure::new(rule, reason.as_str())]
        }
    }
}

/// Validates one RFC 9396 `authorization_details` JSON payload through
/// [`carozo::AuthorizationDetails::parse_json`].
fn check_authorization_details_attack(raw: &str) -> Vec<persica_testkit::check::Failure> {
    use carozo::{AuthorizationDetails, AuthorizationDetailsError};
    use persica_testkit::check::Failure;

    match AuthorizationDetails::parse_json(raw) {
        Ok(_) => Vec::new(),
        Err(err) => {
            let rule = match err {
                AuthorizationDetailsError::TooDeep => "authorization_details.too_deep",
                AuthorizationDetailsError::DuplicateKey => "authorization_details.duplicate_key",
                AuthorizationDetailsError::TooLarge => "authorization_details.too_large",
                AuthorizationDetailsError::MalformedJson => "authorization_details.malformed",
                _ => "authorization_details.other",
            };
            vec![Failure::new(rule, err.to_string())]
        }
    }
}

#[test]
fn the_checker_refuses_every_corpus_file_with_the_named_rule() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let key_set = published_key_set();
    let core_keys = corpus_core_keys();
    let client_keys = corpus_client_keys();
    let dpop_jkt = corpus_dpop_legitimate_jkt();
    let (ext_issuer, ext_keys) = corpus_external_issuer_and_keys();
    let expected = Expected {
        issuer: ISSUER,
        audience: AUDIENCE,
        scope: SCOPE,
        client_id: CLIENT_ID,
        lifetime_seconds: LIFETIME_SECONDS,
        now: None,
        subject: None,
    };
    let listed: BTreeSet<&str> = CASES.iter().map(|case| case.file).collect();
    let present: BTreeSet<String> = fs::read_dir(&directory)
        .expect("the corpus directory is readable")
        .map(|entry| entry.expect("the directory entry is readable"))
        // The corpus holds one subdirectory of startup configurations, which
        // are not documents, so only a top-level file is a document entry.
        .filter(|entry| entry.path().is_file())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        // A hidden file is not a corpus entry, so an editor state file cannot
        // fail the comparison.
        .filter(|name| !name.starts_with('.'))
        .collect();
    let present_names: BTreeSet<&str> = present.iter().map(String::as_str).collect();
    assert_eq!(
        listed, present_names,
        "every corpus file appears in the case table and every case names a file"
    );

    for case in CASES {
        let path = directory.join(case.file);
        let text = fs::read_to_string(&path).expect("the corpus file is readable");
        let failures = match case.kind {
            Kind::Cbor => check_cbor_attack(&decode_hex(&text)),
            Kind::CoseKey => check_cose_attack(&decode_hex(&text)),
            Kind::ClientJwks => check_client_jwks_attack(&text),
            Kind::ClientAssertion => check_client_assertion_attack(text.trim(), &client_keys),
            Kind::DpopProof(target) => check_dpop_proof_attack(text.trim(), target, &dpop_jkt),
            Kind::ExternalJwks => check_external_jwks_attack(&text),
            Kind::ExternalAssertion => {
                check_external_assertion_attack(text.trim(), &ext_issuer, &ext_keys)
            }
            Kind::ResourceUri => check_resource_uri_attack(text.trim()),
            Kind::ResourceForm => check_resource_form_attack(text.trim()),
            Kind::SpiffeId => check_spiffe_id_attack(text.trim()),
            Kind::CertThumbprint => check_cert_thumbprint_attack(text.trim()),
            Kind::CimdDocument => check_cimd_document_attack(&text),
            Kind::AuthorizationDetails => check_authorization_details_attack(&text),
            _ => {
                let value: Value = serde_json::from_str(&text).unwrap_or_else(|error| {
                    panic!("the corpus file {} is not valid JSON: {error}", case.file)
                });
                match case.kind {
                    Kind::Metadata => check_metadata(&value, ISSUER),
                    Kind::KeySet => check_key_set(&value, ALGORITHMS),
                    Kind::OkpKeySet => check_okp_key_set(&value),
                    Kind::Token => {
                        let compact = value.as_str().unwrap_or_else(|| {
                            panic!("the corpus file {} does not hold a JSON string", case.file)
                        });
                        token::check_token(compact, &expected, &key_set)
                            .into_iter()
                            .flat_map(|assertion| assertion.failures().to_vec())
                            .collect()
                    }
                    Kind::IdToken => {
                        let compact = value.as_str().unwrap_or_else(|| {
                            panic!("the corpus file {} does not hold a JSON string", case.file)
                        });
                        check_id_token_attack(compact, &core_keys)
                    }
                    Kind::WebAuthnAssertion => check_webauthn_assertion_attack(&value),
                    Kind::WebAuthnClonedAssertion => check_webauthn_cloned_assertion_attack(&value),
                    Kind::WebAuthnRegistration => check_webauthn_registration_attack(&value),
                    Kind::ActorChain => check_actor_chain_attack(&value),
                    Kind::Cbor
                    | Kind::CoseKey
                    | Kind::ClientJwks
                    | Kind::ClientAssertion
                    | Kind::DpopProof(_)
                    | Kind::ExternalJwks
                    | Kind::ExternalAssertion
                    | Kind::ResourceUri
                    | Kind::ResourceForm
                    | Kind::SpiffeId
                    | Kind::CertThumbprint
                    | Kind::CimdDocument
                    | Kind::AuthorizationDetails => unreachable!(),
                }
            }
        };
        assert!(
            failures.iter().any(|failure| failure.rule() == case.rule),
            "the corpus file {} represents {}, so the checker must report {}; it reported {:?}",
            case.file,
            case.attack,
            case.rule,
            failures
                .iter()
                .map(|failure| failure.rule())
                .collect::<Vec<_>>()
        );
        // Every document in the corpus is a document that a reachable server
        // could publish, so the scheme rule fails only for the file whose attack
        // is the scheme itself. A fixture that drifted back to `http` fails here
        // rather than passing on the rule that its case names.
        if case.rule != METADATA_ISSUER_SCHEME {
            assert!(
                !failures
                    .iter()
                    .any(|failure| failure.rule() == METADATA_ISSUER_SCHEME),
                "the corpus file {} carries a cleartext issuer, so the scheme change is the \
                 only attack that it holds",
                case.file
            );
        }
    }
}

/// Stub `ClientLookup` holding one confidential resource server authorized
/// for `https://api.example.test`.
struct CorpusClients(carozo::Client);

impl carozo::ClientLookup for CorpusClients {
    fn find(&self, id: carozo::ClientId) -> carozo::PortFuture<'_, Option<carozo::Client>> {
        let matched =
            (*self.0.id() == carozo::ClientIdentifier::Registered(id)).then(|| self.0.clone());
        Box::pin(async move { Ok(matched) })
    }
}

/// Stub `KeyDirectory` publishing the committed development fixture key.
struct CorpusKeys(carozo::PublicKeySet);

impl carozo::KeyDirectory for CorpusKeys {
    fn keys(&self) -> carozo::PortFuture<'_, carozo::PublicKeySet> {
        let set = self.0.clone();
        Box::pin(async move { Ok(set) })
    }
}

/// Worst-case stub `Grants` and `ReplayStore` whose `resolve` always reports
/// an active access token record, proving that `carozo`'s JWT verification
/// and audience checks reject every corpus attack even when storage claims the
/// grant is live.
struct AlwaysActiveGrants(carozo::TokenRecord);

impl carozo::Grants for AlwaysActiveGrants {
    fn create(&self, _grant: carozo::Grant) -> carozo::PortFuture<'_, carozo::Creation> {
        Box::pin(async { Ok(carozo::Creation::Created) })
    }

    fn redeem(&self, _code: carozo::CodeHash) -> carozo::PortFuture<'_, carozo::Redemption> {
        Box::pin(async { Ok(carozo::Redemption::Unknown) })
    }

    fn issue(
        &self,
        _grant: carozo::GrantId,
        _tokens: carozo::IssuedTokens,
    ) -> carozo::PortFuture<'_, carozo::Issuance> {
        Box::pin(async { Ok(carozo::Issuance::Issued) })
    }

    fn rotate(
        &self,
        _request: carozo::RotationRequest,
    ) -> carozo::PortFuture<'_, carozo::Rotation> {
        Box::pin(async { Ok(carozo::Rotation::Unknown) })
    }

    fn resolve(&self, _token: carozo::TokenHash) -> carozo::PortFuture<'_, carozo::TokenLookup> {
        let record = self.0.clone();
        Box::pin(async move { Ok(carozo::TokenLookup::Active(record)) })
    }

    fn revoke(&self, _grant: carozo::GrantId) -> carozo::PortFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn revoke_by_client(&self, _client: carozo::ClientIdentifier) -> carozo::PortFuture<'_, u64> {
        Box::pin(async { Ok(0) })
    }

    fn revoke_by_principal(&self, _principal: carozo::PrincipalId) -> carozo::PortFuture<'_, u64> {
        Box::pin(async { Ok(0) })
    }

    fn issue_client_token(
        &self,
        _grant: carozo::ClientTokenGrant,
    ) -> carozo::PortFuture<'_, carozo::Creation> {
        Box::pin(async { Ok(carozo::Creation::Created) })
    }
}

impl carozo::ReplayStore for AlwaysActiveGrants {
    fn consume_replay_jti(
        &self,
        _kind: carozo::ReplayJtiKind,
        _digest: carozo::ReplayJtiHash,
        _now: carozo::Timestamp,
        _expires_at: carozo::Timestamp,
    ) -> carozo::PortFuture<'_, carozo::ReplayOutcome> {
        Box::pin(async { Ok(carozo::ReplayOutcome::Accepted) })
    }
}

#[tokio::test]
async fn introspection_reports_inactive_for_every_token_corpus_attack() {
    use base64::engine::general_purpose::STANDARD;

    let pem_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/keys/es256-fixture.pem");
    let pem = fs::read_to_string(pem_path).expect("the committed fixture key is readable");
    let signing_key = carozo_crypto::Es256SigningKey::from_pkcs8_pem(&pem)
        .expect("the committed fixture key parses");
    let (x, y) = signing_key.public_key().coordinates();
    let keys = CorpusKeys(
        carozo::PublicKeySet::new(vec![
            carozo::PublicKey::es256(carozo::KeyId::parse(KEY_ID).expect("valid key id"), x, y)
                .expect("on-curve fixture key"),
        ])
        .expect("non-empty key set"),
    );

    let secret = "corpus-introspect-secret-value";
    let api_audience = carozo::Audience::parse(AUDIENCE).expect("valid audience");
    let scope = carozo::Scope::parse(SCOPE).expect("valid scope");
    let redirects =
        carozo::RegisteredRedirects::new(carozo::ClientType::Web, &["https://rs.example/cb"])
            .expect("valid redirect");
    let mut rs_spec = carozo::ClientSpec::interactive(
        carozo::ClientId::parse("corpus-rs").expect("valid client id"),
        redirects,
        scope.clone(),
        api_audience.clone(),
    );
    rs_spec.auth = carozo::ClientAuth::SecretBasic(carozo::ClientSecretHash::from_secret_bytes(
        secret.as_bytes(),
    ));
    rs_spec.introspect_audiences = Some(api_audience.clone());
    let rs_client = carozo::Client::build(rs_spec).expect("valid resource server client");
    let clients = CorpusClients(rs_client);

    // Timestamp inside the corpus tokens' [iat, exp) window so rejections prove
    // cryptographic/format/audience checks rather than simple expiry.
    let iat = carozo::Timestamp::from_millis(1_763_856_000_000);
    let now = carozo::Timestamp::from_millis(1_763_856_050_000);
    let exp = carozo::Timestamp::from_millis(1_763_856_300_000);
    let consent = carozo::Consent::new(
        carozo::ClientIdentifier::Registered(
            carozo::ClientId::parse(CLIENT_ID).expect("valid client id"),
        ),
        carozo::PrincipalId::parse("demo").expect("valid principal id"),
        carozo::GrantedPermissions::from_scope(scope).expect("non-empty scope"),
        api_audience,
    );
    let grants = AlwaysActiveGrants(carozo::TokenRecord::for_principal(
        carozo::GrantId::from_bytes([7u8; carozo::IDENTIFIER_LENGTH]),
        consent,
        carozo::TokenKind::Access,
        iat,
        exp,
    ));

    let issuer = carozo::Issuer::parse(ISSUER).expect("valid issuer");
    let client_metadata = persica_testkit::memory::MemoryClientMetadataResolver::disabled();
    let auth_header = format!("Basic {}", STANDARD.encode(format!("corpus-rs:{secret}")));
    let caps = carozo::TokenValidationCaps {
        now,
        issuer: &issuer,
        clients: &clients,
        client_metadata: &client_metadata,
        grants: &grants,
        replay: &grants,
        keys: &keys,
        presented_cert: None,
    };

    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    for case in CASES.iter().filter(|case| case.kind == Kind::Token) {
        let text = fs::read_to_string(directory.join(case.file)).expect("corpus file readable");
        let value: Value = serde_json::from_str(&text).expect("corpus file is JSON");
        let compact = value.as_str().expect("token corpus entry is a JSON string");
        let body = format!("token={compact}&token_type_hint=access_token");

        let decision = carozo::introspect(&caps, Some(&auth_header), &body)
            .await
            .expect("introspection returns no infrastructure fault");
        if case.file == "token-oversized.json" {
            assert!(
                matches!(
                    decision.outcome,
                    carozo::Outcome::Granted(carozo::IntrospectionResponse::Inactive)
                ),
                "expected Inactive for oversized-segment token inside MAX_VALUE_LENGTH, got {:?}",
                decision.outcome
            );
            assert_eq!(
                carozo::VerifiedAccessToken::verify(compact, &issuer, &keys.0, now),
                Err(carozo::TokenVerificationError::Malformed)
            );
        } else {
            match decision.outcome {
                carozo::Outcome::Granted(carozo::IntrospectionResponse::Inactive) => {}
                other => panic!(
                    "expected Inactive for corpus attack {} ({}), got {other:?}",
                    case.file, case.attack
                ),
            }
        }
    }

    // A token form value past MAX_VALUE_LENGTH is refused before parsing as InvalidRequest.
    let past_form_limit = format!(
        "token={}&token_type_hint=access_token",
        "a".repeat(carozo::MAX_VALUE_LENGTH + 1)
    );
    let over_form = carozo::introspect(&caps, Some(&auth_header), &past_form_limit)
        .await
        .expect("oversized form body returns no infrastructure fault");
    assert!(
        matches!(
            over_form.outcome,
            carozo::Outcome::Denied(err) if err.code() == carozo::ErrorCode::InvalidRequest
        ),
        "expected InvalidRequest for token form parameter past MAX_VALUE_LENGTH, got {:?}",
        over_form.outcome
    );
}

#[test]
fn differential_id_token_verification_agrees_with_openidconnect_4_1() {
    use std::str::FromStr as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    use openidconnect::core::{
        CoreIdToken, CoreIdTokenVerifier, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
    };
    use openidconnect::{AccessToken, ClientId as OidcClientId, IssuerUrl, Nonce as OidcNonce};

    let pem_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/keys/es256-fixture.pem");
    let pem = fs::read_to_string(pem_path).expect("fixture key readable");
    let signing = carozo_crypto::Es256SigningKey::from_pkcs8_pem(&pem).expect("fixture key parses");
    let (x, y) = signing.public_key().coordinates();

    let core_keys = carozo::PublicKeySet::single(
        carozo::PublicKey::es256(carozo::KeyId::parse(KEY_ID).unwrap(), x, y)
            .expect("on-curve fixture key"),
    );
    let oidc_jwks: CoreJsonWebKeySet =
        serde_json::from_str(&core_keys.to_jwks_json()).expect("openidconnect parses JWKS");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after epoch")
        .as_secs() as i64;
    let iat = now_secs - 5;
    let exp = now_secs + 300;
    let nonce_str = "differential-nonce-98765";
    let access_token = "sample-access-token-for-at-hash";
    let at_hash = carozo::compute_at_hash(carozo::Algorithm::Es256, access_token);

    let header =
        URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"ES256","typ":"JWT","kid":"{KEY_ID}"}}"#));
    let payload = URL_SAFE_NO_PAD.encode(format!(
        r#"{{"iss":"{ISSUER}","sub":"demo","aud":"{CLIENT_ID}","iat":{iat},"exp":{exp},"auth_time":{iat},"nonce":"{nonce_str}","at_hash":"{at_hash}"}}"#
    ));
    let signing_input = format!("{header}.{payload}");
    let sig = URL_SAFE_NO_PAD.encode(signing.sign(signing_input.as_bytes()));
    let compact = format!("{signing_input}.{sig}");

    let core_issuer = carozo::Issuer::parse(ISSUER).unwrap();
    let core_client =
        carozo::ClientIdentifier::Registered(carozo::ClientId::parse(CLIENT_ID).unwrap());
    let core_nonce = carozo::Nonce::parse(nonce_str).unwrap();
    let core_now = carozo::Timestamp::from_millis(now_secs * 1_000);

    // 1. Both carozo and openidconnect 4.1.0 accept the valid ES256 ID token.
    let core_witness = carozo::VerifiedIdToken::verify(
        &compact,
        &core_issuer,
        &core_client,
        &core_keys,
        core_now,
        Some(&core_nonce),
        Some(access_token),
    )
    .expect("carozo accepts valid ES256 ID token");
    assert_eq!(core_witness.subject().as_str(), "demo");
    assert_eq!(core_witness.nonce(), Some(&core_nonce));

    let oidc_verifier = CoreIdTokenVerifier::new_public_client(
        OidcClientId::new(CLIENT_ID.to_owned()),
        IssuerUrl::new(ISSUER.to_owned()).unwrap(),
        oidc_jwks,
    )
    .set_allowed_algs(vec![CoreJwsSigningAlgorithm::EcdsaP256Sha256]);
    let oidc_token = CoreIdToken::from_str(&compact).expect("openidconnect parses ID token");
    let oidc_claims = oidc_token
        .claims(&oidc_verifier, &OidcNonce::new(nonce_str.to_owned()))
        .expect("openidconnect validates signature, iss, aud, exp, and nonce");
    assert_eq!(oidc_claims.subject().as_str(), "demo");
    let expected_at_hash = oidc_claims
        .access_token_hash()
        .expect("openidconnect sees at_hash");
    let sig_alg = oidc_token
        .signing_alg()
        .expect("openidconnect sees signing alg");
    let verified_at_hash = oidc_token
        .signing_key(&oidc_verifier)
        .expect("signing key resolves");
    let computed = openidconnect::AccessTokenHash::from_token(
        &AccessToken::new(access_token.to_owned()),
        sig_alg,
        verified_at_hash,
    )
    .expect("openidconnect computes at_hash");
    assert_eq!(expected_at_hash, &computed);

    // 2. Both reject a mismatched nonce.
    let wrong_nonce = carozo::Nonce::parse("wrong-nonce").unwrap();
    assert_eq!(
        carozo::VerifiedIdToken::verify(
            &compact,
            &core_issuer,
            &core_client,
            &core_keys,
            core_now,
            Some(&wrong_nonce),
            Some(access_token),
        ),
        Err(carozo::TokenVerificationError::NonceMismatch)
    );
    assert!(
        oidc_token
            .claims(&oidc_verifier, &OidcNonce::new("wrong-nonce".to_owned()))
            .is_err()
    );

    // 3. Both reject an expired ID token, while VerifiedIdTokenHint accepts it.
    let expired_payload = URL_SAFE_NO_PAD.encode(format!(
        r#"{{"iss":"{ISSUER}","sub":"demo","aud":"{CLIENT_ID}","iat":{},"exp":{},"nonce":"{nonce_str}"}}"#,
        now_secs - 600,
        now_secs - 300
    ));
    let expired_input = format!("{header}.{expired_payload}");
    let expired_sig = URL_SAFE_NO_PAD.encode(signing.sign(expired_input.as_bytes()));
    let expired_compact = format!("{expired_input}.{expired_sig}");
    assert_eq!(
        carozo::VerifiedIdToken::verify(
            &expired_compact,
            &core_issuer,
            &core_client,
            &core_keys,
            core_now,
            Some(&core_nonce),
            None,
        ),
        Err(carozo::TokenVerificationError::Expired)
    );
    let expired_oidc = CoreIdToken::from_str(&expired_compact).unwrap();
    assert!(
        expired_oidc
            .claims(&oidc_verifier, &OidcNonce::new(nonce_str.to_owned()))
            .is_err()
    );
    let hint = carozo::VerifiedIdTokenHint::verify(&expired_compact, &core_issuer, &core_keys)
        .expect("logout hint accepts expired OP-issued ID token");
    assert_eq!(hint.subject().as_str(), "demo");
}

#[tokio::test]
async fn webauthn_cloned_sign_count_corpus_triggers_passkey_cloned_in_finish_authentication() {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use carozo::{
        AdmissionRequest, AttemptLimiter, Attempts, AuditEvent, ChallengeId, ChallengeStore,
        ClientId, ClientIdentifier, Creation, Deletion, Entropy, Issuer, Lifetime, ParkedHandle,
        ParkedRequest, ParkedSignInStatus, PasskeyCredential, PasskeyCredentialId, PasskeyStore,
        PendingChallenge, Policy, PolicyLifetimes, PortFuture, Principal, PrincipalId,
        PrincipalLookup, PrincipalName, RandomSource, Recognized, RegisteredRedirects, Retrieved,
        Scope, SessionHash, Sessions, SignCountOutcome, Timestamp, Unavailable, WebAuthnAuthCaps,
        WebAuthnAuthFinishInput, WebAuthnAuthFinishOutcome, finish_authentication,
    };

    struct ClonedCorpusPrincipals {
        principal: Principal,
        passkey: Mutex<PasskeyCredential>,
    }

    impl PrincipalLookup for ClonedCorpusPrincipals {
        fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
            let found = (self.principal.name() == &name).then(|| self.principal.clone());
            Box::pin(async move { Ok(found) })
        }

        fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
            let found = (self.principal.id() == &id).then(|| self.principal.clone());
            Box::pin(async move { Ok(found) })
        }
    }

    impl PasskeyStore for ClonedCorpusPrincipals {
        fn register_passkey(&self, _: PasskeyCredential) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Duplicate) })
        }

        fn find_passkey(
            &self,
            credential_id: PasskeyCredentialId,
        ) -> PortFuture<'_, Option<PasskeyCredential>> {
            let guard = self.passkey.lock().expect("lock poisoned");
            let found = (*guard.credential_id() == credential_id).then(|| guard.clone());
            Box::pin(async move { Ok(found) })
        }

        fn list_passkeys(&self, _: PrincipalId) -> PortFuture<'_, Vec<PasskeyCredential>> {
            let guard = self.passkey.lock().expect("lock poisoned");
            let list = vec![guard.clone()];
            Box::pin(async move { Ok(list) })
        }

        fn update_passkey_sign_count(
            &self,
            credential_id: PasskeyCredentialId,
            new_sign_count: u32,
            used_at: Timestamp,
        ) -> PortFuture<'_, SignCountOutcome> {
            let mut guard = self.passkey.lock().expect("lock poisoned");
            let outcome = if *guard.credential_id() != credential_id {
                SignCountOutcome::Unknown
            } else if guard.sign_count() == 0 && new_sign_count == 0 {
                *guard = PasskeyCredential::new(
                    guard.credential_id().clone(),
                    guard.principal_id().clone(),
                    *guard.public_key(),
                    0,
                    guard.created_at(),
                    Some(used_at),
                    guard.label(),
                )
                .expect("valid credential");
                SignCountOutcome::Updated
            } else if new_sign_count > guard.sign_count() {
                *guard = PasskeyCredential::new(
                    guard.credential_id().clone(),
                    guard.principal_id().clone(),
                    *guard.public_key(),
                    new_sign_count,
                    guard.created_at(),
                    Some(used_at),
                    guard.label(),
                )
                .expect("valid credential");
                SignCountOutcome::Updated
            } else {
                SignCountOutcome::Cloned
            };
            Box::pin(async move { Ok(outcome) })
        }

        fn delete_passkey(
            &self,
            _: PrincipalId,
            _: PasskeyCredentialId,
        ) -> PortFuture<'_, Deletion> {
            Box::pin(async { Ok(Deletion::Unknown) })
        }
    }

    struct ClonedCorpusSessions {
        parked: Mutex<HashMap<ParkedHandle, ParkedRequest>>,
        challenges: Mutex<HashMap<ChallengeId, PendingChallenge>>,
    }

    impl Sessions for ClonedCorpusSessions {
        fn park(
            &self,
            handle: ParkedHandle,
            request: ParkedRequest,
            _: Timestamp,
            _: Timestamp,
        ) -> PortFuture<'_, Creation> {
            self.parked.lock().expect("lock").insert(handle, request);
            Box::pin(async { Ok(Creation::Created) })
        }

        fn parked_sign_in_requirements(
            &self,
            handle: ParkedHandle,
            _: Timestamp,
        ) -> PortFuture<'_, ParkedSignInStatus> {
            Box::pin(async move {
                let map = self.parked.lock().expect("lock");
                let status = match map.get(&handle) {
                    Some(request) if request.step() == &carozo::ParkedStep::AwaitingSignIn => {
                        ParkedSignInStatus::Awaiting {
                            required_acr: request.required_acr(),
                        }
                    }
                    _ => ParkedSignInStatus::Absent,
                };
                Ok(status)
            })
        }

        fn parked_consent(
            &self,
            handle: ParkedHandle,
            _: Timestamp,
        ) -> PortFuture<'_, Option<ParkedRequest>> {
            Box::pin(async move {
                let map = self.parked.lock().expect("lock");
                let found = match map.get(&handle) {
                    Some(request)
                        if matches!(request.step(), carozo::ParkedStep::AwaitingConsent { .. }) =>
                    {
                        Some(request.clone())
                    }
                    _ => None,
                };
                Ok(found)
            })
        }

        fn lookup(&self, _: SessionHash, _: Timestamp) -> PortFuture<'_, Recognized> {
            Box::pin(async { Ok(Recognized::Unknown) })
        }

        fn admit(&self, request: AdmissionRequest) -> PortFuture<'_, Retrieved> {
            let mut map = self.parked.lock().expect("lock");
            let Some(parked) = map.remove(&request.handle) else {
                return Box::pin(async { Ok(Retrieved::Unknown) });
            };
            let advanced = parked.awaiting_consent(
                request.principal,
                carozo::AuthContext::new(request.now, request.auth_strength),
            );
            map.insert(request.next_handle, advanced.clone());
            Box::pin(async move { Ok(Retrieved::Found(advanced)) })
        }

        fn consume(&self, _: ParkedHandle, _: Timestamp) -> PortFuture<'_, Retrieved> {
            Box::pin(async { Ok(Retrieved::Unknown) })
        }

        fn touch(&self, _: SessionHash, _: Timestamp, _: Timestamp) -> PortFuture<'_, Recognized> {
            Box::pin(async { Ok(Recognized::Unknown) })
        }

        fn destroy(&self, _: SessionHash, _: Timestamp) -> PortFuture<'_, Recognized> {
            Box::pin(async { Ok(Recognized::Unknown) })
        }

        fn destroy_by_principal(&self, _: PrincipalId) -> PortFuture<'_, u64> {
            Box::pin(async { Ok(0) })
        }
    }

    impl ChallengeStore for ClonedCorpusSessions {
        fn store_challenge(
            &self,
            id: ChallengeId,
            challenge: PendingChallenge,
            _: Timestamp,
            _: Timestamp,
        ) -> PortFuture<'_, Creation> {
            self.challenges.lock().expect("lock").insert(id, challenge);
            Box::pin(async { Ok(Creation::Created) })
        }

        fn consume_challenge(
            &self,
            id: ChallengeId,
            _: Timestamp,
        ) -> PortFuture<'_, Option<PendingChallenge>> {
            let found = self.challenges.lock().expect("lock").remove(&id);
            Box::pin(async move { Ok(found) })
        }
    }

    struct AlwaysAdmitAttempts;

    impl AttemptLimiter for AlwaysAdmitAttempts {
        fn attempt(&self, _: PrincipalName, _: Timestamp) -> PortFuture<'_, Attempts> {
            Box::pin(async { Ok(Attempts::Permitted) })
        }

        fn clear(&self, _: PrincipalName) -> PortFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }
    }

    struct CounterRandom(core::sync::atomic::AtomicU8);

    impl RandomSource for CounterRandom {
        fn fill(&self, dst: &mut [u8]) -> Result<(), Unavailable> {
            let next = self
                .0
                .fetch_add(1, core::sync::atomic::Ordering::SeqCst)
                .wrapping_add(1);
            dst.fill(next);
            Ok(())
        }
    }

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus/webauthn-cloned-sign-count.json");
    let text = fs::read_to_string(path).expect("cloned corpus file readable");
    let value: Value = serde_json::from_str(&text).expect("valid json");
    let (webauthn_policy, public_key) = parse_webauthn_fixture_context(&value);
    let cred_id =
        PasskeyCredentialId::parse_base64url(value["credential_id_b64"].as_str().expect("cred id"))
            .expect("valid credential id");
    let initial_sign_count = u32::try_from(
        value["initial_sign_count"]
            .as_u64()
            .expect("initial sign count"),
    )
    .expect("u32");
    let now = Timestamp::from_millis(1_763_856_050_000);
    let principal = Principal::new(
        PrincipalId::parse("demo").expect("valid principal id"),
        PrincipalName::parse("demo").expect("valid principal name"),
    );
    let credential = PasskeyCredential::new(
        cred_id.clone(),
        principal.id().clone(),
        public_key,
        initial_sign_count,
        now,
        None,
        "Corpus Key",
    )
    .expect("valid passkey");
    let principals = ClonedCorpusPrincipals {
        principal,
        passkey: Mutex::new(credential),
    };
    let sessions = ClonedCorpusSessions {
        parked: Mutex::new(HashMap::new()),
        challenges: Mutex::new(HashMap::new()),
    };
    let attempts = AlwaysAdmitAttempts;
    let source = CounterRandom(core::sync::atomic::AtomicU8::new(1));
    let entropy = Entropy::new(&source);
    let policy = Policy::new(PolicyLifetimes {
        access_token: Lifetime::from_secs(300).unwrap(),
        refresh_token: Lifetime::from_secs(86_400).unwrap(),
        authorization_code: Lifetime::from_secs(60).unwrap(),
        identifier_token: Lifetime::from_secs(300).unwrap(),
        parked_request: Lifetime::from_secs(300).unwrap(),
        session: Lifetime::from_secs(86_400).unwrap(),
    });

    let redirect = RegisteredRedirects::new(
        carozo::ClientType::Native,
        &["http://127.0.0.1:5173/callback"],
    )
    .unwrap()
    .matches("http://127.0.0.1:5173/callback")
    .unwrap();
    let challenge_pkce =
        carozo::Challenge::parse("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM").unwrap();

    let (ch1, ad1, cd1, sig1) = decode_webauthn_assertion(&value["first"]);
    let (ch2, ad2, cd2, sig2) = decode_webauthn_assertion(&value["second"]);

    let h1 = ParkedHandle::from_bytes([0x10; 16]);
    let h2 = ParkedHandle::from_bytes([0x20; 16]);
    let cid1 = ChallengeId::from_bytes([0x30; 16]);
    let cid2 = ChallengeId::from_bytes([0x40; 16]);

    for (h, cid, ch) in [
        (h1.clone(), cid1.clone(), ch1),
        (h2.clone(), cid2.clone(), ch2),
    ] {
        let req = ParkedRequest::new(
            ClientIdentifier::Registered(ClientId::parse(CLIENT_ID).unwrap()),
            carozo::GrantedPermissions::from_scope(Scope::parse("openid").unwrap()).unwrap(),
            challenge_pkce.clone(),
            redirect.clone(),
            None,
        );
        sessions.park(h.clone(), req, now, now).await.unwrap();
        sessions
            .store_challenge(
                cid,
                PendingChallenge::WebAuthnAuthentication {
                    parked_handle: h,
                    challenge: ch,
                },
                now,
                now,
            )
            .await
            .unwrap();
    }

    let issuer = Issuer::parse(ISSUER).expect("valid issuer");
    let caps = WebAuthnAuthCaps {
        now,
        issuer: &issuer,
        policy: &policy,
        webauthn: &webauthn_policy,
        principals: &principals,
        passkeys: &principals,
        sessions: &sessions,
        challenges: &sessions,
        attempts: &attempts,
        entropy,
    };

    let first_decision = finish_authentication(
        &caps,
        WebAuthnAuthFinishInput {
            challenge_id: cid1,
            credential_id: cred_id.clone(),
            authenticator_data: ad1,
            client_data_json: cd1,
            signature: sig1,
        },
    )
    .await
    .expect("first assertion finishes without fault");
    assert!(
        matches!(
            first_decision.outcome,
            carozo::Outcome::Granted(WebAuthnAuthFinishOutcome::Consent(_))
        ),
        "first assertion with advancing sign_count must admit"
    );

    let second_decision = finish_authentication(
        &caps,
        WebAuthnAuthFinishInput {
            challenge_id: cid2,
            credential_id: cred_id,
            authenticator_data: ad2,
            client_data_json: cd2,
            signature: sig2,
        },
    )
    .await
    .expect("second assertion finishes without fault");
    assert_eq!(
        second_decision.outcome,
        carozo::Outcome::Granted(WebAuthnAuthFinishOutcome::Refused),
        "cloned sign_count must be refused"
    );
    assert!(
        second_decision
            .audit
            .events()
            .iter()
            .any(|event| matches!(event, AuditEvent::PasskeyCloned { .. })),
        "cloned sign_count must emit AuditEvent::PasskeyCloned"
    );
}

/// Signs a compact ES256 JWS from serialized JSON header and payload values.
fn sign_es256_compact(
    key: &carozo_crypto::Es256SigningKey,
    header: &Value,
    payload: &Value,
) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header json"));
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("payload json"));
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = URL_SAFE_NO_PAD.encode(key.sign(signing_input.as_bytes()));
    format!("{signing_input}.{signature}")
}

/// Signs a compact Ed25519 JWS from serialized JSON header and payload values.
fn sign_ed25519_compact(
    key: &carozo_crypto::Ed25519SigningKey,
    header: &Value,
    payload: &Value,
) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).expect("header json"));
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).expect("payload json"));
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = URL_SAFE_NO_PAD.encode(key.sign(signing_input.as_bytes()));
    format!("{signing_input}.{signature}")
}

#[test]
fn service_and_dpop_corpus_baselines_verify_before_attack_injection() {
    use carozo::{
        ClientId, ClientPublicKeySet, DpopHttpMethod, DpopNonceKey, DpopVerificationContext,
        DpopVerificationError, Issuer, Lifetime, Timestamp, VerifiedClientAssertion,
        VerifiedDpopProof, compute_ath,
    };

    let client_es256 = carozo_crypto::Es256SigningKey::from_scalar([0x31; 32]).unwrap();
    let client_ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x32; 32]);
    let client_keys = corpus_client_keys();
    assert_eq!(
        ClientPublicKeySet::parse_jwks_json(&client_keys.to_jwks_json()),
        Ok(client_keys.clone())
    );

    let client_id =
        carozo::ClientIdentifier::Registered(ClientId::parse(SERVICE_CLIENT_ID).unwrap());
    let issuer = Issuer::parse(SERVICE_ISSUER).unwrap();
    let now = Timestamp::from_millis(CORPUS_NOW_MS);

    let valid_es256_assertion = sign_es256_compact(
        &client_es256,
        &serde_json::json!({
            "alg": "ES256",
            "typ": "client-authentication+jwt",
            "kid": CLIENT_ES256_KID,
        }),
        &serde_json::json!({
            "iss": SERVICE_CLIENT_ID,
            "sub": SERVICE_CLIENT_ID,
            "aud": SERVICE_ISSUER,
            "jti": "ca-baseline-es256",
            "iat": 1_763_856_000_i64,
            "exp": 1_763_856_200_i64,
        }),
    );
    assert!(
        VerifiedClientAssertion::verify(
            &valid_es256_assertion,
            &client_id,
            &issuer,
            &client_keys,
            now
        )
        .is_ok()
    );

    let valid_ed25519_assertion = sign_ed25519_compact(
        &client_ed25519,
        &serde_json::json!({
            "alg": "Ed25519",
            "typ": "client-authentication+jwt",
            "kid": CLIENT_ED25519_KID,
        }),
        &serde_json::json!({
            "iss": SERVICE_CLIENT_ID,
            "sub": SERVICE_CLIENT_ID,
            "aud": SERVICE_ISSUER,
            "jti": "ca-baseline-ed25519",
            "iat": 1_763_856_000_i64,
            "exp": 1_763_856_200_i64,
        }),
    );
    assert!(
        VerifiedClientAssertion::verify(
            &valid_ed25519_assertion,
            &client_id,
            &issuer,
            &client_keys,
            now
        )
        .is_ok()
    );

    let dpop_es256 = carozo_crypto::Es256SigningKey::from_scalar([0x41; 32]).unwrap();
    let (dx, dy) = dpop_es256.public_key().coordinates();
    let dpop_es256_jwk = serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(dx),
        "y": URL_SAFE_NO_PAD.encode(dy),
    });
    let dpop_ed25519 = carozo_crypto::Ed25519SigningKey::from_seed([0x42; 32]);
    let dpop_ed25519_jwk = serde_json::json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "x": URL_SAFE_NO_PAD.encode(dpop_ed25519.public_key().as_bytes()),
    });
    let nonce_key = DpopNonceKey::from_bytes([0x44; 32]);
    let nonce_lifetime = Lifetime::from_secs(120).unwrap();
    let dpop_ctx = DpopVerificationContext {
        issuer: &issuer,
        nonce_key: &nonce_key,
        require_nonce: false,
        nonce_lifetime,
        now,
    };

    let valid_as_es256 = sign_es256_compact(
        &dpop_es256,
        &serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": dpop_es256_jwk}),
        &serde_json::json!({
            "jti": "dpop-baseline-as-es256",
            "htm": "POST",
            "htu": DPOP_TOKEN_ENDPOINT,
            "iat": 1_763_856_050_i64,
        }),
    );
    assert!(
        VerifiedDpopProof::verify_for_as(
            &valid_as_es256,
            DpopHttpMethod::Post,
            DPOP_TOKEN_ENDPOINT,
            &dpop_ctx,
        )
        .is_ok()
    );

    let valid_as_ed25519 = sign_ed25519_compact(
        &dpop_ed25519,
        &serde_json::json!({"typ": "dpop+jwt", "alg": "Ed25519", "jwk": dpop_ed25519_jwk}),
        &serde_json::json!({
            "jti": "dpop-baseline-as-ed25519",
            "htm": "POST",
            "htu": DPOP_TOKEN_ENDPOINT,
            "iat": 1_763_856_050_i64,
        }),
    );
    assert!(
        VerifiedDpopProof::verify_for_as(
            &valid_as_ed25519,
            DpopHttpMethod::Post,
            DPOP_TOKEN_ENDPOINT,
            &dpop_ctx,
        )
        .is_ok()
    );

    // Valid compressed IPv6 normalization baseline: `[::01]` equals `[::1]`.
    let valid_ipv6_as = sign_es256_compact(
        &dpop_es256,
        &serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": dpop_es256_jwk}),
        &serde_json::json!({
            "jti": "dpop-baseline-ipv6",
            "htm": "POST",
            "htu": "https://[::01]/oauth2/token",
            "iat": 1_763_856_050_i64,
        }),
    );
    assert!(
        VerifiedDpopProof::verify_for_as(
            &valid_ipv6_as,
            DpopHttpMethod::Post,
            "https://[::1]/oauth2/token",
            &dpop_ctx,
        )
        .is_ok()
    );

    // The malformed bracketed IPv6 corpus proofs must fail closed even when
    // compared literally against their own malformed htu string.
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let malformed_ipv6 = fs::read_to_string(directory.join("dpop-proof-malformed-ipv6-htu.jwt"))
        .expect("malformed IPv6 DPoP corpus file readable");
    assert_eq!(
        VerifiedDpopProof::verify_for_as(
            malformed_ipv6.trim(),
            DpopHttpMethod::Post,
            "https://[::::::]/oauth2/token",
            &dpop_ctx,
        ),
        Err(DpopVerificationError::UriMismatch)
    );
    let ipv4_bracketed = fs::read_to_string(directory.join("dpop-proof-ipv4-bracketed-htu.jwt"))
        .expect("bracketed IPv4 DPoP corpus file readable");
    assert_eq!(
        VerifiedDpopProof::verify_for_as(
            ipv4_bracketed.trim(),
            DpopHttpMethod::Post,
            "https://[127.0.0.1]/oauth2/token",
            &dpop_ctx,
        ),
        Err(DpopVerificationError::UriMismatch)
    );

    let valid_rs_es256 = sign_es256_compact(
        &dpop_es256,
        &serde_json::json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": dpop_es256_jwk}),
        &serde_json::json!({
            "jti": "dpop-baseline-rs-es256",
            "htm": "GET",
            "htu": DPOP_USERINFO_ENDPOINT,
            "iat": 1_763_856_050_i64,
            "ath": compute_ath(DPOP_CORPUS_ACCESS_TOKEN),
        }),
    );
    let legit_jkt = corpus_dpop_legitimate_jkt();
    assert!(
        VerifiedDpopProof::verify_for_resource(
            &valid_rs_es256,
            DpopHttpMethod::Get,
            DPOP_USERINFO_ENDPOINT,
            DPOP_CORPUS_ACCESS_TOKEN,
            &legit_jkt,
            &dpop_ctx,
        )
        .is_ok()
    );
}

#[test]
fn webauthn_registration_missing_attstmt_baseline_verifies_when_empty_attstmt_is_restored() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let text = fs::read_to_string(directory.join("webauthn-registration-missing-attstmt.json"))
        .expect("WebAuthn registration corpus file readable");
    let value: Value = serde_json::from_str(&text).expect("corpus file is JSON");

    let rp_id = value["rp_id"].as_str().expect("rp_id").to_owned();
    let allowed_origins: Vec<String> = value["allowed_origins"]
        .as_array()
        .expect("allowed_origins")
        .iter()
        .map(|entry| entry.as_str().expect("origin").to_owned())
        .collect();
    let policy = carozo::WebAuthnPolicy::new(rp_id, String::from("Corpus RP"), allowed_origins)
        .expect("valid policy");
    let challenge_bytes: [u8; 32] = URL_SAFE_NO_PAD
        .decode(
            value["expected_challenge_b64"]
                .as_str()
                .expect("expected_challenge_b64"),
        )
        .expect("valid base64url")
        .try_into()
        .expect("32-byte challenge");
    let challenge = carozo::WebAuthnChallenge::from_bytes(challenge_bytes);
    let client_data = URL_SAFE_NO_PAD
        .decode(
            value["client_data_json_b64"]
                .as_str()
                .expect("client_data_json_b64"),
        )
        .expect("valid clientDataJSON");
    let raw_att = URL_SAFE_NO_PAD
        .decode(
            value["attestation_object_b64"]
                .as_str()
                .expect("attestation_object_b64"),
        )
        .expect("valid attestationObject");

    // Without attStmt the registration fails closed with MalformedAttestationObject.
    assert_eq!(
        carozo::verify_registration_response(&raw_att, &client_data, &challenge, &policy),
        Err(carozo::WebAuthnError::MalformedAttestationObject)
    );

    // Adding an empty attStmt map to the exact same CBOR object makes the
    // registration pass, proving that missing attStmt is the sole defect.
    let decoded = carozo::decode_cbor_exact(&raw_att).expect("valid CBOR map");
    let mut entries = decoded.as_map().expect("CBOR map").to_vec();
    entries.push((
        carozo::CborValue::Text(String::from("attStmt")),
        carozo::CborValue::Map(Vec::new()),
    ));
    let repaired =
        carozo::encode_cbor(&carozo::CborValue::Map(entries)).expect("repaired CBOR encodes");
    assert!(
        carozo::verify_registration_response(&repaired, &client_data, &challenge, &policy).is_ok(),
        "restoring an empty attStmt map must allow the baseline registration to verify"
    );
}

#[test]
fn workload_federation_corpus_baselines_verify_before_attack_injection() {
    use carozo::{
        ActorChain, Audience, CertThumbprint, ExternalAlgorithm, ExternalKeySet, Form, Issuer,
        MAX_ACTOR_DEPTH, SpiffeId, Timestamp, VerifiedExternalAssertion,
    };

    let (trusted, ext_keys) = corpus_external_issuer_and_keys();
    let ext_es256 = carozo_crypto::Es256SigningKey::from_scalar([0x61; 32]).expect("valid scalar");
    let as_issuer = Issuer::parse(SERVICE_ISSUER).expect("valid issuer");
    let now = Timestamp::from_millis(CORPUS_NOW_MS);

    // Every committed cross-protocol external assertion corpus file must carry
    // a mathematically valid ES256 signature under the external corpus key so
    // the forbidden `typ` header is proven to be the sole cause of refusal.
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    for file in [
        "external-assertion-typ-at-jwt.jwt",
        "external-assertion-typ-dpop-jwt.jwt",
        "external-assertion-typ-client-auth-jwt.jwt",
        "external-assertion-typ-secevent-jwt.jwt",
    ] {
        let compact = fs::read_to_string(directory.join(file)).expect("corpus JWT readable");
        let compact = compact.trim();
        let parts: Vec<&str> = compact.split('.').collect();
        assert_eq!(parts.len(), 3, "{file} must have 3 compact JWS segments");
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(parts[2])
            .expect("valid base64url signature");
        assert!(
            ext_keys.keys()[0].verify(
                ExternalAlgorithm::Es256,
                signing_input.as_bytes(),
                &sig_bytes
            ),
            "{file} must carry a valid signature so typ denylist is the sole defect"
        );
    }

    // Baseline external assertion with `typ: "JWT"` verifies cleanly.
    let valid_external = sign_es256_compact(
        &ext_es256,
        &serde_json::json!({
            "alg": "ES256",
            "kid": "ext-es256-1",
            "typ": "JWT",
        }),
        &serde_json::json!({
            "aud": SERVICE_ISSUER,
            "exp": 1_763_856_200_i64,
            "iat": 1_763_856_000_i64,
            "iss": "https://idp.external.example",
            "jti": "ext-baseline-ok",
            "sub": "system:serviceaccount:prod:payments",
        }),
    );
    let verified =
        VerifiedExternalAssertion::verify(&valid_external, &trusted, &ext_keys, &as_issuer, now)
            .expect("baseline external assertion verifies");
    assert_eq!(
        verified.subject().as_str(),
        "system:serviceaccount:prod:payments"
    );

    // Baseline external RSA-2048 JWKS (stripping `d` from the private-d attack)
    // parses cleanly.
    let priv_d_text = fs::read_to_string(directory.join("external-jwks-rsa-private-d.json"))
        .expect("external RSA corpus readable");
    let mut jwks_val: Value = serde_json::from_str(&priv_d_text).expect("valid json");
    jwks_val["keys"][0]
        .as_object_mut()
        .expect("jwk object")
        .remove("d");
    let parsed_jwks = ExternalKeySet::parse_jwks_json(&jwks_val.to_string())
        .expect("baseline RSA-2048 external JWKS parses once private d is removed");
    assert_eq!(parsed_jwks.keys().len(), 1);

    // Baseline depth-4 RFC 8693 actor chain (stripping the 5th hop) parses cleanly.
    let deep_act_text = fs::read_to_string(directory.join("actor-chain-exceeds-depth.json"))
        .expect("actor chain corpus readable");
    let deep_act: Value = serde_json::from_str(&deep_act_text).expect("valid json");
    let valid_depth_4 =
        ActorChain::from_json_value(&deep_act["act"]).expect("depth-4 actor chain parses cleanly");
    assert_eq!(usize::from(valid_depth_4.depth()), MAX_ACTOR_DEPTH);

    // Baseline RFC 8707 resource URI, multi-value form, SPIFFE ID, and
    // x5t#S256 thumbprint parse cleanly.
    assert!(Audience::parse_single("https://api.example.test/v1").is_ok());
    let valid_form = Form::parse_with_multi(
        "grant_type=client_credentials&resource=https%3A%2F%2Fapi.example.test&resource=https%3A%2F%2Fbilling.example.test",
        &["resource", "audience"],
    )
    .expect("valid repeated resource form parses");
    assert_eq!(valid_form.values("resource").len(), 2);
    assert!(SpiffeId::parse("spiffe://prod.example/ns/payments/sa/checkout").is_ok());
    let valid_tp = CertThumbprint::from_der(b"corpus-mtls-client-cert-der").encode();
    assert!(CertThumbprint::parse(&valid_tp).is_ok());
}

#[test]
fn agent_and_mcp_corpus_baselines_verify_before_attack_injection() {
    use carozo::{
        AuthorizationDetails, CimdRejectionReason, ClientAuth, ClientId, ClientIdentifier,
        ClientMetadataUrl, ExternalAlgorithm, ExternalAssertionError, Issuer, Timestamp,
        VerifiedExternalAssertion, VerifiedIdJagAssertion, parse_metadata_document,
    };

    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let now = Timestamp::from_millis(CORPUS_NOW_MS);
    let expected_url = ClientMetadataUrl::parse(CIMD_CORPUS_URL).expect("valid CIMD URL");
    let policy = corpus_cimd_policy();

    // 1. Removing `client_secret` from cimd-forbidden-client-secret.json yields
    //    a valid public CIMD client.
    let secret_doc: Value = serde_json::from_str(
        &fs::read_to_string(directory.join("cimd-forbidden-client-secret.json"))
            .expect("cimd secret corpus readable"),
    )
    .expect("valid json");
    let mut repaired_secret = secret_doc.clone();
    repaired_secret
        .as_object_mut()
        .expect("object")
        .remove("client_secret");
    assert!(
        parse_metadata_document(
            &expected_url,
            repaired_secret.to_string().as_bytes(),
            &policy,
            now,
        )
        .is_ok(),
        "removing client_secret must make cimd-forbidden-client-secret.json valid"
    );

    // 2. Restoring the expected `client_id` in cimd-client-id-mismatch.json
    //    yields a valid CIMD client.
    let mut repaired_mismatch: Value = serde_json::from_str(
        &fs::read_to_string(directory.join("cimd-client-id-mismatch.json"))
            .expect("cimd mismatch corpus readable"),
    )
    .expect("valid json");
    repaired_mismatch["client_id"] = Value::String(CIMD_CORPUS_URL.to_owned());
    assert!(
        parse_metadata_document(
            &expected_url,
            repaired_mismatch.to_string().as_bytes(),
            &policy,
            now,
        )
        .is_ok(),
        "restoring client_id must make cimd-client-id-mismatch.json valid"
    );

    // 3. Replacing `jwks_uri` with inline `jwks` in cimd-jwks-uri-refused.json
    //    yields a valid private_key_jwt CIMD client.
    let mut repaired_jwks_uri: Value = serde_json::from_str(
        &fs::read_to_string(directory.join("cimd-jwks-uri-refused.json"))
            .expect("cimd jwks_uri corpus readable"),
    )
    .expect("valid json");
    let obj = repaired_jwks_uri.as_object_mut().expect("object");
    obj.remove("jwks_uri");
    let inline_jwks: Value =
        serde_json::from_str(&corpus_client_keys().to_jwks_json()).expect("valid client jwks");
    obj.insert(String::from("jwks"), inline_jwks.clone());
    assert!(
        parse_metadata_document(
            &expected_url,
            repaired_jwks_uri.to_string().as_bytes(),
            &policy,
            now,
        )
        .is_ok(),
        "replacing jwks_uri with inline jwks must make cimd-jwks-uri-refused.json valid"
    );

    // 3b. Replacing `client_secret_basic` in cimd-auth-methods-supported-secret.json
    //     with draft-03 `token_endpoint_auth_methods_supported: ["private_key_jwt"]`
    //     and inline `jwks` (omitting legacy `token_endpoint_auth_method`) resolves
    //     strictly to ClientAuth::PrivateKeyJwt and never downgrades to ClientAuth::None.
    let mut repaired_supported: Value = serde_json::from_str(
        &fs::read_to_string(directory.join("cimd-auth-methods-supported-secret.json"))
            .expect("cimd auth methods supported corpus readable"),
    )
    .expect("valid json");
    let supported_obj = repaired_supported.as_object_mut().expect("object");
    assert!(
        !supported_obj.contains_key("token_endpoint_auth_method"),
        "draft-03 fixture must omit legacy token_endpoint_auth_method"
    );
    supported_obj.insert(
        String::from("token_endpoint_auth_methods_supported"),
        serde_json::json!(["private_key_jwt"]),
    );
    supported_obj.insert(String::from("jwks"), inline_jwks);
    let parsed_draft03 = parse_metadata_document(
        &expected_url,
        repaired_supported.to_string().as_bytes(),
        &policy,
        now,
    )
    .expect("draft-03 confidential CIMD document must parse cleanly");
    assert!(
        matches!(parsed_draft03.auth(), ClientAuth::PrivateKeyJwt(_)),
        "draft-03 token_endpoint_auth_methods_supported: [\"private_key_jwt\"] must resolve to PrivateKeyJwt, never ClientAuth::None"
    );
    let public_only_policy = policy.clone().with_allow_private_key_jwt(false);
    assert_eq!(
        parse_metadata_document(
            &expected_url,
            repaired_supported.to_string().as_bytes(),
            &public_only_policy,
            now,
        ),
        Err(CimdRejectionReason::UnsupportedAuthMethod),
        "disallowing private_key_jwt must refuse a draft-03 confidential CIMD document instead of downgrading to ClientAuth::None"
    );

    // 4. id-jag-rejected-as-generic-external.jwt carries a valid ES256 signature
    //    and verifies cleanly under VerifiedIdJagAssertion::verify while failing
    //    VerifiedExternalAssertion::verify strictly with ForbiddenTokenType.
    let (trusted, ext_keys) = corpus_external_issuer_and_keys();
    let as_issuer = Issuer::parse(SERVICE_ISSUER).expect("valid issuer");
    let id_jag = fs::read_to_string(directory.join("id-jag-rejected-as-generic-external.jwt"))
        .expect("id-jag corpus readable");
    let id_jag = id_jag.trim();
    let parts: Vec<&str> = id_jag.split('.').collect();
    assert_eq!(parts.len(), 3, "ID-JAG corpus JWT must have 3 segments");
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(parts[2])
        .expect("valid base64url signature");
    assert!(
        ext_keys.keys()[0].verify(
            ExternalAlgorithm::Es256,
            signing_input.as_bytes(),
            &sig_bytes
        ),
        "ID-JAG corpus JWT must carry a valid ES256 signature"
    );
    assert_eq!(
        VerifiedExternalAssertion::verify(id_jag, &trusted, &ext_keys, &as_issuer, now),
        Err(ExternalAssertionError::ForbiddenTokenType),
        "generic external verifier must refuse oauth-id-jag+jwt with ForbiddenTokenType"
    );
    let verified_id_jag =
        VerifiedIdJagAssertion::verify(id_jag, &trusted, &ext_keys, &as_issuer, now)
            .expect("dedicated ID-JAG verifier must accept the committed ID-JAG corpus token");
    assert_eq!(
        verified_id_jag.subject().as_str(),
        "system:serviceaccount:prod:payments"
    );
    assert_eq!(
        verified_id_jag.client_id(),
        &ClientIdentifier::Registered(ClientId::parse(SERVICE_CLIENT_ID).expect("valid client id"))
    );
    assert_eq!(
        verified_id_jag.resource().as_str(),
        "https://mcp.example.test"
    );

    // 5. Trimming one nesting level from authorization-details-deep-nesting.json
    //    parses cleanly at depth 4.
    let baseline_depth_4 = r#"[{"type":"mcp_tool","locations":["https://mcp.example.test"],"actions":["tools/call"],"nested":{"l1":{"l2":{"l3":"within-depth-4"}}}}]"#;
    let parsed_depth_4 = AuthorizationDetails::parse_json(baseline_depth_4)
        .expect("depth-4 authorization_details must parse cleanly");
    assert!(parsed_depth_4.is_subset_of(&parsed_depth_4));

    // 6. Deduplicating the repeated key from
    //    authorization-details-duplicate-key.json parses cleanly.
    let baseline_unique = r#"[{"type":"mcp_tool","locations":["https://mcp.example.test"],"actions":["tools/call"]}]"#;
    let parsed_unique = AuthorizationDetails::parse_json(baseline_unique)
        .expect("unique-key authorization_details must parse cleanly");
    assert_eq!(parsed_unique.items().len(), 1);
}

#[tokio::test]
async fn rar_omitted_or_empty_fields_reject_injected_values_across_refresh_exchange_and_id_jag() {
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    use base64::engine::general_purpose::STANDARD;
    use carozo::{
        ActiveSigningKey, Algorithm, AllowedGrants, Audience, AuthorizationDetailType,
        AuthorizationDetails, Client, ClientAuth, ClientGrant, ClientId, ClientIdentifier,
        ClientLookup, ClientSecretHash, ClientSpec, ClientTokenGrant, CodeHash, Consent, Creation,
        DelegationPolicy, DpopNonceKey, Entropy, ErrorCode, ExternalAlgorithm,
        ExternalAllowedGrants, ExternalIssuerUrl, ExternalKeyMaterial, ExternalKeySet,
        ExternalKeySource, ExternalPublicKey, ExternalReplayPolicy, FederationCaps, Grant, GrantId,
        GrantedPermissions, Grants, Issuance, IssuedTokens, Issuer, KeyId, Lifetime,
        NonInteractiveGrantKind, Policy, PolicyLifetimes, PortFuture, PrincipalId, ProtocolError,
        PublicKey, PublicKeyMaterial, PublicKeySet, RandomSource, Redemption, ReplayJtiHash,
        ReplayJtiKind, ReplayOutcome, ReplayStore, Rotation, RotationEvaluation, RotationRequest,
        Scope, SubjectMatchRule, Timestamp, TokenCaps, TokenHash, TokenKind, TokenLookup,
        TokenRecord, TokenSubject, TrustedIssuer, TrustedIssuerId, TrustedIssuerSpec, Unavailable,
        exchange, exchange_token, issue_jwt_bearer,
    };
    use carozo_crypto::Es256SigningKey;
    use persica_testkit::memory::{
        MemoryClientMetadataResolver, MemoryExternalKeyDirectory, MemoryKeyDirectory,
        MemoryQuotaLimiter, MemorySigner, MemoryTrustedIssuers,
    };
    use persica_testkit::scan;

    struct StaticClients(HashMap<ClientId, Client>);
    impl ClientLookup for StaticClients {
        fn find(&self, id: ClientId) -> PortFuture<'_, Option<Client>> {
            let found = self.0.get(&id).cloned();
            Box::pin(async move { Ok(found) })
        }
    }

    struct DeterministicSource(Mutex<u8>);
    impl RandomSource for DeterministicSource {
        fn fill(&self, out: &mut [u8]) -> Result<(), Unavailable> {
            let mut guard = self
                .0
                .lock()
                .map_err(|_| Unavailable::new("random_source"))?;
            *guard = guard.wrapping_add(1);
            out.fill(*guard);
            Ok(())
        }
    }

    struct TestGrants {
        tokens: Mutex<HashMap<TokenHash, TokenRecord>>,
        refresh_consents: Mutex<HashMap<TokenHash, (GrantId, Consent, Timestamp)>>,
        replays: Mutex<HashSet<ReplayJtiHash>>,
    }
    impl Grants for TestGrants {
        fn create(&self, _grant: Grant) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Created) })
        }
        fn redeem(&self, _code: CodeHash) -> PortFuture<'_, Redemption> {
            Box::pin(async { Ok(Redemption::Unknown) })
        }
        fn issue(&self, _grant: GrantId, _tokens: IssuedTokens) -> PortFuture<'_, Issuance> {
            Box::pin(async { Ok(Issuance::NotEligible) })
        }
        fn rotate(&self, request: RotationRequest) -> PortFuture<'_, Rotation> {
            let result = self
                .refresh_consents
                .lock()
                .map_err(|_| Unavailable::new("grants"))
                .map(|map| {
                    let Some((grant_id, consent, expires_at)) = map.get(&request.presented())
                    else {
                        return Rotation::Unknown;
                    };
                    match request.evaluate(*grant_id, consent, *expires_at, 0, None) {
                        RotationEvaluation::Denied(denial) => denial,
                        RotationEvaluation::Ready {
                            next_generation, ..
                        } => Rotation::Rotated(carozo::RotatedGrant::new(
                            *grant_id,
                            consent.clone(),
                            next_generation,
                            *expires_at,
                            carozo::AuthContext::new(
                                Timestamp::from_millis(CORPUS_NOW_MS - 10_000),
                                carozo::AuthStrength::PasswordOnly,
                            ),
                        )),
                        RotationEvaluation::GenerationOverflow | _ => Rotation::Unknown,
                    }
                });
            Box::pin(async move { result })
        }
        fn resolve(&self, token: TokenHash) -> PortFuture<'_, TokenLookup> {
            let result = self
                .tokens
                .lock()
                .map_err(|_| Unavailable::new("grants"))
                .map(|map| match map.get(&token) {
                    Some(record) => TokenLookup::Active(record.clone()),
                    None => TokenLookup::Unknown,
                });
            Box::pin(async move { result })
        }
        fn revoke(&self, _grant: GrantId) -> PortFuture<'_, ()> {
            Box::pin(async { Ok(()) })
        }
        fn revoke_by_client(&self, _client: ClientIdentifier) -> PortFuture<'_, u64> {
            Box::pin(async { Ok(0) })
        }
        fn revoke_by_principal(&self, _principal: PrincipalId) -> PortFuture<'_, u64> {
            Box::pin(async { Ok(0) })
        }
        fn issue_client_token(&self, _grant: ClientTokenGrant) -> PortFuture<'_, Creation> {
            Box::pin(async { Ok(Creation::Created) })
        }
    }
    impl ReplayStore for TestGrants {
        fn consume_replay_jti(
            &self,
            _kind: ReplayJtiKind,
            digest: ReplayJtiHash,
            _now: Timestamp,
            _expires_at: Timestamp,
        ) -> PortFuture<'_, ReplayOutcome> {
            let result = self
                .replays
                .lock()
                .map_err(|_| Unavailable::new("replay_store"))
                .map(|mut set| {
                    if set.insert(digest) {
                        ReplayOutcome::Accepted
                    } else {
                        ReplayOutcome::Replayed
                    }
                });
            Box::pin(async move { result })
        }
    }

    let now = Timestamp::from_millis(CORPUS_NOW_MS);
    let now_secs = CORPUS_NOW_MS / 1_000;
    let as_issuer = Issuer::parse(SERVICE_ISSUER).expect("valid issuer");
    let mcp_loc = "https://mcp.example.test/tools";
    let audience = Audience::parse(&[mcp_loc]).expect("valid audience");
    let scope = Scope::parse("mcp:read").expect("valid scope");

    let as_sk = Es256SigningKey::from_scalar([0x71; 32]).expect("valid AS scalar");
    let (ax, ay) = as_sk.public_key().coordinates();
    let as_kid = KeyId::parse("rar-as-k1").expect("valid kid");
    let as_jwks = PublicKeySet::single(PublicKey::es256(as_kid.clone(), ax, ay).expect("key"));

    let idp_sk = Es256SigningKey::from_scalar([0x72; 32]).expect("valid IdP scalar");
    let (ix, iy) = idp_sk.public_key().coordinates();
    let idp_ext_keys = ExternalKeySet::new(vec![
        ExternalPublicKey::new(
            Some(KeyId::parse("rar-idp-k1").expect("kid")),
            Some(ExternalAlgorithm::Es256),
            ExternalKeyMaterial::Native(PublicKeyMaterial::p256(ix, iy).expect("p256")),
            None,
            None,
        )
        .expect("ext key"),
    ])
    .expect("ext key set");
    let trusted_idp = TrustedIssuer::build(TrustedIssuerSpec {
        id: TrustedIssuerId::parse("rar-idp").expect("issuer id"),
        issuer_url: ExternalIssuerUrl::parse("https://rar-idp.example").expect("issuer url"),
        key_source: ExternalKeySource::StaticKeys(idp_ext_keys),
        allowed_algorithms: vec![ExternalAlgorithm::Es256],
        accepted_audiences: vec![],
        allowed_grants: ExternalAllowedGrants::id_jag_only(),
        allowed_scopes: scope.clone(),
        subject_rules: vec![SubjectMatchRule::any()],
        replay_policy: ExternalReplayPolicy::RequireUniqueJti,
        max_token_age: Lifetime::from_millis(300_000),
        enabled: true,
    })
    .expect("trusted idp");

    let client_id = ClientId::parse("rar-inject-client").expect("valid client id");
    let client_ident = ClientIdentifier::Registered(client_id.clone());
    let mut client_spec = ClientSpec::service(
        client_id.clone(),
        scope.clone(),
        audience.clone(),
        ClientAuth::SecretBasic(ClientSecretHash::from_secret_bytes(b"rar-secret")),
    );
    client_spec.allowed_grants = AllowedGrants::from_grants(&[
        ClientGrant::RefreshToken,
        ClientGrant::TokenExchange,
        ClientGrant::JwtBearer,
    ])
    .expect("valid grants");
    client_spec.authorization_details_types =
        vec![AuthorizationDetailType::parse("mcp_tool").expect("valid rar type")];
    client_spec.delegation_policy =
        Some(DelegationPolicy::new(true, Vec::new(), 4, None, None).expect("policy"));
    let client = Client::build(client_spec).expect("valid client");

    let mut client_map = HashMap::new();
    client_map.insert(client_id, client);
    let clients = StaticClients(client_map);

    let minimal_granted =
        AuthorizationDetails::parse_json(r#"[{"type":"mcp_tool"}]"#).expect("valid minimal RAR");
    let empty_arrays_granted = AuthorizationDetails::parse_json(
        r#"[{"type":"mcp_tool","locations":[],"actions":[],"datatypes":[],"privileges":[]}]"#,
    )
    .expect("valid empty-array RAR");

    let alice = PrincipalId::parse("alice").expect("valid principal");
    let grants = TestGrants {
        tokens: Mutex::new(HashMap::new()),
        refresh_consents: Mutex::new(HashMap::new()),
        replays: Mutex::new(HashSet::new()),
    };
    let source = DeterministicSource(Mutex::new(0x40));
    let entropy = Entropy::new(&source);

    let mut refresh_tokens = Vec::new();
    let mut subject_access_tokens = Vec::new();
    for granted in [&minimal_granted, &empty_arrays_granted] {
        let rt = entropy.refresh_token().expect("refresh token");
        let rt_raw = rt.encode().to_string();
        let rt_hash = TokenHash::from_refresh_token(&rt);
        let rt_grant_id = entropy.grant_id().expect("grant id");
        let rt_expires_at = Timestamp::from_millis(CORPUS_NOW_MS + 600_000);
        let rt_consent = Consent::new(
            client_ident.clone(),
            alice.clone(),
            GrantedPermissions::try_new(scope.clone(), Some(granted.clone()))
                .expect("valid permissions"),
            audience.clone(),
        );
        let rt_record = TokenRecord::for_principal(
            rt_grant_id,
            rt_consent.clone(),
            TokenKind::Refresh,
            Timestamp::from_millis(CORPUS_NOW_MS - 10_000),
            rt_expires_at,
        );
        grants
            .tokens
            .lock()
            .expect("lock")
            .insert(rt_hash, rt_record);
        grants
            .refresh_consents
            .lock()
            .expect("lock")
            .insert(rt_hash, (rt_grant_id, rt_consent, rt_expires_at));
        refresh_tokens.push(rt_raw);

        // Mint an active local access_token whose JWT and stored grant both carry `granted`.
        let at_tid = entropy.token_id().expect("token id");
        let at_header =
            URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","typ":"at+jwt","kid":"rar-as-k1"}"#);
        let at_payload = URL_SAFE_NO_PAD.encode(
            serde_json::json!({
                "iss": SERVICE_ISSUER,
                "sub": "alice",
                "client_id": "rar-inject-client",
                "aud": mcp_loc,
                "scope": "mcp:read",
                "authorization_details": granted.to_json_value(),
                "jti": at_tid.to_string(),
                "iat": now_secs - 10,
                "exp": now_secs + 300,
            })
            .to_string(),
        );
        let at_input = format!("{at_header}.{at_payload}");
        let at_sig = URL_SAFE_NO_PAD.encode(as_sk.sign(at_input.as_bytes()));
        let at_compact = format!("{at_input}.{at_sig}");
        let at_record = TokenRecord::for_non_interactive(
            entropy.grant_id().expect("grant id"),
            client_ident.clone(),
            TokenSubject::Principal(alice.clone()),
            NonInteractiveGrantKind::TokenExchange,
            GrantedPermissions::try_new(scope.clone(), Some(granted.clone()))
                .expect("valid permissions"),
            audience.clone(),
            Timestamp::from_millis(CORPUS_NOW_MS - 10_000),
            Timestamp::from_millis(CORPUS_NOW_MS + 300_000),
        );
        grants
            .tokens
            .lock()
            .expect("lock")
            .insert(TokenHash::from_token_id(&at_tid), at_record);
        subject_access_tokens.push(at_compact);
    }

    let policy = Policy::new(PolicyLifetimes {
        access_token: Lifetime::from_millis(300_000),
        refresh_token: Lifetime::from_millis(86_400_000),
        authorization_code: Lifetime::from_millis(60_000),
        identifier_token: Lifetime::from_millis(300_000),
        parked_request: Lifetime::from_millis(300_000),
        session: Lifetime::from_millis(3_600_000),
    });
    let signer = MemorySigner::new(as_kid.clone(), as_sk);
    let active_key = ActiveSigningKey::new(as_kid, Algorithm::Es256);
    let key_dir = MemoryKeyDirectory::new(as_jwks);
    let trusted_issuers = MemoryTrustedIssuers::with_issuers(vec![trusted_idp]);
    let external_keys = MemoryExternalKeyDirectory::new();
    let client_metadata = MemoryClientMetadataResolver::disabled();
    let quota = MemoryQuotaLimiter::new();
    let nonce_key = DpopNonceKey::from_bytes([0x55; 32]);

    let caps = TokenCaps {
        now,
        policy: &policy,
        issuer: &as_issuer,
        clients: &clients,
        client_metadata: &client_metadata,
        grants: &grants,
        replay: &grants,
        signer: &signer,
        key: &active_key,
        federation: FederationCaps {
            keys: &key_dir,
            trusted_issuers: &trusted_issuers,
            external_keys: &external_keys,
        },
        quota: &quota,
        entropy: Entropy::new(&source),
        dpop_nonce_key: &nonce_key,
        dpop_origin: None,
        presented_cert: None,
    };

    let basic = format!("Basic {}", STANDARD.encode("rar-inject-client:rar-secret"));
    let injected_cases = [
        ("actions", r#"[{"type":"mcp_tool","actions":["admin"]}]"#),
        (
            "privileges",
            r#"[{"type":"mcp_tool","privileges":["root"]}]"#,
        ),
        (
            "datatypes",
            r#"[{"type":"mcp_tool","datatypes":["secrets"]}]"#,
        ),
        (
            "locations",
            r#"[{"type":"mcp_tool","locations":["https://mcp.example.test/tools"]}]"#,
        ),
        (
            "identifier",
            r#"[{"type":"mcp_tool","identifier":"vault-0"}]"#,
        ),
    ];

    for (variant_idx, (rt_raw, subject_at)) in refresh_tokens
        .iter()
        .zip(subject_access_tokens.iter())
        .enumerate()
    {
        let granted = if variant_idx == 0 {
            &minimal_granted
        } else {
            &empty_arrays_granted
        };
        for (case_idx, (field, injected_rar)) in injected_cases.iter().enumerate() {
            // 1. Refresh token exchange must refuse injected RAR field.
            let refresh_body = scan::form(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", rt_raw),
                ("authorization_details", injected_rar),
            ]);
            let refresh_decision = exchange(&caps, Some(&basic), None, &refresh_body)
                .await
                .expect("refresh exchange must not fault");
            assert_eq!(
                refresh_decision.outcome.denial().map(ProtocolError::code),
                Some(ErrorCode::InvalidAuthorizationDetails),
                "refresh must refuse injected {field} (variant {variant_idx})"
            );

            // 2. RFC 8693 token exchange must refuse injected RAR field.
            let exchange_body = scan::form(&[
                ("grant_type", carozo::GRANT_TYPE_TOKEN_EXCHANGE),
                ("subject_token", subject_at),
                ("subject_token_type", carozo::TOKEN_TYPE_ACCESS_TOKEN),
                ("authorization_details", injected_rar),
            ]);
            let te_decision = exchange_token(&caps, Some(&basic), None, &exchange_body)
                .await
                .expect("token exchange must not fault");
            assert_eq!(
                te_decision.outcome.denial().map(ProtocolError::code),
                Some(ErrorCode::InvalidAuthorizationDetails),
                "token exchange must refuse injected {field} (variant {variant_idx})"
            );

            // 3. Leg 2 ID-JAG (`jwt-bearer`) must refuse injected RAR field.
            let jti = format!("rar-jag-inject-{variant_idx}-{case_idx}");
            let jag_header = URL_SAFE_NO_PAD
                .encode(br#"{"alg":"ES256","typ":"oauth-id-jag+jwt","kid":"rar-idp-k1"}"#);
            let jag_payload = URL_SAFE_NO_PAD.encode(
                serde_json::json!({
                    "iss": "https://rar-idp.example",
                    "sub": "alice",
                    "aud": SERVICE_ISSUER,
                    "resource": mcp_loc,
                    "client_id": "rar-inject-client",
                    "scope": "mcp:read",
                    "authorization_details": granted.to_json_value(),
                    "jti": jti,
                    "iat": now_secs - 5,
                    "exp": now_secs + 60,
                })
                .to_string(),
            );
            let jag_input = format!("{jag_header}.{jag_payload}");
            let jag_sig = URL_SAFE_NO_PAD.encode(idp_sk.sign(jag_input.as_bytes()));
            let jag_compact = format!("{jag_input}.{jag_sig}");
            let jag_body = scan::form(&[
                ("grant_type", carozo::GRANT_TYPE_JWT_BEARER),
                ("assertion", &jag_compact),
                ("authorization_details", injected_rar),
            ]);
            let jag_decision = issue_jwt_bearer(&caps, Some(&basic), None, &jag_body)
                .await
                .expect("Leg 2 ID-JAG must not fault");
            assert_eq!(
                jag_decision.outcome.denial().map(ProtocolError::code),
                Some(ErrorCode::InvalidAuthorizationDetails),
                "Leg 2 ID-JAG must refuse injected {field} (variant {variant_idx})"
            );
        }
    }
}
