//! Pure RFC 8555 JWS signing, RFC 8737 `TLS-ALPN-01` challenge certificate
//! minting, RFC 2986 PKCS#10 CSR building, RFC 9773 ARI `CertID` derivation,
//! and strict SSRF origin pinning.
//!
//! # Security invariant
//!
//! Every helper in this module operates strictly on in-memory values with zero
//! network or filesystem IO, enabling exhaustive unit and adversarial testing.

use core::str::FromStr as _;
use core::time::Duration;
use std::time::UNIX_EPOCH;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use carozo::{Timestamp, UriError, parse_absolute_uri};
use carozo_crypto::{Es256SigningKey, sha256};
use p256::ecdsa::SigningKey as P256SigningKey;
use p256::pkcs8::{EncodePrivateKey as _, LineEnding};
use p384::ecdsa::SigningKey as P384SigningKey;
use serde_json::{Value, json};
use x509_cert::TbsCertificate;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder as _, CertificateBuilder, Error as BuilderError, RequestBuilder};
use x509_cert::der::asn1::{Ia5String, ObjectIdentifier, OctetString};
use x509_cert::der::{Decode as _, Encode as _, EncodePem as _};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{AuthorityKeyIdentifier, SubjectAltName};
use x509_cert::ext::{Extension, ToExtension};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{SubjectPublicKeyInfo, SubjectPublicKeyInfoRef};
use x509_cert::time::{Time, Validity};
use zeroize::Zeroizing;

use crate::config::TlsKeyType;
use crate::tls_internal::IssuerHost;

use super::AcmeError;

/// RFC 8737 section 6.1 `id-pe-acmeIdentifier` X.509 extension OID.
pub const ID_PE_ACME_IDENTIFIER_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.31");

/// RFC 8737 ALPN protocol token for `TLS-ALPN-01` validation handshakes.
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// RFC 5280 Authority Key Identifier extension OID (`2.5.29.35`).
const ID_CE_AUTHORITY_KEY_IDENTIFIER_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.5.29.35");

/// Validity window for ephemeral RFC 8737 `TLS-ALPN-01` challenge certificates
/// (10 minutes centered around `now`).
const CHALLENGE_CERT_LIFETIME_SECS: u64 = 600;

/// Clock-skew backdate applied to challenge certificate `notBefore` (60 seconds).
const CHALLENGE_CERT_BACKDATE_SECS: u64 = 60;

/// Parsed canonical HTTPS origin (`host` lowercase + explicit port) used to
/// pin all ACME directory endpoints and `Location` headers against SSRF.
///
/// # Security invariant
///
/// Fields are private so callers must construct origins through
/// [`HttpsOrigin::parse_url`], preserving lowercase host normalization and
/// strict `https://` scheme enforcement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpsOrigin {
    /// Lowercase hostname or unbracketed IPv6 literal without port.
    host: String,
    /// Explicit TCP port (`443` when omitted in the URL).
    port: u16,
}

impl HttpsOrigin {
    /// Parses the scheme, host, and port of an `https://` URL and returns both
    /// the canonical origin and the request path (defaulting to `/`).
    ///
    /// # Security invariant
    ///
    /// Rejects non-`https://` schemes, userinfo (`@`), whitespace, control
    /// characters, queries, fragments, and invalid ports.
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError::InvalidConfig`] when the URL is malformed.
    pub fn parse_url(url: &str) -> Result<(Self, String), AcmeError> {
        if url.len() > 2_048 {
            return Err(AcmeError::InvalidConfig(
                "URL exceeds 2048 bytes".to_owned(),
            ));
        }
        let parsed = parse_absolute_uri(url).map_err(|error| {
            let message = match error {
                UriError::Empty | UriError::NotAbsolute => "ACME URL must use https://",
                UriError::ForbiddenByte => {
                    "ACME URL contains forbidden whitespace or control bytes"
                }
                UriError::UserInfo => "ACME URL authority is empty or carries userinfo",
                UriError::EmptyHost | UriError::MalformedHost => {
                    "ACME URL contains an invalid host"
                }
                UriError::InvalidPort => "ACME URL contains an invalid port",
            };
            AcmeError::InvalidConfig(message.to_owned())
        })?;
        if parsed.scheme() != "https" {
            return Err(AcmeError::InvalidConfig(
                "ACME URL must use https://".to_owned(),
            ));
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(AcmeError::InvalidConfig(
                "ACME URL contains forbidden whitespace, query, or fragment".to_owned(),
            ));
        }
        let host = parsed.unbracketed_host().to_ascii_lowercase();
        let port = parsed.port().unwrap_or(443);
        let path = if parsed.path().is_empty() {
            "/".to_owned()
        } else {
            parsed.path().to_owned()
        };
        Ok((Self { host, port }, path))
    }

    /// Returns the canonical lowercase hostname or unbracketed IPv6 literal.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the explicit TCP port (`443` when omitted in the URL).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Formats the `Host` / `:authority` header value (omitting `:443`).
    #[must_use]
    pub fn authority_header(&self) -> String {
        let formatted_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    /// Verifies that `target_url` stays strictly on this exact origin and
    /// returns its request path.
    ///
    /// # Errors
    ///
    /// Returns [`AcmeError::CrossOriginUrl`] when the scheme, host, or port
    /// differs from `self`.
    pub fn verify_same_origin(&self, target_url: &str) -> Result<String, AcmeError> {
        let (other, path) = Self::parse_url(target_url)
            .map_err(|_| AcmeError::CrossOriginUrl(target_url.to_owned()))?;
        if &other != self {
            return Err(AcmeError::CrossOriginUrl(format!(
                "refused URL outside configured ACME directory origin ({}:{})",
                self.host, self.port
            )));
        }
        Ok(path)
    }
}

/// Builds the RFC 7517 public JWK JSON value for an ECDSA P-256 ACME account key.
#[must_use]
pub fn p256_public_jwk(account_key: &Es256SigningKey) -> Value {
    let (x, y) = account_key.public_key().coordinates();
    json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
    })
}

/// Computes the RFC 8555 section 8.1 key authorization string
/// (`<token>.<RFC 7638 thumbprint>`).
#[must_use]
pub fn key_authorization(token: &str, account_key: &Es256SigningKey) -> String {
    let thumbprint = account_key.public_key().thumbprint();
    format!("{token}.{thumbprint}")
}

/// Signs an RFC 8555 Flattened JWS body (`ES256`) using either an embedded
/// `jwk` (for `newAccount`) or an account `kid` (for all subsequent requests).
///
/// Passing `payload = None` encodes a POST-as-GET empty payload (`""`) per
/// RFC 8555 section 6.3.
///
/// # Errors
///
/// Returns [`AcmeError::Crypto`] when JSON serialization fails.
pub fn sign_acme_jws(
    account_key: &Es256SigningKey,
    account_kid: Option<&str>,
    nonce: &str,
    url: &str,
    payload: Option<&Value>,
) -> Result<Vec<u8>, AcmeError> {
    let protected_value = match account_kid {
        Some(kid) => json!({
            "alg": "ES256",
            "kid": kid,
            "nonce": nonce,
            "url": url,
        }),
        None => json!({
            "alg": "ES256",
            "jwk": p256_public_jwk(account_key),
            "nonce": nonce,
            "url": url,
        }),
    };
    let protected_bytes = serde_json::to_vec(&protected_value)
        .map_err(|e| AcmeError::Crypto(format!("failed to encode JWS protected header: {e}")))?;
    let protected_b64 = URL_SAFE_NO_PAD.encode(&protected_bytes);

    let payload_b64 = match payload {
        Some(val) => {
            let bytes = serde_json::to_vec(val)
                .map_err(|e| AcmeError::Crypto(format!("failed to encode JWS payload: {e}")))?;
            URL_SAFE_NO_PAD.encode(&bytes)
        }
        None => String::new(),
    };

    let signing_input = format!("{protected_b64}.{payload_b64}");
    let signature = account_key.sign(signing_input.as_bytes());
    let signature_b64 = URL_SAFE_NO_PAD.encode(signature);

    let body = json!({
        "protected": protected_b64,
        "payload": payload_b64,
        "signature": signature_b64,
    });
    serde_json::to_vec(&body)
        .map_err(|e| AcmeError::Crypto(format!("failed to encode JWS body: {e}")))
}

/// Generates a fresh leaf private key (`P-256` or `P-384`) and an RFC 2986
/// PKCS#10 Certificate Signing Request (DER) carrying `SubjectAltName` for
/// `host`.
///
/// # Errors
///
/// Returns [`AcmeError::Entropy`] or [`AcmeError::Crypto`] when key generation
/// or CSR encoding fails.
pub fn generate_leaf_key_and_csr(
    key_type: TlsKeyType,
    host: &IssuerHost,
) -> Result<(Zeroizing<String>, Vec<u8>), AcmeError> {
    let san = SubjectAltName(vec![host_to_general_name(host)?]);
    let subject = Name::from_str(&format!("CN={}", host_cn(host)))
        .map_err(|e| AcmeError::Crypto(format!("invalid CSR subject: {e}")))?;
    let mut builder = RequestBuilder::new(subject)
        .map_err(|e| AcmeError::Crypto(format!("CSR builder init failed: {e}")))?;
    builder
        .add_extension(&san)
        .map_err(|e| AcmeError::Crypto(format!("CSR SAN extension failed: {e}")))?;

    match key_type {
        TlsKeyType::P256 => {
            let key = generate_p256_key()?;
            let csr = builder
                .build::<_, p256::ecdsa::DerSignature>(&key)
                .map_err(|e| AcmeError::Crypto(format!("P-256 CSR build failed: {e}")))?;
            let csr_der = csr
                .to_der()
                .map_err(|e| AcmeError::Crypto(format!("P-256 CSR DER encode failed: {e}")))?;
            let key_pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| AcmeError::Crypto(format!("P-256 PKCS#8 encode failed: {e}")))?;
            Ok((Zeroizing::new(key_pem.as_str().to_owned()), csr_der))
        }
        TlsKeyType::P384 => {
            let key = generate_p384_key()?;
            let csr = builder
                .build::<_, p384::ecdsa::DerSignature>(&key)
                .map_err(|e| AcmeError::Crypto(format!("P-384 CSR build failed: {e}")))?;
            let csr_der = csr
                .to_der()
                .map_err(|e| AcmeError::Crypto(format!("P-384 CSR DER encode failed: {e}")))?;
            let key_pem = key
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| AcmeError::Crypto(format!("P-384 PKCS#8 encode failed: {e}")))?;
            Ok((Zeroizing::new(key_pem.as_str().to_owned()), csr_der))
        }
    }
}

/// Builds an ephemeral self-signed RFC 8737 `TLS-ALPN-01` challenge
/// certificate and PKCS#8 private key PEM for `host` and `key_auth`.
///
/// The certificate carries exactly one `SubjectAltName` matching `host` and
/// the critical `id-pe-acmeIdentifier` extension (`1.3.6.1.5.5.7.1.31`)
/// containing the DER `OCTET STRING` of `SHA-256(key_auth)`.
///
/// # Errors
///
/// Returns [`AcmeError::Entropy`] or [`AcmeError::Crypto`] when generation
/// fails.
pub fn mint_tls_alpn01_challenge_cert(
    host: &IssuerHost,
    key_auth: &str,
    now: Timestamp,
) -> Result<(String, Zeroizing<String>), AcmeError> {
    let digest = sha256(key_auth.as_bytes());
    let key = generate_p256_key()?;
    let spki = SubjectPublicKeyInfo::from_key(key.verifying_key())
        .map_err(|e| AcmeError::Crypto(e.to_string()))?;

    let now_secs = u64::try_from(now.as_millis() / 1_000)
        .map_err(|_| AcmeError::Crypto("timestamp precedes Unix epoch".to_owned()))?;
    let not_before = system_time_from_secs(now_secs.saturating_sub(CHALLENGE_CERT_BACKDATE_SECS))?;
    let not_after = system_time_from_secs(now_secs.saturating_add(CHALLENGE_CERT_LIFETIME_SECS))?;
    let validity = Validity::new(not_before, not_after);
    let serial = random_serial()?;
    let subject = Name::from_str(&format!("CN={}", host_cn(host)))
        .map_err(|e| AcmeError::Crypto(e.to_string()))?;
    let profile = AcmeChallengeProfile {
        subject,
        san: host_to_general_name(host)?,
        acme_digest: digest,
    };
    let cert = CertificateBuilder::new(profile, serial, validity, spki)
        .map_err(|e| AcmeError::Crypto(e.to_string()))?
        .build::<_, p256::ecdsa::DerSignature>(&key)
        .map_err(|e| AcmeError::Crypto(e.to_string()))?;
    let cert_pem = cert
        .to_pem(LineEnding::LF)
        .map_err(|e| AcmeError::Crypto(e.to_string()))?;
    let key_pem = key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| AcmeError::Crypto(e.to_string()))?;
    Ok((cert_pem, Zeroizing::new(key_pem.as_str().to_owned())))
}

/// Computes the RFC 9773 section 4.1 ACME Renewal Information (ARI) `CertID`
/// (`base64url(AKI.keyIdentifier) || "." || base64url(serial_der_value)`) from
/// a DER-encoded leaf X.509 certificate.
///
/// Returns `None` if the certificate lacks an `AuthorityKeyIdentifier`
/// `keyIdentifier` field or cannot be parsed.
#[must_use]
pub fn compute_ari_cert_id(leaf_der: &[u8]) -> Option<String> {
    let cert = x509_cert::Certificate::from_der(leaf_der).ok()?;
    let serial_bytes = cert.tbs_certificate().serial_number().as_bytes();
    let extensions = cert.tbs_certificate().extensions();
    let aki_ext = extensions
        .as_ref()?
        .iter()
        .find(|ext| ext.extn_id == ID_CE_AUTHORITY_KEY_IDENTIFIER_OID)?;
    let aki = AuthorityKeyIdentifier::from_der(aki_ext.extn_value.as_bytes()).ok()?;
    let key_id = aki.key_identifier?;
    Some(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(key_id.as_bytes()),
        URL_SAFE_NO_PAD.encode(serial_bytes),
    ))
}

/// RFC 9773 suggested renewal window returned by an ACME `renewalInfo` endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AriRenewalWindow {
    /// Earliest recommended renewal instant.
    pub start: Timestamp,
    /// Latest recommended renewal instant.
    pub end: Timestamp,
}

/// Decides whether a certificate valid across `[not_before, not_after]` should
/// be renewed at `now`.
///
/// When `ari` is available, renews once `now >= ari.start` (matching RFC 9773
/// deterministic renewal). Otherwise falls back to renewing once two thirds of
/// the certificate's lifetime has elapsed (one third remaining), which works
/// consistently across 12-hour, 6-day, 45-day, and 90-day certificates.
#[must_use]
pub fn should_renew_at(
    not_before: Timestamp,
    not_after: Timestamp,
    ari: Option<AriRenewalWindow>,
    now: Timestamp,
) -> bool {
    if now.as_millis() >= not_after.as_millis() {
        return true;
    }
    if let Some(window) = ari {
        return now.as_millis() >= window.start.as_millis();
    }
    let total_ms = not_after
        .as_millis()
        .saturating_sub(not_before.as_millis())
        .max(1);
    let remaining_ms = not_after.as_millis().saturating_sub(now.as_millis());
    remaining_ms <= total_ms / 3
}

/// Generates a fresh P-256 ACME account key using OS entropy.
///
/// # Errors
///
/// Returns [`AcmeError::Entropy`] when OS entropy fails.
pub fn generate_account_key() -> Result<Es256SigningKey, AcmeError> {
    loop {
        let mut scalar = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *scalar).map_err(|_| AcmeError::Entropy)?;
        if let Ok(key) = Es256SigningKey::from_scalar(*scalar) {
            return Ok(key);
        }
    }
}

fn generate_p256_key() -> Result<P256SigningKey, AcmeError> {
    loop {
        let mut scalar = Zeroizing::new([0_u8; 32]);
        getrandom::fill(&mut *scalar).map_err(|_| AcmeError::Entropy)?;
        if let Ok(key) = P256SigningKey::from_slice(&*scalar) {
            return Ok(key);
        }
    }
}

fn generate_p384_key() -> Result<P384SigningKey, AcmeError> {
    loop {
        let mut scalar = Zeroizing::new([0_u8; 48]);
        getrandom::fill(&mut *scalar).map_err(|_| AcmeError::Entropy)?;
        if let Ok(key) = P384SigningKey::from_slice(&*scalar) {
            return Ok(key);
        }
    }
}

fn host_cn(host: &IssuerHost) -> String {
    match host {
        IssuerHost::Dns(name) => name.clone(),
        IssuerHost::Ip(ip) => ip.to_string(),
    }
}

fn host_to_general_name(host: &IssuerHost) -> Result<GeneralName, AcmeError> {
    match host {
        IssuerHost::Dns(name) => Ia5String::new(name)
            .map(GeneralName::DnsName)
            .map_err(|e| AcmeError::Crypto(format!("invalid DNS SAN: {e}"))),
        IssuerHost::Ip(ip) => Ok(GeneralName::from(*ip)),
    }
}

fn system_time_from_secs(secs: u64) -> Result<Time, AcmeError> {
    let system_time = UNIX_EPOCH
        .checked_add(Duration::from_secs(secs))
        .ok_or_else(|| AcmeError::Crypto("certificate timestamp overflow".to_owned()))?;
    Time::try_from(system_time).map_err(|e| AcmeError::Crypto(e.to_string()))
}

fn random_serial() -> Result<SerialNumber, AcmeError> {
    let mut serial = [0_u8; 16];
    getrandom::fill(&mut serial).map_err(|_| AcmeError::Entropy)?;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    SerialNumber::new(&serial).map_err(|e| AcmeError::Crypto(e.to_string()))
}

struct AcmeChallengeProfile {
    subject: Name,
    san: GeneralName,
    acme_digest: [u8; 32],
}

impl BuilderProfile for AcmeChallengeProfile {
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
        let san_ext =
            SubjectAltName(vec![self.san.clone()]).to_extension(tbs.subject(), &extensions)?;
        extensions.push(san_ext);

        // RFC 8737 section 3: id-pe-acmeIdentifier carries critical DER
        // OCTET STRING (SIZE (32)) containing SHA-256(keyAuthorization).
        let inner_octet = OctetString::new(self.acme_digest.as_slice())?;
        let inner_der = inner_octet.to_der()?;
        let extn_value = OctetString::new(inner_der)?;
        extensions.push(Extension {
            extn_id: ID_PE_ACME_IDENTIFIER_OID,
            critical: true,
            extn_value,
        });
        Ok(extensions)
    }
}

#[cfg(test)]
mod tests {
    use x509_cert::der::DecodePem as _;

    use super::*;

    #[test]
    fn https_origin_pins_exact_origin_and_refuses_cross_origin_ssrf() {
        let (origin, path) =
            HttpsOrigin::parse_url("https://acme-v02.api.letsencrypt.org/directory")
                .expect("valid origin");
        assert_eq!(origin.host(), "acme-v02.api.letsencrypt.org");
        assert_eq!(origin.port(), 443);
        assert_eq!(path, "/directory");
        assert_eq!(
            origin
                .verify_same_origin("https://acme-v02.api.letsencrypt.org/acme/new-nonce")
                .expect("same origin allowed"),
            "/acme/new-nonce"
        );
        assert!(
            origin
                .verify_same_origin("http://acme-v02.api.letsencrypt.org/acme/new-nonce")
                .is_err()
        );
        assert!(
            origin
                .verify_same_origin("https://169.254.169.254/latest/meta-data/")
                .is_err()
        );
        assert!(
            origin
                .verify_same_origin("https://acme-v02.api.letsencrypt.org:8443/acme/new-nonce")
                .is_err()
        );
    }

    #[test]
    fn jws_signing_verifies_under_account_public_key() {
        let account = generate_account_key().expect("account key");
        let raw = sign_acme_jws(
            &account,
            None,
            "nonce-123",
            "https://acme.example/new-acct",
            Some(&json!({"termsOfServiceAgreed": true})),
        )
        .expect("signed jws");
        let parsed: Value = serde_json::from_slice(&raw).expect("json");
        let protected = parsed["protected"].as_str().expect("protected");
        let payload = parsed["payload"].as_str().expect("payload");
        let sig_bytes = URL_SAFE_NO_PAD
            .decode(parsed["signature"].as_str().expect("signature"))
            .expect("b64url sig");
        let sig: [u8; 64] = sig_bytes.try_into().expect("64-byte ES256 sig");
        let signing_input = format!("{protected}.{payload}");
        assert!(account.public_key().verify(signing_input.as_bytes(), &sig));
    }

    #[test]
    fn tls_alpn01_challenge_cert_carries_critical_acme_identifier_extension() {
        let host = IssuerHost::Dns("auth.example.test".to_owned());
        let now = Timestamp::from_millis(1_796_000_000_000);
        let key_auth = "token-abc.thumbprint-xyz";
        let expected_digest = sha256(key_auth.as_bytes());

        let (cert_pem, _key_pem) =
            mint_tls_alpn01_challenge_cert(&host, key_auth, now).expect("challenge cert");
        let cert = x509_cert::Certificate::from_pem(&cert_pem).expect("parse PEM");
        let extensions = cert.tbs_certificate().extensions();
        let exts = extensions.as_ref().expect("extensions present");
        let acme_ext = exts
            .iter()
            .find(|e| e.extn_id == ID_PE_ACME_IDENTIFIER_OID)
            .expect("id-pe-acmeIdentifier present");
        assert!(acme_ext.critical, "RFC 8737 requires critical = true");
        let inner = OctetString::from_der(acme_ext.extn_value.as_bytes()).expect("inner OCTET");
        assert_eq!(inner.as_bytes(), expected_digest.as_slice());
    }

    #[test]
    fn csr_generation_succeeds_for_p256_and_p384_and_ari_renewal_window_works() {
        let host = IssuerHost::Dns("auth.example.test".to_owned());
        for kt in [TlsKeyType::P256, TlsKeyType::P384] {
            let (_key_pem, csr_der) = generate_leaf_key_and_csr(kt, &host).expect("csr builds");
            let req = x509_cert::request::CertReq::from_der(&csr_der).expect("valid DER CSR");
            assert!(!req.signature.raw_bytes().is_empty());
        }

        let t0 = Timestamp::from_millis(1_000_000_000_000);
        let t_end = Timestamp::from_millis(1_000_000_000_000 + 90_000);
        // Without ARI: renew once <= 30s remain (2/3 elapsed = 60s).
        assert!(!should_renew_at(
            t0,
            t_end,
            None,
            Timestamp::from_millis(t0.as_millis() + 50_000)
        ));
        assert!(should_renew_at(
            t0,
            t_end,
            None,
            Timestamp::from_millis(t0.as_millis() + 65_000)
        ));
        // With ARI: renew immediately at ari.start even before 2/3 lifetime.
        let ari = AriRenewalWindow {
            start: Timestamp::from_millis(t0.as_millis() + 10_000),
            end: Timestamp::from_millis(t0.as_millis() + 20_000),
        };
        assert!(should_renew_at(
            t0,
            t_end,
            Some(ari),
            Timestamp::from_millis(t0.as_millis() + 12_000)
        ));
    }
}
