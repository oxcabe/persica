//! Post-quantum ML-DSA signing and verification (FIPS 204, RFC 9881, and RFC 9964).

use core::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ml_dsa::pkcs8::der::asn1::{ContextSpecific, OctetStringRef};
use ml_dsa::pkcs8::der::pem::{self, LineEnding};
use ml_dsa::pkcs8::der::{Decode as _, Reader as _, SliceReader, Tag, TagNumber};
use ml_dsa::pkcs8::spki::AssociatedAlgorithmIdentifier;
use ml_dsa::pkcs8::{EncodePrivateKey as _, PrivateKeyInfoRef};
use ml_dsa::{
    B32, EncodedSignature, EncodedVerifyingKey, Keypair as _, MlDsa44, MlDsa65, MlDsa87,
    MlDsaParams, Seed, Signature as RawSignature, Signer as _, SigningKey as RawSigningKey,
    Verifier as _, VerifyingKey as RawVerifyingKey,
};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize as _, Zeroizing};

use crate::{CryptoError, PemDocument};

/// Length of an ML-DSA private seed across all FIPS 204 parameter sets, in bytes.
pub const ML_DSA_SEED_LENGTH: usize = 32;

/// Length of an `ML-DSA-44` public key, in bytes.
pub const ML_DSA_44_PUBLIC_KEY_LENGTH: usize = 1_312;

/// Length of an `ML-DSA-44` signature, in bytes.
pub const ML_DSA_44_SIGNATURE_LENGTH: usize = 2_420;

/// Length of an `ML-DSA-65` public key, in bytes.
pub const ML_DSA_65_PUBLIC_KEY_LENGTH: usize = 1_952;

/// Length of an `ML-DSA-65` signature, in bytes.
pub const ML_DSA_65_SIGNATURE_LENGTH: usize = 3_309;

/// Length of an `ML-DSA-87` public key, in bytes.
pub const ML_DSA_87_PUBLIC_KEY_LENGTH: usize = 2_592;

/// Length of an `ML-DSA-87` signature, in bytes.
pub const ML_DSA_87_SIGNATURE_LENGTH: usize = 4_627;

/// PEM label for unencrypted PKCS#8 private keys (RFC 5958 and RFC 7468).
const PKCS8_PEM_LABEL: &str = "PRIVATE KEY";

/// Context-specific implicit tag `[0]` carrying the 32-byte RFC 9881 seed.
const RFC9881_SEED_TAG: TagNumber = TagNumber(0);

/// Closed FIPS 204 and RFC 9964 ML-DSA parameter set selector.
///
/// # Security invariant
///
/// Only the three standardized FIPS 204 parameter sets are representable, so a
/// caller cannot construct an arbitrary parameter name or mix keys across
/// security levels.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum MlDsaVariant {
    /// NIST security category 2 (`ML-DSA-44`, RFC 9964).
    MlDsa44,
    /// NIST security category 3 (`ML-DSA-65`, RFC 9964, recommended default).
    MlDsa65,
    /// NIST security category 5 (`ML-DSA-87`, RFC 9964).
    MlDsa87,
}

impl MlDsaVariant {
    /// Returns the exact RFC 9964 JOSE `alg` identifier.
    #[must_use]
    pub const fn jose_name(self) -> &'static str {
        match self {
            MlDsaVariant::MlDsa44 => "ML-DSA-44",
            MlDsaVariant::MlDsa65 => "ML-DSA-65",
            MlDsaVariant::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Returns the exact raw public key byte length for this parameter set.
    #[must_use]
    pub const fn public_key_length(self) -> usize {
        match self {
            MlDsaVariant::MlDsa44 => ML_DSA_44_PUBLIC_KEY_LENGTH,
            MlDsaVariant::MlDsa65 => ML_DSA_65_PUBLIC_KEY_LENGTH,
            MlDsaVariant::MlDsa87 => ML_DSA_87_PUBLIC_KEY_LENGTH,
        }
    }

    /// Returns the exact raw signature byte length for this parameter set.
    #[must_use]
    pub const fn signature_length(self) -> usize {
        match self {
            MlDsaVariant::MlDsa44 => ML_DSA_44_SIGNATURE_LENGTH,
            MlDsaVariant::MlDsa65 => ML_DSA_65_SIGNATURE_LENGTH,
            MlDsaVariant::MlDsa87 => ML_DSA_87_SIGNATURE_LENGTH,
        }
    }
}

/// Sealed inner representation holding `ml-dsa` signing keys (which already
/// heap-box their expanded matrices via `MaybeBox` under the `alloc` feature).
#[derive(Clone)]
enum InnerSigningKey {
    MlDsa44(RawSigningKey<MlDsa44>),
    MlDsa65(RawSigningKey<MlDsa65>),
    MlDsa87(RawSigningKey<MlDsa87>),
}

/// An ML-DSA private signing key (`ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`).
///
/// # Security invariant
///
/// Implements no [`core::fmt::Display`] and no `Serialize`, and its
/// [`core::fmt::Debug`] renders no key byte. The underlying `ml-dsa` signing
/// key implements `ZeroizeOnDrop`, erasing both the 32-byte seed and expanded
/// signing key material when dropped. Supports deterministic FIPS 204 signing
/// ([`MlDsaSigningKey::sign`]) and FIPS 204 hedged signing
/// ([`MlDsaSigningKey::sign_hedged`]) with caller-supplied explicit randomness
/// and an empty context string, requiring zero ambient entropy.
#[derive(Clone)]
pub struct MlDsaSigningKey(InnerSigningKey);

impl MlDsaSigningKey {
    /// Derives an ML-DSA private key deterministically from a 32-byte seed.
    ///
    /// # Security invariant
    ///
    /// Erases its stack copy of `seed` before returning. The caller owns the
    /// entropy source that produced the seed.
    #[must_use]
    pub fn from_seed(variant: MlDsaVariant, mut seed: [u8; ML_DSA_SEED_LENGTH]) -> Self {
        let mut seed_arr = Seed::from(seed);
        seed.zeroize();
        let inner = match variant {
            MlDsaVariant::MlDsa44 => {
                InnerSigningKey::MlDsa44(RawSigningKey::<MlDsa44>::from_seed(&seed_arr))
            }
            MlDsaVariant::MlDsa65 => {
                InnerSigningKey::MlDsa65(RawSigningKey::<MlDsa65>::from_seed(&seed_arr))
            }
            MlDsaVariant::MlDsa87 => {
                InnerSigningKey::MlDsa87(RawSigningKey::<MlDsa87>::from_seed(&seed_arr))
            }
        };
        seed_arr.zeroize();
        Self(inner)
    }

    /// Imports an unencrypted RFC 9881 PKCS#8 ML-DSA private key from PEM.
    ///
    /// Accepts both the preferred RFC 9881 `seed [0]` representation and the
    /// RFC 9881 `both` (`SEQUENCE { seed, expandedKey }`) representation emitted
    /// by default by OpenSSL 3.5 and later. When `both` is present, this method
    /// expands `seed` and verifies in constant time that the derived expanded
    /// key matches `expandedKey` byte-for-byte before accepting the key.
    ///
    /// # Security invariant
    ///
    /// Reads no file and reaches no entropy source. Zeroizes its temporary DER
    /// decode buffer on drop. Rejects non-ML-DSA algorithms or unexpected OID
    /// parameters with [`CryptoError::NotMlDsaKey`], and rejects malformed ASN.1,
    /// trailing bytes, seedless keys, or inconsistent `both` pairs with
    /// [`CryptoError::Pkcs8`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::NotMlDsaKey`] when the document holds a non-ML-DSA
    /// algorithm, and [`CryptoError::Pkcs8`] when the PEM label or ASN.1
    /// structure is invalid.
    pub fn from_pkcs8_pem(pem_text: &str) -> Result<Self, CryptoError> {
        let (label, der_bytes) =
            pem::decode_vec(pem_text.as_bytes()).map_err(|_| CryptoError::Pkcs8)?;
        let der = Zeroizing::new(der_bytes);
        if label != PKCS8_PEM_LABEL {
            return Err(CryptoError::Pkcs8);
        }
        Self::from_pkcs8_der(&der)
    }

    /// Imports an unencrypted RFC 9881 PKCS#8 ML-DSA private key from DER.
    ///
    /// # Security invariant
    ///
    /// Enforces exact FIPS 204 OID matching with absent algorithm parameters,
    /// parses RFC 9881 `seed [0]` or `both` strictly with zero trailing bytes,
    /// verifies `both` consistency in constant time, and rejects any RFC 5958
    /// `OneAsymmetricKey` v2 `publicKey` field that disagrees with the derived
    /// verifying key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::NotMlDsaKey`] when the algorithm OID is not
    /// `ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87` or carries parameters, and
    /// [`CryptoError::Pkcs8`] when the DER encoding or key material is invalid.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, CryptoError> {
        let info = PrivateKeyInfoRef::from_der(der).map_err(|_| CryptoError::Pkcs8)?;
        let oid = info.algorithm.oid;
        let variant = if oid == MlDsa44::ALGORITHM_IDENTIFIER.oid {
            MlDsaVariant::MlDsa44
        } else if oid == MlDsa65::ALGORITHM_IDENTIFIER.oid {
            MlDsaVariant::MlDsa65
        } else if oid == MlDsa87::ALGORITHM_IDENTIFIER.oid {
            MlDsaVariant::MlDsa87
        } else {
            return Err(CryptoError::NotMlDsaKey);
        };
        if info.algorithm.parameters.is_some() {
            return Err(CryptoError::NotMlDsaKey);
        }

        let inner_bytes = info.private_key.as_bytes();
        let key = match variant {
            MlDsaVariant::MlDsa44 => {
                decode_rfc9881_private_key::<MlDsa44>(inner_bytes).map(InnerSigningKey::MlDsa44)
            }
            MlDsaVariant::MlDsa65 => {
                decode_rfc9881_private_key::<MlDsa65>(inner_bytes).map(InnerSigningKey::MlDsa65)
            }
            MlDsaVariant::MlDsa87 => {
                decode_rfc9881_private_key::<MlDsa87>(inner_bytes).map(InnerSigningKey::MlDsa87)
            }
        }
        .map(Self)?;

        // RFC 5958 OneAsymmetricKey v2 optional publicKey consistency check.
        if let Some(provided_pub) = info.public_key {
            let Some(provided_bytes) = provided_pub.as_bytes() else {
                return Err(CryptoError::Pkcs8);
            };
            let derived = key.public_key();
            let derived_bytes = derived.as_bytes();
            let matches = provided_bytes.len() == derived_bytes.len()
                && bool::from(derived_bytes.ct_eq(provided_bytes));
            if !matches {
                return Err(CryptoError::Pkcs8);
            }
        }

        Ok(key)
    }

    /// Exports the private key as a canonical RFC 9881 seed-only PKCS#8 PEM
    /// document.
    ///
    /// # Security invariant
    ///
    /// Returns a zeroizing [`PemDocument`] holding the 32-byte private seed in
    /// plaintext. Callers must not log or include this document in responses.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Encode`] when PKCS#8 serialization fails.
    pub fn to_pkcs8_pem(&self) -> Result<PemDocument, CryptoError> {
        let pem = match &self.0 {
            InnerSigningKey::MlDsa44(sk) => sk.to_pkcs8_pem(LineEnding::LF),
            InnerSigningKey::MlDsa65(sk) => sk.to_pkcs8_pem(LineEnding::LF),
            InnerSigningKey::MlDsa87(sk) => sk.to_pkcs8_pem(LineEnding::LF),
        }
        .map_err(|_| CryptoError::Encode)?;
        Ok(PemDocument::from_zeroizing(pem))
    }

    /// Returns the FIPS 204 parameter set of this signing key.
    #[must_use]
    pub const fn variant(&self) -> MlDsaVariant {
        match &self.0 {
            InnerSigningKey::MlDsa44(_) => MlDsaVariant::MlDsa44,
            InnerSigningKey::MlDsa65(_) => MlDsaVariant::MlDsa65,
            InnerSigningKey::MlDsa87(_) => MlDsaVariant::MlDsa87,
        }
    }

    /// Returns the public verifying key corresponding to this private key.
    ///
    /// # Security invariant
    ///
    /// Contains public verification key material only and no private seed or
    /// expanded secret vectors.
    #[must_use]
    pub fn public_key(&self) -> MlDsaPublicKey {
        match &self.0 {
            InnerSigningKey::MlDsa44(sk) => {
                let vk = sk.verifying_key();
                let bytes = vk.encode().as_slice().to_vec().into_boxed_slice();
                MlDsaPublicKey {
                    variant: MlDsaVariant::MlDsa44,
                    inner: Arc::new(MlDsaPublicKeyInner {
                        bytes,
                        verifying_key: OnceLock::from(InnerVerifyingKey::MlDsa44(vk)),
                    }),
                }
            }
            InnerSigningKey::MlDsa65(sk) => {
                let vk = sk.verifying_key();
                let bytes = vk.encode().as_slice().to_vec().into_boxed_slice();
                MlDsaPublicKey {
                    variant: MlDsaVariant::MlDsa65,
                    inner: Arc::new(MlDsaPublicKeyInner {
                        bytes,
                        verifying_key: OnceLock::from(InnerVerifyingKey::MlDsa65(vk)),
                    }),
                }
            }
            InnerSigningKey::MlDsa87(sk) => {
                let vk = sk.verifying_key();
                let bytes = vk.encode().as_slice().to_vec().into_boxed_slice();
                MlDsaPublicKey {
                    variant: MlDsaVariant::MlDsa87,
                    inner: Arc::new(MlDsaPublicKeyInner {
                        bytes,
                        verifying_key: OnceLock::from(InnerVerifyingKey::MlDsa87(vk)),
                    }),
                }
            }
        }
    }

    /// Signs `message` deterministically under FIPS 204 pure ML-DSA with an
    /// empty context string (RFC 9964).
    ///
    /// # Security invariant
    ///
    /// Reaches no entropy source; signing the same message with the same key
    /// produces identical bytes of exact length
    /// [`MlDsaVariant::signature_length`]. Production signers with access to
    /// operating-system entropy should prefer [`MlDsaSigningKey::sign_hedged`].
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        match &self.0 {
            InnerSigningKey::MlDsa44(sk) => sk.sign(message).encode().as_slice().to_vec(),
            InnerSigningKey::MlDsa65(sk) => sk.sign(message).encode().as_slice().to_vec(),
            InnerSigningKey::MlDsa87(sk) => sk.sign(message).encode().as_slice().to_vec(),
        }
    }

    /// Signs `message` using FIPS 204 default hedged pure ML-DSA with an empty
    /// context string (`M' = 0x00 || 0x00 || message`) and caller-supplied
    /// 32-byte randomness `rnd` (FIPS 204 section 5.2 and RFC 9964).
    ///
    /// # Security invariant
    ///
    /// Reaches no ambient entropy source: callers supply `rnd` explicitly and
    /// remain responsible for zeroizing their buffer. The internal copy of
    /// `rnd` is wrapped in [`Zeroizing`] and erased on drop. Even if `rnd` is
    /// repeated or all-zero, hedged mode degrades cleanly to FIPS 204
    /// deterministic signing without leaking key material.
    #[must_use]
    pub fn sign_hedged(&self, message: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
        let mut rnd_b32 = Zeroizing::new(B32::default());
        rnd_b32.as_mut_slice().copy_from_slice(rnd);
        let domain_prefixed = [&[0_u8, 0_u8][..], message];
        match &self.0 {
            InnerSigningKey::MlDsa44(sk) => sk
                .expanded_key()
                .sign_internal(&domain_prefixed, &rnd_b32)
                .encode()
                .as_slice()
                .to_vec(),
            InnerSigningKey::MlDsa65(sk) => sk
                .expanded_key()
                .sign_internal(&domain_prefixed, &rnd_b32)
                .encode()
                .as_slice()
                .to_vec(),
            InnerSigningKey::MlDsa87(sk) => sk
                .expanded_key()
                .sign_internal(&domain_prefixed, &rnd_b32)
                .encode()
                .as_slice()
                .to_vec(),
        }
    }
}

impl core::fmt::Debug for MlDsaSigningKey {
    /// Writes a redacted placeholder carrying only the public parameter set.
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "MlDsaSigningKey({}, <redacted>)",
            self.variant().jose_name()
        )
    }
}

/// Decodes RFC 9881 Section 6 `ML-DSA-PrivateKey` (`seed [0]` or `both`).
fn decode_rfc9881_private_key<P: MlDsaParams>(
    der_bytes: &[u8],
) -> Result<RawSigningKey<P>, CryptoError> {
    let mut reader = SliceReader::new(der_bytes).map_err(|_| CryptoError::Pkcs8)?;
    let tag = Tag::peek(&reader).map_err(|_| CryptoError::Pkcs8)?;

    match tag {
        Tag::ContextSpecific {
            number,
            constructed: false,
        } if number == RFC9881_SEED_TAG => {
            let seed_ctx: ContextSpecific<&OctetStringRef> =
                ContextSpecific::decode_implicit(&mut reader, RFC9881_SEED_TAG)
                    .map_err(|_| CryptoError::Pkcs8)?
                    .ok_or(CryptoError::Pkcs8)?;
            reader.finish().map_err(|_| CryptoError::Pkcs8)?;
            let mut seed_arr =
                Seed::try_from(seed_ctx.value.as_bytes()).map_err(|_| CryptoError::Pkcs8)?;
            let sk = RawSigningKey::<P>::from_seed(&seed_arr);
            seed_arr.zeroize();
            Ok(sk)
        }
        Tag::Sequence => {
            let (seed_bytes, provided_expanded) = reader
                .sequence(|seq| {
                    let seed_oct: &OctetStringRef = seq.decode()?;
                    let expanded_oct: &OctetStringRef = seq.decode()?;
                    Ok((seed_oct.as_bytes(), expanded_oct.as_bytes()))
                })
                .map_err(|_: ml_dsa::pkcs8::der::Error| CryptoError::Pkcs8)?;
            reader.finish().map_err(|_| CryptoError::Pkcs8)?;

            let mut seed_arr = Seed::try_from(seed_bytes).map_err(|_| CryptoError::Pkcs8)?;
            let key = RawSigningKey::<P>::from_seed(&seed_arr);
            seed_arr.zeroize();

            // RFC 9881 section 6 requires verifying seed-to-expanded consistency
            // when decoding the `both` CHOICE arm emitted by OpenSSL 3.5+.
            #[allow(deprecated)]
            let mut derived_expanded = key.expanded_key().to_expanded();
            let matches = provided_expanded.len() == derived_expanded.len()
                && bool::from(derived_expanded.as_slice().ct_eq(provided_expanded));
            derived_expanded.zeroize();
            if !matches {
                return Err(CryptoError::Pkcs8);
            }
            Ok(key)
        }
        _ => Err(CryptoError::Pkcs8),
    }
}

/// Sealed inner representation holding expanded `ml-dsa` verifying keys (which
/// already heap-box their NTT matrices via `MaybeBox` under `alloc`).
enum InnerVerifyingKey {
    MlDsa44(RawVerifyingKey<MlDsa44>),
    MlDsa65(RawVerifyingKey<MlDsa65>),
    MlDsa87(RawVerifyingKey<MlDsa87>),
}

/// Shared interior of [`MlDsaPublicKey`] holding raw encoded bytes and the
/// lazily expanded FIPS 204 verifying key.
struct MlDsaPublicKeyInner {
    bytes: Box<[u8]>,
    verifying_key: OnceLock<InnerVerifyingKey>,
}

/// An ML-DSA public key that verifies FIPS 204 and RFC 9964 signatures.
///
/// # Security invariant
///
/// Construction validates the exact parameter-set public key length (`1,312`,
/// `1,952`, or `2,592` bytes). Every bitstring of exact FIPS 204 length is a
/// valid `(rho, t1)` public key. The implementation defers NTT matrix
/// expansion (`A_hat`) until the first [`MlDsaPublicKey::verify`] call, which
/// prevents CPU and heap amplification when parsing untrusted JWKS sets or
/// listing stored clients. Clones share the cached verifying key across
/// threads through an [`Arc`] and [`OnceLock`].
#[derive(Clone)]
pub struct MlDsaPublicKey {
    variant: MlDsaVariant,
    inner: Arc<MlDsaPublicKeyInner>,
}

impl Hash for MlDsaPublicKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.variant.hash(state);
        self.inner.bytes.hash(state);
    }
}

impl MlDsaPublicKey {
    /// Imports an ML-DSA public key from raw FIPS 204 encoded bytes.
    ///
    /// # Security invariant
    ///
    /// Refuses any byte slice whose length differs from
    /// `variant.public_key_length()`. Defers NTT matrix expansion until
    /// [`MlDsaPublicKey::verify`] runs.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidMlDsaPublicKey`] when `bytes.len()` does
    /// not match `variant.public_key_length()`.
    pub fn from_bytes(variant: MlDsaVariant, bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != variant.public_key_length() {
            return Err(CryptoError::InvalidMlDsaPublicKey);
        }
        Ok(Self {
            variant,
            inner: Arc::new(MlDsaPublicKeyInner {
                bytes: bytes.to_vec().into_boxed_slice(),
                verifying_key: OnceLock::new(),
            }),
        })
    }

    /// Returns the FIPS 204 parameter set of this public key.
    #[must_use]
    pub const fn variant(&self) -> MlDsaVariant {
        self.variant
    }

    /// Returns the raw FIPS 204 encoded public key bytes without allocating.
    ///
    /// # Security invariant
    ///
    /// Always returns exact length [`MlDsaVariant::public_key_length`].
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.inner.bytes
    }

    /// Returns the RFC 7638 and RFC 9964 SHA-256 `AKP` JWK thumbprint as
    /// unpadded base64url.
    ///
    /// # Security invariant
    ///
    /// Hashes only the required `AKP` members `alg`, `kty`, and `pub` in exact
    /// lexicographic order with zero whitespace and no optional members.
    #[must_use]
    pub fn thumbprint(&self) -> String {
        let members = format!(
            "{{\"alg\":\"{}\",\"kty\":\"AKP\",\"pub\":\"{}\"}}",
            self.variant.jose_name(),
            URL_SAFE_NO_PAD.encode(&self.inner.bytes),
        );
        URL_SAFE_NO_PAD.encode(Sha256::digest(members.as_bytes()))
    }

    /// Lazily decodes and caches the expanded FIPS 204 verifying key.
    fn expanded(&self) -> &InnerVerifyingKey {
        self.inner.verifying_key.get_or_init(|| match self.variant {
            MlDsaVariant::MlDsa44 => {
                let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(self.inner.bytes.as_ref())
                    .expect("length checked at construction");
                InnerVerifyingKey::MlDsa44(RawVerifyingKey::<MlDsa44>::decode(&encoded))
            }
            MlDsaVariant::MlDsa65 => {
                let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(self.inner.bytes.as_ref())
                    .expect("length checked at construction");
                InnerVerifyingKey::MlDsa65(RawVerifyingKey::<MlDsa65>::decode(&encoded))
            }
            MlDsaVariant::MlDsa87 => {
                let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(self.inner.bytes.as_ref())
                    .expect("length checked at construction");
                InnerVerifyingKey::MlDsa87(RawVerifyingKey::<MlDsa87>::decode(&encoded))
            }
        })
    }

    /// Verifies a raw FIPS 204 ML-DSA signature over `message` with an empty
    /// context string (RFC 9964).
    ///
    /// # Security invariant
    ///
    /// Rejects any signature whose length differs from
    /// [`MlDsaVariant::signature_length`] before expanding the verifying key,
    /// then enforces canonical FIPS 204 hint and `z`-norm decoding and
    /// cryptographic verification.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.variant.signature_length() {
            return false;
        }
        match self.expanded() {
            InnerVerifyingKey::MlDsa44(vk) => verify_typed(vk, message, signature),
            InnerVerifyingKey::MlDsa65(vk) => verify_typed(vk, message, signature),
            InnerVerifyingKey::MlDsa87(vk) => verify_typed(vk, message, signature),
        }
    }
}

fn verify_typed<P: MlDsaParams>(vk: &RawVerifyingKey<P>, message: &[u8], signature: &[u8]) -> bool {
    let Ok(encoded) = EncodedSignature::<P>::try_from(signature) else {
        return false;
    };
    let Some(parsed) = RawSignature::<P>::decode(&encoded) else {
        return false;
    };
    vk.verify(message, &parsed).is_ok()
}

impl PartialEq for MlDsaPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.variant == other.variant
            && (Arc::ptr_eq(&self.inner, &other.inner) || self.inner.bytes == other.inner.bytes)
    }
}

impl Eq for MlDsaPublicKey {}

impl core::fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            formatter,
            "MlDsaPublicKey({}, thumbprint={})",
            self.variant().jose_name(),
            self.thumbprint()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Ed25519SigningKey, Es256SigningKey, Es384SigningKey};
    use ml_dsa::pkcs8::der::{Encode as _, EncodePem as _};
    use proptest::prelude::*;

    fn encode_rfc9881_both_pem<P>(seed: [u8; 32], corrupt_expanded: bool) -> String
    where
        P: MlDsaParams,
        P: AssociatedAlgorithmIdentifier<Params = ml_dsa::pkcs8::der::AnyRef<'static>>,
    {
        let sk = RawSigningKey::<P>::from_seed(&Seed::from(seed));
        #[allow(deprecated)]
        let mut expanded = sk.expanded_key().to_expanded().as_slice().to_vec();
        if corrupt_expanded {
            expanded[0] ^= 0xff;
        }
        let seed_oct = OctetStringRef::new(&seed).expect("seed oct");
        let exp_oct = OctetStringRef::new(&expanded).expect("expanded oct");
        // Encode SEQUENCE { seed, expandedKey } manually via DER
        let mut seq_body = Vec::new();
        seed_oct.encode_to_vec(&mut seq_body).expect("encode seed");
        exp_oct.encode_to_vec(&mut seq_body).expect("encode exp");
        let mut both_der = vec![0x30_u8];
        encode_der_length(&mut both_der, seq_body.len());
        both_der.extend_from_slice(&seq_body);

        let pk_oct = OctetStringRef::new(&both_der).expect("pk oct");
        let pki = PrivateKeyInfoRef::new(P::ALGORITHM_IDENTIFIER, pk_oct);
        pki.to_pem(LineEnding::LF).expect("pem")
    }

    fn encode_der_length(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
    }

    #[test]
    fn all_three_variants_round_trip_seed_pkcs8_and_deterministic_sign() {
        for (variant, expected_pub, expected_sig) in [
            (
                MlDsaVariant::MlDsa44,
                ML_DSA_44_PUBLIC_KEY_LENGTH,
                ML_DSA_44_SIGNATURE_LENGTH,
            ),
            (
                MlDsaVariant::MlDsa65,
                ML_DSA_65_PUBLIC_KEY_LENGTH,
                ML_DSA_65_SIGNATURE_LENGTH,
            ),
            (
                MlDsaVariant::MlDsa87,
                ML_DSA_87_PUBLIC_KEY_LENGTH,
                ML_DSA_87_SIGNATURE_LENGTH,
            ),
        ] {
            let key = MlDsaSigningKey::from_seed(variant, [0x42_u8; 32]);
            assert_eq!(key.variant(), variant);
            let pem = key.to_pkcs8_pem().expect("encode PEM");
            let reloaded = MlDsaSigningKey::from_pkcs8_pem(pem.as_str()).expect("decode PEM");
            assert_eq!(reloaded.variant(), variant);

            let pub_key = key.public_key();
            assert_eq!(pub_key, reloaded.public_key());
            assert_eq!(pub_key.as_bytes().len(), expected_pub);
            assert_eq!(pub_key.thumbprint().len(), 43);

            let parsed_pub =
                MlDsaPublicKey::from_bytes(variant, pub_key.as_bytes()).expect("parse pub");
            assert_eq!(parsed_pub, pub_key);

            let msg = b"header.payload";
            let sig_a = key.sign(msg);
            let sig_b = reloaded.sign(msg);
            assert_eq!(sig_a.len(), expected_sig);
            assert_eq!(sig_a, sig_b, "pure ML-DSA signing must be deterministic");
            assert!(pub_key.verify(msg, &sig_a));

            let mut flipped = sig_a.clone();
            flipped[0] ^= 0x01;
            assert!(!pub_key.verify(msg, &flipped));
            assert!(!pub_key.verify(b"other.payload", &sig_a));
            assert!(!pub_key.verify(msg, &sig_a[..expected_sig - 1]));
        }
    }

    #[test]
    fn parses_rfc9881_both_format_for_all_variants_and_rejects_malformed_inputs() {
        let seed = [0x11_u8; 32];

        // All three parameter sets decode valid RFC 9881 `both` and reject corrupted expandedKey.
        for (variant, valid_both, corrupt_both) in [
            (
                MlDsaVariant::MlDsa44,
                encode_rfc9881_both_pem::<MlDsa44>(seed, false),
                encode_rfc9881_both_pem::<MlDsa44>(seed, true),
            ),
            (
                MlDsaVariant::MlDsa65,
                encode_rfc9881_both_pem::<MlDsa65>(seed, false),
                encode_rfc9881_both_pem::<MlDsa65>(seed, true),
            ),
            (
                MlDsaVariant::MlDsa87,
                encode_rfc9881_both_pem::<MlDsa87>(seed, false),
                encode_rfc9881_both_pem::<MlDsa87>(seed, true),
            ),
        ] {
            let parsed = MlDsaSigningKey::from_pkcs8_pem(&valid_both)
                .expect("valid RFC 9881 both format must parse");
            let direct = MlDsaSigningKey::from_seed(variant, seed);
            assert_eq!(parsed.public_key(), direct.public_key());
            assert_eq!(
                MlDsaSigningKey::from_pkcs8_pem(&corrupt_both).unwrap_err(),
                CryptoError::Pkcs8
            );
        }

        // Seedless `expandedKey`-only OCTET STRING is refused.
        let sk65 = RawSigningKey::<MlDsa65>::from_seed(&Seed::from(seed));
        #[allow(deprecated)]
        let expanded = sk65.expanded_key().to_expanded().as_slice().to_vec();
        let exp_oct = OctetStringRef::new(&expanded).unwrap();
        let mut inner_oct_der = Vec::new();
        exp_oct.encode_to_vec(&mut inner_oct_der).unwrap();
        let pki_expanded = PrivateKeyInfoRef::new(
            MlDsa65::ALGORITHM_IDENTIFIER,
            OctetStringRef::new(&inner_oct_der).unwrap(),
        );
        let pki_expanded_der = pki_expanded.to_der().unwrap();
        assert_eq!(
            MlDsaSigningKey::from_pkcs8_der(&pki_expanded_der).unwrap_err(),
            CryptoError::Pkcs8
        );

        // Explicit NULL OID parameters are refused.
        let mut alg_with_null = MlDsa65::ALGORITHM_IDENTIFIER;
        alg_with_null.parameters = Some(ml_dsa::pkcs8::der::AnyRef::NULL);
        let seed_tlv = [vec![0x80_u8, 0x20_u8], seed.to_vec()].concat();
        let pki_null =
            PrivateKeyInfoRef::new(alg_with_null, OctetStringRef::new(&seed_tlv).unwrap());
        assert_eq!(
            MlDsaSigningKey::from_pkcs8_der(&pki_null.to_der().unwrap()).unwrap_err(),
            CryptoError::NotMlDsaKey
        );

        // Trailing DER byte inside privateKey OCTET STRING is refused.
        let mut trailing_seed = seed_tlv.clone();
        trailing_seed.push(0x00);
        let pki_trailing = PrivateKeyInfoRef::new(
            MlDsa65::ALGORITHM_IDENTIFIER,
            OctetStringRef::new(&trailing_seed).unwrap(),
        );
        assert_eq!(
            MlDsaSigningKey::from_pkcs8_der(&pki_trailing.to_der().unwrap()).unwrap_err(),
            CryptoError::Pkcs8
        );

        // RFC 5958 OneAsymmetricKey v2 optional publicKey: matching accepted, mismatched refused.
        let derived_pub = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa65, seed).public_key();
        let mut v2_ok = PrivateKeyInfoRef::new(
            MlDsa65::ALGORITHM_IDENTIFIER,
            OctetStringRef::new(&seed_tlv).unwrap(),
        );
        v2_ok.public_key = Some(
            ml_dsa::pkcs8::der::asn1::BitStringRef::from_bytes(derived_pub.as_bytes()).unwrap(),
        );
        let parsed_v2 = MlDsaSigningKey::from_pkcs8_der(&v2_ok.to_der().unwrap())
            .expect("matching v2 publicKey must parse");
        assert_eq!(parsed_v2.public_key(), derived_pub);

        let mut bad_pub = derived_pub.as_bytes().to_vec();
        bad_pub[0] ^= 0x01;
        let mut v2_bad = PrivateKeyInfoRef::new(
            MlDsa65::ALGORITHM_IDENTIFIER,
            OctetStringRef::new(&seed_tlv).unwrap(),
        );
        v2_bad.public_key =
            Some(ml_dsa::pkcs8::der::asn1::BitStringRef::from_bytes(&bad_pub).unwrap());
        assert_eq!(
            MlDsaSigningKey::from_pkcs8_der(&v2_bad.to_der().unwrap()).unwrap_err(),
            CryptoError::Pkcs8
        );
    }

    #[test]
    fn independent_openssl_fips204_kat_and_hedged_signing_verify() {
        // Cross-implementation KAT verified independently with OpenSSL 3.6.2
        // (`openssl pkeyutl -sign -pkeyopt deterministic:1` on RFC 9881 seed [0x42; 32],
        // message b"sample").
        let key = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa65, [0x42_u8; 32]);
        let det = key.sign(b"sample");
        assert_eq!(det.len(), ML_DSA_65_SIGNATURE_LENGTH);
        let digest = crate::sha256(&det);
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "657dce1ac98a5afac41a52c89c8b2a03f31382bdfd2ac84819c51adfccb1cf40"
        );
        assert_eq!(
            &det[..16],
            &[
                0x97, 0xf7, 0x57, 0x2c, 0x30, 0x6a, 0xcd, 0x18, 0xab, 0xa5, 0xd8, 0x3e, 0x6a, 0x0e,
                0xd5, 0x33
            ]
        );
        assert_eq!(
            &det[ML_DSA_65_SIGNATURE_LENGTH - 16..],
            &[
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03, 0x09, 0x10, 0x17, 0x21, 0x23
            ]
        );

        // Hedged signing with zero rnd matches deterministic signing; distinct rnd values
        // produce distinct valid signatures for all three variants.
        assert_eq!(key.sign_hedged(b"sample", &[0_u8; 32]), det);
        for variant in [
            MlDsaVariant::MlDsa44,
            MlDsaVariant::MlDsa65,
            MlDsaVariant::MlDsa87,
        ] {
            let sk = MlDsaSigningKey::from_seed(variant, [0x24_u8; 32]);
            let pk = MlDsaPublicKey::from_bytes(variant, sk.public_key().as_bytes()).unwrap();
            let h1 = sk.sign_hedged(b"hedged-msg", &[0x11_u8; 32]);
            let h2 = sk.sign_hedged(b"hedged-msg", &[0x22_u8; 32]);
            assert_ne!(h1, h2);
            assert!(pk.verify(b"hedged-msg", &h1));
            assert!(pk.verify(b"hedged-msg", &h2));
        }
    }

    #[test]
    fn rejects_non_mldsa_keys_and_invalid_public_key_lengths() {
        let p256_pem = Es256SigningKey::from_scalar([1_u8; 32])
            .unwrap()
            .to_pkcs8_pem()
            .unwrap();
        assert_eq!(
            MlDsaSigningKey::from_pkcs8_pem(p256_pem.as_str()).unwrap_err(),
            CryptoError::NotMlDsaKey
        );
        let p384_pem = Es384SigningKey::from_scalar([2_u8; 48])
            .unwrap()
            .to_pkcs8_pem()
            .unwrap();
        assert_eq!(
            MlDsaSigningKey::from_pkcs8_pem(p384_pem.as_str()).unwrap_err(),
            CryptoError::NotMlDsaKey
        );
        let ed_pem = Ed25519SigningKey::from_seed([3_u8; 32])
            .to_pkcs8_pem()
            .unwrap();
        assert_eq!(
            MlDsaSigningKey::from_pkcs8_pem(ed_pem.as_str()).unwrap_err(),
            CryptoError::NotMlDsaKey
        );

        assert_eq!(
            MlDsaPublicKey::from_bytes(MlDsaVariant::MlDsa65, &[0_u8; 32]),
            Err(CryptoError::InvalidMlDsaPublicKey)
        );
        assert_eq!(
            MlDsaPublicKey::from_bytes(MlDsaVariant::MlDsa44, &[0_u8; ML_DSA_65_PUBLIC_KEY_LENGTH]),
            Err(CryptoError::InvalidMlDsaPublicKey)
        );
    }

    #[test]
    fn debug_redacts_private_key() {
        let key = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa65, [0x55_u8; 32]);
        assert_eq!(format!("{key:?}"), "MlDsaSigningKey(ML-DSA-65, <redacted>)");
    }

    #[test]
    fn clones_share_initialized_verifying_key_cache_across_threads() {
        for variant in [
            MlDsaVariant::MlDsa44,
            MlDsaVariant::MlDsa65,
            MlDsaVariant::MlDsa87,
        ] {
            let signing_key = MlDsaSigningKey::from_seed(variant, [0x77_u8; 32]);
            let derived_pub = signing_key.public_key();
            assert!(
                derived_pub.inner.verifying_key.get().is_some(),
                "derived public key starts with an initialized cache"
            );

            let parsed = MlDsaPublicKey::from_bytes(variant, derived_pub.as_bytes())
                .expect("valid ML-DSA public key bytes");
            assert!(
                parsed.inner.verifying_key.get().is_none(),
                "parsed public key defers NTT expansion until verification"
            );

            let clone_before = parsed.clone();
            assert!(Arc::ptr_eq(&parsed.inner, &clone_before.inner));
            assert!(clone_before.inner.verifying_key.get().is_none());

            let msg = b"shared-ntt-cache-verification";
            let sig = signing_key.sign(msg);
            assert!(parsed.verify(msg, &sig));
            assert!(parsed.inner.verifying_key.get().is_some());
            assert!(
                clone_before.inner.verifying_key.get().is_some(),
                "clone created before verification sees the initialized cache"
            );

            let clone_after = parsed.clone();
            assert!(Arc::ptr_eq(&parsed.inner, &clone_after.inner));
            assert!(
                clone_after.inner.verifying_key.get().is_some(),
                "clone created after verification inherits the initialized cache"
            );
            assert!(clone_before.verify(msg, &sig));
            assert!(clone_after.verify(msg, &sig));
            assert_eq!(parsed, clone_after);
            assert_eq!(parsed, derived_pub);

            let worker_key = clone_after.clone();
            let worker_sig = sig.clone();
            let verified_on_thread = std::thread::spawn(move || {
                worker_key.inner.verifying_key.get().is_some()
                    && worker_key.verify(msg, &worker_sig)
            })
            .join()
            .expect("verification thread completes");
            assert!(verified_on_thread);
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(8))]

        #[test]
        fn random_mldsa65_seed_round_trips_and_verifies(
            seed in proptest::array::uniform32(any::<u8>()),
            msg in proptest::collection::vec(any::<u8>(), 0..128),
        ) {
            let sk = MlDsaSigningKey::from_seed(MlDsaVariant::MlDsa65, seed);
            let pk = sk.public_key();
            let sig = sk.sign(&msg);
            prop_assert_eq!(sig.len(), ML_DSA_65_SIGNATURE_LENGTH);
            prop_assert!(pk.verify(&msg, &sig));
            let pem = sk.to_pkcs8_pem().expect("PEM");
            let sk2 = MlDsaSigningKey::from_pkcs8_pem(pem.as_str()).expect("reload");
            prop_assert_eq!(sk2.public_key(), pk);
        }
    }
}
