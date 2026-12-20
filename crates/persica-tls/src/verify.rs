//! WebPKI certificate chain and TLS 1.3 handshake signature verification
//! algorithms.

use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use rsa::pkcs1::DecodeRsaPublicKey as _;
use rsa::traits::PublicKeyParts as _;
use rustls::SignatureScheme;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{
    AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm, alg_id,
};
use sha2::digest::Digest as _;
use sha2::{Sha256, Sha384, Sha512};

/// Minimum accepted RSA modulus bit width for WebPKI certificate and handshake
/// verification.
const MIN_RSA_BITS: u32 = 2048;

/// Maximum accepted RSA modulus bit width for WebPKI certificate and handshake
/// verification.
///
/// Bounding the modulus at 4096 bits caps attacker-controlled modular
/// exponentiation work on untrusted peer certificate chains and handshake
/// signatures.
const MAX_RSA_BITS: u32 = 4096;

/// Supported WebPKI certificate-chain and TLS 1.3 handshake signature
/// verification algorithms.
///
/// # Security invariant
///
/// Enforces uncompressed SEC1 public keys for `P-256` and `P-384`, strict
/// verification for `Ed25519`, and a 2048-bit to 4096-bit modulus range for
/// RSA `PKCS#1 v1.5` and `RSA-PSS` verification.
pub static SUPPORTED_VERIFY_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &ECDSA_P256_SHA256,
        &ECDSA_P256_SHA384,
        &ECDSA_P384_SHA256,
        &ECDSA_P384_SHA384,
        &ED25519,
        &RSA_PSS_SHA256,
        &RSA_PSS_SHA384,
        &RSA_PSS_SHA512,
        &RSA_PKCS1_SHA256,
        &RSA_PKCS1_SHA384,
        &RSA_PKCS1_SHA512,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[&ECDSA_P256_SHA256],
        ),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&ECDSA_P384_SHA384],
        ),
        (SignatureScheme::ED25519, &[&ED25519]),
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_SHA512]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_SHA512]),
    ],
};

#[derive(Debug)]
struct EcdsaP256Sha256;
#[derive(Debug)]
struct EcdsaP256Sha384;
#[derive(Debug)]
struct EcdsaP384Sha256;
#[derive(Debug)]
struct EcdsaP384Sha384;
#[derive(Debug)]
struct Ed25519Verify;
#[derive(Debug)]
struct RsaPkcs1Sha256;
#[derive(Debug)]
struct RsaPkcs1Sha384;
#[derive(Debug)]
struct RsaPkcs1Sha512;
#[derive(Debug)]
struct RsaPssSha256;
#[derive(Debug)]
struct RsaPssSha384;
#[derive(Debug)]
struct RsaPssSha512;

static ECDSA_P256_SHA256: EcdsaP256Sha256 = EcdsaP256Sha256;
static ECDSA_P256_SHA384: EcdsaP256Sha384 = EcdsaP256Sha384;
static ECDSA_P384_SHA256: EcdsaP384Sha256 = EcdsaP384Sha256;
static ECDSA_P384_SHA384: EcdsaP384Sha384 = EcdsaP384Sha384;
static ED25519: Ed25519Verify = Ed25519Verify;
static RSA_PKCS1_SHA256: RsaPkcs1Sha256 = RsaPkcs1Sha256;
static RSA_PKCS1_SHA384: RsaPkcs1Sha384 = RsaPkcs1Sha384;
static RSA_PKCS1_SHA512: RsaPkcs1Sha512 = RsaPkcs1Sha512;
static RSA_PSS_SHA256: RsaPssSha256 = RsaPssSha256;
static RSA_PSS_SHA384: RsaPssSha384 = RsaPssSha384;
static RSA_PSS_SHA512: RsaPssSha512 = RsaPssSha512;

fn verify_p256_prehash(
    public_key: &[u8],
    digest: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    if public_key.first() != Some(&0x04) {
        return Err(InvalidSignature);
    }
    let key =
        p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
    let sig = p256::ecdsa::DerSignature::from_bytes(signature).map_err(|_| InvalidSignature)?;
    key.verify_prehash(digest, &sig)
        .map_err(|_| InvalidSignature)
}

fn verify_p384_prehash(
    public_key: &[u8],
    digest: &[u8],
    signature: &[u8],
) -> Result<(), InvalidSignature> {
    if public_key.first() != Some(&0x04) {
        return Err(InvalidSignature);
    }
    let key =
        p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key).map_err(|_| InvalidSignature)?;
    let sig = p384::ecdsa::DerSignature::from_bytes(signature).map_err(|_| InvalidSignature)?;
    key.verify_prehash(digest, &sig)
        .map_err(|_| InvalidSignature)
}

fn decode_rsa_public_key(public_key: &[u8]) -> Result<rsa::PublicKey, InvalidSignature> {
    let key = rsa::PublicKey::from_pkcs1_der(public_key).map_err(|_| InvalidSignature)?;
    let bits = key.n().bit_width();
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Err(InvalidSignature);
    }
    Ok(key)
}

impl SignatureVerificationAlgorithm for EcdsaP256Sha256 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_p256_prehash(public_key, &Sha256::digest(message), signature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
}

impl SignatureVerificationAlgorithm for EcdsaP256Sha384 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_p256_prehash(public_key, &Sha384::digest(message), signature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA384
    }
}

impl SignatureVerificationAlgorithm for EcdsaP384Sha256 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_p384_prehash(public_key, &Sha256::digest(message), signature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P384
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA256
    }
}

impl SignatureVerificationAlgorithm for EcdsaP384Sha384 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        verify_p384_prehash(public_key, &Sha384::digest(message), signature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_P384
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ECDSA_SHA384
    }
}

impl SignatureVerificationAlgorithm for Ed25519Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key_bytes: &[u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let key =
            ed25519_dalek::VerifyingKey::from_bytes(key_bytes).map_err(|_| InvalidSignature)?;
        let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|_| InvalidSignature)?;
        key.verify_strict(message, &sig)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}

impl SignatureVerificationAlgorithm for RsaPkcs1Sha256 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        decode_rsa_public_key(public_key)?
            .pkcs1v15_verify::<Sha256>(message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_PKCS1_SHA256
    }
}

impl SignatureVerificationAlgorithm for RsaPkcs1Sha384 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        decode_rsa_public_key(public_key)?
            .pkcs1v15_verify::<Sha384>(message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_PKCS1_SHA384
    }
}

impl SignatureVerificationAlgorithm for RsaPkcs1Sha512 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        decode_rsa_public_key(public_key)?
            .pkcs1v15_verify::<Sha512>(message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_PKCS1_SHA512
    }
}

impl SignatureVerificationAlgorithm for RsaPssSha256 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        decode_rsa_public_key(public_key)?
            .pss_verify::<Sha256>(message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_PSS_SHA256
    }
}

impl SignatureVerificationAlgorithm for RsaPssSha384 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        decode_rsa_public_key(public_key)?
            .pss_verify::<Sha384>(message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_PSS_SHA384
    }
}

impl SignatureVerificationAlgorithm for RsaPssSha512 {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        decode_rsa_public_key(public_key)?
            .pss_verify::<Sha512>(message, signature)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_PSS_SHA512
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::Signer as _;
    use p256::ecdsa::signature::hazmat::PrehashSigner as _;

    use super::*;

    fn decode_hex(hex: &str) -> Vec<u8> {
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        let mut out = Vec::with_capacity(bytes.len() / 2);
        for pair in bytes.chunks_exact(2) {
            let hi = (pair[0] as char).to_digit(16).expect("hex digit") as u8;
            let lo = (pair[1] as char).to_digit(16).expect("hex digit") as u8;
            out.push((hi << 4) | lo);
        }
        out
    }

    #[test]
    fn verifies_ecdsa_cross_hashes_and_ed25519_and_rejects_tampering() {
        let msg = b"webpki certificate tbs bytes";

        let p256_sk = p256::ecdsa::SigningKey::from_slice(&[0x51_u8; 32]).expect("P-256");
        let p256_pk = p256_sk.verifying_key().to_sec1_point(false);
        let sig_256_256: p256::ecdsa::DerSignature = p256_sk
            .sign_prehash(&Sha256::digest(msg))
            .expect("sign P-256 SHA-256");
        assert!(
            ECDSA_P256_SHA256
                .verify_signature(p256_pk.as_bytes(), msg, sig_256_256.as_bytes())
                .is_ok()
        );
        assert!(
            ECDSA_P256_SHA256
                .verify_signature(p256_pk.as_bytes(), b"other", sig_256_256.as_bytes())
                .is_err()
        );

        let sig_256_384: p256::ecdsa::DerSignature = p256_sk
            .sign_prehash(&Sha384::digest(msg))
            .expect("sign P-256 SHA-384");
        assert!(
            ECDSA_P256_SHA384
                .verify_signature(p256_pk.as_bytes(), msg, sig_256_384.as_bytes())
                .is_ok()
        );

        let p384_sk = p384::ecdsa::SigningKey::from_slice(&[0x52_u8; 48]).expect("P-384");
        let p384_pk = p384_sk.verifying_key().to_sec1_point(false);
        let sig_384_256: p384::ecdsa::DerSignature = p384_sk
            .sign_prehash(&Sha256::digest(msg))
            .expect("sign P-384 SHA-256");
        assert!(
            ECDSA_P384_SHA256
                .verify_signature(p384_pk.as_bytes(), msg, sig_384_256.as_bytes())
                .is_ok()
        );

        let sig_384_384: p384::ecdsa::DerSignature = p384_sk
            .sign_prehash(&Sha384::digest(msg))
            .expect("sign P-384 SHA-384");
        assert!(
            ECDSA_P384_SHA384
                .verify_signature(p384_pk.as_bytes(), msg, sig_384_384.as_bytes())
                .is_ok()
        );

        // Compressed ECDSA public keys must be refused.
        let p256_compressed = p256_sk.verifying_key().to_sec1_point(true);
        assert!(
            ECDSA_P256_SHA256
                .verify_signature(p256_compressed.as_bytes(), msg, sig_256_256.as_bytes())
                .is_err()
        );

        let ed_sk = ed25519_dalek::SigningKey::from_bytes(&[0x53_u8; 32]);
        let ed_sig = ed_sk.sign(msg).to_bytes();
        assert!(
            ED25519
                .verify_signature(ed_sk.verifying_key().as_bytes(), msg, &ed_sig)
                .is_ok()
        );
        assert!(
            ED25519
                .verify_signature(ed_sk.verifying_key().as_bytes(), b"other", &ed_sig)
                .is_err()
        );
    }

    #[test]
    fn verifies_rsa_pkcs1_and_pss_vectors_and_rejects_1024_bit_keys() {
        let msg = b"iam-tls rsa webpki verification vector";
        let pub_2048 = decode_hex(
            "3082010a02820101009148fbca29808d5780454326140160a49b5a7bd5baddd5b751ca63afabe3df\
             43fe08567cd3dd8693ec152cdb6e9b72bea94d687f3a087cb488e737149824b6f10cbcae42fba28c\
             1292eed697f5aa9bf4edb906dff187976bbc15ec8bd28616494048e4e51973b7be205df132ba32a3\
             c3fc581fbad8dd713e8c4cf0c7e2822e2fc47b42a1f730b5418cf12e081fe9def30e4ac424f709e6\
             3747b2080485c12fc3983bec536c8d06fbe46b156b98ee6e4ea7effac54dad075a47f7f41ad58083\
             46840c298428b6c8ac576885841032d62d58f8f3ce2b7406c2c22c30620905d748aa26924e204296\
             2cfd74646b1f832dbe6103f546d573409fc2c4be4c411980f90203010001",
        );

        let vectors: [(&dyn SignatureVerificationAlgorithm, &str); 6] = [
            (
                &RSA_PKCS1_SHA256,
                "2577520e850ee90e43935ec7d7b156c08ce7d3283991ff44d56fd9895f2adc8cccbf4bd94333c003\
                 1e83e685e3a634055f0af7f64b3a5ac24c5909039ff5c11c92ccf4cab3d1cb0fdc82a21349c0e895\
                 8881fcd4ff2107e0cab79beee14a184eab9304c2b98bbea32f53d247f0dfab5c5fd5d79c134edd7a\
                 c33c7286db2a9dbab8a0cd324bb11c0e3bb2a638ba873654ac39fc7e99dfe27236ea73707e713d1c\
                 d513af2a303a259b33c4d79e5f4ce4ca1e5de9ad973170fc63dc6af954645e3ebc96dd4c093c0a00\
                 49858de23b5e11361fdbddd6c8f566ab572f60a647919f106c96a031f595296a1b95914ac60dd153\
                 2fdeac53d191c470030461516dcd8524",
            ),
            (
                &RSA_PKCS1_SHA384,
                "710f1682ef3ff9b0b253732fbba53ea84337edb8a8df5a49be72a1b37aa06922e563208ffee18686\
                 df2731dc161d344f96612fe34c3b03b0d7897997205024560f3b5cb76781da7e9ed46d87b3a7b9d7\
                 106c8a7b6bab7c66453b9ccc99a692cb2f112cc83d698f78717deee9b230cbef314f521cc2d8423a\
                 e60b845a91889282a7d212cd66c5adce7ee438e84412d14d94942130b9a7a464105041cb2a295f8e\
                 77d16d0219d76a527cb7e0d2a1cfbf4119ee0bd73708dda8580738c7d2acb72d447f83cf1c45b4ea\
                 a9ca5e19b7a82e446ff6c5b5b96f4ee8153c50d05f118b59f412c3dcabad964266cc2e581cf08c2d\
                 d23ee0d5692519dab405fbbc46b49ea6",
            ),
            (
                &RSA_PKCS1_SHA512,
                "7ee2b8e705f5e3a3353f9e6ebdb7c670d36970d3ed30221834c333d4b3bc65b88ac11539d38843c9\
                 08ea0dc83b024eb4dce9b06a20edb2d562f2aaf36c2a2d9ef79021e1e22a2bb06dafa3215328699a\
                 7afe1d473fd4f5e8f30d599b30bcc7ff86ed3e81fdec618cb3ee072b70e928bbd2b6af7368e74571\
                 ab7f226e6b34e0597b95520fb0e21817ed01c653a26fe14d8a072b3c3c544fd9da5b1b95c390be39\
                 1558a74db48071484f945e4fe05638fe9b9417aa444d018699362c8af71919c463ed353b145c6231\
                 48759e9cc0c6875cb1072d221429a60a43e1a156c34917368e5b484a8daa9fe74a8c5daca270747b\
                 af30e0bb0933ac1fa2b1bb4c3d41c7f1",
            ),
            (
                &RSA_PSS_SHA256,
                "1b05fb5c1316178d994c66fd80b8a41c408c4ebf81383909f082613811ee15e028afd4b3c62a561e\
                 f5dd676a925f48efa54db55dad49631c230f856275ee181156385b9576c8ea9ef32e9b4e7621ecf3\
                 f51c7ecceb570b19aeea3fc0e70a7caae68601da5e97fde30ecc89b7fb0c6884cb575d8e8ba98ac5\
                 cd7fbc945a16c7b443b5dc415acf05acc3050273d339a606710cdba88db045625ec318fa66c303df\
                 496d1467db61f1adc246fa63db90db30d252ef50010163619e8a0316ac66ab3255d03807e5a5ced0\
                 bcd32a1eb12ddda6f2583b4efa7887e9eb9dcf6d6cd660ba836f8a0b1ebfe702b96180b08917d10d\
                 e05a3862b1b4761361e9cbf4bf862705",
            ),
            (
                &RSA_PSS_SHA384,
                "326aa04205d5f17c3709b82b264caedbaa5d2955e7d613df23bfb526482c350387c231d380531cb5\
                 1b07d691cb7889412689b3b5aebcf013e80fe99ff46fe7b554afa5ce31f422eecea7303371896bb3\
                 15a04d76cc1eff3b5bebd4aa5d0c792ba3b6926e91a36e5b994a75d30780ea7dbfb90a22b34af3eb\
                 96528c21ce1c19c6e15b40c369a9686b26c5a618928ce69a6932044ecd23c4989e4e96cd3c6adc65\
                 7302ac95bb1be7edfbdbc97447bc53079f74e043c6245fcfe381daa9cc5ef27f837d30080faf51bc\
                 20502ada8a0bc5614800bce0ff7b05e37b2de55dbef2aebab34b5bb25eb31632f4ad0853c8532834\
                 24242c9b4b7636ea867fb9a1b824c310",
            ),
            (
                &RSA_PSS_SHA512,
                "6ef8cf25f09af185c2106dcac9ed5e82e5645d71f622ea730760999b7234835396f98ab672e70854\
                 123118d588b27e6002eb43bcc3292015ddcb1bbfacdf799c04c0446da0705fb6d0ba6e76686b2ba8\
                 0b1966fea70a8809514e59c4ac1a3dab1c0e515e88a1e8623e297c876c407efb4bff2ac3340647a9\
                 0cc4ddedbef27569004ad8ca957c484b0a024f6d049111a4376c553a5e20fa42d253f7342d31dee7\
                 ec8f5b74499d34c761355f993caa7d58d5930fa72c095efa4e9a378cd9c622a209ed942f61e7a7cd\
                 1538b6fceedebaa74e64977cb196e164ff8df9312d9b9e9a728c4d4715036cdf3e5abedcf8a42da2\
                 3997e3b129e10dc30a8d8e19350a04e7",
            ),
        ];

        for (alg, sig_hex) in vectors {
            let mut sig = decode_hex(sig_hex);
            assert!(
                alg.verify_signature(&pub_2048, msg, &sig).is_ok(),
                "{alg:?} must verify valid RSA-2048 vector"
            );
            sig[0] ^= 0x01;
            assert!(
                alg.verify_signature(&pub_2048, msg, &sig).is_err(),
                "{alg:?} must reject tampered signature"
            );
        }

        // 1024-bit RSA key must be refused even with a mathematically valid signature.
        let pub_1024 = decode_hex(
            "30818902818100afb1fc7295d17960e584d35d5447d64c8090bc2f2a062568c44f32286845811bbf\
             353d9bb261c87e493d852eeeec423027fbfbd337a7581a01caf7ad4e6826c0f59a9ccc2683eb20ee\
             668dc8de33c463a27198cc09b597d0f7c31ce4fc9b0778afba1eab1cec5bef00c6e6207723b30150\
             3708d8c1ceff745ecf8e11eb16ef990203010001",
        );
        let sig_1024 = decode_hex(
            "80d4f19f0f1fe59f70fa5801245eff0b764473144e2d50f5cfff630a07076fff19238e7d2a0e6f68\
             b9e31ee54c6ca4b9075e0d33d4bf6598d92fdc09eb3784cf5a2690552455d80283dc82099c7a6ad1\
             3c89b26c57df3472d5b4afcd8266506aded74c6c0db17b65e3117944ad009c0d2eb9fe27a8c743e6\
             431fab114a6b27d4",
        );
        assert!(
            RSA_PKCS1_SHA256
                .verify_signature(&pub_1024, msg, &sig_1024)
                .is_err()
        );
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

    fn encode_pkcs1_rsa_public_key(modulus_be: &[u8]) -> Vec<u8> {
        let needs_zero_prefix = modulus_be.first().is_some_and(|&b| b & 0x80 != 0);
        let n_len = modulus_be.len() + usize::from(needs_zero_prefix);
        let mut body = Vec::with_capacity(n_len + 16);
        body.push(0x02); // INTEGER n
        encode_der_length(&mut body, n_len);
        if needs_zero_prefix {
            body.push(0x00);
        }
        body.extend_from_slice(modulus_be);
        body.extend_from_slice(&[0x02, 0x03, 0x01, 0x00, 0x01]); // INTEGER e = 65537

        let mut der = Vec::with_capacity(body.len() + 4);
        der.push(0x30); // SEQUENCE
        encode_der_length(&mut der, body.len());
        der.extend_from_slice(&body);
        der
    }

    #[test]
    fn decode_rsa_public_key_enforces_minimum_and_maximum_modulus_bounds() {
        // 2047-bit modulus is below MIN_RSA_BITS and must be rejected.
        let mut n_2047 = vec![0xff_u8; 256];
        n_2047[0] = 0x7f;
        let der_2047 = encode_pkcs1_rsa_public_key(&n_2047);
        assert!(decode_rsa_public_key(&der_2047).is_err());

        // Exact 4096-bit odd modulus at MAX_RSA_BITS must be accepted.
        let mut n_4096 = vec![0x80_u8; 512];
        n_4096[511] = 0x01;
        let der_4096 = encode_pkcs1_rsa_public_key(&n_4096);
        let decoded_4096 =
            decode_rsa_public_key(&der_4096).expect("4096-bit RSA modulus must be accepted");
        assert_eq!(decoded_4096.n().bit_width(), MAX_RSA_BITS);

        // 4097-bit, 4104-bit, and 8192-bit moduli exceed MAX_RSA_BITS and must be rejected.
        let mut n_4097 = vec![0x00_u8; 513];
        n_4097[0] = 0x01;
        n_4097[512] = 0x01;
        let der_4097 = encode_pkcs1_rsa_public_key(&n_4097);
        assert!(decode_rsa_public_key(&der_4097).is_err());

        let mut n_4104 = vec![0x80_u8; 513];
        n_4104[512] = 0x01;
        let der_4104 = encode_pkcs1_rsa_public_key(&n_4104);
        assert!(decode_rsa_public_key(&der_4104).is_err());
        assert!(
            RSA_PKCS1_SHA256
                .verify_signature(&der_4104, b"msg", &[0_u8; 513])
                .is_err()
        );
        assert!(
            RSA_PSS_SHA256
                .verify_signature(&der_4104, b"msg", &[0_u8; 513])
                .is_err()
        );

        let mut n_8192 = vec![0x80_u8; 1024];
        n_8192[1023] = 0x01;
        let der_8192 = encode_pkcs1_rsa_public_key(&n_8192);
        assert!(decode_rsa_public_key(&der_8192).is_err());
    }
}
