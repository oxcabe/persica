//! Pure-Rust TLS 1.3 classical and RFC 10024 hybrid post-quantum key exchange
//! groups.
//!
//! Implements [`X25519_MLKEM768`] (`0x11EC`), [`SECP384R1_MLKEM1024`]
//! (`0x11ED`), [`X25519`], [`SECP256R1`], and [`SECP384R1`] over `ml-kem`,
//! `x25519-dalek`, `p256`, and `p384` with zero C code, zero assembly, and
//! `#![forbid(unsafe_code)]`.
//!
//! # Security invariant
//!
//! Ephemeral encapsulation randomness, P-256 and P-384 private scalars
//! (`NonZeroScalar`, which implements `Zeroize` without `Drop`), X25519
//! ephemeral secrets, ML-KEM shared secrets, and combined shared-secret
//! buffers are explicitly zeroized via [`Zeroizing`] or `zeroize()`. Every
//! peer key share validates exact byte length, explicit uncompressed SEC1 tag
//! `0x04` and curve membership for NIST curves, FIPS 203 section 7.2
//! encapsulation-key modulus bounds for ML-KEM, and X25519 `was_contributory()`
//! before deriving a shared secret. Every group restricts negotiation to
//! TLS 1.3 via `usable_for_version`.

use ml_kem::{
    B32 as MlKemB32, Ciphertext as MlKemCiphertext, Decapsulate as _, DecapsulationKey,
    EncapsulationKey, Key as MlKemKey, KeyExport as _, MlKem768, MlKem1024, Seed as MlKemSeed,
};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::{Zeroize as _, Zeroizing};

/// IANA TLS Supported Group code point for `SecP384r1MLKEM1024` (RFC 10024).
///
/// Kept in sync with [`secp384r1_mlkem1024_group`] via a unit test so any
/// future `rustls` release that promotes `0x11ED` to a named enum variant is
/// caught immediately.
///
/// # Security invariant
///
/// Identifies the exact IANA RFC 10024 code point `0x11ED` without relying on
/// unstandardized private-use code points.
pub const SECP384R1_MLKEM1024_GROUP: NamedGroup = NamedGroup::Unknown(0x11ed);

/// Returns the forward-compatible [`NamedGroup`] representation of IANA code
/// point `0x11ED` (`SecP384r1MLKEM1024`) decoded via `NamedGroup::from(0x11ed)`.
///
/// # Security invariant
///
/// Produces the exact wire code point `0x11ED` registered in RFC 10024.
#[must_use]
pub fn secp384r1_mlkem1024_group() -> NamedGroup {
    NamedGroup::from(0x11ed)
}

/// Byte length of an `ML-KEM-768` encapsulation key.
const MLKEM768_EK_LEN: usize = 1_184;
/// Byte length of an `ML-KEM-768` ciphertext.
const MLKEM768_CT_LEN: usize = 1_088;
/// Byte length of an X25519 public key or shared secret.
const X25519_LEN: usize = 32;

/// Byte length of an uncompressed SEC1 P-256 point.
const P256_POINT_LEN: usize = 65;
/// Byte length of a P-256 Diffie-Hellman x-coordinate shared secret.
const P256_SECRET_LEN: usize = 32;

/// Byte length of an uncompressed SEC1 P-384 point.
const P384_POINT_LEN: usize = 97;
/// Byte length of a P-384 Diffie-Hellman x-coordinate shared secret.
const P384_SECRET_LEN: usize = 48;
/// Byte length of an `ML-KEM-1024` encapsulation key or ciphertext.
const MLKEM1024_LEN: usize = 1_568;
/// Byte length of an ML-KEM shared secret.
const MLKEM_SECRET_LEN: usize = 32;

/// Pure-Rust RFC 10024 `X25519MLKEM768` (`0x11EC`) hybrid key exchange group.
///
/// Wire concatenation order per RFC 10024 section 4.1:
/// - Client share: `ML-KEM-768 ek (1,184 B) || X25519 pub (32 B)` = `1,216 B`
/// - Server share: `ML-KEM-768 ct (1,088 B) || X25519 pub (32 B)` = `1,120 B`
/// - Shared secret: `ML-KEM-768 ss (32 B) || X25519 ss (32 B)` = `64 B`
///
/// # Security invariant
///
/// Validates exact share length, FIPS 203 encapsulation-key bounds, and X25519
/// `was_contributory()` before returning a shared secret.
#[derive(Debug)]
pub struct X25519MlKem768Group;

/// Static [`SupportedKxGroup`] handle for `X25519MLKEM768`.
pub static X25519_MLKEM768: X25519MlKem768Group = X25519MlKem768Group;

struct ActiveX25519MlKem768 {
    mlkem_dk: DecapsulationKey<MlKem768>,
    x25519_secret: x25519_dalek::StaticSecret,
    combined_pub: Vec<u8>,
}

/// Pure-Rust RFC 10024 `SecP384r1MLKEM1024` (`0x11ED`) hybrid key exchange
/// group.
///
/// Wire concatenation order per RFC 10024 section 4.1:
/// - Client share: `P-384 SEC1 uncompressed (97 B) || ML-KEM-1024 ek (1,568 B)` = `1,665 B`
/// - Server share: `P-384 SEC1 uncompressed (97 B) || ML-KEM-1024 ct (1,568 B)` = `1,665 B`
/// - Shared secret: `P-384 x-coord (48 B) || ML-KEM-1024 ss (32 B)` = `80 B`
///
/// # Security invariant
///
/// Validates exact share length, uncompressed SEC1 P-384 curve membership, and
/// FIPS 203 encapsulation-key bounds before returning a shared secret.
#[derive(Debug)]
pub struct SecP384r1MlKem1024Group;

/// Static [`SupportedKxGroup`] handle for `SecP384r1MLKEM1024`.
pub static SECP384R1_MLKEM1024: SecP384r1MlKem1024Group = SecP384r1MlKem1024Group;

struct ActiveSecP384r1MlKem1024 {
    p384_secret: p384::SecretKey,
    mlkem_dk: DecapsulationKey<MlKem1024>,
    combined_pub: Vec<u8>,
}

/// Pure-Rust classical TLS 1.3 `X25519` (`0x001D`) key exchange group.
///
/// # Security invariant
///
/// Rejects non-32-byte shares and non-contributory low-order points via
/// `was_contributory()`, and zeroizes ephemeral secret material on drop.
#[derive(Debug)]
pub struct X25519Group;

/// Static [`SupportedKxGroup`] handle for classical `X25519`.
pub static X25519: X25519Group = X25519Group;

struct ActiveX25519 {
    secret: x25519_dalek::StaticSecret,
    pub_key: [u8; X25519_LEN],
}

/// Pure-Rust classical TLS 1.3 `secp256r1` (`0x0017`) key exchange group.
///
/// # Security invariant
///
/// Enforces explicit 65-byte uncompressed SEC1 (`0x04`) peer point encoding and
/// curve membership, and zeroizes ephemeral P-256 scalars on drop.
#[derive(Debug)]
pub struct SecP256r1Group;

/// Static [`SupportedKxGroup`] handle for classical `secp256r1`.
pub static SECP256R1: SecP256r1Group = SecP256r1Group;

struct ActiveSecP256r1 {
    secret: p256::SecretKey,
    pub_key: Vec<u8>,
}

/// Pure-Rust classical TLS 1.3 `secp384r1` (`0x0018`) key exchange group.
///
/// # Security invariant
///
/// Enforces explicit 97-byte uncompressed SEC1 (`0x04`) peer point encoding and
/// curve membership, and zeroizes ephemeral P-384 scalars on drop.
#[derive(Debug)]
pub struct SecP384r1Group;

/// Static [`SupportedKxGroup`] handle for classical `secp384r1`.
pub static SECP384R1: SecP384r1Group = SecP384r1Group;

struct ActiveSecP384r1 {
    secret: p384::SecretKey,
    pub_key: Vec<u8>,
}

fn fill_os_random(buffer: &mut [u8]) -> Result<(), rustls::Error> {
    getrandom::fill(buffer)
        .map_err(|_| rustls::Error::General("operating system entropy source failed".into()))
}

fn generate_x25519_ephemeral()
-> Result<(x25519_dalek::StaticSecret, [u8; X25519_LEN]), rustls::Error> {
    let mut secret_bytes = Zeroizing::new([0_u8; X25519_LEN]);
    fill_os_random(&mut *secret_bytes)?;
    let secret = x25519_dalek::StaticSecret::from(*secret_bytes);
    let pub_key = *x25519_dalek::PublicKey::from(&secret).as_bytes();
    Ok((secret, pub_key))
}

fn x25519_diffie_hellman(
    secret: &x25519_dalek::StaticSecret,
    peer_slice: &[u8],
) -> Result<x25519_dalek::SharedSecret, rustls::Error> {
    let peer_bytes: [u8; X25519_LEN] = peer_slice
        .try_into()
        .map_err(|_| rustls::Error::from(PeerMisbehaved::InvalidKeyShare))?;
    let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(peer_bytes));
    if !shared.was_contributory() {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    Ok(shared)
}

fn generate_p256_ephemeral() -> Result<p256::SecretKey, rustls::Error> {
    loop {
        let mut scalar = Zeroizing::new([0_u8; P256_SECRET_LEN]);
        fill_os_random(&mut *scalar)?;
        if let Ok(secret) = p256::SecretKey::from_slice(&*scalar) {
            return Ok(secret);
        }
    }
}

fn parse_p256_uncompressed(slice: &[u8]) -> Result<p256::PublicKey, rustls::Error> {
    if slice.len() != P256_POINT_LEN || slice[0] != 0x04 {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    p256::PublicKey::from_sec1_bytes(slice)
        .map_err(|_| rustls::Error::from(PeerMisbehaved::InvalidKeyShare))
}

fn p256_diffie_hellman(
    secret: &p256::SecretKey,
    peer: &p256::PublicKey,
) -> p256::ecdh::SharedSecret {
    let scalar = Zeroizing::new(secret.to_nonzero_scalar());
    p256::ecdh::diffie_hellman(&*scalar, peer.as_affine())
}

fn generate_p384_ephemeral() -> Result<p384::SecretKey, rustls::Error> {
    loop {
        let mut scalar = Zeroizing::new([0_u8; P384_SECRET_LEN]);
        fill_os_random(&mut *scalar)?;
        if let Ok(secret) = p384::SecretKey::from_slice(&*scalar) {
            return Ok(secret);
        }
    }
}

fn parse_p384_uncompressed(slice: &[u8]) -> Result<p384::PublicKey, rustls::Error> {
    if slice.len() != P384_POINT_LEN || slice[0] != 0x04 {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    p384::PublicKey::from_sec1_bytes(slice)
        .map_err(|_| rustls::Error::from(PeerMisbehaved::InvalidKeyShare))
}

fn p384_diffie_hellman(
    secret: &p384::SecretKey,
    peer: &p384::PublicKey,
) -> p384::ecdh::SharedSecret {
    let scalar = Zeroizing::new(secret.to_nonzero_scalar());
    p384::ecdh::diffie_hellman(&*scalar, peer.as_affine())
}

impl SupportedKxGroup for X25519MlKem768Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let mut kem_seed = Zeroizing::new(MlKemSeed::default());
        fill_os_random(kem_seed.as_mut_slice())?;
        let mlkem_dk = DecapsulationKey::<MlKem768>::from_seed(*kem_seed);
        let ek_bytes = mlkem_dk.encapsulation_key().to_bytes();

        let (x25519_secret, x25519_pub) = generate_x25519_ephemeral()?;

        let mut combined_pub = Vec::with_capacity(MLKEM768_EK_LEN + X25519_LEN);
        combined_pub.extend_from_slice(&ek_bytes);
        combined_pub.extend_from_slice(&x25519_pub);

        Ok(Box::new(ActiveX25519MlKem768 {
            mlkem_dk,
            x25519_secret,
            combined_pub,
        }))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        if peer_pub_key.len() != MLKEM768_EK_LEN + X25519_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let (ek_slice, x25519_slice) = peer_pub_key.split_at(MLKEM768_EK_LEN);

        // Validate both peer shares (FIPS 203 encapsulation-key modulus bounds
        // and X25519 contributory check) before running ML-KEM encapsulation.
        let ek_arr = MlKemKey::<EncapsulationKey<MlKem768>>::try_from(ek_slice)
            .map_err(|_| rustls::Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let ek = EncapsulationKey::<MlKem768>::new(&ek_arr)
            .map_err(|_| rustls::Error::from(PeerMisbehaved::InvalidKeyShare))?;

        let (x25519_secret, x25519_our_pub) = generate_x25519_ephemeral()?;
        let x25519_ss = x25519_diffie_hellman(&x25519_secret, x25519_slice)?;

        let mut randomness = Zeroizing::new(MlKemB32::default());
        fill_os_random(randomness.as_mut_slice())?;
        let (ct, mut mlkem_ss) = ek.encapsulate_deterministic(&randomness);

        let mut pub_key = Vec::with_capacity(MLKEM768_CT_LEN + X25519_LEN);
        pub_key.extend_from_slice(&ct);
        pub_key.extend_from_slice(&x25519_our_pub);

        let mut combined_ss = Zeroizing::new([0_u8; MLKEM_SECRET_LEN + X25519_LEN]);
        combined_ss[..MLKEM_SECRET_LEN].copy_from_slice(&mlkem_ss);
        mlkem_ss.zeroize();
        combined_ss[MLKEM_SECRET_LEN..].copy_from_slice(x25519_ss.as_bytes());

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret: SharedSecret::from(&combined_ss[..]),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        if peer_pub_key.len() != MLKEM768_CT_LEN + X25519_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let (ct_slice, x25519_slice) = peer_pub_key.split_at(MLKEM768_CT_LEN);
        let x25519_ss = x25519_diffie_hellman(&self.x25519_secret, x25519_slice)?;

        let ct = MlKemCiphertext::<MlKem768>::try_from(ct_slice)
            .map_err(|_| rustls::Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let mut mlkem_ss = self.mlkem_dk.decapsulate(&ct);

        let mut combined_ss = Zeroizing::new([0_u8; MLKEM_SECRET_LEN + X25519_LEN]);
        combined_ss[..MLKEM_SECRET_LEN].copy_from_slice(&mlkem_ss);
        mlkem_ss.zeroize();
        combined_ss[MLKEM_SECRET_LEN..].copy_from_slice(x25519_ss.as_bytes());
        Ok(SharedSecret::from(&combined_ss[..]))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.combined_pub[MLKEM768_EK_LEN..]))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        let x25519_ss = x25519_diffie_hellman(&self.x25519_secret, peer_pub_key)?;
        Ok(SharedSecret::from(x25519_ss.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl SupportedKxGroup for SecP384r1MlKem1024Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let p384_secret = generate_p384_ephemeral()?;
        let p384_pub = p384_secret.public_key().to_sec1_bytes();

        let mut kem_seed = Zeroizing::new(MlKemSeed::default());
        fill_os_random(kem_seed.as_mut_slice())?;
        let mlkem_dk = DecapsulationKey::<MlKem1024>::from_seed(*kem_seed);
        let ek_bytes = mlkem_dk.encapsulation_key().to_bytes();

        let mut combined_pub = Vec::with_capacity(P384_POINT_LEN + MLKEM1024_LEN);
        combined_pub.extend_from_slice(&p384_pub);
        combined_pub.extend_from_slice(&ek_bytes);

        Ok(Box::new(ActiveSecP384r1MlKem1024 {
            p384_secret,
            mlkem_dk,
            combined_pub,
        }))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        if peer_pub_key.len() != P384_POINT_LEN + MLKEM1024_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let (p384_slice, ek_slice) = peer_pub_key.split_at(P384_POINT_LEN);

        let peer_p384 = parse_p384_uncompressed(p384_slice)?;
        let ek_arr = MlKemKey::<EncapsulationKey<MlKem1024>>::try_from(ek_slice)
            .map_err(|_| rustls::Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let ek = EncapsulationKey::<MlKem1024>::new(&ek_arr)
            .map_err(|_| rustls::Error::from(PeerMisbehaved::InvalidKeyShare))?;

        let our_p384 = generate_p384_ephemeral()?;
        let our_p384_pub = our_p384.public_key().to_sec1_bytes();
        let p384_ss = p384_diffie_hellman(&our_p384, &peer_p384);

        let mut randomness = Zeroizing::new(MlKemB32::default());
        fill_os_random(randomness.as_mut_slice())?;
        let (ct, mut mlkem_ss) = ek.encapsulate_deterministic(&randomness);

        let mut pub_key = Vec::with_capacity(P384_POINT_LEN + MLKEM1024_LEN);
        pub_key.extend_from_slice(&our_p384_pub);
        pub_key.extend_from_slice(&ct);

        let mut combined_ss = Zeroizing::new([0_u8; P384_SECRET_LEN + MLKEM_SECRET_LEN]);
        combined_ss[..P384_SECRET_LEN].copy_from_slice(p384_ss.raw_secret_bytes());
        combined_ss[P384_SECRET_LEN..].copy_from_slice(&mlkem_ss);
        mlkem_ss.zeroize();

        Ok(CompletedKeyExchange {
            group: secp384r1_mlkem1024_group(),
            pub_key,
            secret: SharedSecret::from(&combined_ss[..]),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        secp384r1_mlkem1024_group()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveSecP384r1MlKem1024 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        if peer_pub_key.len() != P384_POINT_LEN + MLKEM1024_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let (p384_slice, ct_slice) = peer_pub_key.split_at(P384_POINT_LEN);
        let peer_p384 = parse_p384_uncompressed(p384_slice)?;
        let p384_ss = p384_diffie_hellman(&self.p384_secret, &peer_p384);

        let ct = MlKemCiphertext::<MlKem1024>::try_from(ct_slice)
            .map_err(|_| rustls::Error::from(PeerMisbehaved::InvalidKeyShare))?;
        let mut mlkem_ss = self.mlkem_dk.decapsulate(&ct);

        let mut combined_ss = Zeroizing::new([0_u8; P384_SECRET_LEN + MLKEM_SECRET_LEN]);
        combined_ss[..P384_SECRET_LEN].copy_from_slice(p384_ss.raw_secret_bytes());
        combined_ss[P384_SECRET_LEN..].copy_from_slice(&mlkem_ss);
        mlkem_ss.zeroize();
        Ok(SharedSecret::from(&combined_ss[..]))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::secp384r1, &self.combined_pub[..P384_POINT_LEN]))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, rustls::Error> {
        let peer_p384 = parse_p384_uncompressed(peer_pub_key)?;
        let p384_ss = p384_diffie_hellman(&self.p384_secret, &peer_p384);
        Ok(SharedSecret::from(p384_ss.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        secp384r1_mlkem1024_group()
    }
}

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let (secret, pub_key) = generate_x25519_ephemeral()?;
        Ok(Box::new(ActiveX25519 { secret, pub_key }))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        if peer_pub_key.len() != X25519_LEN {
            return Err(PeerMisbehaved::InvalidKeyShare.into());
        }
        let (secret, our_pub) = generate_x25519_ephemeral()?;
        let shared = x25519_diffie_hellman(&secret, peer_pub_key)?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519,
            pub_key: our_pub.to_vec(),
            secret: SharedSecret::from(shared.as_bytes().as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveX25519 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let shared = x25519_diffie_hellman(&self.secret, peer_pub_key)?;
        Ok(SharedSecret::from(shared.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl SupportedKxGroup for SecP256r1Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let secret = generate_p256_ephemeral()?;
        let pub_key = secret.public_key().to_sec1_bytes().into_vec();
        Ok(Box::new(ActiveSecP256r1 { secret, pub_key }))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        let peer = parse_p256_uncompressed(peer_pub_key)?;
        let secret = generate_p256_ephemeral()?;
        let pub_key = secret.public_key().to_sec1_bytes().into_vec();
        let shared = p256_diffie_hellman(&secret, &peer);
        Ok(CompletedKeyExchange {
            group: NamedGroup::secp256r1,
            pub_key,
            secret: SharedSecret::from(shared.raw_secret_bytes().as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveSecP256r1 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let peer = parse_p256_uncompressed(peer_pub_key)?;
        let shared = p256_diffie_hellman(&self.secret, &peer);
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp256r1
    }
}

impl SupportedKxGroup for SecP384r1Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        let secret = generate_p384_ephemeral()?;
        let pub_key = secret.public_key().to_sec1_bytes().into_vec();
        Ok(Box::new(ActiveSecP384r1 { secret, pub_key }))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<CompletedKeyExchange, rustls::Error> {
        let peer = parse_p384_uncompressed(peer_pub_key)?;
        let secret = generate_p384_ephemeral()?;
        let pub_key = secret.public_key().to_sec1_bytes().into_vec();
        let shared = p384_diffie_hellman(&secret, &peer);
        Ok(CompletedKeyExchange {
            group: NamedGroup::secp384r1,
            pub_key,
            secret: SharedSecret::from(shared.raw_secret_bytes().as_slice()),
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::secp384r1
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

impl ActiveKeyExchange for ActiveSecP384r1 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        let peer = parse_p384_uncompressed(peer_pub_key)?;
        let shared = p384_diffie_hellman(&self.secret, &peer);
        Ok(SharedSecret::from(shared.raw_secret_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::secp384r1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secp384r1_mlkem1024_constant_matches_rustls_code_point_decoding() {
        assert_eq!(
            SECP384R1_MLKEM1024_GROUP,
            secp384r1_mlkem1024_group(),
            "update SECP384R1_MLKEM1024_GROUP if rustls promotes 0x11ed to a named variant"
        );
    }

    #[test]
    fn classical_groups_round_trip_and_reject_invalid_or_non_contributory_shares() {
        for group in [
            &X25519 as &dyn SupportedKxGroup,
            &SECP256R1 as &dyn SupportedKxGroup,
            &SECP384R1 as &dyn SupportedKxGroup,
        ] {
            assert!(group.usable_for_version(ProtocolVersion::TLSv1_3));
            assert!(!group.usable_for_version(ProtocolVersion::TLSv1_2));

            let client = group.start().expect("client start");
            let server = group
                .start_and_complete(client.pub_key())
                .expect("server start_and_complete");
            let client_ss = client.complete(&server.pub_key).expect("client complete");
            assert_eq!(client_ss.secret_bytes(), server.secret.secret_bytes());
            assert!(group.start_and_complete(&[0_u8; 4]).is_err());
        }

        // Low-order all-zero X25519 share must fail contributory check.
        assert!(X25519.start_and_complete(&[0_u8; 32]).is_err());
        let x_client = X25519.start().expect("x25519 start");
        assert!(x_client.complete(&[0_u8; 32]).is_err());

        // Compressed or off-curve P-256 and P-384 points must be rejected.
        let mut bad_p256 = SECP256R1.start().expect("p256 start").pub_key().to_vec();
        bad_p256[0] = 0x02;
        assert!(SECP256R1.start_and_complete(&bad_p256).is_err());
        let mut off_p256 = SECP256R1.start().expect("p256 start").pub_key().to_vec();
        off_p256[64] ^= 0x01;
        assert!(SECP256R1.start_and_complete(&off_p256).is_err());

        let mut bad_p384 = SECP384R1.start().expect("p384 start").pub_key().to_vec();
        bad_p384[0] = 0x03;
        assert!(SECP384R1.start_and_complete(&bad_p384).is_err());
        let mut off_p384 = SECP384R1.start().expect("p384 start").pub_key().to_vec();
        off_p384[96] ^= 0x01;
        assert!(SECP384R1.start_and_complete(&off_p384).is_err());
    }

    #[test]
    fn x25519_mlkem768_round_trips_and_rejects_malformed_or_low_order_shares() {
        assert!(X25519_MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519_MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
        assert_eq!(X25519_MLKEM768.name(), NamedGroup::X25519MLKEM768);

        let client = X25519_MLKEM768.start().expect("client start");
        assert_eq!(client.pub_key().len(), MLKEM768_EK_LEN + X25519_LEN);
        let (comp_group, comp_pub) = client.hybrid_component().expect("hybrid component");
        assert_eq!(comp_group, NamedGroup::X25519);
        assert_eq!(comp_pub.len(), X25519_LEN);

        let server = X25519_MLKEM768
            .start_and_complete(client.pub_key())
            .expect("server start_and_complete");
        assert_eq!(server.pub_key.len(), MLKEM768_CT_LEN + X25519_LEN);
        let client_secret = client.complete(&server.pub_key).expect("client complete");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(client_secret.secret_bytes().len(), 64);

        assert!(X25519_MLKEM768.start_and_complete(&[0_u8; 32]).is_err());

        let mut bad_ek = X25519_MLKEM768.start().unwrap().pub_key().to_vec();
        bad_ek[..MLKEM768_EK_LEN].fill(0xff);
        assert!(X25519_MLKEM768.start_and_complete(&bad_ek).is_err());

        let mut low_order = X25519_MLKEM768.start().unwrap().pub_key().to_vec();
        low_order[MLKEM768_EK_LEN..].fill(0);
        assert!(X25519_MLKEM768.start_and_complete(&low_order).is_err());

        let client_trunc = X25519_MLKEM768.start().unwrap();
        assert!(client_trunc.complete(&[0_u8; 64]).is_err());

        let client_tamper = X25519_MLKEM768.start().unwrap();
        let mut srv_tamper = X25519_MLKEM768
            .start_and_complete(client_tamper.pub_key())
            .unwrap();
        srv_tamper.pub_key[0] ^= 0x01;
        let implicit_ss = client_tamper.complete(&srv_tamper.pub_key).unwrap();
        assert_ne!(implicit_ss.secret_bytes(), srv_tamper.secret.secret_bytes());

        let client_fb = X25519_MLKEM768.start().unwrap();
        let peer_x25519_secret = x25519_dalek::StaticSecret::from([0x5a_u8; 32]);
        let peer_x25519_pub = x25519_dalek::PublicKey::from(&peer_x25519_secret);
        let (_, client_x25519_bytes) = client_fb.hybrid_component().unwrap();
        let client_x25519_arr: [u8; 32] = client_x25519_bytes.try_into().unwrap();
        let expected_ss =
            peer_x25519_secret.diffie_hellman(&x25519_dalek::PublicKey::from(client_x25519_arr));
        let fb_ss = client_fb
            .complete_hybrid_component(peer_x25519_pub.as_bytes())
            .expect("classical X25519 fallback succeeds");
        assert_eq!(fb_ss.secret_bytes(), expected_ss.as_bytes());
    }

    #[test]
    fn secp384r1_mlkem1024_round_trips_and_rejects_malformed_shares() {
        assert!(SECP384R1_MLKEM1024.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!SECP384R1_MLKEM1024.usable_for_version(ProtocolVersion::TLSv1_2));
        assert_eq!(SECP384R1_MLKEM1024.name(), SECP384R1_MLKEM1024_GROUP);

        let client = SECP384R1_MLKEM1024.start().expect("client start");
        assert_eq!(client.pub_key().len(), P384_POINT_LEN + MLKEM1024_LEN);
        let (comp_group, comp_pub) = client.hybrid_component().expect("hybrid component");
        assert_eq!(comp_group, NamedGroup::secp384r1);
        assert_eq!(comp_pub.len(), P384_POINT_LEN);

        let server = SECP384R1_MLKEM1024
            .start_and_complete(client.pub_key())
            .expect("server start_and_complete");
        assert_eq!(server.pub_key.len(), P384_POINT_LEN + MLKEM1024_LEN);
        let client_secret = client.complete(&server.pub_key).expect("client complete");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(client_secret.secret_bytes().len(), 80);

        let mut off_curve = SECP384R1_MLKEM1024.start().unwrap().pub_key().to_vec();
        off_curve[96] ^= 0x01;
        assert!(SECP384R1_MLKEM1024.start_and_complete(&off_curve).is_err());

        let mut bad_tag = SECP384R1_MLKEM1024.start().unwrap().pub_key().to_vec();
        bad_tag[0] = 0x02;
        assert!(SECP384R1_MLKEM1024.start_and_complete(&bad_tag).is_err());

        let mut bad_ek = SECP384R1_MLKEM1024.start().unwrap().pub_key().to_vec();
        bad_ek[P384_POINT_LEN..].fill(0xff);
        assert!(SECP384R1_MLKEM1024.start_and_complete(&bad_ek).is_err());

        let client_fb = SECP384R1_MLKEM1024.start().unwrap();
        let peer_p384 = generate_p384_ephemeral().unwrap();
        let peer_p384_pub = peer_p384.public_key().to_sec1_bytes();
        let (_, client_p384_bytes) = client_fb.hybrid_component().unwrap();
        let client_p384_pk = parse_p384_uncompressed(client_p384_bytes).unwrap();
        let expected_ss = p384_diffie_hellman(&peer_p384, &client_p384_pk);
        let fb_ss = client_fb
            .complete_hybrid_component(&peer_p384_pub)
            .expect("classical P-384 fallback succeeds");
        assert_eq!(
            fb_ss.secret_bytes(),
            expected_ss.raw_secret_bytes().as_slice()
        );
    }
}
