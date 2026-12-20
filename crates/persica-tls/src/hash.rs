//! SHA-256 and SHA-384 transcript hashing adapters for `rustls`.

use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};
use sha2::digest::Digest;
use sha2::{Sha256, Sha384};

/// Static SHA-256 [`Hash`] provider.
pub(crate) static SHA256: Sha256Hash = Sha256Hash;

/// Static SHA-384 [`Hash`] provider.
pub(crate) static SHA384: Sha384Hash = Sha384Hash;

/// Pure-Rust SHA-256 provider.
pub(crate) struct Sha256Hash;

/// Pure-Rust SHA-384 provider.
pub(crate) struct Sha384Hash;

struct DigestContext<D>(D);

impl<D> Context for DigestContext<D>
where
    D: Digest + Clone + Send + Sync + 'static,
{
    fn fork_finish(&self) -> Output {
        Output::new(&self.0.clone().finalize())
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(DigestContext(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> Output {
        Output::new(&self.0.finalize())
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

impl Hash for Sha256Hash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(DigestContext(Sha256::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        Output::new(&Sha256::digest(data))
    }

    fn output_len(&self) -> usize {
        32
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
}

impl Hash for Sha384Hash {
    fn start(&self) -> Box<dyn Context> {
        Box::new(DigestContext(Sha384::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        Output::new(&Sha384::digest(data))
    }

    fn output_len(&self) -> usize {
        48
    }

    fn algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA384
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use core::fmt::Write as _;
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    #[test]
    fn sha256_and_sha384_match_fips_180_4_vectors_and_incremental_fork() {
        // FIPS 180-4 SHA-256("abc")
        let expected_256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(SHA256.output_len(), 32);
        assert_eq!(SHA256.algorithm(), HashAlgorithm::SHA256);
        assert_eq!(hex(SHA256.hash(b"abc").as_ref()), expected_256);

        let mut ctx = SHA256.start();
        ctx.update(b"a");
        let mut forked = ctx.fork();
        ctx.update(b"bc");
        assert_eq!(hex(ctx.fork_finish().as_ref()), expected_256);
        assert_eq!(hex(ctx.finish().as_ref()), expected_256);
        forked.update(b"bc");
        assert_eq!(hex(forked.finish().as_ref()), expected_256);

        // FIPS 180-4 SHA-384("abc")
        let expected_384 = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
        assert_eq!(SHA384.output_len(), 48);
        assert_eq!(SHA384.algorithm(), HashAlgorithm::SHA384);
        assert_eq!(hex(SHA384.hash(b"abc").as_ref()), expected_384);

        let mut ctx384 = SHA384.start();
        ctx384.update(b"ab");
        let forked384 = ctx384.fork();
        ctx384.update(b"c");
        assert_eq!(hex(ctx384.finish().as_ref()), expected_384);
        assert_ne!(hex(forked384.finish().as_ref()), expected_384);
    }
}
