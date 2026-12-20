//! Writes one PKCS#8 PEM private key for the committed ES256 fixture.
//!
//! The key is written to standard output. Redirect it to a file and set the
//! file mode to 600. The key is a development fixture and it is unsuitable for
//! any deployment that is reachable from a network.
//!
//! The generator is an example rather than a binary in the library, because it
//! is the only place in this crate that can reach an entropy source. The key
//! scalar is drawn from `getrandom`, a development dependency, and the library
//! receives the scalar as a value.

#![allow(
    clippy::disallowed_methods,
    reason = "the fixture generator is the one place that can reach entropy, and the library receives the scalar as a value"
)]

use std::io::{self, Write as _};

use carozo_crypto::Es256SigningKey;

/// The length of a P-256 scalar, in bytes.
const SCALAR_LENGTH: usize = 32;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = generate();
    let pem = key.to_pkcs8_pem()?;
    io::stdout().write_all(pem.as_ref())?;
    Ok(())
}

/// Draws a scalar until the value is in the range that the key accepts.
///
/// A uniform thirty-two-byte value is at or above the P-256 group order with
/// probability near two to the minus thirty-two, so the loop terminates after
/// one draw in practice.
fn generate() -> Es256SigningKey {
    loop {
        let mut scalar = [0_u8; SCALAR_LENGTH];
        getrandom::fill(&mut scalar).expect("the operating system supplies entropy");
        if let Ok(key) = Es256SigningKey::from_scalar(scalar) {
            return key;
        }
    }
}
