# carozo-crypto

Use `carozo-crypto` to sign and verify messages or check passwords in Rust. Import the package as `carozo_crypto`. For OAuth and OpenID Connect decisions, use [carozo](https://github.com/oxcabe/persica/tree/main/crates/carozo).

**Use version 0.1.0 for evaluation only.** This prerelease has no production approval or independent security audit.

## Sign and Verify a Message

The fixed private key is a test fixture. Never use it to sign application data.

```rust
use carozo_crypto::{CryptoError, Es256SigningKey};

fn main() -> Result<(), CryptoError> {
    let key = Es256SigningKey::from_scalar([1_u8; 32])?;
    let signature = key.sign(b"example message");
    let public = key.public_key();

    assert!(public.verify(b"example message", &signature));
    assert!(!public.verify(b"changed message", &signature));
    Ok(())
}
```

Your application supplies and protects the keys, generates fresh random salts for passwords, and supplies randomness for operations that require it. The crate performs no I/O. It supports RSA only to verify external `RS256` and `PS256` signatures.

## Run the Example

From the repository root in the [development shell](https://github.com/oxcabe/persica/blob/main/CONTRIBUTING.md), run the tests and open the local API reference.

```sh
cargo test --locked --doc -p carozo-crypto
cargo doc --locked --no-deps -p carozo-crypto --open
```

The example checks that changing the message invalidates the signature. A key import failure returns a [typed error](https://github.com/oxcabe/persica/blob/main/crates/carozo-crypto/src/error.rs). For password checks, see [`PasswordVerdict`](https://github.com/oxcabe/persica/blob/main/crates/carozo-crypto/src/password.rs).

Licensed under the [Apache License, Version 2.0](https://github.com/oxcabe/persica/blob/main/LICENSE).
