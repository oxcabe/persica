# carozo

Carozo is a Rust library for building an [OAuth and OpenID Connect](https://github.com/oxcabe/persica/blob/main/docs/reference/conformance-profile.md) authorization server. Use it to add sign-in, consent, and token issuance to a service that already has its own accounts and storage.

Keep your HTTP framework, async runtime, and database. Carozo performs no I/O. Your application supplies time, randomness, and access to stored data. You can test how the same request behaves before and after a grant expires without waiting or starting a server.

To run a complete identity provider, see [Persica](https://github.com/oxcabe/persica).

**Use version 0.1.0 for evaluation only.** This prerelease has no production approval, independent security audit, or OpenID certification.

## Check a Callback Address

A calendar app registers one address for sign-in. A trailing slash changes the destination. Carozo checks the exact address before the server can send an authorization code there.

```rust
use carozo::{ClientType, RedirectError, RegisteredRedirects};

fn main() -> Result<(), RedirectError> {
    let callback = "https://calendar.example/callback";
    let registered = RegisteredRedirects::new(ClientType::Web, &[callback])?;

    assert!(registered.matches(callback).is_some());
    assert!(registered.matches("https://calendar.example/callback/").is_none());
    Ok(())
}
```

## Run the Examples

From the repository root in the [development shell](https://github.com/oxcabe/persica/blob/main/CONTRIBUTING.md), run the examples and open the local API reference.

```sh
cargo test --locked --doc -p carozo
cargo doc --locked --no-deps -p carozo --open
```

The [crate example](https://github.com/oxcabe/persica/blob/main/crates/carozo/src/lib.rs) calls `discover` with an in-memory key directory. It checks that the authorization endpoint is `https://issuer.example/oauth2/authorize` and that the audit trail is empty. No server or database is required.

## Handle a Sign-In Decision

The [sign-in example](https://github.com/oxcabe/persica/blob/main/crates/carozo/src/signin.rs) calls `submit` for an unknown principal and a valid sign-in. Both calls return a [decision](https://github.com/oxcabe/persica/blob/main/crates/carozo/src/audit/mod.rs). Emit every event in the audit trail in order before responding.

Inspect the value inside [`Outcome::Granted`](https://github.com/oxcabe/persica/blob/main/crates/carozo/src/outcome.rs). `SigninOutcome::Refused` calls for a generic refusal. Only `SigninOutcome::Consent` provides a session and a consent prompt. Handle [`Fault`](https://github.com/oxcabe/persica/blob/main/crates/carozo/src/fault.rs) as an internal failure.

## Check an API Request

The [resource server example](https://github.com/oxcabe/persica/blob/main/crates/persica-testkit/src/suites/services_dpop/resource.rs) checks an access token and a proof of possession. Follow the [verification guide](https://github.com/oxcabe/persica/blob/main/docs/how-to/verify-dpop-requests.md) to run it with a local service.

Licensed under the [Apache License, Version 2.0](https://github.com/oxcabe/persica/blob/main/LICENSE).
