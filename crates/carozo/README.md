# carozo

Embed [OAuth and OpenID Connect](https://github.com/oxcabe/persica/blob/main/docs/reference/conformance-profile.md) in a Rust authorization server. Your application runs the futures, supplies time, randomness, and storage as needed, and sends the responses. Carozo performs no I/O.

**Use version 0.1.0 for evaluation only.** This prerelease has no production approval, independent security audit, or OpenID certification.

## Run the Discovery Example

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
