# Security Policy

**Use Persica 0.1.0 for evaluation only.** Do not use it in production. Persica and the Carozo libraries have not undergone an independent security or cryptographic audit. Persica has no OpenID certification.

The [threat model](docs/architecture/threat-model.md) describes the trust assumptions and residual risks. The [protocol profile](docs/reference/conformance-profile.md) distinguishes local test coverage from certification.

## Reporting a Vulnerability

Use [GitHub private vulnerability reporting](https://github.com/oxcabe/persica/security/advisories/new) for this repository. Do not disclose a suspected vulnerability in a public issue, pull request, or discussion.

Include enough information for maintainers to reproduce the issue with test data.

- Identify the affected crate, command, endpoint, or configuration.
- Give the release or Git commit and the Rust toolchain version.
- Describe the minimum steps, sample requests, or test case.
- Explain the impact and the access that someone needs to trigger it.

Remove real tokens, credentials, private keys, and personal data from the report.

## Supported Versions

Security fixes target `main`. Support for the `0.1.x` release line starts with the first published release. Older commits and branches do not receive separate fixes.

## Security Scope

Reports can cover the `persica` server and CLI, the TLS provider, and the `carozo` and `carozo-crypto` libraries. The scope includes the boundaries between listeners, workload identity checks, outbound requests, administrative access, and PostgreSQL transport controls.

The following conditions fall outside the scope of this policy.

- Public development keys, certificates, and password verifiers in the example configurations and fixtures
- Deployments that opt into fixture keys, counter entropy, or insecure database transport
- Compromise of the host operating system, root account, container runtime, or external database host
- Downstream configuration mistakes such as leaked administrative tokens, unsafe redirect URIs, or world-readable secret files

## Disclosure Timeline and Remediation

Maintainers acknowledge a report within 48 hours and assess severity within 5 business days. For confirmed vulnerabilities, the target for a patch is 14 to 30 days, depending on complexity. The coordinated disclosure period lasts up to 90 days. The reporter and maintainers can agree to disclose earlier after a patched release ships.

For published Rust crates, maintainers release patched versions and publish GitHub Security Advisories. Maintainers reserve crate yanks for cases such as active exploitation or silent cryptographic failure.
