# Security Policy

Persica and Carozo are pre-1.0 software and have not yet undergone an independent third-party cryptographic or security audit. Review the [Threat Model](docs/architecture/threat-model.md) and evaluate security controls against your operational requirements before deploying Persica in production.

## Supported Versions

Security fixes target the active `0.1.x` release line and the `main` branch.

| Version | Supported |
| --- | --- |
| `0.1.x` / `main` | Yes |
| Older commits and branches | No |

## Security Scope

Vulnerability reports cover both the deployable Persica server stack and the publishable pure-Rust protocol and cryptographic crates:

- **`persica` server and transport stack:** `persica-server`, `persica-tls`, the `persica` CLI, and declarative `persica reconcile`.
- **Publishable pure-Rust crates:** `carozo` and `carozo-crypto`, including protocol state machines, JOSE codecs, signature verification, constant-time comparisons, and password verification.
- **Deployment security boundaries:** TLS 1.3 and mutual TLS enforcement, SPIFFE trust-domain isolation, SSRF pinning on outbound JWKS and CIMD fetches, administrative listener isolation, and PostgreSQL transport guards.

The following items fall outside the security boundary of this project:

- Committed development keys, certificates, and password verifiers under `fixtures/tls/`, `fixtures/keys/`, `fixtures/credentials/`, and `config/example.toml`.
- Deployments that waive built-in protections through `store.allow_insecure_tcp = true`, fixture-key opt-ins, or counter entropy.
- Compromise of the host operating system, root account, container runtime, or external PostgreSQL host.
- Downstream misconfiguration, including unsafe client redirect URIs, leaked administrative bearer tokens, or world-readable secret files.

## Reporting a Vulnerability

Report suspected security vulnerabilities exclusively through [GitHub Private Vulnerability Reporting](https://github.com/oxcabe/persica/security/advisories/new). Do not open public GitHub issues, pull requests, or public discussions for undisclosed security vulnerabilities.

Include the following information in your report to help maintainers reproduce and triage the issue:

- Affected crate, binary subcommand, endpoint, or configuration surface.
- Exact release version or Git commit hash and Rust toolchain version.
- Minimal reproduction steps, request payloads, or test cases.
- Impact summary describing the violated security invariant and required attacker capabilities.

## Disclosure Timeline and Remediation

Maintainers follow a coordinated disclosure schedule for verified vulnerability reports:

- **Initial acknowledgment:** Within 48 hours of submission.
- **Triage and severity assessment:** Within 5 business days.
- **Patch target:** Within 14 to 30 days depending on protocol or cryptographic complexity.
- **Coordinated disclosure ceiling:** Up to 90 days from initial report, or earlier by mutual agreement after a patched release ships.

For published Rust crates on `crates.io` (`carozo` and `carozo-crypto`), maintainers remediate confirmed vulnerabilities by releasing patched versions and publishing GitHub Security Advisories (GHSA). Maintainers avoid disruptive crate yanks unless active exploitation or silent cryptographic failure warrants yanking an affected release.

Consult the [Threat Model](docs/architecture/threat-model.md) for documented assets, adversary profiles, trust boundaries, and known security assumptions.
