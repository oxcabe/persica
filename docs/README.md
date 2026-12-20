# Persica Documentation Hub

Use this hub to find the right guide for your task, whether you are evaluating Persica, deploying to production, or embedding the protocol core. Every operational and reference page describes current behavior.

## Start With Your Goal

Follow the reading sequence that matches what you need to accomplish next.

### Evaluating Persica for Your Stack

1. Read the project overview and scope in [Persica Identity Provider](../README.md).
2. Review system boundaries and security assumptions in [System Architecture](architecture/architecture.md) and [Threat Model](architecture/threat-model.md).
3. Inspect standards coverage and verified release measurements in [Protocol and Cryptographic Specifications Reference](reference/specifications.md) and [Performance Benchmarks and Load-Test Results](reference/benchmarks.md).

### Running Locally and Completing Your First Login

1. Start a local server and verify discovery endpoints in [Local Server Quickstart](tutorials/local-quickstart.md).
2. Complete an interactive PKCE and passkey sign-in with [Sample Browser Client](../examples/browser-client/README.md).
3. Inspect exact routes, headers, and cookies in [HTTP Endpoints and Runtime Bounds Reference](reference/http-endpoints.md).

### Deploying and Operating in Production

1. Generate production keys and configure TLS 1.3 in [Managing Signing Keys, Automatic HTTPS, and Credentials](how-to/manage-keys-and-tls.md).
2. Provision durable storage with [Deploying with PostgreSQL Persistence](how-to/deploy-with-postgresql.md) or [Deploying on Kubernetes at Cloud Scale](how-to/deploy-on-kubernetes.md).
3. Secure the headless control plane and scraping in [Operate the Administrative API and Prometheus Metrics](how-to/operate-admin-api-and-metrics.md).
4. Plan recovery procedures with [Operational Failure Analysis](reference/failure-analysis.md).

### Securing Services, Workloads, and MCP Agents

1. Provision asymmetric service accounts, PAR, and DPoP in [Configuring Service Accounts, Pushed Authorization Requests, and DPoP](how-to/configure-services-par-and-dpop.md).
2. Configure secretless workload federation in [Federating Cloud Workloads and Governing Non-Human Identities](how-to/federate-cloud-workloads.md) and [Integrate SPIRE Workload Identities](how-to/integrate-spire.md).
3. Walk through local agent flows in [Sample MCP Agent Client](../examples/mcp-agent-client/README.md), and then configure production policies in [Authorizing MCP Clients and Enterprise Agents](how-to/authorize-mcp-agents.md).

### Embedding Carozo or Contributing

1. Review the pure protocol library guarantees in [`carozo` Protocol Core](../crates/carozo/README.md).
2. Study invariants and capability boundaries in [Domain Model](architecture/domain-model.md) and [Ports and Adapters](architecture/ports-and-adapters.md).
3. Set up your workspace and review durable design choices in [Contributing Guide](../CONTRIBUTING.md) and [Architecture Decision Records](adr/README.md).

## Browse by Directory

Open any directory index to browse all documents in that category:

| Directory | Focus | Index |
| --- | --- | --- |
| `docs/tutorials/` | Guided local exercises and runnable examples | [Tutorials Index](tutorials/README.md) |
| `docs/how-to/` | Step-by-step deployment, security, and operations guides | [How-To Guides Index](how-to/README.md) |
| `docs/reference/` | Schemas, HTTP endpoints, standards, benchmarks, and failure analysis | [Reference Index](reference/README.md) |
| `docs/architecture/` | System design, domain model, port contracts, and threat model | [Architecture Index](architecture/README.md) |
| `docs/adr/` | Numbered log of durable architectural decisions | [Architecture Decision Records](adr/README.md) |

## Project Policies and Governance

Repository-level policies and contributor rules live at the root:

- [Contributing Guide](../CONTRIBUTING.md): Development shell setup, verification gates, purity rules, and Git conventions.
- [Security Policy](../SECURITY.md): Supported versions, security scope, private vulnerability reporting, and disclosure timeline.
- [Agent and Contributor Guide](../AGENTS.md): Workspace crate boundaries, Rust coding rules, and verification commands.
