# Persica Architecture Documentation

These architecture documents explain how Persica and `carozo` are structured, why key boundaries exist, what threats the system defends against, and which durable decisions shaped the workspace.

## Recommended Reading Order

Read these documents in sequence for a complete architectural review, or jump directly to the topic you are auditing:

1. [System Architecture](architecture.md): Review ranked quality goals, architectural constraints, system context, deliberate scope boundaries, building blocks, runtime flows, and deployment topology.
2. [Domain Model](domain-model.md): Study bounded contexts, ubiquitous domain vocabulary, aggregate lifecycles and invariants, wire-to-domain boundaries, and the security audit catalog.
3. [Ports and Adapters](ports-and-adapters.md): Review port existence tests, interface rules, narrow capability contexts, driven port contracts, and automated core purity enforcement.
4. [Threat Model](threat-model.md): Examine trust boundaries, protected assets, adversary profiles, implemented cryptographic and runtime controls, and residual risks.
5. [Architecture Decision Records](../adr/README.md): Browse the immutable, sequentially numbered log of durable architectural decisions and rejected alternatives.
