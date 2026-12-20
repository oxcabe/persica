# Persica Architecture

Persica separates protocol decisions from the code that handles network traffic and stored state. Start with the question that brought you here.

- [How does a request cross the system?](architecture.md) Follow [a browser sign-in](architecture.md#a-browser-sign-in) across two replicas or see [how they adopt a new signing key](architecture.md#key-management-model).
- [What does a decision mean?](domain-model.md) Distinguish principals, clients, and token subjects. Follow their lifecycles and the audit events they produce.
- [Where does an adapter belong?](ports-and-adapters.md) Find the capabilities for an operation and see which guarantees an adapter must provide.
- [Which risks remain?](threat-model.md) Review trust boundaries, controls, and their limits.
- [Why did the design take this shape?](../adr/README.md) Read the decisions and the alternatives each one considered.
