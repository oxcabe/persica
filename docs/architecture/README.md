# Persica Architecture

Persica separates protocol decisions from the code that handles network traffic and stored state. Start with the question that brought you here.

- [How does a request cross the system?](architecture.md) Follow the main components and see what changes when several replicas serve one issuer.
- [What does a decision mean?](domain-model.md) Distinguish principals, clients, and token subjects. Follow their lifecycles and the audit events they produce.
- [Where does an adapter belong?](ports-and-adapters.md) See how the protocol core asks for time, storage, and other capabilities.
- [Which risks remain?](threat-model.md) Review trust boundaries, controls, and their limits.
- [Why did the design take this shape?](../adr/README.md) Read the decisions and the alternatives each one considered.
