# Persica Reference

Look up a request, a setting, or a supported feature. For instructions, choose a [how-to guide](../how-to/README.md).

## Application Integration

- Check [OpenID Connect compatibility](conformance-profile.md) for client requirements, exclusions, and local checks.
- Look up [public HTTP endpoints](http-endpoints.md), including request and response fields, cookies, and browser origin rules.
- Find JSON and gRPC operations, credentials, pagination rules, and errors in the [administrative API](admin-api.md).

## Server Operation

- Look up `persica` commands, required options, and exit status in the [command-line reference](cli.md).
- Check TOML fields, defaults, and [reconciliation rules](configuration.md#declarative-reconciliation) in [server configuration](configuration.md).
- Find out [what survives a restart](state-and-reloads.md) and which files each replica needs.
- Check [connection and storage limits](runtime-limits.md) for deadlines and capacities.
- Interpret [logs, metrics, and traces](observability.md) from each process.
- Match symptoms to checks and corrective actions in [failure analysis](failure-analysis.md).

## Evidence and Dependencies

- Compare [benchmark results](benchmarks.md) with targets and test conditions.
- Find the [specifications](specifications.md) behind protocol features.
- Look up [dependency versions](dependencies.md), Rust requirements, and each package's role.
