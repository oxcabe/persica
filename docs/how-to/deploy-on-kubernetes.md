# Deploying Persica on Kubernetes

Deploy two Persica replicas against one PostgreSQL 18 database. Run the migration Job before the Deployment and run reconciliation only after both replicas are ready. Applying the whole Kustomization at once starts these workloads concurrently.

## Preparing the Cluster and Images

Use a dedicated namespace in a cluster with [native sidecars](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/) enabled and a network plugin that enforces ingress and egress policies. The namespace enforces the restricted Pod Security Standard. The manifests use `persica-system` and the cluster domain `cluster.local`.

Build both Linux images from the repository root. The [server image](../../Containerfile) contains the shell-free Persica binary. The [PostgreSQL sidecar image](../../deploy/kubernetes/Containerfile) supplies stunnel, a loopback check, and the file installation utility for init containers.

```sh
docker build -f Containerfile -t localhost/persica:0.1.0 .
docker build -f deploy/kubernetes/Containerfile -t localhost/persica-pg:0.1.0 .
```

For a local cluster, load both tags into every node. For production, publish the images for your node architectures to a trusted registry and replace both names with immutable registry digests through the Kustomize `images` field. The [Nix OCI image](manage-keys-and-tls.md#running-the-container-and-local-compose-stack) also supports the server commands.

Copy [the deployment directory](../../deploy/kubernetes/README.md) to a private location. Set `context` to the intended Kubernetes context and `manifest` to the absolute path of your customized `base` or `managed` directory. The base uses only built-in resources. The managed overlay additionally requires cert-manager, a working `ClusterIssuer`, and Prometheus Operator.

## Configuring Network Access and Trust

Edit the [configuration](../../deploy/kubernetes/base/configmap.yaml) and [network policies](../../deploy/kubernetes/base/networkpolicy.yaml) in the private copy.

1. Set `server.issuer` to the public HTTPS origin. Forward public TLS traffic to Service `persica` on port 443. For a terminating proxy, verify upstream TLS and negotiate HTTP/2. Keep `persica-admin` on port 8443 private.
2. Restrict namespace labels to trusted clients. The policies accept public traffic from namespaces labeled `iam.example.com/public-ingress=true`. The labels `iam.example.com/admin-client=true` and `iam.example.com/metrics-scraper=true` grant access to the administrative listener. Verify that DNS and destination pod selectors match your cluster.
3. In `stunnel.conf`, set both `connect` and `checkHost` to the PostgreSQL server name. Include the port only in `connect`. Update the database egress rules for both replicas and the migration Job. The sidecar listens on pod loopback and uses PostgreSQL STARTTLS with mutual TLS 1.3. Keep both database URLs on `127.0.0.1:5432`.
4. In `persica-trust-bundles`, supply PEM CA bundles for the database (`pg-ca.crt`), server (`admin-ca.crt`), and OpenTelemetry collector (`telemetry-ca.crt`). Set the collector endpoint and egress rule. If you omit tracing, remove the `[telemetry]` table and the projected `telemetry-ca.crt` item.
5. For the managed overlay, customize [the Certificate](../../deploy/kubernetes/managed/certificate.yaml) and [the ServiceMonitor](../../deploy/kubernetes/managed/servicemonitor.yaml). Restrict access to the Prometheus installation. Its scrape credential grants administrative API access. Omit the monitor if the scraper cannot protect that credential.

If you change the namespace or cluster domain, update the certificate names, probe URLs, reconciliation URL, and monitoring configuration together.

## Provisioning the Database and Secrets

Create a dedicated database and two login roles without superuser privileges. Make `persica_migrator` the database owner. Use `persica_app` for the replicas. Configure the database to authenticate a separate client certificate for each role.

Render the manifests, review the target, and apply the resources that have no rollout phase. This command installs the namespace, policies, configuration, service accounts, and Services before starting workloads.

```sh
kubectl --context "$context" kustomize "$manifest"
kubectl --context "$context" apply -k "$manifest" -l '!persica.io/phase'
```

Use a secret manager to provision the names and keys in [the Secret examples](../../deploy/kubernetes/base/secrets.example.yaml). Never apply the example file. Use [the key management guide](manage-keys-and-tls.md) to generate shared signing material, the DPoP nonce secret, and the administrative token and verifier. Store the raw token separately from its verifier. Only reconciliation and the optional monitor use the raw token.

Supply `persica-tls` with a server certificate chain and its PKCS#8 private key. The certificate must cover the public hostname and the DNS names of both Services. With the managed overlay, wait for cert-manager to issue this Secret.

```sh
kubectl --context "$context" -n persica-system wait \
  --for=condition=Ready certificate/persica-tls --timeout=300s
```

## Migrating and Starting the Replicas

Run one migration Job. Wait for success before granting runtime access. If the Job fails, inspect the `persica-migrate` and `pg-tls-sidecar` container logs. Resolve the cause and delete the failed Job before retrying.

```sh
kubectl --context "$context" apply -k "$manifest" -l persica.io/phase=migrate
kubectl --context "$context" -n persica-system wait \
  --for=condition=complete job/persica-migrate --timeout=300s
kubectl --context "$context" -n persica-system logs job/persica-migrate -c persica-migrate
```

As the database owner, grant runtime access in the dedicated Persica database. The example assumes that the `public` schema contains only Persica tables. The server updates publication revisions and the signing retention interval. Keep the migration ledger and issuer binding protected.

```sql
BEGIN;
GRANT USAGE ON SCHEMA public TO persica_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO persica_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO persica_app;
REVOKE INSERT, UPDATE, DELETE ON instance, _sqlx_migrations FROM persica_app;
GRANT UPDATE (key_revision, client_revision, max_signing_lifetime_ms)
  ON instance TO persica_app;
REVOKE UPDATE, DELETE ON audit_event FROM persica_app;
REVOKE DELETE ON signing_key FROM persica_app;
COMMIT;
```

Start the Deployment and inspect the endpoints for each Service.

```sh
kubectl --context "$context" apply -k "$manifest" -l persica.io/phase=serve
kubectl --context "$context" -n persica-system rollout status deployment/persica --timeout=300s
kubectl --context "$context" -n persica-system get endpointslices
```

Both Services select only server pods. The startup and liveness probes run `persica probe` against `/healthz`. Readiness checks `/readyz`, including PostgreSQL availability. Each probe connects to pod loopback and verifies the certificate against the Service DNS name over TLS 1.3 and HTTP/2. A database outage removes the replicas from ready endpoints while liveness continues to check the process.

## Reconciling Clients and Principals

Replace the example registrations in `reconcile-state.toml` before applying the configuration. Match the Secret items and `stage-credentials` arguments in [the reconciliation Job](../../deploy/kubernetes/base/job-reconcile.yaml) to the verifier files. The Job uses the private administrative Service without database credentials. Review the [collection rules](../reference/configuration.md#declarative-reconciliation) before enabling pruning.

```sh
kubectl --context "$context" apply -k "$manifest" -l persica.io/phase=reconcile
kubectl --context "$context" -n persica-system wait \
  --for=condition=complete job/persica-reconcile --timeout=300s
kubectl --context "$context" -n persica-system logs job/persica-reconcile -c persica-reconcile
```

Run only one reconciliation at a time. To repeat a Job, first verify completion, save its logs, and delete the completed Job if it still exists. Reapplying a completed Job does not run it again.

## Rotating Credentials and Recovering a Deployment

The init containers run as UID `65532`. They copy selected files from group-readable projections to separate memory-backed volumes at mode `0400`. Each consumer mounts only its own copy read-only. This preserves owner-only permissions when Kubernetes sets the volume group.

The copies remain fixed for the lifetime of the pod. After changing a Secret or configuration, restart the Deployment and check readiness. Automate this rollout after cert-manager renewals and before the current certificate expires. Updating a Secret or sending `SIGHUP` alone does not update the copies.

```sh
kubectl --context "$context" -n persica-system rollout restart deployment/persica
kubectl --context "$context" -n persica-system rollout status deployment/persica --timeout=300s
```

Before promoting a signing key, add its file to `persica-signing-keys`, the projected Secret items, and the `stage-credentials` arguments in [the Deployment](../../deploy/kubernetes/base/deployment.yaml). Roll out the file to every replica first. Retain all keys that the shared key set requires. Verify the active certificate fingerprint through `GET /admin/v1/tls` and inspect the public key set after the rollout.

If a rollout fails, restore the previous configuration and Secrets. Use `kubectl rollout undo` only with a replica revision compatible with the database schema. For database recovery, stop writes and follow [Backing Up and Restoring PostgreSQL State](backup-and-restore.md).
