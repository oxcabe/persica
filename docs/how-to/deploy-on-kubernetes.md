# Deploy Replicas on Kubernetes

Run two Persica replicas against one writable PostgreSQL 18 primary. First migrate the database and grant access to the runtime role. Then check each replica before you register clients and principals. **Applying the entire Kustomization at once starts these workloads concurrently.**

Use test credentials and an isolated cluster with [native sidecars](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/) and a network plugin that enforces ingress and egress policies. Leave capacity for a third server pod so that Kubernetes can replace one replica at a time during updates.

## Prepare the Images and Manifests

Check `kubectl config get-contexts` and replace `persica-eval` in the commands with your evaluation context. Confirm that the `persica-system` namespace is available. The manifests create it with labels that enforce the restricted Pod Security Standard.

From the repository root, build the [server](../../Containerfile) and the [PostgreSQL sidecar](../../deploy/kubernetes/Containerfile) for your Linux nodes.

```sh
docker build -f Containerfile -t localhost/persica:0.1.0 .
docker build -f deploy/kubernetes/Containerfile \
  -t localhost/persica-pg:0.1.0 .
```

Load both images into each local node or publish them to a registry that the nodes can reach. For registry images, replace both names in the Kustomize `images` field and pin the digests.

Copy the [manifest tree](../../deploy/kubernetes/README.md) to a new private directory outside the checkout. Choose a different path if `~/persica-k8s` already exists.

```sh
mkdir -m 700 ~/persica-k8s && cp -R deploy/kubernetes ~/persica-k8s/
cd ~/persica-k8s/kubernetes
```

Run the remaining `kubectl` commands from this directory. The examples use `base` for built-in resources. If you have cert-manager, a working `ClusterIssuer`, and Prometheus Operator, you can substitute `managed` for `base` in the `kustomize` and `apply -k` commands.

## Configure Connections and Trust

Edit [base/configmap.yaml](../../deploy/kubernetes/base/configmap.yaml) and [base/networkpolicy.yaml](../../deploy/kubernetes/base/networkpolicy.yaml) in the private copy. Both variants use these files.

### Set the Public Address

Set `server.issuer` in the embedded `persica.toml` file to the HTTPS origin that clients use. Migration binds the database to this issuer. The examples use `https://iam.example.test`. Substitute your own hostname in the configuration, certificate, and checks.

Route public traffic to the `persica` Service on port `443`. If a proxy terminates TLS, verify the upstream certificate and negotiate HTTP/2 over TLS 1.3. Keep the `persica-admin` Service on port `8443` private.

Review the [namespace selectors](https://kubernetes.io/docs/concepts/services-networking/network-policies/#behavior-of-to-and-from-selectors) before assigning labels. The following ingress rules admit **every pod in a matching namespace**. Restrict who can assign the labels and who can run pods in those namespaces.

- `iam.example.com/public-ingress=true` grants network access to the public listener.
- `iam.example.com/admin-client=true` and `iam.example.com/metrics-scraper=true` each grant access to the entire administrative listener, including endpoints beyond `/metrics`.

### Connect to PostgreSQL

Create a dedicated database named `persica` with owner `persica_migrator` and a separate login named `persica_app`. Give neither role superuser privileges. Configure PostgreSQL to authenticate each role with its own client certificate.

Both database URLs point to `127.0.0.1:5432` inside the pod. Only the sidecar connects to the primary. It verifies the upstream hostname and uses mutual TLS 1.3. In `stunnel.conf`, set both upstream fields to the hostname on the database certificate. Include the port only in `connect`.

```ini
connect = postgres.database.svc.cluster.local:5432
checkHost = postgres.database.svc.cluster.local
```

Set `pg-ca.crt` in `persica-trust-bundles` to the database certificate authority (CA) bundle. Match the database egress rules for **both** the migration Job and the Deployment to your primary. Check DNS egress for both Jobs and the Deployment.

### Configure Probes and Monitoring

Set `admin-ca.crt` to the CA bundle for Persica. Both the probes and the reconciliation Job use this bundle. Keep a trusted local copy as `admin-ca.crt` for checking individual replicas.

For tracing, configure the collector endpoint, `telemetry-ca.crt`, and collector egress. To omit tracing, remove the `[telemetry]` table, the `telemetry-ca.crt` entry and its projection in the Deployment, and the collector egress rule.

For `managed`, update the [Certificate](../../deploy/kubernetes/managed/certificate.yaml) and [ServiceMonitor](../../deploy/kubernetes/managed/servicemonitor.yaml) to match your issuer, cluster domain, and CA. **The scrape token grants administrative API access.** Remove the monitor from the overlay if the scraper cannot protect this token.

## Review and Apply the Shared Resources

In `base/configmap.yaml`, replace the example registrations in `reconcile-state.toml` with your test clients and principals. Match each verifier path to a projected Secret item and a `stage-credentials` argument in the [reconciliation Job](../../deploy/kubernetes/base/job-reconcile.yaml).

Run `kubectl kustomize base` locally. Check the images, issuer, trust bundles, and workload labels. The output must contain no Secret objects.

Apply the shared resources first. The selector excludes both Jobs and the Deployment.

```sh
kubectl --context persica-eval apply -k base -l '!persica.io/phase'
kubectl --context persica-eval -n persica-system \
  get configmaps,networkpolicies,services,serviceaccounts
```

Check that the namespace contains the expected policies, ConfigMaps, service accounts, and Services before provisioning credentials.

## Provision Credentials

Use your secret manager to create the [Secrets](https://kubernetes.io/docs/concepts/configuration/secret/) in `persica-system`. Follow the names and keys in the [Secret templates](../../deploy/kubernetes/base/secrets.example.yaml). Never apply the placeholder file. Restrict access to Secrets and permission to create pods in this namespace.

- **Database credentials.** Pair `persica-migration-url` with the certificate for `persica_migrator` and `persica-store-url` with the certificate for `persica_app`. Keep both URLs on pod loopback.
- **Server credentials.** Share the [signing key, DPoP nonce secret, and administrative token verifier](manage-keys-and-tls.md) across replicas. Match the signing key filename to `keys.active` and the projected filename. Keep the raw token separate. Only reconciliation and the optional monitor need it.
- **Server TLS.** The server reads a certificate chain and PKCS#8 private key from `persica-tls` in `files` mode. Cover the public hostname, `persica.persica-system.svc.cluster.local`, and `persica-admin.persica-system.svc.cluster.local`. If you change the cluster domain, update the certificate, probes, reconciliation URL, and monitor together.

For `managed`, let cert-manager create `persica-tls` and wait for issuance.

```sh
kubectl --context persica-eval -n persica-system wait \
  --for=condition=Ready certificate/persica-tls --timeout=300s
```

## Migrate and Grant Access

Start one [migration Job](../../deploy/kubernetes/base/job-migrate.yaml). Wait for completion and confirm that the `migrated` log entry names your issuer.

```sh
kubectl --context persica-eval apply -k base -l persica.io/phase=migrate
kubectl --context persica-eval -n persica-system wait \
  --for=condition=complete job/persica-migrate --timeout=300s
kubectl --context persica-eval -n persica-system \
  logs job/persica-migrate -c persica-migrate
```

If migration fails, inspect the logs for `persica-migrate` and `pg-tls-sidecar`. Resolve the cause before retrying.

After success, connect to the migrated database as `persica_migrator`. Run [grant-runtime.sql](../../deploy/postgres/grant-runtime.sql) with `runtime_role=persica_app` and `ON_ERROR_STOP=1` as shown in [Grant Runtime Access](deploy-with-postgresql.md#grant-runtime-access). Wait for `COMMIT` before starting the server.

## Start and Check Both Replicas

Apply the [Deployment](../../deploy/kubernetes/base/deployment.yaml) and wait for the rollout.

```sh
kubectl --context persica-eval apply -k base -l persica.io/phase=serve
kubectl --context persica-eval -n persica-system \
  rollout status deployment/persica --timeout=300s
kubectl --context persica-eval -n persica-system \
  get pods -l app.kubernetes.io/component=server
kubectl --context persica-eval -n persica-system \
  get endpointslices -o yaml
```

Expect two running pods, each with `2/2` containers ready. In the [EndpointSlices](https://kubernetes.io/docs/concepts/services-networking/endpoint-slices/#conditions) for each Service, find both pods by `targetRef.name` and check for `conditions.ready: true`. A terminating pod can still appear during a rollout.

If a pod runs but stays unready, check the signing key, database connection, and CA bundle. Each probe connects to loopback and verifies the certificate against the public Service DNS name. Startup and liveness check `/healthz`. Readiness also checks signing and database access at `/readyz`.

### Compare the Published Keys

Two requests through the Service can reach the same pod. To check each replica separately, forward its public port. Replace the example pod name with one from the preceding output. You need permission to forward ports.

```sh
kubectl --context persica-eval -n persica-system \
  port-forward pod/persica-778697fbfb-94wmx 18080:8080
```

In a second terminal, open the directory that contains your trusted `admin-ca.crt`. Use `curl` with TLS 1.3 and HTTP/2 support. The `--connect-to` option sends requests to the forwarded port while preserving the issuer hostname for TLS.

```sh
curl -fsS --noproxy '*' --http2 --cacert admin-ca.crt \
  --connect-to iam.example.test:443:127.0.0.1:18080 \
  --write-out '\n' https://iam.example.test/readyz \
  https://iam.example.test/oauth2/jwks
```

Expect `"status":"ready"` and the signing key IDs you provisioned. Stop forwarding with `Ctrl+C` and repeat for the other pod. Compare the public keys as well as the IDs.

Finally, request `/.well-known/openid-configuration` through the public origin without port forwarding. Verify that `issuer` exactly matches `server.issuer`.

## Reconcile Registrations

Run one reconciliation at a time after both replicas pass the checks. The Job calls the administrative Service without database credentials.

```sh
kubectl --context persica-eval apply -k base \
  -l persica.io/phase=reconcile
kubectl --context persica-eval -n persica-system wait \
  --for=condition=complete job/persica-reconcile --timeout=300s
kubectl --context persica-eval -n persica-system \
  logs job/persica-reconcile -c persica-reconcile
```

Compare the JSON counts with the intended changes. Earlier writes persist if a later request fails. Review the [collection rules](../reference/configuration.md#declarative-reconciliation) before enabling pruning.

To repeat either Job, confirm that it has finished, save its logs, and delete the finished Job if it still exists. Reapplying a completed Job does not run it again.

## Refresh Pod Credentials

The init containers copy selected Secret files into separate memory-backed volumes at mode `0400` for UID `65532`. Updating a Secret or sending `SIGHUP` leaves those copies unchanged. Kubernetes can refresh [mounted ConfigMaps](https://kubernetes.io/docs/concepts/configuration/configmap/#mounted-configmaps-are-updated-automatically) separately.

1. Update the source Secrets. Before [staging a signing key](rotate-signing-keys.md), add its file to `persica-signing-keys`, the projected items, and the `stage-credentials` arguments in the Deployment. Retain the current files.
2. Apply changed ConfigMaps with the shared resource selector. Apply an edited Deployment with the `serve` selector. A changed pod template starts a rollout.
3. For changes to server Secrets or configuration alone, restart the Deployment explicitly. Include this restart after cert-manager renewals and before the old certificate expires.

```sh
kubectl --context persica-eval -n persica-system \
  rollout restart deployment/persica
kubectl --context persica-eval -n persica-system \
  rollout status deployment/persica --timeout=300s
```

Repeat the [per-replica checks](#start-and-check-both-replicas) before changing the shared signing state. After TLS rotation, verify the active certificate fingerprint through `GET /admin/v1/tls` on each replica. During a token rotation, pause reconciliation until both replicas accept the replacement token. Update the scrape credential as well if you use the monitor.

If the rollout fails, check [which state survives a restart](../reference/state-and-reloads.md). A Deployment rollback restores the pod template only. Restore compatible ConfigMaps and Secrets separately and keep the image compatible with the database schema. For database recovery, stop writes and [restore PostgreSQL](backup-and-restore.md).
