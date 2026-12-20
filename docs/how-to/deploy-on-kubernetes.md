# Deploy Replicas on Kubernetes

Rehearse a deployment of two Persica replicas against one PostgreSQL 18 primary. Use an isolated evaluation cluster and test credentials. Run migration, start the replicas, and then reconcile registrations. **Applying the entire Kustomization at once starts these workloads concurrently.**

## Prepare the Images and Manifests

Use a cluster with [native sidecars](https://kubernetes.io/docs/concepts/workloads/pods/sidecar-containers/), a network plugin that enforces ingress and egress policies, and capacity for a third pod during updates. Reserve the `persica-system` namespace for this deployment. Its labels enforce the restricted Pod Security Standard.

From the repository root, build the [server](../../Containerfile) and the [PostgreSQL sidecar](../../deploy/kubernetes/Containerfile) for your Linux nodes.

```sh
docker build -f Containerfile -t localhost/persica:0.1.0 .
docker build -f deploy/kubernetes/Containerfile -t localhost/persica-pg:0.1.0 .
```

Load both images into each local node or publish them to a registry that the nodes can reach. For registry images, replace both names using the Kustomize `images` field and pin the digests.

Copy the manifest tree to a private directory. Use `base` for built-in resources.

```sh
umask 077
work=$(mktemp -d)
cp -R deploy/kubernetes "$work/"
manifest="$work/kubernetes/base"
```

For the managed overlay, set `manifest="$work/kubernetes/managed"`. This variant requires cert-manager, a working `ClusterIssuer`, and Prometheus Operator.

## Configure Connections and Trust

Edit [the ConfigMaps](../../deploy/kubernetes/base/configmap.yaml) and [network policies](../../deploy/kubernetes/base/networkpolicy.yaml) in the private copy of `base`. Both variants use these files.

1. Set `server.issuer` to your public HTTPS origin before migration. Route public traffic to Service `persica` on port `443`. If a proxy terminates TLS, verify the upstream certificate and negotiate HTTP/2 over TLS 1.3. Keep `persica-admin` on port `8443` private.
2. Check the [namespace selectors](https://kubernetes.io/docs/concepts/services-networking/network-policies/#behavior-of-to-and-from-selectors). The public ingress rule admits all pods from namespaces labeled `iam.example.com/public-ingress=true`. The labels `iam.example.com/admin-client=true` and `iam.example.com/metrics-scraper=true` grant network access to the entire administrative listener. Restrict who can assign these labels and who can run pods in these namespaces.
3. Set `connect` and `checkHost` in `stunnel.conf` to the PostgreSQL hostname. Include the port only in `connect`. Set `pg-ca.crt` to the database CA bundle. Adapt the database egress rules for migration and serving. Check DNS egress for both Jobs and the Deployment.
4. Set `admin-ca.crt` to the CA bundle for Persica. Probes and reconciliation use it. Configure the collector endpoint, `telemetry-ca.crt`, and collector egress. To omit tracing, remove `[telemetry]`, the projected `telemetry-ca.crt` item in the Deployment, and the collector egress rule.
5. Replace the registrations in `reconcile-state.toml` with your test clients and principals. Match verifier paths to the projected Secret items and `stage-credentials` arguments in the [reconciliation Job](../../deploy/kubernetes/base/job-reconcile.yaml).

For `managed`, update the [Certificate](../../deploy/kubernetes/managed/certificate.yaml) and [ServiceMonitor](../../deploy/kubernetes/managed/servicemonitor.yaml). The scrape token grants administrative API access. Remove the monitor from the overlay if the scraper cannot protect this token.

## Review and Apply the Shared Resources

Render locally with `kubectl kustomize "$manifest"`. Check the images, issuer, trust bundles, and workload labels. The output must contain no Secret objects. Confirm the target context and substitute its name for `persica-eval`.

```sh
kubectl config get-contexts
context=persica-eval
kubectl --context "$context" apply -k "$manifest" -l '!persica.io/phase'
```

This selector excludes both Jobs and the Deployment. Check that the namespace, policies, ConfigMaps, service accounts, and Services exist before continuing.

## Provision Credentials

Create a dedicated database named `persica` with owner `persica_migrator` and a separate runtime login `persica_app`. Give neither role superuser privileges. Provision the names and keys in the [Secret templates](../../deploy/kubernetes/base/secrets.example.yaml) through your secret manager. Never apply the placeholder file.

- **Database connections** use separate client certificates for migration and runtime. Configure PostgreSQL to authenticate the matching role. Both database URLs target `127.0.0.1:5432`. The pod-local sidecar verifies the upstream hostname and uses mutual TLS 1.3.
- **Server credentials** include a [signing key, DPoP nonce secret, and administrative token verifier](manage-keys-and-tls.md) shared by both replicas. Match the signing key filename to `keys.active` and the projected filename. Keep the raw token separate. Only reconciliation and the optional monitor need it.
- **Server TLS** uses `persica-tls` in `files` mode. Supply the certificate chain and PKCS#8 private key. The certificate must cover the public hostname, `persica.persica-system.svc.cluster.local`, and `persica-admin.persica-system.svc.cluster.local`. If you change the cluster domain, update the certificate, probes, reconciliation URL, and monitor together.

For `managed`, let cert-manager create `persica-tls` and wait for issuance.

```sh
kubectl --context "$context" -n persica-system wait \
  --for=condition=Ready certificate/persica-tls --timeout=300s
```

## Migrate and Grant Access

Start one [migration Job](../../deploy/kubernetes/base/job-migrate.yaml). Wait for completion and confirm that the `migrated` log entry names your issuer.

```sh
kubectl --context "$context" apply -k "$manifest" -l persica.io/phase=migrate
kubectl --context "$context" -n persica-system wait \
  --for=condition=complete job/persica-migrate --timeout=300s
kubectl --context "$context" -n persica-system logs job/persica-migrate -c persica-migrate
```

If migration fails, inspect the logs for `persica-migrate` and `pg-tls-sidecar`. Resolve the cause before retrying. After success, connect to the migrated database as `persica_migrator` and [grant runtime access](deploy-with-postgresql.md#grant-runtime-access) to `persica_app`.

## Start and Check Both Replicas

Apply the [Deployment](../../deploy/kubernetes/base/deployment.yaml) only after granting access.

```sh
kubectl --context "$context" apply -k "$manifest" -l persica.io/phase=serve
kubectl --context "$context" -n persica-system rollout status deployment/persica --timeout=300s
kubectl --context "$context" -n persica-system get pods -l app.kubernetes.io/component=server
kubectl --context "$context" -n persica-system get endpointslices -o yaml
```

Expect two ready server pods. In the [EndpointSlices](https://kubernetes.io/docs/concepts/services-networking/endpoint-slices/#conditions), check that each Service has an endpoint with `conditions.ready: true` for each pod. A terminating pod can still appear during a rollout.

Each pod runs `persica probe` against loopback with the public Service DNS name for certificate verification. Startup and liveness check `/healthz`. Readiness checks signing and database access at `/readyz`.

To check one replica directly, set `pod` to its name and forward the public listener from a terminal with port-forward permission.

```sh
kubectl --context "$context" -n persica-system port-forward "pod/$pod" 18080:8080
```

In a second terminal, set `ca` to the path of a trusted local copy of `admin-ca.crt`. Use `curl` with TLS 1.3 and HTTP/2 support.

```sh
host=persica.persica-system.svc.cluster.local
curl -fsS --noproxy '*' --http2 --cacert "$ca" --resolve "$host:18080:127.0.0.1" \
  --write-out '\n' "https://$host:18080/readyz" "https://$host:18080/oauth2/jwks"
```

Check for `"status":"ready"` and the expected signing key IDs. Stop forwarding with `Ctrl+C` and repeat for the other pod. Separately check that `/.well-known/openid-configuration` at the public origin returns the exact configured issuer.

## Reconcile Registrations

Run one reconciliation at a time after both replicas pass the checks. The Job calls the administrative Service without database credentials.

```sh
kubectl --context "$context" apply -k "$manifest" -l persica.io/phase=reconcile
kubectl --context "$context" -n persica-system wait \
  --for=condition=complete job/persica-reconcile --timeout=300s
kubectl --context "$context" -n persica-system logs job/persica-reconcile -c persica-reconcile
```

Compare the JSON counts with the intended changes. Earlier writes persist if a later request fails. Review the [collection rules](../reference/configuration.md#declarative-reconciliation) before enabling pruning.

To repeat either Job, confirm that it has finished, save its logs, and delete the finished Job if it still exists. Reapplying a completed Job does not run it again.

## Refresh Pod Credentials

The init containers copy selected Secret files into separate memory-backed volumes at mode `0400` for UID `65532`. These copies remain fixed for the life of each pod. Updating a Secret or sending `SIGHUP` leaves the copies unchanged. Kubernetes can refresh [mounted ConfigMaps](https://kubernetes.io/docs/concepts/configuration/configmap/#mounted-configmaps-are-updated-automatically) separately.

1. Update the source Secrets. Before [staging a signing key](rotate-signing-keys.md), add its file to `persica-signing-keys`, the projected items, and the `stage-credentials` arguments in the Deployment. Retain the current files.
2. Apply any changed ConfigMaps with the shared resource selector. Apply any edited Deployment with the `serve` selector. A changed pod template starts a rollout. For changes to Secrets or configuration alone, restart the Deployment explicitly. Include this restart after cert-manager renewals and before the old certificate expires.

```sh
kubectl --context "$context" -n persica-system rollout restart deployment/persica
kubectl --context "$context" -n persica-system rollout status deployment/persica --timeout=300s
```

Repeat the [per-replica checks](#start-and-check-both-replicas) before changing the shared signing state. After TLS rotation, verify the active certificate fingerprint through `GET /admin/v1/tls` on each replica. During a token rotation, pause reconciliation until both replicas accept the replacement token. Update the scrape credential as well if you use the monitor.

If the rollout fails, check [which state survives a restart](../reference/state-and-reloads.md). A Deployment rollback restores the pod template only. Restore compatible ConfigMaps and Secrets separately and keep the image compatible with the database schema. For database recovery, stop writes and [restore PostgreSQL](backup-and-restore.md).
