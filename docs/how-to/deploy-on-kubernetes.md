# Deploying on Kubernetes at Cloud Scale

This guide shows how to deploy stateless `persica` replicas on Kubernetes using the hardened Kustomize base in [deploy/kubernetes/base](../../deploy/kubernetes/base/kustomization.yaml). Follow these procedures to run `persica` with a PostgreSQL 18 mutual TLS (mTLS) native sidecar, `cert-manager` P-384 automatic certificate renewal, declarative client and principal reconciliation, live `SIGHUP` administrative token rotation, bounded static CSS branding, OpenTelemetry OTLP trace export, Prometheus scraping, and safe rollbacks.

## Deployment Topology and Prerequisites

Every `persica` replica runs as non-root UID `65532` inside a read-only root filesystem with Restricted Pod Security Standards, dropped Linux capabilities, and the `RuntimeDefault` seccomp profile. Public protocol traffic (`:8080`) and isolated administrative traffic (`:8443`) remain separated across distinct Services and `NetworkPolicy` resources.

```mermaid
flowchart LR
    Ingress["Public Ingress Namespace"] -->|"TLS 1.3 h2 :443 -> :8080"| PublicSvc["Service persica"]
    PublicSvc --> Server["persica Replicas (UID 65532)"]
    AdminClients["Admin and Prometheus Namespaces"] -->|"TLS 1.3 h2 :8443"| AdminSvc["Service persica-admin"]
    Reconcile["Job persica-reconcile (No DB Access)"] -->|"TLS 1.3 h2 :8443"| AdminSvc
    AdminSvc --> Server
    CertMgr["cert-manager P-384 Certificate"] -.->|"Mode-0400 Secret"| Server
    Server -->|"Loopback 127.0.0.1:5432"| Sidecar["Native Sidecar pg-tls-sidecar"]
    Sidecar -->|"TLS 1.3 mTLS :5432"| Postgres["Managed PostgreSQL 18"]
    Server -->|"OTLP gRPC TLS :4317"| Collector["OpenTelemetry Collector"]
```

Before applying the manifests, verify that your cluster satisfies the following prerequisites:

- Kubernetes 1.29 or later with native sidecar support (`initContainers` with `restartPolicy: Always`) enabled.
- A CNI plugin that enforces `NetworkPolicy` ingress and egress rules.
- `cert-manager` installed with a working `ClusterIssuer` (default `cluster-ca-issuer`, overridden in your environment overlay).
- Prometheus Operator CRDs installed when applying `base/servicemonitor.yaml`.
- Managed PostgreSQL 18 reachable over TLS 1.3 with client certificate authentication enabled.

## Rendering the Base and Provisioning Mode-0400 Secrets

Inspect the rendered Kustomize base offline before writing an environment overlay:

```sh
kubectl kustomize deploy/kubernetes/base
```

The base excludes `base/secrets.example.yaml` from `kustomization.yaml` so placeholder credentials never render into cluster manifests. Create a private overlay outside this repository and prepare your Secrets before starting workloads:

1. **Pin images and configure environment identifiers:**
   - Pin the `persica` and `pg-tls-sidecar` container images by immutable registry digest.
   - Replace `server.issuer`, `Certificate` `dnsNames`, `issuerRef`, and upstream PostgreSQL hostnames in `configmap.yaml`.
   - To build the reproducible Linux OCI image locally on Linux, run `nix build .#persica-oci` (or target `nix build .#packages.aarch64-linux.persica-oci` or `nix build .#packages.x86_64-linux.persica-oci`).
2. **Populate trust bundles and namespace labels:**
   - Populate real PEM CA bundles in `persica-trust-bundles` (`telemetry-ca.crt`, `pg-ca.crt`, and `admin-ca.crt`).
   - Label cluster namespaces with `iam.example.com/public-ingress=true`, `iam.example.com/metrics-scraper=true`, and `iam.example.com/admin-client=true` to match `base/networkpolicy.yaml`.
3. **Generate credentials offline:**
   - Generate signing keys, DPoP nonce secrets, administrative token verifiers, and principal Argon2id verifiers with `persica keygen` and `persica hash-password`.
   - Match the secret names and keys documented in [secrets.example.yaml](../../deploy/kubernetes/base/secrets.example.yaml).
4. **Mount every secret volume with `defaultMode: 0400`:**
   - `persica` refuses any private key or secret file that grants group or world permission bits.
   - On clusters where kubelet widens Secret group permissions under `fsGroup`, project secrets through a Secrets Store CSI Driver or Kubernetes user namespaces that preserve mode `0400` ownership for UID `65532`.

## Protecting PostgreSQL Transport with a Loopback mTLS Sidecar

To keep the default build free of C and assembly, `persica` connects to PostgreSQL via `sqlx` with `tls-none` and refuses non-loopback cleartext TCP connection URIs at startup unless `store.allow_insecure_tcp = true` is explicitly configured.

In `base/deployment.yaml` and `base/job-migrate.yaml`, `persica` connects to `127.0.0.1:5432` inside the pod network namespace while the Kubernetes 1.29 native sidecar `pg-tls-sidecar` initiates PostgreSQL STARTTLS (`protocol = pgsql`) and authenticates to managed PostgreSQL 18 over verified TLS 1.3 mTLS. Keeping database traffic on pod loopback satisfies the startup guard with `store.allow_insecure_tcp` omitted (`false`). Because `pg-tls-sidecar` is declared as a native sidecar container in `job-migrate.yaml`, kubelet terminates the sidecar automatically when `persica migrate` exits.

If your cluster already encrypts pod-to-database traffic through a cluster-wide mTLS service mesh and you omit `pg-tls-sidecar`, set `store.allow_insecure_tcp = true` in your overlay `persica.toml` only after confirming that the mesh enforces mutual authentication on port `5432`.

## Running One-Shot Migration and Deploying Replicas

Apply your overlay in ordered steps so database migrations finish before serving replicas start:

1. Create the `persica-system` namespace, `persica-trust-bundles`, `persica-config`, and all required mode-`0400` Secrets.
2. Apply `job-migrate.yaml` through your overlay and wait for completion:

```sh
kubectl -n persica-system wait --for=condition=complete job/persica-migrate --timeout=180s
```

3. Apply the `Certificate`, `Deployment`, `Service`, `NetworkPolicy`, `PodDisruptionBudget`, and `ServiceMonitor` resources from your overlay and wait for rollout readiness:

```sh
kubectl -n persica-system rollout status deployment/persica --timeout=180s
```

The base `Deployment` configures `replicas: 2`, `PodDisruptionBudget` (`minAvailable: 1`), pod anti-affinity, and HTTPS `httpGet` probes on `/readyz` and `/healthz`. On clusters where kubelet disables HTTP/2 (`ALPN h2`) on HTTPS probes, patch the probes to `tcpSocket` on port `https` in your overlay.

## Reconciling Clients and Principals Declaratively

Run `base/job-reconcile.yaml` after `deployment/persica` becomes ready to converge OAuth clients and principals from `reconcile-state.toml`:

```sh
kubectl -n persica-system wait --for=condition=complete job/persica-reconcile --timeout=180s
```

The `persica-reconcile` Job runs the same distroless `persica` image under the `persica-reconcile` service account with zero PostgreSQL credentials. It connects to `https://persica-admin.persica-system.svc.cluster.local:8443` over TLS 1.3 and HTTP/2 using `--admin-token-file /run/secrets/admin-client/token` and `--ca-bundle /etc/persica/tls/ca.crt`, and calls `PUT /admin/v1/clients/{client_id}` and `PUT /admin/v1/principals/{principal_id}` idempotently:

- **Validated and audited mutations:** Every change passes through `carozo` domain validation and writes `admin_client_registered`, `admin_client_updated`, `admin_principal_registered`, or `admin_principal_updated` to the immutable audit trail.
- **Non-destructive principal updates:** Updating an existing principal preserves enrolled TOTP factors, recovery codes, and WebAuthn passkeys. Omitting `verifier_file` on an existing principal also preserves its Argon2id password verifier.
- **Opt-in pruning:** Add `--prune` to the `args` list in your overlay only when you want to delete clients and principals absent from `reconcile-state.toml`. Inspect the JSON summary (`clients_created`, `clients_updated`, `clients_deleted`, `principals_created`, `principals_updated`, and `principals_deleted`) before enabling `--prune` in production.

## Rotating TLS Certificates and Administrative Tokens Live

Both transport certificates and administrative Bearer token verifiers rotate without restarting pods or dropping active HTTP/2 connections:

- **Automatic `cert-manager` P-384 TLS reload:**
  - `base/certificate.yaml` requests an ECDSA P-384 PKCS#8 leaf certificate into `persica-tls`, and `persica.toml` sets `tls.reload_interval_seconds = 30`.
  - When `cert-manager` renews the Secret and kubelet updates the projected symlink, each replica validates permissions, certificate validity, and native `persica-tls` key pairing before swapping the active certificate atomically.
  - Inspect the active fingerprint via `GET /admin/v1/tls` or monitor `persica_tls_certificate_not_after_timestamp_seconds` and `persica_tls_certificate_reloads_total`.
- **Live `SIGHUP` rotation of `admin.token_verifier`:**
  - Generate a replacement token and SHA-256 verifier offline with `persica keygen --kind token --out <path>`, update the `persica-admin-token-verifier` Secret, and wait for kubelet to project `/run/secrets/admin/token-verifier`.
  - Send `SIGHUP` to each `persica` process. On success, each replica swaps `AdminTokenRing` atomically, logs `"reloaded administrative token verifier"`, and records `admin_token_verifier_reloaded` in `/admin/v1/audit`.
  - If the replacement file is missing, malformed, or carries shared permissions, then the reload fails closed, logs a warning, and keeps the previous verifier active.

## Customizing Interactive Page Branding

Configure `[branding]` in `persica.toml` (`configmap.yaml`) to customize interactive HTML pages while keeping zero JavaScript on standard pages:

```toml
[branding]
title = "Example Identity"
override_css = "/etc/persica/branding/override.css"
```

- `branding.title` is HTML-escaped unconditionally at the rendering boundary (`1` to `128` bytes of printable UTF-8 without control characters).
- `branding.override_css` loads once at startup into memory (`<= 32,768` bytes of valid UTF-8 with zero forbidden control bytes, zero backslash escapes, and zero `@import`, `url(`, `image-set(`, `expression(`, or `</style` constructs) and is served at `GET /assets/override.css` (`Cache-Control: public, max-age=300`).
- HTML pages load `/assets/override.css` second after `/assets/persica.css` under the static `style-src 'self'` Content Security Policy while keeping `default-src 'none'`, `frame-ancestors 'none'`, and `base-uri 'none'` intact (see [HTTP Endpoints Reference](../reference/http-endpoints.md#compiled-html-pages-branding-and-security-headers)).

## Collecting OpenTelemetry Traces and Prometheus Metrics

The base manifests enable both trace export and Prometheus scraping out of the box:

- **OpenTelemetry OTLP traces:**
  - `[telemetry]` in `configmap.yaml` sends batched server spans over TLS 1.3 and HTTP/2 (`protocol = "grpc"` or `"http"`) to the cluster collector verified by `telemetry.ca_bundle`.
  - Request handlers propagate W3C `traceparent` headers and enqueue non-secret spans via non-blocking `try_send` on a bounded channel (`max_queue_size`, default `2048`).
  - Monitor `persica_telemetry_dropped_spans_total` to detect collector outages or queue saturation.
- **Prometheus metrics:**
  - `base/servicemonitor.yaml` configures Prometheus Operator to scrape `GET /metrics` on `persica-admin` over TLS 1.3 and HTTP/2 using the isolated administrative Bearer token and `admin-ca.crt`.
  - Alert on `persica_ready == 0`, non-zero `persica_audit_sink_errors_total`, rising `persica_telemetry_dropped_spans_total`, and expiring `persica_tls_certificate_not_after_timestamp_seconds`.

## Rolling Back a Kubernetes Deployment

Choose the rollback path matching the failed component:

1. **Application image or configuration rollback:** Revert the `Deployment` to the previous replica set and wait for readiness:

```sh
kubectl -n persica-system rollout undo deployment/persica
kubectl -n persica-system rollout status deployment/persica --timeout=180s
```

Forward-only database migrations remain backward-compatible with the previous `persica` release.

2. **Declarative client or principal rollback:** Revert `reconcile-state.toml` in Git to the prior revision, re-run `job/persica-reconcile` (adding `--prune` only if newly created objects must be removed), and verify the resulting audit entries via `GET /admin/v1/audit`.
3. **Administrative token verifier rollback:** Restore the previous `persica-admin-token-verifier` Secret, wait for kubelet projection, send `SIGHUP` to each replica, and verify authentication against `GET /admin/v1/keys`.
4. **Database disaster recovery:** When database state itself requires restoration, scale `deployment/persica` to `0` replicas and follow [Backing Up and Restoring PostgreSQL State](backup-and-restore.md) before scaling back up.
