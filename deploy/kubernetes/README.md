# Kubernetes Deployment Manifests

This directory contains a hardened Kustomize base for deploying stateless `persica` replicas on Kubernetes. The base enforces Restricted Pod Security Standards, isolates public and administrative listeners, connects to managed PostgreSQL through a loopback mutual TLS (mTLS) native sidecar, rotates transport certificates with `cert-manager`, exports OpenTelemetry traces and Prometheus metrics, and reconciles OAuth clients and principals declaratively.

## Deployment Architecture and Trust Boundaries

Every `persica` replica runs as non-root UID `65532` inside a read-only root filesystem with all Linux capabilities dropped and the `RuntimeDefault` seccomp profile enabled. Database traffic crosses pod loopback (`127.0.0.1:5432`) into a Kubernetes 1.29 native sidecar (`pg-tls-sidecar`), which performs PostgreSQL STARTTLS (`protocol = pgsql`) and verified TLS 1.3 mTLS to managed PostgreSQL. Keeping database connections on pod loopback preserves the startup refusal of non-loopback cleartext TCP PostgreSQL URLs without setting `store.allow_insecure_tcp = true`.

```mermaid
flowchart LR
    Ingress["Public Ingress Namespace"] -->|"TLS 1.3 h2 :443 -> :8080"| PublicSvc["Service persica"]
    PublicSvc --> Server["persica (UID 65532)"]
    AdminClients["Metrics and Admin Namespaces"] -->|"TLS 1.3 h2 :8443"| AdminSvc["Service persica-admin"]
    Reconcile["Job persica-reconcile (No DB Access)"] -->|"TLS 1.3 h2 :8443"| AdminSvc
    AdminSvc --> Server
    CertMgr["cert-manager Certificate"] -.->|"ECDSA P-384 Secret"| Server
    Server -->|"Loopback 127.0.0.1:5432"| Sidecar["Native Sidecar pg-tls-sidecar"]
    Sidecar -->|"TLS 1.3 mTLS :5432"| Postgres["Managed PostgreSQL 18"]
    Server -->|"OTLP gRPC TLS :4317"| Collector["OpenTelemetry Collector"]
```

## Base Manifest Inventory

The `base/` directory provides the following Kubernetes manifests and templates:

| Manifest file | Purpose |
| --- | --- |
| `base/kustomization.yaml` | Assembles all base manifests into the `persica-system` namespace and excludes placeholder secrets. |
| `base/namespace.yaml` | Declares `persica-system` with `pod-security.kubernetes.io/enforce: restricted`. |
| `base/serviceaccount.yaml` | Defines `persica` and `persica-reconcile` service accounts with `automountServiceAccountToken: false`. |
| `base/configmap.yaml` | Supplies `persica.toml`, bounded static `override.css`, `reconcile-state.toml`, sidecar `stunnel.conf`, and CA trust bundle placeholders. |
| `base/certificate.yaml` | Requests an ECDSA P-384 PKCS#8 leaf certificate from `cert-manager` into `persica-tls`. |
| `base/deployment.yaml` | Runs two stateless `persica` replicas with `pg-tls-sidecar`, zero-downtime `RollingUpdate`, anti-affinity, and mode-`0400` secret volumes. |
| `base/services.yaml` | Exposes `persica` (`443 -> 8080`) for public traffic and `persica-admin` (`8443 -> 8443`) for isolated management and `/metrics`. |
| `base/networkpolicy.yaml` | Enforces default-deny ingress and egress with explicit rules for public HTTPS, isolated admin and metrics, DNS, PostgreSQL, and OTLP. |
| `base/pdb.yaml` | Maintains at least one available replica (`minAvailable: 1`) during voluntary disruptions. |
| `base/servicemonitor.yaml` | Configures Prometheus Operator to scrape HTTPS `/metrics` on `persica-admin` with Bearer authentication and TLS verification. |
| `base/job-migrate.yaml` | Executes one-shot `persica migrate` with a Kubernetes 1.29 native `pg-tls-sidecar` that terminates automatically on exit. |
| `base/job-reconcile.yaml` | Executes one-shot `persica reconcile` against `persica-admin` with zero database credentials. |
| `base/secrets.example.yaml` | Documents required Secret names, keys, and offline generation commands without entering `kustomization.yaml`. |

## Cluster Prerequisites

Verify that your target cluster satisfies the following requirements before applying the manifests:

- Kubernetes 1.29 or later with native sidecar container support (`initContainers` with `restartPolicy: Always`) enabled.
- A CNI plugin that enforces `NetworkPolicy` resources.
- `cert-manager` installed with a working `ClusterIssuer` named `cluster-ca-issuer` (or overridden in your cluster overlay).
- Prometheus Operator CRDs installed if you apply `base/servicemonitor.yaml`.
- Managed PostgreSQL 18 reachable over TLS 1.3 with client certificate authentication enabled.

## Rendering and Customizing the Base

Render the base manifests offline to inspect the final YAML before creating a cluster overlay:

```sh
kubectl kustomize deploy/kubernetes/base
```

Create a private Kustomize overlay for each environment to override the following values:

- Pin the `persica` and `pg-tls-sidecar` container images by immutable registry digest.
- Replace `server.issuer`, `Certificate` `dnsNames`, `issuerRef`, and upstream PostgreSQL hostnames in `configmap.yaml`.
- Populate real PEM CA bundles in `persica-trust-bundles` (`telemetry-ca.crt`, `pg-ca.crt`, and `admin-ca.crt`) or replace that `ConfigMap` with `cert-manager` `trust-manager`.
- Label cluster namespaces with `iam.example.com/public-ingress=true`, `iam.example.com/metrics-scraper=true`, and `iam.example.com/admin-client=true` to match `base/networkpolicy.yaml`.

## Provisioning Secrets and Permissions

Copy `deploy/kubernetes/base/secrets.example.yaml` outside version control or bind each Secret through an external secret controller. Generate every key and verifier offline with `persica keygen` and `persica hash-password` so plaintext credentials never enter Git history.

Every secret volume in `deployment.yaml`, `job-migrate.yaml`, and `job-reconcile.yaml` mounts with `defaultMode: 0400` because `persica` refuses any private key or secret file that grants group or world permission bits. On clusters where kubelet widens Secret group permissions when `fsGroup` is set, project secrets through a Secrets Store CSI Driver or Kubernetes user namespaces that preserve mode `0400` ownership for UID `65532`.

## Migrating, Deploying, and Reconciling

Apply the namespace, secrets, configuration, and migration job before rolling out replicas:

1. Create the `persica-system` namespace, trust bundles, and Secrets in the cluster.
2. Apply `base/job-migrate.yaml` (through your overlay) and wait for completion:

```sh
kubectl -n persica-system wait --for=condition=complete job/persica-migrate --timeout=180s
```

3. Apply the full overlay so `cert-manager` issues `persica-tls` and the `persica` deployment reaches readiness:

```sh
kubectl -n persica-system rollout status deployment/persica --timeout=180s
```

4. Run `base/job-reconcile.yaml` to apply clients and principals idempotently through `/admin/v1/*`:

```sh
kubectl -n persica-system wait --for=condition=complete job/persica-reconcile --timeout=180s
```

## Live Rotation and Probes

Because `persica.toml` sets `tls.reload_interval_seconds = 30`, every `persica` replica detects `cert-manager` renewals on `/run/secrets/tls` automatically and swaps the active certificate chain without restarting pods. Signing keys and `admin.token_verifier` rotate live after updating their Secrets and delivering `SIGHUP` (or invoking `/admin/v1/keys/*` for signing keys).

The deployment uses HTTPS `httpGet` probes on `/readyz` and `/healthz` because kubelet negotiates HTTP/2 (`ALPN h2`) by default. On clusters where kubelet disables HTTP/2 probes, patch `readinessProbe`, `livenessProbe`, and `startupProbe` to `tcpSocket` on port `https` in your overlay.

## Rolling Back a Deployment

If a release fails readiness checks or triggers errors after rollout, roll back immediately to the previous replica set:

```sh
kubectl -n persica-system rollout undo deployment/persica
kubectl -n persica-system rollout status deployment/persica --timeout=180s
```

Forward-only database migrations remain backward-compatible with the previous `persica` release. After rollback, re-run declarative reconciliation if client or principal definitions also require reversion.
