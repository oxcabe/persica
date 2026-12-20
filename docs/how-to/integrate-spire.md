# Integrate SPIRE Workload Identities

This guide shows operators and platform integrators how to pair SPIRE workload attestation with `persica` OAuth 2.1 token brokering. Follow these procedures to authenticate workloads with X.509-SVIDs over live-reloading mutual TLS or with JWT-SVIDs through the SPIRE `oidc-discovery-provider`. Both paths enforce audience narrowing, delegation-only token exchange, per-workload quotas, and instant suspension inside `persica`.

## Architecture and Prerequisites

SPIRE and `persica` divide responsibility cleanly across two layers. Layer 1 (`SPIRE`) performs host, node, and kubelet attestation and mints short-lived SPIFFE Verifiable Identity Documents (SVIDs). Layer 2 (`persica`) acts strictly as an OAuth 2.1 token broker and cryptographic verifier rather than a host or node attester.

```mermaid
flowchart LR
    subgraph Layer1["Layer 1: SPIRE Attestation and SVID Minting"]
        SpireServer["spire-server"]
        SpireAgent["spire-agent (Node and Kubelet Attestation)"]
        OidcProvider["oidc-discovery-provider (TLS 1.3 JWKS)"]
        SpiffeHelper["spiffe-helper Native Sidecar (emptyDir PEM Bundle)"]
        SpireServer -->|"Trust bundle and SVID signing"| SpireAgent
        SpireServer -->|"JWT-SVID public keys"| OidcProvider
        SpireAgent -->|"Workload API socket"| SpiffeHelper
    end

    subgraph Layer2["Layer 2: persica OAuth 2.1 Token Broker"]
        MtlsListener["persica [mtls] (TLS 1.3 mTLS h2)"]
        PublicListener["persica [server] (TLS 1.3 h2)"]
        PolicyEngine["RFC 8707, RFC 8693, Quotas, Suspension"]
        MtlsListener --> PolicyEngine
        PublicListener --> PolicyEngine
    end

    Workload["Attested Workload Pod"]
    Resource["Protected Resource Server"]

    SpireAgent -->|"X.509-SVID or JWT-SVID"| Workload
    SpiffeHelper -->|"Read-only /etc/persica/mtls/ bundle"| MtlsListener
    PublicListener -->|"SSRF-pinned outbound JWKS fetch"| OidcProvider
    Workload -->|"Path A: X.509-SVID mTLS"| MtlsListener
    Workload -->|"Path B: JWT-SVID jwt-bearer or token-exchange"| PublicListener
    PolicyEngine -->|"Audience-narrowed at+jwt (cnf.x5t#S256)"| Resource
```

Before you configure SPIRE integration, verify that the following prerequisites exist:

- A Kubernetes 1.29 or later cluster running SPIRE (`spire-server`, `spire-agent`, `spiffe-csi-driver`, and `spire-controller-manager`) for one trust domain such as `prod.example.test`.
- A running `persica` deployment configured with TLS 1.3 and HTTP/2 under `[server]` and `[tls]`, an isolated `[admin]` listener with `admin.token_verifier`, and PostgreSQL 18 when operating multiple replicas. See [Deploying on Kubernetes at Cloud Scale](deploy-on-kubernetes.md) and [Federating Cloud Workloads and Governing Non-Human Identities](federate-cloud-workloads.md) for base deployment instructions.

Choose Path A for in-cluster workloads that can present X.509-SVIDs directly to `[mtls]` and benefit from certificate-bound access tokens (`cnf.x5t#S256`). Choose Path B when workloads traverse L7 gateways that terminate client certificates or when external services already hold SPIRE JWT-SVIDs.

## Path A: X.509-SVID Mutual TLS Federation

This path is recommended for cluster workloads. Each attested pod presents its X.509-SVID directly to the dedicated `[mtls]` listener, and `persica` rotates the SPIFFE trust-domain CA bundle automatically without restarting.

### Assign SPIFFE Identities with ClusterSPIFFEID Resources

Create two `ClusterSPIFFEID` resources so that `spire-controller-manager` issues X.509-SVIDs both to application workloads and to the `persica` pod sidecar that exports the trust-domain CA bundle:

```yaml
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: ledger-workloads
spec:
  spiffeIDTemplate: "spiffe://prod.example.test/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}"
  namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: ledger
  podSelector:
    matchLabels:
      app.kubernetes.io/part-of: ledger
---
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: persica-bundle-reader
spec:
  spiffeIDTemplate: "spiffe://prod.example.test/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}"
  namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: persica-system
  podSelector:
    matchLabels:
      app.kubernetes.io/name: persica
      app.kubernetes.io/component: server
```

### Export the SPIFFE Trust Bundle Through a Native Sidecar

Configure `spiffe-helper` in a `ConfigMap` so that it reads the SPIRE Workload API socket and writes the PEM trust bundle atomically into a shared memory-backed `emptyDir` volume:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: persica-spiffe-helper-config
  namespace: persica-system
data:
  helper.conf: |
    agent_address = "/spiffe-workload-api/spire-agent.sock"
    cert_dir = "/etc/persica/mtls"
    svid_file_name = "sidecar-svid.pem"
    svid_key_file_name = "sidecar-svid.key"
    svid_bundle_file_name = "spiffe-prod-bundle.pem"
    cert_file_mode = 0440
    key_file_mode = 0400
    daemon_mode = true
```

Patch the `persica` deployment in `deploy/kubernetes/base/deployment.yaml` to run `spiffe-helper` as a Kubernetes 1.29 native sidecar (`initContainers` with `restartPolicy: Always`). Mount the `spiffe-csi-driver` socket strictly inside `spiffe-helper`, and mount the shared `mtls-bundles` volume read-only at `/etc/persica/mtls` on `persica`:

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: persica
  namespace: persica-system
spec:
  template:
    spec:
      initContainers:
        - name: spiffe-helper
          image: ghcr.io/spiffe/spiffe-helper:0.10.1
          imagePullPolicy: IfNotPresent
          args:
            - -config
            - /etc/spiffe-helper/helper.conf
          restartPolicy: Always
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: 25m
              memory: 32Mi
            limits:
              cpu: 100m
              memory: 64Mi
          volumeMounts:
            - name: spiffe-helper-config
              mountPath: /etc/spiffe-helper
              readOnly: true
            - name: spiffe-workload-api
              mountPath: /spiffe-workload-api
              readOnly: true
            - name: mtls-bundles
              mountPath: /etc/persica/mtls
      containers:
        - name: persica
          ports:
            - name: mtls-https
              containerPort: 8444
              protocol: TCP
          volumeMounts:
            - name: mtls-bundles
              mountPath: /etc/persica/mtls
              readOnly: true
      volumes:
        - name: spiffe-helper-config
          configMap:
            name: persica-spiffe-helper-config
            defaultMode: 0444
        - name: spiffe-workload-api
          csi:
            driver: csi.spiffe.io
            readOnly: true
        - name: mtls-bundles
          emptyDir:
            medium: Memory
```

Because `spiffe-helper` runs as a native sidecar with the same UID and GID (`65532`) as `persica`, it populates `/etc/persica/mtls/spiffe-prod-bundle.pem` before `persica` starts and keeps refreshing that file atomically during runtime. Keeping the `spiffe-workload-api` CSI mount off the `persica` container prevents `persica` from holding direct Workload API privileges.

### Configure Mutual TLS and Live Trust-Bundle Reload

Add `[mtls]` and `[mtls.spiffe_trust_bundles]` to your `persica.toml` configuration file:

```toml
[mtls]
listen = "0.0.0.0:8444"
public_url = "https://mtls.persica.example.test"
max_connections = 1024
reload_interval_seconds = 30

[mtls.spiffe_trust_bundles]
"prod.example.test" = "/etc/persica/mtls/spiffe-prod-bundle.pem"
```

Live trust-bundle rotation works across every `[tls]` mode (`files`, `internal`, and `acme`) without restarting `persica` through an atomic acceptor swap:

- **Automatic file-fingerprint polling (`mtls.reload_interval_seconds`):** Polls watched bundle paths every `1` to `86400` seconds using modification time, byte length, and Unix device and inode metadata so that atomic `rename()` updates from `spiffe-helper` trigger an atomic acceptor swap automatically.
- **On-demand administrative reload (`POST /admin/v1/tls/reload` or gRPC `ReloadTlsCertificate`):** Validates every configured CA bundle (up to `1 MiB` per file) and commits replacement trust anchors atomically alongside `[tls]` reloads. In `tls.mode = "acme"`, the endpoint reloads `[mtls]` trust bundles without disturbing ACME-managed leaf renewal.
- **Configuration reload (`SIGHUP`):** Re-reads `[mtls]` from disk so that operators can add or remove SPIFFE trust domains, update CA paths, or toggle `allow_self_signed` without restarting. Changing `mtls.listen`, `mtls.public_url`, `mtls.max_connections`, or `mtls.reload_interval_seconds`, or adding or removing the `[mtls]` table itself, still requires a process restart.

Any corrupt, empty, or oversized bundle fails closed before commit, preserves prior trust anchors, and increments `persica_mtls_trust_bundle_reloads_total{outcome="failed"}`.

### Register X.509-SVID Workload Clients via Reconcile

Declare each workload client in a declarative reconciliation file binding `tls_client_auth_san_uri` to the workload SPIFFE ID and enabling `tls_client_certificate_bound_access_tokens`:

```toml
[[clients]]
identifier = "ledger-spiffe-workload"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["ledger:read", "ledger:write"]
audience = ["https://ledger.example.test"]
tls_client_auth_san_uri = "spiffe://prod.example.test/ns/ledger/sa/writer"
tls_client_certificate_bound_access_tokens = true
owner_contact = "ledger-platform@example.test"
max_token_lifetime_seconds = 300
tokens_per_minute = 120
```

Apply the desired state through the isolated `[admin]` listener with zero direct database access:

```sh
persica reconcile \
  --file /etc/persica/reconcile/spire-workloads.toml \
  --admin-url https://127.0.0.1:8443 \
  --admin-token-file /run/secrets/admin/admin-token.raw \
  --ca-bundle /etc/persica/tls/ca.pem
```

### Verify X.509-SVID Authentication and Live Bundle Rotation

1. Request a certificate-bound access token from `mtls_endpoint_aliases.token_endpoint` using the workload X.509-SVID certificate and private key:

```sh
TOKEN_JSON=$(curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  --cert /var/run/spiffe/svid.pem \
  --key /var/run/spiffe/svid.key \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode 'client_id=ledger-spiffe-workload' \
  --data-urlencode 'scope=ledger:read' \
  --data-urlencode 'resource=https://ledger.example.test' \
  https://mtls.persica.example.test/oauth2/token)
ACCESS_TOKEN=$(printf '%s' "${TOKEN_JSON}" | python3 -c 'import json, sys; print(json.load(sys.stdin)["access_token"])')
```

2. Introspect that access token over `[mtls]` and confirm that the response includes `"active":true` and `"cnf":{"x5t#S256":"..."}`:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  --cert /var/run/spiffe/svid.pem \
  --key /var/run/spiffe/svid.key \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'client_id=ledger-spiffe-workload' \
  --data-urlencode "token=${ACCESS_TOKEN}" \
  https://mtls.persica.example.test/oauth2/introspect
```

3. Verify live bundle rotation by triggering an administrative reload (or waiting for SPIRE CA rotation to update `/etc/persica/mtls/spiffe-prod-bundle.pem`), then inspect Prometheus metrics and the audit log:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'authorization: Bearer <admin-token>' \
  -X POST \
  https://127.0.0.1:8443/admin/v1/tls/reload

curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'authorization: Bearer <admin-token>' \
  https://127.0.0.1:8443/metrics | grep persica_mtls_trust_bundle_reloads_total

curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'authorization: Bearer <admin-token>' \
  'https://127.0.0.1:8443/admin/v1/audit?event=mtls_trust_bundles_reloaded&limit=10'
```

Verify that `persica_mtls_trust_bundle_reloads_total{outcome="succeeded"}` increments and that `/admin/v1/audit` records `mtls_trust_bundles_reloaded`. Live trust-bundle reloads do not drop established HTTP/2 connections. Existing connections retain their handshake trust generation until the leaf `notAfter` expires, the 60-second idle timeout elapses, or the 1,800-second maximum connection lifetime ends. New handshakes and TLS 1.3 session resumptions immediately enforce the replacement trust anchors. To revoke a compromised workload immediately across open connections and issued tokens, suspend the client as shown in [Incident Response and Rollback](#incident-response-and-rollback).

## Path B: JWT-SVID Federation via SPIRE OIDC Discovery Provider

Use this path when workloads authenticate with short-lived SPIRE JWT-SVIDs over `[server]` instead of presenting X.509-SVIDs directly on `[mtls]`.

### Configure the SPIRE Server and OIDC Discovery Provider

Set `jwt_issuer` inside `spire-server` `server.conf` so that every minted JWT-SVID carries an exact `https://` `iss` URL matching the public OIDC discovery endpoint:

```hcl
server {
  trust_domain = "prod.example.test"
  jwt_issuer = "https://oidc.spiffe.example.test"
}
```

Deploy the SPIRE `oidc-discovery-provider` serving RFC 7517 `use: "sig"` public keys at `https://oidc.spiffe.example.test/keys` over TLS 1.3 and HTTP/2. Account for two outbound transport constraints in `persica`:

- **Private or air-gapped networks:** Outbound JWKS fetching (`outbound_http`) resolves DNS once and blocks loopback, RFC 1918, link-local, cloud metadata, and private IPv6 destinations in production. When `oidc-discovery-provider` resolves only to a private cluster IP address, export its `/keys` JSON document to a local file and configure `static_jwks_file` instead of `jwks_uri`.
- **HTTP/1.1-only TLS 1.3 gateways:** Outbound JWKS fetching requires ALPN `h2` by default. If a public TLS 1.3 ingress fronting `oidc-discovery-provider` negotiates only HTTP/1.1, set `[federation].allow_http1_fallback = true`.

### Register the SPIRE Trusted Issuer and Secretless Workload Clients

Add a `[[trusted_issuers]]` policy and matching `[[clients]]` entries to `persica.toml` (or apply them dynamically through `PUT /admin/v1/trusted-issuers/{id}` and `persica reconcile`):

```toml
[[trusted_issuers]]
id = "spire-prod-jwt"
issuer_url = "https://oidc.spiffe.example.test"
jwks_uri = "https://oidc.spiffe.example.test/keys"
# Use static_jwks_file instead of jwks_uri in private RFC 1918 or air-gapped clusters:
# static_jwks_file = "/etc/persica/issuers/spire-prod.jwks.json"
allowed_algorithms = ["ES256", "RS256"]
accepted_audiences = ["https://persica.example.test"]
allowed_grants = [
  "urn:ietf:params:oauth:grant-type:jwt-bearer",
  "urn:ietf:params:oauth:grant-type:token-exchange",
]
allowed_scopes = ["ledger:read"]
replay_policy = "single_use_token_digest"
max_token_age_seconds = 300
enabled = true

[[trusted_issuers.subject_rules]]
kind = "prefix"
value = "spiffe://prod.example.test/ns/ledger/sa/"

[[clients]]
identifier = "ledger-jwt-workload"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
scopes = ["ledger:read"]
audience = ["https://ledger.example.test"]
federated_issuer_id = "spire-prod-jwt"
owner_contact = "ledger-platform@example.test"
max_token_lifetime_seconds = 300
tokens_per_minute = 120

[clients.federated_subject_match]
kind = "exact"
value = "spiffe://prod.example.test/ns/ledger/sa/reader"
```

Always set `replay_policy = "single_use_token_digest"` for SPIRE JWT-SVIDs. Because SPIRE omits the `jti` claim on JWT-SVIDs by default, `single_use_token_digest` stores the domain-separated SHA-256 digest of each compact JWT until expiry and blocks replay even when `jti` is absent.

### Verify JWT-SVID Bearer and Token Exchange Flows

Fetch a JWT-SVID from the SPIRE Workload API with audience `https://persica.example.test` (storing the compact token in `SPIRE_JWT_SVID`), then test both grant flows:

1. Exchange the JWT-SVID directly through RFC 7523 section 2.1 `jwt-bearer` with RFC 8707 `resource` narrowing:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer' \
  --data-urlencode 'client_id=ledger-jwt-workload' \
  --data-urlencode "assertion=${SPIRE_JWT_SVID}" \
  --data-urlencode 'scope=ledger:read' \
  --data-urlencode 'resource=https://ledger.example.test' \
  https://persica.example.test/oauth2/token
```

2. From a confidential delegation gateway whose `delegation_policy.allowed_subject_issuers` includes `"spire-prod-jwt"`, exchange the JWT-SVID through RFC 8693 `token-exchange`:

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange' \
  --data-urlencode 'client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer' \
  --data-urlencode "client_assertion=${GATEWAY_CLIENT_JWT}" \
  --data-urlencode "subject_token=${SPIRE_JWT_SVID}" \
  --data-urlencode 'subject_token_type=urn:ietf:params:oauth:token-type:jwt' \
  --data-urlencode 'requested_token_type=urn:ietf:params:oauth:token-type:access_token' \
  --data-urlencode 'scope=ledger:read' \
  --data-urlencode 'resource=https://ledger.example.test' \
  https://persica.example.test/oauth2/token
```

Submitting the exact same `SPIRE_JWT_SVID` a second time fails closed with HTTP `400 Bad Request` and records `external_assertion_rejected` in `/admin/v1/audit`.

## Incident Response and Rollback

Apply the narrowest containment control first so that unaffected workloads keep running without interruption.

### Suspend a Compromised Workload Immediately

1. Suspend the workload client through the isolated `[admin]` listener (or call gRPC `persica.admin.v1.AdminService/SetClientStatus`):

```sh
curl -fsS --http2 --cacert /etc/persica/tls/ca.pem \
  -H 'authorization: Bearer <admin-token>' \
  -H 'content-type: application/json' \
  -X PUT \
  -d '{"status":"suspended"}' \
  https://127.0.0.1:8443/admin/v1/clients/ledger-spiffe-workload/status
```

This operation marks the client `suspended`, revokes every active grant belonging to that client atomically, emits `client_status_changed` with `revoked_grants`, and blocks every subsequent token, introspection, and UserInfo request from that client immediately.

2. Delete or narrow the corresponding `ClusterSPIFFEID` resource or SPIRE registration entry so that `spire-server` stops issuing fresh SVIDs to the affected pods.

### Disable a SPIFFE Trust Domain or Trusted Issuer

- **Disable a Path A SPIFFE trust domain:** Remove the compromised domain entry from `[mtls.spiffe_trust_bundles]` in `persica.toml` while keeping at least one valid trust source, or remove `[mtls]` and restart. Send `SIGHUP` to `persica`, and verify that `persica_mtls_trust_bundle_reloads_total{outcome="succeeded"}` increments and `mtls_trust_bundles_reloaded` appears in `/admin/v1/audit`.
- **Disable a Path B JWT-SVID issuer:** Update the issuer with `"enabled": false` via `PUT /admin/v1/trusted-issuers/spire-prod-jwt` to halt new exchanges while preserving policy metadata, or delete the policy with `DELETE /admin/v1/trusted-issuers/spire-prod-jwt`.

### Roll Back to Static Trust-Bundle Reloads

To disable automatic file polling while retaining mutual TLS authentication:

1. Remove `reload_interval_seconds` from `[mtls]` in `persica.toml`.
2. Replace the `spiffe-helper` bundle mount with a static ConfigMap or Secret bundle if you are rolling back automated bundle delivery.
3. Restart `persica serve --config <path>`, and manage future bundle rotations explicitly via `SIGHUP` or `POST /admin/v1/tls/reload`.
4. Verify that `GET /readyz` returns HTTP `200 OK` and that `GET /.well-known/oauth-authorization-server` advertises `mtls_endpoint_aliases`.
