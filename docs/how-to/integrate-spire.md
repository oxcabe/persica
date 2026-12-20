# Integrate SPIRE Workload Identities

Use an existing SPIRE deployment to authenticate a workload to Persica. Choose one credential path.

- [Use an X.509-SVID](#use-an-x509-svid) when the workload can present its certificate directly to Persica and to the protected API.
- [Use a JWT-SVID](#use-a-jwt-svid) when the workload can obtain a signed assertion for the Persica audience. This route issues a bearer token.

SPIRE attests the workload. Persica checks its identity and issues an OAuth access token for the ledger API. Neither route requires a SPIRE private key or Workload API socket on the Persica server.

## Identify the Workload

The examples use the SPIFFE ID `spiffe://prod.example.test/ns/ledger/sa/reader`. Substitute your own trust domain and workload identity. Use an isolated deployment and [prepare the operator and workload environments](federate-cloud-workloads.md#prepare-the-operator-and-workload-environments). The operator applies registrations with `persica reconcile`. Run the workload commands from the private directory you created there.

On Kubernetes with SPIRE Controller Manager, adapt this [ClusterSPIFFEID](https://github.com/spiffe/spire-controller-manager/blob/main/docs/clusterspiffeid-crd.md) to the intended pods. Use the existing registration if it already assigns this ID.

```yaml
apiVersion: spire.spiffe.io/v1alpha1
kind: ClusterSPIFFEID
metadata:
  name: ledger-reader
spec:
  spiffeIDTemplate: >-
    spiffe://prod.example.test/ns/{{ .PodMeta.Namespace }}/sa/{{ .PodSpec.ServiceAccountName }}
  jwtTtl: 5m
  namespaceSelector:
    matchLabels:
      kubernetes.io/metadata.name: ledger
  podSelector:
    matchLabels:
      app.kubernetes.io/name: ledger-reader
```

Confirm the selected pods use ServiceAccount `reader`. Restrict permission to run pods under that account and to change the selectors. Check the controller status for selected pods and registration failures.

Run the [SPIRE Agent CLI](https://spiffe.io/docs/latest/deploying/spire_agent/) as the attested workload. Replace `/run/spire/agent.sock` with the mounted Workload API socket path. The examples use one-time fetches for evaluation. An application must handle [SVID renewal](https://spiffe.io/docs/latest/deploying/svids/).

## Use an X.509-SVID

```mermaid
flowchart TD
    A[SPIRE Agent] -->|X.509-SVID| W[Workload]
    W -->|Client certificate| P[Persica checks identity]
    P -->|Certificate-bound token| C[Workload]
    C -->|Same certificate and token| R[Ledger API]
```

Persica verifies the certificate against the bundle for its SPIFFE trust domain. The ledger must match the certificate to the token binding.

### Install the Public Trust Bundle

On the SPIRE operator host, export the [server bundle](https://spiffe.io/docs/latest/deploying/spire_server/#spire-server-bundle-show) from the authoritative server for `prod.example.test`. Replace `/run/spire/server.sock` with its administrative socket path.

```sh
spire-server bundle show -socketPath /run/spire/server.sock \
  -format pem > prod.pem
```

Verify the trust domain and CA fingerprints against the SPIRE operator records. Deliver only the public CA bundle through an authenticated channel. Restrict write access to the bundle and its configuration. Anyone who can replace it can change which certificates Persica trusts.

For the [Kubernetes deployment](deploy-on-kubernetes.md), render a ConfigMap from the verified file.

```sh
kubectl -n persica-system create configmap persica-spiffe-ca \
  --from-file=prod.pem --dry-run=client -o yaml > persica-spiffe-ca.yaml
```

Add `persica-spiffe-ca.yaml` to `resources` in the private Kustomization. Save the Deployment patch as `spiffe-ca-mount.yaml` and add `- path: spiffe-ca-mount.yaml` under `patches`. Mount the [ConfigMap directory](https://kubernetes.io/docs/concepts/configuration/configmap/#mounted-configmaps-are-updated-automatically) so bundle updates reach running pods. A `subPath` mount misses updates.

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: persica
  namespace: persica-system
spec:
  template:
    spec:
      containers:
        - name: persica
          volumeMounts:
            - name: spiffe-ca
              mountPath: /etc/persica-spiffe
              readOnly: true
      volumes:
        - name: spiffe-ca
          configMap:
            name: persica-spiffe-ca
```

### Route Certificate Traffic

Add the listener to `persica.toml`. Map each trust domain to its own bundle. Keep SPIFFE roots out of general-purpose `client_ca_certs`.

```toml
[mtls]
listen = "0.0.0.0:8444"
public_url = "https://mtls.persica.example.test"
reload_interval_seconds = 30

[mtls.spiffe_trust_bundles]
"prod.example.test" = "/etc/persica-spiffe/prod.pem"
```

Route `mtls.persica.example.test:443` to TCP port `8444` with TLS passthrough. In Kubernetes, add a separate Service selecting the server pods and permit the workload traffic in the [network policies](../../deploy/kubernetes/base/networkpolicy.yaml). The example Services and policies omit this port. Ensure that the server certificate covers the mutual TLS hostname.

Apply the shared resources, including the trust bundle, before rolling out the Deployment. Check readiness and the `mtls_endpoint_aliases` in discovery. Save this client in `workload.toml` and [apply the registration](federate-cloud-workloads.md#on-the-operator-host).

```toml
[[clients]]
identifier = "ledger-spiffe"
client_type = "web"
grant_types = ["client_credentials"]
scopes = ["ledger:read"]
audience = ["https://ledger.example.test"]
tls_client_auth_san_uri = "spiffe://prod.example.test/ns/ledger/sa/reader"
tls_client_certificate_bound_access_tokens = true
max_token_lifetime_seconds = 180
tokens_per_minute = 30
```

### Test the Workload Certificate

[Fetch the SVID files](https://github.com/spiffe/spire/blob/main/cmd/spire-agent/cli/api/fetch_x509.go) into the private directory on the workload. If the agent returns multiple identities, choose the matching certificate and key index.

```sh
spire-agent api fetch x509 -socketPath /run/spire/agent.sock -write .
openssl x509 -in svid.0.pem -noout -ext subjectAltName -dates
```

Confirm that the leaf has exactly one SPIFFE URI and that it matches `tls_client_auth_san_uri`. Then [verify certificate binding](federate-cloud-workloads.md#verify-certificate-binding). In both requests, use `--cert svid.0.pem --key svid.0.key` and `client_id=ledger-spiffe`. Substitute the mutual TLS endpoint from discovery.

### Rotate the Trust Bundle

1. Obtain and verify an overlap bundle with the old and new CA certificates. Retain the previous verified bundle for recovery. Replace the bundle at the same path or update the ConfigMap.
2. Wait for projection and the polling interval on each replica. Check [reload counters](../reference/observability.md#prometheus-metrics) for `persica_mtls_trust_bundle_reloads_total{outcome="succeeded"}` and [audit](../reference/admin-api.md#audit-records) for `mtls_trust_bundles_reloaded`. Test fresh connections with the old SVID and a test SVID from the new chain before switching issuance.
3. After the last old leaf expires, distribute the verified new-only bundle and repeat the checks. Existing connections retain their previous handshake trust. Test with new connections.

If a reload fails, Persica keeps the previous trust anchors. Check for an empty, malformed, or oversized PEM file. Restore a verified bundle that covers the active chains and repeat the checks. A [manual TLS reload](../reference/admin-api.md#tls-certificates) can also change the server certificate.

## Use a JWT-SVID

```mermaid
flowchart TD
    A[SPIRE Agent] -->|JWT-SVID for Persica| W[Workload]
    W -->|Signed assertion| P[Persica checks the JWT]
    P -->|Bearer token for the ledger| C[Workload]
    C -->|Access token| R[Ledger API]
```

The input JWT names Persica as its audience. The access token names the ledger API.

### Establish the JWT Issuer

Configure the [SPIRE Server](https://spiffe.io/docs/latest/deploying/spire_server/) with an HTTPS `jwt_issuer`. In this example, the server uses `https://oidc.spiffe.example.test`. Confirm the value with the SPIRE operator before registering it. Changing a shared issuer can affect other relying parties.

Use the [SPIRE OIDC Discovery Provider](https://github.com/spiffe/spire/blob/main/support/oidc-discovery-provider/README.md) to publish the JWT signing keys. From the operator host, check the configured provider and its advertised `jwks_uri`. Save the CA certificate for that endpoint as `provider-ca.pem`.

```sh
curl -q -fsS --cacert provider-ca.pem \
  https://oidc.spiffe.example.test/.well-known/openid-configuration |
  jq '{issuer, jwks_uri}'
```

After verifying both values, fetch the key set from the approved endpoint. This example uses `/keys`. A static copy lets Persica verify JWTs without an outbound route to a private cluster address.

```sh
curl -q -fsS --cacert provider-ca.pem \
  https://oidc.spiffe.example.test/keys --output spire.jwks.json
jq '.keys[] | {kid, alg, kty, crv}' spire.jwks.json
```

Install the verified file on the reconciliation host. Follow the [key refresh procedure](federate-cloud-workloads.md#choose-how-to-refresh-signing-keys) when the signing keys change.

### Register the JWT Identity

In `workload.toml`, bind both the issuer and the client to the exact SPIFFE ID. This example uses a five-minute JWT-SVID and a P-256 key for `ES256`. Confirm the [JWT signing key type](https://spiffe.io/docs/latest/deploying/spire_server/) with the SPIRE operator and check the published key set. If the provider uses `RS256`, replace `ES256` in `allowed_algorithms`.

```toml
[[trusted_issuers]]
id = "spire-ledger"
issuer_url = "https://oidc.spiffe.example.test"
static_jwks_file = "/etc/persica/issuers/spire.jwks.json"
allowed_algorithms = ["ES256"]
allowed_grants = ["jwt_bearer"]
allowed_scopes = ["ledger:read"]
subject_rules = [{ kind = "exact", value = "spiffe://prod.example.test/ns/ledger/sa/reader" }]
replay_policy = "single_use_token_digest"
max_token_age_seconds = 300

[[clients]]
identifier = "ledger-svid"
client_type = "web"
grant_types = ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
scopes = ["ledger:read"]
audience = ["https://ledger.example.test"]
federated_issuer_id = "spire-ledger"
federated_subject_match = { kind = "exact", value = "spiffe://prod.example.test/ns/ledger/sa/reader" }
max_token_lifetime_seconds = 180
tokens_per_minute = 30
```

[Reconcile both entries](federate-cloud-workloads.md#on-the-operator-host). Confirm that the summary counts one trusted issuer and one client.

### Exchange the JWT-SVID

From the workload, [fetch a JWT-SVID](https://spiffe.io/docs/latest/deploying/spire_agent/#spire-agent-api-fetch-jwt) for the Persica issuer. Extract the [compact JWT from the JSON response](https://developer.hashicorp.com/vault/docs/auth/spiffe/spire-auth-vault) without displaying the token.

```sh
spire-agent api fetch jwt -socketPath /run/spire/agent.sock \
  -spiffeID spiffe://prod.example.test/ns/ledger/sa/reader \
  -audience https://persica.example.test -output json |
  jq -erj '.[0].svids[0].svid | select(type == "string" and length > 0)' > input.jwt
```

Continue only if the fetch succeeds and `input.jwt` is nonempty. The `jq -j` option writes the assertion without a trailing newline.

```sh
curl -q -fsS --http2 --cacert /etc/persica/ca.pem \
  https://persica.example.test/oauth2/token \
  --data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer' \
  --data-urlencode 'client_id=ledger-svid' \
  --data-urlencode assertion@input.jwt \
  --data-urlencode 'scope=ledger:read' \
  --data-urlencode 'resource=https://ledger.example.test' \
  --output token.json
jq '{token_type, expires_in, scope}' token.json
```

Expect a bearer token for `ledger:read` valid for at most 180 seconds. Each compact JWT-SVID works once. A second exchange of the same JWT returns `400 invalid_grant`. If the workload receives the same JWT again, wait for a distinct SVID.

For [gateway delegation](federate-cloud-workloads.md#delegate-a-request-through-a-gateway), authorize `token_exchange` on `spire-ledger` and add that ID to the gateway policy. Supply a distinct JWT-SVID as the external subject token. Keep the gateway signing key separate from the SVID.

## Withdraw or Restore Trust

First [suspend the affected clients](federate-cloud-workloads.md#diagnose-and-reverse-a-change), including gateways that rely on the same identity. Narrow the SPIRE registration to stop fresh issuance. Previously issued credentials can remain usable elsewhere until expiry.

- For X.509, remove the domain from `mtls.spiffe_trust_bundles` and reload the configuration on each replica with `SIGHUP`. Keep at least one valid trust source. If none remain, remove `[mtls]` and restart. Close existing connections if the old trust must end immediately.
- For JWT, reconcile the full [issuer entry](../reference/admin-api.md#trusted-issuers) with `enabled = false`. Check for other clients that use the same issuer before disabling it.

Restore only verified trust material. Check each replica and obtain fresh credentials before reactivation. Remove the temporary SVIDs, private keys, and tokens after the test.
