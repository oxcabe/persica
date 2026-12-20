# Rotate Signing Keys Across Replicas

For a planned rotation, publish the replacement public key while the old key still signs tokens. Give applications time to fetch the new public key. After you switch signers, keep the old public key available for tokens that are still valid.

For a suspected compromise, follow your incident response plan. Routine rotation deliberately preserves trust in the previous signer.

## Prepare the Replicas

Choose one operator to make changes. Check that the replicas share an issuer, policy, and writable PostgreSQL primary. Synchronize their clocks. You need direct access to every replica with the correct TLS name. A load balancer can return the same replica twice.

The examples use the [two local replicas](deploy-with-postgresql.md#verify-a-shared-registration) and [administrative curl configuration](operate-admin-api-and-metrics.md#connect-to-the-administrative-listener). Run the commands in the administration terminal from `~/persica-lab`. Use your own trusted addresses and key directory for another deployment.

## Check Each Replica

Before you begin and **after each change**, check readiness, public keys, and signing state. Stop if the replicas disagree.

1. Check that each replica is ready. The `probe` command connects to loopback. Run it on each host or request `/readyz` directly on each replica over HTTPS. Both local commands must exit successfully.

   ```sh
   ./persica probe --url https://localhost:8080/readyz --ca-bundle ca-cert.pem
   ./persica probe --url https://localhost:8081/readyz --ca-bundle ca-cert.pem
   ```

2. Compare the public keys that applications see in the JSON Web Key Set (JWKS). Compare the key material as well as each ID.

   ```sh
   curl -q --cacert ca-cert.pem https://localhost:8080/oauth2/jwks
   curl -q --cacert ca-cert.pem https://localhost:8081/oauth2/jwks
   ```

3. Read the signing state on the two administrative listeners.

   ```sh
   curl -q --config admin.curl https://localhost:8443/admin/v1/keys
   curl -q --config admin.curl https://localhost:8444/admin/v1/keys
   ```

Record the initial `active_kid`. You need that exact ID to retire the old key. This example starts with one signer and uses `rotation-01` for the replacement.

| After this step | Original key | `rotation-01` |
| --- | --- | --- |
| Stage | Signs new tokens | Published for verification |
| Promote | Verifies existing tokens | Signs new tokens |
| Retire | Absent from the JWKS | Signs new tokens |

## Stage the Replacement

Generate the new key **once**. Choose an ID that this issuer has never used.

```sh
./persica keygen --kind signing --alg es256 --kid rotation-01 \
  --out issuer/keys/rotation-01.pem
```

The local replicas share this file. On separate hosts, install the same private file in each `keys.directory` with mode `0600`. On Kubernetes, [refresh the pod credentials](deploy-on-kubernetes.md#refresh-pod-credentials). Keep the original file available.

Send one request to publish the replacement.

```sh
curl -q --config admin.curl --json '{"kid":"rotation-01"}' \
  https://localhost:8443/admin/v1/keys/stage
```

[Check each replica](#check-each-replica). Both keys must appear in both public responses. The replacement must be `staged` and `active_kid` must still name the original key.

A replica missing the matching private file reports HTTP `503` for readiness and key-dependent requests. Restore the file on that host and repeat the checks. The next request retries the publication.

**Wait for clients and resource servers to refresh their JWKS caches.** If the algorithm also changes, confirm support for the new algorithm, key format, and ID token validation rules. Check discovery on both replicas. The isolated local exercise has no external consumers.

## Promote the Staged Key

Switch the signer once.

```sh
curl -q --config admin.curl --json '{"kid":"rotation-01"}' \
  https://localhost:8443/admin/v1/keys/promote
```

[Check each replica](#check-each-replica). Both must report `rotation-01` as `active_kid`. The original key must now be `verify_only` with a `retire_at_ms` deadline. Both public keys must still appear in the JWKS.

For a connected application, complete a new sign-in on each replica and validate both ID tokens. Expect the new `kid` for exchanges started after promotion. An exchange already in progress can finish with the previous signer.

## Retire the Old Key

Find the original key in the administrative response. Its `retire_at_ms` is a Unix timestamp in milliseconds. To see the deadline in UTC, replace the example number with your value. The command rounds up to the next whole second.

```sh
jq -nr '1893456000123 / 1000 | ceil | todateiso8601'
```

The example prints `2030-01-01T00:00:01Z`. Wait until the deadline for your key. A new test issuer with the short policy takes about a minute. An established issuer can have a much longer [retention window](../reference/state-and-reloads.md#signing-keys). An early request returns HTTP `409` with `retention_not_elapsed`.

Replace `OLD_KEY_ID` with the original ID you recorded before staging.

```sh
curl -q --config admin.curl --json '{"kid":"OLD_KEY_ID"}' \
  https://localhost:8443/admin/v1/keys/retire
```

[Check each replica](#check-each-replica). The original key must be absent from both public responses. PostgreSQL reserves its ID. Protect the old private material separately for retained backups that need it.

Update the desired `[keys]` state on every host before a later reload. For the local example, set `active = "rotation-01"` in both `issuer/persica.toml` and `issuer/second.toml`. Keep `directory` unchanged.

You can now [rehearse a restore](backup-and-restore.md) or [stop the local deployment](deploy-with-postgresql.md#stop-the-local-deployment).

## Recover From a Failed Change

- **A concurrent change won.** Read `GET /admin/v1/keys` again and compare both replicas. Decide whether the proposed change still applies before retrying.
- **The staged key is unsuitable.** While the original signer is active, withdraw the staged ID with `POST /admin/v1/keys/retire`. Verify the JWKS again. Removing a staged ID from the file alone cannot withdraw it.
- **A client cannot use the promoted key.** PostgreSQL refuses to reactivate a demoted ID. Stage a fresh key with a compatible algorithm. Keep the current signer active and all unexpired verification keys published. After consumers refresh, promote the fresh key. Wait for each old key's own deadline before retiring it.

## Rotate Through Configuration Instead

Choose one writer and use either the API or `SIGHUP` for each change. Keep the desired `[keys]` section and every file it names available on all replicas. Send `SIGHUP` to one process after each change. Check for `reloaded signing keys` and repeat the same per-replica checks and waits as above.

| Change | `active` | `verify_only` |
| --- | --- | --- |
| Stage B | `"A"` | `["B"]` |
| Promote B | `"B"` | `["A"]` |
| Retire A after its deadline | `"B"` | `[]` |

Here A is the original ID and B is new. Preserve any other IDs that still need verification. For a recovery after promotion, stage C with B active and `["A", "C"]`, then promote C with `["A", "B"]`.

On a single in-memory process, the [file controls the next startup](../reference/state-and-reloads.md#signing-keys). Keep verification keys through the full retention window, including across restarts.
