# Rotate Signing Keys Across Replicas

Use this procedure for a planned rotation on a single writable PostgreSQL primary. Publish a new public key, wait for consumers to learn it, then change which key signs new tokens. Keep the old public key available until its verification window closes.

For a suspected compromise, follow your incident response plan. Routine rotation deliberately preserves trust in the previous signer.

## Prepare the Replicas

For a local rehearsal, continue in the shell from [Run Two Replicas With PostgreSQL](deploy-with-postgresql.md#verify-a-shared-registration). Keep both processes running. This example replaces one `ES256` key with another through the administrative API.

In an existing deployment, assign one operator to publish changes. Synchronize clocks and confirm that all replicas use the same issuer, policy, and primary. Address each replica directly with the correct TLS name. One response from a load balancer cannot establish agreement.

Generate the replacement **once**. Use a fresh ID that has never belonged to this issuer.

```sh
old=$(persica_admin 8443 keys | jq -er .active_kid)
next=rotation-01
"$persica" keygen --kind signing --alg es256 --kid "$next" \
  --out "$lab/issuer/keys/$next.pem"
```

The two local processes share this file. For separate hosts, distribute the same private file to each `keys.directory` at mode `0600` before staging. For Kubernetes, [refresh the pod credentials](deploy-on-kubernetes.md#refresh-pod-credentials). Keep the original file available.

## Check Each Replica

Define a check for both public listeners and both administrative listeners. The JSON Web Key Set (JWKS) shows which keys consumers can use. The administrative response also tells you which key signs new tokens.

```sh
persica_ring() {
  for port in 8080 8081; do
    persica_public "$port" readyz | jq .
    persica_public "$port" oauth2/jwks | jq -S '.keys | sort_by(.kid)'
  done
  for port in 8443 8444; do
    persica_admin "$port" keys | jq '{active_kid, keys}'
  done
}
persica_ring
```

Each replica must be ready. Compare the entire public keys, including their coordinates. Initially both `active_kid` fields must match `$old`.

## Stage the Replacement

Send one request to publish the replacement, then check every replica.

```sh
persica_admin 8443 keys/stage \
  --json "$(jq -nc --arg kid "$next" '{kid:$kid}')" |
  jq '.active_kid'
persica_ring
```

Expect both public keys on both listeners, `$old` as `active`, and `rotation-01` as `staged`. If a replica cannot load matching private material for the new publication, it returns HTTP `503` for readiness and key-dependent requests. Restore the matching file and rerun `persica_ring`. The next request retries the publication.

**Wait for consumers to refresh their JWKS caches before promotion.** Include clients and resource servers. If you also change algorithms, verify support for the new algorithm, key format, and ID token validation rules. Check discovery on both replicas. The isolated exercise has no external consumers.

## Promote the Staged Key

Make the replacement the signer and inspect the old key's deadline.

```sh
persica_admin 8443 keys/promote \
  --json "$(jq -nc --arg kid "$next" '{kid:$kid}')" |
  jq '.keys[] | select(.status == "verify_only")'
persica_ring
```

Both replicas must report `rotation-01` as `active_kid`. The old key now has status `verify_only` and a `retire_at_ms` deadline. Both public keys must still appear in the JWKS.

For a connected application, complete a new sign-in on each replica and validate the resulting ID tokens. Expect the new `kid` for exchanges started after promotion. An exchange already in progress can finish with the previous signer.

## Retire the Old Key

Read the deadline for the old key, rounded up to the next whole second in UTC.

```sh
persica_admin 8443 keys | jq --arg kid "$old" \
  '.keys[] | select(.kid == $kid) | .retire_at_ms / 1000 | ceil | todateiso8601'
```

Wait until that time. The exercise uses a new issuer with a 60-second policy. An established issuer can have a much longer [retention window](../reference/state-and-reloads.md#signing-keys). An early request returns HTTP `409` with `retention_not_elapsed`.

```sh
persica_admin 8443 keys/retire \
  --json "$(jq -nc --arg kid "$old" '{kid:$kid}')" |
  jq '.active_kid'
persica_ring
```

Expect only `rotation-01` in both public responses. PostgreSQL reserves the retired identifier. Keep the previous private material under separate access controls for any retained backup that needs it.

Update the generated files so a later `SIGHUP` requests the published state. This command applies only to the exercise, which started with one key and no `verify_only` list.

```sh
for file in "$config" "$second"; do
  sed 's/^active = .*/active = "rotation-01"/' "$file" > "$file.new" &&
    mv "$file.new" "$file"
done
```

Now [rehearse a restore](backup-and-restore.md) or [stop the local deployment](deploy-with-postgresql.md#stop-the-local-deployment).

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
