# Domain Model

Two access tokens can both carry `"sub": "river"` and refer to different subjects. One can represent a person who signed in. The other can represent a service acting for itself. Before reading a profile or revoking a grant, check the **kind of subject** and the **kind of grant**.

Use this guide to identify [who is acting](#ubiquitous-domain-vocabulary), [what must change together](#aggregates-lifecycles-and-invariants), and [how a decision records the result](#domain-security-events). [Ports and Adapters](ports-and-adapters.md) explains how to express those rules in Rust.

## Ubiquitous Domain Vocabulary

Each server process serves one **issuer**, the public HTTPS identity of the deployment. Replicas can share that issuer. A **trusted issuer** is an external authority whose assertions Persica accepts under a specific policy.

### Core Domain Terms

A **client** is an application or workload that requests tokens. An OpenID Connect application that consumes an ID token is both a client and a **relying party**. A **principal** is a local sign-in identity. Its stable `PrincipalId` identifies the account even if an administrator changes its `PrincipalName`.

The [`TokenSubject` variants](../../crates/carozo/src/grant.rs) preserve three distinct meanings of `sub`.

- When River signs in and approves access for a calendar app, the app is the client. The access token record represents River as **`Principal(PrincipalId)`**.
- A billing service requests an access token through `client_credentials`. The service acts for itself, so its client ID becomes the subject in **`Client(ClientId)`**.
- A build worker presents a trusted issuer's assertion through the JWT bearer grant. **`Federated(FederatedSubject)`** keeps that verified external identity separate from a local account with the same spelling.

A **grant** records the authority to issue tokens for a subject to a client. A delegated token exchange can preserve a principal as the subject while recording the acting service in `act`. The exchange creates a distinct grant.

**Why does the grant matter?** A `VerifiedAccessToken` proves that the signature, token type, issuer, and expiry checks passed. [UserInfo](../../crates/carozo/src/userinfo.rs) also checks the stored record. It requires an active access token from an authorization code grant, a principal subject, and `openid`, among other checks. A matching `sub` string alone grants no profile access.

### Extension and Security Vocabulary

When reviewing a token change, ask four questions.

- **Who requested it?** `ClientIdentifier` distinguishes a registered `ClientId` from a dynamic `ClientMetadataUrl`. Administration manages registered clients. A Client ID Metadata Document (CIMD) supplies metadata for a URL identifier under local policy.
- **What can it authorize?** `GrantedPermissions` requires scopes, structured `authorization_details`, or both. A scope names a permission such as `calendar:read`. An authorization detail can narrow that permission to a particular action or resource.
- **Where can the client use it?** `Audience` identifies the target resources of an access token. An ID token identifies the relying party in `aud`.
- **Who can present it?** A sender-bound access token carries one `ConfirmationClaim`. [Demonstrating Proof of Possession (DPoP)](../how-to/verify-dpop-requests.md) binds it to a proof key (`cnf.jkt`). Mutual TLS binds it to a client certificate (`cnf.x5t#S256`).

Client authentication and token binding answer separate questions. After a client proves possession of a certificate key, the TLS adapter supplies a [`PresentedClientCert`](../../crates/carozo/src/mtls.rs). Its thumbprint identifies the certificate for token binding. Its `CertTrust` records which authorities verified the chain, if any. This keeps [SPIFFE workload identities](../how-to/integrate-spire.md) separate from general certificate trust.

In a delegated exchange, `ActorChain` preserves previous actors and adds the new actor at the outermost level. `DelegationPolicy` limits the permitted subject issuers, targets, and depth. An Identity Assertion Authorization Grant (ID-JAG) target further constrains the issuer, resources, and scopes for a cross-issuer authorization grant. See [ADR 0012](../adr/0012-isolate-cimd-id-jag-rar-and-atomic-step-up-for-agentic-clients.md).

### Closed Authentication Strength Mapping

[`AuthStrength`](../../crates/carozo/src/mfa.rs) pairs the authentication context class reference (`acr`) with the methods used (`amr`). The levels are local to Persica. Level 1 means `urn:carozo:acr:1` and level 2 means `urn:carozo:acr:2`.

| Sign-in method | Level | `amr` |
| --- | --- | --- |
| Password | 1 | `["pwd"]` |
| Password and time-based one-time password (TOTP) | 2 | `["pwd", "otp", "mfa"]` |
| Password and recovery code | 2 | `["pwd", "mfa"]` |
| Passkey with user presence | 1 | `["pop", "user"]` |
| Passkey with user verification | 2 | `["pop", "user", "mfa"]` |

A passkey assertion proves possession (`pop`) and reports user presence (`user`). Persica uses the signed user verification flag to distinguish the two levels. Enrollment alone tells you neither the level of a later sign-in nor where the authenticator stores its key.

Sessions, parked consent requests, and interactive grants carry the strength of the sign-in. Persica includes the pair in interactive access tokens and ID tokens. The [first-party token verifiers](../../crates/carozo/src/jwt/first_party.rs) accept both claims together or neither. When present, each method must occur once, in any order, and the pair must match a row. The [browser example](../../examples/browser-client/README.md) requires both.

## Bounded Contexts and Context Map

**Identity** establishes who signed in, when, and how. It owns principals, credentials, enrolled factors, attempt windows, ceremony challenges, and browser sessions. A **session** lets the same principal return to the issuer and approve several requests. A **parked request** holds one short-lived authorization request awaiting sign-in or consent.

**Authorization** determines what a client may do. It owns client and trusted issuer policies, permissions, grants, token issuance, and revocation. A **pushed authorization request** (PAR) lets a client lodge its request before sending the browser to the issuer. Its single-use handle is bound to the client.

**Consent connects the two contexts.** On approval, authorization uses the principal ID, authentication time, and strength from the parked request. Ending the browser session and revoking a grant are separate operations. See [System Architecture](architecture.md) for the request path.

## Aggregates, Lifecycles, and Invariants

An **aggregate** groups state that must remain consistent after each change. For each atomic transition, define one port method that checks the preconditions and commits the change. A use case can call several methods. If a later call fails, earlier commits can still be visible.

### Aggregate State Lifecycles

Consider two tabs submitting the same sign-in form. The browser has one parked request. At most one tab can advance it to consent.

1. [`submit`](../../crates/carozo/src/signin.rs) counts the attempt against the submitted name before looking up the principal. For an unknown name, it uses a dummy verifier. If the principal has a TOTP factor, the core checks the submitted TOTP or recovery code before verifying the password.
2. With matching credentials, `Sessions::admit` checks the parked request and its required strength. An expired or used handle returns `Retrieved::Unknown`. Insufficient strength consumes the handle and returns `Retrieved::InsufficientAcr` without creating a session.
3. On success, the **same admission operation** consumes the sign-in handle, creates the session, and parks the consent request under a fresh handle. For a second factor, `submit` then consumes the TOTP step or recovery code separately. If that fails, it attempts to remove the new session and consent request.
4. [`inspect_consent`](../../crates/carozo/src/authorize/consent.rs) reads the consent request without consuming it. A valid consent submission consumes the handle once. Before creating a grant, `decide` checks the current client policy again.

The other single-use checks each protect their own state. `TotpStore` accepts a step only if it advances the last used step. A recovery code digest can be consumed once. `ChallengeStore` consumes each live ceremony challenge at most once. `PasskeyStore` requires the signature counter to advance unless both values are zero, which allows authenticators without a counter.

### Why Grant Is One Aggregate

A client can receive a new access token while another request tries to reuse an old code or refresh token. The code, issued token records, and any refresh token family must agree on whether their grant is still active.

- **Creation** binds the grant and the authorization code digest together in `Grants::create`.
- **Redemption** lets one `Grants::redeem` caller consume an open code. The [token use case](../../crates/carozo/src/token/mod.rs) then checks the client, redirect, expiry, PKCE verifier, and requested permissions. A failed check leaves the code consumed.
- **Issuance** records the access token ID digest and optional refresh token digest together in `Grants::issue`. The grant must still be eligible. Noninteractive issuance uses `Grants::issue_client_token` to store the grant and one access token digest together, without a code or refresh family.
- **Rotation** checks the client, any sender binding, expiry, and requested permissions. On success, `Grants::rotate` marks the presented refresh token as used and records both successor digests atomically. The new refresh token keeps the family's original expiry.

**Code replay** and **refresh replay** have different commit boundaries. If `redeem` returns `Redemption::Consumed`, the token use case calls `Grants::revoke` separately. If `Grants::rotate` detects a reused refresh token, it revokes the grant **inside the rotation** and returns `Rotation::Replayed`. A concurrent caller can win the rotation and still find its successor token inactive after replay.

Revocation changes the state that Persica can check through `Grants::resolve`. An offline verifier checking only the signed token cannot observe this change. See the [grant conformance tests](../../crates/persica-testkit/src/conformance/grants.rs) for concurrent outcomes.

### Principal Deletion

A principal has a unique ID and sign-in name. Creation commits the identity and initial verifier together. A replacement preserves the enrolled factors and keeps the existing verifier when the caller omits it.

[`delete_principal`](../../crates/carozo/src/admin.rs) makes three independent changes in order.

1. `PrincipalAdmin::delete` removes the identity, credential verifier, and enrolled factors together.
2. `Sessions::destroy_by_principal` destroys sessions for that ID.
3. `Grants::revoke_by_principal` revokes active grants whose subject is that principal, including delegated grants with a principal subject.

Suppose the session store fails after step 1. The caller receives a fault. Steps 2 and 3 still need to run. Retrying the same deletion runs both cleanup steps even if step 1 returns `Deletion::Unknown`. Only a completed call that observed `Deletion::Deleted` returns `AdminPrincipalDeleted`. A successful retry can therefore return an empty trail.

### Client Suspension

`ClientStatus` has two values, `Active` and `Suspended`. Expiry is a separate time check. Deletion removes the registration.

[`set_client_status`](../../crates/carozo/src/admin.rs) first commits the status through `ClientAdmin::set_status`. For an existing client, suspension then calls `Grants::revoke_by_client`. If revocation fails, the suspension remains in place. Repeating the suspension repeats the revocation. Reactivation leaves revoked grants inactive.

A `put_client` that writes a suspended registration follows the same order. A status update for an unknown client skips revocation. `delete_client` always attempts revocation after a successful delete call, including `Deletion::Unknown`, so a retry can clear remaining grants.

### Signing Key Publication

[`KeyRing`](../../crates/carozo/src/key.rs) tracks public keys and timestamps. The four `KeyStatus` variants distinguish publication from permission to sign.

- `Staged` publishes a key before it signs anything. A staged key can also retire unused.
- `Active` selects a signer. The pure ring requires at least one active key and allows at most one per algorithm. An active key cannot retire directly.
- `VerifyOnly` keeps a previous signer visible for verification. The earliest retirement time is the deactivation instant plus the supplied maximum token lifetime.
- `Retired` excludes the key from the published set. The ring rejects attempts to promote it or stage its ID again.

The pure ring can promote a verification-only key. The [PostgreSQL publication](../../crates/persica-server/src/postgres/keys.rs) enforces a stricter [lifecycle](architecture.md#key-management-model). It selects exactly one active signer across all algorithms. The first publication stages the secondary keys. Later promotions require a staged replacement. The previous signer becomes verification-only and cannot resume signing. The primary uses its clock and the greatest recorded lifetime to set the retirement deadline. Retired IDs stay reserved.

**Competing publishers use compare-and-swap.** Suppose two replicas read key revision 7. The first writer locks the issuer row, verifies revision 7, and commits the new ring and revision 8 together. The second writer still expects 7 and receives `KeySyncError::Conflict`. It must reread the publication and reassess the change. See [ADR 0017](../adr/0017-coordinate-signing-and-discovery-through-postgresql.md) and [signing key rotation](../how-to/rotate-signing-keys.md).

### Structures That Are Not Aggregates

A timestamp, a parsed policy, or the selected `ActiveSigningKey` carries information into a decision. A request can hold a snapshot of these values while a later request sees a new publication. See [state and reloads](../reference/state-and-reloads.md) for what each replica reads.

## Domain Security Events

Some read operations return data directly. For example, `list_principals` returns `Result<Vec<Principal>, Fault>`. For a use case that returns `Result<Decision<T>, Fault>`, read the outer result first.

- `Err(Fault::Unavailable(_))` means a required capability failed. `Err(Fault::Invariant(_))` signals an internal defect. Neither carries a decision. Keep diagnostics internal and use a server error response.
- `Ok(decision)` carries an [`Outcome<T>`](../../crates/carozo/src/outcome.rs) and an ordered [`AuditTrail`](../../crates/carozo/src/audit/mod.rs). Handle the trail even on refusal. `Outcome::Denied` carries a protocol error code. `Outcome::Granted(value)` carries an operation-specific answer.

**Inspect the value before granting access.** A wrong password can produce `Outcome::Granted(SigninOutcome::Refused)`. The browser receives the same refusal for an unknown account. Internally, `SigninRefused` carries the reason. Even `SigninOutcome::Consent` means the principal can now decide whether to approve the request.

Use [`AuditEvent`](../../crates/carozo/src/audit/event.rs) for typed facts and `AuditEventKind` for filtering. Keep submitted passwords, handles, and tokens out of events. [The audit trail contract](ports-and-adapters.md#the-audit-trail-contract) explains how the server records the trail and handles persistence failures.

## Wire-to-Domain Representation Boundary

Convert an input when the domain needs a stronger guarantee or a different comparison rule.

- **Names and identifiers** have different roles. The sign-in form calls its field `username`. Parse it as `PrincipalName` and resolve it to a principal. Use `PrincipalId` to identify that principal across a rename.
- **Redirects** require byte-for-byte matching against registered values. Only native HTTP loopback redirects can vary by port. Keep the matched [`Redirect`](../../crates/carozo/src/redirect.rs) for the exchange. Reconstruct persisted redirects through `Redirect::parse_stored`.
- **Permission and audience sets** have their own parsers. `Scope` preserves case. `Audience` normalizes resource URIs. `AuthorizationDetails` validates the bounded JSON structure. Check the parsed values against client policy before approval.
- **Time** uses Unix milliseconds in `Timestamp`. Convert whole-second token claims at the boundary with [`from_numeric_date` and `to_numeric_date`](../../crates/carozo/src/time.rs).
- **Authentication requirements** arrive as an ordered `acr_values` list. `AcrValues::resolve_supported` selects the first supported level. Admission compares it with the [actual strength](#closed-authentication-strength-mapping).

Use bounded linear parsing for untrusted input. Escape HTML in the rendering adapter so a valid domain value stays valid in every other context.

## Rejected Domain Modeling Patterns

A generic `Repository<T>` with separate reads and writes cannot express the single-use rule for refresh rotation. A caller-managed transaction would also require every caller to know which checks and writes belong together. Keep those guarantees in the operation contract.

Likewise, an audit log cannot reconstruct every committed change. Principal deletion shows why a write can commit before an event reaches the caller. Read current state through the appropriate lookup capability.

## Port Contract Implications

Start a design review with the durable fact that must survive a race or a retry. Identify the method that preserves it. Then apply the [three tests for a port](ports-and-adapters.md#when-a-port-exists) and check the [threat model](threat-model.md) for the trust boundary.
