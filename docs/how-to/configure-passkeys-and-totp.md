# Configure Passkeys and One-Time Passwords

Enable passkeys when users need to sign in with a discoverable credential. Users who sign in with a password can enroll a time-based one-time password (TOTP) as a second factor. A passkey sign-in can satisfy different authentication requirements depending on whether the authenticator verifies the user.

To try a passkey locally, follow [the sign-in tutorial](../tutorials/first-sign-in.md#try-a-passkey). It starts an isolated issuer with WebAuthn enabled. The instructions below assume you have a test account and a working [sign-in flow](connect-a-web-app.md).

## Set the Relying Party and Origin

Use a DNS name that the browser can resolve and a certificate that it trusts. The example uses `localhost`. Use the same hostname throughout the sign-in and enrollment flows. A bare IP address cannot serve as the WebAuthn relying party ID.

In the server configuration, set the issuer to `https://localhost:8080` and add the following table. Substitute your own host, display name, and HTTPS origin for a different deployment.

```toml
[webauthn]
rp_id = "localhost"
rp_name = "Local Persica Example"
allowed_origins = ["https://localhost:8080"]
```

The origin includes the scheme and any nondefault port. The relying party ID omits both. The sign-in page runs at the issuer origin, even when the application that starts sign-in runs elsewhere.

Restart Persica. Check `/readyz` and confirm that **Sign in with a passkey** appears on a fresh sign-in page. See [the complete example](../../config/passkey.example.toml) for related password settings. TOTP enrollment works independently of `[webauthn]`.

## Enroll a Passkey

Sign in with a password and approve the request. Keep the same browser profile and server running.

1. Open `https://localhost:8080/oauth2/webauthn/enroll`. Confirm that **Enroll passkey** shows the intended account.
2. Select **Register passkey** and follow the authenticator prompts. Use an authenticator that supports discoverable credentials. Persica requests `residentKey = "required"` and `userVerification = "preferred"` during registration.
3. Wait for **Passkey enrolled**. Start another authorization request with `prompt=login`. Choose **Sign in with a passkey**, complete the prompt, and approve access.

Check the verified ID token against the [authentication strength mapping](../architecture/domain-model.md#closed-authentication-strength-mapping). User presence alone yields `urn:carozo:acr:1`. A signed user verification flag yields `urn:carozo:acr:2`. Enrollment alone does not determine the strength of a later sign-in.

## Enroll an Authenticator App

Use a test account with a password and an active browser session. Keep the setup secret and recovery codes private.

1. Open `https://localhost:8080/oauth2/totp/enroll`. Choose a hash algorithm that the authenticator supports and select **Generate secret**.
2. Add the account to the authenticator with the provisioning URI or Base32 secret. Enter the current six-digit code and select **Confirm enrollment**.
3. Save the eight single-use recovery codes in a secure place separate from the authenticator. Persica displays them once.
4. Start a fresh sign-in. Enter the name, password, and a new code in **Authenticator or recovery code**. If the code was already used, wait for the next 30-second interval.

A recovery code can replace the authenticator code once. Verify the ID token and check the [method claims](../architecture/domain-model.md#closed-authentication-strength-mapping) before authorizing an operation that needs a particular factor.

## Recover a Lost Factor

Verify the account holder's identity through your recovery procedure before removing a factor. Use the [administrative listener](operate-admin-api-and-metrics.md) and the account's stable subject identifier.

1. Read `GET /admin/v1/principals/{id}/factors`. Check the passkey identifiers, TOTP status, and remaining recovery code count.
2. To remove one passkey, send `DELETE /admin/v1/principals/{id}/passkeys/{credential_id}`. To remove the authenticator and invalidate all remaining recovery codes, send `DELETE /admin/v1/principals/{id}/totp`.
3. Read the factors again. Have the user enroll a replacement and verify a fresh sign-in. If the account is locked, [inspect the lockout](configure-lockout-and-rate-limits.md#observe-and-clear-active-lockouts) separately.

## Disable Passkey Sign-In

Before removing `[webauthn]`, confirm that affected users have another sign-in method that satisfies their applications' requirements. Restart each replica, check readiness, and verify that the alternative works.

In-memory state disappears at shutdown. With [PostgreSQL](deploy-with-postgresql.md), removing the setting leaves enrolled factors in the database. Restoring a backup can also bring back deleted credentials and spent recovery codes. Keep [restored data](backup-and-restore.md) isolated until you account for those changes.
