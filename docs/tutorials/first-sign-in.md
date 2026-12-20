# Sign In and Verify an ID Token

Sign in as `demo` and approve access for a local application. The application verifies the signed ID token and shows who signed in and how. A passkey is optional.

If the sample application is already open, [sign in](#sign-in-with-a-password) in that window. If the [discovery exercise](local-quickstart.md) is running, press `Ctrl+C` in its server terminal and wait for Persica to stop.

## Open the Sample Application

Use a desktop with Nix flakes enabled. Leave ports `8080`, `8443`, and `5173` free. In one terminal at the repository root, enter the shell that provides Firefox and the tools to build Persica.

```sh
nix develop .#browser
```

At the new prompt, start the server and the sample application together.

```sh
cargo xtask browser
```

Wait for `Opening http://127.0.0.1:5173/`. Leave the command running. Use the Firefox window that opens for this exercise. The launcher creates a fresh certificate authority and adds it to the temporary Firefox profile only. If you see a certificate warning, stop and restart the exercise.

## Sign In With a Password

Stay in the same tab so that the application can match the response to your request.

1. On **Persica sign-in example**, keep the defaults under **Request settings**. The app uses the issuer `https://localhost:8080`, client `sample-app`, and scope `openid example:read`. Select **Start the flow**.
2. On **Sign in**, check that the issuer is `https://localhost:8080`. Enter `demo` in **Name** and `demo-password-for-development` in **Password**. Leave the authenticator code blank and select **Sign in**.
3. On **Approve access**, check that `sample-app` requests `example:read` and `openid`. Select **Approve**.
4. Firefox returns to `http://127.0.0.1:5173/callback`. Under **Verified ID token claims**, find **Verified** and the subject `demo`.

The authentication methods (`amr`) show `["pwd"]`. The authentication context (`acr`) is `urn:carozo:acr:1`. Expand **Verification details** and check that `iss` is `https://localhost:8080` and `aud` is `sample-app`. The application reports `"has_access_token": true` without displaying the access token.

You have verified a password sign-in. You can [stop here](#stop-the-exercise) or compare the result with a passkey.

## Try a Passkey

Use a test authenticator that supports discoverable credentials. On macOS, the browser shell uses the Firefox release signed by Mozilla so that you can save a passkey with Touch ID. If Firefox asks only for a USB security key, cancel and check that you opened the exercise with `nix develop .#browser` and `cargo xtask browser`.

Keep Persica running so that it retains your enrollment in memory.

1. On the sample page, select **Enroll a passkey**. Check that the **Enroll passkey** page identifies `demo`.
2. Select **Register passkey** and follow the authenticator prompts. Wait for **Passkey enrolled**.
3. In the same tab, open `http://127.0.0.1:5173/` and select **Start the flow**. The application requests a fresh sign-in.
4. Select **Sign in with a passkey**. Complete the authenticator prompts and select **Approve**.

Check that the application still shows **Verified** and `demo`. With user verification, `amr` changes to `["pop","user","mfa"]` and `acr` to `urn:carozo:acr:2`. With user presence alone, `amr` is `["pop","user"]` and `acr` remains `urn:carozo:acr:1`.

## Stop the Exercise

Press `Ctrl+C` in the terminal. The launcher stops Persica and the sample application, closes the temporary Firefox instance, and removes its profile and the server keys. If you enrolled a passkey, delete the test credential for `demo` at `localhost` from your authenticator.

Run `cargo xtask browser` again for a fresh exercise or enter `exit` to leave the shell.

To use your own application, [connect a web app](../how-to/connect-a-web-app.md) with an HTTPS callback.
