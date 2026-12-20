(function () {
  "use strict";

  function fromBase64Url(input) {
    let padded = input.replace(/-/g, "+").replace(/_/g, "/");
    while (padded.length % 4 !== 0) {
      padded += "=";
    }
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function toBase64Url(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  async function postJson(url, payload, csrfToken) {
    const headers = { "Content-Type": "application/json", "Accept": "application/json" };
    if (csrfToken) {
      headers["X-CSRF-Token"] = csrfToken;
    }
    return fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers,
      body: JSON.stringify(payload)
    });
  }

  const main = document.querySelector("main[data-webauthn-mode]");
  if (!main) {
    return;
  }

  const mode = main.dataset.webauthnMode || "";
  const supported = Boolean(window.PublicKeyCredential && navigator.credentials);

  if (mode === "signin" || mode === "passkey-only") {
    const handle = main.dataset.handle || "";
    const section = document.getElementById("passkey-section");
    const button = document.getElementById("passkey-signin-button");
    const statusEl = document.getElementById("passkey-status");
    const passwordForm = document.getElementById("password-signin-form");
    const setStatus = (msg) => {
      if (statusEl) {
        statusEl.textContent = msg;
      }
    };

    if (!supported) {
      if (mode === "passkey-only") {
        setStatus("This browser does not support WebAuthn passkeys.");
        if (button) {
          button.disabled = true;
        }
      }
      return;
    }
    if (section) {
      section.hidden = false;
    }

    let conditionalController = null;
    let conditionalPromise = null;
    let conditionalGen = 0;
    let inFlight = false;

    const abortConditionalSync = () => {
      conditionalGen += 1;
      const controller = conditionalController;
      conditionalController = null;
      conditionalPromise = null;
      if (controller) {
        controller.abort();
      }
    };

    const abortConditionalUi = async () => {
      conditionalGen += 1;
      const controller = conditionalController;
      const pending = conditionalPromise;
      conditionalController = null;
      conditionalPromise = null;
      if (controller) {
        controller.abort();
      }
      if (pending) {
        try {
          await pending;
        } catch (_) {
          // Ignore AbortError when handing off to an explicit prompt.
        }
      }
    };

    const resetAndRearm = () => {
      inFlight = false;
      if (button) {
        button.disabled = false;
      }
      startConditionalUi();
    };

    const fetchAuthOptions = async () => {
      const resp = await postJson("/oauth2/webauthn/authenticate/options", { handle });
      return resp.ok ? resp.json() : null;
    };

    const publicKeyRequest = (options) => ({
      challenge: fromBase64Url(options.challenge),
      rpId: options.rp_id,
      userVerification: options.user_verification || "preferred"
    });

    const finishAuthentication = async (challengeId, assertion) => {
      const resp = await postJson("/oauth2/webauthn/authenticate/finish", {
        handle,
        challenge_id: challengeId,
        credential_id: toBase64Url(assertion.rawId),
        authenticator_data: toBase64Url(assertion.response.authenticatorData),
        client_data_json: toBase64Url(assertion.response.clientDataJSON),
        signature: toBase64Url(assertion.response.signature)
      });
      if (!resp.ok) {
        setStatus("Passkey verification failed.");
        return false;
      }
      const result = await resp.json();
      if (typeof result.redirect_to === "string" && result.redirect_to.length > 0) {
        window.location.assign(result.redirect_to);
        return true;
      }
      if (
        typeof result.consent_url === "string" &&
        result.consent_url.startsWith("/") &&
        !result.consent_url.startsWith("//") &&
        !result.consent_url.startsWith("/\\")
      ) {
        window.location.assign(result.consent_url);
        return true;
      }
      setStatus("Passkey verification did not complete.");
      return false;
    };

    const startConditionalUi = async () => {
      if (mode !== "signin" || inFlight) {
        return;
      }
      if (typeof PublicKeyCredential.isConditionalMediationAvailable !== "function") {
        return;
      }
      conditionalGen += 1;
      const gen = conditionalGen;
      let controller = null;
      try {
        if (!(await PublicKeyCredential.isConditionalMediationAvailable()) || gen !== conditionalGen || inFlight) {
          return;
        }
        const options = await fetchAuthOptions();
        if (!options || gen !== conditionalGen || inFlight) {
          return;
        }
        controller = new AbortController();
        conditionalController = controller;
        const pending = navigator.credentials.get({
          publicKey: publicKeyRequest(options),
          mediation: "conditional",
          signal: controller.signal
        });
        conditionalPromise = pending;
        const assertion = await pending;
        if (conditionalController === controller) {
          conditionalController = null;
          conditionalPromise = null;
        }
        if (gen !== conditionalGen || inFlight || !assertion || !assertion.response) {
          return;
        }
        inFlight = true;
        if (button) {
          button.disabled = true;
        }
        setStatus("Verifying passkey.");
        if (!(await finishAuthentication(options.challenge_id, assertion))) {
          resetAndRearm();
        }
      } catch (err) {
        if (controller && conditionalController === controller) {
          conditionalController = null;
          conditionalPromise = null;
        }
        if (err && err.name === "AbortError") {
          return;
        }
      }
    };

    if (button) {
      button.addEventListener("click", async () => {
        if (inFlight) {
          return;
        }
        inFlight = true;
        button.disabled = true;
        setStatus("Starting passkey verification.");
        try {
          await abortConditionalUi();
          const options = await fetchAuthOptions();
          if (!options) {
            setStatus("Unable to start passkey verification.");
            resetAndRearm();
            return;
          }
          const assertion = await navigator.credentials.get({
            publicKey: publicKeyRequest(options),
            mediation: "optional"
          });
          if (!assertion || !assertion.response) {
            setStatus("Passkey verification was cancelled.");
            resetAndRearm();
            return;
          }
          setStatus("Verifying passkey.");
          if (!(await finishAuthentication(options.challenge_id, assertion))) {
            resetAndRearm();
          }
        } catch (_) {
          setStatus("Passkey verification did not complete.");
          resetAndRearm();
        }
      });
    }

    if (passwordForm) {
      passwordForm.addEventListener("submit", abortConditionalSync);
    }
    window.addEventListener("pagehide", abortConditionalSync);
    if (mode === "signin") {
      startConditionalUi();
    }
    return;
  }

  if (mode === "enroll") {
    const button = document.getElementById("enroll-button");
    const statusEl = document.getElementById("enroll-status");
    const csrfEl = document.getElementById("csrf-token");
    const labelEl = document.getElementById("passkey-label");
    if (!button || !statusEl || !csrfEl) {
      return;
    }
    if (!supported) {
      statusEl.textContent = "This browser does not support WebAuthn passkeys.";
      button.disabled = true;
      return;
    }

    let inFlight = false;
    button.addEventListener("click", async () => {
      if (inFlight) {
        return;
      }
      inFlight = true;
      button.disabled = true;
      statusEl.textContent = "Starting passkey registration.";
      try {
        const optResp = await postJson("/oauth2/webauthn/enroll/options", {}, csrfEl.value);
        if (!optResp.ok) {
          statusEl.textContent = "Unable to start passkey registration.";
        } else {
          const options = await optResp.json();
          const excludeCredentials = (options.excludeCredentials || []).map((entry) => ({
            type: entry.type,
            id: fromBase64Url(entry.id)
          }));
          const credential = await navigator.credentials.create({
            publicKey: {
              challenge: fromBase64Url(options.challenge),
              rp: options.rp,
              user: {
                id: fromBase64Url(options.user.id),
                name: options.user.name,
                displayName: options.user.displayName
              },
              pubKeyCredParams: options.pubKeyCredParams,
              authenticatorSelection: options.authenticatorSelection,
              attestation: options.attestation,
              excludeCredentials
            }
          });
          if (!credential || !credential.response) {
            statusEl.textContent = "Passkey registration was cancelled.";
          } else {
            const finishResp = await postJson(
              "/oauth2/webauthn/enroll/finish",
              {
                challenge_id: options.challenge_id,
                attestation_object: toBase64Url(credential.response.attestationObject),
                client_data_json: toBase64Url(credential.response.clientDataJSON),
                label: labelEl ? labelEl.value : ""
              },
              csrfEl.value
            );
            if (!finishResp.ok) {
              statusEl.textContent = "Passkey registration failed.";
            } else {
              const result = await finishResp.json();
              if (typeof result.credential_id === "string" && result.credential_id.length > 0) {
                statusEl.textContent = "Passkey enrolled with identifier " + result.credential_id + ".";
              } else {
                statusEl.textContent = "Passkey enrolled.";
              }
            }
          }
        }
      } catch (_) {
        statusEl.textContent = "Passkey registration did not complete.";
      }
      inFlight = false;
      button.disabled = false;
    });
  }
})();
