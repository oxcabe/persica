// A sample browser client for OpenID Connect and passkey login against the
// identity server in this repository.
//
// This script runs no build step and imports no external dependencies. It
// starts an authorization code flow with PKCE S256 and a fresh nonce,
// discovers endpoints from OpenID Provider Metadata, exchanges the code,
// verifies the ID token signature against the published JWKS with Web Crypto,
// and validates iss, aud, azp, nonce, exp, acr, and amr claims.
//
// This script is a development artifact. Read README.md beside this file
// before you adapt any part of this sample.

(() => {
  "use strict";

  const DEFAULT_ISSUER = "https://localhost:8080";
  const DEFAULT_CLIENT_ID = "sample-app";
  const DEFAULT_SCOPE = "openid example:read";
  const REDIRECT_URI = "http://127.0.0.1:5173/callback";

  const MAX_JWT_BYTES = 8192;
  const RAW_SIGNATURE_BYTES = 64;

  const ALLOWED_ALGS = Object.freeze(["ES256", "Ed25519", "EdDSA"]);
  const FORBIDDEN_JWS_HEADERS = Object.freeze(["jwk", "jku", "x5u", "x5c", "crit", "b64"]);
  const PRIVATE_JWK_MEMBERS = Object.freeze(["d", "p", "q", "dp", "dq", "qi", "k"]);
  // Persica defines these local assurance levels. The pop method leaves the
  // key protection mechanism unspecified.
  const AUTH_STRENGTHS = [
    { acr: "urn:carozo:acr:1", amr: ["pwd"], label: "Password only" },
    { acr: "urn:carozo:acr:2", amr: ["pwd", "otp", "mfa"], label: "Password and TOTP" },
    { acr: "urn:carozo:acr:2", amr: ["pwd", "mfa"], label: "Password and recovery code" },
    { acr: "urn:carozo:acr:1", amr: ["pop", "user"], label: "Key possession with user presence only" },
    { acr: "urn:carozo:acr:2", amr: ["pop", "user", "mfa"], label: "Key possession with user verification (MFA)" },
  ];
  const ALLOWED_ACR_VALUES = Object.freeze([...new Set(AUTH_STRENGTHS.map((entry) => entry.acr))]);
  const ALLOWED_AMR_VALUES = Object.freeze([...new Set(AUTH_STRENGTHS.flatMap((entry) => entry.amr))]);

  // Flow parameters live for one authorization round trip and are removed only
  // after callback state and issuer validation succeed.
  const STORAGE_KEYS = Object.freeze({
    verifier: "sample-client.verifier",
    state: "sample-client.state",
    nonce: "sample-client.nonce",
    issuer: "sample-client.issuer",
    clientId: "sample-client.client_id",
    scope: "sample-client.scope",
  });

  function isOwn(object, key) {
    return Object.prototype.hasOwnProperty.call(object, key);
  }

  function errorText(error) {
    return String(error && error.message ? error.message : error);
  }

  // Compares two strings in constant time when their lengths match.
  function constantTimeEqual(left, right) {
    if (typeof left !== "string" || typeof right !== "string") {
      return false;
    }
    if (left.length !== right.length) {
      return false;
    }
    let diff = 0;
    for (let index = 0; index < left.length; index += 1) {
      diff |= left.charCodeAt(index) ^ right.charCodeAt(index);
    }
    return diff === 0;
  }

  // Returns 32 cryptographically random bytes for PKCE verifier, state, and nonce.
  function randomBytes() {
    return crypto.getRandomValues(new Uint8Array(32));
  }

  // Encodes bytes as unpadded base64url per RFC 7636 section 4.2 and RFC 7515 section 2.
  function base64urlEncode(bytes) {
    let text = "";
    for (let index = 0; index < bytes.length; index += 1) {
      text += String.fromCharCode(bytes[index]);
    }
    return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  }

  // Linearly verifies that a string contains only unpadded base64url ASCII characters.
  function isValidBase64url(text) {
    if (typeof text !== "string" || text.length === 0 || text.length % 4 === 1) {
      return false;
    }
    for (let index = 0; index < text.length; index += 1) {
      const code = text.charCodeAt(index);
      const isUpper = code >= 65 && code <= 90;
      const isLower = code >= 97 && code <= 122;
      const isDigit = code >= 48 && code <= 57;
      const isDashOrUnderscore = code === 45 || code === 95;
      if (!isUpper && !isLower && !isDigit && !isDashOrUnderscore) {
        return false;
      }
    }
    return true;
  }

  // Decodes a canonical unpadded base64url segment into raw bytes.
  function base64urlDecode(segment) {
    if (!isValidBase64url(segment)) {
      throw new Error("The segment is not valid unpadded base64url.");
    }
    const base64 = segment.replaceAll("-", "+").replaceAll("_", "/");
    const padded = base64 + "=".repeat((4 - (base64.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let index = 0; index < binary.length; index += 1) {
      bytes[index] = binary.charCodeAt(index);
    }
    if (base64urlEncode(bytes) !== segment) {
      throw new Error("The base64url segment has non-canonical trailing bits.");
    }
    return bytes;
  }

  // Decodes one compact JWS segment as a UTF-8 JSON object.
  function decodeJwtSegment(segment, label) {
    const bytes = base64urlDecode(segment);
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    const parsed = JSON.parse(text);
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("The decoded " + label + " segment is not a JSON object.");
    }
    return parsed;
  }

  // Derives the S256 PKCE code challenge for one verifier per RFC 7636 section 4.2.
  async function challengeFor(verifier) {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
    return base64urlEncode(new Uint8Array(digest));
  }

  // Validates and normalizes an HTTPS issuer identifier per OpenID Connect Discovery 1.0.
  function validateIssuerUrl(raw) {
    if (typeof raw !== "string") {
      throw new Error("The issuer URL must be a string.");
    }
    const trimmed = raw.trim();
    if (trimmed.length === 0) {
      throw new Error("Enter an issuer URL before starting the flow.");
    }
    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new Error("The issuer URL is not a valid URL.");
    }
    if (parsed.protocol !== "https:") {
      throw new Error("The issuer URL must use the https scheme.");
    }
    if (parsed.username !== "" || parsed.password !== "") {
      throw new Error("The issuer URL must not contain credentials.");
    }
    if (parsed.search !== "" || parsed.hash !== "") {
      throw new Error("The issuer URL must not contain query or fragment components.");
    }
    if (parsed.pathname === "/") {
      return parsed.origin;
    }
    if (parsed.pathname.endsWith("/")) {
      throw new Error("The issuer URL must not end with a trailing slash.");
    }
    return parsed.origin + parsed.pathname;
  }

  // Validates an HTTPS endpoint URL published in OpenID Provider Metadata.
  function validateEndpointUrl(raw, label) {
    if (typeof raw !== "string" || raw.trim().length === 0) {
      throw new Error("The discovery metadata omits " + label + ".");
    }
    let parsed;
    try {
      parsed = new URL(raw);
    } catch {
      throw new Error("The discovery metadata field " + label + " is not a valid URL.");
    }
    if (parsed.protocol !== "https:") {
      throw new Error("The discovery metadata field " + label + " must use the https scheme.");
    }
    if (parsed.username !== "" || parsed.password !== "" || parsed.hash !== "") {
      throw new Error("The discovery metadata field " + label + " contains forbidden URL components.");
    }
    return parsed.toString();
  }

  // Match a complete method set in any order before displaying a strength.
  function describeAuthStrength(acr, amr) {
    if (!ALLOWED_ACR_VALUES.includes(acr)) {
      throw new Error("The ID token acr claim is missing or unsupported.");
    }
    if (!Array.isArray(amr) || amr.length === 0 || amr.length > ALLOWED_AMR_VALUES.length) {
      throw new Error("The ID token amr claim must contain a nonempty array of supported methods.");
    }
    const strength = AUTH_STRENGTHS.find((entry) =>
      entry.acr === acr &&
      entry.amr.length === amr.length &&
      entry.amr.every((method) => amr.includes(method)),
    );
    if (!strength) {
      throw new Error("The ID token acr and amr claims do not match a supported authentication method set.");
    }
    return strength.label + " at " + acr;
  }

  // Finds the unique JWK in jwks.keys matching the protected header kid.
  function findSigningKey(jwks, kid) {
    if (jwks === null || typeof jwks !== "object" || !Array.isArray(jwks.keys)) {
      throw new Error("The JWKS document does not contain a keys array.");
    }
    const matches = jwks.keys.filter(
      (entry) => entry !== null && typeof entry === "object" && entry.kid === kid,
    );
    if (matches.length === 0) {
      throw new Error("The JWKS contains no key matching kid " + kid + ".");
    }
    if (matches.length > 1) {
      throw new Error("The JWKS contains duplicate keys for kid " + kid + ".");
    }
    return matches[0];
  }

  // Verifies a compact JWS signature using Web Crypto API for ES256 or Ed25519.
  async function verifyJwsSignature(alg, jwk, signingInput, signatureBytes) {
    if (signatureBytes.length !== RAW_SIGNATURE_BYTES) {
      throw new Error("The JWS signature length is invalid.");
    }
    for (const member of PRIVATE_JWK_MEMBERS) {
      if (isOwn(jwk, member)) {
        throw new Error("The JWKS entry contains private key material.");
      }
    }
    if (isOwn(jwk, "use") && jwk.use !== undefined && jwk.use !== "sig") {
      throw new Error("The matching JWK is not designated for signature verification.");
    }

    const inputBytes = new TextEncoder().encode(signingInput);

    if (alg === "ES256") {
      if (jwk.kty !== "EC" || jwk.crv !== "P-256") {
        throw new Error("The matching JWK key type or curve does not match ES256.");
      }
      if (typeof jwk.x !== "string" || typeof jwk.y !== "string") {
        throw new Error("The matching P-256 JWK is missing public coordinates.");
      }
      if (isOwn(jwk, "alg") && jwk.alg !== undefined && jwk.alg !== "ES256") {
        throw new Error("The matching JWK algorithm conflicts with header alg ES256.");
      }
      let publicKey;
      try {
        publicKey = await crypto.subtle.importKey(
          "jwk",
          { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"],
        );
      } catch (error) {
        throw new Error("Failed to import ES256 public key: " + errorText(error));
      }
      const valid = await crypto.subtle.verify(
        { name: "ECDSA", hash: { name: "SHA-256" } },
        publicKey,
        signatureBytes,
        inputBytes,
      );
      if (valid !== true) {
        throw new Error("The ES256 signature verification failed.");
      }
      return;
    }

    if (alg === "Ed25519" || alg === "EdDSA") {
      if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519") {
        throw new Error("The matching JWK key type or curve does not match Ed25519.");
      }
      if (typeof jwk.x !== "string") {
        throw new Error("The matching Ed25519 JWK is missing the public key coordinate.");
      }
      if (
        isOwn(jwk, "alg") &&
        jwk.alg !== undefined &&
        jwk.alg !== "Ed25519" &&
        jwk.alg !== "EdDSA"
      ) {
        throw new Error("The matching JWK algorithm conflicts with header alg " + alg + ".");
      }
      let publicKey;
      try {
        publicKey = await crypto.subtle.importKey(
          "jwk",
          { kty: "OKP", crv: "Ed25519", x: jwk.x, ext: true },
          { name: "Ed25519" },
          false,
          ["verify"],
        );
      } catch (error) {
        throw new Error(
          "Failed to import Ed25519 public key or browser lacks Ed25519 Web Crypto support: " +
            errorText(error),
        );
      }
      let valid;
      try {
        valid = await crypto.subtle.verify({ name: "Ed25519" }, publicKey, signatureBytes, inputBytes);
      } catch (error) {
        throw new Error("Ed25519 signature verification failed: " + errorText(error));
      }
      if (valid !== true) {
        throw new Error("The Ed25519 signature verification failed.");
      }
      return;
    }

    throw new Error("Unsupported JWS algorithm " + String(alg) + ".");
  }

  // Verifies an OpenID Connect ID token end to end: compact structure, header
  // hardening, Web Crypto JWS signature against JWKS, and strict claim checks.
  async function verifyIdToken(idToken, options) {
    if (options === null || typeof options !== "object") {
      throw new Error("Verification options are required.");
    }
    const { expectedIssuer, expectedClientId, expectedNonce, jwks, nowSeconds } = options;
    if (typeof expectedIssuer !== "string" || expectedIssuer.length === 0) {
      throw new Error("An expected issuer is required.");
    }
    if (typeof expectedClientId !== "string" || expectedClientId.length === 0) {
      throw new Error("An expected client identifier is required.");
    }
    if (typeof expectedNonce !== "string" || expectedNonce.length === 0) {
      throw new Error("An expected nonce is required.");
    }

    if (typeof idToken !== "string" || idToken.length === 0) {
      throw new Error("The ID token is missing or empty.");
    }
    if (idToken.length > MAX_JWT_BYTES) {
      throw new Error("The ID token exceeds the maximum accepted length.");
    }

    const segments = idToken.split(".");
    if (segments.length !== 3) {
      throw new Error("The ID token must contain three dot-separated JWS segments.");
    }

    const header = decodeJwtSegment(segments[0], "header");
    const claims = decodeJwtSegment(segments[1], "claims");
    const signatureBytes = base64urlDecode(segments[2]);

    for (const forbidden of FORBIDDEN_JWS_HEADERS) {
      if (isOwn(header, forbidden)) {
        throw new Error("The ID token header contains the forbidden parameter " + forbidden + ".");
      }
    }

    if (typeof header.alg !== "string" || !ALLOWED_ALGS.includes(header.alg)) {
      throw new Error("The ID token uses an unsupported algorithm: " + String(header.alg) + ".");
    }

    if (isOwn(header, "typ") && header.typ !== undefined) {
      if (typeof header.typ !== "string") {
        throw new Error("The ID token typ header must be a string when present.");
      }
      const normalizedTyp = header.typ.toLowerCase();
      if (normalizedTyp === "at+jwt" || normalizedTyp === "application/at+jwt") {
        throw new Error("The token header typ names an access token rather than an ID token.");
      }
      if (normalizedTyp !== "jwt" && normalizedTyp !== "application/jwt") {
        throw new Error("The ID token header carries an unexpected typ value: " + header.typ + ".");
      }
    }

    if (typeof header.kid !== "string" || header.kid.length === 0) {
      throw new Error("The ID token header is missing a valid kid.");
    }

    const matchingKey = findSigningKey(jwks, header.kid);
    const signingInput = segments[0] + "." + segments[1];
    await verifyJwsSignature(header.alg, matchingKey, signingInput, signatureBytes);

    if (claims.iss !== expectedIssuer) {
      throw new Error(
        "The ID token issuer " + String(claims.iss) + " does not match " + expectedIssuer + ".",
      );
    }

    if (typeof claims.sub !== "string" || claims.sub.length === 0) {
      throw new Error("The ID token is missing a non-empty sub claim.");
    }

    let audMatched = false;
    let multiAudience = false;
    if (typeof claims.aud === "string") {
      audMatched = claims.aud === expectedClientId;
    } else if (
      Array.isArray(claims.aud) &&
      claims.aud.length > 0 &&
      claims.aud.every((entry) => typeof entry === "string" && entry.length > 0)
    ) {
      audMatched = claims.aud.includes(expectedClientId);
      multiAudience = claims.aud.length > 1;
    }
    if (!audMatched) {
      throw new Error("The ID token aud claim does not contain client " + expectedClientId + ".");
    }
    if (multiAudience && claims.azp !== expectedClientId) {
      throw new Error("A multi-audience ID token must name the client in azp.");
    }
    if (isOwn(claims, "azp") && claims.azp !== undefined && claims.azp !== expectedClientId) {
      throw new Error("The ID token azp claim does not match client " + expectedClientId + ".");
    }

    if (!constantTimeEqual(claims.nonce, expectedNonce)) {
      throw new Error("The ID token nonce does not match the stored request nonce.");
    }

    const now = typeof nowSeconds === "number" ? nowSeconds : Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== "number" || !Number.isInteger(claims.exp) || claims.exp <= now) {
      throw new Error("The ID token is expired or has an invalid exp claim.");
    }
    if (
      isOwn(claims, "iat") &&
      claims.iat !== undefined &&
      (typeof claims.iat !== "number" || !Number.isInteger(claims.iat))
    ) {
      throw new Error("The ID token has an invalid iat claim.");
    }
    if (
      isOwn(claims, "auth_time") &&
      claims.auth_time !== undefined &&
      (typeof claims.auth_time !== "number" || !Number.isInteger(claims.auth_time))
    ) {
      throw new Error("The ID token has an invalid auth_time claim.");
    }

    const authStrength = describeAuthStrength(claims.acr, claims.amr);
    const checks = [
      "JWS structure contains three canonical base64url segments with zero forbidden headers.",
      "JWS signature verified with Web Crypto using " + header.alg + " and key " + header.kid + ".",
      "Issuer matches " + expectedIssuer + ".",
      "Audience matches client " + expectedClientId + ".",
      "Nonce matches the stored authorization request nonce.",
      "Token expires in " + (claims.exp - now) + " seconds.",
      "Verified acr is " + claims.acr + ".",
      "Verified amr is " + JSON.stringify(claims.amr) + ".",
      authStrength + ".",
    ];

    return {
      verified: true,
      header,
      claims,
      authStrength,
      checks,
    };
  }

  function formatAuthTime(authTime) {
    if (typeof authTime !== "number" || !Number.isInteger(authTime)) {
      return "Not present";
    }
    return new Date(authTime * 1000).toISOString() + " (" + authTime + ")";
  }

  function describeNetworkError(error, issuer) {
    if (error instanceof TypeError) {
      return (
        "The page could not reach " +
        issuer +
        ". Check that the launcher is running and use the Firefox window that it opened."
      );
    }
    return errorText(error);
  }

  function clearFlowStorage() {
    for (const key of Object.values(STORAGE_KEYS)) {
      sessionStorage.removeItem(key);
    }
  }

  function readFlowStorage() {
    const verifier = sessionStorage.getItem(STORAGE_KEYS.verifier);
    const state = sessionStorage.getItem(STORAGE_KEYS.state);
    const nonce = sessionStorage.getItem(STORAGE_KEYS.nonce);
    const issuer = sessionStorage.getItem(STORAGE_KEYS.issuer);
    const clientId = sessionStorage.getItem(STORAGE_KEYS.clientId);
    const scope = sessionStorage.getItem(STORAGE_KEYS.scope);
    if (
      verifier === null ||
      state === null ||
      nonce === null ||
      issuer === null ||
      clientId === null
    ) {
      return null;
    }
    return {
      verifier,
      state,
      nonce,
      issuer,
      clientId,
      scope: scope === null ? DEFAULT_SCOPE : scope,
    };
  }

  function main() {
    const flowForm = document.getElementById("flow-form");
    const issuerInput = document.getElementById("issuer");
    const clientIdInput = document.getElementById("client-id");
    const scopeInput = document.getElementById("scope");
    const startButton = document.getElementById("start");
    const enrollLink = document.getElementById("enroll-passkey");
    const statusLine = document.getElementById("status");
    const outputBlock = document.getElementById("output");

    const claimNodes = {
      status: document.getElementById("claim-status"),
      sub: document.getElementById("claim-sub"),
      acr: document.getElementById("claim-acr"),
      amr: document.getElementById("claim-amr"),
      strength: document.getElementById("claim-strength"),
      authTime: document.getElementById("claim-auth-time"),
      nonce: document.getElementById("claim-nonce"),
      algKid: document.getElementById("claim-alg-kid"),
    };

    function showStatus(text) {
      statusLine.textContent = text;
    }

    function showOutput(value) {
      outputBlock.textContent = value;
    }

    function resetClaims(statusText) {
      claimNodes.status.textContent = statusText;
      claimNodes.sub.textContent = "-";
      claimNodes.acr.textContent = "-";
      claimNodes.amr.textContent = "-";
      claimNodes.strength.textContent = "-";
      claimNodes.authTime.textContent = "-";
      claimNodes.nonce.textContent = "-";
      claimNodes.algKid.textContent = "-";
    }

    function renderVerifiedClaims(result) {
      const { header, claims, authStrength } = result;
      claimNodes.status.textContent = "Verified";
      claimNodes.sub.textContent = claims.sub;
      claimNodes.acr.textContent = claims.acr;
      claimNodes.amr.textContent = JSON.stringify(claims.amr);
      claimNodes.strength.textContent = authStrength;
      claimNodes.authTime.textContent = formatAuthTime(claims.auth_time);
      claimNodes.nonce.textContent = claims.nonce;
      claimNodes.algKid.textContent = header.alg + " / " + header.kid;
    }

    function syncEnrollLink() {
      try {
        const issuer = validateIssuerUrl(issuerInput.value);
        enrollLink.setAttribute("href", issuer + "/oauth2/webauthn/enroll");
      } catch {
        enrollLink.setAttribute("href", DEFAULT_ISSUER + "/oauth2/webauthn/enroll");
      }
    }

    async function fetchJson(url, options, label) {
      const response = await fetch(url, options);
      const text = await response.text();
      if (!response.ok) {
        throw new Error(label + " returned HTTP " + response.status + ": " + text);
      }
      let parsed;
      try {
        parsed = JSON.parse(text);
      } catch {
        throw new Error(label + " returned a body that is not JSON.");
      }
      if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
        throw new Error(label + " returned a JSON value that is not an object.");
      }
      return parsed;
    }

    // Starts a flow with a fresh PKCE verifier, state, and OpenID Connect nonce.
    async function startFlow() {
      const issuer = validateIssuerUrl(issuerInput.value);
      const clientId = clientIdInput.value.trim();
      const scope = scopeInput.value.trim();
      if (clientId.length === 0) {
        throw new Error("Enter a client identifier before starting the flow.");
      }
      if (scope.length === 0) {
        throw new Error("Enter at least one scope before starting the flow.");
      }

      const verifier = base64urlEncode(randomBytes());
      const state = base64urlEncode(randomBytes());
      const nonce = base64urlEncode(randomBytes());
      const challenge = await challengeFor(verifier);

      sessionStorage.setItem(STORAGE_KEYS.verifier, verifier);
      sessionStorage.setItem(STORAGE_KEYS.state, state);
      sessionStorage.setItem(STORAGE_KEYS.nonce, nonce);
      sessionStorage.setItem(STORAGE_KEYS.issuer, issuer);
      sessionStorage.setItem(STORAGE_KEYS.clientId, clientId);
      sessionStorage.setItem(STORAGE_KEYS.scope, scope);

      const query = new URLSearchParams({
        response_type: "code",
        // Ask for fresh authentication so the next run can use a passkey.
        prompt: "login",
        client_id: clientId,
        redirect_uri: REDIRECT_URI,
        scope,
        code_challenge: challenge,
        code_challenge_method: "S256",
        state,
        nonce,
      });

      resetClaims("Pending authorization");
      showStatus("Redirecting to the authorization endpoint at " + issuer + ".");
      showOutput("");
      window.location.assign(issuer + "/oauth2/authorize?" + query.toString());
    }

    // Discovers OpenID Provider metadata, exchanges the authorization code,
    // fetches JWKS, and verifies the returned ID token.
    async function exchangeAndVerify(code, flow) {
      const discoveryUrl = flow.issuer + "/.well-known/openid-configuration";
      showStatus("Fetching OpenID Provider Metadata from " + discoveryUrl + ".");
      const discovery = await fetchJson(discoveryUrl, { method: "GET" }, "OpenID discovery");

      if (discovery.issuer !== flow.issuer) {
        throw new Error(
          "The discovery document names issuer " +
            String(discovery.issuer) +
            " instead of " +
            flow.issuer +
            ".",
        );
      }

      const tokenEndpoint = validateEndpointUrl(discovery.token_endpoint, "token_endpoint");
      const jwksUri = validateEndpointUrl(discovery.jwks_uri, "jwks_uri");

      // The body is form-encoded and sets no custom headers so the browser sends
      // a safelisted cross-origin request with no CORS preflight.
      showStatus("Exchanging the authorization code at " + tokenEndpoint + ".");
      const body = new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: REDIRECT_URI,
        client_id: flow.clientId,
        code_verifier: flow.verifier,
      });
      const tokenPayload = await fetchJson(
        tokenEndpoint,
        { method: "POST", body },
        "Token endpoint",
      );

      if (typeof tokenPayload.id_token !== "string" || tokenPayload.id_token.length === 0) {
        throw new Error(
          "The token response contains no id_token. Include openid in the requested scope.",
        );
      }

      showStatus("Fetching signing keys from " + jwksUri + " and verifying the ID token.");
      const jwks = await fetchJson(jwksUri, { method: "GET" }, "JWKS endpoint");

      const verification = await verifyIdToken(tokenPayload.id_token, {
        expectedIssuer: flow.issuer,
        expectedClientId: flow.clientId,
        expectedNonce: flow.nonce,
        jwks,
      });

      renderVerifiedClaims(verification);
      showStatus(
        "ID token verified for subject " +
          verification.claims.sub +
          " (" +
          verification.authStrength +
          ").",
      );
      showOutput(
        JSON.stringify(
          {
            verification_status: "Verified",
            auth_strength: verification.authStrength,
            token_response: {
              token_type: tokenPayload.token_type,
              expires_in: tokenPayload.expires_in,
              scope:
                typeof tokenPayload.scope === "string" ? tokenPayload.scope : flow.scope,
              has_access_token: typeof tokenPayload.access_token === "string",
              has_id_token: true,
            },
            id_token_header: verification.header,
            id_token_claims: verification.claims,
            checks: verification.checks,
          },
          null,
          2,
        ),
      );
    }

    // Validates the authorization callback before clearing sessionStorage and
    // redeeming the authorization code.
    async function complete(query) {
      const error = query.get("error");
      const code = query.get("code");
      const state = query.get("state");
      const iss = query.get("iss");
      const flow = readFlowStorage();

      // Remove callback parameters from the address bar so a reload cannot
      // replay the authorization response.
      history.replaceState(null, "", window.location.pathname);

      if (flow === null) {
        resetClaims("Not verified");
        showStatus(
          "This page holds no verifier, state, or nonce for this callback. Start the flow again.",
        );
        return;
      }

      issuerInput.value = flow.issuer;
      clientIdInput.value = flow.clientId;
      scopeInput.value = flow.scope;
      syncEnrollLink();

      if (!constantTimeEqual(state, flow.state)) {
        resetClaims("Verification failed");
        showStatus(
          "The returned state does not match the stored state, so this page discards the callback.",
        );
        return;
      }

      // RFC 9207 section 2 requires exact issuer identification on the callback.
      if (iss !== flow.issuer) {
        resetClaims("Verification failed");
        showStatus(
          "The callback names issuer " +
            String(iss) +
            " instead of " +
            flow.issuer +
            ", so this page discards it.",
        );
        return;
      }

      // Clear one-time flow state only after state and issuer validation succeed,
      // so an unauthenticated callback cannot wipe an in-flight flow.
      clearFlowStorage();

      if (error !== null) {
        resetClaims("Authorization refused");
        showStatus("The server refused the authorization request with error " + error + ".");
        showOutput("");
        return;
      }

      if (code === null || code.length === 0) {
        resetClaims("Verification failed");
        showStatus("The callback carries no authorization code. Start the flow again.");
        return;
      }

      try {
        await exchangeAndVerify(code, flow);
      } catch (exchangeError) {
        resetClaims("Verification failed");
        showStatus(
          "Token exchange or ID token verification failed: " +
            describeNetworkError(exchangeError, flow.issuer),
        );
        showOutput("");
      }
    }

    issuerInput.addEventListener("input", syncEnrollLink);
    syncEnrollLink();

    flowForm.addEventListener("submit", (event) => {
      event.preventDefault();
      startButton.disabled = true;
      startFlow().catch((error) => {
        resetClaims("Not verified");
        showStatus("The flow stopped: " + errorText(error));
        startButton.disabled = false;
      });
    });

    const isCallbackPath =
      window.location.pathname === "/callback" || window.location.pathname === "/callback/";
    const query = new URLSearchParams(window.location.search);
    if (isCallbackPath && (query.has("code") || query.has("error"))) {
      startButton.disabled = true;
      complete(query).finally(() => {
        startButton.disabled = false;
      });
      return;
    }

    showStatus(
      "Configure the issuer and scope, then select Start the flow to sign in at " +
        issuerInput.value +
        ".",
    );
  }

  if (typeof document !== "undefined") {
    main();
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = {
      ALLOWED_ACR_VALUES,
      ALLOWED_ALGS,
      ALLOWED_AMR_VALUES,
      DEFAULT_CLIENT_ID,
      DEFAULT_ISSUER,
      DEFAULT_SCOPE,
      FORBIDDEN_JWS_HEADERS,
      REDIRECT_URI,
      base64urlDecode,
      base64urlEncode,
      decodeJwtSegment,
      describeAuthStrength,
      validateEndpointUrl,
      validateIssuerUrl,
      verifyIdToken,
    };
  }
})();
