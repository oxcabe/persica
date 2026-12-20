#!/usr/bin/env python3
"""Sample MCP Agent Client exercising OAuth 2.1 and MCP authorization flows.

Demonstrates:
1. RFC 9728 Protected Resource Metadata and RFC 8414 Authorization Server
   Metadata discovery.
2. Interactive MCP 2026-07-28 authorization with CIMD, PAR, PKCE S256,
   RFC 8707 resource, RFC 9396 authorization_details, RFC 9207 iss, and DPoP.
3. RFC 9470 step-up authentication triggered by HTTP 401
   insufficient_user_authentication from a high-risk MCP tool.
4. Two-leg Enterprise-Managed Authorization with ID-JAG (RFC 8693
   token-exchange at the IdP followed by RFC 7523 jwt-bearer at the Resource AS).

Requires only Python 3, curl (with HTTP/2), and openssl.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
from typing import Any

DEMO_USER = "demo"
DEMO_PASS = "demo-password-for-development"
CONF_SECRET = "sample-confidential-secret-for-development"
REDIRECT_URI = "http://127.0.0.1:5173/callback"
WEB_REDIRECT_URI = "https://127.0.0.1:5174/callback"
GRANT_TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"
GRANT_JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"
TOKEN_TYPE_ACCESS = "urn:ietf:params:oauth:token-type:access_token"
TOKEN_TYPE_ID_JAG = "urn:ietf:params:oauth:token-type:id-jag"


def b64url_encode(raw: bytes) -> str:
    """Encode bytes as unpadded base64url ASCII."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def decode_jwt_part(compact: str, index: int) -> dict[str, Any]:
    """Decode one JWT header or payload JSON segment for local inspection."""
    segment = compact.split(".")[index]
    padded = segment + "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(padded).decode("utf-8"))


def der_to_ecdsa_raw(der_sig: bytes, coord_len: int = 32) -> bytes:
    """Decode an ASN.1 DER ECDSA signature into raw (r || s) octets."""
    idx = 0
    if der_sig[idx] != 0x30:
        raise ValueError("expected DER SEQUENCE")
    idx += 1
    seq_len = der_sig[idx]
    idx += 1
    if seq_len & 0x80:
        idx += seq_len & 0x7F

    coords = []
    for _ in range(2):
        if der_sig[idx] != 0x02:
            raise ValueError("expected DER INTEGER")
        idx += 1
        int_len = der_sig[idx]
        idx += 1
        val = der_sig[idx : idx + int_len]
        idx += int_len
        val = val.lstrip(b"\x00")
        if len(val) > coord_len:
            raise ValueError("ECDSA integer exceeds coordinate width")
        coords.append(val.rjust(coord_len, b"\x00"))
    return coords[0] + coords[1]


class Es256Key:
    """Ephemeral P-256 signing key backed by openssl for DPoP proofs."""

    def __init__(self, workdir: str) -> None:
        self.key_path = os.path.join(workdir, "dpop-es256.pem")
        subprocess.run(
            [
                "openssl",
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-out",
                self.key_path,
            ],
            check=True,
            capture_output=True,
        )
        os.chmod(self.key_path, 0o600)
        pub_der = subprocess.check_output(
            ["openssl", "pkey", "-in", self.key_path, "-pubout", "-outform", "DER"],
            stderr=subprocess.DEVNULL,
        )
        if len(pub_der) < 65 or pub_der[-65] != 0x04:
            raise RuntimeError("unexpected P-256 SPKI DER layout")
        x_bytes = pub_der[-64:-32]
        y_bytes = pub_der[-32:]
        self.jwk = {
            "kty": "EC",
            "crv": "P-256",
            "x": b64url_encode(x_bytes),
            "y": b64url_encode(y_bytes),
        }
        canonical = json.dumps(self.jwk, separators=(",", ":"), sort_keys=True).encode(
            "utf-8"
        )
        self.jkt = b64url_encode(hashlib.sha256(canonical).digest())

    def sign_dpop(
        self,
        method: str,
        url: str,
        nonce: str | None = None,
        access_token: str | None = None,
    ) -> str:
        """Mint one signed RFC 9449 ES256 DPoP proof JWT."""
        header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk}
        payload: dict[str, Any] = {
            "jti": secrets.token_urlsafe(16),
            "htm": method,
            "htu": url,
            "iat": int(time.time()),
        }
        if nonce is not None:
            payload["nonce"] = nonce
        if access_token is not None:
            payload["ath"] = b64url_encode(
                hashlib.sha256(access_token.encode("ascii")).digest()
            )
        signing_input = (
            b64url_encode(
                json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
            )
            + "."
            + b64url_encode(
                json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
            )
        ).encode("ascii")
        der_sig = subprocess.check_output(
            ["openssl", "dgst", "-sha256", "-sign", self.key_path],
            input=signing_input,
        )
        raw_sig = der_to_ecdsa_raw(der_sig, 32)
        return signing_input.decode("ascii") + "." + b64url_encode(raw_sig)


def require_https_url(url: Any, label: str) -> str:
    """Validate that url is a non-empty https:// URL with a network authority."""
    if not isinstance(url, str) or not url:
        raise RuntimeError(f"{label} must be a non-empty https:// URL")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise RuntimeError(f"{label} must use the https:// scheme: {url}")
    return url


def curl_quote(value: str) -> str:
    """Quote one directive value safely for curl --config stdin input."""
    if "\n" in value or "\r" in value or "\x00" in value:
        raise ValueError("curl config value must not contain newlines or NUL bytes")
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def curl_request(
    method: str,
    url: str,
    ca_cert: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    cookie_jar: str | None = None,
    http2: bool = True,
) -> tuple[int, dict[str, str], bytes]:
    """Execute one HTTPS request with curl using stdin config for headers and body."""
    require_https_url(url, "request URL")
    with tempfile.NamedTemporaryFile(delete=False) as hdr_file:
        hdr_path = hdr_file.name
    try:
        cmd = [
            "curl",
            "-sS",
            "--proto",
            "=https",
            "--max-time",
            "10",
            "--cacert",
            ca_cert,
            "-X",
            method,
            "-D",
            hdr_path,
            "-o",
            "-",
            "-w",
            "",
            "--config",
            "-",
        ]
        if http2:
            cmd.append("--http2")
        if cookie_jar is not None:
            cmd.extend(["-b", cookie_jar, "-c", cookie_jar])

        config_lines: list[str] = []
        if headers:
            for key, value in headers.items():
                config_lines.append(f"header = {curl_quote(f'{key}: {value}')}")
        if body is not None:
            config_lines.append(f"data-raw = {curl_quote(body)}")
        config_lines.append(f"url = {curl_quote(url)}")
        config_input = ("\n".join(config_lines) + "\n").encode("utf-8")

        proc = subprocess.run(
            cmd,
            input=config_input,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"curl {method} {url} failed ({proc.returncode}): "
                f"{proc.stderr.decode('utf-8', errors='replace').strip()}"
            )
        with open(hdr_path, "r", encoding="utf-8", errors="replace") as f:
            raw_headers = f.read()
    finally:
        os.unlink(hdr_path)

    status = 0
    resp_headers: dict[str, str] = {}
    for line in raw_headers.splitlines():
        if line.startswith("HTTP/"):
            parts = line.split()
            status = int(parts[1])
            resp_headers = {}
        elif ":" in line:
            k, v = line.split(":", 1)
            resp_headers[k.strip().lower()] = v.strip()
    return status, resp_headers, proc.stdout


def extract_hidden_handle(html: str) -> str:
    """Extract the parked request handle hidden form input from HTML."""
    match = re.search(r'name="handle" value="([^"]+)"', html)
    if not match:
        raise RuntimeError("authorization page did not include hidden handle input")
    return match.group(1)


def generate_totp(secret_base32: str, step_offset: int = 0) -> str:
    """Compute a 6-digit SHA-1 RFC 6238 TOTP code for (current_step + step_offset)."""
    padded = secret_base32 + "=" * (-len(secret_base32) % 8)
    key = base64.b32decode(padded)
    step = (int(time.time()) // 30) + step_offset
    digest = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1000000
    return f"{code_int:06d}"


def parse_www_authenticate(header: str) -> dict[str, str]:
    """Extract key=value parameters from a Bearer WWW-Authenticate header."""
    params: dict[str, str] = {}
    for match in re.finditer(r'([a-zA-Z0-9_]+)=(?:"([^"]*)"|([^\s,]+))', header):
        params[match.group(1)] = match.group(2) if match.group(2) is not None else match.group(3)
    return params


def generate_pkce() -> tuple[str, str]:
    """Generate a random PKCE S256 (verifier, challenge) pair."""
    verifier = b64url_encode(secrets.token_bytes(32))
    challenge = b64url_encode(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def exchange_code_with_dpop(
    token_endpoint: str,
    ca_cert: str,
    form_params: dict[str, str],
    dpop_key: Es256Key,
) -> dict[str, Any]:
    """Exchange an authorization code with automatic DPoP-Nonce challenge retry."""
    body = urllib.parse.urlencode(form_params)
    proof = dpop_key.sign_dpop("POST", token_endpoint)
    status, headers, raw = curl_request(
        "POST",
        token_endpoint,
        ca_cert,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "dpop": proof,
        },
        body=body,
    )
    if status == 400:
        err_doc = json.loads(raw.decode("utf-8"))
        if err_doc.get("error") == "use_dpop_nonce":
            nonce = headers.get("dpop-nonce")
            if not nonce:
                raise RuntimeError("use_dpop_nonce response omitted DPoP-Nonce header")
            retry_proof = dpop_key.sign_dpop("POST", token_endpoint, nonce=nonce)
            status, headers, raw = curl_request(
                "POST",
                token_endpoint,
                ca_cert,
                headers={
                    "content-type": "application/x-www-form-urlencoded",
                    "dpop": retry_proof,
                },
                body=body,
            )
    if status != 200:
        raise RuntimeError(
            f"token exchange failed ({status}): {raw.decode('utf-8', errors='replace')}"
        )
    return json.loads(raw.decode("utf-8"))


def complete_interactive_authorize(
    authorize_endpoint: str,
    expected_issuer: str,
    ca_cert: str,
    cookie_jar: str,
    query_params: dict[str, str],
    expected_state: str,
    totp_code: str | None = None,
) -> str:
    """Drive GET /oauth2/authorize -> sign-in -> consent approval and return code."""
    url = f"{authorize_endpoint}?{urllib.parse.urlencode(query_params)}"
    status, _, raw = curl_request("GET", url, ca_cert, cookie_jar=cookie_jar)
    if status != 200:
        raise RuntimeError(f"GET /oauth2/authorize returned {status}")
    html = raw.decode("utf-8")
    handle = extract_hidden_handle(html)

    # If sign-in form is shown (password input present), submit credentials.
    if 'name="password"' in html:
        signin_fields = {
            "handle": handle,
            "username": DEMO_USER,
            "password": DEMO_PASS,
        }
        if totp_code is not None:
            signin_fields["totp"] = totp_code
        status, _, raw = curl_request(
            "POST",
            authorize_endpoint,
            ca_cert,
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(signin_fields),
            cookie_jar=cookie_jar,
        )
        if status != 200:
            raise RuntimeError(f"sign-in POST returned {status}")
        html = raw.decode("utf-8")
        handle = extract_hidden_handle(html)

    status, headers, _ = curl_request(
        "POST",
        authorize_endpoint,
        ca_cert,
        headers={"content-type": "application/x-www-form-urlencoded"},
        body=urllib.parse.urlencode({"handle": handle, "decision": "approve"}),
        cookie_jar=cookie_jar,
    )
    if status != 303:
        raise RuntimeError(f"consent approval returned {status}")
    location = headers.get("location", "")
    parsed = urllib.parse.parse_qs(urllib.parse.urlparse(location).query)
    if parsed.get("state") != [expected_state]:
        raise RuntimeError(f"state mismatch on redirect: {parsed}")
    if parsed.get("iss") != [expected_issuer]:
        raise RuntimeError(f"RFC 9207 iss mismatch on redirect: {parsed}")
    return parsed["code"][0]


def enroll_demo_totp(issuer: str, ca_cert: str, cookie_jar: str) -> str:
    """Enroll a TOTP factor for demo using the active session cookie and return secret."""
    status, _, raw = curl_request(
        "GET",
        f"{issuer}/oauth2/totp/enroll",
        ca_cert,
        headers={"accept": "application/json"},
        cookie_jar=cookie_jar,
    )
    if status != 200:
        raise RuntimeError(f"GET /oauth2/totp/enroll returned {status}")
    csrf = json.loads(raw.decode("utf-8"))["csrf_token"]

    status, _, raw = curl_request(
        "POST",
        f"{issuer}/oauth2/totp/enroll/begin",
        ca_cert,
        headers={
            "accept": "application/json",
            "content-type": "application/json",
            "x-csrf-token": csrf,
        },
        body='{"algorithm":"SHA1"}',
        cookie_jar=cookie_jar,
    )
    if status != 200:
        raise RuntimeError(f"POST /oauth2/totp/enroll/begin returned {status}")
    begin = json.loads(raw.decode("utf-8"))
    secret_b32 = begin["secret_base32"]
    # Confirm enrollment with step T-1 (within +/-1 skew) so step T remains fresh for sign-in.
    code = generate_totp(secret_b32, step_offset=-1)

    status, _, _ = curl_request(
        "POST",
        f"{issuer}/oauth2/totp/enroll/confirm",
        ca_cert,
        headers={
            "accept": "application/json",
            "content-type": "application/json",
            "x-csrf-token": csrf,
        },
        body=json.dumps({"challenge_id": begin["challenge_id"], "code": code}),
        cookie_jar=cookie_jar,
    )
    if status != 200:
        raise RuntimeError(f"POST /oauth2/totp/enroll/confirm returned {status}")
    return secret_b32


def run_id_jag_flow(
    idp_url: str,
    resource_as_url: str,
    resource_uri: str,
    ca_cert: str,
    workdir: str,
) -> None:
    """Run two-leg ID-JAG Enterprise-Managed Authorization and call /mcp/tools/read."""
    idp_jar = os.path.join(workdir, "idp-cookies.txt")
    verifier, challenge = generate_pkce()
    state = secrets.token_urlsafe(12)
    rar_read = json.dumps(
        [{"type": "mcp_tool", "locations": [resource_uri], "actions": ["read"]}],
        separators=(",", ":"),
    )

    code = complete_interactive_authorize(
        f"{idp_url}/oauth2/authorize",
        idp_url,
        ca_cert,
        idp_jar,
        {
            "response_type": "code",
            "client_id": "mcp-agent-idp",
            "redirect_uri": WEB_REDIRECT_URI,
            "scope": "mcp:read",
            "resource": resource_uri,
            "authorization_details": rar_read,
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
        state,
    )

    idp_basic = "Basic " + base64.b64encode(
        f"mcp-agent-idp:{CONF_SECRET}".encode("utf-8")
    ).decode("ascii")
    status, _, raw = curl_request(
        "POST",
        f"{idp_url}/oauth2/token",
        ca_cert,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "authorization": idp_basic,
        },
        body=urllib.parse.urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": WEB_REDIRECT_URI,
                "code_verifier": verifier,
            }
        ),
    )
    if status != 200:
        raise RuntimeError(f"IdP code exchange failed ({status})")
    subject_token = json.loads(raw.decode("utf-8"))["access_token"]

    # Mint a local actor token so the ID-JAG and resulting access token carry `act`.
    status, _, raw = curl_request(
        "POST",
        f"{idp_url}/oauth2/token",
        ca_cert,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "authorization": idp_basic,
        },
        body=urllib.parse.urlencode(
            {
                "grant_type": "client_credentials",
                "scope": "mcp:read",
                "resource": resource_uri,
            }
        ),
    )
    if status != 200:
        raise RuntimeError(f"IdP actor token issuance failed ({status})")
    actor_token = json.loads(raw.decode("utf-8"))["access_token"]

    # Leg 1: RFC 8693 token-exchange for an oauth-id-jag+jwt assertion.
    status, _, raw = curl_request(
        "POST",
        f"{idp_url}/oauth2/token",
        ca_cert,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "authorization": idp_basic,
        },
        body=urllib.parse.urlencode(
            {
                "grant_type": GRANT_TOKEN_EXCHANGE,
                "requested_token_type": TOKEN_TYPE_ID_JAG,
                "audience": resource_as_url,
                "resource": resource_uri,
                "scope": "mcp:read",
                "authorization_details": rar_read,
                "subject_token": subject_token,
                "subject_token_type": TOKEN_TYPE_ACCESS,
                "actor_token": actor_token,
                "actor_token_type": TOKEN_TYPE_ACCESS,
            }
        ),
    )
    if status != 200:
        raise RuntimeError(
            f"Leg 1 ID-JAG issuance failed ({status}): {raw.decode('utf-8', errors='replace')}"
        )
    leg1 = json.loads(raw.decode("utf-8"))
    if leg1.get("token_type") != "N_A" or leg1.get("issued_token_type") != TOKEN_TYPE_ID_JAG:
        raise RuntimeError(f"unexpected Leg 1 token metadata: {leg1}")
    id_jag = leg1["access_token"]
    id_jag_hdr = decode_jwt_part(id_jag, 0)
    id_jag_claims = decode_jwt_part(id_jag, 1)
    if id_jag_hdr.get("typ") != "oauth-id-jag+jwt":
        raise RuntimeError(f"unexpected ID-JAG typ: {id_jag_hdr}")
    print(
        f"ok: [4/4] Leg 1 IdP issued oauth-id-jag+jwt "
        f"(sub={id_jag_claims['sub']}, aud={id_jag_claims['aud']}, "
        f"client_id={id_jag_claims['client_id']}, act={id_jag_claims.get('act')})"
    )

    # Leg 2: RFC 7523 jwt-bearer at Resource AS -> resource-bound at+jwt.
    rs_basic = "Basic " + base64.b64encode(
        f"mcp-agent-rs:{CONF_SECRET}".encode("utf-8")
    ).decode("ascii")
    status, _, raw = curl_request(
        "POST",
        f"{resource_as_url}/oauth2/token",
        ca_cert,
        headers={
            "content-type": "application/x-www-form-urlencoded",
            "authorization": rs_basic,
        },
        body=urllib.parse.urlencode(
            {
                "grant_type": GRANT_JWT_BEARER,
                "assertion": id_jag,
                "resource": resource_uri,
                "scope": "mcp:read",
                "authorization_details": rar_read,
            }
        ),
    )
    if status != 200:
        raise RuntimeError(
            f"Leg 2 ID-JAG exchange failed ({status}): {raw.decode('utf-8', errors='replace')}"
        )
    leg2 = json.loads(raw.decode("utf-8"))
    rs_token = leg2["access_token"]

    # Present the Resource AS token to POST /mcp/tools/read.
    status, _, raw = curl_request(
        "POST",
        f"{resource_uri}/mcp/tools/read",
        ca_cert,
        headers={"authorization": f"Bearer {rs_token}"},
        http2=False,
    )
    if status != 200:
        raise RuntimeError(
            f"MCP /mcp/tools/read with ID-JAG token failed ({status}): "
            f"{raw.decode('utf-8', errors='replace')}"
        )
    tool_resp = json.loads(raw.decode("utf-8"))
    print(
        f"ok: [4/4] Leg 2 Resource AS token accessed /mcp/tools/read "
        f"(sub={tool_resp['subject']}, act={tool_resp.get('act')})"
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the sample MCP Agent Client end to end."
    )
    parser.add_argument(
        "--resource-url",
        default="https://127.0.0.1:9090",
        help="Protected MCP Resource Server URL (default: https://127.0.0.1:9090)",
    )
    parser.add_argument(
        "--cimd-client-id",
        default="https://127.0.0.1:9443/agent/client.json",
        help="HTTPS CIMD client_id URL hosted over TLS 1.3 h2",
    )
    parser.add_argument(
        "--idp-url",
        default="https://127.0.0.1:8081",
        help="Enterprise Identity Provider URL for two-leg ID-JAG (default: https://127.0.0.1:8081)",
    )
    parser.add_argument(
        "--ca-cert",
        default="fixtures/tls/dev-certificate.pem",
        help="CA certificate PEM for verifying local TLS endpoints",
    )
    parser.add_argument(
        "--skip-id-jag",
        action="store_true",
        help="Skip Stage 4 (two-leg ID-JAG Enterprise-Managed Authorization)",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    resource_url = require_https_url(args.resource_url.rstrip("/"), "--resource-url")

    with tempfile.TemporaryDirectory(prefix="mcp-agent-client-") as workdir:
        dpop_key = Es256Key(workdir)
        cookie_jar = os.path.join(workdir, "as-cookies.txt")

        # Stage 1: RFC 9728 Protected Resource Metadata + RFC 8414 AS discovery.
        status, _, raw = curl_request(
            "GET",
            f"{resource_url}/.well-known/oauth-protected-resource",
            args.ca_cert,
            http2=False,
        )
        if status != 200:
            raise RuntimeError(f"RFC 9728 metadata request failed ({status})")
        pr_meta = json.loads(raw.decode("utf-8"))
        if pr_meta.get("resource") != resource_url:
            raise RuntimeError(
                f"RFC 9728 resource mismatch: expected {resource_url}, got {pr_meta.get('resource')!r}"
            )
        resource_uri = pr_meta["resource"]
        auth_servers = pr_meta.get("authorization_servers")
        if not isinstance(auth_servers, list) or not auth_servers:
            raise RuntimeError(f"resource metadata missing authorization_servers: {pr_meta}")
        as_issuer = require_https_url(auth_servers[0], "authorization_servers[0]")
        if "mcp_tool" not in pr_meta.get("authorization_details_types_supported", []):
            raise RuntimeError(f"resource metadata missing mcp_tool: {pr_meta}")

        status, _, raw = curl_request(
            "GET",
            f"{as_issuer}/.well-known/oauth-authorization-server",
            args.ca_cert,
        )
        if status != 200:
            raise RuntimeError(f"AS discovery request failed ({status})")
        as_meta = json.loads(raw.decode("utf-8"))
        if as_meta.get("issuer") != as_issuer:
            raise RuntimeError(
                f"RFC 8414 issuer mismatch: expected {as_issuer}, got {as_meta.get('issuer')!r}"
            )
        if as_meta.get("client_id_metadata_document_supported") is not True:
            raise RuntimeError("AS does not advertise client_id_metadata_document_supported")
        if "mcp_tool" not in as_meta.get("authorization_details_types_supported", []):
            raise RuntimeError("AS does not advertise mcp_tool in authorization_details_types_supported")
        par_endpoint = require_https_url(
            as_meta.get("pushed_authorization_request_endpoint"),
            "pushed_authorization_request_endpoint",
        )
        authorization_endpoint = require_https_url(
            as_meta.get("authorization_endpoint"),
            "authorization_endpoint",
        )
        token_endpoint = require_https_url(
            as_meta.get("token_endpoint"),
            "token_endpoint",
        )
        print(
            f"ok: [1/4] discovered MCP resource {resource_uri} and AS {as_issuer} "
            "(CIMD=true, RAR=mcp_tool)"
        )

        # Stage 2: Interactive MCP 2026-07-28 flow (CIMD + PAR + PKCE + RAR + DPoP).
        verifier, challenge = generate_pkce()
        state = secrets.token_urlsafe(12)
        rar_both = json.dumps(
            [{"type": "mcp_tool", "locations": [resource_uri], "actions": ["read", "delete"]}],
            separators=(",", ":"),
        )
        status, _, raw = curl_request(
            "POST",
            par_endpoint,
            args.ca_cert,
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": args.cimd_client_id,
                    "redirect_uri": REDIRECT_URI,
                    "scope": "mcp:read mcp:delete",
                    "resource": resource_uri,
                    "authorization_details": rar_both,
                    "state": state,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "dpop_jkt": dpop_key.jkt,
                }
            ),
        )
        if status != 201:
            raise RuntimeError(
                f"PAR failed ({status}): {raw.decode('utf-8', errors='replace')}"
            )
        request_uri = json.loads(raw.decode("utf-8"))["request_uri"]

        code = complete_interactive_authorize(
            authorization_endpoint,
            as_issuer,
            args.ca_cert,
            cookie_jar,
            {"client_id": args.cimd_client_id, "request_uri": request_uri},
            state,
        )
        tok = exchange_code_with_dpop(
            token_endpoint,
            args.ca_cert,
            {
                "grant_type": "authorization_code",
                "code": code,
                "client_id": args.cimd_client_id,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier,
            },
            dpop_key,
        )
        if tok.get("token_type") != "DPoP":
            raise RuntimeError(f"expected DPoP token_type, got {tok.get('token_type')}")
        level1_at = tok["access_token"]

        read_url = f"{resource_uri}/mcp/tools/read"
        read_dpop = dpop_key.sign_dpop("POST", read_url, access_token=level1_at)
        status, _, raw = curl_request(
            "POST",
            read_url,
            args.ca_cert,
            headers={
                "authorization": f"DPoP {level1_at}",
                "dpop": read_dpop,
            },
            http2=False,
        )
        if status != 200:
            raise RuntimeError(
                f"/mcp/tools/read failed ({status}): {raw.decode('utf-8', errors='replace')}"
            )
        read_resp = json.loads(raw.decode("utf-8"))
        print(
            f"ok: [2/4] CIMD + PAR + PKCE + RAR + DPoP called /mcp/tools/read "
            f"(sub={read_resp['subject']}, acr={read_resp['acr']})"
        )

        # Stage 3: RFC 9470 Step-Up Authentication for /mcp/tools/delete.
        delete_url = f"{resource_uri}/mcp/tools/delete"
        delete_dpop_1 = dpop_key.sign_dpop("POST", delete_url, access_token=level1_at)
        status, headers, _ = curl_request(
            "POST",
            delete_url,
            args.ca_cert,
            headers={
                "authorization": f"DPoP {level1_at}",
                "dpop": delete_dpop_1,
            },
            http2=False,
        )
        if status != 401:
            raise RuntimeError(f"expected HTTP 401 step-up challenge, got {status}")
        www_auth = headers.get("www-authenticate", "")
        challenge_params = parse_www_authenticate(www_auth)
        if (
            challenge_params.get("error") != "insufficient_user_authentication"
            or challenge_params.get("acr_values") != "urn:carozo:acr:2"
        ):
            raise RuntimeError(f"unexpected WWW-Authenticate challenge: {www_auth}")
        required_acr = challenge_params["acr_values"]
        required_max_age = challenge_params.get("max_age", "60")
        print(
            f"ok: [3/4] /mcp/tools/delete returned 401 insufficient_user_authentication "
            f"(acr_values={required_acr}, max_age={required_max_age})"
        )

        # Enroll TOTP for demo on the active Level1 session, then step up via PAR.
        totp_secret = enroll_demo_totp(as_issuer, args.ca_cert, cookie_jar)
        verifier_2, challenge_2 = generate_pkce()
        state_2 = secrets.token_urlsafe(12)
        status, _, raw = curl_request(
            "POST",
            par_endpoint,
            args.ca_cert,
            headers={"content-type": "application/x-www-form-urlencoded"},
            body=urllib.parse.urlencode(
                {
                    "response_type": "code",
                    "client_id": args.cimd_client_id,
                    "redirect_uri": REDIRECT_URI,
                    "scope": "mcp:read mcp:delete",
                    "resource": resource_uri,
                    "authorization_details": rar_both,
                    "acr_values": required_acr,
                    "max_age": required_max_age,
                    "state": state_2,
                    "code_challenge": challenge_2,
                    "code_challenge_method": "S256",
                    "dpop_jkt": dpop_key.jkt,
                }
            ),
        )
        if status != 201:
            raise RuntimeError(f"step-up PAR failed ({status})")
        stepup_req_uri = json.loads(raw.decode("utf-8"))["request_uri"]

        code_2 = complete_interactive_authorize(
            authorization_endpoint,
            as_issuer,
            args.ca_cert,
            cookie_jar,
            {"client_id": args.cimd_client_id, "request_uri": stepup_req_uri},
            state_2,
            totp_code=generate_totp(totp_secret),
        )
        tok_2 = exchange_code_with_dpop(
            token_endpoint,
            args.ca_cert,
            {
                "grant_type": "authorization_code",
                "code": code_2,
                "client_id": args.cimd_client_id,
                "redirect_uri": REDIRECT_URI,
                "code_verifier": verifier_2,
            },
            dpop_key,
        )
        level2_at = tok_2["access_token"]
        delete_dpop_2 = dpop_key.sign_dpop("POST", delete_url, access_token=level2_at)
        status, _, raw = curl_request(
            "POST",
            delete_url,
            args.ca_cert,
            headers={
                "authorization": f"DPoP {level2_at}",
                "dpop": delete_dpop_2,
            },
            http2=False,
        )
        if status != 200:
            raise RuntimeError(
                f"step-up /mcp/tools/delete failed ({status}): {raw.decode('utf-8', errors='replace')}"
            )
        del_resp = json.loads(raw.decode("utf-8"))
        print(
            f"ok: [3/4] TOTP step-up succeeded on /mcp/tools/delete "
            f"(acr={del_resp['acr']}, amr={del_resp['amr']})"
        )

        # Stage 4: Two-leg ID-JAG Enterprise-Managed Authorization.
        if not args.skip_id_jag:
            run_id_jag_flow(
                args.idp_url.rstrip("/"),
                as_issuer,
                resource_uri,
                args.ca_cert,
                workdir,
            )

    print("mcp-agent-client: ok: all MCP agent authorization stages passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
