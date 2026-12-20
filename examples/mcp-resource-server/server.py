#!/usr/bin/env python3
"""Sample MCP Protected Resource Server hosting RFC 9728 metadata.

This standalone development server exposes:
- GET /.well-known/oauth-protected-resource (RFC 9728 metadata)
- POST /mcp/tools/read (requires verified at+jwt with mcp_tool read access)
- POST /mcp/tools/delete (requires verified at+jwt with mcp_tool delete access,
  acr == urn:carozo:acr:2, and fresh auth_time within max_age per RFC 9470)

All JWT signatures and DPoP proofs verify cryptographically against the
Authorization Server /oauth2/jwks endpoint using curl (--http2) and openssl.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

FORBIDDEN_HEADERS = frozenset({"jwk", "jku", "x5u", "x5c", "crit", "b64"})
DPOP_FORBIDDEN_HEADERS = FORBIDDEN_HEADERS - {"jwk"}
FORBIDDEN_KEY_OPS = frozenset(
    {"encrypt", "decrypt", "wrapKey", "unwrapKey", "deriveKey", "deriveBits"}
)
DPOP_REPLAY_MAX_CLIENTS = 256
DPOP_REPLAY_MAX_PER_CLIENT = 128
DPOP_REPLAY_TTL_SECONDS = 300
TLS_HANDSHAKE_TIMEOUT_SECONDS = 5.0
MAX_TOKEN_BYTES = 16384
MAX_REQUEST_BODY_BYTES = 65536
P256_SPKI_PREFIX = bytes.fromhex(
    "3059301306072a8648ce3d020106082a8648ce3d03010703420004"
)
P384_SPKI_PREFIX_EXACT = bytes.fromhex(
    "3076301006072a8648ce3d020106052b8104002203620004"
)
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")


def b64url_encode(raw: bytes) -> str:
    """Encode bytes as unpadded base64url ASCII."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(segment: str) -> bytes:
    """Decode strict unpadded base64url text."""
    if not segment or "=" in segment or "+" in segment or "/" in segment:
        raise ValueError("invalid base64url encoding")
    pad = "=" * (-len(segment) % 4)
    decoded = base64.urlsafe_b64decode((segment + pad).encode("ascii"))
    if b64url_encode(decoded) != segment:
        raise ValueError("non-canonical base64url segment")
    return decoded


def parse_json_no_dups(raw: bytes) -> Any:
    """Parse JSON while rejecting duplicate object keys."""

    def check_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key}")
            result[key] = value
        return result

    return json.loads(raw.decode("utf-8"), object_pairs_hook=check_pairs)


def der_integer(unsigned_bytes: bytes) -> bytes:
    """Encode a positive big-endian integer as an ASN.1 DER INTEGER."""
    stripped = unsigned_bytes.lstrip(b"\x00") or b"\x00"
    if stripped[0] & 0x80:
        stripped = b"\x00" + stripped
    return bytes([0x02, len(stripped)]) + stripped


def der_length(length: int) -> bytes:
    """Encode an ASN.1 DER definite length."""
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def ecdsa_raw_to_der(signature: bytes, coord_len: int) -> bytes:
    """Convert raw JWS ECDSA (r || s) bytes into an ASN.1 DER SEQUENCE."""
    if len(signature) != coord_len * 2:
        raise ValueError("unexpected ECDSA signature length")
    r_der = der_integer(signature[:coord_len])
    s_der = der_integer(signature[coord_len:])
    seq = r_der + s_der
    return b"\x30" + der_length(len(seq)) + seq


def spki_pem_from_jwk(jwk: dict[str, Any]) -> tuple[bytes, str]:
    """Build PEM SubjectPublicKeyInfo bytes and normalized algorithm from a JWK."""
    kty = jwk.get("kty")
    if kty == "EC":
        crv = jwk.get("crv")
        x_val = jwk.get("x")
        y_val = jwk.get("y")
        if not isinstance(x_val, str) or not isinstance(y_val, str):
            raise ValueError("EC JWK coordinates must be strings")
        x_bytes = b64url_decode(x_val)
        y_bytes = b64url_decode(y_val)
        if crv == "P-256" and len(x_bytes) == 32 and len(y_bytes) == 32:
            der = P256_SPKI_PREFIX + x_bytes + y_bytes
            alg = "ES256"
        elif crv == "P-384" and len(x_bytes) == 48 and len(y_bytes) == 48:
            der = P384_SPKI_PREFIX_EXACT + x_bytes + y_bytes
            alg = "ES384"
        else:
            raise ValueError("unsupported EC curve or coordinate length")
    elif kty == "OKP" and jwk.get("crv") == "Ed25519":
        x_val = jwk.get("x")
        if not isinstance(x_val, str):
            raise ValueError("OKP JWK x coordinate must be a string")
        x_bytes = b64url_decode(x_val)
        if len(x_bytes) != 32:
            raise ValueError("invalid Ed25519 key length")
        der = ED25519_SPKI_PREFIX + x_bytes
        alg = "Ed25519"
    else:
        raise ValueError("unsupported JWK key type")

    b64_der = base64.encodebytes(der).decode("ascii")
    pem = f"-----BEGIN PUBLIC KEY-----\n{b64_der}-----END PUBLIC KEY-----\n".encode(
        "ascii"
    )
    return pem, alg


def jwk_thumbprint(jwk: dict[str, Any]) -> str:
    """Compute an RFC 7638 SHA-256 JWK thumbprint."""
    kty = jwk.get("kty")
    if kty == "EC":
        crv = jwk["crv"]
        x = jwk["x"]
        y = jwk["y"]
        if not all(isinstance(v, str) and v for v in (crv, x, y)):
            raise ValueError("EC JWK thumbprint parameters must be non-empty strings")
        canonical = {
            "crv": crv,
            "kty": "EC",
            "x": x,
            "y": y,
        }
    elif kty == "OKP":
        crv = jwk["crv"]
        x = jwk["x"]
        if not all(isinstance(v, str) and v for v in (crv, x)):
            raise ValueError("OKP JWK thumbprint parameters must be non-empty strings")
        canonical = {
            "crv": crv,
            "kty": "OKP",
            "x": x,
        }
    else:
        raise ValueError("unsupported JWK type for thumbprint")
    encoded = json.dumps(canonical, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    return b64url_encode(hashlib.sha256(encoded).digest())


def validate_jwk_signing_usage(jwk: dict[str, Any]) -> None:
    """Validate optional JWK use and key_ops fields for signature verification."""
    if "use" in jwk and jwk["use"] != "sig":
        raise ValueError("JWK use parameter must be sig for signature verification")
    if "key_ops" in jwk:
        key_ops = jwk["key_ops"]
        if (
            not isinstance(key_ops, list)
            or not all(isinstance(op, str) for op in key_ops)
            or "verify" not in key_ops
            or any(op in FORBIDDEN_KEY_OPS for op in key_ops)
        ):
            raise ValueError("JWK key_ops does not permit signature verification")


def verify_jws_signature(
    jwk: dict[str, Any], header_alg: str, signing_input: bytes, raw_sig: bytes
) -> bool:
    """Verify a compact JWS signature cryptographically with openssl."""
    validate_jwk_signing_usage(jwk)
    pem, key_alg = spki_pem_from_jwk(jwk)
    if key_alg == "Ed25519":
        if header_alg not in ("Ed25519", "EdDSA") or len(raw_sig) != 64:
            return False
        if "alg" in jwk and jwk["alg"] not in ("Ed25519", "EdDSA"):
            return False
    else:
        if header_alg != key_alg:
            return False
        if "alg" in jwk and jwk["alg"] != header_alg:
            return False

    with tempfile.TemporaryDirectory(prefix="mcp-rs-verify-") as tmp:
        pub_path = os.path.join(tmp, "pub.pem")
        sig_path = os.path.join(tmp, "sig.bin")
        msg_path = os.path.join(tmp, "msg.bin")
        with open(pub_path, "wb") as f:
            f.write(pem)
        with open(msg_path, "wb") as f:
            f.write(signing_input)

        if key_alg in ("ES256", "ES384"):
            coord_len = 32 if key_alg == "ES256" else 48
            digest_flag = "-sha256" if key_alg == "ES256" else "-sha384"
            der_sig = ecdsa_raw_to_der(raw_sig, coord_len)
            with open(sig_path, "wb") as f:
                f.write(der_sig)
            cmd = [
                "openssl",
                "dgst",
                digest_flag,
                "-verify",
                pub_path,
                "-signature",
                sig_path,
                msg_path,
            ]
        else:
            with open(sig_path, "wb") as f:
                f.write(raw_sig)
            cmd = [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                pub_path,
                "-rawin",
                "-in",
                msg_path,
                "-sigfile",
                sig_path,
            ]

        proc = subprocess.run(cmd, capture_output=True, check=False)
        return proc.returncode == 0


class JwksCache:
    """Thread-safe cache fetching Authorization Server JWKS over TLS 1.3 h2."""

    def __init__(self, jwks_url: str, ca_cert: str) -> None:
        self._jwks_url = jwks_url
        self._ca_cert = ca_cert
        self._lock = threading.Lock()
        self._fetch_lock = threading.Lock()
        self._keys_by_kid: dict[str, dict[str, Any]] = {}
        self._last_fetch: float = -300.0

    def _fetch(self) -> dict[str, dict[str, Any]]:
        cmd = [
            "curl",
            "-fsS",
            "--proto",
            "=https",
            "--http2",
            "--cacert",
            self._ca_cert,
            "--max-time",
            "5",
            self._jwks_url,
        ]
        proc = subprocess.run(cmd, capture_output=True, check=False)
        if proc.returncode != 0:
            raise RuntimeError("failed to fetch Authorization Server JWKS")
        try:
            doc = parse_json_no_dups(proc.stdout)
        except (ValueError, UnicodeDecodeError) as exc:
            raise RuntimeError("Authorization Server JWKS returned invalid JSON") from exc
        if not isinstance(doc, dict):
            raise RuntimeError("Authorization Server JWKS document must be a JSON object")
        keys = doc.get("keys")
        if not isinstance(keys, list):
            raise RuntimeError("Authorization Server JWKS missing keys array")
        mapping: dict[str, dict[str, Any]] = {}
        for entry in keys:
            if isinstance(entry, dict) and isinstance(entry.get("kid"), str):
                kid = entry["kid"]
                if kid in mapping:
                    raise RuntimeError(
                        f"Authorization Server JWKS contains duplicate kid: {kid}"
                    )
                mapping[kid] = entry
        return mapping

    def get_key(self, kid: str) -> dict[str, Any] | None:
        """Return the JWK matching kid, refreshing once on cache miss without blocking readers."""
        now = time.monotonic()
        with self._lock:
            if kid in self._keys_by_kid and (now - self._last_fetch) < 300.0:
                return self._keys_by_kid[kid]
            if (now - self._last_fetch) < 2.0 and self._keys_by_kid:
                return self._keys_by_kid.get(kid)

        with self._fetch_lock:
            now = time.monotonic()
            with self._lock:
                if kid in self._keys_by_kid and (now - self._last_fetch) < 300.0:
                    return self._keys_by_kid[kid]
                if (now - self._last_fetch) < 2.0 and self._keys_by_kid:
                    return self._keys_by_kid.get(kid)

            fetched = self._fetch()
            fetched_at = time.monotonic()
            with self._lock:
                self._keys_by_kid = fetched
                self._last_fetch = fetched_at
                return self._keys_by_kid.get(kid)


class DpopReplayCache:
    """Per-client bounded thread-safe cache rejecting replayed DPoP proofs.

    Entries are partitioned by JWK thumbprint (jkt) so one client flooding
    unique jti values cannot evict or exhaust replay capacity for other clients.
    """

    def __init__(
        self,
        max_clients: int = DPOP_REPLAY_MAX_CLIENTS,
        max_per_client: int = DPOP_REPLAY_MAX_PER_CLIENT,
        ttl_seconds: int = DPOP_REPLAY_TTL_SECONDS,
    ) -> None:
        self._max_clients = max_clients
        self._max_per_client = max_per_client
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, dict[str, int]] = {}

    def record(self, jkt: str, jti: str, now: int) -> str | None:
        """Record (jkt, jti) if unseen, or return an error code on replay or full bucket."""
        cutoff = now - self._ttl_seconds
        with self._lock:
            bucket = self._buckets.get(jkt)
            if bucket is None:
                if len(self._buckets) >= self._max_clients:
                    empty_clients = []
                    for client_jkt, client_bucket in self._buckets.items():
                        expired = [k for k, ts in client_bucket.items() if ts < cutoff]
                        for k in expired:
                            del client_bucket[k]
                        if not client_bucket:
                            empty_clients.append(client_jkt)
                    for client_jkt in empty_clients:
                        del self._buckets[client_jkt]
                if len(self._buckets) >= self._max_clients:
                    return "dpop_replay_cache_full"
                bucket = {}
                self._buckets[jkt] = bucket

            existing = bucket.get(jti)
            if existing is not None:
                if existing >= cutoff:
                    return "dpop_jti_replay"
                del bucket[jti]
            if len(bucket) >= self._max_per_client:
                expired = [k for k, ts in bucket.items() if ts < cutoff]
                for k in expired:
                    del bucket[k]
            if len(bucket) >= self._max_per_client:
                return "dpop_replay_cache_full"
            bucket[jti] = now
            return None


class TokenError(Exception):
    """Structured token validation failure carrying HTTP status and challenge."""

    def __init__(
        self,
        status: int,
        challenge: str,
        code: str,
        description: str | None = None,
    ) -> None:
        super().__init__(code)
        self.status = status
        self.challenge = challenge
        self.code = code
        self.description = description


class McpResourceConfig:
    """Configuration shared across request handler threads."""

    def __init__(
        self,
        resource: str,
        issuer: str,
        ca_cert: str,
        max_age: int,
    ) -> None:
        self.resource = resource.rstrip("/")
        self.issuer = issuer.rstrip("/")
        self.metadata_url = f"{self.resource}/.well-known/oauth-protected-resource"
        self.max_age = max_age
        self.jwks = JwksCache(f"{self.issuer}/oauth2/jwks", ca_cert)
        self.dpop_replay = DpopReplayCache()

    def auth_challenge(self, scheme: str = "Bearer", error: str | None = None) -> str:
        """Build an RFC 9728 Bearer or DPoP WWW-Authenticate header value."""
        parts = []
        if error is not None:
            parts.append(f'error="{error}"')
        parts.append(f'resource_metadata="{self.metadata_url}"')
        return f"{scheme} " + ", ".join(parts)

    def bearer_challenge(self, error: str | None = None) -> str:
        """Build an RFC 9728 Bearer WWW-Authenticate header value."""
        return self.auth_challenge("Bearer", error)

    def dpop_challenge(self, error: str | None = None) -> str:
        """Build an RFC 9449 and RFC 9728 DPoP WWW-Authenticate header value."""
        return self.auth_challenge("DPoP", error)

    def step_up_challenge(self, scheme: str = "Bearer") -> str:
        """Build an RFC 9470 insufficient_user_authentication header value."""
        return (
            f'{scheme} error="insufficient_user_authentication", '
            'acr_values="urn:carozo:acr:2", '
            f"max_age={self.max_age}, "
            f'resource_metadata="{self.metadata_url}"'
        )

    def verify_dpop_proof(
        self,
        proof: str,
        method: str,
        expected_htu: str,
        access_token: str,
        expected_jkt: str,
        now: int,
    ) -> None:
        """Verify an RFC 9449 DPoP proof bound to expected_jkt and access_token."""
        if len(proof) > MAX_TOKEN_BYTES:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_too_large"
            )
        parts = proof.split(".")
        if len(parts) != 3:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_malformed"
            )
        try:
            header = parse_json_no_dups(b64url_decode(parts[0]))
            payload = parse_json_no_dups(b64url_decode(parts[1]))
            sig = b64url_decode(parts[2])
        except (ValueError, UnicodeDecodeError) as exc:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_decode_failed"
            ) from exc

        if not isinstance(header, dict) or not isinstance(payload, dict):
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_decode_failed"
            )
        if any(key in header for key in DPOP_FORBIDDEN_HEADERS):
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_forbidden_header"
            )
        if header.get("typ") != "dpop+jwt":
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_wrong_typ"
            )
        jwk = header.get("jwk")
        alg = header.get("alg")
        if not isinstance(jwk, dict) or not isinstance(alg, str):
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_missing_jwk"
            )
        for forbidden_private in ("d", "priv", "p", "q", "dp", "dq", "qi"):
            if forbidden_private in jwk:
                raise TokenError(
                    401, self.dpop_challenge("invalid_dpop_proof"), "dpop_private_jwk"
                )
        try:
            actual_jkt = jwk_thumbprint(jwk)
        except (KeyError, ValueError) as exc:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_thumbprint_failed"
            ) from exc
        if actual_jkt != expected_jkt:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_jkt_mismatch"
            )

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        try:
            sig_ok = verify_jws_signature(jwk, alg, signing_input, sig)
        except ValueError as exc:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_sig_invalid"
            ) from exc
        if not sig_ok:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_sig_invalid"
            )

        if payload.get("htm") != method or payload.get("htu") != expected_htu:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_ht_mismatch"
            )
        expected_ath = b64url_encode(hashlib.sha256(access_token.encode("ascii")).digest())
        if payload.get("ath") != expected_ath:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_ath_mismatch"
            )
        iat = payload.get("iat")
        if not isinstance(iat, int) or isinstance(iat, bool) or abs(now - iat) > 120:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_iat_stale"
            )
        jti = payload.get("jti")
        if not isinstance(jti, str) or not jti or len(jti) > 256:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), "dpop_missing_jti"
            )
        replay_err = self.dpop_replay.record(expected_jkt, jti, now)
        if replay_err is not None:
            raise TokenError(
                401, self.dpop_challenge("invalid_dpop_proof"), replay_err
            )

    def verify_access_token(
        self,
        auth_header: str | None,
        dpop_header: str | None,
        method: str,
        request_path: str,
    ) -> dict[str, Any]:
        """Verify an at+jwt token signature, audience, issuer, and confirmation binding."""
        if not auth_header:
            raise TokenError(401, self.bearer_challenge(), "missing_authorization")

        scheme, _, token = auth_header.partition(" ")
        token = token.strip()
        challenge_scheme = "DPoP" if scheme == "DPoP" else "Bearer"
        if scheme not in ("Bearer", "DPoP") or not token or len(token) > MAX_TOKEN_BYTES:
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "bad_scheme",
            )

        parts = token.split(".")
        if len(parts) != 3:
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "malformed_jwt",
            )
        try:
            header = parse_json_no_dups(b64url_decode(parts[0]))
            claims = parse_json_no_dups(b64url_decode(parts[1]))
            signature = b64url_decode(parts[2])
        except (ValueError, UnicodeDecodeError) as exc:
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "jwt_decode_failed",
            ) from exc

        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "jwt_decode_failed",
            )
        if any(key in header for key in FORBIDDEN_HEADERS):
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "forbidden_header",
            )
        if header.get("typ") != "at+jwt":
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "wrong_typ",
            )
        alg = header.get("alg")
        kid = header.get("kid")
        if not isinstance(alg, str) or not isinstance(kid, str):
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "missing_alg_or_kid",
            )

        try:
            jwk = self.jwks.get_key(kid)
        except RuntimeError as exc:
            raise TokenError(
                503, self.auth_challenge(challenge_scheme), "jwks_unavailable"
            ) from exc
        if jwk is None:
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "unknown_kid",
            )

        signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
        try:
            sig_ok = verify_jws_signature(jwk, alg, signing_input, signature)
        except ValueError as exc:
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "signature_invalid",
            ) from exc
        if not sig_ok:
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "signature_invalid",
            )

        now = int(time.time())
        exp = claims.get("exp")
        iat = claims.get("iat")
        if (
            not isinstance(exp, int)
            or isinstance(exp, bool)
            or exp <= now
            or not isinstance(iat, int)
            or isinstance(iat, bool)
            or iat > now + 60
        ):
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "token_expired",
            )

        if "nbf" in claims:
            nbf = claims["nbf"]
            if not isinstance(nbf, int) or isinstance(nbf, bool) or nbf > now + 60:
                raise TokenError(
                    401,
                    self.auth_challenge(challenge_scheme, "invalid_token"),
                    "token_not_yet_valid",
                )

        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub.strip():
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "missing_sub",
            )

        if claims.get("iss") != self.issuer:
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "issuer_mismatch",
            )

        aud = claims.get("aud")
        aud_matches = (aud == self.resource) or (
            isinstance(aud, list) and self.resource in aud
        )
        if not aud_matches:
            raise TokenError(
                401,
                self.auth_challenge(challenge_scheme, "invalid_token"),
                "audience_mismatch",
            )

        if "cnf" in claims:
            cnf = claims["cnf"]
            if not isinstance(cnf, dict) or not cnf:
                raise TokenError(
                    401,
                    self.auth_challenge(challenge_scheme, "invalid_token"),
                    "invalid_cnf",
                )
            if "x5t#S256" in cnf:
                raise TokenError(
                    401,
                    self.auth_challenge(challenge_scheme, "invalid_token"),
                    "unsupported_cnf_mtls",
                    "This sample resource server does not terminate mutual TLS client authentication.",
                )
            jkt = cnf.get("jkt")
            if set(cnf.keys()) != {"jkt"} or not isinstance(jkt, str) or not jkt:
                raise TokenError(
                    401,
                    self.auth_challenge(challenge_scheme, "invalid_token"),
                    "unsupported_cnf",
                    "This sample resource server supports only DPoP jkt confirmation.",
                )
            if scheme != "DPoP":
                raise TokenError(
                    401,
                    self.dpop_challenge("invalid_token"),
                    "dpop_required",
                )
            if not dpop_header or not dpop_header.strip():
                raise TokenError(
                    401,
                    self.dpop_challenge("invalid_dpop_proof"),
                    "dpop_proof_missing",
                )
            self.verify_dpop_proof(
                dpop_header.strip(),
                method,
                f"{self.resource}{request_path}",
                token,
                jkt,
                now,
            )
        elif scheme == "DPoP":
            raise TokenError(
                401,
                self.dpop_challenge("invalid_token"),
                "unexpected_dpop_scheme",
            )

        return claims

    def has_mcp_tool_action(self, claims: dict[str, Any], action: str) -> bool:
        """Return True when authorization_details grants action on mcp_tool for this resource."""
        details = claims.get("authorization_details")
        if not isinstance(details, list):
            return False
        for entry in details:
            if not isinstance(entry, dict) or entry.get("type") != "mcp_tool":
                continue
            actions = entry.get("actions")
            if not isinstance(actions, list) or action not in actions:
                continue
            locations = entry.get("locations")
            if locations is not None:
                if not isinstance(locations, list) or self.resource not in locations:
                    continue
            return True
        return False


def make_handler(config: McpResourceConfig) -> type[http.server.BaseHTTPRequestHandler]:
    """Create a request handler class bound to config."""

    class McpHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            sys.stderr.write(f"[mcp-rs] {self.command} {self.path}\n")

        def send_json(
            self,
            status: int,
            payload: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(body)))
            if extra_headers:
                for key, value in extra_headers.items():
                    self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/.well-known/oauth-protected-resource":
                self.send_json(
                    200,
                    {
                        "resource": config.resource,
                        "authorization_servers": [config.issuer],
                        "scopes_supported": ["mcp:read", "mcp:delete"],
                        "bearer_methods_supported": ["header"],
                        "authorization_details_types_supported": ["mcp_tool"],
                    },
                )
                return
            if path == "/healthz":
                self.send_json(200, {"status": "ok"})
                return
            self.send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            cl_headers = self.headers.get_all("Content-Length") or []
            if len(cl_headers) > 1:
                self.send_json(400, {"error": "invalid_request"})
                return
            if cl_headers:
                raw_cl = cl_headers[0].strip()
                try:
                    if not raw_cl.isascii() or not raw_cl.isdigit():
                        raise ValueError("invalid Content-Length")
                    content_length = int(raw_cl)
                except ValueError:
                    self.send_json(400, {"error": "invalid_request"})
                    return
            else:
                content_length = 0
            if content_length < 0:
                self.send_json(400, {"error": "invalid_request"})
                return
            if content_length > MAX_REQUEST_BODY_BYTES:
                self.send_json(413, {"error": "payload_too_large"})
                return
            if content_length > 0:
                _ = self.rfile.read(content_length)

            if path not in ("/mcp/tools/read", "/mcp/tools/delete"):
                self.send_json(404, {"error": "not_found"})
                return

            auth_headers = self.headers.get_all("Authorization") or []
            if len(auth_headers) > 1:
                self.send_json(
                    400,
                    {"error": "invalid_request"},
                    {"WWW-Authenticate": config.bearer_challenge("invalid_request")},
                )
                return
            dpop_headers = self.headers.get_all("DPoP") or []
            if len(dpop_headers) > 1:
                self.send_json(
                    400,
                    {"error": "invalid_dpop_proof"},
                    {"WWW-Authenticate": config.dpop_challenge("invalid_dpop_proof")},
                )
                return

            try:
                claims = config.verify_access_token(
                    auth_headers[0] if auth_headers else None,
                    dpop_headers[0] if dpop_headers else None,
                    "POST",
                    path,
                )
            except TokenError as err:
                body: dict[str, Any] = {"error": err.code}
                if err.description is not None:
                    body["error_description"] = err.description
                self.send_json(
                    err.status,
                    body,
                    {"WWW-Authenticate": err.challenge},
                )
                return

            auth_scheme = "DPoP" if "cnf" in claims else "Bearer"

            if path == "/mcp/tools/read":
                if not config.has_mcp_tool_action(claims, "read"):
                    self.send_json(
                        403,
                        {"error": "insufficient_scope"},
                        {
                            "WWW-Authenticate": config.auth_challenge(
                                auth_scheme, "insufficient_scope"
                            )
                        },
                    )
                    return
                self.send_json(
                    200,
                    {
                        "tool": "read",
                        "status": "ok",
                        "subject": claims.get("sub"),
                        "client_id": claims.get("client_id"),
                        "acr": claims.get("acr"),
                        "act": claims.get("act"),
                        "authorization_details": claims.get("authorization_details"),
                    },
                )
                return

            # High-risk /mcp/tools/delete requires mcp_tool delete + RFC 9470 acr:2 + fresh auth_time.
            if not config.has_mcp_tool_action(claims, "delete"):
                self.send_json(
                    403,
                    {"error": "insufficient_scope"},
                    {
                        "WWW-Authenticate": config.auth_challenge(
                            auth_scheme, "insufficient_scope"
                        )
                    },
                )
                return

            now = int(time.time())
            acr = claims.get("acr")
            auth_time = claims.get("auth_time")
            fresh_mfa = (
                acr == "urn:carozo:acr:2"
                and isinstance(auth_time, int)
                and not isinstance(auth_time, bool)
                and auth_time <= now + 5
                and (now - auth_time) <= config.max_age
            )
            if not fresh_mfa:
                self.send_json(
                    401,
                    {"error": "insufficient_user_authentication"},
                    {"WWW-Authenticate": config.step_up_challenge(auth_scheme)},
                )
                return

            self.send_json(
                200,
                {
                    "tool": "delete",
                    "status": "ok",
                    "subject": claims.get("sub"),
                    "client_id": claims.get("client_id"),
                    "acr": acr,
                    "amr": claims.get("amr"),
                    "auth_time": auth_time,
                },
            )

    return McpHandler


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the sample RFC 9728 MCP Protected Resource Server."
    )
    parser.add_argument(
        "--listen",
        default="127.0.0.1:9090",
        help="Listen address in host:port form (default: 127.0.0.1:9090)",
    )
    parser.add_argument(
        "--resource",
        default=None,
        help="Protected resource URI (default: https://<listen>)",
    )
    parser.add_argument(
        "--issuer",
        default="https://127.0.0.1:8080",
        help="Trusted Authorization Server issuer URL (default: https://127.0.0.1:8080)",
    )
    parser.add_argument(
        "--ca-cert",
        default="fixtures/tls/dev-certificate.pem",
        help="CA certificate PEM for verifying the Authorization Server JWKS endpoint",
    )
    parser.add_argument(
        "--tls-cert",
        default="fixtures/tls/dev-certificate.pem",
        help="TLS server certificate PEM for the MCP resource server",
    )
    parser.add_argument(
        "--tls-key",
        default="fixtures/tls/dev-key.pem",
        help="TLS server private key PEM for the MCP resource server",
    )
    parser.add_argument(
        "--max-age",
        type=int,
        default=60,
        help="Maximum auth_time age in seconds for /mcp/tools/delete (default: 60)",
    )
    return parser.parse_args()


class TlsThreadingHTTPServer(http.server.ThreadingHTTPServer):
    """Threaded HTTP server completing TLS 1.3 handshakes on worker threads."""

    daemon_threads = True

    def finish_request(self, request: Any, client_address: Any) -> None:
        request.settimeout(TLS_HANDSHAKE_TIMEOUT_SECONDS)
        try:
            request.do_handshake()
        except (ssl.SSLError, TimeoutError, OSError):
            return
        super().finish_request(request, client_address)


def main() -> int:
    args = parse_args()
    host, _, port_str = args.listen.rpartition(":")
    if not host or not port_str:
        sys.stderr.write("listen address must have host:port format\n")
        return 2
    port = int(port_str)
    resource = args.resource or f"https://{host}:{port}"

    config = McpResourceConfig(
        resource=resource,
        issuer=args.issuer,
        ca_cert=args.ca_cert,
        max_age=args.max_age,
    )
    server = TlsThreadingHTTPServer((host, port), make_handler(config))

    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    tls_ctx.load_cert_chain(certfile=args.tls_cert, keyfile=args.tls_key)
    server.socket = tls_ctx.wrap_socket(
        server.socket,
        server_side=True,
        do_handshake_on_connect=False,
    )

    sys.stdout.write(
        f"mcp-resource-server listening on https://{host}:{port} "
        f"(resource={config.resource}, issuer={config.issuer})\n"
    )
    sys.stdout.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
