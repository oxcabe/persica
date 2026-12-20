-- Schema for authentication strength (acr/amr), RFC 6238 TOTP
-- factors, hashed single-use recovery codes, WebAuthn passkeys, and single-use
-- interactive ceremony challenges.

ALTER TABLE parked_request
    ADD COLUMN IF NOT EXISTS acr TEXT NOT NULL DEFAULT 'urn:carozo:acr:1',
    ADD COLUMN IF NOT EXISTS amr TEXT[] NOT NULL DEFAULT ARRAY['pwd']::TEXT[];

ALTER TABLE session
    ADD COLUMN IF NOT EXISTS acr TEXT NOT NULL DEFAULT 'urn:carozo:acr:1',
    ADD COLUMN IF NOT EXISTS amr TEXT[] NOT NULL DEFAULT ARRAY['pwd']::TEXT[];

ALTER TABLE "grant"
    ADD COLUMN IF NOT EXISTS acr TEXT NOT NULL DEFAULT 'urn:carozo:acr:1',
    ADD COLUMN IF NOT EXISTS amr TEXT[] NOT NULL DEFAULT ARRAY['pwd']::TEXT[];

CREATE TABLE principal_totp (
    principal_id TEXT PRIMARY KEY REFERENCES principal (principal_id) ON DELETE CASCADE,
    algorithm TEXT NOT NULL CHECK (algorithm IN ('SHA1', 'SHA256')),
    secret_bytes BYTEA NOT NULL CHECK (octet_length(secret_bytes) BETWEEN 20 AND 64),
    last_used_step BIGINT,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE principal_recovery_code (
    principal_id TEXT NOT NULL REFERENCES principal (principal_id) ON DELETE CASCADE,
    code_hash BYTEA NOT NULL CHECK (octet_length(code_hash) = 32),
    PRIMARY KEY (principal_id, code_hash)
);

CREATE TABLE principal_passkey (
    credential_id BYTEA PRIMARY KEY CHECK (octet_length(credential_id) > 0),
    principal_id TEXT NOT NULL REFERENCES principal (principal_id) ON DELETE CASCADE,
    algorithm TEXT NOT NULL CHECK (length(algorithm) > 0),
    public_key_bytes BYTEA NOT NULL CHECK (octet_length(public_key_bytes) > 0),
    sign_count BIGINT NOT NULL CHECK (sign_count >= 0),
    created_at_ms BIGINT NOT NULL,
    last_used_at_ms BIGINT,
    label TEXT NOT NULL DEFAULT ''
);

CREATE INDEX idx_principal_passkey_principal_id ON principal_passkey (principal_id);

CREATE TABLE auth_challenge (
    challenge_id BYTEA PRIMARY KEY CHECK (octet_length(challenge_id) = 16),
    kind TEXT NOT NULL CHECK (kind IN ('totp_enrollment', 'webauthn_registration', 'webauthn_authentication')),
    principal_id TEXT,
    parked_handle BYTEA CHECK (parked_handle IS NULL OR octet_length(parked_handle) = 16),
    payload_bytes BYTEA NOT NULL,
    expires_at_ms BIGINT NOT NULL
);

CREATE INDEX idx_auth_challenge_expires_at_ms ON auth_challenge (expires_at_ms);
