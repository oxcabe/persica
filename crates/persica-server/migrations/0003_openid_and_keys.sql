-- Schema for OpenID Connect authorization state and signing-key
-- lifecycle metadata. Stores zero private key material in SQL.

ALTER TABLE parked_request
    ADD COLUMN nonce TEXT CHECK (nonce IS NULL OR length(nonce) > 0),
    ADD COLUMN auth_time BIGINT;

ALTER TABLE "grant"
    ADD COLUMN nonce TEXT CHECK (nonce IS NULL OR length(nonce) > 0),
    ADD COLUMN auth_time BIGINT NOT NULL DEFAULT 0;

CREATE TABLE signing_key (
    kid TEXT PRIMARY KEY CHECK (length(kid) > 0),
    algorithm TEXT NOT NULL CHECK (algorithm IN ('ES256', 'Ed25519')),
    public_jwk TEXT NOT NULL CHECK (length(public_jwk) > 0),
    status TEXT NOT NULL CHECK (status IN ('staged', 'active', 'verify_only', 'retired')),
    created_at BIGINT NOT NULL,
    activated_at BIGINT,
    deactivated_at BIGINT,
    retire_at BIGINT,
    retired_at BIGINT
);
