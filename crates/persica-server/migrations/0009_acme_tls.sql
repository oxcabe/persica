-- Encrypted ACME account, certificate, lease, and ephemeral TLS-ALPN-01
-- challenge state for multi-replica HA deployments (`tls.mode = "acme"`).
-- Private keys are always AES-256-GCM encrypted at the application layer with
-- HKDF-SHA256 subkeys derived from `tls.storage_key_file` and AAD bound to
-- `(issuer, table, key)`.

CREATE TABLE acme_account (
    directory_url       TEXT PRIMARY KEY,
    account_url         TEXT NOT NULL,
    encrypted_key_pkcs8 BYTEA NOT NULL,
    created_at_ms       BIGINT NOT NULL
);

CREATE TABLE acme_certificate (
    domain              TEXT PRIMARY KEY,
    cert_chain_pem      TEXT,
    encrypted_key_pkcs8 BYTEA,
    not_before_ms       BIGINT,
    not_after_ms        BIGINT,
    ari_cert_id         TEXT,
    updated_at_ms       BIGINT NOT NULL DEFAULT 0,
    lease_owner         TEXT,
    lease_expires_at_ms BIGINT NOT NULL DEFAULT 0
);

CREATE TABLE acme_challenge (
    domain              TEXT PRIMARY KEY,
    cert_pem            TEXT NOT NULL,
    encrypted_key_pkcs8 BYTEA NOT NULL,
    expires_at_ms       BIGINT NOT NULL
);

CREATE INDEX acme_challenge_expires_idx ON acme_challenge (expires_at_ms);
