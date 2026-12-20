-- Schema for refresh token families and hash-indexed token records.
-- Stores only 32-byte domain-separated SHA-256 digests, never plaintext tokens.

ALTER TABLE "grant"
    ADD COLUMN tokens_issued BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE grant_token (
    token_hash BYTEA PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    grant_id BYTEA NOT NULL REFERENCES "grant" (grant_id) ON DELETE CASCADE,
    token_kind TEXT NOT NULL CHECK (token_kind IN ('refresh', 'access')),
    generation BIGINT CHECK (
        (token_kind = 'refresh' AND generation IS NOT NULL AND generation >= 0)
        OR (token_kind = 'access' AND generation IS NULL)
    ),
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL CHECK (expires_at >= issued_at),
    rotated_at BIGINT CHECK (
        (token_kind = 'refresh')
        OR (token_kind = 'access' AND rotated_at IS NULL)
    )
);

CREATE INDEX idx_grant_token_grant_id ON grant_token (grant_id);
CREATE INDEX idx_grant_token_expires_at ON grant_token (expires_at);
CREATE UNIQUE INDEX idx_grant_token_active_refresh
    ON grant_token (grant_id)
    WHERE token_kind = 'refresh' AND rotated_at IS NULL;
