-- Initial schema for PostgreSQL persistence.
-- Enforces "One Store per Trust Domain" and atomic runtime-state transitions.

CREATE TABLE instance (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    issuer TEXT NOT NULL CHECK (length(issuer) > 0),
    schema_version INTEGER NOT NULL CHECK (schema_version >= 1)
);

CREATE TABLE parked_request (
    handle BYTEA PRIMARY KEY CHECK (octet_length(handle) = 16),
    client_id TEXT NOT NULL CHECK (length(client_id) > 0),
    scopes TEXT NOT NULL CHECK (length(scopes) > 0),
    challenge TEXT NOT NULL CHECK (length(challenge) = 43),
    redirect_uri TEXT NOT NULL CHECK (length(redirect_uri) > 0),
    client_state TEXT,
    step TEXT NOT NULL CHECK (step IN ('awaiting_sign_in', 'awaiting_consent')),
    principal_id TEXT,
    expires_at BIGINT NOT NULL,
    CHECK (
        (step = 'awaiting_sign_in' AND principal_id IS NULL)
        OR (step = 'awaiting_consent' AND principal_id IS NOT NULL AND length(principal_id) > 0)
    )
);

CREATE INDEX idx_parked_request_expires_at ON parked_request (expires_at);

CREATE TABLE session (
    session_hash BYTEA PRIMARY KEY CHECK (octet_length(session_hash) = 32),
    principal_id TEXT NOT NULL CHECK (length(principal_id) > 0),
    issued_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL CHECK (expires_at >= issued_at)
);

CREATE INDEX idx_session_expires_at ON session (expires_at);

CREATE TABLE attempt_window (
    principal_name TEXT PRIMARY KEY CHECK (length(principal_name) > 0),
    window_started_at BIGINT NOT NULL,
    attempt_count INTEGER NOT NULL CHECK (attempt_count >= 1)
);

CREATE INDEX idx_attempt_window_started_at ON attempt_window (window_started_at);

CREATE TABLE "grant" (
    grant_id BYTEA PRIMARY KEY CHECK (octet_length(grant_id) = 16),
    client_id TEXT NOT NULL CHECK (length(client_id) > 0),
    principal_id TEXT NOT NULL CHECK (length(principal_id) > 0),
    scopes TEXT NOT NULL CHECK (length(scopes) > 0),
    audience TEXT[] NOT NULL CHECK (cardinality(audience) >= 1),
    issued_at BIGINT NOT NULL,
    revoked BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE grant_code (
    code_hash BYTEA PRIMARY KEY CHECK (octet_length(code_hash) = 32),
    grant_id BYTEA NOT NULL UNIQUE REFERENCES "grant" (grant_id) ON DELETE CASCADE,
    challenge TEXT NOT NULL CHECK (length(challenge) = 43),
    redirect_uri TEXT NOT NULL CHECK (length(redirect_uri) > 0),
    code_expires_at BIGINT NOT NULL,
    consumed BOOLEAN NOT NULL DEFAULT FALSE
);
