-- Schema for configurable lockout cooldowns, durable clients,
-- durable principals and credentials, and an immutable append-only audit log.

ALTER TABLE attempt_window
    ADD COLUMN locked_until BIGINT;

CREATE INDEX idx_attempt_window_locked_until ON attempt_window (locked_until);

CREATE TABLE client (
    client_id TEXT PRIMARY KEY CHECK (length(client_id) > 0),
    client_type TEXT NOT NULL CHECK (client_type IN ('native', 'web')),
    redirect_uris TEXT[] NOT NULL CHECK (cardinality(redirect_uris) >= 1),
    post_logout_redirect_uris TEXT[],
    scopes TEXT NOT NULL CHECK (length(scopes) > 0),
    audience TEXT[] NOT NULL CHECK (cardinality(audience) >= 1),
    access_token_lifetime_ms BIGINT CHECK (access_token_lifetime_ms IS NULL OR access_token_lifetime_ms > 0),
    secret_verifier TEXT,
    issue_refresh_tokens BOOLEAN NOT NULL DEFAULT TRUE,
    introspect_audiences TEXT[],
    created_at BIGINT NOT NULL
);

CREATE TABLE principal (
    principal_id TEXT PRIMARY KEY CHECK (length(principal_id) > 0),
    principal_name TEXT NOT NULL UNIQUE CHECK (length(principal_name) > 0),
    display_name TEXT,
    email TEXT,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at BIGINT NOT NULL,
    CHECK (email IS NOT NULL OR email_verified = FALSE)
);

CREATE TABLE credential (
    principal_id TEXT PRIMARY KEY REFERENCES principal (principal_id) ON DELETE CASCADE,
    verifier TEXT NOT NULL CHECK (length(verifier) > 0),
    updated_at BIGINT NOT NULL
);

CREATE TABLE audit_event (
    seq BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    recorded_at BIGINT NOT NULL,
    event_kind TEXT NOT NULL CHECK (length(event_kind) > 0),
    fields JSONB NOT NULL
);

CREATE INDEX idx_audit_event_recorded_at ON audit_event (recorded_at, seq);
CREATE INDEX idx_audit_event_kind_seq ON audit_event (event_kind, seq);

CREATE FUNCTION prevent_audit_event_mutation() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_event rows are immutable and append-only';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_audit_event_immutable
    BEFORE UPDATE OR DELETE ON audit_event
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_event_mutation();
