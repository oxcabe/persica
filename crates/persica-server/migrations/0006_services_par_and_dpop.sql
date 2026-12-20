-- Schema for confidential service accounts (`client_credentials`,
-- `private_key_jwt`), Pushed Authorization Requests (RFC 9126), DPoP sender
-- binding (RFC 9449), and single-use assertion and proof replay tracking.

ALTER TABLE client
    DROP CONSTRAINT IF EXISTS client_redirect_uris_check,
    ADD COLUMN auth_method TEXT NOT NULL DEFAULT 'none'
        CHECK (auth_method IN ('none', 'client_secret_basic', 'private_key_jwt')),
    ADD COLUMN public_jwks TEXT,
    ADD COLUMN grant_types TEXT[] NOT NULL DEFAULT ARRAY['authorization_code', 'refresh_token']::TEXT[]
        CHECK (cardinality(grant_types) >= 1),
    ADD COLUMN require_par BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN dpop_bound_access_tokens BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE client
    SET auth_method = 'client_secret_basic'
  WHERE secret_verifier IS NOT NULL;

ALTER TABLE client
    ADD CONSTRAINT client_auth_method_material_check CHECK (
        (auth_method = 'none' AND secret_verifier IS NULL AND public_jwks IS NULL)
        OR (auth_method = 'client_secret_basic' AND secret_verifier IS NOT NULL AND public_jwks IS NULL)
        OR (auth_method = 'private_key_jwt' AND public_jwks IS NOT NULL AND secret_verifier IS NULL)
    ),
    ADD CONSTRAINT client_redirects_for_auth_code_check CHECK (
        NOT ('authorization_code' = ANY(grant_types))
        OR cardinality(redirect_uris) >= 1
    );

ALTER TABLE "grant"
    ADD COLUMN grant_kind TEXT NOT NULL DEFAULT 'authorization_code'
        CHECK (grant_kind IN ('authorization_code', 'client_credentials')),
    ADD COLUMN dpop_jkt TEXT;

ALTER TABLE parked_request
    ADD COLUMN dpop_jkt TEXT;

ALTER TABLE grant_code
    ADD COLUMN dpop_jkt TEXT;

ALTER TABLE grant_token
    ADD COLUMN dpop_jkt TEXT;

CREATE TABLE par_request (
    request_uri_hash BYTEA PRIMARY KEY CHECK (octet_length(request_uri_hash) = 32),
    client_id TEXT NOT NULL CHECK (length(client_id) > 0),
    payload_json JSONB NOT NULL,
    expires_at BIGINT NOT NULL
);

CREATE INDEX idx_par_request_expires_at ON par_request (expires_at);

CREATE TABLE replay_jti (
    jti_hash BYTEA PRIMARY KEY CHECK (octet_length(jti_hash) = 32),
    kind TEXT NOT NULL CHECK (kind IN ('client_assertion', 'dpop_proof')),
    expires_at BIGINT NOT NULL
);

CREATE INDEX idx_replay_jti_expires_at ON replay_jti (expires_at);
