-- Schema for Client ID Metadata Documents (CIMD),
-- Identity Assertion Authorization Grants (ID-JAG), RFC 9470 step-up
-- authentication requirements, and RFC 9396 Rich Authorization Requests.

ALTER TABLE client
    ADD COLUMN authorization_details_types TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];

ALTER TABLE trusted_issuer
    DROP CONSTRAINT IF EXISTS trusted_issuer_allowed_grants_check;

ALTER TABLE trusted_issuer
    ADD CONSTRAINT trusted_issuer_allowed_grants_check CHECK (
        cardinality(allowed_grants) >= 1
        AND allowed_grants <@ ARRAY['jwt_bearer', 'token_exchange', 'id_jag']::TEXT[]
    );

ALTER TABLE parked_request
    DROP CONSTRAINT IF EXISTS parked_request_scopes_check,
    ADD COLUMN required_acr TEXT
        CHECK (required_acr IS NULL OR required_acr IN ('urn:carozo:acr:1', 'urn:carozo:acr:2')),
    ADD COLUMN authorization_details_json JSONB;

ALTER TABLE parked_request
    ADD CONSTRAINT parked_request_scope_or_rar_check CHECK (
        length(scopes) > 0 OR authorization_details_json IS NOT NULL
    );

ALTER TABLE "grant"
    DROP CONSTRAINT IF EXISTS grant_scopes_check,
    ADD COLUMN authorization_details_json JSONB;

ALTER TABLE "grant"
    ADD CONSTRAINT grant_scope_or_rar_check CHECK (
        length(scopes) > 0 OR authorization_details_json IS NOT NULL
    );

ALTER TABLE grant_token
    ADD COLUMN authorization_details_json JSONB;
