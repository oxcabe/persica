-- Schema for cloud workload federation, RFC 8705 mutual TLS,
-- RFC 8707 narrowed resource audiences, RFC 8693 delegation actor chains,
-- external trusted issuer policies, and non-human lifecycle governance.

ALTER TABLE client
    DROP CONSTRAINT IF EXISTS client_auth_method_check,
    DROP CONSTRAINT IF EXISTS client_auth_method_material_check,
    DROP CONSTRAINT IF EXISTS client_credentials_requires_confidential_check,
    DROP CONSTRAINT IF EXISTS client_introspect_requires_confidential_check,
    ADD COLUMN status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended')),
    ADD COLUMN expires_at_ms BIGINT,
    ADD COLUMN owner_contact TEXT
        CHECK (owner_contact IS NULL OR (length(owner_contact) >= 1 AND length(owner_contact) <= 128)),
    ADD COLUMN tls_client_certificate_bound_access_tokens BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN mtls_subject_match_kind TEXT
        CHECK (mtls_subject_match_kind IS NULL OR mtls_subject_match_kind IN ('subject_dn', 'san_dns', 'san_uri', 'san_ip', 'san_email')),
    ADD COLUMN mtls_subject_match_value TEXT,
    ADD COLUMN mtls_cert_thumbprints TEXT[],
    ADD COLUMN federated_issuer_id TEXT,
    ADD COLUMN federated_subject_match_kind TEXT
        CHECK (federated_subject_match_kind IS NULL OR federated_subject_match_kind IN ('exact', 'prefix', 'any')),
    ADD COLUMN federated_subject_match_value TEXT,
    ADD COLUMN max_token_lifetime_ms BIGINT
        CHECK (max_token_lifetime_ms IS NULL OR max_token_lifetime_ms >= 1000),
    ADD COLUMN tokens_per_minute INTEGER
        CHECK (tokens_per_minute IS NULL OR (tokens_per_minute >= 1 AND tokens_per_minute <= 60000)),
    ADD COLUMN delegation_policy_json JSONB;

ALTER TABLE client
    ADD CONSTRAINT client_auth_method_check CHECK (
        auth_method IN (
            'none',
            'client_secret_basic',
            'private_key_jwt',
            'tls_client_auth',
            'self_signed_tls_client_auth',
            'federated_jwt'
        )
    ),
    ADD CONSTRAINT client_auth_method_material_check CHECK (
        (
            auth_method = 'none'
            AND secret_verifier IS NULL
            AND public_jwks IS NULL
            AND mtls_subject_match_kind IS NULL
            AND mtls_subject_match_value IS NULL
            AND mtls_cert_thumbprints IS NULL
            AND federated_issuer_id IS NULL
            AND federated_subject_match_kind IS NULL
            AND federated_subject_match_value IS NULL
        )
        OR (
            auth_method = 'client_secret_basic'
            AND secret_verifier IS NOT NULL
            AND public_jwks IS NULL
            AND mtls_subject_match_kind IS NULL
            AND mtls_subject_match_value IS NULL
            AND mtls_cert_thumbprints IS NULL
            AND federated_issuer_id IS NULL
            AND federated_subject_match_kind IS NULL
            AND federated_subject_match_value IS NULL
        )
        OR (
            auth_method = 'private_key_jwt'
            AND public_jwks IS NOT NULL
            AND secret_verifier IS NULL
            AND mtls_subject_match_kind IS NULL
            AND mtls_subject_match_value IS NULL
            AND mtls_cert_thumbprints IS NULL
            AND federated_issuer_id IS NULL
            AND federated_subject_match_kind IS NULL
            AND federated_subject_match_value IS NULL
        )
        OR (
            auth_method = 'tls_client_auth'
            AND secret_verifier IS NULL
            AND public_jwks IS NULL
            AND mtls_subject_match_kind IS NOT NULL
            AND mtls_subject_match_value IS NOT NULL
            AND mtls_cert_thumbprints IS NULL
            AND federated_issuer_id IS NULL
            AND federated_subject_match_kind IS NULL
            AND federated_subject_match_value IS NULL
        )
        OR (
            auth_method = 'self_signed_tls_client_auth'
            AND secret_verifier IS NULL
            AND public_jwks IS NULL
            AND mtls_subject_match_kind IS NULL
            AND mtls_subject_match_value IS NULL
            AND mtls_cert_thumbprints IS NOT NULL
            AND cardinality(mtls_cert_thumbprints) >= 1
            AND federated_issuer_id IS NULL
            AND federated_subject_match_kind IS NULL
            AND federated_subject_match_value IS NULL
        )
        OR (
            auth_method = 'federated_jwt'
            AND secret_verifier IS NULL
            AND public_jwks IS NULL
            AND mtls_subject_match_kind IS NULL
            AND mtls_subject_match_value IS NULL
            AND mtls_cert_thumbprints IS NULL
            AND federated_issuer_id IS NOT NULL
            AND federated_subject_match_kind IS NOT NULL
            AND (
                (federated_subject_match_kind = 'any' AND federated_subject_match_value IS NULL)
                OR (federated_subject_match_kind IN ('exact', 'prefix') AND federated_subject_match_value IS NOT NULL)
            )
        )
    ),
    ADD CONSTRAINT client_token_binding_exclusive_check CHECK (
        NOT (dpop_bound_access_tokens AND tls_client_certificate_bound_access_tokens)
    ),
    ADD CONSTRAINT client_credentials_requires_confidential_check CHECK (
        NOT ('client_credentials' = ANY(grant_types))
        OR auth_method NOT IN ('none', 'federated_jwt')
    ),
    ADD CONSTRAINT client_introspect_requires_confidential_check CHECK (
        introspect_audiences IS NULL
        OR auth_method NOT IN ('none', 'federated_jwt')
    ),
    ADD CONSTRAINT client_token_exchange_requires_policy_check CHECK (
        NOT ('urn:ietf:params:oauth:grant-type:token-exchange' = ANY(grant_types))
        OR (delegation_policy_json IS NOT NULL AND auth_method <> 'none')
    ),
    ADD CONSTRAINT client_jwt_bearer_requires_workload_auth_check CHECK (
        NOT ('urn:ietf:params:oauth:grant-type:jwt-bearer' = ANY(grant_types))
        OR auth_method <> 'none'
    ),
    ADD CONSTRAINT client_federated_jwt_grants_check CHECK (
        auth_method <> 'federated_jwt'
        OR (
            NOT ('authorization_code' = ANY(grant_types))
            AND NOT ('refresh_token' = ANY(grant_types))
            AND NOT ('client_credentials' = ANY(grant_types))
        )
    ),
    ADD CONSTRAINT client_public_quota_unsupported_check CHECK (
        NOT (auth_method = 'none' AND tokens_per_minute IS NOT NULL)
    );

ALTER TABLE "grant"
    DROP CONSTRAINT IF EXISTS grant_grant_kind_check,
    ADD COLUMN subject_kind TEXT NOT NULL DEFAULT 'principal'
        CHECK (subject_kind IN ('principal', 'client', 'federated')),
    ADD COLUMN cert_thumbprint TEXT,
    ADD COLUMN actor_chain_json JSONB;

UPDATE "grant"
   SET subject_kind = 'client'
 WHERE grant_kind = 'client_credentials';

ALTER TABLE "grant"
    ADD CONSTRAINT grant_grant_kind_check CHECK (
        grant_kind IN ('authorization_code', 'client_credentials', 'token_exchange', 'jwt_bearer')
    ),
    ADD CONSTRAINT grant_confirmation_exclusive_check CHECK (
        NOT (dpop_jkt IS NOT NULL AND cert_thumbprint IS NOT NULL)
    );

CREATE INDEX idx_grant_active_client ON "grant" (client_id) WHERE revoked = FALSE;

ALTER TABLE grant_token
    ADD COLUMN cert_thumbprint TEXT,
    ADD COLUMN audience TEXT[],
    ADD COLUMN actor_chain_json JSONB,
    ADD CONSTRAINT grant_token_confirmation_exclusive_check CHECK (
        NOT (dpop_jkt IS NOT NULL AND cert_thumbprint IS NOT NULL)
    );

ALTER TABLE parked_request
    ADD COLUMN requested_audience TEXT[];

ALTER TABLE par_request
    ADD COLUMN requested_audience TEXT[];

ALTER TABLE replay_jti
    DROP CONSTRAINT IF EXISTS replay_jti_kind_check;

ALTER TABLE replay_jti
    ADD CONSTRAINT replay_jti_kind_check CHECK (
        kind IN ('client_assertion', 'dpop_proof', 'external_assertion')
    );

CREATE TABLE trusted_issuer (
    id TEXT PRIMARY KEY CHECK (length(id) > 0),
    issuer_url TEXT NOT NULL UNIQUE CHECK (length(issuer_url) > 0),
    key_source_kind TEXT NOT NULL CHECK (key_source_kind IN ('jwks_uri', 'static_jwks')),
    jwks_uri TEXT,
    static_jwks_json JSONB,
    allowed_algorithms TEXT[] NOT NULL CHECK (cardinality(allowed_algorithms) >= 1),
    accepted_audiences TEXT[] NOT NULL,
    allowed_grants TEXT[] NOT NULL CHECK (cardinality(allowed_grants) >= 1),
    allowed_scopes TEXT[] NOT NULL CHECK (cardinality(allowed_scopes) >= 1),
    subject_rules_json JSONB NOT NULL,
    replay_policy TEXT NOT NULL CHECK (
        replay_policy IN ('require_unique_jti', 'enforce_if_jti_present', 'single_use_token_digest')
    ),
    max_token_age_ms BIGINT NOT NULL CHECK (max_token_age_ms > 0),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at_ms BIGINT NOT NULL,
    CONSTRAINT trusted_issuer_key_source_exclusive_check CHECK (
        (key_source_kind = 'jwks_uri' AND jwks_uri IS NOT NULL AND static_jwks_json IS NULL)
        OR (key_source_kind = 'static_jwks' AND jwks_uri IS NULL AND static_jwks_json IS NOT NULL)
    )
);
