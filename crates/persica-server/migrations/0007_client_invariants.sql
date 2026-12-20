-- Enforce Client::build cross-field registration invariants at the schema level.
-- Normalizes any pre-existing client rows where `issue_refresh_tokens` and
-- `grant_types` diverged before adding CHECK constraints.

UPDATE client
   SET grant_types = array_remove(grant_types, 'refresh_token')
 WHERE issue_refresh_tokens = FALSE
   AND 'refresh_token' = ANY(grant_types)
   AND cardinality(array_remove(grant_types, 'refresh_token')) >= 1;

UPDATE client
   SET issue_refresh_tokens = ('refresh_token' = ANY(grant_types))
 WHERE issue_refresh_tokens <> ('refresh_token' = ANY(grant_types));

ALTER TABLE client
    ADD CONSTRAINT client_credentials_requires_confidential_check CHECK (
        NOT ('client_credentials' = ANY(grant_types))
        OR auth_method <> 'none'
    ),
    ADD CONSTRAINT client_introspect_requires_confidential_check CHECK (
        introspect_audiences IS NULL
        OR auth_method <> 'none'
    ),
    ADD CONSTRAINT client_refresh_token_consistency_check CHECK (
        issue_refresh_tokens = ('refresh_token' = ANY(grant_types))
    );
