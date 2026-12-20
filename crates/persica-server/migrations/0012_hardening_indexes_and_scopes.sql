-- Hardening indexes for principal revocation and ephemeral access-token
-- pruning, plus per-token narrowed scope storage for refresh rotations.

CREATE INDEX idx_session_principal_id ON session (principal_id);

CREATE INDEX idx_grant_active_principal
    ON "grant" (principal_id)
    WHERE subject_kind = 'principal' AND revoked = FALSE;

CREATE INDEX idx_grant_token_access_expires_at
    ON grant_token (expires_at)
    WHERE token_kind = 'access';

ALTER TABLE grant_token ADD COLUMN scopes TEXT;
