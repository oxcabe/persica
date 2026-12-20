-- The issuer row serializes publications even before the first key exists.
ALTER TABLE instance
    ADD COLUMN key_revision BIGINT NOT NULL DEFAULT 0 CHECK (key_revision >= 0),
    ADD COLUMN client_revision BIGINT NOT NULL DEFAULT 0 CHECK (client_revision >= 0),
    ADD COLUMN max_signing_lifetime_ms BIGINT NOT NULL DEFAULT 0
        CHECK (max_signing_lifetime_ms >= 0);

-- A delegation target can issue an ID-JAG with a lifetime independent of
-- the access token lifetime.
CREATE FUNCTION client_signing_lifetime_ms(access_ms BIGINT, delegation JSONB)
RETURNS BIGINT LANGUAGE sql IMMUTABLE AS $$
    SELECT GREATEST(access_ms, max((target ->> 'max_lifetime_ms')::BIGINT))
      FROM jsonb_array_elements(delegation -> 'id_jag_targets') AS target
$$;

-- Recover the retention floor from every durable source on upgrade. A new
-- database gets the defaults when the migrator binds the issuer.
UPDATE instance
   SET key_revision = CASE WHEN EXISTS (SELECT FROM signing_key) THEN 1 ELSE 0 END,
       client_revision = CASE WHEN EXISTS (SELECT FROM client) THEN 1 ELSE 0 END,
       max_signing_lifetime_ms = GREATEST(
           0,
           (SELECT max(retire_at - deactivated_at) FROM signing_key),
           (SELECT max(expires_at - issued_at) FROM grant_token),
           (SELECT max(client_signing_lifetime_ms(access_token_lifetime_ms, delegation_policy_json))
              FROM client)
       );

-- Include bootstrap and reconciliation in the same transaction as the policy
-- change. ON CONFLICT DO NOTHING leaves the revision unchanged.
CREATE FUNCTION publish_client_change() RETURNS TRIGGER AS $$
DECLARE
    lifetime_ms BIGINT;
BEGIN
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        lifetime_ms := client_signing_lifetime_ms(NEW.access_token_lifetime_ms, NEW.delegation_policy_json);
    END IF;
    UPDATE instance
       SET client_revision = client_revision + 1,
           max_signing_lifetime_ms = GREATEST(max_signing_lifetime_ms, lifetime_ms)
     WHERE id = 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'missing issuer binding';
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER client_publication
    AFTER INSERT OR UPDATE OR DELETE ON client
    FOR EACH ROW EXECUTE FUNCTION publish_client_change();

CREATE TRIGGER client_truncation
    AFTER TRUNCATE ON client
    FOR EACH STATEMENT EXECUTE FUNCTION publish_client_change();

-- A canonical single-key set fits in 4096 bytes even with ML-DSA-87 and
-- a 64-byte identifier. Only published keys enter the ordered read index.
ALTER TABLE signing_key
    ADD CONSTRAINT signing_key_size CHECK (
        octet_length(kid) <= 64 AND octet_length(public_jwk) <= 4096
    ),
    ADD CONSTRAINT signing_key_timestamps CHECK (
        (status = 'retired') = (retired_at IS NOT NULL)
        AND (deactivated_at IS NULL) = (retire_at IS NULL)
        AND (activated_at IS NULL OR activated_at >= created_at)
        AND (deactivated_at IS NULL OR
            (activated_at IS NOT NULL AND deactivated_at >= activated_at
             AND retire_at >= deactivated_at))
        AND CASE status
            WHEN 'staged' THEN activated_at IS NULL
            WHEN 'active' THEN activated_at IS NOT NULL AND deactivated_at IS NULL
            WHEN 'verify_only' THEN deactivated_at IS NOT NULL
            WHEN 'retired' THEN retired_at >= created_at
                AND (activated_at IS NULL OR (retire_at IS NOT NULL AND retired_at >= retire_at))
        END
    );

CREATE UNIQUE INDEX signing_key_active ON signing_key (status) WHERE status = 'active';
CREATE INDEX signing_key_published
    ON signing_key ((status = 'active') DESC, kid COLLATE "C") WHERE status <> 'retired';

-- Keep the primary key as a permanent reservation of the identifier.
CREATE FUNCTION guard_signing_key_transition() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP <> 'UPDATE' OR OLD.status = 'retired'
        OR (OLD.kid, OLD.algorithm, OLD.public_jwk, OLD.created_at)
            IS DISTINCT FROM (NEW.kid, NEW.algorithm, NEW.public_jwk, NEW.created_at)
        OR (OLD.activated_at IS NOT NULL AND OLD.activated_at IS DISTINCT FROM NEW.activated_at)
        OR (OLD.retire_at IS NOT NULL AND (OLD.deactivated_at, OLD.retire_at)
            IS DISTINCT FROM (NEW.deactivated_at, NEW.retire_at))
        OR (OLD.status = 'staged' AND NEW.status NOT IN ('active', 'retired'))
        OR (OLD.status = 'active' AND NEW.status <> 'verify_only')
        OR (OLD.status = 'verify_only' AND
            (NEW.status <> 'retired' OR OLD.retire_at > EXTRACT(EPOCH FROM clock_timestamp()) * 1000))
    THEN
        RAISE EXCEPTION 'invalid signing key transition';
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER signing_key_transition
    BEFORE UPDATE OR DELETE ON signing_key
    FOR EACH ROW EXECUTE FUNCTION guard_signing_key_transition();

CREATE TRIGGER signing_key_truncation
    BEFORE TRUNCATE ON signing_key
    FOR EACH STATEMENT EXECUTE FUNCTION guard_signing_key_transition();
