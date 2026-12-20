-- Expand signing_key.algorithm CHECK constraint to admit ES384 and RFC 9964
-- ML-DSA parameter sets alongside ES256 and Ed25519.

ALTER TABLE signing_key
    DROP CONSTRAINT IF EXISTS signing_key_algorithm_check;

ALTER TABLE signing_key
    ADD CONSTRAINT signing_key_algorithm_check
    CHECK (algorithm IN ('ES256', 'Ed25519', 'ES384', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'));
