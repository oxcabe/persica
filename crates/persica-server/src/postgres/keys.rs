//! Durable publication of signing keys and client policy revisions.
//!
//! The issuer row serializes all writers, including concurrent cold starts.
//! Only public material enters PostgreSQL. Retired identifiers remain reserved
//! by the primary key and never enter a published snapshot.

use core::fmt;

use carozo::{KeyEntry, KeyId, KeyRing, KeyStatus, Lifetime, PublicKey, PublicKeySet, Timestamp};
use sqlx::Row as _;
use sqlx::postgres::{PgConnection, PgRow};

use super::{EXPECTED_SCHEMA_VERSION, PostgresStore};
use crate::keys::MAX_PUBLISHED_KEYS;

/// Revisions from one snapshot of the writable database for this issuer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicationRevisions {
    /// Revision of the signing ring. Zero identifies an uninitialized ring.
    pub keys: i64,
    /// Revision of the committed client registry, including bootstrap changes.
    pub clients: i64,
}

/// A publication failure that never exposes database errors or key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeySyncError {
    /// Another writer has committed a newer signing ring.
    Conflict,
    /// The proposed active key has no prior publication.
    NotStaged,
    /// The publication violates the size, key, or lifecycle invariants.
    InvalidPublication,
    /// A signing key must remain published until its retention deadline.
    RetentionNotElapsed {
        /// Identifier of the key that must remain published.
        kid: String,
        /// Earliest instant when the key can retire.
        retire_at: Timestamp,
    },
    /// A retired key identifier cannot reenter publication.
    KeyAlreadyRetired {
        /// Identifier that the database reserves permanently.
        kid: String,
    },
    /// A verification key cannot resume signing.
    CannotReactivateVerifyOnly {
        /// Identifier of the deactivated key.
        kid: String,
    },
    /// A key identifier cannot change its public material or algorithm.
    KeyMaterialMismatch {
        /// Identifier of the key with inconsistent public material.
        kid: String,
    },
    /// PostgreSQL could not verify the issuer binding or complete the operation.
    Database(String),
}

impl fmt::Display for KeySyncError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict => formatter.write_str("the signing key revision has changed"),
            Self::NotStaged => formatter.write_str("stage the signing key before promotion"),
            Self::InvalidPublication => formatter.write_str("invalid signing key publication"),
            Self::RetentionNotElapsed { kid, retire_at } => write!(
                formatter,
                "cannot retire signing key {kid} before retention deadline {} ms",
                retire_at.as_millis()
            ),
            Self::KeyAlreadyRetired { kid } => write!(
                formatter,
                "cannot reactivate or republish retired signing key {kid}"
            ),
            Self::CannotReactivateVerifyOnly { kid } => {
                write!(formatter, "cannot reactivate verify-only signing key {kid}")
            }
            Self::KeyMaterialMismatch { kid } => write!(
                formatter,
                "signing key {kid} public material does not match stored metadata"
            ),
            Self::Database(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for KeySyncError {}

impl From<sqlx::Error> for KeySyncError {
    fn from(_: sqlx::Error) -> Self {
        Self::Database("signing key store unavailable".to_owned())
    }
}

impl PostgresStore {
    /// Checks both publications in one statement on the writable primary.
    ///
    /// # Errors
    ///
    /// Refuses a missing or changed issuer binding, a read-only transaction,
    /// a standby, or a failed query. This check bypasses the readiness cache.
    pub async fn publication_revisions(&self) -> Result<PublicationRevisions, KeySyncError> {
        let (keys, clients) = sqlx::query_as(
            "SELECT key_revision, client_revision FROM instance \
              WHERE id = 1 AND issuer = $1 AND schema_version = $2 \
                AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean",
        )
        .bind(self.issuer.as_str())
        .bind(EXPECTED_SCHEMA_VERSION)
        .fetch_one(&self.pool)
        .await?;
        Ok(PublicationRevisions { keys, clients })
    }

    /// Admits a token request after sampling its issuance time. The shared
    /// lock waits for any publisher that already holds the issuer row for
    /// update. The accompanying lifetime bounds the client policy this
    /// request may use even if the registry changes during token issuance.
    ///
    /// # Errors
    ///
    /// Refuses an uninitialized ring, a changed binding, an unavailable
    /// primary, or a lock timeout.
    pub async fn signing_revisions(
        &self,
    ) -> Result<(PublicationRevisions, Lifetime), KeySyncError> {
        let (keys, clients, floor): (i64, i64, i64) = sqlx::query_as(
            "SELECT key_revision, client_revision, max_signing_lifetime_ms FROM instance \
              WHERE id = 1 AND issuer = $1 AND schema_version = $2 AND key_revision > 0 \
                AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean \
              FOR KEY SHARE",
        )
        .bind(self.issuer.as_str())
        .bind(EXPECTED_SCHEMA_VERSION)
        .fetch_one(&self.pool)
        .await?;
        let floor = u64::try_from(floor).map_err(|_| KeySyncError::InvalidPublication)?;
        Ok((
            PublicationRevisions { keys, clients },
            Lifetime::from_millis(floor),
        ))
    }

    /// Reads the public ring and its revision from the same database snapshot.
    ///
    /// # Errors
    ///
    /// Refuses an empty, oversized, or inconsistent publication and any
    /// database that cannot serve an authoritative read for this issuer.
    pub async fn signing_keys(&self) -> Result<(i64, KeyRing), KeySyncError> {
        let mut connection = self.pool.acquire().await?;
        self.read_signing_keys(&mut connection).await
    }

    /// Raises the shared retention floor before this replica can issue tokens.
    /// A restart with shorter lifetimes cannot lower the floor.
    ///
    /// # Errors
    ///
    /// Refuses an unrepresentable lifetime or a failed issuer-bound write.
    pub async fn record_signing_lifetime(&self, lifetime: Lifetime) -> Result<(), KeySyncError> {
        sqlx::query(
            "UPDATE instance SET max_signing_lifetime_ms = GREATEST(max_signing_lifetime_ms, $3) \
              WHERE id = 1 AND issuer = $1 AND schema_version = $2 RETURNING id",
        )
        .bind(self.issuer.as_str())
        .bind(EXPECTED_SCHEMA_VERSION)
        .bind(lifetime_ms(lifetime)?)
        .fetch_one(&self.pool)
        .await?;
        Ok(())
    }

    /// Replaces the public ring only at the expected revision. Revision zero
    /// bootstraps the active key and stages every other key. Later promotions
    /// require a staged key and retain the previous signer for verification.
    ///
    /// The database clock and the longest recorded lifetime determine each
    /// retirement deadline. The returned ring includes the committed timestamps.
    ///
    /// # Errors
    ///
    /// Returns [`KeySyncError::Conflict`] for a stale writer. Invalid transitions,
    /// malformed rows, or database failures abort the whole publication.
    pub async fn sync_signing_keys(
        &self,
        expected: i64,
        active: &KeyId,
        keys: &PublicKeySet,
        max_token_lifetime: Lifetime,
    ) -> Result<(i64, KeyRing), KeySyncError> {
        if keys.keys().len() > MAX_PUBLISHED_KEYS
            || !keys.keys().iter().any(|key| key.key_id() == active)
        {
            return Err(KeySyncError::InvalidPublication);
        }

        let mut tx = self.pool.begin().await?;
        let (revision, floor): (i64, i64) = sqlx::query_as(
            "SELECT key_revision, max_signing_lifetime_ms FROM instance \
              WHERE id = 1 AND issuer = $1 AND schema_version = $2 FOR UPDATE",
        )
        .bind(self.issuer.as_str())
        .bind(EXPECTED_SCHEMA_VERSION)
        .fetch_one(&mut *tx)
        .await?;
        if revision != expected {
            return Err(KeySyncError::Conflict);
        }

        let current = if revision == 0 {
            if sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT FROM signing_key)")
                .fetch_one(&mut *tx)
                .await?
            {
                return Err(KeySyncError::InvalidPublication);
            }
            None
        } else {
            Some(self.read_signing_keys(&mut tx).await?.1)
        };
        // Sample time after any lock wait, before changing the active key.
        let now: i64 = sqlx::query_scalar(
            "SELECT floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint",
        )
        .fetch_one(&mut *tx)
        .await?;
        let lifetime = floor.max(lifetime_ms(max_token_lifetime)?);
        let deadline = now
            .checked_add(lifetime)
            .ok_or(KeySyncError::InvalidPublication)?;
        publish(&mut tx, current.as_ref(), active, keys, now, deadline).await?;
        sqlx::query(
            "UPDATE instance SET key_revision = key_revision + 1, max_signing_lifetime_ms = $1 \
              WHERE id = 1",
        )
        .bind(lifetime)
        .execute(&mut *tx)
        .await?;
        let published = self.read_signing_keys(&mut tx).await?;
        tx.commit().await?;
        Ok(published)
    }

    async fn read_signing_keys(
        &self,
        conn: &mut PgConnection,
    ) -> Result<(i64, KeyRing), KeySyncError> {
        // Fetch one extra row to distinguish an oversized publication from a
        // full one. The partial index excludes the entire retirement history.
        let rows = sqlx::query(
            r#"SELECT key_revision, kid, algorithm, public_jwk, status, created_at,
                      activated_at, deactivated_at, retire_at
                 FROM instance CROSS JOIN signing_key
                WHERE id = 1 AND issuer = $1 AND schema_version = $2
                  AND NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean
                  AND status <> 'retired'
                ORDER BY (status = 'active') DESC, kid COLLATE "C" LIMIT $3"#,
        )
        .bind(self.issuer.as_str())
        .bind(EXPECTED_SCHEMA_VERSION)
        .bind(MAX_PUBLISHED_KEYS as i64 + 1)
        .fetch_all(conn)
        .await?;
        let first = rows.first().ok_or(KeySyncError::InvalidPublication)?;
        let revision: i64 = first.try_get("key_revision")?;
        if revision <= 0 || rows.len() > MAX_PUBLISHED_KEYS {
            return Err(KeySyncError::InvalidPublication);
        }
        let entries = rows
            .iter()
            .map(decode_entry)
            .collect::<Result<Vec<_>, _>>()?;
        if entries
            .iter()
            .filter(|entry| matches!(entry.status(), KeyStatus::Active { .. }))
            .count()
            != 1
        {
            return Err(KeySyncError::InvalidPublication);
        }
        let ring = KeyRing::new(entries).map_err(|_| KeySyncError::InvalidPublication)?;
        Ok((revision, ring))
    }
}

fn lifetime_ms(lifetime: Lifetime) -> Result<i64, KeySyncError> {
    i64::try_from(lifetime.as_millis()).map_err(|_| KeySyncError::InvalidPublication)
}

/// Accept exactly the canonical single-key set that the writer stores. This
/// comparison also rejects extra fields, duplicate members, and extra keys.
fn decode_key(kid: &str, algorithm: &str, jwks: &str) -> Result<PublicKey, KeySyncError> {
    let value: serde_json::Value =
        serde_json::from_str(jwks).map_err(|_| KeySyncError::InvalidPublication)?;
    let object = value["keys"][0]
        .as_object()
        .ok_or(KeySyncError::InvalidPublication)?;
    let key = PublicKey::from_jwk_object(object).map_err(|_| KeySyncError::InvalidPublication)?;
    if key.key_id().as_str() != kid
        || key.algorithm().name() != algorithm
        || PublicKeySet::single(key.clone()).to_jwks_json() != jwks
    {
        return Err(KeySyncError::InvalidPublication);
    }
    Ok(key)
}

fn decode_entry(row: &PgRow) -> Result<KeyEntry, KeySyncError> {
    let key = decode_key(
        row.try_get("kid")?,
        row.try_get("algorithm")?,
        row.try_get("public_jwk")?,
    )?;
    let status = match row.try_get::<&str, _>("status")? {
        "staged" => KeyStatus::Staged,
        "active" => KeyStatus::Active {
            activated_at: Timestamp::from_millis(row.try_get("activated_at")?),
        },
        "verify_only" => KeyStatus::VerifyOnly {
            deactivated_at: Timestamp::from_millis(row.try_get("deactivated_at")?),
            retire_at: Timestamp::from_millis(row.try_get("retire_at")?),
        },
        _ => return Err(KeySyncError::InvalidPublication),
    };
    Ok(KeyEntry::new(
        key,
        Timestamp::from_millis(row.try_get("created_at")?),
        status,
    ))
}

/// Demote the old signer before activating its replacement so the unique
/// index protects the single active slot throughout the transaction.
async fn publish(
    conn: &mut PgConnection,
    current: Option<&KeyRing>,
    active: &KeyId,
    keys: &PublicKeySet,
    now: i64,
    deadline: i64,
) -> Result<(), KeySyncError> {
    let existing = current.map_or(&[][..], KeyRing::entries);
    if current.is_some() && !existing.iter().any(|entry| entry.key_id() == active) {
        return Err(KeySyncError::NotStaged);
    }
    for entry in existing {
        let kid = entry.key_id();
        if let Some(key) = keys.keys().iter().find(|key| key.key_id() == kid) {
            if key != entry.key() {
                return Err(KeySyncError::KeyMaterialMismatch {
                    kid: kid.as_str().to_owned(),
                });
            }
            if matches!(entry.status(), KeyStatus::VerifyOnly { .. }) && kid == active {
                return Err(KeySyncError::CannotReactivateVerifyOnly {
                    kid: kid.as_str().to_owned(),
                });
            }
            if matches!(entry.status(), KeyStatus::Active { .. }) && kid != active {
                sqlx::query(
                    "UPDATE signing_key SET status = 'verify_only', deactivated_at = $1, retire_at = $2 \
                      WHERE kid = $3",
                )
                .bind(now)
                .bind(deadline)
                .bind(kid.as_str())
                .execute(&mut *conn)
                .await?;
            }
        } else {
            let blocked_until = match entry.status() {
                KeyStatus::Active { .. } => Some(Timestamp::from_millis(deadline)),
                KeyStatus::VerifyOnly { retire_at, .. } if now < retire_at.as_millis() => {
                    Some(retire_at)
                }
                _ => None,
            };
            if let Some(retire_at) = blocked_until {
                return Err(KeySyncError::RetentionNotElapsed {
                    kid: kid.as_str().to_owned(),
                    retire_at,
                });
            }
            sqlx::query(
                "UPDATE signing_key SET status = 'retired', retired_at = $1 WHERE kid = $2",
            )
            .bind(now)
            .bind(kid.as_str())
            .execute(&mut *conn)
            .await?;
        }
    }

    for key in keys.keys() {
        let kid = key.key_id();
        let is_active = kid == active;
        if let Some(entry) = existing.iter().find(|entry| entry.key_id() == kid) {
            if is_active && entry.status() == KeyStatus::Staged {
                sqlx::query(
                    "UPDATE signing_key SET status = 'active', activated_at = $1 WHERE kid = $2",
                )
                .bind(now)
                .bind(kid.as_str())
                .execute(&mut *conn)
                .await?;
            }
        } else {
            let inserted = sqlx::query(
                "INSERT INTO signing_key (kid, algorithm, public_jwk, status, created_at, activated_at) \
                 VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (kid) DO NOTHING",
            )
            .bind(kid.as_str())
            .bind(key.algorithm().name())
            .bind(PublicKeySet::single(key.clone()).to_jwks_json())
            .bind(if is_active { "active" } else { "staged" })
            .bind(now)
            .bind(is_active.then_some(now))
            .execute(&mut *conn)
            .await?;
            if inserted.rows_affected() != 1 {
                return Err(KeySyncError::KeyAlreadyRetired {
                    kid: kid.as_str().to_owned(),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use carozo::Algorithm;
    use carozo_crypto::{
        Ed25519SigningKey, Es256SigningKey, Es384SigningKey, MlDsaSigningKey, MlDsaVariant,
    };

    #[test]
    fn canonical_public_keys_round_trip_for_every_signing_algorithm() {
        let kid = KeyId::parse(&"k".repeat(64)).unwrap();
        let es256 = Es256SigningKey::from_scalar([1; 32]).unwrap().public_key();
        let es384 = Es384SigningKey::from_scalar([2; 48]).unwrap().public_key();
        let ed = Ed25519SigningKey::from_seed([3; 32]).public_key();
        let mut keys = vec![
            PublicKey::es256(kid.clone(), es256.coordinates().0, es256.coordinates().1).unwrap(),
            PublicKey::es384(kid.clone(), es384.coordinates().0, es384.coordinates().1).unwrap(),
            PublicKey::ed25519(kid.clone(), ed.as_bytes()).unwrap(),
        ];
        for (variant, algorithm) in [
            (MlDsaVariant::MlDsa44, Algorithm::MlDsa44),
            (MlDsaVariant::MlDsa65, Algorithm::MlDsa65),
            (MlDsaVariant::MlDsa87, Algorithm::MlDsa87),
        ] {
            let public = MlDsaSigningKey::from_seed(variant, [4; 32]).public_key();
            keys.push(PublicKey::ml_dsa(kid.clone(), algorithm, public.as_bytes()).unwrap());
        }
        for key in keys {
            let json = PublicKeySet::single(key.clone()).to_jwks_json();
            assert!(json.len() <= 4096);
            assert_eq!(
                decode_key(kid.as_str(), key.algorithm().name(), &json),
                Ok(key)
            );
        }
    }

    #[test]
    fn reject_noncanonical_or_inconsistent_public_rows_without_echoing_material() {
        let ed = Ed25519SigningKey::from_seed([3; 32]).public_key();
        let key = PublicKey::ed25519(KeyId::parse("k").unwrap(), ed.as_bytes()).unwrap();
        let json = PublicKeySet::single(key).to_jwks_json();
        for (kid, alg, input) in [
            ("other", "Ed25519", json.clone()),
            ("k", "ES256", json.clone()),
            ("k", "Ed25519", format!(" {json}")),
            (
                "k",
                "Ed25519",
                json.replace("\"kty\"", "\"d\":\"secret\",\"kty\""),
            ),
            (
                "k",
                "Ed25519",
                json.replace("\"kid\"", "\"kid\":\"k\",\"kid\""),
            ),
            ("k", "Ed25519", json.replace("]}", ",{}]}")),
        ] {
            assert_eq!(
                decode_key(kid, alg, &input),
                Err(KeySyncError::InvalidPublication)
            );
        }
    }
}
