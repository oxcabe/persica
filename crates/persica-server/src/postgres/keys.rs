//! PostgreSQL persistence for signing-key public lifecycle metadata.
//!
//! # Security Invariant
//!
//! Only public key identifiers, algorithms, public JWKs, and monotonic
//! lifecycle timestamps are stored in `signing_key`. Private key material
//! never enters PostgreSQL. Removing a key before its `retire_at` deadline
//! elapses is refused inside a row-locked transaction.

use core::fmt;
use std::collections::{HashMap, HashSet};

use carozo::{KeyId, Lifetime, PublicKeySet, Timestamp};
use sqlx::Row as _;

use super::{PostgresStore, sanitize_sqlx_error};

/// Why synchronizing the signing key ring with PostgreSQL was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeySyncError {
    /// Removing a previously active key before its retention deadline elapsed.
    RetentionNotElapsed {
        /// Key identifier that cannot yet be retired.
        kid: String,
        /// Earliest instant (Unix milliseconds) when retirement is permitted.
        retire_at: Timestamp,
    },
    /// Attempting to reactivate or republish a previously retired key identifier.
    KeyAlreadyRetired {
        /// Retired key identifier that cannot re-enter publication.
        kid: String,
    },
    /// Attempting to reactivate a key that already entered `verify_only`
    /// retention.
    CannotReactivateVerifyOnly {
        /// Key identifier that cannot return from `verify_only` to `active`.
        kid: String,
    },
    /// Attempting to reuse an existing key identifier with different public key
    /// material or a different algorithm.
    KeyMaterialMismatch {
        /// Key identifier whose public key material differed from stored metadata.
        kid: String,
    },
    /// Database error during synchronization (sanitized).
    Database(String),
}

impl fmt::Display for KeySyncError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeySyncError::RetentionNotElapsed { kid, retire_at } => write!(
                formatter,
                "cannot retire signing key {kid} before retention deadline {} ms",
                retire_at.as_millis()
            ),
            KeySyncError::KeyAlreadyRetired { kid } => write!(
                formatter,
                "cannot reactivate or republish retired signing key {kid}"
            ),
            KeySyncError::CannotReactivateVerifyOnly { kid } => {
                write!(formatter, "cannot reactivate verify-only signing key {kid}")
            }
            KeySyncError::KeyMaterialMismatch { kid } => write!(
                formatter,
                "signing key {kid} public material does not match previously stored metadata"
            ),
            KeySyncError::Database(message) => {
                write!(formatter, "signing_key sync failed: {message}")
            }
        }
    }
}

impl std::error::Error for KeySyncError {}

/// One locked row loaded from the `signing_key` table.
struct ExistingKeyRow {
    algorithm: String,
    public_jwk: String,
    status: String,
    retire_at: Option<i64>,
}

/// Pre-serialized incoming key metadata used across validation and upsert loops.
struct IncomingKey<'a> {
    kid: &'a str,
    algorithm: &'static str,
    public_jwk: String,
    is_active: bool,
}

/// Validates public-key immutability and monotonic lifecycle progression
/// (`staged -> active -> verify_only -> retired`) for one incoming key against
/// its stored database row.
fn validate_existing_key(
    kid: &str,
    alg: &str,
    public_jwk: &str,
    is_active: bool,
    stored: &ExistingKeyRow,
) -> Result<(), KeySyncError> {
    if stored.algorithm != alg || stored.public_jwk != public_jwk {
        return Err(KeySyncError::KeyMaterialMismatch {
            kid: kid.to_owned(),
        });
    }
    if stored.status == "retired" {
        return Err(KeySyncError::KeyAlreadyRetired {
            kid: kid.to_owned(),
        });
    }
    if stored.status == "verify_only" && is_active {
        return Err(KeySyncError::CannotReactivateVerifyOnly {
            kid: kid.to_owned(),
        });
    }
    Ok(())
}

impl PostgresStore {
    /// Synchronizes the live published key set and active key identifier with
    /// the `signing_key` table, enforcing monotonic retention deadlines across
    /// reloads and server restarts.
    ///
    /// # Security Invariant
    ///
    /// Executes under `SELECT ... FROM signing_key FOR UPDATE`. Any key
    /// previously marked `active` that disappears without passing through a
    /// `verify_only` retention window, or any `verify_only` key removed while
    /// `now < retire_at`, aborts the transaction with
    /// [`KeySyncError::RetentionNotElapsed`]. Keys follow the monotonic
    /// `staged -> active -> verify_only -> retired` lifecycle, so reactivating
    /// a `verify_only` key fails with
    /// [`KeySyncError::CannotReactivateVerifyOnly`] and republishing a
    /// `retired` key fails with [`KeySyncError::KeyAlreadyRetired`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`KeySyncError::RetentionNotElapsed`] on premature retirement,
    /// [`KeySyncError::CannotReactivateVerifyOnly`] on `verify_only`
    /// reactivation, [`KeySyncError::KeyAlreadyRetired`] on retired-key reuse,
    /// [`KeySyncError::KeyMaterialMismatch`] on changed public material, or
    /// [`KeySyncError::Database`] if PostgreSQL cannot commit the update.
    pub async fn sync_signing_keys(
        &self,
        active: &KeyId,
        keys: &PublicKeySet,
        now: Timestamp,
        max_token_lifetime: Lifetime,
    ) -> Result<(), KeySyncError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|error| KeySyncError::Database(sanitize_sqlx_error(&error)))?;

        // Lock the single-row `instance` anchor so simultaneous cold starts on
        // multiple stateless replicas serialize even when `signing_key` is empty.
        sqlx::query("SELECT 1 FROM instance WHERE id = 1 FOR UPDATE")
            .execute(&mut *tx)
            .await
            .map_err(|error| KeySyncError::Database(sanitize_sqlx_error(&error)))?;

        let existing_rows = sqlx::query(
            "SELECT kid, algorithm, public_jwk, status, retire_at \
               FROM signing_key \
                FOR UPDATE",
        )
        .fetch_all(&mut *tx)
        .await
        .map_err(|error| KeySyncError::Database(sanitize_sqlx_error(&error)))?;

        let existing: HashMap<String, ExistingKeyRow> = existing_rows
            .into_iter()
            .map(|row| {
                let kid: String = row.get("kid");
                let entry = ExistingKeyRow {
                    algorithm: row.get("algorithm"),
                    public_jwk: row.get("public_jwk"),
                    status: row.get("status"),
                    retire_at: row.get("retire_at"),
                };
                (kid, entry)
            })
            .collect();

        let incoming: Vec<IncomingKey<'_>> = keys
            .keys()
            .iter()
            .map(|key| IncomingKey {
                kid: key.key_id().as_str(),
                algorithm: key.algorithm().name(),
                public_jwk: PublicKeySet::single(key.clone()).to_jwks_json(),
                is_active: key.key_id() == active,
            })
            .collect();

        let present_kids: HashSet<&str> = incoming.iter().map(|key| key.kid).collect();
        let now_ms = now.as_millis();
        let next_retire_at = now
            .checked_add(max_token_lifetime)
            .map_or(i64::MAX, Timestamp::as_millis);

        // Enforce monotonic key lifecycle and public-key immutability across
        // full restarts before mutating any row.
        for key in &incoming {
            if let Some(stored) = existing.get(key.kid) {
                validate_existing_key(
                    key.kid,
                    key.algorithm,
                    &key.public_jwk,
                    key.is_active,
                    stored,
                )?;
            }
        }

        for (kid, stored) in &existing {
            if !present_kids.contains(kid.as_str()) {
                match stored.status.as_str() {
                    "active" => {
                        return Err(KeySyncError::RetentionNotElapsed {
                            kid: kid.clone(),
                            retire_at: Timestamp::from_millis(next_retire_at),
                        });
                    }
                    "verify_only" => {
                        let deadline = stored.retire_at.unwrap_or(next_retire_at);
                        if now_ms < deadline {
                            return Err(KeySyncError::RetentionNotElapsed {
                                kid: kid.clone(),
                                retire_at: Timestamp::from_millis(deadline),
                            });
                        }
                        sqlx::query(
                            "UPDATE signing_key \
                                SET status = 'retired', retired_at = $1 \
                              WHERE kid = $2",
                        )
                        .bind(now_ms)
                        .bind(kid)
                        .execute(&mut *tx)
                        .await
                        .map_err(|error| KeySyncError::Database(sanitize_sqlx_error(&error)))?;
                    }
                    "staged" => {
                        sqlx::query(
                            "UPDATE signing_key \
                                SET status = 'retired', retired_at = $1 \
                              WHERE kid = $2",
                        )
                        .bind(now_ms)
                        .bind(kid)
                        .execute(&mut *tx)
                        .await
                        .map_err(|error| KeySyncError::Database(sanitize_sqlx_error(&error)))?;
                    }
                    _ => {}
                }
            } else if stored.status == "active" && kid != active.as_str() {
                sqlx::query(
                    "UPDATE signing_key \
                        SET status = 'verify_only', deactivated_at = $1, retire_at = $2 \
                      WHERE kid = $3",
                )
                .bind(now_ms)
                .bind(next_retire_at)
                .bind(kid)
                .execute(&mut *tx)
                .await
                .map_err(|error| KeySyncError::Database(sanitize_sqlx_error(&error)))?;
            }
        }

        for key in &incoming {
            if existing.contains_key(key.kid) {
                if key.is_active {
                    sqlx::query(
                        "UPDATE signing_key \
                            SET algorithm = $1, public_jwk = $2, status = 'active', \
                                activated_at = COALESCE(activated_at, $3), \
                                deactivated_at = NULL, retire_at = NULL, retired_at = NULL \
                          WHERE kid = $4",
                    )
                    .bind(key.algorithm)
                    .bind(&key.public_jwk)
                    .bind(now_ms)
                    .bind(key.kid)
                    .execute(&mut *tx)
                    .await
                    .map_err(|error| KeySyncError::Database(sanitize_sqlx_error(&error)))?;
                }
            } else {
                let status = if key.is_active { "active" } else { "staged" };
                let activated_at = key.is_active.then_some(now_ms);
                sqlx::query(
                    "INSERT INTO signing_key \
                         (kid, algorithm, public_jwk, status, created_at, activated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(key.kid)
                .bind(key.algorithm)
                .bind(&key.public_jwk)
                .bind(status)
                .bind(now_ms)
                .bind(activated_at)
                .execute(&mut *tx)
                .await
                .map_err(|error| KeySyncError::Database(sanitize_sqlx_error(&error)))?;
            }
        }

        tx.commit()
            .await
            .map_err(|error| KeySyncError::Database(sanitize_sqlx_error(&error)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(status: &str) -> ExistingKeyRow {
        ExistingKeyRow {
            algorithm: String::from("ES256"),
            public_jwk: String::from("{\"keys\":[{\"kid\":\"k1\"}]}"),
            status: status.to_owned(),
            retire_at: None,
        }
    }

    #[test]
    fn verify_only_key_cannot_be_reactivated() {
        let stored = row("verify_only");
        assert_eq!(
            validate_existing_key("k1", "ES256", &stored.public_jwk, true, &stored),
            Err(KeySyncError::CannotReactivateVerifyOnly {
                kid: String::from("k1"),
            })
        );
        assert_eq!(
            validate_existing_key("k1", "ES256", &stored.public_jwk, false, &stored),
            Ok(())
        );
    }

    #[test]
    fn retired_key_and_material_mismatch_are_refused() {
        let retired = row("retired");
        assert_eq!(
            validate_existing_key("k1", "ES256", &retired.public_jwk, false, &retired),
            Err(KeySyncError::KeyAlreadyRetired {
                kid: String::from("k1"),
            })
        );
        let active = row("active");
        assert_eq!(
            validate_existing_key("k1", "EdDSA", &active.public_jwk, true, &active),
            Err(KeySyncError::KeyMaterialMismatch {
                kid: String::from("k1"),
            })
        );
        assert_eq!(
            validate_existing_key("k1", "ES256", &active.public_jwk, true, &active),
            Ok(())
        );
        let staged = row("staged");
        assert_eq!(
            validate_existing_key("k1", "ES256", &staged.public_jwk, true, &staged),
            Ok(())
        );
    }
}
