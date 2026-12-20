//! PostgreSQL implementations of [`carozo::PrincipalLookup`],
//! [`carozo::CredentialStore`], [`carozo::TotpStore`],
//! [`carozo::PasskeyStore`], and [`carozo::PrincipalAdmin`].
//!
//! # Security Invariant
//!
//! Keeps identity rows (`principal`), Argon2id verifiers (`credential`), TOTP
//! factors (`principal_totp`), recovery-code digests
//! (`principal_recovery_code`), and passkeys (`principal_passkey`) in separate
//! tables. Administrative inspection via [`TotpStore::totp_summary`] queries
//! `principal_totp.algorithm` and recovery-code count without selecting
//! `secret_bytes`. Registration commits identity and credential rows inside
//! one transaction using the caller-supplied timestamp without reading an
//! ambient host clock.

use carozo::{
    Creation, CredentialStore, CredentialVerifier, Deletion, EmailClaim, MAX_LIST_LIMIT,
    PasskeyAlgorithm, PasskeyCredential, PasskeyCredentialId, PasskeyStore, PortFuture, Principal,
    PrincipalAdmin, PrincipalId, PrincipalLookup, PrincipalName, PrincipalProfile,
    PrincipalPutOutcome, RecoveryCodeHash, RecoveryCodeOutcome, SignCountOutcome, Timestamp,
    TotpFactor, TotpFactorSummary, TotpHash, TotpSecret, TotpStepOutcome, TotpStore,
    TotpStoreOutcome, Unavailable, parse_cose_key,
};
use sqlx::Row as _;
use zeroize::Zeroizing;

use super::{PostgresStore, StoreError, row_decode_error, sanitize_sqlx_error};

/// Capability name reported on read-only principal lookup failures.
const LOOKUP_CAPABILITY: &str = "principal_lookup";

/// Capability name reported on credential verifier lookup failures.
const CREDENTIAL_CAPABILITY: &str = "credential_store";

/// Capability name reported on TOTP store failures.
const TOTP_CAPABILITY: &str = "totp_store";

/// Capability name reported on passkey store failures.
const PASSKEY_CAPABILITY: &str = "passkey_store";

/// Capability name reported on administrative principal lifecycle failures.
const ADMIN_CAPABILITY: &str = "principal_admin";

/// PostgreSQL SQLSTATE code for a `unique_violation`.
const UNIQUE_VIOLATION: &str = "23505";

/// Maximum retry attempts when a concurrent `put` inserts the same
/// `principal_id` between the row lock check and the insert statement.
const MAX_PUT_RETRIES: usize = 8;

/// Returns `Some(constraint_name)` when `error` is a PostgreSQL
/// `unique_violation` (`SQLSTATE 23505`).
fn unique_violation_constraint(error: &sqlx::Error) -> Option<Option<&str>> {
    match error {
        sqlx::Error::Database(db) if db.code().as_deref() == Some(UNIQUE_VIOLATION) => {
            Some(db.constraint())
        }
        _ => None,
    }
}

/// Reconstructs a validated [`Principal`] from one `principal` row.
fn decode_principal_row(
    row: &sqlx::postgres::PgRow,
    capability: &'static str,
) -> Result<Principal, Unavailable> {
    let raw_id: String = row.get("principal_id");
    let raw_name: String = row.get("principal_name");
    let display_name: Option<String> = row.get("display_name");
    let email: Option<String> = row.get("email");
    let email_verified: bool = row.get("email_verified");

    let id = PrincipalId::parse(&raw_id)
        .map_err(|_| row_decode_error("principal", "invalid_principal_id", capability))?;
    let name = PrincipalName::parse(&raw_name)
        .map_err(|_| row_decode_error("principal", "invalid_principal_name", capability))?;
    let email_claim = match email {
        None if email_verified => {
            return Err(row_decode_error("principal", "invalid_profile", capability));
        }
        None => None,
        Some(address) => Some(
            EmailClaim::new(&address, email_verified)
                .map_err(|_| row_decode_error("principal", "invalid_profile", capability))?,
        ),
    };
    let profile = PrincipalProfile::from_parts(display_name.as_deref(), email_claim)
        .map_err(|_| row_decode_error("principal", "invalid_profile", capability))?;
    Ok(Principal::new(id, name).with_profile(profile))
}

/// Reconstructs a validated [`PasskeyCredential`] from one `principal_passkey`
/// row.
fn decode_passkey_row(row: &sqlx::postgres::PgRow) -> Result<PasskeyCredential, Unavailable> {
    let raw_cred_id: Vec<u8> = row.get("credential_id");
    let raw_principal_id: String = row.get("principal_id");
    let algorithm_text: String = row.get("algorithm");
    let public_key_bytes: Vec<u8> = row.get("public_key_bytes");
    let raw_sign_count: i64 = row.get("sign_count");
    let created_at_ms: i64 = row.get("created_at_ms");
    let last_used_at_ms: Option<i64> = row.get("last_used_at_ms");
    let label: String = row.get("label");

    let credential_id = PasskeyCredentialId::from_bytes(raw_cred_id).ok_or_else(|| {
        row_decode_error(
            "principal_passkey",
            "invalid_credential_id",
            PASSKEY_CAPABILITY,
        )
    })?;
    let principal_id = PrincipalId::parse(&raw_principal_id).map_err(|_| {
        row_decode_error(
            "principal_passkey",
            "invalid_principal_id",
            PASSKEY_CAPABILITY,
        )
    })?;
    let algorithm = PasskeyAlgorithm::parse(&algorithm_text).ok_or_else(|| {
        row_decode_error(
            "principal_passkey",
            "invalid_passkey_algorithm",
            PASSKEY_CAPABILITY,
        )
    })?;
    let public_key = parse_cose_key(&public_key_bytes).map_err(|_| {
        row_decode_error(
            "principal_passkey",
            "invalid_cose_public_key",
            PASSKEY_CAPABILITY,
        )
    })?;
    if public_key.algorithm() != algorithm {
        return Err(row_decode_error(
            "principal_passkey",
            "passkey_algorithm_mismatch",
            PASSKEY_CAPABILITY,
        ));
    }
    let sign_count = u32::try_from(raw_sign_count).map_err(|_| {
        row_decode_error(
            "principal_passkey",
            "invalid_sign_count",
            PASSKEY_CAPABILITY,
        )
    })?;

    PasskeyCredential::new(
        credential_id,
        principal_id,
        public_key,
        sign_count,
        Timestamp::from_millis(created_at_ms),
        last_used_at_ms.map(Timestamp::from_millis),
        &label,
    )
    .ok_or_else(|| {
        row_decode_error(
            "principal_passkey",
            "invalid_passkey_credential",
            PASSKEY_CAPABILITY,
        )
    })
}

impl PostgresStore {
    /// Seeds startup-configured TOML principals and verifiers into PostgreSQL
    /// using `ON CONFLICT DO NOTHING`, preserving runtime-managed principals
    /// across restarts.
    pub async fn seed_principals(
        &self,
        records: &[(Principal, CredentialVerifier)],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let now_ms = now.as_millis();
        for (principal, verifier) in records {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|error| StoreError::Database {
                    message: sanitize_sqlx_error(&error),
                })?;
            let inserted = sqlx::query(
                "INSERT INTO principal \
                     (principal_id, principal_name, display_name, email, email_verified, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(principal.id().as_str())
            .bind(principal.name().as_str())
            .bind(principal.profile().display_name())
            .bind(principal.profile().email())
            .bind(principal.profile().email_verified())
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|error| StoreError::Database {
                message: sanitize_sqlx_error(&error),
            })?
            .rows_affected();

            if inserted == 1 {
                sqlx::query(
                    "INSERT INTO credential (principal_id, verifier, updated_at) \
                     VALUES ($1, $2, $3)",
                )
                .bind(principal.id().as_str())
                .bind(verifier.expose())
                .bind(now_ms)
                .execute(&mut *tx)
                .await
                .map_err(|error| StoreError::Database {
                    message: sanitize_sqlx_error(&error),
                })?;
            }
            tx.commit().await.map_err(|error| StoreError::Database {
                message: sanitize_sqlx_error(&error),
            })?;
        }
        Ok(())
    }
}

impl PrincipalLookup for PostgresStore {
    fn resolve(&self, name: PrincipalName) -> PortFuture<'_, Option<Principal>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT principal_id, principal_name, display_name, email, email_verified \
                   FROM principal \
                  WHERE principal_name = $1",
            )
            .bind(name.as_str())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(LOOKUP_CAPABILITY))?;
            match row {
                Some(row) => Ok(Some(decode_principal_row(&row, LOOKUP_CAPABILITY)?)),
                None => Ok(None),
            }
        })
    }

    fn find(&self, id: PrincipalId) -> PortFuture<'_, Option<Principal>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT principal_id, principal_name, display_name, email, email_verified \
                   FROM principal \
                  WHERE principal_id = $1",
            )
            .bind(id.as_str())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(LOOKUP_CAPABILITY))?;
            match row {
                Some(row) => Ok(Some(decode_principal_row(&row, LOOKUP_CAPABILITY)?)),
                None => Ok(None),
            }
        })
    }
}

impl CredentialStore for PostgresStore {
    fn verifier(&self, principal: PrincipalId) -> PortFuture<'_, Option<CredentialVerifier>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let raw: Option<String> =
                sqlx::query_scalar("SELECT verifier FROM credential WHERE principal_id = $1")
                    .bind(principal.as_str())
                    .fetch_optional(&pool)
                    .await
                    .map_err(|_| Unavailable::new(CREDENTIAL_CAPABILITY))?;
            match raw {
                Some(text) => {
                    let text = Zeroizing::new(text);
                    let parsed = CredentialVerifier::parse(&text).map_err(|_| {
                        row_decode_error(
                            "credential",
                            "invalid_credential_verifier",
                            CREDENTIAL_CAPABILITY,
                        )
                    })?;
                    Ok(Some(parsed))
                }
                None => Ok(None),
            }
        })
    }
}

impl PrincipalAdmin for PostgresStore {
    fn register(
        &self,
        principal: Principal,
        verifier: CredentialVerifier,
        now: Timestamp,
    ) -> PortFuture<'_, Creation> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let now_ms = now.as_millis();
            let mut tx = pool
                .begin()
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

            let inserted = sqlx::query(
                "INSERT INTO principal \
                     (principal_id, principal_name, display_name, email, email_verified, created_at) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(principal.id().as_str())
            .bind(principal.name().as_str())
            .bind(principal.profile().display_name())
            .bind(principal.profile().email())
            .bind(principal.profile().email_verified())
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?
            .rows_affected();

            if inserted == 0 {
                return Ok(Creation::Duplicate);
            }

            sqlx::query(
                "INSERT INTO credential (principal_id, verifier, updated_at) \
                 VALUES ($1, $2, $3)",
            )
            .bind(principal.id().as_str())
            .bind(verifier.expose())
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

            tx.commit()
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
            Ok(Creation::Created)
        })
    }

    fn put(
        &self,
        principal: Principal,
        verifier: Option<CredentialVerifier>,
        now: Timestamp,
    ) -> PortFuture<'_, PrincipalPutOutcome> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let now_ms = now.as_millis();

            for _ in 0..MAX_PUT_RETRIES {
                let mut tx = pool
                    .begin()
                    .await
                    .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

                let existing: Option<(i32,)> =
                    sqlx::query_as("SELECT 1 FROM principal WHERE principal_id = $1 FOR UPDATE")
                        .bind(principal.id().as_str())
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

                if existing.is_some() {
                    let update_result = sqlx::query(
                        "UPDATE principal \
                            SET principal_name = $2, \
                                display_name = $3, \
                                email = $4, \
                                email_verified = $5 \
                          WHERE principal_id = $1",
                    )
                    .bind(principal.id().as_str())
                    .bind(principal.name().as_str())
                    .bind(principal.profile().display_name())
                    .bind(principal.profile().email())
                    .bind(principal.profile().email_verified())
                    .execute(&mut *tx)
                    .await;

                    if let Err(error) = update_result {
                        drop(tx);
                        if unique_violation_constraint(&error).is_some() {
                            return Ok(PrincipalPutOutcome::NameConflict);
                        }
                        return Err(Unavailable::new(ADMIN_CAPABILITY));
                    }

                    if let Some(ref next_verifier) = verifier {
                        sqlx::query(
                            "INSERT INTO credential (principal_id, verifier, updated_at) \
                             VALUES ($1, $2, $3) \
                             ON CONFLICT (principal_id) DO UPDATE SET \
                                 verifier = EXCLUDED.verifier, \
                                 updated_at = EXCLUDED.updated_at",
                        )
                        .bind(principal.id().as_str())
                        .bind(next_verifier.expose())
                        .bind(now_ms)
                        .execute(&mut *tx)
                        .await
                        .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
                    }

                    // Deliberately leaves `principal_totp`,
                    // `principal_recovery_code`, and `principal_passkey`
                    // untouched.
                    tx.commit()
                        .await
                        .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
                    return Ok(PrincipalPutOutcome::Updated);
                }

                let Some(ref initial_verifier) = verifier else {
                    return Ok(PrincipalPutOutcome::VerifierRequired);
                };

                let insert_result = sqlx::query(
                    "INSERT INTO principal \
                         (principal_id, principal_name, display_name, email, email_verified, created_at) \
                     VALUES ($1, $2, $3, $4, $5, $6)",
                )
                .bind(principal.id().as_str())
                .bind(principal.name().as_str())
                .bind(principal.profile().display_name())
                .bind(principal.profile().email())
                .bind(principal.profile().email_verified())
                .bind(now_ms)
                .execute(&mut *tx)
                .await;

                match insert_result {
                    Ok(_) => {
                        sqlx::query(
                            "INSERT INTO credential (principal_id, verifier, updated_at) \
                             VALUES ($1, $2, $3)",
                        )
                        .bind(principal.id().as_str())
                        .bind(initial_verifier.expose())
                        .bind(now_ms)
                        .execute(&mut *tx)
                        .await
                        .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

                        tx.commit()
                            .await
                            .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
                        return Ok(PrincipalPutOutcome::Created);
                    }
                    Err(error) => {
                        drop(tx);
                        let Some(constraint) = unique_violation_constraint(&error) else {
                            return Err(Unavailable::new(ADMIN_CAPABILITY));
                        };
                        if constraint == Some("principal_pkey") {
                            continue;
                        }
                        // Check whether a concurrent caller inserted the same
                        // `principal_id` with the same `principal_name`; if
                        // `principal_id` now exists, retry on the update path
                        // instead of reporting a cross-principal name conflict.
                        let id_now_exists: Option<(i32,)> =
                            sqlx::query_as("SELECT 1 FROM principal WHERE principal_id = $1")
                                .bind(principal.id().as_str())
                                .fetch_optional(&pool)
                                .await
                                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;
                        if id_now_exists.is_some() {
                            continue;
                        }
                        return Ok(PrincipalPutOutcome::NameConflict);
                    }
                }
            }

            Err(Unavailable::new(ADMIN_CAPABILITY))
        })
    }

    fn delete(&self, id: PrincipalId) -> PortFuture<'_, Deletion> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let affected = sqlx::query("DELETE FROM principal WHERE principal_id = $1")
                .bind(id.as_str())
                .execute(&pool)
                .await
                .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?
                .rows_affected();
            if affected == 1 {
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }

    fn list(&self, after: Option<PrincipalId>, limit: u16) -> PortFuture<'_, Vec<Principal>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let bounded = i64::from(limit.clamp(1, MAX_LIST_LIMIT));
            let cursor = after.as_ref().map(PrincipalId::as_str);
            let rows = sqlx::query(
                "SELECT principal_id, principal_name, display_name, email, email_verified \
                   FROM principal \
                  WHERE ($1::text IS NULL OR principal_id > $1) \
                  ORDER BY principal_id ASC \
                  LIMIT $2",
            )
            .bind(cursor)
            .bind(bounded)
            .fetch_all(&pool)
            .await
            .map_err(|_| Unavailable::new(ADMIN_CAPABILITY))?;

            let mut principals = Vec::with_capacity(rows.len());
            for row in &rows {
                principals.push(decode_principal_row(row, ADMIN_CAPABILITY)?);
            }
            Ok(principals)
        })
    }
}

impl TotpStore for PostgresStore {
    fn set_totp(
        &self,
        principal: PrincipalId,
        factor: TotpFactor,
        recovery_codes: Vec<RecoveryCodeHash>,
    ) -> PortFuture<'_, TotpStoreOutcome> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let mut tx = pool
                .begin()
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;

            let exists: Option<(i32,)> =
                sqlx::query_as("SELECT 1 FROM principal WHERE principal_id = $1 FOR SHARE")
                    .bind(principal.as_str())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;
            if exists.is_none() {
                return Ok(TotpStoreOutcome::PrincipalUnknown);
            }

            sqlx::query(
                "INSERT INTO principal_totp \
                     (principal_id, algorithm, secret_bytes, last_used_step, created_at_ms) \
                 VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT (principal_id) DO UPDATE SET \
                     algorithm = EXCLUDED.algorithm, \
                     secret_bytes = EXCLUDED.secret_bytes, \
                     last_used_step = EXCLUDED.last_used_step, \
                     created_at_ms = EXCLUDED.created_at_ms",
            )
            .bind(principal.as_str())
            .bind(factor.algorithm().as_str())
            .bind(factor.secret().expose())
            .bind(factor.last_used_step())
            .bind(factor.created_at().as_millis())
            .execute(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;

            sqlx::query("DELETE FROM principal_recovery_code WHERE principal_id = $1")
                .bind(principal.as_str())
                .execute(&mut *tx)
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;

            if !recovery_codes.is_empty() {
                let code_hashes: Vec<&[u8]> = recovery_codes
                    .iter()
                    .map(|hash| hash.as_bytes().as_slice())
                    .collect();
                sqlx::query(
                    "INSERT INTO principal_recovery_code (principal_id, code_hash) \
                     SELECT $1, code_hash FROM UNNEST($2::bytea[]) AS t(code_hash) \
                     ON CONFLICT DO NOTHING",
                )
                .bind(principal.as_str())
                .bind(&code_hashes)
                .execute(&mut *tx)
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;
            }

            tx.commit()
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;
            Ok(TotpStoreOutcome::Stored)
        })
    }

    fn totp_factor(&self, principal: PrincipalId) -> PortFuture<'_, Option<TotpFactor>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT algorithm, secret_bytes, last_used_step, created_at_ms \
                   FROM principal_totp \
                  WHERE principal_id = $1",
            )
            .bind(principal.as_str())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(None);
            };
            let algorithm_text: String = row.get("algorithm");
            let mut secret_bytes = Zeroizing::new(row.get::<Vec<u8>, _>("secret_bytes"));
            let last_used_step: Option<i64> = row.get("last_used_step");
            let created_at_ms: i64 = row.get("created_at_ms");

            let algorithm = TotpHash::parse(&algorithm_text).ok_or_else(|| {
                row_decode_error("principal_totp", "invalid_totp_algorithm", TOTP_CAPABILITY)
            })?;
            if !(carozo_crypto::TOTP_MIN_SECRET_BYTES..=carozo_crypto::TOTP_MAX_SECRET_BYTES)
                .contains(&secret_bytes.len())
            {
                return Err(row_decode_error(
                    "principal_totp",
                    "invalid_totp_secret",
                    TOTP_CAPABILITY,
                ));
            }
            let secret =
                TotpSecret::from_bytes(core::mem::take(&mut *secret_bytes)).ok_or_else(|| {
                    row_decode_error("principal_totp", "invalid_totp_secret", TOTP_CAPABILITY)
                })?;
            Ok(Some(TotpFactor::new(
                algorithm,
                secret,
                last_used_step,
                Timestamp::from_millis(created_at_ms),
            )))
        })
    }

    fn totp_summary(&self, principal: PrincipalId) -> PortFuture<'_, Option<TotpFactorSummary>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT t.algorithm, \
                        (SELECT COUNT(*)::BIGINT \
                           FROM principal_recovery_code rc \
                          WHERE rc.principal_id = t.principal_id) AS recovery_count \
                   FROM principal_totp t \
                  WHERE t.principal_id = $1",
            )
            .bind(principal.as_str())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(None);
            };
            let algorithm_text: String = row.get("algorithm");
            let recovery_count: i64 = row.get("recovery_count");
            let algorithm = TotpHash::parse(&algorithm_text).ok_or_else(|| {
                row_decode_error("principal_totp", "invalid_totp_algorithm", TOTP_CAPABILITY)
            })?;
            Ok(Some(TotpFactorSummary {
                algorithm,
                recovery_codes_remaining: u32::try_from(recovery_count).unwrap_or(u32::MAX),
            }))
        })
    }

    fn consume_totp_step(
        &self,
        principal: PrincipalId,
        step: i64,
    ) -> PortFuture<'_, TotpStepOutcome> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let mut tx = pool
                .begin()
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;

            let row = sqlx::query(
                "SELECT last_used_step \
                   FROM principal_totp \
                  WHERE principal_id = $1 \
                    FOR UPDATE",
            )
            .bind(principal.as_str())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(TotpStepOutcome::Unknown);
            };
            let last_used_step: Option<i64> = row.get("last_used_step");
            if last_used_step.is_some_and(|last| step <= last) {
                return Ok(TotpStepOutcome::Replayed);
            }

            sqlx::query("UPDATE principal_totp SET last_used_step = $2 WHERE principal_id = $1")
                .bind(principal.as_str())
                .bind(step)
                .execute(&mut *tx)
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;

            tx.commit()
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;
            Ok(TotpStepOutcome::Accepted)
        })
    }

    fn has_recovery_code(
        &self,
        principal: PrincipalId,
        hash: RecoveryCodeHash,
    ) -> PortFuture<'_, bool> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let present: bool = sqlx::query_scalar(
                "SELECT EXISTS( \
                    SELECT 1 FROM principal_recovery_code \
                     WHERE principal_id = $1 AND code_hash = $2 \
                 )",
            )
            .bind(principal.as_str())
            .bind(hash.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;
            Ok(present)
        })
    }

    fn consume_recovery_code(
        &self,
        principal: PrincipalId,
        hash: RecoveryCodeHash,
    ) -> PortFuture<'_, RecoveryCodeOutcome> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let affected = sqlx::query(
                "DELETE FROM principal_recovery_code \
                  WHERE principal_id = $1 AND code_hash = $2",
            )
            .bind(principal.as_str())
            .bind(hash.as_bytes().as_slice())
            .execute(&pool)
            .await
            .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?
            .rows_affected();
            if affected == 1 {
                Ok(RecoveryCodeOutcome::Consumed)
            } else {
                Ok(RecoveryCodeOutcome::Unknown)
            }
        })
    }

    fn recovery_code_count(&self, principal: PrincipalId) -> PortFuture<'_, u32> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM principal_recovery_code WHERE principal_id = $1",
            )
            .bind(principal.as_str())
            .fetch_one(&pool)
            .await
            .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;
            Ok(u32::try_from(count).unwrap_or(u32::MAX))
        })
    }

    fn delete_totp(&self, principal: PrincipalId) -> PortFuture<'_, Deletion> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let mut tx = pool
                .begin()
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;

            sqlx::query("DELETE FROM principal_recovery_code WHERE principal_id = $1")
                .bind(principal.as_str())
                .execute(&mut *tx)
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;

            let affected = sqlx::query("DELETE FROM principal_totp WHERE principal_id = $1")
                .bind(principal.as_str())
                .execute(&mut *tx)
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?
                .rows_affected();

            tx.commit()
                .await
                .map_err(|_| Unavailable::new(TOTP_CAPABILITY))?;
            if affected == 1 {
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }
}

/// Maximum number of passkey credentials registered for one principal.
const MAX_PASSKEYS_PER_PRINCIPAL: i64 = 32;

impl PasskeyStore for PostgresStore {
    fn register_passkey(&self, credential: PasskeyCredential) -> PortFuture<'_, Creation> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let public_key_bytes = credential.public_key().encode_cose();
            let mut tx = pool
                .begin()
                .await
                .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;

            let principal_exists: Option<(i32,)> =
                sqlx::query_as("SELECT 1 FROM principal WHERE principal_id = $1 FOR UPDATE")
                    .bind(credential.principal_id().as_str())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;
            if principal_exists.is_none() {
                return Err(Unavailable::new(PASSKEY_CAPABILITY));
            }

            let duplicate: Option<(i32,)> =
                sqlx::query_as("SELECT 1 FROM principal_passkey WHERE credential_id = $1")
                    .bind(credential.credential_id().as_bytes())
                    .fetch_optional(&mut *tx)
                    .await
                    .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;
            if duplicate.is_some() {
                return Ok(Creation::Duplicate);
            }

            let count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM principal_passkey WHERE principal_id = $1",
            )
            .bind(credential.principal_id().as_str())
            .fetch_one(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;
            if count >= MAX_PASSKEYS_PER_PRINCIPAL {
                return Err(Unavailable::new(PASSKEY_CAPABILITY));
            }

            let affected = sqlx::query(
                "INSERT INTO principal_passkey \
                     (credential_id, principal_id, algorithm, public_key_bytes, \
                      sign_count, created_at_ms, last_used_at_ms, label) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                 ON CONFLICT (credential_id) DO NOTHING",
            )
            .bind(credential.credential_id().as_bytes())
            .bind(credential.principal_id().as_str())
            .bind(credential.algorithm().as_str())
            .bind(public_key_bytes.as_slice())
            .bind(i64::from(credential.sign_count()))
            .bind(credential.created_at().as_millis())
            .bind(credential.last_used_at().map(Timestamp::as_millis))
            .bind(credential.label())
            .execute(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?
            .rows_affected();

            tx.commit()
                .await
                .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;

            if affected == 1 {
                Ok(Creation::Created)
            } else {
                Ok(Creation::Duplicate)
            }
        })
    }

    fn find_passkey(
        &self,
        credential_id: PasskeyCredentialId,
    ) -> PortFuture<'_, Option<PasskeyCredential>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let row = sqlx::query(
                "SELECT credential_id, principal_id, algorithm, public_key_bytes, \
                        sign_count, created_at_ms, last_used_at_ms, label \
                   FROM principal_passkey \
                  WHERE credential_id = $1",
            )
            .bind(credential_id.as_bytes())
            .fetch_optional(&pool)
            .await
            .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;

            match row {
                Some(row) => Ok(Some(decode_passkey_row(&row)?)),
                None => Ok(None),
            }
        })
    }

    fn list_passkeys(&self, principal: PrincipalId) -> PortFuture<'_, Vec<PasskeyCredential>> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let rows = sqlx::query(
                "SELECT credential_id, principal_id, algorithm, public_key_bytes, \
                        sign_count, created_at_ms, last_used_at_ms, label \
                   FROM principal_passkey \
                  WHERE principal_id = $1 \
                  ORDER BY created_at_ms ASC, credential_id ASC \
                  LIMIT 32",
            )
            .bind(principal.as_str())
            .fetch_all(&pool)
            .await
            .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;

            let mut credentials = Vec::with_capacity(rows.len());
            for row in &rows {
                credentials.push(decode_passkey_row(row)?);
            }
            Ok(credentials)
        })
    }

    fn update_passkey_sign_count(
        &self,
        credential_id: PasskeyCredentialId,
        new_sign_count: u32,
        used_at: Timestamp,
    ) -> PortFuture<'_, SignCountOutcome> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let mut tx = pool
                .begin()
                .await
                .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;

            let row = sqlx::query(
                "SELECT sign_count \
                   FROM principal_passkey \
                  WHERE credential_id = $1 \
                    FOR UPDATE",
            )
            .bind(credential_id.as_bytes())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;

            let Some(row) = row else {
                return Ok(SignCountOutcome::Unknown);
            };
            let stored_raw: i64 = row.get("sign_count");
            let stored = u32::try_from(stored_raw).map_err(|_| {
                row_decode_error(
                    "principal_passkey",
                    "invalid_sign_count",
                    PASSKEY_CAPABILITY,
                )
            })?;
            let progressed = (stored == 0 && new_sign_count == 0) || new_sign_count > stored;
            if !progressed {
                return Ok(SignCountOutcome::Cloned);
            }

            sqlx::query(
                "UPDATE principal_passkey \
                    SET sign_count = $2, last_used_at_ms = $3 \
                  WHERE credential_id = $1",
            )
            .bind(credential_id.as_bytes())
            .bind(i64::from(new_sign_count))
            .bind(used_at.as_millis())
            .execute(&mut *tx)
            .await
            .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;

            tx.commit()
                .await
                .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?;
            Ok(SignCountOutcome::Updated)
        })
    }

    fn delete_passkey(
        &self,
        principal: PrincipalId,
        credential_id: PasskeyCredentialId,
    ) -> PortFuture<'_, Deletion> {
        let pool = self.pool.clone();
        Box::pin(async move {
            let affected = sqlx::query(
                "DELETE FROM principal_passkey \
                  WHERE principal_id = $1 AND credential_id = $2",
            )
            .bind(principal.as_str())
            .bind(credential_id.as_bytes())
            .execute(&pool)
            .await
            .map_err(|_| Unavailable::new(PASSKEY_CAPABILITY))?
            .rows_affected();

            if affected == 1 {
                Ok(Deletion::Deleted)
            } else {
                Ok(Deletion::Unknown)
            }
        })
    }
}
