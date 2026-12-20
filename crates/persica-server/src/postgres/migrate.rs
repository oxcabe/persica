//! Embedded PostgreSQL migrations and startup schema verification.
//!
//! # Security Invariant
//!
//! `serve` never runs schema DDL. Operators invoke `persica migrate --config
//! <path>` explicitly, which applies all embedded SQL migrations idempotently
//! and binds the single-row `instance` table to `server.issuer`. Startup
//! refuses both unmigrated schemas and databases belonging to another issuer.

use std::borrow::Cow;
use std::collections::HashSet;

use carozo::Issuer;
use sqlx::SqlSafeStr as _;
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::postgres::PgPool;

use super::{StoreError, sanitize_sqlx_error};

/// Schema version expected once all embedded SQL migrations are applied.
pub const EXPECTED_SCHEMA_VERSION: i32 = 12;

/// Builds the embedded SQL migration set compiled into `persica-server`.
///
/// Using [`Migrator::with_migrations`] with [`include_str!`] embeds every
/// migration directly in the binary without enabling `sqlx` procedural macros.
#[must_use]
pub fn migrator() -> Migrator {
    Migrator::with_migrations(vec![
        Migration::new(
            1,
            Cow::Borrowed("initial"),
            MigrationType::Simple,
            include_str!("../../migrations/0001_initial.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            2,
            Cow::Borrowed("refresh_families"),
            MigrationType::Simple,
            include_str!("../../migrations/0002_refresh_families.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            3,
            Cow::Borrowed("openid_and_keys"),
            MigrationType::Simple,
            include_str!("../../migrations/0003_openid_and_keys.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            4,
            Cow::Borrowed("admin_and_audit"),
            MigrationType::Simple,
            include_str!("../../migrations/0004_admin_and_audit.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            5,
            Cow::Borrowed("mfa_and_passkeys"),
            MigrationType::Simple,
            include_str!("../../migrations/0005_mfa_and_passkeys.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            6,
            Cow::Borrowed("services_par_and_dpop"),
            MigrationType::Simple,
            include_str!("../../migrations/0006_services_par_and_dpop.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            7,
            Cow::Borrowed("client_invariants"),
            MigrationType::Simple,
            include_str!("../../migrations/0007_client_invariants.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            8,
            Cow::Borrowed("post_quantum_algorithms"),
            MigrationType::Simple,
            include_str!("../../migrations/0008_post_quantum_algorithms.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            9,
            Cow::Borrowed("acme_tls"),
            MigrationType::Simple,
            include_str!("../../migrations/0009_acme_tls.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            10,
            Cow::Borrowed("workloads_nhi"),
            MigrationType::Simple,
            include_str!("../../migrations/0010_workloads_nhi.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            11,
            Cow::Borrowed("mcp_agents"),
            MigrationType::Simple,
            include_str!("../../migrations/0011_mcp_agents.sql").into_sql_str(),
            false,
        ),
        Migration::new(
            12,
            Cow::Borrowed("hardening_indexes_and_scopes"),
            MigrationType::Simple,
            include_str!("../../migrations/0012_hardening_indexes_and_scopes.sql").into_sql_str(),
            false,
        ),
    ])
}

/// Summary returned by [`super::PostgresStore::migrate`].
///
/// # Security Invariant
///
/// This report contains only migration counts, the schema version, and the
/// public issuer identifier, never database URLs or credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationReport {
    /// Number of embedded migrations compiled into this binary.
    pub total_migrations: usize,
    /// Number of migrations that were not yet applied before this run.
    pub newly_applied: usize,
    /// The deployment issuer bound in the `instance` table.
    pub issuer: String,
    /// The recorded schema version in the `instance` table.
    pub schema_version: i32,
}

/// Applies all embedded migrations idempotently and binds `instance.issuer`.
pub(crate) async fn run(pool: &PgPool, issuer: &Issuer) -> Result<MigrationReport, StoreError> {
    // Refuse cross-issuer migrations before applying any DDL so a mismatched
    // deployment cannot alter another trust domain's schema.
    if let Some(stored_issuer) = existing_issuer(pool).await?
        && stored_issuer != issuer.as_str()
    {
        return Err(StoreError::IssuerMismatch {
            expected: issuer.as_str().to_owned(),
            found: stored_issuer,
        });
    }

    let embedded = migrator();
    let before = applied_versions(pool).await?;
    let total_migrations = embedded.migrations.len();
    let expected_versions: HashSet<i64> = embedded.iter().map(|m| m.version).collect();
    let newly_applied = expected_versions.difference(&before).count();

    embedded
        .run(pool)
        .await
        .map_err(|error| StoreError::Migrate {
            message: sanitize_migrate_error(&error),
        })?;

    let schema_version = i32::try_from(total_migrations).unwrap_or(i32::MAX);
    let mut tx = pool.begin().await.map_err(|error| StoreError::Migrate {
        message: sanitize_sqlx_error(&error),
    })?;

    sqlx::query(
        "INSERT INTO instance (id, issuer, schema_version) \
         VALUES (1, $1, $2) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(issuer.as_str())
    .bind(schema_version)
    .execute(&mut *tx)
    .await
    .map_err(|error| StoreError::Migrate {
        message: sanitize_sqlx_error(&error),
    })?;

    let (stored_issuer, stored_version): (String, i32) =
        sqlx::query_as("SELECT issuer, schema_version FROM instance WHERE id = 1 FOR UPDATE")
            .fetch_one(&mut *tx)
            .await
            .map_err(|error| StoreError::Migrate {
                message: sanitize_sqlx_error(&error),
            })?;

    if stored_issuer != issuer.as_str() {
        return Err(StoreError::IssuerMismatch {
            expected: issuer.as_str().to_owned(),
            found: stored_issuer,
        });
    }

    let final_version = stored_version.max(schema_version);
    if final_version > stored_version {
        sqlx::query("UPDATE instance SET schema_version = $1 WHERE id = 1")
            .bind(final_version)
            .execute(&mut *tx)
            .await
            .map_err(|error| StoreError::Migrate {
                message: sanitize_sqlx_error(&error),
            })?;
    }

    tx.commit().await.map_err(|error| StoreError::Migrate {
        message: sanitize_sqlx_error(&error),
    })?;

    Ok(MigrationReport {
        total_migrations,
        newly_applied,
        issuer: stored_issuer,
        schema_version: final_version,
    })
}

/// Verifies that all embedded migrations are applied and `instance.issuer`
/// matches `issuer`.
pub(crate) async fn verify_ready(pool: &PgPool, issuer: &Issuer) -> Result<(), StoreError> {
    let embedded = migrator();
    let applied = applied_versions(pool).await?;
    let pending = embedded
        .iter()
        .filter(|migration| !applied.contains(&migration.version))
        .count();
    if pending > 0 {
        return Err(StoreError::PendingMigrations { pending });
    }

    let row: Option<(String,)> = sqlx::query_as("SELECT issuer FROM instance WHERE id = 1")
        .fetch_optional(pool)
        .await
        .map_err(|error| StoreError::Database {
            message: sanitize_sqlx_error(&error),
        })?;

    let Some((stored_issuer,)) = row else {
        return Err(StoreError::PendingMigrations { pending: 1 });
    };

    if stored_issuer != issuer.as_str() {
        return Err(StoreError::IssuerMismatch {
            expected: issuer.as_str().to_owned(),
            found: stored_issuer,
        });
    }

    Ok(())
}

/// Returns the bound issuer from `instance` when the table and row already
/// exist, or `None` for an empty or uninitialized database.
async fn existing_issuer(pool: &PgPool) -> Result<Option<String>, StoreError> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('instance') IS NOT NULL")
        .fetch_one(pool)
        .await
        .map_err(|error| StoreError::Database {
            message: sanitize_sqlx_error(&error),
        })?;
    if !exists {
        return Ok(None);
    }
    let row: Option<(String,)> = sqlx::query_as("SELECT issuer FROM instance WHERE id = 1")
        .fetch_optional(pool)
        .await
        .map_err(|error| StoreError::Database {
            message: sanitize_sqlx_error(&error),
        })?;
    Ok(row.map(|(issuer,)| issuer))
}

/// Sanitizes a `sqlx::migrate::MigrateError` without echoing connection URIs.
fn sanitize_migrate_error(error: &sqlx::migrate::MigrateError) -> String {
    match error {
        sqlx::migrate::MigrateError::Execute(sqlx_error) => sanitize_sqlx_error(sqlx_error),
        sqlx::migrate::MigrateError::ExecuteMigration(sqlx_error, version) => {
            format!(
                "migration {version} failed: {}",
                sanitize_sqlx_error(sqlx_error)
            )
        }
        other => other.to_string(),
    }
}

/// Returns the set of successfully applied `_sqlx_migrations` versions, or an
/// empty set when `_sqlx_migrations` does not yet exist.
async fn applied_versions(pool: &PgPool) -> Result<HashSet<i64>, StoreError> {
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(pool)
        .await
        .map_err(|error| StoreError::Database {
            message: sanitize_sqlx_error(&error),
        })?;

    if !exists {
        return Ok(HashSet::new());
    }

    let versions: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success = TRUE")
            .fetch_all(pool)
            .await
            .map_err(|error| StoreError::Database {
                message: sanitize_sqlx_error(&error),
            })?;

    Ok(versions.into_iter().collect())
}
