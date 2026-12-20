//! Embedded PostgreSQL migrations and startup schema verification.
//!
//! # Security Invariant
//!
//! `serve` never runs schema DDL. Operators invoke `persica migrate --config
//! <path>` explicitly, which applies all embedded SQL migrations idempotently
//! and binds the single-row `instance` table to `server.issuer`. Startup
//! refuses both unmigrated schemas and databases belonging to another issuer.

use std::borrow::Cow;

use carozo::Issuer;
use sqlx::SqlSafeStr as _;
use sqlx::migrate::{Migration, MigrationType, Migrator};
use sqlx::postgres::{PgConnection, PgPool};

use super::{StoreError, sanitize_sqlx_error};

/// Schema version expected once all embedded SQL migrations are applied.
pub const EXPECTED_SCHEMA_VERSION: i32 = 13;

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
        Migration::new(
            13,
            Cow::Borrowed("publication_revisions"),
            MigrationType::Simple,
            include_str!("../../migrations/0013_publication_revisions.sql").into_sql_str(),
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

/// Serialize the issuer check, embedded DDL, and binding as one change.
/// The transaction lock also covers the first migration, before an
/// `instance` row exists to lock.
pub(crate) async fn run(pool: &PgPool, issuer: &Issuer) -> Result<MigrationReport, StoreError> {
    let mut tx = pool.begin().await.map_err(database_error)?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('persica.migrate'), 0)")
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;

    let embedded = migrator();
    let applied = check_history(&mut tx, &embedded, issuer).await?;
    let total_migrations = embedded.migrations.len();

    embedded
        .run(&mut *tx)
        .await
        .map_err(|error| StoreError::Migrate {
            message: sanitize_migrate_error(&error),
        })?;

    sqlx::query(
        "INSERT INTO instance (id, issuer, schema_version) VALUES (1, $1, $2) \
         ON CONFLICT (id) DO UPDATE SET schema_version = EXCLUDED.schema_version \
         WHERE instance.issuer = EXCLUDED.issuer AND instance.schema_version <> EXCLUDED.schema_version",
    )
    .bind(issuer.as_str())
    .bind(EXPECTED_SCHEMA_VERSION)
    .execute(&mut *tx)
    .await
    .map_err(database_error)?;

    verify_schema(&mut tx, &embedded, issuer).await?;
    tx.commit().await.map_err(database_error)?;
    Ok(MigrationReport {
        total_migrations,
        newly_applied: total_migrations - applied,
        issuer: issuer.as_str().to_owned(),
        schema_version: EXPECTED_SCHEMA_VERSION,
    })
}

/// Startup only reads the migration ledger and issuer binding.
pub(crate) async fn verify_ready(pool: &PgPool, issuer: &Issuer) -> Result<(), StoreError> {
    let mut connection = pool.acquire().await.map_err(database_error)?;
    verify_schema(&mut connection, &migrator(), issuer).await
}

async fn verify_schema(
    connection: &mut PgConnection,
    embedded: &Migrator,
    issuer: &Issuer,
) -> Result<(), StoreError> {
    let applied = check_history(connection, embedded, issuer).await?;
    let pending = embedded.migrations.len() - applied;
    if pending > 0 {
        return Err(StoreError::PendingMigrations { pending });
    }
    Ok(())
}

/// Only a contiguous, successful prefix with matching checksums can be
/// upgraded. Never infer ownership for a populated database that lost its
/// issuer binding during a partial restore.
async fn check_history(
    connection: &mut PgConnection,
    embedded: &Migrator,
    issuer: &Issuer,
) -> Result<usize, StoreError> {
    let (has_ledger, has_instance): (bool, bool) = sqlx::query_as(
        "SELECT to_regclass('_sqlx_migrations') IS NOT NULL, \
                to_regclass('instance') IS NOT NULL",
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(database_error)?;
    if !has_ledger && !has_instance {
        return Ok(0);
    }
    if !has_ledger || !has_instance {
        return Err(inconsistent_history());
    }
    let binding: Option<(String, i32)> =
        sqlx::query_as("SELECT issuer, schema_version FROM instance WHERE id = 1")
            .fetch_optional(&mut *connection)
            .await
            .map_err(database_error)?;
    let (found, schema_version) = binding.ok_or_else(inconsistent_history)?;
    if found != issuer.as_str() {
        return Err(StoreError::IssuerMismatch {
            expected: issuer.as_str().to_owned(),
            found,
        });
    }

    // One extra row distinguishes a future schema from an exact match.
    let rows: Vec<(i64, bool, Vec<u8>)> = sqlx::query_as(
        "SELECT version, success, checksum FROM _sqlx_migrations ORDER BY version LIMIT $1",
    )
    .bind(i64::from(EXPECTED_SCHEMA_VERSION) + 1)
    .fetch_all(connection)
    .await
    .map_err(database_error)?;
    if rows.len() > embedded.migrations.len()
        || rows.last().map(|row| row.0) != Some(i64::from(schema_version))
    {
        return Err(inconsistent_history());
    }
    for ((version, success, checksum), expected) in rows.iter().zip(embedded.iter()) {
        if !success
            || *version != expected.version
            || checksum.as_slice() != expected.checksum.as_ref()
        {
            return Err(inconsistent_history());
        }
    }
    Ok(rows.len())
}

fn inconsistent_history() -> StoreError {
    StoreError::Database {
        message: "inconsistent migration history or instance binding. Verify the database backup and binary version".to_owned(),
    }
}

fn database_error(error: sqlx::Error) -> StoreError {
    StoreError::Database {
        message: sanitize_sqlx_error(&error),
    }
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
