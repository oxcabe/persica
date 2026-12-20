//! PostgreSQL persistence adapter and embedded schema migrations.
//!
//! This module owns every database dependency and query for `persica-server`.
//! `carozo` never depends on `sqlx` or knows that PostgreSQL exists; this
//! module translates between relational rows and validated domain values at the
//! adapter boundary.
//!
//! # Security Invariant
//!
//! Database connection strings are read from an owner-only (`0600`) file or an
//! explicit environment variable, wrapped in [`carozo::Secret`] so buffers
//! zeroize on drop, and never rendered in error messages or logs. Statement
//! logging is disabled on every pooled connection so query parameters and token
//! digests never appear in diagnostic output. Startup refuses an unmigrated
//! database or a database bound to a different issuer.

mod attempt_limiter;
mod audit_sink;
mod clients;
mod grants;
mod keys;
mod migrate;
mod principals;
mod sessions;
mod trusted_issuers;

use core::fmt;
use core::net::IpAddr;
use core::str::FromStr as _;
use core::time::Duration;
use std::env;
use std::error::Error;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use carozo::{Acr, Amr, AuthStrength, Issuer, LockoutPolicy, Secret, Timestamp, Unavailable};
use sqlx::ConnectOptions as _;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions};
use tokio::sync::Mutex as AsyncMutex;

use crate::config::{StoreConfig, StoreUrlSource};
use crate::file_mode::{ModeRefusal, PrivateFile, ReadError};

pub use keys::KeySyncError;
pub use migrate::{EXPECTED_SCHEMA_VERSION, MigrationReport, migrator};

/// The correction printed when a database URL file grants shared permissions.
const MODE_CORRECTION: &str = "run chmod 600 on the file";

/// Maximum duration for a live `/readyz` store probe.
pub const READINESS_PING_TIMEOUT: Duration = Duration::from_secs(2);

/// Interval during which readiness probes share the last [`PostgresStore::ping`] result.
const READINESS_PING_CACHE_TTL: Duration = Duration::from_millis(500);

/// Interval between supervised ephemeral-row pruning passes in PostgreSQL mode.
pub const PRUNE_INTERVAL: Duration = Duration::from_secs(60);

/// Maximum number of expired rows deleted per SQL statement during pruning so
/// every batch completes well inside `statement_timeout`.
const PRUNE_BATCH_LIMIT: u64 = 10_000;

/// Maximum number of pruning batches executed per table on a single tick so
/// one backlogged table cannot starve remaining tables or saturate write I/O.
const MAX_PRUNE_BATCHES_PER_TABLE: usize = 16;

/// Number of tables pruned by [`PostgresStore::prune_expired`].
const PRUNE_TABLE_COUNT: usize = 9;

/// Cached outcome of the most recent readiness probe.
#[derive(Clone, Copy)]
struct CachedPing {
    checked_at: Instant,
    ok: bool,
}

/// Singleflight readiness probe cache shared across clones of [`PostgresStore`].
#[derive(Default)]
struct PingCache {
    state: AsyncMutex<Option<CachedPing>>,
}

/// PostgreSQL-backed store holding a bounded connection pool.
///
/// # Security Invariant
///
/// Every pooled connection disables SQL statement logging and sets an explicit
/// `statement_timeout`. A constructed [`PostgresStore`] has already verified
/// that all embedded migrations are applied and that the single-row `instance`
/// table matches the configured deployment issuer.
#[derive(Clone)]
pub struct PostgresStore {
    pool: PgPool,
    lockout: LockoutPolicy,
    ping_cache: Arc<PingCache>,
}

impl fmt::Debug for PostgresStore {
    /// Writes a constant placeholder without exposing pool connection options
    /// or credentials.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("PostgresStore(<redacted>)")
    }
}

/// Counts of expired ephemeral rows deleted by [`PostgresStore::prune_expired`].
///
/// # Security Invariant
///
/// Pruning deletes only expired ephemeral rows, expired access tokens, and
/// non-interactive grants whose access tokens have already expired and been
/// removed. Authorization-code grants, code replay records, and refresh-token
/// family rows are never removed by ephemeral pruning.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PruneReport {
    /// Expired rows removed from `parked_request`.
    pub parked_requests: u64,
    /// Expired rows removed from `session`.
    pub sessions: u64,
    /// Expired rows removed from `attempt_window`.
    pub attempt_windows: u64,
    /// Expired access-token rows removed from `grant_token`.
    pub expired_access_tokens: u64,
    /// Expired non-interactive grant rows removed from `"grant"`.
    pub expired_non_interactive_grants: u64,
    /// Expired rows removed from `auth_challenge`.
    pub auth_challenges: u64,
    /// Expired rows removed from `par_request`.
    pub par_requests: u64,
    /// Expired rows removed from `replay_jti`.
    pub replay_jtis: u64,
    /// Expired rows removed from `acme_challenge`.
    pub acme_challenges: u64,
}

impl PruneReport {
    /// Returns the total number of expired ephemeral rows deleted across all
    /// nine pruned tables.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.parked_requests
            .saturating_add(self.sessions)
            .saturating_add(self.attempt_windows)
            .saturating_add(self.expired_access_tokens)
            .saturating_add(self.expired_non_interactive_grants)
            .saturating_add(self.auth_challenges)
            .saturating_add(self.par_requests)
            .saturating_add(self.replay_jtis)
            .saturating_add(self.acme_challenges)
    }
}

impl PostgresStore {
    /// Connects to PostgreSQL, verifies that all embedded migrations are
    /// applied, and verifies that the database belongs to `issuer`.
    ///
    /// # Security Invariant
    ///
    /// This constructor performs no schema DDL and fails closed when any
    /// migration is missing, unsuccessful, or inconsistent with the embedded
    /// history or when the instance binding differs from the configuration.
    ///
    /// # Error Conditions
    ///
    /// Returns [`StoreError`] when the URL source is unreadable or has shared
    /// file permissions, when the URL is invalid, when PostgreSQL cannot be
    /// reached, or when the migration history or issuer check fails.
    pub async fn connect(
        config: &StoreConfig,
        issuer: &Issuer,
    ) -> Result<PostgresStore, StoreError> {
        PostgresStore::connect_with_lockout(config, issuer, LockoutPolicy::default()).await
    }

    /// Connects to PostgreSQL, verifies embedded migrations and `issuer`, and
    /// applies an explicit [`LockoutPolicy`] to [`carozo::AttemptLimiter`].
    pub async fn connect_with_lockout(
        config: &StoreConfig,
        issuer: &Issuer,
        lockout: LockoutPolicy,
    ) -> Result<PostgresStore, StoreError> {
        let pool = build_pool(config).await?;
        migrate::verify_ready(&pool, issuer).await?;
        Ok(PostgresStore {
            pool,
            lockout,
            ping_cache: Arc::new(PingCache::default()),
        })
    }

    /// Returns a cloned store handle configured with a different [`LockoutPolicy`].
    #[must_use]
    pub fn with_lockout(&self, lockout: LockoutPolicy) -> PostgresStore {
        PostgresStore {
            pool: self.pool.clone(),
            lockout,
            ping_cache: Arc::clone(&self.ping_cache),
        }
    }

    /// Runs all embedded migrations idempotently and binds `instance.issuer`.
    ///
    /// # Security Invariant
    ///
    /// If the database is already bound to a different issuer, this method
    /// refuses to proceed rather than overwriting the deployment binding.
    ///
    /// # Error Conditions
    ///
    /// Returns [`StoreError`] when the URL source is invalid or unreachable,
    /// when PostgreSQL rejects a migration, or when `instance.issuer` differs
    /// from `issuer`.
    pub async fn migrate(
        config: &StoreConfig,
        issuer: &Issuer,
    ) -> Result<MigrationReport, StoreError> {
        let pool = build_pool(config).await?;
        let result = migrate::run(&pool, issuer).await;
        pool.close().await;
        result
    }

    /// Returns a shared reference to the underlying bounded PostgreSQL pool
    /// for server-internal infrastructure adapters (such as ACME HA storage).
    #[must_use]
    pub(crate) fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Checks that PostgreSQL accepts a read-write transaction within
    /// [`READINESS_PING_TIMEOUT`]. Concurrent probes share the result for 500 ms.
    ///
    /// # Security Invariant
    ///
    /// The probe checks the transaction mode and recovery state without writing
    /// data. It uses at most one pooled connection and never exposes connection
    /// strings or database errors to callers.
    ///
    /// # Error Conditions
    ///
    /// Returns [`Unavailable`] with capability name `store` when PostgreSQL is
    /// in recovery, the transaction is read-only, or the query fails or times out.
    pub async fn ping(&self) -> Result<(), Unavailable> {
        let mut guard = self.ping_cache.state.lock().await;
        if let Some(cached) = *guard
            && cached.checked_at.elapsed() < READINESS_PING_CACHE_TTL
        {
            return if cached.ok {
                Ok(())
            } else {
                Err(Unavailable::new("store"))
            };
        }

        let check = sqlx::query_scalar::<_, bool>(
            "SELECT NOT pg_is_in_recovery() AND NOT current_setting('transaction_read_only')::boolean",
        )
        .fetch_one(&self.pool);
        let ok = matches!(
            tokio::time::timeout(READINESS_PING_TIMEOUT, check).await,
            Ok(Ok(true))
        );
        *guard = Some(CachedPing {
            checked_at: Instant::now(),
            ok,
        });
        if ok {
            Ok(())
        } else {
            Err(Unavailable::new("store"))
        }
    }

    /// Deletes expired ephemeral rows strictly at or before `now`.
    ///
    /// Each table deletes at most `MAX_PRUNE_BATCHES_PER_TABLE` batches per
    /// invocation, and a failure on one table logs a warning without aborting
    /// pruning for the remaining tables. Authorization-code grants and
    /// `grant_code` rows remain untouched so code replay detection survives
    /// pruning.
    ///
    /// # Security Invariant
    ///
    /// The caller supplies `now`, so this method never reads a wall clock and
    /// never removes a live session, a live parked request, an active lockout
    /// window, or a non-interactive grant with a live token.
    ///
    /// # Error Conditions
    ///
    /// Returns [`Unavailable`] with capability name `store` when the lockout
    /// window overflows or when every pruned table fails.
    pub async fn prune_expired(&self, now: Timestamp) -> Result<PruneReport, Unavailable> {
        let now_ms = now.as_millis();
        let window_ms = i64::try_from(self.lockout.window().as_millis())
            .map_err(|_| Unavailable::new("store"))?;
        let attempt_cutoff = now_ms.saturating_sub(window_ms);
        let mut failed_tables: usize = 0;

        let parked_requests = record_table_prune(
            "parked_request",
            prune_in_batches_1(
                &self.pool,
                "DELETE FROM parked_request \
                  WHERE ctid IN ( \
                      SELECT ctid FROM parked_request WHERE expires_at <= $1 LIMIT 10000 \
                  )",
                now_ms,
            )
            .await,
            &mut failed_tables,
        );

        let sessions = record_table_prune(
            "session",
            prune_in_batches_1(
                &self.pool,
                "DELETE FROM session \
                  WHERE ctid IN ( \
                      SELECT ctid FROM session WHERE expires_at <= $1 LIMIT 10000 \
                  )",
                now_ms,
            )
            .await,
            &mut failed_tables,
        );

        let attempt_windows = record_table_prune(
            "attempt_window",
            prune_in_batches_2(
                &self.pool,
                "DELETE FROM attempt_window \
                  WHERE ctid IN ( \
                      SELECT ctid FROM attempt_window \
                       WHERE (locked_until IS NOT NULL AND locked_until <= $1) \
                          OR (locked_until IS NULL AND window_started_at <= $2) \
                       LIMIT 10000 \
                  )",
                now_ms,
                attempt_cutoff,
            )
            .await,
            &mut failed_tables,
        );

        let expired_access_tokens = record_table_prune(
            "grant_token",
            prune_in_batches_1(
                &self.pool,
                "DELETE FROM grant_token \
                  WHERE ctid IN ( \
                      SELECT ctid FROM grant_token \
                       WHERE token_kind = 'access' AND expires_at <= $1 \
                       LIMIT 10000 \
                  )",
                now_ms,
            )
            .await,
            &mut failed_tables,
        );

        let expired_non_interactive_grants = record_table_prune(
            "grant",
            prune_in_batches_0(
                &self.pool,
                "DELETE FROM \"grant\" \
                  WHERE ctid IN ( \
                      SELECT g.ctid FROM \"grant\" g \
                       WHERE g.grant_kind <> 'authorization_code' \
                         AND NOT EXISTS ( \
                             SELECT 1 FROM grant_token gt WHERE gt.grant_id = g.grant_id \
                         ) \
                       LIMIT 10000 \
                  )",
            )
            .await,
            &mut failed_tables,
        );

        let auth_challenges = record_table_prune(
            "auth_challenge",
            prune_in_batches_1(
                &self.pool,
                "DELETE FROM auth_challenge \
                  WHERE ctid IN ( \
                      SELECT ctid FROM auth_challenge WHERE expires_at_ms <= $1 LIMIT 10000 \
                  )",
                now_ms,
            )
            .await,
            &mut failed_tables,
        );

        let par_requests = record_table_prune(
            "par_request",
            prune_in_batches_1(
                &self.pool,
                "DELETE FROM par_request \
                  WHERE ctid IN ( \
                      SELECT ctid FROM par_request WHERE expires_at <= $1 LIMIT 10000 \
                  )",
                now_ms,
            )
            .await,
            &mut failed_tables,
        );

        let replay_jtis = record_table_prune(
            "replay_jti",
            prune_in_batches_1(
                &self.pool,
                "DELETE FROM replay_jti \
                  WHERE ctid IN ( \
                      SELECT ctid FROM replay_jti WHERE expires_at <= $1 LIMIT 10000 \
                  )",
                now_ms,
            )
            .await,
            &mut failed_tables,
        );

        let acme_challenges = record_table_prune(
            "acme_challenge",
            prune_in_batches_1(
                &self.pool,
                "DELETE FROM acme_challenge \
                  WHERE ctid IN ( \
                      SELECT ctid FROM acme_challenge WHERE expires_at_ms <= $1 LIMIT 10000 \
                  )",
                now_ms,
            )
            .await,
            &mut failed_tables,
        );

        if failed_tables == PRUNE_TABLE_COUNT {
            return Err(Unavailable::new("store"));
        }

        Ok(PruneReport {
            parked_requests,
            sessions,
            attempt_windows,
            expired_access_tokens,
            expired_non_interactive_grants,
            auth_challenges,
            par_requests,
            replay_jtis,
            acme_challenges,
        })
    }

    /// Closes all idle and active connections in the pool cleanly.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// Logs a per-table pruning failure without interrupting the remaining tables.
fn record_table_prune(
    table: &'static str,
    outcome: Result<u64, Unavailable>,
    failed_tables: &mut usize,
) -> u64 {
    match outcome {
        Ok(deleted) => deleted,
        Err(_) => {
            *failed_tables = failed_tables.saturating_add(1);
            tracing::warn!(
                table,
                "ephemeral store pruning failed for table; continuing remaining tables"
            );
            0
        }
    }
}

/// Runs a bounded `DELETE ... LIMIT 10000` statement with no parameters for at
/// most [`MAX_PRUNE_BATCHES_PER_TABLE`] batches, returning the total deleted
/// row count.
async fn prune_in_batches_0(pool: &PgPool, sql: &'static str) -> Result<u64, Unavailable> {
    let mut total: u64 = 0;
    for _ in 0..MAX_PRUNE_BATCHES_PER_TABLE {
        let affected = sqlx::query(sql)
            .execute(pool)
            .await
            .map_err(|_| Unavailable::new("store"))?
            .rows_affected();
        total = total.saturating_add(affected);
        if affected < PRUNE_BATCH_LIMIT {
            break;
        }
    }
    Ok(total)
}

/// Runs a bounded `DELETE ... LIMIT 10000` statement with one `i64` parameter
/// for at most [`MAX_PRUNE_BATCHES_PER_TABLE`] batches, returning the total
/// deleted row count.
async fn prune_in_batches_1(
    pool: &PgPool,
    sql: &'static str,
    param1: i64,
) -> Result<u64, Unavailable> {
    let mut total: u64 = 0;
    for _ in 0..MAX_PRUNE_BATCHES_PER_TABLE {
        let affected = sqlx::query(sql)
            .bind(param1)
            .execute(pool)
            .await
            .map_err(|_| Unavailable::new("store"))?
            .rows_affected();
        total = total.saturating_add(affected);
        if affected < PRUNE_BATCH_LIMIT {
            break;
        }
    }
    Ok(total)
}

/// Runs a bounded `DELETE ... LIMIT 10000` statement with two `i64` parameters
/// for at most [`MAX_PRUNE_BATCHES_PER_TABLE`] batches, returning the total
/// deleted row count.
async fn prune_in_batches_2(
    pool: &PgPool,
    sql: &'static str,
    param1: i64,
    param2: i64,
) -> Result<u64, Unavailable> {
    let mut total: u64 = 0;
    for _ in 0..MAX_PRUNE_BATCHES_PER_TABLE {
        let affected = sqlx::query(sql)
            .bind(param1)
            .bind(param2)
            .execute(pool)
            .await
            .map_err(|_| Unavailable::new("store"))?
            .rows_affected();
        total = total.saturating_add(affected);
        if affected < PRUNE_BATCH_LIMIT {
            break;
        }
    }
    Ok(total)
}

/// Loads the PostgreSQL connection URI from the configured secret source.
///
/// # Security Invariant
///
/// A file source must have owner-only permissions (`0600` or `0400`) with zero
/// fixture waivers. The returned URI is wrapped in [`Secret`] so heap bytes
/// erase on drop, and no error variant embeds any byte of the URI.
pub(crate) fn load_url(config: &StoreConfig) -> Result<Secret<String>, StoreError> {
    match config.url_source() {
        StoreUrlSource::File(path) => {
            let file = PrivateFile::open(path).map_err(|error| match error {
                ReadError::Missing => StoreError::UrlFileMissing {
                    path: path.to_path_buf(),
                },
                ReadError::Unreadable(source) => StoreError::UrlFileUnreadable {
                    path: path.to_path_buf(),
                    source,
                },
            })?;
            file.refuse_shared_mode(false)
                .map_err(|refusal| match refusal {
                    ModeRefusal::Shared { mode } => StoreError::UrlFileShared {
                        path: path.to_path_buf(),
                        mode,
                    },
                    ModeRefusal::Unchecked => StoreError::UrlFileUnchecked {
                        path: path.to_path_buf(),
                    },
                })?;
            let trimmed = file.document().trim();
            if trimmed.is_empty() {
                return Err(StoreError::UrlEmpty {
                    source_name: path.display().to_string(),
                });
            }
            Ok(Secret::new(trimmed.to_owned()))
        }
        StoreUrlSource::Env(name) => {
            let raw =
                env::var(name).map_err(|_| StoreError::UrlEnvMissing { name: name.clone() })?;
            let trimmed = raw.trim().to_owned();
            // Zeroize the untrimmed copy before dropping.
            let _ = Secret::new(raw);
            if trimmed.is_empty() {
                return Err(StoreError::UrlEmpty {
                    source_name: name.clone(),
                });
            }
            Ok(Secret::new(trimmed))
        }
    }
}

/// Returns `true` when `host` is case-insensitive `localhost` or a loopback IP
/// literal (`127.0.0.0/8` or `::1`, optionally bracketed for IPv6).
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Validates every `hostaddr` query parameter on a TCP PostgreSQL connection
/// URI, refusing unparseable values and non-loopback IP addresses.
fn check_hostaddr_query<K, V>(pairs: impl IntoIterator<Item = (K, V)>) -> Result<(), StoreError>
where
    K: AsRef<str>,
    V: AsRef<str>,
{
    for (key, value) in pairs {
        if key.as_ref().eq_ignore_ascii_case("hostaddr") {
            let ip = value
                .as_ref()
                .parse::<IpAddr>()
                .map_err(|_| StoreError::InsecureRemoteTcp)?;
            if !ip.is_loopback() {
                return Err(StoreError::InsecureRemoteTcp);
            }
        }
    }
    Ok(())
}

/// Enforces that cleartext PostgreSQL TCP connections target loopback unless
/// `allow_insecure_tcp` is explicitly enabled.
///
/// # Security Invariant
///
/// Unix domain sockets (`get_socket().is_some()` or a host starting with `/`)
/// are always permitted because `sqlx-postgres` connects to them over a local
/// Unix socket without TCP. For TCP connections, both `get_host()` and any
/// `hostaddr` override (whether supplied in the URI query or via `PGHOSTADDR`)
/// must target loopback (`127.0.0.0/8`, `::1`, or case-insensitive `localhost`
/// for `host`). Any other TCP target, including `@`-prefixed host names,
/// IPv4-mapped IPv6 addresses, and unparseable `hostaddr` values, is refused
/// before a socket opens unless `allow_insecure_tcp` is `true`. The serialized
/// URL used to inspect `hostaddr` is wrapped in [`Secret`] so heap bytes erase
/// on drop, and the returned error never echoes the URL, hostname, `hostaddr`,
/// or credentials.
fn enforce_transport_guard(
    options: &PgConnectOptions,
    allow_insecure_tcp: bool,
) -> Result<(), StoreError> {
    if allow_insecure_tcp {
        return Ok(());
    }
    if options.get_socket().is_some() || options.get_host().starts_with('/') {
        return Ok(());
    }
    if !is_loopback_host(options.get_host()) {
        return Err(StoreError::InsecureRemoteTcp);
    }
    let serialized = options.to_url_lossy();
    let verdict = check_hostaddr_query(serialized.query_pairs());
    // Erase credentials serialized into the temporary URL buffer before returning.
    let _ = Secret::new(String::from(serialized));
    verdict
}

/// Builds a bounded PostgreSQL connection pool from `config`.
async fn build_pool(config: &StoreConfig) -> Result<PgPool, StoreError> {
    let url = load_url(config)?;
    let statement_timeout_ms = config.statement_timeout().as_millis().to_string();
    let mut options =
        PgConnectOptions::from_str(url.expose()).map_err(|_| StoreError::InvalidUrl)?;
    // Drop the raw URL secret before inspecting transport or opening sockets.
    drop(url);
    enforce_transport_guard(&options, config.allow_insecure_tcp())?;
    options = options
        .disable_statement_logging()
        .options([("statement_timeout", statement_timeout_ms.as_str())]);

    PgPoolOptions::new()
        .max_connections(config.max_connections())
        .acquire_timeout(config.acquire_timeout())
        .idle_timeout(Some(config.idle_timeout()))
        .connect_with(options)
        .await
        .map_err(|error| StoreError::Connect {
            message: sanitize_sqlx_error(&error),
        })
}

/// Logs a persisted row domain-decoding failure without secret values and
/// returns [`Unavailable`] for `capability`.
pub(crate) fn row_decode_error(
    table: &'static str,
    reason: &'static str,
    capability: &'static str,
) -> Unavailable {
    tracing::error!(
        table,
        reason,
        capability,
        "persisted row failed domain decoding"
    );
    Unavailable::new(capability)
}

/// Reconstructs a validated [`AuthStrength`] from stored PostgreSQL `acr` and
/// `amr` columns, failing closed as [`Unavailable`] on corrupted data.
pub(crate) fn parse_auth_strength(
    table: &'static str,
    acr_text: &str,
    amr_values: &[String],
    capability: &'static str,
) -> Result<AuthStrength, Unavailable> {
    let acr =
        Acr::parse(acr_text).ok_or_else(|| row_decode_error(table, "invalid_acr", capability))?;
    let refs: Vec<&str> = amr_values.iter().map(String::as_str).collect();
    let amr = Amr::parse_slice(&refs)
        .ok_or_else(|| row_decode_error(table, "invalid_amr", capability))?;
    AuthStrength::try_from_parts(acr, amr)
        .ok_or_else(|| row_decode_error(table, "invalid_auth_strength", capability))
}

/// Formats a `sqlx::Error` into a short operator message without echoing raw
/// URLs or credentials.
pub(crate) fn sanitize_sqlx_error(error: &sqlx::Error) -> String {
    match error {
        sqlx::Error::Database(db) => match db.code() {
            Some(code) => format!("database error ({code}): {}", db.message()),
            None => format!("database error: {}", db.message()),
        },
        sqlx::Error::PoolTimedOut => String::from("timed out waiting for a database connection"),
        sqlx::Error::PoolClosed => String::from("database connection pool is closed"),
        sqlx::Error::Io(io_err) => format!("database IO error: {io_err}"),
        sqlx::Error::Protocol(message) => format!("database protocol error: {message}"),
        sqlx::Error::Configuration(_) => String::from("invalid database connection configuration"),
        _ => String::from("database operation failed"),
    }
}

/// The reason that connecting to, verifying, or migrating PostgreSQL failed.
///
/// # Security Invariant
///
/// No variant stores the database URL, password, or query parameters, so
/// printing this error to standard error never discloses credentials.
#[derive(Debug)]
pub enum StoreError {
    /// The configured `store.url_file` does not exist.
    UrlFileMissing {
        /// The path named in configuration.
        path: PathBuf,
    },
    /// The configured `store.url_file` could not be read.
    UrlFileUnreadable {
        /// The path named in configuration.
        path: PathBuf,
        /// The underlying IO cause.
        source: io::Error,
    },
    /// The configured `store.url_file` grants group or world permissions.
    UrlFileShared {
        /// The path named in configuration.
        path: PathBuf,
        /// The observed file mode.
        mode: u32,
    },
    /// The platform cannot report the mode of `store.url_file`.
    UrlFileUnchecked {
        /// The path named in configuration.
        path: PathBuf,
    },
    /// The environment variable named by `store.url_env` is unset.
    UrlEnvMissing {
        /// The environment variable name.
        name: String,
    },
    /// The URL loaded from the configured file or environment variable is empty.
    UrlEmpty {
        /// The file path or environment variable name.
        source_name: String,
    },
    /// The loaded connection URI is not a valid PostgreSQL URL.
    InvalidUrl,
    /// The loaded connection URI targets a non-loopback TCP host while
    /// `store.allow_insecure_tcp` is `false`.
    InsecureRemoteTcp,
    /// Connecting to PostgreSQL failed.
    Connect {
        /// Sanitized failure summary.
        message: String,
    },
    /// Running a SQL migration failed.
    Migrate {
        /// Sanitized failure summary.
        message: String,
    },
    /// The database is empty or has a valid but incomplete migration history.
    PendingMigrations {
        /// Number of unapplied embedded migrations.
        pending: usize,
    },
    /// The database is already bound to a different deployment issuer.
    IssuerMismatch {
        /// The configured `server.issuer`.
        expected: String,
        /// The issuer recorded in the `instance` table.
        found: String,
    },
    /// A database operation or a consistency check failed.
    Database {
        /// Sanitized failure summary.
        message: String,
    },
}

impl StoreError {
    /// Returns the URL file path when the error names a file on disk.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match self {
            StoreError::UrlFileMissing { path }
            | StoreError::UrlFileUnreadable { path, .. }
            | StoreError::UrlFileShared { path, .. }
            | StoreError::UrlFileUnchecked { path } => Some(path),
            _ => None,
        }
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::UrlFileMissing { path } => write!(
                formatter,
                "{}: the store URL file does not exist",
                path.display()
            ),
            StoreError::UrlFileUnreadable { path, source } => write!(
                formatter,
                "{}: cannot read the store URL file: {source}",
                path.display()
            ),
            StoreError::UrlFileShared { path, mode } => write!(
                formatter,
                "{}: the store URL file is at mode {mode:04o}, which a second account can read; {MODE_CORRECTION}",
                path.display()
            ),
            StoreError::UrlFileUnchecked { path } => write!(
                formatter,
                "{}: the platform cannot report the mode of the store URL file; {MODE_CORRECTION}",
                path.display()
            ),
            StoreError::UrlEnvMissing { name } => write!(
                formatter,
                "store.url_env: the environment variable {name} is not set"
            ),
            StoreError::UrlEmpty { source_name } => write!(
                formatter,
                "{source_name}: the database connection URL is empty"
            ),
            StoreError::InvalidUrl => formatter
                .write_str("the store connection URL is not a valid PostgreSQL connection URI"),
            StoreError::InsecureRemoteTcp => formatter.write_str(
                "the store connection URL targets a non-loopback TCP host over cleartext; \
                 connect through a Unix domain socket, a loopback mTLS sidecar, or an encrypted \
                 mesh, or set store.allow_insecure_tcp = true explicitly",
            ),
            StoreError::Connect { message } => {
                write!(formatter, "cannot connect to PostgreSQL: {message}")
            }
            StoreError::Migrate { message } => {
                write!(formatter, "database migration failed: {message}")
            }
            StoreError::PendingMigrations { pending } => {
                let noun = if *pending == 1 {
                    "migration"
                } else {
                    "migrations"
                };
                write!(
                    formatter,
                    "the database schema is not up to date ({pending} pending {noun}); \
                     run `persica migrate --config <path>` before starting the server"
                )
            }
            StoreError::IssuerMismatch { expected, found } => write!(
                formatter,
                "the database belongs to issuer {found}, not the configured server.issuer {expected}; \
                 each trust domain requires its own database"
            ),
            StoreError::Database { message } => {
                write!(formatter, "database verification failed: {message}")
            }
        }
    }
}

impl Error for StoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            StoreError::UrlFileUnreadable { source, .. } => Some(source),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};
    use core::str::FromStr as _;

    use sqlx::postgres::PgConnectOptions;

    use super::{StoreError, check_hostaddr_query, enforce_transport_guard};

    #[test]
    fn transport_guard_allows_unix_sockets_and_loopback_hosts() {
        let allowed = [
            "postgres:///iam?host=/var/run/postgresql",
            "postgres://%2Fvar%2Frun%2Fpostgresql/iam",
            "postgres://iam:secret@127.0.0.1:5432/iam",
            "postgres://iam:secret@127.0.0.2:5432/iam",
            "postgres://iam:secret@[::1]:5432/iam",
            "postgres://iam:secret@localhost:5432/iam",
            "postgres://iam:secret@LOCALHOST:5432/iam",
            "postgres://iam:secret@localhost:5432/iam?hostaddr=127.0.0.1",
            "postgres://iam:secret@localhost:5432/iam?hostaddr=::1",
        ];
        for uri in allowed {
            let options = PgConnectOptions::from_str(uri).expect("valid PostgreSQL URI");
            enforce_transport_guard(&options, false)
                .unwrap_or_else(|err| panic!("expected {uri} to be allowed: {err}"));
        }

        let explicit_socket = PgConnectOptions::new().socket("/var/run/postgresql");
        enforce_transport_guard(&explicit_socket, false)
            .expect("explicit Unix domain socket must be allowed");

        let slash_host_socket = PgConnectOptions::new().host("/var/run/postgresql");
        enforce_transport_guard(&slash_host_socket, false)
            .expect("leading-slash Unix domain socket host must be allowed");
    }

    #[test]
    fn transport_guard_refuses_remote_tcp_unless_explicitly_allowed() {
        let remote_cases = [
            ("postgres://iam:super-secret@10.0.0.5:5432/iam", "10.0.0.5"),
            (
                "postgres://iam:super-secret@db.internal:5432/iam",
                "db.internal",
            ),
            (
                "postgres://iam:super-secret@localhost:5432/iam?hostaddr=10.0.0.5",
                "10.0.0.5",
            ),
            ("postgres:///iam?hostaddr=10.0.0.5", "10.0.0.5"),
            (
                "postgres://iam:super-secret@localhost:5432/iam?hostaddr=::ffff:10.0.0.5",
                "::ffff:10.0.0.5",
            ),
            (
                "postgres://iam:super-secret@db.internal:5432/iam?hostaddr=127.0.0.1",
                "db.internal",
            ),
        ];
        for (uri, sensitive) in remote_cases {
            let options = PgConnectOptions::from_str(uri).expect("valid PostgreSQL URI");
            let error = enforce_transport_guard(&options, false)
                .expect_err("remote cleartext TCP must be refused by default");
            assert!(matches!(error, StoreError::InsecureRemoteTcp));
            let rendered = format!("{error} {error:?}");
            assert!(
                rendered.contains("store.allow_insecure_tcp"),
                "error must name store.allow_insecure_tcp: {rendered}"
            );
            assert!(
                rendered.contains("Unix domain socket")
                    && rendered.contains("loopback mTLS sidecar"),
                "error must recommend safe transport alternatives: {rendered}"
            );
            assert!(
                !rendered.contains("super-secret")
                    && !rendered.contains(sensitive)
                    && !rendered.contains("postgres://"),
                "error must never echo URL, hostname, hostaddr, or credentials: {rendered}"
            );

            enforce_transport_guard(&options, true)
                .expect("remote TCP must be allowed when store.allow_insecure_tcp = true");
        }
    }

    #[test]
    fn transport_guard_refuses_at_prefixed_host_unparseable_hostaddr_and_env_hostaddr() {
        // sqlx-postgres routes `@`-prefixed host names to TCP rather than Linux
        // abstract Unix domain sockets, so the guard must refuse them by default.
        let at_host = PgConnectOptions::new().host("@abstract");
        assert!(matches!(
            enforce_transport_guard(&at_host, false),
            Err(StoreError::InsecureRemoteTcp)
        ));
        enforce_transport_guard(&at_host, true)
            .expect("@-prefixed host must be allowed when store.allow_insecure_tcp = true");

        // Programmatic / PGHOSTADDR remote IP override on localhost is refused by default
        // and permitted when allow_insecure_tcp is explicitly enabled.
        let env_style_hostaddr = PgConnectOptions::new()
            .host("localhost")
            .hostaddr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(matches!(
            enforce_transport_guard(&env_style_hostaddr, false),
            Err(StoreError::InsecureRemoteTcp)
        ));
        enforce_transport_guard(&env_style_hostaddr, true)
            .expect("hostaddr override must be allowed when store.allow_insecure_tcp = true");

        // Unparseable hostaddr fails closed both at URI parse time and inside the query check.
        assert!(
            PgConnectOptions::from_str(
                "postgres://iam:super-secret@localhost:5432/iam?hostaddr=not-an-ip",
            )
            .is_err()
        );
        assert!(matches!(
            check_hostaddr_query([("hostaddr", "not-an-ip")]),
            Err(StoreError::InsecureRemoteTcp)
        ));
        assert!(matches!(
            check_hostaddr_query([("hostaddr", "::ffff:10.0.0.5")]),
            Err(StoreError::InsecureRemoteTcp)
        ));
    }
}
