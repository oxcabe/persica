//! PostgreSQL implementation of [`carozo::AttemptLimiter`].
//!
//! # Security Invariant
//!
//! Attempt counting, counting-window rollover, and lockout cooldown enforcement
//! execute in one atomic `INSERT ... ON CONFLICT DO UPDATE` statement keyed by
//! the exact submitted [`PrincipalName`]. Concurrent guesses cannot bypass
//! `self.lockout.max_attempts()`, refused attempts never extend `locked_until`,
//! and backwards timestamps never reset an active lockout.

use carozo::{AttemptLimiter, Attempts, PortFuture, PrincipalName, Timestamp, Unavailable};
use sqlx::Row as _;

use super::PostgresStore;

/// Capability name reported when the attempt limiter store fails.
const CAPABILITY: &str = "attempt_limiter";

impl AttemptLimiter for PostgresStore {
    fn attempt(&self, name: PrincipalName, now: Timestamp) -> PortFuture<'_, Attempts> {
        let pool = self.pool.clone();
        let lockout = self.lockout;
        Box::pin(async move {
            let now_ms = now.as_millis();
            let window_ms = i64::try_from(lockout.window().as_millis())
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            let lockout_ms = i64::try_from(lockout.lockout_duration().as_millis())
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            let limit =
                i32::try_from(lockout.max_attempts()).map_err(|_| Unavailable::new(CAPABILITY))?;
            let ceiling = limit.saturating_add(1);
            let window_cutoff = now_ms.saturating_sub(window_ms);
            let next_locked_until = now_ms.saturating_add(lockout_ms);
            let initial_locked_until: Option<i64> = if limit <= 1 {
                Some(next_locked_until)
            } else {
                None
            };

            let row = sqlx::query(
                "INSERT INTO attempt_window \
                     (principal_name, window_started_at, attempt_count, locked_until) \
                 VALUES ($1, $2, 1, $7) \
                 ON CONFLICT (principal_name) DO UPDATE \
                    SET window_started_at = CASE \
                            WHEN attempt_window.locked_until IS NOT NULL \
                                 AND $2 < attempt_window.locked_until \
                                THEN attempt_window.window_started_at \
                            WHEN attempt_window.locked_until IS NOT NULL \
                                 AND $2 >= attempt_window.locked_until \
                                THEN $2 \
                            WHEN attempt_window.window_started_at <= $3 \
                                THEN $2 \
                            ELSE attempt_window.window_started_at \
                        END, \
                        attempt_count = CASE \
                            WHEN attempt_window.locked_until IS NOT NULL \
                                 AND $2 < attempt_window.locked_until \
                                THEN $4 \
                            WHEN attempt_window.locked_until IS NOT NULL \
                                 AND $2 >= attempt_window.locked_until \
                                THEN 1 \
                            WHEN attempt_window.window_started_at <= $3 \
                                THEN 1 \
                            ELSE LEAST(attempt_window.attempt_count + 1, $4) \
                        END, \
                        locked_until = CASE \
                            WHEN attempt_window.locked_until IS NOT NULL \
                                 AND $2 < attempt_window.locked_until \
                                THEN attempt_window.locked_until \
                            WHEN (attempt_window.locked_until IS NOT NULL \
                                  AND $2 >= attempt_window.locked_until) \
                              OR attempt_window.window_started_at <= $3 \
                                THEN CASE WHEN 1 >= $5 THEN $6 ELSE NULL END \
                            WHEN attempt_window.attempt_count + 1 >= $5 \
                                THEN $6 \
                            ELSE NULL \
                        END \
                 RETURNING attempt_count, locked_until",
            )
            .bind(name.as_str())
            .bind(now_ms)
            .bind(window_cutoff)
            .bind(ceiling)
            .bind(limit)
            .bind(next_locked_until)
            .bind(initial_locked_until)
            .fetch_one(&pool)
            .await
            .map_err(|_| Unavailable::new(CAPABILITY))?;

            let count: i32 = row.get("attempt_count");
            let locked_until: Option<i64> = row.get("locked_until");
            if count <= limit {
                Ok(Attempts::Permitted)
            } else {
                let until = locked_until.unwrap_or(next_locked_until);
                Ok(Attempts::Exhausted {
                    until: Timestamp::from_millis(until),
                })
            }
        })
    }

    fn clear(&self, name: PrincipalName) -> PortFuture<'_, ()> {
        let pool = self.pool.clone();
        Box::pin(async move {
            sqlx::query("DELETE FROM attempt_window WHERE principal_name = $1")
                .bind(name.as_str())
                .execute(&pool)
                .await
                .map_err(|_| Unavailable::new(CAPABILITY))?;
            Ok(())
        })
    }
}
