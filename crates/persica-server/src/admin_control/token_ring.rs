//! Live reloadable administrative Bearer token verifier ring.
//!
//! [`AdminTokenRing`] stores the active SHA-256 [`AdminTokenHash`] behind a
//! synchronous lock so [`AdminControl`](super::AdminControl) verifies incoming
//! Bearer tokens in constant time while `SIGHUP` reloaders swap the verifier
//! atomically without dropping requests.
//!
//! # Security invariant
//!
//! [`fmt::Debug`] never exposes digest bytes, every reload error leaves the
//! previous verifier active, and synchronous lock guards drop before any
//! `.await` point.

use core::fmt;
use std::sync::{Arc, PoisonError, RwLock};

use carozo::{AdminTokenHash, AuditEvent, AuditSink, AuditTrail, Secret, Timestamp};

use crate::admin_auth::{self, AdminTokenLoadError};
use crate::config::AdminConfig;
use crate::diagnostics;

/// Failure returned when reloading the live administrative Bearer token
/// verifier fails and the previous verifier remains active.
///
/// # Security invariant
///
/// No variant carries raw verifier bytes or plaintext tokens, and every
/// failure leaves the previously loaded [`AdminTokenHash`] untouched.
#[derive(Debug)]
pub enum AdminTokenReloadError {
    /// The reloaded configuration omits the `[admin]` table while the admin
    /// listener is already running.
    AdminDisabled,
    /// Reading or validating `admin.token_verifier` failed.
    Load(AdminTokenLoadError),
    /// The blocking reload task aborted unexpectedly.
    TaskFailed(String),
}

impl fmt::Display for AdminTokenReloadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AdminTokenReloadError::AdminDisabled => formatter.write_str(
                "reloaded configuration omits [admin]; keeping previous administrative token verifier",
            ),
            AdminTokenReloadError::Load(error) => write!(formatter, "{error}"),
            AdminTokenReloadError::TaskFailed(message) => {
                write!(formatter, "administrative token reload task failed: {message}")
            }
        }
    }
}

impl std::error::Error for AdminTokenReloadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AdminTokenReloadError::Load(error) => Some(error),
            AdminTokenReloadError::AdminDisabled | AdminTokenReloadError::TaskFailed(_) => None,
        }
    }
}

/// Shared, thread-safe handle to the active administrative Bearer token hash
/// supporting atomic live rotation on `SIGHUP`.
///
/// # Security invariant
///
/// [`fmt::Debug`] never exposes digest bytes. Both [`AdminTokenRing::matches`]
/// and [`AdminTokenRing::replace`] drop the synchronous lock before returning
/// so no lock guard can ever span an `.await` point.
#[derive(Clone)]
pub struct AdminTokenRing {
    inner: Arc<RwLock<AdminTokenHash>>,
}

impl fmt::Debug for AdminTokenRing {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AdminTokenRing(<redacted>)")
    }
}

impl AdminTokenRing {
    /// Creates a new ring holding `initial`.
    #[must_use]
    pub fn new(initial: AdminTokenHash) -> AdminTokenRing {
        AdminTokenRing {
            inner: Arc::new(RwLock::new(initial)),
        }
    }

    /// Checks `candidate` against the active verifier hash in constant time.
    ///
    /// # Security invariant
    ///
    /// Holds the read guard strictly for the in-memory constant-time digest
    /// comparison and releases it before returning.
    #[must_use]
    pub fn matches(&self, candidate: &Secret<String>) -> bool {
        let guard = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        guard.matches(candidate)
    }

    /// Atomically replaces the active verifier hash with `next`.
    ///
    /// # Security invariant
    ///
    /// Holds the write guard strictly for the pointer-sized value swap and
    /// releases it immediately.
    pub fn replace(&self, next: AdminTokenHash) {
        let mut guard = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        *guard = next;
    }

    /// Reloads `admin.token_verifier` from `admin_config` on a blocking thread,
    /// swaps the active verifier atomically on success, and persists
    /// [`AuditEvent::admin_token_verifier_reloaded`].
    ///
    /// # Security invariant
    ///
    /// Preserves mode-`0600`, fixture-opt-in, and canonical SHA-256 checks via
    /// [`admin_auth::load`]. Any failure leaves the previous verifier active.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AdminTokenReloadError`] when `[admin]` is omitted from the
    /// reloaded configuration, when loading or validating the verifier fails,
    /// or when the blocking loader task aborts.
    pub async fn reload_from_config(
        &self,
        admin_config: Option<AdminConfig>,
        audit: &dyn AuditSink,
        now: Timestamp,
    ) -> Result<(), AdminTokenReloadError> {
        let Some(cfg) = admin_config else {
            return Err(AdminTokenReloadError::AdminDisabled);
        };
        let next = tokio::task::spawn_blocking(move || admin_auth::load(&cfg))
            .await
            .map_err(|error| AdminTokenReloadError::TaskFailed(error.to_string()))?
            .map_err(AdminTokenReloadError::Load)?;
        self.replace(next);
        tracing::info!("reloaded administrative token verifier");
        let mut trail = AuditTrail::empty();
        trail.push(AuditEvent::admin_token_verifier_reloaded());
        diagnostics::persist_audit(audit, now, trail).await;
        Ok(())
    }
}
