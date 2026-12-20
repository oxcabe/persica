//! Bounded singleflight coalescing registry backed by [`tokio::sync::watch`].
//!
//! Coalesces concurrent outbound fetches for the same key behind one detached
//! leader task while enforcing a strict upper bound on distinct in-flight keys.
//!
//! # Security Invariant
//!
//! Every follower subscribes while holding the registry mutex so leader
//! completion can never lose a wakeup. [`SingleflightGuard`] clears its slot
//! before broadcasting the outcome (and on unexpected drop broadcasts
//! [`SingleflightOutcome::Failed`]), preventing stuck slots or leaked waiters.
//! New distinct keys beyond `max_inflight` return
//! [`SingleflightRole::Saturated`] so uncached key bursts cannot cause
//! unbounded memory growth or task fan-out.

use core::hash::Hash;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::watch;

/// Outcome broadcast from one singleflight execution to the leader and every
/// coalesced follower.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SingleflightOutcome<V> {
    /// The singleflight operation is still running.
    Pending,
    /// The singleflight operation completed and produced a value.
    Ready(V),
    /// The singleflight operation failed or aborted before completing.
    Failed,
}

/// RAII guard that removes an active singleflight slot and wakes every waiting
/// caller even when the detached leader task fails, cancels, or panics.
pub(crate) struct SingleflightGuard<K, V>
where
    K: Eq + Hash + Clone,
{
    inflight: Arc<Mutex<HashMap<K, watch::Sender<SingleflightOutcome<V>>>>>,
    key: K,
    tx: watch::Sender<SingleflightOutcome<V>>,
    finished: bool,
}

impl<K, V> SingleflightGuard<K, V>
where
    K: Eq + Hash + Clone,
{
    /// Clears the singleflight slot before broadcasting `outcome` to the
    /// leader and all subscribed followers.
    pub(crate) fn finish(mut self, outcome: SingleflightOutcome<V>) {
        self.clear_slot();
        self.finished = true;
        let _ = self.tx.send(outcome);
    }

    fn clear_slot(&self) {
        let mut map = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
        map.remove(&self.key);
    }
}

impl<K, V> Drop for SingleflightGuard<K, V>
where
    K: Eq + Hash + Clone,
{
    fn drop(&mut self) {
        if !self.finished {
            self.clear_slot();
            let _ = self.tx.send(SingleflightOutcome::Failed);
        }
    }
}

/// Role assigned to a caller entering a [`SingleflightMap`] for one key.
pub(crate) enum SingleflightRole<K, V>
where
    K: Eq + Hash + Clone,
{
    /// This caller owns running the detached operation and awaits completion
    /// on the returned watch receiver alongside any followers.
    Leader(
        SingleflightGuard<K, V>,
        watch::Receiver<SingleflightOutcome<V>>,
    ),
    /// Another caller already owns the operation; await completion on the
    /// returned watch receiver.
    Follower(watch::Receiver<SingleflightOutcome<V>>),
    /// The registry already holds `max_inflight` distinct active keys and
    /// refuses to admit a new key until an active flight finishes.
    Saturated,
}

/// Bounded map of active singleflight keys coalesced over `watch` channels.
pub(crate) struct SingleflightMap<K, V>
where
    K: Eq + Hash + Clone,
{
    inflight: Arc<Mutex<HashMap<K, watch::Sender<SingleflightOutcome<V>>>>>,
    max_inflight: usize,
}

impl<K, V> SingleflightMap<K, V>
where
    K: Eq + Hash + Clone,
{
    /// Creates an empty singleflight registry bounded to at most
    /// `max_inflight` distinct concurrent keys.
    #[must_use]
    pub(crate) fn new(max_inflight: usize) -> Self {
        Self {
            inflight: Arc::new(Mutex::new(HashMap::new())),
            max_inflight,
        }
    }

    /// Acquires singleflight leadership for `key`, subscribes as a follower if
    /// `key` is already in flight, or returns [`SingleflightRole::Saturated`]
    /// when `max_inflight` distinct keys are already active.
    pub(crate) fn enter(&self, key: K) -> SingleflightRole<K, V> {
        let mut inflight = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(existing) = inflight.get(&key) {
            return SingleflightRole::Follower(existing.subscribe());
        }
        if inflight.len() >= self.max_inflight {
            return SingleflightRole::Saturated;
        }
        let (tx, rx) = watch::channel(SingleflightOutcome::Pending);
        inflight.insert(key.clone(), tx.clone());
        drop(inflight);
        SingleflightRole::Leader(
            SingleflightGuard {
                inflight: Arc::clone(&self.inflight),
                key,
                tx,
                finished: false,
            },
            rx,
        )
    }
}

/// Awaits a terminal [`SingleflightOutcome`] on `rx`, returning `Some(value)`
/// on [`SingleflightOutcome::Ready`] and `None` on failure or channel closure.
pub(crate) async fn await_outcome<V: Clone>(
    rx: &mut watch::Receiver<SingleflightOutcome<V>>,
) -> Option<V> {
    let outcome = rx
        .wait_for(|state| !matches!(state, SingleflightOutcome::Pending))
        .await
        .map(|guard| guard.clone());
    match outcome {
        Ok(SingleflightOutcome::Ready(value)) => Some(value),
        Ok(SingleflightOutcome::Pending | SingleflightOutcome::Failed) | Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    use super::*;

    #[tokio::test]
    async fn coalesces_followers_enforces_max_inflight_and_fails_on_guard_drop() {
        let map: SingleflightMap<&'static str, u32> = SingleflightMap::new(2);

        let (guard_a, mut rx_a) = match map.enter("a") {
            SingleflightRole::Leader(g, rx) => (g, rx),
            _ => panic!("first entry for key a must be leader"),
        };
        let mut follower_a = match map.enter("a") {
            SingleflightRole::Follower(rx) => rx,
            _ => panic!("second entry for key a must be follower"),
        };
        let (guard_b, mut rx_b) = match map.enter("b") {
            SingleflightRole::Leader(g, rx) => (g, rx),
            _ => panic!("first entry for key b must be leader"),
        };

        // At capacity (2 distinct keys), a third distinct key saturates while
        // an existing key still admits followers.
        assert!(matches!(map.enter("c"), SingleflightRole::Saturated));
        assert!(matches!(map.enter("b"), SingleflightRole::Follower(_)));

        // Completing key a frees its slot and delivers Ready to leader and follower.
        guard_a.finish(SingleflightOutcome::Ready(42));
        assert_eq!(await_outcome(&mut rx_a).await, Some(42));
        assert_eq!(await_outcome(&mut follower_a).await, Some(42));

        // Dropping guard_b without calling finish clears the slot and sends Failed.
        drop(guard_b);
        let outcome_b = tokio::time::timeout(Duration::from_millis(200), await_outcome(&mut rx_b))
            .await
            .expect("follower must wake promptly on guard drop");
        assert_eq!(outcome_b, None);

        // Both slots are free again, so key c can now become leader.
        assert!(matches!(map.enter("c"), SingleflightRole::Leader(_, _)));
    }
}
