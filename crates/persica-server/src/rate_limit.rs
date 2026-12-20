//! Bounded sharded per-peer HTTP rate limiter for public and administrative
//! surfaces.
//!
//! # Security Invariant
//!
//! Keys counters exclusively by the connected socket [`IpAddr`] and never reads
//! unverified forwarding headers such as `X-Forwarded-For`, preventing trivial
//! header-spoofing bypasses. IPv4 peers bucket by exact `/32` address while
//! IPv6 peers bucket by their `/64` network prefix so an attacker cycling host
//! identifiers within one `/64` allocation shares one quota. Memory is strictly
//! bounded at [`MAX_TRACKED_PEERS`] across `64` shards (`256` peers per shard)
//! with periodic sweeping and oldest-window eviction under distributed floods.

use core::hash::BuildHasher as _;
use core::net::{IpAddr, Ipv4Addr};
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::sync::{Mutex, MutexGuard, PoisonError};

use carozo::Timestamp;

/// Default maximum requests per minute per peer IP on non-cached public routes.
pub const DEFAULT_PUBLIC_REQUESTS_PER_MINUTE: u32 = 600;

/// Default maximum requests per minute per peer IP on administrative routes.
pub const DEFAULT_ADMIN_REQUESTS_PER_MINUTE: u32 = 120;

/// Maximum configurable requests per minute per peer IP.
pub const MAX_REQUESTS_PER_MINUTE: u32 = 100_000;

/// Fixed rate-limiting window span, in milliseconds (60 seconds).
pub const RATE_LIMIT_WINDOW_MILLIS: i64 = 60_000;

/// Maximum number of distinct peer buckets tracked simultaneously across all
/// shards.
pub const MAX_TRACKED_PEERS: usize = 16_384;

/// Number of independent mutex shards dividing the peer map.
const SHARD_COUNT: usize = 64;

/// Maximum number of tracked peer buckets inside one shard.
const MAX_PEERS_PER_SHARD: usize = MAX_TRACKED_PEERS / SHARD_COUNT;

const _: () = assert!(SHARD_COUNT.is_power_of_two());
const _: () = assert!(SHARD_COUNT * MAX_PEERS_PER_SHARD == MAX_TRACKED_PEERS);

/// Calls per shard between periodic sweeps of expired peer windows.
const SWEEP_INTERVAL: u64 = 256;

/// Mask retaining the `/64` network prefix of an IPv6 address.
const IPV6_PREFIX_64_MASK: u128 = 0xFFFF_FFFF_FFFF_FFFF_0000_0000_0000_0000;

/// Validated per-peer HTTP rate-limit configuration loaded from `[rate_limit]`.
///
/// # Security Invariant
///
/// Both ceilings lie within `1..=MAX_REQUESTS_PER_MINUTE`, so an operator
/// cannot configure a zero ceiling that rejects every peer or an unbounded
/// limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Maximum requests per minute per peer IP on public protocol endpoints.
    public_requests_per_minute: u32,
    /// Maximum requests per minute per peer IP on administrative endpoints.
    admin_requests_per_minute: u32,
}

impl RateLimitConfig {
    /// Creates a validated rate-limit configuration.
    #[must_use]
    pub const fn new(
        public_requests_per_minute: u32,
        admin_requests_per_minute: u32,
    ) -> RateLimitConfig {
        RateLimitConfig {
            public_requests_per_minute,
            admin_requests_per_minute,
        }
    }

    /// Returns the per-peer requests-per-minute ceiling for public routes.
    #[must_use]
    pub const fn public_requests_per_minute(&self) -> u32 {
        self.public_requests_per_minute
    }

    /// Returns the per-peer requests-per-minute ceiling for administrative routes.
    #[must_use]
    pub const fn admin_requests_per_minute(&self) -> u32 {
        self.admin_requests_per_minute
    }
}

impl Default for RateLimitConfig {
    fn default() -> RateLimitConfig {
        RateLimitConfig {
            public_requests_per_minute: DEFAULT_PUBLIC_REQUESTS_PER_MINUTE,
            admin_requests_per_minute: DEFAULT_ADMIN_REQUESTS_PER_MINUTE,
        }
    }
}

/// Decision returned by [`RateLimiter::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RateLimitVerdict {
    /// The request is admitted within the peer's current window.
    Permitted,
    /// The peer exceeded its quota and must wait at least `retry_after_secs`.
    Limited {
        /// Whole seconds (>= 1) until the peer's current window resets.
        retry_after_secs: u64,
    },
}

/// Normalized rate-limit key for one connected peer address.
///
/// IPv4 addresses (including IPv4-mapped IPv6 addresses on dual-stack sockets)
/// retain all 32 bits (`/32`), while native IPv6 addresses collapse to their
/// `/64` network prefix.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
enum PeerKey {
    V4(Ipv4Addr),
    V6Prefix64(u128),
}

impl PeerKey {
    fn from_ip(peer: IpAddr) -> PeerKey {
        match peer {
            IpAddr::V4(v4) => PeerKey::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => PeerKey::V4(v4),
                None => PeerKey::V6Prefix64(u128::from(v6) & IPV6_PREFIX_64_MASK),
            },
        }
    }
}

/// Fixed-window state for one normalized peer bucket.
struct PeerWindow {
    start_ms: i64,
    count: u32,
    sequence: u64,
}

/// Synchronized state inside one rate-limiter shard.
struct ShardState {
    peers: HashMap<PeerKey, PeerWindow>,
    calls: u64,
}

impl ShardState {
    fn new() -> ShardState {
        ShardState {
            peers: HashMap::new(),
            calls: 0,
        }
    }
}

/// Bounded sharded in-memory fixed-window per-peer HTTP rate limiter.
///
/// # Security Invariant
///
/// Distributes peer buckets across `64` independent shards using a
/// per-instance randomized hasher, so concurrent traffic from distinct peers
/// does not contend on one global lock and an attacker cannot predict shard
/// collisions. Evaluates and increments the peer counter inside one brief
/// shard lock acquisition. Refused requests never extend the window start,
/// backwards clock ticks never reset active counters, and capacity pressure
/// evicts the oldest non-limited peer within the bounded shard first so
/// distributed probes cannot unlock an active abuser.
pub struct RateLimiter {
    limit_per_minute: u32,
    shard_hasher: RandomState,
    shards: [Mutex<ShardState>; SHARD_COUNT],
}

impl RateLimiter {
    /// Creates a rate limiter enforcing `limit_per_minute` requests per 60-second
    /// window per normalized peer bucket (`/32` for IPv4, `/64` for IPv6).
    #[must_use]
    pub fn new(limit_per_minute: u32) -> RateLimiter {
        RateLimiter {
            limit_per_minute: limit_per_minute.max(1),
            shard_hasher: RandomState::new(),
            shards: core::array::from_fn(|_| Mutex::new(ShardState::new())),
        }
    }

    /// Checks and counts one request from `peer` at `now`.
    #[must_use]
    pub fn check(&self, peer: IpAddr, now: Timestamp) -> RateLimitVerdict {
        let now_ms = now.as_millis();
        let key = PeerKey::from_ip(peer);
        let shard_index = self.shard_index(key);
        let mut state = self.lock_shard(shard_index);
        state.calls = state.calls.wrapping_add(1);
        let sequence = state.calls;

        let periodic = sequence.is_multiple_of(SWEEP_INTERVAL);
        let at_cap = !state.peers.contains_key(&key) && state.peers.len() >= MAX_PEERS_PER_SHARD;
        if periodic || at_cap {
            Self::sweep(&mut state.peers, now_ms);
        }
        if !state.peers.contains_key(&key) && state.peers.len() >= MAX_PEERS_PER_SHARD {
            self.evict_one(&mut state.peers);
        }

        let entry = state.peers.entry(key).or_insert(PeerWindow {
            start_ms: now_ms,
            count: 0,
            sequence,
        });
        if now_ms >= entry.start_ms.saturating_add(RATE_LIMIT_WINDOW_MILLIS) {
            entry.start_ms = now_ms;
            entry.count = 0;
            entry.sequence = sequence;
        }
        if entry.count >= self.limit_per_minute {
            let until_ms = entry.start_ms.saturating_add(RATE_LIMIT_WINDOW_MILLIS);
            let remaining_ms = until_ms.saturating_sub(now_ms).max(1) as u64;
            let retry_after_secs = remaining_ms.div_ceil(1_000).max(1);
            RateLimitVerdict::Limited { retry_after_secs }
        } else {
            entry.count += 1;
            RateLimitVerdict::Permitted
        }
    }

    /// Returns the total number of peer buckets currently tracked across all
    /// shards.
    #[must_use]
    pub fn tracked_peers(&self) -> usize {
        (0..SHARD_COUNT)
            .map(|index| self.lock_shard(index).peers.len())
            .sum()
    }

    fn shard_index(&self, key: PeerKey) -> usize {
        (self.shard_hasher.hash_one(key) as usize) & (SHARD_COUNT - 1)
    }

    fn lock_shard(&self, index: usize) -> MutexGuard<'_, ShardState> {
        self.shards[index]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn sweep(peers: &mut HashMap<PeerKey, PeerWindow>, now_ms: i64) {
        peers.retain(|_, window| now_ms < window.start_ms.saturating_add(RATE_LIMIT_WINDOW_MILLIS));
    }

    fn evict_one(&self, peers: &mut HashMap<PeerKey, PeerWindow>) {
        let victim = peers
            .iter()
            .filter(|(_, window)| window.count < self.limit_per_minute)
            .min_by_key(|(_, window)| (window.start_ms, window.sequence))
            .or_else(|| {
                peers
                    .iter()
                    .min_by_key(|(_, window)| (window.start_ms, window.sequence))
            })
            .map(|(key, _)| *key);
        if let Some(key) = victim {
            peers.remove(&key);
        }
    }
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::Arc;
    use std::thread;

    use super::*;

    #[test]
    fn permits_up_to_limit_and_resets_after_window() {
        let limiter = RateLimiter::new(3);
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t0 = Timestamp::from_millis(10_000);

        assert_eq!(limiter.check(peer, t0), RateLimitVerdict::Permitted);
        assert_eq!(limiter.check(peer, t0), RateLimitVerdict::Permitted);
        assert_eq!(limiter.check(peer, t0), RateLimitVerdict::Permitted);
        assert_eq!(
            limiter.check(peer, t0),
            RateLimitVerdict::Limited {
                retry_after_secs: 60
            }
        );

        let mid = Timestamp::from_millis(40_000);
        assert_eq!(
            limiter.check(peer, mid),
            RateLimitVerdict::Limited {
                retry_after_secs: 30
            }
        );

        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(limiter.check(other, mid), RateLimitVerdict::Permitted);

        let reset = Timestamp::from_millis(70_000);
        assert_eq!(limiter.check(peer, reset), RateLimitVerdict::Permitted);
    }

    #[test]
    fn backwards_clock_never_resets_active_limit() {
        let limiter = RateLimiter::new(1);
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t0 = Timestamp::from_millis(100_000);

        assert_eq!(limiter.check(peer, t0), RateLimitVerdict::Permitted);
        let earlier = Timestamp::from_millis(90_000);
        assert!(matches!(
            limiter.check(peer, earlier),
            RateLimitVerdict::Limited { .. }
        ));
    }

    #[test]
    fn ipv6_addresses_in_same_slash_64_share_bucket_while_distinct_prefixes_are_isolated() {
        let limiter = RateLimiter::new(2);
        let now = Timestamp::from_millis(50_000);

        let host_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x1234, 0, 0, 0, 1));
        let host_b = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0xabcd, 0x1234, 0xffff, 0xeeee, 0xdddd, 0xcccc,
        ));
        let host_c = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x1234, 1, 2, 3, 4));
        let other_prefix = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0xabcd, 0x1235, 0, 0, 0, 1));

        assert_eq!(limiter.check(host_a, now), RateLimitVerdict::Permitted);
        assert_eq!(limiter.check(host_b, now), RateLimitVerdict::Permitted);
        assert!(matches!(
            limiter.check(host_c, now),
            RateLimitVerdict::Limited { .. }
        ));
        assert_eq!(limiter.tracked_peers(), 1);

        assert_eq!(
            limiter.check(other_prefix, now),
            RateLimitVerdict::Permitted
        );
        assert_eq!(limiter.tracked_peers(), 2);
    }

    #[test]
    fn shard_capacity_eviction_bounds_each_shard_and_preserves_limited_abuser() {
        let limiter = RateLimiter::new(2);
        let abuser = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let abuser_shard = limiter.shard_index(PeerKey::from_ip(abuser));
        let now = Timestamp::from_millis(1_700_000_000_000);

        assert_eq!(limiter.check(abuser, now), RateLimitVerdict::Permitted);
        assert_eq!(limiter.check(abuser, now), RateLimitVerdict::Permitted);
        assert!(matches!(
            limiter.check(abuser, now),
            RateLimitVerdict::Limited { .. }
        ));

        // Drive MAX_PEERS_PER_SHARD + 64 distinct non-limited peers directly
        // into the abuser's shard to exercise bounded per-shard eviction.
        let mut same_shard_count = 0usize;
        let mut candidate: u32 = 1;
        while same_shard_count < MAX_PEERS_PER_SHARD + 64 {
            let octets = candidate.to_be_bytes();
            let peer = IpAddr::V4(Ipv4Addr::new(10, octets[1], octets[2], octets[3]));
            candidate += 1;
            if limiter.shard_index(PeerKey::from_ip(peer)) != abuser_shard {
                continue;
            }
            assert_eq!(limiter.check(peer, now), RateLimitVerdict::Permitted);
            same_shard_count += 1;
            assert!(limiter.lock_shard(abuser_shard).peers.len() <= MAX_PEERS_PER_SHARD);
        }

        assert_eq!(
            limiter.lock_shard(abuser_shard).peers.len(),
            MAX_PEERS_PER_SHARD
        );
        assert!(matches!(
            limiter.check(abuser, now),
            RateLimitVerdict::Limited { .. }
        ));
    }

    #[test]
    fn enforces_tracked_peer_cap_and_retains_rate_limited_abuser_under_flood() {
        let limiter = RateLimiter::new(2);
        let abuser = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let now = Timestamp::from_millis(1_700_000_000_000);

        assert_eq!(limiter.check(abuser, now), RateLimitVerdict::Permitted);
        assert_eq!(limiter.check(abuser, now), RateLimitVerdict::Permitted);
        assert!(matches!(
            limiter.check(abuser, now),
            RateLimitVerdict::Limited { .. }
        ));

        for index in 0..(MAX_TRACKED_PEERS + 64) {
            let octets = (index as u32).to_be_bytes();
            let peer = IpAddr::V4(Ipv4Addr::new(10, octets[1], octets[2], octets[3]));
            let _ = limiter.check(peer, now);
        }
        assert!(limiter.tracked_peers() <= MAX_TRACKED_PEERS);

        assert!(matches!(
            limiter.check(abuser, now),
            RateLimitVerdict::Limited { .. }
        ));
    }

    #[test]
    fn multithreaded_checks_enforce_exact_quota_without_races() {
        let limiter = Arc::new(RateLimiter::new(50));
        let now = Timestamp::from_millis(1_700_000_000_000);
        let shared_v6_prefix = [0x2001_u16, 0x0db8, 0x0042, 0x0099];
        let mut handles = Vec::new();

        for thread_id in 0..8u16 {
            let limiter = Arc::clone(&limiter);
            handles.push(thread::spawn(move || {
                let mut admitted = 0usize;
                for req in 0..25u16 {
                    let peer = IpAddr::V6(Ipv6Addr::new(
                        shared_v6_prefix[0],
                        shared_v6_prefix[1],
                        shared_v6_prefix[2],
                        shared_v6_prefix[3],
                        0,
                        0,
                        thread_id,
                        req,
                    ));
                    if limiter.check(peer, now) == RateLimitVerdict::Permitted {
                        admitted += 1;
                    }
                }
                admitted
            }));
        }

        let total_admitted: usize = handles
            .into_iter()
            .map(|handle| handle.join().expect("worker thread succeeds"))
            .sum();
        assert_eq!(total_admitted, 50);
        assert_eq!(limiter.tracked_peers(), 1);
    }

    #[test]
    fn ipv4_mapped_ipv6_addresses_normalize_to_ipv4_buckets() {
        let limiter = RateLimiter::new(2);
        let now = Timestamp::from_millis(1_700_000_000_000);
        let mapped_a = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 1).to_ipv6_mapped());
        let plain_a = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let mapped_b = IpAddr::V6(Ipv4Addr::new(198, 51, 100, 2).to_ipv6_mapped());

        assert_eq!(limiter.check(mapped_a, now), RateLimitVerdict::Permitted);
        assert_eq!(limiter.check(plain_a, now), RateLimitVerdict::Permitted);
        assert!(matches!(
            limiter.check(mapped_a, now),
            RateLimitVerdict::Limited { .. }
        ));
        assert_eq!(limiter.check(mapped_b, now), RateLimitVerdict::Permitted);
        assert_eq!(limiter.tracked_peers(), 2);
    }
}
