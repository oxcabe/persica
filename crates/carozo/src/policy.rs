//! The configured lifetimes and lockout rules that a use case reads.

use carozo_crypto::Argon2Params;
use thiserror::Error;

use crate::client::Client;
use crate::time::Lifetime;

/// Default maximum failed sign-in attempts admitted within one counting window.
pub const DEFAULT_LOCKOUT_MAX_ATTEMPTS: u32 = 5;

/// Upper bound on configured maximum failed sign-in attempts per window.
pub const MAX_LOCKOUT_MAX_ATTEMPTS: u32 = 1_000;

/// Default counting window for failed sign-in attempts, in seconds.
pub const DEFAULT_LOCKOUT_WINDOW_SECONDS: u64 = 60;

/// Default lockout cooldown duration once failed attempts hit the threshold, in
/// seconds.
pub const DEFAULT_LOCKOUT_DURATION_SECONDS: u64 = 300;

/// Upper bound on configured lockout window and cooldown durations, in seconds.
pub const MAX_LOCKOUT_SECONDS: u64 = 86_400;

/// Default lifetime for a pushed authorization request URI, in seconds
/// (RFC 9126 section 2.2).
pub const DEFAULT_PAR_REQUEST_LIFETIME_SECONDS: u64 = 60;

/// Minimum accepted lifetime for a pushed authorization request URI, in
/// seconds (RFC 9126 section 2.2).
pub const MIN_PAR_REQUEST_LIFETIME_SECONDS: u64 = 5;

/// Maximum accepted lifetime for a pushed authorization request URI, in
/// seconds (RFC 9126 section 2.2).
pub const MAX_PAR_REQUEST_LIFETIME_SECONDS: u64 = 600;

/// The reason a pushed authorization request lifetime configuration was refused.
///
/// # Security invariant
///
/// Enforces the closed RFC 9126 section 2.2 short-lifetime range
/// (`5..=600` seconds) so pushed request handles cannot persist indefinitely.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum ParLifetimeError {
    /// The configured lifetime lies outside `5..=600` seconds.
    #[error("pushed authorization request lifetime must be between 5 and 600 seconds")]
    OutOfRange,
}

/// Default acceptance lifetime of a stateless `DPoP-Nonce` value, in seconds
/// (two 60-second time buckets).
pub const DEFAULT_DPOP_NONCE_LIFETIME_SECONDS: u64 = 120;

/// Minimum accepted lifetime of a stateless `DPoP-Nonce` value, in seconds.
pub const MIN_DPOP_NONCE_LIFETIME_SECONDS: u64 = 20;

/// Maximum accepted lifetime of a stateless `DPoP-Nonce` value, in seconds.
pub const MAX_DPOP_NONCE_LIFETIME_SECONDS: u64 = 3_600;

/// The reason a DPoP nonce lifetime configuration was refused.
///
/// # Security invariant
///
/// Enforces the closed `20..=3600` second range so stateless `DPoP-Nonce`
/// buckets stay at least 10 seconds wide and bounded below one hour.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum DpopNonceLifetimeError {
    /// The configured lifetime lies outside `20..=3600` seconds.
    #[error("DPoP nonce lifetime must be between 20 and 3600 seconds")]
    OutOfRange,
}

/// Validated sign-in lockout policy applied by [`crate::AttemptLimiter`].
///
/// # Security invariant
///
/// Every bound is positive and capped (`1..=1_000` attempts and `1s..=86_400s`
/// for both the counting window and lockout duration), so an operator cannot
/// configure a zero-attempt permanent lock or an unbounded counter window.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct LockoutPolicy {
    max_attempts: u32,
    window: Lifetime,
    lockout_duration: Lifetime,
}

impl LockoutPolicy {
    /// Creates a validated lockout policy.
    ///
    /// # Error Conditions
    ///
    /// Returns [`LockoutPolicyError`] when `max_attempts` lies outside
    /// `1..=1_000` or when `window` or `lockout_duration` lies outside
    /// `1..=86_400` whole seconds.
    pub fn new(
        max_attempts: u32,
        window: Lifetime,
        lockout_duration: Lifetime,
    ) -> Result<LockoutPolicy, LockoutPolicyError> {
        if !(1..=MAX_LOCKOUT_MAX_ATTEMPTS).contains(&max_attempts) {
            return Err(LockoutPolicyError::MaxAttemptsOutOfRange);
        }
        let min_ms = 1_000u64;
        let max_ms = MAX_LOCKOUT_SECONDS * 1_000;
        if !(min_ms..=max_ms).contains(&window.as_millis()) {
            return Err(LockoutPolicyError::WindowOutOfRange);
        }
        if !(min_ms..=max_ms).contains(&lockout_duration.as_millis()) {
            return Err(LockoutPolicyError::DurationOutOfRange);
        }
        Ok(LockoutPolicy {
            max_attempts,
            window,
            lockout_duration,
        })
    }

    /// Returns the default deployment lockout policy (5 attempts in 60 seconds,
    /// locking out for 300 seconds).
    #[must_use]
    pub const fn default_policy() -> LockoutPolicy {
        LockoutPolicy {
            max_attempts: DEFAULT_LOCKOUT_MAX_ATTEMPTS,
            window: Lifetime::from_millis(DEFAULT_LOCKOUT_WINDOW_SECONDS * 1_000),
            lockout_duration: Lifetime::from_millis(DEFAULT_LOCKOUT_DURATION_SECONDS * 1_000),
        }
    }

    /// Returns the maximum failed sign-in attempts permitted within one window.
    #[must_use]
    pub const fn max_attempts(&self) -> u32 {
        self.max_attempts
    }

    /// Returns the fixed failure-counting window duration.
    #[must_use]
    pub const fn window(&self) -> Lifetime {
        self.window
    }

    /// Returns the duration for which a principal name remains locked out once
    /// `max_attempts` failures occur.
    #[must_use]
    pub const fn lockout_duration(&self) -> Lifetime {
        self.lockout_duration
    }
}

impl Default for LockoutPolicy {
    fn default() -> LockoutPolicy {
        LockoutPolicy::default_policy()
    }
}

/// The reason a [`LockoutPolicy`] configuration was refused.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum LockoutPolicyError {
    /// `max_attempts` is zero or exceeds [`MAX_LOCKOUT_MAX_ATTEMPTS`].
    #[error("lockout max_attempts must be between 1 and 1000")]
    MaxAttemptsOutOfRange,
    /// `window` is shorter than 1 second or longer than [`MAX_LOCKOUT_SECONDS`].
    #[error("lockout window must be between 1 and 86400 seconds")]
    WindowOutOfRange,
    /// `lockout_duration` is shorter than 1 second or longer than [`MAX_LOCKOUT_SECONDS`].
    #[error("lockout duration must be between 1 and 86400 seconds")]
    DurationOutOfRange,
}

/// The six core lifetimes required to construct a deployment [`Policy`].
///
/// # Security invariant
///
/// Naming every lifetime explicitly prevents callers from transposing
/// access-token, refresh-token, authorization-code, identifier-token,
/// parked-request, and session durations at construction time.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct PolicyLifetimes {
    /// Lifetime of an issued access token when a client sets no override.
    pub access_token: Lifetime,
    /// Absolute lifetime ceiling of a rotating refresh-token family.
    pub refresh_token: Lifetime,
    /// Lifetime of an unredeemed authorization code.
    pub authorization_code: Lifetime,
    /// Lifetime of an issued OpenID Connect identifier token.
    pub identifier_token: Lifetime,
    /// Lifetime of a parked authorization request or ceremony challenge.
    pub parked_request: Lifetime,
    /// Lifetime of an authenticated interactive browser session.
    pub session: Lifetime,
}

/// The lifetimes that this deployment applies.
///
/// The type holds durations and nothing else. It names no capability, holds no
/// trait object, and performs no input or output, so it cannot become a
/// service locator.
///
/// # Security invariant
///
/// Every field is a [`Lifetime`], so a millisecond value cannot reach a field
/// that expects seconds. The accessors are the only way to read a lifetime, so
/// a per-client override resolves in one place when the client type arrives,
/// rather than at each call site.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub struct Policy {
    access_token: Lifetime,
    refresh_token: Lifetime,
    authorization_code: Lifetime,
    identifier_token: Lifetime,
    parked_request: Lifetime,
    session: Lifetime,
    par_request: Lifetime,
    require_pushed_authorization_requests: bool,
    cimd_supported: bool,
    dpop_require_nonce: bool,
    dpop_nonce_lifetime: Lifetime,
    argon2_cost: Argon2Params,
}

impl Policy {
    /// Creates the policy from the six named lifetimes with OWASP floor
    /// Argon2id dummy verification cost, RFC 9126 PAR defaults, and RFC 9449
    /// DPoP nonce defaults (`dpop_require_nonce = true`,
    /// `dpop_nonce_lifetime = 120s`).
    ///
    /// # Security invariant
    ///
    /// The constructor takes named validated durations and no capability, so
    /// callers cannot transpose positional lifetimes and the policy cannot
    /// reach outside the core. A configuration adapter supplies every value
    /// from operator configuration.
    #[must_use]
    pub const fn new(lifetimes: PolicyLifetimes) -> Policy {
        Policy {
            access_token: lifetimes.access_token,
            refresh_token: lifetimes.refresh_token,
            authorization_code: lifetimes.authorization_code,
            identifier_token: lifetimes.identifier_token,
            parked_request: lifetimes.parked_request,
            session: lifetimes.session,
            par_request: Lifetime::from_millis(DEFAULT_PAR_REQUEST_LIFETIME_SECONDS * 1_000),
            require_pushed_authorization_requests: false,
            cimd_supported: false,
            dpop_require_nonce: true,
            dpop_nonce_lifetime: Lifetime::from_millis(DEFAULT_DPOP_NONCE_LIFETIME_SECONDS * 1_000),
            argon2_cost: Argon2Params::floor(),
        }
    }

    /// Configures whether the deployment requires a server-issued `DPoP-Nonce`
    /// claim whenever a DPoP proof is presented (RFC 9449 section 8).
    #[must_use]
    pub const fn with_dpop_require_nonce(mut self, require_nonce: bool) -> Policy {
        self.dpop_require_nonce = require_nonce;
        self
    }

    /// Reports whether the deployment requires a server-issued `DPoP-Nonce`
    /// claim on DPoP proofs.
    #[must_use]
    pub const fn dpop_require_nonce(&self) -> bool {
        self.dpop_require_nonce
    }

    /// Configures the stateless `DPoP-Nonce` acceptance lifetime inside the
    /// closed `20..=3600` second range.
    ///
    /// # Security invariant
    ///
    /// Keeps each half-window time bucket between 10 and 1800 seconds so
    /// nonces rotate smoothly without accepting arbitrarily stale proofs.
    ///
    /// # Error Conditions
    ///
    /// Returns [`DpopNonceLifetimeError::OutOfRange`] when `lifetime` lies
    /// outside `20..=3600` seconds.
    pub const fn with_dpop_nonce_lifetime(
        mut self,
        lifetime: Lifetime,
    ) -> Result<Policy, DpopNonceLifetimeError> {
        let min_ms = MIN_DPOP_NONCE_LIFETIME_SECONDS * 1_000;
        let max_ms = MAX_DPOP_NONCE_LIFETIME_SECONDS * 1_000;
        let ms = lifetime.as_millis();
        if ms < min_ms || ms > max_ms {
            return Err(DpopNonceLifetimeError::OutOfRange);
        }
        self.dpop_nonce_lifetime = lifetime;
        Ok(self)
    }

    /// Returns the configured stateless `DPoP-Nonce` acceptance lifetime.
    ///
    /// # Security invariant
    ///
    /// Always lies within `20..=3600` seconds.
    #[must_use]
    pub const fn dpop_nonce_lifetime(&self) -> Lifetime {
        self.dpop_nonce_lifetime
    }

    /// Configures the pushed authorization request URI lifetime inside the
    /// closed `5..=600` second range.
    ///
    /// # Security invariant
    ///
    /// Refuses durations shorter than 5 seconds or longer than 600 seconds so
    /// pushed request handles stay short-lived per RFC 9126 section 2.2.
    ///
    /// # Error Conditions
    ///
    /// Returns [`ParLifetimeError::OutOfRange`] when `lifetime` lies outside
    /// `5..=600` seconds.
    pub const fn with_par_request_lifetime(
        mut self,
        lifetime: Lifetime,
    ) -> Result<Policy, ParLifetimeError> {
        let min_ms = MIN_PAR_REQUEST_LIFETIME_SECONDS * 1_000;
        let max_ms = MAX_PAR_REQUEST_LIFETIME_SECONDS * 1_000;
        let ms = lifetime.as_millis();
        if ms < min_ms || ms > max_ms {
            return Err(ParLifetimeError::OutOfRange);
        }
        self.par_request = lifetime;
        Ok(self)
    }

    /// Returns the lifetime of a pushed authorization request URI.
    ///
    /// # Security invariant
    ///
    /// Always lies within `5..=600` seconds, bounding the exposure window of
    /// every minted `request_uri`.
    #[must_use]
    pub const fn par_request_lifetime(&self) -> Lifetime {
        self.par_request
    }

    /// Configures whether the deployment requires every authorization request
    /// to arrive through Pushed Authorization Requests (RFC 9126 section 4).
    #[must_use]
    pub const fn with_require_pushed_authorization_requests(mut self, required: bool) -> Policy {
        self.require_pushed_authorization_requests = required;
        self
    }

    /// Reports whether the deployment requires Pushed Authorization Requests
    /// for every client at the authorization endpoint.
    #[must_use]
    pub const fn require_pushed_authorization_requests(&self) -> bool {
        self.require_pushed_authorization_requests
    }

    /// Configures whether the deployment advertises support for Client ID
    /// Metadata Documents (`client_id_metadata_document_supported`).
    #[must_use]
    pub const fn with_cimd_supported(mut self, supported: bool) -> Policy {
        self.cimd_supported = supported;
        self
    }

    /// Reports whether the deployment advertises support for Client ID
    /// Metadata Documents in discovery metadata.
    #[must_use]
    pub const fn cimd_supported(&self) -> bool {
        self.cimd_supported
    }

    /// Attaches configured [`Argon2Params`] for unknown-account dummy
    /// verification parity.
    ///
    /// # Security invariant
    ///
    /// The cost is bounded by [`Argon2Params`], ensuring dummy verifications
    /// run at the exact cost configured for real principal verifiers.
    #[must_use]
    pub const fn with_argon2_cost(mut self, argon2_cost: Argon2Params) -> Policy {
        self.argon2_cost = argon2_cost;
        self
    }

    /// Returns the configured [`Argon2Params`] for dummy password verification.
    #[must_use]
    pub const fn argon2_cost(&self) -> Argon2Params {
        self.argon2_cost
    }

    /// Returns the lifetime of an access token.
    ///
    /// # Security invariant
    ///
    /// The returned duration is the configured value, so an access token cannot
    /// outlive the configured window through a unit conversion.
    #[must_use]
    pub const fn access_token_lifetime(&self) -> Lifetime {
        self.access_token
    }

    /// Returns the lifetime of a refresh token.
    ///
    /// # Security invariant
    ///
    /// The returned duration bounds the life of a token family, so a refresh
    /// token cannot outlive its grant.
    #[must_use]
    pub const fn refresh_token_lifetime(&self) -> Lifetime {
        self.refresh_token
    }

    /// Returns the lifetime of an authorization code.
    ///
    /// # Security invariant
    ///
    /// The returned duration bounds the window in which a code can be
    /// redeemed, so a leaked code has a bounded use.
    #[must_use]
    pub const fn authorization_code_lifetime(&self) -> Lifetime {
        self.authorization_code
    }

    /// Returns the lifetime of an identifier token.
    ///
    /// # Security invariant
    ///
    /// The returned duration bounds the life of an identifier token, so a
    /// relying party cannot accept one past its configured expiry.
    #[must_use]
    pub const fn identifier_token_lifetime(&self) -> Lifetime {
        self.identifier_token
    }

    /// Returns the lifetime of a parked authorization request.
    ///
    /// # Security invariant
    ///
    /// The returned duration bounds the window between authorization start and
    /// consent completion independently of the authorization code lifetime.
    #[must_use]
    pub const fn parked_request_lifetime(&self) -> Lifetime {
        self.parked_request
    }

    /// Returns the lifetime of an authenticated session.
    ///
    /// # Security invariant
    ///
    /// The returned duration bounds how long an interactive session remains
    /// live independently of the refresh token lifetime.
    #[must_use]
    pub const fn session_lifetime(&self) -> Lifetime {
        self.session
    }

    /// Returns the access-token lifetime that applies to one client.
    ///
    /// The merge happens here and nowhere else, so a per-client override
    /// resolves in one auditable place rather than at each call site.
    ///
    /// # Security invariant
    ///
    /// The override wins only when the client carries one, and the deployment
    /// value applies otherwise, so a client that registers no override cannot
    /// receive an empty or unbounded lifetime. The result is a [`Lifetime`], so
    /// an override cannot be supplied in the wrong unit.
    #[must_use]
    pub const fn access_token_lifetime_for(&self, client: &Client) -> Lifetime {
        let base = match client.access_token_lifetime_override() {
            Some(override_lifetime) => override_lifetime,
            None => self.access_token,
        };
        match client.workload_governance().max_token_lifetime() {
            Some(cap) if cap.as_millis() < base.as_millis() => cap,
            _ => base,
        }
    }

    /// Returns the longest lifetime that this policy assigns to a token using
    /// the deployment defaults.
    ///
    /// A signing key stays published until every token that it signed has
    /// expired. This method considers the deployment defaults alone; call
    /// [`Policy::longest_token_lifetime_for`] when computing retention across
    /// clients that configure an access-token lifetime override. An
    /// authorization code, parked request, or session is not a signed token,
    /// so none of those durations lengthens key retention.
    ///
    /// # Security invariant
    ///
    /// The result is the maximum over the three default token lifetimes, so a
    /// key cannot retire while a token issued under deployment defaults is
    /// still valid.
    #[must_use]
    pub const fn longest_token_lifetime(&self) -> Lifetime {
        longest_of_three(self.access_token, self.refresh_token, self.identifier_token)
    }

    /// Returns the longest lifetime that this policy assigns to a token for a
    /// specific client, accounting for any per-client access-token override.
    ///
    /// # Security invariant
    ///
    /// The result incorporates [`Policy::access_token_lifetime_for`], so a
    /// client whose access-token override exceeds the deployment defaults
    /// extends key retention accordingly.
    #[must_use]
    pub const fn longest_token_lifetime_for(&self, client: &Client) -> Lifetime {
        longest_of_three(
            self.access_token_lifetime_for(client),
            self.refresh_token,
            self.identifier_token,
        )
    }
}

/// Returns the largest of three lifetimes.
const fn longest_of_three(a: Lifetime, b: Lifetime, c: Lifetime) -> Lifetime {
    let mut longest = a;
    if b.as_millis() > longest.as_millis() {
        longest = b;
    }
    if c.as_millis() > longest.as_millis() {
        longest = c;
    }
    longest
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn lifetime_strategy() -> impl Strategy<Value = Lifetime> {
        (0u64..1_000_000_000).prop_map(Lifetime::from_millis)
    }

    fn make_policy(
        access: Lifetime,
        refresh: Lifetime,
        code: Lifetime,
        identifier: Lifetime,
        parked: Lifetime,
        session: Lifetime,
    ) -> Policy {
        Policy::new(PolicyLifetimes {
            access_token: access,
            refresh_token: refresh,
            authorization_code: code,
            identifier_token: identifier,
            parked_request: parked,
            session,
        })
    }

    fn policy_strategy() -> impl Strategy<Value = Policy> {
        (
            lifetime_strategy(),
            lifetime_strategy(),
            lifetime_strategy(),
            lifetime_strategy(),
            lifetime_strategy(),
            lifetime_strategy(),
        )
            .prop_map(|(access, refresh, code, identifier, parked, session)| {
                make_policy(access, refresh, code, identifier, parked, session)
            })
    }

    proptest! {
        // Every accessor returns the lifetime that the constructor received, so
        // no field can be swapped for another.
        #[test]
        fn accessors_return_the_configured_lifetimes(
            access in lifetime_strategy(),
            refresh in lifetime_strategy(),
            code in lifetime_strategy(),
            identifier in lifetime_strategy(),
            parked in lifetime_strategy(),
            session in lifetime_strategy(),
        ) {
            let policy = make_policy(access, refresh, code, identifier, parked, session);
            prop_assert_eq!(policy.access_token_lifetime(), access);
            prop_assert_eq!(policy.refresh_token_lifetime(), refresh);
            prop_assert_eq!(policy.authorization_code_lifetime(), code);
            prop_assert_eq!(policy.identifier_token_lifetime(), identifier);
            prop_assert_eq!(policy.parked_request_lifetime(), parked);
            prop_assert_eq!(policy.session_lifetime(), session);
        }

        // The longest token lifetime is at least every token lifetime and never
        // shorter than the access token lifetime.
        #[test]
        fn the_longest_token_lifetime_dominates_every_token(policy in policy_strategy()) {
            let longest = policy.longest_token_lifetime();
            prop_assert!(longest >= policy.access_token_lifetime());
            prop_assert!(longest >= policy.refresh_token_lifetime());
            prop_assert!(longest >= policy.identifier_token_lifetime());
        }

        // The authorization code, parked request, and session lifetimes never
        // lengthen key retention.
        #[test]
        fn non_token_lifetimes_do_not_lengthen_key_retention(
            access in lifetime_strategy(),
            refresh in lifetime_strategy(),
            identifier in lifetime_strategy(),
            code in lifetime_strategy(),
            parked in lifetime_strategy(),
            session in lifetime_strategy(),
        ) {
            let with_long = make_policy(access, refresh, code, identifier, parked, session);
            let with_zero = make_policy(
                access,
                refresh,
                Lifetime::ZERO,
                identifier,
                Lifetime::ZERO,
                Lifetime::ZERO,
            );
            prop_assert_eq!(
                with_long.longest_token_lifetime(),
                with_zero.longest_token_lifetime()
            );
        }
    }

    fn fixture_client(override_lifetime: Option<Lifetime>) -> Client {
        use crate::audience::Audience;
        use crate::client::{ClientId, ClientSpec, ClientType};
        use crate::redirect::RegisteredRedirects;
        use crate::scope::Scope;

        let redirects =
            RegisteredRedirects::new(ClientType::Native, &["http://127.0.0.1:5173/callback"])
                .expect("a loopback redirect");
        let id = ClientId::parse("sample-app").expect("a valid identifier");
        let scopes = Scope::parse("example:read").expect("a valid scope");
        let audience = Audience::parse(&["https://api.example.test"]).expect("an absolute URI");
        let mut spec = ClientSpec::interactive(id, redirects, scopes, audience);
        spec.access_token_lifetime = override_lifetime;
        Client::build(spec).expect("valid fixture client")
    }

    #[test]
    fn a_client_override_replaces_the_deployment_lifetime() {
        let policy = make_policy(
            Lifetime::from_millis(900_000),
            Lifetime::from_millis(1_000),
            Lifetime::from_millis(60_000),
            Lifetime::from_millis(300_000),
            Lifetime::from_millis(450_000),
            Lifetime::from_millis(3_600_000),
        );
        let plain = fixture_client(None);
        assert_eq!(
            policy.access_token_lifetime_for(&plain),
            Lifetime::from_millis(900_000)
        );
        assert_eq!(plain.access_token_lifetime_override(), None);
        assert_eq!(
            policy.longest_token_lifetime_for(&plain),
            Lifetime::from_millis(900_000)
        );

        let overridden = fixture_client(Some(Lifetime::from_millis(120_000)));
        assert_eq!(
            policy.access_token_lifetime_for(&overridden),
            Lifetime::from_millis(120_000)
        );
        assert_eq!(
            overridden.access_token_lifetime_override(),
            Some(Lifetime::from_millis(120_000))
        );
        assert_eq!(
            policy.longest_token_lifetime_for(&overridden),
            Lifetime::from_millis(300_000)
        );

        let longer = fixture_client(Some(Lifetime::from_millis(1_800_000)));
        assert_eq!(
            policy.longest_token_lifetime_for(&longer),
            Lifetime::from_millis(1_800_000)
        );
    }

    #[test]
    fn a_zero_policy_reports_zero() {
        let policy = make_policy(
            Lifetime::ZERO,
            Lifetime::ZERO,
            Lifetime::ZERO,
            Lifetime::ZERO,
            Lifetime::ZERO,
            Lifetime::ZERO,
        );
        assert_eq!(policy.longest_token_lifetime(), Lifetime::ZERO);
    }

    #[test]
    fn the_longest_lifetime_is_the_refresh_token_when_it_is_the_largest() {
        let policy = make_policy(
            Lifetime::from_millis(1_000),
            Lifetime::from_millis(900_000),
            Lifetime::from_millis(60_000),
            Lifetime::from_millis(5_000),
            Lifetime::from_millis(450_000),
            Lifetime::from_millis(3_600_000),
        );
        assert_eq!(
            policy.longest_token_lifetime(),
            Lifetime::from_millis(900_000)
        );
    }

    #[test]
    fn lockout_policy_enforces_closed_bounds() {
        let default = LockoutPolicy::default();
        assert_eq!(default.max_attempts(), DEFAULT_LOCKOUT_MAX_ATTEMPTS);
        assert_eq!(default.window(), Lifetime::from_millis(60_000));
        assert_eq!(default.lockout_duration(), Lifetime::from_millis(300_000));

        assert_eq!(
            LockoutPolicy::new(
                0,
                Lifetime::from_millis(60_000),
                Lifetime::from_millis(60_000)
            ),
            Err(LockoutPolicyError::MaxAttemptsOutOfRange)
        );
        assert_eq!(
            LockoutPolicy::new(
                MAX_LOCKOUT_MAX_ATTEMPTS + 1,
                Lifetime::from_millis(60_000),
                Lifetime::from_millis(60_000),
            ),
            Err(LockoutPolicyError::MaxAttemptsOutOfRange)
        );
        assert_eq!(
            LockoutPolicy::new(5, Lifetime::from_millis(999), Lifetime::from_millis(60_000)),
            Err(LockoutPolicyError::WindowOutOfRange)
        );
        assert_eq!(
            LockoutPolicy::new(
                5,
                Lifetime::from_millis(60_000),
                Lifetime::from_millis((MAX_LOCKOUT_SECONDS + 1) * 1_000),
            ),
            Err(LockoutPolicyError::DurationOutOfRange)
        );
    }

    proptest::proptest! {
        #[test]
        fn lockout_policy_accepts_if_and_only_if_all_three_fields_stay_in_bounds(
            max_attempts in 0_u32..=2_000,
            window_ms in 0_u64..=((MAX_LOCKOUT_SECONDS + 10) * 1_000),
            lockout_ms in 0_u64..=((MAX_LOCKOUT_SECONDS + 10) * 1_000),
        ) {
            let result = LockoutPolicy::new(
                max_attempts,
                Lifetime::from_millis(window_ms),
                Lifetime::from_millis(lockout_ms),
            );
            let attempts_ok = (1..=MAX_LOCKOUT_MAX_ATTEMPTS).contains(&max_attempts);
            let window_ok = (1_000..=(MAX_LOCKOUT_SECONDS * 1_000)).contains(&window_ms);
            let duration_ok = (1_000..=(MAX_LOCKOUT_SECONDS * 1_000)).contains(&lockout_ms);
            if attempts_ok && window_ok && duration_ok {
                let policy = result.expect("in-bounds lockout policy must succeed");
                proptest::prop_assert_eq!(policy.max_attempts(), max_attempts);
                proptest::prop_assert_eq!(policy.window().as_millis(), window_ms);
                proptest::prop_assert_eq!(policy.lockout_duration().as_millis(), lockout_ms);
            } else {
                proptest::prop_assert!(result.is_err());
            }
        }
    }

    #[test]
    fn par_policy_defaults_and_bounds_are_enforced() {
        let base = make_policy(
            Lifetime::from_millis(900_000),
            Lifetime::from_millis(86_400_000),
            Lifetime::from_millis(60_000),
            Lifetime::from_millis(300_000),
            Lifetime::from_millis(300_000),
            Lifetime::from_millis(3_600_000),
        );
        assert_eq!(
            base.par_request_lifetime(),
            Lifetime::from_millis(DEFAULT_PAR_REQUEST_LIFETIME_SECONDS * 1_000)
        );
        assert!(!base.require_pushed_authorization_requests());

        assert_eq!(
            base.with_par_request_lifetime(Lifetime::from_millis(4_999)),
            Err(ParLifetimeError::OutOfRange)
        );
        assert_eq!(
            base.with_par_request_lifetime(Lifetime::from_millis(600_001)),
            Err(ParLifetimeError::OutOfRange)
        );
        let min_ok = base
            .with_par_request_lifetime(Lifetime::from_millis(5_000))
            .expect("5 seconds is admitted");
        assert_eq!(min_ok.par_request_lifetime(), Lifetime::from_millis(5_000));
        let max_ok = base
            .with_par_request_lifetime(Lifetime::from_millis(600_000))
            .expect("600 seconds is admitted")
            .with_require_pushed_authorization_requests(true);
        assert_eq!(
            max_ok.par_request_lifetime(),
            Lifetime::from_millis(600_000)
        );
        assert!(max_ok.require_pushed_authorization_requests());
    }

    #[test]
    fn dpop_policy_defaults_and_bounds_are_enforced() {
        let base = make_policy(
            Lifetime::from_millis(900_000),
            Lifetime::from_millis(86_400_000),
            Lifetime::from_millis(60_000),
            Lifetime::from_millis(300_000),
            Lifetime::from_millis(300_000),
            Lifetime::from_millis(3_600_000),
        );
        assert!(base.dpop_require_nonce());
        assert_eq!(
            base.dpop_nonce_lifetime(),
            Lifetime::from_millis(DEFAULT_DPOP_NONCE_LIFETIME_SECONDS * 1_000)
        );
        assert_eq!(
            base.with_dpop_nonce_lifetime(Lifetime::from_millis(19_999)),
            Err(DpopNonceLifetimeError::OutOfRange)
        );
        assert_eq!(
            base.with_dpop_nonce_lifetime(Lifetime::from_millis(3_600_001)),
            Err(DpopNonceLifetimeError::OutOfRange)
        );
        let custom = base
            .with_dpop_nonce_lifetime(Lifetime::from_millis(20_000))
            .expect("20 seconds is admitted")
            .with_dpop_require_nonce(false);
        assert!(!custom.dpop_require_nonce());
        assert_eq!(custom.dpop_nonce_lifetime(), Lifetime::from_millis(20_000));
    }
}
