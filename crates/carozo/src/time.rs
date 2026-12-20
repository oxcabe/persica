//! Instants and durations as values.
//!
//! The core never reads a clock. A use case that depends on the current time
//! receives a [`Timestamp`] from its caller, and a configured duration arrives
//! as a [`Lifetime`]. The two types are separate, so arithmetic cannot mix an
//! instant with a duration.

use core::fmt;

/// The number of milliseconds in one second, which is the one unit conversion
/// that the wire format requires.
const MILLIS_PER_SECOND: i64 = 1_000;

/// An instant, measured in whole milliseconds since the Unix epoch.
///
/// Milliseconds are the storage unit, because `exp`, `iat`, `nbf`, and
/// `auth_time` are compared with millisecond precision inside the core. The
/// wire format carries a NumericDate in whole seconds, and
/// [`from_numeric_date`] and [`to_numeric_date`] are the only conversions
/// between the two.
///
/// # Security invariant
///
/// The value arrives from the caller. The core reads no clock, so a use case
/// that expires a token, checks a session, or derives a key retirement instant
/// compares against the `Timestamp` in its capability context. Every
/// comparison is against that value, and never against the host clock.
///
/// ```compile_fail,E0308
/// # use carozo::{Lifetime, Timestamp};
/// // A `Timestamp` is an instant and a `Lifetime` is a duration. The compiler
/// // refuses to assign one to the other, so expiry arithmetic cannot silently
/// // mix the two units.
/// let instant: Timestamp = Lifetime::from_secs(60).unwrap();
/// ```
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp(i64);

impl Timestamp {
    /// The Unix epoch, which is the origin of every instant.
    pub const UNIX_EPOCH: Timestamp = Timestamp(0);

    /// Creates an instant from a count of milliseconds since the Unix epoch.
    ///
    /// # Security invariant
    ///
    /// A negative value denotes an instant before the Unix epoch. The
    /// constructor accepts it, because a value read from a peer can carry any
    /// sign, and validation belongs to the caller that compares the instant
    /// against a bound.
    #[must_use]
    pub const fn from_millis(millis: i64) -> Timestamp {
        Timestamp(millis)
    }

    /// Returns the count of milliseconds since the Unix epoch.
    ///
    /// # Security invariant
    ///
    /// The value is the stored millisecond count, so a caller that feeds it to
    /// a NumericDate field must convert through [`to_numeric_date`] first.
    #[must_use]
    pub const fn as_millis(self) -> i64 {
        self.0
    }

    /// Adds a duration, and reports an overflow instead of wrapping.
    ///
    /// # Security invariant
    ///
    /// A wrapped instant can move an expiry into the past or into the far
    /// future. The method returns `None` when the duration does not fit a
    /// signed millisecond count or when the sum leaves that range, and the
    /// caller must treat the result as a fault rather than as a valid instant.
    #[must_use]
    pub fn checked_add(self, lifetime: Lifetime) -> Option<Timestamp> {
        let delta = i64::try_from(lifetime.0).ok()?;
        self.0.checked_add(delta).map(Timestamp)
    }

    /// Subtracts a duration, and reports an underflow instead of wrapping.
    ///
    /// # Security invariant
    ///
    /// The method returns `None` when the duration does not fit a signed
    /// millisecond count or when the difference leaves that range. A caller
    /// that derives a retention boundary must treat the result as a fault
    /// rather than as a valid instant.
    #[must_use]
    pub fn checked_sub(self, lifetime: Lifetime) -> Option<Timestamp> {
        let delta = i64::try_from(lifetime.0).ok()?;
        self.0.checked_sub(delta).map(Timestamp)
    }

    /// Renders the instant as an RFC 3339 string in UTC.
    ///
    /// The function returns `None` when the instant lies outside the calendar
    /// range that RFC 3339 can express. An operator-facing surface uses this
    /// method, and the wire format uses [`to_numeric_date`] instead.
    ///
    /// # Security invariant
    ///
    /// The rendered string denotes exactly the stored millisecond, so an audit
    /// record cannot disagree with the instant that the decision used. The
    /// method performs no rounding.
    #[must_use]
    pub fn to_rfc3339(self) -> Option<String> {
        jiff::Timestamp::from_millisecond(self.0)
            .ok()
            .map(|instant| instant.to_string())
    }
}

impl fmt::Display for Timestamp {
    /// Writes the NumericDate form, which is whole seconds since the Unix
    /// epoch.
    ///
    /// # Security invariant
    ///
    /// The written value is floored to whole seconds, so it never denotes an
    /// instant later than the stored one. A surface that must show the
    /// millisecond uses [`Timestamp::to_rfc3339`].
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", to_numeric_date(*self))
    }
}

/// A duration, measured in whole milliseconds and never negative.
///
/// A `Lifetime` is a configured or derived span, such as the lifetime of an
/// access token. It is not an instant, and the two types cannot be assigned to
/// each other.
///
/// # Security invariant
///
/// The value is unsigned, so an invalid state is unrepresentable: a duration
/// cannot be negative. Every constructor that multiplies returns `None` on
/// overflow, so a configured lifetime can never wrap into a short one.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct Lifetime(u64);

impl Lifetime {
    /// A duration of zero milliseconds.
    pub const ZERO: Lifetime = Lifetime(0);

    /// Creates a duration from a count of milliseconds.
    ///
    /// # Security invariant
    ///
    /// The argument is unsigned, so the result cannot be a negative duration.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Lifetime {
        Lifetime(millis)
    }

    /// Creates a duration from a count of whole seconds.
    ///
    /// # Security invariant
    ///
    /// The multiplication by one thousand reports overflow as `None` instead
    /// of wrapping, so a large configured value cannot become a short
    /// duration.
    #[must_use]
    pub const fn from_secs(seconds: u64) -> Option<Lifetime> {
        match seconds.checked_mul(MILLIS_PER_SECOND as u64) {
            Some(millis) => Some(Lifetime(millis)),
            None => None,
        }
    }

    /// Returns the count of whole milliseconds.
    ///
    /// # Security invariant
    ///
    /// The value is the unit that the core compares and stores, so a caller
    /// that writes seconds must divide by one thousand and state the rounding
    /// it intends.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// Returns the count of whole seconds, rounded down.
    ///
    /// # Security invariant
    ///
    /// The rounding is toward zero, so the returned second never denotes a
    /// span longer than the stored duration. A shorter span can expire a grant
    /// early, which fails closed.
    #[must_use]
    pub const fn as_secs(self) -> u64 {
        self.0 / (MILLIS_PER_SECOND as u64)
    }

    /// Adds a duration, and reports an overflow instead of wrapping.
    ///
    /// # Security invariant
    ///
    /// The method returns `None` when the sum exceeds the representable range,
    /// so a caller cannot derive a lifetime that wraps into a short one.
    #[must_use]
    pub const fn checked_add(self, other: Lifetime) -> Option<Lifetime> {
        match self.0.checked_add(other.0) {
            Some(millis) => Some(Lifetime(millis)),
            None => None,
        }
    }

    /// Subtracts a duration, and reports an underflow instead of wrapping.
    ///
    /// # Security invariant
    ///
    /// The method returns `None` when the subtrahend is longer than the
    /// minuend, so a duration can never become negative through arithmetic.
    #[must_use]
    pub const fn checked_sub(self, other: Lifetime) -> Option<Lifetime> {
        match self.0.checked_sub(other.0) {
            Some(millis) => Some(Lifetime(millis)),
            None => None,
        }
    }
}

impl fmt::Display for Lifetime {
    /// Writes the count of whole seconds, rounded down.
    ///
    /// # Security invariant
    ///
    /// The written value never denotes a span longer than the stored duration,
    /// so a reader cannot overestimate a lifetime.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.as_secs())
    }
}

/// Converts an instant to a NumericDate, which is whole seconds since the Unix
/// epoch rounded down.
///
/// RFC 7519 section 2 defines the NumericDate. The core stores milliseconds, so
/// this function is the single place where the unit changes.
///
/// # Security invariant
///
/// The rounding is a floor, including for instants before the Unix epoch, so
/// the returned second never denotes an instant later than the stored one. An
/// expiry that moves earlier fails closed. An expiry that moved later would
/// extend a credential, which is why the direction matters.
///
/// ```
/// # use carozo::{Timestamp, to_numeric_date};
/// assert_eq!(to_numeric_date(Timestamp::from_millis(1_500)), 1);
/// assert_eq!(to_numeric_date(Timestamp::from_millis(-1_500)), -2);
/// ```
#[must_use]
pub const fn to_numeric_date(at: Timestamp) -> i64 {
    at.as_millis().div_euclid(MILLIS_PER_SECOND)
}

/// Converts a NumericDate, which is whole seconds since the Unix epoch, to an
/// instant.
///
/// # Security invariant
///
/// The multiplication by one thousand reports overflow as `None` instead of
/// wrapping, so a peer cannot send a second count that converts into an
/// unrelated instant. A caller must reject the value when the result is
/// `None`.
///
/// ```
/// # use carozo::{Timestamp, from_numeric_date};
/// assert_eq!(from_numeric_date(0), Some(Timestamp::UNIX_EPOCH));
/// assert_eq!(from_numeric_date(i64::MAX), None);
/// ```
#[must_use]
pub const fn from_numeric_date(seconds: i64) -> Option<Timestamp> {
    match seconds.checked_mul(MILLIS_PER_SECOND) {
        Some(millis) => Some(Timestamp::from_millis(millis)),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        // Every instant floors to a second that is not later than the instant
        // itself, and the remainder is under one second.
        #[test]
        fn numeric_date_never_exceeds_the_instant(millis in any::<i64>()) {
            let at = Timestamp::from_millis(millis);
            let second = to_numeric_date(at);
            if let Some(back) = from_numeric_date(second) {
                let back = back.as_millis();
                prop_assert!(back <= millis);
                let remainder = millis.checked_sub(back);
                prop_assert!(remainder.is_some_and(|value| value < MILLIS_PER_SECOND));
            }
        }

        // A converted value round-trips when the multiplication does not
        // overflow, which is the property that the NumericDate contract needs.
        #[test]
        fn numeric_date_round_trips_within_range(millis in -2_500_000_000_000i64..2_500_000_000_000) {
            let at = Timestamp::from_millis(millis);
            let second = to_numeric_date(at);
            let back = from_numeric_date(second).expect("the value is inside the range");
            prop_assert!(back <= at);
            prop_assert_eq!(second, to_numeric_date(back));
        }

        // Instant arithmetic reports overflow, so a sum either is exact or is
        // refused. A refusal happens when the duration does not fit a signed
        // millisecond count, or when the mathematical sum leaves the range.
        #[test]
        fn timestamp_addition_is_exact_or_refused(base in any::<i64>(), delta in any::<u64>()) {
            let at = Timestamp::from_millis(base);
            let lifetime = Lifetime::from_millis(delta);
            let sum = i128::from(base) + i128::from(delta);
            match at.checked_add(lifetime) {
                Some(result) => prop_assert_eq!(i128::from(result.as_millis()), sum),
                None => prop_assert!(
                    i128::from(delta) > i128::from(i64::MAX) || sum > i128::from(i64::MAX)
                ),
            }
        }

        // Subtraction reports underflow rather than wrapping.
        #[test]
        fn timestamp_subtraction_is_exact_or_refused(base in any::<i64>(), delta in any::<u64>()) {
            let at = Timestamp::from_millis(base);
            let lifetime = Lifetime::from_millis(delta);
            let difference = i128::from(base) - i128::from(delta);
            match at.checked_sub(lifetime) {
                Some(result) => prop_assert_eq!(i128::from(result.as_millis()), difference),
                None => prop_assert!(
                    i128::from(delta) > i128::from(i64::MAX) || difference < i128::from(i64::MIN)
                ),
            }
        }

        // Duration addition over the whole unsigned range either is exact or is
        // refused.
        #[test]
        fn lifetime_addition_is_exact_or_refused(left in any::<u64>(), right in any::<u64>()) {
            let left = Lifetime::from_millis(left);
            let right = Lifetime::from_millis(right);
            let sum = u128::from(left.as_millis()) + u128::from(right.as_millis());
            match left.checked_add(right) {
                Some(result) => prop_assert_eq!(u128::from(result.as_millis()), sum),
                None => prop_assert!(sum > u128::from(u64::MAX)),
            }
        }

        // Duration subtraction refuses an underflow instead of wrapping to a
        // large duration.
        #[test]
        fn lifetime_subtraction_is_exact_or_refused(left in any::<u64>(), right in any::<u64>()) {
            let left = Lifetime::from_millis(left);
            let right = Lifetime::from_millis(right);
            match left.checked_sub(right) {
                Some(result) => {
                    prop_assert!(left.as_millis() >= right.as_millis());
                    prop_assert_eq!(result.as_millis(), left.as_millis() - right.as_millis());
                }
                None => prop_assert!(left.as_millis() < right.as_millis()),
            }
        }

        // A second count converts to milliseconds exactly, or reports overflow.
        #[test]
        fn lifetime_seconds_convert_exactly(seconds in any::<u64>()) {
            match Lifetime::from_secs(seconds) {
                Some(lifetime) => prop_assert_eq!(lifetime.as_millis(), seconds * 1_000),
                None => prop_assert!(seconds > u64::MAX / 1_000),
            }
        }

        // The rendered RFC 3339 form denotes the same millisecond when the
        // calendar can express it.
        #[test]
        fn rfc3339_round_trip_preserves_the_millisecond(millis in any::<i64>()) {
            let at = Timestamp::from_millis(millis);
            if let Some(rendered) = at.to_rfc3339() {
                let parsed = rendered.parse::<jiff::Timestamp>()
                    .expect("the rendered form is a valid RFC 3339 timestamp");
                prop_assert_eq!(parsed.as_millisecond(), millis);
            }
        }
    }

    #[test]
    fn numeric_date_floors_toward_the_past() {
        assert_eq!(to_numeric_date(Timestamp::from_millis(0)), 0);
        assert_eq!(to_numeric_date(Timestamp::from_millis(999)), 0);
        assert_eq!(to_numeric_date(Timestamp::from_millis(1_000)), 1);
        assert_eq!(to_numeric_date(Timestamp::from_millis(1_999)), 1);
        assert_eq!(to_numeric_date(Timestamp::from_millis(-1)), -1);
        assert_eq!(to_numeric_date(Timestamp::from_millis(-1_000)), -1);
        assert_eq!(to_numeric_date(Timestamp::from_millis(-1_001)), -2);
    }

    #[test]
    fn extreme_values_report_overflow_instead_of_wrapping() {
        let at = Timestamp::from_millis(i64::MAX);
        assert_eq!(at.checked_add(Lifetime::from_millis(1)), None);
        assert_eq!(
            at.checked_sub(Lifetime::from_millis(u64::MAX)),
            None,
            "a duration that cannot convert to a signed count reports overflow"
        );

        let at = Timestamp::from_millis(i64::MIN);
        assert_eq!(at.checked_sub(Lifetime::from_millis(1)), None);

        assert_eq!(Lifetime::from_secs(u64::MAX), None);
        assert_eq!(
            Lifetime::from_millis(u64::MAX).checked_add(Lifetime::from_millis(1)),
            None
        );
        assert_eq!(
            Lifetime::from_millis(0).checked_sub(Lifetime::from_millis(1)),
            None
        );
        assert_eq!(from_numeric_date(i64::MAX), None);
        assert_eq!(from_numeric_date(i64::MIN), None);
    }

    #[test]
    fn seconds_round_down() {
        assert_eq!(Lifetime::from_millis(1_999).as_secs(), 1);
        assert_eq!(Lifetime::from_millis(2_000).as_secs(), 2);
        assert_eq!(Lifetime::from_secs(90), Some(Lifetime::from_millis(90_000)));
    }

    #[test]
    fn display_uses_the_floor() {
        assert_eq!(Timestamp::from_millis(1_500).to_string(), "1");
        assert_eq!(Timestamp::from_millis(-1_500).to_string(), "-2");
        assert_eq!(Lifetime::from_millis(1_999).to_string(), "1");
    }

    #[test]
    fn rfc3339_renders_a_known_instant() {
        assert_eq!(
            Timestamp::from_millis(1_700_000_000_000)
                .to_rfc3339()
                .as_deref(),
            Some("2023-11-14T22:13:20Z")
        );
        assert_eq!(Timestamp::from_millis(i64::MAX).to_rfc3339(), None);
    }
}
