//! The clock in Sydney. Nothing in the workspace has a time zone database, and
//! one zone with one rule does not need it: New South Wales has changed its
//! clocks on the same Sundays since 2008.
use time::{Date, Duration, Month, OffsetDateTime, Time, UtcOffset};

pub const STANDARD: UtcOffset = time::macros::offset!(+10);
pub const DAYLIGHT: UtcOffset = time::macros::offset!(+11);

/// Daylight time runs from 2 am on the first Sunday in October to 3 am on
/// the first Sunday in April. By the clock then in use, both are 16:00 UTC
/// on the Saturday.
pub fn sydney_offset(at: OffsetDateTime) -> UtcOffset {
    let at = at.to_offset(UtcOffset::UTC);
    let change = |month| {
        let first = Date::from_calendar_date(at.year(), month, 1).ok()?;
        let days = (7 - first.weekday().number_days_from_sunday()) % 7;
        let sunday = first.checked_add(Duration::days(days.into()))?;
        let midnight = sunday.with_time(Time::MIDNIGHT).assume_utc();
        midnight.checked_sub(Duration::hours(8))
    };
    match (change(Month::April), change(Month::October)) {
        (Some(ends), Some(starts)) if ends <= at && at < starts => STANDARD,
        _ => DAYLIGHT,
    }
}
