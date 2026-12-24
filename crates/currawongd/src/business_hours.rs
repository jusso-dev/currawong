//! Business hours on the clock in Sydney, for alerts about mail that has
//! stopped. Nothing in the workspace has a time zone database, and one zone
//! with one rule does not need it: New South Wales has changed its clocks on
//! the same Sundays since 2008. Public holidays are not known here.
use time::{Date, Duration, Month, OffsetDateTime, Time, UtcOffset, Weekday};

const STANDARD: UtcOffset = time::macros::offset!(+10);
const DAYLIGHT: UtcOffset = time::macros::offset!(+11);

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

/// Monday to Friday, from `start` to `end` o'clock.
#[derive(Debug, Clone, Copy)]
pub struct BusinessHours {
    pub start: u8,
    pub end: u8,
}

impl BusinessHours {
    /// How much of the time between two moments was business hours.
    pub fn between(&self, from: OffsetDateTime, to: OffsetDateTime) -> Duration {
        let mut total = Duration::ZERO;
        let mut day = from.to_offset(sydney_offset(from)).date();
        let last = to.to_offset(sydney_offset(to)).date();
        while day <= last {
            if !matches!(day.weekday(), Weekday::Saturday | Weekday::Sunday) {
                let open = at_hour(day, self.start).max(from);
                let close = at_hour(day, self.end).min(to);
                total += (close - open).max(Duration::ZERO);
            }
            let Some(next) = day.next_day() else { break };
            day = next;
        }
        total
    }
}

/// `hour` o'clock in Sydney, where 24 is the end of the day. The clocks never
/// change on a weekday, so every hour asked for exists once.
fn at_hour(day: Date, hour: u8) -> OffsetDateTime {
    let local = day.with_time(Time::MIDNIGHT) + Duration::hours(hour.into());
    let daylight = local.assume_offset(DAYLIGHT);
    if sydney_offset(daylight) == DAYLIGHT {
        daylight
    } else {
        local.assume_offset(STANDARD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const HOURS: BusinessHours = BusinessHours { start: 8, end: 18 };

    #[test]
    fn the_clocks_change_at_the_right_second_each_way() {
        for (before, after, offsets) in [
            // First Sundays: 5 April and 4 October 2026, 4 April and 3 October 2027.
            (
                datetime!(2026-04-04 15:59:59 UTC),
                datetime!(2026-04-04 16:00:00 UTC),
                (DAYLIGHT, STANDARD),
            ),
            (
                datetime!(2026-10-03 15:59:59 UTC),
                datetime!(2026-10-03 16:00:00 UTC),
                (STANDARD, DAYLIGHT),
            ),
            (
                datetime!(2027-04-03 15:59:59 UTC),
                datetime!(2027-04-03 16:00:00 UTC),
                (DAYLIGHT, STANDARD),
            ),
            (
                datetime!(2027-10-02 15:59:59 UTC),
                datetime!(2027-10-02 16:00:00 UTC),
                (STANDARD, DAYLIGHT),
            ),
        ] {
            assert_eq!((sydney_offset(before), sydney_offset(after)), offsets);
        }
        // 1 October 2028 is itself the first Sunday.
        assert_eq!(sydney_offset(datetime!(2028-09-30 16:00 UTC)), DAYLIGHT);
        assert_eq!(sydney_offset(datetime!(2028-09-30 15:59 UTC)), STANDARD);
        // Across the new year, in whichever zone the moment is given.
        assert_eq!(sydney_offset(datetime!(2026-12-31 23:30 UTC)), DAYLIGHT);
        assert_eq!(sydney_offset(datetime!(2027-01-01 10:30 +11)), DAYLIGHT);
    }

    #[test]
    fn only_weekday_hours_count() {
        // Friday 5 pm to Monday 9:30 am, winter.
        let friday = datetime!(2026-07-03 17:00 +10);
        let monday = datetime!(2026-07-06 09:30 +10);
        assert_eq!(HOURS.between(friday, monday), Duration::minutes(150));
        let saturday = datetime!(2026-07-04 10:00 +10);
        assert_eq!(
            HOURS.between(saturday, saturday + Duration::DAY),
            Duration::ZERO
        );
        // Overnight on a weekday.
        assert_eq!(
            HOURS.between(
                datetime!(2026-07-01 19:00 +10),
                datetime!(2026-07-02 07:59 +10)
            ),
            Duration::ZERO
        );
        assert_eq!(HOURS.between(monday, friday), Duration::ZERO);
        // A whole week.
        let week = HOURS.between(friday, friday + Duration::WEEK);
        assert_eq!(week, Duration::hours(50));
    }

    /// Opening time moves by an hour in UTC over each changeover weekend.
    #[test]
    fn business_hours_follow_the_clock_over_a_changeover() {
        // Into daylight time: Friday closes at 08:00 UTC, Monday opens at 21:00.
        let friday = datetime!(2026-10-02 07:30 UTC);
        assert_eq!(
            HOURS.between(friday, datetime!(2026-10-04 21:00 UTC)),
            Duration::minutes(30)
        );
        assert_eq!(
            HOURS.between(friday, datetime!(2026-10-04 22:00 UTC)),
            Duration::minutes(90)
        );
        // Out of it: Friday closes at 07:00 UTC, Monday opens at 22:00.
        let friday = datetime!(2026-04-03 06:30 UTC);
        assert_eq!(
            HOURS.between(friday, datetime!(2026-04-05 22:00 UTC)),
            Duration::minutes(30)
        );
        assert_eq!(
            HOURS.between(friday, datetime!(2026-04-05 23:00 UTC)),
            Duration::minutes(90)
        );
        // Round the clock, a changeover weekend adds nothing to the week.
        let all_day = BusinessHours { start: 0, end: 24 };
        let from = datetime!(2026-10-02 00:00 +10);
        let to = datetime!(2026-10-06 00:00 +11);
        assert_eq!(all_day.between(from, to), Duration::hours(48));
    }
}
