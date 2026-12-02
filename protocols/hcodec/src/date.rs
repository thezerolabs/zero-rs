//! The value of the `date` header field, which every HTTP version writes
//! the same way.

const DAYS: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// The length of a formatted date.
pub const DATE_LEN: usize = 29;

/// Formats seconds since the Unix epoch as an IMF-fixdate (RFC 9110 section
/// 5.6.7), for example `Sun, 06 Nov 1994 08:49:37 GMT`.
///
/// The format has four digits for the year, so later years are shown as
/// 9999.
pub fn http_date(secs: u64) -> [u8; DATE_LEN] {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (hour, minute, second) = (rem / 3600, rem % 3600 / 60, rem % 60);

    // Days since the epoch to a date in the proleptic Gregorian calendar,
    // counting years from 1 March so that the leap day comes last. The
    // calendar repeats every 400 years, or 146,097 days.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // Five months starting in March have 153 days, whichever five.
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    // January and February belong to the next calendar year.
    let year = (year_of_era + era * 400 + u64::from(month <= 2)).min(9999);
    // 1 January 1970 was a Thursday.
    let weekday = (days + 4) % 7;

    let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
    out[..3].copy_from_slice(DAYS[weekday as usize]);
    put(&mut out[5..7], day);
    out[8..11].copy_from_slice(MONTHS[(month - 1) as usize]);
    put(&mut out[12..16], year);
    put(&mut out[17..19], hour);
    put(&mut out[20..22], minute);
    put(&mut out[23..25], second);
    out
}

/// Writes `value` in decimal over `out`, right-aligned and padded with
/// zeros.
fn put(out: &mut [u8], mut value: u64) {
    for slot in out.iter_mut().rev() {
        *slot = b'0' + (value % 10) as u8;
        value /= 10;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(secs: u64) -> String {
        String::from_utf8(http_date(secs).to_vec()).unwrap()
    }

    #[test]
    fn the_example_of_rfc_9110() {
        assert_eq!(text(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
    }

    #[test]
    fn known_days() {
        assert_eq!(text(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(text(86_399), "Thu, 01 Jan 1970 23:59:59 GMT");
        assert_eq!(text(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(text(1_709_251_199), "Thu, 29 Feb 2024 23:59:59 GMT");
        assert_eq!(text(1_709_251_200), "Fri, 01 Mar 2024 00:00:00 GMT");
        assert_eq!(text(1_735_689_599), "Tue, 31 Dec 2024 23:59:59 GMT");
        assert_eq!(text(4_102_444_800), "Fri, 01 Jan 2100 00:00:00 GMT");
    }

    #[test]
    fn the_epoch_and_other_known_days() {
        assert_eq!(text(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(text(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(text(1_709_251_199), "Thu, 29 Feb 2024 23:59:59 GMT");
        assert_eq!(text(1_709_251_200), "Fri, 01 Mar 2024 00:00:00 GMT");
        assert_eq!(text(4_102_444_800), "Fri, 01 Jan 2100 00:00:00 GMT");
        assert_eq!(text(1_735_689_599), "Tue, 31 Dec 2024 23:59:59 GMT");
    }

    #[test]
    fn known_dates_are_formatted_as_http_writes_them() {
        assert_eq!(text(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        // The example of RFC 9110.
        assert_eq!(text(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(text(1_000_000_000), "Sun, 09 Sep 2001 01:46:40 GMT");
        assert_eq!(text(86_399), "Thu, 01 Jan 1970 23:59:59 GMT");
        assert_eq!(text(86_400), "Fri, 02 Jan 1970 00:00:00 GMT");
    }

    #[test]
    fn leap_years_follow_the_gregorian_rules() {
        // 2000 is a leap year, 2100 is not, 2024 is.
        assert_eq!(text(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(text(951_868_800), "Wed, 01 Mar 2000 00:00:00 GMT");
        assert_eq!(text(1_709_251_199), "Thu, 29 Feb 2024 23:59:59 GMT");
        assert_eq!(text(1_709_251_200), "Fri, 01 Mar 2024 00:00:00 GMT");
        assert_eq!(text(4_107_456_000), "Sun, 28 Feb 2100 00:00:00 GMT");
        assert_eq!(text(4_107_542_400), "Mon, 01 Mar 2100 00:00:00 GMT");
    }

    #[test]
    fn every_day_of_four_centuries_follows_the_one_before() {
        let lengths = [31u64, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let (mut year, mut month, mut day) = (1970u64, 1u64, 1u64);
        for days in 0..146_097u64 {
            let date = text(days * 86_400 + 43_200);
            let expected = format!(
                "{:02} {} {year} 12:00:00 GMT",
                day,
                std::str::from_utf8(MONTHS[month as usize - 1]).unwrap()
            );
            assert_eq!(&date[5..], expected);
            assert_eq!(&date.as_bytes()[..3], DAYS[((days + 4) % 7) as usize]);
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            let length = lengths[month as usize - 1] + u64::from(month == 2 && leap);
            day += 1;
            if day > length {
                day = 1;
                month += 1;
                if month > 12 {
                    month = 1;
                    year += 1;
                }
            }
        }
        assert_eq!((year, month, day), (2370, 1, 1));
    }

    #[test]
    fn every_day_follows_the_one_before() {
        // Walk four centuries a day at a time and check that the date
        // advances by exactly one day each step.
        let month_lengths = |year: u64| {
            let leap =
                year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
            [
                31,
                if leap { 29 } else { 28 },
                31,
                30,
                31,
                30,
                31,
                31,
                30,
                31,
                30,
                31,
            ]
        };
        let names = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        let weekdays = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
        let (mut year, mut month, mut day) = (1970u64, 0usize, 1u64);
        for n in 0..146_097u64 {
            let expected = format!(
                "{}, {day:02} {} {year:04} 12:34:56 GMT",
                weekdays[(n % 7) as usize],
                names[month]
            );
            assert_eq!(text(n * 86_400 + 45_296), expected);
            day += 1;
            if day > month_lengths(year)[month] {
                day = 1;
                month += 1;
                if month == 12 {
                    month = 0;
                    year += 1;
                }
            }
        }
    }

    #[test]
    fn no_input_panics_or_leaves_the_format() {
        let mut secs = 1u64;
        while secs < u64::MAX / 3 {
            let date = http_date(secs);
            assert!(date.is_ascii());
            assert_eq!(&date[25..], b" GMT");
            secs = secs * 3 + 7;
        }
        assert_eq!(&http_date(u64::MAX)[12..16], b"9999");
        assert_eq!(&http_date(253_402_300_800)[12..16], b"9999");
        assert_eq!(text(253_402_300_799), "Fri, 31 Dec 9999 23:59:59 GMT");
    }

    #[test]
    fn every_input_formats_without_panicking() {
        let mut secs = 1u64;
        while secs < u64::MAX / 3 {
            let date = http_date(secs);
            assert!(date.is_ascii());
            secs = secs * 3 + 7;
        }
        assert_eq!(&http_date(u64::MAX)[26..], b"GMT");
        assert_eq!(&http_date(u64::MAX / 1_000_000_000)[26..], b"GMT");
    }

    #[test]
    fn times_beyond_the_format_do_not_break_it() {
        // The largest time a nanosecond clock in 64 bits can give.
        assert_eq!(text(18_446_744_073), "Sun, 21 Jul 2554 23:34:33 GMT");
        assert_eq!(text(253_402_300_799), "Fri, 31 Dec 9999 23:59:59 GMT");
        let late = text(u64::MAX);
        assert_eq!(late.len(), DATE_LEN);
        assert!(late.contains(" 9999 "), "{late}");
        assert!(late.ends_with(" GMT"));
    }
}
