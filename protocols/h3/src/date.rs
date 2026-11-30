//! The value of the `date` header field.

/// The length of a formatted date.
pub(crate) const DATE_LEN: usize = 29;

const WEEKDAYS: [&[u8; 3]; 7] = [b"Thu", b"Fri", b"Sat", b"Sun", b"Mon", b"Tue", b"Wed"];
const MONTHS: [&[u8; 3]; 12] = [
    b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec", b"Jan", b"Feb",
];

/// Formats a time, given as seconds since the Unix epoch, the way HTTP
/// writes one (RFC 9110, section 5.6.7): `Sun, 06 Nov 1994 08:49:37 GMT`.
///
/// The format has four digits for the year. A later time is given the year
/// 9999.
pub(crate) fn http_date(secs: u64) -> [u8; DATE_LEN] {
    let days = secs / 86_400;
    let in_day = secs % 86_400;

    // The calendar repeats every 400 years, or 146 097 days. Counting years
    // from the first of March puts the leap day at the end of a year, so
    // that the months before it always start on the same day of the year.
    let since_march_0000 = days + 719_468;
    let cycle = since_march_0000 / 146_097;
    let day_of_cycle = since_march_0000 % 146_097;
    let year_of_cycle = (day_of_cycle - day_of_cycle / 1_460 + day_of_cycle / 36_524
        - day_of_cycle / 146_096)
        / 365;
    let day_of_year =
        day_of_cycle - (365 * year_of_cycle + year_of_cycle / 4 - year_of_cycle / 100);
    // Five months starting in March have 153 days, whichever five.
    let month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month + 2) / 5 + 1;
    // January and February belong to the next calendar year.
    let year = (cycle * 400 + year_of_cycle + u64::from(month >= 10)).min(9999);

    let mut out = *b"Thu, 01 Jan 1970 00:00:00 GMT";
    // The first day of the epoch was a Thursday.
    out[..3].copy_from_slice(WEEKDAYS[(days % 7) as usize]);
    digits(&mut out[5..7], day);
    out[8..11].copy_from_slice(MONTHS[month as usize]);
    digits(&mut out[12..16], year);
    digits(&mut out[17..19], in_day / 3_600);
    digits(&mut out[20..22], in_day % 3_600 / 60);
    digits(&mut out[23..25], in_day % 60);
    out
}

/// Fills `out` with `value` in decimal, with leading zeros.
fn digits(out: &mut [u8], mut value: u64) {
    for digit in out.iter_mut().rev() {
        *digit = b'0' + (value % 10) as u8;
        value /= 10;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn date(secs: u64) -> String {
        String::from_utf8(http_date(secs).to_vec()).unwrap()
    }

    #[test]
    fn known_dates_are_formatted_as_http_writes_them() {
        assert_eq!(date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        // The example of RFC 9110.
        assert_eq!(date(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(date(1_000_000_000), "Sun, 09 Sep 2001 01:46:40 GMT");
        assert_eq!(date(86_399), "Thu, 01 Jan 1970 23:59:59 GMT");
        assert_eq!(date(86_400), "Fri, 02 Jan 1970 00:00:00 GMT");
    }

    #[test]
    fn leap_years_follow_the_gregorian_rules() {
        // 2000 is a leap year, 2100 is not, 2024 is.
        assert_eq!(date(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(date(951_868_800), "Wed, 01 Mar 2000 00:00:00 GMT");
        assert_eq!(date(1_709_251_199), "Thu, 29 Feb 2024 23:59:59 GMT");
        assert_eq!(date(1_709_251_200), "Fri, 01 Mar 2024 00:00:00 GMT");
        assert_eq!(date(4_107_456_000), "Sun, 28 Feb 2100 00:00:00 GMT");
        assert_eq!(date(4_107_542_400), "Mon, 01 Mar 2100 00:00:00 GMT");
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
            assert_eq!(date(n * 86_400 + 45_296), expected);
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
    fn times_beyond_the_format_do_not_break_it() {
        // The largest time a nanosecond clock in 64 bits can give.
        assert_eq!(date(18_446_744_073), "Sun, 21 Jul 2554 23:34:33 GMT");
        assert_eq!(date(253_402_300_799), "Fri, 31 Dec 9999 23:59:59 GMT");
        let late = date(u64::MAX);
        assert_eq!(late.len(), DATE_LEN);
        assert!(late.contains(" 9999 "), "{late}");
        assert!(late.ends_with(" GMT"));
    }
}
