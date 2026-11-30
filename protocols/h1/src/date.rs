//! The `Date` header field value.

const DAYS: [&[u8; 3]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const MONTHS: [&[u8; 3]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// The length of a formatted date.
pub(crate) const DATE_LEN: usize = 29;

/// Formats seconds since the Unix epoch as an IMF-fixdate (RFC 9110 section
/// 5.6.7), for example `Sun, 06 Nov 1994 08:49:37 GMT`.
///
/// Years after 9999 do not fit the format and are shown as 9999.
pub(crate) fn http_date(secs: u64) -> [u8; DATE_LEN] {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let (hour, minute, second) = (rem / 3600, rem % 3600 / 60, rem % 60);

    // Days to a civil date, after Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (yoe + era * 400 + u64::from(month <= 2)).min(9999);
    // The first day of the epoch was a Thursday.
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

/// Writes `value` in decimal, right-aligned and zero-padded, over `out`.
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
    fn the_epoch_and_other_known_days() {
        assert_eq!(text(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(text(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(text(1_709_251_199), "Thu, 29 Feb 2024 23:59:59 GMT");
        assert_eq!(text(1_709_251_200), "Fri, 01 Mar 2024 00:00:00 GMT");
        assert_eq!(text(4_102_444_800), "Fri, 01 Jan 2100 00:00:00 GMT");
        assert_eq!(text(1_735_689_599), "Tue, 31 Dec 2024 23:59:59 GMT");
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
}
