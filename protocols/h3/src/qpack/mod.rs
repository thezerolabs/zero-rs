//! QPACK field compression (RFC 9204), for an endpoint that advertises a
//! dynamic table capacity of zero.
//!
//! Without a dynamic table a field section can only use the static table and
//! literals, so every section is decoded on its own and nothing is ever
//! blocked. What is here:
//!
//! * [`decode_field_section`] and [`encode_field_section`] for the field
//!   sections carried in HEADERS frames.
//! * [`EncoderStream`] and [`DecoderStream`], which check what the peer sends
//!   on its two QPACK streams. With a capacity of zero almost nothing is
//!   legal there.
//! * The prefixed integers and string literals all of these are built from.

mod decoder;
mod encoder;
mod prefix;
mod static_table;
mod streams;

pub use decoder::{DecodeError, Field, decode_field_section};
pub use encoder::{encode_field, encode_field_section, encode_prefix};
pub use prefix::{IntReader, MAX_INT, decode_int, decode_string, encode_int, encode_string};
pub use streams::{DecoderStream, DecoderStreamError, EncoderStream, EncoderStreamError};

/// The number of entries in the static table. Their indices run from zero to
/// one less than this.
pub const STATIC_TABLE_LEN: usize = static_table::ENTRIES.len();

/// The name and value of the static table entry at `index`, if there is one.
pub fn static_entry(index: u64) -> Option<(&'static str, &'static str)> {
    let index = usize::try_from(index).ok()?;
    static_table::ENTRIES.get(index).copied()
}

#[cfg(test)]
mod tests {
    use super::static_table::{BY_NAME, ENTRIES};
    use super::*;

    #[test]
    fn the_static_table_has_the_entries_of_the_rfc() {
        assert_eq!(STATIC_TABLE_LEN, 99);
        assert_eq!(static_entry(0), Some((":authority", "")));
        assert_eq!(static_entry(1), Some((":path", "/")));
        assert_eq!(static_entry(17), Some((":method", "GET")));
        assert_eq!(static_entry(23), Some((":scheme", "https")));
        assert_eq!(static_entry(25), Some((":status", "200")));
        assert_eq!(
            static_entry(52),
            Some(("content-type", "text/html; charset=utf-8"))
        );
        assert_eq!(
            static_entry(54),
            Some(("content-type", "text/plain;charset=utf-8"))
        );
        assert_eq!(static_entry(98), Some(("x-frame-options", "sameorigin")));
        assert_eq!(static_entry(99), None);
        assert_eq!(static_entry(u64::MAX), None);
    }

    #[test]
    fn the_name_index_lists_every_entry_in_order() {
        assert_eq!(BY_NAME.len(), ENTRIES.len());
        let mut seen = [false; 99];
        for (name, index) in BY_NAME {
            assert_eq!(ENTRIES[usize::from(index)].0, name);
            assert!(!std::mem::replace(&mut seen[usize::from(index)], true));
        }
        assert!(seen.iter().all(|&s| s));
        assert!(BY_NAME.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn names_in_the_static_table_are_lowercase() {
        for (name, _) in ENTRIES {
            assert!(!name.bytes().any(|b| b.is_ascii_uppercase()), "{name}");
        }
    }
}
