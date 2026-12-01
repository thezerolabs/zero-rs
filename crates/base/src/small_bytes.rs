//! A byte string that holds short values inline.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::ops::Deref;

use bytes::Bytes;

/// What fits beside the length without making a `SmallBytes` larger than a
/// [`Bytes`]: the tag of the enum takes the place of a pointer that is never
/// null in the `Bytes`.
const INLINE: usize = size_of::<Bytes>() - size_of::<usize>() - 1;

/// A byte string for routing keys and other short values (DX0102).
///
/// A value of up to [`SmallBytes::MAX_INLINE`] bytes is held in the
/// `SmallBytes` itself, so making, cloning and dropping one allocates
/// nothing. A longer value is a [`Bytes`]: made from a `Bytes`, it shares
/// that buffer; made from a slice, it is copied into a new one.
///
/// It is the size of a `Bytes`. Two values with the same bytes are equal,
/// order and hash alike, and hash as the slice does, so a map keyed by
/// `SmallBytes` can be searched with a `&[u8]`.
#[derive(Clone)]
pub struct SmallBytes(Repr);

#[derive(Clone)]
enum Repr {
    /// `bytes[..len]`. The rest of `bytes` is zero.
    Inline { len: u8, bytes: [u8; INLINE] },
    /// Longer than `INLINE`.
    Shared(Bytes),
}

impl SmallBytes {
    /// The longest value held inline: 23 bytes on a 64-bit target.
    pub const MAX_INLINE: usize = INLINE;

    /// The empty byte string.
    pub const fn new() -> SmallBytes {
        SmallBytes(Repr::Inline {
            len: 0,
            bytes: [0; INLINE],
        })
    }

    /// A copy of `value`: inline if it fits, otherwise in a new buffer.
    pub fn copy_from_slice(value: &[u8]) -> SmallBytes {
        SmallBytes::inline(value)
            .unwrap_or_else(|| SmallBytes(Repr::Shared(Bytes::copy_from_slice(value))))
    }

    fn inline(value: &[u8]) -> Option<SmallBytes> {
        if value.len() > INLINE {
            return None;
        }
        let mut bytes = [0; INLINE];
        bytes[..value.len()].copy_from_slice(value);
        Some(SmallBytes(Repr::Inline {
            len: value.len() as u8,
            bytes,
        }))
    }

    /// The bytes.
    pub fn as_slice(&self) -> &[u8] {
        match &self.0 {
            Repr::Inline { len, bytes } => &bytes[..usize::from(*len)],
            Repr::Shared(bytes) => bytes,
        }
    }

    /// Whether the value is held inline rather than in a buffer of its own.
    pub fn is_inline(&self) -> bool {
        matches!(self.0, Repr::Inline { .. })
    }
}

impl Default for SmallBytes {
    fn default() -> SmallBytes {
        SmallBytes::new()
    }
}

impl Deref for SmallBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsRef<[u8]> for SmallBytes {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Borrow<[u8]> for SmallBytes {
    fn borrow(&self) -> &[u8] {
        self.as_slice()
    }
}

impl PartialEq for SmallBytes {
    fn eq(&self, other: &SmallBytes) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl Eq for SmallBytes {}

impl PartialEq<[u8]> for SmallBytes {
    fn eq(&self, other: &[u8]) -> bool {
        self.as_slice() == other
    }
}

impl PartialOrd for SmallBytes {
    fn partial_cmp(&self, other: &SmallBytes) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SmallBytes {
    fn cmp(&self, other: &SmallBytes) -> Ordering {
        self.as_slice().cmp(other.as_slice())
    }
}

impl Hash for SmallBytes {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_slice().hash(state);
    }
}

impl fmt::Debug for SmallBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "b\"{}\"", self.as_slice().escape_ascii())
    }
}

impl From<&[u8]> for SmallBytes {
    fn from(value: &[u8]) -> SmallBytes {
        SmallBytes::copy_from_slice(value)
    }
}

impl From<&str> for SmallBytes {
    fn from(value: &str) -> SmallBytes {
        SmallBytes::copy_from_slice(value.as_bytes())
    }
}

impl From<Bytes> for SmallBytes {
    /// A short value is copied inline, which lets go of the buffer it was
    /// in; a longer one shares that buffer.
    fn from(value: Bytes) -> SmallBytes {
        SmallBytes::inline(&value).unwrap_or(SmallBytes(Repr::Shared(value)))
    }
}

impl From<Vec<u8>> for SmallBytes {
    fn from(value: Vec<u8>) -> SmallBytes {
        SmallBytes::inline(&value).unwrap_or_else(|| SmallBytes(Repr::Shared(Bytes::from(value))))
    }
}

impl From<String> for SmallBytes {
    fn from(value: String) -> SmallBytes {
        SmallBytes::from(value.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn a_small_bytes_is_no_larger_than_a_bytes() {
        assert!(size_of::<SmallBytes>() <= size_of::<Bytes>());
        assert_eq!(
            SmallBytes::MAX_INLINE,
            size_of::<Bytes>() - size_of::<usize>() - 1
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn on_a_64_bit_target_it_is_32_bytes_and_holds_23_inline() {
        assert_eq!(size_of::<Bytes>(), 32);
        assert_eq!(size_of::<SmallBytes>(), 32);
        assert_eq!(SmallBytes::MAX_INLINE, 23);
    }

    #[test]
    fn values_up_to_the_inline_length_are_inline_and_longer_ones_are_not() {
        let source: Vec<u8> = (0..100).collect();
        for len in 0..source.len() {
            let value = &source[..len];
            let made = [
                SmallBytes::from(value),
                SmallBytes::from(value.to_vec()),
                SmallBytes::from(Bytes::copy_from_slice(value)),
                SmallBytes::copy_from_slice(value),
            ];
            for small in made {
                assert_eq!(small.as_slice(), value);
                assert_eq!(&*small, value);
                assert_eq!(small.len(), len);
                assert_eq!(
                    small.is_inline(),
                    len <= SmallBytes::MAX_INLINE,
                    "{len} bytes"
                );
                assert_eq!(small.clone(), small);
            }
        }
        let text = "k".repeat(30);
        assert_eq!(SmallBytes::from(text.as_str()).as_slice(), text.as_bytes());
        assert_eq!(SmallBytes::from(text.clone()).as_slice(), text.as_bytes());
        assert!(SmallBytes::from("k123").is_inline());
        assert!(SmallBytes::new().is_empty());
        assert_eq!(SmallBytes::default(), SmallBytes::new());
    }

    #[test]
    fn a_long_value_shares_the_buffer_of_the_bytes_it_was_made_from() {
        let long = Bytes::from(vec![7u8; 64]);
        let small = SmallBytes::from(long.clone());
        assert_eq!(small.as_ptr(), long.as_ptr(), "not copied");
        assert_eq!(small.clone().as_ptr(), long.as_ptr());
        let frame = Bytes::from(vec![1u8; 64]);
        let short = SmallBytes::from(frame.slice(..8));
        assert!(short.is_inline(), "a short value lets go of its frame");
        assert_eq!(short.as_slice(), &frame[..8]);
    }

    #[test]
    fn equal_values_compare_and_hash_alike_and_as_their_slices() {
        let inline = SmallBytes::from("alice");
        assert_eq!(inline, SmallBytes::from(Bytes::from_static(b"alice")));
        assert_eq!(inline, b"alice"[..]);
        let long = "a".repeat(40);
        let mut map = HashMap::new();
        map.insert(inline.clone(), 1);
        map.insert(SmallBytes::from(long.as_str()), 2);
        assert_eq!(map.get(&b"alice"[..]), Some(&1));
        assert_eq!(map.get(long.as_bytes()), Some(&2));
        let mut sorted = vec![
            SmallBytes::from(long.as_str()),
            SmallBytes::from("b"),
            SmallBytes::new(),
            SmallBytes::from("ab"),
        ];
        sorted.sort();
        let slices: Vec<&[u8]> = sorted.iter().map(|s| s.as_slice()).collect();
        let mut expected: Vec<&[u8]> = vec![long.as_bytes(), b"b", b"", b"ab"];
        expected.sort();
        assert_eq!(slices, expected);
    }

    #[test]
    fn debug_shows_the_bytes_as_a_byte_string() {
        assert_eq!(format!("{:?}", SmallBytes::from("a\"b\n")), r#"b"a\"b\n""#);
        assert_eq!(
            format!("{:?}", SmallBytes::from(&[0xff_u8][..])),
            r#"b"\xff""#
        );
    }
}
