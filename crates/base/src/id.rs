//! 128-bit big-endian sortable identifier primitives.
//!
//! [`NamespaceId`], [`KeyScopeId`], and [`NodeId`] are opaque, vendor-neutral
//! 128-bit identifiers whose 16-byte big-endian wire encoding and 32-character
//! lowercase hexadecimal text form preserve numeric sort order.

use std::fmt;
use std::str::FromStr;

use crate::entropy::{Entropy, EntropyError};

/// Failure to parse a 128-bit identifier from hexadecimal text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdParseError;

impl fmt::Display for IdParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("expected 32 hexadecimal digits for a 128-bit identifier")
    }
}

impl std::error::Error for IdParseError {}

macro_rules! define_id128 {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
    ) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub u128);

        impl $name {
            /// The zero / default identifier.
            pub const ZERO: Self = Self(0);

            /// Alias for [`Self::ZERO`], used as the default scope when callers
            /// do not supply one explicitly.
            pub const DEFAULT: Self = Self(0);

            /// Exact byte length of the big-endian wire representation.
            pub const ENCODED_LEN: usize = 16;

            /// Wraps a raw `u128` value.
            pub const fn new(raw: u128) -> Self {
                Self(raw)
            }

            /// Returns the underlying `u128` value.
            pub const fn get(self) -> u128 {
                self.0
            }

            /// Returns `true` when this identifier is zero.
            pub const fn is_zero(self) -> bool {
                self.0 == 0
            }

            /// Encodes as 16 big-endian bytes, preserving sort order under
            /// lexicographical byte comparison.
            pub const fn to_be_bytes(self) -> [u8; 16] {
                self.0.to_be_bytes()
            }

            /// Decodes from 16 big-endian bytes.
            pub const fn from_be_bytes(bytes: [u8; 16]) -> Self {
                Self(u128::from_be_bytes(bytes))
            }

            /// Decodes from a byte slice of length exactly 16.
            pub fn from_slice(bytes: &[u8]) -> Option<Self> {
                let arr: [u8; 16] = bytes.try_into().ok()?;
                Some(Self::from_be_bytes(arr))
            }

            /// Generates a time-sortable 128-bit identifier: the top 48 bits
            /// hold `unix_ms` (truncated to 48 bits) and the low 80 bits come
            /// from `entropy`.
            pub fn generate_at<E: Entropy + ?Sized>(
                unix_ms: u64,
                entropy: &E,
            ) -> Result<Self, EntropyError> {
                let mut bytes = [0u8; 16];
                let ts = (unix_ms & 0x0000_ffff_ffff_ffff).to_be_bytes();
                bytes[..6].copy_from_slice(&ts[2..8]);
                entropy.fill_bytes(&mut bytes[6..])?;
                Ok(Self::from_be_bytes(bytes))
            }

            /// Generates a random 128-bit identifier from `entropy`.
            pub fn generate<E: Entropy + ?Sized>(entropy: &E) -> Result<Self, EntropyError> {
                let mut bytes = [0u8; 16];
                entropy.fill_bytes(&mut bytes)?;
                Ok(Self::from_be_bytes(bytes))
            }
        }

        impl From<u128> for $name {
            fn from(raw: u128) -> Self {
                Self(raw)
            }
        }

        impl From<$name> for u128 {
            fn from(id: $name) -> u128 {
                id.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{:032x}", self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdParseError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(IdParseError);
                }
                u128::from_str_radix(s, 16).map(Self).map_err(|_| IdParseError)
            }
        }
    };
}

define_id128! {
    /// 128-bit sortable namespace identifier (unit of fair queuing, snapshot
    /// migration, and point-in-time recovery).
    pub struct NamespaceId;
}

define_id128! {
    /// 128-bit sortable key-scope identifier (unit of encryption, withholding,
    /// and causal delta filtering).
    pub struct KeyScopeId;
}

define_id128! {
    /// 128-bit sortable globally unique node identifier (origin identity for
    /// causal WAL envelopes and delta cursors).
    pub struct NodeId;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entropy::SimRng;

    #[test]
    fn big_endian_and_hex_preserve_sort_order() {
        let values = [0u128, 1, 255, 256, 1 << 64, u128::MAX - 1, u128::MAX];
        for pair in values.windows(2) {
            let a = NamespaceId::new(pair[0]);
            let b = NamespaceId::new(pair[1]);
            assert!(a < b);
            assert!(a.to_be_bytes() < b.to_be_bytes());
            assert!(a.to_string() < b.to_string());
            assert_eq!(a.to_string().parse::<NamespaceId>().unwrap(), a);
            assert_eq!(NamespaceId::from_slice(&b.to_be_bytes()), Some(b));
        }
        assert!(NamespaceId::from_slice(&[0u8; 15]).is_none());
        assert!("not-hex".parse::<KeyScopeId>().is_err());
        assert!("0123".parse::<NodeId>().is_err());
    }

    #[test]
    fn generate_at_is_time_ordered_and_deterministic() {
        let a = SimRng::new(7);
        let b = SimRng::new(7);
        let id1 = NodeId::generate_at(1_700_000_000_000, &a).unwrap();
        let id2 = NodeId::generate_at(1_700_000_000_000, &b).unwrap();
        let id3 = NodeId::generate_at(1_700_000_000_001, &a).unwrap();
        assert_eq!(id1, id2);
        assert!(id1 < id3);
    }
}
