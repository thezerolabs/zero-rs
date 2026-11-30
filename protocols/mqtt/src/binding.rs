//! The plain binding: what a topic means.
//!
//! Topics are split at `/`. A routing key is always a single level.
//!
//! * `c/<name>/<key>` is a command, and `c/<name>/<key>/<idem>` a command
//!   with an idempotency key.
//! * `s/<name>/<key>` is a signal.
//! * `t/<key>` is what a client subscribes to, and where it receives what is
//!   published for `<key>`.
//!
//! No level may be empty.

use bytes::Bytes;
use zr_core::{IdemKey, hash64};

/// What a PUBLISH asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// A command.
    Command {
        name: Bytes,
        key: Bytes,
        idem: Option<IdemKey>,
    },
    /// A signal.
    Signal { name: Bytes, key: Bytes },
}

/// What a PUBLISH to `topic` asks for, if the topic is one this binding
/// knows.
pub(crate) fn publish_target(topic: &Bytes) -> Option<Target> {
    let mut levels = topic.split(|&b| b == b'/');
    let kind = levels.next()?;
    let name = levels.next()?;
    let key = levels.next()?;
    let idem = levels.next();
    if levels.next().is_some() || name.is_empty() || key.is_empty() {
        return None;
    }
    let (name, key) = (topic.slice_ref(name), topic.slice_ref(key));
    match (kind, idem) {
        (b"c", None) => Some(Target::Command {
            name,
            key,
            idem: None,
        }),
        (b"c", Some(idem)) if !idem.is_empty() => Some(Target::Command {
            name,
            key,
            idem: Some(idem_key(idem)),
        }),
        (b"s", None) => Some(Target::Signal { name, key }),
        _ => None,
    }
}

/// The routing key a topic filter subscribes to, if the filter is one this
/// binding serves: `t/<key>` with a key of one level and no wildcards.
pub(crate) fn subscription_key(filter: &[u8]) -> Option<&[u8]> {
    let key = filter.strip_prefix(b"t/")?;
    let plain = !key.iter().any(|&b| matches!(b, b'/' | b'+' | b'#'));
    (plain && !key.is_empty()).then_some(key)
}

/// The idempotency key for the fourth level of a command topic.
///
/// Exactly 32 hexadecimal digits, in either case, are the key itself, most
/// significant digit first. Anything else is hashed: the high 64 bits are
/// `zr_core::hash64` of the byte 1 followed by the value, and the low 64
/// bits are `zr_core::hash64` of the byte 2 followed by the value.
pub fn idem_key(value: &[u8]) -> IdemKey {
    if value.len() == 32 && value.iter().all(u8::is_ascii_hexdigit) {
        let digits = value.iter().filter_map(|&b| (b as char).to_digit(16));
        return IdemKey(digits.fold(0u128, |key, digit| (key << 4) | u128::from(digit)));
    }
    let mut prefixed = Vec::with_capacity(value.len() + 1);
    prefixed.push(1);
    prefixed.extend_from_slice(value);
    let high = hash64(&prefixed);
    prefixed[0] = 2;
    let low = hash64(&prefixed);
    IdemKey((u128::from(high) << 64) | u128::from(low))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn topic(s: &str) -> Bytes {
        Bytes::copy_from_slice(s.as_bytes())
    }

    #[test]
    fn command_and_signal_topics() {
        assert_eq!(
            publish_target(&topic("c/transfer/acct-1")),
            Some(Target::Command {
                name: topic("transfer"),
                key: topic("acct-1"),
                idem: None
            })
        );
        assert_eq!(
            publish_target(&topic("c/transfer/acct-1/retry-7")),
            Some(Target::Command {
                name: topic("transfer"),
                key: topic("acct-1"),
                idem: Some(idem_key(b"retry-7")),
            })
        );
        assert_eq!(
            publish_target(&topic("s/typing/room-9")),
            Some(Target::Signal {
                name: topic("typing"),
                key: topic("room-9")
            })
        );
    }

    #[test]
    fn other_topics_mean_nothing() {
        let unknown = [
            "c",
            "c/",
            "c/name",
            "c/name/",
            "c//key",
            "c/name/key/",
            "c/name/key/idem/more",
            "s/name",
            "s//key",
            "s/name/",
            "s/name/key/extra",
            "t/key",
            "x/name/key",
            "/c/name/key",
            "C/name/key",
            "cc/name/key",
            "name/key",
            "",
            "/",
            "///",
        ];
        for t in unknown {
            assert_eq!(publish_target(&topic(t)), None, "{t:?}");
        }
    }

    #[test]
    fn subscription_filters() {
        assert_eq!(subscription_key(b"t/room-9"), Some(&b"room-9"[..]));
        assert_eq!(
            subscription_key("t/caf\u{e9}".as_bytes()),
            Some("caf\u{e9}".as_bytes())
        );
        for filter in [
            "t/", "t", "t/a/b", "t/+", "t/#", "t/a+", "t/a#", "#", "+", "c/a/b", "T/a", "",
        ] {
            assert_eq!(subscription_key(filter.as_bytes()), None, "{filter:?}");
        }
    }

    #[test]
    fn hex_idempotency_keys_are_taken_as_they_are() {
        assert_eq!(idem_key(b"00000000000000000000000000000001"), IdemKey(1));
        assert_eq!(
            idem_key(b"0123456789abcdefFEDCBA9876543210"),
            IdemKey(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210)
        );
        assert_eq!(
            idem_key(b"ffffffffffffffffffffffffffffffff"),
            IdemKey(u128::MAX)
        );
    }

    #[test]
    fn other_idempotency_keys_are_hashed() {
        let key = idem_key(b"order-42");
        let high = hash64(b"\x01order-42");
        let low = hash64(b"\x02order-42");
        assert_eq!(key, IdemKey((u128::from(high) << 64) | u128::from(low)));
        assert_eq!(key, idem_key(b"order-42"));
        assert_ne!(key, idem_key(b"order-43"));
        // 31 and 33 hex digits, and 32 characters that are not all hex, are
        // hashed like anything else.
        for value in [
            &b"0000000000000000000000000000001"[..],
            &[b'0'; 33],
            &[b'g'; 32],
        ] {
            let mut prefixed = vec![1u8];
            prefixed.extend_from_slice(value);
            let high = hash64(&prefixed);
            assert_eq!(idem_key(value).0 >> 64, u128::from(high), "{value:?}");
        }
        assert_ne!(idem_key(b"").0, 0);
    }
}
