//! The plain binding: what a topic means.
//!
//! Topics are split at `/`. A routing key is always a single level.
//!
//! * `c/<name>/<key>` is a command, and `c/<name>/<key>/<idem>` a command
//!   with an idempotency key: exactly 32 hex digits, in either case, are the
//!   key itself, most significant digit first, and the gateway derives the
//!   key of any other level with the deployment's routing seed (see
//!   `zr_core::IdemDomain::Mqtt`).
//! * `s/<name>/<key>` is a signal.
//! * `t/<key>` is what a client subscribes to, and where it receives what is
//!   published for `<key>`.
//!
//! No level may be empty.

use bytes::Bytes;

/// What a PUBLISH asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// A command.
    Command {
        name: Bytes,
        key: Bytes,
        /// The fourth level, if there is one: the idempotency key, or what
        /// the gateway derives one from.
        idem: Option<Bytes>,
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
            idem: Some(topic.slice_ref(idem)),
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
                idem: Some(topic("retry-7")),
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
}
