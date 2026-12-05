//! The event source (RFC 8620 section 7.3): the changes the application
//! publishes, pushed to a client as `state` events while it holds a `GET`
//! of the event source open.
//!
//! What this follows of the specification is written from memory of its
//! text, not checked against it:
//!
//! * `types` is `*` for every type, or a comma-separated list of type
//!   names: only changes to those types are pushed;
//! * `closeafter` is `state`, to end the response after the first `state`
//!   event, or `no`, to keep it open;
//! * `ping` is a number of seconds: when that long passes with no event
//!   sent, an event called `ping` is sent, whose data is an object with the
//!   interval the server keeps in `interval`; `0` asks for no pings. A
//!   server may keep the interval within bounds, with a minimum of no more
//!   than 30 seconds and a maximum of no less than 300;
//! * each `state` event holds a StateChange object: `@type` is
//!   `StateChange` and `changed` maps each account id to an object of the
//!   new state string of each type that changed.
//!
//! Beyond that: a parameter that is not there is taken as `*`, `no` and `0`
//! (the URL template has all three, so a client sends them); the id of
//! each event is the position of the change, so that a client that
//! reconnects resumes after the last change it had, by sending that id in
//! `last-event-id`; a request with a parameter or an id it cannot read is
//! answered 400 and asks for nothing.

use std::fmt;

use bytes::Bytes;
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::value::RawValue;
use zr_core::{Lsn, Nanos, Position};
use zr_gateway::Message;
use zr_http::{EventFilter, EventStream, HttpRequest, Ping, Step};

use crate::error;
use crate::json::{self, Str};

/// The name of the event each change is sent as.
pub(crate) const STATE: &str = "state";

/// The name of the event sent when nothing else has been for a while.
pub(crate) const PING: &str = "ping";

/// The shortest ping interval kept, in seconds: a client that asks for a
/// shorter one is pinged this often.
pub(crate) const LEAST_PING: u64 = 5;

/// The longest ping interval kept, in seconds: a client that asks for a
/// longer one is pinged this often.
pub(crate) const MOST_PING: u64 = 300;

const SECOND: Nanos = 1_000_000_000;

/// How a StateChange object that is written anew begins.
const BEGIN: &[u8] = b"{\"@type\":\"StateChange\",\"changed\":{";

/// The types of change a client asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Types {
    /// Every type: `*`.
    All,
    /// These types and no others.
    Only(Vec<String>),
}

impl Types {
    fn wants(&self, name: &str) -> bool {
        match self {
            Types::All => true,
            Types::Only(names) => names.iter().any(|wanted| wanted == name),
        }
    }
}

/// What a client asked the event source for.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    types: Types,
    close_after: bool,
    /// The ping interval in seconds, within bounds; zero for no pings.
    ping: u64,
    /// The position of the last change the client had, if it says.
    after: Option<Position>,
}

/// The step that opens the event source for `request`: a subscription to
/// `topic` with `credential`, streamed as `state` events, or a 400 for a
/// request it cannot read.
pub(crate) fn open(request: &HttpRequest, topic: &Bytes, credential: Bytes) -> Step {
    let asked = match asked(request) {
        Ok(asked) => asked,
        Err(detail) => return Step::Respond(error::problem(400, error::PLAIN, detail)),
    };
    let mut message = Message::subscribe(0, topic.clone()).with_credential(credential);
    message.after = asked.after;
    let mut stream =
        EventStream::new(STATE).with_filter(Box::new(StateFilter { types: asked.types }));
    if asked.ping > 0 {
        stream = stream.with_ping(Ping {
            every: asked.ping * SECOND,
            name: PING.into(),
            data: Bytes::from(format!("{{\"interval\":{}}}", asked.ping)),
        });
    }
    if asked.close_after {
        stream = stream.once();
    }
    Step::Events {
        messages: vec![message],
        stream,
    }
}

/// Reads what a request for the event source asks for.
fn asked(request: &HttpRequest) -> Result<Asked, &'static str> {
    let types = match request.query_param("types") {
        None => Types::All,
        Some(types) => {
            types_of(&types).ok_or("types must be * or a comma-separated list of type names")?
        }
    };
    let close_after = match request.query_param("closeafter").as_deref() {
        None | Some(b"no") => false,
        Some(b"state") => true,
        Some(_) => return Err("closeafter must be state or no"),
    };
    let ping = match request.query_param("ping") {
        None => 0,
        Some(ping) => seconds(&ping).ok_or("ping must be a whole number of seconds")?,
    };
    let after = match request.headers.get("last-event-id") {
        None => None,
        Some(id) => Some(
            position(id.trim_ascii())
                .ok_or("last-event-id must be the id of an event: <partition>:<lsn>")?,
        ),
    };
    Ok(Asked {
        types,
        close_after,
        ping,
        after,
    })
}

/// The types in the `types` parameter, if it is `*` or a list of names.
fn types_of(text: &[u8]) -> Option<Types> {
    if text == b"*" {
        return Some(Types::All);
    }
    let text = std::str::from_utf8(text).ok()?;
    let names: Vec<String> = text.split(',').map(str::to_string).collect();
    if names.iter().any(String::is_empty) {
        return None;
    }
    Some(Types::Only(names))
}

/// The ping interval the `ping` parameter asks for, kept within bounds, or
/// zero for none. `None` if it is not a whole number.
fn seconds(text: &[u8]) -> Option<u64> {
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    // A number too long for a u64 is longer than the longest interval.
    let asked = std::str::from_utf8(text)
        .ok()?
        .parse::<u64>()
        .unwrap_or(u64::MAX);
    Some(match asked {
        0 => 0,
        asked => asked.clamp(LEAST_PING, MOST_PING),
    })
}

/// A position written as the id of an event: `<partition>:<lsn>`.
fn position(text: &[u8]) -> Option<Position> {
    let text = std::str::from_utf8(text).ok()?;
    let (partition, lsn) = text.split_once(':')?;
    let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if !digits(partition) || !digits(lsn) {
        return None;
    }
    Some(Position {
        partition: partition.parse().ok()?,
        lsn: Lsn(lsn.parse().ok()?),
    })
}

/// Makes each push the StateChange object a client asked for: only the
/// types it wants, or nothing if the push is not a StateChange object or
/// changed none of them.
struct StateFilter {
    types: Types,
}

impl EventFilter for StateFilter {
    fn data(&self, body: &Bytes) -> Option<Bytes> {
        let text = std::str::from_utf8(body).ok()?;
        let changed = changed(text)?;
        let mut out = Vec::with_capacity(text.len());
        out.extend_from_slice(BEGIN);
        let (kept, left_out) = keep(changed, &self.types, &mut out)?;
        if kept == 0 {
            return None;
        }
        // A carriage return, which JSON allows between values, would be
        // taken for a line end in an event: such a body is written anew.
        if !left_out && !body.contains(&b'\r') {
            return Some(body.clone());
        }
        out.extend_from_slice(b"}}");
        Some(out.into())
    }
}

/// The text of the `changed` member of `text`, if `text` is a StateChange
/// object and nothing else.
fn changed(text: &str) -> Option<&str> {
    struct Change;

    impl<'de> Visitor<'de> for Change {
        type Value = Option<&'de RawValue>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a StateChange object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let (mut kind, mut changed) = (false, None);
            while let Some(Str(name)) = map.next_key()? {
                match &*name {
                    "@type" => {
                        let Str(value) = map.next_value()?;
                        kind = value == "StateChange";
                    }
                    "changed" => changed = Some(map.next_value()?),
                    _ => {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
            }
            Ok(changed.filter(|_| kind))
        }
    }

    let mut reader = serde_json::Deserializer::from_str(text);
    let changed = reader.deserialize_map(Change).ok().flatten()?;
    reader.end().ok()?;
    Some(changed.get())
}

/// The state of each type that changed in one account, in order.
struct TypeStates<'de>(Vec<(Str<'de>, Str<'de>)>);

impl<'de> Deserialize<'de> for TypeStates<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Read;

        impl<'de> Visitor<'de> for Read {
            type Value = TypeStates<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of state strings")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut states = Vec::new();
                while let Some(name) = map.next_key()? {
                    states.push((name, map.next_value()?));
                }
                Ok(TypeStates(states))
            }
        }

        deserializer.deserialize_map(Read)
    }
}

/// Appends to `out` the members of `changed` for each account that changed
/// a type `types` wants, with only those types. Returns how many accounts
/// it wrote and whether it left anything out, or `None` if `changed` is not
/// an object of objects of strings.
fn keep(changed: &str, types: &Types, out: &mut Vec<u8>) -> Option<(usize, bool)> {
    struct Accounts<'a> {
        types: &'a Types,
        out: &'a mut Vec<u8>,
    }

    impl<'de> Visitor<'de> for Accounts<'_> {
        type Value = (usize, bool);

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object of accounts")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let (mut kept, mut left_out) = (0, false);
            while let Some(Str(account)) = map.next_key()? {
                let TypeStates(states) = map.next_value()?;
                let mut wrote = false;
                for (Str(name), Str(state)) in &states {
                    if !self.types.wants(name) {
                        left_out = true;
                        continue;
                    }
                    if !wrote {
                        if kept > 0 {
                            self.out.push(b',');
                        }
                        json::quote(self.out, &account);
                        self.out.extend_from_slice(b":{");
                        kept += 1;
                        wrote = true;
                    } else {
                        self.out.push(b',');
                    }
                    json::quote(self.out, name);
                    self.out.push(b':');
                    json::quote(self.out, state);
                }
                if wrote {
                    self.out.push(b'}');
                } else {
                    left_out = true;
                }
            }
            Ok((kept, left_out))
        }
    }

    let mut reader = serde_json::Deserializer::from_str(changed);
    reader.deserialize_map(Accounts { types, out }).ok()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use zr_http::Version;

    use super::*;

    fn get(target: &str) -> HttpRequest {
        HttpRequest::new(Version::H2, "GET", target)
    }

    fn filter(types: Types, body: &str) -> Option<Value> {
        let body = Bytes::copy_from_slice(body.as_bytes());
        StateFilter { types }
            .data(&body)
            .map(|data| serde_json::from_slice(&data).expect("JSON"))
    }

    #[test]
    fn what_a_client_asks_for_is_read_from_its_parameters() {
        let read = |target: &str| asked(&get(target));
        assert_eq!(
            read("/jmap/eventsource/?types=*&closeafter=no&ping=0"),
            Ok(Asked {
                types: Types::All,
                close_after: false,
                ping: 0,
                after: None,
            })
        );
        assert_eq!(
            read("/jmap/eventsource/?types=Email%2CThread&closeafter=state&ping=60"),
            Ok(Asked {
                types: Types::Only(vec!["Email".to_string(), "Thread".to_string()]),
                close_after: true,
                ping: 60,
                after: None,
            })
        );
        let ping = |ping: &str| {
            read(&format!(
                "/jmap/eventsource/?types=*&closeafter=no&ping={ping}"
            ))
            .unwrap()
            .ping
        };
        assert_eq!(ping("4"), LEAST_PING);
        assert_eq!(ping("301"), MOST_PING);
        assert_eq!(ping("99999999999999999999999"), MOST_PING);
        for bad in [
            "types=&closeafter=no&ping=0",
            "types=a,&closeafter=no&ping=0",
            "types=*&closeafter=&ping=0",
            "types=*&closeafter=no&ping=",
            "types=*&closeafter=no&ping=+5",
            "types=*&closeafter=no&ping=1.5",
            // Each parameter is required.
            "",
            "closeafter=no&ping=0",
            "types=*&ping=0",
            "types=*&closeafter=no",
        ] {
            assert!(read(&format!("/jmap/eventsource/?{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_event_id_is_read_back_as_the_position_it_names() {
        assert_eq!(
            position(b"3:42"),
            Some(Position {
                partition: 3,
                lsn: Lsn(42),
            })
        );
        for bad in [
            "",
            ":",
            "3:",
            ":42",
            "3:42:1",
            "-3:42",
            "3:+42",
            "99999999999:1",
        ] {
            assert_eq!(position(bad.as_bytes()), None, "{bad}");
        }
    }

    #[test]
    fn a_state_change_keeps_only_the_types_asked_for_and_its_accounts_in_order() {
        let change = r#"{"@type":"StateChange","changed":{"B":{"Email":"e1","Thread":"t\"1"},"A":{"Mailbox":"m1"}}}"#;
        let only = |names: &[&str]| Types::Only(names.iter().map(|n| n.to_string()).collect());

        let body = Bytes::from_static(change.as_bytes());
        let kept = StateFilter {
            types: only(&["Thread", "Mailbox"]),
        }
        .data(&body)
        .unwrap();
        assert_eq!(
            std::str::from_utf8(&kept).unwrap(),
            r#"{"@type":"StateChange","changed":{"B":{"Thread":"t\"1"},"A":{"Mailbox":"m1"}}}"#
        );
        assert_eq!(
            filter(only(&["Thread"]), change),
            Some(json!({ "@type": "StateChange", "changed": { "B": { "Thread": "t\"1" } } }))
        );
        assert_eq!(filter(only(&["Calendar"]), change), None);

        // Every type: the body as it came, not a copy.
        let all = StateFilter { types: Types::All }.data(&body).unwrap();
        assert_eq!(all.as_ptr(), body.as_ptr());
    }

    #[test]
    fn what_is_not_a_state_change_object_is_not_sent() {
        for body in [
            "",
            "[]",
            "{}",
            r#"{"@type":"StateChange"}"#,
            r#"{"changed":{}}"#,
            r#"{"@type":1,"changed":{}}"#,
            r#"{"@type":"StateChange","changed":{"A":{"Email":null}}}"#,
            r#"{"@type":"StateChange","changed":{"A":[]}}"#,
            r#"{"@type":"StateChange","changed":{"A":{"Email":"e"}}} x"#,
            r#"{"@type":"StateChange","changed":{}}"#,
        ] {
            assert_eq!(filter(Types::All, body), None, "{body}");
        }
    }
}
