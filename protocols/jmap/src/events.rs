//! The event source (RFC 8620 section 7.3): the changes the application
//! publishes, pushed to a client as `state` events while it holds a `GET`
//! of the event source open.
//!
//! What it follows of section 7.3, as the text has it:
//!
//! * `types`, `closeafter` and `ping` are variables the URL template must
//!   have, so a client sends all three: a request without one, or with one
//!   it cannot read, is answered 400 and asks for nothing;
//! * `types` is `*` for every type, or a comma-separated list of type
//!   names, and only changes to those types are pushed;
//! * `closeafter` is `state`, to end the response after the first `state`
//!   event, or `no`, to keep it open;
//! * `ping` is a number of seconds: when that long passes with no event
//!   sent, an event called `ping` is sent, which sets no new event id and
//!   whose data is an object with the interval the server keeps in
//!   `interval`; `0` asks for no pings. The interval is kept within 5 and
//!   300 seconds: the section lets a server keep it within bounds, with a
//!   minimum of no more than 30 and a maximum of no less than 300;
//! * each `state` event holds a StateChange object (section 7.1): `@type`
//!   is `StateChange`, and `changed` maps each account the user can see
//!   that changed to an object of the new state of each of its types that
//!   changed.
//!
//! The section has the id of a `state` event encode the whole state the
//! user can see, and lets a server use the `last-event-id` of a client that
//! reconnects to send at once what it missed. Here each account has a topic
//! of its own ([`JmapConfig::account_topic`](crate::JmapConfig::account_topic)),
//! and the event source subscribes to the topic of each account the caller
//! can see: those of the settings, or those the application gives when it
//! is asked for each caller's accounts. The id of each event names where
//! the subscription of each account has got to, as
//! `<account>:<partition>:<lsn>` with the account percent-encoded, joined
//! by commas. A client that reconnects with it resumes each account after
//! its position, and is pushed what it missed at once. An id it cannot
//! read, or the part of one for an account the caller does not see, is
//! taken as no position, and the account starts from now, as one does that
//! cannot resume where the client was because the log no longer holds what
//! came after. The section has no event for a stream that falls too far
//! behind: the stream ends, and the client reconnects with the id of the
//! last event it had.

use std::fmt;

use bytes::Bytes;
use serde::de::{DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, Visitor};
use zr_core::{Lsn, Nanos, Position};
use zr_gateway::Message;
use zr_http::{
    EventFilter, EventStream, Filtered, HttpRequest, Lagging, Ping, Step, percent_decode,
    position_text,
};

use crate::config::topic_of;
use crate::json::{self, Str};

/// The name of the event each change is sent as.
pub(crate) const STATE: &str = "state";

/// The name of the event sent when nothing else has been for a while.
pub(crate) const PING: &str = "ping";

/// The `@type` of the object an application publishes on an account's
/// topic when who may see the account has changed:
/// `{"@type":"AccessChanged"}`. Each event source that follows the account
/// ends on it, after an event with no data whose id counts it as had, so
/// that its client reconnects and is given the accounts it may see now.
pub const ACCESS_CHANGED: &str = "AccessChanged";

/// The most accounts one event source follows. A caller who can see more
/// is answered 400 with the `limit` problem, naming this limit as
/// `maxEventSourceAccounts`.
pub const MAX_EVENT_ACCOUNTS: usize = 1024;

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
pub(crate) struct Asked {
    types: Types,
    close_after: bool,
    /// The ping interval in seconds, within bounds; zero for no pings.
    ping: u64,
    /// The id of the last event the client had, from `last-event-id`, as
    /// it came: read for each account once the accounts are known.
    after: Option<Bytes>,
}

/// Reads what a request for the event source asks for, or says why it
/// cannot.
pub(crate) fn asked(request: &HttpRequest) -> Result<Asked, &'static str> {
    let types = request
        .query_param("types")
        .ok_or("types is required: * or a comma-separated list of type names")?;
    let types =
        types_of(&types).ok_or("types must be * or a comma-separated list of type names")?;
    let close_after = match request.query_param("closeafter").as_deref() {
        Some(b"no") => false,
        Some(b"state") => true,
        _ => return Err("closeafter is required: state or no"),
    };
    let ping = request
        .query_param("ping")
        .ok_or("ping is required: a whole number of seconds")?;
    let ping = seconds(&ping).ok_or("ping must be a whole number of seconds")?;
    let after = request.headers.get("last-event-id").cloned();
    Ok(Asked {
        types,
        close_after,
        ping,
        after,
    })
}

/// The step that opens the event source as `asked` says for a caller who
/// can see `accounts`: a subscription to the topic of each, under
/// `state_topic`, with `credential`, streamed as `state` events.
pub(crate) fn open(
    asked: Asked,
    accounts: Vec<String>,
    state_topic: &str,
    credential: &Bytes,
) -> Step {
    let after = match &asked.after {
        Some(id) => resumed(id, &accounts),
        None => vec![None; accounts.len()],
    };
    let messages = accounts
        .iter()
        .zip(after)
        .map(|(account, after)| {
            let mut message = Message::subscribe(0, topic_of(state_topic, account))
                .with_credential(credential.clone());
            message.after = after;
            message
        })
        .collect();
    let filter = StateFilter::new(asked.types, accounts);
    let mut stream = EventStream::new(STATE)
        .with_filter(Box::new(filter))
        .with_lagging(Lagging::Resume);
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
    Step::Events { messages, stream }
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

/// The position after which each of `accounts` resumes, from the id of an
/// event: each part `<account>:<partition>:<lsn>` that names one of them
/// and a position it can read. Any other part is passed over, and an
/// account no part names starts from now.
fn resumed(id: &[u8], accounts: &[String]) -> Vec<Option<Position>> {
    let mut after = vec![None; accounts.len()];
    for part in id.trim_ascii().split(|&b| b == b',') {
        let Some(colon) = part.iter().position(|&b| b == b':') else {
            continue;
        };
        let Some(at) = position(&part[colon + 1..]) else {
            continue;
        };
        let account = percent_decode(&part[..colon], false);
        if let Some(index) = accounts.iter().position(|a| a.as_bytes() == &account[..]) {
            after[index] = Some(at);
        }
    }
    after
}

/// A position as an event id writes it: `<partition>:<lsn>`.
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

/// Writes `account` as an event id names it: each byte other than an ASCII
/// letter, a digit, `-` and `_` as `%` and two upper-case hex digits, so
/// that the id holds no `:` or `,` of the account's own, and no line end.
fn encoded(account: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(account.len());
    for &b in account.as_bytes() {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    out
}

/// Makes each push the StateChange object a client asked for: only the
/// types it wants of the accounts it can see, or nothing if the push is
/// not a StateChange object or changed none of them; and names each event
/// by where the subscription of each account has got to.
struct StateFilter {
    types: Types,
    /// The accounts the caller can see, in order, for the changes kept.
    accounts: Vec<String>,
    /// Each account as the id of an event names it, in the order of the
    /// stream's subscriptions.
    names: Vec<String>,
}

impl StateFilter {
    /// A filter for `types` of `accounts`, which are in the order of the
    /// stream's subscriptions.
    fn new(types: Types, accounts: Vec<String>) -> StateFilter {
        let names = accounts.iter().map(|account| encoded(account)).collect();
        let mut accounts = accounts;
        accounts.sort_unstable();
        StateFilter {
            types,
            accounts,
            names,
        }
    }

    fn sees(&self, account: &str) -> bool {
        self.accounts
            .binary_search_by(|seen| seen.as_str().cmp(account))
            .is_ok()
    }
}

impl EventFilter for StateFilter {
    fn data<'a>(&self, body: &'a [u8], out: &'a mut Vec<u8>) -> Filtered<'a> {
        match self.state_change(body, out) {
            Some(data) => Filtered::Send(data),
            None => Filtered::Skip,
        }
    }

    fn id(&self, at: &[Option<Position>], out: &mut Vec<u8>) {
        let mut first = true;
        for (name, position) in self.names.iter().zip(at) {
            let Some(position) = position else {
                continue;
            };
            if !first {
                out.push(b',');
            }
            first = false;
            out.extend_from_slice(name.as_bytes());
            out.push(b':');
            position_text(*position, out);
        }
    }
}

impl StateFilter {
    /// The StateChange object sent for `body`, or `None` for nothing.
    fn state_change<'a>(&self, body: &'a [u8], out: &'a mut Vec<u8>) -> Option<&'a [u8]> {
        let text = std::str::from_utf8(body).ok()?;
        // A carriage return, which JSON allows between values, would be
        // taken for a line end in an event: such a body is written anew.
        let returns = body.contains(&b'\r');
        // Where every type is wanted, a push is first read without being
        // written: most go out as they came. Only one with an account the
        // caller cannot see is read a second time, to be written.
        let write = self.types != Types::All || returns;
        let (kept, left_out) = read(text, self, write.then_some(&mut *out))?;
        if kept == 0 {
            return None;
        }
        if !left_out && !returns {
            return Some(body);
        }
        if !write {
            read(text, self, Some(&mut *out))?;
        }
        out.extend_from_slice(b"}}");
        let out: &'a [u8] = out;
        Some(out)
    }
}

/// Reads `text` as a StateChange object and nothing else, in one pass.
/// With `out`, writes to it how the object begins and the members of
/// `changed` that `filter` keeps, but not how it ends. Returns how many
/// accounts it keeps and whether it leaves anything out, or `None` if
/// `text` is not such an object.
fn read(text: &str, filter: &StateFilter, out: Option<&mut Vec<u8>>) -> Option<(usize, bool)> {
    let mut reader = serde_json::Deserializer::from_str(text);
    let read = reader.deserialize_map(Change { filter, out }).ok()?;
    reader.end().ok()?;
    read
}

/// Reads a StateChange object: its `@type` and its `changed`, once each.
struct Change<'a> {
    filter: &'a StateFilter,
    out: Option<&'a mut Vec<u8>>,
}

impl<'de> Visitor<'de> for Change<'_> {
    type Value = Option<(usize, bool)>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a StateChange object")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Self::Value, A::Error> {
        if let Some(out) = self.out.as_deref_mut() {
            out.extend_from_slice(BEGIN);
        }
        let (mut kind, mut changed) = (None, None);
        while let Some(Str(name)) = map.next_key()? {
            match &*name {
                "@type" if kind.is_none() => {
                    let Str(value) = map.next_value()?;
                    kind = Some(value == "StateChange");
                }
                "changed" if changed.is_none() => {
                    let accounts = Accounts {
                        filter: self.filter,
                        out: self.out.as_deref_mut(),
                    };
                    changed = Some(map.next_value_seed(accounts)?);
                }
                "@type" | "changed" => return Err(A::Error::custom("a member twice")),
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(changed.filter(|_| kind == Some(true)))
    }
}

/// Reads the `changed` of a StateChange object: an object of the accounts
/// that changed. Gives how many accounts it keeps and whether it leaves
/// anything out.
struct Accounts<'a> {
    filter: &'a StateFilter,
    out: Option<&'a mut Vec<u8>>,
}

impl<'de> DeserializeSeed<'de> for Accounts<'_> {
    type Value = (usize, bool);

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for Accounts<'_> {
    type Value = (usize, bool);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object of accounts")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Self::Value, A::Error> {
        let (mut kept, mut left_out) = (0, false);
        while let Some(Str(account)) = map.next_key()? {
            let states = States {
                filter: self.filter,
                account: &account,
                seen: self.filter.sees(&account),
                first: kept == 0,
                out: self.out.as_deref_mut(),
            };
            let (wrote, left) = map.next_value_seed(states)?;
            kept += usize::from(wrote);
            left_out |= left || !wrote;
        }
        Ok((kept, left_out))
    }
}

/// Reads the states of the types that changed in one account, an object
/// of strings, and writes the account with those the filter keeps, if it
/// keeps any. Gives whether it kept any and whether it left any out.
struct States<'a> {
    filter: &'a StateFilter,
    account: &'a str,
    /// Whether the caller can see the account.
    seen: bool,
    /// Whether no account has been kept before this one.
    first: bool,
    out: Option<&'a mut Vec<u8>>,
}

impl<'de> DeserializeSeed<'de> for States<'_> {
    type Value = (bool, bool);

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for States<'_> {
    type Value = (bool, bool);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object of state strings")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Self::Value, A::Error> {
        let (mut wrote, mut left_out) = (false, false);
        while let Some(Str(name)) = map.next_key()? {
            let Str(state) = map.next_value()?;
            if !self.seen || !self.filter.types.wants(&name) {
                left_out = true;
                continue;
            }
            if let Some(out) = self.out.as_deref_mut() {
                if wrote {
                    out.push(b',');
                } else {
                    if !self.first {
                        out.push(b',');
                    }
                    json::quote(out, self.account);
                    out.extend_from_slice(b":{");
                }
                json::quote(out, &name);
                out.push(b':');
                json::quote(out, &state);
            }
            wrote = true;
        }
        if let Some(out) = self.out.as_deref_mut().filter(|_| wrote) {
            out.push(b'}');
        }
        Ok((wrote, left_out))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use zr_http::Version;

    use super::*;

    fn get(target: &str) -> HttpRequest {
        HttpRequest::new(Version::H2, "GET", target)
    }

    /// The accounts the filters here let through.
    fn seen() -> Vec<String> {
        vec!["A".to_string(), "B".to_string()]
    }

    fn filter(types: Types, body: &str) -> Option<Value> {
        let mut out = Vec::new();
        match StateFilter::new(types, seen()).data(body.as_bytes(), &mut out) {
            Filtered::Send(data) => Some(serde_json::from_slice(data).expect("JSON")),
            _ => None,
        }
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

        let mut out = Vec::new();
        let Filtered::Send(kept) = StateFilter::new(only(&["Thread", "Mailbox"]), seen())
            .data(change.as_bytes(), &mut out)
        else {
            panic!("kept")
        };
        assert_eq!(
            std::str::from_utf8(kept).unwrap(),
            r#"{"@type":"StateChange","changed":{"B":{"Thread":"t\"1"},"A":{"Mailbox":"m1"}}}"#
        );
        assert_eq!(
            filter(only(&["Thread"]), change),
            Some(json!({ "@type": "StateChange", "changed": { "B": { "Thread": "t\"1" } } }))
        );
        assert_eq!(filter(only(&["Calendar"]), change), None);

        // Every type: the body as it came, not a copy.
        let mut out = Vec::new();
        let Filtered::Send(all) =
            StateFilter::new(Types::All, seen()).data(change.as_bytes(), &mut out)
        else {
            panic!("kept")
        };
        assert_eq!(all.as_ptr(), change.as_ptr());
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
