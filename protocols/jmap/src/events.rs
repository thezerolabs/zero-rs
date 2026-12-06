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
//! is asked for each caller's accounts, at most [`MAX_EVENT_ACCOUNTS`]. A
//! caller who can see more is answered 400 with the `limit` problem.
//!
//! The id of each event says where the subscription of each account has
//! got to, in base64url with no padding, so that it never holds a line end
//! and fits the head of the request that sends it back as `last-event-id`:
//! a fingerprint of the accounts, the lowest position of each partition
//! they are on, and for each account the partition it is on and how far it
//! is past that floor. Where that would be longer than
//! [`MAX_EVENT_ID`](zr_http::MAX_EVENT_ID) the id names the floors alone,
//! and where even that would be (accounts on more than some five hundred
//! partitions whose positions run past two to the forty-ninth), the event
//! has no id and the client keeps the one before, which resumes earlier.
//!
//! A client that reconnects with an id resumes each account after its
//! position, and is pushed what it missed at once. One whose accounts are
//! not those the id was written for, or whose id names the floors alone,
//! starts each account from now and then rewinds it to the floor of its
//! partition, so that it misses nothing and may see again what it had. An
//! id it cannot read is taken as none: each account starts from now, as one
//! does that cannot resume where the client was because the log no longer
//! holds what came after. The section has no event for a stream that falls
//! too far behind: the stream ends, and the client reconnects with the id
//! of the last event it had.
//!
//! The accounts are fixed when the stream opens. An account the caller is
//! given later is followed once the client reconnects. When who may see an
//! account changes, the application publishes [`ACCESS_CHANGED`] on that
//! account's topic, as the last item of the record that makes the change:
//! each stream that follows the account ends at it, with an event of no
//! data whose id counts the signal as had, and the client reconnects and is
//! given the accounts the caller may see now. A stream that opened between
//! the answer that gave it its accounts and the record that took one away
//! follows that account until the signal reaches it; a check at the
//! gateway that knows who may see what, on each subscribe, closes that gap.

use std::cell::RefCell;
use std::fmt;

use bytes::Bytes;
use serde::de::{DeserializeSeed, Deserializer, Error as _, IgnoredAny, MapAccess, Visitor};
use zr_core::{Lsn, Nanos, Position};
use zr_gateway::Message;
use zr_http::{EventFilter, EventStream, Filtered, HttpRequest, Lagging, MAX_EVENT_ID, Ping, Step};

use crate::config::topic_of;
use crate::error;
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

/// The first byte of an event id that says where each account has got to.
const EXACT: u8 = 1;

/// The first byte of an event id that names the floor of each partition
/// alone.
const FLOORS: u8 = 2;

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
    mut accounts: Vec<String>,
    state_topic: &str,
    credential: &Bytes,
) -> Step {
    accounts.sort_unstable();
    accounts.dedup();
    if accounts.len() > MAX_EVENT_ACCOUNTS {
        let detail = format!(
            "The caller can see {} accounts; one event source follows at most {MAX_EVENT_ACCOUNTS}.",
            accounts.len()
        );
        return Step::Respond(error::over_limit("maxEventSourceAccounts", &detail));
    }
    let print = fingerprint(&accounts);
    let (after, floors) = match &asked.after {
        Some(id) => resumed(id, accounts.len(), print),
        None => (vec![None; accounts.len()], Vec::new()),
    };
    let messages = accounts
        .iter()
        .zip(after)
        .map(|(account, after)| {
            let mut message = Message::subscribe(0, topic_of(state_topic, account))
                .with_credential(credential.clone());
            message.after = after.map(zr_gateway::After::Position);
            message
        })
        .collect();
    let filter = StateFilter::new(asked.types, accounts, print, floors.clone());
    let mut stream = EventStream::new(STATE)
        .with_filter(Box::new(filter))
        .with_lagging(Lagging::Resume)
        .with_floors(floors);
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

/// A fingerprint of `accounts`, which are sorted and each once: an event
/// id says which accounts it was written for with it.
fn fingerprint(accounts: &[String]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut add = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for account in accounts {
        add(&(account.len() as u64).to_le_bytes());
        add(account.as_bytes());
    }
    zr_core::hash64(&h.to_le_bytes())
}

/// Where each of `count` accounts resumes, and the floors of the stream,
/// from the id of an event, for accounts whose fingerprint is `print`: the
/// position the id names for each, and its floors, where it was written for
/// these accounts; no position for any and the id's floors, where it was
/// written for others or names floors alone; and no position and no floors
/// where it cannot be read.
fn resumed(id: &[u8], count: usize, print: u64) -> (Vec<Option<Position>>, Vec<Position>) {
    let none = || (vec![None; count], Vec::new());
    let Some(bytes) = base64url_decode(id.trim_ascii()) else {
        return none();
    };
    let Some(read) = IdRead::of(&bytes) else {
        return none();
    };
    match read.at {
        Some(at) if read.print == print => {
            if at.len() != count {
                return none();
            }
            (at, read.floors)
        }
        _ => (vec![None; count], read.floors),
    }
}

/// What an event id says.
#[derive(Debug, PartialEq, Eq)]
struct IdRead {
    /// The fingerprint of the accounts it was written for.
    print: u64,
    /// The floor of each partition, sorted by partition.
    floors: Vec<Position>,
    /// Where each account had got to, for an id that says so.
    at: Option<Vec<Option<Position>>>,
}

impl IdRead {
    /// Reads `bytes` as an event id writes them, all of them and nothing
    /// else, each number in its shortest form. `None` for anything else.
    fn of(bytes: &[u8]) -> Option<IdRead> {
        let mut input = bytes;
        let (&kind, rest) = input.split_first()?;
        input = rest;
        if kind != EXACT && kind != FLOORS {
            return None;
        }
        let print = u64::from_le_bytes(input.get(..8)?.try_into().ok()?);
        input = &input[8..];
        let groups = varint_read(&mut input)?;
        let mut floors: Vec<Position> = Vec::new();
        for _ in 0..groups {
            // Each floor is for a partition after the one before.
            let step = varint_read(&mut input)?;
            let partition = match floors.last() {
                None => step,
                Some(_) if step == 0 => return None,
                Some(last) => u64::from(last.partition).checked_add(step)?,
            };
            let lsn = varint_read(&mut input)?;
            floors.push(Position {
                partition: u32::try_from(partition).ok()?,
                lsn: Lsn(lsn),
            });
        }
        let at = if kind == EXACT {
            let count = varint_read(&mut input)?;
            // Each entry takes a byte at least.
            if count > input.len() as u64 {
                return None;
            }
            let mut at = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let code = varint_read(&mut input)?;
                if code == 0 {
                    at.push(None);
                    continue;
                }
                let floor = floors.get(usize::try_from(code - 1).ok()?)?;
                let past = varint_read(&mut input)?;
                at.push(Some(Position {
                    partition: floor.partition,
                    lsn: Lsn(floor.lsn.0.checked_add(past)?),
                }));
            }
            Some(at)
        } else {
            None
        };
        input.is_empty().then_some(IdRead { print, floors, at })
    }
}

/// Writes `n` in LEB128.
fn varint(out: &mut Vec<u8>, mut n: u64) {
    while n >= 0x80 {
        out.push((n as u8) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
}

/// Reads a number [`varint`] wrote from the front of `input`, if it is
/// there in its shortest form.
fn varint_read(input: &mut &[u8]) -> Option<u64> {
    let mut n: u64 = 0;
    for (i, &b) in input.iter().enumerate().take(10) {
        let bits = u64::from(b & 0x7f);
        if i == 9 && bits > 1 {
            return None;
        }
        n |= bits << (7 * i);
        if b & 0x80 == 0 {
            // A last byte of zero after others makes the form longer than
            // it needs to be.
            if b == 0 && i > 0 {
                return None;
            }
            *input = &input[i + 1..];
            return Some(n);
        }
    }
    None
}

/// The alphabet of base64url (RFC 4648 section 5).
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The length of `n` bytes in base64url with no padding.
fn base64_len(n: usize) -> usize {
    (n * 4).div_ceil(3)
}

/// Writes `bytes` in base64url with no padding. `out` is left to grow as
/// it is written, not sized to this id: the handler keeps it from one push
/// to the next, and an id a byte longer than the last should not take a new
/// allocation each time it outgrows a buffer sized exactly to the last.
fn base64url(bytes: &[u8], out: &mut Vec<u8>) {
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, &b)| n | (u32::from(b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(BASE64URL[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
}

/// Reads base64url with no padding, if `text` is that and nothing else,
/// with the bits that fill out its last character zero.
fn base64url_decode(text: &[u8]) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let value = |c: u8| -> Option<u32> {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        Some(u32::from(value))
    };
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    for chunk in text.chunks(4) {
        let mut n = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            n |= value(c)? << (18 - 6 * i);
        }
        let bytes = chunk.len() - 1;
        // What the characters hold beyond their bytes must be zero.
        if n & (0x00ff_ffff >> (8 * bytes)) != 0 {
            return None;
        }
        for i in 0..bytes {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

/// Makes each push the StateChange object a client asked for: only the
/// types it wants of the accounts it can see, or nothing if the push is
/// not a StateChange object or changed none of them; and names each event
/// by where the subscription of each account has got to.
struct StateFilter {
    types: Types,
    /// The accounts the caller can see, sorted, each once: the order of the
    /// stream's subscriptions.
    accounts: Vec<String>,
    /// Their fingerprint.
    print: u64,
    /// The floors the stream was opened with, which an id names while an
    /// account has no position yet.
    floors: Vec<Position>,
    /// Where an id's floors are worked out and its bytes written, kept from
    /// one event to the next so that an id allocates nothing more.
    scratch: RefCell<(Vec<Position>, Vec<u8>)>,
}

impl StateFilter {
    /// A filter for `types` of `accounts`, which are sorted and each once,
    /// with their fingerprint, `print`, for a stream opened with `floors`.
    fn new(types: Types, accounts: Vec<String>, print: u64, floors: Vec<Position>) -> StateFilter {
        let groups = Vec::with_capacity(accounts.len() + floors.len());
        StateFilter {
            types,
            accounts,
            print,
            floors,
            scratch: RefCell::new((groups, Vec::new())),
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
        let Ok(text) = std::str::from_utf8(body) else {
            return Filtered::Skip;
        };
        // A carriage return, which JSON allows between values, would be
        // taken for a line end in an event: such a body is written anew.
        let returns = body.contains(&b'\r');
        // Where every type is wanted, a push is first read without being
        // written: most go out as they came. Only one with an account the
        // caller cannot see is read a second time, to be written.
        let write = self.types != Types::All || returns;
        let left_out = match read(text, self, write.then_some(&mut *out)) {
            Some(Object::State(kept, left_out)) if kept > 0 => left_out,
            Some(Object::AccessChanged) => return Filtered::End,
            _ => return Filtered::Skip,
        };
        if !left_out && !returns {
            return Filtered::Send(body);
        }
        if !write && read(text, self, Some(&mut *out)).is_none() {
            return Filtered::Skip;
        }
        out.extend_from_slice(b"}}");
        let out: &'a [u8] = out;
        Filtered::Send(out)
    }

    fn id(&self, at: &[Option<Position>], out: &mut Vec<u8>) {
        self.write_id(at, true, out);
    }

    /// The id of the event that ends the stream says where each account has
    /// got to or is not written: one of the floors alone would bring a
    /// client that reconnects with it back before the access change, to be
    /// ended by it again.
    fn end_id(&self, at: &[Option<Position>], out: &mut Vec<u8>) {
        self.write_id(at, false, out);
    }
}

impl StateFilter {
    /// Writes the id of an event of a stream whose accounts have got to
    /// `at`: where each has got to, or where that is too long, the floors
    /// alone if `floors_alone`, or else nothing.
    fn write_id(&self, at: &[Option<Position>], floors_alone: bool, out: &mut Vec<u8>) {
        let mut scratch = self.scratch.borrow_mut();
        let (groups, bytes) = &mut *scratch;
        // The floor of each partition: the lowest position an account on
        // it has got to, and while an account has none yet, the floors the
        // stream opened with.
        groups.clear();
        groups.extend(at.iter().flatten().copied());
        if at.iter().any(Option::is_none) {
            groups.extend_from_slice(&self.floors);
        }
        groups.sort_unstable_by_key(|p| (p.partition, p.lsn));
        groups.dedup_by_key(|p| p.partition);
        bytes.clear();
        id_head(bytes, EXACT, self.print, groups);
        varint(bytes, at.len() as u64);
        for position in at {
            let Some(position) = position else {
                varint(bytes, 0);
                continue;
            };
            let group = groups
                .binary_search_by_key(&position.partition, |p| p.partition)
                .unwrap_or_default();
            varint(bytes, group as u64 + 1);
            varint(bytes, position.lsn.0 - groups[group].lsn.0);
        }
        if base64_len(bytes.len()) > MAX_EVENT_ID {
            if !floors_alone {
                return;
            }
            bytes.clear();
            id_head(bytes, FLOORS, self.print, groups);
            if base64_len(bytes.len()) > MAX_EVENT_ID {
                // No id: the client keeps the one it had, which resumes
                // earlier.
                return;
            }
        }
        base64url(bytes, out);
    }
}

/// Writes how an event id begins: what kind it is, the fingerprint of its
/// accounts and the floors, sorted by partition and one for each.
fn id_head(out: &mut Vec<u8>, kind: u8, print: u64, floors: &[Position]) {
    out.push(kind);
    out.extend_from_slice(&print.to_le_bytes());
    varint(out, floors.len() as u64);
    let mut last = None;
    for floor in floors {
        let partition = u64::from(floor.partition);
        varint(out, last.map_or(partition, |last| partition - last));
        varint(out, floor.lsn.0);
        last = Some(partition);
    }
}

/// What a push is, as the event source reads it.
enum Object {
    /// A StateChange object: how many accounts it keeps and whether it
    /// leaves anything out.
    State(usize, bool),
    /// An object whose `@type` is [`ACCESS_CHANGED`].
    AccessChanged,
    /// Any other object.
    Other,
}

/// Reads `text` as one object and nothing else, in one pass. For a
/// StateChange object, with `out`, writes to it how the object begins and
/// the members of `changed` that `filter` keeps, but not how it ends.
/// `None` if `text` is not an object it can read.
fn read(text: &str, filter: &StateFilter, out: Option<&mut Vec<u8>>) -> Option<Object> {
    let mut reader = serde_json::Deserializer::from_str(text);
    let read = reader.deserialize_map(Change { filter, out }).ok()?;
    reader.end().ok()?;
    Some(read)
}

/// Reads a StateChange object: its `@type` and its `changed`, once each.
struct Change<'a> {
    filter: &'a StateFilter,
    out: Option<&'a mut Vec<u8>>,
}

impl<'de> Visitor<'de> for Change<'_> {
    type Value = Object;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a StateChange object")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut map: A) -> Result<Self::Value, A::Error> {
        if let Some(out) = self.out.as_deref_mut() {
            out.extend_from_slice(BEGIN);
        }
        // The `@type`, once read: of a StateChange object `Some(true)`, of
        // an access change `Some(false)`, and of another `None`.
        let (mut kind, mut changed) = (None, None);
        while let Some(Str(name)) = map.next_key()? {
            match &*name {
                "@type" if kind.is_none() => {
                    let Str(value) = map.next_value()?;
                    kind = Some(match &*value {
                        "StateChange" => Some(true),
                        ACCESS_CHANGED => Some(false),
                        _ => None,
                    });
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
        Ok(match (kind, changed) {
            (Some(Some(false)), _) => Object::AccessChanged,
            (Some(Some(true)), Some((kept, left_out))) => Object::State(kept, left_out),
            _ => Object::Other,
        })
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

    fn state_filter(types: Types) -> StateFilter {
        let accounts = seen();
        let print = fingerprint(&accounts);
        StateFilter::new(types, accounts, print, Vec::new())
    }

    fn filter(types: Types, body: &str) -> Option<Value> {
        let mut out = Vec::new();
        match state_filter(types).data(body.as_bytes(), &mut out) {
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

    /// The positions and floors a stream of `accounts` resumes with from
    /// the id it writes where its accounts have got to `at`.
    fn round_trip(
        accounts: &[&str],
        at: &[Option<Position>],
        floors: Vec<Position>,
    ) -> (String, (Vec<Option<Position>>, Vec<Position>)) {
        let accounts: Vec<String> = accounts.iter().map(|a| a.to_string()).collect();
        let print = fingerprint(&accounts);
        let filter = StateFilter::new(Types::All, accounts.clone(), print, floors);
        let mut id = Vec::new();
        filter.id(at, &mut id);
        let read = resumed(&id, accounts.len(), print);
        (String::from_utf8(id).unwrap(), read)
    }

    fn on(partition: u32, lsn: u64) -> Position {
        Position {
            partition,
            lsn: Lsn(lsn),
        }
    }

    #[test]
    fn an_event_id_is_read_back_as_the_positions_it_names() {
        let at = [Some(on(3, 42)), Some(on(1, 1 << 40)), Some(on(3, 40)), None];
        let (id, (after, floors)) = round_trip(&["a", "b", "c", "d"], &at, vec![on(1, 7)]);
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "{id}"
        );
        assert_eq!(after, at);
        // An account with no position yet keeps the floors the stream
        // opened with in the id.
        assert_eq!(floors, [on(1, 7), on(3, 40)]);

        // Each account has a position: the floors are those of the
        // positions alone.
        let at = [Some(on(3, 42)), Some(on(1, 9))];
        let (_, (after, floors)) = round_trip(&["a", "b"], &at, vec![on(1, 7)]);
        assert_eq!(after, at);
        assert_eq!(floors, [on(1, 9), on(3, 42)]);
    }

    #[test]
    fn an_event_id_for_other_accounts_gives_its_floors_alone() {
        let accounts = ["a".to_string(), "b".to_string()];
        let filter = StateFilter::new(
            Types::All,
            accounts.to_vec(),
            fingerprint(&accounts),
            vec![],
        );
        let mut id = Vec::new();
        filter.id(&[Some(on(0, 9)), Some(on(0, 5))], &mut id);
        let others = ["a".to_string()];
        assert_eq!(
            resumed(&id, 1, fingerprint(&others)),
            (vec![None], vec![on(0, 5)])
        );
        assert_ne!(fingerprint(&accounts), fingerprint(&others));
        // Accounts are told apart however their ids run together.
        let split = |a: &str, b: &str| fingerprint(&[a.to_string(), b.to_string()]);
        assert_ne!(split("ab", "c"), split("a", "bc"));
    }

    #[test]
    fn an_event_id_too_long_for_every_account_names_the_floors_alone() {
        // Accounts far apart on one partition: no room for each.
        let accounts: Vec<String> = (0..1024).map(|i| format!("{i:04}")).collect();
        let at: Vec<Option<Position>> = (0..1024u64)
            .map(|i| Some(on(0, (1 << 40) + i * (1 << 33))))
            .collect();
        let print = fingerprint(&accounts);
        let filter = StateFilter::new(Types::All, accounts, print, Vec::new());
        let mut id = Vec::new();
        filter.id(&at, &mut id);
        assert!(id.len() <= MAX_EVENT_ID, "{}", id.len());
        assert_eq!(
            resumed(&id, 1024, print),
            (vec![None; 1024], vec![on(0, 1 << 40)])
        );

        // Floors of too many partitions: no id at all.
        let at: Vec<Option<Position>> = (0..1024u32)
            .map(|p| Some(on(p * 4096, u64::MAX - u64::from(p))))
            .collect();
        id.clear();
        filter.id(&at, &mut id);
        assert!(id.is_empty());
    }

    #[test]
    fn an_event_id_is_read_only_as_it_was_written() {
        let at = [Some(on(3, 42)), Some(on(1, 9))];
        let (id, _) = round_trip(&["a", "b"], &at, Vec::new());
        let print = fingerprint(&["a".to_string(), "b".to_string()]);
        assert_eq!(resumed(id.as_bytes(), 2, print).0, at);
        let none = (vec![None, None], Vec::new());
        let bytes = base64url_decode(id.as_bytes()).unwrap();
        let written = |bytes: &[u8]| {
            let mut id = Vec::new();
            base64url(bytes, &mut id);
            id
        };
        let mut longer = bytes.clone();
        longer.push(0);
        let mut overlong = bytes.clone();
        // The count of entries, in a longer form than it needs.
        let count = bytes.len() - 5;
        assert_eq!(overlong[count], 2);
        overlong[count] = 0x82;
        overlong.insert(count + 1, 0);
        let mut kind = bytes.clone();
        kind[0] = 3;
        for bad in [
            written(&bytes[..bytes.len() - 1]),
            written(&longer),
            written(&overlong),
            written(&kind),
            written(&[]),
            written(&[EXACT]),
            format!("{id}A").into_bytes(),
            format!("{id}=").into_bytes(),
            id.as_bytes()[..id.len() - 1].to_vec(),
            b"A1:0:6".to_vec(),
        ] {
            assert_eq!(
                resumed(&bad, 2, print),
                none,
                "{:?}",
                String::from_utf8_lossy(&bad)
            );
        }
        // A last character whose spare bits are not zero.
        let last = *id.as_bytes().last().unwrap();
        if id.len() % 4 != 0 {
            let mut odd = id.clone().into_bytes();
            let at = BASE64URL.iter().position(|&c| c == last).unwrap();
            *odd.last_mut().unwrap() = BASE64URL[at | 1];
            if odd != id.as_bytes() {
                assert_eq!(resumed(&odd, 2, print), none);
            }
        }
    }

    #[test]
    fn base64url_reads_back_what_it_writes() {
        for len in 0..10u8 {
            let bytes: Vec<u8> = (0..len).map(|b| b.wrapping_mul(97)).collect();
            let mut text = Vec::new();
            base64url(&bytes, &mut text);
            assert_eq!(text.len(), base64_len(bytes.len()));
            assert_eq!(base64url_decode(&text), Some(bytes));
        }
        let mut text = Vec::new();
        base64url(b"\xfb\xff", &mut text);
        assert_eq!(text, b"-_8");
    }

    #[test]
    fn an_access_change_ends_the_stream() {
        let mut out = Vec::new();
        let body = br#"{"@type":"AccessChanged"}"#;
        assert_eq!(state_filter(Types::All).data(body, &mut out), Filtered::End);
        let body = br#"{"x":1,"@type":"AccessChanged","changed":{"A":{"Email":"e"}}}"#;
        assert_eq!(
            state_filter(Types::Only(vec![])).data(body, &mut out),
            Filtered::End
        );
    }

    #[test]
    fn a_state_change_keeps_only_the_types_asked_for_and_its_accounts_in_order() {
        let change = r#"{"@type":"StateChange","changed":{"B":{"Email":"e1","Thread":"t\"1"},"A":{"Mailbox":"m1"}}}"#;
        let only = |names: &[&str]| Types::Only(names.iter().map(|n| n.to_string()).collect());

        let mut out = Vec::new();
        let Filtered::Send(kept) =
            state_filter(only(&["Thread", "Mailbox"])).data(change.as_bytes(), &mut out)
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
        let Filtered::Send(all) = state_filter(Types::All).data(change.as_bytes(), &mut out) else {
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
