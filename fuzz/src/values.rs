//! Gateway messages and replies built from a fuzz input, for the targets
//! that carry them.

use bytes::Bytes;
use zr_core::{
    BlobRef, Fact, IdemKey, Lsn, Mark, Place, Position, Refusal, RefusalCode, Run, RunKind,
};
use zr_gateway::{After, Kind, Message, Reply, RequestId};

use crate::input::{Input, Script};

/// One of the five kinds.
pub fn kind(b: u8) -> Kind {
    match b % 5 {
        0 => Kind::Command,
        1 => Kind::Query,
        2 => Kind::Signal,
        3 => Kind::Subscribe,
        _ => Kind::Unsubscribe,
    }
}

/// A position anywhere.
pub fn position(input: &mut Input<'_>) -> Position {
    Position {
        partition: input.u32(),
        lsn: Lsn(input.u64()),
    }
}

/// An optional run token across all four run kinds.
pub fn run(input: &mut Input<'_>) -> Option<Run> {
    let kind = match input.byte() % 5 {
        0 => return None,
        1 => RunKind::Strict,
        2 => RunKind::Relaxed,
        3 => RunKind::ViewStrict,
        _ => RunKind::ViewRelaxed,
    };
    Some(Run {
        kind,
        id: input.u64(),
        floor: Lsn(input.u64()),
        hash: input.u64(),
    })
}

/// A valid mark fact (whole record or 0-based index).
pub fn mark_fact(input: &mut Input<'_>) -> Fact {
    if input.byte() & 1 == 0 {
        Fact::WHOLE
    } else {
        Fact::index(input.u32().min(Fact::MAX_INDEX))
    }
}

/// A subscription mark with position, fact and optional run.
pub fn mark(input: &mut Input<'_>) -> Mark {
    Mark::new(Place::new(position(input), mark_fact(input)), run(input))
}

/// Bytes, as a piece of the input.
pub fn bytes(input: &mut Input<'_>) -> Bytes {
    Bytes::copy_from_slice(input.piece())
}

/// A message: a byte of flags, the kind, the request id, the name, the key,
/// the credential and the payload, and then an idempotency key and a
/// position if the flags ask for them.
pub fn message(input: &mut Input<'_>) -> Message {
    let flags = input.byte();
    let mut message = Message::new(kind(input.byte()), input.u64());
    message.name = Bytes::from(String::from_utf8_lossy(input.piece()).into_owned());
    message.key = bytes(input);
    message.credential = bytes(input);
    message.payload = bytes(input);
    if flags & 1 != 0 {
        message.idem = Some(IdemKey(
            u128::from(input.u64()) << 64 | u128::from(input.u64()),
        ));
    }
    if flags & 2 != 0 {
        if message.kind == Kind::Subscribe && flags & 4 != 0 {
            message.after = Some(After::Mark(Box::new(mark(input))));
        } else {
            message.after = Some(After::Position(position(input)));
        }
    }
    message
}

/// Writes `message` as [`message`] reads it. Every field must fit a piece.
pub fn write_message(script: &mut Script, message: &Message) {
    let is_mark = message.after.as_ref().is_some_and(After::is_mark);
    let flags = u8::from(message.idem.is_some())
        | u8::from(message.after.is_some()) << 1
        | u8::from(is_mark) << 2;
    script
        .byte(flags)
        .byte(match message.kind {
            Kind::Command => 0,
            Kind::Query => 1,
            Kind::Signal => 2,
            Kind::Subscribe => 3,
            Kind::Unsubscribe => 4,
            Kind::WaitDurable | Kind::Boundaries => unreachable!("never sent here"),
            _ => unreachable!("never sent here"),
        })
        .u64(message.request)
        .piece(&message.name)
        .piece(&message.key)
        .piece(&message.credential)
        .piece(&message.payload);
    if let Some(idem) = message.idem {
        script.u64((idem.0 >> 64) as u64).u64(idem.0 as u64);
    }
    if let Some(after) = &message.after {
        match after {
            After::Position(p) => {
                script.u32(p.partition).u64(p.lsn.0);
            }
            After::Mark(m) => {
                let p = m.position();
                script.u32(p.partition).u64(p.lsn.0);
                match m.fact().as_index() {
                    None => {
                        script.byte(0);
                    }
                    Some(f) => {
                        script.byte(1).u32(f);
                    }
                }
                match m.run {
                    None => {
                        script.byte(0);
                    }
                    Some(r) => {
                        script
                            .byte(r.kind as u8)
                            .u64(r.id)
                            .u64(r.floor.0)
                            .u64(r.hash);
                    }
                }
            }
        }
    }
}

/// What a client that keeps to a few request ids and keys asks next: see
/// [`NarrowClient::ask`].
#[derive(Clone, Debug)]
pub enum Narrow {
    /// A message.
    Message(Box<Message>),
    /// A blob to store, under this request id.
    Store(RequestId),
    /// A blob to load, under this request id.
    Load(RequestId),
}

impl Narrow {
    /// A subscription under a new request id, as [`narrow_byte`] counts
    /// what is asked.
    pub const SUBSCRIBE: u8 = 0;
    /// A subscription under the id the byte names, new or used.
    pub const SUBSCRIBE_UNDER: u8 = 1;
    /// The end of a subscription.
    pub const UNSUBSCRIBE: u8 = 2;
    /// A query.
    pub const QUERY: u8 = 4;
    /// A command.
    pub const COMMAND: u8 = 5;
    /// A blob to store.
    pub const STORE: u8 = 6;
    /// A blob to load.
    pub const LOAD: u8 = 7;
}

/// The two keys such a client uses. They differ in length, so that a count
/// of bytes shows which of them is kept.
const NARROW_KEYS: [&str; 2] = ["k", "other"];

/// A client that numbers its requests upward, as a client of the protocol
/// does, and goes back to the ids of its last three subscribes, with two
/// keys: so that a short input asks under the id of a subscription, ends a
/// subscription that is ending already, and subscribes under an id it has
/// used, which the server refuses.
#[derive(Debug, Default)]
pub struct NarrowClient {
    /// The highest request id it has sent.
    highest: RequestId,
    /// The ids of its last three subscribes under a new id, the latest
    /// first. Before there were three, 0, which is no id it numbers a
    /// request with.
    subscribed: [RequestId; 3],
}

impl NarrowClient {
    /// A request read from one byte.
    ///
    /// The two low bits name the request id: 0 a new one, above every id
    /// the client has sent, and 1 to 3 the id of its last subscribe, of the
    /// one before, or of the one before that, or a new one while there was
    /// no such subscribe. The next bit gives the key, and the three after
    /// that what is asked: a subscription under a new id whatever the low
    /// bits say, a subscription under the id they name, the end of a
    /// subscription, twice as often as each of those, a query, a command, a
    /// blob to store or one to load. So at least five subscribes in eight
    /// go under an id the server takes a subscribe under, and the others
    /// under one it does not.
    pub fn ask(&mut self, b: u8) -> Narrow {
        let what = b >> 3 & 7;
        let used = match usize::from(b & 3) {
            0 => 0,
            slot => self.subscribed[slot - 1],
        };
        let request = if used == 0 || what == Narrow::SUBSCRIBE {
            self.highest.saturating_add(1)
        } else {
            used
        };
        let new = request > self.highest;
        self.highest = self.highest.max(request);
        let key = NARROW_KEYS[usize::from(b >> 2 & 1)];
        let message = match what {
            Narrow::SUBSCRIBE | Narrow::SUBSCRIBE_UNDER => {
                if new {
                    self.subscribed.rotate_right(1);
                    self.subscribed[0] = request;
                }
                Message::subscribe(request, key)
            }
            2 | 3 => Message::unsubscribe(request, key),
            Narrow::QUERY => Message::query(request, "get", key, ""),
            Narrow::COMMAND => Message::command(request, "set", key, "v"),
            Narrow::STORE => return Narrow::Store(request),
            _ => return Narrow::Load(request),
        };
        Narrow::Message(Box::new(message))
    }

    /// The id of one of the client's last three subscribes, as the two low
    /// bits of `b` name it, with 0 for the last as 1 is: see
    /// [`NarrowClient::ask`]. 0 while there was no such subscribe.
    pub fn subscribed(&self, b: u8) -> RequestId {
        self.subscribed[usize::from(b & 3).saturating_sub(1)]
    }

    /// Tells the client of a request id that went out on its connection by
    /// another hand, so that the ids it calls new stay above it.
    pub fn saw(&mut self, request: RequestId) {
        self.highest = self.highest.max(request);
    }
}

/// The byte [`NarrowClient::ask`] reads as `what`, one of the constants of
/// [`Narrow`], under the request id that `id` names, 0 to 3, with the
/// second key if `other`.
pub fn narrow_byte(what: u8, id: u8, other: bool) -> u8 {
    (what & 7) << 3 | u8::from(other) << 2 | (id & 3)
}

/// Writes a refusal with this code, detail and time to retry after, as
/// [`refusal`] reads one. The code must be one of the first twelve.
pub fn write_refusal(script: &mut Script, code: RefusalCode, detail: &str, retry_after_ms: u32) {
    script
        .byte(code as u8 - 1)
        .piece(detail.as_bytes())
        .u32(retry_after_ms);
}

/// A refusal of any kind, with a detail and a time to retry after.
pub fn refusal(input: &mut Input<'_>) -> Refusal {
    let code = RefusalCode::from_u8(input.byte() % 12 + 1).expect("codes run from 1 to 12");
    let mut refusal = Refusal::new(code, String::from_utf8_lossy(input.piece()).into_owned());
    refusal.retry_after_ms = input.u32();
    refusal
}

/// A blob reference: up to 32 bytes of hash, the rest zero, and a length.
pub fn blob(input: &mut Input<'_>) -> BlobRef {
    let mut hash = [0u8; 32];
    let given = input.take(32);
    hash[..given.len()].copy_from_slice(given);
    BlobRef {
        hash,
        len: input.u64(),
    }
}

/// A reply of any of the twelve kinds.
pub fn reply(input: &mut Input<'_>) -> Reply {
    match input.byte() % 12 {
        0 => Reply::Accepted {
            position: position(input),
            body: bytes(input),
        },
        1 => Reply::Rejected { body: bytes(input) },
        2 => Reply::Answer {
            position: position(input),
            body: bytes(input),
        },
        3 => Reply::Signalled,
        4 => Reply::Subscribed { mark: mark(input) },
        5 => Reply::Unsubscribed,
        6 => {
            let topic = bytes(input);
            let pos = position(input);
            let place = if input.byte() & 1 == 0 {
                Place::untold(pos)
            } else {
                Place::index(pos, input.u32().min(Fact::MAX_INDEX))
            };
            Reply::Push {
                topic,
                place,
                body: bytes(input),
            }
        }
        7 => Reply::Lagged {
            topic: bytes(input),
            position: position(input),
        },
        8 => Reply::BlobStored { blob: blob(input) },
        9 => Reply::Blob {
            blob: blob(input),
            body: bytes(input),
        },
        10 => Reply::Withheld {
            position: position(input),
            len: input.u64(),
        },
        _ => Reply::Refused(refusal(input)),
    }
}
