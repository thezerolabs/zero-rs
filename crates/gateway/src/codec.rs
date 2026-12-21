//! The binary form of gateway messages.
//!
//! This is the one encoding of a [`Message`] and an [`Outbound`]. The native
//! protocol frames it over a byte stream, and the WebSocket binding carries
//! it in binary messages, so a client codec written once serves both.
//!
//! ```text
//! message:
//!   u8   kind
//!   u8   flags: bit 0 idempotency key, bit 1 "after" position,
//!               bit 2 mark tail after the "after" position (subscribe only)
//!   var  request
//!   u128 idempotency key                 (if flag bit 0)
//!   u32  partition, u64 position         (if flag bit 1)
//!   var  fact + 1, u8 run kind,          (if flag bit 2; 0 = whole / none)
//!        [var floor, u64 id, u64 hash]   (if run kind != 0)
//!   var+bytes  name, key, credential, payload
//!   what flag bits 4 to 7 bring          (to the end)
//!
//! outbound:
//!   u8   tag
//!   var  request
//!   then, by tag:
//!   1 accepted     u32 partition, u64 position, var+bytes body
//!   2 rejected     var+bytes body
//!   3 answer       u32 partition, u64 position, var+bytes body
//!   4 signalled
//!   5 subscribed   u32 partition, u64 position
//!   6 unsubscribed
//!   7 push         var+bytes topic, u32 partition, u64 position, var+bytes body
//!   8 lagged       var+bytes topic, u32 partition, u64 position
//!   9 refused      u8 code, u32 retry-after ms, var+bytes detail, then
//!                  for code 13 (not leader) a var leader hint (0 for none,
//!                  n + 1 for replica n) followed, in the field-block form,
//!                  by a var-length-prefixed TLV block of non-decreasing
//!                  (var id, var len, value) fields (only id 5 repeats;
//!                  unknown ids skipped by length); for code 14 (position
//!                  lost) a var incarnation and a u64 boundary; for code 15
//!                  (not caught up) a var incarnation; for code 16 (damaged)
//!                  a u64 position, where the damage was met; for code 18
//!                  (moved) a var partition (0 for none, p + 1 for
//!                  partition p); after a code this version does not know,
//!                  whatever that code defines, which is skipped
//!   10 blob stored 32 bytes hash, u64 length
//!   11 blob        32 bytes hash, u64 length, var+bytes body
//!   12 push+fact   var+bytes topic, u32 partition, u64 position, var fact,
//!                  var+bytes body
//!   13 sub+mark    u32 partition, u64 position, mark tail (var fact + 1,
//!                  u8 run kind, and if non-zero: var floor, u64 id, u64 hash)
//!   14 promised    var incarnation, var durable_through, u8 inner tag, then
//!                  the inner tag's fields, without a request id
//!   15 durable     var incarnation, u32 partition, u64 position
//!   16 boundaries  var count, then for each: var incarnation, u64 boundary
//!   17 withheld    u32 partition, u64 position, u64 length
//!   18 reply erased u32 partition, u64 position
//! ```
//!
//! Integers are little-endian; `var` is an unsigned LEB128 integer. The
//! principal, the tenant and the early-data mark are never read from the
//! wire: the gateway sets them.
//!
//! A decoder of zero-rs 0.2 fails on a refusal code it does not know, so
//! codes 13, 16, 17 and 18 go only to a client that has said it reads them,
//! and any other is sent what [`for_older_client`] (or [`without_moved`] for
//! a client that reads code 13 without `CAP_MOVED`) makes of them (D360).
//!
//! A message's flag bits are of two classes. Bits 0 to 3 must be
//! understood: a message with one this version does not know, like a
//! message of a kind it does not know, is not decoded, and
//! [`refusable_request`] gives the request id to refuse it under. Bits 4 to
//! 7 may be skipped: the fields they bring come after the payload, and a
//! decoder that does not know them skips everything there. Bytes after the
//! payload are allowed only when one of those bits is set.
//!
//! # Promises
//!
//! Where both sides read promises (the native protocol's `CAP_PROMISE`),
//! a message's flag bit 4 asks for the memory point ([`Promise::Replicated`])
//! and its bit 5 brings the incarnation of "after", a `var` of at most 32
//! bits after the payload; the kinds 6 and 7 may be sent; and every reply
//! that names a position (tags 1, 3, 5, 7, 8, 17 and 18) comes wrapped in tag 14,
//! with the incarnation and the durable point it was sent with.
//! [`decode_message_promised`], [`refusable_request_promised`],
//! [`encode_message_promised`] and [`encode_promised`] read and write those
//! forms. [`decode_message`] reads neither bit, as a version that does not
//! know them, and refuses the kinds 6 and 7 as kinds it does not know, so a
//! message it reads is always [`Promise::Durable`]; [`encode_message`]
//! never sets them, and [`encode_outbound`] never wraps. [`decode_outbound`]
//! reads every form: a client is sent the wrapped one only if it asked.

use std::fmt::Write as _;

use bytes::Bytes;
use zr_core::mark::{MAX_MARK_TAIL_LEN, encode_mark_tail};
use zr_core::record::{VarRefusal, get_var, put_var, read_var};
use zr_core::{
    BlobRef, CodecError, Fact, IdemKey, Lsn, Mark, PartitionId, Place, Position, Promise, Refusal,
    RefusalCode, RefusalRoute, Run, RunKind,
};

use crate::message::{After, Kind, Message, Outbound, Promised, Reply};

const HAS_IDEM: u8 = 1;
const HAS_AFTER: u8 = 2;
const HAS_MARK: u8 = 4;

/// Flag bit 4, where promises are read: the memory point.
const MEMORY_POINT: u8 = 0x10;

/// Flag bit 5, where promises are read: the incarnation of "after" follows
/// the payload.
const HAS_INCARNATION: u8 = 0x20;

/// The flag bits that must be understood.
const CRITICAL_FLAGS: u8 = 0x0f;

/// The flag bits that may be skipped, with what they bring.
const SKIPPABLE_FLAGS: u8 = 0xf0;

/// The tag of a push carrying the 0-based index of its fact in the record.
const PUSH_MARK: u8 = 12;

/// The tag of a `Subscribed` carrying a mark tail (fact index and/or run).
const SUBSCRIBED_MARK: u8 = 13;

/// The tag of a reply wrapped with where the partition stood.
const PROMISED: u8 = 14;

/// The tag of the answer to a wait durable.
const DURABLE: u8 = 15;

/// The tag of the answer to a boundaries request.
const BOUNDARIES: u8 = 16;

/// The tag of a command's reply that was not sent because it does not fit
/// a frame the client takes.
const WITHHELD: u8 = 17;

/// The tag of a repeated command whose stored reply was cryptographically
/// erased.
const REPLY_ERASED: u8 = 18;

/// Whether this version reads an outbound of tag `tag`.
fn known_tag(tag: u8) -> bool {
    matches!(tag, 1..=SUBSCRIBED_MARK | PROMISED..=REPLY_ERASED)
}

/// Whether a reply of tag `tag` names a position, so that it comes wrapped
/// where promises are read.
fn names_position(tag: u8) -> bool {
    matches!(
        tag,
        1 | 3 | 5 | 7 | 8 | PUSH_MARK | SUBSCRIBED_MARK | WITHHELD | REPLY_ERASED
    )
}

/// Whether a kind is sent only where promises are read.
fn needs_promises(kind: Kind) -> bool {
    matches!(kind, Kind::WaitDurable | Kind::Boundaries)
}

/// Which wire form of [`RefusalCode::NotLeader`] (code 13) a connection uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotLeaderForm {
    /// No code-13 sign was sent: downgrade to code 2 (`Stopped`).
    Stopped,
    /// Legacy opt-in (`PING zr1 reads 13` or WebSocket `zr.v2`/`zr.v3`): code
    /// 13 ends immediately after the `var` leader hint, naming any address or
    /// members in the detail text.
    HintOnly,
    /// `CAP_NOT_LEADER` was negotiated in the hello: code 13 appends a
    /// `var`-length-prefixed TLV field block after the `var` leader hint.
    FieldBlock,
}

/// Code 13 TLV field id: hinted leader's client address (UTF-8 bytes).
pub const NOT_LEADER_FIELD_ADDRESS: u64 = 1;
/// Code 13 TLV field id: partition number (`u32`, little-endian).
pub const NOT_LEADER_FIELD_PARTITION: u64 = 2;
/// Code 13 TLV field id: committed membership epoch (`var`).
pub const NOT_LEADER_FIELD_EPOCH: u64 = 3;
/// Code 13 TLV field id: view in which the leader was heard as primary (`var`).
pub const NOT_LEADER_FIELD_VIEW: u64 = 4;
/// Code 13 TLV field id: member entry (`var node` followed by UTF-8 client
/// address bytes, which may be empty). The only field id that may repeat.
pub const NOT_LEADER_FIELD_MEMBER: u64 = 5;
/// Code 13 TLV field id: answered from a member's own committed record in
/// normal status (empty value).
pub const NOT_LEADER_FIELD_OWN: u64 = 6;
/// Code 13 TLV field id: placement entry correction count (`var`; omitted on
/// encode when `0`).
pub const NOT_LEADER_FIELD_COUNT: u64 = 7;

/// Maximum number of repeated field-5 (`member`) entries accepted in one code
/// 13 (`NotLeader`) TLV field block (generous wire ceiling above placement's
/// `MAX_MEMBERS = 15`).
pub const MAX_NOT_LEADER_MEMBERS: usize = 256;

/// Maximum byte length of a UTF-8 client address accepted in code 13 TLV
/// field 1 (`address`) or field 5 (`member`) (generous wire ceiling above
/// placement's `MAX_ADDRESS = 128`).
pub const MAX_NOT_LEADER_ADDRESS: usize = 512;

/// How many bytes `n` takes as an unsigned LEB128 integer.
fn var_len(n: usize) -> usize {
    let bits = usize::BITS - n.leading_zeros();
    (bits as usize).div_ceil(7).max(1)
}

/// How many bytes a `u64` takes as an unsigned LEB128 integer.
fn var_len_u64(n: u64) -> usize {
    let bits = u64::BITS - n.leading_zeros();
    (bits as usize).div_ceil(7).max(1)
}

/// The length of the longest encoding of a message whose name, key,
/// credential and payload are no longer than these: its kind and flags,
/// the longest request id, an idempotency key, an "after" position and its
/// incarnation, and each of the four with its length. It is what a frame
/// that carries any message within such limits must hold.
pub fn max_message_len(name: usize, key: usize, credential: usize, payload: usize) -> usize {
    let fields = [name, key, credential, payload]
        .into_iter()
        .map(|n| var_len(n).saturating_add(n))
        .fold(0usize, usize::saturating_add);
    // Kind and flags, a request id of ten bytes, a key, a position, the
    // longest mark tail (32 bytes), and an incarnation of five.
    (2 + 10 + 16 + 12 + MAX_MARK_TAIL_LEN + 5usize).saturating_add(fields)
}

/// The request id of a message that is not decoded because its kind, or a
/// flag bit of the class that must be understood, is one this version does
/// not know: the request a server refuses, alone, rather than end the
/// connection. `None` if the message is of a kind and flags this version
/// knows, whatever else is wrong with it, or if its request id cannot be
/// read.
///
/// The kinds 6 and 7 are of those kinds here: they are read only where
/// promises are read ([`refusable_request_promised`]).
pub fn refusable_request(src: &[u8]) -> Option<u64> {
    refusable(src, false)
}

/// The request id of a message that [`decode_message_promised`] does not
/// decode because its kind, or a flag bit of the class that must be
/// understood, is one this version does not know, as [`refusable_request`]
/// gives it for [`decode_message`].
pub fn refusable_request_promised(src: &[u8]) -> Option<u64> {
    refusable(src, true)
}

fn refusable(src: &[u8], promised: bool) -> Option<u64> {
    let [kind, flags, rest @ ..] = src else {
        return None;
    };
    let known_flags = flags & CRITICAL_FLAGS & !(HAS_IDEM | HAS_AFTER | HAS_MARK) == 0;
    let known_kind = Kind::from_u8(*kind).is_some_and(|kind| promised || !needs_promises(kind));
    if known_kind && known_flags {
        return None;
    }
    get_var(rest).map(|(request, _)| request)
}

/// The tag and the request id of an outbound whose tag this version does
/// not know, or `None` if it knows the tag or cannot read the request id.
/// A reply wrapped in tag 14 around a tag this version does not know is one
/// of that tag.
pub fn unknown_outbound(src: &[u8]) -> Option<(u8, u64)> {
    let [tag, rest @ ..] = src else {
        return None;
    };
    let (request, used) = get_var(rest)?;
    let tag = if *tag == PROMISED {
        let rest = &rest[used..];
        let (_, incarnation) = get_var(rest)?;
        let rest = &rest[incarnation..];
        let (_, durable_through) = get_var(rest)?;
        *rest.get(durable_through)?
    } else {
        *tag
    };
    (!known_tag(tag)).then_some((tag, request))
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_var(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn put_position(out: &mut Vec<u8>, p: Position) {
    out.extend_from_slice(&p.partition.to_le_bytes());
    out.extend_from_slice(&p.lsn.0.to_le_bytes());
}

/// Appends the encoding of a message to `out`, as a peer that does not read
/// promises takes it: without its promise or the incarnation of "after".
pub fn encode_message(m: &Message, out: &mut Vec<u8>) {
    put_message(m, false, out);
}

/// Appends the encoding of a message to `out` where promises are read: flag
/// bit 4 if it asks for [`Promise::Replicated`], and flag bit 5 with the
/// incarnation of "after" if it has one.
pub fn encode_message_promised(m: &Message, out: &mut Vec<u8>) {
    put_message(m, true, out);
}

fn put_message(m: &Message, promised: bool, out: &mut Vec<u8>) {
    let mut flags = 0u8;
    if m.idem.is_some() {
        flags |= HAS_IDEM;
    }
    if let Some(after) = &m.after {
        flags |= HAS_AFTER;
        if after.is_mark() {
            flags |= HAS_MARK;
        }
    }
    let incarnation = m.after_incarnation.filter(|_| promised);
    if promised && m.promise == Some(Promise::Replicated) {
        flags |= MEMORY_POINT;
    }
    if incarnation.is_some() {
        flags |= HAS_INCARNATION;
    }
    out.push(m.kind as u8);
    out.push(flags);
    put_var(out, m.request);
    if let Some(k) = m.idem {
        out.extend_from_slice(&k.0.to_le_bytes());
    }
    if let Some(after) = &m.after {
        match after {
            After::Position(p) => put_position(out, *p),
            After::Mark(mark) => {
                put_position(out, mark.position());
                encode_mark_tail(mark.fact(), mark.run, out);
            }
        }
    }
    put_bytes(out, &m.name);
    put_bytes(out, &m.key);
    put_bytes(out, &m.credential);
    put_bytes(out, &m.payload);
    if let Some(incarnation) = incarnation {
        put_var(out, u64::from(incarnation));
    }
}

/// What a client that reads only the refusal codes of zero-rs 0.2 is sent
/// in place of `outbound`, if not `outbound` itself.
///
/// A refusal with code 13, `NotLeader`, or code 18, `Moved`, which such a
/// client cannot decode, becomes one with code 2, `Stopped`: the one code it
/// reads that leaves the outcome of a command that was waiting unknown. Its
/// detail says what happened and names the primary or partition, for a person
/// to read (D360). One with code 16, `Damaged`, which ends a subscription and
/// answers no command, becomes one with code 12, `Internal`, whose detail
/// names the position of the damage. One with code 17, `Unavailable`,
/// becomes one with code 1, `Overloaded`, with the same retry hint: the
/// code it reads for "nothing was carried out, come again after the hint".
/// Every other outbound is sent as it is: `None`.
pub fn for_older_client(outbound: &Outbound) -> Option<Outbound> {
    let Reply::Refused(refusal) = &outbound.reply else {
        return None;
    };
    let older = match refusal.code {
        RefusalCode::NotLeader => RefusalCode::Stopped,
        RefusalCode::Moved => return without_moved(outbound),
        RefusalCode::Damaged => RefusalCode::Internal,
        RefusalCode::Unavailable => {
            let mut downgraded = Refusal::new(RefusalCode::Overloaded, refusal.to_string());
            downgraded.retry_after_ms = refusal.retry_after_ms;
            return Some(Outbound::new(outbound.request, Reply::Refused(downgraded)));
        }
        _ => return None,
    };
    Some(Outbound::new(
        outbound.request,
        Reply::Refused(Refusal::new(older, refusal.to_string())),
    ))
}

/// Replaces [`RefusalCode::Moved`] (code 18) with [`RefusalCode::Stopped`]
/// (code 2) for a client that did not negotiate `CAP_MOVED`, keeping the
/// partition in the detail text for a person to read and leaving the
/// command's outcome unknown. Returns `None` for every other outbound.
pub fn without_moved(outbound: &Outbound) -> Option<Outbound> {
    let Reply::Refused(refusal) = &outbound.reply else {
        return None;
    };
    if refusal.code != RefusalCode::Moved {
        return None;
    }
    let mut downgraded = Refusal::new(RefusalCode::Stopped, refusal.to_string());
    downgraded.retry_after_ms = refusal.retry_after_ms;
    Some(Outbound::new(outbound.request, Reply::Refused(downgraded)))
}

/// Strips fact index and run token from `Subscribed` and `Push` for a peer
/// that did not negotiate marks, so they encode as tags 5 and 7. Returns
/// `None` when `outbound` already carries no mark tail or fact index.
pub fn without_marks(outbound: &Outbound) -> Option<Outbound> {
    let reply = match &outbound.reply {
        Reply::Subscribed { mark } if !mark.fact().is_whole() || mark.run.is_some() => {
            Reply::Subscribed {
                mark: Mark::whole(mark.position()),
            }
        }
        Reply::Push { topic, place, body } if place.fact().as_index().is_some() => Reply::Push {
            topic: topic.clone(),
            place: Place::whole(place.position()),
            body: body.clone(),
        },
        _ => return None,
    };
    Some(Outbound {
        request: outbound.request,
        reply,
        promised: outbound.promised,
    })
}

/// The tag of a reply.
fn tag_of(reply: &Reply) -> u8 {
    match reply {
        Reply::Accepted { .. } => 1,
        Reply::Rejected { .. } => 2,
        Reply::Answer { .. } => 3,
        Reply::Signalled => 4,
        Reply::Subscribed { mark } => {
            if mark.fact().is_whole() && mark.run.is_none() {
                5
            } else {
                SUBSCRIBED_MARK
            }
        }
        Reply::Unsubscribed => 6,
        Reply::Push { place, .. } => {
            if place.fact().as_index().is_some() {
                PUSH_MARK
            } else {
                7
            }
        }
        Reply::Lagged { .. } => 8,
        Reply::Refused(_) => 9,
        Reply::BlobStored { .. } => 10,
        Reply::Blob { .. } => 11,
        Reply::Durable { .. } => DURABLE,
        Reply::Boundaries { .. } => BOUNDARIES,
        Reply::Withheld { .. } => WITHHELD,
        Reply::ReplyErased { .. } => REPLY_ERASED,
    }
}

/// Appends the encoding of an outbound to `out`, as a peer that does not
/// read promises takes it: never wrapped. `promised` is not written.
///
/// Code 13 (`NotLeader`) is written in its canonical TLV field-block form
/// (`CAP_NOT_LEADER`). Use [`encode_outbound_hint_only`] for peers that
/// opted into code 13 via the legacy `PING zr1 reads 13` or WebSocket
/// `zr.v2`/`zr.v3` subprotocols.
pub fn encode_outbound(o: &Outbound, out: &mut Vec<u8>) {
    encode_outbound_inner(o, out, false);
}

/// Like [`encode_outbound`], except code 13 (`NotLeader`) is written in the
/// legacy hint-only form (ending right after the `var` leader hint, with any
/// leader address, partition, or member list appended to `detail` for humans).
pub fn encode_outbound_hint_only(o: &Outbound, out: &mut Vec<u8>) {
    encode_outbound_inner(o, out, true);
}

fn encode_outbound_inner(o: &Outbound, out: &mut Vec<u8>, hint_only_not_leader: bool) {
    out.push(tag_of(&o.reply));
    put_var(out, o.request);
    put_reply(&o.reply, out, hint_only_not_leader);
}

/// Appends the encoding of an outbound to `out` where promises are read: a
/// reply that names a position is wrapped in tag 14 with `promised`, or, if
/// that is `None`, with incarnation 0 and the reply's own position as the
/// durable point. Any other reply is written as [`encode_outbound`] writes
/// it.
pub fn encode_promised(o: &Outbound, out: &mut Vec<u8>) {
    encode_promised_inner(o, out, false);
}

/// Like [`encode_promised`], writing code 13 (`NotLeader`) in the legacy
/// hint-only form.
pub fn encode_promised_hint_only(o: &Outbound, out: &mut Vec<u8>) {
    encode_promised_inner(o, out, true);
}

fn encode_promised_inner(o: &Outbound, out: &mut Vec<u8>, hint_only_not_leader: bool) {
    let Some(position) = o.reply.position() else {
        return encode_outbound_inner(o, out, hint_only_not_leader);
    };
    let promised = o.promised.unwrap_or(Promised {
        incarnation: 0,
        durable_through: position.lsn,
    });
    out.push(PROMISED);
    put_var(out, o.request);
    put_var(out, u64::from(promised.incarnation));
    put_var(out, promised.durable_through.0);
    out.push(tag_of(&o.reply));
    put_reply(&o.reply, out, hint_only_not_leader);
}

/// Appends the `detail` bytes of a hint-only `NotLeader` refusal, keeping
/// `r.detail` verbatim when no address, partition, or member hint is attached.
fn put_hint_only_detail(r: &Refusal, out: &mut Vec<u8>) {
    let addr = r
        .route
        .as_deref()
        .and_then(|rt| rt.address.as_deref())
        .filter(|a| !a.is_empty());
    let members = r
        .route
        .as_deref()
        .map_or(&[][..], |rt| rt.members.as_slice());
    if addr.is_none() && r.partition.is_none() && members.is_empty() {
        put_bytes(out, r.detail.as_bytes());
        return;
    }
    let mut text = String::from(&r.detail);
    let push_sep = |s: &mut String| {
        if !s.is_empty() {
            s.push(' ');
        }
    };
    if let Some(addr) = addr {
        push_sep(&mut text);
        let _ = write!(text, "(at {addr})");
    }
    if let Some(partition) = r.partition {
        push_sep(&mut text);
        let _ = write!(text, "(partition {partition})");
    }
    if !members.is_empty() {
        push_sep(&mut text);
        text.push_str("(members: ");
        for (i, (node, maddr)) in members.iter().enumerate() {
            if i > 0 {
                text.push_str(", ");
            }
            if maddr.is_empty() {
                let _ = write!(text, "{node}");
            } else {
                let _ = write!(text, "{node}={maddr}");
            }
        }
        text.push(')');
    }
    put_bytes(out, text.as_bytes());
}

/// Appends the `var`-length-prefixed code 13 TLV field block without a
/// temporary buffer.
fn put_not_leader_fields(r: &Refusal, out: &mut Vec<u8>) {
    let route = r.route.as_deref();
    let address = route.and_then(|rt| rt.address.as_deref());
    let epoch = route.and_then(|rt| rt.epoch);
    let view = route.and_then(|rt| rt.view);
    let members = route.map_or(&[][..], |rt| rt.members.as_slice());
    let own = route.is_some_and(|rt| rt.own);
    let count = route.map(|rt| rt.count).filter(|&c| c != 0);

    // Every defined field id (1..=7) encodes as one varint byte, and any
    // encoded u64 varint is at most 10 bytes (length varint = 1 byte).
    let mut block_len = 0usize;
    if let Some(addr) = address {
        block_len += 1 + var_len(addr.len()) + addr.len();
    }
    if r.partition.is_some() {
        block_len += 1 + 1 + 4;
    }
    if let Some(epoch) = epoch {
        block_len += 1 + 1 + var_len_u64(epoch);
    }
    if let Some(view) = view {
        block_len += 1 + 1 + var_len_u64(view);
    }
    for (node, addr) in members {
        let len = var_len_u64(u64::from(*node)) + addr.len();
        block_len += 1 + var_len(len) + len;
    }
    if own {
        block_len += 1 + 1;
    }
    if let Some(count) = count {
        block_len += 1 + 1 + var_len_u64(count);
    }

    put_var(out, block_len as u64);
    let start = out.len();
    if let Some(addr) = address {
        put_var(out, NOT_LEADER_FIELD_ADDRESS);
        put_bytes(out, addr.as_bytes());
    }
    if let Some(partition) = r.partition {
        put_var(out, NOT_LEADER_FIELD_PARTITION);
        put_var(out, 4);
        out.extend_from_slice(&partition.to_le_bytes());
    }
    if let Some(epoch) = epoch {
        put_var(out, NOT_LEADER_FIELD_EPOCH);
        put_var(out, var_len_u64(epoch) as u64);
        put_var(out, epoch);
    }
    if let Some(view) = view {
        put_var(out, NOT_LEADER_FIELD_VIEW);
        put_var(out, var_len_u64(view) as u64);
        put_var(out, view);
    }
    for (node, addr) in members {
        let len = var_len_u64(u64::from(*node)) + addr.len();
        put_var(out, NOT_LEADER_FIELD_MEMBER);
        put_var(out, len as u64);
        put_var(out, u64::from(*node));
        out.extend_from_slice(addr.as_bytes());
    }
    if own {
        put_var(out, NOT_LEADER_FIELD_OWN);
        put_var(out, 0);
    }
    if let Some(count) = count {
        put_var(out, NOT_LEADER_FIELD_COUNT);
        put_var(out, var_len_u64(count) as u64);
        put_var(out, count);
    }
    debug_assert_eq!(out.len() - start, block_len);
}

/// Appends the fields of a reply that follow its request id.
fn put_reply(reply: &Reply, out: &mut Vec<u8>, hint_only_not_leader: bool) {
    match reply {
        Reply::Accepted { position, body } | Reply::Answer { position, body } => {
            put_position(out, *position);
            put_bytes(out, body);
        }
        Reply::Rejected { body } => put_bytes(out, body),
        Reply::Signalled | Reply::Unsubscribed => {}
        Reply::Subscribed { mark } => {
            put_position(out, mark.position());
            if !mark.fact().is_whole() || mark.run.is_some() {
                encode_mark_tail(mark.fact(), mark.run, out);
            }
        }
        Reply::Push { topic, place, body } => {
            put_bytes(out, topic);
            put_position(out, place.position());
            if let Some(fact) = place.fact().as_index() {
                put_var(out, u64::from(fact));
            }
            put_bytes(out, body);
        }
        Reply::Lagged { topic, position } => {
            put_bytes(out, topic);
            put_position(out, *position);
        }
        Reply::Refused(r) => {
            out.push(r.code as u8);
            out.extend_from_slice(&r.retry_after_ms.to_le_bytes());
            if r.code == RefusalCode::NotLeader && hint_only_not_leader {
                put_hint_only_detail(r, out);
            } else {
                put_bytes(out, r.detail.as_bytes());
            }
            // Only the codes that came after zero-rs 0.2 have fields more,
            // so the other codes keep the bytes they had (D302).
            match r.code {
                RefusalCode::NotLeader => {
                    put_var(out, r.leader.map_or(0, |n| u64::from(n) + 1));
                    if !hint_only_not_leader {
                        put_not_leader_fields(r, out);
                    }
                }
                RefusalCode::PositionLost => {
                    put_var(out, u64::from(r.incarnation.unwrap_or(0)));
                    out.extend_from_slice(&r.boundary.unwrap_or(Lsn::ZERO).0.to_le_bytes());
                }
                RefusalCode::NotCaughtUp => put_var(out, u64::from(r.incarnation.unwrap_or(0))),
                RefusalCode::Damaged => {
                    out.extend_from_slice(&r.boundary.unwrap_or(Lsn::ZERO).0.to_le_bytes())
                }
                RefusalCode::Moved => {
                    put_var(out, r.partition.map_or(0, |p| u64::from(p) + 1));
                }
                _ => {}
            }
        }
        Reply::BlobStored { blob } => {
            out.extend_from_slice(&blob.hash);
            out.extend_from_slice(&blob.len.to_le_bytes());
        }
        Reply::Blob { blob, body } => {
            out.extend_from_slice(&blob.hash);
            out.extend_from_slice(&blob.len.to_le_bytes());
            put_bytes(out, body);
        }
        Reply::Durable {
            incarnation,
            position,
        } => {
            put_var(out, u64::from(*incarnation));
            put_position(out, *position);
        }
        Reply::Boundaries { boundaries } => {
            put_var(out, boundaries.len() as u64);
            for (incarnation, boundary) in boundaries {
                put_var(out, u64::from(*incarnation));
                out.extend_from_slice(&boundary.0.to_le_bytes());
            }
        }
        Reply::Withheld { position, len } => {
            put_position(out, *position);
            out.extend_from_slice(&len.to_le_bytes());
        }
        Reply::ReplyErased { position } => {
            put_position(out, *position);
        }
    }
}

/// A cursor over a `Bytes` that hands out slices without copying.
struct Reader<'a> {
    src: &'a Bytes,
    at: usize,
}

impl<'a> Reader<'a> {
    fn short() -> CodecError {
        CodecError::new("message truncated")
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.at.checked_add(n).ok_or_else(Self::short)?;
        if end > self.src.len() {
            return Err(Self::short());
        }
        let s = &self.src[self.at..end];
        self.at = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, CodecError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn u128(&mut self) -> Result<u128, CodecError> {
        Ok(u128::from_le_bytes(self.take(16)?.try_into().unwrap()))
    }

    fn var(&mut self) -> Result<u64, CodecError> {
        let (v, used) = read_var(&self.src[self.at..]).map_err(map_var_err)?;
        self.at += used;
        Ok(v)
    }

    /// An incarnation: a `var` of at most 32 bits.
    fn incarnation(&mut self) -> Result<u32, CodecError> {
        u32::try_from(self.var()?).map_err(|_| CodecError::new("incarnation over 32 bits"))
    }

    fn left(&self) -> usize {
        self.src.len() - self.at
    }

    fn bytes(&mut self) -> Result<Bytes, CodecError> {
        let len = usize::try_from(self.var()?).map_err(|_| Self::short())?;
        let end = self.at.checked_add(len).ok_or_else(Self::short)?;
        if end > self.src.len() {
            return Err(Self::short());
        }
        let b = self.src.slice(self.at..end);
        self.at = end;
        Ok(b)
    }

    fn position(&mut self) -> Result<Position, CodecError> {
        let partition = self.u32()?;
        let lsn = Lsn(self.u64()?);
        Ok(Position { partition, lsn })
    }

    fn mark_tail(&mut self) -> Result<(Fact, Option<Run>), CodecError> {
        let wire_fact = self.var()?;
        let fact = if wire_fact == 0 {
            Fact::WHOLE
        } else if wire_fact < u64::from(u32::MAX) {
            Fact::index((wire_fact - 1) as u32)
        } else {
            return Err(CodecError::new("mark fact index out of range"));
        };
        let kind_byte = self.u8()?;
        let run = if kind_byte == 0 {
            None
        } else {
            let kind = RunKind::from_u8(kind_byte)
                .ok_or_else(|| CodecError::new(format!("unknown run kind {kind_byte}")))?;
            let floor = Lsn(self.var()?);
            let id = self.u64()?;
            let hash = self.u64()?;
            Some(Run {
                kind,
                id,
                floor,
                hash,
            })
        };
        Ok((fact, run))
    }

    fn blob(&mut self) -> Result<BlobRef, CodecError> {
        let hash: [u8; 32] = self.take(32)?.try_into().unwrap();
        let len = self.u64()?;
        Ok(BlobRef { hash, len })
    }

    fn end(&self) -> Result<(), CodecError> {
        if self.at == self.src.len() {
            Ok(())
        } else {
            Err(CodecError::new("trailing bytes after message"))
        }
    }
}

/// Result of inspecting the front of an arriving `MESSAGE` frame through its
/// `credential` field, before `payload` arrives.
#[doc(hidden)]
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageHead {
    /// More bytes are needed before `credential` finishes.
    NeedMore,
    /// The frame front is malformed, unknown, or an `Unsubscribe`; defer to
    /// full-frame decoding.
    Skip,
    /// All fields preceding `payload` decoded cleanly (with `payload` empty).
    Ready(Message),
}

enum HeadErr {
    NeedMore,
    Skip,
}

struct HeadReader<'a> {
    src: &'a [u8],
    at: usize,
}

impl<'a> HeadReader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], HeadErr> {
        let end = self.at.checked_add(n).ok_or(HeadErr::Skip)?;
        if end > self.src.len() {
            return Err(HeadErr::NeedMore);
        }
        let s = &self.src[self.at..end];
        self.at = end;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, HeadErr> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, HeadErr> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, HeadErr> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn u128(&mut self) -> Result<u128, HeadErr> {
        Ok(u128::from_le_bytes(self.take(16)?.try_into().unwrap()))
    }

    fn var(&mut self) -> Result<u64, HeadErr> {
        match read_var(&self.src[self.at..]) {
            Ok((v, used)) => {
                self.at += used;
                Ok(v)
            }
            Err(VarRefusal::EndsFirst) => Err(HeadErr::NeedMore),
            Err(VarRefusal::NotShortest | VarRefusal::Past64) => Err(HeadErr::Skip),
        }
    }

    fn bytes(&mut self) -> Result<&'a [u8], HeadErr> {
        let len = usize::try_from(self.var()?).map_err(|_| HeadErr::Skip)?;
        self.take(len)
    }

    fn position(&mut self) -> Result<Position, HeadErr> {
        let partition = self.u32()?;
        let lsn = Lsn(self.u64()?);
        Ok(Position { partition, lsn })
    }

    fn mark_tail(&mut self) -> Result<(Fact, Option<Run>), HeadErr> {
        let wire_fact = self.var()?;
        let fact = if wire_fact == 0 {
            Fact::WHOLE
        } else if wire_fact < u64::from(u32::MAX) {
            Fact::index((wire_fact - 1) as u32)
        } else {
            return Err(HeadErr::Skip);
        };
        let kind_byte = self.u8()?;
        let run = if kind_byte == 0 {
            None
        } else {
            let kind = RunKind::from_u8(kind_byte).ok_or(HeadErr::Skip)?;
            let floor = Lsn(self.var()?);
            let id = self.u64()?;
            let hash = self.u64()?;
            Some(Run {
                kind,
                id,
                floor,
                hash,
            })
        };
        Ok((fact, run))
    }
}

/// Decodes the header fields of a `MESSAGE` frame (`kind`, `flags`, `request`,
/// optional `idem`, optional `after` and mark tail, `name`, `key`, and
/// `credential`) preceding `payload`.
#[doc(hidden)]
pub fn decode_message_head(src: &[u8], promised: bool) -> MessageHead {
    match decode_head(src, promised) {
        Ok(message) => MessageHead::Ready(message),
        Err(HeadErr::NeedMore) => MessageHead::NeedMore,
        Err(HeadErr::Skip) => MessageHead::Skip,
    }
}

fn decode_head(src: &[u8], promised: bool) -> Result<Message, HeadErr> {
    let mut r = HeadReader { src, at: 0 };
    let kind = Kind::from_u8(r.u8()?)
        .filter(|kind| (promised || !needs_promises(*kind)) && *kind != Kind::Unsubscribe)
        .ok_or(HeadErr::Skip)?;
    let flags = r.u8()?;
    if flags & CRITICAL_FLAGS & !(HAS_IDEM | HAS_AFTER | HAS_MARK) != 0 {
        return Err(HeadErr::Skip);
    }
    if flags & HAS_MARK != 0 && (flags & HAS_AFTER == 0 || kind != Kind::Subscribe) {
        return Err(HeadErr::Skip);
    }
    let request = r.var()?;
    let idem = if flags & HAS_IDEM != 0 {
        Some(IdemKey(r.u128()?))
    } else {
        None
    };
    let after = if flags & HAS_AFTER != 0 {
        let position = r.position()?;
        if flags & HAS_MARK != 0 {
            let (fact, run) = r.mark_tail()?;
            Some(After::Mark(Box::new(Mark::new(
                Place::new(position, fact),
                run,
            ))))
        } else {
            Some(After::Position(position))
        }
    } else {
        None
    };
    let name = r.bytes()?;
    if std::str::from_utf8(name).is_err() {
        return Err(HeadErr::Skip);
    }
    let key = r.bytes()?;
    let credential = r.bytes()?;
    let promise = if promised {
        (flags & MEMORY_POINT != 0).then_some(Promise::Replicated)
    } else {
        Some(Promise::Durable)
    };
    Ok(Message {
        kind,
        request,
        name: Bytes::copy_from_slice(name),
        key: Bytes::copy_from_slice(key),
        payload: Bytes::new(),
        idem,
        idem_input: None,
        after,
        after_incarnation: None,
        promise,
        credential: Bytes::copy_from_slice(credential),
        principal: Bytes::new(),
        tenant: Bytes::new(),
        early: false,
        background_catch_up: false,
    })
}

/// Decodes a message, as a peer that does not read promises reads it. The
/// fields of the result share `src`'s memory.
///
/// Flag bits 4 and 5 are not read: they are skipped, with what they bring,
/// as flags of a later version are, and the message's promise is
/// [`Promise::Durable`]. The kinds 6 and 7 are kinds this version does not
/// know here.
pub fn decode_message(src: &Bytes) -> Result<Message, CodecError> {
    decode(src, false)
}

/// Decodes a message where promises are read. The fields of the result
/// share `src`'s memory.
///
/// Flag bit 4 gives the promise [`Promise::Replicated`], and without it the
/// promise is `None`: the client could have asked and did not. Flag bit 5
/// gives the incarnation of "after". The kinds 6 and 7 are read. Whether
/// their fields are the ones each needs is for the receiver to check.
pub fn decode_message_promised(src: &Bytes) -> Result<Message, CodecError> {
    decode(src, true)
}

/// Whether a message read by [`decode_message_promised`] has what its kind
/// needs: an incarnation of "after" only with an "after"; for a wait
/// durable, both; for a boundaries request, an "after" at position 0, which
/// names the partition. The error says what is missing. A receiver refuses
/// such a message alone, as a bad message.
pub fn check_promised(m: &Message) -> Result<(), CodecError> {
    if m.after_incarnation.is_some() && m.after.is_none() {
        return Err(CodecError::new(
            "an incarnation of \"after\" with no \"after\"",
        ));
    }
    match m.kind {
        Kind::WaitDurable if m.after.is_none() || m.after_incarnation.is_none() => Err(
            CodecError::new("a wait durable names no position or no incarnation"),
        ),
        Kind::Boundaries
            if m.after
                .as_ref()
                .is_none_or(|after| after.position().lsn != Lsn::ZERO) =>
        {
            Err(CodecError::new(
                "a boundaries request names its partition at position 0",
            ))
        }
        _ => Ok(()),
    }
}

fn decode(src: &Bytes, promised: bool) -> Result<Message, CodecError> {
    let mut r = Reader { src, at: 0 };
    let kind = Kind::from_u8(r.u8()?)
        .filter(|kind| promised || !needs_promises(*kind))
        .ok_or_else(|| CodecError::new("unknown message kind"))?;
    let flags = r.u8()?;
    if flags & CRITICAL_FLAGS & !(HAS_IDEM | HAS_AFTER | HAS_MARK) != 0 {
        return Err(CodecError::new("unknown message flags"));
    }
    if flags & HAS_MARK != 0 && (flags & HAS_AFTER == 0 || kind != Kind::Subscribe) {
        return Err(CodecError::new(
            "mark flag is valid only on a subscribe with an after position",
        ));
    }
    let request = r.var()?;
    let idem = if flags & HAS_IDEM != 0 {
        Some(IdemKey(r.u128()?))
    } else {
        None
    };
    let after = if flags & HAS_AFTER != 0 {
        let position = r.position()?;
        if flags & HAS_MARK != 0 {
            let (fact, run) = r.mark_tail()?;
            Some(After::Mark(Box::new(Mark::new(
                Place::new(position, fact),
                run,
            ))))
        } else {
            Some(After::Position(position))
        }
    } else {
        None
    };
    let name = r.bytes()?;
    if std::str::from_utf8(&name).is_err() {
        return Err(CodecError::new("message name is not UTF-8"));
    }
    let key = r.bytes()?;
    let credential = r.bytes()?;
    let payload = r.bytes()?;
    let (mut promise, mut after_incarnation) = (Some(Promise::Durable), None);
    let mut later = SKIPPABLE_FLAGS;
    if promised {
        promise = (flags & MEMORY_POINT != 0).then_some(Promise::Replicated);
        if flags & HAS_INCARNATION != 0 {
            after_incarnation = Some(r.incarnation()?);
        }
        later &= !(MEMORY_POINT | HAS_INCARNATION);
    }
    // What a flag of a later version brings follows, and is skipped with it.
    if flags & later == 0 {
        r.end()?;
    }
    Ok(Message {
        kind,
        request,
        name,
        key,
        payload,
        idem,
        // Never on the wire: what a client sends is a key.
        idem_input: None,
        after,
        after_incarnation,
        promise,
        credential,
        principal: Bytes::new(),
        tenant: Bytes::new(),
        early: false,
        background_catch_up: false,
    })
}

fn map_var_err(why: VarRefusal) -> CodecError {
    match why {
        VarRefusal::EndsFirst => Reader::short(),
        VarRefusal::NotShortest => {
            CodecError::new("message holds an integer not in its shortest form")
        }
        VarRefusal::Past64 => CodecError::new("message holds an integer past 64 bits"),
    }
}

fn read_slice_var(src: &[u8], at: &mut usize) -> Result<u64, CodecError> {
    let (v, used) = read_var(&src[*at..]).map_err(map_var_err)?;
    *at += used;
    Ok(v)
}

fn read_exact_var(val: &[u8], field: &str) -> Result<u64, CodecError> {
    let mut at = 0usize;
    let v = read_slice_var(val, &mut at)?;
    if at != val.len() {
        return Err(CodecError::new(format!("trailing bytes in {field} field")));
    }
    Ok(v)
}

fn read_not_leader_fields(
    block: &[u8],
) -> Result<(Option<PartitionId>, Option<Box<RefusalRoute>>), CodecError> {
    let mut at = 0usize;
    let mut prev_id: Option<u64> = None;
    let mut partition: Option<PartitionId> = None;
    let mut route = RefusalRoute::default();
    while at < block.len() {
        let id = read_slice_var(block, &mut at)?;
        if let Some(prev) = prev_id {
            if id < prev {
                return Err(CodecError::new(
                    "not-leader field ids must be non-decreasing",
                ));
            }
            if id == prev && id != NOT_LEADER_FIELD_MEMBER {
                return Err(CodecError::new("duplicate not-leader field id"));
            }
        }
        prev_id = Some(id);
        let len = usize::try_from(read_slice_var(block, &mut at)?).map_err(|_| Reader::short())?;
        let end = at.checked_add(len).ok_or_else(Reader::short)?;
        if end > block.len() {
            return Err(Reader::short());
        }
        let val = &block[at..end];
        at = end;
        match id {
            NOT_LEADER_FIELD_ADDRESS => {
                if val.len() > MAX_NOT_LEADER_ADDRESS {
                    return Err(CodecError::new("not-leader address exceeds limit"));
                }
                let text = std::str::from_utf8(val)
                    .map_err(|_| CodecError::new("not-leader address is not UTF-8"))?;
                route.address = Some(text.to_owned());
            }
            NOT_LEADER_FIELD_PARTITION => {
                let raw: [u8; 4] = val
                    .try_into()
                    .map_err(|_| CodecError::new("not-leader partition field must be 4 bytes"))?;
                partition = Some(u32::from_le_bytes(raw));
            }
            NOT_LEADER_FIELD_EPOCH => {
                route.epoch = Some(read_exact_var(val, "not-leader epoch")?);
            }
            NOT_LEADER_FIELD_VIEW => {
                route.view = Some(read_exact_var(val, "not-leader view")?);
            }
            NOT_LEADER_FIELD_MEMBER => {
                if route.members.len() >= MAX_NOT_LEADER_MEMBERS {
                    return Err(CodecError::new("too many not-leader members"));
                }
                let mut m_at = 0usize;
                let raw_node = read_slice_var(val, &mut m_at)?;
                let node = u16::try_from(raw_node)
                    .map_err(|_| CodecError::new("not-leader member node out of range"))?;
                let addr = &val[m_at..];
                if addr.len() > MAX_NOT_LEADER_ADDRESS {
                    return Err(CodecError::new("not-leader member address exceeds limit"));
                }
                let text = std::str::from_utf8(addr)
                    .map_err(|_| CodecError::new("not-leader member address is not UTF-8"))?;
                route.members.push((node, text.to_owned()));
            }
            NOT_LEADER_FIELD_OWN => {
                if !val.is_empty() {
                    return Err(CodecError::new("not-leader own field must be empty"));
                }
                route.own = true;
            }
            NOT_LEADER_FIELD_COUNT => {
                route.count = read_exact_var(val, "not-leader count")?;
            }
            _ => {
                // Unknown field ids are skipped by their length.
            }
        }
    }
    let route = (!route.is_empty()).then(|| Box::new(route));
    Ok((partition, route))
}

#[derive(Clone, Copy)]
enum NotLeaderDecode {
    Either,
    HintOnly,
    FieldBlock,
}

/// Decodes an outbound, in any of its forms. The fields of the result share
/// `src`'s memory. A reply wrapped in tag 14 is decoded with `promised`
/// set; any other with `promised` `None`.
///
/// For refusal code 13 (`NotLeader`), both the legacy hint-only form and the
/// TLV field-block form (`CAP_NOT_LEADER`) are accepted. Use
/// [`decode_outbound_hint_only`] or [`decode_outbound_fields`] when the
/// exact form must be enforced.
pub fn decode_outbound(src: &Bytes) -> Result<Outbound, CodecError> {
    decode_outbound_inner(src, NotLeaderDecode::Either)
}

/// Like [`decode_outbound`], requiring code 13 (`NotLeader`) to use the
/// legacy hint-only form (no trailing bytes after the `var` leader hint).
pub fn decode_outbound_hint_only(src: &Bytes) -> Result<Outbound, CodecError> {
    decode_outbound_inner(src, NotLeaderDecode::HintOnly)
}

/// Like [`decode_outbound`], requiring code 13 (`NotLeader`) to carry the
/// `var`-length-prefixed TLV field block after the `var` leader hint.
pub fn decode_outbound_fields(src: &Bytes) -> Result<Outbound, CodecError> {
    decode_outbound_inner(src, NotLeaderDecode::FieldBlock)
}

fn decode_outbound_inner(src: &Bytes, not_leader: NotLeaderDecode) -> Result<Outbound, CodecError> {
    let mut r = Reader { src, at: 0 };
    let tag = r.u8()?;
    let request = r.var()?;
    let (tag, promised) = if tag == PROMISED {
        let incarnation = r.incarnation()?;
        let durable_through = Lsn(r.var()?);
        let inner = r.u8()?;
        if !names_position(inner) {
            return Err(CodecError::new(if known_tag(inner) {
                "a promised reply wraps a reply that names no position"
            } else {
                "unknown outbound tag"
            }));
        }
        let promised = Promised {
            incarnation,
            durable_through,
        };
        (inner, Some(promised))
    } else {
        (tag, None)
    };
    let reply = match tag {
        1 => {
            let position = r.position()?;
            Reply::Accepted {
                position,
                body: r.bytes()?,
            }
        }
        2 => Reply::Rejected { body: r.bytes()? },
        3 => {
            let position = r.position()?;
            Reply::Answer {
                position,
                body: r.bytes()?,
            }
        }
        4 => Reply::Signalled,
        5 => Reply::Subscribed {
            mark: Mark::whole(r.position()?),
        },
        6 => Reply::Unsubscribed,
        7 => {
            let topic = r.bytes()?;
            let position = r.position()?;
            Reply::Push {
                topic,
                place: Place::untold(position),
                body: r.bytes()?,
            }
        }
        8 => {
            let topic = r.bytes()?;
            Reply::Lagged {
                topic,
                position: r.position()?,
            }
        }
        9 => {
            let code =
                RefusalCode::from_wire(r.u8()?).ok_or_else(|| CodecError::new("refusal code 0"))?;
            let retry_after_ms = r.u32()?;
            let detail = String::from_utf8_lossy(&r.bytes()?).into_owned();
            let (mut leader, mut incarnation, mut boundary, mut partition, mut route) =
                (None, None, None, None, None);
            match code {
                RefusalCode::NotLeader => {
                    leader = match r.var()? {
                        0 => None,
                        n => Some(
                            u16::try_from(n - 1)
                                .map_err(|_| CodecError::new("leader hint out of range"))?,
                        ),
                    };
                    let read_fields = match not_leader {
                        NotLeaderDecode::Either => r.left() > 0,
                        NotLeaderDecode::HintOnly => false,
                        NotLeaderDecode::FieldBlock => true,
                    };
                    if read_fields {
                        let block = r.bytes()?;
                        (partition, route) = read_not_leader_fields(&block)?;
                    }
                }
                RefusalCode::PositionLost => {
                    incarnation = Some(r.incarnation()?);
                    boundary = Some(Lsn(r.u64()?));
                }
                RefusalCode::NotCaughtUp => incarnation = Some(r.incarnation()?),
                RefusalCode::Damaged => boundary = Some(Lsn(r.u64()?)),
                RefusalCode::Moved => {
                    partition = match r.var()? {
                        0 => None,
                        n => Some(
                            u32::try_from(n - 1)
                                .map_err(|_| CodecError::new("moved partition out of range"))?,
                        ),
                    };
                }
                RefusalCode::Unknown => {
                    // A code from a newer peer may carry fields this version
                    // cannot read. The refusal is still a refusal (D303).
                    r.at = r.src.len();
                }
                _ => {}
            }
            let mut refusal = Refusal::new(code, detail);
            refusal.retry_after_ms = retry_after_ms;
            refusal.leader = leader;
            refusal.incarnation = incarnation;
            refusal.boundary = boundary;
            refusal.partition = partition;
            refusal.route = route;
            Reply::Refused(refusal)
        }
        10 => Reply::BlobStored { blob: r.blob()? },
        11 => {
            let blob = r.blob()?;
            Reply::Blob {
                blob,
                body: r.bytes()?,
            }
        }
        PUSH_MARK => {
            let topic = r.bytes()?;
            let position = r.position()?;
            let raw = r.var()?;
            let fact = u32::try_from(raw)
                .ok()
                .and_then(Fact::try_index)
                .ok_or_else(|| CodecError::new("push fact index out of range"))?;
            Reply::Push {
                topic,
                place: Place::new(position, fact),
                body: r.bytes()?,
            }
        }
        SUBSCRIBED_MARK => {
            let position = r.position()?;
            let (fact, run) = r.mark_tail()?;
            Reply::Subscribed {
                mark: Mark::new(Place::new(position, fact), run),
            }
        }
        DURABLE => {
            let incarnation = r.incarnation()?;
            Reply::Durable {
                incarnation,
                position: r.position()?,
            }
        }
        BOUNDARIES => {
            let count = r.var()?;
            // Each takes at least nine bytes: nothing is set aside for more
            // than the body holds.
            if count > (r.left() / 9) as u64 {
                return Err(CodecError::new(
                    "more boundaries than the reply's bytes can hold",
                ));
            }
            let mut boundaries = Vec::with_capacity(count as usize);
            for _ in 0..count {
                let incarnation = r.incarnation()?;
                boundaries.push((incarnation, Lsn(r.u64()?)));
            }
            Reply::Boundaries { boundaries }
        }
        WITHHELD => {
            let position = r.position()?;
            Reply::Withheld {
                position,
                len: r.u64()?,
            }
        }
        REPLY_ERASED => Reply::ReplyErased {
            position: r.position()?,
        },
        _ => return Err(CodecError::new("unknown outbound tag")),
    };
    r.end()?;
    Ok(Outbound {
        request,
        reply,
        promised,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pos(p: u32, l: u64) -> Position {
        Position {
            partition: p,
            lsn: Lsn(l),
        }
    }

    fn sample_messages() -> Vec<Message> {
        vec![
            Message::command(7, "deposit", "acct-1", vec![1u8, 2, 3])
                .with_idem(IdemKey(u128::MAX - 5))
                .with_credential("token"),
            Message {
                after: Some(After::Position(pos(3, 99))),
                ..Message::query(1 << 40, "balance", "acct-1", "")
            },
            Message::subscribe(13, "room-9").with_after(Mark::index(pos(2, 11), 3).with_run(Run {
                kind: RunKind::Relaxed,
                id: 0x0123_4567_89ab_cdef,
                floor: Lsn(9),
                hash: 0xfedc_ba98_7654_3210,
            })),
            Message::signal(0, "typing", "room-9", "x"),
            Message::subscribe(12, "room-9"),
            Message::unsubscribe(12, "room-9"),
            Message::command(1, "", "", vec![0u8; 70_000]),
        ]
    }

    fn sample_outbounds() -> Vec<Outbound> {
        let blob = BlobRef {
            hash: [9u8; 32],
            len: 4,
        };
        let replies = vec![
            Reply::Accepted {
                position: pos(1, 2),
                body: Bytes::from_static(b"ok"),
            },
            Reply::Rejected {
                body: Bytes::from_static(b"insufficient funds"),
            },
            Reply::Answer {
                position: pos(0, 0),
                body: Bytes::new(),
            },
            Reply::Signalled,
            Reply::Subscribed {
                mark: Mark::whole(pos(7, u64::MAX)),
            },
            Reply::Subscribed {
                mark: Mark::index(pos(7, 42), 5).with_run(Run {
                    kind: RunKind::ViewStrict,
                    id: 11,
                    floor: Lsn(40),
                    hash: 99,
                }),
            },
            Reply::Unsubscribed,
            Reply::Push {
                topic: "room-9".into(),
                place: Place::untold(pos(2, 5)),
                body: "hi".into(),
            },
            Reply::Push {
                topic: "room-9".into(),
                place: Place::index(pos(2, 5), 2),
                body: "indexed".into(),
            },
            Reply::Lagged {
                topic: "room-9".into(),
                position: pos(2, 5),
            },
            Reply::Refused({
                let mut refusal = Refusal::overloaded(25);
                refusal.detail = "full".into();
                refusal
            }),
            Reply::BlobStored { blob },
            Reply::Blob {
                blob,
                body: "data".into(),
            },
            Reply::Withheld {
                position: pos(4, 99),
                len: 70_000,
            },
            Reply::ReplyErased {
                position: pos(4, 100),
            },
        ];
        replies
            .into_iter()
            .enumerate()
            .map(|(i, reply)| Outbound::new(i as u64 * 1000, reply))
            .collect()
    }

    #[test]
    fn messages_round_trip() {
        for m in sample_messages() {
            let mut buf = Vec::new();
            encode_message(&m, &mut buf);
            let got = decode_message(&Bytes::from(buf)).unwrap();
            assert_eq!(got, m);
        }
    }

    #[test]
    fn an_integer_in_another_form_is_refused_for_its_form_and_a_message_cut_short_as_truncated() {
        let mut bytes = Vec::new();
        encode_message(&Message::command(7, "deposit", "acct-1", "5"), &mut bytes);
        // The kind, the flags, then the request's id, 7, in one byte.
        assert_eq!(bytes[2], 7);
        let with_id = |id: &[u8]| Bytes::from([&bytes[..2], id, &bytes[3..]].concat());
        let why = |src: Bytes| decode_message(&src).unwrap_err().0;
        assert_eq!(decode_message(&with_id(&[7])).unwrap().request, 7);
        assert_eq!(
            why(with_id(&[0x87, 0x00])),
            "message holds an integer not in its shortest form"
        );
        let mut past = vec![0xff; 9];
        past.push(0x02);
        assert_eq!(why(with_id(&past)), "message holds an integer past 64 bits");
        assert_eq!(
            why(Bytes::from(vec![bytes[0], bytes[1], 0x87])),
            "message truncated"
        );
        // An outbound's alike.
        let mut out = Vec::new();
        encode_outbound(&Outbound::new(7, Reply::Signalled), &mut out);
        assert_eq!(out[1], 7);
        let overlong = Bytes::from([&out[..1], &[0x87, 0x00][..], &out[2..]].concat());
        assert_eq!(
            decode_outbound(&overlong).unwrap_err().0,
            "message holds an integer not in its shortest form"
        );
    }

    #[test]
    fn what_a_key_is_derived_from_is_never_on_the_wire() {
        // A native client sends a key; only a protocol's binding hands the
        // gateway something to derive one from.
        let bare = Message::command(7, "deposit", "acct-1", "5");
        let given = bare
            .clone()
            .with_idem_input(zr_core::IdemDomain::Http, "order-42");
        for promised in [false, true] {
            let (mut with_input, mut without) = (Vec::new(), Vec::new());
            put_message(&given, promised, &mut with_input);
            put_message(&bare, promised, &mut without);
            assert_eq!(with_input, without);
            let got = decode_message(&Bytes::from(with_input)).unwrap();
            assert_eq!(got.idem_input, None);
            assert_eq!(got.idem, None);
        }
    }

    #[test]
    fn outbounds_round_trip() {
        for o in sample_outbounds() {
            let mut buf = Vec::new();
            encode_outbound(&o, &mut buf);
            let got = decode_outbound(&Bytes::from(buf)).unwrap();
            assert_eq!(got, o);
        }
    }

    #[test]
    fn principal_tenant_and_early_never_come_from_the_wire() {
        let mut m = Message::command(1, "n", "k", "p");
        m.principal = "admin".into();
        m.tenant = "t".into();
        m.early = true;
        m.background_catch_up = true;
        let mut buf = Vec::new();
        encode_message(&m, &mut buf);
        let got = decode_message(&Bytes::from(buf)).unwrap();
        assert!(
            got.principal.is_empty()
                && got.tenant.is_empty()
                && !got.early
                && !got.background_catch_up
        );
    }

    #[test]
    fn every_truncation_and_extension_is_an_error() {
        for m in sample_messages().into_iter().take(5) {
            let mut buf = Vec::new();
            encode_message(&m, &mut buf);
            for cut in 0..buf.len() {
                assert!(decode_message(&Bytes::copy_from_slice(&buf[..cut])).is_err());
            }
            buf.push(0);
            assert!(decode_message(&Bytes::from(buf)).is_err());
        }
        for o in sample_outbounds() {
            let mut buf = Vec::new();
            encode_outbound(&o, &mut buf);
            for cut in 0..buf.len() {
                assert!(decode_outbound(&Bytes::copy_from_slice(&buf[..cut])).is_err());
            }
            buf.push(0);
            assert!(decode_outbound(&Bytes::from(buf)).is_err());
        }
    }

    #[test]
    fn garbage_never_panics() {
        // A small deterministic generator, so that a failure repeats.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x % 48) as usize;
            let mut buf = Vec::with_capacity(len);
            let mut y = x;
            for _ in 0..len {
                y = y
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                buf.push((y >> 56) as u8);
            }
            let b = Bytes::from(buf);
            let _ = decode_message(&b);
            let _ = decode_message_promised(&b);
            let _ = decode_outbound(&b);
            let _ = unknown_outbound(&b);
        }
    }

    fn refused(refusal: Refusal) -> Outbound {
        Outbound::new(3, Reply::Refused(refusal))
    }

    #[test]
    fn a_refusal_of_a_code_zero_rs_0_2_knows_keeps_its_bytes() {
        let mut buf = Vec::new();
        let mut stopped = Refusal::new(RefusalCode::Stopped, "ab");
        stopped.retry_after_ms = 0x0102_0304;
        encode_outbound(&refused(stopped.clone()), &mut buf);
        assert_eq!(buf, [9, 3, 2, 4, 3, 2, 1, 2, b'a', b'b']);
        // A hint, an incarnation, a boundary, a partition or a route on any
        // other code does not reach the wire.
        let mut other = Vec::new();
        stopped.leader = Some(1);
        stopped.incarnation = Some(2);
        stopped.boundary = Some(Lsn(3));
        stopped.partition = Some(4);
        stopped.route = Some(Box::new(RefusalRoute::default().with_address("n1:7")));
        encode_outbound(&refused(stopped), &mut other);
        assert_eq!(other, buf);
    }

    #[test]
    fn a_not_leader_refusal_carries_its_hint() {
        for leader in [None, Some(0), Some(2), Some(u16::MAX)] {
            let o = refused(Refusal::not_leader(leader, "view change"));
            let mut field_buf = Vec::new();
            encode_outbound(&o, &mut field_buf);
            assert_eq!(field_buf[2], 13);
            assert_eq!(field_buf.last(), Some(&0));
            assert_eq!(decode_outbound(&Bytes::from(field_buf.clone())).unwrap(), o);
            assert_eq!(
                decode_outbound_fields(&Bytes::from(field_buf.clone())).unwrap(),
                o
            );
            assert!(decode_outbound_hint_only(&Bytes::from(field_buf.clone())).is_err());
            for cut in 0..field_buf.len() {
                assert!(
                    decode_outbound_fields(&Bytes::copy_from_slice(&field_buf[..cut])).is_err()
                );
            }
            let mut ext = field_buf.clone();
            ext.push(0);
            assert!(decode_outbound_fields(&Bytes::from(ext.clone())).is_err());
            assert!(decode_outbound(&Bytes::from(ext)).is_err());

            let mut hint_buf = Vec::new();
            encode_outbound_hint_only(&o, &mut hint_buf);
            assert_eq!(hint_buf.len() + 1, field_buf.len());
            assert_eq!(&hint_buf[..], &field_buf[..hint_buf.len()]);
            assert_eq!(decode_outbound(&Bytes::from(hint_buf.clone())).unwrap(), o);
            assert_eq!(
                decode_outbound_hint_only(&Bytes::from(hint_buf.clone())).unwrap(),
                o
            );
            assert!(decode_outbound_fields(&Bytes::from(hint_buf.clone())).is_err());
            for cut in 0..hint_buf.len() {
                assert!(
                    decode_outbound_hint_only(&Bytes::copy_from_slice(&hint_buf[..cut])).is_err()
                );
            }
            hint_buf.push(0);
            assert!(decode_outbound_hint_only(&Bytes::from(hint_buf)).is_err());
        }
        let mut buf = vec![9, 3, 13, 0, 0, 0, 0, 0];
        put_var(&mut buf, u64::from(u16::MAX) + 2);
        assert!(decode_outbound(&Bytes::from(buf)).is_err());
    }

    #[test]
    fn not_leader_tlv_golden_forms_and_validation() {
        let route = RefusalRoute::default()
            .with_address("n1:7")
            .with_epoch(9)
            .with_view(2)
            .with_members(vec![(0, "n0:7".into()), (1, String::new())])
            .with_own(true)
            .with_count(3);
        let full = refused(
            Refusal::not_leader(Some(1), "go")
                .with_partition(0x0403_0201)
                .with_route(route),
        );
        let mut wire = Vec::new();
        encode_outbound(&full, &mut wire);
        let expected: &[u8] = &[
            9, 3, 13, 0, 0, 0, 0, 2, b'g', b'o', // tag, req, code 13, retry, detail
            2,    // leader hint = replica 1 + 1
            33,   // TLV block length
            1, 4, b'n', b'1', b':', b'7', // field 1: address
            2, 4, 1, 2, 3, 4, // field 2: partition u32 LE
            3, 1, 9, // field 3: epoch
            4, 1, 2, // field 4: view
            5, 5, 0, b'n', b'0', b':', b'7', // field 5: member 0
            5, 1, 1, // field 5: member 1 (empty address)
            6, 0, // field 6: own
            7, 1, 3, // field 7: count
        ];
        assert_eq!(wire, expected);
        assert_eq!(decode_outbound(&Bytes::from(wire.clone())).unwrap(), full);
        assert_eq!(
            decode_outbound_fields(&Bytes::from(wire.clone())).unwrap(),
            full
        );
        assert!(decode_outbound_hint_only(&Bytes::from(wire.clone())).is_err());
        for cut in 0..wire.len() {
            assert!(decode_outbound_fields(&Bytes::copy_from_slice(&wire[..cut])).is_err());
        }
        let mut ext = wire.clone();
        ext.push(0);
        assert!(decode_outbound_fields(&Bytes::from(ext)).is_err());

        // Hint-only form appends human-readable routing details without a TLV block.
        let mut hint = Vec::new();
        encode_outbound_hint_only(&full, &mut hint);
        let decoded_hint = decode_outbound_hint_only(&Bytes::from(hint)).unwrap();
        let Reply::Refused(hr) = decoded_hint.reply else {
            panic!("expected refusal");
        };
        assert_eq!(hr.code, RefusalCode::NotLeader);
        assert_eq!(hr.leader, Some(1));
        assert_eq!(hr.partition, None);
        assert_eq!(hr.route, None);
        assert!(hr.detail.contains("at n1:7"));
        assert!(hr.detail.contains("partition 67305985"));
        assert!(hr.detail.contains("0=n0:7, 1"));

        // Older client without code 13 gets code 2 (Stopped) with text.
        let older = for_older_client(&full).unwrap();
        let Reply::Refused(sr) = older.reply else {
            panic!("expected refusal");
        };
        assert_eq!(sr.code, RefusalCode::Stopped);
        assert!(sr.detail.contains("replica 1 at n1:7"));
        assert!(sr.detail.contains("members: 0=n0:7, 1"));

        // Helper wrapping a raw TLV block onto a code-13 header.
        let wrap_block = |block: &[u8]| -> Bytes {
            let mut b = vec![9, 3, 13, 0, 0, 0, 0, 0, 1];
            put_var(&mut b, block.len() as u64);
            b.extend_from_slice(block);
            Bytes::from(b)
        };

        // Unknown field ids (0, 8, 99) are skipped in non-decreasing order, and
        // an explicit count == 0 normalizes to omitted count (0).
        let with_unknown = wrap_block(&[
            0, 2, 0xaa, 0xbb, // unknown id 0
            3, 1, 5, // epoch = 5
            7, 1, 0, // count = 0 (normalized)
            8, 3, 1, 2, 3, // unknown id 8
            99, 0, // unknown id 99
        ]);
        let got = decode_outbound_fields(&with_unknown).unwrap();
        assert_eq!(
            got,
            refused(
                Refusal::not_leader(Some(0), "").with_route(RefusalRoute::default().with_epoch(5))
            )
        );
        // Only-unknown fields normalize route to None.
        let only_unknown = wrap_block(&[8, 1, 0xff]);
        assert_eq!(
            decode_outbound_fields(&only_unknown).unwrap(),
            refused(Refusal::not_leader(Some(0), ""))
        );

        // Out-of-order field ids are rejected.
        assert!(decode_outbound_fields(&wrap_block(&[4, 1, 1, 3, 1, 1])).is_err());
        assert!(decode_outbound_fields(&wrap_block(&[8, 0, 7, 1, 1])).is_err());

        // Duplicate non-5 field ids (including unknown ids) are rejected.
        for dup in [
            &[1, 0, 1, 0][..],
            &[2, 4, 0, 0, 0, 0, 2, 4, 0, 0, 0, 0][..],
            &[3, 1, 1, 3, 1, 2][..],
            &[4, 1, 1, 4, 1, 2][..],
            &[6, 0, 6, 0][..],
            &[7, 1, 1, 7, 1, 2][..],
            &[8, 0, 8, 0][..],
        ] {
            assert!(decode_outbound_fields(&wrap_block(dup)).is_err(), "{dup:?}");
        }

        // Malformed individual field values, non-canonical varints, bad UTF-8,
        // and out-of-range member nodes are rejected.
        for bad in [
            &[1, 1, 0xff][..],             // invalid UTF-8 address
            &[2, 3, 0, 0, 0][..],          // partition too short
            &[2, 5, 0, 0, 0, 0, 0][..],    // partition too long
            &[3, 0][..],                   // empty epoch
            &[3, 2, 1, 0][..],             // trailing byte in epoch
            &[3, 2, 0x81, 0x00][..],       // non-canonical varint in epoch
            &[4, 2, 1, 0][..],             // trailing byte in view
            &[5, 0][..],                   // empty member
            &[5, 3, 0x80, 0x80, 0x04][..], // member node = 65536 (> u16::MAX)
            &[5, 2, 0, 0xff][..],          // invalid UTF-8 member address
            &[6, 1, 0][..],                // non-empty own field
            &[7, 2, 1, 0][..],             // trailing byte in count
            &[1, 5, b'a'][..],             // field extends past block end
            &[0x81, 0x00, 0][..],          // non-canonical field id
        ] {
            assert!(decode_outbound_fields(&wrap_block(bad)).is_err(), "{bad:?}");
        }

        // Member count cap (MAX_NOT_LEADER_MEMBERS) and address byte cap (MAX_NOT_LEADER_ADDRESS).
        let at_cap_members: Vec<(u16, String)> = (0..MAX_NOT_LEADER_MEMBERS as u16)
            .map(|n| (n, String::new()))
            .collect();
        let ok_members = refused(
            Refusal::not_leader(Some(0), "")
                .with_route(RefusalRoute::default().with_members(at_cap_members.clone())),
        );
        let mut buf = Vec::new();
        encode_outbound(&ok_members, &mut buf);
        assert_eq!(
            decode_outbound_fields(&Bytes::from(buf)).unwrap(),
            ok_members
        );

        let mut over_members = at_cap_members;
        over_members.push((MAX_NOT_LEADER_MEMBERS as u16, String::new()));
        let bad_members = refused(
            Refusal::not_leader(Some(0), "")
                .with_route(RefusalRoute::default().with_members(over_members)),
        );
        let mut buf = Vec::new();
        encode_outbound(&bad_members, &mut buf);
        assert!(decode_outbound_fields(&Bytes::from(buf)).is_err());

        let ok_addr = "a".repeat(MAX_NOT_LEADER_ADDRESS);
        let bad_addr = "a".repeat(MAX_NOT_LEADER_ADDRESS + 1);
        for (route, valid) in [
            (RefusalRoute::default().with_address(ok_addr.clone()), true),
            (
                RefusalRoute::default().with_address(bad_addr.clone()),
                false,
            ),
            (
                RefusalRoute::default().with_members(vec![(0, ok_addr)]),
                true,
            ),
            (
                RefusalRoute::default().with_members(vec![(0, bad_addr)]),
                false,
            ),
        ] {
            let msg = refused(Refusal::not_leader(Some(0), "").with_route(route));
            let mut enc = Vec::new();
            encode_outbound(&msg, &mut enc);
            assert_eq!(decode_outbound_fields(&Bytes::from(enc)).is_ok(), valid);
        }
    }

    #[test]
    fn a_moved_refusal_golden_bytes_and_downgrade_and_no_such_position_privacy() {
        let cases: &[(Option<PartitionId>, &[u8])] = &[
            (None, &[9, 3, 18, 0, 0, 0, 0, 2, b'm', b'v', 0]),
            (Some(0), &[9, 3, 18, 0, 0, 0, 0, 2, b'm', b'v', 1]),
            (Some(7), &[9, 3, 18, 0, 0, 0, 0, 2, b'm', b'v', 8]),
            (
                Some(u32::MAX),
                &[
                    9, 3, 18, 0, 0, 0, 0, 2, b'm', b'v', 0x80, 0x80, 0x80, 0x80, 0x10,
                ],
            ),
        ];
        for &(partition, expected) in cases {
            let o = refused(Refusal::moved(partition, "mv"));
            let mut buf = Vec::new();
            encode_outbound(&o, &mut buf);
            assert_eq!(buf, expected, "partition={partition:?}");
            assert_eq!(decode_outbound(&Bytes::from(buf.clone())).unwrap(), o);
            for cut in 0..buf.len() {
                assert!(decode_outbound(&Bytes::copy_from_slice(&buf[..cut])).is_err());
            }
            buf.push(0);
            assert!(decode_outbound(&Bytes::from(buf)).is_err());
        }

        // Partition u32::MAX + 2 overflows u32.
        let mut overflow = vec![9, 3, 18, 0, 0, 0, 0, 0];
        put_var(&mut overflow, u64::from(u32::MAX) + 2);
        assert!(decode_outbound(&Bytes::from(overflow)).is_err());

        // Without CAP_MOVED (and for older clients), Moved becomes Stopped (2)
        // preserving retry_after_ms and naming the partition in detail.
        let mut moved = Refusal::moved(Some(7), "key moved");
        moved.retry_after_ms = 250;
        let out = refused(moved);
        for downgraded in [
            without_moved(&out).unwrap(),
            for_older_client(&out).unwrap(),
        ] {
            let Reply::Refused(r) = downgraded.reply else {
                panic!("expected refusal");
            };
            assert_eq!(r.code, RefusalCode::Stopped);
            assert_eq!(r.retry_after_ms, 250);
            assert_eq!(r.partition, None);
            assert_eq!(r.detail, "Moved (partition 7): key moved");
        }
        assert_eq!(
            without_moved(&refused(Refusal::not_leader(Some(1), ""))),
            None
        );

        // no_such_position stays BadMessage (code 6) and reveals no partition.
        let nsp = refused(Refusal::no_such_position());
        let mut nsp_bytes = Vec::new();
        encode_outbound(&nsp, &mut nsp_bytes);
        assert_eq!(nsp_bytes[2], 6);
        let decoded = decode_outbound(&Bytes::from(nsp_bytes)).unwrap();
        let Reply::Refused(r) = decoded.reply else {
            panic!("expected refusal");
        };
        assert_eq!(r.code, RefusalCode::BadMessage);
        assert_eq!(r.partition, None);
        assert!(!r.detail.contains("partition"));
        assert!(!r.detail.chars().any(|c| c.is_ascii_digit()));
    }

    #[test]
    fn a_damaged_refusal_carries_where_the_damage_was_met() {
        let o = refused(Refusal::damaged(Lsn(17), "log corrupt at 17"));
        let mut buf = Vec::new();
        encode_outbound(&o, &mut buf);
        assert_eq!(buf[2], 16);
        assert_eq!(buf[buf.len() - 8..], 17u64.to_le_bytes());
        assert_eq!(decode_outbound(&Bytes::from(buf.clone())).unwrap(), o);
        for cut in 0..buf.len() {
            assert!(decode_outbound(&Bytes::copy_from_slice(&buf[..cut])).is_err());
        }
        buf.push(0);
        assert!(decode_outbound(&Bytes::from(buf)).is_err());
        // A client that reads only the codes of zero-rs 0.2 is sent
        // `Internal`, with the position in the detail, for a person to read.
        let older = for_older_client(&o).expect("zero-rs 0.2 does not read code 16");
        assert_eq!(
            older,
            refused(Refusal::new(
                RefusalCode::Internal,
                "Damaged (at 17): log corrupt at 17"
            ))
        );
    }

    #[test]
    fn a_refusal_code_this_version_does_not_know_is_decoded_as_unknown() {
        // As a newer server might send it, with a field this version does
        // not know after the detail.
        let buf = vec![9, 3, 99, 7, 0, 0, 0, 2, b'h', b'i', 1, 2, 3];
        let mut expected = Refusal::new(RefusalCode::Unknown, "hi");
        expected.retry_after_ms = 7;
        assert_eq!(
            decode_outbound(&Bytes::from(buf)).unwrap(),
            refused(expected)
        );
        // Code 0 is never a code.
        let buf = vec![9, 3, 0, 7, 0, 0, 0, 0];
        assert!(decode_outbound(&Bytes::from(buf)).is_err());
    }

    #[test]
    fn a_flag_of_the_class_that_may_be_skipped_is_skipped_with_what_it_brings() {
        for message in sample_messages() {
            let mut buf = Vec::new();
            encode_message(&message, &mut buf);
            for flag in [0x10u8, 0x20, 0x40, 0x80, 0xf0] {
                let mut later = buf.clone();
                later[1] |= flag;
                assert_eq!(
                    decode_message(&Bytes::from(later.clone())).unwrap(),
                    message
                );
                later.extend_from_slice(b"a field of a later version");
                assert_eq!(
                    decode_message(&Bytes::from(later.clone())).unwrap(),
                    message
                );
                assert_eq!(refusable_request(&later), None);
                // What comes before the payload is still read in full.
                later.truncate(buf.len() - 1);
                assert!(decode_message(&Bytes::from(later)).is_err());
            }
            // Without one, nothing may follow the payload.
            let mut trailing = buf.clone();
            trailing.push(0);
            assert!(decode_message(&Bytes::from(trailing)).is_err());
        }
    }

    #[test]
    fn a_message_of_a_kind_or_a_flag_this_version_does_not_know_gives_its_request_id() {
        for message in sample_messages() {
            let mut buf = Vec::new();
            encode_message(&message, &mut buf);
            assert_eq!(refusable_request(&buf), None, "{message:?}");
            {
                let mut critical = buf.clone();
                critical[1] |= 0x08u8;
                assert!(decode_message(&Bytes::from(critical.clone())).is_err());
                assert_eq!(refusable_request(&critical), Some(message.request));
            }
            for kind in [0u8, 6, 9, 0x80, 0xff] {
                let mut unknown = buf.clone();
                unknown[0] = kind;
                assert!(decode_message(&Bytes::from(unknown.clone())).is_err());
                assert_eq!(refusable_request(&unknown), Some(message.request));
                // Its request id has to be readable.
                let cut = &unknown[..2];
                assert_eq!(refusable_request(cut), None);
            }
        }
        assert_eq!(refusable_request(&[]), None);
        assert_eq!(refusable_request(&[9]), None);
        assert_eq!(refusable_request(&[9, 0, 0x80]), None);
        // A message of a known kind and flags that is broken in some other
        // way is not refusable: it breaks the protocol.
        assert_eq!(refusable_request(&[1, 0, 5]), None);
    }

    #[test]
    fn an_outbound_of_a_tag_this_version_does_not_know_gives_its_request_id() {
        for out in sample_outbounds() {
            let mut buf = Vec::new();
            encode_outbound(&out, &mut buf);
            assert_eq!(unknown_outbound(&buf), None, "{out:?}");
        }
        assert_eq!(unknown_outbound(&[0, 7]), Some((0, 7)));
        assert_eq!(unknown_outbound(&[19, 0x81, 1, 9, 9]), Some((19, 129)));
        assert_eq!(unknown_outbound(&[255, 3]), Some((255, 3)));
        assert_eq!(unknown_outbound(&[19]), None);
        assert_eq!(unknown_outbound(&[19, 0x80]), None);
        assert_eq!(unknown_outbound(&[]), None);
    }

    #[test]
    fn the_longest_message_within_limits_is_as_long_as_said() {
        for (name, key, credential, payload) in [
            (0, 0, 0, 0),
            (1, 127, 128, 16_383),
            (256, 1024, 8 * 1024, 1 << 20),
            (300, 5, 70_000, (1 << 21) + 1),
        ] {
            let mut message = Message::command(
                u64::MAX,
                "n".repeat(name),
                vec![b'k'; key],
                vec![b'p'; payload],
            )
            .with_idem(IdemKey(u128::MAX))
            .with_credential(vec![b'c'; credential]);
            message.after = Some(After::Mark(Box::new(
                Mark::index(pos(u32::MAX, u64::MAX), Fact::MAX_INDEX).with_run(Run {
                    kind: RunKind::ViewRelaxed,
                    id: u64::MAX,
                    floor: Lsn(u64::MAX),
                    hash: u64::MAX,
                }),
            )));
            message.after_incarnation = Some(u32::MAX);
            message.promise = Some(Promise::Replicated);
            let mut buf = Vec::new();
            encode_message_promised(&message, &mut buf);
            assert_eq!(
                buf.len(),
                max_message_len(name, key, credential, payload),
                "{name} {key} {credential} {payload}"
            );
            // Without promises, five bytes fewer.
            let mut plain = Vec::new();
            encode_message(&message, &mut plain);
            assert_eq!(plain.len() + 5, buf.len());
        }
        assert_eq!(
            max_message_len(usize::MAX, 1, 1, 1),
            usize::MAX,
            "it saturates"
        );
    }

    #[test]
    fn a_client_from_before_is_sent_overloaded_with_the_hint_in_place_of_unavailable() {
        let unavailable = Refusal::unavailable(750, "the token checks wait for partition 0");
        let older = for_older_client(&Outbound::new(4, Reply::Refused(unavailable.clone())))
            .expect("a client from before is sent something else");
        assert_eq!(older.request, 4);
        let Reply::Refused(refusal) = older.reply else {
            panic!("not a refusal: {older:?}");
        };
        assert_eq!(refusal.code, RefusalCode::Overloaded);
        assert_eq!(refusal.retry_after_ms, 750);
        assert_eq!(refusal.detail, unavailable.to_string());
        // On the wire it is code 1 with its hint, which that client reads.
        let mut bytes = Vec::new();
        encode_outbound(&Outbound::new(4, Reply::Refused(refusal)), &mut bytes);
        let back = decode_outbound(&Bytes::from(bytes)).unwrap();
        let Reply::Refused(back) = back.reply else {
            panic!("not a refusal");
        };
        assert_eq!(
            (back.code, back.retry_after_ms),
            (RefusalCode::Overloaded, 750)
        );
        // A client of this version is sent the code itself.
        assert_eq!(
            for_older_client(&Outbound::new(4, Reply::Refused(Refusal::overloaded(5)))),
            None
        );
    }

    #[test]
    fn mark_flag_and_tags_validate_and_strip_cleanly() {
        // HAS_MARK without HAS_AFTER is rejected.
        assert!(
            decode_message(&Bytes::from_static(&[Kind::Subscribe as u8, HAS_MARK, 1])).is_err()
        );
        // HAS_MARK on a non-subscribe is rejected.
        let mut bad_kind = Message::command(2, "n", "k", "p");
        bad_kind.after = Some(After::Mark(Box::new(Mark::index(pos(0, 1), 0))));
        let mut bytes = Vec::new();
        encode_message(&bad_kind, &mut bytes);
        assert!(decode_message(&Bytes::from(bytes.clone())).is_err());
        // Unknown run kind (5) is rejected.
        let sub = Message::subscribe(3, "k").with_after(Mark::index(pos(0, 1), 0));
        bytes.clear();
        encode_message(&sub, &mut bytes);
        // After kind(1) + flags(1) + req(1) + pos(12) + wire_fact(1) sits run kind.
        bytes[1 + 1 + 1 + 12 + 1] = 5;
        assert!(decode_message(&Bytes::from(bytes)).is_err());

        // Signal push encodes as tag 7 and decodes as UNTOLD (context-free).
        let signal = Outbound::new(
            7,
            Reply::Push {
                topic: Bytes::from_static(b"k"),
                place: Place::whole(pos(0, 3)),
                body: Bytes::from_static(b"s"),
            },
        );
        let mut out = Vec::new();
        encode_outbound(&signal, &mut out);
        assert_eq!(out[0], 7);
        let decoded = decode_outbound(&Bytes::from(out)).unwrap();
        assert_eq!(
            decoded.reply,
            Reply::Push {
                topic: Bytes::from_static(b"k"),
                place: Place::untold(pos(0, 3)),
                body: Bytes::from_static(b"s"),
            }
        );

        // Indexed push encodes as tag 12; without_marks drops it to tag 7.
        let indexed = Outbound {
            request: 8,
            reply: Reply::Push {
                topic: Bytes::from_static(b"k"),
                place: Place::index(pos(1, 5), 2),
                body: Bytes::from_static(b"b"),
            },
            promised: Some(Promised {
                incarnation: 2,
                durable_through: Lsn(5),
            }),
        };
        let mut wrapped = Vec::new();
        encode_promised(&indexed, &mut wrapped);
        assert_eq!(decode_outbound(&Bytes::from(wrapped)).unwrap(), indexed);
        let stripped = without_marks(&indexed).unwrap();
        assert_eq!(stripped.promised, indexed.promised);
        let mut sbytes = Vec::new();
        encode_outbound(&stripped, &mut sbytes);
        assert_eq!(sbytes[0], 7);

        // Subscribed with mark encodes as tag 13 and wraps under promises;
        // without_marks drops it to tag 5.
        let sub_out = Outbound {
            request: 9,
            reply: Reply::Subscribed {
                mark: Mark::index(pos(1, 5), 2).with_run(Run {
                    kind: RunKind::Strict,
                    id: 77,
                    floor: Lsn(4),
                    hash: 88,
                }),
            },
            promised: Some(Promised {
                incarnation: 1,
                durable_through: Lsn(4),
            }),
        };
        let mut sub_wrapped = Vec::new();
        encode_promised(&sub_out, &mut sub_wrapped);
        assert_eq!(decode_outbound(&Bytes::from(sub_wrapped)).unwrap(), sub_out);
        let sub_stripped = without_marks(&sub_out).unwrap();
        let mut ssbytes = Vec::new();
        encode_outbound(&sub_stripped, &mut ssbytes);
        assert_eq!(ssbytes[0], 5);
    }

    #[test]
    fn decode_message_head_handles_all_variants_and_truncations() {
        for m in sample_messages() {
            if m.kind == Kind::Unsubscribe {
                let mut buf = Vec::new();
                encode_message(&m, &mut buf);
                assert_eq!(decode_message_head(&buf, false), MessageHead::Skip);
                assert_eq!(decode_message_head(&buf, true), MessageHead::Skip);
                continue;
            }
            let mut buf = Vec::new();
            encode_message(&m, &mut buf);
            let mut expected = m.clone();
            expected.payload = Bytes::new();
            // Compute the exact byte offset right after `credential` (before `payload`).
            let payload_encoded_len = var_len(m.payload.len()) + m.payload.len();
            let head_end = buf.len() - payload_encoded_len;
            for cut in 0..head_end {
                assert_eq!(
                    decode_message_head(&buf[..cut], false),
                    MessageHead::NeedMore,
                    "kind={:?} cut={cut} head_end={head_end}",
                    m.kind
                );
            }
            assert_eq!(
                decode_message_head(&buf[..head_end], false),
                MessageHead::Ready(expected.clone())
            );
            assert_eq!(
                decode_message_head(&buf, false),
                MessageHead::Ready(expected)
            );
        }

        // Promised WaitDurable is skipped when promised=false and decoded when promised=true.
        let mut wd = Message::new(Kind::WaitDurable, 99);
        wd.key = Bytes::from_static(b"acct-1");
        wd.after = Some(After::Position(pos(2, 10)));
        wd.after_incarnation = Some(4);
        wd.credential = Bytes::from_static(b"tok");
        let mut buf = Vec::new();
        encode_message_promised(&wd, &mut buf);
        assert_eq!(decode_message_head(&buf, false), MessageHead::Skip);
        let MessageHead::Ready(got) = decode_message_head(&buf, true) else {
            panic!("expected Ready for promised WaitDurable");
        };
        assert_eq!(got.kind, Kind::WaitDurable);
        assert_eq!(got.request, 99);
        assert_eq!(got.key.as_ref(), b"acct-1");
        assert_eq!(got.credential.as_ref(), b"tok");
        assert!(got.payload.is_empty());

        // Unknown critical flag (bit 3) and non-UTF-8 name return Skip.
        assert_eq!(
            decode_message_head(&[Kind::Command as u8, 0x08, 1, 0, 0, 0], false),
            MessageHead::Skip
        );
        assert_eq!(
            decode_message_head(&[Kind::Command as u8, 0, 1, 1, 0xff, 0, 0], false),
            MessageHead::Skip
        );
        // Non-shortest varint returns Skip.
        assert_eq!(
            decode_message_head(&[Kind::Command as u8, 0, 0x87, 0x00, 0, 0, 0], false),
            MessageHead::Skip
        );
    }
}
