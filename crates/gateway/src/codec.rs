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
//!                  for code 13 (not leader) a var leader hint: 0 for none,
//!                  n + 1 for replica n; for code 14 (position lost) a var
//!                  incarnation and a u64 boundary; for code 15 (not caught
//!                  up) a var incarnation; for code 16 (damaged) a u64
//!                  position, where the damage was met; after a code this
//!                  version does not know, whatever that code defines, which
//!                  is skipped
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
//! ```
//!
//! Integers are little-endian; `var` is an unsigned LEB128 integer. The
//! principal, the tenant and the early-data mark are never read from the
//! wire: the gateway sets them.
//!
//! A decoder of zero-rs 0.2 fails on a refusal code it does not know, so
//! codes 13, 16 and 17 go only to a client that has said it reads them, and
//! any other is sent what [`for_older_client`] makes of them (D360).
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
//! that names a position (tags 1, 3, 5, 7, 8 and 17) comes wrapped in tag 14,
//! with the incarnation and the durable point it was sent with.
//! [`decode_message_promised`], [`refusable_request_promised`],
//! [`encode_message_promised`] and [`encode_promised`] read and write those
//! forms. [`decode_message`] reads neither bit, as a version that does not
//! know them, and refuses the kinds 6 and 7 as kinds it does not know, so a
//! message it reads is always [`Promise::Durable`]; [`encode_message`]
//! never sets them, and [`encode_outbound`] never wraps. [`decode_outbound`]
//! reads every form: a client is sent the wrapped one only if it asked.

use bytes::Bytes;
use zr_core::mark::{MAX_MARK_TAIL_LEN, encode_mark_tail};
use zr_core::record::{VarRefusal, get_var, put_var, read_var};
use zr_core::{
    BlobRef, CodecError, Fact, IdemKey, Lsn, Mark, Place, Position, Promise, Refusal, RefusalCode,
    Run, RunKind,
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

/// Whether this version reads an outbound of tag `tag`.
fn known_tag(tag: u8) -> bool {
    matches!(tag, 1..=SUBSCRIBED_MARK | PROMISED..=WITHHELD)
}

/// Whether a reply of tag `tag` names a position, so that it comes wrapped
/// where promises are read.
fn names_position(tag: u8) -> bool {
    matches!(
        tag,
        1 | 3 | 5 | 7 | 8 | PUSH_MARK | SUBSCRIBED_MARK | WITHHELD
    )
}

/// Whether a kind is sent only where promises are read.
fn needs_promises(kind: Kind) -> bool {
    matches!(kind, Kind::WaitDurable | Kind::Boundaries)
}

/// How many bytes `n` takes as an unsigned LEB128 integer.
fn var_len(n: usize) -> usize {
    let bits = usize::BITS - n.leading_zeros();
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
/// A refusal with code 13, `NotLeader`, which such a client cannot decode,
/// becomes one with code 2, `Stopped`: the one code it reads that, like
/// `NotLeader`, leaves the outcome of a command that was waiting unknown.
/// Its detail says what happened and names the primary, for a person to
/// read (D360). One with code 16, `Damaged`, which ends a subscription and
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
        RefusalCode::Damaged => RefusalCode::Internal,
        RefusalCode::Unavailable => {
            return Some(Outbound::new(
                outbound.request,
                Reply::Refused(Refusal {
                    retry_after_ms: refusal.retry_after_ms,
                    ..Refusal::new(RefusalCode::Overloaded, refusal.to_string())
                }),
            ));
        }
        _ => return None,
    };
    Some(Outbound::new(
        outbound.request,
        Reply::Refused(Refusal::new(older, refusal.to_string())),
    ))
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
    }
}

/// Appends the encoding of an outbound to `out`, as a peer that does not
/// read promises takes it: never wrapped. `promised` is not written.
pub fn encode_outbound(o: &Outbound, out: &mut Vec<u8>) {
    out.push(tag_of(&o.reply));
    put_var(out, o.request);
    put_reply(&o.reply, out);
}

/// Appends the encoding of an outbound to `out` where promises are read: a
/// reply that names a position is wrapped in tag 14 with `promised`, or, if
/// that is `None`, with incarnation 0 and the reply's own position as the
/// durable point. Any other reply is written as [`encode_outbound`] writes
/// it.
pub fn encode_promised(o: &Outbound, out: &mut Vec<u8>) {
    let Some(position) = o.reply.position() else {
        return encode_outbound(o, out);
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
    put_reply(&o.reply, out);
}

/// Appends the fields of a reply that follow its request id.
fn put_reply(reply: &Reply, out: &mut Vec<u8>) {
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
            put_bytes(out, r.detail.as_bytes());
            // Only the codes that came after zero-rs 0.2 have fields more,
            // so the other codes keep the bytes they had (D302).
            match r.code {
                RefusalCode::NotLeader => put_var(out, r.leader.map_or(0, |n| u64::from(n) + 1)),
                RefusalCode::PositionLost => {
                    put_var(out, u64::from(r.incarnation.unwrap_or(0)));
                    out.extend_from_slice(&r.boundary.unwrap_or(Lsn::ZERO).0.to_le_bytes());
                }
                RefusalCode::NotCaughtUp => put_var(out, u64::from(r.incarnation.unwrap_or(0))),
                RefusalCode::Damaged => {
                    out.extend_from_slice(&r.boundary.unwrap_or(Lsn::ZERO).0.to_le_bytes())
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
        let (v, used) = read_var(&self.src[self.at..]).map_err(|why| match why {
            VarRefusal::EndsFirst => Self::short(),
            VarRefusal::NotShortest => {
                CodecError::new("message holds an integer not in its shortest form")
            }
            VarRefusal::Past64 => CodecError::new("message holds an integer past 64 bits"),
        })?;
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
    })
}

/// Decodes an outbound, in any of its forms. The fields of the result share
/// `src`'s memory. A reply wrapped in tag 14 is decoded with `promised`
/// set; any other with `promised` `None`.
pub fn decode_outbound(src: &Bytes) -> Result<Outbound, CodecError> {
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
            let (mut leader, mut incarnation, mut boundary) = (None, None, None);
            match code {
                RefusalCode::NotLeader => {
                    leader = match r.var()? {
                        0 => None,
                        n => Some(
                            u16::try_from(n - 1)
                                .map_err(|_| CodecError::new("leader hint out of range"))?,
                        ),
                    }
                }
                RefusalCode::PositionLost => {
                    incarnation = Some(r.incarnation()?);
                    boundary = Some(Lsn(r.u64()?));
                }
                RefusalCode::NotCaughtUp => incarnation = Some(r.incarnation()?),
                RefusalCode::Damaged => boundary = Some(Lsn(r.u64()?)),
                RefusalCode::Unknown => {
                    // A code from a newer peer may carry fields this version
                    // cannot read. The refusal is still a refusal (D303).
                    r.at = r.src.len();
                }
                _ => {}
            }
            Reply::Refused(Refusal {
                code,
                retry_after_ms,
                detail,
                leader,
                incarnation,
                boundary,
            })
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
            Reply::Refused(Refusal {
                code: RefusalCode::Overloaded,
                retry_after_ms: 25,
                detail: "full".into(),
                leader: None,
                incarnation: None,
                boundary: None,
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
        let mut buf = Vec::new();
        encode_message(&m, &mut buf);
        let got = decode_message(&Bytes::from(buf)).unwrap();
        assert!(got.principal.is_empty() && got.tenant.is_empty() && !got.early);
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
        encode_outbound(
            &refused(Refusal {
                code: RefusalCode::Stopped,
                retry_after_ms: 0x0102_0304,
                detail: "ab".into(),
                leader: None,
                incarnation: None,
                boundary: None,
            }),
            &mut buf,
        );
        assert_eq!(buf, [9, 3, 2, 4, 3, 2, 1, 2, b'a', b'b']);
        // A hint, an incarnation or a boundary on any other code does not
        // reach the wire.
        let mut other = Vec::new();
        encode_outbound(
            &refused(Refusal {
                code: RefusalCode::Stopped,
                retry_after_ms: 0x0102_0304,
                detail: "ab".into(),
                leader: Some(1),
                incarnation: Some(2),
                boundary: Some(Lsn(3)),
            }),
            &mut other,
        );
        assert_eq!(other, buf);
    }

    #[test]
    fn a_not_leader_refusal_carries_its_hint() {
        for leader in [None, Some(0), Some(2), Some(u16::MAX)] {
            let o = refused(Refusal::not_leader(leader, "view change"));
            let mut buf = Vec::new();
            encode_outbound(&o, &mut buf);
            assert_eq!(buf[2], 13);
            assert_eq!(decode_outbound(&Bytes::from(buf.clone())).unwrap(), o);
            for cut in 0..buf.len() {
                assert!(decode_outbound(&Bytes::copy_from_slice(&buf[..cut])).is_err());
            }
            buf.push(0);
            assert!(decode_outbound(&Bytes::from(buf)).is_err());
        }
        let mut buf = vec![9, 3, 13, 0, 0, 0, 0, 0];
        put_var(&mut buf, u64::from(u16::MAX) + 2);
        assert!(decode_outbound(&Bytes::from(buf)).is_err());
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
        assert_eq!(
            decode_outbound(&Bytes::from(buf)).unwrap(),
            refused(Refusal {
                code: RefusalCode::Unknown,
                retry_after_ms: 7,
                detail: "hi".into(),
                leader: None,
                incarnation: None,
                boundary: None,
            })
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
            for flag in [0x08u8] {
                let mut critical = buf.clone();
                critical[1] |= flag;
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
        assert_eq!(unknown_outbound(&[18, 0x81, 1, 9, 9]), Some((18, 129)));
        assert_eq!(unknown_outbound(&[255, 3]), Some((255, 3)));
        assert_eq!(unknown_outbound(&[18]), None);
        assert_eq!(unknown_outbound(&[18, 0x80]), None);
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
}
