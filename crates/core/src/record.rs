//! The layout of one log record's payload.
//!
//! A record is what one accepted command leaves in the log: its facts, the
//! reply the caller got, and the bookkeeping the engine needs to rebuild its
//! idempotency table and timers on replay. The log holds facts, not commands.
//!
//! ```text
//! u8   version (1 or 2)
//! u8   flags: bit 0 idempotency key present, bit 1 timer id present;
//!      bit 2 is the group record's, bit 3 the system record's, and bit 4
//!      the incarnation record's, below; bits 5 to 7 are zero
//! u64  timestamp, nanoseconds since the Unix epoch
//! u128 idempotency key            (if flag bit 0)
//! var  scope length, scope bytes  (version 2 only)
//! u64  id of the timer that fired (if flag bit 1)
//! var  key length, key bytes
//! var  reply length, reply bytes
//! var4 fact count, then for each fact: var4 length, bytes
//! ```
//!
//! Integers are little-endian. `var` is an unsigned LEB128 integer in its
//! shortest form, the only form [`get_var`] takes. `var4` is an unsigned
//! LEB128 integer below 2^28 in exactly four bytes, the first three with the
//! continuation bit, so that the writer can fill it in after what it counts;
//! every record of this format has its fact count and fact lengths in that
//! form, and no other form of them is read.
//!
//! The scope of an idempotency key says whose command it was: the engine
//! writes there the tenant and the principal of the caller, and a repeat of
//! the command is answered from memory only for a caller of the same scope.
//! A record of version 2 is one with an idempotency key and its scope, and
//! always has flag bit 0. Every other record is of version 1, as every
//! record was before keys had scopes; the command of a record of version 1
//! with an idempotency key answers a repeat from any caller.
//!
//! # The group record
//!
//! One kind of record is the system's own, and no command leaves it: a
//! group record, which carries a change of the members of the partition's
//! replication group. Its body is read by the replication and by nothing
//! else.
//!
//! ```text
//! u8   version (1)
//! u8   flags: bit 2 and no other
//! u64  timestamp, nanoseconds since the Unix epoch
//! u16  length of the body, 1 to 6,036
//! ...  the body, exactly that many bytes; nothing follows it
//! ```
//!
//! [`put_group_record`] writes it, and [`RecordWriter`] cannot: a record it
//! finishes has the flags it was begun with, whatever the encoders of its
//! facts wrote. A reader refuses bit 2 beside another flag or in a record
//! of version 2, and every flag above bit 4 (bits 5 to 7), which no record
//! has; the five defined flag bits are `0..=4` (`HAS_IDEM`, `HAS_TIMER`,
//! `GROUP`, `SYSTEM`, and [`RECORD_FLAG_INCARNATION`]).
//!
//! # The system record
//!
//! The other kind of record that is the system's own, and that no command
//! leaves, is a system record: entries the system keeps beside a
//! partition's state, such as the ids of revoked credentials, each with the
//! time it ends. The engine holds them by kind and key, and knows nothing
//! of what a kind means; whoever wrote them reads them back.
//!
//! ```text
//! u8   version (1)
//! u8   flags: bit 3 and no other
//! u64  timestamp, nanoseconds since the Unix epoch
//! u16  length of the body, 11 to 4,096
//! u8   kind, 1 to 255
//! ...  one or more entries, to the end of the body, each:
//!      u8   key length, 1 to 64
//!      ...  the key
//!      u64  end, nanoseconds since the Unix epoch; 0 removes the key
//! ```
//!
//! [`put_system_record`] writes it, and [`RecordWriter`] cannot. A reader
//! refuses bit 3 beside another flag or in a record of version 2, and a
//! body that is not exactly a kind and whole entries. To everything that
//! follows the log it is, as a group record is, a record with its time, an
//! empty key, an empty reply and no facts.
//!
//! # The incarnation record
//!
//! An incarnation record closes one incarnation of a replicated partition's
//! log at a kept boundary and opens the next when a view change waives the
//! memory-holder quorum. Only the view-change collector places it, alone in
//! a batch carrying batch header flag bit 1.
//!
//! ```text
//! u8   version (1)
//! u8   flags: bit 4 and no other
//! u64  timestamp, nanoseconds since the Unix epoch (last record's time at boundary)
//! u16  length of the body, always 28
//! u32  incarnation (new incarnation number, >= 1)
//! u64  boundary (last kept position H_i of incarnation - 1)
//! u64  hash (chain hash of the log at boundary; 0 when boundary is 0)
//! u64  decided_at (milliseconds since the Unix epoch)
//! ```
//!
//! [`put_incarnation_record`] writes it, and [`RecordWriter`] cannot. A
//! reader refuses bit 4 beside another flag, in a record of version 2, with
//! a length other than 28, with `incarnation == 0`, with `boundary == 0`
//! and `hash != 0`, or with trailing bytes.

use crate::error::CodecError;
use crate::ids::{IdemKey, Lsn, Timestamp};

/// The version of a record with no scope.
const VERSION: u8 = 1;
/// The version of a record with an idempotency key and its scope.
const SCOPED: u8 = 2;
const HAS_IDEM: u8 = 1;
const HAS_TIMER: u8 = 2;
/// The flag of a group record. No other flag goes with it.
const GROUP: u8 = 4;

/// The flag of a system record (bit 3). No other flag goes with it.
pub const RECORD_FLAG_SYSTEM: u8 = 1 << 3;
const SYSTEM: u8 = RECORD_FLAG_SYSTEM;

/// Reserved system record kind carrying cluster-wide monotonic epoch-gated
/// read-only write fence transitions (`mode = 1` fenced, `mode = 0` unfenced).
pub const SYSTEM_KIND_READ_ONLY_FENCE: u8 = 254;

/// Exact key length in bytes of a [`SYSTEM_KIND_READ_ONLY_FENCE`] system record
/// entry: 1-byte mode (`1` fenced, `0` unfenced) + 8-byte little-endian epoch.
pub const READ_ONLY_FENCE_KEY_LEN: usize = 9;

/// Encodes `(fenced, epoch)` into the 9-byte key stored under
/// [`SYSTEM_KIND_READ_ONLY_FENCE`].
#[inline]
pub fn encode_read_only_fence_key(fenced: bool, epoch: u64) -> [u8; READ_ONLY_FENCE_KEY_LEN] {
    let mut key = [0u8; READ_ONLY_FENCE_KEY_LEN];
    key[0] = u8::from(fenced);
    key[1..9].copy_from_slice(&epoch.to_le_bytes());
    key
}

/// Decodes a 9-byte [`SYSTEM_KIND_READ_ONLY_FENCE`] key into `(fenced, epoch)`,
/// returning `None` if `key` has another length or an invalid mode byte.
#[inline]
pub fn decode_read_only_fence_key(key: &[u8]) -> Option<(bool, u64)> {
    let &[mode, e0, e1, e2, e3, e4, e5, e6, e7] = key.first_chunk::<READ_ONLY_FENCE_KEY_LEN>()?;
    if key.len() != READ_ONLY_FENCE_KEY_LEN || mode > 1 {
        return None;
    }
    Some((
        mode == 1,
        u64::from_le_bytes([e0, e1, e2, e3, e4, e5, e6, e7]),
    ))
}

/// The flag of an incarnation record (bit 4). No other flag goes with it.
pub const RECORD_FLAG_INCARNATION: u8 = 1 << 4;

/// The exact body length in bytes of an incarnation record:
/// `u32` incarnation + `u64` boundary + `u64` chain hash + `u64` decided_at.
pub const INCARNATION_BODY_LEN: usize = 28;

/// The exact encoded length in bytes of an incarnation record (`12`-byte
/// header plus `28`-byte body).
pub const INCARNATION_RECORD_LEN: usize = GROUP_HEAD + INCARNATION_BODY_LEN;

/// The bytes of a group record before its body: the version, the flags,
/// the timestamp and the body's length. A system record's are the same.
const GROUP_HEAD: usize = 12;

/// The most bytes the body of a group record may have: a list of fifteen
/// members, each with three addresses of the greatest length.
pub const GROUP_BODY_MAX: usize = 6_036;

/// The most bytes a group record may have. A log that is to take a change
/// of its group's members takes a batch of one record this long, which is
/// four bytes more as [`Records::framed_len`](crate::Records::framed_len)
/// counts it.
pub const GROUP_RECORD_MAX: usize = GROUP_HEAD + GROUP_BODY_MAX;

/// The most bytes the body of a system record may have: its kind and its
/// entries.
pub const SYSTEM_BODY_MAX: usize = 4_096;

/// The most bytes the key of an entry of a system record may have.
pub const SYSTEM_KEY_MAX: usize = 64;

/// The most bytes a system record may have.
pub const SYSTEM_RECORD_MAX: usize = GROUP_HEAD + SYSTEM_BODY_MAX;

/// The fewest bytes the body of a system record has: its kind and one entry
/// with a key of one byte.
const SYSTEM_BODY_MIN: usize = 1 + 1 + 1 + 8;

/// Appends `v` as an unsigned LEB128 integer.
#[inline]
pub fn put_var(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Reads an unsigned LEB128 integer from the front of `input`, returning the
/// value and the number of bytes used.
///
/// Only the shortest form of a value is taken, the one [`put_var`] writes: a
/// last byte of zero after the first, which adds nothing to the value, is
/// refused, and so is a tenth byte with any bit past the 64th. So each value
/// has one encoding, and two readers cannot disagree about one message.
#[inline]
pub fn get_var(input: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for (i, &b) in input.iter().enumerate().take(10) {
        if i == 9 && b > 1 {
            // The tenth byte holds bit 63 alone, and ends the integer.
            return None;
        }
        v |= u64::from(b & 0x7f) << (7 * i);
        if b & 0x80 == 0 {
            return (b != 0 || i == 0).then_some((v, i + 1));
        }
    }
    None
}

/// Why [`read_var`] refused the front of its input. Every reader of the
/// `var` form, the log's and the wire's, refuses for these reasons and no
/// others, so each can say which. They are every way the form can be
/// refused, so the set is closed: a reader matches it without a wildcard,
/// and a reason added would be a change each reader has to take up.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum VarRefusal {
    /// The input ends before the integer does.
    EndsFirst,
    /// The integer is in a longer form than its shortest: its last byte,
    /// after the first, is zero.
    NotShortest,
    /// The integer is past 64 bits: its tenth byte is above one, or does
    /// not end it.
    Past64,
}

/// Reads an unsigned LEB128 integer from the front of `input` as
/// [`get_var`] does, the value and the number of bytes used, and when it
/// refuses says why.
#[inline]
pub fn read_var(input: &[u8]) -> Result<(u64, usize), VarRefusal> {
    get_var(input).ok_or_else(|| var_refusal(input))
}

/// Why [`get_var`] refused the front of `input`.
#[cold]
fn var_refusal(input: &[u8]) -> VarRefusal {
    match input.iter().take(10).position(|b| b & 0x80 == 0) {
        None if input.len() < 10 => VarRefusal::EndsFirst,
        // A last byte of zero after the first.
        Some(i) if i < 9 || input[9] == 0 => VarRefusal::NotShortest,
        // A tenth byte above one, or ten bytes that each say more
        // follows.
        _ => VarRefusal::Past64,
    }
}

/// Reads a fact count or a fact length in the one form [`RecordWriter`]
/// writes them: four bytes, the first three with the continuation bit and
/// the last without. Any other form is refused.
fn get_var4(input: &[u8]) -> Option<u32> {
    let &[a, b, c, d] = input.first_chunk::<4>()?;
    if (a & b & c & 0x80) == 0 || (d & 0x80) != 0 {
        return None;
    }
    Some(
        u32::from(a & 0x7f)
            | (u32::from(b & 0x7f) << 7)
            | (u32::from(c & 0x7f) << 14)
            | (u32::from(d) << 21),
    )
}

/// Writes one record payload.
///
/// Call [`RecordWriter::begin`], then [`RecordWriter::fact`] once per fact,
/// then [`RecordWriter::finish`].
pub struct RecordWriter<'a> {
    out: &'a mut Vec<u8>,
    /// Where the record begins in `out`.
    start: usize,
    /// The version and the flags the record was begun with.
    head: [u8; 2],
    count_at: usize,
    facts: usize,
}

impl<'a> RecordWriter<'a> {
    /// Starts a record at the end of `out`. It is of version 1: a command
    /// rebuilt from it with an idempotency key answers a repeat from any
    /// caller.
    pub fn begin(
        out: &'a mut Vec<u8>,
        at: Timestamp,
        idem: Option<IdemKey>,
        timer: Option<u64>,
        key: &[u8],
        reply: &[u8],
    ) -> RecordWriter<'a> {
        RecordWriter::start(out, at, idem.map(|k| (k, None)), timer, key, reply)
    }

    /// Starts a record at the end of `out` whose idempotency key, if it has
    /// one, is remembered for its scope alone: the key and its scope are
    /// written into a record of version 2. Without an idempotency key the
    /// record is of version 1, the same bytes as [`RecordWriter::begin`]
    /// writes.
    pub fn begin_scoped(
        out: &'a mut Vec<u8>,
        at: Timestamp,
        idem: Option<(IdemKey, &[u8])>,
        timer: Option<u64>,
        key: &[u8],
        reply: &[u8],
    ) -> RecordWriter<'a> {
        let idem = idem.map(|(k, scope)| (k, Some(scope)));
        RecordWriter::start(out, at, idem, timer, key, reply)
    }

    /// Starts a record of version 2 if there is an idempotency key with a
    /// scope, and of version 1 otherwise.
    fn start(
        out: &'a mut Vec<u8>,
        at: Timestamp,
        idem: Option<(IdemKey, Option<&[u8]>)>,
        timer: Option<u64>,
        key: &[u8],
        reply: &[u8],
    ) -> RecordWriter<'a> {
        let mut flags = 0u8;
        if idem.is_some() {
            flags |= HAS_IDEM;
        }
        if timer.is_some() {
            flags |= HAS_TIMER;
        }
        let scoped = matches!(idem, Some((_, Some(_))));
        let start = out.len();
        let head = [if scoped { SCOPED } else { VERSION }, flags];
        out.extend_from_slice(&head);
        out.extend_from_slice(&at.0.to_le_bytes());
        if let Some((k, scope)) = idem {
            out.extend_from_slice(&k.0.to_le_bytes());
            if let Some(scope) = scope {
                put_var(out, scope.len() as u64);
                out.extend_from_slice(scope);
            }
        }
        if let Some(t) = timer {
            out.extend_from_slice(&t.to_le_bytes());
        }
        put_var(out, key.len() as u64);
        out.extend_from_slice(key);
        put_var(out, reply.len() as u64);
        out.extend_from_slice(reply);
        // The fact count is fixed at four bytes so it can be patched at the end.
        let count_at = out.len();
        out.extend_from_slice(&[0x80, 0x80, 0x80, 0x00]);
        RecordWriter {
            out,
            start,
            head,
            count_at,
            facts: 0,
        }
    }

    /// Appends one fact, written by `fill`.
    ///
    /// A fact of 2^28 bytes or more has a length that its four bytes cannot
    /// hold. It is written all the same, with a length that no reader takes,
    /// so the record never reads back with a length cut short; such a record
    /// is longer than any the engine stores, and the engine refuses it.
    ///
    /// `fill` is to append the fact. One that takes away bytes written
    /// before the fact does not panic the writer either: what it cut is lost,
    /// the record is made up with zeros to where the fact began, and the
    /// fact gets a length that no reader takes. The writer cannot tell its
    /// caller. The engine checks in its `fill` that `out` is no shorter after
    /// the fact and that the four bytes just before the fact are unchanged,
    /// which catches every cut below where the fact began but not a cut that
    /// writes those four bytes back, nor a change made in place to bytes
    /// before them.
    pub fn fact(&mut self, fill: impl FnOnce(&mut Vec<u8>)) {
        // Reserve a fixed four-byte length, then patch it.
        let len_at = self.out.len();
        self.out.extend_from_slice(&[0x80, 0x80, 0x80, 0x00]);
        let start = self.out.len();
        fill(self.out);
        let len = match self.out.len().checked_sub(start) {
            Some(len) => len,
            None => {
                self.out.resize(start, 0);
                usize::MAX
            }
        };
        patch_var4(&mut self.out[len_at..start], len);
        self.facts += 1;
    }

    /// Completes the record and returns the number of facts in it, or
    /// `u32::MAX` if there are more. A count of 2^28 or more is written, as a
    /// fact length too large for its four bytes is, in a form no reader
    /// takes.
    ///
    /// The version and the flags are written once more, as the record was
    /// begun with them. A `fill` is handed the whole record, and one that
    /// wrote over its first bytes could otherwise make the record read as a
    /// group record, the system's own, with its facts gone from every
    /// reader. So no record this writer finishes has a flag that its
    /// beginning did not set.
    pub fn finish(self) -> u32 {
        patch_var4(&mut self.out[self.count_at..self.count_at + 4], self.facts);
        self.out[self.start..self.start + 2].copy_from_slice(&self.head);
        u32::try_from(self.facts).unwrap_or(u32::MAX)
    }
}

/// Appends a group record to `out`: the time `at` and `body`, the bytes of
/// a change of the members of the partition's replication group as the
/// replication wrote them. It is the one writer of that kind of record.
///
/// Fails, with nothing written, if `body` is empty or longer than
/// [`GROUP_BODY_MAX`].
pub fn put_group_record(out: &mut Vec<u8>, at: Timestamp, body: &[u8]) -> Result<(), CodecError> {
    let len = group_body_len(body.len())?;
    out.reserve(GROUP_HEAD + body.len());
    out.extend_from_slice(&[VERSION, GROUP]);
    out.extend_from_slice(&at.0.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(body);
    Ok(())
}

/// The length of a group record's body as the record holds it, or why a
/// body of `len` bytes is none.
fn group_body_len(len: usize) -> Result<u16, CodecError> {
    match u16::try_from(len) {
        Ok(short) if (1..=GROUP_BODY_MAX).contains(&len) => Ok(short),
        _ => Err(CodecError::new(format!(
            "a group record with a body of {len} bytes, where it has from 1 to {GROUP_BODY_MAX}"
        ))),
    }
}

/// Appends a system record to `out`: the time `at`, the kind `kind` and
/// `entries`, each a key and the time it ends, where a time of zero removes
/// the key. It is the one writer of that kind of record.
///
/// Fails, with nothing written, if `kind` is zero, `entries` is empty, a
/// key is empty or longer than [`SYSTEM_KEY_MAX`], or the body would be
/// longer than [`SYSTEM_BODY_MAX`].
pub fn put_system_record(
    out: &mut Vec<u8>,
    at: Timestamp,
    kind: u8,
    entries: &[(&[u8], Timestamp)],
) -> Result<(), CodecError> {
    if kind == 0 {
        return Err(CodecError::new("a system record of kind 0"));
    }
    if entries.is_empty() {
        return Err(CodecError::new("a system record with no entry"));
    }
    let mut len = 1usize;
    for (key, _) in entries {
        system_key_len(key.len())?;
        len += 1 + key.len() + 8;
    }
    let short = system_body_len(len)?;
    out.reserve(GROUP_HEAD + len);
    out.extend_from_slice(&[VERSION, SYSTEM]);
    out.extend_from_slice(&at.0.to_le_bytes());
    out.extend_from_slice(&short.to_le_bytes());
    out.push(kind);
    for (key, end) in entries {
        out.push(key.len() as u8);
        out.extend_from_slice(key);
        out.extend_from_slice(&end.0.to_le_bytes());
    }
    Ok(())
}

/// The length of a system record's body as the record holds it, or why a
/// body of `len` bytes is none.
fn system_body_len(len: usize) -> Result<u16, CodecError> {
    match u16::try_from(len) {
        Ok(short) if (SYSTEM_BODY_MIN..=SYSTEM_BODY_MAX).contains(&len) => Ok(short),
        _ => Err(CodecError::new(format!(
            "a system record with a body of {len} bytes, where it has from {SYSTEM_BODY_MIN} to {SYSTEM_BODY_MAX}"
        ))),
    }
}

/// Why a key of `len` bytes is not one of a system record's entries.
fn system_key_len(len: usize) -> Result<(), CodecError> {
    if (1..=SYSTEM_KEY_MAX).contains(&len) {
        Ok(())
    } else {
        Err(CodecError::new(format!(
            "an entry of a system record with a key of {len} bytes, where it has from 1 to {SYSTEM_KEY_MAX}"
        )))
    }
}

/// Decoded body of an incarnation record (`version == 1`, flag bit 4 alone,
/// fixed 28-byte payload).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct IncarnationBody {
    /// The newly opened incarnation number (`ended + 1`, always at least `1`).
    pub incarnation: u32,
    /// The last kept position `H_i` of the closed incarnation (`incarnation - 1`).
    pub boundary: Lsn,
    /// The chain hash of the log at `boundary` (`0` when `boundary` is `0`).
    pub hash: u64,
    /// Wall-clock decision time `T` in milliseconds since the Unix epoch.
    pub decided_at: u64,
}

impl IncarnationBody {
    /// Parses a fixed 28-byte incarnation record body.
    pub fn parse(body: &[u8]) -> Result<IncarnationBody, CodecError> {
        if body.len() < INCARNATION_BODY_LEN {
            return Err(truncated());
        }
        if body.len() > INCARNATION_BODY_LEN {
            return Err(CodecError::new("trailing bytes in incarnation record body"));
        }
        let incarnation = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
        let boundary = Lsn(u64::from_le_bytes([
            body[4], body[5], body[6], body[7], body[8], body[9], body[10], body[11],
        ]));
        let hash = u64::from_le_bytes([
            body[12], body[13], body[14], body[15], body[16], body[17], body[18], body[19],
        ]);
        let decided_at = u64::from_le_bytes([
            body[20], body[21], body[22], body[23], body[24], body[25], body[26], body[27],
        ]);
        let parsed = IncarnationBody {
            incarnation,
            boundary,
            hash,
            decided_at,
        };
        parsed.validate()?;
        Ok(parsed)
    }

    fn validate(self) -> Result<(), CodecError> {
        if self.incarnation == 0 {
            return Err(CodecError::new("an incarnation record with incarnation 0"));
        }
        if self.boundary == Lsn::ZERO && self.hash != 0 {
            return Err(CodecError::new(
                "an incarnation record at boundary 0 with a non-zero chain hash",
            ));
        }
        Ok(())
    }
}

/// Appends an incarnation record to `out`: the time `at` and fixed 28-byte
/// `body`. It is the one writer of that kind of record.
///
/// Fails, with nothing written, if `body.incarnation == 0` or if
/// `body.boundary == Lsn::ZERO` with `body.hash != 0`.
pub fn put_incarnation_record(
    out: &mut Vec<u8>,
    at: Timestamp,
    body: IncarnationBody,
) -> Result<(), CodecError> {
    body.validate()?;
    out.reserve(INCARNATION_RECORD_LEN);
    out.extend_from_slice(&[VERSION, RECORD_FLAG_INCARNATION]);
    out.extend_from_slice(&at.0.to_le_bytes());
    out.extend_from_slice(&(INCARNATION_BODY_LEN as u16).to_le_bytes());
    out.extend_from_slice(&body.incarnation.to_le_bytes());
    out.extend_from_slice(&body.boundary.0.to_le_bytes());
    out.extend_from_slice(&body.hash.to_le_bytes());
    out.extend_from_slice(&body.decided_at.to_le_bytes());
    Ok(())
}

/// The body of a system record, read: its kind and its entries, each a key
/// and the time it ends. It borrows from the record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SystemBody<'a> {
    kind: u8,
    /// The entries, as the record holds them; whole, as parsing checked.
    entries: &'a [u8],
    count: usize,
}

impl<'a> SystemBody<'a> {
    /// Reads a body: a kind of 1 to 255 and one or more whole entries,
    /// each a key of 1 to [`SYSTEM_KEY_MAX`] bytes and its end, with
    /// nothing after the last.
    fn parse(body: &'a [u8]) -> Result<SystemBody<'a>, CodecError> {
        let (&kind, entries) = body.split_first().ok_or_else(truncated)?;
        if kind == 0 {
            return Err(CodecError::new("a system record of kind 0"));
        }
        let mut p = entries;
        let mut count = 0;
        while let Some((&len, rest)) = p.split_first() {
            let len = usize::from(len);
            system_key_len(len)?;
            if rest.len() < len + 8 {
                return Err(truncated());
            }
            p = &rest[len + 8..];
            count += 1;
        }
        if count == 0 {
            return Err(CodecError::new("a system record with no entry"));
        }
        Ok(SystemBody {
            kind,
            entries,
            count,
        })
    }

    /// The kind of the entries, which says what they are to whoever wrote
    /// them. Never zero.
    pub fn kind(&self) -> u8 {
        self.kind
    }

    /// The number of entries: at least one.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Always false: a system record has at least one entry.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The entries in the order written: each key, and the time it ends,
    /// zero for a key the entry removes.
    pub fn entries(&self) -> impl Iterator<Item = (&'a [u8], Timestamp)> + use<'a> {
        let mut p = self.entries;
        (0..self.count).map(move |_| {
            let len = usize::from(p[0]);
            let key = &p[1..1 + len];
            let end = u64::from_le_bytes(p[1 + len..9 + len].try_into().expect("checked in parse"));
            p = &p[9 + len..];
            (key, Timestamp(end))
        })
    }
}

/// Writes `v` as a four-byte LEB128 integer, the one form of a `var4`. A
/// value of 2^28 or more does not fit: its slot gets four bytes that all
/// have the continuation bit, which no reader takes.
fn patch_var4(slot: &mut [u8], v: usize) {
    let Some(v) = u32::try_from(v).ok().filter(|v| *v < 1 << 28) else {
        slot.copy_from_slice(&[0x80; 4]);
        return;
    };
    slot[0] = (v as u8) | 0x80;
    slot[1] = ((v >> 7) as u8) | 0x80;
    slot[2] = ((v >> 14) as u8) | 0x80;
    slot[3] = (v >> 21) as u8;
}

/// A decoded view of one record payload. It borrows from the payload.
///
/// A record with an empty key and no facts may be the system's own: a group
/// record, which carries a change of the members of the partition's
/// replication group and has [`RecordView::body`], a system record, which
/// carries entries the system keeps and has [`RecordView::system`], or an
/// incarnation record, which carries an incarnation transition and has
/// [`RecordView::incarnation`]. To everything that
/// follows the log it is a record as any other, with its time, an empty
/// key, an empty reply and no facts. It is at its position like every
/// record, so whoever reads the log passes over nothing: it moves a
/// follower's position, and a sink is given it as it is given any record
/// that has no facts.
#[derive(Clone, Debug)]
pub struct RecordView<'a> {
    /// The time stamped on the record.
    pub at: Timestamp,
    /// The idempotency key of the command, if it had one.
    pub idem: Option<IdemKey>,
    /// The scope of the idempotency key: who sent the command, as the
    /// engine wrote it. `None` in a record of version 1, written without a
    /// scope, whose command answers a repeat from any caller.
    pub scope: Option<&'a [u8]>,
    /// The timer whose firing caused the command, if any.
    pub timer: Option<u64>,
    /// The routing key.
    pub key: &'a [u8],
    /// The encoded reply.
    pub reply: &'a [u8],
    /// The body of a group record: the change of the group's members it
    /// carries, for the replication to read. `None` in every other record;
    /// never empty.
    pub body: Option<&'a [u8]>,
    /// The body of a system record: the kind and the entries it carries.
    /// `None` in every other record.
    pub system: Option<SystemBody<'a>>,
    /// The decoded body of an incarnation record (`version == 1`, flag bit 4
    /// alone). `None` in every other record.
    pub incarnation: Option<IncarnationBody>,
    facts: &'a [u8],
    count: u32,
}

impl<'a> RecordView<'a> {
    /// Parses a record payload of either version. A group record parses
    /// with an empty key, an empty reply, no facts, and its body; a system
    /// record the same way, with its kind and entries; and an incarnation
    /// record the same way, with its [`IncarnationBody`].
    ///
    /// The five valid flag bits are `0..=4`: `HAS_IDEM` (bit 0), `HAS_TIMER`
    /// (bit 1), `GROUP` (bit 2), `SYSTEM` / [`RECORD_FLAG_SYSTEM`] (bit 3), and
    /// [`RECORD_FLAG_INCARNATION`] (bit 4). Unknown flag bits `5..=7` are
    /// refused, as is `GROUP`, `SYSTEM`, or [`RECORD_FLAG_INCARNATION`] beside
    /// another flag or in a record of version 2, a group record whose body is
    /// not exactly as long as the record says, a system record whose body is
    /// not exactly a kind and whole entries, and an incarnation record whose
    /// body fails validation. So a record has one form, and none reads as
    /// another kind than it was written as.
    pub fn parse(payload: &'a [u8]) -> Result<RecordView<'a>, CodecError> {
        if payload.len() < 10 {
            return Err(truncated());
        }
        let scoped = match payload[0] {
            VERSION => false,
            SCOPED => true,
            version => {
                return Err(CodecError::new(format!("unknown record version {version}")));
            }
        };
        let flags = payload[1];
        if flags & !(HAS_IDEM | HAS_TIMER | GROUP | SYSTEM | RECORD_FLAG_INCARNATION) != 0 {
            return Err(CodecError::new(format!(
                "unknown record flags {flags:#04x}"
            )));
        }
        let at = Timestamp(u64::from_le_bytes(payload[2..10].try_into().unwrap()));
        let mut p = &payload[10..];
        if flags & GROUP != 0 {
            if flags != GROUP {
                return Err(CodecError::new("a group record with another flag"));
            }
            if scoped {
                return Err(CodecError::new("a group record of version 2"));
            }
            let (len, body) = p.split_first_chunk::<2>().ok_or_else(truncated)?;
            let len = usize::from(u16::from_le_bytes(*len));
            group_body_len(len)?;
            if body.len() < len {
                return Err(truncated());
            }
            if body.len() > len {
                return Err(CodecError::new("trailing bytes in record"));
            }
            return Ok(RecordView {
                at,
                idem: None,
                scope: None,
                timer: None,
                key: &[],
                reply: &[],
                body: Some(body),
                system: None,
                incarnation: None,
                facts: &[],
                count: 0,
            });
        }
        if flags & SYSTEM != 0 {
            if flags != SYSTEM {
                return Err(CodecError::new("a system record with another flag"));
            }
            if scoped {
                return Err(CodecError::new("a system record of version 2"));
            }
            let (len, body) = p.split_first_chunk::<2>().ok_or_else(truncated)?;
            let len = usize::from(u16::from_le_bytes(*len));
            system_body_len(len)?;
            if body.len() < len {
                return Err(truncated());
            }
            if body.len() > len {
                return Err(CodecError::new("trailing bytes in record"));
            }
            return Ok(RecordView {
                at,
                idem: None,
                scope: None,
                timer: None,
                key: &[],
                reply: &[],
                body: None,
                system: Some(SystemBody::parse(body)?),
                incarnation: None,
                facts: &[],
                count: 0,
            });
        }
        if flags & RECORD_FLAG_INCARNATION != 0 {
            if flags != RECORD_FLAG_INCARNATION {
                return Err(CodecError::new("an incarnation record with another flag"));
            }
            if scoped {
                return Err(CodecError::new("an incarnation record of version 2"));
            }
            let (len, body) = p.split_first_chunk::<2>().ok_or_else(truncated)?;
            let len = usize::from(u16::from_le_bytes(*len));
            if len != INCARNATION_BODY_LEN {
                return Err(CodecError::new(format!(
                    "an incarnation record with a body of {len} bytes, where it has {INCARNATION_BODY_LEN}"
                )));
            }
            if body.len() < len {
                return Err(truncated());
            }
            if body.len() > len {
                return Err(CodecError::new("trailing bytes in record"));
            }
            return Ok(RecordView {
                at,
                idem: None,
                scope: None,
                timer: None,
                key: &[],
                reply: &[],
                body: None,
                system: None,
                incarnation: Some(IncarnationBody::parse(body)?),
                facts: &[],
                count: 0,
            });
        }
        let (idem, scope) = if flags & HAS_IDEM != 0 {
            if p.len() < 16 {
                return Err(truncated());
            }
            let k = u128::from_le_bytes(p[..16].try_into().unwrap());
            p = &p[16..];
            let scope = if scoped {
                Some(take_bytes(&mut p)?)
            } else {
                None
            };
            (Some(IdemKey(k)), scope)
        } else if scoped {
            // The same record without a scope is of version 1, and a record
            // has one form.
            return Err(CodecError::new(
                "a record of version 2 without an idempotency key",
            ));
        } else {
            (None, None)
        };
        let timer = if flags & HAS_TIMER != 0 {
            if p.len() < 8 {
                return Err(truncated());
            }
            let t = u64::from_le_bytes(p[..8].try_into().unwrap());
            p = &p[8..];
            Some(t)
        } else {
            None
        };
        let key = take_bytes(&mut p)?;
        let reply = take_bytes(&mut p)?;
        let count = get_var4(p).ok_or_else(|| var4_refused(p))?;
        let facts = &p[4..];
        // Check the facts are all there, so iteration cannot fail later.
        let mut q = facts;
        for _ in 0..count {
            take_fact(&mut q)?;
        }
        if !q.is_empty() {
            return Err(CodecError::new("trailing bytes in record"));
        }
        Ok(RecordView {
            at,
            idem,
            scope,
            timer,
            key,
            reply,
            body: None,
            system: None,
            incarnation: None,
            facts,
            count,
        })
    }

    /// The number of facts.
    pub fn fact_count(&self) -> u32 {
        self.count
    }

    /// The encoded facts in order.
    pub fn facts(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let mut p = self.facts;
        (0..self.count).map(move |_| take_fact(&mut p).expect("checked in parse"))
    }
}

/// Takes from the front of `p` a length as a `var` and that many bytes.
fn take_bytes<'a>(p: &mut &'a [u8]) -> Result<&'a [u8], CodecError> {
    let (len, used) = read_var(p).map_err(var_refused)?;
    take(p, used, len)
}

/// Takes from the front of `p` a fact: its length as a `var4` and that many
/// bytes.
fn take_fact<'a>(p: &mut &'a [u8]) -> Result<&'a [u8], CodecError> {
    let len = get_var4(p).ok_or_else(|| var4_refused(p))?;
    take(p, 4, u64::from(len))
}

/// Takes `len` bytes from `p` after the first `used`.
fn take<'a>(p: &mut &'a [u8], used: usize, len: u64) -> Result<&'a [u8], CodecError> {
    let len = usize::try_from(len).map_err(|_| truncated())?;
    let rest = p.get(used..).ok_or_else(truncated)?;
    let (head, tail) = rest.split_at_checked(len).ok_or_else(truncated)?;
    *p = tail;
    Ok(head)
}

/// The error for a record that ends before what it says it holds.
fn truncated() -> CodecError {
    CodecError::new("truncated record")
}

/// The error for a length of a record that [`read_var`] refused.
fn var_refused(why: VarRefusal) -> CodecError {
    match why {
        VarRefusal::EndsFirst => truncated(),
        VarRefusal::NotShortest => {
            CodecError::new("a length in the record not in its shortest form")
        }
        VarRefusal::Past64 => CodecError::new("a length in the record past 64 bits"),
    }
}

/// Why [`get_var4`] refused the front of `input`: it ends first, or the
/// fact count or length there is in another form than its four bytes.
fn var4_refused(input: &[u8]) -> CodecError {
    let four = &input[..input.len().min(4)];
    let continued = four.iter().take(3).all(|b| b & 0x80 != 0);
    if continued && four.len() < 4 {
        truncated()
    } else {
        CodecError::new("a fact count or length in the record not in its four-byte form")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn var_round_trip() {
        for v in [
            0u64,
            1,
            127,
            128,
            300,
            16_383,
            16_384,
            u32::MAX as u64,
            u64::MAX,
        ] {
            let mut b = Vec::new();
            put_var(&mut b, v);
            assert_eq!(get_var(&b), Some((v, b.len())));
        }
        assert_eq!(get_var(&[0x80]), None);
        assert_eq!(get_var(&[]), None);
    }

    #[test]
    fn a_length_or_count_too_large_for_four_bytes_is_written_in_a_form_no_reader_takes() {
        for v in [1usize << 28, (1 << 28) + 1, u32::MAX as usize, usize::MAX] {
            let mut slot = [0u8; 4];
            patch_var4(&mut slot, v);
            assert_eq!(slot, [0x80; 4], "{v}");
            assert_eq!(get_var4(&slot), None, "{v}");
        }
        for v in [0u32, 1, 127, 128, (1 << 21) - 1, 1 << 21, (1 << 28) - 1] {
            let mut slot = [0u8; 4];
            patch_var4(&mut slot, v as usize);
            assert_eq!(get_var4(&slot), Some(v));
        }
    }

    #[test]
    fn record_round_trip() {
        let mut out = vec![0xAA]; // a record does not have to start at zero
        let mut w = RecordWriter::begin(
            &mut out,
            Timestamp(77),
            Some(IdemKey(0x0123_4567_89ab_cdef_0011_2233_4455_6677)),
            Some(9),
            b"acct-1",
            b"ok",
        );
        w.fact(|b| b.extend_from_slice(b"deposited:5"));
        w.fact(|_| {});
        w.fact(|b| b.extend_from_slice(&[7u8; 300]));
        assert_eq!(w.finish(), 3);
        let v = RecordView::parse(&out[1..]).unwrap();
        assert_eq!(v.at, Timestamp(77));
        assert_eq!(
            v.idem,
            Some(IdemKey(0x0123_4567_89ab_cdef_0011_2233_4455_6677))
        );
        assert_eq!(v.timer, Some(9));
        assert_eq!(v.key, b"acct-1");
        assert_eq!(v.reply, b"ok");
        let facts: Vec<&[u8]> = v.facts().collect();
        assert_eq!(facts.len(), 3);
        assert_eq!(facts[0], b"deposited:5");
        assert_eq!(facts[1], b"");
        assert_eq!(facts[2], &[7u8; 300][..]);
    }

    #[test]
    fn record_without_optionals_and_facts() {
        let mut out = Vec::new();
        let w = RecordWriter::begin(&mut out, Timestamp(1), None, None, b"", b"");
        assert_eq!(w.finish(), 0);
        let v = RecordView::parse(&out).unwrap();
        assert_eq!((v.idem, v.timer, v.fact_count()), (None, None, 0));
        assert_eq!(v.facts().count(), 0);
    }

    #[test]
    fn truncation_is_an_error_at_every_length() {
        let mut out = Vec::new();
        let mut w = RecordWriter::begin(&mut out, Timestamp(5), Some(IdemKey(1)), None, b"k", b"r");
        w.fact(|b| b.extend_from_slice(b"fact-one"));
        w.fact(|b| b.extend_from_slice(b"fact-two"));
        w.finish();
        for cut in 0..out.len() {
            assert!(
                RecordView::parse(&out[..cut]).is_err(),
                "cut at {cut} parsed"
            );
        }
        let mut longer = out.clone();
        longer.push(0);
        assert!(RecordView::parse(&longer).is_err());
        out[0] = 9;
        assert!(RecordView::parse(&out).is_err());
    }

    #[test]
    fn incarnation_record_round_trips_and_rejects_malformed_variants() {
        let body = IncarnationBody {
            incarnation: 2,
            boundary: Lsn(42),
            hash: 0xfeed_face_cafe_beef,
            decided_at: 1_700_000_000_123,
        };
        let mut out = Vec::new();
        put_incarnation_record(&mut out, Timestamp(999), body).unwrap();
        assert_eq!(out.len(), INCARNATION_RECORD_LEN);
        assert_eq!(out[0], VERSION);
        assert_eq!(out[1], RECORD_FLAG_INCARNATION);
        let view = RecordView::parse(&out).unwrap();
        assert_eq!(view.at, Timestamp(999));
        assert_eq!(view.incarnation, Some(body));
        assert!(view.body.is_none() && view.system.is_none());
        assert_eq!(view.fact_count(), 0);
        assert!(view.key.is_empty() && view.reply.is_empty());

        // Boundary 0 with hash 0 is valid.
        let mut zero_b = Vec::new();
        let zb = IncarnationBody {
            incarnation: 1,
            boundary: Lsn::ZERO,
            hash: 0,
            decided_at: 0,
        };
        put_incarnation_record(&mut zero_b, Timestamp(0), zb).unwrap();
        assert_eq!(RecordView::parse(&zero_b).unwrap().incarnation, Some(zb));

        // Incarnation 0 or boundary 0 with non-zero hash are refused on write and read.
        let mut scratch = Vec::new();
        assert!(
            put_incarnation_record(
                &mut scratch,
                Timestamp(1),
                IncarnationBody {
                    incarnation: 0,
                    ..body
                }
            )
            .is_err()
        );
        assert!(scratch.is_empty());
        assert!(
            put_incarnation_record(
                &mut scratch,
                Timestamp(1),
                IncarnationBody {
                    incarnation: 1,
                    boundary: Lsn::ZERO,
                    hash: 1,
                    decided_at: 10,
                }
            )
            .is_err()
        );
        assert!(scratch.is_empty());

        // Truncation, trailing byte, version 2, wrong length, and paired flags are refused.
        for cut in 0..out.len() {
            assert!(RecordView::parse(&out[..cut]).is_err(), "cut {cut}");
        }
        let mut longer = out.clone();
        longer.push(0);
        assert!(RecordView::parse(&longer).is_err());
        let mut v2 = out.clone();
        v2[0] = SCOPED;
        assert!(RecordView::parse(&v2).is_err());
        let mut bad_len = out.clone();
        bad_len[10..12].copy_from_slice(&27u16.to_le_bytes());
        assert!(RecordView::parse(&bad_len).is_err());
        for other in [HAS_IDEM, HAS_TIMER, GROUP, SYSTEM, 0x20, 0x80] {
            let mut paired = out.clone();
            paired[1] |= other;
            assert!(RecordView::parse(&paired).is_err(), "other {other:#04x}");
        }
        let mut inc0 = out.clone();
        inc0[12..16].copy_from_slice(&0u32.to_le_bytes());
        assert!(RecordView::parse(&inc0).is_err());
        let mut b0_hash = out;
        b0_hash[16..24].copy_from_slice(&0u64.to_le_bytes());
        assert!(RecordView::parse(&b0_hash).is_err());
    }

    #[test]
    fn accepts_each_defined_flag_alone_and_refuses_unknown_bits_5_to_7() {
        let mut idem_rec = Vec::new();
        RecordWriter::begin(
            &mut idem_rec,
            Timestamp(10),
            Some(IdemKey(7)),
            None,
            b"k",
            b"r",
        )
        .finish();
        assert_eq!(idem_rec[1], HAS_IDEM);
        assert_eq!(RecordView::parse(&idem_rec).unwrap().idem, Some(IdemKey(7)));

        let mut timer_rec = Vec::new();
        RecordWriter::begin(&mut timer_rec, Timestamp(11), None, Some(42), b"k", b"r").finish();
        assert_eq!(timer_rec[1], HAS_TIMER);
        assert_eq!(RecordView::parse(&timer_rec).unwrap().timer, Some(42));

        let mut group_rec = Vec::new();
        put_group_record(&mut group_rec, Timestamp(12), b"grp").unwrap();
        assert_eq!(group_rec[1], GROUP);
        assert_eq!(
            RecordView::parse(&group_rec).unwrap().body,
            Some(&b"grp"[..])
        );

        let mut sys_rec = Vec::new();
        put_system_record(&mut sys_rec, Timestamp(13), 1, &[(b"k", Timestamp(99))]).unwrap();
        assert_eq!(sys_rec[1], SYSTEM);
        assert_eq!(
            RecordView::parse(&sys_rec).unwrap().system.unwrap().kind(),
            1
        );

        let inc_body = IncarnationBody {
            incarnation: 1,
            boundary: Lsn::ZERO,
            hash: 0,
            decided_at: 100,
        };
        let mut inc_rec = Vec::new();
        put_incarnation_record(&mut inc_rec, Timestamp(14), inc_body).unwrap();
        assert_eq!(inc_rec[1], RECORD_FLAG_INCARNATION);
        assert_eq!(
            RecordView::parse(&inc_rec).unwrap().incarnation,
            Some(inc_body)
        );

        let mut plain = Vec::new();
        RecordWriter::begin(&mut plain, Timestamp(15), None, None, b"k", b"r").finish();
        for bit in [1u8 << 5, 1u8 << 6, 1u8 << 7] {
            let mut bad = plain.clone();
            bad[1] |= bit;
            assert!(
                RecordView::parse(&bad).is_err(),
                "unknown flag bit {bit:#04x} must be refused"
            );
        }
    }
}
