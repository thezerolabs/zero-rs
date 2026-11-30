//! The layout of one log record's payload.
//!
//! A record is what one accepted command leaves in the log: its facts, the
//! reply the caller got, and the bookkeeping the engine needs to rebuild its
//! idempotency table and timers on replay. The log holds facts, not commands.
//!
//! ```text
//! u8   version (1)
//! u8   flags: bit 0 idempotency key present, bit 1 timer id present
//! u64  timestamp, nanoseconds since the Unix epoch
//! u128 idempotency key            (if flag bit 0)
//! u64  id of the timer that fired (if flag bit 1)
//! var  key length, key bytes
//! var  reply length, reply bytes
//! var  fact count, then for each fact: var length, bytes
//! ```
//!
//! Integers are little-endian. `var` is an unsigned LEB128 integer.

use crate::error::CodecError;
use crate::ids::{IdemKey, Timestamp};

const VERSION: u8 = 1;
const HAS_IDEM: u8 = 1;
const HAS_TIMER: u8 = 2;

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
#[inline]
pub fn get_var(input: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    for (i, &b) in input.iter().enumerate().take(10) {
        v |= ((b & 0x7f) as u64) << (7 * i);
        if b & 0x80 == 0 {
            return Some((v, i + 1));
        }
    }
    None
}

/// Writes one record payload.
///
/// Call [`RecordWriter::begin`], then [`RecordWriter::fact`] once per fact,
/// then [`RecordWriter::finish`].
pub struct RecordWriter<'a> {
    out: &'a mut Vec<u8>,
    count_at: usize,
    facts: u32,
}

impl<'a> RecordWriter<'a> {
    /// Starts a record at the end of `out`.
    pub fn begin(
        out: &'a mut Vec<u8>,
        at: Timestamp,
        idem: Option<IdemKey>,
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
        out.push(VERSION);
        out.push(flags);
        out.extend_from_slice(&at.0.to_le_bytes());
        if let Some(k) = idem {
            out.extend_from_slice(&k.0.to_le_bytes());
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
            count_at,
            facts: 0,
        }
    }

    /// Appends one fact, written by `fill`.
    pub fn fact(&mut self, fill: impl FnOnce(&mut Vec<u8>)) {
        // Reserve a fixed four-byte length, then patch it.
        let len_at = self.out.len();
        self.out.extend_from_slice(&[0x80, 0x80, 0x80, 0x00]);
        let start = self.out.len();
        fill(self.out);
        let len = (self.out.len() - start) as u32;
        patch_var4(&mut self.out[len_at..len_at + 4], len);
        self.facts += 1;
    }

    /// Completes the record and returns the number of facts in it.
    pub fn finish(self) -> u32 {
        patch_var4(&mut self.out[self.count_at..self.count_at + 4], self.facts);
        self.facts
    }
}

/// Writes `v` (below 2^28) as a four-byte LEB128 integer.
fn patch_var4(slot: &mut [u8], v: u32) {
    debug_assert!(v < (1 << 28));
    slot[0] = (v as u8) | 0x80;
    slot[1] = ((v >> 7) as u8) | 0x80;
    slot[2] = ((v >> 14) as u8) | 0x80;
    slot[3] = ((v >> 21) as u8) & 0x7f;
}

/// A decoded view of one record payload. It borrows from the payload.
#[derive(Clone, Debug)]
pub struct RecordView<'a> {
    /// The time stamped on the record.
    pub at: Timestamp,
    /// The idempotency key of the command, if it had one.
    pub idem: Option<IdemKey>,
    /// The timer whose firing caused the command, if any.
    pub timer: Option<u64>,
    /// The routing key.
    pub key: &'a [u8],
    /// The encoded reply.
    pub reply: &'a [u8],
    facts: &'a [u8],
    count: u32,
}

impl<'a> RecordView<'a> {
    /// Parses a record payload.
    pub fn parse(payload: &'a [u8]) -> Result<RecordView<'a>, CodecError> {
        let bad = || CodecError::new("truncated record");
        if payload.len() < 10 {
            return Err(bad());
        }
        if payload[0] != VERSION {
            return Err(CodecError::new(format!(
                "unknown record version {}",
                payload[0]
            )));
        }
        let flags = payload[1];
        let at = Timestamp(u64::from_le_bytes(payload[2..10].try_into().unwrap()));
        let mut p = &payload[10..];
        let idem = if flags & HAS_IDEM != 0 {
            if p.len() < 16 {
                return Err(bad());
            }
            let k = u128::from_le_bytes(p[..16].try_into().unwrap());
            p = &p[16..];
            Some(IdemKey(k))
        } else {
            None
        };
        let timer = if flags & HAS_TIMER != 0 {
            if p.len() < 8 {
                return Err(bad());
            }
            let t = u64::from_le_bytes(p[..8].try_into().unwrap());
            p = &p[8..];
            Some(t)
        } else {
            None
        };
        let key = take_bytes(&mut p).ok_or_else(bad)?;
        let reply = take_bytes(&mut p).ok_or_else(bad)?;
        let (count, used) = get_var(p).ok_or_else(bad)?;
        let facts = &p[used..];
        // Check the facts are all there, so iteration cannot fail later.
        let mut q = facts;
        for _ in 0..count {
            take_bytes(&mut q).ok_or_else(bad)?;
        }
        if !q.is_empty() {
            return Err(CodecError::new("trailing bytes in record"));
        }
        Ok(RecordView {
            at,
            idem,
            timer,
            key,
            reply,
            facts,
            count: count as u32,
        })
    }

    /// The number of facts.
    pub fn fact_count(&self) -> u32 {
        self.count
    }

    /// The encoded facts in order.
    pub fn facts(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let mut p = self.facts;
        (0..self.count).map(move |_| take_bytes(&mut p).expect("checked in parse"))
    }
}

fn take_bytes<'a>(p: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (len, used) = get_var(p)?;
    let len = usize::try_from(len).ok()?;
    let rest = &p[used..];
    if rest.len() < len {
        return None;
    }
    let (head, tail) = rest.split_at(len);
    *p = tail;
    Some(head)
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
}
