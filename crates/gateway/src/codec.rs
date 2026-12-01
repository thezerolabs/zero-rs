//! The binary form of gateway messages.
//!
//! This is the one encoding of a [`Message`] and an [`Outbound`]. The native
//! protocol frames it over a byte stream, and the WebSocket binding carries
//! it in binary messages, so a client codec written once serves both.
//!
//! ```text
//! message:
//!   u8   kind
//!   u8   flags: bit 0 idempotency key, bit 1 "after" position
//!   var  request
//!   u128 idempotency key                 (if flag bit 0)
//!   u32  partition, u64 position         (if flag bit 1)
//!   var+bytes  name, key, credential, payload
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
//!                  n + 1 for replica n; after a code this version does not
//!                  know, whatever that code defines, which is skipped
//!   10 blob stored 32 bytes hash, u64 length
//!   11 blob        32 bytes hash, u64 length, var+bytes body
//! ```
//!
//! Integers are little-endian; `var` is an unsigned LEB128 integer. The
//! principal, the tenant and the early-data mark are never read from the
//! wire: the gateway sets them.
//!
//! A decoder of zero-rs 0.2 fails on a refusal code it does not know, so
//! code 13 goes only to a client that has said it reads it, and any other
//! is sent what [`for_older_client`] makes of it (DX0559).

use bytes::Bytes;
use zr_core::record::{get_var, put_var};
use zr_core::{BlobRef, CodecError, IdemKey, Lsn, Position, Refusal, RefusalCode};

use crate::message::{Kind, Message, Outbound, Reply};

const HAS_IDEM: u8 = 1;
const HAS_AFTER: u8 = 2;

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_var(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn put_position(out: &mut Vec<u8>, p: Position) {
    out.extend_from_slice(&p.partition.to_le_bytes());
    out.extend_from_slice(&p.lsn.0.to_le_bytes());
}

/// Appends the encoding of a message to `out`.
pub fn encode_message(m: &Message, out: &mut Vec<u8>) {
    let mut flags = 0u8;
    if m.idem.is_some() {
        flags |= HAS_IDEM;
    }
    if m.after.is_some() {
        flags |= HAS_AFTER;
    }
    out.push(m.kind as u8);
    out.push(flags);
    put_var(out, m.request);
    if let Some(k) = m.idem {
        out.extend_from_slice(&k.0.to_le_bytes());
    }
    if let Some(p) = m.after {
        put_position(out, p);
    }
    put_bytes(out, &m.name);
    put_bytes(out, &m.key);
    put_bytes(out, &m.credential);
    put_bytes(out, &m.payload);
}

/// What a client that reads only the refusal codes of zero-rs 0.2 is sent
/// in place of `outbound`, if not `outbound` itself.
///
/// A refusal with code 13, `NotLeader`, which such a client cannot decode,
/// becomes one with code 2, `Stopped`: the one code it reads that, like
/// `NotLeader`, leaves the outcome of a command that was waiting unknown.
/// Its detail says what happened and names the primary, for a person to
/// read (DX0559). Every other outbound is sent as it is: `None`.
pub fn for_older_client(outbound: &Outbound) -> Option<Outbound> {
    match &outbound.reply {
        Reply::Refused(refusal) if refusal.code == RefusalCode::NotLeader => Some(Outbound {
            request: outbound.request,
            reply: Reply::Refused(Refusal::new(RefusalCode::Stopped, refusal.to_string())),
        }),
        _ => None,
    }
}

/// Appends the encoding of an outbound to `out`.
pub fn encode_outbound(o: &Outbound, out: &mut Vec<u8>) {
    let tag = match &o.reply {
        Reply::Accepted { .. } => 1u8,
        Reply::Rejected { .. } => 2,
        Reply::Answer { .. } => 3,
        Reply::Signalled => 4,
        Reply::Subscribed { .. } => 5,
        Reply::Unsubscribed => 6,
        Reply::Push { .. } => 7,
        Reply::Lagged { .. } => 8,
        Reply::Refused(_) => 9,
        Reply::BlobStored { .. } => 10,
        Reply::Blob { .. } => 11,
    };
    out.push(tag);
    put_var(out, o.request);
    match &o.reply {
        Reply::Accepted { position, body } | Reply::Answer { position, body } => {
            put_position(out, *position);
            put_bytes(out, body);
        }
        Reply::Rejected { body } => put_bytes(out, body),
        Reply::Signalled | Reply::Unsubscribed => {}
        Reply::Subscribed { position } => put_position(out, *position),
        Reply::Push {
            topic,
            position,
            body,
        } => {
            put_bytes(out, topic);
            put_position(out, *position);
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
            // Only the code that came after zero-rs 0.2 has a field more, so
            // the other codes keep the bytes they had (DX0501).
            if r.code == RefusalCode::NotLeader {
                put_var(out, r.leader.map_or(0, |n| u64::from(n) + 1));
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
        let (v, used) = get_var(&self.src[self.at..]).ok_or_else(Self::short)?;
        self.at += used;
        Ok(v)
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

/// Decodes a message. The fields of the result share `src`'s memory.
pub fn decode_message(src: &Bytes) -> Result<Message, CodecError> {
    let mut r = Reader { src, at: 0 };
    let kind = Kind::from_u8(r.u8()?).ok_or_else(|| CodecError::new("unknown message kind"))?;
    let flags = r.u8()?;
    if flags & !(HAS_IDEM | HAS_AFTER) != 0 {
        return Err(CodecError::new("unknown message flags"));
    }
    let request = r.var()?;
    let idem = if flags & HAS_IDEM != 0 {
        Some(IdemKey(r.u128()?))
    } else {
        None
    };
    let after = if flags & HAS_AFTER != 0 {
        Some(r.position()?)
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
    r.end()?;
    Ok(Message {
        kind,
        request,
        name,
        key,
        payload,
        idem,
        after,
        credential,
        principal: Bytes::new(),
        tenant: Bytes::new(),
        early: false,
    })
}

/// Decodes an outbound. The fields of the result share `src`'s memory.
pub fn decode_outbound(src: &Bytes) -> Result<Outbound, CodecError> {
    let mut r = Reader { src, at: 0 };
    let tag = r.u8()?;
    let request = r.var()?;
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
            position: r.position()?,
        },
        6 => Reply::Unsubscribed,
        7 => {
            let topic = r.bytes()?;
            let position = r.position()?;
            Reply::Push {
                topic,
                position,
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
            let leader = match code {
                RefusalCode::NotLeader => match r.var()? {
                    0 => None,
                    n => Some(
                        u16::try_from(n - 1)
                            .map_err(|_| CodecError::new("leader hint out of range"))?,
                    ),
                },
                RefusalCode::Unknown => {
                    // A code from a newer peer may carry fields this version
                    // cannot read. The refusal is still a refusal (DX0502).
                    r.at = r.src.len();
                    None
                }
                _ => None,
            };
            Reply::Refused(Refusal {
                code,
                retry_after_ms,
                detail,
                leader,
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
        _ => return Err(CodecError::new("unknown outbound tag")),
    };
    r.end()?;
    Ok(Outbound { request, reply })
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
                after: Some(pos(3, 99)),
                ..Message::query(1 << 40, "balance", "acct-1", "")
            },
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
                position: pos(7, u64::MAX),
            },
            Reply::Unsubscribed,
            Reply::Push {
                topic: "room-9".into(),
                position: pos(2, 5),
                body: "hi".into(),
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
            }),
            Reply::BlobStored { blob },
            Reply::Blob {
                blob,
                body: "data".into(),
            },
        ];
        replies
            .into_iter()
            .enumerate()
            .map(|(i, reply)| Outbound {
                request: i as u64 * 1000,
                reply,
            })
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
            let _ = decode_outbound(&b);
        }
    }

    fn refused(refusal: Refusal) -> Outbound {
        Outbound {
            request: 3,
            reply: Reply::Refused(refusal),
        }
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
            }),
            &mut buf,
        );
        assert_eq!(buf, [9, 3, 2, 4, 3, 2, 1, 2, b'a', b'b']);
        // A hint on any other code does not reach the wire.
        let mut other = Vec::new();
        encode_outbound(
            &refused(Refusal {
                code: RefusalCode::Stopped,
                retry_after_ms: 0x0102_0304,
                detail: "ab".into(),
                leader: Some(1),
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
            })
        );
        // Code 0 is never a code.
        let buf = vec![9, 3, 0, 7, 0, 0, 0, 0];
        assert!(decode_outbound(&Bytes::from(buf)).is_err());
    }
}
