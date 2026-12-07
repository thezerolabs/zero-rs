//! The messages with which the replicas of a group copy blob bodies to each
//! other, and their encoding.
//!
//! Every message starts with the 35-byte header of a partition's group:
//! tag (1 byte), cluster (8), partition (4), sender node (2), epoch (4),
//! sender stint (8), and view (8). The sender stays at bytes 13..15, where a
//! link checks it on every frame (D394). Each blob message carries the
//! partition, membership epoch, sender stint, and view of the group it speaks
//! for. Its tag is 64 or more (64 to 72), whereas log messages use tags below
//! 64. After the 35-byte header comes the 8-byte number of the asking the
//! message makes or answers, then the fields of its kind. Numbers are
//! little-endian.
//!
//! `decode` takes nothing on trust: a frame that is cut short, has bytes
//! left over, counts more entries than it holds or than its kind may carry,
//! or says something no sender would say, is refused. It allocates nothing
//! before it has checked the count against the bytes that are there. What
//! it accepts, `encode` writes back byte for byte.

use bytes::Bytes;
use zr_core::BlobRef;

use super::key;
use crate::message::DecodeError;

/// One message between the blob copiers of two replicas.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobMessage {
    /// The cluster the sender belongs to.
    pub cluster_id: u64,
    /// The partition whose group this message is about.
    pub partition: u32,
    /// The sender's node number.
    pub from: u16,
    /// The membership epoch the sender speaks in.
    pub epoch: u32,
    /// The sender's membership stint.
    pub stint: u64,
    /// The group view the sender speaks in.
    pub view: u64,
    /// The number of the asking this message makes or answers. A replica
    /// draws a new number for each thing it asks, and an answer repeats the
    /// number of what it answers, so that an answer to an earlier asking is
    /// never taken for an answer to a later one.
    pub ask: u64,
    /// What it says.
    pub body: BlobBody,
}

/// What a blob message says. An expiry of 0 means the body is kept, with no
/// expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlobBody {
    /// The sender holds this body durably and asks the receiver to hold it
    /// too, at least as long.
    Have {
        /// The check value of the sender's tenant secret, 0 in the shared
        /// scope. A receiver with another value drops the message.
        scope: u64,
        /// The body's name and length.
        blob: BlobRef,
        /// The SHA-256 of the body.
        sha256: [u8; 32],
        /// When the sender's copy expires, or 0 if it is kept.
        expires: u64,
    },
    /// Answers `Have`: the sender now holds the body durably.
    Held {
        /// The body's name and length.
        blob: BlobRef,
        /// When the sender's copy expires, or 0 if it is kept.
        expires: u64,
    },
    /// Asks for the chunk of the body that starts at `offset`. An offset
    /// equal to the body's length asks only whether the receiver holds it.
    Want {
        /// The body's name and length.
        blob: BlobRef,
        /// Where the chunk starts.
        offset: u64,
    },
    /// Answers `Want`: bytes of a body the sender holds. It says all a
    /// receiver needs to check and keep the body, so the sender keeps no
    /// state between chunks. The chunk is empty only at the body's end.
    Chunk {
        /// The body's name and length.
        blob: BlobRef,
        /// The SHA-256 of the whole body.
        sha256: [u8; 32],
        /// When the sender's copy expires, or 0 if it is kept.
        expires: u64,
        /// Where the chunk starts in the body.
        offset: u64,
        /// The CRC-32C of the chunk.
        crc: u32,
        /// The bytes.
        chunk: Bytes,
    },
    /// Answers `Want`: the sender does not hold the body, and its store
    /// lacks nothing it ever held. A replica that cannot say the second
    /// does not send this.
    None {
        /// The body's name and length.
        blob: BlobRef,
    },
    /// Asks for the names of the bodies the receiver holds, in order of
    /// name, from the one after `after`.
    List {
        /// The last name the sender already has, or `None` to start from
        /// the first.
        after: Option<BlobRef>,
        /// The most names wanted in the answer. Never 0.
        max: u32,
        /// For each partition, the position the receiver's pins must have
        /// reached for its list to cover what the sender never read:
        /// pairs of partition and position, in order of partition.
        pins: Vec<(u32, u64)>,
    },
    /// Answers `List`: one page of names, in order.
    Names {
        /// Whether the sender's store lacks nothing it ever held and its
        /// pins have reached every position asked.
        covers: bool,
        /// Whether no name follows the last of this page.
        end: bool,
        /// The names, each with its length and expiry.
        entries: Vec<BlobName>,
    },
    /// Asks a proposed member to confirm that it holds every body present on
    /// the current group before a membership change hands off.
    WholeCheck {
        /// Non-zero number bound to the open membership registration.
        nonce: u64,
        /// Committed log position whose blob references peers must have pinned
        /// before answering whole.
        pin_lsn: u64,
    },
    /// Answers `WholeCheck`: the sender has merged covering name lists from
    /// whole members of the current group after receiving `nonce` and holds
    /// every listed body durably locally.
    WholeStatement {
        /// Non-zero number echoed from the `WholeCheck` being answered.
        nonce: u64,
    },
}

/// One body in a page of names.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BlobName {
    /// The body's name and length.
    pub blob: BlobRef,
    /// When the lister's copy expires, or 0 if it is kept.
    pub expires: u64,
}

const HAVE: u8 = 64;
const HELD: u8 = 65;
const WANT: u8 = 66;
const CHUNK: u8 = 67;
const NONE: u8 = 68;
const LIST: u8 = 69;
const NAMES: u8 = 70;
const WHOLE_CHECK: u8 = 71;
const WHOLE_STATEMENT: u8 = 72;

/// The 35-byte group header: tag, cluster, partition, sender node, epoch,
/// sender stint, view.
const HEADER: usize = 1 + 8 + 4 + 2 + 4 + 8 + 8;
/// The header and the number of the asking: what every blob message starts
/// with.
const HEAD: usize = HEADER + 8;
/// A name and a length.
const REF: usize = 32 + 8;
/// One pair of partition and position in a list.
const PIN: usize = 4 + 8;
/// One name, length and expiry in a page of names.
const NAME: usize = REF + 8;

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_ref(out: &mut Vec<u8>, blob: &BlobRef) {
    out.extend_from_slice(&blob.hash);
    put_u64(out, blob.len);
}

impl BlobMessage {
    /// The lowest tag of a blob message. A frame whose first byte is this
    /// or more is not a message of the log.
    pub const FIRST_TAG: u8 = HAVE;

    /// The highest tag of a blob message defined by this release.
    pub const LAST_TAG: u8 = WHOLE_STATEMENT;

    /// The length in bytes of the common group header at the start of every
    /// encoded blob message: tag (1), cluster (8), partition (4), sender node
    /// (2), epoch (4), sender stint (8), and view (8).
    pub const HEADER_BYTES: usize = HEADER;

    /// The most pairs of partition and position a `List` may carry.
    pub const MAX_PINS: usize = 4096;

    /// The most names a page of `Names` may carry.
    pub const MAX_NAMES: usize = 4096;

    /// The bytes of a `Chunk` beside the chunk itself.
    pub const CHUNK_OVERHEAD: usize = HEAD + REF + 32 + 8 + 8 + 4 + 4;

    /// The maximum bytes of a `List` that carries `pins` positions (with
    /// `after` present), saturating on overflow.
    pub const fn list_bytes(pins: usize) -> usize {
        pins.saturating_mul(PIN)
            .saturating_add(HEAD + 1 + REF + 4 + 4)
    }

    /// The bytes of a `Names` that carries `names` names, saturating on
    /// overflow.
    pub const fn names_bytes(names: usize) -> usize {
        names.saturating_mul(NAME).saturating_add(HEAD + 1 + 1 + 4)
    }

    /// Whether a frame's tag says it is a blob message. A receiver that is
    /// handed every frame of a link sorts them with this before it decodes
    /// them.
    pub fn is_blob(frame: &[u8]) -> bool {
        frame.first().is_some_and(|tag| *tag >= Self::FIRST_TAG)
    }

    /// Appends the encoding of the message to `out`. A list longer than
    /// its limit is written as it is, and `decode` refuses it.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let tag = match &self.body {
            BlobBody::Have { .. } => HAVE,
            BlobBody::Held { .. } => HELD,
            BlobBody::Want { .. } => WANT,
            BlobBody::Chunk { .. } => CHUNK,
            BlobBody::None { .. } => NONE,
            BlobBody::List { .. } => LIST,
            BlobBody::Names { .. } => NAMES,
            BlobBody::WholeCheck { .. } => WHOLE_CHECK,
            BlobBody::WholeStatement { .. } => WHOLE_STATEMENT,
        };
        out.push(tag);
        put_u64(out, self.cluster_id);
        put_u32(out, self.partition);
        out.extend_from_slice(&self.from.to_le_bytes());
        put_u32(out, self.epoch);
        put_u64(out, self.stint);
        put_u64(out, self.view);
        put_u64(out, self.ask);
        match &self.body {
            BlobBody::Have {
                scope,
                blob,
                sha256,
                expires,
            } => {
                put_u64(out, *scope);
                put_ref(out, blob);
                out.extend_from_slice(sha256);
                put_u64(out, *expires);
            }
            BlobBody::Held { blob, expires } => {
                put_ref(out, blob);
                put_u64(out, *expires);
            }
            BlobBody::Want { blob, offset } => {
                put_ref(out, blob);
                put_u64(out, *offset);
            }
            BlobBody::Chunk {
                blob,
                sha256,
                expires,
                offset,
                crc,
                chunk,
            } => {
                put_ref(out, blob);
                out.extend_from_slice(sha256);
                put_u64(out, *expires);
                put_u64(out, *offset);
                put_u32(out, *crc);
                put_u32(out, chunk.len() as u32);
                out.extend_from_slice(chunk);
            }
            BlobBody::None { blob } => put_ref(out, blob),
            BlobBody::List { after, max, pins } => {
                match after {
                    Some(blob) => {
                        out.push(1);
                        put_ref(out, blob);
                    }
                    None => out.push(0),
                }
                put_u32(out, *max);
                put_u32(out, pins.len() as u32);
                for (partition, lsn) in pins {
                    put_u32(out, *partition);
                    put_u64(out, *lsn);
                }
            }
            BlobBody::Names {
                covers,
                end,
                entries,
            } => {
                out.push(u8::from(*covers));
                out.push(u8::from(*end));
                put_u32(out, entries.len() as u32);
                for entry in entries {
                    put_ref(out, &entry.blob);
                    put_u64(out, entry.expires);
                }
            }
            BlobBody::WholeCheck { nonce, pin_lsn } => {
                put_u64(out, *nonce);
                put_u64(out, *pin_lsn);
            }
            BlobBody::WholeStatement { nonce } => {
                put_u64(out, *nonce);
            }
        }
    }

    /// Reads one blob message that fills `bytes` exactly. A chunk in it is
    /// a slice of `bytes`, not a copy. Nothing is allocated before the
    /// count it depends on is checked against its limit and against the
    /// bytes that are there.
    pub fn decode(bytes: &Bytes) -> Result<BlobMessage, DecodeError> {
        let mut r = Reader { bytes, at: 0 };
        let tag = r.u8()?;
        if !(HAVE..=WHOLE_STATEMENT).contains(&tag) {
            return Err(DecodeError::Malformed("not a blob message"));
        }
        let cluster_id = r.u64()?;
        let partition = r.u32()?;
        let from = r.u16()?;
        let epoch = r.u32()?;
        let stint = r.u64()?;
        let view = r.u64()?;
        let ask = r.u64()?;
        let body = match tag {
            HAVE => BlobBody::Have {
                scope: r.u64()?,
                blob: r.blob()?,
                sha256: r.hash()?,
                expires: r.u64()?,
            },
            HELD => BlobBody::Held {
                blob: r.blob()?,
                expires: r.u64()?,
            },
            WANT => {
                let blob = r.blob()?;
                let offset = r.u64()?;
                if offset > blob.len {
                    return Err(DecodeError::Malformed("an offset past the end of its body"));
                }
                BlobBody::Want { blob, offset }
            }
            CHUNK => {
                let blob = r.blob()?;
                let sha256 = r.hash()?;
                let expires = r.u64()?;
                let offset = r.u64()?;
                let crc = r.u32()?;
                let chunk = r.chunk()?;
                if offset
                    .checked_add(chunk.len() as u64)
                    .is_none_or(|end| end > blob.len)
                {
                    return Err(DecodeError::Malformed("a chunk past the end of its body"));
                }
                if chunk.is_empty() && offset != blob.len {
                    return Err(DecodeError::Malformed(
                        "an empty chunk before the end of its body",
                    ));
                }
                BlobBody::Chunk {
                    blob,
                    sha256,
                    expires,
                    offset,
                    crc,
                    chunk,
                }
            }
            NONE => BlobBody::None { blob: r.blob()? },
            LIST => {
                let after = match r.flag()? {
                    true => Some(r.blob()?),
                    false => None,
                };
                let max = r.u32()?;
                if max == 0 {
                    return Err(DecodeError::Malformed("a list that asks for no names"));
                }
                let n = r.u32()? as usize;
                if n > Self::MAX_PINS {
                    return Err(DecodeError::Malformed(
                        "more positions than a list may carry",
                    ));
                }
                if n * PIN > r.left() {
                    return Err(DecodeError::Malformed("more positions than bytes"));
                }
                let mut pins: Vec<(u32, u64)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let pin = (r.u32()?, r.u64()?);
                    if pins.last().is_some_and(|last| last.0 >= pin.0) {
                        return Err(DecodeError::Malformed("positions out of order"));
                    }
                    pins.push(pin);
                }
                BlobBody::List { after, max, pins }
            }
            NAMES => {
                let covers = r.flag()?;
                let end = r.flag()?;
                let n = r.u32()? as usize;
                if n > Self::MAX_NAMES {
                    return Err(DecodeError::Malformed("more names than a page may carry"));
                }
                if n * NAME > r.left() {
                    return Err(DecodeError::Malformed("more names than bytes"));
                }
                let mut entries: Vec<BlobName> = Vec::with_capacity(n);
                for _ in 0..n {
                    let entry = BlobName {
                        blob: r.blob()?,
                        expires: r.u64()?,
                    };
                    if entries
                        .last()
                        .is_some_and(|last| key(&last.blob) >= key(&entry.blob))
                    {
                        return Err(DecodeError::Malformed("names out of order"));
                    }
                    entries.push(entry);
                }
                BlobBody::Names {
                    covers,
                    end,
                    entries,
                }
            }
            WHOLE_CHECK => {
                let nonce = r.u64()?;
                if nonce == 0 {
                    return Err(DecodeError::Malformed(
                        "a wholeness check with a zero nonce",
                    ));
                }
                let pin_lsn = r.u64()?;
                BlobBody::WholeCheck { nonce, pin_lsn }
            }
            _ => {
                let nonce = r.u64()?;
                if nonce == 0 {
                    return Err(DecodeError::Malformed(
                        "a wholeness statement with a zero nonce",
                    ));
                }
                BlobBody::WholeStatement { nonce }
            }
        };
        if r.left() != 0 {
            return Err(DecodeError::Malformed("bytes after the message"));
        }
        Ok(BlobMessage {
            cluster_id,
            partition,
            from,
            epoch,
            stint,
            view,
            ask,
            body,
        })
    }
}

struct Reader<'a> {
    bytes: &'a Bytes,
    at: usize,
}

impl Reader<'_> {
    fn left(&self) -> usize {
        self.bytes.len() - self.at
    }

    fn take(&mut self, n: usize) -> Result<&[u8], DecodeError> {
        if self.left() < n {
            return Err(DecodeError::Malformed("message cut short"));
        }
        let s = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn flag(&mut self) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::Malformed("a flag is neither 0 nor 1")),
        }
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        let b = self.take(8)?;
        let mut x = [0u8; 8];
        x.copy_from_slice(b);
        Ok(u64::from_le_bytes(x))
    }

    fn hash(&mut self) -> Result<[u8; 32], DecodeError> {
        let b = self.take(32)?;
        let mut x = [0u8; 32];
        x.copy_from_slice(b);
        Ok(x)
    }

    fn blob(&mut self) -> Result<BlobRef, DecodeError> {
        Ok(BlobRef {
            hash: self.hash()?,
            len: self.u64()?,
        })
    }

    fn chunk(&mut self) -> Result<Bytes, DecodeError> {
        let n = self.u32()? as usize;
        if self.left() < n {
            return Err(DecodeError::Malformed("chunk longer than the message"));
        }
        let chunk = self.bytes.slice(self.at..self.at + n);
        self.at += n;
        Ok(chunk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Body, Message, Versions};
    use zr_base::Rng;

    fn blob(n: u8, len: u64) -> BlobRef {
        BlobRef { hash: [n; 32], len }
    }

    fn every_body() -> Vec<BlobBody> {
        vec![
            BlobBody::Have {
                scope: 0x5ec2e7,
                blob: blob(1, 1000),
                sha256: [9; 32],
                expires: 77,
            },
            BlobBody::Held {
                blob: blob(1, 1000),
                expires: 0,
            },
            BlobBody::Want {
                blob: blob(1, 1000),
                offset: 512,
            },
            BlobBody::Want {
                blob: blob(1, 1000),
                offset: 1000,
            },
            BlobBody::Chunk {
                blob: blob(1, 1000),
                sha256: [9; 32],
                expires: 77,
                offset: 990,
                crc: 0x1234_5678,
                chunk: Bytes::from_static(b"ten bytes."),
            },
            BlobBody::Chunk {
                blob: blob(1, 1000),
                sha256: [9; 32],
                expires: 0,
                offset: 1000,
                crc: 0,
                chunk: Bytes::new(),
            },
            BlobBody::Chunk {
                blob: blob(2, 0),
                sha256: [8; 32],
                expires: 5,
                offset: 0,
                crc: 0,
                chunk: Bytes::new(),
            },
            BlobBody::None { blob: blob(3, 44) },
            BlobBody::List {
                after: None,
                max: 256,
                pins: Vec::new(),
            },
            BlobBody::List {
                after: Some(blob(4, 9)),
                max: 1,
                pins: vec![(0, 17), (1, 0), (7, u64::MAX)],
            },
            BlobBody::Names {
                covers: false,
                end: false,
                entries: Vec::new(),
            },
            BlobBody::Names {
                covers: true,
                end: true,
                entries: vec![
                    BlobName {
                        blob: blob(1, 5),
                        expires: 0,
                    },
                    BlobName {
                        blob: blob(1, 6),
                        expires: 12,
                    },
                    BlobName {
                        blob: blob(2, 1),
                        expires: 3,
                    },
                ],
            },
            BlobBody::WholeCheck {
                nonce: 42,
                pin_lsn: 123,
            },
            BlobBody::WholeStatement { nonce: 42 },
        ]
    }

    fn message(body: BlobBody) -> BlobMessage {
        BlobMessage {
            cluster_id: 7,
            partition: 3,
            from: 0x0201,
            epoch: 0x0403_0201,
            stint: 0x0807_0605_0403_0201,
            view: 0x1817_1615_1413_1211,
            ask: 0x1122_3344_5566_7788,
            body,
        }
    }

    fn encoded(m: &BlobMessage) -> Vec<u8> {
        let mut out = Vec::new();
        m.encode(&mut out);
        out
    }

    fn decode(m: &BlobMessage) -> Result<BlobMessage, DecodeError> {
        BlobMessage::decode(&Bytes::from(encoded(m)))
    }

    #[test]
    fn every_blob_message_reads_back_as_it_was_written() {
        let mut tags = Vec::new();
        for body in every_body() {
            let m = message(body);
            let out = encoded(&m);
            tags.push(out[0]);
            assert_eq!(BlobMessage::decode(&Bytes::from(out)).unwrap(), m);
        }
        tags.dedup();
        assert_eq!(tags, vec![64, 65, 66, 67, 68, 69, 70, 71, 72]);
        assert_eq!(BlobMessage::FIRST_TAG, 64);
        assert_eq!(BlobMessage::LAST_TAG, 72);
    }

    #[test]
    fn a_blob_message_cut_short_or_followed_by_more_bytes_is_refused() {
        for body in every_body() {
            let m = message(body);
            let mut out = encoded(&m);
            for cut in 0..out.len() {
                let bytes = Bytes::copy_from_slice(&out[..cut]);
                assert!(BlobMessage::decode(&bytes).is_err(), "{m:?} cut at {cut}");
            }
            out.push(0);
            assert_eq!(
                BlobMessage::decode(&Bytes::from(out)),
                Err(DecodeError::Malformed("bytes after the message")),
                "{m:?}"
            );
        }
    }

    #[test]
    fn a_blob_message_starts_with_the_header_of_every_message_of_the_group() {
        assert_eq!(BlobMessage::HEADER_BYTES, 35);
        for body in every_body() {
            let m = message(body);
            let out = encoded(&m);
            assert_eq!(out[1..9], 7u64.to_le_bytes());
            assert_eq!(out[9..13], 3u32.to_le_bytes());
            // Where a link reads the sender of any frame.
            assert_eq!(out[13..15], 0x0201u16.to_le_bytes());
            // Epoch, sender stint, and view occupy bytes 15..35.
            assert_eq!(out[15..19], m.epoch.to_le_bytes());
            assert_eq!(out[19..27], m.stint.to_le_bytes());
            assert_eq!(out[27..35], m.view.to_le_bytes());
            assert_eq!(out[35..43], m.ask.to_le_bytes());
            assert!(BlobMessage::is_blob(&out));
        }
        assert!(!BlobMessage::is_blob(&[]));
    }

    #[test]
    fn the_sizes_the_settings_are_checked_against_are_those_of_the_encoding() {
        let chunk = message(BlobBody::Chunk {
            blob: blob(1, 1000),
            sha256: [9; 32],
            expires: 77,
            offset: 0,
            crc: 1,
            chunk: Bytes::from(vec![5u8; 300]),
        });
        assert_eq!(encoded(&chunk).len(), BlobMessage::CHUNK_OVERHEAD + 300);
        let list = message(BlobBody::List {
            after: Some(blob(4, 9)),
            max: 10,
            pins: vec![(0, 1), (1, 1), (2, 1)],
        });
        assert_eq!(encoded(&list).len(), BlobMessage::list_bytes(3));
        let names = message(BlobBody::Names {
            covers: true,
            end: false,
            entries: (0..5)
                .map(|n| BlobName {
                    blob: blob(n, 1),
                    expires: 0,
                })
                .collect(),
        });
        assert_eq!(encoded(&names).len(), BlobMessage::names_bytes(5));
    }

    #[test]
    fn a_message_of_the_log_is_not_a_blob_message_and_a_blob_message_is_not_one_of_the_log() {
        for version in Versions::KNOWN.lowest()..=Versions::KNOWN.highest() {
            for body in every_body() {
                let out = Bytes::from(encoded(&message(body)));
                assert_eq!(
                    Message::decode_at(version, &out),
                    Err(DecodeError::UnknownTag(out[0]))
                );
            }
        }
        let version = Versions::RELEASED.highest();
        let of_the_log = Message {
            cluster_id: 7,
            partition: 3,
            from: 2,
            epoch: 0,
            stint: 0,
            view: 9,
            body: Body::Commit {
                commit: 4,
                commit_mem: 4,
                head: 6,
                round: 2,
            },
        };
        let mut out = Vec::new();
        of_the_log.encode_at(version, &mut out).unwrap();
        assert!(!BlobMessage::is_blob(&out));
        assert_eq!(
            BlobMessage::decode(&Bytes::from(out.clone())),
            Err(DecodeError::Malformed("not a blob message"))
        );
        // Whatever tag stands in front of a blob message's bytes, only the
        // defined blob message tags are read.
        let have = encoded(&message(every_body().remove(0)));
        for tag in (0..64).chain(73..=255) {
            let mut frame = have.clone();
            frame[0] = tag;
            assert_eq!(
                BlobMessage::decode(&Bytes::from(frame)),
                Err(DecodeError::Malformed("not a blob message")),
                "tag {tag}"
            );
        }
    }

    #[test]
    fn a_blob_message_carries_its_partition_epoch_stint_and_view() {
        for body in every_body() {
            for partition in [0, 3, 0x1234_5678, u32::MAX] {
                let mut m = message(body.clone());
                m.partition = partition;
                let out = encoded(&m);
                assert_eq!(out[9..13], partition.to_le_bytes());
                assert_eq!(BlobMessage::decode(&Bytes::from(out)).unwrap(), m);
            }
            for epoch in [0, 1, 0x1234_5678, u32::MAX] {
                let mut m = message(body.clone());
                m.epoch = epoch;
                let out = encoded(&m);
                assert_eq!(out[15..19], epoch.to_le_bytes());
                assert_eq!(BlobMessage::decode(&Bytes::from(out)).unwrap(), m);
            }
            for stint in [0, 1, 0x1122_3344_5566_7788, u64::MAX] {
                let mut m = message(body.clone());
                m.stint = stint;
                let out = encoded(&m);
                assert_eq!(out[19..27], stint.to_le_bytes());
                assert_eq!(BlobMessage::decode(&Bytes::from(out)).unwrap(), m);
            }
            for view in [0, 1, 0x8877_6655_4433_2211, u64::MAX] {
                let mut m = message(body.clone());
                m.view = view;
                let out = encoded(&m);
                assert_eq!(out[27..35], view.to_le_bytes());
                assert_eq!(BlobMessage::decode(&Bytes::from(out)).unwrap(), m);
            }
        }
        assert_eq!(
            decode(&message(BlobBody::WholeCheck {
                nonce: 0,
                pin_lsn: 10,
            })),
            Err(DecodeError::Malformed(
                "a wholeness check with a zero nonce"
            ))
        );
        assert_eq!(
            decode(&message(BlobBody::WholeStatement { nonce: 0 })),
            Err(DecodeError::Malformed(
                "a wholeness statement with a zero nonce"
            ))
        );
    }

    #[test]
    fn a_count_larger_than_the_frame_or_than_its_limit_allocates_nothing() {
        let list = |pins: Vec<(u32, u64)>| {
            message(BlobBody::List {
                after: None,
                max: 1,
                pins,
            })
        };
        let names = |entries: Vec<BlobName>| {
            message(BlobBody::Names {
                covers: true,
                end: true,
                entries,
            })
        };
        // A count that the frame does not hold.
        let mut out = encoded(&list(Vec::new()));
        let n = out.len();
        out[n - 4..].copy_from_slice(&100u32.to_le_bytes());
        assert_eq!(
            BlobMessage::decode(&Bytes::from(out.clone())),
            Err(DecodeError::Malformed("more positions than bytes"))
        );
        out[n - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            BlobMessage::decode(&Bytes::from(out)),
            Err(DecodeError::Malformed(
                "more positions than a list may carry"
            ))
        );
        let mut out = encoded(&names(Vec::new()));
        let n = out.len();
        out[n - 4..].copy_from_slice(&100u32.to_le_bytes());
        assert_eq!(
            BlobMessage::decode(&Bytes::from(out.clone())),
            Err(DecodeError::Malformed("more names than bytes"))
        );
        out[n - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            BlobMessage::decode(&Bytes::from(out)),
            Err(DecodeError::Malformed("more names than a page may carry"))
        );

        // A list at its limit is read; one entry more is refused though
        // the frame holds it.
        let pins = |n: usize| (0..n as u32).map(|p| (p, 1)).collect::<Vec<_>>();
        assert!(decode(&list(pins(BlobMessage::MAX_PINS))).is_ok());
        assert_eq!(
            decode(&list(pins(BlobMessage::MAX_PINS + 1))),
            Err(DecodeError::Malformed(
                "more positions than a list may carry"
            ))
        );
        let entries = |n: usize| {
            (0..n as u64)
                .map(|len| BlobName {
                    blob: blob(1, len),
                    expires: 0,
                })
                .collect::<Vec<_>>()
        };
        assert!(decode(&names(entries(BlobMessage::MAX_NAMES))).is_ok());
        assert_eq!(
            decode(&names(entries(BlobMessage::MAX_NAMES + 1))),
            Err(DecodeError::Malformed("more names than a page may carry"))
        );

        // A chunk that says it is longer than the frame.
        let mut out = encoded(&message(BlobBody::Chunk {
            blob: blob(1, u64::MAX),
            sha256: [0; 32],
            expires: 0,
            offset: 0,
            crc: 0,
            chunk: Bytes::from_static(b"abc"),
        }));
        let n = out.len();
        out[n - 7..n - 3].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            BlobMessage::decode(&Bytes::from(out)),
            Err(DecodeError::Malformed("chunk longer than the message"))
        );
    }

    #[test]
    fn a_chunk_or_an_offset_past_the_end_of_its_body_is_refused() {
        let chunk = |offset: u64, len: u64, bytes: &'static [u8]| {
            decode(&message(BlobBody::Chunk {
                blob: blob(1, len),
                sha256: [0; 32],
                expires: 0,
                offset,
                crc: 0,
                chunk: Bytes::from_static(bytes),
            }))
        };
        assert!(chunk(10, 20, b"0123456789").is_ok());
        assert_eq!(
            chunk(11, 20, b"0123456789"),
            Err(DecodeError::Malformed("a chunk past the end of its body"))
        );
        assert_eq!(
            chunk(u64::MAX - 3, u64::MAX, b"0123456789"),
            Err(DecodeError::Malformed("a chunk past the end of its body"))
        );
        assert_eq!(
            chunk(21, 20, b""),
            Err(DecodeError::Malformed("a chunk past the end of its body"))
        );
        // An empty chunk says "I hold it" at the end of the body, and
        // nothing anywhere else.
        assert!(chunk(20, 20, b"").is_ok());
        assert_eq!(
            chunk(19, 20, b""),
            Err(DecodeError::Malformed(
                "an empty chunk before the end of its body"
            ))
        );
        let want = |offset: u64, len: u64| {
            decode(&message(BlobBody::Want {
                blob: blob(1, len),
                offset,
            }))
        };
        assert!(want(20, 20).is_ok());
        assert_eq!(
            want(21, 20),
            Err(DecodeError::Malformed("an offset past the end of its body"))
        );
    }

    #[test]
    fn names_and_positions_that_are_out_of_order_or_repeated_are_refused() {
        let list = |pins: Vec<(u32, u64)>| {
            decode(&message(BlobBody::List {
                after: None,
                max: 1,
                pins,
            }))
        };
        assert!(list(vec![(1, 9), (2, 3)]).is_ok());
        assert_eq!(
            list(vec![(2, 9), (1, 3)]),
            Err(DecodeError::Malformed("positions out of order"))
        );
        assert_eq!(
            list(vec![(1, 9), (1, 9)]),
            Err(DecodeError::Malformed("positions out of order"))
        );
        let names = |blobs: Vec<BlobRef>| {
            decode(&message(BlobBody::Names {
                covers: false,
                end: false,
                entries: blobs
                    .into_iter()
                    .map(|blob| BlobName { blob, expires: 0 })
                    .collect(),
            }))
        };
        // In order of name, and of length under one name.
        assert!(names(vec![blob(1, 9), blob(2, 3), blob(2, 4)]).is_ok());
        assert_eq!(
            names(vec![blob(2, 3), blob(1, 9)]),
            Err(DecodeError::Malformed("names out of order"))
        );
        assert_eq!(
            names(vec![blob(2, 4), blob(2, 3)]),
            Err(DecodeError::Malformed("names out of order"))
        );
        assert_eq!(
            names(vec![blob(2, 3), blob(2, 3)]),
            Err(DecodeError::Malformed("names out of order"))
        );
    }

    #[test]
    fn a_flag_that_is_neither_0_nor_1_and_a_list_that_asks_for_no_names_are_refused() {
        let names = encoded(&message(BlobBody::Names {
            covers: true,
            end: true,
            entries: Vec::new(),
        }));
        for at in [HEAD, HEAD + 1] {
            let mut frame = names.clone();
            frame[at] = 2;
            assert_eq!(
                BlobMessage::decode(&Bytes::from(frame)),
                Err(DecodeError::Malformed("a flag is neither 0 nor 1"))
            );
        }
        let mut list = encoded(&message(BlobBody::List {
            after: None,
            max: 1,
            pins: Vec::new(),
        }));
        list[HEAD] = 7;
        assert_eq!(
            BlobMessage::decode(&Bytes::from(list)),
            Err(DecodeError::Malformed("a flag is neither 0 nor 1"))
        );
        assert_eq!(
            decode(&message(BlobBody::List {
                after: None,
                max: 0,
                pins: Vec::new(),
            })),
            Err(DecodeError::Malformed("a list that asks for no names"))
        );
    }

    /// A message made from the generator's numbers: every kind, with lists
    /// and chunks of every small size.
    fn random_message(rng: &mut Rng) -> BlobMessage {
        let mut hash = [0u8; 32];
        rng.fill(&mut hash);
        let len = rng.below(5000);
        let blob = BlobRef { hash, len };
        let mut sha256 = [0u8; 32];
        rng.fill(&mut sha256);
        let body = match rng.below(9) {
            0 => BlobBody::Have {
                scope: rng.next_u64(),
                blob,
                sha256,
                expires: rng.next_u64(),
            },
            1 => BlobBody::Held {
                blob,
                expires: rng.below(3),
            },
            2 => BlobBody::Want {
                blob,
                offset: rng.below(len + 1),
            },
            3 => {
                let offset = rng.below(len + 1);
                let size = match len - offset {
                    0 => 0,
                    left => rng.range(1, left.min(300)),
                };
                let mut chunk = vec![0u8; size as usize];
                rng.fill(&mut chunk);
                BlobBody::Chunk {
                    blob,
                    sha256,
                    expires: rng.next_u64(),
                    offset,
                    crc: rng.next_u64() as u32,
                    chunk: Bytes::from(chunk),
                }
            }
            4 => BlobBody::None { blob },
            5 => BlobBody::List {
                after: rng.chance(1, 2).then_some(blob),
                max: rng.range(1, 5000) as u32,
                pins: (0..rng.below(12) as u32)
                    .map(|p| (p * 3, rng.next_u64()))
                    .collect(),
            },
            6 => BlobBody::Names {
                covers: rng.chance(1, 2),
                end: rng.chance(1, 2),
                entries: (0..rng.below(12))
                    .map(|n| BlobName {
                        blob: BlobRef { hash, len: len + n },
                        expires: rng.below(3),
                    })
                    .collect(),
            },
            7 => BlobBody::WholeCheck {
                nonce: rng.next_u64().max(1),
                pin_lsn: rng.next_u64(),
            },
            _ => BlobBody::WholeStatement {
                nonce: rng.next_u64().max(1),
            },
        };
        BlobMessage {
            cluster_id: rng.next_u64(),
            partition: rng.next_u64() as u32,
            from: rng.below(15) as u16,
            epoch: rng.next_u64() as u32,
            stint: rng.next_u64(),
            view: rng.next_u64(),
            ask: rng.next_u64(),
            body,
        }
    }

    /// Decodes a frame, and holds the decoder to its promise: what it
    /// accepts is written back as the same bytes.
    fn decode_and_check(frame: Vec<u8>) -> bool {
        let bytes = Bytes::from(frame);
        match BlobMessage::decode(&bytes) {
            Ok(m) => {
                assert_eq!(encoded(&m), bytes[..], "{m:?}");
                true
            }
            Err(_) => false,
        }
    }

    #[test]
    fn random_and_damaged_frames_never_panic_and_what_is_accepted_is_written_back_the_same() {
        let mut rng = Rng::new(0x000b_10b5_eed5);
        let (mut whole, mut damaged_taken, mut random_taken) = (0u32, 0u32, 0u32);
        for _ in 0..20_000 {
            // A message as a replica would send it.
            let m = random_message(&mut rng);
            let good = encoded(&m);
            assert_eq!(BlobMessage::decode(&Bytes::from(good.clone())).unwrap(), m);
            whole += 1;

            // The same frame, damaged: bytes changed, a bit flipped, the
            // end cut off, bytes added, or a count overwritten.
            let mut frame = good.clone();
            match rng.below(5) {
                0 => {
                    for _ in 0..rng.range(1, 4) {
                        let at = rng.below(frame.len() as u64) as usize;
                        frame[at] = rng.next_u64() as u8;
                    }
                }
                1 => {
                    let at = rng.below(frame.len() as u64) as usize;
                    frame[at] ^= 1 << rng.below(8);
                }
                2 => frame.truncate(rng.below(frame.len() as u64) as usize),
                3 => {
                    for _ in 0..rng.range(1, 9) {
                        frame.push(rng.next_u64() as u8);
                    }
                }
                _ => {
                    let at = rng.below(frame.len() as u64) as usize;
                    let end = (at + 4).min(frame.len());
                    let wild = rng.next_u64().to_le_bytes();
                    frame[at..end].copy_from_slice(&wild[..end - at]);
                }
            }
            if decode_and_check(frame) {
                damaged_taken += 1;
            }

            // Bytes of no message at all, half of them behind a header
            // that would pass.
            let mut frame = vec![0u8; rng.below(200) as usize];
            rng.fill(&mut frame);
            if rng.chance(1, 2) && frame.len() >= HEAD {
                frame[0] = rng.range(64, 72) as u8;
            }
            if decode_and_check(frame) {
                random_taken += 1;
            }
        }
        // Damage that leaves a frame well formed (another offset, another
        // expiry) is taken, and must be: the decoder judges the form.
        assert_eq!(whole, 20_000);
        assert!(damaged_taken > 0);
        assert!(damaged_taken < 20_000);
        let _ = random_taken;
    }
}
