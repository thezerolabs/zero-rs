//! The messages replicas send each other, and their encoding.
//!
//! Every message carries the cluster, the partition, the sender and the
//! sender's view. A position is the position of a record; a batch is named
//! by its first position and its chain hash. Batches travel as the bytes the
//! log stores, and every one is checked against the chain before it is kept.
//! A snapshot travels as the bytes of its file, in chunks, each checked by
//! its CRC-32C as it comes and the whole file by its own checksums before it
//! is installed.

use std::fmt;

use bytes::Bytes;
use zr_core::Lsn;
use zr_wal::batch::BatchHeader;

/// One message between two replicas of a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// The cluster of the sender.
    pub cluster_id: u64,
    /// The partition whose group the sender belongs to.
    pub partition: u32,
    /// The sender's replica number.
    pub from: u16,
    /// The sender's view.
    pub view: u64,
    /// What the message says.
    pub body: Body,
}

/// What a message says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// From the primary: a batch to append after the one before it, and the
    /// commit point.
    Prepare {
        /// The primary's commit point.
        commit: u64,
        /// The batch, as the log stores it.
        frame: Bytes,
    },
    /// To the primary: the sender's log matches the primary's up to `head`,
    /// whose chain hash is `hash`, and holds it durably in this view. A head
    /// of 0 acknowledges nothing and only answers heartbeat `round`.
    PrepareOk {
        /// The last position acknowledged.
        head: u64,
        /// The chain hash there.
        hash: u64,
        /// The latest heartbeat round the sender has seen.
        round: u64,
        /// For how long, from when it sent this, the sender takes no part
        /// in a view change, in nanoseconds of its clock: its lease to the
        /// primary. 0 promises nothing.
        lease: u64,
    },
    /// From the primary, every heartbeat and for each read: the commit
    /// point, how far the primary's log goes, and the heartbeat round.
    Commit {
        /// The primary's commit point.
        commit: u64,
        /// The last position of the primary's log.
        head: u64,
        /// The heartbeat round, answered by each backup.
        round: u64,
    },
    /// The sender has started a view change to the message's view.
    StartViewChange,
    /// To the primary of the new view: the sender's log, for choosing the
    /// log the view starts from.
    DoViewChange {
        /// The last view in which the sender's log was accepted.
        log_view: u64,
        /// The sender's commit point.
        commit: u64,
        /// The last position of the sender's log. Where `whole` is false
        /// its last batch may end later: a batch whose header is gone is
        /// taken to end where it starts.
        head: u64,
        /// The chain hash there, or 0 where it is not known.
        head_hash: u64,
        /// Whether the sender's log may be the one the view starts from:
        /// the chain hash of every batch known, and every batch above the
        /// commit point intact. A log that is not whole is never chosen.
        /// Its head is at least the first position of its last batch: exact
        /// unless that batch lost its header (D315).
        whole: bool,
    },
    /// From the new primary: the view has started, with this log.
    StartView {
        /// The new primary's commit point.
        commit: u64,
        /// The last position of the new primary's log.
        head: u64,
    },
    /// Asks for the headers of the batches after position `after`.
    HeadersRequest {
        /// The last position before the batches wanted.
        after: u64,
    },
    /// The headers of the sender's batches after `after`, as many as fit.
    Headers {
        /// Whether the sender is in normal status in its view.
        normal: bool,
        /// The sender's log view.
        log_view: u64,
        /// The last position of the sender's log.
        head: u64,
        /// The chain hash there.
        head_hash: u64,
        /// The position the headers follow.
        after: u64,
        /// The chain hash at `after` in the sender's log.
        after_hash: u64,
        /// The last position the sender released: its log starts after
        /// it. When `after` is below it the sender has no headers to give,
        /// and the asker needs a snapshot unless its own log reaches it.
        base: u64,
        /// The chain hash at `base`.
        base_hash: u64,
        /// The headers, in order. Fewer than asked for when the sender
        /// cannot tell what follows.
        headers: Vec<BatchHeader>,
    },
    /// Asks for the batch at `first` whose chain hash is `hash`.
    RepairRequest {
        /// The batch's first position.
        first: u64,
        /// Its chain hash.
        hash: u64,
    },
    /// The batch asked for, or `None` if the sender does not hold it intact.
    Repair {
        /// The batch's first position.
        first: u64,
        /// Its chain hash.
        hash: u64,
        /// The last position the sender released. A batch at or below it is
        /// held by the sender's snapshots, not by its log.
        base: u64,
        /// The batch, as the log stores it.
        frame: Option<Bytes>,
    },
    /// From a replica that does not trust its own state: which view is the
    /// group in?
    Recovery {
        /// A number the answers must repeat.
        nonce: u64,
    },
    /// The answer of a replica in normal status to a recovery.
    RecoveryResponse {
        /// The nonce of the recovery.
        nonce: u64,
        /// The sender's commit point.
        commit: u64,
        /// The last position of the sender's log.
        head: u64,
    },
    /// A chunk of the sender's snapshot taken at `snap_lsn`, for a replica
    /// that needs what the sender's log no longer holds. A `total_len` of 0
    /// says the sender has no such snapshot to give.
    InstallSnap {
        /// The position the snapshot was taken at. 0 with no snapshot.
        snap_lsn: u64,
        /// The length of the snapshot's file.
        total_len: u64,
        /// The last position at or before `snap_lsn` where a batch of the
        /// sender's log ends: the receiver's log starts after it.
        base: u64,
        /// The chain hash at `base`, which the batch after it must name as
        /// its parent.
        base_hash: u64,
        /// Where the chunk starts in the file.
        offset: u64,
        /// The CRC-32C of the chunk.
        crc: u32,
        /// The bytes.
        chunk: Bytes,
    },
    /// Asks for the chunks of a snapshot from `offset` on: those of the
    /// sender's newest snapshot when `snap_lsn` is 0.
    SnapRequest {
        /// The position of the snapshot wanted, or 0 for the newest.
        snap_lsn: u64,
        /// Where in its file to start.
        offset: u64,
    },
    /// From a replica whose wait for its primary, or for the view it is
    /// changing to, has run out: has the receiver stopped hearing from it
    /// too? The sender has not raised its view, and does so only when
    /// enough of its peers say yes.
    PreVote {
        /// A number the answers must repeat.
        nonce: u64,
    },
    /// The answer to a pre-vote.
    PreVoteAnswer {
        /// The nonce of the pre-vote.
        nonce: u64,
        /// Whether the sender has not heard from the primary for an
        /// election timeout either, and would take part in a view change.
        yes: bool,
    },
}

/// Why bytes are not a message.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for DecodeError {}

const PREPARE: u8 = 1;
const PREPARE_OK: u8 = 2;
const COMMIT: u8 = 3;
const START_VIEW_CHANGE: u8 = 4;
const DO_VIEW_CHANGE: u8 = 5;
const START_VIEW: u8 = 6;
const HEADERS_REQUEST: u8 = 7;
const HEADERS: u8 = 8;
const REPAIR_REQUEST: u8 = 9;
const REPAIR: u8 = 10;
const RECOVERY: u8 = 11;
const RECOVERY_RESPONSE: u8 = 12;
const INSTALL_SNAP: u8 = 13;
const SNAP_REQUEST: u8 = 14;
const PRE_VOTE: u8 = 15;
const PRE_VOTE_ANSWER: u8 = 16;

/// The size of one header in a Headers message.
const HEADER_BYTES: usize = 36;

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn put_frame(out: &mut Vec<u8>, frame: &Bytes) {
    put_u32(out, frame.len() as u32);
    out.extend_from_slice(frame);
}

impl Message {
    /// Appends the encoding of the message to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let tag = match &self.body {
            Body::Prepare { .. } => PREPARE,
            Body::PrepareOk { .. } => PREPARE_OK,
            Body::Commit { .. } => COMMIT,
            Body::StartViewChange => START_VIEW_CHANGE,
            Body::DoViewChange { .. } => DO_VIEW_CHANGE,
            Body::StartView { .. } => START_VIEW,
            Body::HeadersRequest { .. } => HEADERS_REQUEST,
            Body::Headers { .. } => HEADERS,
            Body::RepairRequest { .. } => REPAIR_REQUEST,
            Body::Repair { .. } => REPAIR,
            Body::Recovery { .. } => RECOVERY,
            Body::RecoveryResponse { .. } => RECOVERY_RESPONSE,
            Body::InstallSnap { .. } => INSTALL_SNAP,
            Body::SnapRequest { .. } => SNAP_REQUEST,
            Body::PreVote { .. } => PRE_VOTE,
            Body::PreVoteAnswer { .. } => PRE_VOTE_ANSWER,
        };
        out.push(tag);
        put_u64(out, self.cluster_id);
        put_u32(out, self.partition);
        out.extend_from_slice(&self.from.to_le_bytes());
        put_u64(out, self.view);
        match &self.body {
            Body::Prepare { commit, frame } => {
                put_u64(out, *commit);
                put_frame(out, frame);
            }
            Body::PrepareOk {
                head,
                hash,
                round,
                lease,
            } => {
                put_u64(out, *head);
                put_u64(out, *hash);
                put_u64(out, *round);
                put_u64(out, *lease);
            }
            Body::Commit {
                commit,
                head,
                round,
            } => {
                put_u64(out, *commit);
                put_u64(out, *head);
                put_u64(out, *round);
            }
            Body::StartViewChange => {}
            Body::DoViewChange {
                log_view,
                commit,
                head,
                head_hash,
                whole,
            } => {
                put_u64(out, *log_view);
                put_u64(out, *commit);
                put_u64(out, *head);
                put_u64(out, *head_hash);
                out.push(u8::from(*whole));
            }
            Body::StartView { commit, head } => {
                put_u64(out, *commit);
                put_u64(out, *head);
            }
            Body::HeadersRequest { after } => put_u64(out, *after),
            Body::Headers {
                normal,
                log_view,
                head,
                head_hash,
                after,
                after_hash,
                base,
                base_hash,
                headers,
            } => {
                out.push(u8::from(*normal));
                put_u64(out, *log_view);
                put_u64(out, *head);
                put_u64(out, *head_hash);
                put_u64(out, *after);
                put_u64(out, *after_hash);
                put_u64(out, *base);
                put_u64(out, *base_hash);
                let n = headers.len().min(u16::MAX as usize);
                out.extend_from_slice(&(n as u16).to_le_bytes());
                for h in &headers[..n] {
                    put_u64(out, h.first.0);
                    put_u32(out, h.count);
                    put_u64(out, h.view);
                    put_u64(out, h.parent);
                    put_u32(out, h.body_len);
                    put_u32(out, h.body_crc);
                }
            }
            Body::RepairRequest { first, hash } => {
                put_u64(out, *first);
                put_u64(out, *hash);
            }
            Body::Repair {
                first,
                hash,
                base,
                frame,
            } => {
                put_u64(out, *first);
                put_u64(out, *hash);
                put_u64(out, *base);
                match frame {
                    Some(frame) => {
                        out.push(1);
                        put_frame(out, frame);
                    }
                    None => out.push(0),
                }
            }
            Body::Recovery { nonce } => put_u64(out, *nonce),
            Body::RecoveryResponse {
                nonce,
                commit,
                head,
            } => {
                put_u64(out, *nonce);
                put_u64(out, *commit);
                put_u64(out, *head);
            }
            Body::InstallSnap {
                snap_lsn,
                total_len,
                base,
                base_hash,
                offset,
                crc,
                chunk,
            } => {
                put_u64(out, *snap_lsn);
                put_u64(out, *total_len);
                put_u64(out, *base);
                put_u64(out, *base_hash);
                put_u64(out, *offset);
                put_u32(out, *crc);
                put_frame(out, chunk);
            }
            Body::SnapRequest { snap_lsn, offset } => {
                put_u64(out, *snap_lsn);
                put_u64(out, *offset);
            }
            Body::PreVote { nonce } => put_u64(out, *nonce),
            Body::PreVoteAnswer { nonce, yes } => {
                put_u64(out, *nonce);
                out.push(u8::from(*yes));
            }
        }
    }

    /// Reads one message that fills `bytes` exactly. Batches in it are
    /// slices of `bytes`, not copies. Nothing is allocated before the
    /// lengths it depends on are checked against what is there.
    pub fn decode(bytes: &Bytes) -> Result<Message, DecodeError> {
        let mut r = Reader { bytes, at: 0 };
        let tag = r.u8()?;
        let cluster_id = r.u64()?;
        let partition = r.u32()?;
        let from = r.u16()?;
        let view = r.u64()?;
        let body = match tag {
            PREPARE => Body::Prepare {
                commit: r.u64()?,
                frame: r.frame()?,
            },
            PREPARE_OK => Body::PrepareOk {
                head: r.u64()?,
                hash: r.u64()?,
                round: r.u64()?,
                lease: r.u64()?,
            },
            COMMIT => Body::Commit {
                commit: r.u64()?,
                head: r.u64()?,
                round: r.u64()?,
            },
            START_VIEW_CHANGE => Body::StartViewChange,
            DO_VIEW_CHANGE => Body::DoViewChange {
                log_view: r.u64()?,
                commit: r.u64()?,
                head: r.u64()?,
                head_hash: r.u64()?,
                whole: match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError("a flag is neither 0 nor 1")),
                },
            },
            START_VIEW => Body::StartView {
                commit: r.u64()?,
                head: r.u64()?,
            },
            HEADERS_REQUEST => Body::HeadersRequest { after: r.u64()? },
            HEADERS => {
                let normal = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError("a flag is neither 0 nor 1")),
                };
                let log_view = r.u64()?;
                let head = r.u64()?;
                let head_hash = r.u64()?;
                let after = r.u64()?;
                let after_hash = r.u64()?;
                let base = r.u64()?;
                let base_hash = r.u64()?;
                let n = r.u16()? as usize;
                if n * HEADER_BYTES > r.left() {
                    return Err(DecodeError("more headers than bytes"));
                }
                let mut headers = Vec::with_capacity(n);
                for _ in 0..n {
                    let h = BatchHeader {
                        first: Lsn(r.u64()?),
                        count: r.u32()?,
                        view: r.u64()?,
                        parent: r.u64()?,
                        body_len: r.u32()?,
                        body_crc: r.u32()?,
                    };
                    if h.first.0 == 0
                        || h.count == 0
                        || h.first.0.checked_add(u64::from(h.count)).is_none()
                    {
                        return Err(DecodeError("a header names no positions"));
                    }
                    headers.push(h);
                }
                Body::Headers {
                    normal,
                    log_view,
                    head,
                    head_hash,
                    after,
                    after_hash,
                    base,
                    base_hash,
                    headers,
                }
            }
            REPAIR_REQUEST => Body::RepairRequest {
                first: r.u64()?,
                hash: r.u64()?,
            },
            REPAIR => {
                let first = r.u64()?;
                let hash = r.u64()?;
                let base = r.u64()?;
                let frame = match r.u8()? {
                    0 => None,
                    1 => Some(r.frame()?),
                    _ => return Err(DecodeError("a flag is neither 0 nor 1")),
                };
                Body::Repair {
                    first,
                    hash,
                    base,
                    frame,
                }
            }
            RECOVERY => Body::Recovery { nonce: r.u64()? },
            RECOVERY_RESPONSE => Body::RecoveryResponse {
                nonce: r.u64()?,
                commit: r.u64()?,
                head: r.u64()?,
            },
            INSTALL_SNAP => {
                let snap_lsn = r.u64()?;
                let total_len = r.u64()?;
                let base = r.u64()?;
                let base_hash = r.u64()?;
                let offset = r.u64()?;
                let crc = r.u32()?;
                let chunk = r.frame()?;
                if offset
                    .checked_add(chunk.len() as u64)
                    .is_none_or(|end| end > total_len)
                {
                    return Err(DecodeError("a chunk past the end of its snapshot"));
                }
                if base > snap_lsn {
                    return Err(DecodeError("a snapshot whose base is after it"));
                }
                Body::InstallSnap {
                    snap_lsn,
                    total_len,
                    base,
                    base_hash,
                    offset,
                    crc,
                    chunk,
                }
            }
            SNAP_REQUEST => Body::SnapRequest {
                snap_lsn: r.u64()?,
                offset: r.u64()?,
            },
            PRE_VOTE => Body::PreVote { nonce: r.u64()? },
            PRE_VOTE_ANSWER => {
                let nonce = r.u64()?;
                let yes = match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(DecodeError("a flag is neither 0 nor 1")),
                };
                Body::PreVoteAnswer { nonce, yes }
            }
            _ => return Err(DecodeError("unknown message")),
        };
        if r.left() != 0 {
            return Err(DecodeError("bytes after the message"));
        }
        Ok(Message {
            cluster_id,
            partition,
            from,
            view,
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
            return Err(DecodeError("message cut short"));
        }
        let s = &self.bytes[self.at..self.at + n];
        self.at += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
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

    fn frame(&mut self) -> Result<Bytes, DecodeError> {
        let n = self.u32()? as usize;
        if self.left() < n {
            return Err(DecodeError("batch longer than the message"));
        }
        let frame = self.bytes.slice(self.at..self.at + n);
        self.at += n;
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::Records;
    use zr_wal::batch::{check_batch, encode_batch};

    fn frame() -> Bytes {
        let mut r = Records::new();
        r.push(b"one");
        r.push(b"two");
        let mut out = Vec::new();
        encode_batch(&mut out, Lsn(5), 2, 77, &r);
        Bytes::from(out)
    }

    fn every_body() -> Vec<Body> {
        let h = check_batch(&frame()).unwrap();
        vec![
            Body::Prepare {
                commit: 3,
                frame: frame(),
            },
            Body::PrepareOk {
                head: 6,
                hash: 99,
                round: 4,
                lease: 100_000_000,
            },
            Body::Commit {
                commit: 4,
                head: 6,
                round: 2,
            },
            Body::StartViewChange,
            Body::DoViewChange {
                log_view: 1,
                commit: 2,
                head: 6,
                head_hash: 5,
                whole: true,
            },
            Body::DoViewChange {
                log_view: 1,
                commit: 2,
                head: 4,
                head_hash: 0,
                whole: false,
            },
            Body::StartView { commit: 2, head: 6 },
            Body::HeadersRequest { after: 4 },
            Body::Headers {
                normal: true,
                log_view: 2,
                head: 6,
                head_hash: 8,
                after: 4,
                after_hash: 77,
                base: 3,
                base_hash: 41,
                headers: vec![h, h],
            },
            Body::Headers {
                normal: false,
                log_view: 0,
                head: 0,
                head_hash: 0,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: Vec::new(),
            },
            Body::RepairRequest { first: 5, hash: 9 },
            Body::Repair {
                first: 5,
                hash: 9,
                base: 0,
                frame: Some(frame()),
            },
            Body::Repair {
                first: 5,
                hash: 9,
                base: 11,
                frame: None,
            },
            Body::Recovery { nonce: 12 },
            Body::RecoveryResponse {
                nonce: 12,
                commit: 3,
                head: 6,
            },
            Body::InstallSnap {
                snap_lsn: 40,
                total_len: 100,
                base: 38,
                base_hash: 0xabc,
                offset: 64,
                crc: 0x1234_5678,
                chunk: Bytes::from_static(b"thirty-six bytes of a snapshot file"),
            },
            Body::InstallSnap {
                snap_lsn: 0,
                total_len: 0,
                base: 0,
                base_hash: 0,
                offset: 0,
                crc: 0,
                chunk: Bytes::new(),
            },
            Body::SnapRequest {
                snap_lsn: 40,
                offset: 64,
            },
            Body::PreVote { nonce: 13 },
            Body::PreVoteAnswer {
                nonce: 13,
                yes: true,
            },
            Body::PreVoteAnswer {
                nonce: 13,
                yes: false,
            },
        ]
    }

    #[test]
    fn every_message_reads_back_as_it_was_written() {
        for body in every_body() {
            let m = Message {
                cluster_id: 7,
                partition: 3,
                from: 2,
                view: 9,
                body,
            };
            let mut out = Vec::new();
            m.encode(&mut out);
            let bytes = Bytes::from(out);
            assert_eq!(Message::decode(&bytes).unwrap(), m);
        }
    }

    #[test]
    fn a_message_cut_short_or_followed_by_more_bytes_is_refused() {
        for body in every_body() {
            let m = Message {
                cluster_id: 7,
                partition: 3,
                from: 2,
                view: 9,
                body,
            };
            let mut out = Vec::new();
            m.encode(&mut out);
            for cut in 0..out.len() {
                let bytes = Bytes::copy_from_slice(&out[..cut]);
                assert!(Message::decode(&bytes).is_err(), "{m:?} cut at {cut}");
            }
            out.push(0);
            assert!(Message::decode(&Bytes::from(out)).is_err());
        }
        assert!(Message::decode(&Bytes::from_static(&[0; 40])).is_err());
    }

    #[test]
    fn a_do_view_change_whose_flag_is_neither_0_nor_1_is_refused() {
        for whole in [false, true] {
            let m = Message {
                cluster_id: 7,
                partition: 3,
                from: 2,
                view: 9,
                body: Body::DoViewChange {
                    log_view: 1,
                    commit: 2,
                    head: 6,
                    head_hash: 5,
                    whole,
                },
            };
            let mut out = Vec::new();
            m.encode(&mut out);
            assert_eq!(
                out.last(),
                Some(&u8::from(whole)),
                "the flag is the last byte"
            );
            *out.last_mut().unwrap() = 2;
            assert_eq!(
                Message::decode(&Bytes::from(out)),
                Err(DecodeError("a flag is neither 0 nor 1"))
            );
        }
    }

    #[test]
    fn a_do_view_change_without_its_last_byte_is_refused_as_cut_short() {
        // A DoViewChange without the flag that says whether the log is
        // whole is the form a peer sends that has no such flag. With no
        // version to tell it by, it is refused, not taken as either: a head
        // taken as exact when it is not could start a view from a log that
        // cannot serve it.
        for whole in [false, true] {
            let m = Message {
                cluster_id: 7,
                partition: 3,
                from: 2,
                view: 9,
                body: Body::DoViewChange {
                    log_view: 1,
                    commit: 2,
                    head: 6,
                    head_hash: 5,
                    whole,
                },
            };
            let mut out = Vec::new();
            m.encode(&mut out);
            assert_eq!(
                out.pop(),
                Some(u8::from(whole)),
                "the flag is the last byte"
            );
            assert_eq!(
                Message::decode(&Bytes::from(out)),
                Err(DecodeError("message cut short"))
            );
        }
    }

    #[test]
    fn a_count_of_headers_larger_than_the_message_allocates_nothing() {
        let m = Message {
            cluster_id: 1,
            partition: 0,
            from: 0,
            view: 0,
            body: Body::Headers {
                normal: true,
                log_view: 0,
                head: 0,
                head_hash: 0,
                after: 0,
                after_hash: 0,
                base: 0,
                base_hash: 0,
                headers: Vec::new(),
            },
        };
        let mut out = Vec::new();
        m.encode(&mut out);
        let n = out.len();
        out[n - 2..].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(
            Message::decode(&Bytes::from(out)),
            Err(DecodeError("more headers than bytes"))
        );
    }

    #[test]
    fn a_chunk_that_reaches_past_its_snapshot_or_a_base_after_the_snapshot_is_refused() {
        let chunk = |offset: u64, total_len: u64, base: u64| Message {
            cluster_id: 1,
            partition: 0,
            from: 0,
            view: 0,
            body: Body::InstallSnap {
                snap_lsn: 10,
                total_len,
                base,
                base_hash: 0,
                offset,
                crc: 0,
                chunk: Bytes::from_static(b"0123456789"),
            },
        };
        let decode = |m: Message| {
            let mut out = Vec::new();
            m.encode(&mut out);
            Message::decode(&Bytes::from(out))
        };
        assert!(decode(chunk(10, 20, 10)).is_ok());
        assert_eq!(
            decode(chunk(11, 20, 10)),
            Err(DecodeError("a chunk past the end of its snapshot"))
        );
        assert_eq!(
            decode(chunk(u64::MAX - 3, u64::MAX, 10)),
            Err(DecodeError("a chunk past the end of its snapshot"))
        );
        assert_eq!(
            decode(chunk(0, 20, 11)),
            Err(DecodeError("a snapshot whose base is after it"))
        );
    }
}
