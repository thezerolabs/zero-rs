//! The messages replicas send each other, and their encoding.
//!
//! Every message carries the cluster, the partition, the sender and the
//! sender's view. A position is the position of a record; a batch is named
//! by its first position and its chain hash. Batches travel as the bytes the
//! log stores, and every one is checked against the chain before it is kept.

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
        /// The last position of the sender's log.
        head: u64,
        /// The chain hash there.
        head_hash: u64,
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
            Body::PrepareOk { head, hash, round } => {
                put_u64(out, *head);
                put_u64(out, *hash);
                put_u64(out, *round);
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
            } => {
                put_u64(out, *log_view);
                put_u64(out, *commit);
                put_u64(out, *head);
                put_u64(out, *head_hash);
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
                headers,
            } => {
                out.push(u8::from(*normal));
                put_u64(out, *log_view);
                put_u64(out, *head);
                put_u64(out, *head_hash);
                put_u64(out, *after);
                put_u64(out, *after_hash);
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
            Body::Repair { first, hash, frame } => {
                put_u64(out, *first);
                put_u64(out, *hash);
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
                let frame = match r.u8()? {
                    0 => None,
                    1 => Some(r.frame()?),
                    _ => return Err(DecodeError("a flag is neither 0 nor 1")),
                };
                Body::Repair { first, hash, frame }
            }
            RECOVERY => Body::Recovery { nonce: r.u64()? },
            RECOVERY_RESPONSE => Body::RecoveryResponse {
                nonce: r.u64()?,
                commit: r.u64()?,
                head: r.u64()?,
            },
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
                headers: vec![h, h],
            },
            Body::Headers {
                normal: false,
                log_view: 0,
                head: 0,
                head_hash: 0,
                after: 0,
                after_hash: 0,
                headers: Vec::new(),
            },
            Body::RepairRequest { first: 5, hash: 9 },
            Body::Repair {
                first: 5,
                hash: 9,
                frame: Some(frame()),
            },
            Body::Repair {
                first: 5,
                hash: 9,
                frame: None,
            },
            Body::Recovery { nonce: 12 },
            Body::RecoveryResponse {
                nonce: 12,
                commit: 3,
                head: 6,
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
}
