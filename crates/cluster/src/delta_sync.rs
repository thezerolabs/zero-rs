//! Sans-IO bidirectional causal WAL delta synchronization state machine.
//!
//! Coordinates resumable, scope-filtered, version-negotiated WAL delta
//! streaming between hubs and intermittently connected edge spokes without
//! performing any I/O or reading the system clock:
//!
//! * **Bidirectional & resumable:** Each [`DeltaSyncSession`] tracks per-origin
//!   high-water [`DeltaCursor`]s (`BTreeMap<NodeId, DeltaCursor>`) and a
//!   bounded idempotency deduplication set over both 256-bit caller
//!   `idempotency_key`s (`[u8; 32]`) and `(origin_node, origin_seq)` pairs.
//!   Combined with per-connection session epochs and contiguous batch sequence
//!   reordering, arbitrary disconnections, packet drops, duplicate deliveries,
//!   and out-of-order arrivals yield zero data loss and zero duplicate commits.
//! * **Cursors a peer sends:** The session's own cursor for an origin says
//!   how far it holds every record of that origin, whichever peer sent them.
//!   A record moves it only when it is the record right after it, and a
//!   batch's high-water cursor only as far as the session holds every record
//!   up to it, or all the way for the peer's own origin on a link that
//!   carries every scope the session syncs. The rest of a cursor is kept per
//!   link and origin, told back to that peer only, and drops only that
//!   peer's records at or below it, so a cursor one peer sends cannot stop
//!   the session taking an origin's records from another, or from another
//!   scope. What a peer says of its own cursors decides only what is sent to
//!   that peer, both are cleared when a hello agrees another scope, and each
//!   peer's maps hold at most [`DeltaSyncConfig::max_peer_cursors`] origins.
//! * **What a peer is trusted with:** Records are not signed. The session
//!   takes a message's `from_node` as the peer's identity, so the driver
//!   must give it only messages from a link it has authenticated as that
//!   node. A peer can send records it says another origin wrote. Such a
//!   record is committed as that origin's, at the sequence it claims, in the
//!   scope the link carries, and that origin's own record of the same
//!   sequence is then dropped as a duplicate, whatever its scope. Only
//!   records of this node's own origin are refused from peers. Peers are to
//!   be trusted with the records they relay.
//! * **Many origins:** A message carries at most
//!   [`MAX_DELTA_BATCH_CURSORS`] cursors. A session that holds more tells a
//!   peer the cursors of the origins the peer has just sent first, then the
//!   others in turn over the messages that follow, and a wave whose closing
//!   cursors do not fit one batch ends with batches that carry cursors
//!   only. A receiver merges whatever cursors a message holds, so a part of
//!   the list is as good as the whole: until a peer has been told an
//!   origin's cursor it may send that origin's records once more, and they
//!   are dropped as duplicates.
//! * **Bounded state:** A session keeps its own cursors for at most
//!   [`DeltaSyncConfig::max_origins`] origins besides its own, and state for
//!   at most [`DeltaSyncConfig::max_peers`] peers. Past the first, an
//!   origin's records are still taken and its cursor is kept for the link
//!   that sent it; past the second, a hello from a new peer is refused with
//!   [`RefusalCode::Overloaded`].
//! * **`N-2`..`N` wire version compatibility:** Handshakes negotiate wire
//!   versions from [`PeerWireCaps`] (compatible with [`RollingUpgradeState`]),
//!   downgrading emitted delta frames to `min(local_max, peer_max)` while
//!   enforcing `>= min_supported_ver` and refusing too-old peers with
//!   [`DeltaSyncMsg::Refusal`] ([`RefusalCode::Unsupported`]).
//! * **Pre-upload compaction hook:** Supports an optional
//!   `Arc<dyn DeltaCompactor>` invoked over accumulated offline deltas prior to
//!   batch framing while preserving pre-compaction high-water cursors and
//!   tombstones.
//! * **Causal HLC convergence:** Merges remote [`HlcTimestamp`]s via
//!   [`HlcClock::observe`] so causality advances monotonically across hubs
//!   and edge nodes even after multi-day disconnections. A timestamp further
//!   ahead of the local wall time than
//!   [`DeltaSyncConfig::max_clock_drift_us`] is not merged: its hello or its
//!   batch is refused and the clock stays where it was, so one fast or wrong
//!   clock does not move the others. A record the application appends with
//!   [`DeltaSyncSession::append_local_record`] is held to the same bound. A
//!   timestamp in the past is always taken, however old.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::ops::Bound;
use std::sync::Arc;

use zr_base::{HlcClock, HlcTimestamp, KeyScopeId, NamespaceId, NodeId, crc32c};
use zr_core::RefusalCode;
use zr_wal::{
    CausalEnvelope, CoalescedDelta, DELTA_WIRE_VER_CURRENT, DELTA_WIRE_VER_MAX, DELTA_WIRE_VER_MIN,
    DeltaBatch, DeltaCompactor, DeltaCursor, DeltaRecord, DeltaScopeFilter, DeltaWireError,
    MAX_DELTA_BATCH_BYTES, MAX_DELTA_BATCH_COALESCED, MAX_DELTA_BATCH_CURSORS,
    compute_high_water_cursors, decode_delta_batch_with_bounds, encode_delta_batch,
    merge_delta_cursor,
};

use crate::rolling_upgrade::{
    PEER_WIRE_CAPS_LEN, PeerWireCaps, RollingUpgradeState, WireVersionRefusal,
};

/// Magic prefix for canonical binary framing of [`DeltaSyncMsg`].
pub const DELTA_SYNC_MSG_MAGIC: [u8; 4] = *b"ZRDS";

/// Default maximum number of delta records placed in one framed [`DeltaBatch`].
pub const DEFAULT_DELTA_BATCH_RECORDS: usize = 128;

/// Default maximum number of unacknowledged delta batches kept in flight per
/// peer.
pub const DEFAULT_DELTA_MAX_IN_FLIGHT: usize = 4;

/// Default maximum number of out-of-order delta batches buffered per peer.
pub const DEFAULT_DELTA_MAX_REORDER: usize = 16;

/// Default capacity of the bounded idempotency deduplication set.
pub const DEFAULT_DELTA_DEDUP_CAPACITY: usize = 16_384;

/// Default retransmission / handshake retry interval in microseconds (250 ms).
pub const DEFAULT_DELTA_RETRY_INTERVAL_US: u64 = 250_000;

/// Default of [`DeltaSyncConfig::max_peer_cursors`]: the most origins the
/// session keeps cursors for on one peer's behalf.
pub const DEFAULT_DELTA_MAX_PEER_CURSORS: usize = 65_536;

/// Default of [`DeltaSyncConfig::max_clock_drift_us`]: five minutes, in
/// microseconds.
pub const DEFAULT_DELTA_MAX_CLOCK_DRIFT_US: u64 = 300_000_000;

/// Default of [`DeltaSyncConfig::max_origins`]: the most origins, besides
/// its own, the session keeps its own cursor for.
pub const DEFAULT_DELTA_MAX_ORIGINS: usize = 65_536;

/// Default of [`DeltaSyncConfig::max_peers`]: the most peers the session
/// keeps state for.
pub const DEFAULT_DELTA_MAX_PEERS: usize = 1_024;

/// Default of [`DeltaSyncConfig::max_peer_cursors_total`]: the most cursors
/// the session keeps for all its peers together, about 100 to 150 MiB.
pub const DEFAULT_DELTA_MAX_PEER_CURSORS_TOTAL: usize = 1_048_576;

/// Maximum UTF-8 byte length of a [`DeltaSyncMsg::Refusal`] detail string.
const MAX_REFUSAL_DETAIL_LEN: usize = 4_096;

const MSG_TAG_HELLO: u8 = 1;
const MSG_TAG_PULL_REQUEST: u8 = 2;
const MSG_TAG_DELTA_BATCH: u8 = 3;
const MSG_TAG_ACK: u8 = 4;
const MSG_TAG_REFUSAL: u8 = 5;

/// Negotiates the delta streaming wire version between `local` and `peer`
/// capabilities across the `N-2..=N` compatibility window.
///
/// Downgrades to `min(local.max_supported_ver, peer.max_supported_ver)`
/// (clamped to [`DELTA_WIRE_VER_MAX`]) while requiring the negotiated version
/// to remain `>= local.min_supported_ver` and `>= peer.min_supported_ver`.
pub fn negotiate_delta_wire_version(
    local: PeerWireCaps,
    peer: PeerWireCaps,
) -> Result<u16, WireVersionRefusal> {
    if !local.is_valid() {
        return Err(WireVersionRefusal::InvalidCaps {
            min_supported_ver: local.min_supported_ver,
            max_supported_ver: local.max_supported_ver,
            active_wire_ver: local.active_wire_ver,
        });
    }
    if !peer.is_valid() {
        return Err(WireVersionRefusal::InvalidCaps {
            min_supported_ver: peer.min_supported_ver,
            max_supported_ver: peer.max_supported_ver,
            active_wire_ver: peer.active_wire_ver,
        });
    }
    let local_min = local.min_supported_ver.max(DELTA_WIRE_VER_MIN);
    let local_max = local.max_supported_ver.min(DELTA_WIRE_VER_MAX);
    if local_min > local_max {
        return Err(WireVersionRefusal::LocalTooOld {
            required: local_min,
            local_max,
        });
    }
    if peer.max_supported_ver < local_min {
        return Err(WireVersionRefusal::PeerTooOld {
            peer_max: peer.max_supported_ver,
            min_supported: local_min,
        });
    }
    if peer.min_supported_ver > local_max {
        return Err(WireVersionRefusal::LocalTooOld {
            required: peer.min_supported_ver,
            local_max,
        });
    }
    let negotiated = local_max.min(peer.max_supported_ver);
    let effective_min = local_min.max(peer.min_supported_ver);
    if negotiated < effective_min {
        return Err(WireVersionRefusal::PeerTooOld {
            peer_max: peer.max_supported_ver,
            min_supported: effective_min,
        });
    }
    Ok(negotiated)
}

/// Failure when encoding or decoding a [`DeltaSyncMsg`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeltaSyncCodecError {
    /// Input ended before the full header or message body arrived.
    Truncated {
        /// Minimum byte length required.
        expected: usize,
        /// Actual bytes supplied.
        actual: usize,
    },
    /// Leading magic did not match [`DELTA_SYNC_MSG_MAGIC`].
    BadMagic,
    /// Trailing CRC-32C checksum mismatch.
    BadChecksum {
        /// Expected checksum from the frame.
        expected: u32,
        /// Computed checksum.
        actual: u32,
    },
    /// Unknown message tag byte.
    UnknownTag(u8),
    /// Nested [`DeltaWireError`] from a cursor or scope filter field.
    DeltaWire(DeltaWireError),
    /// Structural field or length invariant was violated.
    Malformed(&'static str),
    /// Extra unread bytes followed the decoded message.
    TrailingBytes {
        /// Expected byte length.
        expected: usize,
        /// Actual slice length.
        actual: usize,
    },
}

impl From<DeltaWireError> for DeltaSyncCodecError {
    fn from(err: DeltaWireError) -> DeltaSyncCodecError {
        DeltaSyncCodecError::DeltaWire(err)
    }
}

impl fmt::Display for DeltaSyncCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeltaSyncCodecError::Truncated { expected, actual } => write!(
                f,
                "truncated delta sync message: needed {expected} bytes, found {actual}"
            ),
            DeltaSyncCodecError::BadMagic => f.write_str("invalid delta sync message magic"),
            DeltaSyncCodecError::BadChecksum { expected, actual } => write!(
                f,
                "delta sync message checksum mismatch: expected {expected:#010x}, computed {actual:#010x}"
            ),
            DeltaSyncCodecError::UnknownTag(tag) => {
                write!(f, "unknown delta sync message tag {tag}")
            }
            DeltaSyncCodecError::DeltaWire(err) => write!(f, "delta wire error: {err}"),
            DeltaSyncCodecError::Malformed(why) => {
                write!(f, "malformed delta sync message: {why}")
            }
            DeltaSyncCodecError::TrailingBytes { expected, actual } => write!(
                f,
                "trailing bytes after delta sync message: expected {expected}, found {actual}"
            ),
        }
    }
}

impl std::error::Error for DeltaSyncCodecError {}

/// Protocol message exchanged between two [`DeltaSyncSession`] endpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeltaSyncMsg {
    /// Capability, scope-filter, epoch, and cursor-vector advertisement
    /// exchanged on connect or reconnect.
    Hello {
        /// Globally unique identifier of the sending node.
        node_id: NodeId,
        /// Monotonic per-link session epoch guarding against stale pre-disconnect
        /// messages.
        session_epoch: u64,
        /// Wire-protocol version capabilities advertised by the sender.
        wire_caps: PeerWireCaps,
        /// Scope filter requested by the sender.
        scope_filter: DeltaScopeFilter,
        /// Sender's current HLC timestamp.
        hlc_ts: HlcTimestamp,
        /// Resumable per-origin high-water cursors already durable at the sender.
        cursors: BTreeMap<NodeId, DeltaCursor>,
    },
    /// Request asking the peer to stream matching deltas strictly after
    /// `since_cursors`.
    PullRequest {
        /// Requesting node identifier.
        from_node: NodeId,
        /// Sender's current session epoch.
        session_epoch: u64,
        /// Negotiated wire version expected on returned [`DeltaBatch`] frames.
        wire_ver: u16,
        /// Scope filter selecting `(NamespaceId, Option<KeyScopeId>)`.
        scope_filter: DeltaScopeFilter,
        /// Per-origin cursors already durable at the requester.
        since_cursors: BTreeMap<NodeId, DeltaCursor>,
        /// Maximum number of records requested per batch.
        max_records: u32,
    },
    /// Version-framed causal delta batch encoded with
    /// [`zr_wal::encode_delta_batch`] at the negotiated `wire_ver`.
    DeltaBatch {
        /// Sending node identifier.
        from_node: NodeId,
        /// Sender's current session epoch.
        session_epoch: u64,
        /// Negotiated wire version used to encode `framed_batch`.
        wire_ver: u16,
        /// Monotonic per-epoch batch sequence number (`>= 1`).
        batch_seq: u64,
        /// Canonical bytes produced by [`zr_wal::encode_delta_batch`].
        framed_batch: Vec<u8>,
    },
    /// Durable cumulative acknowledgement advancing the sender's known peer
    /// watermark and retiring in-flight batches up to `acked_batch_seq`.
    Ack {
        /// Acknowledging node identifier.
        from_node: NodeId,
        /// Sender epoch whose batch stream is being acknowledged.
        acked_epoch: u64,
        /// Negotiated wire version.
        wire_ver: u16,
        /// Highest contiguous batch sequence number durable at the receiver.
        acked_batch_seq: u64,
        /// Updated per-origin high-water cursors durable at the receiver.
        durable_cursors: BTreeMap<NodeId, DeltaCursor>,
        /// Receiver's HLC timestamp after observing the acknowledged batch(es).
        hlc_ts: HlcTimestamp,
    },
    /// Typed protocol refusal (for example unsupported wire version or
    /// incompatible scope filters).
    Refusal {
        /// Refusing node identifier.
        from_node: NodeId,
        /// Machine-readable refusal code.
        code: RefusalCode,
        /// Human-readable diagnostic detail.
        detail: String,
    },
}

impl DeltaSyncMsg {
    /// Returns the sending node identifier carried by this message.
    pub const fn sender(&self) -> NodeId {
        match self {
            DeltaSyncMsg::Hello { node_id, .. } => *node_id,
            DeltaSyncMsg::PullRequest { from_node, .. }
            | DeltaSyncMsg::DeltaBatch { from_node, .. }
            | DeltaSyncMsg::Ack { from_node, .. }
            | DeltaSyncMsg::Refusal { from_node, .. } => *from_node,
        }
    }

    /// Encodes this message into canonical CRC-32C-protected binary framing.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), DeltaSyncCodecError> {
        let start = out.len();
        out.extend_from_slice(&DELTA_SYNC_MSG_MAGIC);
        match self {
            DeltaSyncMsg::Hello {
                node_id,
                session_epoch,
                wire_caps,
                scope_filter,
                hlc_ts,
                cursors,
            } => {
                if cursors.len() > MAX_DELTA_BATCH_CURSORS {
                    out.truncate(start);
                    return Err(DeltaSyncCodecError::Malformed(
                        "hello cursor map exceeds maximum limit",
                    ));
                }
                let cursor_count = u16::try_from(cursors.len()).map_err(|_| {
                    out.truncate(start);
                    DeltaSyncCodecError::Malformed("hello cursor count exceeds u16")
                })?;
                out.push(MSG_TAG_HELLO);
                out.extend_from_slice(&node_id.to_be_bytes());
                out.extend_from_slice(&session_epoch.to_le_bytes());
                wire_caps.encode(out);
                scope_filter.encode(out);
                out.extend_from_slice(&hlc_ts.to_be_bytes());
                out.extend_from_slice(&cursor_count.to_le_bytes());
                for (&origin, cursor) in cursors {
                    let normalized = DeltaCursor {
                        origin_node: origin,
                        origin_seq: cursor.origin_seq,
                        hlc_ts: cursor.hlc_ts,
                    };
                    normalized.encode(out);
                }
            }
            DeltaSyncMsg::PullRequest {
                from_node,
                session_epoch,
                wire_ver,
                scope_filter,
                since_cursors,
                max_records,
            } => {
                if since_cursors.len() > MAX_DELTA_BATCH_CURSORS {
                    out.truncate(start);
                    return Err(DeltaSyncCodecError::Malformed(
                        "pull request cursor map exceeds maximum limit",
                    ));
                }
                let cursor_count = u16::try_from(since_cursors.len()).map_err(|_| {
                    out.truncate(start);
                    DeltaSyncCodecError::Malformed("pull request cursor count exceeds u16")
                })?;
                out.push(MSG_TAG_PULL_REQUEST);
                out.extend_from_slice(&from_node.to_be_bytes());
                out.extend_from_slice(&session_epoch.to_le_bytes());
                out.extend_from_slice(&wire_ver.to_le_bytes());
                scope_filter.encode(out);
                out.extend_from_slice(&max_records.to_le_bytes());
                out.extend_from_slice(&cursor_count.to_le_bytes());
                for (&origin, cursor) in since_cursors {
                    let normalized = DeltaCursor {
                        origin_node: origin,
                        origin_seq: cursor.origin_seq,
                        hlc_ts: cursor.hlc_ts,
                    };
                    normalized.encode(out);
                }
            }
            DeltaSyncMsg::DeltaBatch {
                from_node,
                session_epoch,
                wire_ver,
                batch_seq,
                framed_batch,
            } => {
                if framed_batch.len() > MAX_DELTA_BATCH_BYTES {
                    out.truncate(start);
                    return Err(DeltaSyncCodecError::Malformed(
                        "framed delta batch exceeds maximum size",
                    ));
                }
                let batch_len = u32::try_from(framed_batch.len()).map_err(|_| {
                    out.truncate(start);
                    DeltaSyncCodecError::Malformed("framed delta batch length exceeds u32")
                })?;
                out.push(MSG_TAG_DELTA_BATCH);
                out.extend_from_slice(&from_node.to_be_bytes());
                out.extend_from_slice(&session_epoch.to_le_bytes());
                out.extend_from_slice(&wire_ver.to_le_bytes());
                out.extend_from_slice(&batch_seq.to_le_bytes());
                out.extend_from_slice(&batch_len.to_le_bytes());
                out.extend_from_slice(framed_batch);
            }
            DeltaSyncMsg::Ack {
                from_node,
                acked_epoch,
                wire_ver,
                acked_batch_seq,
                durable_cursors,
                hlc_ts,
            } => {
                if durable_cursors.len() > MAX_DELTA_BATCH_CURSORS {
                    out.truncate(start);
                    return Err(DeltaSyncCodecError::Malformed(
                        "ack cursor map exceeds maximum limit",
                    ));
                }
                let cursor_count = u16::try_from(durable_cursors.len()).map_err(|_| {
                    out.truncate(start);
                    DeltaSyncCodecError::Malformed("ack cursor count exceeds u16")
                })?;
                out.push(MSG_TAG_ACK);
                out.extend_from_slice(&from_node.to_be_bytes());
                out.extend_from_slice(&acked_epoch.to_le_bytes());
                out.extend_from_slice(&wire_ver.to_le_bytes());
                out.extend_from_slice(&acked_batch_seq.to_le_bytes());
                out.extend_from_slice(&hlc_ts.to_be_bytes());
                out.extend_from_slice(&cursor_count.to_le_bytes());
                for (&origin, cursor) in durable_cursors {
                    let normalized = DeltaCursor {
                        origin_node: origin,
                        origin_seq: cursor.origin_seq,
                        hlc_ts: cursor.hlc_ts,
                    };
                    normalized.encode(out);
                }
            }
            DeltaSyncMsg::Refusal {
                from_node,
                code,
                detail,
            } => {
                let end = detail.floor_char_boundary(MAX_REFUSAL_DETAIL_LEN);
                let capped = &detail.as_bytes()[..end];
                let detail_len = u16::try_from(capped.len()).map_err(|_| {
                    out.truncate(start);
                    DeltaSyncCodecError::Malformed("refusal detail exceeds u16")
                })?;
                out.push(MSG_TAG_REFUSAL);
                out.extend_from_slice(&from_node.to_be_bytes());
                out.push(*code as u8);
                out.extend_from_slice(&detail_len.to_le_bytes());
                out.extend_from_slice(capped);
            }
        }
        let crc = crc32c(&out[start..]);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(())
    }

    /// Allocates and returns the canonical encoded bytes of this message.
    pub fn to_bytes(&self) -> Result<Vec<u8>, DeltaSyncCodecError> {
        let mut out = Vec::new();
        self.encode(&mut out)?;
        Ok(out)
    }

    /// Decodes a single [`DeltaSyncMsg`] occupying all of `bytes`, verifying
    /// magic, CRC-32C, and all nested fields strictly.
    pub fn decode(bytes: &[u8]) -> Result<DeltaSyncMsg, DeltaSyncCodecError> {
        if bytes.len() < 9 {
            if bytes.len() >= 4 && bytes[..4] != DELTA_SYNC_MSG_MAGIC {
                return Err(DeltaSyncCodecError::BadMagic);
            }
            return Err(DeltaSyncCodecError::Truncated {
                expected: 9,
                actual: bytes.len(),
            });
        }
        if bytes[..4] != DELTA_SYNC_MSG_MAGIC {
            return Err(DeltaSyncCodecError::BadMagic);
        }
        let crc_offset = bytes.len() - 4;
        let expected_crc = u32::from_le_bytes([
            bytes[crc_offset],
            bytes[crc_offset + 1],
            bytes[crc_offset + 2],
            bytes[crc_offset + 3],
        ]);
        let actual_crc = crc32c(&bytes[..crc_offset]);
        if expected_crc != actual_crc {
            return Err(DeltaSyncCodecError::BadChecksum {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let tag = bytes[4];
        let body = &bytes[5..crc_offset];
        let mut pos = 0usize;

        let msg = match tag {
            MSG_TAG_HELLO => {
                let node_id = decode_node_id(body, &mut pos)?;
                let session_epoch = decode_u64_le(body, &mut pos)?;
                let caps_bytes = take_msg_slice(body, &mut pos, PEER_WIRE_CAPS_LEN)?;
                let wire_caps = PeerWireCaps::decode(caps_bytes)
                    .ok_or(DeltaSyncCodecError::Malformed("invalid peer wire caps"))?;
                let (scope_filter, consumed) = DeltaScopeFilter::decode_prefix(&body[pos..])?;
                pos += consumed;
                let hlc_ts = decode_hlc(body, &mut pos)?;
                let cursors = decode_cursor_map(body, &mut pos)?;
                DeltaSyncMsg::Hello {
                    node_id,
                    session_epoch,
                    wire_caps,
                    scope_filter,
                    hlc_ts,
                    cursors,
                }
            }
            MSG_TAG_PULL_REQUEST => {
                let from_node = decode_node_id(body, &mut pos)?;
                let session_epoch = decode_u64_le(body, &mut pos)?;
                let wire_ver = decode_u16_le(body, &mut pos)?;
                let (scope_filter, consumed) = DeltaScopeFilter::decode_prefix(&body[pos..])?;
                pos += consumed;
                let max_records = decode_u32_le(body, &mut pos)?;
                let since_cursors = decode_cursor_map(body, &mut pos)?;
                DeltaSyncMsg::PullRequest {
                    from_node,
                    session_epoch,
                    wire_ver,
                    scope_filter,
                    since_cursors,
                    max_records,
                }
            }
            MSG_TAG_DELTA_BATCH => {
                let from_node = decode_node_id(body, &mut pos)?;
                let session_epoch = decode_u64_le(body, &mut pos)?;
                let wire_ver = decode_u16_le(body, &mut pos)?;
                let batch_seq = decode_u64_le(body, &mut pos)?;
                let batch_len = decode_u32_le(body, &mut pos)? as usize;
                if batch_len > MAX_DELTA_BATCH_BYTES {
                    return Err(DeltaSyncCodecError::Malformed(
                        "framed delta batch exceeds maximum size",
                    ));
                }
                let framed_batch = take_msg_slice(body, &mut pos, batch_len)?.to_vec();
                DeltaSyncMsg::DeltaBatch {
                    from_node,
                    session_epoch,
                    wire_ver,
                    batch_seq,
                    framed_batch,
                }
            }
            MSG_TAG_ACK => {
                let from_node = decode_node_id(body, &mut pos)?;
                let acked_epoch = decode_u64_le(body, &mut pos)?;
                let wire_ver = decode_u16_le(body, &mut pos)?;
                let acked_batch_seq = decode_u64_le(body, &mut pos)?;
                let hlc_ts = decode_hlc(body, &mut pos)?;
                let durable_cursors = decode_cursor_map(body, &mut pos)?;
                DeltaSyncMsg::Ack {
                    from_node,
                    acked_epoch,
                    wire_ver,
                    acked_batch_seq,
                    durable_cursors,
                    hlc_ts,
                }
            }
            MSG_TAG_REFUSAL => {
                let from_node = decode_node_id(body, &mut pos)?;
                let code_byte = take_msg_slice(body, &mut pos, 1)?[0];
                let code = RefusalCode::from_wire(code_byte).ok_or(
                    DeltaSyncCodecError::Malformed("invalid refusal code byte 0"),
                )?;
                let detail_len = usize::from(decode_u16_le(body, &mut pos)?);
                if detail_len > MAX_REFUSAL_DETAIL_LEN {
                    return Err(DeltaSyncCodecError::Malformed(
                        "refusal detail exceeds maximum length",
                    ));
                }
                let detail_bytes = take_msg_slice(body, &mut pos, detail_len)?;
                let detail = String::from_utf8(detail_bytes.to_vec())
                    .map_err(|_| DeltaSyncCodecError::Malformed("non-UTF-8 refusal detail"))?;
                DeltaSyncMsg::Refusal {
                    from_node,
                    code,
                    detail,
                }
            }
            other => return Err(DeltaSyncCodecError::UnknownTag(other)),
        };

        if pos != body.len() {
            return Err(DeltaSyncCodecError::TrailingBytes {
                expected: 5 + pos + 4,
                actual: bytes.len(),
            });
        }
        Ok(msg)
    }
}

fn take_msg_slice<'a>(
    buf: &'a [u8],
    pos: &mut usize,
    len: usize,
) -> Result<&'a [u8], DeltaSyncCodecError> {
    let end = pos
        .checked_add(len)
        .ok_or(DeltaSyncCodecError::Malformed("message offset overflow"))?;
    if end > buf.len() {
        return Err(DeltaSyncCodecError::Truncated {
            expected: end,
            actual: buf.len(),
        });
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn decode_u16_le(buf: &[u8], pos: &mut usize) -> Result<u16, DeltaSyncCodecError> {
    let s = take_msg_slice(buf, pos, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn decode_u32_le(buf: &[u8], pos: &mut usize) -> Result<u32, DeltaSyncCodecError> {
    let s = take_msg_slice(buf, pos, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn decode_u64_le(buf: &[u8], pos: &mut usize) -> Result<u64, DeltaSyncCodecError> {
    let s = take_msg_slice(buf, pos, 8)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn decode_node_id(buf: &[u8], pos: &mut usize) -> Result<NodeId, DeltaSyncCodecError> {
    let s = take_msg_slice(buf, pos, NodeId::ENCODED_LEN)?;
    NodeId::from_slice(s).ok_or(DeltaSyncCodecError::Malformed("invalid node_id slice"))
}

fn decode_hlc(buf: &[u8], pos: &mut usize) -> Result<HlcTimestamp, DeltaSyncCodecError> {
    let s = take_msg_slice(buf, pos, HlcTimestamp::ENCODED_LEN)?;
    HlcTimestamp::from_slice(s).ok_or(DeltaSyncCodecError::Malformed("invalid hlc_ts slice"))
}

fn decode_cursor_map(
    buf: &[u8],
    pos: &mut usize,
) -> Result<BTreeMap<NodeId, DeltaCursor>, DeltaSyncCodecError> {
    let count = usize::from(decode_u16_le(buf, pos)?);
    if count > MAX_DELTA_BATCH_CURSORS {
        return Err(DeltaSyncCodecError::Malformed(
            "cursor map count exceeds limit",
        ));
    }
    let bytes_needed = count
        .checked_mul(DeltaCursor::ENCODED_LEN)
        .ok_or(DeltaSyncCodecError::Malformed("cursor map length overflow"))?;
    if buf.len().saturating_sub(*pos) < bytes_needed {
        return Err(DeltaSyncCodecError::Truncated {
            expected: *pos + bytes_needed,
            actual: buf.len(),
        });
    }
    let mut map = BTreeMap::new();
    for _ in 0..count {
        let slice = take_msg_slice(buf, pos, DeltaCursor::ENCODED_LEN)?;
        let (cursor, _) = DeltaCursor::decode_prefix(slice)?;
        map.insert(cursor.origin_node, cursor);
    }
    Ok(map)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DedupOutcome {
    Fresh,
    Duplicate,
    Supersedes { prev_origin: NodeId, prev_seq: u64 },
}

/// Returns `true` when `incoming` outranks `prev` as the canonical winner for a
/// shared non-zero 256-bit `idempotency_key`.
///
/// Within the same origin's monotonic sequence space, the earliest `origin_seq`
/// wins. Across distinct origins (for example a client retry at another node),
/// the highest `hlc_ts` wins (matching Last-Write-Wins apply monotonicity so
/// earlier arrivals can advance forward without rolling back state), breaking
/// exact `hlc_ts` ties by lowest `(origin_node, origin_seq)`.
fn canonical_key_wins(
    prev: (NodeId, u64, HlcTimestamp),
    incoming: (NodeId, u64, HlcTimestamp),
) -> bool {
    let (p_origin, p_seq, p_hlc) = prev;
    let (origin, seq, hlc) = incoming;
    if (origin, seq) == (p_origin, p_seq) {
        return false;
    }
    if origin == p_origin {
        return seq < p_seq;
    }
    (hlc, std::cmp::Reverse(origin), std::cmp::Reverse(seq))
        > (p_hlc, std::cmp::Reverse(p_origin), std::cmp::Reverse(p_seq))
}

/// Bounded deterministic deduplication index tracking both 256-bit caller
/// `idempotency_key`s (`[u8; 32]`) and `(origin_node, origin_seq)` pairs with
/// FIFO eviction.
#[derive(Clone, Debug)]
struct BoundedIdempotencySet {
    capacity: usize,
    /// Maps non-zero idempotency key to `(origin_node, origin_seq, hlc_ts, superseded)`.
    /// Entries marked `superseded == true` arrived as coalesced compaction
    /// metadata and always suppress retries without touching `by_origin_seq`.
    by_key: BTreeMap<[u8; 32], (NodeId, u64, HlcTimestamp, bool)>,
    /// The records in the set, with their timestamps.
    by_origin_seq: BTreeMap<(NodeId, u64), HlcTimestamp>,
    /// FIFO eviction queue storing `(idempotency_key, (origin_node, origin_seq), was_record)`.
    order: VecDeque<([u8; 32], (NodeId, u64), bool)>,
}

impl BoundedIdempotencySet {
    fn new(capacity: usize) -> BoundedIdempotencySet {
        BoundedIdempotencySet {
            capacity: capacity.max(1),
            by_key: BTreeMap::new(),
            by_origin_seq: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    fn evict_if_full(&mut self) {
        if self.order.len() >= self.capacity
            && let Some((old_key, old_origin_seq, old_was_record)) = self.order.pop_front()
        {
            if old_was_record && old_origin_seq.1 > 0 {
                self.by_origin_seq.remove(&old_origin_seq);
            }
            if old_key != [0u8; 32]
                && self
                    .by_key
                    .get(&old_key)
                    .is_some_and(|&(o, s, _, _)| (o, s) == old_origin_seq)
            {
                self.by_key.remove(&old_key);
            }
        }
    }

    fn is_superseded_key(&self, idempotency_key: [u8; 32]) -> bool {
        idempotency_key != [0u8; 32]
            && self
                .by_key
                .get(&idempotency_key)
                .is_some_and(|&(_, _, _, superseded)| superseded)
    }

    fn check_outcome(
        &self,
        idempotency_key: [u8; 32],
        origin_node: NodeId,
        origin_seq: u64,
        hlc_ts: HlcTimestamp,
    ) -> DedupOutcome {
        if origin_seq > 0 && self.by_origin_seq.contains_key(&(origin_node, origin_seq)) {
            return DedupOutcome::Duplicate;
        }
        if idempotency_key != [0u8; 32]
            && let Some(&(p_origin, p_seq, p_hlc, superseded)) = self.by_key.get(&idempotency_key)
        {
            if superseded {
                return DedupOutcome::Duplicate;
            }
            if canonical_key_wins((p_origin, p_seq, p_hlc), (origin_node, origin_seq, hlc_ts)) {
                return DedupOutcome::Supersedes {
                    prev_origin: p_origin,
                    prev_seq: p_seq,
                };
            }
            return DedupOutcome::Duplicate;
        }
        DedupOutcome::Fresh
    }

    /// Inserts `(idempotency_key, (origin_node, origin_seq))` of a live record
    /// stamped `hlc_ts`, returning whether it is fresh, a suppressed duplicate,
    /// or supersedes an earlier lower-ranked copy of the same key.
    fn insert(
        &mut self,
        idempotency_key: [u8; 32],
        origin_node: NodeId,
        origin_seq: u64,
        hlc_ts: HlcTimestamp,
    ) -> DedupOutcome {
        let outcome = self.check_outcome(idempotency_key, origin_node, origin_seq, hlc_ts);
        if matches!(outcome, DedupOutcome::Duplicate) {
            return DedupOutcome::Duplicate;
        }
        self.evict_if_full();
        if origin_seq > 0 {
            self.by_origin_seq.insert((origin_node, origin_seq), hlc_ts);
        }
        if idempotency_key != [0u8; 32] {
            self.by_key
                .insert(idempotency_key, (origin_node, origin_seq, hlc_ts, false));
        }
        self.order
            .push_back((idempotency_key, (origin_node, origin_seq), true));
        outcome
    }

    /// Records a coalesced idempotency key as superseded without inserting its
    /// `(origin_node, origin_seq)` into `by_origin_seq`, preserving contiguous
    /// cursor-proof accounting.
    fn insert_coalesced_key(
        &mut self,
        idempotency_key: [u8; 32],
        origin_node: NodeId,
        origin_seq: u64,
        hlc_ts: HlcTimestamp,
    ) {
        if idempotency_key == [0u8; 32] || self.by_key.contains_key(&idempotency_key) {
            return;
        }
        self.evict_if_full();
        self.by_key
            .insert(idempotency_key, (origin_node, origin_seq, hlc_ts, true));
        self.order
            .push_back((idempotency_key, (origin_node, origin_seq), false));
    }

    /// Records `(origin_node, origin_seq)` in `by_origin_seq` without altering
    /// any existing `by_key` entry (used when suppressing a record whose key was
    /// already marked superseded by compaction metadata).
    fn mark_origin_seq_seen(&mut self, origin_node: NodeId, origin_seq: u64, hlc_ts: HlcTimestamp) {
        if origin_seq == 0 || self.by_origin_seq.contains_key(&(origin_node, origin_seq)) {
            return;
        }
        self.evict_if_full();
        self.by_origin_seq.insert((origin_node, origin_seq), hlc_ts);
        self.order
            .push_back(([0u8; 32], (origin_node, origin_seq), true));
    }

    fn len(&self) -> usize {
        self.order.len()
    }

    /// The timestamp of record `(origin_node, origin_seq)`, if it is in the
    /// set.
    fn held_at(&self, origin_node: NodeId, origin_seq: u64) -> Option<HlcTimestamp> {
        self.by_origin_seq.get(&(origin_node, origin_seq)).copied()
    }

    /// Removes all tracked entries of `origin` at or above `min_seq` when an
    /// authenticated origin peer reports a rollback below its prior tail.
    fn purge_origin_from(&mut self, origin: NodeId, min_seq: u64) {
        self.by_origin_seq
            .retain(|&(o, s), _| !(o == origin && s >= min_seq));
        self.by_key
            .retain(|_, &mut (o, s, _, _)| !(o == origin && s >= min_seq));
        self.order
            .retain(|&(_, (o, s), _)| !(o == origin && s >= min_seq));
    }
}

/// Configuration for a [`DeltaSyncSession`].
#[derive(Clone)]
pub struct DeltaSyncConfig {
    /// Globally unique node identifier for the local endpoint.
    pub local_node: NodeId,
    /// Local wire version capabilities (`min`, `max`, `active`).
    pub wire_caps: PeerWireCaps,
    /// Scope filter governing which `(NamespaceId, Option<KeyScopeId>)` deltas
    /// this session synchronizes.
    pub scope_filter: DeltaScopeFilter,
    /// Maximum number of delta records placed in one outbound [`DeltaBatch`].
    pub max_batch_records: usize,
    /// Maximum number of unacknowledged outbound batches kept in flight per
    /// peer.
    pub max_in_flight: usize,
    /// Maximum number of out-of-order inbound batches buffered per peer.
    pub max_reorder_buffer: usize,
    /// Maximum number of entries retained in the bounded idempotency
    /// deduplication set.
    pub dedup_capacity: usize,
    /// Retransmission and handshake retry interval in microseconds.
    pub retry_interval_us: u64,
    /// The most origins the session keeps cursors for on one peer's behalf
    /// (default [`DEFAULT_DELTA_MAX_PEER_CURSORS`], 65,536; at least 1): what
    /// the peer says it holds, and what its waves said they covered. A
    /// cursor for one origin more is dropped and counted in
    /// [`DeltaSyncStats::peer_cursors_dropped`]; the session then goes on
    /// sending that peer the origin's records. Set it above the number of
    /// origins the peers hold. All peers together are held to
    /// [`DeltaSyncConfig::max_peer_cursors_total`] as well.
    pub max_peer_cursors: usize,
    /// How far ahead of the local wall time a peer's timestamp may be, in
    /// microseconds (default [`DEFAULT_DELTA_MAX_CLOCK_DRIFT_US`], five
    /// minutes). A hello stamped further ahead is refused, a batch that
    /// holds a record or a cursor stamped further ahead is refused whole,
    /// and neither moves the session's clock; each is counted in
    /// [`DeltaSyncStats::clock_drift_refused`]. A timestamp in the past is
    /// never refused, however old. `u64::MAX` sets no bound: then a peer
    /// whose clock runs ahead moves the clock of every session it syncs
    /// with, and its writes win over later ones for as long as it is ahead.
    /// A bound set on the session's own [`HlcClock`] holds as well, and the
    /// lower of the two decides.
    pub max_clock_drift_us: u64,
    /// The most origins, besides this node's own, the session keeps its own
    /// cursor for (default [`DEFAULT_DELTA_MAX_ORIGINS`], 65,536; at least
    /// 1). An origin's cursor holds an entry for good once the origin has
    /// written, so this bounds what peers can make the session keep by
    /// sending records of new origins. Past it, a new origin's records are
    /// still taken, and its cursor is kept only for the link that sent it,
    /// within [`DeltaSyncConfig::max_peer_cursors`]; each cursor not kept is
    /// counted in [`DeltaSyncStats::origin_cursors_dropped`]. Another peer
    /// is then not told the session holds that origin's records, sends them,
    /// and they are dropped as duplicates while the duplicate set holds
    /// them. Set it above the number of origins that write.
    pub max_origins: usize,
    /// The most peers the session keeps state for (default
    /// [`DEFAULT_DELTA_MAX_PEERS`], 1,024; at least 1). A hello from a peer
    /// the session does not know, once it keeps this many, is refused with
    /// [`RefusalCode::Overloaded`]; a refusal from one is reported and not
    /// kept. Each is counted in [`DeltaSyncStats::peers_refused`].
    /// [`DeltaSyncSession::connect_peer`] adds a peer whatever the limit,
    /// and [`DeltaSyncSession::forget_peer`] frees a place. Each peer's
    /// cursor maps hold up to [`DeltaSyncConfig::max_peer_cursors`] origins,
    /// and all of them together up to
    /// [`DeltaSyncConfig::max_peer_cursors_total`] cursors.
    pub max_peers: usize,
    /// The most cursors the session keeps for all its peers together, in
    /// what each says it holds and what its waves said they covered
    /// (default [`DEFAULT_DELTA_MAX_PEER_CURSORS_TOTAL`], 1,048,576; at
    /// least 1). Each takes about 100 to 150 bytes, so the default bounds
    /// them at about 100 to 150 MiB whatever peers send. A cursor for one
    /// more is dropped and counted in [`DeltaSyncStats::peer_cursors_dropped`],
    /// as past [`DeltaSyncConfig::max_peer_cursors`]; forgetting a peer, or
    /// resetting its cursors, frees its share. Set it above the number of
    /// peers times the number of origins each holds.
    pub max_peer_cursors_total: usize,
    /// Optional pre-upload delta compaction hook invoked before transmitting
    /// accumulated offline WAL deltas.
    ///
    /// See [`DeltaCompactor`] for the full-value state-replacement correctness
    /// contract and preservation requirements (winning tombstones, unkeyed
    /// records, causal identities, and coalesced metadata propagation).
    pub compactor: Option<Arc<dyn DeltaCompactor>>,
}

impl fmt::Debug for DeltaSyncConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeltaSyncConfig")
            .field("local_node", &self.local_node)
            .field("wire_caps", &self.wire_caps)
            .field("scope_filter", &self.scope_filter)
            .field("max_batch_records", &self.max_batch_records)
            .field("max_in_flight", &self.max_in_flight)
            .field("max_reorder_buffer", &self.max_reorder_buffer)
            .field("dedup_capacity", &self.dedup_capacity)
            .field("retry_interval_us", &self.retry_interval_us)
            .field("max_peer_cursors", &self.max_peer_cursors)
            .field("max_clock_drift_us", &self.max_clock_drift_us)
            .field("max_origins", &self.max_origins)
            .field("max_peers", &self.max_peers)
            .field("max_peer_cursors_total", &self.max_peer_cursors_total)
            .field("has_compactor", &self.compactor.is_some())
            .finish()
    }
}

impl DeltaSyncConfig {
    /// Constructs a [`DeltaSyncConfig`] with default batching, retry, and
    /// deduplication bounds.
    pub fn new(
        local_node: NodeId,
        wire_caps: PeerWireCaps,
        scope_filter: DeltaScopeFilter,
    ) -> DeltaSyncConfig {
        DeltaSyncConfig {
            local_node,
            wire_caps,
            scope_filter,
            max_batch_records: DEFAULT_DELTA_BATCH_RECORDS,
            max_in_flight: DEFAULT_DELTA_MAX_IN_FLIGHT,
            max_reorder_buffer: DEFAULT_DELTA_MAX_REORDER,
            dedup_capacity: DEFAULT_DELTA_DEDUP_CAPACITY,
            retry_interval_us: DEFAULT_DELTA_RETRY_INTERVAL_US,
            max_peer_cursors: DEFAULT_DELTA_MAX_PEER_CURSORS,
            max_clock_drift_us: DEFAULT_DELTA_MAX_CLOCK_DRIFT_US,
            max_origins: DEFAULT_DELTA_MAX_ORIGINS,
            max_peers: DEFAULT_DELTA_MAX_PEERS,
            max_peer_cursors_total: DEFAULT_DELTA_MAX_PEER_CURSORS_TOTAL,
            compactor: None,
        }
    }

    /// Constructs a [`DeltaSyncConfig`] using [`PeerWireCaps::DELTA_DEFAULT`].
    pub fn with_default_caps(
        local_node: NodeId,
        scope_filter: DeltaScopeFilter,
    ) -> DeltaSyncConfig {
        Self::new(local_node, PeerWireCaps::DELTA_DEFAULT, scope_filter)
    }

    /// Constructs a [`DeltaSyncConfig`] whose delta wire capabilities are
    /// sourced from [`RollingUpgradeState::delta_caps`], decoupled from VSR
    /// superblock wire versions.
    pub fn from_rolling_upgrade(
        local_node: NodeId,
        upgrade: &RollingUpgradeState,
        scope_filter: DeltaScopeFilter,
    ) -> DeltaSyncConfig {
        Self::new(local_node, upgrade.delta_caps(), scope_filter)
    }

    /// Attaches a pre-upload [`DeltaCompactor`] hook invoked before delta
    /// batches are framed for transmission.
    ///
    /// See [`DeltaCompactor`] for the full-value state-replacement correctness
    /// contract.
    pub fn with_compactor(mut self, compactor: Arc<dyn DeltaCompactor>) -> DeltaSyncConfig {
        self.compactor = Some(compactor);
        self
    }

    /// Overrides the maximum number of records per outbound [`DeltaBatch`].
    pub fn with_max_batch_records(mut self, max_batch_records: usize) -> DeltaSyncConfig {
        self.max_batch_records = max_batch_records.max(1);
        self
    }

    /// Overrides the maximum in-flight batch window per peer.
    pub fn with_max_in_flight(mut self, max_in_flight: usize) -> DeltaSyncConfig {
        self.max_in_flight = max_in_flight.max(1);
        self
    }

    /// Overrides the bounded idempotency deduplication set capacity.
    pub fn with_dedup_capacity(mut self, dedup_capacity: usize) -> DeltaSyncConfig {
        self.dedup_capacity = dedup_capacity.max(1);
        self
    }

    /// Overrides the most origins kept for one peer
    /// ([`DeltaSyncConfig::max_peer_cursors`], at least 1).
    pub fn with_max_peer_cursors(mut self, max_peer_cursors: usize) -> DeltaSyncConfig {
        self.max_peer_cursors = max_peer_cursors.max(1);
        self
    }

    /// Overrides how far ahead of the local wall time a peer's timestamp
    /// may be ([`DeltaSyncConfig::max_clock_drift_us`]); `u64::MAX` sets no
    /// bound.
    pub fn with_max_clock_drift_us(mut self, max_clock_drift_us: u64) -> DeltaSyncConfig {
        self.max_clock_drift_us = max_clock_drift_us;
        self
    }

    /// Overrides the most origins the session keeps its own cursor for
    /// ([`DeltaSyncConfig::max_origins`], at least 1).
    pub fn with_max_origins(mut self, max_origins: usize) -> DeltaSyncConfig {
        self.max_origins = max_origins.max(1);
        self
    }

    /// Overrides the most peers the session keeps state for
    /// ([`DeltaSyncConfig::max_peers`], at least 1).
    pub fn with_max_peers(mut self, max_peers: usize) -> DeltaSyncConfig {
        self.max_peers = max_peers.max(1);
        self
    }

    /// Overrides the most cursors kept for all peers together
    /// ([`DeltaSyncConfig::max_peer_cursors_total`], at least 1).
    pub fn with_max_peer_cursors_total(mut self, max_peer_cursors_total: usize) -> DeltaSyncConfig {
        self.max_peer_cursors_total = max_peer_cursors_total.max(1);
        self
    }

    /// Overrides the retry interval in microseconds.
    pub fn with_retry_interval_us(mut self, retry_interval_us: u64) -> DeltaSyncConfig {
        self.retry_interval_us = retry_interval_us.max(1);
        self
    }
}

/// Sans-IO output emitted by [`DeltaSyncSession`] for the transport or storage
/// driver to execute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeltaSyncOutput {
    /// Transmit `msg` to remote peer `to`.
    Send {
        /// Destination peer node identifier.
        to: NodeId,
        /// Protocol message to serialize and send.
        msg: DeltaSyncMsg,
    },
    /// Commit and apply a newly received, deduplicated causal delta record.
    CommitDelta(DeltaRecord),
    /// Handshake with `peer` succeeded at negotiated `wire_ver` and
    /// `effective_filter`.
    PeerNegotiated {
        /// Remote peer node identifier.
        peer: NodeId,
        /// Negotiated wire version (`min(local_max, peer_max)`).
        wire_ver: u16,
        /// Effective intersected scope filter for this link.
        effective_filter: DeltaScopeFilter,
    },
    /// Link with `peer` was refused (locally or remotely).
    PeerRefused {
        /// Remote peer node identifier.
        peer: NodeId,
        /// Machine-readable refusal code.
        code: RefusalCode,
        /// Human-readable diagnostic detail.
        detail: String,
    },
}

/// Cumulative observable counters recorded by a [`DeltaSyncSession`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DeltaSyncStats {
    /// Total distinct remote delta records committed via
    /// [`DeltaSyncOutput::CommitDelta`].
    pub records_committed: u64,
    /// Total duplicate delta records suppressed by the bounded idempotency set
    /// or contiguous durable cursor checks.
    pub duplicates_suppressed: u64,
    /// Total inbound delta records discarded because they did not satisfy the
    /// active scope filter.
    pub scope_filtered_out: u64,
    /// Total candidate outbound records passed into the pre-upload compactor.
    pub records_before_compaction: u64,
    /// Total surviving outbound records produced by the pre-upload compactor.
    pub records_after_compaction: u64,
    /// Total redundant intermediate mutations eliminated by pre-upload
    /// compaction.
    pub records_compacted_away: u64,
    /// Total `DeltaBatch` frames transmitted initially.
    pub batches_sent: u64,
    /// Total `DeltaBatch` frames retransmitted after timeout or duplicate pull.
    pub batches_retransmitted: u64,
    /// Total valid `DeltaBatch` frames decoded on receipt.
    pub batches_received: u64,
    /// Total valid coalesced `DeltaBatch` frames received (carrying the
    /// coalesced flag or one or more [`CoalescedDelta`] entries).
    pub coalesced_batches_received: u64,
    /// Total out-of-order `DeltaBatch` frames staged in a peer reorder buffer.
    pub out_of_order_buffered: u64,
    /// Total stale-epoch messages discarded after a disconnect/reconnect.
    pub stale_epoch_dropped: u64,
    /// Total refusals emitted by this session.
    pub refusals_sent: u64,
    /// Total refusals received from remote peers.
    pub refusals_received: u64,
    /// Total batch cursors that went past the records the session holds of
    /// their origin, other than the sender's own origin, which is taken for
    /// the scope of its link. The part past them was kept for the sender's
    /// link only and did not move the session's own cursor. A sender whose
    /// compactor removes records of an origin raises it too.
    pub cursors_unproven: u64,
    /// Total cursors dropped because a peer's map already held
    /// [`DeltaSyncConfig::max_peer_cursors`] origins, or the maps of all
    /// peers together [`DeltaSyncConfig::max_peer_cursors_total`] cursors.
    pub peer_cursors_dropped: u64,
    /// Total hellos, batches and acknowledgements that held a timestamp
    /// further ahead of the local wall time than
    /// [`DeltaSyncConfig::max_clock_drift_us`] allows, and records appended
    /// or restored stamped that far ahead. The hello, the batch and the
    /// appended record were refused; an acknowledgement was taken without
    /// its timestamp, and a restored record was kept without it. None moved
    /// the session's clock.
    pub clock_drift_refused: u64,
    /// Total times the session did not keep a cursor as its own because it
    /// already kept cursors for [`DeltaSyncConfig::max_origins`] origins,
    /// once for a record and once for a batch cursor of such an origin. The
    /// origin's records were taken; a batch cursor of it was kept for the
    /// link it came on.
    pub origin_cursors_dropped: u64,
    /// Total hellos and refusals from a peer the session did not know that
    /// were not kept because it already kept [`DeltaSyncConfig::max_peers`]
    /// peers. Such a hello was refused with [`RefusalCode::Overloaded`].
    pub peers_refused: u64,
    /// Total records a peer sent of this node's own origin that the session
    /// did not hold. None was taken, and none moved the sequence the session
    /// gives its next local record: only this node writes its own records.
    /// A record of its own that the session holds, sent back by a peer, is
    /// counted in `duplicates_suppressed` instead.
    pub own_origin_refused: u64,
}

/// Worst-case framing overhead of a [`DeltaBatch`] header, scope filter,
/// [`MAX_DELTA_BATCH_CURSORS`] high-water cursors, record count, v3 extension
/// slot, optional coalesced entry count, and trailing batch CRC-32C.
const MAX_BATCH_ENVELOPE_OVERHEAD_BYTES: usize = zr_wal::DELTA_BATCH_HEADER_LEN
    + NamespaceId::ENCODED_LEN
    + KeyScopeId::ENCODED_LEN
    + 2
    + MAX_DELTA_BATCH_CURSORS * DeltaCursor::ENCODED_LEN
    + 4
    + 2
    + 4
    + 4;

fn record_encoded_bytes(rec: &DeltaRecord, wire_ver: u16) -> Option<usize> {
    let base = rec
        .envelope
        .encoded_len()
        .checked_add(KeyScopeId::ENCODED_LEN)?
        .checked_add(4)?
        .checked_add(rec.key.len())?
        .checked_add(4)?
        .checked_add(rec.payload.len())?;
    match wire_ver {
        DELTA_WIRE_VER_MIN => base.checked_add(1),
        _ if wire_ver < DELTA_WIRE_VER_CURRENT => base.checked_add(6),
        _ => base.checked_add(10),
    }
}

fn record_fits_any_delta_batch(rec: &DeltaRecord) -> bool {
    record_encoded_bytes(rec, DELTA_WIRE_VER_CURRENT)
        .and_then(|n| n.checked_add(MAX_BATCH_ENVELOPE_OVERHEAD_BYTES))
        .is_some_and(|total| total <= MAX_DELTA_BATCH_BYTES)
}

fn chunk_records_by_count_and_bytes(
    records: Vec<DeltaRecord>,
    max_records: usize,
    wire_ver: u16,
) -> Vec<Vec<DeltaRecord>> {
    let max_record_budget = MAX_DELTA_BATCH_BYTES.saturating_sub(MAX_BATCH_ENVELOPE_OVERHEAD_BYTES);
    let mut chunks: Vec<Vec<DeltaRecord>> = Vec::new();
    let mut cur: Vec<DeltaRecord> = Vec::new();
    let mut cur_bytes: usize = 0;

    for rec in records {
        let rec_bytes = record_encoded_bytes(&rec, wire_ver).unwrap_or(usize::MAX);
        if !cur.is_empty()
            && (cur.len() >= max_records
                || cur_bytes
                    .checked_add(rec_bytes)
                    .is_none_or(|next| next > max_record_budget))
        {
            chunks.push(std::mem::take(&mut cur));
            cur_bytes = 0;
        }
        cur_bytes = cur_bytes.saturating_add(rec_bytes);
        cur.push(rec);
    }
    if !cur.is_empty() {
        chunks.push(cur);
    }
    chunks
}

#[derive(Clone, Debug)]
struct QueuedBatch {
    batch: DeltaBatch,
}

#[derive(Clone, Debug)]
struct InFlightBatch {
    batch_seq: u64,
    wire_ver: u16,
    framed_batch: Vec<u8>,
    sent_at_us: u64,
}

/// Default number of acknowledged records retained before amortized auto-pruning.
const DEFAULT_MAX_ACKED_RETAINED: usize = 1_024;
/// Extra headroom above `max_acked_retained` before running an auto-prune pass.
const AUTO_PRUNE_SLACK: usize = 256;

#[derive(Clone, Copy, Debug)]
struct EntryMeta {
    idx: usize,
    record_id: u64,
    namespace_id: NamespaceId,
    key_scope: KeyScopeId,
}

#[derive(Clone, Debug, Default)]
struct OriginRecords {
    by_seq: BTreeMap<u64, EntryMeta>,
    max_seq_by_ns: BTreeMap<NamespaceId, u64>,
    max_seq_by_scope: BTreeMap<(NamespaceId, KeyScopeId), u64>,
}

impl OriginRecords {
    fn insert(&mut self, seq: u64, meta: EntryMeta) {
        self.by_seq.insert(seq, meta);
        self.max_seq_by_ns
            .entry(meta.namespace_id)
            .and_modify(|m| *m = (*m).max(seq))
            .or_insert(seq);
        self.max_seq_by_scope
            .entry((meta.namespace_id, meta.key_scope))
            .and_modify(|m| *m = (*m).max(seq))
            .or_insert(seq);
    }

    fn max_seq_for(&self, filter: DeltaScopeFilter) -> u64 {
        match filter.key_scope {
            Some(scope) => self
                .max_seq_by_scope
                .get(&(filter.namespace_id, scope))
                .copied()
                .unwrap_or(0),
            None => self
                .max_seq_by_ns
                .get(&filter.namespace_id)
                .copied()
                .unwrap_or(0),
        }
    }
}

fn sync_peer_unsent_for_origin(
    peer: &mut DeltaSyncPeer,
    by_origin: &BTreeMap<NodeId, OriginRecords>,
    origin: NodeId,
) {
    let Some(filter) = peer.effective_filter else {
        peer.unsent_origins.clear();
        return;
    };
    let max_seq = by_origin.get(&origin).map_or(0, |o| o.max_seq_for(filter));
    let peer_seq = peer
        .peer_durable_cursors
        .get(&origin)
        .map_or(0, |c| c.origin_seq);
    if max_seq > peer_seq {
        peer.unsent_origins.insert(origin);
    } else {
        peer.unsent_origins.remove(&origin);
    }
}

fn rebuild_peer_unsent_origins(
    peer: &mut DeltaSyncPeer,
    by_origin: &BTreeMap<NodeId, OriginRecords>,
) {
    peer.unsent_origins.clear();
    let Some(filter) = peer.effective_filter else {
        return;
    };
    for (&origin, recs) in by_origin {
        let max_seq = recs.max_seq_for(filter);
        let peer_seq = peer
            .peer_durable_cursors
            .get(&origin)
            .map_or(0, |c| c.origin_seq);
        if max_seq > peer_seq {
            peer.unsent_origins.insert(origin);
        }
    }
}

/// Per-peer synchronization state tracked inside [`DeltaSyncSession`].
#[derive(Clone, Debug)]
pub struct DeltaSyncPeer {
    node_id: NodeId,
    local_epoch: u64,
    remote_epoch: Option<u64>,
    last_remote_hello_hlc: HlcTimestamp,
    hello_sent: bool,
    handshake_complete: bool,
    peer_acknowledged_hello: bool,
    last_hello_sent_us: u64,
    last_pull_sent_us: u64,
    peer_caps: Option<PeerWireCaps>,
    negotiated_wire_ver: Option<u16>,
    effective_filter: Option<DeltaScopeFilter>,
    peer_max_records: usize,
    peer_durable_cursors: BTreeMap<NodeId, DeltaCursor>,
    /// Origins that currently have at least one retained record matching
    /// `effective_filter` strictly past `peer_durable_cursors[origin]`.
    unsent_origins: BTreeSet<NodeId>,
    /// Cursors kept for this peer's link alone: for each origin, how far its
    /// batches said they covered past what the session holds. Told back to
    /// this peer only, and a record this peer sends at or below one is
    /// dropped as a duplicate.
    covered: BTreeMap<NodeId, DeltaCursor>,
    /// The scope the link had agreed when `peer_durable_cursors` and
    /// `covered` were learned. A hello that agrees another clears both.
    cursors_filter: Option<DeltaScopeFilter>,
    /// The last origin whose cursor this peer was told in turn, when the
    /// cursors did not fit one message: the next message goes on after it.
    cursors_told_to: Option<NodeId>,
    next_send_batch_seq: u64,
    next_expected_batch_seq: u64,
    pending_queue: VecDeque<QueuedBatch>,
    in_flight: BTreeMap<u64, InFlightBatch>,
    reorder_buffer: BTreeMap<u64, DeltaBatch>,
    sent_caught_up_marker: bool,
    local_caught_up: bool,
    remote_caught_up: bool,
    refusal: Option<(RefusalCode, String)>,
    batches_sent: u64,
    batches_received: u64,
    coalesced_batches_received: u64,
    retransmissions: u64,
}

impl DeltaSyncPeer {
    fn new(node_id: NodeId, local_epoch: u64, default_batch_records: usize) -> DeltaSyncPeer {
        DeltaSyncPeer {
            node_id,
            local_epoch,
            remote_epoch: None,
            last_remote_hello_hlc: HlcTimestamp::ZERO,
            hello_sent: false,
            handshake_complete: false,
            peer_acknowledged_hello: false,
            last_hello_sent_us: 0,
            last_pull_sent_us: 0,
            peer_caps: None,
            negotiated_wire_ver: None,
            effective_filter: None,
            peer_max_records: default_batch_records.max(1),
            peer_durable_cursors: BTreeMap::new(),
            unsent_origins: BTreeSet::new(),
            covered: BTreeMap::new(),
            cursors_filter: None,
            cursors_told_to: None,
            next_send_batch_seq: 1,
            next_expected_batch_seq: 1,
            pending_queue: VecDeque::new(),
            in_flight: BTreeMap::new(),
            reorder_buffer: BTreeMap::new(),
            sent_caught_up_marker: false,
            local_caught_up: false,
            remote_caught_up: false,
            refusal: None,
            batches_sent: 0,
            batches_received: 0,
            coalesced_batches_received: 0,
            retransmissions: 0,
        }
    }

    fn reset_volatile_for_reconnect(&mut self, new_local_epoch: u64) {
        self.local_epoch = new_local_epoch;
        self.hello_sent = false;
        self.handshake_complete = false;
        self.peer_acknowledged_hello = false;
        self.negotiated_wire_ver = None;
        self.effective_filter = None;
        self.unsent_origins.clear();
        self.next_send_batch_seq = 1;
        self.next_expected_batch_seq = 1;
        self.pending_queue.clear();
        self.in_flight.clear();
        self.reorder_buffer.clear();
        self.sent_caught_up_marker = false;
        self.local_caught_up = false;
        self.remote_caught_up = false;
        self.refusal = None;
    }

    fn alloc_send_batch_seq(&mut self) -> u64 {
        let seq = self.next_send_batch_seq;
        self.next_send_batch_seq = self.next_send_batch_seq.saturating_add(1);
        seq
    }

    /// Remote peer identifier.
    pub const fn node_id(&self) -> NodeId {
        self.node_id
    }

    /// Wire capabilities advertised by the remote peer during handshake.
    pub const fn wire_caps(&self) -> Option<PeerWireCaps> {
        self.peer_caps
    }

    /// Negotiated delta wire version for this link, once handshaked.
    pub const fn negotiated_wire_ver(&self) -> Option<u16> {
        self.negotiated_wire_ver
    }

    /// Effective intersected scope filter active on this link, once handshaked.
    pub const fn effective_filter(&self) -> Option<DeltaScopeFilter> {
        self.effective_filter
    }

    /// Last known per-origin durable cursors advertised by this peer.
    pub fn remote_cursors(&self) -> &BTreeMap<NodeId, DeltaCursor> {
        &self.peer_durable_cursors
    }

    /// Returns `true` when capability and scope negotiation has completed.
    pub const fn is_handshaked(&self) -> bool {
        self.handshake_complete && self.negotiated_wire_ver.is_some() && self.refusal.is_none()
    }

    /// Returns `true` when both directions have caught up and zero batches
    /// remain pending or unacknowledged.
    pub fn is_synced(&self) -> bool {
        self.is_handshaked()
            && self.local_caught_up
            && self.remote_caught_up
            && self.in_flight.is_empty()
            && self.pending_queue.is_empty()
            && self.reorder_buffer.is_empty()
    }

    /// Returns the refusal reason if this peer link was refused.
    pub fn refusal(&self) -> Option<(RefusalCode, &str)> {
        self.refusal
            .as_ref()
            .map(|(code, detail)| (*code, detail.as_str()))
    }

    /// Number of unacknowledged outbound batches currently in flight to this
    /// peer.
    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    /// Total batches initially sent to this peer.
    pub const fn batches_sent(&self) -> u64 {
        self.batches_sent
    }

    /// Total valid batches received from this peer.
    pub const fn batches_received(&self) -> u64 {
        self.batches_received
    }

    /// Total valid coalesced batches received from this peer.
    pub const fn coalesced_batches_received(&self) -> u64 {
        self.coalesced_batches_received
    }

    /// Total batch retransmissions issued to this peer.
    pub const fn retransmissions(&self) -> u64 {
        self.retransmissions
    }
}

/// Sans-IO bidirectional causal WAL delta synchronization state machine.
pub struct DeltaSyncSession {
    config: DeltaSyncConfig,
    hlc: HlcClock,
    local_origin_seq: u64,
    epoch_counter: u64,
    durable_cursors: BTreeMap<NodeId, DeltaCursor>,
    dedup: BoundedIdempotencySet,
    local_records: Vec<DeltaRecord>,
    /// Strictly ascending insertion IDs paired 1-to-1 with `local_records`.
    record_ids: Vec<u64>,
    next_record_id: u64,
    /// Per-origin index into `local_records` with incremental max seqs per
    /// namespace and `(namespace, key_scope)`.
    by_origin: BTreeMap<NodeId, OriginRecords>,
    /// Maximum number of records acknowledged by all matching tracked
    /// handshaken peers retained before amortized auto-pruning.
    max_acked_retained: usize,
    /// Next `local_records.len()` threshold that triggers an auto-prune pass.
    next_auto_prune_at_len: usize,
    peers: BTreeMap<NodeId, DeltaSyncPeer>,
    /// The cursors the peers' two maps hold together, within
    /// [`DeltaSyncConfig::max_peer_cursors_total`].
    peer_cursors_kept: usize,
    /// The origins whose cursor in `durable_cursors` the origin itself said
    /// on a link narrower than the session's scope, so that it holds for
    /// that link's scope only. A subset of `durable_cursors`' origins.
    scoped_cursors: BTreeMap<NodeId, ScopedCursor>,
    restored_cursors_explicit: bool,
    stats: DeltaSyncStats,
}

impl fmt::Debug for DeltaSyncSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeltaSyncSession")
            .field("config", &self.config)
            .field("hlc", &self.hlc)
            .field("local_origin_seq", &self.local_origin_seq)
            .field("durable_cursors_len", &self.durable_cursors.len())
            .field("dedup_len", &self.dedup.len())
            .field("local_records_len", &self.local_records.len())
            .field("peers_len", &self.peers.len())
            .field("stats", &self.stats)
            .finish()
    }
}

impl DeltaSyncSession {
    /// Creates a new [`DeltaSyncSession`] with an HLC clock derived from
    /// `config.local_node`.
    pub fn new(config: DeltaSyncConfig) -> DeltaSyncSession {
        let hlc_node_id = derive_hlc_node_id(config.local_node);
        Self::with_clock(config, HlcClock::new(hlc_node_id))
    }

    /// Creates a new [`DeltaSyncSession`] backed by an explicit [`HlcClock`].
    pub fn with_clock(config: DeltaSyncConfig, hlc: HlcClock) -> DeltaSyncSession {
        let dedup = BoundedIdempotencySet::new(config.dedup_capacity);
        DeltaSyncSession {
            config,
            hlc,
            local_origin_seq: 0,
            epoch_counter: 0,
            durable_cursors: BTreeMap::new(),
            dedup,
            local_records: Vec::new(),
            record_ids: Vec::new(),
            next_record_id: 1,
            by_origin: BTreeMap::new(),
            max_acked_retained: DEFAULT_MAX_ACKED_RETAINED,
            next_auto_prune_at_len: DEFAULT_MAX_ACKED_RETAINED + AUTO_PRUNE_SLACK,
            peers: BTreeMap::new(),
            peer_cursors_kept: 0,
            scoped_cursors: BTreeMap::new(),
            restored_cursors_explicit: false,
            stats: DeltaSyncStats::default(),
        }
    }

    /// Returns the local node identifier.
    pub const fn local_node(&self) -> NodeId {
        self.config.local_node
    }

    /// Returns the session configuration.
    pub fn config(&self) -> &DeltaSyncConfig {
        &self.config
    }

    /// Updates local [`PeerWireCaps`] (for example after a rolling upgrade
    /// advances `min_supported_ver` or `active_wire_ver`).
    pub fn update_wire_caps(&mut self, wire_caps: PeerWireCaps) {
        self.config.wire_caps = wire_caps;
    }

    /// Adopts current delta-streaming [`PeerWireCaps`] from
    /// [`RollingUpgradeState::delta_caps`].
    pub fn sync_from_rolling_upgrade(&mut self, upgrade: &RollingUpgradeState) {
        self.config.wire_caps = upgrade.delta_caps();
    }

    /// Installs or replaces the pre-upload [`DeltaCompactor`] hook.
    ///
    /// See [`DeltaCompactor`] for the full-value state-replacement correctness
    /// contract.
    pub fn set_compactor(&mut self, compactor: Option<Arc<dyn DeltaCompactor>>) {
        self.config.compactor = compactor;
    }

    /// Returns the session's [`HlcClock`].
    pub const fn hlc_clock(&self) -> &HlcClock {
        &self.hlc
    }

    /// Returns a mutable reference to the session's [`HlcClock`].
    pub fn hlc_clock_mut(&mut self) -> &mut HlcClock {
        &mut self.hlc
    }

    /// Returns the session's own per-origin cursors: for each origin, how far
    /// the session holds every record of it. A record the application
    /// appended moves its origin's cursor to it, and a peer's cursor for its
    /// own origin is taken as it is: on a link that carries every scope the
    /// session syncs, for every scope, and on a narrower link for the
    /// records of that link's scope only. Records of such an origin in other
    /// scopes, at or below its cursor, are still taken from other peers,
    /// and those peers are told only how far the session held every record
    /// of the origin before. What else a peer's batches said they covered
    /// is kept for that peer's link and is not here.
    pub fn durable_cursors(&self) -> &BTreeMap<NodeId, DeltaCursor> {
        &self.durable_cursors
    }

    /// Returns the current number of entries held in the bounded idempotency
    /// deduplication set.
    pub fn dedup_len(&self) -> usize {
        self.dedup.len()
    }

    /// Returns `true` if `idempotency_key` is currently tracked in the bounded
    /// idempotency deduplication set. The all-zero key always returns `false`.
    pub fn has_idempotency_key(&self, idempotency_key: [u8; 32]) -> bool {
        if idempotency_key == [0u8; 32] {
            return false;
        }
        self.dedup.by_key.contains_key(&idempotency_key)
    }

    /// Returns all locally retained delta records (both locally originated and
    /// committed from peers).
    pub fn local_records(&self) -> &[DeltaRecord] {
        &self.local_records
    }

    /// Builder-style helper configuring the maximum number of acknowledged
    /// records retained before amortized auto-pruning (default `1_024`).
    pub fn with_max_acked_records(mut self, max_records: usize) -> Self {
        self.set_max_acked_records(max_records);
        self
    }

    /// Updates the maximum number of acknowledged records retained before
    /// amortized auto-pruning, pruning immediately if the new bound is already
    /// exceeded.
    pub fn set_max_acked_records(&mut self, max_records: usize) {
        self.max_acked_retained = max_records;
        self.next_auto_prune_at_len = max_records.saturating_add(AUTO_PRUNE_SLACK);
        if self.local_records.len() >= self.next_auto_prune_at_len {
            let _ = self.auto_prune_acked();
        }
    }

    /// Returns the configured maximum number of acknowledged records retained
    /// before amortized auto-pruning.
    pub fn max_acked_records(&self) -> usize {
        self.max_acked_retained
    }

    /// Returns the highest local `origin_seq` allocated or restored for
    /// `local_node`.
    pub const fn local_origin_seq(&self) -> u64 {
        self.local_origin_seq
    }

    /// Restores a persisted local `origin_seq` high-water mark on startup (for
    /// example when records were previously pruned via
    /// [`DeltaSyncSession::prune_local_records_up_to`]), ensuring subsequent
    /// local mutations allocate strictly higher sequence numbers.
    pub fn restore_local_origin_seq(&mut self, seq: u64) {
        if seq > self.local_origin_seq {
            self.local_origin_seq = seq;
        }
    }

    /// Returns the state of a specific remote peer, if known.
    pub fn peer(&self, peer_id: NodeId) -> Option<&DeltaSyncPeer> {
        self.peers.get(&peer_id)
    }

    /// Returns all tracked remote peers.
    pub fn peers(&self) -> &BTreeMap<NodeId, DeltaSyncPeer> {
        &self.peers
    }

    /// Returns cumulative synchronization statistics.
    pub const fn stats(&self) -> &DeltaSyncStats {
        &self.stats
    }

    /// Restores a previously committed record from local WAL replay on startup
    /// without emitting duplicate [`DeltaSyncOutput::CommitDelta`] events.
    ///
    /// `now_us` is the local wall time. A restored record is never refused,
    /// but its timestamp moves the clock only within the bound a peer's
    /// does: a record stamped further ahead of `now_us` than
    /// [`DeltaSyncConfig::max_clock_drift_us`], or the clock's own bound,
    /// allows is kept without moving the clock, and counted in
    /// [`DeltaSyncStats::clock_drift_refused`]. A log written by a version
    /// before that bound, or under a clock a peer had moved far ahead, may
    /// hold such records; restoring them used to move the clock there, so
    /// that every later record was stamped from there and refused by peers.
    /// A wall clock that is behind at start makes records of the last
    /// minutes look ahead in the same way: restore once the clock is right.
    ///
    /// A restored record of this node's own origin moves that origin's
    /// cursor to it, and the session gives its next local record a later
    /// sequence. One of another origin moves its cursor only as a record
    /// from a peer does, when it is the record right after it, since the log
    /// does not say whether the application or a peer gave it.
    pub fn restore_committed_record(&mut self, record: DeltaRecord, now_us: u64) {
        let ahead = self.clock_refusal(now_us, record.envelope.hlc_ts).is_some();
        if self.record_internal(record, Taken::Restored, !ahead) && ahead {
            bump(&mut self.stats.clock_drift_refused);
        }
    }

    /// Restores persisted per-origin [`DeltaCursor`] entries saved alongside
    /// committed delta batches on startup.
    ///
    /// Once called, subsequent [`DeltaSyncSession::restore_committed_record`]
    /// calls advance `durable_cursors` only for `local_node`, preserving the
    /// exact persisted remote-origin high-water frontier even when earlier
    /// contiguous prefix records were pruned before restart.
    pub fn restore_durable_cursors<I>(&mut self, cursors: I, now_us: u64)
    where
        I: IntoIterator<Item = DeltaCursor>,
    {
        self.restored_cursors_explicit = true;
        for cursor in cursors {
            if cursor.origin_seq == 0 {
                continue;
            }
            let ahead = self.clock_refusal(now_us, cursor.hlc_ts).is_some();
            if ahead {
                bump(&mut self.stats.clock_drift_refused);
            } else if cursor.hlc_ts > self.hlc.last() {
                let _ = self
                    .hlc
                    .observe_unbounded(cursor.hlc_ts.physical_us, cursor.hlc_ts);
            }
            if cursor.origin_node == self.config.local_node
                && cursor.origin_seq > self.local_origin_seq
            {
                self.local_origin_seq = cursor.origin_seq;
            }
            self.hold(cursor);
        }
    }

    /// Records an already-constructed local [`DeltaRecord`] into the outbound
    /// WAL delta log, advancing local durable cursors and HLC state.
    ///
    /// `now_us` is the local wall time. The record's timestamp is bounded as
    /// a peer's is: a record stamped further ahead of `now_us` than
    /// [`DeltaSyncConfig::max_clock_drift_us`] allows is refused, counted in
    /// [`DeltaSyncStats::clock_drift_refused`], and does not move the clock.
    /// A record of another origin was stamped by another node's clock, and
    /// the session sends every record it keeps to its peers, which refuse a
    /// batch that holds one stamped that far ahead.
    ///
    /// Returns `false` if the record was suppressed as a duplicate, exceeded
    /// the single-batch frame size budget, or was refused for its timestamp.
    pub fn append_local_record(&mut self, record: DeltaRecord, now_us: u64) -> bool {
        if !record_fits_any_delta_batch(&record) {
            return false;
        }
        if self.clock_refusal(now_us, record.envelope.hlc_ts).is_some() {
            bump(&mut self.stats.clock_drift_refused);
            return false;
        }
        self.record_internal(record, Taken::Appended, true)
    }

    /// Like [`DeltaSyncSession::emit_local_mutation`], returning `None` without
    /// advancing `local_origin_seq` or the local HLC if `(key, payload)` exceeds
    /// the single-batch wire frame budget.
    #[allow(clippy::too_many_arguments)]
    pub fn try_emit_local_mutation(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key: Vec<u8>,
        payload: Vec<u8>,
        tombstone: bool,
        idempotency_key: [u8; 32],
        now_us: u64,
    ) -> Option<DeltaRecord> {
        let probe_env = CausalEnvelope::new(
            namespace_id,
            HlcTimestamp::ZERO,
            self.config.local_node,
            self.local_origin_seq.saturating_add(1),
            idempotency_key,
            Some(self.local_origin_seq.max(1)),
        );
        let probe = DeltaRecord {
            envelope: probe_env,
            key_scope,
            key: Vec::new(),
            payload: Vec::new(),
            tombstone,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        };
        let base_bytes = record_encoded_bytes(&probe, DELTA_WIRE_VER_CURRENT)?;
        let total = base_bytes
            .checked_add(key.len())?
            .checked_add(payload.len())?
            .checked_add(MAX_BATCH_ENVELOPE_OVERHEAD_BYTES)?;
        if total > MAX_DELTA_BATCH_BYTES {
            return None;
        }
        Some(self.emit_local_mutation(
            namespace_id,
            key_scope,
            key,
            payload,
            tombstone,
            idempotency_key,
            now_us,
        ))
    }

    /// Convenience helper that allocates the next local `origin_seq`, ticks
    /// the local [`HlcClock`] at `now_us`, builds a [`CausalEnvelope`] and
    /// [`DeltaRecord`], appends it to the session, and returns the record.
    #[allow(clippy::too_many_arguments)]
    pub fn emit_local_mutation(
        &mut self,
        namespace_id: NamespaceId,
        key_scope: KeyScopeId,
        key: Vec<u8>,
        payload: Vec<u8>,
        tombstone: bool,
        idempotency_key: [u8; 32],
        now_us: u64,
    ) -> DeltaRecord {
        self.local_origin_seq = self.local_origin_seq.saturating_add(1);
        let seq = self.local_origin_seq;
        let hlc_ts = self.hlc.tick(now_us);
        let base_cursor = (seq > 1).then_some(seq - 1);
        let envelope = CausalEnvelope::new(
            namespace_id,
            hlc_ts,
            self.config.local_node,
            seq,
            idempotency_key,
            base_cursor,
        );
        let record = DeltaRecord {
            envelope,
            key_scope,
            key,
            payload,
            tombstone,
            wire_ver: self
                .config
                .wire_caps
                .active_wire_ver
                .clamp(DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_CURRENT),
        };
        let _ = self.record_internal(record.clone(), Taken::Appended, true);
        record
    }

    /// Prunes retained local delta records whose `(origin_node, origin_seq)`
    /// are at or below `min_cursors`, returning the number of pruned records.
    pub fn prune_local_records_up_to(
        &mut self,
        min_cursors: &BTreeMap<NodeId, DeltaCursor>,
    ) -> usize {
        let before = self.local_records.len();
        self.retain_local_records(|rec| {
            let floor = min_cursors
                .get(&rec.envelope.origin_node)
                .map_or(0, |c| c.origin_seq);
            rec.envelope.origin_seq > floor
        });
        let remaining = self.local_records.len();
        let shrink_target = remaining.max(1024);
        if self.local_records.capacity() > shrink_target.saturating_mul(4) {
            self.local_records.shrink_to(shrink_target);
            self.record_ids.shrink_to(shrink_target);
        }
        self.next_auto_prune_at_len = if remaining > self.max_acked_retained {
            remaining.saturating_add(AUTO_PRUNE_SLACK.max(remaining / 4))
        } else {
            self.max_acked_retained.saturating_add(AUTO_PRUNE_SLACK)
        };
        before.saturating_sub(remaining)
    }

    fn alloc_record_id(&mut self) -> u64 {
        let id = self.next_record_id;
        self.next_record_id = self.next_record_id.saturating_add(1);
        id
    }

    fn retain_local_records(&mut self, mut keep: impl FnMut(&DeltaRecord) -> bool) {
        debug_assert_eq!(self.local_records.len(), self.record_ids.len());
        let mut kept_flags = Vec::with_capacity(self.local_records.len());
        self.local_records.retain(|rec| {
            let k = keep(rec);
            kept_flags.push(k);
            k
        });
        let mut idx = 0usize;
        self.record_ids.retain(|_| {
            let k = kept_flags[idx];
            idx += 1;
            k
        });
        self.rebuild_record_index_and_unsent();
    }

    fn rebuild_record_index_and_unsent(&mut self) {
        debug_assert_eq!(self.local_records.len(), self.record_ids.len());
        self.by_origin.clear();
        for (idx, (rec, &record_id)) in self
            .local_records
            .iter()
            .zip(self.record_ids.iter())
            .enumerate()
        {
            self.by_origin
                .entry(rec.envelope.origin_node)
                .or_default()
                .insert(
                    rec.envelope.origin_seq,
                    EntryMeta {
                        idx,
                        record_id,
                        namespace_id: rec.envelope.namespace_id,
                        key_scope: rec.key_scope,
                    },
                );
        }
        for peer in self.peers.values_mut() {
            rebuild_peer_unsent_origins(peer, &self.by_origin);
        }
    }

    fn maybe_auto_prune(&mut self, drained_unsent: bool) {
        let len = self.local_records.len();
        let threshold = self.max_acked_retained.saturating_add(AUTO_PRUNE_SLACK);
        if len < self.next_auto_prune_at_len && !(drained_unsent && len > threshold) {
            return;
        }
        let _ = self.auto_prune_acked();
    }

    fn auto_prune_acked(&mut self) -> usize {
        let len = self.local_records.len();
        if self.peers.is_empty()
            || self
                .peers
                .values()
                .any(|p| !p.is_handshaked() && p.refusal.is_none())
        {
            self.next_auto_prune_at_len = len
                .max(self.max_acked_retained)
                .saturating_add(AUTO_PRUNE_SLACK.max(len / 4));
            return 0;
        }
        let active_peers: Vec<(DeltaScopeFilter, &BTreeMap<NodeId, DeltaCursor>)> = self
            .peers
            .values()
            .filter_map(|p| {
                p.is_handshaked()
                    .then_some(p.effective_filter.map(|f| (f, &p.peer_durable_cursors)))
                    .flatten()
            })
            .collect();
        if active_peers.is_empty() {
            self.next_auto_prune_at_len = len
                .max(self.max_acked_retained)
                .saturating_add(AUTO_PRUNE_SLACK.max(len / 4));
            return 0;
        }
        let mut keep = vec![true; len];
        let mut kept_acked = 0usize;
        let mut pruned = 0usize;
        for i in (0..len).rev() {
            let rec = &self.local_records[i];
            let origin = rec.envelope.origin_node;
            let seq = rec.envelope.origin_seq;
            let mut matched = false;
            let mut acked_by_all = true;
            for &(filter, cursors) in &active_peers {
                if filter.matches_record(rec) {
                    matched = true;
                    if cursors.get(&origin).map_or(0, |c| c.origin_seq) < seq {
                        acked_by_all = false;
                        break;
                    }
                }
            }
            if matched && acked_by_all {
                if kept_acked < self.max_acked_retained {
                    kept_acked += 1;
                } else {
                    keep[i] = false;
                    pruned += 1;
                }
            }
        }
        if pruned > 0 {
            let mut idx = 0usize;
            self.retain_local_records(|_| {
                let k = keep[idx];
                idx += 1;
                k
            });
        }
        let remaining = self.local_records.len();
        let shrink_target = remaining.max(1024);
        if self.local_records.capacity() > shrink_target.saturating_mul(4) {
            self.local_records.shrink_to(shrink_target);
            self.record_ids.shrink_to(shrink_target);
        }
        self.next_auto_prune_at_len = if remaining > self.max_acked_retained {
            remaining.saturating_add(AUTO_PRUNE_SLACK.max(remaining / 4))
        } else {
            self.max_acked_retained.saturating_add(AUTO_PRUNE_SLACK)
        };
        pruned
    }

    /// Forgets what `peer_id` has said of its cursors and what its waves said
    /// they covered, so that the next wave to it starts from what it says
    /// after this call. Returns `false` if the session knows no such peer.
    ///
    /// For a peer that was restored from an older copy, so that its cursors
    /// moved back, or whose cursors were wrong: these maps only move
    /// forward, and what they hold decides which records the peer is sent.
    /// Records the peer already holds are then sent to it once more, and it
    /// drops them as duplicates.
    pub fn reset_peer_cursors(&mut self, peer_id: NodeId) -> bool {
        let Some(peer) = self.peers.get_mut(&peer_id) else {
            return false;
        };
        self.peer_cursors_kept -= peer.peer_durable_cursors.len() + peer.covered.len();
        peer.peer_durable_cursors.clear();
        peer.covered.clear();
        rebuild_peer_unsent_origins(peer, &self.by_origin);
        peer.local_caught_up = false;
        peer.sent_caught_up_marker = false;
        true
    }

    /// Forgets `peer_id`: its link, what it said of its cursors and what its
    /// waves said they covered. Returns `false` if the session knows no such
    /// peer. A message from it later is taken as from a peer the session
    /// does not know, and the records it sent stay. For a peer gone for
    /// good, so that its place under [`DeltaSyncConfig::max_peers`] is free.
    pub fn forget_peer(&mut self, peer_id: NodeId) -> bool {
        let Some(peer) = self.peers.remove(&peer_id) else {
            return false;
        };
        self.peer_cursors_kept -= peer.peer_durable_cursors.len() + peer.covered.len();
        true
    }

    /// Initiates a bidirectional sync handshake with `peer_id` at `now_us`.
    ///
    /// A peer the session does not know is added whatever
    /// [`DeltaSyncConfig::max_peers`] says: the application chose it.
    pub fn connect_peer(&mut self, peer_id: NodeId, now_us: u64) -> Vec<DeltaSyncOutput> {
        let new_epoch = self.alloc_epoch();
        let default_batch = self.config.max_batch_records;
        let peer = self
            .peers
            .entry(peer_id)
            .or_insert_with(|| DeltaSyncPeer::new(peer_id, new_epoch, default_batch));
        peer.reset_volatile_for_reconnect(new_epoch);
        peer.hello_sent = true;
        peer.last_hello_sent_us = now_us;

        let hlc_ts = self.hlc.tick(now_us);
        let msg = self.build_hello_msg(peer_id, new_epoch, hlc_ts);
        vec![DeltaSyncOutput::Send { to: peer_id, msg }]
    }

    /// Marks the transport link to `peer_id` disconnected, clearing volatile
    /// in-flight and reorder buffers while preserving all durable cursors and
    /// idempotency deduplication state.
    pub fn on_disconnect(&mut self, peer_id: NodeId) {
        let new_epoch = self.alloc_epoch();
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            peer.reset_volatile_for_reconnect(new_epoch);
        }
    }

    /// Disconnects and immediately initiates a fresh resumable reconnect
    /// handshake with `peer_id` at `now_us`.
    pub fn reconnect_peer(&mut self, peer_id: NodeId, now_us: u64) -> Vec<DeltaSyncOutput> {
        self.connect_peer(peer_id, now_us)
    }

    /// Processes an inbound [`DeltaSyncMsg`] at simulated wall time `now_us`,
    /// returning all resulting outbound messages, committed deltas, and state
    /// transitions.
    pub fn on_message(&mut self, msg: DeltaSyncMsg, now_us: u64) -> Vec<DeltaSyncOutput> {
        let mut out = Vec::new();
        match msg {
            DeltaSyncMsg::Hello {
                node_id,
                session_epoch,
                wire_caps,
                scope_filter,
                hlc_ts,
                cursors,
            } => {
                self.handle_hello(
                    node_id,
                    session_epoch,
                    wire_caps,
                    scope_filter,
                    hlc_ts,
                    cursors,
                    now_us,
                    &mut out,
                );
            }
            DeltaSyncMsg::PullRequest {
                from_node,
                session_epoch,
                wire_ver,
                scope_filter,
                since_cursors,
                max_records,
            } => {
                self.handle_pull_request(
                    from_node,
                    session_epoch,
                    wire_ver,
                    scope_filter,
                    since_cursors,
                    max_records,
                    now_us,
                    &mut out,
                );
            }
            DeltaSyncMsg::DeltaBatch {
                from_node,
                session_epoch,
                wire_ver,
                batch_seq,
                framed_batch,
            } => {
                self.handle_delta_batch(
                    from_node,
                    session_epoch,
                    wire_ver,
                    batch_seq,
                    framed_batch,
                    now_us,
                    &mut out,
                );
            }
            DeltaSyncMsg::Ack {
                from_node,
                acked_epoch,
                wire_ver,
                acked_batch_seq,
                durable_cursors,
                hlc_ts,
            } => {
                self.handle_ack(
                    from_node,
                    acked_epoch,
                    wire_ver,
                    acked_batch_seq,
                    durable_cursors,
                    hlc_ts,
                    now_us,
                    &mut out,
                );
            }
            DeltaSyncMsg::Refusal {
                from_node,
                code,
                detail,
            } => {
                self.handle_refusal(from_node, code, detail, &mut out);
            }
        }
        out
    }

    /// Drives retransmission timers, handshake retries, pull retries, and
    /// follow-up pushes of newly appended local deltas at wall time `now_us`.
    pub fn tick(&mut self, now_us: u64) -> Vec<DeltaSyncOutput> {
        let mut out = Vec::new();
        let peer_ids: Vec<NodeId> = self.peers.keys().copied().collect();
        let retry_us = self.config.retry_interval_us;

        for peer_id in peer_ids {
            let (is_refused, handshake_complete, hello_sent, last_hello_us, local_epoch) = {
                let peer = &self.peers[&peer_id];
                (
                    peer.refusal.is_some(),
                    peer.handshake_complete,
                    peer.hello_sent,
                    peer.last_hello_sent_us,
                    peer.local_epoch,
                )
            };
            if is_refused {
                continue;
            }
            if !handshake_complete {
                if hello_sent && now_us.saturating_sub(last_hello_us) >= retry_us {
                    let hlc_ts = self.hlc.last();
                    if let Some(peer) = self.peers.get_mut(&peer_id) {
                        peer.last_hello_sent_us = now_us;
                    }
                    let msg = self.build_hello_msg(peer_id, local_epoch, hlc_ts);
                    out.push(DeltaSyncOutput::Send { to: peer_id, msg });
                }
                continue;
            }

            // 1. Retransmit any timed-out in-flight DeltaBatch frames.
            let mut due_retransmits = Vec::new();
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                for entry in peer.in_flight.values_mut() {
                    if now_us.saturating_sub(entry.sent_at_us) >= retry_us {
                        entry.sent_at_us = now_us;
                        peer.retransmissions = peer.retransmissions.saturating_add(1);
                        self.stats.batches_retransmitted =
                            self.stats.batches_retransmitted.saturating_add(1);
                        due_retransmits.push(DeltaSyncMsg::DeltaBatch {
                            from_node: self.config.local_node,
                            session_epoch: peer.local_epoch,
                            wire_ver: entry.wire_ver,
                            batch_seq: entry.batch_seq,
                            framed_batch: entry.framed_batch.clone(),
                        });
                    }
                }
            }
            for msg in due_retransmits {
                out.push(DeltaSyncOutput::Send { to: peer_id, msg });
            }

            // 2. If remote has not finished catching us up yet, retry PullRequest.
            let should_repull = {
                let peer = &self.peers[&peer_id];
                !peer.remote_caught_up && now_us.saturating_sub(peer.last_pull_sent_us) >= retry_us
            };
            if should_repull {
                self.emit_pull_request(peer_id, now_us, &mut out);
            }

            // 3. Push newly appended local deltas once earlier waves drain.
            let should_push_wave = {
                let peer = &self.peers[&peer_id];
                peer.is_handshaked()
                    && !peer.local_caught_up
                    && peer.in_flight.is_empty()
                    && peer.pending_queue.is_empty()
            };
            if should_push_wave {
                self.build_and_flush_outbound(peer_id, now_us, &mut out);
            }
        }
        out
    }

    /// The limits of the cursors kept for peers: for one peer's map, and for
    /// all peers' maps together.
    fn peer_cursor_limits(&self) -> PeerCursorLimits {
        PeerCursorLimits {
            per_peer: self.config.max_peer_cursors.max(1),
            total: self.config.max_peer_cursors_total.max(1),
        }
    }

    fn alloc_epoch(&mut self) -> u64 {
        self.epoch_counter = self.epoch_counter.saturating_add(1);
        self.epoch_counter
    }

    /// Takes `record` into the log and the cursors. Its timestamp is merged
    /// into the clock only if `merge_clock`: the caller has checked it
    /// against the bound of [`DeltaSyncConfig::max_clock_drift_us`].
    fn record_internal(&mut self, record: DeltaRecord, taken: Taken, merge_clock: bool) -> bool {
        let origin = record.envelope.origin_node;
        let seq = record.envelope.origin_seq;
        let idem = record.envelope.idempotency_key;
        match self.dedup.insert(idem, origin, seq, record.envelope.hlc_ts) {
            DedupOutcome::Duplicate => return false,
            DedupOutcome::Supersedes {
                prev_origin,
                prev_seq,
            } => {
                self.retain_local_records(|r| {
                    !(r.envelope.origin_node == prev_origin
                        && r.envelope.origin_seq == prev_seq
                        && r.envelope.idempotency_key == idem)
                });
            }
            DedupOutcome::Fresh => {}
        }
        // Only a record of the local log, or one the application appends,
        // sets the sequence of the next local record; a peer's never comes
        // here for this node's own origin.
        if origin == self.config.local_node
            && !matches!(taken, Taken::From(_))
            && seq > self.local_origin_seq
        {
            self.local_origin_seq = seq;
        }
        // A record the application appends, and one from a peer's batch,
        // come here only after their timestamps passed the bound of
        // `max_clock_drift_us`; a restored record stamped past it does not
        // move the clock.
        if merge_clock && record.envelope.hlc_ts > self.hlc.last() {
            let _ = self
                .hlc
                .observe_unbounded(record.envelope.hlc_ts.physical_us, record.envelope.hlc_ts);
        }
        match taken {
            Taken::Appended => self.hold(record.cursor()),
            Taken::Restored if origin == self.config.local_node => self.hold(record.cursor()),
            Taken::Restored if self.restored_cursors_explicit => {}
            Taken::Restored | Taken::From(_) => self.hold_next(record.cursor()),
        }
        let received_from = match taken {
            Taken::From(peer) => Some(peer),
            Taken::Appended | Taken::Restored => None,
        };

        let record_id = self.alloc_record_id();
        let idx = self.local_records.len();
        let ns = record.envelope.namespace_id;
        let key_scope = record.key_scope;
        self.local_records.push(record);
        self.record_ids.push(record_id);
        self.by_origin.entry(origin).or_default().insert(
            seq,
            EntryMeta {
                idx,
                record_id,
                namespace_id: ns,
                key_scope,
            },
        );
        let inserted = &self.local_records[idx];
        for (peer_id, peer) in &mut self.peers {
            if let Some(filter) = peer.effective_filter
                && filter.matches_record(inserted)
            {
                let peer_seq = peer
                    .peer_durable_cursors
                    .get(&origin)
                    .map_or(0, |c| c.origin_seq);
                if seq > peer_seq {
                    peer.unsent_origins.insert(origin);
                    if Some(*peer_id) != received_from {
                        peer.local_caught_up = false;
                        peer.sent_caught_up_marker = false;
                    }
                }
            }
        }
        true
    }

    /// Moves the session's own cursor for `cursor`'s origin up to `cursor`.
    /// A cursor of an origin other than this node's that would be one past
    /// [`DeltaSyncConfig::max_origins`] is not kept, and is counted.
    fn hold(&mut self, cursor: DeltaCursor) {
        let origin = cursor.origin_node;
        let local = self.config.local_node;
        let others =
            self.durable_cursors.len() - usize::from(self.durable_cursors.contains_key(&local));
        if origin != local
            && !self.durable_cursors.contains_key(&origin)
            && others >= self.config.max_origins.max(1)
        {
            bump(&mut self.stats.origin_cursors_dropped);
            return;
        }
        merge_delta_cursor(&mut self.durable_cursors, cursor);
    }

    /// Moves the session's own cursor to `cursor` if `cursor` is the record
    /// right after it, and on over the records after that the session took
    /// before, so that it holds every record of the origin up to there.
    fn hold_next(&mut self, cursor: DeltaCursor) {
        let origin = cursor.origin_node;
        let held = self
            .durable_cursors
            .get(&origin)
            .map_or(0, |c| c.origin_seq);
        if held.checked_add(1) != Some(cursor.origin_seq) {
            return;
        }
        let mut last = cursor;
        while let Some(next) = last.origin_seq.checked_add(1)
            && let Some(hlc_ts) = self.dedup.held_at(origin, next)
        {
            last = DeltaCursor::new(origin, next, hlc_ts);
        }
        self.hold(last);
    }

    /// Moves the session's own cursor toward `cursor` over the records of
    /// the origin the session holds without a gap, and to `cursor` itself if
    /// it holds every one up to it. It looks only at the records the
    /// duplicate set holds, and stops at the first it does not.
    fn hold_through(&mut self, cursor: DeltaCursor) {
        let origin = cursor.origin_node;
        let held = self
            .durable_cursors
            .get(&origin)
            .map_or(0, |c| c.origin_seq);
        if cursor.origin_seq <= held {
            return;
        }
        let mut last = None;
        let mut next = held + 1;
        while let Some(hlc_ts) = self.dedup.held_at(origin, next) {
            if next == cursor.origin_seq {
                last = Some(cursor);
                break;
            }
            last = Some(DeltaCursor::new(origin, next, hlc_ts));
            next += 1;
        }
        if let Some(last) = last {
            self.hold(last);
        }
    }

    /// Takes `cursor`, the sender's own, said on a link of `scope`, narrower
    /// than the session's: the session's own cursor moves to it and holds
    /// for the records of that scope only, and what it held for every scope
    /// before is kept for the others.
    fn hold_scoped(&mut self, cursor: DeltaCursor, scope: DeltaScopeFilter) {
        let origin = cursor.origin_node;
        let before = self.durable_cursors.get(&origin).copied();
        if before.is_some_and(|before| before.origin_seq >= cursor.origin_seq) {
            return;
        }
        self.hold(cursor);
        if self.durable_cursors.get(&origin) != before.as_ref() {
            self.scoped_cursors.entry(origin).or_insert(ScopedCursor {
                scope,
                below: before,
            });
        }
    }

    /// Takes `cursor`, the sender's own, said on a link that carries every
    /// scope the session syncs. It holds for every scope, so a cursor the
    /// origin said for a narrower one holds for every scope up to it.
    fn hold_whole(&mut self, cursor: DeltaCursor) {
        let origin = cursor.origin_node;
        self.hold(cursor);
        let frontier = self
            .durable_cursors
            .get(&origin)
            .map_or(0, |c| c.origin_seq);
        if cursor.origin_seq >= frontier {
            self.scoped_cursors.remove(&origin);
        } else if let Some(scoped) = self.scoped_cursors.get_mut(&origin)
            && scoped
                .below
                .is_none_or(|below| below.origin_seq < cursor.origin_seq)
        {
            scoped.below = Some(cursor);
        }
    }

    fn build_hello_msg(
        &mut self,
        peer_id: NodeId,
        session_epoch: u64,
        hlc_ts: HlcTimestamp,
    ) -> DeltaSyncMsg {
        DeltaSyncMsg::Hello {
            node_id: self.config.local_node,
            session_epoch,
            wire_caps: self.config.wire_caps,
            scope_filter: self.config.scope_filter,
            hlc_ts,
            cursors: self.cursors_for_peer(peer_id, &[]),
        }
    }

    /// The cursors this session tells `peer_id` in a hello, a pull request
    /// or an acknowledgement: for each origin, the higher of what the
    /// session holds and what the peer's own waves said they covered. The
    /// second is told to that peer only: it says the peer need not send the
    /// wave again, and no other peer learns of it.
    ///
    /// A message carries at most [`MAX_DELTA_BATCH_CURSORS`] cursors. When
    /// there are more, this gives the cursors of the origins in `first` (the
    /// origins of a batch being acknowledged, whose sender waits for them),
    /// then the others in turn, going on after the last origin the peer was
    /// told in turn before. The peer merges what it is given, so every
    /// cursor reaches it over the messages that follow.
    fn cursors_for_peer(
        &mut self,
        peer_id: NodeId,
        first: &[NodeId],
    ) -> BTreeMap<NodeId, DeltaCursor> {
        let mut all = self.durable_cursors.clone();
        let mut peer = self.peers.get_mut(&peer_id);
        // A cursor an origin said for one scope is told only to a link of
        // that scope; another is told how far the session held every record
        // of the origin before.
        let link = peer
            .as_ref()
            .and_then(|peer| peer.effective_filter.or(peer.cursors_filter));
        for (origin, scoped) in &self.scoped_cursors {
            if Some(scoped.scope) != link {
                match scoped.below {
                    Some(below) => all.insert(*origin, below),
                    None => all.remove(origin),
                };
            }
        }
        if let Some(peer) = &peer {
            for cursor in peer.covered.values() {
                merge_delta_cursor(&mut all, *cursor);
            }
        }
        if all.len() <= MAX_DELTA_BATCH_CURSORS {
            return all;
        }
        let mut part = BTreeMap::new();
        for origin in first {
            if part.len() == MAX_DELTA_BATCH_CURSORS {
                break;
            }
            if let Some(cursor) = all.get(origin) {
                part.insert(*origin, *cursor);
            }
        }
        let told_to = peer.as_ref().and_then(|peer| peer.cursors_told_to);
        let (after, upto) = match told_to {
            Some(origin) => (Bound::Excluded(origin), Bound::Included(origin)),
            None => (Bound::Unbounded, Bound::Unbounded),
        };
        let wrapped = told_to.map(|_| all.range((Bound::Unbounded, upto)));
        let in_turn = all
            .range((after, Bound::Unbounded))
            .chain(wrapped.into_iter().flatten());
        let mut last = told_to;
        for (origin, cursor) in in_turn {
            if part.len() == MAX_DELTA_BATCH_CURSORS {
                break;
            }
            part.insert(*origin, *cursor);
            last = Some(*origin);
        }
        if let Some(peer) = &mut peer {
            peer.cursors_told_to = last;
        }
        part
    }

    fn emit_pull_request(&mut self, peer_id: NodeId, now_us: u64, out: &mut Vec<DeltaSyncOutput>) {
        let (session_epoch, wire_ver, scope_filter) = {
            let Some(peer) = self.peers.get_mut(&peer_id) else {
                return;
            };
            let (Some(ver), Some(filter)) = (peer.negotiated_wire_ver, peer.effective_filter)
            else {
                return;
            };
            peer.last_pull_sent_us = now_us;
            (peer.local_epoch, ver, filter)
        };
        let since_cursors = self.cursors_for_peer(peer_id, &[]);
        out.push(DeltaSyncOutput::Send {
            to: peer_id,
            msg: DeltaSyncMsg::PullRequest {
                from_node: self.config.local_node,
                session_epoch,
                wire_ver,
                scope_filter,
                since_cursors,
                max_records: self.config.max_batch_records.min(u32::MAX as usize) as u32,
            },
        });
    }

    /// The text of a refusal if `ts`, which a peer sent, is further ahead of
    /// `now_us` than [`DeltaSyncConfig::max_clock_drift_us`] and the clock's
    /// own bound allow. A timestamp in the past is never refused.
    fn clock_refusal(&self, now_us: u64, ts: HlcTimestamp) -> Option<String> {
        let bound = self
            .config
            .max_clock_drift_us
            .min(self.hlc.max_drift_us().unwrap_or(u64::MAX));
        (ts.physical_us > now_us.saturating_add(bound)).then(|| {
            format!(
                "a timestamp of {}us is more than {}us ahead of the local time {}us \
                 (DeltaSyncConfig::max_clock_drift_us)",
                ts.physical_us, bound, now_us
            )
        })
    }

    /// The text of a refusal if a record, cursor, or coalesced entry of `batch`
    /// is stamped too far ahead of `now_us`.
    fn batch_clock_refusal(&self, batch: &DeltaBatch, now_us: u64) -> Option<String> {
        let records = batch.records.iter().map(|r| r.envelope.hlc_ts);
        let cursors = batch.high_water_cursors.iter().map(|c| c.hlc_ts);
        let coalesced = batch.coalesced_records.iter().map(|c| c.hlc_ts);
        records
            .chain(cursors)
            .chain(coalesced)
            .find_map(|ts| self.clock_refusal(now_us, ts))
    }

    /// Refuses a batch for a timestamp too far ahead. The link is left as it
    /// is, as for any other batch that is refused.
    fn refuse_batch_clock(
        &mut self,
        peer_id: NodeId,
        detail: String,
        out: &mut Vec<DeltaSyncOutput>,
    ) {
        bump(&mut self.stats.clock_drift_refused);
        self.stats.refusals_sent = self.stats.refusals_sent.saturating_add(1);
        out.push(DeltaSyncOutput::Send {
            to: peer_id,
            msg: DeltaSyncMsg::Refusal {
                from_node: self.config.local_node,
                code: RefusalCode::BadMessage,
                detail,
            },
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_hello(
        &mut self,
        peer_id: NodeId,
        session_epoch: u64,
        peer_caps: PeerWireCaps,
        peer_scope_filter: DeltaScopeFilter,
        peer_hlc: HlcTimestamp,
        peer_cursors: BTreeMap<NodeId, DeltaCursor>,
        now_us: u64,
        out: &mut Vec<DeltaSyncOutput>,
    ) {
        // Checked before anything is kept of the peer: a hello stamped too
        // far ahead is refused and leaves the clock as it was.
        if let Some(detail) = self.clock_refusal(now_us, peer_hlc) {
            let known_epoch = self.peers.get(&peer_id).and_then(|p| p.remote_epoch);
            if known_epoch.is_some_and(|known| session_epoch < known) {
                // An old hello, dropped as any other.
                bump(&mut self.stats.stale_epoch_dropped);
                return;
            }
            bump(&mut self.stats.clock_drift_refused);
            // A peer not known yet is not added; a link that was open is
            // marked refused, as for a hello with the wrong version or scope.
            let code = RefusalCode::BadMessage;
            self.reject_peer(peer_id, session_epoch, peer_caps, code, detail, out);
            return;
        }
        if peer_hlc != HlcTimestamp::ZERO {
            let _ = self.hlc.observe(now_us, peer_hlc);
        }

        let default_batch = self.config.max_batch_records;
        if !self.peers.contains_key(&peer_id) {
            if self.peers.len() >= self.config.max_peers.max(1) {
                // A peer not known yet is not added past the limit.
                bump(&mut self.stats.peers_refused);
                let detail = format!(
                    "the session keeps {} peers already (DeltaSyncConfig::max_peers)",
                    self.peers.len()
                );
                let code = RefusalCode::Overloaded;
                self.reject_peer(peer_id, session_epoch, peer_caps, code, detail, out);
                return;
            }
            let initial_epoch = self.alloc_epoch();
            self.peers.insert(
                peer_id,
                DeltaSyncPeer::new(peer_id, initial_epoch, default_batch),
            );
        }

        // Check epoch ordering against previously observed remote epochs.
        let (
            prev_remote_epoch,
            last_remote_hello_hlc,
            was_complete,
            was_refused,
            hello_already_sent,
            peer_acked_hello,
            cur_local_epoch,
        ) = {
            let peer = &self.peers[&peer_id];
            (
                peer.remote_epoch,
                peer.last_remote_hello_hlc,
                peer.handshake_complete,
                peer.refusal.is_some(),
                peer.hello_sent,
                peer.peer_acknowledged_hello,
                peer.local_epoch,
            )
        };

        // A restarted remote `DeltaSyncSession` resets its `epoch_counter` back
        // to `1` with a strictly newer HLC timestamp than its prior `Hello`.
        let peer_restarted = session_epoch == 1
            && peer_hlc > last_remote_hello_hlc
            && prev_remote_epoch
                .is_some_and(|prev| session_epoch < prev || was_complete || was_refused);

        if let Some(prev) = prev_remote_epoch
            && !peer_restarted
        {
            if session_epoch < prev {
                self.stats.stale_epoch_dropped = self.stats.stale_epoch_dropped.saturating_add(1);
                return;
            }
            if session_epoch == prev {
                // Duplicate or retransmitted Hello for the current epoch.
                let limits = self.peer_cursor_limits();
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    for cursor in peer_cursors.into_values() {
                        let cursor_origin = cursor.origin_node;
                        let map = &mut peer.peer_durable_cursors;
                        if merge_peer_cursor(map, cursor, limits, &mut self.peer_cursors_kept) {
                            sync_peer_unsent_for_origin(peer, &self.by_origin, cursor_origin);
                        } else {
                            bump(&mut self.stats.peer_cursors_dropped);
                        }
                    }
                    if let Some((code, detail)) = peer.refusal.clone() {
                        out.push(DeltaSyncOutput::Send {
                            to: peer_id,
                            msg: DeltaSyncMsg::Refusal {
                                from_node: self.config.local_node,
                                code,
                                detail,
                            },
                        });
                        return;
                    }
                }
                if was_complete && !peer_acked_hello {
                    let hlc_ts = self.hlc.last();
                    let msg = self.build_hello_msg(peer_id, cur_local_epoch, hlc_ts);
                    out.push(DeltaSyncOutput::Send { to: peer_id, msg });
                    self.emit_pull_request(peer_id, now_us, out);
                }
                return;
            }
        }

        // Validate wire version compatibility (N-2..N).
        let negotiated_ver = match negotiate_delta_wire_version(self.config.wire_caps, peer_caps) {
            Ok(ver) => ver,
            Err(refusal) => {
                let code = refusal.refusal_code();
                let detail = refusal.to_string();
                self.reject_peer(peer_id, session_epoch, peer_caps, code, detail, out);
                return;
            }
        };

        // Validate scope filter intersection.
        let Some(effective_filter) = self.config.scope_filter.intersect(peer_scope_filter) else {
            let detail = format!(
                "incompatible delta scope filters: local=({}, {:?}) peer=({}, {:?})",
                self.config.scope_filter.namespace_id,
                self.config.scope_filter.key_scope,
                peer_scope_filter.namespace_id,
                peer_scope_filter.key_scope
            );
            self.reject_peer(
                peer_id,
                session_epoch,
                peer_caps,
                RefusalCode::Forbidden,
                detail,
                out,
            );
            return;
        };

        // Reconcile any rollback of `peer_id`'s own origin reported in its new
        // `Hello` before building our reply `Hello` / `PullRequest` cursors.
        self.reconcile_peer_own_origin_rollback(peer_id, &peer_cursors, effective_filter);

        // Determine whether to allocate a fresh local epoch and send a Hello
        // reply (passive accept, reconnect after refusal, or peer-initiated
        // reconnect while we still held an older active handshake).
        let reset_session = was_complete || was_refused || peer_restarted;
        let need_reply_hello = reset_session || !hello_already_sent;
        let local_epoch = if reset_session {
            self.alloc_epoch()
        } else {
            cur_local_epoch
        };

        {
            let limits = self.peer_cursor_limits();
            let peer = self.peers.get_mut(&peer_id).expect("peer inserted above");
            if reset_session {
                peer.reset_volatile_for_reconnect(local_epoch);
            }
            peer.remote_epoch = Some(session_epoch);
            if peer_hlc > peer.last_remote_hello_hlc {
                peer.last_remote_hello_hlc = peer_hlc;
            }
            peer.peer_caps = Some(peer_caps);
            peer.negotiated_wire_ver = Some(negotiated_ver);
            peer.effective_filter = Some(effective_filter);
            peer.handshake_complete = true;
            peer.hello_sent = true;
            peer.peer_acknowledged_hello = false;
            peer.refusal = None;
            peer.local_caught_up = false;
            peer.remote_caught_up = false;
            peer.sent_caught_up_marker = false;
            let full_cursor_snapshot = peer_cursors.len() < MAX_DELTA_BATCH_CURSORS;
            if peer.cursors_filter != Some(effective_filter) || full_cursor_snapshot {
                // Replace the peer's cursor table on a new session epoch when
                // the `Hello` carries the complete cursor set (or a new scope)
                // so a rolled-back receiver has missing records re-sent.
                self.peer_cursors_kept -= peer.peer_durable_cursors.len() + peer.covered.len();
                peer.peer_durable_cursors.clear();
                peer.covered.clear();
                peer.cursors_filter = Some(effective_filter);
                peer.cursors_told_to = None;
                for cursor in peer_cursors.into_values() {
                    let map = &mut peer.peer_durable_cursors;
                    if !merge_peer_cursor(map, cursor, limits, &mut self.peer_cursors_kept) {
                        bump(&mut self.stats.peer_cursors_dropped);
                    }
                }
            } else {
                self.peer_cursors_kept -= peer.covered.len();
                peer.covered.clear();
                for cursor in peer_cursors.into_values() {
                    if let Some(existing) = peer.peer_durable_cursors.get_mut(&cursor.origin_node)
                        && existing.origin_seq > cursor.origin_seq
                    {
                        *existing = cursor;
                        continue;
                    }
                    let map = &mut peer.peer_durable_cursors;
                    if !merge_peer_cursor(map, cursor, limits, &mut self.peer_cursors_kept) {
                        bump(&mut self.stats.peer_cursors_dropped);
                    }
                }
            }
            rebuild_peer_unsent_origins(peer, &self.by_origin);
            if need_reply_hello {
                peer.last_hello_sent_us = now_us;
            }
        }

        out.push(DeltaSyncOutput::PeerNegotiated {
            peer: peer_id,
            wire_ver: negotiated_ver,
            effective_filter,
        });

        if need_reply_hello {
            let hlc_ts = self.hlc.tick(now_us);
            let hello = self.build_hello_msg(peer_id, local_epoch, hlc_ts);
            out.push(DeltaSyncOutput::Send {
                to: peer_id,
                msg: hello,
            });
        }

        // Kick off bidirectional pull immediately upon completing handshake.
        self.emit_pull_request(peer_id, now_us, out);
    }

    /// Reconciles local durable cursors and deduplication state for `peer_id`'s
    /// own origin when `peer_id` reconnects in a new session epoch after a
    /// rollback to an earlier record set.
    fn reconcile_peer_own_origin_rollback(
        &mut self,
        peer_id: NodeId,
        peer_cursors: &BTreeMap<NodeId, DeltaCursor>,
        effective_filter: DeltaScopeFilter,
    ) {
        if peer_id == self.config.local_node || effective_filter != self.config.scope_filter {
            return;
        }
        if peer_cursors.len() >= MAX_DELTA_BATCH_CURSORS && !peer_cursors.contains_key(&peer_id) {
            return;
        }
        let Some(held_cur) = self.durable_cursors.get(&peer_id).copied() else {
            return;
        };
        match peer_cursors.get(&peer_id).copied() {
            None => {
                self.durable_cursors.remove(&peer_id);
                self.scoped_cursors.remove(&peer_id);
                self.dedup.purge_origin_from(peer_id, 1);
                self.retain_local_records(|r| r.envelope.origin_node != peer_id);
            }
            Some(c)
                if c.origin_seq < held_cur.origin_seq
                    || (c.origin_seq == held_cur.origin_seq && c.hlc_ts != held_cur.hlc_ts)
                    || self
                        .dedup
                        .held_at(peer_id, c.origin_seq)
                        .is_some_and(|t| t != c.hlc_ts) =>
            {
                let after = c.origin_seq.saturating_add(1);
                self.dedup.purge_origin_from(peer_id, after);
                if self.dedup.held_at(peer_id, c.origin_seq) == Some(c.hlc_ts) {
                    self.retain_local_records(|r| {
                        !(r.envelope.origin_node == peer_id && r.envelope.origin_seq >= after)
                    });
                    self.durable_cursors.insert(peer_id, c);
                    self.scoped_cursors.remove(&peer_id);
                } else {
                    self.dedup.purge_origin_from(peer_id, c.origin_seq);
                    self.retain_local_records(|r| {
                        !(r.envelope.origin_node == peer_id
                            && r.envelope.origin_seq >= c.origin_seq)
                    });
                    self.durable_cursors.remove(&peer_id);
                    self.scoped_cursors.remove(&peer_id);
                }
            }
            _ => {}
        }
    }

    fn reject_peer(
        &mut self,
        peer_id: NodeId,
        remote_epoch: u64,
        peer_caps: PeerWireCaps,
        code: RefusalCode,
        detail: String,
        out: &mut Vec<DeltaSyncOutput>,
    ) {
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            peer.remote_epoch = Some(remote_epoch);
            peer.peer_caps = Some(peer_caps);
            peer.negotiated_wire_ver = None;
            peer.effective_filter = None;
            peer.unsent_origins.clear();
            peer.hello_sent = false;
            peer.handshake_complete = false;
            peer.peer_acknowledged_hello = false;
            peer.refusal = Some((code, detail.clone()));
            peer.in_flight.clear();
            peer.pending_queue.clear();
            peer.reorder_buffer.clear();
        }
        self.stats.refusals_sent = self.stats.refusals_sent.saturating_add(1);
        out.push(DeltaSyncOutput::PeerRefused {
            peer: peer_id,
            code,
            detail: detail.clone(),
        });
        out.push(DeltaSyncOutput::Send {
            to: peer_id,
            msg: DeltaSyncMsg::Refusal {
                from_node: self.config.local_node,
                code,
                detail,
            },
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_pull_request(
        &mut self,
        peer_id: NodeId,
        session_epoch: u64,
        wire_ver: u16,
        scope_filter: DeltaScopeFilter,
        since_cursors: BTreeMap<NodeId, DeltaCursor>,
        max_records: u32,
        now_us: u64,
        out: &mut Vec<DeltaSyncOutput>,
    ) {
        let Some((negotiated_ver, effective_filter, remote_epoch)) = self
            .peers
            .get(&peer_id)
            .map(|p| (p.negotiated_wire_ver, p.effective_filter, p.remote_epoch))
        else {
            return;
        };
        let (Some(negotiated_ver), Some(effective_filter), Some(remote_epoch)) =
            (negotiated_ver, effective_filter, remote_epoch)
        else {
            // Peer has not finished handshake yet; ignore until Hello completes.
            return;
        };
        if session_epoch != remote_epoch {
            self.stats.stale_epoch_dropped = self.stats.stale_epoch_dropped.saturating_add(1);
            return;
        }
        if wire_ver != negotiated_ver
            || wire_ver < self.config.wire_caps.min_supported_ver
            || wire_ver > self.config.wire_caps.max_supported_ver
        {
            let detail = format!(
                "pull request wire version {wire_ver} disagrees with negotiated version {negotiated_ver}"
            );
            self.stats.refusals_sent = self.stats.refusals_sent.saturating_add(1);
            out.push(DeltaSyncOutput::Send {
                to: peer_id,
                msg: DeltaSyncMsg::Refusal {
                    from_node: self.config.local_node,
                    code: RefusalCode::Unsupported,
                    detail,
                },
            });
            return;
        }
        if scope_filter != effective_filter {
            let detail = "pull request scope filter disagrees with negotiated filter".to_owned();
            self.stats.refusals_sent = self.stats.refusals_sent.saturating_add(1);
            out.push(DeltaSyncOutput::Send {
                to: peer_id,
                msg: DeltaSyncMsg::Refusal {
                    from_node: self.config.local_node,
                    code: RefusalCode::Forbidden,
                    detail,
                },
            });
            return;
        }

        let mut retransmits = Vec::new();
        let should_build_wave;
        {
            let limits = self.peer_cursor_limits();
            let peer = self.peers.get_mut(&peer_id).expect("peer checked above");
            peer.peer_acknowledged_hello = true;
            if max_records > 0 {
                peer.peer_max_records = (max_records as usize).min(self.config.max_batch_records);
            }
            for cursor in since_cursors.into_values() {
                let cursor_origin = cursor.origin_node;
                let map = &mut peer.peer_durable_cursors;
                if merge_peer_cursor(map, cursor, limits, &mut self.peer_cursors_kept) {
                    sync_peer_unsent_for_origin(peer, &self.by_origin, cursor_origin);
                } else {
                    bump(&mut self.stats.peer_cursors_dropped);
                }
            }

            // Retire unacknowledged in-flight batches solely via cumulative
            // `Ack` (`acked_batch_seq >= batch_seq`) so cursor updates learned
            // from other peers never drop a missing `batch_seq` and permanently
            // wedge the peer's contiguous reorder buffer.
            if !peer.in_flight.is_empty() {
                // Retransmit unacknowledged in-flight batches immediately on
                // pull retry.
                for entry in peer.in_flight.values_mut() {
                    entry.sent_at_us = now_us;
                    peer.retransmissions = peer.retransmissions.saturating_add(1);
                    self.stats.batches_retransmitted =
                        self.stats.batches_retransmitted.saturating_add(1);
                    retransmits.push(DeltaSyncMsg::DeltaBatch {
                        from_node: self.config.local_node,
                        session_epoch: peer.local_epoch,
                        wire_ver: entry.wire_ver,
                        batch_seq: entry.batch_seq,
                        framed_batch: entry.framed_batch.clone(),
                    });
                }
                should_build_wave = false;
            } else {
                should_build_wave = peer.pending_queue.is_empty();
            }
        }

        for msg in retransmits {
            out.push(DeltaSyncOutput::Send { to: peer_id, msg });
        }

        if should_build_wave {
            self.build_and_flush_outbound(peer_id, now_us, out);
        } else {
            self.flush_pending_outbound(peer_id, now_us, out);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_delta_batch(
        &mut self,
        peer_id: NodeId,
        session_epoch: u64,
        wire_ver: u16,
        batch_seq: u64,
        framed_batch: Vec<u8>,
        now_us: u64,
        out: &mut Vec<DeltaSyncOutput>,
    ) {
        let Some((negotiated_ver, effective_filter, remote_epoch)) = self
            .peers
            .get(&peer_id)
            .map(|p| (p.negotiated_wire_ver, p.effective_filter, p.remote_epoch))
        else {
            return;
        };
        let (Some(negotiated_ver), Some(effective_filter), Some(remote_epoch)) =
            (negotiated_ver, effective_filter, remote_epoch)
        else {
            return;
        };
        if session_epoch != remote_epoch {
            self.stats.stale_epoch_dropped = self.stats.stale_epoch_dropped.saturating_add(1);
            return;
        }
        if let Some(peer) = self.peers.get_mut(&peer_id) {
            peer.peer_acknowledged_hello = true;
        }

        // Decode with strict local wire version bounds (enforces N-2..N).
        let batch = match decode_delta_batch_with_bounds(
            &framed_batch,
            self.config.wire_caps.min_supported_ver,
            self.config.wire_caps.max_supported_ver,
        ) {
            Ok(batch) => batch,
            Err(err) => {
                let code = match err {
                    DeltaWireError::UnsupportedWireVersion { .. } => RefusalCode::Unsupported,
                    _ => RefusalCode::BadMessage,
                };
                self.stats.refusals_sent = self.stats.refusals_sent.saturating_add(1);
                out.push(DeltaSyncOutput::Send {
                    to: peer_id,
                    msg: DeltaSyncMsg::Refusal {
                        from_node: self.config.local_node,
                        code,
                        detail: err.to_string(),
                    },
                });
                return;
            }
        };

        if batch.wire_ver != wire_ver || batch.wire_ver != negotiated_ver {
            self.stats.refusals_sent = self.stats.refusals_sent.saturating_add(1);
            out.push(DeltaSyncOutput::Send {
                to: peer_id,
                msg: DeltaSyncMsg::Refusal {
                    from_node: self.config.local_node,
                    code: RefusalCode::Unsupported,
                    detail: format!(
                        "batch wire version {} does not match negotiated version {}",
                        batch.wire_ver, negotiated_ver
                    ),
                },
            });
            return;
        }
        if batch.batch_seq != batch_seq || batch_seq == 0 {
            self.stats.refusals_sent = self.stats.refusals_sent.saturating_add(1);
            out.push(DeltaSyncOutput::Send {
                to: peer_id,
                msg: DeltaSyncMsg::Refusal {
                    from_node: self.config.local_node,
                    code: RefusalCode::BadMessage,
                    detail: "batch sequence mismatch or zero".to_owned(),
                },
            });
            return;
        }
        if batch.filter != effective_filter {
            self.stats.refusals_sent = self.stats.refusals_sent.saturating_add(1);
            out.push(DeltaSyncOutput::Send {
                to: peer_id,
                msg: DeltaSyncMsg::Refusal {
                    from_node: self.config.local_node,
                    code: RefusalCode::Forbidden,
                    detail: "delta batch scope filter disagrees with negotiated filter".to_owned(),
                },
            });
            return;
        }

        // Every timestamp of the batch is checked before any of it is taken:
        // a batch with one too far ahead is refused whole, and the clock,
        // the cursors and the expected batch number stay as they were, so
        // the same batch is taken once its timestamps are in bound.
        if let Some(detail) = self.batch_clock_refusal(&batch, now_us) {
            self.refuse_batch_clock(peer_id, detail, out);
            return;
        }

        // The origins this batch names: its sender waits for their cursors,
        // so the acknowledgement tells them first.
        let mut first = Vec::new();
        batch_origins(&batch, &mut first);

        self.stats.batches_received = self.stats.batches_received.saturating_add(1);
        let expected_seq = {
            let peer = self.peers.get_mut(&peer_id).expect("peer checked above");
            peer.batches_received = peer.batches_received.saturating_add(1);
            peer.next_expected_batch_seq
        };

        if batch_seq < expected_seq {
            // Duplicate of an already contiguously committed batch: suppress
            // all records and re-acknowledge our current durable cursor state.
            self.stats.duplicates_suppressed = self
                .stats
                .duplicates_suppressed
                .saturating_add(batch.records.len() as u64);
            let acked_seq = expected_seq.saturating_sub(1);
            let durable_cursors = self.cursors_for_peer(peer_id, &first);
            out.push(DeltaSyncOutput::Send {
                to: peer_id,
                msg: DeltaSyncMsg::Ack {
                    from_node: self.config.local_node,
                    acked_epoch: remote_epoch,
                    wire_ver: negotiated_ver,
                    acked_batch_seq: acked_seq,
                    durable_cursors,
                    hlc_ts: self.hlc.last(),
                },
            });
            return;
        }

        if batch_seq > expected_seq {
            // Out-of-order batch: stage in bounded reorder buffer until the
            // missing earlier batch arrives so durable cursors never skip gaps.
            let max_reorder = self.config.max_reorder_buffer;
            let peer = self.peers.get_mut(&peer_id).expect("peer checked above");
            let within_window = batch_seq <= expected_seq.saturating_add(max_reorder as u64);
            if within_window
                && peer.reorder_buffer.len() < max_reorder
                && !peer.reorder_buffer.contains_key(&batch_seq)
            {
                peer.reorder_buffer.insert(batch_seq, batch);
                self.stats.out_of_order_buffered =
                    self.stats.out_of_order_buffered.saturating_add(1);
            }
            let acked_seq = expected_seq.saturating_sub(1);
            let durable_cursors = self.cursors_for_peer(peer_id, &first);
            out.push(DeltaSyncOutput::Send {
                to: peer_id,
                msg: DeltaSyncMsg::Ack {
                    from_node: self.config.local_node,
                    acked_epoch: remote_epoch,
                    wire_ver: negotiated_ver,
                    acked_batch_seq: acked_seq,
                    durable_cursors,
                    hlc_ts: self.hlc.last(),
                },
            });
            return;
        }

        // Contiguous in-order batch arrived: apply it and drain any contiguous
        // buffered successors from the reorder buffer.
        self.apply_contiguous_batch(peer_id, effective_filter, batch, now_us, out);
        loop {
            let next_seq = self.peers[&peer_id].next_expected_batch_seq;
            let next_batch = self
                .peers
                .get_mut(&peer_id)
                .and_then(|p| p.reorder_buffer.remove(&next_seq));
            let Some(next_batch) = next_batch else {
                break;
            };
            // It was checked when it came; the wall time may have been
            // set back since.
            if let Some(detail) = self.batch_clock_refusal(&next_batch, now_us) {
                self.refuse_batch_clock(peer_id, detail, out);
                break;
            }
            batch_origins(&next_batch, &mut first);
            self.apply_contiguous_batch(peer_id, effective_filter, next_batch, now_us, out);
        }

        let acked_seq = self.peers[&peer_id]
            .next_expected_batch_seq
            .saturating_sub(1);
        let durable_cursors = self.cursors_for_peer(peer_id, &first);
        out.push(DeltaSyncOutput::Send {
            to: peer_id,
            msg: DeltaSyncMsg::Ack {
                from_node: self.config.local_node,
                acked_epoch: remote_epoch,
                wire_ver: negotiated_ver,
                acked_batch_seq: acked_seq,
                durable_cursors,
                hlc_ts: self.hlc.last(),
            },
        });
    }

    fn apply_contiguous_batch(
        &mut self,
        peer_id: NodeId,
        effective_filter: DeltaScopeFilter,
        batch: DeltaBatch,
        now_us: u64,
        out: &mut Vec<DeltaSyncOutput>,
    ) {
        // The session's own cursor for an origin (`durable_cursors`) says how
        // far it holds every record of that origin, whichever link sent them.
        // A record moves it only when it is the record right after it, and a
        // batch cursor only as far as the session holds every record up to
        // it, so no link moves it past a record the session has not taken.
        // Neither passes a record a later batch of the wave holds: both move
        // it only over records the session holds, and the sender's batch
        // cursors, taken whole for its own origin, never pass such a record
        // (`suffix_min_seq`).
        //
        // A cursor for the sender's own origin is taken as it is: the sender
        // knows what it wrote. On a link that carries every scope the session
        // syncs it holds for every scope. On a narrower link it holds for that
        // scope only (`scoped_cursors`): it drops records of that scope at or
        // below it from any link and is told to links of that scope, while
        // records of other scopes are still taken, and links of other scopes
        // are told how far the session held every record before. The part
        // of any other cursor past what the session holds is kept for this
        // link alone (`covered`): it is told back to this peer, drops this
        // peer's records at or below it, and is never told to another peer
        // or used for another peer's records.
        let limits = self.peer_cursor_limits();
        let own_cursor_holds = effective_filter == self.config.scope_filter;
        if batch.coalesced || !batch.coalesced_records.is_empty() {
            self.stats.coalesced_batches_received =
                self.stats.coalesced_batches_received.saturating_add(1);
            if let Some(peer) = self.peers.get_mut(&peer_id) {
                peer.coalesced_batches_received = peer.coalesced_batches_received.saturating_add(1);
            }
        }
        let mut claims: Vec<DeltaCursor> = Vec::new();
        let mut peer_seen_cursors: Vec<DeltaCursor> = Vec::with_capacity(
            batch
                .records
                .len()
                .saturating_add(batch.high_water_cursors.len()),
        );

        for record in batch.records {
            if !effective_filter.matches_record(&record)
                || !self.config.scope_filter.matches_record(&record)
            {
                self.stats.scope_filtered_out = self.stats.scope_filtered_out.saturating_add(1);
                continue;
            }
            peer_seen_cursors.push(record.cursor());

            // Advance local HLC strictly past the remote record's causal timestamp.
            if record.envelope.hlc_ts != HlcTimestamp::ZERO {
                let _ = self.hlc.observe(now_us, record.envelope.hlc_ts);
            }

            let origin = record.envelope.origin_node;
            let seq = record.envelope.origin_seq;
            let idem = record.envelope.idempotency_key;

            if peer_id == origin
                && origin != self.config.local_node
                && seq > 0
                && self
                    .dedup
                    .held_at(origin, seq)
                    .is_some_and(|prev_hlc| prev_hlc != record.envelope.hlc_ts)
            {
                // Authenticated origin peer rolled back below `seq` and emitted
                // a replacement mutation at `seq`: purge abandoned tail `>= seq`
                // and rewind `durable_cursors[origin]` to `seq - 1`.
                self.dedup.purge_origin_from(origin, seq);
                self.retain_local_records(|r| {
                    !(r.envelope.origin_node == origin && r.envelope.origin_seq >= seq)
                });
                let prev_seq = seq - 1;
                if prev_seq == 0 {
                    self.durable_cursors.remove(&origin);
                    self.scoped_cursors.remove(&origin);
                } else if let Some(prev_hlc) = self.dedup.held_at(origin, prev_seq) {
                    self.durable_cursors
                        .insert(origin, DeltaCursor::new(origin, prev_seq, prev_hlc));
                    self.scoped_cursors.remove(&origin);
                } else {
                    self.durable_cursors.remove(&origin);
                    self.scoped_cursors.remove(&origin);
                }
            }

            let held = match self.scoped_cursors.get(&origin) {
                Some(scoped) if !scoped.scope.matches_record(&record) => scoped.below,
                _ => self.durable_cursors.get(&origin).copied(),
            }
            .map_or(0, |c| c.origin_seq);
            let claimed = self
                .peers
                .get(&peer_id)
                .and_then(|peer| peer.covered.get(&origin))
                .map_or(0, |c| c.origin_seq);
            if seq > 0 && (seq <= held || seq <= claimed) {
                self.stats.duplicates_suppressed =
                    self.stats.duplicates_suppressed.saturating_add(1);
                continue;
            }
            if self.dedup.is_superseded_key(idem) {
                self.stats.duplicates_suppressed =
                    self.stats.duplicates_suppressed.saturating_add(1);
                if origin != self.config.local_node && seq > 0 {
                    self.dedup
                        .mark_origin_seq_seen(origin, seq, record.envelope.hlc_ts);
                    self.hold_next(DeltaCursor::new(origin, seq, record.envelope.hlc_ts));
                }
                continue;
            }
            if matches!(
                self.dedup
                    .check_outcome(idem, origin, seq, record.envelope.hlc_ts),
                DedupOutcome::Duplicate
            ) {
                // Taken before, by its sequence or by an equal-or-higher-ranked
                // copy of its key. Only the record the session holds at this
                // sequence moves the cursor: another under a key the session
                // holds does not.
                self.stats.duplicates_suppressed =
                    self.stats.duplicates_suppressed.saturating_add(1);
                if let Some(hlc_ts) = self.dedup.held_at(origin, seq) {
                    self.hold_next(DeltaCursor::new(origin, seq, hlc_ts));
                }
                continue;
            }
            if origin == self.config.local_node {
                // Only this node writes records of its own origin. One a
                // peer says it wrote, that the session does not hold, is not
                // taken: it would give a later local record's sequence away.
                bump(&mut self.stats.own_origin_refused);
                continue;
            }

            if self.record_internal(record.clone(), Taken::From(peer_id), true) {
                self.stats.records_committed = self.stats.records_committed.saturating_add(1);
                out.push(DeltaSyncOutput::CommitDelta(record));
            } else {
                self.stats.duplicates_suppressed =
                    self.stats.duplicates_suppressed.saturating_add(1);
            }
        }

        for entry in batch.coalesced_records {
            if entry.origin_node == self.config.local_node {
                let held_locally = entry.origin_seq > 0
                    && (self
                        .dedup
                        .held_at(entry.origin_node, entry.origin_seq)
                        .is_some()
                        || self
                            .durable_cursors
                            .get(&entry.origin_node)
                            .is_some_and(|c| entry.origin_seq <= c.origin_seq));
                if !held_locally {
                    bump(&mut self.stats.own_origin_refused);
                }
                continue;
            }
            if entry.hlc_ts != HlcTimestamp::ZERO {
                let _ = self.hlc.observe(now_us, entry.hlc_ts);
            }
            if entry.idempotency_key != [0u8; 32] {
                self.dedup.insert_coalesced_key(
                    entry.idempotency_key,
                    entry.origin_node,
                    entry.origin_seq,
                    entry.hlc_ts,
                );
            }
        }

        // Advance per-origin high-water cursors and HLC across pre-compaction
        // batch cursors, as far as the session holds the records they cover,
        // and record them on the peer so received deltas are never echoed
        // back to the sender. The part of a cursor past that (the sender's
        // compactor may have removed the records) is told back to the sender
        // alone, so that it does not send the wave again.
        for cursor in batch.high_water_cursors {
            if cursor.hlc_ts != HlcTimestamp::ZERO {
                let _ = self.hlc.observe(now_us, cursor.hlc_ts);
            }
            peer_seen_cursors.push(cursor);
            let own = cursor.origin_node == peer_id;
            if own && own_cursor_holds {
                self.hold_whole(cursor);
            } else if own
                && self
                    .scoped_cursors
                    .get(&peer_id)
                    .is_none_or(|scoped| scoped.scope == effective_filter)
            {
                self.hold_scoped(cursor, effective_filter);
            } else {
                self.hold_through(cursor);
            }
            let held = cursor_for_scope(
                &self.durable_cursors,
                &self.scoped_cursors,
                cursor.origin_node,
                Some(effective_filter),
            )
            .map_or(0, |c| c.origin_seq);
            if held < cursor.origin_seq {
                bump(&mut self.stats.cursors_unproven);
                claims.push(cursor);
            }
        }

        if let Some(peer) = self.peers.get_mut(&peer_id) {
            let kept = &mut self.peer_cursors_kept;
            for cursor in peer_seen_cursors {
                let cursor_origin = cursor.origin_node;
                if merge_peer_cursor(&mut peer.peer_durable_cursors, cursor, limits, kept) {
                    sync_peer_unsent_for_origin(peer, &self.by_origin, cursor_origin);
                } else {
                    bump(&mut self.stats.peer_cursors_dropped);
                }
            }
            for cursor in claims {
                if !merge_peer_cursor(&mut peer.covered, cursor, limits, kept) {
                    bump(&mut self.stats.peer_cursors_dropped);
                }
            }
            // What the session has since taken itself, as this link is told
            // it, needs no telling back.
            let (held, scoped) = (&self.durable_cursors, &self.scoped_cursors);
            let before = peer.covered.len();
            peer.covered.retain(|origin, cursor| {
                cursor_for_scope(held, scoped, *origin, Some(effective_filter))
                    .is_none_or(|held| held.origin_seq < cursor.origin_seq)
            });
            *kept -= before - peer.covered.len();
            peer.next_expected_batch_seq = peer.next_expected_batch_seq.saturating_add(1);
            if !batch.has_more {
                peer.remote_caught_up = true;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_ack(
        &mut self,
        peer_id: NodeId,
        acked_epoch: u64,
        wire_ver: u16,
        acked_batch_seq: u64,
        durable_cursors: BTreeMap<NodeId, DeltaCursor>,
        peer_hlc: HlcTimestamp,
        now_us: u64,
        out: &mut Vec<DeltaSyncOutput>,
    ) {
        // An acknowledgement stamped too far ahead is taken for what it
        // acknowledges, without its timestamp.
        if self.clock_refusal(now_us, peer_hlc).is_some() {
            bump(&mut self.stats.clock_drift_refused);
        } else if peer_hlc != HlcTimestamp::ZERO {
            let _ = self.hlc.observe(now_us, peer_hlc);
        }
        let check_follow_up;
        let drained_unsent;
        {
            let limits = self.peer_cursor_limits();
            let Some(peer) = self.peers.get_mut(&peer_id) else {
                return;
            };
            if !peer.is_handshaked() {
                return;
            }
            if acked_epoch != peer.local_epoch {
                self.stats.stale_epoch_dropped = self.stats.stale_epoch_dropped.saturating_add(1);
                return;
            }
            if peer.negotiated_wire_ver != Some(wire_ver) {
                return;
            }
            peer.peer_acknowledged_hello = true;
            let was_unsent = !peer.unsent_origins.is_empty();
            for cursor in durable_cursors.into_values() {
                let cursor_origin = cursor.origin_node;
                let map = &mut peer.peer_durable_cursors;
                if merge_peer_cursor(map, cursor, limits, &mut self.peer_cursors_kept) {
                    sync_peer_unsent_for_origin(peer, &self.by_origin, cursor_origin);
                } else {
                    bump(&mut self.stats.peer_cursors_dropped);
                }
            }
            drained_unsent = was_unsent && peer.unsent_origins.is_empty();
            peer.in_flight.retain(|&seq, _| seq > acked_batch_seq);
            check_follow_up = peer.in_flight.is_empty() && peer.pending_queue.is_empty();
        }

        self.flush_pending_outbound(peer_id, now_us, out);

        if check_follow_up {
            // Check whether additional local records arrived while the
            // previous wave was in flight; otherwise mark local direction caught up.
            if self.has_unsent_matching_records(peer_id) {
                self.build_and_flush_outbound(peer_id, now_us, out);
            } else if let Some(peer) = self.peers.get_mut(&peer_id)
                && peer.sent_caught_up_marker
            {
                peer.local_caught_up = true;
            }
        }
        self.maybe_auto_prune(drained_unsent);
    }

    fn handle_refusal(
        &mut self,
        peer_id: NodeId,
        code: RefusalCode,
        detail: String,
        out: &mut Vec<DeltaSyncOutput>,
    ) {
        self.stats.refusals_received = self.stats.refusals_received.saturating_add(1);
        if !self.peers.contains_key(&peer_id) && self.peers.len() >= self.config.max_peers.max(1) {
            // Reported, and not kept past the limit.
            bump(&mut self.stats.peers_refused);
            out.push(DeltaSyncOutput::PeerRefused {
                peer: peer_id,
                code,
                detail,
            });
            return;
        }
        let default_batch = self.config.max_batch_records;
        let fallback_epoch = self.alloc_epoch();
        let peer = self
            .peers
            .entry(peer_id)
            .or_insert_with(|| DeltaSyncPeer::new(peer_id, fallback_epoch, default_batch));
        peer.hello_sent = false;
        peer.handshake_complete = false;
        peer.peer_acknowledged_hello = false;
        peer.negotiated_wire_ver = None;
        peer.effective_filter = None;
        peer.unsent_origins.clear();
        peer.in_flight.clear();
        peer.pending_queue.clear();
        peer.reorder_buffer.clear();
        peer.refusal = Some((code, detail.clone()));
        out.push(DeltaSyncOutput::PeerRefused {
            peer: peer_id,
            code,
            detail,
        });
    }

    fn has_unsent_matching_records(&self, peer_id: NodeId) -> bool {
        self.peers
            .get(&peer_id)
            .is_some_and(|peer| peer.effective_filter.is_some() && !peer.unsent_origins.is_empty())
    }

    fn build_and_flush_outbound(
        &mut self,
        peer_id: NodeId,
        now_us: u64,
        out: &mut Vec<DeltaSyncOutput>,
    ) {
        let Some(peer) = self.peers.get(&peer_id) else {
            return;
        };
        let (Some(wire_ver), Some(filter)) = (peer.negotiated_wire_ver, peer.effective_filter)
        else {
            return;
        };
        let peer_max_records = peer.peer_max_records;
        let already_sent_marker = peer.sent_caught_up_marker;
        let mut pending_ids: Vec<(u64, usize)> = Vec::new();
        for &origin in &peer.unsent_origins {
            let cursor_seq = peer
                .peer_durable_cursors
                .get(&origin)
                .map_or(0, |c| c.origin_seq);
            if let Some(origin_recs) = self.by_origin.get(&origin) {
                for (_, meta) in origin_recs
                    .by_seq
                    .range((Bound::Excluded(cursor_seq), Bound::Unbounded))
                {
                    if filter.matches(meta.namespace_id, meta.key_scope) {
                        pending_ids.push((meta.record_id, meta.idx));
                    }
                }
            }
        }
        pending_ids.sort_unstable_by_key(|&(record_id, _)| record_id);
        let pending_raw: Vec<DeltaRecord> = pending_ids
            .into_iter()
            .map(|(_, idx)| self.local_records[idx].clone())
            .collect();

        if pending_raw.is_empty() {
            if !already_sent_marker {
                let batch = DeltaBatch {
                    wire_ver,
                    batch_seq: 0,
                    filter,
                    high_water_cursors: Vec::new(),
                    records: Vec::new(),
                    has_more: false,
                    coalesced: false,
                    coalesced_records: Vec::new(),
                };
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.sent_caught_up_marker = true;
                    peer.pending_queue.push_back(QueuedBatch { batch });
                }
                self.flush_pending_outbound(peer_id, now_us, out);
            } else if let Some(peer) = self.peers.get_mut(&peer_id)
                && peer.in_flight.is_empty()
                && peer.pending_queue.is_empty()
            {
                peer.local_caught_up = true;
            }
            return;
        }

        // Compute pre-compaction causal high-water cursors before running the
        // optional pre-upload DeltaCompactor hook.
        let raw_count = pending_raw.len();
        let pre_compact_hw = compute_high_water_cursors(&pending_raw);
        let (mut prepared, wave_coalesced, mut pending_coalesced) =
            if let Some(compactor) = &self.config.compactor {
                let mut pre_counts: BTreeMap<CoalescedDelta, usize> = BTreeMap::new();
                for rec in &pending_raw {
                    *pre_counts
                        .entry(CoalescedDelta::from_record(rec))
                        .or_insert(0) += 1;
                }
                let compacted = compactor.compact(pending_raw);
                for rec in &compacted {
                    let token = CoalescedDelta::from_record(rec);
                    if let Some(count) = pre_counts.get_mut(&token) {
                        if *count > 1 {
                            *count -= 1;
                        } else {
                            pre_counts.remove(&token);
                        }
                    }
                }
                let mut dropped: VecDeque<CoalescedDelta> = VecDeque::new();
                for (token, count) in pre_counts {
                    if token.idempotency_key != [0u8; 32] {
                        for _ in 0..count {
                            dropped.push_back(token);
                        }
                    }
                }
                let wave_coalesced = compacted.len() < raw_count || !dropped.is_empty();
                self.stats.records_before_compaction = self
                    .stats
                    .records_before_compaction
                    .saturating_add(raw_count as u64);
                self.stats.records_after_compaction = self
                    .stats
                    .records_after_compaction
                    .saturating_add(compacted.len() as u64);
                self.stats.records_compacted_away = self
                    .stats
                    .records_compacted_away
                    .saturating_add(raw_count.saturating_sub(compacted.len()) as u64);
                (compacted, wave_coalesced, dropped)
            } else {
                (pending_raw, false, VecDeque::new())
            };

        for rec in &mut prepared {
            rec.wire_ver = wire_ver;
        }

        let chunk_size = self
            .config
            .max_batch_records
            .min(peer_max_records.max(1))
            .max(1);

        if prepared.is_empty() {
            // Custom compactor reduced all records to empty; still emit a
            // cursor-carrying batch so the peer advances cleanly.
            let peer = self.peers.get_mut(&peer_id).expect("peer checked above");
            peer.sent_caught_up_marker = true;
            let parts = cursor_parts(pre_compact_hw.into_values().collect());
            let parts_len = parts.len();
            for (i, high_water_cursors) in parts.into_iter().enumerate() {
                let coalesced_records = take_coalesced_for_budget(&mut pending_coalesced, 0);
                let has_more = i + 1 < parts_len || !pending_coalesced.is_empty();
                let batch = DeltaBatch {
                    wire_ver,
                    batch_seq: 0,
                    filter,
                    high_water_cursors,
                    records: Vec::new(),
                    has_more,
                    coalesced: wave_coalesced,
                    coalesced_records,
                };
                peer.pending_queue.push_back(QueuedBatch { batch });
            }
            while !pending_coalesced.is_empty() {
                let coalesced_records = take_coalesced_for_budget(&mut pending_coalesced, 0);
                let has_more = !pending_coalesced.is_empty();
                let batch = DeltaBatch {
                    wire_ver,
                    batch_seq: 0,
                    filter,
                    high_water_cursors: Vec::new(),
                    records: Vec::new(),
                    has_more,
                    coalesced: wave_coalesced,
                    coalesced_records,
                };
                peer.pending_queue.push_back(QueuedBatch { batch });
            }
            self.flush_pending_outbound(peer_id, now_us, out);
            return;
        }

        let chunks: Vec<Vec<DeltaRecord>> =
            chunk_records_by_count_and_bytes(prepared, chunk_size, wire_ver);
        let num_chunks = chunks.len();

        // Suffix minimum sequence per origin across chunks `(i + 1)..num_chunks`
        // guarantees intermediate batch high-water cursors never skip a record
        // sitting in a later chunk even if timestamps were non-monotonic.
        let mut suffix_min_seq: Vec<BTreeMap<NodeId, u64>> = vec![BTreeMap::new(); num_chunks];
        if num_chunks > 1 {
            let mut running_min: BTreeMap<NodeId, u64> = BTreeMap::new();
            for i in (1..num_chunks).rev() {
                for rec in &chunks[i] {
                    running_min
                        .entry(rec.envelope.origin_node)
                        .and_modify(|m| *m = (*m).min(rec.envelope.origin_seq))
                        .or_insert(rec.envelope.origin_seq);
                }
                suffix_min_seq[i - 1] = running_min.clone();
            }
        }

        let peer = self.peers.get_mut(&peer_id).expect("peer checked above");
        peer.sent_caught_up_marker = true;
        peer.local_caught_up = false;

        // The wave's closing cursors, which cover every origin it had before
        // compaction, go with the last records. Those that do not fit that
        // batch follow in batches that carry cursors only: they are safe to
        // take once every record of the wave has been taken, and batches are
        // taken in order.
        let mut closing = cursor_parts(pre_compact_hw.into_values().collect()).into_iter();
        let mut closing_first = closing.next();
        let closing_rest: Vec<Vec<DeltaCursor>> = closing.collect();

        for (i, chunk) in chunks.into_iter().enumerate() {
            let is_last = i + 1 == num_chunks;
            let high_water_cursors: Vec<DeltaCursor> = if is_last {
                closing_first.take().unwrap_or_default()
            } else {
                let mut safe_hw: BTreeMap<NodeId, DeltaCursor> = BTreeMap::new();
                let future_mins = &suffix_min_seq[i];
                for rec in &chunk {
                    let origin = rec.envelope.origin_node;
                    let safe = future_mins
                        .get(&origin)
                        .is_none_or(|&min_future| rec.envelope.origin_seq < min_future);
                    if safe {
                        merge_delta_cursor(&mut safe_hw, rec.cursor());
                    }
                }
                // Fewer cursors than the batch could have are always safe:
                // the closing cursors cover the rest.
                safe_hw
                    .into_values()
                    .take(MAX_DELTA_BATCH_CURSORS)
                    .collect()
            };
            let chunk_bytes = chunk.iter().fold(0usize, |acc, rec| {
                acc.saturating_add(record_encoded_bytes(rec, wire_ver).unwrap_or(0))
            });
            let coalesced_records = take_coalesced_for_budget(&mut pending_coalesced, chunk_bytes);
            let has_more = !is_last || !closing_rest.is_empty() || !pending_coalesced.is_empty();
            let batch = DeltaBatch {
                wire_ver,
                batch_seq: 0,
                filter,
                high_water_cursors,
                records: chunk,
                has_more,
                coalesced: wave_coalesced,
                coalesced_records,
            };
            peer.pending_queue.push_back(QueuedBatch { batch });
        }
        let closing_rest_len = closing_rest.len();
        for (i, high_water_cursors) in closing_rest.into_iter().enumerate() {
            let coalesced_records = take_coalesced_for_budget(&mut pending_coalesced, 0);
            let has_more = i + 1 < closing_rest_len || !pending_coalesced.is_empty();
            let batch = DeltaBatch {
                wire_ver,
                batch_seq: 0,
                filter,
                high_water_cursors,
                records: Vec::new(),
                has_more,
                coalesced: wave_coalesced,
                coalesced_records,
            };
            peer.pending_queue.push_back(QueuedBatch { batch });
        }
        while !pending_coalesced.is_empty() {
            let coalesced_records = take_coalesced_for_budget(&mut pending_coalesced, 0);
            let has_more = !pending_coalesced.is_empty();
            let batch = DeltaBatch {
                wire_ver,
                batch_seq: 0,
                filter,
                high_water_cursors: Vec::new(),
                records: Vec::new(),
                has_more,
                coalesced: wave_coalesced,
                coalesced_records,
            };
            peer.pending_queue.push_back(QueuedBatch { batch });
        }

        self.flush_pending_outbound(peer_id, now_us, out);
    }

    fn flush_pending_outbound(
        &mut self,
        peer_id: NodeId,
        now_us: u64,
        out: &mut Vec<DeltaSyncOutput>,
    ) {
        let max_in_flight = self.config.max_in_flight.max(1);
        loop {
            let (candidate_seq, next_queued) = {
                let Some(peer) = self.peers.get_mut(&peer_id) else {
                    return;
                };
                if !peer.is_handshaked() || peer.in_flight.len() >= max_in_flight {
                    return;
                }
                (peer.next_send_batch_seq, peer.pending_queue.pop_front())
            };
            let Some(mut queued) = next_queued else {
                return;
            };

            let wire_ver = queued.batch.wire_ver;
            queued.batch.batch_seq = candidate_seq;
            let mut framed = Vec::new();
            if let Err(err) = encode_delta_batch(wire_ver, &queued.batch, &mut framed) {
                let detail = err.to_string();
                if let Some(peer) = self.peers.get_mut(&peer_id) {
                    peer.handshake_complete = false;
                    peer.negotiated_wire_ver = None;
                    peer.effective_filter = None;
                    peer.pending_queue.clear();
                    peer.in_flight.clear();
                    peer.reorder_buffer.clear();
                    peer.refusal = Some((RefusalCode::Internal, detail.clone()));
                }
                self.stats.refusals_sent = self.stats.refusals_sent.saturating_add(1);
                out.push(DeltaSyncOutput::PeerRefused {
                    peer: peer_id,
                    code: RefusalCode::Internal,
                    detail: detail.clone(),
                });
                out.push(DeltaSyncOutput::Send {
                    to: peer_id,
                    msg: DeltaSyncMsg::Refusal {
                        from_node: self.config.local_node,
                        code: RefusalCode::Internal,
                        detail,
                    },
                });
                return;
            }

            let (batch_seq, local_epoch) = {
                let peer = self.peers.get_mut(&peer_id).expect("peer checked above");
                let allocated = peer.alloc_send_batch_seq();
                debug_assert_eq!(allocated, candidate_seq);
                peer.in_flight.insert(
                    allocated,
                    InFlightBatch {
                        batch_seq: allocated,
                        wire_ver,
                        framed_batch: framed.clone(),
                        sent_at_us: now_us,
                    },
                );
                peer.batches_sent = peer.batches_sent.saturating_add(1);
                (allocated, peer.local_epoch)
            };

            self.stats.batches_sent = self.stats.batches_sent.saturating_add(1);
            out.push(DeltaSyncOutput::Send {
                to: peer_id,
                msg: DeltaSyncMsg::DeltaBatch {
                    from_node: self.config.local_node,
                    session_epoch: local_epoch,
                    wire_ver,
                    batch_seq,
                    framed_batch: framed,
                },
            });
        }
    }
}

/// How a record reaches the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Taken {
    /// Appended by the application.
    Appended,
    /// Restored from the local log.
    Restored,
    /// Sent by this peer.
    From(NodeId),
}

/// A session's own cursor for an origin that the origin said on a link
/// narrower than the session's scope: it holds for the records of that
/// link's scope only.
#[derive(Clone, Copy, Debug)]
struct ScopedCursor {
    /// The scope the origin's link had agreed.
    scope: DeltaScopeFilter,
    /// How far the session held every record of the origin, of any scope,
    /// when the origin's own cursor first went past it.
    below: Option<DeltaCursor>,
}

/// The session's own cursor for `origin` as a link of `scope` is told it:
/// where the origin said it for another scope, how far the session held
/// every record of the origin before.
fn cursor_for_scope(
    durable: &BTreeMap<NodeId, DeltaCursor>,
    scoped: &BTreeMap<NodeId, ScopedCursor>,
    origin: NodeId,
    scope: Option<DeltaScopeFilter>,
) -> Option<DeltaCursor> {
    match scoped.get(&origin) {
        Some(cursor) if Some(cursor.scope) != scope => cursor.below,
        _ => durable.get(&origin).copied(),
    }
}

/// The limits of the cursors a session keeps for its peers.
#[derive(Clone, Copy, Debug)]
struct PeerCursorLimits {
    /// The most origins one map kept for one peer holds.
    per_peer: usize,
    /// The most cursors the maps of all peers hold together.
    total: usize,
}

/// Merges `cursor` into a map kept for one peer, which holds at most
/// `limits.per_peer` origins, while the maps of all peers hold `kept`
/// cursors of at most `limits.total`. Returns `false` if the cursor names
/// one origin too many and was dropped.
fn merge_peer_cursor(
    cursors: &mut BTreeMap<NodeId, DeltaCursor>,
    cursor: DeltaCursor,
    limits: PeerCursorLimits,
    kept: &mut usize,
) -> bool {
    if !cursors.contains_key(&cursor.origin_node)
        && (cursors.len() >= limits.per_peer || *kept >= limits.total)
    {
        return false;
    }
    let before = cursors.len();
    merge_delta_cursor(cursors, cursor);
    *kept += cursors.len() - before;
    true
}

/// Adds to `into` the origins `batch` names, in its records and its cursors,
/// that are not there yet.
fn take_coalesced_for_budget(
    pending: &mut VecDeque<CoalescedDelta>,
    used_record_bytes: usize,
) -> Vec<CoalescedDelta> {
    if pending.is_empty() {
        return Vec::new();
    }
    let max_budget = MAX_DELTA_BATCH_BYTES.saturating_sub(MAX_BATCH_ENVELOPE_OVERHEAD_BYTES);
    let avail_bytes = max_budget.saturating_sub(used_record_bytes);
    let max_by_bytes = avail_bytes / CoalescedDelta::ENCODED_LEN;
    let take_n = pending
        .len()
        .min(MAX_DELTA_BATCH_COALESCED)
        .min(max_by_bytes);
    pending.drain(..take_n).collect()
}

fn batch_origins(batch: &DeltaBatch, into: &mut Vec<NodeId>) {
    let mut seen: BTreeSet<NodeId> = into.iter().copied().collect();
    let records = batch.records.iter().map(|r| r.envelope.origin_node);
    let cursors = batch.high_water_cursors.iter().map(|c| c.origin_node);
    let coalesced = batch.coalesced_records.iter().map(|c| c.origin_node);
    for origin in records.chain(cursors).chain(coalesced) {
        if seen.insert(origin) {
            into.push(origin);
        }
    }
}

/// Splits a wave's closing cursors into lists that each fit one batch: at
/// least one list, which is empty if there are no cursors.
fn cursor_parts(cursors: Vec<DeltaCursor>) -> Vec<Vec<DeltaCursor>> {
    if cursors.is_empty() {
        return vec![Vec::new()];
    }
    cursors
        .chunks(MAX_DELTA_BATCH_CURSORS)
        .map(<[DeltaCursor]>::to_vec)
        .collect()
}

/// Adds one to a counter, up to its highest value.
fn bump(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

const fn derive_hlc_node_id(node_id: NodeId) -> u64 {
    (node_id.get() as u64) ^ ((node_id.get() >> 64) as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_wal::{DELTA_WIRE_VER_PREV, LastWriteWinsCompactor, SuperblockWireVersions};

    fn make_caps(min: u16, max: u16, active: u16) -> PeerWireCaps {
        PeerWireCaps::new(min, max, active).expect("valid peer wire caps")
    }

    fn drive_direct_pair(
        a: &mut DeltaSyncSession,
        b: &mut DeltaSyncSession,
        mut now_us: u64,
    ) -> (Vec<DeltaRecord>, Vec<DeltaRecord>) {
        let a_id = a.local_node();
        let b_id = b.local_node();
        let mut queue: VecDeque<(NodeId, DeltaSyncMsg)> = VecDeque::new();
        let mut committed_a = Vec::new();
        let mut committed_b = Vec::new();

        for out in a.connect_peer(b_id, now_us) {
            if let DeltaSyncOutput::Send { to, msg } = out {
                queue.push_back((to, msg));
            }
        }

        for _ in 0..500 {
            if let Some((to, msg)) = queue.pop_front() {
                now_us += 1_000;
                let outputs = if to == a_id {
                    a.on_message(msg, now_us)
                } else {
                    b.on_message(msg, now_us)
                };
                for out in outputs {
                    match out {
                        DeltaSyncOutput::Send { to: dst, msg } => queue.push_back((dst, msg)),
                        DeltaSyncOutput::CommitDelta(rec) => {
                            if to == a_id {
                                committed_a.push(rec);
                            } else {
                                committed_b.push(rec);
                            }
                        }
                        DeltaSyncOutput::PeerNegotiated { .. }
                        | DeltaSyncOutput::PeerRefused { .. } => {}
                    }
                }
            } else {
                let a_done = a.peer(b_id).is_some_and(DeltaSyncPeer::is_synced);
                let b_done = b.peer(a_id).is_some_and(DeltaSyncPeer::is_synced);
                if a_done && b_done {
                    break;
                }
                now_us += DEFAULT_DELTA_RETRY_INTERVAL_US;
                for out in a.tick(now_us) {
                    if let DeltaSyncOutput::Send { to, msg } = out {
                        queue.push_back((to, msg));
                    }
                }
                for out in b.tick(now_us) {
                    if let DeltaSyncOutput::Send { to, msg } = out {
                        queue.push_back((to, msg));
                    }
                }
            }
        }
        (committed_a, committed_b)
    }

    #[test]
    fn wire_version_negotiation_downgrades_across_n_minus_2_to_n_and_refuses_too_old() {
        let hub_n = make_caps(1, 3, 3);
        let edge_n2 = make_caps(1, 1, 1);
        let edge_n1 = make_caps(1, 2, 2);
        let edge_n = make_caps(1, 3, 3);

        assert_eq!(negotiate_delta_wire_version(hub_n, edge_n2), Ok(1));
        assert_eq!(negotiate_delta_wire_version(edge_n2, hub_n), Ok(1));
        assert_eq!(negotiate_delta_wire_version(hub_n, edge_n1), Ok(2));
        assert_eq!(negotiate_delta_wire_version(hub_n, edge_n), Ok(3));

        // Hub raises min_supported_ver to 2 -> N-2 peer (max=1) is refused.
        let hub_min2 = make_caps(2, 3, 3);
        assert_eq!(
            negotiate_delta_wire_version(hub_min2, edge_n2),
            Err(WireVersionRefusal::PeerTooOld {
                peer_max: 1,
                min_supported: 2,
            })
        );
        assert_eq!(
            negotiate_delta_wire_version(edge_n2, hub_min2),
            Err(WireVersionRefusal::LocalTooOld {
                required: 2,
                local_max: 1,
            })
        );
    }

    #[test]
    fn delta_sync_msg_binary_codec_round_trips_all_variants_and_checks_crc() {
        let n1 = NodeId::new(1);
        let n2 = NodeId::new(2);
        let ns = NamespaceId::new(10);
        let ks = KeyScopeId::new(20);
        let filter = DeltaScopeFilter::scoped(ns, ks);
        let hlc = HlcTimestamp::new(1_700_000_000_000, 7, 1);
        let mut cursors = BTreeMap::new();
        cursors.insert(n1, DeltaCursor::new(n1, 42, hlc));

        let msgs = [
            DeltaSyncMsg::Hello {
                node_id: n1,
                session_epoch: 3,
                wire_caps: make_caps(1, 3, 3),
                scope_filter: filter,
                hlc_ts: hlc,
                cursors: cursors.clone(),
            },
            DeltaSyncMsg::PullRequest {
                from_node: n2,
                session_epoch: 4,
                wire_ver: DELTA_WIRE_VER_PREV,
                scope_filter: filter,
                since_cursors: cursors.clone(),
                max_records: 64,
            },
            DeltaSyncMsg::DeltaBatch {
                from_node: n1,
                session_epoch: 3,
                wire_ver: DELTA_WIRE_VER_MIN,
                batch_seq: 9,
                framed_batch: vec![1, 2, 3, 4, 5],
            },
            DeltaSyncMsg::Ack {
                from_node: n2,
                acked_epoch: 3,
                wire_ver: DELTA_WIRE_VER_MIN,
                acked_batch_seq: 9,
                durable_cursors: cursors,
                hlc_ts: hlc,
            },
            DeltaSyncMsg::Refusal {
                from_node: n1,
                code: RefusalCode::Unsupported,
                detail: "peer too old".to_owned(),
            },
        ];

        for msg in msgs {
            let bytes = msg.to_bytes().unwrap();
            assert_eq!(DeltaSyncMsg::decode(&bytes), Ok(msg));
            let mut corrupted = bytes.clone();
            corrupted[bytes.len() / 2] ^= 0x80;
            assert!(DeltaSyncMsg::decode(&corrupted).is_err());
        }
    }

    #[test]
    fn bidirectional_sync_downgrades_to_n_minus_2_compacts_hot_keys_and_filters_scopes() {
        let edge_id = NodeId::new(100);
        let hub_id = NodeId::new(200);
        let ns_a = NamespaceId::new(1);
        let ns_b = NamespaceId::new(2);
        let ks_sync = KeyScopeId::new(10);
        let ks_other = KeyScopeId::new(20);

        let upgrade = RollingUpgradeState::new(
            0,
            DELTA_WIRE_VER_CURRENT,
            SuperblockWireVersions::new(DELTA_WIRE_VER_MIN, DELTA_WIRE_VER_CURRENT).unwrap(),
            [0, 1, 2],
        )
        .unwrap();

        let edge_cfg = DeltaSyncConfig::new(
            edge_id,
            make_caps(1, 1, 1),
            DeltaScopeFilter::scoped(ns_a, ks_sync),
        )
        .with_compactor(Arc::new(LastWriteWinsCompactor::new()))
        .with_max_batch_records(16);

        let hub_cfg = DeltaSyncConfig::from_rolling_upgrade(
            hub_id,
            &upgrade,
            DeltaScopeFilter::namespace(ns_a),
        )
        .with_max_batch_records(16);

        let mut edge = DeltaSyncSession::new(edge_cfg);
        let mut hub = DeltaSyncSession::new(hub_cfg);

        // Edge writes 50 updates to hot key + 1 tombstone + 10 out-of-scope records.
        let mut now_us = 1_700_000_000_000u64;
        for i in 1..=50u64 {
            now_us += 1_000;
            let mut idem = [0u8; 32];
            idem[..8].copy_from_slice(&i.to_le_bytes());
            edge.emit_local_mutation(
                ns_a,
                ks_sync,
                b"hot-key".to_vec(),
                format!("edge-v{i}").into_bytes(),
                false,
                idem,
                now_us,
            );
        }
        edge.emit_local_mutation(
            ns_a,
            ks_sync,
            b"gone".to_vec(),
            Vec::new(),
            true,
            [0xDD; 32],
            now_us + 500,
        );
        edge.emit_local_mutation(
            ns_a,
            ks_other,
            b"secret".to_vec(),
            b"no-sync".to_vec(),
            false,
            [0xAA; 32],
            now_us + 600,
        );
        edge.emit_local_mutation(
            ns_b,
            ks_sync,
            b"other-ns".to_vec(),
            b"no-sync".to_vec(),
            false,
            [0xBB; 32],
            now_us + 700,
        );

        // Hub writes 5 synced-scope records + 2 isolated-scope records.
        for i in 1..=5u64 {
            let mut idem = [0u8; 32];
            idem[0] = 0x99;
            idem[8..16].copy_from_slice(&i.to_le_bytes());
            hub.emit_local_mutation(
                ns_a,
                ks_sync,
                format!("hub-k{i}").into_bytes(),
                format!("hub-v{i}").into_bytes(),
                false,
                idem,
                now_us + 10_000 + i,
            );
        }
        hub.emit_local_mutation(
            ns_a,
            ks_other,
            b"hub-other".to_vec(),
            b"isolated".to_vec(),
            false,
            [0xCC; 32],
            now_us + 20_000,
        );

        let (edge_committed, hub_committed) =
            drive_direct_pair(&mut edge, &mut hub, now_us + 30_000);

        assert_eq!(edge.peer(hub_id).unwrap().negotiated_wire_ver(), Some(1));
        assert_eq!(hub.peer(edge_id).unwrap().negotiated_wire_ver(), Some(1));
        assert!(edge.peer(hub_id).unwrap().is_synced());
        assert!(hub.peer(edge_id).unwrap().is_synced());

        // Edge compacted 51 synced records down to 2 (hot-key final + tombstone).
        assert_eq!(edge.stats().records_before_compaction, 51);
        assert_eq!(edge.stats().records_after_compaction, 2);
        assert_eq!(edge.stats().records_compacted_away, 49);

        // Hub received exactly those 2 records (and zero out-of-scope records), all framed at v1.
        assert_eq!(hub_committed.len(), 2);
        assert!(hub_committed.iter().all(|r| r.wire_ver == 1));
        assert!(
            hub_committed
                .iter()
                .any(|r| r.key == b"hot-key" && r.payload == b"edge-v50")
        );
        assert!(
            hub_committed
                .iter()
                .any(|r| r.key == b"gone" && r.tombstone)
        );

        // Edge received exactly the 5 synced hub records (and zero isolated hub records), all framed at v1.
        assert_eq!(edge_committed.len(), 5);
        assert!(edge_committed.iter().all(|r| r.wire_ver == 1));
        assert!(
            edge_committed
                .iter()
                .all(|r| r.key_scope == ks_sync && r.namespace_id() == ns_a)
        );

        // Direct check that raw v1 batch rejects on a min=2 decoder.
        let sample_batch = DeltaBatch {
            wire_ver: 1,
            batch_seq: 1,
            filter: DeltaScopeFilter::scoped(ns_a, ks_sync),
            high_water_cursors: Vec::new(),
            records: hub_committed,
            has_more: false,
            coalesced: false,
            coalesced_records: Vec::new(),
        };
        let framed = sample_batch.to_bytes(1).unwrap();
        assert!(matches!(
            decode_delta_batch_with_bounds(&framed, 2, 3),
            Err(DeltaWireError::UnsupportedWireVersion { wire_ver: 1, .. })
        ));
    }

    #[test]
    fn pull_request_cursors_do_not_retire_unacked_in_flight_batches_or_wedge_reorder() {
        let a_id = NodeId::new(1);
        let b_id = NodeId::new(2);
        let c_id = NodeId::new(3);
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let filter = DeltaScopeFilter::scoped(ns, ks);
        let caps = make_caps(1, 3, 3);

        let mut a = DeltaSyncSession::new(
            DeltaSyncConfig::new(a_id, caps, filter)
                .with_max_batch_records(1)
                .with_max_in_flight(4),
        );
        let mut b = DeltaSyncSession::new(
            DeltaSyncConfig::new(b_id, caps, filter)
                .with_max_batch_records(1)
                .with_max_in_flight(4),
        );

        let _ = drive_direct_pair(&mut a, &mut b, 1_000_000);
        assert!(a.peer(b_id).unwrap().is_synced());
        assert!(b.peer(a_id).unwrap().is_synced());

        let rec_c = DeltaRecord {
            envelope: CausalEnvelope::new(
                ns,
                HlcTimestamp::new(2_000_000, 1, 3),
                c_id,
                1,
                [0x11; 32],
                None,
            ),
            key_scope: ks,
            key: b"from-c".to_vec(),
            payload: b"v1".to_vec(),
            tombstone: false,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        };
        let rec_a = DeltaRecord {
            envelope: CausalEnvelope::new(
                ns,
                HlcTimestamp::new(2_001_000, 1, 1),
                a_id,
                1,
                [0x22; 32],
                None,
            ),
            key_scope: ks,
            key: b"from-a".to_vec(),
            payload: b"v2".to_vec(),
            tombstone: false,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        };
        assert!(a.append_local_record(rec_c.clone(), 3_000_000));
        assert!(a.append_local_record(rec_a, 3_000_000));

        let batches: Vec<DeltaSyncMsg> = a
            .tick(3_000_000)
            .into_iter()
            .filter_map(|o| match o {
                DeltaSyncOutput::Send {
                    msg: msg @ DeltaSyncMsg::DeltaBatch { .. },
                    ..
                } => Some(msg),
                _ => None,
            })
            .collect();
        assert_eq!(batches.len(), 2);
        assert_eq!(a.peer(b_id).unwrap().in_flight_count(), 2);

        // Drop batch_seq=2 (rec_c); deliver only batch_seq=3 (rec_a) so B
        // stages batch_seq=3 in reorder_buffer waiting for batch_seq=2.
        let b_oo = b.on_message(batches[1].clone(), 3_001_000);
        assert!(
            !b_oo
                .iter()
                .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(_)))
        );
        assert_eq!(b.stats().out_of_order_buffered, 1);

        // B learns rec_c from another peer, advancing durable_cursors[c_id]=1.
        assert!(b.append_local_record(rec_c, 3_000_000));
        let pull = DeltaSyncMsg::PullRequest {
            from_node: b_id,
            session_epoch: b.peer(a_id).unwrap().local_epoch,
            wire_ver: DELTA_WIRE_VER_CURRENT,
            scope_filter: filter,
            since_cursors: b.durable_cursors().clone(),
            max_records: 1,
        };

        // A must NOT retire unacked batch_seq=2 based on since_cursors; it must
        // keep both in flight and retransmit batch_seq=2 so B's reorder buffer
        // can drain.
        let a_reply = a.on_message(pull, 3_002_000);
        assert_eq!(a.peer(b_id).unwrap().in_flight_count(), 2);
        let retrans_b2 = a_reply
            .into_iter()
            .find_map(|o| match o {
                DeltaSyncOutput::Send {
                    msg: msg @ DeltaSyncMsg::DeltaBatch { batch_seq: 2, .. },
                    ..
                } => Some(msg),
                _ => None,
            })
            .expect("missing batch_seq=2 must be retransmitted");

        let b_commit = b.on_message(retrans_b2, 3_003_000);
        let committed: Vec<DeltaRecord> = b_commit
            .iter()
            .filter_map(|o| match o {
                DeltaSyncOutput::CommitDelta(rec) => Some(rec.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(committed.len(), 1);
        assert_eq!(committed[0].key, b"from-a");
        assert!(b.peer(a_id).unwrap().reorder_buffer.is_empty());
        assert_eq!(b.peer(a_id).unwrap().next_expected_batch_seq, 4);

        let ack = b_commit
            .into_iter()
            .find_map(|o| match o {
                DeltaSyncOutput::Send {
                    msg: msg @ DeltaSyncMsg::Ack { .. },
                    ..
                } => Some(msg),
                _ => None,
            })
            .expect("cumulative Ack after reorder drain");
        let _ = a.on_message(ack, 3_004_000);
        assert_eq!(a.peer(b_id).unwrap().in_flight_count(), 0);
        assert!(a.peer(b_id).unwrap().is_synced());
    }

    #[test]
    fn inbound_out_of_order_origin_seqs_respect_suffix_min_seq_and_validate_batch_filter() {
        let a_id = NodeId::new(11);
        let b_id = NodeId::new(22);
        let origin_x = NodeId::new(33);
        let ns = NamespaceId::new(5);
        let ks_sync = KeyScopeId::new(10);
        let ks_other = KeyScopeId::new(20);
        let filter = DeltaScopeFilter::scoped(ns, ks_sync);
        let caps = make_caps(1, 3, 3);

        let mut a = DeltaSyncSession::new(
            DeltaSyncConfig::new(a_id, caps, filter)
                .with_max_batch_records(1)
                .with_max_in_flight(4),
        );
        let mut b = DeltaSyncSession::new(
            DeltaSyncConfig::new(b_id, caps, filter)
                .with_max_batch_records(1)
                .with_max_in_flight(4),
        );

        let _ = drive_direct_pair(&mut a, &mut b, 1_000_000);

        // Append two records for origin_x with descending origin_seq so chunk 0
        // holds seq=10 while chunk 1 holds seq=5 (protected by suffix_min_seq).
        let rec_high = DeltaRecord {
            envelope: CausalEnvelope::new(
                ns,
                HlcTimestamp::new(2_000_000, 1, 33),
                origin_x,
                10,
                [0xA1; 32],
                None,
            ),
            key_scope: ks_sync,
            key: b"k-high".to_vec(),
            payload: b"v10".to_vec(),
            tombstone: false,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        };
        let rec_low = DeltaRecord {
            envelope: CausalEnvelope::new(
                ns,
                HlcTimestamp::new(2_001_000, 1, 33),
                origin_x,
                5,
                [0xA2; 32],
                None,
            ),
            key_scope: ks_sync,
            key: b"k-low".to_vec(),
            payload: b"v5".to_vec(),
            tombstone: false,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        };
        assert!(a.append_local_record(rec_high, 3_000_000));
        assert!(a.append_local_record(rec_low, 3_000_000));

        let batches: Vec<DeltaSyncMsg> = a
            .tick(3_000_000)
            .into_iter()
            .filter_map(|o| match o {
                DeltaSyncOutput::Send {
                    msg: msg @ DeltaSyncMsg::DeltaBatch { .. },
                    ..
                } => Some(msg),
                _ => None,
            })
            .collect();
        assert_eq!(batches.len(), 2);

        // Applying chunk 0 (seq=10) must NOT advance durable_cursors[origin_x]
        // because chunk 0's high_water_cursors omits origin_x due to suffix_min_seq.
        let outs1 = b.on_message(batches[0].clone(), 3_001_000);
        assert!(
            outs1
                .iter()
                .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(r) if r.origin_seq() == 10))
        );
        assert!(b.durable_cursors().get(&origin_x).is_none());

        // Applying chunk 1 (seq=5) must commit seq=5 (never falsely suppressed).
        // The closing cursor at 10 passes records of origin_x the session
        // does not hold (1 to 4 and 6 to 9), so it is kept for a's link and
        // told back to a, and the session's own cursor does not move.
        let outs2 = b.on_message(batches[1].clone(), 3_002_000);
        assert!(
            outs2
                .iter()
                .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(r) if r.origin_seq() == 5))
        );
        assert!(b.durable_cursors().get(&origin_x).is_none());
        let acked = outs2
            .iter()
            .find_map(|o| match o {
                DeltaSyncOutput::Send {
                    msg:
                        DeltaSyncMsg::Ack {
                            durable_cursors, ..
                        },
                    ..
                } => Some(durable_cursors.clone()),
                _ => None,
            })
            .expect("the batch is acknowledged");
        assert_eq!(acked.get(&origin_x).map(|c| c.origin_seq), Some(10));

        // A DeltaBatch carrying a mismatched scope filter must be refused
        // before merging its high_water_cursors.
        let bad_batch = DeltaBatch {
            wire_ver: DELTA_WIRE_VER_CURRENT,
            batch_seq: 4,
            filter: DeltaScopeFilter::scoped(ns, ks_other),
            high_water_cursors: vec![DeltaCursor::new(
                origin_x,
                999,
                HlcTimestamp::new(9_000_000, 1, 33),
            )],
            records: Vec::new(),
            has_more: false,
            coalesced: false,
            coalesced_records: Vec::new(),
        };
        let bad_msg = DeltaSyncMsg::DeltaBatch {
            from_node: a_id,
            session_epoch: a.peer(b_id).unwrap().local_epoch,
            wire_ver: DELTA_WIRE_VER_CURRENT,
            batch_seq: 4,
            framed_batch: bad_batch.to_bytes(DELTA_WIRE_VER_CURRENT).unwrap(),
        };
        let bad_outs = b.on_message(bad_msg, 3_003_000);
        assert!(bad_outs.iter().any(|o| matches!(
            o,
            DeltaSyncOutput::Send {
                to,
                msg: DeltaSyncMsg::Refusal {
                    code: RefusalCode::Forbidden,
                    ..
                },
            } if *to == a_id
        )));
        assert!(b.durable_cursors().get(&origin_x).is_none());
        assert_eq!(
            b.peer(a_id)
                .unwrap()
                .covered
                .get(&origin_x)
                .map(|c| c.origin_seq),
            Some(10)
        );
        assert_eq!(b.peer(a_id).unwrap().next_expected_batch_seq, 4);
    }

    #[test]
    fn reconnect_after_refusal_completes_handshake_without_stale_epoch_deadlock() {
        let drive_from = |a: &mut DeltaSyncSession,
                          b: &mut DeltaSyncSession,
                          initial: Vec<DeltaSyncOutput>,
                          mut now_us: u64,
                          allow_ticks: bool|
         -> (Vec<DeltaRecord>, Vec<DeltaRecord>) {
            let a_id = a.local_node();
            let b_id = b.local_node();
            let mut queue: VecDeque<(NodeId, DeltaSyncMsg)> = VecDeque::new();
            let mut committed_a = Vec::new();
            let mut committed_b = Vec::new();
            for out in initial {
                if let DeltaSyncOutput::Send { to, msg } = out {
                    queue.push_back((to, msg));
                }
            }
            for _ in 0..200 {
                if let Some((to, msg)) = queue.pop_front() {
                    now_us += 1_000;
                    let outs = if to == a_id {
                        a.on_message(msg, now_us)
                    } else {
                        b.on_message(msg, now_us)
                    };
                    for out in outs {
                        match out {
                            DeltaSyncOutput::Send { to: dst, msg } => {
                                queue.push_back((dst, msg));
                            }
                            DeltaSyncOutput::CommitDelta(rec) => {
                                if to == a_id {
                                    committed_a.push(rec);
                                } else {
                                    committed_b.push(rec);
                                }
                            }
                            DeltaSyncOutput::PeerNegotiated { .. }
                            | DeltaSyncOutput::PeerRefused { .. } => {}
                        }
                    }
                } else {
                    if !allow_ticks {
                        break;
                    }
                    let a_done = a.peer(b_id).is_some_and(DeltaSyncPeer::is_synced);
                    let b_done = b.peer(a_id).is_some_and(DeltaSyncPeer::is_synced);
                    if a_done && b_done {
                        break;
                    }
                    now_us += DEFAULT_DELTA_RETRY_INTERVAL_US;
                    for out in a.tick(now_us) {
                        if let DeltaSyncOutput::Send { to, msg } = out {
                            queue.push_back((to, msg));
                        }
                    }
                    for out in b.tick(now_us) {
                        if let DeltaSyncOutput::Send { to, msg } = out {
                            queue.push_back((to, msg));
                        }
                    }
                }
            }
            (committed_a, committed_b)
        };

        let hub_id = NodeId::new(100);
        let edge_id = NodeId::new(200);
        let ns = NamespaceId::new(7);
        let ks = KeyScopeId::new(8);
        let filter = DeltaScopeFilter::scoped(ns, ks);

        // Direction 1: strict hub connects first, old edge refuses hub, then
        // edge upgrades and calls reconnect_peer(hub_id).
        let mut hub =
            DeltaSyncSession::new(DeltaSyncConfig::new(hub_id, make_caps(2, 3, 3), filter));
        let mut edge =
            DeltaSyncSession::new(DeltaSyncConfig::new(edge_id, make_caps(1, 1, 1), filter));

        let init = hub.connect_peer(edge_id, 1_000_000);
        let _ = drive_from(&mut hub, &mut edge, init, 1_000_000, false);
        assert!(hub.peer(edge_id).unwrap().refusal().is_some());
        assert!(!hub.peer(edge_id).unwrap().hello_sent);
        assert!(edge.peer(hub_id).unwrap().refusal().is_some());

        edge.update_wire_caps(make_caps(2, 3, 3));
        edge.emit_local_mutation(
            ns,
            ks,
            b"after-upgrade-1".to_vec(),
            b"ok".to_vec(),
            false,
            [0x71; 32],
            2_000_000,
        );
        let recon = edge.reconnect_peer(hub_id, 2_001_000);
        let (hub_committed, _) = drive_from(&mut hub, &mut edge, recon, 2_001_000, true);
        assert!(hub.peer(edge_id).unwrap().is_synced());
        assert!(edge.peer(hub_id).unwrap().is_synced());
        assert_eq!(hub.peer(edge_id).unwrap().negotiated_wire_ver(), Some(3));
        assert!(hub_committed.iter().any(|r| r.key == b"after-upgrade-1"));

        // Direction 2: old edge connects first, strict hub refuses edge, edge
        // upgrades, then hub calls reconnect_peer(edge_id).
        let mut hub2 =
            DeltaSyncSession::new(DeltaSyncConfig::new(hub_id, make_caps(2, 3, 3), filter));
        let mut edge2 =
            DeltaSyncSession::new(DeltaSyncConfig::new(edge_id, make_caps(1, 1, 1), filter));

        let init2 = edge2.connect_peer(hub_id, 1_000_000);
        let _ = drive_from(&mut hub2, &mut edge2, init2, 1_000_000, false);
        assert!(hub2.peer(edge_id).unwrap().refusal().is_some());
        assert!(edge2.peer(hub_id).unwrap().refusal().is_some());
        assert!(!edge2.peer(hub_id).unwrap().hello_sent);

        edge2.update_wire_caps(make_caps(2, 3, 3));
        hub2.emit_local_mutation(
            ns,
            ks,
            b"after-upgrade-2".to_vec(),
            b"ok".to_vec(),
            false,
            [0x72; 32],
            2_000_000,
        );
        let recon2 = hub2.reconnect_peer(edge_id, 2_001_000);
        let (_, edge2_committed) = drive_from(&mut hub2, &mut edge2, recon2, 2_001_000, true);
        assert!(hub2.peer(edge_id).unwrap().is_synced());
        assert!(edge2.peer(hub_id).unwrap().is_synced());
        assert_eq!(edge2.peer(hub_id).unwrap().negotiated_wire_ver(), Some(3));
        assert!(edge2_committed.iter().any(|r| r.key == b"after-upgrade-2"));
    }

    const T0: u64 = 1_700_000_000_000_000;
    const DAY_US: u64 = 24 * 3_600 * 1_000_000;

    fn session_of(node: NodeId, filter: DeltaScopeFilter) -> DeltaSyncSession {
        DeltaSyncSession::new(DeltaSyncConfig::new(node, make_caps(1, 3, 3), filter))
    }

    /// Record `seq` of `origin` under (`ns`, `ks`), stamped `at_us`.
    fn record_of(
        origin: NodeId,
        seq: u64,
        ns: NamespaceId,
        ks: KeyScopeId,
        at_us: u64,
    ) -> DeltaRecord {
        let mut idem = [0u8; 32];
        idem[..16].copy_from_slice(&origin.get().to_be_bytes());
        idem[16..24].copy_from_slice(&seq.to_be_bytes());
        DeltaRecord {
            envelope: CausalEnvelope::new(
                ns,
                HlcTimestamp::new(at_us, 0, 1),
                origin,
                seq,
                idem,
                (seq > 1).then_some(seq - 1),
            ),
            key_scope: ks,
            key: format!("k-{}-{seq}", origin.get()).into_bytes(),
            payload: vec![1],
            tombstone: false,
            wire_ver: DELTA_WIRE_VER_CURRENT,
        }
    }

    /// The hello of a peer the test plays by hand, at session epoch 1.
    fn hello_of(peer: NodeId, filter: DeltaScopeFilter, hlc_ts: HlcTimestamp) -> DeltaSyncMsg {
        DeltaSyncMsg::Hello {
            node_id: peer,
            session_epoch: 1,
            wire_caps: make_caps(1, 3, 3),
            scope_filter: filter,
            hlc_ts,
            cursors: BTreeMap::new(),
        }
    }

    /// Opens a link from `peer`, which the test plays by hand, and returns
    /// the version and the filter the two agreed.
    fn open_link(
        session: &mut DeltaSyncSession,
        peer: NodeId,
        filter: DeltaScopeFilter,
        now_us: u64,
    ) -> (u16, DeltaScopeFilter) {
        let hello = hello_of(peer, filter, HlcTimestamp::new(now_us, 0, 9));
        let out = session.on_message(hello, now_us);
        out.iter()
            .find_map(|o| match o {
                DeltaSyncOutput::PeerNegotiated {
                    wire_ver,
                    effective_filter,
                    ..
                } => Some((*wire_ver, *effective_filter)),
                _ => None,
            })
            .expect("the hello is accepted")
    }

    /// Batch `batch_seq` of a peer the test plays by hand.
    fn batch_of(
        peer: NodeId,
        link: (u16, DeltaScopeFilter),
        batch_seq: u64,
        records: Vec<DeltaRecord>,
        high_water_cursors: Vec<DeltaCursor>,
        has_more: bool,
    ) -> DeltaSyncMsg {
        let batch = DeltaBatch {
            wire_ver: link.0,
            batch_seq,
            filter: link.1,
            high_water_cursors,
            records,
            has_more,
            coalesced: false,
            coalesced_records: Vec::new(),
        };
        DeltaSyncMsg::DeltaBatch {
            from_node: peer,
            session_epoch: 1,
            wire_ver: link.0,
            batch_seq,
            framed_batch: batch.to_bytes(link.0).unwrap(),
        }
    }

    /// Whether every message among `out` can be put on the wire.
    fn all_encode(out: &[DeltaSyncOutput]) -> bool {
        out.iter().all(|o| match o {
            DeltaSyncOutput::Send { msg, .. } => msg.to_bytes().is_ok(),
            _ => true,
        })
    }

    /// Connects each `(from, to)` of `links` and carries messages between
    /// `nodes`, each through its bytes, until every link is synced both ways
    /// or `budget` messages have been carried. A message to a node that is
    /// not among `nodes` is dropped. Returns what each node committed.
    fn carry(
        nodes: &mut [&mut DeltaSyncSession],
        links: &[(usize, usize)],
        mut now_us: u64,
        budget: usize,
    ) -> Vec<Vec<DeltaRecord>> {
        let ids: Vec<NodeId> = nodes.iter().map(|n| n.local_node()).collect();
        let mut committed = vec![Vec::new(); nodes.len()];
        let mut queue: VecDeque<(NodeId, DeltaSyncMsg)> = VecDeque::new();
        let mut take =
            |at: usize, out: Vec<DeltaSyncOutput>, queue: &mut VecDeque<(NodeId, DeltaSyncMsg)>| {
                for o in out {
                    match o {
                        DeltaSyncOutput::Send { to, msg } => queue.push_back((to, msg)),
                        DeltaSyncOutput::CommitDelta(record) => committed[at].push(record),
                        DeltaSyncOutput::PeerNegotiated { .. } => {}
                        DeltaSyncOutput::PeerRefused { peer, code, detail } => {
                            panic!("node {at} refused {peer}: {code:?} {detail}")
                        }
                    }
                }
            };
        for &(from, to) in links {
            let out = nodes[from].connect_peer(ids[to], now_us);
            take(from, out, &mut queue);
        }
        let mut carried = 0;
        while carried < budget {
            if let Some((to, msg)) = queue.pop_front() {
                let Some(at) = ids.iter().position(|id| *id == to) else {
                    continue;
                };
                carried += 1;
                now_us += 1_000;
                let bytes = msg.to_bytes().expect("a message a session sends encodes");
                let msg = DeltaSyncMsg::decode(&bytes).expect("and decodes");
                let out = nodes[at].on_message(msg, now_us);
                take(at, out, &mut queue);
                continue;
            }
            let synced = links.iter().all(|&(a, b)| {
                nodes[a].peer(ids[b]).is_some_and(DeltaSyncPeer::is_synced)
                    && nodes[b].peer(ids[a]).is_some_and(DeltaSyncPeer::is_synced)
            });
            if synced {
                break;
            }
            carried += 1;
            now_us += DEFAULT_DELTA_RETRY_INTERVAL_US;
            for (at, node) in nodes.iter_mut().enumerate() {
                let out = node.tick(now_us);
                take(at, out, &mut queue);
            }
        }
        for node in nodes.iter() {
            assert_eq!(node.peer_cursors_kept, cursors_kept_for_peers(node));
        }
        committed
    }

    #[test]
    fn a_batch_cursor_without_records_of_its_origin_stays_on_the_link_it_came_on() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, scoped, origin, honest) = (
            NodeId::new(1),
            NodeId::new(2),
            NodeId::new(3),
            NodeId::new(4),
        );
        let mut session = session_of(local, DeltaScopeFilter::namespace(ns));

        // A peer of one key scope sends a record of its own and a cursor for
        // an origin that has no record in the wave.
        let link = open_link(&mut session, scoped, DeltaScopeFilter::scoped(ns, ks), T0);
        let named = DeltaCursor::new(origin, u64::MAX, HlcTimestamp::new(T0, 0, 3));
        let own = record_of(scoped, 1, ns, ks, T0);
        let batch = batch_of(
            scoped,
            link,
            1,
            vec![own.clone()],
            vec![named, own.cursor()],
            false,
        );
        let out = session.on_message(batch, T0 + 1);
        assert!(out.contains(&DeltaSyncOutput::CommitDelta(own)));
        assert_eq!(
            session.durable_cursors().get(&origin),
            None,
            "a cursor no record of the wave covers must not move the session's cursor"
        );
        assert_eq!(session.durable_cursors()[&scoped].origin_seq, 1);
        assert_eq!(session.stats().cursors_unproven, 1);

        // The acknowledgement repeats to the sender what its own wave said,
        // so a sender whose compactor left no record of an origin does not
        // send the wave again.
        let acked = out
            .iter()
            .find_map(|o| match o {
                DeltaSyncOutput::Send {
                    to,
                    msg:
                        DeltaSyncMsg::Ack {
                            durable_cursors, ..
                        },
                } if *to == scoped => Some(durable_cursors.clone()),
                _ => None,
            })
            .expect("the batch is acknowledged");
        assert_eq!(acked.get(&origin), Some(&named));

        // A peer that holds the origin's records is told nothing of that
        // cursor, sends them, and they are committed.
        let mut hub = session_of(honest, DeltaScopeFilter::namespace(ns));
        for seq in 1..=3 {
            assert!(hub.append_local_record(record_of(origin, seq, ns, ks, T0), T0));
        }
        let committed = carry(&mut [&mut session, &mut hub], &[(0, 1)], T0 + 10, 200);
        let taken: Vec<u64> = committed[0]
            .iter()
            .filter(|r| r.envelope.origin_node == origin)
            .map(|r| r.envelope.origin_seq)
            .collect();
        assert_eq!(taken, vec![1, 2, 3]);
        assert_eq!(session.durable_cursors()[&origin].origin_seq, 3);
        assert!(session.peer(honest).unwrap().is_synced());
    }

    #[test]
    fn a_cursor_stops_at_the_highest_record_of_its_origin_in_the_wave() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, sender, origin) = (NodeId::new(1), NodeId::new(2), NodeId::new(3));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);
        let link = open_link(&mut session, sender, filter, T0);

        // Two batches of one wave. The first holds records 1 to 4 of the
        // origin, the second none of it and a cursor at 9.
        let fourth = record_of(origin, 4, ns, ks, T0);
        let records = (1..=4)
            .map(|seq| record_of(origin, seq, ns, ks, T0))
            .collect();
        let first = batch_of(sender, link, 1, records, Vec::new(), true);
        session.on_message(first, T0 + 1);
        assert_eq!(session.durable_cursors()[&origin], fourth.cursor());
        let ninth = DeltaCursor::new(origin, 9, HlcTimestamp::new(T0, 0, 3));
        let out = session.on_message(
            batch_of(sender, link, 2, Vec::new(), vec![ninth], false),
            T0 + 2,
        );
        assert_eq!(session.durable_cursors()[&origin], fourth.cursor());
        assert_eq!(session.stats().cursors_unproven, 1);
        let acked = out
            .iter()
            .find_map(|o| match o {
                DeltaSyncOutput::Send {
                    msg:
                        DeltaSyncMsg::Ack {
                            durable_cursors, ..
                        },
                    ..
                } => Some(durable_cursors.clone()),
                _ => None,
            })
            .expect("the batch is acknowledged");
        assert_eq!(acked[&origin], ninth);

        // The next wave proves nothing with the last one's records.
        let tenth = DeltaCursor::new(origin, 10, HlcTimestamp::new(T0, 0, 3));
        session.on_message(
            batch_of(sender, link, 3, Vec::new(), vec![tenth], false),
            T0 + 3,
        );
        assert_eq!(session.durable_cursors()[&origin], fourth.cursor());

        // A cursor for the sender's own origin is taken as it is.
        let own = DeltaCursor::new(sender, 7, HlcTimestamp::new(T0, 0, 2));
        session.on_message(
            batch_of(sender, link, 4, Vec::new(), vec![own], false),
            T0 + 4,
        );
        assert_eq!(session.durable_cursors()[&sender], own);
        assert_eq!(session.stats().cursors_unproven, 2);
    }

    #[test]
    fn a_peers_cursor_maps_stop_at_the_limit_and_can_be_reset() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, peer) = (NodeId::new(1), NodeId::new(2));
        let filter = DeltaScopeFilter::namespace(ns);
        let config =
            DeltaSyncConfig::new(local, make_caps(1, 3, 3), filter).with_max_peer_cursors(2);
        let mut session = DeltaSyncSession::new(config);
        for seq in 1..=2 {
            assert!(session.append_local_record(record_of(NodeId::new(30), seq, ns, ks, T0), T0));
        }

        // The peer says it holds three origins, one of them the origin whose
        // records the session has, at the highest sequence.
        let cursors: BTreeMap<NodeId, DeltaCursor> = [30u128, 31, 32]
            .into_iter()
            .map(|n| {
                let origin = NodeId::new(n);
                let cursor = DeltaCursor::new(origin, u64::MAX, HlcTimestamp::new(T0, 0, 2));
                (origin, cursor)
            })
            .collect();
        let hello = DeltaSyncMsg::Hello {
            node_id: peer,
            session_epoch: 1,
            wire_caps: make_caps(1, 3, 3),
            scope_filter: filter,
            hlc_ts: HlcTimestamp::new(T0, 0, 9),
            cursors,
        };
        session.on_message(hello, T0);
        assert_eq!(session.peer(peer).unwrap().remote_cursors().len(), 2);
        assert_eq!(session.stats().peer_cursors_dropped, 1);
        // Nothing of what it said moved the session's own cursors.
        assert_eq!(session.durable_cursors().len(), 1);
        assert_eq!(session.durable_cursors()[&NodeId::new(30)].origin_seq, 2);

        // It is sent nothing of that origin until its cursors are reset.
        let sends_records = |out: &[DeltaSyncOutput]| {
            out.iter().any(|o| match o {
                DeltaSyncOutput::Send {
                    msg: DeltaSyncMsg::DeltaBatch { framed_batch, .. },
                    ..
                } => !decode_delta_batch_with_bounds(framed_batch, 1, 3)
                    .unwrap()
                    .records
                    .is_empty(),
                _ => false,
            })
        };
        let pull = DeltaSyncMsg::PullRequest {
            from_node: peer,
            session_epoch: 1,
            wire_ver: 3,
            scope_filter: filter,
            since_cursors: BTreeMap::new(),
            max_records: 64,
        };
        assert!(!sends_records(&session.on_message(pull, T0 + 1)));
        assert!(!session.reset_peer_cursors(NodeId::new(77)));
        assert!(session.reset_peer_cursors(peer));
        assert!(session.peer(peer).unwrap().remote_cursors().is_empty());
        let ack = DeltaSyncMsg::Ack {
            from_node: peer,
            acked_epoch: session.peer(peer).unwrap().local_epoch,
            wire_ver: 3,
            acked_batch_seq: 1,
            durable_cursors: BTreeMap::new(),
            hlc_ts: HlcTimestamp::new(T0, 0, 9),
        };
        assert!(sends_records(&session.on_message(ack, T0 + 2)));
    }

    /// A compactor that keeps no record.
    struct KeepNothing;

    impl DeltaCompactor for KeepNothing {
        fn compact(&self, _records: Vec<DeltaRecord>) -> Vec<DeltaRecord> {
            Vec::new()
        }
    }

    #[test]
    fn a_wave_compacted_to_no_records_settles_and_is_not_sent_again() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (edge_id, hub_id, origin) = (NodeId::new(1), NodeId::new(2), NodeId::new(3));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut edge = session_of(edge_id, filter);
        let config = DeltaSyncConfig::new(hub_id, make_caps(1, 3, 3), filter)
            .with_compactor(Arc::new(KeepNothing));
        let mut hub = DeltaSyncSession::new(config);
        for seq in 1..=5 {
            assert!(hub.append_local_record(record_of(origin, seq, ns, ks, T0), T0));
        }

        let committed = carry(&mut [&mut edge, &mut hub], &[(0, 1)], T0 + 10, 200);
        assert!(committed.iter().all(Vec::is_empty));
        assert!(edge.peer(hub_id).unwrap().is_synced());
        assert!(hub.peer(edge_id).unwrap().is_synced());
        let sent = hub.stats().batches_sent;
        assert!(sent <= 2, "the hub sent {sent} batches for one wave");

        // More rounds send no further batch.
        for round in 1..=5 {
            let now = T0 + 1_000_000 * round;
            let out = hub.tick(now);
            assert!(!out.iter().any(|o| matches!(
                o,
                DeltaSyncOutput::Send {
                    msg: DeltaSyncMsg::DeltaBatch { .. },
                    ..
                }
            )));
        }
        assert_eq!(hub.stats().batches_sent, sent);
    }

    #[test]
    fn cursors_for_4096_other_origins_leave_hello_pull_request_and_ack_encodable() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, sender, third) = (NodeId::new(1), NodeId::new(2), NodeId::new(5));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);
        session.emit_local_mutation(ns, ks, b"own".to_vec(), vec![1], false, [7; 32], T0);

        let link = open_link(&mut session, sender, filter, T0);
        let cursors: Vec<DeltaCursor> = (0..MAX_DELTA_BATCH_CURSORS as u128)
            .map(|i| DeltaCursor::new(NodeId::new(10_000 + i), 1, HlcTimestamp::new(T0, 0, 3)))
            .collect();
        let out = session.on_message(
            batch_of(sender, link, 1, Vec::new(), cursors, false),
            T0 + 1,
        );
        assert!(all_encode(&out), "the acknowledgement must encode");

        // A hello to a new peer, and the hello and pull request that answer
        // another peer's hello.
        assert!(all_encode(&session.connect_peer(NodeId::new(6), T0 + 2)));
        let out = session.on_message(hello_of(third, filter, HlcTimestamp::new(T0, 0, 5)), T0 + 3);
        assert!(out.iter().any(|o| matches!(
            o,
            DeltaSyncOutput::Send {
                msg: DeltaSyncMsg::PullRequest { .. },
                ..
            }
        )));
        assert!(all_encode(&out));
    }

    #[test]
    fn records_of_4096_other_origins_leave_hello_pull_request_and_ack_encodable() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, sender, third) = (NodeId::new(1), NodeId::new(2), NodeId::new(5));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);
        session.emit_local_mutation(ns, ks, b"own".to_vec(), vec![1], false, [7; 32], T0);

        let link = open_link(&mut session, sender, filter, T0);
        let records: Vec<DeltaRecord> = (0..MAX_DELTA_BATCH_CURSORS as u128)
            .map(|i| record_of(NodeId::new(10_000 + i), 1, ns, ks, T0))
            .collect();
        let cursors: Vec<DeltaCursor> = records.iter().map(DeltaRecord::cursor).collect();
        let out = session.on_message(batch_of(sender, link, 1, records, cursors, false), T0 + 1);
        assert_eq!(session.durable_cursors().len(), MAX_DELTA_BATCH_CURSORS + 1);
        assert!(all_encode(&out), "the acknowledgement must encode");
        assert!(all_encode(&session.connect_peer(NodeId::new(6), T0 + 2)));
        let out = session.on_message(hello_of(third, filter, HlcTimestamp::new(T0, 0, 5)), T0 + 3);
        assert!(all_encode(&out));
    }

    #[test]
    fn a_wave_of_5000_origins_compacted_to_no_records_settles() {
        const ORIGINS: usize = 5_000;
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (edge_id, hub_id) = (NodeId::new(1), NodeId::new(2));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut edge = session_of(edge_id, filter);
        let config = DeltaSyncConfig::new(hub_id, make_caps(1, 3, 3), filter)
            .with_compactor(Arc::new(KeepNothing));
        let mut hub = DeltaSyncSession::new(config);
        for i in 0..ORIGINS as u128 {
            assert!(hub.append_local_record(record_of(NodeId::new(1_000 + i), 1, ns, ks, T0), T0));
        }

        // The wave is two batches of cursors only, and the hub is told back
        // each of them, so it sends nothing again.
        let committed = carry(&mut [&mut edge, &mut hub], &[(0, 1)], T0 + 10, 500);
        assert!(committed.iter().all(Vec::is_empty));
        assert!(edge.peer(hub_id).unwrap().is_synced());
        assert!(hub.peer(edge_id).unwrap().is_synced());
        assert_eq!(hub.stats().batches_sent, 2);
        assert_eq!(hub.peer(edge_id).unwrap().remote_cursors().len(), ORIGINS);
        assert!(edge.durable_cursors().is_empty());
        assert_eq!(edge.stats().cursors_unproven, ORIGINS as u64);
        let out = hub.tick(T0 + 5_000_000);
        assert!(!out.iter().any(|o| matches!(
            o,
            DeltaSyncOutput::Send {
                msg: DeltaSyncMsg::DeltaBatch { .. },
                ..
            }
        )));
    }

    #[test]
    fn ten_thousand_origins_sync_between_a_hub_and_an_edge() {
        const ORIGINS: usize = 10_000;
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (hub_id, edge_id) = (NodeId::new(1), NodeId::new(2));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut hub = session_of(hub_id, filter);
        let mut edge = session_of(edge_id, filter);
        for i in 0..ORIGINS as u128 {
            assert!(hub.append_local_record(record_of(NodeId::new(1_000 + i), 1, ns, ks, T0), T0));
        }
        // The edge writes too, so records and cursors go both ways.
        edge.emit_local_mutation(ns, ks, b"edge".to_vec(), vec![7], false, [9; 32], T0);

        let committed = carry(&mut [&mut hub, &mut edge], &[(1, 0)], T0 + 10, 20_000);
        assert!(hub.peer(edge_id).unwrap().is_synced());
        assert!(edge.peer(hub_id).unwrap().is_synced());
        assert_eq!(committed[0].len(), 1);
        assert_eq!(committed[1].len(), ORIGINS);
        assert_eq!(edge.durable_cursors().len(), ORIGINS + 1);
        assert_eq!(hub.durable_cursors().len(), ORIGINS + 1);

        // Each side knows every cursor the other holds.
        for (origin, cursor) in edge.durable_cursors() {
            let known = hub.peer(edge_id).unwrap().remote_cursors().get(origin);
            assert_eq!(known.map(|c| c.origin_seq), Some(cursor.origin_seq));
        }
        for (origin, cursor) in hub.durable_cursors() {
            let known = edge.peer(hub_id).unwrap().remote_cursors().get(origin);
            assert_eq!(known.map(|c| c.origin_seq), Some(cursor.origin_seq));
        }

        // A reconnect opens with hellos that encode, sends no record a
        // second time, and settles.
        let suppressed = (
            hub.stats().duplicates_suppressed,
            edge.stats().duplicates_suppressed,
        );
        let committed = carry(
            &mut [&mut hub, &mut edge],
            &[(1, 0)],
            T0 + 60_000_000,
            2_000,
        );
        assert!(committed.iter().all(Vec::is_empty));
        assert!(hub.peer(edge_id).unwrap().is_synced());
        assert!(edge.peer(hub_id).unwrap().is_synced());
        assert_eq!(
            suppressed,
            (
                hub.stats().duplicates_suppressed,
                edge.stats().duplicates_suppressed
            )
        );
    }

    #[test]
    fn a_hello_stamped_far_ahead_is_refused_and_leaves_the_clock_as_it_was() {
        let ns = NamespaceId::new(1);
        let filter = DeltaScopeFilter::namespace(ns);
        for (peer, ahead) in [(NodeId::new(2), T0 + DAY_US), (NodeId::new(3), u64::MAX)] {
            let mut session = session_of(NodeId::new(1), filter);
            session.hlc_clock_mut().tick(T0);
            let before = session.hlc_clock().last();

            let hello = hello_of(peer, filter, HlcTimestamp::new(ahead, 0, 9));
            let out = session.on_message(hello, T0 + 1);
            assert!(
                out.iter().any(|o| matches!(
                    o,
                    DeltaSyncOutput::Send {
                        msg: DeltaSyncMsg::Refusal { .. },
                        ..
                    }
                )),
                "the hello must be refused"
            );
            assert!(
                !out.iter()
                    .any(|o| matches!(o, DeltaSyncOutput::PeerNegotiated { .. }))
            );
            assert_eq!(session.hlc_clock().last(), before);
            assert!(session.peer(peer).is_none_or(|p| !p.is_handshaked()));
        }
    }

    #[test]
    fn a_batch_with_a_timestamp_far_ahead_is_refused_whole_and_can_be_sent_again() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, sender) = (NodeId::new(1), NodeId::new(2));
        let filter = DeltaScopeFilter::namespace(ns);

        for in_cursor in [false, true] {
            let mut session = session_of(local, filter);
            let link = open_link(&mut session, sender, filter, T0);
            let before = session.hlc_clock().last();

            // One good record, and one timestamp a day ahead: in a record,
            // or in a cursor.
            let good = record_of(sender, 1, ns, ks, T0);
            let late = record_of(sender, 2, ns, ks, T0 + DAY_US);
            let (records, cursors) = if in_cursor {
                let ahead = DeltaCursor::new(sender, 1, HlcTimestamp::new(u64::MAX, 0, 2));
                (vec![good.clone()], vec![ahead])
            } else {
                (vec![good.clone(), late.clone()], vec![late.cursor()])
            };
            let out =
                session.on_message(batch_of(sender, link, 1, records, cursors, false), T0 + 1);
            assert!(
                !out.iter()
                    .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(_))),
                "nothing of a refused batch is committed"
            );
            assert!(out.iter().any(|o| matches!(
                o,
                DeltaSyncOutput::Send {
                    msg: DeltaSyncMsg::Refusal { .. },
                    ..
                }
            )));
            assert_eq!(session.hlc_clock().last(), before);
            assert!(session.durable_cursors().is_empty());

            // The same batch number with timestamps in bound is taken.
            let cursors = vec![good.cursor()];
            let again = batch_of(sender, link, 1, vec![good.clone()], cursors, false);
            let out = session.on_message(again, T0 + 2);
            assert!(out.contains(&DeltaSyncOutput::CommitDelta(good)));
        }
    }

    #[test]
    fn an_open_link_is_refused_by_a_later_hello_stamped_far_ahead() {
        let ns = NamespaceId::new(1);
        let (local, peer) = (NodeId::new(1), NodeId::new(2));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);
        open_link(&mut session, peer, filter, T0);
        let before = session.hlc_clock().last();
        let hello = |session_epoch, hlc_ts| DeltaSyncMsg::Hello {
            node_id: peer,
            session_epoch,
            wire_caps: make_caps(1, 3, 3),
            scope_filter: filter,
            hlc_ts,
            cursors: BTreeMap::new(),
        };

        // The peer starts again (a higher epoch) with a clock a day ahead.
        let ahead = HlcTimestamp::new(T0 + DAY_US, 0, 9);
        let out = session.on_message(hello(2, ahead), T0 + 1);
        assert!(out.iter().any(|o| matches!(
            o,
            DeltaSyncOutput::PeerRefused {
                code: RefusalCode::BadMessage,
                ..
            }
        )));
        assert_eq!(session.hlc_clock().last(), before);
        assert!(!session.peer(peer).unwrap().is_handshaked());
        assert!(session.peer(peer).unwrap().refusal().is_some());
        assert_eq!(session.stats().clock_drift_refused, 1);

        // With its clock set right, the peer is taken again.
        let right = HlcTimestamp::new(T0 + 2, 0, 9);
        let out = session.on_message(hello(3, right), T0 + 2);
        assert!(
            out.iter()
                .any(|o| matches!(o, DeltaSyncOutput::PeerNegotiated { .. }))
        );
        assert!(session.peer(peer).unwrap().is_handshaked());
    }

    #[test]
    fn an_acknowledgement_stamped_far_ahead_is_taken_without_its_timestamp() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, peer) = (NodeId::new(1), NodeId::new(2));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);
        let record = record_of(local, 1, ns, ks, T0);
        assert!(session.append_local_record(record.clone(), T0));
        let (wire_ver, _) = open_link(&mut session, peer, filter, T0);
        let pull = DeltaSyncMsg::PullRequest {
            from_node: peer,
            session_epoch: 1,
            wire_ver,
            scope_filter: filter,
            since_cursors: BTreeMap::new(),
            max_records: 16,
        };
        session.on_message(pull, T0 + 1);
        assert_eq!(session.peer(peer).unwrap().in_flight_count(), 1);
        let before = session.hlc_clock().last();

        let ack = DeltaSyncMsg::Ack {
            from_node: peer,
            acked_epoch: session.peer(peer).unwrap().local_epoch,
            wire_ver,
            acked_batch_seq: 1,
            durable_cursors: BTreeMap::from([(local, record.cursor())]),
            hlc_ts: HlcTimestamp::new(u64::MAX, u32::MAX, 9),
        };
        session.on_message(ack, T0 + 2);
        assert_eq!(session.peer(peer).unwrap().in_flight_count(), 0);
        assert_eq!(session.hlc_clock().last(), before);
        assert_eq!(session.stats().clock_drift_refused, 1);
    }

    #[test]
    fn timestamps_long_past_are_taken() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, sender) = (NodeId::new(1), NodeId::new(2));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);

        // An edge that was offline for a year, with a clock a year behind.
        let hello = hello_of(sender, filter, HlcTimestamp::new(T0 - 365 * DAY_US, 0, 9));
        let out = session.on_message(hello, T0);
        let link = out
            .iter()
            .find_map(|o| match o {
                DeltaSyncOutput::PeerNegotiated {
                    wire_ver,
                    effective_filter,
                    ..
                } => Some((*wire_ver, *effective_filter)),
                _ => None,
            })
            .expect("a hello from the past is accepted");
        let old = record_of(sender, 1, ns, ks, T0 - 365 * DAY_US);
        let batch = batch_of(
            sender,
            link,
            1,
            vec![old.clone()],
            vec![old.cursor()],
            false,
        );
        let out = session.on_message(batch, T0 + 1);
        assert!(out.contains(&DeltaSyncOutput::CommitDelta(old)));
    }

    #[test]
    fn a_record_appended_stamped_far_ahead_is_refused_and_leaves_the_clock_as_it_was() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, other) = (NodeId::new(1), NodeId::new(2));
        let mut session = session_of(local, DeltaScopeFilter::namespace(ns));
        session.hlc_clock_mut().tick(T0);
        let before = session.hlc_clock().last();

        // Records another node stamped a day ahead, or at the end of time,
        // and one of this node's own stamped a day ahead.
        let ahead = [
            record_of(other, 1, ns, ks, T0 + DAY_US),
            record_of(other, 2, ns, ks, u64::MAX),
            record_of(local, 1, ns, ks, T0 + DAY_US),
        ];
        for record in ahead {
            assert!(!session.append_local_record(record, T0 + 1));
            assert_eq!(session.hlc_clock().last(), before);
        }
        assert!(session.local_records().is_empty());
        assert!(session.durable_cursors().is_empty());
        assert_eq!(session.stats().clock_drift_refused, 3);

        // A record stamped within the bound is taken, and a restored record
        // is taken whatever its timestamp.
        let in_bound = record_of(other, 1, ns, ks, T0 + 1_000_000);
        assert!(session.append_local_record(in_bound.clone(), T0 + 1));
        assert_eq!(session.local_records(), [in_bound]);
        session.restore_committed_record(record_of(other, 2, ns, ks, T0 + DAY_US), T0 + 1);
        assert_eq!(session.local_records().len(), 2);
    }

    #[test]
    fn a_record_claiming_another_origin_does_not_move_that_origins_cursor_for_other_links() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, forger, origin, honest) = (
            NodeId::new(1),
            NodeId::new(2),
            NodeId::new(3),
            NodeId::new(4),
        );
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);

        // A peer sends one record it says another origin wrote, at the
        // highest sequence there is, with the cursor that record proves.
        let link = open_link(&mut session, forger, filter, T0);
        let claimed = record_of(origin, u64::MAX, ns, ks, T0);
        let batch = batch_of(
            forger,
            link,
            1,
            vec![claimed.clone()],
            vec![claimed.cursor()],
            false,
        );
        let out = session.on_message(batch, T0 + 1);
        assert!(out.contains(&DeltaSyncOutput::CommitDelta(claimed.clone())));
        assert_eq!(session.durable_cursors().get(&origin), None);
        assert_eq!(session.stats().cursors_unproven, 1);
        // The forger's link is told back what it said, and no other.
        let acked = out
            .iter()
            .find_map(|o| match o {
                DeltaSyncOutput::Send {
                    msg:
                        DeltaSyncMsg::Ack {
                            durable_cursors, ..
                        },
                    ..
                } => Some(durable_cursors.clone()),
                _ => None,
            })
            .expect("the batch is acknowledged");
        assert_eq!(acked.get(&origin), Some(&claimed.cursor()));

        // A peer that holds the origin's records sends them, and they are
        // committed.
        let mut hub = session_of(honest, filter);
        for seq in 1..=3 {
            assert!(hub.append_local_record(record_of(origin, seq, ns, ks, T0), T0));
        }
        let committed = carry(&mut [&mut session, &mut hub], &[(0, 1)], T0 + 10, 200);
        let taken: Vec<u64> = committed[0]
            .iter()
            .filter(|r| r.envelope.origin_node == origin)
            .map(|r| r.envelope.origin_seq)
            .collect();
        assert_eq!(taken, vec![1, 2, 3]);
        assert_eq!(session.durable_cursors()[&origin].origin_seq, 3);

        // A record of a new origin that repeats the key of a record the
        // session holds is dropped, and leaves that origin's cursor as it
        // was: the session's first record of that origin is still taken.
        let other = NodeId::new(6);
        let mut repeat = record_of(other, 1, ns, ks, T0);
        repeat.envelope.idempotency_key = record_of(origin, 1, ns, ks, T0).envelope.idempotency_key;
        let batch = batch_of(forger, link, 2, vec![repeat.clone()], Vec::new(), false);
        let out = session.on_message(batch, T0 + 11);
        assert!(!out.contains(&DeltaSyncOutput::CommitDelta(repeat)));
        assert_eq!(session.durable_cursors().get(&other), None);
        let first_of_other = record_of(other, 1, ns, ks, T0);
        let batch = batch_of(
            forger,
            link,
            3,
            vec![first_of_other.clone()],
            Vec::new(),
            false,
        );
        let out = session.on_message(batch, T0 + 12);
        assert!(out.contains(&DeltaSyncOutput::CommitDelta(first_of_other.clone())));
        assert_eq!(session.durable_cursors()[&other], first_of_other.cursor());

        // Records that come with a gap move the session's cursor only up to
        // the gap, and on to the end once the gap is filled.
        let link = open_link(&mut session, NodeId::new(5), filter, T0 + 20);
        let (fourth, fifth, sixth) = (
            record_of(origin, 4, ns, ks, T0),
            record_of(origin, 5, ns, ks, T0),
            record_of(origin, 6, ns, ks, T0),
        );
        let gap = batch_of(
            NodeId::new(5),
            link,
            1,
            vec![fourth, sixth.clone()],
            Vec::new(),
            true,
        );
        session.on_message(gap, T0 + 21);
        assert_eq!(session.durable_cursors()[&origin].origin_seq, 4);
        let rest = batch_of(
            NodeId::new(5),
            link,
            2,
            vec![fifth],
            vec![sixth.cursor()],
            false,
        );
        session.on_message(rest, T0 + 22);
        assert_eq!(session.durable_cursors()[&origin], sixth.cursor());
    }

    #[test]
    fn a_peers_own_cursor_from_a_narrower_scope_does_not_drop_its_records_of_other_scopes() {
        let ns = NamespaceId::new(1);
        let (ks7, ks8) = (KeyScopeId::new(7), KeyScopeId::new(8));
        let (local, scoped, hub_id) = (NodeId::new(1), NodeId::new(2), NodeId::new(3));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);

        // A peer that syncs one key scope sends its record 2, of that scope,
        // and its own cursor at 2. Its record 1 is of another scope.
        let link = open_link(&mut session, scoped, DeltaScopeFilter::scoped(ns, ks7), T0);
        let second = record_of(scoped, 2, ns, ks7, T0);
        let batch = batch_of(
            scoped,
            link,
            1,
            vec![second.clone()],
            vec![second.cursor()],
            false,
        );
        let out = session.on_message(batch, T0 + 1);
        assert!(out.contains(&DeltaSyncOutput::CommitDelta(second.clone())));
        // It holds for the link's scope only.
        assert_eq!(
            session.durable_cursors().get(&scoped),
            Some(&second.cursor())
        );

        // Record 1 comes through another peer that syncs every scope.
        let first = record_of(scoped, 1, ns, ks8, T0);
        let mut hub = session_of(hub_id, filter);
        assert!(hub.append_local_record(first.clone(), T0));
        let committed = carry(&mut [&mut session, &mut hub], &[(0, 1)], T0 + 10, 200);
        assert!(
            committed[0].contains(&first),
            "a record of a scope the cursor's link does not carry must be taken"
        );
        assert_eq!(session.durable_cursors()[&scoped].origin_seq, 2);

        // A peer's own cursor on a link of every scope is taken as it is.
        let (whole, whole_link) = (NodeId::new(6), NodeId::new(6));
        let link = open_link(&mut session, whole_link, filter, T0 + 20);
        let cursor = DeltaCursor::new(whole, 9, HlcTimestamp::new(T0, 0, 6));
        session.on_message(
            batch_of(whole_link, link, 1, Vec::new(), vec![cursor], false),
            T0 + 21,
        );
        assert_eq!(session.durable_cursors()[&whole], cursor);
    }

    #[test]
    fn a_peers_own_cursor_on_a_narrower_link_holds_for_that_scope_only() {
        let ns = NamespaceId::new(1);
        let (ks7, ks8) = (KeyScopeId::new(7), KeyScopeId::new(8));
        let (local, edge, hub_id, other) = (
            NodeId::new(1),
            NodeId::new(2),
            NodeId::new(3),
            NodeId::new(5),
        );
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);

        // A peer that syncs one key scope wrote records 1 and 5 in another
        // scope, and 2, 3 and 4 in its own; its compactor left out 3. It
        // sends 2 and 4 with its own cursor at 4, and claims a record of
        // another origin with that origin's cursor.
        let link = open_link(&mut session, edge, DeltaScopeFilter::scoped(ns, ks7), T0);
        let (second, fourth) = (
            record_of(edge, 2, ns, ks7, T0),
            record_of(edge, 4, ns, ks7, T0),
        );
        let claimed = record_of(other, 3, ns, ks7, T0);
        let other_cursor = DeltaCursor::new(other, 9, HlcTimestamp::new(T0, 0, 5));
        let batch = batch_of(
            edge,
            link,
            1,
            vec![second.clone(), fourth.clone(), claimed],
            vec![fourth.cursor(), other_cursor],
            false,
        );
        let out = session.on_message(batch, T0 + 1);
        assert!(out.contains(&DeltaSyncOutput::CommitDelta(fourth.clone())));
        // The peer's own cursor holds for the scope of its link: the
        // session's cursor reaches it across the records of other scopes.
        assert_eq!(session.durable_cursors().get(&edge), Some(&fourth.cursor()));
        // A cursor the link sends for another origin still does not move
        // that origin's.
        assert_eq!(session.durable_cursors().get(&other), None);

        // A peer that syncs every scope holds all five records. Those of the
        // other scope are taken from it; the one of the link's scope the
        // edge's cursor covered is not.
        let mut hub = session_of(hub_id, filter);
        let held: Vec<DeltaRecord> = [(1, ks8), (2, ks7), (3, ks7), (4, ks7), (5, ks8)]
            .into_iter()
            .map(|(seq, ks)| record_of(edge, seq, ns, ks, T0))
            .collect();
        for record in &held {
            assert!(hub.append_local_record(record.clone(), T0));
        }
        let committed = carry(&mut [&mut session, &mut hub], &[(0, 1)], T0 + 10, 200);
        let taken: Vec<u64> = committed[0]
            .iter()
            .filter(|r| r.envelope.origin_node == edge)
            .map(|r| r.envelope.origin_seq)
            .collect();
        assert_eq!(taken, vec![1, 5]);
        assert_eq!(session.durable_cursors()[&edge], held[4].cursor());
    }

    #[test]
    fn records_one_relay_delivered_are_not_committed_again_when_another_sends_them() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, relay_a, relay_b, origin) = (
            NodeId::new(1),
            NodeId::new(2),
            NodeId::new(3),
            NodeId::new(4),
        );
        let filter = DeltaScopeFilter::namespace(ns);
        let config = DeltaSyncConfig::new(local, make_caps(1, 3, 3), filter).with_dedup_capacity(4);
        let mut session = DeltaSyncSession::new(config);
        let mut a = session_of(relay_a, filter);
        let mut b = session_of(relay_b, filter);
        for seq in 1..=20 {
            assert!(a.append_local_record(record_of(origin, seq, ns, ks, T0), T0));
            assert!(b.append_local_record(record_of(origin, seq, ns, ks, T0), T0));
        }

        // Relay A delivers more records than the duplicate set holds, then
        // relay B offers the same ones.
        let from_a = carry(&mut [&mut session, &mut a], &[(0, 1)], T0 + 10, 500);
        assert_eq!(from_a[0].len(), 20);
        let from_b = carry(&mut [&mut session, &mut b], &[(0, 1)], T0 + 10_000_000, 500);
        assert!(
            from_b[0].is_empty(),
            "{} records were committed a second time",
            from_b[0].len()
        );
    }

    #[test]
    fn a_hello_with_another_scope_clears_the_cursors_the_link_said() {
        let ns = NamespaceId::new(1);
        let (ks7, ks8) = (KeyScopeId::new(7), KeyScopeId::new(8));
        let (local, peer, origin) = (NodeId::new(1), NodeId::new(2), NodeId::new(3));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);
        let first = record_of(origin, 1, ns, ks8, T0);
        let second = record_of(origin, 2, ns, ks7, T0);
        assert!(session.append_local_record(first.clone(), T0));
        assert!(session.append_local_record(second.clone(), T0));

        // The peer syncs one scope and holds the origin's record of it.
        let hello = |session_epoch, scope_filter, cursors| DeltaSyncMsg::Hello {
            node_id: peer,
            session_epoch,
            wire_caps: make_caps(1, 3, 3),
            scope_filter,
            hlc_ts: HlcTimestamp::new(T0, 0, 9),
            cursors,
        };
        let held = BTreeMap::from([(origin, second.cursor())]);
        session.on_message(hello(1, DeltaScopeFilter::scoped(ns, ks7), held), T0);

        // It starts again syncing every scope and says it holds nothing: the
        // record of the other scope is sent to it.
        session.on_message(hello(2, filter, BTreeMap::new()), T0 + 1);
        let pull = DeltaSyncMsg::PullRequest {
            from_node: peer,
            session_epoch: 2,
            wire_ver: 3,
            scope_filter: filter,
            since_cursors: BTreeMap::new(),
            max_records: 64,
        };
        let out = session.on_message(pull, T0 + 2);
        let sent: Vec<DeltaRecord> = out
            .iter()
            .filter_map(|o| match o {
                DeltaSyncOutput::Send {
                    msg: DeltaSyncMsg::DeltaBatch { framed_batch, .. },
                    ..
                } => Some(
                    decode_delta_batch_with_bounds(framed_batch, 1, 3)
                        .unwrap()
                        .records,
                ),
                _ => None,
            })
            .flatten()
            .collect();
        assert!(sent.contains(&first), "sent {sent:?}");
    }

    #[test]
    fn hellos_and_refusals_from_more_peers_than_the_limit_are_not_kept() {
        let ns = NamespaceId::new(1);
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(NodeId::new(1), filter);
        for i in 0..1_100u128 {
            let peer = NodeId::new(1_000 + i);
            session.on_message(hello_of(peer, filter, HlcTimestamp::new(T0, 0, 9)), T0);
        }
        assert!(
            session.peers().len() <= 1_024,
            "{} peers",
            session.peers().len()
        );
        assert_eq!(session.peers().len(), DEFAULT_DELTA_MAX_PEERS);
        assert_eq!(session.stats().peers_refused, 1_100 - 1_024);

        // A hello from one peer more is refused as overloaded; a peer that
        // is forgotten frees its place, and a known peer still talks.
        let late = NodeId::new(5_000);
        let out = session.on_message(hello_of(late, filter, HlcTimestamp::new(T0, 0, 9)), T0);
        assert!(out.iter().any(|o| matches!(
            o,
            DeltaSyncOutput::Send {
                msg: DeltaSyncMsg::Refusal {
                    code: RefusalCode::Overloaded,
                    ..
                },
                ..
            }
        )));
        assert!(session.peer(late).is_none());
        assert!(session.forget_peer(NodeId::new(1_000)));
        assert!(!session.forget_peer(NodeId::new(1_000)));
        let out = session.on_message(hello_of(late, filter, HlcTimestamp::new(T0, 0, 9)), T0 + 1);
        assert!(
            out.iter()
                .any(|o| matches!(o, DeltaSyncOutput::PeerNegotiated { .. }))
        );
        assert!(session.peer(NodeId::new(1_001)).unwrap().is_handshaked());

        // Refusals from peers the session does not know are reported and,
        // past the limit, not kept.
        let config =
            DeltaSyncConfig::new(NodeId::new(1), make_caps(1, 3, 3), filter).with_max_peers(2);
        let mut session = DeltaSyncSession::new(config);
        for i in 0..1_100u128 {
            let refusal = DeltaSyncMsg::Refusal {
                from_node: NodeId::new(1_000 + i),
                code: RefusalCode::Forbidden,
                detail: String::new(),
            };
            let out = session.on_message(refusal, T0);
            assert!(
                out.iter()
                    .any(|o| matches!(o, DeltaSyncOutput::PeerRefused { .. }))
            );
        }
        assert!(
            session.peers().len() <= 1_024,
            "{} peers",
            session.peers().len()
        );
        assert_eq!(session.peers().len(), 2);
        assert_eq!(session.stats().peers_refused, 1_098);
        // The application may still connect to a peer of its own choosing.
        assert!(!session.connect_peer(NodeId::new(9), T0).is_empty());
        assert_eq!(session.peers().len(), 3);
    }

    #[test]
    fn records_of_more_origins_than_the_limit_keep_the_session_map_bounded() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, sender) = (NodeId::new(1), NodeId::new(2));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);
        session.emit_local_mutation(ns, ks, b"own".to_vec(), vec![1], false, [7; 32], T0);
        let link = open_link(&mut session, sender, filter, T0);

        // Two waves of nine batches of 4,096 records, each record of an
        // origin of its own.
        let batches = 18u64;
        let mut acked = BTreeMap::new();
        for batch_seq in 1..=batches {
            let records: Vec<DeltaRecord> = (0..MAX_DELTA_BATCH_CURSORS as u128)
                .map(|i| {
                    let n = 10_000 + u128::from(batch_seq) * 10_000 + i;
                    record_of(NodeId::new(n), 1, ns, ks, T0)
                })
                .collect();
            let cursors: Vec<DeltaCursor> = records.iter().map(DeltaRecord::cursor).collect();
            let more = batch_seq != batches / 2 && batch_seq != batches;
            let batch = batch_of(sender, link, batch_seq, records, cursors, more);
            let out = session.on_message(batch, T0 + batch_seq);
            assert!(all_encode(&out));
            for o in out {
                if let DeltaSyncOutput::Send {
                    msg:
                        DeltaSyncMsg::Ack {
                            durable_cursors, ..
                        },
                    ..
                } = o
                {
                    acked.extend(durable_cursors);
                }
            }
        }
        assert!(
            session.durable_cursors().len() <= 65_536 + 1,
            "{} origins",
            session.durable_cursors().len()
        );
        // The limit leaves out this node's own origin.
        assert_eq!(
            session.durable_cursors().len(),
            DEFAULT_DELTA_MAX_ORIGINS + 1
        );
        assert!(session.durable_cursors().contains_key(&local));
        let total = batches * MAX_DELTA_BATCH_CURSORS as u64;
        let over = total - DEFAULT_DELTA_MAX_ORIGINS as u64;
        assert_eq!(session.stats().records_committed, total);
        // Once for each such record and once for its batch cursor.
        assert_eq!(session.stats().origin_cursors_dropped, 2 * over);
        // The cursors of the origins past the limit are kept for the
        // sender's link and told back to it, so it does not send them again.
        assert_eq!(session.stats().cursors_unproven, over);
        let last = NodeId::new(10_000 + u128::from(batches) * 10_000);
        assert_eq!(acked.get(&last).map(|c| c.origin_seq), Some(1));

        // A local write of a new origin past the limit is kept, without a
        // cursor of the session's own.
        let other = record_of(NodeId::new(7), 1, ns, ks, T0);
        assert!(session.append_local_record(other, T0));
        assert!(!session.durable_cursors().contains_key(&NodeId::new(7)));
        let config = DeltaSyncConfig::new(local, make_caps(1, 3, 3), filter).with_max_origins(2);
        assert_eq!(config.max_origins, 2);
    }

    #[test]
    fn records_a_peer_sends_of_this_nodes_own_origin_are_refused_and_leave_its_sequence() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, forger) = (NodeId::new(1), NodeId::new(2));
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(local, filter);
        let first = session.emit_local_mutation(ns, ks, b"a".to_vec(), vec![1], false, [7; 32], T0);
        assert_eq!(first.envelope.origin_seq, 1);

        // A peer sends records it says this node wrote: one at the highest
        // sequence there is, one at the next sequence this node would give,
        // and this node's own first record back again.
        let link = open_link(&mut session, forger, filter, T0);
        let at_end = record_of(local, u64::MAX, ns, ks, T0);
        let next = record_of(local, 2, ns, ks, T0);
        let batch = batch_of(
            forger,
            link,
            1,
            vec![at_end.clone(), next.clone(), first.clone()],
            vec![at_end.cursor()],
            false,
        );
        let out = session.on_message(batch, T0 + 1);
        assert!(
            !out.iter()
                .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(_))),
            "{out:?}"
        );
        assert_eq!(session.local_records(), [first]);
        assert_eq!(session.stats().records_committed, 0);
        // The record this node holds is a duplicate, as before.
        assert_eq!(session.stats().duplicates_suppressed, 1);
        assert_eq!(session.durable_cursors()[&local].origin_seq, 1);

        assert_eq!(session.stats().own_origin_refused, 2);

        // This node's next records take the sequences after its own, and
        // are kept.
        for seq in 2..=3 {
            let key = format!("k{seq}").into_bytes();
            let record =
                session.emit_local_mutation(ns, ks, key, vec![1], false, [seq as u8; 32], T0 + 2);
            assert_eq!(record.envelope.origin_seq, seq);
            assert_eq!(session.local_records().last(), Some(&record));
            assert_eq!(session.durable_cursors()[&local].origin_seq, seq);
        }
    }

    #[test]
    fn a_record_restored_stamped_far_ahead_is_kept_and_leaves_the_clock_as_it_was() {
        let ns = NamespaceId::new(1);
        let ks = KeyScopeId::new(10);
        let (local, other) = (NodeId::new(1), NodeId::new(2));
        let mut session = session_of(local, DeltaScopeFilter::namespace(ns));
        session.hlc_clock_mut().tick(T0);
        let before = session.hlc_clock().last();

        // A log written before the bound may hold records stamped a day
        // ahead, or at the end of time, of this node's and of another.
        let ahead = [
            record_of(other, 1, ns, ks, T0 + DAY_US),
            record_of(local, 1, ns, ks, u64::MAX),
        ];
        for record in ahead.clone() {
            session.restore_committed_record(record, T0 + 1);
            assert_eq!(session.hlc_clock().last(), before);
        }
        // Both are kept, with their cursors, and this node's next record
        // takes the sequence after its own.
        assert_eq!(session.local_records(), ahead);
        assert_eq!(session.durable_cursors()[&other].origin_seq, 1);
        assert_eq!(session.durable_cursors()[&local].origin_seq, 1);
        let next =
            session.emit_local_mutation(ns, ks, b"k".to_vec(), vec![1], false, [9; 32], T0 + 1);
        assert_eq!(next.envelope.origin_seq, 2);
        assert!(next.envelope.hlc_ts.physical_us < T0 + DAY_US);
        assert_eq!(session.stats().clock_drift_refused, 2);

        // A record stamped within the bound still moves the clock.
        let in_bound = record_of(other, 2, ns, ks, T0 + 1_000_000);
        session.restore_committed_record(in_bound.clone(), T0 + 1);
        assert!(session.hlc_clock().last() >= in_bound.envelope.hlc_ts);
    }

    /// A hello from `peer` that says it holds record 1 of each of `count`
    /// origins from `first` on.
    fn hello_holding(
        peer: NodeId,
        filter: DeltaScopeFilter,
        first: u128,
        count: usize,
    ) -> DeltaSyncMsg {
        let mut hello = hello_of(peer, filter, HlcTimestamp::new(T0, 0, 9));
        if let DeltaSyncMsg::Hello { cursors, .. } = &mut hello {
            for i in 0..count as u128 {
                let origin = NodeId::new(first + i);
                cursors.insert(
                    origin,
                    DeltaCursor::new(origin, 1, HlcTimestamp::new(T0, 0, 1)),
                );
            }
        }
        hello
    }

    /// The cursors `session` keeps for all its peers together.
    fn cursors_kept_for_peers(session: &DeltaSyncSession) -> usize {
        session
            .peers()
            .values()
            .map(|peer| peer.peer_durable_cursors.len() + peer.covered.len())
            .sum()
    }

    #[test]
    fn the_cursors_kept_for_all_peers_stop_at_the_total_limit() {
        let ns = NamespaceId::new(1);
        let filter = DeltaScopeFilter::namespace(ns);
        let mut session = session_of(NodeId::new(1), filter);
        let per_peer = DEFAULT_DELTA_MAX_PEER_CURSORS;
        let total = DEFAULT_DELTA_MAX_PEER_CURSORS_TOTAL;

        // Peers that each say they hold records of as many origins as the
        // session keeps for one peer, more of them than the total allows.
        let peers = total / per_peer + 1;
        for p in 0..peers as u128 {
            let peer = NodeId::new(1_000 + p);
            let first = 1_000_000 * (p + 1);
            session.on_message(hello_holding(peer, filter, first, per_peer), T0);
        }
        assert_eq!(session.peers().len(), peers);
        assert_eq!(cursors_kept_for_peers(&session), total);
        assert_eq!(session.peer_cursors_kept, total);
        let over = (peers * per_peer - total) as u64;
        assert_eq!(session.stats().peer_cursors_dropped, over);
        let last = NodeId::new(1_000 + peers as u128 - 1);
        assert!(session.peer(last).unwrap().remote_cursors().is_empty());

        // Forgetting a peer frees its share for another, and so does
        // resetting a peer's cursors.
        assert!(session.forget_peer(NodeId::new(1_000)));
        assert_eq!(session.peer_cursors_kept, total - per_peer);
        let first = 1_000_000 * peers as u128;
        session.on_message(hello_holding(last, filter, first, per_peer), T0 + 1);
        assert_eq!(session.peer(last).unwrap().remote_cursors().len(), per_peer);
        assert_eq!(session.peer_cursors_kept, total);
        assert!(session.reset_peer_cursors(last));
        assert_eq!(session.peer_cursors_kept, total - per_peer);

        // So does a hello that agrees another scope.
        let rescoped_peer = NodeId::new(1_001);
        let narrower = DeltaScopeFilter::scoped(ns, KeyScopeId::new(10));
        let mut rescoped = hello_of(rescoped_peer, narrower, HlcTimestamp::new(T0, 0, 9));
        if let DeltaSyncMsg::Hello { session_epoch, .. } = &mut rescoped {
            *session_epoch = 2;
        }
        session.on_message(rescoped, T0 + 2);
        assert!(
            session
                .peer(rescoped_peer)
                .unwrap()
                .remote_cursors()
                .is_empty()
        );
        assert_eq!(session.peer_cursors_kept, total - 2 * per_peer);
        assert_eq!(session.peer_cursors_kept, cursors_kept_for_peers(&session));

        let config = DeltaSyncConfig::new(NodeId::new(1), make_caps(1, 3, 3), filter)
            .with_max_peer_cursors_total(0);
        assert_eq!(config.max_peer_cursors_total, 1);
    }

    #[test]
    fn cross_origin_same_idempotency_key_converges_deterministically_across_arrival_orders() {
        let ns = NamespaceId::new(9);
        let ks = KeyScopeId::new(1);
        let filter = DeltaScopeFilter::scoped(ns, ks);
        let origin_a = NodeId::new(10);
        let origin_b = NodeId::new(20);
        let origin_c = NodeId::new(30);
        let sender = NodeId::new(99);

        let shared_idem = [0xAB; 32];
        let mut rec_a = record_of(origin_a, 5, ns, ks, T0 + 100);
        rec_a.envelope.idempotency_key = shared_idem;
        rec_a.key = b"acct/42".to_vec();
        rec_a.payload = b"from-a".to_vec();

        let mut rec_b = record_of(origin_b, 3, ns, ks, T0 + 200);
        rec_b.envelope.idempotency_key = shared_idem;
        rec_b.key = b"acct/42".to_vec();
        rec_b.payload = b"from-b".to_vec();

        // Intervening write from C whose HLC timestamp (T0 + 150) falls strictly
        // between A#5 (T0 + 100) and B#3 (T0 + 200).
        let mut rec_c = record_of(origin_c, 1, ns, ks, T0 + 150);
        rec_c.envelope.idempotency_key = [0xCD; 32];
        rec_c.key = b"acct/42".to_vec();
        rec_c.payload = b"from-c".to_vec();

        type LwwState = BTreeMap<Vec<u8>, ((HlcTimestamp, u64, NodeId), Vec<u8>)>;
        let apply_lww = |state: &mut LwwState, outs: &[DeltaSyncOutput]| {
            for out in outs {
                if let DeltaSyncOutput::CommitDelta(r) = out {
                    let rank = (
                        r.envelope.hlc_ts,
                        r.envelope.origin_seq,
                        r.envelope.origin_node,
                    );
                    match state.get_mut(&r.key) {
                        Some((cur_rank, cur_val)) if rank > *cur_rank => {
                            *cur_rank = rank;
                            *cur_val = r.payload.clone();
                        }
                        None => {
                            state.insert(r.key.clone(), (rank, r.payload.clone()));
                        }
                        _ => {}
                    }
                }
            }
        };

        // Node X receives A#5 first, then B#3, then C#1.
        let mut node_x = session_of(NodeId::new(1), filter);
        let link_x = open_link(&mut node_x, sender, filter, T0);
        let mut lww_x = LwwState::new();
        let out_x1 = node_x.on_message(
            batch_of(sender, link_x, 1, vec![rec_a.clone()], Vec::new(), true),
            T0 + 210,
        );
        apply_lww(&mut lww_x, &out_x1);
        let out_x2 = node_x.on_message(
            batch_of(sender, link_x, 2, vec![rec_b.clone()], Vec::new(), true),
            T0 + 211,
        );
        apply_lww(&mut lww_x, &out_x2);
        let out_x3 = node_x.on_message(
            batch_of(sender, link_x, 3, vec![rec_c.clone()], Vec::new(), false),
            T0 + 212,
        );
        apply_lww(&mut lww_x, &out_x3);

        // Node Y receives B#3 first, then A#5, then C#1.
        let mut node_y = session_of(NodeId::new(2), filter);
        let link_y = open_link(&mut node_y, sender, filter, T0);
        let mut lww_y = LwwState::new();
        let out_y1 = node_y.on_message(
            batch_of(sender, link_y, 1, vec![rec_b.clone()], Vec::new(), true),
            T0 + 210,
        );
        apply_lww(&mut lww_y, &out_y1);
        let out_y2 = node_y.on_message(
            batch_of(sender, link_y, 2, vec![rec_a.clone()], Vec::new(), true),
            T0 + 211,
        );
        apply_lww(&mut lww_y, &out_y2);
        let out_y3 = node_y.on_message(
            batch_of(sender, link_y, 3, vec![rec_c.clone()], Vec::new(), false),
            T0 + 212,
        );
        apply_lww(&mut lww_y, &out_y3);

        // Both nodes end with identical record sets (`{B#3, C#1}`) and identical LWW state (`from-b`).
        assert_eq!(node_x.local_records(), node_y.local_records());
        assert_eq!(node_x.local_records(), &[rec_b.clone(), rec_c.clone()]);
        assert_eq!(lww_x, lww_y);
        assert_eq!(lww_x[&b"acct/42".to_vec()].1, b"from-b".to_vec());
    }

    #[test]
    fn restart_mid_out_of_order_two_chunk_wave_preserves_gap_and_delivers_missing_record() {
        let ns = NamespaceId::new(11);
        let ks = KeyScopeId::new(2);
        let filter = DeltaScopeFilter::scoped(ns, ks);
        let origin_a = NodeId::new(10);
        let relay_id = NodeId::new(20);
        let recv_id = NodeId::new(30);

        let relay_cfg =
            DeltaSyncConfig::new(relay_id, make_caps(1, 3, 3), filter).with_max_batch_records(2);
        let recv_cfg =
            DeltaSyncConfig::new(recv_id, make_caps(1, 3, 3), filter).with_max_batch_records(2);

        // Relay holds A#1, then A#10 (chunk 0), followed by A#5 (chunk 1),
        // plus A#2..=A#4, A#6..=A#9 so the full set 1..=10 eventually closes.
        let mut relay = DeltaSyncSession::new(relay_cfg.clone());
        let a1 = record_of(origin_a, 1, ns, ks, T0 + 1);
        let a10 = record_of(origin_a, 10, ns, ks, T0 + 10);
        let a5 = record_of(origin_a, 5, ns, ks, T0 + 5);
        assert!(relay.append_local_record(a1.clone(), T0 + 20));
        assert!(relay.append_local_record(a10.clone(), T0 + 20));
        assert!(relay.append_local_record(a5.clone(), T0 + 20));

        // Deliver handshake + ONLY chunk 0 (`batch_seq == 1`, holding `[A#1, A#10]`)
        // to `recv`, dropping chunk 1 (`[A#5]`) before `recv` restarts.
        let mut recv = DeltaSyncSession::new(recv_cfg.clone());
        let mut to_relay: VecDeque<DeltaSyncMsg> = recv
            .connect_peer(relay_id, T0 + 30)
            .into_iter()
            .filter_map(|o| match o {
                DeltaSyncOutput::Send { msg, .. } => Some(msg),
                _ => None,
            })
            .collect();
        let mut committed_chunk0 = Vec::new();
        while let Some(m) = to_relay.pop_front() {
            for out in relay.on_message(m, T0 + 31) {
                if let DeltaSyncOutput::Send { msg, .. } = out {
                    if matches!(&msg, DeltaSyncMsg::DeltaBatch { batch_seq, .. } if *batch_seq > 1)
                    {
                        // Crash happens before chunk 1 (`batch_seq == 2`) lands!
                        continue;
                    }
                    for r_out in recv.on_message(msg, T0 + 32) {
                        match r_out {
                            DeltaSyncOutput::Send { msg: reply, .. } => {
                                if matches!(reply, DeltaSyncMsg::PullRequest { .. }) {
                                    to_relay.push_back(reply);
                                }
                            }
                            DeltaSyncOutput::CommitDelta(rec) => committed_chunk0.push(rec),
                            _ => {}
                        }
                    }
                }
            }
        }
        assert_eq!(committed_chunk0, vec![a1.clone(), a10.clone()]);
        assert_eq!(
            recv.durable_cursors()[&origin_a].origin_seq,
            1,
            "chunk 0 must stop durable_cursors[A] at 1, below missing A#5"
        );
        let saved_cursors: Vec<DeltaCursor> = recv.durable_cursors().values().copied().collect();

        // (a) Rebuild receiver solely via `restore_committed_record` (`[A#1, A#10]`):
        //     `durable_cursors[A]` must stay at 1 (not 10!), and reconnecting must deliver A#5.
        let mut rebuilt = DeltaSyncSession::new(recv_cfg.clone());
        for rec in &committed_chunk0 {
            rebuilt.restore_committed_record(rec.clone(), T0 + 40);
        }
        assert_eq!(
            rebuilt.durable_cursors()[&origin_a].origin_seq,
            1,
            "restore_committed_record must not advance durable_cursors[A] to 10 from relayed A#10"
        );
        let mut relay_b = DeltaSyncSession::new(relay_cfg);
        assert!(relay_b.append_local_record(a1, T0 + 20));
        assert!(relay_b.append_local_record(a10.clone(), T0 + 20));
        assert!(relay_b.append_local_record(a5.clone(), T0 + 20));

        let committed_after = carry(&mut [&mut rebuilt, &mut relay], &[(0, 1)], T0 + 50, 50);
        assert!(
            committed_after[0].contains(&a5),
            "missing record A#5 must be delivered after rebuild + reconnect: {:?}",
            committed_after[0]
        );

        // (b) Rebuild receiver after pruning A#1 using `restore_durable_cursors` + `A#10`:
        //     `durable_cursors[A]` stays at 1 and A#5 is still delivered on reconnect.
        let mut rebuilt_pruned = DeltaSyncSession::new(recv_cfg);
        rebuilt_pruned.restore_durable_cursors(saved_cursors, T0 + 40);
        rebuilt_pruned.restore_committed_record(a10, T0 + 40);
        assert_eq!(rebuilt_pruned.durable_cursors()[&origin_a].origin_seq, 1);
        let committed_pruned = carry(
            &mut [&mut rebuilt_pruned, &mut relay_b],
            &[(0, 1)],
            T0 + 60,
            50,
        );
        assert!(
            committed_pruned[0].contains(&a5),
            "missing record A#5 must be delivered after explicit cursor restore + reconnect"
        );
    }

    #[test]
    fn rolled_back_writer_delivers_new_mutations_and_rolled_back_receiver_gets_missing_records() {
        let ns = NamespaceId::new(12);
        let ks = KeyScopeId::new(3);
        let filter = DeltaScopeFilter::scoped(ns, ks);
        let node_a = NodeId::new(1);
        let node_b = NodeId::new(2);

        let mut sess_a = session_of(node_a, filter);
        let mut sess_b = session_of(node_b, filter);
        let mut a_orig = Vec::new();
        for i in 1..=5u8 {
            a_orig.push(sess_a.emit_local_mutation(
                ns,
                ks,
                format!("ka-{i}").into_bytes(),
                vec![i],
                false,
                [i; 32],
                T0 + u64::from(i) * 10,
            ));
        }
        let mut b_orig = Vec::new();
        for i in 1..=5u8 {
            b_orig.push(sess_b.emit_local_mutation(
                ns,
                ks,
                format!("kb-{i}").into_bytes(),
                vec![100 + i],
                false,
                [0x80 + i; 32],
                T0 + u64::from(i) * 10,
            ));
        }

        // Initial bidirectional sync: both nodes hold A#1..=5 and B#1..=5.
        let _ = carry(&mut [&mut sess_a, &mut sess_b], &[(0, 1)], T0 + 100, 50);
        assert!(sess_a.peer(node_b).unwrap().is_synced());
        assert!(sess_b.peer(node_a).unwrap().is_synced());
        assert_eq!(sess_b.durable_cursors()[&node_a].origin_seq, 5);
        assert_eq!(sess_a.durable_cursors()[&node_b].origin_seq, 5);

        // (a) & (b): Roll `node_a` back to an older backup holding only
        // `A#1..=2` and `B#1..=2`, emit a brand-new offline mutation on `node_a`
        // (which reuses `seq = 3` with a new timestamp/key), and reconnect to
        // the live `sess_b` (without even calling `on_disconnect` on `sess_b`!).
        let mut rolled_a = session_of(node_a, filter);
        for rec in &a_orig[..2] {
            rolled_a.restore_committed_record(rec.clone(), T0 + 200);
        }
        for rec in &b_orig[..2] {
            rolled_a.restore_committed_record(rec.clone(), T0 + 200);
        }
        assert_eq!(rolled_a.local_origin_seq(), 2);
        let new_a3 = rolled_a.emit_local_mutation(
            ns,
            ks,
            b"ka-post-rollback".to_vec(),
            b"fresh-after-rollback".to_vec(),
            false,
            [0xEE; 32],
            T0 + 300,
        );
        assert_eq!(new_a3.envelope.origin_seq, 3);

        let after_reconnect = carry(&mut [&mut rolled_a, &mut sess_b], &[(0, 1)], T0 + 400, 60);
        // (b) Rolled-back receiver `rolled_a` must have received missing `B#3..=5`.
        for missing_b in &b_orig[2..] {
            assert!(
                after_reconnect[0].contains(missing_b),
                "rolled-back receiver did not re-receive missing record {:?}: {:?}",
                missing_b.envelope.origin_seq,
                after_reconnect[0]
            );
        }
        assert_eq!(rolled_a.durable_cursors()[&node_b].origin_seq, 5);

        // (a1) Live `sess_b` must have committed `rolled_a`'s new offline mutation `new_a3`!
        assert!(
            after_reconnect[1].contains(&new_a3),
            "peer did not commit rolled-back node's new offline mutation: {:?}",
            after_reconnect[1]
        );
        // (a2) Emit another mutation after reconnect (`seq = 4`, still below old `5`) and
        //      verify it is also delivered to `sess_b`.
        let new_a4 = rolled_a.emit_local_mutation(
            ns,
            ks,
            b"ka-post-reconnect".to_vec(),
            b"second-fresh".to_vec(),
            false,
            [0xEF; 32],
            T0 + 500,
        );
        assert_eq!(new_a4.envelope.origin_seq, 4);
        let after_second = carry(&mut [&mut rolled_a, &mut sess_b], &[(0, 1)], T0 + 510, 50);
        assert!(
            after_second[1].contains(&new_a4),
            "peer did not commit rolled-back node's post-reconnect mutation: {:?}",
            after_second[1]
        );
        assert!(rolled_a.peer(node_b).unwrap().is_synced());
        assert!(sess_b.peer(node_a).unwrap().is_synced());

        // Also verify `restore_local_origin_seq` preserves sequence monotonicity across
        // full `prune_local_records_up_to` + restart.
        let saved_seq = rolled_a.local_origin_seq();
        let mut prune_map = BTreeMap::new();
        prune_map.insert(node_a, new_a4.cursor());
        assert!(rolled_a.prune_local_records_up_to(&prune_map) >= 1);
        assert_eq!(rolled_a.local_origin_seq(), saved_seq);
        let mut restarted_pruned = session_of(node_a, filter);
        restarted_pruned.restore_local_origin_seq(saved_seq);
        let a5_after_prune = restarted_pruned.emit_local_mutation(
            ns,
            ks,
            b"ka-after-prune".to_vec(),
            b"v5".to_vec(),
            false,
            [0xF0; 32],
            T0 + 600,
        );
        assert_eq!(a5_after_prune.envelope.origin_seq, saved_seq + 1);
    }

    #[test]
    fn wave_exceeding_64_mib_per_128_records_splits_cleanly_and_oversize_record_is_refused() {
        let ns = NamespaceId::new(14);
        let ks = KeyScopeId::new(4);
        let filter = DeltaScopeFilter::scoped(ns, ks);
        let node_a = NodeId::new(1);
        let node_b = NodeId::new(2);

        let mut sender = session_of(node_a, filter);
        let mut receiver = session_of(node_b, filter);

        // 1. Single oversize record (>= 64 MiB) is refused at append time without
        //    entering `local_records` or advancing `local_origin_seq`.
        let mut oversize = record_of(node_a, 1, ns, ks, T0 + 1);
        oversize.payload = vec![0x55; MAX_DELTA_BATCH_BYTES];
        assert!(
            !sender.append_local_record(oversize, T0 + 1),
            "single 64 MiB record must be refused at append time"
        );
        assert!(
            sender
                .try_emit_local_mutation(
                    ns,
                    ks,
                    b"oversize".to_vec(),
                    vec![0x55; MAX_DELTA_BATCH_BYTES],
                    false,
                    [0x99; 32],
                    T0 + 1,
                )
                .is_none(),
            "try_emit_local_mutation must refuse single 64 MiB payload"
        );
        assert!(sender.local_records().is_empty());
        assert_eq!(sender.local_origin_seq(), 0);

        // 2. 128 records of 600 KiB each (75 MiB total > 64 MiB in one default
        //    128-record window) split across multiple batches, deliver all 128
        //    records without refusal, and finish synced.
        let payload_600k = vec![0x42; 600 * 1024];
        for i in 0..128u32 {
            let mut idem = [0u8; 32];
            idem[..4].copy_from_slice(&(i + 1).to_le_bytes());
            let _ = sender.emit_local_mutation(
                ns,
                ks,
                format!("large-{i:03}").into_bytes(),
                payload_600k.clone(),
                false,
                idem,
                T0 + 10 + u64::from(i),
            );
        }
        assert_eq!(sender.local_records().len(), 128);

        let committed = carry(&mut [&mut sender, &mut receiver], &[(0, 1)], T0 + 500, 40);
        assert_eq!(committed[1].len(), 128);
        assert!(
            sender.stats().batches_sent >= 2,
            "expected >= 2 framed batches for 75 MiB wave, got {}",
            sender.stats().batches_sent
        );
        assert_eq!(sender.stats().refusals_sent, 0);
        assert_eq!(receiver.stats().refusals_sent, 0);
        assert!(sender.peer(node_b).unwrap().is_synced());
        assert!(receiver.peer(node_a).unwrap().is_synced());
    }

    #[test]
    fn steady_traffic_auto_prunes_acked_records_and_keeps_ack_o1() {
        let ns = NamespaceId::new(11);
        let ks = KeyScopeId::new(22);
        let filter = DeltaScopeFilter::scoped(ns, ks);
        let node_a = NodeId::new(1);
        let node_b = NodeId::new(2);
        let caps = make_caps(1, 3, 3);

        let mut sender = DeltaSyncSession::new(
            DeltaSyncConfig::new(node_a, caps, filter).with_max_batch_records(16),
        );
        assert_eq!(sender.max_acked_records(), 1_024);
        sender.set_max_acked_records(128);
        assert_eq!(sender.max_acked_records(), 128);

        let mut receiver = DeltaSyncSession::new(
            DeltaSyncConfig::new(node_b, caps, filter).with_max_batch_records(16),
        )
        .with_max_acked_records(128);
        assert_eq!(receiver.max_acked_records(), 128);

        let mut t = T0;
        let _ = carry(&mut [&mut sender, &mut receiver], &[(0, 1)], t, 16);
        assert!(sender.peer(node_b).unwrap().is_handshaked());
        assert!(receiver.peer(node_a).unwrap().is_handshaked());

        // Stream 3,000 records in small waves: both sides stay strictly bounded
        // within max_acked_retained + AUTO_PRUNE_SLACK after peers acknowledge.
        let mut total_committed = 0usize;
        for wave in 0..100u64 {
            t += 1_000;
            for j in 0..30u64 {
                let id = wave * 30 + j + 1;
                let mut idem = [0u8; 32];
                idem[..8].copy_from_slice(&id.to_le_bytes());
                let _ = sender.emit_local_mutation(
                    ns,
                    ks,
                    format!("k-{id:05}").into_bytes(),
                    b"val".to_vec(),
                    false,
                    idem,
                    t + j,
                );
            }
            let committed = carry(&mut [&mut sender, &mut receiver], &[(0, 1)], t + 50, 20);
            total_committed += committed[1].len();
            assert!(
                sender.local_records().len() <= 128 + 256,
                "sender retained {} records at wave {wave}",
                sender.local_records().len()
            );
            assert!(
                receiver.local_records().len() <= 128 + 256,
                "receiver retained {} records at wave {wave}",
                receiver.local_records().len()
            );
            assert!(!sender.has_unsent_matching_records(node_b));
        }
        assert_eq!(total_committed, 3_000);
        assert!(sender.peer(node_b).unwrap().is_synced());
        assert!(receiver.peer(node_a).unwrap().is_synced());
        assert!(sender.peer(node_b).unwrap().unsent_origins.is_empty());

        // Lagging peer scenario: accumulate > 2,000 records while peer is paused,
        // then deliver all and confirm immediate reclaim + Vec capacity shrink.
        for j in 0..2_200u64 {
            let id = 10_000 + j;
            let mut idem = [0u8; 32];
            idem[..8].copy_from_slice(&id.to_le_bytes());
            let _ = sender.emit_local_mutation(
                ns,
                ks,
                format!("lag-{id:05}").into_bytes(),
                b"v".to_vec(),
                false,
                idem,
                t + 5_000 + j,
            );
        }
        assert!(sender.has_unsent_matching_records(node_b));
        assert!(sender.local_records().len() >= 2_200);

        let lag_committed = carry(
            &mut [&mut sender, &mut receiver],
            &[(0, 1)],
            t + 10_000,
            300,
        );
        assert_eq!(lag_committed[1].len(), 2_200);
        assert!(!sender.has_unsent_matching_records(node_b));
        assert!(
            sender.local_records().len() <= 128 + 256,
            "expected immediate reclaim after lagging peer drained, got {}",
            sender.local_records().len()
        );
        assert!(
            sender.local_records.capacity() <= 4 * sender.local_records().len().max(1024),
            "expected Vec capacity shrink, cap={}",
            sender.local_records.capacity()
        );
    }

    #[test]
    fn refusal_detail_truncates_on_utf8_char_boundary_and_round_trips() {
        let from_node = NodeId::from_slice(&[7u8; NodeId::ENCODED_LEN]).unwrap();
        let three_byte = "€".repeat(1_700); // 5_100 bytes; 4_096 % 3 == 1 straddles a char
        let four_byte = format!("a{}", "🦀".repeat(1_300)); // 5_201 bytes; straddles byte 4_096
        assert!(three_byte.len() >= 5_000);
        assert!(four_byte.len() >= 5_000);

        for original in [three_byte, four_byte] {
            let msg = DeltaSyncMsg::Refusal {
                from_node,
                code: RefusalCode::BadMessage,
                detail: original.clone(),
            };
            let encoded = msg.to_bytes().expect("refusal encodes");
            let decoded = DeltaSyncMsg::decode(&encoded).expect("refusal decodes");
            match decoded {
                DeltaSyncMsg::Refusal {
                    from_node: got_node,
                    code,
                    detail,
                } => {
                    assert_eq!(got_node, from_node);
                    assert_eq!(code, RefusalCode::BadMessage);
                    assert!(detail.len() <= MAX_REFUSAL_DETAIL_LEN);
                    assert!(detail.len() >= MAX_REFUSAL_DETAIL_LEN - 3);
                    assert!(original.starts_with(&detail));
                }
                other => panic!("expected Refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn coalesced_wave_propagates_idempotency_keys_and_suppresses_relay_and_retry() {
        let ns = NamespaceId::new(11);
        let ks = KeyScopeId::new(22);
        let filter = DeltaScopeFilter::scoped(ns, ks);
        let sender_id = NodeId::new(1);
        let receiver_id = NodeId::new(2);
        let relay_id = NodeId::new(3);
        let retry_origin = NodeId::new(4);
        let source_origin = NodeId::new(5);

        for wire_ver in DELTA_WIRE_VER_MIN..=DELTA_WIRE_VER_CURRENT {
            let caps = make_caps(wire_ver, wire_ver, wire_ver);
            let mut sender = DeltaSyncSession::new(
                DeltaSyncConfig::new(sender_id, caps, filter)
                    .with_compactor(Arc::new(LastWriteWinsCompactor::new())),
            );
            let mut receiver =
                DeltaSyncSession::new(DeltaSyncConfig::new(receiver_id, caps, filter));

            let mut dropped_key = [0u8; 32];
            dropped_key[0] = 0x5a;
            dropped_key[1] = wire_ver as u8;
            let mut winner_key = [0u8; 32];
            winner_key[0] = 0x7b;
            winner_key[1] = wire_ver as u8;

            let dropped = DeltaRecord::new(
                CausalEnvelope::new(
                    ns,
                    HlcTimestamp::new(T0 + 10, 0, source_origin.get() as u64),
                    source_origin,
                    1,
                    dropped_key,
                    None,
                ),
                ks,
                b"hot".to_vec(),
                b"old-value".to_vec(),
            );
            let winner = DeltaRecord::new(
                CausalEnvelope::new(
                    ns,
                    HlcTimestamp::new(T0 + 20, 0, source_origin.get() as u64),
                    source_origin,
                    2,
                    winner_key,
                    Some(1),
                ),
                ks,
                b"hot".to_vec(),
                b"new-value".to_vec(),
            );
            assert!(sender.append_local_record(dropped.clone(), T0 + 10));
            assert!(sender.append_local_record(winner.clone(), T0 + 20));

            let committed = carry(&mut [&mut sender, &mut receiver], &[(0, 1)], T0 + 30, 50);
            assert_eq!(committed[1].len(), 1);
            assert_eq!(committed[1][0].idempotency_key(), winner_key);
            assert_eq!(receiver.stats().coalesced_batches_received, 1);
            assert_eq!(
                receiver
                    .peer(sender_id)
                    .unwrap()
                    .coalesced_batches_received(),
                1
            );
            assert!(receiver.has_idempotency_key(dropped_key));
            assert!(receiver.has_idempotency_key(winner_key));
            assert!(!receiver.has_idempotency_key([0u8; 32]));
            // Coalesced entry did not enter by_origin_seq, so durable cursor waits for sequence 1.
            assert!(
                receiver
                    .dedup
                    .held_at(source_origin, dropped.origin_seq())
                    .is_none()
            );
            assert!(
                receiver
                    .dedup
                    .held_at(source_origin, winner.origin_seq())
                    .is_some()
            );
            assert!(receiver.durable_cursors().get(&source_origin).is_none());

            // Connect a separate relay link to deliver both a relay re-delivery of
            // the dropped record and a brand-new client retry reusing the dropped key
            // with a strictly higher HLC timestamp.
            let relay_link = open_link(&mut receiver, relay_id, filter, T0 + 40);
            let sup_before = receiver.stats().duplicates_suppressed;

            let relay_outs = receiver.on_message(
                batch_of(
                    relay_id,
                    relay_link,
                    1,
                    vec![dropped.clone()],
                    Vec::new(),
                    false,
                ),
                T0 + 50,
            );
            assert!(
                !relay_outs
                    .iter()
                    .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(_)))
            );
            assert_eq!(receiver.stats().duplicates_suppressed, sup_before + 1);
            assert_eq!(
                receiver.dedup.held_at(source_origin, dropped.origin_seq()),
                Some(dropped.hlc_ts())
            );
            assert_eq!(
                receiver
                    .durable_cursors()
                    .get(&source_origin)
                    .map(|c| c.origin_seq),
                Some(winner.origin_seq())
            );

            let mut retry_rec = dropped.clone();
            retry_rec.envelope.origin_node = retry_origin;
            retry_rec.envelope.origin_seq = 1;
            retry_rec.envelope.hlc_ts = HlcTimestamp::new(T0 + 9_000, 1, 99);
            let retry_outs = receiver.on_message(
                batch_of(
                    relay_id,
                    relay_link,
                    2,
                    vec![retry_rec.clone()],
                    Vec::new(),
                    false,
                ),
                T0 + 60,
            );
            assert!(
                !retry_outs
                    .iter()
                    .any(|o| matches!(o, DeltaSyncOutput::CommitDelta(_)))
            );
            assert_eq!(receiver.stats().duplicates_suppressed, sup_before + 2);
            assert_eq!(
                receiver.dedup.held_at(retry_origin, 1),
                Some(retry_rec.hlc_ts())
            );
            assert_eq!(
                receiver
                    .durable_cursors()
                    .get(&retry_origin)
                    .map(|c| c.origin_seq),
                Some(1)
            );
        }
    }
}
