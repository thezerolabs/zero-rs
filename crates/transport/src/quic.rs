//! QUIC: one endpoint for one UDP socket, and the connections made through it.
//!
//! The protocol itself is the work of the `quinn-proto` library, which is
//! also free of I/O. This module owns its endpoint and all its connections,
//! moves events between them, keeps the timers, and presents every
//! connection as a [`zr_gateway::Connection`] with many streams.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Bound;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use quinn_proto as quinn;
use quinn_proto::crypto::rustls::{HandshakeData, QuicClientConfig, QuicServerConfig};
use zr_base::Slab;
use zr_core::Nanos;
use zr_gateway::{
    Budget, Charge, CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId,
    StreamKind, Transport,
};

use crate::error::TransportError;
use crate::group::QuicGroup;

/// The longest UDP payload an endpoint tells its peers it takes: the
/// `max_udp_payload_size` transport parameter (RFC 9000 section 18.2), an
/// Ethernet frame less the IPv4 and UDP headers. A peer sends nothing
/// longer once it has the endpoint's transport parameters, which it has
/// before it sends any packet a group steers to another member (D211,
/// D244). Set here rather than left to the protocol library's default, so
/// that the two cannot drift apart.
pub const LONGEST_DATAGRAM: u16 = 1472;

/// How many answers that belong to no connection (refusals, stateless
/// resets, version negotiation) may wait to be sent. More are dropped.
const MAX_RESPONSES: usize = 256;

/// How many recently refused `(orig_dst_cid, peer)` Initial flights are
/// remembered so trailing fragments of a multi-datagram ClientHello refused at
/// capacity cannot allocate zombie half-open slots if room frees before those
/// trailing fragments arrive.
const MAX_RECENT_REFUSED: usize = 256;

/// How long a refused `(orig_dst_cid, peer)` entry is retained before expiring.
const RECENT_REFUSED_TTL: Nanos = 5 * SECOND;

/// How many recently retried `(orig_dst_cid, peer)` Initial flights are
/// remembered so trailing fragments of an unvalidated multi-datagram
/// ClientHello that already received a Retry are ignored instead of opening a
/// half-open slot if `handshakes` falls below `retry_above` before they arrive.
const MAX_RECENT_RETRIED: usize = 256;

/// How long a retried `(orig_dst_cid, peer)` entry is retained before expiring.
const RECENT_RETRIED_TTL: Nanos = 5 * SECOND;

/// The latest time the endpoint follows the caller's clock to, about 146
/// years. It keeps the time arithmetic far from overflow.
const MAX_NANOS: Nanos = 1 << 62;

/// The largest number QUIC can put on the wire.
const MAX_VARINT: u64 = (1 << 62) - 1;

/// The most streams of one kind a peer may be allowed to have open at a
/// time. The protocol library sets aside a slot for each when a connection
/// starts.
const MAX_PEER_STREAMS: u64 = 65_536;

/// The longest reason kept for a close. It has to fit in one packet.
const MAX_REASON: usize = 1024;

/// How many times in a row a connection is asked for a datagram after it
/// said it had none, when something changed in between.
const TRANSMIT_TRIES: usize = 3;

const SECOND: Nanos = 1_000_000_000;

/// Fixed state kept for one connection: `Entry`, `QuicConn`, the protocol
/// library's `Connection`, the TLS session, up to 8 normal handshake
/// `CRYPTO` frames, and 512 pre-allocated stream slots.
const CONNECTION_STATE: usize = 48 << 10;

/// Pre-charged dynamic buffer quantum bundled into each connection's base
/// charge. Exchanges whose combined dynamic inbound and outbound buffering
/// stays at or below this threshold perform zero atomic updates on the
/// shared budget.
const DYNAMIC_QUANTUM: usize = 16 << 10;

/// Pre-allocated stream map slots (`2 * max_bidi_streams + max_uni_streams`)
/// covered by [`CONNECTION_STATE`].
const BASE_STREAM_SLOTS: u64 = 512;

/// Bytes charged per pre-allocated stream slot beyond [`BASE_STREAM_SLOTS`].
const STREAM_SLOT_BYTES: usize = 32;

/// Normal handshake `CRYPTO` frames covered by [`CONNECTION_STATE`].
const BASE_CRYPTO_FRAMES: u64 = 8;

/// Maximum excess handshake `CRYPTO` frames charged dynamically, matching the
/// protocol library's assembler compaction threshold.
const MAX_EXCESS_CRYPTO_FRAMES: u64 = 2_048;

/// Bytes charged per excess handshake `CRYPTO` frame, leaving room for a
/// packet whose header carries an address token.
const CRYPTO_FRAME_BYTES: usize = 288;

/// Maximum disjoint out-of-order segments kept per receive stream, matching
/// the protocol library's `MAX_CHUNKS`.
const MAX_STREAM_GAPS: usize = 1_024;

/// Overhead charged per disjoint out-of-order segment, covering both the
/// transport's gap map node and the protocol library's `RangeSet` entry.
const GAP_ENTRY_OVERHEAD: usize = 256;

/// Base charge for one open stream the peer started while data may still
/// arrive on it.
const STREAM_MEMORY: usize = 1 << 10;

/// Receive window parked inside the protocol library so `add_read_credits`
/// never evaluates `0 >= 0` as `ShouldTransmit(true)` while absorbing
/// unordered-drain credits into `receive_window_shrink_debt`.
const PARKED_RECEIVE_WINDOW: u64 = 8;

/// Settings of a [`QuicEndpoint`]. They apply to every connection it accepts
/// or makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuicConfig {
    /// How long a connection may hear nothing from its peer before it is
    /// given up, in nanoseconds, rounded up to whole milliseconds. `None`
    /// means never. If the peer asks for a shorter time, the shorter time
    /// counts. It also bounds a handshake that never finishes.
    pub idle_timeout: Option<Nanos>,
    /// How many two-way streams the peer may have open at a time.
    pub max_bidi_streams: u64,
    /// How many one-way streams the peer may have open at a time.
    pub max_uni_streams: u64,
    /// How many bytes the peer may send on one stream ahead of its reader.
    pub stream_receive_window: u64,
    /// How many bytes the peer may send on all streams of a connection
    /// together, ahead of their readers.
    pub receive_window: u64,
    /// How many bytes a connection takes from its writers ahead of the
    /// peer's acknowledgements, all streams together.
    pub send_window: u64,
    /// Whether a server accepts early data (0-RTT) from clients that come
    /// back. It only does if the TLS configuration has early data on as
    /// well.
    pub zero_rtt: bool,
    /// How many connections the endpoint holds, handshakes included. When
    /// it is full, new clients are refused and `connect` fails. The owner
    /// may lower it while the endpoint runs: see
    /// [`QuicEndpoint::set_max_connections`].
    pub max_connections: usize,
    /// How many clients' handshakes may be in progress at once before a new
    /// client has to prove its address, by answering a Retry, to be taken
    /// in. A client that gave an address not its own never answers, so a
    /// flood of them holds no more places than this. The Retry costs the
    /// client one more round trip. `Some(0)` asks it of every client and
    /// `None` of none.
    pub retry_above: Option<usize>,
    /// How many streams opened from this side a connection keeps track of
    /// at a time. `open` answers [`StreamError::Limit`] beyond that.
    pub max_local_streams: usize,
    /// How long a connection closed from this side waits at the most for
    /// the peer to acknowledge the streams that were finished, in
    /// nanoseconds, before it closes regardless.
    pub close_linger: Nanos,
    /// How long such a connection waits without a single acknowledgement
    /// from the peer before it gives the peer up and closes, in
    /// nanoseconds. Every acknowledgement that arrives starts this wait
    /// again, so a slow peer is waited for and one that is gone is not.
    pub close_linger_idle: Nanos,
    /// Whether to look for a packet size above the 1200 bytes every path
    /// carries. Switch it on only if the socket forbids fragmentation.
    pub mtu_discovery: bool,
    /// How many datagrams of the same size one [`Transmit`] may hold. Above
    /// one, the socket must be able to send them in one call (segmentation
    /// offload), or the caller must split them at
    /// [`Transmit::segment_size`].
    pub max_segments: usize,
}

impl Default for QuicConfig {
    fn default() -> QuicConfig {
        QuicConfig {
            idle_timeout: Some(30 * SECOND),
            max_bidi_streams: 128,
            max_uni_streams: 100,
            stream_receive_window: 256 * 1024,
            receive_window: 1024 * 1024,
            send_window: 1024 * 1024,
            zero_rtt: true,
            max_connections: 65_536,
            retry_above: Some(1024),
            max_local_streams: 1024,
            close_linger: 10 * SECOND,
            close_linger_idle: 3 * SECOND,
            mtu_discovery: false,
            max_segments: 1,
        }
    }
}

impl QuicConfig {
    /// What a connection a client starts is charged to the budget given
    /// with [`QuicEndpoint::set_budget`], from the moment it is taken in
    /// until it is gone: 48 KiB for fixed connection state (including up
    /// to 8 handshake `CRYPTO` frames and 512 stream slots), a 16 KiB
    /// pre-charged local dynamic buffer quantum, and 32 bytes for each
    /// pre-allocated stream slot (`2 * max_bidi_streams + max_uni_streams`)
    /// beyond 512. Buffered stream bytes, out-of-order gap metadata, excess
    /// handshake `CRYPTO` frames, and unacknowledged outbound bytes beyond
    /// the 16 KiB quantum are charged dynamically.
    pub fn connection_memory(&self) -> usize {
        let base = CONNECTION_STATE + DYNAMIC_QUANTUM;
        let slots = self
            .max_bidi_streams
            .saturating_mul(2)
            .saturating_add(self.max_uni_streams);
        let extra_slots = slots.saturating_sub(BASE_STREAM_SLOTS);
        let extra_bytes = usize::try_from(extra_slots)
            .unwrap_or(usize::MAX)
            .saturating_mul(STREAM_SLOT_BYTES);
        base.saturating_add(extra_bytes)
    }

    /// What each stream such a client opens is charged besides, while
    /// data may still arrive on it: 1 KiB for per-stream state. Buffered
    /// bytes and gap metadata are charged dynamically above the
    /// connection's 16 KiB local quantum.
    pub fn stream_memory(&self) -> usize {
        STREAM_MEMORY
    }

    /// Says why the settings cannot be used, if they cannot.
    fn check(&self) -> Result<(), TransportError> {
        let why = if self.max_connections == 0 {
            "max_connections is zero"
        } else if self.max_segments == 0 {
            "max_segments is zero"
        } else if self.stream_receive_window == 0 || self.receive_window == 0 {
            "a receive window of zero lets no data in"
        } else if self.send_window == 0 {
            "a send window of zero lets no data out"
        } else if self.max_bidi_streams > MAX_PEER_STREAMS
            || self.max_uni_streams > MAX_PEER_STREAMS
        {
            "more than 65536 streams of one kind for the peer"
        } else {
            return Ok(());
        };
        Err(TransportError::Config(why.to_string()))
    }

    /// The same settings in the protocol library's terms.
    fn transport(&self) -> quinn::TransportConfig {
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_bidi_streams(varint(self.max_bidi_streams));
        transport.max_concurrent_uni_streams(varint(self.max_uni_streams));
        transport.stream_receive_window(varint(self.stream_receive_window));
        transport.receive_window(varint(self.receive_window));
        transport.send_window(self.send_window);
        transport.max_idle_timeout(
            self.idle_timeout
                .map(|nanos| quinn::IdleTimeout::from(varint(idle_millis(nanos)))),
        );
        // Datagram frames are not offered; a peer that sends one breaks the
        // protocol.
        transport.datagram_receive_buffer_size(None);
        transport.enable_segmentation_offload(self.max_segments > 1);
        if !self.mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        transport
    }

    /// How many streams the peer opened a connection keeps track of. The
    /// protocol library holds the peer to the two limits; the room above
    /// them is for streams it has let go of whose last event is still to be
    /// taken.
    fn max_remote_streams(&self) -> usize {
        let both = self.max_bidi_streams.saturating_add(self.max_uni_streams);
        usize::try_from(both.saturating_mul(2).max(16)).unwrap_or(usize::MAX)
    }
}

/// An idle timeout in the whole milliseconds QUIC counts in. Zero would
/// mean no timeout at all, so the shortest is one.
fn idle_millis(nanos: Nanos) -> u64 {
    nanos.div_ceil(1_000_000).max(1)
}

/// The bit of a packet's first byte that marks a long header.
const LONG_FORM: u8 = 0x80;

/// Where a packet with a long header ends, and what it is.
#[derive(Debug, PartialEq)]
struct LongPacket {
    /// Its length, header included.
    len: usize,
    /// Where its destination connection ID is.
    dcid: std::ops::Range<usize>,
    /// Whether it is an Initial.
    initial: bool,
}

/// Reads the long header at the start of `data`, if there is one that
/// says where its packet ends: an Initial, 0-RTT or Handshake packet of
/// QUIC version 1 or of the drafts the protocol library still speaks,
/// whose length fits in `data`. Others are left to the library whole.
fn long_packet(data: &[u8]) -> Option<LongPacket> {
    fn number(data: &[u8], at: &mut usize) -> Option<usize> {
        let first = *data.get(*at)?;
        let len = 1usize << (first >> 6);
        let bytes = data.get(*at..*at + len)?;
        let mut value = u64::from(first & 0x3f);
        for &byte in &bytes[1..] {
            value = (value << 8) | u64::from(byte);
        }
        *at += len;
        usize::try_from(value).ok()
    }
    fn cid(data: &[u8], at: &mut usize) -> Option<std::ops::Range<usize>> {
        let len = usize::from(*data.get(*at)?);
        let start = *at + 1;
        if len > 20 || data.len() < start + len {
            return None;
        }
        *at = start + len;
        Some(start..start + len)
    }
    let first = *data.first()?;
    if first & LONG_FORM == 0 {
        return None;
    }
    let version = u32::from_be_bytes(data.get(1..5)?.try_into().ok()?);
    // The endpoint speaks the versions the library does by default, which
    // all lay out their long headers as version 1 does.
    if !quinn::DEFAULT_SUPPORTED_VERSIONS.contains(&version) {
        return None;
    }
    let mut at = 5;
    let dcid = cid(data, &mut at)?;
    cid(data, &mut at)?;
    let kind = (first >> 4) & 0x3;
    match kind {
        0 => {
            let token = number(data, &mut at)?;
            at = at.checked_add(token)?;
        }
        1 | 2 => {}
        // A Retry runs to the end of the datagram.
        _ => return None,
    }
    let rest = number(data, &mut at)?;
    let len = at.checked_add(rest).filter(|&len| len <= data.len())?;
    Some(LongPacket {
        len,
        dcid,
        initial: kind == 0,
    })
}

/// A number as QUIC carries it. Larger ones become the largest there is.
fn varint(value: u64) -> quinn::VarInt {
    quinn::VarInt::from_u64(value.min(MAX_VARINT)).unwrap_or(quinn::VarInt::MAX)
}

/// The nanoseconds from `base` to `at`.
fn nanos_between(base: Instant, at: Instant) -> Nanos {
    Nanos::try_from(at.saturating_duration_since(base).as_nanos()).unwrap_or(Nanos::MAX)
}

/// The earlier of two times that may not be set.
fn earlier(a: Option<Nanos>, b: Option<Nanos>) -> Option<Nanos> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// What the carrier is told when a connection ends without it having asked.
fn close_reason(error: quinn::ConnectionError) -> CloseReason {
    match error {
        quinn::ConnectionError::ApplicationClosed(close) => CloseReason::Peer {
            code: close.error_code.into_inner(),
            reason: close.reason,
        },
        quinn::ConnectionError::ConnectionClosed(close) if u64::from(close.error_code) == 0 => {
            CloseReason::Peer {
                code: 0,
                reason: close.reason,
            }
        }
        quinn::ConnectionError::TimedOut => CloseReason::TimedOut,
        quinn::ConnectionError::LocallyClosed => CloseReason::Local,
        other => CloseReason::Failed(other.to_string()),
    }
}

/// The time the protocol library stamps address tokens with: the time the
/// caller passes in, not the system clock.
struct InjectedClock(Arc<AtomicU64>);

impl quinn::TimeSource for InjectedClock {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_nanos(self.0.load(Ordering::Relaxed))
    }
}

/// Names one connection of a [`QuicEndpoint`].
///
/// A handle stops matching once its connection is removed, even when the
/// endpoint uses the same slot again.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct QuicHandle(u64);

impl QuicHandle {
    /// The handle as a number, for use as a key or a token.
    pub fn raw(self) -> u64 {
        self.0
    }

    /// The handle [`raw`](QuicHandle::raw) gave this number for.
    pub fn from_raw(raw: u64) -> QuicHandle {
        QuicHandle(raw)
    }
}

/// One or more datagrams to send, as [`QuicEndpoint::poll_transmit`]
/// describes them. The bytes are the last `len` bytes of the buffer that
/// was passed to it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Transmit {
    /// Where to send.
    pub peer: SocketAddr,
    /// The local address to send from, if the socket has several.
    pub local_ip: Option<IpAddr>,
    /// The congestion notification bits for the IP header: `0b10` is
    /// ECT(0), `0b01` is ECT(1) and `0b11` is CE. `None` means no marking.
    pub ecn: Option<u8>,
    /// How many bytes were appended to the buffer.
    pub len: usize,
    /// If set, the bytes are several datagrams of this size, the last one
    /// possibly shorter, to be sent separately or with segmentation
    /// offload. If not, they are one datagram.
    pub segment_size: Option<usize>,
}

impl Transmit {
    fn from_quinn(sent: &quinn::Transmit) -> Transmit {
        Transmit {
            peer: sent.destination,
            local_ip: sent.src_ip,
            ecn: sent.ecn.map(|ecn| ecn as u8),
            len: sent.size,
            segment_size: sent.segment_size,
        }
    }
}

/// A datagram that belongs to no connection and waits to be sent.
struct Response {
    transmit: Transmit,
    data: Vec<u8>,
}

/// The receiving half of a stream, as its reader sees it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum RecvHalf {
    /// The stream has none: this side opened it one-way.
    None,
    /// Bytes may still arrive.
    Open,
    /// Everything has been read and the end is known; the next read says
    /// so.
    Finishing,
    /// The reader has been told the stream ended.
    Ended,
    /// The peer abandoned the stream with this code.
    Reset(u64),
    /// The reader asked the peer to stop.
    Stopped,
}

impl RecvHalf {
    /// Whether nothing more will happen on this half.
    fn over(self) -> bool {
        !matches!(self, RecvHalf::Open | RecvHalf::Finishing)
    }
}

/// The sending half of a stream, as its writer sees it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum SendHalf {
    /// The stream has none: the peer opened it one-way.
    None,
    /// Bytes may still be written.
    Open,
    /// The writer finished; the peer has not acknowledged everything yet.
    Finished,
    /// The writer finished and the peer has everything.
    Done,
    /// The writer abandoned the stream.
    Reset,
    /// The peer asked for no more, with this code, and the stream was
    /// abandoned for it.
    Stopped(u64),
}

impl SendHalf {
    /// Whether nothing more will happen on this half.
    fn over(self) -> bool {
        !matches!(self, SendHalf::Open | SendHalf::Finished)
    }
}

/// Compact per-stream receive buffer populated by unordered reads from the
/// protocol library, dropping packet-slice `Bytes` immediately so tiny
/// frames never pin full UDP packet allocations.
#[derive(Debug, Default)]
struct StreamRecvBuf {
    /// Stream offset of the next byte to deliver from `ready`.
    read_offset: u64,
    /// Contiguous bytes starting at `read_offset`.
    ready: VecDeque<u8>,
    /// Non-overlapping, non-adjacent out-of-order segments strictly past
    /// `read_offset + ready.len()`. `VecDeque` allows O(1) amortized growth
    /// at both ends so reverse-order 1-byte frames cannot trigger quadratic
    /// shifting.
    gaps: BTreeMap<u64, VecDeque<u8>>,
    /// Exact stream end offset once the protocol library reports EOF after
    /// all preceding bytes have been drained.
    fin_offset: Option<u64>,
    /// Unique unread bytes held across `ready` and `gaps`.
    unique_bytes: u64,
    /// Sum of `seg.capacity() + GAP_ENTRY_OVERHEAD` across `gaps`.
    gap_charged_bytes: usize,
}

impl StreamRecvBuf {
    /// Copies `data` starting at `offset` into `ready` or coalesced `gaps`,
    /// deduplicating any overlap with previously received bytes.
    fn insert(&mut self, offset: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let Some(end) = offset.checked_add(data.len() as u64) else {
            return;
        };
        let contiguous_end = self.read_offset.saturating_add(self.ready.len() as u64);
        if end <= contiguous_end {
            return;
        }
        if offset <= contiguous_end {
            let skip = (contiguous_end - offset) as usize;
            let old_ready = self.ready.len();
            self.ready.extend(&data[skip..]);
            let mut new_end = self.read_offset.saturating_add(self.ready.len() as u64);
            while let Some((&gap_start, _)) = self.gaps.first_key_value() {
                if gap_start > new_end {
                    break;
                }
                let gap = self.gaps.remove(&gap_start).expect("first key exists");
                self.gap_charged_bytes = self
                    .gap_charged_bytes
                    .saturating_sub(gap.capacity().saturating_add(GAP_ENTRY_OVERHEAD));
                self.unique_bytes = self.unique_bytes.saturating_sub(gap.len() as u64);
                let gap_end = gap_start.saturating_add(gap.len() as u64);
                if gap_end > new_end {
                    let overlap = (new_end - gap_start) as usize;
                    let (a, b) = gap.as_slices();
                    if overlap < a.len() {
                        self.ready.extend(&a[overlap..]);
                        self.ready.extend(b);
                    } else {
                        self.ready.extend(&b[overlap - a.len()..]);
                    }
                    new_end = gap_end;
                }
            }
            self.unique_bytes = self
                .unique_bytes
                .saturating_add((self.ready.len() - old_ready) as u64);
            return;
        }

        // Out-of-order segment strictly past `contiguous_end`.
        let mut seg_start = offset;
        let mut seg = if let Some((&prev_start, _)) = self.gaps.range(..=offset).next_back() {
            let prev_len = self.gaps[&prev_start].len() as u64;
            let prev_end = prev_start.saturating_add(prev_len);
            if prev_end >= end {
                return;
            }
            if prev_end >= offset {
                let mut prev = self.gaps.remove(&prev_start).expect("prev key exists");
                self.gap_charged_bytes = self
                    .gap_charged_bytes
                    .saturating_sub(prev.capacity().saturating_add(GAP_ENTRY_OVERHEAD));
                self.unique_bytes = self.unique_bytes.saturating_sub(prev.len() as u64);
                let overlap = (prev_end - offset) as usize;
                prev.extend(&data[overlap..]);
                seg_start = prev_start;
                prev
            } else {
                let mut v = VecDeque::with_capacity(data.len());
                v.extend(data);
                v
            }
        } else {
            let mut v = VecDeque::with_capacity(data.len());
            v.extend(data);
            v
        };

        let mut seg_end = seg_start.saturating_add(seg.len() as u64);
        while let Some((&next_start, _)) = self.gaps.range(seg_start..=seg_end).next() {
            let mut next = self.gaps.remove(&next_start).expect("next key exists");
            self.gap_charged_bytes = self
                .gap_charged_bytes
                .saturating_sub(next.capacity().saturating_add(GAP_ENTRY_OVERHEAD));
            self.unique_bytes = self.unique_bytes.saturating_sub(next.len() as u64);
            let next_end = next_start.saturating_add(next.len() as u64);
            if next_end > seg_end {
                let overlap = (seg_end - next_start) as usize;
                if overlap == 0 && next.len() > seg.len() {
                    let (a, b) = seg.as_slices();
                    for &byte in b.iter().rev().chain(a.iter().rev()) {
                        next.push_front(byte);
                    }
                    seg = next;
                } else {
                    let (a, b) = next.as_slices();
                    if overlap < a.len() {
                        seg.extend(&a[overlap..]);
                        seg.extend(b);
                    } else {
                        seg.extend(&b[overlap - a.len()..]);
                    }
                }
                seg_end = next_end;
            }
        }
        self.unique_bytes = self.unique_bytes.saturating_add(seg.len() as u64);
        self.gap_charged_bytes = self
            .gap_charged_bytes
            .saturating_add(seg.capacity().saturating_add(GAP_ENTRY_OVERHEAD));
        self.gaps.insert(seg_start, seg);
    }

    /// Copies up to `dst.len()` contiguous bytes into `dst`, releasing
    /// `ready`'s allocation immediately when emptied.
    fn take(&mut self, dst: &mut [u8]) -> usize {
        if dst.is_empty() || self.ready.is_empty() {
            return 0;
        }
        let n = dst.len().min(self.ready.len());
        let (front, back) = self.ready.as_slices();
        let first = n.min(front.len());
        dst[..first].copy_from_slice(&front[..first]);
        if first < n {
            let rest = n - first;
            dst[first..n].copy_from_slice(&back[..rest]);
        }
        self.ready.drain(..n);
        self.read_offset = self.read_offset.saturating_add(n as u64);
        self.unique_bytes = self.unique_bytes.saturating_sub(n as u64);
        if self.ready.is_empty() {
            self.ready = VecDeque::new();
        }
        n
    }

    /// Drops all buffered bytes and returns how many unique bytes were freed.
    fn clear(&mut self) -> u64 {
        let freed = self.unique_bytes;
        self.ready = VecDeque::new();
        self.gaps.clear();
        self.fin_offset = None;
        self.unique_bytes = 0;
        self.gap_charged_bytes = 0;
        freed
    }

    /// Highest buffered offset minus `read_offset`.
    fn buffered_span(&self) -> u64 {
        let end = self
            .gaps
            .last_key_value()
            .map(|(&offset, seg)| offset.saturating_add(seg.len() as u64))
            .unwrap_or_else(|| self.read_offset.saturating_add(self.ready.len() as u64));
        end.saturating_sub(self.read_offset)
    }

    /// Total bytes charged toward `inbound_dynamic`.
    fn charged_bytes(&self) -> usize {
        self.ready.capacity().saturating_add(self.gap_charged_bytes)
    }

    /// Whether EOF has been reached and every byte has been delivered.
    fn is_ended(&self) -> bool {
        self.fin_offset.is_some() && self.ready.is_empty() && self.gaps.is_empty()
    }
}

/// What a connection remembers about one stream.
#[derive(Debug)]
struct Stream {
    recv: RecvHalf,
    send: SendHalf,
    /// Whether this side opened the stream.
    local: bool,
    /// Whether the stream is in line to have its events taken.
    queued: bool,
    /// An `Opened` event is owed.
    opened: bool,
    /// Something arrived: the receiving half has to be looked at when
    /// events are taken.
    check_recv: bool,
    /// The reader has read everything there was, or has not been told
    /// about anything yet, so the next bytes are to be reported.
    armed: bool,
    /// A `Reset` event is owed.
    reset_due: bool,
    /// A `Stopped` event is owed.
    stopped_due: bool,
    /// A `Writable` event is owed.
    writable_due: bool,
    /// A write was cut short, so its writer waits for room.
    waiting: bool,
    /// The write was cut short by the shared dynamic budget rather than the
    /// protocol library's send window.
    budget_waiting: bool,
    /// Unordered receive buffer drained from the protocol library.
    buf: StreamRecvBuf,
    /// Bytes written to the protocol library and not yet released by
    /// `Finished`, `reset`, or peer `STOP_SENDING`.
    send_unacked: usize,
    /// What a stream the peer opened is charged while data may still
    /// arrive on it (see [`QuicEndpoint::set_budget`]).
    charge: Charge,
}

impl Stream {
    fn new(local: bool, two_way: bool) -> Stream {
        Stream {
            recv: if two_way || !local {
                RecvHalf::Open
            } else {
                RecvHalf::None
            },
            send: if two_way || local {
                SendHalf::Open
            } else {
                SendHalf::None
            },
            local,
            queued: false,
            opened: !local,
            // The protocol library does not say when the first bytes of a
            // stream the peer opened arrive.
            check_recv: !local,
            armed: true,
            reset_due: false,
            stopped_due: false,
            writable_due: false,
            waiting: false,
            budget_waiting: false,
            buf: StreamRecvBuf::default(),
            send_unacked: 0,
            charge: Charge::new(),
        }
    }

    /// Whether the stream can be forgotten: both halves are over and the
    /// carrier has been told everything.
    fn over(&self) -> bool {
        self.recv.over() && self.send.over() && !self.opened && !self.reset_due && !self.stopped_due
    }
}

/// What each stream a client opens is charged, to what, and the code it is
/// refused with when there is no room.
#[derive(Clone, Debug)]
struct StreamCharge {
    budget: Budget,
    bytes: usize,
    refuse: u64,
}

/// Puts a stream in line to have its events taken, once.
fn enqueue(stream: &mut Stream, attention: &mut VecDeque<u64>, raw: u64) {
    if !stream.queued {
        stream.queued = true;
        attention.push_back(raw);
    }
}

/// A stream id in the protocol library's terms.
fn quinn_id(raw: u64) -> quinn::StreamId {
    quinn::StreamId::from(varint(raw))
}

/// Result of attempting to drain one stream unordered from `quinn-proto`.
enum DrainOutcome {
    Nothing,
    Ended,
    Reset(u64),
    Closed,
}

/// A close the carrier asked for that has not been put on the wire yet.
struct Linger {
    code: quinn::VarInt,
    reason: Bytes,
    /// When the wait for acknowledgements ends at the latest. Set by the
    /// endpoint, which knows the time.
    deadline: Option<Nanos>,
    /// When the wait ends if the peer acknowledges nothing until then.
    quiet: Option<Nanos>,
    /// How many acknowledgements the peer had sent when `quiet` was set.
    acks: u64,
}

impl Linger {
    /// Whether the wait is over at `now`.
    fn due(&self, now: Nanos) -> bool {
        self.deadline.is_some_and(|at| at <= now) || self.quiet.is_some_and(|at| at <= now)
    }
}

/// One QUIC connection of a [`QuicEndpoint`], with many streams.
///
/// It is reached through [`QuicEndpoint::conn`] and used through
/// [`zr_gateway::Connection`]. What is particular to QUIC:
///
/// - A stream id is the QUIC stream id. Its two lowest bits say who opened
///   the stream and whether it is one-way.
/// - The peer learns of a stream when the first bytes, the end or a reset
///   are sent on it, not when it is opened.
/// - `open` answers [`StreamError::Limit`] until the handshake has told how
///   many streams the peer allows. A client that comes back with early data
///   may open streams at once.
/// - `close` does not cut off what was written. The carrier is told
///   `Closed` at once and every later call answers
///   [`StreamError::Closed`], but the close goes on the wire only after the
///   peer has acknowledged every stream this side finished. The wait ends
///   early when the peer acknowledges nothing for
///   [`QuicConfig::close_linger_idle`], and in any case after
///   [`QuicConfig::close_linger`]. Bytes written to streams that were not
///   finished are sent first when congestion and flow control allow, with
///   no wait for their acknowledgement.
/// - On a client whose early data the server turned down, every stream
///   opened so far is gone. The carrier gets `Stopped` and, for two-way
///   streams, `Reset`, both with [`QuicConn::EARLY_DATA_REJECTED`], before
///   `Connected`. The stream ids are used again by the streams opened
///   afterwards.
pub struct QuicConn {
    inner: quinn::Connection,
    info: ConnInfo,
    /// Whether the peer started the connection.
    server: bool,
    max_local_streams: usize,
    max_remote_streams: usize,
    close_linger: Nanos,
    close_linger_idle: Nanos,
    /// The handshake finished.
    connected: bool,
    /// A `Connected` event is owed.
    connected_due: bool,
    /// The negotiated protocol and the server name are in `info`.
    handshake_known: bool,
    /// The connection is over for the carrier.
    closed: bool,
    /// The carrier closed it.
    local_close: bool,
    /// A `Closed` event is owed.
    close_due: Option<CloseReason>,
    /// `Closed` was reported; no event follows.
    done: bool,
    linger: Option<Linger>,
    /// How many finished streams the peer has not acknowledged in full.
    awaiting_ack: usize,
    local_streams: usize,
    remote_streams: usize,
    streams: BTreeMap<u64, Stream>,
    /// The streams that may have an event, in the order they got one.
    attention: VecDeque<u64>,
    /// Events about streams the connection no longer keeps.
    notices: VecDeque<ConnEvent>,
    /// Streams needing an unordered drain from the protocol library.
    drain_queue: VecDeque<u64>,
    /// Streams whose unordered drain paused because connection `drain_room`
    /// reached zero.
    pending_drain: BTreeSet<u64>,
    /// Something happened that the carrier has not been pointed to yet.
    wake: bool,
    /// At least one stream is waiting on the shared budget to write.
    budget_waiting: bool,
    /// Dynamic or stream charges decreased outside `absorb`, signaling the
    /// endpoint to wake any other connections waiting on the shared budget.
    budget_freed: bool,
    /// Configured connection receive window (`W`).
    receive_window: u64,
    /// Unique bytes drained from the protocol library into `StreamRecvBuf`
    /// across all streams and not yet consumed or discarded.
    inbound_buffered_bytes: u64,
    /// Bytes consumed or discarded from `StreamRecvBuf` since the last
    /// `set_receive_window` credit pulse.
    released_credit: u64,
    /// Sum of `stream.buf.charged_bytes()` across all streams.
    inbound_stream_charged: usize,
    /// Excess handshake `CRYPTO` frame charge.
    excess_crypto_bytes: usize,
    /// Last observed `stats().frame_rx.crypto` value.
    last_crypto_frames: u64,
    /// Sum of `stream.send_unacked` across all streams.
    outbound_dynamic: usize,
    /// Dynamic inbound charge beyond the unused part of `DYNAMIC_QUANTUM`.
    in_charge: Charge,
    /// Dynamic outbound charge beyond the unused part of `DYNAMIC_QUANTUM`.
    out_charge: Charge,
    /// What each stream the peer opens is charged, if anything.
    stream_charge: Option<StreamCharge>,
}

impl QuicConn {
    /// The code in the `Stopped` and `Reset` events for streams a client
    /// opened with early data that the server turned down. No peer can send
    /// it: QUIC codes are below 2^62.
    pub const EARLY_DATA_REJECTED: u64 = u64::MAX;

    fn new(
        mut inner: quinn::Connection,
        info: ConnInfo,
        server: bool,
        config: &QuicConfig,
    ) -> Self {
        let receive_window = config.receive_window;
        if receive_window > PARKED_RECEIVE_WINDOW {
            // Park quinn-proto's internal receive_window at 8 bytes (never 0,
            // so `0 >= 0` never triggers spurious MAX_DATA transmissions).
            // The resulting `W - 8` shrink debt absorbs credits issued by
            // unordered draining until the caller actually consumes bytes.
            inner.set_receive_window(varint(PARKED_RECEIVE_WINDOW));
        }
        QuicConn {
            inner,
            info,
            server,
            max_local_streams: config.max_local_streams,
            max_remote_streams: config.max_remote_streams(),
            close_linger: config.close_linger,
            close_linger_idle: config.close_linger_idle,
            connected: false,
            connected_due: false,
            handshake_known: false,
            closed: false,
            local_close: false,
            close_due: None,
            done: false,
            linger: None,
            awaiting_ack: 0,
            local_streams: 0,
            remote_streams: 0,
            streams: BTreeMap::new(),
            attention: VecDeque::new(),
            notices: VecDeque::new(),
            drain_queue: VecDeque::new(),
            pending_drain: BTreeSet::new(),
            wake: false,
            budget_waiting: false,
            budget_freed: false,
            receive_window,
            inbound_buffered_bytes: 0,
            released_credit: 0,
            inbound_stream_charged: 0,
            excess_crypto_bytes: 0,
            last_crypto_frames: 0,
            outbound_dynamic: 0,
            in_charge: Charge::new(),
            out_charge: Charge::new(),
            stream_charge: None,
        }
    }

    /// Sets the number [`ConnInfo::id`] reports. Until then it is the
    /// handle's number.
    pub fn set_id(&mut self, id: u64) {
        self.info.id = id;
    }

    /// How many streams the connection keeps track of now. A stream is
    /// forgotten when both directions are over and the carrier has taken
    /// its last event.
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    /// Whether the handshake is through. For a connection a client made to
    /// this endpoint, the client has then proved that it receives what is
    /// sent to the address its packets name. Before that, the address is
    /// only what its packets say.
    pub fn is_established(&self) -> bool {
        self.connected
    }

    /// The certificates the client proved itself with, its own first, on
    /// a connection a client made to this endpoint once the handshake is
    /// through; `None` if it sent none. The protocol library hands them
    /// over as a copy, so a host asks for them only when it checks them
    /// again, as [`ByteLink::client_chain`](crate::ByteLink::client_chain)
    /// says.
    pub fn client_chain(&self) -> Option<Vec<rustls::pki_types::CertificateDer<'static>>> {
        if !self.server || !self.connected {
            return None;
        }
        let chain = self.inner.crypto_session().peer_identity()?;
        chain
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .ok()
            .map(|chain| *chain)
            .filter(|chain| !chain.is_empty())
    }

    fn inbound_dynamic(&self) -> usize {
        self.inbound_stream_charged
            .saturating_add(self.excess_crypto_bytes)
    }

    /// Maximum buffered bytes that may be drained out of `quinn-proto`
    /// without advancing `local_max_data` past `self.receive_window`.
    fn drain_room(&self) -> usize {
        let cap = if self.receive_window > PARKED_RECEIVE_WINDOW {
            self.receive_window - PARKED_RECEIVE_WINDOW
        } else {
            self.receive_window
        };
        let used = self
            .inbound_buffered_bytes
            .saturating_add(self.released_credit);
        usize::try_from(cap.saturating_sub(used)).unwrap_or(usize::MAX)
    }

    /// Attempts to charge inbound dynamic growth above `DYNAMIC_QUANTUM`
    /// (and above any bytes already covered by `in_charge + out_charge`).
    /// Always uses `hold_input`, so inbound bytes never dip into the
    /// budget's reserve.
    fn grow_inbound_from(&mut self, old_inbound: usize) -> bool {
        let Some(each) = &self.stream_charge else {
            return true;
        };
        let new_inbound = self.inbound_dynamic();
        if new_inbound <= old_inbound {
            return true;
        }
        let needed = new_inbound
            .saturating_add(self.outbound_dynamic)
            .saturating_sub(DYNAMIC_QUANTUM);
        let already = self
            .in_charge
            .bytes()
            .saturating_add(self.out_charge.bytes());
        if needed <= already {
            return true;
        }
        let delta = needed - already;
        let target = self
            .in_charge
            .bytes()
            .saturating_add(delta)
            .next_multiple_of(DYNAMIC_QUANTUM);
        self.in_charge.hold_input(&each.budget, target)
    }

    /// Releases dynamic charges when `inbound_dynamic + outbound_dynamic`
    /// drops below what `in_charge + out_charge` currently hold.
    fn shrink_dynamic_charges(&mut self) {
        let held_in = self.in_charge.bytes();
        let held_out = self.out_charge.bytes();
        if held_in == 0 && held_out == 0 {
            return;
        }
        let inbound = self.inbound_dynamic();
        let outbound = self.outbound_dynamic;
        let needed = inbound
            .saturating_add(outbound)
            .saturating_sub(DYNAMIC_QUANTUM);
        let target = if needed == 0 || held_in == 0 {
            needed
        } else {
            needed.next_multiple_of(DYNAMIC_QUANTUM)
        };
        let mut excess = held_in.saturating_add(held_out).saturating_sub(target);
        if excess == 0 {
            return;
        }
        let out_over = held_out.saturating_sub(outbound);
        let give_out = out_over.min(excess);
        if give_out > 0 {
            self.out_charge.shrink(held_out - give_out);
            excess -= give_out;
        }
        let held_out = self.out_charge.bytes();
        if excess > 0 {
            let in_over = held_in.saturating_sub(inbound);
            let give_in = in_over.min(excess);
            if give_in > 0 {
                self.in_charge.shrink(held_in - give_in);
                excess -= give_in;
            }
        }
        let held_in = self.in_charge.bytes();
        if excess > 0 {
            let give_in = held_in.min(excess);
            if give_in > 0 {
                self.in_charge.shrink(held_in - give_in);
                excess -= give_in;
            }
        }
        if excess > 0 {
            self.out_charge.shrink(held_out.saturating_sub(excess));
        }
        self.budget_freed = true;
        if self.budget_waiting {
            self.wake_budget_waiters();
        }
    }

    /// Wakes streams that were blocked on the shared budget. Returns whether
    /// any stream was woken.
    fn wake_budget_waiters(&mut self) -> bool {
        if !self.budget_waiting {
            return false;
        }
        let mut woke = false;
        for (&raw, stream) in &mut self.streams {
            if stream.budget_waiting {
                stream.budget_waiting = false;
                if stream.waiting && stream.send == SendHalf::Open {
                    stream.writable_due = true;
                    enqueue(stream, &mut self.attention, raw);
                    woke = true;
                }
            }
        }
        self.budget_waiting = false;
        if woke {
            self.wake = true;
        }
        woke
    }

    /// Accounts for handshake `CRYPTO` frames beyond the base 8 covered by
    /// `CONNECTION_STATE`. Returns `true` if the connection was closed due to
    /// budget exhaustion.
    fn charge_crypto_frames(&mut self, instant: Instant) -> bool {
        if !self.server || self.closed {
            return false;
        }
        let crypto = self.inner.stats().frame_rx.crypto;
        if crypto == self.last_crypto_frames {
            return false;
        }
        self.last_crypto_frames = crypto;
        let excess = crypto
            .saturating_sub(BASE_CRYPTO_FRAMES)
            .min(MAX_EXCESS_CRYPTO_FRAMES) as usize
            * CRYPTO_FRAME_BYTES;
        if excess <= self.excess_crypto_bytes {
            return false;
        }
        let old_inbound = self.inbound_dynamic();
        let old_crypto = self.excess_crypto_bytes;
        self.excess_crypto_bytes = excess;
        if !self.grow_inbound_from(old_inbound) {
            self.excess_crypto_bytes = old_crypto;
            let code = self.stream_charge.as_ref().map_or(0x01, |each| each.refuse);
            self.inner.close(instant, varint(code), Bytes::new());
            self.closed = true;
            self.local_close = true;
            self.wake = true;
            if !self.done && self.close_due.is_none() {
                self.close_due = Some(CloseReason::Local);
            }
            return true;
        }
        false
    }

    /// Records `credits` bytes consumed or discarded from `StreamRecvBuf`.
    /// Once accumulated credit reaches `(W / 8).max(1)` (or nothing remains
    /// buffered while streams wait to drain), pulses `set_receive_window` to
    /// advance wire `MAX_DATA` and replenish `receive_window_shrink_debt`,
    /// then drains any streams held back by `drain_room == 0`.
    fn release_credit(&mut self, credits: u64) {
        if credits == 0 || self.receive_window <= PARKED_RECEIVE_WINDOW {
            return;
        }
        self.released_credit = self.released_credit.saturating_add(credits);
        let threshold = (self.receive_window / 8).max(1);
        let flush_empty = self.inbound_buffered_bytes == 0 && !self.pending_drain.is_empty();
        if self.released_credit >= threshold || flush_empty {
            let released = self.released_credit;
            self.released_credit = 0;
            self.inner
                .set_receive_window(varint(PARKED_RECEIVE_WINDOW.saturating_add(released)));
            self.inner.set_receive_window(varint(PARKED_RECEIVE_WINDOW));
            self.drain_pending();
        }
    }

    /// Drains streams previously deferred because connection `drain_room`
    /// reached zero.
    fn drain_pending(&mut self) {
        if self.pending_drain.is_empty() || self.closed {
            return;
        }
        let pending: Vec<u64> = self.pending_drain.iter().copied().collect();
        for raw in pending {
            if self.drain_room() == 0 {
                break;
            }
            self.drain_stream(raw);
        }
    }

    /// Discards `raw`'s buffered inbound bytes, stops its receiving half,
    /// resets its sending half if two-way, and releases its stream charge.
    fn refuse_stream(&mut self, raw: u64, code: u64) {
        let Some(stream) = self.streams.get_mut(&raw) else {
            return;
        };
        let old_charged = stream.buf.charged_bytes();
        let freed = stream.buf.clear();
        let silent = stream.opened;
        let send_was = stream.send;
        let unacked = std::mem::take(&mut stream.send_unacked);
        stream.charge.shrink(0);
        stream.check_recv = false;
        stream.waiting = false;
        stream.budget_waiting = false;
        stream.writable_due = false;
        self.pending_drain.remove(&raw);
        self.inbound_buffered_bytes = self.inbound_buffered_bytes.saturating_sub(freed);
        self.inbound_stream_charged = self.inbound_stream_charged.saturating_sub(old_charged);
        self.outbound_dynamic = self.outbound_dynamic.saturating_sub(unacked);
        if send_was == SendHalf::Finished {
            self.awaiting_ack = self.awaiting_ack.saturating_sub(1);
        }
        if silent {
            self.streams.remove(&raw);
            self.remote_streams = self.remote_streams.saturating_sub(1);
        } else if let Some(stream) = self.streams.get_mut(&raw) {
            stream.recv = RecvHalf::Reset(code);
            stream.reset_due = true;
            if matches!(send_was, SendHalf::Open | SendHalf::Finished) {
                stream.send = SendHalf::Reset;
            }
            enqueue(stream, &mut self.attention, raw);
            self.wake = true;
        }
        self.shrink_dynamic_charges();
        if freed > 0 {
            self.release_credit(freed);
        }
        let id = quinn_id(raw);
        let qcode = varint(code);
        let _ = self.inner.recv_stream(id).stop(qcode);
        if id.dir() == quinn::Dir::Bi {
            let _ = self.inner.send_stream(id).reset(qcode);
        }
    }

    /// Drains stream `raw` unordered from `quinn-proto` into its compact
    /// `StreamRecvBuf`, coalescing segments and enforcing gap, stream-window,
    /// and shared-budget caps. Returns whether the stream's caller-visible
    /// state changed.
    fn drain_stream(&mut self, raw: u64) -> bool {
        if self.closed {
            return false;
        }
        let Some(recv_half) = self.streams.get(&raw).map(|s| s.recv) else {
            self.pending_drain.remove(&raw);
            return false;
        };
        if recv_half != RecvHalf::Open {
            self.pending_drain.remove(&raw);
            return false;
        }
        let id = quinn_id(raw);
        // Check resets before checking `drain_room` so resets are never
        // delayed when the connection window is full.
        match self.inner.recv_stream(id).received_reset() {
            Ok(Some(code)) => {
                let code = code.into_inner();
                self.pending_drain.remove(&raw);
                if let Some(stream) = self.streams.get_mut(&raw) {
                    let old_charged = stream.buf.charged_bytes();
                    let freed = stream.buf.clear();
                    stream.recv = RecvHalf::Reset(code);
                    stream.charge.shrink(0);
                    stream.check_recv = false;
                    stream.reset_due = true;
                    enqueue(stream, &mut self.attention, raw);
                    self.inbound_buffered_bytes = self.inbound_buffered_bytes.saturating_sub(freed);
                    self.inbound_stream_charged =
                        self.inbound_stream_charged.saturating_sub(old_charged);
                    self.shrink_dynamic_charges();
                    if freed > 0 {
                        self.release_credit(freed);
                    }
                    self.wake = true;
                }
                return true;
            }
            Ok(None) => {}
            Err(_) => {
                self.pending_drain.remove(&raw);
                return false;
            }
        }

        let mut room = self.drain_room();
        let mut paused = false;
        let mut outcome = DrainOutcome::Nothing;
        let mut refused = None;
        let mut newly_ready = false;
        let old_inbound = self.inbound_dynamic();
        let had_ready = self
            .streams
            .get(&raw)
            .is_some_and(|s| !s.buf.ready.is_empty());

        let mut recv = self.inner.recv_stream(id);
        match recv.read(false) {
            Err(_) => outcome = DrainOutcome::Closed,
            Ok(mut chunks) => {
                if let Some(stream) = self.streams.get_mut(&raw) {
                    let mut stream_old_charged = stream.buf.charged_bytes();
                    let mut stream_old_unique = stream.buf.unique_bytes;
                    loop {
                        if room == 0 {
                            match chunks.next(0) {
                                Ok(Some(_)) => {
                                    paused = true;
                                    break;
                                }
                                Ok(None) => {
                                    outcome = DrainOutcome::Ended;
                                    break;
                                }
                                Err(quinn::ReadError::Blocked) => break,
                                Err(quinn::ReadError::Reset(code)) => {
                                    outcome = DrainOutcome::Reset(code.into_inner());
                                    break;
                                }
                            }
                        }
                        match chunks.next(room) {
                            Ok(Some(chunk)) => {
                                let len = chunk.bytes.len();
                                if len == 0 {
                                    continue;
                                }
                                stream.buf.insert(chunk.offset, &chunk.bytes);
                                // Drop `chunk.bytes` immediately so the UDP
                                // packet backing buffer is released.
                                drop(chunk);
                                let new_unique = stream.buf.unique_bytes;
                                let added_unique = new_unique.saturating_sub(stream_old_unique);
                                stream_old_unique = new_unique;
                                self.inbound_buffered_bytes =
                                    self.inbound_buffered_bytes.saturating_add(added_unique);
                                room = room.saturating_sub(len);
                                let new_charged = stream.buf.charged_bytes();
                                if new_charged >= stream_old_charged {
                                    self.inbound_stream_charged = self
                                        .inbound_stream_charged
                                        .saturating_add(new_charged - stream_old_charged);
                                } else {
                                    self.inbound_stream_charged = self
                                        .inbound_stream_charged
                                        .saturating_sub(stream_old_charged - new_charged);
                                }
                                stream_old_charged = new_charged;
                                // `quinn-proto` advances `MAX_STREAM_DATA` on unordered reads
                                // with no setter to hold it back, so `receive_window` is the
                                // tightest per-stream span bound that will not reset an honest
                                // sender after packet loss when `stream_receive_window < receive_window`.
                                if stream.buf.gaps.len() > MAX_STREAM_GAPS
                                    || stream.buf.buffered_span() > self.receive_window
                                {
                                    refused = Some(
                                        self.stream_charge
                                            .as_ref()
                                            .map_or(0x01, |each| each.refuse),
                                    );
                                    break;
                                }
                            }
                            Ok(None) => {
                                outcome = DrainOutcome::Ended;
                                break;
                            }
                            Err(quinn::ReadError::Blocked) => break,
                            Err(quinn::ReadError::Reset(code)) => {
                                outcome = DrainOutcome::Reset(code.into_inner());
                                break;
                            }
                        }
                    }
                    newly_ready = !had_ready && !stream.buf.ready.is_empty();
                }
                let _ = chunks.finalize();
            }
        }

        if let Some(code) = refused {
            self.refuse_stream(raw, code);
            return true;
        }
        if paused {
            self.pending_drain.insert(raw);
        } else {
            self.pending_drain.remove(&raw);
        }
        if !self.grow_inbound_from(old_inbound) {
            let code = self.stream_charge.as_ref().map_or(0x01, |each| each.refuse);
            self.refuse_stream(raw, code);
            return true;
        }
        self.shrink_dynamic_charges();

        match outcome {
            DrainOutcome::Reset(code) => {
                if let Some(stream) = self.streams.get_mut(&raw) {
                    let old_charged = stream.buf.charged_bytes();
                    let freed = stream.buf.clear();
                    stream.recv = RecvHalf::Reset(code);
                    stream.charge.shrink(0);
                    stream.check_recv = false;
                    stream.reset_due = true;
                    enqueue(stream, &mut self.attention, raw);
                    self.inbound_buffered_bytes = self.inbound_buffered_bytes.saturating_sub(freed);
                    self.inbound_stream_charged =
                        self.inbound_stream_charged.saturating_sub(old_charged);
                    self.shrink_dynamic_charges();
                    if freed > 0 {
                        self.release_credit(freed);
                    }
                    self.wake = true;
                }
                true
            }
            DrainOutcome::Ended => {
                let Some(stream) = self.streams.get_mut(&raw) else {
                    return false;
                };
                if stream.buf.gaps.is_empty() {
                    let end = stream
                        .buf
                        .read_offset
                        .saturating_add(stream.buf.ready.len() as u64);
                    stream.buf.fin_offset = Some(end);
                }
                stream.check_recv = true;
                enqueue(stream, &mut self.attention, raw);
                self.wake = true;
                true
            }
            DrainOutcome::Nothing => {
                if newly_ready
                    && let Some(stream) = self.streams.get_mut(&raw)
                    && stream.armed
                {
                    stream.check_recv = true;
                    enqueue(stream, &mut self.attention, raw);
                    self.wake = true;
                    return true;
                }
                false
            }
            DrainOutcome::Closed => false,
        }
    }

    /// Takes in what the protocol library has to report. Returns whether
    /// there was anything.
    fn absorb(&mut self, instant: Instant) -> bool {
        let mut stirred = false;
        if self.charge_crypto_frames(instant) {
            return true;
        }
        // Nothing below adds to the events being taken, so this ends.
        while let Some(event) = self.inner.poll() {
            stirred = true;
            match event {
                quinn::Event::Connected => self.on_connected(),
                quinn::Event::ConnectionLost { reason } => self.on_lost(reason),
                quinn::Event::Stream(event) => self.on_stream(event),
                _ => {}
            }
        }
        if self.charge_crypto_frames(instant) {
            return true;
        }
        self.accept_streams();
        let mut to_drain = std::mem::take(&mut self.drain_queue);
        for raw in to_drain.drain(..) {
            if self.drain_stream(raw) {
                stirred = true;
            }
        }
        self.drain_queue = to_drain;
        self.learn_handshake();
        self.info.peer = self.inner.remote_address();
        stirred
    }

    fn on_connected(&mut self) {
        self.connected = true;
        if !self.server && self.inner.has_0rtt() && !self.inner.accepted_0rtt() {
            self.early_data_rejected();
        }
        self.connected_due = true;
        self.wake = true;
    }

    /// The server turned the early data down, and with it the protocol
    /// library dropped every stream this side had opened.
    fn early_data_rejected(&mut self) {
        let lost: Vec<u64> = self
            .streams
            .iter()
            .filter(|(_, stream)| stream.local)
            .map(|(&raw, _)| raw)
            .collect();
        for raw in lost {
            let Some(stream) = self.streams.remove(&raw) else {
                continue;
            };
            let code = QuicConn::EARLY_DATA_REJECTED;
            let unacked = stream.send_unacked;
            self.outbound_dynamic = self.outbound_dynamic.saturating_sub(unacked);
            self.pending_drain.remove(&raw);
            let old_charged = stream.buf.charged_bytes();
            let freed = stream.buf.unique_bytes;
            self.inbound_buffered_bytes = self.inbound_buffered_bytes.saturating_sub(freed);
            self.inbound_stream_charged = self.inbound_stream_charged.saturating_sub(old_charged);
            if matches!(stream.send, SendHalf::Open | SendHalf::Finished) {
                self.notices.push_back(ConnEvent::Stopped {
                    stream: StreamId(raw),
                    code,
                });
            }
            if matches!(stream.recv, RecvHalf::Open | RecvHalf::Finishing) {
                self.notices.push_back(ConnEvent::Reset {
                    stream: StreamId(raw),
                    code,
                });
            }
            if stream.send == SendHalf::Finished {
                self.awaiting_ack = self.awaiting_ack.saturating_sub(1);
            }
        }
        self.local_streams = 0;
        let streams = &self.streams;
        self.attention.retain(|raw| streams.contains_key(raw));
        self.shrink_dynamic_charges();
    }

    fn on_lost(&mut self, reason: quinn::ConnectionError) {
        // Whatever was waiting to be closed is closed now.
        self.linger = None;
        if self.closed {
            return;
        }
        self.closed = true;
        self.close_due = Some(close_reason(reason));
        self.wake = true;
    }

    fn on_stream(&mut self, event: quinn::StreamEvent) {
        match event {
            quinn::StreamEvent::Readable { id } => {
                let raw = u64::from(id);
                if let Some(stream) = self.streams.get_mut(&raw)
                    && stream.recv == RecvHalf::Open
                {
                    self.drain_queue.push_back(raw);
                }
            }
            quinn::StreamEvent::Writable { id } => {
                let raw = u64::from(id);
                if let Some(stream) = self.streams.get_mut(&raw)
                    && stream.waiting
                    && stream.send == SendHalf::Open
                {
                    stream.budget_waiting = false;
                    stream.writable_due = true;
                    enqueue(stream, &mut self.attention, raw);
                    self.wake = true;
                }
            }
            quinn::StreamEvent::Finished { id } => {
                let raw = u64::from(id);
                let mut released = 0;
                if let Some(stream) = self.streams.get_mut(&raw)
                    && stream.send == SendHalf::Finished
                {
                    stream.send = SendHalf::Done;
                    released = std::mem::take(&mut stream.send_unacked);
                    self.awaiting_ack = self.awaiting_ack.saturating_sub(1);
                }
                if released > 0 {
                    self.outbound_dynamic = self.outbound_dynamic.saturating_sub(released);
                    self.shrink_dynamic_charges();
                }
                self.settle(raw);
            }
            quinn::StreamEvent::Stopped { id, error_code } => {
                self.on_stopped(id, error_code);
            }
            // New streams are taken in `accept_streams`; room for more
            // streams of this side has no event in the interface.
            _ => {}
        }
    }

    /// The peer asked for no more bytes on a stream.
    fn on_stopped(&mut self, id: quinn::StreamId, code: quinn::VarInt) {
        // A stream the peer does not want is abandoned (RFC 9000, section
        // 3.5), whether or not the carrier still follows it.
        if id.dir() == quinn::Dir::Bi || id.initiator() == self.inner.side() {
            let _ = self.inner.send_stream(id).reset(code);
        }
        let raw = u64::from(id);
        let Some(stream) = self.streams.get_mut(&raw) else {
            return;
        };
        let was = stream.send;
        if !matches!(was, SendHalf::Open | SendHalf::Finished) {
            return;
        }
        stream.send = SendHalf::Stopped(code.into_inner());
        stream.stopped_due = true;
        stream.waiting = false;
        stream.budget_waiting = false;
        stream.writable_due = false;
        let released = std::mem::take(&mut stream.send_unacked);
        enqueue(stream, &mut self.attention, raw);
        if was == SendHalf::Finished {
            self.awaiting_ack = self.awaiting_ack.saturating_sub(1);
        }
        if released > 0 {
            self.outbound_dynamic = self.outbound_dynamic.saturating_sub(released);
            self.shrink_dynamic_charges();
        }
        self.wake = true;
    }

    /// Starts to follow the streams the peer opened, in the order of their
    /// ids, as far as there is room. The rest stay with the protocol
    /// library, which holds the peer to its limits.
    fn accept_streams(&mut self) {
        if self.local_close {
            return;
        }
        for dir in [quinn::Dir::Bi, quinn::Dir::Uni] {
            while self.remote_streams < self.max_remote_streams {
                let Some(id) = self.inner.streams().accept(dir) else {
                    break;
                };
                let raw = u64::from(id);
                let mut stream = Stream::new(false, dir == quinn::Dir::Bi);
                if let Some(each) = &self.stream_charge
                    && !stream.charge.hold_input(&each.budget, each.bytes)
                {
                    // No room for what it may hold: the stream is refused
                    // and what arrived on it let go. The carrier never
                    // hears of it.
                    let code = varint(each.refuse);
                    let _ = self.inner.recv_stream(id).stop(code);
                    if dir == quinn::Dir::Bi {
                        let _ = self.inner.send_stream(id).reset(code);
                    }
                    continue;
                }
                enqueue(&mut stream, &mut self.attention, raw);
                self.streams.insert(raw, stream);
                self.drain_queue.push_back(raw);
                self.remote_streams += 1;
                self.wake = true;
            }
        }
    }

    /// Copies the negotiated protocol and the server name into `info` once
    /// the handshake has got that far.
    fn learn_handshake(&mut self) {
        if self.handshake_known {
            return;
        }
        let Some(data) = self.inner.crypto_session().handshake_data() else {
            return;
        };
        self.handshake_known = true;
        let Ok(data) = data.downcast::<HandshakeData>() else {
            return;
        };
        if let Some(protocol) = data.protocol {
            self.info.alpn = Bytes::from(protocol);
        }
        if self.server
            && let Some(name) = data.server_name
        {
            self.info.server_name = name;
        }
    }

    /// Whether an incoming connection can be handed to the caller: enough
    /// of the handshake is in to know what the client wants.
    fn acceptable(&self) -> bool {
        self.server && !self.closed && (self.handshake_known || self.connected)
    }

    /// Whether something happened since the last call that the carrier
    /// should look at.
    fn take_wake(&mut self) -> bool {
        std::mem::take(&mut self.wake) && !self.local_close
    }

    /// Forgets a stream if it is over and nobody waits for its events.
    fn settle(&mut self, raw: u64) {
        let Some(stream) = self.streams.get(&raw) else {
            return;
        };
        if !stream.over() || stream.queued {
            return;
        }
        if stream.local {
            self.local_streams = self.local_streams.saturating_sub(1);
        } else {
            self.remote_streams = self.remote_streams.saturating_sub(1);
        }
        self.streams.remove(&raw);
    }

    /// The next event of one stream, if it has one.
    fn stream_event(&mut self, raw: u64) -> Option<ConnEvent> {
        let id = StreamId(raw);
        let stream = self.streams.get_mut(&raw)?;
        if stream.opened {
            stream.opened = false;
            return Some(ConnEvent::Opened {
                stream: id,
                kind: id.kind(),
            });
        }
        if stream.check_recv {
            stream.check_recv = false;
            if stream.recv == RecvHalf::Open && stream.armed {
                if !stream.buf.ready.is_empty() {
                    stream.armed = false;
                    return Some(ConnEvent::Readable { stream: id });
                } else if stream.buf.is_ended() {
                    stream.armed = false;
                    stream.recv = RecvHalf::Finishing;
                    if stream.charge.bytes() > 0 {
                        stream.charge.shrink(0);
                        self.budget_freed = true;
                    }
                    return Some(ConnEvent::Readable { stream: id });
                }
            }
        }
        if stream.reset_due {
            stream.reset_due = false;
            if let RecvHalf::Reset(code) = stream.recv {
                return Some(ConnEvent::Reset { stream: id, code });
            }
        }
        if stream.stopped_due {
            stream.stopped_due = false;
            if let SendHalf::Stopped(code) = stream.send {
                return Some(ConnEvent::Stopped { stream: id, code });
            }
        }
        if stream.writable_due {
            stream.writable_due = false;
            if stream.waiting && stream.send == SendHalf::Open {
                stream.waiting = false;
                return Some(ConnEvent::Writable { stream: id });
            }
        }
        None
    }

    /// Notes that the peer asked for no more on a stream when a call to the
    /// protocol library, not an event, was the first to say so.
    fn stopped_by_call(&mut self, raw: u64, code: quinn::VarInt) -> StreamError {
        let _ = self.inner.send_stream(quinn_id(raw)).reset(code);
        let mut released = 0;
        if let Some(stream) = self.streams.get_mut(&raw) {
            if stream.send == SendHalf::Finished {
                self.awaiting_ack = self.awaiting_ack.saturating_sub(1);
            }
            stream.send = SendHalf::Stopped(code.into_inner());
            stream.stopped_due = true;
            stream.waiting = false;
            stream.budget_waiting = false;
            stream.writable_due = false;
            released = std::mem::take(&mut stream.send_unacked);
            enqueue(stream, &mut self.attention, raw);
        }
        if released > 0 {
            self.outbound_dynamic = self.outbound_dynamic.saturating_sub(released);
            self.shrink_dynamic_charges();
        }
        StreamError::Stopped(code.into_inner())
    }

    /// When the connection next needs its timers looked at: the protocol
    /// library's next timer, or the end of the wait before a close.
    fn deadline(&mut self, base: Instant, now: Nanos) -> Option<Nanos> {
        let own = self.inner.poll_timeout().map(|at| nanos_between(base, at));
        let linger = match &mut self.linger {
            Some(linger) => {
                let last = *linger
                    .deadline
                    .get_or_insert(now.saturating_add(self.close_linger));
                // The peer is given up only when it has been silent for a
                // while: each acknowledgement starts that wait again.
                let acks = self.inner.stats().frame_rx.acks;
                if linger.quiet.is_none() || linger.acks != acks {
                    linger.acks = acks;
                    linger.quiet = Some(now.saturating_add(self.close_linger_idle));
                }
                earlier(Some(last), linger.quiet)
            }
            None => None,
        };
        earlier(own, linger)
    }

    /// Fires what is due at `now`.
    fn on_timeout(&mut self, instant: Instant, now: Nanos) {
        if self.linger.as_ref().is_some_and(|linger| linger.due(now)) {
            self.close_now(instant);
        }
        self.inner.handle_timeout(instant);
    }

    /// Whether the carrier closed the connection and nothing is left to
    /// wait for before the close goes on the wire.
    fn linger_over(&self) -> bool {
        self.linger.is_some() && self.awaiting_ack == 0
    }

    /// Puts the close the carrier asked for on the wire.
    fn close_now(&mut self, instant: Instant) {
        if let Some(linger) = self.linger.take() {
            self.inner.close(instant, linger.code, linger.reason);
        }
    }

    /// Closes at once, with the carrier's code if it gave one.
    fn abort(&mut self, instant: Instant) {
        let (code, reason) = match self.linger.take() {
            Some(linger) => (linger.code, linger.reason),
            None => (quinn::VarInt::from_u32(0), Bytes::new()),
        };
        self.inner.close(instant, code, reason);
        self.closed = true;
        self.local_close = true;
    }
}

impl fmt::Debug for QuicConn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicConn")
            .field("info", &self.info)
            .field("connected", &self.connected)
            .field("closed", &self.closed)
            .field("streams", &self.streams.len())
            .finish_non_exhaustive()
    }
}

impl Connection for QuicConn {
    fn info(&self) -> &ConnInfo {
        &self.info
    }

    fn is_multi_stream(&self) -> bool {
        true
    }

    fn in_early_data(&self) -> bool {
        self.server && !self.connected && self.inner.has_0rtt()
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        if self.done {
            return None;
        }
        if !self.local_close {
            if let Some(event) = self.notices.pop_front() {
                return Some(event);
            }
            if self.connected_due {
                self.connected_due = false;
                return Some(ConnEvent::Connected);
            }
            // Every pass either returns or takes a stream out of the line.
            while let Some(&raw) = self.attention.front() {
                if let Some(event) = self.stream_event(raw) {
                    return Some(event);
                }
                self.attention.pop_front();
                if let Some(stream) = self.streams.get_mut(&raw) {
                    stream.queued = false;
                }
                self.settle(raw);
            }
        }
        let reason = self.close_due.take()?;
        self.done = true;
        Some(ConnEvent::Closed { reason })
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        // While events about dropped streams wait, their ids must not come
        // back into use.
        if !self.notices.is_empty() || self.local_streams >= self.max_local_streams {
            return Err(StreamError::Limit);
        }
        let dir = match kind {
            StreamKind::Bi => quinn::Dir::Bi,
            StreamKind::Uni => quinn::Dir::Uni,
        };
        let Some(id) = self.inner.streams().open(dir) else {
            return Err(StreamError::Limit);
        };
        let raw = u64::from(id);
        self.streams
            .insert(raw, Stream::new(true, kind == StreamKind::Bi));
        self.local_streams += 1;
        Ok(StreamId(raw))
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
        let raw = stream.0;
        let Some(state) = self.streams.get_mut(&raw) else {
            return Err(StreamError::Unknown);
        };
        match state.recv {
            RecvHalf::None | RecvHalf::Stopped => return Err(StreamError::Unknown),
            RecvHalf::Reset(code) => return Err(StreamError::Reset(code)),
            RecvHalf::Ended => return Ok(Read::End),
            RecvHalf::Finishing => {
                state.recv = RecvHalf::Ended;
                state.charge.shrink(0);
                self.settle(raw);
                return Ok(Read::End);
            }
            RecvHalf::Open => {}
        }
        if buf.is_empty() {
            // Nothing can be handed over. Look again when events are taken.
            state.armed = true;
            state.check_recv = true;
            enqueue(state, &mut self.attention, raw);
            return Ok(Read::Blocked);
        }
        let mut taken = 0;
        loop {
            let (n, old_charged, new_charged, ended) = {
                let Some(state) = self.streams.get_mut(&raw) else {
                    break;
                };
                if state.recv != RecvHalf::Open {
                    break;
                }
                let old_charged = state.buf.charged_bytes();
                let n = state.buf.take(&mut buf[taken..]);
                let new_charged = state.buf.charged_bytes();
                let ended = state.buf.is_ended();
                (n, old_charged, new_charged, ended)
            };
            if n == 0 {
                if let Some(state) = self.streams.get_mut(&raw) {
                    if ended {
                        state.recv = if taken > 0 {
                            RecvHalf::Finishing
                        } else {
                            RecvHalf::Ended
                        };
                        state.charge.shrink(0);
                    } else if taken == 0 {
                        state.armed = true;
                    }
                }
                break;
            }
            taken += n;
            self.inbound_buffered_bytes = self.inbound_buffered_bytes.saturating_sub(n as u64);
            self.inbound_stream_charged = self
                .inbound_stream_charged
                .saturating_sub(old_charged.saturating_sub(new_charged));
            self.shrink_dynamic_charges();
            self.release_credit(n as u64);
            if taken == buf.len() {
                if let Some(state) = self.streams.get_mut(&raw)
                    && state.recv == RecvHalf::Open
                    && state.buf.is_ended()
                {
                    state.recv = RecvHalf::Finishing;
                    state.charge.shrink(0);
                }
                break;
            }
        }
        let Some(state) = self.streams.get(&raw) else {
            return if taken > 0 {
                Ok(Read::Data(taken))
            } else {
                Err(StreamError::Unknown)
            };
        };
        let recv_state = state.recv;
        if taken > 0 {
            if recv_state == RecvHalf::Open
                && state.buf.ready.is_empty()
                && let Some(state) = self.streams.get_mut(&raw)
            {
                state.armed = true;
            }
            return Ok(Read::Data(taken));
        }
        match recv_state {
            RecvHalf::Ended => {
                self.settle(raw);
                Ok(Read::End)
            }
            RecvHalf::Finishing => {
                if let Some(state) = self.streams.get_mut(&raw) {
                    state.recv = RecvHalf::Ended;
                    state.charge.shrink(0);
                }
                self.settle(raw);
                Ok(Read::End)
            }
            RecvHalf::Reset(code) => Err(StreamError::Reset(code)),
            RecvHalf::None | RecvHalf::Stopped => Err(StreamError::Unknown),
            RecvHalf::Open if self.closed => Err(StreamError::Closed),
            RecvHalf::Open => Ok(Read::Blocked),
        }
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        let raw = stream.0;
        let Some(state) = self.streams.get_mut(&raw) else {
            return Err(StreamError::Unknown);
        };
        match state.send {
            SendHalf::None => return Err(StreamError::Unknown),
            SendHalf::Stopped(code) => return Err(StreamError::Stopped(code)),
            SendHalf::Finished | SendHalf::Done | SendHalf::Reset => {
                return Err(StreamError::Finished);
            }
            SendHalf::Open => {}
        }
        let id = quinn_id(raw);
        let mut taken = 0;
        // The protocol library promises a `Writable` only to a writer it
        // turned away, so a short write is followed by one more try.
        while taken < data.len() {
            let chunk = &data[taken..];
            let (to_try, clamped_by_budget) = if let Some(each) = &self.stream_charge {
                let already_covered = DYNAMIC_QUANTUM
                    .saturating_add(self.in_charge.bytes())
                    .saturating_add(self.out_charge.bytes());
                let current_total = self.inbound_dynamic().saturating_add(self.outbound_dynamic);
                let free_already = already_covered.saturating_sub(current_total);
                if chunk.len() <= free_already {
                    (chunk.len(), false)
                } else {
                    let extra_needed = chunk.len() - free_already;
                    let room = each.budget.room();
                    let extra = extra_needed.min(room);
                    if extra == 0 {
                        if free_already == 0 {
                            // Record the refusal once on the shared budget.
                            let _ = self
                                .out_charge
                                .hold(&each.budget, self.out_charge.bytes().saturating_add(1));
                            if let Some(state) = self.streams.get_mut(&raw) {
                                state.waiting = true;
                                state.budget_waiting = true;
                            }
                            self.budget_waiting = true;
                            break;
                        }
                        (free_already, true)
                    } else if self
                        .out_charge
                        .hold(&each.budget, self.out_charge.bytes().saturating_add(extra))
                    {
                        (free_already.saturating_add(extra), extra < extra_needed)
                    } else {
                        if free_already == 0 {
                            if let Some(state) = self.streams.get_mut(&raw) {
                                state.waiting = true;
                                state.budget_waiting = true;
                            }
                            self.budget_waiting = true;
                            break;
                        }
                        (free_already, true)
                    }
                }
            } else {
                (chunk.len(), false)
            };

            match self.inner.send_stream(id).write(&chunk[..to_try]) {
                Ok(n) if n > 0 => {
                    taken += n;
                    if let Some(state) = self.streams.get_mut(&raw) {
                        state.send_unacked = state.send_unacked.saturating_add(n);
                        state.budget_waiting = false;
                    }
                    self.outbound_dynamic = self.outbound_dynamic.saturating_add(n);
                    if n < to_try {
                        self.shrink_dynamic_charges();
                    } else if clamped_by_budget {
                        if let Some(state) = self.streams.get_mut(&raw) {
                            state.waiting = true;
                            state.budget_waiting = true;
                        }
                        self.budget_waiting = true;
                        break;
                    }
                }
                Ok(_) | Err(quinn::WriteError::Blocked) => {
                    self.shrink_dynamic_charges();
                    if let Some(state) = self.streams.get_mut(&raw) {
                        state.waiting = true;
                        state.budget_waiting = false;
                    }
                    break;
                }
                Err(quinn::WriteError::Stopped(code)) => {
                    self.shrink_dynamic_charges();
                    let error = self.stopped_by_call(raw, code);
                    return if taken > 0 { Ok(taken) } else { Err(error) };
                }
                Err(quinn::WriteError::ClosedStream) => {
                    self.shrink_dynamic_charges();
                    let mut released = 0;
                    if let Some(state) = self.streams.get_mut(&raw) {
                        state.send = SendHalf::Reset;
                        state.budget_waiting = false;
                        released = std::mem::take(&mut state.send_unacked);
                    }
                    if released > 0 {
                        self.outbound_dynamic = self.outbound_dynamic.saturating_sub(released);
                        self.shrink_dynamic_charges();
                    }
                    return if taken > 0 {
                        Ok(taken)
                    } else {
                        Err(StreamError::Finished)
                    };
                }
            }
        }
        Ok(taken)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        if self.closed {
            return Err(StreamError::Closed);
        }
        let raw = stream.0;
        let Some(state) = self.streams.get_mut(&raw) else {
            return Err(StreamError::Unknown);
        };
        match state.send {
            SendHalf::None => return Err(StreamError::Unknown),
            SendHalf::Stopped(code) => return Err(StreamError::Stopped(code)),
            SendHalf::Finished | SendHalf::Done | SendHalf::Reset => {
                return Err(StreamError::Finished);
            }
            SendHalf::Open => {}
        }
        match self.inner.send_stream(quinn_id(raw)).finish() {
            Ok(()) => {
                state.send = SendHalf::Finished;
                state.waiting = false;
                state.writable_due = false;
                self.awaiting_ack += 1;
                Ok(())
            }
            Err(quinn::FinishError::Stopped(code)) => Err(self.stopped_by_call(raw, code)),
            Err(quinn::FinishError::ClosedStream) => {
                state.send = SendHalf::Reset;
                Err(StreamError::Finished)
            }
        }
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        if self.closed {
            return;
        }
        let raw = stream.0;
        let Some(state) = self.streams.get_mut(&raw) else {
            return;
        };
        let was = state.send;
        if !matches!(was, SendHalf::Open | SendHalf::Finished) {
            return;
        }
        let _ = self.inner.send_stream(quinn_id(raw)).reset(varint(code));
        state.send = SendHalf::Reset;
        state.waiting = false;
        state.budget_waiting = false;
        state.writable_due = false;
        let released = std::mem::take(&mut state.send_unacked);
        if was == SendHalf::Finished {
            self.awaiting_ack = self.awaiting_ack.saturating_sub(1);
        }
        if released > 0 {
            self.outbound_dynamic = self.outbound_dynamic.saturating_sub(released);
            self.shrink_dynamic_charges();
        }
        self.settle(raw);
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        if self.closed {
            return;
        }
        let raw = stream.0;
        let Some(state) = self.streams.get_mut(&raw) else {
            return;
        };
        let was_open = match state.recv {
            RecvHalf::Open => true,
            // The peer already sent everything; there is nothing to stop.
            RecvHalf::Finishing => false,
            _ => return,
        };
        let old_charged = state.buf.charged_bytes();
        let freed = state.buf.clear();
        state.recv = RecvHalf::Stopped;
        state.check_recv = false;
        let freed_stream = state.charge.bytes() > 0;
        state.charge.shrink(0);
        if freed_stream {
            self.budget_freed = true;
        }
        self.pending_drain.remove(&raw);
        self.inbound_buffered_bytes = self.inbound_buffered_bytes.saturating_sub(freed);
        self.inbound_stream_charged = self.inbound_stream_charged.saturating_sub(old_charged);
        self.shrink_dynamic_charges();
        // Advance shrink debt before `quinn`'s `stop` releases any residual
        // bytes still held inside the protocol library.
        if freed > 0 {
            self.release_credit(freed);
        }
        if was_open {
            let _ = self.inner.recv_stream(quinn_id(raw)).stop(varint(code));
        }
        self.settle(raw);
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.local_close = true;
        self.close_due = Some(CloseReason::Local);
        let reason = &reason[..reason.len().min(MAX_REASON)];
        self.linger = Some(Linger {
            code: varint(code),
            reason: Bytes::copy_from_slice(reason),
            deadline: None,
            quiet: None,
            acks: 0,
        });
    }

    fn verified_name(&self) -> Option<zr_gateway::VerifiedName> {
        if !self.server || !self.connected {
            return None;
        }
        let chain = self.inner.crypto_session().peer_identity()?;
        let chain = chain
            .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
            .ok()?;
        crate::tls::certificate_name(chain.first()?)
    }
}

/// What the endpoint keeps for one connection besides the connection.
struct Entry {
    conn: QuicConn,
    /// The connection's name inside the protocol library.
    ch: quinn::ConnectionHandle,
    /// Whether the protocol library's endpoint still knows the connection.
    in_endpoint: bool,
    /// Whether the caller has been given the handle.
    announced: bool,
    /// Whether the caller has been told the connection is drained.
    drain_told: bool,
    /// Whether it counts as a handshake in progress: a client's connection
    /// that has neither finished its handshake nor ended.
    handshaking: bool,
    /// When the connection next needs `handle_timeout`.
    timer: Option<Nanos>,
    /// What a client's connection is charged, held until it is removed
    /// (see [`QuicEndpoint::set_budget`]).
    #[expect(dead_code, reason = "held only to be given back when the entry goes")]
    charge: Charge,
}

/// A QUIC endpoint: every connection made through one UDP socket, as
/// server, client or both.
///
/// The endpoint does no I/O and keeps no clock. The event loop that owns
/// the socket passes in what it reads and the time, and sends what the
/// endpoint hands out. One round of that loop goes in this order:
///
/// 1. [`handle_datagram`](QuicEndpoint::handle_datagram) for every datagram
///    read from the socket.
/// 2. [`handle_timeout`](QuicEndpoint::handle_timeout) if the time
///    [`next_timeout`](QuicEndpoint::next_timeout) gave has come.
/// 3. [`poll_accept`](QuicEndpoint::poll_accept) until it gives nothing.
///    Each handle is a new connection from a client: make its carrier.
/// 4. [`poll_ready`](QuicEndpoint::poll_ready) until it gives nothing. Each
///    handle is a connection with events: let its carrier take them all
///    from [`conn`](QuicEndpoint::conn). A new connection is among them.
///    Also go to `conn` for every connection the application has something
///    to send on.
/// 5. [`poll_transmit`](QuicEndpoint::poll_transmit) until it gives
///    nothing, sending every datagram it describes.
/// 6. [`poll_drained`](QuicEndpoint::poll_drained) until it gives nothing:
///    drop the carrier and [`remove`](QuicEndpoint::remove) the connection.
/// 7. Sleep until the socket can be read or `next_timeout` comes, whichever
///    is first.
///
/// `next_timeout` is right only after `poll_transmit` has given nothing,
/// because that is where the endpoint takes in what the carriers did.
///
/// Everything has a limit: the number of connections, the streams and
/// buffered bytes of each (see [`QuicConfig`]), and the answers waiting to
/// be sent to strangers. Datagrams that make no sense are dropped.
///
/// Once [`QuicConfig::retry_above`] clients' handshakes are in progress, a
/// new client is sent a Retry, which keeps nothing for it, and is taken in
/// when it comes back with the token from the same address.
///
/// What the protocol library holds for a connection is bounded by its
/// windows and by how many streams the peer may open: data that waits
/// behind a gap is kept as it arrived, and a stream may keep many small
/// pieces of it. Given a budget ([`QuicEndpoint::set_budget`]), the
/// endpoint charges each client's connection and the streams it opens to
/// it, and refuses what the budget has no room for.
pub struct QuicEndpoint {
    inner: quinn::Endpoint,
    config: QuicConfig,
    transport: Arc<quinn::TransportConfig>,
    /// The instant that time zero of the caller's clock stands for.
    base: Instant,
    /// The latest time the caller gave, shared with the protocol library's
    /// token clock.
    clock: Arc<AtomicU64>,
    now: Nanos,
    instant: Instant,
    local: Option<SocketAddr>,
    conns: Slab<Box<Entry>>,
    /// How many connections the endpoint holds at the most for now.
    limit: usize,
    /// How many of them are clients' handshakes in progress.
    handshakes: usize,
    /// The table key for each of the protocol library's connection names.
    by_quinn: Vec<Option<u64>>,
    /// When each connection next needs `handle_timeout`.
    timers: BTreeSet<(Nanos, u64)>,
    /// The connections that may have something to send or to take in.
    dirty: BTreeSet<u64>,
    /// The connection that was last asked for a datagram. The next one in
    /// line follows it, so that they take turns.
    turn: u64,
    /// The connections with events the caller has not been pointed to.
    ready: BTreeSet<u64>,
    /// Incoming connections the caller has not been given yet.
    accepted: BTreeSet<u64>,
    /// Drained connections the caller has not been told about yet.
    drained: BTreeSet<u64>,
    responses: VecDeque<Response>,
    /// Bounded FIFO of recently refused `(orig_dst_cid, peer, at)` Initial
    /// flights so trailing fragments of a refused multi-datagram ClientHello
    /// cannot open a zombie connection if capacity frees immediately after.
    recently_refused: VecDeque<(quinn::ConnectionId, SocketAddr, Nanos)>,
    /// Bounded FIFO of recently retried `(orig_dst_cid, peer, at)` Initial
    /// flights so trailing unvalidated fragments after a Retry are ignored
    /// instead of opening a half-open slot when `handshakes` drops below
    /// `retry_above`.
    recently_retried: VecDeque<(quinn::ConnectionId, SocketAddr, Nanos)>,
    /// Working space for the protocol library, which wants an empty buffer.
    scratch: Vec<u8>,
    /// Working space for `handle_timeout`.
    due: Vec<u64>,
    /// The last client configuration used, in the protocol library's terms.
    client: Option<(Arc<rustls::ClientConfig>, quinn::ClientConfig)>,
    /// What each client's connection and the streams it opens are
    /// charged to, and the code a stream is refused with when there is no
    /// room.
    budget: Option<(Budget, u64)>,
    /// Connections with at least one stream waiting for room in `budget`.
    budget_waiters: BTreeSet<u64>,
}

impl QuicEndpoint {
    /// Makes an endpoint. With `server` it accepts connections; without, it
    /// can only make them.
    ///
    /// The server's application protocols (ALPN) come from the TLS
    /// configuration, which must allow TLS 1.3 and name at least one. Use a
    /// configuration of its own for QUIC, not the one of the TLS links:
    /// build it with [`server_config`](crate::server_config) and early data
    /// on to let [`QuicConfig::zero_rtt`] take effect.
    ///
    /// `seed` drives the protocol library's random choices, so that the
    /// same input gives the same behaviour. TLS, the keys for stateless
    /// resets and address tokens, and the connection IDs draw their own
    /// randomness, so the bytes on the wire still differ from run to run.
    /// The connection IDs are those a member of a [`QuicGroup`] issues, of
    /// a group of one: 48 of their 64 bits are random.
    ///
    /// This is the one place in the crate that reads a clock, once: the
    /// protocol library counts in `Instant`, which cannot be made from a
    /// number. The instant read here stands for time zero, and every later
    /// time is that instant plus the nanoseconds the caller passes in. What
    /// the endpoint does depends only on those.
    pub fn new(
        cfg: QuicConfig,
        server: Option<Arc<rustls::ServerConfig>>,
        seed: [u8; 32],
    ) -> Result<QuicEndpoint, TransportError> {
        QuicEndpoint::build(cfg, server, seed, None)
    }

    /// Makes an endpoint with its seed, stateless-reset key, address-token
    /// key, and connection-ID nonces all drawn from `entropy`.
    pub fn new_with_entropy(
        cfg: QuicConfig,
        server: Option<Arc<rustls::ServerConfig>>,
        entropy: &dyn zr_base::Entropy,
    ) -> Result<QuicEndpoint, TransportError> {
        let mut seed = [0u8; 32];
        entropy
            .fill_bytes(&mut seed)
            .map_err(|err| TransportError::Config(format!("QUIC seed entropy failed: {err}")))?;
        let lone = QuicGroup::with_entropy(1, entropy)?;
        QuicEndpoint::in_group(cfg, server, seed, &lone, 0)
    }

    /// Makes `member` of `group`, drawing its endpoint RNG seed from `entropy`.
    pub fn in_group_with_entropy(
        cfg: QuicConfig,
        server: Option<Arc<rustls::ServerConfig>>,
        entropy: &dyn zr_base::Entropy,
        group: &QuicGroup,
        member: usize,
    ) -> Result<QuicEndpoint, TransportError> {
        let mut seed = [0u8; 32];
        entropy
            .fill_bytes(&mut seed)
            .map_err(|err| TransportError::Config(format!("QUIC seed entropy failed: {err}")))?;
        QuicEndpoint::in_group(cfg, server, seed, group, member)
    }

    /// Makes `member` of `group`: an endpoint as [`new`](QuicEndpoint::new)
    /// makes one, whose connection IDs name it and whose stateless resets
    /// and address tokens are those of the group.
    pub fn in_group(
        cfg: QuicConfig,
        server: Option<Arc<rustls::ServerConfig>>,
        seed: [u8; 32],
        group: &QuicGroup,
        member: usize,
    ) -> Result<QuicEndpoint, TransportError> {
        if member >= group.members() {
            return Err(TransportError::Config(format!(
                "member {member} of a group of {}",
                group.members()
            )));
        }
        QuicEndpoint::build(cfg, server, seed, Some((group, member)))
    }

    fn build(
        cfg: QuicConfig,
        server: Option<Arc<rustls::ServerConfig>>,
        seed: [u8; 32],
        group: Option<(&QuicGroup, usize)>,
    ) -> Result<QuicEndpoint, TransportError> {
        cfg.check()?;
        let transport = Arc::new(cfg.transport());
        let clock = Arc::new(AtomicU64::new(0));
        let token_key = group.map(|(group, _)| group.token_key());
        let server = match server {
            Some(tls) => Some(Arc::new(server_side(
                &cfg, &tls, &transport, &clock, token_key,
            )?)),
            None => None,
        };
        // Alone, the endpoint issues the IDs of a group of one: six random
        // bytes each. The protocol library's own have three, and it draws
        // the ID of a Retry with no look at those in use: with 65,536
        // connections of five IDs each, about two Retries in a hundred
        // would give an ID in use, and the client's answer would go to that
        // connection and be dropped.
        let lone;
        let ids = match group {
            Some(member) => member,
            None => {
                lone = QuicGroup::new(1)?;
                (&lone, 0)
            }
        };
        let endpoint = endpoint_config(seed, Some(ids));
        let inner = quinn::Endpoint::new(Arc::new(endpoint), server, cfg.mtu_discovery, Some(seed));
        let base = Instant::now();
        Ok(QuicEndpoint {
            inner,
            conns: Slab::new(cfg.max_connections),
            limit: cfg.max_connections,
            handshakes: 0,
            config: cfg,
            transport,
            base,
            clock,
            now: 0,
            instant: base,
            local: None,
            by_quinn: Vec::new(),
            timers: BTreeSet::new(),
            dirty: BTreeSet::new(),
            turn: 0,
            ready: BTreeSet::new(),
            accepted: BTreeSet::new(),
            drained: BTreeSet::new(),
            responses: VecDeque::new(),
            recently_refused: VecDeque::new(),
            recently_retried: VecDeque::new(),
            scratch: Vec::new(),
            due: Vec::new(),
            client: None,
            budget: None,
            budget_waiters: BTreeSet::new(),
        })
    }

    /// Tells the endpoint the address its socket is bound to. Connections
    /// made or accepted afterwards report it as [`ConnInfo::local`], with
    /// the address a datagram actually arrived on in place of a wildcard
    /// when the event loop passes that in.
    pub fn set_local_addr(&mut self, addr: SocketAddr) {
        self.local = Some(addr);
    }

    /// How many connections the endpoint holds, handshakes that have not
    /// been handed out yet included.
    pub fn connections(&self) -> usize {
        self.conns.len()
    }

    /// Sets how many connections the endpoint holds at the most from now
    /// on, handshakes included: never more than
    /// [`QuicConfig::max_connections`]. Connections it holds past a lowered
    /// limit stay. Until enough of them are gone, new clients are refused
    /// and `connect` fails.
    ///
    /// This is for an owner that shares one limit between endpoints, or
    /// with connections of other kinds.
    pub fn set_max_connections(&mut self, max: usize) {
        self.limit = max.min(self.config.max_connections);
    }

    /// Has what a client's connection holds count against `budget`, for the
    /// connections clients start from now on.
    ///
    /// Each connection is charged [`QuicConfig::connection_memory`] (which
    /// includes a 16 KiB local dynamic buffer quantum) from the moment it is
    /// taken in until it is gone, and each stream the client opens
    /// [`QuicConfig::stream_memory`] more while data may still arrive on it.
    /// Inbound buffered bytes, gap metadata, and excess handshake `CRYPTO`
    /// frames beyond the 16 KiB quantum are charged as input
    /// ([`Charge::hold_input`]); unacknowledged outbound bytes beyond the
    /// unused portion of that quantum are charged via [`Charge::hold`]. A
    /// client or handshake `CRYPTO` growth the budget has no room for is
    /// refused or closed; a stream with no room is stopped and, if two-way,
    /// reset, with `refuse` (for HTTP/3, `H3_REQUEST_REJECTED`). Each refusal
    /// is counted in [`Budget::refused`]. Connections made with
    /// [`connect`](QuicEndpoint::connect) are not charged.
    pub fn set_budget(&mut self, budget: Budget, refuse: u64) {
        self.budget = Some((budget, refuse));
    }

    /// Takes in one datagram read from the socket.
    ///
    /// `local_ip` is the address it arrived on, if the socket tells, and
    /// `ecn` the congestion notification bits of its IP header, if it tells
    /// those. A datagram that belongs to no connection and starts none is
    /// dropped, or answered with a stateless reset or a refusal that
    /// `poll_transmit` hands out. So is one that would start a connection
    /// while the endpoint is full, and one that is answered with a Retry
    /// instead, and one longer than [`LONGEST_DATAGRAM`].
    ///
    /// QUIC packets that share a datagram are kept in buffers of their
    /// own. A packet after the first with another destination connection
    /// ID is dropped (RFC 9000 section 12.2). The first Initial of a client
    /// is judged on the datagram as it came, which must have 1,200 bytes.
    pub fn handle_datagram(
        &mut self,
        now: Nanos,
        peer: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<u8>,
        data: &[u8],
    ) {
        let instant = self.advance(now);
        if data.is_empty() || data.len() > usize::from(LONGEST_DATAGRAM) {
            return;
        }
        let ecn = ecn.and_then(quinn::EcnCodepoint::from_bits);
        let Some(first) = long_packet(data).filter(|first| first.len < data.len()) else {
            self.take_packets(instant, peer, local_ip, ecn, data);
            return;
        };
        let (head, mut rest) = data.split_at(first.len);
        let taken = self.take_packets(instant, peer, local_ip, ecn, head);
        if !taken && first.initial {
            // Not a packet of a connection the endpoint has: it may start
            // one, if the datagram it came in is long enough.
            self.take_packets(instant, peer, local_ip, ecn, data);
            return;
        }
        let dcid = &head[first.dcid.clone()];
        while !rest.is_empty() {
            let (len, same) = match long_packet(rest) {
                Some(packet) => (packet.len, rest[packet.dcid] == *dcid),
                // A short header runs to the end of the datagram.
                None if rest[0] & LONG_FORM == 0 => {
                    (rest.len(), rest.get(1..=dcid.len()) == Some(dcid))
                }
                None => return,
            };
            let (packet, more) = rest.split_at(len);
            if !same {
                return;
            }
            self.take_packets(instant, peer, local_ip, ecn, packet);
            rest = more;
        }
    }

    /// Hands `data` to the protocol library as one datagram, and acts on
    /// what it makes of it. Returns whether it made anything of it.
    fn take_packets(
        &mut self,
        instant: Instant,
        peer: SocketAddr,
        local_ip: Option<IpAddr>,
        ecn: Option<quinn::EcnCodepoint>,
        data: &[u8],
    ) -> bool {
        self.scratch.clear();
        let event = self.inner.handle(
            instant,
            peer,
            local_ip,
            ecn,
            BytesMut::from(data),
            &mut self.scratch,
        );
        match event {
            None => return false,
            Some(quinn::DatagramEvent::ConnectionEvent(ch, event)) => {
                let Some(key) = self.by_quinn.get(ch.0).copied().flatten() else {
                    return true;
                };
                let Some(entry) = self.conns.get_mut(key) else {
                    return true;
                };
                entry.conn.inner.handle_event(event);
                self.dirty.insert(key);
                self.service(key);
            }
            Some(quinn::DatagramEvent::NewConnection(incoming)) => {
                self.scratch.clear();
                let now = self.now;
                let cid = *incoming.orig_dst_cid();
                let peer = incoming.remote_address();
                if self.was_recently_refused(now, cid, peer) {
                    let refusal = self.inner.refuse(incoming, &mut self.scratch);
                    self.respond(&refusal);
                    return true;
                }
                if incoming.remote_address_validated() {
                    self.remove_recently_retried(now, cid, peer);
                } else if self.was_recently_retried(now, cid, peer) {
                    self.inner.ignore(incoming);
                    return true;
                }
                if self.is_full() {
                    self.note_refused(now, cid, peer);
                    let refusal = self.inner.refuse(incoming, &mut self.scratch);
                    self.respond(&refusal);
                    return true;
                }
                // The Retry is answered from the same address with a token
                // only this endpoint can make, so the client that comes
                // back with it has shown that the address is its own.
                let asks = self
                    .config
                    .retry_above
                    .is_some_and(|most| self.handshakes >= most);
                if asks && !incoming.remote_address_validated() {
                    match self.inner.retry(incoming, &mut self.scratch) {
                        Ok(retry) => {
                            self.note_retried(now, cid, peer);
                            self.respond(&retry);
                        }
                        Err(error) => self.inner.ignore(error.into_incoming()),
                    }
                    return true;
                }
                // What the connection may hold has to fit in the budget
                // before anything is kept for it. A Retry keeps nothing,
                // so a client asked for one is charged when it comes back.
                let mut charge = Charge::new();
                if let Some((budget, _)) = &self.budget
                    && !charge.hold_input(budget, self.config.connection_memory())
                {
                    self.note_refused(now, cid, peer);
                    let refusal = self.inner.refuse(incoming, &mut self.scratch);
                    self.respond(&refusal);
                    return true;
                }
                match self
                    .inner
                    .accept(incoming, instant, &mut self.scratch, None)
                {
                    Ok((ch, conn)) => {
                        self.adopt(ch, conn, None, charge);
                    }
                    Err(error) => {
                        if let Some(response) = error.response {
                            self.respond(&response);
                        }
                    }
                }
            }
            Some(quinn::DatagramEvent::Response(response)) => self.respond(&response),
        }
        true
    }

    /// Starts a connection to a server. The handle is usable at once: the
    /// carrier gets `Connected` when the handshake is through, or `Closed`
    /// if it fails.
    ///
    /// The application protocols (ALPN) come from `client`, which must
    /// allow TLS 1.3 and name at least one. `server_name` is what the
    /// server's certificate is checked against. Passing the same `client`
    /// again lets a later connection resume an earlier one and, if the
    /// server allows, send early data: what the carrier writes before
    /// `Connected` then leaves with the first datagram.
    pub fn connect(
        &mut self,
        now: Nanos,
        client: Arc<rustls::ClientConfig>,
        peer: SocketAddr,
        server_name: &str,
    ) -> Result<QuicHandle, TransportError> {
        let instant = self.advance(now);
        if self.is_full() {
            return Err(TransportError::Limit);
        }
        let config = self.client_side(client)?;
        let (ch, conn) = self
            .inner
            .connect(instant, config, peer, server_name)
            .map_err(|error| match error {
                quinn::ConnectError::InvalidServerName(name) => TransportError::ServerName(name),
                other => TransportError::Connect(other.to_string()),
            })?;
        let key = self
            .adopt(ch, conn, Some(server_name), Charge::new())
            .ok_or(TransportError::Limit)?;
        self.ready.insert(key);
        Ok(QuicHandle(key))
    }

    /// The next connection a client started, if there is one.
    ///
    /// A connection is handed out as soon as the client's first message
    /// says which protocol and server name it wants, before the handshake
    /// is through, so that early data can be read and answered. Its `info`
    /// has both; `Connected` follows. The same handle comes out of
    /// [`poll_ready`](QuicEndpoint::poll_ready) in the same round.
    pub fn poll_accept(&mut self) -> Option<QuicHandle> {
        while let Some(key) = self.accepted.pop_first() {
            let Some(entry) = self.conns.get_mut(key) else {
                continue;
            };
            // One that failed in the meantime is never shown.
            if entry.announced || entry.conn.closed {
                continue;
            }
            entry.announced = true;
            entry.conn.wake = false;
            self.ready.insert(key);
            return Some(QuicHandle(key));
        }
        None
    }

    /// The next connection that has events for its carrier, if there is
    /// one.
    ///
    /// A connection is reported once for all that has happened to it; the
    /// carrier should take events until there are none. It is reported
    /// again only when something new happens.
    pub fn poll_ready(&mut self) -> Option<QuicHandle> {
        while let Some(key) = self.ready.pop_first() {
            if self.conns.contains(key) {
                return Some(QuicHandle(key));
            }
        }
        None
    }

    /// The connection a handle names, if it is still held.
    ///
    /// The endpoint takes in whatever is done to the connection, and sends
    /// what was written, in the next
    /// [`poll_transmit`](QuicEndpoint::poll_transmit).
    pub fn conn(&mut self, h: QuicHandle) -> Option<&mut QuicConn> {
        let entry = self.conns.get_mut(h.0)?;
        if !entry.announced {
            return None;
        }
        self.dirty.insert(h.0);
        Some(&mut entry.conn)
    }

    /// Appends the next datagram to send to `buf` and describes it, or
    /// returns `None` when there is nothing to send now. Call it until it
    /// does.
    ///
    /// Earlier contents of `buf` are left alone, so one buffer can collect
    /// several datagrams. Connections take turns.
    pub fn poll_transmit(&mut self, now: Nanos, buf: &mut Vec<u8>) -> Option<Transmit> {
        let instant = self.advance(now);
        if let Some(response) = self.responses.pop_front() {
            buf.extend_from_slice(&response.data);
            return Some(response.transmit);
        }
        // Every pass either returns or takes a connection off the list.
        while let Some(key) = self.next_dirty() {
            self.turn = key;
            if let Some(transmit) = self.transmit_from(key, instant, buf) {
                return Some(transmit);
            }
            self.dirty.remove(&key);
        }
        None
    }

    /// When [`handle_timeout`](QuicEndpoint::handle_timeout) is next due,
    /// if at all. Ask after
    /// [`poll_transmit`](QuicEndpoint::poll_transmit) has given nothing.
    pub fn next_timeout(&self) -> Option<Nanos> {
        self.timers.first().map(|&(at, _)| at)
    }

    /// Fires the timers that are due at `now`: retransmissions, idle
    /// timeouts, the end of a close. Calling it early does nothing.
    pub fn handle_timeout(&mut self, now: Nanos) {
        let instant = self.advance(now);
        let now = self.now;
        // The list is made first: firing a timer changes the set.
        let mut due = std::mem::take(&mut self.due);
        due.clear();
        due.extend(
            self.timers
                .iter()
                .take_while(|&&(at, _)| at <= now)
                .map(|&(_, key)| key),
        );
        for &key in &due {
            let Some(entry) = self.conns.get_mut(key) else {
                continue;
            };
            entry.conn.on_timeout(instant, now);
            self.dirty.insert(key);
            self.service(key);
        }
        due.clear();
        self.due = due;
    }

    /// Whether a connection is over and nothing more will be sent or
    /// received for it, so that it can be removed. True as well for a
    /// handle the endpoint does not hold.
    ///
    /// A connection that was closed, by either side, stays for a short
    /// while to answer late datagrams; one that timed out is drained at
    /// once.
    pub fn is_drained(&self, h: QuicHandle) -> bool {
        match self.conns.get(h.0) {
            Some(entry) => !entry.announced || entry.conn.inner.is_drained(),
            None => true,
        }
    }

    /// The next connection that has become drained, if there is one. Each
    /// is reported once; [`remove`](QuicEndpoint::remove) it.
    pub fn poll_drained(&mut self) -> Option<QuicHandle> {
        while let Some(key) = self.drained.pop_first() {
            if self.conns.contains(key) {
                return Some(QuicHandle(key));
            }
        }
        None
    }

    /// Drops a connection and frees its place.
    ///
    /// If it is not drained yet, it is closed on the spot: the peer is told
    /// once, with the code the carrier closed with or zero, and bytes not
    /// yet delivered are lost. Datagrams that arrive for it later are
    /// answered with a stateless reset.
    pub fn remove(&mut self, h: QuicHandle) {
        let key = h.0;
        if !self.conns.get(key).is_some_and(|entry| entry.announced) {
            return;
        }
        let Some(mut entry) = self.conns.remove(key) else {
            return;
        };
        if entry.handshaking {
            self.handshakes -= 1;
        }
        if let Some(timer) = entry.timer.take() {
            self.timers.remove(&(timer, key));
        }
        self.dirty.remove(&key);
        self.ready.remove(&key);
        self.accepted.remove(&key);
        self.drained.remove(&key);
        self.budget_waiters.remove(&key);
        let in_endpoint = entry.in_endpoint;
        let ch = entry.ch;
        let instant = self.instant;
        if !in_endpoint {
            drop(entry);
            self.wake_budget_waiters();
            return;
        }
        entry.conn.abort(instant);
        self.scratch.clear();
        if let Some(sent) = entry
            .conn
            .inner
            .poll_transmit(instant, 1, &mut self.scratch)
        {
            self.respond(&sent);
        }
        // The protocol library's endpoint has to hear the rest of what the
        // connection had for it, and that the connection is gone.
        let mut drained = false;
        while !drained {
            let Some(event) = entry.conn.inner.poll_endpoint_events() else {
                break;
            };
            drained = event.is_drained();
            if let Some(reply) = self.inner.handle_event(ch, event) {
                entry.conn.inner.handle_event(reply);
            }
        }
        if !drained {
            self.inner.handle_event(ch, quinn::EndpointEvent::drained());
        }
        self.unmap(ch, key);
        drop(entry);
        self.wake_budget_waiters();
    }

    fn wake_budget_waiters(&mut self) {
        if self.budget_waiters.is_empty() {
            return;
        }
        let Some((budget, _)) = &self.budget else {
            self.budget_waiters.clear();
            return;
        };
        if budget.room() == 0 {
            return;
        }
        let waiters = std::mem::take(&mut self.budget_waiters);
        for key in waiters {
            if let Some(entry) = self.conns.get_mut(key)
                && entry.conn.wake_budget_waiters()
            {
                self.ready.insert(key);
                self.dirty.insert(key);
            }
        }
    }

    /// Whether the endpoint holds as many connections as it may.
    fn is_full(&self) -> bool {
        self.conns.len() >= self.limit || self.conns.is_full()
    }

    fn prune_recently_refused(&mut self, now: Nanos) {
        while let Some(&(_, _, at)) = self.recently_refused.front() {
            if now.saturating_sub(at) >= RECENT_REFUSED_TTL {
                self.recently_refused.pop_front();
            } else {
                break;
            }
        }
    }

    fn was_recently_refused(
        &mut self,
        now: Nanos,
        cid: quinn::ConnectionId,
        peer: SocketAddr,
    ) -> bool {
        self.prune_recently_refused(now);
        self.recently_refused
            .iter()
            .any(|&(c, p, _)| c == cid && p == peer)
    }

    fn note_refused(&mut self, now: Nanos, cid: quinn::ConnectionId, peer: SocketAddr) {
        self.prune_recently_refused(now);
        if self
            .recently_refused
            .iter()
            .any(|&(c, p, _)| c == cid && p == peer)
        {
            return;
        }
        if self.recently_refused.len() == MAX_RECENT_REFUSED {
            self.recently_refused.pop_front();
        }
        self.recently_refused.push_back((cid, peer, now));
    }

    fn prune_recently_retried(&mut self, now: Nanos) {
        while let Some(&(_, _, at)) = self.recently_retried.front() {
            if now.saturating_sub(at) >= RECENT_RETRIED_TTL {
                self.recently_retried.pop_front();
            } else {
                break;
            }
        }
    }

    fn was_recently_retried(
        &mut self,
        now: Nanos,
        cid: quinn::ConnectionId,
        peer: SocketAddr,
    ) -> bool {
        self.prune_recently_retried(now);
        self.recently_retried
            .iter()
            .any(|&(c, p, _)| c == cid && p == peer)
    }

    fn remove_recently_retried(&mut self, now: Nanos, cid: quinn::ConnectionId, peer: SocketAddr) {
        self.prune_recently_retried(now);
        if let Some(idx) = self
            .recently_retried
            .iter()
            .position(|&(c, p, _)| c == cid && p == peer)
        {
            self.recently_retried.remove(idx);
        }
    }

    fn note_retried(&mut self, now: Nanos, cid: quinn::ConnectionId, peer: SocketAddr) {
        self.prune_recently_retried(now);
        if self
            .recently_retried
            .iter()
            .any(|&(c, p, _)| c == cid && p == peer)
        {
            return;
        }
        if self.recently_retried.len() == MAX_RECENT_RETRIED {
            self.recently_retried.pop_front();
        }
        self.recently_retried.push_back((cid, peer, now));
    }

    /// Follows the caller's clock, which may not go back, and returns the
    /// instant that stands for the time now.
    fn advance(&mut self, now: Nanos) -> Instant {
        let now = now.min(MAX_NANOS);
        if now > self.now
            && let Some(instant) = self.base.checked_add(Duration::from_nanos(now))
        {
            self.now = now;
            self.instant = instant;
            self.clock.store(now, Ordering::Relaxed);
        }
        self.instant
    }

    /// The client configuration in the protocol library's terms. It is
    /// built and checked once for each configuration passed in.
    fn client_side(
        &mut self,
        client: Arc<rustls::ClientConfig>,
    ) -> Result<quinn::ClientConfig, TransportError> {
        if let Some((known, config)) = &self.client
            && Arc::ptr_eq(known, &client)
        {
            return Ok(config.clone());
        }
        let unusable = |why: String| TransportError::Config(why);
        if crate::tls::is_resume_only(client.crypto_provider()) {
            // A QUIC connection cannot be stopped from completing a full
            // handshake on it, which would have no post-quantum protection.
            return Err(unusable(
                "a fast-resume configuration is for TLS over TCP; give QUIC the initial one"
                    .to_string(),
            ));
        }
        if client.alpn_protocols.is_empty() {
            return Err(unusable(
                "QUIC needs at least one application protocol".to_string(),
            ));
        }
        // The protocol library takes it for granted that TLS can start a
        // QUIC session, so that is tried here first, on a copy that leaves
        // the stored sessions alone.
        let mut trial = (*client).clone();
        trial.resumption = rustls::client::Resumption::disabled();
        let name = rustls::pki_types::ServerName::try_from("localhost")
            .map_err(|error| unusable(error.to_string()))?;
        rustls::quic::ClientConnection::new(
            Arc::new(trial),
            rustls::quic::Version::V1,
            name,
            Vec::new(),
        )
        .map_err(|error| unusable(error.to_string()))?;
        let crypto = QuicClientConfig::try_from(client.clone())
            .map_err(|error| unusable(error.to_string()))?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(self.transport.clone());
        self.client = Some((client, config.clone()));
        Ok(config)
    }

    /// Takes a new connection into the table. Returns its key, or `None` if
    /// there was no room.
    fn adopt(
        &mut self,
        ch: quinn::ConnectionHandle,
        conn: quinn::Connection,
        server_name: Option<&str>,
        charge: Charge,
    ) -> Option<u64> {
        let server = server_name.is_none();
        let peer = conn.remote_address();
        let wildcard = match peer {
            SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let local = local_addr(self.local, conn.local_ip(), wildcard);
        let name = server_name.unwrap_or_default().to_string();
        let config = &self.config;
        let stream_charge = match &self.budget {
            Some((budget, refuse)) if server => Some(StreamCharge {
                budget: budget.clone(),
                bytes: config.stream_memory(),
                refuse: *refuse,
            }),
            _ => None,
        };
        let made = self.conns.insert_with(|key| {
            let info = ConnInfo {
                id: key,
                peer,
                local,
                transport: Transport::Quic,
                alpn: Bytes::new(),
                server_name: name,
                verified_name: None,
                client_certificate: false,
            };
            let mut conn = QuicConn::new(conn, info, server, config);
            conn.stream_charge = stream_charge;
            Box::new(Entry {
                conn,
                ch,
                in_endpoint: true,
                announced: !server,
                drain_told: false,
                handshaking: server,
                timer: None,
                charge,
            })
        });
        let Some(key) = made else {
            self.inner.handle_event(ch, quinn::EndpointEvent::drained());
            return None;
        };
        if server {
            self.handshakes += 1;
        }
        if self.by_quinn.len() <= ch.0 {
            self.by_quinn.resize(ch.0 + 1, None);
        }
        self.by_quinn[ch.0] = Some(key);
        self.dirty.insert(key);
        self.service(key);
        Some(key)
    }

    /// Forgets which connection one of the protocol library's names stood
    /// for. The library gives the name to a later connection.
    fn unmap(&mut self, ch: quinn::ConnectionHandle, key: u64) {
        if let Some(slot) = self.by_quinn.get_mut(ch.0)
            && *slot == Some(key)
        {
            *slot = None;
        }
    }

    /// Queues a datagram that belongs to no connection. Its bytes are in
    /// the working space.
    fn respond(&mut self, sent: &quinn::Transmit) {
        if self.responses.len() >= MAX_RESPONSES {
            return;
        }
        let len = sent.size.min(self.scratch.len());
        let transmit = Transmit {
            len,
            ..Transmit::from_quinn(sent)
        };
        self.responses.push_back(Response {
            transmit,
            data: self.scratch[..len].to_vec(),
        });
    }

    /// The connection whose turn it is to send.
    fn next_dirty(&self) -> Option<u64> {
        let after = (Bound::Excluded(self.turn), Bound::Unbounded);
        self.dirty
            .range(after)
            .next()
            .or_else(|| self.dirty.first())
            .copied()
    }

    /// Asks one connection for a datagram.
    fn transmit_from(&mut self, key: u64, instant: Instant, buf: &mut Vec<u8>) -> Option<Transmit> {
        let mut tries = 0;
        loop {
            let sent = self.poll_conn(key, instant, buf);
            let stirred = self.service(key);
            if sent.is_some() {
                return sent;
            }
            let entry = self.conns.get_mut(key)?;
            if entry.conn.linger_over() {
                // Everything the carrier finished has arrived and nothing
                // is left to send: now the close goes out. This happens
                // once for a connection.
                entry.conn.close_now(instant);
                continue;
            }
            // Acting on an event may have made a packet.
            tries += 1;
            if !stirred || tries == TRANSMIT_TRIES {
                return None;
            }
        }
    }

    /// Asks the protocol library for one connection's next datagram and
    /// appends it to `buf`.
    fn poll_conn(&mut self, key: u64, instant: Instant, buf: &mut Vec<u8>) -> Option<Transmit> {
        let entry = self.conns.get_mut(key)?;
        let segments = self.config.max_segments;
        if buf.is_empty() {
            let Some(sent) = entry.conn.inner.poll_transmit(instant, segments, buf) else {
                buf.clear();
                return None;
            };
            buf.truncate(sent.size);
            return Some(Transmit {
                len: buf.len(),
                ..Transmit::from_quinn(&sent)
            });
        }
        self.scratch.clear();
        let sent = entry
            .conn
            .inner
            .poll_transmit(instant, segments, &mut self.scratch)?;
        let len = sent.size.min(self.scratch.len());
        buf.extend_from_slice(&self.scratch[..len]);
        Some(Transmit {
            len,
            ..Transmit::from_quinn(&sent)
        })
    }

    /// Brings the endpoint up to date with one connection: passes on what
    /// the connection and the protocol library's endpoint have for each
    /// other, takes in the connection's events, sets its timer, and puts it
    /// on the lists the caller reads. Returns whether the connection had
    /// events.
    fn service(&mut self, key: u64) -> bool {
        let Some(entry) = self.conns.get_mut(key) else {
            return false;
        };
        let entry = &mut **entry;
        let old_held = entry.conn.in_charge.bytes() + entry.conn.out_charge.bytes();
        let stirred = entry.conn.absorb(self.instant);
        let new_held = entry.conn.in_charge.bytes() + entry.conn.out_charge.bytes();
        let freed_budget = std::mem::take(&mut entry.conn.budget_freed) || new_held < old_held;
        if entry.conn.budget_waiting {
            self.budget_waiters.insert(key);
        } else {
            self.budget_waiters.remove(&key);
        }
        // Nothing in the loop adds to the events it takes, so it ends.
        while entry.in_endpoint {
            let Some(event) = entry.conn.inner.poll_endpoint_events() else {
                break;
            };
            entry.in_endpoint = !event.is_drained();
            if let Some(reply) = self.inner.handle_event(entry.ch, event) {
                entry.conn.inner.handle_event(reply);
            }
        }
        let drained = entry.conn.inner.is_drained();
        if entry.handshaking && (entry.conn.connected || entry.conn.closed || drained) {
            entry.handshaking = false;
            self.handshakes -= 1;
        }
        if drained && entry.in_endpoint {
            entry.in_endpoint = false;
            self.inner
                .handle_event(entry.ch, quinn::EndpointEvent::drained());
        }
        if !entry.in_endpoint
            && let Some(slot) = self.by_quinn.get_mut(entry.ch.0)
            && *slot == Some(key)
        {
            *slot = None;
        }
        let timer = if drained {
            None
        } else {
            entry.conn.deadline(self.base, self.now)
        };
        if timer != entry.timer {
            if let Some(old) = entry.timer {
                self.timers.remove(&(old, key));
            }
            if let Some(new) = timer {
                self.timers.insert((new, key));
            }
            entry.timer = timer;
        }
        if entry.announced {
            if entry.conn.take_wake() {
                self.ready.insert(key);
            }
            if drained && !entry.drain_told {
                entry.drain_told = true;
                self.drained.insert(key);
            }
        } else if drained {
            // It ended before anybody was told about it.
            self.conns.remove(key);
            self.dirty.remove(&key);
            self.accepted.remove(&key);
            self.budget_waiters.remove(&key);
            self.wake_budget_waiters();
        } else if entry.conn.acceptable() {
            self.accepted.insert(key);
        }
        if freed_budget {
            self.wake_budget_waiters();
        }
        stirred
    }
}

impl fmt::Debug for QuicEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("QuicEndpoint")
            .field("connections", &self.conns.len())
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

/// The address a connection reports as its local one: the socket's port,
/// and the address a datagram arrived on if that is known, else the
/// socket's address, else a wildcard.
fn local_addr(
    socket: Option<SocketAddr>,
    arrived_on: Option<IpAddr>,
    wildcard: IpAddr,
) -> SocketAddr {
    let port = socket.map_or(0, |addr| addr.port());
    let ip = arrived_on
        .or(socket.map(|addr| addr.ip()))
        .unwrap_or(wildcard);
    SocketAddr::new(ip, port)
}

/// The server side of the endpoint in the protocol library's terms.
fn server_side(
    cfg: &QuicConfig,
    tls: &rustls::ServerConfig,
    transport: &Arc<quinn::TransportConfig>,
    clock: &Arc<AtomicU64>,
    token_key: Option<Arc<aws_lc_rs::hkdf::Prk>>,
) -> Result<quinn::ServerConfig, TransportError> {
    let unusable = |why: String| TransportError::Config(why);
    if tls.alpn_protocols.is_empty() {
        return Err(unusable(
            "QUIC needs at least one application protocol".to_string(),
        ));
    }
    let mut tls = tls.clone();
    // QUIC knows early data only as allowed without limit or not at all;
    // flow control bounds it.
    tls.max_early_data_size = if cfg.zero_rtt && tls.max_early_data_size > 0 {
        u32::MAX
    } else {
        0
    };
    let tls = Arc::new(tls);
    // The protocol library takes it for granted that TLS can start a QUIC
    // session, so that is tried here first.
    rustls::quic::ServerConnection::new(tls.clone(), rustls::quic::Version::V1, Vec::new())
        .map_err(|error| unusable(error.to_string()))?;
    let crypto = QuicServerConfig::try_from(tls).map_err(|error| unusable(error.to_string()))?;
    let mut server = match token_key {
        Some(key) => quinn::ServerConfig::new(Arc::new(crypto), key),
        None => quinn::ServerConfig::with_crypto(Arc::new(crypto)),
    };
    server.transport_config(transport.clone());
    server.time_source(Arc::new(InjectedClock(clock.clone())));
    Ok(server)
}

/// The protocol library's settings for an endpoint: its seed, the longest
/// datagram it takes and, in a group, the group's reset key and connection
/// IDs. A lone endpoint passes a group of one of its own.
fn endpoint_config(seed: [u8; 32], group: Option<(&QuicGroup, usize)>) -> quinn::EndpointConfig {
    let mut endpoint = match group {
        Some((group, _)) => quinn::EndpointConfig::new(group.reset_key()),
        None => quinn::EndpointConfig::default(),
    };
    endpoint.rng_seed(Some(seed));
    endpoint
        .max_udp_payload_size(LONGEST_DATAGRAM)
        .expect("RFC 9000 allows payloads from 1,200 to 65,527 bytes");
    if let Some((group, member)) = group {
        let group = group.clone();
        endpoint.cid_generator(move || Box::new(group.ids(member)));
    }
    endpoint
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A long header packet of `kind` with `body` bytes after its length.
    fn long(kind: u8, version: u32, token: &[u8], body: usize) -> Vec<u8> {
        let mut out = vec![0xc0 | (kind << 4)];
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&[4, 1, 2, 3, 4, 2, 9, 9]);
        if kind == 0 {
            out.push(token.len() as u8);
            out.extend_from_slice(token);
        }
        out.extend_from_slice(&(0x4000 | body as u16).to_be_bytes());
        out.resize(out.len() + body, 7);
        out
    }

    #[test]
    fn packets_that_share_a_datagram_are_found_where_their_headers_say() {
        // An Initial with a token, then a 0-RTT packet, then a Handshake
        // packet, then a short header packet.
        let initial = long(0, 1, &[5; 3], 30);
        let early = long(1, 1, &[], 20);
        let handshake = long(2, 0xff00_001d, &[], 1);
        let mut datagram = [&initial[..], &early, &handshake, &[0x40, 1, 2, 3, 4, 0]].concat();
        let first = long_packet(&datagram).unwrap();
        assert_eq!(
            first,
            LongPacket {
                len: initial.len(),
                dcid: 6..10,
                initial: true
            }
        );
        let rest = &datagram[first.len..];
        let second = long_packet(rest).unwrap();
        assert_eq!((second.len, second.initial), (early.len(), false));
        assert_eq!(rest[second.dcid], [1, 2, 3, 4]);
        let rest = &rest[second.len..];
        assert_eq!(long_packet(rest).unwrap().len, handshake.len());
        // A short header runs to the end of the datagram.
        assert_eq!(long_packet(&rest[handshake.len()..]), None);

        // A length past the end of the datagram, a version the library
        // does not speak and a Retry are left whole.
        datagram.truncate(initial.len() - 1);
        assert_eq!(long_packet(&datagram), None);
        assert_eq!(long_packet(&long(0, 2, &[], 30)), None);
        assert_eq!(long_packet(&long(3, 1, &[], 30)), None);
        assert_eq!(long_packet(&[0xc0, 0, 0, 0, 1, 21]), None);

        // Every version the library speaks is read.
        for &version in quinn::DEFAULT_SUPPORTED_VERSIONS {
            let packet = long(1, version, &[], 20);
            assert_eq!(long_packet(&packet).map(|p| p.len), Some(packet.len()));
        }
    }

    #[test]
    fn peers_are_told_to_send_no_datagram_longer_than_a_group_passes_on() {
        let group = QuicGroup::new(2).unwrap();
        for group in [None, Some((&group, 1))] {
            let endpoint = endpoint_config([0; 32], group);
            assert_eq!(
                endpoint.get_max_udp_payload_size(),
                u64::from(LONGEST_DATAGRAM)
            );
        }
    }

    #[test]
    fn the_default_settings_are_usable() {
        let cfg = QuicConfig::default();
        assert_eq!(cfg.check(), Ok(()));
        assert_eq!(cfg.max_bidi_streams, 128);
        assert_eq!(cfg.retry_above, Some(1024));
        assert!(cfg.max_uni_streams >= 3);
        assert!(cfg.stream_receive_window >= 1024);
        assert!(QuicEndpoint::new(cfg, None, [0; 32]).is_ok());
    }

    #[test]
    fn settings_that_cannot_work_are_refused() {
        let broken = [
            QuicConfig {
                max_connections: 0,
                ..QuicConfig::default()
            },
            QuicConfig {
                max_segments: 0,
                ..QuicConfig::default()
            },
            QuicConfig {
                stream_receive_window: 0,
                ..QuicConfig::default()
            },
            QuicConfig {
                receive_window: 0,
                ..QuicConfig::default()
            },
            QuicConfig {
                send_window: 0,
                ..QuicConfig::default()
            },
            QuicConfig {
                max_bidi_streams: MAX_PEER_STREAMS + 1,
                ..QuicConfig::default()
            },
            QuicConfig {
                max_uni_streams: u64::MAX,
                ..QuicConfig::default()
            },
        ];
        for cfg in broken {
            assert!(
                matches!(cfg.check(), Err(TransportError::Config(_))),
                "{cfg:?}"
            );
            assert!(matches!(
                QuicEndpoint::new(cfg, None, [0; 32]),
                Err(TransportError::Config(_))
            ));
        }
        // Limits of zero streams and no timeout are choices, not mistakes.
        let bare = QuicConfig {
            max_bidi_streams: 0,
            max_uni_streams: 0,
            idle_timeout: None,
            max_local_streams: 0,
            close_linger: 0,
            close_linger_idle: 0,
            ..QuicConfig::default()
        };
        assert_eq!(bare.check(), Ok(()));
        assert!(QuicEndpoint::new(bare, None, [0; 32]).is_ok());
    }

    #[test]
    fn an_idle_timeout_is_rounded_up_to_milliseconds() {
        assert_eq!(idle_millis(0), 1);
        assert_eq!(idle_millis(1), 1);
        assert_eq!(idle_millis(1_000_000), 1);
        assert_eq!(idle_millis(1_000_001), 2);
        assert_eq!(idle_millis(30 * SECOND), 30_000);
        assert_eq!(idle_millis(u64::MAX), u64::MAX / 1_000_000 + 1);
        // The largest still fits what QUIC can carry.
        assert_eq!(
            varint(idle_millis(u64::MAX)).into_inner(),
            idle_millis(u64::MAX)
        );
    }

    #[test]
    fn numbers_too_large_for_the_wire_become_the_largest() {
        assert_eq!(varint(0).into_inner(), 0);
        assert_eq!(varint(MAX_VARINT).into_inner(), MAX_VARINT);
        assert_eq!(varint(MAX_VARINT + 1).into_inner(), MAX_VARINT);
        assert_eq!(varint(u64::MAX).into_inner(), MAX_VARINT);
        assert_eq!(u64::from(quinn_id(u64::MAX)), MAX_VARINT);
        assert_eq!(u64::from(quinn_id(7)), 7);
    }

    #[test]
    fn the_room_for_peer_streams_follows_the_limits() {
        let cfg = QuicConfig::default();
        assert_eq!(cfg.max_remote_streams(), 2 * (128 + 100));
        let none = QuicConfig {
            max_bidi_streams: 0,
            max_uni_streams: 0,
            ..cfg
        };
        assert_eq!(none.max_remote_streams(), 16);
    }

    #[test]
    fn the_earlier_of_two_times_wins() {
        assert_eq!(earlier(None, None), None);
        assert_eq!(earlier(Some(5), None), Some(5));
        assert_eq!(earlier(None, Some(7)), Some(7));
        assert_eq!(earlier(Some(9), Some(7)), Some(7));
        let base = Instant::now();
        assert_eq!(nanos_between(base, base), 0);
        assert_eq!(nanos_between(base, base + Duration::from_nanos(1234)), 1234);
        assert_eq!(nanos_between(base + Duration::from_nanos(5), base), 0);
    }

    #[test]
    fn the_end_of_a_connection_is_told_as_it_happened() {
        let by_app = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
            error_code: varint(0x100),
            reason: Bytes::from_static(b"bye"),
        });
        assert_eq!(
            close_reason(by_app),
            CloseReason::Peer {
                code: 0x100,
                reason: Bytes::from_static(b"bye")
            }
        );
        let clean = quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::NO_ERROR,
            frame_type: None,
            reason: Bytes::new(),
        });
        assert_eq!(
            close_reason(clean),
            CloseReason::Peer {
                code: 0,
                reason: Bytes::new()
            }
        );
        let broken = quinn::ConnectionError::ConnectionClosed(quinn::ConnectionClose {
            error_code: quinn::TransportErrorCode::PROTOCOL_VIOLATION,
            frame_type: None,
            reason: Bytes::from_static(b"no"),
        });
        assert!(matches!(close_reason(broken), CloseReason::Failed(_)));
        assert_eq!(
            close_reason(quinn::ConnectionError::TimedOut),
            CloseReason::TimedOut
        );
        assert_eq!(
            close_reason(quinn::ConnectionError::LocallyClosed),
            CloseReason::Local
        );
        assert_eq!(
            close_reason(quinn::ConnectionError::Reset),
            CloseReason::Failed("reset by peer".to_string())
        );
    }

    #[test]
    fn the_local_address_is_the_best_one_known() {
        let wildcard = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let socket: SocketAddr = "0.0.0.0:4433".parse().unwrap();
        let arrived: IpAddr = "192.0.2.7".parse().unwrap();
        assert_eq!(
            local_addr(None, None, wildcard),
            "0.0.0.0:0".parse().unwrap()
        );
        assert_eq!(local_addr(Some(socket), None, wildcard), socket);
        assert_eq!(
            local_addr(Some(socket), Some(arrived), wildcard),
            "192.0.2.7:4433".parse().unwrap()
        );
        assert_eq!(
            local_addr(None, Some(arrived), wildcard),
            "192.0.2.7:0".parse().unwrap()
        );
    }

    #[test]
    fn a_stream_is_forgotten_only_when_both_halves_are_over_and_told() {
        let mut stream = Stream::new(true, true);
        assert_eq!((stream.recv, stream.send), (RecvHalf::Open, SendHalf::Open));
        assert!(!stream.opened && !stream.over());
        stream.send = SendHalf::Finished;
        stream.recv = RecvHalf::Ended;
        assert!(!stream.over(), "the peer has not acknowledged the end yet");
        stream.send = SendHalf::Done;
        assert!(stream.over());
        stream.stopped_due = true;
        assert!(!stream.over(), "an event is owed");

        let one_way_out = Stream::new(true, false);
        assert_eq!(
            (one_way_out.recv, one_way_out.send),
            (RecvHalf::None, SendHalf::Open)
        );
        let one_way_in = Stream::new(false, false);
        assert_eq!(
            (one_way_in.recv, one_way_in.send),
            (RecvHalf::Open, SendHalf::None)
        );
        assert!(one_way_in.opened && one_way_in.check_recv);

        let mut reading = Stream::new(false, false);
        reading.opened = false;
        reading.recv = RecvHalf::Finishing;
        assert!(!reading.over(), "the reader has not been told the end yet");
        reading.recv = RecvHalf::Reset(3);
        assert!(reading.over());
    }

    #[test]
    fn a_stream_waits_in_line_once() {
        let mut stream = Stream::new(false, true);
        let mut line = VecDeque::new();
        enqueue(&mut stream, &mut line, 4);
        enqueue(&mut stream, &mut line, 4);
        assert_eq!(line, [4]);
    }

    #[test]
    fn the_clock_never_goes_back_and_never_overflows() {
        let mut endpoint = QuicEndpoint::new(QuicConfig::default(), None, [1; 32]).unwrap();
        let start = endpoint.advance(0);
        let later = endpoint.advance(5 * SECOND);
        assert_eq!(later.duration_since(start), Duration::from_secs(5));
        assert_eq!(endpoint.advance(SECOND), later);
        assert_eq!(endpoint.now, 5 * SECOND);
        let last = endpoint.advance(u64::MAX);
        assert!(last >= later);
        assert!(endpoint.now <= MAX_NANOS);
        assert_eq!(endpoint.clock.load(Ordering::Relaxed), endpoint.now);
        assert_eq!(endpoint.next_timeout(), None);
        endpoint.handle_timeout(u64::MAX);
        assert_eq!(endpoint.poll_transmit(u64::MAX, &mut Vec::new()), None);
    }

    #[test]
    fn stream_recv_buf_coalesces_forward_reverse_and_overlapping_segments() {
        let mut buf = StreamRecvBuf::default();
        // Forward contiguous out-of-order bytes coalesce into one segment.
        for off in 1..=100u64 {
            buf.insert(off, &[off as u8]);
        }
        assert_eq!(buf.gaps.len(), 1);
        assert_eq!(buf.unique_bytes, 100);
        assert_eq!(buf.buffered_span(), 101);
        assert!(buf.ready.is_empty());

        // Reverse contiguous out-of-order bytes coalesce into one segment.
        for off in (102..=200u64).rev() {
            buf.insert(off, &[off as u8]);
        }
        assert_eq!(buf.gaps.len(), 2);
        assert_eq!(buf.unique_bytes, 199);

        // Duplicate overlap leaves counts unchanged.
        buf.insert(50, &[50; 20]);
        assert_eq!(buf.gaps.len(), 2);
        assert_eq!(buf.unique_bytes, 199);

        // Bridge the gap at 101 and fill byte 0 -> everything becomes ready.
        buf.insert(101, &[101]);
        assert_eq!(buf.gaps.len(), 1);
        buf.insert(0, &[0]);
        assert!(buf.gaps.is_empty());
        assert_eq!(buf.unique_bytes, 201);
        assert_eq!(buf.ready.len(), 201);
        assert_eq!(buf.gap_charged_bytes, 0);

        let mut out = vec![0u8; 201];
        assert_eq!(buf.take(&mut out), 201);
        for (i, &byte) in out.iter().enumerate() {
            assert_eq!(byte, i as u8);
        }
        assert_eq!(buf.unique_bytes, 0);
        assert_eq!(buf.charged_bytes(), 0);
    }

    #[test]
    fn stream_recv_buf_tracks_stride_two_gaps_and_clear() {
        let mut buf = StreamRecvBuf::default();
        for k in 0..10u64 {
            buf.insert(2 * k + 1, &[k as u8]);
        }
        assert_eq!(buf.gaps.len(), 10);
        assert_eq!(buf.unique_bytes, 10);
        assert_eq!(buf.buffered_span(), 20);
        assert!(buf.charged_bytes() >= 10 * (1 + GAP_ENTRY_OVERHEAD));
        assert_eq!(buf.clear(), 10);
        assert_eq!(buf.gaps.len(), 0);
        assert_eq!(buf.charged_bytes(), 0);
        assert_eq!(buf.unique_bytes, 0);
    }
}
