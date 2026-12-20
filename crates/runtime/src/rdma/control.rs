//! Node-level control frames (kind 5), connection-binding probe payloads, and
//! peer message traffic-lane classification for RDMA sessions.
//!
//! Every control frame travels over the existing peer TCP link framed as a
//! node-level frame: a 4-byte little-endian length with bit 31 set
//! ([`NODE_FRAME`]), followed by a 6-byte node header ([`NODE_HEAD`]: kind `5`,
//! kind version `1`, and the CRC-32C of the body), followed by the body whose
//! first byte selects the sub-kind (`1`..=`7`). Unknown sub-kinds decode to
//! [`Decoded::UnknownSubKind`] so callers skip and count them cleanly.
//!
//! Every frame is safe to lose and safe to repeat.

use core::fmt;

use zr_base::crc32c;
use zr_io::rdma::frame::{Lane, MIN_MESSAGE_LEN};
use zr_io::rdma::verbs::{LinkLayer, mtu_bytes};

/// Bit 31 of a TCP wire frame length word, marking a node-level frame.
pub const NODE_FRAME: u32 = 1 << 31;

/// Node-level frame kind reserved for RDMA transport control frames.
pub const KIND_RDMA: u8 = 5;

/// Current version of node-level frame kind 5.
pub const KIND_VERSION: u8 = 1;

/// Fixed bytes in a node-level frame header before the body: kind (1),
/// version (1), and CRC-32C (4).
pub const NODE_HEAD: usize = 6;

/// Sub-kind byte for [`ControlFrame::Offer`].
pub const SUB_OFFER: u8 = 1;
/// Sub-kind byte for [`ControlFrame::Accept`].
pub const SUB_ACCEPT: u8 = 2;
/// Sub-kind byte for [`ControlFrame::No`].
pub const SUB_NO: u8 = 3;
/// Sub-kind byte for [`ControlFrame::Switch`].
pub const SUB_SWITCH: u8 = 4;
/// Sub-kind byte for [`ControlFrame::Down`].
pub const SUB_DOWN: u8 = 5;
/// Sub-kind byte for [`ControlFrame::Ping`].
pub const SUB_PING: u8 = 6;
/// Sub-kind byte for [`ControlFrame::Pong`].
pub const SUB_PONG: u8 = 7;

/// Bit mask for the 24-bit starting packet sequence number.
pub const PSN_MASK: u32 = 0x00FF_FFFF;

/// Length of an `Offer` body (including its sub-kind byte), in bytes.
pub const OFFER_BODY_LEN: usize = 71;
/// Length of an `Accept` body (including its sub-kind byte), in bytes.
pub const ACCEPT_BODY_LEN: usize = 70;
/// Length of a `No` body (including its sub-kind byte), in bytes.
pub const NO_BODY_LEN: usize = 10;
/// Length of a `Switch` body (including its sub-kind byte), in bytes.
pub const SWITCH_BODY_LEN: usize = 10;
/// Length of a `Down` body (including its sub-kind byte), in bytes.
pub const DOWN_BODY_LEN: usize = 34;
/// Fixed prefix length of a `Ping` body (including its sub-kind byte), in bytes.
pub const PING_FIXED_LEN: usize = 14;
/// Fixed prefix length of a `Pong` body (including its sub-kind byte), in bytes.
pub const PONG_FIXED_LEN: usize = 13;

/// Maximum trailing padding bytes carried inside a `Ping` or `Pong` frame.
pub const MAX_PING_PAYLOAD: usize = 256;

/// Flag bit 0 in `Down`: the sender does not know the named session (for
/// example after a restart), so the peer must drop its resend lists without
/// resending.
pub const DOWN_FLAG_UNKNOWN: u8 = 1 << 0;

/// Length of the fixed connection-binding probe payload carried inside
/// `Kind::Probe` and `Kind::ProbeAnswer` fragments, in bytes.
pub const PROBE_PAYLOAD_LEN: usize = 44;

/// Byte offset of the 4-byte little-endian partition identifier inside every
/// peer partition message header (after the 1-byte tag and 8-byte cluster id).
pub const PARTITION_AT: usize = 9;

/// Sealing requirement or capability declared by a node during session setup.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Sealing {
    /// Sealing is mandatory (TLS link without a trusted fabric).
    Required = 0,
    /// Sealing is supported if the peer requires it (TLS link on a trusted
    /// fabric with an active key source).
    Able = 1,
    /// Sealing is unavailable (plain link, or link security without keys).
    Unable = 2,
}

impl Sealing {
    /// Decodes a wire sealing byte.
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Required),
            1 => Some(Self::Able),
            2 => Some(Self::Unable),
            _ => None,
        }
    }

    /// Encodes as a wire byte.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Negotiates whether the session is sealed given both sides' declarations.
    ///
    /// A session is sealed whenever either side declares [`Sealing::Required`].
    /// Pairing [`Sealing::Required`] with [`Sealing::Unable`] is refused with
    /// [`NoReason::CannotSeal`].
    #[inline]
    pub const fn negotiate(ours: Self, theirs: Self) -> Result<bool, NoReason> {
        match (ours, theirs) {
            (Self::Required, Self::Unable) | (Self::Unable, Self::Required) => {
                Err(NoReason::CannotSeal)
            }
            (Self::Required, _) | (_, Self::Required) => Ok(true),
            (Self::Able | Self::Unable, Self::Able | Self::Unable) => Ok(false),
        }
    }
}

/// Queue pair number and 24-bit starting packet sequence number for one lane.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct LaneEndpoint {
    /// Remote queue pair number.
    pub qp_num: u32,
    /// Starting packet sequence number (low 24 bits).
    pub psn: u32,
}

/// Why a peer refused an RDMA session in [`ControlFrame::No`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NoReason {
    /// The peer's RDMA mode is `off`.
    Off,
    /// No usable RDMA device is present on the peer.
    NoDevice,
    /// No RDMA device on the peer matches the TCP connection's network.
    NotOnThisNetwork,
    /// The peer's locked-memory limit is too low.
    Memlock,
    /// The peer rejected a software device under its configuration.
    SoftwareDeviceNotAccepted,
    /// One side requires sealing and the other cannot seal.
    CannotSeal,
    /// The peer is still draining a previous session or lacks free buffers.
    Busy,
    /// The smallest election timeout is too short for the transport timer.
    Timer,
    /// The setup timing guard found RDMA slower than TCP.
    SlowerThanTcp,
    /// A refusal code sent by a newer release.
    Other(u8),
}

impl NoReason {
    /// Encodes the reason into a single wire byte.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Off => 1,
            Self::NoDevice => 2,
            Self::NotOnThisNetwork => 3,
            Self::Memlock => 4,
            Self::SoftwareDeviceNotAccepted => 5,
            Self::CannotSeal => 6,
            Self::Busy => 7,
            Self::Timer => 8,
            Self::SlowerThanTcp => 9,
            Self::Other(code) => code,
        }
    }

    /// Decodes a wire reason byte.
    #[inline]
    pub const fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Off,
            2 => Self::NoDevice,
            3 => Self::NotOnThisNetwork,
            4 => Self::Memlock,
            5 => Self::SoftwareDeviceNotAccepted,
            6 => Self::CannotSeal,
            7 => Self::Busy,
            8 => Self::Timer,
            9 => Self::SlowerThanTcp,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for NoReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Off => f.write_str("peer RDMA mode is off"),
            Self::NoDevice => f.write_str("peer has no usable RDMA device"),
            Self::NotOnThisNetwork => f.write_str("peer has no RDMA device on this network"),
            Self::Memlock => f.write_str("peer locked-memory limit is too low"),
            Self::SoftwareDeviceNotAccepted => f.write_str("peer rejected software RDMA device"),
            Self::CannotSeal => f.write_str("cannot seal"),
            Self::Busy => f.write_str("peer is busy draining a previous session"),
            Self::Timer => f.write_str("peer election timeout is too short"),
            Self::SlowerThanTcp => f.write_str("slower than TCP"),
            Self::Other(code) => write!(f, "peer refused with code {code}"),
        }
    }
}

/// Parameters carried by [`ControlFrame::Offer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfferFrame {
    /// 64-bit random session identifier.
    pub session_id: u64,
    /// Link layer of the offerer's port.
    pub link_layer: LinkLayer,
    /// Global identifier of the offerer's port (zeroed for plain LID routing).
    pub gid: [u8; 16],
    /// Local identifier of the offerer's port (for InfiniBand).
    pub lid: u16,
    /// Active MTU code (`1..=5`, matching verbs `IBV_MTU_*`).
    pub active_mtu: u8,
    /// Queue pair number and starting PSN for `[Protocol, Control, Bulk]`.
    pub lanes: [LaneEndpoint; 3],
    /// Offerer's sealing capability or requirement.
    pub sealing: Sealing,
    /// Whether the offerer's chosen device is a software device.
    pub software: bool,
    /// 128-bit random offerer nonce (`n_A`).
    pub nonce_a: [u8; 16],
}

/// Parameters carried by [`ControlFrame::Accept`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptFrame {
    /// Session identifier copied from the matching `Offer`.
    pub session_id: u64,
    /// Link layer of the acceptor's port.
    pub link_layer: LinkLayer,
    /// Global identifier of the acceptor's port.
    pub gid: [u8; 16],
    /// Local identifier of the acceptor's port (for InfiniBand).
    pub lid: u16,
    /// Active MTU code (`1..=5`, matching verbs `IBV_MTU_*`).
    pub active_mtu: u8,
    /// Queue pair number and starting PSN for `[Protocol, Control, Bulk]`.
    pub lanes: [LaneEndpoint; 3],
    /// Fixed session sealing decision (sealed if either side requires it).
    pub sealed: bool,
    /// 128-bit random acceptor nonce (`n_B`), sent only on the dialled link.
    pub nonce_b: [u8; 16],
}

/// One RDMA node-level control frame (kind 5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlFrame {
    /// Session offer sent by the lower-numbered replica on its dialled link.
    Offer(OfferFrame),
    /// Session acceptance sent by the higher-numbered replica on its dialled link.
    Accept(AcceptFrame),
    /// Refusal or guard stay outcome for a session.
    No {
        /// Session identifier.
        session_id: u64,
        /// Reason the session was declined.
        reason: NoReason,
    },
    /// Lane switch gate marker written by the lane's sender after its last TCP
    /// message of `lane`.
    Switch {
        /// Session identifier.
        session_id: u64,
        /// Traffic lane switching to RDMA.
        lane: Lane,
    },
    /// Session shutdown announcing final delivered message counts per lane, or
    /// `unknown = true` when the sender does not know `session_id`.
    Down {
        /// Session identifier.
        session_id: u64,
        /// True when the sender restarted or never held this session.
        unknown: bool,
        /// Final delivered counts for `[Protocol, Control, Bulk]`.
        delivered: [u64; 3],
    },
    /// Timing guard round-trip request; `go = true` carries the offerer's
    /// final decision to proceed to `Switch`.
    Ping {
        /// Session identifier.
        session_id: u64,
        /// Sequence number of the timing sample.
        seq: u32,
        /// When true, this is the offerer's "go" announcement for the session.
        go: bool,
        /// Trailing padding bytes (at most [`MAX_PING_PAYLOAD`]).
        payload: Vec<u8>,
    },
    /// Timing guard round-trip reply echoing `Ping`.
    Pong {
        /// Session identifier.
        session_id: u64,
        /// Sequence number copied from `Ping`.
        seq: u32,
        /// Echoed payload bytes (at most [`MAX_PING_PAYLOAD`]).
        payload: Vec<u8>,
    },
}

/// Result of decoding a valid kind-5 node-level frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// A recognized control frame.
    Frame(ControlFrame),
    /// A syntactically valid kind-5 frame with an unknown sub-kind byte, to be
    /// skipped and counted.
    UnknownSubKind(u8),
}

/// Why decoding a kind-5 control frame failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// Wire buffer ended before the declared length or fixed header.
    Truncated,
    /// The 4-byte wire length lacked bit 31 ([`NODE_FRAME`]).
    NotNodeFrame,
    /// Declared frame length exceeded `max_message`.
    TooLarge {
        /// Declared byte length (without bit 31).
        len: u32,
        /// Configured `max_message` bound.
        max: usize,
    },
    /// Node-level kind byte was not [`KIND_RDMA`] (`5`).
    WrongKind(u8),
    /// Kind version byte was `0`.
    ZeroVersion,
    /// Body CRC-32C did not match the 4-byte checksum in the node header.
    BadCrc {
        /// Computed CRC-32C.
        expected: u32,
        /// Checksum read from the frame header.
        got: u32,
    },
    /// Frame body had no sub-kind byte.
    EmptyBody,
    /// Body length did not match the sub-kind's required layout.
    BadLength {
        /// Sub-kind byte.
        sub_kind: u8,
        /// Actual body length.
        got: usize,
    },
    /// A link-layer byte was outside `0..=2`.
    BadLinkLayer(u8),
    /// An MTU code was outside valid verbs codes (`1..=5`).
    BadMtu(u8),
    /// A starting PSN exceeded 24 bits.
    BadPsn(u32),
    /// A sealing byte was outside `0..=2`.
    BadSealing(u8),
    /// A boolean wire byte was neither `0` nor `1`.
    BadBool(u8),
    /// A lane byte was outside `0..=2`.
    BadLane(u8),
    /// Unknown flag bit was set in `Down` under version 1.
    BadDownFlags(u8),
    /// `Ping` or `Pong` trailing payload exceeded [`MAX_PING_PAYLOAD`].
    PingPayloadTooLong(usize),
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("control frame is truncated"),
            Self::NotNodeFrame => f.write_str("frame length does not set the node-frame bit"),
            Self::TooLarge { len, max } => {
                write!(f, "control frame length {len} exceeds limit {max}")
            }
            Self::WrongKind(kind) => write!(f, "expected node frame kind 5, got {kind}"),
            Self::ZeroVersion => f.write_str("node frame version must not be zero"),
            Self::BadCrc { expected, got } => {
                write!(
                    f,
                    "bad control frame CRC-32C: expected {expected:#010x}, got {got:#010x}"
                )
            }
            Self::EmptyBody => f.write_str("control frame body is empty"),
            Self::BadLength { sub_kind, got } => {
                write!(
                    f,
                    "control frame sub-kind {sub_kind} has invalid body length {got}"
                )
            }
            Self::BadLinkLayer(raw) => write!(f, "invalid link layer byte {raw}"),
            Self::BadMtu(raw) => write!(f, "invalid active MTU code {raw}"),
            Self::BadPsn(psn) => write!(f, "starting PSN {psn:#x} exceeds 24 bits"),
            Self::BadSealing(raw) => write!(f, "invalid sealing byte {raw}"),
            Self::BadBool(raw) => write!(f, "invalid boolean wire byte {raw}"),
            Self::BadLane(raw) => write!(f, "invalid traffic lane byte {raw}"),
            Self::BadDownFlags(flags) => write!(f, "unknown Down flags {flags:#04x}"),
            Self::PingPayloadTooLong(len) => {
                write!(
                    f,
                    "ping/pong payload length {len} exceeds {MAX_PING_PAYLOAD}"
                )
            }
        }
    }
}

impl std::error::Error for ControlError {}

impl ControlFrame {
    /// Returns the sub-kind byte of this control frame (`1..=7`).
    #[inline]
    pub const fn sub_kind(&self) -> u8 {
        match self {
            Self::Offer(_) => SUB_OFFER,
            Self::Accept(_) => SUB_ACCEPT,
            Self::No { .. } => SUB_NO,
            Self::Switch { .. } => SUB_SWITCH,
            Self::Down { .. } => SUB_DOWN,
            Self::Ping { .. } => SUB_PING,
            Self::Pong { .. } => SUB_PONG,
        }
    }

    /// Returns the session identifier named by this control frame.
    #[inline]
    pub const fn session_id(&self) -> u64 {
        match *self {
            Self::Offer(offer) => offer.session_id,
            Self::Accept(accept) => accept.session_id,
            Self::No { session_id, .. }
            | Self::Switch { session_id, .. }
            | Self::Down { session_id, .. }
            | Self::Ping { session_id, .. }
            | Self::Pong { session_id, .. } => session_id,
        }
    }

    /// Encodes the body (starting at the sub-kind byte) onto `out`.
    pub fn encode_body(&self, out: &mut Vec<u8>) {
        match self {
            Self::Offer(o) => {
                out.reserve(OFFER_BODY_LEN);
                out.push(SUB_OFFER);
                out.extend_from_slice(&o.session_id.to_le_bytes());
                out.push(link_layer_to_u8(o.link_layer));
                out.extend_from_slice(&o.gid);
                out.extend_from_slice(&o.lid.to_le_bytes());
                out.push(o.active_mtu);
                for ep in o.lanes {
                    out.extend_from_slice(&ep.qp_num.to_le_bytes());
                    out.extend_from_slice(&(ep.psn & PSN_MASK).to_le_bytes());
                }
                out.push(o.sealing.as_u8());
                out.push(u8::from(o.software));
                out.extend_from_slice(&o.nonce_a);
            }
            Self::Accept(a) => {
                out.reserve(ACCEPT_BODY_LEN);
                out.push(SUB_ACCEPT);
                out.extend_from_slice(&a.session_id.to_le_bytes());
                out.push(link_layer_to_u8(a.link_layer));
                out.extend_from_slice(&a.gid);
                out.extend_from_slice(&a.lid.to_le_bytes());
                out.push(a.active_mtu);
                for ep in a.lanes {
                    out.extend_from_slice(&ep.qp_num.to_le_bytes());
                    out.extend_from_slice(&(ep.psn & PSN_MASK).to_le_bytes());
                }
                out.push(u8::from(a.sealed));
                out.extend_from_slice(&a.nonce_b);
            }
            Self::No { session_id, reason } => {
                out.reserve(NO_BODY_LEN);
                out.push(SUB_NO);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.push(reason.as_u8());
            }
            Self::Switch { session_id, lane } => {
                out.reserve(SWITCH_BODY_LEN);
                out.push(SUB_SWITCH);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.push(lane.as_u8());
            }
            Self::Down {
                session_id,
                unknown,
                delivered,
            } => {
                out.reserve(DOWN_BODY_LEN);
                out.push(SUB_DOWN);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.push(if *unknown { DOWN_FLAG_UNKNOWN } else { 0 });
                for count in delivered {
                    out.extend_from_slice(&count.to_le_bytes());
                }
            }
            Self::Ping {
                session_id,
                seq,
                go,
                payload,
            } => {
                let take = payload.len().min(MAX_PING_PAYLOAD);
                out.reserve(PING_FIXED_LEN + take);
                out.push(SUB_PING);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.extend_from_slice(&seq.to_le_bytes());
                out.push(u8::from(*go));
                out.extend_from_slice(&payload[..take]);
            }
            Self::Pong {
                session_id,
                seq,
                payload,
            } => {
                let take = payload.len().min(MAX_PING_PAYLOAD);
                out.reserve(PONG_FIXED_LEN + take);
                out.push(SUB_PONG);
                out.extend_from_slice(&session_id.to_le_bytes());
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&payload[..take]);
            }
        }
    }

    /// Validates and appends the complete TCP wire frame to `out`, returning
    /// [`ControlError::PingPayloadTooLong`] instead of truncating when a
    /// `Ping` or `Pong` payload exceeds [`MAX_PING_PAYLOAD`].
    pub fn try_encode_wire(&self, out: &mut Vec<u8>) -> Result<(), ControlError> {
        match self {
            Self::Ping { payload, .. } | Self::Pong { payload, .. }
                if payload.len() > MAX_PING_PAYLOAD =>
            {
                return Err(ControlError::PingPayloadTooLong(payload.len()));
            }
            _ => {}
        }
        self.encode_wire(out);
        Ok(())
    }

    /// Appends the complete TCP wire frame (4-byte length with bit 31 set,
    /// 6-byte node header with kind 5 / version 1 / CRC-32C, and body) to `out`.
    pub fn encode_wire(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(&[0u8; 4 + NODE_HEAD]);
        self.encode_body(out);
        let body_start = start + 4 + NODE_HEAD;
        let frame_len = out.len() - (start + 4);
        let word = (frame_len as u32) | NODE_FRAME;
        let crc = crc32c(&out[body_start..]);
        out[start..start + 4].copy_from_slice(&word.to_le_bytes());
        out[start + 4] = KIND_RDMA;
        out[start + 5] = KIND_VERSION;
        out[start + 6..start + 10].copy_from_slice(&crc.to_le_bytes());
    }

    /// Returns this control frame encoded as a standalone TCP wire frame.
    pub fn to_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + NODE_HEAD + OFFER_BODY_LEN);
        self.encode_wire(&mut out);
        out
    }

    /// Decodes a full TCP wire frame from the start of `bytes`, enforcing
    /// `max_message` with overflow-safe arithmetic before reading the body.
    /// Returns the decoded frame and total bytes consumed (including the 4-byte
    /// length prefix).
    pub fn decode_wire(bytes: &[u8], max_message: usize) -> Result<(Decoded, usize), ControlError> {
        let (len_raw, rest) = bytes.split_at_checked(4).ok_or(ControlError::Truncated)?;
        let word = u32::from_le_bytes([len_raw[0], len_raw[1], len_raw[2], len_raw[3]]);
        if word & NODE_FRAME == 0 {
            return Err(ControlError::NotNodeFrame);
        }
        let raw_len = word & !NODE_FRAME;
        let len = usize::try_from(raw_len).map_err(|_| ControlError::TooLarge {
            len: raw_len,
            max: max_message,
        })?;
        if len > max_message {
            return Err(ControlError::TooLarge {
                len: raw_len,
                max: max_message,
            });
        }
        let (frame, _) = rest.split_at_checked(len).ok_or(ControlError::Truncated)?;
        let decoded = Self::decode_frame(frame)?;
        let consumed = 4usize.checked_add(len).ok_or(ControlError::TooLarge {
            len: raw_len,
            max: max_message,
        })?;
        Ok((decoded, consumed))
    }

    /// Decodes a node-level kind-5 frame from the slice immediately following
    /// the 4-byte TCP wire length prefix.
    pub fn decode_frame(frame: &[u8]) -> Result<Decoded, ControlError> {
        let (head, body) = frame
            .split_at_checked(NODE_HEAD)
            .ok_or(ControlError::Truncated)?;
        if head[0] != KIND_RDMA {
            return Err(ControlError::WrongKind(head[0]));
        }
        let version = head[1];
        if version == 0 {
            return Err(ControlError::ZeroVersion);
        }
        let got_crc = u32::from_le_bytes([head[2], head[3], head[4], head[5]]);
        let expected_crc = crc32c(body);
        if expected_crc != got_crc {
            return Err(ControlError::BadCrc {
                expected: expected_crc,
                got: got_crc,
            });
        }
        Self::decode_body(version, body)
    }

    /// Decodes a verified kind-5 body at `kind_version`.
    pub fn decode_body(kind_version: u8, body: &[u8]) -> Result<Decoded, ControlError> {
        let (&sub_kind, rest) = body.split_first().ok_or(ControlError::EmptyBody)?;
        let exact = kind_version == KIND_VERSION;
        let check_len = |fixed: usize| -> Result<&[u8], ControlError> {
            let need = fixed - 1;
            if (exact && rest.len() != need) || rest.len() < need {
                return Err(ControlError::BadLength {
                    sub_kind,
                    got: body.len(),
                });
            }
            Ok(&rest[..need])
        };

        let frame = match sub_kind {
            SUB_OFFER => {
                let s = check_len(OFFER_BODY_LEN)?;
                let (session_id, s) = take_u64(s)?;
                let (ll_raw, s) = take_u8(s)?;
                let link_layer = link_layer_from_u8(ll_raw)?;
                let (gid, s) = take_array::<16>(s)?;
                let (lid, s) = take_u16(s)?;
                let (active_mtu, s) = take_u8(s)?;
                check_mtu(active_mtu)?;
                let (lanes, s) = take_lanes(s)?;
                let (sealing_raw, s) = take_u8(s)?;
                let sealing =
                    Sealing::from_u8(sealing_raw).ok_or(ControlError::BadSealing(sealing_raw))?;
                let (sw_raw, s) = take_u8(s)?;
                let software = take_bool(sw_raw)?;
                let (nonce_a, _) = take_array::<16>(s)?;
                Self::Offer(OfferFrame {
                    session_id,
                    link_layer,
                    gid,
                    lid,
                    active_mtu,
                    lanes,
                    sealing,
                    software,
                    nonce_a,
                })
            }
            SUB_ACCEPT => {
                let s = check_len(ACCEPT_BODY_LEN)?;
                let (session_id, s) = take_u64(s)?;
                let (ll_raw, s) = take_u8(s)?;
                let link_layer = link_layer_from_u8(ll_raw)?;
                let (gid, s) = take_array::<16>(s)?;
                let (lid, s) = take_u16(s)?;
                let (active_mtu, s) = take_u8(s)?;
                check_mtu(active_mtu)?;
                let (lanes, s) = take_lanes(s)?;
                let (sealed_raw, s) = take_u8(s)?;
                let sealed = take_bool(sealed_raw)?;
                let (nonce_b, _) = take_array::<16>(s)?;
                Self::Accept(AcceptFrame {
                    session_id,
                    link_layer,
                    gid,
                    lid,
                    active_mtu,
                    lanes,
                    sealed,
                    nonce_b,
                })
            }
            SUB_NO => {
                let s = check_len(NO_BODY_LEN)?;
                let (session_id, s) = take_u64(s)?;
                let (reason_raw, _) = take_u8(s)?;
                Self::No {
                    session_id,
                    reason: NoReason::from_u8(reason_raw),
                }
            }
            SUB_SWITCH => {
                let s = check_len(SWITCH_BODY_LEN)?;
                let (session_id, s) = take_u64(s)?;
                let (lane_raw, _) = take_u8(s)?;
                let lane = Lane::from_u8(lane_raw).ok_or(ControlError::BadLane(lane_raw))?;
                Self::Switch { session_id, lane }
            }
            SUB_DOWN => {
                let s = check_len(DOWN_BODY_LEN)?;
                let (session_id, s) = take_u64(s)?;
                let (flags, s) = take_u8(s)?;
                if exact && (flags & !DOWN_FLAG_UNKNOWN) != 0 {
                    return Err(ControlError::BadDownFlags(flags));
                }
                let (d0, s) = take_u64(s)?;
                let (d1, s) = take_u64(s)?;
                let (d2, _) = take_u64(s)?;
                Self::Down {
                    session_id,
                    unknown: (flags & DOWN_FLAG_UNKNOWN) != 0,
                    delivered: [d0, d1, d2],
                }
            }
            SUB_PING => {
                let need = PING_FIXED_LEN - 1;
                let (fixed, payload) =
                    rest.split_at_checked(need).ok_or(ControlError::BadLength {
                        sub_kind,
                        got: body.len(),
                    })?;
                if payload.len() > MAX_PING_PAYLOAD {
                    return Err(ControlError::PingPayloadTooLong(payload.len()));
                }
                let (session_id, s) = take_u64(fixed)?;
                let (seq, s) = take_u32(s)?;
                let (go_raw, _) = take_u8(s)?;
                let go = take_bool(go_raw)?;
                Self::Ping {
                    session_id,
                    seq,
                    go,
                    payload: payload.to_vec(),
                }
            }
            SUB_PONG => {
                let need = PONG_FIXED_LEN - 1;
                let (fixed, payload) =
                    rest.split_at_checked(need).ok_or(ControlError::BadLength {
                        sub_kind,
                        got: body.len(),
                    })?;
                if payload.len() > MAX_PING_PAYLOAD {
                    return Err(ControlError::PingPayloadTooLong(payload.len()));
                }
                let (session_id, s) = take_u64(fixed)?;
                let (seq, _) = take_u32(s)?;
                Self::Pong {
                    session_id,
                    seq,
                    payload: payload.to_vec(),
                }
            }
            unknown => return Ok(Decoded::UnknownSubKind(unknown)),
        };
        Ok(Decoded::Frame(frame))
    }
}

/// Payload carried inside `Kind::Probe` and `Kind::ProbeAnswer` RDMA fragments
/// to bind both directions to both dialled TCP connections and verify cluster
/// and replica numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbePayload {
    /// 128-bit offerer nonce (`n_A`).
    pub nonce_a: [u8; 16],
    /// 128-bit acceptor nonce (`n_B`).
    pub nonce_b: [u8; 16],
    /// Cluster identifier.
    pub cluster_id: u64,
    /// Replica sending this fragment.
    pub sender: u16,
    /// Replica expected to receive this fragment.
    pub receiver: u16,
}

impl ProbePayload {
    /// Encodes the probe payload into 44 fixed little-endian bytes.
    pub fn encode(self) -> [u8; PROBE_PAYLOAD_LEN] {
        let mut out = [0u8; PROBE_PAYLOAD_LEN];
        out[..16].copy_from_slice(&self.nonce_a);
        out[16..32].copy_from_slice(&self.nonce_b);
        out[32..40].copy_from_slice(&self.cluster_id.to_le_bytes());
        out[40..42].copy_from_slice(&self.sender.to_le_bytes());
        out[42..44].copy_from_slice(&self.receiver.to_le_bytes());
        out
    }

    /// Decodes a 44-byte probe payload, returning `None` if `bytes.len() != 44`.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let raw: &[u8; PROBE_PAYLOAD_LEN] = bytes.try_into().ok()?;
        let mut nonce_a = [0u8; 16];
        nonce_a.copy_from_slice(&raw[..16]);
        let mut nonce_b = [0u8; 16];
        nonce_b.copy_from_slice(&raw[16..32]);
        let cluster_id = u64::from_le_bytes([
            raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
        ]);
        let sender = u16::from_le_bytes([raw[40], raw[41]]);
        let receiver = u16::from_le_bytes([raw[42], raw[43]]);
        Some(Self {
            nonce_a,
            nonce_b,
            cluster_id,
            sender,
            receiver,
        })
    }
}

/// Maps a peer partition message tag byte to its single traffic lane shared by
/// both TCP class queues and RDMA queue pairs.
///
/// Consensus and view-change messages map to [`Lane::Protocol`]; catch-up
/// requests and header replies (plus archive segment requests, placement
/// gossip frames, blob metadata messages, view-rebuild requests, and durable
/// epoch requests/replies) map to [`Lane::Control`]; `Repair` (`10`),
/// `InstallSnap` (`13`), `ArchiveSegReply` (`19`), blob chunk transfers (`67`),
/// and view-rebuild snapshot pages (`97`) map to [`Lane::Bulk`].
#[inline]
pub const fn class_of(tag: u8) -> Lane {
    match tag {
        // Control: HeadersRequest (7), Headers (8), RepairRequest (9), SnapRequest (14),
        // ArchiveSegRequest (18), placement gossip (20, 21, 22), LowWater (23), blob metadata
        // tags (64, 65, 66, 68, 69, 70), view-rebuild request (96), and durable epoch
        // request/reply (98, 99).
        7 | 8 | 9 | 14 | 18 | 20 | 21 | 22 | 23 | 64 | 65 | 66 | 68 | 69 | 70 | 96 | 98 | 99 => {
            Lane::Control
        }
        // Bulk: Repair (10), InstallSnap (13), ArchiveSegReply (19), blob chunk data (67),
        // and view-rebuild snapshot reply pages (97).
        10 | 13 | 19 | 67 | 97 => Lane::Bulk,
        // Protocol: Prepare (1), PrepareOk (2), Commit (3), StartViewChange (4),
        // DoViewChange (5), StartView (6), Recovery (11), RecoveryResponse (12),
        // PreVote (15), PreVoteAnswer (16), Epoch (17), and unknown future protocol tags.
        _ => Lane::Protocol,
    }
}

/// Returns the traffic lane of an encoded peer message from its leading tag
/// byte, defaulting to [`Lane::Protocol`] for empty slices.
#[inline]
pub fn message_lane(message: &[u8]) -> Lane {
    message.first().copied().map_or(Lane::Protocol, class_of)
}

/// Reads the 32-bit little-endian partition identifier at bytes `9..13` of an
/// encoded peer message, returning `0` when shorter than [`MIN_MESSAGE_LEN`].
#[inline]
pub fn message_partition(message: &[u8]) -> u32 {
    if message.len() < MIN_MESSAGE_LEN {
        return 0;
    }
    match message.get(PARTITION_AT..PARTITION_AT + 4) {
        Some(slice) => u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]),
        None => 0,
    }
}

const fn link_layer_to_u8(layer: LinkLayer) -> u8 {
    match layer {
        LinkLayer::InfiniBand => 0,
        LinkLayer::Ethernet => 1,
        LinkLayer::Unspecified => 2,
    }
}

const fn link_layer_from_u8(raw: u8) -> Result<LinkLayer, ControlError> {
    match raw {
        0 => Ok(LinkLayer::InfiniBand),
        1 => Ok(LinkLayer::Ethernet),
        2 => Ok(LinkLayer::Unspecified),
        _ => Err(ControlError::BadLinkLayer(raw)),
    }
}

fn check_mtu(raw: u8) -> Result<(), ControlError> {
    if mtu_bytes(u32::from(raw)).is_none() {
        return Err(ControlError::BadMtu(raw));
    }
    Ok(())
}

fn take_bool(raw: u8) -> Result<bool, ControlError> {
    match raw {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ControlError::BadBool(raw)),
    }
}

fn take_u8(s: &[u8]) -> Result<(u8, &[u8]), ControlError> {
    let (&b, rest) = s.split_first().ok_or(ControlError::Truncated)?;
    Ok((b, rest))
}

fn take_u16(s: &[u8]) -> Result<(u16, &[u8]), ControlError> {
    let (head, rest) = s.split_at_checked(2).ok_or(ControlError::Truncated)?;
    Ok((u16::from_le_bytes([head[0], head[1]]), rest))
}

fn take_u32(s: &[u8]) -> Result<(u32, &[u8]), ControlError> {
    let (head, rest) = s.split_at_checked(4).ok_or(ControlError::Truncated)?;
    Ok((
        u32::from_le_bytes([head[0], head[1], head[2], head[3]]),
        rest,
    ))
}

fn take_u64(s: &[u8]) -> Result<(u64, &[u8]), ControlError> {
    let (head, rest) = s.split_at_checked(8).ok_or(ControlError::Truncated)?;
    Ok((
        u64::from_le_bytes([
            head[0], head[1], head[2], head[3], head[4], head[5], head[6], head[7],
        ]),
        rest,
    ))
}

fn take_array<const N: usize>(s: &[u8]) -> Result<([u8; N], &[u8]), ControlError> {
    let (head, rest) = s.split_at_checked(N).ok_or(ControlError::Truncated)?;
    let mut out = [0u8; N];
    out.copy_from_slice(head);
    Ok((out, rest))
}

fn take_lanes(mut s: &[u8]) -> Result<([LaneEndpoint; 3], &[u8]), ControlError> {
    let mut lanes = [LaneEndpoint::default(); 3];
    for ep in &mut lanes {
        let (qp_num, next) = take_u32(s)?;
        let (psn, next) = take_u32(next)?;
        if psn > PSN_MASK {
            return Err(ControlError::BadPsn(psn));
        }
        *ep = LaneEndpoint { qp_num, psn };
        s = next;
    }
    Ok((lanes, s))
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use zr_cluster::{Body, Message, StorePosition, Versions};

    use super::*;

    fn sample_lanes() -> [LaneEndpoint; 3] {
        [
            LaneEndpoint {
                qp_num: 11,
                psn: 0x0012_3456,
            },
            LaneEndpoint {
                qp_num: 12,
                psn: 0x0065_4321,
            },
            LaneEndpoint {
                qp_num: 13,
                psn: 0x00FF_FFFF,
            },
        ]
    }

    #[test]
    fn control_frames_are_node_level_kind_five() {
        let frames = [
            ControlFrame::Offer(OfferFrame {
                session_id: 0x0102_0304_0506_0708,
                link_layer: LinkLayer::Ethernet,
                gid: [0xAB; 16],
                lid: 7,
                active_mtu: 3,
                lanes: sample_lanes(),
                sealing: Sealing::Required,
                software: true,
                nonce_a: [0x11; 16],
            }),
            ControlFrame::Accept(AcceptFrame {
                session_id: 0x0102_0304_0506_0708,
                link_layer: LinkLayer::InfiniBand,
                gid: [0xCD; 16],
                lid: 9,
                active_mtu: 5,
                lanes: sample_lanes(),
                sealed: true,
                nonce_b: [0x22; 16],
            }),
            ControlFrame::No {
                session_id: 42,
                reason: NoReason::CannotSeal,
            },
            ControlFrame::Switch {
                session_id: 42,
                lane: Lane::Bulk,
            },
            ControlFrame::Down {
                session_id: 42,
                unknown: false,
                delivered: [100, 200, 300],
            },
            ControlFrame::Down {
                session_id: 99,
                unknown: true,
                delivered: [0, 0, 0],
            },
            ControlFrame::Ping {
                session_id: 77,
                seq: 127,
                go: true,
                payload: vec![0x5A; 200],
            },
            ControlFrame::Pong {
                session_id: 77,
                seq: 127,
                payload: vec![0x5A; 200],
            },
        ];

        for frame in &frames {
            let wire = frame.to_wire();
            let word = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]);
            assert_ne!(word & NODE_FRAME, 0, "bit 31 must mark node-level frame");
            assert_eq!((word & !NODE_FRAME) as usize, wire.len() - 4);
            assert_eq!(wire[4], KIND_RDMA);
            assert_eq!(wire[5], KIND_VERSION);
            let crc = u32::from_le_bytes([wire[6], wire[7], wire[8], wire[9]]);
            assert_eq!(crc, crc32c(&wire[10..]));
            assert_eq!(wire[10], frame.sub_kind());

            let (decoded, consumed) = ControlFrame::decode_wire(&wire, 4 << 20).unwrap();
            assert_eq!(consumed, wire.len());
            assert_eq!(decoded, Decoded::Frame(frame.clone()));
        }

        // Largest fixed setup frame (Offer) stays under 100 bytes on the wire.
        assert!(frames[0].to_wire().len() < 100);

        // Unknown sub-kind with a valid CRC is skipped as UnknownSubKind.
        let mut unknown = vec![0u8; 4 + NODE_HEAD + 5];
        let body = [99u8, 1, 2, 3, 4];
        let word = ((NODE_HEAD + body.len()) as u32) | NODE_FRAME;
        unknown[..4].copy_from_slice(&word.to_le_bytes());
        unknown[4] = KIND_RDMA;
        unknown[5] = KIND_VERSION;
        unknown[6..10].copy_from_slice(&crc32c(&body).to_le_bytes());
        unknown[10..].copy_from_slice(&body);
        assert_eq!(
            ControlFrame::decode_wire(&unknown, 1024),
            Ok((Decoded::UnknownSubKind(99), unknown.len()))
        );

        // Bounds, CRC, bit-31, kind, and version-0 checks.
        let mut bad = frames[3].to_wire();
        assert_eq!(
            ControlFrame::decode_wire(&bad, 4),
            Err(ControlError::TooLarge {
                len: (bad.len() - 4) as u32,
                max: 4,
            })
        );
        bad[3] &= 0x7F;
        assert_eq!(
            ControlFrame::decode_wire(&bad, 1024),
            Err(ControlError::NotNodeFrame)
        );
        let mut bad_crc = frames[3].to_wire();
        *bad_crc.last_mut().unwrap() ^= 1;
        assert!(matches!(
            ControlFrame::decode_wire(&bad_crc, 1024),
            Err(ControlError::BadCrc { .. })
        ));
        let mut bad_ver = frames[3].to_wire();
        bad_ver[5] = 0;
        assert_eq!(
            ControlFrame::decode_wire(&bad_ver, 1024),
            Err(ControlError::ZeroVersion)
        );
        let mut bad_kind = frames[3].to_wire();
        bad_kind[4] = 4;
        assert_eq!(
            ControlFrame::decode_wire(&bad_kind, 1024),
            Err(ControlError::WrongKind(4))
        );
        // Newer kind version may carry trailing extension bytes.
        let mut ext_body = Vec::new();
        frames[3].encode_body(&mut ext_body);
        ext_body.extend_from_slice(&[0xEE, 0xFF]);
        let mut ext_frame = Vec::new();
        ext_frame.push(KIND_RDMA);
        ext_frame.push(2);
        ext_frame.extend_from_slice(&crc32c(&ext_body).to_le_bytes());
        ext_frame.extend_from_slice(&ext_body);
        assert_eq!(
            ControlFrame::decode_frame(&ext_frame),
            Ok(Decoded::Frame(frames[3].clone()))
        );
        // Truncation at every prefix is safely rejected without panic.
        let offer_wire = frames[0].to_wire();
        for cut in 0..offer_wire.len() {
            assert_eq!(
                ControlFrame::decode_wire(&offer_wire[..cut], 1024),
                Err(ControlError::Truncated)
            );
        }
    }

    #[test]
    fn probe_payload_round_trip() {
        let p = ProbePayload {
            nonce_a: [0x12; 16],
            nonce_b: [0x34; 16],
            cluster_id: 99,
            sender: 0,
            receiver: 1,
        };
        let raw = p.encode();
        assert_eq!(raw.len(), PROBE_PAYLOAD_LEN);
        assert_eq!(ProbePayload::decode(&raw), Some(p));
        assert_eq!(ProbePayload::decode(&raw[..raw.len() - 1]), None);
    }

    #[test]
    fn sealed_negotiation_matrix() {
        use Sealing::{Able, Required, Unable};
        assert_eq!(Sealing::negotiate(Required, Required), Ok(true));
        assert_eq!(Sealing::negotiate(Required, Able), Ok(true));
        assert_eq!(Sealing::negotiate(Able, Required), Ok(true));
        assert_eq!(Sealing::negotiate(Able, Able), Ok(false));
        assert_eq!(Sealing::negotiate(Able, Unable), Ok(false));
        assert_eq!(Sealing::negotiate(Unable, Able), Ok(false));
        assert_eq!(Sealing::negotiate(Unable, Unable), Ok(false));
        assert_eq!(
            Sealing::negotiate(Required, Unable),
            Err(NoReason::CannotSeal)
        );
        assert_eq!(
            Sealing::negotiate(Unable, Required),
            Err(NoReason::CannotSeal)
        );
    }

    #[test]
    fn every_tag_has_one_class_on_both_transports() {
        let v = Versions::RELEASED.highest();
        let cases: Vec<(Body, Lane)> = vec![
            (
                Body::Prepare {
                    commit: 0,
                    commit_mem: 0,
                    want: 0,
                    frame: Bytes::from_static(b"batch"),
                },
                Lane::Protocol,
            ),
            (
                Body::PrepareOk {
                    head: 0,
                    hash: 0,
                    round: 0,
                    lease: 0,
                    memory: 0,
                    memory_hash: 0,
                    low_water: 0,
                    store: StorePosition::NONE,
                },
                Lane::Protocol,
            ),
            (
                Body::Commit {
                    commit: 0,
                    commit_mem: 0,
                    head: 0,
                    round: 0,
                },
                Lane::Protocol,
            ),
            (Body::StartViewChange, Lane::Protocol),
            (
                Body::DoViewChange {
                    log_view: 0,
                    commit: 0,
                    head: 0,
                    head_hash: 0,
                    whole: true,
                    flags: 0,
                    q_rec: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
                Lane::Protocol,
            ),
            (
                Body::StartView {
                    commit: 0,
                    head: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                },
                Lane::Protocol,
            ),
            (Body::HeadersRequest { after: 0 }, Lane::Control),
            (
                Body::Headers {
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
                Lane::Control,
            ),
            (Body::RepairRequest { first: 1, hash: 2 }, Lane::Control),
            (
                Body::Repair {
                    first: 1,
                    hash: 2,
                    base: 0,
                    frame: None,
                },
                Lane::Bulk,
            ),
            (
                Body::Repair {
                    first: 1,
                    hash: 2,
                    base: 0,
                    frame: Some(Bytes::from_static(b"data")),
                },
                Lane::Bulk,
            ),
            (Body::Recovery { nonce: 1 }, Lane::Protocol),
            (
                Body::RecoveryResponse {
                    nonce: 1,
                    commit: 0,
                    head: 0,
                    incarnation: 0,
                    incarnation_at: 0,
                    normal: true,
                    log_view: 0,
                    head_hash: 0,
                },
                Lane::Protocol,
            ),
            (
                Body::InstallSnap {
                    snap_lsn: 1,
                    total_len: 4,
                    base: 0,
                    base_hash: 0,
                    offset: 0,
                    crc: 0,
                    chunk: Bytes::from_static(b"snap"),
                },
                Lane::Bulk,
            ),
            (
                Body::SnapRequest {
                    snap_lsn: 0,
                    offset: 0,
                },
                Lane::Control,
            ),
            (Body::PreVote { nonce: 1 }, Lane::Protocol),
            (
                Body::PreVoteAnswer {
                    nonce: 1,
                    yes: true,
                },
                Lane::Protocol,
            ),
            (
                Body::ArchiveSegRequest {
                    first_lsn: 1,
                    incarnation: 0,
                    offset: 0,
                    max_bytes: 1024,
                    digest: [0u8; 32],
                },
                Lane::Control,
            ),
            (
                Body::ArchiveSegReply {
                    first_lsn: 1,
                    incarnation: 0,
                    total_len: 128,
                    offset: 0,
                    digest: [0x11; 32],
                    found: true,
                    chunk: Bytes::from_static(b"seg"),
                },
                Lane::Bulk,
            ),
            (
                Body::GossipPush {
                    payload: Bytes::from_static(b"push"),
                },
                Lane::Control,
            ),
            (
                Body::GossipDigest {
                    partitions: 8,
                    digest: Bytes::from(vec![0u8; zr_core::placement::digest_len(8)]),
                },
                Lane::Control,
            ),
            (
                Body::GossipDiff {
                    payload: Bytes::from_static(b"diff"),
                },
                Lane::Control,
            ),
            (Body::LowWater { low_water: 42 }, Lane::Control),
        ];

        let mut seen = [false; 24];
        for (body, expected) in cases {
            let mut raw = Vec::new();
            Message::new(7, 42, 3, 1, body)
                .encode_at(v, &mut raw)
                .unwrap();
            let tag = raw[0];
            seen[usize::from(tag)] = true;
            assert_eq!(class_of(tag), expected, "tag {tag}");
            assert_eq!(message_lane(&raw), expected, "tag {tag}");
            assert_eq!(message_partition(&raw), 42, "tag {tag}");
        }
        assert!(
            seen[1..=16].iter().all(|&ok| ok) && seen[18..=23].iter().all(|&ok| ok),
            "every cluster tag 1..=16, archive tags 18..=19, gossip tags 20..=22, and LowWater 23 covered"
        );
        assert_eq!(class_of(17), Lane::Protocol);

        // Blob replication tags: chunk (67) is bulk, metadata tags are control.
        assert_eq!(class_of(67), Lane::Bulk);
        for tag in [64, 65, 66, 68, 69, 70] {
            assert_eq!(class_of(tag), Lane::Control, "blob tag {tag}");
        }
        // View rebuild tags: request (96) is control, paginated snapshot reply (97) is bulk.
        assert_eq!(class_of(96), Lane::Control);
        assert_eq!(class_of(97), Lane::Bulk);
    }
}
