//! RDMA fragment format, writer, and in-place sealing seam.
//!
//! Each SEND on a reliable-connected queue pair carries one fragment whose
//! bytes fit inside a registered receive buffer ([`FRAGMENT`]):
//!
//! - a 32-byte little-endian header ([`HEADER_LEN`]);
//! - a payload of `payload_len` bytes, holding either a slice of a traffic
//!   lane's length-prefixed message stream ([`Kind::Data`]), nothing
//!   ([`Kind::CreditOnly`]), or connection proof bytes ([`Kind::Probe`],
//!   [`Kind::ProbeAnswer`]);
//! - when the session is sealed, a 16-byte authentication tag ([`TAG_LEN`])
//!   immediately following the payload.
//!
//! Every SEND also carries a 32-bit immediate value ([`Immediate`]): its top
//! two bits repeat the fragment kind and its low 30 bits report the sender's
//! cumulative count of receive buffers read and posted again on that queue
//! pair, modulo 2^30.
//!
//! # Integrity and authentication
//!
//! The 36-byte associated data ([`AAD_LEN`]) is the 32-byte header followed by
//! the 4-byte immediate value in little-endian byte order.
//!
//! - When a session is unsealed, header bytes 28..32 hold the CRC-32C of the
//!   associated data (with those four CRC bytes zeroed) followed by the
//!   payload.
//! - When a session is sealed, header bytes 28..32 are zero and a [`Seal`]
//!   authenticates the 36-byte associated data and seals the payload in place,
//!   producing the 16-byte tag.
//!
//! Whether a session is sealed is fixed when the session is created; it is
//! never chosen from a fragment's wire flag.
//!
//! # SEND numbers
//!
//! Each `(session, lane, direction)` owns one [`SendCounter`] starting at 0.
//! Every SEND of every kind draws the next number from it once. A failed post
//! closes the counter so the session ends and that number is never reused.

use core::fmt;

use zr_base::crc::{crc32c, crc32c_append};

use super::buffers::FRAGMENT;

/// Wire version stored in header byte 0.
pub const VERSION: u8 = 1;

/// Length of the fixed fragment header, in bytes.
pub const HEADER_LEN: usize = 32;

/// Length of the immediate value appended to the header in associated data, in bytes.
pub const IMMEDIATE_LEN: usize = 4;

/// Length of the associated data covered by [`Seal`] and CRC-32C: the 32-byte
/// header followed by the 4-byte little-endian immediate value.
pub const AAD_LEN: usize = HEADER_LEN + IMMEDIATE_LEN;

/// Length of the authentication tag appended after the payload of a sealed fragment.
pub const TAG_LEN: usize = 16;

/// Minimum length of an unsealed fragment (header only).
pub const UNSEALED_OVERHEAD: usize = HEADER_LEN;

/// Minimum length of a sealed fragment (header plus tag).
pub const SEALED_OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// Maximum payload bytes in an unsealed fragment.
pub const MAX_UNSEALED_PAYLOAD: usize = FRAGMENT as usize - UNSEALED_OVERHEAD;

/// Maximum payload bytes in a sealed fragment.
pub const MAX_SEALED_PAYLOAD: usize = FRAGMENT as usize - SEALED_OVERHEAD;

/// Header flag bit (byte 3) indicating a sealed session.
pub const FLAG_SEALED: u8 = 1;

/// Length of the little-endian per-message length prefix inside [`Kind::Data`] payloads.
pub const MESSAGE_LEN_PREFIX: usize = 4;

/// Byte offset of the 16-bit little-endian sender replica identifier inside each message.
pub const SENDER_AT: usize = 13;

/// Minimum byte length of a message that can carry its sender identifier.
pub const MIN_MESSAGE_LEN: usize = SENDER_AT + 2;

/// Bit mask for the 30-bit cumulative credit count inside [`Immediate`].
pub const CREDIT_MASK: u32 = (1 << 30) - 1;

/// Log2 of the number of SENDs per sealing key epoch (2^22 fragments).
pub const EPOCH_SHIFT: u32 = 22;

/// Number of SENDs per sealing key epoch (2^22 fragments).
pub const EPOCH_FRAGMENTS: u64 = 1 << EPOCH_SHIFT;

/// Length of the AEAD nonce built from a SEND number: 4 zero bytes followed by
/// the 8-byte SEND number in little-endian order.
pub const NONCE_LEN: usize = 12;

/// Offset of the CRC-32C field within the 32-byte header.
const CRC_OFFSET: usize = 28;

/// Minimum wire length of a fragment for `sealed`.
#[inline]
pub const fn min_fragment_len(sealed: bool) -> usize {
    if sealed {
        SEALED_OVERHEAD
    } else {
        UNSEALED_OVERHEAD
    }
}

/// Maximum payload length of a fragment for `sealed`.
#[inline]
pub const fn max_payload(sealed: bool) -> usize {
    if sealed {
        MAX_SEALED_PAYLOAD
    } else {
        MAX_UNSEALED_PAYLOAD
    }
}

/// Key epoch for a SEND number under the standard 2^22-fragment cadence.
#[inline]
pub const fn key_epoch(send_number: u64) -> u64 {
    send_number >> EPOCH_SHIFT
}

/// 12-byte nonce for `send_number`: four zero bytes followed by the little-endian
/// 8-byte SEND number.
#[inline]
pub fn nonce(send_number: u64) -> [u8; NONCE_LEN] {
    let mut out = [0u8; NONCE_LEN];
    out[4..12].copy_from_slice(&send_number.to_le_bytes());
    out
}

/// One of the three traffic lanes carried over a peer's RDMA session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Lane {
    /// Consensus and membership protocol messages.
    Protocol = 0,
    /// Catch-up requests and header replies.
    Control = 1,
    /// Bulk repair batches, snapshot installs and checkpoints.
    Bulk = 2,
}

impl Lane {
    /// All three lanes in slot order (matching [`super::buffers::Shape::LANES`]).
    pub const ALL: [Self; 3] = [Self::Protocol, Self::Control, Self::Bulk];

    /// Decodes a wire lane byte.
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Protocol),
            1 => Some(Self::Control),
            2 => Some(Self::Bulk),
            _ => None,
        }
    }

    /// Slot index (`0`, `1`, or `2`).
    #[inline]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// Wire byte value.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// The kind of an RDMA fragment, stored in header byte 1 and in bits 31..30 of
/// the immediate value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind {
    /// Stream slice of length-prefixed partition messages.
    Data = 0,
    /// Credit update with no payload (32 bytes unsealed, 48 bytes sealed).
    CreditOnly = 1,
    /// Setup probe carrying connection proof bytes.
    Probe = 2,
    /// Answer to a setup probe.
    ProbeAnswer = 3,
}

impl Kind {
    /// All four fragment kinds.
    pub const ALL: [Self; 4] = [Self::Data, Self::CreditOnly, Self::Probe, Self::ProbeAnswer];

    /// Decodes a wire kind byte.
    #[inline]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Data),
            1 => Some(Self::CreditOnly),
            2 => Some(Self::Probe),
            3 => Some(Self::ProbeAnswer),
            _ => None,
        }
    }

    /// Wire byte value.
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Decoded 32-bit immediate value attached to every RDMA SEND.
///
/// Bits 31..30 hold [`Kind`]; bits 29..0 hold the cumulative count of receive
/// buffers read and reposted on this queue pair since session start, modulo 2^30.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Immediate {
    /// Fragment kind repeated in the immediate value.
    pub kind: Kind,
    /// Cumulative reposted receive buffer count, masked to 30 bits.
    pub credits: u32,
}

impl Immediate {
    /// Constructs an immediate value, reducing `credits` modulo 2^30.
    #[inline]
    pub const fn new(kind: Kind, credits: u32) -> Self {
        Self {
            kind,
            credits: credits & CREDIT_MASK,
        }
    }

    /// Packs into a host-order `u32` (converted to network order on the wire by
    /// the verbs binding).
    #[inline]
    pub const fn pack(self) -> u32 {
        ((self.kind as u32) << 30) | (self.credits & CREDIT_MASK)
    }

    /// Unpacks from a host-order `u32`.
    #[inline]
    pub const fn unpack(raw: u32) -> Self {
        let kind = match raw >> 30 {
            0 => Kind::Data,
            1 => Kind::CreditOnly,
            2 => Kind::Probe,
            _ => Kind::ProbeAnswer,
        };
        Self {
            kind,
            credits: raw & CREDIT_MASK,
        }
    }
}

/// Raw fields of the 32-byte little-endian fragment header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Wire format version (byte 0, must be [`VERSION`]).
    pub version: u8,
    /// Fragment kind byte (byte 1).
    pub kind: u8,
    /// Traffic lane byte (byte 2).
    pub lane: u8,
    /// Flags byte (byte 3; bit 0 is [`FLAG_SEALED`]).
    pub flags: u8,
    /// Low 32 bits of the session identifier (bytes 4..8).
    pub session_low: u32,
    /// Monotonic SEND number in this session, lane and direction (bytes 8..16).
    pub send_number: u64,
    /// Sequence number of the first message that starts in or continues into this
    /// fragment (bytes 16..24).
    pub first_message: u64,
    /// Payload length in bytes (bytes 24..28).
    pub payload_len: u32,
    /// CRC-32C checksum for unsealed fragments, or 0 when sealed (bytes 28..32).
    pub crc: u32,
}

impl Header {
    /// Encodes the header into 32 little-endian bytes.
    pub fn encode(self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0] = self.version;
        out[1] = self.kind;
        out[2] = self.lane;
        out[3] = self.flags;
        out[4..8].copy_from_slice(&self.session_low.to_le_bytes());
        out[8..16].copy_from_slice(&self.send_number.to_le_bytes());
        out[16..24].copy_from_slice(&self.first_message.to_le_bytes());
        out[24..28].copy_from_slice(&self.payload_len.to_le_bytes());
        out[28..32].copy_from_slice(&self.crc.to_le_bytes());
        out
    }

    /// Decodes 32 little-endian bytes without validating field values.
    pub fn decode(bytes: &[u8; HEADER_LEN]) -> Self {
        Self {
            version: bytes[0],
            kind: bytes[1],
            lane: bytes[2],
            flags: bytes[3],
            session_low: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            send_number: u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]),
            first_message: u64::from_le_bytes([
                bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22],
                bytes[23],
            ]),
            payload_len: u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]),
            crc: u32::from_le_bytes([bytes[28], bytes[29], bytes[30], bytes[31]]),
        }
    }
}

/// Builds the 36-byte associated data: the 32-byte header followed by the
/// 4-byte immediate value in little-endian order.
#[inline]
pub fn associated_data(header: &[u8; HEADER_LEN], immediate: u32) -> [u8; AAD_LEN] {
    let mut aad = [0u8; AAD_LEN];
    aad[..HEADER_LEN].copy_from_slice(header);
    aad[HEADER_LEN..].copy_from_slice(&immediate.to_le_bytes());
    aad
}

/// Computes the CRC-32C for an unsealed fragment: header (with bytes 28..32
/// zeroed), followed by the 4-byte little-endian immediate value, followed by
/// `payload`.
pub fn fragment_crc(header: &[u8; HEADER_LEN], immediate: u32, payload: &[u8]) -> u32 {
    let mut aad = associated_data(header, immediate);
    aad[CRC_OFFSET..HEADER_LEN].fill(0);
    crc32c_append(crc32c(&aad), payload)
}

/// Authentication failed when opening a sealed fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused;

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sealed fragment failed authentication")
    }
}

impl std::error::Error for Refused {}

/// In-place sealing and opening for one session, traffic lane and direction.
///
/// The frame writer and reader draw every SEND number from the session's own
/// [`SendCounter`]; implementations must not reuse or invent numbers.
pub trait Seal {
    /// Seals `payload` in place for SEND `number` and associated data `aad`,
    /// writing the 16-byte authentication tag into `tag`.
    fn seal(
        &mut self,
        number: u64,
        aad: &[u8; AAD_LEN],
        payload: &mut [u8],
        tag: &mut [u8; TAG_LEN],
    );

    /// Authenticates `aad`, `payload` and `tag` for SEND `number`, opening
    /// `payload` in place on success. Returns [`Refused`] if authentication fails.
    fn open(
        &mut self,
        number: u64,
        aad: &[u8; AAD_LEN],
        payload: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Refused>;
}

/// Why a [`SendCounter`] refused to issue another SEND number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CounterClosed {
    /// A failed post ended the session; no further numbers may be drawn.
    SessionEnded,
    /// All 2^64 SEND numbers have been issued.
    Exhausted,
}

impl fmt::Display for CounterClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SessionEnded => f.write_str("the session ended; no SEND number may be reused"),
            Self::Exhausted => f.write_str("the SEND number counter is exhausted"),
        }
    }
}

impl std::error::Error for CounterClosed {}

/// Strict per-(session, traffic lane, direction) SEND-number counter.
///
/// Every SEND of every kind draws one number starting at 0. Once drawn, a
/// number is never returned. Calling [`Self::fail_post`] permanently closes the
/// counter so a retry after a failed post cannot reuse any number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SendCounter {
    next: Option<u64>,
    closed: bool,
}

impl SendCounter {
    /// Starts a fresh counter at 0.
    pub const fn new() -> Self {
        Self {
            next: Some(0),
            closed: false,
        }
    }

    /// Starts a counter at `start`, for tests exercising exhaustion near `u64::MAX`.
    #[cfg(test)]
    const fn starting_at(start: u64) -> Self {
        Self {
            next: Some(start),
            closed: false,
        }
    }

    /// Draws the next SEND number, advancing the counter.
    pub fn take(&mut self) -> Result<u64, CounterClosed> {
        if self.closed {
            return Err(CounterClosed::SessionEnded);
        }
        let number = self.next.ok_or(CounterClosed::Exhausted)?;
        self.next = number.checked_add(1);
        Ok(number)
    }

    /// Marks the session ended after a failed post. No further numbers can be drawn.
    pub fn fail_post(&mut self) {
        self.closed = true;
    }

    /// Next number that would be drawn if the counter is still open.
    pub const fn peek(&self) -> Option<u64> {
        if self.closed { None } else { self.next }
    }

    /// Whether the counter has been closed by a failed post.
    pub const fn is_closed(&self) -> bool {
        self.closed
    }
}

impl Default for SendCounter {
    fn default() -> Self {
        Self::new()
    }
}

/// Position inside a slice of messages being packed across one or more fragments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cursor {
    /// Index of the current message in the caller's slice.
    pub message: usize,
    /// Byte offset inside that message's wire framing (4-byte little-endian
    /// length prefix followed by the message bytes).
    pub offset: usize,
}

impl Cursor {
    /// Returns `true` when every message in a slice of `count` messages has been packed.
    #[inline]
    pub const fn is_done(self, count: usize) -> bool {
        self.message >= count
    }
}

/// Summary of one fragment written into a caller-supplied buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// Total wire bytes written into the buffer (header + payload + optional tag).
    pub len: u32,
    /// Host-order immediate value to pass to the verbs post call.
    pub immediate: u32,
    /// SEND number drawn from the session's counter.
    pub send_number: u64,
    /// First message sequence number placed in header bytes 16..24.
    pub first_message: u64,
    /// Payload bytes inside the fragment.
    pub payload_len: u32,
}

/// Why [`Writer`] refused to build a fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError {
    /// The session's SEND counter is closed or exhausted.
    Counter(CounterClosed),
    /// Presence of a [`Seal`] did not match whether the session is sealed.
    SealModeMismatch,
    /// The destination buffer is too small for the header, payload, and tag, or
    /// the payload exceeds the maximum fragment size.
    BufferTooSmall {
        /// Minimum bytes required.
        needed: usize,
        /// Bytes available (capped at [`FRAGMENT`]).
        available: usize,
    },
    /// A credit-only fragment may not carry a payload.
    CreditOnlyWithPayload,
    /// No messages remain at the given [`Cursor`].
    NoData,
    /// The cursor offset lies beyond the framed length of its current message.
    BadCursor,
    /// A framed message may not be empty.
    EmptyMessage,
    /// A message's length does not fit in a 32-bit length prefix.
    MessageTooLarge,
}

impl From<CounterClosed> for WriteError {
    fn from(err: CounterClosed) -> Self {
        Self::Counter(err)
    }
}

impl fmt::Display for WriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Counter(err) => err.fmt(f),
            Self::SealModeMismatch => {
                f.write_str("seal argument does not match the session's sealed mode")
            }
            Self::BufferTooSmall { needed, available } => {
                write!(
                    f,
                    "fragment needs {needed} bytes, only {available} available"
                )
            }
            Self::CreditOnlyWithPayload => f.write_str("a credit-only fragment takes no payload"),
            Self::NoData => f.write_str("no message bytes remain to write"),
            Self::BadCursor => f.write_str("cursor offset is past the current message"),
            Self::EmptyMessage => f.write_str("cannot frame an empty message"),
            Self::MessageTooLarge => f.write_str("message exceeds 32-bit framing length"),
        }
    }
}

impl std::error::Error for WriteError {}

/// Writes RDMA fragments for one session, traffic lane and outbound direction.
///
/// The writer owns the lane's [`SendCounter`] and outbound message sequence
/// number. Validation errors checked before writing leave the counter untouched;
/// once a SEND number is issued for a fragment, calling [`Self::post_failed`]
/// (or [`Self::record_post`] with an `Err`) permanently closes the writer so
/// that number can never be used again.
#[derive(Clone, Debug)]
pub struct Writer {
    session_low: u32,
    lane: Lane,
    sealed: bool,
    counter: SendCounter,
    next_message: u64,
}

impl Writer {
    /// Creates a writer for `session_low` (the low 32 bits of the session id),
    /// `lane`, and fixed `sealed` mode.
    pub const fn new(session_low: u32, lane: Lane, sealed: bool) -> Self {
        Self {
            session_low,
            lane,
            sealed,
            counter: SendCounter::new(),
            next_message: 0,
        }
    }

    /// Low 32 bits of the session identifier.
    #[inline]
    pub const fn session_low(&self) -> u32 {
        self.session_low
    }

    /// Traffic lane of this writer.
    #[inline]
    pub const fn lane(&self) -> Lane {
        self.lane
    }

    /// Whether this session is sealed.
    #[inline]
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Next SEND number if the counter is open.
    #[inline]
    pub const fn next_send(&self) -> Option<u64> {
        self.counter.peek()
    }

    /// Whether the writer has been closed after a failed post.
    #[inline]
    pub const fn is_closed(&self) -> bool {
        self.counter.is_closed()
    }

    /// Sequence number of the next message to start or continue.
    #[inline]
    pub const fn next_message(&self) -> u64 {
        self.next_message
    }

    /// Closes the writer after a post failed, ending the session for this lane.
    #[inline]
    pub fn post_failed(&mut self) {
        self.counter.fail_post();
    }

    /// Records the outcome of posting a fragment: closes the writer on `Err` so
    /// the fragment's SEND number is never reused, and returns `result`.
    #[inline]
    pub fn record_post<T, E>(&mut self, result: Result<T, E>) -> Result<T, E> {
        if result.is_err() {
            self.counter.fail_post();
        }
        result
    }

    /// Writes a credit-only fragment (32 bytes unsealed, 48 bytes sealed) into `buf`.
    pub fn write_credit_only(
        &mut self,
        buf: &mut [u8],
        credits: u32,
        seal: Option<&mut dyn Seal>,
    ) -> Result<Written, WriteError> {
        self.write_fragment(Kind::CreditOnly, 0, &[], credits, buf, seal)
    }

    /// Writes a setup probe fragment into `buf`.
    pub fn write_probe(
        &mut self,
        payload: &[u8],
        credits: u32,
        buf: &mut [u8],
        seal: Option<&mut dyn Seal>,
    ) -> Result<Written, WriteError> {
        self.write_fragment(Kind::Probe, 0, payload, credits, buf, seal)
    }

    /// Writes a probe-answer fragment into `buf`.
    pub fn write_probe_answer(
        &mut self,
        payload: &[u8],
        credits: u32,
        buf: &mut [u8],
        seal: Option<&mut dyn Seal>,
    ) -> Result<Written, WriteError> {
        self.write_fragment(Kind::ProbeAnswer, 0, payload, credits, buf, seal)
    }

    /// Writes a fragment of `kind` carrying raw `payload` bytes into `buf`.
    pub fn write_fragment(
        &mut self,
        kind: Kind,
        first_message: u64,
        payload: &[u8],
        credits: u32,
        buf: &mut [u8],
        seal: Option<&mut dyn Seal>,
    ) -> Result<Written, WriteError> {
        if kind == Kind::CreditOnly && !payload.is_empty() {
            return Err(WriteError::CreditOnlyWithPayload);
        }
        if seal.is_some() != self.sealed {
            return Err(WriteError::SealModeMismatch);
        }
        let available = buf.len().min(FRAGMENT as usize);
        let overhead = min_fragment_len(self.sealed);
        let Some(needed) = overhead.checked_add(payload.len()) else {
            return Err(WriteError::BufferTooSmall {
                needed: usize::MAX,
                available,
            });
        };
        if needed > available {
            return Err(WriteError::BufferTooSmall { needed, available });
        }
        let send_number = self.counter.take()?;
        let payload_end = HEADER_LEN + payload.len();
        buf[HEADER_LEN..payload_end].copy_from_slice(payload);
        let header = self.make_header(kind, send_number, first_message, payload.len() as u32);
        Ok(finalize_frame(
            header,
            Immediate::new(kind, credits).pack(),
            &mut buf[..needed],
            seal,
        ))
    }

    /// Packs framed messages from `messages` starting at `cursor` into one
    /// [`Kind::Data`] fragment in `buf`, splitting a message across calls when
    /// it does not fit.
    ///
    /// Each message is framed as a 4-byte little-endian length followed by its
    /// bytes, matching TCP link framing. `buf` is capped at [`FRAGMENT`].
    pub fn write_data<M: AsRef<[u8]>>(
        &mut self,
        messages: &[M],
        cursor: &mut Cursor,
        buf: &mut [u8],
        credits: u32,
        seal: Option<&mut dyn Seal>,
    ) -> Result<Written, WriteError> {
        if seal.is_some() != self.sealed {
            return Err(WriteError::SealModeMismatch);
        }
        let available = buf.len().min(FRAGMENT as usize);
        let overhead = min_fragment_len(self.sealed);
        if available <= overhead {
            return Err(WriteError::BufferTooSmall {
                needed: overhead + 1,
                available,
            });
        }
        if cursor.message >= messages.len() {
            return Err(WriteError::NoData);
        }
        // Validate the current message before drawing a SEND number.
        let first = messages[cursor.message].as_ref();
        validate_message(first)?;
        let first_framed = MESSAGE_LEN_PREFIX + first.len();
        if cursor.offset >= first_framed {
            return Err(WriteError::BadCursor);
        }

        let cap = available - overhead;
        let payload_buf = &mut buf[HEADER_LEN..HEADER_LEN + cap];
        let mut written = 0usize;
        let mut temp = *cursor;
        let mut completed_messages = 0u64;

        while written < cap && temp.message < messages.len() {
            let msg = messages[temp.message].as_ref();
            validate_message(msg)?;
            let len_bytes = (msg.len() as u32).to_le_bytes();
            let framed_len = MESSAGE_LEN_PREFIX + msg.len();
            if temp.offset >= framed_len {
                return Err(WriteError::BadCursor);
            }
            if temp.offset < MESSAGE_LEN_PREFIX {
                let take = (MESSAGE_LEN_PREFIX - temp.offset).min(cap - written);
                payload_buf[written..written + take]
                    .copy_from_slice(&len_bytes[temp.offset..temp.offset + take]);
                written += take;
                temp.offset += take;
            }
            if written < cap && temp.offset >= MESSAGE_LEN_PREFIX {
                let body_off = temp.offset - MESSAGE_LEN_PREFIX;
                let take = (msg.len() - body_off).min(cap - written);
                payload_buf[written..written + take]
                    .copy_from_slice(&msg[body_off..body_off + take]);
                written += take;
                temp.offset += take;
            }
            if temp.offset == framed_len {
                temp.message += 1;
                temp.offset = 0;
                completed_messages += 1;
            }
        }

        let send_number = self.counter.take()?;
        let first_message = self.next_message;
        *cursor = temp;
        self.next_message = self.next_message.wrapping_add(completed_messages);
        let total = overhead + written;
        let header = self.make_header(Kind::Data, send_number, first_message, written as u32);
        Ok(finalize_frame(
            header,
            Immediate::new(Kind::Data, credits).pack(),
            &mut buf[..total],
            seal,
        ))
    }

    const fn make_header(
        &self,
        kind: Kind,
        send_number: u64,
        first_message: u64,
        payload_len: u32,
    ) -> Header {
        Header {
            version: VERSION,
            kind: kind.as_u8(),
            lane: self.lane.as_u8(),
            flags: if self.sealed { FLAG_SEALED } else { 0 },
            session_low: self.session_low,
            send_number,
            first_message,
            payload_len,
            crc: 0,
        }
    }
}

fn finalize_frame(
    header: Header,
    immediate: u32,
    frame: &mut [u8],
    seal: Option<&mut dyn Seal>,
) -> Written {
    let payload_len = header.payload_len as usize;
    let mut header_bytes = header.encode();
    let payload_end = HEADER_LEN + payload_len;
    if let Some(seal) = seal {
        let aad = associated_data(&header_bytes, immediate);
        let (body_part, tag_part) = frame.split_at_mut(payload_end);
        let tag: &mut [u8; TAG_LEN] = tag_part
            .try_into()
            .expect("sealed frame ends with 16-byte tag");
        seal.seal(header.send_number, &aad, &mut body_part[HEADER_LEN..], tag);
        body_part[..HEADER_LEN].copy_from_slice(&header_bytes);
    } else {
        let crc = fragment_crc(&header_bytes, immediate, &frame[HEADER_LEN..payload_end]);
        header_bytes[CRC_OFFSET..HEADER_LEN].copy_from_slice(&crc.to_le_bytes());
        frame[..HEADER_LEN].copy_from_slice(&header_bytes);
    }
    Written {
        len: frame.len() as u32,
        immediate,
        send_number: header.send_number,
        first_message: header.first_message,
        payload_len: header.payload_len,
    }
}

fn validate_message(msg: &[u8]) -> Result<(), WriteError> {
    if msg.is_empty() {
        return Err(WriteError::EmptyMessage);
    }
    if u32::try_from(msg.len()).is_err() {
        return Err(WriteError::MessageTooLarge);
    }
    Ok(())
}

/// Non-cryptographic test [`Seal`] that records every `(key_epoch, number)` pair
/// it seals.
///
/// Transforms payload bytes with a deterministic keystream derived from
/// `(key, epoch, number)` and produces a 16-byte tag sensitive to every bit of
/// `key`, `epoch`, `number`, `aad`, and ciphertext. For tests and fuzzing only;
/// not cryptography.
#[cfg(any(test, feature = "rdma-stand-in"))]
#[derive(Clone, Debug)]
pub struct RecordingSeal {
    key: u64,
    epoch_len: u64,
    record: bool,
    sealed: Vec<(u64, u64)>,
}

#[cfg(any(test, feature = "rdma-stand-in"))]
impl RecordingSeal {
    /// Creates a recording test seal using `key` and `epoch_len` SENDs per epoch.
    ///
    /// # Panics
    ///
    /// Panics if `epoch_len` is zero.
    pub fn new(key: u64, epoch_len: u64) -> Self {
        assert!(epoch_len > 0, "epoch length must be positive");
        Self {
            key,
            epoch_len,
            record: true,
            sealed: Vec::new(),
        }
    }

    /// Creates a test seal with the standard [`EPOCH_FRAGMENTS`] cadence.
    pub fn with_default_epoch(key: u64) -> Self {
        Self::new(key, EPOCH_FRAGMENTS)
    }

    /// Creates a test seal that does not retain history in memory (for fuzzing).
    pub fn unrecorded(key: u64, epoch_len: u64) -> Self {
        assert!(epoch_len > 0, "epoch length must be positive");
        Self {
            key,
            epoch_len,
            record: false,
            sealed: Vec::new(),
        }
    }

    /// Epoch assigned to SEND `number` by this test seal.
    #[inline]
    pub const fn epoch_of(&self, number: u64) -> u64 {
        number / self.epoch_len
    }

    /// Every `(key_epoch, number)` pair passed to [`Seal::seal`], in call order.
    pub fn sealed_pairs(&self) -> &[(u64, u64)] {
        &self.sealed
    }

    fn keystream_xor(&self, epoch: u64, number: u64, data: &mut [u8]) {
        let mut state = mix64(self.key ^ mix64(epoch.wrapping_mul(0x9e37_79b9_7f4a_7c15)) ^ number);
        for chunk in data.chunks_mut(8) {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let word = mix64(state).to_le_bytes();
            for (dst, &mask) in chunk.iter_mut().zip(&word[..chunk.len()]) {
                *dst ^= mask;
            }
        }
    }

    fn compute_tag(
        &self,
        epoch: u64,
        number: u64,
        aad: &[u8; AAD_LEN],
        ciphertext: &[u8],
    ) -> [u8; TAG_LEN] {
        let mut h0 = mix64(self.key ^ 0x243f_6a88_85a3_08d3 ^ epoch);
        let mut h1 = mix64(self.key.rotate_left(17) ^ 0x1319_8a2e_0370_7344 ^ number);
        h0 = mix64(h0 ^ number);
        h1 = mix64(h1 ^ epoch ^ (ciphertext.len() as u64));
        absorb(&mut h0, &mut h1, aad);
        h0 = mix64(h0 ^ 0xa409_3822_299f_31d0);
        absorb(&mut h0, &mut h1, ciphertext);
        let mut tag = [0u8; TAG_LEN];
        tag[..8].copy_from_slice(&mix64(h0 ^ h1).to_le_bytes());
        tag[8..].copy_from_slice(&mix64(h1.wrapping_add(h0.rotate_left(29))).to_le_bytes());
        tag
    }
}

#[cfg(any(test, feature = "rdma-stand-in"))]
impl Seal for RecordingSeal {
    fn seal(
        &mut self,
        number: u64,
        aad: &[u8; AAD_LEN],
        payload: &mut [u8],
        tag: &mut [u8; TAG_LEN],
    ) {
        let epoch = self.epoch_of(number);
        if self.record {
            self.sealed.push((epoch, number));
        }
        self.keystream_xor(epoch, number, payload);
        *tag = self.compute_tag(epoch, number, aad, payload);
    }

    fn open(
        &mut self,
        number: u64,
        aad: &[u8; AAD_LEN],
        payload: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), Refused> {
        let epoch = self.epoch_of(number);
        let expected = self.compute_tag(epoch, number, aad, payload);
        if expected != *tag {
            return Err(Refused);
        }
        self.keystream_xor(epoch, number, payload);
        Ok(())
    }
}

#[cfg(any(test, feature = "rdma-stand-in"))]
#[inline]
fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[cfg(any(test, feature = "rdma-stand-in"))]
fn absorb(h0: &mut u64, h1: &mut u64, data: &[u8]) {
    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let word = u64::from_le_bytes(chunk.try_into().expect("8-byte chunk"));
        *h0 = mix64(*h0 ^ word);
        *h1 = mix64(h1.wrapping_add(word.rotate_left(13)));
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        let mut last = [0u8; 8];
        last[..tail.len()].copy_from_slice(tail);
        let word = u64::from_le_bytes(last) ^ ((tail.len() as u64) << 56);
        *h0 = mix64(*h0 ^ word);
        *h1 = mix64(h1.wrapping_add(word.rotate_left(7)));
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    fn message_from(sender: u16, len: usize, fill: u8) -> Vec<u8> {
        assert!(len >= MIN_MESSAGE_LEN);
        let mut msg = vec![fill; len];
        msg[SENDER_AT..SENDER_AT + 2].copy_from_slice(&sender.to_le_bytes());
        msg
    }

    #[test]
    fn header_layout_and_immediate_round_trip() {
        let hdr = Header {
            version: VERSION,
            kind: Kind::Probe.as_u8(),
            lane: Lane::Bulk.as_u8(),
            flags: FLAG_SEALED,
            session_low: 0x1234_5678,
            send_number: 0x0102_0304_0506_0708,
            first_message: 0x1112_1314_1516_1718,
            payload_len: 0x0000_0200,
            crc: 0xdead_beef,
        };
        let raw = hdr.encode();
        assert_eq!(raw.len(), 32);
        assert_eq!(raw[0], 1);
        assert_eq!(raw[1], 2);
        assert_eq!(raw[2], 2);
        assert_eq!(raw[3], 1);
        assert_eq!(&raw[4..8], &0x1234_5678u32.to_le_bytes());
        assert_eq!(&raw[8..16], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(&raw[16..24], &0x1112_1314_1516_1718u64.to_le_bytes());
        assert_eq!(&raw[24..28], &0x0000_0200u32.to_le_bytes());
        assert_eq!(&raw[28..32], &0xdead_beefu32.to_le_bytes());
        assert_eq!(Header::decode(&raw), hdr);

        for kind in Kind::ALL {
            let imm = Immediate::new(kind, CREDIT_MASK);
            assert_eq!(Immediate::unpack(imm.pack()), imm);
            let wrapped = Immediate::new(kind, 1 << 30);
            assert_eq!(wrapped.credits, 0);
            assert_eq!(Immediate::unpack(wrapped.pack()).kind, kind);
        }
    }

    #[test]
    fn credit_only_fragment_sizes_and_crc_cover_immediate() {
        let mut unsealed = Writer::new(0xabcd_0001, Lane::Protocol, false);
        let mut buf = [0u8; 64];
        let w = unsealed.write_credit_only(&mut buf, 19, None).unwrap();
        assert_eq!(w.len, 32);
        assert_eq!(w.payload_len, 0);
        assert_eq!(w.send_number, 0);
        assert_eq!(
            Immediate::unpack(w.immediate),
            Immediate::new(Kind::CreditOnly, 19)
        );
        let hdr = Header::decode(buf[..32].try_into().unwrap());
        assert_eq!(
            hdr.crc,
            fragment_crc(buf[..32].try_into().unwrap(), w.immediate, &[])
        );
        // Changing the immediate credit count changes the CRC.
        let altered_imm = Immediate::new(Kind::CreditOnly, 20).pack();
        assert_ne!(
            hdr.crc,
            fragment_crc(buf[..32].try_into().unwrap(), altered_imm, &[])
        );

        let mut sealed = Writer::new(0xabcd_0001, Lane::Control, true);
        let mut seal = RecordingSeal::with_default_epoch(7);
        let ws = sealed
            .write_credit_only(&mut buf, 5, Some(&mut seal))
            .unwrap();
        assert_eq!(ws.len, 48);
        assert_eq!(ws.payload_len, 0);
        let shdr = Header::decode(buf[..32].try_into().unwrap());
        assert_eq!(shdr.flags, FLAG_SEALED);
        assert_eq!(shdr.crc, 0);
    }

    #[test]
    fn writer_packs_multiple_messages_and_splits_across_fragments() {
        let m0 = message_from(3, 18, 0xaa);
        let m1 = message_from(3, 20, 0xbb);
        let m2 = message_from(3, 120, 0xcc);
        let messages = [m0.clone(), m1.clone(), m2.clone()];

        let mut writer = Writer::new(42, Lane::Bulk, false);
        let mut cursor = Cursor::default();
        // Capacity 32 header + 50 payload = 82 bytes: fits m0 (22) + m1 (24) + 4 prefix bytes of m2.
        let mut buf = [0u8; 82];
        let mut stream = Vec::new();
        let mut first_msgs = Vec::new();
        while !cursor.is_done(messages.len()) {
            let w = writer
                .write_data(&messages, &mut cursor, &mut buf, 1, None)
                .unwrap();
            first_msgs.push(w.first_message);
            stream.extend_from_slice(&buf[HEADER_LEN..HEADER_LEN + w.payload_len as usize]);
        }
        assert_eq!(first_msgs, vec![0, 2, 2, 2]);
        assert_eq!(writer.next_message(), 3);
        assert_eq!(writer.next_send(), Some(4));

        let mut expected = Vec::new();
        for m in &messages {
            expected.extend_from_slice(&(m.len() as u32).to_le_bytes());
            expected.extend_from_slice(m);
        }
        assert_eq!(stream, expected);
    }

    #[test]
    fn no_key_and_nonce_pair_repeats() {
        let mut writer = Writer::new(0x0102_0304, Lane::Protocol, true);
        let mut seal = RecordingSeal::new(0x55aa_55aa, 64);
        let mut buf = vec![0u8; 256];
        let msg = message_from(2, 32, 0x77);
        let messages = [msg];

        // Exercise 260 SENDs across 5 forced epochs (every 64 SENDs), mixing all four kinds.
        for step in 0..260u64 {
            let written = match step % 4 {
                0 => {
                    writer.write_probe(b"probe-nonce-bytes", step as u32, &mut buf, Some(&mut seal))
                }
                1 => writer.write_probe_answer(
                    b"answer-bytes",
                    step as u32,
                    &mut buf,
                    Some(&mut seal),
                ),
                2 => writer.write_credit_only(&mut buf, step as u32, Some(&mut seal)),
                _ => {
                    let mut cursor = Cursor::default();
                    writer.write_data(
                        &messages,
                        &mut cursor,
                        &mut buf,
                        step as u32,
                        Some(&mut seal),
                    )
                }
            }
            .unwrap();
            assert_eq!(written.send_number, step);
        }

        let pairs = seal.sealed_pairs();
        assert_eq!(pairs.len(), 260);
        let unique: HashSet<(u64, u64)> = pairs.iter().copied().collect();
        assert_eq!(unique.len(), pairs.len());
        // Verify epoch boundaries crossed every 64 SENDs.
        assert_eq!(pairs[0], (0, 0));
        assert_eq!(pairs[63], (0, 63));
        assert_eq!(pairs[64], (1, 64));
        assert_eq!(pairs[128], (2, 128));
        assert_eq!(pairs[255], (3, 255));
        assert_eq!(pairs[256], (4, 256));
    }

    #[test]
    fn send_counter_stops_at_u64_max_and_closes_on_failure() {
        let mut counter = SendCounter::starting_at(u64::MAX - 1);
        assert_eq!(counter.take(), Ok(u64::MAX - 1));
        assert_eq!(counter.take(), Ok(u64::MAX));
        assert_eq!(counter.take(), Err(CounterClosed::Exhausted));

        let mut writer = Writer::new(9, Lane::Control, true);
        let mut seal = RecordingSeal::new(11, 64);
        let mut buf = [0u8; 64];
        let w = writer
            .write_credit_only(&mut buf, 1, Some(&mut seal))
            .unwrap();
        assert_eq!(w.send_number, 0);
        let res: Result<(), &str> = writer.record_post(Err("post failed"));
        assert!(res.is_err());
        assert!(writer.is_closed());
        assert_eq!(writer.next_send(), None);
        assert_eq!(
            writer.write_credit_only(&mut buf, 1, Some(&mut seal)),
            Err(WriteError::Counter(CounterClosed::SessionEnded))
        );
        assert_eq!(seal.sealed_pairs(), &[(0, 0)]);
    }

    #[test]
    fn recording_seal_hides_plaintext_and_rejects_any_mutation() {
        let mut seal = RecordingSeal::new(0xfeed_face, 64);
        let aad = [0x33u8; AAD_LEN];
        let plain = b"known-secret-replica-message-bytes";
        let mut buf = plain.to_vec();
        let mut tag = [0u8; TAG_LEN];
        seal.seal(7, &aad, &mut buf, &mut tag);
        assert_ne!(&buf, plain);
        assert!(!buf.windows(8).any(|w| plain.windows(8).any(|p| p == w)));

        // Mutating aad fails to open and leaves ciphertext untouched.
        let mut bad_aad = aad;
        bad_aad[35] ^= 1;
        let saved = buf.clone();
        assert_eq!(seal.open(7, &bad_aad, &mut buf, &tag), Err(Refused));
        assert_eq!(buf, saved);

        // Mutating ciphertext fails.
        let mut bad_ct = buf.clone();
        bad_ct[0] ^= 0x80;
        assert_eq!(seal.open(7, &aad, &mut bad_ct, &tag), Err(Refused));

        // Mutating tag fails.
        let mut bad_tag = tag;
        bad_tag[15] ^= 1;
        assert_eq!(seal.open(7, &aad, &mut buf, &bad_tag), Err(Refused));

        // Wrong SEND number fails.
        assert_eq!(seal.open(8, &aad, &mut buf, &tag), Err(Refused));

        // Unmodified opens back to plaintext.
        assert_eq!(seal.open(7, &aad, &mut buf, &tag), Ok(()));
        assert_eq!(&buf, plain);
    }

    #[test]
    fn key_epoch_and_nonce_encoding() {
        assert_eq!(key_epoch(0), 0);
        assert_eq!(key_epoch(EPOCH_FRAGMENTS - 1), 0);
        assert_eq!(key_epoch(EPOCH_FRAGMENTS), 1);
        assert_eq!(
            nonce(0x0102_0304_0506_0708),
            [0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]
        );
    }
}
