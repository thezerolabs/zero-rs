//! HTTP/3 frames and stream types (RFC 9114, sections 6.2 and 7).
//!
//! Every frame is a type, a length and that many bytes of payload. The type
//! and the length are variable-length integers.

use crate::varint::{self, VarIntReader};

/// A DATA frame: a piece of a message body, or of a tunnel.
pub const DATA: u64 = 0x00;
/// A HEADERS frame: an encoded field section.
pub const HEADERS: u64 = 0x01;
/// A CANCEL_PUSH frame.
pub const CANCEL_PUSH: u64 = 0x03;
/// A SETTINGS frame.
pub const SETTINGS: u64 = 0x04;
/// A PUSH_PROMISE frame.
pub const PUSH_PROMISE: u64 = 0x05;
/// A GOAWAY frame.
pub const GOAWAY: u64 = 0x07;
/// A MAX_PUSH_ID frame.
pub const MAX_PUSH_ID: u64 = 0x0d;

/// Whether `ty` is one of the frame types HTTP/2 used that have no
/// counterpart in HTTP/3: PRIORITY, PING, WINDOW_UPDATE and CONTINUATION.
/// Receiving one is a connection error.
pub fn is_reserved(ty: u64) -> bool {
    matches!(ty, 0x02 | 0x06 | 0x08 | 0x09)
}

/// The types a one-way stream announces in its first bytes (RFC 9114,
/// section 6.2; RFC 9204, section 4.2).
pub mod stream_type {
    /// The control stream.
    pub const CONTROL: u64 = 0x00;
    /// A push stream. Only a server may open one.
    pub const PUSH: u64 = 0x01;
    /// The QPACK encoder stream.
    pub const QPACK_ENCODER: u64 = 0x02;
    /// The QPACK decoder stream.
    pub const QPACK_DECODER: u64 = 0x03;
}

/// Setting identifiers (RFC 9114, section 7.2.4.1; RFC 9204, section 5;
/// RFC 9220, section 3).
pub mod setting {
    /// The largest dynamic table the sender's QPACK decoder allows.
    pub const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
    /// The largest field section the sender accepts.
    pub const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
    /// How many streams the sender allows to be blocked on the dynamic table.
    pub const QPACK_BLOCKED_STREAMS: u64 = 0x07;
    /// Whether the sender accepts extended CONNECT requests.
    pub const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
    /// An identifier with no meaning: one of those of the form
    /// `0x1f * N + 0x21`, here with N = 0. Every endpoint is asked to send
    /// one such setting, so that the rule that unknown settings are ignored
    /// is exercised on every connection.
    pub const IGNORED: u64 = 0x21;

    /// Whether `id` is reserved: zero, and the HTTP/2 settings that have no
    /// counterpart in HTTP/3. Receiving one is a connection error.
    pub fn is_reserved(id: u64) -> bool {
        matches!(id, 0x00 | 0x02 | 0x03 | 0x04 | 0x05)
    }
}

/// The start of a frame.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    /// The frame type.
    pub ty: u64,
    /// The length of the payload in bytes.
    pub len: u64,
}

/// Appends a frame header to `out`.
pub fn encode_header(ty: u64, len: u64, out: &mut Vec<u8>) {
    varint::encode(ty, out);
    varint::encode(len, out);
}

/// Appends a whole frame to `out`.
pub fn encode_frame(ty: u64, payload: &[u8], out: &mut Vec<u8>) {
    encode_header(ty, payload.len() as u64, out);
    out.extend_from_slice(payload);
}

/// Reads frame headers from input that arrives in pieces.
///
/// One reader reads any number of headers. Between two of them the caller
/// consumes the payload of the first.
#[derive(Clone, Debug, Default)]
pub struct FrameHeaderReader {
    /// The type, once it has been read.
    ty: Option<u64>,
    int: VarIntReader,
}

impl FrameHeaderReader {
    /// A reader at the start of a frame.
    pub const fn new() -> FrameHeaderReader {
        FrameHeaderReader {
            ty: None,
            int: VarIntReader::new(),
        }
    }

    /// Takes bytes from the front of `input` until one frame header is
    /// complete, and moves `input` past the bytes taken.
    ///
    /// Returns the header, or `None` if `input` ran out first. In that case
    /// `input` is left empty and the next call continues the same header.
    pub fn feed(&mut self, input: &mut &[u8]) -> Option<FrameHeader> {
        let ty = match self.ty {
            Some(ty) => ty,
            None => {
                let ty = self.int.feed(input)?;
                self.ty = Some(ty);
                ty
            }
        };
        let len = self.int.feed(input)?;
        self.ty = None;
        Some(FrameHeader { ty, len })
    }

    /// Whether the reader is in the middle of a frame header.
    pub fn is_partial(&self) -> bool {
        self.ty.is_some() || self.int.is_partial()
    }
}

/// The settings one endpoint announced, with the protocol's defaults for
/// those it left out.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct Settings {
    /// `SETTINGS_QPACK_MAX_TABLE_CAPACITY`. Zero if not sent.
    pub qpack_max_table_capacity: u64,
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`. `None`, meaning no limit, if not
    /// sent.
    pub max_field_section_size: Option<u64>,
    /// `SETTINGS_QPACK_BLOCKED_STREAMS`. Zero if not sent.
    pub qpack_blocked_streams: u64,
    /// `SETTINGS_ENABLE_CONNECT_PROTOCOL`. False if not sent.
    pub enable_connect_protocol: bool,
}

impl Settings {
    /// Appends a SETTINGS frame to `out` that states every one of these
    /// settings, except a field section limit of `None`, and ends with
    /// [`setting::IGNORED`], the setting without a meaning that RFC 9114
    /// asks every endpoint to include.
    pub fn encode_frame(&self, out: &mut Vec<u8>) {
        let mut payload = Vec::with_capacity(16);
        varint::encode(setting::QPACK_MAX_TABLE_CAPACITY, &mut payload);
        varint::encode(self.qpack_max_table_capacity, &mut payload);
        varint::encode(setting::QPACK_BLOCKED_STREAMS, &mut payload);
        varint::encode(self.qpack_blocked_streams, &mut payload);
        if let Some(size) = self.max_field_section_size {
            varint::encode(setting::MAX_FIELD_SECTION_SIZE, &mut payload);
            varint::encode(size, &mut payload);
        }
        varint::encode(setting::ENABLE_CONNECT_PROTOCOL, &mut payload);
        varint::encode(u64::from(self.enable_connect_protocol), &mut payload);
        varint::encode(setting::IGNORED, &mut payload);
        varint::encode(0, &mut payload);
        encode_frame(SETTINGS, &payload, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_is_type_length_payload() {
        let mut out = Vec::new();
        encode_frame(DATA, b"hello", &mut out);
        assert_eq!(out, b"\x00\x05hello");
        out.clear();
        // A type and a length that each need more than one byte.
        encode_header(0x0f_0700, 300, &mut out);
        assert_eq!(out, [0x80, 0x0f, 0x07, 0x00, 0x41, 0x2c]);
    }

    #[test]
    fn the_reader_accepts_a_header_split_anywhere() {
        let mut wire = Vec::new();
        encode_header(0x0f_0700, 300, &mut wire);
        let expected = FrameHeader {
            ty: 0x0f_0700,
            len: 300,
        };
        for cut in 0..=wire.len() {
            let mut reader = FrameHeaderReader::new();
            let mut first = &wire[..cut];
            let mut second = &wire[cut..];
            let early = reader.feed(&mut first);
            assert!(first.is_empty());
            if cut == wire.len() {
                assert_eq!(early, Some(expected));
                continue;
            }
            assert_eq!(early, None);
            assert_eq!(reader.is_partial(), cut > 0, "cut at {cut}");
            assert_eq!(reader.feed(&mut second), Some(expected));
            assert!(second.is_empty() && !reader.is_partial());
        }
    }

    #[test]
    fn the_reader_reads_frames_one_byte_at_a_time() {
        let mut wire = Vec::new();
        encode_frame(HEADERS, &[1, 2, 3], &mut wire);
        encode_frame(0x21, &[], &mut wire);
        encode_frame(DATA, &[9; 70], &mut wire);
        let mut reader = FrameHeaderReader::new();
        let mut frames = Vec::new();
        let mut skip = 0u64;
        for byte in &wire {
            if skip > 0 {
                skip -= 1;
                continue;
            }
            let mut input = std::slice::from_ref(byte);
            if let Some(header) = reader.feed(&mut input) {
                skip = header.len;
                frames.push(header);
            }
        }
        let header = |ty, len| FrameHeader { ty, len };
        assert_eq!(
            frames,
            [header(HEADERS, 3), header(0x21, 0), header(DATA, 70)]
        );
        assert!(!reader.is_partial());
    }

    #[test]
    fn the_reader_leaves_the_payload_in_the_input() {
        let mut wire = Vec::new();
        encode_frame(DATA, b"abc", &mut wire);
        let mut reader = FrameHeaderReader::new();
        let mut input = &wire[..];
        assert_eq!(
            reader.feed(&mut input),
            Some(FrameHeader { ty: DATA, len: 3 })
        );
        assert_eq!(input, b"abc");
    }

    #[test]
    fn settings_are_written_as_identifier_value_pairs() {
        let settings = Settings {
            qpack_max_table_capacity: 0,
            max_field_section_size: Some(65_536),
            qpack_blocked_streams: 0,
            enable_connect_protocol: true,
        };
        let mut out = Vec::new();
        settings.encode_frame(&mut out);
        assert_eq!(
            out,
            [
                0x04, 0x0d, 0x01, 0x00, 0x07, 0x00, 0x06, 0x80, 0x01, 0x00, 0x00, 0x08, 0x01, 0x21,
                0x00
            ]
        );
        out.clear();
        Settings::default().encode_frame(&mut out);
        assert_eq!(
            out,
            [0x04, 0x08, 0x01, 0x00, 0x07, 0x00, 0x08, 0x00, 0x21, 0x00]
        );
    }

    #[test]
    fn reserved_types_and_settings_are_the_ones_http2_used() {
        for ty in 0..0x40 {
            assert_eq!(is_reserved(ty), [0x02, 0x06, 0x08, 0x09].contains(&ty));
        }
        for id in 0..0x40 {
            assert_eq!(setting::is_reserved(id), [0, 2, 3, 4, 5].contains(&id));
        }
        // The setting sent to be ignored is of the form the protocol sets
        // aside for that.
        assert_eq!((setting::IGNORED - 0x21) % 0x1f, 0);
    }
}
