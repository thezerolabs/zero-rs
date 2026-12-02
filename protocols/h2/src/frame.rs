//! HTTP/2 frames (RFC 9113 sections 4, 6 and 7): the numbers, reading a
//! frame header, and writing each kind of frame the carrier sends.

/// What a client sends before anything else (section 3.4).
pub(crate) const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The length of a frame header.
pub(crate) const HEADER_LEN: usize = 9;

/// The largest frame payload accepted. It is the SETTINGS_MAX_FRAME_SIZE
/// every connection starts with and the smallest the setting may be, and the
/// carrier never raises it.
pub(crate) const MAX_FRAME_SIZE: usize = 16_384;

/// The flow-control window every stream and connection starts with.
pub(crate) const DEFAULT_WINDOW: u32 = 65_535;

/// The largest a flow-control window may be.
pub(crate) const MAX_WINDOW: i64 = 0x7fff_ffff;

/// Frame types (section 6).
pub(crate) mod kind {
    pub(crate) const DATA: u8 = 0x0;
    pub(crate) const HEADERS: u8 = 0x1;
    pub(crate) const PRIORITY: u8 = 0x2;
    pub(crate) const RST_STREAM: u8 = 0x3;
    pub(crate) const SETTINGS: u8 = 0x4;
    pub(crate) const PUSH_PROMISE: u8 = 0x5;
    pub(crate) const PING: u8 = 0x6;
    pub(crate) const GOAWAY: u8 = 0x7;
    pub(crate) const WINDOW_UPDATE: u8 = 0x8;
    pub(crate) const CONTINUATION: u8 = 0x9;
}

/// Frame flags. A flag means something only on the frame types that define
/// it.
pub(crate) mod flag {
    pub(crate) const END_STREAM: u8 = 0x1;
    pub(crate) const ACK: u8 = 0x1;
    pub(crate) const END_HEADERS: u8 = 0x4;
    pub(crate) const PADDED: u8 = 0x8;
    pub(crate) const PRIORITY: u8 = 0x20;
}

/// Setting identifiers (section 6.5.2, and RFC 8441 for the last).
pub(crate) mod setting {
    pub(crate) const HEADER_TABLE_SIZE: u16 = 0x1;
    pub(crate) const ENABLE_PUSH: u16 = 0x2;
    pub(crate) const MAX_CONCURRENT_STREAMS: u16 = 0x3;
    pub(crate) const INITIAL_WINDOW_SIZE: u16 = 0x4;
    pub(crate) const MAX_FRAME_SIZE: u16 = 0x5;
    pub(crate) const MAX_HEADER_LIST_SIZE: u16 = 0x6;
    pub(crate) const ENABLE_CONNECT_PROTOCOL: u16 = 0x8;
}

/// Error codes (section 7), those the carrier sends.
pub(crate) mod error {
    pub(crate) const NO_ERROR: u32 = 0x0;
    pub(crate) const PROTOCOL_ERROR: u32 = 0x1;
    pub(crate) const INTERNAL_ERROR: u32 = 0x2;
    pub(crate) const FLOW_CONTROL_ERROR: u32 = 0x3;
    pub(crate) const SETTINGS_TIMEOUT: u32 = 0x4;
    pub(crate) const STREAM_CLOSED: u32 = 0x5;
    pub(crate) const FRAME_SIZE_ERROR: u32 = 0x6;
    pub(crate) const REFUSED_STREAM: u32 = 0x7;
    pub(crate) const CANCEL: u32 = 0x8;
    pub(crate) const COMPRESSION_ERROR: u32 = 0x9;
    pub(crate) const ENHANCE_YOUR_CALM: u32 = 0xb;
}

/// The nine octets in front of every frame (section 4.1).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct FrameHeader {
    /// The length of the payload.
    pub length: usize,
    /// The frame type.
    pub kind: u8,
    /// The flags.
    pub flags: u8,
    /// The stream the frame belongs to, without the reserved bit.
    pub stream: u32,
}

impl FrameHeader {
    /// Reads a frame header from the first nine octets of `bytes`, or
    /// nothing if there are fewer.
    pub(crate) fn parse(bytes: &[u8]) -> Option<FrameHeader> {
        let bytes = bytes.first_chunk::<HEADER_LEN>()?;
        Some(FrameHeader {
            length: usize::from(bytes[0]) << 16
                | usize::from(bytes[1]) << 8
                | usize::from(bytes[2]),
            kind: bytes[3],
            flags: bytes[4],
            stream: u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & 0x7fff_ffff,
        })
    }

    /// Whether `flag` is set.
    pub(crate) fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

/// Appends a frame header. `length` must fit in 24 bits, which every caller
/// ensures by never writing a payload above [`MAX_FRAME_SIZE`].
fn put_header(out: &mut Vec<u8>, length: usize, kind: u8, flags: u8, stream: u32) {
    debug_assert!(length <= MAX_FRAME_SIZE);
    out.extend_from_slice(&[
        (length >> 16) as u8,
        (length >> 8) as u8,
        length as u8,
        kind,
        flags,
    ]);
    out.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
}

/// Appends a SETTINGS frame with the given identifiers and values.
pub(crate) fn put_settings(out: &mut Vec<u8>, settings: &[(u16, u32)]) {
    put_header(out, settings.len() * 6, kind::SETTINGS, 0, 0);
    for (id, value) in settings {
        out.extend_from_slice(&id.to_be_bytes());
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// Appends the acknowledgement of a SETTINGS frame.
pub(crate) fn put_settings_ack(out: &mut Vec<u8>) {
    put_header(out, 0, kind::SETTINGS, flag::ACK, 0);
}

/// Appends the acknowledgement of a PING frame that carried `payload`.
pub(crate) fn put_ping_ack(out: &mut Vec<u8>, payload: &[u8; 8]) {
    put_header(out, 8, kind::PING, flag::ACK, 0);
    out.extend_from_slice(payload);
}

/// Appends a PING frame that asks for an answer.
pub(crate) fn put_ping(out: &mut Vec<u8>, payload: &[u8; 8]) {
    put_header(out, 8, kind::PING, 0, 0);
    out.extend_from_slice(payload);
}

/// Appends a RST_STREAM frame.
pub(crate) fn put_rst_stream(out: &mut Vec<u8>, stream: u32, code: u32) {
    put_header(out, 4, kind::RST_STREAM, 0, stream);
    out.extend_from_slice(&code.to_be_bytes());
}

/// Appends a GOAWAY frame. `debug` is text for whoever reads a trace of the
/// connection; it has no meaning in the protocol.
pub(crate) fn put_goaway(out: &mut Vec<u8>, last_stream: u32, code: u32, debug: &[u8]) {
    let debug = &debug[..debug.len().min(MAX_FRAME_SIZE - 8)];
    put_header(out, 8 + debug.len(), kind::GOAWAY, 0, 0);
    out.extend_from_slice(&(last_stream & 0x7fff_ffff).to_be_bytes());
    out.extend_from_slice(&code.to_be_bytes());
    out.extend_from_slice(debug);
}

/// Appends a WINDOW_UPDATE frame. Stream zero is the connection.
pub(crate) fn put_window_update(out: &mut Vec<u8>, stream: u32, increment: u32) {
    put_header(out, 4, kind::WINDOW_UPDATE, 0, stream);
    out.extend_from_slice(&(increment & 0x7fff_ffff).to_be_bytes());
}

/// Appends a DATA frame without padding. `data` must fit in one frame.
pub(crate) fn put_data(out: &mut Vec<u8>, stream: u32, data: &[u8], end_stream: bool) {
    let flags = if end_stream { flag::END_STREAM } else { 0 };
    put_header(out, data.len(), kind::DATA, flags, stream);
    out.extend_from_slice(data);
}

/// Appends a header block as a HEADERS frame, followed by as many
/// CONTINUATION frames as it takes to keep each within `max_frame`.
pub(crate) fn put_header_block(
    out: &mut Vec<u8>,
    stream: u32,
    block: &[u8],
    end_stream: bool,
    max_frame: usize,
) {
    let max_frame = max_frame.clamp(1, MAX_FRAME_SIZE);
    let mut kind = kind::HEADERS;
    let mut flags = if end_stream { flag::END_STREAM } else { 0 };
    let mut rest = block;
    loop {
        let (fragment, after) = rest.split_at(rest.len().min(max_frame));
        if after.is_empty() {
            flags |= flag::END_HEADERS;
        }
        put_header(out, fragment.len(), kind, flags, stream);
        out.extend_from_slice(fragment);
        if after.is_empty() {
            return;
        }
        rest = after;
        kind = kind::CONTINUATION;
        flags = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Splits `bytes` into frames.
    fn frames(mut bytes: &[u8]) -> Vec<(FrameHeader, &[u8])> {
        let mut list = Vec::new();
        while !bytes.is_empty() {
            let header = FrameHeader::parse(bytes).expect("a whole frame header");
            let (payload, rest) = bytes[HEADER_LEN..].split_at(header.length);
            list.push((header, payload));
            bytes = rest;
        }
        list
    }

    #[test]
    fn a_frame_header_is_read_as_the_rfc_lays_it_out() {
        let bytes = [0x01, 0x02, 0x03, 0x09, 0x05, 0xff, 0xff, 0xff, 0xff, 0xaa];
        let header = FrameHeader::parse(&bytes).unwrap();
        assert_eq!(header.length, 0x010203);
        assert_eq!(header.kind, kind::CONTINUATION);
        assert_eq!(header.flags, 0x05);
        assert_eq!(header.stream, 0x7fff_ffff, "the reserved bit is dropped");
        assert!(header.has(flag::END_HEADERS) && header.has(flag::END_STREAM));
        assert!(!header.has(flag::PADDED));
        for cut in 0..HEADER_LEN {
            assert_eq!(FrameHeader::parse(&bytes[..cut]), None);
        }
    }

    #[test]
    fn the_preface_is_the_one_in_the_rfc() {
        assert_eq!(PREFACE.len(), 24);
        assert_eq!(
            PREFACE,
            &[
                0x50, 0x52, 0x49, 0x20, 0x2a, 0x20, 0x48, 0x54, 0x54, 0x50, 0x2f, 0x32, 0x2e, 0x30,
                0x0d, 0x0a, 0x0d, 0x0a, 0x53, 0x4d, 0x0d, 0x0a, 0x0d, 0x0a
            ]
        );
    }

    #[test]
    fn control_frames_are_written_as_the_rfc_lays_them_out() {
        let mut out = Vec::new();
        put_settings(
            &mut out,
            &[
                (setting::ENABLE_PUSH, 0),
                (setting::INITIAL_WINDOW_SIZE, 65_536),
            ],
        );
        assert_eq!(
            out,
            [
                0, 0, 12, 4, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 4, 0, 1, 0, 0
            ]
        );

        out.clear();
        put_settings_ack(&mut out);
        assert_eq!(out, [0, 0, 0, 4, 1, 0, 0, 0, 0]);

        out.clear();
        put_ping_ack(&mut out, b"12345678");
        assert_eq!(out[..9], [0, 0, 8, 6, 1, 0, 0, 0, 0]);
        assert_eq!(&out[9..], b"12345678");

        out.clear();
        put_rst_stream(&mut out, 5, error::CANCEL);
        assert_eq!(out, [0, 0, 4, 3, 0, 0, 0, 0, 5, 0, 0, 0, 8]);

        out.clear();
        put_goaway(&mut out, 7, error::ENHANCE_YOUR_CALM, b"calm");
        assert_eq!(out[..9], [0, 0, 12, 7, 0, 0, 0, 0, 0]);
        assert_eq!(out[9..17], [0, 0, 0, 7, 0, 0, 0, 0x0b]);
        assert_eq!(&out[17..], b"calm");

        out.clear();
        put_window_update(&mut out, 3, 1000);
        assert_eq!(out, [0, 0, 4, 8, 0, 0, 0, 0, 3, 0, 0, 0x03, 0xe8]);

        out.clear();
        put_data(&mut out, 1, b"hi", true);
        assert_eq!(out, [0, 0, 2, 0, 1, 0, 0, 0, 1, b'h', b'i']);
        out.clear();
        put_data(&mut out, 1, b"", false);
        assert_eq!(out, [0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn a_header_block_that_fits_is_one_frame() {
        let mut out = Vec::new();
        put_header_block(&mut out, 3, b"abc", true, MAX_FRAME_SIZE);
        let list = frames(&out);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0.kind, kind::HEADERS);
        assert_eq!(list[0].0.flags, flag::END_STREAM | flag::END_HEADERS);
        assert_eq!(list[0].0.stream, 3);
        assert_eq!(list[0].1, b"abc");

        // An empty block is still a frame.
        out.clear();
        put_header_block(&mut out, 3, b"", false, MAX_FRAME_SIZE);
        assert_eq!(out, [0, 0, 0, 1, 4, 0, 0, 0, 3]);
    }

    #[test]
    fn a_longer_header_block_continues() {
        let block: Vec<u8> = (0..250u8).collect();
        for max_frame in [1usize, 7, 100, 125, 249, 250, 251] {
            for end_stream in [false, true] {
                let mut out = Vec::new();
                put_header_block(&mut out, 9, &block, end_stream, max_frame);
                let list = frames(&out);
                assert_eq!(list.len(), block.len().div_ceil(max_frame));
                let mut joined = Vec::new();
                for (i, (header, payload)) in list.iter().enumerate() {
                    let last = i == list.len() - 1;
                    assert_eq!(header.stream, 9);
                    assert!(payload.len() <= max_frame && !payload.is_empty());
                    assert_eq!(
                        header.kind,
                        if i == 0 {
                            kind::HEADERS
                        } else {
                            kind::CONTINUATION
                        }
                    );
                    assert_eq!(header.has(flag::END_HEADERS), last);
                    assert_eq!(header.flags & flag::END_STREAM != 0, i == 0 && end_stream);
                    joined.extend_from_slice(payload);
                }
                assert_eq!(joined, block);
            }
        }
    }

    #[test]
    fn a_frame_size_out_of_range_is_brought_into_it() {
        let block = vec![1u8; MAX_FRAME_SIZE + 10];
        let mut out = Vec::new();
        put_header_block(&mut out, 1, &block, false, usize::MAX);
        let list = frames(&out);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].1.len(), MAX_FRAME_SIZE);
        out.clear();
        put_header_block(&mut out, 1, &block[..3], false, 0);
        assert_eq!(frames(&out).len(), 3);
    }
}
