//! The peer's control stream (RFC 9114, sections 6.2.1 and 7.2).
//!
//! The stream is a sequence of frames, the first of which must be SETTINGS.
//! Nothing is buffered: each frame is read as it arrives, however it is
//! split, and frames of unknown types are skipped whatever their length.

use crate::error::{
    ConnectionError, H3_FRAME_ERROR, H3_FRAME_UNEXPECTED, H3_ID_ERROR, H3_MISSING_SETTINGS,
    H3_SETTINGS_ERROR,
};
use crate::frame::{self, FrameHeader, FrameHeaderReader, Settings, setting};
use crate::varint::VarIntReader;

/// Where the reader is within a frame.
#[derive(Debug)]
enum Body {
    /// Between frames.
    None,
    /// In a SETTINGS frame: pairs of identifier and value.
    Settings {
        left: u64,
        int: VarIntReader,
        /// The identifier whose value is being read.
        id: Option<u64>,
        /// One bit for each known setting already seen in this frame.
        seen: u8,
        settings: Settings,
    },
    /// In a frame whose payload is exactly one integer.
    Integer {
        ty: u64,
        left: u64,
        int: VarIntReader,
        started: bool,
    },
    /// In a frame that is ignored.
    Skip { left: u64 },
}

/// Reads the peer's control stream and remembers what it said.
#[derive(Debug)]
pub(crate) struct ControlStream {
    reader: FrameHeaderReader,
    body: Body,
    saw_settings: bool,
    settings: Option<Settings>,
    max_push_id: Option<u64>,
    goaway: Option<u64>,
}

impl ControlStream {
    /// A reader at the start of the stream, after its stream type.
    pub(crate) fn new() -> ControlStream {
        ControlStream {
            reader: FrameHeaderReader::new(),
            body: Body::None,
            saw_settings: false,
            settings: None,
            max_push_id: None,
            goaway: None,
        }
    }

    /// The peer's settings, once its SETTINGS frame has arrived in full.
    pub(crate) fn settings(&self) -> Option<&Settings> {
        self.settings.as_ref()
    }

    /// The push id of the last GOAWAY frame the peer sent, if it sent one.
    pub(crate) fn goaway(&self) -> Option<u64> {
        self.goaway
    }

    /// Reads the next bytes of the stream.
    pub(crate) fn feed(&mut self, mut input: &[u8]) -> Result<(), ConnectionError> {
        loop {
            match &mut self.body {
                Body::None => {
                    let Some(header) = self.reader.feed(&mut input) else {
                        return Ok(());
                    };
                    self.begin(header)?;
                }
                Body::Skip { left } => {
                    let take = (*left).min(input.len() as u64);
                    input = &input[take as usize..];
                    *left -= take;
                    if *left > 0 {
                        return Ok(());
                    }
                    self.body = Body::None;
                }
                Body::Integer {
                    ty,
                    left,
                    int,
                    started,
                } => {
                    let Some(&first) = input.first() else {
                        return Ok(());
                    };
                    // The frame must hold one integer and nothing else, and
                    // the integer's first byte says how long it is.
                    if !std::mem::replace(started, true) && 1u64 << (first >> 6) != *left {
                        return Err(ConnectionError::new(
                            H3_FRAME_ERROR,
                            "frame length does not match its integer",
                        ));
                    }
                    let take = (*left).min(input.len() as u64) as usize;
                    let (mut bytes, rest) = input.split_at(take);
                    input = rest;
                    *left -= take as u64;
                    let Some(value) = int.feed(&mut bytes) else {
                        return Ok(());
                    };
                    let ty = *ty;
                    self.body = Body::None;
                    self.integer_frame(ty, value)?;
                }
                Body::Settings {
                    left,
                    int,
                    id,
                    seen,
                    settings,
                } => {
                    while *left > 0 {
                        if input.is_empty() {
                            return Ok(());
                        }
                        let take = (*left).min(input.len() as u64) as usize;
                        let mut bytes = &input[..take];
                        let value = int.feed(&mut bytes);
                        let used = take - bytes.len();
                        input = &input[used..];
                        *left -= used as u64;
                        let Some(value) = value else {
                            continue;
                        };
                        match id.take() {
                            None => *id = Some(value),
                            Some(id) => apply_setting(id, value, seen, settings)?,
                        }
                    }
                    if int.is_partial() || id.is_some() {
                        return Err(ConnectionError::new(
                            H3_FRAME_ERROR,
                            "SETTINGS frame ends inside a setting",
                        ));
                    }
                    self.settings = Some(*settings);
                    self.body = Body::None;
                }
            }
        }
    }

    /// Decides what to do with a frame from its header.
    fn begin(&mut self, header: FrameHeader) -> Result<(), ConnectionError> {
        if !self.saw_settings && header.ty != frame::SETTINGS {
            return Err(ConnectionError::new(
                H3_MISSING_SETTINGS,
                "control stream does not start with SETTINGS",
            ));
        }
        match header.ty {
            frame::SETTINGS => {
                if self.saw_settings {
                    return Err(ConnectionError::new(
                        H3_FRAME_UNEXPECTED,
                        "second SETTINGS frame",
                    ));
                }
                self.saw_settings = true;
                self.body = Body::Settings {
                    left: header.len,
                    int: VarIntReader::new(),
                    id: None,
                    seen: 0,
                    settings: Settings::default(),
                };
            }
            frame::DATA | frame::HEADERS | frame::PUSH_PROMISE => {
                return Err(ConnectionError::new(
                    H3_FRAME_UNEXPECTED,
                    "frame not allowed on the control stream",
                ));
            }
            ty if frame::is_reserved(ty) => {
                return Err(ConnectionError::new(
                    H3_FRAME_UNEXPECTED,
                    "HTTP/2 frame type",
                ));
            }
            frame::GOAWAY | frame::MAX_PUSH_ID | frame::CANCEL_PUSH => {
                if !matches!(header.len, 1 | 2 | 4 | 8) {
                    return Err(ConnectionError::new(
                        H3_FRAME_ERROR,
                        "frame length does not match its integer",
                    ));
                }
                self.body = Body::Integer {
                    ty: header.ty,
                    left: header.len,
                    int: VarIntReader::new(),
                    started: false,
                };
            }
            _ => {
                if header.len > 0 {
                    self.body = Body::Skip { left: header.len };
                }
            }
        }
        Ok(())
    }

    /// Handles a complete GOAWAY, MAX_PUSH_ID or CANCEL_PUSH frame. This
    /// endpoint is a server that never pushes, so none of them changes what
    /// it does; they are only checked.
    fn integer_frame(&mut self, ty: u64, value: u64) -> Result<(), ConnectionError> {
        match ty {
            frame::GOAWAY => {
                if self.goaway.is_some_and(|last| value > last) {
                    return Err(ConnectionError::new(
                        H3_ID_ERROR,
                        "GOAWAY identifier went up",
                    ));
                }
                self.goaway = Some(value);
            }
            frame::MAX_PUSH_ID => {
                if self.max_push_id.is_some_and(|last| value < last) {
                    return Err(ConnectionError::new(H3_ID_ERROR, "MAX_PUSH_ID went down"));
                }
                self.max_push_id = Some(value);
            }
            // CANCEL_PUSH can only name a push that was promised, and none
            // ever is.
            _ => {
                return Err(ConnectionError::new(
                    H3_ID_ERROR,
                    "CANCEL_PUSH for a push that was never promised",
                ));
            }
        }
        Ok(())
    }
}

/// Records one setting of a SETTINGS frame.
fn apply_setting(
    id: u64,
    value: u64,
    seen: &mut u8,
    settings: &mut Settings,
) -> Result<(), ConnectionError> {
    if setting::is_reserved(id) {
        return Err(ConnectionError::new(
            H3_SETTINGS_ERROR,
            "HTTP/2 setting identifier",
        ));
    }
    let bit = match id {
        setting::QPACK_MAX_TABLE_CAPACITY => 1,
        setting::MAX_FIELD_SECTION_SIZE => 2,
        setting::QPACK_BLOCKED_STREAMS => 4,
        setting::ENABLE_CONNECT_PROTOCOL => 8,
        // Settings this endpoint does not know are ignored.
        _ => return Ok(()),
    };
    if *seen & bit != 0 {
        return Err(ConnectionError::new(
            H3_SETTINGS_ERROR,
            "setting sent twice",
        ));
    }
    *seen |= bit;
    match id {
        setting::QPACK_MAX_TABLE_CAPACITY => settings.qpack_max_table_capacity = value,
        setting::MAX_FIELD_SECTION_SIZE => settings.max_field_section_size = Some(value),
        setting::QPACK_BLOCKED_STREAMS => settings.qpack_blocked_streams = value,
        _ => {
            if value > 1 {
                return Err(ConnectionError::new(
                    H3_SETTINGS_ERROR,
                    "SETTINGS_ENABLE_CONNECT_PROTOCOL is neither 0 nor 1",
                ));
            }
            settings.enable_connect_protocol = value == 1;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::H3_NO_ERROR;
    use crate::varint;

    fn settings_frame(pairs: &[(u64, u64)]) -> Vec<u8> {
        let mut payload = Vec::new();
        for &(id, value) in pairs {
            varint::encode(id, &mut payload);
            varint::encode(value, &mut payload);
        }
        let mut out = Vec::new();
        frame::encode_frame(frame::SETTINGS, &payload, &mut out);
        out
    }

    fn integer_frame(ty: u64, value: u64) -> Vec<u8> {
        let mut payload = Vec::new();
        varint::encode(value, &mut payload);
        let mut out = Vec::new();
        frame::encode_frame(ty, &payload, &mut out);
        out
    }

    /// Feeds `wire` whole and returns the error code, or `H3_NO_ERROR`.
    fn outcome(wire: &[u8]) -> u64 {
        let mut stream = ControlStream::new();
        match stream.feed(wire) {
            Ok(()) => H3_NO_ERROR,
            Err(e) => e.code,
        }
    }

    fn after_settings(rest: &[u8]) -> u64 {
        let mut wire = settings_frame(&[]);
        wire.extend_from_slice(rest);
        outcome(&wire)
    }

    #[test]
    fn settings_are_recorded_with_defaults_for_the_rest() {
        let mut stream = ControlStream::new();
        assert!(stream.settings().is_none());
        stream
            .feed(&settings_frame(&[
                (setting::QPACK_MAX_TABLE_CAPACITY, 4096),
                (0x21, 7),
                (setting::MAX_FIELD_SECTION_SIZE, 262_144),
                (setting::QPACK_BLOCKED_STREAMS, 100),
                (0x33, 1),
                (setting::ENABLE_CONNECT_PROTOCOL, 1),
            ]))
            .unwrap();
        assert_eq!(
            stream.settings(),
            Some(&Settings {
                qpack_max_table_capacity: 4096,
                max_field_section_size: Some(262_144),
                qpack_blocked_streams: 100,
                enable_connect_protocol: true,
            })
        );
        let mut stream = ControlStream::new();
        stream.feed(&settings_frame(&[])).unwrap();
        assert_eq!(stream.settings(), Some(&Settings::default()));
    }

    #[test]
    fn the_stream_may_be_split_anywhere() {
        let mut wire = settings_frame(&[
            (setting::MAX_FIELD_SECTION_SIZE, 100_000),
            (0x1f * 5 + 0x21, 1 << 40),
        ]);
        wire.extend(integer_frame(frame::MAX_PUSH_ID, 300));
        frame::encode_frame(0x0f_0700, &[0xaa; 40], &mut wire);
        frame::encode_frame(0x21, &[], &mut wire);
        wire.extend(integer_frame(frame::GOAWAY, 1 << 20));
        wire.extend(integer_frame(frame::GOAWAY, 4));
        let check = |stream: &ControlStream| {
            assert_eq!(
                stream.settings().unwrap().max_field_section_size,
                Some(100_000)
            );
            assert_eq!(stream.goaway(), Some(4));
            assert_eq!(stream.max_push_id, Some(300));
        };
        for cut in 0..=wire.len() {
            let mut stream = ControlStream::new();
            stream.feed(&wire[..cut]).unwrap();
            stream.feed(&wire[cut..]).unwrap();
            check(&stream);
        }
        let mut stream = ControlStream::new();
        for byte in &wire {
            stream.feed(std::slice::from_ref(byte)).unwrap();
        }
        check(&stream);
    }

    #[test]
    fn the_first_frame_must_be_settings() {
        assert_eq!(
            outcome(&integer_frame(frame::GOAWAY, 0)),
            H3_MISSING_SETTINGS
        );
        assert_eq!(
            outcome(&integer_frame(frame::MAX_PUSH_ID, 0)),
            H3_MISSING_SETTINGS
        );
        // An unknown frame does not count as the first frame.
        assert_eq!(outcome(&[0x21, 0x00]), H3_MISSING_SETTINGS);
        assert_eq!(outcome(&[0x00, 0x00]), H3_MISSING_SETTINGS);
        // The error is raised as soon as the header is in.
        let mut stream = ControlStream::new();
        assert!(stream.feed(&[0x07]).is_ok());
        assert_eq!(stream.feed(&[0x01]).unwrap_err().code, H3_MISSING_SETTINGS);
    }

    #[test]
    fn a_second_settings_frame_is_unexpected() {
        assert_eq!(after_settings(&settings_frame(&[])), H3_FRAME_UNEXPECTED);
    }

    #[test]
    fn request_frames_and_http2_frames_are_unexpected() {
        for ty in [frame::DATA, frame::HEADERS, frame::PUSH_PROMISE] {
            assert_eq!(after_settings(&[ty as u8, 0x00]), H3_FRAME_UNEXPECTED);
        }
        for ty in [0x02u8, 0x06, 0x08, 0x09] {
            assert_eq!(after_settings(&[ty, 0x00]), H3_FRAME_UNEXPECTED);
        }
    }

    #[test]
    fn unknown_frames_are_skipped_whatever_their_size() {
        let mut stream = ControlStream::new();
        stream.feed(&settings_frame(&[])).unwrap();
        let mut header = Vec::new();
        // A PRIORITY_UPDATE frame, which has a four-byte type.
        frame::encode_header(0x0f_0700, 3, &mut header);
        stream.feed(&header).unwrap();
        stream.feed(&[0x00, b'u', b'=']).unwrap();
        // A frame far larger than anything that would be buffered.
        header.clear();
        frame::encode_header(0x1f * 1000 + 0x21, 5_000_000, &mut header);
        stream.feed(&header).unwrap();
        let chunk = [0u8; 50_000];
        for _ in 0..100 {
            stream.feed(&chunk).unwrap();
        }
        // The next frame is read as a frame.
        stream.feed(&integer_frame(frame::GOAWAY, 8)).unwrap();
        assert_eq!(stream.goaway(), Some(8));
    }

    #[test]
    fn settings_that_http2_used_are_errors() {
        for id in [0x00, 0x02, 0x03, 0x04, 0x05] {
            assert_eq!(outcome(&settings_frame(&[(id, 0)])), H3_SETTINGS_ERROR);
        }
        // Also after settings that are fine.
        assert_eq!(
            outcome(&settings_frame(&[
                (setting::QPACK_BLOCKED_STREAMS, 1),
                (0x04, 65_535)
            ])),
            H3_SETTINGS_ERROR
        );
    }

    #[test]
    fn a_known_setting_sent_twice_is_an_error() {
        for id in [
            setting::QPACK_MAX_TABLE_CAPACITY,
            setting::MAX_FIELD_SECTION_SIZE,
            setting::QPACK_BLOCKED_STREAMS,
            setting::ENABLE_CONNECT_PROTOCOL,
        ] {
            assert_eq!(
                outcome(&settings_frame(&[(id, 0), (id, 0)])),
                H3_SETTINGS_ERROR
            );
        }
        // Unknown ones are ignored each time.
        assert_eq!(
            outcome(&settings_frame(&[(0x21, 0), (0x21, 1)])),
            H3_NO_ERROR
        );
    }

    #[test]
    fn enable_connect_protocol_is_zero_or_one() {
        let value = |v| outcome(&settings_frame(&[(setting::ENABLE_CONNECT_PROTOCOL, v)]));
        assert_eq!(value(0), H3_NO_ERROR);
        assert_eq!(value(1), H3_NO_ERROR);
        assert_eq!(value(2), H3_SETTINGS_ERROR);
    }

    #[test]
    fn a_settings_frame_that_ends_inside_a_setting_is_a_frame_error() {
        // An identifier without a value.
        assert_eq!(outcome(&[0x04, 0x01, 0x06]), H3_FRAME_ERROR);
        // A value cut short: a four-byte integer with two bytes of room.
        assert_eq!(outcome(&[0x04, 0x03, 0x06, 0x80, 0x01]), H3_FRAME_ERROR);
        // An identifier cut short.
        assert_eq!(outcome(&[0x04, 0x01, 0x40]), H3_FRAME_ERROR);
    }

    #[test]
    fn goaway_may_only_go_down() {
        let mut stream = ControlStream::new();
        stream.feed(&settings_frame(&[])).unwrap();
        stream.feed(&integer_frame(frame::GOAWAY, 10)).unwrap();
        stream.feed(&integer_frame(frame::GOAWAY, 10)).unwrap();
        stream.feed(&integer_frame(frame::GOAWAY, 3)).unwrap();
        assert_eq!(stream.goaway(), Some(3));
        assert_eq!(
            stream
                .feed(&integer_frame(frame::GOAWAY, 4))
                .unwrap_err()
                .code,
            H3_ID_ERROR
        );
    }

    #[test]
    fn max_push_id_may_only_go_up() {
        let mut stream = ControlStream::new();
        stream.feed(&settings_frame(&[])).unwrap();
        stream.feed(&integer_frame(frame::MAX_PUSH_ID, 5)).unwrap();
        stream.feed(&integer_frame(frame::MAX_PUSH_ID, 5)).unwrap();
        stream.feed(&integer_frame(frame::MAX_PUSH_ID, 9)).unwrap();
        assert_eq!(
            stream
                .feed(&integer_frame(frame::MAX_PUSH_ID, 8))
                .unwrap_err()
                .code,
            H3_ID_ERROR
        );
    }

    #[test]
    fn cancel_push_names_a_push_that_does_not_exist() {
        assert_eq!(
            after_settings(&integer_frame(frame::CANCEL_PUSH, 0)),
            H3_ID_ERROR
        );
        let mut wire = integer_frame(frame::MAX_PUSH_ID, 100);
        wire.extend(integer_frame(frame::CANCEL_PUSH, 1));
        assert_eq!(after_settings(&wire), H3_ID_ERROR);
    }

    #[test]
    fn integer_frames_must_hold_exactly_one_integer() {
        for ty in [frame::GOAWAY, frame::MAX_PUSH_ID, frame::CANCEL_PUSH] {
            let ty = ty as u8;
            // No payload.
            assert_eq!(after_settings(&[ty, 0x00]), H3_FRAME_ERROR);
            // A payload no integer can have.
            assert_eq!(after_settings(&[ty, 0x03, 0, 0, 0]), H3_FRAME_ERROR);
            // A one-byte integer followed by something else.
            assert_eq!(after_settings(&[ty, 0x02, 0x01, 0x01]), H3_FRAME_ERROR);
            // A two-byte integer in a one-byte payload.
            assert_eq!(after_settings(&[ty, 0x01, 0x40]), H3_FRAME_ERROR);
        }
        // Longer encodings than needed are fine if they fill the frame.
        assert_eq!(
            after_settings(&[0x07, 0x08, 0xc0, 0, 0, 0, 0, 0, 0, 0x04]),
            H3_NO_ERROR
        );
    }

    #[test]
    fn pseudo_random_input_never_panics() {
        let mut state = 0x0123_4567_89ab_cdefu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..20_000 {
            let mut input: Vec<u8> = (0..next() % 64).map(|_| next() as u8).collect();
            // Most inputs get past the first frame.
            if round % 4 != 0 {
                let mut wire = settings_frame(&[]);
                wire.append(&mut input);
                input = wire;
            }
            let mut stream = ControlStream::new();
            for chunk in input.chunks(1 + (next() % 7) as usize) {
                if stream.feed(chunk).is_err() {
                    break;
                }
            }
        }
    }
}
