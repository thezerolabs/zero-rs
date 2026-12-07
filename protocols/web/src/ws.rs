//! The WebSocket protocol (RFC 6455): the handshake key, frames and messages.
//!
//! [`Decoder`] turns bytes into messages and control frames, for either end
//! of a WebSocket. The `encode_*` functions write frames, masked when a mask
//! key is given (a client masks, a server does not). [`ServerSocket`] puts
//! the two together for the server end: it answers pings, echoes a close and
//! reports protocol errors as the close they call for.
//!
//! No extensions are spoken, so the reserved bits must be clear.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use sha1::{Digest, Sha1};

/// The largest message a decoder accepts unless told otherwise: 1 MiB.
pub const DEFAULT_MAX_MESSAGE: usize = 1024 * 1024;

/// The largest payload of a control frame (RFC 6455 section 5.5).
pub const MAX_CONTROL_PAYLOAD: usize = 125;

/// The fixed text every handshake key is joined with (RFC 6455 section 1.3).
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Close codes (RFC 6455 section 7.4.1).
pub mod close {
    /// The purpose of the connection has been fulfilled.
    pub const NORMAL: u16 = 1000;
    /// The endpoint is going away.
    pub const GOING_AWAY: u16 = 1001;
    /// The other end broke the protocol.
    pub const PROTOCOL_ERROR: u16 = 1002;
    /// A kind of data arrived that the endpoint does not accept.
    pub const UNSUPPORTED_DATA: u16 = 1003;
    /// Never sent: what a close without a code is reported as.
    pub const NO_STATUS: u16 = 1005;
    /// A message did not hold what its type promises, such as text that is
    /// not UTF-8.
    pub const INVALID_PAYLOAD: u16 = 1007;
    /// A message broke the endpoint's rules.
    pub const POLICY_VIOLATION: u16 = 1008;
    /// A message was larger than the endpoint accepts.
    pub const MESSAGE_TOO_BIG: u16 = 1009;
    /// The endpoint met a condition it did not expect.
    pub const INTERNAL_ERROR: u16 = 1011;
    /// The endpoint is overloaded: the other end may try again later (in
    /// the IANA registry of close codes, not in RFC 6455 itself).
    pub const TRY_AGAIN_LATER: u16 = 1013;
}

/// The value of `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key`.
///
/// This is the base64 of the SHA-1 of the key followed by a fixed text
/// (RFC 6455 section 4.2.2).
pub fn accept_key(key: &str) -> String {
    let mut sha = Sha1::new();
    sha.update(key.as_bytes());
    sha.update(GUID.as_bytes());
    STANDARD.encode(sha.finalize())
}

/// Whether `key` is a well-formed `Sec-WebSocket-Key`: the base64 of sixteen
/// bytes.
pub fn is_valid_key(key: &str) -> bool {
    key.len() == 24 && STANDARD.decode(key).is_ok_and(|raw| raw.len() == 16)
}

/// Whether a close code may appear in a Close frame (RFC 6455 section 7.4).
pub fn is_valid_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// What a frame is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Opcode {
    /// More of a message that an earlier frame began.
    Continuation = 0x0,
    /// The start of a text message.
    Text = 0x1,
    /// The start of a binary message.
    Binary = 0x2,
    /// The end of the WebSocket.
    Close = 0x8,
    /// A request for a pong.
    Ping = 0x9,
    /// The answer to a ping.
    Pong = 0xA,
}

impl Opcode {
    /// The opcode for the low four bits of a frame's first byte, if they
    /// name one.
    pub fn from_u8(bits: u8) -> Option<Opcode> {
        Some(match bits {
            0x0 => Opcode::Continuation,
            0x1 => Opcode::Text,
            0x2 => Opcode::Binary,
            0x8 => Opcode::Close,
            0x9 => Opcode::Ping,
            0xA => Opcode::Pong,
            _ => return None,
        })
    }

    /// Whether this is a control frame: close, ping or pong.
    pub fn is_control(self) -> bool {
        self as u8 >= 0x8
    }
}

/// The other end broke the protocol.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct WsError {
    /// The close code that says what was wrong.
    pub code: u16,
    /// What was wrong, in a few words.
    pub reason: &'static str,
}

impl WsError {
    const fn protocol(reason: &'static str) -> WsError {
        WsError {
            code: close::PROTOCOL_ERROR,
            reason,
        }
    }
}

impl fmt::Display for WsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WebSocket error {}: {}", self.code, self.reason)
    }
}

impl std::error::Error for WsError {}

/// Something a decoder read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WsEvent {
    /// A complete message, put together from its fragments.
    Message {
        /// The content. For a text message it is valid UTF-8.
        data: Bytes,
        /// Whether the message is binary or text.
        binary: bool,
    },
    /// A ping. The answer is a pong with the same payload.
    Ping(Bytes),
    /// A pong.
    Pong(Bytes),
    /// The other end is closing the WebSocket. Nothing follows.
    Close {
        /// The close code, if the frame carried one.
        code: Option<u16>,
        /// The reason given. May be empty.
        reason: String,
    },
}

/// A frame whose payload is arriving.
#[derive(Copy, Clone, Debug)]
struct Frame {
    opcode: Opcode,
    fin: bool,
    mask: Option<[u8; 4]>,
    /// Payload bytes still to come.
    remaining: u64,
    /// Payload bytes already taken, for the position in the mask.
    taken: usize,
}

/// Reads frames and puts messages together.
///
/// Bytes go in as they arrive, in pieces of any size. The decoder keeps at
/// most one message, no larger than its limit.
#[derive(Debug)]
pub struct Decoder {
    /// Whether frames must be masked (those a server reads) or must not be
    /// (those a client reads).
    masked: bool,
    max_message: usize,
    /// The bytes of the frame header read so far.
    head: [u8; 14],
    head_len: usize,
    frame: Option<Frame>,
    /// The message being put together.
    message: BytesMut,
    /// Set while a message is open: whether it is binary.
    assembling: Option<bool>,
    /// The payload of the control frame being read.
    control: Vec<u8>,
    closed: bool,
    failed: Option<WsError>,
}

impl Decoder {
    /// A decoder for the frames a client sends, which must be masked.
    /// Messages larger than `max_message` bytes are an error.
    pub fn server(max_message: usize) -> Decoder {
        Decoder::new(true, max_message)
    }

    /// A decoder for the frames a server sends, which must not be masked.
    /// Messages larger than `max_message` bytes are an error.
    pub fn client(max_message: usize) -> Decoder {
        Decoder::new(false, max_message)
    }

    fn new(masked: bool, max_message: usize) -> Decoder {
        Decoder {
            masked,
            max_message,
            head: [0; 14],
            head_len: 0,
            frame: None,
            message: BytesMut::new(),
            assembling: None,
            control: Vec::new(),
            closed: false,
            failed: None,
        }
    }

    /// Whether a Close frame has been read, or an error met. Either way
    /// nothing more will come out.
    pub fn is_closed(&self) -> bool {
        self.closed || self.failed.is_some()
    }

    /// The bytes of payload the decoder holds: the part of a message, or of
    /// a control frame, that has arrived and is not yet complete.
    pub fn held(&self) -> usize {
        self.message.len() + self.control.len()
    }

    /// Reads from `input`, moving it past what was used, until one thing is
    /// complete.
    ///
    /// `Ok(None)` means all of `input` was used and nothing is complete yet.
    /// Call again while `input` is not empty. After a Close frame the rest is
    /// ignored; after an error every call returns that error.
    pub fn decode(&mut self, input: &mut &[u8]) -> Result<Option<WsEvent>, WsError> {
        if let Some(error) = self.failed {
            *input = &[];
            return Err(error);
        }
        match self.step(input) {
            Ok(event) => Ok(event),
            Err(error) => {
                self.failed = Some(error);
                self.message = BytesMut::new();
                self.control = Vec::new();
                *input = &[];
                Err(error)
            }
        }
    }

    fn step(&mut self, input: &mut &[u8]) -> Result<Option<WsEvent>, WsError> {
        loop {
            if self.closed {
                *input = &[];
                return Ok(None);
            }
            let mut frame = match self.frame.take() {
                Some(frame) => frame,
                None => match self.read_head(input)? {
                    Some(frame) => frame,
                    None => return Ok(None),
                },
            };
            let take = frame.remaining.min(input.len() as u64) as usize;
            let (chunk, rest) = input.split_at(take);
            *input = rest;
            if frame.opcode.is_control() {
                unmask_into(&mut self.control, chunk, frame.mask, frame.taken);
            } else {
                let start = self.message.len();
                self.message.extend_from_slice(chunk);
                if let Some(key) = frame.mask {
                    unmask_in_place(&mut self.message[start..], key, frame.taken);
                }
            }
            frame.remaining -= take as u64;
            frame.taken = frame.taken.wrapping_add(take);
            if frame.remaining > 0 {
                self.frame = Some(frame);
                return Ok(None);
            }
            if let Some(event) = self.finish(frame)? {
                return Ok(Some(event));
            }
        }
    }

    /// Reads a frame header. Returns `None` if `input` ran out first.
    fn read_head(&mut self, input: &mut &[u8]) -> Result<Option<Frame>, WsError> {
        loop {
            let need = if self.head_len < 2 {
                2
            } else {
                let extended = match self.head[1] & 0x7f {
                    126 => 2,
                    127 => 8,
                    _ => 0,
                };
                let mask = if self.head[1] & 0x80 != 0 { 4 } else { 0 };
                2 + extended + mask
            };
            if self.head_len >= 2 && self.head_len == need {
                break;
            }
            let take = (need - self.head_len).min(input.len());
            if take == 0 {
                return Ok(None);
            }
            self.head[self.head_len..self.head_len + take].copy_from_slice(&input[..take]);
            let before = self.head_len;
            self.head_len += take;
            *input = &input[take..];
            if before < 2 && self.head_len >= 2 {
                // Say no as soon as the first two bytes show a bad frame.
                self.check_start()?;
            }
        }

        let (first, second) = (self.head[0], self.head[1]);
        let Some(opcode) = Opcode::from_u8(first & 0x0f) else {
            return Err(WsError::protocol("unknown opcode"));
        };
        let fin = first & 0x80 != 0;
        let (len, at) = match second & 0x7f {
            126 => {
                let len = u64::from(u16::from_be_bytes([self.head[2], self.head[3]]));
                if len < 126 {
                    return Err(WsError::protocol("length not in its shortest form"));
                }
                (len, 4)
            }
            127 => {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&self.head[2..10]);
                let len = u64::from_be_bytes(raw);
                if len >> 63 != 0 {
                    return Err(WsError::protocol("length has its top bit set"));
                }
                if len <= 0xffff {
                    return Err(WsError::protocol("length not in its shortest form"));
                }
                (len, 10)
            }
            short => (u64::from(short), 2),
        };
        let mask = if second & 0x80 != 0 {
            let mut key = [0u8; 4];
            key.copy_from_slice(&self.head[at..at + 4]);
            Some(key)
        } else {
            None
        };
        self.head_len = 0;

        if opcode.is_control() {
            self.control.clear();
        } else {
            if self.message.len() as u64 + len > self.max_message as u64 {
                return Err(WsError {
                    code: close::MESSAGE_TOO_BIG,
                    reason: "message too big",
                });
            }
            if opcode != Opcode::Continuation {
                self.assembling = Some(opcode == Opcode::Binary);
            }
        }
        Ok(Some(Frame {
            opcode,
            fin,
            mask,
            remaining: len,
            taken: 0,
        }))
    }

    /// Checks what the first two bytes of a frame say.
    fn check_start(&self) -> Result<(), WsError> {
        let (first, second) = (self.head[0], self.head[1]);
        if first & 0x70 != 0 {
            return Err(WsError::protocol("reserved bits set"));
        }
        let Some(opcode) = Opcode::from_u8(first & 0x0f) else {
            return Err(WsError::protocol("unknown opcode"));
        };
        let masked = second & 0x80 != 0;
        if masked != self.masked {
            return Err(WsError::protocol(if self.masked {
                "frame from a client is not masked"
            } else {
                "frame from a server is masked"
            }));
        }
        if opcode.is_control() {
            if first & 0x80 == 0 {
                return Err(WsError::protocol("fragmented control frame"));
            }
            if usize::from(second & 0x7f) > MAX_CONTROL_PAYLOAD {
                return Err(WsError::protocol("control frame too long"));
            }
        } else if opcode == Opcode::Continuation {
            if self.assembling.is_none() {
                return Err(WsError::protocol("continuation without a message"));
            }
        } else if self.assembling.is_some() {
            return Err(WsError::protocol("new message inside an unfinished one"));
        }
        Ok(())
    }

    /// Acts on a frame whose payload is complete.
    fn finish(&mut self, frame: Frame) -> Result<Option<WsEvent>, WsError> {
        match frame.opcode {
            Opcode::Ping => Ok(Some(WsEvent::Ping(Bytes::from(std::mem::take(
                &mut self.control,
            ))))),
            Opcode::Pong => Ok(Some(WsEvent::Pong(Bytes::from(std::mem::take(
                &mut self.control,
            ))))),
            Opcode::Close => {
                let body = std::mem::take(&mut self.control);
                let (code, reason) = match body.len() {
                    0 => (None, String::new()),
                    1 => return Err(WsError::protocol("close frame with half a code")),
                    _ => {
                        let code = u16::from_be_bytes([body[0], body[1]]);
                        if !is_valid_close_code(code) {
                            return Err(WsError::protocol("invalid close code"));
                        }
                        let Ok(reason) = std::str::from_utf8(&body[2..]) else {
                            return Err(WsError {
                                code: close::INVALID_PAYLOAD,
                                reason: "close reason is not UTF-8",
                            });
                        };
                        (Some(code), reason.to_string())
                    }
                };
                self.closed = true;
                self.message = BytesMut::new();
                Ok(Some(WsEvent::Close { code, reason }))
            }
            Opcode::Continuation | Opcode::Text | Opcode::Binary => {
                if !frame.fin {
                    return Ok(None);
                }
                let binary = self.assembling.take().unwrap_or(true);
                let data = self.message.split().freeze();
                if !binary && std::str::from_utf8(&data).is_err() {
                    return Err(WsError {
                        code: close::INVALID_PAYLOAD,
                        reason: "text message is not UTF-8",
                    });
                }
                Ok(Some(WsEvent::Message { data, binary }))
            }
        }
    }
}

/// Unmasks `data` in place a `u64` word at a time. `offset` is how many
/// payload bytes preceded `data` in the current frame.
fn unmask_in_place(data: &mut [u8], key: [u8; 4], offset: usize) {
    let shift = offset & 3;
    let rotated = [
        key[shift],
        key[(shift + 1) & 3],
        key[(shift + 2) & 3],
        key[(shift + 3) & 3],
    ];
    let word = u64::from_ne_bytes([
        rotated[0], rotated[1], rotated[2], rotated[3], rotated[0], rotated[1], rotated[2],
        rotated[3],
    ]);
    let (chunks, tail) = data.as_chunks_mut::<8>();
    for chunk in chunks {
        *chunk = (u64::from_ne_bytes(*chunk) ^ word).to_ne_bytes();
    }
    for (i, byte) in tail.iter_mut().enumerate() {
        *byte ^= rotated[i & 3];
    }
}

/// Appends `chunk` to `out`, undoing the mask if there is one. `offset` is
/// how much of the frame's payload came before.
fn unmask_into(out: &mut Vec<u8>, chunk: &[u8], mask: Option<[u8; 4]>, offset: usize) {
    let start = out.len();
    out.extend_from_slice(chunk);
    if let Some(key) = mask {
        unmask_in_place(&mut out[start..], key, offset);
    }
}

/// Appends one frame to `out`, masked with `mask` if one is given.
///
/// This writes what it is told: it does not check that a control frame is
/// short and unfragmented. The other `encode_*` functions do.
pub fn encode_frame(
    out: &mut Vec<u8>,
    fin: bool,
    opcode: Opcode,
    payload: &[u8],
    mask: Option<[u8; 4]>,
) {
    out.reserve(14 + payload.len());
    out.push(if fin { 0x80 } else { 0 } | opcode as u8);
    let mask_bit = if mask.is_some() { 0x80 } else { 0 };
    let len = payload.len();
    if len < 126 {
        out.push(mask_bit | len as u8);
    } else if len <= 0xffff {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    match mask {
        Some(key) => {
            out.extend_from_slice(&key);
            out.extend(
                payload
                    .iter()
                    .enumerate()
                    .map(|(i, byte)| byte ^ key[i & 3]),
            );
        }
        None => out.extend_from_slice(payload),
    }
}

/// Appends a whole message as one frame. Text must be valid UTF-8; that is
/// the caller's to ensure.
pub fn encode_message(out: &mut Vec<u8>, data: &[u8], binary: bool, mask: Option<[u8; 4]>) {
    let opcode = if binary { Opcode::Binary } else { Opcode::Text };
    encode_frame(out, true, opcode, data, mask);
}

/// Appends a ping. A payload longer than a control frame may carry is cut.
pub fn encode_ping(out: &mut Vec<u8>, payload: &[u8], mask: Option<[u8; 4]>) {
    let payload = &payload[..payload.len().min(MAX_CONTROL_PAYLOAD)];
    encode_frame(out, true, Opcode::Ping, payload, mask);
}

/// Appends a pong. A payload longer than a control frame may carry is cut.
pub fn encode_pong(out: &mut Vec<u8>, payload: &[u8], mask: Option<[u8; 4]>) {
    let payload = &payload[..payload.len().min(MAX_CONTROL_PAYLOAD)];
    encode_frame(out, true, Opcode::Pong, payload, mask);
}

/// Appends a Close frame. Without a code the frame is empty and the reason
/// is left out. A reason too long for a control frame is cut at a character
/// boundary.
pub fn encode_close(out: &mut Vec<u8>, code: Option<u16>, reason: &str, mask: Option<[u8; 4]>) {
    let mut body = Vec::new();
    if let Some(code) = code {
        let mut end = reason.len().min(MAX_CONTROL_PAYLOAD - 2);
        while !reason.is_char_boundary(end) {
            end -= 1;
        }
        body.extend_from_slice(&code.to_be_bytes());
        body.extend_from_slice(&reason.as_bytes()[..end]);
    }
    encode_frame(out, true, Opcode::Close, &body, mask);
}

/// What the server end of a WebSocket read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Received {
    /// A complete message from the client.
    Message {
        /// The content. For a text message it is valid UTF-8.
        data: Bytes,
        /// Whether the message is binary or text.
        binary: bool,
    },
    /// The WebSocket is over: the client closed it, or broke the protocol.
    /// The Close frame that answers it has been written. Nothing more is to
    /// be read or sent.
    Closed {
        /// The client's close code, [`close::NO_STATUS`] if it gave none, or
        /// the code of the error.
        code: u16,
        /// The client's reason, or what was wrong.
        reason: String,
    },
}

/// The server end of one WebSocket.
///
/// It reads the client's frames, answers each ping with a pong, echoes a
/// Close, and turns a protocol error into the Close that reports it.
#[derive(Debug)]
pub struct ServerSocket {
    decoder: Decoder,
    close_sent: bool,
    over: bool,
}

impl ServerSocket {
    /// A server end that accepts messages of up to `max_message` bytes.
    pub fn new(max_message: usize) -> ServerSocket {
        ServerSocket {
            decoder: Decoder::server(max_message),
            close_sent: false,
            over: false,
        }
    }

    /// Reads bytes from the client, moving `input` past what was used, until
    /// a message is complete or the WebSocket is over. Frames to send back
    /// (pongs, the Close) are appended to `reply`.
    ///
    /// `None` means all of `input` was used. Call again while `input` is not
    /// empty.
    pub fn receive(&mut self, input: &mut &[u8], reply: &mut Vec<u8>) -> Option<Received> {
        if self.over {
            *input = &[];
            return None;
        }
        loop {
            match self.decoder.decode(input) {
                Ok(None) => return None,
                Ok(Some(WsEvent::Message { data, binary })) => {
                    // Once this end has said Close, what the client still
                    // sends is of no interest.
                    if !self.close_sent {
                        return Some(Received::Message { data, binary });
                    }
                }
                Ok(Some(WsEvent::Ping(payload))) => {
                    if !self.close_sent {
                        encode_pong(reply, &payload, None);
                    }
                }
                Ok(Some(WsEvent::Pong(_))) => {}
                Ok(Some(WsEvent::Close { code, reason })) => {
                    if !self.close_sent {
                        encode_close(reply, code, "", None);
                        self.close_sent = true;
                    }
                    self.over = true;
                    let code = code.unwrap_or(close::NO_STATUS);
                    return Some(Received::Closed { code, reason });
                }
                Err(error) => {
                    if !self.close_sent {
                        encode_close(reply, Some(error.code), error.reason, None);
                        self.close_sent = true;
                    }
                    self.over = true;
                    return Some(Received::Closed {
                        code: error.code,
                        reason: error.reason.to_string(),
                    });
                }
            }
        }
    }

    /// Appends a message for the client to `out`. Text must be valid UTF-8;
    /// that is the caller's to ensure. Returns false, writing nothing, once
    /// a Close has been sent.
    pub fn send(&mut self, data: &[u8], binary: bool, out: &mut Vec<u8>) -> bool {
        if self.close_sent {
            return false;
        }
        encode_message(out, data, binary, None);
        true
    }

    /// Appends a ping for the client to `out`, unless a Close has been sent.
    pub fn ping(&mut self, payload: &[u8], out: &mut Vec<u8>) {
        if !self.close_sent {
            encode_ping(out, payload, None);
        }
    }

    /// Appends a Close frame to `out`, unless one has been sent. A code that
    /// may not appear in a Close frame is left out, with the reason.
    pub fn close(&mut self, code: u16, reason: &str, out: &mut Vec<u8>) {
        if self.close_sent {
            return;
        }
        let code = is_valid_close_code(code).then_some(code);
        encode_close(out, code, reason, None);
        self.close_sent = true;
    }

    /// Whether this end has sent a Close frame.
    pub fn close_sent(&self) -> bool {
        self.close_sent
    }

    /// The bytes the client sent that are held until a message is
    /// complete. Frames for the client are not held here: they are appended
    /// to the caller's buffer as they are made.
    pub fn held(&self) -> usize {
        self.decoder.held()
    }

    /// Whether the WebSocket is over: the client's Close was read, or it
    /// broke the protocol.
    pub fn is_over(&self) -> bool {
        self.over
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
    const LIMIT: usize = 1 << 20;

    /// Decodes everything in `wire`, however it is cut into pieces.
    fn decode_all(
        decoder: &mut Decoder,
        wire: &[u8],
        piece: usize,
    ) -> Result<Vec<WsEvent>, WsError> {
        let mut events = Vec::new();
        for chunk in wire.chunks(piece.max(1)) {
            let mut input = chunk;
            while !input.is_empty() {
                if let Some(event) = decoder.decode(&mut input)? {
                    events.push(event);
                }
            }
        }
        Ok(events)
    }

    fn from_client(wire: &[u8]) -> Result<Vec<WsEvent>, WsError> {
        decode_all(&mut Decoder::server(LIMIT), wire, wire.len())
    }

    fn from_server(wire: &[u8]) -> Result<Vec<WsEvent>, WsError> {
        decode_all(&mut Decoder::client(LIMIT), wire, wire.len())
    }

    fn text(s: &str) -> WsEvent {
        WsEvent::Message {
            data: Bytes::copy_from_slice(s.as_bytes()),
            binary: false,
        }
    }

    fn binary(b: &[u8]) -> WsEvent {
        WsEvent::Message {
            data: Bytes::copy_from_slice(b),
            binary: true,
        }
    }

    fn masked(fin: bool, opcode: Opcode, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_frame(&mut out, fin, opcode, payload, Some(MASK));
        out
    }

    fn code_of(result: Result<Vec<WsEvent>, WsError>) -> u16 {
        result.expect_err("expected an error").code
    }

    #[test]
    fn the_handshake_key_of_rfc_6455_section_1_3() {
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        assert!(is_valid_key("dGhlIHNhbXBsZSBub25jZQ=="));
        assert!(!is_valid_key(""));
        assert!(!is_valid_key("dGhlIHNhbXBsZSBub25jZQ"));
        assert!(!is_valid_key("dGhlIHNhbXBsZSBub25jZQ=!"));
        assert!(!is_valid_key("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
        assert!(!is_valid_key("c2hvcnQ="));
    }

    #[test]
    fn a_single_frame_unmasked_text_message() {
        let wire = [0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        assert_eq!(from_server(&wire).unwrap(), vec![text("Hello")]);
        let mut out = Vec::new();
        encode_message(&mut out, b"Hello", false, None);
        assert_eq!(out, wire);
    }

    #[test]
    fn a_single_frame_masked_text_message() {
        let wire = [
            0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        assert_eq!(from_client(&wire).unwrap(), vec![text("Hello")]);
        let mut out = Vec::new();
        encode_message(&mut out, b"Hello", false, Some(MASK));
        assert_eq!(out, wire);
    }

    #[test]
    fn a_fragmented_unmasked_text_message() {
        let wire = [0x01, 0x03, 0x48, 0x65, 0x6c, 0x80, 0x02, 0x6c, 0x6f];
        assert_eq!(from_server(&wire).unwrap(), vec![text("Hello")]);
        let mut out = Vec::new();
        encode_frame(&mut out, false, Opcode::Text, b"Hel", None);
        encode_frame(&mut out, true, Opcode::Continuation, b"lo", None);
        assert_eq!(out, wire);
    }

    #[test]
    fn an_unmasked_ping_and_a_masked_pong() {
        let ping = [0x89, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f];
        assert_eq!(
            from_server(&ping).unwrap(),
            vec![WsEvent::Ping(Bytes::from_static(b"Hello"))]
        );
        let mut out = Vec::new();
        encode_ping(&mut out, b"Hello", None);
        assert_eq!(out, ping);

        let pong = [
            0x8a, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58,
        ];
        assert_eq!(
            from_client(&pong).unwrap(),
            vec![WsEvent::Pong(Bytes::from_static(b"Hello"))]
        );
        let mut out = Vec::new();
        encode_pong(&mut out, b"Hello", Some(MASK));
        assert_eq!(out, pong);
    }

    #[test]
    fn binary_messages_of_256_bytes_and_of_64_kib() {
        let data: Vec<u8> = (0..256).map(|i| i as u8).collect();
        let mut wire = vec![0x82, 0x7e, 0x01, 0x00];
        wire.extend_from_slice(&data);
        assert_eq!(from_server(&wire).unwrap(), vec![binary(&data)]);
        let mut out = Vec::new();
        encode_message(&mut out, &data, true, None);
        assert_eq!(out, wire);

        let data: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
        let mut wire = vec![0x82, 0x7f, 0, 0, 0, 0, 0, 0x01, 0, 0];
        wire.extend_from_slice(&data);
        assert_eq!(from_server(&wire).unwrap(), vec![binary(&data)]);
        let mut out = Vec::new();
        encode_message(&mut out, &data, true, None);
        assert_eq!(out, wire);
    }

    #[test]
    fn every_length_form_round_trips_masked() {
        for len in [0usize, 1, 125, 126, 127, 65535, 65536, 70000] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
            let wire = masked(true, Opcode::Binary, &data);
            assert_eq!(
                from_client(&wire).unwrap(),
                vec![binary(&data)],
                "length {len}"
            );
            // The same, a few bytes at a time.
            let events = decode_all(&mut Decoder::server(LIMIT), &wire, 7).unwrap();
            assert_eq!(events, vec![binary(&data)], "length {len}");
        }
    }

    #[test]
    fn fragments_are_put_together_with_control_frames_in_between() {
        let mut wire = masked(false, Opcode::Binary, b"one ");
        wire.extend(masked(true, Opcode::Ping, b"are you there"));
        wire.extend(masked(false, Opcode::Continuation, b""));
        wire.extend(masked(false, Opcode::Continuation, b"two "));
        wire.extend(masked(true, Opcode::Pong, b""));
        wire.extend(masked(true, Opcode::Continuation, b"three"));
        wire.extend(masked(true, Opcode::Text, "caf\u{e9}".as_bytes()));
        let expected = vec![
            WsEvent::Ping(Bytes::from_static(b"are you there")),
            WsEvent::Pong(Bytes::new()),
            binary(b"one two three"),
            text("caf\u{e9}"),
        ];
        assert_eq!(from_client(&wire).unwrap(), expected);
        for piece in 1..wire.len() {
            let events = decode_all(&mut Decoder::server(LIMIT), &wire, piece).unwrap();
            assert_eq!(events, expected, "pieces of {piece}");
        }
    }

    #[test]
    fn text_split_inside_a_character_is_checked_as_a_whole() {
        let bytes = "\u{20ac}uro".as_bytes();
        let mut wire = masked(false, Opcode::Text, &bytes[..1]);
        wire.extend(masked(true, Opcode::Continuation, &bytes[1..]));
        assert_eq!(from_client(&wire).unwrap(), vec![text("\u{20ac}uro")]);

        let mut wire = masked(false, Opcode::Text, &bytes[..1]);
        wire.extend(masked(true, Opcode::Continuation, b"x"));
        assert_eq!(code_of(from_client(&wire)), close::INVALID_PAYLOAD);
        assert_eq!(
            code_of(from_client(&masked(true, Opcode::Text, b"\xff"))),
            1007
        );
        // Binary may hold anything.
        assert_eq!(
            from_client(&masked(true, Opcode::Binary, b"\xff")).unwrap(),
            vec![binary(b"\xff")]
        );
    }

    #[test]
    fn close_frames() {
        let mut wire = Vec::new();
        encode_close(&mut wire, Some(1000), "bye", Some(MASK));
        assert_eq!(
            from_client(&wire).unwrap(),
            vec![WsEvent::Close {
                code: Some(1000),
                reason: "bye".into()
            }]
        );
        let mut wire = Vec::new();
        encode_close(&mut wire, None, "ignored", None);
        assert_eq!(wire, [0x88, 0x00]);
        assert_eq!(
            from_server(&wire).unwrap(),
            vec![WsEvent::Close {
                code: None,
                reason: String::new()
            }]
        );
        let mut wire = Vec::new();
        encode_close(&mut wire, Some(1001), "", None);
        assert_eq!(wire, [0x88, 0x02, 0x03, 0xe9]);

        // What follows a Close is ignored.
        let mut wire = masked(true, Opcode::Close, &[0x03, 0xe8]);
        wire.extend(masked(true, Opcode::Text, b"late"));
        wire.extend([0xff, 0xff, 0xff]);
        let mut decoder = Decoder::server(LIMIT);
        assert_eq!(
            decode_all(&mut decoder, &wire, wire.len()).unwrap(),
            vec![WsEvent::Close {
                code: Some(1000),
                reason: String::new()
            }]
        );
        assert!(decoder.is_closed());
    }

    #[test]
    fn close_codes_are_checked() {
        for code in [
            1000u16, 1001, 1002, 1003, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014, 3000, 3999,
            4000, 4999,
        ] {
            assert!(is_valid_close_code(code), "{code}");
            let wire = masked(true, Opcode::Close, &code.to_be_bytes());
            assert_eq!(
                from_client(&wire).unwrap(),
                vec![WsEvent::Close {
                    code: Some(code),
                    reason: String::new()
                }]
            );
        }
        for code in [
            0u16, 999, 1004, 1005, 1006, 1015, 1016, 1100, 2000, 2999, 5000, 65535,
        ] {
            assert!(!is_valid_close_code(code), "{code}");
            let wire = masked(true, Opcode::Close, &code.to_be_bytes());
            assert_eq!(code_of(from_client(&wire)), close::PROTOCOL_ERROR, "{code}");
        }
        assert_eq!(
            code_of(from_client(&masked(true, Opcode::Close, &[0x03]))),
            1002
        );
        assert_eq!(
            code_of(from_client(&masked(
                true,
                Opcode::Close,
                &[0x03, 0xe8, 0xff]
            ))),
            1007
        );
    }

    #[test]
    fn a_long_close_reason_is_cut_at_a_character() {
        let reason = "\u{e9}".repeat(100);
        let mut wire = Vec::new();
        encode_close(&mut wire, Some(1000), &reason, None);
        assert_eq!(wire.len(), 2 + 2 + 122);
        let events = from_server(&wire).unwrap();
        assert_eq!(
            events,
            vec![WsEvent::Close {
                code: Some(1000),
                reason: "\u{e9}".repeat(61)
            }]
        );

        let mut wire = Vec::new();
        encode_ping(&mut wire, &[7; 300], None);
        assert_eq!(wire.len(), 2 + 125);
        assert!(from_server(&wire).is_ok());
    }

    #[test]
    fn frames_that_break_the_rules_are_protocol_errors() {
        // Not masked, from a client; masked, from a server.
        assert_eq!(
            code_of(from_client(&[0x81, 0x05, 0x48, 0x65, 0x6c, 0x6c, 0x6f])),
            1002
        );
        assert_eq!(
            code_of(from_server(&masked(true, Opcode::Text, b"Hello"))),
            1002
        );
        // Reserved bits.
        for bit in [0x40u8, 0x20, 0x10] {
            assert_eq!(code_of(from_client(&[0x81 | bit, 0x80, 1, 2, 3, 4])), 1002);
        }
        // Opcodes that do not exist.
        for opcode in [0x3u8, 0x4, 0x5, 0x6, 0x7, 0xb, 0xc, 0xd, 0xe, 0xf] {
            assert_eq!(
                code_of(from_client(&[0x80 | opcode, 0x80, 1, 2, 3, 4])),
                1002
            );
        }
        // A fragmented control frame, and one that is too long.
        assert_eq!(
            code_of(from_client(&masked(false, Opcode::Ping, b"x"))),
            1002
        );
        assert_eq!(
            code_of(from_client(&masked(true, Opcode::Ping, &[0; 126]))),
            1002
        );
        assert_eq!(
            code_of(from_client(&masked(true, Opcode::Close, &[0; 126]))),
            1002
        );
        // A continuation of nothing, and a new message inside another.
        assert_eq!(
            code_of(from_client(&masked(true, Opcode::Continuation, b"x"))),
            1002
        );
        let mut wire = masked(false, Opcode::Text, b"a");
        wire.extend(masked(true, Opcode::Text, b"b"));
        assert_eq!(code_of(from_client(&wire)), 1002);
        // Lengths not in their shortest form, or with the top bit set.
        assert_eq!(code_of(from_server(&[0x82, 126, 0, 125])), 1002);
        assert_eq!(
            code_of(from_server(&[0x82, 127, 0, 0, 0, 0, 0, 0, 0xff, 0xff])),
            1002
        );
        assert_eq!(
            code_of(from_server(&[0x82, 127, 0x80, 0, 0, 0, 0, 1, 0, 0])),
            1002
        );
    }

    #[test]
    fn an_error_is_reported_at_once_and_then_every_time() {
        let mut decoder = Decoder::server(LIMIT);
        // The first two bytes are enough to see the frame is not masked.
        let mut input: &[u8] = &[0x81, 0x05];
        assert_eq!(decoder.decode(&mut input).unwrap_err().code, 1002);
        assert!(input.is_empty());
        let mut input: &[u8] = &masked(true, Opcode::Text, b"fine");
        assert_eq!(decoder.decode(&mut input).unwrap_err().code, 1002);
        assert!(input.is_empty() && decoder.is_closed());
    }

    #[test]
    fn messages_over_the_limit_are_refused_before_they_are_held() {
        let mut decoder = Decoder::server(10);
        let wire = masked(true, Opcode::Binary, &[1; 10]);
        assert_eq!(
            decode_all(&mut decoder, &wire, 3).unwrap(),
            vec![binary(&[1; 10])]
        );

        // The header alone is enough to refuse.
        let mut decoder = Decoder::server(10);
        let wire = masked(true, Opcode::Binary, &[1; 11]);
        let mut input = &wire[..6];
        assert_eq!(
            decoder.decode(&mut input).unwrap_err().code,
            close::MESSAGE_TOO_BIG
        );

        // Fragments are counted together.
        let mut wire = masked(false, Opcode::Binary, &[1; 6]);
        wire.extend(masked(false, Opcode::Continuation, &[1; 4]));
        wire.extend(masked(true, Opcode::Continuation, &[1; 1]));
        assert_eq!(
            code_of(decode_all(&mut Decoder::server(10), &wire, 5)),
            1009
        );

        // A frame that claims to be enormous costs nothing.
        let mut decoder = Decoder::server(LIMIT);
        let mut input: &[u8] = &[
            0x82, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4,
        ];
        assert_eq!(decoder.decode(&mut input).unwrap_err().code, 1009);
    }

    #[test]
    fn every_truncation_of_a_valid_stream_waits_for_more() {
        // Once as a client sends it, to the decoder a server uses, and once
        // as a server sends it, to the decoder a client uses.
        for mask in [Some(MASK), None] {
            let frame = |fin: bool, opcode: Opcode, payload: &[u8]| {
                let mut out = Vec::new();
                encode_frame(&mut out, fin, opcode, payload, mask);
                out
            };
            let decoder = || match mask {
                Some(_) => Decoder::server(LIMIT),
                None => Decoder::client(LIMIT),
            };
            let mut wire = frame(false, Opcode::Text, b"Hel");
            wire.extend(frame(true, Opcode::Ping, b"p"));
            wire.extend(frame(true, Opcode::Continuation, b"lo"));
            wire.extend(frame(true, Opcode::Binary, &[9; 300]));
            wire.extend(frame(true, Opcode::Binary, &[8; 70000]));
            wire.extend(frame(true, Opcode::Close, &[0x03, 0xe8, b'o', b'k']));
            let whole = decode_all(&mut decoder(), &wire, wire.len()).unwrap();
            assert_eq!(whole.len(), 5);
            let cuts = (0..400).chain((wire.len() - 100)..wire.len());
            for cut in cuts {
                let mut decoder = decoder();
                let events = decode_all(&mut decoder, &wire[..cut], cut).unwrap();
                assert!(events.len() < whole.len());
                assert_eq!(events[..], whole[..events.len()]);
                // The rest completes it.
                let rest = decode_all(&mut decoder, &wire[cut..], wire.len()).unwrap();
                assert_eq!([events, rest].concat(), whole, "cut at {cut}");
            }
            // A frame meant for the other end is refused at its second byte.
            let mut other = match mask {
                Some(_) => Decoder::client(LIMIT),
                None => Decoder::server(LIMIT),
            };
            assert_eq!(code_of(decode_all(&mut other, &wire, 1)), 1002);
        }
    }

    #[test]
    fn random_bytes_never_panic_and_never_hold_more_than_the_limit() {
        let mut state = 0x1234_5678_9abc_def0u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for round in 0..4000 {
            let len = (next() % 300) as usize;
            let mut data: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let shaped = round % 2 == 0 && data.len() >= 2;
            if shaped {
                // Make the start look like a frame more often than chance.
                data[0] = [0x81, 0x82, 0x01, 0x02, 0x80, 0x88, 0x89, 0x8a][(next() % 8) as usize];
            }
            let length = (next() % 128) as u8;
            for server in [true, false] {
                let mut decoder = if server {
                    Decoder::server(64)
                } else {
                    Decoder::client(64)
                };
                if shaped {
                    // Masked for the decoder that wants a mask, unmasked for
                    // the one that refuses it, so that both read on.
                    data[1] = if server { 0x80 | length } else { length };
                }
                let piece = 1 + (next() % 40) as usize;
                for chunk in data.chunks(piece) {
                    let mut input = chunk;
                    let mut turns = 0;
                    while !input.is_empty() {
                        match decoder.decode(&mut input) {
                            Ok(Some(WsEvent::Message { data, .. })) => assert!(data.len() <= 64),
                            Ok(Some(WsEvent::Ping(p) | WsEvent::Pong(p))) => {
                                assert!(p.len() <= 125)
                            }
                            Ok(_) => {}
                            Err(_) => assert!(input.is_empty()),
                        }
                        turns += 1;
                        assert!(turns <= chunk.len() + 1, "no progress");
                    }
                }
                assert!(decoder.message.len() <= 64 && decoder.control.len() <= 125);
            }
        }
    }

    #[test]
    fn the_server_end_answers_pings_and_echoes_a_close() {
        let mut socket = ServerSocket::new(LIMIT);
        let mut wire = masked(true, Opcode::Ping, b"hi");
        wire.extend(masked(true, Opcode::Text, b"one"));
        wire.extend(masked(true, Opcode::Pong, b"unasked"));
        wire.extend(masked(true, Opcode::Binary, b"two"));
        wire.extend(masked(true, Opcode::Close, &[0x03, 0xe9, b'o', b'f', b'f']));
        wire.extend(masked(true, Opcode::Text, b"ignored"));

        let mut input = &wire[..];
        let mut reply = Vec::new();
        assert_eq!(
            socket.receive(&mut input, &mut reply),
            Some(Received::Message {
                data: Bytes::from_static(b"one"),
                binary: false
            })
        );
        assert_eq!(reply, [0x8a, 0x02, b'h', b'i']);
        assert_eq!(
            socket.receive(&mut input, &mut reply),
            Some(Received::Message {
                data: Bytes::from_static(b"two"),
                binary: true
            })
        );
        reply.clear();
        assert_eq!(
            socket.receive(&mut input, &mut reply),
            Some(Received::Closed {
                code: 1001,
                reason: "off".into()
            })
        );
        assert_eq!(reply, [0x88, 0x02, 0x03, 0xe9]);
        assert!(socket.is_over() && socket.close_sent());
        assert_eq!(socket.receive(&mut input, &mut reply), None);
        assert!(input.is_empty());

        // Nothing is sent after a Close.
        let mut out = Vec::new();
        assert!(!socket.send(b"late", true, &mut out));
        socket.ping(b"late", &mut out);
        socket.close(1000, "again", &mut out);
        assert!(out.is_empty());
    }

    #[test]
    fn a_close_without_a_code_is_echoed_without_one() {
        let mut socket = ServerSocket::new(LIMIT);
        let wire = masked(true, Opcode::Close, b"");
        let mut reply = Vec::new();
        assert_eq!(
            socket.receive(&mut &wire[..], &mut reply),
            Some(Received::Closed {
                code: close::NO_STATUS,
                reason: String::new()
            })
        );
        assert_eq!(reply, [0x88, 0x00]);
    }

    #[test]
    fn the_server_end_reports_a_protocol_error_with_a_close() {
        let mut socket = ServerSocket::new(8);
        let mut reply = Vec::new();
        let wire = masked(true, Opcode::Binary, &[0; 9]);
        let got = socket.receive(&mut &wire[..], &mut reply);
        assert_eq!(
            got,
            Some(Received::Closed {
                code: 1009,
                reason: "message too big".into()
            })
        );
        let mut expected = Vec::new();
        encode_close(&mut expected, Some(1009), "message too big", None);
        assert_eq!(reply, expected);
        assert!(socket.is_over());

        let mut socket = ServerSocket::new(8);
        let mut reply = Vec::new();
        let got = socket.receive(&mut &[0x81u8, 0x01, b'x'][..], &mut reply);
        assert!(matches!(got, Some(Received::Closed { code: 1002, .. })));
        assert_eq!(&reply[..4], [0x88, 2 + 33, 0x03, 0xea]);
    }

    #[test]
    fn a_close_started_by_the_server_is_not_echoed_twice() {
        let mut socket = ServerSocket::new(LIMIT);
        let mut out = Vec::new();
        assert!(socket.send(b"data", true, &mut out));
        assert_eq!(out, [0x82, 0x04, b'd', b'a', b't', b'a']);
        out.clear();
        socket.close(1000, "done", &mut out);
        assert_eq!(out, [0x88, 0x06, 0x03, 0xe8, b'd', b'o', b'n', b'e']);
        assert!(socket.close_sent() && !socket.is_over());

        // What the client sends before its own Close is dropped.
        let mut wire = masked(true, Opcode::Text, b"crossing");
        wire.extend(masked(true, Opcode::Ping, b"p"));
        wire.extend(masked(true, Opcode::Close, &[0x03, 0xe8]));
        let mut reply = Vec::new();
        assert_eq!(
            socket.receive(&mut &wire[..], &mut reply),
            Some(Received::Closed {
                code: 1000,
                reason: String::new()
            })
        );
        assert!(reply.is_empty());
        assert!(socket.is_over());

        // A code that may not be sent is left out.
        let mut socket = ServerSocket::new(LIMIT);
        let mut out = Vec::new();
        socket.close(1005, "never", &mut out);
        assert_eq!(out, [0x88, 0x00]);
    }

    #[test]
    fn client_and_server_ends_understand_each_other() {
        let mut client = Decoder::client(LIMIT);
        let mut server = ServerSocket::new(LIMIT);
        let mut to_server = Vec::new();
        encode_message(&mut to_server, b"question", true, Some([1, 2, 3, 4]));
        encode_ping(&mut to_server, b"alive?", Some([5, 6, 7, 8]));
        let mut to_client = Vec::new();
        let mut input = &to_server[..];
        let got = server.receive(&mut input, &mut to_client);
        assert_eq!(
            got,
            Some(Received::Message {
                data: Bytes::from_static(b"question"),
                binary: true
            })
        );
        assert_eq!(server.receive(&mut input, &mut to_client), None);
        server.send(b"answer", false, &mut to_client);
        server.close(1000, "", &mut to_client);
        assert_eq!(
            decode_all(&mut client, &to_client, 1).unwrap(),
            vec![
                WsEvent::Pong(Bytes::from_static(b"alive?")),
                text("answer"),
                WsEvent::Close {
                    code: Some(1000),
                    reason: String::new()
                },
            ]
        );
    }

    #[test]
    fn word_unmask_matches_bytewise_across_lengths_and_offsets() {
        let key = [0x12, 0x34, 0x56, 0x78];
        for offset in [0, 1, 2, 3, 4, 5, 6, 7, usize::MAX - 1, usize::MAX] {
            for len in 0..=67 {
                let src: Vec<u8> = (0..len).map(|i| ((i * 29 + 11) & 0xff) as u8).collect();
                let want: Vec<u8> = src
                    .iter()
                    .enumerate()
                    .map(|(i, &b)| b ^ key[offset.wrapping_add(i) & 3])
                    .collect();

                let mut in_place = src.clone();
                unmask_in_place(&mut in_place, key, offset);
                assert_eq!(in_place, want, "in_place offset={offset} len={len}");

                let mut appended = vec![0xaa, 0xbb];
                unmask_into(&mut appended, &src, Some(key), offset);
                assert_eq!(&appended[..2], &[0xaa, 0xbb]);
                assert_eq!(
                    &appended[2..],
                    want.as_slice(),
                    "into offset={offset} len={len}"
                );
            }
        }
    }
}
