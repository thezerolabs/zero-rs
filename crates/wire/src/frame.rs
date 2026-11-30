//! Frames: what both directions carry after the preface.
//!
//! A frame is a four-byte little-endian length, a type byte and a body. The
//! length counts the type byte and the body, so it is never zero. The crate
//! documentation lists the frame types and their bodies.
//!
//! This module holds the incremental [`FrameDecoder`], the `put_*` encoders
//! for both directions, and [`ClientFrame`], the decoded form of what a
//! client sends. The decoded form of what a server sends is
//! [`ClientEvent`](crate::ClientEvent).

use std::fmt;

use bytes::Bytes;
use zr_core::{BlobRef, RefusalCode};
use zr_gateway::{Message, Outbound, RequestId, codec};

/// The size of a frame header: the length field and the type byte.
pub const HEADER_LEN: usize = 5;

/// Client to server: a gateway message. The body is
/// [`zr_gateway::codec::encode_message`].
pub const MESSAGE: u8 = 1;

/// Client to server: a blob to store. The body is the request id as eight
/// little-endian bytes, the length of the credential as two little-endian
/// bytes, the credential, then the blob.
pub const STORE_BLOB: u8 = 2;

/// Client to server: a request for a stored blob. The body is the request id
/// as eight little-endian bytes, the 32-byte hash, the length as eight
/// little-endian bytes, the length of the credential as two little-endian
/// bytes, and the credential.
pub const LOAD_BLOB: u8 = 3;

/// The longest credential a `STORE_BLOB` or `LOAD_BLOB` frame can carry.
pub const MAX_BLOB_CREDENTIAL: usize = u16::MAX as usize;

/// Client to server: a ping. The body is opaque and at most [`MAX_PING`]
/// bytes.
pub const PING: u8 = 4;

/// Server to client: a reply or a push. The body is
/// [`zr_gateway::codec::encode_outbound`].
pub const OUTBOUND: u8 = 1;

/// Server to client: the answer to a ping, with the ping's body.
pub const PONG: u8 = 4;

/// Server to client: the server is closing the connection. The body is one
/// refusal code byte, then UTF-8 text of at most [`MAX_GOAWAY_DETAIL`] bytes.
pub const GOAWAY: u8 = 5;

/// The largest body of a `PING` and of a `PONG`.
pub const MAX_PING: usize = 16;

/// The largest detail text of a `GOAWAY`, in bytes.
pub const MAX_GOAWAY_DETAIL: usize = 1024;

/// The default limit on the length of an ordinary frame: 1 MiB of payload
/// and 64 bytes for what surrounds it.
pub const DEFAULT_MAX_FRAME: usize = (1 << 20) + 64;

/// The default limit on the length of a frame that may carry a blob: 16 MiB
/// of content, the longest credential a frame can carry and 64 bytes for
/// what surrounds them.
pub const DEFAULT_MAX_BLOB_FRAME: usize = (16 << 20) + MAX_BLOB_CREDENTIAL + 64;

/// The length of a `LOAD_BLOB` frame without its credential: the type byte, a
/// request id, a hash, a length and the length of the credential.
const LOAD_BLOB_MIN: usize = LOAD_BLOB_LEN + 2;

/// The length of a `LOAD_BLOB` frame: the type byte, a request id, a hash and
/// a length.
const LOAD_BLOB_LEN: usize = 1 + 8 + 32 + 8;

/// The least room set aside for a body that arrives in pieces.
const MIN_BODY_RESERVE: usize = 1024;

/// The largest frames one side accepts.
///
/// Both limits are on a frame's length field, which counts the type byte and
/// the body.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FrameLimits {
    /// The limit for an ordinary frame: a `MESSAGE`.
    pub max_frame: usize,
    /// The limit for a frame that may carry a blob: a `STORE_BLOB`, and an
    /// `OUTBOUND`, which carries a loaded blob like any other reply.
    pub max_blob_frame: usize,
}

impl Default for FrameLimits {
    fn default() -> FrameLimits {
        FrameLimits {
            max_frame: DEFAULT_MAX_FRAME,
            max_blob_frame: DEFAULT_MAX_BLOB_FRAME,
        }
    }
}

impl FrameLimits {
    /// The limit for an `OUTBOUND` frame: the larger of the two limits.
    pub fn max_outbound(&self) -> usize {
        self.max_blob_frame.max(self.max_frame)
    }
}

/// Which way a stream of frames travels. The two directions have different
/// frame types.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// From the client to the server.
    ToServer,
    /// From the server to the client.
    ToClient,
}

/// The largest length a frame of `kind` may have, or `None` if the direction
/// has no such type.
fn limit_for(direction: Direction, limits: &FrameLimits, kind: u8) -> Option<usize> {
    Some(match (direction, kind) {
        (Direction::ToServer, MESSAGE) => limits.max_frame,
        (Direction::ToServer, STORE_BLOB) => limits.max_blob_frame,
        (Direction::ToServer, LOAD_BLOB) => LOAD_BLOB_MIN + MAX_BLOB_CREDENTIAL,
        (Direction::ToServer, PING) => 1 + MAX_PING,
        (Direction::ToClient, OUTBOUND) => limits.max_outbound(),
        (Direction::ToClient, PONG) => 1 + MAX_PING,
        (Direction::ToClient, GOAWAY) => 2 + MAX_GOAWAY_DETAIL,
        _ => return None,
    })
}

/// Why bytes could not be read as frames, or a frame could not be written.
///
/// Every one of these is a protocol error. A server answers it with a
/// `GOAWAY` and closes; a client gives up on the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The length field was zero. A frame has at least its type byte.
    ZeroLength,
    /// The type byte is not one this direction carries.
    UnknownType(u8),
    /// The frame is longer than its type may be.
    TooLarge {
        /// The frame's type byte.
        kind: u8,
        /// The frame's length: its type byte and its body.
        len: usize,
        /// The largest length allowed.
        max: usize,
    },
    /// The frame arrived whole, but its body could not be decoded.
    BadBody {
        /// The name of the frame type.
        frame: &'static str,
        /// What was wrong.
        detail: String,
    },
}

impl FrameError {
    pub(crate) fn bad_body(frame: &'static str, detail: impl Into<String>) -> FrameError {
        FrameError::BadBody {
            frame,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::ZeroLength => f.write_str("frame length is zero"),
            FrameError::UnknownType(kind) => write!(f, "unknown frame type {kind}"),
            FrameError::TooLarge { kind, len, max } => write!(
                f,
                "frame of type {kind} has length {len}, over the limit of {max}"
            ),
            FrameError::BadBody { frame, detail } => write!(f, "bad {frame} frame: {detail}"),
        }
    }
}

impl std::error::Error for FrameError {}

/// One frame: its type byte and its body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The type byte.
    pub kind: u8,
    /// The body. It owns its memory: nothing else is kept alive by it.
    pub body: Bytes,
}

/// Turns a stream of bytes into frames.
///
/// The bytes may arrive in pieces of any size. The decoder holds at most one
/// unfinished frame, checks a frame's length against the limit for its type
/// before it keeps any of the body, and sets memory aside only as the body
/// arrives, so a peer cannot make it hold more than it has actually sent.
///
/// After an error the decoder is finished: every later call returns the same
/// error.
#[derive(Debug)]
pub struct FrameDecoder {
    direction: Direction,
    limits: FrameLimits,
    header: [u8; HEADER_LEN],
    /// How many header bytes have been gathered.
    have: usize,
    /// The body length of the frame being gathered, once its header is whole.
    need: usize,
    body: Vec<u8>,
    failed: Option<FrameError>,
}

impl FrameDecoder {
    /// A decoder for frames travelling in `direction`, held to `limits`.
    pub fn new(direction: Direction, limits: FrameLimits) -> FrameDecoder {
        FrameDecoder {
            direction,
            limits,
            header: [0; HEADER_LEN],
            have: 0,
            need: 0,
            body: Vec::new(),
            failed: None,
        }
    }

    /// Takes bytes from the front of `input` and returns the next frame, if
    /// they complete one.
    ///
    /// When a frame is returned, `input` is left just past it, so call again
    /// to get the frames behind it. When `None` is returned, all of `input`
    /// has been taken and more bytes are needed.
    pub fn decode(&mut self, input: &mut &[u8]) -> Result<Option<Frame>, FrameError> {
        if let Some(error) = &self.failed {
            return Err(error.clone());
        }
        let result = self.step(input);
        if let Err(error) = &result {
            self.failed = Some(error.clone());
            self.have = 0;
            self.body = Vec::new();
        }
        result
    }

    fn step(&mut self, input: &mut &[u8]) -> Result<Option<Frame>, FrameError> {
        if self.have < HEADER_LEN {
            let take = (HEADER_LEN - self.have).min(input.len());
            self.header[self.have..self.have + take].copy_from_slice(&input[..take]);
            self.have += take;
            *input = &input[take..];
            if self.have < 4 {
                return Ok(None);
            }
            let [a, b, c, d, kind] = self.header;
            let len = u32::from_le_bytes([a, b, c, d]) as usize;
            if len == 0 {
                return Err(FrameError::ZeroLength);
            }
            if self.have < HEADER_LEN {
                return Ok(None);
            }
            let max = limit_for(self.direction, &self.limits, kind)
                .ok_or(FrameError::UnknownType(kind))?;
            if len > max {
                return Err(FrameError::TooLarge { kind, len, max });
            }
            self.need = len - 1;
            if input.len() >= self.need {
                // The whole body is here: copy it once, straight into the
                // frame.
                let body = Bytes::copy_from_slice(&input[..self.need]);
                *input = &input[self.need..];
                self.have = 0;
                return Ok(Some(Frame { kind, body }));
            }
            let reserve = self.need.min(input.len().max(MIN_BODY_RESERVE));
            self.body = Vec::with_capacity(reserve);
        }
        let take = (self.need - self.body.len()).min(input.len());
        if self.body.capacity() - self.body.len() < take {
            // Grow by doubling, but never past the size of the frame.
            let target = self
                .body
                .capacity()
                .saturating_mul(2)
                .max(self.body.len() + take)
                .min(self.need);
            self.body.reserve_exact(target - self.body.len());
        }
        self.body.extend_from_slice(&input[..take]);
        *input = &input[take..];
        if self.body.len() < self.need {
            return Ok(None);
        }
        self.have = 0;
        Ok(Some(Frame {
            kind: self.header[4],
            body: Bytes::from(std::mem::take(&mut self.body)),
        }))
    }

    /// Whether part of a frame has arrived and the rest has not. If the
    /// stream ends now, the frame was cut short.
    pub fn is_mid_frame(&self) -> bool {
        self.have != 0
    }

    /// How many bytes of an unfinished frame the decoder holds.
    pub fn buffered(&self) -> usize {
        self.have + self.body.len()
    }
}

/// A frame a client sends, decoded.
// A message is by far the most common frame, so it is kept inline: putting
// it behind a pointer would cost an allocation for every request.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientFrame {
    /// A gateway message. Its `early`, `principal` and `tenant` fields are
    /// never read from the wire.
    Message(Message),
    /// A blob to store.
    StoreBlob {
        /// The request id the outcome will carry.
        request: RequestId,
        /// The credential presented with it, for the gateway's checks.
        credential: Bytes,
        /// The blob's content.
        data: Bytes,
    },
    /// A request for a stored blob.
    LoadBlob {
        /// The request id the outcome will carry.
        request: RequestId,
        /// The credential presented with it, for the gateway's checks.
        credential: Bytes,
        /// The blob asked for.
        blob: BlobRef,
    },
    /// A ping. The server echoes the body in a `PONG`.
    Ping(Bytes),
}

impl ClientFrame {
    /// Decodes a frame that travelled from a client to a server.
    pub fn parse(frame: Frame) -> Result<ClientFrame, FrameError> {
        let body = frame.body;
        match frame.kind {
            MESSAGE => codec::decode_message(&body)
                .map(ClientFrame::Message)
                .map_err(|e| FrameError::bad_body("MESSAGE", e.0)),
            STORE_BLOB => {
                if body.len() < 10 {
                    return Err(FrameError::bad_body(
                        "STORE_BLOB",
                        "shorter than a request id and a credential length",
                    ));
                }
                let end = 10 + u16_at(&body, 8);
                if body.len() < end {
                    return Err(FrameError::bad_body(
                        "STORE_BLOB",
                        "shorter than its credential",
                    ));
                }
                Ok(ClientFrame::StoreBlob {
                    request: u64_at(&body, 0),
                    credential: body.slice(10..end),
                    data: body.slice(end..),
                })
            }
            LOAD_BLOB => {
                let fixed = LOAD_BLOB_MIN - 1;
                let want = if body.len() < fixed {
                    fixed
                } else {
                    fixed + u16_at(&body, fixed - 2)
                };
                if body.len() != want {
                    return Err(FrameError::bad_body(
                        "LOAD_BLOB",
                        format!("body is {} bytes, not {want}", body.len()),
                    ));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&body[8..40]);
                Ok(ClientFrame::LoadBlob {
                    request: u64_at(&body, 0),
                    credential: body.slice(fixed..),
                    blob: BlobRef {
                        hash,
                        len: u64_at(&body, 40),
                    },
                })
            }
            PING => {
                if body.len() > MAX_PING {
                    return Err(FrameError::bad_body(
                        "PING",
                        format!("body is {} bytes, over {MAX_PING}", body.len()),
                    ));
                }
                Ok(ClientFrame::Ping(body))
            }
            kind => Err(FrameError::UnknownType(kind)),
        }
    }
}

/// Reads eight little-endian bytes at `at`. The caller has checked that they
/// are there.
fn u16_at(body: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([body[at], body[at + 1]]))
}

fn u64_at(body: &[u8], at: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&body[at..at + 8]);
    u64::from_le_bytes(raw)
}

/// Starts a frame at the end of `out` and returns where it starts.
fn begin(out: &mut Vec<u8>, kind: u8) -> usize {
    let start = out.len();
    out.extend_from_slice(&[0, 0, 0, 0, kind]);
    start
}

/// Fills in the length of the frame that starts at `start`, or takes the
/// frame back out if it is longer than `max`.
fn end(out: &mut Vec<u8>, start: usize, max: usize) -> Result<(), FrameError> {
    let len = out.len() - start - 4;
    check_len(out[start + 4], len, max).inspect_err(|_| out.truncate(start))?;
    out[start..start + 4].copy_from_slice(&(len as u32).to_le_bytes());
    Ok(())
}

/// Checks a frame length against a limit and against what the length field
/// can hold.
fn check_len(kind: u8, len: usize, max: usize) -> Result<(), FrameError> {
    let max = max.min(u32::MAX as usize);
    if len > max {
        return Err(FrameError::TooLarge { kind, len, max });
    }
    Ok(())
}

/// Appends a `MESSAGE` frame to `out`.
///
/// `max` is the largest frame length the receiver accepts. If the frame
/// would be longer, `out` is left as it was.
pub fn put_message(out: &mut Vec<u8>, message: &Message, max: usize) -> Result<(), FrameError> {
    let start = begin(out, MESSAGE);
    codec::encode_message(message, out);
    end(out, start, max)
}

/// Appends a `STORE_BLOB` frame to `out`.
///
/// `max` is the largest frame length the receiver accepts. If the frame
/// would be longer, `out` is left as it was.
pub fn put_store_blob(
    out: &mut Vec<u8>,
    request: RequestId,
    credential: &[u8],
    data: &[u8],
    max: usize,
) -> Result<(), FrameError> {
    check_credential(STORE_BLOB, credential)?;
    let len = data.len().saturating_add(1 + 8 + 2 + credential.len());
    check_len(STORE_BLOB, len, max)?;
    let start = begin(out, STORE_BLOB);
    out.extend_from_slice(&request.to_le_bytes());
    out.extend_from_slice(&(credential.len() as u16).to_le_bytes());
    out.extend_from_slice(credential);
    out.extend_from_slice(data);
    end(out, start, max)
}

/// Appends a `LOAD_BLOB` frame to `out`. If the credential is longer than
/// [`MAX_BLOB_CREDENTIAL`], `out` is left as it was.
pub fn put_load_blob(
    out: &mut Vec<u8>,
    request: RequestId,
    credential: &[u8],
    blob: &BlobRef,
) -> Result<(), FrameError> {
    check_credential(LOAD_BLOB, credential)?;
    out.extend_from_slice(&((LOAD_BLOB_MIN + credential.len()) as u32).to_le_bytes());
    out.push(LOAD_BLOB);
    out.extend_from_slice(&request.to_le_bytes());
    out.extend_from_slice(&blob.hash);
    out.extend_from_slice(&blob.len.to_le_bytes());
    out.extend_from_slice(&(credential.len() as u16).to_le_bytes());
    out.extend_from_slice(credential);
    Ok(())
}

/// Checks that a blob frame's credential fits its length field.
fn check_credential(kind: u8, credential: &[u8]) -> Result<(), FrameError> {
    if credential.len() > MAX_BLOB_CREDENTIAL {
        let name = if kind == STORE_BLOB {
            "STORE_BLOB"
        } else {
            "LOAD_BLOB"
        };
        return Err(FrameError::bad_body(
            name,
            format!(
                "the credential is {} bytes, more than the {MAX_BLOB_CREDENTIAL} a frame can carry",
                credential.len()
            ),
        ));
    }
    Ok(())
}

/// Appends a `PING` frame to `out`. The body may be at most [`MAX_PING`]
/// bytes; if it is longer, `out` is left as it was.
pub fn put_ping(out: &mut Vec<u8>, body: &[u8]) -> Result<(), FrameError> {
    put_small(out, PING, body)
}

/// Appends an `OUTBOUND` frame to `out`.
///
/// `max` is the largest frame length the receiver accepts. If the frame
/// would be longer, `out` is left as it was.
pub fn put_outbound(out: &mut Vec<u8>, outbound: &Outbound, max: usize) -> Result<(), FrameError> {
    let start = begin(out, OUTBOUND);
    codec::encode_outbound(outbound, out);
    end(out, start, max)
}

/// Appends a `PONG` frame to `out`. The body may be at most [`MAX_PING`]
/// bytes; if it is longer, `out` is left as it was.
pub fn put_pong(out: &mut Vec<u8>, body: &[u8]) -> Result<(), FrameError> {
    put_small(out, PONG, body)
}

fn put_small(out: &mut Vec<u8>, kind: u8, body: &[u8]) -> Result<(), FrameError> {
    check_len(kind, body.len().saturating_add(1), 1 + MAX_PING)?;
    let start = begin(out, kind);
    out.extend_from_slice(body);
    end(out, start, 1 + MAX_PING)
}

/// Appends a `GOAWAY` frame to `out`.
///
/// A detail longer than [`MAX_GOAWAY_DETAIL`] bytes is cut short, at a
/// character boundary.
pub fn put_goaway(out: &mut Vec<u8>, code: RefusalCode, detail: &str) {
    let mut cut = detail.len().min(MAX_GOAWAY_DETAIL);
    while !detail.is_char_boundary(cut) {
        cut -= 1;
    }
    out.extend_from_slice(&((2 + cut) as u32).to_le_bytes());
    out.push(GOAWAY);
    out.push(code as u8);
    out.extend_from_slice(&detail.as_bytes()[..cut]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_core::{IdemKey, Lsn, Position, Refusal};
    use zr_gateway::Reply;

    fn small() -> FrameLimits {
        FrameLimits {
            max_frame: 256,
            max_blob_frame: 4096,
        }
    }

    fn blob() -> BlobRef {
        BlobRef {
            hash: [0xab; 32],
            len: 77,
        }
    }

    /// A deterministic source of pseudo-random numbers.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// One of each client frame, as bytes and as the frames they decode to.
    fn client_stream() -> (Vec<u8>, Vec<ClientFrame>) {
        let message = Message::command(7, "deposit", "acct-1", vec![1u8, 2, 3])
            .with_idem(IdemKey(99))
            .with_credential("token");
        let mut bytes = Vec::new();
        put_message(&mut bytes, &message, 256).unwrap();
        put_store_blob(&mut bytes, 8, b"token", b"blob bytes", 4096).unwrap();
        put_load_blob(&mut bytes, 9, b"token", &blob()).unwrap();
        put_ping(&mut bytes, b"0123456789abcdef").unwrap();
        put_ping(&mut bytes, b"").unwrap();
        put_store_blob(&mut bytes, 10, b"", b"", 4096).unwrap();
        put_load_blob(&mut bytes, 11, b"", &blob()).unwrap();
        let frames = vec![
            ClientFrame::Message(message),
            ClientFrame::StoreBlob {
                request: 8,
                credential: Bytes::from_static(b"token"),
                data: Bytes::from_static(b"blob bytes"),
            },
            ClientFrame::LoadBlob {
                request: 9,
                credential: Bytes::from_static(b"token"),
                blob: blob(),
            },
            ClientFrame::Ping(Bytes::from_static(b"0123456789abcdef")),
            ClientFrame::Ping(Bytes::new()),
            ClientFrame::StoreBlob {
                request: 10,
                credential: Bytes::new(),
                data: Bytes::new(),
            },
            ClientFrame::LoadBlob {
                request: 11,
                credential: Bytes::new(),
                blob: blob(),
            },
        ];
        (bytes, frames)
    }

    /// Feeds `pieces` to a fresh decoder and returns what it produced.
    fn decode_pieces(
        direction: Direction,
        limits: FrameLimits,
        pieces: &[&[u8]],
    ) -> Result<(Vec<Frame>, FrameDecoder), FrameError> {
        let mut decoder = FrameDecoder::new(direction, limits);
        let mut frames = Vec::new();
        for piece in pieces {
            let mut input = *piece;
            while let Some(frame) = decoder.decode(&mut input)? {
                frames.push(frame);
            }
            assert!(input.is_empty(), "`None` must mean all input was taken");
        }
        Ok((frames, decoder))
    }

    fn parse_all(frames: Vec<Frame>) -> Vec<ClientFrame> {
        frames
            .into_iter()
            .map(|f| ClientFrame::parse(f).unwrap())
            .collect()
    }

    #[test]
    fn client_frames_round_trip() {
        let (bytes, expected) = client_stream();
        let (frames, decoder) = decode_pieces(Direction::ToServer, small(), &[&bytes]).unwrap();
        assert_eq!(parse_all(frames), expected);
        assert!(!decoder.is_mid_frame());
        assert_eq!(decoder.buffered(), 0);
    }

    #[test]
    fn server_frames_round_trip() {
        let outbound = Outbound {
            request: 3,
            reply: Reply::Accepted {
                position: Position {
                    partition: 2,
                    lsn: Lsn(5),
                },
                body: Bytes::from_static(b"ok"),
            },
        };
        let mut bytes = Vec::new();
        put_outbound(&mut bytes, &outbound, 4096).unwrap();
        put_pong(&mut bytes, b"abc").unwrap();
        put_goaway(&mut bytes, RefusalCode::BadMessage, "why");
        let (frames, _) = decode_pieces(Direction::ToClient, small(), &[&bytes]).unwrap();
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].kind, OUTBOUND);
        assert_eq!(codec::decode_outbound(&frames[0].body).unwrap(), outbound);
        assert_eq!(
            frames[1],
            Frame {
                kind: PONG,
                body: Bytes::from_static(b"abc")
            }
        );
        assert_eq!(frames[2].kind, GOAWAY);
        assert_eq!(&frames[2].body[..], b"\x06why");
    }

    #[test]
    fn any_split_of_the_input_gives_the_same_frames() {
        let (bytes, expected) = client_stream();
        for cut in 0..=bytes.len() {
            let (frames, decoder) = decode_pieces(
                Direction::ToServer,
                small(),
                &[&bytes[..cut], &bytes[cut..]],
            )
            .unwrap();
            assert_eq!(parse_all(frames), expected, "split at {cut}");
            assert!(!decoder.is_mid_frame());
        }
        let pieces: Vec<&[u8]> = bytes.chunks(1).collect();
        let (frames, _) = decode_pieces(Direction::ToServer, small(), &pieces).unwrap();
        assert_eq!(parse_all(frames), expected);
        for size in [2, 3, 5, 7, 11, 64] {
            let pieces: Vec<&[u8]> = bytes.chunks(size).collect();
            let (frames, _) = decode_pieces(Direction::ToServer, small(), &pieces).unwrap();
            assert_eq!(parse_all(frames), expected, "pieces of {size}");
        }
    }

    #[test]
    fn every_truncation_leaves_the_decoder_waiting_inside_a_frame() {
        let (bytes, expected) = client_stream();
        let mut boundaries = vec![0];
        let mut at = 0;
        while at < bytes.len() {
            let len = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            at += 4 + len;
            boundaries.push(at);
        }
        assert_eq!(boundaries.len(), expected.len() + 1);
        for cut in 0..=bytes.len() {
            let (frames, decoder) =
                decode_pieces(Direction::ToServer, small(), &[&bytes[..cut]]).unwrap();
            let whole = boundaries.iter().filter(|&&b| b != 0 && b <= cut).count();
            assert_eq!(frames.len(), whole, "cut at {cut}");
            assert_eq!(
                decoder.is_mid_frame(),
                !boundaries.contains(&cut),
                "cut at {cut}"
            );
        }
    }

    #[test]
    fn bad_headers_are_errors_and_the_decoder_stays_failed() {
        let cases: [(&[u8], FrameError); 5] = [
            (&[0, 0, 0, 0], FrameError::ZeroLength),
            (&[1, 0, 0, 0, 9], FrameError::UnknownType(9)),
            (&[1, 0, 0, 0, 0], FrameError::UnknownType(0)),
            // A GOAWAY does not travel towards the server.
            (&[2, 0, 0, 0, 5, 6], FrameError::UnknownType(5)),
            (
                &[1, 1, 0, 0, MESSAGE],
                FrameError::TooLarge {
                    kind: MESSAGE,
                    len: 257,
                    max: 256,
                },
            ),
        ];
        for (bytes, expected) in cases {
            let mut decoder = FrameDecoder::new(Direction::ToServer, small());
            let mut input = bytes;
            assert_eq!(decoder.decode(&mut input), Err(expected.clone()));
            assert_eq!(decoder.buffered(), 0);
            // Good bytes after the error change nothing.
            let (good, _) = client_stream();
            let mut input = &good[..];
            assert_eq!(decoder.decode(&mut input), Err(expected));
        }
    }

    #[test]
    fn limits_depend_on_the_type_and_the_direction() {
        let limits = small();
        let header = |len: u32, kind: u8| {
            let mut h = len.to_le_bytes().to_vec();
            h.push(kind);
            h
        };
        let accepts = |direction, len: u32, kind: u8| {
            let bytes = header(len, kind);
            let mut decoder = FrameDecoder::new(direction, limits);
            decoder.decode(&mut &bytes[..]).is_ok()
        };
        use Direction::{ToClient, ToServer};
        assert!(accepts(ToServer, 256, MESSAGE));
        assert!(!accepts(ToServer, 257, MESSAGE));
        assert!(accepts(ToServer, 4096, STORE_BLOB));
        assert!(!accepts(ToServer, 4097, STORE_BLOB));
        assert!(accepts(ToServer, 51 + 65535, LOAD_BLOB));
        assert!(!accepts(ToServer, 51 + 65536, LOAD_BLOB));
        assert!(accepts(ToServer, 17, PING));
        assert!(!accepts(ToServer, 18, PING));
        assert!(accepts(ToClient, 4096, OUTBOUND));
        assert!(!accepts(ToClient, 4097, OUTBOUND));
        assert!(accepts(ToClient, 17, PONG));
        assert!(!accepts(ToClient, 18, PONG));
        assert!(accepts(ToClient, 1026, GOAWAY));
        assert!(!accepts(ToClient, 1027, GOAWAY));
        assert!(!accepts(ToClient, 10, STORE_BLOB));
        assert!(!accepts(ToClient, 49, LOAD_BLOB));
        // The limit for an outbound is the larger of the two.
        let odd = FrameLimits {
            max_frame: 500,
            max_blob_frame: 100,
        };
        let bytes = header(500, OUTBOUND);
        let mut decoder = FrameDecoder::new(ToClient, odd);
        assert!(decoder.decode(&mut &bytes[..]).is_ok());
    }

    #[test]
    fn memory_is_set_aside_only_as_the_body_arrives() {
        let limits = FrameLimits::default();
        let mut decoder = FrameDecoder::new(Direction::ToServer, limits);
        // A header that promises the largest blob frame, and ten bytes of it.
        let mut bytes = (DEFAULT_MAX_BLOB_FRAME as u32).to_le_bytes().to_vec();
        bytes.push(STORE_BLOB);
        bytes.extend_from_slice(&[7u8; 10]);
        assert_eq!(decoder.decode(&mut &bytes[..]), Ok(None));
        assert!(decoder.is_mid_frame());
        assert_eq!(decoder.buffered(), HEADER_LEN + 10);
        assert!(decoder.body.capacity() <= MIN_BODY_RESERVE);
        // As more arrives, what is set aside stays within twice what came.
        let chunk = [7u8; 1000];
        let mut received = 10;
        for _ in 0..200 {
            assert_eq!(decoder.decode(&mut &chunk[..]), Ok(None));
            received += chunk.len();
            assert!(decoder.body.capacity() <= (2 * received).max(MIN_BODY_RESERVE));
            assert!(decoder.body.capacity() < DEFAULT_MAX_BLOB_FRAME);
        }
    }

    #[test]
    fn a_body_that_arrives_in_pieces_ends_exactly_sized() {
        let data: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let mut bytes = Vec::new();
        put_store_blob(&mut bytes, 1, b"", &data, 4096).unwrap();
        for size in [1, 7, 100, 1023, 1024, 1025, 2999] {
            let pieces: Vec<&[u8]> = bytes.chunks(size).collect();
            let (frames, _) = decode_pieces(Direction::ToServer, small(), &pieces).unwrap();
            assert_eq!(frames.len(), 1);
            assert_eq!(&frames[0].body[10..], &data[..], "pieces of {size}");
        }
    }

    #[test]
    fn garbage_never_panics_and_is_never_held_past_the_limit() {
        let limits = small();
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for round in 0..4000 {
            let direction = if round % 2 == 0 {
                Direction::ToServer
            } else {
                Direction::ToClient
            };
            let mut decoder = FrameDecoder::new(direction, limits);
            let len = rng.below(600);
            let mut bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
            if round % 3 == 0 && len >= 5 {
                // Make the header plausible so that bodies are exercised too.
                let n = (rng.below(300) as u32).to_le_bytes();
                bytes[..4].copy_from_slice(&n);
                bytes[4] = 1 + rng.below(5) as u8;
            }
            let mut input = &bytes[..];
            let mut failed = false;
            while !input.is_empty() {
                let step = 1 + rng.below(40).min(input.len() - 1);
                let (mut piece, rest) = input.split_at(step);
                input = rest;
                loop {
                    match decoder.decode(&mut piece) {
                        Ok(Some(frame)) => {
                            assert!(frame.body.len() < limits.max_blob_frame);
                            let _ = ClientFrame::parse(frame);
                        }
                        Ok(None) => break,
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                assert!(decoder.buffered() <= HEADER_LEN + limits.max_blob_frame);
                if failed {
                    break;
                }
            }
        }
    }

    #[test]
    fn encoders_refuse_what_is_too_large_and_leave_the_buffer_alone() {
        let mut out = b"keep".to_vec();
        let big = Message::command(1, "n", "k", vec![0u8; 300]);
        assert!(matches!(
            put_message(&mut out, &big, 256),
            Err(FrameError::TooLarge {
                kind: MESSAGE,
                max: 256,
                ..
            })
        ));
        assert_eq!(out, b"keep");
        assert!(put_store_blob(&mut out, 1, b"", &[0u8; 4096], 4096).is_err());
        let long = vec![b'c'; MAX_BLOB_CREDENTIAL + 1];
        assert!(put_store_blob(&mut out, 1, &long, b"", usize::MAX).is_err());
        assert!(put_load_blob(&mut out, 1, &long, &blob()).is_err());
        assert_eq!(out, b"keep");
        assert!(put_ping(&mut out, &[0u8; 17]).is_err());
        assert!(put_pong(&mut out, &[0u8; 17]).is_err());
        assert_eq!(out, b"keep");
        let outbound = Outbound {
            request: 1,
            reply: Reply::Rejected {
                body: Bytes::from(vec![0u8; 300]),
            },
        };
        assert!(put_outbound(&mut out, &outbound, 256).is_err());
        assert_eq!(out, b"keep");
        // Exactly at the limit is fine.
        put_store_blob(&mut out, 1, b"", &[0u8; 4096 - 11], 4096).unwrap();
        assert_eq!(out.len(), 4 + 4 + 4096);
    }

    #[test]
    fn a_blob_frame_whose_credential_does_not_fit_its_body_is_refused() {
        let parse = |kind: u8, body: Vec<u8>| {
            ClientFrame::parse(Frame {
                kind,
                body: Bytes::from(body),
            })
        };
        let mut store = 1u64.to_le_bytes().to_vec();
        store.extend_from_slice(&5u16.to_le_bytes());
        store.extend_from_slice(b"tok");
        assert!(matches!(
            parse(STORE_BLOB, store),
            Err(FrameError::BadBody {
                frame: "STORE_BLOB",
                ..
            })
        ));
        assert!(parse(STORE_BLOB, vec![0u8; 9]).is_err());
        let mut load = Vec::new();
        put_load_blob(&mut load, 1, b"tok", &blob()).unwrap();
        let body = load[5..].to_vec();
        assert!(parse(LOAD_BLOB, body.clone()).is_ok());
        // One byte short, one byte over, and no credential length at all.
        assert!(parse(LOAD_BLOB, body[..body.len() - 1].to_vec()).is_err());
        let mut over = body.clone();
        over.push(0);
        assert!(parse(LOAD_BLOB, over).is_err());
        assert!(parse(LOAD_BLOB, body[..48].to_vec()).is_err());
    }

    #[test]
    fn a_long_goaway_detail_is_cut_at_a_character_boundary() {
        let detail = "é".repeat(MAX_GOAWAY_DETAIL);
        let mut out = Vec::new();
        put_goaway(&mut out, RefusalCode::Internal, &detail);
        let (frames, _) =
            decode_pieces(Direction::ToClient, FrameLimits::default(), &[&out]).unwrap();
        let body = &frames[0].body;
        assert_eq!(body[0], RefusalCode::Internal as u8);
        let text = std::str::from_utf8(&body[1..]).unwrap();
        assert_eq!(text.len(), MAX_GOAWAY_DETAIL);
        assert!(detail.starts_with(text));
        // An odd limit falls inside a two-byte character and backs off.
        let detail = format!("x{}", "é".repeat(MAX_GOAWAY_DETAIL));
        let mut out = Vec::new();
        put_goaway(&mut out, RefusalCode::Internal, &detail);
        assert_eq!(out.len(), HEADER_LEN + 1 + MAX_GOAWAY_DETAIL - 1);
        assert!(std::str::from_utf8(&out[HEADER_LEN + 1..]).is_ok());
    }

    #[test]
    fn bodies_that_do_not_decode_are_errors() {
        let frame = |kind, body: &'static [u8]| Frame {
            kind,
            body: Bytes::from_static(body),
        };
        let bad = |f: Frame| match ClientFrame::parse(f) {
            Err(FrameError::BadBody { frame, .. }) => frame,
            other => panic!("expected a bad body, got {other:?}"),
        };
        assert_eq!(bad(frame(MESSAGE, b"")), "MESSAGE");
        assert_eq!(bad(frame(MESSAGE, b"\x09\x00\x01")), "MESSAGE");
        assert_eq!(bad(frame(STORE_BLOB, b"1234567")), "STORE_BLOB");
        assert_eq!(bad(frame(LOAD_BLOB, b"")), "LOAD_BLOB");
        assert_eq!(bad(frame(LOAD_BLOB, &[0u8; 47])), "LOAD_BLOB");
        assert_eq!(bad(frame(LOAD_BLOB, &[0u8; 49])), "LOAD_BLOB");
        assert_eq!(bad(frame(PING, &[0u8; 17])), "PING");
        assert_eq!(
            ClientFrame::parse(frame(77, b"")),
            Err(FrameError::UnknownType(77))
        );
        // Every truncation of a message body is an error, never a panic.
        let mut body = Vec::new();
        codec::encode_message(&Message::query(5, "balance", "acct", "payload"), &mut body);
        for cut in 0..body.len() {
            let f = Frame {
                kind: MESSAGE,
                body: Bytes::copy_from_slice(&body[..cut]),
            };
            assert!(ClientFrame::parse(f).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn errors_read_as_plain_sentences() {
        assert_eq!(FrameError::ZeroLength.to_string(), "frame length is zero");
        assert_eq!(
            FrameError::UnknownType(9).to_string(),
            "unknown frame type 9"
        );
        assert_eq!(
            FrameError::TooLarge {
                kind: 1,
                len: 300,
                max: 256
            }
            .to_string(),
            "frame of type 1 has length 300, over the limit of 256"
        );
        assert_eq!(
            FrameError::bad_body("MESSAGE", "message truncated").to_string(),
            "bad MESSAGE frame: message truncated"
        );
        let refusal = Refusal::new(RefusalCode::BadMessage, "x");
        assert_eq!(refusal.code as u8, 6);
    }
}
