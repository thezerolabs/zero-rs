//! The client's half of the protocol: building frames to send, and reading
//! what the server sends while checking that it keeps to the rules.

use std::collections::{HashMap, HashSet, VecDeque};

use bytes::Bytes;
use zero_rs_h2::hpack;

/// The connection preface a client starts with.
pub const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// The largest frame payload the client allows unless it says otherwise.
pub const MAX_FRAME: usize = 16_384;

/// The window every stream and the connection start with.
pub const DEFAULT_WINDOW: i64 = 65_535;

/// Frame types.
pub mod kind {
    pub const DATA: u8 = 0;
    pub const HEADERS: u8 = 1;
    pub const PRIORITY: u8 = 2;
    pub const RST_STREAM: u8 = 3;
    pub const SETTINGS: u8 = 4;
    pub const PUSH_PROMISE: u8 = 5;
    pub const PING: u8 = 6;
    pub const GOAWAY: u8 = 7;
    pub const WINDOW_UPDATE: u8 = 8;
    pub const CONTINUATION: u8 = 9;
}

/// Frame flags.
pub mod flag {
    pub const END_STREAM: u8 = 0x1;
    pub const ACK: u8 = 0x1;
    pub const END_HEADERS: u8 = 0x4;
    pub const PADDED: u8 = 0x8;
    pub const PRIORITY: u8 = 0x20;
}

/// Settings.
pub mod setting {
    pub const HEADER_TABLE_SIZE: u16 = 1;
    pub const ENABLE_PUSH: u16 = 2;
    pub const MAX_CONCURRENT_STREAMS: u16 = 3;
    pub const INITIAL_WINDOW_SIZE: u16 = 4;
    pub const MAX_FRAME_SIZE: u16 = 5;
    pub const MAX_HEADER_LIST_SIZE: u16 = 6;
    pub const ENABLE_CONNECT_PROTOCOL: u16 = 8;
}

/// Error codes.
pub mod code {
    pub const NO_ERROR: u32 = 0;
    pub const PROTOCOL_ERROR: u32 = 1;
    pub const INTERNAL_ERROR: u32 = 2;
    pub const FLOW_CONTROL_ERROR: u32 = 3;
    pub const SETTINGS_TIMEOUT: u32 = 4;
    pub const STREAM_CLOSED: u32 = 5;
    pub const FRAME_SIZE_ERROR: u32 = 6;
    pub const REFUSED_STREAM: u32 = 7;
    pub const CANCEL: u32 = 8;
    pub const COMPRESSION_ERROR: u32 = 9;
    pub const ENHANCE_YOUR_CALM: u32 = 0xb;
}

/// One frame, as bytes.
pub fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = header(kind, flags, stream, payload.len());
    out.extend_from_slice(payload);
    out
}

/// A frame header that announces a payload of `length` bytes.
pub fn header(kind: u8, flags: u8, stream: u32, length: usize) -> Vec<u8> {
    let length = length as u32;
    let mut out = Vec::with_capacity(9 + length as usize);
    out.extend_from_slice(&length.to_be_bytes()[1..]);
    out.push(kind);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out
}

/// A SETTINGS frame.
pub fn settings(values: &[(u16, u32)]) -> Vec<u8> {
    let mut payload = Vec::new();
    for (id, value) in values {
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(&value.to_be_bytes());
    }
    frame(kind::SETTINGS, 0, 0, &payload)
}

/// The acknowledgement of a SETTINGS frame.
pub fn settings_ack() -> Vec<u8> {
    frame(kind::SETTINGS, flag::ACK, 0, &[])
}

/// A HEADERS frame that holds a whole header block.
pub fn headers(stream: u32, block: &[u8], end_stream: bool) -> Vec<u8> {
    let flags = flag::END_HEADERS | if end_stream { flag::END_STREAM } else { 0 };
    frame(kind::HEADERS, flags, stream, block)
}

/// A HEADERS frame that holds the start of a header block.
pub fn headers_start(stream: u32, fragment: &[u8], end_stream: bool) -> Vec<u8> {
    let flags = if end_stream { flag::END_STREAM } else { 0 };
    frame(kind::HEADERS, flags, stream, fragment)
}

/// A CONTINUATION frame.
pub fn continuation(stream: u32, fragment: &[u8], end_headers: bool) -> Vec<u8> {
    let flags = if end_headers { flag::END_HEADERS } else { 0 };
    frame(kind::CONTINUATION, flags, stream, fragment)
}

/// A DATA frame.
pub fn data(stream: u32, bytes: &[u8], end_stream: bool) -> Vec<u8> {
    let flags = if end_stream { flag::END_STREAM } else { 0 };
    frame(kind::DATA, flags, stream, bytes)
}

/// A DATA frame with `padding` bytes of padding.
pub fn padded_data(stream: u32, bytes: &[u8], padding: u8, end_stream: bool) -> Vec<u8> {
    let flags = flag::PADDED | if end_stream { flag::END_STREAM } else { 0 };
    let mut payload = vec![padding];
    payload.extend_from_slice(bytes);
    payload.resize(payload.len() + usize::from(padding), 0);
    frame(kind::DATA, flags, stream, &payload)
}

/// A RST_STREAM frame.
pub fn rst_stream(stream: u32, code: u32) -> Vec<u8> {
    frame(kind::RST_STREAM, 0, stream, &code.to_be_bytes())
}

/// A PING frame.
pub fn ping(payload: [u8; 8]) -> Vec<u8> {
    frame(kind::PING, 0, 0, &payload)
}

/// A GOAWAY frame.
pub fn goaway(last: u32, code: u32) -> Vec<u8> {
    let mut payload = last.to_be_bytes().to_vec();
    payload.extend_from_slice(&code.to_be_bytes());
    frame(kind::GOAWAY, 0, 0, &payload)
}

/// A WINDOW_UPDATE frame.
pub fn window_update(stream: u32, increment: u32) -> Vec<u8> {
    frame(kind::WINDOW_UPDATE, 0, stream, &increment.to_be_bytes())
}

/// A PRIORITY frame.
pub fn priority(stream: u32, depends_on: u32, weight: u8) -> Vec<u8> {
    let mut payload = depends_on.to_be_bytes().to_vec();
    payload.push(weight);
    frame(kind::PRIORITY, 0, stream, &payload)
}

/// A header field as a literal with a new name and no Huffman coding
/// (RFC 7541 section 6.2). `pattern` is 0x40 for a field that is added to
/// the dynamic table and 0x00 for one that is not.
pub fn literal(pattern: u8, name: &str, value: &[u8]) -> Vec<u8> {
    let mut out = vec![pattern];
    hpack::encode_integer(name.len(), 7, 0x00, &mut out);
    out.extend_from_slice(name.as_bytes());
    hpack::encode_integer(value.len(), 7, 0x00, &mut out);
    out.extend_from_slice(value);
    out
}

/// A dynamic table size update (RFC 7541 section 6.3).
pub fn table_size_update(size: usize) -> Vec<u8> {
    let mut out = Vec::new();
    hpack::encode_integer(size, 5, 0x20, &mut out);
    out
}

/// Something the server sent, with header blocks put together and decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Settings(Vec<(u16, u32)>),
    SettingsAck,
    Headers {
        stream: u32,
        fields: Vec<(String, String)>,
        end_stream: bool,
        /// How many frames the block came in.
        frames: usize,
    },
    Data {
        stream: u32,
        data: Vec<u8>,
        end_stream: bool,
    },
    Reset {
        stream: u32,
        code: u32,
    },
    Ping([u8; 8]),
    PingAck([u8; 8]),
    Goaway {
        last: u32,
        code: u32,
        debug: String,
    },
    WindowUpdate {
        stream: u32,
        increment: u32,
    },
}

/// A header block that is arriving.
struct Block {
    stream: u32,
    end_stream: bool,
    fragment: Vec<u8>,
    frames: usize,
}

/// Reads the server's bytes and panics as soon as they break a rule that
/// holds whatever the client did.
pub struct Reader {
    buf: Vec<u8>,
    decoder: hpack::Decoder,
    block: Option<Block>,
    seen_first: bool,
    /// The server ended its side of the connection.
    ended: bool,
    /// Streams the server has ended or reset.
    done: HashSet<u32>,
    /// Streams whose request was HEAD, as far as the client noted it.
    head: HashSet<u32>,
    /// The content-length each response declared, and the content seen.
    lengths: HashMap<u32, (Option<u64>, u64)>,
    /// The largest frame the server may send.
    max_frame: usize,
    /// The stream window the server works with: the last
    /// SETTINGS_INITIAL_WINDOW_SIZE it acknowledged.
    initial_window: i64,
    /// For each stream, DATA received less WINDOW_UPDATE sent.
    used: HashMap<u32, i64>,
    /// How much DATA the server may still send on the connection.
    conn_window: i64,
    /// SETTINGS frames the client sent that the server has not acknowledged.
    unacked: VecDeque<Vec<(u16, u32)>>,
    /// The settings the server announced.
    pub theirs: HashMap<u16, u32>,
    /// For each stream, DATA sent less WINDOW_UPDATE received.
    sent: HashMap<u32, i64>,
    /// How much DATA the client may still send on the connection.
    send_conn_window: i64,
    /// Every frame type seen, in order, for tests that look at framing.
    pub kinds: Vec<(u8, u8, u32, usize)>,
}

impl Reader {
    pub fn new() -> Reader {
        Reader {
            buf: Vec::new(),
            decoder: hpack::Decoder::new(hpack::DEFAULT_TABLE_SIZE, 16 << 20),
            block: None,
            seen_first: false,
            ended: false,
            done: HashSet::new(),
            head: HashSet::new(),
            lengths: HashMap::new(),
            max_frame: MAX_FRAME,
            initial_window: DEFAULT_WINDOW,
            used: HashMap::new(),
            conn_window: DEFAULT_WINDOW,
            unacked: VecDeque::new(),
            theirs: HashMap::new(),
            sent: HashMap::new(),
            send_conn_window: DEFAULT_WINDOW,
            kinds: Vec::new(),
        }
    }

    /// How much DATA the server may still send on a stream.
    pub fn window(&self, stream: u32) -> i64 {
        self.initial_window - self.used.get(&stream).copied().unwrap_or(0)
    }

    /// How much DATA the server may still send on the connection.
    pub fn conn_window(&self) -> i64 {
        self.conn_window
    }

    /// Notes a WINDOW_UPDATE the client sends.
    pub fn granted(&mut self, stream: u32, increment: u32) {
        if stream == 0 {
            self.conn_window += i64::from(increment);
        } else {
            *self.used.entry(stream).or_insert(0) -= i64::from(increment);
        }
    }

    /// Notes a SETTINGS frame the client sends.
    pub fn sent_settings(&mut self, values: &[(u16, u32)]) {
        self.unacked.push_back(values.to_vec());
    }

    /// Notes that the request on a stream is a HEAD.
    pub fn sent_head(&mut self, stream: u32) {
        self.head.insert(stream);
    }

    /// How much DATA the client may send on a stream now.
    pub fn send_room(&self, stream: u32) -> usize {
        let initial = self
            .theirs
            .get(&setting::INITIAL_WINDOW_SIZE)
            .map_or(DEFAULT_WINDOW, |&v| i64::from(v));
        let stream_room = initial - self.sent.get(&stream).copied().unwrap_or(0);
        stream_room.min(self.send_conn_window).max(0) as usize
    }

    /// Notes DATA the client sends.
    pub fn sent_data(&mut self, stream: u32, length: usize) {
        *self.sent.entry(stream).or_insert(0) += length as i64;
        self.send_conn_window -= length as i64;
    }

    /// Whether the server has ended or reset a stream.
    pub fn is_done(&self, stream: u32) -> bool {
        self.done.contains(&stream)
    }

    /// Takes bytes the server sent.
    pub fn feed(&mut self, bytes: &[u8], events: &mut VecDeque<Event>) {
        assert!(!self.ended, "bytes after the end of the connection");
        self.buf.extend_from_slice(bytes);
        let mut at = 0;
        while self.buf.len() - at >= 9 {
            let head = &self.buf[at..at + 9];
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
            assert!(
                length <= self.max_frame,
                "a frame of {length} bytes is larger than the client allows"
            );
            if self.buf.len() - at < 9 + length {
                break;
            }
            let kind = head[3];
            let flags = head[4];
            let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]);
            assert_eq!(stream >> 31, 0, "the reserved bit is set");
            let payload = self.buf[at + 9..at + 9 + length].to_vec();
            at += 9 + length;
            self.on_frame(kind, flags, stream, payload, events);
        }
        self.buf.drain(..at);
    }

    /// Notes that the server ended its side of the connection in order.
    pub fn finish(&mut self) {
        assert!(
            self.buf.is_empty(),
            "the connection ended inside a frame: {} bytes left",
            self.buf.len()
        );
        assert!(
            self.block.is_none(),
            "the connection ended inside a header block"
        );
        self.ended = true;
    }

    fn on_frame(
        &mut self,
        kind: u8,
        flags: u8,
        stream: u32,
        payload: Vec<u8>,
        events: &mut VecDeque<Event>,
    ) {
        self.kinds.push((kind, flags, stream, payload.len()));
        if !self.seen_first {
            assert!(
                kind == kind::SETTINGS && flags & flag::ACK == 0,
                "the first frame is not SETTINGS"
            );
            self.seen_first = true;
        }
        if let Some(block) = &self.block {
            assert!(
                kind == kind::CONTINUATION && stream == block.stream,
                "a header block was interrupted by frame type {kind} on stream {stream}"
            );
        }
        match kind {
            kind::DATA => {
                assert!(stream % 2 == 1, "DATA on stream {stream}");
                assert_eq!(flags & !flag::END_STREAM, 0, "unexpected DATA flags");
                assert!(
                    !self.done.contains(&stream),
                    "DATA on stream {stream} after its end"
                );
                let length = payload.len() as i64;
                if length > 0 {
                    assert!(
                        self.window(stream) >= length,
                        "{length} bytes of DATA on stream {stream}, whose window is {}",
                        self.window(stream)
                    );
                    assert!(
                        self.conn_window >= length,
                        "{length} bytes of DATA with a connection window of {}",
                        self.conn_window
                    );
                }
                *self.used.entry(stream).or_insert(0) += length;
                self.conn_window -= length;
                self.lengths.entry(stream).or_insert((None, 0)).1 += length as u64;
                let end_stream = flags & flag::END_STREAM != 0;
                if end_stream {
                    self.end_of_stream(stream);
                }
                events.push_back(Event::Data {
                    stream,
                    data: payload,
                    end_stream,
                });
            }
            kind::HEADERS => {
                assert!(stream % 2 == 1, "HEADERS on stream {stream}");
                assert_eq!(
                    flags & !(flag::END_STREAM | flag::END_HEADERS),
                    0,
                    "unexpected HEADERS flags"
                );
                assert!(
                    !self.done.contains(&stream),
                    "HEADERS on stream {stream} after its end"
                );
                self.block = Some(Block {
                    stream,
                    end_stream: flags & flag::END_STREAM != 0,
                    fragment: payload,
                    frames: 1,
                });
                if flags & flag::END_HEADERS != 0 {
                    self.end_of_block(events);
                }
            }
            kind::CONTINUATION => {
                assert_eq!(flags & !flag::END_HEADERS, 0, "unexpected flags");
                let block = self
                    .block
                    .as_mut()
                    .expect("CONTINUATION without a header block");
                block.fragment.extend_from_slice(&payload);
                block.frames += 1;
                if flags & flag::END_HEADERS != 0 {
                    self.end_of_block(events);
                }
            }
            kind::RST_STREAM => {
                assert!(stream != 0, "RST_STREAM on stream 0");
                assert_eq!(payload.len(), 4, "RST_STREAM of the wrong size");
                self.done.insert(stream);
                let code = u32::from_be_bytes(payload[..4].try_into().unwrap());
                events.push_back(Event::Reset { stream, code });
            }
            kind::SETTINGS => {
                assert_eq!(stream, 0, "SETTINGS on a stream");
                if flags & flag::ACK != 0 {
                    assert!(
                        payload.is_empty(),
                        "SETTINGS acknowledgement with a payload"
                    );
                    self.acknowledged();
                    events.push_back(Event::SettingsAck);
                } else {
                    assert_eq!(payload.len() % 6, 0, "SETTINGS of the wrong size");
                    let values: Vec<(u16, u32)> = payload
                        .as_chunks::<6>()
                        .0
                        .iter()
                        .map(|entry| {
                            (
                                u16::from_be_bytes([entry[0], entry[1]]),
                                u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]),
                            )
                        })
                        .collect();
                    self.theirs.extend(values.iter().copied());
                    events.push_back(Event::Settings(values));
                }
            }
            kind::PING => {
                assert_eq!(stream, 0, "PING on a stream");
                let payload: [u8; 8] = payload[..].try_into().expect("PING of the wrong size");
                events.push_back(if flags & flag::ACK != 0 {
                    Event::PingAck(payload)
                } else {
                    Event::Ping(payload)
                });
            }
            kind::GOAWAY => {
                assert_eq!(stream, 0, "GOAWAY on a stream");
                assert!(payload.len() >= 8, "GOAWAY too short");
                events.push_back(Event::Goaway {
                    last: u32::from_be_bytes(payload[..4].try_into().unwrap()),
                    code: u32::from_be_bytes(payload[4..8].try_into().unwrap()),
                    debug: String::from_utf8_lossy(&payload[8..]).into_owned(),
                });
            }
            kind::WINDOW_UPDATE => {
                assert_eq!(payload.len(), 4, "WINDOW_UPDATE of the wrong size");
                let increment = u32::from_be_bytes(payload[..4].try_into().unwrap());
                assert!(
                    increment > 0 && increment >> 31 == 0,
                    "WINDOW_UPDATE of {increment}"
                );
                if stream == 0 {
                    self.send_conn_window += i64::from(increment);
                } else {
                    *self.sent.entry(stream).or_insert(0) -= i64::from(increment);
                }
                events.push_back(Event::WindowUpdate { stream, increment });
            }
            other => panic!("a server does not send frame type {other}"),
        }
    }

    /// The server acknowledged the oldest SETTINGS frame, so it works with
    /// the values in it from here on.
    fn acknowledged(&mut self) {
        let Some(values) = self.unacked.pop_front() else {
            return;
        };
        for (id, value) in values {
            match id {
                setting::INITIAL_WINDOW_SIZE => self.initial_window = i64::from(value),
                setting::HEADER_TABLE_SIZE => self.decoder.set_max_table_size(value as usize),
                setting::MAX_FRAME_SIZE => self.max_frame = value as usize,
                _ => {}
            }
        }
    }

    fn end_of_block(&mut self, events: &mut VecDeque<Event>) {
        let block = self.block.take().unwrap();
        let mut decoded: Vec<(Bytes, Bytes)> = Vec::new();
        self.decoder
            .decode(&block.fragment, &mut decoded)
            .expect("a header block from the server does not decode");
        let fields: Vec<(String, String)> = decoded
            .iter()
            .map(|(name, value)| {
                (
                    String::from_utf8(name.to_vec()).expect("a field name is not text"),
                    String::from_utf8_lossy(value).into_owned(),
                )
            })
            .collect();
        let (first, rest) = fields.split_first().expect("an empty header block");
        assert_eq!(first.0, ":status", "a response does not start with :status");
        assert!(
            first.1.len() == 3 && first.1.bytes().all(|b| b.is_ascii_digit()),
            "status {:?}",
            first.1
        );
        for (name, value) in rest {
            assert!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_graphic() && !b.is_ascii_uppercase() && b != b':'),
                "field name {name:?}"
            );
            assert!(
                !matches!(
                    name.as_str(),
                    "connection"
                        | "keep-alive"
                        | "proxy-connection"
                        | "transfer-encoding"
                        | "upgrade"
                ),
                "connection-specific field {name:?}"
            );
            assert!(!value.contains(['\r', '\n', '\0']), "field value {value:?}");
        }
        let status: u16 = first.1.parse().unwrap();
        if status >= 200 {
            let declared = rest
                .iter()
                .find(|(name, _)| name == "content-length")
                .map(|(_, value)| value.parse::<u64>().expect("content-length"));
            let exempt = self.head.contains(&block.stream) || status == 304;
            self.lengths
                .insert(block.stream, (declared.filter(|_| !exempt), 0));
        }
        if block.end_stream {
            assert!(status >= 200, "an interim response ends the stream");
            self.end_of_stream(block.stream);
        }
        events.push_back(Event::Headers {
            stream: block.stream,
            fields,
            end_stream: block.end_stream,
            frames: block.frames,
        });
    }

    fn end_of_stream(&mut self, stream: u32) {
        self.done.insert(stream);
        if let Some((Some(declared), seen)) = self.lengths.get(&stream) {
            assert_eq!(
                declared, seen,
                "stream {stream} declared {declared} bytes of content and carried {seen}"
            );
        }
    }
}
