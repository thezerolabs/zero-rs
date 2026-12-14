//! `fuzz_h3`: HTTP/3 connections to the handler the server puts behind
//! them.
//!
//! A client speaks HTTP/3 to an `H3Carrier` with JMAP and the plain binding
//! behind it, over a connection of many streams as QUIC gives, on an edge
//! that makes the checks of [`crate::edge`]. It opens its control and QPACK
//! streams or does not, then sends requests on new streams with any
//! pseudo-header and field or a field section of any bytes, bodies and
//! trailers, WebSockets over extended CONNECT, frames of any type and
//! length on any of its streams, SETTINGS of any identifier, one-way streams
//! of any type, raw bytes, and ends, resets and stops streams, among
//! answers, pushes and the clock. The carrier's settings and the handler's
//! limits are the server's, or for some inputs ones small enough to be
//! reached. Once the connection is gone, each WebSocket that opened must
//! have been counted closed.

use zr_gateway::{Kind, Message, StreamId, StreamKind};
use zr_h3::frame::{self, stream_type};
use zr_h3::{H3Carrier, H3Config, qpack, varint};
use zr_web::ws;

use crate::edge::{Bounds, Edge, SECOND, Setup, write_answer, write_push};
use crate::input::{Input, Script, split};
use crate::web;
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
    base: 20_000,
    per_unit: 256,
};

/// What one connection may cost, for each byte of input.
const BOUNDS: Bounds = Bounds {
    drives: Linear {
        base: 400,
        per_unit: 8,
    },
    sent: Linear {
        base: 16_384,
        per_unit: 1024,
    },
};

/// The most streams of its own the client keeps track of.
const STREAMS: usize = 64;

/// Runs one input.
pub fn run(data: &[u8]) {
    let (_, allocations) = counted(|| connection(&mut Input::new(data), data.len() as u64));
    ALLOCATIONS.check("h3 allocations", allocations, data.len() as u64);
}

/// One frame.
fn frame_of(ty: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    frame::encode_frame(ty, payload, &mut out);
    out
}

/// A variable-length integer.
fn int(value: u64) -> Vec<u8> {
    let mut out = Vec::new();
    varint::encode(value & varint::MAX, &mut out);
    out
}

/// A field section holding the fields.
fn section(fields: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    qpack::encode_field_section(
        fields.iter().map(|(n, v)| (n.as_slice(), v.as_slice())),
        &mut out,
    );
    out
}

/// The carrier's settings: the server's, or small ones.
fn config(input: &mut Input<'_>, small: bool) -> H3Config {
    if !small {
        return H3Config::default();
    }
    H3Config {
        max_field_section_size: 64 + usize::from(input.u16() % 4096),
        max_pending_output: 64 + usize::from(input.u16()),
        max_request_streams: 1 + usize::from(input.byte() % 8),
        max_partial_requests: 1 + usize::from(input.byte() % 8),
        request_idle_timeout: 2 * SECOND,
        drain_time: 20 * SECOND,
    }
}

/// The client's control stream: its type and a SETTINGS frame.
fn control() -> Vec<u8> {
    let mut bytes = int(stream_type::CONTROL);
    let mut payload = Vec::new();
    for (id, value) in [(0x06, 16_384), (0x01, 0), (0x07, 0)] {
        varint::encode(id, &mut payload);
        varint::encode(value, &mut payload);
    }
    frame::encode_frame(frame::SETTINGS, &payload, &mut bytes);
    bytes
}

/// A frame type: one HTTP/3 knows, one of HTTP/2's that HTTP/3 forbids, a
/// reserved one, or any.
fn frame_type(input: &mut Input<'_>) -> u64 {
    const TYPES: [u64; 12] = [
        frame::DATA,
        frame::HEADERS,
        frame::CANCEL_PUSH,
        frame::SETTINGS,
        frame::PUSH_PROMISE,
        frame::GOAWAY,
        frame::MAX_PUSH_ID,
        0x02,
        0x06,
        0x08,
        0x09,
        0x21,
    ];
    match TYPES.get(usize::from(input.byte() % 16)) {
        Some(&ty) => ty,
        None => input.u64() & varint::MAX,
    }
}

/// A setting identifier: one HTTP/3 knows, one of HTTP/2's that HTTP/3
/// forbids, a reserved one, or any.
fn setting_id(input: &mut Input<'_>) -> u64 {
    const IDS: [u64; 8] = [0x01, 0x06, 0x07, 0x08, 0x02, 0x03, 0x04, 0x21];
    match IDS.get(usize::from(input.byte() % 10)) {
        Some(&id) => id,
        None => input.u64() & varint::MAX,
    }
}

/// A one-way stream type: the control stream, a push stream, the QPACK
/// streams, a reserved type, or any.
fn uni_type(input: &mut Input<'_>) -> u64 {
    match input.byte() % 7 {
        0 => stream_type::CONTROL,
        1 => stream_type::PUSH,
        2 => stream_type::QPACK_ENCODER,
        3 => stream_type::QPACK_DECODER,
        4 => 0x21,
        5 => 0x54,
        _ => input.u64() & varint::MAX,
    }
}

/// An error code for a reset or a stop: one of HTTP/3's, or any.
fn code(input: &mut Input<'_>) -> u64 {
    match input.byte() {
        b @ 0..=0x11 => 0x100 + u64::from(b),
        _ => input.u64() & varint::MAX,
    }
}

/// The client's streams.
struct Client {
    mine: Vec<StreamId>,
}

impl Client {
    fn keep(&mut self, stream: StreamId) {
        if self.mine.len() == STREAMS {
            self.mine.remove(0);
        }
        self.mine.push(stream);
    }

    /// One of the client's streams, if it has any.
    fn pick(&self, input: &mut Input<'_>) -> Option<StreamId> {
        let b = usize::from(input.byte());
        (!self.mine.is_empty()).then(|| self.mine[self.mine.len() - 1 - b % self.mine.len()])
    }
}

/// A request stream: a HEADERS frame holding a request, a WebSocket's
/// extended CONNECT, trailers or any bytes, perhaps a body and trailers, or
/// any bytes at all, perhaps sent in pieces. A byte of flags says which,
/// and whether the stream then ends.
fn request(edge: &mut Edge, client: &mut Client, input: &mut Input<'_>) {
    let f = input.byte();
    let mut bytes = match f % 4 {
        what @ 0..=2 => frame_of(frame::HEADERS, &section(&web::section_fields(input, what))),
        // The whole stream as it comes.
        _ if f & 0x40 != 0 => input.piece().to_vec(),
        _ => frame_of(frame::HEADERS, input.piece()),
    };
    if f & 0x04 != 0 {
        bytes.extend(frame_of(frame::DATA, input.piece()));
    }
    if f & 0x08 != 0 {
        bytes.extend(frame_of(
            frame::HEADERS,
            &section(&web::section_fields(input, 2)),
        ));
    }
    let Some(stream) = edge.open(StreamKind::Bi) else {
        return;
    };
    client.keep(stream);
    if f & 0x10 != 0 {
        for piece in split(&bytes, input.u64()) {
            edge.send(stream, piece);
        }
    } else {
        edge.send(stream, &bytes);
    }
    if f & 0x20 == 0 {
        edge.fin(stream);
    }
}

/// One connection, as the input says. Returns the client's own work
/// ([`Edge::client_work`]) once the input is used up.
fn connection(input: &mut Input<'_>, units: u64) -> (u64, u64, u64) {
    let setup = Setup::read(input);
    let small = input.bool();
    let config = config(input, small);
    let (handler, tally) = web::handler(small);
    let carrier = H3Carrier::new(handler, config);
    let mut edge = Edge::new("h3", Box::new(carrier), &setup, true, BOUNDS, units);
    edge.start();
    let mut client = Client { mine: Vec::new() };
    if !input.bool() {
        for bytes in [
            control(),
            int(stream_type::QPACK_ENCODER),
            int(stream_type::QPACK_DECODER),
        ] {
            if let Some(stream) = edge.open(StreamKind::Uni) {
                client.keep(stream);
                edge.send(stream, &bytes);
            }
        }
    }
    while !input.is_empty() {
        match input.byte() % 20 {
            op @ 0..=9 => edge.common(op, input),
            10 | 11 => request(&mut edge, &mut client, input),
            12 => {
                let payload = if input.bool() {
                    web::ws_frames(input, Some(web::MASK))
                } else {
                    input.piece().to_vec()
                };
                if let Some(stream) = client.pick(input) {
                    edge.send(stream, &frame_of(frame::DATA, &payload));
                }
            }
            13 => {
                let ty = frame_type(input);
                let payload = input.piece();
                let mut bytes = frame_of(ty, payload);
                if input.bool() {
                    // A length that is not the payload's.
                    bytes = int(ty);
                    bytes.extend(int(input.u64()));
                    bytes.extend_from_slice(payload);
                }
                if let Some(stream) = client.pick(input) {
                    edge.send(stream, &bytes);
                }
            }
            14 => {
                let bytes = input.piece();
                if let Some(stream) = client.pick(input) {
                    edge.send(stream, bytes);
                }
            }
            15 => {
                let mut bytes = int(uni_type(input));
                bytes.extend_from_slice(input.piece());
                if let Some(stream) = edge.open(StreamKind::Uni) {
                    client.keep(stream);
                    edge.send(stream, &bytes);
                }
            }
            16 => {
                if let Some(stream) = client.pick(input) {
                    edge.fin(stream);
                }
            }
            17 => {
                let code = code(input);
                if let Some(stream) = client.pick(input) {
                    edge.reset(stream, code);
                }
            }
            18 => {
                let code = code(input);
                let streams = edge.streams();
                let at = usize::from(input.byte());
                if !streams.is_empty() {
                    edge.stop(streams[at % streams.len()], code);
                }
            }
            _ => {
                let mut payload = Vec::new();
                for _ in 0..input.byte() % 5 {
                    payload.extend(int(setting_id(input)));
                    payload.extend(int(input.u64()));
                }
                if let Some(stream) = client.pick(input) {
                    edge.send(stream, &frame_of(frame::SETTINGS, &payload));
                }
            }
        }
    }
    let work = edge.client_work();
    edge.finish();
    web::check_tally(&tally);
    work
}

/// The request streams of a conversation, after those of the carrier's own
/// tests: a query, a command with its body in two frames among a frame of
/// a reserved type and one of an unknown type, and trailers after, a
/// WebSocket that subscribes, sends a command and closes, an event stream,
/// a blob and a health check.
fn requests() -> Vec<(Vec<u8>, bool)> {
    let request = |method: &str, path: &str, extra: &[(&str, &str)]| {
        let mut fields = web::owned(&[
            (":method", method),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
        ]);
        fields.extend(web::owned(extra));
        frame_of(frame::HEADERS, &section(&fields))
    };
    let mut command = request(
        "POST",
        "/c/open?key=acct-1",
        &[("content-type", "text/plain"), ("content-length", "11")],
    );
    command.extend(frame_of(frame::DATA, b"hello"));
    command.extend(frame_of(0x21, b"grease"));
    command.extend(frame_of(frame::DATA, b" world"));
    command.extend(frame_of(0x0f_0700, &[0x00, 0x75, 0x3d, 0x31]));
    command.extend(frame_of(
        frame::HEADERS,
        &section(&web::owned(&[("x-checksum", "abc")])),
    ));

    let mut socket = frame_of(frame::HEADERS, &section(&web::owned(&web::CONNECT)));
    let mut frames = Vec::new();
    for message in [
        Message::subscribe(1, "room"),
        Message::command(2, "open", "k", "p"),
    ] {
        let mut encoded = Vec::new();
        zr_gateway::codec::encode_message(&message, &mut encoded);
        ws::encode_message(&mut frames, &encoded, true, Some(web::MASK));
    }
    socket.extend(frame_of(frame::DATA, &frames));
    let mut close = Vec::new();
    ws::encode_close(&mut close, Some(1000), "done", Some(web::MASK));
    socket.extend(frame_of(frame::DATA, &close));

    let mut blob = request("POST", "/blobs", &[]);
    blob.extend(frame_of(frame::DATA, b"blob"));
    vec![
        (request("GET", "/q/balance?key=acct-1", &[]), true),
        (command, true),
        (socket, false),
        (
            request("GET", "/sub?key=room", &[("accept", "text/event-stream")]),
            true,
        ),
        (blob, true),
        (request("GET", "/healthz", &[]), true),
    ]
}

/// The inputs the corpus starts from: the conversation's streams sent
/// whole and then answered, with the server's settings and small ones, and
/// connections written from the input with each kind of step.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    for small in [false, true] {
        let mut script = Script::new();
        script.byte(0).byte(u8::from(small));
        if small {
            script.u16(2048).u16(4096).byte(3).byte(2);
        }
        script.byte(0);
        for (bytes, fin) in requests() {
            // A request stream sent whole, then perhaps left open.
            script.byte(10).byte(0x43 | if fin { 0 } else { 0x20 });
            script.piece(&bytes);
        }
        write_answer(&mut script, Some(Kind::Query), b"balance");
        write_answer(&mut script, Some(Kind::Command), b"opened");
        write_answer(&mut script, Some(Kind::Subscribe), b"");
        write_answer(&mut script, Some(Kind::Command), b"ok");
        write_answer(&mut script, Some(Kind::Subscribe), b"");
        write_answer(&mut script, None, b"");
        write_push(&mut script, b"news");
        seeds.push(script.build());
    }
    // Requests written from the input, a body sent on its own, a reset
    // stream, a stop, frames of other types, settings, and a one-way stream
    // of every type.
    let mut script = Script::new();
    script.byte(0).byte(0).byte(0);
    script.byte(10).byte(0x00).byte(0).byte(0).byte(1).byte(0);
    script
        .byte(10)
        .byte(0x30)
        .byte(0)
        .byte(1)
        .byte(0)
        .byte(1)
        .byte(0x0c);
    script.u64(0x0103_0507_0911_0d0f);
    script.byte(12).byte(0).piece(b"abcd").byte(0);
    script.byte(16).byte(0);
    write_answer(&mut script, Some(Kind::Query), b"balance");
    script.byte(10).byte(0x21).byte(0);
    script.byte(12).byte(1).byte(0);
    crate::values::write_message(&mut script, &Message::subscribe(1, "room"));
    script.byte(0);
    write_answer(&mut script, Some(Kind::Subscribe), b"");
    write_push(&mut script, b"pushed");
    script.byte(17).byte(0x0c).byte(0);
    script.byte(18).byte(0x0c).byte(1);
    script.byte(13).byte(5).piece(&[0x09]).byte(0).byte(5);
    script
        .byte(13)
        .byte(2)
        .piece(&[0x01])
        .byte(1)
        .u64(1 << 20)
        .byte(3);
    script
        .byte(19)
        .byte(3)
        .byte(1)
        .u64(4096)
        .byte(4)
        .u64(1)
        .byte(7)
        .u64(1 << 40)
        .byte(5);
    for ty in 0..6 {
        script.byte(15).byte(ty).piece(b"\x00\x04\x00");
    }
    seeds.push(script.build());
    seeds.push(ended_streams());
    seeds
}

/// The requests [`ended_streams`] sends.
const ENDED: usize = 300;

/// The steps after them.
const STEPS: usize = 2000;

/// The shape of two slow inputs of a run of a million: through a window
/// of one byte, many requests, each sent whole and ended and answered and
/// ended by the server, and then many steps that each bring the
/// connection to rest and change nothing. The requests are health checks,
/// which the server answers itself, and the steps are TLS handshakes on a
/// connection that has none to finish.
fn ended_streams() -> Vec<u8> {
    let health = frame_of(
        frame::HEADERS,
        &section(&web::owned(&[
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/healthz"),
        ])),
    );
    let mut script = Script::new();
    script.byte(0x04).byte(0).byte(0).byte(0);
    for _ in 0..ENDED {
        script.byte(10).byte(0x43).piece(&health);
    }
    for _ in 0..STEPS {
        script.byte(7);
    }
    script.build()
}

#[cfg(test)]
mod tests {
    use super::{ENDED, STEPS, connection, ended_streams};
    use crate::input::Input;

    /// Each of the client's turns visits the streams it has something to
    /// do on, a few here, and not every stream the connection has had.
    /// Visiting them all made the client's work grow with the square of
    /// the input: in a long run, two inputs of 28,596 and 30,410 bytes of
    /// this shape took 10.8 and 11.4 s at the least of three runs, where
    /// their first halves took 2.4 and 2.8 s, and the second took 12.2 s
    /// on the processor clock each time it was run again, over its limit
    /// of 12.1 s.
    #[test]
    fn the_clients_turns_leave_out_the_streams_it_is_done_with() {
        let data = ended_streams();
        let (streams, turns, visits) = connection(&mut Input::new(&data), data.len() as u64);
        assert!(
            streams >= ENDED as u64,
            "the connection had {streams} streams"
        );
        assert!(
            turns >= STEPS as u64,
            "each step brings the connection to rest: {turns} turns"
        );
        assert!(
            visits <= 8 * turns,
            "{ENDED} streams ended, then {STEPS} steps: the client visited {visits} streams \
             in {turns} turns"
        );
    }
}
