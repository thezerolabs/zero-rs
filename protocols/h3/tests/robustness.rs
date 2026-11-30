//! Input that is cut short, damaged or made up.
//!
//! Whatever a client sends, and in whatever order things happen, the carrier
//! neither panics nor hangs, and it is left in one of two states: at work on
//! an open connection, or done with a connection it closed with an error
//! code of HTTP/3 or QPACK. The scripted handler checks on its side that it
//! is told about the end of an exchange at most once, only for requests it
//! was given, and never after it ended the exchange itself.

mod support;

use bytes::Bytes;
use support::*;
use zero_rs_h3::error::*;
use zero_rs_h3::frame::{self, stream_type};
use zero_rs_h3::{H3Config, qpack, varint};
use zr_base::Rng;
use zr_gateway::{Carrier, Connection, StreamId, StreamKind};
use zr_http::{HttpOut, HttpResponse};

/// Checks the state a carrier is left in. If the connection is open, also
/// checks that everything the client can read is well formed, that requests
/// which never complete are given up in time, and that a new request is
/// still served.
fn check(h: &mut Harness, streams: &[StreamId], config: &H3Config) {
    h.drive();
    if let Some((code, _)) = h.closed() {
        assert!(!name(code).is_empty(), "closed with {code:#x}");
        assert!(h.carrier.is_done());
        assert_eq!(h.carrier.next_timeout(), None);
        assert_eq!(h.carrier.open_requests(), 0);
        return;
    }
    assert!(!h.carrier.is_done());
    assert!(h.carrier.open_requests() <= config.max_request_streams);
    h.client.set_window(1 << 16);
    for round in 0..2 {
        for &stream in streams {
            let inbox = h.read(stream);
            check_response_bytes(&inbox);
        }
        if round == 0 {
            // Long enough for every request that is still arriving.
            h.advance(config.request_idle_timeout.saturating_add(SECOND));
        }
    }
    if h.carrier.is_done() {
        return;
    }
    // What is still open is with the handler.
    let script = h.script();
    let held = script
        .requests
        .iter()
        .filter(|(id, _)| !script.closed.contains(id) && !script.ended.contains(id))
        .count();
    assert!(
        h.carrier.open_requests() <= held,
        "{} streams are open and the handler holds {held}",
        h.carrier.open_requests()
    );
    if !h.carrier.is_shutting_down() && h.carrier.open_requests() < config.max_request_streams {
        assert_eq!(h.roundtrip(&get("/hello")).text(), "hello");
    }
}

/// Writes `bytes` on a stream in pieces of random size, driving the carrier
/// after each, until the stream or the connection takes no more.
fn feed(h: &mut Harness, rng: &mut Rng, stream: StreamId, mut bytes: &[u8]) {
    let mut stalled = 0;
    while !bytes.is_empty() && stalled < 3 {
        let most = if rng.chance(1, 4) {
            1
        } else {
            rng.range(1, 2000) as usize
        };
        match h.client.write(stream, &bytes[..most.min(bytes.len())]) {
            Ok(n) => {
                bytes = &bytes[n..];
                stalled = if n == 0 { stalled + 1 } else { 0 };
            }
            Err(_) => break,
        }
        h.drive();
    }
    h.drive();
}

/// Random bytes: mostly a few, now and then a few thousand.
fn noise(rng: &mut Rng) -> Vec<u8> {
    let len = if rng.chance(1, 8) {
        rng.range(0, 5000)
    } else {
        rng.range(0, 48)
    };
    let mut bytes = vec![0u8; len as usize];
    rng.fill(&mut bytes);
    bytes
}

/// Damages `bytes` in a few random places.
fn garble(rng: &mut Rng, bytes: &mut Vec<u8>) {
    for _ in 0..rng.range(1, 4) {
        if bytes.is_empty() {
            bytes.push(rng.next_u64() as u8);
            continue;
        }
        let at = rng.below(bytes.len() as u64) as usize;
        match rng.below(6) {
            0 => bytes[at] ^= 1 << rng.below(8),
            1 => bytes[at] = rng.next_u64() as u8,
            2 => bytes.insert(at, rng.next_u64() as u8),
            3 => {
                bytes.remove(at);
            }
            4 => bytes.truncate(at),
            _ => {
                let end = (at + rng.range(1, 16) as usize).min(bytes.len());
                let piece = bytes[at..end].to_vec();
                bytes.splice(at..at, piece);
            }
        }
    }
}

fn pick<'a>(rng: &mut Rng, from: &[&'a str]) -> &'a str {
    from[rng.below(from.len() as u64) as usize]
}

const PATHS: [&str; 16] = [
    "/hello",
    "/echo",
    "/small",
    "/big?n=3000",
    "/empty",
    "/nocontent",
    "/stream",
    "/later",
    "/events",
    "/flood?n=9000",
    "/tunnel",
    "/refuse",
    "/reset",
    "/twice",
    "/head-twice",
    "/data-first",
];

const NAMES: [&str; 18] = [
    ":method",
    ":scheme",
    ":authority",
    ":path",
    ":protocol",
    ":status",
    ":other",
    "host",
    "content-length",
    "cookie",
    "te",
    "connection",
    "accept",
    "x-a",
    "X-Upper",
    "",
    "bad name",
    "transfer-encoding",
];

const VALUES: [&str; 16] = [
    "GET",
    "POST",
    "CONNECT",
    "HEAD",
    "https",
    "example.com",
    "/hello",
    "/later",
    "websocket",
    "0",
    "5",
    "",
    "trailers",
    "a\nb",
    "example.org",
    "99999999999999999999",
];

/// A field section whose lines are each laid out correctly but may say
/// anything, so that most of it gets past the decoder and some of it is a
/// request. If `wild` is set it may also hold what ends the connection.
fn loose_section(rng: &mut Rng, wild: bool) -> Vec<u8> {
    let mut out = Vec::new();
    qpack::encode_prefix(&mut out);
    if wild && rng.chance(1, 30) {
        out[rng.below(2) as usize] = rng.next_u64() as u8;
    }
    if rng.chance(3, 4) {
        // The start of a request that is in order.
        let method = pick(rng, &["GET", "GET", "POST", "HEAD", "CONNECT"]);
        qpack::encode_field(b":method", method.as_bytes(), &mut out);
        if method == "CONNECT" && rng.chance(9, 10) {
            qpack::encode_field(b":protocol", b"websocket", &mut out);
        }
        qpack::encode_field(b":scheme", b"https", &mut out);
        qpack::encode_field(b":authority", b"example.com", &mut out);
        let path = pick(rng, &PATHS);
        qpack::encode_field(b":path", path.as_bytes(), &mut out);
    }
    let table = if wild { 110 } else { 99 };
    for _ in 0..rng.below(5) {
        if !wild && rng.chance(3, 4) {
            // A field no request is the worse for.
            let name = pick(rng, &["accept", "user-agent", "cookie", "x-a"]);
            let value = pick(rng, &["*/*", "a=1", "", "trailers"]);
            qpack::encode_field(name.as_bytes(), value.as_bytes(), &mut out);
            continue;
        }
        match rng.below(12) {
            // An index into the static table, or past its end.
            0 => qpack::encode_int(rng.below(table), 6, 0xc0, &mut out),
            // An index into the dynamic table, or past the Base.
            1 if wild => qpack::encode_int(rng.below(8), 6, 0x80, &mut out),
            2 if wild => qpack::encode_int(rng.below(8), 4, 0x10, &mut out),
            // A name from the static table, or past its end, with a value.
            3 => {
                qpack::encode_int(rng.below(table), 4, 0x50, &mut out);
                qpack::encode_string(pick(rng, &VALUES).as_bytes(), 7, 0, &mut out);
            }
            // A string that claims to be Huffman-coded and is anything.
            4 if wild => {
                let junk = noise(rng);
                qpack::encode_int(junk.len() as u64, 3, 0x28, &mut out);
                out.extend_from_slice(&junk);
            }
            // A number too large to decode, which fails only its stream.
            5 if rng.chance(1, 4) => out.extend_from_slice(&[0xff; 12]),
            _ => qpack::encode_field(
                pick(rng, &NAMES).as_bytes(),
                pick(rng, &VALUES).as_bytes(),
                &mut out,
            ),
        }
    }
    out
}

/// What a client might put on a request stream: mostly a request, with
/// other things before, in and after it. If `wild` is set those may be
/// anything, including what ends the connection.
fn loose_request(rng: &mut Rng, wild: bool) -> Vec<u8> {
    let mut out = Vec::new();
    if rng.chance(1, 10) {
        out.extend(frame_of(0x21 + 0x1f * rng.below(1000), &noise(rng)));
    }
    out.extend(frame_of(frame::HEADERS, &loose_section(rng, wild)));
    for _ in 0..rng.below(4) {
        match rng.below(10) {
            0 => out.extend(frame_of(frame::HEADERS, &loose_section(rng, wild))),
            1 => out.extend(headers(&[("x-trailer", "1")])),
            2 if wild => out.extend(frame_of(rng.below(64), &noise(rng))),
            3 if wild => out.extend(noise(rng)),
            4 => out.extend(frame_of(0x21 + 0x1f * rng.below(1000), &noise(rng))),
            _ => out.extend(data(&noise(rng))),
        }
    }
    if wild && rng.chance(1, 6) {
        garble(rng, &mut out);
    }
    out
}

/// The lengths at which `wire` ends between two frames.
fn boundaries(wire: &[u8]) -> Vec<usize> {
    let mut at = 0;
    let mut out = vec![0];
    while at < wire.len() {
        let (_, a) = varint::decode(&wire[at..]).unwrap();
        let (len, b) = varint::decode(&wire[at + a..]).unwrap();
        at += a + b + len as usize;
        out.push(at);
    }
    out
}

/// Request streams that are valid as they stand.
fn valid_streams() -> Vec<Vec<u8>> {
    let mut post = request(
        "POST",
        "/echo",
        &[("content-type", "text/plain"), ("content-length", "11")],
    );
    post.extend(data(b"hello"));
    post.extend(frame_of(0x21, b"grease"));
    post.extend(data(b" world"));
    post.extend(frame_of(0x0f_0700, &[0x00, 0x75, 0x3d, 0x31]));
    post.extend(headers(&[("x-checksum", "abc"), ("x-more", "def")]));

    let mut plain = request("POST", "/echo", &[("cookie", "a=1"), ("cookie", "b=2")]);
    plain.extend(data(&pattern(300)));
    plain.extend(data(b""));
    plain.extend(data(&pattern(70)));

    let mut tunnel = connect("/tunnel");
    tunnel.extend(data(b"ping"));
    tunnel.extend(frame_of(0x40, &[7; 70]));
    tunnel.extend(data(b"pong"));

    vec![get("/hello"), get("/big?n=2000"), post, plain, tunnel]
}

/// What the client reads in answer to `wire` sent whole.
fn answer_to(wire: &[u8]) -> Message {
    let mut h = Harness::new();
    h.roundtrip(wire)
}

// Truncation.

#[test]
fn every_truncation_of_a_request_stream_that_is_then_finished() {
    let config = H3Config::default();
    for wire in valid_streams() {
        let between = boundaries(&wire);
        for cut in 0..=wire.len() {
            let mut h = Harness::new();
            let stream = h.open();
            h.write(stream, &wire[..cut]);
            h.finish(stream);
            if between.contains(&cut) {
                // A shorter stream that is still a sequence of whole frames.
                h.expect_open();
            } else {
                h.expect_connection_error(H3_FRAME_ERROR);
            }
            check(&mut h, &[stream], &config);
        }
    }
}

#[test]
fn every_truncation_of_a_request_stream_that_is_then_reset() {
    let config = H3Config::default();
    for wire in valid_streams() {
        for cut in 0..=wire.len() {
            let mut h = Harness::new();
            let stream = h.open();
            h.write(stream, &wire[..cut]);
            h.client.reset(stream, H3_REQUEST_CANCELLED);
            h.drive();
            h.expect_open();
            assert_eq!(h.carrier.open_requests(), 0, "cut at {cut}");
            assert_eq!(h.carrier.next_timeout(), None);
            check(&mut h, &[stream], &config);
        }
    }
}

#[test]
fn every_truncation_of_a_request_stream_that_is_then_left_alone() {
    let config = H3Config::default();
    for wire in valid_streams() {
        for cut in 0..=wire.len() {
            let mut h = Harness::new();
            let stream = h.begin(&wire[..cut]);
            h.expect_open();
            check(&mut h, &[stream], &config);
        }
    }
}

#[test]
fn a_request_stream_split_at_any_point_is_served_as_if_it_were_whole() {
    for wire in valid_streams() {
        let whole = answer_to(&wire);
        for cut in 0..=wire.len() {
            let mut h = Harness::new();
            let stream = h.begin(&wire[..cut]);
            h.expect_open();
            h.write(stream, &wire[cut..]);
            h.finish(stream);
            let split = h.reply(stream);
            assert_eq!(split.status, whole.status, "cut at {cut}");
            assert_eq!(split.headers, whole.headers, "cut at {cut}");
            assert_eq!(split.body, whole.body, "cut at {cut}");
            assert_eq!(h.carrier.open_requests(), 0);
            h.expect_open();
        }
    }
}

#[test]
fn every_truncation_of_the_critical_streams() {
    let mut control = int(stream_type::CONTROL);
    control.extend(settings(&[(0x06, 16_384), (0x01, 0), (0x21, 7), (0x08, 1)]));
    control.extend(frame_of(frame::MAX_PUSH_ID, &int(3)));
    control.extend(frame_of(0x0f_0700, &[0x00, 0x75, 0x3d, 0x31]));
    control.extend(frame_of(frame::GOAWAY, &int(8)));
    control.extend(frame_of(0x21, &[0; 100]));
    control.extend(frame_of(frame::GOAWAY, &int(4)));
    // Set Dynamic Table Capacity, 0, twice.
    let encoder = [0x02, 0x20, 0x20];
    // Stream Cancellation for stream 0 and for stream 191.
    let decoder = [0x03, 0x40, 0x7f, 0x80, 0x01];
    let config = H3Config::default();
    for wire in [&control[..], &encoder[..], &decoder[..]] {
        for cut in 0..=wire.len() {
            // Left open, a prefix is no error.
            let mut h = Harness::bare(config.clone());
            h.drive();
            let stream = h.client.open(StreamKind::Uni).unwrap();
            h.write(stream, &wire[..cut]);
            h.expect_open();
            // Closed, it is one as soon as the stream has said what it is.
            h.finish(stream);
            if cut == 0 {
                h.expect_open();
            } else {
                h.expect_connection_error(H3_CLOSED_CRITICAL_STREAM);
            }
            check(&mut h, &[], &config);
        }
    }
}

// Garbage.

#[test]
fn garbage_on_a_request_stream() {
    let config = H3Config::default();
    let mut rng = Rng::new(0x6172_6261_6765_0001);
    for case in 0..600 {
        let mut h = Harness::new();
        let mut bytes = match case % 4 {
            // Anything at all.
            0 => noise(&mut rng),
            // A HEADERS frame of the right length around anything at all.
            1 => frame_of(frame::HEADERS, &noise(&mut rng)),
            // A request, then anything at all.
            2 => {
                let mut bytes = request("POST", "/echo", &[]);
                bytes.extend(noise(&mut rng));
                bytes
            }
            // A valid stream, damaged.
            _ => {
                let all = valid_streams();
                let mut bytes = all[rng.below(all.len() as u64) as usize].clone();
                garble(&mut rng, &mut bytes);
                bytes
            }
        };
        if rng.chance(1, 10) {
            garble(&mut rng, &mut bytes);
        }
        let stream = h.open();
        feed(&mut h, &mut rng, stream, &bytes);
        match rng.below(3) {
            0 => {
                let _ = h.client.finish(stream);
            }
            1 => h.client.reset(stream, rng.next_u64() >> 2),
            _ => {}
        }
        check(&mut h, &[stream], &config);
    }
}

#[test]
fn field_sections_that_say_anything() {
    let config = H3Config::default();
    let mut rng = Rng::new(0x6172_6261_6765_0002);
    let mut served = 0;
    let mut refused = 0;
    for _ in 0..1500 {
        let mut h = Harness::new();
        let stream = h.open();
        let wild = rng.chance(1, 2);
        let bytes = loose_request(&mut rng, wild);
        feed(&mut h, &mut rng, stream, &bytes);
        if rng.chance(2, 3) {
            let _ = h.client.finish(stream);
        }
        h.drive();
        served += h.script().requests.len();
        refused += h.resets(stream).len();
        check(&mut h, &[stream], &config);
    }
    // The generator reaches both sides of the validation.
    assert!(served > 150, "{served} requests were served");
    assert!(refused > 300, "{refused} streams were reset");
}

#[test]
fn garbage_on_the_control_stream() {
    let config = H3Config::default();
    let mut rng = Rng::new(0x6172_6261_6765_0003);
    for case in 0..600 {
        let mut h = Harness::bare(config.clone());
        h.drive();
        let mut bytes = int(stream_type::CONTROL);
        match case % 4 {
            // Anything at all.
            0 => bytes.extend(noise(&mut rng)),
            // Settings, then anything at all.
            1 => {
                bytes.extend(settings(&[(0x06, 16_384), (0x08, 1)]));
                bytes.extend(noise(&mut rng));
            }
            // Frames of the right length around anything at all.
            2 => {
                for _ in 0..rng.range(1, 5) {
                    let ty = if rng.chance(1, 2) {
                        pick_type(&mut rng)
                    } else {
                        rng.below(1 << 20)
                    };
                    bytes.extend(frame_of(ty, &noise(&mut rng)));
                }
            }
            // A valid stream, damaged.
            _ => {
                bytes.extend(settings(&[(0x06, 16_384), (0x01, 0), (0x07, 0)]));
                bytes.extend(frame_of(frame::MAX_PUSH_ID, &int(3)));
                bytes.extend(frame_of(frame::GOAWAY, &int(8)));
                bytes.extend(frame_of(0x21, b"grease"));
                garble(&mut rng, &mut bytes);
            }
        }
        let stream = h.client.open(StreamKind::Uni).unwrap();
        feed(&mut h, &mut rng, stream, &bytes);
        if rng.chance(1, 4) {
            let _ = h.client.finish(stream);
        }
        check(&mut h, &[], &config);
    }
}

/// One of the frame types HTTP/3 defines or sets aside.
fn pick_type(rng: &mut Rng) -> u64 {
    [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0d,
    ][rng.below(11) as usize]
}

#[test]
fn garbage_on_the_qpack_streams() {
    let config = H3Config::default();
    let mut rng = Rng::new(0x6172_6261_6765_0004);
    for case in 0..600 {
        let mut h = Harness::bare(config.clone());
        h.drive();
        let ty = if case % 2 == 0 {
            stream_type::QPACK_ENCODER
        } else {
            stream_type::QPACK_DECODER
        };
        let mut bytes = int(ty);
        if rng.chance(1, 2) {
            bytes.extend(noise(&mut rng));
        } else {
            // What these streams may carry, damaged.
            let allowed: &[u8] = if case % 2 == 0 {
                &[0x20, 0x20, 0x20]
            } else {
                &[0x40, 0x7f, 0x80, 0x01, 0x44]
            };
            bytes.extend_from_slice(allowed);
            if rng.chance(2, 3) {
                garble(&mut rng, &mut bytes);
            }
        }
        let stream = h.client.open(StreamKind::Uni).unwrap();
        feed(&mut h, &mut rng, stream, &bytes);
        if rng.chance(1, 4) {
            let _ = h.client.finish(stream);
        }
        check(&mut h, &[], &config);
    }
}

#[test]
fn garbage_on_streams_of_any_type() {
    let config = H3Config::default();
    let mut rng = Rng::new(0x6172_6261_6765_0005);
    for _ in 0..300 {
        let mut h = Harness::new();
        for _ in 0..rng.range(1, 30) {
            let Ok(stream) = h.client.open(StreamKind::Uni) else {
                break;
            };
            let bytes = noise(&mut rng);
            feed(&mut h, &mut rng, stream, &bytes);
            match rng.below(4) {
                0 => {
                    let _ = h.client.finish(stream);
                }
                1 => h.client.reset(stream, rng.next_u64() >> 2),
                _ => {}
            }
            h.drive();
        }
        check(&mut h, &[], &config);
    }
}

// Anything, in any order.

/// One thing the handler might ask for.
fn random_out(rng: &mut Rng, stream: u64) -> HttpOut {
    match rng.below(8) {
        0 => HttpOut::Response {
            stream,
            response: HttpResponse::new(200).body(pattern(rng.below(3000) as usize)),
        },
        1 => HttpOut::Head {
            stream,
            response: HttpResponse::new(200).body("start;"),
        },
        2..=4 => HttpOut::Data {
            stream,
            data: Bytes::from(pattern(rng.below(5000) as usize)),
        },
        5 => HttpOut::End { stream },
        6 => HttpOut::Reset { stream },
        _ => HttpOut::Tunnel {
            stream,
            response: HttpResponse::new(200),
        },
    }
}

/// Limits that are sometimes the defaults and sometimes small enough to be
/// reached.
fn random_config(rng: &mut Rng) -> H3Config {
    let mut config = H3Config::default();
    if rng.chance(1, 6) {
        config.max_request_streams = rng.range(1, 6) as usize;
    }
    if rng.chance(1, 6) {
        config.max_partial_requests = rng.range(1, 3) as usize;
    }
    if rng.chance(1, 6) {
        config.max_field_section_size = 256;
    }
    if rng.chance(1, 2) {
        config.max_pending_output = rng.range(0, 8000) as usize;
    }
    if rng.chance(1, 2) {
        config.request_idle_timeout = rng.range(1, 10) * SECOND;
    }
    config
}

/// A request stream the client has opened, and what it has yet to send.
struct Sending {
    stream: StreamId,
    /// The rest of what it set out to send, in whole frames.
    rest: Vec<u8>,
    /// Whether DATA frames may follow that: the request has no trailers.
    more: bool,
}

/// Whether DATA frames may follow `wire`, which is a sequence of whole
/// frames: it holds a header section and no trailer section.
fn data_may_follow(wire: &[u8]) -> bool {
    let sections = frames(wire)
        .iter()
        .filter(|(ty, _)| *ty == frame::HEADERS)
        .count();
    sections == 1
}

#[test]
fn a_client_a_handler_and_a_clock_doing_anything_in_any_order() {
    let mut seeds = Rng::new(0x6172_6261_6765_0006);
    for case in 0..600 {
        // Shown only if the case fails.
        eprintln!("case {case}");
        let mut rng = seeds.fork();
        let config = random_config(&mut rng);
        let mut h = Harness::with(config.clone());
        let mut sent: Vec<Sending> = Vec::new();
        for _ in 0..rng.range(20, 150) {
            if h.carrier.is_done() {
                break;
            }
            let at = rng.below(sent.len().max(1) as u64) as usize;
            let stream = sent.get(at).map_or(StreamId(0), |s| s.stream);
            match rng.below(100) {
                // A new request: whole, or cut between two frames, or now
                // and then cut anywhere or not a request at all.
                0..=19 if sent.len() < 40 => {
                    let Ok(stream) = h.client.open(StreamKind::Bi) else {
                        continue;
                    };
                    let wild = rng.chance(1, 100);
                    let mut wire = if rng.chance(1, 3) {
                        let all = valid_streams();
                        all[rng.below(all.len() as u64) as usize].clone()
                    } else {
                        loose_request(&mut rng, wild)
                    };
                    let mut more = false;
                    let mut cut = wire.len();
                    if wild {
                        cut = rng.below(wire.len() as u64 + 1) as usize;
                        wire.truncate(cut);
                    } else {
                        more = data_may_follow(&wire);
                        if rng.chance(1, 2) {
                            let between = boundaries(&wire);
                            cut = between[rng.below(between.len() as u64) as usize];
                        }
                    }
                    feed(&mut h, &mut rng, stream, &wire[..cut]);
                    let rest = wire.split_off(cut);
                    if rest.is_empty() && rng.chance(1, 2) {
                        let _ = h.client.finish(stream);
                    }
                    sent.push(Sending { stream, rest, more });
                }
                // More of a request, or bytes for a tunnel.
                0..=39 => {
                    let Some(sending) = sent.get_mut(at) else {
                        continue;
                    };
                    let mut bytes = std::mem::take(&mut sending.rest);
                    if bytes.is_empty() && sending.more {
                        bytes = match rng.below(6) {
                            0 => data(b"bye"),
                            1 => data(b"abort"),
                            2 => data(b"flood 6000"),
                            3 => frame_of(0x21, b"grease"),
                            _ => data(&noise(&mut rng)),
                        };
                    } else if rng.chance(1, 2) {
                        let between = boundaries(&bytes);
                        let cut = between[rng.below(between.len() as u64) as usize];
                        sending.rest = bytes.split_off(cut);
                    }
                    feed(&mut h, &mut rng, stream, &bytes);
                    let sending = &sent[at];
                    if sending.rest.is_empty() && !sending.more && rng.chance(1, 2) {
                        let _ = h.client.finish(stream);
                    }
                }
                // The end of a request. Rarely in the middle of one.
                40..=51 => {
                    let whole = sent.get(at).is_some_and(|s| s.rest.is_empty());
                    if whole || rng.chance(1, 30) {
                        let _ = h.client.finish(stream);
                    }
                }
                52..=55 => h.client.reset(stream, rng.next_u64() >> 2),
                56..=59 => h.client.stop(stream, rng.next_u64() >> 2),
                // The handler speaks, sometimes about a stream that does
                // not exist or is not its to speak about.
                60..=74 => {
                    let about = stream.0 + 4 * rng.below(2);
                    let mut outs = vec![random_out(&mut rng, about)];
                    if rng.chance(1, 4) {
                        outs.push(random_out(&mut rng, about));
                    }
                    if rng.chance(2, 3) {
                        h.deliver(outs);
                    } else {
                        h.carrier.handler_mut().at_tick = outs;
                        h.carrier.handler_mut().timer = Some(h.now + rng.below(3) * SECOND);
                    }
                }
                75..=82 => h.now += rng.below(8 * SECOND),
                83..=86 => {
                    let window = if rng.chance(1, 2) {
                        rng.range(1, 300)
                    } else {
                        1 << 16
                    };
                    h.client.set_window(window as usize);
                }
                87..=94 => {
                    h.pull(stream);
                }
                // A one-way stream, nearly always of a type that is not
                // known and so is refused without harm.
                95..=96 => {
                    if let Ok(uni) = h.client.open(StreamKind::Uni) {
                        let mut bytes = int(0x21 + 0x1f * rng.below(100));
                        if rng.chance(1, 20) {
                            bytes = int(rng.below(5));
                        }
                        bytes.extend(noise(&mut rng));
                        feed(&mut h, &mut rng, uni, &bytes);
                    }
                }
                // Frames a client may send on its control stream.
                97 => {
                    let frame = match rng.below(3) {
                        0 => frame_of(frame::MAX_PUSH_ID, &int(1000)),
                        1 => frame_of(0x0f_0700, &[0x00, 0x75, 0x3d, 0x31]),
                        _ => frame_of(0x21 + 0x1f * rng.below(100), &noise(&mut rng)),
                    };
                    let control = h.control.unwrap();
                    feed(&mut h, &mut rng, control, &frame);
                }
                98 => {
                    let early = rng.chance(1, 2);
                    h.client.set_early(early);
                }
                _ => match rng.below(6) {
                    0..=2 => h.carrier.shutdown(),
                    // The ways to end a connection: anything at all on a
                    // request stream or on a critical one.
                    3 => {
                        let bytes = noise(&mut rng);
                        feed(&mut h, &mut rng, stream, &bytes);
                    }
                    4 => {
                        let bytes = noise(&mut rng);
                        let critical = StreamId([2, 6, 10][rng.below(3) as usize]);
                        feed(&mut h, &mut rng, critical, &bytes);
                    }
                    _ => {}
                },
            }
            h.drive();
        }
        let streams: Vec<StreamId> = sent.iter().map(|s| s.stream).collect();
        check(&mut h, &streams, &config);
    }
}
