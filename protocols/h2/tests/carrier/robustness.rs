//! Input that is cut short, and input that is nonsense. Whatever a client
//! sends, the carrier may not panic, wait without end or break the protocol
//! itself. Three things watch for that in every test here: the reader in
//! `wire` checks every byte the server sends, the handler in `script`
//! checks every call that is made to it, and `Session::drive` checks every
//! timeout the carrier asks for.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use zero_rs_h2::{H2Config, hpack};
use zr_base::Rng;
use zr_gateway::{CloseReason, Connection, StreamId};
use zr_http::{HttpOut, HttpRequest, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::{SECOND, Session, get_fields};
use crate::vectors;
use crate::wire::{self, Event, MAX_FRAME, PREFACE, Reader, code, flag, kind, setting};

/// Tells the reader of the server's bytes what the client is about to send
/// that changes what a server may do: the room it gives for DATA, and its
/// settings. `frames` is what the client sends after the preface.
///
/// The server may never act on some of it, which does no harm: it takes the
/// client's frames in order, so what it does not act on comes after it has
/// stopped reading for good.
fn announce(reader: &mut Reader, frames: &[u8]) {
    let mut rest = frames;
    while rest.len() >= 9 {
        let length = u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) as usize;
        if length > MAX_FRAME || rest.len() - 9 < length {
            break;
        }
        let (kind, flags) = (rest[3], rest[4]);
        let stream = u32::from_be_bytes([rest[5], rest[6], rest[7], rest[8]]) & 0x7fff_ffff;
        let payload = &rest[9..9 + length];
        if kind == kind::WINDOW_UPDATE && length == 4 {
            let increment = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
            reader.granted(stream, increment & 0x7fff_ffff);
        } else if kind == kind::SETTINGS && flags & flag::ACK == 0 {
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
            reader.sent_settings(&values);
        }
        rest = &rest[9 + length..];
    }
}

/// Has the client end its side of the connection, and checks that nothing
/// is left of it: the carrier is done and asks for no more calls, the
/// server ended its own side in order, and the handler holds no exchange.
fn finish(s: &mut Session, what: &str) {
    s.end();
    assert!(s.is_done(), "{what}: the carrier is not done");
    assert_eq!(s.next_timeout(), None, "{what}");
    assert!(s.finished, "{what}: the server did not end its side");
    assert_eq!(s.closed, None, "{what}");
    assert_eq!(s.script().held(), Vec::<u64>::new(), "{what}");
}

/// The same for a client that was slow to read. Such a client may have
/// lost the connection for it: a connection that takes nothing for too
/// long is closed as it is, without a GOAWAY that would not arrive.
fn finish_slow(s: &mut Session, what: &str) {
    s.end();
    assert!(s.is_done(), "{what}: the carrier is not done");
    assert_eq!(s.next_timeout(), None, "{what}");
    assert_eq!(s.script().held(), Vec::<u64>::new(), "{what}");
    match &s.closed {
        None => assert!(s.finished, "{what}: the server did not end its side"),
        Some(reason) => assert_eq!(
            *reason,
            CloseReason::Peer {
                code: 1,
                reason: Bytes::from_static(b"write timed out"),
            },
            "{what}"
        ),
    }
}

/// What a client that keeps to the rules might send on one connection,
/// from the preface to GOAWAY, with a little of everything in it.
fn conversation() -> Vec<u8> {
    let mut encoder = hpack::Encoder::new();
    let mut block = |fields: &[(&str, &str)]| {
        let mut out = Vec::new();
        encoder.encode(
            fields
                .iter()
                .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
            &mut out,
        );
        out
    };
    let post = [
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/upload"),
    ];
    let mut bytes = PREFACE.to_vec();
    bytes.extend(wire::settings(&[
        (setting::ENABLE_PUSH, 0),
        (setting::INITIAL_WINDOW_SIZE, 70_000),
        (setting::MAX_HEADER_LIST_SIZE, 1 << 16),
    ]));
    bytes.extend(wire::settings_ack());
    bytes.extend(wire::window_update(0, 1 << 20));

    // A GET, in a frame with padding and a priority.
    let mut payload = vec![7, 0, 0, 0, 0, 15];
    payload.extend(block(&get_fields("/first?n=1")));
    payload.extend([0; 7]);
    let flags = flag::END_STREAM | flag::END_HEADERS | flag::PADDED | flag::PRIORITY;
    bytes.extend(wire::frame(kind::HEADERS, flags, 1, &payload));

    // A POST: a header block in three frames, a body in two with a PING
    // between them, and trailers.
    let mut fields = post.to_vec();
    fields.extend([
        ("content-type", "text/plain"),
        ("content-length", "11"),
        ("te", "trailers"),
    ]);
    let head = block(&fields);
    let (first, rest) = head.split_at(head.len() / 3);
    let (second, third) = rest.split_at(rest.len() / 2);
    bytes.extend(wire::headers_start(3, first, false));
    bytes.extend(wire::continuation(3, second, false));
    bytes.extend(wire::continuation(3, third, true));
    bytes.extend(wire::padded_data(3, b"hello ", 20, false));
    bytes.extend(wire::ping(*b"pingpong"));
    bytes.extend(wire::data(3, b"world", false));
    bytes.extend(wire::headers(3, &block(&[("x-checksum", "0b5e")]), true));

    // A tunnel that carries a few bytes each way and is closed again.
    bytes.extend(wire::priority(5, 0, 200));
    let connect = block(&[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/chat"),
    ]);
    bytes.extend(wire::headers(5, &connect, false));
    bytes.extend(wire::data(5, b"tunnelled", false));
    bytes.extend(wire::window_update(5, 1_000));
    bytes.extend(wire::data(5, b" bytes", false));
    bytes.extend(wire::data(5, &[], true));

    // Requests whose header blocks lean on the ones before them.
    for index in 0..3 {
        let example = vectors::block("C.4", index);
        bytes.extend(wire::headers(7 + 2 * index as u32, &example, true));
    }

    // A request the client gives up half way.
    let mut fields = post.to_vec();
    fields.push(("content-length", "100"));
    bytes.extend(wire::headers(13, &block(&fields), false));
    bytes.extend(wire::data(13, b"only this much", false));
    bytes.extend(wire::rst_stream(13, code::CANCEL));

    bytes.extend(wire::frame(0x5a, 0xff, 0, b"a frame of no known type"));
    bytes.extend(wire::settings(&[
        (setting::INITIAL_WINDOW_SIZE, 65_535),
        (0x77, 7),
    ]));
    bytes.extend(wire::headers(15, &block(&get_fields("/last")), true));
    bytes.extend(wire::goaway(0, code::NO_ERROR));
    bytes
}

/// What the server sent on one stream: every header block, the content,
/// whether it ended the stream and whether it reset it.
type Sent = (Vec<Vec<(String, String)>>, Vec<u8>, bool, Option<u32>);

/// What came of a connection, in a form that does not depend on the order
/// of things that have no order among them.
#[derive(Debug, PartialEq)]
struct Outcome {
    requests: Vec<(u64, HttpRequest)>,
    tunnelled: Vec<u8>,
    closed: Vec<u64>,
    streams: BTreeMap<u32, Sent>,
    others: Vec<String>,
}

/// Sends the client's bytes in the pieces given, ends the connection and
/// says what came of it.
fn outcome(pieces: &[&[u8]]) -> Outcome {
    let mut s = Session::start(H2Config::default(), Script::new(Answer::Echo));
    let all = pieces.concat();
    announce(&mut s.wire, &all[PREFACE.len()..]);
    for piece in pieces {
        s.send(piece);
    }
    finish(&mut s, "a whole conversation");
    let mut streams: BTreeMap<u32, Sent> = BTreeMap::new();
    let mut others = Vec::new();
    for event in std::mem::take(&mut s.events) {
        match event {
            Event::Headers {
                stream,
                fields,
                end_stream,
                ..
            } => {
                let sent = streams.entry(stream).or_default();
                sent.0.push(fields);
                sent.2 |= end_stream;
            }
            Event::Data {
                stream,
                data,
                end_stream,
            } => {
                let sent = streams.entry(stream).or_default();
                sent.1.extend(data);
                sent.2 |= end_stream;
            }
            Event::Reset { stream, code } => streams.entry(stream).or_default().3 = Some(code),
            other => others.push(format!("{other:?}")),
        }
    }
    others.sort();
    Outcome {
        requests: s.script().requests.clone(),
        tunnelled: s.script().tunnel_bytes(5),
        closed: s.script().closed.clone(),
        streams,
        others,
    }
}

#[test]
fn a_whole_conversation_goes_as_it_should() {
    let bytes = conversation();
    let got = outcome(&[&bytes]);
    let asked: Vec<u64> = got.requests.iter().map(|(stream, _)| *stream).collect();
    assert_eq!(asked, [1, 3, 5, 7, 9, 11, 15]);
    assert_eq!(&got.requests[0].1.query[..], b"n=1");
    assert_eq!(&got.requests[1].1.body[..], b"hello world");
    assert_eq!(&got.requests[2].1.protocol[..], b"websocket");
    let leaning = &got.requests[4].1;
    assert_eq!(&leaning.authority[..], b"www.example.com");
    assert_eq!(leaning.headers.get_str("cache-control"), Some("no-cache"));
    assert_eq!(got.tunnelled, b"tunnelled bytes");
    // The tunnel is the one exchange that the client ended.
    assert_eq!(got.closed, [5]);

    // Every request was answered, and the one that was given up was not.
    let answered: Vec<u32> = got.streams.keys().copied().collect();
    assert_eq!(answered, [1, 3, 5, 7, 9, 11, 15]);
    for (stream, (heads, _, ended, reset)) in &got.streams {
        assert_eq!(heads.len(), 1, "stream {stream}");
        assert_eq!(heads[0][0].1, "200", "stream {stream}");
        assert!(ended, "stream {stream}");
        assert_eq!(*reset, None, "stream {stream}");
    }
    assert_eq!(got.streams[&3].1, b"hello world");
    assert_eq!(got.streams[&5].1, b"tunnelled bytes");

    let said = |event: Event| {
        let event = format!("{event:?}");
        got.others.iter().filter(|other| **other == event).count()
    };
    assert_eq!(said(Event::SettingsAck), 2);
    assert_eq!(said(Event::PingAck(*b"pingpong")), 1);
    assert_eq!(
        said(Event::Goaway {
            last: 15,
            code: code::NO_ERROR,
            debug: String::new(),
        }),
        1
    );
}

#[test]
fn bytes_mean_the_same_however_they_are_split() {
    let bytes = conversation();
    let whole = outcome(&[&bytes]);
    let single: Vec<&[u8]> = bytes.chunks(1).collect();
    assert_eq!(outcome(&single), whole);
    for seed in 0..100 {
        let mut rng = Rng::new(seed);
        let mut pieces = Vec::new();
        let mut rest = &bytes[..];
        while !rest.is_empty() {
            let length = (rng.range(1, 60) as usize).min(rest.len());
            let (piece, later) = rest.split_at(length);
            pieces.push(piece);
            rest = later;
        }
        assert_eq!(outcome(&pieces), whole, "seed {seed}");
    }
}

#[test]
fn a_conversation_cut_short_anywhere_ends_cleanly() {
    let bytes = conversation();
    let whole = outcome(&[&bytes]);
    for length in 0..=bytes.len() {
        let cut = &bytes[..length];
        let what = format!("cut after {length} bytes");
        for (hold, close) in [(false, false), (false, true), (true, false), (true, true)] {
            let answer = if hold { Answer::Hold } else { Answer::Echo };
            let mut s = Session::start(H2Config::default(), Script::new(answer));
            announce(&mut s.wire, cut.get(PREFACE.len()..).unwrap_or(&[]));
            s.send(cut);
            if close {
                // The connection goes away under the carrier.
                s.client.close(0, b"gone");
                s.pump();
                assert!(s.is_done(), "{what}");
                assert_eq!(s.next_timeout(), None, "{what}");
                assert_eq!(s.script().held(), Vec::<u64>::new(), "{what}");
            } else {
                // The client ends its side in the middle of whatever it
                // was sending.
                finish(&mut s, &what);
            }
            // What the handler was given is the start of what it is given
            // when nothing is cut.
            let given = &s.script().requests;
            assert_eq!(given[..], whole.requests[..given.len()], "{what}");
        }
    }
}

#[test]
fn a_client_that_falls_silent_anywhere_is_let_go_in_time() {
    let bytes = conversation();
    for length in 0..=bytes.len() {
        let cut = &bytes[..length];
        let what = format!("silent after {length} bytes");
        let mut s = Session::start(H2Config::default(), Script::new(Answer::Echo));
        announce(&mut s.wire, cut.get(PREFACE.len()..).unwrap_or(&[]));
        s.send(cut);
        let since = s.now;
        for _ in 0..10 {
            if s.is_done() || s.next_timeout().is_none() {
                break;
            }
            s.advance_to_timeout();
        }
        if s.is_done() {
            // At the longest, half a minute for the rest of a request and
            // a minute for the next one.
            assert!(s.now - since <= 90 * SECOND, "{what}");
            assert!(s.finished, "{what}");
        } else {
            // Only a tunnel may stay open for as long as both sides like.
            assert_eq!(s.next_timeout(), None, "{what}");
            assert_eq!(s.script().held(), [5], "{what}");
        }
        finish(&mut s, &what);
    }
}

#[test]
fn bytes_that_are_not_http2_end_the_connection() {
    for seed in 0..600 {
        let mut rng = Rng::new(seed);
        // Nonsense from the first byte, after part of the preface, after
        // all of it, and after the client's SETTINGS too.
        let mut bytes = match seed % 4 {
            0 => Vec::new(),
            1 => PREFACE[..rng.below(PREFACE.len() as u64) as usize].to_vec(),
            2 => PREFACE.to_vec(),
            _ => [PREFACE, &wire::settings(&[]), &wire::settings_ack()].concat(),
        };
        let mut nonsense = vec![0u8; rng.below(2_000) as usize];
        rng.fill(&mut nonsense);
        bytes.extend(nonsense);

        let mut s = Session::start(H2Config::default(), Script::new(Answer::Echo));
        announce(&mut s.wire, bytes.get(PREFACE.len()..).unwrap_or(&[]));
        for piece in bytes.chunks(rng.range(1, 500) as usize) {
            s.send(piece);
        }
        let what = format!("seed {seed}");
        finish(&mut s, &what);
        assert!(s.script().requests.is_empty(), "{what}");
        // What does not begin as HTTP/2 begins is refused as that.
        let begins = &bytes[..bytes.len().min(PREFACE.len())];
        if !PREFACE.starts_with(begins) {
            let (_, why) = s.expect_goaway(code::PROTOCOL_ERROR);
            assert_eq!(why, "not an HTTP/2 connection preface", "{what}");
        }
    }
}

/// A client that does things at random. How often it does something that a
/// client may not do is `wild`, in per cent: at zero it keeps to the rules.
struct Client {
    rng: Rng,
    wild: u64,
    /// Whether it reads what the server sends only now and then, and then
    /// often not all of it.
    slow: bool,
    /// The stream it opens next.
    next: u32,
    /// Every stream it has opened, and whether it asked for a tunnel.
    started: Vec<(u32, bool)>,
    /// The streams it has not ended its side of.
    sending: Vec<u32>,
    /// The streams it has reset.
    reset: Vec<u32>,
    /// The exchanges whose response the handler has begun and not ended.
    begun: Vec<u64>,
    /// The stream on which `anything` has left a header block unfinished.
    block: Option<u32>,
}

impl Client {
    fn new(rng: Rng, wild: u64, slow: bool) -> Client {
        Client {
            rng,
            wild,
            slow,
            next: 1,
            started: Vec::new(),
            sending: Vec::new(),
            reset: Vec::new(),
            begun: Vec::new(),
            block: None,
        }
    }

    /// Sends frames, having told the reader of the server's bytes about
    /// them, and reads what the server sends: all of it, or as much as a
    /// client that is slow to read happens to.
    fn send(&mut self, s: &mut Session, frames: &[u8]) {
        announce(&mut s.wire, frames);
        if !self.slow {
            s.send(frames);
            return;
        }
        let mut rest = frames;
        let mut refused = 0;
        while !rest.is_empty() {
            let Ok(taken) = s.client.write(StreamId::SINGLE, rest) else {
                break;
            };
            rest = &rest[taken..];
            s.drive();
            if taken > 0 {
                refused = 0;
            } else if s.is_done() {
                break;
            } else {
                // The server reads no more until it is rid of what it has
                // to say itself.
                s.pump();
                refused += 1;
                assert!(refused < 1_000, "the server does not read");
            }
        }
        self.glance(s);
    }

    /// Lets the server act, and reads what a client that is slow to read
    /// would: often nothing, sometimes a little, now and then everything.
    fn glance(&mut self, s: &mut Session) {
        s.drive();
        match self.pick(&[0, 0, 0, 10, 100, 1_000, 10_000, usize::MAX]) {
            0 => {}
            usize::MAX => s.pump(),
            most => drop(s.read_up_to(most)),
        }
    }

    fn below(&mut self, n: usize) -> usize {
        self.rng.below(n as u64) as usize
    }

    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())]
    }

    /// Whether to break a rule now.
    fn wild(&mut self) -> bool {
        self.rng.below(100) < self.wild
    }

    /// A stream id of any kind: mostly one the client has opened, in
    /// whatever state that stream is by now, and sometimes the connection's,
    /// one the client has not opened yet, or one that is not its to open.
    fn any_stream(&mut self) -> u32 {
        if !self.started.is_empty() && self.below(4) > 0 {
            let at = self.below(self.started.len());
            self.started[at].0
        } else {
            self.below(self.next as usize + 4) as u32
        }
    }

    /// How many of the client's streams the server still counts as open.
    fn live(&self, s: &Session) -> usize {
        self.started
            .iter()
            .filter(|(stream, _)| !s.wire.is_done(*stream) && !self.reset.contains(stream))
            .count()
    }

    /// Opens a stream with a request.
    fn open(&mut self, s: &mut Session) {
        let limit = s.wire.theirs[&setting::MAX_CONCURRENT_STREAMS] as usize;
        if self.live(s) >= limit && !self.wild() {
            return;
        }
        let stream = self.next;
        self.next += 2;
        let filler = "f".repeat(400);
        let too_much = "f".repeat(3_000);
        let path = self.pick(&["/", "/a?b=c", "/upload", "/x/y/z"]);
        let post = [
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", path),
        ];
        let mut tunnel = false;
        let mut fields: Vec<(&str, &str)> = match self.below(12) {
            0..=3 => get_fields(path).to_vec(),
            4..=6 => post.to_vec(),
            7 => {
                let mut fields = post.to_vec();
                fields.push(("expect", "100-continue"));
                fields
            }
            8 => {
                s.wire.sent_head(stream);
                let mut fields = post.to_vec();
                fields[0] = (":method", "HEAD");
                fields
            }
            9..=10 => {
                tunnel = true;
                vec![
                    (":method", "CONNECT"),
                    (":protocol", "websocket"),
                    (":scheme", "https"),
                    (":authority", "example.com"),
                    (":path", path),
                ]
            }
            _ => vec![(":method", "CONNECT"), (":authority", "example.com:443")],
        };
        if self.below(8) == 0 {
            fields.push(("x-filler", &filler));
        }
        if self.wild() {
            // Something that makes the request malformed, or larger than
            // some servers here take.
            match self.below(9) {
                0 => drop(fields.remove(0)),
                1 => fields.push(("connection", "close")),
                2 => fields.push(("te", "gzip")),
                3 => fields.push(("Upper", "case")),
                4 => fields.insert(0, ("accept", "*/*")),
                5 => fields.push((":method", "GET")),
                6 => fields.push(("content-length", "x")),
                7 => fields.push(("x-filler", &too_much)),
                _ => fields.clear(),
            }
        }
        let block = s.block(&fields);
        let end_stream = self.below(2) == 0;
        self.started.push((stream, tunnel));
        if !end_stream {
            self.sending.push(stream);
        }

        // The start of the HEADERS frame: perhaps padding, perhaps a
        // priority.
        let mut flags = if end_stream { flag::END_STREAM } else { 0 };
        let mut payload = Vec::new();
        let mut padding = 0;
        if self.below(8) == 0 {
            flags |= flag::PADDED;
            padding = self.below(40);
            payload.push(padding as u8);
            if self.wild() {
                // The padding it announced is not there.
                padding = 0;
            }
        }
        if self.below(8) == 0 {
            flags |= flag::PRIORITY;
            let mut on = self.below(stream as usize) as u32;
            if self.wild() {
                // A stream that depends on itself.
                on = stream;
            }
            payload.extend(on.to_be_bytes());
            payload.push(self.rng.next_u64() as u8);
        }

        // The block, in one frame or in several.
        let mut cuts = BTreeSet::new();
        if self.below(4) == 0 {
            for _ in 0..3 {
                let at = self.below(block.len() + 1);
                // A frame with none of the block in it is allowed, and is
                // counted against the client all the same.
                if (at > 0 && at < block.len()) || self.wild() {
                    cuts.insert(at);
                }
            }
        }
        cuts.insert(block.len());
        // A block that never ends is the end of the connection as soon as
        // anything else is sent, so that is the rarest mistake.
        let unfinished = self.wild() && self.below(4) == 0;
        let mut bytes = Vec::new();
        let mut from = 0;
        for (index, &to) in cuts.iter().enumerate() {
            let last = index + 1 == cuts.len() && !unfinished;
            let end = if last { flag::END_HEADERS } else { 0 };
            if index == 0 {
                payload.extend_from_slice(&block[..to]);
                payload.resize(payload.len() + padding, 0);
                bytes.extend(wire::frame(kind::HEADERS, flags | end, stream, &payload));
            } else {
                bytes.extend(wire::continuation(stream, &block[from..to], last));
            }
            from = to;
        }
        self.send(s, &bytes);
    }

    /// Sends some of a request body, or some bytes of a tunnel.
    fn data(&mut self, s: &mut Session) {
        let wild = self.wild();
        let stream = if wild {
            self.any_stream()
        } else if self.sending.is_empty() {
            return self.open(s);
        } else {
            let at = self.below(self.sending.len());
            self.sending[at]
        };
        let mut length = self.pick(&[0, 1, 5, 50, 300, 2_000, 16_384]);
        let mut padding = None;
        if self.below(8) == 0 {
            padding = Some(self.below(256) as u8);
            length = length.min(16_000);
        }
        let end_stream = self.below(4) == 0;
        if !wild {
            // No more than the server has room for, and no frame that says
            // nothing.
            let room = s.wire.send_room(stream);
            let cost = length + padding.map_or(0, |padding| 1 + usize::from(padding));
            if cost > room {
                padding = None;
                length = length.min(room);
            }
            if length == 0 && !end_stream {
                return;
            }
        }
        let mut content = vec![0u8; length];
        self.rng.fill(&mut content);
        let frame = match padding {
            Some(padding) => wire::padded_data(stream, &content, padding, end_stream),
            None => wire::data(stream, &content, end_stream),
        };
        s.wire.sent_data(stream, frame.len() - 9);
        if end_stream {
            self.sending.retain(|&other| other != stream);
        }
        self.send(s, &frame);
    }

    /// Ends a request with trailers.
    fn trailers(&mut self, s: &mut Session) {
        let wild = self.wild();
        let plain: Vec<u32> = self
            .sending
            .iter()
            .copied()
            .filter(|stream| !self.started.contains(&(*stream, true)))
            .collect();
        let stream = if wild {
            self.any_stream()
        } else if plain.is_empty() {
            return;
        } else {
            self.pick(&plain)
        };
        let fields: &[(&str, &str)] = if wild {
            self.pick(&[
                &[(":path", "/")][..],
                &[("connection", "close")],
                &[("Upper", "case")],
                &[],
            ])
        } else {
            &[("x-checksum", "0b5e")]
        };
        let block = s.block(fields);
        let end_stream = !wild || self.below(2) == 0;
        if end_stream {
            self.sending.retain(|&other| other != stream);
        }
        self.send(s, &wire::headers(stream, &block, end_stream));
    }

    /// A stream the client has opened and has not reset.
    fn kept(&mut self) -> Option<u32> {
        let kept: Vec<u32> = self
            .started
            .iter()
            .map(|(stream, _)| *stream)
            .filter(|stream| !self.reset.contains(stream))
            .collect();
        if kept.is_empty() {
            None
        } else {
            Some(self.pick(&kept))
        }
    }

    /// Resets a stream.
    fn reset(&mut self, s: &mut Session) {
        let wild = self.wild();
        let stream = if wild {
            self.any_stream()
        } else if let Some(stream) = self.kept() {
            stream
        } else {
            return;
        };
        let code = self.pick(&[code::NO_ERROR, code::CANCEL, code::CANCEL, 0xdead]);
        self.sending.retain(|&other| other != stream);
        self.reset.push(stream);
        let mut frame = wire::rst_stream(stream, code);
        if wild && self.below(4) == 0 {
            frame = wire::frame(kind::RST_STREAM, 0, stream, &[0; 3]);
        }
        self.send(s, &frame);
    }

    /// Gives the server room to send.
    fn window(&mut self, s: &mut Session) {
        let wild = self.wild();
        let stream = if wild {
            self.any_stream()
        } else if self.below(2) == 0 {
            0
        } else {
            self.kept().unwrap_or(0)
        };
        let mut increment = self.pick(&[1, 100, 1_000, 65_535]);
        if wild && self.below(2) == 0 {
            increment = self.pick(&[0, 0x7fff_ffff, 0x8000_0000, u32::MAX]);
        }
        let mut frame = wire::window_update(stream, increment);
        if wild && self.below(4) == 0 {
            frame = wire::frame(kind::WINDOW_UPDATE, 0, stream, &[0; 5]);
        }
        self.send(s, &frame);
    }

    /// Changes settings.
    fn settings(&mut self, s: &mut Session) {
        let wild = self.wild();
        let mut values = Vec::new();
        for _ in 0..self.below(4) {
            let id = self.pick(&[1, 2, 3, 4, 5, 6, 0x10, 0xffff]);
            let value = match id {
                setting::HEADER_TABLE_SIZE => self.pick(&[0, 100, 4_096, 65_536]),
                setting::ENABLE_PUSH => self.pick(&[0, 1]),
                setting::INITIAL_WINDOW_SIZE => self.pick(&[0, 1, 100, 65_535, 1 << 20]),
                setting::MAX_FRAME_SIZE => self.pick(&[16_384, 1 << 20, 0xff_ffff]),
                _ => self.pick(&[0, 1, 1_000, u32::MAX]),
            };
            values.push((id, value));
        }
        if wild {
            values.push(self.pick(&[
                (setting::ENABLE_PUSH, 2),
                (setting::INITIAL_WINDOW_SIZE, 0x8000_0000),
                (setting::INITIAL_WINDOW_SIZE, 0x7fff_ffff),
                (setting::MAX_FRAME_SIZE, 16_383),
                (setting::MAX_FRAME_SIZE, 1 << 24),
                (setting::ENABLE_CONNECT_PROTOCOL, 7),
            ]));
        }
        let mut frame = wire::settings(&values);
        if wild && self.below(3) == 0 {
            frame[4] = flag::ACK;
        }
        self.send(s, &frame);
    }

    /// Asks whether the server is there.
    fn ping(&mut self, s: &mut Session) {
        let mut payload = [0u8; 8];
        self.rng.fill(&mut payload);
        let mut frame = wire::ping(payload);
        if self.wild() {
            match self.below(3) {
                0 => frame[8] = 1,
                1 => frame = wire::frame(kind::PING, 0, 0, &payload[..7]),
                _ => frame[4] = flag::ACK,
            }
        }
        self.send(s, &frame);
    }

    /// Says how much a stream matters, which the server does not use.
    fn priority(&mut self, s: &mut Session) {
        // Any stream will do, one that is not open yet included.
        let stream = 1 + self.below(self.next as usize + 3) as u32;
        let mut on = self.any_stream();
        if on == stream {
            on = 0;
        }
        let weight = self.rng.next_u64() as u8;
        let mut frame = wire::priority(stream, on, weight);
        if self.wild() {
            frame = match self.below(3) {
                0 => wire::priority(0, on, weight),
                1 => wire::priority(stream, stream, weight),
                _ => wire::frame(kind::PRIORITY, 0, stream, &[0; 4]),
            };
        }
        self.send(s, &frame);
    }

    /// Sends a frame of a type that means nothing to the server.
    fn unknown(&mut self, s: &mut Session) {
        let kind = 10 + self.below(246) as u8;
        let flags = self.rng.next_u64() as u8;
        let stream = self.any_stream();
        let mut payload = vec![0u8; self.below(60)];
        self.rng.fill(&mut payload);
        self.send(s, &wire::frame(kind, flags, stream, &payload));
    }

    /// Sends a frame with a header that can be read and anything at all in
    /// it.
    fn anything(&mut self, s: &mut Session) {
        let mut kind = self.below(11) as u8;
        if kind == kind::PUSH_PROMISE && self.below(4) > 0 {
            // No client may send that one, which is soon found out.
            kind = kind::DATA;
        }
        if self.below(4) > 0 {
            // Mostly a frame that can come next: while a header block is
            // unfinished that is CONTINUATION, and otherwise it is not.
            kind = match (self.block, kind) {
                (Some(_), _) => kind::CONTINUATION,
                (None, kind::CONTINUATION) => kind::HEADERS,
                (None, kind) => kind,
            };
        }
        let random = self.rng.next_u64() as u8;
        let flags = self.pick(&[
            0,
            flag::END_STREAM,
            flag::END_HEADERS,
            flag::END_HEADERS | flag::END_STREAM,
            random,
        ]);
        let mut stream = self.any_stream();
        if self.below(4) > 0 {
            // Mostly on a stream where a frame of its type can be, so that
            // the rest of the frame is looked at.
            match kind {
                kind::SETTINGS | kind::PING | kind::GOAWAY => stream = 0,
                kind::CONTINUATION => stream = self.block.unwrap_or(stream),
                kind::HEADERS if self.below(2) == 0 => {
                    stream = self.next;
                    self.next += 2;
                    self.started.push((stream, false));
                }
                _ => {}
            }
        }
        if matches!(kind, kind::HEADERS | kind::CONTINUATION) {
            self.block = (flags & flag::END_HEADERS == 0).then_some(stream);
        }
        if self.below(4) == 0 {
            // The bit that has to be ignored.
            stream |= 0x8000_0000;
        }
        let proper = match kind {
            kind::PRIORITY => 5,
            kind::RST_STREAM | kind::WINDOW_UPDATE => 4,
            kind::SETTINGS => 6 * self.below(3),
            kind::PING | kind::GOAWAY => 8,
            _ => self.below(60),
        };
        let length = if self.below(4) == 0 {
            self.below(60)
        } else {
            proper
        };
        let mut payload = vec![0u8; length];
        self.rng.fill(&mut payload);
        if matches!(kind, kind::HEADERS | kind::CONTINUATION) && self.below(2) == 0 {
            payload = s.block(&get_fields("/anything"));
        }
        self.send(s, &wire::frame(kind, flags, stream, &payload));
    }

    /// Has the handler say something about an exchange it holds: mostly
    /// what the exchange is ready for, and sometimes not.
    fn reply(&mut self, s: &mut Session) {
        let held = s.script().held();
        if held.is_empty() {
            return;
        }
        let stream = self.pick(&held);
        let body = Bytes::from(vec![b'r'; self.pick(&[0, 1, 100, 5_000, 40_000])]);
        let status = self.pick(&[200, 200, 200, 204, 304, 404, 500, 99]);
        let response = HttpResponse::new(status).body(body.clone());
        let begun = self.begun.contains(&stream);
        let out = match self.below(10) {
            0..=3 if !begun => HttpOut::Response { stream, response },
            4..=5 if !begun => {
                self.begun.push(stream);
                HttpOut::Head { stream, response }
            }
            6..=7 if !begun => {
                self.begun.push(stream);
                HttpOut::Tunnel {
                    stream,
                    response: HttpResponse::new(200),
                }
            }
            6..=7 => HttpOut::End { stream },
            8 => HttpOut::Reset { stream },
            _ => HttpOut::Data { stream, data: body },
        };
        if self.slow {
            s.deliver(vec![out]);
            self.glance(s);
        } else {
            s.reply(vec![out]);
        }
    }

    /// Does one thing.
    fn step(&mut self, s: &mut Session, hold: bool) {
        match self.below(100) {
            0..=19 => self.open(s),
            20..=44 => self.data(s),
            45..=49 => self.trailers(s),
            50..=55 => self.reset(s),
            56..=63 => self.window(s),
            64..=68 => self.settings(s),
            69..=72 => self.ping(s),
            73..=75 => self.priority(s),
            76..=79 if self.wild() => self.anything(s),
            76..=79 => self.unknown(s),
            80..=84 => {
                let seconds = self.pick(&[1, 1, 5, 10, 29, 31, 61]);
                if self.slow {
                    s.now += seconds * SECOND;
                    self.glance(s);
                } else {
                    s.advance(seconds * SECOND);
                }
            }
            _ if hold => self.reply(s),
            _ => self.data(s),
        }
    }
}

/// Whether the client of a seed is slow to read.
fn slow(seed: u64) -> bool {
    seed / 8 % 2 == 1
}

/// Lets one random client loose on a carrier, ends the connection and
/// returns it. The seed decides everything, how the server is configured
/// included.
fn run(seed: u64, wild: u64) -> Session {
    let mut rng = Rng::new(seed);
    let hold = seed % 2 == 1;
    let config = match seed / 2 % 4 {
        0 => H2Config::default(),
        1 => H2Config {
            max_concurrent_streams: 3,
            initial_window_size: 200,
            max_header_list_size: 300,
            max_resets: 8,
            max_empty_frames: 3,
            ..H2Config::default()
        },
        2 => H2Config {
            header_table_size: 0,
            max_header_block_size: 600,
            max_pending_output: 2_000,
            stream_timeout: 5 * SECOND,
            idle_timeout: 20 * SECOND,
            alt_svc: Some("h3=\":443\"; ma=3600".to_string()),
            ..H2Config::default()
        },
        _ => H2Config {
            header_table_size: 100,
            initial_window_size: 1,
            connection_window_size: 65_535,
            max_queued_ping_acks: 2,
            max_queued_settings_acks: 2,
            ..H2Config::default()
        },
    };
    let settings: &[(u16, u32)] = match rng.below(4) {
        0 => &[],
        1 => &[(setting::INITIAL_WINDOW_SIZE, 0)],
        2 => &[
            (setting::INITIAL_WINDOW_SIZE, 100),
            (setting::HEADER_TABLE_SIZE, 0),
        ],
        _ => &[
            (setting::INITIAL_WINDOW_SIZE, 1 << 20),
            (setting::MAX_FRAME_SIZE, 1 << 20),
        ],
    };
    let mut script = Script::new(if hold { Answer::Hold } else { Answer::Echo });
    script.limits = vec![("/upload", 100)];
    let mut s = Session::open_with(config, script, settings);
    // How much the connection takes at a time, in both directions.
    let window = [64 * 1024, 1_000, 50][rng.below(3) as usize];
    s.client.set_window(window);

    let mut client = Client::new(rng, wild, slow(seed));
    for _ in 0..3 {
        client.open(&mut s);
    }
    for _ in 0..150 {
        if s.is_done() {
            break;
        }
        client.step(&mut s, hold);
    }
    if client.slow {
        finish_slow(&mut s, &format!("seed {seed}"));
    } else {
        finish(&mut s, &format!("seed {seed}"));
    }
    s
}

#[test]
fn a_client_that_keeps_to_the_rules_is_never_told_it_broke_them() {
    let mut requests = 0;
    let mut answers = 0;
    let mut tunnelled = 0;
    for seed in 0..400 {
        let s = run(seed, 0);
        for event in &s.events {
            match event {
                // A stream may be reset because its response was complete
                // before its request, because the handler or a limit of
                // the carrier's said so, or because the client took too
                // long. Never because of what the client sent.
                Event::Reset { stream, code } => assert!(
                    matches!(*code, code::NO_ERROR | code::INTERNAL_ERROR | code::CANCEL),
                    "seed {seed}: stream {stream} was reset with code {code}"
                ),
                // The connection may be shut down for being idle, for more
                // resets than this server was configured to take, for more
                // SETTINGS frames than that, and for leaving more of its
                // answers unread than that.
                Event::Goaway { code, debug, .. } => assert!(
                    *code == code::NO_ERROR
                        || debug == "too many streams reset"
                        || debug == "too many SETTINGS frames"
                        || (slow(seed) && debug == "too many acknowledgements left unread"),
                    "seed {seed}: GOAWAY with code {code}: {debug}"
                ),
                Event::Headers { fields, .. } if fields[0].1.starts_with('2') => answers += 1,
                _ => {}
            }
        }
        requests += s.script().requests.len();
        tunnelled += s.script().tunnel.len();
    }
    // The clients got somewhere.
    assert!(requests > 5_000, "{requests} requests");
    assert!(answers > 3_000, "{answers} answers");
    assert!(tunnelled > 500, "{tunnelled} pieces of tunnel data");
}

#[test]
fn a_client_that_breaks_the_rules_at_random_is_survived() {
    let mut refused = BTreeSet::new();
    for seed in 0..1_200 {
        let s = run(seed, [1, 3, 10, 30][seed as usize / 16 % 4]);
        for event in &s.events {
            if let Event::Goaway { code, .. } = event {
                refused.insert(*code);
            }
        }
    }
    // The clients found every way there is to lose a connection over
    // what was sent.
    let all = [
        code::NO_ERROR,
        code::PROTOCOL_ERROR,
        code::FLOW_CONTROL_ERROR,
        code::STREAM_CLOSED,
        code::FRAME_SIZE_ERROR,
        code::COMPRESSION_ERROR,
        code::ENHANCE_YOUR_CALM,
    ];
    assert_eq!(refused.into_iter().collect::<Vec<u32>>(), all);
}

/// Lets loose a client that does nothing right except, now and then, to
/// open a stream for its frames to land on.
fn run_anything(seed: u64) -> Session {
    let hold = seed % 2 == 1;
    let answer = if hold { Answer::Hold } else { Answer::Echo };
    let mut s = Session::open_with(H2Config::default(), Script::new(answer), &[]);
    let mut client = Client::new(Rng::new(seed), 100, seed / 2 % 2 == 1);
    for _ in 0..40 {
        if s.is_done() {
            break;
        }
        if client.block.is_none() && client.below(3) == 0 {
            let stream = client.next;
            client.next += 2;
            let end_stream = client.below(2) == 0;
            client.started.push((stream, false));
            let block = s.block(&get_fields("/"));
            client.send(&mut s, &wire::headers(stream, &block, end_stream));
        } else {
            client.anything(&mut s);
        }
    }
    if client.slow {
        finish_slow(&mut s, &format!("seed {seed}"));
    } else {
        finish(&mut s, &format!("seed {seed}"));
    }
    s
}

#[test]
fn frames_with_anything_in_them_are_survived() {
    for seed in 0..3_000 {
        run_anything(seed);
    }
}

/// Damages bytes in one place.
fn damage(rng: &mut Rng, bytes: &mut Vec<u8>) {
    if bytes.is_empty() {
        return;
    }
    let at = rng.below(bytes.len() as u64) as usize;
    let end = (at + rng.range(1, 30) as usize).min(bytes.len());
    match rng.below(6) {
        0 => bytes[at] ^= 1 << rng.below(8),
        1 => bytes[at] = rng.next_u64() as u8,
        2 => drop(bytes.drain(at..end)),
        3 => {
            let again = bytes[at..end].to_vec();
            bytes.splice(at..at, again);
        }
        4 => {
            let mut nonsense = vec![0u8; end - at];
            rng.fill(&mut nonsense);
            bytes.splice(at..at, nonsense);
        }
        _ => bytes.truncate(at),
    }
}

/// Sends a conversation with a few mistakes in it, in pieces.
fn run_mistaken(seed: u64, good: &[u8]) -> Session {
    let mut rng = Rng::new(seed);
    let mut bytes = good.to_vec();
    for _ in 0..rng.range(1, 3) {
        damage(&mut rng, &mut bytes);
    }
    let hold = seed % 2 == 1;
    let answer = if hold { Answer::Hold } else { Answer::Echo };
    let mut s = Session::start(H2Config::default(), Script::new(answer));
    announce(&mut s.wire, bytes.get(PREFACE.len()..).unwrap_or(&[]));
    let mut rest = &bytes[..];
    while !rest.is_empty() {
        let length = (rng.range(1, 300) as usize).min(rest.len());
        let (piece, later) = rest.split_at(length);
        s.send(piece);
        rest = later;
        if rng.chance(1, 20) {
            s.advance(rng.below(40) * SECOND);
        }
    }
    finish(&mut s, &format!("seed {seed}"));
    s
}

#[test]
fn a_conversation_with_mistakes_in_it_is_survived() {
    let good = conversation();
    let mut requests = 0;
    for seed in 0..3_000 {
        requests += run_mistaken(seed, &good).script().requests.len();
    }
    // Most of each conversation was still understood.
    assert!(requests > 6_000, "{requests} requests");
}
