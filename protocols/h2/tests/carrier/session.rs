//! One connection under test: the carrier on the server end of an in-memory
//! connection, and the test as the client on the other end.

use std::collections::VecDeque;

use zero_rs_h2::{H2Config, hpack};
use zr_core::Nanos;
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{
    Carrier as _, CloseReason, ConnEvent, Connection, Outbound, Read, Reply, StreamId,
};
use zr_http::HttpOut;

use crate::script::{Answer, Carrier, Script};
use crate::wire::{self, Event, MAX_FRAME, PREFACE, Reader, setting};

/// One second of the carrier's time.
pub const SECOND: Nanos = 1_000_000_000;

/// The fields of a plain GET for `path`.
pub fn get_fields(path: &str) -> [(&str, &str); 4] {
    [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", path),
    ]
}

/// What the server sent on one stream.
#[derive(Debug, Default)]
pub struct Exchange {
    /// Every header block, in order.
    pub heads: Vec<Vec<(String, String)>>,
    /// The content of every DATA frame, joined.
    pub body: Vec<u8>,
    /// The size of each DATA frame.
    pub data_frames: Vec<usize>,
    /// How many frames each header block came in.
    pub head_frames: Vec<usize>,
    /// The server ended the stream.
    pub ended: bool,
    /// The server reset the stream, with this code.
    pub reset: Option<u32>,
}

impl Exchange {
    /// The fields of the last header block.
    pub fn head(&self) -> &[(String, String)] {
        self.heads.last().expect("no response head")
    }

    /// The status of the last header block.
    pub fn status(&self) -> u16 {
        self.head()[0].1.parse().unwrap()
    }

    /// A field of the last header block. It may be there only once.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut found = self.head().iter().filter(|(n, _)| n == name);
        let first = found.next();
        assert!(found.next().is_none(), "{name} is there more than once");
        first.map(|(_, value)| value.as_str())
    }

    /// Whether the server sent nothing at all on the stream.
    pub fn is_empty(&self) -> bool {
        self.heads.is_empty() && self.data_frames.is_empty() && !self.ended && self.reset.is_none()
    }
}

/// A connection, the carrier that serves it and the client that tests it.
pub struct Session {
    pub carrier: Carrier,
    pub server: MemConn,
    pub client: MemConn,
    pub gateway: Recorder,
    pub now: Nanos,
    /// What the server sent and the test has not looked at yet.
    pub events: VecDeque<Event>,
    pub wire: Reader,
    encoder: hpack::Encoder,
    /// The server ended its side of the connection in order.
    pub finished: bool,
    /// Why the connection was closed under the client, if it was.
    pub closed: Option<CloseReason>,
}

impl Session {
    /// A connection on which nothing has been sent yet.
    pub fn start(config: H2Config, script: Script) -> Session {
        let (client, server) = MemConn::pair_single();
        Session {
            carrier: Carrier::new(script, config),
            server,
            client,
            gateway: Recorder::new(),
            now: 5 * SECOND,
            events: VecDeque::new(),
            wire: Reader::new(),
            encoder: hpack::Encoder::new(),
            finished: false,
            closed: None,
        }
    }

    /// A connection that has got through the start: both sides have sent
    /// and acknowledged SETTINGS.
    pub fn open_with(config: H2Config, script: Script, settings: &[(u16, u32)]) -> Session {
        let mut session = Session::start(config, script);
        session.write(PREFACE);
        session.settings(settings);
        assert!(matches!(session.next(), Event::Settings(_)));
        let mut next = session.next();
        if matches!(next, Event::WindowUpdate { stream: 0, .. }) {
            next = session.next();
        }
        assert_eq!(next, Event::SettingsAck);
        // A client works to the server's settings from the moment it
        // acknowledges them.
        if let Some(&size) = session.wire.theirs.get(&setting::HEADER_TABLE_SIZE) {
            session.encoder.set_max_table_size(size as usize);
        }
        session.send(&wire::settings_ack());
        assert!(session.events.is_empty(), "{:?}", session.events);
        session
    }

    /// An open connection with default settings on the client's side and a
    /// handler that echoes.
    pub fn open(config: H2Config) -> Session {
        Session::open_with(config, Script::new(Answer::Echo), &[])
    }

    /// An open connection with default settings on both sides and a handler
    /// that leaves every request for the test to answer.
    pub fn open_held() -> Session {
        Session::open_with(H2Config::default(), Script::new(Answer::Hold), &[])
    }

    pub fn script(&self) -> &Script {
        self.carrier.handler()
    }

    pub fn script_mut(&mut self) -> &mut Script {
        self.carrier.handler_mut()
    }

    /// Whether the carrier has finished with the connection.
    pub fn is_done(&self) -> bool {
        self.carrier.is_done()
    }

    /// When the carrier wants to be driven next.
    pub fn next_timeout(&self) -> Option<Nanos> {
        self.carrier.next_timeout()
    }

    /// Drives the carrier once, and checks that it does not ask to be
    /// driven again at a time that has already come.
    pub fn drive(&mut self) {
        self.carrier
            .drive(&mut self.server, &mut self.gateway, self.now);
        if let Some(at) = self.carrier.next_timeout() {
            let handler_due = self.script().timer.is_some_and(|at| at <= self.now);
            assert!(
                at > self.now || handler_due,
                "after drive at {} the next timeout is {at}",
                self.now
            );
        }
    }

    /// Reads what the server has written. Returns how many bytes that was.
    pub fn read(&mut self) -> usize {
        let mut total = 0;
        let mut buf = [0u8; 4096];
        loop {
            match self.client.read(StreamId::SINGLE, &mut buf) {
                Ok(Read::Data(n)) => {
                    total += n;
                    self.wire.feed(&buf[..n], &mut self.events);
                }
                Ok(Read::End) => {
                    if !self.finished {
                        self.finished = true;
                        self.wire.finish();
                    }
                    break;
                }
                Ok(Read::Blocked) | Err(_) => break,
            }
        }
        for event in self.client.events() {
            if let ConnEvent::Closed { reason } = event {
                self.closed = Some(reason);
            }
        }
        total
    }

    /// Reads no more than `limit` bytes of what the server has written, as
    /// a client that is slow to read would. Returns how many bytes it read.
    pub fn read_up_to(&mut self, limit: usize) -> usize {
        let mut buf = vec![0u8; limit];
        match self.client.read(StreamId::SINGLE, &mut buf) {
            Ok(Read::Data(n)) => {
                self.wire.feed(&buf[..n], &mut self.events);
                n
            }
            _ => 0,
        }
    }

    /// Drives the carrier and reads its output until nothing more comes.
    pub fn pump(&mut self) {
        // Far more rounds than any test needs. A server that never stops
        // sending has failed, and is not something to wait for.
        for _ in 0..10_000_000 {
            self.drive();
            if self.read() == 0 {
                return;
            }
        }
        panic!("the server never stops sending");
    }

    /// Writes bytes to the server without driving it. They have to fit.
    pub fn write(&mut self, bytes: &[u8]) {
        self.client.write_all(StreamId::SINGLE, bytes);
    }

    /// Sends bytes to the server and lets it act on them. Bytes that a
    /// closed or finished connection does not take are dropped.
    pub fn send(&mut self, bytes: &[u8]) {
        let mut rest = bytes;
        let mut refused = 0;
        while !rest.is_empty() {
            let Ok(taken) = self.client.write(StreamId::SINGLE, rest) else {
                break;
            };
            rest = &rest[taken..];
            if !rest.is_empty() {
                self.pump();
                if taken > 0 {
                    refused = 0;
                } else if self.carrier.is_done() {
                    break;
                } else {
                    // A server that is not done and has been read from has
                    // no reason to leave the client's bytes where they are.
                    refused += 1;
                    assert!(refused < 1_000, "the server does not read");
                }
            }
        }
        self.pump();
    }

    /// Compresses a header block.
    pub fn block(&mut self, fields: &[(&str, &str)]) -> Vec<u8> {
        let mut block = Vec::new();
        self.encoder.encode(
            fields
                .iter()
                .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
            &mut block,
        );
        block
    }

    /// Sends a header block in one HEADERS frame.
    pub fn request(&mut self, stream: u32, fields: &[(&str, &str)], end_stream: bool) {
        if fields.contains(&(":method", "HEAD")) {
            self.wire.sent_head(stream);
        }
        let block = self.block(fields);
        self.send(&wire::headers(stream, &block, end_stream));
    }

    /// Sends a GET.
    pub fn get(&mut self, stream: u32, path: &str) {
        self.request(stream, &get_fields(path), true);
    }

    /// Sends a POST with a body, keeping to the server's windows.
    pub fn post(&mut self, stream: u32, path: &str, body: &[u8]) {
        let length = body.len().to_string();
        self.request(
            stream,
            &[
                (":method", "POST"),
                (":scheme", "https"),
                (":authority", "example.com"),
                (":path", path),
                ("content-length", &length),
            ],
            false,
        );
        self.upload(stream, body, true);
    }

    /// Sends DATA frames, never more than the server's windows allow.
    pub fn upload(&mut self, stream: u32, body: &[u8], end_stream: bool) {
        let mut rest = body;
        if rest.is_empty() {
            if end_stream {
                self.send(&wire::data(stream, &[], true));
            }
            return;
        }
        while !rest.is_empty() {
            let mut room = self.wire.send_room(stream);
            if room == 0 {
                self.pump();
                room = self.wire.send_room(stream);
                assert!(room > 0, "the server gives stream {stream} no room");
            }
            let (part, later) = rest.split_at(room.min(MAX_FRAME).min(rest.len()));
            self.wire.sent_data(stream, part.len());
            self.send(&wire::data(stream, part, later.is_empty() && end_stream));
            rest = later;
        }
    }

    /// Sends a WINDOW_UPDATE.
    pub fn grant(&mut self, stream: u32, increment: u32) {
        self.wire.granted(stream, increment);
        self.send(&wire::window_update(stream, increment));
    }

    /// Sends a SETTINGS frame.
    pub fn settings(&mut self, values: &[(u16, u32)]) {
        self.wire.sent_settings(values);
        self.send(&wire::settings(values));
    }

    /// Has the handler ask for `outs`, as it would when the answer to
    /// something it submitted comes back. The client reads nothing yet.
    pub fn deliver(&mut self, outs: Vec<HttpOut>) {
        self.script_mut().pending.extend(outs);
        self.carrier.deliver(
            &mut self.server,
            &mut self.gateway,
            Outbound {
                request: 0,
                reply: Reply::Signalled,
                promised: None,
            },
            self.now,
        );
    }

    /// Has the handler ask for `outs`, and reads what the server sends.
    pub fn reply(&mut self, outs: Vec<HttpOut>) {
        self.deliver(outs);
        self.pump();
    }

    /// Lets time pass.
    pub fn advance(&mut self, by: Nanos) {
        self.now += by;
        self.pump();
    }

    /// Lets time pass until the carrier's next timeout, and returns how
    /// long that was.
    pub fn advance_to_timeout(&mut self) -> Nanos {
        let at = self.carrier.next_timeout().expect("no timeout is set");
        assert!(at > self.now, "the timeout is not in the future");
        let waited = at - self.now;
        self.now = at;
        self.pump();
        waited
    }

    /// The client ends its side of the connection.
    pub fn end(&mut self) {
        let _ = self.client.finish(StreamId::SINGLE);
        self.pump();
    }

    /// The next thing the server sent.
    pub fn next(&mut self) -> Event {
        self.events
            .pop_front()
            .expect("the server sent nothing more")
    }

    /// Takes what the server sent on one stream out of the events.
    pub fn exchange(&mut self, stream: u32) -> Exchange {
        let mut exchange = Exchange::default();
        let mut others = VecDeque::new();
        for event in self.events.drain(..) {
            match event {
                Event::Headers {
                    stream: id,
                    fields,
                    end_stream,
                    frames,
                } if id == stream => {
                    exchange.heads.push(fields);
                    exchange.head_frames.push(frames);
                    exchange.ended |= end_stream;
                }
                Event::Data {
                    stream: id,
                    data,
                    end_stream,
                } if id == stream => {
                    exchange.data_frames.push(data.len());
                    exchange.body.extend_from_slice(&data);
                    exchange.ended |= end_stream;
                }
                Event::Reset { stream: id, code } if id == stream => {
                    assert!(exchange.reset.is_none(), "stream {stream} was reset twice");
                    exchange.reset = Some(code);
                }
                other => others.push_back(other),
            }
        }
        self.events = others;
        exchange
    }

    /// Takes every WINDOW_UPDATE for a stream out of the events and returns
    /// their sum.
    pub fn window_updates(&mut self, stream: u32) -> u64 {
        let mut sum = 0;
        self.events.retain(|event| match event {
            Event::WindowUpdate {
                stream: id,
                increment,
            } if *id == stream => {
                sum += u64::from(*increment);
                false
            }
            _ => true,
        });
        sum
    }

    /// Checks that the server reset a stream with `code` and sent nothing
    /// else on it.
    pub fn expect_reset(&mut self, stream: u32, code: u32) {
        let exchange = self.exchange(stream);
        assert_eq!(exchange.reset, Some(code), "{exchange:?}");
        assert!(
            exchange.heads.is_empty() && exchange.body.is_empty(),
            "{exchange:?}"
        );
    }

    /// Checks that the server ended the connection with a GOAWAY of `code`
    /// and nothing after it, and returns the last stream id and the reason
    /// the GOAWAY gave.
    pub fn expect_goaway(&mut self, code: u32) -> (u32, String) {
        let at = self
            .events
            .iter()
            .position(|event| matches!(event, Event::Goaway { .. }))
            .unwrap_or_else(|| panic!("no GOAWAY in {:?}", self.events));
        assert_eq!(
            at + 1,
            self.events.len(),
            "frames after GOAWAY: {:?}",
            self.events
        );
        let Some(Event::Goaway {
            last,
            code: sent,
            debug,
        }) = self.events.remove(at)
        else {
            unreachable!()
        };
        assert_eq!(sent, code, "GOAWAY said {debug:?}");
        assert!(self.finished, "the connection was not ended after GOAWAY");
        assert!(self.carrier.is_done());
        assert_eq!(self.carrier.next_timeout(), None);
        (last, debug)
    }

    /// Checks that the connection still works, with a PING.
    pub fn expect_alive(&mut self) {
        let payload = *b"alive?!!";
        self.send(&wire::ping(payload));
        let at = self
            .events
            .iter()
            .position(|event| *event == Event::PingAck(payload))
            .unwrap_or_else(|| panic!("no answer to PING in {:?}", self.events));
        self.events.remove(at);
        assert!(!self.carrier.is_done());
    }
}
