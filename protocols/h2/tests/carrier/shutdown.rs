//! The ways a connection ends: the server stops, the client leaves, or the
//! connection goes away under both of them.

use std::collections::VecDeque;

use bytes::Bytes;
use zero_rs_h2::H2Config;
use zr_gateway::testing::MemConn;
use zr_gateway::{
    Carrier as _, CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId,
    StreamKind,
};
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::{SECOND, Session, get_fields};
use crate::vectors;
use crate::wire::{self, Event, PREFACE, code};

fn respond(stream: u64) -> HttpOut {
    HttpOut::Response {
        stream,
        response: HttpResponse::text(200, "done"),
    }
}

/// The GOAWAY of an orderly end.
fn goodbye(last: u32) -> Event {
    Event::Goaway {
        last,
        code: code::NO_ERROR,
        debug: String::new(),
    }
}

/// Asks the carrier to stop the way a server does: through the method of
/// the `Carrier` trait.
fn stop(s: &mut Session) -> bool {
    zr_gateway::Carrier::shutdown(&mut s.carrier, &mut s.server, &mut s.gateway, s.now)
}

/// The highest stream id there can be, which the first GOAWAY of a shutdown
/// with streams open names.
const ALL: u32 = 0x7fff_ffff;

/// Takes the first GOAWAY of a shutdown with streams open, and the PING
/// behind it, from what was read, and returns the PING's payload.
fn announced(s: &mut Session) -> [u8; 8] {
    assert_eq!(s.next(), goodbye(ALL));
    let Event::Ping(payload) = s.next() else {
        panic!("no PING after the first GOAWAY");
    };
    payload
}

/// The client's answer to a PING.
fn ack(payload: [u8; 8]) -> Vec<u8> {
    wire::frame(wire::kind::PING, wire::flag::ACK, 0, &payload)
}

#[test]
fn a_shutdown_through_the_trait_says_goaway_at_once_and_finishes_what_is_open() {
    let mut s = Session::open_held();
    s.get(1, "/first");
    s.get(3, "/second");
    assert!(stop(&mut s));
    // The call wrote the first GOAWAY itself: it is there to be read without
    // the carrier being driven again. The second, which the answer to the
    // PING brings, names the last stream taken on.
    assert!(s.read() > 0);
    let ping = announced(&mut s);
    assert!(s.events.is_empty());
    assert!(!s.finished);
    assert!(!s.is_done());
    s.send(&ack(ping));
    assert_eq!(s.next(), goodbye(3));
    assert!(s.events.is_empty());
    assert!(!s.is_done());

    // The streams that were open get their responses as if nothing had
    // happened.
    s.reply(vec![respond(3)]);
    let got = s.exchange(3);
    assert_eq!(got.status(), 200);
    assert_eq!(got.body, b"done");
    assert!(got.ended);
    assert_eq!(got.reset, None);
    assert!(!s.finished);
    assert!(!s.is_done());
    s.reply(vec![respond(1)]);
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert_eq!(got.body, b"done");
    assert!(got.ended);

    // With the last of them the connection is over.
    assert!(s.events.is_empty());
    assert!(s.finished);
    assert!(s.is_done());
    assert_eq!(s.next_timeout(), None);
    assert!(s.script().closed.is_empty());
    assert!(s.script().held().is_empty());
}

#[test]
fn a_ping_while_the_connection_drains_is_answered() {
    let mut s = Session::open_held();
    s.get(1, "/first");
    assert!(stop(&mut s));
    assert!(s.read() > 0);
    let ping = announced(&mut s);
    // A client may measure the connection after the GOAWAY, while what it
    // asked for is still being answered.
    s.expect_alive();
    s.send(&ack(ping));
    assert_eq!(s.next(), goodbye(1));
    s.expect_alive();
    s.reply(vec![respond(1)]);
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert!(got.ended);
    assert!(s.events.is_empty());
    assert!(s.finished);
    assert!(s.is_done());
}

#[test]
fn a_shutdown_through_the_trait_with_nothing_open_ends_the_connection() {
    let mut s = Session::open(H2Config::default());
    s.get(1, "/");
    s.get(3, "/");
    assert_eq!(s.exchange(1).status(), 200);
    assert_eq!(s.exchange(3).status(), 200);
    assert!(stop(&mut s));
    assert!(s.is_done());
    s.read();
    assert_eq!(s.expect_goaway(code::NO_ERROR), (3, String::new()));
    assert!(s.events.is_empty());
    // Asking again is harmless.
    assert!(stop(&mut s));
    assert_eq!(s.read(), 0);
    assert!(s.is_done());
}

#[test]
fn the_carriers_own_shutdown_asks_to_be_driven_and_goes_the_same_way() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.carrier.shutdown();
    // The call itself sends nothing. It asks for `drive` at once.
    assert_eq!(s.read(), 0);
    assert_eq!(s.next_timeout(), Some(0));
    assert!(!s.is_done());
    s.pump();
    let ping = announced(&mut s);
    assert!(s.events.is_empty());
    assert!(!s.is_done());

    // Once is enough: a second call starts nothing again.
    s.carrier.shutdown();
    assert_ne!(s.next_timeout(), Some(0));
    s.pump();
    assert!(s.events.is_empty());

    s.send(&ack(ping));
    assert_eq!(s.next(), goodbye(1));
    s.reply(vec![respond(1)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert!(s.finished);
    assert!(s.is_done());
    s.carrier.shutdown();
    assert_eq!(s.next_timeout(), None);
}

#[test]
fn a_shutdown_before_the_client_has_spoken_still_starts_with_settings() {
    let mut s = Session::start(H2Config::default(), Script::new(Answer::Echo));
    assert!(stop(&mut s));
    s.read();
    assert!(matches!(s.next(), Event::Settings(_)));
    assert!(matches!(s.next(), Event::WindowUpdate { stream: 0, .. }));
    assert_eq!(s.expect_goaway(code::NO_ERROR), (0, String::new()));
    // What the client sends now goes nowhere.
    s.send(PREFACE);
    s.send(&wire::settings(&[]));
    s.get(1, "/");
    assert!(s.events.is_empty());
    assert!(s.script().requests.is_empty());

    // The same in the middle of the start.
    let mut s = Session::start(H2Config::default(), Script::new(Answer::Echo));
    s.send(PREFACE);
    s.events.clear();
    s.carrier.shutdown();
    s.pump();
    assert_eq!(s.expect_goaway(code::NO_ERROR), (0, String::new()));
}

#[test]
fn streams_opened_after_the_goaway_are_not_served() {
    let mut s = Session::open_held();
    s.get(1, "/");
    assert!(stop(&mut s));
    s.read();
    let ping = announced(&mut s);
    s.send(&ack(ping));
    assert_eq!(s.next(), goodbye(1));

    // The client may have sent these before it heard the second GOAWAY.
    // They are dropped without a word, and it is free to send them again
    // elsewhere.
    s.get(3, "/late");
    s.post(5, "/late", b"with a body");
    s.send(&wire::window_update(5, 100));
    s.send(&wire::window_update(5, 0));
    s.send(&wire::priority(7, 0, 16));
    s.send(&wire::rst_stream(3, code::CANCEL));
    s.send(&wire::data(3, b"more", true));
    assert!(s.events.is_empty(), "{:?}", s.events);
    assert_eq!(s.script().requests.len(), 1);

    // Their header blocks are still decoded, because the client compressed
    // later ones against them. The second block here refers to an entry
    // that the first one made.
    s.send(&wire::headers(9, &vectors::block("C.3", 0), true));
    s.send(&wire::headers(11, &vectors::block("C.3", 1), true));
    assert!(s.events.is_empty(), "{:?}", s.events);
    assert_eq!(s.script().requests.len(), 1);

    // The connection itself is still served, and so is the stream that
    // was open.
    s.expect_alive();
    s.reply(vec![respond(1)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert!(s.events.is_empty());
    assert!(s.finished);
    assert!(s.is_done());
}

#[test]
fn the_goaway_names_the_last_stream_that_was_taken_on() {
    // A stream that was refused was not taken on.
    let mut s = Session::open_with(
        H2Config {
            max_concurrent_streams: 1,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[],
    );
    s.get(1, "/");
    s.get(3, "/");
    s.expect_reset(3, code::REFUSED_STREAM);
    assert!(stop(&mut s));
    s.read();
    let ping = announced(&mut s);
    s.send(&ack(ping));
    assert_eq!(s.next(), goodbye(1));

    // Nor was a request that was malformed.
    let mut s = Session::open(H2Config::default());
    s.get(1, "/");
    assert_eq!(s.exchange(1).status(), 200);
    s.request(3, &[(":method", "GET")], true);
    s.expect_reset(3, code::PROTOCOL_ERROR);
    assert!(stop(&mut s));
    s.read();
    assert_eq!(s.expect_goaway(code::NO_ERROR), (1, String::new()));

    // One that the carrier answered by itself was.
    let mut s = Session::open(H2Config::default());
    s.request(
        1,
        &[(":method", "CONNECT"), (":authority", "example.com:443")],
        true,
    );
    assert_eq!(s.exchange(1).status(), 501);
    assert!(stop(&mut s));
    s.read();
    assert_eq!(s.expect_goaway(code::NO_ERROR), (1, String::new()));
}

#[test]
fn a_mistake_during_the_shutdown_still_ends_the_connection_with_its_error() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.get(3, "/");
    assert!(stop(&mut s));
    s.read();
    announced(&mut s);
    s.send(&wire::frame(wire::kind::PING, 0, 0, b"short"));
    let (last, why) = s.expect_goaway(code::FRAME_SIZE_ERROR);
    assert_eq!(last, 3);
    assert_eq!(why, "PING frame of the wrong size");
    assert_eq!(s.script().closed, [1, 3]);
    assert!(s.script().held().is_empty());
    // What the handler says afterwards has nowhere to go.
    s.reply(vec![respond(1)]);
    assert!(s.events.is_empty());
}

#[test]
fn a_goaway_from_the_client_is_answered_with_one() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.get(3, "/");
    s.send(&wire::goaway(0, code::NO_ERROR));
    // The client is leaving. What is open is finished and nothing new is
    // started.
    assert_eq!(s.next(), goodbye(3));
    assert!(s.events.is_empty());
    assert!(!s.is_done());
    s.get(5, "/late");
    s.send(&wire::goaway(0, code::NO_ERROR));
    assert!(s.events.is_empty());
    assert_eq!(s.script().requests.len(), 2);
    s.reply(vec![respond(1), respond(3)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert_eq!(s.exchange(3).status(), 200);
    assert!(s.events.is_empty());
    assert!(s.finished);
    assert!(s.is_done());
    assert!(s.script().closed.is_empty());

    // With nothing open that is the end at once, whatever reason the
    // client gives.
    let mut s = Session::open(H2Config::default());
    s.get(1, "/");
    assert_eq!(s.exchange(1).status(), 200);
    let mut frame = wire::goaway(0, code::INTERNAL_ERROR);
    frame[2] += 5;
    frame.extend_from_slice(b"tired");
    s.send(&frame);
    assert_eq!(s.expect_goaway(code::NO_ERROR), (1, String::new()));
}

#[test]
fn a_client_that_ends_its_side_has_left() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.get(3, "/");
    // A request that is still arriving is not the handler's yet.
    s.request(
        5,
        &[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        false,
    );
    s.send(&wire::data(5, b"half a bo", false));
    s.reply(vec![HttpOut::Head {
        stream: 3,
        response: HttpResponse::new(200),
    }]);
    s.events.clear();
    s.end();
    // Every exchange the handler holds is over, and it is told once.
    assert_eq!(s.script().closed, [1, 3]);
    assert!(s.script().held().is_empty());
    // Nothing more is said: there is no one to say it to.
    assert!(s.events.is_empty(), "{:?}", s.events);
    assert!(s.finished);
    assert!(s.is_done());
    assert_eq!(s.next_timeout(), None);
    s.reply(vec![respond(1)]);
    assert!(s.events.is_empty());
}

#[test]
fn what_is_already_in_frames_is_still_written_after_the_client_ended_its_side() {
    let script = Script::with(|stream, _| {
        vec![HttpOut::Response {
            stream,
            response: HttpResponse::new(200).body(vec![b'z'; 5_000]),
        }]
    });
    let mut s = Session::open_with(H2Config::default(), script, &[]);
    s.client.set_window(100);
    let block = s.block(&get_fields("/"));
    s.write(&wire::headers(1, &block, true));
    let _ = s.client.finish(StreamId::SINGLE);
    s.drive();
    // The connection has taken a hundred bytes of the response so far.
    assert!(!s.is_done());
    s.pump();
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert_eq!(got.body, vec![b'z'; 5_000]);
    assert!(got.ended);
    assert!(s.events.is_empty());
    assert!(s.finished);
    assert!(s.is_done());
}

#[test]
fn a_connection_that_is_closed_ends_every_exchange() {
    let mut s = Session::open_held();
    s.get(1, "/");
    s.request(
        3,
        &[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/chat"),
        ],
        false,
    );
    s.reply(vec![HttpOut::Tunnel {
        stream: 3,
        response: HttpResponse::new(200),
    }]);
    s.get(5, "/");
    s.reply(vec![respond(5)]);
    s.events.clear();
    s.client.close(0, b"gone");
    s.pump();
    assert_eq!(s.script().closed, [1, 3]);
    assert!(s.script().held().is_empty());
    assert!(s.is_done());
    assert_eq!(s.next_timeout(), None);
    assert_eq!(s.closed, Some(CloseReason::Local));
    assert!(s.events.is_empty());
    // Nothing the handler or the owner does afterwards has any effect.
    s.reply(vec![respond(1)]);
    assert!(stop(&mut s));
    s.advance(1_000 * SECOND);
    assert!(s.is_done());
    assert_eq!(s.next_timeout(), None);
    assert_eq!(s.script().closed, [1, 3]);
    assert!(s.events.is_empty());
}

/// A connection that passes everything on to another, except for the
/// faults a test asks of it.
struct Faulty<'a> {
    inner: &'a mut MemConn,
    /// Events to report before the other connection's own.
    events: VecDeque<ConnEvent>,
    fail_reads: bool,
    fail_writes: bool,
}

impl Connection for Faulty<'_> {
    fn info(&self) -> &ConnInfo {
        self.inner.info()
    }

    fn is_multi_stream(&self) -> bool {
        self.inner.is_multi_stream()
    }

    fn in_early_data(&self) -> bool {
        self.inner.in_early_data()
    }

    fn poll_event(&mut self) -> Option<ConnEvent> {
        self.events.pop_front().or_else(|| self.inner.poll_event())
    }

    fn open(&mut self, kind: StreamKind) -> Result<StreamId, StreamError> {
        self.inner.open(kind)
    }

    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<Read, StreamError> {
        if self.fail_reads {
            return Err(StreamError::Reset(9));
        }
        self.inner.read(stream, buf)
    }

    fn write(&mut self, stream: StreamId, data: &[u8]) -> Result<usize, StreamError> {
        if self.fail_writes {
            return Err(StreamError::Closed);
        }
        self.inner.write(stream, data)
    }

    fn finish(&mut self, stream: StreamId) -> Result<(), StreamError> {
        self.inner.finish(stream)
    }

    fn reset(&mut self, stream: StreamId, code: u64) {
        self.inner.reset(stream, code);
    }

    fn stop(&mut self, stream: StreamId, code: u64) {
        self.inner.stop(stream, code);
    }

    fn close(&mut self, code: u64, reason: &[u8]) {
        self.inner.close(code, reason);
    }
}

/// A way for a connection to fail: what it is, the events the connection
/// reports, whether reads and writes fail, and the reason the carrier closes
/// the connection with.
type Fault = (&'static str, Vec<ConnEvent>, bool, bool, &'static [u8]);

#[test]
fn a_connection_that_fails_is_given_up() {
    let single = StreamId::SINGLE;
    let faults: Vec<Fault> = vec![
        (
            "the client reset the stream",
            vec![ConnEvent::Reset {
                stream: single,
                code: 7,
            }],
            false,
            false,
            b"stream abandoned by the client",
        ),
        (
            "the client stopped reading",
            vec![ConnEvent::Stopped {
                stream: single,
                code: 7,
            }],
            false,
            false,
            b"stream abandoned by the client",
        ),
        (
            "a read fails",
            vec![ConnEvent::Readable { stream: single }],
            true,
            false,
            b"read failed",
        ),
        ("a write fails", Vec::new(), false, true, b"write failed"),
    ];
    for (what, events, fail_reads, fail_writes, why) in faults {
        let mut s = Session::open_held();
        s.get(1, "/");
        s.get(3, "/");
        // Something for the carrier to answer, so that it has to write.
        s.write(&wire::ping(*b"12345678"));
        let mut conn = Faulty {
            inner: &mut s.server,
            events: events.into(),
            fail_reads,
            fail_writes,
        };
        s.carrier.drive(&mut conn, &mut s.gateway, s.now);
        assert!(s.is_done(), "{what}");
        assert_eq!(s.next_timeout(), None, "{what}");
        assert_eq!(s.script().closed, [1, 3], "{what}");
        assert!(s.script().held().is_empty(), "{what}");
        // The connection was closed rather than ended, with a reason for
        // whoever looks at the other end.
        s.read();
        assert!(!s.finished, "{what}");
        assert_eq!(
            s.closed,
            Some(CloseReason::Peer {
                code: 1,
                reason: Bytes::copy_from_slice(why),
            }),
            "{what}"
        );
        s.reply(vec![respond(1)]);
        assert!(s.events.is_empty(), "{what}: {:?}", s.events);
    }
}
