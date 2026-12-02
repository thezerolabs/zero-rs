//! The drain at a shutdown with streams open (RFC 9113 section 6.8). A first
//! GOAWAY names the highest stream id there can be, and a PING follows it.
//! Once the client has answered the PING, or has had the time to, a second
//! GOAWAY names the last stream taken on. Requests that crossed the first
//! GOAWAY on their way are served; those sent after the second are not.

use zero_rs_h2::H2Config;
use zr_http::{HttpOut, HttpResponse};

use crate::session::{SECOND, Session};
use crate::wire::{self, Event, code};

/// The highest stream id there can be.
const ALL: u32 = 0x7fff_ffff;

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

/// Asks the carrier to stop the way a server does.
fn stop(s: &mut Session) -> bool {
    zr_gateway::Carrier::shutdown(&mut s.carrier, &mut s.server, &mut s.gateway, s.now)
}

/// Reads the first GOAWAY and the PING behind it, and returns the PING's
/// payload.
fn first_goaway(s: &mut Session) -> [u8; 8] {
    s.read();
    assert_eq!(s.next(), goodbye(ALL));
    let Event::Ping(payload) = s.next() else {
        panic!("no PING after the first GOAWAY");
    };
    assert!(s.events.is_empty(), "{:?}", s.events);
    payload
}

/// The client's answer to a PING.
fn ack(payload: [u8; 8]) -> Vec<u8> {
    wire::frame(wire::kind::PING, wire::flag::ACK, 0, &payload)
}

#[test]
fn a_connection_in_drain_is_sent_two_goaways() {
    let mut s = Session::open_held();
    s.get(1, "/first");
    s.get(3, "/second");
    assert!(stop(&mut s));
    let ping = first_goaway(&mut s);
    assert!(!s.is_done());
    // Asking again changes nothing.
    assert!(stop(&mut s));
    s.pump();
    assert!(s.events.is_empty(), "{:?}", s.events);

    s.send(&ack(ping));
    assert_eq!(s.next(), goodbye(3));
    assert!(s.events.is_empty(), "{:?}", s.events);
    assert!(!s.is_done());

    s.reply(vec![respond(1), respond(3)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert_eq!(s.exchange(3).status(), 200);
    assert!(s.events.is_empty(), "{:?}", s.events);
    assert!(s.finished);
    assert!(s.is_done());
    assert!(s.script().closed.is_empty());
}

#[test]
fn a_request_that_crosses_the_first_goaway_is_served() {
    let mut s = Session::open_held();
    s.get(1, "/first");
    assert!(stop(&mut s));
    let ping = first_goaway(&mut s);
    // The client sent these before it heard.
    s.get(3, "/crossed");
    s.post(5, "/crossed", b"with a body");
    assert_eq!(s.script().requests.len(), 3);
    s.send(&ack(ping));
    assert_eq!(s.next(), goodbye(5));
    s.reply(vec![respond(1), respond(3), respond(5)]);
    for stream in [1, 3, 5] {
        assert_eq!(s.exchange(stream).status(), 200);
    }
    assert!(s.events.is_empty(), "{:?}", s.events);
    assert!(s.is_done());
}

#[test]
fn streams_opened_after_the_second_goaway_are_not_served() {
    let mut s = Session::open_held();
    s.get(1, "/");
    assert!(stop(&mut s));
    let ping = first_goaway(&mut s);
    s.send(&ack(ping));
    assert_eq!(s.next(), goodbye(1));
    s.get(3, "/late");
    assert!(s.events.is_empty(), "{:?}", s.events);
    assert_eq!(s.script().requests.len(), 1);
    s.reply(vec![respond(1)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert!(s.is_done());
}

#[test]
fn a_client_that_does_not_answer_the_ping_is_sent_the_second_goaway_in_time() {
    let config = H2Config::default();
    let mut s = Session::open_held();
    s.get(1, "/");
    assert!(stop(&mut s));
    first_goaway(&mut s);
    // An answer to some other PING is not the one waited for.
    s.send(&ack(*b"whatever"));
    assert!(s.events.is_empty(), "{:?}", s.events);
    assert_eq!(s.advance_to_timeout(), config.handshake_timeout);
    assert_eq!(s.next(), goodbye(1));
    assert!(s.events.is_empty(), "{:?}", s.events);
    s.get(3, "/late");
    assert_eq!(s.script().requests.len(), 1);
    s.reply(vec![respond(1)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert!(s.is_done());
}

#[test]
fn streams_that_finish_before_the_answer_still_wait_for_it() {
    let mut s = Session::open_held();
    s.get(1, "/");
    assert!(stop(&mut s));
    let ping = first_goaway(&mut s);
    s.reply(vec![respond(1)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert!(!s.is_done());
    // The connection is still there for a request that is on its way.
    s.get(3, "/crossed");
    s.reply(vec![respond(3)]);
    assert_eq!(s.exchange(3).status(), 200);
    s.send(&ack(ping));
    assert_eq!(s.next(), goodbye(3));
    assert!(s.events.is_empty(), "{:?}", s.events);
    assert!(s.finished);
    assert!(s.is_done());

    // Without an answer the wait ends in time all the same.
    let mut s = Session::open_held();
    s.get(1, "/");
    assert!(stop(&mut s));
    first_goaway(&mut s);
    s.reply(vec![respond(1)]);
    assert_eq!(s.exchange(1).status(), 200);
    s.advance(10 * SECOND);
    assert_eq!(s.next(), goodbye(1));
    assert!(s.is_done());
}

#[test]
fn a_goaway_from_the_client_during_the_drain_brings_the_second_at_once() {
    let mut s = Session::open_held();
    s.get(1, "/");
    assert!(stop(&mut s));
    first_goaway(&mut s);
    // The client is leaving: it opens nothing more.
    s.send(&wire::goaway(0, code::NO_ERROR));
    assert_eq!(s.next(), goodbye(1));
    assert!(s.events.is_empty(), "{:?}", s.events);
    s.reply(vec![respond(1)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert!(s.is_done());
}
