//! The minimum rate. A client that is owed a response is given a time to
//! take it in, and what it takes buys more of that time only at the rate:
//! a byte now and then buys next to none.

use bytes::Bytes;
use zero_rs_h2::H2Config;
use zr_core::Nanos;
use zr_gateway::{Budget, CloseReason};
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::{SECOND, Session};
use crate::wire::{Event, code, setting};

/// The time a stalled stream, and stalled output, is given by default.
const GRACE: Nanos = 30 * SECOND;

/// Just inside that time.
const GAP: Nanos = GRACE - SECOND;

/// A whole response with a body of `length` bytes.
fn whole(stream: u32, length: usize) -> HttpOut {
    HttpOut::Response {
        stream: u64::from(stream),
        response: HttpResponse::new(200).body(vec![b'w'; length]),
    }
}

/// Whether the server has reset every one of `streams`.
fn all_reset(s: &Session, streams: &[u32]) -> bool {
    streams.iter().all(|stream| {
        s.events
            .iter()
            .any(|event| matches!(event, Event::Reset { stream: id, .. } if id == stream))
    })
}

/// Runs a client that does `act` every [`GAP`], until `given_up` says the
/// server has given it up or ten times [`GRACE`] has passed. The carrier is
/// driven at every time it asks for on the way, and what it sends is read
/// only if `reads` says so. Returns how long the server took to give the
/// client up, if it did.
fn now_and_then(
    s: &mut Session,
    reads: bool,
    mut act: impl FnMut(&mut Session),
    given_up: impl Fn(&Session) -> bool,
) -> Option<Nanos> {
    let start = s.now;
    let mut act_at = start + GAP;
    while s.now < start + 10 * GRACE {
        s.now = match s.next_timeout() {
            Some(at) if at > s.now && at < act_at => at,
            _ => act_at,
        };
        if reads {
            s.pump();
        } else {
            s.drive();
        }
        if given_up(s) {
            return Some(s.now - start);
        }
        if s.now == act_at {
            act(s);
            act_at += GAP;
            if given_up(s) {
                return Some(s.now - start);
            }
        }
    }
    None
}

/// A connection whose client allows no data on its streams, and a budget
/// that what the connection holds is charged to.
fn no_room() -> (Session, Budget) {
    let budget = Budget::new(1 << 20);
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    s.gateway.budget = budget.clone();
    (s, budget)
}

#[test]
fn a_whole_response_given_a_byte_of_room_now_and_then_is_reset_within_twice_the_time_for_a_stalled_stream()
 {
    let (mut s, budget) = no_room();
    let before = budget.used();
    s.get(1, "/");
    s.reply(vec![whole(1, 10_000)]);
    assert_eq!(s.exchange(1).status(), 200);
    assert_eq!(budget.used(), before + 10_000);

    let took = now_and_then(&mut s, true, |s| s.grant(1, 1), |s| all_reset(s, &[1]))
        .expect("the stream is still open after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "reset after {took} ns");
    let got = s.exchange(1);
    assert_eq!(got.reset, Some(code::CANCEL));
    // Every byte it was given room for went out before that.
    assert!(got.body.len() <= 2, "{} bytes", got.body.len());
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_streamed_response_given_a_byte_of_room_now_and_then_is_reset_within_twice_the_time_for_a_stalled_stream()
 {
    let (mut s, budget) = no_room();
    let before = budget.used();
    s.get(1, "/");
    s.reply(vec![
        HttpOut::Head {
            stream: 1,
            response: HttpResponse::new(200),
        },
        HttpOut::Data {
            stream: 1,
            data: Bytes::from(vec![b'w'; 10_000]),
        },
    ]);
    assert_eq!(s.exchange(1).status(), 200);
    assert_eq!(budget.used(), before + 10_000);

    let took = now_and_then(&mut s, true, |s| s.grant(1, 1), |s| all_reset(s, &[1]))
        .expect("the stream is still open after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "reset after {took} ns");
    assert_eq!(s.exchange(1).reset, Some(code::CANCEL));
    // The handler held the exchange, so it is told.
    assert_eq!(s.script().closed, [1]);
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_client_that_takes_a_byte_from_the_connection_now_and_then_is_closed_within_twice_the_time_for_stalled_output()
 {
    let budget = Budget::new(1 << 20);
    // The client leaves all the room a response could want, on its streams
    // and on the connection, so only the connection itself holds one back.
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
    );
    s.gateway.budget = budget.clone();
    let before = budget.used();
    s.get(1, "/");
    s.grant(0, 1 << 20);
    // The connection takes ten bytes of the response, and then a byte each
    // time the client reads one.
    s.client.set_window(10);
    s.deliver(vec![whole(1, 200_000)]);
    assert!(budget.used() > before);

    let a_byte = |s: &mut Session| {
        assert_eq!(s.read_up_to(1), 1);
        s.drive();
    };
    let took = now_and_then(&mut s, false, a_byte, Session::is_done)
        .expect("the connection is still open after ten times the time for stalled output");
    assert!(took <= 2 * GRACE, "closed after {took} ns");
    assert_eq!(s.next_timeout(), None);
    s.read();
    assert!(!s.finished);
    assert_eq!(
        s.closed,
        Some(CloseReason::Peer {
            code: 1,
            reason: Bytes::from_static(b"write timed out"),
        })
    );
    assert_eq!(budget.used(), before);
}

#[test]
fn a_byte_of_room_on_the_connection_now_and_then_does_not_keep_the_streams_that_wait_for_it() {
    let budget = Budget::new(1 << 20);
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
    );
    s.gateway.budget = budget.clone();
    let before = budget.used();
    let streams = [1, 3, 5, 7];
    for stream in streams {
        s.get(stream, "/");
    }
    s.reply(streams.iter().map(|&id| whole(id, 100_000)).collect());
    // The window of the connection is used up, and all four wait for more.
    let sent: usize = streams.iter().map(|&id| s.exchange(id).body.len()).sum();
    assert_eq!(sent, 65_535);
    assert_eq!(budget.used(), before + 4 * 100_000 - 65_535);

    // One byte of it goes to one of them. The others got nothing.
    let took = now_and_then(&mut s, true, |s| s.grant(0, 1), |s| all_reset(s, &streams))
        .expect("streams are still open after ten times the time for a stalled stream");
    assert!(took <= 2 * GRACE, "reset after {took} ns");
    let mut trickled = 0;
    for stream in streams {
        let got = s.exchange(stream);
        assert_eq!(got.reset, Some(code::CANCEL), "stream {stream}");
        trickled += got.body.len();
    }
    assert!(trickled <= 2, "{trickled} bytes");
    assert_eq!(budget.used(), before);
    s.expect_alive();
}

#[test]
fn a_whole_response_larger_than_what_may_wait_on_a_stream_is_not_queued() {
    let budget = Budget::new(1 << 20);
    let config = H2Config {
        max_pending_output: 1_000,
        ..H2Config::default()
    };
    let mut s = Session::open_with(config, Script::new(Answer::Hold), &[]);
    s.gateway.budget = budget.clone();
    let before = budget.used();

    // One byte more than may wait: the request is answered 500 in its
    // place, and nothing of it is held.
    s.get(1, "/");
    s.deliver(vec![whole(1, 1_001)]);
    assert_eq!(budget.used(), before);
    s.pump();
    let got = s.exchange(1);
    assert_eq!(got.status(), 500);
    assert_eq!(got.body, b"response too large\n");
    assert!(got.ended);
    assert_eq!(got.reset, None);
    // The handler ended the exchange itself, and is told nothing.
    assert!(s.script().closed.is_empty());
    assert!(s.script().held().is_empty());

    // As much as may wait is sent.
    s.get(3, "/");
    s.reply(vec![whole(3, 1_000)]);
    let got = s.exchange(3);
    assert_eq!((got.status(), got.body.len()), (200, 1_000));

    // The answer to a HEAD has no content to wait, whatever length it
    // tells of.
    s.request(
        5,
        &[
            (":method", "HEAD"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        true,
    );
    s.reply(vec![whole(5, 5_000)]);
    let got = s.exchange(5);
    assert_eq!(got.status(), 200);
    assert_eq!(got.header("content-length"), Some("5000"));
    assert!(got.body.is_empty() && got.ended);
    assert!(s.events.is_empty(), "{:?}", s.events);
    assert_eq!(budget.used(), before);
}
