//! A client that keeps its connection by moving a byte now and then.

mod support;

use support::{DATE, Harness, SECOND, Tail, ok};
use zero_rs_h1::H1Config;
use zr_core::Nanos;
use zr_gateway::{Budget, Carrier, Connection, Read, StreamId};

/// What the client does each time its turn comes.
#[derive(Copy, Clone)]
enum Step<'a> {
    /// Reads this many bytes of what the server has sent.
    Take(usize),
    /// Sends this many bytes of a request body.
    Send(usize),
    /// Sends these bytes.
    Write(&'a [u8]),
}

/// Plays a client that moves some bytes every `gap`, and a driver that calls
/// the carrier whenever it asks to be called, as the server does. Stops
/// when the carrier is finished or once `until` has passed, and leaves the
/// time where it stopped.
fn trickle(h: &mut Harness, step: Step<'_>, gap: Nanos, until: Nanos) {
    let mut byte_at = h.now + gap;
    while !h.carrier.is_done() {
        let timer = h.carrier.next_timeout().unwrap_or(Nanos::MAX);
        let next = timer.min(byte_at).max(h.now);
        if next > until {
            return;
        }
        h.now = next;
        if next == byte_at {
            byte_at += gap;
            match step {
                Step::Take(bytes) => {
                    let mut taken = vec![0u8; bytes];
                    let _ = h.client.read(StreamId::SINGLE, &mut taken);
                }
                Step::Send(bytes) => {
                    let _ = h.client.write(StreamId::SINGLE, &vec![b'x'; bytes]);
                }
                Step::Write(bytes) => {
                    let _ = h.client.write(StreamId::SINGLE, bytes);
                }
            }
        }
        h.drive();
    }
}

/// A carrier on a new connection, under a memory budget that counts what
/// it holds.
fn budgeted(config: H1Config) -> Harness {
    let mut h = Harness::with(config);
    h.gateway.budget = Budget::new(1 << 20);
    h
}

/// The client of `h` is owed output it has left room for sixteen bytes of.
/// It takes one byte a second before that output would be given up, again
/// and again. Checks that it is given up all the same within twice the time
/// for stalled output, and that the budget is then back at `before`.
fn a_byte_now_and_then_is_given_up(h: &mut Harness, before: usize) {
    assert!(!h.carrier.is_done());
    // What waits for the client is charged.
    assert!(h.gateway.budget.used() > before);
    let grace = H1Config::default().write_timeout;
    let started = h.now;
    trickle(h, Step::Take(1), grace - SECOND, started + 4 * grace);
    assert!(
        h.carrier.is_done(),
        "still connected {} seconds on",
        (h.now - started) / SECOND
    );
    assert!(h.now <= started + 2 * grace);
    assert!(h.abandoned_for("client is not reading"));
    assert_eq!(h.carrier.next_timeout(), None);
    assert_eq!(h.gateway.budget.used(), before);
}

#[test]
fn a_client_that_takes_a_byte_of_a_response_now_and_then_is_given_up_within_twice_the_time_for_stalled_output()
 {
    // The wait for the next request runs out while the response is still
    // leaving, which neither closes the connection nor keeps it.
    let mut h = budgeted(H1Config {
        idle_timeout: 10 * SECOND,
        ..H1Config::default()
    });
    let before = h.gateway.budget.used();
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=100000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(16);
    h.drive();
    a_byte_now_and_then_is_given_up(&mut h, before);
    // The response was already complete as far as the handler knows.
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_client_that_takes_a_byte_of_a_last_response_now_and_then_is_given_up_within_twice_the_time_for_stalled_output()
 {
    let mut h = budgeted(H1Config::default());
    let before = h.gateway.budget.used();
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=100000 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
    );
    h.client.set_window(16);
    h.drive();
    a_byte_now_and_then_is_given_up(&mut h, before);
    assert!(h.script().closed.is_empty());
}

#[test]
fn a_client_that_takes_a_byte_of_a_streamed_body_now_and_then_is_given_up_within_twice_the_time_for_stalled_output()
 {
    let mut h = budgeted(H1Config::default());
    let before = h.gateway.budget.used();
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /flood?n=100000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(16);
    h.drive();
    a_byte_now_and_then_is_given_up(&mut h, before);
    // The handler is told that its stream is over.
    assert_eq!(h.script().closed, vec![1]);
}

#[test]
fn a_client_that_takes_a_byte_of_a_tunnel_now_and_then_is_given_up_within_twice_the_time_for_stalled_output()
 {
    let mut h = budgeted(H1Config::default());
    let before = h.gateway.budget.used();
    h.send("GET /tunnel HTTP/1.1\r\nHost: h\r\n\r\n");
    assert!(h.recv().starts_with(b"HTTP/1.1 101 "));
    assert_eq!(h.gateway.budget.used(), before);
    h.client.write_all(StreamId::SINGLE, b"flood 100000");
    h.client.set_window(16);
    h.drive();
    a_byte_now_and_then_is_given_up(&mut h, before);
    assert_eq!(h.script().closed, vec![1]);
}

/// A carrier that asks for sixteen bytes a second, after its client has
/// asked for a response of 2,000 bytes on a connection with room for
/// sixteen bytes of it.
fn owed_a_response() -> Harness {
    let mut h = Harness::with(H1Config {
        min_rate: 16,
        ..H1Config::default()
    });
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=2000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(16);
    h.drive();
    assert!(!h.carrier.is_done());
    h
}

#[test]
fn a_client_that_takes_its_response_at_the_minimum_rate_is_not_given_up() {
    let mut h = owed_a_response();
    let grace = H1Config::default().write_timeout;
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\n{DATE}content-length: 2000\r\n\r\n"
    );
    let expected = [head.as_bytes(), &[b'x'; 2000]].concat();
    let started = h.now;
    let mut response = Vec::new();
    let mut piece = [0u8; 16];
    // Sixteen bytes a second, for longer than three times the time stalled
    // output is given.
    while response.len() < expected.len() {
        h.now += SECOND;
        let read = h.client.read(StreamId::SINGLE, &mut piece);
        let Ok(Read::Data(n)) = read else {
            panic!("nothing to take after {} bytes", response.len());
        };
        response.extend_from_slice(&piece[..n]);
        h.drive();
        assert!(!h.carrier.is_done());
    }
    assert!(h.now > started + 3 * grace);
    assert!(response == expected);
    // The wait for the next request has run since the last of the response
    // left the carrier, a second before the client took it.
    let idle = H1Config::default().idle_timeout;
    assert_eq!(h.carrier.next_timeout(), Some(h.now - SECOND + idle));
    h.client.set_window(64 * 1024);
    assert_eq!(
        h.roundtrip("GET /hello HTTP/1.1\r\nHost: h\r\n\r\n"),
        ok("hello")
    );
}

#[test]
fn a_client_that_takes_its_response_at_half_the_minimum_rate_is_given_up_after_about_twice_the_time_for_stalled_output()
 {
    let mut h = owed_a_response();
    let grace = H1Config::default().write_timeout;
    let started = h.now;
    // Every two seconds it takes what is worth one.
    trickle(&mut h, Step::Take(16), 2 * SECOND, started + 4 * grace);
    assert!(h.carrier.is_done());
    assert!(h.now > started + 2 * grace - 5 * SECOND);
    assert!(h.now <= started + 2 * grace);
    assert!(h.abandoned_for("client is not reading"));
}

#[test]
fn a_client_that_takes_a_large_response_at_the_minimum_rate_is_given_up_within_twice_the_time_for_stalled_output()
 {
    // 3 MB could not drain within ten minutes at 1,024 bytes a second: the
    // client has to take it faster than that.
    let mut h = Harness::with(H1Config::default());
    h.gateway.budget = Budget::new(4 << 20);
    let before = h.gateway.budget.used();
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=3000000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(1024);
    h.drive();
    assert!(!h.carrier.is_done());
    assert!(h.gateway.budget.used() >= before + 2_900_000);
    let grace = H1Config::default().write_timeout;
    let started = h.now;
    trickle(&mut h, Step::Take(1024), SECOND, started + 4 * grace);
    assert!(
        h.carrier.is_done(),
        "still connected {} seconds on",
        (h.now - started) / SECOND
    );
    assert!(h.now <= started + 2 * grace);
    assert!(h.abandoned_for("client is not reading"));
    assert_eq!(h.gateway.budget.used(), before);
}

#[test]
fn with_no_minimum_rate_any_byte_starts_the_time_for_stalled_output_again() {
    let mut h = Harness::with(H1Config {
        min_rate: 0,
        ..H1Config::default()
    });
    h.client.write_all(
        StreamId::SINGLE,
        b"GET /big?n=100000 HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    h.client.set_window(16);
    h.drive();
    let grace = H1Config::default().write_timeout;
    let started = h.now;
    trickle(&mut h, Step::Take(1), grace - SECOND, started + 4 * grace);
    assert!(!h.carrier.is_done());
    // Once it takes nothing for the whole time, it is given up as before.
    let stalled = h.now;
    trickle(&mut h, Step::Take(1), 2 * grace, stalled + 4 * grace);
    assert!(h.carrier.is_done());
    assert!(h.now <= stalled + grace);
    assert!(h.abandoned_for("client is not reading"));
}

/// Checks that the client was answered 408, that the connection ended
/// after it, and that the handler saw nothing of the request.
fn assert_timed_out(h: &mut Harness) {
    let (got, tail) = h.recv_tail();
    let got = String::from_utf8(got).unwrap();
    assert!(
        got.starts_with("HTTP/1.1 408 Request Timeout\r\n"),
        "{got:?}"
    );
    assert_eq!(tail, Tail::Finished);
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    assert!(h.script().requests.is_empty());
}

#[test]
fn a_body_of_16_mib_sent_at_the_minimum_rate_is_accepted() {
    let mut h = Harness::new();
    let rate = H1Config::default().min_rate as usize;
    let size = 16 << 20;
    h.send(format!(
        "POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: {size}\r\n\r\n"
    ));
    let started = h.now;
    let a_second = vec![b'x'; rate];
    let mut sent = 0;
    while sent < size {
        h.now += SECOND;
        h.send(&a_second);
        sent += rate;
        if h.carrier.is_done() {
            let got = String::from_utf8(h.recv()).unwrap();
            panic!(
                "turned away {} seconds on, with {sent} bytes of the body sent: {:?}",
                (h.now - started) / SECOND,
                got.lines().next()
            );
        }
    }
    // It took four and a half hours, far longer than a body may stand
    // still.
    assert!(h.now - started > 16_000 * SECOND);
    assert_eq!(String::from_utf8(h.recv()).unwrap(), ok("16777216"));
    assert_eq!(h.paths(), vec!["/upload"]);
    assert!(!h.carrier.is_done());
}

#[test]
fn a_client_that_sends_a_byte_of_a_body_now_and_then_is_timed_out_within_twice_the_time_for_a_body()
{
    let mut h = budgeted(H1Config::default());
    let before = h.gateway.budget.used();
    h.send(
        [
            &b"POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 50000\r\n\r\n"[..],
            &[b'x'; 40_000][..],
        ]
        .concat(),
    );
    assert!(!h.carrier.is_done());
    // What has arrived of the body is held, and charged.
    assert!(h.gateway.budget.used() > before);

    // The client then sends one byte a second before it would be timed
    // out, and never the end of the body.
    let grace = H1Config::default().body_timeout;
    let started = h.now;
    trickle(&mut h, Step::Send(1), grace - SECOND, started + 4 * grace);
    assert!(
        h.carrier.is_done(),
        "still connected {} seconds on",
        (h.now - started) / SECOND
    );
    assert!(h.now <= started + 2 * grace);
    assert_timed_out(&mut h);
    // The body that was cut short is dropped, and nothing is held.
    assert_eq!(h.gateway.budget.used(), before);
}

#[test]
fn a_client_that_sends_a_byte_of_a_head_now_and_then_is_timed_out_within_twice_the_time_for_a_head()
{
    let mut h = Harness::new();
    h.send("GET /hello HTTP/1.1\r\nHost: h\r\nX-Slow: ");
    assert!(!h.carrier.is_done());
    let grace = H1Config::default().head_timeout;
    let started = h.now;
    trickle(&mut h, Step::Send(1), grace - SECOND, started + 4 * grace);
    assert!(
        h.carrier.is_done(),
        "still connected {} seconds on",
        (h.now - started) / SECOND
    );
    assert!(h.now <= started + 2 * grace);
    assert_timed_out(&mut h);
}

#[test]
fn a_body_at_the_minimum_rate_is_always_the_whole_time_for_a_body_from_being_timed_out() {
    let mut h = Harness::new();
    let rate = H1Config::default().min_rate as usize;
    let grace = H1Config::default().body_timeout;
    h.send(format!(
        "POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n",
        100 * rate
    ));
    assert_eq!(h.carrier.next_timeout(), Some(h.now + grace));
    for _ in 0..99 {
        h.now += SECOND;
        h.send(vec![b'x'; rate]);
        assert_eq!(h.carrier.next_timeout(), Some(h.now + grace));
    }
    h.now += SECOND;
    h.send(vec![b'x'; rate]);
    assert_eq!(String::from_utf8(h.recv()).unwrap(), ok("102400"));
}

#[test]
fn a_body_sent_at_half_the_minimum_rate_is_timed_out_after_about_twice_the_time_for_a_body() {
    let mut h = Harness::new();
    let rate = H1Config::default().min_rate as usize;
    let grace = H1Config::default().body_timeout;
    h.send("POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: 1000000\r\n\r\n");
    let started = h.now;
    // Each second it sends what is worth half a second.
    trickle(&mut h, Step::Send(rate / 2), SECOND, started + 4 * grace);
    assert!(h.carrier.is_done());
    assert!(h.now > started + 2 * grace - 5 * SECOND);
    assert!(h.now <= started + 2 * grace);
    assert_timed_out(&mut h);
}

#[test]
fn a_burst_of_a_body_buys_no_more_than_the_time_for_a_body() {
    let mut h = Harness::new();
    let grace = H1Config::default().body_timeout;
    h.client.set_window(2 << 20);
    h.send("POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: 2000000\r\n\r\n");
    h.now += 10 * SECOND;
    // A mebibyte at once is worth a quarter of an hour at the rate.
    h.send(vec![b'x'; 1 << 20]);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + grace));
    h.advance(grace - 1);
    assert!(!h.carrier.is_done());
    h.advance(1);
    assert_timed_out(&mut h);
}

#[test]
fn the_framing_of_a_chunked_body_buys_it_no_time() {
    let mut h = Harness::new();
    let grace = H1Config::default().body_timeout;
    h.send("POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n");
    // Each second a chunk of one byte under a thousand bytes of extension:
    // about as many bytes as the rate asks for, and one of them content.
    let chunk = [&b"1;pad="[..], &[b'p'; 1000][..], &b"\r\nx\r\n"[..]].concat();
    let started = h.now;
    trickle(&mut h, Step::Write(&chunk), SECOND, started + 4 * grace);
    assert!(
        h.carrier.is_done(),
        "still connected {} seconds on",
        (h.now - started) / SECOND
    );
    assert!(h.now <= started + grace + SECOND);
    assert_timed_out(&mut h);
}

#[test]
fn a_head_sent_at_the_minimum_rate_is_given_the_time_it_needs() {
    let mut h = Harness::new();
    let rate = H1Config::default().min_rate as usize;
    let head = format!(
        "GET /hello HTTP/1.1\r\nHost: h\r\nX-Long: {}\r\n\r\n",
        "v".repeat(14 * 1024)
    );
    let started = h.now;
    for (second, piece) in head.as_bytes().chunks(rate).enumerate() {
        h.now = started + second as Nanos * SECOND;
        h.send(piece);
        assert!(!h.carrier.is_done(), "timed out {second} seconds on");
    }
    assert!(h.now > started + H1Config::default().head_timeout);
    assert_eq!(String::from_utf8(h.recv()).unwrap(), ok("hello"));
}

#[test]
fn with_no_minimum_rate_a_body_and_a_head_each_have_their_time_as_a_whole() {
    let config = || H1Config {
        min_rate: 0,
        ..H1Config::default()
    };
    // A body that comes at sixty thousand bytes a second, all the same.
    let mut h = Harness::with(config());
    h.send("POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: 4000000\r\n\r\n");
    let started = h.now;
    trickle(
        &mut h,
        Step::Send(60_000),
        SECOND,
        started + 4 * config().body_timeout,
    );
    assert_eq!(h.now, started + config().body_timeout);
    assert_timed_out(&mut h);
    // A head that comes at a kibibyte a second.
    let mut h = Harness::with(config());
    h.send("GET /hello HTTP/1.1\r\nHost: h\r\nX-Long: ");
    let started = h.now;
    trickle(
        &mut h,
        Step::Send(1024),
        SECOND,
        started + 4 * config().head_timeout,
    );
    assert_eq!(h.now, started + config().head_timeout);
    assert_timed_out(&mut h);
}
