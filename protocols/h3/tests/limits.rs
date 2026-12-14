//! Limits, timers and shutdown.

mod support;

use bytes::Bytes;
use support::*;
use zero_rs_h3::error::*;
use zero_rs_h3::{H3Carrier, H3Config, frame};
use zr_core::Nanos;
use zr_gateway::testing::{MemConn, Recorder};
use zr_gateway::{Budget, Carrier, CloseReason, ConnEvent, Connection, StreamId};
use zr_http::{HttpOut, HttpResponse};

fn respond(stream: StreamId, body: &'static str) -> HttpOut {
    HttpOut::Response {
        stream: stream.0,
        response: HttpResponse::new(200).body(body),
    }
}

/// The frames the carrier has sent on its control stream after the stream
/// type.
fn control_frames(h: &mut Harness) -> Vec<(u64, Vec<u8>)> {
    h.pull(StreamId(3));
    let bytes = &h.inbox[&3].bytes;
    assert_eq!(bytes[0], 0x00);
    frames(&bytes[1..])
}

// The idle timer.

// The first two tests show the timer that any byte starts again, which is
// what a carrier with no minimum rate keeps. With the rate, see pace.rs.

#[test]
fn a_request_head_that_stops_arriving_is_answered_408() {
    let config = H3Config {
        request_idle_timeout: 10 * SECOND,
        ..H3Config::default()
    };
    let mut h = Harness::with_min_rate(config, 0);
    assert_eq!(h.carrier.next_timeout(), None);
    let wire = get("/hello");
    let stream = h.begin(&wire[..5]);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 10 * SECOND));
    h.advance(9 * SECOND);
    assert!(h.read(stream).bytes.is_empty());

    // A byte arriving moves the deadline.
    h.write(stream, &wire[5..6]);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 10 * SECOND));
    h.advance(9 * SECOND);
    assert!(h.read(stream).bytes.is_empty());
    h.advance(SECOND - 1);
    assert!(h.read(stream).bytes.is_empty());
    h.advance(1);

    let reply = h.reply(stream);
    assert_eq!(reply.status, 408);
    assert_eq!(reply.header("content-length"), Some("0"));
    assert_eq!(reply.header("date"), Some(DATE));
    assert_eq!(reply.frames, [frame::HEADERS]);
    // The client is asked to send no more; the response itself is complete,
    // so nothing is reset.
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);
    assert!(h.resets(stream).is_empty());
    assert!(h.script().requests.is_empty());
    assert!(h.script().closed.is_empty());
    assert_eq!(h.carrier.open_requests(), 0);
    assert_eq!(h.carrier.next_timeout(), None);
    h.expect_open();
}

#[test]
fn a_request_body_that_stops_arriving_is_answered_408() {
    let config = H3Config {
        request_idle_timeout: 5 * SECOND,
        ..H3Config::default()
    };
    let mut h = Harness::with_min_rate(config, 0);
    let mut wire = request("POST", "/echo", &[("content-length", "10")]);
    wire.extend(data(b"12345"));
    let stream = h.begin(&wire);
    h.advance(4 * SECOND);
    // One more byte of the body, split from its frame header.
    h.write(stream, &[0x00, 0x05]);
    h.advance(4 * SECOND);
    h.write(stream, b"6");
    h.advance(4 * SECOND);
    assert!(h.read(stream).bytes.is_empty());
    h.advance(SECOND);
    assert_eq!(h.reply(stream).status, 408);
    assert_eq!(h.stops(stream), [H3_NO_ERROR]);
    assert!(h.script().requests.is_empty());
    h.expect_open();
}

#[test]
fn a_stream_that_is_opened_and_stays_silent_is_answered_408() {
    let config = H3Config {
        request_idle_timeout: 5 * SECOND,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    let stream = h.open();
    h.drive();
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 5 * SECOND));
    h.advance(5 * SECOND);
    assert_eq!(h.reply(stream).status, 408);
    h.expect_open();
}

#[test]
fn each_stream_has_its_own_deadline() {
    let config = H3Config {
        request_idle_timeout: 10 * SECOND,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    let start = h.now;
    let wire = get("/hello");
    let first = h.begin(&wire[..3]);
    h.advance(3 * SECOND);
    let second = h.begin(&wire[..3]);
    h.advance(3 * SECOND);
    let third = h.begin(&wire[..3]);
    assert_eq!(h.carrier.next_timeout(), Some(start + 10 * SECOND));
    // The second completes in time.
    h.write(second, &wire[3..]);
    h.finish(second);
    assert_eq!(h.reply(second).status, 200);

    h.advance(4 * SECOND);
    assert_eq!(h.reply(first).status, 408);
    assert!(h.read(third).bytes.is_empty());
    assert_eq!(h.carrier.next_timeout(), Some(start + 16 * SECOND));
    h.advance(6 * SECOND);
    assert_eq!(h.reply(third).status, 408);
    assert_eq!(h.carrier.next_timeout(), None);
    h.expect_open();
}

#[test]
fn no_timer_runs_for_a_request_the_handler_holds() {
    let config = H3Config {
        request_idle_timeout: SECOND,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    let waiting = h.send(&get("/later"));
    let streaming = h.send(&get("/events"));
    let tunnel = h.begin(&connect("/tunnel"));
    let held = h.begin(&connect("/later"));
    assert_eq!(h.carrier.next_timeout(), None);
    h.advance(1000 * SECOND);
    assert_eq!(h.carrier.open_requests(), 4);
    assert!(h.script().closed.is_empty());
    for stream in [waiting, streaming, tunnel, held] {
        assert!(h.resets(stream).is_empty() && h.stops(stream).is_empty());
    }
    h.expect_open();
}

#[test]
fn a_timeout_too_long_to_count_means_no_timer() {
    let config = H3Config {
        request_idle_timeout: Nanos::MAX,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    let wire = get("/hello");
    let stream = h.begin(&wire[..3]);
    assert_eq!(h.carrier.next_timeout(), None);
    h.advance(1_000_000 * SECOND);
    h.write(stream, &wire[3..]);
    h.finish(stream);
    assert_eq!(h.reply(stream).status, 200);
}

#[test]
fn the_next_timeout_is_the_earlier_of_the_carriers_and_the_handlers() {
    let config = H3Config {
        request_idle_timeout: 10 * SECOND,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    let stream = h.begin(&get("/hello")[..3]);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 10 * SECOND));
    h.carrier.handler_mut().timer = Some(h.now + 3 * SECOND);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 3 * SECOND));
    h.carrier.handler_mut().timer = Some(h.now + 30 * SECOND);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 10 * SECOND));
    // The carrier's timer coming due is no reason to call the handler.
    h.advance(10 * SECOND);
    assert_eq!(h.reply(stream).status, 408);
    assert!(h.script().ticks.is_empty());
    assert_eq!(h.carrier.next_timeout(), Some(h.now + 20 * SECOND));
    h.advance(20 * SECOND);
    assert_eq!(h.script().ticks, [h.now]);
}

#[test]
fn what_the_handler_asks_for_at_a_tick_is_done() {
    let mut h = Harness::new();
    let waiting = h.send(&get("/later"));
    h.carrier.handler_mut().timer = Some(h.now + SECOND);
    h.carrier.handler_mut().at_tick = vec![respond(waiting, "at last")];
    h.advance(SECOND);
    assert_eq!(h.reply(waiting).text(), "at last");
    assert_eq!(h.script().ticks.len(), 1);
}

// The limits on streams.

#[test]
fn request_streams_beyond_the_limit_are_refused() {
    let config = H3Config {
        max_request_streams: 3,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    let open: Vec<StreamId> = (0..3).map(|_| h.send(&get("/later"))).collect();
    assert_eq!(h.carrier.open_requests(), 3);

    // One more is refused on sight, with the code that says nothing was
    // done with it.
    let extra = h.open();
    h.drive();
    assert_eq!(h.resets(extra), [H3_REQUEST_REJECTED]);
    assert_eq!(h.stops(extra), [H3_REQUEST_REJECTED]);
    assert!(h.client.write(extra, &get("/hello")).is_err());
    h.drive();
    assert_eq!(h.script().requests.len(), 3);
    assert_eq!(h.carrier.open_requests(), 3);
    h.expect_open();

    // When one ends there is room again.
    h.deliver(vec![respond(open[0], "done")]);
    assert_eq!(h.reply(open[0]).text(), "done");
    let again = h.send(&get("/hello"));
    assert_eq!(h.reply(again).text(), "hello");
    assert!(h.script().closed.is_empty());
    h.expect_open();
}

#[test]
fn requests_still_arriving_have_a_limit_of_their_own() {
    let config = H3Config {
        max_partial_requests: 2,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    // Requests the handler holds do not count.
    for _ in 0..5 {
        h.send(&get("/later"));
    }
    let first = h.begin(&request("POST", "/echo", &[]));
    let second = h.begin(&request("POST", "/echo", &[]));
    let third = h.begin(&[]);
    assert_eq!(h.resets(third), [H3_REQUEST_REJECTED]);
    assert_eq!(h.stops(third), [H3_REQUEST_REJECTED]);
    assert!(h.resets(first).is_empty() && h.resets(second).is_empty());

    // One of them completing makes room.
    h.finish(first);
    assert_eq!(h.reply(first).status, 200);
    let fourth = h.begin(&request("POST", "/echo", &[]));
    assert!(h.resets(fourth).is_empty());
    h.finish(fourth);
    h.finish(second);
    assert_eq!(h.reply(fourth).status, 200);
    assert_eq!(h.reply(second).status, 200);
    h.expect_open();
}

#[test]
fn every_way_a_request_stops_arriving_makes_room_for_another() {
    let config = H3Config {
        max_partial_requests: 1,
        max_field_section_size: 1000,
        request_idle_timeout: SECOND,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    let wire = get("/hello");
    // While one request is arriving, a stream for another is refused.
    let is_full = |h: &mut Harness| {
        let extra = h.begin(&[]);
        h.resets(extra) == [H3_REQUEST_REJECTED]
    };

    // It is answered 408.
    let slow = h.begin(&wire[..3]);
    assert!(is_full(&mut h));
    h.advance(SECOND);
    assert_eq!(h.reply(slow).status, 408);

    // The client resets it.
    let reset = h.begin(&wire[..3]);
    assert!(h.resets(reset).is_empty());
    assert!(is_full(&mut h));
    h.client.reset(reset, H3_REQUEST_CANCELLED);
    h.drive();

    // Its header section is too large: 431. It took the one place for a
    // moment, and gave it back.
    let large = h.begin(&[0x01, 0x43, 0xe9]);
    assert_eq!(h.reply(large).status, 431);
    assert!(h.resets(large).is_empty());

    // It is a CONNECT request, which the handler holds.
    let held = h.begin(&connect("/later"));
    assert!(h.resets(held).is_empty());
    assert_eq!(h.script().paths(), ["/later"]);

    // It is complete.
    let whole = h.begin(&request("POST", "/echo", &[]));
    assert!(h.resets(whole).is_empty());
    assert!(is_full(&mut h));
    h.finish(whole);
    assert_eq!(h.reply(whole).status, 200);

    // There is room for one more.
    let last = h.begin(&wire[..3]);
    assert!(h.resets(last).is_empty());
    assert!(is_full(&mut h));
    h.write(last, &wire[3..]);
    h.finish(last);
    assert_eq!(h.reply(last).status, 200);
    assert_eq!(h.carrier.open_requests(), 1);
    assert_eq!(h.carrier.next_timeout(), None);
    h.expect_open();
}

#[test]
fn requests_that_stop_arriving_together_are_answered_together() {
    let config = H3Config {
        request_idle_timeout: SECOND,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    // Opened at the same moment, so their deadlines are the same.
    let streams: Vec<StreamId> = (0..3).map(|_| h.open()).collect();
    h.drive();
    assert_eq!(h.carrier.open_requests(), 3);
    assert_eq!(h.carrier.next_timeout(), Some(h.now + SECOND));
    h.advance(SECOND);
    for stream in streams {
        assert_eq!(h.reply(stream).status, 408);
    }
    assert_eq!(h.carrier.open_requests(), 0);
    assert_eq!(h.carrier.next_timeout(), None);
    h.expect_open();
}

#[test]
fn a_transport_with_one_stream_cannot_carry_http3() {
    let (mut client, mut server) = MemConn::pair_single();
    let mut gateway = Recorder::new();
    let mut carrier = H3Carrier::new(Script::default(), H3Config::default());
    carrier.drive(&mut server, &mut gateway, 0);
    assert!(carrier.is_done());
    assert!(matches!(
        client.events().last(),
        Some(ConnEvent::Closed {
            reason: CloseReason::Peer {
                code: H3_INTERNAL_ERROR,
                ..
            }
        })
    ));
}

// Shutdown.

#[test]
fn shutting_down_an_idle_connection_sends_goaway_and_closes() {
    let mut h = Harness::new();
    assert_eq!(h.roundtrip(&get("/hello")).status, 200);
    assert!(!h.carrier.is_shutting_down());
    h.carrier.shutdown();
    assert!(h.carrier.is_shutting_down());
    // Nothing is written until the carrier is driven, which it asks for.
    assert_eq!(h.carrier.next_timeout(), Some(0));
    assert!(!h.carrier.is_done());
    h.drive();
    assert!(h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);

    // GOAWAY names the first request stream that was not served: one
    // request was, on stream 0.
    let sent = control_frames(&mut h);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].0, frame::SETTINGS);
    assert_eq!(sent[1], (frame::GOAWAY, vec![0x04]));
    assert_eq!(h.closed(), Some((H3_NO_ERROR, String::new())));
}

#[test]
fn shutting_down_before_any_request_names_stream_zero() {
    let mut h = Harness::new();
    h.carrier.shutdown();
    h.carrier.shutdown();
    h.drive();
    let sent = control_frames(&mut h);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1], (frame::GOAWAY, vec![0x00]));
    assert_eq!(h.closed(), Some((H3_NO_ERROR, String::new())));
    assert!(h.carrier.is_done());
}

#[test]
fn shutting_down_lets_open_exchanges_finish_and_refuses_new_ones() {
    let mut h = Harness::new();
    let waiting = h.send(&get("/later"));
    let streaming = h.send(&get("/events"));
    h.carrier.shutdown();
    h.drive();
    assert!(!h.carrier.is_done());
    assert_eq!(h.carrier.next_timeout(), None);
    let sent = control_frames(&mut h);
    assert_eq!(sent[1], (frame::GOAWAY, vec![0x08]));

    // A request the client sent before it saw the GOAWAY is refused, with
    // the code that tells it the request may be sent again elsewhere.
    let late = h.begin(&get("/hello"));
    assert_eq!(late, StreamId(8));
    assert_eq!(h.resets(late), [H3_REQUEST_REJECTED]);
    assert_eq!(h.stops(late), [H3_REQUEST_REJECTED]);
    assert_eq!(h.script().requests.len(), 2);

    // The exchanges that were open are carried through.
    h.deliver(vec![respond(waiting, "served")]);
    assert_eq!(h.reply(waiting).text(), "served");
    assert!(!h.carrier.is_done());
    assert!(h.closed().is_none());
    h.deliver(vec![
        HttpOut::Data {
            stream: streaming.0,
            data: Bytes::from_static(b"last event"),
        },
        HttpOut::End {
            stream: streaming.0,
        },
    ]);
    // With the last of them over, the connection is closed without error.
    assert!(h.carrier.is_done());
    assert_eq!(h.reply(streaming).text(), "last event");
    assert_eq!(h.closed(), Some((H3_NO_ERROR, String::new())));
    assert!(h.script().closed.is_empty());
    // Only one GOAWAY was sent.
    assert_eq!(control_frames(&mut h).len(), 2);
}

#[test]
fn shutting_down_waits_for_a_response_the_client_is_slow_to_read() {
    let mut h = Harness::new();
    h.client.set_window(500);
    let stream = h.send(&get("/big?n=20000"));
    h.carrier.shutdown();
    h.drive();
    assert!(!h.carrier.is_done());
    let reply = h.reply(stream);
    assert_eq!(reply.body, pattern(20_000));
    assert!(h.carrier.is_done());
    assert_eq!(h.closed(), Some((H3_NO_ERROR, String::new())));
}

#[test]
fn shutting_down_counts_streams_that_were_refused_as_seen() {
    let config = H3Config {
        max_request_streams: 1,
        ..H3Config::default()
    };
    let mut h = Harness::with(config);
    let waiting = h.send(&get("/later"));
    let refused = h.begin(&get("/hello"));
    assert_eq!(h.resets(refused), [H3_REQUEST_REJECTED]);
    h.carrier.shutdown();
    h.drive();
    // Streams 0 and 4 were seen. What became of each the client knows from
    // the stream itself.
    assert_eq!(control_frames(&mut h)[1], (frame::GOAWAY, vec![0x08]));
    h.deliver(vec![respond(waiting, "served")]);
    assert!(h.carrier.is_done());
    assert_eq!(h.reply(waiting).text(), "served");
}

#[test]
fn shutting_down_before_the_control_stream_exists_still_closes() {
    let mut h = Harness::bare(H3Config::default());
    h.server.set_max_streams(0);
    h.drive();
    h.carrier.shutdown();
    h.drive();
    assert!(h.carrier.is_done());
    assert_eq!(h.closed(), Some((H3_NO_ERROR, String::new())));
}

#[test]
fn shutting_down_a_connection_that_is_over_does_nothing() {
    let mut h = Harness::new();
    h.client.close(H3_NO_ERROR, b"bye");
    h.drive();
    assert!(h.carrier.is_done());
    h.carrier.shutdown();
    assert!(!h.carrier.is_shutting_down());
    assert_eq!(h.carrier.next_timeout(), None);
    h.drive();
    assert!(h.carrier.is_done());
}

#[test]
fn a_tunnel_keeps_a_connection_that_is_shutting_down_open_until_it_ends() {
    let mut h = Harness::new();
    let tunnel = h.begin(&connect("/tunnel"));
    h.carrier.shutdown();
    h.drive();
    h.advance(3600 * SECOND);
    assert!(!h.carrier.is_done());
    // The tunnel still works.
    h.write(tunnel, &data(b"still here"));
    assert_eq!(h.script().tunnel[&tunnel.0], b"still here");
    h.write(tunnel, &data(b"bye"));
    assert!(h.carrier.is_done());
    assert_eq!(h.read(tunnel).tail, Tail::Finished);
    assert_eq!(h.closed(), Some((H3_NO_ERROR, String::new())));
}

// The memory budget.

/// A connection with a request whose body has 40,000 of its 50,000 bytes
/// in, against `budget`.
fn part_upload(budget: &Budget) -> (Harness, StreamId) {
    let mut h = Harness::new();
    h.gateway.budget = budget.clone();
    let mut bytes = request("POST", "/hello", &[("content-length", "50000")]);
    bytes.extend(int(frame::DATA));
    bytes.extend(int(50_000));
    bytes.extend([b'x'; 40_000]);
    let stream = h.begin(&bytes);
    (h, stream)
}

/// Sends the client's last bytes on a stream together with its end, as one
/// packet would bring them.
fn end_with(h: &mut Harness, stream: StreamId, bytes: &[u8]) {
    assert_eq!(h.client.write(stream, bytes), Ok(bytes.len()));
    h.client.finish(stream).unwrap();
    h.drive();
}

#[test]
fn a_body_is_handed_to_the_handler_with_the_charge_that_holds_it() {
    // The charge for the content goes to the handler with it, so its bytes
    // are not given back to the budget only to be taken again at once.
    let budget = Budget::new(1 << 20);
    let mut h = Harness::new();
    h.gateway.budget = budget.clone();
    let mut bytes = request("POST", "/echo", &[("content-length", "5")]);
    bytes.extend(data(b"hello"));
    assert_eq!(h.roundtrip(&bytes).text(), "hello");
    assert_eq!(h.script().handed, vec![(5, 5)]);
    assert_eq!(budget.used(), 0);
}

#[test]
fn bodies_past_the_memory_budget_are_refused_until_others_end() {
    // Eight connections with bodies arriving, and room for four of them.
    // Each holds the head of its request and 40,000 bytes of its content.
    let budget = Budget::new(4 * 41_000);
    let mut started: Vec<(Harness, StreamId)> = (0..8).map(|_| part_upload(&budget)).collect();
    let part = budget.used() / 4;
    assert!((40_000..41_000).contains(&part), "{part} bytes for each");
    for (i, (h, stream)) in started.iter_mut().enumerate() {
        let inbox = h.read(*stream);
        if i < 4 {
            assert_eq!(
                (&inbox.bytes[..], inbox.tail),
                (&b""[..], Tail::Open),
                "{i}"
            );
        } else {
            assert_eq!(inbox.tail, Tail::Finished, "{i}");
            assert_eq!(message(&inbox.bytes).status, 503, "{i}");
            assert_eq!(h.stops(*stream), [H3_NO_ERROR], "{i}");
        }
        h.expect_open();
    }
    assert_eq!(budget.used(), 4 * part);
    assert!(started.iter().all(|(h, _)| h.script().requests.is_empty()));

    // A request that arrives whole is handed on at once, and holds nothing
    // between calls, however little room is left.
    let (h, _) = &mut started[4];
    let whole = h.open();
    let mut bytes = request("POST", "/hello", &[("content-length", "2000")]);
    bytes.extend(data(&[b'y'; 2000]));
    end_with(h, whole, &bytes);
    assert_eq!(h.reply(whole).text(), "hello");
    assert_eq!(budget.used(), 4 * part);

    // A body that is complete goes to the handler, and its part is free.
    let (h, stream) = &mut started[0];
    end_with(h, *stream, &[b'x'; 10_000]);
    assert_eq!(h.reply(*stream).text(), "hello");
    assert_eq!(budget.used(), 3 * part);
    // Connections that end give back what they held, and then the parts
    // that were refused fit.
    started.drain(..4).for_each(drop);
    assert_eq!(budget.used(), 0);
    let mut streams = Vec::new();
    for (h, _) in &mut started {
        let mut bytes = request("POST", "/hello", &[("content-length", "50000")]);
        bytes.extend(int(frame::DATA));
        bytes.extend(int(50_000));
        bytes.extend([b'x'; 40_000]);
        let stream = h.begin(&bytes);
        assert_eq!(h.read(stream).bytes, b"");
        streams.push(stream);
    }
    assert_eq!(budget.used(), 4 * part);
    // So does a stream the client resets.
    let (h, _) = &mut started[0];
    h.client.reset(streams[0], H3_REQUEST_CANCELLED);
    h.drive();
    assert_eq!(budget.used(), 3 * part);
}

#[test]
fn output_past_the_memory_budget_is_given_up_until_clients_take_it() {
    // Eight clients that read 1000 bytes of a 40,000-byte response and no
    // more, and room for four of the rest.
    let budget = Budget::new(4 * 40_000 + 1000);
    let mut started: Vec<(Harness, StreamId)> = (0..8)
        .map(|_| {
            let mut h = Harness::new();
            h.gateway.budget = budget.clone();
            h.client.set_window(1000);
            let stream = h.send(&get("/big?n=40000"));
            (h, stream)
        })
        .collect();
    for (i, (h, stream)) in started.iter_mut().enumerate() {
        let resets = if i < 4 {
            vec![]
        } else {
            vec![H3_REQUEST_CANCELLED]
        };
        assert_eq!(h.resets(*stream), resets, "{i}");
        h.expect_open();
    }
    let held = budget.used();
    assert!(held > 4 * 39_000 && held <= 4 * 40_000, "{held}");

    // A client that takes its response gives its part back.
    let (h, stream) = &mut started[0];
    assert_eq!(h.reply(*stream).body, pattern(40_000));
    assert_eq!(budget.used(), held / 4 * 3);
    // So do clients that leave, and then the responses that were given up
    // fit.
    started.drain(..4).for_each(drop);
    assert_eq!(budget.used(), 0);
    for (h, _) in &mut started {
        let stream = h.send(&get("/big?n=40000"));
        assert_eq!(h.resets(stream), []);
    }
    assert_eq!(budget.used(), held);
}

/// The header section of a POST with 60 fields of a thousand bytes each,
/// about 60 KB in all, with no body yet.
fn large_head() -> Vec<u8> {
    let names: Vec<String> = (0..60).map(|n| format!("x-pad-{n:02}")).collect();
    let pad = "p".repeat(1000);
    let extra: Vec<(&str, &str)> = names.iter().map(|name| (name.as_str(), &pad[..])).collect();
    request("POST", "/hello", &extra)
}

#[test]
fn request_heads_kept_while_their_requests_arrive_are_charged_to_the_memory_budget() {
    let budget = Budget::new(64 << 20);
    // Room for one more partial request than the heads take.
    let mut h = Harness::with(H3Config {
        max_request_streams: 129,
        max_partial_requests: 129,
        ..H3Config::default()
    });
    h.gateway.budget = budget.clone();
    let head = large_head();
    let streams: Vec<StreamId> = (0..128).map(|_| h.begin(&head)).collect();
    h.expect_open();
    let used = budget.used();
    assert!(used >= 128 * 60_000, "{used} bytes charged for 128 heads");
    // A header section that is still arriving is counted as it comes.
    let mut part = int(frame::HEADERS);
    part.extend(int(60_000));
    part.extend([b'h'; 30_000]);
    let arriving = h.begin(&part);
    assert!(budget.used() >= used + 30_000, "{}", budget.used());
    // What they held goes back when they end.
    h.client.reset(arriving, H3_REQUEST_CANCELLED);
    for stream in streams {
        h.client.reset(stream, H3_REQUEST_CANCELLED);
    }
    h.drive();
    assert_eq!(budget.used(), 0);
}

#[test]
fn request_heads_past_the_memory_budget_are_refused() {
    // Room for about four of the heads.
    let budget = Budget::new(4 * 64_000);
    let mut h = Harness::new();
    h.gateway.budget = budget.clone();
    let head = large_head();
    let streams: Vec<StreamId> = (0..8).map(|_| h.begin(&head)).collect();
    let refused = streams
        .iter()
        .filter(|&&stream| {
            let inbox = h.read(stream);
            inbox.tail == Tail::Finished && message(&inbox.bytes).status == 503
        })
        .count();
    assert!(refused >= 4, "{refused} of 8 heads refused");
    assert!(budget.used() <= 4 * 64_000);
    h.expect_open();
}
