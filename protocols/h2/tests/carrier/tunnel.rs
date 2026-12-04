//! Extended CONNECT (RFC 8441): a stream that becomes a tunnel for another
//! protocol.

use bytes::Bytes;
use zero_rs_h2::H2Config;
use zr_gateway::{Budget, Charge};
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::Session;
use crate::wire::{self, code, setting};

/// The fields of a request to open a tunnel for WebSocket.
fn connect_fields(path: &str) -> [(&str, &str); 5] {
    [
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", path),
    ]
}

fn accept(stream: u64) -> HttpOut {
    HttpOut::Tunnel {
        stream,
        response: HttpResponse::new(200),
    }
}

fn bytes(stream: u64, data: &'static [u8]) -> HttpOut {
    HttpOut::Data {
        stream,
        data: Bytes::from_static(data),
    }
}

#[test]
fn an_extended_connect_opens_a_tunnel() {
    let mut s = Session::open(H2Config::default());
    assert_eq!(s.wire.theirs[&setting::ENABLE_CONNECT_PROTOCOL], 1);
    let mut fields = connect_fields("/chat?room=1").to_vec();
    fields.push(("sec-websocket-version", "13"));
    fields.push(("origin", "https://example.com"));
    s.request(1, &fields, false);
    // The request is whole as it stands, without the end of its stream.
    let request = s.script().request(1);
    assert_eq!(&request.method[..], b"CONNECT");
    assert_eq!(&request.protocol[..], b"websocket");
    assert_eq!(&request.scheme[..], b"https");
    assert_eq!(&request.authority[..], b"example.com");
    assert_eq!(&request.path[..], b"/chat");
    assert_eq!(&request.query[..], b"room=1");
    assert_eq!(request.headers.get_str("sec-websocket-version"), Some("13"));
    assert!(request.body.is_empty());
    // The answer leaves the stream open and says nothing of a length.
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert_eq!(got.header("content-length"), None);
    assert!(!got.ended && got.data_frames.is_empty());

    // Bytes go both ways. The handler here sends back what it is given.
    s.send(&wire::data(1, b"hello", false));
    assert_eq!(s.exchange(1).body, b"hello");
    s.send(&wire::padded_data(1, b"padded", 30, false));
    assert_eq!(s.exchange(1).body, b"padded");
    s.send(&wire::data(1, &[], false));
    assert_eq!(
        s.script().tunnel,
        [(1, b"hello".to_vec()), (1, b"padded".to_vec())]
    );
    // And from the handler without being asked.
    s.reply(vec![bytes(1, b"news")]);
    assert_eq!(s.exchange(1).body, b"news");
    assert_eq!(s.script().held(), [1]);
    assert!(s.script().closed.is_empty());
    assert!(s.events.is_empty());

    // Other streams go on beside it.
    s.get(3, "/");
    assert_eq!(s.exchange(3).status(), 200);
}

#[test]
fn the_bytes_of_a_tunnel_give_back_their_window() {
    let mut s = Session::open(H2Config {
        initial_window_size: 1_000,
        connection_window_size: 65_535,
        ..H2Config::default()
    });
    s.request(1, &connect_fields("/"), false);
    s.events.clear();
    let sent: Vec<u8> = (0..40_000u32).map(|i| (i % 249) as u8).collect();
    // `upload` keeps to the windows and fails if they are not opened again.
    s.upload(1, &sent, false);
    assert_eq!(s.script().tunnel_bytes(1), sent);
    assert_eq!(s.window_updates(1), 40_000);
    assert!(s.window_updates(0) >= 32_767);
    assert_eq!(s.exchange(1).body, sent);
}

#[test]
fn bytes_sent_before_the_tunnel_is_accepted_are_kept_for_it() {
    let mut s = Session::open_with(
        H2Config {
            initial_window_size: 1_000,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[],
    );
    s.request(1, &connect_fields("/"), false);
    assert_eq!(s.script().held(), [1]);
    s.send(&wire::data(1, b"early ", false));
    s.send(&wire::padded_data(1, b"bytes", 100, false));
    // Nothing is handed over, and the room of what is kept is not given
    // back, so that no more than a window of it can pile up.
    assert!(s.script().tunnel.is_empty());
    assert!(s.events.is_empty());
    s.send(&wire::data(1, &[b'.'; 888], false));
    assert!(s.events.is_empty());

    s.reply(vec![HttpOut::Tunnel {
        stream: 1,
        response: HttpResponse::new(200).header("sec-websocket-protocol", "chat"),
    }]);
    let mut kept = b"early bytes".to_vec();
    kept.extend_from_slice(&[b'.'; 888]);
    assert_eq!(s.script().tunnel, [(1, kept.clone())]);
    // Now the room comes back, all of it.
    assert_eq!(s.window_updates(1), 1_000);
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert_eq!(got.header("sec-websocket-protocol"), Some("chat"));
    assert_eq!(got.body, kept);
    assert!(!got.ended);
}

#[test]
fn bytes_kept_for_a_tunnel_cannot_exceed_a_window() {
    let mut s = Session::open_with(
        H2Config {
            initial_window_size: 1_000,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[],
    );
    s.request(1, &connect_fields("/"), false);
    s.send(&wire::data(1, &[0; 1_000], false));
    assert!(s.events.is_empty());
    s.send(&wire::data(1, &[0; 1], false));
    s.expect_reset(1, code::FLOW_CONTROL_ERROR);
    assert_eq!(s.script().closed, [1]);
    // The answer comes too late.
    s.reply(vec![accept(1)]);
    assert!(s.events.is_empty());
    assert!(s.script().tunnel.is_empty());
}

#[test]
fn the_body_of_the_accepting_response_is_the_first_of_the_tunnel() {
    let mut s = Session::open_held();
    s.request(1, &connect_fields("/"), false);
    s.reply(vec![HttpOut::Tunnel {
        stream: 1,
        response: HttpResponse::new(200)
            .header("content-length", "8")
            .body("greeting"),
    }]);
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert_eq!(got.header("content-length"), None);
    assert_eq!(got.body, b"greeting");
    assert!(!got.ended);
}

#[test]
fn the_client_ending_its_side_ends_the_tunnel() {
    let mut s = Session::open(H2Config::default());
    s.request(1, &connect_fields("/"), false);
    s.events.clear();
    s.send(&wire::data(1, b"last words", true));
    // The handler is given the bytes and then told. What it said in answer
    // to them is still sent, and then the stream is ended from this side.
    assert_eq!(s.script().tunnel_bytes(1), b"last words");
    assert_eq!(s.script().closed, [1]);
    let got = s.exchange(1);
    assert_eq!(got.body, b"last words");
    assert!(got.ended);
    assert_eq!(got.reset, None);
    s.reply(vec![bytes(1, b"too late")]);
    assert!(s.events.is_empty());
    s.expect_alive();
}

#[test]
fn the_handler_ending_its_side_ends_the_tunnel() {
    let mut s = Session::open(H2Config::default());
    s.request(1, &connect_fields("/"), false);
    s.events.clear();
    s.reply(vec![bytes(1, b"goodbye"), HttpOut::End { stream: 1 }]);
    let got = s.exchange(1);
    assert_eq!(got.body, b"goodbye");
    assert!(got.ended);
    // The client has not ended its side, and is told that it may stop.
    assert_eq!(got.reset, Some(code::NO_ERROR));
    assert!(s.script().closed.is_empty());
    assert!(s.script().held().is_empty());
    // What it sent before it knew goes nowhere.
    s.send(&wire::data(1, b"crossed", true));
    assert!(s.script().tunnel.is_empty());
    assert!(s.events.is_empty());
}

#[test]
fn a_tunnel_may_be_refused() {
    let mut s = Session::open_held();
    s.request(1, &connect_fields("/"), false);
    s.send(&wire::data(1, b"eager", false));
    s.reply(vec![HttpOut::Response {
        stream: 1,
        response: HttpResponse::text(403, "no"),
    }]);
    let got = s.exchange(1);
    assert_eq!(got.status(), 403);
    // A refusal is an ordinary response, with a length.
    assert_eq!(got.header("content-length"), Some("2"));
    assert_eq!(got.body, b"no");
    assert!(got.ended);
    assert_eq!(got.reset, Some(code::NO_ERROR));
    assert!(s.script().tunnel.is_empty());
    assert!(s.script().closed.is_empty());

    // Only a response that says yes can open one.
    s.request(3, &connect_fields("/"), false);
    s.reply(vec![HttpOut::Tunnel {
        stream: 3,
        response: HttpResponse::new(404),
    }]);
    s.expect_reset(3, code::INTERNAL_ERROR);
    assert_eq!(s.script().closed, [3]);
}

#[test]
fn a_reset_from_the_client_ends_the_tunnel() {
    let mut s = Session::open(H2Config::default());
    s.request(1, &connect_fields("/"), false);
    s.events.clear();
    s.send(&wire::rst_stream(1, code::CANCEL));
    assert_eq!(s.script().closed, [1]);
    s.reply(vec![bytes(1, b"too late")]);
    assert!(s.events.is_empty());
    s.expect_alive();
}

#[test]
fn a_connect_that_ends_at_once_is_a_tunnel_that_ended() {
    // Accepted at once: the answer is sent and the stream ended.
    let mut s = Session::open(H2Config::default());
    s.request(1, &connect_fields("/"), true);
    assert_eq!(s.script().requests.len(), 1);
    assert_eq!(s.script().closed, [1]);
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert!(got.ended && got.data_frames.is_empty());
    assert_eq!(got.reset, None);

    // Not answered yet: there is nothing to send but the news.
    let mut s = Session::open_held();
    s.request(1, &connect_fields("/"), true);
    assert_eq!(s.script().requests.len(), 1);
    assert_eq!(s.script().closed, [1]);
    s.expect_reset(1, code::CANCEL);
    s.reply(vec![accept(1)]);
    assert!(s.events.is_empty());
}

#[test]
fn a_tunnel_has_no_trailers() {
    let mut s = Session::open(H2Config::default());
    s.request(1, &connect_fields("/"), false);
    s.events.clear();
    let block = s.block(&[("x-trailer", "1")]);
    s.send(&wire::headers(1, &block, true));
    s.expect_reset(1, code::PROTOCOL_ERROR);
    assert_eq!(s.script().closed, [1]);
    s.expect_alive();
}

#[test]
fn what_a_tunnel_has_waiting_for_the_client_is_bounded() {
    let mut script = Script::new(Answer::Echo);
    script.echo_tunnel = false;
    let mut s = Session::open_with(
        H2Config {
            max_pending_output: 1_000,
            ..H2Config::default()
        },
        script,
        &[],
    );
    s.request(1, &connect_fields("/"), false);
    s.events.clear();
    let piece = |length: usize| HttpOut::Data {
        stream: 1,
        data: Bytes::from(vec![b'#'; length]),
    };
    s.reply(vec![piece(65_535)]);
    s.reply(vec![piece(1_000)]);
    assert_eq!(s.exchange(1).body.len(), 65_535);
    assert!(s.script().closed.is_empty());
    s.reply(vec![piece(1)]);
    s.expect_reset(1, code::CANCEL);
    assert_eq!(s.script().closed, [1]);
    // The tunnel is gone in both directions.
    s.send(&wire::data(1, b"anyone?", false));
    assert!(s.script().tunnel.is_empty());
    assert!(s.events.is_empty());
}

#[test]
fn extended_connects_that_end_unanswered_count_against_the_limit_on_resets() {
    let config = H2Config {
        max_resets: 10,
        ..H2Config::default()
    };
    let mut s = Session::open_with(config, Script::new(Answer::Hold), &[]);
    // Each is handed to the handler and ended by the client before the
    // handler has answered, in the frame that opens it or in the next. The
    // carrier resets it, and the client is the one that had it reset: this
    // is a request taken back, whatever the frame that does it.
    let mut taken = 0;
    for n in 0..50 {
        let stream = 1 + 2 * n;
        if n % 2 == 0 {
            s.request(stream, &connect_fields("/"), true);
        } else {
            s.request(stream, &connect_fields("/"), false);
            s.send(&wire::data(stream, &[], true));
        }
        if s.is_done() {
            break;
        }
        s.expect_reset(stream, code::CANCEL);
        taken += 1;
    }
    assert_eq!(
        taken, 10,
        "extended CONNECTs ended unanswered that were taken with max_resets at 10"
    );
    let (last, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(last, 21);
    assert_eq!(why, "too many streams reset");
    // The handler was given eleven of them, and told that each was over.
    assert_eq!(s.script().requests.len(), 11);
    assert_eq!(s.script().closed.len(), 11);
    assert!(s.script().held().is_empty());
}

#[test]
fn tunnels_whose_early_bytes_find_no_room_count_against_the_limit_on_resets() {
    let config = H2Config {
        max_resets: 10,
        ..H2Config::default()
    };
    let mut s = Session::open_with(config, Script::new(Answer::Hold), &[]);
    s.gateway.budget = Budget::new(1_000);
    // The handler has each request and has not answered. The client sends
    // more bytes ahead of the answer than there is room to keep, and the
    // stream is reset for it. It is a frame of the client's that has an
    // exchange dropped while the handler still works on it.
    let mut taken = 0;
    for n in 0..50 {
        let stream = 1 + 2 * n;
        s.request(stream, &connect_fields("/"), false);
        s.send(&wire::data(stream, &[b'.'; 2_000], false));
        if s.is_done() {
            break;
        }
        s.expect_reset(stream, code::CANCEL);
        taken += 1;
    }
    assert_eq!(
        taken, 10,
        "tunnels reset for early bytes without room that were taken with max_resets at 10"
    );
    let (last, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(last, 21);
    assert_eq!(why, "too many streams reset");
    assert_eq!(s.script().requests.len(), 11);
    assert_eq!(s.script().closed.len(), 11);
    assert!(s.script().held().is_empty());
}

#[test]
fn early_bytes_past_the_connections_own_share_of_the_budget_count_against_the_limit_on_resets() {
    // The server has room to spare. The connection's share of it has room
    // for the early bytes of one tunnel and not for those of two.
    let server = Budget::new(1 << 20);
    let mut s = Session::open_with(
        H2Config {
            max_resets: 10,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[],
    );
    s.gateway.budget = server.share(3_000);
    // The first tunnel's bytes, sent ahead of the answer, fill the share.
    s.request(1, &connect_fields("/"), false);
    s.send(&wire::data(1, &[b'.'; 2_000], false));
    assert_eq!(s.gateway.budget.used(), 2_000);
    // Every one after it is reset for want of room that the client itself
    // has taken up, and no other connection.
    let mut taken = 0;
    for n in 1..=50 {
        let stream = 1 + 2 * n;
        s.request(stream, &connect_fields("/"), false);
        s.send(&wire::data(stream, &[b'.'; 2_000], false));
        if s.is_done() {
            break;
        }
        s.expect_reset(stream, code::CANCEL);
        taken += 1;
    }
    assert_eq!(
        taken, 10,
        "tunnels reset for early bytes past the connection's share that were taken with \
         max_resets at 10"
    );
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "too many streams reset");
    // The server's budget as a whole never refused anything.
    assert_eq!(server.refused().full, 0);
}

#[test]
fn early_bytes_that_find_the_whole_budget_full_and_not_their_own_share_do_not_count() {
    // Another connection holds all but a little of the server's budget.
    let server = Budget::new(100_000);
    let mut other = Charge::new();
    assert!(other.hold(&server.share(100_000), 99_000));
    // This one has a share its early bytes never come near.
    let mut s = Session::open_with(
        H2Config {
            max_resets: 2,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[],
    );
    s.gateway.budget = server.share(50_000);
    // Its tunnels' early bytes find no room, through no doing of its
    // client's: each is reset, and none counts.
    for n in 0..5 {
        let stream = 1 + 2 * n;
        s.request(stream, &connect_fields("/"), false);
        s.send(&wire::data(stream, &[b'.'; 2_000], false));
        s.expect_reset(stream, code::CANCEL);
    }
    assert_eq!((s.gateway.budget.used(), server.used()), (0, 99_000));
    assert_eq!(s.script().closed.len(), 5);
    s.expect_alive();
    // What is left to the client is what the limit says.
    for n in 5..7 {
        s.get(1 + 2 * n, "/");
        s.send(&wire::rst_stream(1 + 2 * n, code::CANCEL));
    }
    s.expect_alive();
    s.get(15, "/");
    s.send(&wire::rst_stream(15, code::CANCEL));
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "too many streams reset");
    assert_eq!(other.bytes(), 99_000);
}
