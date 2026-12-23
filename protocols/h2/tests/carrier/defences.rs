//! The limits that keep one client from costing more than its share, and
//! the timers. The time is whatever the test says it is.

use bytes::Bytes;
use zero_rs_h2::H2Config;
use zr_gateway::{Budget, Charge, CloseReason};
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::{SECOND, Session, get_fields};
use crate::wire::{self, Event, PREFACE, code, setting};

/// The fields of a POST without a length.
const POST: [(&str, &str); 4] = [
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
];

fn respond(stream: u64) -> HttpOut {
    HttpOut::Response {
        stream,
        response: HttpResponse::text(200, "done"),
    }
}

#[test]
fn a_client_that_resets_stream_after_stream_loses_the_connection() {
    let config = H2Config {
        max_resets: 10,
        ..H2Config::default()
    };
    let mut s = Session::open_with(config.clone(), Script::new(Answer::Hold), &[]);
    for n in 0..10 {
        s.get(1 + 2 * n, "/");
        s.send(&wire::rst_stream(1 + 2 * n, code::CANCEL));
    }
    assert!(s.events.is_empty());
    assert_eq!(s.script().closed.len(), 10);
    s.expect_alive();
    s.get(21, "/");
    s.send(&wire::rst_stream(21, code::CANCEL));
    let (last, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(last, 21);
    assert_eq!(why, "too many streams reset");
    assert_eq!(s.script().closed.len(), 11);
    assert!(s.script().held().is_empty());

    // The same all at once, which is how it is done in earnest: a hundred
    // requests, each taken back in the same breath.
    let mut s = Session::open_with(config, Script::new(Answer::Hold), &[]);
    let mut bytes = Vec::new();
    for n in 0..100 {
        let block = s.block(&get_fields("/"));
        bytes.extend(wire::headers(1 + 2 * n, &block, true));
        bytes.extend(wire::rst_stream(1 + 2 * n, code::CANCEL));
    }
    s.send(&bytes);
    let (last, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(last, 21);
    assert_eq!(why, "too many streams reset");
    // The handler was given eleven requests of the hundred, and no more.
    assert_eq!(s.script().requests.len(), 11);
    assert_eq!(s.script().closed.len(), 11);
    assert!(s.events.is_empty());
}

#[test]
fn the_count_of_resets_starts_again_after_a_while() {
    let config = H2Config {
        max_resets: 10,
        reset_window: 30 * SECOND,
        ..H2Config::default()
    };
    let mut s = Session::open_with(config, Script::new(Answer::Hold), &[]);
    let mut stream = 1;
    for _ in 0..5 {
        for _ in 0..10 {
            s.get(stream, "/");
            s.send(&wire::rst_stream(stream, code::CANCEL));
            stream += 2;
        }
        s.advance(30 * SECOND);
    }
    assert!(s.events.is_empty());
    s.expect_alive();
    // A little less than that long is not long enough.
    for _ in 0..10 {
        s.get(stream, "/");
        s.send(&wire::rst_stream(stream, code::CANCEL));
        stream += 2;
    }
    s.advance(30 * SECOND - 1);
    assert!(s.events.is_empty());
    s.get(stream, "/");
    s.send(&wire::rst_stream(stream, code::CANCEL));
    s.expect_goaway(code::ENHANCE_YOUR_CALM);
}

#[test]
fn the_limit_on_resets_holds_across_any_stretch_of_the_window() {
    let config = H2Config {
        max_resets: 10,
        reset_window: 30 * SECOND,
        idle_timeout: 600 * SECOND,
        ..H2Config::default()
    };
    let mut s = Session::open_with(config, Script::new(Answer::Hold), &[]);
    let mut stream = 1;
    let mut reset = |s: &mut Session| {
        s.get(stream, "/");
        s.send(&wire::rst_stream(stream, code::CANCEL));
        stream += 2;
    };
    // Nothing is counted for the length of a window. Then one reset, and
    // nine more a nanosecond short of a window after it: ten within the
    // window, which is what is allowed.
    s.advance(30 * SECOND);
    reset(&mut s);
    s.advance(30 * SECOND - 1);
    for _ in 0..9 {
        reset(&mut s);
    }
    assert!(s.events.is_empty());
    s.expect_alive();
    // A nanosecond on, the first is a whole window old and counts no more,
    // so there is room for one. The nine are a nanosecond old. A count that
    // began again here, a window after the first, would take ten on top of
    // them.
    s.advance(1);
    let mut taken = 0;
    for _ in 0..20 {
        reset(&mut s);
        if s.is_done() {
            break;
        }
        taken += 1;
    }
    assert_eq!(taken, 1, "resets taken a nanosecond after nine others");
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "too many streams reset");
}

#[test]
fn a_client_that_keeps_to_the_limit_in_every_stretch_of_the_window_is_never_closed() {
    let config = H2Config {
        max_resets: 10,
        reset_window: 30 * SECOND,
        idle_timeout: 600 * SECOND,
        ..H2Config::default()
    };
    let mut s = Session::open_with(config, Script::new(Answer::Hold), &[]);
    let mut stream = 1;
    // So many resets and as many SETTINGS frames, all at once.
    let mut burst = |s: &mut Session, events: u32| {
        for _ in 0..events {
            s.get(stream, "/");
            s.send(&wire::rst_stream(stream, code::CANCEL));
            stream += 2;
            s.settings(&[]);
            assert_eq!(s.next(), Event::SettingsAck);
        }
    };
    s.advance(1_234_567);
    // Ten of each in every thirty seconds, as three bursts at times that
    // are no round part of the window. Each burst comes thirty seconds to
    // the nanosecond after the one before it of the same size, which is a
    // whole window old by then and counts no more: the client is at the
    // limit all the time and never over it.
    for _ in 0..20 {
        burst(&mut s, 3);
        s.advance(7 * SECOND + 1);
        burst(&mut s, 3);
        s.advance(6 * SECOND + 4);
        burst(&mut s, 4);
        s.advance(17 * SECOND - 5);
    }
    // The last four are thirteen seconds old. When they are a window old,
    // all ten at once, and again a window later each time.
    s.advance(13 * SECOND + 5);
    for _ in 0..5 {
        burst(&mut s, 10);
        s.advance(30 * SECOND);
    }
    // And with more than a window between them, a little more each time.
    for n in 0..8 {
        burst(&mut s, 10);
        s.advance(30 * SECOND + n * 1_777_777_777);
    }
    assert!(s.events.is_empty());
    s.expect_alive();
}

#[test]
fn resets_of_output_that_the_client_does_not_take_count_with_its_own() {
    // The client allows no data on its streams, and does not change its
    // mind. Its connection's share of the server's budget has room for one
    // of these responses and not for two.
    let server = Budget::new(1 << 20);
    let mut s = Session::open_with(
        H2Config {
            max_resets: 3,
            max_pending_output: 1_000,
            stream_timeout: 10 * SECOND,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    s.gateway.budget = server.share(3_000);
    // A response that waits for room, and fills the share.
    s.get(1, "/");
    s.reply(vec![respond_with(1, 2_000)]);
    let got = s.exchange(1);
    assert_eq!((got.status(), got.reset), (200, None));
    // One that finds the share full: the first of three resets.
    s.get(3, "/");
    s.reply(vec![respond_with(3, 2_000)]);
    assert_eq!(s.exchange(3).reset, Some(code::CANCEL));
    // Streamed output that outgrows what may wait for the client: the
    // second.
    s.get(5, "/");
    s.reply(vec![
        HttpOut::Head {
            stream: 5,
            response: HttpResponse::new(200),
        },
        HttpOut::Data {
            stream: 5,
            data: Bytes::from(vec![b'#'; 2_000]),
        },
    ]);
    assert_eq!(s.exchange(5).reset, Some(code::CANCEL));
    s.expect_alive();
    // The response that waited, when its time is up: the third. All three
    // lie within the time over which resets are counted.
    s.advance(10 * SECOND);
    s.expect_reset(1, code::CANCEL);
    s.expect_alive();
    // A reset of the client's own is then one more than the limit allows:
    // the four are counted together.
    s.get(7, "/");
    s.send(&wire::rst_stream(7, code::CANCEL));
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "too many streams reset");
}

#[test]
fn resets_that_answer_what_the_client_did_wrong_count_too() {
    // Requests that are malformed.
    let config = H2Config {
        max_resets: 3,
        ..H2Config::default()
    };
    let mut s = Session::open(config.clone());
    for n in 0..3 {
        s.request(1 + 2 * n, &[(":method", "GET")], true);
        s.expect_reset(1 + 2 * n, code::PROTOCOL_ERROR);
    }
    s.request(7, &[(":method", "GET")], true);
    let (last, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(last, 0);
    assert_eq!(why, "too many streams reset");
    assert!(s.events.is_empty());
    assert!(s.script().requests.is_empty());

    // Streams beyond the limit.
    let mut s = Session::open_with(
        H2Config {
            max_concurrent_streams: 1,
            ..config.clone()
        },
        Script::new(Answer::Hold),
        &[],
    );
    s.get(1, "/");
    for n in 1..4 {
        s.get(1 + 2 * n, "/");
        s.expect_reset(1 + 2 * n, code::REFUSED_STREAM);
    }
    s.get(9, "/");
    let (last, _) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(last, 1);
    assert_eq!(s.script().closed, [1]);

    // Frames on streams that are closed. Each such stream is reset once:
    // what else arrives for it is dropped, and costs the client nothing.
    let mut s = Session::open(config);
    for n in 0..4 {
        s.get(1 + 2 * n, "/");
        assert_eq!(s.exchange(1 + 2 * n).status(), 200);
    }
    for n in 0..3 {
        s.send(&wire::data(1 + 2 * n, b"late", false));
        s.expect_reset(1 + 2 * n, code::STREAM_CLOSED);
        for _ in 0..10 {
            s.send(&wire::data(1 + 2 * n, b"later", false));
        }
        assert!(s.events.is_empty());
    }
    s.send(&wire::data(7, b"late", false));
    let (last, _) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(last, 7);
}

#[test]
fn resets_that_are_the_servers_own_doing_do_not_count() {
    let mut script = Script::new(Answer::Hold);
    script.limits = vec![("/small", 1)];
    let mut s = Session::open_with(
        H2Config {
            max_resets: 2,
            ..H2Config::default()
        },
        script,
        &[],
    );
    // A handler that resets its streams.
    for n in 0..5 {
        s.get(1 + 2 * n, "/");
        s.reply(vec![HttpOut::Reset {
            stream: u64::from(1 + 2 * n),
        }]);
        s.expect_reset(1 + 2 * n, code::INTERNAL_ERROR);
    }
    // Responses that end before their requests do.
    for n in 5..10 {
        let mut fields = POST.to_vec();
        fields[3] = (":path", "/small");
        fields.push(("content-length", "5"));
        s.request(1 + 2 * n, &fields, false);
        let got = s.exchange(1 + 2 * n);
        assert_eq!(got.status(), 413);
        assert_eq!(got.reset, Some(code::NO_ERROR));
    }
    // Nor does a client's reset of a stream that is closed already.
    for n in 0..10 {
        s.send(&wire::rst_stream(1 + 2 * n, code::CANCEL));
    }
    assert!(s.events.is_empty());
    s.expect_alive();
    // What is left to the client is what the limit says.
    for n in 10..12 {
        s.get(1 + 2 * n, "/");
        s.send(&wire::rst_stream(1 + 2 * n, code::CANCEL));
    }
    s.expect_alive();
    s.get(25, "/");
    s.send(&wire::rst_stream(25, code::CANCEL));
    s.expect_goaway(code::ENHANCE_YOUR_CALM);
}

/// A whole response with a body of `length` bytes.
fn respond_with(stream: u64, length: usize) -> HttpOut {
    HttpOut::Response {
        stream,
        response: HttpResponse::new(200).body(vec![b'#'; length]),
    }
}

#[test]
fn responses_that_the_client_does_not_take_in_time_count_against_the_limit_on_resets() {
    // The client allows no data on its streams, and does not change its
    // mind. It asks for fifty responses and takes none of them.
    let mut s = Session::open_with(
        H2Config {
            max_resets: 10,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    for n in 0..50 {
        s.get(1 + 2 * n, "/");
        s.reply(vec![respond(u64::from(1 + 2 * n))]);
        assert_eq!(s.exchange(1 + 2 * n).status(), 200);
    }
    // Their time is up together. Each reset is one the client brought on,
    // by asking for what it then left lying.
    s.advance(30 * SECOND);
    let mut taken = 0;
    for n in 0..50 {
        if s.exchange(1 + 2 * n).reset == Some(code::CANCEL) {
            taken += 1;
        }
    }
    assert_eq!(
        taken, 10,
        "responses reset when their time was up that were taken with max_resets at 10"
    );
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "too many streams reset");
}

#[test]
fn streamed_output_that_outgrows_what_may_wait_counts_against_the_limit_on_resets() {
    // The client keeps its streams shut while handlers stream to it.
    let mut s = Session::open_with(
        H2Config {
            max_resets: 10,
            max_pending_output: 1_000,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    // A stream is reset as soon as more waits on it than may, and that
    // frees it for the next. Uncounted, the client has a handler's output
    // made and thrown away for every request it sends, as fast as it sends
    // them and without taking a byte.
    let mut taken = 0;
    for n in 0..50 {
        let stream = 1 + 2 * n;
        s.get(stream, "/");
        s.reply(vec![
            HttpOut::Head {
                stream: u64::from(stream),
                response: HttpResponse::new(200),
            },
            HttpOut::Data {
                stream: u64::from(stream),
                data: Bytes::from(vec![b'#'; 2_000]),
            },
        ]);
        if s.is_done() {
            break;
        }
        assert_eq!(s.exchange(stream).reset, Some(code::CANCEL));
        taken += 1;
    }
    assert_eq!(
        taken, 10,
        "streams reset for output past what may wait that were taken with max_resets at 10"
    );
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "too many streams reset");
    // The handler was told that each of its exchanges is over.
    assert!(s.script().held().is_empty());
}

#[test]
fn output_past_the_connections_own_share_of_the_budget_counts_against_the_limit_on_resets() {
    // The server has room to spare. The connection's share of it has room
    // for one of these responses and not for two, and the client allows no
    // data on its streams.
    let server = Budget::new(1 << 20);
    let mut s = Session::open_with(
        H2Config {
            max_resets: 10,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    s.gateway.budget = server.share(3_000);
    // The first response waits for the client and fills the share.
    s.get(1, "/");
    s.reply(vec![respond_with(1, 2_000)]);
    let got = s.exchange(1);
    assert_eq!((got.status(), got.reset), (200, None));
    assert_eq!(s.gateway.budget.used(), 2_000);
    // Every one after it is reset for want of room that the client itself
    // has taken up, and no other connection.
    let mut taken = 0;
    for n in 1..=50 {
        let stream = 1 + 2 * n;
        s.get(stream, "/");
        s.reply(vec![respond_with(u64::from(stream), 2_000)]);
        if s.is_done() {
            break;
        }
        let got = s.exchange(stream);
        assert_eq!((got.status(), got.reset), (200, Some(code::CANCEL)));
        taken += 1;
    }
    assert_eq!(
        taken, 10,
        "responses reset for want of room in the connection's share that were taken with \
         max_resets at 10"
    );
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "too many streams reset");
    // The server's budget as a whole never refused anything.
    assert_eq!(server.refused().full, 0);
}

#[test]
fn output_that_finds_the_whole_budget_full_and_not_its_own_share_does_not_count() {
    // Another connection holds all but a little of the server's budget.
    let server = Budget::new(100_000);
    let mut other = Charge::new();
    assert!(other.hold(&server.share(100_000), 99_000));
    // This one has a share that it never comes near, and a client that
    // allows no data on its streams.
    let mut s = Session::open_with(
        H2Config {
            max_resets: 2,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    s.gateway.budget = server.share(50_000);
    // Its responses find no room, through no doing of its client's.
    for n in 0..5 {
        s.get(1 + 2 * n, "/");
        s.reply(vec![respond_with(u64::from(1 + 2 * n), 2_000)]);
        let got = s.exchange(1 + 2 * n);
        assert_eq!((got.status(), got.reset), (200, Some(code::CANCEL)));
    }
    assert_eq!((s.gateway.budget.used(), server.used()), (0, 99_000));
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

#[test]
fn a_body_is_handed_to_the_handler_with_the_charge_that_holds_it() {
    // The stream's charge for the body goes to the handler with it, so its
    // bytes are not given back to the budget only to be taken again at once.
    let mut s = Session::open(H2Config::default());
    let budget = Budget::new(1 << 20);
    s.gateway.budget = budget.clone();
    s.post(1, "/", b"hello");
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert_eq!(got.body, b"hello");
    assert_eq!(s.script().handed, vec![(5, 5)]);
    assert_eq!(budget.used(), 0);
}

#[test]
fn resets_after_an_answer_of_the_carriers_own_and_for_a_handlers_fault_do_not_count() {
    let mut s = Session::open_with(
        H2Config {
            max_resets: 2,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[],
    );
    // The server's budget has 1,000 bytes. The connection's share of it has
    // room for more than any body here, so a body that does not fit is
    // refused for want of room, not as larger than the share.
    let pool = Budget::new(1_000);
    s.gateway.budget = pool.share(1 << 20);
    // A handler that asks for what its exchange does not allow: a second
    // head.
    for n in 0..5 {
        s.get(1 + 2 * n, "/");
        s.reply(vec![
            HttpOut::Head {
                stream: u64::from(1 + 2 * n),
                response: HttpResponse::new(200),
            },
            HttpOut::Head {
                stream: u64::from(1 + 2 * n),
                response: HttpResponse::new(200),
            },
        ]);
        s.expect_reset(1 + 2 * n, code::INTERNAL_ERROR);
    }
    // Requests whose bodies find no room in the server's budget. Each is
    // answered, and the reset after the answer only asks the client to send
    // no more of the request.
    for n in 5..10 {
        s.request(1 + 2 * n, &POST, false);
        s.send(&wire::data(1 + 2 * n, &[b'x'; 2_000], false));
        let got = s.exchange(1 + 2 * n);
        assert_eq!((got.status(), got.reset), (503, Some(code::NO_ERROR)));
    }
    // Requests whose bodies do not arrive. They are answered when their
    // time is up, which is found where a response that was not taken in
    // time is.
    for n in 10..15 {
        s.request(1 + 2 * n, &POST, false);
    }
    s.advance(30 * SECOND);
    for n in 10..15 {
        let got = s.exchange(1 + 2 * n);
        assert_eq!((got.status(), got.reset), (408, Some(code::NO_ERROR)));
    }
    s.expect_alive();
    // What is left to the client is what the limit says.
    for n in 15..17 {
        s.get(1 + 2 * n, "/");
        s.send(&wire::rst_stream(1 + 2 * n, code::CANCEL));
    }
    s.expect_alive();
    s.get(35, "/");
    s.send(&wire::rst_stream(35, code::CANCEL));
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "too many streams reset");
}

/// A header block of exactly `length` bytes: a request, and one more field
/// to make up the length.
fn block_of(s: &mut Session, length: usize) -> Vec<u8> {
    let mut block = s.block(&get_fields("/"));
    // The field takes six bytes more than its value.
    let value = vec![b'v'; length - block.len() - 6];
    block.extend(wire::literal(0x00, "x", &value));
    assert_eq!(block.len(), length);
    block
}

#[test]
fn a_header_block_has_a_limit_however_many_frames_it_comes_in() {
    let config = H2Config {
        max_header_block_size: 1_000,
        ..H2Config::default()
    };
    // In one frame: at the limit, and one byte over it.
    let mut s = Session::open(config.clone());
    let block = block_of(&mut s, 1_000);
    s.send(&wire::headers(1, &block, true));
    assert_eq!(s.exchange(1).status(), 200);
    let block = block_of(&mut s, 1_001);
    s.send(&wire::headers(3, &block, true));
    let (last, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(last, 1);
    assert_eq!(why, "header block too large");
    assert_eq!(s.script().requests.len(), 1);

    // In several frames: the same.
    let mut s = Session::open(config.clone());
    let block = block_of(&mut s, 1_000);
    s.send(&wire::headers_start(1, &block[..600], true));
    s.send(&wire::continuation(1, &block[600..900], false));
    s.send(&wire::continuation(1, &block[900..], true));
    assert_eq!(s.exchange(1).status(), 200);
    let block = block_of(&mut s, 1_001);
    s.send(&wire::headers_start(3, &block[..600], true));
    s.send(&wire::continuation(3, &block[600..900], false));
    assert!(s.events.is_empty());
    // The block is given up as soon as it is too large, not when it ends.
    s.send(&wire::continuation(3, &block[900..], false));
    let (_, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(why, "header block too large");

    // In a great many small frames: the same again.
    let mut s = Session::open(config);
    s.send(&wire::headers_start(1, &[0x82], true));
    let mut bytes = Vec::new();
    for _ in 0..999 {
        bytes.extend(wire::continuation(1, &[0x82], false));
    }
    s.send(&bytes);
    assert!(s.events.is_empty());
    s.send(&wire::continuation(1, &[0x82], false));
    s.expect_goaway(code::ENHANCE_YOUR_CALM);
}

#[test]
fn frames_with_nothing_in_them_are_counted() {
    let config = H2Config {
        max_empty_frames: 3,
        ..H2Config::default()
    };
    let why = "too many empty frames";

    // DATA frames without data.
    let mut s = Session::open(config.clone());
    s.request(1, &POST, false);
    for _ in 0..3 {
        s.send(&wire::data(1, &[], false));
    }
    assert!(s.events.is_empty());
    s.send(&wire::data(1, &[], false));
    assert_eq!(s.expect_goaway(code::ENHANCE_YOUR_CALM).1, why);

    // A frame with something in it starts the count again, and the frame
    // that ends a stream needs nothing in it.
    let mut s = Session::open(config.clone());
    s.request(1, &POST, false);
    for _ in 0..5 {
        for _ in 0..3 {
            s.send(&wire::data(1, &[], false));
        }
        s.send(&wire::data(1, b"x", false));
    }
    s.send(&wire::data(1, &[], true));
    assert_eq!(s.exchange(1).body, b"xxxxx");
    for n in 1..10 {
        s.request(1 + 2 * n, &POST, false);
        s.send(&wire::data(1 + 2 * n, &[], true));
        assert_eq!(s.exchange(1 + 2 * n).status(), 200);
    }

    // Padding is not something in a frame.
    let mut s = Session::open(config.clone());
    s.request(1, &POST, false);
    for _ in 0..3 {
        s.send(&wire::padded_data(1, &[], 200, false));
    }
    assert!(s.events.is_empty());
    s.send(&wire::padded_data(1, &[], 200, false));
    assert_eq!(s.expect_goaway(code::ENHANCE_YOUR_CALM).1, why);

    // The frames of a header block without any of the block.
    let mut s = Session::open(config.clone());
    let block = s.block(&get_fields("/"));
    s.send(&wire::headers_start(1, &[], true));
    s.send(&wire::continuation(1, &[], false));
    s.send(&wire::continuation(1, &[], false));
    assert!(s.events.is_empty());
    s.send(&wire::continuation(1, &block, true));
    assert_eq!(s.exchange(1).status(), 200);
    s.send(&wire::headers_start(3, &[], true));
    s.send(&wire::continuation(3, &[], false));
    s.send(&wire::continuation(3, &[], false));
    assert!(s.events.is_empty());
    s.send(&wire::continuation(3, &[], false));
    assert_eq!(s.expect_goaway(code::ENHANCE_YOUR_CALM).1, why);

    // The count is one for the connection, whatever the frames are.
    let mut s = Session::open(config);
    s.request(1, &POST, false);
    s.send(&wire::data(1, &[], false));
    s.send(&wire::data(1, &[], false));
    s.send(&wire::headers_start(3, &[], true));
    assert!(s.events.is_empty());
    s.send(&wire::continuation(3, &[], false));
    assert_eq!(s.expect_goaway(code::ENHANCE_YOUR_CALM).1, why);
}

/// Sends `count` copies of a frame that asks for an acknowledgement to a
/// server whose client reads nothing meanwhile, and then reads everything.
/// The connection holds twenty bytes that the client has not read.
fn unread(config: H2Config, frame: &[u8], count: usize) -> Session {
    let mut s = Session::open(config);
    s.client.set_window(20);
    for _ in 0..count {
        s.write(frame);
        s.drive();
    }
    s.client.set_window(64 * 1024);
    s.pump();
    s
}

#[test]
fn acknowledgements_that_the_client_leaves_unread_are_bounded() {
    let config = H2Config {
        max_queued_ping_acks: 4,
        max_queued_settings_acks: 4,
        ..H2Config::default()
    };
    let why = "too many acknowledgements left unread";

    // An acknowledgement of a PING is seventeen bytes. The connection
    // takes the first and three bytes of the second, and four more may
    // wait.
    let ping = wire::ping(*b"12345678");
    let mut s = unread(config.clone(), &ping, 5);
    for _ in 0..5 {
        assert_eq!(s.next(), Event::PingAck(*b"12345678"));
    }
    assert!(s.events.is_empty());
    s.expect_alive();
    let mut s = unread(config.clone(), &ping, 6);
    for _ in 0..6 {
        assert_eq!(s.next(), Event::PingAck(*b"12345678"));
    }
    assert_eq!(s.expect_goaway(code::ENHANCE_YOUR_CALM).1, why);

    // An acknowledgement of SETTINGS is nine bytes. The connection takes
    // two and two bytes of the third.
    let settings = wire::settings(&[]);
    let mut s = unread(config.clone(), &settings, 6);
    for _ in 0..6 {
        assert_eq!(s.next(), Event::SettingsAck);
    }
    assert!(s.events.is_empty());
    s.expect_alive();
    let mut s = unread(config.clone(), &settings, 7);
    for _ in 0..7 {
        assert_eq!(s.next(), Event::SettingsAck);
    }
    assert_eq!(s.expect_goaway(code::ENHANCE_YOUR_CALM).1, why);

    // A client that reads what it is sent may ask as often as it likes.
    let mut s = Session::open(config);
    for n in 0..1_000u32 {
        s.send(&wire::ping([n as u8; 8]));
        assert_eq!(s.next(), Event::PingAck([n as u8; 8]));
        s.send(&settings);
        assert_eq!(s.next(), Event::SettingsAck);
    }
    s.expect_alive();
}

#[test]
fn a_client_that_does_not_start_in_time_is_let_go() {
    // Not a byte from the client.
    let mut s = Session::start(H2Config::default(), Script::new(Answer::Echo));
    s.pump();
    assert!(matches!(s.next(), Event::Settings(_)));
    assert!(matches!(s.next(), Event::WindowUpdate { stream: 0, .. }));
    assert_eq!(s.next_timeout(), Some(s.now + 10 * SECOND));
    s.advance(10 * SECOND - 1);
    assert!(s.events.is_empty());
    assert!(!s.is_done());
    s.advance(1);
    let (last, why) = s.expect_goaway(code::SETTINGS_TIMEOUT);
    assert_eq!(last, 0);
    assert_eq!(why, "handshake timed out");

    // Part of the start, sent a while after the connection was made. What
    // counts is when the whole of it is there.
    let config = H2Config {
        handshake_timeout: 3 * SECOND,
        idle_timeout: 100 * SECOND,
        ..H2Config::default()
    };
    let mut started = PREFACE.to_vec();
    started.extend_from_slice(&wire::settings(&[])[..5]);
    for sent in [&PREFACE[..10], PREFACE, &started[..]] {
        let mut s = Session::start(config.clone(), Script::new(Answer::Echo));
        s.pump();
        s.advance(2 * SECOND);
        s.send(sent);
        s.events.clear();
        s.advance(SECOND - 1);
        assert!(s.events.is_empty());
        s.advance(1);
        s.expect_goaway(code::SETTINGS_TIMEOUT);
    }

    // With the client's SETTINGS the start is over, and what the carrier
    // waits for next is a request. It does not wait for its own SETTINGS
    // to be acknowledged.
    let mut s = Session::start(config, Script::new(Answer::Echo));
    s.pump();
    s.advance(2 * SECOND);
    s.send(PREFACE);
    s.send(&wire::settings(&[]));
    assert_eq!(s.next_timeout(), Some(s.now + 100 * SECOND));
    s.advance(50 * SECOND);
    s.events.clear();
    s.get(1, "/");
    assert_eq!(s.exchange(1).status(), 200);
}

#[test]
fn a_connection_with_nothing_open_is_shut_down_after_a_while() {
    let mut s = Session::open(H2Config::default());
    assert_eq!(s.advance_to_timeout(), 60 * SECOND);
    assert_eq!(s.expect_goaway(code::NO_ERROR), (0, String::new()));

    // The wait is for as long as nothing is open, and starts when the
    // last stream closes. A handler may take as long as it likes.
    let mut s = Session::open_held();
    s.advance(50 * SECOND);
    s.get(1, "/");
    s.get(3, "/");
    assert_eq!(s.next_timeout(), None);
    s.advance(500 * SECOND);
    s.reply(vec![respond(3)]);
    assert_eq!(s.exchange(3).status(), 200);
    s.advance(500 * SECOND);
    s.reply(vec![respond(1)]);
    assert_eq!(s.exchange(1).status(), 200);
    s.advance(60 * SECOND - 1);
    // A PING shows that the client is there, and is no reason to stay.
    s.expect_alive();
    assert!(s.events.is_empty());
    s.advance(1);
    assert_eq!(s.expect_goaway(code::NO_ERROR), (3, String::new()));
}

#[test]
fn a_request_that_stops_arriving_is_answered_408() {
    let mut s = Session::open(H2Config::default());
    s.request(1, &POST, false);
    s.send(&wire::data(1, b"some", false));
    s.advance(30 * SECOND - 1);
    assert!(s.events.is_empty());
    s.advance(1);
    let got = s.exchange(1);
    assert_eq!(got.status(), 408);
    assert_eq!(got.body, b"request timed out\n");
    assert!(got.ended);
    // The client is told to keep the rest.
    assert_eq!(got.reset, Some(code::NO_ERROR));
    assert!(s.script().requests.is_empty());
    s.send(&wire::data(1, b"the rest", true));
    assert!(s.events.is_empty());
    s.expect_alive();

    // Where no minimum rate is asked for, every piece of the body gives the
    // request its time again. A frame without any does not. With a rate a
    // piece buys only what it is worth: the tests of the rate show that.
    let mut z = Session::open(H2Config {
        min_rate: 0,
        ..H2Config::default()
    });
    z.request(3, &POST, false);
    for _ in 0..5 {
        z.advance(20 * SECOND);
        z.send(&wire::data(3, b"x", false));
    }
    assert!(z.events.is_empty());
    z.advance(20 * SECOND);
    z.send(&wire::data(3, &[], false));
    z.advance(10 * SECOND - 1);
    assert!(z.events.is_empty());
    z.advance(1);
    assert_eq!(z.exchange(3).status(), 408);
    assert!(z.script().requests.is_empty());

    // In time is in time.
    s.request(5, &POST, false);
    s.advance(30 * SECOND - 1);
    s.send(&wire::data(5, b"just", true));
    assert_eq!(s.exchange(5).body, b"just");
}

#[test]
fn a_response_the_client_leaves_no_room_for_is_given_up() {
    // The client allows no data on its streams, and does not change its
    // mind.
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    s.get(1, "/");
    s.reply(vec![
        HttpOut::Head {
            stream: 1,
            response: HttpResponse::new(200),
        },
        HttpOut::Data {
            stream: 1,
            data: Bytes::from_static(b"waiting"),
        },
    ]);
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert!(got.data_frames.is_empty());
    s.advance(30 * SECOND - 1);
    assert!(s.events.is_empty());
    s.advance(1);
    s.expect_reset(1, code::CANCEL);
    // The handler held the exchange, so it is told.
    assert_eq!(s.script().closed, [1]);
    s.expect_alive();

    // After a whole response the handler holds nothing.
    s.get(3, "/");
    s.reply(vec![respond(3)]);
    assert_eq!(s.exchange(3).status(), 200);
    s.advance(30 * SECOND);
    s.expect_reset(3, code::CANCEL);
    assert_eq!(s.script().closed, [1]);

    // Where no minimum rate is asked for, room, however little, gives the
    // response its time again. With a rate it does not: the tests of the
    // rate show that.
    let mut s = Session::open_with(
        H2Config {
            min_rate: 0,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 0)],
    );
    s.get(5, "/");
    s.reply(vec![respond(5)]);
    assert_eq!(s.exchange(5).status(), 200);
    for _ in 0..3 {
        s.advance(20 * SECOND);
        s.grant(5, 1);
    }
    let got = s.exchange(5);
    assert_eq!(got.body, b"don");
    assert_eq!(got.reset, None);
    s.advance(30 * SECOND - 1);
    assert!(s.events.is_empty());
    s.advance(1);
    s.expect_reset(5, code::CANCEL);

    // The same when it is the window of the connection that stays shut.
    let mut s = Session::open_with(
        H2Config::default(),
        Script::new(Answer::Hold),
        &[(setting::INITIAL_WINDOW_SIZE, 1 << 20)],
    );
    s.get(1, "/");
    s.reply(vec![HttpOut::Response {
        stream: 1,
        response: HttpResponse::new(200).body(vec![0u8; 100_000]),
    }]);
    assert_eq!(s.exchange(1).body.len(), 65_535);
    s.advance(30 * SECOND - 1);
    assert!(s.events.is_empty());
    s.advance(1);
    s.expect_reset(1, code::CANCEL);
    s.expect_alive();
}

#[test]
fn a_header_block_has_to_arrive_in_time() {
    let mut s = Session::open(H2Config::default());
    let block = s.block(&get_fields("/"));
    s.send(&wire::headers_start(1, &block[..5], true));
    // More of the block does not buy more time: sending it a byte at a
    // time is the very thing the limit is for.
    s.advance(20 * SECOND);
    s.send(&wire::continuation(1, &block[5..7], false));
    s.advance(10 * SECOND - 1);
    assert!(s.events.is_empty());
    s.advance(1);
    let (last, why) = s.expect_goaway(code::ENHANCE_YOUR_CALM);
    assert_eq!(last, 0);
    assert_eq!(why, "header block timed out");
    assert!(s.script().requests.is_empty());

    let mut s = Session::open(H2Config::default());
    let block = s.block(&get_fields("/"));
    s.send(&wire::headers_start(1, &block[..5], true));
    s.advance(30 * SECOND - 1);
    s.send(&wire::continuation(1, &block[5..], true));
    assert_eq!(s.exchange(1).status(), 200);
    s.advance(30 * SECOND);
    s.expect_alive();
}

#[test]
fn a_connection_that_takes_nothing_is_given_up() {
    let config = H2Config {
        write_timeout: 7 * SECOND,
        ..H2Config::default()
    };
    let gone = Some(CloseReason::Peer {
        code: 1,
        reason: Bytes::from_static(b"write timed out"),
    });

    let mut s = Session::open_with(config.clone(), Script::new(Answer::Hold), &[]);
    s.get(1, "/");
    s.get(3, "/");
    // The connection takes ten bytes of the response, and then no more.
    s.client.set_window(10);
    s.deliver(vec![respond(3)]);
    assert_eq!(s.next_timeout(), Some(s.now + 7 * SECOND));
    s.now += 7 * SECOND - 1;
    s.drive();
    assert!(!s.is_done());
    s.now += 1;
    s.drive();
    assert!(s.is_done());
    assert_eq!(s.next_timeout(), None);
    // The exchange that was still open is over, and the handler is told.
    assert_eq!(s.script().closed, [1]);
    s.read();
    assert!(!s.finished);
    assert_eq!(s.closed, gone);

    // Where no minimum rate is asked for, a connection that takes a little
    // now and then is kept, for as long as it does. With a rate it is not:
    // the tests of the rate show that.
    let config = H2Config {
        min_rate: 0,
        ..config
    };
    let mut s = Session::open_with(config, Script::new(Answer::Hold), &[]);
    s.get(1, "/");
    s.client.set_window(10);
    s.deliver(vec![respond(1)]);
    for _ in 0..5 {
        s.now += 6 * SECOND;
        assert_eq!(s.read_up_to(3), 3);
        s.drive();
        assert!(!s.is_done());
    }
    s.now += 7 * SECOND - 1;
    s.drive();
    assert!(!s.is_done());
    s.now += 1;
    s.drive();
    assert!(s.is_done());
    s.read();
    assert_eq!(s.closed, gone);
}

#[test]
fn a_client_that_does_not_read_is_not_read_from() {
    let mut s = Session::open_held();
    s.get(1, "/");
    // A response head of some 350,000 bytes, of which the connection takes
    // 65,536 while the client reads nothing.
    s.deliver(vec![HttpOut::Response {
        stream: 1,
        response: HttpResponse::new(200).header("x-large", vec![b'x'; 400_000]),
    }]);
    // The next request stays where it is.
    let block = s.block(&get_fields("/second"));
    s.write(&wire::headers(3, &block, true));
    s.drive();
    assert_eq!(s.script().requests.len(), 1);
    // When the client reads, it is read from again.
    s.pump();
    assert_eq!(s.script().requests.len(), 2);
    let got = s.exchange(1);
    assert_eq!(got.status(), 200);
    assert_eq!(got.header("x-large").map(str::len), Some(400_000));
    assert!(got.head_frames[0] > 16);
    assert!(s.events.is_empty());
}

#[test]
fn only_so_many_closed_streams_are_remembered() {
    let script = Script::with(|stream, _| vec![HttpOut::Reset { stream }]);
    let mut s = Session::open_with(H2Config::default(), script, &[]);
    for n in 0..300 {
        s.get(1 + 2 * n, "/");
        s.expect_reset(1 + 2 * n, code::INTERNAL_ERROR);
    }
    // The carrier closed these streams itself. The client may not have
    // known when it sent what arrives for them now, so that is dropped.
    s.send(&wire::data(599, b"late", false));
    s.send(&wire::data(89, b"late", false));
    assert!(s.events.is_empty());
    // That is remembered for the last 256 streams. One closed longer ago
    // is simply closed.
    s.send(&wire::data(87, b"late", false));
    s.expect_reset(87, code::STREAM_CLOSED);
    s.send(&wire::data(1, b"late", false));
    s.expect_reset(1, code::STREAM_CLOSED);
    s.expect_alive();
}

#[test]
fn late_trailers_on_an_evicted_server_reset_stream_reset_and_keep_hpack_in_sync() {
    let script = Script::with(|stream, _| {
        if stream <= 599 {
            vec![HttpOut::Reset { stream }]
        } else {
            vec![respond(stream)]
        }
    });
    let mut s = Session::open_with(H2Config::default(), script, &[]);
    for n in 0..300 {
        let id = 1 + 2 * n;
        s.get(id, "/");
        s.expect_reset(id, code::INTERNAL_ERROR);
    }
    // Literal header field with incremental indexing: inserts ("x-trl", "one")
    // at dynamic table index 62.
    let trailer = [0x40, 5, b'x', b'-', b't', b'r', b'l', 3, b'o', b'n', b'e'];
    s.send(&wire::headers(1, &trailer, true));
    s.expect_reset(1, code::STREAM_CLOSED);
    s.expect_alive();

    // Stream 601 references dynamic table index 62 (0x80 | 62 = 0xbe), proving
    // the evicted stream's trailer block was decoded before the reset.
    let mut block = s.block(&get_fields("/"));
    block.push(0xbe);
    s.send(&wire::headers(601, &block, true));
    assert_eq!(s.exchange(601).status(), 200);
    let (_, req) = s.script().requests.last().unwrap();
    assert_eq!(req.headers.get_str("x-trl"), Some("one"));
}

/// The fields of a POST of 50,000 bytes.
const POST_50K: [(&str, &str); 5] = [
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
    ("content-length", "50000"),
];

#[test]
fn bodies_past_the_memory_budget_are_refused_until_others_end() {
    // Eight connections, each with a request whose body is still arriving.
    // The budget they share has room for four of the parts: each the head
    // of a request and 40,000 bytes of its body.
    let budget = Budget::new(4 * 41_000);
    let mut sessions: Vec<Session> = (0..8).map(|_| Session::open_held()).collect();
    for (i, s) in sessions.iter_mut().enumerate() {
        s.gateway.budget = budget.clone();
        s.request(1, &POST_50K, false);
        s.upload(1, &[b'x'; 40_000], false);
        let got = s.exchange(1);
        if i < 4 {
            assert!(got.is_empty(), "{i}: {got:?}");
        } else {
            assert_eq!(got.status(), 503, "{i}: {got:?}");
        }
        s.expect_alive();
    }
    let part = budget.used() / 4;
    assert!((40_000..41_000).contains(&part), "{part} bytes for each");
    assert_eq!(budget.used(), 4 * part);
    assert!(sessions.iter().all(|s| s.script().requests.is_empty()));

    // A request that arrives whole is handed on at once, and holds nothing
    // between calls, however little room is left.
    sessions[4].post(3, "/", &[b'y'; 2000]);
    assert_eq!(sessions[4].script().requests.len(), 1);
    assert_eq!(budget.used(), 4 * part);

    // A body that is complete goes to the handler, and its part is free.
    sessions[0].upload(1, &[b'x'; 10_000], true);
    assert_eq!(sessions[0].script().requests.len(), 1);
    assert_eq!(budget.used(), 3 * part);
    // Connections that end give back what they held, and then the parts
    // that were refused fit.
    sessions.drain(..4).for_each(drop);
    assert_eq!(budget.used(), 0);
    for s in &mut sessions {
        s.request(5, &POST_50K, false);
        s.upload(5, &[b'x'; 40_000], false);
        assert!(s.exchange(5).is_empty());
    }
    assert_eq!(budget.used(), 4 * part);
    // So does a stream the client resets.
    sessions[0].send(&wire::rst_stream(5, code::CANCEL));
    assert_eq!(budget.used(), 3 * part);
}

#[test]
fn output_past_the_memory_budget_is_given_up_until_clients_take_it() {
    let budget = Budget::new(4 * 40_000 + 1000);
    // The clients allow no data on their streams.
    let mut sessions: Vec<Session> = (0..8)
        .map(|_| {
            let mut s = Session::open_with(
                H2Config::default(),
                Script::new(Answer::Hold),
                &[(setting::INITIAL_WINDOW_SIZE, 0)],
            );
            s.gateway.budget = budget.clone();
            s
        })
        .collect();
    let answer = |s: &mut Session, stream: u64| {
        s.get(stream as u32, "/");
        s.reply(vec![HttpOut::Response {
            stream,
            response: HttpResponse::new(200).body(vec![0u8; 40_000]),
        }]);
        s.exchange(stream as u32)
    };
    for (i, s) in sessions.iter_mut().enumerate() {
        let got = answer(s, 1);
        // The head goes out before the body waits.
        assert_eq!(got.status(), 200, "{i}: {got:?}");
        let reset = if i < 4 { None } else { Some(code::CANCEL) };
        assert_eq!(got.reset, reset, "{i}: {got:?}");
        s.expect_alive();
    }
    assert_eq!(budget.used(), 4 * 40_000);

    // A client that takes its response gives its part back.
    sessions[0].grant(1, 40_000);
    assert_eq!(sessions[0].exchange(1).body.len(), 40_000);
    assert_eq!(budget.used(), 3 * 40_000);
    // So do clients that leave.
    sessions.drain(..4).for_each(drop);
    assert_eq!(budget.used(), 0);
    for s in &mut sessions {
        let got = answer(s, 3);
        assert_eq!((got.status(), got.reset), (200, None), "{got:?}");
    }
    assert_eq!(budget.used(), 4 * 40_000);
}

/// Sends the head of a POST to `/` on `stream` with 50 fields of a
/// thousand bytes each, about 50 KB in all, in a HEADERS frame and
/// CONTINUATION frames, with no body yet.
fn large_head(s: &mut Session, stream: u32) {
    let names: Vec<String> = (0..50).map(|n| format!("x-pad-{n:02}")).collect();
    let pad = "p".repeat(1000);
    let mut fields: Vec<(&str, &str)> = POST.to_vec();
    fields.extend(names.iter().map(|name| (name.as_str(), &pad[..])));
    let block = s.block(&fields);
    let mut pieces = block.chunks(wire::MAX_FRAME);
    let mut bytes = wire::headers_start(stream, pieces.next().unwrap(), false);
    let mut rest = pieces.peekable();
    while let Some(piece) = rest.next() {
        bytes.extend(wire::continuation(stream, piece, rest.peek().is_none()));
    }
    s.send(&bytes);
}

#[test]
fn request_heads_kept_while_their_bodies_arrive_are_charged_to_the_memory_budget() {
    let budget = Budget::new(64 << 20);
    let mut s = Session::open_held();
    s.gateway.budget = budget.clone();
    for n in 0..128 {
        large_head(&mut s, 1 + 2 * n);
    }
    s.expect_alive();
    assert!(s.script().requests.is_empty());
    let used = budget.used();
    assert!(used >= 128 * 50_000, "{used} bytes charged for 128 heads");
    // What they held goes back when they end.
    for n in 0..128 {
        s.send(&wire::rst_stream(1 + 2 * n, code::CANCEL));
    }
    assert_eq!(budget.used(), 0);
}

#[test]
fn request_heads_past_the_memory_budget_are_refused() {
    // Room for about four of the heads.
    let budget = Budget::new(4 * 54_000);
    let mut s = Session::open_held();
    s.gateway.budget = budget.clone();
    let mut refused = 0;
    for n in 0..8 {
        large_head(&mut s, 1 + 2 * n);
        let got = s.exchange(1 + 2 * n);
        if !got.heads.is_empty() && got.status() == 503 {
            refused += 1;
        }
    }
    assert!(refused >= 4, "{refused} of 8 heads refused");
    assert!(budget.used() <= 4 * 54_000);
    s.expect_alive();
}

#[test]
fn a_request_head_of_many_small_fields_is_charged_as_head_bytes_counts_it() {
    let mut fields: Vec<(&str, &str)> = POST.to_vec();
    fields.extend(std::iter::repeat_n(("a", ""), 400));

    let send_many = |s: &mut Session, stream: u32, end: bool| {
        let block = s.block(&fields);
        let mut pieces = block.chunks(wire::MAX_FRAME);
        let first = pieces.next().unwrap();
        let mut rest = pieces.peekable();
        let mut bytes = if rest.peek().is_none() {
            wire::headers(stream, first, end)
        } else {
            wire::headers_start(stream, first, end)
        };
        while let Some(piece) = rest.next() {
            bytes.extend(wire::continuation(stream, piece, rest.peek().is_none()));
        }
        s.send(&bytes);
    };

    // Measure exact `HttpRequest::head_bytes()` produced by the carrier.
    let mut measure = Session::open_held();
    send_many(&mut measure, 1, true);
    let expected = measure.script().requests[0].1.head_bytes();
    assert!(
        expected >= 400 * std::mem::size_of::<(Bytes, Bytes)>(),
        "expected {expected} to count 400 field slots"
    );

    // A single held head is charged exactly `req.head_bytes()`.
    let solo_budget = Budget::new(64 << 20);
    let mut solo = Session::open_held();
    solo.gateway.budget = solo_budget.clone();
    send_many(&mut solo, 1, false);
    solo.expect_alive();
    assert_eq!(solo_budget.used(), expected);
    solo.send(&wire::rst_stream(1, code::CANCEL));
    assert_eq!(solo_budget.used(), 0);

    // At budget boundary `4 * expected + expected / 2`, 4 hold and 4 get 503.
    let limit = 4 * expected + expected / 2;
    let budget = Budget::new(limit);
    let mut sessions: Vec<Session> = (0..8).map(|_| Session::open_held()).collect();
    let mut held = 0;
    let mut refused = 0;
    for s in &mut sessions {
        s.gateway.budget = budget.clone();
        send_many(s, 1, false);
        let got = s.exchange(1);
        if got.is_empty() {
            held += 1;
        } else {
            assert_eq!(got.status(), 503, "{got:?}");
            refused += 1;
        }
        s.expect_alive();
    }
    assert_eq!((held, refused), (4, 4));
    assert_eq!(budget.used(), 4 * expected);
}
