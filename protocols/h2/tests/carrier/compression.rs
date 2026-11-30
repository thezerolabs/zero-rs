//! Header compression across the streams of a connection (RFC 7541). Every
//! block counts, whatever becomes of the request it carries.

use zero_rs_h2::H2Config;
use zr_http::{HttpOut, HttpResponse};

use crate::script::{Answer, Script};
use crate::session::{Session, get_fields};
use crate::vectors;
use crate::wire::{self, PREFACE, code, setting};

/// A request made of nothing but references: to `GET`, `http` and `/` in
/// the static table, and to entry `authority` for the authority.
fn by_reference(authority: u8) -> Vec<u8> {
    vec![0x82, 0x86, 0x84, 0x80 | authority]
}

#[test]
fn the_examples_of_the_rfc_arrive_as_the_requests_they_are() {
    // Three requests on one connection, each compressed against the ones
    // before it: plain in C.3, Huffman coded in C.4.
    for section in ["C.3", "C.4"] {
        let mut s = Session::open(H2Config::default());
        for index in 0..3 {
            let stream = 1 + 2 * index as u32;
            s.send(&wire::headers(
                stream,
                &vectors::block(section, index),
                true,
            ));
            assert_eq!(s.exchange(stream).status(), 200, "{section}.{}", index + 1);
            let request = s.script().request(u64::from(stream));
            for (name, value) in vectors::fields(section, index) {
                let got = match name {
                    ":method" => &request.method[..],
                    ":scheme" => &request.scheme[..],
                    ":path" => &request.path[..],
                    ":authority" => &request.authority[..],
                    other => request.headers.get_str(other).unwrap().as_bytes(),
                };
                assert_eq!(got, value.as_bytes(), "{name} in {section}.{}", index + 1);
            }
        }
    }
}

#[test]
fn the_block_of_a_refused_stream_still_counts() {
    let mut s = Session::open_with(
        H2Config {
            max_concurrent_streams: 1,
            ..H2Config::default()
        },
        Script::new(Answer::Hold),
        &[],
    );
    s.get(1, "/");
    // This block puts an authority in the table.
    s.send(&wire::headers(3, &vectors::block("C.3", 0), true));
    s.expect_reset(3, code::REFUSED_STREAM);
    s.reply(vec![HttpOut::Response {
        stream: 1,
        response: HttpResponse::new(204),
    }]);
    assert_eq!(s.exchange(1).status(), 204);
    // And this one refers to it.
    s.send(&wire::headers(5, &vectors::block("C.3", 1), true));
    let request = s.script().request(5);
    assert_eq!(&request.authority[..], b"www.example.com");
    assert_eq!(request.headers.get_str("cache-control"), Some("no-cache"));
}

#[test]
fn the_block_of_a_malformed_request_still_counts() {
    let mut s = Session::open(H2Config::default());
    let mut block = vectors::block("C.3", 0);
    block.extend(wire::literal(0x40, "connection", b"close"));
    s.send(&wire::headers(1, &block, true));
    s.expect_reset(1, code::PROTOCOL_ERROR);
    assert!(s.script().requests.is_empty());

    // The table now has `connection` at 62 and the authority at 63.
    s.send(&wire::headers(3, &by_reference(63), true));
    assert_eq!(s.exchange(3).status(), 200);
    assert_eq!(&s.script().request(3).authority[..], b"www.example.com");
    let mut block = by_reference(63);
    block.push(0x80 | 62);
    s.send(&wire::headers(5, &block, true));
    s.expect_reset(5, code::PROTOCOL_ERROR);
    assert_eq!(s.script().requests.len(), 1);
}

#[test]
fn the_block_of_a_header_list_that_is_too_large_still_counts() {
    let mut s = Session::open(H2Config {
        max_header_list_size: 200,
        ..H2Config::default()
    });
    // The fields of the example count for 180, and the one added here for
    // 139 more.
    let mut block = vectors::block("C.3", 0);
    block.extend(wire::literal(0x40, "x-large", &[b'x'; 100]));
    s.send(&wire::headers(1, &block, true));
    assert_eq!(s.exchange(1).status(), 431);
    assert!(s.script().requests.is_empty());

    // Both fields are in the table, the one beyond the limit too.
    s.send(&wire::headers(3, &by_reference(63), true));
    assert_eq!(s.exchange(3).status(), 200);
    assert_eq!(&s.script().request(3).authority[..], b"www.example.com");
    let mut block = by_reference(63);
    block.push(0x80 | 62);
    s.send(&wire::headers(5, &block, true));
    assert_eq!(s.exchange(5).status(), 431);
    assert_eq!(s.script().requests.len(), 1);
}

#[test]
fn the_block_of_trailers_still_counts() {
    let mut s = Session::open(H2Config::default());
    s.request(
        1,
        &[
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/"),
        ],
        false,
    );
    s.send(&wire::data(1, b"body", false));
    let trailers = wire::literal(0x40, ":authority", b"from.the.trailers");
    s.send(&wire::headers(1, &trailers, true));
    // A pseudo-header field has no place in trailers.
    s.expect_reset(1, code::PROTOCOL_ERROR);
    s.send(&wire::headers(3, &by_reference(62), true));
    assert_eq!(s.exchange(3).status(), 200);
    assert_eq!(&s.script().request(3).authority[..], b"from.the.trailers");
}

#[test]
fn a_dynamic_table_larger_than_was_announced_is_an_error() {
    // Nothing is announced by default, so the table is the protocol's
    // 4,096 bytes.
    let mut s = Session::open(H2Config::default());
    assert_eq!(s.wire.theirs.get(&setting::HEADER_TABLE_SIZE), None);
    let mut block = wire::table_size_update(4_097);
    block.extend(s.block(&get_fields("/")));
    s.send(&wire::headers(1, &block, true));
    let (_, why) = s.expect_goaway(code::COMPRESSION_ERROR);
    assert_eq!(why, "header block could not be decoded");
    assert!(s.script().requests.is_empty());

    // Anything up to that is the client's to choose, as often as it likes
    // at the start of a block.
    let mut s = Session::open(H2Config::default());
    let mut block = wire::table_size_update(0);
    block.extend(wire::table_size_update(4_096));
    block.extend(s.block(&get_fields("/")));
    s.send(&wire::headers(1, &block, true));
    assert_eq!(s.exchange(1).status(), 200);
    // But only at the start.
    let mut block = s.block(&get_fields("/"));
    block.extend(wire::table_size_update(0));
    s.send(&wire::headers(3, &block, true));
    s.expect_goaway(code::COMPRESSION_ERROR);
}

#[test]
fn a_larger_dynamic_table_may_be_used_once_it_is_acknowledged() {
    let config = H2Config {
        header_table_size: 8_192,
        ..H2Config::default()
    };
    // Three fields of 1,935 bytes each, by the table's count: more than
    // the protocol's table holds, and less than the one announced.
    let mut fill = Vec::new();
    for name in ["x-a", "x-b", "x-c"] {
        fill.extend(wire::literal(0x40, name, &[name.as_bytes()[2]; 1_900]));
    }

    let mut s = Session::open(config.clone());
    assert_eq!(s.wire.theirs[&setting::HEADER_TABLE_SIZE], 8_192);
    let mut block = wire::table_size_update(8_192);
    block.extend(s.block(&get_fields("/")));
    block.extend_from_slice(&fill);
    s.send(&wire::headers(1, &block, true));
    assert_eq!(s.exchange(1).status(), 200);
    // The oldest of the three is still there to be referred to.
    let mut block = s.block(&get_fields("/"));
    block.push(0x80 | 64);
    s.send(&wire::headers(3, &block, true));
    assert_eq!(s.exchange(3).status(), 200);
    let request = s.script().request(3);
    assert_eq!(request.headers.get_str("x-a").map(str::len), Some(1_900));
    assert_eq!(request.headers.len(), 1);

    // Until the client has acknowledged the announcement it has not taken
    // it up, and the old limit holds.
    let mut s = Session::start(config, Script::new(Answer::Echo));
    s.write(PREFACE);
    s.settings(&[]);
    s.events.clear();
    let mut block = wire::table_size_update(8_192);
    block.extend(s.block(&get_fields("/")));
    block.extend_from_slice(&fill);
    s.send(&wire::headers(1, &block, true));
    s.expect_goaway(code::COMPRESSION_ERROR);

    // Without the larger table the first of the three would have been
    // pushed out by the third.
    let mut s = Session::open(H2Config::default());
    let mut block = s.block(&get_fields("/"));
    block.extend_from_slice(&fill);
    s.send(&wire::headers(1, &block, true));
    assert_eq!(s.exchange(1).status(), 200);
    let mut block = s.block(&get_fields("/"));
    block.push(0x80 | 64);
    s.send(&wire::headers(3, &block, true));
    s.expect_goaway(code::COMPRESSION_ERROR);
}

#[test]
fn a_smaller_dynamic_table_has_to_be_taken_up() {
    let config = H2Config {
        header_table_size: 0,
        ..H2Config::default()
    };
    // The client of these tests does as it must: its next block begins by
    // taking up the smaller table.
    let mut s = Session::open(config.clone());
    assert_eq!(s.wire.theirs[&setting::HEADER_TABLE_SIZE], 0);
    let block = s.block(&get_fields("/"));
    assert_eq!(block[0], 0x20);
    s.send(&wire::headers(1, &block, true));
    assert_eq!(s.exchange(1).status(), 200);
    s.get(3, "/");
    assert_eq!(s.exchange(3).status(), 200);

    // One that goes on as before is not understood.
    let mut s = Session::open(config.clone());
    s.send(&wire::headers(1, &vectors::block("C.3", 0), true));
    let (_, why) = s.expect_goaway(code::COMPRESSION_ERROR);
    assert_eq!(why, "header block could not be decoded");

    // A table of no size holds nothing that could be referred to.
    let mut s = Session::open(config);
    let mut block = wire::table_size_update(0);
    block.extend(vectors::block("C.3", 0));
    s.send(&wire::headers(1, &block, true));
    assert_eq!(s.exchange(1).status(), 200);
    assert_eq!(&s.script().request(1).authority[..], b"www.example.com");
    s.send(&wire::headers(3, &vectors::block("C.3", 1), true));
    s.expect_goaway(code::COMPRESSION_ERROR);
}
