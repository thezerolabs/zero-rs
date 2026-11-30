//! Hostile and awkward input: truncations, slow delivery and garbage. None
//! of it may panic, hang or leave the connection open for ever.

mod support;

use support::{Harness, Rng, SECOND, Tail, read_all};
use zero_rs_h1::H1Config;
use zr_gateway::{Carrier, Connection, StreamId};

/// Valid input, one connection's worth each.
const CORPUS: &[&[u8]] = &[
    b"GET /hello HTTP/1.1\r\nHost: example.com\r\nUser-Agent: test\r\nAccept: */*\r\n\r\n",
    b"POST /echo?a=1&b=2 HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\nContent-Length: 13\r\n\r\nHello, world!",
    b"POST /echo HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nMozilla\r\n11;ext=1\r\nDeveloper Network\r\n0\r\nExpires: never\r\n\r\n",
    b"POST /echo HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\nbody",
    b"HEAD /hello HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
    b"GET /stream HTTP/1.0\r\n\r\n",
    b"GET /stream HTTP/1.1\r\nHost: example.com\r\n\r\n",
    b"GET /tunnel HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nsome tunnel bytes",
    b"GET /hello HTTP/1.1\r\nHost: a\r\n\r\nPOST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhiGET /stream HTTP/1.1\r\nHost: a\r\n\r\n",
    b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n",
    b"GET http://example.com/hello?x=y HTTP/1.1\r\nHost: example.com\r\n\r\n",
    b"\r\n\r\nPOST /small HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n",
];

/// Writes without caring whether the connection still takes anything.
fn push(h: &mut Harness, data: &[u8]) {
    let _ = h.client.write(StreamId::SINGLE, data);
    h.drive();
}

/// Lets every deadline pass, ends the client's side, and checks that the
/// carrier has finished. Returns everything the client could still read.
fn wind_down(h: &mut Harness) -> Vec<u8> {
    let mut got = read_all(&mut h.client).0;
    h.advance(3600 * SECOND);
    got.extend(read_all(&mut h.client).0);
    let _ = h.client.finish(StreamId::SINGLE);
    h.drive();
    got.extend(read_all(&mut h.client).0);
    h.advance(3600 * SECOND);
    got.extend(read_all(&mut h.client).0);
    h.advance(3600 * SECOND);
    assert!(h.carrier.is_done(), "the carrier is still running");
    assert_eq!(h.carrier.next_timeout(), None);
    got
}

/// Sends input in the given pieces and returns everything that comes back,
/// with how the connection stood once the input was handled.
fn exchange(pieces: &[&[u8]]) -> (Vec<u8>, Tail, Vec<String>) {
    let mut h = Harness::new();
    let mut got = Vec::new();
    for piece in pieces {
        h.send(piece);
        got.extend(read_all(&mut h.client).0);
    }
    let (rest, tail) = h.recv_tail();
    got.extend(rest);
    let paths = h.paths();
    (got, tail, paths)
}

#[test]
fn every_truncation_of_valid_input_is_handled() {
    for input in CORPUS {
        for cut in 0..=input.len() {
            // The client goes quiet after the cut.
            let mut h = Harness::new();
            h.send(&input[..cut]);
            wind_down(&mut h);

            // The client ends its side right after the cut.
            let mut h = Harness::new();
            h.client.write_all(StreamId::SINGLE, &input[..cut]);
            h.client.finish(StreamId::SINGLE).unwrap();
            h.drive();
            let (got, tail) = read_all(&mut h.client);
            assert_eq!(
                tail,
                Tail::Finished,
                "cut {cut} of {:?}",
                String::from_utf8_lossy(input)
            );
            assert!(h.carrier.is_done());
            // Whatever was said is a whole number of well-formed responses.
            assert!(got.is_empty() || got.starts_with(b"HTTP/1.1 "));

            // The connection disappears right after the cut.
            let mut h = Harness::new();
            h.send(&input[..cut]);
            h.client.close(0, b"");
            h.drive();
            assert!(h.carrier.is_done());
        }
    }
}

#[test]
fn a_truncated_request_never_reaches_the_handler() {
    for input in &CORPUS[..5] {
        for cut in 0..input.len() {
            let mut h = Harness::new();
            h.send(&input[..cut]);
            assert!(
                h.script().requests.is_empty(),
                "cut {cut} of {:?}",
                String::from_utf8_lossy(input)
            );
            wind_down(&mut h);
            assert!(h.script().requests.is_empty());
        }
    }
}

#[test]
fn delivery_one_byte_at_a_time_gives_the_same_answers() {
    for input in CORPUS {
        let whole = exchange(&[input]);
        let bytes: Vec<&[u8]> = input.chunks(1).collect();
        let slow = exchange(&bytes);
        assert_eq!(
            String::from_utf8_lossy(&slow.0),
            String::from_utf8_lossy(&whole.0),
            "for {:?}",
            String::from_utf8_lossy(input)
        );
        assert_eq!((slow.1, &slow.2), (whole.1, &whole.2));
        assert!(!whole.0.is_empty());
    }
}

#[test]
fn delivery_in_two_pieces_gives_the_same_answers_wherever_the_split() {
    for input in CORPUS {
        let whole = exchange(&[input]);
        for cut in 1..input.len() {
            let split = exchange(&[&input[..cut], &input[cut..]]);
            assert!(
                split == whole,
                "split at {cut} of {:?}: {:?}",
                String::from_utf8_lossy(input),
                String::from_utf8_lossy(&split.0)
            );
        }
    }
}

#[test]
fn random_bytes_are_survived() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for round in 0..600 {
        let mut h = Harness::new();
        let len = rng.below(if round % 10 == 0 { 40_000 } else { 600 });
        let data: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let mut rest = &data[..];
        while !rest.is_empty() {
            let n = (1 + rng.below(700)).min(rest.len());
            push(&mut h, &rest[..n]);
            rest = &rest[n..];
            if rng.below(4) == 0 {
                read_all(&mut h.client);
            }
        }
        wind_down(&mut h);
        assert!(h.script().requests.len() <= 1);
    }
}

#[test]
fn bytes_that_look_like_http_are_survived() {
    const ALPHABET: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"/",
        b"/echo",
        b"/stream",
        b" HTTP/1.1",
        b" HTTP/1.0",
        b"\r\n",
        b"\r\n\r\n",
        b"\n",
        b"\r",
        b"Host: h",
        b"Host:",
        b"Content-Length: ",
        b"Transfer-Encoding: chunked",
        b"Transfer-Encoding: ",
        b"Connection: close",
        b"Expect: 100-continue",
        b"Upgrade: websocket",
        b"Connection: upgrade",
        b": ",
        b":",
        b" ",
        b"\t",
        b",",
        b";",
        b"=",
        b"0",
        b"1",
        b"5",
        b"a",
        b"f",
        b"ffffffffffffffff",
        b"18446744073709551616",
        b"chunked",
        b"\0",
        b"\xff",
        b"?",
        b"%",
        b"*",
        b"http://",
        b"x",
    ];
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for _ in 0..3000 {
        let mut h = Harness::new();
        let mut data = Vec::new();
        for _ in 0..rng.below(40) {
            data.extend_from_slice(ALPHABET[rng.below(ALPHABET.len())]);
        }
        let mut rest = &data[..];
        while !rest.is_empty() {
            let n = (1 + rng.below(64)).min(rest.len());
            push(&mut h, &rest[..n]);
            rest = &rest[n..];
        }
        wind_down(&mut h);
    }
}

#[test]
fn damaged_requests_are_survived() {
    const INTERESTING: &[u8] = b"\r\n :;,=\0\xff\t/0123456789abcdefx-";
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    for round in 0..6000 {
        let mut data = CORPUS[round % CORPUS.len()].to_vec();
        for _ in 0..1 + rng.below(4) {
            if data.is_empty() {
                break;
            }
            let at = rng.below(data.len());
            match rng.below(6) {
                0 => data[at] = rng.next() as u8,
                1 => data[at] = INTERESTING[rng.below(INTERESTING.len())],
                2 => data.insert(at, INTERESTING[rng.below(INTERESTING.len())]),
                3 => {
                    data.remove(at);
                }
                4 => {
                    let end = (at + 1 + rng.below(40)).min(data.len());
                    let piece = data[at..end].to_vec();
                    data.splice(at..at, piece);
                }
                _ => data.truncate(at),
            }
        }
        let mut h = Harness::new();
        let mut rest = &data[..];
        while !rest.is_empty() {
            let n = (1 + rng.below(48)).min(rest.len());
            push(&mut h, &rest[..n]);
            rest = &rest[n..];
        }
        let got = wind_down(&mut h);
        assert!(
            got.is_empty() || got.starts_with(b"HTTP/1.1 "),
            "{:?}",
            String::from_utf8_lossy(&got)
        );
    }
}

#[test]
fn garbage_in_a_chunked_body_is_survived() {
    const ALPHABET: &[&[u8]] = &[
        b"0",
        b"1",
        b"3",
        b"a",
        b"10",
        b"ff",
        b"\r\n",
        b"\r\n",
        b"\r",
        b"\n",
        b";",
        b"x=y",
        b" ",
        b"abc",
        b"0\r\n\r\n",
        b"Trailer: v\r\n",
        b"\0",
        b"\xff",
        b"g",
        b"ffffffffffffffffff",
    ];
    let mut rng = Rng(0x6c62_272e_07bb_0142);
    for round in 0..3000 {
        let mut h = Harness::new();
        let path = if round % 2 == 0 { "/echo" } else { "/small" };
        push(
            &mut h,
            format!("POST {path} HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n")
                .as_bytes(),
        );
        for _ in 0..rng.below(30) {
            push(&mut h, ALPHABET[rng.below(ALPHABET.len())]);
        }
        wind_down(&mut h);
    }
}

#[test]
fn a_head_that_never_ends_is_cut_off_at_the_limit() {
    for filler in [&b"a"[..], b"a ", b"a: b\r\n", b"\r", b"a\n"] {
        let config = H1Config {
            max_head_bytes: 1024,
            ..H1Config::default()
        };
        let mut h = Harness::with(config);
        let mut sent = 0;
        while !h.carrier.is_done() {
            let _ = h.client.write(StreamId::SINGLE, filler);
            h.drive();
            sent += filler.len();
            assert!(
                sent <= 1024 + filler.len(),
                "nothing stopped {:?}",
                String::from_utf8_lossy(filler)
            );
        }
        let (got, tail) = read_all(&mut h.client);
        assert!(got.starts_with(b"HTTP/1.1 4") || got.starts_with(b"HTTP/1.1 501"));
        assert_eq!(tail, Tail::Finished);
        assert!(h.script().requests.is_empty());
    }
}

#[test]
fn a_chunk_size_line_or_trailer_section_that_never_ends_is_cut_off() {
    for filler in [&b"0"[..], b";ext", b" "] {
        let mut h = Harness::new();
        h.send("POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n1");
        let mut sent = 0;
        while !h.carrier.is_done() {
            let _ = h.client.write(StreamId::SINGLE, filler);
            h.drive();
            sent += filler.len();
            assert!(
                sent <= 2048,
                "nothing stopped {:?}",
                String::from_utf8_lossy(filler)
            );
        }
        assert!(read_all(&mut h.client).0.starts_with(b"HTTP/1.1 400 "));
    }

    let config = H1Config {
        max_head_bytes: 1024,
        ..H1Config::default()
    };
    let mut h = Harness::with(config);
    h.send("POST /echo HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n");
    let mut sent = 0;
    while !h.carrier.is_done() {
        let _ = h
            .client
            .write(StreamId::SINGLE, b"X-Trailer: more and more\r\n");
        h.drive();
        sent += 26;
        assert!(sent <= 1024 + 26, "nothing stopped the trailers");
    }
    assert!(read_all(&mut h.client).0.starts_with(b"HTTP/1.1 431 "));
    assert!(h.script().requests.is_empty());
}
