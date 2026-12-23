//! `fuzz_h1_diff`: the server's reading of HTTP/1.1 requests held to a
//! second reader, written from the RFCs ([`crate::reference::http1`]).
//!
//! The input is a byte of flags and then what a client sends on a
//! connection before it closes its side. The flags say whether the bytes
//! arrive in pieces, and whether the carrier's limits are the server's or
//! small ones read from the input. The bytes go to an `H1Carrier` behind a
//! handler that records the requests it is given and answers each with an
//! empty 200, and to the reader with the same limits. The two must agree on
//! the requests read, in order, each with its method, authority, path,
//! query, field lines and body, and on whether a request was refused. The
//! server must also read the bytes the same whole and in pieces.
//!
//! The disagreements found that lie in the server are named in [`OPEN`] and
//! [`OPEN_SPLIT`]; an input that meets one is compared up to it.

use std::sync::{Arc, Mutex};

use zr_core::Nanos;
use zr_gateway::{Dispatch, Outbound, StreamId};
use zr_h1::{H1Carrier, H1Config};
use zr_http::{HttpHandler, HttpOut, HttpRequest, HttpResponse};

use crate::edge::{Bounds, Edge, Setup};
use crate::input::{Input, Script, split};
use crate::reference::http1::{self, AllowedRequest, AllowingReading, End, Limits, Request};
use crate::reference::{self, Open};
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input: the server
/// reads the bytes twice when they come in pieces, and three times when
/// the pieces must be joined again ([`OPEN_SPLIT`]).
const ALLOCATIONS: Linear = Linear {
    base: 60_000,
    per_unit: 240,
};

/// The server takes requests the reader refuses, and RFC 9112 or RFC 9110
/// has it refuse.
const OPEN: &[Open] = &[];

/// The server reads the same bytes differently whole and in pieces, where
/// it must read them the same however they arrive.
const OPEN_SPLIT: &[Open] = &[];

/// What one connection may cost, for each byte of input.
const BOUNDS: Bounds = Bounds {
    drives: Linear {
        base: 400,
        per_unit: 8,
    },
    sent: Linear {
        base: 16_384,
        per_unit: 512,
    },
};

/// The longest method the server takes, and the longest chunk-size line
/// and the most digits of a chunk size, as `protocols/h1` documents them.
const MAX_METHOD: usize = 32;
const MAX_CHUNK_LINE: usize = 1024;
const MAX_CHUNK_DIGITS: usize = 16;

/// Runs one input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| compare(&mut Input::new(data), data.len() as u64));
    ALLOCATIONS.check("h1 diff allocations", allocations, data.len() as u64);
}

fn compare(input: &mut Input<'_>, units: u64) {
    compare_with(input, units, OPEN, OPEN_SPLIT);
}

fn compare_with(
    input: &mut Input<'_>,
    units: u64,
    open: &'static [Open],
    open_split: &'static [Open],
) {
    let flags = input.byte();
    let pattern = if flags & 1 != 0 { input.u64() } else { 0 };
    let config = if flags & 2 != 0 {
        H1Config {
            max_head_bytes: 16 + usize::from(input.u16() % 2048),
            max_headers: 1 + usize::from(input.byte() % 16),
            ..H1Config::default()
        }
    } else {
        H1Config::default()
    };
    let bytes = input.rest();
    let shown = String::from_utf8_lossy(bytes);
    let expected = http1::read_allowing(bytes, &limits(&config), |reason| {
        reference::open("fuzz_h1_diff", open, reason).is_some()
    });
    let (requests, refused) = server(&[bytes], config.clone(), units);
    if pattern != 0 {
        // How the bytes arrive is the network's business, not the client's.
        let pieces = split(bytes, pattern);
        let in_pieces = server(&pieces, config.clone(), units);
        if in_pieces != (requests.clone(), refused) {
            let rejoined = joined(bytes, &pieces, &expected, open);
            let split_open = open_split
                .first()
                .and_then(|entry| reference::open("fuzz_h1_diff", open_split, entry.reason));
            let known = rejoined.len() < pieces.len()
                && server(&rejoined, config, units) == (requests.clone(), refused)
                && split_open.is_some();
            assert!(
                known,
                "the server reads {shown:?} differently whole and in pieces: {:?} and {in_pieces:?}",
                (&requests, refused)
            );
        }
    }
    compare_readings(&shown, &requests, refused, &expected);
}

/// Compares the server's accepted requests and refusal flag against
/// [`AllowingReading`], skipping allow-listed slots while still checking every
/// subsequent pipelined request.
fn compare_readings(shown: &str, requests: &[Request], refused: bool, expected: &AllowingReading) {
    let mut server_idx = 0usize;
    for slot in &expected.requests {
        match slot {
            AllowedRequest::Allowed(reason) => {
                if server_idx < requests.len() {
                    server_idx += 1;
                    continue;
                }
                if refused {
                    // Server rejected the allow-listed request and closed cleanly.
                    return;
                }
                panic!(
                    "the server neither took nor refused the allow-listed request ({reason}) in \
                     {shown:?}"
                );
            }
            AllowedRequest::Accepted(want) => {
                let got = requests.get(server_idx).unwrap_or_else(|| {
                    panic!(
                        "the server stopped before request {server_idx} in {shown:?}: got \
                         {requests:?}, expected {expected:?}"
                    )
                });
                assert_eq!(
                    got, want,
                    "the server and the reader read different request {server_idx} from {shown:?}, \
                     which the reader ends with {:?}",
                    expected.end
                );
                server_idx += 1;
            }
        }
    }
    assert_eq!(
        server_idx,
        requests.len(),
        "the server read extra requests from {shown:?}: {requests:?} vs {expected:?}"
    );
    let reader_refused = matches!(expected.end, End::Refused(_));
    assert_eq!(
        refused,
        reader_refused,
        "the server {} what the reader {} in {shown:?} ({:?})",
        if refused { "refused" } else { "took" },
        if reader_refused { "refuses" } else { "takes" },
        expected.end
    );
}

/// The limits the reader holds a request to, the server's under `config`.
fn limits(config: &H1Config) -> Limits {
    Limits {
        max_head: config.max_head_bytes,
        max_fields: config.max_headers,
        max_method: MAX_METHOD,
        max_chunk_line: MAX_CHUNK_LINE,
        max_chunk_digits: MAX_CHUNK_DIGITS,
        max_trailer_bytes: config.max_head_bytes,
        max_trailers: config.max_headers,
    }
}

/// `pieces` of `bytes`, with each empty line before a request that they
/// split between its CR and LF ([`OPEN_SPLIT`]) put back together.
///
/// The `reading` of the bytes says where such lines start, as far as it
/// read. Past the start of a request it refused for a finding in [`OPEN`],
/// which the server takes and reads on from, it cannot say where the
/// server's next request starts, so every CR split from its LF there is
/// put back together.
fn joined<'a>(
    bytes: &'a [u8],
    pieces: &[&[u8]],
    reading: &AllowingReading,
    open: &[Open],
) -> Vec<&'a [u8]> {
    let unread = match reading.end {
        End::Refused(reason) if open.iter().any(|entry| entry.reason == reason) => {
            reading.stopped_at
        }
        _ => bytes.len(),
    };
    let splits_an_empty_line = |end: usize| {
        end > 0
            && bytes[end - 1] == b'\r'
            && bytes.get(end) == Some(&b'\n')
            && (reading.empty_lines.contains(&(end - 1)) || end > unread)
    };
    let mut joined = Vec::with_capacity(pieces.len());
    let (mut start, mut end) = (0, 0);
    for piece in pieces {
        end += piece.len();
        if !splits_an_empty_line(end) {
            joined.push(&bytes[start..end]);
            start = end;
        }
    }
    joined
}

/// The requests the server read from `pieces`, sent one after another, and
/// whether it refused one.
fn server(pieces: &[&[u8]], config: H1Config, units: u64) -> (Vec<Request>, bool) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let carrier = H1Carrier::new(Recorder(Arc::clone(&seen)), config);
    let mut edge = Edge::new(
        "h1 diff",
        Box::new(carrier),
        &Setup::standard(),
        false,
        BOUNDS,
        units,
    );
    edge.keep_received();
    edge.start();
    let s = StreamId::SINGLE;
    for piece in pieces {
        edge.send(s, piece);
    }
    edge.fin(s);
    let received = edge.finish();
    let requests = std::mem::take(&mut *seen.lock().unwrap_or_else(|e| e.into_inner()));
    (requests, refused(&received))
}

/// Whether what the server sent holds a response of its own to a request it
/// refused: one with a status of 400 or more. The handler's answers are 200
/// with no body, so every line that starts with the version is a status
/// line.
fn refused(received: &[u8]) -> bool {
    received.split(|&b| b == b'\n').any(|line| {
        line.strip_prefix(b"HTTP/1.1 ")
            .is_some_and(|status| matches!(status.first(), Some(b'4' | b'5')))
    })
}

/// A handler that records what it is given: each head as the carrier asks
/// for its body's limit, and the body once the request is whole.
struct Recorder(Arc<Mutex<Vec<Request>>>);

impl Recorder {
    fn requests(&self) -> std::sync::MutexGuard<'_, Vec<Request>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// What the reader would read for `request`, without its body.
fn as_read(request: &HttpRequest) -> Request {
    Request {
        method: request.method.to_vec(),
        authority: request.authority.to_vec(),
        path: request.path.to_vec(),
        query: request.query.to_vec(),
        fields: request
            .headers
            .iter()
            .map(|(name, value)| (name.to_vec(), value.to_vec()))
            .collect(),
        body: None,
    }
}

impl HttpHandler for Recorder {
    fn body_limit(&self, _stream: u64, head: &HttpRequest) -> usize {
        self.requests().push(as_read(head));
        usize::MAX
    }

    fn request(
        &mut self,
        stream: u64,
        request: HttpRequest,
        _gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        let mut requests = self.requests();
        let last = requests
            .last_mut()
            .expect("the carrier asks for the body's limit before it hands a request over");
        assert_eq!(
            *last,
            as_read(&request),
            "the request handed over is not the head the carrier asked about"
        );
        last.body = Some(request.body.to_vec());
        out.push(HttpOut::Response {
            stream,
            response: HttpResponse::new(200),
        });
    }

    fn tunnel_data(&mut self, _: u64, _: &[u8], _: &mut dyn Dispatch, _: &mut Vec<HttpOut>) {
        unreachable!("the recorder opens no tunnel");
    }

    fn stream_closed(&mut self, _: u64, _: &mut dyn Dispatch) {}

    fn outbound(&mut self, _: Outbound, _: &mut dyn Dispatch, _: &mut Vec<HttpOut>) {}

    fn tick(&mut self, _: Nanos, _: &mut dyn Dispatch, _: &mut Vec<HttpOut>) {}

    fn next_timeout(&self) -> Option<Nanos> {
        None
    }
}

/// The seeds: requests right and wrong, each whole and in pieces.
pub fn seeds() -> Vec<Vec<u8>> {
    let texts: [&[u8]; 20] = [
        b"GET / HTTP/1.1\r\nHost: example.org\r\n\r\n",
        b"\r\nGET /a/b?c=d&e HTTP/1.1\r\nHost: example.org:8080\r\nAccept: */*\r\n\r\n",
        b"POST /c/open HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello",
        b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n4;a=b\r\nWiki\r\n0\r\nT: v\r\n\r\n",
        b"GET http://[::1]:80/x?y HTTP/1.1\r\nHost: other\r\n\r\n",
        b"OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET / HTTP/1.0\r\n\r\nGET / HTTP/1.0\r\n\r\n",
        b"GET /1 HTTP/1.1\nHost: h\n\nGET /2 HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n",
        b"PUT /x HTTP/1.1\r\nHost: h\r\nContent-Length: 2, 2\r\nExpect: 100-continue\r\n\r\nab",
        b"GET / HTTP/1.1\r\nHost: h\r\n X: folded\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nHost: h\r\n\r\n",
        b"GET /%41b%2f HTTP/1.1\r\nHost: h\r\nX-Empty:\r\nX-Tab:\tv\t\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n10000000000000000\r\n",
        b"HEAD / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
        // The open findings.
        b"GET / HTTP/1.1\r\nHost: h%din\r\n\r\n",
        b"GET /% HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET http://a:b:c/ HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET /?} HTTP/1.1\r\nHost: h\r\n\r\n",
    ];
    let mut seeds = Vec::new();
    for text in texts {
        seeds.push(Script::new().byte(0).raw(text).build());
        seeds.push(
            Script::new()
                .byte(1)
                .u64(0x0103_0007_0201_0503)
                .raw(text)
                .build(),
        );
    }
    seeds.push(Script::new().byte(2).u16(24).byte(1).raw(texts[1]).build());
    // An empty line split between its CR and LF, at the start, and after a
    // request the server takes for an open finding.
    seeds.push(Script::new().byte(1).u64(1).raw(b"\r\n").build());
    seeds.push(
        Script::new()
            .byte(1)
            .u64(1)
            .raw(b"\r\nPOS /;. HTTP/1.1\r\nHost: ht:TranE-ncodig: \n\n\r\n")
            .build(),
    );
    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_is_told_from_an_answer() {
        assert!(!refused(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n"));
        assert!(!refused(
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n"
        ));
        assert!(refused(
            b"HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\nno\n"
        ));
        assert!(refused(b"HTTP/1.1 505 HTTP Version Not Supported\r\n\r\n"));
    }

    /// All former open HTTP/1.1 findings are resolved: `OPEN` and `OPEN_SPLIT`
    /// are empty, the server refuses every former malformed request, and split
    /// empty lines match whole reads.
    #[test]
    fn the_open_findings_are_resolved() {
        assert!(OPEN.is_empty(), "OPEN must be empty: {OPEN:?}");
        assert!(
            OPEN_SPLIT.is_empty(),
            "OPEN_SPLIT must be empty: {OPEN_SPLIT:?}"
        );
        let config = H1Config::default();
        let former: [(&[u8], &str); 4] = [
            (
                b"GET / HTTP/1.1\r\nHost: h%din\r\n\r\n",
                "the host is not uri-host with an optional port",
            ),
            (
                b"GET /% HTTP/1.1\r\nHost: h\r\n\r\n",
                "the path of an origin-form target is not an absolute path",
            ),
            (
                b"GET /?} HTTP/1.1\r\nHost: h\r\n\r\n",
                "the query of the target is not a query",
            ),
            (
                b"GET http://a:b:c/ HTTP/1.1\r\nHost: h\r\n\r\n",
                "the authority of the target is not valid",
            ),
        ];
        for (text, reason) in former {
            let reading = http1::read(text, &limits(&config));
            assert_eq!(reading.end, End::Refused(reason));
            let (requests, refused) = server(&[text], config.clone(), text.len() as u64);
            assert_eq!(
                (requests.len(), refused),
                (0, true),
                "the server must refuse {:?}",
                String::from_utf8_lossy(text)
            );
        }
        let text: &[u8] = b"\r\n";
        let reading = http1::read(text, &limits(&config));
        assert_eq!(reading.end, End::Clean);
        assert_eq!(reading.empty_lines, [0]);
        assert_eq!(server(&[text], config.clone(), 2), (Vec::new(), false));
        let pieces: [&[u8]; 2] = [b"\r", b"\n"];
        assert_eq!(server(&pieces, config.clone(), 2), (Vec::new(), false));
        let after: &[u8] = b"\r\nPOS /;. HTTP/1.1\r\nHost: ht:TranE-ncodig: \n\n\r\n";
        let data = Script::new().byte(1).u64(1).raw(after).build();
        compare(&mut Input::new(&data), data.len() as u64);
        let split_trailing: [&[u8]; 3] = [b"\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n", b"\r", b"\n"];
        assert_eq!(
            server(&split_trailing, config.clone(), 31),
            server(&[b"\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\n\r\n"], config, 31)
        );
    }

    #[test]
    #[should_panic]
    fn regression_after_an_allow_listed_host_still_fails() {
        static SYNTHETIC_OPEN: &[Open] = &[Open {
            reason: "the host is not uri-host with an optional port",
            rule: "synthetic",
            at: "synthetic",
        }];
        let config = H1Config::default();
        let allow = |reason: &'static str| {
            reference::open("fuzz_h1_diff", SYNTHETIC_OPEN, reason).is_some()
        };
        let first_req = Request {
            method: b"GET".to_vec(),
            authority: b"h%din".to_vec(),
            path: b"/".to_vec(),
            query: Vec::new(),
            fields: vec![
                (b"host".to_vec(), b"h%din".to_vec()),
                (b"content-length".to_vec(), b"3".to_vec()),
            ],
            body: Some(b"abc".to_vec()),
        };
        let second_req = Request {
            method: b"GET".to_vec(),
            authority: b"h".to_vec(),
            path: b"/ok".to_vec(),
            query: Vec::new(),
            fields: vec![(b"host".to_vec(), b"h".to_vec())],
            body: Some(Vec::new()),
        };
        // Allow-listed request alone passes.
        let alone = b"GET / HTTP/1.1\r\nHost: h%din\r\nContent-Length: 3\r\n\r\nabc";
        let expected_alone = http1::read_allowing(alone, &limits(&config), allow);
        compare_readings(
            "alone",
            std::slice::from_ref(&first_req),
            false,
            &expected_alone,
        );
        // Allow-listed request followed by a matching pipelined request passes.
        let pipe =
            b"GET / HTTP/1.1\r\nHost: h%din\r\nContent-Length: 3\r\n\r\nabcGET /ok HTTP/1.1\r\nHost: h\r\n\r\n";
        let expected_pipe = http1::read_allowing(pipe, &limits(&config), allow);
        assert_eq!(expected_pipe.requests.len(), 2);
        compare_readings(
            "pipe-ok",
            &[first_req.clone(), second_req.clone()],
            false,
            &expected_pipe,
        );
        // Planted disagreement on the request *after* the allow-listed one must panic.
        let mut wrong_second = second_req;
        wrong_second.path = b"/wrong".to_vec();
        compare_readings(
            "pipe-bad",
            &[first_req, wrong_second],
            false,
            &expected_pipe,
        );
    }
}
