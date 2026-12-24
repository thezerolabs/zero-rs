//! `fuzz_jmap`: JMAP requests and the application's answers.
//!
//! A request goes to a `JmapBinding` with the server's settings, or for
//! some inputs limits small enough to be reached, and the exchange runs to
//! its end with the application's answers read from the input: objects
//! built from the input, answers from the binding's own tests, values
//! nested without end, or any reply at all. The request is most often a
//! POST to the API endpoint whose body is a Request object written from the
//! input: method calls whose arguments refer to the results of earlier
//! calls along paths with stars, escapes and indexes, references that are
//! broken, values nested deeper than allowed, `createdIds`, members twice.
//! Or the body is JSON-like text made of tokens, the request of the
//! binding's tests with damage done to it, or any bytes; and sometimes the
//! request is for another method or path.
//!
//! What comes back must be what JMAP allows. For the API endpoint that is
//! a Response object with one method response for each call, in order and
//! with its id, an echo answered with its own arguments, and the
//! `createdIds` sent; or one of JMAP's request-level problems, with no call
//! made: `notJSON` for a request that does not say it is JSON, and 425 for
//! one that arrived as early data. Every other request has its caller
//! judged by the gateway's checks, by its token alone, before its body is
//! read, and one they refuse gets what the refusal calls for, with no call
//! made. The gateway must be handed only commands and queries that the
//! request asked for, in order, each for the account its arguments name. A
//! GET of the Session has the gateway's checks judge the caller once, by
//! the query for the Session alone or, where the server asks the
//! application, on the query's way there, and is answered as they or the
//! reply say; an upload stores its body as one blob and a download loads
//! the blob its URL names, each answered as the reply says; a GET of the
//! event source it can read subscribes to the topic of each account of the
//! settings, which for most inputs name two, with the request's
//! credential, and the id of an event written for where each subscription
//! has got to, sent back as a client that reconnects sends it, resumes
//! each just there; where the settings name none, the caller is judged
//! once by the query for the Session; one it cannot read is answered 400
//! and any other method 405; and nothing else asks the gateway for
//! anything.
//! The response can be no larger than what the request and the answers
//! hold and what the request's budget lets its references copy (D470),
//! and the allocations stay within a bound that grows with all of these.

use std::io::Write as _;

use bytes::Bytes;
use serde_json::Value;
use zr_core::{BlobRef, Lsn, Position, Refusal, RefusalCode};
use zr_gateway::{ConnInfo, Kind, Message, Reply};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, MAX_EVENT_ID, Step, Version};
use zr_jmap::{
    API_PATH, Account, DOWNLOAD_PATH, EVENT_SOURCE_PATH, JmapBinding, JmapConfig, REQUEST_NAME,
    SESSION_PATH, SESSION_QUERY, UPLOAD_PATH, WELL_KNOWN_PATH,
};

use crate::input::{Input, Script};
use crate::values;
use crate::web;
use crate::work::{self, Linear, counted};

/// The allocations one exchange may make, for each byte the binding was
/// given or may copy.
const ALLOCATIONS: Linear = Linear {
    base: 20_000,
    per_unit: 4,
};

/// The time one exchange may take, in nanoseconds, for each byte of the
/// request and the answers built from the input, beyond the time limit for
/// the input's own length: three bytes can ask for an answer nested 65,535
/// deep, which the binding reads and may write back whole. It is allowed for
/// what the binding was given, not for the response it wrote, whose length
/// is the binding's to get wrong and which [`run`] holds to what was given.
/// Ten times the most measured, 170 ns, rounded up.
const TIME_BUILT: Linear = Linear {
    base: 0,
    per_unit: 2_000,
};

/// The request of the binding's own tests, with a bit of everything:
/// queries and a command, result references with and without a star, a
/// call the binding answers itself, text beyond ASCII, escapes, and
/// `createdIds`.
const SAMPLE: &str = r##"{
  "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
  "methodCalls": [
    ["Email/query", {"accountId": "A1", "filter": {"inMailbox": "inbox"}, "limit": 10}, "t0"],
    ["Email/get", {
      "accountId": "A1",
      "#ids": {"resultOf": "t0", "name": "Email/query", "path": "/ids"},
      "properties": ["threadId"]
    }, "t1"],
    ["Thread/get", {
      "accountId": "A1",
      "#ids": {"resultOf": "t1", "name": "Email/get", "path": "/list/*/threadId"}
    }, "t2"],
    ["Core/echo", {"text": "café \"quoted\" \\ \n", "numbers": [0, -1.5e3, 12345678901234567890]}, "t3"],
    ["Email/set", {"accountId": "A1", "update": {"msg1": {"keywords/$seen": true}}}, "t4"]
  ],
  "createdIds": {"k1": "id1"}
}"##;

/// The application's answers to the calls of [`SAMPLE`], in order.
const SAMPLE_ANSWERS: [&str; 4] = [
    r#"{"accountId":"A1","ids":["msg1","msg2"]}"#,
    r#"{"accountId":"A1","list":[{"id":"msg1","threadId":"trd1"},{"id":"msg2","threadId":"trd2"}],"notFound":[]}"#,
    r#"{"accountId":"A1","list":[{"id":"trd1","emailIds":["msg1"]},{"id":"trd2","emailIds":["msg2"]}]}"#,
    r#"{"accountId":"A1","updated":{"msg1":null}}"#,
];

/// Pieces of JSON-like text, from the binding's own tests.
const PIECES: [&str; 40] = [
    "{",
    "}",
    "[",
    "]",
    "[[",
    "]]",
    ",",
    ":",
    " ",
    "\n",
    "\"using\"",
    "\"methodCalls\"",
    "\"createdIds\"",
    "\"urn:ietf:params:jmap:core\"",
    "\"urn:ietf:params:jmap:mail\"",
    "\"Core/echo\"",
    "\"Foo/get\"",
    "\"Foo/set\"",
    "\"accountId\"",
    "\"A1\"",
    "\"#ids\"",
    "\"ids\"",
    "\"resultOf\"",
    "\"name\"",
    "\"path\"",
    "\"c1\"",
    "\"/ids/*\"",
    "\"/list/0\"",
    "\"\"",
    "null",
    "true",
    "0",
    "-1.5e3",
    "1e999",
    "\"\\n\"",
    "\"\\ud800\"",
    "\"\\u0041\"",
    "{}",
    "[]",
    "\"",
];

/// What damage puts into a request, from the binding's own tests.
const SPLINTERS: [&[u8]; 16] = [
    b"{",
    b"}",
    b"[",
    b"]",
    b"\"",
    b",",
    b":",
    b"#",
    b"\\",
    b"*",
    b"/",
    b"~",
    b"null",
    b"\"accountId\"",
    b"\xff",
    b"\x00",
];

/// What an application might answer, from the binding's own tests.
const BODIES: [&str; 14] = [
    "{}",
    r#"{"accountId":"A1","ids":["a","b","c"],"list":[{"id":"a","threadId":"t"},{"id":"b"}]}"#,
    r#"{"list":[[1,[2]],[],{"ids":[3]}],"ids":[[["deep"]]],"total":2}"#,
    r#" { "type" : "stateMismatch" } "#,
    r#"{"type":5}"#,
    "[]",
    "null",
    "\"text\"",
    "12",
    "",
    "{\"cut\":",
    "plain words",
    "{\"a\":1}{\"b\":2}",
    "{\"\":{\"\":[{\"\":0}]},\"a/b\":{\"m~n\":[\"*\"]},\"*\":[1,2]}",
];

/// Method names: the one the binding answers itself, queries and commands
/// of an application, and names that are neither.
const NAMES: [&str; 15] = [
    "Core/echo",
    "Core/echo",
    "Foo/get",
    "Foo/set",
    "Bar/query",
    "Email/query",
    "Email/get",
    "Thread/get",
    "Email/set",
    "Mailbox/changes",
    "Email/queryChanges",
    "error",
    "Core/echo/x",
    "",
    "*",
];

/// Member names of arguments: plain ones, and ones that need care in a
/// JSON Pointer.
const MEMBERS: [&str; 10] = [
    "accountId",
    "ids",
    "list",
    "a",
    "b",
    "0",
    "",
    "*",
    "a/b",
    "m~n",
];

/// The tokens of a path: the member names as a JSON Pointer writes them,
/// and tokens for arrays.
const TOKENS: [&str; 16] = [
    "accountId",
    "ids",
    "list",
    "a",
    "b",
    "0",
    "",
    "*",
    "a~1b",
    "m~0n",
    "*",
    "*",
    "1",
    "2",
    "-",
    "01",
];

/// Paths that are not JSON Pointers, or barely.
const ODD_PATHS: [&str; 6] = ["ids", "a/b", "/~", "/a~2", " /ids", "#/ids"];

/// Numbers, and things that are almost numbers.
const NUMBERS: [&str; 16] = [
    "0",
    "-1.5e3",
    "12345678901234567890",
    "1e999",
    "-0",
    "0.5",
    "1E+2",
    "9007199254740993",
    "-9223372036854775809",
    "10",
    "-",
    "01",
    "1.",
    "2e",
    "NaN",
    "0x10",
];

/// Strings.
const STRINGS: [&str; 8] = ["A1", "A2", "x", "", "a/b", "*", "café", "c0"];

/// The accounts the settings name for most inputs, with their names.
const ACCOUNTS: [(&str, &str); 2] = [("A1", "ada"), ("A2", "the team")];

/// The position the application's replies carry.
const POSITION: Position = Position {
    partition: 2,
    lsn: Lsn(41),
};

/// Runs one input.
pub fn run(data: &[u8]) {
    let mut input = Input::new(data);
    let config = config(&mut input);
    let budget = config.max_size_request;
    let max_calls = config.max_calls_in_request;
    let max_upload = usize::try_from(config.max_size_upload).unwrap_or(usize::MAX);
    let topics: Vec<String> = config
        .accounts
        .keys()
        .map(|account| config.account_topic(account))
        .collect();
    let binding = JmapBinding::new(config);
    let request = http_request(&mut input);
    let sent = request.clone();
    let (outcome, allocations) = counted(|| exchange(&binding, request, &mut input, max_calls));
    let given = sent.body.len() + outcome.replied;
    work::allow(TIME_BUILT.at(given as u64));
    ALLOCATIONS.check(
        "jmap allocations",
        allocations,
        (data.len() + given + budget) as u64,
    );
    check(&sent, &outcome, max_calls, budget, max_upload, &topics);
    // The response is what the request and the answers hold, what the
    // references may copy, a comma for each item they copy, and a little
    // for each response; anything more is copying that nothing pays for.
    let most = 4096 + 2 * budget + 8 * given + 1024 * (max_calls + 1);
    assert!(
        outcome.response.body.len() <= most,
        "a response of {} bytes, over {most}, for {given} given",
        outcome.response.body.len()
    );
}

/// The binding's settings: the server's with the two [`ACCOUNTS`], or for
/// some inputs with none; and for some inputs small limits.
fn config(input: &mut Input<'_>) -> JmapConfig {
    let mut config = web::jmap_config(false);
    let how = input.byte();
    if how & 1 != 0 {
        config.max_size_request = 64 + usize::from(input.u16() % 4096);
        config.max_calls_in_request = 1 + usize::from(input.byte() % 8);
        config.max_depth = usize::from(input.byte() % 16);
    }
    if how & 2 == 0 {
        for (account, name) in ACCOUNTS {
            let account_details = Account {
                name: name.to_string(),
                is_personal: true,
                ..Account::default()
            };
            config.accounts.insert(account.to_string(), account_details);
        }
    }
    config
}

/// A request: mostly a POST of JSON to the API endpoint, sometimes another
/// method or path, with or without a content type and a credential.
fn http_request(input: &mut Input<'_>) -> HttpRequest {
    let how = input.byte();
    let mut request = HttpRequest::new(Version::H2, "POST", API_PATH);
    match how % 16 {
        0..=11 => {}
        12 => request.method = Bytes::from(web::method(input)),
        13 => {
            let method: &'static [u8] = if how & 0x10 == 0 { b"GET" } else { b"HEAD" };
            request.method = Bytes::from_static(method);
            request.path = Bytes::from_static(SESSION_PATH.as_bytes());
        }
        14 => {
            request.method = Bytes::from(web::method(input));
            request.path = Bytes::from_static(WELL_KNOWN_PATH.as_bytes());
        }
        _ => {
            request.method = Bytes::from(web::method(input));
            let target = web::target(input);
            let (path, query) = match target.iter().position(|&b| b == b'?') {
                Some(at) => (&target[..at], &target[at + 1..]),
                None => (&target[..], &[][..]),
            };
            request.path = Bytes::copy_from_slice(path);
            request.query = Bytes::copy_from_slice(query);
        }
    }
    match (how >> 4) % 4 {
        0 | 1 => request.headers.push("content-type", "application/json"),
        2 => {}
        _ => {
            let (name, value) = web::field(input);
            request
                .headers
                .push(name.to_ascii_lowercase(), Bytes::from(value));
        }
    }
    if how & 0x40 != 0 {
        let mut value = b"Bearer ".to_vec();
        value.extend_from_slice(input.piece());
        request.headers.push("authorization", value);
    }
    request.early = how & 0x80 != 0;
    request.body = Bytes::from(body(input));
    request
}

/// The body of a request: any bytes, JSON-like tokens, the request of the
/// binding's tests with damage done to it, or a Request object written from
/// the input.
fn body(input: &mut Input<'_>) -> Vec<u8> {
    let mode = input.byte();
    match mode % 8 {
        0 => input.piece().to_vec(),
        1 => {
            let mut out = Vec::new();
            // Often the start of something that could be a request.
            if mode & 0x08 != 0 {
                out.extend_from_slice(br#"{"using":[],"methodCalls":[["#);
            }
            for _ in 0..input.byte() % 64 {
                match input.byte() {
                    b @ 0..=239 => out.extend_from_slice(PIECES[usize::from(b) % 40].as_bytes()),
                    _ => out.push(input.byte()),
                }
            }
            out
        }
        2 => damaged(input, mode & 0x08 != 0),
        _ => request_object(input),
    }
}

/// [`SAMPLE`], on one line if `compact`, with one to four things done to
/// it.
fn damaged(input: &mut Input<'_>, compact: bool) -> Vec<u8> {
    let mut body = if compact {
        squeezed(SAMPLE)
    } else {
        SAMPLE.as_bytes().to_vec()
    };
    for _ in 0..1 + input.byte() % 4 {
        if body.is_empty() {
            break;
        }
        let at = input.below(body.len());
        let len = usize::from(input.byte() % 12).min(body.len() - at);
        match input.byte() % 6 {
            // A byte becomes another.
            0 => body[at] = input.byte(),
            // A piece goes missing.
            1 => {
                body.drain(at..at + len);
            }
            // A piece appears twice.
            2 => {
                let piece = body[at..at + len].to_vec();
                body.splice(at..at, piece);
            }
            // Something that matters to JSON lands in the middle.
            3 | 4 => {
                let splinter = SPLINTERS[usize::from(input.byte() % 16)];
                body.splice(at..at, splinter.iter().copied());
            }
            // The end is lost.
            _ => body.truncate(at),
        }
    }
    body
}

/// JSON text without the space between its tokens.
fn squeezed(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let (mut quoted, mut escaped) = (false, false);
    for &b in text.as_bytes() {
        if quoted {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                quoted = false;
            }
        } else if b == b'"' {
            quoted = true;
        } else if b.is_ascii_whitespace() {
            continue;
        }
        out.push(b);
    }
    out
}

/// Writes `text` as a JSON string.
fn quote(out: &mut Vec<u8>, text: &[u8]) {
    out.push(b'"');
    for c in String::from_utf8_lossy(text).chars() {
        match c {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    out.push(b'"');
}

/// One of `list`, or for some inputs any text.
fn one_of(input: &mut Input<'_>, list: &[&str]) -> Vec<u8> {
    let b = usize::from(input.byte());
    match list.get(b % (list.len() + 1)) {
        Some(s) => s.as_bytes().to_vec(),
        None => input.piece().to_vec(),
    }
}

/// Writes a JSON value: a literal, a number or almost one, a string, an
/// array or an object if `depth` allows, arrays or objects nested as deep
/// as the input says, a piece of JSON-like text, or any bytes.
fn value(input: &mut Input<'_>, out: &mut Vec<u8>, depth: u8) {
    let b = input.byte();
    match b % 16 {
        0 => out.extend_from_slice(b"null"),
        1 => out.extend_from_slice(b"true"),
        2 => out.extend_from_slice(b"false"),
        3 => out.extend_from_slice(NUMBERS[usize::from(b >> 4)].as_bytes()),
        4 | 5 => quote(out, &one_of(input, &STRINGS)),
        6 | 7 if depth > 0 => {
            out.push(b'[');
            for i in 0..input.byte() % 5 {
                if i > 0 {
                    out.push(b',');
                }
                value(input, out, depth - 1);
            }
            out.push(b']');
        }
        8 | 9 if depth > 0 => object(input, out, depth - 1),
        10 => nested(input, out, b),
        11 => out.extend_from_slice(PIECES[usize::from(input.byte()) % 40].as_bytes()),
        12 => out.extend_from_slice(input.piece()),
        _ => quote(out, input.piece()),
    }
}

/// Writes an object of up to five members.
fn object(input: &mut Input<'_>, out: &mut Vec<u8>, depth: u8) {
    out.push(b'{');
    for i in 0..input.byte() % 6 {
        if i > 0 {
            out.push(b',');
        }
        quote(out, &one_of(input, &MEMBERS));
        out.push(b':');
        value(input, out, depth);
    }
    out.push(b'}');
}

/// Writes arrays, or objects, nested as deep as the input says, closed or
/// left open.
fn nested(input: &mut Input<'_>, out: &mut Vec<u8>, how: u8) {
    let depth = if how & 0x10 == 0 {
        usize::from(input.byte())
    } else {
        usize::from(input.u16())
    };
    let (open, close): (&[u8], &[u8]) = if how & 0x20 == 0 {
        (b"[", b"]")
    } else {
        (b"{\"a\":", b"}")
    };
    for _ in 0..depth {
        out.extend_from_slice(open);
    }
    out.extend_from_slice(b"1");
    if how & 0x40 == 0 {
        for _ in 0..depth {
            out.extend_from_slice(close);
        }
    }
}

/// Writes a Request object: `using`, `methodCalls` and perhaps
/// `createdIds`, a member that is not one of these, or a member twice.
fn request_object(input: &mut Input<'_>) -> Vec<u8> {
    let f = input.byte();
    let mut out = b"{".to_vec();
    let mut first = true;
    let mut member = |out: &mut Vec<u8>, name: &[u8]| {
        if !std::mem::take(&mut first) {
            out.push(b',');
        }
        quote(out, name);
        out.push(b':');
    };
    if f & 0x80 == 0 {
        member(&mut out, b"using");
        out.push(b'[');
        for i in 0..(f >> 1) % 4 {
            if i > 0 {
                out.push(b',');
            }
            match input.byte() % 8 {
                0 | 2 => quote(&mut out, b"urn:ietf:params:jmap:core"),
                1 | 3 => quote(&mut out, b"urn:ietf:params:jmap:mail"),
                4 => quote(&mut out, b"urn:ietf:params:jmap:contacts"),
                5 => quote(&mut out, b""),
                6 => value(input, &mut out, 0),
                _ => quote(&mut out, input.piece()),
            }
        }
        out.push(b']');
    }
    if f & 0x01 == 0 {
        member(&mut out, b"methodCalls");
        out.push(b'[');
        let mut earlier = Vec::new();
        for index in 0..input.byte() % 20 {
            if index > 0 {
                out.push(b',');
            }
            invocation(input, &mut out, &mut earlier, index);
        }
        out.push(b']');
    }
    if f & 0x08 != 0 {
        member(&mut out, b"createdIds");
        if f & 0x10 == 0 {
            out.extend_from_slice(br#"{"k1":"id1"}"#);
        } else {
            value(input, &mut out, 2);
        }
    }
    if f & 0x20 != 0 {
        member(&mut out, b"unknown");
        value(input, &mut out, 2);
    }
    if f & 0x40 != 0 {
        member(&mut out, b"using");
        out.extend_from_slice(b"[]");
    }
    out.push(b'}');
    out
}

/// Writes a method call, `[name, arguments, id]`, or now and then something
/// that is not one.
fn invocation(
    input: &mut Input<'_>,
    out: &mut Vec<u8>,
    earlier: &mut Vec<(Vec<u8>, Vec<u8>)>,
    index: u8,
) {
    let g = input.byte();
    if g % 16 == 15 {
        value(input, out, 2);
        return;
    }
    let name = if g >> 4 == 15 {
        input.piece().to_vec()
    } else {
        NAMES[usize::from(g % 16)].as_bytes().to_vec()
    };
    let id = match (input.byte() % 16, earlier.last()) {
        // The id of the call before.
        (14, Some((_, id))) => id.clone(),
        (15, _) => input.piece().to_vec(),
        _ => format!("c{index}").into_bytes(),
    };
    out.push(b'[');
    quote(out, &name);
    out.push(b',');
    arguments(input, out, earlier, name == b"Core/echo");
    out.push(b',');
    quote(out, &id);
    out.push(b']');
    earlier.push((name, id));
}

/// Writes the arguments of a call: mostly an object with an account and
/// members that are references to the calls before, sometimes broken ones,
/// or plain values.
fn arguments(input: &mut Input<'_>, out: &mut Vec<u8>, earlier: &[(Vec<u8>, Vec<u8>)], echo: bool) {
    let f = input.byte();
    if f % 16 == 15 {
        value(input, out, 2);
        return;
    }
    out.push(b'{');
    let mut first = true;
    let mut member = |out: &mut Vec<u8>, name: &[u8]| {
        if !std::mem::take(&mut first) {
            out.push(b',');
        }
        quote(out, name);
        out.push(b':');
    };
    if !echo && f & 0x10 == 0 {
        member(out, b"accountId");
        match input.byte() % 8 {
            0..=4 => out.extend_from_slice(b"\"A1\""),
            5 => out.extend_from_slice(b"\"A2\""),
            _ => value(input, out, 0),
        }
    }
    for _ in 0..f % 8 {
        let kind = input.byte();
        let name = one_of(input, &MEMBERS);
        let mut hashed = b"#".to_vec();
        hashed.extend_from_slice(&name);
        match kind % 8 {
            // A reference, mostly a sound one, and now and then the same
            // argument given plainly too.
            0..=3 => {
                member(out, &hashed);
                reference(input, out, earlier);
                if kind & 0x80 != 0 {
                    member(out, &name);
                    value(input, out, 1);
                }
            }
            // Something under a reference's name that is no reference.
            4 => {
                member(out, &hashed);
                value(input, out, 1);
            }
            _ => {
                member(out, &name);
                value(input, out, 3);
            }
        }
    }
    out.push(b'}');
}

/// Writes a result reference to one of the calls before, or to none, with
/// a path; or, now and then, one that lacks a member.
fn reference(input: &mut Input<'_>, out: &mut Vec<u8>, earlier: &[(Vec<u8>, Vec<u8>)]) {
    let r = input.byte();
    let (name, id) = match earlier.len() {
        0 => (&b"Foo/get"[..], &b"c9"[..]),
        n => {
            let (name, id) = &earlier[usize::from(input.byte()) % n];
            (name.as_slice(), id.as_slice())
        }
    };
    let name = match r % 16 {
        0 => &b"error"[..],
        1 => &b"Foo/get"[..],
        _ => name,
    };
    let id = if r & 0x10 == 0 { id } else { &b"c9"[..] };
    out.extend_from_slice(b"{\"resultOf\":");
    quote(out, id);
    if r & 0x20 == 0 {
        out.extend_from_slice(b",\"name\":");
        quote(out, name);
    }
    if r & 0x40 == 0 {
        out.extend_from_slice(b",\"path\":");
        quote(out, &path(input));
    }
    out.push(b'}');
}

/// A path: a JSON Pointer of up to six tokens, mostly, or one that is not.
fn path(input: &mut Input<'_>) -> Vec<u8> {
    let b = input.byte();
    match b % 16 {
        15 => input.piece().to_vec(),
        14 => ODD_PATHS[usize::from(b >> 4) % ODD_PATHS.len()]
            .as_bytes()
            .to_vec(),
        n => {
            let mut path = Vec::new();
            for _ in 0..n % 7 {
                path.push(b'/');
                path.extend_from_slice(TOKENS[usize::from(input.byte() % 16)].as_bytes());
            }
            path
        }
    }
}

/// How an exchange ended: the response, the messages the gateway was
/// handed, in order, the blobs it was asked to store and to load, each with
/// the credential presented, the message its checks judged with what they
/// said, the last reply it gave, and the bytes of the answers it gave.
struct Outcome {
    response: HttpResponse,
    messages: Vec<Message>,
    stored: Vec<(Bytes, Bytes)>,
    loaded: Vec<(BlobRef, Bytes)>,
    judged: Option<(Message, Result<(), Refusal>)>,
    last: Option<Reply>,
    replied: usize,
    trip: Option<Trip>,
}

/// The id of an event of an event source, written for where its
/// subscriptions had got to, and where a request for the event source that
/// sent the id back resumed each, if it opened the stream again.
struct Trip {
    at: Vec<Option<Position>>,
    id: Vec<u8>,
    resumed: Option<Vec<Option<Position>>>,
}

impl Outcome {
    /// Whether the gateway was asked for nothing, not even a judgement.
    fn asked_nothing(&self) -> bool {
        self.messages.is_empty()
            && self.stored.is_empty()
            && self.loaded.is_empty()
            && self.judged.is_none()
    }
}

/// Runs an exchange to its end, with the application's answers read from
/// `input`.
fn exchange(
    binding: &JmapBinding,
    request: HttpRequest,
    input: &mut Input<'_>,
    max_calls: usize,
) -> Outcome {
    let mut outcome = Outcome {
        response: HttpResponse::new(0),
        messages: Vec::new(),
        stored: Vec::new(),
        loaded: Vec::new(),
        judged: None,
        last: None,
        replied: 0,
        trip: None,
    };
    let conn = ConnInfo::memory(1);
    // The head first, with none of the body, as the HTTP layer shows it.
    let head = HttpRequest {
        body: Bytes::new(),
        ..request.clone()
    };
    match binding.head(&head, &conn) {
        Ok(None) => {}
        Err(response) => {
            outcome.response = response;
            return outcome;
        }
        Ok(Some(message)) => {
            let verdict = judge(input, &message);
            let refusal = verdict.clone().err();
            outcome.judged = Some((message, verdict));
            if let Some(refusal) = refusal {
                outcome.response = binding
                    .refused(&head, &refusal)
                    .expect("the binding answers a refusal at the head itself");
                return outcome;
            }
        }
    }
    let mut step = binding.start(request, &conn);
    loop {
        let (reply, state) = match step {
            Step::Respond(response) => {
                outcome.response = response;
                return outcome;
            }
            Step::Submit { message, state } => {
                assert!(
                    outcome.messages.len() < max_calls,
                    "more calls made than a request may hold"
                );
                let reply = reply(input, &message);
                outcome.messages.push(message);
                (reply, state)
            }
            Step::Judge { message, state } => {
                assert!(
                    outcome.asked_nothing(),
                    "a request is judged once, before anything else is asked"
                );
                let verdict = judge(input, &message);
                let reply = match &verdict {
                    Ok(()) => Reply::Signalled,
                    Err(refusal) => Reply::Refused(refusal.clone()),
                };
                outcome.judged = Some((message, verdict));
                (reply, state)
            }
            Step::StoreBlob {
                data,
                credential,
                state,
            } => {
                // An upload's caller is judged at its head, before this.
                assert!(
                    outcome.messages.is_empty()
                        && outcome.stored.is_empty()
                        && outcome.loaded.is_empty(),
                    "a request stores one blob at most"
                );
                outcome.stored.push((data, credential));
                (blob_reply(input, true), state)
            }
            Step::LoadBlob {
                blob,
                credential,
                state,
            } => {
                assert!(outcome.asked_nothing(), "a request loads one blob at most");
                outcome.loaded.push((blob, credential));
                (blob_reply(input, false), state)
            }
            Step::Events { messages, stream } => {
                assert!(
                    outcome.messages.is_empty()
                        && outcome.stored.is_empty()
                        && outcome.loaded.is_empty(),
                    "an event source subscribes before anything else, once its caller is judged"
                );
                // Where each subscription has got to, as the input says,
                // written as the id of an event and sent back as a client
                // that reconnects sends it.
                if !messages.is_empty()
                    && let Some(filter) = &stream.filter
                {
                    let at: Vec<Option<Position>> =
                        messages.iter().map(|_| position(input)).collect();
                    let mut id = Vec::new();
                    filter.id(&at, &mut id);
                    let mut again = head.clone();
                    again
                        .headers
                        .set("last-event-id", Bytes::copy_from_slice(&id));
                    let resumed = match binding.start(again, &conn) {
                        Step::Events { messages, .. } => Some(
                            messages
                                .iter()
                                .map(|message| message.after_position())
                                .collect(),
                        ),
                        _ => None,
                    };
                    outcome.trip = Some(Trip { at, id, resumed });
                }
                // The stream has no response of its own: the handler sends
                // its head once the subscriptions are in place.
                outcome.messages.extend(messages);
                return outcome;
            }
            _ => panic!(
                "a JMAP exchange only responds, submits, has messages judged, stores and loads \
                 blobs, and opens event streams"
            ),
        };
        outcome.replied += reply_len(&reply);
        outcome.last = Some(reply.clone());
        step = binding.resume(state, reply);
    }
}

/// Where a subscription has got to: nowhere yet, or a position on one of a
/// few partitions, so that accounts often share one.
fn position(input: &mut Input<'_>) -> Option<Position> {
    match input.byte() % 4 {
        0 => None,
        _ => Some(Position {
            partition: u32::from(input.byte() % 4),
            lsn: Lsn(input.u64()),
        }),
    }
}

/// What the gateway's checks say to a message they judge: they let it
/// through unless its credential begins with an odd byte, and then refuse
/// it as the input says. Deciding by the credential, which the input wrote,
/// leaves the rest of the input of every other request as it was.
fn judge(input: &mut Input<'_>, message: &Message) -> Result<(), Refusal> {
    match message.credential.first() {
        Some(byte) if byte & 1 == 1 => Err(values::refusal(input)),
        _ => Ok(()),
    }
}

/// What the application says to `message`: an answer of the kind the call
/// expects or of the other kind, a rejection, a refusal, or any reply.
fn reply(input: &mut Input<'_>, message: &Message) -> Reply {
    let how = input.byte();
    match how % 8 {
        0..=4 => {
            let body = answer(input);
            let query = match how % 8 {
                3 => true,
                4 => false,
                _ => message.kind == Kind::Query,
            };
            if query {
                Reply::Answer {
                    position: POSITION,
                    body,
                }
            } else {
                Reply::Accepted {
                    position: POSITION,
                    body,
                }
            }
        }
        5 => Reply::Rejected {
            body: answer(input),
        },
        6 => Reply::Refused(values::refusal(input)),
        _ => values::reply(input),
    }
}

/// What the gateway says to a blob being stored, or loaded: a reply of the
/// kind asked for, a refusal, or any reply.
fn blob_reply(input: &mut Input<'_>, store: bool) -> Reply {
    match input.byte() % 4 {
        0 | 1 if store => Reply::BlobStored {
            blob: values::blob(input),
        },
        0 | 1 => Reply::Blob {
            blob: values::blob(input),
            body: Bytes::copy_from_slice(input.piece()),
        },
        2 => Reply::Refused(values::refusal(input)),
        _ => values::reply(input),
    }
}

/// The body of an answer: an object built from the input, one of the
/// binding's tests, a value nested as deep as the input says, or any bytes.
fn answer(input: &mut Input<'_>) -> Bytes {
    let how = input.byte();
    let mut out = Vec::new();
    match how % 8 {
        0..=3 => object(input, &mut out, 3),
        4 => out.extend_from_slice(BODIES[usize::from(how >> 3) % BODIES.len()].as_bytes()),
        5 => {
            out.extend_from_slice(b"{\"deep\":");
            nested(input, &mut out, how);
            out.push(b'}');
        }
        _ => out.extend_from_slice(input.piece()),
    }
    Bytes::from(out)
}

/// The bytes of a reply that the binding might put into its response.
fn reply_len(reply: &Reply) -> usize {
    match reply {
        Reply::Accepted { body, .. } | Reply::Answer { body, .. } | Reply::Rejected { body } => {
            body.len()
        }
        Reply::Refused(refusal) => refusal.detail.len(),
        Reply::Push { topic, body, .. } => topic.len() + body.len(),
        Reply::Lagged { topic, .. } => topic.len(),
        Reply::Blob { body, .. } => body.len(),
        _ => 0,
    }
}

/// The body of a response, which must be JSON.
fn json(response: &HttpResponse) -> Value {
    match serde_json::from_slice(&response.body) {
        Ok(value) => value,
        Err(error) => panic!(
            "the body is not JSON ({error}): {}",
            String::from_utf8_lossy(&response.body)
        ),
    }
}

/// The body of a problem details response, after a look at what every such
/// response must have.
fn problem(response: &HttpResponse) -> Value {
    assert_eq!(
        response.headers.get_str("content-type"),
        Some("application/problem+json")
    );
    let body = json(response);
    assert_eq!(body["status"], response.status, "{body}");
    assert!(body["type"].is_string(), "{body}");
    assert!(body["detail"].is_string(), "{body}");
    body
}

/// The answer to a request the gateway refused: the status the refusal's
/// code calls for, a problem, a challenge with 401, and with any other
/// status the time to wait, if the refusal gives one.
fn check_refused(response: &HttpResponse, refusal: &Refusal) {
    let status = match refusal.code {
        RefusalCode::Unauthorized => 401,
        RefusalCode::Forbidden => 403,
        RefusalCode::NotFound => 404,
        RefusalCode::BadMessage => 400,
        RefusalCode::TooLarge => 413,
        RefusalCode::TooEarly => 425,
        RefusalCode::RateLimited => 429,
        RefusalCode::Unsupported => 501,
        RefusalCode::Internal => 500,
        _ => 503,
    };
    assert_eq!(response.status, status, "{refusal:?}");
    problem(response);
    if status == 401 {
        assert_eq!(response.headers.get_str("www-authenticate"), Some("Bearer"));
    } else if refusal.retry_after_ms > 0 {
        let seconds = refusal.retry_after_ms.div_ceil(1000).to_string();
        assert_eq!(
            response.headers.get_str("retry-after"),
            Some(seconds.as_str())
        );
    }
}

/// The answer to a request whose reply answers nothing it asked.
fn check_lost(response: &HttpResponse) {
    assert_eq!(response.status, 500, "{response:?}");
    problem(response);
}

/// Whether a request carries no credential the binding could find: it has
/// no `authorization` field at all.
fn no_credential(request: &HttpRequest) -> bool {
    request.headers.get("authorization").is_none()
}

/// Checks the outcome of an exchange against the request, for settings
/// whose accounts' topics are `topics`.
fn check(
    request: &HttpRequest,
    outcome: &Outcome,
    max_calls: usize,
    budget: usize,
    max_upload: usize,
    topics: &[String],
) {
    let response = &outcome.response;
    let method = request.method_str();
    let path = request.path_str();
    let read = method == "GET" || method == "HEAD";
    let nothing_asked = || {
        assert!(
            outcome.asked_nothing(),
            "the gateway was asked for something for a request that asks nothing"
        );
    };
    match path {
        API_PATH if method == "POST" => check_api(request, outcome, max_calls, budget),
        API_PATH => {
            nothing_asked();
            assert_eq!(response.status, 405);
            problem(response);
        }
        SESSION_PATH | WELL_KNOWN_PATH if read => check_session(request, outcome),
        SESSION_PATH | WELL_KNOWN_PATH => {
            nothing_asked();
            assert_eq!(response.status, 405);
            problem(response);
        }
        EVENT_SOURCE_PATH if method == "GET" => {
            // What the request asks for, read here apart from the binding:
            // `types` is `*` or names, `closeafter` is `state` or `no`, and
            // `ping` is digits; none may be left out (RFC 8620 section
            // 7.3). A `last-event-id` is no reason to refuse: one that
            // cannot be read is taken for none.
            let fits = |name: &str, fits: fn(&[u8]) -> bool| {
                request.query_param(name).is_some_and(|value| fits(&value))
            };
            let types = fits("types", |value| {
                value == b"*"
                    || (std::str::from_utf8(value).is_ok()
                        && value.split(|&b| b == b',').all(|name| !name.is_empty()))
            });
            let close_after = fits("closeafter", |value| value == b"state" || value == b"no");
            let ping = fits("ping", |value| {
                !value.is_empty() && value.iter().all(u8::is_ascii_digit)
            });
            if types && close_after && ping && !topics.is_empty() {
                check_subscribed(request, outcome, topics);
            } else if types && close_after && ping {
                // The settings name no account, so there is nothing to
                // subscribe to: the caller is judged once, by the query for
                // the Session, and one the checks let through is sent pings
                // alone.
                assert!(
                    outcome.messages.is_empty()
                        && outcome.stored.is_empty()
                        && outcome.loaded.is_empty(),
                    "an event source with no account to subscribe to asks nothing more"
                );
                let Some((judged, verdict)) = &outcome.judged else {
                    panic!("the caller of an event source is judged");
                };
                assert_eq!(judged.kind, Kind::Query);
                assert_eq!(judged.name_str(), SESSION_QUERY);
                assert_eq!(judged.early, request.early);
                if no_credential(request) {
                    assert!(judged.credential.is_empty(), "a credential nobody sent");
                }
                match verdict {
                    Ok(()) => assert_eq!(response.status, 0, "an event stream, not a response"),
                    Err(refusal) if refusal.code == RefusalCode::Unsupported => {
                        assert_eq!(response.status, 0, "an event stream, not a response");
                    }
                    Err(refusal) => check_refused(response, refusal),
                }
            } else {
                nothing_asked();
                assert_eq!(response.status, 400);
                problem(response);
            }
        }
        EVENT_SOURCE_PATH => {
            nothing_asked();
            assert_eq!(response.status, 405);
            problem(response);
        }
        _ if path.starts_with(UPLOAD_PATH) => check_upload(request, outcome, max_upload),
        _ if path.starts_with(DOWNLOAD_PATH) => check_download(request, outcome),
        _ => {
            nothing_asked();
            assert_eq!(response.status, 404);
            problem(response);
        }
    }
}

/// Checks the outcome of a GET of the event source it can read, where the
/// settings name accounts whose topics are `topics` and the application is
/// not asked: a subscription to each topic, in order, with the request's
/// credential, from now unless the request says where it got to, and
/// nothing else; the gateway's checks judge the caller by each. The id of
/// an event written for where the subscriptions had got to fits a header,
/// and sent back, resumes each just there.
fn check_subscribed(request: &HttpRequest, outcome: &Outcome, topics: &[String]) {
    assert!(
        outcome.judged.is_none() && outcome.stored.is_empty() && outcome.loaded.is_empty(),
        "an event source of the settings' accounts only subscribes"
    );
    assert_eq!(
        outcome.response.status, 0,
        "an event stream, not a response"
    );
    let keys: Vec<&[u8]> = outcome.messages.iter().map(|m| &m.key[..]).collect();
    let topics_sent: Vec<&[u8]> = topics.iter().map(|topic| topic.as_bytes()).collect();
    assert_eq!(keys, topics_sent, "a subscription to each account's topic");
    let resuming = request.headers.get("last-event-id").is_some();
    for message in &outcome.messages {
        assert_eq!(message.kind, Kind::Subscribe);
        assert_eq!(message.credential, outcome.messages[0].credential);
        if no_credential(request) {
            assert!(message.credential.is_empty(), "a credential nobody sent");
        }
        if !resuming {
            assert_eq!(
                message.after, None,
                "with no id, a subscription starts from now"
            );
        }
    }
    let trip = outcome
        .trip
        .as_ref()
        .expect("an event id is written for the subscriptions");
    assert!(
        !trip.id.is_empty() && trip.id.len() <= MAX_EVENT_ID,
        "an id of {} bytes for {} accounts",
        trip.id.len(),
        topics.len()
    );
    assert_eq!(
        trip.resumed.as_ref(),
        Some(&trip.at),
        "a client that sends the id {} back resumes each account where it had got to",
        String::from_utf8_lossy(&trip.id)
    );
}

/// Checks the outcome of a GET or HEAD of the Session: the gateway's checks
/// judge the caller once, with the request's credential, by the query for
/// the Session alone or, where the server asks the application, on the
/// query's way there; the response is the Session that is the same for
/// everyone for a caller let through where the application is not asked,
/// the caller's Session, that same Session when the application does not
/// describe its callers, or what a refusal or a rejection calls for.
fn check_session(request: &HttpRequest, outcome: &Outcome) {
    let response = &outcome.response;
    assert!(outcome.stored.is_empty() && outcome.loaded.is_empty());
    let message = match (&outcome.judged, outcome.messages.as_slice()) {
        (Some((message, _)), []) | (None, [message]) => message,
        _ => panic!("the caller is judged once"),
    };
    assert_eq!(message.kind, Kind::Query);
    assert_eq!(message.name_str(), SESSION_QUERY);
    assert_eq!(message.early, request.early);
    if no_credential(request) {
        assert!(message.credential.is_empty(), "a credential nobody sent");
    }
    let session = || {
        assert_eq!(response.status, 200, "{response:?}");
        assert!(json(response)["apiUrl"].is_string());
    };
    if let Some((_, verdict)) = &outcome.judged {
        // The application is not asked: the checks alone decide.
        match verdict {
            Ok(()) => session(),
            Err(refusal) if refusal.code == RefusalCode::Unsupported => session(),
            Err(refusal) => check_refused(response, refusal),
        }
        return;
    }
    match outcome.last.as_ref().expect("the application answered") {
        Reply::Refused(refusal) if refusal.code == RefusalCode::Unsupported => session(),
        Reply::Refused(refusal) => check_refused(response, refusal),
        Reply::Answer { .. } if response.status == 200 => session(),
        Reply::Rejected { .. } => {
            assert_eq!(response.status, 403, "{response:?}");
            problem(response);
        }
        _ => check_lost(response),
    }
}

/// Checks the outcome of a request under the upload path: a POST to an
/// account's URL sent as early data is refused at the head with 425 without
/// judging or storing; otherwise, within the limit, it stores its body as one
/// blob with the request's credential and is answered with the blob's details
/// or as the reply calls for; any other request stores nothing.
fn check_upload(request: &HttpRequest, outcome: &Outcome, max_upload: usize) {
    let response = &outcome.response;
    assert!(outcome.messages.is_empty() && outcome.loaded.is_empty());
    if let Some((judged, verdict)) = &outcome.judged {
        // A POST to an account's URL: the caller is judged at the head, by
        // its token alone, before the body is read.
        assert_eq!(request.method_str(), "POST");
        assert!(!request.early, "an upload judged from early data");
        assert_eq!(judged.kind, Kind::Query);
        assert_eq!(judged.name_str(), REQUEST_NAME);
        assert!(judged.key.is_empty() && judged.payload.is_empty());
        if no_credential(request) {
            assert!(judged.credential.is_empty(), "a credential nobody sent");
        }
        if let Err(refusal) = verdict {
            assert!(outcome.stored.is_empty(), "a blob of a refused caller");
            check_refused(response, refusal);
            return;
        }
    }
    let Some((data, credential)) = outcome.stored.first() else {
        if response.status == 425 {
            assert!(
                request.early && request.method_str() == "POST" && outcome.asked_nothing(),
                "an upload answered 425 that was not early POST data: {response:?}"
            );
        } else {
            assert!(matches!(response.status, 400 | 404 | 405), "{response:?}");
        }
        problem(response);
        return;
    };
    assert!(!request.early, "an upload stored from early data");
    assert_eq!(request.method_str(), "POST");
    assert!(
        request.body.len() <= max_upload,
        "an upload over the limit stored"
    );
    assert_eq!(data, &request.body, "the blob stored is the body");
    if no_credential(request) {
        assert!(credential.is_empty(), "a credential nobody sent");
    }
    match outcome.last.as_ref().expect("the gateway answered") {
        Reply::BlobStored { blob } => {
            assert_eq!(response.status, 201, "{response:?}");
            let body = json(response);
            assert!(body["accountId"].is_string(), "{body}");
            assert!(body["type"].is_string(), "{body}");
            assert_eq!(body["blobId"], format!("{}-{}", blob.hex(), blob.len));
            assert_eq!(body["size"], blob.len);
        }
        Reply::Refused(refusal) => check_refused(response, refusal),
        _ => check_lost(response),
    }
}

/// Checks the outcome of a request under the download path: a GET or HEAD
/// of a URL that names a blob loads that blob with the request's
/// credential, and is answered with its content or as the reply calls for;
/// any other request loads nothing.
fn check_download(request: &HttpRequest, outcome: &Outcome) {
    let response = &outcome.response;
    assert!(outcome.messages.is_empty() && outcome.stored.is_empty());
    let Some((blob, credential)) = outcome.loaded.first() else {
        assert!(matches!(response.status, 404 | 405), "{response:?}");
        problem(response);
        return;
    };
    let method = request.method_str();
    assert!(method == "GET" || method == "HEAD", "{method}");
    assert!(
        request
            .path_str()
            .to_ascii_lowercase()
            .contains(&blob.hex()),
        "the blob loaded is the one the URL names"
    );
    if no_credential(request) {
        assert!(credential.is_empty(), "a credential nobody sent");
    }
    match outcome.last.as_ref().expect("the gateway answered") {
        Reply::Blob { body, .. } => {
            assert_eq!(response.status, 200, "{response:?}");
            assert_eq!(&response.body, body, "the content is the blob's");
            assert!(response.headers.get_str("content-type").is_some());
            let disposition = response.headers.get("content-disposition");
            assert!(disposition.is_some_and(|value| value.starts_with(b"attachment")));
        }
        Reply::Refused(refusal) => check_refused(response, refusal),
        _ => check_lost(response),
    }
}

/// Whether a request says its body is JSON: its content type, without
/// parameters and in any case, is `application/json`.
fn says_json(request: &HttpRequest) -> bool {
    request.headers.get("content-type").is_some_and(|value| {
        let essence = value.split(|&byte| byte == b';').next().unwrap_or_default();
        essence
            .trim_ascii()
            .eq_ignore_ascii_case(b"application/json")
    })
}

/// Checks the outcome of a request to the API endpoint: a Response object
/// that answers each call in order, or a problem with no call made.
fn check_api(request: &HttpRequest, outcome: &Outcome, max_calls: usize, budget: usize) {
    let response = &outcome.response;
    assert!(outcome.stored.is_empty() && outcome.loaded.is_empty());
    if request.early {
        // Which of the calls could safely be made twice is not known
        // before the request is read: none is made.
        assert!(outcome.asked_nothing(), "a call made from early data");
        assert_eq!(response.status, 425, "{response:?}");
        problem(response);
        return;
    }
    // The caller is judged by its token alone, before the body is read.
    let (judged, verdict) = outcome
        .judged
        .as_ref()
        .expect("a request to the API is judged");
    assert_eq!(judged.kind, Kind::Query);
    assert_eq!(judged.name_str(), REQUEST_NAME);
    assert!(judged.key.is_empty() && judged.payload.is_empty());
    if no_credential(request) {
        assert!(judged.credential.is_empty(), "a credential nobody sent");
    }
    if let Err(refusal) = verdict {
        assert!(outcome.messages.is_empty(), "a call of a refused caller");
        check_refused(response, refusal);
        return;
    }
    match response.status {
        200 => {
            assert!(says_json(request), "a request not said to be JSON was read");
            assert_eq!(
                response.headers.get_str("content-type"),
                Some("application/json")
            );
            let body = json(response);
            assert!(body["sessionState"].is_string(), "{body}");
            let responses = body["methodResponses"]
                .as_array()
                .expect("methodResponses is an array");
            for response in responses {
                let parts = response.as_array().expect("a method response is an array");
                assert_eq!(parts.len(), 3, "{response}");
                assert!(parts[0].is_string(), "{response}");
                assert!(parts[1].is_object(), "{response}");
                assert!(parts[2].is_string(), "{response}");
            }
            // The binding took the request, so the JSON parser underneath
            // reads it too, and it is a Request object.
            let sent: Value =
                serde_json::from_slice(&request.body).expect("a request taken is JSON");
            let calls = sent["methodCalls"]
                .as_array()
                .expect("a request taken has calls");
            assert!(
                calls.len() <= max_calls,
                "more calls than a request may hold"
            );
            assert_eq!(responses.len(), calls.len(), "a response for each call");
            let mut asked = calls.iter().filter(|call| call[0] != "Core/echo");
            for (call, response) in calls.iter().zip(responses) {
                assert_eq!(response[2], call[2], "each response has its call's id");
                let plain = call[1]
                    .as_object()
                    .is_some_and(|arguments| !arguments.keys().any(|k| k.starts_with('#')));
                if call[0] == "Core/echo" && plain {
                    assert_eq!(response[0], "Core/echo", "{response}");
                    assert_eq!(response[1], call[1], "an echo is its arguments");
                }
            }
            for message in &outcome.messages {
                assert!(matches!(message.kind, Kind::Command | Kind::Query));
                let payload: Value =
                    serde_json::from_slice(&message.payload).expect("a payload is JSON");
                let account = payload["accountId"].as_str().expect("an account");
                assert_eq!(&message.key[..], account.as_bytes());
                assert!(
                    asked.any(|call| call[0] == message.name_str()),
                    "a call made that the request did not ask for, or out of order"
                );
            }
            if let Some(ids @ Value::Object(_)) = sent.get("createdIds") {
                assert_eq!(body.get("createdIds"), Some(ids));
            }
        }
        400 => {
            let body = problem(response);
            let kind = body["type"].as_str().expect("a type");
            let kind = kind
                .strip_prefix("urn:ietf:params:jmap:error:")
                .unwrap_or_else(|| panic!("not a JMAP problem: {kind}"));
            assert!(
                matches!(
                    kind,
                    "notJSON" | "notRequest" | "unknownCapability" | "limit"
                ),
                "{kind}"
            );
            if request.body.len() > budget {
                assert_eq!(kind, "limit");
            } else if !says_json(request) {
                assert_eq!(kind, "notJSON");
            }
            assert!(
                outcome.messages.is_empty(),
                "a call of a bad request was made"
            );
        }
        status => panic!("status {status}: {response:?}"),
    }
}

/// Writes the answers to the calls of [`SAMPLE`].
fn answer_sample(script: &mut Script) {
    for body in SAMPLE_ANSWERS {
        script.byte(0).byte(6).piece(body.as_bytes());
    }
}

/// The inputs the corpus starts from: the request of the binding's tests
/// with its answers, on one line and spread out, with the server's limits
/// and small ones; requests that copy much, follow long paths and nest
/// deep; requests for the session and for paths and methods that are not
/// the API's; requests written from the input, as JSON-like tokens and
/// with damage done; the request of the tests as early data and with no
/// content type; the session for a caller, refused, and shared; the event
/// source asked for with nothing it must say, and resumed for the two
/// accounts from an id; an upload and a download; and sixteen calls
/// rejected with answers nested 65,535 deep, a few bytes of input each.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();
    let compact = squeezed(SAMPLE);
    for (body, small) in [(SAMPLE.as_bytes(), false), (&compact[..], true)] {
        let mut script = Script::new();
        if small {
            script.byte(1).u16(1000).byte(4).byte(8);
        } else {
            script.byte(0);
        }
        script.byte(0x40).piece(b"t0ken").byte(0).piece(body);
        answer_sample(&mut script);
        seeds.push(script.build());
    }

    // Calls that each refer to the response before them many times over,
    // against answers that are large, with a small budget.
    let mut calls = vec![r#"["Foo/get",{"accountId":"A1"},"c0"]"#.to_string()];
    for n in 1..8 {
        let mut arguments = String::new();
        for (member, path) in [
            ("a", ""),
            ("b", "/list"),
            ("c", "/list/*/tags"),
            ("d", "/list/*"),
            ("e", "/a/list/*/id"),
        ] {
            arguments.push_str(&format!(
                r##""#{member}":{{"resultOf":"c{}","name":"{}","path":"{path}"}},"##,
                n - 1,
                if n == 1 { "Foo/get" } else { "Core/echo" },
            ));
        }
        calls.push(format!(r#"["Core/echo",{{{arguments}"n":{n}}},"c{n}"]"#));
    }
    let copying = format!(
        r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[{}]}}"#,
        calls.join(",")
    );
    let large = format!(
        r#"{{"list":[{}]}}"#,
        vec![r#"{"id":"0123456789","tags":["a","b","c","d"]}"#; 20].join(",")
    );
    let mut script = Script::new();
    script.byte(1).u16(3000).byte(7).byte(15);
    script.byte(0).byte(0).piece(copying.as_bytes());
    script.byte(0).byte(6).piece(large.as_bytes());
    seeds.push(script.build());

    // A path without end, and an answer nested deeper than allowed.
    let request = format!(
        r##"{{"using":[],"methodCalls":[["Foo/get",{{"accountId":"A1"}},"a"],["Core/echo",{{"#v":{{"resultOf":"a","name":"Foo/get","path":"{}"}}}},"b"]]}}"##,
        "/*".repeat(40)
    );
    for deep in [false, true] {
        let mut script = Script::new();
        script.byte(0).byte(0).byte(0).piece(request.as_bytes());
        if deep {
            // `{"deep":` and 300 arrays inside it.
            script.byte(0).byte(0x15).u16(300);
        } else {
            script
                .byte(0)
                .byte(6)
                .piece(br#"{"v":{"v":[[{"v":[[0]]}],[[]]]}}"#);
        }
        seeds.push(script.build());
    }

    // Nesting in a request, deeper than the server takes.
    let deep = format!(
        r#"{{"using":[],"methodCalls":[["Core/echo",{{"v":{}1{}}},"c"]]}}"#,
        "[".repeat(100),
        "]".repeat(100)
    );
    let mut script = Script::new();
    script.byte(0).byte(0).byte(0).piece(deep.as_bytes());
    seeds.push(script.build());

    // GET and HEAD of the session, GET of the well-known path, PUT to the
    // API, and GET of a path that is not JMAP's.
    for how in [13u8, 0x1d, 14, 12, 15] {
        let mut script = Script::new();
        script.byte(0).byte(how);
        match how {
            14 => {
                script.byte(0);
            }
            12 => {
                script.byte(3);
            }
            15 => {
                script.byte(0).byte(8);
            }
            _ => {}
        }
        script.byte(0).piece(b"");
        seeds.push(script.build());
    }

    // Tokens after the start of a request that make an echo of it, and
    // the request on one line with a star put into it.
    let mut script = Script::new();
    script.byte(0).byte(0).byte(0x09).byte(7);
    for token in [15u8, 6, 37, 6, 25, 5, 1] {
        script.byte(token);
    }
    seeds.push(script.build());
    let mut script = Script::new();
    script.byte(0).byte(0).byte(0x0a).byte(0);
    script.u16(120).byte(3).byte(3).byte(9);
    seeds.push(script.build());

    // A request written from the input: an echo, a query and an echo that
    // refers to it, answered with an object.
    let mut script = Script::new();
    script.byte(0).byte(0).byte(3);
    // `using` with the core capability, then three calls.
    script.byte(0x02).byte(0).byte(3);
    // Core/echo with a plain member.
    script
        .byte(0)
        .byte(0)
        .byte(0x01)
        .byte(5)
        .byte(1)
        .byte(4)
        .byte(0);
    // Foo/get with an account.
    script.byte(2).byte(0).byte(0x00).byte(0);
    // Core/echo with a reference to the call before, along `/ids/*`.
    script.byte(0).byte(0).byte(0x01).byte(0).byte(1);
    script.byte(2).byte(1).byte(2).byte(1).byte(7);
    // The answer to Foo/get: an object with ids.
    script.byte(0).byte(4 | 1 << 3);
    seeds.push(script.build());

    // The request of the binding's tests as early data and with no content
    // type; the session for a caller, refused, and shared; the event
    // source; an upload; and a download.
    seeds.extend([sample_seed(true), sample_seed(false)]);
    seeds.extend((0..3).map(session_seed));
    seeds.extend([
        unreadable_event_source_seed(),
        event_source_seed([Some((3, 5)), Some((3, 9))]),
        event_source_seed([None, Some((1, 7))]),
        event_source_seed([Some((0, u64::MAX)), Some((3, 0))]),
        upload_seed(),
        download_seed(),
    ]);

    // Sixteen rejections nested as deep as a few bytes can ask for.
    seeds.push(deep_rejections(u16::MAX));
    seeds
}

/// The request of the binding's tests, with a token: arriving as early data
/// (`early`), which makes no call, or else with no content type, which is
/// not read.
fn sample_seed(early: bool) -> Vec<u8> {
    let how = if early { 0xc0 } else { 0x60 };
    let mut script = Script::new();
    script
        .byte(0)
        .byte(how)
        .piece(b"t0ken")
        .byte(0)
        .piece(&squeezed(SAMPLE));
    script.build()
}

/// GET of the session with a token, answered with the caller's accounts
/// (`answer` 0), refused as unauthorized (1), or refused as unsupported by
/// an application that does not describe its callers (2).
fn session_seed(answer: u8) -> Vec<u8> {
    let accounts = br#"{"accounts":{"A1":{"name":"ada"}},"primaryAccounts":{},"username":"ada"}"#;
    let mut script = Script::new();
    script.byte(0).byte(0x4d).piece(b"t0ken").byte(0).piece(b"");
    match answer {
        0 => script.byte(0).byte(6).piece(accounts),
        1 => script.byte(6).byte(2).piece(b"who are you?").u32(0),
        _ => script.byte(6).byte(9).piece(b"").u32(0),
    };
    script.build()
}

/// Sixteen calls, each rejected with `{"deep":` and objects nested `depth`
/// deep and left open, which the binding writes back whole as the error's
/// description: a few bytes of input for each rejection of up to 320 KiB.
fn deep_rejections(depth: u16) -> Vec<u8> {
    let mut script = Script::new();
    // The server's limits; a POST of JSON; a Request object using one
    // capability, with sixteen calls of `Email/set` for the account `A1`.
    script.byte(0).byte(0).byte(3).byte(0x02).byte(0).byte(16);
    for _ in 0..16 {
        script.byte(8).byte(0).byte(0).byte(0);
    }
    // Each call rejected, with a body of objects nested `depth` deep.
    for _ in 0..16 {
        script.byte(5).byte(0x75).u16(depth);
    }
    script.build()
}

/// GET of the event source with nothing of what a request for it must
/// say.
fn unreadable_event_source_seed() -> Vec<u8> {
    let mut script = Script::new();
    script.byte(0).byte(15).byte(0).byte(15);
    script
        .piece(EVENT_SOURCE_PATH.as_bytes())
        .byte(0)
        .piece(b"");
    script.build()
}

/// GET of the event source of the two accounts, with a token, and the id of
/// an event written for where the accounts' subscriptions had got to: for
/// each, a partition and a position on it, or nowhere yet.
fn event_source_seed(at: [Option<(u8, u64)>; 2]) -> Vec<u8> {
    let target = format!("{EVENT_SOURCE_PATH}?types=*&closeafter=no&ping=0");
    let mut script = Script::new();
    script.byte(0).byte(0x4f).byte(0).byte(15);
    script.piece(target.as_bytes());
    script.piece(b"t0ken").byte(0).piece(b"");
    for position in at {
        match position {
            None => script.byte(0),
            Some((partition, lsn)) => script.byte(1).byte(partition).u64(lsn),
        };
    }
    script.build()
}

/// An upload, stored and answered with the blob's details.
fn upload_seed() -> Vec<u8> {
    let mut script = Script::new();
    script.byte(0).byte(0x4f).byte(1).byte(15);
    script.piece(format!("{UPLOAD_PATH}A1/").as_bytes());
    script.piece(b"t0ken").byte(0).piece(b"the blob's bytes");
    script.byte(0).raw(&[0x11; 32]).u64(16);
    script.build()
}

/// A download of the blob its URL names, loaded.
fn download_seed() -> Vec<u8> {
    let blob = format!(
        "{DOWNLOAD_PATH}A1/{}-5/notes.txt?accept=text/plain",
        "11".repeat(32)
    );
    let mut script = Script::new();
    script
        .byte(0)
        .byte(0x4f)
        .byte(0)
        .byte(15)
        .piece(blob.as_bytes());
    script.piece(b"t0ken").byte(0).piece(b"");
    script.byte(0).raw(&[0x11; 32]).u64(5).piece(b"notes");
    script.build()
}

#[cfg(test)]
mod tests {
    //! Each seed made for one case runs clean.

    use super::{
        deep_rejections, download_seed, event_source_seed, run, sample_seed, session_seed,
        unreadable_event_source_seed, upload_seed,
    };
    use crate::work;

    #[test]
    fn a_request_sent_as_early_data_is_answered_425() {
        run(&sample_seed(true));
    }

    #[test]
    fn a_request_that_does_not_say_it_is_json_is_not_read() {
        run(&sample_seed(false));
    }

    #[test]
    fn the_session_of_a_caller_is_asked_for() {
        run(&session_seed(0));
    }

    #[test]
    fn the_session_refused_is_answered_as_the_refusal_says() {
        run(&session_seed(1));
    }

    #[test]
    fn the_shared_session_is_served_where_the_application_does_not_describe_its_callers() {
        run(&session_seed(2));
    }

    #[test]
    fn an_event_source_request_that_says_nothing_it_must_is_answered_400() {
        run(&unreadable_event_source_seed());
    }

    #[test]
    fn an_event_source_resumes_each_account_where_the_id_sent_back_says() {
        run(&event_source_seed([Some((3, 5)), Some((3, 9))]));
    }

    #[test]
    fn an_account_with_no_position_in_the_id_sent_back_has_none_again() {
        run(&event_source_seed([None, Some((1, 7))]));
    }

    #[test]
    fn positions_at_the_ends_of_their_range_on_two_partitions_come_back_whole() {
        run(&event_source_seed([Some((0, u64::MAX)), Some((3, 0))]));
    }

    #[test]
    fn an_upload_stores_its_body_as_a_blob() {
        run(&upload_seed());
    }

    #[test]
    fn an_upload_sent_as_early_data_is_answered_425() {
        const INPUT: [u8; 86] = [
            0x00, 0xcf, 0x01, 0x0f, 0x10, 0x2f, 0x6a, 0x6d, 0x61, 0x70, 0x2f, 0x75, 0x70, 0x6c,
            0x6f, 0x61, 0x64, 0x2f, 0x41, 0x31, 0x2f, 0x05, 0x74, 0x30, 0x6b, 0x65, 0x6e, 0x00,
            0x10, 0xf4, 0x68, 0x65, 0x20, 0x62, 0x6c, 0x6f, 0x62, 0x27, 0x73, 0x20, 0x62, 0x79,
            0x74, 0x65, 0x73, 0x00, 0x11, 0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x74, 0x00, 0x11,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0xe9, 0xee,
            0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        run(&INPUT);
    }

    #[test]
    fn a_download_loads_the_blob_its_url_names() {
        run(&download_seed());
    }

    /// Rejections built large from a few bytes each, the shape of an input
    /// a run of a million found: 383 bytes whose answers came to 3,576,523
    /// bytes, written back escaped into a response of 5,007,997, took 607 ms
    /// on each run against a limit of 590 ms for 383 bytes. The time grows
    /// with what was built, and with the response written from it, so the
    /// run allows itself time for what it built, at least a nanosecond for
    /// each byte.
    #[test]
    fn answers_built_large_from_a_few_bytes_are_allowed_time_for_what_was_built() {
        let depth = 8_192;
        let data = deep_rejections(depth);
        let built = 16 * (br#"{"deep":"#.len() + 5 * usize::from(depth) + 2);
        let allowed = work::allowed(&data, run);
        assert!(
            allowed >= built as u64,
            "{} bytes of input built {built} bytes of answers, and the run allowed itself {allowed} ns",
            data.len()
        );
    }
}
