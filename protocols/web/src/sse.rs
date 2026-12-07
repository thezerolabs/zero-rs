//! Server-sent events: the text format a subscription is streamed in.
//!
//! An event is a few lines of text and an empty line:
//!
//! ```text
//! id: 3:42
//! event: push
//! data: first line of the body
//! data: second line of the body
//!
//! ```
//!
//! A pushed item whose body is UTF-8 text without carriage returns is sent
//! as it is, one `data:` line for each of its lines, in an event named
//! `push` or the name the binding gives. Any other body is sent as base64
//! in an event named `push-base64`, or that name with `-base64` after it.
//! The id of an event is what the binding's filter writes for it. By
//! default, for an unfiltered single-feed stream under [`EventIds::Marks`],
//! the stream begins with an id-only block for its `Subscribed` mark, each
//! record item carries `<partition>:<lsn>:<index>[@<run>]`, a signal carries
//! `<partition>:<lsn>[@<run>]`, and an immediate `lagged` event carries a
//! terminal id `<partition>:<lsn>!` (answered `204 No Content` on reconnect).
//! Under [`EventIds::Compatible`], record items carry `<partition>:<lsn - 1>`
//! and signals carry `<partition>:<lsn>` with no run suffix. Multi-feed
//! streams carry comma-separated positions.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use zr_core::{Mark, Place, Position, Run, mark};
use zr_http::{EventIds, HttpResponse};

/// Longest encoded `@<run>` suffix: `'@'` plus unpadded base64url of at most
/// 27 bytes (1 byte kind + 10 bytes varint floor + 8 bytes id + 8 bytes hash).
pub const MAX_RUN_TAG_LEN: usize = 37;

/// The comment sent now and then so that an idle stream is not taken for a
/// dead one.
pub const KEEP_ALIVE: &[u8] = b": keep-alive\n\n";

/// The start of the response that carries an event stream: 200, with
/// `content-type: text/event-stream` and `cache-control: no-store`.
pub fn response_head() -> HttpResponse {
    HttpResponse::new(200)
        .header("content-type", "text/event-stream")
        .header("cache-control", "no-store")
}

/// Whether a body can be sent as the lines of an event: it is UTF-8 and has
/// no carriage return, which a reader of events would take for a line end.
pub fn is_text(body: &[u8]) -> bool {
    !body.contains(&b'\r') && std::str::from_utf8(body).is_ok()
}

/// Appends one event to `out`.
///
/// `data` becomes one `data:` line for each of its lines, so a reader gets
/// it back with its line feeds. A carriage return also ends a line, as it
/// does for the reader; use [`is_text`] to know whether a body survives
/// unchanged. Line ends in `id` and `name` are left out.
pub fn event(out: &mut Vec<u8>, id: Option<&str>, name: &str, data: &[u8]) {
    if let Some(id) = id {
        field(out, b"id", id.as_bytes());
    }
    field(out, b"event", name.as_bytes());
    lines(out, data);
}

/// Appends `data` as `data:` lines, one for each of its lines, and the
/// empty line that ends an event.
fn lines(out: &mut Vec<u8>, data: &[u8]) {
    let mut rest = data;
    loop {
        let end = rest.iter().position(|&b| b == b'\n' || b == b'\r');
        let line = &rest[..end.unwrap_or(rest.len())];
        out.extend_from_slice(b"data: ");
        out.extend_from_slice(line);
        out.push(b'\n');
        let Some(end) = end else { break };
        let crlf = rest[end] == b'\r' && rest.get(end + 1) == Some(&b'\n');
        rest = &rest[end + if crlf { 2 } else { 1 }..];
    }
    out.push(b'\n');
}

/// Appends the event for one pushed item: `push` with the body as text, or
/// `push-base64` with the body in base64 if it is not text.
pub fn push(out: &mut Vec<u8>, position: Position, body: &[u8]) {
    push_as(out, position, "push", body);
}

/// Appends the event for one pushed item under the name `name`: with
/// `data` as text, or in base64 in an event called `<name>-base64` if it is
/// not text.
pub fn push_as(out: &mut Vec<u8>, position: Position, name: &str, data: &[u8]) {
    out.extend_from_slice(b"id: ");
    zr_http::position_text(position, out);
    out.push(b'\n');
    push_body(out, name, data);
}

/// Appends the event for one pushed item under the name `name`, as
/// [`push_as`] does, with `id` for its id: what the stream's
/// [`EventFilter`](zr_http::EventFilter) wrote for it. Nothing is allocated
/// but the room `out` grows by.
pub fn push_with_id(out: &mut Vec<u8>, id: &[u8], name: &str, data: &[u8]) {
    field(out, b"id", id);
    push_body(out, name, data);
}

/// Appends the event for one pushed item under the name `name`, as
/// [`push_as`] does, with no id: a client keeps the id it had.
pub fn push_without_id(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    push_body(out, name, data);
}

/// Appends an event of an id alone, which a client takes as the id of the
/// last event it had and dispatches nothing for. An empty `id` leaves the
/// client with none.
pub fn id_only(out: &mut Vec<u8>, id: &[u8]) {
    field(out, b"id", id);
    out.push(b'\n');
}

/// Appends the name and the data of the event for one pushed item: `data`
/// as text under `name`, or in base64 under `name` with `-base64` after it.
fn push_body(out: &mut Vec<u8>, name: &str, data: &[u8]) {
    if is_text(data) {
        field(out, b"event", name.as_bytes());
        lines(out, data);
        return;
    }
    out.extend_from_slice(b"event: ");
    out.extend(name.bytes().filter(|&b| b != b'\r' && b != b'\n'));
    out.extend_from_slice(b"-base64\ndata: ");
    let at = out.len();
    let room = base64::encoded_len(data.len(), true).unwrap_or(0);
    out.resize(at + room, 0);
    let written = STANDARD.encode_slice(data, &mut out[at..]).unwrap_or(0);
    out.truncate(at + written);
    out.extend_from_slice(b"\n\n");
}

/// Appends the event that says the subscription was dropped because the
/// client fell behind. Its data is the position the server named, with no id
/// so a reconnecting client keeps its last push's id. The stream ends after it.
pub fn lagged(out: &mut Vec<u8>, position: Position) {
    event(out, None, "lagged", position_text(position).as_bytes());
}

/// Appends a terminal `lagged` event carrying id `<partition>:<lsn>!`, sent
/// when no push arrived since the stream's last `Subscribed`. A client that
/// reconnects with this id is answered 204 No Content instead of looping.
pub fn lagged_terminal(out: &mut Vec<u8>, position: Position) {
    let text = position_text(position);
    let mut id = String::with_capacity(text.len() + 1);
    id.push_str(&text);
    id.push('!');
    event(out, Some(&id), "lagged", text.as_bytes());
}

/// Encodes `run` as `@<unpadded-base64url>` into `out` and returns the bytes
/// written. A stream calls this once per `Subscribed` and copies the slice on
/// every event.
pub fn encode_run_tag(run: Run, out: &mut [u8; MAX_RUN_TAG_LEN]) -> usize {
    let mut raw = Vec::with_capacity(27);
    mark::encode_run(run, &mut raw);
    out[0] = b'@';
    let written = URL_SAFE_NO_PAD
        .encode_slice(&raw, &mut out[1..])
        .expect("MAX_RUN_TAG_LEN holds the largest run token");
    1 + written
}

/// Decodes an unpadded base64url `<run>` token (without the leading `@`).
pub fn decode_run_text(text: &[u8]) -> Option<Run> {
    if text.is_empty() || text.len() > MAX_RUN_TAG_LEN - 1 {
        return None;
    }
    let mut raw = [0u8; 32];
    let len = URL_SAFE_NO_PAD.decode_slice(text, &mut raw).ok()?;
    let (run, used) = mark::decode_run(&raw[..len]).ok()?;
    (used == len).then_some(run)
}

/// Appends the event id for `place` with pre-encoded `run_tag` (`b""` or
/// `b"@..."`) under `mode`. Allocates nothing beyond `out`.
pub fn write_place_id(place: Place, run_tag: &[u8], mode: EventIds, out: &mut Vec<u8>) {
    match mode {
        EventIds::Compatible => {
            zr_http::position_text(place.compatible_position(), out);
        }
        EventIds::Marks => {
            zr_http::position_text(place.position(), out);
            if let Some(fact) = place.fact().as_index() {
                out.push(b':');
                write_u32(fact, out);
            }
            out.extend_from_slice(run_tag);
        }
    }
}

/// Appends the event id for `mark` under `mode`.
pub fn write_mark_id(mark: Mark, mode: EventIds, out: &mut Vec<u8>) {
    let mut buf = [0u8; MAX_RUN_TAG_LEN];
    let run_tag = match (mode, mark.run) {
        (EventIds::Marks, Some(run)) => {
            let len = encode_run_tag(run, &mut buf);
            &buf[..len]
        }
        _ => &[],
    };
    write_place_id(mark.place, run_tag, mode, out);
}

/// Appends `~<incarnation>` to `out` without allocating.
pub(crate) fn write_incarnation_suffix(incarnation: u32, out: &mut Vec<u8>) {
    out.push(b'~');
    write_u32(incarnation, out);
}

/// Writes `value` in ASCII decimal without allocating.
fn write_u32(mut value: u32, out: &mut Vec<u8>) {
    let mut digits = [0u8; 10];
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[i..]);
}

/// Appends a comment, which a reader of events ignores.
pub fn comment(out: &mut Vec<u8>, text: &str) {
    field(out, b"", text.as_bytes());
    out.push(b'\n');
}

/// A position as `<partition>:<lsn>`.
pub fn position_text(position: Position) -> String {
    format!("{}:{}", position.partition, position.lsn.0)
}

/// Appends `name: value` and a line feed, without any line end in `value`.
fn field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    out.extend_from_slice(name);
    out.extend_from_slice(b": ");
    out.extend(value.iter().filter(|&&b| b != b'\r' && b != b'\n'));
    out.push(b'\n');
}

#[cfg(test)]
mod tests {
    use zr_core::Lsn;

    use super::*;

    fn at(partition: u32, lsn: u64) -> Position {
        Position {
            partition,
            lsn: Lsn(lsn),
        }
    }

    fn pushed(body: &[u8]) -> String {
        let mut out = Vec::new();
        push(&mut out, at(3, 42), body);
        String::from_utf8(out).unwrap()
    }

    /// Reads events the way a browser does, as far as these tests need.
    fn parse(stream: &str) -> Vec<(String, String, String)> {
        let mut events = Vec::new();
        let (mut id, mut name, mut data) = (String::new(), String::new(), String::new());
        for line in stream.split('\n') {
            if line.is_empty() {
                if !data.is_empty() {
                    data.pop();
                    events.push((id.clone(), name.clone(), data.clone()));
                }
                name.clear();
                data.clear();
                continue;
            }
            if line.starts_with(':') {
                continue;
            }
            let (field, value) = line.split_once(':').unwrap_or((line, ""));
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "id" => id = value.to_string(),
                "event" => name = value.to_string(),
                "data" => {
                    data.push_str(value);
                    data.push('\n');
                }
                _ => {}
            }
        }
        events
    }

    #[test]
    fn a_text_body_is_sent_as_it_is() {
        assert_eq!(pushed(b"hello"), "id: 3:42\nevent: push\ndata: hello\n\n");
        assert_eq!(
            pushed(b"{\"a\":1}"),
            "id: 3:42\nevent: push\ndata: {\"a\":1}\n\n"
        );
        assert_eq!(
            pushed("caf\u{e9}".as_bytes()),
            "id: 3:42\nevent: push\ndata: caf\u{e9}\n\n"
        );
    }

    #[test]
    fn each_line_of_a_body_gets_its_own_data_line() {
        assert_eq!(
            pushed(b"one\ntwo\n\nfour"),
            "id: 3:42\nevent: push\ndata: one\ndata: two\ndata: \ndata: four\n\n"
        );
        assert_eq!(
            pushed(b"ends\n"),
            "id: 3:42\nevent: push\ndata: ends\ndata: \n\n"
        );
        assert_eq!(pushed(b""), "id: 3:42\nevent: push\ndata: \n\n");
        assert_eq!(
            pushed(b" leading space"),
            "id: 3:42\nevent: push\ndata:  leading space\n\n"
        );
    }

    #[test]
    fn a_reader_gets_text_bodies_back_unchanged() {
        for body in [
            "hello",
            "",
            "\n",
            "a\nb",
            "a\n",
            "\n\na",
            " spaced ",
            "data: nested",
            ": colon",
            "caf\u{e9}\n\u{1f600}",
        ] {
            let events = parse(&pushed(body.as_bytes()));
            assert_eq!(
                events,
                vec![("3:42".to_string(), "push".to_string(), body.to_string())],
                "{body:?}"
            );
        }
    }

    #[test]
    fn a_body_that_is_not_text_is_sent_in_base64() {
        assert_eq!(
            pushed(&[0xff, 0x00, 0x10]),
            "id: 3:42\nevent: push-base64\ndata: /wAQ\n\n"
        );
        // A carriage return would be taken for a line end.
        assert_eq!(
            pushed(b"a\r\nb"),
            "id: 3:42\nevent: push-base64\ndata: YQ0KYg==\n\n"
        );
        assert_eq!(
            pushed(b"\r"),
            "id: 3:42\nevent: push-base64\ndata: DQ==\n\n"
        );
        assert!(is_text(b"plain") && is_text(b"") && is_text(b"a\nb"));
        assert!(!is_text(b"a\rb") && !is_text(&[0xc3]) && !is_text(&[0x80]));
    }

    #[test]
    fn every_body_survives_one_way_or_the_other() {
        let mut state = 0x9e37_79b9u64;
        for round in 0..2000 {
            let len = (round % 40) as usize;
            let body: Vec<u8> = (0..len)
                .map(|_| {
                    state = state
                        .wrapping_mul(6364136223846793005)
                        .wrapping_add(1442695040888963407);
                    let b = (state >> 33) as u8;
                    // Mostly printable, with line ends and stray bytes.
                    match b % 8 {
                        0 => b'\n',
                        1 if b.is_multiple_of(5) => b'\r',
                        2 if b.is_multiple_of(7) => b,
                        _ => b'a' + b % 26,
                    }
                })
                .collect();
            let wire = pushed(&body);
            assert!(wire.ends_with("\n\n") && !wire.contains('\r'));
            let events = parse(&wire);
            assert_eq!(events.len(), 1, "{body:?}");
            let (_, name, data) = &events[0];
            let back = match name.as_str() {
                "push" => data.clone().into_bytes(),
                "push-base64" => STANDARD.decode(data).unwrap(),
                other => panic!("unexpected event {other}"),
            };
            assert_eq!(back, body);
        }
    }

    #[test]
    fn lagged_keep_alive_and_comments() {
        let mut out = Vec::new();
        lagged(&mut out, at(1, 99));
        assert_eq!(out, b"event: lagged\ndata: 1:99\n\n");
        assert_eq!(
            parse(std::str::from_utf8(&out).unwrap()),
            vec![(String::new(), "lagged".to_string(), "1:99".to_string())]
        );

        let mut out = Vec::new();
        comment(&mut out, "keep-alive");
        assert_eq!(out, KEEP_ALIVE);
        assert!(parse(": keep-alive\n\n").is_empty());

        let mut out = Vec::new();
        comment(&mut out, "two\nlines\r");
        assert_eq!(out, b": twolines\n\n");
    }

    #[test]
    fn line_ends_cannot_be_smuggled_into_an_event() {
        let mut out = Vec::new();
        event(&mut out, Some("1\nevent: fake"), "na\rme", b"a\rb\r\nc");
        assert_eq!(
            out,
            b"id: 1event: fake\nevent: name\ndata: a\ndata: b\ndata: c\n\n"
        );
    }

    #[test]
    fn the_response_head() {
        let head = response_head();
        assert_eq!(head.status, 200);
        assert_eq!(
            head.headers.get_str("content-type"),
            Some("text/event-stream")
        );
        assert_eq!(head.headers.get_str("cache-control"), Some("no-store"));
        assert!(head.body.is_empty());
        assert_eq!(position_text(at(7, 0)), "7:0");
    }
}
