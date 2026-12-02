//! The inputs that every HTTP version refuses, or takes, alike: the table of
//! `zr_hcodec::conformance`, sent over HTTP/3. The carriers of HTTP/1.1 and
//! HTTP/2 run the same table in their tests.

mod support;

use support::*;
use zero_rs_h3::error::H3_MESSAGE_ERROR;
use zr_hcodec::conformance::{CASES, Case, Part};

/// The requests a case describes, as fields, and the length of the body
/// that goes with them: one with the authority in `:authority` and, for a
/// case about the authority, one more with it in `host` only.
fn requests_of(case: &Case) -> Vec<(Vec<(&'static str, &'static str)>, usize)> {
    let base = |authority: &'static str| {
        vec![
            (":method", "POST"),
            (":scheme", "https"),
            (":authority", authority),
            (":path", "/echo"),
        ]
    };
    match case.part {
        Part::Authority(authority) => {
            let mut by_host = base(authority);
            by_host.remove(2);
            by_host.push(("host", authority));
            vec![(base(authority), 0), (by_host, 0)]
        }
        Part::Field(name, value) => {
            let mut fields = base("example.com");
            fields.push((name, value));
            vec![(fields, 0)]
        }
        Part::ContentLength(values, length) => {
            let mut fields = base("example.com");
            fields.extend(values.iter().map(|value| ("content-length", *value)));
            vec![(fields, length)]
        }
    }
}

#[test]
fn what_every_version_refuses_is_refused_at_the_head_and_the_rest_is_taken() {
    let mut wrong = Vec::new();
    for case in CASES {
        for (fields, length) in requests_of(case) {
            let mut h = Harness::new();
            let stream = h.begin(&headers(&fields));
            let at_head = h.resets(stream);
            let refused = at_head == [H3_MESSAGE_ERROR] && h.script().requests.is_empty();
            let mut taken = false;
            let mut after = None;
            if at_head.is_empty() {
                // A request that is taken waits for its body, and only then
                // is answered.
                if length > 0 {
                    h.write(stream, &data(&vec![b'x'; length]));
                }
                h.finish(stream);
                let inbox = h.read(stream);
                taken = h.script().requests.len() == 1
                    && inbox.tail == Tail::Finished
                    && message(&inbox.bytes).status == 200
                    && message(&inbox.bytes).body == vec![b'x'; length];
                after = Some(inbox.tail);
            }
            if !(if case.refused { refused } else { taken }) {
                wrong.push(format!("{fields:?}: {at_head:?} then {after:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
