//! The inputs that every HTTP version refuses, or takes, alike: the table of
//! `zr_hcodec::conformance`, sent over HTTP/2. The carriers of HTTP/1.1 and
//! HTTP/3 run the same table in their tests.

use zero_rs_h2::H2Config;
use zr_hcodec::conformance::{CASES, Case, Part};

use crate::session::Session;
use crate::wire::code;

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
            let mut s = Session::open(H2Config::default());
            s.request(1, &fields, false);
            let at_head = s.exchange(1);
            let refused = at_head.reset == Some(code::PROTOCOL_ERROR)
                && at_head.heads.is_empty()
                && s.script().requests.is_empty();
            let mut taken = false;
            let mut after = None;
            if at_head.is_empty() {
                // A request that is taken waits for its body, and only then
                // is answered.
                s.upload(1, &vec![b'x'; length], true);
                let got = s.exchange(1);
                taken = s.script().requests.len() == 1
                    && got.reset.is_none()
                    && got.heads.len() == 1
                    && got.status() == 200
                    && got.body == vec![b'x'; length];
                after = Some(got);
            }
            if !(if case.refused { refused } else { taken }) {
                wrong.push(format!("{fields:?}: {at_head:?} then {after:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
