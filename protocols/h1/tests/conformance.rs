//! The inputs that every HTTP version refuses, or takes, alike: the table of
//! `zr_hcodec::conformance`, sent over HTTP/1.1. The carriers of HTTP/2 and
//! HTTP/3 run the same table in their tests.

mod support;

use support::{Harness, ok};
use zr_hcodec::conformance::{CASES, Case, Part};

/// Appends one field line to a request head.
fn field(head: &mut Vec<u8>, name: &str, value: &str) {
    head.extend_from_slice(name.as_bytes());
    head.extend_from_slice(b": ");
    head.extend_from_slice(value.as_bytes());
    head.extend_from_slice(b"\r\n");
}

/// The head of the request a case describes, and the length of the body
/// that goes with it.
fn request_of(case: &Case) -> (Vec<u8>, usize) {
    let mut head = b"POST /echo HTTP/1.1\r\n".to_vec();
    let body = match case.part {
        Part::Authority(authority) => {
            field(&mut head, "host", authority);
            0
        }
        Part::Field(name, value) => {
            field(&mut head, "host", "example.com");
            field(&mut head, name, value);
            0
        }
        Part::ContentLength(values, length) => {
            field(&mut head, "host", "example.com");
            for value in values {
                field(&mut head, "content-length", value);
            }
            length
        }
    };
    head.extend_from_slice(b"\r\n");
    (head, body)
}

#[test]
fn what_every_version_refuses_is_refused_at_the_head_and_the_rest_is_taken() {
    let mut wrong = Vec::new();
    for case in CASES {
        let (head, length) = request_of(case);
        let mut h = Harness::new();
        h.send(&head);
        let mut answer = String::from_utf8_lossy(&h.recv()).into_owned();
        // A request that is taken waits for its body, and only then is
        // answered.
        if answer.is_empty() && length > 0 {
            h.send(vec![b'x'; length]);
            answer = String::from_utf8_lossy(&h.recv()).into_owned();
        }
        let seen = h.script().requests.len();
        let refused = answer.starts_with("HTTP/1.1 400 ") && seen == 0;
        let taken = answer == ok(&"x".repeat(length)) && seen == 1;
        if !(if case.refused { refused } else { taken }) {
            wrong.push(format!("{case:?}: {answer:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}
