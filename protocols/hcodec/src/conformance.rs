//! Requests that every HTTP version refuses, or takes, alike.
//!
//! HTTP/1.1, HTTP/2 and HTTP/3 write a request each in their own way, but
//! much of what makes one malformed is the same in all three: a field name
//! that is not a token, a control character in a field value, an authority
//! with a byte that a URI does not allow there, a `content-length` that is
//! not one number. [`CASES`] lists such inputs and what becomes of each. The
//! tests of every carrier send each case over a connection, so the three are
//! held to one answer, and the tests of this crate hold
//! [`request_head`](crate::request::request_head) to it under the rules of
//! HTTP/2 and of HTTP/3.
//!
//! A case changes one part of a request that is otherwise well formed: a
//! `POST` of `/echo` at `example.com`, whose body is as long as its
//! `content-length` says and empty without one. A refused request is refused
//! at its head, before any of its body has come: HTTP/1.1 answers 400,
//! HTTP/2 resets the stream with PROTOCOL_ERROR and HTTP/3 with
//! H3_MESSAGE_ERROR. A request that is taken reaches the handler once its
//! body has come.
//!
//! Left out are the inputs on which the versions differ by their own rules:
//! uppercase letters in a field name, which HTTP/1.1 ignores; blanks at the
//! ends of a value, which HTTP/2 refuses and the others drop; a carriage
//! return or line feed, which ends a line of HTTP/1.1; an empty authority,
//! which HTTP/1.1 allows in `host`; a repeated `host` field, which HTTP/1.1
//! refuses even when the values agree; and the fields that are about one
//! connection.

/// The part of a request that a case is about.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Part {
    /// The authority of the request. HTTP/1.1 sends it as `host`. HTTP/2 and
    /// HTTP/3 send it as `:authority`, and are tried a second time with it
    /// in `host` alone.
    Authority(&'static str),
    /// A field, `name` and `value`, added after the others.
    Field(&'static str, &'static str),
    /// One `content-length` field for each value, and the length of the
    /// body that goes with them when the request is taken.
    ContentLength(&'static [&'static str], usize),
}

/// One input and what becomes of it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Case {
    /// What the case changes.
    pub part: Part,
    /// Whether the request is refused at its head. If not, it is taken.
    pub refused: bool,
}

const fn refused(part: Part) -> Case {
    Case {
        part,
        refused: true,
    }
}

const fn taken(part: Part) -> Case {
    Case {
        part,
        refused: false,
    }
}

/// Every case.
pub const CASES: &[Case] = &[
    // The authority holds what RFC 3986 section 3.2 allows there.
    taken(Part::Authority("example.com")),
    taken(Part::Authority("EXAMPLE.com:8443")),
    taken(Part::Authority("[2001:db8::1]:443")),
    taken(Part::Authority("192.0.2.1")),
    taken(Part::Authority("xn--exmple-cua.com")),
    taken(Part::Authority("a-b_c~d.example")),
    taken(Part::Authority("sub!$&'()*+;=.example")),
    taken(Part::Authority("%65xample.com")),
    refused(Part::Authority("exa\"mple.com")),
    refused(Part::Authority("example.com{1}")),
    refused(Part::Authority("a|b.example")),
    refused(Part::Authority("a\\b.example")),
    refused(Part::Authority("a^b.example")),
    refused(Part::Authority("<example.com>")),
    refused(Part::Authority("a`b.example")),
    refused(Part::Authority("ex\u{e4}mple.com")),
    refused(Part::Authority("a.example,b.example")),
    refused(Part::Authority("user@example.com")),
    refused(Part::Authority("a/b")),
    refused(Part::Authority("a?b")),
    refused(Part::Authority("a#b")),
    refused(Part::Authority("a b")),
    refused(Part::Authority("a\tb")),
    // A field name is a token, and a value has no control character.
    taken(Part::Field("x-test", "")),
    taken(Part::Field("x-test", "a b")),
    taken(Part::Field("x-test", "a\tb")),
    taken(Part::Field("x-test", "caf\u{e9}")),
    taken(Part::Field("x-test", "a,b;c=\"d\"")),
    taken(Part::Field("x-!#$%&'*+.^_`|~0", "v")),
    taken(Part::Field("cookie", "a=b")),
    refused(Part::Field("", "v")),
    refused(Part::Field("x y", "v")),
    refused(Part::Field("x\ty", "v")),
    refused(Part::Field("x(y)", "v")),
    refused(Part::Field("x\"y", "v")),
    refused(Part::Field("caf\u{e9}", "v")),
    refused(Part::Field("x-test", "a\0b")),
    refused(Part::Field("x-test", "a\x01b")),
    refused(Part::Field("x-test", "a\x1fb")),
    refused(Part::Field("x-test", "a\x7fb")),
    // `content-length` is one number, said once or the same every time.
    taken(Part::ContentLength(&["0"], 0)),
    taken(Part::ContentLength(&["5"], 5)),
    taken(Part::ContentLength(&["005"], 5)),
    taken(Part::ContentLength(&["5", "5"], 5)),
    taken(Part::ContentLength(&["5, 5"], 5)),
    refused(Part::ContentLength(&[""], 0)),
    refused(Part::ContentLength(&["4 2"], 0)),
    refused(Part::ContentLength(&["-1"], 0)),
    refused(Part::ContentLength(&["+1"], 0)),
    refused(Part::ContentLength(&["0x10"], 0)),
    refused(Part::ContentLength(&["1,"], 0)),
    refused(Part::ContentLength(&["5", "6"], 0)),
    refused(Part::ContentLength(&["5, 6"], 0)),
    refused(Part::ContentLength(&["18446744073709551616"], 0)),
];
