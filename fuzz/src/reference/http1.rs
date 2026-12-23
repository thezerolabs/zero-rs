//! A reader of HTTP/1.1 requests, written from the grammar of RFC 9112, RFC
//! 9110 and RFC 3986, to hold the server's HTTP/1.1 parser to: the
//! differential target `fuzz_h1_diff` gives both the same bytes.
//!
//! It shares no code with the server and calls none of its helpers. Where
//! an RFC lets a recipient choose, the choice made here is the one the
//! server documents, and each is named where it is made, with the clause
//! that allows it ([`read`]). Where an RFC says what a valid message is and
//! leaves no choice, this reader follows it, even where that refuses what
//! a lenient parser would take.
//!
//! The limits the server sets for itself (the longest head, the most field
//! lines, the longest method, the longest chunk-size line, the size of the
//! trailers) are given in [`Limits`]: an RFC allows a server limits of its
//! own, and the reader holds a request to the same ones.

/// The limits a server sets for itself.
#[derive(Copy, Clone, Debug)]
pub struct Limits {
    /// The most bytes of a head, from the start of the request line to the
    /// end of the empty line that ends the fields.
    pub max_head: usize,
    /// The most field lines in a head.
    pub max_fields: usize,
    /// The longest method taken; a longer one is not implemented (RFC 9112
    /// section 3: "SHOULD respond with a 501").
    pub max_method: usize,
    /// The longest chunk-size line, its extensions included but not its
    /// line feed.
    pub max_chunk_line: usize,
    /// The most hexadecimal digits of a chunk size, leading zeros counted.
    pub max_chunk_digits: usize,
    /// The most bytes of a trailer section.
    pub max_trailer_bytes: usize,
    /// The most field lines in a trailer section.
    pub max_trailers: usize,
}

/// One request read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The method.
    pub method: Vec<u8>,
    /// The authority: that of the request target in absolute form, or else
    /// the value of the `Host` field, or empty if there is neither.
    pub authority: Vec<u8>,
    /// The path: `*` for the asterisk form, `/` where the target has none.
    pub path: Vec<u8>,
    /// The query, without its `?`.
    pub query: Vec<u8>,
    /// The field lines, in order, with names in lower case and values
    /// without the whitespace around them.
    pub fields: Vec<(Vec<u8>, Vec<u8>)>,
    /// The body, once it has all come.
    pub body: Option<Vec<u8>>,
}

/// How reading a connection's bytes ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    /// The bytes ended between requests.
    Clean,
    /// A request said that the connection ends after it, or spoke HTTP/1.0;
    /// what follows it is not read.
    Closed,
    /// A request was refused, for the reason given: the server answers it
    /// with an error and ends the connection. The bytes ending in the
    /// middle of a request refuse it too, since nothing more can come.
    Refused(&'static str),
}

/// What was read from a connection's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    /// The requests whose heads were taken, in order. The last one's body
    /// may not have come.
    pub requests: Vec<Request>,
    /// How it ended.
    pub end: End,
    /// Where each empty line skipped before a request line starts.
    pub empty_lines: Vec<usize>,
    /// Where the reading stopped: the end of the bytes if they ended
    /// between requests, and otherwise where the last request starts, the
    /// one refused or the one that closed the connection.
    pub stopped_at: usize,
}

/// Reads every request in `bytes`, the whole of what a client sent on a
/// connection before it closed its side.
///
/// The choices made where an RFC allows more than one:
///
/// - Empty lines before a request line are skipped, any number of them
///   (RFC 9112 section 2.2: "SHOULD ignore at least one empty line").
/// - A line may end in a single LF, and a CR right before it is dropped
///   (section 2.2: "MAY recognize a single LF as a line terminator and
///   ignore any preceding CR"). In the framing of a chunked body only CRLF
///   ends a line.
/// - The request line is split on single spaces only: section 3 lets a
///   recipient take other whitespace too, and this does not.
/// - Whitespace before the first field line, and a field line that
///   continues another (obs-fold), refuse the request (section 2.2 and
///   section 5.2 allow that or dropping or joining the lines).
/// - A bare CR anywhere in the head refuses it (section 2.2 allows that or
///   replacing it with SP); so do a NUL and the other control characters
///   in a field value (RFC 9110 section 5.5 allows that, and requires it,
///   or replacing them, for CR, LF and NUL).
/// - `Content-Length` may be a list of the same number, repeated in one
///   line or over several (RFC 9110 section 8.6: "MAY either reject the
///   message as invalid or replace that invalid field value with a single
///   instance of the decimal value"). A number that does not fit 64 bits
///   refuses the request.
/// - A request with both `Content-Length` and `Transfer-Encoding` is
///   refused (RFC 9112 section 6.1: "MAY reject").
/// - A transfer coding other than `chunked` is not implemented, and is
///   refused (RFC 9112 section 6.1: "SHOULD respond with 501").
/// - An HTTP/1.0 request ends the connection after its response, with or
///   without `keep-alive` (RFC 9112 section 9.3 leaves persistence to the
///   server).
/// - Only `http` and `https` are taken in an absolute-form target: the
///   server is no proxy. A target URI with user information is refused
///   (RFC 9110 section 4.2.4: "SHOULD ... treat its presence as an
///   error").
/// - `CONNECT` is not implemented (RFC 9110 section 9.3.6 obliges no
///   server to), and neither is a method longer than [`Limits::max_method`].
/// - A comma in the authority, of the target or of `Host`, refuses the
///   request, though `reg-name` allows it: it is what joins two field lines
///   into one (RFC 9110 section 5.3), so two `Host` lines could pass as one.
///   A server need not serve every name.
/// - A chunk size is at most 16 hexadecimal digits, leading zeros counted,
///   a limit of the server's ([`Limits::max_chunk_digits`]).
/// - Chunk extensions are read no further than the server reads them
///   before it ignores them (`chunk_extensions`).
/// - An empty `Host` is taken, and the authority is then empty: RFC 9112
///   section 3.2 lets a client send one, and section 3.3 lets the server
///   decide what an empty authority means.
/// - An HTTP/1.1 version with a minor number other than 0 or 1 is refused,
///   as is any other version.
pub fn read(bytes: &[u8], limits: &Limits) -> Reading {
    let mut requests = Vec::new();
    let mut empty_lines = Vec::new();
    let mut at = 0;
    loop {
        while let Some(n) = empty_line(&bytes[at..]) {
            empty_lines.push(at);
            at += n;
        }
        let start = at;
        if at == bytes.len() {
            return Reading {
                requests,
                end: End::Clean,
                empty_lines,
                stopped_at: start,
            };
        }
        let head = match read_head(&bytes[at..], limits) {
            Ok(head) => head,
            Err(why) => {
                return Reading {
                    requests,
                    end: End::Refused(why),
                    empty_lines,
                    stopped_at: start,
                };
            }
        };
        at += head.len;
        let close = head.close;
        let framing = head.framing;
        requests.push(head.request);
        let body = match framing {
            Framing::Length(n) => match usize::try_from(n) {
                Ok(n) if bytes.len() - at >= n => {
                    let body = bytes[at..at + n].to_vec();
                    at += n;
                    Ok(body)
                }
                _ => Err("the body ends early"),
            },
            Framing::Chunked => read_chunked(bytes, &mut at, limits),
        };
        match body {
            Ok(body) => {
                requests.last_mut().expect("just pushed").body = Some(body);
            }
            Err(why) => {
                return Reading {
                    requests,
                    end: End::Refused(why),
                    empty_lines,
                    stopped_at: start,
                };
            }
        }
        if close {
            return Reading {
                requests,
                end: End::Closed,
                empty_lines,
                stopped_at: start,
            };
        }
    }
}

/// One slot in [`AllowingReading::requests`]: either a request accepted by the
/// reference reader or a request skipped because its target or host failed
/// with an allow-listed reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AllowedRequest {
    /// A request accepted by the reference reader.
    Accepted(Request),
    /// A request skipped for an allow-listed target or host reason after
    /// consuming its body framing.
    Allowed(&'static str),
}

/// What [`read_allowing`] read from a connection's bytes while continuing past
/// allow-listed target or host disagreements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowingReading {
    /// Accepted requests and allow-listed skips, in order.
    pub requests: Vec<AllowedRequest>,
    /// How it ended.
    pub end: End,
    /// Where each empty line skipped before a request line starts.
    pub empty_lines: Vec<usize>,
    /// Where reading stopped.
    pub stopped_at: usize,
}

/// Reads every request in `bytes` like [`read`], except that when a request's
/// target or `Host` field fails with a reason accepted by `allow`, it skips
/// that request's body framing, records [`AllowedRequest::Allowed`], and
/// continues comparing subsequent pipelined requests.
pub fn read_allowing(
    bytes: &[u8],
    limits: &Limits,
    allow: impl Fn(&'static str) -> bool,
) -> AllowingReading {
    let mut requests = Vec::new();
    let mut empty_lines = Vec::new();
    let mut at = 0;
    loop {
        while let Some(n) = empty_line(&bytes[at..]) {
            empty_lines.push(at);
            at += n;
        }
        let start = at;
        if at == bytes.len() {
            return AllowingReading {
                requests,
                end: End::Clean,
                empty_lines,
                stopped_at: start,
            };
        }
        let (slot, framing, close, len) = match read_head_allowing(&bytes[at..], limits, &allow) {
            Ok(head) => head,
            Err(why) => {
                return AllowingReading {
                    requests,
                    end: End::Refused(why),
                    empty_lines,
                    stopped_at: start,
                };
            }
        };
        at += len;
        let body = match framing {
            Framing::Length(n) => match usize::try_from(n) {
                Ok(n) if bytes.len() - at >= n => {
                    let body = bytes[at..at + n].to_vec();
                    at += n;
                    Ok(body)
                }
                _ => Err("the body ends early"),
            },
            Framing::Chunked => read_chunked(bytes, &mut at, limits),
        };
        match (slot, body) {
            (AllowedRequest::Accepted(mut req), Ok(body)) => {
                req.body = Some(body);
                requests.push(AllowedRequest::Accepted(req));
            }
            (AllowedRequest::Allowed(why), Ok(_)) => {
                requests.push(AllowedRequest::Allowed(why));
            }
            (AllowedRequest::Accepted(req), Err(why)) => {
                requests.push(AllowedRequest::Accepted(req));
                return AllowingReading {
                    requests,
                    end: End::Refused(why),
                    empty_lines,
                    stopped_at: start,
                };
            }
            (AllowedRequest::Allowed(allowed_why), Err(why)) => {
                requests.push(AllowedRequest::Allowed(allowed_why));
                return AllowingReading {
                    requests,
                    end: End::Refused(why),
                    empty_lines,
                    stopped_at: start,
                };
            }
        }
        if close {
            return AllowingReading {
                requests,
                end: End::Closed,
                empty_lines,
                stopped_at: start,
            };
        }
    }
}

/// The length of the empty line at the front of `bytes`, if there is one.
fn empty_line(bytes: &[u8]) -> Option<usize> {
    if bytes.starts_with(b"\r\n") {
        Some(2)
    } else if bytes.starts_with(b"\n") {
        Some(1)
    } else {
        None
    }
}

/// How a body is delimited.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Framing {
    Length(u64),
    Chunked,
}

/// A head read.
struct Head {
    request: Request,
    framing: Framing,
    close: bool,
    /// Its length in bytes, its last empty line included.
    len: usize,
}

/// The lines of a head: each without its line ending, and the length of
/// the head. `Err` if the bytes end before the empty line that ends it.
fn head_lines(bytes: &[u8], max_head: usize) -> Result<(Vec<&[u8]>, usize), &'static str> {
    let mut lines = Vec::new();
    let mut at = 0;
    loop {
        let Some(lf) = bytes[at..].iter().position(|&b| b == b'\n') else {
            return Err(if bytes.len() > max_head {
                "the head is longer than the limit"
            } else {
                "the head ends early"
            });
        };
        let end = at + lf + 1;
        if end > max_head {
            return Err("the head is longer than the limit");
        }
        let mut line = &bytes[at..at + lf];
        if let [rest @ .., b'\r'] = line {
            line = rest;
        }
        at = end;
        if line.is_empty() {
            return Ok((lines, at));
        }
        lines.push(line);
    }
}

fn read_head(bytes: &[u8], limits: &Limits) -> Result<Head, &'static str> {
    let (lines, len) = head_lines(bytes, limits.max_head)?;
    let (line, field_lines) = lines.split_first().ok_or("no request line")?;
    if line.contains(&b'\r') {
        return Err("a bare CR in the request line");
    }
    let mut parts = line.split(|&b| b == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("the request line is not three parts split by single spaces");
    };
    if !is_token(method) {
        return Err("the method is not a token");
    }
    let http10 = match version {
        b"HTTP/1.1" => false,
        b"HTTP/1.0" => true,
        _ => return Err("not HTTP/1.0 or HTTP/1.1"),
    };
    if field_lines.len() > limits.max_fields {
        return Err("more field lines than the limit");
    }
    let mut fields = Vec::with_capacity(field_lines.len());
    for line in field_lines {
        fields.push(field_line(line)?);
    }
    if method.len() > limits.max_method {
        return Err("a method longer than any implemented");
    }
    if method == b"CONNECT" {
        return Err("CONNECT is not implemented");
    }
    let target = request_target(target, method)?;
    let host = host(&fields, http10)?;
    let framing = framing(&fields, http10)?;
    let close = http10 || has_option(&fields, b"connection", b"close");
    let authority = target.authority.or(host).unwrap_or_default();
    Ok(Head {
        request: Request {
            method: method.to_vec(),
            authority,
            path: target.path,
            query: target.query,
            fields,
            body: None,
        },
        framing,
        close,
        len,
    })
}

fn read_head_allowing(
    bytes: &[u8],
    limits: &Limits,
    allow: &impl Fn(&'static str) -> bool,
) -> Result<(AllowedRequest, Framing, bool, usize), &'static str> {
    let (lines, len) = head_lines(bytes, limits.max_head)?;
    let (line, field_lines) = lines.split_first().ok_or("no request line")?;
    if line.contains(&b'\r') {
        return Err("a bare CR in the request line");
    }
    let mut parts = line.split(|&b| b == b' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("the request line is not three parts split by single spaces");
    };
    if !is_token(method) {
        return Err("the method is not a token");
    }
    let http10 = match version {
        b"HTTP/1.1" => false,
        b"HTTP/1.0" => true,
        _ => return Err("not HTTP/1.0 or HTTP/1.1"),
    };
    if field_lines.len() > limits.max_fields {
        return Err("more field lines than the limit");
    }
    let mut fields = Vec::with_capacity(field_lines.len());
    for line in field_lines {
        fields.push(field_line(line)?);
    }
    if method.len() > limits.max_method {
        return Err("a method longer than any implemented");
    }
    if method == b"CONNECT" {
        return Err("CONNECT is not implemented");
    }
    let mut allowed_reason = None;
    let target = match request_target(target, method) {
        Ok(target) => Some(target),
        Err(why) if allow(why) => {
            allowed_reason = Some(why);
            None
        }
        Err(why) => return Err(why),
    };
    let host = match host(&fields, http10) {
        Ok(host) => Some(host),
        Err(why) if allow(why) => {
            if allowed_reason.is_none() {
                allowed_reason = Some(why);
            }
            None
        }
        Err(why) => return Err(why),
    };
    let framing = framing(&fields, http10)?;
    let close = http10 || has_option(&fields, b"connection", b"close");
    let slot = match (allowed_reason, target, host) {
        (Some(why), _, _) => AllowedRequest::Allowed(why),
        (None, Some(target), Some(host)) => {
            let authority = target.authority.or(host).unwrap_or_default();
            AllowedRequest::Accepted(Request {
                method: method.to_vec(),
                authority,
                path: target.path,
                query: target.query,
                fields,
                body: None,
            })
        }
        _ => unreachable!("no allow-listed reason means both target and host succeeded"),
    };
    Ok((slot, framing, close, len))
}

/// One field line: `field-name ":" OWS field-value OWS` (RFC 9112 section
/// 5), the name in lower case and the value without the whitespace around
/// it.
fn field_line(line: &[u8]) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    if matches!(line.first(), Some(b' ' | b'\t')) {
        return Err("a field line starts with whitespace");
    }
    let colon = line
        .iter()
        .position(|&b| b == b':')
        .ok_or("a field line has no colon")?;
    let name = &line[..colon];
    if !is_token(name) {
        return Err("a field name is not a token");
    }
    let value = trim_ows(&line[colon + 1..]);
    if !value
        .iter()
        .all(|&b| is_field_vchar(b) || b == b' ' || b == b'\t')
    {
        return Err("a field value holds a byte no field value may");
    }
    Ok((name.to_ascii_lowercase(), value.to_vec()))
}

/// `value` without the spaces and tabs at either end.
fn trim_ows(value: &[u8]) -> &[u8] {
    let ows = |b: &u8| *b == b' ' || *b == b'\t';
    let start = value.iter().position(|b| !ows(b)).unwrap_or(value.len());
    let end = value.iter().rposition(|b| !ows(b)).map_or(start, |i| i + 1);
    &value[start..end]
}

/// `tchar` (RFC 9110 section 5.6.2).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// `token = 1*tchar`.
fn is_token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|&b| is_tchar(b))
}

/// `field-vchar = VCHAR / obs-text` (RFC 9110 section 5.5).
fn is_field_vchar(b: u8) -> bool {
    (0x21..=0x7e).contains(&b) || b >= 0x80
}

/// What a request target says.
struct Target {
    authority: Option<Vec<u8>>,
    path: Vec<u8>,
    query: Vec<u8>,
}

/// The request target (RFC 9112 section 3.2): the origin form, the
/// absolute form, or the asterisk form for `OPTIONS`. The authority form
/// is `CONNECT`'s, which is refused before this.
fn request_target(target: &[u8], method: &[u8]) -> Result<Target, &'static str> {
    if target == b"*" {
        if method != b"OPTIONS" {
            return Err("the asterisk form for a method other than OPTIONS");
        }
        return Ok(Target {
            authority: None,
            path: b"*".to_vec(),
            query: Vec::new(),
        });
    }
    if target.first() == Some(&b'/') {
        let (path, query) = split_query(target);
        if !is_absolute_path(path) {
            return Err("the path of an origin-form target is not an absolute path");
        }
        if !is_query(query) {
            return Err("the query of the target is not a query");
        }
        return Ok(Target {
            authority: None,
            path: path.to_vec(),
            query: query.to_vec(),
        });
    }
    // absolute-form = absolute-URI, and for http and https
    // http-URI = "http" "://" authority path-abempty [ "?" query ]
    let colon = target
        .iter()
        .position(|&b| b == b':')
        .ok_or("the target is in no form")?;
    let scheme = &target[..colon];
    if !scheme.eq_ignore_ascii_case(b"http") && !scheme.eq_ignore_ascii_case(b"https") {
        return Err("the target names a scheme other than http and https");
    }
    let rest = target[colon + 1..]
        .strip_prefix(b"//")
        .ok_or("an http target with no authority")?;
    let end = rest
        .iter()
        .position(|&b| b == b'/' || b == b'?' || b == b'#')
        .unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains(&b'@') {
        return Err("the target holds user information");
    }
    if authority.contains(&b',') {
        return Err("a comma in the authority");
    }
    let host = uri_host_port(authority).ok_or("the authority of the target is not valid")?;
    if host.is_empty() {
        return Err("an http target with an empty host");
    }
    let (path, query) = split_query(&rest[end..]);
    if !path.is_empty() && !is_absolute_path(path) {
        return Err("the path of an absolute-form target is not path-abempty");
    }
    if !is_query(query) {
        return Err("the query of the target is not a query");
    }
    Ok(Target {
        authority: Some(authority.to_vec()),
        path: if path.is_empty() {
            // RFC 3986 section 6.2.3: an empty path is "/" for http.
            b"/".to_vec()
        } else {
            path.to_vec()
        },
        query: query.to_vec(),
    })
}

/// Splits at the first `?`: what comes before it, and the query after it.
fn split_query(s: &[u8]) -> (&[u8], &[u8]) {
    match s.iter().position(|&b| b == b'?') {
        Some(mark) => (&s[..mark], &s[mark + 1..]),
        None => (s, &[]),
    }
}

/// `unreserved` (RFC 3986 section 2.3).
fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~".contains(&b)
}

/// `sub-delims` (RFC 3986 section 2.2).
fn is_sub_delim(b: u8) -> bool {
    b"!$&'()*+,;=".contains(&b)
}

/// Whether every byte of `s` is one `allowed` takes or part of a
/// `pct-encoded` (RFC 3986 section 2.1).
fn chars_or_escapes(s: &[u8], allowed: impl Fn(u8) -> bool) -> bool {
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'%' {
            if !(i + 2 < s.len() && s[i + 1].is_ascii_hexdigit() && s[i + 2].is_ascii_hexdigit()) {
                return false;
            }
            i += 3;
        } else if allowed(s[i]) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// `pchar` without `pct-encoded`.
fn is_pchar(b: u8) -> bool {
    is_unreserved(b) || is_sub_delim(b) || b == b':' || b == b'@'
}

/// `absolute-path = 1*( "/" segment )`, `segment = *pchar`.
fn is_absolute_path(s: &[u8]) -> bool {
    s.first() == Some(&b'/') && chars_or_escapes(s, |b| is_pchar(b) || b == b'/')
}

/// `query = *( pchar / "/" / "?" )`.
fn is_query(s: &[u8]) -> bool {
    chars_or_escapes(s, |b| is_pchar(b) || b == b'/' || b == b'?')
}

/// The host of `uri-host [ ":" port ]` (RFC 9110 section 4.2.1, RFC 3986
/// section 3.2.2), or `None` if `s` is not one. The host may be empty.
fn uri_host_port(s: &[u8]) -> Option<&[u8]> {
    let (host, rest) = if s.first() == Some(&b'[') {
        let close = s.iter().position(|&b| b == b']')?;
        let literal = &s[1..close];
        if !is_ipv6(literal) && !is_ipv_future(literal) {
            return None;
        }
        (&s[..close + 1], &s[close + 1..])
    } else {
        let end = s.iter().position(|&b| b == b':').unwrap_or(s.len());
        let host = &s[..end];
        if !chars_or_escapes(host, |b| is_unreserved(b) || is_sub_delim(b)) {
            return None;
        }
        (host, &s[end..])
    };
    match rest {
        [] => Some(host),
        [b':', port @ ..] if port.iter().all(u8::is_ascii_digit) => Some(host),
        _ => None,
    }
}

/// `IPvFuture = "v" 1*HEXDIG "." 1*( unreserved / sub-delims / ":" )`.
fn is_ipv_future(s: &[u8]) -> bool {
    let Some(rest) = s.strip_prefix(b"v").or_else(|| s.strip_prefix(b"V")) else {
        return false;
    };
    let Some(dot) = rest.iter().position(|&b| b == b'.') else {
        return false;
    };
    let (hex, tail) = (&rest[..dot], &rest[dot + 1..]);
    !hex.is_empty()
        && hex.iter().all(u8::is_ascii_hexdigit)
        && !tail.is_empty()
        && tail
            .iter()
            .all(|&b| is_unreserved(b) || is_sub_delim(b) || b == b':')
}

/// `IPv6address` (RFC 3986 section 3.2.2): eight groups of 16 bits, the
/// last two of which may be written as an IPv4 address, with one run of
/// groups left out at most, written `::`.
fn is_ipv6(s: &[u8]) -> bool {
    /// The 16-bit groups `part` stands for, or `None` if it is not a run
    /// of `h16` split by colons with an optional `ls32` IPv4 tail.
    fn groups(part: &[u8], last: bool) -> Option<usize> {
        if part.is_empty() {
            return Some(0);
        }
        let pieces: Vec<&[u8]> = part.split(|&b| b == b':').collect();
        let mut count = 0;
        for (i, piece) in pieces.iter().enumerate() {
            if last && i == pieces.len() - 1 && piece.contains(&b'.') {
                if !is_ipv4(piece) {
                    return None;
                }
                count += 2;
            } else if (1..=4).contains(&piece.len()) && piece.iter().all(u8::is_ascii_hexdigit) {
                count += 1;
            } else {
                return None;
            }
        }
        Some(count)
    }
    let gap = s.windows(2).position(|w| w == b"::");
    match gap {
        None => groups(s, true) == Some(8),
        Some(at) => {
            let (before, after) = (&s[..at], &s[at + 2..]);
            if after.windows(2).any(|w| w == b"::") {
                return false;
            }
            match (groups(before, false), groups(after, true)) {
                (Some(b), Some(a)) => b + a <= 7,
                _ => false,
            }
        }
    }
}

/// `IPv4address`, four `dec-octet` split by dots: 0 to 255 with no leading
/// zero.
fn is_ipv4(s: &[u8]) -> bool {
    let octets: Vec<&[u8]> = s.split(|&b| b == b'.').collect();
    octets.len() == 4
        && octets.iter().all(|o| {
            !o.is_empty()
                && o.len() <= 3
                && o.iter().all(u8::is_ascii_digit)
                && (o.len() == 1 || o[0] != b'0')
                && o.iter().fold(0u32, |n, &d| n * 10 + u32::from(d - b'0')) <= 255
        })
}

/// The values of the fields named `name`, in order.
fn values<'a>(fields: &'a [(Vec<u8>, Vec<u8>)], name: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    fields
        .iter()
        .filter(move |(n, _)| n == name)
        .map(|(_, v)| &v[..])
}

/// The authority the `Host` field gives (RFC 9112 section 3.2): an
/// HTTP/1.1 request has exactly one, no request has two, and its value is
/// `uri-host [ ":" port ]`.
fn host(fields: &[(Vec<u8>, Vec<u8>)], http10: bool) -> Result<Option<Vec<u8>>, &'static str> {
    let mut hosts = values(fields, b"host");
    let first = hosts.next();
    if hosts.next().is_some() {
        return Err("more than one host field line");
    }
    match first {
        None if http10 => Ok(None),
        None => Err("an HTTP/1.1 request with no host"),
        Some(host) => {
            if host.contains(&b',') {
                return Err("a comma in the host");
            }
            if uri_host_port(host).is_none() {
                return Err("the host is not uri-host with an optional port");
            }
            Ok(Some(host.to_vec()))
        }
    }
}

/// The elements of the comma-separated lists of the fields named `name`
/// (RFC 9110 section 5.6.1), without the whitespace around them, empty ones
/// left out.
fn list<'a>(fields: &'a [(Vec<u8>, Vec<u8>)], name: &'a [u8]) -> Vec<&'a [u8]> {
    values(fields, name)
        .flat_map(|v| v.split(|&b| b == b','))
        .map(trim_ows)
        .filter(|e| !e.is_empty())
        .collect()
}

/// Whether a field named `name` lists `option`, as a token, in any case.
fn has_option(fields: &[(Vec<u8>, Vec<u8>)], name: &[u8], option: &[u8]) -> bool {
    list(fields, name)
        .iter()
        .any(|e| e.eq_ignore_ascii_case(option))
}

/// How the body is delimited (RFC 9112 section 6).
fn framing(fields: &[(Vec<u8>, Vec<u8>)], http10: bool) -> Result<Framing, &'static str> {
    let has_length = values(fields, b"content-length").next().is_some();
    if values(fields, b"transfer-encoding").next().is_some() {
        if has_length {
            return Err("both content-length and transfer-encoding");
        }
        if http10 {
            // Section 6.1: "MUST treat the message as if the framing is
            // faulty".
            return Err("transfer-encoding in an HTTP/1.0 request");
        }
        let codings = list(fields, b"transfer-encoding");
        // transfer-coding = token *( OWS ";" OWS transfer-parameter );
        // chunked has no parameters.
        let chunked = |c: &[u8]| c.eq_ignore_ascii_case(b"chunked");
        match codings.last() {
            Some(&last) if chunked(last) => {}
            // Section 6.1: "MUST respond with the 400 status code".
            _ => return Err("chunked is not the final transfer coding"),
        }
        if codings.iter().filter(|&&c| chunked(c)).count() > 1 {
            return Err("chunked applied more than once");
        }
        if codings.len() > 1 {
            return Err("a transfer coding other than chunked");
        }
        return Ok(Framing::Chunked);
    }
    // Content-Length = 1*DIGIT (RFC 9110 section 8.6), here also a list of
    // the same number.
    let mut length = None;
    for value in values(fields, b"content-length") {
        for item in value.split(|&b| b == b',') {
            let digits = trim_ows(item);
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                return Err("a content-length that is not a number");
            }
            let n = digits.iter().try_fold(0u64, |n, &d| {
                n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
            });
            let n = n.ok_or("a content-length past 64 bits")?;
            if length.is_some_and(|known| known != n) {
                return Err("content-length values that differ");
            }
            length = Some(n);
        }
    }
    Ok(Framing::Length(length.unwrap_or(0)))
}

/// A chunked body (RFC 9112 section 7.1), from `at`; moves `at` past it.
///
/// ```text
/// chunked-body   = *chunk last-chunk trailer-section CRLF
/// chunk          = chunk-size [ chunk-ext ] CRLF chunk-data CRLF
/// chunk-size     = 1*HEXDIG
/// last-chunk     = 1*("0") [ chunk-ext ] CRLF
/// chunk-ext      = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )
/// ```
fn read_chunked(bytes: &[u8], at: &mut usize, limits: &Limits) -> Result<Vec<u8>, &'static str> {
    let mut body = Vec::new();
    loop {
        let rest = &bytes[*at..];
        let window = &rest[..rest.len().min(limits.max_chunk_line)];
        let Some(lf) = window.iter().position(|&b| b == b'\n') else {
            return Err(if rest.len() >= limits.max_chunk_line {
                "a chunk-size line longer than the limit"
            } else {
                "the body ends early"
            });
        };
        let line = window[..lf]
            .strip_suffix(b"\r")
            .ok_or("a chunk-size line that does not end in CRLF")?;
        let size = chunk_size(line, limits.max_chunk_digits)?;
        *at += lf + 1;
        if size == 0 {
            break;
        }
        let size = usize::try_from(size).map_err(|_| "the body ends early")?;
        if bytes.len() - *at < size {
            return Err("the body ends early");
        }
        body.extend_from_slice(&bytes[*at..*at + size]);
        *at += size;
        match &bytes[*at..] {
            [b'\r', b'\n', ..] => *at += 2,
            [] | [b'\r'] => return Err("the body ends early"),
            _ => return Err("chunk data not followed by CRLF"),
        }
    }
    trailers(bytes, at, limits)?;
    Ok(body)
}

/// The size of a chunk-size line without its CRLF, checking its extensions.
fn chunk_size(line: &[u8], max_digits: usize) -> Result<u64, &'static str> {
    let digits = line
        .iter()
        .position(|b| !b.is_ascii_hexdigit())
        .unwrap_or(line.len());
    if digits == 0 {
        return Err("a chunk size with no digits");
    }
    if digits > max_digits {
        return Err("a chunk size of more digits than the limit");
    }
    // Leading zeros are allowed; the value must fit 64 bits.
    let significant = line[..digits]
        .iter()
        .position(|&b| b != b'0')
        .map_or(&line[..0], |i| &line[i..digits]);
    if significant.len() > 16 {
        return Err("a chunk size past 64 bits");
    }
    let size = significant.iter().fold(0u64, |n, &b| {
        (n << 4) | u64::from((b as char).to_digit(16).expect("a hex digit"))
    });
    chunk_extensions(&line[digits..])?;
    Ok(size)
}

/// What follows the size on a chunk-size line: nothing, or extensions
/// (`chunk-ext = *( BWS ";" BWS chunk-ext-name [ BWS "=" BWS chunk-ext-val ] )`).
///
/// The server ignores extensions, as RFC 9112 section 7.1.1 has it ignore
/// those it does not know, and reads no further into them than this: they
/// start with a `;`, after blanks if any, and hold no control character
/// (the recovery RFC 9110 section 2.4 allows: "a recipient MAY attempt to
/// recover a usable protocol element from an invalid construct"). Blanks
/// with no `;` after them are refused.
fn chunk_extensions(s: &[u8]) -> Result<(), &'static str> {
    let blanks = s.iter().take_while(|&&b| b == b' ' || b == b'\t').count();
    if s.is_empty() {
        return Ok(());
    }
    if s.get(blanks) != Some(&b';') {
        return Err("a chunk size followed by something other than an extension");
    }
    if !s
        .iter()
        .all(|&b| b == b'\t' || is_field_vchar(b) || b == b' ')
    {
        return Err("a control character in a chunk extension");
    }
    Ok(())
}

/// The trailer section and the empty line that ends the body (RFC 9112
/// section 7.1.2), from `at`; moves `at` past it. Trailer fields are read
/// as field lines and dropped.
fn trailers(bytes: &[u8], at: &mut usize, limits: &Limits) -> Result<(), &'static str> {
    let rest = &bytes[*at..];
    let mut count = 0;
    let mut i = 0;
    loop {
        let Some(lf) = rest[i..].iter().position(|&b| b == b'\n') else {
            return Err(if rest.len() >= limits.max_trailer_bytes {
                "a trailer section longer than the limit"
            } else {
                "the body ends early"
            });
        };
        let end = i + lf + 1;
        if end > limits.max_trailer_bytes {
            return Err("a trailer section longer than the limit");
        }
        let mut line = &rest[i..i + lf];
        if let [before @ .., b'\r'] = line {
            line = before;
        }
        i = end;
        if line.is_empty() {
            *at += i;
            return Ok(());
        }
        if line.contains(&b'\r') {
            return Err("a bare CR in a trailer field line");
        }
        count += 1;
        if count > limits.max_trailers {
            return Err("more trailer field lines than the limit");
        }
        field_line(line)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_head: 16 * 1024,
        max_fields: 64,
        max_method: 32,
        max_chunk_line: 1024,
        max_chunk_digits: 16,
        max_trailer_bytes: 8 * 1024,
        max_trailers: 32,
    };

    fn one(text: &[u8]) -> Request {
        let reading = read(text, &LIMITS);
        assert_eq!(reading.end, End::Clean, "{reading:?}");
        assert_eq!(reading.requests.len(), 1);
        reading.requests.into_iter().next().unwrap()
    }

    fn refused(text: &[u8]) -> &'static str {
        match read(text, &LIMITS).end {
            End::Refused(why) => why,
            other => panic!("not refused: {other:?}"),
        }
    }

    #[test]
    fn the_example_of_rfc_9112_section_3_3_is_read() {
        let r = one(b"GET /pub/WWW/TheProject.html HTTP/1.1\r\nHost: www.example.org\r\n\r\n");
        assert_eq!(r.method, b"GET");
        assert_eq!(r.authority, b"www.example.org");
        assert_eq!(r.path, b"/pub/WWW/TheProject.html");
        assert_eq!(r.query, b"");
        assert_eq!(r.body, Some(Vec::new()));
        let r = one(b"OPTIONS * HTTP/1.1\r\nHost: www.example.org:8080\r\n\r\n");
        assert_eq!(r.path, b"*");
        assert_eq!(r.authority, b"www.example.org:8080");
    }

    #[test]
    fn the_absolute_form_names_the_authority() {
        let r = one(b"GET http://www.example.org/where?q=now HTTP/1.1\r\nHost: other\r\n\r\n");
        assert_eq!(r.authority, b"www.example.org");
        assert_eq!(r.path, b"/where");
        assert_eq!(r.query, b"q=now");
        let r = one(b"GET https://[2001:db8::7]:443 HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(r.authority, b"[2001:db8::7]:443");
        assert_eq!(r.path, b"/");
    }

    #[test]
    fn fields_are_read_in_order_with_their_whitespace_trimmed() {
        let r =
            one(b"POST /a HTTP/1.1\nHost: h\nX-One:  two \t\nX-One:\r\nContent-Length: 3\n\nabc");
        assert_eq!(
            r.fields,
            vec![
                (b"host".to_vec(), b"h".to_vec()),
                (b"x-one".to_vec(), b"two".to_vec()),
                (b"x-one".to_vec(), Vec::new()),
                (b"content-length".to_vec(), b"3".to_vec()),
            ]
        );
        assert_eq!(r.body, Some(b"abc".to_vec()));
    }

    #[test]
    fn a_chunked_body_is_joined_and_its_trailers_dropped() {
        let r = one(
            b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n\
              4;ext=\"q\\\"v\"\r\nWiki\r\n05\r\npedia\r\n0\r\nT: v\r\n\r\n",
        );
        assert_eq!(r.body, Some(b"Wikipedia".to_vec()));
    }

    #[test]
    fn pipelined_requests_are_all_read_until_one_closes() {
        let reading = read(
            b"\r\nGET /1 HTTP/1.1\r\nHost: h\r\n\r\nGET /2 HTTP/1.1\r\nHost: h\r\nConnection: x, Close\r\n\r\nGET /3 HTTP/1.1\r\n",
            &LIMITS,
        );
        assert_eq!(reading.requests.len(), 2);
        assert_eq!(reading.end, End::Closed);
        assert_eq!(reading.empty_lines, vec![0]);
        assert_eq!(
            reading.stopped_at, 30,
            "the request that closes starts there"
        );
        let reading = read(b"\n\r\nGET / HTTP/1.1\nHost: h\n\n\r\n\n", &LIMITS);
        assert_eq!(reading.end, End::Clean);
        assert_eq!(reading.empty_lines, vec![0, 1, 27, 29]);
        assert_eq!(reading.stopped_at, 30, "the end of the bytes");
        let reading = read(
            b"\r\nGET / HTTP/1.1\r\nHost: h\r\n\r\nGET /\x7f HTTP/1.1\r\n\r\n",
            &LIMITS,
        );
        assert!(matches!(reading.end, End::Refused(_)));
        assert_eq!(reading.stopped_at, 29, "the request refused starts there");
    }

    #[test]
    fn what_the_grammar_does_not_allow_is_refused() {
        for text in [
            &b"GET /a b HTTP/1.1\r\nHost: h\r\n\r\n"[..],
            b"GET  / HTTP/1.1\r\nHost: h\r\n\r\n",
            b"GET / HTTP/1.2\r\nHost: h\r\n\r\n",
            b"GET / http/1.1\r\nHost: h\r\n\r\n",
            b"GET /a#b HTTP/1.1\r\nHost: h\r\n\r\n",
            b"GET /a%zz HTTP/1.1\r\nHost: h\r\n\r\n",
            b"GET /\"x\" HTTP/1.1\r\nHost: h\r\n\r\n",
            b"GET * HTTP/1.1\r\nHost: h\r\n\r\n",
            b"GET / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: a:b:c\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: [::1\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: u@h\r\n\r\n",
            b"GET http://u@h/ HTTP/1.1\r\nHost: h\r\n\r\n",
            b"GET http:///x HTTP/1.1\r\nHost: h\r\n\r\n",
            b"GET ftp://h/ HTTP/1.1\r\nHost: h\r\n\r\n",
            b"GET / HTTP/1.1\r\n Host: h\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost : h\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\nX: a\r\n b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\nX: a\rb\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\nX: a\x00b\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 1, 2\r\n\r\nab",
            b"GET / HTTP/1.1\r\nHost: h\r\nContent-Length: +1\r\n\r\na",
            b"GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"GET / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n1 x\r\na\r\n0\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n1\na\r\n0\r\n\r\n",
            b"CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nab",
            b"GET / HTTP/1.1\r\nHost: h\r\n",
        ] {
            refused(text);
        }
    }

    #[test]
    fn addresses_are_read_as_rfc_3986_writes_them() {
        for good in [
            &b"::"[..],
            b"::1",
            b"1::",
            b"1:2:3:4:5:6:7:8",
            b"1:2:3:4:5:6:1.2.3.4",
            b"::ffff:192.0.2.1",
            b"1:2:3:4:5:6:7::",
            b"fe80::1:2",
        ] {
            assert!(is_ipv6(good), "{}", String::from_utf8_lossy(good));
        }
        for bad in [
            &b""[..],
            b":",
            b":::",
            b"1:2:3:4:5:6:7:8:9",
            b"1:2:3:4:5:6:7",
            b"1::2::3",
            b"12345::",
            b"1:2:3:4:5:6:7:1.2.3.4",
            b"::1.2.3",
            b"::01.2.3.4",
            b"::256.2.3.4",
            b"1:",
        ] {
            assert!(!is_ipv6(bad), "{}", String::from_utf8_lossy(bad));
        }
    }
}
