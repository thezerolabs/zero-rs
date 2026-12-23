//! Parsing: the request head and the chunked transfer coding.
//!
//! Everything here is a pure function of the bytes it is given. Nothing
//! allocates more than the limits it is passed allow, and malformed input is
//! reported as a [`Reject`] carrying the status to answer with.

use bytes::{Buf, Bytes, BytesMut};
use zr_hcodec::request::{content_length, valid_authority};
use zr_http::{Headers, HttpRequest, Version};

/// The longest method accepted. Longer ones are answered 501.
const MAX_METHOD: usize = 32;

/// The longest chunk-size line accepted, extensions included.
const MAX_CHUNK_LINE: usize = 1024;

/// Header slot count kept on the stack before falling back to a heap `Vec`.
/// Matches the default [`crate::H1Config::max_headers`].
const STACK_HEADERS: usize = 64;

/// Why the carrier turns a request down, and the status that says so.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Reject {
    /// The status code of the answer.
    pub status: u16,
    /// A short explanation, sent as the body.
    pub detail: &'static str,
    /// The request may succeed if sent again in a second: the answer says
    /// so in `retry-after`, and in milliseconds in `zr-retry-after-ms`.
    pub for_now: bool,
}

impl Reject {
    /// A rejection with a status and an explanation.
    pub(crate) const fn new(status: u16, detail: &'static str) -> Reject {
        Reject {
            status,
            detail,
            for_now: false,
        }
    }

    /// A rejection of a request that may succeed if sent again in a second.
    pub(crate) const fn for_now(status: u16, detail: &'static str) -> Reject {
        Reject {
            status,
            detail,
            for_now: true,
        }
    }
}

/// How the body of a request is delimited.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Framing {
    /// This many bytes follow the head. Zero when there is no body.
    Length(u64),
    /// The body uses the chunked transfer coding.
    Chunked,
}

/// A parsed request head.
#[derive(Debug)]
pub(crate) struct Head {
    /// The request, with an empty body.
    pub request: HttpRequest,
    /// How its body is delimited.
    pub framing: Framing,
    /// Whether the client spoke HTTP/1.0.
    pub http10: bool,
    /// Whether the connection ends after this exchange: the client said
    /// `Connection: close`, or spoke HTTP/1.0.
    pub close: bool,
    /// Whether the client waits for `100 Continue` before sending the body.
    pub expect_continue: bool,
    /// Whether the method is `HEAD`, whose response carries no body.
    pub head_only: bool,
}

/// Parses a request head from the front of `buf`.
///
/// Returns `Ok(None)` if the head is not complete yet. On success the head is
/// removed from `buf`, and whatever follows it stays. At most `max_head`
/// bytes are looked at; a head that is not complete within them is rejected.
pub(crate) fn parse_head(
    buf: &mut BytesMut,
    max_head: usize,
    max_headers: usize,
    secure: bool,
) -> Result<Option<Head>, Reject> {
    let window = &buf[..buf.len().min(max_head)];
    let mut stack = [httparse::EMPTY_HEADER; STACK_HEADERS];
    let mut heap;
    let slots = if max_headers <= STACK_HEADERS {
        &mut stack[..max_headers]
    } else {
        heap = vec![httparse::EMPTY_HEADER; max_headers];
        &mut heap[..]
    };
    let mut parsed = httparse::Request::new(slots);
    let consumed = match parsed.parse(window) {
        Ok(httparse::Status::Complete(n)) => n,
        Ok(httparse::Status::Partial) => {
            if buf.len() >= max_head {
                return Err(too_large(window));
            }
            return Ok(None);
        }
        Err(error) => return Err(map_error(error, window)),
    };

    // Remember where everything is, so the head can be frozen once and
    // sliced, instead of copying each field.
    let base = window.as_ptr() as usize;
    let at = |s: &[u8]| ((s.as_ptr() as usize).wrapping_sub(base), s.len());
    let method_at = at(parsed.method.unwrap_or("").as_bytes());
    let target_at = at(parsed.path.unwrap_or("").as_bytes());
    let http10 = parsed.version == Some(0);
    let mut fields = Vec::with_capacity(parsed.headers.len());
    for header in parsed.headers.iter() {
        fields.push((at(header.name.as_bytes()), at(header.value)));
    }

    let mut head = buf.split_to(consumed);
    let slice_ok =
        |(start, len): (usize, usize)| start.checked_add(len).is_some_and(|end| end <= consumed);
    for &(name, _) in &fields {
        if slice_ok(name) {
            head[name.0..name.0 + name.1].make_ascii_lowercase();
        }
    }
    let head = head.freeze();
    let cut = |(start, len): (usize, usize)| {
        if len == 0 || !slice_ok((start, len)) {
            Bytes::new()
        } else {
            head.slice(start..start + len)
        }
    };

    let method = cut(method_at);
    let target = cut(target_at);
    if method.is_empty() || target.is_empty() {
        return Err(Reject::new(400, "malformed request line"));
    }
    if method.len() > MAX_METHOD {
        return Err(Reject::new(501, "method not implemented"));
    }
    if &method[..] == b"CONNECT" {
        return Err(Reject::new(501, "CONNECT is not implemented over HTTP/1.1"));
    }

    let mut headers = Headers::new();
    for &(name, value) in &fields {
        let name = cut(name);
        if name.is_empty() {
            return Err(Reject::new(400, "malformed header field"));
        }
        headers.push(name, cut(value));
    }

    let (target_authority, path, query) = split_target(&target, &method)?;
    let host = host_of(&headers, http10)?;
    let authority = target_authority.or(host).unwrap_or_default();
    let framing = framing_of(&headers, http10)?;

    let close = http10 || headers.has_token("connection", "close");
    let expect_continue = !http10 && headers.has_token("expect", "100-continue");
    let head_only = &method[..] == b"HEAD";
    let websocket = !http10
        && &method[..] == b"GET"
        && headers.has_token("upgrade", "websocket")
        && headers.has_token("connection", "upgrade");

    let request = HttpRequest {
        version: Version::H1,
        method,
        scheme: Bytes::from_static(if secure { b"https" } else { b"http" }),
        authority,
        path,
        query,
        protocol: if websocket {
            Bytes::from_static(b"websocket")
        } else {
            Bytes::new()
        },
        headers,
        body: Bytes::new(),
        early: false,
    };
    Ok(Some(Head {
        request,
        framing,
        http10,
        close,
        expect_continue,
        head_only,
    }))
}

/// The rejection for a head that does not fit in the limit.
fn too_large(window: &[u8]) -> Reject {
    if window.contains(&b'\n') {
        Reject::new(431, "request header fields too large")
    } else if window.contains(&b' ') {
        Reject::new(414, "request target too long")
    } else {
        Reject::new(501, "method not implemented")
    }
}

/// The rejection for a head the parser refused.
fn map_error(error: httparse::Error, window: &[u8]) -> Reject {
    match error {
        httparse::Error::TooManyHeaders => Reject::new(431, "too many header fields"),
        httparse::Error::Version if names_other_version(window) => {
            Reject::new(505, "HTTP version not supported")
        }
        httparse::Error::Version | httparse::Error::Token => {
            Reject::new(400, "malformed request line")
        }
        _ => Reject::new(400, "malformed header field"),
    }
}

/// Whether the request line has three parts of which the last is shaped like
/// an HTTP version, which the parser refused because it is not 1.0 or 1.1.
fn names_other_version(window: &[u8]) -> bool {
    let line = window
        .split(|&b| b == b'\n')
        .find(|l| !l.trim_ascii().is_empty());
    let mut parts = line.unwrap_or(&[]).trim_ascii().split(|&b| b == b' ');
    let version = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(_), Some(_), Some(version), None) => version,
        _ => return false,
    };
    version.len() > 5 && version[..5] == *b"HTTP/" && version[5].is_ascii_digit()
}

/// Splits a request target into the authority it names, if it is in absolute
/// form, and its path and query.
fn split_target(target: &Bytes, method: &[u8]) -> Result<(Option<Bytes>, Bytes, Bytes), Reject> {
    let bad = Reject::new(400, "malformed request target");
    let (authority, rest) = if target[0] == b'/' {
        (None, target.clone())
    } else if &target[..] == b"*" {
        if method != b"OPTIONS" {
            return Err(bad);
        }
        return Ok((None, target.clone(), Bytes::new()));
    } else {
        // Absolute form: a scheme, an authority, then the path and query.
        let scheme_end = find(target, b"://").ok_or(bad)?;
        let scheme = &target[..scheme_end];
        if !scheme.eq_ignore_ascii_case(b"http") && !scheme.eq_ignore_ascii_case(b"https") {
            return Err(bad);
        }
        let after = scheme_end + 3;
        let end = target[after..]
            .iter()
            .position(|&b| b == b'/' || b == b'?')
            .map_or(target.len(), |i| after + i);
        let authority = target.slice(after..end);
        if authority.is_empty() || authority.starts_with(b":") || !valid_authority(&authority) {
            return Err(bad);
        }
        (Some(authority), target.slice(end..))
    };
    let (path, query) = match rest.iter().position(|&b| b == b'?') {
        Some(mark) => (rest.slice(..mark), rest.slice(mark + 1..)),
        None => (rest, Bytes::new()),
    };
    if !valid_path_abempty(&path) || !valid_query(&query) {
        return Err(bad);
    }
    let path = if path.is_empty() {
        Bytes::from_static(b"/")
    } else {
        path
    };
    Ok((authority, path, query))
}

/// Bytes allowed directly in an RFC 3986 `path-abempty` (`pchar` other than
/// `pct-encoded`, plus `/`).
const PATH_ABEMPTY_BYTE: [bool; 256] = {
    let mut table = [false; 256];
    let mut b = 0usize;
    while b < 256 {
        let c = b as u8;
        table[b] = c.is_ascii_alphanumeric()
            || matches!(
                c,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
            );
        b += 1;
    }
    table
};

/// Whether `path` matches RFC 3986 `path-abempty = *( "/" segment )`.
fn valid_path_abempty(path: &[u8]) -> bool {
    if path.is_empty() {
        return true;
    }
    if path[0] != b'/' {
        return false;
    }
    let mut i = 1;
    while i < path.len() {
        let b = path[i];
        if b == b'%' {
            let [hi, lo, ..] = &path[i + 1..] else {
                return false;
            };
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return false;
            }
            i += 3;
        } else if PATH_ABEMPTY_BYTE[usize::from(b)] {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// Whether `query` matches RFC 3986 `query = *( pchar / "/" / "?" )`.
fn valid_query(query: &[u8]) -> bool {
    let mut i = 0;
    while i < query.len() {
        let b = query[i];
        if b == b'%' {
            let [hi, lo, ..] = &query[i + 1..] else {
                return false;
            };
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return false;
            }
            i += 3;
        } else if b == b'?' || PATH_ABEMPTY_BYTE[usize::from(b)] {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

/// The position of `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The value of the `Host` field, checked as RFC 9112 section 3.2 requires:
/// an HTTP/1.1 request has exactly one, and no request has two.
fn host_of(headers: &Headers, http10: bool) -> Result<Option<Bytes>, Reject> {
    let mut hosts = headers.get_all("host");
    let first = hosts.next();
    if hosts.next().is_some() {
        return Err(Reject::new(400, "more than one host header field"));
    }
    match first {
        Some(host) if valid_authority(host) => Ok(Some(host.clone())),
        Some(_) => Err(Reject::new(400, "invalid host header field")),
        None if http10 => Ok(None),
        None => Err(Reject::new(400, "missing host header field")),
    }
}

/// Works out how the body is delimited, refusing anything that two parsers
/// could read differently (RFC 9112 section 6.3).
fn framing_of(headers: &Headers, http10: bool) -> Result<Framing, Reject> {
    let has_length = headers.get("content-length").is_some();
    if headers.get("transfer-encoding").is_some() {
        if has_length {
            return Err(Reject::new(
                400,
                "both content-length and transfer-encoding",
            ));
        }
        if http10 {
            return Err(Reject::new(400, "transfer-encoding in an HTTP/1.0 request"));
        }
        let (mut chunked, mut others, mut last_is_chunked) = (0u32, 0u32, false);
        for value in headers.get_all("transfer-encoding") {
            for coding in value.split(|&b| b == b',') {
                let coding = coding.trim_ascii();
                if coding.is_empty() {
                    continue;
                }
                last_is_chunked = coding.eq_ignore_ascii_case(b"chunked");
                if last_is_chunked {
                    chunked += 1;
                } else {
                    others += 1;
                }
            }
        }
        if !last_is_chunked || chunked != 1 {
            return Err(Reject::new(400, "chunked is not the final transfer coding"));
        }
        if others > 0 {
            return Err(Reject::new(501, "transfer coding not implemented"));
        }
        return Ok(Framing::Chunked);
    }
    let mut length = None;
    for value in headers.get_all("content-length") {
        for item in value.split(|&b| b == b',') {
            let n = content_length(item).map_err(|_| Reject::new(400, "invalid content-length"))?;
            if length.is_some_and(|known| known != n) {
                return Err(Reject::new(400, "conflicting content-length values"));
            }
            length = Some(n);
        }
    }
    Ok(Framing::Length(length.unwrap_or(0)))
}

/// Where a chunked body has got to.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum ChunkState {
    /// At a chunk-size line.
    Size,
    /// Inside chunk data, with this many bytes of it still to come.
    Data(u64),
    /// At the line break that ends chunk data.
    DataEnd,
    /// In the trailer section.
    Trailers,
    /// The body is complete.
    Done,
}

/// A decoder for the chunked transfer coding (RFC 9112 section 7.1).
///
/// It is strict: line breaks in the chunk framing must be CR LF, a chunk
/// size is 1 to 16 hex digits, and a chunk extension may not contain control
/// characters. Extensions are otherwise ignored and trailers are discarded.
#[derive(Debug)]
pub(crate) struct Chunked {
    state: ChunkState,
    /// How much of the trailer section has been looked at without finding
    /// its end.
    trailer_seen: usize,
}

impl Chunked {
    /// A decoder at the start of a body.
    pub(crate) fn new() -> Chunked {
        Chunked {
            state: ChunkState::Size,
            trailer_seen: 0,
        }
    }

    /// Moves body bytes from the front of `input` to `body`.
    ///
    /// Returns `Ok(true)` when the body is complete; what follows it stays in
    /// `input`. Returns `Ok(false)` when more input is needed. A body larger
    /// than `limit` is rejected with 413 as soon as a chunk size shows it,
    /// before the chunk is buffered.
    pub(crate) fn decode(
        &mut self,
        input: &mut BytesMut,
        body: &mut BytesMut,
        limit: usize,
        max_trailer_bytes: usize,
        max_trailers: usize,
    ) -> Result<bool, Reject> {
        loop {
            match self.state {
                ChunkState::Size => {
                    let window = &input[..input.len().min(MAX_CHUNK_LINE)];
                    let Some(end) = window.iter().position(|&b| b == b'\n') else {
                        if input.len() >= MAX_CHUNK_LINE {
                            return Err(Reject::new(400, "chunk size line too long"));
                        }
                        return Ok(false);
                    };
                    let size = chunk_size(&window[..end])?;
                    if (body.len() as u64).saturating_add(size) > limit as u64 {
                        return Err(Reject::new(413, "request body too large"));
                    }
                    input.advance(end + 1);
                    self.state = if size == 0 {
                        ChunkState::Trailers
                    } else {
                        ChunkState::Data(size)
                    };
                }
                ChunkState::Data(remaining) => {
                    if input.is_empty() {
                        return Ok(false);
                    }
                    let take = remaining.min(input.len() as u64) as usize;
                    body.extend_from_slice(&input[..take]);
                    input.advance(take);
                    let left = remaining - take as u64;
                    self.state = if left == 0 {
                        ChunkState::DataEnd
                    } else {
                        ChunkState::Data(left)
                    };
                }
                ChunkState::DataEnd => {
                    if input.len() < 2 {
                        if input.first().is_some_and(|&b| b != b'\r') {
                            return Err(Reject::new(
                                400,
                                "chunk data not followed by a line break",
                            ));
                        }
                        return Ok(false);
                    }
                    if &input[..2] != b"\r\n" {
                        return Err(Reject::new(400, "chunk data not followed by a line break"));
                    }
                    input.advance(2);
                    self.state = ChunkState::Size;
                }
                ChunkState::Trailers => {
                    let window = &input[..input.len().min(max_trailer_bytes)];
                    let full = input.len() >= max_trailer_bytes;
                    if window.is_empty() {
                        return Ok(false);
                    }
                    // Parse again only when a line has been completed since
                    // the last look, so a slow sender cannot make this
                    // quadratic.
                    let fresh = &window[self.trailer_seen.min(window.len())..];
                    if !full && self.trailer_seen > 0 && !fresh.contains(&b'\n') {
                        self.trailer_seen = window.len();
                        return Ok(false);
                    }
                    let mut stack = [httparse::EMPTY_HEADER; STACK_HEADERS];
                    let mut heap;
                    let slots = if max_trailers <= STACK_HEADERS {
                        &mut stack[..max_trailers]
                    } else {
                        heap = vec![httparse::EMPTY_HEADER; max_trailers];
                        &mut heap[..]
                    };
                    let used = match httparse::parse_headers(window, slots) {
                        Ok(httparse::Status::Complete((used, _))) => Some(used),
                        Ok(httparse::Status::Partial) => None,
                        Err(httparse::Error::TooManyHeaders) => {
                            return Err(Reject::new(431, "too many trailer fields"));
                        }
                        Err(_) => return Err(Reject::new(400, "malformed trailer field")),
                    };
                    match used {
                        Some(used) => {
                            input.advance(used);
                            self.state = ChunkState::Done;
                        }
                        None if full => {
                            return Err(Reject::new(431, "trailer section too large"));
                        }
                        None => {
                            self.trailer_seen = window.len();
                            return Ok(false);
                        }
                    }
                }
                ChunkState::Done => return Ok(true),
            }
        }
    }
}

/// Parses a chunk-size line, without its line feed: hex digits, then an
/// optional extension, then the carriage return.
fn chunk_size(line: &[u8]) -> Result<u64, Reject> {
    let bad = Reject::new(400, "malformed chunk size");
    let line = line.strip_suffix(b"\r").ok_or(bad)?;
    let digits = line
        .iter()
        .position(|b| !b.is_ascii_hexdigit())
        .unwrap_or(line.len());
    if digits == 0 || digits > 16 {
        return Err(bad);
    }
    let mut size = 0u64;
    for &b in &line[..digits] {
        size = (size << 4) | u64::from((b as char).to_digit(16).unwrap_or(0));
    }
    // Whatever follows the size must be an extension, which is ignored, with
    // optional blanks before it.
    let rest = &line[digits..];
    let extension = rest.trim_ascii_start();
    let plain = |&b: &u8| b == b'\t' || (b >= b' ' && b != 0x7f);
    if !rest.iter().all(plain) || !(extension.is_empty() || extension[0] == b';') {
        return Err(bad);
    }
    if extension.is_empty() && !rest.is_empty() {
        return Err(bad);
    }
    Ok(size)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(text: &str) -> Result<Option<Head>, Reject> {
        let mut buf = BytesMut::from(text.as_bytes());
        parse_head(&mut buf, 16 * 1024, 64, false)
    }

    fn ok(text: &str) -> Head {
        head(text).expect("accepted").expect("complete")
    }

    fn status(text: &str) -> u16 {
        head(text).expect_err("rejected").status
    }

    #[test]
    fn a_plain_request_is_split_into_its_parts() {
        let h = ok(
            "GET /q/balance?key=a%2Db&x=1 HTTP/1.1\r\nHost: example.com:8080\r\nX-One:  two \r\nAccept: */*\r\n\r\n",
        );
        let r = &h.request;
        assert_eq!(r.version, Version::H1);
        assert_eq!(r.method_str(), "GET");
        assert_eq!(&r.scheme[..], b"http");
        assert_eq!(&r.authority[..], b"example.com:8080");
        assert_eq!(r.path_str(), "/q/balance");
        assert_eq!(&r.query[..], b"key=a%2Db&x=1");
        assert_eq!(r.headers.get_str("x-one"), Some("two"));
        assert_eq!(r.headers.get_str("accept"), Some("*/*"));
        assert_eq!(r.headers.len(), 3);
        assert!(r.protocol.is_empty() && r.body.is_empty() && !r.early);
        assert_eq!(h.framing, Framing::Length(0));
        assert!(!h.http10 && !h.close && !h.expect_continue && !h.head_only);
    }

    #[test]
    fn what_follows_the_head_stays_in_the_buffer() {
        let mut buf = BytesMut::from(
            &b"POST /c/x HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\nabcGET"[..],
        );
        let h = parse_head(&mut buf, 1024, 8, true).unwrap().unwrap();
        assert_eq!(&buf[..], b"abcGET");
        assert_eq!(h.framing, Framing::Length(3));
        assert_eq!(&h.request.scheme[..], b"https");
    }

    #[test]
    fn an_incomplete_head_is_not_an_error() {
        let whole = "GET / HTTP/1.1\r\nHost: h\r\nAccept: text/plain\r\n\r\n";
        for cut in 0..whole.len() {
            assert!(head(&whole[..cut]).unwrap().is_none(), "cut at {cut}");
        }
        assert!(head(whole).unwrap().is_some());
    }

    #[test]
    fn bare_line_feeds_end_lines_too() {
        let h = ok("GET / HTTP/1.1\nHost: h\n\n");
        assert_eq!(&h.request.authority[..], b"h");
    }

    #[test]
    fn target_forms() {
        let h = ok("GET http://Example.org:81/a/b?c=d HTTP/1.1\r\nHost: ignored\r\n\r\n");
        assert_eq!(&h.request.authority[..], b"Example.org:81");
        assert_eq!(h.request.path_str(), "/a/b");
        assert_eq!(&h.request.query[..], b"c=d");
        let h = ok("GET https://example.org HTTP/1.1\r\nHost: example.org\r\n\r\n");
        assert_eq!(h.request.path_str(), "/");
        let h = ok("GET http://example.org?x=1 HTTP/1.1\r\nHost: example.org\r\n\r\n");
        assert_eq!(
            (h.request.path_str(), &h.request.query[..]),
            ("/", &b"x=1"[..])
        );
        let h = ok("OPTIONS * HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(h.request.path_str(), "*");
        let h = ok("GET /? HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!((h.request.path_str(), h.request.query.len()), ("/", 0));
        assert_eq!(status("GET * HTTP/1.1\r\nHost: h\r\n\r\n"), 400);
        assert_eq!(status("GET example.org/x HTTP/1.1\r\nHost: h\r\n\r\n"), 400);
        assert_eq!(
            status("GET ftp://example.org/x HTTP/1.1\r\nHost: h\r\n\r\n"),
            400
        );
        assert_eq!(status("GET http:///x HTTP/1.1\r\nHost: h\r\n\r\n"), 400);
        assert_eq!(
            status("GET http://user@example.org/x HTTP/1.1\r\nHost: h\r\n\r\n"),
            400
        );
        assert_eq!(
            status("CONNECT example.org:443 HTTP/1.1\r\nHost: example.org\r\n\r\n"),
            501
        );
    }

    #[test]
    fn absolute_form_target_validation() {
        assert!(valid_path_abempty(b""));
        assert!(valid_path_abempty(b"/"));
        assert!(valid_path_abempty(b"/a%2Fb:1@c!$&'()*+,;=-._~%aF"));
        assert!(!valid_path_abempty(b"relative"));
        assert!(!valid_path_abempty(b"/%"));
        assert!(!valid_path_abempty(b"/%2"));
        assert!(!valid_path_abempty(b"/%2g"));
        assert!(!valid_path_abempty(b"/|"));
        assert!(!valid_path_abempty(b"/["));

        let h =
            ok("GET http://[::1]:80/a%2Fb:1@c!$&'()*+,;=-._~%aF?y HTTP/1.1\r\nHost: other\r\n\r\n");
        assert_eq!(&h.request.authority[..], b"[::1]:80");
        assert_eq!(h.request.path_str(), "/a%2Fb:1@c!$&'()*+,;=-._~%aF");
        assert_eq!(&h.request.query[..], b"y");
        let h = ok("GET http://example.org//a//b HTTP/1.1\r\nHost: other\r\n\r\n");
        assert_eq!(h.request.path_str(), "//a//b");

        for bad in [
            "GET http://:80/x HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://:80/xPOST?y HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://:/x HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET https://:443 HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://[::1]:80/x%?y HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://[::1]:80/x%2 HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://[::1]:80/x%2g HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://[::1]:80/x%%20 HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://[::1]:80/|?y HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://[::1]:80/|POST?y HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://[::2]:80/xPO[T?y HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://example.org/a]b HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://example.org/a#b HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://example.org/a{b} HTTP/1.1\r\nHost: other\r\n\r\n",
            "GET http://example.org/a^b HTTP/1.1\r\nHost: other\r\n\r\n",
        ] {
            assert_eq!(status(bad), 400, "{bad}");
        }

        // Valid origin-form paths and queries stay untouched; malformed
        // percent-escapes and disallowed query bytes are refused with 400.
        let h = ok("GET /%41b%2f?a%2Fb/c?d=e HTTP/1.1\r\nHost: h\r\n\r\n");
        assert_eq!(h.request.path_str(), "/%41b%2f");
        assert_eq!(&h.request.query[..], b"a%2Fb/c?d=e");
        for bad in [
            "GET /% HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET /%2 HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET /%2g HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET /?} HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET /?a|b HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET /?a^b HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET /?%2 HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET /?%2g HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET /?a#b HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET http://a:b:c/ HTTP/1.1\r\nHost: h\r\n\r\n",
        ] {
            assert_eq!(status(bad), 400, "{bad}");
        }
    }

    #[test]
    fn malformed_request_lines() {
        assert_eq!(status("GET /\r\n\r\n"), 400);
        assert_eq!(status("GET  / HTTP/1.1\r\nHost: h\r\n\r\n"), 400);
        assert_eq!(status("G\x01T / HTTP/1.1\r\nHost: h\r\n\r\n"), 400);
        assert_eq!(status("GET / HTP/1.1\r\nHost: h\r\n\r\n"), 400);
        assert_eq!(status("GET /a b HTTP/1.1\r\nHost: h\r\n\r\n"), 400);
        assert_eq!(status("\x16\x03\x01\x02\x00\x01\x00\x01\x7f\x03\x03"), 400);
        assert_eq!(
            status("ABCDEFGHIJKLMNOPQRSTUVWXYZABCDEFGHIJK / HTTP/1.1\r\nHost: h\r\n\r\n"),
            501
        );
    }

    #[test]
    fn other_versions_are_not_supported() {
        assert_eq!(status("GET / HTTP/2.0\r\nHost: h\r\n\r\n"), 505);
        assert_eq!(status("GET / HTTP/1.2\r\nHost: h\r\n\r\n"), 505);
        assert_eq!(status("GET / HTTP/0.9\r\n\r\n"), 505);
        assert_eq!(status("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 505);
        assert_eq!(status("GET / HTTP/3"), 505);
        assert_eq!(status("GET / FOO/1.1\r\nHost: h\r\n\r\n"), 400);
    }

    #[test]
    fn malformed_header_fields() {
        assert_eq!(status("GET / HTTP/1.1\r\nHost : h\r\n\r\n"), 400);
        assert_eq!(
            status("GET / HTTP/1.1\r\nHost: h\r\n folded: x\r\n\r\n"),
            400
        );
        assert_eq!(
            status("GET / HTTP/1.1\r\nHost: h\r\nX: a\x00b\r\n\r\n"),
            400
        );
        assert_eq!(status("GET / HTTP/1.1\r\nHost: h\r\nX: a\rb\r\n\r\n"), 400);
        assert_eq!(
            status("GET / HTTP/1.1\r\nHost: h\r\nno colon here\r\n\r\n"),
            400
        );
        assert_eq!(
            status("GET / HTTP/1.1\r\nHost: h\r\n: empty name\r\n\r\n"),
            400
        );
    }

    #[test]
    fn host_rules() {
        assert_eq!(status("GET / HTTP/1.1\r\n\r\n"), 400);
        assert_eq!(status("GET / HTTP/1.1\r\nHost: a\r\nHost: a\r\n\r\n"), 400);
        assert_eq!(status("GET / HTTP/1.1\r\nHost: a b\r\n\r\n"), 400);
        assert_eq!(status("GET / HTTP/1.1\r\nHost: a/b\r\n\r\n"), 400);
        assert_eq!(status("GET / HTTP/1.1\r\nHost: a, b\r\n\r\n"), 400);
        assert_eq!(status("GET / HTTP/1.0\r\nHost: a\r\nHost: b\r\n\r\n"), 400);
        let h = ok("GET / HTTP/1.0\r\n\r\n");
        assert!(h.http10 && h.close && h.request.authority.is_empty());
        let h = ok("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n");
        assert_eq!(&h.request.authority[..], b"[::1]:8080");
        let h = ok("GET / HTTP/1.1\r\nHost:\r\n\r\n");
        assert!(h.request.authority.is_empty());
    }

    #[test]
    fn content_length_rules() {
        let len = |v: &str| {
            head(&format!("POST / HTTP/1.1\r\nHost: h\r\n{v}\r\n\r\n")).map(|h| h.unwrap().framing)
        };
        assert_eq!(len("Content-Length: 0"), Ok(Framing::Length(0)));
        assert_eq!(len("Content-Length: 42"), Ok(Framing::Length(42)));
        assert_eq!(len("Content-Length: 42, 42"), Ok(Framing::Length(42)));
        assert_eq!(
            len("Content-Length: 42\r\nContent-Length: 42"),
            Ok(Framing::Length(42))
        );
        assert_eq!(
            len("Content-Length: 18446744073709551615"),
            Ok(Framing::Length(u64::MAX))
        );
        for bad in [
            "Content-Length: 42, 43",
            "Content-Length: 42\r\nContent-Length: 43",
            "Content-Length: -1",
            "Content-Length: +1",
            "Content-Length: 1 2",
            "Content-Length: 0x10",
            "Content-Length: 1.0",
            "Content-Length:",
            "Content-Length: 42,",
            "Content-Length: 18446744073709551616",
            "Content-Length: 99999999999999999999999999",
        ] {
            assert_eq!(len(bad).unwrap_err().status, 400, "{bad}");
        }
    }

    #[test]
    fn transfer_encoding_rules() {
        let te = |v: &str| {
            head(&format!("POST / HTTP/1.1\r\nHost: h\r\n{v}\r\n\r\n")).map(|h| h.unwrap().framing)
        };
        assert_eq!(te("Transfer-Encoding: chunked"), Ok(Framing::Chunked));
        assert_eq!(te("Transfer-Encoding: Chunked"), Ok(Framing::Chunked));
        assert_eq!(te("Transfer-Encoding: , chunked ,"), Ok(Framing::Chunked));
        assert_eq!(
            te("Transfer-Encoding: gzip, chunked").unwrap_err().status,
            501
        );
        assert_eq!(
            te("Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked")
                .unwrap_err()
                .status,
            501
        );
        assert_eq!(te("Transfer-Encoding: gzip").unwrap_err().status, 400);
        assert_eq!(
            te("Transfer-Encoding: chunked, gzip").unwrap_err().status,
            400
        );
        assert_eq!(
            te("Transfer-Encoding: chunked, chunked")
                .unwrap_err()
                .status,
            400
        );
        assert_eq!(te("Transfer-Encoding: xchunked").unwrap_err().status, 400);
        assert_eq!(te("Transfer-Encoding:").unwrap_err().status, 400);
        assert_eq!(
            te("Transfer-Encoding: chunked\r\nContent-Length: 3")
                .unwrap_err()
                .status,
            400
        );
        assert_eq!(
            te("Content-Length: 3\r\nTransfer-Encoding: chunked")
                .unwrap_err()
                .status,
            400
        );
        assert_eq!(
            status("POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n"),
            400
        );
    }

    #[test]
    fn connection_expect_and_upgrade() {
        let h = ok("GET / HTTP/1.1\r\nHost: h\r\nConnection: keep-alive, Close\r\n\r\n");
        assert!(h.close);
        let h =
            ok("POST / HTTP/1.1\r\nHost: h\r\nExpect: 100-Continue\r\nContent-Length: 1\r\n\r\n");
        assert!(h.expect_continue);
        let h = ok("POST / HTTP/1.0\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n");
        assert!(!h.expect_continue);
        let h = ok("HEAD / HTTP/1.1\r\nHost: h\r\n\r\n");
        assert!(h.head_only);
        let ws = "Host: h\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\n\r\n";
        assert!(
            ok(&format!("GET /ws HTTP/1.1\r\n{ws}"))
                .request
                .wants_websocket()
        );
        assert!(
            !ok(&format!("POST /ws HTTP/1.1\r\n{ws}"))
                .request
                .wants_websocket()
        );
        assert!(
            !ok(&format!("GET /ws HTTP/1.0\r\n{ws}"))
                .request
                .wants_websocket()
        );
        let h = ok("GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n\r\n");
        assert!(!h.request.wants_websocket());
        let h = ok("GET /ws HTTP/1.1\r\nHost: h\r\nUpgrade: h2c\r\nConnection: upgrade\r\n\r\n");
        assert!(!h.request.wants_websocket());
    }

    #[test]
    fn heads_over_the_limits() {
        let many: String = (0..9).map(|i| format!("X-{i}: v\r\n")).collect();
        let mut buf = BytesMut::from(format!("GET / HTTP/1.1\r\n{many}\r\n").as_bytes());
        assert_eq!(
            parse_head(&mut buf, 4096, 8, false).unwrap_err().status,
            431
        );

        let long = format!(
            "GET / HTTP/1.1\r\nHost: h\r\nX: {}\r\n\r\n",
            "v".repeat(200)
        );
        let mut buf = BytesMut::from(long.as_bytes());
        assert_eq!(parse_head(&mut buf, 128, 8, false).unwrap_err().status, 431);

        let mut buf = BytesMut::from(format!("GET /{} HTTP/1.1\r\n", "a".repeat(200)).as_bytes());
        assert_eq!(parse_head(&mut buf, 128, 8, false).unwrap_err().status, 414);

        let mut buf = BytesMut::from("M".repeat(200).as_bytes());
        assert_eq!(parse_head(&mut buf, 128, 8, false).unwrap_err().status, 501);

        // A head of exactly the limit is accepted even with more behind it.
        let exact = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        let mut buf = BytesMut::from(format!("{exact}GET /next").as_bytes());
        assert!(
            parse_head(&mut buf, exact.len(), 8, false)
                .unwrap()
                .is_some()
        );
        let mut buf = BytesMut::from(exact.as_bytes());
        assert_eq!(
            parse_head(&mut buf, exact.len() - 1, 8, false)
                .unwrap_err()
                .status,
            431
        );
    }

    fn dechunk(wire: &[u8], limit: usize) -> Result<(bool, Vec<u8>, Vec<u8>), Reject> {
        let mut input = BytesMut::from(wire);
        let mut body = BytesMut::new();
        let done = Chunked::new().decode(&mut input, &mut body, limit, 256, 4)?;
        Ok((done, body.to_vec(), input.to_vec()))
    }

    #[test]
    fn chunked_bodies_decode() {
        let wire = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\nNEXT";
        let (done, body, rest) = dechunk(wire, 1024).unwrap();
        assert!(done);
        assert_eq!(body, b"Wikipedia in\r\n\r\nchunks.");
        assert_eq!(rest, b"NEXT");

        let wire = b"3 ; a=\"b\"\r\nabc\r\n0\r\nX-Trailer: 1\r\nY: 2\r\n\r\n";
        let (done, body, rest) = dechunk(wire, 3).unwrap();
        assert!(done && rest.is_empty());
        assert_eq!(body, b"abc");

        assert_eq!(dechunk(b"0\r\n\r\n", 0).unwrap(), (true, vec![], vec![]));
        assert!(dechunk(b"000\r\n\r\n", 0).unwrap().0);
    }

    #[test]
    fn chunked_bodies_decode_a_byte_at_a_time() {
        let wire = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\nT: 1\r\n\r\n";
        let mut decoder = Chunked::new();
        let (mut input, mut body) = (BytesMut::new(), BytesMut::new());
        for (i, &b) in wire.iter().enumerate() {
            input.extend_from_slice(&[b]);
            let done = decoder.decode(&mut input, &mut body, 64, 256, 4).unwrap();
            assert_eq!(done, i + 1 == wire.len(), "byte {i}");
        }
        assert_eq!(&body[..], b"Wikipedia");
        assert!(input.is_empty());
    }

    #[test]
    fn malformed_chunked_bodies_are_rejected() {
        for bad in [
            &b"\r\n"[..],
            b"g\r\n",
            b"-1\r\n",
            b"0x5\r\n",
            b"5\n",
            b" 5\r\n",
            b"5 5\r\n",
            b"5 \r\n",
            b"5;a\x01\r\n",
            b"5;a\rb\r\n",
            b"11111111111111111\r\n",
            b"3\r\nabcX\r\n",
            b"3\r\nabc\n",
            b"3\r\nabc\rX",
            b"0\r\nbad trailer\r\n\r\n",
            b"0\r\nA: 1\r\nB: 2\r\nC: 3\r\nD: 4\r\nE: 5\r\n\r\n",
        ] {
            let err = dechunk(bad, 1024).unwrap_err();
            assert!(matches!(err.status, 400 | 431), "{bad:?} gave {err:?}");
        }
        let long = format!("5;{}\r\n", "x".repeat(MAX_CHUNK_LINE));
        assert_eq!(dechunk(long.as_bytes(), 1024).unwrap_err().status, 400);
        let trailer = format!("0\r\nA: {}\r\n\r\n", "x".repeat(300));
        assert_eq!(dechunk(trailer.as_bytes(), 1024).unwrap_err().status, 431);
    }

    #[test]
    fn a_chunk_over_the_limit_is_refused_before_it_arrives() {
        assert_eq!(dechunk(b"5\r\n", 4).unwrap_err().status, 413);
        assert_eq!(dechunk(b"2\r\nab\r\n3\r\n", 4).unwrap_err().status, 413);
        assert_eq!(
            dechunk(b"ffffffffffffffff\r\n", 1 << 40)
                .unwrap_err()
                .status,
            413
        );
        assert_eq!(dechunk(b"4\r\nabcd\r\n0\r\n\r\n", 4).unwrap().1, b"abcd");
    }

    #[test]
    fn every_truncation_of_a_chunked_body_wants_more() {
        let wire = b"4\r\nWiki\r\n5;x\r\npedia\r\n0\r\nT: 1\r\n\r\n";
        for cut in 0..wire.len() {
            let (done, _, _) = dechunk(&wire[..cut], 64).unwrap();
            assert!(!done, "cut at {cut}");
        }
    }

    #[test]
    fn stack_and_heap_header_slot_paths_enforce_limits() {
        let make_req = |count: usize| {
            let mut raw = String::from("GET / HTTP/1.1\r\nHost: h\r\n");
            for i in 1..count {
                raw.push_str(&format!("X-H-{i}: v\r\n"));
            }
            raw.push_str("\r\n");
            BytesMut::from(raw.as_bytes())
        };
        // Exact stack boundary (64 headers accepted, 65 rejected).
        let mut buf = make_req(STACK_HEADERS);
        let head = parse_head(&mut buf, 16 * 1024, STACK_HEADERS, false)
            .unwrap()
            .unwrap();
        assert_eq!(head.request.headers.len(), STACK_HEADERS);
        let mut buf = make_req(STACK_HEADERS + 1);
        assert_eq!(
            parse_head(&mut buf, 16 * 1024, STACK_HEADERS, false)
                .unwrap_err()
                .status,
            431
        );

        // Heap fallback when max_headers exceeds STACK_HEADERS.
        let limit = STACK_HEADERS + 6;
        let mut buf = make_req(STACK_HEADERS + 4);
        let head = parse_head(&mut buf, 16 * 1024, limit, false)
            .unwrap()
            .unwrap();
        assert_eq!(head.request.headers.len(), STACK_HEADERS + 4);
        let mut buf = make_req(limit + 1);
        assert_eq!(
            parse_head(&mut buf, 16 * 1024, limit, false)
                .unwrap_err()
                .status,
            431
        );

        // Chunked trailer section at and above STACK_HEADERS.
        let make_trailers = |count: usize| {
            let mut raw = String::from("0\r\n");
            for i in 0..count {
                raw.push_str(&format!("X-T-{i}: v\r\n"));
            }
            raw.push_str("\r\n");
            BytesMut::from(raw.as_bytes())
        };
        let mut input = make_trailers(STACK_HEADERS);
        let mut body = BytesMut::new();
        assert!(
            Chunked::new()
                .decode(&mut input, &mut body, 64, 16 * 1024, STACK_HEADERS)
                .unwrap()
        );
        let mut input = make_trailers(STACK_HEADERS + 4);
        let mut body = BytesMut::new();
        assert!(
            Chunked::new()
                .decode(&mut input, &mut body, 64, 16 * 1024, limit)
                .unwrap()
        );
        let mut input = make_trailers(limit + 1);
        let mut body = BytesMut::new();
        assert_eq!(
            Chunked::new()
                .decode(&mut input, &mut body, 64, 16 * 1024, limit)
                .unwrap_err()
                .status,
            431
        );
    }
}
