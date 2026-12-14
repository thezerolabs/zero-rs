//! One request and response model for every HTTP version.
//!
//! The framing layers for HTTP/1.1, HTTP/2 and HTTP/3 all produce an
//! [`HttpRequest`] and all send an [`HttpResponse`], so nothing above them
//! knows or cares which version a client spoke.

use std::borrow::Cow;

use bytes::Bytes;

/// The HTTP version a request arrived over.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    /// HTTP/1.1.
    H1,
    /// HTTP/2.
    H2,
    /// HTTP/3.
    H3,
}

/// Header fields, in order. Names are lowercase.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Headers {
    fields: Vec<(Bytes, Bytes)>,
}

impl Headers {
    /// No fields.
    pub fn new() -> Headers {
        Headers::default()
    }

    /// Appends a field. The name must already be lowercase.
    pub fn push(&mut self, name: impl Into<Bytes>, value: impl Into<Bytes>) {
        let name = name.into();
        debug_assert!(
            !name.iter().any(|b| b.is_ascii_uppercase()),
            "header names are lowercase"
        );
        self.fields.push((name, value.into()));
    }

    /// Replaces every field called `name` with one field.
    pub fn set(&mut self, name: &str, value: impl Into<Bytes>) {
        self.remove(name);
        self.fields
            .push((Bytes::copy_from_slice(name.as_bytes()), value.into()));
    }

    /// Removes every field called `name`.
    pub fn remove(&mut self, name: &str) {
        self.fields.retain(|(n, _)| n != name.as_bytes());
    }

    /// The value of the first field called `name`.
    pub fn get(&self, name: &str) -> Option<&Bytes> {
        self.fields
            .iter()
            .find(|(n, _)| n == name.as_bytes())
            .map(|(_, v)| v)
    }

    /// The value of the first field called `name`, if it is UTF-8.
    pub fn get_str(&self, name: &str) -> Option<&str> {
        self.get(name).and_then(|v| std::str::from_utf8(v).ok())
    }

    /// The values of every field called `name`.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Bytes> + 'a {
        self.fields
            .iter()
            .filter(move |(n, _)| n == name.as_bytes())
            .map(|(_, v)| v)
    }

    /// Whether a comma-separated field called `name` lists `token`, ignoring
    /// case. `connection: keep-alive, Upgrade` lists `upgrade`.
    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.get_all(name).any(|v| {
            v.split(|&b| b == b',')
                .any(|t| t.trim_ascii().eq_ignore_ascii_case(token.as_bytes()))
        })
    }

    /// Every field, in order.
    pub fn iter(&self) -> impl Iterator<Item = (&Bytes, &Bytes)> {
        self.fields.iter().map(|(n, v)| (n, v))
    }

    /// The number of fields.
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Whether there are no fields.
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

/// A complete request, as any HTTP version delivers it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpRequest {
    /// The version it arrived over.
    pub version: Version,
    /// The method, as sent: `GET`, `POST`, `CONNECT`.
    pub method: Bytes,
    /// `https` or `http`.
    pub scheme: Bytes,
    /// The host the client addressed: the `Host` field or `:authority`.
    pub authority: Bytes,
    /// The path, without the query. Still percent-encoded.
    pub path: Bytes,
    /// The query, without the question mark. Still percent-encoded.
    pub query: Bytes,
    /// `websocket` when the client asks to open a WebSocket, by an `Upgrade`
    /// over HTTP/1.1 or an extended `CONNECT` over HTTP/2 and HTTP/3. Empty
    /// otherwise.
    pub protocol: Bytes,
    /// The header fields. Pseudo-header fields are not included.
    pub headers: Headers,
    /// The whole body.
    pub body: Bytes,
    /// True if the request arrived as TLS or QUIC early data.
    pub early: bool,
}

impl HttpRequest {
    /// A request with the given method and target and nothing else.
    pub fn new(version: Version, method: &str, target: &str) -> HttpRequest {
        let (path, query) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target, ""),
        };
        HttpRequest {
            version,
            method: Bytes::copy_from_slice(method.as_bytes()),
            scheme: Bytes::from_static(b"https"),
            authority: Bytes::new(),
            path: Bytes::copy_from_slice(path.as_bytes()),
            query: Bytes::copy_from_slice(query.as_bytes()),
            protocol: Bytes::new(),
            headers: Headers::new(),
            body: Bytes::new(),
            early: false,
        }
    }

    /// The bytes the request's head holds while it is kept, as a carrier
    /// charges them to the memory budget: those of its method, scheme,
    /// authority, path, query and protocol, the name and value of each
    /// header field, and the room the list keeps for each field it could
    /// hold. The body is not counted. A field costs its room in the list
    /// even where its name and value cost nothing of their own, as one
    /// taken from a static table does, so a list of many small fields is
    /// counted for what it holds.
    pub fn head_bytes(&self) -> usize {
        let parts = [
            &self.method,
            &self.scheme,
            &self.authority,
            &self.path,
            &self.query,
            &self.protocol,
        ];
        let fields: usize = self
            .headers
            .fields
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum();
        let room = self.headers.fields.capacity() * size_of::<(Bytes, Bytes)>();
        parts.iter().map(|part| part.len()).sum::<usize>() + fields + room
    }

    /// The method as text.
    pub fn method_str(&self) -> &str {
        std::str::from_utf8(&self.method).unwrap_or("")
    }

    /// The path as text.
    pub fn path_str(&self) -> &str {
        std::str::from_utf8(&self.path).unwrap_or("")
    }

    /// The decoded value of the first query parameter called `name`.
    pub fn query_param(&self, name: &str) -> Option<Cow<'_, [u8]>> {
        for pair in self.query.split(|&b| b == b'&') {
            let (k, v) = match pair.iter().position(|&b| b == b'=') {
                Some(i) => (&pair[..i], &pair[i + 1..]),
                None => (pair, &pair[pair.len()..]),
            };
            if percent_decode(k, true).as_ref() == name.as_bytes() {
                return Some(percent_decode(v, true));
            }
        }
        None
    }

    /// Whether the client asks to open a WebSocket.
    pub fn wants_websocket(&self) -> bool {
        self.protocol.eq_ignore_ascii_case(b"websocket")
    }
}

/// Decodes percent-encoding. A `%` that is not followed by two hex digits is
/// kept as it is. With `plus_is_space`, `+` becomes a space, as in a query.
pub fn percent_decode(input: &[u8], plus_is_space: bool) -> Cow<'_, [u8]> {
    if !input
        .iter()
        .any(|&b| b == b'%' || (plus_is_space && b == b'+'))
    {
        return Cow::Borrowed(input);
    }
    let hex = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        if b == b'%'
            && i + 2 < input.len()
            && let (Some(h), Some(l)) = (hex(input[i + 1]), hex(input[i + 2]))
        {
            out.push(h * 16 + l);
            i += 3;
            continue;
        }
        out.push(if plus_is_space && b == b'+' { b' ' } else { b });
        i += 1;
    }
    Cow::Owned(out)
}

/// A complete response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpResponse {
    /// The status code.
    pub status: u16,
    /// The header fields. `content-length` is added by the framing layer.
    pub headers: Headers,
    /// The whole body.
    pub body: Bytes,
}

impl HttpResponse {
    /// A response with a status and nothing else.
    pub fn new(status: u16) -> HttpResponse {
        HttpResponse {
            status,
            headers: Headers::new(),
            body: Bytes::new(),
        }
    }

    /// Adds a header field. The name must be lowercase.
    pub fn header(mut self, name: &'static str, value: impl Into<Bytes>) -> HttpResponse {
        self.headers
            .push(Bytes::from_static(name.as_bytes()), value);
        self
    }

    /// Sets the body.
    pub fn body(mut self, body: impl Into<Bytes>) -> HttpResponse {
        self.body = body.into();
        self
    }

    /// A plain-text response.
    pub fn text(status: u16, body: impl Into<Bytes>) -> HttpResponse {
        HttpResponse::new(status)
            .header("content-type", "text/plain; charset=utf-8")
            .body(body)
    }

    /// A JSON response. `body` must already be JSON.
    pub fn json(status: u16, body: impl Into<Bytes>) -> HttpResponse {
        HttpResponse::new(status)
            .header("content-type", "application/json")
            .body(body)
    }
}

/// The standard reason phrase for a status code, for HTTP/1.1 status lines.
pub fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        425 => "Too Early",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_get_set_remove_and_tokens() {
        let mut h = Headers::new();
        h.push("connection", "keep-alive, Upgrade");
        h.push("accept", "a");
        h.push("accept", "b");
        assert_eq!(h.get_str("accept"), Some("a"));
        assert_eq!(h.get_all("accept").count(), 2);
        assert!(h.has_token("connection", "upgrade"));
        assert!(!h.has_token("connection", "close"));
        h.set("accept", "c");
        assert_eq!(h.get_all("accept").count(), 1);
        h.remove("accept");
        assert_eq!(h.len(), 1);
        assert!(h.get("missing").is_none());
    }

    #[test]
    fn request_target_and_query_parameters() {
        let r = HttpRequest::new(
            Version::H2,
            "GET",
            "/q/balance?key=acct%2D1&x=a+b&flag&pct=100%",
        );
        assert_eq!(r.path_str(), "/q/balance");
        assert_eq!(r.query_param("key").unwrap().as_ref(), b"acct-1");
        assert_eq!(r.query_param("x").unwrap().as_ref(), b"a b");
        assert_eq!(r.query_param("flag").unwrap().as_ref(), b"");
        assert_eq!(r.query_param("pct").unwrap().as_ref(), b"100%");
        assert!(r.query_param("nope").is_none());
        let r = HttpRequest::new(Version::H1, "GET", "/plain");
        assert!(r.query.is_empty() && r.query_param("a").is_none());
    }

    #[test]
    fn percent_decoding_edge_cases() {
        assert_eq!(percent_decode(b"abc", false).as_ref(), b"abc");
        assert_eq!(percent_decode(b"a%20b", false).as_ref(), b"a b");
        assert_eq!(percent_decode(b"a+b", false).as_ref(), b"a+b");
        assert_eq!(percent_decode(b"%", false).as_ref(), b"%");
        assert_eq!(percent_decode(b"%4", false).as_ref(), b"%4");
        assert_eq!(percent_decode(b"%zz", false).as_ref(), b"%zz");
        assert_eq!(percent_decode(b"%41%4a", false).as_ref(), b"AJ");
        assert_eq!(percent_decode(b"x%41", false).as_ref(), b"xA");
    }

    #[test]
    fn response_builders() {
        let r = HttpResponse::json(201, "{}").header("x-a", "1");
        assert_eq!(r.status, 201);
        assert_eq!(r.headers.get_str("content-type"), Some("application/json"));
        assert_eq!(r.headers.get_str("x-a"), Some("1"));
        assert_eq!(&r.body[..], b"{}");
        assert_eq!(reason(425), "Too Early");
        assert_eq!(reason(999), "");
    }
}
