//! Which pages may send a request that can change state, and which hosts a
//! listener answers for.
//!
//! A browser lets any page it shows send some requests to any server: the
//! `POST` of a form, and the opening handshake of a WebSocket. The page is
//! not shown the answer, but by then the request has done its work. A server
//! that takes a request on the strength of where it comes from, an address
//! inside a network or a client certificate, rather than on a bearer token
//! that a page cannot attach, would take commands from any page that a user
//! inside that network opens.
//!
//! The browser names the page that sent such a request in the `Origin`
//! field, and an [`OriginPolicy`] checks it on every WebSocket handshake and
//! on every request whose method may change state: every method but `GET`,
//! `HEAD`, `OPTIONS` and `TRACE`. Under the default policy a request that
//! names an origin other than the server's own is answered 403 before any
//! binding sees it. A request that names no origin is let in: clients that
//! are not browsers send none, and a browser always sends one on the
//! requests the check is there for.
//!
//! An origin is the server's own when its host and port are those the
//! request was addressed to, ignoring case, and with the default port of
//! each side's scheme (80 for `http`, 443 for `https`) the same as none. Its
//! scheme must be the request's, or `https` on a request that arrived as
//! `http`, as a request does from a proxy that ends TLS in front of the
//! server. A page served without TLS is not of the same origin as a server
//! reached over it: anyone on the way could have written that page.
//!
//! The same-origin check takes the host from the request, so it does not
//! stop a page whose own name has been pointed at the server's address. A
//! listener that trusts addresses inside a network names the hosts it
//! answers for with [`OriginPolicy::allow_host`]; a request for any other is
//! answered 421.
//!
//! An `Origin` of `null` is refused, and cannot be let in: any page can make
//! itself one, by a sandbox for instance. A browser also sends `null` on
//! the `POST` of a form from a page served with `Referrer-Policy:
//! no-referrer`, even to the page's own server, so pages that post forms to
//! the server keep another referrer policy.

use std::fmt;

use zr_http::{HttpRequest, HttpResponse};

use crate::error::error_response;

/// The origins allowed to send requests that can change state, and the hosts
/// a listener answers for. The [`Default`] is
/// [`OriginPolicy::same_origin`].
///
/// ```
/// use zero_rs_web::OriginPolicy;
///
/// let policy = OriginPolicy::same_origin()
///     .allow_origin("https://app.example")?
///     .allow_host("api.example")?;
/// # Ok::<(), zero_rs_web::PolicyError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OriginPolicy {
    /// Whether any origin is let in.
    any_origin: bool,
    /// The origins let in besides the request's own.
    origins: Vec<Site>,
    /// The hosts answered for. Empty for any.
    hosts: Vec<Host>,
}

impl Default for OriginPolicy {
    fn default() -> OriginPolicy {
        OriginPolicy::same_origin()
    }
}

impl OriginPolicy {
    /// Lets in only the origin of the server a request was addressed to,
    /// and answers for any host.
    pub const fn same_origin() -> OriginPolicy {
        OriginPolicy {
            any_origin: false,
            origins: Vec::new(),
            hosts: Vec::new(),
        }
    }

    /// Lets in requests from any origin: the check as it was before there
    /// was one. Answers for any host.
    ///
    /// Only for a listener that takes no request on the strength of what a
    /// browser sends by itself: a cookie, HTTP authentication, a client
    /// certificate, or an address inside a network. With every origin let
    /// in, any page that a user of such a listener opens can send it
    /// commands and open WebSockets as that user.
    pub const fn any_origin() -> OriginPolicy {
        OriginPolicy {
            any_origin: true,
            origins: Vec::new(),
            hosts: Vec::new(),
        }
    }

    /// Lets in `origin` as well, given as a browser sends it:
    /// `https://app.example` or `http://localhost:8080`. `*` lets in any
    /// origin, which is safe only where
    /// [`OriginPolicy::any_origin`] says.
    ///
    /// `null`, the origin of a sandboxed page, a file or a redirect across
    /// sites, cannot be let in: any page can make itself one.
    pub fn allow_origin(mut self, origin: &str) -> Result<OriginPolicy, PolicyError> {
        if origin.trim() == "*" {
            self.any_origin = true;
            return Ok(self);
        }
        let site = Site::parse(origin).ok_or_else(|| PolicyError::origin(origin))?;
        if !self.origins.contains(&site) {
            self.origins.push(site);
        }
        Ok(self)
    }

    /// Answers for `host` as well, and only for the hosts named this way. A
    /// host given with no port, `api.example`, is answered on every port;
    /// one given with a port, `api.example:8443`, only on that port, where a
    /// request that names no port names the default port of its scheme.
    ///
    /// That scheme is the one the request arrived with. Behind a proxy that
    /// ends TLS, a request arrives as `http`, and one that names no port is
    /// taken as on port 80, not 443, although an `https` origin is let in
    /// on it: there, name the host with no port.
    pub fn allow_host(mut self, host: &str) -> Result<OriginPolicy, PolicyError> {
        let host = Host::parse(host).ok_or_else(|| PolicyError::host(host))?;
        if !self.hosts.contains(&host) {
            self.hosts.push(host);
        }
        Ok(self)
    }

    /// Whether `request` is let in. If not, the response to answer it with:
    /// 421 for a host the listener does not answer for, 403 for an origin
    /// that is not let in.
    pub fn check(&self, request: &HttpRequest) -> Result<(), HttpResponse> {
        if !self.hosts.is_empty() && !self.answers_for(request) {
            return Err(error_response(
                421,
                "misdirected",
                "this server does not answer for that host",
            ));
        }
        if self.any_origin || !may_change_state(request) {
            return Ok(());
        }
        let mut origins = request.headers.get_all("origin");
        let origin = match (origins.next(), origins.next()) {
            (None, _) => return Ok(()),
            (Some(origin), None) => origin,
            (Some(_), Some(_)) => return Err(forbidden("a request names one origin")),
        };
        let Some(origin) = std::str::from_utf8(origin).ok().and_then(Site::parse) else {
            return Err(forbidden(
                "the origin is not one that may send this request",
            ));
        };
        if origin.is_own(request) || self.origins.contains(&origin) {
            Ok(())
        } else {
            Err(forbidden(
                "the origin is not one that may send this request",
            ))
        }
    }

    /// Whether the host `request` was addressed to is one of the listener's.
    fn answers_for(&self, request: &HttpRequest) -> bool {
        let Some(authority) = std::str::from_utf8(&request.authority)
            .ok()
            .and_then(Host::parse)
        else {
            return false;
        };
        let scheme = String::from_utf8_lossy(&request.scheme).to_ascii_lowercase();
        let port = authority
            .port
            .clone()
            .or_else(|| default_port(&scheme).map(str::to_string));
        self.hosts
            .iter()
            .any(|host| host.name == authority.name && (host.port.is_none() || host.port == port))
    }
}

/// An entry that [`OriginPolicy`] cannot take, or a value that is not the
/// media type a [`MediaType`](crate::MediaType) has to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError {
    /// What the entry should have been.
    what: &'static str,
    /// The entry as given.
    given: String,
}

impl PolicyError {
    fn origin(given: &str) -> PolicyError {
        PolicyError {
            what: "an origin, scheme://host or scheme://host:port",
            given: given.to_string(),
        }
    }

    fn host(given: &str) -> PolicyError {
        PolicyError {
            what: "a host, name or name:port",
            given: given.to_string(),
        }
    }

    pub(crate) fn media_type(given: &str) -> PolicyError {
        PolicyError {
            what: "a media type, type/subtype",
            given: given.to_string(),
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} is not {}", self.given, self.what)
    }
}

impl std::error::Error for PolicyError {}

/// Whether a browser's request may change state: a WebSocket handshake, or
/// any method but the four that only read.
fn may_change_state(request: &HttpRequest) -> bool {
    request.wants_websocket()
        || !matches!(
            request.method.as_ref(),
            b"GET" | b"HEAD" | b"OPTIONS" | b"TRACE"
        )
}

/// The 403 for an origin that is not let in.
fn forbidden(detail: &str) -> HttpResponse {
    error_response(403, "forbidden", detail)
}

/// The default port of a scheme, if it has one here.
fn default_port(scheme: &str) -> Option<&'static str> {
    match scheme {
        "http" => Some("80"),
        "https" => Some("443"),
        _ => None,
    }
}

/// An origin: a scheme, a host and a port, lowercase, with no port when it
/// is the default port of the scheme.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Site {
    scheme: String,
    host: Host,
}

impl Site {
    /// The origin `value` names, as `scheme://host[:port]` and nothing else.
    fn parse(value: &str) -> Option<Site> {
        let value = value.trim().to_ascii_lowercase();
        let (scheme, rest) = value.split_once("://")?;
        let mut bytes = scheme.bytes();
        if !bytes.next()?.is_ascii_alphabetic()
            || !bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
        {
            return None;
        }
        let mut host = Host::parse(rest)?;
        if host.port.as_deref() == default_port(scheme) {
            host.port = None;
        }
        Some(Site {
            scheme: scheme.to_string(),
            host,
        })
    }

    /// Whether this is the origin of the server `request` was addressed to.
    fn is_own(&self, request: &HttpRequest) -> bool {
        let scheme = String::from_utf8_lossy(&request.scheme).to_ascii_lowercase();
        let scheme = scheme.as_str();
        let same_scheme = self.scheme == scheme || (self.scheme == "https" && scheme == "http");
        let Some(mut host) = std::str::from_utf8(&request.authority)
            .ok()
            .and_then(Host::parse)
        else {
            return false;
        };
        if host.port.as_deref() == default_port(scheme) {
            host.port = None;
        }
        same_scheme && self.host == host
    }
}

/// A host and its port, if it names one, lowercase.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Host {
    name: String,
    port: Option<String>,
}

impl Host {
    /// `name` or `name:port`, where the name is a registered name, an IPv4
    /// address or an IP literal in brackets. An empty port is no port.
    fn parse(value: &str) -> Option<Host> {
        let value = value.trim().to_ascii_lowercase();
        let (name, port) = if value.starts_with('[') {
            let end = value.find(']')? + 1;
            let (name, rest) = value.split_at(end);
            let inner = &name[1..end - 1];
            if inner.is_empty()
                || !inner.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b':' | b'.' | b'%' | b'-' | b'_' | b'~')
                })
            {
                return None;
            }
            match rest {
                "" => (name, None),
                rest => (name, Some(rest.strip_prefix(':')?)),
            }
        } else {
            let (name, port) = match value.split_once(':') {
                Some((name, port)) => (name, Some(port)),
                None => (value.as_str(), None),
            };
            if name.is_empty() || !name.bytes().all(is_name_byte) {
                return None;
            }
            (name, port)
        };
        let port = match port {
            None | Some("") => None,
            Some(port) if port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) => {
                Some(port.to_string())
            }
            Some(_) => return None,
        };
        Some(Host {
            name: name.to_string(),
            port,
        })
    }
}

/// Whether `b` may be part of a registered name or an IPv4 address in an
/// authority (RFC 3986 section 3.2.2).
fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'%'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b';'
                | b'='
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_are_read_as_a_browser_sends_them() {
        let site = |value: &str| Site::parse(value).map(|s| (s.scheme, s.host.name, s.host.port));
        let own = |scheme: &str, name: &str, port: Option<&str>| {
            Some((
                scheme.to_string(),
                name.to_string(),
                port.map(str::to_string),
            ))
        };
        assert_eq!(
            site("https://example.com"),
            own("https", "example.com", None)
        );
        assert_eq!(
            site("HTTPS://Example.COM:443"),
            own("https", "example.com", None)
        );
        assert_eq!(
            site("http://example.com:80"),
            own("http", "example.com", None)
        );
        assert_eq!(
            site("http://example.com:443"),
            own("http", "example.com", Some("443"))
        );
        assert_eq!(
            site("http://[::1]:8080"),
            own("http", "[::1]", Some("8080"))
        );
        assert_eq!(site("http://localhost:"), own("http", "localhost", None));
        for bad in [
            "",
            "null",
            "example.com",
            "https://",
            "https://example.com/",
            "https://example.com/page",
            "https://user@example.com",
            "https://example.com:port",
            "https://example.com:123456",
            "https://a b",
            "https://example.com https://elsewhere.example",
            "https://a,b",
            "1http://example.com",
            "https://[::1",
            "https://[::1]x",
        ] {
            assert_eq!(Site::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn entries_that_are_not_origins_or_hosts_are_turned_down() {
        for bad in ["null", "example.com", "https://example.com/path", ""] {
            let error = OriginPolicy::same_origin().allow_origin(bad).unwrap_err();
            assert!(error.to_string().contains("is not an origin"), "{error}");
        }
        for bad in ["", "https://example.com", "a b", "example.com:x"] {
            let error = OriginPolicy::same_origin().allow_host(bad).unwrap_err();
            assert!(error.to_string().contains("is not a host"), "{error}");
        }
    }

    #[test]
    fn an_entry_given_twice_is_kept_once() {
        let policy = OriginPolicy::same_origin()
            .allow_origin("https://app.example")
            .and_then(|p| p.allow_origin("HTTPS://app.example:443"))
            .and_then(|p| p.allow_host("api.example"))
            .and_then(|p| p.allow_host("API.example"))
            .unwrap();
        assert_eq!(policy.origins.len(), 1);
        assert_eq!(policy.hosts.len(), 1);
        assert_eq!(OriginPolicy::default(), OriginPolicy::same_origin());
    }
}
