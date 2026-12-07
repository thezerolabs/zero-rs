//! Online `zr-ctl` membership administration commands: `members`, `add`,
//! `remove`, `replace`, `address`, `drop-change`, `forget`, and `new-group`.
//!
//! Every command queries `GET /admin/node` before mutating state, verifies a
//! target node's number before joining or dropping a learner, follows
//! `leader_admin` redirects when a member is not the partition's primary,
//! checks `durable_epoch` (never in-memory `epoch`) when verifying safety for
//! `forget` / `forget --all-safe`, requires `--yes` whenever a change lowers
//! fault tolerance or leaves `survives == 0`, and succeeds idempotently when
//! re-run after completion.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use zero_rs_client::ctl::{NO_NODE, NodeInfo, parse_node_info, verify_node_number};

const EXIT_OK: i32 = 0;
const EXIT_REFUSED: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_CONNECT: i32 = 3;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_HOLD_NS: u64 = 2_000_000_000;
const MAX_HOLD_NS: u64 = 60_000_000_000;
const MAX_HTTP_RESPONSE: usize = 2 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 16;

const MEMBERSHIP_SUBCOMMANDS: &[&str] = &[
    "members",
    "add",
    "remove",
    "replace",
    "address",
    "drop-change",
    "forget",
    "new-group",
];

/// Returns whether `raw_args` invokes one of the online membership commands.
pub(crate) fn matches(raw_args: &[OsString]) -> bool {
    find_subcommand(raw_args).is_some()
}

fn find_subcommand(raw_args: &[OsString]) -> Option<&str> {
    let mut i = 0;
    while i < raw_args.len() {
        let Some(arg) = raw_args[i].to_str() else {
            return None;
        };
        if arg == "--" {
            return raw_args
                .get(i + 1)
                .and_then(|s| s.to_str())
                .filter(|s| MEMBERSHIP_SUBCOMMANDS.contains(s));
        }
        if arg.starts_with("--") {
            let name = arg.split_once('=').map_or(arg, |(k, _)| k);
            let takes_value = matches!(
                name,
                "--addr"
                    | "--admin"
                    | "--token-file"
                    | "--ca"
                    | "--roots"
                    | "--cert"
                    | "--key"
                    | "--server-name"
                    | "--timeout"
                    | "--hold"
                    | "--at"
                    | "--peer"
                    | "--client"
                    | "--admin-addr"
                    | "--stint"
                    | "--old-stint"
                    | "--node"
                    | "--member"
            );
            if takes_value && !arg.contains('=') {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        return MEMBERSHIP_SUBCOMMANDS.contains(&arg).then_some(arg);
    }
    None
}

#[derive(Clone, Debug)]
struct HttpOpts {
    token: Option<String>,
    tls: bool,
    ca: Option<String>,
    cert: Option<String>,
    key: Option<String>,
    server_name: Option<String>,
    timeout: Duration,
}

impl Default for HttpOpts {
    fn default() -> Self {
        Self {
            token: None,
            tls: false,
            ca: None,
            cert: None,
            key: None,
            server_name: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }
}

#[derive(Clone)]
struct HttpClient {
    token: Option<String>,
    #[cfg(feature = "tls")]
    tls_cfg: Option<std::sync::Arc<zero_rs_client::rustls::ClientConfig>>,
    #[cfg(feature = "tls")]
    server_name: Option<String>,
    timeout: Duration,
}

struct HttpReply {
    status: u16,
    body: Vec<u8>,
}

impl HttpClient {
    fn build(opts: &HttpOpts) -> Result<Self, (i32, String)> {
        let token = match &opts.token {
            Some(path) => Some(read_token_file(path).map_err(|e| (EXIT_USAGE, e))?),
            None => None,
        };
        let wants_tls = opts.tls
            || opts.ca.is_some()
            || opts.cert.is_some()
            || opts.key.is_some()
            || opts.server_name.is_some();
        if opts.cert.is_some() != opts.key.is_some() {
            return Err((
                EXIT_USAGE,
                "--cert and --key must be provided together".to_string(),
            ));
        }
        #[cfg(not(feature = "tls"))]
        if wants_tls {
            return Err((
                EXIT_USAGE,
                "this build of zr-ctl was compiled without TLS support".to_string(),
            ));
        }
        #[cfg(feature = "tls")]
        let tls_cfg = if wants_tls {
            Some(build_tls_config(
                opts.ca.as_deref(),
                opts.cert.as_deref(),
                opts.key.as_deref(),
            )?)
        } else {
            None
        };
        Ok(Self {
            token,
            #[cfg(feature = "tls")]
            tls_cfg,
            #[cfg(feature = "tls")]
            server_name: opts.server_name.clone(),
            timeout: opts.timeout,
        })
    }

    fn request(
        &self,
        addr: &str,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        deadline: Instant,
    ) -> Result<HttpReply, String> {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| format!("timed out contacting {addr}"))?;
        let sock = connect_addr(addr, left)?;
        let _ = sock.set_read_timeout(Some(left));
        let _ = sock.set_write_timeout(Some(left));
        let host = host_header(addr);
        let mut req = Vec::with_capacity(256 + body.map_or(0, <[u8]>::len));
        let _ = write!(
            req,
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n"
        );
        if let Some(tok) = &self.token {
            let _ = write!(req, "Authorization: Bearer {tok}\r\n");
        }
        if method == "POST" {
            req.extend_from_slice(b"x-zr-admin: 1\r\n");
        }
        if let Some(payload) = body {
            let _ = write!(
                req,
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                payload.len()
            );
        }
        req.extend_from_slice(b"\r\n");
        if let Some(payload) = body {
            req.extend_from_slice(payload);
        }

        #[cfg(feature = "tls")]
        if let Some(cfg) = &self.tls_cfg {
            let sni_host = self.server_name.as_deref().unwrap_or_else(|| host_of(addr));
            let sni = zero_rs_client::rustls::pki_types::ServerName::try_from(sni_host.to_string())
                .map_err(|_| format!("invalid TLS server name {sni_host:?}"))?;
            let conn = zero_rs_client::rustls::ClientConnection::new(cfg.clone(), sni)
                .map_err(|e| format!("TLS setup for {addr}: {e}"))?;
            let mut stream = zero_rs_client::rustls::StreamOwned::new(conn, sock);
            stream
                .write_all(&req)
                .map_err(|e| format!("writing request to {addr}: {e}"))?;
            stream
                .flush()
                .map_err(|e| format!("flushing request to {addr}: {e}"))?;
            return read_http_reply(&mut stream, addr);
        }

        let mut stream = sock;
        stream
            .write_all(&req)
            .map_err(|e| format!("writing request to {addr}: {e}"))?;
        stream
            .flush()
            .map_err(|e| format!("flushing request to {addr}: {e}"))?;
        read_http_reply(&mut stream, addr)
    }

    fn get_node(&self, addr: &str, deadline: Instant) -> Result<NodeInfo, (i32, String)> {
        let reply = self
            .request(addr, "GET", "/admin/node", None, deadline)
            .map_err(|e| (EXIT_CONNECT, e))?;
        if reply.status != 200 {
            return Err((
                EXIT_REFUSED,
                format!(
                    "{addr} GET /admin/node returned HTTP {}: {}",
                    reply.status,
                    extract_error_detail(&reply.body)
                ),
            ));
        }
        parse_node_info(&reply.body).map_err(|e| (EXIT_REFUSED, format!("{addr}: {e}")))
    }

    fn get_members(
        &self,
        addr: &str,
        partition: u32,
        deadline: Instant,
    ) -> Result<JsonVal, (i32, String)> {
        let path = format!("/admin/members/{partition}");
        let reply = self
            .request(addr, "GET", &path, None, deadline)
            .map_err(|e| (EXIT_CONNECT, e))?;
        if reply.status != 200 {
            return Err((
                EXIT_REFUSED,
                format!(
                    "{addr} GET {path} returned HTTP {}: {}",
                    reply.status,
                    extract_error_detail(&reply.body)
                ),
            ));
        }
        parse_json(&reply.body).map_err(|e| (EXIT_REFUSED, format!("{addr} GET {path}: {e}")))
    }

    fn submit_and_wait(
        &self,
        addr: &str,
        path: &str,
        body: &str,
        deadline: Instant,
    ) -> Result<JsonVal, (i32, String)> {
        let reply = self
            .request(addr, "POST", path, Some(body.as_bytes()), deadline)
            .map_err(|e| (EXIT_CONNECT, e))?;
        if reply.status != 202 {
            return Err((
                EXIT_REFUSED,
                format!(
                    "{addr} POST {path} returned HTTP {}: {}",
                    reply.status,
                    extract_error_detail(&reply.body)
                ),
            ));
        }
        let accepted = parse_json(&reply.body)
            .map_err(|e| (EXIT_REFUSED, format!("{addr} POST {path}: {e}")))?;
        let cmd_id = accepted.u64_field("command").ok_or_else(|| {
            (
                EXIT_REFUSED,
                format!("{addr} POST {path}: missing command id"),
            )
        })?;
        let poll_path = format!("/admin/commands/{cmd_id}");
        let mut backoff = Duration::from_millis(10);
        loop {
            let status_reply = self
                .request(addr, "GET", &poll_path, None, deadline)
                .map_err(|e| (EXIT_CONNECT, e))?;
            if status_reply.status != 200 {
                return Err((
                    EXIT_REFUSED,
                    format!(
                        "{addr} GET {poll_path} returned HTTP {}: {}",
                        status_reply.status,
                        extract_error_detail(&status_reply.body)
                    ),
                ));
            }
            let val = parse_json(&status_reply.body)
                .map_err(|e| (EXIT_REFUSED, format!("{addr} GET {poll_path}: {e}")))?;
            match val.str_field("status") {
                Some("pending") => {
                    if Instant::now() >= deadline {
                        return Err((
                            EXIT_REFUSED,
                            format!("timed out waiting for command {cmd_id} on {addr}"),
                        ));
                    }
                    std::thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_millis(100));
                }
                Some("done") | Some("refused") => return Ok(val),
                other => {
                    return Err((
                        EXIT_REFUSED,
                        format!("{addr} GET {poll_path}: unexpected status {other:?}"),
                    ));
                }
            }
        }
    }
}

fn read_token_file(path: &str) -> Result<String, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("--token-file {path}: {e}"))?;
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(format!(
            "--token-file {path}: token must be one line of visible ASCII characters"
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(feature = "tls")]
fn build_tls_config(
    ca: Option<&str>,
    cert: Option<&str>,
    key: Option<&str>,
) -> Result<std::sync::Arc<zero_rs_client::rustls::ClientConfig>, (i32, String)> {
    use zero_rs_client::rustls;
    use zero_rs_client::rustls::pki_types::pem::PemObject as _;
    use zero_rs_client::rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let Some(ca_path) = ca else {
        return Err((
            EXIT_USAGE,
            "--tls requires --ca <PEM> (or --roots <PEM>)".to_string(),
        ));
    };
    let certs = CertificateDer::pem_file_iter(ca_path)
        .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
        .map_err(|e| (EXIT_USAGE, format!("--ca {ca_path}: {e}")))?;
    let mut roots = rustls::RootCertStore::empty();
    let (usable, _) = roots.add_parsable_certificates(certs);
    if usable == 0 {
        return Err((
            EXIT_USAGE,
            format!("--ca {ca_path}: no usable root certificates"),
        ));
    }
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::ring::default_provider()));
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| (EXIT_USAGE, format!("TLS setup failed: {e}")))?
        .with_root_certificates(roots);
    let mut config = match (cert, key) {
        (Some(cert_path), Some(key_path)) => {
            let chain = CertificateDer::pem_file_iter(cert_path)
                .and_then(|iter| iter.collect::<Result<Vec<_>, _>>())
                .map_err(|e| (EXIT_USAGE, format!("--cert {cert_path}: {e}")))?;
            if chain.is_empty() {
                return Err((
                    EXIT_USAGE,
                    format!("--cert {cert_path}: empty certificate chain"),
                ));
            }
            let priv_key = PrivateKeyDer::from_pem_file(key_path)
                .map_err(|e| (EXIT_USAGE, format!("--key {key_path}: {e}")))?;
            let mut cfg = builder
                .with_client_auth_cert(chain, priv_key)
                .map_err(|e| (EXIT_USAGE, format!("TLS client identity invalid: {e}")))?;
            cfg.resumption = rustls::client::Resumption::disabled();
            cfg
        }
        _ => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(std::sync::Arc::new(config))
}

fn connect_addr(addr: &str, timeout: Duration) -> Result<TcpStream, String> {
    let mut last_err = None;
    let resolved: Vec<_> = addr
        .to_socket_addrs()
        .map_err(|e| format!("resolving {addr}: {e}"))?
        .collect();
    if resolved.is_empty() {
        return Err(format!("address {addr} resolved to no sockets"));
    }
    for sa in resolved {
        match TcpStream::connect_timeout(&sa, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "connecting to {addr}: {}",
        last_err.map_or_else(|| "connection failed".to_string(), |e| e.to_string())
    ))
}

fn host_header(addr: &str) -> &str {
    addr
}

#[cfg(feature = "tls")]
fn host_of(addr: &str) -> &str {
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

fn read_http_reply(stream: &mut impl Read, addr: &str) -> Result<HttpReply, String> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("reading status line from {addr}: {e}"))?;
    let mut parts = status_line.split_whitespace();
    let _proto = parts
        .next()
        .ok_or_else(|| format!("{addr}: empty HTTP response"))?;
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("{addr}: malformed HTTP status line {status_line:?}"))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("reading headers from {addr}: {e}"))?;
        if n == 0 {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let body = if chunked {
        read_chunked(&mut reader, addr)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_RESPONSE {
            return Err(format!("{addr}: response body too large ({len} bytes)"));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("reading response body from {addr}: {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_HTTP_RESPONSE + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("reading response body from {addr}: {e}"))?;
        if buf.len() > MAX_HTTP_RESPONSE {
            return Err(format!("{addr}: response body exceeded maximum size"));
        }
        buf
    };
    Ok(HttpReply { status, body })
}

fn read_chunked(reader: &mut impl BufRead, addr: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        reader
            .read_line(&mut size_line)
            .map_err(|e| format!("reading chunk size from {addr}: {e}"))?;
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("{addr}: invalid chunk size {hex:?}"))?;
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > MAX_HTTP_RESPONSE {
            return Err(format!("{addr}: chunked response exceeded maximum size"));
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|e| format!("reading chunk body from {addr}: {e}"))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format!("reading chunk terminator from {addr}: {e}"))?;
    }
}

fn extract_error_detail(body: &[u8]) -> String {
    if let Ok(val) = parse_json(body)
        && let Some(detail) = val.str_field("detail")
        && !detail.is_empty()
    {
        return detail.to_string();
    }
    String::from_utf8_lossy(body).trim().to_string()
}

// ---------------------------------------------------------------------------
// Minimal strict zero-dependency JSON parser and serializer
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Obj(m) => Some(m),
            _ => None,
        }
    }

    fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Arr(v) => Some(v),
            _ => None,
        }
    }

    fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj()?.get(key)
    }

    fn str_field(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    fn u64_field(&self, key: &str) -> Option<u64> {
        match self.get(key)? {
            JsonVal::Num(n) => Some(*n),
            _ => None,
        }
    }

    fn u32_field(&self, key: &str) -> Option<u32> {
        u32::try_from(self.u64_field(key)?).ok()
    }

    fn u16_field(&self, key: &str) -> Option<u16> {
        u16::try_from(self.u64_field(key)?).ok()
    }

    fn bool_field(&self, key: &str) -> Option<bool> {
        match self.get(key)? {
            JsonVal::Bool(b) => Some(*b),
            _ => None,
        }
    }

    fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_to(&mut out);
        out
    }

    fn write_to(&self, out: &mut String) {
        match self {
            JsonVal::Null => out.push_str("null"),
            JsonVal::Bool(true) => out.push_str("true"),
            JsonVal::Bool(false) => out.push_str("false"),
            JsonVal::Num(n) => {
                let _ = write!(out, "{n}");
            }
            JsonVal::Str(s) => write_json_str(out, s),
            JsonVal::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_to(out);
                }
                out.push(']');
            }
            JsonVal::Obj(map) => {
                out.push('{');
                for (i, (k, v)) in map.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_str(out, k);
                    out.push(':');
                    v.write_to(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_json(input: &[u8]) -> Result<JsonVal, String> {
    std::str::from_utf8(input).map_err(|_| "response is not valid UTF-8".to_string())?;
    let mut p = JsonParser {
        bytes: input,
        pos: 0,
    };
    let val = p.parse_val(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing bytes after JSON value".to_string());
    }
    Ok(val)
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting too deep".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(depth + 1),
            Some(b'[') => self.parse_arr(depth + 1),
            Some(b'"') => self.parse_str().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", JsonVal::Null),
            Some(b'0'..=b'9') => self.parse_u64().map(JsonVal::Num),
            _ => Err(format!("unexpected JSON token at offset {}", self.pos)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("invalid JSON literal at offset {}", self.pos))
        }
    }

    fn parse_u64(&mut self) -> Result<u64, String> {
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid number".to_string())?;
        s.parse::<u64>()
            .map_err(|_| format!("invalid integer {s:?}"))
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected string".to_string());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self
                    .bytes
                    .get(self.pos)
                    .ok_or_else(|| "unterminated escape".to_string())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hex_bytes = self
                            .bytes
                            .get(self.pos..self.pos + 4)
                            .ok_or_else(|| "short unicode escape".to_string())?;
                        let hex = std::str::from_utf8(hex_bytes)
                            .map_err(|_| "bad unicode escape".to_string())?;
                        let code = u32::from_str_radix(hex, 16)
                            .map_err(|_| "bad unicode hex".to_string())?;
                        let ch = char::from_u32(code)
                            .ok_or_else(|| "invalid unicode scalar".to_string())?;
                        out.push(ch);
                        self.pos += 4;
                    }
                    _ => return Err("unknown JSON escape".to_string()),
                }
            } else {
                let rest = std::str::from_utf8(&self.bytes[self.pos..])
                    .map_err(|_| "invalid UTF-8".to_string())?;
                let ch = rest
                    .chars()
                    .next()
                    .ok_or_else(|| "unterminated string".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("unterminated JSON string".to_string())
    }

    fn parse_arr(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("malformed JSON array".to_string()),
            }
        }
    }

    fn parse_obj(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_str()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' in JSON object".to_string());
            }
            self.pos += 1;
            let val = self.parse_val(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err("malformed JSON object".to_string()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Domain helpers over parsed JSON member records
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
struct MemberAddr {
    use_kind: String,
    address: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MemberEntry {
    node: u16,
    stint: u64,
    addresses: Vec<MemberAddr>,
}

impl MemberEntry {
    fn addr(&self, use_kind: &str) -> Option<&str> {
        self.addresses
            .iter()
            .find(|a| a.use_kind == use_kind)
            .map(|a| a.address.as_str())
    }

    fn to_json_val(&self) -> JsonVal {
        let mut m = BTreeMap::new();
        m.insert("node".to_string(), JsonVal::Num(u64::from(self.node)));
        m.insert("stint".to_string(), JsonVal::Num(self.stint));
        let addrs = self
            .addresses
            .iter()
            .map(|a| {
                let mut am = BTreeMap::new();
                am.insert("use".to_string(), JsonVal::Str(a.use_kind.clone()));
                am.insert("address".to_string(), JsonVal::Str(a.address.clone()));
                JsonVal::Obj(am)
            })
            .collect();
        m.insert("addresses".to_string(), JsonVal::Arr(addrs));
        JsonVal::Obj(m)
    }
}

fn parse_addresses_val(val: &JsonVal) -> Vec<MemberAddr> {
    val.as_arr()
        .map(|arr| {
            arr.iter()
                .filter_map(|item| {
                    Some(MemberAddr {
                        use_kind: item.str_field("use")?.to_string(),
                        address: item.str_field("address")?.to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn parse_members_from_record(rec: &JsonVal) -> Result<Vec<MemberEntry>, (i32, String)> {
    let arr = rec
        .get("members")
        .and_then(JsonVal::as_arr)
        .ok_or_else(|| (EXIT_REFUSED, "record is missing 'members' list".to_string()))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let node = item
            .u16_field("node")
            .ok_or_else(|| (EXIT_REFUSED, "member entry missing 'node'".to_string()))?;
        let stint = item
            .u64_field("stint")
            .ok_or_else(|| (EXIT_REFUSED, "member entry missing 'stint'".to_string()))?;
        let addresses = item
            .get("addresses")
            .map(parse_addresses_val)
            .unwrap_or_default();
        out.push(MemberEntry {
            node,
            stint,
            addresses,
        });
    }
    Ok(out)
}

fn quorum(n: usize) -> usize {
    n / 2 + 1
}

fn survives(n: usize) -> usize {
    if n == 0 { 0 } else { n - quorum(n) }
}

fn format_members_summary(members: &[MemberEntry]) -> String {
    let mut out = String::new();
    for (i, m) in members.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "n{}(stint={}", m.node, m.stint);
        if let Some(peer) = m.addr("peer") {
            let _ = write!(out, ",peer={peer}");
        }
        if let Some(admin) = m.addr("admin") {
            let _ = write!(out, ",admin={admin}");
        }
        out.push(')');
    }
    out
}

fn require_yes_if_needed(
    cur_n: usize,
    next_n: usize,
    yes: bool,
    action: &str,
) -> Result<(), (i32, String)> {
    let cur_s = survives(cur_n);
    let next_s = survives(next_n);
    if (next_s < cur_s || next_s == 0) && !yes {
        let extra = if next_n == 2 {
            " A 2-member group tolerates 0 unavailable members (any single outage stalls writes)."
        } else if next_n == 1 {
            " A 1-member group tolerates 0 failures."
        } else {
            ""
        };
        return Err((
            EXIT_REFUSED,
            format!(
                "{action} leaves {next_n} member(s) (survives {cur_s} -> {next_s}).{extra} Pass \
                 --yes to confirm."
            ),
        ));
    }
    Ok(())
}

/// Resolves the primary admin address for `partition` starting from `seed_addr`,
/// verifying `GET /admin/node` on the initial node and following `leader_admin`
/// hops when needed. Returns `(admin_addr, members_snapshot)`.
fn resolve_primary(
    client: &HttpClient,
    seed_addr: &str,
    partition: u32,
    deadline: Instant,
) -> Result<(String, JsonVal), (i32, String)> {
    let _ = client.get_node(seed_addr, deadline)?;
    let mut current_addr = seed_addr.to_string();
    let mut hops = 0u32;
    loop {
        let snap = client.get_members(&current_addr, partition, deadline)?;
        if snap.str_field("state") != Some("active") {
            return Ok((current_addr, snap));
        }
        if snap.str_field("consensus_role") == Some("primary") {
            return Ok((current_addr, snap));
        }
        if let Some(leader_admin) = snap.str_field("leader_admin")
            && leader_admin != current_addr
            && Instant::now() < deadline
        {
            let _ = client.get_node(leader_admin, deadline)?;
            current_addr = leader_admin.to_string();
            hops = hops.saturating_add(1);
            if hops > 4 {
                std::thread::sleep(Duration::from_millis(25));
            }
            continue;
        }
        // Try any other member's admin address if leader is not known yet.
        if let Some(rec) = snap.get("record")
            && let Ok(members) = parse_members_from_record(rec)
        {
            for m in &members {
                if let Some(admin) = m.addr("admin")
                    && admin != current_addr
                    && let Ok(other) = client.get_members(admin, partition, deadline)
                    && other.str_field("state") == Some("active")
                    && other.str_field("consensus_role") == Some("primary")
                {
                    let _ = client.get_node(admin, deadline)?;
                    return Ok((admin.to_string(), other));
                }
            }
        }
        if Instant::now() >= deadline {
            return Ok((current_addr, snap));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn parse_duration(raw: &str) -> Result<Duration, String> {
    let raw = raw.trim();
    if let Some(ms) = raw.strip_suffix("ms") {
        let n: u64 = ms
            .parse()
            .map_err(|_| format!("invalid duration {raw:?}"))?;
        return Ok(Duration::from_millis(n));
    }
    if let Some(s) = raw.strip_suffix('s') {
        let n: u64 = s.parse().map_err(|_| format!("invalid duration {raw:?}"))?;
        return Ok(Duration::from_secs(n));
    }
    if let Some(m) = raw.strip_suffix('m') {
        let n: u64 = m.parse().map_err(|_| format!("invalid duration {raw:?}"))?;
        return Ok(Duration::from_secs(n.saturating_mul(60)));
    }
    let secs: u64 = raw
        .parse()
        .map_err(|_| format!("invalid duration {raw:?} (use e.g. 2s, 500ms, 1m)"))?;
    Ok(Duration::from_secs(secs))
}

fn parse_member_spec(spec: &str) -> Result<MemberEntry, String> {
    let parts: Vec<&str> = spec.split(',').collect();
    if parts.is_empty() {
        return Err(format!("empty --member specification {spec:?}"));
    }
    // Supports either key=value pairs (`node=0,peer=...,client=...,admin=...`)
    // or positional `node,peer[,admin[,client]]` where node is first and
    // remaining items can be `peer=...`/`client=...`/`admin=...` or bare peer.
    let mut node: Option<u16> = None;
    let mut addresses: Vec<MemberAddr> = Vec::new();
    let mut put_addr = |use_kind: &str, addr: &str| -> Result<(), String> {
        if addr.is_empty() {
            return Err(format!("empty {use_kind} address in --member {spec:?}"));
        }
        if let Some(existing) = addresses.iter_mut().find(|a| a.use_kind == use_kind) {
            existing.address = addr.to_string();
        } else {
            addresses.push(MemberAddr {
                use_kind: use_kind.to_string(),
                address: addr.to_string(),
            });
        }
        Ok(())
    };
    for (idx, part) in parts.iter().enumerate() {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            match k {
                "node" => {
                    let n: u16 = v
                        .parse()
                        .map_err(|_| format!("invalid node number {v:?} in --member {spec:?}"))?;
                    if n == NO_NODE {
                        return Err("node number 65535 is reserved".to_string());
                    }
                    node = Some(n);
                }
                "peer" | "client" | "admin" => put_addr(k, v)?,
                _ => {
                    return Err(format!(
                        "unknown key {k:?} in --member {spec:?} (expected node, peer, client, \
                         admin)"
                    ));
                }
            }
        } else if idx == 0 {
            let n: u16 = part
                .parse()
                .map_err(|_| format!("invalid node number {part:?} in --member {spec:?}"))?;
            if n == NO_NODE {
                return Err("node number 65535 is reserved".to_string());
            }
            node = Some(n);
        } else if idx == 1 {
            put_addr("peer", part)?;
        } else if idx == 2 {
            put_addr("admin", part)?;
        } else if idx == 3 {
            put_addr("client", part)?;
        } else {
            return Err(format!("too many fields in --member {spec:?}"));
        }
    }
    let node = node.ok_or_else(|| format!("missing node number in --member {spec:?}"))?;
    if !addresses.iter().any(|a| a.use_kind == "peer") {
        return Err(format!("missing peer address in --member {spec:?}"));
    }
    Ok(MemberEntry {
        node,
        stint: 0,
        addresses,
    })
}

fn merge_addresses(
    base: Vec<MemberAddr>,
    peer: Option<&str>,
    client: Option<&str>,
    admin: Option<&str>,
    fallback_admin: Option<&str>,
) -> Vec<MemberAddr> {
    let mut out = base;
    let mut set_addr = |kind: &str, val: &str, force: bool| {
        if let Some(existing) = out.iter_mut().find(|a| a.use_kind == kind) {
            if force {
                existing.address = val.to_string();
            }
        } else {
            out.push(MemberAddr {
                use_kind: kind.to_string(),
                address: val.to_string(),
            });
        }
    };
    if let Some(p) = peer {
        set_addr("peer", p, true);
    }
    if let Some(c) = client {
        set_addr("client", c, true);
    }
    if let Some(a) = admin {
        set_addr("admin", a, true);
    } else if let Some(a) = fallback_admin {
        set_addr("admin", a, false);
    }
    out
}

// ---------------------------------------------------------------------------
// Command execution
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ParsedArgs {
    subcommand: String,
    positionals: Vec<String>,
    http: HttpOpts,
    addr: Option<String>,
    at: Option<String>,
    peer: Option<String>,
    client_addr: Option<String>,
    admin_addr: Option<String>,
    hold_ns: u64,
    stint: Option<u64>,
    old_stint: Option<u64>,
    node_opt: Option<u16>,
    members: Vec<MemberEntry>,
    json: bool,
    yes: bool,
    all_safe: bool,
    all_members: bool,
    no_wait: bool,
    force: bool,
}

fn parse_cli(raw_args: &[OsString]) -> Result<ParsedArgs, String> {
    let mut parsed = ParsedArgs {
        hold_ns: DEFAULT_HOLD_NS,
        ..ParsedArgs::default()
    };
    let mut iter = raw_args.iter().peekable();
    let take_val = |flag: &str,
                    inline: Option<&str>,
                    it: &mut std::iter::Peekable<std::slice::Iter<'_, OsString>>|
     -> Result<String, String> {
        if let Some(v) = inline {
            return Ok(v.to_string());
        }
        let next = it
            .next()
            .ok_or_else(|| format!("{flag} requires a value"))?;
        next.to_str()
            .map(str::to_string)
            .ok_or_else(|| format!("{flag} value must be valid UTF-8"))
    };
    while let Some(raw) = iter.next() {
        let arg = raw
            .to_str()
            .ok_or_else(|| "arguments must be valid UTF-8".to_string())?;
        if arg == "--" {
            for rest in iter {
                let s = rest
                    .to_str()
                    .ok_or_else(|| "arguments must be valid UTF-8".to_string())?;
                if parsed.subcommand.is_empty() {
                    parsed.subcommand = s.to_string();
                } else {
                    parsed.positionals.push(s.to_string());
                }
            }
            break;
        }
        if arg.starts_with("--") {
            let (name, inline) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (arg, None),
            };
            match name {
                "--addr" | "--admin" => {
                    parsed.addr = Some(take_val(name, inline, &mut iter)?);
                }
                "--at" => {
                    parsed.at = Some(take_val(name, inline, &mut iter)?);
                }
                "--peer" => {
                    parsed.peer = Some(take_val(name, inline, &mut iter)?);
                }
                "--client" => {
                    parsed.client_addr = Some(take_val(name, inline, &mut iter)?);
                }
                "--admin-addr" => {
                    parsed.admin_addr = Some(take_val(name, inline, &mut iter)?);
                }
                "--token-file" => {
                    parsed.http.token = Some(take_val(name, inline, &mut iter)?);
                }
                "--tls" => {
                    if inline.is_some() {
                        return Err("--tls takes no value".to_string());
                    }
                    parsed.http.tls = true;
                }
                "--ca" | "--roots" => {
                    parsed.http.ca = Some(take_val(name, inline, &mut iter)?);
                    parsed.http.tls = true;
                }
                "--cert" => {
                    parsed.http.cert = Some(take_val(name, inline, &mut iter)?);
                    parsed.http.tls = true;
                }
                "--key" => {
                    parsed.http.key = Some(take_val(name, inline, &mut iter)?);
                    parsed.http.tls = true;
                }
                "--server-name" => {
                    parsed.http.server_name = Some(take_val(name, inline, &mut iter)?);
                    parsed.http.tls = true;
                }
                "--timeout" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parsed.http.timeout = parse_duration(&v)?;
                }
                "--hold" => {
                    let v = take_val(name, inline, &mut iter)?;
                    let d = parse_duration(&v)?;
                    let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
                    if ns > MAX_HOLD_NS {
                        return Err("--hold must be at most 60s".to_string());
                    }
                    parsed.hold_ns = ns;
                }
                "--stint" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parsed.stint = Some(v.parse().map_err(|_| format!("invalid --stint {v:?}"))?);
                }
                "--old-stint" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parsed.old_stint = Some(
                        v.parse()
                            .map_err(|_| format!("invalid --old-stint {v:?}"))?,
                    );
                }
                "--node" => {
                    let v = take_val(name, inline, &mut iter)?;
                    let n: u16 = v.parse().map_err(|_| format!("invalid --node {v:?}"))?;
                    if n == NO_NODE {
                        return Err("node number 65535 is reserved".to_string());
                    }
                    parsed.node_opt = Some(n);
                }
                "--member" => {
                    let v = take_val(name, inline, &mut iter)?;
                    parsed.members.push(parse_member_spec(&v)?);
                }
                "--json" => parsed.json = true,
                "--yes" => parsed.yes = true,
                "--all-safe" => parsed.all_safe = true,
                "--all" => parsed.all_members = true,
                "--no-wait" => parsed.no_wait = true,
                "--force" => parsed.force = true,
                other => return Err(format!("unknown option {other:?}")),
            }
            continue;
        }
        if parsed.subcommand.is_empty() {
            parsed.subcommand = arg.to_string();
        } else {
            parsed.positionals.push(arg.to_string());
        }
    }
    if parsed.subcommand.is_empty() {
        return Err("missing membership subcommand".to_string());
    }
    Ok(parsed)
}

fn parse_u32_pos(args: &[String], idx: usize, name: &str) -> Result<u32, (i32, String)> {
    let raw = args
        .get(idx)
        .ok_or_else(|| (EXIT_USAGE, format!("missing required argument <{name}>")))?;
    raw.parse::<u32>()
        .map_err(|_| (EXIT_USAGE, format!("invalid {name} {raw:?}")))
}

fn parse_node_pos(args: &[String], idx: usize, name: &str) -> Result<u16, (i32, String)> {
    let raw = args
        .get(idx)
        .ok_or_else(|| (EXIT_USAGE, format!("missing required argument <{name}>")))?;
    let n: u16 = raw
        .parse()
        .map_err(|_| (EXIT_USAGE, format!("invalid {name} {raw:?}")))?;
    if n == NO_NODE {
        return Err((EXIT_USAGE, "node number 65535 is reserved".to_string()));
    }
    Ok(n)
}

/// Runs a membership CLI command and returns the process exit status.
pub(crate) fn run(raw_args: &[OsString], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let parsed = match parse_cli(raw_args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(err, "error: {msg}");
            return EXIT_USAGE;
        }
    };
    let client = match HttpClient::build(&parsed.http) {
        Ok(c) => c,
        Err((code, msg)) => {
            let _ = writeln!(err, "error: {msg}");
            return code;
        }
    };
    let deadline = Instant::now() + client.timeout;
    let res = match parsed.subcommand.as_str() {
        "members" => cmd_members(&client, &parsed, deadline, out),
        "add" => cmd_add(&client, &parsed, deadline, out),
        "remove" => cmd_remove(&client, &parsed, deadline, out),
        "replace" => cmd_replace(&client, &parsed, deadline, out),
        "address" => cmd_address(&client, &parsed, deadline, out),
        "drop-change" => cmd_drop_change(&client, &parsed, deadline, out),
        "forget" => cmd_forget(&client, &parsed, deadline, out),
        "new-group" => cmd_new_group(&client, &parsed, deadline, out),
        other => Err((EXIT_USAGE, format!("unknown subcommand {other:?}"))),
    };
    match res {
        Ok(()) => EXIT_OK,
        Err((code, msg)) => {
            let _ = writeln!(err, "error: {msg}");
            code
        }
    }
}

fn require_addr(parsed: &ParsedArgs) -> Result<&str, (i32, String)> {
    parsed
        .addr
        .as_deref()
        .ok_or_else(|| (EXIT_USAGE, "--addr <host:port> is required".to_string()))
}

fn print_member_snapshot(snap: &JsonVal, out: &mut dyn Write) -> io::Result<()> {
    let part = snap.u32_field("partition").unwrap_or(0);
    let node = snap.u16_field("node").unwrap_or(NO_NODE);
    let state = snap.str_field("state").unwrap_or("unknown");
    match state {
        "empty" => writeln!(out, "partition {part} (node {node}): empty"),
        "retired" => {
            let epoch = snap.u32_field("epoch").unwrap_or(0);
            let durable = snap.u32_field("durable_epoch").unwrap_or(epoch);
            let forgotten = snap.bool_field("forgotten").unwrap_or(false);
            let survives_n = snap.u64_field("survives").unwrap_or(0);
            let list = snap
                .get("record")
                .and_then(|r| parse_members_from_record(r).ok())
                .map(|ms| format_members_summary(&ms))
                .unwrap_or_default();
            writeln!(
                out,
                "partition {part} (node {node}): retired epoch={epoch} durable_epoch={durable} \
                 forgotten={forgotten} survives={survives_n} members=[{list}]"
            )
        }
        "active" => {
            let role = snap.str_field("role").unwrap_or("unknown");
            let crole = snap.str_field("consensus_role").unwrap_or("unknown");
            let epoch = snap.u32_field("epoch").unwrap_or(0);
            let durable = snap
                .u32_field("durable_epoch")
                .map_or_else(|| "none".to_string(), |d| d.to_string());
            let survives_n = snap.u64_field("survives").unwrap_or(0);
            let leader = snap
                .u16_field("leader")
                .map_or_else(|| "none".to_string(), |l| format!("n{l}"));
            let list = snap
                .get("record")
                .and_then(|r| parse_members_from_record(r).ok())
                .map(|ms| format_members_summary(&ms))
                .unwrap_or_default();
            write!(
                out,
                "partition {part} (node {node}): role={role} ({crole}) epoch={epoch} \
                 durable_epoch={durable} leader={leader} survives={survives_n} members=[{list}]"
            )?;
            if snap
                .get("pending")
                .is_some_and(|v| !matches!(v, JsonVal::Null))
            {
                write!(out, " pending=yes")?;
            }
            if snap
                .get("open_entry")
                .is_some_and(|v| !matches!(v, JsonVal::Null))
            {
                write!(out, " open_entry=yes")?;
            }
            writeln!(out)
        }
        _ => writeln!(out, "partition {part} (node {node}): state={state}"),
    }
}

fn cmd_members(
    client: &HttpClient,
    parsed: &ParsedArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let node_info = client.get_node(addr, deadline)?;
    let partitions: Vec<u32> = if let Some(raw) = parsed.positionals.first() {
        let p: u32 = raw
            .parse()
            .map_err(|_| (EXIT_USAGE, format!("invalid partition {raw:?}")))?;
        vec![p]
    } else if node_info.partitions.is_empty() {
        vec![0]
    } else {
        node_info.partitions.iter().map(|p| p.partition).collect()
    };
    let mut snaps = Vec::with_capacity(partitions.len());
    for p in partitions {
        snaps.push(client.get_members(addr, p, deadline)?);
    }
    if parsed.json {
        let val = if snaps.len() == 1 && !parsed.positionals.is_empty() {
            snaps.remove(0)
        } else {
            JsonVal::Arr(snaps)
        };
        let _ = writeln!(out, "{}", val.to_json());
    } else {
        for snap in &snaps {
            let _ = print_member_snapshot(snap, out);
        }
    }
    Ok(())
}

fn submit_change_following_leader(
    client: &HttpClient,
    start_addr: &str,
    partition: u32,
    body: &str,
    deadline: Instant,
) -> Result<(String, JsonVal), (i32, String)> {
    let mut addr = start_addr.to_string();
    for _ in 0..10 {
        let res = client.submit_and_wait(&addr, "/admin/members/change", body, deadline)?;
        if res.str_field("status") == Some("done") {
            return Ok((addr, res));
        }
        let reason = res.str_field("reason").unwrap_or("refused");
        if reason == "not_primary" {
            if let Some(leader_admin) = res.str_field("leader_admin")
                && leader_admin != addr
            {
                let _ = client.get_node(leader_admin, deadline)?;
                addr = leader_admin.to_string();
                continue;
            }
            if Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
                if let Ok((next_addr, _)) = resolve_primary(client, &addr, partition, deadline) {
                    addr = next_addr;
                    continue;
                }
            }
        }
        let detail = res
            .str_field("detail")
            .unwrap_or("membership change refused");
        return Err((EXIT_REFUSED, format!("{reason}: {detail}")));
    }
    Err((
        EXIT_REFUSED,
        format!("could not reach primary for partition {partition} after redirects"),
    ))
}

fn wait_for_epoch_and_condition(
    client: &HttpClient,
    start_addr: &str,
    partition: u32,
    min_epoch: u32,
    deadline: Instant,
    check: impl Fn(&[MemberEntry]) -> bool,
) -> Result<JsonVal, (i32, String)> {
    let mut addr = start_addr.to_string();
    loop {
        if let Ok(snap) = client.get_members(&addr, partition, deadline) {
            if let Some(rec) = snap.get("record")
                && let Ok(members) = parse_members_from_record(rec)
            {
                let ep = snap.u32_field("epoch").unwrap_or(0);
                let durable = snap.u32_field("durable_epoch").unwrap_or(0);
                if ep >= min_epoch && durable >= min_epoch && check(&members) {
                    return Ok(snap);
                }
            }
            if let Some(leader_admin) = snap.str_field("leader_admin")
                && leader_admin != addr
            {
                addr = leader_admin.to_string();
            }
        }
        if Instant::now() >= deadline {
            return Err((
                EXIT_REFUSED,
                format!(
                    "timed out waiting for partition {partition} to adopt epoch >= {min_epoch}"
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(30));
    }
}

fn emit_result(
    snap: &JsonVal,
    action: &str,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let rec = snap
        .get("record")
        .ok_or_else(|| (EXIT_REFUSED, "missing record in snapshot".to_string()))?;
    let members = parse_members_from_record(rec)?;
    let epoch = snap.u32_field("epoch").unwrap_or(0);
    let durable = snap.u32_field("durable_epoch").unwrap_or(0);
    let s = survives(members.len());
    if json {
        let _ = writeln!(out, "{}", snap.to_json());
    } else {
        let _ = writeln!(
            out,
            "{action}: epoch={epoch} durable_epoch={durable} survives={s} members=[{}]",
            format_members_summary(&members)
        );
    }
    Ok(())
}

fn cmd_add(
    client: &HttpClient,
    parsed: &ParsedArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let partition = parse_u32_pos(&parsed.positionals, 0, "partition")?;
    let new_node = parse_node_pos(&parsed.positionals, 1, "node")?;
    let target_admin = parsed.at.as_deref().ok_or_else(|| {
        (
            EXIT_USAGE,
            "add requires --at <new-node-admin-addr>".to_string(),
        )
    })?;

    // Always inspect /admin/node on the target before joining and verify its number.
    let target_info = client.get_node(target_admin, deadline)?;
    verify_node_number(target_admin, &target_info, new_node).map_err(|e| (EXIT_REFUSED, e))?;

    let (primary_addr, snap) = resolve_primary(client, addr, partition, deadline)?;
    let rec = snap.get("record").ok_or_else(|| {
        (
            EXIT_REFUSED,
            format!("partition {partition} is not active on {primary_addr}"),
        )
    })?;
    let members = parse_members_from_record(rec)?;
    if members.iter().any(|m| m.node == new_node) {
        return emit_result(&snap, "add (already member)", parsed.json, out);
    }
    require_yes_if_needed(members.len(), members.len() + 1, parsed.yes, "add")?;
    let start_epoch = snap.u32_field("epoch").unwrap_or(0);

    // Join the target node as a learner with an explicit add move record.
    let join_body = format!(
        "{{\"partition\":{partition},\"record\":{},\"replace\":null}}",
        rec.to_json()
    );
    let join_res =
        client.submit_and_wait(target_admin, "/admin/members/join", &join_body, deadline)?;
    if join_res.str_field("status") != Some("done") {
        let reason = join_res.str_field("reason").unwrap_or("refused");
        let detail = join_res.str_field("detail").unwrap_or("join refused");
        return Err((
            EXIT_REFUSED,
            format!("join on {target_admin} refused ({reason}): {detail}"),
        ));
    }
    let join_out = join_res
        .get("outcome")
        .ok_or_else(|| (EXIT_REFUSED, "missing outcome in join reply".to_string()))?;
    let stint = join_out
        .u64_field("stint")
        .ok_or_else(|| (EXIT_REFUSED, "missing stint in join reply".to_string()))?;
    let base_addrs = join_out
        .get("addresses")
        .map(parse_addresses_val)
        .unwrap_or_default();
    let merged_addrs = merge_addresses(
        base_addrs,
        parsed.peer.as_deref(),
        parsed.client_addr.as_deref(),
        parsed.admin_addr.as_deref(),
        Some(target_admin),
    );
    if !merged_addrs.iter().any(|a| a.use_kind == "peer") {
        return Err((
            EXIT_USAGE,
            "joining node reported no peer address; pass --peer <host:port>".to_string(),
        ));
    }
    let new_member = MemberEntry {
        node: new_node,
        stint,
        addresses: merged_addrs,
    };
    let change_body = format!(
        "{{\"partition\":{partition},\"kind\":\"add\",\"hold_ns\":{},\"member\":{}}}",
        parsed.hold_ns,
        new_member.to_json_val().to_json()
    );
    let (primary_addr, change_res) =
        submit_change_following_leader(client, &primary_addr, partition, &change_body, deadline)?;
    if parsed.no_wait {
        if parsed.json {
            let _ = writeln!(out, "{}", change_res.to_json());
        } else {
            let _ = writeln!(out, "add queued for partition {partition} node {new_node}");
        }
        return Ok(());
    }
    let final_snap = wait_for_epoch_and_condition(
        client,
        &primary_addr,
        partition,
        start_epoch.saturating_add(1),
        deadline,
        |ms| ms.iter().any(|m| m.node == new_node && m.stint == stint),
    )?;
    emit_result(&final_snap, "add", parsed.json, out)
}

fn cmd_remove(
    client: &HttpClient,
    parsed: &ParsedArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let partition = parse_u32_pos(&parsed.positionals, 0, "partition")?;
    let target_node = parse_node_pos(&parsed.positionals, 1, "node")?;

    let initial_node = client.get_node(addr, deadline)?;
    let initial_snap = client.get_members(addr, partition, deadline)?;
    // Special case: removing an unregistered/abandoned learner directly on that node
    // (or via `--at <learner-admin>`).
    if let Some(learner_addr) = parsed.at.as_deref() {
        let info = client.get_node(learner_addr, deadline)?;
        verify_node_number(learner_addr, &info, target_node).map_err(|e| (EXIT_REFUSED, e))?;
        let lsnap = client.get_members(learner_addr, partition, deadline)?;
        if lsnap.str_field("state") == Some("active") && lsnap.str_field("role") == Some("learner")
        {
            let stint = parsed
                .stint
                .or_else(|| lsnap.u64_field("stint"))
                .unwrap_or(0);
            let drop_body = if stint > 0 {
                format!("{{\"partition\":{partition},\"stint\":{stint}}}")
            } else {
                format!("{{\"partition\":{partition}}}")
            };
            let drop_res = client.submit_and_wait(
                learner_addr,
                "/admin/members/drop-partition",
                &drop_body,
                deadline,
            )?;
            if drop_res.str_field("status") != Some("done") {
                let reason = drop_res.str_field("reason").unwrap_or("refused");
                let detail = drop_res
                    .str_field("detail")
                    .unwrap_or("drop-partition refused");
                return Err((EXIT_REFUSED, format!("{reason}: {detail}")));
            }
            if parsed.json {
                let _ = writeln!(out, "{}", drop_res.to_json());
            } else {
                let _ = writeln!(
                    out,
                    "removed learner node {target_node} from partition {partition}"
                );
            }
            return Ok(());
        }
    }
    if initial_node.node == Some(target_node)
        && initial_snap.str_field("state") == Some("active")
        && initial_snap.str_field("role") == Some("learner")
    {
        let stint = parsed
            .stint
            .or_else(|| initial_snap.u64_field("stint"))
            .unwrap_or(0);
        let drop_body = if stint > 0 {
            format!("{{\"partition\":{partition},\"stint\":{stint}}}")
        } else {
            format!("{{\"partition\":{partition}}}")
        };
        let drop_res =
            client.submit_and_wait(addr, "/admin/members/drop-partition", &drop_body, deadline)?;
        if drop_res.str_field("status") != Some("done") {
            let reason = drop_res.str_field("reason").unwrap_or("refused");
            let detail = drop_res
                .str_field("detail")
                .unwrap_or("drop-partition refused");
            return Err((EXIT_REFUSED, format!("{reason}: {detail}")));
        }
        if parsed.json {
            let _ = writeln!(out, "{}", drop_res.to_json());
        } else {
            let _ = writeln!(
                out,
                "removed learner node {target_node} from partition {partition}"
            );
        }
        return Ok(());
    }

    let (primary_addr, snap) = resolve_primary(client, addr, partition, deadline)?;
    let rec = snap.get("record").ok_or_else(|| {
        (
            EXIT_REFUSED,
            format!("partition {partition} is not active on {primary_addr}"),
        )
    })?;
    let members = parse_members_from_record(rec)?;
    let Some(existing) = members.iter().find(|m| m.node == target_node) else {
        return emit_result(&snap, "remove (already absent)", parsed.json, out);
    };
    if let Some(want_stint) = parsed.stint
        && existing.stint != want_stint
    {
        return emit_result(&snap, "remove (stint already absent)", parsed.json, out);
    }
    if members.len() <= 1 {
        return Err((
            EXIT_REFUSED,
            "cannot remove the sole member of a partition".to_string(),
        ));
    }
    require_yes_if_needed(members.len(), members.len() - 1, parsed.yes, "remove")?;

    let start_epoch = snap.u32_field("epoch").unwrap_or(0);
    let stint = existing.stint;
    let remaining_admins: Vec<String> = members
        .iter()
        .filter(|m| m.node != target_node)
        .filter_map(|m| m.addr("admin").map(str::to_string))
        .collect();
    let change_body = format!(
        "{{\"partition\":{partition},\"kind\":\"remove\",\"hold_ns\":{},\"node\":{target_node},\"stint\":{stint}}}",
        parsed.hold_ns
    );
    let (used_addr, change_res) =
        submit_change_following_leader(client, &primary_addr, partition, &change_body, deadline)?;
    if parsed.no_wait {
        if parsed.json {
            let _ = writeln!(out, "{}", change_res.to_json());
        } else {
            let _ = writeln!(
                out,
                "remove queued for partition {partition} node {target_node}"
            );
        }
        return Ok(());
    }
    let poll_addr = remaining_admins
        .first()
        .map(String::as_str)
        .unwrap_or(used_addr.as_str());
    let final_snap = wait_for_epoch_and_condition(
        client,
        poll_addr,
        partition,
        start_epoch.saturating_add(1),
        deadline,
        |ms| !ms.iter().any(|m| m.node == target_node && m.stint == stint),
    )?;
    emit_result(&final_snap, "remove", parsed.json, out)
}

fn cmd_replace(
    client: &HttpClient,
    parsed: &ParsedArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let partition = parse_u32_pos(&parsed.positionals, 0, "partition")?;
    let old_node = parse_node_pos(&parsed.positionals, 1, "old-node")?;
    let new_node = parse_node_pos(&parsed.positionals, 2, "new-node")?;
    let target_admin = parsed.at.as_deref().ok_or_else(|| {
        (
            EXIT_USAGE,
            "replace requires --at <new-node-admin-addr>".to_string(),
        )
    })?;

    let target_info = client.get_node(target_admin, deadline)?;
    verify_node_number(target_admin, &target_info, new_node).map_err(|e| (EXIT_REFUSED, e))?;

    let (primary_addr, snap) = resolve_primary(client, addr, partition, deadline)?;
    let rec = snap.get("record").ok_or_else(|| {
        (
            EXIT_REFUSED,
            format!("partition {partition} is not active on {primary_addr}"),
        )
    })?;
    let members = parse_members_from_record(rec)?;
    if !members.iter().any(|m| m.node == old_node) && members.iter().any(|m| m.node == new_node) {
        return emit_result(&snap, "replace (already complete)", parsed.json, out);
    }
    let old_member = members.iter().find(|m| m.node == old_node).ok_or_else(|| {
        (
            EXIT_REFUSED,
            format!("node {old_node} is not a current member of partition {partition}"),
        )
    })?;
    if let Some(want) = parsed.old_stint
        && old_member.stint != want
    {
        return Err((
            EXIT_REFUSED,
            format!(
                "node {old_node} has stint {}, not requested --old-stint {want}",
                old_member.stint
            ),
        ));
    }
    let old_stint = old_member.stint;
    require_yes_if_needed(members.len(), members.len(), parsed.yes, "replace")?;
    let start_epoch = snap.u32_field("epoch").unwrap_or(0);

    let join_body = format!(
        "{{\"partition\":{partition},\"record\":{},\"replace\":{{\"node\":{old_node},\"stint\":{old_stint}}}}}",
        rec.to_json()
    );
    let join_res =
        client.submit_and_wait(target_admin, "/admin/members/join", &join_body, deadline)?;
    if join_res.str_field("status") != Some("done") {
        let reason = join_res.str_field("reason").unwrap_or("refused");
        let detail = join_res.str_field("detail").unwrap_or("join refused");
        return Err((
            EXIT_REFUSED,
            format!("join on {target_admin} refused ({reason}): {detail}"),
        ));
    }
    let join_out = join_res
        .get("outcome")
        .ok_or_else(|| (EXIT_REFUSED, "missing outcome in join reply".to_string()))?;
    let new_stint = join_out
        .u64_field("stint")
        .ok_or_else(|| (EXIT_REFUSED, "missing stint in join reply".to_string()))?;
    let base_addrs = join_out
        .get("addresses")
        .map(parse_addresses_val)
        .unwrap_or_default();
    let merged_addrs = merge_addresses(
        base_addrs,
        parsed.peer.as_deref(),
        parsed.client_addr.as_deref(),
        parsed.admin_addr.as_deref(),
        Some(target_admin),
    );
    if !merged_addrs.iter().any(|a| a.use_kind == "peer") {
        return Err((
            EXIT_USAGE,
            "replacement node reported no peer address; pass --peer <host:port>".to_string(),
        ));
    }
    let new_member = MemberEntry {
        node: new_node,
        stint: new_stint,
        addresses: merged_addrs,
    };
    let change_body = format!(
        "{{\"partition\":{partition},\"kind\":\"replace\",\"hold_ns\":{},\"old_node\":{old_node},\"old_stint\":{old_stint},\"new\":{}}}",
        parsed.hold_ns,
        new_member.to_json_val().to_json()
    );
    let (used_addr, change_res) =
        submit_change_following_leader(client, &primary_addr, partition, &change_body, deadline)?;
    if parsed.no_wait {
        if parsed.json {
            let _ = writeln!(out, "{}", change_res.to_json());
        } else {
            let _ = writeln!(
                out,
                "replace queued for partition {partition}: {old_node} -> {new_node}"
            );
        }
        return Ok(());
    }
    let poll_addr = members
        .iter()
        .find(|m| m.node != old_node)
        .and_then(|m| m.addr("admin"))
        .unwrap_or(used_addr.as_str());
    let final_snap = wait_for_epoch_and_condition(
        client,
        poll_addr,
        partition,
        start_epoch.saturating_add(1),
        deadline,
        |ms| {
            !ms.iter()
                .any(|m| m.node == old_node && m.stint == old_stint)
                && ms
                    .iter()
                    .any(|m| m.node == new_node && m.stint == new_stint)
        },
    )?;
    emit_result(&final_snap, "replace", parsed.json, out)
}

fn cmd_address(
    client: &HttpClient,
    parsed: &ParsedArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let partition = parse_u32_pos(&parsed.positionals, 0, "partition")?;
    let target_node = parse_node_pos(&parsed.positionals, 1, "node")?;
    if parsed.peer.is_none() && parsed.client_addr.is_none() && parsed.admin_addr.is_none() {
        return Err((
            EXIT_USAGE,
            "address requires at least one of --peer, --client, or --admin-addr".to_string(),
        ));
    }

    let (primary_addr, snap) = resolve_primary(client, addr, partition, deadline)?;
    let rec = snap.get("record").ok_or_else(|| {
        (
            EXIT_REFUSED,
            format!("partition {partition} is not active on {primary_addr}"),
        )
    })?;
    let members = parse_members_from_record(rec)?;
    let existing = members
        .iter()
        .find(|m| m.node == target_node)
        .ok_or_else(|| {
            (
                EXIT_REFUSED,
                format!("node {target_node} is not a member of partition {partition}"),
            )
        })?;
    if let Some(want) = parsed.stint
        && existing.stint != want
    {
        return Err((
            EXIT_REFUSED,
            format!(
                "node {target_node} has stint {}, not requested --stint {want}",
                existing.stint
            ),
        ));
    }
    let next_addrs = merge_addresses(
        existing.addresses.clone(),
        parsed.peer.as_deref(),
        parsed.client_addr.as_deref(),
        parsed.admin_addr.as_deref(),
        None,
    );
    if next_addrs == existing.addresses {
        return emit_result(&snap, "address (already set)", parsed.json, out);
    }
    if !next_addrs.iter().any(|a| a.use_kind == "peer") {
        return Err((
            EXIT_USAGE,
            "updated member must retain a peer address (--peer)".to_string(),
        ));
    }
    require_yes_if_needed(members.len(), members.len(), parsed.yes, "address")?;
    let start_epoch = snap.u32_field("epoch").unwrap_or(0);
    let stint = existing.stint;
    let addrs_json = MemberEntry {
        node: target_node,
        stint,
        addresses: next_addrs.clone(),
    }
    .to_json_val()
    .get("addresses")
    .map(JsonVal::to_json)
    .unwrap_or_else(|| "[]".to_string());
    let change_body = format!(
        "{{\"partition\":{partition},\"kind\":\"new_address\",\"hold_ns\":{},\"node\":{target_node},\"stint\":{stint},\"addresses\":{addrs_json}}}",
        parsed.hold_ns
    );
    let (used_addr, change_res) =
        submit_change_following_leader(client, &primary_addr, partition, &change_body, deadline)?;
    if parsed.no_wait {
        if parsed.json {
            let _ = writeln!(out, "{}", change_res.to_json());
        } else {
            let _ = writeln!(
                out,
                "address change queued for partition {partition} node {target_node}"
            );
        }
        return Ok(());
    }
    let final_snap = wait_for_epoch_and_condition(
        client,
        &used_addr,
        partition,
        start_epoch.saturating_add(1),
        deadline,
        |ms| {
            ms.iter()
                .find(|m| m.node == target_node && m.stint == stint)
                .is_some_and(|m| m.addresses == next_addrs)
        },
    )?;
    emit_result(&final_snap, "address", parsed.json, out)
}

fn cmd_drop_change(
    client: &HttpClient,
    parsed: &ParsedArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let partition = parse_u32_pos(&parsed.positionals, 0, "partition")?;
    let (primary_addr, snap) = resolve_primary(client, addr, partition, deadline)?;

    let expected_json = match (parsed.node_opt, parsed.stint) {
        (Some(n), Some(s)) => {
            format!("{{\"kind\":\"learner\",\"node\":{n},\"stint\":{s}}}")
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err((
                EXIT_USAGE,
                "drop-change requires both --node and --stint when filtering expected learner"
                    .to_string(),
            ));
        }
        (None, None) => {
            // If a pending change is visible, pass its exact identity so a concurrent
            // replacement change is never dropped accidentally.
            match snap
                .get("pending")
                .and_then(|p| p.get("change"))
                .and_then(|c| build_expected_from_change(c))
            {
                Some(exp) => exp,
                None => "null".to_string(),
            }
        }
    };
    let body = format!("{{\"partition\":{partition},\"expected\":{expected_json}}}");
    let mut cur_addr = primary_addr;
    let res = loop {
        let r = client.submit_and_wait(&cur_addr, "/admin/members/drop-change", &body, deadline)?;
        if r.str_field("status") == Some("done") {
            break r;
        }
        let reason = r.str_field("reason").unwrap_or("refused");
        if reason == "not_primary"
            && let Some(leader_admin) = r.str_field("leader_admin")
            && leader_admin != cur_addr
        {
            let _ = client.get_node(leader_admin, deadline)?;
            cur_addr = leader_admin.to_string();
            continue;
        }
        let detail = r.str_field("detail").unwrap_or("drop-change refused");
        return Err((EXIT_REFUSED, format!("{reason}: {detail}")));
    };

    if let Some(learner_addr) = parsed.at.as_deref() {
        let info = client.get_node(learner_addr, deadline)?;
        if let Some(n) = parsed.node_opt {
            verify_node_number(learner_addr, &info, n).map_err(|e| (EXIT_REFUSED, e))?;
        }
        let drop_body = match parsed.stint {
            Some(s) => format!("{{\"partition\":{partition},\"stint\":{s}}}"),
            None => format!("{{\"partition\":{partition}}}"),
        };
        let drop_res = client.submit_and_wait(
            learner_addr,
            "/admin/members/drop-partition",
            &drop_body,
            deadline,
        )?;
        if drop_res.str_field("status") != Some("done") {
            let reason = drop_res.str_field("reason").unwrap_or("refused");
            let detail = drop_res
                .str_field("detail")
                .unwrap_or("drop-partition refused");
            return Err((
                EXIT_REFUSED,
                format!(
                    "dropped primary registration, but learner cleanup refused ({reason}): {detail}"
                ),
            ));
        }
    }

    if parsed.json {
        let _ = writeln!(out, "{}", res.to_json());
    } else {
        let dropped = res
            .get("outcome")
            .and_then(|o| o.bool_field("dropped"))
            .unwrap_or(false);
        let _ = writeln!(out, "drop-change partition {partition}: dropped={dropped}");
    }
    Ok(())
}

fn build_expected_from_change(change: &JsonVal) -> Option<String> {
    match change.str_field("kind")? {
        "add" => {
            let m = change.get("member")?;
            Some(format!(
                "{{\"kind\":\"add\",\"node\":{},\"stint\":{}}}",
                m.u16_field("node")?,
                m.u64_field("stint")?
            ))
        }
        "remove" => Some(format!(
            "{{\"kind\":\"remove\",\"node\":{},\"stint\":{}}}",
            change.u16_field("node")?,
            change.u64_field("stint")?
        )),
        "new_address" => Some(format!(
            "{{\"kind\":\"new_address\",\"node\":{},\"stint\":{}}}",
            change.u16_field("node")?,
            change.u64_field("stint")?
        )),
        "replace" => {
            let new_m = change.get("new")?;
            Some(format!(
                "{{\"kind\":\"replace\",\"old_node\":{},\"old_stint\":{},\"new_node\":{},\"new_stint\":{}}}",
                change.u16_field("old_node")?,
                change.u64_field("old_stint")?,
                new_m.u16_field("node")?,
                new_m.u64_field("stint")?
            ))
        }
        _ => None,
    }
}

/// Counts how many members of `members` report a durable superblock epoch
/// `>= required_epoch` (never counting in-memory `epoch` alone).
fn count_durable_epoch(
    client: &HttpClient,
    partition: u32,
    required_epoch: u32,
    members: &[MemberEntry],
    deadline: Instant,
) -> (usize, usize) {
    let need = quorum(members.len());
    let mut have = 0usize;
    for m in members {
        let Some(admin) = m.addr("admin") else {
            continue;
        };
        if let Ok(snap) = client.get_members(admin, partition, deadline)
            && snap
                .u32_field("durable_epoch")
                .is_some_and(|de| de >= required_epoch)
        {
            have += 1;
        }
    }
    (have, need)
}

fn cmd_forget(
    client: &HttpClient,
    parsed: &ParsedArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let addr = require_addr(parsed)?;
    let node_info = client.get_node(addr, deadline)?;
    if parsed.all_safe {
        if !parsed.positionals.is_empty() {
            return Err((
                EXIT_USAGE,
                "forget --all-safe takes no partition argument".to_string(),
            ));
        }
        let mut results = Vec::new();
        for part in &node_info.partitions {
            if part.role != "retired" {
                continue;
            }
            let p = part.partition;
            let snap = client.get_members(addr, p, deadline)?;
            if snap.str_field("state") != Some("retired") {
                continue;
            }
            let retired_epoch = snap.u32_field("durable_epoch").unwrap_or(0);
            let rec = match snap.get("record") {
                Some(r) => r,
                None => continue,
            };
            let members = parse_members_from_record(rec)?;
            let (have, need) = count_durable_epoch(client, p, retired_epoch, &members, deadline);
            if have < need {
                if !parsed.json {
                    let _ = writeln!(
                        out,
                        "skipped partition {p}: only {have}/{need} members hold durable_epoch >= \
                         {retired_epoch}"
                    );
                }
                continue;
            }
            let body = format!("{{\"partition\":{p}}}");
            let res = client.submit_and_wait(addr, "/admin/members/forget", &body, deadline)?;
            if res.str_field("status") != Some("done") {
                let reason = res.str_field("reason").unwrap_or("refused");
                let detail = res.str_field("detail").unwrap_or("forget refused");
                return Err((EXIT_REFUSED, format!("partition {p}: {reason}: {detail}")));
            }
            results.push(res);
        }
        if parsed.json {
            let _ = writeln!(out, "{}", JsonVal::Arr(results).to_json());
        } else if results.is_empty() {
            let _ = writeln!(
                out,
                "forget --all-safe: no retired partitions ready to forget"
            );
        } else {
            for r in &results {
                if let Some(o) = r.get("outcome") {
                    let _ = writeln!(
                        out,
                        "forgot partition {}: deleted_data={} kept_tombstone={}",
                        o.u32_field("partition").unwrap_or(0),
                        o.bool_field("deleted_data").unwrap_or(false),
                        o.bool_field("kept_tombstone").unwrap_or(false),
                    );
                }
            }
        }
        return Ok(());
    }

    let partition = parse_u32_pos(&parsed.positionals, 0, "partition")?;
    let snap = client.get_members(addr, partition, deadline)?;
    match snap.str_field("state") {
        Some("empty") => {
            if parsed.json {
                let _ = writeln!(
                    out,
                    "{{\"partition\":{partition},\"deleted_data\":false,\"kept_tombstone\":false}}"
                );
            } else {
                let _ = writeln!(out, "partition {partition}: already empty");
            }
            return Ok(());
        }
        Some("retired") => {
            let retired_epoch = snap.u32_field("durable_epoch").unwrap_or(0);
            if !parsed.force
                && let Some(rec) = snap.get("record")
            {
                let members = parse_members_from_record(rec)?;
                let (have, need) =
                    count_durable_epoch(client, partition, retired_epoch, &members, deadline);
                if have < need {
                    return Err((
                        EXIT_REFUSED,
                        format!(
                            "refusing forget on partition {partition}: only {have}/{need} members \
                             report durable_epoch >= {retired_epoch}"
                        ),
                    ));
                }
            }
        }
        _ => {
            return Err((
                EXIT_REFUSED,
                format!("partition {partition} on {addr} is not retired"),
            ));
        }
    }
    let body = format!("{{\"partition\":{partition}}}");
    let res = client.submit_and_wait(addr, "/admin/members/forget", &body, deadline)?;
    if res.str_field("status") != Some("done") {
        let reason = res.str_field("reason").unwrap_or("refused");
        let detail = res.str_field("detail").unwrap_or("forget refused");
        return Err((EXIT_REFUSED, format!("{reason}: {detail}")));
    }
    if parsed.json {
        let _ = writeln!(out, "{}", res.to_json());
    } else if let Some(o) = res.get("outcome") {
        let _ = writeln!(
            out,
            "forgot partition {partition}: deleted_data={} kept_tombstone={}",
            o.bool_field("deleted_data").unwrap_or(false),
            o.bool_field("kept_tombstone").unwrap_or(false),
        );
    }
    Ok(())
}

fn cmd_new_group(
    client: &HttpClient,
    parsed: &ParsedArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let partition = parse_u32_pos(&parsed.positionals, 0, "partition")?;
    if parsed.members.is_empty() {
        return Err((
            EXIT_USAGE,
            "new-group requires at least one --member <node,peer[,admin[,client]]>".to_string(),
        ));
    }
    if parsed.members.len().is_multiple_of(2) {
        return Err((
            EXIT_USAGE,
            format!(
                "new-group requires an odd number of members (got {})",
                parsed.members.len()
            ),
        ));
    }
    if survives(parsed.members.len()) == 0 && !parsed.yes {
        return Err((
            EXIT_REFUSED,
            "new-group of 1 member tolerates 0 failures; pass --yes to confirm".to_string(),
        ));
    }
    let members_json = JsonVal::Arr(
        parsed
            .members
            .iter()
            .map(MemberEntry::to_json_val)
            .collect(),
    )
    .to_json();
    let body = format!("{{\"partition\":{partition},\"members\":{members_json}}}");

    let targets: Vec<(Option<u16>, String)> = if parsed.all_members || parsed.addr.is_none() {
        let mut list = Vec::with_capacity(parsed.members.len());
        for m in &parsed.members {
            let admin = m.addr("admin").ok_or_else(|| {
                (
                    EXIT_USAGE,
                    format!(
                        "member {} has no admin address; supply admin=<host:port> or pass --addr",
                        m.node
                    ),
                )
            })?;
            list.push((Some(m.node), admin.to_string()));
        }
        list
    } else {
        vec![(None, require_addr(parsed)?.to_string())]
    };

    let mut outcomes = Vec::with_capacity(targets.len());
    for (expected_node, target_addr) in &targets {
        let info = client.get_node(target_addr, deadline)?;
        if let Some(n) = expected_node {
            verify_node_number(target_addr, &info, *n).map_err(|e| (EXIT_REFUSED, e))?;
        }
        let res =
            client.submit_and_wait(target_addr, "/admin/members/new-group", &body, deadline)?;
        if res.str_field("status") != Some("done") {
            let reason = res.str_field("reason").unwrap_or("refused");
            let detail = res.str_field("detail").unwrap_or("new-group refused");
            return Err((
                EXIT_REFUSED,
                format!("new-group on {target_addr} refused ({reason}): {detail}"),
            ));
        }
        outcomes.push(res);
    }
    if parsed.json {
        let val = if outcomes.len() == 1 {
            outcomes.remove(0)
        } else {
            JsonVal::Arr(outcomes)
        };
        let _ = writeln!(out, "{}", val.to_json());
    } else {
        let _ = writeln!(
            out,
            "new-group partition {partition}: epoch=0 survives={} members=[{}]",
            survives(parsed.members.len()),
            format_members_summary(&parsed.members)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn subcommand_matching_skips_leading_flags_and_values() {
        assert!(matches(&os(&["members", "--addr", "127.0.0.1:8000"])));
        assert!(matches(&os(&[
            "--json",
            "--addr",
            "127.0.0.1:8000",
            "add",
            "0",
            "3",
            "--at",
            "127.0.0.1:8003"
        ])));
        assert!(matches(&os(&[
            "--tls",
            "--ca=ca.pem",
            "forget",
            "--all-safe",
            "--addr=127.0.0.1:8002"
        ])));
        assert!(!matches(&os(&["health", "--addr", "127.0.0.1:8000"])));
        assert!(!matches(&os(&["archive", "verify", "--dir", "/tmp"])));
    }

    #[test]
    fn member_spec_and_duration_and_json_roundtrip() {
        let m =
            parse_member_spec("0,peer=127.0.0.1:7000,admin=127.0.0.1:8000,client=127.0.0.1:9000")
                .unwrap();
        assert_eq!(m.node, 0);
        assert_eq!(m.addr("peer"), Some("127.0.0.1:7000"));
        assert_eq!(m.addr("admin"), Some("127.0.0.1:8000"));
        assert_eq!(m.addr("client"), Some("127.0.0.1:9000"));

        let m2 = parse_member_spec("2,127.0.0.1:7002,127.0.0.1:8002").unwrap();
        assert_eq!(m2.node, 2);
        assert_eq!(m2.addr("peer"), Some("127.0.0.1:7002"));
        assert_eq!(m2.addr("admin"), Some("127.0.0.1:8002"));

        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("15s").unwrap(), Duration::from_secs(15));
        assert_eq!(parse_duration("1m").unwrap(), Duration::from_secs(60));

        let raw = m.to_json_val().to_json();
        let parsed = parse_json(raw.as_bytes()).unwrap();
        assert_eq!(parsed.u16_field("node"), Some(0));
        assert_eq!(parsed.u64_field("stint"), Some(0));
    }

    #[test]
    fn fault_tolerance_safety_requires_yes_on_drop_or_zero_with_no_accept_two_flag() {
        // 3 -> 4 keeps survives == 1: no --yes needed.
        assert!(require_yes_if_needed(3, 4, false, "add").is_ok());
        // 4 -> 3 keeps survives == 1: no --yes needed.
        assert!(require_yes_if_needed(4, 3, false, "remove").is_ok());
        // 3 -> 2 drops survives 1 -> 0: refused without --yes, allowed with --yes.
        assert!(require_yes_if_needed(3, 2, false, "remove").is_err());
        assert!(require_yes_if_needed(3, 2, true, "remove").is_ok());
        // 5 -> 4 drops survives 2 -> 1: refused without --yes, allowed with --yes.
        assert!(require_yes_if_needed(5, 4, false, "remove").is_err());
        assert!(require_yes_if_needed(5, 4, true, "remove").is_ok());
        // Unknown --accept-two flag must be rejected as unknown option.
        assert!(parse_cli(&os(&["remove", "0", "2", "--accept-two"])).is_err());
    }
}
