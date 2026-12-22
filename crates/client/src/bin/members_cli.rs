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

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use zero_rs_client::ctl::{NO_NODE, NodeInfo, parse_node_info, verify_node_number};

pub(crate) const EXIT_OK: i32 = 0;
pub(crate) const EXIT_REFUSED: i32 = 1;
pub(crate) const EXIT_USAGE: i32 = 2;
pub(crate) const EXIT_CONNECT: i32 = 3;
pub(crate) const EXIT_CREDENTIAL: i32 = 4;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
pub(crate) const DEFAULT_HOLD_NS: u64 = 2_000_000_000;
pub(crate) const MAX_HOLD_NS: u64 = 60_000_000_000;
const MAX_HTTP_HEAD: usize = 64 * 1024;
const MAX_CHUNK_LINE: usize = 1024;
const MAX_HTTP_RESPONSE: usize = 2 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 16;

pub(crate) fn http_err_code(status: u16) -> i32 {
    if matches!(status, 401 | 403) {
        EXIT_CREDENTIAL
    } else {
        EXIT_CONNECT
    }
}

pub(crate) fn sleep_bounded(dur: Duration, deadline: Instant) {
    let now = Instant::now();
    if now < deadline {
        std::thread::sleep(dur.min(deadline - now));
    }
}

/// Slack for OS socket timeouts (`SO_RCVTIMEO` / `SO_SNDTIMEO` / `connect_timeout`)
/// clipped to `deadline` waking up slightly before `Instant::now() >= deadline`.
const DEADLINE_SLACK: Duration = Duration::from_millis(50);

fn deadline_reached(deadline: Instant) -> bool {
    deadline.saturating_duration_since(Instant::now()) <= DEADLINE_SLACK
}

fn format_io_err(addr: &str, action: &str, e: &io::Error, deadline: Instant) -> String {
    if matches!(
        e.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    ) && deadline_reached(deadline)
    {
        format!("timed out contacting {addr}")
    } else {
        format!("{action} {addr}: {e}")
    }
}

/// Returns true when a transport error represents overall deadline expiry
/// (either `deadline` has passed, or a socket timeout clipped to `deadline`
/// fired within [`DEADLINE_SLACK`] of `deadline`). Real transport errors and
/// early kernel I/O timeouts well before `deadline` return `false`.
pub(crate) fn is_deadline_timeout(err: &(i32, String), deadline: Instant) -> bool {
    err.0 == EXIT_CONNECT
        && (Instant::now() >= deadline
            || (err.1.starts_with("timed out contacting ") && deadline_reached(deadline)))
}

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
        let arg = raw_args[i].to_str()?;
        if arg == "-h" || arg == "--help" {
            i += 1;
            continue;
        }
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
                    | "--client-crls"
                    | "--peer-crls"
                    | "--admin-crls"
                    | "--expect-node"
                    | "--until-ns"
                    | "--blobs"
                    | "--view"
                    | "--views"
                    | "--partition"
                    | "--partitions"
                    | "--timeout"
                    | "--hold"
                    | "--at"
                    | "--from-admin"
                    | "--peer"
                    | "--client"
                    | "--admin-addr"
                    | "--stint"
                    | "--old-stint"
                    | "--from-stint"
                    | "--node"
                    | "--member"
                    | "--members"
                    | "--dir"
                    | "--cluster-id"
                    | "--peer-admin"
                    | "--store"
                    | "--max-moves"
                    | "--without"
                    | "--stop-after"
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
pub(crate) struct HttpOpts {
    pub(crate) token: Option<String>,
    pub(crate) tls: bool,
    pub(crate) ca: Option<String>,
    pub(crate) cert: Option<String>,
    pub(crate) key: Option<String>,
    pub(crate) server_name: Option<String>,
    pub(crate) timeout: Duration,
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
pub(crate) struct HttpClient {
    token: Option<String>,
    #[cfg(feature = "tls")]
    tls_cfg: Option<std::sync::Arc<zero_rs_client::rustls::ClientConfig>>,
    #[cfg(feature = "tls")]
    server_name: Option<String>,
    pub(crate) timeout: Duration,
}

pub(crate) struct HttpReply {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// Strips an optional `http://` or `https://` scheme and single trailing `/`
/// from an admin endpoint, returning `(host_port, explicit_tls)`.
pub(crate) fn parse_endpoint_scheme(addr: &str) -> Result<(&str, Option<bool>), String> {
    let (bare, scheme) = if let Some(rest) = addr.strip_prefix("https://") {
        (rest, Some(true))
    } else if let Some(rest) = addr.strip_prefix("http://") {
        (rest, Some(false))
    } else if addr.contains("://") {
        return Err(format!(
            "{addr}: unsupported URL scheme (use http://, https://, or host:port)"
        ));
    } else {
        (addr, None)
    };
    let bare = bare.strip_suffix('/').unwrap_or(bare);
    if bare.is_empty() || bare.contains('/') {
        return Err(format!("{addr}: give the listener as HOST:PORT"));
    }
    Ok((bare, scheme))
}

/// Validates and strips schemes across all CLI endpoints, enabling TLS when
/// any endpoint uses `https://` and rejecting `http://` combined with TLS.
pub(crate) fn apply_endpoint_schemes<'a>(
    http: &mut HttpOpts,
    endpoints: impl IntoIterator<Item = (&'static str, &'a mut String)>,
) -> Result<(), String> {
    let mut list: Vec<(&'static str, &'a mut String)> = endpoints.into_iter().collect();
    let mut http_seen: Option<(&'static str, String)> = None;
    let mut stripped: Vec<String> = Vec::with_capacity(list.len());
    for (flag, addr) in &list {
        let (bare, scheme) = parse_endpoint_scheme(addr)?;
        match scheme {
            Some(true) => http.tls = true,
            Some(false) if http_seen.is_none() => {
                http_seen = Some((flag, (*addr).clone()));
            }
            _ => {}
        }
        stripped.push(bare.to_string());
    }
    if http.tls
        && let Some((flag, bad)) = http_seen
    {
        return Err(format!(
            "--tls with {flag} {bad}: an address that starts with http:// names a listener \
             without TLS"
        ));
    }
    for ((_, addr), bare) in list.iter_mut().zip(stripped) {
        **addr = bare;
    }
    Ok(())
}

impl HttpClient {
    pub(crate) fn build(opts: &HttpOpts) -> Result<Self, (i32, String)> {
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

    pub(crate) fn request(
        &self,
        addr: &str,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        deadline: Instant,
    ) -> Result<HttpReply, String> {
        let (target, scheme) = parse_endpoint_scheme(addr)?;
        #[cfg(feature = "tls")]
        match (scheme, self.tls_cfg.is_some()) {
            (Some(true), false) => {
                return Err(format!(
                    "{addr}: https:// endpoint requires TLS configuration (--tls --roots <PEM>)"
                ));
            }
            (Some(false), true) => {
                return Err(format!(
                    "{addr}: http:// endpoint cannot be used with a TLS client"
                ));
            }
            _ => {}
        }
        #[cfg(not(feature = "tls"))]
        if scheme == Some(true) {
            return Err(format!(
                "{addr}: https:// endpoint requires a build of zr-ctl with TLS support"
            ));
        }
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| format!("timed out contacting {target}"))?;
        let sock = connect_addr(target, left, deadline)?;
        let _ = sock.set_read_timeout(Some(left));
        let _ = sock.set_write_timeout(Some(left));
        let host = host_header(target);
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
            let sni_host = self
                .server_name
                .as_deref()
                .unwrap_or_else(|| host_of(target));
            let sni = zero_rs_client::rustls::pki_types::ServerName::try_from(sni_host.to_string())
                .map_err(|_| format!("invalid TLS server name {sni_host:?}"))?;
            let conn = zero_rs_client::rustls::ClientConnection::new(cfg.clone(), sni)
                .map_err(|e| format!("TLS setup for {target}: {e}"))?;
            let mut stream = zero_rs_client::rustls::StreamOwned::new(conn, sock);
            stream
                .write_all(&req)
                .map_err(|e| format_io_err(target, "writing request to", &e, deadline))?;
            stream
                .flush()
                .map_err(|e| format_io_err(target, "flushing request to", &e, deadline))?;
            return read_http_reply(&mut stream, target, deadline);
        }

        let mut stream = sock;
        stream
            .write_all(&req)
            .map_err(|e| format_io_err(target, "writing request to", &e, deadline))?;
        stream
            .flush()
            .map_err(|e| format_io_err(target, "flushing request to", &e, deadline))?;
        read_http_reply(&mut stream, target, deadline)
    }

    pub(crate) fn get_node(
        &self,
        addr: &str,
        deadline: Instant,
    ) -> Result<NodeInfo, (i32, String)> {
        let reply = self
            .request(addr, "GET", "/admin/node", None, deadline)
            .map_err(|e| (EXIT_CONNECT, e))?;
        if reply.status != 200 {
            return Err((
                http_err_code(reply.status),
                format!(
                    "{addr} GET /admin/node returned HTTP {}: {}",
                    reply.status,
                    extract_error_detail(&reply.body)
                ),
            ));
        }
        parse_node_info(&reply.body).map_err(|e| (EXIT_REFUSED, format!("{addr}: {e}")))
    }

    pub(crate) fn get_members(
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
                http_err_code(reply.status),
                format!(
                    "{addr} GET {path} returned HTTP {}: {}",
                    reply.status,
                    extract_error_detail(&reply.body)
                ),
            ));
        }
        parse_json(&reply.body).map_err(|e| (EXIT_REFUSED, format!("{addr} GET {path}: {e}")))
    }

    pub(crate) fn get_members_if_present(
        &self,
        addr: &str,
        partition: u32,
        deadline: Instant,
    ) -> Result<Option<JsonVal>, (i32, String)> {
        let path = format!("/admin/members/{partition}");
        let reply = self
            .request(addr, "GET", &path, None, deadline)
            .map_err(|e| (EXIT_CONNECT, e))?;
        if reply.status == 404 {
            return Ok(None);
        }
        if reply.status != 200 {
            return Err((
                http_err_code(reply.status),
                format!(
                    "{addr} GET {path} returned HTTP {}: {}",
                    reply.status,
                    extract_error_detail(&reply.body)
                ),
            ));
        }
        parse_json(&reply.body)
            .map(Some)
            .map_err(|e| (EXIT_REFUSED, format!("{addr} GET {path}: {e}")))
    }

    pub(crate) fn submit_and_wait(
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
                http_err_code(reply.status),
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
            let status_reply = match self.request(addr, "GET", &poll_path, None, deadline) {
                Ok(r) => r,
                Err(e) => {
                    let err = (EXIT_CONNECT, e);
                    if is_deadline_timeout(&err, deadline) {
                        return Err((
                            EXIT_CONNECT,
                            format!(
                                "timed out waiting for command {cmd_id} on {addr} \
                                 (outcome unknown; poll GET {poll_path})"
                            ),
                        ));
                    }
                    return Err((
                        EXIT_CONNECT,
                        format!(
                            "lost connection waiting for command {cmd_id} on {addr} \
                             (outcome unknown; poll GET {poll_path}): {}",
                            err.1
                        ),
                    ));
                }
            };
            if status_reply.status != 200 {
                return Err((
                    http_err_code(status_reply.status),
                    format!(
                        "{addr} GET {poll_path} returned HTTP {} while waiting for command \
                         {cmd_id} (outcome unknown): {}",
                        status_reply.status,
                        extract_error_detail(&status_reply.body)
                    ),
                ));
            }
            let val = parse_json(&status_reply.body).map_err(|e| {
                (
                    EXIT_CONNECT,
                    format!(
                        "{addr} GET {poll_path} returned invalid JSON for command {cmd_id} \
                         (outcome unknown): {e}"
                    ),
                )
            })?;
            match val.str_field("status") {
                Some("pending") => {
                    sleep_bounded(backoff, deadline);
                    if Instant::now() >= deadline {
                        return Err((
                            EXIT_CONNECT,
                            format!(
                                "timed out waiting for command {cmd_id} on {addr} \
                                 (outcome unknown; poll GET {poll_path})"
                            ),
                        ));
                    }
                    backoff = (backoff * 2).min(Duration::from_millis(100));
                }
                Some("done") | Some("refused") => return Ok(val),
                other => {
                    return Err((
                        EXIT_CONNECT,
                        format!(
                            "{addr} GET {poll_path}: unexpected status {other:?} for command \
                             {cmd_id} (outcome unknown)"
                        ),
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
        .unwrap_or_else(|| std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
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

fn connect_addr(addr: &str, timeout: Duration, deadline: Instant) -> Result<TcpStream, String> {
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
    Err(match last_err {
        Some(e) => format_io_err(addr, "connecting to", &e, deadline),
        None => format!("connecting to {addr}: connection failed"),
    })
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

fn read_bounded_line(
    reader: &mut impl BufRead,
    max_bytes: usize,
    addr: &str,
    what: &str,
    deadline: Instant,
) -> Result<(String, usize), String> {
    let mut line = String::new();
    let n = reader
        .by_ref()
        .take((max_bytes + 1) as u64)
        .read_line(&mut line)
        .map_err(|e| format_io_err(addr, &format!("reading {what} from"), &e, deadline))?;
    if n > max_bytes || (n == max_bytes && !line.ends_with('\n')) {
        return Err(format!("{addr}: {what} exceeded maximum length"));
    }
    Ok((line, n))
}

fn read_http_reply(
    stream: &mut impl Read,
    addr: &str,
    deadline: Instant,
) -> Result<HttpReply, String> {
    let mut reader = BufReader::new(stream);
    let mut head_bytes = 0usize;
    let (status_line, n) =
        read_bounded_line(&mut reader, MAX_HTTP_HEAD, addr, "status line", deadline)?;
    head_bytes = head_bytes.saturating_add(n);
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
        let remaining = MAX_HTTP_HEAD.saturating_sub(head_bytes);
        if remaining == 0 {
            return Err(format!("{addr}: response headers exceeded maximum size"));
        }
        let (line, n) = read_bounded_line(&mut reader, remaining, addr, "headers", deadline)?;
        if n == 0 {
            break;
        }
        head_bytes = head_bytes.saturating_add(n);
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                let raw_val = val.trim();
                if raw_val.is_empty() || !raw_val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("{addr}: malformed Content-Length {raw_val:?}"));
                }
                let parsed: usize = raw_val
                    .parse()
                    .map_err(|_| format!("{addr}: invalid Content-Length {raw_val:?}"))?;
                if let Some(prev) = content_length
                    && prev != parsed
                {
                    return Err(format!(
                        "{addr}: conflicting Content-Length headers ({prev} vs {parsed})"
                    ));
                }
                content_length = Some(parsed);
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let body = if chunked {
        read_chunked(&mut reader, addr, deadline)?
    } else if let Some(len) = content_length {
        if len > MAX_HTTP_RESPONSE {
            return Err(format!("{addr}: response body too large ({len} bytes)"));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format_io_err(addr, "reading response body from", &e, deadline))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take((MAX_HTTP_RESPONSE + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format_io_err(addr, "reading response body from", &e, deadline))?;
        if buf.len() > MAX_HTTP_RESPONSE {
            return Err(format!("{addr}: response body exceeded maximum size"));
        }
        buf
    };
    Ok(HttpReply { status, body })
}

fn read_chunked(
    reader: &mut impl BufRead,
    addr: &str,
    deadline: Instant,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let (size_line, n) =
            read_bounded_line(reader, MAX_CHUNK_LINE, addr, "chunk size", deadline)?;
        if n == 0 {
            return Err(format!("{addr}: unexpected EOF reading chunk size"));
        }
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("{addr}: invalid chunk size {hex:?}"))?;
        if size == 0 {
            // Drain bounded trailing headers until the terminating empty line.
            let mut trailer_bytes = 0usize;
            loop {
                let remaining = MAX_HTTP_HEAD.saturating_sub(trailer_bytes);
                if remaining == 0 {
                    return Err(format!("{addr}: chunk trailers exceeded maximum size"));
                }
                let (line, tn) =
                    read_bounded_line(reader, remaining, addr, "chunk trailer", deadline)?;
                trailer_bytes = trailer_bytes.saturating_add(tn);
                if tn == 0 || line.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        if out.len().saturating_add(size) > MAX_HTTP_RESPONSE {
            return Err(format!("{addr}: chunked response exceeded maximum size"));
        }
        let start = out.len();
        out.resize(start + size, 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|e| format_io_err(addr, "reading chunk body from", &e, deadline))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|e| format_io_err(addr, "reading chunk terminator from", &e, deadline))?;
        if crlf != *b"\r\n" {
            return Err(format!("{addr}: invalid chunk terminator"));
        }
    }
}

pub(crate) fn extract_error_detail(body: &[u8]) -> String {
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
pub(crate) enum JsonVal {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub(crate) fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            JsonVal::Obj(m) => Some(m),
            _ => None,
        }
    }

    pub(crate) fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            JsonVal::Arr(v) => Some(v),
            _ => None,
        }
    }

    pub(crate) fn get(&self, key: &str) -> Option<&JsonVal> {
        self.as_obj()?.get(key)
    }

    pub(crate) fn str_field(&self, key: &str) -> Option<&str> {
        match self.get(key)? {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(crate) fn u64_field(&self, key: &str) -> Option<u64> {
        match self.get(key)? {
            JsonVal::Num(n) => Some(*n),
            _ => None,
        }
    }

    pub(crate) fn u32_field(&self, key: &str) -> Option<u32> {
        u32::try_from(self.u64_field(key)?).ok()
    }

    pub(crate) fn u16_field(&self, key: &str) -> Option<u16> {
        u16::try_from(self.u64_field(key)?).ok()
    }

    pub(crate) fn bool_field(&self, key: &str) -> Option<bool> {
        match self.get(key)? {
            JsonVal::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub(crate) fn to_json(&self) -> String {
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

pub(crate) fn write_json_str(out: &mut String, s: &str) {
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

pub(crate) fn parse_json(input: &[u8]) -> Result<JsonVal, String> {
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
pub(crate) struct MemberAddr {
    pub(crate) use_kind: String,
    pub(crate) address: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MemberEntry {
    pub(crate) node: u16,
    pub(crate) stint: u64,
    pub(crate) addresses: Vec<MemberAddr>,
}

impl MemberEntry {
    pub(crate) fn addr(&self, use_kind: &str) -> Option<&str> {
        self.addresses
            .iter()
            .find(|a| a.use_kind == use_kind)
            .map(|a| a.address.as_str())
    }

    pub(crate) fn to_json_val(&self) -> JsonVal {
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

pub(crate) fn parse_addresses_val(val: &JsonVal) -> Vec<MemberAddr> {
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

pub(crate) fn parse_members_from_record(rec: &JsonVal) -> Result<Vec<MemberEntry>, (i32, String)> {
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

pub(crate) fn quorum(n: usize) -> usize {
    n / 2 + 1
}

pub(crate) fn survives(n: usize) -> usize {
    if n == 0 { 0 } else { n - quorum(n) }
}

pub(crate) fn format_members_summary(members: &[MemberEntry]) -> String {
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
pub(crate) fn resolve_primary(
    client: &HttpClient,
    seed_addr: &str,
    partition: u32,
    deadline: Instant,
) -> Result<(String, JsonVal), (i32, String)> {
    let _ = client.get_node(seed_addr, deadline)?;
    let mut current_addr = seed_addr.to_string();
    let mut known_admins: Vec<String> = vec![seed_addr.to_string()];
    let mut last_snap: Option<(String, JsonVal)> = None;
    let mut hops = 0u32;
    loop {
        let snap = match client.get_members(&current_addr, partition, deadline) {
            Ok(s) => s,
            Err(err) => {
                // Propagate credential errors immediately; otherwise scan other
                // known members if the redirected leader died.
                if err.0 == EXIT_CREDENTIAL || is_deadline_timeout(&err, deadline) {
                    return match last_snap {
                        Some(prev) if err.0 != EXIT_CREDENTIAL => Ok(prev),
                        _ => Err(err),
                    };
                }
                let mut recovered = None;
                for alt in &known_admins {
                    if alt == &current_addr {
                        continue;
                    }
                    if Instant::now() >= deadline {
                        break;
                    }
                    if let Ok(s) = client.get_members(alt, partition, deadline) {
                        recovered = Some((alt.clone(), s));
                        break;
                    }
                }
                if let Some((alt, s)) = recovered {
                    current_addr = alt;
                    s
                } else {
                    sleep_bounded(Duration::from_millis(50), deadline);
                    if Instant::now() >= deadline {
                        return match last_snap {
                            Some(prev) => Ok(prev),
                            None => Err(err),
                        };
                    }
                    continue;
                }
            }
        };
        if snap.str_field("state") != Some("active") {
            return Ok((current_addr, snap));
        }
        if let Some(rec) = snap.get("record")
            && let Ok(members) = parse_members_from_record(rec)
        {
            for m in &members {
                if let Some(admin) = m.addr("admin")
                    && !known_admins.iter().any(|a| a == admin)
                {
                    known_admins.push(admin.to_string());
                }
            }
        }
        if snap.str_field("consensus_role") == Some("primary") {
            return Ok((current_addr, snap));
        }
        if let Some(leader_admin) = snap.str_field("leader_admin")
            && leader_admin != current_addr
            && Instant::now() < deadline
        {
            match client.get_node(leader_admin, deadline) {
                Ok(_) => {
                    let next_addr = leader_admin.to_string();
                    if !known_admins.iter().any(|a| a == &next_addr) {
                        known_admins.push(next_addr.clone());
                    }
                    last_snap = Some((current_addr, snap));
                    current_addr = next_addr;
                    hops = hops.saturating_add(1);
                    if hops > 4 {
                        sleep_bounded(Duration::from_millis(25), deadline);
                    }
                    continue;
                }
                Err((EXIT_CREDENTIAL, msg)) => return Err((EXIT_CREDENTIAL, msg)),
                Err(_) => {
                    // Leader hint is unreachable (e.g., dead primary mid-election):
                    // fall through to peer scan below instead of aborting.
                }
            }
        }
        // Scan every other known member's admin address when leader is unknown or dead.
        for admin in &known_admins {
            if admin == &current_addr {
                continue;
            }
            if Instant::now() >= deadline {
                break;
            }
            if let Ok(other) = client.get_members(admin, partition, deadline)
                && other.str_field("state") == Some("active")
                && other.str_field("consensus_role") == Some("primary")
            {
                let _ = client.get_node(admin, deadline)?;
                return Ok((admin.clone(), other));
            }
        }
        last_snap = Some((current_addr.clone(), snap.clone()));
        sleep_bounded(Duration::from_millis(50), deadline);
        if Instant::now() >= deadline {
            return Ok((current_addr, snap));
        }
    }
}

pub(crate) fn parse_duration(raw: &str) -> Result<Duration, String> {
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

pub(crate) fn parse_member_spec(spec: &str) -> Result<MemberEntry, String> {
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

pub(crate) fn merge_addresses(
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
    help: bool,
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
        if arg == "-h" || arg == "--help" {
            parsed.help = true;
            continue;
        }
        if arg.starts_with("--") {
            let (name, inline) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (arg, None),
            };
            let no_val = |flag: &str| -> Result<(), String> {
                if inline.is_some() {
                    return Err(format!("{flag} takes no value"));
                }
                Ok(())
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
                    no_val(name)?;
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
                "--json" => {
                    no_val(name)?;
                    parsed.json = true;
                }
                "--yes" => {
                    no_val(name)?;
                    parsed.yes = true;
                }
                "--all-safe" => {
                    no_val(name)?;
                    parsed.all_safe = true;
                }
                "--all" | "--all-members" => {
                    no_val(name)?;
                    parsed.all_members = true;
                }
                "--no-wait" => {
                    no_val(name)?;
                    parsed.no_wait = true;
                }
                "--force" => {
                    no_val(name)?;
                    parsed.force = true;
                }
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
    if !parsed.help {
        let mut endpoints: Vec<(&'static str, &mut String)> = Vec::new();
        if let Some(addr) = parsed.addr.as_mut() {
            endpoints.push(("--addr", addr));
        }
        if let Some(at) = parsed.at.as_mut() {
            endpoints.push(("--at", at));
        }
        apply_endpoint_schemes(&mut parsed.http, endpoints)?;
    }
    Ok(parsed)
}

pub(crate) fn parse_u32_pos(args: &[String], idx: usize, name: &str) -> Result<u32, (i32, String)> {
    let raw = args
        .get(idx)
        .ok_or_else(|| (EXIT_USAGE, format!("missing required argument <{name}>")))?;
    raw.parse::<u32>()
        .map_err(|_| (EXIT_USAGE, format!("invalid {name} {raw:?}")))
}

pub(crate) fn parse_node_pos(
    args: &[String],
    idx: usize,
    name: &str,
) -> Result<u16, (i32, String)> {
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
    if parsed.help {
        print_help(&parsed.subcommand, out);
        return EXIT_OK;
    }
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

fn print_help(subcommand: &str, out: &mut dyn Write) {
    let line = match subcommand {
        "members" => "usage: zr-ctl --addr <admin> members [<partition>] [--json]",
        "add" => {
            "usage: zr-ctl --addr <admin> add <partition> <node> --at <new-admin> \
             [--peer <addr>] [--client <addr>] [--admin-addr <addr>] [--hold <dur>] [--no-wait] \
             [--yes] [--json]"
        }
        "remove" => {
            "usage: zr-ctl --addr <admin> remove <partition> <node> [--stint <u64>] \
             [--at <learner-admin>] [--hold <dur>] [--no-wait] [--yes] [--json]"
        }
        "replace" => {
            "usage: zr-ctl --addr <admin> replace <partition> <old-node> <new-node> \
             --at <new-admin> [--old-stint <u64>] [--peer <addr>] [--client <addr>] \
             [--admin-addr <addr>] [--hold <dur>] [--no-wait] [--yes] [--json]"
        }
        "address" => {
            "usage: zr-ctl --addr <admin> address <partition> <node> [--stint <u64>] \
             [--peer <addr>] [--client <addr>] [--admin-addr <addr>] [--hold <dur>] [--no-wait] \
             [--yes] [--json]"
        }
        "drop-change" => {
            "usage: zr-ctl --addr <admin> drop-change <partition> [--node <u16> --stint <u64>] \
             [--at <learner-admin>] [--json]"
        }
        "forget" => {
            "usage: zr-ctl --addr <admin> forget (<partition> [--force] | --all-safe) [--json]"
        }
        "new-group" => {
            "usage: zr-ctl new-group <partition> --member <node,peer[,admin[,client]]> ... \
             [--addr <admin>] [--all-members] [--yes] [--json]"
        }
        _ => "usage: zr-ctl <members|add|remove|replace|address|drop-change|forget|new-group> ...",
    };
    let _ = writeln!(out, "{line}");
    let _ = writeln!(
        out,
        "common options: [--timeout <dur>] [--token-file <file>] [--tls --roots|--ca <file> \
         [--server-name <name>] [--cert <file> --key <file>]] [--json]"
    );
    let _ = writeln!(
        out,
        "endpoints (--addr, --at) accept host:port, http://host:port, or https://host:port \
         (https:// enables TLS; http:// with --tls is rejected)."
    );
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
                "partition {part} (node {node}): retired epoch: {epoch} (durable: {durable}) \
                 forgotten={forgotten} survives: {survives_n} members=[{list}]"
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
                "partition {part} (node {node}): role={role} ({crole}) epoch: {epoch} \
                 (durable: {durable}) leader={leader} survives: {survives_n} members=[{list}]"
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

pub(crate) fn submit_change_following_leader(
    client: &HttpClient,
    start_addr: &str,
    partition: u32,
    body: &str,
    deadline: Instant,
) -> Result<(String, JsonVal), (i32, String)> {
    let mut addr = start_addr.to_string();
    for attempt in 0..10 {
        let res = match client.submit_and_wait(&addr, "/admin/members/change", body, deadline) {
            Ok(r) => r,
            Err(err)
                if attempt > 0
                    && is_deadline_timeout(&err, deadline)
                    && !err.1.contains("outcome unknown") =>
            {
                return Err((
                    EXIT_CONNECT,
                    format!("timed out waiting for primary for partition {partition}"),
                ));
            }
            Err(err) => return Err(err),
        };
        if res.str_field("status") == Some("done") {
            return Ok((addr, res));
        }
        let reason = res.str_field("reason").unwrap_or("refused");
        if reason == "not_primary" {
            if let Some(leader_admin) = res.str_field("leader_admin")
                && leader_admin != addr
            {
                match client.get_node(leader_admin, deadline) {
                    Ok(_) => {}
                    Err(err) if is_deadline_timeout(&err, deadline) => {
                        return Err((
                            EXIT_CONNECT,
                            format!("timed out waiting for primary for partition {partition}"),
                        ));
                    }
                    Err(err) => return Err(err),
                }
                addr = leader_admin.to_string();
                continue;
            }
            sleep_bounded(Duration::from_millis(50), deadline);
            if Instant::now() >= deadline {
                return Err((
                    EXIT_CONNECT,
                    format!("timed out waiting for primary for partition {partition}"),
                ));
            }
            if let Ok((next_addr, _)) = resolve_primary(client, &addr, partition, deadline) {
                addr = next_addr;
                continue;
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
    resubmit_body: Option<&str>,
    deadline: Instant,
    check: impl Fn(&[MemberEntry]) -> bool,
) -> Result<JsonVal, (i32, String)> {
    const PER_POLL_TIMEOUT: Duration = Duration::from_secs(5);
    let mut addr = start_addr.to_string();
    let mut known_addrs: Vec<String> = vec![start_addr.to_string()];
    let mut retired_addrs: Vec<String> = Vec::new();
    let mut idle_primary_polls: u32 = 0;
    let mut non_primary_polls: u32 = 0;
    let mut last_snap: Option<String> = None;
    let mut last_err: Option<String> = None;
    let next_candidate = |cur: &str, known: &[String], retired: &[String]| -> String {
        let active: Vec<&String> = known
            .iter()
            .filter(|a| !retired.iter().any(|r| r == *a))
            .collect();
        if active.is_empty() {
            return start_addr.to_string();
        }
        let pos = active.iter().position(|a| a.as_str() == cur);
        match pos {
            Some(i) => active[(i + 1) % active.len()].clone(),
            None => active[0].clone(),
        }
    };
    let format_last_state = |snap: &Option<String>, err: &Option<String>| -> String {
        match (snap, err) {
            (Some(s), Some(e)) => format!("{s}; {e}"),
            (Some(s), None) => s.clone(),
            (None, Some(e)) => e.clone(),
            (None, None) => "no response observed".to_string(),
        }
    };
    loop {
        let poll_deadline = deadline.min(Instant::now() + PER_POLL_TIMEOUT);
        match client.get_members(&addr, partition, poll_deadline) {
            Ok(snap) => {
                last_snap = Some(format!("last snapshot from {addr}: {}", snap.to_json()));
                if let Some(rec) = snap.get("record")
                    && let Ok(members) = parse_members_from_record(rec)
                {
                    for m in &members {
                        if let Some(adm) = m.addr("admin")
                            && !known_addrs.iter().any(|a| a == adm)
                        {
                            known_addrs.push(adm.to_string());
                        }
                    }
                    let ep = snap.u32_field("epoch").unwrap_or(0);
                    let durable = snap.u32_field("durable_epoch").unwrap_or(0);
                    if ep >= min_epoch && durable >= min_epoch && check(&members) {
                        return Ok(snap);
                    }
                    if snap.str_field("state") == Some("retired") {
                        idle_primary_polls = 0;
                        non_primary_polls = 0;
                        if !retired_addrs.iter().any(|r| r == &addr) {
                            retired_addrs.push(addr.clone());
                        }
                        addr = next_candidate(&addr, &known_addrs, &retired_addrs);
                    } else {
                        let is_primary = snap.str_field("consensus_role") == Some("primary");
                        let primary_idle = ep < min_epoch
                            && is_primary
                            && snap
                                .get("pending")
                                .is_none_or(|v| matches!(v, JsonVal::Null))
                            && snap
                                .get("open_entry")
                                .is_none_or(|v| matches!(v, JsonVal::Null));
                        if primary_idle {
                            idle_primary_polls = idle_primary_polls.saturating_add(1);
                            if idle_primary_polls >= 4
                                && let Some(body) = resubmit_body
                            {
                                idle_primary_polls = 0;
                                if let Ok((next_addr, _)) = submit_change_following_leader(
                                    client, &addr, partition, body, deadline,
                                ) {
                                    if !known_addrs.iter().any(|a| a == &next_addr) {
                                        known_addrs.push(next_addr.clone());
                                    }
                                    addr = next_addr;
                                }
                            }
                        } else {
                            idle_primary_polls = 0;
                        }
                        if let Some(leader_admin) = snap.str_field("leader_admin")
                            && leader_admin != addr
                            && !retired_addrs.iter().any(|r| r == leader_admin)
                        {
                            if !known_addrs.iter().any(|a| a == leader_admin) {
                                known_addrs.push(leader_admin.to_string());
                            }
                            addr = leader_admin.to_string();
                            idle_primary_polls = 0;
                            non_primary_polls = 0;
                        } else if !is_primary {
                            non_primary_polls = non_primary_polls.saturating_add(1);
                            if non_primary_polls >= 4 {
                                non_primary_polls = 0;
                                addr = next_candidate(&addr, &known_addrs, &retired_addrs);
                            }
                        } else {
                            non_primary_polls = 0;
                        }
                    }
                } else {
                    idle_primary_polls = 0;
                    non_primary_polls = 0;
                    if !retired_addrs.iter().any(|r| r == &addr) {
                        retired_addrs.push(addr.clone());
                    }
                    addr = next_candidate(&addr, &known_addrs, &retired_addrs);
                }
            }
            Err(e) => {
                let expired = is_deadline_timeout(&e, deadline);
                last_err = Some(format!("last error from {addr}: {}", e.1));
                idle_primary_polls = 0;
                non_primary_polls = 0;
                addr = next_candidate(&addr, &known_addrs, &retired_addrs);
                if expired {
                    let detail = format_last_state(&last_snap, &last_err);
                    return Err((
                        EXIT_CONNECT,
                        format!(
                            "timed out waiting for partition {partition} to adopt epoch >= {min_epoch} ({detail})"
                        ),
                    ));
                }
            }
        }
        sleep_bounded(Duration::from_millis(30), deadline);
        if Instant::now() >= deadline {
            let detail = format_last_state(&last_snap, &last_err);
            return Err((
                EXIT_CONNECT,
                format!(
                    "timed out waiting for partition {partition} to adopt epoch >= {min_epoch} ({detail})"
                ),
            ));
        }
    }
}

fn emit_result(
    snap: &JsonVal,
    action: &str,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let part = snap.u32_field("partition").unwrap_or(0);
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
            "{action}: partition {part} epoch: {epoch} (durable: {durable}) survives: {s} \
             members=[{}]",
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
        Some(change_body.as_str()),
        deadline,
        |ms| ms.iter().any(|m| m.node == new_node && m.stint == stint),
    )?;
    emit_result(&final_snap, "add", parsed.json, out)
}

fn extract_learner_from_change(change: &JsonVal) -> Option<(u16, u64)> {
    match change.str_field("kind")? {
        "add" => {
            let m = change.get("member")?;
            Some((m.u16_field("node")?, m.u64_field("stint")?))
        }
        "replace" => {
            let m = change.get("new")?;
            Some((m.u16_field("node")?, m.u64_field("stint")?))
        }
        _ => None,
    }
}

pub(crate) fn drop_change_on_primary(
    client: &HttpClient,
    start_addr: &str,
    partition: u32,
    expected_json: &str,
    deadline: Instant,
) -> Result<JsonVal, (i32, String)> {
    let body = format!("{{\"partition\":{partition},\"expected\":{expected_json}}}");
    let mut cur_addr = start_addr.to_string();
    for attempt in 0..16 {
        let r = match client.submit_and_wait(
            &cur_addr,
            "/admin/members/drop-change",
            &body,
            deadline,
        ) {
            Ok(v) => v,
            Err((EXIT_CREDENTIAL, msg)) => return Err((EXIT_CREDENTIAL, msg)),
            Err(err) => {
                if is_deadline_timeout(&err, deadline) {
                    if attempt > 0 && !err.1.contains("outcome unknown") {
                        return Err((
                            EXIT_CONNECT,
                            format!(
                                "timed out waiting for primary to drop change on partition {partition}"
                            ),
                        ));
                    }
                    return Err(err);
                }
                if err.1.contains("outcome unknown") {
                    return Err(err);
                }
                if let Ok((next_addr, _)) = resolve_primary(client, start_addr, partition, deadline)
                {
                    cur_addr = next_addr;
                    continue;
                }
                return Err(err);
            }
        };
        if r.str_field("status") == Some("done") {
            return Ok(r);
        }
        let reason = r.str_field("reason").unwrap_or("refused");
        if reason == "not_primary" {
            if Instant::now() >= deadline {
                return Err((
                    EXIT_CONNECT,
                    format!(
                        "timed out waiting for primary to drop change on partition {partition}"
                    ),
                ));
            }
            if let Some(leader_admin) = r.str_field("leader_admin")
                && leader_admin != cur_addr
                && client.get_node(leader_admin, deadline).is_ok()
            {
                cur_addr = leader_admin.to_string();
                continue;
            }
            sleep_bounded(Duration::from_millis(50), deadline);
            if Instant::now() >= deadline {
                return Err((
                    EXIT_CONNECT,
                    format!(
                        "timed out waiting for primary to drop change on partition {partition}"
                    ),
                ));
            }
            if let Ok((next_addr, _)) = resolve_primary(client, &cur_addr, partition, deadline) {
                cur_addr = next_addr;
                continue;
            }
        }
        let detail = r.str_field("detail").unwrap_or("drop-change refused");
        return Err((EXIT_REFUSED, format!("{reason}: {detail}")));
    }
    Err((
        EXIT_REFUSED,
        format!("could not reach primary for partition {partition} after redirects"),
    ))
}

struct LearnerTarget<'a> {
    cluster_hint: &'a str,
    addr: &'a str,
    snap: &'a JsonVal,
    partition: u32,
    node: u16,
}

fn open_entry_names_learner(open_entry: &JsonVal, target_node: u16, stint: u64) -> bool {
    open_entry
        .get("proposed")
        .and_then(JsonVal::as_arr)
        .is_some_and(|arr| {
            arr.iter().any(|m| {
                m.u16_field("node") == Some(target_node)
                    && (stint == 0 || m.u64_field("stint") == Some(stint))
            })
        })
}

fn snap_matches_durable_view(
    snap: &JsonVal,
    partition: u32,
    cluster: Option<u64>,
    member: &MemberEntry,
    req_epoch: u32,
    req_view: u64,
) -> bool {
    snap.u32_field("partition") == Some(partition)
        && cluster.is_none_or(|c| snap.u64_field("cluster") == Some(c))
        && snap.u16_field("node") == Some(member.node)
        && snap.str_field("state") == Some("active")
        && snap.str_field("role") == Some("member")
        && snap.u64_field("stint") == Some(member.stint)
        && snap.u32_field("epoch") == Some(req_epoch)
        && snap.u32_field("durable_epoch") == Some(req_epoch)
        && snap.bool_field("settling") == Some(false)
        && snap.u64_field("view") == Some(req_view)
        && snap.u64_field("durable_log_view") == Some(req_view)
}

fn remove_learner_safely(
    client: &HttpClient,
    target: &LearnerTarget<'_>,
    parsed: &ParsedArgs,
    deadline: Instant,
    out: &mut dyn Write,
) -> Result<(), (i32, String)> {
    let partition = target.partition;
    let target_node = target.node;
    let learner_addr = target.addr;
    let lsnap = target.snap;
    let stint = parsed
        .stint
        .or_else(|| lsnap.u64_field("stint"))
        .unwrap_or(0);
    // Gate learner removal on the primary and a durable-view majority quorum
    // (D573): refuse on any open entry or handed-out pending registration, drop
    // any non-handed-out pending registration for this (node, stint), wait for
    // `!settling`, and require a majority of voting members to attest both
    // `durable_epoch == record.epoch` and `durable_log_view == view` before
    // touching the learner's local files.
    let mut primary_seeds: Vec<String> = Vec::new();
    if target.cluster_hint != learner_addr {
        primary_seeds.push(target.cluster_hint.to_string());
    }
    if let Some(rec) = lsnap.get("record")
        && let Ok(ms) = parse_members_from_record(rec)
    {
        for m in ms {
            if let Some(admin) = m.addr("admin")
                && admin != learner_addr
                && !primary_seeds.iter().any(|s| s == admin)
            {
                primary_seeds.push(admin.to_string());
            }
        }
    }
    if primary_seeds.is_empty() {
        if !parsed.force {
            return Err((
                EXIT_REFUSED,
                format!(
                    "cannot remove learner {target_node} on partition {partition}: no primary or \
                     cluster admin address available to verify durable-view quorum; pass --force \
                     to override"
                ),
            ));
        }
    } else {
        let mut last_reason = format!(
            "could not reach primary for partition {partition} to verify durable-view quorum"
        );
        let mut reached_primary = false;
        let mut dropped_pending = false;
        let mut verified_quorum = false;
        while Instant::now() < deadline {
            let mut resolved: Option<(String, JsonVal)> = None;
            for seed in primary_seeds.clone() {
                if Instant::now() >= deadline {
                    break;
                }
                match resolve_primary(client, &seed, partition, deadline) {
                    Ok((p_addr, p_snap)) => {
                        if p_snap.str_field("state") == Some("active")
                            && p_snap.str_field("consensus_role") == Some("primary")
                        {
                            primary_seeds.retain(|s| s != &p_addr);
                            primary_seeds.insert(0, p_addr.clone());
                            resolved = Some((p_addr, p_snap));
                            break;
                        }
                        last_reason = format!(
                            "node {p_addr} is not active primary for partition {partition}"
                        );
                    }
                    Err((EXIT_CREDENTIAL, msg)) => return Err((EXIT_CREDENTIAL, msg)),
                    Err((_, msg)) => {
                        if !reached_primary {
                            last_reason = msg;
                        }
                    }
                }
            }
            let Some((primary_addr, psnap)) = resolved else {
                sleep_bounded(Duration::from_millis(50), deadline);
                continue;
            };
            reached_primary = true;
            if let Some(open_entry) = psnap
                .get("open_entry")
                .filter(|v| !matches!(v, JsonVal::Null))
            {
                if open_entry_names_learner(open_entry, target_node, stint) {
                    return Err((
                        EXIT_REFUSED,
                        format!(
                            "cannot remove learner {target_node} (stint {stint}) on partition \
                             {partition}: an open membership entry on primary {primary_addr} \
                             names this learner"
                        ),
                    ));
                }
                return Err((
                    EXIT_REFUSED,
                    format!(
                        "cannot remove learner {target_node} on partition {partition}: an open \
                         membership entry is in progress on primary {primary_addr}"
                    ),
                ));
            }
            if let Some(pending) = psnap.get("pending").filter(|v| !matches!(v, JsonVal::Null))
                && let Some(pending_change) = pending.get("change")
                && let Some((ln, ls)) = extract_learner_from_change(pending_change)
                && ln == target_node
                && (stint == 0 || ls == stint)
            {
                if pending.bool_field("handed_out") == Some(true) {
                    return Err((
                        EXIT_REFUSED,
                        format!(
                            "cannot remove learner {target_node} (stint {ls}) on partition \
                             {partition}: pending registration on primary {primary_addr} has \
                             already been handed out"
                        ),
                    ));
                }
                let expected = format!("{{\"kind\":\"learner\",\"node\":{ln},\"stint\":{ls}}}");
                let _ =
                    drop_change_on_primary(client, &primary_addr, partition, &expected, deadline)?;
                if dropped_pending {
                    sleep_bounded(Duration::from_millis(50), deadline);
                }
                dropped_pending = true;
                continue;
            }
            dropped_pending = false;
            let Some(rec) = psnap.get("record") else {
                last_reason = format!(
                    "primary {primary_addr} did not report membership record for partition \
                     {partition}"
                );
                sleep_bounded(Duration::from_millis(50), deadline);
                continue;
            };
            let members = parse_members_from_record(rec)?;
            if members.is_empty() {
                last_reason = format!(
                    "primary {primary_addr} reported empty membership record for partition \
                     {partition}"
                );
                sleep_bounded(Duration::from_millis(50), deadline);
                continue;
            }
            if psnap.bool_field("settling") != Some(false) {
                last_reason =
                    format!("primary {primary_addr} is still settling for partition {partition}");
                sleep_bounded(Duration::from_millis(50), deadline);
                continue;
            }
            let Some(req_epoch) = rec.u32_field("epoch") else {
                last_reason = format!(
                    "primary {primary_addr} did not report record.epoch for partition {partition}"
                );
                sleep_bounded(Duration::from_millis(50), deadline);
                continue;
            };
            let Some(req_view) = psnap.u64_field("view") else {
                last_reason =
                    format!("primary {primary_addr} did not report view for partition {partition}");
                sleep_bounded(Duration::from_millis(50), deadline);
                continue;
            };
            let cluster = psnap.u64_field("cluster");
            for m in &members {
                if let Some(admin) = m.addr("admin")
                    && admin != learner_addr
                    && !primary_seeds.iter().any(|s| s == admin)
                {
                    primary_seeds.push(admin.to_string());
                }
            }
            let need = quorum(members.len());
            let attested = if members.len() == 1 {
                usize::from(snap_matches_durable_view(
                    &psnap,
                    partition,
                    cluster,
                    &members[0],
                    req_epoch,
                    req_view,
                ))
            } else {
                let psnap_node = psnap.u16_field("node");
                let mut seen: BTreeSet<u16> = BTreeSet::new();
                let mut ok_count = 0usize;
                for m in &members {
                    if !seen.insert(m.node) {
                        continue;
                    }
                    if psnap_node == Some(m.node) {
                        if snap_matches_durable_view(
                            &psnap, partition, cluster, m, req_epoch, req_view,
                        ) {
                            ok_count += 1;
                        }
                        continue;
                    }
                    let Some(admin) = m.addr("admin") else {
                        continue;
                    };
                    if Instant::now() >= deadline {
                        break;
                    }
                    if let Ok(msnap) = client.get_members(admin, partition, deadline)
                        && snap_matches_durable_view(
                            &msnap, partition, cluster, m, req_epoch, req_view,
                        )
                    {
                        ok_count += 1;
                    }
                }
                ok_count
            };
            if attested >= need {
                verified_quorum = true;
                break;
            }
            last_reason = format!(
                "timed out waiting for durable-view quorum on partition {partition} (epoch \
                 {req_epoch}, view {req_view}): {attested}/{need} active members attested"
            );
            sleep_bounded(Duration::from_millis(50), deadline);
        }
        if !verified_quorum && (reached_primary || !parsed.force) {
            return Err((
                EXIT_REFUSED,
                format!(
                    "cannot remove learner {target_node} on partition {partition}: {last_reason}"
                ),
            ));
        }
    }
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
    Ok(())
}

fn wait_for_epoch_on_admins(
    client: &HttpClient,
    candidates: &[String],
    partition: u32,
    min_epoch: u32,
    resubmit_body: Option<&str>,
    deadline: Instant,
    check: impl Fn(&[MemberEntry]) -> bool,
) -> Result<JsonVal, (i32, String)> {
    let mut addrs: Vec<String> = candidates.to_vec();
    let mut idx = 0usize;
    let mut idle_primary_polls: u32 = 0;
    loop {
        let mut chosen_snap: Option<JsonVal> = None;
        let mut idle_primary_addr: Option<String> = None;
        let mut saw_progress_or_pending = false;
        let len = addrs.len().max(1);
        for step in 0..len {
            if Instant::now() >= deadline {
                break;
            }
            let pos = (idx + step) % len;
            let Some(addr) = addrs.get(pos).cloned() else {
                continue;
            };
            match client.get_members(&addr, partition, deadline) {
                Ok(snap) => {
                    if let Some(rec) = snap.get("record")
                        && let Ok(members) = parse_members_from_record(rec)
                    {
                        for m in &members {
                            if let Some(a) = m.addr("admin")
                                && !addrs.iter().any(|cur| cur == a)
                            {
                                addrs.push(a.to_string());
                            }
                        }
                        let ep = snap.u32_field("epoch").unwrap_or(0);
                        let durable = snap.u32_field("durable_epoch").unwrap_or(0);
                        if ep >= min_epoch && durable >= min_epoch && check(&members) {
                            let cluster = snap.u64_field("cluster");
                            let members_with_admin =
                                members.iter().filter(|m| m.addr("admin").is_some()).count();
                            if members_with_admin >= quorum(members.len()) {
                                let (have, need) = count_durable_epoch(
                                    client, partition, cluster, min_epoch, &members, deadline,
                                );
                                if have >= need {
                                    return Ok(snap);
                                }
                            } else {
                                chosen_snap = Some(snap);
                                break;
                            }
                            saw_progress_or_pending = true;
                        } else if ep >= min_epoch
                            || snap
                                .get("pending")
                                .is_some_and(|v| !matches!(v, JsonVal::Null))
                            || snap
                                .get("open_entry")
                                .is_some_and(|v| !matches!(v, JsonVal::Null))
                        {
                            saw_progress_or_pending = true;
                        } else if snap.str_field("consensus_role") == Some("primary") {
                            idle_primary_addr = Some(addr.clone());
                        }
                    }
                    if let Some(leader_admin) = snap.str_field("leader_admin")
                        && !addrs.iter().any(|cur| cur == leader_admin)
                    {
                        addrs.push(leader_admin.to_string());
                    }
                }
                Err(err) if is_deadline_timeout(&err, deadline) => break,
                Err(_) => {}
            }
        }
        if let Some(snap) = chosen_snap {
            return Ok(snap);
        }
        if !saw_progress_or_pending
            && let Some(primary) = idle_primary_addr
            && let Some(body) = resubmit_body
        {
            idle_primary_polls = idle_primary_polls.saturating_add(1);
            if idle_primary_polls >= 4 {
                idle_primary_polls = 0;
                let _ = submit_change_following_leader(client, &primary, partition, body, deadline);
            }
        } else {
            idle_primary_polls = 0;
        }
        idx = idx.wrapping_add(1);
        sleep_bounded(Duration::from_millis(50), deadline);
        if Instant::now() >= deadline {
            return Err((
                EXIT_CONNECT,
                format!(
                    "timed out waiting for partition {partition} majority to reach durable epoch \
                     {min_epoch}"
                ),
            ));
        }
    }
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
    // (or via `--at <learner-admin>`), always gated through the primary first.
    if let Some(learner_addr) = parsed.at.as_deref() {
        let info = client.get_node(learner_addr, deadline)?;
        verify_node_number(learner_addr, &info, target_node).map_err(|e| (EXIT_REFUSED, e))?;
        let lsnap = client.get_members(learner_addr, partition, deadline)?;
        if lsnap.str_field("state") == Some("active") && lsnap.str_field("role") == Some("learner")
        {
            return remove_learner_safely(
                client,
                &LearnerTarget {
                    cluster_hint: addr,
                    addr: learner_addr,
                    snap: &lsnap,
                    partition,
                    node: target_node,
                },
                parsed,
                deadline,
                out,
            );
        }
    }
    if initial_node.node == Some(target_node)
        && initial_snap.str_field("state") == Some("active")
        && initial_snap.str_field("role") == Some("learner")
    {
        return remove_learner_safely(
            client,
            &LearnerTarget {
                cluster_hint: addr,
                addr,
                snap: &initial_snap,
                partition,
                node: target_node,
            },
            parsed,
            deadline,
            out,
        );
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
    let mut remaining_admins: Vec<String> = members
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
    if remaining_admins.is_empty() {
        remaining_admins.push(used_addr);
    }
    let final_snap = wait_for_epoch_on_admins(
        client,
        &remaining_admins,
        partition,
        start_epoch.saturating_add(1),
        Some(change_body.as_str()),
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
        Some(change_body.as_str()),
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
        Some(change_body.as_str()),
        deadline,
        |ms| {
            ms.iter()
                .find(|m| m.node == target_node && m.stint == stint)
                .is_some_and(|m| m.addresses == next_addrs)
        },
    )?;
    emit_result(&final_snap, "address", parsed.json, out)
}

fn resolve_drop_change_expected(
    node_opt: Option<u16>,
    stint_opt: Option<u64>,
    pending_change: Option<&JsonVal>,
) -> Result<Option<String>, (i32, String)> {
    match (node_opt, stint_opt) {
        (Some(n), Some(s)) => Ok(Some(format!(
            "{{\"kind\":\"learner\",\"node\":{n},\"stint\":{s}}}"
        ))),
        (Some(_), None) | (None, Some(_)) => Err((
            EXIT_USAGE,
            "drop-change requires both --node and --stint when filtering expected learner"
                .to_string(),
        )),
        // Pass the visible pending change's exact identity so a concurrent
        // replacement is never dropped accidentally. If none is visible, return
        // `None` so callers never send `{"expected":null}`.
        (None, None) => Ok(pending_change.and_then(build_expected_from_change)),
    }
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
    let pending_change = snap.get("pending").and_then(|p| p.get("change"));
    let pending_learner = pending_change.and_then(extract_learner_from_change);

    let expected_json =
        resolve_drop_change_expected(parsed.node_opt, parsed.stint, pending_change)?;

    // Validate learner-side flags and node identity strictly before mutating
    // the primary's registered change.
    let learner_target = if let Some(learner_addr) = parsed.at.as_deref() {
        let expected_node = parsed.node_opt.or(pending_learner.map(|(n, _)| n));
        let expected_stint = parsed.stint.or(pending_learner.map(|(_, s)| s));
        let Some(expect_node) = expected_node else {
            return Err((
                EXIT_USAGE,
                "drop-change --at requires --node and --stint when no pending learner is visible"
                    .to_string(),
            ));
        };
        let info = client.get_node(learner_addr, deadline)?;
        verify_node_number(learner_addr, &info, expect_node).map_err(|e| (EXIT_REFUSED, e))?;
        Some((learner_addr, expected_stint))
    } else {
        None
    };

    let Some(expected_json) = expected_json else {
        if parsed.json {
            let _ = writeln!(
                out,
                "{{\"outcome\":{{\"dropped\":false,\"kind\":\"dropped_change\"}},\"status\":\"done\"}}"
            );
        } else {
            let _ = writeln!(
                out,
                "drop-change partition {partition}: no pending change (dropped=false)"
            );
        }
        return Ok(());
    };

    let res = drop_change_on_primary(client, &primary_addr, partition, &expected_json, deadline)?;

    if let Some((learner_addr, expected_stint)) = learner_target {
        let drop_body = match expected_stint {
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

/// Counts how many distinct non-empty, non-learner members of `members`
/// matching `(partition, cluster, m.node)` report a durable superblock epoch
/// `>= required_epoch` (never counting in-memory `epoch` alone).
fn count_durable_epoch(
    client: &HttpClient,
    partition: u32,
    cluster: Option<u64>,
    required_epoch: u32,
    members: &[MemberEntry],
    deadline: Instant,
) -> (usize, usize) {
    let need = quorum(members.len());
    let mut counted: BTreeSet<u16> = BTreeSet::new();
    for m in members {
        let Some(admin) = m.addr("admin") else {
            continue;
        };
        if let Ok(snap) = client.get_members(admin, partition, deadline)
            && snap.u32_field("partition") == Some(partition)
            && snap.u16_field("node") == Some(m.node)
            && cluster.is_none_or(|c| snap.u64_field("cluster") == Some(c))
            && snap.str_field("state") == Some("active")
            && snap.str_field("role") == Some("member")
            && snap.u64_field("stint") == Some(m.stint)
            && snap
                .u32_field("durable_epoch")
                .is_some_and(|de| de >= required_epoch)
        {
            counted.insert(m.node);
        }
    }
    (counted.len(), need)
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
            if snap.bool_field("forgotten") == Some(true) {
                continue;
            }
            let Some(retired_epoch) = snap.u32_field("durable_epoch") else {
                continue;
            };
            let Some(rec) = snap.get("record") else {
                continue;
            };
            let members = parse_members_from_record(rec)?;
            let cluster = snap.u64_field("cluster").or(node_info.cluster);
            let (have, need) =
                count_durable_epoch(client, p, cluster, retired_epoch, &members, deadline);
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
            if !parsed.force {
                let retired_epoch = snap.u32_field("durable_epoch").ok_or_else(|| {
                    (
                        EXIT_REFUSED,
                        format!(
                            "refusing forget on partition {partition}: missing durable_epoch on \
                             retired snapshot"
                        ),
                    )
                })?;
                let rec = snap.get("record").ok_or_else(|| {
                    (
                        EXIT_REFUSED,
                        format!(
                            "refusing forget on partition {partition}: missing record on retired \
                             snapshot"
                        ),
                    )
                })?;
                let members = parse_members_from_record(rec)?;
                let cluster = snap.u64_field("cluster").or(node_info.cluster);
                let (have, need) = count_durable_epoch(
                    client,
                    partition,
                    cluster,
                    retired_epoch,
                    &members,
                    deadline,
                );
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
    let body = if parsed.force {
        format!("{{\"partition\":{partition},\"force\":true}}")
    } else {
        format!("{{\"partition\":{partition}}}")
    };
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

    let mut outcomes: Vec<(Option<u16>, JsonVal)> = Vec::with_capacity(targets.len());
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
        outcomes.push((expected_node.or(info.node), res));
    }
    if parsed.json {
        let mut vals: Vec<JsonVal> = outcomes.into_iter().map(|(_, v)| v).collect();
        let val = if vals.len() == 1 {
            vals.remove(0)
        } else {
            JsonVal::Arr(vals)
        };
        let _ = writeln!(out, "{}", val.to_json());
    } else {
        for (node_id, res) in &outcomes {
            let already = res
                .get("outcome")
                .and_then(|o| o.bool_field("already_formed"))
                .unwrap_or(false);
            let label = if already { "already formed" } else { "formed" };
            match node_id {
                Some(n) => {
                    let _ = writeln!(out, "node {n}: {label} (partition {partition})");
                }
                None => {
                    let _ = writeln!(out, "node: {label} (partition {partition})");
                }
            }
        }
        let _ = writeln!(
            out,
            "new-group partition {partition}: epoch: 0 survives: {} members=[{}]",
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
        assert!(!matches(&os(&["--help"])));
        assert!(!matches(&os(&["-h"])));
        assert!(!matches(&os(&["--view", "members", "health"])));
        assert!(!matches(&os(&["--expect-node", "add", "node"])));
        assert!(matches(&os(&[
            "--client-crls",
            "c.pem",
            "--peer-crls",
            "p.pem",
            "--admin-crls",
            "a.pem",
            "members"
        ])));
    }

    #[test]
    fn boolean_flags_reject_inline_values_and_http_reader_bounds_malformed_input() {
        for bad in [
            &["remove", "0", "1", "--yes=false"][..],
            &["forget", "0", "--force=false"][..],
            &["members", "--json=0"][..],
            &["forget", "--all-safe=0"][..],
            &["new-group", "0", "--all=false"][..],
            &["new-group", "0", "--all-members=false"][..],
            &["add", "0", "3", "--no-wait=false"][..],
        ] {
            assert!(parse_cli(&os(bad)).is_err(), "must reject {bad:?}");
        }
        assert!(
            parse_cli(&os(&["new-group", "0", "--all-members"]))
                .unwrap()
                .all_members
        );

        let far_deadline = Instant::now() + Duration::from_secs(60);
        let mut bad_cl =
            &b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nContent-Length: 20\r\n\r\n"[..];
        assert!(read_http_reply(&mut bad_cl, "test", far_deadline).is_err());

        let mut non_num = &b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n"[..];
        assert!(read_http_reply(&mut non_num, "test", far_deadline).is_err());

        let mut bad_chunk =
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhiXX0\r\n\r\n"[..];
        assert!(read_http_reply(&mut bad_chunk, "test", far_deadline).is_err());
    }

    #[test]
    fn early_io_timeout_before_long_deadline_is_not_deadline_expiry() {
        struct AlwaysTimeoutReader(io::ErrorKind);
        impl Read for AlwaysTimeoutReader {
            fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::new(self.0, "simulated kernel timeout"))
            }
        }

        let long_deadline = Instant::now() + Duration::from_secs(60);
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
            let io_err = io::Error::new(kind, "connection timed out");
            let msg = format_io_err("127.0.0.1:9999", "connecting to", &io_err, long_deadline);
            assert!(
                !msg.starts_with("timed out contacting "),
                "early I/O timeout before long deadline must keep real I/O error: {msg}"
            );
            assert!(
                !is_deadline_timeout(&(EXIT_CONNECT, msg), long_deadline),
                "early I/O timeout before long deadline must not trigger deadline expiry"
            );

            let mut reader = AlwaysTimeoutReader(kind);
            let read_err = read_http_reply(&mut reader, "127.0.0.1:9999", long_deadline)
                .err()
                .expect("expected read timeout");
            assert!(
                !read_err.starts_with("timed out contacting "),
                "early read timeout before long deadline must keep real I/O error: {read_err}"
            );
            assert!(!is_deadline_timeout(
                &(EXIT_CONNECT, read_err),
                long_deadline
            ));
        }

        // Even a pre-formatted marker must not trigger while far from `deadline`.
        assert!(!is_deadline_timeout(
            &(
                EXIT_CONNECT,
                "timed out contacting 127.0.0.1:9999".to_string()
            ),
            long_deadline
        ));

        // Within `DEADLINE_SLACK` (or past `deadline`), clipped socket timeouts
        // emit the deadline marker and `is_deadline_timeout` returns true.
        let near_deadline = Instant::now() + Duration::from_millis(10);
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::WouldBlock] {
            let mut reader = AlwaysTimeoutReader(kind);
            let read_err = read_http_reply(&mut reader, "127.0.0.1:9999", near_deadline)
                .err()
                .expect("expected read timeout");
            assert!(read_err.starts_with("timed out contacting "), "{read_err}");
            assert!(is_deadline_timeout(
                &(EXIT_CONNECT, read_err),
                near_deadline
            ));
        }

        // A non-timeout transport error before deadline must stay false even
        // inside `DEADLINE_SLACK`.
        let inside_slack = Instant::now() + Duration::from_millis(40);
        let refused = io::Error::new(io::ErrorKind::ConnectionRefused, "connection refused");
        let refused_msg = format_io_err("127.0.0.1:9999", "connecting to", &refused, inside_slack);
        assert!(
            !is_deadline_timeout(&(EXIT_CONNECT, refused_msg), inside_slack),
            "ConnectionRefused before deadline must remain a transport error"
        );

        // Real socket failover: when a redirected leader fails with a transport
        // error well before a long deadline, `resolve_primary` must fail over to
        // another live member instead of treating it as deadline expiry.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap().to_string();
        drop(dead);

        let backup_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let backup_addr = backup_l.local_addr().unwrap().to_string();
        let primary_l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let primary_addr = primary_l.local_addr().unwrap().to_string();

        let rec = format!(
            "{{\"epoch\":1,\"q\":1,\"hash\":1,\"first_view\":0,\"members\":[\
             {{\"node\":0,\"stint\":0,\"addresses\":[{{\"use\":\"admin\",\"address\":\"{backup_addr}\"}}]}},\
             {{\"node\":1,\"stint\":0,\"addresses\":[{{\"use\":\"admin\",\"address\":\"{dead_addr}\"}}]}},\
             {{\"node\":2,\"stint\":0,\"addresses\":[{{\"use\":\"admin\",\"address\":\"{primary_addr}\"}}]}}]}}"
        );
        let backup_members = format!(
            "{{\"partition\":0,\"node\":0,\"state\":\"active\",\"role\":\"member\",\
             \"consensus_role\":\"backup\",\"stint\":0,\"epoch\":1,\"durable_epoch\":1,\
             \"view\":1,\"leader\":1,\"leader_admin\":\"{dead_addr}\",\"record\":{rec}}}"
        );
        let primary_members = format!(
            "{{\"partition\":0,\"node\":2,\"state\":\"active\",\"role\":\"member\",\
             \"consensus_role\":\"primary\",\"stint\":0,\"epoch\":1,\"durable_epoch\":1,\
             \"view\":2,\"leader\":2,\"leader_admin\":\"{primary_addr}\",\"record\":{rec}}}"
        );
        let spawn_mock = |listener: std::net::TcpListener, node_id: u16, members_json: String| {
            std::thread::spawn(move || {
                for _ in 0..4 {
                    let Ok((mut s, _)) = listener.accept() else {
                        break;
                    };
                    let mut req = [0u8; 512];
                    let n = s.read(&mut req).unwrap_or(0);
                    let line = String::from_utf8_lossy(&req[..n]);
                    let body = if line.starts_with("GET /admin/node ") {
                        format!(
                            "{{\"node\":{node_id},\"cluster\":1,\"partitions\":[{{\"partition\":0,\"role\":\"member\"}}]}}"
                        )
                    } else {
                        members_json.clone()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            })
        };
        let b_thread = spawn_mock(backup_l, 0, backup_members);
        let p_thread = spawn_mock(primary_l, 2, primary_members);

        let client = HttpClient::build(&HttpOpts::default()).unwrap();
        let (resolved_addr, snap) = resolve_primary(
            &client,
            &backup_addr,
            0,
            Instant::now() + Duration::from_secs(5),
        )
        .expect("resolve_primary must fail over past unreachable leader_admin");
        assert_eq!(resolved_addr, primary_addr);
        assert_eq!(snap.u16_field("node"), Some(2));
        // Wake any remaining accept slots cleanly.
        for _ in 0..4 {
            let _ = std::net::TcpStream::connect(&backup_addr);
            let _ = std::net::TcpStream::connect(&primary_addr);
        }
        let _ = b_thread.join();
        let _ = p_thread.join();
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

    #[test]
    fn count_durable_epoch_requires_active_member_matching_stint() {
        fn spawn_one_shot(body: String) -> (String, std::thread::JoinHandle<()>) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let handle = std::thread::spawn(move || {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut req = [0u8; 1024];
                    let _ = s.read(&mut req);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }
            });
            (addr, handle)
        }

        let cases = [
            (
                0u16,
                7u64,
                r#"{"partition":0,"cluster":42,"node":0,"state":"active","role":"member","stint":7,"durable_epoch":3}"#,
                1,
            ),
            (
                1,
                7,
                r#"{"partition":0,"cluster":42,"node":1,"state":"retired","role":"retired","stint":7,"durable_epoch":3,"forgotten":false}"#,
                0,
            ),
            (
                2,
                7,
                r#"{"partition":0,"cluster":42,"node":2,"state":"retired","role":"retired","stint":7,"durable_epoch":3,"forgotten":true}"#,
                0,
            ),
            (
                3,
                7,
                r#"{"partition":0,"cluster":42,"node":3,"state":"active","role":"learner","stint":7,"durable_epoch":3}"#,
                0,
            ),
            (
                4,
                7,
                r#"{"partition":0,"cluster":42,"node":4,"state":"empty","role":"none","stint":7,"durable_epoch":3}"#,
                0,
            ),
            (
                5,
                7,
                r#"{"partition":0,"cluster":42,"node":5,"state":"active","role":"member","stint":8,"durable_epoch":3}"#,
                0,
            ),
            (
                6,
                7,
                r#"{"partition":0,"cluster":42,"node":6,"state":"active","role":"member","durable_epoch":3}"#,
                0,
            ),
        ];

        let client = HttpClient::build(&HttpOpts::default()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        for (node, stint, payload, want) in cases {
            let (addr, handle) = spawn_one_shot(payload.to_string());
            let members = vec![MemberEntry {
                node,
                stint,
                addresses: vec![MemberAddr {
                    use_kind: "admin".to_string(),
                    address: addr,
                }],
            }];
            let (have, need) = count_durable_epoch(&client, 0, Some(42), 3, &members, deadline);
            handle.join().unwrap();
            assert_eq!(need, 1);
            assert_eq!(have, want, "unexpected count for payload {payload}");
        }
    }

    #[test]
    fn cmd_forget_forwards_force_flag_only_when_set() {
        fn run_forget_capture(force: bool) -> String {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let addr_for_srv = addr.clone();
            let handle = std::thread::spawn(move || {
                let mut captured = String::new();
                let mut members_gets = 0usize;
                for _ in 0..8 {
                    let Ok((mut s, _)) = listener.accept() else {
                        break;
                    };
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let (status, body, done) = if req.starts_with("GET /admin/node ") {
                        (
                            "200 OK",
                            r#"{"node":0,"cluster":42,"partitions":[{"partition":0,"role":"retired"}]}"#.to_string(),
                            false,
                        )
                    } else if req.starts_with("GET /admin/members") {
                        members_gets += 1;
                        if members_gets == 1 {
                            (
                                "200 OK",
                                format!(
                                    r#"{{"partition":0,"cluster":42,"node":0,"state":"retired","role":"retired","stint":1,"epoch":2,"durable_epoch":2,"forgotten":false,"record":{{"epoch":2,"q":1,"hash":1,"first_view":0,"members":[{{"node":1,"stint":2,"addresses":[{{"use":"admin","address":"{addr_for_srv}"}}]}}]}}}}"#
                                ),
                                false,
                            )
                        } else {
                            (
                                "200 OK",
                                r#"{"partition":0,"cluster":42,"node":1,"state":"active","role":"member","stint":2,"epoch":2,"durable_epoch":2}"#.to_string(),
                                false,
                            )
                        }
                    } else if req.starts_with("POST /admin/members/forget ") {
                        captured = req.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
                        ("202 Accepted", r#"{"command":1}"#.to_string(), false)
                    } else if req.starts_with("GET /admin/commands/1 ") {
                        (
                            "200 OK",
                            r#"{"status":"done","outcome":{"partition":0,"deleted_data":true,"kept_tombstone":true}}"#.to_string(),
                            true,
                        )
                    } else {
                        break;
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                    if done {
                        break;
                    }
                }
                captured
            });

            let mut argv = vec!["forget", "0", "--addr", &addr];
            if force {
                argv.push("--force");
            }
            let parsed = parse_cli(&os(&argv)).unwrap();
            let client = HttpClient::build(&HttpOpts::default()).unwrap();
            let mut out = Vec::new();
            cmd_forget(
                &client,
                &parsed,
                Instant::now() + Duration::from_secs(5),
                &mut out,
            )
            .unwrap();
            handle.join().unwrap()
        }

        assert_eq!(run_forget_capture(true), r#"{"partition":0,"force":true}"#);
        assert_eq!(run_forget_capture(false), r#"{"partition":0}"#);
    }

    #[test]
    fn remove_learner_safely_waits_for_settled_durable_view_quorum() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };

        fn spawn_mock(
            handler: impl Fn(&str) -> (&'static str, String) + Send + 'static,
        ) -> (String, std::thread::JoinHandle<()>) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let handle = std::thread::spawn(move || {
                let start = Instant::now();
                while start.elapsed() < Duration::from_secs(5) {
                    match listener.accept() {
                        Ok((mut s, _)) => {
                            let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                            let mut buf = [0u8; 4096];
                            let n = s.read(&mut buf).unwrap_or(0);
                            if n == 0 {
                                continue;
                            }
                            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                            let (status, body) = handler(&req);
                            if status == "STOP" {
                                break;
                            }
                            let resp = format!(
                                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = s.write_all(resp.as_bytes());
                            if status == "200 OK" && req.starts_with("GET /admin/commands/") {
                                break;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            (addr, handle)
        }

        // Case 1: Primary is settling for 2 polls, then peer 1 lags durable_log_view
        // for 2 polls before attesting view 5 -> succeeds and drops partition only after quorum.
        let p_polls = Arc::new(AtomicUsize::new(0));
        let b1_polls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let dropped_before_quorum = Arc::new(AtomicBool::new(false));

        let b1_polls_srv = Arc::clone(&b1_polls);
        let (b1_addr, b1_h) = spawn_mock(move |req| {
            if req.starts_with("GET /admin/members/0 ") {
                let n = b1_polls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let dlv = if n <= 2 { "4" } else { "5" };
                (
                    "200 OK",
                    format!(
                        r#"{{"partition":0,"cluster":42,"node":1,"state":"active","role":"member","stint":2,"epoch":3,"durable_epoch":3,"settling":false,"view":5,"durable_log_view":{dlv}}}"#
                    ),
                )
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });

        let (b2_addr, b2_h) = spawn_mock(move |req| {
            if req.starts_with("GET /admin/members/0 ") {
                (
                    "200 OK",
                    r#"{"partition":0,"cluster":42,"node":2,"state":"active","role":"member","stint":3,"epoch":3,"durable_epoch":3,"settling":false,"view":5,"durable_log_view":4}"#.to_string(),
                )
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });

        let p_polls_srv = Arc::clone(&p_polls);
        let b1_addr_for_p = b1_addr.clone();
        let b2_addr_for_p = b2_addr.clone();
        let (p_addr, p_h) = spawn_mock(move |req| {
            if req.starts_with("GET /admin/node ") {
                (
                    "200 OK",
                    r#"{"node":0,"cluster":42,"partitions":[]}"#.to_string(),
                )
            } else if req.starts_with("GET /admin/members/0 ") {
                let n = p_polls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                let settling = if n <= 2 { "true" } else { "false" };
                let dlv = if n <= 2 { "null" } else { "5" };
                (
                    "200 OK",
                    format!(
                        r#"{{"partition":0,"cluster":42,"node":0,"state":"active","role":"member","consensus_role":"primary","stint":1,"epoch":3,"durable_epoch":3,"settling":{settling},"view":5,"durable_log_view":{dlv},"record":{{"epoch":3,"q":2,"hash":1,"first_view":0,"members":[{{"node":0,"stint":1,"addresses":[{{"use":"admin","address":"127.0.0.1:1"}}]}},{{"node":1,"stint":2,"addresses":[{{"use":"admin","address":"{b1_addr_for_p}"}}]}},{{"node":2,"stint":3,"addresses":[{{"use":"admin","address":"{b2_addr_for_p}"}}]}}]}}}}"#
                    ),
                )
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });

        let b1_polls_l = Arc::clone(&b1_polls);
        let dropped_l = Arc::clone(&dropped);
        let dropped_early_l = Arc::clone(&dropped_before_quorum);
        let (learner_addr, learner_h) = spawn_mock(move |req| {
            if req.starts_with("POST /admin/members/drop-partition ") {
                if b1_polls_l.load(Ordering::SeqCst) < 3 {
                    dropped_early_l.store(true, Ordering::SeqCst);
                }
                dropped_l.store(true, Ordering::SeqCst);
                ("202 Accepted", r#"{"command":7}"#.to_string())
            } else if req.starts_with("GET /admin/commands/7 ") {
                (
                    "200 OK",
                    r#"{"status":"done","outcome":{"partition":0}}"#.to_string(),
                )
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });

        let client = HttpClient::build(&HttpOpts::default()).unwrap();
        let parsed = parse_cli(&os(&["remove", "0", "3", "--addr", &p_addr])).unwrap();
        let lsnap =
            parse_json(br#"{"partition":0,"node":3,"state":"active","role":"learner","stint":9}"#)
                .unwrap();
        let mut out = Vec::new();
        remove_learner_safely(
            &client,
            &LearnerTarget {
                cluster_hint: &p_addr,
                addr: &learner_addr,
                snap: &lsnap,
                partition: 0,
                node: 3,
            },
            &parsed,
            Instant::now() + Duration::from_secs(3),
            &mut out,
        )
        .unwrap();
        assert!(dropped.load(Ordering::SeqCst));
        assert!(!dropped_before_quorum.load(Ordering::SeqCst));
        assert!(p_polls.load(Ordering::SeqCst) >= 3);
        assert!(b1_polls.load(Ordering::SeqCst) >= 3);
        drop((p_h, b1_h, b2_h, learner_h));

        // Case 2: Peers never reach durable_log_view == 5 -> times out with EXIT_REFUSED
        // and never calls drop-partition.
        let (stale_b1, sb1_h) = spawn_mock(move |req| {
            if req.starts_with("GET /admin/members/0 ") {
                (
                    "200 OK",
                    r#"{"partition":0,"cluster":42,"node":1,"state":"active","role":"member","stint":2,"epoch":3,"durable_epoch":3,"settling":false,"view":5,"durable_log_view":4}"#.to_string(),
                )
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });
        let (stale_b2, sb2_h) = spawn_mock(move |req| {
            if req.starts_with("GET /admin/members/0 ") {
                (
                    "200 OK",
                    r#"{"partition":0,"cluster":42,"node":2,"state":"active","role":"member","stint":3,"epoch":3,"durable_epoch":3,"settling":false,"view":5,"durable_log_view":4}"#.to_string(),
                )
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });
        let sb1_c = stale_b1.clone();
        let sb2_c = stale_b2.clone();
        let (stale_p, sp_h) = spawn_mock(move |req| {
            if req.starts_with("GET /admin/node ") {
                (
                    "200 OK",
                    r#"{"node":0,"cluster":42,"partitions":[]}"#.to_string(),
                )
            } else if req.starts_with("GET /admin/members/0 ") {
                (
                    "200 OK",
                    format!(
                        r#"{{"partition":0,"cluster":42,"node":0,"state":"active","role":"member","consensus_role":"primary","stint":1,"epoch":3,"durable_epoch":3,"settling":false,"view":5,"durable_log_view":5,"record":{{"epoch":3,"q":2,"hash":1,"first_view":0,"members":[{{"node":0,"stint":1,"addresses":[{{"use":"admin","address":"127.0.0.1:1"}}]}},{{"node":1,"stint":2,"addresses":[{{"use":"admin","address":"{sb1_c}"}}]}},{{"node":2,"stint":3,"addresses":[{{"use":"admin","address":"{sb2_c}"}}]}}]}}}}"#
                    ),
                )
            } else {
                ("404 Not Found", "{}".to_string())
            }
        });
        let dropped2 = Arc::new(AtomicBool::new(false));
        let dropped2_l = Arc::clone(&dropped2);
        let (learner2, l2_h) = spawn_mock(move |req| {
            if req.starts_with("POST /admin/members/drop-partition ") {
                dropped2_l.store(true, Ordering::SeqCst);
            }
            ("404 Not Found", "{}".to_string())
        });
        let mut out2 = Vec::new();
        let err = remove_learner_safely(
            &client,
            &LearnerTarget {
                cluster_hint: &stale_p,
                addr: &learner2,
                snap: &lsnap,
                partition: 0,
                node: 3,
            },
            &parsed,
            Instant::now() + Duration::from_millis(600),
            &mut out2,
        )
        .unwrap_err();
        assert_eq!(err.0, EXIT_REFUSED);
        assert!(
            err.1.contains("durable-view quorum"),
            "unexpected error: {}",
            err.1
        );
        assert!(!dropped2.load(Ordering::SeqCst));
        drop((sp_h, sb1_h, sb2_h, l2_h));

        // Case 3: No primary seed and no --force -> refused immediately with EXIT_REFUSED.
        let mut out3 = Vec::new();
        let err3 = remove_learner_safely(
            &client,
            &LearnerTarget {
                cluster_hint: &learner2,
                addr: &learner2,
                snap: &lsnap,
                partition: 0,
                node: 3,
            },
            &parsed,
            Instant::now() + Duration::from_millis(250),
            &mut out3,
        )
        .unwrap_err();
        assert_eq!(err3.0, EXIT_REFUSED);
        assert!(err3.1.contains("--force"), "unexpected error: {}", err3.1);
    }

    #[test]
    fn resolve_drop_change_expected_never_emits_null() {
        assert_eq!(resolve_drop_change_expected(None, None, None), Ok(None));

        let unknown = parse_json(br#"{"kind":"unknown_future_op"}"#).unwrap();
        assert_eq!(
            resolve_drop_change_expected(None, None, Some(&unknown)),
            Ok(None)
        );

        let add_change = parse_json(br#"{"kind":"add","member":{"node":3,"stint":9}}"#).unwrap();
        assert_eq!(
            resolve_drop_change_expected(None, None, Some(&add_change)),
            Ok(Some(r#"{"kind":"add","node":3,"stint":9}"#.to_string()))
        );

        assert_eq!(
            resolve_drop_change_expected(Some(4), Some(12), None),
            Ok(Some(
                r#"{"kind":"learner","node":4,"stint":12}"#.to_string()
            ))
        );

        let partial = resolve_drop_change_expected(Some(4), None, None).unwrap_err();
        assert_eq!(partial.0, EXIT_USAGE);
        let partial2 = resolve_drop_change_expected(None, Some(12), None).unwrap_err();
        assert_eq!(partial2.0, EXIT_USAGE);
    }
}
