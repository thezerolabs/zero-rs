//! A tenant's upload past what the blob store lets it add, through each
//! front that carries blobs: what each front answers, and that none of them
//! tells the client to send the upload again.
//!
//! The plain HTTP binding, JMAP's upload, the native protocol and SMTP,
//! which stores each mail as a blob, carry blobs. MQTT and the WebSocket's
//! messages carry none.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use zero_rs_server::{Protocol, Server, TlsSettings};
use zr_blob::{BlobConfig, BlobScope, BlobSecret, MemBlobStore};
use zr_client::{Client, Reply};
use zr_core::RefusalCode;
use zr_gateway::{Check, CheckCtx, Checks, Slot, Verdict};
use zr_jmap::{JmapBinding, JmapConfig, UPLOAD_PATH};
use zr_runtime::Runtime;
use zr_testkit::Ledger;
use zr_transport::pki_types::ServerName;
use zr_transport::rustls::{ClientConnection, StreamOwned};

/// The bytes a tenant may add to the blob store while it is open.
const LIMIT: u64 = 64;
/// What the store says of a tenant past that.
const TOLD: &str = "may add 64";
/// A tenant's first upload, which the store keeps.
const FIRST: &[u8] = &[b'a'; 40];
/// Its second, which would take it past what it may add.
const SECOND: &[u8] = &[b'b'; 40];

/// A check that takes the credential for the tenant.
struct TenantFromCredential;

impl Check for TenantFromCredential {
    fn name(&self) -> &'static str {
        "tenant from credential"
    }

    fn check(&mut self, message: &mut zr_gateway::Message, _: &CheckCtx<'_>) -> Verdict {
        message.tenant = message.credential.clone();
        Verdict::Pass
    }
}

/// A runtime whose blob store keeps blobs apart by tenant and lets each
/// add [`LIMIT`] bytes, and a server in front of it that speaks every
/// protocol that carries blobs, JMAP among them.
fn start() -> (Runtime<Ledger>, Server) {
    let store = MemBlobStore::with_config(BlobConfig {
        scope: BlobScope::TenantKeyed {
            secret: BlobSecret::new([9u8; 32]),
        },
        max_added_bytes_per_tenant: Some(LIMIT),
        ..BlobConfig::default()
    })
    .unwrap();
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(store)
        .start()
        .unwrap();
    let local = || "127.0.0.1:0".parse().unwrap();
    let server = Server::builder(&runtime)
        .listen(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .listen(Protocol::Smtps, local())
        .tls(TlsSettings::self_signed(&["localhost"]).unwrap())
        .binding(Arc::new(JmapBinding::new(JmapConfig::default())))
        .checks(|_| Checks::new().with(Slot::Tenant, Box::new(TenantFromCredential)))
        .start()
        .unwrap();
    (runtime, server)
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
}

/// A response read off an HTTP/1.1 connection.
#[derive(Debug)]
struct Response {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Response {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// That the response tells the client neither to wait and send again
    /// nor that the server is unavailable for now.
    fn says_not_to_send_again(&self) {
        assert_ne!(self.status, 503, "{self:?}");
        for name in ["retry-after", "zr-retry-after-ms"] {
            assert_eq!(self.header(name), None, "{name} in {self:?}");
        }
    }
}

/// Sends `body` to `target` with `token` as its bearer token on a fresh
/// connection, and reads the response, which has a `content-length` body.
fn post(addr: SocketAddr, token: &str, target: &str, body: &[u8]) -> Response {
    let mut stream = connect(addr);
    let head = format!(
        "POST {target} HTTP/1.1\r\nhost: test\r\nauthorization: Bearer {token}\r\n\
         content-type: application/octet-stream\r\ncontent-length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let status = line.split(' ').nth(1).unwrap_or_else(|| panic!("{line:?}"));
    let status = status.parse().unwrap();
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        let (name, value) = line.split_once(':').unwrap();
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    let length = headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, v)| v.parse().unwrap());
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    Response {
        status,
        headers,
        body,
    }
}

#[test]
fn the_plain_http_binding_answers_an_upload_past_the_tenants_limit_413_with_no_retry_hint() {
    let (runtime, server) = start();
    let web = server.addr(Protocol::Http).unwrap();
    let kept = post(web, "over-http", "/blobs", FIRST);
    assert_eq!(kept.status, 201, "{kept:?}");

    let refused = post(web, "over-http", "/blobs", SECOND);
    assert_eq!(refused.status, 413, "{refused:?}");
    assert!(refused.text().contains(TOLD), "{refused:?}");
    refused.says_not_to_send_again();

    // Another tenant still has all it may add.
    let other = post(web, "someone-else", "/blobs", SECOND);
    assert_eq!(other.status, 201, "{other:?}");
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn a_jmap_upload_past_the_tenants_limit_is_answered_413_with_no_retry_hint() {
    let (runtime, server) = start();
    let web = server.addr(Protocol::Http).unwrap();
    let upload = format!("{UPLOAD_PATH}A1/");
    let kept = post(web, "over-jmap", &upload, FIRST);
    assert_eq!(kept.status, 201, "{kept:?}");
    let json: serde_json::Value = serde_json::from_slice(&kept.body).unwrap();
    assert_eq!(json["size"], 40, "{json}");

    let refused = post(web, "over-jmap", &upload, SECOND);
    assert_eq!(refused.status, 413, "{refused:?}");
    assert!(refused.text().contains(TOLD), "{refused:?}");
    refused.says_not_to_send_again();
    server.shutdown();
    runtime.shutdown();
}

#[test]
fn the_native_protocol_refuses_a_blob_past_the_tenants_limit_as_too_large_with_no_retry_hint() {
    let (runtime, server) = start();
    let mut client = Client::connect(server.addr(Protocol::Native).unwrap()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    client.set_credential("over-native".to_string());
    match client.store_blob(FIRST).unwrap() {
        Reply::BlobStored { blob } => assert_eq!(blob.len, 40),
        other => panic!("the first blob was answered {other:?}"),
    }
    match client.store_blob(SECOND).unwrap() {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::TooLarge, "{refusal:?}");
            assert_eq!(refusal.retry_after_ms, 0, "{refusal:?}");
            assert!(refusal.detail.contains(TOLD), "{refusal:?}");
        }
        other => panic!("the second blob was answered {other:?}"),
    }
    drop(client);
    server.shutdown();
    runtime.shutdown();
}

/// AUTH PLAIN for the user `smith@client.test` with the password `token-1`,
/// which the check takes for the tenant.
const AUTH_PLAIN: &str = "AUTH PLAIN AHNtaXRoQGNsaWVudC50ZXN0AHRva2VuLTE=\r\n";

/// Reads SMTP reply lines until one without a continuation.
fn smtp_reply(reader: &mut impl BufRead) -> (u16, String) {
    let mut all = String::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.len() >= 4, "short reply {line:?}");
        all.push_str(&line);
        if line.as_bytes()[3] == b' ' {
            return (line[..3].parse().unwrap(), all);
        }
    }
}

#[test]
fn smtp_answers_a_mail_past_the_tenants_limit_with_a_permanent_552() {
    let (runtime, server) = start();
    // The tenant of the password adds all it may over HTTP.
    let web = server.addr(Protocol::Http).unwrap();
    let all = [b'c'; LIMIT as usize];
    let kept = post(web, "token-1", "/blobs", &all);
    assert_eq!(kept.status, 201, "{kept:?}");

    let config = zr_transport::insecure_client_config(&[b"smtp"]);
    let conn = ClientConnection::new(config, ServerName::try_from("localhost").unwrap()).unwrap();
    let smtps = connect(server.addr(Protocol::Smtps).unwrap());
    let mut tls = BufReader::new(StreamOwned::new(conn, smtps));
    assert_eq!(smtp_reply(&mut tls).0, 220);
    for (line, code) in [
        ("EHLO client.test\r\n", 250),
        (AUTH_PLAIN, 235),
        ("MAIL FROM:<smith@client.test>\r\n", 250),
        ("RCPT TO:<b@server.test>\r\n", 250),
        ("DATA\r\n", 354),
    ] {
        tls.get_mut().write_all(line.as_bytes()).unwrap();
        let (got, text) = smtp_reply(&mut tls);
        assert_eq!(got, code, "{line:?} got {text:?}");
    }
    tls.get_mut()
        .write_all(b"Subject: hi\r\n\r\nhello\r\n.\r\n")
        .unwrap();
    // A 5yz: the client is not to send the mail again, as it would for a
    // 4yz.
    let (code, text) = smtp_reply(&mut tls);
    assert_eq!(code, 552, "{text}");
    assert!(text.starts_with("552 5.3.4 "), "{text}");
    assert!(text.contains(TOLD), "{text}");
    tls.get_mut().write_all(b"QUIT\r\n").unwrap();
    assert_eq!(smtp_reply(&mut tls).0, 221);
    drop(tls);
    server.shutdown();
    runtime.shutdown();
}
