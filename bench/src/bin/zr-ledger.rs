//! A server running the sample ledger, to try clients against.
//!
//! ```text
//! zr-ledger [--http 127.0.0.1:8080] [--https 127.0.0.1:8443]
//!           [--h3 127.0.0.1:8443] [--native 127.0.0.1:7070] [--mqtt 127.0.0.1:1883]
//!           [--smtp 127.0.0.1:2525] [--smtps 127.0.0.1:4465] [--metrics 127.0.0.1:9090]
//!           [--partitions 4] [--edges 2] [--dir PATH] [--seconds N]
//!           [--log stderr] [--log-file PATH] [--log-format text|json]
//!           [--ws-echo /echo] [--mail-accept 127.0.0.1:2526] [--mail-http 127.0.0.1:8081]
//! ```
//!
//! Each listener is opened only when its option is given; with none, HTTP
//! and the native protocol are opened on their default addresses. HTTPS,
//! HTTP/3 and SMTPS use a self-signed certificate for `localhost`; HTTP/3
//! listens on UDP, so it can share a port number with HTTPS. `--metrics`
//! opens one more HTTP listener, the only one that also serves the
//! counters, at `/metrics`. Without `--dir` everything is kept in memory.
//! It runs until it is killed, or for `--seconds`.
//!
//! Two more modes exist for the conformance scripts to run against, and
//! each is off unless its option is given:
//!
//! - `--ws-echo PATH` mounts a WebSocket endpoint at `PATH` on every HTTP
//!   listener. It sends each message the client sends back as one message
//!   of the same kind with the same bytes, and gives the gateway nothing.
//!   It answers a request for a WebSocket at that path only; any other
//!   request there is served as it is without the option.
//! - `--mail-accept ADDR` opens an SMTP listener, with STARTTLS, on a
//!   second runtime of this process whose application is the testkit's
//!   inbox: a mail to a mailbox is stored and counted, and one to a
//!   mailbox whose name starts with `nobody` is refused. The listener's
//!   AUTH accepts one credential, the password `token-1`, and refuses any
//!   other. `--mail-http ADDR` adds an HTTP listener to that runtime, where
//!   `GET /q/count?key=<mailbox>` says how many mails a mailbox holds and
//!   `GET /blobs/<sha256 of the content in hex>-<length>` gives a mail's
//!   content as it was stored. The ledger's own listeners are untouched.
//!
//! ```text
//! curl -d 5 'http://127.0.0.1:8080/c/deposit?key=alice'
//! curl 'http://127.0.0.1:8080/q/balance?key=alice'
//! curl -N 'http://127.0.0.1:8080/sub?key=alice'
//! curl -k --http3-only 'https://localhost:8443/q/balance?key=alice'
//! zr-ctl --addr 127.0.0.1:9090 stats
//! ```

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use zero_rs_bench::Args;
use zr_blob::MemBlobStore;
use zr_core::{Refusal, RefusalCode};
use zr_gateway::{Check, CheckCtx, Checks, ConnInfo, Message, Reply, Slot, Verdict};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step, WsAction, WsSession};
use zr_runtime::{LogEventSink, LogFormat, Runtime};
use zr_server::{Protocol, Server, TlsSettings};
use zr_testkit::{Inbox, Ledger};

fn addr(text: &str) -> SocketAddr {
    text.parse()
        .unwrap_or_else(|_| panic!("{text}: not an address"))
}

/// The path of the echo endpoint's WebSocket. It answers a request to open a
/// WebSocket there, and no other request.
struct EchoBinding {
    path: Bytes,
}

impl HttpBinding for EchoBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        head.wants_websocket() && head.path == self.path
    }

    fn start(&self, _request: HttpRequest, _conn: &ConnInfo) -> Step {
        Step::WebSocket {
            session: Box::new(EchoSession),
        }
    }

    fn resume(&self, _state: State, _reply: Reply) -> Step {
        // Nothing is ever submitted, so nothing is ever replied to.
        Step::Respond(HttpResponse::new(500))
    }
}

/// Sends each complete message back as it came: the carrier has put the
/// fragments of a message together, and answers pings and the Close itself.
/// It names the subprotocol `echo`, which the handshake confirms only if the
/// client offered it.
struct EchoSession;

impl WsSession for EchoSession {
    fn subprotocol(&self) -> Option<&str> {
        Some("echo")
    }

    fn on_message(&mut self, data: Bytes, binary: bool, out: &mut Vec<WsAction>) {
        out.push(WsAction::Send { data, binary });
    }

    fn on_outbound(&mut self, _outbound: zr_gateway::Outbound, _out: &mut Vec<WsAction>) {}
}

/// The one credential the mail mode knows: the password of AUTH, or the
/// bearer token. AUTH with any other is refused, and so is any message that
/// carries another; a session with no credential is let through, as a
/// gateway with no check lets it. It is a fixed test value in the source:
/// the mail mode takes mail from anyone who can reach its address, so bind
/// it to a loopback address and use it for tests only.
const MAIL_CREDENTIAL: &[u8] = b"token-1";

struct KnownCredential;

impl Check for KnownCredential {
    fn name(&self) -> &'static str {
        "known-credential"
    }

    fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        let known = message.credential[..] == *MAIL_CREDENTIAL;
        let asked = message.name[..] == *b"smtp.auth";
        if known || (message.credential.is_empty() && !asked) {
            Verdict::Pass
        } else {
            Verdict::Refuse(Refusal::new(
                RefusalCode::Unauthorized,
                "the credential is not known",
            ))
        }
    }
}

/// The runtime and server of the mail mode: an inbox that takes mail over
/// SMTP, on a runtime of its own so that the ledger's listeners are as they
/// would be without it.
fn start_mail(args: &Args, smtp: SocketAddr) -> (Runtime<Inbox>, Server) {
    let runtime = Runtime::builder(Inbox)
        .partitions(args.num("partitions", 4))
        .blobs(MemBlobStore::new())
        .memory()
        .start()
        .expect("the mail runtime did not start");
    let mut builder = Server::builder(&runtime)
        .configure(|c| c.edges = args.num("edges", 2))
        .tls(TlsSettings::self_signed(&["localhost"]).expect("a certificate"))
        .checks(|_| Checks::new().with(Slot::Authenticate, Box::new(KnownCredential)))
        .listen(Protocol::Smtp, smtp);
    if let Some(text) = args.get("mail-http") {
        builder = builder.listen(Protocol::Http, addr(text));
    }
    let server = builder.start().expect("the mail server did not start");
    for (protocol, at) in server.addrs() {
        match protocol {
            Protocol::Smtp => println!("{protocol:?} on {at}, accepting mail"),
            _ => println!("{protocol:?} on {at}, the mail's counts and content"),
        }
    }
    (runtime, server)
}

fn log_format(args: &Args) -> LogFormat {
    match args.get("log-format") {
        None | Some("text") => LogFormat::Text,
        Some("json") => LogFormat::Json,
        Some(other) => panic!("--log-format {other}: expected 'text' or 'json'"),
    }
}

fn build_log_sink(args: &Args) -> Option<LogEventSink> {
    let format = log_format(args);
    match (args.get("log"), args.get("log-file")) {
        (Some(_), Some(_)) => panic!("pass at most one of --log and --log-file"),
        (Some("stderr"), None) => Some(LogEventSink::stderr(format)),
        (Some(other), None) => panic!("--log {other}: expected 'stderr'"),
        (None, Some(path)) => Some(
            LogEventSink::append_file(path, format)
                .unwrap_or_else(|e| panic!("--log-file {path}: {e}")),
        ),
        (None, None) => None,
    }
}

fn main() {
    let args = Args::parse();
    let log_sink = build_log_sink(&args);
    let builder = Runtime::builder(Ledger)
        .partitions(args.num("partitions", 4))
        .blobs(MemBlobStore::new());
    let builder = match log_sink {
        Some(sink) => builder.event_sink(sink),
        None => builder,
    };
    let builder = match args.get("dir") {
        Some(dir) => builder.dir(dir),
        None => builder.memory(),
    };
    let runtime = builder.start().expect("the runtime did not start");

    let mut listeners = Vec::new();
    for (option, protocol) in [
        ("http", Protocol::Http),
        ("https", Protocol::Https),
        ("h3", Protocol::Http3),
        ("native", Protocol::Native),
        ("mqtt", Protocol::Mqtt),
        ("smtp", Protocol::Smtp),
        ("smtps", Protocol::Smtps),
    ] {
        if let Some(text) = args.get(option) {
            listeners.push((protocol, addr(text)));
        }
    }
    if listeners.is_empty() {
        listeners.push((Protocol::Http, addr("127.0.0.1:8080")));
        listeners.push((Protocol::Native, addr("127.0.0.1:7070")));
    }
    let mut builder = Server::builder(&runtime).configure(|c| c.edges = args.num("edges", 2));
    if listeners.iter().any(|(p, _)| p.needs_tls()) {
        builder = builder.tls(TlsSettings::self_signed(&["localhost"]).expect("a certificate"));
    }
    for (protocol, at) in &listeners {
        builder = builder.listen(*protocol, *at);
    }
    if let Some(path) = args.get("ws-echo") {
        builder = builder.binding(Arc::new(EchoBinding {
            path: Bytes::copy_from_slice(path.as_bytes()),
        }));
    }
    if let Some(text) = args.get("metrics") {
        builder = builder.listen_with_metrics(Protocol::Http, addr(text));
    }
    let server = builder.start().expect("the server did not start");
    let counters = &server.config().metrics_listeners;
    for (i, (protocol, at)) in server.addrs().iter().enumerate() {
        if counters.contains(&i) {
            println!("{protocol:?} on {at}, with /metrics");
        } else {
            println!("{protocol:?} on {at}");
        }
    }
    if args.get("mail-http").is_some() && args.get("mail-accept").is_none() {
        eprintln!("zr-ledger: --mail-http does nothing without --mail-accept");
    }
    let mail = args
        .get("mail-accept")
        .map(|text| start_mail(&args, addr(text)));
    match args.get("seconds") {
        Some(_) => std::thread::sleep(Duration::from_secs_f64(args.num("seconds", 0.0))),
        None => loop {
            std::thread::park();
        },
    }
    if let Some((mail_runtime, mail_server)) = mail {
        mail_server.shutdown();
        mail_runtime.shutdown();
    }
    server.shutdown();
    runtime.shutdown();
}
