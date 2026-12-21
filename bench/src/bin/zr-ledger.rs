//! A server running the sample ledger, to try clients against.
//!
//! ```text
//! zr-ledger [--http 127.0.0.1:8080] [--https 127.0.0.1:8443]
//!           [--h3 127.0.0.1:8443] [--native 127.0.0.1:7070] [--mqtt 127.0.0.1:1883]
//!           [--smtp 127.0.0.1:2525] [--smtps 127.0.0.1:4465] [--metrics 127.0.0.1:9090]
//!           [--partitions 4] [--edges 2] [--dir PATH] [--seconds N]
//!           [--log stderr] [--log-file PATH] [--log-format text|json]
//!           [--ws-echo /echo] [--mail-accept 127.0.0.1:2526] [--mail-http 127.0.0.1:8081]
//!           [--cluster-id ID] [--node-id N|--id N] [--peers A0,A1,... | --peer ADDR]
//!           [--wait-for-peers on|off] [--routing-seed HEX32] [--sync full|os]
//!           [--quick on|off] [--new-group on|off] [--max-connections N]
//!           [--admin ADDR] [--admin-token-file PATH | --admin-token STR]
//! ```
//!
//! Each listener is opened only when its option is given; with none, HTTP
//! and the native protocol are opened on their default addresses. HTTPS,
//! HTTP/3, SMTP (STARTTLS) and SMTPS use a self-signed certificate for
//! `localhost`; HTTP/3 listens on UDP, so it can share a port number with
//! HTTPS. Every HTTP listener also mounts JMAP (`/.well-known/jmap`,
//! `/jmap/api`) over the same ledger state with `Balance/deposit`,
//! `Balance/withdraw`, `Balance/touch`, `Balance/get`, and `Balance/total`.
//! `--metrics` opens one more HTTP listener, the only one that also serves
//! the counters, at `/metrics`. `--admin` opens an HTTP admin listener at
//! `/admin/...`. Without `--dir` everything is kept in memory.
//! Passing any of `--cluster-id`, `--node-id`/`--id`, `--peers`, or `--peer`
//! starts the node as part of a replicated group.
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

#![forbid(unsafe_code)]

use std::io::{self, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use serde_json::{Value, json};
use zero_rs_bench::{Args, ROUTING_SEED};
use zr_blob::MemBlobStore;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, Publish, QueryCtx,
    Refusal, RefusalCode, RoutingSeed, SnapshotCtx, Timer, TimerPlan,
};
use zr_gateway::{Check, CheckCtx, Checks, ConnInfo, Message, Reply, Slot, Verdict};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step, WsAction, WsSession};
use zr_io::{StdDir, StdOptions, SyncMode};
use zr_jmap::{JmapBinding, JmapConfig, MethodKind};
use zr_runtime::{
    AddressUse, DirStorage, GossipConfig, GroupConfig, LinkConfig, LogEventSink, LogFormat, Member,
    MemberAddress, PeerLinks, ReplicaConfig, Runtime, TcpLinks,
};
use zr_server::{AdminToken, Protocol, Server, TlsSettings};
use zr_testkit::{Inbox, Ledger, ledger};

const DEFAULT_CLUSTER_ID: u64 = 0x7a72_6265_6e63_6801;
const MS: u64 = 1_000_000;
const PEER_POLL: Duration = Duration::from_millis(20);
const PEER_CONNECT: Duration = Duration::from_secs(1);

/// Wrapper around [`Ledger`] adding JMAP `Balance/*` commands and queries over
/// the exact same `Fact` and `State` representations so plain HTTP, native, and
/// JMAP callers share state and stay wire-compatible with `zr_testkit::Ledger`.
#[derive(Clone, Copy, Debug, Default)]
struct LedgerApp(Ledger);

#[derive(Clone, Debug, PartialEq, Eq)]
enum LedgerAppCommand {
    Plain(ledger::Command),
    Jmap(ledger::Command),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LedgerAppQuery {
    Plain(ledger::Query),
    JmapBalance,
    JmapTotal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LedgerAppReply {
    Plain(ledger::Balance),
    Jmap(ledger::Balance),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LedgerAppAnswer {
    Plain(ledger::Answer),
    JmapBalance(u64),
    JmapTotal(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum LedgerAppRejection {
    Plain(ledger::Rejection),
    Jmap(ledger::Rejection),
}

fn parse_jmap_amount(payload: &[u8]) -> Result<u64, CodecError> {
    let value: Value =
        serde_json::from_slice(payload).map_err(|_| CodecError::new("expected a JSON object"))?;
    value
        .as_object()
        .and_then(|obj| obj.get("amount"))
        .and_then(Value::as_u64)
        .ok_or_else(|| CodecError::new("expected an object with a non-negative integer amount"))
}

impl App for LedgerApp {
    type Command = LedgerAppCommand;
    type Query = LedgerAppQuery;
    type Fact = ledger::Fact;
    type Reply = LedgerAppReply;
    type Answer = LedgerAppAnswer;
    type Rejection = LedgerAppRejection;
    type State = ledger::State;

    fn init(&self, partition: PartitionId) -> Self::State {
        self.0.init(partition)
    }

    fn decide(
        &self,
        state: &Self::State,
        command: &Self::Command,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<Self::Fact>,
    ) -> Result<Self::Reply, Self::Rejection> {
        match command {
            LedgerAppCommand::Plain(cmd) => self
                .0
                .decide(state, cmd, ctx, facts)
                .map(LedgerAppReply::Plain)
                .map_err(LedgerAppRejection::Plain),
            LedgerAppCommand::Jmap(cmd) => self
                .0
                .decide(state, cmd, ctx, facts)
                .map(LedgerAppReply::Jmap)
                .map_err(LedgerAppRejection::Jmap),
        }
    }

    fn apply(&self, state: &mut Self::State, fact: &Self::Fact, ctx: &mut ApplyCtx<'_>) {
        self.0.apply(state, fact, ctx);
    }

    fn apply_timers(&self, fact: &Self::Fact, key: &[u8], timers: &mut TimerPlan) {
        self.0.apply_timers(fact, key, timers);
    }

    fn query(&self, state: &Self::State, query: &Self::Query, ctx: &QueryCtx<'_>) -> Self::Answer {
        match query {
            LedgerAppQuery::Plain(q) => LedgerAppAnswer::Plain(self.0.query(state, q, ctx)),
            LedgerAppQuery::JmapBalance => LedgerAppAnswer::JmapBalance(state.balance(ctx.key)),
            LedgerAppQuery::JmapTotal => LedgerAppAnswer::JmapTotal(state.total()),
        }
    }

    fn publish(&self, key: &[u8], fact: &Self::Fact, out: &mut Publish<'_>) {
        self.0.publish(key, fact, out);
    }

    fn on_timer(&self, state: &Self::State, timer: &Timer) -> Option<Self::Command> {
        self.0.on_timer(state, timer).map(LedgerAppCommand::Plain)
    }

    fn encode_fact(&self, fact: &Self::Fact, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        self.0.encode_fact(fact, ctx, out);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Fact>, CodecError> {
        self.0.decode_fact(bytes, ctx)
    }

    fn encode_reply(&self, reply: &Self::Reply, ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match reply {
            LedgerAppReply::Plain(balance) => self.0.encode_reply(balance, ctx, out),
            LedgerAppReply::Jmap(balance) => {
                out.extend_from_slice(format!("{{\"balance\":{}}}", balance.0).as_bytes());
            }
        }
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Self::Reply>, CodecError> {
        if bytes.starts_with(b"{") {
            let value: Value =
                serde_json::from_slice(bytes).map_err(|_| CodecError::new("invalid JSON reply"))?;
            let balance = value
                .as_object()
                .and_then(|obj| obj.get("balance"))
                .and_then(Value::as_u64)
                .ok_or_else(|| CodecError::new("expected JSON reply with balance"))?;
            return Ok(DecodeOutcome::Value(LedgerAppReply::Jmap(ledger::Balance(
                balance,
            ))));
        }
        match self.0.decode_reply(bytes, ctx)? {
            DecodeOutcome::Value(balance) => {
                Ok(DecodeOutcome::Value(LedgerAppReply::Plain(balance)))
            }
            DecodeOutcome::Erased { by } => Ok(DecodeOutcome::Erased { by }),
            _ => Err(CodecError::new("unsupported decode outcome")),
        }
    }

    fn snapshot(&self, state: &Self::State, ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        self.0.snapshot(state, ctx, out)
    }

    fn restore(&self, bytes: &[u8], ctx: SnapshotCtx) -> Result<Self::State, CodecError> {
        self.0.restore(bytes, ctx)
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Self::Command, CodecError> {
        match name {
            "Balance/deposit" => Ok(LedgerAppCommand::Jmap(ledger::Command::Deposit(
                parse_jmap_amount(payload)?,
            ))),
            "Balance/withdraw" => Ok(LedgerAppCommand::Jmap(ledger::Command::Withdraw(
                parse_jmap_amount(payload)?,
            ))),
            "Balance/touch" => {
                if !payload.is_empty() {
                    let value: Value = serde_json::from_slice(payload)
                        .map_err(|_| CodecError::new("expected a JSON object"))?;
                    if !value.is_object() {
                        return Err(CodecError::new("expected a JSON object"));
                    }
                }
                Ok(LedgerAppCommand::Jmap(ledger::Command::Touch))
            }
            other if other.contains('/') => Err(CodecError::unsupported()),
            other => self
                .0
                .decode_command(other, payload)
                .map(LedgerAppCommand::Plain),
        }
    }

    fn decode_query(&self, name: &str, payload: &[u8]) -> Result<Self::Query, CodecError> {
        match name {
            "Balance/get" => Ok(LedgerAppQuery::JmapBalance),
            "Balance/total" => Ok(LedgerAppQuery::JmapTotal),
            other => self
                .0
                .decode_query(other, payload)
                .map(LedgerAppQuery::Plain),
        }
    }

    fn encode_answer(&self, answer: &Self::Answer, out: &mut Vec<u8>) {
        match answer {
            LedgerAppAnswer::Plain(ans) => self.0.encode_answer(ans, out),
            LedgerAppAnswer::JmapBalance(balance) => {
                out.extend_from_slice(format!("{{\"balance\":{balance}}}").as_bytes());
            }
            LedgerAppAnswer::JmapTotal(total) => {
                out.extend_from_slice(format!("{{\"total\":{total}}}").as_bytes());
            }
        }
    }

    fn encode_rejection(&self, rejection: &Self::Rejection, out: &mut Vec<u8>) {
        match rejection {
            LedgerAppRejection::Plain(rej) => self.0.encode_rejection(rej, out),
            LedgerAppRejection::Jmap(ledger::Rejection::Insufficient { balance, wanted }) => {
                out.extend_from_slice(
                    format!("{{\"type\":\"overdrawn\",\"balance\":{balance},\"wanted\":{wanted}}}")
                        .as_bytes(),
                );
            }
            LedgerAppRejection::Jmap(ledger::Rejection::Refused(why)) => {
                let text = json!({
                    "type": "refused",
                    "description": why,
                })
                .to_string();
                out.extend_from_slice(text.as_bytes());
            }
        }
    }
}

fn addr(text: &str) -> SocketAddr {
    text.to_socket_addrs()
        .ok()
        .and_then(|mut found| found.next())
        .unwrap_or_else(|| panic!("{text}: not an address"))
}

fn parse_peers(text: &str) -> Vec<SocketAddr> {
    text.split(',').map(|one| addr(one.trim())).collect()
}

fn parse_sync(args: &Args) -> SyncMode {
    match args.get("sync") {
        None | Some("full") => SyncMode::Full,
        Some("os") => SyncMode::Os,
        Some(other) => panic!("--sync {other}: expected 'full' or 'os'"),
    }
}

fn parse_routing_seed(args: &Args) -> RoutingSeed {
    let Some(raw) = args.get("routing-seed") else {
        return ROUTING_SEED;
    };
    let trimmed = raw.trim();
    assert!(
        trimmed.len() == 32 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()),
        "--routing-seed must be 32 hex digits"
    );
    let mut bytes = [0u8; 16];
    for (i, slot) in bytes.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&trimmed[2 * i..2 * i + 2], 16)
            .unwrap_or_else(|_| panic!("--routing-seed {raw}: invalid hex"));
    }
    let seed = RoutingSeed::from_bytes(bytes);
    assert!(!seed.is_none(), "--routing-seed must not be all zeros");
    seed
}

fn quick_replica(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
}

fn fast_gossip() -> GossipConfig {
    GossipConfig {
        table_interval_ns: 40 * MS,
        hint_flush_interval_ns: 200 * MS,
        ..GossipConfig::default()
    }
}

fn bind_peer_listener(at: SocketAddr) -> TcpListener {
    if at.port() == 0 {
        return TcpListener::bind(at)
            .unwrap_or_else(|e| panic!("failed to bind peer listener at {at}: {e}"));
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match TcpListener::bind(at) {
            Ok(listener) => return listener,
            Err(e) if e.kind() == io::ErrorKind::AddrInUse && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => panic!("failed to bind peer listener at {at}: {e}"),
        }
    }
}

fn wait_for_peers(me: u16, peers: &[SocketAddr]) {
    let me_idx = usize::from(me);
    let mut missing: Vec<usize> = (0..peers.len()).filter(|&i| i != me_idx).collect();
    while !missing.is_empty() {
        missing.retain(|&i| TcpStream::connect_timeout(&peers[i], PEER_CONNECT).is_err());
        if !missing.is_empty() {
            std::thread::sleep(PEER_POLL);
        }
    }
}

fn read_admin_token(args: &Args) -> Option<AdminToken> {
    match (args.get("admin-token-file"), args.get("admin-token")) {
        (Some(_), Some(_)) => panic!("pass at most one of --admin-token-file and --admin-token"),
        (Some(path), None) => {
            let raw = std::fs::read_to_string(path)
                .unwrap_or_else(|e| panic!("--admin-token-file {path}: {e}"));
            let trimmed = raw.trim_end_matches(['\r', '\n']);
            Some(
                AdminToken::new(trimmed)
                    .unwrap_or_else(|e| panic!("--admin-token-file {path}: {e}")),
            )
        }
        (None, Some(tok)) => {
            Some(AdminToken::new(tok).unwrap_or_else(|e| panic!("--admin-token: {e}")))
        }
        (None, None) => None,
    }
}

fn jmap_binding() -> Arc<JmapBinding> {
    let mut config = JmapConfig::default();
    config
        .methods
        .insert("Balance/total".to_string(), MethodKind::Query);
    Arc::new(JmapBinding::new(config))
}

fn is_group_mode(args: &Args) -> bool {
    args.get("cluster-id").is_some()
        || args.get("node-id").is_some()
        || args.get("id").is_some()
        || args.get("peers").is_some()
        || args.get("peer").is_some()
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
    let _ = io::stdout().flush();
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
    let group_mode = is_group_mode(&args);
    let mut builder = Runtime::builder(LedgerApp(Ledger)).partitions(args.num("partitions", 4));
    if !group_mode {
        builder = builder.blobs(MemBlobStore::new());
    }
    let builder = match log_sink {
        Some(sink) => builder.event_sink(sink),
        None => builder,
    };
    let builder = match args.get("dir") {
        Some(dir) if group_mode || args.get("sync").is_some() => {
            let std_dir = StdDir::open(
                dir,
                StdOptions {
                    sync: parse_sync(&args),
                    ..StdOptions::default()
                },
            )
            .unwrap_or_else(|e| panic!("--dir {dir}: {e}"));
            builder.storage(DirStorage::new(std_dir))
        }
        Some(dir) => builder.dir(dir),
        None => builder.memory(),
    };
    let peer_addr = if group_mode {
        assert!(
            args.get("node-id").is_none() || args.get("id").is_none(),
            "pass at most one of --node-id and --id"
        );
        let me: u16 = if args.get("node-id").is_some() {
            args.num("node-id", 0)
        } else if args.get("id").is_some() {
            args.num("id", 0)
        } else {
            panic!("group mode requires --node-id (or --id)");
        };
        let cluster_id: u64 = args.num("cluster-id", DEFAULT_CLUSTER_ID);
        assert!(cluster_id != 0, "--cluster-id must be non-zero");
        let routing_seed = parse_routing_seed(&args);
        let quick = args.switch("quick", false);
        let gossip = if quick {
            fast_gossip()
        } else {
            GossipConfig::default()
        };
        assert!(
            args.get("peers").is_none() || args.get("peer").is_none(),
            "pass at most one of --peers and --peer"
        );
        let link_cfg = LinkConfig {
            cluster_id,
            ..LinkConfig::default()
        };
        let (mut cfg, links, bound): (GroupConfig, Arc<dyn PeerLinks>, SocketAddr) =
            if let Some(text) = args.get("peers") {
                let mut peers = parse_peers(text);
                assert!(
                    me != u16::MAX && usize::from(me) < peers.len(),
                    "--node-id {me}: --peers lists {} nodes",
                    peers.len()
                );
                let listener = bind_peer_listener(peers[usize::from(me)]);
                let bound = listener.local_addr().expect("peer local addr");
                peers[usize::from(me)] = bound;
                let tcp = Arc::new(
                    TcpLinks::new(me, listener, peers.clone(), link_cfg)
                        .unwrap_or_else(|e| panic!("node {me}: TcpLinks::new failed: {e}")),
                );
                if args.switch("wait-for-peers", false) {
                    wait_for_peers(me, &peers);
                }
                let admins = args.get("admins").map(parse_peers);
                if let Some(ref a) = admins {
                    assert_eq!(a.len(), peers.len(), "--admins count must match --peers");
                }
                let clients = args.get("clients").map(parse_peers);
                if let Some(ref c) = clients {
                    assert_eq!(c.len(), peers.len(), "--clients count must match --peers");
                }
                let formation = peers
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        let mut addresses = vec![MemberAddress {
                            use_kind: AddressUse::Peer,
                            address: p.to_string(),
                        }];
                        if let Some(ref c) = clients {
                            addresses.push(MemberAddress {
                                use_kind: AddressUse::Client,
                                address: c[i].to_string(),
                            });
                        }
                        if let Some(ref a) = admins {
                            addresses.push(MemberAddress {
                                use_kind: AddressUse::Admin,
                                address: a[i].to_string(),
                            });
                        }
                        Member {
                            node: i as u16,
                            stint: 0,
                            addresses,
                        }
                    })
                    .collect();
                let mut group = GroupConfig::new(cluster_id, me, peers.len() as u16, routing_seed)
                    .with_formation_members(formation)
                    .with_peer_address(bound.to_string())
                    .with_gossip_config(gossip);
                group.new_group = args.switch("new-group", true);
                (group, tcp, bound)
            } else if let Some(text) = args.get("peer") {
                let listener = bind_peer_listener(addr(text));
                let bound = listener.local_addr().expect("peer local addr");
                let tcp = Arc::new(
                    TcpLinks::listen(me, listener, link_cfg)
                        .unwrap_or_else(|e| panic!("node {me}: TcpLinks::listen failed: {e}")),
                );
                let group = GroupConfig::node(cluster_id, me, routing_seed)
                    .with_peer_address(bound.to_string())
                    .with_gossip_config(gossip);
                (group, tcp, bound)
            } else {
                panic!("group mode requires --peers or --peer");
            };
        if quick {
            cfg.tune = quick_replica;
        }
        (builder.group(cfg, links), Some(bound))
    } else {
        (builder, None)
    };
    let (builder, peer_addr) = peer_addr;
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
    if listeners.is_empty() && !group_mode && args.get("admin").is_none() {
        listeners.push((Protocol::Http, addr("127.0.0.1:8080")));
        listeners.push((Protocol::Native, addr("127.0.0.1:7070")));
    }
    let edges: usize = args.num("edges", 2);
    let max_connections = args
        .get("max-connections")
        .map(|_| args.num::<usize>("max-connections", 0));
    let mut builder = Server::builder(&runtime).configure(|c| {
        c.edges = edges;
        if let Some(max) = max_connections {
            c.max_connections = max;
        }
    });
    if listeners
        .iter()
        .any(|(p, _)| p.needs_tls() || *p == Protocol::Smtp)
    {
        builder = builder.tls(TlsSettings::self_signed(&["localhost"]).expect("a certificate"));
    }
    for (protocol, at) in &listeners {
        builder = builder.listen(*protocol, *at);
    }
    if group_mode
        && let Some(native_idx) = listeners.iter().position(|(p, _)| *p == Protocol::Native)
    {
        builder = builder.tell_routing(native_idx);
    }
    builder = builder.binding(jmap_binding());
    if let Some(path) = args.get("ws-echo") {
        builder = builder.binding(Arc::new(EchoBinding {
            path: Bytes::copy_from_slice(path.as_bytes()),
        }));
    }
    if let Some(text) = args.get("metrics") {
        builder = builder.listen_with_metrics(Protocol::Http, addr(text));
    }
    let admin_token = read_admin_token(&args);
    if let Some(text) = args.get("admin") {
        builder = builder.listen_with_admin(Protocol::Http, addr(text));
        if let Some(token) = admin_token {
            builder = builder.admin_token(token);
        }
    } else if admin_token.is_some() {
        panic!("--admin-token / --admin-token-file requires --admin");
    }
    let server = builder.start().expect("the server did not start");
    if let Some(admin) = runtime.admin() {
        let native_addr = server.addr(Protocol::Native);
        let admin_addr = server
            .config()
            .admin_listeners
            .first()
            .and_then(|&i| server.addrs().get(i))
            .map(|(_, at)| *at);
        admin.set_listener_addresses(
            native_addr.map(|a| a.to_string()),
            admin_addr.map(|a| a.to_string()),
        );
    }
    if let Some(peer_at) = peer_addr {
        println!("Peer on {peer_at}");
    }
    let counters = &server.config().metrics_listeners;
    let admins = &server.config().admin_listeners;
    for (i, (protocol, at)) in server.addrs().iter().enumerate() {
        match (counters.contains(&i), admins.contains(&i)) {
            (true, true) => println!("{protocol:?} on {at}, with /metrics, with /admin"),
            (true, false) => println!("{protocol:?} on {at}, with /metrics"),
            (false, true) => println!("{protocol:?} on {at}, with /admin"),
            (false, false) => println!("{protocol:?} on {at}"),
        }
    }
    let _ = io::stdout().flush();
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
