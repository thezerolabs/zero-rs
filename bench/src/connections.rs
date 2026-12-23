//! What one held connection costs a server: connections of the native
//! protocol are opened against a server in a process of its own and held
//! there, and the server's resident memory is read with none of them, with
//! all of them fresh, and after each has carried one large request and its
//! answer.
//!
//! `zr-bench connections` is one of two processes, by its options
//! (DX14001):
//!
//! - With `--listen` it is the server: a runtime with one partition in
//!   memory behind a server that takes the native protocol over plain TCP
//!   at every address of the list. Its application is [`Echo`], which keeps
//!   nothing and answers the query `echo` with the payload it was sent, so
//!   that a request and its answer are of the size the holder chooses and
//!   leave nothing behind but what the connection keeps (DX14002).
//! - With `--to` it is the holder: it opens `--count` connections to the
//!   addresses of the list in turn, has one small request answered on each,
//!   and holds them. With `--exchange BYTES` every connection then carries
//!   one request of that size and its answer of the same size. Given the
//!   server's process number as `--server-pid`, the holder reads what the
//!   system says of that process at each step, and prints the server's
//!   resident memory for each connection held: with the connections fresh,
//!   after the exchange, and after `--hold` seconds more.
//!
//! The two are separate processes so that the memory read is the server's
//! alone: the holder's clients have buffers of their own. The figures are
//! resident memory as the system counts it, which includes what the
//! allocator keeps of memory that was given back to it, and none of what
//! the kernel holds for a socket. The kernel's counts are printed beside
//! them for the whole machine, both ends of every connection among them
//! (DX14006).
//!
//! # What the machine needs
//!
//! Both processes hold a file for each connection, and the holder two
//! until a connection's exchange is over (DX14004), so the limit on open
//! files has to be raised in the shell that starts them (`ulimit -n`): it
//! is 1,024 on most systems as they come.
//!
//! One address of a machine reaches one listening address over no more
//! connections than it has local ports: 28,232 on Linux as it comes. The
//! holder binds nothing before it connects, so the server is given several
//! addresses to listen at, and the holder refuses a count of more than
//! 20,000 for each of them (DX14003).
//!
//! The native protocol closes a connection that has sent no frame for a
//! minute, and a connection that is only held sends none. `--idle-timeout`
//! gives the server a longer time (DX14005).
//!
//! Both processes end by themselves after `--stop-after` seconds, whatever
//! state they are in, and the holder gives up at once when the memory the
//! machine has available falls under `--floor-mb` (DX14007).
//!
//! # Over TLS
//!
//! With `--cert FILE` the server makes a certificate for `localhost` that
//! its own key has signed, writes it to the file, and takes the native
//! protocol over TLS at its addresses, as a listener of HTTP over TLS does
//! for a client that asks for it in the handshake. The holder given the
//! same file trusts that certificate and connects over TLS. A client that
//! is dropped says in TLS that it is leaving, so over TLS the holder keeps
//! every client to the end, and its own memory grows with theirs (DX14009).
//!
//! With `--handshakes N` the holder holds nothing: it makes N connections
//! over TLS, each ended as soon as its handshake is over and the session
//! tickets the server sends after it are read, and prints the server's
//! processor time for one. With `--resume 0` each connection builds fresh
//! settings and its own session store (`X25519MLKEM768`), so none resumes.
//! With `--resume 1` they share one `fast_resumption_client_config` session
//! store (`initial_pq` -> `fast_resume` skipping ML-KEM), and all after the
//! initial ticket-seeding handshake resume via 256-bit PSK (DX14010).
//!
//! # Pings, busy connections and a storm
//!
//! With `--pings R` every held connection then sends one ping and waits for
//! its answer, one connection after another on each thread and that R times
//! over, and the holder prints the server's processor time for a ping: what
//! a keep-alive costs. The clients are kept for it.
//!
//! With `--busy K` the holder opens K connections before the others. They
//! send small requests one at a time for `--busy-seconds`, each from a
//! thread of its own, once with none held and once more beside all that
//! are held, and the holder prints how long the answers took both times.
//! They are connections of the same server, which closes any past the most
//! it is to hold, so `--count` and `--busy` together stay within that
//! (DX14011).
//!
//! With `--storm T` the run ends with a storm: T threads end every held
//! connection at once and make as many again, each with one small request
//! answered, and the holder prints how long it took until all were back
//! (DX14012).
//! With `--storm-retries N` each connection attempt during the storm retries
//! transient refusals or resets up to N times and reports how many attempts
//! were refused, for measuring storms larger than the listen backlog.
//!
//! # Protocol kinds, subscriber delivery, probes and idle sweeps
//!
//! `--kind` chooses which protocol the server listens for and the holder opens:
//!
//! - `native` (the default): the native protocol (`zr1`), over plain TCP or TLS
//!   when `--cert` is given.
//! - `http1`: persistent HTTP/1.1 connections (`POST /q/echo?key=held`), over
//!   plain TCP or TLS (`--cert`, ALPN `http/1.1`).
//! - `ws`: WebSocket connections (`GET /ws`, binary gateway framing), over
//!   plain TCP or TLS (`--cert`, ALPN `http/1.1`).
//! - `mqtt`: MQTT 3.1.1 connections over plain TCP (clean session, QoS 1
//!   signals published to `s/echo/held`).
//! - `sub`: native connections that also hold one subscription each, over plain
//!   TCP or TLS (`--cert`). `--sub-keys K` spreads subscriptions across `K`
//!   routing keys (`1` by default, so every subscriber shares `held`). With
//!   `--delivery R` the holder publishes `R` commands to the target key and
//!   measures commit-to-last-push latency and server processor time per push.
//!
//! With `--probe-interval S` a dedicated active connection sends one small
//! request every `S` seconds while the holder opens, exchanges and holds the
//! remaining connections, failing the run immediately if a probe is unanswered.
//! With `--idle-sweep S` the holder keeps the `--busy` connections active for
//! `S` seconds while the held connections stay silent past the server's
//! `--idle-timeout`, reporting busy-request latency during the sweep and how
//! many held connections the server closed.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_client::rustls::{self, RootCertStore};
use zr_client::{Client, ClientConfig, Reply, RequestId};
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
};
use zr_gateway::{Message, codec as gateway_codec};
use zr_runtime::Runtime;
use zr_server::{Protocol, Server, ServerConfig, TlsSettings};

use crate::Args;
use crate::node::addresses;

/// The options of `zr-bench connections`, of both its processes.
pub const CONNECTIONS_OPTIONS: &[&str] = &[
    "listen",
    "edges",
    "max-connections",
    "idle-timeout",
    "kind",
    "to",
    "count",
    "threads",
    "exchange",
    "server-pid",
    "settle",
    "hold",
    "start-mb",
    "floor-mb",
    "stop-after",
    "cert",
    "tls-key",
    "handshakes",
    "resume",
    "pings",
    "busy",
    "busy-seconds",
    "storm",
    "storm-retries",
    "delivery",
    "sub-keys",
    "idle-sweep",
    "probe-interval",
];

/// The most connections the holder opens to one address of the server.
const PER_ADDRESS: usize = 20_000;

/// The name the server's certificate is for, and the holder asks for.
const SERVER_NAME: &str = "localhost";

/// What a client asks for in the handshake of TLS to speak the native
/// protocol.
const ALPN: &[u8] = b"zr1";

/// What a client asks for in the handshake of TLS to speak HTTP/1.1 or
/// WebSocket over HTTP/1.1.
const ALPN_HTTP1: &[u8] = b"http/1.1";

/// Maximum HTTP/1.1 response head accepted by the holder, in bytes.
const MAX_HTTP_HEAD: usize = 16 * 1024;

/// Maximum WebSocket frame or reassembled message accepted by the holder.
const MAX_WS_FRAME: usize = 2 * 1024 * 1024;

/// Maximum MQTT 3.1.1 packet body accepted by the holder.
const MAX_MQTT_PACKET: usize = 2 * 1024 * 1024;

/// Maximum MQTT 3.1.1 remaining-length field value.
const MAX_MQTT_REMAINING: usize = 268_435_455;

/// Fixed RFC 6455 opening handshake key (16 bytes, base64-encoded).
const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// Expected `sec-websocket-accept` value for [`WS_KEY`].
const WS_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// Mask applied to client-to-server WebSocket frames.
const WS_MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

/// MQTT 3.1.1 CONNECT packet: clean session, keep-alive disabled, empty client id.
const MQTT_CONNECT: &[u8] = b"\x10\x0c\x00\x04MQTT\x04\x02\x00\x00\x00\x00";

/// MQTT topic used for QoS 1 signal exchanges that leave no log entries behind.
const MQTT_TOPIC: &[u8] = b"s/echo/held";

/// Wake-up slice while the background probe sleeps between requests.
const PROBE_TICK: Duration = Duration::from_millis(50);

/// Cap on exponential backoff between retried storm reconnect attempts.
const STORM_BACKOFF_MAX: Duration = Duration::from_millis(50);

/// Upper bound when auto-sizing `edge_queue` for subscribed fan-out runs.
const MAX_AUTO_EDGE_QUEUE: usize = 1 << 22;

/// Protocol kind spoken between the server and holder of `zr-bench connections`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    /// The native protocol (`zr1`), over plain TCP or TLS.
    #[default]
    Native,
    /// Persistent HTTP/1.1 connections (`POST /q/echo?key=held`), over plain
    /// TCP or TLS.
    Http1,
    /// WebSocket connections (`GET /ws`, binary gateway framing), over plain
    /// TCP or TLS.
    Ws,
    /// MQTT 3.1.1 connections over plain TCP.
    Mqtt,
    /// Native protocol connections holding one subscription each, over plain
    /// TCP or TLS.
    Sub,
}

impl Kind {
    /// Parses a `--kind` argument value.
    pub fn parse(text: &str) -> Result<Kind, String> {
        match text {
            "native" => Ok(Kind::Native),
            "http1" => Ok(Kind::Http1),
            "ws" => Ok(Kind::Ws),
            "mqtt" => Ok(Kind::Mqtt),
            "sub" => Ok(Kind::Sub),
            other => Err(format!(
                "--kind {other}: one of native, http1, ws, mqtt, sub"
            )),
        }
    }

    /// Canonical CLI name of this kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Native => "native",
            Kind::Http1 => "http1",
            Kind::Ws => "ws",
            Kind::Mqtt => "mqtt",
            Kind::Sub => "sub",
        }
    }

    /// Human-readable description printed in server and holder headers.
    fn describe(self) -> &'static str {
        match self {
            Kind::Native => "the native protocol",
            Kind::Http1 => "HTTP/1.1",
            Kind::Ws => "WebSocket",
            Kind::Mqtt => "MQTT 3.1.1",
            Kind::Sub => "the native protocol with one subscription each",
        }
    }

    /// Protocol label reported in `EdgeStats::protocol`.
    fn protocol_label(self) -> &'static str {
        match self {
            Kind::Native | Kind::Sub => "zr1",
            Kind::Http1 => "h1",
            Kind::Ws => "ws",
            Kind::Mqtt => "mqtt",
        }
    }

    /// Listener protocol used by the server for this kind.
    fn server_protocol(self, tls: bool) -> Protocol {
        if tls {
            return Protocol::Https;
        }
        match self {
            Kind::Native | Kind::Sub => Protocol::Native,
            Kind::Http1 | Kind::Ws => Protocol::Http,
            Kind::Mqtt => Protocol::Mqtt,
        }
    }
}

/// How long a handshake waits for what the server sends after it.
const TICKETS: Duration = Duration::from_secs(2);

/// How long one connection may take to be made.
const CONNECT: Duration = Duration::from_secs(10);

/// How long the answer to one request may take.
const ANSWER: Duration = Duration::from_secs(30);

/// How many connections a thread of the holder works on between two looks
/// at the memory the machine has available.
const LOOK_EVERY: usize = 128;

/// How many exchanges may fail before the holder stops making them.
const MOST_FAILURES: usize = 100;

/// How often the server looks at what it holds, to say so when it changed.
const REPORT: Duration = Duration::from_secs(2);

/// One tick of the processor time the system reports for a process, in
/// milliseconds: a hundredth of a second on Linux, on every machine
/// zero-rs is built for.
const TICK_MS: u64 = 10;

/// The payload of the small request each connection starts with.
const SMALL: &[u8] = b"held";

/// The application of the server: it keeps nothing, answers the query `echo`
/// with the payload it was sent, and accepts the command `publish` to fan out
/// a fact's payload to subscribers of the routing key.
pub struct Echo;

impl App for Echo {
    type Command = Vec<u8>;
    type Query = Vec<u8>;
    type Fact = Vec<u8>;
    type Reply = ();
    type Answer = Vec<u8>;
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn decide(
        &self,
        _state: &(),
        command: &Vec<u8>,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Vec<u8>>,
    ) -> Result<(), ()> {
        facts.push(command.clone());
        Ok(())
    }

    fn apply(&self, _state: &mut (), _fact: &Vec<u8>, _ctx: &mut ApplyCtx<'_>) {}

    fn query(&self, _state: &(), query: &Vec<u8>, _ctx: &QueryCtx<'_>) -> Vec<u8> {
        query.clone()
    }

    fn publish(&self, key: &[u8], fact: &Vec<u8>, out: &mut zr_core::Publish<'_>) {
        out.push(key, fact);
    }

    fn encode_fact(&self, fact: &Vec<u8>, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(fact);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        Ok(DecodeOutcome::Value(bytes.to_vec()))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }

    fn decode_command(&self, name: &str, payload: &[u8]) -> Result<Vec<u8>, CodecError> {
        match name {
            "publish" => Ok(payload.to_vec()),
            _ => Err(CodecError::unsupported()),
        }
    }

    fn decode_query(&self, name: &str, payload: &[u8]) -> Result<Vec<u8>, CodecError> {
        match name {
            "echo" => Ok(payload.to_vec()),
            // A protocol may ask for a query the application does not have,
            // such as the JMAP Session for a caller: it is told so.
            _ => Err(CodecError::unsupported()),
        }
    }

    fn encode_answer(&self, answer: &Vec<u8>, out: &mut Vec<u8>) {
        out.extend_from_slice(answer);
    }
}

/// Server TLS key type used by `zr-bench connections --cert ...`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsKeyKind {
    /// ECDSA P-256 self-signed key (default).
    #[default]
    EcdsaP256,
    /// RSA-2048 self-signed key (`PKCS_RSA_SHA256`).
    Rsa2048,
}

impl TlsKeyKind {
    fn parse(text: &str) -> Result<TlsKeyKind, String> {
        match text {
            "ecdsa-p256" => Ok(TlsKeyKind::EcdsaP256),
            "rsa-2048" => Ok(TlsKeyKind::Rsa2048),
            other => Err(format!(
                "--tls-key {other}: expected ecdsa-p256 or rsa-2048"
            )),
        }
    }
}

/// What the command line says the server is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServeOptions {
    /// `--listen`: the addresses at which the server listens, with commas
    /// between them.
    pub listen: Vec<SocketAddr>,
    /// `--kind`: which protocol kind the server listens for.
    pub kind: Kind,
    /// `--edges`: the edge threads of the server.
    pub edges: usize,
    /// `--max-connections`: the most connections one edge holds. Without
    /// it, the server's own default.
    pub max_connections: Option<usize>,
    /// `--idle-timeout`: how many seconds a connection may send nothing
    /// before the server closes it (and the WebSocket `keep_alive` interval
    /// for `--kind ws`). Without it, the server's own default.
    pub idle_timeout: Option<Duration>,
    /// `--stop-after`: how many seconds the server runs.
    pub stop_after: Duration,
    /// `--cert`: the file the server writes its certificate to. With it the
    /// server serves over TLS (`native`, `http1`, `ws`, `sub`); without it
    /// over plain TCP.
    pub cert: Option<PathBuf>,
    /// `--tls-key`: server certificate key algorithm (`ecdsa-p256` or `rsa-2048`).
    pub tls_key: TlsKeyKind,
}

/// What the command line says the holder does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldOptions {
    /// `--to`: the addresses of the server, with commas between them. The
    /// connections go to them in turn.
    pub to: Vec<SocketAddr>,
    /// `--kind`: which protocol kind the holder opens.
    pub kind: Kind,
    /// `--count`: how many connections to open and hold.
    pub count: usize,
    /// `--threads`: how many threads open them, each one connection at a
    /// time.
    pub threads: usize,
    /// `--exchange`: the size in bytes of the one request, and of its
    /// answer (for `mqtt`, of the QoS 1 signal payload), that every connection
    /// carries once all are open. Zero, which it is unless given, leaves the
    /// connections fresh.
    pub exchange: usize,
    /// `--server-pid`: the process number of the server, whose memory and
    /// processor time are read. Without it they are not.
    pub server_pid: Option<u32>,
    /// `--settle`: how many seconds the holder waits after a step before it
    /// reads what the server holds.
    pub settle: Duration,
    /// `--hold`: how many seconds more the connections are held at the end.
    pub hold: Duration,
    /// `--start-mb`: the holder does not start with less memory available
    /// on the machine than this, in MiB.
    pub start_mb: u64,
    /// `--floor-mb`: the holder gives up when the memory available on the
    /// machine falls under this, in MiB.
    pub floor_mb: u64,
    /// `--stop-after`: the holder ends after this many seconds, whatever
    /// it is doing.
    pub stop_after: Duration,
    /// `--cert`: the file with the server's certificate. With it the holder
    /// connects over TLS and trusts that certificate.
    pub cert: Option<PathBuf>,
    /// `--handshakes`: how many connections over TLS to make and end at
    /// once, in place of holding any. Zero, which it is unless given, holds.
    pub handshakes: usize,
    /// `--resume`: whether the handshakes of `--handshakes` share one store
    /// of sessions, so that all but the first resume.
    pub resume: bool,
    /// `--pings`: how many times over every held connection sends one ping
    /// and waits for its answer, one connection after another on each
    /// thread. Zero, which it is unless given, sends none. Not supported for
    /// `--kind http1`.
    pub pings: usize,
    /// `--busy`: how many connections more are opened before the others and
    /// send small requests one at a time, once with none held and once with
    /// all held, for the time an answer takes.
    pub busy: usize,
    /// `--busy-seconds`: how long the busy connections send, each time.
    pub busy_time: Duration,
    /// `--storm`: with how many threads all the connections are ended at
    /// once and made again, at the end. Zero, which it is unless given,
    /// makes no storm.
    pub storm: usize,
    /// `--storm-retries`: how many times each storm reconnect attempt retries
    /// a transient refusal or reset (for storms larger than the listen
    /// backlog). Zero fails immediately on the first refusal.
    pub storm_retries: usize,
    /// `--delivery`: how many `publish` commits to fan out to subscribers on
    /// the target key when `--kind sub` is used. Zero sends none.
    pub delivery: usize,
    /// `--sub-keys`: how many distinct routing keys `--kind sub` spreads
    /// subscriptions across (`1` puts every subscriber on `held`).
    pub sub_keys: usize,
    /// `--idle-sweep`: when non-zero, how long to keep the `--busy`
    /// connections sending (or wait, if `--busy 0`) while held connections sit
    /// silent past the server's `--idle-timeout`, counting how many close.
    pub idle_sweep: Duration,
    /// `--probe-interval`: when `Some`, a dedicated active connection sends
    /// one small request every interval throughout opening, exchange and hold.
    pub probe_interval: Option<Duration>,
}

/// Which of its two processes a line of `zr-bench connections` starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// The server.
    Serve(ServeOptions),
    /// The holder.
    Hold(HoldOptions),
}

/// The seconds that `--name` gives, or `default`.
fn seconds(args: &Args, name: &str, default: f64) -> Duration {
    let seconds: f64 = args.num(name, default);
    assert!(
        seconds.is_finite() && seconds >= 0.0,
        "--{name} {seconds}: a number of seconds"
    );
    Duration::from_secs_f64(seconds)
}

impl Role {
    /// Reads which process the options ask for, and what it does. Panics
    /// on a line that asks for both or for neither, on an option of the
    /// other process, and on a value that cannot be read, so that a
    /// mistyped line does not start another run than the one asked for.
    pub fn from_args(args: &Args) -> Role {
        args.only(CONNECTIONS_OPTIONS);
        assert!(
            args.words.len() == 1,
            "{}: connections takes options only",
            args.words.join(" ")
        );
        let of_server = [
            "listen",
            "edges",
            "max-connections",
            "idle-timeout",
            "tls-key",
        ];
        let of_holder = [
            "to",
            "count",
            "threads",
            "exchange",
            "server-pid",
            "settle",
            "hold",
            "start-mb",
            "floor-mb",
            "handshakes",
            "resume",
            "pings",
            "busy",
            "busy-seconds",
            "storm",
            "storm-retries",
            "delivery",
            "sub-keys",
            "idle-sweep",
            "probe-interval",
        ];
        let stop_after = seconds(args, "stop-after", 600.0);
        let cert = args.get("cert").map(PathBuf::from);
        let kind = match args.get("kind") {
            Some(text) => Kind::parse(text).unwrap_or_else(|why| panic!("{why}")),
            None => Kind::Native,
        };
        assert!(
            !(kind == Kind::Mqtt && cert.is_some()),
            "--kind mqtt: MQTT runs over plain TCP, without --cert"
        );
        match (args.get("listen"), args.get("to")) {
            (Some(listen), None) => {
                for option in of_holder {
                    assert!(
                        args.get(option).is_none(),
                        "--{option}: an option of the holder, and --listen starts the server"
                    );
                }
                let tls_key = match args.get("tls-key") {
                    Some(text) => TlsKeyKind::parse(text).unwrap_or_else(|why| panic!("{why}")),
                    None => TlsKeyKind::EcdsaP256,
                };
                assert!(
                    args.get("tls-key").is_none() || cert.is_some(),
                    "--tls-key requires --cert FILE"
                );
                Role::Serve(ServeOptions {
                    listen: addresses("listen", listen),
                    kind,
                    edges: args.num("edges", 1),
                    max_connections: args
                        .get("max-connections")
                        .map(|_| args.num("max-connections", 0)),
                    idle_timeout: args
                        .get("idle-timeout")
                        .map(|_| seconds(args, "idle-timeout", 0.0)),
                    stop_after,
                    cert,
                    tls_key,
                })
            }
            (None, Some(to)) => {
                for option in of_server {
                    assert!(
                        args.get(option).is_none(),
                        "--{option}: an option of the server, and --to starts the holder"
                    );
                }
                let to = addresses("to", to);
                let handshakes: usize = args.num("handshakes", 0);
                assert!(
                    handshakes == 0 || cert.is_some(),
                    "--handshakes {handshakes}: handshakes are of TLS, so --cert FILE as well"
                );
                let count: usize = match args.get("count") {
                    Some(_) => args.num("count", 0),
                    None if handshakes > 0 => 0,
                    None => panic!("--count: how many connections to hold"),
                };
                assert!(
                    count <= to.len() * PER_ADDRESS,
                    "--count {count}: more than {PER_ADDRESS} for each of the {} addresses of \
                     --to; one address of this machine reaches one address of the server over \
                     no more connections than it has local ports, so give the server more \
                     addresses",
                    to.len()
                );
                let threads: usize = args.num("threads", 4);
                assert!(threads >= 1, "--threads 0: at least one");
                let pings: usize = args.num("pings", 0);
                assert!(
                    pings == 0 || kind != Kind::Http1,
                    "--pings {pings}: HTTP/1.1 has no ping frame"
                );
                let delivery: usize = args.num("delivery", 0);
                assert!(
                    delivery == 0 || kind == Kind::Sub,
                    "--delivery {delivery}: delivery requires --kind sub"
                );
                let sub_keys: usize = args.num("sub-keys", 1);
                assert!(sub_keys >= 1, "--sub-keys 0: at least one");
                assert!(
                    args.get("sub-keys").is_none() || kind == Kind::Sub,
                    "--sub-keys: only valid with --kind sub"
                );
                let idle_sweep = seconds(args, "idle-sweep", 0.0);
                let probe_secs = seconds(args, "probe-interval", 0.0);
                let probe_interval = (!probe_secs.is_zero()).then_some(probe_secs);
                Role::Hold(HoldOptions {
                    to,
                    kind,
                    count,
                    threads,
                    exchange: args.num("exchange", 0),
                    server_pid: args.get("server-pid").map(|_| args.num("server-pid", 0)),
                    settle: seconds(args, "settle", 5.0),
                    hold: seconds(args, "hold", 0.0),
                    start_mb: args.num("start-mb", 12 * 1024),
                    floor_mb: args.num("floor-mb", 8 * 1024),
                    stop_after,
                    cert,
                    handshakes,
                    resume: args.num("resume", 0u8) != 0,
                    pings,
                    busy: args.num("busy", 0),
                    busy_time: seconds(args, "busy-seconds", 10.0),
                    storm: args.num("storm", 0),
                    storm_retries: args.num("storm-retries", 0),
                    delivery,
                    sub_keys,
                    idle_sweep,
                    probe_interval,
                })
            }
            _ => panic!(
                "connections: --listen ADDR,ADDR for the server, or --to ADDR,ADDR --count N for \
                 the holder"
            ),
        }
    }
}

/// The server of the measurement, running.
pub struct Serving {
    kind: Kind,
    runtime: Runtime<Echo>,
    server: Server,
}

/// What a server holds, as its edges count it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holding {
    /// The connections the edges hold.
    pub connections: u64,
    /// Those of them that speak the native protocol (`zr1`).
    pub native: u64,
    /// Those of them that speak the server's configured protocol.
    pub protocol: u64,
    /// The requests of the server's configured protocol that reached a
    /// partition, since the server started.
    pub requests: u64,
}

/// Makes a certificate for [`SERVER_NAME`] that its own key has signed, and
/// writes it to `file` as it goes over the wire, for the holder to trust.
fn certificate(file: &Path, key_kind: TlsKeyKind) -> io::Result<TlsSettings> {
    let settings = match key_kind {
        TlsKeyKind::EcdsaP256 => TlsSettings::self_signed(&[SERVER_NAME])
            .map_err(|e| io::Error::other(format!("no certificate: {e}")))?,
        TlsKeyKind::Rsa2048 => {
            let kp =
                rcgen::KeyPair::generate_rsa_for(&rcgen::PKCS_RSA_SHA256, rcgen::RsaKeySize::_2048)
                    .map_err(|e| io::Error::other(format!("rsa-2048 keygen: {e}")))?;
            let cert = rcgen::CertificateParams::new(vec![SERVER_NAME.to_string()])
                .and_then(|p| p.self_signed(&kp))
                .map_err(|e| io::Error::other(format!("rsa-2048 cert: {e}")))?;
            TlsSettings::new(
                vec![cert.der().clone()],
                zr_transport::pki_types::PrivateKeyDer::Pkcs8(kp.serialize_der().into()),
            )
        }
    };
    let own = settings
        .cert_chain
        .first()
        .ok_or_else(|| io::Error::other("no certificate"))?;
    fs::write(file, own.as_ref())
        .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", file.display())))?;
    Ok(settings)
}

/// The roots a client trusts when the server's certificate is the one in
/// `file`.
fn roots(file: &Path) -> io::Result<RootCertStore> {
    let der =
        fs::read(file).map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", file.display())))?;
    let mut roots = RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(der))
        .map_err(|e| io::Error::other(format!("{}: {e}", file.display())))?;
    Ok(roots)
}

impl Serving {
    /// Starts the server that `options` describe.
    pub fn start(options: &ServeOptions) -> io::Result<Serving> {
        if options.kind == Kind::Mqtt && options.cert.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "MQTT runs over plain TCP, without --cert",
            ));
        }
        let tls = options
            .cert
            .as_deref()
            .map(|p| certificate(p, options.tls_key))
            .transpose()?;
        let protocol = options.kind.server_protocol(tls.is_some());
        let defaults = ServerConfig::default();
        let per_edge_conns = options.max_connections.unwrap_or(defaults.max_connections);
        let total_conns = per_edge_conns.saturating_mul(options.edges.max(1));
        let runtime = Runtime::builder(Echo)
            .partitions(1)
            .configure(|cfg| {
                if options.kind == Kind::Sub {
                    let subs = total_conns.saturating_add(16);
                    cfg.engine.max_subscriptions = cfg.engine.max_subscriptions.max(subs);
                    cfg.engine.max_subscriptions_per_key =
                        cfg.engine.max_subscriptions_per_key.max(subs);
                    cfg.engine.max_pushes = cfg.engine.max_pushes.max(subs);
                    // Half of edge_queue is reserved for replies; leave room in
                    // the push half for one fan-out item per subscriber on an edge.
                    let want_queue = per_edge_conns
                        .saturating_mul(2)
                        .saturating_add(1024)
                        .checked_next_power_of_two()
                        .unwrap_or(MAX_AUTO_EDGE_QUEUE)
                        .min(MAX_AUTO_EDGE_QUEUE);
                    cfg.edge_queue = cfg.edge_queue.max(want_queue);
                }
            })
            .memory()
            .start()
            .map_err(|e| io::Error::other(format!("the runtime did not start: {e}")))?;
        let mut builder = Server::builder(&runtime);
        if let Some(settings) = tls {
            builder = builder.tls(settings);
        }
        for &at in &options.listen {
            builder = builder.listen(protocol, at);
        }
        let started = builder
            .configure(|c| {
                c.edges = options.edges;
                if let Some(most) = options.max_connections {
                    c.max_connections = most;
                }
                if let Some(idle) = options.idle_timeout {
                    let nanos = u64::try_from(idle.as_nanos()).unwrap_or(u64::MAX);
                    c.wire.idle_timeout = nanos;
                    c.h1.idle_timeout = nanos;
                    c.mqtt.idle_timeout = nanos;
                    c.web.keep_alive = nanos;
                }
            })
            .start();
        match started {
            Ok(server) => Ok(Serving {
                kind: options.kind,
                runtime,
                server,
            }),
            Err(e) => {
                runtime.shutdown();
                Err(io::Error::other(format!("the server did not start: {e}")))
            }
        }
    }

    /// The protocol kind this server was started for.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The addresses the server listens at.
    pub fn at(&self) -> Vec<SocketAddr> {
        self.server.addrs().iter().map(|(_, at)| *at).collect()
    }

    /// What the server holds now.
    pub fn holding(&self) -> Holding {
        let label = self.kind.protocol_label();
        let mut sum = Holding::default();
        for edge in self.server.edge_stats() {
            sum.connections += edge.connections;
            if let Some(native) = edge.protocol("zr1") {
                sum.native += native.open;
            }
            if let Some(proto) = edge.protocol(label) {
                sum.protocol += proto.open;
                sum.requests += proto.requests;
            }
        }
        sum
    }

    /// Stops the server.
    pub fn stop(self) {
        self.server.shutdown();
        self.runtime.shutdown();
    }
}

/// Runs the server until its set time is over, and says what it holds
/// whenever that has changed.
fn serve(options: &ServeOptions) {
    let started = Instant::now();
    let serving = Serving::start(options).unwrap_or_else(|e| panic!("{e}"));
    let defaults = ServerConfig::default();
    let default_idle = match options.kind {
        Kind::Native | Kind::Sub => defaults.wire.idle_timeout,
        Kind::Http1 => defaults.h1.idle_timeout,
        Kind::Ws => defaults.web.keep_alive,
        Kind::Mqtt => defaults.mqtt.idle_timeout,
    };
    let at: Vec<String> = serving.at().iter().map(ToString::to_string).collect();
    println!(
        "zero-rs {}: connections: the server, process {}, takes {} over {} at \
         {}; {} edges, at most {} connections an edge, a connection may be idle for {:?}; stops \
         after {:?}",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        options.kind.describe(),
        carrier(options.cert.is_some()),
        at.join(", "),
        options.edges,
        options.max_connections.unwrap_or(defaults.max_connections),
        options
            .idle_timeout
            .unwrap_or(Duration::from_nanos(default_idle)),
        options.stop_after
    );
    let mut said = Holding::default();
    loop {
        let left = options.stop_after.saturating_sub(started.elapsed());
        if left.is_zero() {
            break;
        }
        std::thread::sleep(left.min(REPORT));
        let now = serving.holding();
        if now != said {
            println!(
                "server: after {:.0?} it holds {} connections, {} of them of {}; \
                 {} requests so far",
                started.elapsed(),
                now.connections,
                now.protocol,
                options.kind.describe(),
                now.requests
            );
            said = now;
        }
    }
    serving.stop();
}

/// The number on the line of `text` that starts with `name` and a colon,
/// as the files under `/proc` write their values: `VmRSS:  1234 kB`.
fn field(text: &str, name: &str) -> Option<u64> {
    text.lines().find_map(|line| {
        let rest = line.strip_prefix(name)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

/// The number that follows the word `name` on the line of `text` that
/// starts with `line`, as `/proc/net/sockstat` writes its counts:
/// `TCP: inuse 13 orphan 0 tw 0 alloc 15 mem 2`.
fn word_after(text: &str, line: &str, name: &str) -> Option<u64> {
    let mut words = text
        .lines()
        .find(|l| l.starts_with(line))?
        .split_whitespace();
    words.find(|word| *word == name)?;
    words.next()?.parse().ok()
}

/// The processor time of a process in user mode and in the kernel, in
/// ticks, from the one line of its `/proc/<pid>/stat`.
fn processor_ticks(stat: &str) -> Option<(u64, u64)> {
    // The program's name stands in brackets and may hold spaces and
    // brackets of its own. The fields after its last bracket hold neither:
    // the state of the process is the first of them, and its time in user
    // mode the twelfth.
    let after = stat.get(stat.rfind(')')? + 1..)?;
    let mut fields = after.split_whitespace();
    let user = fields.nth(11)?.parse().ok()?;
    let system = fields.next()?.parse().ok()?;
    Some((user, system))
}

/// What the system says of the server's process.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Process {
    /// Its resident memory, in KiB.
    resident_kb: u64,
    /// The part of it that is no file's: the heap and the stacks.
    anonymous_kb: u64,
    /// Its processor time in user mode, in ticks.
    user: u64,
    /// Its processor time in the kernel, in ticks.
    system: u64,
    /// The files it has open, its sockets among them.
    files: u64,
}

impl Process {
    /// Reads the process `pid`, if the system has a `/proc` that shows it.
    fn read(pid: u32) -> Option<Process> {
        let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (user, system) = processor_ticks(&stat)?;
        let files = fs::read_dir(format!("/proc/{pid}/fd")).map_or(0, |dir| dir.count() as u64);
        Some(Process {
            resident_kb: field(&status, "VmRSS")?,
            anonymous_kb: field(&status, "RssAnon").unwrap_or(0),
            user,
            system,
            files,
        })
    }
}

/// The memory the machine has available, in MiB, where the system says.
fn available_mb() -> Option<u64> {
    let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
    Some(field(&meminfo, "MemAvailable")? / 1024)
}

/// What is read at one step of a run.
#[derive(Clone, Debug)]
struct Sample {
    at: Instant,
    server: Option<Process>,
}

/// Reads the server's process and the machine at the step called `step`,
/// and prints them on one line.
fn sample(step: &str, server_pid: Option<u32>) -> Sample {
    let at = Instant::now();
    let server = server_pid.and_then(Process::read);
    let mut line = format!("{step}:");
    match &server {
        Some(p) => line.push_str(&format!(
            " server resident {} kB, {} kB of it anonymous, processor time {} ms user and {} ms \
             system, {} open files;",
            p.resident_kb,
            p.anonymous_kb,
            p.user * TICK_MS,
            p.system * TICK_MS,
            p.files
        )),
        None => line.push_str(" server not read;"),
    }
    let own = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| field(&status, "VmRSS"));
    if let Some(own) = own {
        line.push_str(&format!(" holder resident {own} kB;"));
    }
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        let kb = |name| field(&meminfo, name).unwrap_or(0);
        line.push_str(&format!(
            " machine: {} MB available, Slab {} kB, SUnreclaim {} kB",
            kb("MemAvailable") / 1024,
            kb("Slab"),
            kb("SUnreclaim")
        ));
    }
    if let Ok(sockstat) = fs::read_to_string("/proc/net/sockstat") {
        let count = |name| word_after(&sockstat, "TCP:", name).unwrap_or(0);
        line.push_str(&format!(
            ", TCP sockets {} in use and {} allocated with {} pages",
            count("inuse"),
            count("alloc"),
            count("mem")
        ));
    }
    if let Ok(load) = fs::read_to_string("/proc/loadavg") {
        let load: Vec<&str> = load.split_whitespace().take(3).collect();
        line.push_str(&format!(", load {}", load.join(" ")));
    }
    println!("{line}");
    Sample { at, server }
}

/// Prints the server's resident memory at `now` less that at `base`, for
/// each of `connections` connections.
fn memory_each(what: &str, base: &Sample, now: &Sample, connections: usize) {
    let (Some(before), Some(after)) = (&base.server, &now.server) else {
        return;
    };
    if connections == 0 {
        return;
    }
    let grown = (after.resident_kb as f64 - before.resident_kb as f64) * 1024.0;
    let anonymous = (after.anonymous_kb as f64 - before.anonymous_kb as f64) * 1024.0;
    println!(
        "bytes a connection, {what}: {:.0} resident ({:.0} anonymous), over {connections} \
         connections",
        grown / connections as f64,
        anonymous / connections as f64
    );
}

/// Prints the server's processor time from `base` to `now`, as a whole and
/// for each of `count` things of the kind `each`.
fn processor_each(what: &str, base: &Sample, now: &Sample, count: usize, each: &str) {
    let (Some(before), Some(after)) = (&base.server, &now.server) else {
        return;
    };
    let user = after.user.saturating_sub(before.user) * TICK_MS;
    let system = after.system.saturating_sub(before.system) * TICK_MS;
    let mut line = format!(
        "server processor time, {what}: {user} ms user and {system} ms system in {:.2} s",
        now.at.duration_since(base.at).as_secs_f64()
    );
    if count > 0 {
        line.push_str(&format!(
            ": {:.1} microseconds {each} ({:.1} user, {:.1} system)",
            (user + system) as f64 * 1000.0 / count as f64,
            user as f64 * 1000.0 / count as f64,
            system as f64 * 1000.0 / count as f64
        ));
    }
    println!("{line}");
}

/// What the threads of the holder share: whether to stop, and the memory
/// the machine has available against the floor.
struct Watch {
    stop: AtomicBool,
    low: AtomicBool,
    floor_mb: u64,
    lowest_mb: AtomicU64,
}

impl Watch {
    fn new(floor_mb: u64) -> Watch {
        Watch {
            stop: AtomicBool::new(false),
            low: AtomicBool::new(false),
            floor_mb,
            lowest_mb: AtomicU64::new(u64::MAX),
        }
    }

    /// Whether the threads are to stop.
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Tells every thread to stop.
    fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// Looks at the memory the machine has available, and says whether it
    /// is under the floor, now or at an earlier look. Under the floor every
    /// thread is told to stop.
    fn low(&self) -> bool {
        if let Some(mb) = available_mb() {
            self.lowest_mb.fetch_min(mb, Ordering::Relaxed);
            if mb < self.floor_mb {
                self.low.store(true, Ordering::Relaxed);
                self.stop();
            }
        }
        self.low.load(Ordering::Relaxed)
    }
}

/// Plain TCP or TLS byte stream for protocol clients implemented directly in
/// the holder (`http1` and `ws`).
enum ByteStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Read for ByteStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            ByteStream::Plain(stream) => stream.read(buf),
            ByteStream::Tls(stream) => stream.read(buf),
        }
    }
}

impl Write for ByteStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            ByteStream::Plain(stream) => stream.write(buf),
            ByteStream::Tls(stream) => stream.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            ByteStream::Plain(stream) => stream.flush(),
            ByteStream::Tls(stream) => stream.flush(),
        }
    }
}

/// Returns the byte offset of the first `\r\n\r\n` terminator in `data`.
fn find_crlfcrlf(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|window| window == b"\r\n\r\n")
}

/// Reads an HTTP/1.1 response head up to and including `\r\n\r\n`, capped at
/// [`MAX_HTTP_HEAD`], returning the head bytes and any trailing body bytes
/// already read from the stream.
fn read_http_head(stream: &mut impl Read) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 1024];
    loop {
        let n = match stream.read(&mut chunk) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HTTP/1.1 server closed before response headers ended",
                ));
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let prev = buf.len();
        buf.extend_from_slice(&chunk[..n]);
        let scan_from = prev.saturating_sub(3);
        if let Some(pos) = find_crlfcrlf(&buf[scan_from..]) {
            let end = scan_from + pos + 4;
            if end > MAX_HTTP_HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP/1.1 response head exceeded limit",
                ));
            }
            let rest = buf.split_off(end);
            return Ok((buf, rest));
        }
        if buf.len() > MAX_HTTP_HEAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 response head exceeded limit",
            ));
        }
    }
}

/// Extracts the status code, optional `content-length`, and optional
/// `sec-websocket-accept` from a raw HTTP/1.1 response head.
fn parse_http_head(head: &[u8]) -> io::Result<(u16, Option<usize>, Option<String>)> {
    let text = std::str::from_utf8(head)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "HTTP/1.1 head is not UTF-8"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "empty HTTP/1.1 response"))?;
    let status: u16 = status_line
        .split_ascii_whitespace()
        .nth(1)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("no status in HTTP/1.1 line {status_line:?}"),
            )
        })?
        .parse()
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("bad HTTP/1.1 status in {status_line:?}"),
            )
        })?;
    let mut content_length = None;
    let mut ws_accept = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("malformed HTTP/1.1 header {line:?}"),
            ));
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("content-length") {
            let parsed: usize = value.parse().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("bad content-length {value:?}"),
                )
            })?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "conflicting content-length headers",
                ));
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("sec-websocket-accept") {
            ws_accept = Some(value.to_string());
        }
    }
    Ok((status, content_length, ws_accept))
}

/// Reads and discards exactly `remaining` bytes from `stream` using a fixed
/// stack buffer so large exchanges retain no heap memory in the holder.
fn discard_exact(stream: &mut ByteStream, mut remaining: usize) -> io::Result<()> {
    let mut scratch = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(scratch.len());
        match stream.read(&mut scratch[..want]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "HTTP/1.1 server closed before response body ended",
                ));
            }
            Ok(n) => remaining -= n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Persistent HTTP/1.1 client speaking `POST /q/echo?key=held`.
struct Http1Client {
    stream: ByteStream,
}

impl Http1Client {
    fn echo(&mut self, payload: &[u8]) -> io::Result<()> {
        let head = format!(
            "POST /q/echo?key=held HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\n\r\n",
            payload.len()
        );
        self.stream.write_all(head.as_bytes())?;
        if !payload.is_empty() {
            self.stream.write_all(payload)?;
        }
        self.stream.flush()?;
        let (raw_head, rest) = read_http_head(&mut self.stream)?;
        let (status, content_length, _) = parse_http_head(&raw_head)?;
        if status != 200 {
            return Err(io::Error::other(format!("HTTP/1.1 status {status}")));
        }
        let length = content_length.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/1.1 response missing content-length",
            )
        })?;
        if length != payload.len() {
            return Err(io::Error::other(format!(
                "HTTP/1.1 answer of {length} bytes for request of {}",
                payload.len()
            )));
        }
        if rest.len() > length {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "extra bytes after HTTP/1.1 response body",
            ));
        }
        discard_exact(&mut self.stream, length - rest.len())
    }
}

/// Writes one masked RFC 6455 client frame with `FIN = 1`.
fn ws_write_frame(stream: &mut ByteStream, opcode: u8, payload: &[u8]) -> io::Result<()> {
    let mut head = [0u8; 14];
    head[0] = 0x80 | (opcode & 0x0f);
    let len_end = if payload.len() <= 125 {
        head[1] = 0x80 | (payload.len() as u8);
        2
    } else if let Ok(short) = u16::try_from(payload.len()) {
        head[1] = 0x80 | 126;
        head[2..4].copy_from_slice(&short.to_be_bytes());
        4
    } else {
        head[1] = 0x80 | 127;
        head[2..10].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        10
    };
    head[len_end..len_end + 4].copy_from_slice(&WS_MASK);
    stream.write_all(&head[..len_end + 4])?;
    let mut masked = [0u8; 8192];
    let mut offset = 0usize;
    while offset < payload.len() {
        let take = (payload.len() - offset).min(masked.len());
        for (idx, byte) in payload[offset..offset + take].iter().enumerate() {
            masked[idx] = byte ^ WS_MASK[(offset + idx) & 3];
        }
        stream.write_all(&masked[..take])?;
        offset += take;
    }
    stream.flush()
}

/// WebSocket (RFC 6455) client speaking binary gateway frames on `/ws`.
struct WsClient {
    stream: ByteStream,
    pending: Vec<u8>,
    next_id: RequestId,
}

impl WsClient {
    fn connect(mut stream: ByteStream) -> io::Result<WsClient> {
        let req = format!(
            "GET /ws HTTP/1.1\r\nhost: localhost\r\nupgrade: websocket\r\nconnection: \
             Upgrade\r\nsec-websocket-version: 13\r\nsec-websocket-key: \
             {WS_KEY}\r\nsec-websocket-protocol: zr.v3\r\n\r\n"
        );
        stream.write_all(req.as_bytes())?;
        stream.flush()?;
        let (raw_head, pending) = read_http_head(&mut stream)?;
        let (status, _, ws_accept) = parse_http_head(&raw_head)?;
        if status != 101 {
            return Err(io::Error::other(format!(
                "WebSocket upgrade refused with HTTP status {status}"
            )));
        }
        if ws_accept.as_deref() != Some(WS_ACCEPT) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket upgrade returned unexpected sec-websocket-accept",
            ));
        }
        Ok(WsClient {
            stream,
            pending,
            next_id: 0,
        })
    }

    fn read_exact_pending(&mut self, dst: &mut [u8]) -> io::Result<()> {
        if self.pending.is_empty() {
            return self.stream.read_exact(dst);
        }
        let take = self.pending.len().min(dst.len());
        dst[..take].copy_from_slice(&self.pending[..take]);
        self.pending.drain(..take);
        if self.pending.is_empty() {
            self.pending = Vec::new();
        }
        if take < dst.len() {
            self.stream.read_exact(&mut dst[take..])?;
        }
        Ok(())
    }

    fn read_frame(&mut self) -> io::Result<(bool, u8, Vec<u8>)> {
        let mut head = [0u8; 2];
        self.read_exact_pending(&mut head)?;
        if head[0] & 0x70 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket server set reserved bits",
            ));
        }
        if head[1] & 0x80 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "WebSocket server sent a masked frame",
            ));
        }
        let fin = head[0] & 0x80 != 0;
        let opcode = head[0] & 0x0f;
        let len = match head[1] & 0x7f {
            small @ 0..=125 => usize::from(small),
            126 => {
                let mut ext = [0u8; 2];
                self.read_exact_pending(&mut ext)?;
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                self.read_exact_pending(&mut ext)?;
                usize::try_from(u64::from_be_bytes(ext)).map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "WebSocket frame length overflow",
                    )
                })?
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid WebSocket length byte",
                ));
            }
        };
        if len > MAX_WS_FRAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("WebSocket frame of {len} bytes exceeds limit {MAX_WS_FRAME}"),
            ));
        }
        let mut body = vec![0u8; len];
        if len > 0 {
            self.read_exact_pending(&mut body)?;
        }
        Ok((fin, opcode, body))
    }

    fn read_binary_message(&mut self) -> io::Result<Vec<u8>> {
        let mut assembled: Option<Vec<u8>> = None;
        loop {
            let (fin, opcode, body) = self.read_frame()?;
            match opcode {
                0x9 => {
                    if !fin || body.len() > 125 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "malformed WebSocket ping frame",
                        ));
                    }
                    ws_write_frame(&mut self.stream, 0xA, &body)?;
                }
                0xA => {}
                0x8 => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "server closed WebSocket",
                    ));
                }
                0x2 => {
                    if assembled.is_some() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "interleaved WebSocket binary message",
                        ));
                    }
                    if fin {
                        return Ok(body);
                    }
                    assembled = Some(body);
                }
                0x0 => {
                    let Some(buf) = assembled.as_mut() else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "unexpected WebSocket continuation frame",
                        ));
                    };
                    if buf.len().saturating_add(body.len()) > MAX_WS_FRAME {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "reassembled WebSocket message exceeded limit",
                        ));
                    }
                    buf.extend_from_slice(&body);
                    if fin {
                        return Ok(assembled.take().unwrap_or_default());
                    }
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected WebSocket opcode {other:#x}"),
                    ));
                }
            }
        }
    }

    fn echo(&mut self, payload: Bytes) -> io::Result<()> {
        let sent = payload.len();
        self.next_id = self.next_id.wrapping_add(1);
        let request = self.next_id;
        let mut encoded = Vec::with_capacity(sent.saturating_add(32));
        gateway_codec::encode_message(
            &Message::query(request, "echo", "held", payload),
            &mut encoded,
        );
        ws_write_frame(&mut self.stream, 0x2, &encoded)?;
        let raw = self.read_binary_message()?;
        let outbound = gateway_codec::decode_outbound(&Bytes::from(raw))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        if outbound.request != request {
            return Err(io::Error::other(format!(
                "WebSocket reply id {} did not match request {request}",
                outbound.request
            )));
        }
        match outbound.reply {
            Reply::Answer { body, .. } if body.len() == sent => Ok(()),
            Reply::Answer { body, .. } => Err(io::Error::other(format!(
                "WebSocket answer of {} bytes to a request of {sent}",
                body.len()
            ))),
            other => Err(io::Error::other(format!("WebSocket no answer: {other:?}"))),
        }
    }

    fn ping(&mut self) -> io::Result<Duration> {
        let sent = Instant::now();
        self.next_id = self.next_id.wrapping_add(1);
        let token = self.next_id.to_be_bytes();
        ws_write_frame(&mut self.stream, 0x9, &token)?;
        loop {
            let (fin, opcode, body) = self.read_frame()?;
            match opcode {
                0x9 if fin && body.len() <= 125 => {
                    ws_write_frame(&mut self.stream, 0xA, &body)?;
                }
                0xA if fin && body.as_slice() == token.as_slice() => return Ok(sent.elapsed()),
                0xA => {}
                0x8 => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "server closed WebSocket during ping",
                    ));
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected WebSocket opcode {other:#x} during ping"),
                    ));
                }
            }
        }
    }
}

/// Encodes an MQTT 3.1.1 base-128 remaining-length field onto `out`.
fn mqtt_encode_len(mut len: usize, out: &mut Vec<u8>) -> io::Result<()> {
    if len > MAX_MQTT_REMAINING {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("MQTT packet length {len} exceeds maximum {MAX_MQTT_REMAINING}"),
        ));
    }
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            return Ok(());
        }
    }
}

/// Reads one MQTT 3.1.1 control packet, bounded by [`MAX_MQTT_PACKET`].
fn mqtt_read_packet(stream: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let mut first = [0u8; 1];
    stream.read_exact(&mut first)?;
    let mut len = 0usize;
    let mut shift = 0u32;
    loop {
        if shift >= 28 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MQTT remaining length exceeded 4 bytes",
            ));
        }
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte)?;
        len |= usize::from(byte[0] & 0x7f) << shift;
        if byte[0] & 0x80 == 0 {
            break;
        }
        shift += 7;
    }
    if len > MAX_MQTT_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("MQTT packet of {len} bytes exceeds limit {MAX_MQTT_PACKET}"),
        ));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut body)?;
    }
    Ok((first[0], body))
}

/// MQTT 3.1.1 client publishing QoS 1 signals to `s/echo/held`.
struct MqttClient {
    stream: TcpStream,
    packet_id: u16,
}

impl MqttClient {
    fn connect(mut stream: TcpStream) -> io::Result<MqttClient> {
        stream.write_all(MQTT_CONNECT)?;
        stream.flush()?;
        let (first, body) = mqtt_read_packet(&mut stream)?;
        if first != 0x20 || body.len() != 2 || body[1] != 0 {
            return Err(io::Error::other(format!(
                "MQTT CONNECT refused: header {first:#x}, body {body:?}"
            )));
        }
        Ok(MqttClient {
            stream,
            packet_id: 0,
        })
    }

    fn echo(&mut self, payload: &[u8]) -> io::Result<()> {
        self.packet_id = self.packet_id.wrapping_add(1);
        if self.packet_id == 0 {
            self.packet_id = 1;
        }
        let remaining = (2 + MQTT_TOPIC.len() + 2)
            .checked_add(payload.len())
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "MQTT payload overflow"))?;
        let mut head = Vec::with_capacity(5 + 2 + MQTT_TOPIC.len() + 2);
        head.push(0x32);
        mqtt_encode_len(remaining, &mut head)?;
        head.extend_from_slice(&(MQTT_TOPIC.len() as u16).to_be_bytes());
        head.extend_from_slice(MQTT_TOPIC);
        head.extend_from_slice(&self.packet_id.to_be_bytes());
        self.stream.write_all(&head)?;
        if !payload.is_empty() {
            self.stream.write_all(payload)?;
        }
        self.stream.flush()?;
        let (first, body) = mqtt_read_packet(&mut self.stream)?;
        let expected = self.packet_id.to_be_bytes();
        if first != 0x40 || body.as_slice() != expected.as_slice() {
            return Err(io::Error::other(format!(
                "MQTT expected PUBACK for {}, got header {first:#x}, body {body:?}",
                self.packet_id
            )));
        }
        Ok(())
    }

    fn ping(&mut self) -> io::Result<Duration> {
        let sent = Instant::now();
        self.stream.write_all(&[0xC0, 0x00])?;
        self.stream.flush()?;
        let (first, body) = mqtt_read_packet(&mut self.stream)?;
        if first != 0xD0 || !body.is_empty() {
            return Err(io::Error::other(format!(
                "MQTT expected PINGRESP, got header {first:#x}, body {body:?}"
            )));
        }
        Ok(sent.elapsed())
    }
}

/// Active protocol client held for one connection.
enum ConnClient {
    Native(Box<Client>),
    Http1(Http1Client),
    Ws(WsClient),
    Mqtt(MqttClient),
}

impl ConnClient {
    fn echo(&mut self, payload: Bytes) -> io::Result<()> {
        match self {
            ConnClient::Native(client) => echo(client, payload),
            ConnClient::Http1(client) => client.echo(&payload),
            ConnClient::Ws(client) => client.echo(payload),
            ConnClient::Mqtt(client) => client.echo(&payload),
        }
    }

    fn ping(&mut self) -> io::Result<Duration> {
        match self {
            ConnClient::Native(client) => client.ping(),
            ConnClient::Http1(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "HTTP/1.1 has no ping frame",
            )),
            ConnClient::Ws(client) => client.ping(),
            ConnClient::Mqtt(client) => client.ping(),
        }
    }
}

/// One connection the holder holds.
struct Held {
    /// The client that set the connection up, until its exchange is over.
    /// Its buffers are the holder's own and nothing of the server's, so it
    /// is dropped as soon as it has nothing more to send (unless retained for
    /// TLS, pings, or subscriber delivery).
    client: Option<ConnClient>,
    /// A second handle on the connection's socket, which keeps the
    /// connection open once the client is dropped.
    socket: TcpStream,
    /// Subscription request id for `Kind::Sub` connections.
    sub_id: Option<RequestId>,
    /// Whether this `Kind::Sub` connection subscribes to the `--delivery` key.
    on_target_key: bool,
}

/// Routing key assigned to subscriber `index` when spreading across `sub_keys`.
fn sub_key(index: usize, sub_keys: usize) -> String {
    if sub_keys <= 1 {
        String::from("held")
    } else {
        format!("held-{}", index % sub_keys)
    }
}

/// Routing key published to during `--delivery`.
fn target_sub_key(sub_keys: usize) -> &'static str {
    if sub_keys <= 1 { "held" } else { "held-0" }
}

/// Sends the query `echo` with `payload` and takes its answer, which has to
/// be of the same size.
fn echo(client: &mut Client, payload: Bytes) -> io::Result<()> {
    let sent = payload.len();
    match client.query("echo", "held", payload)? {
        Reply::Answer { body, .. } if body.len() == sent => Ok(()),
        Reply::Answer { body, .. } => Err(io::Error::other(format!(
            "an answer of {} bytes to a request of {sent}",
            body.len()
        ))),
        other => Err(io::Error::other(format!("no answer: {other:?}"))),
    }
}

/// What a protocol goes over, in words.
fn carrier(tls: bool) -> &'static str {
    if tls { "TLS" } else { "plain TCP" }
}

/// Wraps `stream` in TLS (negotiating `alpn`) when `roots` is `Some`, or
/// configures timeouts on plain TCP otherwise.
fn wrap_stream(
    mut stream: TcpStream,
    roots: Option<&RootCertStore>,
    alpn: &[u8],
) -> io::Result<ByteStream> {
    stream.set_nodelay(true)?;
    match roots {
        Some(roots) => {
            stream.set_read_timeout(Some(CONNECT))?;
            stream.set_write_timeout(Some(CONNECT))?;
            let settings = tls_settings_alpn(roots, alpn)?;
            let name =
                rustls::pki_types::ServerName::try_from(SERVER_NAME).map_err(io::Error::other)?;
            let mut conn =
                rustls::ClientConnection::new(settings, name).map_err(io::Error::other)?;
            while conn.is_handshaking() {
                conn.complete_io(&mut stream)?;
            }
            while conn.wants_write() {
                conn.write_tls(&mut stream)?;
            }
            stream.set_read_timeout(Some(ANSWER))?;
            stream.set_write_timeout(Some(ANSWER))?;
            Ok(ByteStream::Tls(Box::new(rustls::StreamOwned::new(
                conn, stream,
            ))))
        }
        None => {
            stream.set_read_timeout(Some(ANSWER))?;
            stream.set_write_timeout(Some(ANSWER))?;
            Ok(ByteStream::Plain(stream))
        }
    }
}

/// Opens one connection of `kind` to `to`, over TLS if there are `roots` to
/// trust, and has one small request answered on it (plus one subscription when
/// `kind` is [`Kind::Sub`]).
fn open_one(
    to: SocketAddr,
    kind: Kind,
    index: usize,
    sub_keys: usize,
    roots: Option<&RootCertStore>,
) -> io::Result<Held> {
    let stream = TcpStream::connect_timeout(&to, CONNECT)?;
    let socket = stream.try_clone()?;
    match kind {
        Kind::Native | Kind::Sub => {
            let config = ClientConfig::default();
            let mut client = match roots {
                Some(roots) => Client::from_stream_tls(
                    stream,
                    SERVER_NAME,
                    roots.clone(),
                    config,
                    Some(CONNECT),
                )?,
                None => Client::from_stream(stream, config)?,
            };
            client.set_read_timeout(Some(ANSWER))?;
            echo(&mut client, Bytes::from_static(SMALL))?;
            let (sub_id, on_target_key) = if kind == Kind::Sub {
                let key = sub_key(index, sub_keys);
                let (id, reply) = client.subscribe(key)?;
                if !matches!(reply, Reply::Subscribed { .. }) {
                    return Err(io::Error::other(format!("subscribe failed: {reply:?}")));
                }
                let on_target = sub_keys <= 1 || index.is_multiple_of(sub_keys);
                (Some(id), on_target)
            } else {
                (None, false)
            };
            Ok(Held {
                client: Some(ConnClient::Native(Box::new(client))),
                socket,
                sub_id,
                on_target_key,
            })
        }
        Kind::Http1 => {
            let stream = wrap_stream(stream, roots, ALPN_HTTP1)?;
            let mut client = Http1Client { stream };
            client.echo(SMALL)?;
            Ok(Held {
                client: Some(ConnClient::Http1(client)),
                socket,
                sub_id: None,
                on_target_key: false,
            })
        }
        Kind::Ws => {
            let stream = wrap_stream(stream, roots, ALPN_HTTP1)?;
            let mut client = WsClient::connect(stream)?;
            client.echo(Bytes::from_static(SMALL))?;
            Ok(Held {
                client: Some(ConnClient::Ws(client)),
                socket,
                sub_id: None,
                on_target_key: false,
            })
        }
        Kind::Mqtt => {
            if roots.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "MQTT runs over plain TCP, without --cert",
                ));
            }
            stream.set_nodelay(true)?;
            stream.set_read_timeout(Some(ANSWER))?;
            stream.set_write_timeout(Some(ANSWER))?;
            let mut client = MqttClient::connect(stream)?;
            client.echo(SMALL)?;
            Ok(Held {
                client: Some(ConnClient::Mqtt(client)),
                socket,
                sub_id: None,
                on_target_key: false,
            })
        }
    }
}

/// Shared dial parameters passed to holder worker threads.
#[derive(Clone, Copy)]
struct DialPlan<'a> {
    to: &'a [SocketAddr],
    kind: Kind,
    sub_keys: usize,
    roots: Option<&'a RootCertStore>,
    retries: usize,
}

/// Whether `err` is a transient connection refusal or reset suitable for a
/// storm retry when more clients connect at once than the listen backlog.
fn is_retryable_storm_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::TimedOut
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::WouldBlock
    )
}

/// Opens `count` connections, one at a time, to the addresses of `plan.to` in
/// turn from `first`, assigning subscriber indices from `offset`. Returns the
/// opened connections, how many transient attempts were refused and retried,
/// and why it stopped early if it made fewer than `count`.
fn open(
    plan: DialPlan<'_>,
    first: usize,
    offset: usize,
    count: usize,
    watch: &Watch,
) -> (Vec<Held>, usize, Option<String>) {
    let mut held = Vec::with_capacity(count);
    let mut refused = 0usize;
    if count > 0 && plan.to.is_empty() {
        watch.stop();
        return (held, 0, Some(String::from("no target address")));
    }
    for n in 0..count {
        if watch.stopped() || (n.is_multiple_of(LOOK_EVERY) && watch.low()) {
            break;
        }
        let at = plan.to[(first + n) % plan.to.len()];
        let mut attempt = 0usize;
        loop {
            match open_one(at, plan.kind, offset + n, plan.sub_keys, plan.roots) {
                Ok(one) => {
                    held.push(one);
                    break;
                }
                Err(e) if attempt < plan.retries && is_retryable_storm_error(&e) => {
                    refused += 1;
                    attempt += 1;
                    let delay =
                        Duration::from_millis(1u64 << attempt.min(6)).min(STORM_BACKOFF_MAX);
                    std::thread::sleep(delay);
                    if watch.stopped() {
                        return (held, refused, None);
                    }
                }
                Err(e) => {
                    if is_retryable_storm_error(&e) && plan.retries > 0 {
                        refused += 1;
                    }
                    watch.stop();
                    return (held, refused, Some(format!("a connection to {at}: {e}")));
                }
            }
        }
    }
    (held, refused, None)
}

/// Has every connection of `held` carry one request of `bytes` bytes and
/// its answer, and drops its client unless it is to `keep` it. Returns how
/// many did, how many failed, and the first failure.
fn exchange(
    held: &mut [Held],
    bytes: usize,
    keep: bool,
    watch: &Watch,
) -> (usize, usize, Option<String>) {
    let payload = Bytes::from(vec![0x5a; bytes]);
    let (mut done, mut failed, mut first) = (0, 0, None);
    for (n, one) in held.iter_mut().enumerate() {
        if watch.stopped() || (n.is_multiple_of(LOOK_EVERY) && watch.low()) {
            break;
        }
        let Some(mut client) = one.client.take() else {
            continue;
        };
        match client.echo(payload.clone()) {
            Ok(()) => {
                done += 1;
                if keep {
                    one.client = Some(client);
                }
            }
            Err(e) => {
                failed += 1;
                first.get_or_insert_with(|| e.to_string());
                if failed >= MOST_FAILURES {
                    watch.stop();
                }
            }
        }
    }
    (done, failed, first)
}

/// Reads one push of `expected_len` bytes on every connection in `part` that
/// subscribes to the target key.
fn drain_pushes(
    part: &mut [Held],
    expected_len: usize,
    watch: &Watch,
) -> (usize, usize, Option<String>) {
    let (mut got, mut failed, mut first) = (0usize, 0usize, None);
    for (idx, one) in part.iter_mut().enumerate() {
        if !one.on_target_key {
            continue;
        }
        if watch.stopped() || (idx.is_multiple_of(LOOK_EVERY) && watch.low()) {
            let skipped = part[idx..].iter().filter(|h| h.on_target_key).count();
            failed += skipped;
            break;
        }
        let Some(sub_id) = one.sub_id else {
            failed += 1;
            first.get_or_insert_with(|| String::from("subscriber missing subscription id"));
            continue;
        };
        let Some(ConnClient::Native(client)) = one.client.as_mut() else {
            failed += 1;
            first.get_or_insert_with(|| String::from("subscriber client is gone"));
            continue;
        };
        let res = match client.recv() {
            Ok(outbound) if outbound.request != sub_id => Err(io::Error::other(format!(
                "unexpected reply id {} for subscription {sub_id}",
                outbound.request
            ))),
            Ok(outbound) => match outbound.reply {
                Reply::Push { body, .. } if body.len() == expected_len => Ok(()),
                Reply::Push { body, .. } => Err(io::Error::other(format!(
                    "a push of {} bytes for a publish of {expected_len}",
                    body.len()
                ))),
                other => Err(io::Error::other(format!("expected push, got {other:?}"))),
            },
            Err(e) => Err(e),
        };
        match res {
            Ok(()) => got += 1,
            Err(e) => {
                failed += 1;
                first.get_or_insert_with(|| e.to_string());
                if failed >= MOST_FAILURES {
                    watch.stop();
                }
            }
        }
    }
    (got, failed, first)
}

/// Runs `rounds` publish commits on the target key, waiting until every
/// subscribed connection receives each push, and prints commit-to-last-push
/// latency and server processor time per delivered push.
fn run_delivery(
    held: &mut [Held],
    rounds: usize,
    sub_keys: usize,
    threads: usize,
    pid: Option<u32>,
    watch: &Watch,
) -> (usize, usize) {
    let target = target_sub_key(sub_keys);
    let subs = held
        .iter()
        .filter(|one| one.on_target_key && one.sub_id.is_some())
        .count();
    if subs == 0 {
        println!("delivery: no subscribers on key {target}");
        return (0, 0);
    }
    let Some(pub_idx) = held
        .iter()
        .position(|one| matches!(one.client, Some(ConnClient::Native(_))))
    else {
        println!("delivery failed: no open native client to publish from");
        return (0, rounds.saturating_mul(subs));
    };
    let before = sample("before the delivery", pid);
    let mut round_times = Vec::with_capacity(rounds);
    let (mut delivered, mut failed) = (0usize, 0usize);
    let mut first_err: Option<String> = None;
    let chunk = held.len().div_ceil(threads).max(1);
    for r in 0..rounds {
        if watch.stopped() || watch.low() {
            failed += (rounds - r).saturating_mul(subs);
            break;
        }
        let published = match held[pub_idx].client.as_mut() {
            Some(ConnClient::Native(client)) => {
                match client.command("publish", target, Bytes::from_static(SMALL)) {
                    Ok(Reply::Accepted { .. }) => Ok(()),
                    Ok(other) => Err(io::Error::other(format!("publish not accepted: {other:?}"))),
                    Err(e) => Err(e),
                }
            }
            _ => Err(io::Error::other("publisher client is gone")),
        };
        if let Err(e) = published {
            failed += (rounds - r).saturating_mul(subs);
            first_err.get_or_insert_with(|| e.to_string());
            watch.stop();
            break;
        }
        let committed = Instant::now();
        let results: Vec<(usize, usize, Option<String>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = held
                .chunks_mut(chunk)
                .map(|part| scope.spawn(move || drain_pushes(part, SMALL.len(), watch)))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a thread of the holder panicked"))
                .collect()
        });
        let elapsed = committed.elapsed();
        let mut round_failed = 0usize;
        for (got, errs, why) in results {
            delivered += got;
            round_failed += errs;
            if let Some(why) = why {
                first_err.get_or_insert(why);
            }
        }
        failed += round_failed;
        if round_failed == 0 {
            round_times.push(u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX));
        }
    }
    let after = sample("after the delivery", pid);
    if let Some(why) = first_err {
        println!("a delivery failed: {why}");
    }
    round_times.sort_unstable();
    println!(
        "delivery: {} of {} publish(es) on key {target} fanned out to {subs} subscribers \
         ({delivered} pushes received) in {:.2} s; commit-to-last-push in microseconds: p50 \
         {:.1}, p99 {:.1}, the longest {:.1}; {failed} failed",
        round_times.len(),
        rounds,
        after.at.duration_since(before.at).as_secs_f64(),
        part_of(&round_times, 0.5),
        part_of(&round_times, 0.99),
        part_of(&round_times, 1.0)
    );
    processor_each(
        "over the delivery",
        &before,
        &after,
        delivered,
        "a delivery",
    );
    (delivered, failed)
}

/// Background active connection sending periodic requests while the holder
/// opens, exchanges and holds connections. Joins cleanly on drop.
struct ProbeHandle {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<(usize, usize, Option<String>)>>,
}

impl ProbeHandle {
    fn start(
        to: SocketAddr,
        kind: Kind,
        roots: Option<&RootCertStore>,
        interval: Duration,
        watch: Arc<Watch>,
    ) -> io::Result<ProbeHandle> {
        let probe_kind = if kind == Kind::Sub {
            Kind::Native
        } else {
            kind
        };
        let mut held = open_one(to, probe_kind, 0, 1, roots)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let (mut answered, mut failed, mut why) = (0usize, 0usize, None);
            loop {
                match held.client.as_mut() {
                    Some(client) => match client.echo(Bytes::from_static(SMALL)) {
                        Ok(()) => answered += 1,
                        Err(e) => {
                            failed += 1;
                            why.get_or_insert_with(|| e.to_string());
                            watch.stop();
                            break;
                        }
                    },
                    None => {
                        failed += 1;
                        why.get_or_insert_with(|| String::from("probe client is gone"));
                        watch.stop();
                        break;
                    }
                }
                let next = Instant::now() + interval;
                while !stop_flag.load(Ordering::Relaxed) && !watch.stopped() {
                    let left = next.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        break;
                    }
                    std::thread::sleep(left.min(PROBE_TICK));
                }
                if stop_flag.load(Ordering::Relaxed) || watch.stopped() {
                    break;
                }
            }
            (answered, failed, why)
        });
        Ok(ProbeHandle {
            stop,
            thread: Some(thread),
        })
    }

    fn finish(mut self) -> (usize, usize, Option<String>) {
        self.stop.store(true, Ordering::Relaxed);
        match self.thread.take() {
            Some(handle) => handle
                .join()
                .unwrap_or_else(|_| (0, 1, Some(String::from("probe thread panicked")))),
            None => (0, 0, None),
        }
    }
}

impl Drop for ProbeHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// How a held connection stands at the end of a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// Open, and the server has sent nothing since the last answer.
    Open,
    /// The server has sent something nobody asked for, or ended its side.
    Over,
}

/// Looks at a held connection without waiting for it.
fn end_of(socket: &TcpStream) -> End {
    if socket.set_nonblocking(true).is_err() {
        return End::Over;
    }
    let mut byte = [0u8; 1];
    let mut socket = socket;
    match socket.read(&mut byte) {
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => End::Open,
        _ => End::Over,
    }
}

/// Drains unsolicited server WebSocket Ping control frames (`0x89`, unmasked,
/// payload length `<= 125`) from a non-blocking reader so `--idle-sweep` does
/// not count a live connection answering or ignoring a keep-alive ping as
/// closed. Close frames (`0x8`), EOF, errors, and unexpected non-Ping frames
/// count as [`End::Over`].
fn ws_end_from_reader(reader: &mut impl Read) -> End {
    let mut buf = [0u8; 256];
    let mut skip = 0usize;
    let mut pending_b0: Option<u8> = None;
    for _ in 0..32 {
        match reader.read(&mut buf) {
            Ok(0) => return End::Over,
            Ok(n) => {
                let mut i = 0;
                while i < n {
                    if skip > 0 {
                        let take = skip.min(n - i);
                        skip -= take;
                        i += take;
                        continue;
                    }
                    let b0 = match pending_b0.take() {
                        Some(first) => first,
                        None => {
                            let first = buf[i];
                            i += 1;
                            if i == n {
                                pending_b0 = Some(first);
                                break;
                            }
                            first
                        }
                    };
                    let b1 = buf[i];
                    i += 1;
                    let masked = (b1 & 0x80) != 0;
                    let len = (b1 & 0x7f) as usize;
                    if b0 == 0x89 && !masked && len <= 125 {
                        skip = len;
                    } else {
                        // Close frame (opcode 0x8) or unexpected non-Ping frame.
                        return End::Over;
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return End::Open,
            Err(_) => return End::Over,
        }
    }
    End::Open
}

/// Checks whether a held WebSocket connection was actually closed during
/// `--idle-sweep`, ignoring unsolicited server keep-alive Ping frames.
fn ws_end_after_sweep(one: &mut Held) -> End {
    if one.socket.set_nonblocking(true).is_err() {
        return End::Over;
    }
    if let Some(ConnClient::Ws(ws)) = one.client.as_mut() {
        let mut reader = ws.pending.as_slice().chain(&mut ws.stream);
        ws_end_from_reader(&mut reader)
    } else {
        let mut socket = &one.socket;
        ws_end_from_reader(&mut socket)
    }
}

/// What a run of the holder came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The connections made, each with its small request answered.
    pub made: usize,
    /// The connections that carried the exchange.
    pub exchanged: usize,
    /// The connections that were not made, and the exchanges, deliveries,
    /// pings, busy requests, or probes that failed.
    pub failed: usize,
    /// The connections still open at the end, with nothing from the server
    /// that was not asked for.
    pub open: usize,
    /// Whether the holder gave up because the machine's memory ran low.
    pub gave_up: bool,
    /// The handshakes of `--handshakes` that resumed a session.
    pub resumed: usize,
    /// The pings of `--pings` that were answered.
    pub pinged: usize,
    /// The connections that were made again after the storm of `--storm`.
    pub returned: usize,
    /// The transient connect attempts refused or reset during `--storm` when
    /// `--storm-retries` is enabled.
    pub storm_refused: usize,
    /// The pushes received during `--delivery`.
    pub delivered: usize,
    /// The held connections closed by the server during `--idle-sweep`.
    pub swept: usize,
    /// The requests answered by the background `--probe-interval` connection.
    pub probed: usize,
}

/// How many of `count` things the thread `thread` of `threads` takes, when
/// they share them as evenly as can be.
fn share(count: usize, threads: usize, thread: usize) -> usize {
    count / threads + usize::from(thread < count % threads)
}

/// Starting global index for `thread` when `count` connections are split with
/// [`share`].
fn share_offset(count: usize, threads: usize, thread: usize) -> usize {
    (0..thread).map(|t| share(count, threads, t)).sum()
}

/// Waits `time`, looking at the machine's memory every second, and says
/// whether it stayed above the floor.
fn wait(time: Duration, watch: &Watch) -> bool {
    let until = Instant::now() + time;
    loop {
        if watch.low() {
            return false;
        }
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(Duration::from_secs(1)));
    }
}

/// Opens the connections that `options` ask for, holds them, and prints
/// what the server's process held and used at each step.
pub fn hold(options: &HoldOptions) -> Outcome {
    let mut outcome = Outcome::default();
    let pid = options.server_pid;
    let to: Vec<String> = options.to.iter().map(ToString::to_string).collect();
    println!(
        "zero-rs {}: connections: the holder opens {} connections of {} over \
         {} to {}, from {} threads",
        env!("CARGO_PKG_VERSION"),
        options.count,
        options.kind.describe(),
        carrier(options.cert.is_some()),
        to.join(", "),
        options.threads
    );
    if options.kind == Kind::Mqtt && options.cert.is_some() {
        println!("not started: MQTT runs over plain TCP, without --cert");
        outcome.failed = options.count.max(1);
        return outcome;
    }
    let roots = match options.cert.as_deref().map(roots).transpose() {
        Ok(roots) => roots,
        Err(e) => {
            println!("not started: the server's certificate: {e}");
            outcome.failed = options.count;
            return outcome;
        }
    };
    // A client of TLS says that it is leaving when it is dropped, so over
    // TLS every client is kept, and so are those that send pings or receive
    // subscription deliveries.
    let keep = roots.is_some() || options.pings > 0 || options.delivery > 0;
    let sub_keys = options.sub_keys.max(1);
    if let Some(mb) = available_mb()
        && mb < options.start_mb
    {
        println!(
            "not started: the machine has {mb} MB available, under the {} it is to start with",
            options.start_mb
        );
        outcome.gave_up = true;
        return outcome;
    }
    let watch = Arc::new(Watch::new(options.floor_mb));
    let gave_up = |watch: &Watch| {
        println!(
            "gave up: the memory available on the machine fell to {} MB, under the floor of {}",
            watch.lowest_mb.load(Ordering::Relaxed),
            watch.floor_mb
        );
    };

    // The busy connections come first, so that the same ones are measured
    // with none held and with all of them held. For `sub`, busy connections do
    // not subscribe so fan-out publishes do not mix into their query stream.
    let busy_kind = if options.kind == Kind::Sub {
        Kind::Native
    } else {
        options.kind
    };
    let mut busy_ones = Vec::with_capacity(options.busy);
    for n in 0..options.busy {
        match open_one(
            options.to[n % options.to.len()],
            busy_kind,
            0,
            1,
            roots.as_ref(),
        ) {
            Ok(one) => busy_ones.push(one),
            Err(e) => {
                println!("not made: a busy connection: {e}");
                outcome.failed += 1;
                return outcome;
            }
        }
    }
    outcome.failed += busy(
        "with none held",
        &mut busy_ones,
        options.busy_time,
        pid,
        &watch,
    );
    let probe = match (options.probe_interval, options.to.first().copied()) {
        (Some(interval), Some(first_to)) => match ProbeHandle::start(
            first_to,
            options.kind,
            roots.as_ref(),
            interval,
            Arc::clone(&watch),
        ) {
            Ok(handle) => Some(handle),
            Err(e) => {
                println!("not made: probe connection: {e}");
                outcome.failed += 1;
                return outcome;
            }
        },
        (Some(_), None) => {
            println!("not made: probe connection: no target address");
            outcome.failed += 1;
            return outcome;
        }
        (None, _) => None,
    };
    let finish_probe = |probe: Option<ProbeHandle>, outcome: &mut Outcome| {
        if let Some(handle) = probe {
            let (answered, failed, why) = handle.finish();
            outcome.probed = answered;
            outcome.failed += failed;
            if let Some(why) = why {
                println!("probe failed: {why}");
            }
            println!("probe: {answered} requests answered, {failed} failed");
        }
    };
    let start = sample("no connection", pid);

    // Open them.
    let opening = Instant::now();
    let threads = options.threads.min(options.count.max(1));
    let open_plan = DialPlan {
        to: &options.to,
        kind: options.kind,
        sub_keys,
        roots: roots.as_ref(),
        retries: 0,
    };
    let opened: Vec<(Vec<Held>, usize, Option<String>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|thread| {
                let watch = watch.as_ref();
                let count = share(options.count, threads, thread);
                let offset = share_offset(options.count, threads, thread);
                scope.spawn(move || open(open_plan, thread, offset, count, watch))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("a thread of the holder panicked"))
            .collect()
    });
    let took = opening.elapsed();
    let opened_at = sample("opened", pid);
    let mut held = Vec::with_capacity(options.count);
    for (made, _, why) in opened {
        held.extend(made);
        if let Some(why) = why {
            println!("not made: {why}");
        }
    }
    outcome.made = held.len();
    outcome.failed += options.count - held.len();
    println!(
        "connections: made {} of {} in {:.2} s, {:.0} a second, each with one request of {} \
         bytes answered",
        outcome.made,
        options.count,
        took.as_secs_f64(),
        outcome.made as f64 / took.as_secs_f64().max(1e-9),
        SMALL.len()
    );
    processor_each(
        "while they were made",
        &start,
        &opened_at,
        outcome.made,
        "a connection made",
    );
    if !wait(options.settle, &watch) {
        finish_probe(probe, &mut outcome);
        gave_up(&watch);
        outcome.gave_up = true;
        return outcome;
    }
    let fresh = sample("fresh", pid);
    memory_each("fresh", &start, &fresh, outcome.made);
    processor_each(
        "while they were held and said nothing",
        &opened_at,
        &fresh,
        0,
        "",
    );

    // The exchange.
    if options.exchange > 0 && outcome.made > 0 {
        let exchanging = Instant::now();
        let chunk = outcome.made.div_ceil(threads);
        let exchanged: Vec<(usize, usize, Option<String>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = held
                .chunks_mut(chunk)
                .map(|part| {
                    let watch = watch.as_ref();
                    scope.spawn(move || exchange(part, options.exchange, keep, watch))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a thread of the holder panicked"))
                .collect()
        });
        let took = exchanging.elapsed();
        let after = sample("exchanged", pid);
        let mut failed = 0;
        for (done, failures, why) in exchanged {
            outcome.exchanged += done;
            failed += failures;
            if let Some(why) = why {
                println!("an exchange failed: {why}");
            }
        }
        outcome.failed += failed;
        println!(
            "exchange: {} connections carried one request of {} bytes and its answer of as \
             many, in {:.2} s; {failed} failed",
            outcome.exchanged,
            options.exchange,
            took.as_secs_f64()
        );
        processor_each(
            "during the exchange",
            &fresh,
            &after,
            outcome.exchanged,
            "an exchange",
        );
        let what = format!("after one exchange of {} bytes each way", options.exchange);
        if watch.low() {
            // What was read as the exchange stopped is all there is: the
            // connections that carried it, against those that were open.
            memory_each(
                &format!("{what}, on {} of them", outcome.exchanged),
                &start,
                &after,
                outcome.made,
            );
            finish_probe(probe, &mut outcome);
            gave_up(&watch);
            outcome.gave_up = true;
            return outcome;
        }
        if !wait(options.settle, &watch) {
            finish_probe(probe, &mut outcome);
            gave_up(&watch);
            outcome.gave_up = true;
            return outcome;
        }
        let settled = sample("after the exchange", pid);
        if outcome.exchanged == outcome.made {
            memory_each(&what, &start, &settled, outcome.made);
        } else {
            memory_each(
                &format!("{what}, on {} of them", outcome.exchanged),
                &start,
                &settled,
                outcome.made,
            );
        }
    }

    // Hold them a while longer.
    if !options.hold.is_zero() {
        let before = sample("held", pid);
        if !wait(options.hold, &watch) {
            finish_probe(probe, &mut outcome);
            gave_up(&watch);
            outcome.gave_up = true;
            return outcome;
        }
        let idle = sample("held longer", pid);
        memory_each(
            &format!("after {:?} more with nothing said", options.hold),
            &start,
            &idle,
            outcome.made,
        );
        processor_each(
            "while they were held and said nothing",
            &before,
            &idle,
            0,
            "",
        );
    }

    // Subscriber fan-out delivery (`--kind sub --delivery R`).
    if options.delivery > 0 && outcome.made > 0 {
        let (delivered, failed) =
            run_delivery(&mut held, options.delivery, sub_keys, threads, pid, &watch);
        outcome.delivered = delivered;
        outcome.failed += failed;
    }

    // The busy connections again, beside all that are held.
    outcome.failed += busy(
        &format!("with {} held", outcome.made),
        &mut busy_ones,
        options.busy_time,
        pid,
        &watch,
    );

    // A ping on every connection in turn.
    if options.pings > 0 && outcome.made > 0 {
        let before = sample("before the pings", pid);
        let chunk = outcome.made.div_ceil(threads);
        let pinged: Vec<(Vec<u64>, usize, Option<String>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = held
                .chunks_mut(chunk)
                .map(|part| {
                    let watch = watch.as_ref();
                    scope.spawn(move || ping_rounds(part, options.pings, watch))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a thread of the holder panicked"))
                .collect()
        });
        let after = sample("after the pings", pid);
        let (mut took, mut failed) = (Vec::new(), 0);
        for (times, failures, why) in pinged {
            took.extend(times);
            failed += failures;
            if let Some(why) = why {
                println!("a ping failed: {why}");
            }
        }
        took.sort_unstable();
        outcome.pinged = took.len();
        outcome.failed += failed;
        println!(
            "pings: {} sent and answered, one on each of {} connections in turn and that {} \
             times over, in {:.2} s, {:.0} a second; an answer took, in microseconds: p50 {:.1}, \
             p99 {:.1}; {failed} failed",
            took.len(),
            outcome.made,
            options.pings,
            after.at.duration_since(before.at).as_secs_f64(),
            took.len() as f64 / after.at.duration_since(before.at).as_secs_f64().max(1e-9),
            part_of(&took, 0.5),
            part_of(&took, 0.99)
        );
        processor_each("over the pings", &before, &after, took.len(), "a ping");
    }

    // Measure busy connections while held silent connections hit the idle timeout.
    if !options.idle_sweep.is_zero() {
        if busy_ones.is_empty() {
            if !wait(options.idle_sweep, &watch) {
                finish_probe(probe, &mut outcome);
                gave_up(&watch);
                outcome.gave_up = true;
                return outcome;
            }
        } else {
            outcome.failed += busy(
                "during the idle sweep",
                &mut busy_ones,
                options.idle_sweep,
                pid,
                &watch,
            );
        }
    }

    finish_probe(probe, &mut outcome);

    outcome.open = held
        .iter_mut()
        .map(|one| {
            if !options.idle_sweep.is_zero() && options.kind == Kind::Ws {
                ws_end_after_sweep(one)
            } else {
                end_of(&one.socket)
            }
        })
        .filter(|&end| end == End::Open)
        .count();
    if !options.idle_sweep.is_zero() {
        outcome.swept = outcome.made.saturating_sub(outcome.open);
        println!(
            "idle sweep: {} of {} held connections were closed within {:.2} s ({} still open)",
            outcome.swept,
            outcome.made,
            options.idle_sweep.as_secs_f64(),
            outcome.open
        );
    }
    println!(
        "at the end: {} of the {} connections are open with nothing from the server unasked; \
         the lowest the machine had available was {} MB",
        outcome.open,
        outcome.made,
        watch.lowest_mb.load(Ordering::Relaxed)
    );

    // The storm: every connection is ended at once and made again.
    if options.storm > 0 && outcome.made > 0 {
        let before = sample("before the storm", pid);
        let own = own_ticks();
        let cut = Instant::now();
        let chunk = held.len().div_ceil(options.storm).max(1);
        let mut parts: Vec<Vec<Held>> = Vec::new();
        while !held.is_empty() {
            parts.push(held.split_off(held.len().saturating_sub(chunk)));
        }
        std::thread::scope(|scope| {
            for part in parts {
                scope.spawn(move || drop(part));
            }
        });
        let ended = cut.elapsed();
        let storm_plan = DialPlan {
            to: &options.to,
            kind: options.kind,
            sub_keys,
            roots: roots.as_ref(),
            retries: options.storm_retries,
        };
        let back: Vec<(Vec<Held>, usize, Option<String>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..options.storm)
                .map(|thread| {
                    let watch = watch.as_ref();
                    let count = share(outcome.made, options.storm, thread);
                    let offset = share_offset(outcome.made, options.storm, thread);
                    scope.spawn(move || open(storm_plan, thread, offset, count, watch))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a thread of the holder panicked"))
                .collect()
        });
        let took = cut.elapsed();
        let after = sample("after the storm", pid);
        for (made, refused, why) in back {
            held.extend(made);
            outcome.storm_refused += refused;
            if let Some(why) = why {
                println!("not made again: {why}");
            }
        }
        outcome.returned = held.len();
        outcome.failed += outcome.made - outcome.returned;
        let making = took.saturating_sub(ended).as_secs_f64().max(1e-9);
        let refused_note = if options.storm_retries > 0 || outcome.storm_refused > 0 {
            format!("; {} attempts refused before retry", outcome.storm_refused)
        } else {
            String::new()
        };
        println!(
            "storm: {} connections were ended at once, which took {:.2} s, and {} of them were \
             made again by {} threads, each with one request of {} bytes answered: all were back \
             {:.2} s after the first was ended, {:.0} a second while they were made; the holder \
             used {} ms of processor time{refused_note}",
            outcome.made,
            ended.as_secs_f64(),
            outcome.returned,
            options.storm,
            SMALL.len(),
            took.as_secs_f64(),
            outcome.returned as f64 / making,
            own_ticks().saturating_sub(own) * TICK_MS
        );
        processor_each(
            "over the storm",
            &before,
            &after,
            outcome.returned,
            "a connection made again",
        );
    }
    drop(held);
    drop(busy_ones);
    outcome
}

/// The processor time this process has used, in ticks, where the system
/// says.
fn own_ticks() -> u64 {
    fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|stat| processor_ticks(&stat))
        .map_or(0, |(user, system)| user + system)
}

/// The time at `part` of the way through `sorted` times in nanoseconds, in
/// microseconds: the median at a half.
fn part_of(sorted: &[u64], part: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (sorted.len() as f64 * part).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1] as f64 / 1000.0
}

/// Sends one ping on every connection of `held` in turn and waits for each
/// answer, `rounds` times over. Returns the times the answers took in
/// nanoseconds, how many pings failed, and the first failure.
fn ping_rounds(
    held: &mut [Held],
    rounds: usize,
    watch: &Watch,
) -> (Vec<u64>, usize, Option<String>) {
    let mut took = Vec::with_capacity(held.len() * rounds);
    let (mut failed, mut first) = (0, None);
    'rounds: for _ in 0..rounds {
        for (n, one) in held.iter_mut().enumerate() {
            if watch.stopped() || (n.is_multiple_of(LOOK_EVERY) && watch.low()) {
                break 'rounds;
            }
            let Some(client) = one.client.as_mut() else {
                continue;
            };
            match client.ping() {
                Ok(time) => took.push(u64::try_from(time.as_nanos()).unwrap_or(u64::MAX)),
                Err(e) => {
                    failed += 1;
                    first.get_or_insert_with(|| e.to_string());
                    if failed >= MOST_FAILURES {
                        watch.stop();
                        break 'rounds;
                    }
                }
            }
        }
    }
    (took, failed, first)
}

/// Sends small requests on `client` one at a time for `time` from when its
/// thread first runs, and returns how long each answer took in
/// nanoseconds, and what ended them early if anything did.
fn busy_one(client: &mut ConnClient, time: Duration, watch: &Watch) -> (Vec<u64>, Option<String>) {
    let mut took = Vec::new();
    // The connection's clock starts when its thread first runs, and its
    // first request goes out at that instant.
    let mut now = Instant::now();
    let until = now + time;
    while now < until && !watch.stopped() {
        let sent = Instant::now();
        if let Err(e) = client.echo(Bytes::from_static(SMALL)) {
            return (took, Some(e.to_string()));
        }
        took.push(u64::try_from(sent.elapsed().as_nanos()).unwrap_or(u64::MAX));
        now = Instant::now();
    }
    (took, None)
}

/// Has every connection of `busy` send small requests one at a time for
/// `time`, each from a thread of its own, and prints how long the answers
/// took and the server's processor time for a request. `what` says what the
/// server holds beside them. Returns how many of them failed.
///
/// Each thread's clock starts when the thread first runs, and its first
/// request goes out at that instant: a thread that a busy machine runs late
/// still sends for `time`.
fn busy(what: &str, busy: &mut [Held], time: Duration, pid: Option<u32>, watch: &Watch) -> usize {
    if busy.is_empty() {
        return 0;
    }
    let before = sample(&format!("before the busy ones, {what}"), pid);
    let sent: Vec<(Vec<u64>, Option<String>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = busy
            .iter_mut()
            .map(|one| {
                scope.spawn(move || match one.client.as_mut() {
                    Some(client) => busy_one(client, time, watch),
                    None => (Vec::new(), Some(String::from("its client is gone"))),
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("a thread of the holder panicked"))
            .collect()
    });
    let after = sample(&format!("after the busy ones, {what}"), pid);
    let (mut took, mut failed) = (Vec::new(), 0);
    for (times, why) in sent {
        took.extend(times);
        if let Some(why) = why {
            failed += 1;
            println!("a busy connection failed: {why}");
        }
    }
    took.sort_unstable();
    let seconds = after.at.duration_since(before.at).as_secs_f64().max(1e-9);
    println!(
        "busy, {what}: {} connections sent {} requests of {} bytes, each one at a time, in \
         {seconds:.2} s, {:.0} a second; an answer took, in microseconds: p50 {:.1}, p90 {:.1}, \
         p99 {:.1}, p99.9 {:.1}, the longest {:.1}; {failed} failed",
        busy.len(),
        took.len(),
        SMALL.len(),
        took.len() as f64 / seconds,
        part_of(&took, 0.5),
        part_of(&took, 0.9),
        part_of(&took, 0.99),
        part_of(&took, 0.999),
        part_of(&took, 1.0)
    );
    processor_each(
        &format!("over the busy ones, {what}"),
        &before,
        &after,
        took.len(),
        "a request",
    );
    failed
}

/// Builds TLS client settings trusting `roots` and advertising `alpn`, with
/// hybrid post-quantum `X25519MLKEM768` prioritized first, no client
/// certificate, and no early data.
fn tls_settings_alpn(roots: &RootCertStore, alpn: &[u8]) -> io::Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(zr_transport::pq_crypto_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = vec![alpn.to_vec()];
    Ok(Arc::new(config))
}

/// The settings of a client of TLS made here and not by the client of
/// zero-rs. They are as its own: they trust `roots`, ask for the native
/// protocol, offer `X25519MLKEM768` first, offer no certificate and send no
/// early data.
fn tls_settings(roots: &RootCertStore) -> io::Result<Arc<rustls::ClientConfig>> {
    tls_settings_alpn(roots, ALPN)
}

struct SharedResumption {
    initial_pq: Arc<rustls::ClientConfig>,
    fast_resume: Arc<rustls::ClientConfig>,
    seeded: std::sync::atomic::AtomicBool,
}

fn shared_resumption_settings(roots: &RootCertStore) -> io::Result<SharedResumption> {
    let store = zr_transport::client_session_cache(4096);
    let (initial_pq, fast_resume) =
        zr_transport::fast_resumption_client_config(roots.clone(), &[ALPN], store, false)
            .map_err(io::Error::other)?;
    Ok(SharedResumption {
        initial_pq,
        fast_resume,
        seeded: std::sync::atomic::AtomicBool::new(false),
    })
}

/// Makes one connection to `to` over TLS and ends it once the handshake is
/// over and what the server sends after it, its session tickets, is read.
/// Says whether the handshake resumed an earlier session, and how the two
/// sides agreed to speak.
fn handshake(to: SocketAddr, settings: &Arc<rustls::ClientConfig>) -> io::Result<(bool, String)> {
    let mut stream = TcpStream::connect_timeout(&to, CONNECT)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(CONNECT))?;
    stream.set_write_timeout(Some(CONNECT))?;
    let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).map_err(io::Error::other)?;
    let mut conn =
        rustls::ClientConnection::new(Arc::clone(settings), name).map_err(io::Error::other)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut stream)?;
    }
    while conn.wants_write() {
        conn.write_tls(&mut stream)?;
    }
    // The server sends its tickets when it has the end of the client's
    // handshake. A server that sends none is not waited for long.
    stream.set_read_timeout(Some(TICKETS))?;
    match conn.read_tls(&mut stream) {
        Ok(_) => {
            conn.process_new_packets().map_err(io::Error::other)?;
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ) => {}
        Err(e) => return Err(e),
    }
    let resumed = matches!(conn.handshake_kind(), Some(rustls::HandshakeKind::Resumed));
    let how = format!(
        "{}, {}, key exchange {}",
        conn.protocol_version()
            .map_or_else(|| String::from("no version"), |v| format!("{v:?}")),
        conn.negotiated_cipher_suite()
            .map_or_else(|| String::from("no suite"), |s| format!("{:?}", s.suite())),
        conn.negotiated_key_exchange_group()
            .map_or_else(|| String::from("not known"), |g| format!("{:?}", g.name())),
    );
    conn.send_close_notify();
    let _ = conn.write_tls(&mut stream);
    Ok((resumed, how))
}

/// What the handshakes of one thread came to.
#[derive(Clone, Debug, Default)]
struct Shaken {
    /// The handshakes that were made.
    made: usize,
    /// Those of them that resumed a session.
    resumed: usize,
    /// Those that failed, and the first failure.
    failed: usize,
    why: Option<String>,
    /// How the two sides of the first agreed to speak.
    how: Option<String>,
}

/// Makes `count` handshakes one after another with the addresses of `to` in
/// turn from the one at `first`: with the paired `(initial_pq, fast_resume)`
/// settings in `shared` if there are any, and with new settings for each if not.
fn shake(
    to: &[SocketAddr],
    first: usize,
    count: usize,
    roots: &RootCertStore,
    shared: Option<&SharedResumption>,
    watch: &Watch,
) -> Shaken {
    let mut shaken = Shaken::default();
    for n in 0..count {
        if watch.stopped() || (n.is_multiple_of(LOOK_EVERY) && watch.low()) {
            break;
        }
        let at = to[(first + n) % to.len()];
        let done = match shared {
            Some(pair) => {
                if pair.seeded.load(std::sync::atomic::Ordering::Acquire) {
                    match handshake(at, &pair.fast_resume) {
                        Ok((true, how)) => Ok((true, how)),
                        _ => {
                            let res = handshake(at, &pair.initial_pq);
                            if res.is_ok() {
                                pair.seeded
                                    .store(true, std::sync::atomic::Ordering::Release);
                            }
                            res
                        }
                    }
                } else {
                    let res = handshake(at, &pair.initial_pq);
                    if res.is_ok() {
                        pair.seeded
                            .store(true, std::sync::atomic::Ordering::Release);
                    }
                    res
                }
            }
            None => tls_settings(roots).and_then(|settings| handshake(at, &settings)),
        };
        match done {
            Ok((resumed, how)) => {
                shaken.made += 1;
                shaken.resumed += usize::from(resumed);
                if resumed || shared.is_none() {
                    shaken.how.get_or_insert(how);
                } else if shaken.how.is_none() && count == 1 {
                    shaken.how = Some(how);
                }
            }
            Err(e) => {
                shaken.failed += 1;
                shaken
                    .why
                    .get_or_insert_with(|| format!("a handshake with {at}: {e}"));
                if shaken.failed >= MOST_FAILURES {
                    watch.stop();
                    break;
                }
            }
        }
    }
    shaken
}

/// Makes the handshakes that `options` ask for, each on a connection of its
/// own that is ended at once, and prints the server's processor time for
/// one.
pub fn handshakes(options: &HoldOptions) -> Outcome {
    let mut outcome = Outcome::default();
    let pid = options.server_pid;
    let to: Vec<String> = options.to.iter().map(ToString::to_string).collect();
    println!(
        "zero-rs {}: connections: {} handshakes of TLS with {}, from {} threads, each on a \
         connection that is ended when the handshake is over; {}",
        env!("CARGO_PKG_VERSION"),
        options.handshakes,
        to.join(", "),
        options.threads,
        if options.resume {
            "they share one fast-resume store of sessions (initial X25519MLKEM768, then X25519 + 256-bit PSK)"
        } else {
            "each has settings and a store of sessions of its own, so that none resumes"
        }
    );
    let settings = options
        .cert
        .as_deref()
        .ok_or_else(|| io::Error::other("no --cert"))
        .and_then(roots)
        .and_then(|roots| {
            let shared = if options.resume {
                Some(shared_resumption_settings(&roots)?)
            } else {
                None
            };
            Ok((roots, shared))
        });
    let (roots, shared) = match settings {
        Ok(settings) => settings,
        Err(e) => {
            println!("not started: the server's certificate: {e}");
            outcome.failed = options.handshakes;
            return outcome;
        }
    };
    let watch = Watch::new(options.floor_mb);
    let start = sample("no handshake", pid);
    let began = Instant::now();
    let threads = options.threads.min(options.handshakes.max(1));
    let shaken: Vec<Shaken> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|thread| {
                let (to, roots, shared, watch) = (&options.to, &roots, shared.as_ref(), &watch);
                let count = share(options.handshakes, threads, thread);
                scope.spawn(move || shake(to, thread, count, roots, shared, watch))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("a thread of the holder panicked"))
            .collect()
    });
    let took = began.elapsed();
    let end = sample("handshakes made", pid);
    let mut how = None;
    for one in shaken {
        outcome.made += one.made;
        outcome.resumed += one.resumed;
        outcome.failed += one.failed;
        if let Some(why) = one.why {
            println!("a handshake failed: {why}");
        }
        how = how.or(one.how);
    }
    outcome.open = outcome.made;
    println!(
        "handshakes: made {} of {} in {:.2} s, {:.0} a second; {} of them resumed a session; {} \
         failed; the first: {}",
        outcome.made,
        options.handshakes,
        took.as_secs_f64(),
        outcome.made as f64 / took.as_secs_f64().max(1e-9),
        outcome.resumed,
        outcome.failed,
        how.as_deref().unwrap_or("none")
    );
    processor_each(
        "over the handshakes, each with its connection made and ended",
        &start,
        &end,
        outcome.made,
        "a handshake",
    );
    outcome
}

/// Runs `zr-bench connections`: the server or the holder, as the options
/// say, and ends the process with 0 when the run did all it was asked to,
/// 2 when connections were not made, failed or were ended, 3 when the
/// holder gave up for the machine's memory, and 4 when the set time ran
/// out first.
pub fn run(args: &Args) {
    let role = Role::from_args(args);
    let stop_after = match &role {
        // The server ends by itself in good order. Past that time, with a
        // little more for the connections to be closed, it is ended.
        Role::Serve(options) => options.stop_after + Duration::from_secs(20),
        Role::Hold(options) => options.stop_after,
    };
    std::thread::spawn(move || {
        std::thread::sleep(stop_after);
        println!("stopped: the time of --stop-after ran out");
        std::process::exit(4);
    });
    match role {
        Role::Serve(options) => serve(&options),
        Role::Hold(options) => {
            let outcome = if options.handshakes > 0 {
                handshakes(&options)
            } else {
                hold(&options)
            };
            let closed_unexpectedly = options.idle_sweep.is_zero() && outcome.open < outcome.made;
            let code = if outcome.gave_up {
                3
            } else if outcome.failed > 0 || closed_unexpectedly {
                2
            } else {
                0
            };
            std::process::exit(code);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role(words: &[&str]) -> Role {
        Role::from_args(&Args::from_words(words.iter().map(|w| w.to_string())))
    }

    #[test]
    fn a_query_echo_does_not_know_is_answered_as_unsupported() {
        for name in ["jmap.session", "nope", ""] {
            assert_eq!(
                Echo.decode_query(name, b"{}").err(),
                Some(CodecError::unsupported()),
                "{name}"
            );
        }
        assert_eq!(Echo.decode_query("echo", b"hi"), Ok(b"hi".to_vec()));
    }

    #[test]
    fn a_line_with_listen_is_the_server_and_one_with_to_is_the_holder() {
        let server = role(&[
            "connections",
            "--listen",
            "127.0.0.1:7101,127.0.0.1:7102",
            "--max-connections",
            "200",
            "--idle-timeout",
            "90",
            "--stop-after",
            "30",
        ]);
        assert_eq!(
            server,
            Role::Serve(ServeOptions {
                listen: vec![
                    "127.0.0.1:7101".parse().unwrap(),
                    "127.0.0.1:7102".parse().unwrap()
                ],
                kind: Kind::Native,
                edges: 1,
                max_connections: Some(200),
                idle_timeout: Some(Duration::from_secs(90)),
                stop_after: Duration::from_secs(30),
                cert: None,
                tls_key: TlsKeyKind::EcdsaP256,
            })
        );
        let holder = role(&[
            "connections",
            "--to",
            "127.0.0.1:7101",
            "--count",
            "50",
            "--exchange",
            "65536",
            "--server-pid",
            "77",
        ]);
        let plain = HoldOptions {
            to: vec!["127.0.0.1:7101".parse().unwrap()],
            kind: Kind::Native,
            count: 50,
            threads: 4,
            exchange: 65536,
            server_pid: Some(77),
            settle: Duration::from_secs(5),
            hold: Duration::ZERO,
            start_mb: 12 * 1024,
            floor_mb: 8 * 1024,
            stop_after: Duration::from_secs(600),
            cert: None,
            handshakes: 0,
            resume: false,
            pings: 0,
            busy: 0,
            busy_time: Duration::from_secs(10),
            storm: 0,
            storm_retries: 0,
            delivery: 0,
            sub_keys: 1,
            idle_sweep: Duration::ZERO,
            probe_interval: None,
        };
        assert_eq!(holder, Role::Hold(plain.clone()));
        // Handshakes are counted by their own option, and need no --count.
        let shaker = role(&[
            "connections",
            "--to",
            "127.0.0.1:7101",
            "--cert",
            "server.der",
            "--handshakes",
            "300",
            "--resume",
            "1",
        ]);
        assert_eq!(
            shaker,
            Role::Hold(HoldOptions {
                count: 0,
                exchange: 0,
                server_pid: None,
                cert: Some(PathBuf::from("server.der")),
                handshakes: 300,
                resume: true,
                ..plain
            })
        );
    }

    #[test]
    #[should_panic(expected = "--handshakes 5: handshakes are of TLS")]
    fn handshakes_without_a_certificate_to_trust_are_refused() {
        role(&["connections", "--to", "127.0.0.1:7101", "--handshakes", "5"]);
    }

    /// A file of this test process alone, for a server's certificate.
    fn cert_file(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("zr-connections-{}-{name}.der", std::process::id()))
    }

    /// A server of `kind` at two addresses of this machine, over TLS if there
    /// is a file for its certificate.
    fn serving_kind(kind: Kind, cert: Option<PathBuf>) -> Serving {
        Serving::start(&ServeOptions {
            listen: vec![
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ],
            kind,
            edges: 1,
            max_connections: Some(256),
            idle_timeout: None,
            stop_after: Duration::from_secs(60),
            cert,
            tls_key: TlsKeyKind::EcdsaP256,
        })
        .expect("the server starts")
    }

    /// A native server at two addresses of this machine, over TLS if there is a
    /// file for its certificate.
    fn serving(cert: Option<PathBuf>) -> Serving {
        serving_kind(Kind::Native, cert)
    }

    /// A holder of `count` connections to `to` that waits for nothing and
    /// reads no process.
    fn holder(to: Vec<SocketAddr>, count: usize) -> HoldOptions {
        HoldOptions {
            to,
            kind: Kind::Native,
            count,
            threads: 3,
            exchange: 0,
            server_pid: None,
            settle: Duration::from_millis(50),
            hold: Duration::ZERO,
            start_mb: 0,
            floor_mb: 0,
            stop_after: Duration::from_secs(60),
            cert: None,
            handshakes: 0,
            resume: false,
            pings: 0,
            busy: 0,
            busy_time: Duration::from_secs(10),
            storm: 0,
            storm_retries: 0,
            delivery: 0,
            sub_keys: 1,
            idle_sweep: Duration::ZERO,
            probe_interval: None,
        }
    }

    /// Waits until the server holds no connection, and says what it counted.
    fn emptied(serving: &Serving) -> Holding {
        let deadline = Instant::now() + Duration::from_secs(10);
        while serving.holding().connections > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        serving.holding()
    }

    #[test]
    fn connections_over_tls_are_held_with_their_clients_and_counted_as_the_native_protocol() {
        let file = cert_file("held");
        let serving = serving(Some(file.clone()));
        let outcome = hold(&HoldOptions {
            exchange: 60_000,
            cert: Some(file.clone()),
            ..holder(serving.at(), 30)
        });
        assert_eq!(
            outcome,
            Outcome {
                made: 30,
                exchanged: 30,
                failed: 0,
                open: 30,
                gave_up: false,
                resumed: 0,
                pinged: 0,
                returned: 0,
                storm_refused: 0,
                delivered: 0,
                swept: 0,
                probed: 0,
            }
        );
        let now = emptied(&serving);
        assert_eq!(now.connections, 0);
        assert_eq!(now.requests, 60);
        serving.stop();
        let _ = fs::remove_file(file);
    }

    #[test]
    fn busy_connections_send_before_and_beside_the_held_ones_which_are_pinged_and_come_back() {
        let file = cert_file("stormed");
        for cert in [None, Some(file.clone())] {
            let serving = serving(cert.clone());
            let outcome = hold(&HoldOptions {
                cert,
                pings: 3,
                busy: 2,
                busy_time: Duration::from_millis(100),
                storm: 5,
                ..holder(serving.at(), 40)
            });
            assert_eq!(
                outcome,
                Outcome {
                    made: 40,
                    exchanged: 0,
                    failed: 0,
                    open: 40,
                    gave_up: false,
                    resumed: 0,
                    pinged: 120,
                    returned: 40,
                    storm_refused: 0,
                    delivered: 0,
                    swept: 0,
                    probed: 0,
                }
            );
            let now = emptied(&serving);
            assert_eq!(now.connections, 0);
            // Each of the 42 connections and each of the 40 made again had a
            // small request answered, and the busy ones sent more, twice.
            assert!(now.requests > 82 + 2, "{now:?}");
            serving.stop();
        }
        let _ = fs::remove_file(file);
    }

    #[test]
    fn the_time_part_of_the_way_through_is_one_that_was_measured() {
        let times = [1_000, 2_000, 3_000, 4_000];
        assert_eq!(part_of(&times, 0.5), 2.0);
        assert_eq!(part_of(&times, 0.99), 4.0);
        assert_eq!(part_of(&times, 1.0), 4.0);
        assert_eq!(part_of(&times, 0.0), 1.0);
        assert_eq!(part_of(&[], 0.5), 0.0);
    }

    #[test]
    fn a_holder_that_does_not_trust_the_certificate_makes_no_connection() {
        let (file, other) = (cert_file("own"), cert_file("other"));
        let serving = serving(Some(file.clone()));
        // The certificate of another server, made the same way.
        certificate(&other, TlsKeyKind::EcdsaP256).expect("a certificate");
        let outcome = hold(&HoldOptions {
            cert: Some(other.clone()),
            threads: 1,
            ..holder(serving.at(), 3)
        });
        assert_eq!(outcome.made, 0);
        assert_eq!(outcome.failed, 3);
        serving.stop();
        let _ = fs::remove_file(file);
        let _ = fs::remove_file(other);
    }

    #[test]
    fn handshakes_with_settings_of_their_own_resume_none_and_those_that_share_a_store_resume() {
        let file = cert_file("shaken");
        let serving = serving(Some(file.clone()));
        let options = HoldOptions {
            cert: Some(file.clone()),
            handshakes: 12,
            threads: 1,
            ..holder(serving.at(), 0)
        };
        let full = handshakes(&options);
        assert_eq!((full.made, full.resumed, full.failed), (12, 0, 0));
        let resumed = handshakes(&HoldOptions {
            resume: true,
            ..options
        });
        // The first has no session to resume.
        assert_eq!((resumed.made, resumed.resumed, resumed.failed), (12, 11, 0));
        let now = emptied(&serving);
        assert_eq!(now.connections, 0);
        assert_eq!(now.requests, 0);
        serving.stop();
        let _ = fs::remove_file(file);
    }

    #[test]
    #[should_panic(expected = "--count 20001: more than 20000 for each of the 1 addresses")]
    fn more_connections_than_one_address_reaches_are_refused() {
        role(&["connections", "--to", "127.0.0.1:7101", "--count", "20001"]);
    }

    #[test]
    #[should_panic(expected = "--count: an option of the holder")]
    fn an_option_of_the_holder_on_the_line_of_the_server_is_refused() {
        role(&["connections", "--listen", "127.0.0.1:7101", "--count", "5"]);
    }

    #[test]
    fn the_files_of_proc_are_read_as_linux_writes_them() {
        let status =
            "Name:\tzr-bench\nVmHWM:\t   9000 kB\nVmRSS:\t    8124 kB\nRssAnon:\t 3000 kB\n";
        assert_eq!(field(status, "VmRSS"), Some(8124));
        assert_eq!(field(status, "RssAnon"), Some(3000));
        assert_eq!(field(status, "Vm"), None);
        assert_eq!(field(status, "VmSwap"), None);
        // A name with a space and a bracket in it, then the state and the
        // fields up to the two times.
        let stat = "4242 (zr bench) x) S 1 4242 4242 0 -1 4194560 951 0 3 0 17 29 0 0 20 0 9 0";
        assert_eq!(processor_ticks(stat), Some((17, 29)));
        assert_eq!(processor_ticks("4242 (zr-bench) S 1 2"), None);
        let sockstat =
            "sockets: used 211\nTCP: inuse 13 orphan 0 tw 2 alloc 15 mem 7\nUDP: inuse 4 mem 1\n";
        assert_eq!(word_after(sockstat, "TCP:", "inuse"), Some(13));
        assert_eq!(word_after(sockstat, "TCP:", "alloc"), Some(15));
        assert_eq!(word_after(sockstat, "TCP:", "mem"), Some(7));
        assert_eq!(word_after(sockstat, "RAW:", "inuse"), None);
    }

    #[test]
    fn the_threads_share_the_connections_evenly_and_leave_none_out() {
        for (count, threads) in [(10, 4), (3, 4), (0, 2), (100_000, 7)] {
            let shares: Vec<usize> = (0..threads).map(|t| share(count, threads, t)).collect();
            assert_eq!(shares.iter().sum::<usize>(), count);
            assert!(shares.iter().max().unwrap() - shares.iter().min().unwrap() <= 1);
        }
    }

    #[test]
    fn connections_are_held_through_an_exchange_and_counted_by_the_server() {
        let serving = serving(None);
        let to = serving.at();
        assert_eq!(to.len(), 2);
        let outcome = hold(&HoldOptions {
            exchange: 64 * 1024,
            ..holder(to, 60)
        });
        assert_eq!(
            outcome,
            Outcome {
                made: 60,
                exchanged: 60,
                failed: 0,
                open: 60,
                gave_up: false,
                resumed: 0,
                pinged: 0,
                returned: 0,
                storm_refused: 0,
                delivered: 0,
                swept: 0,
                probed: 0,
            }
        );
        // The holder's connections are closed by now: the server sees them
        // go within a moment.
        let now = emptied(&serving);
        assert_eq!(now.connections, 0);
        assert_eq!(now.requests, 120);
        serving.stop();
    }

    #[test]
    fn unknown_commands_are_answered_as_unsupported_and_publish_is_accepted() {
        for name in ["other", "deposit", ""] {
            assert_eq!(
                Echo.decode_command(name, b"x").err(),
                Some(CodecError::unsupported()),
                "{name}"
            );
        }
        assert_eq!(
            Echo.decode_command("publish", b"note"),
            Ok(b"note".to_vec())
        );
        let mut published = zr_core::PublishBuf::new();
        Echo.publish(
            b"k",
            &b"note".to_vec(),
            &mut zr_core::Publish::new(&mut published),
        );
        assert_eq!(
            published.iter().collect::<Vec<_>>(),
            vec![(b"k".as_slice(), b"note".as_slice())]
        );
    }

    #[test]
    fn protocol_kinds_and_delivery_sweep_probe_options_are_parsed() {
        for (text, expected) in [
            ("native", Kind::Native),
            ("http1", Kind::Http1),
            ("ws", Kind::Ws),
            ("mqtt", Kind::Mqtt),
            ("sub", Kind::Sub),
        ] {
            assert_eq!(Kind::parse(text), Ok(expected));
            assert_eq!(expected.as_str(), text);
            match role(&["connections", "--listen", "127.0.0.1:7101", "--kind", text]) {
                Role::Serve(opts) => assert_eq!(opts.kind, expected),
                Role::Hold(_) => panic!("expected server role"),
            }
            match role(&[
                "connections",
                "--to",
                "127.0.0.1:7101",
                "--kind",
                text,
                "--count",
                "10",
            ]) {
                Role::Hold(opts) => assert_eq!(opts.kind, expected),
                Role::Serve(_) => panic!("expected holder role"),
            }
        }
        match role(&[
            "connections",
            "--to",
            "127.0.0.1:7101",
            "--kind",
            "sub",
            "--count",
            "12",
            "--hold",
            "60",
            "--delivery",
            "3",
            "--sub-keys",
            "4",
            "--idle-sweep",
            "15",
            "--probe-interval",
            "0.5",
            "--storm",
            "16",
            "--storm-retries",
            "5",
        ]) {
            Role::Hold(opts) => {
                assert_eq!(opts.kind, Kind::Sub);
                assert_eq!(opts.hold, Duration::from_secs(60));
                assert_eq!(opts.delivery, 3);
                assert_eq!(opts.sub_keys, 4);
                assert_eq!(opts.idle_sweep, Duration::from_secs(15));
                assert_eq!(opts.probe_interval, Some(Duration::from_millis(500)));
                assert_eq!(opts.storm, 16);
                assert_eq!(opts.storm_retries, 5);
            }
            Role::Serve(_) => panic!("expected holder role"),
        }
    }

    #[test]
    #[should_panic(expected = "--kind nope: one of native, http1, ws, mqtt, sub")]
    fn invalid_kind_is_refused() {
        role(&[
            "connections",
            "--listen",
            "127.0.0.1:7101",
            "--kind",
            "nope",
        ]);
    }

    #[test]
    #[should_panic(expected = "--kind mqtt: MQTT runs over plain TCP")]
    fn mqtt_with_cert_is_refused() {
        role(&[
            "connections",
            "--listen",
            "127.0.0.1:7101",
            "--kind",
            "mqtt",
            "--cert",
            "server.der",
        ]);
    }

    #[test]
    #[should_panic(expected = "--pings 1: HTTP/1.1 has no ping frame")]
    fn http1_with_pings_is_refused() {
        role(&[
            "connections",
            "--to",
            "127.0.0.1:7101",
            "--kind",
            "http1",
            "--count",
            "4",
            "--pings",
            "1",
        ]);
    }

    #[test]
    #[should_panic(expected = "--delivery 2: delivery requires --kind sub")]
    fn delivery_without_sub_kind_is_refused() {
        role(&[
            "connections",
            "--to",
            "127.0.0.1:7101",
            "--kind",
            "native",
            "--count",
            "4",
            "--delivery",
            "2",
        ]);
    }

    #[test]
    #[should_panic(expected = "--sub-keys: only valid with --kind sub")]
    fn sub_keys_without_sub_kind_is_refused() {
        role(&[
            "connections",
            "--to",
            "127.0.0.1:7101",
            "--kind",
            "ws",
            "--count",
            "4",
            "--sub-keys",
            "2",
        ]);
    }

    #[test]
    #[should_panic(expected = "--sub-keys 0: at least one")]
    fn zero_sub_keys_is_refused() {
        role(&[
            "connections",
            "--to",
            "127.0.0.1:7101",
            "--kind",
            "sub",
            "--count",
            "4",
            "--sub-keys",
            "0",
        ]);
    }

    #[test]
    #[should_panic(expected = "--delivery: an option of the holder")]
    fn holder_delivery_option_on_server_is_refused() {
        role(&[
            "connections",
            "--listen",
            "127.0.0.1:7101",
            "--kind",
            "sub",
            "--delivery",
            "1",
        ]);
    }

    #[test]
    fn http1_connections_are_held_and_exchanged_over_plain_tcp_and_tls() {
        let file = cert_file("http1");
        for cert in [None, Some(file.clone())] {
            let serving = serving_kind(Kind::Http1, cert.clone());
            assert_eq!(serving.kind(), Kind::Http1);
            let outcome = hold(&HoldOptions {
                kind: Kind::Http1,
                cert,
                exchange: 4096,
                busy: 1,
                busy_time: Duration::from_millis(50),
                hold: Duration::from_millis(20),
                ..holder(serving.at(), 8)
            });
            assert_eq!(outcome.made, 8);
            assert_eq!(outcome.exchanged, 8);
            assert_eq!(outcome.failed, 0);
            assert_eq!(outcome.open, 8);
            assert!(!outcome.gave_up);
            let now = emptied(&serving);
            assert_eq!(now.connections, 0);
            assert!(now.requests > 16, "{now:?}");
            serving.stop();
        }
        let _ = fs::remove_file(file);
    }

    #[test]
    fn ws_connections_are_held_exchanged_and_pinged_over_plain_tcp_and_tls() {
        let file = cert_file("ws");
        for cert in [None, Some(file.clone())] {
            let serving = serving_kind(Kind::Ws, cert.clone());
            assert_eq!(serving.kind(), Kind::Ws);
            let outcome = hold(&HoldOptions {
                kind: Kind::Ws,
                cert,
                exchange: 4096,
                pings: 2,
                busy: 1,
                busy_time: Duration::from_millis(50),
                hold: Duration::from_millis(20),
                ..holder(serving.at(), 8)
            });
            assert_eq!(outcome.made, 8);
            assert_eq!(outcome.exchanged, 8);
            assert_eq!(outcome.pinged, 16);
            assert_eq!(outcome.failed, 0);
            assert_eq!(outcome.open, 8);
            assert!(!outcome.gave_up);
            let now = emptied(&serving);
            assert_eq!(now.connections, 0);
            assert!(now.requests > 16, "{now:?}");
            serving.stop();
        }
        let _ = fs::remove_file(file);
    }

    #[test]
    fn mqtt_connections_are_held_exchanged_and_pinged() {
        let serving = serving_kind(Kind::Mqtt, None);
        assert_eq!(serving.kind(), Kind::Mqtt);
        let outcome = hold(&HoldOptions {
            kind: Kind::Mqtt,
            exchange: 4096,
            pings: 2,
            busy: 1,
            busy_time: Duration::from_millis(50),
            hold: Duration::from_millis(20),
            ..holder(serving.at(), 8)
        });
        assert_eq!(outcome.made, 8);
        assert_eq!(outcome.exchanged, 8);
        assert_eq!(outcome.pinged, 16);
        assert_eq!(outcome.failed, 0);
        assert_eq!(outcome.open, 8);
        assert!(!outcome.gave_up);
        let now = emptied(&serving);
        assert_eq!(now.connections, 0);
        assert!(now.requests > 16, "{now:?}");
        serving.stop();
    }

    #[test]
    fn sub_connections_fan_out_deliveries_across_one_and_many_keys() {
        let file = cert_file("sub");
        // Single shared key over plain TCP: all 8 subscribers receive both publishes.
        let serving = serving_kind(Kind::Sub, None);
        let shared = hold(&HoldOptions {
            kind: Kind::Sub,
            exchange: 4096,
            delivery: 2,
            sub_keys: 1,
            pings: 1,
            busy: 1,
            busy_time: Duration::from_millis(50),
            ..holder(serving.at(), 8)
        });
        assert_eq!(shared.made, 8);
        assert_eq!(shared.exchanged, 8);
        assert_eq!(shared.delivered, 16);
        assert_eq!(shared.pinged, 8);
        assert_eq!(shared.failed, 0);
        assert_eq!(shared.open, 8);
        assert_eq!(emptied(&serving).connections, 0);
        serving.stop();

        // Spread across 4 keys: indices 0 and 4 subscribe to `held-0`.
        let serving = serving_kind(Kind::Sub, None);
        let spread = hold(&HoldOptions {
            kind: Kind::Sub,
            delivery: 2,
            sub_keys: 4,
            ..holder(serving.at(), 8)
        });
        assert_eq!(spread.made, 8);
        assert_eq!(spread.delivered, 4);
        assert_eq!(spread.failed, 0);
        assert_eq!(spread.open, 8);
        assert_eq!(emptied(&serving).connections, 0);
        serving.stop();

        // Over TLS: all 6 subscribers receive the publish.
        let serving = serving_kind(Kind::Sub, Some(file.clone()));
        let tls = hold(&HoldOptions {
            kind: Kind::Sub,
            cert: Some(file.clone()),
            delivery: 1,
            ..holder(serving.at(), 6)
        });
        assert_eq!(tls.made, 6);
        assert_eq!(tls.delivered, 6);
        assert_eq!(tls.failed, 0);
        assert_eq!(tls.open, 6);
        assert_eq!(emptied(&serving).connections, 0);
        serving.stop();
        let _ = fs::remove_file(file);
    }

    #[test]
    fn idle_sweep_closes_silent_connections_while_busy_ones_stay_answered() {
        let serving = Serving::start(&ServeOptions {
            listen: vec!["127.0.0.1:0".parse().unwrap()],
            kind: Kind::Native,
            edges: 1,
            max_connections: Some(64),
            idle_timeout: Some(Duration::from_millis(1500)),
            stop_after: Duration::from_secs(60),
            cert: None,
            tls_key: TlsKeyKind::EcdsaP256,
        })
        .expect("the server starts");
        let outcome = hold(&HoldOptions {
            settle: Duration::ZERO,
            busy: 2,
            busy_time: Duration::from_millis(50),
            idle_sweep: Duration::from_secs(3),
            ..holder(serving.at(), 6)
        });
        assert_eq!(outcome.made, 6);
        assert_eq!(outcome.failed, 0);
        assert_eq!(outcome.swept, 6);
        assert_eq!(outcome.open, 0);
        assert_eq!(emptied(&serving).connections, 0);
        serving.stop();
    }

    #[test]
    fn probe_connection_answers_requests_while_connections_are_held() {
        let serving = serving_kind(Kind::Native, None);
        let outcome = hold(&HoldOptions {
            hold: Duration::from_millis(200),
            probe_interval: Some(Duration::from_millis(40)),
            ..holder(serving.at(), 10)
        });
        assert_eq!(outcome.made, 10);
        assert_eq!(outcome.failed, 0);
        assert_eq!(outcome.open, 10);
        assert!(outcome.probed >= 2, "{outcome:?}");
        assert_eq!(emptied(&serving).connections, 0);
        serving.stop();
    }

    #[test]
    fn storm_with_retries_rebuilds_native_and_http1_connections() {
        for kind in [Kind::Native, Kind::Http1] {
            let serving = serving_kind(kind, None);
            let outcome = hold(&HoldOptions {
                kind,
                storm: 4,
                storm_retries: 3,
                ..holder(serving.at(), 8)
            });
            assert_eq!(outcome.made, 8);
            assert_eq!(outcome.returned, 8);
            assert_eq!(outcome.failed, 0);
            assert_eq!(emptied(&serving).connections, 0);
            serving.stop();
        }
    }

    #[test]
    fn http_head_and_mqtt_length_helpers_handle_boundaries_and_errors() {
        assert_eq!(find_crlfcrlf(b"HTTP/1.1 200 OK\r\n\r\nbody"), Some(15));
        assert_eq!(find_crlfcrlf(b"HTTP/1.1 200 OK\r\n"), None);
        let parsed = parse_http_head(
            b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: abc=\r\n\r\n",
        )
        .unwrap();
        assert_eq!(parsed, (101, None, Some(String::from("abc="))));
        assert!(
            parse_http_head(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\ncontent-length: 5\r\n\r\n")
                .is_err()
        );
        let mut out = Vec::new();
        for (len, want) in [
            (0usize, &[0x00u8][..]),
            (127, &[0x7f][..]),
            (128, &[0x80, 0x01][..]),
            (16_384, &[0x80, 0x80, 0x01][..]),
            (MAX_MQTT_REMAINING, &[0xff, 0xff, 0xff, 0x7f][..]),
        ] {
            out.clear();
            mqtt_encode_len(len, &mut out).unwrap();
            assert_eq!(out, want, "len {len}");
        }
        assert!(mqtt_encode_len(MAX_MQTT_REMAINING + 1, &mut out).is_err());
        assert_eq!(
            (0..3)
                .map(|t| (share_offset(8, 3, t), share(8, 3, t)))
                .collect::<Vec<_>>(),
            vec![(0, 3), (3, 3), (6, 2)]
        );
    }

    struct ScriptedReader {
        steps: std::collections::VecDeque<io::Result<Vec<u8>>>,
    }

    impl Read for ScriptedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.steps.pop_front() {
                None => Ok(0),
                Some(Err(e)) => Err(e),
                Some(Ok(mut chunk)) => {
                    let take = chunk.len().min(buf.len());
                    buf[..take].copy_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        self.steps.push_front(Ok(chunk.split_off(take)));
                    }
                    Ok(take)
                }
            }
        }
    }

    #[test]
    fn http_head_rejects_terminator_past_limit_and_ws_sweep_ignores_pings() {
        let mut exact = vec![b'a'; MAX_HTTP_HEAD - 4];
        exact.extend_from_slice(b"\r\n\r\nbody");
        let mut input = exact.as_slice();
        let (head, rest) = read_http_head(&mut input).unwrap();
        assert_eq!(head.len(), MAX_HTTP_HEAD);
        assert!(rest.is_empty());
        assert_eq!(input, b"body");

        let mut split = vec![b'a'; MAX_HTTP_HEAD - 10];
        split.extend_from_slice(b"\r\n\r\nbody");
        let mut input = split.as_slice();
        let (head, rest) = read_http_head(&mut input).unwrap();
        assert_eq!(head.len(), MAX_HTTP_HEAD - 6);
        assert_eq!(rest, b"body");

        let mut too_long = vec![b'a'; MAX_HTTP_HEAD - 3];
        too_long.extend_from_slice(b"\r\n\r\n");
        let mut input = too_long.as_slice();
        let err = read_http_head(&mut input).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        let wb = || Err(io::Error::from(io::ErrorKind::WouldBlock));
        let mut ping_then_wait = ScriptedReader {
            steps: [Ok(vec![0x89]), Ok(vec![0x02, b'h']), Ok(vec![b'i']), wb()].into(),
        };
        assert_eq!(ws_end_from_reader(&mut ping_then_wait), End::Open);

        let mut ping_then_close = ScriptedReader {
            steps: [Ok(vec![0x89, 0x00, 0x88, 0x00])].into(),
        };
        assert_eq!(ws_end_from_reader(&mut ping_then_close), End::Over);

        let mut ping_then_eof = ScriptedReader {
            steps: [Ok(vec![0x89, 0x01, b'!']), Ok(Vec::new())].into(),
        };
        assert_eq!(ws_end_from_reader(&mut ping_then_eof), End::Over);
    }
}
