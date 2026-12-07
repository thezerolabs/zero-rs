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
//! processor time for one. They are made as the client of zero-rs makes
//! them, with new settings and so a new store of sessions for every
//! connection, which is why none resumes. With `--resume 1` they share one
//! store, and all but the first resume a session (DX14010).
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

use std::fs;
use std::io::{self, Read};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_client::rustls::{self, RootCertStore};
use zr_client::{Client, ClientConfig, Reply};
use zr_core::{App, ApplyCtx, CodecError, DecideCtx, PartitionId, QueryCtx};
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
    "handshakes",
    "resume",
    "pings",
    "busy",
    "busy-seconds",
    "storm",
];

/// The most connections the holder opens to one address of the server.
const PER_ADDRESS: usize = 20_000;

/// The name the server's certificate is for, and the holder asks for.
const SERVER_NAME: &str = "localhost";

/// What a client asks for in the handshake of TLS to speak the native
/// protocol.
const ALPN: &[u8] = b"zr1";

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

/// The application of the server: it keeps nothing, takes no command, and
/// answers the query `echo` with the payload it was sent.
pub struct Echo;

impl App for Echo {
    type Command = ();
    type Query = Vec<u8>;
    type Fact = ();
    type Reply = ();
    type Answer = Vec<u8>;
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn decide(
        &self,
        _state: &(),
        _command: &(),
        _ctx: &DecideCtx<'_>,
        _facts: &mut Vec<()>,
    ) -> Result<(), ()> {
        Err(())
    }

    fn apply(&self, _state: &mut (), _fact: &(), _ctx: &mut ApplyCtx<'_>) {}

    fn query(&self, _state: &(), query: &Vec<u8>, _ctx: &QueryCtx<'_>) -> Vec<u8> {
        query.clone()
    }

    fn encode_fact(&self, _fact: &(), _out: &mut Vec<u8>) {}

    fn decode_fact(&self, _bytes: &[u8]) -> Result<(), CodecError> {
        Ok(())
    }

    fn encode_reply(&self, _reply: &(), _out: &mut Vec<u8>) {}

    fn decode_reply(&self, _bytes: &[u8]) -> Result<(), CodecError> {
        Ok(())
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

/// What the command line says the server is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServeOptions {
    /// `--listen`: the addresses at which the server takes the native
    /// protocol, with commas between them.
    pub listen: Vec<SocketAddr>,
    /// `--edges`: the edge threads of the server.
    pub edges: usize,
    /// `--max-connections`: the most connections one edge holds. Without
    /// it, the server's own default.
    pub max_connections: Option<usize>,
    /// `--idle-timeout`: how many seconds a connection may send nothing
    /// before the server closes it. Without it, the server's own default.
    pub idle_timeout: Option<Duration>,
    /// `--stop-after`: how many seconds the server runs.
    pub stop_after: Duration,
    /// `--cert`: the file the server writes its certificate to. With it the
    /// server takes the native protocol over TLS, without it over plain TCP.
    pub cert: Option<PathBuf>,
}

/// What the command line says the holder does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HoldOptions {
    /// `--to`: the addresses of the server, with commas between them. The
    /// connections go to them in turn.
    pub to: Vec<SocketAddr>,
    /// `--count`: how many connections to open and hold.
    pub count: usize,
    /// `--threads`: how many threads open them, each one connection at a
    /// time.
    pub threads: usize,
    /// `--exchange`: the size in bytes of the one request, and of its
    /// answer, that every connection carries once all are open. Zero, which
    /// it is unless given, leaves the connections fresh.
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
    /// thread. Zero, which it is unless given, sends none.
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
        let of_server = ["listen", "edges", "max-connections", "idle-timeout"];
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
        ];
        let stop_after = seconds(args, "stop-after", 600.0);
        let cert = args.get("cert").map(PathBuf::from);
        match (args.get("listen"), args.get("to")) {
            (Some(listen), None) => {
                for option in of_holder {
                    assert!(
                        args.get(option).is_none(),
                        "--{option}: an option of the holder, and --listen starts the server"
                    );
                }
                Role::Serve(ServeOptions {
                    listen: addresses("listen", listen),
                    edges: args.num("edges", 1),
                    max_connections: args
                        .get("max-connections")
                        .map(|_| args.num("max-connections", 0)),
                    idle_timeout: args
                        .get("idle-timeout")
                        .map(|_| seconds(args, "idle-timeout", 0.0)),
                    stop_after,
                    cert,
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
                Role::Hold(HoldOptions {
                    to,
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
                    pings: args.num("pings", 0),
                    busy: args.num("busy", 0),
                    busy_time: seconds(args, "busy-seconds", 10.0),
                    storm: args.num("storm", 0),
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
    runtime: Runtime<Echo>,
    server: Server,
}

/// What a server holds, as its edges count it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Holding {
    /// The connections the edges hold.
    pub connections: u64,
    /// Those of them that speak the native protocol.
    pub native: u64,
    /// The requests of the native protocol that reached a partition, since
    /// the server started.
    pub requests: u64,
}

/// Makes a certificate for [`SERVER_NAME`] that its own key has signed, and
/// writes it to `file` as it goes over the wire, for the holder to trust.
fn certificate(file: &Path) -> io::Result<TlsSettings> {
    let settings = TlsSettings::self_signed(&[SERVER_NAME])
        .map_err(|e| io::Error::other(format!("no certificate: {e}")))?;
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
        let tls = options.cert.as_deref().map(certificate).transpose()?;
        let protocol = if tls.is_some() {
            Protocol::Https
        } else {
            Protocol::Native
        };
        let runtime = Runtime::builder(Echo)
            .partitions(1)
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
                    c.wire.idle_timeout = u64::try_from(idle.as_nanos()).unwrap_or(u64::MAX);
                }
            })
            .start();
        match started {
            Ok(server) => Ok(Serving { runtime, server }),
            Err(e) => {
                runtime.shutdown();
                Err(io::Error::other(format!("the server did not start: {e}")))
            }
        }
    }

    /// The addresses the server takes the native protocol at.
    pub fn at(&self) -> Vec<SocketAddr> {
        self.server.addrs().iter().map(|(_, at)| *at).collect()
    }

    /// What the server holds now.
    pub fn holding(&self) -> Holding {
        let mut sum = Holding::default();
        for edge in self.server.edge_stats() {
            sum.connections += edge.connections;
            if let Some(native) = edge.protocol("zr1") {
                sum.native += native.open;
                sum.requests += native.requests;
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
    let at: Vec<String> = serving.at().iter().map(ToString::to_string).collect();
    println!(
        "zero-rs {}: connections: the server, process {}, takes the native protocol over {} at \
         {}; {} edges, at most {} connections an edge, a connection may be idle for {:?}; stops \
         after {:?}",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        carrier(options.cert.is_some()),
        at.join(", "),
        options.edges,
        options.max_connections.unwrap_or(defaults.max_connections),
        options
            .idle_timeout
            .unwrap_or(Duration::from_nanos(defaults.wire.idle_timeout)),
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
                "server: after {:.0?} it holds {} connections, {} of them of the native \
                 protocol; {} requests so far",
                started.elapsed(),
                now.connections,
                now.native,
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

/// One connection the holder holds.
struct Held {
    /// The client that set the connection up, until its exchange is over.
    /// Its buffers are the holder's own and nothing of the server's, so it
    /// is dropped as soon as it has nothing more to send.
    client: Option<Client>,
    /// A second handle on the connection's socket, which keeps the
    /// connection open once the client is dropped.
    socket: TcpStream,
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

/// What the native protocol goes over, in words.
fn carrier(tls: bool) -> &'static str {
    if tls { "TLS" } else { "plain TCP" }
}

/// Opens one connection to `to`, over TLS if there are `roots` to trust, and
/// has one small request answered on it.
fn open_one(to: SocketAddr, roots: Option<&RootCertStore>) -> io::Result<Held> {
    let stream = TcpStream::connect_timeout(&to, CONNECT)?;
    let socket = stream.try_clone()?;
    let config = ClientConfig::default();
    let mut client = match roots {
        Some(roots) => {
            Client::from_stream_tls(stream, SERVER_NAME, roots.clone(), config, Some(CONNECT))?
        }
        None => Client::from_stream(stream, config)?,
    };
    client.set_read_timeout(Some(ANSWER))?;
    echo(&mut client, Bytes::from_static(SMALL))?;
    Ok(Held {
        client: Some(client),
        socket,
    })
}

/// Opens `count` connections, one at a time, to the addresses of `to` in
/// turn from the one at `first`. Returns those it made, and why it made no
/// more if it made fewer.
fn open(
    to: &[SocketAddr],
    first: usize,
    count: usize,
    roots: Option<&RootCertStore>,
    watch: &Watch,
) -> (Vec<Held>, Option<String>) {
    let mut held = Vec::with_capacity(count);
    for n in 0..count {
        if watch.stopped() || (n % LOOK_EVERY == 0 && watch.low()) {
            break;
        }
        let at = to[(first + n) % to.len()];
        match open_one(at, roots) {
            Ok(one) => held.push(one),
            Err(e) => {
                watch.stop();
                return (held, Some(format!("a connection to {at}: {e}")));
            }
        }
    }
    (held, None)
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
        if watch.stopped() || (n % LOOK_EVERY == 0 && watch.low()) {
            break;
        }
        let Some(mut client) = one.client.take() else {
            continue;
        };
        match echo(&mut client, payload.clone()) {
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

/// What a run of the holder came to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The connections made, each with its small request answered.
    pub made: usize,
    /// The connections that carried the exchange.
    pub exchanged: usize,
    /// The connections that were not made, and the exchanges that failed.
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
}

/// How many of `count` things the thread `thread` of `threads` takes, when
/// they share them as evenly as can be.
fn share(count: usize, threads: usize, thread: usize) -> usize {
    count / threads + usize::from(thread < count % threads)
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
        "zero-rs {}: connections: the holder opens {} connections of the native protocol over \
         {} to {}, from {} threads",
        env!("CARGO_PKG_VERSION"),
        options.count,
        carrier(options.cert.is_some()),
        to.join(", "),
        options.threads
    );
    let roots = match options.cert.as_deref().map(roots).transpose() {
        Ok(roots) => roots,
        Err(e) => {
            println!("not started: the server's certificate: {e}");
            outcome.failed = options.count;
            return outcome;
        }
    };
    // A client of TLS says that it is leaving when it is dropped, so over
    // TLS every client is kept, and so are those that are to send pings.
    let keep = roots.is_some() || options.pings > 0;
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
    let watch = Watch::new(options.floor_mb);
    let gave_up = |watch: &Watch| {
        println!(
            "gave up: the memory available on the machine fell to {} MB, under the floor of {}",
            watch.lowest_mb.load(Ordering::Relaxed),
            watch.floor_mb
        );
    };

    // The busy connections come first, so that the same ones are measured
    // with none held and with all of them held.
    let mut busy_ones = Vec::with_capacity(options.busy);
    for n in 0..options.busy {
        match open_one(options.to[n % options.to.len()], roots.as_ref()) {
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
    let start = sample("no connection", pid);

    // Open them.
    let opening = Instant::now();
    let threads = options.threads.min(options.count.max(1));
    let opened: Vec<(Vec<Held>, Option<String>)> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|thread| {
                let (to, roots, watch) = (&options.to, roots.as_ref(), &watch);
                let count = share(options.count, threads, thread);
                scope.spawn(move || open(to, thread, count, roots, watch))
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
    for (made, why) in opened {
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
                    let watch = &watch;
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
            gave_up(&watch);
            outcome.gave_up = true;
            return outcome;
        }
        if !wait(options.settle, &watch) {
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
                    let watch = &watch;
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

    outcome.open = held
        .iter()
        .filter(|one| end_of(&one.socket) == End::Open)
        .count();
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
        let back: Vec<(Vec<Held>, Option<String>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..options.storm)
                .map(|thread| {
                    let (to, roots, watch) = (&options.to, roots.as_ref(), &watch);
                    let count = share(outcome.made, options.storm, thread);
                    scope.spawn(move || open(to, thread, count, roots, watch))
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a thread of the holder panicked"))
                .collect()
        });
        let took = cut.elapsed();
        let after = sample("after the storm", pid);
        for (made, why) in back {
            held.extend(made);
            if let Some(why) = why {
                println!("not made again: {why}");
            }
        }
        outcome.returned = held.len();
        outcome.failed += outcome.made - outcome.returned;
        let making = took.saturating_sub(ended).as_secs_f64().max(1e-9);
        println!(
            "storm: {} connections were ended at once, which took {:.2} s, and {} of them were \
             made again by {} threads, each with one request of {} bytes answered: all were back \
             {:.2} s after the first was ended, {:.0} a second while they were made; the holder \
             used {} ms of processor time",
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
            if watch.stopped() || (n % LOOK_EVERY == 0 && watch.low()) {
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
fn busy_one(client: &mut Client, time: Duration, watch: &Watch) -> (Vec<u64>, Option<String>) {
    let mut took = Vec::new();
    // The connection's clock starts when its thread first runs, and its
    // first request goes out at that instant.
    let mut now = Instant::now();
    let until = now + time;
    while now < until && !watch.stopped() {
        let sent = Instant::now();
        if let Err(e) = echo(client, Bytes::from_static(SMALL)) {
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

/// The settings of a client of TLS made here and not by the client of
/// zero-rs. They are as its own: they trust `roots`, ask for the native
/// protocol, offer no certificate and send no early data.
fn tls_settings(roots: &RootCertStore) -> io::Result<Arc<rustls::ClientConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    Ok(Arc::new(config))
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
/// turn from the one at `first`: with the settings in `shared` if there are
/// any, and with new settings for each if not.
fn shake(
    to: &[SocketAddr],
    first: usize,
    count: usize,
    roots: &RootCertStore,
    shared: Option<&Arc<rustls::ClientConfig>>,
    watch: &Watch,
) -> Shaken {
    let mut shaken = Shaken::default();
    for n in 0..count {
        if watch.stopped() || (n % LOOK_EVERY == 0 && watch.low()) {
            break;
        }
        let at = to[(first + n) % to.len()];
        let done = match shared {
            Some(settings) => handshake(at, settings),
            None => tls_settings(roots).and_then(|settings| handshake(at, &settings)),
        };
        match done {
            Ok((resumed, how)) => {
                shaken.made += 1;
                shaken.resumed += usize::from(resumed);
                shaken.how.get_or_insert(how);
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
            "they share one store of sessions, so that all but the first resume"
        } else {
            "each has settings and a store of sessions of its own, as a client of zero-rs has, \
             so that none resumes"
        }
    );
    let settings = options
        .cert
        .as_deref()
        .ok_or_else(|| io::Error::other("no --cert"))
        .and_then(roots)
        .and_then(|roots| {
            let shared = if options.resume {
                Some(tls_settings(&roots)?)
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
            let code = if outcome.gave_up {
                3
            } else if outcome.failed > 0 || outcome.open < outcome.made {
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
                edges: 1,
                max_connections: Some(200),
                idle_timeout: Some(Duration::from_secs(90)),
                stop_after: Duration::from_secs(30),
                cert: None,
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

    /// A server at two addresses of this machine, over TLS if there is a
    /// file for its certificate.
    fn serving(cert: Option<PathBuf>) -> Serving {
        Serving::start(&ServeOptions {
            listen: vec![
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ],
            edges: 1,
            max_connections: None,
            idle_timeout: None,
            stop_after: Duration::from_secs(60),
            cert,
        })
        .expect("the server starts")
    }

    /// A holder of `count` connections to `to` that waits for nothing and
    /// reads no process.
    fn holder(to: Vec<SocketAddr>, count: usize) -> HoldOptions {
        HoldOptions {
            to,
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
        certificate(&other).expect("a certificate");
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
            }
        );
        // The holder's connections are closed by now: the server sees them
        // go within a moment.
        let now = emptied(&serving);
        assert_eq!(now.connections, 0);
        assert_eq!(now.requests, 120);
        serving.stop();
    }
}
