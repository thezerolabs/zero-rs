//! Standalone RDMA link ping-pong and pure-CPU fragment sealing benchmark
//! (`zr-bench rdma-pingpong`).
//!
//! Supports three modes:
//! - **Loopback pair** (default when `--peer` is omitted): discovers an active
//!   verbs device (refusing software devices unless `--software` is set),
//!   starts two peer link endpoints in one process over plain TCP or ephemeral
//!   mTLS 1.3 (`--sealed`), promotes all three traffic classes to RDMA, and
//!   measures round-trip and derived half-round-trip latency percentiles.
//! - **Two-process pair** (`--bind ADDR --peer ADDR --id 0|1`): runs node `0`
//!   as initiator or node `1` as echo responder across two processes or hosts
//!   (unsealed; for multi-process TLS with external certificates use
//!   `zr-bench link`).
//! - **Pure-CPU sealing** (`--seal-cpu`): needs no RDMA device; derives a real
//!   HKDF-SHA256 + AES-256-GCM fragment seal pair and reports mean and tail
//!   `seal`/`open` cost alongside the uncontended receive-lock acquisition
//!   cost.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use zr_base::Histogram;
use zr_runtime::LinkStats;

/// Minimum payload size in bytes for link ping-pong messages (1-byte tag,
/// 8-byte cluster, 4-byte marker, 2-byte sender, 8-byte sequence, plus 1 byte).
pub const MIN_LINK_SIZE: usize = 24;

/// Default payload size in bytes (`<= 256` bytes small-message target).
pub const DEFAULT_SIZE: usize = 64;

/// Maximum payload size matching a single sealed 32 KiB RDMA fragment
/// (`32_768 - 32 - 16`). Link ping-pong prepends a 4-byte message length
/// prefix on the wire, so a 32,720-byte link message spans two RDMA fragments.
pub const MAX_SIZE: usize = 32_720;

/// Default number of measured round trips (or CPU sealing iterations).
pub const DEFAULT_COUNT: u64 = 1_000;

/// Maximum allowed iteration count per run.
pub const MAX_COUNT: u64 = 10_000_000;

/// Default timeout in seconds for session setup and echo replies.
pub const DEFAULT_TIMEOUT_SECS: u64 = 15;

/// Usage text printed for `zr-bench rdma-pingpong --help`.
pub const USAGE: &str = "\
usage: zr-bench rdma-pingpong [OPTIONS]
  --count N             measured iterations (default 1000, max 10000000)
  --warmup N            warmup iterations (default min(count/10, 200))
  --size BYTES          payload size in bytes (default 64; 24..=32720 for link, 0..=32720 for --seal-cpu)
  --mode event|busy     RDMA completion polling mode (default event)
  --sealed [on|off]     seal fragments using TLS 1.3 exporter + AES-256-GCM (default off)
  --software [on|off]   allow software RDMA devices such as SoftRoCE (default off)
  --seal-cpu [on|off]   measure pure-CPU AES-256-GCM sealing and receive-lock cost without a device
  --bind ADDR           local TCP bind address (optional; auto-discovered when omitted)
  --peer ADDR           remote TCP address for two-process mode (requires --bind and --id 0|1)
  --id 0|1              endpoint role for two-process mode (0 = initiator, 1 = responder)
  --timeout-secs N      setup and echo wait bound in seconds (default 15, 1..=600)
  --help, -h            show this message";

/// Completion waiting mode requested for `rdma-pingpong`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PollMode {
    /// Follow profile defaults (event-driven completion waiting).
    Event,
    /// Dedicated busy-poll completion and echo spinning.
    Busy,
}

impl PollMode {
    /// Human-readable mode label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Event => "event",
            Self::Busy => "busy",
        }
    }
}

/// Parsed options for `zr-bench rdma-pingpong`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PingPongOptions {
    /// Measured round trips (or fragment iterations for `seal_cpu`).
    pub count: u64,
    /// Unmeasured warmup iterations.
    pub warmup: u64,
    /// Payload length in bytes.
    pub size: usize,
    /// Completion waiting policy.
    pub mode: PollMode,
    /// Whether fragments are sealed via TLS 1.3 exporter + AES-256-GCM.
    pub sealed: bool,
    /// Whether software verbs devices are eligible.
    pub software: bool,
    /// Whether to run pure-CPU sealing + receive-lock benchmark without a device.
    pub seal_cpu: bool,
    /// Optional explicit local TCP bind address.
    pub bind: Option<SocketAddr>,
    /// Optional remote TCP address for two-process mode.
    pub peer: Option<SocketAddr>,
    /// Optional endpoint identifier (`0` = initiator, `1` = responder) with `peer`.
    pub id: Option<u16>,
    /// Wait limit for bring-up and per-message echoes.
    pub timeout: Duration,
    /// Set when `--help` / `-h` was requested.
    pub help: bool,
}

impl Default for PingPongOptions {
    fn default() -> Self {
        Self {
            count: DEFAULT_COUNT,
            warmup: default_warmup(DEFAULT_COUNT),
            size: DEFAULT_SIZE,
            mode: PollMode::Event,
            sealed: false,
            software: false,
            seal_cpu: false,
            bind: None,
            peer: None,
            id: None,
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            help: false,
        }
    }
}

const fn default_warmup(count: u64) -> u64 {
    let tenth = count / 10;
    if tenth > 200 { 200 } else { tenth }
}

fn parse_bool_word(flag: &str, raw: &str) -> Result<bool, String> {
    match raw {
        "on" | "true" | "1" => Ok(true),
        "off" | "false" | "0" => Ok(false),
        other => Err(format!(
            "--{flag} {other}: expected on, off, true, or false"
        )),
    }
}

fn next_bool_flag(
    flag: &str,
    inline: Option<&str>,
    iter: &mut std::iter::Peekable<impl Iterator<Item = String>>,
) -> Result<bool, String> {
    if let Some(val) = inline {
        return parse_bool_word(flag, val);
    }
    if let Some(peek) = iter.peek()
        && matches!(peek.as_str(), "on" | "off" | "true" | "false" | "1" | "0")
        && let Some(val) = iter.next()
    {
        return parse_bool_word(flag, &val);
    }
    Ok(true)
}

fn next_value(
    flag: &str,
    inline: Option<&str>,
    iter: &mut std::iter::Peekable<impl Iterator<Item = String>>,
) -> Result<String, String> {
    if let Some(val) = inline {
        if val.is_empty() {
            return Err(format!("--{flag}: missing value"));
        }
        return Ok(val.to_owned());
    }
    match iter.next() {
        Some(val) if !val.is_empty() && !val.starts_with("--") => Ok(val),
        _ => Err(format!("--{flag}: missing value")),
    }
}

impl PingPongOptions {
    /// Parses CLI arguments appearing after `rdma-pingpong`.
    pub fn parse<I, S>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut opts = Self::default();
        let mut explicit_warmup = false;
        let mut iter = args.into_iter().map(Into::into).peekable();

        while let Some(arg) = iter.next() {
            if arg == "-h" || arg == "--help" {
                opts.help = true;
                return Ok(opts);
            }
            let Some(rest) = arg.strip_prefix("--") else {
                return Err(format!("unexpected argument {arg:?}; run with --help"));
            };
            let (flag, inline) = match rest.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (rest, None),
            };
            match flag {
                "count" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.count = raw
                        .parse()
                        .map_err(|_| format!("--count {raw}: not a valid integer"))?;
                }
                "warmup" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.warmup = raw
                        .parse()
                        .map_err(|_| format!("--warmup {raw}: not a valid integer"))?;
                    explicit_warmup = true;
                }
                "size" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.size = raw
                        .parse()
                        .map_err(|_| format!("--size {raw}: not a valid integer"))?;
                }
                "mode" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    opts.mode = match raw.as_str() {
                        "event" => PollMode::Event,
                        "busy" => PollMode::Busy,
                        other => return Err(format!("--mode {other}: expected event or busy")),
                    };
                }
                "sealed" => opts.sealed = next_bool_flag(flag, inline, &mut iter)?,
                "software" => opts.software = next_bool_flag(flag, inline, &mut iter)?,
                "seal-cpu" => opts.seal_cpu = next_bool_flag(flag, inline, &mut iter)?,
                "bind" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    let addr = raw
                        .parse()
                        .map_err(|_| format!("--bind {raw}: expected host:port socket address"))?;
                    opts.bind = Some(addr);
                }
                "peer" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    let addr = raw
                        .parse()
                        .map_err(|_| format!("--peer {raw}: expected host:port socket address"))?;
                    opts.peer = Some(addr);
                }
                "id" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    let id: u16 = raw
                        .parse()
                        .map_err(|_| format!("--id {raw}: expected 0 or 1"))?;
                    if id > 1 {
                        return Err(format!("--id {id}: expected 0 or 1"));
                    }
                    opts.id = Some(id);
                }
                "timeout-secs" => {
                    let raw = next_value(flag, inline, &mut iter)?;
                    let secs: u64 = raw
                        .parse()
                        .map_err(|_| format!("--timeout-secs {raw}: not a valid integer"))?;
                    if !(1..=600).contains(&secs) {
                        return Err(format!("--timeout-secs {secs}: must be in 1..=600"));
                    }
                    opts.timeout = Duration::from_secs(secs);
                }
                other => {
                    return Err(format!("--{other}: unknown option; run with --help"));
                }
            }
        }

        if !explicit_warmup {
            opts.warmup = default_warmup(opts.count);
        }
        opts.validate()?;
        Ok(opts)
    }

    fn validate(&self) -> Result<(), String> {
        if self.count == 0 || self.count > MAX_COUNT {
            return Err(format!(
                "--count {}: must be in 1..={MAX_COUNT}",
                self.count
            ));
        }
        if self.warmup > 1_000_000 {
            return Err(format!("--warmup {}: must be at most 1000000", self.warmup));
        }
        if self.size > MAX_SIZE {
            return Err(format!("--size {}: must be at most {MAX_SIZE}", self.size));
        }
        if !self.seal_cpu && self.size < MIN_LINK_SIZE {
            return Err(format!(
                "--size {}: link ping-pong requires at least {MIN_LINK_SIZE} bytes",
                self.size
            ));
        }
        if self.peer.is_some() {
            if self.seal_cpu {
                return Err("--seal-cpu cannot be combined with --peer".to_owned());
            }
            if self.bind.is_none() {
                return Err("--peer requires --bind ADDR".to_owned());
            }
            if self.id.is_none() {
                return Err("--peer requires --id 0 (initiator) or --id 1 (responder)".to_owned());
            }
            if self.sealed {
                return Err(
                    "--sealed with --peer is unsupported (use loopback pair mode without --peer, \
                     or `zr-bench link` with explicit TLS files)"
                        .to_owned(),
                );
            }
        } else if self.id.is_some() {
            return Err("--id requires --peer ADDR".to_owned());
        }
        Ok(())
    }
}

/// Output of a pure-CPU fragment sealing and receive-lock benchmark.
#[derive(Clone)]
pub struct SealCpuReport {
    /// Payload bytes per fragment.
    pub size: usize,
    /// Measured iterations.
    pub count: u64,
    /// Batched wall-clock mean sealing cost in nanoseconds per fragment.
    pub seal_mean_ns: f64,
    /// Batched wall-clock mean opening cost in nanoseconds per fragment.
    pub open_mean_ns: f64,
    /// Batched uncontended `Mutex` receive-lock acquire/release cost in ns.
    pub recv_lock_mean_ns: f64,
    /// Per-call sealing latency histogram (nanoseconds, includes clock overhead).
    pub seal_hist: Histogram,
    /// Per-call opening latency histogram (nanoseconds, includes clock overhead).
    pub open_hist: Histogram,
}

impl fmt::Display for SealCpuReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sl = self.seal_hist.summary();
        let ol = self.open_hist.summary();
        let combined = self.seal_mean_ns + self.open_mean_ns;
        let mib_per_s = if self.seal_mean_ns > 0.0 && self.size > 0 {
            (self.size as f64 / (1024.0 * 1024.0)) / (self.seal_mean_ns * 1e-9)
        } else {
            0.0
        };
        writeln!(
            f,
            "rdma-pingpong seal-cpu: size={}B count={} seal_mean={:.1}ns/frag ({:.1} MiB/s) open_mean={:.1}ns/frag combined={:.1}ns/frag recv_lock={:.1}ns/op",
            self.size,
            self.count,
            self.seal_mean_ns,
            mib_per_s,
            self.open_mean_ns,
            combined,
            self.recv_lock_mean_ns,
        )?;
        writeln!(
            f,
            "  seal (ns, sampled): p50={} p99={} p99.9={} max={}",
            sl.p50, sl.p99, sl.p999, sl.max
        )?;
        write!(
            f,
            "  open (ns, sampled): p50={} p99={} p99.9={} max={}",
            ol.p50, ol.p99, ol.p999, ol.max
        )
    }
}

/// Output of an RDMA link ping-pong benchmark run.
#[derive(Clone)]
pub struct PingPongReport {
    /// Name of the verbs device selected (or `"configured"` in explicit bind mode).
    pub device: String,
    /// Whether the selected device is a software implementation.
    pub software: bool,
    /// Completion waiting policy.
    pub mode: PollMode,
    /// Whether fragments carried AES-256-GCM sealing.
    pub sealed: bool,
    /// Message payload bytes.
    pub size: usize,
    /// Measured round trips completed.
    pub count: u64,
    /// Elapsed wall time across the measured round trips.
    pub elapsed: Duration,
    /// Full round-trip latency histogram in nanoseconds.
    pub rtt: Histogram,
    /// Derived half-round-trip latency histogram in nanoseconds.
    pub one_way: Histogram,
    /// Initiator link counters snapshot taken immediately after the run.
    pub stats: LinkStats,
}

impl fmt::Display for PingPongReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.elapsed.as_secs_f64().max(1e-9);
        let rate = self.count as f64 / secs;
        let rl = self.rtt.summary();
        let ol = self.one_way.summary();
        writeln!(
            f,
            "rdma-pingpong: device={} software={} mode={} sealed={} size={}B count={} elapsed={secs:.3}s rate={rate:.1} rtt/s",
            self.device,
            self.software,
            self.mode.as_str(),
            self.sealed,
            self.size,
            self.count,
        )?;
        writeln!(
            f,
            "  rtt (us):     p50={:.2} p99={:.2} p99.9={:.2} max={:.2} mean={:.2}",
            rl.p50 as f64 / 1000.0,
            rl.p99 as f64 / 1000.0,
            rl.p999 as f64 / 1000.0,
            rl.max as f64 / 1000.0,
            self.rtt.mean() / 1000.0,
        )?;
        writeln!(
            f,
            "  one-way (us): p50={:.2} p99={:.2} p99.9={:.2} (half-rtt)",
            ol.p50 as f64 / 1000.0,
            ol.p99 as f64 / 1000.0,
            ol.p999 as f64 / 1000.0,
        )?;
        write!(
            f,
            "  links:        sent={} rdma_sent={} direct_hits={} rdma_received={} switches={} fallbacks={} lost={}",
            self.stats.sent,
            self.stats.rdma_sent,
            self.stats.direct_send_hits,
            self.stats.rdma_received,
            self.stats.rdma_switches,
            self.stats.rdma_fallbacks,
            self.stats.rdma_lost,
        )
    }
}

/// Outcome returned by [`run`].
pub enum PingPongOutcome {
    /// Usage help text requested.
    Help,
    /// Pure-CPU sealing benchmark completed.
    SealCpu(SealCpuReport),
    /// Initiator ping-pong run completed.
    PingPong(PingPongReport),
    /// Two-process responder finished cleanly after `echoed` replies.
    Responder {
        /// Number of ping messages echoed back.
        echoed: u64,
        /// Responder link counter snapshot.
        stats: LinkStats,
    },
}

/// Runs the pure-CPU AES-256-GCM fragment sealing and receive-lock benchmark.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn run_seal_cpu(opts: &PingPongOptions) -> Result<SealCpuReport, String> {
    opts.validate()?;
    linux::run_seal_cpu(opts)
}

/// Runs the pure-CPU sealing benchmark (unsupported outside Linux with glibc).
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn run_seal_cpu(_opts: &PingPongOptions) -> Result<SealCpuReport, String> {
    Err("RDMA is built only for Linux with glibc".to_owned())
}

/// Executes `zr-bench rdma-pingpong` according to `opts`.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
pub fn run(opts: &PingPongOptions) -> Result<PingPongOutcome, String> {
    if opts.help {
        return Ok(PingPongOutcome::Help);
    }
    opts.validate()?;
    if opts.seal_cpu {
        return run_seal_cpu(opts).map(PingPongOutcome::SealCpu);
    }
    linux::run_link_pingpong(opts)
}

/// Executes `zr-bench rdma-pingpong` (unsupported outside Linux with glibc).
#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
pub fn run(opts: &PingPongOptions) -> Result<PingPongOutcome, String> {
    if opts.help {
        return Ok(PingPongOutcome::Help);
    }
    Err("RDMA is built only for Linux with glibc".to_owned())
}

/// CLI entrypoint called from `zr-bench main`.
pub fn run_cli<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let opts = match PingPongOptions::parse(args) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("rdma-pingpong: {err}");
            return 1;
        }
    };
    match run(&opts) {
        Ok(PingPongOutcome::Help) => {
            println!("{USAGE}");
            0
        }
        Ok(PingPongOutcome::SealCpu(report)) => {
            println!("{report}");
            0
        }
        Ok(PingPongOutcome::PingPong(report)) => {
            println!("{report}");
            0
        }
        Ok(PingPongOutcome::Responder { echoed, stats }) => {
            println!(
                "rdma-pingpong responder: echoed={echoed} rdma_sent={} rdma_received={} switches={} fallbacks={}",
                stats.rdma_sent, stats.rdma_received, stats.rdma_switches, stats.rdma_fallbacks
            );
            0
        }
        Err(err) => {
            eprintln!("rdma-pingpong: {err}");
            1
        }
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
mod linux {
    use std::hint::black_box;
    use std::net::{IpAddr, Ipv6Addr, TcpListener};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::mpsc::{self, Receiver, SyncSender};
    use std::sync::{Arc, Mutex, OnceLock, PoisonError};
    use std::thread;
    use std::time::{Duration, Instant};

    use bytes::Bytes;
    use zr_base::Histogram;
    use zr_io::rdma::frame::{AAD_LEN, Lane, Seal, TAG_LEN};
    use zr_io::rdma::net::{self, Sysfs};
    use zr_io::rdma::verbs::{GidKind, LibVerbs, LinkLayer, Verbs};
    use zr_runtime::rdma::{Direction, KeyParams, select_device};
    use zr_runtime::{
        Inbound, LinkConfig, LinkStats, PeerLinks, RdmaConfig, RdmaMode, RdmaPoll, TcpLinks,
    };
    use zr_server::rdma_seal::{EXPORT_LEN, ExportedSecret, derive_seal};
    use zr_server::{PeerTls, TlsLinks, TlsSettings};
    use zr_transport::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::{PingPongOptions, PingPongOutcome, PingPongReport, PollMode, SealCpuReport};

    const CLUSTER: u64 = 0x5A52_5050_0000_0001;
    const TAG_PROTO: u8 = 1;
    const KIND_KICK: u32 = 0x4B49_434B;
    const KIND_ASK: u32 = 0x5049_4E47;
    const KIND_ECHO: u32 = 0x4543_484F;
    const KIND_QUIT: u32 = 0x5155_4954;
    const QUIT_ACK_SEQ: u64 = u64::MAX;
    const HEADER_BYTES: usize = 23;
    const PAIR_NAMES: [&str; 2] = ["node-0.pingpong.local", "node-1.pingpong.local"];

    pub(super) struct DiscoveredDevice {
        pub name: String,
        pub bind_ip: IpAddr,
        pub software: bool,
    }

    pub(super) fn discover_device(allow_software: bool) -> Result<DiscoveredDevice, String> {
        let verbs = LibVerbs::load().map_err(|why| format!("no RDMA library: {why}"))?;
        let names = verbs
            .device_names()
            .map_err(|why| format!("could not list RDMA devices: {why}"))?;
        if names.is_empty() {
            return Err("no RDMA device found".to_owned());
        }
        let sysfs = Sysfs::system();
        let mut software_candidate: Option<DiscoveredDevice> = None;
        let mut saw_software = false;

        for name in names {
            let Ok(ctx) = verbs.open(&name) else {
                continue;
            };
            let Ok(facts) = verbs.query_device(&ctx) else {
                let _ = verbs.close(ctx);
                continue;
            };
            if facts.iwarp {
                let _ = verbs.close(ctx);
                continue;
            }
            let is_sw = net::software_signs(&sysfs, &name, facts.vendor_id).is_software();
            let mut found_ip: Option<IpAddr> = None;
            for port in 1..=facts.ports {
                let Ok(pf) = verbs.query_port(&ctx, port) else {
                    continue;
                };
                if !pf.active() {
                    continue;
                }
                let Ok(gids) = verbs.gids(&ctx, port) else {
                    continue;
                };
                let ip = match pf.link_layer {
                    LinkLayer::Ethernet => gids
                        .iter()
                        .filter(|g| g.kind == GidKind::RoceV2)
                        .chain(gids.iter().filter(|g| g.kind == GidKind::RoceV1))
                        .find_map(|g| {
                            let addr = Ipv6Addr::from(g.raw).to_ipv4_mapped().map(IpAddr::V4)?;
                            let iface = net::interface_of(addr).ok()??;
                            net::choose_gid(&gids, pf.link_layer, &iface, addr, &sysfs)?;
                            TcpListener::bind((addr, 0)).ok()?;
                            Some(addr)
                        }),
                    LinkLayer::InfiniBand | LinkLayer::Unspecified => None,
                };
                if ip.is_some() {
                    found_ip = ip;
                    break;
                }
            }
            let _ = verbs.close(ctx);
            if let Some(bind_ip) = found_ip {
                if is_sw {
                    saw_software = true;
                }
                let dev = DiscoveredDevice {
                    name,
                    bind_ip,
                    software: is_sw,
                };
                if !is_sw {
                    return Ok(dev);
                }
                if allow_software && software_candidate.is_none() {
                    software_candidate = Some(dev);
                }
            }
        }

        if let Some(dev) = software_candidate {
            return Ok(dev);
        }
        if saw_software && !allow_software {
            return Err(
                "only software RDMA device(s) found; pass --software to opt in for functional checks"
                    .to_owned(),
            );
        }
        Err("no active RDMA port with a bindable local IPv4 address".to_owned())
    }

    fn select_for_ip(ip: IpAddr, allow_software: bool) -> Result<DiscoveredDevice, String> {
        if ip.is_unspecified() {
            return discover_device(allow_software);
        }
        let verbs = LibVerbs::load().map_err(|why| format!("no RDMA library: {why}"))?;
        let sysfs = Sysfs::system();
        let Some(iface) =
            net::interface_of(ip).map_err(|e| format!("lookup interface for {ip}: {e}"))?
        else {
            return Err(format!(
                "--bind {ip}: no local network interface owns this address"
            ));
        };
        let cfg = RdmaConfig {
            mode: RdmaMode::Auto,
            software: allow_software,
            ..RdmaConfig::default()
        };
        let chosen = select_device(&verbs, &sysfs, cfg, None, Some(&iface), Some(ip))
            .map_err(|rej| rej.reason)?;
        Ok(DiscoveredDevice {
            name: chosen.name,
            bind_ip: ip,
            software: chosen.software,
        })
    }

    fn elapsed_ns(dur: Duration) -> u64 {
        u64::try_from(dur.as_nanos()).unwrap_or(u64::MAX)
    }

    pub(super) fn run_seal_cpu(opts: &PingPongOptions) -> Result<SealCpuReport, String> {
        let secret = ExportedSecret::from_bytes([0x5Au8; EXPORT_LEN]);
        let p_out = KeyParams {
            cluster_id: CLUSTER,
            sender: 0,
            receiver: 1,
            peer: 1,
            direction: Direction::Out,
            lane: Lane::Protocol,
            session_id: 0x0102_0304_0506_0708,
            nonce_a: [0x11; 16],
            nonce_b: [0x22; 16],
            epoch: 0,
        };
        let p_in = KeyParams {
            direction: Direction::In,
            peer: 0,
            ..p_out
        };
        let mut sealer = derive_seal(&secret, p_out)
            .ok_or_else(|| "failed to derive outbound AES-256-GCM seal".to_owned())?;
        let mut opener = derive_seal(&secret, p_in)
            .ok_or_else(|| "failed to derive inbound AES-256-GCM seal".to_owned())?;

        let aad = [0x33u8; AAD_LEN];
        let mut buf = vec![0xA5u8; opts.size];
        let mut tag = [0u8; TAG_LEN];
        let mut num = 0u64;

        for _ in 0..opts.warmup {
            sealer.seal(num, &aad, &mut buf, &mut tag);
            opener
                .open(num, &aad, &mut buf, &tag)
                .map_err(|_| "warmup fragment failed to open".to_owned())?;
            num = num.wrapping_add(1);
        }

        // Un-instrumented batched loops for accurate mean ns/frag without clock overhead.
        // Cap batch working set at ~16 MiB so large fragment sizes stay cache- and RAM-friendly.
        let max_by_mem = (16 * 1024 * 1024 / opts.size.max(64)).clamp(1, 4096);
        let batch_n = usize::try_from(opts.count)
            .unwrap_or(max_by_mem)
            .min(max_by_mem);
        let mut tags = vec![[0u8; TAG_LEN]; batch_n];
        let mut payloads = vec![vec![0xA5u8; opts.size]; batch_n];

        let mut remaining = opts.count;
        let mut seal_total = Duration::ZERO;
        let mut open_total = Duration::ZERO;
        while remaining > 0 {
            let chunk = usize::try_from(remaining).unwrap_or(batch_n).min(batch_n);
            let base_num = num;
            let t0 = Instant::now();
            for (i, (payload, tag)) in payloads[..chunk]
                .iter_mut()
                .zip(&mut tags[..chunk])
                .enumerate()
            {
                sealer.seal(base_num + i as u64, &aad, payload, tag);
            }
            seal_total += t0.elapsed();
            black_box(&tags[..chunk]);

            let t1 = Instant::now();
            for (i, (payload, tag)) in payloads[..chunk].iter_mut().zip(&tags[..chunk]).enumerate()
            {
                opener
                    .open(base_num + i as u64, &aad, payload, tag)
                    .map_err(|_| "batched fragment failed to open".to_owned())?;
            }
            open_total += t1.elapsed();
            black_box(&payloads[..chunk]);

            num = num.wrapping_add(chunk as u64);
            remaining -= chunk as u64;
        }

        // Sampled per-call histograms for tail visibility.
        let sample_n = opts.count.min(20_000);
        let mut seal_hist = Histogram::new();
        let mut open_hist = Histogram::new();
        for _ in 0..sample_n {
            let t0 = Instant::now();
            sealer.seal(num, &aad, &mut buf, &mut tag);
            seal_hist.record(elapsed_ns(t0.elapsed()));
            black_box(&tag);

            let t1 = Instant::now();
            opener
                .open(num, &aad, &mut buf, &tag)
                .map_err(|_| "sampled fragment failed to open".to_owned())?;
            open_hist.record(elapsed_ns(t1.elapsed()));
            black_box(&buf);

            num = num.wrapping_add(1);
        }

        // Uncontended receive-lock acquisition/release cost.
        let recv_lock = Mutex::new(0u64);
        let lock_iters = opts.count.max(1_000);
        let t_lock = Instant::now();
        for i in 0..lock_iters {
            let mut g = recv_lock.lock().unwrap_or_else(PoisonError::into_inner);
            *g = g.wrapping_add(i);
            black_box(*g);
        }
        let lock_elapsed = t_lock.elapsed();

        Ok(SealCpuReport {
            size: opts.size,
            count: opts.count,
            seal_mean_ns: seal_total.as_secs_f64() * 1e9 / opts.count as f64,
            open_mean_ns: open_total.as_secs_f64() * 1e9 / opts.count as f64,
            recv_lock_mean_ns: lock_elapsed.as_secs_f64() * 1e9 / lock_iters as f64,
            seal_hist,
            open_hist,
        })
    }

    fn encode_msg(kind: u32, sender: u16, seq: u64, size: usize) -> Bytes {
        let len = size.max(HEADER_BYTES);
        let mut buf = vec![0u8; len];
        buf[0] = TAG_PROTO;
        buf[1..9].copy_from_slice(&CLUSTER.to_le_bytes());
        buf[9..13].copy_from_slice(&kind.to_le_bytes());
        buf[13..15].copy_from_slice(&sender.to_le_bytes());
        buf[15..23].copy_from_slice(&seq.to_le_bytes());
        for (i, b) in buf[HEADER_BYTES..].iter_mut().enumerate() {
            *b = (seq as u8).wrapping_add((i & 0xff) as u8);
        }
        Bytes::from(buf)
    }

    fn decode_msg(msg: &[u8]) -> Option<(u32, u16, u64)> {
        if msg.len() < HEADER_BYTES || msg[0] != TAG_PROTO {
            return None;
        }
        let kind = u32::from_le_bytes([msg[9], msg[10], msg[11], msg[12]]);
        let sender = u16::from_le_bytes([msg[13], msg[14]]);
        let seq = u64::from_le_bytes([
            msg[15], msg[16], msg[17], msg[18], msg[19], msg[20], msg[21], msg[22],
        ]);
        Some((kind, sender, seq))
    }

    struct EchoInbound {
        me: u16,
        size: usize,
        busy: bool,
        links: OnceLock<Arc<dyn PeerLinks>>,
        kicks: AtomicU64,
        echoed: AtomicU64,
        last_echo: AtomicU64,
        quit: AtomicBool,
        echo_tx: SyncSender<u64>,
    }

    impl EchoInbound {
        fn new(me: u16, size: usize, busy: bool) -> (Arc<Self>, Receiver<u64>) {
            let (echo_tx, echo_rx) = mpsc::sync_channel(64);
            let arc = Arc::new(Self {
                me,
                size,
                busy,
                links: OnceLock::new(),
                kicks: AtomicU64::new(0),
                echoed: AtomicU64::new(0),
                last_echo: AtomicU64::new(0),
                quit: AtomicBool::new(false),
                echo_tx,
            });
            (arc, echo_rx)
        }

        fn wait_echo(
            &self,
            rx: &Receiver<u64>,
            want: u64,
            timeout: Duration,
        ) -> Result<(), String> {
            let deadline = Instant::now() + timeout;
            if self.busy {
                let mut spins = 0u32;
                loop {
                    if self.last_echo.load(Ordering::Acquire) == want {
                        return Ok(());
                    }
                    spins = spins.wrapping_add(1);
                    if spins & 0x3f == 0 && Instant::now() >= deadline {
                        return Err(format!("timed out waiting for echo {want}"));
                    }
                    core::hint::spin_loop();
                }
            }
            loop {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return Err(format!("timed out waiting for echo {want}"));
                }
                match rx.recv_timeout(rem) {
                    Ok(got) if got == want => return Ok(()),
                    Ok(_) => {}
                    Err(_) => return Err(format!("timed out waiting for echo {want}")),
                }
            }
        }
    }

    impl Inbound for EchoInbound {
        fn deliver(&self, version: u16, message: Bytes) {
            let Some((kind, from, seq)) = decode_msg(&message) else {
                return;
            };
            match kind {
                KIND_KICK => {
                    self.kicks.fetch_add(1, Ordering::Release);
                }
                KIND_ASK => {
                    if let Some(links) = self.links.get() {
                        let reply = encode_msg(KIND_ECHO, self.me, seq, self.size);
                        if links.send(from, version, reply) {
                            self.echoed.fetch_add(1, Ordering::Release);
                        }
                    }
                }
                KIND_ECHO => {
                    self.last_echo.store(seq, Ordering::Release);
                    if !self.busy {
                        let _ = self.echo_tx.try_send(seq);
                    }
                }
                KIND_QUIT => {
                    if let Some(links) = self.links.get() {
                        let ack = encode_msg(KIND_ECHO, self.me, QUIT_ACK_SEQ, HEADER_BYTES + 1);
                        let _ = links.send(from, version, ack);
                    }
                    self.quit.store(true, Ordering::Release);
                }
                _ => {}
            }
        }
    }

    enum EndpointLinks {
        Plain(Arc<TcpLinks>),
        Tls(Arc<TlsLinks>),
    }

    impl EndpointLinks {
        fn as_peer_links(&self) -> Arc<dyn PeerLinks> {
            match self {
                Self::Plain(l) => l.clone(),
                Self::Tls(l) => l.clone(),
            }
        }

        fn stats(&self) -> LinkStats {
            match self {
                Self::Plain(l) => l.stats(),
                Self::Tls(l) => l.stats(),
            }
        }

        fn version_for(&self, to: u16) -> u16 {
            let mut vers = [0u16; 2];
            match self {
                Self::Plain(l) => l.versions(&mut vers),
                Self::Tls(l) => l.versions(&mut vers),
            }
            vers[usize::from(to)]
        }

        fn send_checked(&self, to: u16, msg: Bytes, timeout: Duration) -> Result<(), String> {
            let deadline = Instant::now() + timeout;
            let ver = self.version_for(to);
            let links = self.as_peer_links();
            while !links.send(to, ver, msg.clone()) {
                if Instant::now() >= deadline {
                    return Err(format!("timed out queueing message to node {to}"));
                }
                core::hint::spin_loop();
            }
            Ok(())
        }

        fn stop(&self) {
            self.as_peer_links().stop();
        }
    }

    fn ephemeral_peer_tls() -> Result<(PeerTls, PeerTls), String> {
        let ca_key = rcgen::KeyPair::generate().map_err(|e| format!("generate CA key: {e}"))?;
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new())
            .map_err(|e| format!("CA cert params: {e}"))?;
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| format!("sign CA cert: {e}"))?;
        let ca_der: Vec<CertificateDer<'static>> = vec![ca_cert.der().clone()];

        let issue = |idx: usize| -> Result<TlsSettings, String> {
            let key = rcgen::KeyPair::generate().map_err(|e| format!("generate node key: {e}"))?;
            let mut params = rcgen::CertificateParams::new(vec![PAIR_NAMES[idx].to_owned()])
                .map_err(|e| format!("node cert params: {e}"))?;
            params.extended_key_usages = vec![
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            ];
            let cert = params
                .signed_by(&key, &ca_cert, &ca_key)
                .map_err(|e| format!("sign node cert: {e}"))?;
            let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
            Ok(TlsSettings::new(vec![cert.der().clone()], priv_key))
        };

        let tls0 = PeerTls::new(0, &PAIR_NAMES, ca_der.clone(), issue(0)?)
            .map_err(|e| format!("PeerTls(0): {e}"))?;
        let tls1 = PeerTls::new(1, &PAIR_NAMES, ca_der, issue(1)?)
            .map_err(|e| format!("PeerTls(1): {e}"))?;
        Ok((tls0, tls1))
    }

    fn make_link_config(opts: &PingPongOptions) -> LinkConfig {
        let poll = match opts.mode {
            PollMode::Event => RdmaPoll::Profile,
            PollMode::Busy => RdmaPoll::Busy,
        };
        LinkConfig {
            cluster_id: CLUSTER,
            keep_alive: Duration::ZERO,
            rdma: RdmaConfig {
                mode: RdmaMode::On,
                software: opts.software,
                trusted_fabric: false,
                poll,
            },
            ..LinkConfig::default()
        }
    }

    fn wait_for(
        what: &str,
        timeout: Duration,
        mut pred: impl FnMut() -> bool,
    ) -> Result<(), String> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if pred() {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(5));
        }
        Err(format!("timed out waiting for {what}"))
    }

    fn measure_round_trips(
        links: &EndpointLinks,
        inbound: &EchoInbound,
        rx: &Receiver<u64>,
        opts: &PingPongOptions,
        device: String,
        software: bool,
    ) -> Result<PingPongReport, String> {
        let mut seq = 1u64;
        for _ in 0..opts.warmup {
            let msg = encode_msg(KIND_ASK, 0, seq, opts.size);
            links.send_checked(1, msg, opts.timeout)?;
            inbound.wait_echo(rx, seq, opts.timeout)?;
            seq += 1;
        }

        let mut rtt = Histogram::new();
        let mut one_way = Histogram::new();
        let started = Instant::now();
        for _ in 0..opts.count {
            let msg = encode_msg(KIND_ASK, 0, seq, opts.size);
            let t0 = Instant::now();
            links.send_checked(1, msg, opts.timeout)?;
            inbound.wait_echo(rx, seq, opts.timeout)?;
            let ns = elapsed_ns(t0.elapsed());
            rtt.record(ns);
            one_way.record(ns / 2);
            seq += 1;
        }
        let elapsed = started.elapsed();
        let stats = links.stats();
        Ok(PingPongReport {
            device,
            software,
            mode: opts.mode,
            sealed: opts.sealed,
            size: opts.size,
            count: opts.count,
            elapsed,
            rtt,
            one_way,
            stats,
        })
    }

    pub(super) fn run_link_pingpong(opts: &PingPongOptions) -> Result<PingPongOutcome, String> {
        let busy = opts.mode == PollMode::Busy;
        let cfg = make_link_config(opts);

        if let (Some(bind_addr), Some(peer_addr), Some(me)) = (opts.bind, opts.peer, opts.id) {
            let listener =
                TcpListener::bind(bind_addr).map_err(|e| format!("bind {bind_addr}: {e}"))?;
            let local_addr = listener
                .local_addr()
                .map_err(|e| format!("local_addr: {e}"))?;
            let dev = select_for_ip(local_addr.ip(), opts.software)?;
            let addrs = if me == 0 {
                vec![local_addr, peer_addr]
            } else {
                vec![peer_addr, local_addr]
            };
            let to = 1 - me;
            let tcp =
                TcpLinks::new(me, listener, addrs, cfg).map_err(|e| format!("start links: {e}"))?;
            let ep = EndpointLinks::Plain(Arc::new(tcp));
            let (echo, rx) = EchoInbound::new(me, opts.size, busy);
            let _ = echo.links.set(ep.as_peer_links());
            ep.as_peer_links()
                .start(echo.clone())
                .map_err(|e| format!("RDMA start failed: {e}"))?;

            let kick = encode_msg(KIND_KICK, me, 0, opts.size);
            let mut last_kick: Option<Instant> = None;
            let res = (|| -> Result<PingPongOutcome, String> {
                wait_for("RDMA session promotion with peer", opts.timeout, || {
                    let s = ep.stats();
                    if s.rdma_peers == 1 && s.rdma_switches >= 3 {
                        return true;
                    }
                    let due = last_kick.is_none_or(|t| t.elapsed() >= Duration::from_millis(50));
                    if (s.connects == 0 || s.rdma_peers == 0) && due {
                        let ver = ep.version_for(to);
                        let _ = ep.as_peer_links().send(to, ver, kick.clone());
                        last_kick = Some(Instant::now());
                    }
                    false
                })?;

                if me == 0 {
                    let report =
                        measure_round_trips(&ep, &echo, &rx, opts, dev.name, dev.software)?;
                    if ep
                        .send_checked(
                            1,
                            encode_msg(KIND_QUIT, 0, QUIT_ACK_SEQ, HEADER_BYTES + 1),
                            Duration::from_secs(1),
                        )
                        .is_ok()
                    {
                        let _ = echo.wait_echo(&rx, QUIT_ACK_SEQ, Duration::from_millis(500));
                    }
                    Ok(PingPongOutcome::PingPong(report))
                } else {
                    let mut last_seen = echo.echoed.load(Ordering::Acquire);
                    let mut last_progress = Instant::now();
                    while !echo.quit.load(Ordering::Acquire) {
                        let cur = echo.echoed.load(Ordering::Acquire);
                        if cur != last_seen {
                            last_seen = cur;
                            last_progress = Instant::now();
                        } else if last_progress.elapsed() >= opts.timeout {
                            break;
                        }
                        thread::sleep(Duration::from_millis(2));
                    }
                    Ok(PingPongOutcome::Responder {
                        echoed: echo.echoed.load(Ordering::Acquire),
                        stats: ep.stats(),
                    })
                }
            })();
            ep.stop();
            return res;
        }

        // Self-contained loopback pair mode.
        let dev = match opts.bind {
            Some(addr) => select_for_ip(addr.ip(), opts.software)?,
            None => discover_device(opts.software)?,
        };
        let bind_ip = dev.bind_ip;
        let l0 = TcpListener::bind((bind_ip, 0))
            .map_err(|e| format!("bind node 0 on {bind_ip}: {e}"))?;
        let l1 = TcpListener::bind((bind_ip, 0))
            .map_err(|e| format!("bind node 1 on {bind_ip}: {e}"))?;
        let addrs = vec![
            l0.local_addr().map_err(|e| format!("local_addr 0: {e}"))?,
            l1.local_addr().map_err(|e| format!("local_addr 1: {e}"))?,
        ];

        let (ep0, ep1) = if opts.sealed {
            let (tls0, tls1) = ephemeral_peer_tls()?;
            let a = TlsLinks::new(l0, addrs.clone(), tls0, cfg)
                .map_err(|e| format!("TlsLinks(0): {e}"))?;
            let b = TlsLinks::new(l1, addrs, tls1, cfg).map_err(|e| format!("TlsLinks(1): {e}"))?;
            (
                EndpointLinks::Tls(Arc::new(a)),
                EndpointLinks::Tls(Arc::new(b)),
            )
        } else {
            let a = TcpLinks::new(0, l0, addrs.clone(), cfg)
                .map_err(|e| format!("TcpLinks(0): {e}"))?;
            let b = TcpLinks::new(1, l1, addrs, cfg).map_err(|e| format!("TcpLinks(1): {e}"))?;
            (
                EndpointLinks::Plain(Arc::new(a)),
                EndpointLinks::Plain(Arc::new(b)),
            )
        };

        let (echo0, rx0) = EchoInbound::new(0, opts.size, busy);
        let (echo1, _rx1) = EchoInbound::new(1, opts.size, busy);
        let _ = echo0.links.set(ep0.as_peer_links());
        let _ = echo1.links.set(ep1.as_peer_links());

        if let Err(e) = ep0.as_peer_links().start(echo0.clone()) {
            ep0.stop();
            return Err(format!("node 0 RDMA start failed: {e}"));
        }
        if let Err(e) = ep1.as_peer_links().start(echo1.clone()) {
            ep0.stop();
            ep1.stop();
            return Err(format!("node 1 RDMA start failed: {e}"));
        }

        let res = (|| -> Result<PingPongOutcome, String> {
            let kick0 = encode_msg(KIND_KICK, 0, 0, opts.size);
            let kick1 = encode_msg(KIND_KICK, 1, 0, opts.size);
            ep0.send_checked(1, kick0.clone(), opts.timeout)?;
            ep1.send_checked(0, kick1.clone(), opts.timeout)?;
            let mut last_retry = Instant::now();
            wait_for("initial link proof messages", opts.timeout, || {
                if echo0.kicks.load(Ordering::Acquire) >= 1
                    && echo1.kicks.load(Ordering::Acquire) >= 1
                {
                    return true;
                }
                if last_retry.elapsed() >= Duration::from_millis(50) {
                    if ep0.stats().connects == 0 {
                        let ver = ep0.version_for(1);
                        let _ = ep0.as_peer_links().send(1, ver, kick0.clone());
                    }
                    if ep1.stats().connects == 0 {
                        let ver = ep1.version_for(0);
                        let _ = ep1.as_peer_links().send(0, ver, kick1.clone());
                    }
                    last_retry = Instant::now();
                }
                false
            })?;
            wait_for(
                "RDMA session promotion on all traffic classes",
                opts.timeout,
                || {
                    let s0 = ep0.stats();
                    let s1 = ep1.stats();
                    s0.rdma_peers == 1
                        && s1.rdma_peers == 1
                        && s0.rdma_switches >= 3
                        && s1.rdma_switches >= 3
                },
            )?;
            measure_round_trips(&ep0, &echo0, &rx0, opts, dev.name, dev.software)
                .map(PingPongOutcome::PingPong)
        })();

        ep0.stop();
        ep1.stop();
        res
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_parse_defaults_and_bare_or_valued_flags() {
        let def = PingPongOptions::parse(Vec::<String>::new()).unwrap();
        assert_eq!(def.count, DEFAULT_COUNT);
        assert_eq!(def.warmup, 100);
        assert_eq!(def.size, DEFAULT_SIZE);
        assert_eq!(def.mode, PollMode::Event);
        assert!(!def.sealed);
        assert!(!def.software);
        assert!(!def.seal_cpu);
        assert!(def.bind.is_none() && def.peer.is_none() && def.id.is_none());

        let parsed = PingPongOptions::parse([
            "--count",
            "250",
            "--size=128",
            "--mode",
            "busy",
            "--sealed",
            "--software",
            "on",
            "--warmup",
            "10",
            "--timeout-secs",
            "30",
        ])
        .unwrap();
        assert_eq!(parsed.count, 250);
        assert_eq!(parsed.warmup, 10);
        assert_eq!(parsed.size, 128);
        assert_eq!(parsed.mode, PollMode::Busy);
        assert!(parsed.sealed);
        assert!(parsed.software);
        assert_eq!(parsed.timeout, Duration::from_secs(30));

        let off = PingPongOptions::parse(["--sealed", "off", "--seal-cpu", "--size", "0"]).unwrap();
        assert!(!off.sealed);
        assert!(off.seal_cpu);
        assert_eq!(off.size, 0);
    }

    #[test]
    fn options_reject_invalid_values_and_combinations() {
        assert!(PingPongOptions::parse(["--unknown"]).is_err());
        assert!(PingPongOptions::parse(["--count", "0"]).is_err());
        assert!(PingPongOptions::parse(["--size", "8"]).is_err());
        assert!(PingPongOptions::parse(["--size", "40000"]).is_err());
        assert!(PingPongOptions::parse(["--mode", "invalid"]).is_err());
        assert!(PingPongOptions::parse(["--peer", "127.0.0.1:9000"]).is_err());
        assert!(
            PingPongOptions::parse(["--bind", "127.0.0.1:9000", "--peer", "127.0.0.1:9001"])
                .is_err()
        );
        assert!(
            PingPongOptions::parse([
                "--bind",
                "127.0.0.1:9000",
                "--peer",
                "127.0.0.1:9001",
                "--id",
                "0",
                "--sealed",
            ])
            .is_err()
        );
        assert!(PingPongOptions::parse(["--id", "0"]).is_err());
        assert!(PingPongOptions::parse(["--timeout-secs", "0"]).is_err());
        assert!(PingPongOptions::parse(["--bind", ""]).is_err());
        assert!(PingPongOptions::parse(["--count", ""]).is_err());
    }

    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn seal_cpu_measures_monotonic_percentiles_and_formats_cleanly() {
        let opts =
            PingPongOptions::parse(["--seal-cpu", "--count", "200", "--size", "256"]).unwrap();
        let report = run_seal_cpu(&opts).unwrap();
        assert_eq!(report.count, 200);
        assert_eq!(report.size, 256);
        assert!(report.seal_mean_ns > 0.0);
        assert!(report.open_mean_ns > 0.0);
        let sl = report.seal_hist.summary();
        let ol = report.open_hist.summary();
        assert!(sl.p50 <= sl.p99 && sl.p99 <= sl.p999);
        assert!(ol.p50 <= ol.p99 && ol.p99 <= ol.p999);
        let text = report.to_string();
        assert!(text.contains("rdma-pingpong seal-cpu:"));
        assert!(text.contains("recv_lock="));
    }

    #[cfg(not(all(target_os = "linux", target_env = "gnu")))]
    #[test]
    fn non_linux_returns_clear_unsupported_error() {
        let opts = PingPongOptions::default();
        let err = run(&opts).err().unwrap();
        assert!(err.contains("Linux with glibc"));
    }
}
