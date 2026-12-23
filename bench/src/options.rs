//! What a command line asks `zr-bench` to run.

use std::time::Duration;

use zr_runtime::{Profile, RuntimeConfig};
use zr_server::ServerConfig;

use crate::{Args, Load};

/// The runs `zr-bench` has, but for `compare`, which reads its own options.
const RUNS: &[&str] = &[
    "closed", "open", "network", "h3", "allocs", "cluster", "all",
];

/// The options of those runs. A run is not refused an option it has no use
/// for, so that one command line serves several runs, as it always has; an
/// option that no run has is refused.
const KNOWN: &[&str] = &[
    "partitions",
    "seconds",
    "duration",
    "keys",
    "payload",
    "idem",
    "subscribers",
    "threads",
    "depth",
    "rate",
    "senders",
    "clients",
    "edges",
    "batch",
    "bell",
    "profile",
    "pin-from",
    "edge-pin-from",
    "prefault",
    "dir",
    "sync",
    "uring",
    "ring",
    "direct-io",
    "shared-flush",
    "tls",
    "link",
    "affine",
    "spin",
    "idle-seconds",
    "writes-in-flight",
    "reuse-segments",
    "histograms",
    "direct-send",
];

/// Transport link used by `zr-bench network`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkLink {
    /// Plain TCP over loopback (default).
    #[default]
    Tcp,
    /// Local Unix-socket shared-memory ring pair.
    Shm,
}

/// How many commands each caller of the closed loop and of `cluster` keeps
/// on their way, unless `--depth` says.
const CLOSED_DEPTH: usize = 64;

/// How many commands each client of `network` keeps on their way, unless
/// `--depth` says.
const NETWORK_DEPTH: usize = 1;

/// What a command line asks `zr-bench` to run, with the default of
/// everything the line leaves out.
///
/// The defaults are the load that every figure from before there was a
/// choice was measured with: a test pins them, so that a later figure can
/// be set beside an earlier one (DX10004). How the files under `--dir` are
/// written is read apart from this, by the program.
#[derive(Clone, Debug, PartialEq)]
pub struct Options {
    /// Which run: `all`, unless the first word names one.
    pub what: String,
    /// `--partitions`: how many partitions the runtime has, or each node of
    /// the group.
    pub partitions: u32,
    /// `--seconds`, or `--duration`, which is another name for it: how long
    /// each loop runs.
    pub seconds: f64,
    /// `--keys`, `--payload` and `--idem`: what each command is.
    pub load: Load,
    /// `--subscribers`: how many subscribers each key has.
    pub subscribers: usize,
    /// `--threads`: the callers of the closed loop and of `cluster`.
    pub threads: usize,
    /// `--depth`, where it is given: how many commands each caller or
    /// client keeps on their way.
    pub depth: Option<usize>,
    /// `--rate`: the commands a second of the open loop.
    pub rate: u64,
    /// Whether `--rate` was explicitly passed on the command line.
    pub rate_given: bool,
    /// `--senders`: the threads the open loop deals its commands to.
    pub senders: usize,
    /// `--clients`: the connections of `network` and of `h3`.
    pub clients: usize,
    /// `--edges`: the edge threads of the server that `network` and `h3`
    /// start.
    pub edges: usize,
    /// `--batch`: how many commands the clients of `network` send to a
    /// frame, or 0 for one to a frame.
    pub batch: usize,
    /// `--bell`: whether a partition whose write is on its way sleeps in
    /// its log until a sender rings its bell.
    pub bell: bool,
    /// `--link tcp|shm`: transport link used by `network` (default `tcp`).
    pub link: NetworkLink,
    /// `--affine on|off`: attach native connections directly to partition
    /// threads and send with warmed `AffineClient` connections (default `off`).
    pub affine: bool,
    /// `--spin N`: override `RuntimeConfig::spin`, the idle spin turns a
    /// partition runs before sleeping. `None` keeps the runtime profile
    /// default.
    pub spin: Option<u32>,
    /// `--tls on|off`: use TLS (`ALPN zr1` on `network`, mutual TLS peer links
    /// on `cluster`; default `off`).
    pub tls: bool,
    /// `--idle-seconds S`: after the timed `network` runs, hold `--clients`
    /// silent connections open for `S` seconds and report silent server thread
    /// processor time (default `0.0`, skipped).
    pub idle_seconds: f64,
    /// `--writes-in-flight K`: single-node WAL concurrent write depth (`1..=16`, default `1`).
    pub writes_in_flight: usize,
    /// `--reuse-segments N`: single-node WAL released segment pool size (default `0`).
    pub reuse_segments: usize,
    /// `--histograms on|off`: enable always-on `AtomicHistogram` recording (default `on`).
    pub histograms: bool,
    /// `--direct-send on|off`: enable `LinkConfig::direct_send` on `cluster` (default `on`).
    pub direct_send: bool,
}

impl Options {
    /// Reads the options of a command line. Panics on a run or an option
    /// that there is none of, and on a value that cannot be read, so that
    /// a mistyped line does not run another benchmark than the one asked
    /// for.
    pub fn from_args(args: &Args) -> Options {
        args.only(KNOWN);
        let what = args.words.first().map_or("all", String::as_str);
        assert!(
            RUNS.contains(&what) && args.words.len() <= 1,
            "{}: one of {}, or compare",
            args.words.join(" "),
            RUNS.join(", ")
        );
        assert!(
            args.get("seconds").is_none() || args.get("duration").is_none(),
            "--seconds and --duration are two names for one option: give one"
        );
        let seconds = match args.get("duration") {
            Some(_) => args.num("duration", 5.0),
            None => args.num("seconds", 5.0),
        };
        let link = match args.get("link") {
            None | Some("tcp") => NetworkLink::Tcp,
            Some("shm") => NetworkLink::Shm,
            Some(other) => panic!("--link {other}: tcp or shm"),
        };
        let idle_seconds: f64 = args.num("idle-seconds", 0.0);
        assert!(
            idle_seconds.is_finite() && idle_seconds >= 0.0,
            "--idle-seconds {idle_seconds}: must be a non-negative finite number"
        );
        let writes_in_flight: usize = args.num("writes-in-flight", 1);
        assert!(
            (1..=16).contains(&writes_in_flight),
            "--writes-in-flight {writes_in_flight}: must be in 1..=16"
        );
        Options {
            what: what.to_string(),
            partitions: args.num("partitions", 4),
            seconds,
            load: Load {
                keys: args.num("keys", 10_000),
                payload: args.num("payload", 0),
                idem: args.switch("idem", false),
            },
            subscribers: args.num("subscribers", 0),
            threads: args.num("threads", 4),
            depth: args.get("depth").map(|_| args.num("depth", 0)),
            rate: args.num("rate", 100_000),
            rate_given: args.get("rate").is_some(),
            senders: args.num("senders", 2),
            clients: args.num("clients", 16),
            edges: args.num("edges", 1),
            batch: args.num("batch", 0),
            bell: args.switch("bell", true),
            link,
            affine: args.switch("affine", false),
            spin: args.get("spin").map(|_| args.num("spin", 0)),
            tls: args.switch("tls", false),
            idle_seconds,
            writes_in_flight,
            reuse_segments: args.num("reuse-segments", 0),
            histograms: args.switch("histograms", true),
            direct_send: args.switch("direct-send", true),
        }
    }

    /// How long each loop runs.
    pub fn duration(&self) -> Duration {
        Duration::from_secs_f64(self.seconds)
    }

    /// How many commands each caller of the closed loop and of `cluster`
    /// keeps on their way: 64 unless `--depth` says.
    pub fn closed_depth(&self) -> usize {
        self.depth.unwrap_or(CLOSED_DEPTH)
    }

    /// How many commands each client of `network` keeps on their way: 1
    /// unless `--depth` says.
    pub fn network_depth(&self) -> usize {
        self.depth.unwrap_or(NETWORK_DEPTH)
    }

    /// The `--rate` value when explicitly passed on the command line and
    /// greater than zero, selecting open-loop mode for `network`, `h3`, and
    /// `cluster`. Returns `None` when omitted or `--rate 0`.
    pub fn given_rate(&self) -> Option<u64> {
        (self.rate_given && self.rate > 0).then_some(self.rate)
    }
}

/// `--profile`, `--pin-from`, `--edge-pin-from`, `--prefault` and
/// `--direct-io`: the runtime's profile, the processors its partitions and
/// the server's edges are pinned to, whether it touches its memory at the
/// start, and whether it has its logs written past the page cache. They are
/// read apart from [`Options`], and a line that gives none of them builds
/// the runtime and the server as they always were.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Placement {
    /// `--profile frugal|latency`: frugal unless given.
    pub profile: Profile,
    /// `--pin-from`: the processor of the first partition, or of node 0's
    /// first partition in a group.
    pub pin_from: Option<usize>,
    /// `--edge-pin-from`: the processor of the server's first edge. The
    /// runtime's threads that are not pinned keep off the edges'
    /// processors too.
    pub edge_pin_from: Option<usize>,
    /// `--prefault on|off`, where it is given; otherwise as the profile
    /// chooses.
    pub prefault: Option<bool>,
    /// `--direct-io on|off`, where it is given; otherwise off, which
    /// neither profile changes. The same switch has the files under `--dir`
    /// written past the page cache from the start.
    pub direct_io: Option<bool>,
}

impl Placement {
    /// Reads them from a command line. Panics on a value that cannot be
    /// read.
    pub fn from_args(args: &Args) -> Placement {
        let profile = match args.get("profile") {
            None | Some("frugal") => Profile::Frugal,
            Some("latency") => Profile::Latency,
            Some(other) => panic!("--profile {other}: frugal or latency"),
        };
        Placement {
            profile,
            pin_from: args.get("pin-from").map(|_| args.num("pin-from", 0)),
            edge_pin_from: args
                .get("edge-pin-from")
                .map(|_| args.num("edge-pin-from", 0)),
            prefault: args.get("prefault").map(|_| args.switch("prefault", false)),
            direct_io: args
                .get("direct-io")
                .map(|_| args.switch("direct-io", false)),
        }
    }

    /// Whether the line gave none of them.
    pub fn is_default(&self) -> bool {
        *self == Placement::default()
    }

    /// Sets a runtime's settings as the line says: the profile, with the
    /// settings it chooses, then the partitions' processors, moved on by
    /// `offset` (for node `n` of a group of nodes with `p` partitions each,
    /// `n * p`), the processors of the server's `edges` edges to keep off,
    /// and `prefault` and `direct_io` where they are given.
    pub fn configure(&self, cfg: &mut RuntimeConfig, offset: usize, edges: usize) {
        cfg.set_profile(self.profile);
        cfg.pin_from = self.pin_from.map(|first| first + offset);
        cfg.keep_off = self.edges(edges).edge_cores();
        if let Some(prefault) = self.prefault {
            cfg.prefault = prefault;
        }
        if let Some(direct_io) = self.direct_io {
            cfg.direct_io = direct_io;
        }
    }

    /// The server's settings for `edges` edges, pinned from
    /// `--edge-pin-from` where it is given.
    pub fn edges(&self, edges: usize) -> ServerConfig {
        ServerConfig {
            edges,
            pin_from: self.edge_pin_from,
            ..ServerConfig::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_testkit::ledger::Command;

    fn options(words: &[&str]) -> Options {
        Options::from_args(&Args::from_words(words.iter().map(|w| w.to_string())))
    }

    #[test]
    fn the_default_command_line_is_the_load_every_earlier_figure_was_measured_with() {
        let defaults = options(&[]);
        assert_eq!(
            defaults,
            Options {
                what: "all".to_string(),
                partitions: 4,
                seconds: 5.0,
                load: Load {
                    keys: 10_000,
                    payload: 0,
                    idem: false,
                },
                subscribers: 0,
                threads: 4,
                depth: None,
                rate: 100_000,
                rate_given: false,
                senders: 2,
                clients: 16,
                edges: 1,
                batch: 0,
                bell: true,
                link: NetworkLink::Tcp,
                affine: false,
                spin: None,
                tls: false,
                idle_seconds: 0.0,
                writes_in_flight: 1,
                reuse_segments: 0,
                histograms: true,
                direct_send: true,
            }
        );
        assert_eq!(defaults.duration(), Duration::from_secs(5));
        assert_eq!((defaults.closed_depth(), defaults.network_depth()), (64, 1));
        // Each command is a deposit of 1 with no idempotency key.
        assert!(defaults.load.is_plain());
        assert_eq!(defaults.load, Load::deposits(10_000));
        assert_eq!(defaults.load.command(), Command::Deposit(1));
        assert!(defaults.load.idem_keys().next_key().is_none());
        // Naming a run changes which loops run, and nothing of the load.
        for &what in RUNS {
            assert_eq!(
                options(&[what]),
                Options {
                    what: what.to_string(),
                    ..defaults.clone()
                }
            );
        }
    }

    #[test]
    fn the_options_of_a_load_are_taken_as_given() {
        let given = options(&[
            "closed",
            "--keys",
            "7",
            "--payload",
            "1024",
            "--idem",
            "on",
            "--subscribers",
            "3",
            "--depth",
            "8",
        ]);
        assert_eq!(
            given.load,
            Load {
                keys: 7,
                payload: 1024,
                idem: true,
            }
        );
        assert_eq!(given.subscribers, 3);
        assert_eq!((given.closed_depth(), given.network_depth()), (8, 8));
        assert_eq!(given.load.command(), Command::Memo(vec![0xAB; 1024]));
        assert!(given.load.idem_keys().next_key().is_some());
    }

    #[test]
    fn duration_is_another_name_for_seconds() {
        assert_eq!(options(&["--seconds", "0.5"]).seconds, 0.5);
        assert_eq!(options(&["--duration", "1800"]).seconds, 1800.0);
        assert_eq!(
            options(&["open", "--duration", "0.25"]).duration(),
            Duration::from_millis(250)
        );
    }

    #[test]
    fn given_rate_is_some_only_when_explicitly_passed_and_nonzero() {
        let omitted = options(&["network"]);
        assert_eq!(omitted.rate, 100_000);
        assert!(!omitted.rate_given);
        assert_eq!(omitted.given_rate(), None);

        let zero = options(&["network", "--rate", "0"]);
        assert_eq!(zero.rate, 0);
        assert!(zero.rate_given);
        assert_eq!(zero.given_rate(), None);

        let explicit = options(&["network", "--rate", "5000"]);
        assert_eq!(explicit.rate, 5000);
        assert!(explicit.rate_given);
        assert_eq!(explicit.given_rate(), Some(5000));
    }

    #[test]
    fn link_option_defaults_to_tcp_and_accepts_shm() {
        assert_eq!(options(&["network"]).link, NetworkLink::Tcp);
        assert_eq!(
            options(&["network", "--link", "tcp"]).link,
            NetworkLink::Tcp
        );
        assert_eq!(
            options(&["network", "--link", "shm"]).link,
            NetworkLink::Shm
        );
    }

    #[test]
    #[should_panic(expected = "--link rdma: tcp or shm")]
    fn unknown_link_option_is_refused() {
        let _ = options(&["network", "--link", "rdma"]);
    }

    #[test]
    fn affine_spin_tls_and_idle_options_are_parsed_as_given() {
        let default = options(&["network"]);
        assert!(!default.affine);
        assert_eq!(default.spin, None);
        assert!(!default.tls);
        assert_eq!(default.idle_seconds, 0.0);

        let given = options(&[
            "network",
            "--affine",
            "on",
            "--spin",
            "0",
            "--tls",
            "on",
            "--idle-seconds",
            "10",
        ]);
        assert!(given.affine);
        assert_eq!(given.spin, Some(0));
        assert!(given.tls);
        assert_eq!(given.idle_seconds, 10.0);

        let off = options(&[
            "network", "--affine", "off", "--spin", "250", "--tls", "off",
        ]);
        assert!(!off.affine);
        assert_eq!(off.spin, Some(250));
        assert!(!off.tls);

        // Bare boolean switches without an explicit `on` also work.
        let bare = options(&["network", "--affine", "--tls", "--spin", "0"]);
        assert!(bare.affine);
        assert!(bare.tls);
        assert_eq!(bare.spin, Some(0));
    }

    #[test]
    #[should_panic(expected = "--affine yes: on or off")]
    fn invalid_affine_switch_is_refused() {
        let _ = options(&["network", "--affine", "yes"]);
    }

    #[test]
    #[should_panic(expected = "--spin nope: not a number")]
    fn invalid_spin_value_is_refused() {
        let _ = options(&["network", "--spin", "nope"]);
    }

    #[test]
    #[should_panic(expected = "--idle-seconds")]
    fn negative_idle_seconds_is_refused() {
        let _ = options(&["network", "--idle-seconds", "-1"]);
    }

    fn placement(words: &[&str]) -> Placement {
        Placement::from_args(&Args::from_words(words.iter().map(|w| w.to_string())))
    }

    #[test]
    fn a_line_without_a_placement_leaves_the_runtime_and_the_server_as_they_were() {
        let none = placement(&["network", "--edges", "2", "--uring", "off"]);
        assert!(none.is_default());
        let mut cfg = RuntimeConfig::default();
        none.configure(&mut cfg, 0, 2);
        let default = RuntimeConfig::default();
        assert_eq!(
            (cfg.profile, cfg.pin_from, cfg.keep_off, cfg.prefault),
            (
                default.profile,
                default.pin_from,
                default.keep_off,
                default.prefault
            )
        );
        assert_eq!(cfg.call_spin, default.call_spin);
        let server = none.edges(2);
        assert_eq!((server.edges, server.pin_from), (2, None));
        assert!(server.edge_cores().is_empty());
    }

    #[test]
    fn the_edges_processors_are_kept_off_and_each_node_of_a_group_has_its_own() {
        let given = placement(&[
            "network",
            "--profile",
            "latency",
            "--pin-from",
            "8",
            "--edge-pin-from",
            "6",
            "--prefault",
            "off",
        ]);
        assert!(!given.is_default());
        let mut cfg = RuntimeConfig::default();
        given.configure(&mut cfg, 0, 2);
        assert_eq!(cfg.profile, Profile::Latency);
        assert_eq!(cfg.pin_from, Some(8));
        assert_eq!(cfg.keep_off.to_string(), "6-7");
        // The line's prefault is taken over the profile's; the profile's
        // other settings are kept.
        assert!(!cfg.prefault && cfg.huge_pages && cfg.local_memory);
        let server = given.edges(2);
        assert_eq!((server.edges, server.pin_from), (2, Some(6)));
        // Node 2 of a group of nodes of four partitions, with no server.
        let mut node = RuntimeConfig::default();
        placement(&["cluster", "--pin-from", "0"]).configure(&mut node, 8, 0);
        assert_eq!(
            (node.profile, node.pin_from, node.keep_off.is_empty()),
            (Profile::Frugal, Some(8), true)
        );
    }

    #[test]
    fn a_line_that_gives_direct_io_has_it_taken_over_the_profiles() {
        // Neither profile writes past the page cache unless the line asks.
        let mut cfg = RuntimeConfig::default();
        placement(&["closed", "--profile", "latency", "--pin-from", "8"]).configure(&mut cfg, 0, 0);
        assert!(!cfg.direct_io && cfg.prefault);
        let asked = placement(&[
            "closed",
            "--profile",
            "latency",
            "--pin-from",
            "8",
            "--direct-io",
            "on",
        ]);
        asked.configure(&mut cfg, 0, 0);
        assert!(cfg.direct_io && cfg.prefault);
        let off = placement(&[
            "closed",
            "--profile",
            "latency",
            "--pin-from",
            "8",
            "--direct-io",
            "off",
        ]);
        off.configure(&mut cfg, 0, 0);
        assert!(!cfg.direct_io && cfg.prefault);
        let on = placement(&["closed", "--direct-io", "on"]);
        assert!(!on.is_default());
        let mut frugal = RuntimeConfig::default();
        on.configure(&mut frugal, 0, 0);
        assert_eq!(
            (frugal.profile, frugal.direct_io, frugal.prefault),
            (Profile::Frugal, true, false)
        );
    }

    #[test]
    #[should_panic(expected = "--prefault maybe: on or off")]
    fn a_prefault_that_is_neither_on_nor_off_is_refused() {
        placement(&["--prefault", "maybe"]);
    }

    #[test]
    #[should_panic(expected = "two names for one option")]
    fn seconds_and_duration_together_are_refused() {
        options(&["--seconds", "5", "--duration", "5"]);
    }

    #[test]
    #[should_panic(expected = "--paylod: no such option")]
    fn an_option_that_no_run_has_is_refused() {
        options(&["closed", "--paylod", "100"]);
    }

    #[test]
    #[should_panic(expected = "closd: one of closed, open")]
    fn a_run_that_there_is_none_of_is_refused() {
        options(&["closd"]);
    }
}
