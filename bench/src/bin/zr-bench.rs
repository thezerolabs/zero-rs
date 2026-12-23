//! Runs the benchmarks.
//!
//! ```text
//! zr-bench [closed|open|network|h3|allocs|cluster|all] [--partitions 4] [--seconds 5]
//!          [--threads 4] [--depth 64] [--rate 100000] [--senders 2]
//!          [--clients 16] [--edges 1] [--batch N] [--keys 10000]
//!          [--payload BYTES] [--idem on|off] [--subscribers N]
//!          [--dir PATH] [--sync full|os] [--uring on|off]
//!          [--ring deferred|single|coop|plain] [--direct-io on|off]
//!          [--shared-flush on|off] [--bell on|off]
//!          [--profile frugal|latency] [--pin-from N] [--edge-pin-from N]
//!          [--prefault on|off] [--tls on|off] [--link tcp|shm]
//!          [--affine on|off] [--spin N] [--idle-seconds S]
//!          [--writes-in-flight K] [--reuse-segments N]
//!          [--histograms on|off] [--direct-send on|off]
//! zr-bench compare --level none|disk|quorum [--payload 100] [--rate 100000]
//!          [--seconds 1800] [--warmup 60] [--grace 30] [--dir PATH]
//!          [the options after --dir above] [--bell on|off]
//! zr-bench node --id N --peers ADDR,ADDR,ADDR [--listen ADDR] [--partitions 4]
//!          [--placement full|ring[:R]|P0;P1;...] [--client-addrs ADDR,...]
//!          [--edges 1] [--new-group on|off] [--wait-for-peers on|off]
//!          [--stop-after SECONDS] [--cluster-id N]
//!          [--tls-names NAME,NAME,NAME --tls-ca FILE --tls-cert FILE --tls-key FILE]
//!          [--dir PATH] [the options after --dir above] [--config FILE]
//!          [--callers on [--threads 4] [--depth 64] [--seconds 5]
//!          [--keys 10000] [--payload BYTES] [--idem on|off]]
//! zr-bench drive --nodes ADDR,ADDR,ADDR [--partitions 4] [--threads 4]
//!          [--depth 64] [--seconds 5] [--keys 10000] [--payload BYTES]
//!          [--idem on|off]
//! zr-bench link --id N --peers ADDR,ADDR [--seconds S [--to N]]
//!          [--stop-after SECONDS]
//!          [--tls-names NAME,NAME --tls-ca FILE --tls-cert FILE --tls-key FILE]
//! zr-bench connections --listen ADDR,ADDR [--kind native|http1|ws|mqtt|sub]
//!          [--edges 1] [--max-connections N] [--idle-timeout SECONDS]
//!          [--cert FILE [--tls-key ecdsa-p256|rsa-2048]] [--stop-after 600]
//! zr-bench connections --to ADDR,ADDR --count N [--kind native|http1|ws|mqtt|sub]
//!          [--threads 4] [--exchange BYTES] [--server-pid PID] [--settle 5]
//!          [--hold 0] [--cert FILE] [--pings ROUNDS] [--busy N]
//!          [--busy-seconds 10] [--delivery ROUNDS] [--sub-keys 1]
//!          [--idle-sweep SECONDS] [--probe-interval SECONDS]
//!          [--storm THREADS] [--storm-retries N] [--start-mb 12288]
//!          [--floor-mb 8192] [--stop-after 600]
//! zr-bench connections --to ADDR,ADDR --cert FILE --handshakes N
//!          [--resume 1] [--threads 4] [--server-pid PID] [--stop-after 600]
//! zr-bench tenant [--partitions 4] [--seconds 5] [--clients 16] [--edges 1]
//!          [--depth 1] [--batch N] [--keys 10000]
//! zr-bench rdma-pingpong [--count 1000] [--warmup N] [--size 64]
//!          [--mode event|busy] [--sealed] [--software] [--seal-cpu]
//!          [--bind ADDR [--peer ADDR --id 0|1]] [--timeout-secs 15]
//! zr-bench store-write [--backend dsync|iopoll|passthrough|all]
//!          [--path PATH] [--device PATH --i-understand-destructive]
//!          [--count 500] [--warmup N] [--size 4096] [--unit-bytes 4096]
//!          [--slots 64] [--direct-io on|off]
//! zr-bench blob [--mode write|read|all] [--size 65536] [--blobs 8]
//!          [--count 200] [--warmup N] [--threads 1]
//!          [--verify-on-read off|on] [--read-back on|off]
//!          [--max-open-reads 4] [--matrix] [--path DIR]
//! zr-bench blob-sync [--counts 1000000,10000000] [--names-page 256]
//! zr-bench blob-pins [--count 1000000] [--batch 1024] [--windows 4] [--dir PATH]
//! zr-bench scoped [--case all|partition|publish|catchup|archive|erasure|admit|subscribers|observer|drr|timer-storm|seal|hash|router|parity|segment-seek|log-limit]
//!          [--seconds 1.0] [--partitions 4]
//! zr-bench archive-manifest [--checkpoints 1000,100000,500000,1000000]
//!          [--sample-closes 128] [--dir PATH]
//! zr-bench state-restart [--ratio 10] [--cache-mib 16] [--table-mib 16]
//!          [--value-bytes 1024] [--snapshot-every 100000]
//!          [--tail-records 0] [--sync os|full] [--dir PATH]
//! zr-bench promotion [--state-mib 1|100|500] [--sync os|full] [--dir PATH]
//! ```
//!
//! `--duration` is another name for `--seconds`. A run or an option that
//! there is none of is refused, so that a mistyped line does not run
//! another benchmark than the one asked for.
//!
//! `--depth` is how many commands each caller keeps on their way: 64 unless
//! given in the closed loop, and 1 unless given for each client of
//! `network`. With `--batch`, the clients of `network` send their commands
//! that many to a frame, as one batch; without it, one to a frame.
//!
//! The open loop deals its commands to `--senders` threads, so that its own
//! sending does not set the rate it reaches.
//!
//! Each run prints its commands and its rate, a line of latencies with
//! their mean and how many there were, and the mean latency times the
//! rate: how many commands were on their way at a time, as the clock saw
//! them. A run that keeps a number of commands on their way cannot show
//! more than that number, and one caller with one command at a time shows
//! a little under 1 once the clock covers the whole of each call (DX10001,
//! DX10002).
//!
//! `--payload` gives every command that many bytes to carry: the command
//! is then the ledger's `memo`, a deposit of 1 whose record keeps the
//! bytes, and not a plain deposit. `--idem on` gives every command an
//! idempotency key of its own, so that its partition remembers the command
//! and its reply. `--subscribers` subscribes that many times to every key,
//! in this process, before the first loop; one thread reads what the
//! subscriptions are sent, which for each command is the ledger's notice
//! of the deposit and not the payload. Left out, the three leave the load
//! what it always was: plain deposits, no idempotency keys, no subscribers
//! (DX10004). With any of them, each loop is followed by what its load
//! came to: the records written, the commands answered as duplicates,
//! which a run has none of, the commands remembered, and what the
//! subscribers were sent and took. A subscriber that reads too slowly is
//! dropped as lagging, and the line says how many were.
//!
//! Without `--dir` the log is kept in memory, which measures the engine
//! alone. With it, every acknowledgement waits for the disk, and the
//! options after it say how the log is written. By default: with io_uring
//! on Linux (`--uring off`: a helper thread per file), on rings set up for
//! one thread with deferred task running (`--ring plain`: set up as they
//! were before there was a choice, D405), through the page cache
//! (`--direct-io on`: past it, D404), and with a full flush of its own
//! for each write (`--shared-flush on`: flushes shared between the
//! partitions, on macOS, D407). By default a partition whose write is on
//! its way sleeps in its log until the write ends or a sender rings its
//! bell; `--bell off` has it nap, as before there were bells (D406).
//!
//! `--profile latency --pin-from N` runs `closed`, `open` and `allocs` on a
//! runtime in the latency profile, its partitions pinned to processors `N`
//! on, where they never sleep. The default, `--profile frugal`, is the
//! runtime as it always was; `--pin-from` pins its partitions too.
//! `--edge-pin-from E` pins the edges of the server that `network` and `h3`
//! start to processors `E` on, and the runtime's threads that are not
//! pinned keep off those processors from its start; a run with a server in
//! the latency profile needs it, on processors no partition is pinned to.
//! `--prefault on|off` sets whether the runtime touches its memory at the
//! start, over what the profile chooses, and `--direct-io on|off` whether
//! it has its logs written past the page cache (off unless given, in both
//! profiles; where the files under `--dir` can be). In `cluster`, `--pin-from N` pins
//! node `n`'s partitions from processor `N + n * partitions`; the latency
//! profile is refused for the replicas of a group. A line that gives none
//! of these five builds the runtime and the server as it always did.
//!
//! `--affine on|off` enables partition-attached native connections on the
//! server (`attach_to_partitions` and listener routing advertisement) and runs
//! `network` with warmed `AffineClient` connections. `--spin N` overrides
//! `RuntimeConfig::spin` (note that `spin 0` runs as `1` on partition threads
//! without a resident). `--tls on|off` runs `network` over an ephemeral
//! self-signed TLS (`ALPN zr1`) listener or `cluster` over mutual TLS links.
//! `--idle-seconds S` holds `--clients` silent connections open for `S` seconds
//! after the timed `network` phases to measure silent server thread CPU time.
//!
//! Each run ends with what the storage did and how the partitions slept,
//! counted from the start, so that a comparison can see that its options
//! took effect. With `--dir`, each loop of `closed` and `open` is followed
//! by what the storage did during that loop alone: its write-and-syncs, and
//! the shared full flushes made for them, with how many each served.
//!
//! `h3` is run only when it is asked for: `all` leaves it out.
//!
//! `cluster` is run only when it is asked for, too. It starts a new
//! replication group of three nodes in this process, each with
//! `--partitions` partitions, whose replicas talk over TCP on the loopback
//! interface, plain unless `--tls on` is given, and runs the closed loop
//! against it: `--threads` callers in this process keep `--depth` commands
//! each on their way, each sent to the primary of its partition, and an
//! answer means a majority of the group has the command. With `--dir`, node `n` keeps its partitions in
//! `PATH/node<n>`, synced as `--sync` says, and a directory a run left is
//! taken up where that run ended. A replica's log makes plain writes and
//! syncs, so `cluster` refuses the options of asynchronous writes
//! (`--uring`, `--ring`, `--direct-io`, `--shared-flush`). Its subscribers
//! subscribe at the primary of each key's partition. With `--tls on` the
//! links prove both ends, as those of a `node` given the options of TLS do:
//! the run makes an authority of its own and a certificate for each node,
//! in memory, so that its figures count what TLS costs the replicas. Its
//! head line says which links a run had: every figure of `cluster` from
//! before there was a choice was had over plain TCP.
//!
//! `compare` is run only when it is asked for, and reads options of its
//! own. It is the zero-rs driver of the load shape that
//! `bench/compare/README.md` writes out for any system: one writer sends
//! messages of `--payload` bytes at `--rate` a second for `--seconds`,
//! after `--warmup` seconds that are not measured, takes one
//! acknowledgement for each, and times each from when it was due. `--level`
//! says what an acknowledgement promises: `none`, without a wait for any
//! disk (a log in memory, or with `--dir` a log on disk and relaxed
//! durability); `disk`, after a full flush of the log under `--dir`;
//! `quorum`, after a majority of three nodes in this process, with their
//! logs in `PATH/node<n>`, have the message on disk. A node's log makes
//! plain writes and syncs, so `quorum` refuses the options of asynchronous
//! writes (`--uring`, `--ring`, `--direct-io`, `--shared-flush`); it names
//! the loopback ports the nodes were given, and after the run each node's
//! syncs. It ends with the one line that every driver of the shape prints
//! (DX10010).
//!
//! `node` is run only when it is asked for, and reads options of its own.
//! It is one node of a group whose replicas are separate processes, on one
//! machine or on several: what `cluster` starts three of in this process.
//! An operator starts each node, with its number in the group as `--id`
//! and the same `--peers` for all: the addresses at which the nodes listen
//! for each other, in the order of their numbers, whose count is the size
//! of the group. The links between them are plain TCP, or, with the four
//! options of TLS, TLS that proves both ends: the name of every replica,
//! the group's certificate authority, and the node's own certificate and
//! key, as PEM files. With `--listen` the node takes the native protocol
//! there, for callers on another machine. It keeps its partitions in
//! memory, or under `--dir`, where a directory a node left is taken up
//! where that node ended. `--new-group off` is for a node started with an
//! empty directory beside others that hold a group, which must learn the
//! group's state from them (DX24004). `--config` names a file that gives
//! the options the command line leaves out, one to a line, its name and
//! then its value. `--cluster-id` gives the group an identity of its own,
//! the same on each of its nodes, for groups that can reach each other's
//! ports: a node drops the messages of another group. Without it, a group
//! has the identity of the group of `cluster`.
//!
//! A node listens for its peers at once, and starts its replicas only when
//! every other node listens too, so that the group forms as the group of
//! `cluster` does, all its nodes together, however far apart they were
//! started (DX24005). `--wait-for-peers off` starts them at once, for a
//! group that is to run without one of its nodes.
//!
//! A node opens no port that takes an order about the benchmark (DX24002).
//! It runs until it is killed, or for `--stop-after` seconds from when it
//! was started, and only then says what its storage and its links did
//! (DX24003).
//!
//! With `--callers on`, which is given to every node of the group with the
//! same options of the load, the callers of the cases run in the process
//! of the primary, as the callers of `cluster` run in the process of its
//! group. Each node finds out once, from its own replicas, which node is
//! the primary of each partition when the group has formed. The node that
//! is the primary of every partition runs the cases of `cluster` on its
//! own runtime: `--threads` callers keep `--depth` commands each on their
//! way, then one caller sends one command at a time. It prints what
//! `cluster` prints for each loop, then what its storage and its links
//! did, and stops. Every other node says where the primaries are and goes
//! on as a node without callers. Where the primaries are on more than one
//! node, no node runs the cases, and the group has to be started again
//! (DX24010).
//!
//! `drive` is run only when it is asked for, and reads options of its own.
//! It runs the cases of `cluster` against a group of nodes that were
//! started with `--listen`: `--nodes` gives the addresses at which they
//! take the native protocol, in the order of their numbers, and
//! `--partitions` must be what the nodes were started with. `--threads`
//! callers in this process keep `--depth` commands each on their way, each
//! sent over a connection of the caller's own to the primary of its
//! partition, and then one caller sends one command at a time. The driver
//! finds each partition's primary by asking the nodes (DX24007). A latency
//! is measured in this process alone, from just before a command is handed
//! to its connection to just after the caller takes its reply, in the
//! order the commands were sent (DX24008). The driver sees the group
//! through the native protocol only: it has no subscribers, and what the
//! engines, the storage and the links did is not its to print (DX24009).
//!
//! `link` is run only when it is asked for, and reads options of its own.
//! It is one end of the links of a group with no runtime behind them,
//! plain or over TLS as the links of a `node` are, and with the same
//! `--id` and `--peers`. Every end sends back the messages it is asked to.
//! An end given `--seconds` sends one message at a time to node `--to`,
//! which is the node after it unless given, times each from just before it
//! hands the message to its link to just after the message is back, prints
//! the round trips, and stops; the other ends run until they are killed or
//! for `--stop-after` seconds. The message is the smallest a link carries
//! over TLS: fifteen bytes (DX24011).
//!
//! `connections` is run only when it is asked for, and reads options of its
//! own. It is one of two processes. With `--listen` it is a server that
//! takes the native protocol over plain TCP at every address of the list,
//! whose application answers each request with the payload it was sent.
//! With `--to` it is the holder: it opens `--count` connections to those
//! addresses in turn, has one small request answered on each, and holds
//! them; with `--exchange` every connection then carries one request of
//! that many bytes and its answer of as many. Given the server's process
//! number as `--server-pid`, the holder prints at each step what the
//! system says of that process, and the server's resident memory for each
//! connection held. Both end by themselves after `--stop-after` seconds,
//! and the holder gives up when the memory the machine has available falls
//! under `--floor-mb`. What the machine needs for many connections is in
//! the documentation of `zero_rs_bench::connections` (DX14001). With
//! `--cert FILE` the server writes a certificate of its own making to the
//! file and takes the native protocol over TLS, and the holder that is
//! given the file connects over TLS. With `--handshakes N` the holder
//! holds nothing and makes N handshakes of TLS, each on a connection it
//! ends at once, and prints the server's processor time for one; with
//! `--resume 1` all but the first resume a session (DX14009, DX14010).
//! `--pings` has every held connection send a ping in turn, for the
//! server's processor time for one; `--busy` opens connections that send
//! small requests one at a time before the others are opened and again
//! beside them, for how long an answer takes; `--storm` ends every held
//! connection at once and makes as many again, for the time until all are
//! back (DX14011, DX14012).
//! `--storm-retries` retries transient refusals past the listen backlog.
//! `--kind` picks the protocol (`native`, `http1`, `ws`, `mqtt`, or `sub` for
//! native with one subscription each); `--delivery` and `--sub-keys` measure
//! subscriber fan-out on `sub`; `--idle-sweep` measures busy latency while
//! silent held connections expire at the server's idle timeout;
//! `--probe-interval` keeps one active connection sending throughout opening,
//! exchange, and hold.
//!
//! `tenant` is run only when it is asked for: the rows of `network`, from
//! a runtime in memory, with a server whose checks give every request the
//! same tenant, 36 bytes long as a UUID's text is, and longer than a tenant
//! kept inline. The check makes the tenant anew for each message, from its
//! bytes, as the tenant check of `zr-tenancy` does.
//!
//! `allocs` counts the heap allocations made per command, on every thread,
//! while one caller keeps 64 commands on their way. It counts once the
//! runtime is warm for that load, on the same thread and at the same depth:
//! the caller has sent a command to every key and gone on for half a second
//! more. The count includes the caller's own, and it makes none (D252),
//! unless its commands carry a payload: that is one allocation each.

#![forbid(unsafe_code)]

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_bench::compare::{self, Level, Shape};
use zero_rs_bench::connections;
use zero_rs_bench::drive::{
    CASE_OPTIONS, Cases, DRIVE_OPTIONS, DriveOptions, RemoteGroup, drive_loop, drive_open_loop,
};
use zero_rs_bench::link::{self, LINK_OPTIONS, LinkEnd};
use zero_rs_bench::node::{
    NODE_OPTIONS, Node, NodeLinks, NodeOptions, NodePlacement, wait_for_peers,
};
use zero_rs_bench::{
    Args, Caller, Counted, Listeners, Load, LocalGroup, NetworkLink, NetworkRun, NetworkTarget,
    Options, Placement, REPLICAS, ROUTING_SEED, ServerThreadCpu, Wire, closed_loop, group_loop,
    group_open_loop, h3, h3_open_loop, hold_idle_network, localhost_tls, network, network_measured,
    open_loop, read_process_cpu, read_server_thread_cpu,
};
use zr_base::alloc::Counting;
use zr_gateway::{Check, CheckCtx, Checks, Message, Slot, Verdict};
use zr_io::{RingSetup, StdDir, StdOptions, StdStats, SyncMode};
use zr_runtime::{DirStorage, Durability, Handle, LinkStats, PathCounts, Profile, Runtime, Sleeps};
use zr_server::{Protocol, ResidentStats, Server, TlsSettings};
use zr_testkit::Ledger;

/// Counts allocations for the `allocs` run; otherwise the cost is one load
/// of a flag that never changes.
#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// How long the items of a loop may take to reach the thread that reads
/// the subscriptions, before the loop's load is printed without them.
const SETTLE: Duration = Duration::from_secs(1);

/// The options of `compare`.
const COMPARE_OPTIONS: &[&str] = &[
    "level",
    "payload",
    "rate",
    "seconds",
    "duration",
    "warmup",
    "grace",
    "dir",
    "sync",
    "uring",
    "ring",
    "direct-io",
    "shared-flush",
    "bell",
];

/// The options that say how the files under `--dir` are written.
const STORAGE_OPTIONS: &[&str] = &["sync", "uring", "ring", "direct-io", "shared-flush"];

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("rdma-pingpong") => {
            std::process::exit(zero_rs_bench::rdma_pingpong::run_cli(
                std::env::args().skip(2),
            ));
        }
        Some("store-write") => {
            std::process::exit(zero_rs_bench::store_write::run_cli(
                std::env::args().skip(2),
            ));
        }
        Some("blob") => {
            std::process::exit(zero_rs_bench::blob::run_cli(std::env::args().skip(2)));
        }
        Some("blob-sync") => {
            std::process::exit(zero_rs_bench::blob_sync::run_cli(std::env::args().skip(2)));
        }
        Some("blob-pins") => {
            std::process::exit(zero_rs_bench::blob_pins::run_cli(std::env::args().skip(2)));
        }
        Some("scoped") => {
            std::process::exit(zero_rs_bench::scoped::run_cli_with_allocator(
                std::env::args().skip(2),
                Some(&ALLOCATOR),
            ));
        }
        Some("archive-manifest") => {
            std::process::exit(zero_rs_bench::archive_manifest::run_cli(
                std::env::args().skip(2),
            ));
        }
        Some("state-restart") => {
            std::process::exit(zero_rs_bench::state_restart::run_cli(
                std::env::args().skip(2),
            ));
        }
        Some("promotion") => {
            std::process::exit(zero_rs_bench::promotion::run_cli(std::env::args().skip(2)));
        }
        _ => {}
    }
    let args = Args::parse();
    if args.words.first().is_some_and(|what| what == "compare") {
        run_compare(&args);
        return;
    }
    if args.words.first().is_some_and(|what| what == "node") {
        run_node(args);
        return;
    }
    if args.words.first().is_some_and(|what| what == "drive") {
        run_drive(&args);
        return;
    }
    if args.words.first().is_some_and(|what| what == "link") {
        run_link(&args);
        return;
    }
    if args.words.first().is_some_and(|what| what == "connections") {
        connections::run(&args);
        return;
    }
    if args
        .words
        .first()
        .is_some_and(|what| what == "snapshot-memory")
    {
        zero_rs_bench::snapshot_memory::run(&args);
        return;
    }
    zero_rs_bench::view::run_if_asked(&args);
    if args.words.first().is_some_and(|what| what == "tenant") {
        run_tenant(&args);
        return;
    }
    let options = Options::from_args(&args);
    if options.what == "cluster" {
        cluster(&args, &options);
        return;
    }
    let what = options.what.as_str();
    let partitions = options.partitions;
    let duration = options.duration();
    let load = options.load;

    let bell = options.bell;
    let placement = Placement::from_args(&args);
    let Placement {
        profile, pin_from, ..
    } = placement;
    let serves = ["network", "h3", "all"].contains(&what);
    assert!(
        !(profile == Profile::Latency && serves && placement.edge_pin_from.is_none()),
        "--profile latency with a server needs its edges pinned too: --edge-pin-from N, on \
         processors that no partition is pinned to"
    );
    if what == "network" || what == "all" {
        assert!(
            !(options.affine && options.link == NetworkLink::Shm),
            "--affine on is not supported with --link shm; use --link tcp"
        );
        assert!(
            !(options.tls && options.link == NetworkLink::Shm),
            "--tls on is not supported with --link shm; use --link tcp"
        );
    }
    // A run that starts no server has no edges to keep off.
    let edges = if serves { options.edges } else { 0 };
    let builder = Runtime::builder(Ledger)
        .partitions(partitions)
        .configure(|cfg| cfg.bell = bell);
    let builder = if placement.is_default() {
        builder
    } else {
        builder.configure(|cfg| placement.configure(cfg, 0, edges))
    };
    let builder = builder.configure(|cfg| {
        if let Some(spin) = options.spin {
            cfg.spin = spin;
        }
        if options.affine && serves {
            cfg.max_edges = cfg.max_edges.max(edges + partitions as usize);
        }
        cfg.log_writes_in_flight = options.writes_in_flight;
        cfg.log_reuse_segments = options.reuse_segments;
        cfg.latency_histograms = options.histograms;
    });
    let (builder, storage, dir) = match args.get("dir") {
        Some(path) => {
            let options = std_options(&args);
            let dir = StdDir::open(path, options).expect("the directory did not open");
            let storage = describe(path, &options);
            (
                builder.storage(DirStorage::new(dir.clone()).routing_seed(ROUTING_SEED)),
                storage,
                Some(dir),
            )
        }
        None => (
            builder.storage(DirStorage::memory().routing_seed(ROUTING_SEED)),
            "memory".to_string(),
            None,
        ),
    };
    let runtime = builder.start().expect("the runtime did not start");
    let handle = runtime.handle();
    println!(
        "zero-rs {}: {partitions} partitions, bells {}, storage {storage}",
        env!("CARGO_PKG_VERSION"),
        on(bell)
    );
    if let (Profile::Latency, _) | (_, Some(_)) = (profile, pin_from) {
        println!(
            "profile {profile:?}, partitions pinned from processor {}",
            pin_from.map_or("none".to_string(), |first| first.to_string())
        );
    }
    print_placement(&placement, edges);
    if let Some(spin) = options.spin {
        if spin == 0 {
            println!("spin 0 (note: spin 0 runs as 1 on a partition thread without a resident)");
        } else {
            println!("spin {spin}");
        }
    }
    if what == "network" || what == "all" {
        if options.affine {
            println!("network mode: affine (attach_to_partitions on, warmed AffineClient)");
        }
        if options.tls {
            println!(
                "network transport: TLS (ALPN zr1, ephemeral self-signed localhost certificate)"
            );
        }
    }
    for (setting, why) in runtime.health().refused {
        println!("refused {setting}: {why}");
    }
    let subscribers = subscribe(&options, |_| &handle);
    let listeners = subscribers.as_ref();

    // Warm up: threads, caches and the first allocations.
    let _ = closed_loop(&handle, 1, 16, &load, Duration::from_millis(300));

    if what == "closed" || what == "all" {
        let threads = options.threads;
        let depth = options.closed_depth();
        let before = stats(dir.as_deref(), &handle);
        let began = so_far(Counted::of(&handle), listeners);
        println!("{}", closed_loop(&handle, threads, depth, &load, duration));
        load_in_loop(&load, listeners, began, Counted::of(&handle));
        storage_in_loop(dir.as_deref(), &handle, before);
        let before = stats(dir.as_deref(), &handle);
        let began = so_far(Counted::of(&handle), listeners);
        println!("{}", closed_loop(&handle, 1, 1, &load, duration));
        load_in_loop(&load, listeners, began, Counted::of(&handle));
        storage_in_loop(dir.as_deref(), &handle, before);
    }
    if what == "open" || what == "all" {
        let before = stats(dir.as_deref(), &handle);
        let began = so_far(Counted::of(&handle), listeners);
        println!(
            "{}",
            open_loop(&handle, options.rate, &load, duration, options.senders)
        );
        load_in_loop(&load, listeners, began, Counted::of(&handle));
        storage_in_loop(dir.as_deref(), &handle, before);
    }
    if what == "allocs" || what == "all" {
        let mut caller = Caller::new(&handle, 64, &load);
        caller.warm_up();
        ALLOCATOR.start();
        let (commands, failed) = caller.run(duration.min(Duration::from_secs(2)));
        let allocations = ALLOCATOR.stop();
        println!("allocations: one caller x 64 on their way, {load}");
        println!(
            "  {} allocations for {} commands: {:.2} per command",
            allocations,
            commands,
            allocations as f64 / commands.max(1) as f64
        );
        if failed > 0 {
            println!("  {failed} of the commands were not accepted");
        }
    }
    if what == "network" || what == "all" {
        let clients = options.clients;
        let depth = options.network_depth();
        let batch = options.batch;
        // Preserve `zr-bench all --rate R`'s historical closed-loop `network` phase.
        let network_rate = (what == "network").then(|| options.given_rate()).flatten();
        match options.link {
            NetworkLink::Tcp => {
                let (server, target, tag) = if options.tls {
                    let (tls, roots) = localhost_tls().expect("could not build localhost TLS");
                    let roots = Arc::new(roots);
                    let mut sb = Server::builder(&runtime)
                        .tls(tls)
                        .listen(Protocol::Https, "127.0.0.1:0".parse().expect("address"))
                        .configure(|c| {
                            c.edges = options.edges;
                            c.pin_from = placement.edge_pin_from;
                            c.attach_to_partitions = options.affine;
                            c.latency_histograms = options.histograms;
                            c.wire.idle_timeout = idle_timeout_for(&options, c.wire.idle_timeout);
                        });
                    if options.affine {
                        sb = sb.tell_routing(0);
                    }
                    let server = sb.start().expect("the server did not start");
                    let addr = server.addr(Protocol::Https).expect("an HTTPS listener");
                    let (target, tag) = if options.affine {
                        (NetworkTarget::AffineTls(addr, roots), "affine-tls")
                    } else {
                        (NetworkTarget::TcpTls(addr, roots), "tls")
                    };
                    (server, target, tag)
                } else {
                    let mut sb = Server::builder(&runtime)
                        .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
                        .configure(|c| {
                            c.edges = options.edges;
                            c.pin_from = placement.edge_pin_from;
                            c.attach_to_partitions = options.affine;
                            c.latency_histograms = options.histograms;
                            c.wire.idle_timeout = idle_timeout_for(&options, c.wire.idle_timeout);
                        });
                    if options.affine {
                        sb = sb.tell_routing(0);
                    }
                    let server = sb.start().expect("the server did not start");
                    let addr = server.addr(Protocol::Native).expect("a native listener");
                    let (target, tag) = if options.affine {
                        (NetworkTarget::Affine(addr), "affine")
                    } else {
                        (NetworkTarget::Tcp(addr), "tcp")
                    };
                    (server, target, tag)
                };
                let ctx = NetworkContext {
                    handle: &handle,
                    server: &server,
                    listeners,
                    partitions,
                    options: &options,
                };
                let _ = network_measured(
                    target.clone(),
                    NetworkRun {
                        clients: 1,
                        load: &load,
                        duration: Duration::from_millis(300),
                        depth,
                        batch,
                        rate: None,
                    },
                    || {},
                    |_| {},
                );
                run_network_phase(
                    &ctx,
                    &target,
                    NetworkRun {
                        clients: 1,
                        load: &load,
                        duration,
                        depth,
                        batch,
                        rate: network_rate,
                    },
                    &format!("{tag}, 1 client"),
                );
                run_network_phase(
                    &ctx,
                    &target,
                    NetworkRun {
                        clients,
                        load: &load,
                        duration,
                        depth,
                        batch,
                        rate: network_rate,
                    },
                    &format!("{tag}, {clients} clients"),
                );
                if options.idle_seconds > 0.0 {
                    run_network_idle(
                        &ctx,
                        &target,
                        clients,
                        Duration::from_secs_f64(options.idle_seconds),
                    );
                }
                server.shutdown();
            }
            NetworkLink::Shm => {
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.subsec_nanos());
                let shm_path = std::env::temp_dir()
                    .join(format!("zr-bench-{}-{stamp}.sock", std::process::id()));
                let server = Server::builder(&runtime)
                    .listen_shm(&shm_path)
                    .configure(|c| {
                        c.edges = options.edges;
                        c.pin_from = placement.edge_pin_from;
                        c.latency_histograms = options.histograms;
                        c.wire.idle_timeout = idle_timeout_for(&options, c.wire.idle_timeout);
                    })
                    .start()
                    .expect("the server did not start");
                let path = server
                    .shm_path()
                    .expect("a shared-memory listener")
                    .to_path_buf();
                let target = NetworkTarget::Shm(path);
                let ctx = NetworkContext {
                    handle: &handle,
                    server: &server,
                    listeners,
                    partitions,
                    options: &options,
                };
                let _ = network_measured(
                    target.clone(),
                    NetworkRun {
                        clients: 1,
                        load: &load,
                        duration: Duration::from_millis(300),
                        depth,
                        batch,
                        rate: None,
                    },
                    || {},
                    |_| {},
                );
                run_network_phase(
                    &ctx,
                    &target,
                    NetworkRun {
                        clients: 1,
                        load: &load,
                        duration,
                        depth,
                        batch,
                        rate: network_rate,
                    },
                    "shm, 1 client",
                );
                run_network_phase(
                    &ctx,
                    &target,
                    NetworkRun {
                        clients,
                        load: &load,
                        duration,
                        depth,
                        batch,
                        rate: network_rate,
                    },
                    &format!("shm, {clients} clients"),
                );
                if options.idle_seconds > 0.0 {
                    run_network_idle(
                        &ctx,
                        &target,
                        clients,
                        Duration::from_secs_f64(options.idle_seconds),
                    );
                }
                server.shutdown();
            }
        }
    }
    if what == "h3" {
        let clients = options.clients;
        let h3_rate = options.given_rate();
        let server = Server::builder(&runtime)
            .tls(TlsSettings::self_signed(&["localhost"]).expect("a certificate"))
            .listen(Protocol::Http3, "127.0.0.1:0".parse().expect("address"))
            .configure(|c| {
                c.edges = options.edges;
                c.pin_from = placement.edge_pin_from;
                // Room in the part of the budget QUIC may take for every
                // client with its streams and a request open; the defaults
                // have room for about 111 for each GiB. That part is three
                // eighths of the budget.
                let each = if h3_rate.is_some() {
                    c.quic.connection_memory()
                        + (c.quic.max_bidi_streams as usize + 4) * c.quic.stream_memory()
                } else {
                    c.quic.connection_memory() + 4 * c.quic.stream_memory()
                };
                c.memory_budget = c.memory_budget.max(clients.max(1) * each * 3);
            })
            .start()
            .expect("the server did not start");
        let addr = server.addr(Protocol::Http3).expect("an HTTP/3 listener");
        let _ = h3(addr, 1, &load, Duration::from_millis(300));
        if let Some(rate) = h3_rate {
            let began = so_far(Counted::of(&handle), listeners);
            println!("{}", h3_open_loop(addr, 1, rate, &load, duration));
            load_in_loop(&load, listeners, began, Counted::of(&handle));
            let began = so_far(Counted::of(&handle), listeners);
            println!("{}", h3_open_loop(addr, clients, rate, &load, duration));
            load_in_loop(&load, listeners, began, Counted::of(&handle));
        } else {
            let began = so_far(Counted::of(&handle), listeners);
            println!("{}", h3(addr, 1, &load, duration));
            load_in_loop(&load, listeners, began, Counted::of(&handle));
            let began = so_far(Counted::of(&handle), listeners);
            println!("{}", h3(addr, clients, &load, duration));
            load_in_loop(&load, listeners, began, Counted::of(&handle));
        }
        server.shutdown();
    }
    if let Some(dir) = &dir {
        let log = format!(
            "; the log: {} records in {} batches since the start",
            Counted::of(&handle).records,
            batches(&handle)
        );
        print_storage("storage", dir, &log);
    }
    let sleeps = sum_sleeps(&handle, partitions);
    let (waited, ran_out) = waits(&handle);
    println!(
        "sleeps: {} parked, {} naps while a write was on its way, {} in the log, {} in poller, {} bells rung; {waited} writes held back for more commands, {ran_out} of them until the wait ran out",
        sleeps.parked, sleeps.naps, sleeps.in_ring, sleeps.in_poll, sleeps.rung
    );
    drop(subscribers);
    drop(handle);
    runtime.shutdown();
}

/// Subscribes `--subscribers` times to every key of the load, if the
/// command line asks for any, each through the handle that `handle_of`
/// gives for the key.
fn subscribe<'a>(
    options: &Options,
    handle_of: impl Fn(&[u8]) -> &'a Handle<Ledger>,
) -> Option<Listeners> {
    if options.subscribers == 0 {
        return None;
    }
    let listeners = Listeners::start(options.load.keys, options.subscribers, handle_of)
        .expect("the subscriptions were not made");
    println!(
        "subscribers: {} to each of {} keys, {} subscriptions read by one thread of this process",
        options.subscribers,
        options.load.keys,
        listeners.subscriptions()
    );
    Some(listeners)
}

/// What the engines have counted, and what the subscribers have taken, so
/// far: taken when a loop begins, for [`load_in_loop`]. The thread that
/// reads the subscriptions is first given a moment to take what the loops
/// before left for it, so that the loop is not counted with their items.
fn so_far(engines: Counted, listeners: Option<&Listeners>) -> (Counted, u64) {
    let taken = listeners.map_or(0, |listeners| {
        listeners.wait_delivered(engines.pushes, SETTLE)
    });
    (engines, taken)
}

/// Prints what the load of one loop came to, from when it `began` to
/// `now`, where it is not the plain load without subscribers: the records
/// written, the commands answered as duplicates and the commands
/// remembered, and with subscribers, what they were sent and what they
/// took. A count that is lower now than when the loop began, which a group
/// whose primary moved can show, is printed as 0.
fn load_in_loop(load: &Load, listeners: Option<&Listeners>, began: (Counted, u64), now: Counted) {
    if load.is_plain() && listeners.is_none() {
        return;
    }
    let (before, taken_before) = began;
    let mut line = format!(
        "  load in this loop: {} records, {} answered as duplicates, {} remembered now",
        now.records.saturating_sub(before.records),
        now.duplicates.saturating_sub(before.duplicates),
        now.remembered
    );
    if let Some(listeners) = listeners {
        // The thread that reads the subscriptions takes a loop's last
        // items a moment after the loop ends.
        let items = now.pushes.saturating_sub(before.pushes);
        let taken = listeners
            .wait_delivered(taken_before + items, SETTLE)
            .saturating_sub(taken_before);
        line.push_str(&format!(
            "; {items} items for {} subscriptions, {taken} of them taken, {} subscribers dropped as lagging",
            now.subscriptions,
            now.lagged.saturating_sub(before.lagged)
        ));
    }
    println!("{line}");
}

/// What the storage has done so far, if the log is on disk, the writes the
/// partitions held back for more commands ([`waits`]), and the records and
/// the batches written.
fn stats(dir: Option<&StdDir>, handle: &Handle<Ledger>) -> (StdStats, (u64, u64), u64, u64) {
    (
        dir.map(StdDir::stats).unwrap_or_default(),
        waits(handle),
        Counted::of(handle).records,
        batches(handle),
    )
}

/// The batches the partitions' logs have written so far.
fn batches(handle: &Handle<Ledger>) -> u64 {
    (0..handle.partitions())
        .map(|p| handle.stats_snapshot(p).unwrap_or_default().engine.batches)
        .sum()
}

/// The writes the partitions have held back for more commands so far, and
/// of those the ones whose wait ran out.
fn waits(handle: &Handle<Ledger>) -> (u64, u64) {
    (0..handle.partitions()).fold((0, 0), |(waited, ran_out), p| {
        let engine = handle.stats_snapshot(p).unwrap_or_default().engine;
        (waited + engine.gathers, ran_out + engine.gather_timeouts)
    })
}

/// Prints what the storage did during one loop, from `before` on: its
/// write-and-syncs, those past the page cache with the copies made for them,
/// the padding the log wrote to its files' write unit in its batches, the
/// full flushes shared between them, and the writes held back for more
/// commands.
fn storage_in_loop(
    dir: Option<&StdDir>,
    handle: &Handle<Ledger>,
    before: (StdStats, (u64, u64), u64, u64),
) {
    let Some(dir) = dir else {
        return;
    };
    let (before, held, records, batches) = before;
    let batches = self::batches(handle) - batches;
    let after = dir.stats();
    let now = waits(handle);
    let records = Counted::of(handle).records - records;
    let held = format!(
        "{} held back for more commands, {} of them until the wait ran out",
        now.0 - held.0,
        now.1 - held.1
    );
    let writes = (after.direct_writes + after.paired_writes + after.thread_writes)
        - (before.direct_writes + before.paired_writes + before.thread_writes);
    let direct = after.direct_writes - before.direct_writes;
    let padding = after.padding_bytes - before.padding_bytes;
    let padded = format!(
        "{padding} bytes of padding, {:.1} a record for {records} records in {batches} batches",
        padding as f64 / records.max(1) as f64,
    );
    let writes = if direct == 0 {
        format!("{writes} write-and-syncs; {padded}")
    } else {
        format!(
            "{writes} write-and-syncs, {direct} past the page cache, {} of those from a copy; {padded}",
            after.direct_staged - before.direct_staged,
        )
    };
    let flushes = after.shared_flushes - before.shared_flushes;
    if flushes == 0 {
        println!("  storage in this loop: {writes}; {held}");
        return;
    }
    let waits = after.shared_flush_waits - before.shared_flush_waits;
    println!(
        "  storage in this loop: {writes}; {flushes} shared full flushes for {waits} of them, {:.2} each, {} after waiting for others, {} until the wait ran out; {held}",
        waits as f64 / flushes as f64,
        after.shared_flush_gathers - before.shared_flush_gathers,
        after.shared_flush_gather_timeouts - before.shared_flush_gather_timeouts,
    );
}

/// Runs a group of three nodes in this process, and the closed loop
/// against it.
fn cluster(args: &Args, options: &Options) {
    refuse_async_write_options(args, "cluster");
    let partitions = options.partitions;
    let duration = options.duration();
    let load = options.load;
    let (dirs, storage) = match args.get("dir") {
        Some(path) => {
            let options = std_options(args);
            let dirs: Vec<Arc<StdDir>> = (0..REPLICAS)
                .map(|node| {
                    StdDir::open(Path::new(path).join(format!("node{node}")), options)
                        .expect("the directory did not open")
                })
                .collect();
            (dirs, describe_group(path, options.sync))
        }
        None => (Vec::new(), "memory".to_string()),
    };
    // Node `n`'s partitions are pinned from `--pin-from` plus `n` times the
    // partitions, so that no two nodes share a processor.
    let placement = Placement::from_args(args);
    let wire = if options.tls { Wire::Tls } else { Wire::Plain };
    let group = LocalGroup::start_configured_with_links(
        wire,
        zero_rs_bench::ClusterStore::from_env().expect("invalid ZR_BENCH_STORE"),
        partitions,
        &dirs,
        options.direct_send,
        |node, cfg| {
            if !placement.is_default() {
                placement.configure(cfg, node * partitions as usize, 0);
            }
            if let Some(spin) = options.spin {
                cfg.spin = spin;
            }
            cfg.latency_histograms = options.histograms;
        },
        |_, cfg| cfg,
    )
    .expect("the group did not start");
    println!(
        "zero-rs {}: a group of {REPLICAS} on the loopback interface, {partitions} partitions, links over {}, storage {storage}",
        env!("CARGO_PKG_VERSION"),
        group.wire(),
    );
    let Placement {
        profile, pin_from, ..
    } = placement;
    if let (Profile::Latency, _) | (_, Some(_)) = (profile, pin_from) {
        println!(
            "profile {profile:?}, the partitions of node n pinned from processor {}",
            pin_from.map_or("none".to_string(), |first| format!(
                "{first} + {partitions}n"
            ))
        );
    }
    print_placement(&placement, 0);
    if let Some(spin) = options.spin {
        if spin == 0 {
            println!("spin 0 (note: spin 0 runs as 1 on a partition thread without a resident)");
        } else {
            println!("spin {spin}");
        }
    }
    for (node, health) in group.health().into_iter().enumerate() {
        for (setting, why) in health.refused {
            println!("node {node} refused {setting}: {why}");
        }
    }
    let primaries = group
        .wait_ready(Duration::from_secs(30))
        .expect("the group did not become ready");
    println!("primaries of the partitions, by node: {primaries:?}");
    let subscribers = subscribe(options, |key| group.handle_for(key));
    let listeners = subscribers.as_ref();

    // Warm up, as the other runs do.
    let _ = group_loop(&group, 1, 16, &load, Duration::from_millis(300));
    if let Some(rate) = options.given_rate() {
        let began = so_far(group.counted(), listeners);
        println!(
            "{}",
            group_open_loop(&group, rate, &load, duration, options.senders)
        );
        load_in_loop(&load, listeners, began, group.counted());
    } else {
        let threads = options.threads;
        let depth = options.closed_depth();
        let began = so_far(group.counted(), listeners);
        println!("{}", group_loop(&group, threads, depth, &load, duration));
        load_in_loop(&load, listeners, began, group.counted());
        let began = so_far(group.counted(), listeners);
        println!("{}", group_loop(&group, 1, 1, &load, duration));
        load_in_loop(&load, listeners, began, group.counted());
    }
    for (node, dir) in dirs.iter().enumerate() {
        print_storage(&format!("storage of node {node}"), dir, "");
    }
    if options.idle_seconds > 0.0 {
        let idle = Duration::from_secs_f64(options.idle_seconds);
        let before = read_process_cpu();
        let started = Instant::now();
        std::thread::sleep(idle);
        let took = started.elapsed().as_secs_f64().max(1e-9);
        if let (Some(b), Some(a)) = (before, read_process_cpu()) {
            let d = a.delta(&b);
            let src = if d.uses_schedstat() {
                "schedstat"
            } else {
                "proc stat"
            };
            println!(
                "  idle group cpu ({took:.2} s): replica threads {:.2} ms ({:.2} ms/s), whole process {:.2} ms ({:.2} ms/s; {} ms user, {} ms sys) [{src}]",
                d.replica_ms(),
                d.replica_ms() / took,
                d.process_ms(),
                d.process_ms() / took,
                d.user_ms(),
                d.system_ms(),
            );
        }
    }
    let s = group.link_stats();
    print_link_stats("links", &s);
    drop(subscribers);
    group.shutdown();
}

fn print_link_stats(prefix: &str, s: &LinkStats) {
    let busy_poll = if s.busy_poll_applied > 0 || s.busy_poll_unset > 0 {
        format!(
            "; busy poll {} applied, {} unset",
            s.busy_poll_applied, s.busy_poll_unset
        )
    } else {
        String::new()
    };
    let rdma = if s.rdma_peers > 0
        || s.rdma_sent > 0
        || s.rdma_received > 0
        || s.rdma_switches > 0
        || s.rdma_fallbacks > 0
        || s.rdma_resent > 0
        || s.rdma_lost > 0
        || s.rdma_required_unmet > 0
    {
        format!(
            "; rdma {} peers, {} sent, {} received, {} switches, {} fallbacks, {} resent, {} lost, \
             {} required unmet",
            s.rdma_peers,
            s.rdma_sent,
            s.rdma_received,
            s.rdma_switches,
            s.rdma_fallbacks,
            s.rdma_resent,
            s.rdma_lost,
            s.rdma_required_unmet,
        )
    } else {
        String::new()
    };
    println!(
        "{prefix}: {} messages sent, {} received, {} dropped; {} connections made, {} refused; \
         direct sends {}/{} ({} partial, {} fallback: {} contended, {} queued), {} reader wakes \
         coalesced{busy_poll}{rdma}",
        s.sent,
        s.received,
        s.dropped,
        s.connects,
        s.refused,
        s.direct_send_hits,
        s.direct_send_attempts,
        s.direct_send_partial,
        s.direct_send_fallbacks,
        s.direct_send_contended,
        s.direct_send_queued,
        s.reader_wakes_coalesced,
    );
}

/// Runs one node of a group whose replicas are separate processes, until
/// it is killed or its set time is over.
fn run_node(args: Args) {
    let args = match args.get("config") {
        Some(path) => {
            let file =
                std::fs::read_to_string(path).unwrap_or_else(|e| panic!("--config {path}: {e}"));
            args.under(&file)
        }
        None => args,
    };
    let known: Vec<&str> = NODE_OPTIONS
        .iter()
        .chain(["dir"].iter())
        .chain(STORAGE_OPTIONS)
        .chain(CASE_OPTIONS)
        .copied()
        .collect();
    args.only(&known);
    let options = NodeOptions::from_args(&args);
    let me = options.id;
    let cases = if options.callers {
        Some(Cases::from_args(&args))
    } else {
        for option in CASE_OPTIONS {
            assert!(
                args.get(option).is_none(),
                "--{option}: says what the callers of a node do, and there is no --callers on"
            );
        }
        None
    };
    let (dir, storage) = match args.get("dir") {
        Some(path) => {
            let written = std_options(&args);
            let dir = StdDir::open(path, written).expect("the directory did not open");
            (Some(dir), describe(path, &written))
        }
        None => {
            for option in STORAGE_OPTIONS {
                assert!(
                    args.get(option).is_none(),
                    "--{option}: says how the log under --dir is written, and there is no --dir"
                );
            }
            (None, "memory".to_string())
        }
    };
    let started = Instant::now();
    let links = NodeLinks::bind(&options).unwrap_or_else(|e| panic!("{e}"));
    println!(
        "zero-rs {}: node {me} of a group of {} in separate processes, {} partitions, storage {storage}, {} links at {}",
        env!("CARGO_PKG_VERSION"),
        options.peers.len(),
        options.partitions,
        options.links(),
        links.at()
    );
    if options.wait_for_peers {
        let until = options.stop_after.map(|time| started + time);
        wait_for_peers(&options, until).unwrap_or_else(|e| panic!("{e}"));
    }
    let node = Node::start(&options, links, dir.clone()).unwrap_or_else(|e| panic!("{e}"));
    if options.placement != NodePlacement::Full {
        let held = options.held_partitions().map_or(0, |v| v.len());
        println!(
            "node {me}: placement {}, holding {held}/{} partitions",
            options.placement.describe(),
            options.partitions
        );
    }
    if let Some(at) = node.clients_at() {
        println!("node {me}: takes the native protocol at {at}");
    }
    // A node that ran the cases has done what it was started for. Any
    // other runs for its set time, or until it is killed.
    let ran = cases.is_some_and(|cases| callers_in_the_primary(&node, &options, &cases));
    if !ran {
        match options.stop_after {
            Some(time) => std::thread::sleep(time.saturating_sub(started.elapsed())),
            None => loop {
                std::thread::park();
            },
        }
    }
    if let Some(dir) = &dir {
        print_storage(&format!("storage of node {me}"), dir, "");
    }
    let s = node.link_stats();
    print_link_stats(&format!("links of node {me}"), &s);
    node.shutdown();
}

/// How long a node that was given callers waits to know the primary of
/// every partition.
const PRIMARIES_PATIENCE: Duration = Duration::from_secs(30);

/// Runs the cases of `cluster` with callers in this node's process, if the
/// node is the primary of every partition once the group has formed, and
/// says whether it did. A node decides this once (DX24010): one that is
/// not the primary of every partition says where the primaries are, and
/// runs no callers later, whatever becomes of the primaries.
fn callers_in_the_primary(node: &Node, options: &NodeOptions, cases: &Cases) -> bool {
    let me = usize::from(options.id);
    let primaries = match node.primaries(PRIMARIES_PATIENCE) {
        Ok(primaries) => primaries,
        Err(e) => {
            println!("node {me}: its callers do not run: {e}");
            return false;
        }
    };
    if primaries.iter().any(|&primary| primary != me) {
        println!(
            "node {me}: its callers do not run, since it is not the primary of every partition: primaries of the partitions, by node: {primaries:?}"
        );
        return false;
    }
    println!("primaries of the partitions, by node: {primaries:?}");
    let handle = node.handle();
    let load = cases.load;

    // Warm up, as `cluster` does.
    let _ = closed_loop(handle, 1, 16, &load, Duration::from_millis(300));
    if let Some(rate) = cases.given_rate() {
        let senders = cases.threads.max(1);
        let began = so_far(node.counted(), None);
        let mut report = open_loop(handle, rate, &load, cases.duration, senders);
        report.name = format!(
            "cluster: a group of {} in separate processes, callers in the primary's process, \
             open loop: {rate}/s from {senders} threads, {load}",
            options.peers.len()
        );
        println!("{report}");
        load_in_loop(&load, None, began, node.counted());
    } else {
        for (threads, depth) in [(cases.threads, cases.depth), (1, 1)] {
            let began = so_far(node.counted(), None);
            let mut report = closed_loop(handle, threads, depth, &load, cases.duration);
            report.name = format!(
                "cluster: a group of {} in separate processes, callers in the primary's process, {threads} threads x {depth} on their way, {load}",
                options.peers.len()
            );
            println!("{report}");
            load_in_loop(&load, None, began, node.counted());
        }
    }
    true
}

/// Runs the cases of `cluster` against a group whose nodes are other
/// processes, from callers in this process that reach it over the native
/// protocol.
fn run_drive(args: &Args) {
    let known: Vec<&str> = DRIVE_OPTIONS.iter().chain(CASE_OPTIONS).copied().collect();
    args.only(&known);
    let options = DriveOptions::from_args(args);
    let cases = Cases::from_args(args);
    let load = cases.load;
    let group = RemoteGroup::new(options.nodes.clone(), options.partitions);
    let nodes: Vec<String> = options.nodes.iter().map(ToString::to_string).collect();
    println!(
        "zero-rs {}: a group of {} in separate processes, {} partitions, callers in this process over the native protocol to {}",
        env!("CARGO_PKG_VERSION"),
        group.nodes(),
        options.partitions,
        nodes.join(", ")
    );
    let primaries = group
        .wait_ready(Duration::from_secs(30))
        .expect("the group did not become ready");
    if group.discovered_nodes() > group.nodes() {
        println!(
            "fleet routing discovered {} nodes from {} seed(s)",
            group.discovered_nodes(),
            group.nodes()
        );
    }
    println!("primaries of the partitions, by node: {primaries:?}");

    // Warm up, as `cluster` does.
    let _ = drive_loop(&group, 1, 16, &load, Duration::from_millis(300));
    if let Some(rate) = cases.given_rate() {
        println!(
            "{}",
            drive_open_loop(&group, rate, &load, cases.duration, cases.threads)
        );
    } else {
        println!(
            "{}",
            drive_loop(&group, cases.threads, cases.depth, &load, cases.duration)
        );
        println!("{}", drive_loop(&group, 1, 1, &load, cases.duration));
    }
}

/// The options of `zr-bench tenant`.
const TENANT_OPTIONS: &[&str] = &[
    "partitions",
    "seconds",
    "clients",
    "edges",
    "depth",
    "batch",
    "keys",
];

/// The tenant of every request of `zr-bench tenant`: a UUID's text.
const TENANT: &str = "6f1c2a9e-3b7d-4e25-9a41-c8d0f2b5e317";

/// A check that gives every message the tenant [`TENANT`], made anew from
/// its bytes for each message, as the tenant check of `zr-tenancy` makes
/// the tenant it maps a principal to.
struct OneTenant;

impl Check for OneTenant {
    fn name(&self) -> &'static str {
        "one-tenant"
    }

    fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        message.tenant = TENANT.as_bytes().to_vec().into();
        Verdict::Pass
    }
}

/// Runs the rows of `network` from a runtime in memory, with a server
/// whose checks give every request the tenant [`TENANT`].
fn run_tenant(args: &Args) {
    args.only(TENANT_OPTIONS);
    assert!(
        args.words.len() == 1,
        "{}: tenant takes options only",
        args.words.join(" ")
    );
    let partitions: u32 = args.num("partitions", 4);
    let duration = Duration::from_secs_f64(args.num("seconds", 5.0));
    let clients: usize = args.num("clients", 16);
    let edges: usize = args.num("edges", 1);
    let depth: usize = args.num("depth", 1).max(1);
    let batch: usize = args.num("batch", 0);
    let load = Load {
        keys: args.num("keys", 10_000),
        payload: 0,
        idem: false,
    };
    let runtime = Runtime::builder(Ledger)
        .partitions(partitions)
        .memory()
        .start()
        .expect("the runtime did not start");
    println!(
        "zero-rs {}: {partitions} partitions, storage memory, every request under a tenant of {} bytes",
        env!("CARGO_PKG_VERSION"),
        TENANT.len()
    );
    let server = Server::builder(&runtime)
        .listen(Protocol::Native, "127.0.0.1:0".parse().expect("address"))
        .configure(|c| c.edges = edges)
        .checks(|_| {
            let mut checks = Checks::new();
            checks.add(Slot::Tenant, Box::new(OneTenant));
            checks
        })
        .start()
        .expect("the server did not start");
    let addr = server.addr(Protocol::Native).expect("a native listener");
    let _ = network(addr, 1, &load, Duration::from_millis(300), depth, batch);
    for clients in [1, clients] {
        let mut report = network(addr, clients, &load, duration, depth, batch);
        report.name = format!(
            "{}, every request under a tenant of {} bytes",
            report.name,
            TENANT.len()
        );
        println!("{report}");
    }
    server.shutdown();
    runtime.shutdown();
}

/// Runs one end of the links of a group with no runtime behind them: it
/// sends back the messages it is asked to, and with `--seconds` it times
/// the round trips of its own messages to another end.
fn run_link(args: &Args) {
    args.only(LINK_OPTIONS);
    let options = NodeOptions::from_args(args);
    let me = options.id;
    let nodes = options.peers.len();
    let started = Instant::now();
    let end = LinkEnd::start(&options).unwrap_or_else(|e| panic!("{e}"));
    println!(
        "zero-rs {}: node {me} of {nodes} at the ends of {} links, at {}, with no runtime behind them: sends back the messages of {} bytes that it is asked to",
        env!("CARGO_PKG_VERSION"),
        options.links(),
        end.at(),
        link::MESSAGE
    );
    match args.get("seconds") {
        Some(_) => {
            let seconds: f64 = args.num("seconds", 5.0);
            let next = (usize::from(me) + 1) % nodes;
            let to: usize = args.num("to", next);
            assert!(
                to != usize::from(me) && to < nodes,
                "--to {to}: the number of another node of --peers"
            );
            let to = u16::try_from(to).expect("the number of a node");
            let trips = end
                .round_trips(
                    to,
                    Duration::from_secs_f64(seconds),
                    Duration::from_secs(30),
                )
                .unwrap_or_else(|e| panic!("{e}"));
            println!("{trips}");
        }
        None => {
            assert!(
                args.get("to").is_none(),
                "--to: says where the messages of --seconds go, and there is no --seconds"
            );
            match options.stop_after {
                Some(time) => std::thread::sleep(time.saturating_sub(started.elapsed())),
                None => loop {
                    std::thread::park();
                },
            }
        }
    }
    let s = end.stats();
    print_link_stats(&format!("links of node {me}"), &s);
    end.stop();
}

/// Runs the zero-rs driver of the load shape that `bench/compare/README.md`
/// writes out: one writer, messages of a fixed size at a fixed rate, one
/// acknowledgement for each, at the level asked for. An option that the
/// level cannot honour is refused.
fn run_compare(args: &Args) {
    args.only(COMPARE_OPTIONS);
    assert!(
        args.words.len() == 1,
        "{}: compare takes options only",
        args.words.join(" ")
    );
    let level = match args.get("level").map(Level::parse) {
        Some(Some(level)) => level,
        _ => panic!("--level none, disk or quorum"),
    };
    assert!(
        args.get("seconds").is_none() || args.get("duration").is_none(),
        "--seconds and --duration are two names for one option: give one"
    );
    let standard = Shape::standard();
    let seconds = |name: &str, default: Duration| {
        Duration::from_secs_f64(args.num(name, default.as_secs_f64()))
    };
    let shape = Shape {
        payload: args.num("payload", standard.payload),
        rate: args.num("rate", standard.rate),
        run: match args.get("duration") {
            Some(_) => seconds("duration", standard.run),
            None => seconds("seconds", standard.run),
        },
        warmup: seconds("warmup", standard.warmup),
        grace: seconds("grace", standard.grace),
    };
    if let Err(why) = shape.check() {
        panic!("{why}");
    }
    let path = args.get("dir");
    let options = std_options(args);
    if path.is_none() {
        for option in STORAGE_OPTIONS {
            assert!(
                args.get(option).is_none(),
                "--{option}: says how the log under --dir is written, and there is no --dir"
            );
        }
    }
    if level != Level::None {
        assert!(
            path.is_some(),
            "--level {}: an acknowledgement waits for the disk, so it needs --dir",
            level.name()
        );
        assert!(
            options.sync == SyncMode::Full,
            "--level {}: --sync os leaves the flush to the operating system",
            level.name()
        );
    }
    assert!(
        level != Level::Quorum || args.get("bell").is_none(),
        "--bell: the nodes of --level quorum are started as `zr-bench cluster` starts them"
    );
    if level == Level::Quorum {
        refuse_async_write_options(args, "--level quorum");
    }
    let bell = args.switch("bell", true);
    // Without a wait for the disk, a log on disk is written and flushed
    // after the acknowledgement.
    let relaxed = level == Level::None && path.is_some();
    let own = format!(
        "durability={} storage={} sync={}",
        if relaxed { "relaxed" } else { "strict" },
        if path.is_some() { "dir" } else { "memory" },
        match (path, options.sync) {
            (None, _) => "none",
            (Some(_), SyncMode::Full) => "full",
            (Some(_), SyncMode::Os) => "os",
        }
    );
    println!(
        "zero-rs {}: compare, level {}: one writer, messages of {} bytes, {} a second for {:?} \
         after {:?} of warm-up",
        env!("CARGO_PKG_VERSION"),
        level.name(),
        shape.payload,
        shape.rate,
        shape.run,
        shape.warmup
    );
    let measured = if level == Level::Quorum {
        let path = path.expect("the level needs a directory");
        let dirs: Vec<Arc<StdDir>> = (0..REPLICAS)
            .map(|node| {
                StdDir::open(Path::new(path).join(format!("node{node}")), options)
                    .expect("the directory did not open")
            })
            .collect();
        println!(
            "a group of {REPLICAS} on the loopback interface, one partition, links over {}, storage {}",
            Wire::Plain,
            describe_group(path, options.sync)
        );
        let group = LocalGroup::start(1, &dirs).expect("the group did not start");
        let addresses: Vec<String> = group.addresses().iter().map(ToString::to_string).collect();
        println!(
            "the nodes listen for each other at {}, by node: ports the system gave them",
            addresses.join(", ")
        );
        let primaries = group
            .wait_ready(Duration::from_secs(30))
            .expect("the group did not become ready");
        println!("primary of the partition: node {}", primaries[0]);
        let measured = compare::write_to_group(&group, &shape);
        for (node, (dir, handle)) in dirs.iter().zip(group.handles()).enumerate() {
            print_storage(&format!("storage of node {node}"), dir, "");
            // The directory counts only asynchronous writes. The runtime
            // counts the plain calls of the node's log, as the replica of
            // the one partition makes them.
            let disk = handle
                .stats_snapshot(0)
                .and_then(|stats| stats.group)
                .map(|counted| counted.disk)
                .unwrap_or_default();
            let (appended, other) = (&disk.append_calls, &disk.other_calls);
            println!(
                "syncs of node {node}: {} batches appended, with {} durable writes, {} file syncs \
                 and {} directory syncs; {} other operations, with what the store did as it \
                 opened: {} file syncs and {} directory syncs",
                disk.appends,
                appended.durable_writes,
                appended.file_syncs,
                appended.dir_syncs,
                disk.others,
                other.file_syncs,
                other.dir_syncs,
            );
        }
        group.shutdown();
        measured
    } else {
        let builder = Runtime::builder(Ledger).partitions(1).configure(|cfg| {
            cfg.bell = bell;
            if relaxed {
                cfg.engine.durability = Durability::Relaxed;
            }
        });
        let (builder, dir) = match path {
            Some(path) => {
                let dir = StdDir::open(path, options).expect("the directory did not open");
                let storage = DirStorage::new(dir.clone()).routing_seed(ROUTING_SEED);
                (builder.storage(storage), Some(dir))
            }
            None => (
                builder.storage(DirStorage::memory().routing_seed(ROUTING_SEED)),
                None,
            ),
        };
        println!(
            "one runtime, one partition, {} durability, bells {}, storage {}",
            if relaxed { "relaxed" } else { "strict" },
            on(bell),
            path.map_or("memory".to_string(), |path| describe(path, &options))
        );
        let runtime = builder.start().expect("the runtime did not start");
        let handle = runtime.handle();
        let measured = compare::write_to(&handle, &shape);
        if let Some(dir) = &dir {
            print_storage("storage", dir, "");
        }
        drop(handle);
        runtime.shutdown();
        measured
    };
    println!("{measured}");
    println!("{}", compare::line(level, &shape, &measured, &own));
}

/// How the files under `--dir` are written, from the options that follow
/// it.
fn std_options(args: &Args) -> StdOptions {
    StdOptions {
        sync: match args.get("sync").unwrap_or("full") {
            "os" => SyncMode::Os,
            _ => SyncMode::Full,
        },
        uring: args.switch("uring", true),
        ring: match args.get("ring").unwrap_or("deferred") {
            "deferred" => RingSetup::Deferred,
            "single" => RingSetup::SingleIssuer,
            "coop" => RingSetup::Cooperative,
            "plain" => RingSetup::Plain,
            other => panic!("--ring {other}: deferred, single, coop or plain"),
        },
        direct_io: args.switch("direct-io", false),
        shared_full_flush: args.switch("shared-flush", false),
        writes_in_flight: {
            let k: usize = args.num("writes-in-flight", 1);
            assert!(
                (1..=16).contains(&k),
                "--writes-in-flight {k}: must be in 1..=16"
            );
            k
        },
    }
}

/// The storage at `path` with `options`, as a run's first line names it.
fn describe(path: &str, options: &StdOptions) -> String {
    format!(
        "{path}, sync {:?}, io_uring {}, ring {:?}, direct I/O {}, shared full flushes {}, writes in flight {}",
        options.sync,
        on(options.uring),
        options.ring,
        on(options.direct_io),
        on(options.shared_full_flush),
        options.writes_in_flight,
    )
}

/// The options after `--dir` that say how asynchronous writes are made. A
/// replica of a group makes none: its log is a file for each batch, written
/// and synced by plain calls of its disk thread, which none of these change.
const ASYNC_WRITE_OPTIONS: [&str; 6] = [
    "uring",
    "ring",
    "direct-io",
    "shared-flush",
    "writes-in-flight",
    "reuse-segments",
];

/// Refuses the options of asynchronous writes to `run`, a run of a group,
/// before it opens anything.
fn refuse_async_write_options(args: &Args, run: &str) {
    for option in ASYNC_WRITE_OPTIONS {
        assert!(
            args.get(option).is_none(),
            "--{option}: {run} writes its replicas' logs with plain writes and syncs, which it \
             does not change"
        );
    }
}

/// The storage of a group whose node `n` keeps its partitions in
/// `path/node<n>`, as a run's first line names it: what its replicas
/// honour, and no more.
fn describe_group(path: &str, sync: SyncMode) -> String {
    format!(
        "{path}/node<n>, sync {sync:?}: each replica's log is a file for each batch, written and \
         synced by plain calls of its disk thread"
    )
}

/// What the storage of `dir` did, on a line that starts with `what` and
/// ends with `more`.
fn print_storage(what: &str, dir: &StdDir, more: &str) {
    let s = dir.stats();
    println!(
        "{what}: {} writes past the page cache, {} of them from a copy, with {} bytes of padding in all; {} as a write and a sync on a ring, {} by helper threads; {} files asked to write past the page cache wrote through it; rings set up plain {}, cooperative {}, single issuer {}, deferred {}; {} shared full flushes for {} write-and-syncs, {} of them after waiting for others, {} until the wait ran out; rings whose kernel threads were kept where asked {}, refused {}{more}",
        s.direct_writes,
        s.direct_staged,
        s.padding_bytes,
        s.paired_writes,
        s.thread_writes,
        s.direct_refused,
        s.rings[RingSetup::Plain as usize],
        s.rings[RingSetup::Cooperative as usize],
        s.rings[RingSetup::SingleIssuer as usize],
        s.rings[RingSetup::Deferred as usize],
        s.shared_flushes,
        s.shared_flush_waits,
        s.shared_flush_gathers,
        s.shared_flush_gather_timeouts,
        s.ring_workers_kept,
        s.ring_workers_refused,
    );
}

/// How a switch is written on the command line.
fn on(switch: bool) -> &'static str {
    if switch { "on" } else { "off" }
}

/// Prints what the line gave of the placement besides the profile and the
/// partitions' processors: where the server's `edges` edges are pinned (none
/// for a run without a server), and `--prefault`. A line that gives neither
/// prints nothing more than it did.
fn print_placement(placement: &Placement, edges: usize) {
    if let Some(first) = placement.edge_pin_from.filter(|_| edges > 0) {
        println!(
            "edges pinned from processor {first}; the runtime's threads that are not pinned keep \
             off {}",
            placement.edges(edges).edge_cores()
        );
    }
    if let Some(prefault) = placement.prefault {
        println!("prefault {}", on(prefault));
    }
}

#[cfg(feature = "latency-breakdown")]
fn print_latency_breakdown(
    label: &str,
    before: &zr_server::LatencyBreakdown,
    after: &zr_server::LatencyBreakdown,
) {
    let phase = after.delta(before);
    println!("latency breakdown ({label}):\n{phase}");
    if phase.monotone_violations() > 0 {
        println!(
            "  warning: {} non-monotonic request samples",
            phase.monotone_violations()
        );
    }
}

struct NetworkContext<'a> {
    handle: &'a Handle<Ledger>,
    server: &'a Server,
    listeners: Option<&'a Listeners>,
    partitions: u32,
    options: &'a Options,
}

struct NetworkPhaseStart {
    counted: (Counted, u64),
    path_counts: PathCounts,
    sleeps: Sleeps,
    residents: Vec<ResidentStats>,
    cpu: Option<ServerThreadCpu>,
    #[cfg(feature = "latency-breakdown")]
    breakdown: zr_server::LatencyBreakdown,
}

struct NetworkPhaseEnd {
    counted: Counted,
    path_counts: PathCounts,
    sleeps: Sleeps,
    residents: Vec<ResidentStats>,
    cpu: Option<ServerThreadCpu>,
    #[cfg(feature = "latency-breakdown")]
    breakdown: zr_server::LatencyBreakdown,
}

fn sum_path_counts(handle: &Handle<Ledger>, partitions: u32) -> PathCounts {
    let mut sum = PathCounts::default();
    for p in 0..partitions {
        let c = handle.path_counts(p);
        sum.request_handoffs += c.request_handoffs;
        sum.answer_handoffs += c.answer_handoffs;
        sum.partition_wakeups += c.partition_wakeups;
        sum.edge_wakeups += c.edge_wakeups;
    }
    sum
}

fn diff_path_counts(after: PathCounts, before: PathCounts) -> PathCounts {
    PathCounts {
        request_handoffs: after
            .request_handoffs
            .saturating_sub(before.request_handoffs),
        answer_handoffs: after.answer_handoffs.saturating_sub(before.answer_handoffs),
        partition_wakeups: after
            .partition_wakeups
            .saturating_sub(before.partition_wakeups),
        edge_wakeups: after.edge_wakeups.saturating_sub(before.edge_wakeups),
    }
}

fn sum_sleeps(handle: &Handle<Ledger>, partitions: u32) -> Sleeps {
    let mut sum = Sleeps::default();
    for p in 0..partitions {
        let s = handle.sleeps(p);
        sum.parked += s.parked;
        sum.naps += s.naps;
        sum.in_ring += s.in_ring;
        sum.rung += s.rung;
        sum.in_poll += s.in_poll;
    }
    sum
}

fn diff_sleeps(after: Sleeps, before: Sleeps) -> Sleeps {
    Sleeps {
        parked: after.parked.saturating_sub(before.parked),
        naps: after.naps.saturating_sub(before.naps),
        in_ring: after.in_ring.saturating_sub(before.in_ring),
        rung: after.rung.saturating_sub(before.rung),
        in_poll: after.in_poll.saturating_sub(before.in_poll),
    }
}

fn idle_timeout_for(options: &Options, default: u64) -> u64 {
    if options.idle_seconds > 0.0 {
        let nanos = Duration::try_from_secs_f64(options.idle_seconds + 30.0)
            .map_or(u64::MAX, |d| {
                u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
            });
        default.max(nanos)
    } else {
        default
    }
}

fn print_resident_delta(
    tag: &str,
    before: &[ResidentStats],
    after: &[ResidentStats],
    ops: Option<u64>,
) {
    if after.is_empty() {
        return;
    }
    let attached: u64 = after.iter().map(|r| r.attached).sum();
    let foreign: u64 = after
        .iter()
        .zip(before)
        .map(|(a, b)| a.foreign.saturating_sub(b.foreign))
        .sum();
    let ti_turns: u64 = after
        .iter()
        .zip(before)
        .map(|(a, b)| a.take_in_turns.saturating_sub(b.take_in_turns))
        .sum();
    let ti_nanos: u64 = after
        .iter()
        .zip(before)
        .map(|(a, b)| a.take_in_nanos.saturating_sub(b.take_in_nanos))
        .sum();
    let ti_max_ns: u64 = after.iter().map(|r| r.take_in_max_nanos).max().unwrap_or(0);
    let ho_turns: u64 = after
        .iter()
        .zip(before)
        .map(|(a, b)| a.hand_out_turns.saturating_sub(b.hand_out_turns))
        .sum();
    let ho_nanos: u64 = after
        .iter()
        .zip(before)
        .map(|(a, b)| a.hand_out_nanos.saturating_sub(b.hand_out_nanos))
        .sum();
    let ho_max_ns: u64 = after
        .iter()
        .map(|r| r.hand_out_max_nanos)
        .max()
        .unwrap_or(0);
    let dead = after.iter().filter(|r| r.dead).count();
    if let Some(ops) = ops {
        let foreign_pct = 100.0 * foreign as f64 / ops.max(1) as f64;
        let ti_avg_us = if ti_turns > 0 {
            ti_nanos as f64 / 1_000.0 / ti_turns as f64
        } else {
            0.0
        };
        let ho_avg_us = if ho_turns > 0 {
            ho_nanos as f64 / 1_000.0 / ho_turns as f64
        } else {
            0.0
        };
        println!(
            "  {tag}: {attached} attached, {foreign} foreign ({foreign_pct:.3}%), take_in {ti_turns} turns ({:.3} ms sum, {ti_avg_us:.2} µs/turn, {:.2} µs max since start), hand_out {ho_turns} turns ({:.3} ms sum, {ho_avg_us:.2} µs/turn, {:.2} µs max since start)",
            ti_nanos as f64 / 1_000_000.0,
            ti_max_ns as f64 / 1_000.0,
            ho_nanos as f64 / 1_000_000.0,
            ho_max_ns as f64 / 1_000.0,
        );
    } else {
        println!(
            "  {tag}: {attached} attached, {foreign} foreign, take_in {ti_turns} turns ({:.3} ms sum), hand_out {ho_turns} turns ({:.3} ms sum)",
            ti_nanos as f64 / 1_000_000.0,
            ho_nanos as f64 / 1_000_000.0,
        );
    }
    if dead > 0 {
        println!("  warning: {dead} partition resident(s) died");
    }
}

fn run_network_phase(
    ctx: &NetworkContext<'_>,
    target: &NetworkTarget,
    run: NetworkRun<'_>,
    breakdown_label: &str,
) {
    #[cfg(not(feature = "latency-breakdown"))]
    let _ = breakdown_label;
    let (report, before, after) = network_measured(
        target.clone(),
        run,
        || {
            let counted = so_far(Counted::of(ctx.handle), ctx.listeners);
            std::thread::yield_now();
            let path_counts = sum_path_counts(ctx.handle, ctx.partitions);
            let sleeps = sum_sleeps(ctx.handle, ctx.partitions);
            let residents = ctx.server.resident_stats();
            #[cfg(feature = "latency-breakdown")]
            let breakdown = ctx.server.latency_breakdown();
            let cpu = read_server_thread_cpu();
            NetworkPhaseStart {
                counted,
                path_counts,
                sleeps,
                residents,
                cpu,
                #[cfg(feature = "latency-breakdown")]
                breakdown,
            }
        },
        |_| {
            let cpu = read_server_thread_cpu();
            std::thread::yield_now();
            let path_counts = sum_path_counts(ctx.handle, ctx.partitions);
            let sleeps = sum_sleeps(ctx.handle, ctx.partitions);
            let residents = ctx.server.resident_stats();
            #[cfg(feature = "latency-breakdown")]
            let breakdown = ctx.server.latency_breakdown();
            let counted = Counted::of(ctx.handle);
            NetworkPhaseEnd {
                counted,
                path_counts,
                sleeps,
                residents,
                cpu,
                #[cfg(feature = "latency-breakdown")]
                breakdown,
            }
        },
    );
    println!("{report}");
    load_in_loop(run.load, ctx.listeners, before.counted, after.counted);

    let cmds = report.ops.max(1) as f64;
    let pc = diff_path_counts(after.path_counts, before.path_counts);
    println!(
        "  path counts: {} hand-offs ({} req, {} ans; {:.3}/cmd), {} wake-ups ({} partition, {} edge; {:.3}/cmd)",
        pc.total_handoffs(),
        pc.request_handoffs,
        pc.answer_handoffs,
        pc.total_handoffs() as f64 / cmds,
        pc.total_wakeups(),
        pc.partition_wakeups,
        pc.edge_wakeups,
        pc.total_wakeups() as f64 / cmds,
    );

    let sl = diff_sleeps(after.sleeps, before.sleeps);
    let total_sleeps = sl.parked + sl.naps + sl.in_ring + sl.in_poll;
    let spin_note = if ctx.options.spin == Some(0) && !ctx.options.affine {
        "; note: spin 0 runs as 1 without a resident"
    } else {
        ""
    };
    println!(
        "  partition sleeps: {} parked, {} naps, {} in log, {} in poller, {} bells rung ({:.3} sleeps/cmd){spin_note}",
        sl.parked,
        sl.naps,
        sl.in_ring,
        sl.in_poll,
        sl.rung,
        total_sleeps as f64 / cmds,
    );

    print_resident_delta(
        "resident",
        &before.residents,
        &after.residents,
        Some(report.ops),
    );

    if let (Some(b_cpu), Some(a_cpu)) = (before.cpu, after.cpu) {
        let d = a_cpu.delta(&b_cpu);
        let src = if d.uses_schedstat() {
            "schedstat"
        } else {
            "proc stat"
        };
        let part_us = d.partition_ms() * 1_000.0 / cmds;
        let edge_us = d.edge_ms() * 1_000.0 / cmds;
        let us_per_cmd = d.total_ms() * 1_000.0 / cmds;
        println!(
            "  server thread cpu: partitions {:.2} ms ({} ms user, {} ms sys, {} threads, {part_us:.2} µs/cmd), edges {:.2} ms ({} ms user, {} ms sys, {} threads, {edge_us:.2} µs/cmd), total {:.2} ms ({us_per_cmd:.2} µs/cmd) [{src}]",
            d.partition_ms(),
            d.partition_user_ms(),
            d.partition_system_ms(),
            d.partition_threads,
            d.edge_ms(),
            d.edge_user_ms(),
            d.edge_system_ms(),
            d.edge_threads,
            d.total_ms(),
        );
    }

    #[cfg(feature = "latency-breakdown")]
    print_latency_breakdown(breakdown_label, &before.breakdown, &after.breakdown);
}

fn run_network_idle(
    ctx: &NetworkContext<'_>,
    target: &NetworkTarget,
    clients: usize,
    duration: Duration,
) {
    struct IdleSnap {
        at: Instant,
        sleeps: Sleeps,
        residents: Vec<ResidentStats>,
        cpu: Option<ServerThreadCpu>,
    }
    let (before, after) = hold_idle_network(
        target.clone(),
        clients,
        duration,
        || IdleSnap {
            sleeps: sum_sleeps(ctx.handle, ctx.partitions),
            residents: ctx.server.resident_stats(),
            cpu: read_server_thread_cpu(),
            at: Instant::now(),
        },
        |_| IdleSnap {
            at: Instant::now(),
            cpu: read_server_thread_cpu(),
            sleeps: sum_sleeps(ctx.handle, ctx.partitions),
            residents: ctx.server.resident_stats(),
        },
    );
    let wall = after.at.saturating_duration_since(before.at);
    let wall_ms = wall.as_secs_f64() * 1_000.0;
    println!(
        "network idle: {} silent connections held for {:.2} s",
        clients.max(1),
        wall.as_secs_f64(),
    );
    if let (Some(b_cpu), Some(a_cpu)) = (before.cpu, after.cpu) {
        let d = a_cpu.delta(&b_cpu);
        let src = if d.uses_schedstat() {
            "schedstat"
        } else {
            "proc stat"
        };
        let pct = if wall_ms > 0.0 {
            100.0 * d.total_ms() / wall_ms
        } else {
            0.0
        };
        println!(
            "  server thread cpu (idle): partitions {:.2} ms ({} ms user, {} ms sys, {} threads), edges {:.2} ms ({} ms user, {} ms sys, {} threads), total {:.2} ms ({pct:.3}% of wall) [{src}]",
            d.partition_ms(),
            d.partition_user_ms(),
            d.partition_system_ms(),
            d.partition_threads,
            d.edge_ms(),
            d.edge_user_ms(),
            d.edge_system_ms(),
            d.edge_threads,
            d.total_ms(),
        );
    }
    let sl = diff_sleeps(after.sleeps, before.sleeps);
    println!(
        "  partition sleeps (idle): {} parked, {} naps, {} in log, {} in poller, {} bells rung",
        sl.parked, sl.naps, sl.in_ring, sl.in_poll, sl.rung
    );
    print_resident_delta("resident (idle)", &before.residents, &after.residents, None);
}
