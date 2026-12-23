//! Scoped-kernel performance benchmarks (`zr-bench scoped`).
//!
//! Measures all seven scoped-kernel workloads:
//!
//! 1. **`partition`**: In-memory command latency and throughput under
//!    `PartitionRule::WholeKey` vs. `PartitionRule::Prefix`.
//! 2. **`publish`**: Partition-thread publishing cost (`ns/fact`, `facts/s`,
//!    and `allocs/fact`) for default-topic vs. off-key-topic facts, both with
//!    zero subscribers and with an active subscriber.
//! 3. **`catchup`**: Single-thread `CatchUpFollower` throughput (`facts/s`,
//!    `MiB/s`, `ns/fact`) with `zr_seal::Sealed` enabled alongside an unsealed
//!    baseline.
//! 4. **`archive`**: `PartitionArchive` ingest throughput (`MiB/s`,
//!    `records/s`), lag, second-copy upload/read-back verification throughput,
//!    and full `verify_archive` throughput.
//! 5. **`erasure`**: Cryptographic-erasure durable timer sweep latency across
//!    1,000, 10,000, and 100,000 durable timers (`ms` and `ns/timer`).
//! 6. **`admit`**: Subscribe admission check latency (`ns/op`, `ops/s`,
//!    `p50`/`p99`/`max` µs) on both admitted and refused paths.
//! 7. **`subscribers`**: Topic fan-out across 1, 100, 1,000, and 10,000
//!    subscribers, reporting both partition-thread time per published item and
//!    end-to-end commit-to-socket latency percentiles (`p50`/`p95`/`p99`/`max`
//!    µs) over real loopback native TCP sockets.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use zr_archive::{ArchiveConfig, CutPolicy, MemSecondCopy};
use zr_base::alloc::Counting;
use zr_base::{DrrConfig, Histogram, KeyScopeId, NamespaceId};
use zr_client::{Client, Reply};
use zr_core::{
    Admit, App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, Log, LogError, LogReader,
    Lsn, Mark, PartitionId, PartitionRule, Position, Publish, QueryCtx, Records, Refusal,
    RefusalCode, StateRead, Timer, Timestamp,
};
use zr_engine::{
    BoundedObserverTap, Caller, CatchUpFollower, CaughtUp, Delivery, Engine, EngineConfig,
    ObserverEvent, Outcome, WalObserver,
};
use zr_io::{Dir, StdDir, StdOptions, SyncMode};
use zr_runtime::{
    ArchiveFollowerConfig, ArchiveRole, DirStorage, ObserverConfig, Origin, PartitionArchive,
    Runtime,
};
use zr_seal::{
    Algorithm, InMemorySaltStore, KeyRing, MULTI_SCOPE_KEY_LEN, MultiScopeKeyRing, NoSaltResolver,
    SealOpenError, Sealed,
};
use zr_server::{Protocol, Server};
use zr_testkit::ledger::Command as LedgerCommand;
use zr_testkit::{Ledger, MemLog};

/// Default measured duration per timed workload, in seconds.
pub const DEFAULT_SECONDS: f64 = 1.0;

/// Minimum allowed `--seconds` value.
pub const MIN_SECONDS: f64 = 0.05;

/// Maximum allowed `--seconds` value.
pub const MAX_SECONDS: f64 = 60.0;

/// Default partition count for the `partition` rule comparison.
pub const DEFAULT_PARTITIONS: u32 = 4;

/// Maximum allowed `--partitions` value.
pub const MAX_PARTITIONS: u32 = 64;

/// Default durable timer counts exercised by the `erasure` sweep benchmark.
pub const DEFAULT_TIMER_TIERS: &[usize] = &[1_000, 10_000, 100_000];

/// Default subscriber counts exercised by the `subscribers` fan-out benchmark.
pub const DEFAULT_SUBSCRIBER_TIERS: &[usize] = &[1, 100, 1_000, 10_000];

/// Default pre-populated record count for `catchup` and `archive` workloads.
const DEFAULT_STREAM_RECORDS: usize = 16_384;

/// Default number of measured items per tier in the `subscribers` socket run.
const DEFAULT_FANOUT_ITEMS: usize = 20;

/// Warm-up items per tier in the `subscribers` socket run.
const FANOUT_WARMUP_ITEMS: usize = 3;

/// Default simultaneous due timers armed at `t_0` in `timer-storm`.
pub const DEFAULT_STORM_TIMERS: usize = 50_000;

/// Usage text printed for `zr-bench scoped --help`.
pub const USAGE: &str = "\
usage: zr-bench scoped [OPTIONS]
  --case NAME        all | partition | publish | catchup | archive | erasure | admit | subscribers | observer | drr | timer-storm | seal | hash | router | parity | segment-seek | log-limit
                     (default all)
  --seconds N        measured duration per timed case in seconds (default 1.0, 0.05..=60.0)
  --partitions N     partition count for partition-rule comparison (default 4, 1..=64)
  -h, --help         print this help and exit";

/// Which scoped-kernel benchmark case(s) to execute.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ScopedCase {
    /// Run all scoped-kernel benchmark cases in sequence.
    All,
    /// `PartitionRule::WholeKey` vs. `PartitionRule::Prefix` command latency.
    Partition,
    /// Default-topic vs. off-key-topic publish cost with 0 and active subscribers.
    Publish,
    /// Single-thread `CatchUpFollower` throughput with `Sealed` enabled vs. plain.
    Catchup,
    /// `PartitionArchive` ingest, lag, second-copy upload, and `verify_archive`.
    Archive,
    /// Erasure pass sweep latency across 1k / 10k / 100k durable timers.
    Erasure,
    /// Subscribe admission check latency (`Admit::Yes` and `Admit::Refuse`).
    Admit,
    /// Topic fan-out across 1 / 100 / 1,000 / 10,000 subscribers.
    Subscribers,
    /// Single-node `Runtime` commit latency (`p50`/`p99`) with no, active, and stalled `WalObserver`.
    Observer,
    /// `Runtime` 50-quiet-tenant vs 1-noisy-flood `p50`/`p99` with DRR off vs DRR on.
    Drr,
    /// `Runtime` live OLTP command `p50`/`p99` during a 50,000-timer simultaneous `t_0` storm.
    TimerStorm,
    /// Two-layer `MultiScopeKeyRing::seal_record_into` / `open_record` and 10-scope withholding ratio.
    Seal,
    /// `hash64` vs `siphash13` vs `siphash24_128` at 16, 64, and 256-byte keys (#354).
    Hash,
    /// Default vs exception-holding `App::route_key` routing latency (#452).
    Router,
    /// One-pass (`find_damage`) vs two-pass parity verification A/B (#469).
    Parity,
    /// `SegmentReader` random seek latency at 1k, 100k, and 1M batches (#466).
    SegmentSeek,
    /// 3-node group past `1 << 20` batches (`0` refusals) and restart depth timing (#445).
    LogLimit,
}

impl ScopedCase {
    fn parse(text: &str) -> Result<ScopedCase, String> {
        match text {
            "all" => Ok(ScopedCase::All),
            "partition" => Ok(ScopedCase::Partition),
            "publish" => Ok(ScopedCase::Publish),
            "catchup" => Ok(ScopedCase::Catchup),
            "archive" => Ok(ScopedCase::Archive),
            "erasure" => Ok(ScopedCase::Erasure),
            "admit" => Ok(ScopedCase::Admit),
            "subscribers" => Ok(ScopedCase::Subscribers),
            "observer" => Ok(ScopedCase::Observer),
            "drr" => Ok(ScopedCase::Drr),
            "timer-storm" => Ok(ScopedCase::TimerStorm),
            "seal" => Ok(ScopedCase::Seal),
            "hash" => Ok(ScopedCase::Hash),
            "router" => Ok(ScopedCase::Router),
            "parity" => Ok(ScopedCase::Parity),
            "segment-seek" => Ok(ScopedCase::SegmentSeek),
            "log-limit" => Ok(ScopedCase::LogLimit),
            other => Err(format!(
                "unknown --case {other:?}; expected all|partition|publish|catchup|archive|erasure|admit|subscribers|observer|drr|timer-storm|seal|hash|router|parity|segment-seek|log-limit"
            )),
        }
    }
}

/// Parsed CLI options for `zr-bench scoped`.
#[derive(Clone, Debug, PartialEq)]
pub struct ScopedOptions {
    /// Selected benchmark case(s).
    pub case: ScopedCase,
    /// Duration per timed throughput/latency case, in seconds.
    pub seconds: f64,
    /// Partition count used in the `partition` rule comparison.
    pub partitions: u32,
}

impl Default for ScopedOptions {
    fn default() -> ScopedOptions {
        ScopedOptions {
            case: ScopedCase::All,
            seconds: DEFAULT_SECONDS,
            partitions: DEFAULT_PARTITIONS,
        }
    }
}

/// Outcome of parsing `zr-bench scoped` arguments.
#[derive(Clone, Debug, PartialEq)]
pub enum ParseOutcome {
    /// Run with these options.
    Run(ScopedOptions),
    /// Print [`USAGE`] and exit 0.
    Help,
}

/// Parses command-line arguments after `zr-bench scoped`.
pub fn parse_args<I, S>(args: I) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut opts = ScopedOptions::default();
    let mut iter = args.into_iter();
    while let Some(raw) = iter.next() {
        let arg = raw.as_ref();
        match arg {
            "-h" | "--help" => return Ok(ParseOutcome::Help),
            "--case" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--case requires a value".to_owned())?;
                opts.case = ScopedCase::parse(val.as_ref())?;
            }
            "--seconds" | "--duration" => {
                let val = iter
                    .next()
                    .ok_or_else(|| format!("{arg} requires a value"))?;
                let parsed: f64 = val
                    .as_ref()
                    .parse()
                    .map_err(|_| format!("invalid {arg} value {:?}", val.as_ref()))?;
                if !parsed.is_finite() || !(MIN_SECONDS..=MAX_SECONDS).contains(&parsed) {
                    return Err(format!(
                        "{arg} must be between {MIN_SECONDS} and {MAX_SECONDS}, got {parsed}"
                    ));
                }
                opts.seconds = parsed;
            }
            "--partitions" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "--partitions requires a value".to_owned())?;
                let parsed: u32 = val
                    .as_ref()
                    .parse()
                    .map_err(|_| format!("invalid --partitions value {:?}", val.as_ref()))?;
                if parsed == 0 || parsed > MAX_PARTITIONS {
                    return Err(format!(
                        "--partitions must be in 1..={MAX_PARTITIONS}, got {parsed}"
                    ));
                }
                opts.partitions = parsed;
            }
            other => {
                return Err(format!("unknown option {other:?}\n{USAGE}"));
            }
        }
    }
    Ok(ParseOutcome::Run(opts))
}

/// Entry point for `zr-bench scoped` without an allocation counter.
pub fn run_cli<I, S>(args: I) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    run_cli_with_allocator(args, None)
}

/// Entry point for `zr-bench scoped`, optionally using the binary's global
/// [`Counting`] allocator to report `allocs/fact` in the `publish` case.
pub fn run_cli_with_allocator<I, S>(args: I, alloc: Option<&'static Counting>) -> i32
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let opts = match parse_args(args) {
        Ok(ParseOutcome::Help) => {
            println!("{USAGE}");
            return 0;
        }
        Ok(ParseOutcome::Run(opts)) => opts,
        Err(err) => {
            eprintln!("error: {err}");
            return 2;
        }
    };

    let duration = Duration::from_secs_f64(opts.seconds);
    println!(
        "zr-bench scoped: case {:?}, seconds {:.2}, partitions {}",
        opts.case, opts.seconds, opts.partitions
    );

    match opts.case {
        ScopedCase::All => {
            println!("{}", bench_partition(duration, opts.partitions));
            println!("{}", bench_publish(duration, alloc));
            println!("{}", bench_catchup(DEFAULT_STREAM_RECORDS));
            println!("{}", bench_archive(DEFAULT_STREAM_RECORDS));
            println!("{}", bench_erasure(DEFAULT_TIMER_TIERS));
            println!("{}", bench_admit(duration));
            println!(
                "{}",
                bench_subscribers(DEFAULT_SUBSCRIBER_TIERS, DEFAULT_FANOUT_ITEMS)
            );
            println!("{}", bench_observer(duration));
            println!("{}", bench_drr(duration));
            println!("{}", bench_timer_storm(DEFAULT_STORM_TIMERS));
            println!("{}", bench_seal(duration, alloc));
            println!("{}", bench_hash(duration));
            println!("{}", bench_router(duration, 64));
            println!("{}", bench_parity());
        }
        ScopedCase::Partition => println!("{}", bench_partition(duration, opts.partitions)),
        ScopedCase::Publish => println!("{}", bench_publish(duration, alloc)),
        ScopedCase::Catchup => println!("{}", bench_catchup(DEFAULT_STREAM_RECORDS)),
        ScopedCase::Archive => println!("{}", bench_archive(DEFAULT_STREAM_RECORDS)),
        ScopedCase::Erasure => println!("{}", bench_erasure(DEFAULT_TIMER_TIERS)),
        ScopedCase::Admit => println!("{}", bench_admit(duration)),
        ScopedCase::Subscribers => {
            println!(
                "{}",
                bench_subscribers(DEFAULT_SUBSCRIBER_TIERS, DEFAULT_FANOUT_ITEMS)
            );
        }
        ScopedCase::Observer => println!("{}", bench_observer(duration)),
        ScopedCase::Drr => println!("{}", bench_drr(duration)),
        ScopedCase::TimerStorm => println!("{}", bench_timer_storm(DEFAULT_STORM_TIMERS)),
        ScopedCase::Seal => println!("{}", bench_seal(duration, alloc)),
        ScopedCase::Hash => println!("{}", bench_hash(duration)),
        ScopedCase::Router => println!("{}", bench_router(duration, 64)),
        ScopedCase::Parity => println!("{}", bench_parity()),
        ScopedCase::SegmentSeek => println!(
            "{}",
            bench_segment_seek(&[1_000, 100_000, 1_000_000], 10_000)
        ),
        ScopedCase::LogLimit => println!("{}", bench_log_limit(1_100_000, 7)),
    }
    0
}

// ---------------------------------------------------------------------------
// Shared helpers & benchmark apps
// ---------------------------------------------------------------------------

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> TempDir {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-bench-scoped-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create benchmark temp directory");
        TempDir { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn monotonic_ns() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

fn us(ns: u64) -> f64 {
    ns as f64 / 1_000.0
}

fn settle_engine<A: App>(engine: &mut Engine<A, u64, ()>) -> usize {
    let mut outcomes = 0usize;
    loop {
        engine.tick();
        while engine.next_outcome().is_some() {
            outcomes += 1;
        }
        if engine.is_idle() {
            return outcomes;
        }
    }
}

/// Zero-allocation reader paired with [`DiscardLog`].
struct DiscardReader {
    last: Arc<AtomicU64>,
}

impl LogReader for DiscardReader {
    fn last(&self) -> Lsn {
        Lsn(self.last.load(Ordering::Acquire))
    }

    fn read(
        &mut self,
        from: Lsn,
        _max: usize,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<Lsn, LogError> {
        Ok(from)
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }
}

/// Zero-allocation in-memory log that advances LSNs without copying or
/// retaining record bytes, isolating partition-thread publish allocations and
/// preventing unbounded heap growth on long runs.
struct DiscardLog {
    last: Arc<AtomicU64>,
    pending: Option<u64>,
}

impl DiscardLog {
    fn new() -> DiscardLog {
        DiscardLog {
            last: Arc::new(AtomicU64::new(0)),
            pending: None,
        }
    }
}

impl Log for DiscardLog {
    fn last(&self) -> Lsn {
        Lsn(self.last.load(Ordering::Acquire))
    }

    fn first(&self) -> Lsn {
        Lsn(self.last.load(Ordering::Acquire).saturating_add(1))
    }

    fn begin_append(&mut self, records: &Records) -> Result<(), LogError> {
        if self.pending.is_some() {
            return Err(LogError::Busy);
        }
        self.pending = Some(records.len() as u64);
        Ok(())
    }

    fn poll_append(&mut self) -> Option<Result<Lsn, LogError>> {
        let count = self.pending.take()?;
        let next = self.last.load(Ordering::Relaxed).saturating_add(count);
        self.last.store(next, Ordering::Release);
        Some(Ok(Lsn(next)))
    }

    fn replay(
        &mut self,
        _from: Lsn,
        _visit: &mut dyn FnMut(Lsn, &[u8]) -> Result<(), LogError>,
    ) -> Result<(), LogError> {
        Ok(())
    }

    fn release_before(&mut self, _lsn: Lsn) -> Result<(), LogError> {
        Ok(())
    }

    fn reader(&self) -> Result<Box<dyn LogReader>, LogError> {
        Ok(Box::new(DiscardReader {
            last: Arc::clone(&self.last),
        }))
    }
}

/// RAII guard guaranteeing `Counting::stop` runs even if a measured loop panics.
struct AllocScope<'a> {
    counter: Option<&'a Counting>,
    stopped: bool,
}

impl<'a> AllocScope<'a> {
    fn start(counter: Option<&'a Counting>) -> AllocScope<'a> {
        if let Some(c) = counter {
            c.start_here();
        }
        AllocScope {
            counter,
            stopped: false,
        }
    }

    fn finish(mut self) -> Option<u64> {
        self.stopped = true;
        self.counter.map(Counting::stop)
    }
}

impl Drop for AllocScope<'_> {
    fn drop(&mut self) {
        if !self.stopped
            && let Some(c) = self.counter
        {
            let _ = c.stop();
        }
    }
}

// --- App for publish / catchup / archive benchmarks ---

#[derive(Clone, Debug)]
struct BenchPublishApp {
    off_key: bool,
    off_key_topic: Vec<u8>,
    payload: Vec<u8>,
}

impl App for BenchPublishApp {
    type Command = u64;
    type Query = ();
    type Fact = u64;
    type Reply = u64;
    type Answer = u64;
    type Rejection = ();
    type State = u64;

    fn init(&self, _partition: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        command: &u64,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<u64, ()> {
        facts.push(*command);
        Ok(*command)
    }

    fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
        *state = state.wrapping_add(*fact);
    }

    fn query(&self, state: &u64, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn publish(&self, key: &[u8], _fact: &u64, out: &mut Publish<'_>) {
        if self.off_key {
            out.push(&self.off_key_topic, &self.payload);
        } else {
            out.push(key, &self.payload);
        }
    }

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
        out.extend_from_slice(&self.payload);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let arr: [u8; 8] = bytes
            .get(..8)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| CodecError::new("short bench fact"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }

    fn encode_reply(&self, reply: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("bad bench reply"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }
}

// --- App for durable-timer erasure sweep benchmark ---

#[derive(Clone, Debug)]
enum TimerBenchCmd {
    AddBatch {
        first_id: u64,
        count: u32,
        due: Timestamp,
    },
    Erase {
        pk: Vec<u8>,
    },
}

#[derive(Clone, Debug)]
enum TimerBenchFact {
    AddedBatch {
        first_id: u64,
        count: u32,
        due: Timestamp,
    },
    Erased {
        pk: Vec<u8>,
    },
}

struct TimerBenchApp;

impl App for TimerBenchApp {
    type Command = TimerBenchCmd;
    type Query = ();
    type Fact = TimerBenchFact;
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn decide(
        &self,
        _state: &(),
        command: &TimerBenchCmd,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<TimerBenchFact>,
    ) -> Result<(), ()> {
        match command {
            TimerBenchCmd::AddBatch {
                first_id,
                count,
                due,
            } => facts.push(TimerBenchFact::AddedBatch {
                first_id: *first_id,
                count: *count,
                due: *due,
            }),
            TimerBenchCmd::Erase { pk } => facts.push(TimerBenchFact::Erased { pk: pk.clone() }),
        }
        Ok(())
    }

    fn apply(&self, _state: &mut (), fact: &TimerBenchFact, ctx: &mut ApplyCtx<'_>) {
        if let TimerBenchFact::AddedBatch {
            first_id,
            count,
            due,
        } = fact
        {
            for offset in 0..u64::from(*count) {
                let id = first_id + offset;
                ctx.timers
                    .set(Timer::new(id, *due, ctx.key.to_vec(), Vec::new()));
            }
        }
    }

    fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

    fn erases<'a>(&self, fact: &'a TimerBenchFact) -> Option<&'a [u8]> {
        match fact {
            TimerBenchFact::Erased { pk } => Some(pk.as_slice()),
            TimerBenchFact::AddedBatch { .. } => None,
        }
    }

    fn encode_fact(&self, fact: &TimerBenchFact, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match fact {
            TimerBenchFact::AddedBatch {
                first_id,
                count,
                due,
            } => {
                out.push(1);
                out.extend_from_slice(&first_id.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                out.extend_from_slice(&due.0.to_le_bytes());
            }
            TimerBenchFact::Erased { pk } => {
                out.push(2);
                out.extend_from_slice(&(pk.len() as u32).to_le_bytes());
                out.extend_from_slice(pk);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<TimerBenchFact>, CodecError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| CodecError::new("empty timer fact"))?;
        match tag {
            1 if rest.len() == 20 => {
                let first_id = u64::from_le_bytes(
                    rest.get(0..8)
                        .and_then(|s| s.try_into().ok())
                        .ok_or_else(|| CodecError::new("truncated timer first_id"))?,
                );
                let count = u32::from_le_bytes(
                    rest.get(8..12)
                        .and_then(|s| s.try_into().ok())
                        .ok_or_else(|| CodecError::new("truncated timer count"))?,
                );
                let due = Timestamp(u64::from_le_bytes(
                    rest.get(12..20)
                        .and_then(|s| s.try_into().ok())
                        .ok_or_else(|| CodecError::new("truncated timer due"))?,
                ));
                Ok(DecodeOutcome::Value(TimerBenchFact::AddedBatch {
                    first_id,
                    count,
                    due,
                }))
            }
            2 => {
                let len = u32::from_le_bytes(
                    rest.get(0..4)
                        .and_then(|s| s.try_into().ok())
                        .ok_or_else(|| CodecError::new("truncated erase key length"))?,
                ) as usize;
                let pk = rest
                    .get(4..4usize.saturating_add(len))
                    .ok_or_else(|| CodecError::new("truncated erase key"))?;
                if rest.len() != 4usize.saturating_add(len) {
                    return Err(CodecError::new("trailing bytes in erase fact"));
                }
                Ok(DecodeOutcome::Value(TimerBenchFact::Erased {
                    pk: pk.to_vec(),
                }))
            }
            _ => Err(CodecError::new("invalid timer fact")),
        }
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

// --- App for subscribe admission check benchmark ---

#[derive(Default)]
struct AdmitBenchState {
    members: BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>,
}

struct AdmitBenchApp {
    rule: PartitionRule,
}

impl App for AdmitBenchApp {
    type Command = (Vec<u8>, Vec<u8>);
    type Query = ();
    type Fact = (Vec<u8>, Vec<u8>);
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = AdmitBenchState;

    fn init(&self, _partition: PartitionId) -> AdmitBenchState {
        AdmitBenchState::default()
    }

    fn decide(
        &self,
        _state: &AdmitBenchState,
        command: &(Vec<u8>, Vec<u8>),
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<(), ()> {
        facts.push(command.clone());
        Ok(())
    }

    fn apply(
        &self,
        state: &mut AdmitBenchState,
        fact: &(Vec<u8>, Vec<u8>),
        _ctx: &mut ApplyCtx<'_>,
    ) {
        state
            .members
            .entry(fact.0.clone())
            .or_default()
            .insert(fact.1.clone());
    }

    fn query(&self, _state: &AdmitBenchState, _query: &(), _ctx: &QueryCtx<'_>) {}

    fn admit(
        &self,
        state: &AdmitBenchState,
        key: &[u8],
        caller: &[u8],
        _after: Option<Lsn>,
        _store: &dyn StateRead,
    ) -> Admit {
        let pk = self.rule.placement_key(key).unwrap_or(key);
        let allowed = state
            .members
            .get(pk)
            .is_some_and(|set| set.contains(caller));
        if allowed {
            Admit::Yes
        } else {
            Admit::Refuse(Refusal::new(RefusalCode::Forbidden, "denied"))
        }
    }

    fn encode_fact(&self, fact: &(Vec<u8>, Vec<u8>), _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&(fact.0.len() as u32).to_le_bytes());
        out.extend_from_slice(&fact.0);
        out.extend_from_slice(&(fact.1.len() as u32).to_le_bytes());
        out.extend_from_slice(&fact.1);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<(Vec<u8>, Vec<u8>)>, CodecError> {
        let a = u32::from_le_bytes(
            bytes
                .get(0..4)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| CodecError::new("short admit fact pk len"))?,
        ) as usize;
        let pk_end = 4usize
            .checked_add(a)
            .ok_or_else(|| CodecError::new("admit fact pk length overflow"))?;
        let pk = bytes
            .get(4..pk_end)
            .ok_or_else(|| CodecError::new("truncated admit fact pk"))?;
        let b_end = pk_end
            .checked_add(4)
            .ok_or_else(|| CodecError::new("admit fact caller len overflow"))?;
        let b = u32::from_le_bytes(
            bytes
                .get(pk_end..b_end)
                .and_then(|s| s.try_into().ok())
                .ok_or_else(|| CodecError::new("truncated admit fact caller len"))?,
        ) as usize;
        let caller_end = b_end
            .checked_add(b)
            .ok_or_else(|| CodecError::new("admit fact caller length overflow"))?;
        let caller = bytes
            .get(b_end..caller_end)
            .ok_or_else(|| CodecError::new("truncated admit fact caller"))?;
        if bytes.len() != caller_end {
            return Err(CodecError::new("trailing bytes in admit fact"));
        }
        Ok(DecodeOutcome::Value((pk.to_vec(), caller.to_vec())))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

// --- App for subscriber fan-out benchmark (stamps monotonic commit time on partition thread) ---

struct FanoutBenchApp;

impl App for FanoutBenchApp {
    type Command = u64;
    type Query = ();
    type Fact = u64;
    type Reply = ();
    type Answer = ();
    type Rejection = ();
    type State = ();

    fn init(&self, _partition: PartitionId) {}

    fn decide(
        &self,
        _state: &(),
        command: &u64,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<(), ()> {
        facts.push(*command);
        Ok(())
    }

    fn apply(&self, _state: &mut (), _fact: &u64, _ctx: &mut ApplyCtx<'_>) {}

    fn query(&self, _state: &(), _query: &(), _ctx: &QueryCtx<'_>) {}

    fn publish(&self, _key: &[u8], fact: &u64, out: &mut Publish<'_>) {
        let mut body = [0u8; 16];
        body[0..8].copy_from_slice(&monotonic_ns().to_le_bytes());
        body[8..16].copy_from_slice(&fact.to_le_bytes());
        out.push(b"t0:feed", &body);
    }

    fn encode_fact(&self, fact: &u64, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("bad fanout fact"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }
}

// ---------------------------------------------------------------------------
// 1. PartitionRule::WholeKey vs PartitionRule::Prefix
// ---------------------------------------------------------------------------

/// Single row of the partition-rule comparison report.
#[derive(Clone, Debug)]
pub struct PartitionRow {
    /// Human-readable label (`whole-key` or `prefix(:1)`).
    pub label: &'static str,
    /// Commands completed in the measured window.
    pub ops: u64,
    /// Elapsed wall-clock duration.
    pub elapsed: Duration,
    /// Per-command latency histogram in nanoseconds.
    pub latency: Histogram,
}

impl PartitionRow {
    /// Commands per second.
    pub fn ops_per_sec(&self) -> f64 {
        self.ops as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }
}

/// Comparison of `PartitionRule::WholeKey` vs. `PartitionRule::Prefix`.
#[derive(Clone, Debug)]
pub struct PartitionReport {
    /// Partition count used for both runs.
    pub partitions: u32,
    /// Results for `WholeKey` and `Prefix(b':', 1)`.
    pub rows: Vec<PartitionRow>,
}

impl fmt::Display for PartitionReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "\n[1] partition rule latency & throughput ({} partitions, in-memory):",
            self.partitions
        )?;
        for r in &self.rows {
            writeln!(
                f,
                "  {:<12} {:>10.0} ops/s  ops {:>8}  p50 {:>6.1} µs  p95 {:>6.1} µs  p99 {:>6.1} µs  max {:>7.1} µs  mean {:>6.1} µs",
                r.label,
                r.ops_per_sec(),
                r.ops,
                us(r.latency.quantile(0.5)),
                us(r.latency.quantile(0.95)),
                us(r.latency.quantile(0.99)),
                us(r.latency.max()),
                r.latency.mean() / 1_000.0,
            )?;
        }
        Ok(())
    }
}

/// Runs the in-memory `WholeKey` vs. `Prefix(b':', 1)` command benchmark.
pub fn bench_partition(duration: Duration, partitions: u32) -> PartitionReport {
    let keys: Vec<Vec<u8>> = (0..1024usize)
        .map(|i| format!("t{}:acct-{i}", i % 16).into_bytes())
        .collect();
    let prefix = PartitionRule::prefix(b':', 1).expect("prefix rule");
    let configs = [
        ("whole-key", PartitionRule::WholeKey),
        ("prefix(:1)", prefix),
    ];
    let mut rows = Vec::with_capacity(configs.len());
    for (label, rule) in configs {
        let rt = Runtime::builder(Ledger)
            .partitions(partitions)
            .partition_rule(rule)
            .storage(DirStorage::memory().routing_seed(crate::ROUTING_SEED))
            .start()
            .expect("start partition bench runtime");
        let handle = rt.handle();

        // Warm-up.
        for key in keys.iter().take(128) {
            let out = handle
                .command(key.as_slice(), LedgerCommand::Deposit(1))
                .wait();
            assert!(matches!(out, Outcome::Accepted { .. }));
        }

        let mut hist = Histogram::new();
        let start = Instant::now();
        let mut ops = 0u64;
        while start.elapsed() < duration || ops < 64 {
            let key = &keys[(ops as usize) % keys.len()];
            let t0 = Instant::now();
            let out = handle
                .command(key.as_slice(), LedgerCommand::Deposit(1))
                .wait();
            let dt = t0.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            assert!(matches!(out, Outcome::Accepted { .. }));
            hist.record(dt);
            ops += 1;
        }
        let elapsed = start.elapsed();
        rt.shutdown();
        rows.push(PartitionRow {
            label,
            ops,
            elapsed,
            latency: hist,
        });
    }
    PartitionReport { partitions, rows }
}

// ---------------------------------------------------------------------------
// 2. Default-topic vs off-key-topic publish (0 subs and active sub)
// ---------------------------------------------------------------------------

/// Single row of the topic-publishing benchmark.
#[derive(Clone, Debug)]
pub struct PublishRow {
    /// Workload label.
    pub label: &'static str,
    /// Facts published in the measured window.
    pub facts: u64,
    /// Elapsed wall-clock duration.
    pub elapsed: Duration,
    /// Average partition-thread nanoseconds per fact.
    pub ns_per_fact: f64,
    /// Allocations per fact on the partition thread (`None` when no allocator is wired).
    pub allocs_per_fact: Option<f64>,
}

/// Report comparing default-topic vs. off-key-topic publishing.
#[derive(Clone, Debug)]
pub struct PublishReport {
    /// Four matrix rows covering `{default, off-key} x {0 subs, 1 sub}`.
    pub rows: Vec<PublishRow>,
}

impl fmt::Display for PublishReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "\n[2] publish default vs. off-key topic (partition-thread cost):"
        )?;
        for r in &self.rows {
            let rate = r.facts as f64 / r.elapsed.as_secs_f64().max(1e-9);
            let allocs = match r.allocs_per_fact {
                Some(a) => format!("{a:>6.2} allocs/fact"),
                None => "   n/a allocs/fact".to_owned(),
            };
            writeln!(
                f,
                "  {:<24} {:>10.0} facts/s  {:>8.1} ns/fact  {allocs}",
                r.label, rate, r.ns_per_fact
            )?;
        }
        Ok(())
    }
}

/// Measures partition-thread publish cost and allocations for default vs. off-key topics.
pub fn bench_publish(duration: Duration, alloc: Option<&'static Counting>) -> PublishReport {
    let rule = PartitionRule::prefix(b':', 1).expect("prefix rule");
    let cases = [
        ("default-topic (0 subs)", false, false),
        ("off-key-topic (0 subs)", true, false),
        ("default-topic (1 sub)", false, true),
        ("off-key-topic (1 sub)", true, true),
    ];
    let mut rows = Vec::with_capacity(cases.len());
    for (label, off_key, subscribe) in cases {
        let app = Arc::new(BenchPublishApp {
            off_key,
            off_key_topic: b"t0:events".to_vec(),
            payload: vec![0x42u8; 64],
        });
        let cfg = EngineConfig {
            partition: 0,
            partition_rule: rule,
            ..EngineConfig::default()
        };
        let mut engine: Engine<BenchPublishApp, u64, ()> =
            Engine::open(app, (), Box::new(DiscardLog::new()), None, cfg)
                .expect("open publish engine");
        engine.set_time(Timestamp(1_000));

        if subscribe {
            let topic = if off_key {
                &b"t0:events"[..]
            } else {
                &b"t0:acct"[..]
            };
            engine.subscribe_as(1, b"bench", topic, None);
            let _ = settle_engine(&mut engine);
        }

        let caller = Caller::key(b"t0:acct");
        let expected_outcomes = if subscribe { 2 } else { 1 };
        // Warm-up (pre-grows internal engine buffers before allocation counting).
        for i in 0..256u64 {
            engine.command(10 + i, &caller, None, i);
            assert_eq!(settle_engine(&mut engine), expected_outcomes);
        }

        let alloc_scope = AllocScope::start(alloc);
        let start = Instant::now();
        let mut facts = 0u64;
        while start.elapsed() < duration || facts < 256 {
            engine.command(1_000 + facts, &caller, None, facts);
            let count = black_box(settle_engine(&mut engine));
            assert_eq!(count, expected_outcomes);
            facts += 1;
        }
        let elapsed = start.elapsed();
        let allocs_per_fact = alloc_scope.finish().map(|n| n as f64 / facts.max(1) as f64);
        assert_eq!(engine.stats().publish_topic_mismatches, 0);

        rows.push(PublishRow {
            label,
            facts,
            elapsed,
            ns_per_fact: elapsed.as_nanos() as f64 / facts.max(1) as f64,
            allocs_per_fact,
        });
    }
    PublishReport { rows }
}

// ---------------------------------------------------------------------------
// 3. Single-thread CatchUpFollower throughput with Sealed enabled
// ---------------------------------------------------------------------------

/// Single row of the catch-up benchmark (unsealed or `Sealed`).
#[derive(Clone, Debug)]
pub struct CatchupRow {
    /// Mode label (`unsealed` or `sealed-aes256gcm`).
    pub label: &'static str,
    /// Facts delivered by `CatchUpFollower`.
    pub facts: u64,
    /// Payload bytes delivered.
    pub payload_bytes: u64,
    /// Elapsed wall-clock duration.
    pub elapsed: Duration,
}

impl CatchupRow {
    /// Delivered facts per second.
    pub fn facts_per_sec(&self) -> f64 {
        self.facts as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }

    /// Delivered payload throughput in MiB/s.
    pub fn mib_per_sec(&self) -> f64 {
        (self.payload_bytes as f64 / (1024.0 * 1024.0)) / self.elapsed.as_secs_f64().max(1e-9)
    }

    /// Nanoseconds per caught-up fact.
    pub fn ns_per_fact(&self) -> f64 {
        self.elapsed.as_nanos() as f64 / self.facts.max(1) as f64
    }
}

/// Catch-up throughput report comparing unsealed vs. `Sealed`.
#[derive(Clone, Debug)]
pub struct CatchupReport {
    /// Rows for unsealed baseline and `Sealed` AES-256-GCM.
    pub rows: Vec<CatchupRow>,
}

impl fmt::Display for CatchupReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "\n[3] catch-up follower throughput (single thread, off-key topic):"
        )?;
        for r in &self.rows {
            writeln!(
                f,
                "  {:<18} {:>10.0} facts/s  {:>7.1} MiB/s  {:>7.1} ns/fact  facts {}",
                r.label,
                r.facts_per_sec(),
                r.mib_per_sec(),
                r.ns_per_fact(),
                r.facts,
            )?;
        }
        Ok(())
    }
}

fn run_catchup_for<A: App<Command = u64>>(
    label: &'static str,
    app: Arc<A>,
    rule: PartitionRule,
    record_count: usize,
) -> CatchupRow {
    let log = MemLog::new();
    let reader = log.reader().expect("catch-up reader");
    let cfg = EngineConfig {
        partition: 0,
        partition_rule: rule,
        max_batch_records: 256,
        ..EngineConfig::default()
    };
    let mut engine: Engine<A, u64, ()> =
        Engine::open(Arc::clone(&app), (), Box::new(log), None, cfg).expect("open catchup engine");
    engine.set_time(Timestamp(1_000));

    let caller = Caller::key(b"t0:acct");
    let mut next_tok = 1u64;
    let mut remaining = record_count;
    while remaining > 0 {
        let batch = remaining.min(128);
        for i in 0..batch {
            engine.command(next_tok, &caller, None, i as u64);
            next_tok += 1;
        }
        let _ = settle_engine(&mut engine);
        remaining -= batch;
    }

    // Start catch-up after Lsn(1) so (record_count - 1) committed facts replay.
    let sub_tok = next_tok;
    engine.subscribe_as(
        sub_tok,
        b"reader",
        b"t0:events",
        Some(Mark::whole(Position {
            partition: 0,
            lsn: Lsn(1),
        })),
    );
    let _ = settle_engine(&mut engine);
    let mut follower = CatchUpFollower::new(vec![reader]).with_partition_rule(rule);
    while let Some(job) = engine.take_catch_up() {
        follower.add(job);
    }

    let mut delivered = 0u64;
    let mut payload_bytes = 0u64;
    let start = Instant::now();
    loop {
        let progressed = follower.step(app.as_ref(), &mut |_tok, _key, _place, body| {
            black_box(body);
            delivered += 1;
            payload_bytes += body.len() as u64;
            Delivery::Taken
        });
        if let Some((id, through, how)) = follower.take_done() {
            assert_eq!(
                how,
                CaughtUp::Done,
                "catch-up must finish with CaughtUp::Done"
            );
            engine.caught_up(id, through, how);
            break;
        }
        assert!(progressed, "catch-up follower stalled before completion");
    }
    let elapsed = start.elapsed();
    assert_eq!(delivered, record_count.saturating_sub(1) as u64);
    assert_eq!(follower.publish_topic_mismatches(), 0);

    CatchupRow {
        label,
        facts: delivered,
        payload_bytes,
        elapsed,
    }
}

/// Measures single-thread `CatchUpFollower` throughput for unsealed vs. `Sealed`.
pub fn bench_catchup(record_count: usize) -> CatchupReport {
    let record_count = record_count.max(16);
    let rule = PartitionRule::prefix(b':', 1).expect("prefix rule");
    let base = BenchPublishApp {
        off_key: true,
        off_key_topic: b"t0:events".to_vec(),
        payload: vec![0x5Au8; 128],
    };
    let plain_row = run_catchup_for("unsealed", Arc::new(base.clone()), rule, record_count);

    let key = [0x3Cu8; 32];
    let ring = KeyRing::new(1, Algorithm::Aes256Gcm, &key).expect("create bench key ring");
    let sealed = Sealed::seeded_by_os(base, ring).expect("seed Sealed by OS");
    let sealed_row = run_catchup_for("sealed-aes256gcm", Arc::new(sealed), rule, record_count);

    CatchupReport {
        rows: vec![plain_row, sealed_row],
    }
}

// ---------------------------------------------------------------------------
// 4. Archive ingest, lag, second-copy upload, and verify_archive throughput
// ---------------------------------------------------------------------------

/// Report for `PartitionArchive` ingest, lag, upload, and verification.
#[derive(Clone, Debug)]
pub struct ArchiveReport {
    /// Total records archived.
    pub records: u64,
    /// Total closed archive bytes on disk.
    pub archive_bytes: u64,
    /// Closed `.zra` segments created.
    pub segments: u64,
    /// Lag in records observed before polling vs. after draining.
    pub lag_before: u64,
    /// Lag in records remaining after polling (0 when caught up).
    pub lag_after: u64,
    /// Time spent polling the log and closing archive segments.
    pub ingest_elapsed: Duration,
    /// Time spent uploading and read-back verifying segments in `MemSecondCopy`.
    pub upload_elapsed: Duration,
    /// Time spent running full SHA-256 `verify_archive`.
    pub verify_elapsed: Duration,
}

impl ArchiveReport {
    fn mib(&self) -> f64 {
        self.archive_bytes as f64 / (1024.0 * 1024.0)
    }

    /// Archive ingest rate in MiB/s.
    pub fn ingest_mib_s(&self) -> f64 {
        self.mib() / self.ingest_elapsed.as_secs_f64().max(1e-9)
    }

    /// Archive ingest rate in records/s.
    pub fn ingest_rec_s(&self) -> f64 {
        self.records as f64 / self.ingest_elapsed.as_secs_f64().max(1e-9)
    }

    /// Second-copy upload + read-back verification rate in MiB/s.
    pub fn upload_mib_s(&self) -> f64 {
        self.mib() / self.upload_elapsed.as_secs_f64().max(1e-9)
    }

    /// Full `verify_archive` SHA-256 scan rate in MiB/s.
    pub fn verify_mib_s(&self) -> f64 {
        self.mib() / self.verify_elapsed.as_secs_f64().max(1e-9)
    }
}

impl fmt::Display for ArchiveReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "\n[4] archive ingest, lag, second-copy sync, and verification:"
        )?;
        writeln!(
            f,
            "  ingest   {:>7.1} MiB/s  {:>10.0} rec/s  segments {}  bytes {}  lag {} -> {}",
            self.ingest_mib_s(),
            self.ingest_rec_s(),
            self.segments,
            self.archive_bytes,
            self.lag_before,
            self.lag_after,
        )?;
        writeln!(
            f,
            "  upload   {:>7.1} MiB/s  (copy_and_verify to MemSecondCopy)",
            self.upload_mib_s(),
        )?;
        writeln!(
            f,
            "  verify   {:>7.1} MiB/s  (full verify_archive SHA-256 chain scan)",
            self.verify_mib_s(),
        )?;
        Ok(())
    }
}

/// Measures `PartitionArchive` ingest, lag, upload, and `verify_archive` throughput.
pub fn bench_archive(record_count: usize) -> ArchiveReport {
    let record_count = record_count.max(32);
    let rule = PartitionRule::prefix(b':', 1).expect("prefix rule");
    let app = Arc::new(BenchPublishApp {
        off_key: true,
        off_key_topic: b"t0:events".to_vec(),
        payload: vec![0x77u8; 256],
    });
    let log = MemLog::new();
    let mut reader = log.reader().expect("archive bench log reader");
    let cfg = EngineConfig {
        partition: 0,
        partition_rule: rule,
        max_batch_records: 256,
        ..EngineConfig::default()
    };
    let mut engine: Engine<BenchPublishApp, u64, ()> =
        Engine::open(app, (), Box::new(log), None, cfg).expect("open archive bench engine");
    engine.set_time(Timestamp(1_000_000));

    let caller = Caller::key(b"t0:acct");
    let mut next_tok = 1u64;
    let mut remaining = record_count;
    while remaining > 0 {
        let batch = remaining.min(128);
        for i in 0..batch {
            engine.command(next_tok, &caller, None, i as u64);
            next_tok += 1;
        }
        let _ = settle_engine(&mut engine);
        remaining -= batch;
    }

    let durable_tip = reader.last();
    assert_eq!(durable_tip.0, record_count as u64);

    let tmp = TempDir::new("archive");
    let std_dir = StdDir::open(
        tmp.path(),
        StdOptions {
            sync: SyncMode::Os,
            ..StdOptions::default()
        },
    )
    .expect("open archive StdDir");
    let dir: Arc<dyn Dir> = std_dir;

    let arch_cfg = ArchiveConfig::new(
        0,
        1,
        CutPolicy {
            max_segment_bytes: 256 * 1024,
            max_segment_age_ns: 0,
        },
        64 * 1024 * 1024,
    );
    let follower_cfg = ArchiveFollowerConfig::new(arch_cfg, ArchiveRole::Primary);
    let mut follower = PartitionArchive::open(dir, follower_cfg).expect("open PartitionArchive");

    let lag_before = durable_tip
        .0
        .saturating_sub(follower.log_floor().map_or(0, |l| l.0));
    let ingest_start = Instant::now();
    while follower
        .poll_from_log(&mut *reader, durable_tip, 1_024)
        .expect("poll_from_log")
        > 0
    {}
    let _ = follower.flush_segment().expect("flush tail segment");
    let ingest_elapsed = ingest_start.elapsed();

    let lag_after = durable_tip
        .0
        .saturating_sub(follower.log_floor().map_or(0, |l| l.0));
    let stats = follower.stats();
    let archive_bytes = follower.local_bytes();

    let remote = MemSecondCopy::new();
    let upload_start = Instant::now();
    let uploaded = follower
        .sync_second_copy(&remote)
        .expect("sync_second_copy");
    let upload_elapsed = upload_start.elapsed();
    assert_eq!(uploaded as u64, stats.segments_closed);

    let verify_start = Instant::now();
    let report = follower.archive().verify_archive(Some(&remote));
    let verify_elapsed = verify_start.elapsed();
    assert!(
        report.is_ok(),
        "archive verification failed: {:?}",
        report.damage
    );

    ArchiveReport {
        records: stats.records_archived,
        archive_bytes,
        segments: stats.segments_closed,
        lag_before,
        lag_after,
        ingest_elapsed,
        upload_elapsed,
        verify_elapsed,
    }
}

// ---------------------------------------------------------------------------
// 5. Erasure pass over 1k, 10k, and 100k durable timers
// ---------------------------------------------------------------------------

/// Single tier of the durable-timer erasure sweep benchmark.
#[derive(Clone, Debug)]
pub struct ErasureRow {
    /// Total durable timers held before erasure.
    pub total_timers: usize,
    /// Timers cancelled for the erased placement key.
    pub cancelled: usize,
    /// Timers retained for surviving placement keys.
    pub retained: usize,
    /// Elapsed wall-clock time for the erasure pass.
    pub elapsed: Duration,
}

impl ErasureRow {
    /// Elapsed milliseconds.
    pub fn ms(&self) -> f64 {
        self.elapsed.as_secs_f64() * 1_000.0
    }

    /// Nanoseconds per durable timer scanned.
    pub fn ns_per_timer(&self) -> f64 {
        self.elapsed.as_nanos() as f64 / self.total_timers.max(1) as f64
    }
}

/// Report of durable-timer erasure sweep times across timer counts.
#[derive(Clone, Debug)]
pub struct ErasureReport {
    /// One row per tested timer count.
    pub rows: Vec<ErasureRow>,
}

impl fmt::Display for ErasureReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "\n[5] erasure pass over durable timers (50% cancelled, 50% retained):"
        )?;
        for r in &self.rows {
            writeln!(
                f,
                "  {:>7} timers   {:>8.3} ms   {:>6.1} ns/timer   cancelled {:>6}   retained {:>6}",
                r.total_timers,
                r.ms(),
                r.ns_per_timer(),
                r.cancelled,
                r.retained,
            )?;
        }
        Ok(())
    }
}

/// Measures erasure sweep time over durable timers for each count in `tiers`.
pub fn bench_erasure(tiers: &[usize]) -> ErasureReport {
    let rule = PartitionRule::prefix(b':', 1).expect("prefix rule");
    let mut rows = Vec::with_capacity(tiers.len());
    for &total in tiers {
        let total = total.max(2);
        let victim_count = total / 2;
        let survivor_count = total - victim_count;
        let cfg = EngineConfig {
            partition: 0,
            partition_rule: rule,
            max_timers: total + 4_096,
            ..EngineConfig::default()
        };
        let mut engine: Engine<TimerBenchApp, u64, ()> = Engine::open(
            Arc::new(TimerBenchApp),
            (),
            Box::new(MemLog::new()),
            None,
            cfg,
        )
        .expect("open erasure bench engine");
        engine.set_time(Timestamp(1_000));

        // Populate timers in batches of 500 per command for fast setup.
        let mut next_tok = 1u64;
        let mut next_id = 1u64;
        for &(key, count) in &[
            (&b"t0:item"[..], victim_count),
            (&b"t1:item"[..], survivor_count),
        ] {
            let caller = Caller::key(key);
            let mut left = count;
            while left > 0 {
                let chunk = left.min(500) as u32;
                engine.command(
                    next_tok,
                    &caller,
                    None,
                    TimerBenchCmd::AddBatch {
                        first_id: next_id,
                        count: chunk,
                        due: Timestamp(10_000_000_000),
                    },
                );
                next_tok += 1;
                next_id += u64::from(chunk);
                left -= chunk as usize;
            }
            let _ = settle_engine(&mut engine);
        }
        assert_eq!(engine.stats().timers, total);

        let erase_caller = Caller::key(b"t0:erase");
        let start = Instant::now();
        engine.command(
            next_tok,
            &erase_caller,
            None,
            TimerBenchCmd::Erase { pk: b"t0".to_vec() },
        );
        let _ = settle_engine(&mut engine);
        let elapsed = start.elapsed();

        let retained = engine.stats().timers;
        assert_eq!(retained, survivor_count);
        rows.push(ErasureRow {
            total_timers: total,
            cancelled: total - retained,
            retained,
            elapsed,
        });
    }
    ErasureReport { rows }
}

// ---------------------------------------------------------------------------
// 6. Subscribe admission check latency (admit & refuse paths)
// ---------------------------------------------------------------------------

/// Single row of the subscribe admission benchmark.
#[derive(Clone, Debug)]
pub struct AdmitRow {
    /// Path label (`admit` or `refuse`).
    pub label: &'static str,
    /// Admission checks completed.
    pub ops: u64,
    /// Elapsed wall-clock duration.
    pub elapsed: Duration,
    /// Latency histogram in nanoseconds.
    pub latency: Histogram,
}

impl AdmitRow {
    /// Checks per second.
    pub fn ops_per_sec(&self) -> f64 {
        self.ops as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }

    /// Mean nanoseconds per check.
    pub fn ns_per_op(&self) -> f64 {
        self.elapsed.as_nanos() as f64 / self.ops.max(1) as f64
    }
}

/// Report of subscribe admission check latency on admitted and refused paths.
#[derive(Clone, Debug)]
pub struct AdmitReport {
    /// Rows for `admit` and `refuse`.
    pub rows: Vec<AdmitRow>,
}

impl fmt::Display for AdmitReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "\n[6] subscribe admission check latency (App::admit):")?;
        for r in &self.rows {
            writeln!(
                f,
                "  {:<10} {:>10.0} ops/s  {:>7.1} ns/op  p50 {:>5.2} µs  p99 {:>5.2} µs  max {:>6.2} µs",
                r.label,
                r.ops_per_sec(),
                r.ns_per_op(),
                us(r.latency.quantile(0.5)),
                us(r.latency.quantile(0.99)),
                us(r.latency.max()),
            )?;
        }
        Ok(())
    }
}

/// Measures subscribe admission check latency on admitted and refused paths.
pub fn bench_admit(duration: Duration) -> AdmitReport {
    let rule = PartitionRule::prefix(b':', 1).expect("prefix rule");
    let cfg = EngineConfig {
        partition: 0,
        partition_rule: rule,
        ..EngineConfig::default()
    };
    let mut engine: Engine<AdmitBenchApp, u64, ()> = Engine::open(
        Arc::new(AdmitBenchApp { rule }),
        (),
        Box::new(MemLog::new()),
        None,
        cfg,
    )
    .expect("open admit bench engine");
    engine.set_time(Timestamp(1_000));

    // Seed 64 authorized members on scope `t0`.
    let acl_caller = Caller::key(b"t0:acl");
    for i in 0..64u64 {
        engine.command(
            1 + i,
            &acl_caller,
            None,
            (b"t0".to_vec(), format!("member-{i}").into_bytes()),
        );
    }
    let _ = settle_engine(&mut engine);

    let mut rows = Vec::with_capacity(2);
    let mut next_tok = 1_000u64;

    // Path 1: Admitted subscribe (+ unsubscribe cleanup outside the measured span).
    {
        for _ in 0..256u64 {
            let tok = next_tok;
            next_tok += 1;
            engine.subscribe_as(tok, b"member-7", b"t0:events", None);
            engine.tick();
            let out = engine.next_outcome().expect("admit warmup outcome");
            assert!(matches!(out.1, Outcome::Subscribed { .. }));
            engine.unsubscribe(tok, b"t0:events");
            let _ = settle_engine(&mut engine);
        }

        let mut hist = Histogram::new();
        let start = Instant::now();
        let mut ops = 0u64;
        let mut measured_ns = 0u128;
        while start.elapsed() < duration || ops < 256 {
            let tok = next_tok;
            next_tok += 1;
            let t0 = Instant::now();
            engine.subscribe_as(tok, b"member-7", b"t0:events", None);
            engine.tick();
            let out = engine.next_outcome().expect("admit outcome");
            let dt = t0.elapsed().as_nanos();
            assert!(matches!(out.1, Outcome::Subscribed { .. }));
            hist.record(dt.min(u64::MAX as u128) as u64);
            measured_ns += dt;
            ops += 1;
            engine.unsubscribe(tok, b"t0:events");
            let _ = settle_engine(&mut engine);
        }
        rows.push(AdmitRow {
            label: "admit",
            ops,
            elapsed: Duration::from_nanos(measured_ns.min(u64::MAX as u128) as u64),
            latency: hist,
        });
    }

    // Path 2: Refused subscribe (`Admit::Refuse(Forbidden)`), timed symmetrically.
    {
        for _ in 0..256u64 {
            let tok = next_tok;
            next_tok += 1;
            engine.subscribe_as(tok, b"mallory", b"t0:events", None);
            engine.tick();
            let out = engine.next_outcome().expect("refuse warmup outcome");
            assert!(matches!(out.1, Outcome::Refused(r) if r.code == RefusalCode::Forbidden));
        }

        let mut hist = Histogram::new();
        let start = Instant::now();
        let mut ops = 0u64;
        let mut measured_ns = 0u128;
        while start.elapsed() < duration || ops < 256 {
            let tok = next_tok;
            next_tok += 1;
            let t0 = Instant::now();
            engine.subscribe_as(tok, b"mallory", b"t0:events", None);
            engine.tick();
            let out = engine.next_outcome().expect("refuse outcome");
            let dt = t0.elapsed().as_nanos();
            assert!(matches!(out.1, Outcome::Refused(r) if r.code == RefusalCode::Forbidden));
            hist.record(dt.min(u64::MAX as u128) as u64);
            measured_ns += dt;
            ops += 1;
        }
        rows.push(AdmitRow {
            label: "refuse",
            ops,
            elapsed: Duration::from_nanos(measured_ns.min(u64::MAX as u128) as u64),
            latency: hist,
        });
    }

    AdmitReport { rows }
}

// ---------------------------------------------------------------------------
// 7. Fan-out benchmark: 1, 100, 1,000, and 10,000 subscribers
// ---------------------------------------------------------------------------

/// Single subscriber-count tier of the topic fan-out benchmark.
#[derive(Clone, Debug)]
pub struct SubscriberRow {
    /// Active subscriber count on the topic.
    pub subscribers: usize,
    /// Loopback TCP connections multiplexing those subscriptions.
    pub connections: usize,
    /// Partition-thread nanoseconds per published item (standalone Engine).
    pub partition_ns_per_item: f64,
    /// Partition-thread nanoseconds per subscriber per published item.
    pub partition_ns_per_sub: f64,
    /// End-to-end commit-to-socket delivery latency histogram in nanoseconds.
    pub socket_latency: Histogram,
}

/// Fan-out benchmark report across subscriber counts.
#[derive(Clone, Debug)]
pub struct SubscriberReport {
    /// One row per subscriber tier.
    pub rows: Vec<SubscriberRow>,
}

impl fmt::Display for SubscriberReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "\n[7] topic fan-out (partition-thread cost + commit-to-socket latency):"
        )?;
        for r in &self.rows {
            writeln!(
                f,
                "  {:>6} subs ({:>2} conns)  part {:>8.1} µs/item ({:>5.1} ns/sub)  socket p50 {:>7.1} µs  p95 {:>7.1} µs  p99 {:>7.1} µs  max {:>7.1} µs",
                r.subscribers,
                r.connections,
                r.partition_ns_per_item / 1_000.0,
                r.partition_ns_per_sub,
                us(r.socket_latency.quantile(0.5)),
                us(r.socket_latency.quantile(0.95)),
                us(r.socket_latency.quantile(0.99)),
                us(r.socket_latency.max()),
            )?;
        }
        Ok(())
    }
}

fn measure_partition_fanout(subscribers: usize, items: usize) -> (f64, f64) {
    let rule = PartitionRule::prefix(b':', 1).expect("prefix rule");
    let cfg = EngineConfig {
        partition: 0,
        partition_rule: rule,
        max_subscriptions: (subscribers * 2).max(1_024),
        max_subscriptions_per_key: (subscribers * 2).max(1_024),
        max_pushes: (subscribers * 4).max(65_536),
        ..EngineConfig::default()
    };
    let mut engine: Engine<FanoutBenchApp, u64, ()> = Engine::open(
        Arc::new(FanoutBenchApp),
        (),
        Box::new(DiscardLog::new()),
        None,
        cfg,
    )
    .expect("open fanout engine");
    engine.set_time(Timestamp(1_000));

    for i in 0..subscribers {
        engine.subscribe_as(1 + i as u64, b"sub", b"t0:feed", None);
    }
    let _ = settle_engine(&mut engine);
    assert_eq!(engine.stats().subscriptions, subscribers);

    let caller = Caller::key(b"t0:pub");
    let base_tok = 1_000_000u64;
    // Warm-up.
    for w in 0..3u64 {
        engine.command(base_tok + w, &caller, None, w);
        let _ = settle_engine(&mut engine);
    }

    let measured_items = items.max(4) as u64;
    let start = Instant::now();
    for i in 0..measured_items {
        engine.command(base_tok + 100 + i, &caller, None, i);
        let count = settle_engine(&mut engine);
        assert_eq!(count, subscribers + 1);
    }
    let elapsed_ns = start.elapsed().as_nanos() as f64;
    let ns_per_item = elapsed_ns / measured_items as f64;
    let ns_per_sub = ns_per_item / subscribers.max(1) as f64;
    (ns_per_item, ns_per_sub)
}

/// Shared panic-safe synchronization state for [`measure_socket_fanout`].
struct FanoutSyncState {
    ready: usize,
    seen: usize,
    completed: usize,
    failed: bool,
}

/// Drop guard that marks [`FanoutSyncState::failed`] and wakes all waiters if a
/// fan-out worker exits early or unwinds on panic, preventing deadlocks.
struct WorkerFailureGuard {
    sync: Arc<(Mutex<FanoutSyncState>, Condvar)>,
    disarmed: bool,
}

impl Drop for WorkerFailureGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let (lock, cv) = &*self.sync;
            let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
            state.failed = true;
            cv.notify_all();
        }
    }
}

fn wait_until_or_fail(
    sync: &(Mutex<FanoutSyncState>, Condvar),
    timeout: Duration,
    pred: impl Fn(&FanoutSyncState) -> bool,
) -> Result<(), &'static str> {
    let (lock, cv) = sync;
    let deadline = Instant::now() + timeout;
    let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
    while !pred(&state) {
        if state.failed {
            return Err("fanout worker failed or panicked");
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            state.failed = true;
            cv.notify_all();
            return Err("fanout timed out waiting for workers");
        };
        let (next, wait_res) = cv
            .wait_timeout(state, remaining)
            .unwrap_or_else(|e| e.into_inner());
        state = next;
        if wait_res.timed_out() && !pred(&state) {
            state.failed = true;
            cv.notify_all();
            return Err("fanout timed out waiting for workers");
        }
    }
    if state.failed {
        return Err("fanout worker failed or panicked");
    }
    Ok(())
}

fn measure_socket_fanout(subscribers: usize, measured_items: usize) -> (usize, Histogram) {
    const FANOUT_WAIT_TIMEOUT: Duration = Duration::from_secs(20);

    let rule = PartitionRule::prefix(b':', 1).expect("prefix rule");
    let conns = subscribers.clamp(1, 32);
    let max_per_conn = subscribers.div_ceil(conns);
    let total_items = FANOUT_WARMUP_ITEMS + measured_items.max(1);

    let rt = Runtime::builder(FanoutBenchApp)
        .partitions(1)
        .partition_rule(rule)
        .configure(|cfg| {
            cfg.engine.max_subscriptions = (subscribers * 2).max(16_384);
            cfg.engine.max_subscriptions_per_key = (subscribers * 2).max(16_384);
            cfg.engine.max_pushes = (subscribers * 4).max(65_536);
            cfg.edge_queue = (subscribers * 4).max(65_536);
        })
        .memory()
        .start()
        .expect("start fanout runtime");
    let handle = rt.handle();

    let server = Server::builder(&rt)
        .listen(Protocol::Native, "127.0.0.1:0".parse().expect("loopback"))
        .configure(|c| {
            c.edges = 1;
            c.max_connections = (conns + 16).max(64);
            c.limits.max_subscriptions = (max_per_conn + 64).max(1_024);
            c.wire.max_subscriptions = c.limits.max_subscriptions;
        })
        .start()
        .expect("start fanout server");
    let addr = server.addr(Protocol::Native).expect("native listener addr");

    let sync = Arc::new((
        Mutex::new(FanoutSyncState {
            ready: 0,
            seen: 0,
            completed: 0,
            failed: false,
        }),
        Condvar::new(),
    ));

    let mut handles = Vec::with_capacity(conns);
    let base_per_conn = subscribers / conns;
    let remainder = subscribers % conns;

    for c in 0..conns {
        let my_subs = base_per_conn + usize::from(c < remainder);
        let worker_sync = Arc::clone(&sync);
        handles.push(thread::spawn(move || -> Result<Histogram, String> {
            let mut guard = WorkerFailureGuard {
                sync: Arc::clone(&worker_sync),
                disarmed: false,
            };
            let mut client =
                Client::connect(addr).map_err(|e| format!("connect fanout client: {e}"))?;
            client.set_max_queued(my_subs * 4 + 1_024);
            client.set_max_queued_bytes(16 << 20);
            client
                .set_read_timeout(Some(Duration::from_secs(15)))
                .map_err(|e| format!("set read timeout: {e}"))?;
            for _ in 0..my_subs {
                let (_req, reply) = client
                    .subscribe("t0:feed")
                    .map_err(|e| format!("subscribe t0:feed: {e}"))?;
                if !matches!(reply, Reply::Subscribed { .. }) {
                    return Err(format!("expected Subscribed, got {reply:?}"));
                }
            }

            {
                let (lock, cv) = &*worker_sync;
                let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                state.ready += 1;
                cv.notify_all();
            }
            wait_until_or_fail(&worker_sync, FANOUT_WAIT_TIMEOUT, |s| s.ready == conns)
                .map_err(str::to_owned)?;

            let mut hist = Histogram::new();
            let expected = my_subs * total_items;
            for _ in 0..expected {
                let out = client
                    .recv()
                    .map_err(|e| format!("recv fanout push: {e}"))?;
                let Reply::Push { body, .. } = out.reply else {
                    return Err(format!("unexpected reply during fanout: {:?}", out.reply));
                };
                if body.len() != 16 {
                    return Err(format!("expected 16-byte push body, got {}", body.len()));
                }
                let sent_ns = u64::from_le_bytes(body[0..8].try_into().unwrap());
                let seq = u64::from_le_bytes(body[8..16].try_into().unwrap()) as usize;
                if seq >= FANOUT_WARMUP_ITEMS {
                    hist.record(monotonic_ns().saturating_sub(sent_ns));
                }
                let (lock, cv) = &*worker_sync;
                let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                if state.failed {
                    return Err("fanout aborted by peer or coordinator".to_owned());
                }
                state.seen += 1;
                if state.seen == subscribers {
                    state.seen = 0;
                    state.completed += 1;
                    cv.notify_all();
                }
            }

            guard.disarmed = true;
            Ok(hist)
        }));
    }

    let mut run_error: Option<String> = None;

    if let Err(err) = wait_until_or_fail(&sync, FANOUT_WAIT_TIMEOUT, |s| s.ready == conns) {
        run_error = Some(err.to_owned());
    } else {
        for seq in 0..total_items {
            let out = handle.command("t0:pub", seq as u64).wait();
            if !matches!(out, Outcome::Accepted { .. }) {
                let (lock, cv) = &*sync;
                let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
                state.failed = true;
                cv.notify_all();
                run_error = Some(format!("publish command refused or rejected: {out:?}"));
                break;
            }
            if let Err(err) = wait_until_or_fail(&sync, FANOUT_WAIT_TIMEOUT, |s| s.completed > seq)
            {
                run_error = Some(err.to_owned());
                break;
            }
        }
    }

    // Always shut down the server before joining workers on error so blocked
    // socket reads unblock immediately, then shut down runtime cleanly.
    if let Some(err) = run_error {
        let (lock, cv) = &*sync;
        let mut state = lock.lock().unwrap_or_else(|e| e.into_inner());
        state.failed = true;
        cv.notify_all();
        drop(state);
        server.shutdown();
        let mut worker_errors = Vec::new();
        for h in handles {
            match h.join() {
                Ok(Ok(_)) => {}
                Ok(Err(e)) => worker_errors.push(e),
                Err(_) => worker_errors.push("worker panicked".to_owned()),
            }
        }
        rt.shutdown();
        panic!(
            "socket fanout failed ({subscribers} subscribers): {err}; worker errors: {worker_errors:?}"
        );
    }

    let mut merged = Histogram::new();
    let mut worker_errors = Vec::new();
    for h in handles {
        match h.join() {
            Ok(Ok(sub_hist)) => merged.merge(&sub_hist),
            Ok(Err(e)) => worker_errors.push(e),
            Err(_) => worker_errors.push("worker panicked".to_owned()),
        }
    }

    server.shutdown();
    rt.shutdown();
    assert!(
        worker_errors.is_empty(),
        "fanout reader workers failed: {worker_errors:?}"
    );
    (conns, merged)
}

/// Runs the topic fan-out benchmark across `tiers` subscriber counts.
pub fn bench_subscribers(tiers: &[usize], measured_items: usize) -> SubscriberReport {
    let mut rows = Vec::with_capacity(tiers.len());
    for &subscribers in tiers {
        let subscribers = subscribers.max(1);
        let (part_ns_item, part_ns_sub) = measure_partition_fanout(subscribers, measured_items);
        let (connections, socket_latency) = measure_socket_fanout(subscribers, measured_items);
        assert_eq!(
            socket_latency.count(),
            (subscribers * measured_items.max(1)) as u64
        );
        rows.push(SubscriberRow {
            subscribers,
            connections,
            partition_ns_per_item: part_ns_item,
            partition_ns_per_sub: part_ns_sub,
            socket_latency,
        });
    }
    SubscriberReport { rows }
}

// ---------------------------------------------------------------------------
// Case 8: Runtime commit p99 with no, active, and stalled WalObserver
// ---------------------------------------------------------------------------

/// One row of [`ObserverReport`].
pub struct ObserverRow {
    /// Mode label (`none`, `active`, or `stalled`).
    pub mode: &'static str,
    /// Total committed commands during the measured window.
    pub ops: u64,
    /// Total events dropped due to a full observer ring.
    pub dropped: u64,
    /// Measured wall-clock duration.
    pub elapsed: Duration,
    /// End-to-end `Runtime` command commit latency histogram (nanoseconds).
    pub latency: Histogram,
}

impl ObserverRow {
    /// Committed commands per second.
    pub fn ops_per_sec(&self) -> f64 {
        self.ops as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }
}

/// Summary report for `zr-bench scoped --case observer`.
pub struct ObserverReport {
    /// Measured modes (`none`, `active`, `stalled`).
    pub rows: Vec<ObserverRow>,
}

impl fmt::Display for ObserverReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "[8] observer: Runtime commit latency across WalObserver modes (1p & 4p)"
        )?;
        for r in &self.rows {
            writeln!(
                f,
                "  {:16} {:>9.0} cmd/s  p50 {:>7.2} us  p99 {:>7.2} us  max {:>8.2} us  ({} ops, {} dropped)",
                r.mode,
                r.ops_per_sec(),
                us(r.latency.quantile(0.5)),
                us(r.latency.quantile(0.99)),
                us(r.latency.max()),
                r.ops,
                r.dropped,
            )?;
        }
        Ok(())
    }
}

struct CountingDownstream(AtomicU64);

impl WalObserver for CountingDownstream {
    fn on_event(&self, event: ObserverEvent) {
        if matches!(event, ObserverEvent::Delta(_)) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn measure_observer_mode(
    storage_kind: &'static str,
    obs_mode: &'static str,
    partitions: u32,
    duration: Duration,
) -> ObserverRow {
    let label = match (storage_kind, obs_mode, partitions) {
        ("mem", "none", 1) => "mem-1p/none",
        ("mem", "active", 1) => "mem-1p/active",
        ("mem", "stalled", 1) => "mem-1p/stalled",
        ("disk", "none", 1) => "disk-1p/none",
        ("disk", "active", 1) => "disk-1p/active",
        ("disk", "stalled", 1) => "disk-1p/stalled",
        ("mem", "none", 4) => "mem-4p/none",
        ("mem", "active", 4) => "mem-4p/active",
        ("disk", "none", 4) => "disk-4p/none",
        ("disk", "active", 4) => "disk-4p/active",
        _ => panic!("unknown observer bench mode {storage_kind}/{obs_mode}/{partitions}p"),
    };
    let _temp =
        (storage_kind == "disk").then(|| TempDir::new(&format!("obs-{partitions}p-{obs_mode}")));
    let storage = if let Some(temp) = &_temp {
        let std_dir = StdDir::open(
            temp.path(),
            StdOptions {
                sync: SyncMode::Os,
                ..StdOptions::default()
            },
        )
        .expect("open observer bench dir");
        DirStorage::new(std_dir as Arc<dyn Dir>)
    } else {
        DirStorage::memory()
    };

    let (rt, stalled_tap, worker) = match obs_mode {
        "none" => {
            let rt = Runtime::builder(Ledger)
                .partitions(partitions)
                .storage(storage)
                .start()
                .expect("start observer=none runtime");
            (rt, None, None)
        }
        "active" => {
            let cap = 4_096 * partitions.max(1) as usize;
            let tap = Arc::new(BoundedObserverTap::new(cap));
            let rt = Runtime::builder(Ledger)
                .partitions(partitions)
                .observer(Arc::clone(&tap) as Arc<dyn WalObserver>)
                .storage(storage)
                .start()
                .expect("start observer=active runtime");
            let sink = Arc::new(CountingDownstream(AtomicU64::new(0)));
            let worker = rt
                .spawn_observer_worker(
                    "bench-obs-active",
                    tap,
                    sink,
                    ObserverConfig {
                        ring_capacity: cap,
                        catch_up_batch_size: 128,
                        poll_interval: Duration::from_micros(50),
                        ..ObserverConfig::default()
                    },
                )
                .expect("spawn active observer worker");
            (rt, None, Some(worker))
        }
        "stalled" => {
            let tap = Arc::new(BoundedObserverTap::new(16));
            let rt = Runtime::builder(Ledger)
                .partitions(partitions)
                .observer(Arc::clone(&tap) as Arc<dyn WalObserver>)
                .storage(storage)
                .start()
                .expect("start observer=stalled runtime");
            (rt, Some(tap), None)
        }
        other => panic!("unknown observer mode {other}"),
    };

    let handle = rt.handle();
    let keys: Vec<String> = (0..16usize).map(|i| format!("acct-{i:02}")).collect();

    // Warm up partition threads and filled/active tap state before timing.
    for i in 0..64usize {
        let out = handle
            .command(keys[i % keys.len()].as_bytes(), LedgerCommand::Deposit(1))
            .wait();
        assert!(matches!(out, Outcome::Accepted { .. }));
    }

    let (hist, ops, elapsed) = if partitions == 1 {
        let mut hist = Histogram::new();
        let mut ops = 0u64;
        let start = Instant::now();
        while start.elapsed() < duration || ops < 64 {
            let key = keys[(ops as usize) % keys.len()].as_bytes();
            let t0 = Instant::now();
            let out = handle.command(key, LedgerCommand::Deposit(1)).wait();
            let dt_ns = t0.elapsed().as_nanos() as u64;
            assert!(matches!(out, Outcome::Accepted { .. }));
            hist.record(dt_ns);
            ops += 1;
        }
        (hist, ops, start.elapsed())
    } else {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let start = Instant::now();
        let workers: Vec<_> = (0..partitions as usize)
            .map(|tid| {
                let h = handle.clone();
                let stop_flag = Arc::clone(&stop);
                let worker_keys: Vec<String> = keys.clone();
                std::thread::spawn(move || {
                    let mut local_hist = Histogram::new();
                    let mut local_ops = 0u64;
                    let mut idx = tid;
                    while !stop_flag.load(Ordering::Acquire) || local_ops < 16 {
                        let key = worker_keys[idx % worker_keys.len()].as_bytes();
                        idx += partitions as usize;
                        let t0 = Instant::now();
                        let out = h.command(key, LedgerCommand::Deposit(1)).wait();
                        let dt_ns = t0.elapsed().as_nanos() as u64;
                        assert!(matches!(out, Outcome::Accepted { .. }));
                        local_hist.record(dt_ns);
                        local_ops += 1;
                    }
                    (local_hist, local_ops)
                })
            })
            .collect();
        std::thread::sleep(duration);
        stop.store(true, Ordering::Release);
        let mut merged_hist = Histogram::new();
        let mut total_ops = 0u64;
        for jh in workers {
            let (h, c) = jh.join().expect("join observer bench worker");
            merged_hist.merge(&h);
            total_ops += c;
        }
        (merged_hist, total_ops, start.elapsed())
    };
    let dropped = stalled_tap.as_ref().map_or(0, |t| t.stats().dropped);

    if let Some(w) = worker {
        w.shutdown();
    }
    drop(handle);
    rt.shutdown();

    ObserverRow {
        mode: label,
        ops,
        dropped,
        elapsed,
        latency: hist,
    }
}

/// Measures single-node `Runtime` commit latency (`p50`/`p99`) with no observer,
/// an actively drained observer worker, and an unpolled stalled observer tap
/// across both in-memory WAL (`mem-*`) and OS-synced disk WAL (`disk-*`), for
/// 1-partition and 4-partition active-consumer configurations.
pub fn bench_observer(duration: Duration) -> ObserverReport {
    let per_mode = (duration / 10).max(Duration::from_millis(15));
    let rows = vec![
        measure_observer_mode("mem", "none", 1, per_mode),
        measure_observer_mode("mem", "active", 1, per_mode),
        measure_observer_mode("mem", "stalled", 1, per_mode),
        measure_observer_mode("disk", "none", 1, per_mode),
        measure_observer_mode("disk", "active", 1, per_mode),
        measure_observer_mode("disk", "stalled", 1, per_mode),
        measure_observer_mode("mem", "none", 4, per_mode),
        measure_observer_mode("mem", "active", 4, per_mode),
        measure_observer_mode("disk", "none", 4, per_mode),
        measure_observer_mode("disk", "active", 4, per_mode),
    ];
    ObserverReport { rows }
}

// ---------------------------------------------------------------------------
// Case 9: Runtime DRR fairness under noisy flood + 50 quiet tenants
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct DrrBenchApp;

impl App for DrrBenchApp {
    type State = u64;
    type Command = u64;
    type Fact = u64;
    type Reply = u32;
    type Query = ();
    type Answer = u64;
    type Rejection = ();

    fn init(&self, _: PartitionId) -> u64 {
        0
    }

    fn decide(
        &self,
        _state: &u64,
        cmd: &u64,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<u64>,
    ) -> Result<u32, ()> {
        // ~18-22 us of deterministic payload validation work in release (~45-55k cmd/s
        // single-partition service ceiling) so a 100k cmd/s rate-limited flood (2x service
        // capacity) builds a real FIFO backlog without saturating the MPSC ring.
        let mut block = [0xA5u8; 4096];
        block[..8].copy_from_slice(&cmd.to_le_bytes());
        let mut acc = 0u32;
        for round in 0..20u8 {
            block[8] = round;
            acc ^= zr_base::crc32c(black_box(&block));
        }
        facts.push(u64::from(acc));
        Ok(acc)
    }

    fn apply(&self, state: &mut u64, fact: &u64, _ctx: &mut ApplyCtx<'_>) {
        *state = state.wrapping_add(*fact);
    }

    fn query(&self, state: &u64, (): &(), _ctx: &QueryCtx<'_>) -> u64 {
        *state
    }

    fn encode_fact(&self, fact: &u64, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&fact.to_le_bytes());
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let raw: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("bad drr fact"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(raw)))
    }

    fn encode_reply(&self, reply: &u32, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u32>, CodecError> {
        let raw: [u8; 4] = bytes
            .try_into()
            .map_err(|_| CodecError::new("bad drr reply"))?;
        Ok(DecodeOutcome::Value(u32::from_le_bytes(raw)))
    }
}

/// One row (`drr: off` or `drr: on`) of [`DrrReport`].
pub struct DrrRow {
    /// Mode label (`drr=off (fifo)` or `drr=on (q=2,cap=32)`).
    pub mode: &'static str,
    /// Measured wall-clock duration.
    pub elapsed: Duration,
    /// Accepted flood commands from the noisy tenant.
    pub noisy_accepted: u64,
    /// Flood commands refused with backpressure (`Overloaded`).
    pub noisy_refused: u64,
    /// Accepted commands across the 50 quiet tenants.
    pub quiet_accepted: u64,
    /// Refused commands across the 50 quiet tenants (expected `0`).
    pub quiet_refused: u64,
    /// Wall-clock latency histogram across all 50 quiet tenants.
    pub quiet_latency: Histogram,
    /// Worst per-tenant p99 across the 50 quiet tenants (nanoseconds).
    pub worst_tenant_p99_ns: u64,
}

impl DrrRow {
    /// Noisy flood accepted rate (`cmd/s`).
    pub fn noisy_accepted_per_sec(&self) -> f64 {
        self.noisy_accepted as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }

    /// Noisy flood attempted rate (`cmd/s`, accepted + shed).
    pub fn noisy_attempted_per_sec(&self) -> f64 {
        (self.noisy_accepted + self.noisy_refused) as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }
}

/// Summary report for `zr-bench scoped --case drr`.
pub struct DrrReport {
    /// Measured modes (`drr=off`, `drr=on`).
    pub rows: Vec<DrrRow>,
}

impl fmt::Display for DrrReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "[9] drr: Runtime 50-quiet-tenant latency under 1-tenant flood (1 partition)"
        )?;
        for r in &self.rows {
            writeln!(
                f,
                "  {:20} quiet p50 {:>7.2} us  p99 {:>8.2} us  worst-ns-p99 {:>8.2} us  max {:>8.2} us  (quiet {}/{} ok/refused; flood {:>7.0}/s attempt, {:>7.0}/s ok, {} shed)",
                r.mode,
                us(r.quiet_latency.quantile(0.5)),
                us(r.quiet_latency.quantile(0.99)),
                us(r.worst_tenant_p99_ns),
                us(r.quiet_latency.max()),
                r.quiet_accepted,
                r.quiet_refused,
                r.noisy_attempted_per_sec(),
                r.noisy_accepted_per_sec(),
                r.noisy_refused,
            )?;
        }
        Ok(())
    }
}

fn measure_drr_mode(enable_drr: bool, duration: Duration) -> DrrRow {
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicBool;

    const QUIET_TENANTS: usize = 50;
    const FLOOD_WORKERS: usize = 2;
    const FLOOD_DEPTH: usize = 1_024;

    let mut builder = Runtime::builder(DrrBenchApp).partitions(1).memory();
    let mode = if enable_drr {
        builder = builder.drr(DrrConfig {
            default_quantum: 2,
            max_namespaces: 128,
            per_namespace_cap: 32,
        });
        "drr=on (q=2,cap=32)"
    } else {
        "drr=off (fifo)"
    };
    let rt = builder.start().expect("start DRR bench runtime");
    let handle = rt.handle();

    let stop = Arc::new(AtomicBool::new(false));
    let mut flood_handles = Vec::with_capacity(FLOOD_WORKERS);
    for w in 0..FLOOD_WORKERS {
        let h = handle.clone();
        let stop_bg = Arc::clone(&stop);
        flood_handles.push(thread::spawn(move || -> (u64, u64) {
            let mut inflight = VecDeque::with_capacity(FLOOD_DEPTH);
            let mut seq = (w as u64) << 32;
            let mut accepted = 0u64;
            let mut refused = 0u64;
            // Rate-limit each of the 2 flooder workers to 50,000 cmd/s (20 us/cmd =>
            // 100,000 cmd/s combined flood rate on the partition).
            let interval = Duration::from_micros(20);
            let mut next_due = Instant::now();
            while !stop_bg.load(Ordering::Relaxed) {
                let now = Instant::now();
                while next_due <= now && inflight.len() < FLOOD_DEPTH {
                    seq += 1;
                    inflight.push_back(h.command_from(
                        Origin::new("noisy-acct", "flooder", "tenant-noisy"),
                        None,
                        seq,
                    ));
                    next_due += interval;
                }
                if inflight.len() >= FLOOD_DEPTH || Instant::now() < next_due {
                    if let Some(call) = inflight.pop_front() {
                        match call.wait() {
                            Outcome::Accepted { .. } => accepted += 1,
                            Outcome::Refused(_) | Outcome::Rejected { .. } => refused += 1,
                            _ => {}
                        }
                    } else {
                        std::thread::yield_now();
                    }
                }
            }
            while let Some(call) = inflight.pop_front() {
                match call.wait() {
                    Outcome::Accepted { .. } => accepted += 1,
                    Outcome::Refused(_) | Outcome::Rejected { .. } => refused += 1,
                    _ => {}
                }
            }
            (accepted, refused)
        }));
    }

    // Give flooder threads 25 ms to saturate the partition intake queue before sampling quiet tenants.
    thread::sleep(Duration::from_millis(25));

    let quiet_names: Vec<(String, String)> = (0..QUIET_TENANTS)
        .map(|i| (format!("quiet-acct-{i:02}"), format!("tenant-quiet-{i:02}")))
        .collect();
    let mut per_tenant_hists: Vec<Histogram> =
        (0..QUIET_TENANTS).map(|_| Histogram::new()).collect();
    let mut quiet_hist = Histogram::new();
    let mut quiet_accepted = 0u64;
    let mut quiet_refused = 0u64;

    let start = Instant::now();
    let mut step = 0usize;
    while start.elapsed() < duration || step < QUIET_TENANTS * 2 {
        let idx = step % QUIET_TENANTS;
        let (ref key, ref tenant) = quiet_names[idx];
        let t0 = Instant::now();
        let out = handle
            .command_from(
                Origin::new(key.as_str(), "quiet", tenant.as_str()),
                None,
                step as u64,
            )
            .wait();
        let dt_ns = t0.elapsed().as_nanos() as u64;
        match out {
            Outcome::Accepted { .. } => {
                quiet_accepted += 1;
                quiet_hist.record(dt_ns);
                per_tenant_hists[idx].record(dt_ns);
            }
            _ => {
                quiet_refused += 1;
            }
        }
        step += 1;
        thread::sleep(Duration::from_micros(250));
    }
    let elapsed = start.elapsed();

    stop.store(true, Ordering::Relaxed);
    let mut noisy_accepted = 0u64;
    let mut noisy_refused = 0u64;
    for fh in flood_handles {
        let (ok, shed) = fh.join().expect("join DRR flooder");
        noisy_accepted += ok;
        noisy_refused += shed;
    }
    drop(handle);
    rt.shutdown();

    let worst_tenant_p99_ns = per_tenant_hists
        .iter()
        .map(|h| h.quantile(0.99))
        .max()
        .unwrap_or(0);

    DrrRow {
        mode,
        elapsed,
        noisy_accepted,
        noisy_refused,
        quiet_accepted,
        quiet_refused,
        quiet_latency: quiet_hist,
        worst_tenant_p99_ns,
    }
}

/// Measures single-partition `Runtime` latency across 50 quiet tenants under a
/// noisy flood with `drr` disabled (FIFO) vs enabled (`DrrConfig`).
pub fn bench_drr(duration: Duration) -> DrrReport {
    let per_mode = (duration / 2).max(Duration::from_millis(30));
    let rows = vec![
        measure_drr_mode(false, per_mode),
        measure_drr_mode(true, per_mode),
    ];
    DrrReport { rows }
}

// ---------------------------------------------------------------------------
// Case 10: Runtime OLTP latency during a 50,000-timer simultaneous t_0 storm
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum StormBenchCmd {
    ProbeNow,
    ArmBatch {
        first_id: u64,
        count: u32,
        due: Timestamp,
    },
    TimerFired(u64),
    OltpWrite(u64),
}

#[derive(Clone, Debug)]
enum StormBenchFact {
    Noop,
    ArmedBatch {
        first_id: u64,
        count: u32,
        due: Timestamp,
    },
    TimerFired(u64),
    OltpWrite(u64),
}

struct StormBenchState {
    fire_counts: Vec<u8>,
    fired_total: u64,
    duplicate_fires: u64,
    oltp_total: u64,
}

#[derive(Clone)]
struct StormBenchApp {
    total_timers: usize,
}

impl App for StormBenchApp {
    type State = StormBenchState;
    type Command = StormBenchCmd;
    type Fact = StormBenchFact;
    type Reply = u64;
    type Query = ();
    type Answer = (u64, u64, u64);
    type Rejection = ();

    fn init(&self, _: PartitionId) -> StormBenchState {
        StormBenchState {
            fire_counts: vec![0u8; self.total_timers],
            fired_total: 0,
            duplicate_fires: 0,
            oltp_total: 0,
        }
    }

    fn decide(
        &self,
        _state: &StormBenchState,
        cmd: &StormBenchCmd,
        ctx: &DecideCtx<'_>,
        facts: &mut Vec<StormBenchFact>,
    ) -> Result<u64, ()> {
        match *cmd {
            StormBenchCmd::ProbeNow => {
                facts.push(StormBenchFact::Noop);
                Ok(ctx.now.0)
            }
            StormBenchCmd::ArmBatch {
                first_id,
                count,
                due,
            } => {
                facts.push(StormBenchFact::ArmedBatch {
                    first_id,
                    count,
                    due,
                });
                Ok(u64::from(count))
            }
            StormBenchCmd::TimerFired(id) => {
                facts.push(StormBenchFact::TimerFired(id));
                Ok(id)
            }
            StormBenchCmd::OltpWrite(seq) => {
                facts.push(StormBenchFact::OltpWrite(seq));
                Ok(seq)
            }
        }
    }

    fn apply(&self, state: &mut StormBenchState, fact: &StormBenchFact, ctx: &mut ApplyCtx<'_>) {
        match *fact {
            StormBenchFact::Noop => {}
            StormBenchFact::ArmedBatch {
                first_id,
                count,
                due,
            } => {
                for off in 0..u64::from(count) {
                    let id = first_id + off;
                    ctx.timers
                        .set(Timer::new(id, due, ctx.key.to_vec(), Vec::new()));
                }
            }
            StormBenchFact::TimerFired(id) => {
                if let Some(slot) = state.fire_counts.get_mut(id as usize) {
                    *slot = slot.saturating_add(1);
                    if *slot > 1 {
                        state.duplicate_fires += 1;
                    }
                }
                state.fired_total += 1;
            }
            StormBenchFact::OltpWrite(_) => {
                state.oltp_total += 1;
            }
        }
    }

    fn on_timer(&self, _state: &StormBenchState, timer: &Timer) -> Option<StormBenchCmd> {
        Some(StormBenchCmd::TimerFired(timer.id))
    }

    fn query(&self, state: &StormBenchState, (): &(), _ctx: &QueryCtx<'_>) -> (u64, u64, u64) {
        (state.fired_total, state.duplicate_fires, state.oltp_total)
    }

    fn encode_fact(&self, fact: &StormBenchFact, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match *fact {
            StormBenchFact::Noop => out.push(0),
            StormBenchFact::ArmedBatch {
                first_id,
                count,
                due,
            } => {
                out.push(1);
                out.extend_from_slice(&first_id.to_le_bytes());
                out.extend_from_slice(&count.to_le_bytes());
                out.extend_from_slice(&due.0.to_le_bytes());
            }
            StormBenchFact::TimerFired(id) => {
                out.push(2);
                out.extend_from_slice(&id.to_le_bytes());
            }
            StormBenchFact::OltpWrite(seq) => {
                out.push(3);
                out.extend_from_slice(&seq.to_le_bytes());
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<StormBenchFact>, CodecError> {
        let (&tag, rest) = bytes
            .split_first()
            .ok_or_else(|| CodecError::new("empty storm fact"))?;
        match tag {
            0 => Ok(DecodeOutcome::Value(StormBenchFact::Noop)),
            1 if rest.len() == 20 => {
                let first_id = u64::from_le_bytes(rest[0..8].try_into().unwrap());
                let count = u32::from_le_bytes(rest[8..12].try_into().unwrap());
                let due = Timestamp(u64::from_le_bytes(rest[12..20].try_into().unwrap()));
                Ok(DecodeOutcome::Value(StormBenchFact::ArmedBatch {
                    first_id,
                    count,
                    due,
                }))
            }
            2 if rest.len() == 8 => Ok(DecodeOutcome::Value(StormBenchFact::TimerFired(
                u64::from_le_bytes(rest.try_into().unwrap()),
            ))),
            3 if rest.len() == 8 => Ok(DecodeOutcome::Value(StormBenchFact::OltpWrite(
                u64::from_le_bytes(rest.try_into().unwrap()),
            ))),
            _ => Err(CodecError::new("bad storm fact")),
        }
    }

    fn encode_reply(&self, reply: &u64, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<u64>, CodecError> {
        let raw: [u8; 8] = bytes
            .try_into()
            .map_err(|_| CodecError::new("bad storm reply"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(raw)))
    }
}

/// Summary report for `zr-bench scoped --case timer-storm`.
pub struct TimerStormReport {
    /// Total simultaneous timers armed at identical `t_0`.
    pub total_timers: usize,
    /// Total timers fired across budgeted 200 µs partition ticks.
    pub fired_timers: u64,
    /// Number of duplicate timer firings observed (must be `0`).
    pub duplicate_fires: u64,
    /// Wall-clock duration from `t_0` until all `total_timers` fired.
    pub storm_elapsed: Duration,
    /// Live OLTP commands committed on the same partition during the storm.
    pub oltp_ops: u64,
    /// Wall-clock latency histogram of live OLTP commands during the storm.
    pub oltp_latency: Histogram,
}

impl TimerStormReport {
    /// Fired timers per second during the storm drain window.
    pub fn timers_per_sec(&self) -> f64 {
        self.fired_timers as f64 / self.storm_elapsed.as_secs_f64().max(1e-9)
    }
}

impl fmt::Display for TimerStormReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "[10] timer-storm: Runtime live OLTP latency during {} simultaneous t_0 timers (200 us/tick budget)",
            self.total_timers
        )?;
        writeln!(
            f,
            "  storm {:>7.2} ms ({:>8.0} timers/s, {}/{} fired, {} dup)  oltp p50 {:>6.2} us  p99 {:>7.2} us  max {:>8.2} us  ({} oltp ops)",
            self.storm_elapsed.as_secs_f64() * 1_000.0,
            self.timers_per_sec(),
            self.fired_timers,
            self.total_timers,
            self.duplicate_fires,
            us(self.oltp_latency.quantile(0.5)),
            us(self.oltp_latency.quantile(0.99)),
            us(self.oltp_latency.max()),
            self.oltp_ops,
        )
    }
}

/// Arms `total_timers` durable timers all due at identical `t_0` on a single
/// `Runtime` partition (200 µs/tick monotonic timer budget) and measures real
/// wall-clock live OLTP command latency (`p50`/`p99`/`max`) while all timers fire.
pub fn bench_timer_storm(total_timers: usize) -> TimerStormReport {
    let total_timers = total_timers.max(64);
    let rt = Runtime::builder(StormBenchApp { total_timers })
        .partitions(1)
        .memory()
        .configure(|c| {
            c.engine.max_timers = total_timers + 4_096;
        })
        .start()
        .expect("start timer-storm runtime");
    let handle = rt.handle();

    let now_wall_ns = match handle.command("storm-key", StormBenchCmd::ProbeNow).wait() {
        Outcome::Accepted { reply, .. } => reply,
        other => panic!("unexpected ProbeNow outcome: {other:?}"),
    };
    // Set t_0 120 ms ahead so all batches finish arming before t_0 arrives.
    let lead = Duration::from_millis(120);
    let arm_started = Instant::now();
    let t0 = Timestamp(now_wall_ns.saturating_add(lead.as_nanos() as u64));

    let mut armed = 0usize;
    while armed < total_timers {
        let batch = (total_timers - armed).min(500);
        let out = handle
            .command(
                "storm-key",
                StormBenchCmd::ArmBatch {
                    first_id: armed as u64,
                    count: batch as u32,
                    due: t0,
                },
            )
            .wait();
        assert!(matches!(out, Outcome::Accepted { .. }));
        armed += batch;
    }

    if let Some(rem) = lead.checked_sub(arm_started.elapsed()) {
        thread::sleep(rem);
    }

    let storm_start = Instant::now();
    let mut oltp_hist = Histogram::new();
    let mut oltp_ops = 0u64;
    let mut fired_timers;
    let mut duplicate_fires;

    loop {
        for _ in 0..8 {
            oltp_ops += 1;
            let t_cmd = Instant::now();
            let out = handle
                .command("oltp-live", StormBenchCmd::OltpWrite(oltp_ops))
                .wait();
            let dt_ns = t_cmd.elapsed().as_nanos() as u64;
            assert!(matches!(out, Outcome::Accepted { .. }));
            oltp_hist.record(dt_ns);
        }
        match handle.query("storm-key", ()).wait() {
            Outcome::Answer {
                answer: (fired, dups, _),
                ..
            } => {
                fired_timers = fired;
                duplicate_fires = dups;
                if fired_timers as usize >= total_timers {
                    break;
                }
            }
            other => panic!("unexpected storm query outcome: {other:?}"),
        }
        assert!(
            storm_start.elapsed() < Duration::from_secs(30),
            "timed out draining {} timers (fired={fired_timers})",
            total_timers
        );
    }
    let storm_elapsed = storm_start.elapsed();
    assert_eq!(fired_timers as usize, total_timers);
    assert_eq!(duplicate_fires, 0);

    drop(handle);
    rt.shutdown();

    TimerStormReport {
        total_timers,
        fired_timers,
        duplicate_fires,
        storm_elapsed,
        oltp_ops,
        oltp_latency: oltp_hist,
    }
}

// ---------------------------------------------------------------------------
// [11] Multi-scope sealing (PRK cache, zero-alloc seal_record_into, withholding)
// ---------------------------------------------------------------------------

/// One row of [`SealBenchReport`].
#[derive(Clone, Debug)]
pub struct SealBenchRow {
    /// Human-readable label describing the operation and payload size.
    pub label: &'static str,
    /// Total operations executed.
    pub ops: u64,
    /// Elapsed wall-clock duration.
    pub elapsed: Duration,
    /// Average heap allocations per op when a global [`Counting`] allocator is attached.
    pub allocs_per_op: Option<f64>,
}

impl SealBenchRow {
    /// Throughput in operations per second.
    pub fn ops_per_sec(&self) -> f64 {
        self.ops as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }

    /// Mean latency per operation in nanoseconds.
    pub fn ns_per_op(&self) -> f64 {
        self.elapsed.as_nanos() as f64 / self.ops.max(1) as f64
    }
}

/// Summary report for `zr-bench scoped --case seal`.
#[derive(Clone, Debug)]
pub struct SealBenchReport {
    /// Per-operation `seal_record_into` and `open_record` rows.
    pub rows: Vec<SealBenchRow>,
    /// Healthy-scope `ops/s` across 9 scopes with all 10 scopes active.
    pub baseline_healthy_ops_s: f64,
    /// Healthy-scope `ops/s` across 9 scopes with scope 10 withheld.
    pub withheld_healthy_ops_s: f64,
}

impl SealBenchReport {
    /// Ratio of healthy-scope throughput with 1 withheld scope to the 10-scope baseline.
    pub fn withheld_ratio(&self) -> f64 {
        self.withheld_healthy_ops_s / self.baseline_healthy_ops_s.max(1e-9)
    }
}

impl fmt::Display for SealBenchReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "[11] seal: MultiScopeKeyRing seal_record_into / open_record and 10-scope withholding ratio"
        )?;
        for row in &self.rows {
            let alloc_str = match row.allocs_per_op {
                Some(a) => format!("{a:.2} allocs/op"),
                None => "n/a".to_owned(),
            };
            writeln!(
                f,
                "  {:<30} {:>8.1} ns/op  {:>10.0} ops/s  {}",
                row.label,
                row.ns_per_op(),
                row.ops_per_sec(),
                alloc_str
            )?;
        }
        writeln!(
            f,
            "  10-scope healthy ratio: baseline {:>10.0} ops/s  withheld {:>10.0} ops/s  ratio {:.3}x",
            self.baseline_healthy_ops_s,
            self.withheld_healthy_ops_s,
            self.withheld_ratio()
        )
    }
}

/// Benchmarks `MultiScopeKeyRing::seal_record_into` (64B and 256B payloads,
/// `NoSaltResolver` and `InMemorySaltStore`, reporting `allocs/op`),
/// `open_record`, and the 10-scope withheld-vs-baseline `ops/s` ratio.
pub fn bench_seal(duration: Duration, alloc: Option<&'static Counting>) -> SealBenchReport {
    let ns = NamespaceId::new(1);
    let sc = KeyScopeId::new(100);
    let mut ring = MultiScopeKeyRing::new();
    ring.insert_aes256_key(ns, sc, 1, &[0x42; MULTI_SCOPE_KEY_LEN])
        .unwrap();

    let mut salts = InMemorySaltStore::new();
    salts.insert(ns, sc, 7, [0x77; 32]);
    let aad = b"partition:0/key:00001";

    let slice_dur = (duration / 4).max(Duration::from_millis(20));
    let mut rows = Vec::with_capacity(8);
    let mut out = Vec::with_capacity(1024);

    for (size, plain) in [(64usize, vec![0xAB; 64]), (256usize, vec![0xCD; 256])] {
        for use_salt in [false, true] {
            let label: &'static str = match (size, use_salt) {
                (64, false) => "seal_into 64B no-salt",
                (64, true) => "seal_into 64B mem-salt",
                (256, false) => "seal_into 256B no-salt",
                _ => "seal_into 256B mem-salt",
            };
            // Warm up buffer and key schedules.
            for _ in 0..64 {
                out.clear();
                if use_salt {
                    ring.seal_record_into(ns, sc, 7, aad, &plain, &salts, &mut out)
                        .unwrap();
                } else {
                    ring.seal_record_into(ns, sc, 7, aad, &plain, &NoSaltResolver, &mut out)
                        .unwrap();
                }
            }
            let started = Instant::now();
            let scope = AllocScope::start(alloc);
            let mut ops = 0u64;
            while ops < 128 || started.elapsed() < slice_dur {
                out.clear();
                if use_salt {
                    ring.seal_record_into(ns, sc, 7, aad, &plain, &salts, &mut out)
                        .unwrap();
                } else {
                    ring.seal_record_into(ns, sc, 7, aad, &plain, &NoSaltResolver, &mut out)
                        .unwrap();
                }
                black_box(out.as_slice());
                ops += 1;
            }
            let allocs = scope.finish();
            let elapsed = started.elapsed();
            rows.push(SealBenchRow {
                label,
                ops,
                elapsed,
                allocs_per_op: allocs.map(|n| n as f64 / ops.max(1) as f64),
            });

            let sealed_sample = out.clone();
            let open_label: &'static str = match (size, use_salt) {
                (64, false) => "open 64B no-salt",
                (64, true) => "open 64B mem-salt",
                (256, false) => "open 256B no-salt",
                _ => "open 256B mem-salt",
            };
            let o_started = Instant::now();
            let o_scope = AllocScope::start(alloc);
            let mut o_ops = 0u64;
            while o_ops < 128 || o_started.elapsed() < slice_dur {
                let pt = if use_salt {
                    ring.open_record(Some(7), aad, &sealed_sample, &salts)
                        .unwrap()
                } else {
                    ring.open_record(Some(7), aad, &sealed_sample, &NoSaltResolver)
                        .unwrap()
                };
                black_box(pt);
                o_ops += 1;
            }
            let o_allocs = o_scope.finish();
            rows.push(SealBenchRow {
                label: open_label,
                ops: o_ops,
                elapsed: o_started.elapsed(),
                allocs_per_op: o_allocs.map(|n| n as f64 / o_ops.max(1) as f64),
            });
        }
    }

    let measure_ten_scope = |withhold: bool| -> f64 {
        let mut r = MultiScopeKeyRing::new();
        let scopes: Vec<KeyScopeId> = (0..10u128).map(|i| KeyScopeId::new(200 + i)).collect();
        for (i, &s) in scopes.iter().enumerate() {
            r.insert_aes256_key(ns, s, 1, &[i as u8 + 1; MULTI_SCOPE_KEY_LEN])
                .unwrap();
        }
        if withhold {
            r.revoke_or_withhold(ns, scopes[9]);
        }
        let plain = [0x55u8; 64];
        let mut buf = Vec::with_capacity(512);
        let started = Instant::now();
        let mut healthy_ops = 0u64;
        let mut iter = 0u64;
        while healthy_ops < 256 || started.elapsed() < slice_dur {
            let idx = (iter % 10) as usize;
            buf.clear();
            match r.seal_record_into(
                ns,
                scopes[idx],
                iter,
                aad,
                &plain,
                &NoSaltResolver,
                &mut buf,
            ) {
                Ok(()) => {
                    if idx < 9 {
                        healthy_ops += 1;
                    }
                    black_box(buf.as_slice());
                }
                Err(SealOpenError::KeyWithheld { .. }) => {
                    assert_eq!(idx, 9);
                }
                Err(other) => panic!("unexpected seal error: {other}"),
            }
            iter += 1;
        }
        healthy_ops as f64 / started.elapsed().as_secs_f64().max(1e-9)
    };

    let baseline_healthy_ops_s = measure_ten_scope(false);
    let withheld_healthy_ops_s = measure_ten_scope(true);
    SealBenchReport {
        rows,
        baseline_healthy_ops_s,
        withheld_healthy_ops_s,
    }
}

// ---------------------------------------------------------------------------
// Case `hash`: hash64 vs siphash13 vs siphash24_128 (#354)
// ---------------------------------------------------------------------------

/// Measured cost of one keyed or unkeyed hash function at one key size.
#[derive(Clone, Debug)]
pub struct HashBenchRow {
    /// Function label (`hash64`, `siphash13`, `siphash24_128`).
    pub name: &'static str,
    /// Key length in bytes (`16`, `64`, `256`).
    pub key_bytes: usize,
    /// Total hash evaluations performed.
    pub ops: u64,
    /// Elapsed wall time.
    pub elapsed: Duration,
}

impl HashBenchRow {
    /// Nanoseconds per hash call.
    pub fn ns_per_op(&self) -> f64 {
        self.elapsed.as_secs_f64() * 1e9 / self.ops.max(1) as f64
    }

    /// Millions of hash calls per second.
    pub fn mops_per_sec(&self) -> f64 {
        self.ops as f64 / self.elapsed.as_secs_f64().max(1e-9) / 1e6
    }
}

/// Report for `zr-bench scoped --case hash`.
#[derive(Clone, Debug)]
pub struct HashBenchReport {
    /// Rows across `(hash64, siphash13, siphash24_128)` x `(16, 64, 256)`.
    pub rows: Vec<HashBenchRow>,
}

impl fmt::Display for HashBenchReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "hash micro-benchmark (FNV-1a vs SipHash-1-3 vs SipHash-2-4-128):"
        )?;
        writeln!(
            f,
            "  {:<15} {:>6} {:>10} {:>12} {:>10}",
            "hash", "bytes", "ns/key", "Mkeys/s", "ops"
        )?;
        for r in &self.rows {
            writeln!(
                f,
                "  {:<15} {:>6} {:>10.2} {:>12.2} {:>10}",
                r.name,
                r.key_bytes,
                r.ns_per_op(),
                r.mops_per_sec(),
                r.ops,
            )?;
        }
        Ok(())
    }
}

/// Benchmarks `zr_core::hash64`, `zr_core::siphash13`, and
/// `zr_core::siphash24_128` at 16, 64, and 256-byte keys.
pub fn bench_hash(duration: Duration) -> HashBenchReport {
    let seed = [0x3Au8; 16];
    let per_cell = (duration / 9).max(Duration::from_millis(5));
    let mut rows = Vec::with_capacity(9);
    for &key_bytes in &[16usize, 64, 256] {
        let mut key: Vec<u8> = (0..key_bytes)
            .map(|i| (i.wrapping_mul(37) ^ 0x55) as u8)
            .collect();
        for &name in &["hash64", "siphash13", "siphash24_128"] {
            // Warm up cache lines and branch predictors.
            let mut acc = 0u64;
            for i in 0..1_024u64 {
                key[0] = i as u8;
                acc ^= match name {
                    "hash64" => zr_core::hash64(black_box(&key)),
                    "siphash13" => zr_core::siphash13(black_box(&seed), black_box(&key)),
                    _ => zr_core::siphash24_128(black_box(&seed), black_box(&key)) as u64,
                };
            }
            black_box(acc);
            let mut ops = 0u64;
            let mut sink = 0u64;
            let start = Instant::now();
            while start.elapsed() < per_cell || ops < 1_024 {
                for _ in 0..1_024u32 {
                    key[0] = key[0].wrapping_add(1);
                    let k = black_box(key.as_slice());
                    sink ^= match name {
                        "hash64" => zr_core::hash64(k),
                        "siphash13" => zr_core::siphash13(black_box(&seed), k),
                        _ => zr_core::siphash24_128(black_box(&seed), k) as u64,
                    };
                    ops += 1;
                }
            }
            let elapsed = start.elapsed();
            black_box(sink);
            rows.push(HashBenchRow {
                name,
                key_bytes,
                ops,
                elapsed,
            });
        }
    }
    HashBenchReport { rows }
}

// ---------------------------------------------------------------------------
// Case `router`: App::route_key default vs exception hit/miss (#452)
// ---------------------------------------------------------------------------

struct DefaultRouteApp;
impl App for DefaultRouteApp {
    type State = u64;
    type Command = u64;
    type Fact = u64;
    type Reply = u64;
    type Query = ();
    type Answer = u64;
    type Rejection = ();
    fn init(&self, _: PartitionId) -> u64 {
        0
    }
    fn decide(&self, s: &u64, _: &u64, _: &DecideCtx<'_>, f: &mut Vec<u64>) -> Result<u64, ()> {
        f.push(*s);
        Ok(*s)
    }
    fn apply(&self, s: &mut u64, f: &u64, _: &mut ApplyCtx<'_>) {
        *s = *f;
    }
    fn query(&self, s: &u64, (): &(), _: &QueryCtx<'_>) -> u64 {
        *s
    }
    fn encode_fact(&self, f: &u64, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&f.to_le_bytes());
    }
    fn decode_fact(&self, b: &[u8], _: &CodecCtx<'_>) -> Result<DecodeOutcome<u64>, CodecError> {
        let arr: [u8; 8] = b.try_into().map_err(|_| CodecError::new("len"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }
    fn encode_reply(&self, r: &u64, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&r.to_le_bytes());
    }
    fn decode_reply(&self, b: &[u8], _: &CodecCtx<'_>) -> Result<DecodeOutcome<u64>, CodecError> {
        let arr: [u8; 8] = b.try_into().map_err(|_| CodecError::new("len"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }
}

struct ExceptionRouteApp {
    pinned: std::collections::HashMap<Vec<u8>, PartitionId>,
}

impl ExceptionRouteApp {
    fn with_32_exceptions(partitions: u32) -> Self {
        let mut pinned = std::collections::HashMap::with_capacity(32);
        for i in 0..32u32 {
            pinned.insert(format!("pin-{i:02}").into_bytes(), i % partitions.max(1));
        }
        Self { pinned }
    }
}

impl App for ExceptionRouteApp {
    type State = u64;
    type Command = u64;
    type Fact = u64;
    type Reply = u64;
    type Query = ();
    type Answer = u64;
    type Rejection = ();
    fn init(&self, _: PartitionId) -> u64 {
        0
    }
    fn decide(&self, s: &u64, _: &u64, _: &DecideCtx<'_>, f: &mut Vec<u64>) -> Result<u64, ()> {
        f.push(*s);
        Ok(*s)
    }
    fn apply(&self, s: &mut u64, f: &u64, _: &mut ApplyCtx<'_>) {
        *s = *f;
    }
    fn query(&self, s: &u64, (): &(), _: &QueryCtx<'_>) -> u64 {
        *s
    }
    fn encode_fact(&self, f: &u64, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&f.to_le_bytes());
    }
    fn decode_fact(&self, b: &[u8], _: &CodecCtx<'_>) -> Result<DecodeOutcome<u64>, CodecError> {
        let arr: [u8; 8] = b.try_into().map_err(|_| CodecError::new("len"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }
    fn encode_reply(&self, r: &u64, _: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&r.to_le_bytes());
    }
    fn decode_reply(&self, b: &[u8], _: &CodecCtx<'_>) -> Result<DecodeOutcome<u64>, CodecError> {
        let arr: [u8; 8] = b.try_into().map_err(|_| CodecError::new("len"))?;
        Ok(DecodeOutcome::Value(u64::from_le_bytes(arr)))
    }
    #[inline]
    fn route_key(&self, placement_key: &[u8]) -> Option<PartitionId> {
        self.pinned.get(placement_key).copied()
    }
}

/// Measured row for `zr-bench scoped --case router`.
#[derive(Clone, Debug)]
pub struct RouterBenchRow {
    /// Scenario name.
    pub label: &'static str,
    /// Total routing calls.
    pub ops: u64,
    /// Elapsed time.
    pub elapsed: Duration,
}

impl RouterBenchRow {
    /// Nanoseconds per routing call.
    pub fn ns_per_op(&self) -> f64 {
        self.elapsed.as_secs_f64() * 1e9 / self.ops.max(1) as f64
    }

    /// Millions of routing calls per second.
    pub fn mops_per_sec(&self) -> f64 {
        self.ops as f64 / self.elapsed.as_secs_f64().max(1e-9) / 1e6
    }
}

/// Report for `zr-bench scoped --case router`.
#[derive(Clone, Debug)]
pub struct RouterBenchReport {
    /// Partition count used.
    pub partitions: u32,
    /// Measured routing rows across rules and exception hit/miss cases.
    pub rows: Vec<RouterBenchRow>,
}

impl fmt::Display for RouterBenchReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "router micro-benchmark ({} partitions, 32-entry exception map):",
            self.partitions
        )?;
        writeln!(
            f,
            "  {:<32} {:>10} {:>12} {:>10}",
            "case", "ns/op", "Mops/s", "ops"
        )?;
        for r in &self.rows {
            writeln!(
                f,
                "  {:<32} {:>10.2} {:>12.2} {:>10}",
                r.label,
                r.ns_per_op(),
                r.mops_per_sec(),
                r.ops,
            )?;
        }
        Ok(())
    }
}

/// Benchmarks `Partitioner::route_for` for default and exception-holding apps
/// under both `WholeKey` and `Prefix` rules.
pub fn bench_router(duration: Duration, partitions: u32) -> RouterBenchReport {
    let seed = zr_core::RoutingSeed::from_bytes([0x42; 16]);
    let whole_p = zr_core::Partitioner::new(partitions, seed)
        .with_rule(PartitionRule::WholeKey)
        .unwrap();
    let prefix_p = zr_core::Partitioner::new(partitions, seed)
        .with_rule(PartitionRule::Prefix {
            separator: b':',
            fields: 1,
        })
        .unwrap();
    let default_app = DefaultRouteApp;
    let exc_app = ExceptionRouteApp::with_32_exceptions(partitions);
    let per_cell = (duration / 6).max(Duration::from_millis(5));

    let hit_whole: Vec<Vec<u8>> = (0..32u32)
        .map(|i| format!("pin-{i:02}").into_bytes())
        .collect();
    let miss_whole: Vec<Vec<u8>> = (0..32u32)
        .map(|i| format!("std-{i:02}").into_bytes())
        .collect();
    let hit_prefix: Vec<Vec<u8>> = (0..32u32)
        .map(|i| format!("pin-{i:02}:acct-999").into_bytes())
        .collect();
    let miss_prefix: Vec<Vec<u8>> = (0..32u32)
        .map(|i| format!("std-{i:02}:acct-999").into_bytes())
        .collect();

    let run = |label: &'static str, p: &zr_core::Partitioner, keys: &[Vec<u8>], use_exc: bool| {
        let mut ops = 0u64;
        let mut sink = 0u32;
        let start = Instant::now();
        while start.elapsed() < per_cell || ops < 1_024 {
            for _ in 0..32u32 {
                for key in keys {
                    let k = black_box(key.as_slice());
                    let got = if use_exc {
                        p.route_for(&exc_app, k)
                    } else {
                        p.route_for(&default_app, k)
                    };
                    sink ^= got.unwrap();
                    ops += 1;
                }
            }
        }
        let elapsed = start.elapsed();
        black_box(sink);
        RouterBenchRow {
            label,
            ops,
            elapsed,
        }
    };

    let rows = vec![
        run("wholekey/default", &whole_p, &miss_whole, false),
        run("wholekey/exc-hit (32 pins)", &whole_p, &hit_whole, true),
        run("wholekey/exc-miss (32 pins)", &whole_p, &miss_whole, true),
        run("prefix/default", &prefix_p, &miss_prefix, false),
        run("prefix/exc-hit (32 pins)", &prefix_p, &hit_prefix, true),
        run("prefix/exc-miss (32 pins)", &prefix_p, &miss_prefix, true),
    ];
    RouterBenchReport { partitions, rows }
}

// ---------------------------------------------------------------------------
// Case `parity`: one-pass find_damage vs two-pass A/B (#469)
// ---------------------------------------------------------------------------

/// One interleaved round comparing one-pass vs two-pass parity verification.
#[derive(Clone, Debug)]
pub struct ParityBenchRound {
    /// Zero-based round index.
    pub round: usize,
    /// One-pass duration (`ms`).
    pub one_pass_ms: f64,
    /// Two-pass duration (`ms`).
    pub two_pass_ms: f64,
}

/// Summary for one `(parity_scheme, size_mib)` configuration.
#[derive(Clone, Debug)]
pub struct ParityBenchGroup {
    /// Scheme label (`OneInSixteen` or `FourteenPlusTwo`).
    pub scheme: &'static str,
    /// Total image length in bytes.
    pub image_bytes: usize,
    /// Interleaved rounds.
    pub rounds: Vec<ParityBenchRound>,
}

impl ParityBenchGroup {
    fn median_ms(&self, one_pass: bool) -> f64 {
        let mut vals: Vec<f64> = self
            .rounds
            .iter()
            .map(|r| {
                if one_pass {
                    r.one_pass_ms
                } else {
                    r.two_pass_ms
                }
            })
            .collect();
        vals.sort_by(f64::total_cmp);
        vals[vals.len() / 2]
    }

    fn one_pass_wins(&self) -> usize {
        self.rounds
            .iter()
            .filter(|r| r.one_pass_ms < r.two_pass_ms)
            .count()
    }
}

/// Report for `zr-bench scoped --case parity`.
#[derive(Clone, Debug)]
pub struct ParityBenchReport {
    /// Groups across schemes and sizes.
    pub groups: Vec<ParityBenchGroup>,
}

impl fmt::Display for ParityBenchReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "parity verification A/B (one-pass find_damage vs two-pass frame+mismatched, 8 interleaved rounds):"
        )?;
        for g in &self.groups {
            let one = g.median_ms(true);
            let two = g.median_ms(false);
            let mib = g.image_bytes as f64 / (1024.0 * 1024.0);
            let g1 = mib / 1024.0 / (one / 1000.0).max(1e-9);
            let g2 = mib / 1024.0 / (two / 1000.0).max(1e-9);
            let delta = (one - two) / two.max(1e-9) * 100.0;
            writeln!(
                f,
                "  {} ({mib:.1} MiB): one-pass med {one:.3} ms ({g1:.2} GiB/s) vs two-pass med {two:.3} ms ({g2:.2} GiB/s), delta {delta:+.2}%, one-pass wins {}/{}",
                g.scheme,
                g.one_pass_wins(),
                g.rounds.len(),
            )?;
        }
        Ok(())
    }
}

fn find_damage_two_pass(
    image: &[u8],
    layout: &zr_state::parity::Layout,
    run: zr_state::format::FileId,
) -> Vec<u32> {
    let bs = layout.block_size();
    let content = layout.content();
    let first_t = layout.trailer_first() as usize * bs;
    let trailer = zr_state::parity::Trailer::read(
        &image[first_t..first_t + layout.trailer() as usize * bs],
        layout,
        run,
    )
    .ok();
    let mut out = Vec::new();
    for s in 0..content {
        let b = &image[s as usize * bs..(s as usize + 1) * bs];
        if zr_state::block::check(b, run, s).is_err() {
            out.push(s);
        }
    }
    let bad_groups = zr_state::parity::mismatched(image, layout);
    let mut parity_crcs = vec![0u32; layout.parity_blocks() as usize];
    for g in 0..layout.groups() {
        let (ps, qs) = layout.parity_of(g);
        let group_bad = bad_groups.contains(&g);
        for s in std::iter::once(ps).chain(qs) {
            let b = &image[s as usize * bs..(s as usize + 1) * bs];
            let crc = zr_state::parity::parity_crc(b);
            parity_crcs[(s - content) as usize] = crc;
            if group_bad {
                out.push(s);
            }
        }
    }
    if let Some(t) = &trailer {
        for (i, &crc) in parity_crcs.iter().enumerate() {
            if t.parity_crcs.get(i).copied() != Some(crc) {
                out.push(content + i as u32);
            }
        }
    } else {
        out.extend(layout.trailer_first()..layout.blocks());
    }
    out.sort_unstable();
    out.dedup();
    out
}

fn build_parity_image(
    content_blocks: u32,
    parity: zr_state::format::Parity,
    run: zr_state::format::FileId,
) -> (Vec<u8>, zr_state::parity::Layout) {
    let bs = 4096usize;
    let layout = zr_state::parity::Layout::for_content(content_blocks, bs, parity).unwrap();
    let mut image = vec![0u8; layout.file_len() as usize];
    let mut state = 0x1234_5678_9abc_def0u64;
    for s in 0..content_blocks {
        let b = &mut image[s as usize * bs..(s as usize + 1) * bs];
        for chunk in b[zr_state::block::HEADER..bs - zr_state::block::TRAILER].chunks_mut(8) {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let v = state.to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
        let kind = if s + 1 == content_blocks {
            zr_state::block::BlockKind::Footer
        } else {
            zr_state::block::BlockKind::Data
        };
        zr_state::block::seal(b, run, s, kind, 1);
    }
    zr_state::parity::compute(&mut image, &layout);
    zr_state::parity::write_trailer(&mut image, &layout, run).unwrap();
    (image, layout)
}

/// Benchmarks one-pass `find_damage` vs two-pass frame+`mismatched` across
/// `OneInSixteen` and `FourteenPlusTwo` at 16 MiB and 64 MiB.
pub fn bench_parity() -> ParityBenchReport {
    bench_parity_with(&[3_840, 15_360], 8)
}

/// Parameterized helper for [`bench_parity`] (used by unit tests with small files).
pub fn bench_parity_with(content_tiers: &[u32], num_rounds: usize) -> ParityBenchReport {
    let run = zr_state::format::FileId::new(77, 1, 3).unwrap();
    let mut groups = Vec::new();
    for &(scheme, parity) in &[
        ("OneInSixteen", zr_state::format::Parity::OneInSixteen),
        ("FourteenPlusTwo", zr_state::format::Parity::FourteenPlusTwo),
    ] {
        for &blocks in content_tiers {
            let (image, layout) = build_parity_image(blocks, parity, run);
            assert!(zr_state::parity::find_damage(&image, &layout, run).is_empty());
            assert!(find_damage_two_pass(&image, &layout, run).is_empty());
            let mut rounds = Vec::with_capacity(num_rounds);
            for r in 0..num_rounds {
                let (one_ms, two_ms) = if r % 2 == 0 {
                    let t0 = Instant::now();
                    black_box(zr_state::parity::find_damage(&image, &layout, run));
                    let d1 = t0.elapsed().as_secs_f64() * 1000.0;
                    let t1 = Instant::now();
                    black_box(find_damage_two_pass(&image, &layout, run));
                    let d2 = t1.elapsed().as_secs_f64() * 1000.0;
                    (d1, d2)
                } else {
                    let t1 = Instant::now();
                    black_box(find_damage_two_pass(&image, &layout, run));
                    let d2 = t1.elapsed().as_secs_f64() * 1000.0;
                    let t0 = Instant::now();
                    black_box(zr_state::parity::find_damage(&image, &layout, run));
                    let d1 = t0.elapsed().as_secs_f64() * 1000.0;
                    (d1, d2)
                };
                rounds.push(ParityBenchRound {
                    round: r,
                    one_pass_ms: one_ms,
                    two_pass_ms: two_ms,
                });
            }
            groups.push(ParityBenchGroup {
                scheme,
                image_bytes: image.len(),
                rounds,
            });
        }
    }
    ParityBenchReport { groups }
}

// ---------------------------------------------------------------------------
// Case `segment-seek`: SegmentReader random seek cost at 1k / 100k / 1M (#466)
// ---------------------------------------------------------------------------

struct ListCountDir {
    inner: Arc<dyn Dir>,
    lists: Arc<AtomicU64>,
}

impl Dir for ListCountDir {
    fn list(&self) -> std::io::Result<Vec<String>> {
        self.lists.fetch_add(1, Ordering::Relaxed);
        self.inner.list()
    }
    fn exists(&self, name: &str) -> std::io::Result<bool> {
        self.inner.exists(name)
    }
    fn open(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
        self.inner.open(name)
    }
    fn create(&self, name: &str) -> std::io::Result<Box<dyn zr_io::File>> {
        self.inner.create(name)
    }
    fn remove(&self, name: &str) -> std::io::Result<()> {
        self.inner.remove(name)
    }
    fn rename(&self, from: &str, to: &str) -> std::io::Result<()> {
        self.inner.rename(from, to)
    }
    fn link_into(&self, name: &str, subdir: &str, to: &str) -> std::io::Result<()> {
        self.inner.link_into(name, subdir, to)
    }
    fn rename_from_subdir(&self, subdir: &str, from: &str, to: &str) -> std::io::Result<()> {
        self.inner.rename_from_subdir(subdir, from, to)
    }
    fn sync(&self) -> std::io::Result<()> {
        self.inner.sync()
    }
    fn begin_sync(&self) -> Box<dyn zr_io::Pending> {
        self.inner.begin_sync()
    }
    fn subdir(&self, name: &str) -> std::io::Result<Arc<dyn Dir>> {
        self.inner.subdir(name)
    }
    fn open_subdir(&self, name: &str) -> std::io::Result<Option<Arc<dyn Dir>>> {
        self.inner.open_subdir(name)
    }
    fn remove_empty_subdir(&self, name: &str) -> std::io::Result<()> {
        self.inner.remove_empty_subdir(name)
    }
    fn list_subdirs(&self) -> std::io::Result<Vec<String>> {
        self.inner.list_subdirs()
    }
    fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
        self.inner.begin_prepare(name, len)
    }
    fn begin_rename(&self, from: &str, to: &str) -> Box<dyn zr_io::Pending> {
        self.inner.begin_rename(from, to)
    }
    fn shares_full_flushes(&self) -> bool {
        self.inner.shares_full_flushes()
    }
    fn free_bytes(&self) -> Option<u64> {
        self.inner.free_bytes()
    }
    fn direct(&self) -> std::io::Result<Arc<dyn Dir>> {
        self.inner.direct()
    }
    fn writes_in_flight(&self, k: usize) -> std::io::Result<Arc<dyn Dir>> {
        self.inner.writes_in_flight(k)
    }
    fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
        self.inner.lock(name)
    }
    fn lock_anywhere(
        &self,
        name: &str,
    ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
        self.inner.lock_anywhere(name)
    }
    fn write_unit(&self) -> usize {
        self.inner.write_unit()
    }
    fn read_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> std::io::Result<Vec<std::io::Result<usize>>> {
        self.inner.read_ranges(ranges)
    }
    fn read_direct_ranges(
        &self,
        ranges: &mut [(&str, u64, &mut [u8])],
    ) -> std::io::Result<Vec<std::io::Result<usize>>> {
        self.inner.read_direct_ranges(ranges)
    }
}

/// Measured random seek latency for one segment-log batch count.
#[derive(Clone, Debug)]
pub struct SegmentSeekRow {
    /// Total batches written to the segment store.
    pub batches: usize,
    /// Number of `.rseg` segment files on disk.
    pub segments: usize,
    /// Random seeks timed.
    pub seeks: usize,
    /// Mean seek latency (µs).
    pub mean_us: f64,
    /// p50 seek latency (µs).
    pub p50_us: f64,
    /// p99 seek latency (µs).
    pub p99_us: f64,
    /// Directory listings executed during the timed seeks.
    pub dir_lists: u64,
}

/// Report for `zr-bench scoped --case segment-seek`.
#[derive(Clone, Debug)]
pub struct SegmentSeekReport {
    /// Rows across requested batch counts.
    pub rows: Vec<SegmentSeekRow>,
}

impl fmt::Display for SegmentSeekReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "segment-reader random seek latency (StdDir, SyncMode::Os fixture):"
        )?;
        writeln!(
            f,
            "  {:>10} {:>9} {:>8} {:>10} {:>10} {:>10} {:>9}",
            "batches", "segments", "seeks", "mean µs", "p50 µs", "p99 µs", "dir_lists"
        )?;
        for r in &self.rows {
            writeln!(
                f,
                "  {:>10} {:>9} {:>8} {:>10.2} {:>10.2} {:>10.2} {:>9}",
                r.batches, r.segments, r.seeks, r.mean_us, r.p50_us, r.p99_us, r.dir_lists
            )?;
        }
        Ok(())
    }
}

fn append_batches_grouped(
    store: &mut zr_store::segments::SegmentStore,
    from: u64,
    count: usize,
    mut parent: u64,
) -> u64 {
    let mut next = from;
    let end = from + count as u64;
    let mut buf = Vec::with_capacity(256);
    while next < end {
        let mut pushed = 0usize;
        while next < end && pushed < 32 {
            let mut records = Records::new();
            let payload = next.to_le_bytes();
            records.push(&payload);
            buf.clear();
            parent = zr_wal::encode_batch(&mut buf, Lsn(next), 1, parent, &records);
            match store.enqueue_append(next, bytes::Bytes::copy_from_slice(&buf)) {
                Ok(()) => {
                    next += 1;
                    pushed += 1;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("enqueue_append({next}) failed: {e}"),
            }
        }
        while store.has_pending_appends() {
            let step = store.step_appends();
            for (_id, d) in step.done {
                assert_eq!(d, zr_cluster::DiskDone::Done, "grouped append failed");
            }
        }
    }
    parent
}

/// Benchmarks random `SegmentReader` seeks across segment logs of each count in `counts`.
pub fn bench_segment_seek(counts: &[usize], seeks: usize) -> SegmentSeekReport {
    let mut rows = Vec::with_capacity(counts.len());
    for &total in counts {
        let tmp = TempDir::new(&format!("seg-seek-{total}"));
        let opts = StdOptions {
            sync: SyncMode::Os,
            ..StdOptions::default()
        };
        let raw_log = StdDir::open(tmp.path().join("log"), opts).unwrap();
        let meta_dir = StdDir::open(tmp.path().join("meta"), opts).unwrap();
        let lists = Arc::new(AtomicU64::new(0));
        let log_dir: Arc<dyn Dir> = Arc::new(ListCountDir {
            inner: raw_log.clone(),
            lists: Arc::clone(&lists),
        });
        zr_store::segments::SegmentStore::format(&*log_dir, meta_dir.clone(), 91, 0).unwrap();
        let unit = zr_store::segments::Shape::unit_for(log_dir.write_unit());
        let shape =
            zr_store::segments::Shape::new(unit, 1024, zr_wal::LogSecret::new(0x5ee4_0001), 91)
                .unwrap();
        let cfg = zr_store::segments::SegmentConfig {
            max_group_batches: 32,
            max_in_flight: 32,
            ..zr_store::segments::SegmentConfig::default()
        };
        let (mut store, _, _) = zr_store::segments::SegmentStore::boot_with_config(
            log_dir.clone(),
            meta_dir,
            shape,
            cfg,
        )
        .unwrap();
        append_batches_grouped(&mut store, 1, total, 0);
        let segments = raw_log
            .list()
            .unwrap()
            .into_iter()
            .filter(|n| zr_store::segments::segment_of(n).is_some())
            .count();

        let lists_before = lists.load(Ordering::Relaxed);
        let mut reader = (store.opener())().expect("open segment reader");
        let mut hist = Histogram::new();
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..seeks {
            rng = rng
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let target = 1 + (rng % total as u64);
            let mut got = 0u64;
            let t0 = Instant::now();
            reader
                .read(Lsn(target), 1, &mut |lsn, body| {
                    got = lsn.0;
                    black_box(body);
                    Ok(())
                })
                .expect("segment reader seek");
            let dt = t0.elapsed().as_nanos() as u64;
            assert_eq!(got, target);
            hist.record(dt);
        }
        let dir_lists = lists.load(Ordering::Relaxed) - lists_before;
        assert_eq!(
            dir_lists, 0,
            "SegmentReader seeks must perform 0 dir listings"
        );
        rows.push(SegmentSeekRow {
            batches: total,
            segments,
            seeks,
            mean_us: hist.mean() / 1_000.0,
            p50_us: hist.quantile(0.5) as f64 / 1_000.0,
            p99_us: hist.quantile(0.99) as f64 / 1_000.0,
            dir_lists,
        });
    }
    SegmentSeekReport { rows }
}

// ---------------------------------------------------------------------------
// Case `log-limit`: 3-node group past 1 << 20 batches & restart timing (#445)
// ---------------------------------------------------------------------------

/// Report for `zr-bench scoped --case log-limit`.
#[derive(Clone, Debug)]
pub struct LogLimitReport {
    /// Default `max_batches` exercised.
    pub max_batches: usize,
    /// Total committed batches across the 3-node group.
    pub committed_batches: u64,
    /// Total submission refusals (expected `0`).
    pub refusals: u64,
    /// Wall time for the 3-node in-memory run (`s`).
    pub run_seconds: f64,
    /// Depth A release point.
    pub depth_a_batches: u64,
    /// Depth A cold `SegmentStore::boot` + `Replica::new` median (`ms`).
    pub depth_a_p50_ms: f64,
    /// Depth A cold restart p99 (`ms`).
    pub depth_a_p99_ms: f64,
    /// Depth B release point (`> 1 << 20`).
    pub depth_b_batches: u64,
    /// Depth B cold `SegmentStore::boot` + `Replica::new` median (`ms`).
    pub depth_b_p50_ms: f64,
    /// Depth B cold restart p99 (`ms`).
    pub depth_b_p99_ms: f64,
}

impl fmt::Display for LogLimitReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "3-node log-limit & replica restart benchmark:")?;
        writeln!(
            f,
            "  3-node default max_batches={}: committed {} batches in {:.2} s, refusals={}",
            self.max_batches, self.committed_batches, self.run_seconds, self.refusals
        )?;
        writeln!(
            f,
            "  restart depth A ({} released, 4096 retained): p50 {:.2} ms, p99 {:.2} ms",
            self.depth_a_batches, self.depth_a_p50_ms, self.depth_a_p99_ms
        )?;
        writeln!(
            f,
            "  restart depth B ({} released, 4096 retained): p50 {:.2} ms, p99 {:.2} ms",
            self.depth_b_batches, self.depth_b_p50_ms, self.depth_b_p99_ms
        )?;
        Ok(())
    }
}

/// Runs a 3-node replica group past `1 << 20` batches with default `max_batches`
/// and times cold `SegmentStore::boot` + `Replica::new` at two release depths.
pub fn bench_log_limit(target_batches: u64, restart_rounds: usize) -> LogLimitReport {
    use std::collections::VecDeque;
    use zr_cluster::{Boot, Config, DiskDone, DiskOp, Output, Replica, Role};

    #[derive(Default)]
    struct MemNode {
        sb: Option<zr_wal::SuperblockState>,
        batches: BTreeMap<u64, bytes::Bytes>,
        pending: VecDeque<DiskOp>,
        newest_snap: u64,
    }

    let make_cfg = |id: u16| Config::new(707, 0, id, 3, 42 + u64::from(id));
    let max_batches = make_cfg(0).max_batches;
    let started = Instant::now();
    let mut stores: [MemNode; 3] = Default::default();
    let mut replicas: Vec<Replica> = (0..3u16)
        .map(|i| {
            let mut out = Vec::new();
            let r = Replica::new(
                make_cfg(i),
                Boot {
                    superblock: Some(zr_wal::SuperblockState {
                        cluster_id: 707,
                        ..zr_wal::SuperblockState::default()
                    }),
                    repairs: true,
                    ..Boot::default()
                },
                0,
                &mut out,
            )
            .unwrap();
            for o in out {
                if let Output::Disk(op) = o {
                    stores[usize::from(i)].pending.push_back(op);
                }
            }
            r
        })
        .collect();
    let mut inbox: [VecDeque<zr_cluster::Message>; 3] = Default::default();
    let mut out = Vec::new();
    let mut now = 0u64;
    let mut refusals = 0u64;

    let pump = |now: u64,
                replicas: &mut [Replica],
                stores: &mut [MemNode; 3],
                inbox: &mut [VecDeque<zr_cluster::Message>; 3],
                out: &mut Vec<Output>| {
        loop {
            let mut progress = false;
            for i in 0..3 {
                while let Some(op) = stores[i].pending.pop_front() {
                    progress = true;
                    let done = match op {
                        DiskOp::Append { first, frame } | DiskOp::Replace { first, frame } => {
                            stores[i].batches.insert(first, frame);
                            DiskDone::Done
                        }
                        DiskOp::Overwrite { first, frame } => {
                            stores[i].batches.insert(first, frame);
                            DiskDone::Done
                        }
                        DiskOp::Truncate { after } => {
                            stores[i].batches.split_off(&(after + 1));
                            DiskDone::Done
                        }
                        DiskOp::Remove { first, last } => {
                            stores[i].batches.retain(|k, _| !(first..=last).contains(k));
                            DiskDone::Done
                        }
                        DiskOp::Read { first } => {
                            DiskDone::Read(stores[i].batches.get(&first).cloned())
                        }
                        DiskOp::Superblock(st) => {
                            stores[i].sb = Some(st);
                            DiskDone::Done
                        }
                        DiskOp::SuperblockWithArea(st, _) => {
                            stores[i].sb = Some(st);
                            DiskDone::Done
                        }
                        DiskOp::Release { upto } => {
                            stores[i].batches = stores[i].batches.split_off(&(upto + 1));
                            DiskDone::Done
                        }
                        _ => DiskDone::Done,
                    };
                    out.clear();
                    replicas[i].disk_done(now, done, out);
                    for o in out.drain(..) {
                        match o {
                            Output::Send { to, message } => {
                                inbox[usize::from(to)].push_back(message)
                            }
                            Output::Disk(op) => stores[i].pending.push_back(op),
                            _ => {}
                        }
                    }
                }
                while let Some(msg) = inbox[i].pop_front() {
                    progress = true;
                    out.clear();
                    replicas[i].receive(now, msg, out);
                    for o in out.drain(..) {
                        match o {
                            Output::Send { to, message } => {
                                inbox[usize::from(to)].push_back(message)
                            }
                            Output::Disk(op) => stores[i].pending.push_back(op),
                            _ => {}
                        }
                    }
                }
            }
            if !progress {
                break;
            }
        }
    };

    let mut primary = None;
    for _ in 0..5_000 {
        now += 1_000_000;
        for i in 0..3 {
            out.clear();
            replicas[i].tick(now, &mut out);
            for o in out.drain(..) {
                match o {
                    Output::Send { to, message } => inbox[usize::from(to)].push_back(message),
                    Output::Disk(op) => stores[i].pending.push_back(op),
                    _ => {}
                }
            }
        }
        pump(now, &mut replicas, &mut stores, &mut inbox, &mut out);
        if let Some(p) = (0..3).find(|&i| replicas[i].role() == Role::Primary) {
            primary = Some(p);
            break;
        }
    }
    let p = primary.expect("3-node group elects a primary");
    let mut committed = 0u64;
    let payload = [0xABu8; 8];
    let mut rec = Records::new();
    rec.push(&payload);

    while committed < target_batches {
        let wave = (target_batches - committed).min(32);
        for _ in 0..wave {
            out.clear();
            match replicas[p].submit(&rec, &mut out) {
                Ok(_) => {
                    for o in out.drain(..) {
                        match o {
                            Output::Send { to, message } => {
                                inbox[usize::from(to)].push_back(message)
                            }
                            Output::Disk(op) => stores[p].pending.push_back(op),
                            _ => {}
                        }
                    }
                }
                Err(_) => refusals += 1,
            }
        }
        pump(now, &mut replicas, &mut stores, &mut inbox, &mut out);
        committed = replicas[p].commit().0;
        if committed >= stores[p].newest_snap + 4_096 {
            let upto = committed;
            for i in 0..3 {
                let r_upto = replicas[i].readable().0.min(upto);
                if r_upto > stores[i].newest_snap {
                    stores[i].newest_snap = r_upto;
                    out.clear();
                    replicas[i].snapshot_saved(Lsn(r_upto));
                    replicas[i].release(now, Lsn(r_upto), &mut out);
                    for o in out.drain(..) {
                        match o {
                            Output::Send { to, message } => {
                                inbox[usize::from(to)].push_back(message)
                            }
                            Output::Disk(op) => stores[i].pending.push_back(op),
                            _ => {}
                        }
                    }
                }
            }
            pump(now, &mut replicas, &mut stores, &mut inbox, &mut out);
        }
    }
    let run_seconds = started.elapsed().as_secs_f64();
    assert_eq!(refusals, 0, "expected 0 refusals past 1 << 20 batches");

    // Verify cold SegmentStore::boot + Replica::new restart time at two release depths
    // while retaining the same 4,096-batch tail on disk.
    let tail = 4_096u64.min(target_batches);
    let depth_a = 100_000u64.min(target_batches);
    let depth_b = target_batches;
    let time_restarts = |base_plus_tail: u64| -> (f64, f64) {
        let tmp = TempDir::new(&format!("restart-{base_plus_tail}"));
        let opts = StdOptions {
            sync: SyncMode::Os,
            ..StdOptions::default()
        };
        let log_dir = StdDir::open(tmp.path().join("log"), opts).unwrap();
        let meta_dir = StdDir::open(tmp.path().join("meta"), opts).unwrap();
        zr_store::segments::SegmentStore::format(&*log_dir, meta_dir.clone(), 707, 0).unwrap();
        let unit = zr_store::segments::Shape::unit_for(log_dir.write_unit());
        let shape =
            zr_store::segments::Shape::new(unit, 1024, zr_wal::LogSecret::new(0x5ee4_0707), 707)
                .unwrap();
        let cfg = zr_store::segments::SegmentConfig {
            max_group_batches: 32,
            max_in_flight: 32,
            ..zr_store::segments::SegmentConfig::default()
        };
        let (mut store, _, _) = zr_store::segments::SegmentStore::boot_with_config(
            log_dir.clone(),
            meta_dir.clone(),
            shape,
            cfg,
        )
        .unwrap();
        let start_lsn = base_plus_tail.saturating_sub(tail) + 1;
        let base_lsn = start_lsn - 1;
        let mut parent = 0u64;
        let mut next = 1u64;
        while next <= base_lsn {
            let chunk = (base_lsn - next + 1).min(65_536) as usize;
            parent = append_batches_grouped(&mut store, next, chunk, parent);
            next += chunk as u64;
            let upto = next - 1;
            let sb = zr_wal::SuperblockState {
                cluster_id: 707,
                view: 1,
                voted_view: 1,
                commit_lsn: Lsn(upto),
                commit_chain_hash: parent,
                base: Lsn(upto),
                base_chain_hash: parent,
                ..zr_wal::SuperblockState::default()
            };
            assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
            assert_eq!(store.run(DiskOp::Release { upto }), DiskDone::Done);
        }
        let tip_hash = append_batches_grouped(
            &mut store,
            start_lsn,
            tail.min(base_plus_tail) as usize,
            parent,
        );
        let tip_lsn = Lsn(base_plus_tail);
        let sb = zr_wal::SuperblockState {
            cluster_id: 707,
            view: 1,
            voted_view: 1,
            commit_lsn: tip_lsn,
            commit_chain_hash: tip_hash,
            base: Lsn(base_lsn),
            base_chain_hash: parent,
            ..zr_wal::SuperblockState::default()
        };
        assert_eq!(store.run(DiskOp::Superblock(sb)), DiskDone::Done);
        drop(store);

        let mut samples_ms = Vec::with_capacity(restart_rounds);
        for _ in 0..restart_rounds {
            let t0 = Instant::now();
            let (s, boot, _) = zr_store::segments::SegmentStore::boot_with_config(
                log_dir.clone(),
                meta_dir.clone(),
                shape,
                cfg,
            )
            .unwrap();
            let mut out = Vec::new();
            let r = Replica::new(make_cfg(0), boot, 0, &mut out).unwrap();
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            assert_eq!(r.commit(), tip_lsn);
            drop(r);
            drop(s);
            samples_ms.push(dt);
        }
        samples_ms.sort_by(f64::total_cmp);
        let p50 = samples_ms[samples_ms.len() / 2];
        let p99 = samples_ms[((samples_ms.len() - 1) * 99) / 100];
        (p50, p99)
    };

    let (depth_a_p50_ms, depth_a_p99_ms) = time_restarts(depth_a);
    let (depth_b_p50_ms, depth_b_p99_ms) = time_restarts(depth_b);
    LogLimitReport {
        max_batches,
        committed_batches: committed,
        refusals,
        run_seconds,
        depth_a_batches: depth_a,
        depth_a_p50_ms,
        depth_a_p99_ms,
        depth_b_batches: depth_b,
        depth_b_p50_ms,
        depth_b_p99_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_accepts_valid_options_and_rejects_bad_input() {
        assert_eq!(parse_args(["--help"]).unwrap(), ParseOutcome::Help);
        let parsed = parse_args(["--case", "erasure", "--seconds", "0.5", "--partitions", "2"])
            .expect("valid scoped args");
        assert_eq!(
            parsed,
            ParseOutcome::Run(ScopedOptions {
                case: ScopedCase::Erasure,
                seconds: 0.5,
                partitions: 2,
            })
        );
        assert!(parse_args(["--case", "nope"]).is_err());
        assert!(parse_args(["--seconds", "0.0"]).is_err());
        assert!(parse_args(["--partitions", "0"]).is_err());
        assert!(parse_args(["--unknown"]).is_err());
    }

    #[test]
    fn all_seven_scoped_benchmark_cases_smoke_cleanly() {
        let short = Duration::from_millis(50);

        let part = bench_partition(short, 2);
        assert_eq!(part.rows.len(), 2);
        assert!(
            part.rows
                .iter()
                .all(|r| r.ops >= 64 && r.ops_per_sec() > 0.0)
        );

        let pub_rep = bench_publish(short, None);
        assert_eq!(pub_rep.rows.len(), 4);
        assert!(
            pub_rep
                .rows
                .iter()
                .all(|r| r.facts >= 256 && r.ns_per_fact > 0.0)
        );

        let cu = bench_catchup(128);
        assert_eq!(cu.rows.len(), 2);
        assert!(
            cu.rows
                .iter()
                .all(|r| r.facts == 127 && r.facts_per_sec() > 0.0)
        );

        let arch = bench_archive(128);
        assert_eq!(arch.records, 128);
        assert_eq!(arch.lag_before, 128);
        assert_eq!(arch.lag_after, 0);
        assert!(arch.archive_bytes > 0);
        assert!(arch.ingest_mib_s() > 0.0);
        assert!(arch.upload_mib_s() > 0.0);
        assert!(arch.verify_mib_s() > 0.0);

        let erase = bench_erasure(&[100, 400]);
        assert_eq!(erase.rows.len(), 2);
        assert_eq!(erase.rows[0].cancelled, 50);
        assert_eq!(erase.rows[0].retained, 50);
        assert_eq!(erase.rows[1].cancelled, 200);
        assert_eq!(erase.rows[1].retained, 200);

        let admit = bench_admit(short);
        assert_eq!(admit.rows.len(), 2);
        assert!(
            admit
                .rows
                .iter()
                .all(|r| r.ops >= 256 && r.ns_per_op() > 0.0)
        );

        let subs = bench_subscribers(&[1, 16, 64], 4);
        assert_eq!(subs.rows.len(), 3);
        for row in &subs.rows {
            assert!(row.partition_ns_per_item > 0.0);
            assert_eq!(row.socket_latency.count(), (row.subscribers * 4) as u64);
        }

        let obs = bench_observer(short);
        assert_eq!(obs.rows.len(), 10);
        assert!(
            obs.rows
                .iter()
                .all(|r| r.ops >= 64 && r.ops_per_sec() > 0.0)
        );
        assert!(obs.rows[2].dropped >= 64);
        assert!(obs.rows[5].dropped >= 64);

        let drr = bench_drr(Duration::from_millis(80));
        assert_eq!(drr.rows.len(), 2);
        assert!(
            drr.rows
                .iter()
                .all(|r| r.quiet_accepted >= 50 && r.quiet_refused == 0)
        );
        assert!(drr.rows[1].noisy_refused > 0);

        let storm = bench_timer_storm(2_000);
        assert_eq!(storm.fired_timers, 2_000);
        assert_eq!(storm.duplicate_fires, 0);
        assert!(storm.oltp_ops > 0);

        let seal = bench_seal(short, None);
        assert_eq!(seal.rows.len(), 8);
        assert!(
            seal.rows
                .iter()
                .all(|r| r.ops >= 128 && r.ops_per_sec() > 0.0)
        );
        assert!(seal.baseline_healthy_ops_s > 0.0 && seal.withheld_healthy_ops_s > 0.0);

        let hashes = bench_hash(short);
        assert_eq!(hashes.rows.len(), 9);
        assert!(
            hashes
                .rows
                .iter()
                .all(|r| r.ops >= 1_024 && r.ns_per_op() > 0.0)
        );

        let router = bench_router(short, 16);
        assert_eq!(router.rows.len(), 6);
        assert!(
            router
                .rows
                .iter()
                .all(|r| r.ops >= 1_024 && r.ns_per_op() > 0.0)
        );

        let parity = bench_parity_with(&[32], 2);
        assert_eq!(parity.groups.len(), 2);
        assert!(parity.groups.iter().all(|g| g.rounds.len() == 2));

        let seek = bench_segment_seek(&[64, 256], 64);
        assert_eq!(seek.rows.len(), 2);
        assert!(seek.rows.iter().all(|r| r.dir_lists == 0 && r.p50_us > 0.0));

        let ll = bench_log_limit(8_192, 2);
        assert_eq!(ll.refusals, 0);
        assert!(ll.committed_batches >= 8_192);
        assert!(ll.depth_a_p50_ms > 0.0 && ll.depth_b_p50_ms > 0.0);
    }
}
