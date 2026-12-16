//! `zr-bench promotion`: 3-replica VSR primary kill and large-state promotion
//! time-to-first-answer, peak RSS (`VmHWM`), and view-change count (`1`, `100`,
//! and `500 MiB` state machines).
//!
//! ```text
//! zr-bench promotion [--state-mib 1|100|500] [--sync os|full] [--dir PATH]
//! ```
//!
//! Starts three single-partition [`Runtime`] replicas linked over loopback TCP
//! (`TcpLinks` wrapped in a view-observing [`PeerLinks`] adapter), populates an
//! in-memory application state machine of `--state-mib` MiB touching every 4 KiB
//! physical page, waits for all three standbys to apply the state, isolates and
//! shuts down the active primary, and measures:
//! - `time_to_first_answer_ms`: wall-clock elapsed from primary failure until a
//!   surviving backup wins election, duplicates its standby `Core`, promotes,
//!   and answers a client mutation (`Outcome::Accepted`),
//! - `view_changes`: exact delta between the post-promotion settled view and the
//!   pre-kill view (verifying single-view promotion without election churn), and
//! - `vm_rss_mib` / `vm_hwm_mib`: resident and peak resident memory from
//!   `/proc/self/status` on Linux.

use std::fs;
use std::io;
use std::net::{SocketAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use zr_cluster::Message;
use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, IdemKey, Lsn, PartitionId,
    QueryCtx, RefusalCode, RoutingSeed, SnapshotCtx,
};
use zr_io::{StdDir, StdOptions, SyncMode};
use zr_runtime::{
    DirStorage, GroupConfig, Inbound, LinkConfig, Outcome, PeerLinks, ReplicaConfig, Runtime,
    TcpLinks,
};

const CLUSTER_ID: u64 = 0x7a72_6265_6e63_6850;
const PROMO_SEED: RoutingSeed = RoutingSeed::from_bytes(*b"zr-bench-promo01");
const REPLICAS: usize = 3;
const MS: u64 = 1_000_000;
const SETTLE_TIMEOUT: Duration = Duration::from_secs(60);

/// Deterministic large-state application touching all physical 4 KiB pages and
/// serializing the full state byte buffer on snapshot/duplication.
#[derive(Clone, Debug, Default)]
pub struct SlabApp {
    applied_events: Arc<std::sync::atomic::AtomicUsize>,
}

impl SlabApp {
    /// Creates a new [`SlabApp`] tracking total `apply` invocations across all
    /// engine and standby instances.
    pub fn new() -> Self {
        Self::default()
    }

    /// Total `apply` calls completed across the primary engine and all standbys.
    pub fn total_applied_events(&self) -> usize {
        self.applied_events.load(Ordering::Acquire)
    }
}

/// State held by [`SlabApp`].
#[derive(Clone, Debug, Default)]
pub struct SlabState {
    buf: Vec<u8>,
    ops: u64,
    checksum: u64,
}

/// Commands accepted by [`SlabApp`].
#[derive(Clone, Debug)]
pub enum SlabCommand {
    /// Resizes the state buffer to `total_bytes` and stamps every 4 KiB page.
    Fill {
        /// Target byte length of the state buffer.
        total_bytes: usize,
        /// Pattern seed.
        seed: u64,
    },
    /// Mutates one byte at `offset` and returns `(ops, len, checksum)`.
    Probe {
        /// Byte offset modulo buffer length.
        offset: usize,
        /// Non-zero XOR mask applied to the target byte.
        xor: u8,
    },
}

/// Queries answered by [`SlabApp`].
#[derive(Clone, Copy, Debug)]
pub struct SlabQuery;

/// Summary `(ops, byte_len, checksum)` returned by [`SlabApp`].
pub type SlabSummary = (u64, u64, u64);

const TAG_FILL: u8 = 1;
const TAG_PROBE: u8 = 2;

impl SlabState {
    fn apply_fill(&mut self, total_bytes: usize, seed: u64) {
        let base = ((seed & 0x7f) as u8) | 0x21;
        self.buf.clear();
        self.buf.resize(total_bytes, base);
        let mut csum = seed ^ (total_bytes as u64);
        let mut off = 0usize;
        while off < total_bytes {
            let tag = seed
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(off as u64);
            let bytes = tag.to_le_bytes();
            let take = bytes.len().min(total_bytes - off);
            self.buf[off..off + take].copy_from_slice(&bytes[..take]);
            csum = csum.rotate_left(7) ^ tag;
            off += 4096;
        }
        self.ops += 1;
        self.checksum ^= csum;
    }

    fn apply_probe(&mut self, offset: usize, xor: u8) {
        if !self.buf.is_empty() {
            let idx = offset % self.buf.len();
            self.buf[idx] ^= xor;
            self.checksum = self
                .checksum
                .rotate_left(13)
                .wrapping_add(u64::from(self.buf[idx]))
                ^ (idx as u64);
        }
        self.ops += 1;
    }

    fn summary(&self) -> SlabSummary {
        (self.ops, self.buf.len() as u64, self.checksum)
    }
}

impl App for SlabApp {
    type Command = SlabCommand;
    type Query = SlabQuery;
    type Fact = SlabCommand;
    type Reply = SlabSummary;
    type Answer = SlabSummary;
    type Rejection = ();
    type State = SlabState;

    fn init(&self, _partition: PartitionId) -> SlabState {
        SlabState::default()
    }

    fn decide(
        &self,
        state: &SlabState,
        command: &SlabCommand,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<SlabCommand>,
    ) -> Result<SlabSummary, ()> {
        facts.push(command.clone());
        let mut next_ops = state.ops + 1;
        let next_len = match command {
            SlabCommand::Fill { total_bytes, .. } => *total_bytes as u64,
            SlabCommand::Probe { .. } => state.buf.len() as u64,
        };
        let mut next_csum = state.checksum;
        if let SlabCommand::Probe { offset, xor } = command
            && !state.buf.is_empty()
        {
            let idx = offset % state.buf.len();
            let updated = state.buf[idx] ^ xor;
            next_csum = next_csum.rotate_left(13).wrapping_add(u64::from(updated)) ^ (idx as u64);
        } else if let SlabCommand::Fill { total_bytes, seed } = command {
            let mut csum = *seed ^ (*total_bytes as u64);
            let mut off = 0usize;
            while off < *total_bytes {
                let tag = seed
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    .wrapping_add(off as u64);
                csum = csum.rotate_left(7) ^ tag;
                off += 4096;
            }
            next_csum ^= csum;
        }
        let _ = &mut next_ops;
        Ok((next_ops, next_len, next_csum))
    }

    fn apply(&self, state: &mut SlabState, fact: &SlabCommand, _ctx: &mut ApplyCtx<'_>) {
        match *fact {
            SlabCommand::Fill { total_bytes, seed } => state.apply_fill(total_bytes, seed),
            SlabCommand::Probe { offset, xor } => state.apply_probe(offset, xor),
        }
        self.applied_events.fetch_add(1, Ordering::Release);
    }

    fn query(&self, state: &SlabState, _query: &SlabQuery, _ctx: &QueryCtx<'_>) -> SlabSummary {
        state.summary()
    }

    fn encode_fact(&self, fact: &SlabCommand, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        match *fact {
            SlabCommand::Fill { total_bytes, seed } => {
                out.push(TAG_FILL);
                out.extend_from_slice(&(total_bytes as u64).to_le_bytes());
                out.extend_from_slice(&seed.to_le_bytes());
            }
            SlabCommand::Probe { offset, xor } => {
                out.push(TAG_PROBE);
                out.extend_from_slice(&(offset as u64).to_le_bytes());
                out.push(xor);
            }
        }
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<SlabCommand>, CodecError> {
        let Some(&tag) = bytes.first() else {
            return Err(CodecError::unsupported());
        };
        match tag {
            TAG_FILL if bytes.len() == 17 => {
                let total_bytes = u64::from_le_bytes(bytes[1..9].try_into().unwrap()) as usize;
                let seed = u64::from_le_bytes(bytes[9..17].try_into().unwrap());
                Ok(DecodeOutcome::Value(SlabCommand::Fill {
                    total_bytes,
                    seed,
                }))
            }
            TAG_PROBE if bytes.len() == 10 => {
                let offset = u64::from_le_bytes(bytes[1..9].try_into().unwrap()) as usize;
                let xor = bytes[9];
                Ok(DecodeOutcome::Value(SlabCommand::Probe { offset, xor }))
            }
            _ => Err(CodecError::unsupported()),
        }
    }

    fn encode_reply(&self, reply: &SlabSummary, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(&reply.0.to_le_bytes());
        out.extend_from_slice(&reply.1.to_le_bytes());
        out.extend_from_slice(&reply.2.to_le_bytes());
    }

    fn decode_reply(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<SlabSummary>, CodecError> {
        if bytes.len() != 24 {
            return Err(CodecError::unsupported());
        }
        let ops = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let len = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let csum = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        Ok(DecodeOutcome::Value((ops, len, csum)))
    }

    fn snapshot(&self, state: &SlabState, _ctx: SnapshotCtx, out: &mut Vec<u8>) -> bool {
        out.reserve(24 + state.buf.len());
        out.extend_from_slice(&state.ops.to_le_bytes());
        out.extend_from_slice(&state.checksum.to_le_bytes());
        out.extend_from_slice(&(state.buf.len() as u64).to_le_bytes());
        out.extend_from_slice(&state.buf);
        true
    }

    fn restore(&self, bytes: &[u8], _ctx: SnapshotCtx) -> Result<SlabState, CodecError> {
        if bytes.len() < 24 {
            return Err(CodecError::unsupported());
        }
        let ops = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        let checksum = u64::from_le_bytes(bytes[8..16].try_into().unwrap());
        let len = u64::from_le_bytes(bytes[16..24].try_into().unwrap()) as usize;
        if bytes.len() != 24 + len {
            return Err(CodecError::unsupported());
        }
        Ok(SlabState {
            buf: bytes[24..].to_vec(),
            ops,
            checksum,
        })
    }
}

struct ViewObserver {
    max_views: Mutex<[u64; REPLICAS]>,
    cut: [AtomicBool; REPLICAS],
}

impl ViewObserver {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            max_views: Mutex::new([0; REPLICAS]),
            cut: std::array::from_fn(|_| AtomicBool::new(false)),
        })
    }

    fn highest_view(&self) -> u64 {
        *self
            .max_views
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .max()
            .unwrap_or(&0)
    }

    fn cut_node(&self, idx: usize) {
        self.cut[idx].store(true, Ordering::SeqCst);
    }
}

struct ObservedInbound {
    me: usize,
    obs: Arc<ViewObserver>,
    inner: Arc<dyn Inbound>,
}

impl Inbound for ObservedInbound {
    fn deliver(&self, version: u16, message: Bytes) {
        if self.obs.cut[self.me].load(Ordering::Relaxed) {
            return;
        }
        self.inner.deliver(version, message);
    }
}

struct ObservedTcpLinks {
    me: usize,
    obs: Arc<ViewObserver>,
    inner: Arc<TcpLinks>,
}

impl PeerLinks for ObservedTcpLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let wrapped = Arc::new(ObservedInbound {
            me: self.me,
            obs: self.obs.clone(),
            inner: inbound,
        });
        self.inner.start(wrapped)
    }

    fn cluster(&self, cluster_id: u64) -> Result<(), u64> {
        self.inner.cluster(cluster_id)
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        if self.obs.cut[self.me].load(Ordering::Relaxed)
            || self
                .obs
                .cut
                .get(usize::from(to))
                .is_none_or(|c| c.load(Ordering::Relaxed))
        {
            return false;
        }
        if let Ok(decoded) = Message::decode_at(version, &message) {
            let mut g = self.obs.max_views.lock().unwrap_or_else(|p| p.into_inner());
            g[self.me] = g[self.me].max(decoded.view);
        }
        self.inner.send(to, version, message)
    }

    fn stop(&self) {
        self.inner.stop();
    }
}

/// CLI options for `zr-bench promotion`.
#[derive(Clone, Debug)]
pub struct PromotionOptions {
    /// Target state machine size in MiB.
    pub state_mib: u64,
    /// Filesystem sync mode for replica directories.
    pub sync: SyncMode,
    /// Optional explicit directory (created and removed by the run).
    pub dir: Option<PathBuf>,
}

impl Default for PromotionOptions {
    fn default() -> Self {
        Self {
            state_mib: 1,
            sync: SyncMode::Os,
            dir: None,
        }
    }
}

/// Measured result of one `zr-bench promotion` run.
#[derive(Clone, Debug)]
pub struct PromotionResult {
    /// State size in MiB.
    pub state_mib: u64,
    /// Old primary node index killed to trigger promotion.
    pub old_primary: usize,
    /// Promoted backup node index that served the first post-kill answer.
    pub new_primary: usize,
    /// Settled view before primary kill.
    pub view_before: u64,
    /// Settled view after promotion and first accepted command.
    pub view_after: u64,
    /// Wall-clock duration from primary failure until first command accepted.
    pub time_to_first_answer: Duration,
    /// Process `VmRSS` before primary kill (Linux only).
    pub rss_before_bytes: Option<u64>,
    /// Process `VmRSS` right after promotion serves (Linux only).
    pub rss_after_bytes: Option<u64>,
    /// Process `VmHWM` peak resident memory across the run (Linux only).
    pub hwm_bytes: Option<u64>,
}

fn proc_status_bytes(field: &str) -> Option<u64> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    let kb = text.lines().find_map(|line| {
        let rest = line.strip_prefix(field)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse::<u64>().ok()
    })?;
    Some(kb * 1024)
}

fn quick_default_replica(c: &mut ReplicaConfig) {
    c.heartbeat = 50 * MS;
    c.election_timeout = 500 * MS;
    c.request_timeout = 100 * MS;
}

fn send_group_command(
    nodes: &[Option<Runtime<SlabApp>>],
    idem: u128,
    cmd: SlabCommand,
    deadline: Instant,
) -> Result<(usize, Lsn, SlabSummary), String> {
    let mut at = 0usize;
    loop {
        if Instant::now() >= deadline {
            return Err("timed out waiting for group primary to accept command".to_string());
        }
        let Some(rt) = nodes[at].as_ref() else {
            at = (at + 1) % nodes.len();
            continue;
        };
        let out = rt
            .handle()
            .command_once("slab", IdemKey(idem), cmd.clone())
            .wait_timeout(Duration::from_secs(15))
            .map_err(|_| "command call timed out".to_string())?;
        match out {
            Outcome::Accepted {
                position, reply, ..
            } => return Ok((at, position.lsn, reply)),
            Outcome::Refused(refusal) => match refusal.code {
                RefusalCode::NotLeader => {
                    if let Some(leader) = refusal.leader
                        && usize::from(leader) != at
                        && nodes.get(usize::from(leader)).is_some_and(Option::is_some)
                    {
                        at = usize::from(leader);
                    } else {
                        at = (at + 1) % nodes.len();
                        thread::sleep(Duration::from_millis(2));
                    }
                }
                RefusalCode::Overloaded | RefusalCode::Stopped | RefusalCode::ShuttingDown => {
                    at = (at + 1) % nodes.len();
                    thread::sleep(Duration::from_millis(2));
                }
                other => return Err(format!("unexpected refusal code: {other:?} ({refusal:?})")),
            },
            Outcome::Rejected(()) => return Err("unexpected SlabApp rejection".to_string()),
            other => return Err(format!("unexpected command outcome: {other:?}")),
        }
    }
}

/// Runs one 3-replica large-state promotion benchmark.
pub fn run_benchmark(opts: &PromotionOptions) -> Result<PromotionResult, String> {
    if opts.state_mib == 0 {
        return Err("--state-mib must be >= 1".to_string());
    }
    let total_bytes = usize::try_from(opts.state_mib * 1024 * 1024)
        .map_err(|_| "--state-mib exceeds addressable usize".to_string())?;

    let temp_default = if opts.dir.is_none() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Some(
            std::env::temp_dir().join(format!("zr-bench-promotion-{}-{nanos}", std::process::id())),
        )
    } else {
        None
    };
    let root = opts
        .dir
        .clone()
        .unwrap_or_else(|| temp_default.clone().expect("temp dir"));
    if fs::symlink_metadata(&root).is_ok() {
        return Err(format!("--dir {} must not already exist", root.display()));
    }
    fs::create_dir_all(&root).map_err(|e| format!("create_dir_all {}: {e}", root.display()))?;

    let res = (|| -> Result<PromotionResult, String> {
        let listeners: Vec<TcpListener> = (0..REPLICAS)
            .map(|_| TcpListener::bind("127.0.0.1:0"))
            .collect::<io::Result<_>>()
            .map_err(|e| format!("bind loopback listeners: {e}"))?;
        let peers: Vec<SocketAddr> = listeners
            .iter()
            .map(TcpListener::local_addr)
            .collect::<io::Result<_>>()
            .map_err(|e| format!("listener local_addr: {e}"))?;

        let obs = ViewObserver::new();
        let tcp_links: Vec<Arc<ObservedTcpLinks>> = listeners
            .into_iter()
            .enumerate()
            .map(|(me, listener)| {
                let inner =
                    TcpLinks::new(me as u16, listener, peers.clone(), LinkConfig::default())
                        .map_err(|e| format!("TcpLinks node {me}: {e}"))?;
                Ok(Arc::new(ObservedTcpLinks {
                    me,
                    obs: obs.clone(),
                    inner: Arc::new(inner),
                }))
            })
            .collect::<Result<_, String>>()?;

        let app = SlabApp::new();
        let std_opts = StdOptions {
            sync: opts.sync,
            ..StdOptions::default()
        };
        let mut nodes: Vec<Option<Runtime<SlabApp>>> = (0..REPLICAS)
            .map(|me| {
                let node_path = root.join(format!("node{me}"));
                let dir = StdDir::open(&node_path, std_opts)
                    .map_err(|e| format!("open {}: {e}", node_path.display()))?;
                let mut gcfg = GroupConfig::new(CLUSTER_ID, me as u16, REPLICAS as u16, PROMO_SEED);
                gcfg.new_group = true;
                gcfg.tune = quick_default_replica;
                let links: Arc<dyn PeerLinks> = tcp_links[me].clone();
                let rt = Runtime::builder(app.clone())
                    .partitions(1)
                    .configure(|cfg| {
                        cfg.snapshot_every = 100_000;
                        cfg.snapshot_on_shutdown = false;
                        cfg.follower_idle = Duration::from_millis(1);
                    })
                    .storage(DirStorage::new(dir))
                    .group(gcfg, links)
                    .start()
                    .map_err(|e| format!("start node {me}: {e}"))?;
                Ok(Some(rt))
            })
            .collect::<Result<_, String>>()?;

        // Populate target state size and a couple of probes.
        let deadline = Instant::now() + SETTLE_TIMEOUT;
        let (_, _, _) = send_group_command(
            &nodes,
            1,
            SlabCommand::Fill {
                total_bytes,
                seed: 0x0263_0000 + opts.state_mib,
            },
            deadline,
        )?;
        let (primary_before, last_lsn, expected_summary) = send_group_command(
            &nodes,
            2,
            SlabCommand::Probe {
                offset: total_bytes / 2,
                xor: 0x5A,
            },
            deadline,
        )?;

        // Wait until every replica's standby has applied both commands (1 primary
        // engine + 3 standbys = 4 copies * ops) and reports zero follower lag.
        let _ = last_lsn;
        let want_applies = (REPLICAS + 1) * (expected_summary.0 as usize);
        let catchup_deadline = Instant::now() + SETTLE_TIMEOUT;
        loop {
            let all_caught_up = app.total_applied_events() >= want_applies
                && nodes.iter().all(|slot| {
                    slot.as_ref().is_some_and(|rt| {
                        rt.handle()
                            .stats_snapshot(0)
                            .is_some_and(|s| s.followers.iter().all(|f| f.records == 0))
                    })
                });
            if all_caught_up {
                break;
            }
            if Instant::now() >= catchup_deadline {
                return Err(format!(
                    "standbys did not finish applying ({} < {want_applies})",
                    app.total_applied_events()
                ));
            }
            thread::sleep(Duration::from_millis(2));
        }

        let view_before = obs.highest_view();
        let rss_before_bytes = proc_status_bytes("VmRSS");

        // Isolate and stop the primary, freeing its engine + standby as a killed
        // process would, then start timing promotion -> first accepted answer!
        let dead_primary = nodes[primary_before].take().expect("primary present");
        obs.cut_node(primary_before);
        let t_kill = Instant::now();
        // Shut down the isolated old primary on a helper thread so its local
        // thread-join overhead never blocks client failover polling.
        let killer = thread::spawn(move || {
            dead_primary.shutdown();
        });

        let (new_primary, _, post_summary) = send_group_command(
            &nodes,
            3,
            SlabCommand::Probe {
                offset: total_bytes / 3,
                xor: 0x3C,
            },
            Instant::now() + SETTLE_TIMEOUT,
        )?;
        let time_to_first_answer = t_kill.elapsed();
        let view_after = obs.highest_view();
        let rss_after_bytes = proc_status_bytes("VmRSS");
        let hwm_bytes = proc_status_bytes("VmHWM");

        let _ = killer.join();

        if new_primary == primary_before {
            return Err("killed primary unexpectedly answered post-kill command".to_string());
        }
        if post_summary.0 != expected_summary.0 + 1 || post_summary.1 != total_bytes as u64 {
            return Err(format!(
                "promoted state summary mismatch: before={expected_summary:?}, after={post_summary:?}"
            ));
        }

        for rt in nodes.into_iter().flatten() {
            rt.shutdown();
        }

        Ok(PromotionResult {
            state_mib: opts.state_mib,
            old_primary: primary_before,
            new_primary,
            view_before,
            view_after,
            time_to_first_answer,
            rss_before_bytes,
            rss_after_bytes,
            hwm_bytes,
        })
    })();

    let _ = fs::remove_dir_all(&root);
    res
}

fn usage_text() -> &'static str {
    "\
Usage:
  zr-bench promotion [--state-mib 1|100|500] [--sync os|full] [--dir PATH]
"
}

/// CLI entry point for `zr-bench promotion`.
pub fn run_cli<I: IntoIterator<Item = String>>(args: I) -> i32 {
    let mut opts = PromotionOptions::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", usage_text());
                return 0;
            }
            "--state-mib" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --state-mib");
                    return 2;
                };
                let Ok(n) = v.replace('_', "").parse::<u64>() else {
                    eprintln!("invalid --state-mib: {v}");
                    return 2;
                };
                opts.state_mib = n;
            }
            "--sync" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --sync");
                    return 2;
                };
                opts.sync = match v.as_str() {
                    "os" => SyncMode::Os,
                    "full" => SyncMode::Full,
                    _ => {
                        eprintln!("invalid --sync {v}; expected os or full");
                        return 2;
                    }
                };
            }
            "--dir" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --dir");
                    return 2;
                };
                opts.dir = Some(PathBuf::from(v));
            }
            other => {
                eprintln!("unknown argument: {other}\n{}", usage_text());
                return 2;
            }
        }
    }

    match run_benchmark(&opts) {
        Ok(r) => {
            let view_changes = r.view_after.saturating_sub(r.view_before);
            let answer_ms = r.time_to_first_answer.as_secs_f64() * 1_000.0;
            println!(
                "promotion: state_mib={} old_primary={} new_primary={} view_before={} view_after={} view_changes={} time_to_first_answer_ms={answer_ms:.2}",
                r.state_mib,
                r.old_primary,
                r.new_primary,
                r.view_before,
                r.view_after,
                view_changes,
            );
            if let (Some(rb), Some(ra), Some(hwm)) =
                (r.rss_before_bytes, r.rss_after_bytes, r.hwm_bytes)
            {
                println!(
                    "  vm_rss_before_mib={:.2} vm_rss_after_mib={:.2} vm_hwm_peak_mib={:.2}",
                    rb as f64 / (1024.0 * 1024.0),
                    ra as f64 / (1024.0 * 1024.0),
                    hwm as f64 / (1024.0 * 1024.0),
                );
            }
            if view_changes != 1 {
                eprintln!(
                    "expected exactly 1 view change during promotion, observed {view_changes}"
                );
                return 1;
            }
            0
        }
        Err(err) => {
            eprintln!("promotion failed: {err}");
            1
        }
    }
}
