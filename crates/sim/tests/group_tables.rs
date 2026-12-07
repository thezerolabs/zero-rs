//! Deterministic fault-injected simulation of a 3-replica group serving an
//! application with tables (`Shelf`), standby readers (`Readers`), delayed and
//! stale loads across view changes, uncommitted rollbacks, crashes with torn or
//! dropped unsynced writes, disk loss, and peer snapshot installation.
//!
//! Every acknowledged reply, query answer, standby table, snapshot, and held
//! reader view (including views kept across view changes, crashes, and snapshot
//! installations) is checked against a reference `Core<Shelf>` replayed from
//! the group's settled committed log at that exact position.

mod common;

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use common::{each, one_seed, seeds};
use zr_base::Rng;
use zr_cluster::{Bounded, Config, DiskOp, Message, OpenReader, Output, ReadPoint, Replica, Role};
use zr_core::{
    App, CodecCtx, DecodeOutcome, IdemKey, KeyRange, Lsn, Nanos, Position, SnapshotStore,
    StateVersion, TableId, TableKind, Timestamp,
};
use zr_engine::{
    Caller, Core, EngineConfig, Follower, LoadJob, Member, Outcome, Replica as Standby, Residency,
};
use zr_io::{Clock, Faults, SimClock, SimDisk};
use zr_state::{
    ExpiredReason, Page, ReadError, Reader, ReaderSettings, Readers, TablesVersion, View,
};
use zr_store::FileSnapshotStore;
use zr_store::batches::{BatchReader, BatchStore};
use zr_testkit::shelf::{Answer, COUNTS, Command, ITEMS, Query, Shelf, TAGS};

const N: usize = 3;
const ITEMS_SPACE: u64 = 16;
const COUNTERS_SPACE: u64 = 4;
const MS: Nanos = 1_000_000;
const SNAP_EVERY: u64 = 12;

fn item_key(n: u64) -> Vec<u8> {
    format!("item-{n:02}").into_bytes()
}

fn counter_key(n: u64) -> Vec<u8> {
    format!("cnt-{n:02}").into_bytes()
}

fn tag_key(n: u64) -> Vec<u8> {
    format!("tag-{n:02}").into_bytes()
}

fn replica_cfg(seed: u64, me: usize) -> Config {
    let mut c = Config::new(91, 0, me as u16, N as u16, seed ^ (me as u64 + 1));
    c.heartbeat = 20 * MS;
    c.election_timeout = 180 * MS;
    c.request_timeout = 40 * MS;
    c.pipeline = 8;
    c.max_batches = 48;
    c.release_step = 4;
    c.catch_up_room = Some(0);
    c
}

fn engine_cfg() -> EngineConfig {
    EngineConfig {
        state_table_bytes: 2 << 20,
        pin_bytes: 4 << 20,
        loads_max: 16,
        load_wait_ms: 5_000,
        ..EngineConfig::default()
    }
}

fn make_disk(seed: u64, clock: SimClock) -> SimDisk {
    let d = SimDisk::new(seed, clock);
    let faults = match seed % 3 {
        0 => Faults {
            latency: (0, 0),
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        },
        1 => Faults {
            latency: (0, 0),
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..Faults::default()
        },
        _ => Faults {
            latency: (0, 0),
            ..Faults::default()
        },
    };
    d.set_faults(faults);
    d
}

struct InFlightLoad {
    generation: u64,
    job: LoadJob,
    due: Nanos,
}

struct HeldView {
    view: View,
    position: Lsn,
    snapshot: BTreeMap<Vec<u8>, Vec<u8>>,
    counters: BTreeMap<Vec<u8>, i128>,
}

struct Node {
    store: BatchStore,
    replica: Replica,
    member: Member<Shelf, u64>,
    standby: Standby<Shelf>,
    open: OpenReader,
    residency: Arc<Residency>,
    readers: Readers,
    reader: Reader,
    slot: Arc<dyn StateVersion>,
    kinds: Arc<[(TableId, TableKind)]>,
    engine_gen: u64,
    next_gen: u64,
    disk_ops: VecDeque<DiskOp>,
    loads: Vec<InFlightLoad>,
    held: Vec<HeldView>,
    out: Vec<Output>,
}

struct Packet {
    to: usize,
    due: Nanos,
    message: Message,
}

#[derive(Default, Debug)]
struct Tally {
    accepted: u64,
    rejected: u64,
    refused: u64,
    answers: u64,
    loads_run: u64,
    stale_loads_discarded: u64,
    promotions: u64,
    step_downs: u64,
    crashes: u64,
    disk_losses: u64,
    snapshots_installed: u64,
    views_checked: u64,
    forgotten: u64,
}

#[derive(Clone)]
struct PendingReq {
    node: usize,
    query: Option<Query>,
}

struct RecordedReply {
    position: Lsn,
    reply: u64,
    duplicate: bool,
}

struct RecordedAnswer {
    position: Lsn,
    query: Query,
    answer: Answer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TableDump {
    items: BTreeMap<Vec<u8>, Vec<u8>>,
    tags: BTreeMap<Vec<u8>, Vec<u8>>,
    counters: BTreeMap<Vec<u8>, i128>,
}

struct Cluster {
    app: Arc<Shelf>,
    kinds: Arc<[(TableId, TableKind)]>,
    rng: Rng,
    clock: Arc<SimClock>,
    disks: Vec<SimDisk>,
    nodes: Vec<Option<Node>>,
    packets: Vec<Packet>,
    cut: [bool; N],
    /// Replica that lost its disk and has not yet finished re-anchoring on
    /// disk; a second replica never loses its disk simultaneously (`f = 1`).
    disk_lost: Option<usize>,
    drop_packets: bool,
    /// Ground truth of every committed record body observed on any replica,
    /// keyed by LSN (checked for agreement if seen more than once).
    committed_log: BTreeMap<Lsn, Vec<u8>>,
    /// Highest commit point observed on any replica in the group. After a
    /// crash/reboot a replica's durable snapshot may sit ahead of its own
    /// superblock's persisted commit point until peers catch it up, while
    /// still never exceeding the group's committed prefix.
    max_commit: Lsn,
    pending: BTreeMap<u64, PendingReq>,
    replies: Vec<RecordedReply>,
    answers: Vec<RecordedAnswer>,
    /// Views saved for post-run verification against the exact replayed
    /// reference at `position`.
    checked_views: Vec<(Lsn, TableDump)>,
    next_token: u64,
    next_idem: u128,
    seed: u64,
    tally: Tally,
}

fn open_standby(
    app: &Arc<Shelf>,
    disk: &SimDisk,
    open: &OpenReader,
    point: &ReadPoint,
    prev: Option<&mut Standby<Shelf>>,
) -> Standby<Shelf> {
    let mut snaps = FileSnapshotStore::open(disk.dir("snap"), 2).unwrap();
    let latest = snaps.latest().unwrap();
    let before: Vec<Lsn> = match &latest {
        Some((lsn, _)) => snaps.held().into_iter().rev().filter(|h| h < lsn).collect(),
        None => Vec::new(),
    };
    let core = match latest {
        Some((lsn, bytes)) => match prev {
            Some(old) => old.restore_core(lsn, &bytes).unwrap(),
            None => Core::restore(app.clone(), 0, 1024, 1 << 20, lsn, &bytes).unwrap(),
        },
        None => Core::new(app.clone(), 0, 1024, 1 << 20),
    };
    assert!(
        core.tables_version().is_some(),
        "restored snapshot must carry tables"
    );
    let reader = Box::new(Bounded::new(open().unwrap(), point.clone()));
    let mut standby = Standby::new(core, reader, Box::new(snaps), SNAP_EVERY);
    for older in before {
        if standby.set_older(older).unwrap() {
            break;
        }
    }
    standby
}

fn scan_version(version: &dyn StateVersion, table: TableId) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    let done = version
        .range(table, KeyRange::all(), usize::MAX, &mut |k, v| {
            out.insert(k.to_vec(), v.to_vec());
        })
        .unwrap();
    assert!(done);
    out
}

fn scan_counters(version: &dyn StateVersion) -> BTreeMap<Vec<u8>, i128> {
    let mut out = BTreeMap::new();
    let mut buf = Vec::new();
    for c in 0..COUNTERS_SPACE {
        let k = counter_key(c);
        buf.clear();
        if version.get(COUNTS, &k, &mut buf).unwrap() {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&buf[..16]);
            out.insert(k, i128::from_le_bytes(raw));
        }
    }
    out
}

fn read_view_state(view: &View) -> Result<TableDump, ReadError> {
    let mut items = BTreeMap::new();
    let mut page = Page::new(8, 4096);
    let mut after: Option<Vec<u8>> = None;
    loop {
        let done = view.scan(ITEMS, KeyRange::all(), after.as_deref(), &mut page)?;
        for (k, v) in page.iter() {
            items.insert(k.to_vec(), v.to_vec());
        }
        if done {
            break;
        }
        after = page.last_key().map(<[u8]>::to_vec);
    }
    let mut tags = BTreeMap::new();
    let mut buf = Vec::new();
    for t in 0..8u64 {
        let k = tag_key(t);
        buf.clear();
        if view.get(TAGS, &k, &mut buf)? {
            tags.insert(k, buf.clone());
        }
    }
    let mut counters = BTreeMap::new();
    let mut lanes = [0i128; 1];
    for c in 0..COUNTERS_SPACE {
        let k = counter_key(c);
        if view.count(COUNTS, &k, &mut lanes)? {
            counters.insert(k, lanes[0]);
        }
    }
    Ok(TableDump {
        items,
        tags,
        counters,
    })
}

impl Cluster {
    fn new(seed: u64) -> Cluster {
        let app = Arc::new(Shelf::new());
        let kinds = TablesVersion::kinds(app.tables());
        let clock = Arc::new(SimClock::new(1_000_000_000));
        let disks: Vec<SimDisk> = (0..N)
            .map(|i| {
                let d = make_disk(
                    seed.wrapping_mul(31).wrapping_add(i as u64),
                    (*clock).clone(),
                );
                BatchStore::format(&*d.dir("log"), d.dir("meta"), 91, 0).unwrap();
                d
            })
            .collect();
        let mut c = Cluster {
            app,
            kinds,
            rng: Rng::new(seed ^ 0x9e37_79b9),
            clock,
            disks,
            nodes: (0..N).map(|_| None).collect(),
            packets: Vec::new(),
            cut: [false; N],
            disk_lost: None,
            drop_packets: true,
            committed_log: BTreeMap::new(),
            max_commit: Lsn::ZERO,
            pending: BTreeMap::new(),
            replies: Vec::new(),
            answers: Vec::new(),
            checked_views: Vec::new(),
            next_token: 1,
            next_idem: 1,
            seed,
            tally: Tally::default(),
        };
        for i in 0..N {
            c.boot(i);
        }
        c
    }

    fn boot(&mut self, i: usize) {
        let d = &self.disks[i];
        let log = d.dir("log");
        let meta = d.dir("meta");
        let snap = d.dir("snap");
        let (mut store, boot, _) = BatchStore::boot(log.clone(), meta).unwrap();
        store.keep_snapshots(snap).unwrap();
        let open = BatchReader::opener(log);
        let now = self.clock.now();
        let mut out = Vec::new();
        let replica = Replica::new(replica_cfg(self.seed, i), boot, now, &mut out).unwrap();
        let point = ReadPoint::new();
        let cfg = engine_cfg();
        let residency = Arc::new(Residency::for_config(
            self.app.tables(),
            cfg.state_table_bytes,
        ));
        let mut member = Member::new(cfg, point.clone(), open.clone());
        member.set_residency(Arc::clone(&residency));
        let standby = open_standby(&self.app, d, &open, &point, None);
        let initial = standby.core().tables_version().unwrap();
        let mut rcfg = ReaderSettings::default();
        rcfg.slots = 16;
        rcfg.view_hold = Duration::from_secs(30);
        rcfg.scan_hold = Duration::from_secs(60);
        rcfg.export_hold = Duration::from_secs(60);
        rcfg.view_check = Duration::from_millis(5);
        rcfg.view_bytes = 32 << 20;
        let readers = Readers::new(rcfg, self.clock.clone());
        readers
            .publish(
                Arc::new(TablesVersion::new(initial.clone(), self.kinds.clone())),
                now,
            )
            .ok();
        let reader = readers.reader();
        self.nodes[i] = Some(Node {
            store,
            replica,
            member,
            standby,
            open,
            residency,
            readers,
            reader,
            slot: initial,
            kinds: self.kinds.clone(),
            engine_gen: 0,
            next_gen: 0,
            disk_ops: VecDeque::new(),
            loads: Vec::new(),
            held: Vec::new(),
            out,
        });
        self.sync_node(i);
    }

    fn crash(&mut self, i: usize, lose_disk: bool) {
        if let Some(node) = self.nodes[i].take() {
            node.readers.close();
            // Any view held before crash must immediately see Closed.
            for h in &node.held {
                let mut buf = Vec::new();
                match h.view.get(ITEMS, &item_key(0), &mut buf) {
                    Err(ReadError::Expired(e)) => assert_eq!(e.reason, ExpiredReason::Closed),
                    other => panic!(
                        "seed {}: expected Closed on crash, got {other:?}",
                        self.seed
                    ),
                }
            }
            self.pending.retain(|_, req| req.node != i);
            self.tally.crashes += 1;
        }
        if lose_disk {
            let new_seed = self.rng.next_u64();
            self.disks[i] = make_disk(new_seed, (*self.clock).clone());
            self.tally.disk_losses += 1;
        } else {
            self.disks[i].crash();
        }
    }

    fn publish_version(node: &mut Node, version: Arc<dyn StateVersion>, now: Nanos) {
        if version.position() <= node.slot.position() {
            return;
        }
        node.slot = version.clone();
        let _ = node.readers.publish(
            Arc::new(TablesVersion::new(version.clone(), node.kinds.clone())),
            now,
        );
        if let Some(engine) = node.member.engine_mut() {
            drop(engine.take_version(version));
        }
    }

    fn record_committed(&mut self, i: usize) {
        let Some(node) = self.nodes[i].as_ref() else {
            return;
        };
        if node.replica.commit() > self.max_commit {
            self.max_commit = node.replica.commit();
        }
        let readable = node.replica.readable();
        let base = node.replica.base();
        let start = base.next();
        if start > readable {
            return;
        }
        let Ok(mut reader) = (node.open)() else {
            return;
        };
        let mut cursor = start;
        while cursor <= readable {
            if self.committed_log.contains_key(&cursor) {
                cursor = cursor.next();
                continue;
            }
            let max = (readable.0 - cursor.0 + 1).min(64) as usize;
            let mut progressed = false;
            let _ = reader.read(cursor, max, &mut |lsn, payload| {
                progressed = true;
                if let Some(prev) = self.committed_log.get(&lsn) {
                    assert_eq!(
                        prev.as_slice(),
                        payload,
                        "seed {}: committed record diverged at {lsn}",
                        self.seed
                    );
                } else {
                    self.committed_log.insert(lsn, payload.to_vec());
                }
                cursor = lsn.next();
                Ok(())
            });
            if !progressed {
                break;
            }
        }
    }

    fn sync_node(&mut self, i: usize) {
        let now = self.clock.now();
        let mut installed = false;
        let mut send_packets = Vec::new();
        {
            let Some(node) = self.nodes[i].as_mut() else {
                return;
            };
            node.member.set_time(Timestamp(now));
            let had = node.engine_gen != 0;
            node.member
                .after(&mut node.replica, &mut node.out, &mut |_, _| {});
            for output in node.out.drain(..) {
                match output {
                    Output::Send { to, message } => {
                        send_packets.push((usize::from(to), message));
                    }
                    Output::Disk(op) => node.disk_ops.push_back(op),
                    Output::Installed { .. } => installed = true,
                    Output::Committed { .. }
                    | Output::ReadReady { .. }
                    | Output::ReadFailed { .. }
                    | Output::Role { .. }
                    | Output::Members { .. }
                    | Output::Proposed { .. }
                    | Output::HandOut { .. }
                    | Output::Retired { .. } => {}
                }
            }
            if had && node.member.engine().is_none() {
                node.engine_gen = 0;
                node.residency.clear();
                while node.member.take_retired().is_some() {}
                while node.member.take_spent().is_some() {}
                self.tally.step_downs += 1;
            }
            if installed || node.standby.core().applied() < node.replica.base() {
                let standby = open_standby(
                    &self.app,
                    &self.disks[i],
                    &node.open,
                    node.member.point(),
                    Some(&mut node.standby),
                );
                let ver = standby.core().tables_version().unwrap();
                node.standby = standby;
                Self::publish_version(node, ver, now);
                self.tally.snapshots_installed += 1;
            }
            // Step the standby over committed batches.
            for _ in 0..8 {
                if !matches!(node.standby.step(), Ok(true)) {
                    break;
                }
            }
            let _ = node.standby.release(Lsn(u64::MAX));
            node.replica.snapshot_saved(node.standby.newest());
            let wanted = node.member.point().release_wanted();
            node.replica
                .release(now, Lsn(wanted.0.saturating_sub(1)), &mut node.out);
            for output in node.out.drain(..) {
                if let Output::Disk(op) = output {
                    node.disk_ops.push_back(op);
                }
            }
            if self.rng.chance(1, 2)
                && let Some(ver) = node.standby.core().publish_tables()
            {
                Self::publish_version(node, ver, now);
            }
            node.readers.housekeep(now);

            // Promote (or rebuild) when ready and standby has caught up to head.
            if let Some(head) = node.member.wants_core(&node.replica) {
                for _ in 0..64 {
                    if node.standby.core().applied() >= head
                        || !matches!(node.standby.step(), Ok(true))
                    {
                        break;
                    }
                }
                if node.standby.core().applied() == head
                    && let Ok(Some(copy)) = node.standby.core().duplicate()
                {
                    if let Some(ver) = copy.tables_version() {
                        // Mirror runtime `slot_or_note`: update loader slot before promote.
                        Self::publish_version(node, ver, now);
                    }
                    if let Ok(true) = node.member.promote(&node.replica, copy, ()) {
                        node.next_gen += 1;
                        node.engine_gen = node.next_gen;
                        self.tally.promotions += 1;
                        node.member
                            .after(&mut node.replica, &mut node.out, &mut |_, _| {});
                        for output in node.out.drain(..) {
                            match output {
                                Output::Send { to, message } => {
                                    send_packets.push((usize::from(to), message));
                                }
                                Output::Disk(op) => node.disk_ops.push_back(op),
                                _ => {}
                            }
                        }
                    }
                }
            }

            // Collect new load jobs from the engine and delay them slightly so
            // view changes frequently catch loads in flight.
            if let Some(engine) = node.member.engine_mut() {
                drop(engine.retired());
                while let Some(job) = engine.next_load() {
                    let delay = self.rng.range(MS, 25 * MS);
                    node.loads.push(InFlightLoad {
                        generation: node.engine_gen,
                        job,
                        due: now + delay,
                    });
                }
                while engine.spent().is_some() {}
            }

            // Drain outcomes.
            while let Some((token, outcome)) = node.member.next_outcome() {
                let req = self.pending.remove(&token);
                match outcome {
                    Outcome::Accepted {
                        position,
                        reply,
                        duplicate,
                    } => {
                        assert!(
                            position.lsn <= node.replica.commit(),
                            "seed {}: accepted at {} before commit {}",
                            self.seed,
                            position.lsn,
                            node.replica.commit()
                        );
                        self.replies.push(RecordedReply {
                            position: position.lsn,
                            reply,
                            duplicate,
                        });
                        self.tally.accepted += 1;
                    }
                    Outcome::Rejected { .. } => self.tally.rejected += 1,
                    Outcome::Refused(_) => self.tally.refused += 1,
                    Outcome::Answer { position, answer } => {
                        if let Some(PendingReq {
                            query: Some(query), ..
                        }) = req
                        {
                            self.answers.push(RecordedAnswer {
                                position: position.lsn,
                                query,
                                answer,
                            });
                            self.tally.answers += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
        for (to, message) in send_packets {
            if self.cut[i] || self.cut[to] {
                continue;
            }
            if self.drop_packets && self.rng.chance(1, 20) {
                continue;
            }
            let delay = self.rng.range(MS / 2, 15 * MS);
            self.packets.push(Packet {
                to,
                due: now + delay,
                message,
            });
        }
        self.record_committed(i);
    }

    fn run_due_loads(&mut self, i: usize, force: bool) {
        let now = self.clock.now();
        let Some(node) = self.nodes[i].as_mut() else {
            return;
        };
        let mut idx = 0;
        let mut delivered = false;
        while idx < node.loads.len() {
            if !force && node.loads[idx].due > now {
                idx += 1;
                continue;
            }
            let mut inflight = node.loads.swap_remove(idx);
            // Run against current slot even for stale jobs (mirrors a loader
            // finishing just after a view change), then filter by generation.
            let version = node.slot.clone();
            inflight.job.run(version.as_ref());
            if inflight.generation != node.engine_gen || node.member.engine().is_none() {
                self.tally.stale_loads_discarded += 1;
                continue;
            }
            node.member.engine_mut().unwrap().loaded(inflight.job);
            self.tally.loads_run += 1;
            delivered = true;
        }
        if delivered {
            self.sync_node(i);
        }
        if let Some(node) = self.nodes[i].as_mut()
            && self.rng.chance(1, 10)
            && node.loads.is_empty()
            && let Some(engine) = node.member.engine_mut()
            && engine.forget()
        {
            self.tally.forgotten += 1;
        }
    }

    fn sample_reader(&mut self, i: usize) {
        let Some(node) = self.nodes[i].as_mut() else {
            return;
        };
        // Re-read any held views and assert their snapshot never mutates.
        let mut idx = 0;
        while idx < node.held.len() {
            let keep = self.rng.chance(3, 4);
            match read_view_state(&node.held[idx].view) {
                Ok(dump) => {
                    assert_eq!(
                        dump.items, node.held[idx].snapshot,
                        "seed {}: held view at {} changed items",
                        self.seed, node.held[idx].position
                    );
                    assert_eq!(
                        dump.counters, node.held[idx].counters,
                        "seed {}: held view at {} changed counters",
                        self.seed, node.held[idx].position
                    );
                    self.tally.views_checked += 1;
                }
                Err(ReadError::Expired(_)) => {
                    node.held.swap_remove(idx);
                    continue;
                }
                Err(other) => panic!("seed {}: unexpected view error: {other:?}", self.seed),
            }
            if !keep {
                node.held.swap_remove(idx);
            } else {
                idx += 1;
            }
        }
        if node.held.len() < 4
            && let Ok(view) = node.reader.view()
        {
            let pos = view.position();
            if let Ok(dump) = read_view_state(&view) {
                assert!(
                    pos <= self.max_commit,
                    "seed {}: reader view at {} exceeds group commit {}",
                    self.seed,
                    pos,
                    self.max_commit
                );
                let snapshot = dump.items.clone();
                let counters = dump.counters.clone();
                self.checked_views.push((pos, dump));
                node.held.push(HeldView {
                    view,
                    position: pos,
                    snapshot,
                    counters,
                });
                self.tally.views_checked += 1;
            }
        }
    }

    fn offer_random(&mut self) {
        let primary = (0..N)
            .filter(|&i| {
                self.nodes[i].as_ref().is_some_and(|n| {
                    n.replica.role() == Role::Primary && n.member.engine().is_some()
                })
            })
            .max_by_key(|&i| self.nodes[i].as_ref().unwrap().replica.view());
        let Some(target) = primary else {
            return;
        };
        let token = self.next_token;
        self.next_token += 1;
        let now = self.clock.now();
        if self.rng.chance(1, 4) {
            let query = match self.rng.below(4) {
                0 => Query::Item(item_key(self.rng.below(ITEMS_SPACE))),
                1 => Query::Tag(tag_key(self.rng.below(8))),
                2 => Query::Count(counter_key(self.rng.below(COUNTERS_SPACE))),
                _ => {
                    let from = self.rng.below(ITEMS_SPACE);
                    let to = from + 1 + self.rng.below(ITEMS_SPACE);
                    Query::Scan(item_key(from), item_key(to))
                }
            };
            let node = self.nodes[target].as_mut().unwrap();
            node.member.query(
                &mut node.replica,
                now,
                token,
                &Caller::key(b"k"),
                None,
                query.clone(),
                &mut node.out,
            );
            self.pending.insert(
                token,
                PendingReq {
                    node: target,
                    query: Some(query),
                },
            );
        } else {
            self.next_idem += 1;
            let a = item_key(self.rng.below(ITEMS_SPACE));
            let cmd = match self.rng.below(10) {
                0 | 1 => Command::Put {
                    item: a,
                    value: self.rng.range(1, 500).to_le_bytes().to_vec(),
                },
                2 | 3 => Command::Bump { item: a },
                4 => Command::Take { item: a },
                5 => {
                    let from = self.rng.below(ITEMS_SPACE);
                    let to = from + 1 + self.rng.below(5);
                    Command::Clear {
                        from: item_key(from),
                        to: item_key(to),
                    }
                }
                6 | 7 => {
                    let from = self.rng.below(ITEMS_SPACE);
                    let to = from + 1 + self.rng.below(ITEMS_SPACE);
                    Command::Sum {
                        from: item_key(from),
                        to: item_key(to),
                        tag: tag_key(self.rng.below(8)),
                    }
                }
                8 => Command::Add {
                    counter: counter_key(self.rng.below(COUNTERS_SPACE)),
                    n: self.rng.range(1, 40) as i64 - 20,
                },
                _ => Command::Copy {
                    item: a,
                    tag: tag_key(self.rng.below(8)),
                },
            };
            let node = self.nodes[target].as_mut().unwrap();
            node.member.command(
                token,
                &Caller::key(b"k"),
                Some(IdemKey(self.next_idem)),
                cmd,
            );
            self.pending.insert(
                token,
                PendingReq {
                    node: target,
                    query: None,
                },
            );
        }
        self.sync_node(target);
    }

    fn step_once(&mut self, faults: bool) {
        self.clock.advance(5 * MS);
        let now = self.clock.now();

        // Deliver due network packets.
        let mut ready = Vec::new();
        let mut idx = 0;
        while idx < self.packets.len() {
            if self.packets[idx].due <= now {
                ready.push(self.packets.swap_remove(idx));
            } else {
                idx += 1;
            }
        }
        for pkt in ready {
            if self.cut[pkt.to] {
                continue;
            }
            if let Some(node) = self.nodes[pkt.to].as_mut() {
                node.replica.receive(now, pkt.message, &mut node.out);
                self.sync_node(pkt.to);
            }
        }

        // Run one disk op per live node.
        for i in 0..N {
            let op = self.nodes[i].as_mut().and_then(|n| n.disk_ops.pop_front());
            if let Some(op) = op {
                let node = self.nodes[i].as_mut().unwrap();
                let done = node.store.run(op);
                node.replica.disk_done(now, done, &mut node.out);
                self.sync_node(i);
            }
        }

        // Tick replicas and run due loads.
        for i in 0..N {
            if let Some(node) = self.nodes[i].as_mut() {
                node.replica.tick(now, &mut node.out);
                self.sync_node(i);
            }
            self.run_due_loads(i, !faults);
            if self.rng.chance(1, 6) {
                self.sample_reader(i);
            }
        }

        if faults {
            let up = self.nodes.iter().filter(|n| n.is_some()).count();
            if self.rng.chance(1, 2) {
                self.offer_random();
            }
            // Inject occasional isolation, crash/restart, or single-node disk loss
            // while always keeping a majority recoverable.
            if self.rng.chance(1, 90) {
                let target = self.rng.below(N as u64) as usize;
                let cut_count = self.cut.iter().filter(|&&c| c).count();
                if self.cut[target] {
                    self.cut[target] = false;
                } else if cut_count == 0 && up == N {
                    self.cut[target] = true;
                }
            }
            if let Some(lost) = self.disk_lost
                && self.nodes[lost].as_ref().is_some_and(|n| {
                    n.replica.settled() && n.disk_ops.is_empty() && n.replica.view() > 0
                })
            {
                self.disk_lost = None;
            }
            let all_joined = self.nodes.iter().all(|n| {
                n.as_ref()
                    .is_some_and(|n| matches!(n.replica.role(), Role::Primary | Role::Backup))
            });
            if self.rng.chance(1, 140) && all_joined && self.cut.iter().all(|&c| !c) {
                let target = self.rng.below(N as u64) as usize;
                let lose_disk =
                    self.rng.chance(1, 3) && self.disk_lost.is_none_or(|lost| lost == target);
                if lose_disk {
                    self.disk_lost = Some(target);
                }
                self.crash(target, lose_disk);
            }
            if self.rng.chance(1, 45) {
                for i in 0..N {
                    if self.nodes[i].is_none() {
                        self.boot(i);
                        break;
                    }
                }
            }
        }
    }

    fn settle(&mut self) {
        self.cut = [false; N];
        self.drop_packets = false;
        for i in 0..N {
            if self.nodes[i].is_none() {
                self.boot(i);
            }
        }
        for _ in 0..4_000 {
            self.step_once(false);
            let primary = (0..N)
                .filter(|&i| {
                    self.nodes[i].as_ref().is_some_and(|n| {
                        n.replica.role() == Role::Primary && n.member.engine().is_some()
                    })
                })
                .max_by_key(|&i| self.nodes[i].as_ref().unwrap().replica.view());
            let Some(p) = primary else {
                continue;
            };
            let p_node = self.nodes[p].as_ref().unwrap();
            let head = p_node.replica.head();
            let view = p_node.replica.view();
            let settled = self.nodes.iter().all(|n| {
                let Some(n) = n.as_ref() else {
                    return false;
                };
                n.replica.settled()
                    && n.replica.view() == view
                    && n.replica.head() == head
                    && n.replica.commit() == head
                    && n.loads.is_empty()
                    && n.standby.core().applied() == head
            });
            if settled {
                // Force every standby to publish its final committed position.
                let now = self.clock.now();
                for i in 0..N {
                    let node = self.nodes[i].as_mut().unwrap();
                    if let Some(ver) = node.standby.core().publish_tables() {
                        Self::publish_version(node, ver, now);
                    }
                    self.sample_reader(i);
                }
                return;
            }
        }
        let summary: Vec<String> = self
            .nodes
            .iter()
            .enumerate()
            .map(|(i, n)| match n {
                Some(n) => format!(
                    "n{i}(role={:?} v={} base={} commit={} read={} head={} applied={} snap={} settled={} disk={} loads={})",
                    n.replica.role(),
                    n.replica.view(),
                    n.replica.base(),
                    n.replica.commit(),
                    n.replica.readable(),
                    n.replica.head(),
                    n.standby.core().applied(),
                    n.standby.newest(),
                    n.replica.settled(),
                    n.disk_ops.len(),
                    n.loads.len(),
                ),
                None => format!("n{i}(down)"),
            })
            .collect();
        panic!(
            "seed {}: cluster never settled (tally={:?}): {}",
            self.seed,
            self.tally,
            summary.join(", ")
        );
    }

    fn verify_against_oracle(&self) {
        let head = self.nodes[0].as_ref().unwrap().replica.head();
        // Verify we have every single committed record from 1..=head.
        for lsn in 1..=head.0 {
            assert!(
                self.committed_log.contains_key(&Lsn(lsn)),
                "seed {}: missing committed record at {lsn} (head={head})",
                self.seed
            );
        }
        let mut by_pos: BTreeMap<Lsn, TableDump> = BTreeMap::new();
        let mut oracle = Core::new(self.app.clone(), 0, 1024, 1 << 20);
        let v0 = oracle.tables_version().unwrap();
        by_pos.insert(
            Lsn::ZERO,
            TableDump {
                items: scan_version(v0.as_ref(), ITEMS),
                tags: scan_version(v0.as_ref(), TAGS),
                counters: scan_counters(v0.as_ref()),
            },
        );
        for lsn in 1..=head.0 {
            let payload = &self.committed_log[&Lsn(lsn)];
            oracle.apply_record(Lsn(lsn), payload).unwrap();
            let v = oracle
                .publish_tables()
                .unwrap_or_else(|| oracle.tables_version().unwrap());
            by_pos.insert(
                Lsn(lsn),
                TableDump {
                    items: scan_version(v.as_ref(), ITEMS),
                    tags: scan_version(v.as_ref(), TAGS),
                    counters: scan_counters(v.as_ref()),
                },
            );
        }

        // Check every recorded Accepted reply against its committed record.
        for rec in &self.replies {
            assert!(
                rec.position <= head,
                "seed {}: accepted reply at {} past head {head}",
                self.seed,
                rec.position
            );
            let payload = &self.committed_log[&rec.position];
            let view = zr_core::record::RecordView::parse(payload).unwrap();
            let cctx = CodecCtx::new(
                0,
                view.key,
                Position {
                    partition: 0,
                    lsn: rec.position,
                },
            );
            let DecodeOutcome::Value(stored) = self.app.decode_reply(view.reply, &cctx).unwrap()
            else {
                panic!("unexpected erased reply at {}", rec.position);
            };
            assert_eq!(
                rec.reply, stored,
                "seed {}: reply mismatch at {} (dup={})",
                self.seed, rec.position, rec.duplicate
            );
        }

        // Check every recorded linearizable Query answer at its exact position.
        for ans in &self.answers {
            let dump = &by_pos[&ans.position];
            match (&ans.query, &ans.answer) {
                (Query::Item(k), Answer::Value(got)) => {
                    assert_eq!(
                        got.as_ref(),
                        dump.items.get(k),
                        "seed {} at {}",
                        self.seed,
                        ans.position
                    );
                }
                (Query::Tag(k), Answer::Value(got)) => {
                    assert_eq!(
                        got.as_ref(),
                        dump.tags.get(k),
                        "seed {} at {}",
                        self.seed,
                        ans.position
                    );
                }
                (Query::Count(k), Answer::Count(got)) => {
                    let want = dump.counters.get(k).copied().unwrap_or(0);
                    assert_eq!(*got, want, "seed {} at {}", self.seed, ans.position);
                }
                (Query::Scan(from, to), Answer::Rows(got)) => {
                    let want: Vec<_> = dump
                        .items
                        .iter()
                        .filter(|(k, _)| {
                            k.as_slice() >= from.as_slice() && k.as_slice() < to.as_slice()
                        })
                        .take(zr_testkit::shelf::SUM_LIMIT)
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    assert_eq!(*got, want, "seed {} at {}", self.seed, ans.position);
                }
                other => panic!("seed {}: query/answer shape mismatch: {other:?}", self.seed),
            }
        }

        // Check every sampled Reader View at its exact committed position.
        for (pos, dump) in &self.checked_views {
            assert_eq!(
                dump, &by_pos[pos],
                "seed {}: reader view diverged at {pos}",
                self.seed
            );
        }

        // Every replica's standby and reader at `head` match the oracle.
        let want = &by_pos[&head];
        for (i, node) in self.nodes.iter().enumerate() {
            let node = node.as_ref().unwrap();
            assert_eq!(
                *node.standby.core().state(),
                *oracle.state(),
                "node {i} state"
            );
            let ver = node.standby.core().tables_version().unwrap();
            assert_eq!(ver.position(), head);
            let got_standby = TableDump {
                items: scan_version(ver.as_ref(), ITEMS),
                tags: scan_version(ver.as_ref(), TAGS),
                counters: scan_counters(ver.as_ref()),
            };
            assert_eq!(&got_standby, want, "node {i} standby");
            let v = node.reader.view().unwrap();
            assert_eq!(v.position(), head);
            assert_eq!(&read_view_state(&v).unwrap(), want, "node {i} reader");
        }
    }
}

fn run_seed(seed: u64, steps: u64) -> Tally {
    let mut cluster = Cluster::new(seed);
    for _ in 0..steps {
        cluster.step_once(true);
    }
    cluster.settle();
    cluster.verify_against_oracle();
    cluster.tally
}

#[test]
fn simulated_group_tables_and_readers_match_oracle_across_faults() {
    let results = each(seeds(100, 12), |seed| run_seed(seed, 1_400));
    if one_seed() {
        return;
    }
    let mut sum = Tally::default();
    for r in results {
        sum.accepted += r.accepted;
        sum.rejected += r.rejected;
        sum.refused += r.refused;
        sum.answers += r.answers;
        sum.loads_run += r.loads_run;
        sum.stale_loads_discarded += r.stale_loads_discarded;
        sum.promotions += r.promotions;
        sum.step_downs += r.step_downs;
        sum.crashes += r.crashes;
        sum.disk_losses += r.disk_losses;
        sum.snapshots_installed += r.snapshots_installed;
        sum.views_checked += r.views_checked;
        sum.forgotten += r.forgotten;
    }
    assert!(sum.accepted >= 500, "too few accepted commands: {sum:?}");
    assert!(sum.answers >= 100, "too few query answers: {sum:?}");
    assert!(sum.loads_run >= 100, "too few range loads: {sum:?}");
    assert!(sum.promotions >= 20, "too few promotions: {sum:?}");
    assert!(sum.step_downs >= 5, "too few step-downs: {sum:?}");
    assert!(sum.crashes >= 10, "too few crashes: {sum:?}");
    assert!(
        sum.disk_losses >= 1,
        "expected at least one disk loss: {sum:?}"
    );
    assert!(
        sum.snapshots_installed >= 1,
        "expected at least one peer snapshot install: {sum:?}"
    );
    assert!(
        sum.views_checked >= 500,
        "too few reader views checked: {sum:?}"
    );
}
