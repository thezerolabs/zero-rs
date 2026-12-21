//! Deterministic fault-injected single-node and cluster simulator verification
//! for [`DiskStore`] with tiny caches smaller than the state, full simulated
//! disk faults (partial/torn writes, failed writes/syncs, disk full, read
//! faults, bit rot with parity repair, lost/misdirected writes, and crashes),
//! reader view pinning, and resumable disk checkpoint transfer across 3- and
//! 5-replica consensus groups.
//!
//! `ZR_SIM_SEEDS` sets the seed count per test (default 16; tested at
//! `ZR_SIM_SEEDS=10000` in `--release`), `ZR_SIM_SEED` runs a single seed, and
//! `ZR_SIM_SKIP` skips leading seeds.
#![forbid(unsafe_code)]

mod common;

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use common::{each, one_seed, soak_seeds};
use zr_base::Rng;
use zr_cluster::{Config, DiskOp, Message, OpenReader, Output, ReadPoint, Replica, Role};
use zr_core::record::RecordView;
use zr_core::{
    App, CodecCtx, DecodeOutcome, IdemKey, KeyRange, Log, LogReader, Lsn, Nanos, Position, ReadSet,
    StateStore, StateVersion, StoreError, TableId, Timestamp,
};
use zr_engine::{Caller, Core, Engine, EngineConfig, LoadJob, Member, Outcome, Residency};
use zr_io::{Clock, Faults, SimClock, SimDisk};
use zr_state::damage::{LoaderPool, RangeDamage, RepairDisposition};
use zr_state::disk::{DiskStore, DiskStoreConfig, DiskVersion, settings_for_tables};
use zr_state::format::{FileId, Parity, Settings};
use zr_state::listing::DamageCheck;
use zr_state::reader::{DiskSnapshot, Page, ReadError, Reader, ReaderSettings, Readers, View};
use zr_state::transfer::{
    ChunkOutcome, Cl5Comparator, InstallCleanup, ReceiverConfig, ReceiverError, SenderConfig,
    TransferReceiver,
};
use zr_store::batches::{BatchReader, BatchStore};
use zr_testkit::shelf::{Answer, COUNTS, Command, ITEMS, Query, SUM_LIMIT, Shelf, TAGS};
use zr_wal::{Wal, WalConfig};

/// Default seeds per test unless `ZR_SIM_SEEDS` overrides it.
const DEFAULT_SEEDS: u64 = 16;

const ITEMS_SPACE: u64 = 24;
const TAGS_SPACE: u64 = 8;
const COUNTERS_SPACE: u64 = 6;
const MS: Nanos = 1_000_000;
const GB: u64 = 1_000_000_000;

fn item_key(n: u64) -> Vec<u8> {
    format!("item-{n:02}").into_bytes()
}

fn tag_key(n: u64) -> Vec<u8> {
    format!("tag-{n:02}").into_bytes()
}

fn counter_key(n: u64) -> Vec<u8> {
    format!("cnt-{n:02}").into_bytes()
}

fn tiny_disk_store_cfg(
    app: &Shelf,
    snapshot_every: u64,
    cache_bytes: u64,
    in_group: bool,
) -> DiskStoreConfig {
    let settings = settings_for_tables(
        app.tables(),
        Settings {
            block_size: 4096,
            table_bytes: 4096,
            snapshot_every,
            tier_ratio: 2,
            piece_bytes: 16 * 4096,
            parity: Parity::OneInSixteen,
            rule_version: 1,
            tables: Vec::new(),
        },
    );
    DiskStoreConfig {
        settings,
        stated_device_rate: Some(2 * GB),
        block_cache_bytes: Some(cache_bytes),
        cache_account_bytes: cache_bytes,
        log_reserve_bytes: 0,
        in_group,
        ..DiskStoreConfig::default()
    }
}

fn tiny_engine_cfg() -> EngineConfig {
    EngineConfig {
        state_table_bytes: 4096,
        pin_bytes: 16 * 1024,
        loads_max: 16,
        load_wait_ms: 5_000,
        ..EngineConfig::default()
    }
}

fn pick_command(rng: &mut Rng) -> (Vec<u8>, Command) {
    let a = item_key(rng.below(ITEMS_SPACE));
    match rng.below(12) {
        0..=3 => {
            // Vary value size up to ~512 bytes so state quickly exceeds tiny cache.
            let n = rng.range(1, 5_000);
            let mut value = n.to_le_bytes().to_vec();
            let extra = match rng.below(4) {
                0 => 0,
                1 => 96,
                2 => 240,
                _ => 480,
            };
            value.resize(8 + extra, (n as u8).wrapping_mul(19));
            (a.clone(), Command::Put { item: a, value })
        }
        4 | 5 => (a.clone(), Command::Bump { item: a }),
        6 => (a.clone(), Command::Take { item: a }),
        7 => {
            let from = rng.below(ITEMS_SPACE);
            let to = from + 1 + rng.below(5);
            (
                b"range".to_vec(),
                Command::Clear {
                    from: item_key(from),
                    to: item_key(to),
                },
            )
        }
        8 => {
            let from = rng.below(ITEMS_SPACE);
            let to = from + 1 + rng.below(ITEMS_SPACE);
            (
                b"range".to_vec(),
                Command::Sum {
                    from: item_key(from),
                    to: item_key(to),
                    tag: tag_key(rng.below(TAGS_SPACE)),
                },
            )
        }
        9 => {
            let counter = counter_key(rng.below(COUNTERS_SPACE));
            let n = rng.range(1, 80) as i64 - 40;
            (counter.clone(), Command::Add { counter, n })
        }
        10 => {
            let counter = counter_key(rng.below(COUNTERS_SPACE));
            let tag = tag_key(rng.below(TAGS_SPACE));
            (counter.clone(), Command::Count { counter, tag })
        }
        _ => {
            let tag = tag_key(rng.below(TAGS_SPACE));
            (a.clone(), Command::Copy { item: a, tag })
        }
    }
}

fn pick_query(rng: &mut Rng) -> Query {
    match rng.below(4) {
        0 => Query::Item(item_key(rng.below(ITEMS_SPACE))),
        1 => Query::Tag(tag_key(rng.below(TAGS_SPACE))),
        2 => Query::Count(counter_key(rng.below(COUNTERS_SPACE))),
        _ => {
            let from = rng.below(ITEMS_SPACE);
            let to = from + 1 + rng.below(ITEMS_SPACE);
            Query::Scan(item_key(from), item_key(to))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct TableDump {
    items: BTreeMap<Vec<u8>, Vec<u8>>,
    tags: BTreeMap<Vec<u8>, Vec<u8>>,
    counters: BTreeMap<Vec<u8>, i128>,
}

fn scan_version(version: &dyn StateVersion, table: TableId) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let mut out = BTreeMap::new();
    let done = version
        .range(table, KeyRange::all(), usize::MAX, &mut |k, v| {
            out.insert(k.to_vec(), v.to_vec());
        })
        .expect("range scan succeeds");
    assert!(done);
    out
}

type Entry = (Vec<u8>, Vec<u8>);

fn scan_version_rev(version: &dyn StateVersion, table: TableId) -> Vec<Entry> {
    let mut out = Vec::new();
    let done = version
        .range(table, KeyRange::all().rev(), usize::MAX, &mut |k, v| {
            out.push((k.to_vec(), v.to_vec()));
        })
        .expect("reverse range scan succeeds");
    assert!(done);
    out
}

fn scan_counters(version: &dyn StateVersion) -> BTreeMap<Vec<u8>, i128> {
    let mut out = BTreeMap::new();
    let done = version
        .range(COUNTS, KeyRange::all(), usize::MAX, &mut |k, v| {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&v[..16]);
            out.insert(k.to_vec(), i128::from_le_bytes(raw));
        })
        .expect("counter scan succeeds");
    assert!(done);
    out
}

fn dump_version(version: &dyn StateVersion) -> TableDump {
    TableDump {
        items: scan_version(version, ITEMS),
        tags: scan_version(version, TAGS),
        counters: scan_counters(version),
    }
}

fn verify_disk_version_against_dump(
    seed: u64,
    label: &str,
    ver: &Arc<DiskVersion>,
    want: &TableDump,
) {
    let got = dump_version(ver.as_ref());
    assert_eq!(
        got, *want,
        "seed {seed} ({label}): full table dump mismatch"
    );

    // Reverse scan parity on ITEMS and TAGS.
    for (table, expected) in [(ITEMS, &want.items), (TAGS, &want.tags)] {
        let mut rev = scan_version_rev(ver.as_ref(), table);
        rev.reverse();
        let fwd: Vec<(Vec<u8>, Vec<u8>)> = expected
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        assert_eq!(
            rev, fwd,
            "seed {seed} ({label}): reverse scan mismatch on {table:?}"
        );
    }

    // Grouped multi-range lookup parity on sampled items, tags, and counters.
    let mut pool = LoaderPool::new(ver.block_size(), ver.read_align());
    for i in 0..ITEMS_SPACE {
        let k = item_key(i);
        let res = ver
            .lookup_grouped(ITEMS, &k, &mut pool)
            .expect("lookup_grouped items");
        assert!(
            res.resolved && res.damaged.is_empty(),
            "seed {seed} ({label}): unexpected damage"
        );
        assert_eq!(
            res.value.as_ref(),
            want.items.get(&k),
            "seed {seed} ({label}): item {i}"
        );
    }
    for c in 0..COUNTERS_SPACE {
        let k = counter_key(c);
        let res = ver
            .lookup_grouped(COUNTS, &k, &mut pool)
            .expect("lookup_grouped counters");
        assert!(
            res.resolved && res.damaged.is_empty(),
            "seed {seed} ({label}): unexpected damage"
        );
        let got_val = res.value.map(|b| {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&b[..16]);
            i128::from_le_bytes(raw)
        });
        assert_eq!(
            got_val,
            want.counters.get(&k).copied(),
            "seed {seed} ({label}): counter {c}"
        );
    }
}

fn read_view_dump(view: &View) -> Result<TableDump, ReadError> {
    let mut items = BTreeMap::new();
    let mut page = Page::new(6, 1024);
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
    for t in 0..TAGS_SPACE {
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

fn check_query_answer(seed: u64, pos: Lsn, query: &Query, answer: &Answer, dump: &TableDump) {
    match (query, answer) {
        (Query::Item(k), Answer::Value(got)) => {
            assert_eq!(
                got.as_ref(),
                dump.items.get(k),
                "seed {seed} query item at {pos}"
            );
        }
        (Query::Tag(k), Answer::Value(got)) => {
            assert_eq!(
                got.as_ref(),
                dump.tags.get(k),
                "seed {seed} query tag at {pos}"
            );
        }
        (Query::Count(k), Answer::Count(got)) => {
            let want = dump.counters.get(k).copied().unwrap_or(0);
            assert_eq!(*got, want, "seed {seed} query count at {pos}");
        }
        (Query::Scan(from, to), Answer::Rows(got)) => {
            let want: Vec<_> = dump
                .items
                .iter()
                .filter(|(k, _)| k.as_slice() >= from.as_slice() && k.as_slice() < to.as_slice())
                .take(SUM_LIMIT)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            assert_eq!(*got, want, "seed {seed} query scan at {pos}");
        }
        other => panic!("seed {seed}: mismatched query/answer {other:?}"),
    }
}

fn apply_record_to_disk(
    core: &mut Core<Shelf>,
    store: &mut DiskStore,
    lsn: Lsn,
    payload: &[u8],
    small_buf: &mut Vec<u8>,
) -> Result<(), StoreError> {
    // Stage any `apply_reads` keys from DiskStore before `apply_record_to`,
    // matching the production follower contract so `StateWrite::named` observes
    // records already flushed to on-disk `.run` files without I/O inside `apply`.
    let mut reads = ReadSet::new();
    let rv = RecordView::parse(payload).expect("parse record for apply_reads");
    let ctx = CodecCtx::new(
        core.partition(),
        rv.key,
        Position {
            partition: core.partition(),
            lsn,
        },
    );
    let fact_count = rv.fact_count();
    for (idx, fbytes) in rv.facts().enumerate() {
        let fact_ctx = ctx.with_fact_position(idx as u32, fact_count);
        let DecodeOutcome::Value(fact) = core
            .app()
            .decode_fact(fbytes, &fact_ctx)
            .expect("decode fact")
        else {
            panic!("unexpected erased fact in disk store simulator");
        };
        core.app().apply_reads(&fact, &mut reads);
    }
    if !reads.is_empty() {
        let _ = store.publish();
        let ver = store.disk_version();
        let mut buf = Vec::new();
        for (table, key) in reads.keys() {
            buf.clear();
            let val = ver.get(table, key, &mut buf)?.then(|| buf.clone());
            store.stage_named(table, key, val);
        }
    }
    let Some(writer) = store.record(lsn) else {
        store.clear_staged_named();
        return Ok(());
    };
    core.apply_record_to(lsn, payload, writer)
        .expect("standby apply_record_to succeeds");
    store.clear_staged_named();
    store.record_log_write(payload.len() as u64);
    let small = if store.will_freeze_checkpoint() {
        assert!(core.snapshot_kernel(small_buf));
        small_buf.clone()
    } else {
        Vec::new()
    };
    let _ = store.end_record(small);
    Ok(())
}

fn drain_disk_store(store: &mut DiskStore) {
    let mut guard = 0usize;
    while store.step().expect("disk store step succeeds") {
        guard += 1;
        assert!(guard < 4_000, "disk store step loop exceeded bound");
    }
}

// ===========================================================================
// Test 1: Single-node world with DiskStore, tiny cache, standby reader views,
// and simulated disk faults on the store's files.
// ===========================================================================

struct HeldView {
    view: View,
    pos: Lsn,
    dump: TableDump,
    files: BTreeSet<FileId>,
}

struct SingleNodeEnv {
    store: DiskStore,
    standby_core: Core<Shelf>,
    engine: Engine<Shelf, u64, ()>,
    wal_reader: Box<dyn LogReader>,
    readers: Readers,
    reader: Reader,
}

struct SingleStats {
    accepted: u64,
    queries: u64,
    crashes: u64,
    rot_repaired: u64,
    full_recovered: u64,
    write_fail_recovered: u64,
    views_checked: u64,
}

fn run_single_node_seed(seed: u64) -> SingleStats {
    let mut rng = Rng::new(seed ^ 0x51A0_28F1);
    let app = Arc::new(Shelf::new());
    let clock = Arc::new(SimClock::new(1_000_000));

    let wal_disk = SimDisk::new(seed.wrapping_mul(17) ^ 1, (*clock).clone());
    wal_disk.set_faults(Faults {
        latency: (0, 0),
        crash_keep: (1, 3),
        crash_tear: (1, 2),
        crash_scramble: (1, 2),
        ..Faults::default()
    });
    let store_disk = SimDisk::new(seed.wrapping_mul(31) ^ 7, (*clock).clone());
    let base_store_faults = Faults {
        latency: (0, 0),
        crash_keep: (1, 3),
        crash_tear: (1, 2),
        crash_tear_block: (1, 2),
        crash_scramble: (1, 2),
        crash_lose_dir: (1, 3),
        ..Faults::default()
    };
    store_disk.set_faults(base_store_faults.clone());

    let wal_cfg = WalConfig {
        segment_size: 4096,
        ..WalConfig::default()
    };
    let store_cfg = tiny_disk_store_cfg(&app, 8, 16 * 1024, false);
    let part_dir = store_disk.dir("part");
    let dev_dir = store_disk.dir("dev");

    let mut store = DiskStore::open(
        part_dir.clone(),
        dev_dir.clone(),
        app.tables(),
        store_cfg.clone(),
        clock.clone(),
        1_000,
    )
    .expect("open initial single-node DiskStore");
    let mut standby_core = Core::new(app.clone(), 0, 1024, 1 << 20);
    let mut small_buf = Vec::new();

    let wal = Wal::open(wal_disk.dir("wal"), wal_cfg.clone()).expect("open wal");
    let mut wal_reader = wal.reader().expect("wal reader");
    let mut engine: Engine<Shelf, u64, ()> =
        Engine::open(app.clone(), (), Box::new(wal), None, tiny_engine_cfg()).expect("open engine");
    drop(engine.take_version(store.disk_version()));

    let mut rcfg = ReaderSettings::default();
    rcfg.slots = 8;
    rcfg.view_hold = Duration::from_secs(30);
    rcfg.scan_hold = Duration::from_secs(60);
    rcfg.export_hold = Duration::from_secs(60);
    rcfg.view_bytes = 16 << 20;
    let mut readers = Readers::new(rcfg.clone(), clock.clone());
    let mut reader = readers.reader();
    let mut latest_ver = store.disk_version();
    let mut latest_published_files = BTreeSet::new();
    latest_ver.extend_file_ids(&mut latest_published_files);
    store.set_reader_pins(latest_published_files.clone());
    let _ = readers.publish(Arc::new(DiskSnapshot::new(latest_ver.clone())), clock.now());

    let mut next_tok = 1u64;
    let mut next_idem = (seed as u128) << 40;
    let mut pending_queries: BTreeMap<u64, Query> = BTreeMap::new();
    let mut replies: Vec<(Lsn, u64)> = Vec::new();
    let mut answers: Vec<(Lsn, Query, Answer)> = Vec::new();
    let mut checked_views: Vec<(Lsn, TableDump)> = Vec::new();
    let mut held_views: Vec<HeldView> = Vec::new();
    let mut stats = SingleStats {
        accepted: 0,
        queries: 0,
        crashes: 0,
        rot_repaired: 0,
        full_recovered: 0,
        write_fail_recovered: 0,
        views_checked: 0,
    };

    let pump_engine = |engine: &mut Engine<Shelf, u64, ()>,
                       ver: &Arc<DiskVersion>,
                       pending_queries: &mut BTreeMap<u64, Query>,
                       replies: &mut Vec<(Lsn, u64)>,
                       answers: &mut Vec<(Lsn, Query, Answer)>,
                       stats: &mut SingleStats| {
        for _ in 0..32 {
            engine.tick();
            let mut ran_load = false;
            while let Some(mut job) = engine.next_load() {
                job.run(ver.as_ref());
                engine.loaded(job);
                ran_load = true;
            }
            while engine.spent().is_some() {}
            drop(engine.retired());
            while let Some((tok, outcome)) = engine.next_outcome() {
                let q = pending_queries.remove(&tok);
                match outcome {
                    Outcome::Accepted {
                        position, reply, ..
                    } => {
                        replies.push((position.lsn, reply));
                        stats.accepted += 1;
                    }
                    Outcome::Answer { position, answer } => {
                        if let Some(query) = q {
                            answers.push((position.lsn, query, answer));
                            stats.queries += 1;
                        }
                    }
                    _ => {}
                }
            }
            if !ran_load && engine.is_idle() {
                break;
            }
        }
    };

    let catch_up_standby = |wal_reader: &mut Box<dyn LogReader>,
                            core: &mut Core<Shelf>,
                            store: &mut DiskStore,
                            small_buf: &mut Vec<u8>,
                            allow_full: bool|
     -> Result<bool, StoreError> {
        let mut applied_any = false;
        while core.applied() < wal_reader.last() {
            let from = core.applied().next();
            let mut batch: Vec<(Lsn, Vec<u8>)> = Vec::new();
            let _ = wal_reader.read(from, 16, &mut |lsn, payload| {
                batch.push((lsn, payload.to_vec()));
                Ok(())
            });
            if batch.is_empty() {
                break;
            }
            for (lsn, payload) in batch {
                apply_record_to_disk(core, store, lsn, &payload, small_buf)?;
                applied_any = true;
                if store.must_wait() {
                    match store.step() {
                        Ok(_) => {}
                        Err(StoreError::Full(_)) if allow_full => return Ok(applied_any),
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Ok(applied_any)
    };

    let reopen_all = |wal_disk: &SimDisk,
                      part_dir: &Arc<dyn zr_io::Dir>,
                      dev_dir: &Arc<dyn zr_io::Dir>,
                      app: &Arc<Shelf>,
                      wal_cfg: &WalConfig,
                      store_cfg: &DiskStoreConfig,
                      rcfg: &ReaderSettings,
                      clock: &Arc<SimClock>,
                      wall_ms: u64,
                      small_buf: &mut Vec<u8>|
     -> SingleNodeEnv {
        let mut wal = Wal::open(wal_disk.dir("wal"), wal_cfg.clone()).expect("reopen wal");
        let wal_last = wal.last();
        let wal_reader = wal.reader().expect("reopened wal reader");
        let mut store = DiskStore::open(
            part_dir.clone(),
            dev_dir.clone(),
            app.tables(),
            store_cfg.clone(),
            clock.clone(),
            wall_ms,
        )
        .expect("DiskStore recovers cleanly");
        let cp_lsn = store.recovered_position();
        assert!(
            cp_lsn <= wal_last,
            "seed {seed}: recovered cp_lsn {cp_lsn} past wal_last {wal_last}"
        );
        let mut standby_core = if cp_lsn > Lsn::ZERO {
            Core::restore(
                app.clone(),
                0,
                1024,
                1 << 20,
                cp_lsn,
                store.recovered_small(),
            )
            .expect("restore standby kernel from checkpoint")
        } else {
            Core::new(app.clone(), 0, 1024, 1 << 20)
        };
        wal.replay(cp_lsn.next(), &mut |lsn, payload| {
            apply_record_to_disk(&mut standby_core, &mut store, lsn, payload, small_buf)
                .expect("replay record to DiskStore");
            while store.must_wait() {
                assert!(store.step().expect("step during replay"));
            }
            Ok(())
        })
        .expect("wal replay after recovery");
        assert_eq!(standby_core.applied(), wal_last);
        let _ = store.publish();

        let engine_core = if standby_core.applied() > Lsn::ZERO {
            assert!(standby_core.snapshot_kernel(small_buf));
            Core::restore(
                app.clone(),
                0,
                1024,
                1 << 20,
                standby_core.applied(),
                small_buf,
            )
            .expect("restore engine kernel")
        } else {
            Core::new(app.clone(), 0, 1024, 1 << 20)
        };
        let mut engine =
            Engine::from_core(engine_core, (), Box::new(wal), tiny_engine_cfg()).expect("engine");
        let ver = store.disk_version();
        drop(engine.take_version(ver.clone()));
        let readers = Readers::new(rcfg.clone(), clock.clone());
        let reader = readers.reader();
        let _ = readers.publish(Arc::new(DiskSnapshot::new(ver)), clock.now());
        SingleNodeEnv {
            store,
            standby_core,
            engine,
            wal_reader,
            readers,
            reader,
        }
    };

    for step in 0..46u64 {
        clock.advance(5 * MS);
        engine.set_time(Timestamp(clock.now()));
        // Submit 1..=2 commands and occasional queries.
        for _ in 0..rng.range(1, 3) {
            let (k, cmd) = pick_command(&mut rng);
            let tok = next_tok;
            next_tok += 1;
            next_idem += 1;
            engine.command(tok, &Caller::key(&k), Some(IdemKey(next_idem)), cmd);
        }
        if rng.chance(1, 3) {
            let q = pick_query(&mut rng);
            let tok = next_tok;
            next_tok += 1;
            pending_queries.insert(tok, q.clone());
            engine.query(tok, &Caller::key(b"k"), None, q);
        }

        let ver = store.disk_version();
        pump_engine(
            &mut engine,
            &ver,
            &mut pending_queries,
            &mut replies,
            &mut answers,
            &mut stats,
        );

        let _ = catch_up_standby(
            &mut wal_reader,
            &mut standby_core,
            &mut store,
            &mut small_buf,
            false,
        )
        .expect("standby catch-up");

        if let Some(wanted) = engine.wants_state()
            && standby_core.applied() >= wanted
        {
            assert!(standby_core.snapshot_kernel(&mut small_buf));
            let copy = Core::restore(
                app.clone(),
                0,
                1024,
                1 << 20,
                standby_core.applied(),
                &small_buf,
            )
            .expect("restore rebuild kernel");
            let _ = engine.rebuild(copy);
            drop(engine.take_version(store.disk_version()));
        }

        // Interleave DiskStore steps (flushes + compaction + checkpoints).
        for _ in 0..3 {
            if !store.step().expect("step succeeds") {
                break;
            }
        }
        let sync_published = |store: &mut DiskStore,
                              engine: &mut Engine<Shelf, u64, ()>,
                              readers: &Readers,
                              now: Nanos,
                              latest_ver: &mut Arc<DiskVersion>,
                              latest_published_files: &mut BTreeSet<FileId>,
                              held_views: &[HeldView]| {
            let _ = store.publish();
            let next_ver = store.disk_version();
            if !Arc::ptr_eq(latest_ver, &next_ver) {
                *latest_ver = next_ver.clone();
                latest_published_files.clear();
                next_ver.extend_file_ids(latest_published_files);
                let mut pins = latest_published_files.clone();
                for h in held_views {
                    pins.extend(h.files.iter().copied());
                }
                store.set_reader_pins(pins);
                drop(engine.take_version(next_ver.clone()));
                let _ = readers.publish(Arc::new(DiskSnapshot::new(next_ver)), now);
            }
        };
        sync_published(
            &mut store,
            &mut engine,
            &readers,
            clock.now(),
            &mut latest_ver,
            &mut latest_published_files,
            &held_views,
        );
        // Evict engine's in-memory table regularly to force cold disk loads.
        if rng.chance(1, 3) {
            let _ = engine.forget();
        }

        // Keep reader pins synchronized across all held views and sample/re-check views.
        if rng.chance(1, 4) && held_views.len() < 2 {
            let view_files = latest_published_files.clone();
            if let Ok(view) = reader.view()
                && let Ok(dump) = read_view_dump(&view)
            {
                let pos = view.position();
                checked_views.push((pos, dump.clone()));
                held_views.push(HeldView {
                    view,
                    pos,
                    dump,
                    files: view_files,
                });
                stats.views_checked += 1;
            }
        }
        // Re-read held views and assert immutable snapshots.
        held_views.retain(|h| match read_view_dump(&h.view) {
            Ok(now_dump) => {
                assert_eq!(
                    now_dump, h.dump,
                    "seed {seed}: held view at {} mutated",
                    h.pos
                );
                stats.views_checked += 1;
                true
            }
            Err(ReadError::Expired(_)) => false,
            Err(other) => panic!("seed {seed}: unexpected reader error: {other:?}"),
        });
        {
            let mut pins = latest_published_files.clone();
            for h in &held_views {
                pins.extend(h.files.iter().copied());
            }
            store.set_reader_pins(pins);
        }

        // Fault injection schedule covering all simulated disk fault classes on store files.
        if step == 14 {
            // Ensure at least one durable sealed checkpoint exists on disk.
            assert!(standby_core.snapshot_kernel(&mut small_buf));
            store.freeze_boundary(true, small_buf.clone());
            drain_disk_store(&mut store);
            sync_published(
                &mut store,
                &mut engine,
                &readers,
                clock.now(),
                &mut latest_ver,
                &mut latest_published_files,
                &held_views,
            );

            // 1. Transient per-range read fault + bit rot + parity repair on a live `.run`.
            let live_ids = store.levels().installed().file_ids();
            if let Some(&target_id) = live_ids.iter().next() {
                let name = target_id.file_name();
                // Arm a one-shot read error on block 0: verify the store does not
                // latch stopped and absorbs retry cleanly. If block 0 of `target_id`
                // was already served from metadata cache rather than the table scan,
                // explicitly drain the one-shot fault before invoking parity repair.
                store.cache().remove(target_id, 0..64);
                store_disk.fail_read_range_of("part", &name, 0, 0);
                let ver = store.disk_version();
                let mut saw_read_err = false;
                for table in [ITEMS, TAGS, COUNTS] {
                    if ver
                        .range(table, KeyRange::all(), usize::MAX, &mut |_, _| {})
                        .is_err()
                    {
                        saw_read_err = true;
                        break;
                    }
                }
                if !saw_read_err && let Ok(f) = part_dir.open(&name) {
                    let mut tmp = vec![0u8; 4096];
                    let _ = f.read_at(0, &mut tmp);
                }
                assert!(
                    !store.is_stopped(),
                    "seed {seed}: transient read fault stopped store"
                );
                let _ = dump_version(ver.as_ref());

                // Bit rot on block 0 of a live `.run` file, repaired via OneInSixteen parity.
                if store_disk.corrupt("part", &name, 16, 0x01) {
                    store.cache().remove(target_id, 0..64);
                    let dmg = RangeDamage {
                        file: target_id,
                        slot: 0,
                        check: DamageCheck::Checksum,
                        reason: "simulated bit rot".to_string(),
                    };
                    let disp = store.handle_damage(&dmg).expect("handle_damage succeeds");
                    assert!(
                        matches!(disp, RepairDisposition::Repaired { .. }),
                        "seed {seed}: expected parity repair, got {disp:?}"
                    );
                    store.cache().remove(target_id, 0..64);
                    stats.rot_repaired += 1;
                }
            }
        } else if step == 22 {
            // 2. Disk-full (`StoreError::Full`): drain any queued checkpoint boundary
            // first, seed fresh bytes into the active memtable, freeze a non-checkpoint
            // run boundary, and cap additional free room to 64 bytes (`SimDisk::set_room`
            // sets `capacity = used + room`). The flush must fail with retryable
            // `StoreError::Full` without latching stopped and succeed once room returns.
            drain_disk_store(&mut store);
            sync_published(
                &mut store,
                &mut engine,
                &readers,
                clock.now(),
                &mut latest_ver,
                &mut latest_published_files,
                &held_views,
            );
            for attempt in 0..2u64 {
                let tok = next_tok;
                next_tok += 1;
                next_idem += 1;
                let k = item_key(attempt);
                engine.command(
                    tok,
                    &Caller::key(&k),
                    Some(IdemKey(next_idem)),
                    Command::Put {
                        item: k.clone(),
                        value: vec![0xA5; 512],
                    },
                );
                let ver = store.disk_version();
                pump_engine(
                    &mut engine,
                    &ver,
                    &mut pending_queries,
                    &mut replies,
                    &mut answers,
                    &mut stats,
                );
                let _ = catch_up_standby(
                    &mut wal_reader,
                    &mut standby_core,
                    &mut store,
                    &mut small_buf,
                    false,
                )
                .expect("pre-full standby catch-up");
                if store.frozen_count() == 0 {
                    break;
                }
                drain_disk_store(&mut store);
                sync_published(
                    &mut store,
                    &mut engine,
                    &readers,
                    clock.now(),
                    &mut latest_ver,
                    &mut latest_published_files,
                    &held_views,
                );
            }
            store.freeze_boundary(false, Vec::new());
            store_disk.set_room(Some(64));
            let mut hit_full = false;
            for _ in 0..8 {
                match store.step() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(StoreError::Full(_)) => {
                        hit_full = true;
                        assert!(
                            !store.is_stopped(),
                            "seed {seed}: StoreError::Full must be retryable, not fail-stop"
                        );
                        break;
                    }
                    Err(other) => panic!("seed {seed}: unexpected error under set_room: {other:?}"),
                }
            }
            store_disk.set_room(None);
            assert!(
                hit_full,
                "seed {seed}: expected StoreError::Full under 64-byte free-room cap"
            );
            drain_disk_store(&mut store);
            sync_published(
                &mut store,
                &mut engine,
                &readers,
                clock.now(),
                &mut latest_ver,
                &mut latest_published_files,
                &held_views,
            );
            stats.full_recovered += 1;
        } else if step == 30 {
            // 3. Fatal write or sync fault on store files -> clean fail-stop + reopen recovery.
            assert!(standby_core.snapshot_kernel(&mut small_buf));
            store.freeze_boundary(true, small_buf.clone());
            if seed.is_multiple_of(2) {
                store_disk.fail_next_writes_in("part", 1);
            } else {
                store_disk.fail_next_syncs_in("part", 1);
            }
            let mut saw_err = false;
            for _ in 0..8 {
                match store.step() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(_) => {
                        saw_err = true;
                        break;
                    }
                }
            }
            store_disk.fail_next_writes_in("part", 0);
            store_disk.fail_next_syncs_in("part", 0);
            if saw_err {
                assert!(
                    store.is_stopped(),
                    "seed {seed}: fatal store I/O must latch stopped"
                );
                stats.write_fail_recovered += 1;
            }
            // Crash + reopen cleanly from last intact seal + WAL tail.
            held_views.clear();
            readers.close();
            drop((engine, wal_reader, store));
            store_disk.crash();
            wal_disk.crash();
            stats.crashes += 1;
            let env = reopen_all(
                &wal_disk,
                &part_dir,
                &dev_dir,
                &app,
                &wal_cfg,
                &store_cfg,
                &rcfg,
                &clock,
                2_000 + step,
                &mut small_buf,
            );
            store = env.store;
            standby_core = env.standby_core;
            engine = env.engine;
            wal_reader = env.wal_reader;
            readers = env.readers;
            reader = env.reader;
            latest_ver = store.disk_version();
            latest_published_files.clear();
            latest_ver.extend_file_ids(&mut latest_published_files);
            store.set_reader_pins(latest_published_files.clone());
            pending_queries.clear();
        } else if step == 38 {
            // 4. Lost write / misdirected write on a later checkpoint (while an earlier
            // clean seal exists on disk): direct read-back during sealing or startup
            // verification rejects any damaged checkpoint, and `DiskStore::open`
            // cleanly falls back to the prior intact seal before WAL tail replay.
            let mut nasty = base_store_faults.clone();
            if seed.is_multiple_of(2) {
                nasty.lost_write = (1, 4);
            } else {
                nasty.misdirected_write = (1, 4);
            }
            store_disk.set_faults(nasty);
            assert!(standby_core.snapshot_kernel(&mut small_buf));
            store.freeze_boundary(true, small_buf.clone());
            let _ = store.step();

            held_views.clear();
            readers.close();
            drop((engine, wal_reader, store));
            store_disk.crash();
            wal_disk.crash();
            store_disk.set_faults(base_store_faults.clone());
            stats.crashes += 1;
            let env = reopen_all(
                &wal_disk,
                &part_dir,
                &dev_dir,
                &app,
                &wal_cfg,
                &store_cfg,
                &rcfg,
                &clock,
                3_000 + step,
                &mut small_buf,
            );
            store = env.store;
            standby_core = env.standby_core;
            engine = env.engine;
            wal_reader = env.wal_reader;
            readers = env.readers;
            reader = env.reader;
            latest_ver = store.disk_version();
            latest_published_files.clear();
            latest_ver.extend_file_ids(&mut latest_published_files);
            store.set_reader_pins(latest_published_files.clone());
            pending_queries.clear();
        }
    }

    // Final settle: finish pending engine work, catch up standby, seal checkpoint,
    // and verify everything against an independent reference Core<Shelf> + MapStore.
    let ver = store.disk_version();
    pump_engine(
        &mut engine,
        &ver,
        &mut pending_queries,
        &mut replies,
        &mut answers,
        &mut stats,
    );
    let _ = catch_up_standby(
        &mut wal_reader,
        &mut standby_core,
        &mut store,
        &mut small_buf,
        false,
    )
    .expect("final standby catch-up");
    assert!(standby_core.snapshot_kernel(&mut small_buf));
    store.freeze_boundary(true, small_buf.clone());
    drain_disk_store(&mut store);
    let _ = store.publish();

    // Independent reference oracle replayed from WAL LSN 1..=wal_last.
    let wal_last = wal_reader.last();
    assert_eq!(standby_core.applied(), wal_last);
    let mut oracle = Core::new(app.clone(), 0, 1024, 1 << 20);
    let mut by_pos: BTreeMap<Lsn, TableDump> = BTreeMap::new();
    let mut log_records: BTreeMap<Lsn, Vec<u8>> = BTreeMap::new();
    let v0 = oracle.tables_version().unwrap();
    by_pos.insert(Lsn::ZERO, dump_version(v0.as_ref()));

    let mut cur = Lsn(1);
    while cur <= wal_last {
        let mut chunk = Vec::new();
        let _ = wal_reader.read(cur, 64, &mut |lsn, payload| {
            chunk.push((lsn, payload.to_vec()));
            Ok(())
        });
        assert!(!chunk.is_empty(), "seed {seed}: gap in WAL at {cur}");
        for (lsn, payload) in chunk {
            oracle.apply_record(lsn, &payload).expect("oracle apply");
            let v = oracle
                .publish_tables()
                .unwrap_or_else(|| oracle.tables_version().unwrap());
            by_pos.insert(lsn, dump_version(v.as_ref()));
            log_records.insert(lsn, payload);
            cur = lsn.next();
        }
    }

    // Verify every acknowledged reply against the durable WAL record.
    for (pos, reply) in &replies {
        assert!(
            *pos <= wal_last,
            "seed {seed}: acknowledged reply {pos} lost after crash"
        );
        let rv = RecordView::parse(&log_records[pos]).expect("parse record");
        let ctx = CodecCtx::new(
            0,
            rv.key,
            Position {
                partition: 0,
                lsn: *pos,
            },
        );
        let DecodeOutcome::Value(stored) = app.decode_reply(rv.reply, &ctx).expect("decode reply")
        else {
            panic!("seed {seed}: unexpected erased reply at {pos}");
        };
        assert_eq!(*reply, stored, "seed {seed}: reply mismatch at {pos}");
    }
    // Verify every query answer at its exact position.
    for (pos, query, answer) in &answers {
        assert!(
            *pos <= wal_last,
            "seed {seed}: answered query position {pos} lost after crash (wal_last={wal_last})"
        );
        check_query_answer(seed, *pos, query, answer, &by_pos[pos]);
    }
    // Verify every sampled DiskSnapshot reader view at its exact position.
    for (pos, dump) in &checked_views {
        assert!(
            *pos <= wal_last,
            "seed {seed}: sampled reader view position {pos} lost after crash (wal_last={wal_last})"
        );
        assert_eq!(
            *dump, by_pos[pos],
            "seed {seed}: reader view mismatch at {pos}"
        );
    }

    // Verify final DiskStore state (forward, reverse, grouped point reads) == oracle!
    let want_final = &by_pos[&wal_last];
    verify_disk_version_against_dump(seed, "single-final", &store.disk_version(), want_final);

    // Final clean reopen parity check.
    held_views.clear();
    readers.close();
    drop((engine, wal_reader, store));
    let reopened = DiskStore::open(part_dir, dev_dir, app.tables(), store_cfg, clock, 9_000)
        .expect("final reopen succeeds");
    assert_eq!(reopened.recovered_position(), wal_last);
    verify_disk_version_against_dump(
        seed,
        "single-reopened",
        &reopened.disk_version(),
        want_final,
    );

    stats
}

#[test]
fn single_node_disk_store_with_tiny_cache_and_disk_faults() {
    let seeds = soak_seeds(0x28F1_0000, DEFAULT_SEEDS);
    let results = each(seeds, run_single_node_seed);
    if !one_seed() {
        let accepted: u64 = results.iter().map(|s| s.accepted).sum();
        let queries: u64 = results.iter().map(|s| s.queries).sum();
        let crashes: u64 = results.iter().map(|s| s.crashes).sum();
        let rots: u64 = results.iter().map(|s| s.rot_repaired).sum();
        let fulls: u64 = results.iter().map(|s| s.full_recovered).sum();
        let write_fails: u64 = results.iter().map(|s| s.write_fail_recovered).sum();
        let views: u64 = results.iter().map(|s| s.views_checked).sum();
        assert!(accepted > 0, "expected accepted commands");
        assert!(queries > 0, "expected answered queries");
        assert!(crashes > 0, "expected crashes");
        assert!(rots > 0, "expected parity-repaired bit rots");
        assert!(fulls > 0, "expected retryable StoreError::Full events");
        assert!(
            write_fails > 0,
            "expected fail-stop write/sync fault recoveries"
        );
        assert!(views > 0, "expected DiskSnapshot reader views checked");
    }
}

// ===========================================================================
// Test 2: Cluster world with 3-replica and 5-replica groups, per-replica
// DiskStore with tiny varied caches, disk faults, network partitions/drops,
// merge starvation, and resumable interrupted disk checkpoint transfer.
// ===========================================================================

struct ClusterNode {
    wal_store: BatchStore,
    replica: Replica,
    member: Member<Shelf, u64>,
    open: OpenReader,
    residency: Arc<Residency>,
    standby_core: Core<Shelf>,
    disk_store: DiskStore,
    slot: Arc<DiskVersion>,
    engine_gen: u64,
    next_gen: u64,
    disk_ops: VecDeque<DiskOp>,
    loads: Vec<(u64, LoadJob, Nanos)>,
    out: Vec<Output>,
    starve_merges: bool,
    cl5: Cl5Comparator,
    recorded_seals: BTreeSet<u64>,
}

struct NetPacket {
    to: usize,
    due: Nanos,
    message: Message,
}

struct DiskCluster {
    n: usize,
    seed: u64,
    app: Arc<Shelf>,
    rng: Rng,
    clock: Arc<SimClock>,
    wal_disks: Vec<SimDisk>,
    store_disks: Vec<SimDisk>,
    store_cfgs: Vec<DiskStoreConfig>,
    nodes: Vec<Option<ClusterNode>>,
    packets: Vec<NetPacket>,
    cut: Vec<bool>,
    drop_packets: bool,
    committed_log: BTreeMap<Lsn, Vec<u8>>,
    max_commit: Lsn,
    pending: BTreeMap<u64, (usize, Option<Query>)>,
    replies: Vec<(Lsn, u64)>,
    answers: Vec<(Lsn, Query, Answer)>,
    next_token: u64,
    next_idem: u128,
    small_buf: Vec<u8>,
    transfers_completed: u64,
    crashes: u64,
    rots_repaired: u64,
}

fn replica_cfg(seed: u64, me: usize, n: usize) -> Config {
    let mut c = Config::new(97, 0, me as u16, n as u16, seed ^ (me as u64 + 1));
    c.heartbeat = 20 * MS;
    c.election_timeout = 180 * MS;
    c.request_timeout = 40 * MS;
    c.pipeline = 8;
    c.max_batches = 256;
    c.release_step = 4;
    c.catch_up_room = Some(0);
    c
}

impl DiskCluster {
    fn new(seed: u64, n: usize) -> DiskCluster {
        let app = Arc::new(Shelf::new());
        let clock = Arc::new(SimClock::new(1_000_000_000));
        let mut wal_disks = Vec::with_capacity(n);
        let mut store_disks = Vec::with_capacity(n);
        let mut store_cfgs = Vec::with_capacity(n);
        for i in 0..n {
            let wd = SimDisk::new(
                seed.wrapping_mul(37).wrapping_add(i as u64),
                (*clock).clone(),
            );
            wd.set_faults(Faults {
                latency: (0, 0),
                crash_keep: (1, 3),
                crash_tear: (1, 2),
                crash_scramble: (1, 2),
                ..Faults::default()
            });
            BatchStore::format(&*wd.dir("log"), wd.dir("meta"), 97, 0).expect("format batch store");
            wal_disks.push(wd);

            let sd = SimDisk::new(
                seed.wrapping_mul(53).wrapping_add(i as u64 + 11),
                (*clock).clone(),
            );
            sd.set_faults(Faults {
                latency: (0, 0),
                crash_keep: (1, 3),
                crash_tear: (1, 2),
                crash_tear_block: (1, 2),
                crash_scramble: (1, 2),
                ..Faults::default()
            });
            store_disks.push(sd);

            // Deliberately vary each replica's tiny block cache size (16..32 KiB) so
            // replicas hold different blocks in memory while deciding identical facts.
            let cache_bytes = (16 + ((i as u64) % 4) * 4) * 1024;
            store_cfgs.push(tiny_disk_store_cfg(&app, 8, cache_bytes, true));
        }

        let mut c = DiskCluster {
            n,
            seed,
            app,
            rng: Rng::new(seed ^ 0xC105_28F2),
            clock,
            wal_disks,
            store_disks,
            store_cfgs,
            nodes: (0..n).map(|_| None).collect(),
            packets: Vec::new(),
            cut: vec![false; n],
            drop_packets: true,
            committed_log: BTreeMap::new(),
            max_commit: Lsn::ZERO,
            pending: BTreeMap::new(),
            replies: Vec::new(),
            answers: Vec::new(),
            next_token: 1,
            next_idem: (seed as u128) << 40,
            small_buf: Vec::new(),
            transfers_completed: 0,
            crashes: 0,
            rots_repaired: 0,
        };
        for i in 0..n {
            c.boot(i, i == n - 1);
        }
        c
    }

    fn boot(&mut self, i: usize, starve_merges: bool) {
        let wd = &self.wal_disks[i];
        let log = wd.dir("log");
        let meta = wd.dir("meta");
        let (wal_store, boot, _) = BatchStore::boot(log.clone(), meta).expect("boot batch store");
        let open = BatchReader::opener(log);
        let now = self.clock.now();
        let mut out = Vec::new();
        let replica = Replica::new(replica_cfg(self.seed, i, self.n), boot, now, &mut out)
            .expect("create replica");
        let point = ReadPoint::new();
        let cfg = tiny_engine_cfg();
        let residency = Arc::new(Residency::for_config(
            self.app.tables(),
            cfg.state_table_bytes,
        ));
        let mut member = Member::new(cfg, point, open.clone());
        member.set_residency(Arc::clone(&residency));

        let sd = &self.store_disks[i];
        let mut disk_store = DiskStore::open(
            sd.dir("part"),
            sd.dir("dev"),
            self.app.tables(),
            self.store_cfgs[i].clone(),
            self.clock.clone(),
            1_000 + (now / MS),
        )
        .expect("open replica DiskStore");
        let cp_lsn = disk_store.recovered_position();
        let standby_core = if cp_lsn > Lsn::ZERO {
            Core::restore(
                self.app.clone(),
                0,
                1024,
                1 << 20,
                cp_lsn,
                disk_store.recovered_small(),
            )
            .expect("restore replica standby kernel")
        } else {
            Core::new(self.app.clone(), 0, 1024, 1 << 20)
        };
        let _ = disk_store.publish();
        let slot = disk_store.disk_version();
        let mut initial_pins = BTreeSet::new();
        slot.extend_file_ids(&mut initial_pins);
        disk_store.set_reader_pins(initial_pins);
        let mut cl5 = Cl5Comparator::new();
        let mut recorded_seals = BTreeSet::new();
        for seal in disk_store.levels().kept_seals() {
            if let Some(hash) = disk_store.checkpoint_manager().ring().get(seal.boundary) {
                let _ = cl5.record_local_seal(seal.boundary, hash);
                recorded_seals.insert(seal.boundary);
            }
        }

        self.nodes[i] = Some(ClusterNode {
            wal_store,
            replica,
            member,
            open,
            residency,
            standby_core,
            disk_store,
            slot,
            engine_gen: 0,
            next_gen: 0,
            disk_ops: VecDeque::new(),
            loads: Vec::new(),
            out,
            starve_merges,
            cl5,
            recorded_seals,
        });
        self.sync_node(i);
    }

    fn record_committed(&mut self, i: usize) {
        let Some(node) = self.nodes[i].as_ref() else {
            return;
        };
        if node.replica.commit() > self.max_commit {
            self.max_commit = node.replica.commit();
        }
        let readable = node.replica.readable();
        let start = node.replica.base().next();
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

    fn sync_replica_slot(node: &mut ClusterNode) {
        let _ = node.disk_store.publish();
        let ver = node.disk_store.disk_version();
        if !Arc::ptr_eq(&node.slot, &ver) {
            node.slot = ver.clone();
            if let Some(engine) = node.member.engine_mut() {
                drop(engine.take_version(ver));
            }
        }
        let mut pins = BTreeSet::new();
        node.slot.extend_file_ids(&mut pins);
        node.disk_store.set_reader_pins(pins);
    }

    fn catch_up_replica_store(&mut self, i: usize, max_records: usize) {
        let Some(node) = self.nodes[i].as_mut() else {
            return;
        };
        let readable = node.replica.readable();
        if node.standby_core.applied() >= readable {
            return;
        }
        let Ok(mut reader) = (node.open)() else {
            return;
        };
        let from = node.standby_core.applied().next();
        let count = (readable.0 - from.0 + 1).min(max_records as u64) as usize;
        let mut batch = Vec::new();
        let _ = reader.read(from, count, &mut |lsn, payload| {
            batch.push((lsn, payload.to_vec()));
            Ok(())
        });
        for (lsn, payload) in batch {
            apply_record_to_disk(
                &mut node.standby_core,
                &mut node.disk_store,
                lsn,
                &payload,
                &mut self.small_buf,
            )
            .expect("cluster standby apply");
            if node.disk_store.must_wait() {
                let _ = node
                    .disk_store
                    .flush_next()
                    .expect("flush under backpressure");
            }
        }
        if !node.starve_merges {
            for _ in 0..3 {
                if !node.disk_store.step().expect("replica disk step") {
                    break;
                }
            }
        } else if node.disk_store.frozen_count() > 0 {
            // Starved backup only flushes frozen tables and skips inline merges.
            let _ = node.disk_store.flush_next().expect("starved flush");
        }
        Self::sync_replica_slot(node);
        // Record any newly sealed checkpoints into CL5 comparator.
        let seals: Vec<u64> = node
            .disk_store
            .levels()
            .kept_seals()
            .iter()
            .map(|s| s.boundary)
            .collect();
        for b in seals {
            if node.recorded_seals.insert(b)
                && let Some(hash) = node.disk_store.checkpoint_manager().ring().get(b)
            {
                let _ = node.cl5.record_local_seal(b, hash);
            }
        }
    }

    fn sync_node(&mut self, i: usize) {
        let now = self.clock.now();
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
                    _ => {}
                }
            }
            if had && node.member.engine().is_none() {
                node.engine_gen = 0;
                node.residency.clear();
                while node.member.take_retired().is_some() {}
                while node.member.take_spent().is_some() {}
            }
        }

        // Advance DiskStore standby over committed batches.
        self.catch_up_replica_store(i, 16);

        // Promote when replica wants a core and standby has caught up to head.
        {
            let Some(node) = self.nodes[i].as_mut() else {
                return;
            };
            if let Some(head) = node.member.wants_core(&node.replica) {
                if node.standby_core.applied() < head {
                    // Catch up remaining batches immediately so promotion proceeds.
                    let readable = node.replica.readable().min(head);
                    if let Ok(mut reader) = (node.open)() {
                        while node.standby_core.applied() < readable {
                            let from = node.standby_core.applied().next();
                            let mut batch = Vec::new();
                            let _ = reader.read(from, 32, &mut |lsn, payload| {
                                batch.push((lsn, payload.to_vec()));
                                Ok(())
                            });
                            if batch.is_empty() {
                                break;
                            }
                            for (lsn, payload) in batch {
                                apply_record_to_disk(
                                    &mut node.standby_core,
                                    &mut node.disk_store,
                                    lsn,
                                    &payload,
                                    &mut self.small_buf,
                                )
                                .expect("promote catchup apply");
                                if node.disk_store.must_wait() {
                                    let _ = node.disk_store.flush_next().expect("promote flush");
                                }
                            }
                        }
                    }
                    Self::sync_replica_slot(node);
                }
                if node.standby_core.applied() == head {
                    let copy = if head > Lsn::ZERO {
                        assert!(node.standby_core.snapshot_kernel(&mut self.small_buf));
                        Core::restore(self.app.clone(), 0, 1024, 1 << 20, head, &self.small_buf)
                            .expect("restore promoted engine kernel")
                    } else {
                        Core::new(self.app.clone(), 0, 1024, 1 << 20)
                    };
                    if let Ok(promoted) = node.member.promote(&node.replica, copy, ()) {
                        if promoted {
                            node.next_gen += 1;
                            node.engine_gen = node.next_gen;
                        }
                        if let Some(engine) = node.member.engine_mut() {
                            drop(engine.take_version(node.slot.clone()));
                        }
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

            if let Some(engine) = node.member.engine_mut() {
                drop(engine.retired());
                while let Some(job) = engine.next_load() {
                    let delay = self.rng.range(MS, 15 * MS);
                    node.loads.push((node.engine_gen, job, now + delay));
                }
                while engine.spent().is_some() {}
            }

            while let Some((token, outcome)) = node.member.next_outcome() {
                let req = self.pending.remove(&token);
                match outcome {
                    Outcome::Accepted {
                        position, reply, ..
                    } => {
                        self.replies.push((position.lsn, reply));
                    }
                    Outcome::Answer { position, answer } => {
                        if let Some((_, Some(query))) = req {
                            self.answers.push((position.lsn, query, answer));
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
            let delay = self.rng.range(MS / 2, 12 * MS);
            self.packets.push(NetPacket {
                to,
                due: now + delay,
                message,
            });
        }
        self.record_committed(i);
    }

    fn run_loads(&mut self, i: usize, force: bool) {
        let now = self.clock.now();
        let Some(node) = self.nodes[i].as_mut() else {
            return;
        };
        let mut idx = 0;
        let mut delivered = false;
        while idx < node.loads.len() {
            if !force && node.loads[idx].2 > now {
                idx += 1;
                continue;
            }
            let (gen_id, mut job, _) = node.loads.swap_remove(idx);
            job.run(node.slot.as_ref());
            if gen_id != node.engine_gen || node.member.engine().is_none() {
                continue;
            }
            node.member.engine_mut().unwrap().loaded(job);
            delivered = true;
        }
        if delivered {
            self.sync_node(i);
        }
        if let Some(node) = self.nodes[i].as_mut()
            && self.rng.chance(1, 6)
            && node.loads.is_empty()
            && let Some(engine) = node.member.engine_mut()
        {
            let _ = engine.forget();
        }
    }

    fn primary_index(&self) -> Option<usize> {
        (0..self.n)
            .filter(|&i| {
                self.nodes[i].as_ref().is_some_and(|n| {
                    n.replica.role() == Role::Primary && n.member.engine().is_some()
                })
            })
            .max_by_key(|&i| self.nodes[i].as_ref().unwrap().replica.view())
    }

    fn offer_random(&mut self) {
        let Some(target) = self.primary_index() else {
            return;
        };
        let token = self.next_token;
        self.next_token += 1;
        let now = self.clock.now();
        if self.rng.chance(1, 4) {
            let q = pick_query(&mut self.rng);
            let node = self.nodes[target].as_mut().unwrap();
            node.member.query(
                &mut node.replica,
                now,
                token,
                &Caller::key(b"k"),
                None,
                q.clone(),
                &mut node.out,
            );
            self.pending.insert(token, (target, Some(q)));
        } else {
            self.next_idem += 1;
            let (key, cmd) = pick_command(&mut self.rng);
            let node = self.nodes[target].as_mut().unwrap();
            node.member.command(
                token,
                &Caller::key(&key),
                Some(IdemKey(self.next_idem)),
                cmd,
            );
            self.pending.insert(token, (target, None));
        }
        self.sync_node(target);
    }

    fn step_once(&mut self, offer_work: bool) {
        let dt = self.rng.range(4 * MS, 18 * MS);
        self.clock.advance(dt);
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

        // Execute pending BatchStore disk operations.
        for i in 0..self.n {
            while let Some(op) = self.nodes[i].as_mut().and_then(|n| n.disk_ops.pop_front()) {
                let node = self.nodes[i].as_mut().unwrap();
                let done = node.wal_store.run(op);
                node.replica.disk_done(now, done, &mut node.out);
                self.sync_node(i);
            }
        }

        // Tick replicas and finish due loads.
        for i in 0..self.n {
            if let Some(node) = self.nodes[i].as_mut() {
                node.replica.tick(now, &mut node.out);
                self.sync_node(i);
            }
            self.run_loads(i, !offer_work);
        }

        if offer_work && self.rng.chance(2, 3) {
            self.offer_random();
        }
    }

    fn crash_and_restart_node(&mut self, i: usize) {
        let starve = self.nodes[i].as_ref().is_some_and(|n| n.starve_merges);
        self.nodes[i] = None;
        self.pending.retain(|_, (n, _)| *n != i);
        self.wal_disks[i].crash();
        self.store_disks[i].crash();
        self.crashes += 1;
        self.boot(i, starve);
    }

    /// Exercises real resumable disk checkpoint transfer (with mid-stream cut +
    /// crash + resume + install + reopen) from `source` to `victim` over a
    /// deterministic sealed checkpoint boundary.
    fn run_disk_checkpoint_transfer(&mut self, source: usize, victim: usize) {
        // Ensure `source` has drained at least one deterministic sealed checkpoint.
        let boundary = {
            let src = self.nodes[source].as_mut().unwrap();
            drain_disk_store(&mut src.disk_store);
            Self::sync_replica_slot(src);
            let Some(seal) = src.disk_store.levels().kept_seals().last() else {
                return;
            };
            seal.boundary
        };

        // Wipe victim's state store directory (simulating store disk loss while
        // keeping its consensus replica metadata).
        self.nodes[victim] = None;
        self.pending.retain(|_, (n, _)| *n != victim);
        self.store_disks[victim].wipe("part");

        let victim_dir = self.store_disks[victim].dir("part");
        let victim_settings = self.store_cfgs[victim].settings.clone();

        let mut sender = self.nodes[source]
            .as_ref()
            .unwrap()
            .disk_store
            .open_transfer_sender(boundary, SenderConfig::default())
            .expect("open transfer sender");
        let total = sender.total();
        let half = total / 2;
        let chunk_size = 512 + (self.rng.below(4) as usize) * 512;

        // First half: stream chunks up to `half`, then cut & crash receiver disk!
        let mut recv = TransferReceiver::begin(
            victim_dir.clone(),
            victim_settings.clone(),
            total,
            ReceiverConfig::default(),
            None,
        )
        .expect("begin transfer receiver");

        while !recv.is_ready_to_install() && recv.next_offset() < half {
            let off = recv.next_offset();
            let Some(chunk) = sender
                .read_chunk(off, chunk_size, self.clock.now())
                .expect("sender read_chunk")
            else {
                break;
            };
            match recv
                .write_chunk(chunk.offset, &chunk.data)
                .expect("write_chunk")
            {
                ChunkOutcome::NeedOffset { .. } => {}
                ChunkOutcome::ReadyToInstall => break,
            }
        }
        drop(recv);
        self.store_disks[victim].crash();

        // Resume (or restart cleanly if unsynced `incoming/` was lost or torn on crash),
        // finish streaming, and atomically install.
        let mut recv = match TransferReceiver::resume(
            victim_dir.clone(),
            victim_settings.clone(),
            ReceiverConfig::default(),
            None,
        ) {
            Ok(Some(resumed)) => resumed,
            Ok(None) | Err(ReceiverError::CorruptProgress(_)) => TransferReceiver::begin(
                victim_dir,
                victim_settings,
                total,
                ReceiverConfig::default(),
                None,
            )
            .expect("restart transfer receiver after crash"),
            Err(other) => panic!(
                "seed {}: unexpected transfer resume error: {other:?}",
                self.seed
            ),
        };

        while !recv.is_ready_to_install() {
            let off = recv.next_offset();
            let Some(chunk) = sender
                .read_chunk(off, chunk_size, self.clock.now())
                .expect("sender read_chunk resumed")
            else {
                assert!(recv.is_ready_to_install());
                break;
            };
            if matches!(
                recv.write_chunk(chunk.offset, &chunk.data)
                    .expect("write_chunk resumed"),
                ChunkOutcome::ReadyToInstall
            ) {
                break;
            }
        }
        let _ = recv
            .install(self.clock.as_ref(), InstallCleanup::PruneSuperseded)
            .expect("install received checkpoint");
        sender.finish();
        self.transfers_completed += 1;

        // Reboot victim: DiskStore opens directly from the installed checkpoint
        // and replays any committed log records past the checkpoint boundary.
        self.boot(victim, false);
    }

    fn exchange_cl5_reports(&mut self) {
        let reports: Vec<(u16, zr_state::transfer::StorePositionReport)> = (0..self.n)
            .filter_map(|i| {
                self.nodes[i]
                    .as_ref()
                    .map(|n| (i as u16, n.disk_store.store_position_report(false)))
            })
            .collect();
        for i in 0..self.n {
            let Some(node) = self.nodes[i].as_mut() else {
                continue;
            };
            for &(peer, report) in &reports {
                if usize::from(peer) == i {
                    continue;
                }
                let _ = node.cl5.observe_peer(peer, report);
            }
            assert!(
                node.cl5.divergences().is_empty(),
                "seed {}: CL5 seal divergence on node {i}: {:?}",
                self.seed,
                node.cl5.divergences()
            );
        }
    }

    fn settle(&mut self) {
        self.drop_packets = false;
        self.cut.fill(false);
        for i in 0..self.n {
            if self.nodes[i].is_none() {
                self.boot(i, false);
            }
            if let Some(node) = self.nodes[i].as_mut() {
                node.starve_merges = false;
            }
        }
        for _ in 0..3_000 {
            self.step_once(false);
            let Some(p) = self.primary_index() else {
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
                    && n.standby_core.applied() == head
            });
            if settled {
                // Drain all pending flushes/merges/seals on every replica along the
                // shared deterministic checkpoint schedule, then verify CL5 parity.
                for i in 0..self.n {
                    let node = self.nodes[i].as_mut().unwrap();
                    drain_disk_store(&mut node.disk_store);
                    Self::sync_replica_slot(node);
                    let seals: Vec<u64> = node
                        .disk_store
                        .levels()
                        .kept_seals()
                        .iter()
                        .map(|s| s.boundary)
                        .collect();
                    for b in seals {
                        if node.recorded_seals.insert(b)
                            && let Some(hash) = node.disk_store.checkpoint_manager().ring().get(b)
                        {
                            let _ = node.cl5.record_local_seal(b, hash);
                        }
                    }
                }
                self.exchange_cl5_reports();
                return;
            }
        }
        panic!(
            "seed {}: {}-replica DiskStore cluster never settled",
            self.seed, self.n
        );
    }

    fn verify_all_replicas(&self) {
        let head = self.nodes[0].as_ref().unwrap().replica.head();
        assert!(
            head > Lsn::ZERO && head >= self.max_commit,
            "seed {}: invalid settled head {head} (max_commit={})",
            self.seed,
            self.max_commit
        );
        for lsn in 1..=head.0 {
            assert!(
                self.committed_log.contains_key(&Lsn(lsn)),
                "seed {}: missing committed record at {lsn}",
                self.seed
            );
        }

        // Independent reference Core<Shelf> + MapStore replayed from committed log.
        let mut oracle = Core::new(self.app.clone(), 0, 1024, 1 << 20);
        let mut by_pos: BTreeMap<Lsn, TableDump> = BTreeMap::new();
        let v0 = oracle.tables_version().unwrap();
        by_pos.insert(Lsn::ZERO, dump_version(v0.as_ref()));
        for lsn in 1..=head.0 {
            oracle
                .apply_record(Lsn(lsn), &self.committed_log[&Lsn(lsn)])
                .expect("oracle apply");
            let v = oracle
                .publish_tables()
                .unwrap_or_else(|| oracle.tables_version().unwrap());
            by_pos.insert(Lsn(lsn), dump_version(v.as_ref()));
        }

        for (pos, reply) in &self.replies {
            assert!(
                *pos <= head,
                "seed {}: reply at {pos} past head {head}",
                self.seed
            );
            let rv = RecordView::parse(&self.committed_log[pos]).expect("parse record");
            let ctx = CodecCtx::new(
                0,
                rv.key,
                Position {
                    partition: 0,
                    lsn: *pos,
                },
            );
            let DecodeOutcome::Value(stored) =
                self.app.decode_reply(rv.reply, &ctx).expect("decode reply")
            else {
                panic!("seed {}: unexpected erased reply at {pos}", self.seed);
            };
            assert_eq!(
                *reply, stored,
                "seed {}: reply mismatch at {pos}",
                self.seed
            );
        }
        for (pos, query, answer) in &self.answers {
            check_query_answer(self.seed, *pos, query, answer, &by_pos[pos]);
        }

        // Every replica's DiskStore matches the oracle AND every other replica byte-for-byte!
        let want = &by_pos[&head];
        for (i, node) in self.nodes.iter().enumerate() {
            let node = node.as_ref().unwrap();
            assert_eq!(
                *node.standby_core.state(),
                *oracle.state(),
                "seed {}: replica {i} kernel state diverged",
                self.seed
            );
            verify_disk_version_against_dump(
                self.seed,
                &format!("n{}-replica-{i}", self.n),
                &node.disk_store.disk_version(),
                want,
            );
            assert!(
                node.cl5.divergences().is_empty(),
                "seed {}: CL5 divergence on replica {i}",
                self.seed
            );
        }
    }
}

fn run_cluster_seed(seed: u64) -> (u64, u64, u64) {
    // Alternate 3-replica (even) and 5-replica (odd) consensus groups.
    let n = if seed.is_multiple_of(2) { 3 } else { 5 };
    let mut cluster = DiskCluster::new(seed, n);

    // Phase 1: drive commands + queries under packet drops until records accumulate.
    for _ in 0..90 {
        cluster.step_once(true);
    }

    // Phase 2: temporarily isolate one replica to provoke view changes / leadership churn.
    if let Some(p) = cluster.primary_index() {
        let isolated = if cluster.rng.chance(1, 2) {
            p
        } else {
            (p + 1) % n
        };
        cluster.cut[isolated] = true;
        for _ in 0..35 {
            cluster.step_once(true);
        }
        cluster.cut[isolated] = false;
    }

    // Phase 3: crash & restart one replica, inject bit rot + parity repair on another.
    let crash_target = (cluster.rng.below(n as u64)) as usize;
    cluster.crash_and_restart_node(crash_target);

    for _ in 0..40 {
        cluster.step_once(true);
    }

    for _ in 0..80 {
        let ready = cluster.primary_index().is_some_and(|p| {
            cluster.nodes[p]
                .as_ref()
                .is_some_and(|n| !n.disk_store.levels().kept_seals().is_empty())
        });
        if ready {
            break;
        }
        cluster.step_once(true);
    }

    if let Some(p) = cluster.primary_index() {
        let rot_node = (p + 1) % n;
        if let Some(node) = cluster.nodes[rot_node].as_mut() {
            let live_ids = node.disk_store.levels().installed().file_ids();
            if let Some(&fid) = live_ids.iter().next() {
                let name = fid.file_name();
                if cluster.store_disks[rot_node].corrupt("part", &name, 16, 0x01) {
                    node.disk_store.cache().remove(fid, 0..64);
                    let dmg = RangeDamage {
                        file: fid,
                        slot: 0,
                        check: DamageCheck::Checksum,
                        reason: "cluster bit rot".to_string(),
                    };
                    let disp = node
                        .disk_store
                        .handle_damage(&dmg)
                        .expect("cluster parity repair");
                    assert!(matches!(disp, RepairDisposition::Repaired { .. }));
                    node.disk_store.cache().remove(fid, 0..64);
                    cluster.rots_repaired += 1;
                }
            }
        }
        // Phase 4: real disk-loss + interrupted/crashed/resumed DiskStore checkpoint transfer!
        let xfer_victim = (p + n - 1) % n;
        cluster.run_disk_checkpoint_transfer(p, xfer_victim);
    }

    // Phase 5: continue writing after transfer, then heal, settle, and verify all replicas.
    for _ in 0..35 {
        cluster.step_once(true);
    }
    cluster.settle();
    cluster.verify_all_replicas();

    (
        cluster.transfers_completed,
        cluster.crashes,
        cluster.rots_repaired,
    )
}

#[test]
fn cluster_disk_store_three_and_five_replicas_with_faults_and_transfer() {
    let seeds = soak_seeds(0x28F2_0000, DEFAULT_SEEDS);
    let results = each(seeds, run_cluster_seed);
    if !one_seed() {
        let transfers: u64 = results.iter().map(|r| r.0).sum();
        let crashes: u64 = results.iter().map(|r| r.1).sum();
        let rots: u64 = results.iter().map(|r| r.2).sum();
        assert!(
            transfers > 0,
            "expected completed disk checkpoint transfers"
        );
        assert!(crashes > 0, "expected replica crash/restarts");
        assert!(rots > 0, "expected cluster parity-repaired bit rots");
    }
}
