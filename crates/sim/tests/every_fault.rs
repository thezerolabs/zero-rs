//! Every fault of the simulated disk at once.
//!
//! One node first: a log padded to its write unit, on a disk whose calls
//! fail, that fills up, stalls, cuts reads short, leaves a write-and-sync
//! hanging, and at a crash keeps its cache, tears by blocks and leaves torn
//! sectors as noise. A seed passes when every rule holds, or when the node
//! refuses to go on and says that what it holds is damaged, on a disk that
//! did damage it.
//! One node cannot do better than that on such a disk, and it may never do
//! worse: nothing acknowledged is lost unseen, and nothing is acknowledged
//! early.
//!
//! Then groups of three and of five, with what a crash does to writes that
//! were not synced on every disk, and what damages data that was durable
//! on the disks of at most f replicas. A group has to keep every rule:
//! what one disk loses, the others hold.
//!
//! Some faults are out of the set that is on by default, because a rule
//! breaks or a start is refused under them today. Each test says which and
//! why. `ZR_SIM_ALSO` turns such faults on as well, `ZR_SIM_ONLY` runs
//! with the named faults and no others, and `ZR_SIM_NOT` turns the named
//! faults off; all three take the names of the fields
//! of `Faults`, separated by commas, and four names more: `unpadded` (one
//! node: the log does not pad its appends), `released` (groups: bits rot
//! also where logs are released),
//! `damage_snapshot` (groups: snapshot files of the damaged
//! replicas are damaged) and `tear_block_everywhere` (groups: every disk
//! tears by blocks, not only those of the damaged replicas).
//!
//! `ZR_SIM_SEEDS` sets how many seeds each test runs and `ZR_SIM_STEPS`
//! how many steps each takes. `ZR_SIM_SEED` runs one seed alone.

mod common;

use common::*;
use zero_rs_sim::{ClusterConfig, ClusterPlan, Followers, NetFaults, VIEW_DIR, run_cluster};
use zr_core::{Projection, StoreError, Timestamp, ViewBatch, ViewRead};
use zr_store::dview::manifest::parse_manifest_name;
use zr_store::dview::{DEFAULT_PACE, DiskViewConfig};
use zr_testkit::ledger::Fact;

/// View projection attached to the single-node soak: mixes blind puts,
/// deletes, delete-and-reinsert in a single record, and read-modify-write
/// counters through `project_read`.
struct SoakAccounts;

struct EmptyView;

impl ViewRead for EmptyView {
    fn get(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(None)
    }
}

impl Projection<Ledger> for SoakAccounts {
    fn name(&self) -> &str {
        "soak_accounts"
    }

    fn project(&mut self, lsn: Lsn, at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        let _ = self.project_read(&EmptyView, lsn, at, key, fact, out);
    }

    fn project_read(
        &mut self,
        view: &dyn ViewRead,
        lsn: Lsn,
        _at: Timestamp,
        key: &[u8],
        fact: &Fact,
        out: &mut ViewBatch,
    ) -> Result<(), StoreError> {
        let account = String::from_utf8_lossy(key);
        let count_key = format!("count/{account}");
        let next = match view.get(count_key.as_bytes())? {
            Some(bytes) => {
                String::from_utf8_lossy(&bytes)
                    .parse::<u64>()
                    .expect("count is a decimal integer")
                    + 1
            }
            None => 1,
        };
        out.put(count_key, next.to_string());
        match fact {
            Fact::Deposited(n) => out.put(format!("last/{account}"), format!("{lsn} +{n}")),
            Fact::Withdrawn(n) => out.put(format!("last/{account}"), format!("{lsn} -{n}")),
            Fact::ReminderSet { id, due, note } => out.put(
                format!("reminder/{id:06}"),
                format!("{account} {due} {}", String::from_utf8_lossy(note)),
            ),
            Fact::ReminderForgotten { id } => out.delete(format!("reminder/{id:06}")),
            Fact::Reminded { id, note } => {
                out.delete(format!("reminder/{id:06}"));
                out.put(
                    format!("reminded/{account}"),
                    format!("{lsn} {id} {}", String::from_utf8_lossy(note)),
                );
            }
            Fact::Padded(bytes) => out.put(
                format!("padded/{account}"),
                format!("{lsn} {}", bytes.len()),
            ),
        }
        Ok(())
    }
}

/// Small disk-view settings for the single-node every-fault soak, sized so
/// even a full 1024-record catch-up step fits within one journal batch.
fn soak_disk_view_config(seed: u64) -> DiskViewConfig {
    DiskViewConfig {
        partition: 0,
        projection: "soak_accounts".into(),
        app_version: "1".into(),
        cluster: 0,
        reads_only_through_step: true,
        journal_secret: seed ^ 0x736f_616b_7669_6577,
        max_batch_bytes: 256 << 10,
        journal_segment_bytes: 68 * 4096,
        scan_page_bytes: 128,
        table_bytes: 1 << 10,
        block_bytes: 4096,
        run_bytes: 16 << 10,
        filter_bits: 10,
        filter_key: *b"soak-disk-view!!",
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        pace: DEFAULT_PACE,
        step_bytes: 4096,
        step_cap_bytes: 24 << 10,
        cache_bytes: 32 << 10,
        open_files: 4,
        ..DiskViewConfig::default()
    }
}

fn disk_view_manifest_advances(world: &World<Ledger>) -> u64 {
    let dir = format!("{VIEW_DIR}/0");
    world.disk().undisturbed(|| {
        world
            .disk()
            .dir(&dir)
            .list()
            .unwrap_or_default()
            .iter()
            .filter_map(|name| parse_manifest_name(name))
            .max()
            .unwrap_or(0)
            .saturating_sub(1)
    })
}

/// The seeds of each test unless `ZR_SIM_SEEDS` says otherwise.
const SEEDS_OF_ONE: u64 = 240;
const SEEDS_OF_THREE: u64 = 16;
const SEEDS_OF_FIVE: u64 = 8;
const SEEDS_OF_ONE_KIND_MORE: u64 = 60;
/// The steps of each seed unless `ZR_SIM_STEPS` says otherwise.
const STEPS_OF_ONE: u64 = 300;
const STEPS_OF_A_GROUP: u64 = 3000;

/// Whether `var` names `name`, if it is set.
fn names(var: &str, name: &str) -> Option<bool> {
    std::env::var(var)
        .ok()
        .map(|list| list.split(',').any(|n| n.trim() == name))
}

/// Whether the faults were chosen by hand: the counts of a run are not
/// held to anything then.
fn chosen() -> bool {
    std::env::var("ZR_SIM_ONLY").is_ok() || std::env::var("ZR_SIM_NOT").is_ok()
}

/// Whether the fault `name` is on: never if `ZR_SIM_NOT` names it; with
/// `ZR_SIM_ONLY`, if it is named there; and without, if it is in the
/// default set or `ZR_SIM_ALSO` names it.
fn on(name: &str, by_default: bool) -> bool {
    if names("ZR_SIM_NOT", name) == Some(true) {
        return false;
    }
    match names("ZR_SIM_ONLY", name) {
        Some(named) => named,
        None => by_default || names("ZR_SIM_ALSO", name) == Some(true),
    }
}

/// `chance` if the fault `name` is on, and none if not.
fn when(name: &str, by_default: bool, chance: (u64, u64)) -> (u64, u64) {
    if on(name, by_default) { chance } else { (0, 1) }
}

/// The node of a seed: segments of every size, with and without snapshots,
/// the log released behind them on every other seed, and padded to the
/// write unit, 4096 bytes, on files that report a direct alignment of 512
/// or of 4096.
fn node(seed: u64) -> SimConfig {
    SimConfig {
        seed,
        segment_size: [4096, 8192, 65_536][(seed / 4 % 3) as usize],
        snapshot_every: [0, 6, 25][(seed / 12 % 3) as usize],
        release: seed % 2 == 1,
        direct_align: if on("unpadded", false) {
            1
        } else {
            [512, 4096][(seed / 2 % 2) as usize]
        },
        write_unit: if on("unpadded", false) { 1 } else { 4096 },
        ..SimConfig::default()
    }
}

/// The faults of one node's disk, on top of `base`.
///
/// Out of the default set, each for a rule that breaks or a start that is
/// refused with nothing damaged by the disk:
///
/// - `rot`, `lost_write`, `misdirected_write`: damage to the last batch of
///   the log is taken for a torn write and cut off, and a last write that
///   was lost cannot be told from one never made, so acknowledged records
///   are lost unseen (DX16017).
/// - `unpadded`: a log that does not pad its appends rewrites sectors that
///   hold acknowledged batches, and a torn sector left as noise takes them
///   (DX16013). The node halts and says so: this one only makes the halts
///   many.
///
/// Directory syncs and removals fail on every seed, also where the log is
/// released behind snapshots: a snapshot whose directory sync failed is
/// not held when the store is opened again, so no log is released behind
/// one that a crash can take (DX11700, DX11701).
fn faults_of_a_node(base: Faults) -> Faults {
    Faults {
        dir_sync_fail: when("dir_sync_fail", true, (1, 25)),
        create_fail: when("create_fail", true, (1, 30)),
        rename_fail: when("rename_fail", true, (1, 12)),
        remove_fail: when("remove_fail", true, (1, 30)),
        set_len_fail: when("set_len_fail", true, (1, 12)),
        full: when("full", true, (1, 150)),
        read_fail: when("read_fail", true, (1, 40)),
        crash_keep_cache: when("crash_keep_cache", true, (1, 4)),
        crash_scramble: when("crash_scramble", true, (1, 2)),
        crash_tear_block: when("crash_tear_block", true, (1, 6)),
        crash_lose_dir: when("crash_lose_dir", true, (1, 2)),
        stall: when("stall", true, (1, 20)),
        stall_for: (1_000_000, 2_000_000_000),
        hang: when("hang", true, (1, 80)),
        short_read: when("short_read", true, (1, 8)),
        rot: when("rot", false, (1, 400)),
        lost_write: when("lost_write", false, (1, 60)),
        misdirected_write: when("misdirected_write", false, (1, 60)),
        ..base
    }
}

#[test]
fn one_node_keeps_every_rule_or_halts_and_says_so_on_a_disk_that_fails_stalls_hangs_and_tears() {
    let all = soak_seeds(30_000, SEEDS_OF_ONE);
    let count = all.len() as u64;
    let steps = soak_steps(STEPS_OF_ONE);
    let runs = each(all, |seed| {
        // The world starts on a sound disk with a disk-backed view follower.
        // The faults begin with the load.
        let followers =
            Followers::new().disk_view(|| Box::new(SoakAccounts), soak_disk_view_config(seed));
        let mut world = World::with_followers(Ledger, node(seed), followers)
            .unwrap_or_else(|e| panic!("seed {seed}: the world could not start: {e}"));
        world
            .disk()
            .set_faults(faults_of_a_node(world.disk().faults()));
        let mut load = Load::new(Mix::all());
        let plan = Plan {
            steps,
            ..Plan::default()
        };
        let outcome = drive(&mut world, &plan, &mut load);
        let disk = world.disk().stats();
        let (kept, halted, acknowledged, looked_up, views_checked, manifest_advances) =
            match outcome {
                Ok(report) => {
                    if let Err(e) = load.one_answer_each() {
                        fail(&world, e);
                    }
                    let looked_up = load.acknowledged_are_in_the_log(&mut world);
                    (
                        1,
                        0,
                        report.checked.acknowledged,
                        looked_up,
                        report.checked.views,
                        disk_view_manifest_advances(&world),
                    )
                }
                // The node refused to go on and said that what it holds is
                // damaged, on a disk that did damage it.
                Err(failure) if failure.error.is_damage() && disk.damage() > 0 => {
                    (0, 1, 0, 0, 0, 0)
                }
                Err(failure) => return Err(failed(failure)),
            };
        Ok([
            kept,
            halted,
            disk.crashes,
            disk.process_crashes,
            disk.failed_dir_syncs,
            disk.failed_creates + disk.failed_renames + disk.failed_removes + disk.failed_set_lens,
            disk.no_room,
            disk.failed_reads,
            disk.scrambled_sectors,
            disk.torn_blocks,
            disk.stalls,
            disk.hung_write_syncs,
            disk.rotted_bits,
            disk.lost_writes + disk.misdirected_writes,
            acknowledged,
            looked_up,
            disk.short_reads,
            views_checked,
            manifest_advances,
        ])
    });
    let runs = all_passed(runs);
    let [
        kept,
        halted,
        crashes,
        process_crashes,
        dir_syncs,
        calls,
        no_room,
        reads,
        scrambled,
        torn_blocks,
        stalls,
        hung,
        rotted,
        lied,
        acknowledged,
        looked_up,
        short_reads,
        views_checked,
        manifest_advances,
    ] = total(&runs);
    println!(
        "one node, {count} seeds of {steps} steps: {kept} kept every rule, {halted} halted and said the disk damaged what they held"
    );
    println!(
        "  {crashes} crashes of the machine and {process_crashes} of the process alone; failed: {dir_syncs} directory syncs, {calls} creations, renames, removals and resizes, {reads} reads; {no_room} calls found the disk full; {short_reads} reads cut short"
    );
    println!(
        "  {scrambled} sectors and {torn_blocks} blocks left as noise, {stalls} calls stalled, {hung} write-and-syncs hung, {rotted} bits rotted, {lied} synced writes lost or misdirected"
    );
    println!(
        "  checked: {acknowledged} acknowledged commands against the history, {looked_up} looked up in the log, {views_checked} disk view comparisons, {manifest_advances} disk view manifest advances"
    );
    if one_seed() || chosen() {
        return;
    }
    for (what, n) in [
        ("crashes of the process alone", process_crashes),
        ("failed directory syncs", dir_syncs),
        ("failed creations, renames, removals and resizes", calls),
        ("calls that found the disk full", no_room),
        ("failed reads", reads),
        ("sectors left as noise", scrambled),
        ("blocks left as noise", torn_blocks),
        ("stalled calls", stalls),
        ("write-and-syncs that hung", hung),
        ("reads cut short", short_reads),
    ] {
        assert!(n > 0, "no {what} in {count} seeds");
    }
    assert!(
        4 * kept >= count,
        "only {kept} of {count} seeds kept every rule to the end"
    );
    assert!(
        looked_up >= 5 * kept,
        "only {looked_up} acknowledged commands were looked up"
    );
    assert!(
        views_checked >= kept,
        "only {views_checked} disk view checks ran across {kept} seeds"
    );
    assert!(
        manifest_advances >= kept,
        "disk view advanced its manifest only {manifest_advances} times across {kept} seeds"
    );
}

/// Whether the group of a seed keeps its logs whole: every other dozen of
/// seeds saves no snapshot, so no log is released.
fn keeps_its_logs(seed: u64) -> bool {
    (seed / 12).is_multiple_of(2)
}

/// The group of a seed. On every disk a crash can leave torn sectors as
/// noise, lose a new directory or keep the cache, and by the seed it
/// keeps, loses or tears what was not synced. One seed in four has a
/// network that loses, repeats and holds back messages.
///
/// Out of the default set: `tear_block_everywhere`. A superblock keeps its
/// two copies in the first 1024 bytes of one file, so a write of one copy
/// that is torn by blocks of 4 KiB can leave both as noise. One replica
/// that loses its superblock recovers from its peers; when a crash does it
/// to more than f at a time, the group never settles (DX16023).
fn group(seed: u64, replicas: u16) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, replicas);
    if keeps_its_logs(seed) {
        cfg.snapshot_every = u64::MAX;
    }
    let crash = match seed % 3 {
        // Every write that was not synced is lost.
        0 => Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        },
        // Every one is torn.
        1 => Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..Faults::default()
        },
        _ => Faults::default(),
    };
    cfg.disk = Faults {
        crash_scramble: when("crash_scramble", true, (1, 2)),
        crash_tear_block: when("tear_block_everywhere", false, (1, 4)),
        crash_lose_dir: when("crash_lose_dir", true, (1, 2)),
        crash_keep_cache: when("crash_keep_cache", true, (1, 4)),
        ..crash
    };
    if (seed / 3).is_multiple_of(4) {
        cfg.net = NetFaults {
            drop: (1, 8),
            duplicate: (1, 20),
            hold: (1, 5),
            ..NetFaults::default()
        };
    }
    cfg
}

/// The faults of the disks of the replicas that may be damaged, at most f
/// of them, on top of the group's: writes torn by blocks of 4 KiB;
/// resizes, creations, renamings, removals and reads that fail, and a disk
/// that fills up; and, where the logs are kept whole (`kept`), bits that
/// rot. A replica whose disk refuses a call stops and starts again, and
/// the group goes on without it meanwhile.
///
/// Out of the default set (DX16023, DX16506):
///
/// - `lost_write` and `misdirected_write`: one write that a disk reported
///   durable and then lost, or put in another place, on one replica of
///   three can lose batches the group committed. A replica whose log shows
///   such a write recovers from its peers, but its log does not always
///   show it, and a log that lacks committed batches without showing it
///   can be chosen in a view change. A group does not yet keep every rule
///   under them on at most f replicas. `ZR_SIM_ALSO` and `ZR_SIM_ONLY` put
///   them on the disks of the damaged replicas of every seed, also where
///   logs are released.
/// - `dir_sync_fail`: a replica whose directory sync failed and whose
///   process then starts again with the cache as it was acts on changes to
///   the directory that the failed sync left in doubt, and a later crash
///   of the machine keeps some of them and not others. With
///   `ZR_SIM_ONLY=dir_sync_fail,crash_keep_cache`, 13 seeds of 2,000 of
///   three and 13 of 1,000 of five broke a rule: in all but one a keeper
///   found a log that starts after the newest snapshot on its disk, most
///   of them where logs are kept whole, and in one the log of a replica,
///   where a batch does not follow the one before it, did not heal.
///   `ZR_SIM_ONLY=dir_sync_fail` broke none in 3,000 seeds of three and
///   2,000 of five.
/// - `released`: where logs are released behind snapshots, nothing rots.
///   Rot can take a snapshot, and a replica that released its log and
///   finds no snapshot whole has nothing to start from and does not ask a
///   peer for one.
fn faults_of_a_damaged_replica(kept: bool, base: Faults) -> Faults {
    let kept_or_asked = kept || on("released", false);
    Faults {
        crash_tear_block: if on("crash_tear_block", true) {
            (1, 4)
        } else {
            base.crash_tear_block
        },
        set_len_fail: when("set_len_fail", true, (1, 20)),
        rot: when("rot", kept_or_asked, (1, 2000)),
        lost_write: when("lost_write", false, (1, 300)),
        misdirected_write: when("misdirected_write", false, (1, 300)),
        create_fail: when("create_fail", true, (1, 200)),
        rename_fail: when("rename_fail", true, (1, 100)),
        remove_fail: when("remove_fail", true, (1, 200)),
        read_fail: when("read_fail", true, (1, 400)),
        full: when("full", true, (1, 2000)),
        dir_sync_fail: when("dir_sync_fail", false, (1, 200)),
        ..base
    }
}

/// One kind of call that the disk of a damaged replica refuses twice as
/// often as the others, a different kind on each seed: creations,
/// renamings, removals, reads, or the disk fills up.
fn refusing_one_kind_more(seed: u64, base: Faults) -> Faults {
    match seed % 5 {
        0 => Faults {
            create_fail: (1, 100),
            ..base
        },
        1 => Faults {
            rename_fail: (1, 50),
            ..base
        },
        2 => Faults {
            remove_fail: (1, 100),
            ..base
        },
        3 => Faults {
            read_fail: (1, 200),
            ..base
        },
        _ => Faults {
            full: (1, 1000),
            ..base
        },
    }
}

/// Runs the groups of `replicas` and says what they met. With `one_more`,
/// the disks of the damaged replicas refuse one kind of call more.
fn groups(replicas: u16, base: u64, seeds: u64, one_more: bool) {
    let all = soak_seeds(base, seeds);
    let count = all.len() as u64;
    let steps = soak_steps(STEPS_OF_A_GROUP);
    let runs = each(all, |seed| {
        let cfg = group(seed, replicas);
        let mut damaged = faults_of_a_damaged_replica(keeps_its_logs(seed), cfg.disk.clone());
        if one_more {
            damaged = refusing_one_kind_more(seed, damaged);
        }
        let plan = ClusterPlan {
            steps,
            damage_snapshot: when("damage_snapshot", false, (1, 300)),
            damaged_disk: Some(damaged),
            ..ClusterPlan::default()
        };
        match run_cluster(cfg, &plan) {
            Ok(r) => Ok([
                r.writes[2],
                r.reads[2],
                r.crashes,
                r.kills,
                r.corruptions,
                r.io_failures,
                r.disks_lost,
                r.snapshots_damaged,
                r.disk_damage,
                r.disk_refusals,
                r.keeper_stops,
                r.installed,
                r.repaired,
                r.view_changes,
            ]),
            Err(failure) => {
                let text = failure.to_string();
                let broke: Vec<&str> = text
                    .lines()
                    .skip(1)
                    .take_while(|line| !line.starts_with("---"))
                    .map(str::trim)
                    .collect();
                let line = format!("seed {} broke: {}", failure.seed, broke.join("; "));
                Err((failure.seed, line, text))
            }
        }
    });
    let runs = all_passed(runs);
    let [
        writes,
        reads,
        crashes,
        kills,
        corruptions,
        io_failures,
        disks_lost,
        snapshots_damaged,
        disk_damage,
        disk_refusals,
        keeper_stops,
        installed,
        repaired,
        view_changes,
    ] = total(&runs);
    println!(
        "groups of {replicas}, {count} seeds of {steps} steps, every rule kept: {writes} writes acknowledged, {reads} reads answered, {view_changes} view changes"
    );
    println!(
        "  {crashes} crashes, {kills} kills, {disks_lost} disks lost, {corruptions} bytes of batches flipped, {io_failures} writes and syncs failed, {snapshots_damaged} snapshot files damaged"
    );
    println!(
        "  the disks damaged what they held {disk_damage} times and refused {disk_refusals} other calls, {keeper_stops} of them stopped a replica beside its log; {repaired} batches repaired, {installed} snapshots installed"
    );
    if one_seed() || chosen() {
        return;
    }
    for (what, n) in [
        ("writes acknowledged", writes),
        ("crashes", crashes),
        ("times a disk damaged what it held", disk_damage),
        ("calls a disk refused", disk_refusals),
    ] {
        assert!(n > 0, "the groups met no {what}");
    }
    assert!(
        !one_more || keeper_stops > 0,
        "no refused call stopped a replica beside its log"
    );
}

#[test]
fn a_group_of_three_keeps_every_rule_while_disks_tear_and_some_rot_and_refuse_calls() {
    groups(3, 33_000_000, SEEDS_OF_THREE, false);
}

#[test]
fn a_group_of_five_keeps_every_rule_while_disks_tear_and_some_rot_and_refuse_calls() {
    groups(5, 35_000_000, SEEDS_OF_FIVE, false);
}

/// Groups of three again, over more seeds, and on each seed the disks of
/// the damaged replicas refuse one kind of call twice as often as the
/// others: creations, renamings, removals, reads, or the disk fills up.
/// `ZR_SIM_NOT` with the five names refuses one kind alone on each seed. A
/// replica whose disk refuses a call to what stands beside its log has to
/// stop and start again with no rule broken (DX16024), and some here do.
#[test]
fn groups_of_three_keep_every_rule_when_a_disk_refuses_one_kind_of_call_more() {
    groups(3, 33_000_000, SEEDS_OF_ONE_KIND_MORE, true);
}
