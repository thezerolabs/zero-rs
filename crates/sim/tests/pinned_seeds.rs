//! Seeds that once broke a rule, each kept with the world it broke it in.
//!
//! A sweep of many seeds finds a run that breaks a rule, and the run is
//! kept here from then on. The world of a seed is built here in full and
//! no variable of the environment changes it, so a seed stays the run it
//! was whatever the faults of the sweeps become.

use zero_rs_sim::{ClusterConfig, ClusterPlan, LogStore, NetFaults, run_cluster};
use zr_cluster::QueryMode;
use zr_io::Faults;

/// The steps of each seed.
const STEPS: u64 = 3000;

/// Whether the group of a seed keeps its logs whole: every other dozen of
/// seeds saves no snapshot, so no log is released.
fn keeps_its_logs(seed: u64) -> bool {
    (seed / 12).is_multiple_of(2)
}

/// A group of three. On every disk a crash can leave torn sectors as
/// noise, lose a new directory or keep the cache, and by the seed it
/// keeps, loses or tears what was not synced. One seed in four has a
/// network that loses, repeats and holds back messages.
fn group_of_three(seed: u64) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, 3);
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
        crash_scramble: (1, 2),
        crash_tear_block: (0, 1),
        crash_lose_dir: (1, 2),
        crash_keep_cache: (1, 4),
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

/// The disks of the replicas that may be damaged, at most f of them, on
/// top of the group's: writes torn by blocks of 4 KiB, bits that rot where
/// the logs are kept whole, and calls the disk refuses: resizes, creations,
/// renamings, removals and reads, and a disk that fills up. A replica whose
/// disk refuses a call stops and starts again.
fn refusing_calls(seed: u64, base: Faults) -> Faults {
    Faults {
        crash_tear_block: (1, 4),
        set_len_fail: (1, 20),
        rot: if keeps_its_logs(seed) {
            (1, 2000)
        } else {
            (0, 1)
        },
        lost_write: (0, 1),
        misdirected_write: (0, 1),
        create_fail: (1, 200),
        rename_fail: (1, 100),
        remove_fail: (1, 200),
        read_fail: (1, 400),
        full: (1, 2000),
        dir_sync_fail: (0, 1),
        ..base
    }
}

/// Runs the group of three of `seed`, whose damaged disks refuse calls,
/// through crashes, partitions, stalls and damage, and holds it to every
/// rule.
#[track_caller]
fn a_group_whose_damaged_disks_refuse_calls_keeps_every_rule(seed: u64) {
    let cfg = group_of_three(seed);
    let plan = ClusterPlan {
        steps: STEPS,
        damage_snapshot: (0, 1),
        damaged_disk: Some(refusing_calls(seed, cfg.disk.clone())),
        ..ClusterPlan::default()
    };
    if let Err(failure) = run_cluster(cfg, &plan) {
        panic!("{failure}");
    }
}

/// The run that found a committed position lost. A replica acknowledged a
/// batch that was then committed, and a crash and flipped bytes left it
/// the last batch of that replica's log, with neither its header nor its
/// chain hash readable. A view change starts in which the replica follows
/// the log that was chosen, and another starts before the batch is whole
/// again. The replica must not offer a log without the batch then: a new
/// primary that chose such a log would commit the position a second time,
/// with another batch.
#[test]
fn a_committed_batch_one_replica_can_no_longer_read_is_still_in_the_log_after_two_view_changes() {
    a_group_whose_damaged_disks_refuse_calls_keeps_every_rule(33_065_078);
}

/// The run that found anomalies counted after a release. A replica starts
/// again with a damaged batch whose header is lost and catches up with its
/// primary from below that batch. While it does, it releases its log past
/// the batch. The catch-up and the release must agree on where the log
/// starts: headers the primary shows from below the new start name nothing
/// this log holds, and the replica counts no anomaly for them.
///
/// The run no longer reaches that state since a replica writes the batch of
/// the log it follows over one it cannot read, where it cut its log before:
/// it passes without the release's part of the fix. The test
/// `a_backup_that_releases_its_log_past_where_its_catch_up_stands_goes_on_from_the_new_start`
/// of the cluster crate holds the release to it.
#[test]
fn a_replica_that_releases_its_log_while_it_catches_up_counts_no_anomaly() {
    a_group_whose_damaged_disks_refuse_calls_keeps_every_rule(33_056_392);
}

/// The run that found a replica distrusting its own log after crashes its
/// disk took without fault. An append failed at the sync of its file and
/// the store stopped; what that sync covered was left in a state only a
/// crash shows. The machine kept its cache, so the starts after it found
/// the batch whole, and the replica appended after it. A crash of the
/// machine then showed the batch lost, its file empty at the front of the
/// log, its name made durable by a sync of the directory since; a start
/// that took the file out left a gap the replica cut its whole log at, as
/// if its disk had lost writes it reported durable. A start now copies the
/// last batch it finds into a file of its own, synced, before it reports
/// it, where the disk has room, so that batch is durable before anything is
/// appended after it.
#[test]
fn a_replica_whose_start_finds_an_empty_batch_file_in_the_middle_of_its_log_still_trusts_it() {
    a_group_whose_damaged_disks_refuse_calls_keeps_every_rule(33_081_849);
}

/// The group of `replicas` of a seed of the cluster tests' chaos, as they
/// build it. By the seed, a crash keeps, loses or tears what was not
/// synced; one seed in four has a network that loses, repeats and holds
/// back messages; and a quarter of the seeds, by a hash of the seed, run on
/// the model of a store that tells where a batch starts only by its header.
fn chaos_group(seed: u64, replicas: u16) -> ClusterConfig {
    let mut cfg = ClusterConfig::new(seed, replicas);
    cfg.disk = match seed % 3 {
        0 => Faults {
            crash_keep: (0, 1),
            crash_tear: (0, 1),
            ..Faults::default()
        },
        1 => Faults {
            crash_keep: (0, 1),
            crash_tear: (1, 1),
            ..Faults::default()
        },
        _ => Faults::default(),
    };
    if (seed / 3).is_multiple_of(4) {
        cfg.net = NetFaults {
            drop: (1, 8),
            duplicate: (1, 20),
            hold: (1, 5),
            ..NetFaults::default()
        };
    }
    cfg.runs_as_one = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 62 == 0;
    cfg
}

/// The group of three of a seed whose primaries answer reads under their
/// backups' leases, with every clock within the drift the lease allows
/// for, as the cluster tests build it.
fn reading_under_leases(seed: u64) -> ClusterConfig {
    let mut cfg = chaos_group(seed, 3);
    cfg.max_drift_ppm = 45_000;
    cfg.tune = |c| c.query_mode = QueryMode::Lease;
    cfg
}

/// The run that found committed positions lost after an install. A replica
/// installed a snapshot received from a peer over a log that did not know
/// its chain hash at the snapshot's base, and cut every batch after the
/// base, though nothing showed them to differ from the committed log. A
/// view change then chose a log without batches that had been committed.
/// The install keeps such batches (D316).
#[test]
fn a_replica_that_installs_a_snapshot_over_batches_of_unknown_chain_hash_keeps_what_was_committed()
{
    let plan = ClusterPlan {
        steps: STEPS,
        ..ClusterPlan::default()
    };
    if let Err(failure) = run_cluster(reading_under_leases(23_010_118), &plan) {
        panic!("{failure}");
    }
}

/// The run that found a start refusing a log its damage left, on segments.
/// The last batch of one segment of a replica's log had lost its header,
/// and nothing after it in that segment could be read; the next segment
/// had lost its own header, which says where it starts. A start dropped the
/// units of that batch as it entered the next segment, then found the
/// batch's position missing where no unit held them, and refused the log
/// at every start from then on. A start now keeps those units as the
/// batch's. The run no longer meets that shape since the start's rule for
/// the tail changed; the shape itself is the segment store's test of a
/// segment that lost its header after one that lost its last batch and
/// its end.
#[test]
fn a_replica_on_segments_whose_log_lost_a_segment_header_after_a_batch_without_its_own_starts() {
    let mut cfg = chaos_group(3_000_636, 3);
    cfg.store = LogStore::segments(3_000_636);
    let plan = ClusterPlan {
        steps: STEPS,
        ..ClusterPlan::default()
    };
    if let Err(failure) = run_cluster(cfg, &plan) {
        panic!("{failure}");
    }
}
