//! The store that keeps one replica's log and superblock on its simulated
//! disk (D317): the cluster's batch store, the one a runtime runs, with
//! the phases of each operation spread over simulated time, so that a crash
//! can fall between any two of them.

use std::collections::VecDeque;
use std::io;

use zr_base::Rng;
use zr_cluster::{Boot, DiskDone, DiskOp};
use zr_core::Nanos;
use zr_io::SimDisk;
pub(crate) use zr_store::batches::Held;
pub use zr_store::batches::{BATCH_AT, BootStats, StoreStats, batch_file, batch_of};
use zr_store::batches::{BatchStore, Pending};

/// The directory of a replica's log on its disk: one file per batch.
pub const CLUSTER_LOG_DIR: &str = "log";

/// The directory of a replica's superblock on its disk.
pub const CLUSTER_META_DIR: &str = "meta";

/// The directory of a replica's snapshots on its disk: those its standby
/// saves, which the store reads for a peer that needs one, and the one it
/// receives from a peer.
pub const CLUSTER_SNAP_DIR: &str = "snap";

struct Work {
    pending: Pending,
    due: Nanos,
    /// Whether it writes a batch over one that cannot be read.
    over: bool,
}

/// One replica's store, while the replica runs.
pub struct ReplicaStore {
    store: BatchStore,
    rng: Rng,
    latency: (Nanos, Nanos),
    queue: VecDeque<DiskOp>,
    work: Option<Work>,
    /// Whether the operation last reported was to write a batch over one
    /// that cannot be read.
    over: bool,
}

impl ReplicaStore {
    /// Formats the superblock of a new replica on `disk`: view 0 of the
    /// cluster and partition given, written once so that both copies are
    /// whole (D310).
    pub fn format(disk: &SimDisk, cluster_id: u64, partition: u32) -> io::Result<()> {
        BatchStore::format(
            &*disk.dir(CLUSTER_LOG_DIR),
            disk.dir(CLUSTER_META_DIR),
            cluster_id,
            partition,
        )
    }

    /// Opens the store on `disk` as a replica starts, and says what it
    /// found. Everything it reports is durable when this returns: a replica
    /// that started after its process died, with the machine still up, may
    /// find writes that were never synced, and acts on them.
    pub fn boot(
        disk: &SimDisk,
        seed: u64,
        latency: (Nanos, Nanos),
    ) -> io::Result<(ReplicaStore, Boot, BootStats)> {
        let (mut store, boot, stats) =
            BatchStore::boot(disk.dir(CLUSTER_LOG_DIR), disk.dir(CLUSTER_META_DIR))?;
        store.keep_snapshots(disk.dir(CLUSTER_SNAP_DIR))?;
        store.track_held();
        let store = ReplicaStore {
            store,
            rng: Rng::new(seed),
            latency,
            queue: VecDeque::new(),
            work: None,
            over: false,
        };
        Ok((store, boot, stats))
    }

    /// Takes an operation at time `now`. It starts at once if nothing else
    /// is under way.
    pub fn give(&mut self, op: DiskOp, now: Nanos) {
        if self.store.stopped() {
            return;
        }
        self.queue.push_back(op);
        if self.work.is_none() {
            self.start_next(now);
        }
    }

    /// When the operation under way takes its next step, if one is.
    pub fn due(&self) -> Option<Nanos> {
        self.work.as_ref().map(|w| w.due)
    }

    /// Whether the store has stopped after a failure.
    pub fn stopped(&self) -> bool {
        self.store.stopped()
    }

    /// What the store has done.
    pub fn stats(&self) -> &StoreStats {
        self.store.stats()
    }

    /// The changes in which batches it holds durable since this was last
    /// called.
    pub(crate) fn take_held(&mut self) -> Vec<Held> {
        self.store.take_held()
    }

    /// Whether the operation last reported by [`ReplicaStore::advance`]
    /// was to write a batch over one that cannot be read.
    pub(crate) fn wrote_over(&self) -> bool {
        self.over
    }

    /// Takes the next step of the operation under way, which is due at or
    /// before `now`. Returns its report if it is done; the next operation
    /// then starts at once.
    pub fn advance(&mut self, now: Nanos) -> Option<DiskDone> {
        let mut work = self.work.take()?;
        let Some(done) = self.store.step(&mut work.pending) else {
            work.due = now + self.delay();
            self.work = Some(work);
            return None;
        };
        self.over = work.over;
        if done == DiskDone::Failed {
            self.queue.clear();
        } else {
            self.start_next(now);
        }
        Some(done)
    }

    fn delay(&mut self) -> Nanos {
        let (lo, hi) = self.latency;
        let lo = lo.max(1);
        self.rng.range(lo, hi.max(lo))
    }

    /// Starts the next operation: its first writes reach the cache now.
    fn start_next(&mut self, now: Nanos) {
        let Some(op) = self.queue.pop_front() else {
            return;
        };
        let over = matches!(op, DiskOp::Overwrite { .. });
        let pending = self.store.begin(op);
        let due = now + self.delay();
        self.work = Some(Work { pending, due, over });
    }
}

/// Makes `boot` the report of a store that tells where a batch starts only
/// by the batch's header. Such a store cannot tell two neighbouring batches
/// apart once both headers are lost, so a run of them becomes one batch
/// without a header, which may go on past the superblock's commit point.
/// The last batch of the log stays by itself, since a report has no way to
/// say where a run at the end of the log ends.
pub(crate) fn runs_as_one(boot: &mut Boot) {
    let last = boot.batches.last().map(|b| b.first);
    let mut after_lost = false;
    boot.batches.retain(|b| {
        let joins = after_lost && b.header.is_none() && Some(b.first) != last;
        after_lost = b.header.is_none();
        !joins
    });
}

/// How many batches without a header in `boot` go on past the superblock's
/// commit point. A batch ends there in every log, so each is a run.
pub(crate) fn across_commit(boot: &Boot) -> u64 {
    let Some(c) = boot.superblock.map(|sb| sb.commit_lsn.0) else {
        return 0;
    };
    let across = boot
        .batches
        .windows(2)
        .filter(|w| w[0].header.is_none() && w[0].first <= c && w[1].first > c + 1)
        .count();
    across as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use zr_core::{Lsn, Records};
    use zr_io::SimClock;
    use zr_wal::{SUPERBLOCK_NAME, SuperblockState, encode_batch};

    fn frame(first: u64, parent: u64, payloads: &[&[u8]]) -> (Bytes, u64) {
        let mut records = Records::new();
        for p in payloads {
            records.push(p);
        }
        let mut out = Vec::new();
        let hash = encode_batch(&mut out, Lsn(first), 1, parent, &records);
        (Bytes::from(out), hash)
    }

    fn disk() -> SimDisk {
        let disk = SimDisk::new(3, SimClock::new(0));
        ReplicaStore::format(&disk, 9, 0).unwrap();
        disk
    }

    /// Runs every operation given to completion and returns the reports.
    fn finish(store: &mut ReplicaStore) -> Vec<DiskDone> {
        let mut now = 0;
        let mut done = Vec::new();
        while let Some(due) = store.due() {
            now = now.max(due);
            if let Some(d) = store.advance(now) {
                done.push(d);
            }
        }
        done
    }

    #[test]
    fn a_completed_append_survives_a_crash_and_reads_back() {
        let disk = disk();
        let (mut store, boot, _) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert!(boot.batches.is_empty());
        assert!(
            boot.superblock.is_some(),
            "a formatted superblock is trusted"
        );
        let (a, ha) = frame(1, 0, &[b"one", b"two"]);
        let (b, _) = frame(3, ha, &[b"three"]);
        store.give(
            DiskOp::Append {
                first: 1,
                frame: a.clone(),
            },
            0,
        );
        store.give(DiskOp::Append { first: 3, frame: b }, 0);
        store.give(DiskOp::Read { first: 1 }, 0);
        let done = finish(&mut store);
        assert_eq!(
            done,
            vec![DiskDone::Done, DiskDone::Done, DiskDone::Read(Some(a))]
        );
        drop(store);
        disk.crash();
        let (_, boot, stats) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert_eq!(boot.batches.len(), 2);
        assert!(boot.batches.iter().all(|b| b.intact));
        assert_eq!(stats, BootStats::default());
    }

    #[test]
    fn an_append_that_never_completed_is_dropped_and_a_damaged_batch_is_faulty() {
        let disk = disk();
        let (mut store, _, _) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        let (a, ha) = frame(1, 0, &[&[7u8; 900]]);
        store.give(DiskOp::Append { first: 1, frame: a }, 0);
        finish(&mut store);
        drop(store);
        // The next append, as a crash left it: its file is there with part
        // of the batch, and its record was never written.
        let (b, _) = frame(2, ha, &[&[8u8; 900]]);
        let log = disk.dir(CLUSTER_LOG_DIR);
        let mut file = log.create(&batch_file(2)).unwrap();
        file.write_at(BATCH_AT, &b[..700]).unwrap();
        file.sync().unwrap();
        log.sync().unwrap();
        drop(file);
        // Damage to the body of the batch that completed.
        assert!(disk.corrupt(CLUSTER_LOG_DIR, &batch_file(1), 600, 0x04));
        disk.crash();
        let (_, boot, stats) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert_eq!(boot.batches.len(), 1);
        let found = &boot.batches[0];
        assert_eq!((found.first, found.intact), (1, false));
        assert_eq!(found.header.map(|h| h.first), Some(Lsn(1)));
        assert_eq!((stats.faulty, stats.dropped), (1, 1));
        assert!(!disk.durable_names(CLUSTER_LOG_DIR).contains(&batch_file(2)));
    }

    #[test]
    fn a_batch_whose_record_was_never_written_gets_one_at_start() {
        let disk = disk();
        let (mut store, _, _) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        let (a, _) = frame(1, 0, &[b"one"]);
        store.give(DiskOp::Append { first: 1, frame: a }, 0);
        // The process dies after the first phase, with the machine up: the
        // cache holds the whole batch and no record.
        drop(store);
        let (_, boot, stats) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert_eq!(boot.batches.len(), 1);
        assert!(boot.batches[0].intact);
        assert_eq!(stats.recorded, 1);
        // What the start reported is durable.
        disk.crash();
        let (_, boot, stats) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert!(boot.batches[0].intact);
        assert_eq!(stats.recorded, 0);
    }

    #[test]
    fn truncation_removes_from_the_top_and_a_failed_write_stops_the_store() {
        let disk = disk();
        let (mut store, _, _) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        let mut parent = 0;
        for first in 1..=4 {
            let (f, h) = frame(first, parent, &[b"x"]);
            parent = h;
            store.give(DiskOp::Append { first, frame: f }, 0);
        }
        store.give(DiskOp::Truncate { after: 2 }, 0);
        let done = finish(&mut store);
        assert_eq!(done.len(), 5);
        let mut names = disk.durable_names(CLUSTER_LOG_DIR);
        names.sort();
        assert_eq!(names, vec![batch_file(1), batch_file(2)]);

        disk.fail_next_writes_in(CLUSTER_META_DIR, 1);
        store.give(DiskOp::Superblock(SuperblockState::default()), 0);
        store.give(DiskOp::Read { first: 1 }, 0);
        assert_eq!(finish(&mut store), vec![DiskDone::Failed]);
        assert!(store.stopped());
    }

    #[test]
    fn a_run_of_batches_whose_headers_are_lost_can_be_reported_as_one_batch() {
        let disk = disk();
        let (mut store, _, _) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        let mut parent = 0;
        for first in 1..=7 {
            let (f, h) = frame(first, parent, &[b"x"]);
            parent = h;
            store.give(DiskOp::Append { first, frame: f }, 0);
        }
        assert_eq!(finish(&mut store).len(), 7);
        drop(store);
        // The copy of its header that the store keeps beside each batch,
        // and the header itself.
        for first in [2, 3, 4, 6, 7] {
            assert!(disk.corrupt(CLUSTER_LOG_DIR, &batch_file(first), 10, 0x01));
            assert!(disk.corrupt(CLUSTER_LOG_DIR, &batch_file(first), BATCH_AT + 10, 0x01));
        }
        let firsts = |boot: &Boot| boot.batches.iter().map(|b| b.first).collect::<Vec<u64>>();
        let (_, found, _) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert_eq!(firsts(&found), [1, 2, 3, 4, 5, 6, 7]);
        let lost: Vec<u64> = found
            .batches
            .iter()
            .filter(|b| b.header.is_none())
            .map(|b| b.first)
            .collect();
        assert_eq!(lost, [2, 3, 4, 6, 7], "its files tell each batch apart");
        assert!(found.batches.iter().all(|b| b.intact == b.header.is_some()));

        // Batches 2 to 4 are one run; batch 7 is the last of the log.
        let mut boot = found.clone();
        runs_as_one(&mut boot);
        assert_eq!(firsts(&boot), [1, 2, 5, 6, 7]);
        assert!(boot.batches[1].header.is_none() && !boot.batches[1].intact);

        assert_eq!(across_commit(&boot), 0);

        // A run goes on past the commit point.
        let mut boot = found.clone();
        boot.superblock.as_mut().unwrap().commit_lsn = Lsn(3);
        assert_eq!(across_commit(&boot), 0);
        runs_as_one(&mut boot);
        assert_eq!(firsts(&boot), [1, 2, 5, 6, 7]);
        assert_eq!(across_commit(&boot), 1);
    }

    #[test]
    fn a_superblock_with_both_copies_damaged_is_made_again_and_not_trusted() {
        let disk = disk();
        assert!(disk.corrupt(CLUSTER_META_DIR, SUPERBLOCK_NAME, 20, 0x01));
        assert!(disk.corrupt(CLUSTER_META_DIR, SUPERBLOCK_NAME, 520, 0x01));
        let (_, boot, stats) = ReplicaStore::boot(&disk, 1, (10, 100)).unwrap();
        assert!(boot.superblock.is_none());
        assert_eq!(stats.remade, 1);
    }
}
