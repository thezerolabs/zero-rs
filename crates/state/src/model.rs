//! Models of the readers' holds under loom.
//!
//! loom runs the body of a model once for every order in which its threads
//! can take their steps, and with every value a load may return under the
//! ordering it asks for. It reports a thread that waits for good and a value
//! that is never dropped. The holds are the code of `crate::reader` itself:
//! built with `--cfg loom`, `crate::sync` gives them loom's atomics, locks
//! and shared pointers.
//!
//! The models are built and run by nothing but this command, from the root
//! of the repository:
//!
//! ```text
//! RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=3 \
//!   cargo test -p zero-rs-state --lib --release --target-dir target/loom -- model::
//! ```
//!
//! The flag changes how every crate is built, so the models are built into
//! a directory of their own, apart from every other build.
//!
//! `LOOM_MAX_PREEMPTIONS` bounds how often a schedule may take a thread off
//! the processor while it could still run. Three is what a model uses when
//! the variable is not set.

use std::collections::BTreeSet;
use std::time::Duration;

use loom::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use loom::sync::{Arc, Mutex};
use loom::thread;

use zr_core::{KeyRange, Lsn, TableId};
use zr_io::SimClock;

use crate::format::FileId;
use crate::reader::{
    Estimate, ExpiredReason, Page, ReadError, Reader, ReaderSettings, Readers, Snapshot, View,
};

/// Runs `body` under every schedule within the bound on preemptions.
fn check(body: impl Fn() + Send + Sync + 'static) {
    let mut model = loom::model::Builder::new();
    if model.preemption_bound.is_none() {
        model.preemption_bound = Some(3);
    }
    model.check(body);
}

/// A time past every deadline of the models' views.
const LATE: u64 = 1 << 40;

/// A version for the models: a read of it gives its position, and it counts
/// its reads and the times it is dropped.
struct Version {
    position: Lsn,
    reads: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}

/// What the models note of a version they publish.
#[derive(Clone)]
struct Counts {
    reads: Arc<AtomicUsize>,
    drops: Arc<AtomicUsize>,
}

impl Counts {
    fn new() -> Counts {
        Counts {
            reads: Arc::new(AtomicUsize::new(0)),
            drops: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn version(&self, position: u64) -> std::sync::Arc<dyn Snapshot> {
        std::sync::Arc::new(Version {
            position: Lsn(position),
            reads: self.reads.clone(),
            drops: self.drops.clone(),
        })
    }

    fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }

    fn drops(&self) -> usize {
        self.drops.load(Ordering::SeqCst)
    }
}

impl Drop for Version {
    fn drop(&mut self) {
        self.drops.fetch_add(1, Ordering::SeqCst);
    }
}

impl Snapshot for Version {
    fn position(&self) -> Lsn {
        self.position
    }

    fn kept(&self, _older: Lsn) -> u64 {
        0
    }

    fn get(&self, _table: TableId, _key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        out.clear();
        out.extend_from_slice(&self.position.0.to_le_bytes());
        Ok(true)
    }

    fn count(&self, _table: TableId, _key: &[u8], lanes: &mut [i128]) -> Result<bool, ReadError> {
        lanes.fill(0);
        Ok(false)
    }

    fn scan(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _after: Option<&[u8]>,
        _page: &mut Page,
    ) -> Result<bool, ReadError> {
        Ok(true)
    }

    fn splits(
        &self,
        _table: TableId,
        _range: KeyRange<'_>,
        _parts: usize,
        out: &mut Vec<Vec<u8>>,
    ) -> Result<(), ReadError> {
        out.clear();
        Ok(())
    }

    fn estimate(&self, _table: TableId, _range: KeyRange<'_>) -> Result<Estimate, ReadError> {
        Ok(Estimate::default())
    }
}

/// Readers of `slots` slots whose views of the newest version are kept for
/// 5 ns, on a clock at zero, and one reader.
fn readers(slots: usize) -> (Arc<Readers>, Reader) {
    let settings = ReaderSettings {
        view_hold: Duration::from_nanos(5),
        slots,
        ..ReaderSettings::default()
    };
    let readers = Readers::new(settings, std::sync::Arc::new(SimClock::new(0)));
    let reader = readers.reader();
    (Arc::new(readers), reader)
}

fn publish(readers: &Readers, version: std::sync::Arc<dyn Snapshot>) {
    assert!(
        readers.publish(version, 0).is_ok(),
        "nothing else publishes"
    );
}

/// A read through `view`: the position of the version it read.
fn read(view: &View) -> Result<Lsn, ReadError> {
    let mut out = Vec::new();
    view.get(TableId(1), b"key", &mut out)?;
    Ok(Lsn(u64::from_le_bytes(out.try_into().unwrap())))
}

fn is_expired(result: &Result<Lsn, ReadError>) -> bool {
    matches!(result, Err(ReadError::Expired(expired)) if expired.reason == ExpiredReason::Time)
}

mod hold_model {
    use super::*;

    #[test]
    fn a_call_and_a_revoke_hand_the_version_back_once() {
        check(|| {
            let (readers, reader) = readers(2);
            let first = Counts::new();
            publish(&readers, first.version(1));
            let view = reader.view().unwrap();
            // Only the view's hold keeps the first version from here on.
            publish(&readers, Counts::new().version(2));

            let caller = {
                let view = view.clone();
                thread::spawn(move || read(&view))
            };
            let revoker = {
                let readers = readers.clone();
                thread::spawn(move || readers.housekeep(LATE))
            };
            let read_once = caller.join().unwrap();
            assert_eq!(revoker.join().unwrap(), 1, "the revoker revoked the hold");

            match &read_once {
                Ok(at) => assert_eq!(*at, Lsn(1), "a read sees its view's version"),
                other => assert!(is_expired(other), "{other:?}"),
            }
            assert_eq!(
                first.drops(),
                1,
                "the version is handed back once, while its view lives"
            );
            let stats = readers.stats();
            assert_eq!(stats.handed_back, 1);
            assert_eq!(
                stats.stalls, 0,
                "a hand-back found the version's lock taken"
            );
            assert!(is_expired(&read(&view)));
            drop(view);
            assert_eq!(first.drops(), 1);
            drop(reader);
        });
    }

    #[test]
    fn a_call_after_the_mark_is_refused_and_reads_nothing() {
        check(|| {
            let (readers, reader) = readers(2);
            let first = Counts::new();
            publish(&readers, first.version(1));
            let view = reader.view().unwrap();
            publish(&readers, Counts::new().version(2));

            let caller = {
                let view = view.clone();
                thread::spawn(move || [read(&view), read(&view)])
            };
            let revoker = {
                let readers = readers.clone();
                thread::spawn(move || readers.housekeep(LATE))
            };
            let reads = caller.join().unwrap();
            revoker.join().unwrap();

            assert!(
                !(is_expired(&reads[0]) && reads[1].is_ok()),
                "a call after the mark was let in: {reads:?}"
            );
            let read_ok = reads.iter().filter(|read| read.is_ok()).count();
            assert_eq!(first.reads(), read_ok, "a refused call read the version");
            assert_eq!(first.drops(), 1);
            let stats = readers.stats();
            assert_eq!(stats.handed_back, 1);
            assert_eq!(stats.stalls, 0);
            drop((view, reader));
        });
    }

    #[test]
    fn views_taken_cloned_and_dropped_while_the_store_publishes_and_revokes() {
        check(|| {
            let (readers, reader) = readers(2);
            let first = Counts::new();
            let second = Counts::new();
            publish(&readers, first.version(1));

            let caller = thread::spawn(move || {
                let view = reader.view().unwrap();
                let clone = view.clone();
                let at = view.position();
                drop(view);
                let read = read(&clone);
                drop(clone);
                (at, read)
            });
            let store = {
                let readers = readers.clone();
                let second = second.clone();
                thread::spawn(move || {
                    publish(&readers, second.version(2));
                    readers.housekeep(LATE);
                })
            };
            let (at, read) = caller.join().unwrap();
            store.join().unwrap();

            assert!(at == Lsn(1) || at == Lsn(2));
            match &read {
                Ok(read) => assert_eq!(*read, at, "a clone read another version"),
                other => assert!(is_expired(other), "{other:?}"),
            }
            assert_eq!(first.drops(), 1, "the first version was let go");
            let stats = readers.stats();
            // A hold of the newest version that no view names is kept for
            // the next view; no other may be left.
            assert!(stats.holds <= 1, "a slot was never freed: {stats:?}");
            assert_eq!(stats.held_bytes, 0, "{stats:?}");
            assert_eq!(stats.stalls, 0);
            readers.close();
            assert_eq!(readers.stats().holds, 0);
            assert_eq!(second.drops(), 1);
        });
    }

    #[test]
    fn a_slot_freed_and_taken_again_is_never_read_as_the_hold_it_was() {
        check(|| {
            let (readers, reader) = readers(1);
            let fresh = Counts::new();
            let checkpoint = Counts::new();
            publish(&readers, fresh.version(1));
            assert!(readers.publish_checkpoint(checkpoint.version(7), 0).is_ok());

            let other = reader.clone();
            let first = thread::spawn(move || {
                drop(other.view());
                if let Ok(view) = other.checkpoint_view(false) {
                    assert_eq!(view.position(), Lsn(7));
                    assert_eq!(read(&view).unwrap(), Lsn(7));
                }
            });
            let second = thread::spawn(move || {
                if let Ok(view) = reader.view() {
                    assert_eq!(view.position(), Lsn(1), "a view of the newest version");
                    assert_eq!(read(&view).unwrap(), Lsn(1));
                }
            });
            first.join().unwrap();
            second.join().unwrap();
            let stats = readers.stats();
            assert_eq!(stats.stalls, 0);
            readers.close();
            assert_eq!(readers.stats().holds, 0);
            assert_eq!((fresh.drops(), checkpoint.drops()), (1, 1));
        });
    }

    #[test]
    fn a_lone_readers_kept_hold_is_let_go_when_the_store_publishes_past_it() {
        check(|| {
            let (readers, reader) = readers(2);
            let first = Counts::new();
            let second = Counts::new();
            publish(&readers, first.version(1));

            // Each view is let go at once: the hold is kept, idle, between
            // them while its version is the newest.
            let caller = thread::spawn(move || {
                let early = reader.view().unwrap().position();
                let late = reader.view().unwrap().position();
                assert!(early <= late, "{early:?} then {late:?}");
                reader
            });
            let store = {
                let readers = readers.clone();
                let second = second.clone();
                thread::spawn(move || publish(&readers, second.version(2)))
            };
            let reader = caller.join().unwrap();
            store.join().unwrap();

            // No hold of the first version is left once the store has
            // published past it, whichever came first.
            assert_eq!(first.drops(), 1, "a hold kept the first version");
            let stats = readers.stats();
            assert!(stats.holds <= 1, "{stats:?}");
            assert!(stats.made <= 2, "{stats:?}");
            assert_eq!(stats.stalls, 0);
            readers.close();
            assert_eq!(second.drops(), 1);
            drop(reader);
        });
    }

    /// A version carrying pinned on-disk run file ids: asserts no drop runs
    /// and every referenced file remains in `Readers::pinned_file_ids` while
    /// an in-flight read executes.
    struct PinnedVersion {
        position: Lsn,
        files: Vec<(FileId, u64)>,
        readers: Arc<Readers>,
        reads: Arc<AtomicUsize>,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for PinnedVersion {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Snapshot for PinnedVersion {
        fn position(&self) -> Lsn {
            self.position
        }

        fn kept(&self, _older: Lsn) -> u64 {
            0
        }

        fn run_files(&self) -> &[(FileId, u64)] {
            &self.files
        }

        fn get(&self, _table: TableId, _key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
            assert_eq!(
                self.drops.load(Ordering::SeqCst),
                0,
                "pinned version dropped before in-flight read completed"
            );
            let mut pinned = BTreeSet::new();
            self.readers.pinned_file_ids(&mut pinned);
            for &(id, _) in &self.files {
                assert!(
                    pinned.contains(&id),
                    "pinned file {id} dropped from pinned_file_ids during in-flight read"
                );
            }
            assert_eq!(self.readers.pin_bytes(), self.files[0].1);
            self.reads.fetch_add(1, Ordering::SeqCst);
            out.clear();
            out.extend_from_slice(&self.position.0.to_le_bytes());
            Ok(true)
        }

        fn count(
            &self,
            _table: TableId,
            _key: &[u8],
            lanes: &mut [i128],
        ) -> Result<bool, ReadError> {
            lanes.fill(0);
            Ok(false)
        }

        fn scan(
            &self,
            _table: TableId,
            _range: KeyRange<'_>,
            _after: Option<&[u8]>,
            _page: &mut Page,
        ) -> Result<bool, ReadError> {
            Ok(true)
        }

        fn splits(
            &self,
            _table: TableId,
            _range: KeyRange<'_>,
            _parts: usize,
            out: &mut Vec<Vec<u8>>,
        ) -> Result<(), ReadError> {
            out.clear();
            Ok(())
        }

        fn estimate(&self, _table: TableId, _range: KeyRange<'_>) -> Result<Estimate, ReadError> {
            Ok(Estimate::default())
        }
    }

    #[test]
    fn a_revoked_hold_with_run_files_keeps_version_alive_through_in_flight_read() {
        check(|| {
            let (readers, reader) = readers(2);
            let reads = Arc::new(AtomicUsize::new(0));
            let drops = Arc::new(AtomicUsize::new(0));
            let fid = FileId::new(1, 0, 1).expect("valid file id");
            let v1: std::sync::Arc<dyn Snapshot> = std::sync::Arc::new(PinnedVersion {
                position: Lsn(1),
                files: vec![(fid, 4096)],
                readers: readers.clone(),
                reads: reads.clone(),
                drops: drops.clone(),
            });
            publish(&readers, v1);
            let view = reader.view().unwrap();
            publish(&readers, Counts::new().version(2));

            let mut pinned_before = BTreeSet::new();
            readers.pinned_file_ids(&mut pinned_before);
            assert!(
                pinned_before.contains(&fid),
                "active hold must pin referenced run file before revocation"
            );
            assert_eq!(readers.pin_bytes(), 4096);

            let caller = {
                let view = view.clone();
                thread::spawn(move || read(&view))
            };
            let revoker = {
                let readers = readers.clone();
                thread::spawn(move || readers.housekeep(LATE))
            };
            let got = caller.join().unwrap();
            assert_eq!(revoker.join().unwrap(), 1);
            match &got {
                Ok(at) => assert_eq!(*at, Lsn(1)),
                other => assert!(is_expired(other), "{other:?}"),
            }
            assert_eq!(reads.load(Ordering::SeqCst), usize::from(got.is_ok()));
            let mut pinned_after = BTreeSet::new();
            readers.pinned_file_ids(&mut pinned_after);
            assert!(
                pinned_after.is_empty(),
                "revoked hold failed to clear pinned files after read completion: {pinned_after:?}"
            );
            assert_eq!(readers.pin_bytes(), 0);
            assert_eq!(drops.load(Ordering::SeqCst), 1);
            assert_eq!(readers.stats().stalls, 0);
            drop((view, reader));
            readers.close();
        });
    }
}

mod wait_model {
    use super::*;

    /// loom's timed wait never times out: a wake that is lost leaves the
    /// reader waiting for good, which loom reports.
    #[test]
    fn a_reader_waiting_for_a_position_is_woken_by_the_publish_that_reaches_it() {
        check(|| {
            let (readers, reader) = readers(2);
            publish(&readers, Counts::new().version(1));
            let second = Counts::new();

            let waiter = thread::spawn(move || {
                let view = reader.wait(Lsn(2), Duration::from_secs(3_600));
                view.map(|view| view.position())
            });
            let store = {
                let readers = readers.clone();
                let second = second.clone();
                thread::spawn(move || publish(&readers, second.version(2)))
            };
            store.join().unwrap();
            assert_eq!(waiter.join().unwrap(), Ok(Lsn(2)));
            assert!(!readers.waiting());
            readers.close();
            assert_eq!(second.drops(), 1);
        });
    }

    #[test]
    fn a_reader_waiting_is_woken_by_the_store_closing() {
        check(|| {
            let (readers, reader) = readers(2);
            publish(&readers, Counts::new().version(1));

            let waiter = thread::spawn(move || {
                reader
                    .wait(Lsn(2), Duration::from_secs(3_600))
                    .map(|view| view.position())
            });
            let closer = {
                let readers = readers.clone();
                thread::spawn(move || readers.close())
            };
            closer.join().unwrap();
            match waiter.join().unwrap() {
                Err(ReadError::Expired(expired)) => {
                    assert_eq!(expired.reason, ExpiredReason::Closed)
                }
                other => panic!("{other:?}"),
            }
        });
    }
}

/// Models frozen-page to run-list publication through real `Readers::publish`,
/// `Reader::view`, and `Readers::housekeep`.
mod checkpoint_handover_model {
    use super::*;

    struct FrozenPage {
        value: u64,
        active_reads: Arc<AtomicUsize>,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for FrozenPage {
        fn drop(&mut self) {
            assert_eq!(
                self.active_reads.load(Ordering::SeqCst),
                0,
                "frozen page dropped while a reader was still inside get()"
            );
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct RunPage {
        value: u64,
        drops: Arc<AtomicUsize>,
    }

    impl Drop for RunPage {
        fn drop(&mut self) {
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    struct FrozenSnapshot {
        position: Lsn,
        page: Arc<FrozenPage>,
        active_reads: Arc<AtomicUsize>,
    }

    impl Snapshot for FrozenSnapshot {
        fn position(&self) -> Lsn {
            self.position
        }

        fn kept(&self, _older: Lsn) -> u64 {
            0
        }

        fn get(&self, _table: TableId, _key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
            self.active_reads.fetch_add(1, Ordering::SeqCst);
            let v = self.page.value;
            self.active_reads.fetch_sub(1, Ordering::SeqCst);
            out.clear();
            out.extend_from_slice(&v.to_le_bytes());
            Ok(true)
        }

        fn count(
            &self,
            _table: TableId,
            _key: &[u8],
            lanes: &mut [i128],
        ) -> Result<bool, ReadError> {
            lanes.fill(0);
            Ok(false)
        }

        fn scan(
            &self,
            _table: TableId,
            _range: KeyRange<'_>,
            _after: Option<&[u8]>,
            _page: &mut Page,
        ) -> Result<bool, ReadError> {
            Ok(true)
        }

        fn splits(
            &self,
            _table: TableId,
            _range: KeyRange<'_>,
            _parts: usize,
            out: &mut Vec<Vec<u8>>,
        ) -> Result<(), ReadError> {
            out.clear();
            Ok(())
        }

        fn estimate(&self, _table: TableId, _range: KeyRange<'_>) -> Result<Estimate, ReadError> {
            Ok(Estimate::default())
        }
    }

    struct RunSnapshot {
        position: Lsn,
        page: Arc<RunPage>,
        files: Vec<(FileId, u64)>,
    }

    impl Snapshot for RunSnapshot {
        fn position(&self) -> Lsn {
            self.position
        }

        fn kept(&self, _older: Lsn) -> u64 {
            0
        }

        fn run_files(&self) -> &[(FileId, u64)] {
            &self.files
        }

        fn get(&self, _table: TableId, _key: &[u8], out: &mut Vec<u8>) -> Result<bool, ReadError> {
            out.clear();
            out.extend_from_slice(&self.page.value.to_le_bytes());
            Ok(true)
        }

        fn count(
            &self,
            _table: TableId,
            _key: &[u8],
            lanes: &mut [i128],
        ) -> Result<bool, ReadError> {
            lanes.fill(0);
            Ok(false)
        }

        fn scan(
            &self,
            _table: TableId,
            _range: KeyRange<'_>,
            _after: Option<&[u8]>,
            _page: &mut Page,
        ) -> Result<bool, ReadError> {
            Ok(true)
        }

        fn splits(
            &self,
            _table: TableId,
            _range: KeyRange<'_>,
            _parts: usize,
            out: &mut Vec<Vec<u8>>,
        ) -> Result<(), ReadError> {
            out.clear();
            Ok(())
        }

        fn estimate(&self, _table: TableId, _range: KeyRange<'_>) -> Result<Estimate, ReadError> {
            Ok(Estimate::default())
        }
    }

    #[test]
    fn frozen_page_stays_visible_until_run_list_is_published() {
        check(|| {
            let clock = std::sync::Arc::new(SimClock::new(0));
            let settings = ReaderSettings {
                view_hold: Duration::from_nanos(5),
                slots: 2,
                ..ReaderSettings::default()
            };
            let readers = Arc::new(Readers::new(settings, clock.clone()));
            let reader = readers.reader();

            let active_reads = Arc::new(AtomicUsize::new(0));
            let frozen_drops = Arc::new(AtomicUsize::new(0));
            let run_drops = Arc::new(AtomicUsize::new(0));
            let fid = FileId::new(1, 0, 1).expect("valid file id");

            let frozen = Arc::new(FrozenPage {
                value: 77,
                active_reads: active_reads.clone(),
                drops: frozen_drops.clone(),
            });
            let v_frozen: std::sync::Arc<dyn Snapshot> = std::sync::Arc::new(FrozenSnapshot {
                position: Lsn(1),
                page: frozen.clone(),
                active_reads: active_reads.clone(),
            });
            publish(&readers, v_frozen);

            // Checkpoint thread: materializes RunPage from FrozenPage, advances
            // clock past v_frozen's 5 ns hold, publishes v_run into Readers,
            // drops its own frozen handle, and runs housekeeping.
            let checkpoint = {
                let readers = readers.clone();
                let clock = clock.clone();
                let run_drops = run_drops.clone();
                thread::spawn(move || {
                    let run = Arc::new(RunPage {
                        value: frozen.value,
                        drops: run_drops,
                    });
                    let mut v_run: std::sync::Arc<dyn Snapshot> =
                        std::sync::Arc::new(RunSnapshot {
                            position: Lsn(2),
                            page: run,
                            files: vec![(fid, 4096)],
                        });
                    clock.advance(10);
                    while let Err(back) = readers.publish(v_run, 10) {
                        v_run = back;
                        thread::yield_now();
                    }
                    drop(frozen);
                    readers.housekeep(10);
                })
            };

            // Concurrent reader: acquires a real Reader::view and reads; if
            // housekeeping revoked v_frozen before get() entered, retries on
            // the freshly published v_run (whose deadline is 15 > 10).
            let reader_task = thread::spawn(move || {
                let view = reader.view().unwrap();
                let res = read(&view);
                drop(view);
                match res {
                    Ok(val) => val,
                    Err(ReadError::Expired(_)) => {
                        let fresh = reader.view().unwrap();
                        assert_eq!(fresh.position(), Lsn(2));
                        let val = read(&fresh).expect("published run view stays readable");
                        drop(fresh);
                        val
                    }
                    Err(other) => panic!("unexpected reader error: {other:?}"),
                }
            });

            checkpoint.join().unwrap();
            assert_eq!(
                reader_task.join().unwrap(),
                Lsn(77),
                "reader observed an invisible gap during frozen-to-run publication"
            );
            assert_eq!(frozen_drops.load(Ordering::SeqCst), 1);
            assert_eq!(readers.stats().stalls, 0);

            readers.close();
            assert_eq!(run_drops.load(Ordering::SeqCst), 1);
        });
    }
}

/// Models the version publish / receive / hold / bounded hand-back / free cycle:
/// ownership moves into the channel (no follower-side clone kept across the
/// partition thread), bounded `retired` overflow falls back to a partition-local
/// `held_retired` queue drained on later turns, and every drop runs strictly on
/// the follower thread.
mod version_cycle_model {
    use super::*;

    const RETIRED_CAP: usize = 1;

    struct TrackedVersion {
        position: u64,
        authorized: AtomicBool,
        drops: Arc<AtomicUsize>,
    }

    impl TrackedVersion {
        fn new(position: u64, drops: &Arc<AtomicUsize>) -> Arc<TrackedVersion> {
            Arc::new(TrackedVersion {
                position,
                authorized: AtomicBool::new(false),
                drops: drops.clone(),
            })
        }
    }

    impl Drop for TrackedVersion {
        fn drop(&mut self) {
            assert!(
                self.authorized.load(Ordering::SeqCst),
                "version {} freed outside the follower thread",
                self.position
            );
            self.drops.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn free_on_follower(version: Arc<TrackedVersion>) {
        version.authorized.store(true, Ordering::SeqCst);
        drop(version);
    }

    struct HandOff {
        newest: Mutex<Option<Arc<TrackedVersion>>>,
        retired: Mutex<Vec<Arc<TrackedVersion>>>,
    }

    impl HandOff {
        fn try_push_retired(
            &self,
            version: Arc<TrackedVersion>,
        ) -> Result<(), Arc<TrackedVersion>> {
            let mut q = self.retired.lock().unwrap();
            if q.len() < RETIRED_CAP {
                q.push(version);
                Ok(())
            } else {
                Err(version)
            }
        }

        fn flush_held(&self, held: &mut Vec<Arc<TrackedVersion>>) {
            let mut q = self.retired.lock().unwrap();
            while q.len() < RETIRED_CAP
                && let Some(version) = held.pop()
            {
                q.push(version);
            }
        }

        fn drain_retired(&self) {
            let batch = std::mem::take(&mut *self.retired.lock().unwrap());
            for version in batch {
                free_on_follower(version);
            }
        }
    }

    #[test]
    fn versions_are_published_held_handed_back_and_freed_only_on_follower() {
        check(|| {
            let drops = Arc::new(AtomicUsize::new(0));
            // Single Arc per version (no extra follower clones kept): if the
            // partition thread ever drops a version directly instead of handing
            // it back, `TrackedVersion::drop` panics immediately.
            let v1 = TrackedVersion::new(1, &drops);
            let v2 = TrackedVersion::new(2, &drops);
            let v3 = TrackedVersion::new(3, &drops);

            let handoff = Arc::new(HandOff {
                newest: Mutex::new(Some(v1)),
                retired: Mutex::new(Vec::new()),
            });

            let partition = {
                let handoff = handoff.clone();
                thread::spawn(move || {
                    let mut current: Option<Arc<TrackedVersion>> = None;
                    let mut held_retired: Vec<Arc<TrackedVersion>> = Vec::new();
                    let mut seen = Vec::new();

                    for _ in 0..3 {
                        handoff.flush_held(&mut held_retired);
                        if let Some(next) = handoff.newest.lock().unwrap().take() {
                            assert!(
                                current.as_ref().is_none_or(|c| c.position < next.position),
                                "version position moved backwards"
                            );
                            seen.push(next.position);
                            if let Some(old) = current.replace(next)
                                && let Err(back) = handoff.try_push_retired(old)
                            {
                                held_retired.push(back);
                            }
                        }
                    }

                    // Step-down / leave: hand current and any overflowed
                    // `held_retired` entries back to the follower without
                    // dropping on the partition thread.
                    if let Some(cur) = current.take()
                        && let Err(back) = handoff.try_push_retired(cur)
                    {
                        held_retired.push(back);
                    }
                    handoff.flush_held(&mut held_retired);
                    (seen, held_retired)
                })
            };

            // Follower publishes v2 and v3 while concurrently draining bounded
            // `retired` (capacity 1) and freeing versions strictly on follower.
            if let Some(unseen) = handoff.newest.lock().unwrap().replace(v2) {
                free_on_follower(unseen);
            }
            handoff.drain_retired();
            if let Some(unseen) = handoff.newest.lock().unwrap().replace(v3) {
                free_on_follower(unseen);
            }
            handoff.drain_retired();

            let (seen, leftover) = partition.join().unwrap();
            assert!(seen.windows(2).all(|w| w[0] < w[1]));

            if let Some(rem) = handoff.newest.lock().unwrap().take() {
                free_on_follower(rem);
            }
            handoff.drain_retired();
            for version in leftover {
                free_on_follower(version);
            }

            assert_eq!(drops.load(Ordering::SeqCst), 3);
        });
    }
}

/// Models production `Ordering::Relaxed` advisory residency tags across both
/// install and eviction: a stale `0` costs at most one backing load, and a
/// stale `1` after eviction misses cleanly in the authoritative table and falls
/// back to the backing store without corrupt or uninitialized reads.
mod residency_tag_model {
    use super::*;

    #[test]
    fn late_residency_tag_read_costs_at_most_a_load_and_never_corrupts() {
        check(|| {
            let tag = Arc::new(AtomicU8::new(0));
            let hot_table = Arc::new(Mutex::new(None::<usize>));
            let backing = Arc::new(42usize);
            let extra_loads = Arc::new(AtomicUsize::new(0));

            // Partition thread installs key into the authoritative table and
            // marks its advisory tag with Relaxed, then evicts the key and
            // clears the advisory tag with Relaxed (mirroring `Residency`).
            let partition = {
                let tag = tag.clone();
                let hot_table = hot_table.clone();
                thread::spawn(move || {
                    *hot_table.lock().unwrap() = Some(42);
                    tag.store(1, Ordering::Relaxed);

                    *hot_table.lock().unwrap() = None;
                    tag.store(0, Ordering::Relaxed);
                })
            };

            // Edge/lookup thread checks the Relaxed advisory hint:
            // - 0 (accurate or stale 0 after install): performs a backing load.
            // - 1 (accurate or stale 1 after eviction): checks authoritative
            //   hot_table; on miss (stale 1), falls back to backing load.
            let lookup = {
                let tag = tag.clone();
                let hot_table = hot_table.clone();
                let backing = backing.clone();
                let extra_loads = extra_loads.clone();
                thread::spawn(move || {
                    if tag.load(Ordering::Relaxed) != 0
                        && let Some(val) = *hot_table.lock().unwrap()
                    {
                        return val;
                    }
                    extra_loads.fetch_add(1, Ordering::SeqCst);
                    *backing
                })
            };

            partition.join().unwrap();
            assert_eq!(lookup.join().unwrap(), 42);
            assert!(
                extra_loads.load(Ordering::SeqCst) <= 1,
                "stale residency tag caused more than one backing load"
            );
        });
    }
}
