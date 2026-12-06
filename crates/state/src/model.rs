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

use std::time::Duration;

use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use loom::thread;

use zr_core::{KeyRange, Lsn, TableId};
use zr_io::SimClock;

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
