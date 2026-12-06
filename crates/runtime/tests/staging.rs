//! Uploads kept only once a committed fact names them, and blobs kept
//! apart by tenant, through the runtime.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use zero_rs_runtime::{Outcome, Runtime, RuntimeError, Storage};
use zr_blob::{BlobConfig, BlobScope, BlobSecret, MemBlobStore};
use zr_core::{
    BlobRef, BlobStore, BlobWriteId, Committed, Log, Lsn, PartitionId, RefusalCode, Sink,
    SinkError, SnapshotStore, StoreError, Timestamp,
};
use zr_io::SimClock;
use zr_testkit::MemLog;
use zr_testkit::inbox::{Command, Count, Inbox};
use zr_testkit::ledger::Ledger;

const LONG: Duration = Duration::from_secs(20);
const SECOND: u64 = 1_000_000_000;
/// The wall-clock time the simulated clocks start at.
const WALL: u64 = 1_700_000_000 * SECOND;
/// How long an upload is staged for.
const TTL: u64 = 10 * SECOND;

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + LONG;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Waits for `ready` while simulated time passes, a tenth of a second at a
/// time, so that sweeps fall due.
fn pass_until(clock: &SimClock, what: &str, mut ready: impl FnMut() -> bool) {
    wait_for(what, || {
        clock.advance(SECOND / 10);
        ready()
    });
}

/// Logs kept in memory from one runtime to the next.
#[derive(Clone)]
struct Kept(Vec<MemLog>);

impl Kept {
    fn new(partitions: usize) -> Kept {
        Kept((0..partitions).map(|_| MemLog::new()).collect())
    }
}

impl Storage for Kept {
    fn check_partitions(&mut self, _partitions: u32) -> Result<(), StoreError> {
        Ok(())
    }

    fn log(&mut self, partition: PartitionId) -> Result<Box<dyn Log>, RuntimeError> {
        Ok(Box::new(self.0[partition as usize].reopen()))
    }

    fn snapshots(
        &mut self,
        _partition: PartitionId,
    ) -> Result<Option<Box<dyn SnapshotStore>>, RuntimeError> {
        Ok(None)
    }

    /// Nothing to guard: its logs are this storage's own memory, which no
    /// other runtime opens.
    fn lock(&mut self) -> Result<Option<zero_rs_runtime::DirLock>, RuntimeError> {
        Ok(None)
    }

    fn runs(
        &mut self,
        _build: &mut dyn FnMut(&zero_rs_runtime::RunBook) -> zero_rs_runtime::RunEntry,
    ) -> Result<Option<zero_rs_runtime::RunBook>, StoreError> {
        Ok(None)
    }
}

/// Keeps the position and the time of every record it is given.
#[derive(Clone, Default)]
struct Stamps(Arc<Mutex<Vec<(Lsn, Timestamp)>>>);

impl Sink for Stamps {
    fn name(&self) -> &str {
        "stamps"
    }

    fn position(&mut self, _partition: PartitionId) -> Result<Lsn, SinkError> {
        let seen = self.0.lock().unwrap();
        Ok(seen.last().map_or(Lsn::ZERO, |(lsn, _)| *lsn))
    }

    fn deliver(&mut self, batch: &[Committed<'_>]) -> Result<(), SinkError> {
        let mut seen = self.0.lock().unwrap();
        seen.extend(batch.iter().map(|record| (record.lsn, record.at)));
        Ok(())
    }
}

/// A runtime of the inbox over `storage` and `store` on `clock`, with
/// uploads staged for ten seconds and a sweep due every second, and the
/// time of every record kept in `stamps`.
fn inbox(storage: Kept, store: &MemBlobStore, clock: &SimClock, stamps: &Stamps) -> Runtime<Inbox> {
    let stamps = stamps.clone();
    Runtime::builder(Inbox)
        .partitions(storage.0.len() as u32)
        .storage(storage)
        .blobs(store.clone())
        .clock(Arc::new(clock.clone()))
        .sink(move |_| Box::new(stamps.clone()))
        .configure(|cfg| {
            cfg.blob_ttl = Duration::from_nanos(TTL);
            cfg.sweep_every = Duration::from_secs(1);
        })
        .start()
        .unwrap()
}

/// The expiry of `blob`, if it is staged.
fn expiry(store: &MemBlobStore, blob: BlobRef) -> Option<Timestamp> {
    store
        .staged_blobs()
        .into_iter()
        .find(|(staged, _)| *staged == blob)
        .map(|(_, expires)| expires)
}

fn delivered(outcome: Outcome<Inbox>) -> u64 {
    match outcome {
        Outcome::Accepted {
            reply: Count(n), ..
        } => n,
        other => panic!("expected the message to be delivered, got {other:?}"),
    }
}

#[test]
fn an_upload_a_committed_fact_names_is_kept_and_one_none_names_is_swept_after_expiry() {
    let clock = SimClock::new(WALL);
    let store = MemBlobStore::new();
    let runtime = inbox(Kept::new(2), &store, &clock, &Stamps::default());
    let handle = runtime.handle();
    let kept = handle
        .store_blob(&b"a message that is delivered"[..])
        .wait()
        .unwrap();
    let turned_away = handle
        .store_blob(&b"a message that is turned away"[..])
        .wait()
        .unwrap();
    for blob in [kept, turned_away] {
        assert_eq!(expiry(&store, blob), Some(Timestamp(WALL + TTL)));
    }
    assert_eq!(
        delivered(handle.command("ann", Command::Deliver(kept)).wait()),
        1
    );
    let refused = handle
        .command("nobody", Command::Deliver(turned_away))
        .wait();
    assert!(matches!(refused, Outcome::Rejected(_)), "{refused:?}");
    wait_for("the delivered message to be pinned", || {
        expiry(&store, kept).is_none()
    });
    assert!(store.contains(&kept).unwrap());

    // Short of the expiry, nothing is swept.
    clock.advance(TTL - SECOND);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(expiry(&store, turned_away), Some(Timestamp(WALL + TTL)));

    // Past it, the message no fact names is swept, and the other is kept.
    clock.advance(2 * SECOND);
    pass_until(&clock, "the message turned away to be swept", || {
        !store.contains(&turned_away).unwrap()
    });
    assert!(store.staged_blobs().is_empty());
    assert_eq!(
        &handle.load_blob(kept).wait().unwrap()[..],
        b"a message that is delivered"
    );
    let never = BlobRef {
        hash: [3; 32],
        len: turned_away.len,
    };
    assert_eq!(
        handle.load_blob(turned_away).wait().unwrap_err(),
        handle.load_blob(never).wait().unwrap_err(),
        "a swept blob is not there, as one never stored is not"
    );
    let health = runtime.health();
    assert_eq!((health.missing_blobs, health.sweep_error), (0, None));

    // A fact that names the swept blob is counted and listed, and the
    // runtime stays healthy: anyone can name a blob that is not there.
    assert_eq!(
        delivered(handle.command("bob", Command::Deliver(turned_away)).wait()),
        1
    );
    wait_for("the missing blob to be counted", || {
        runtime.health().missing_blobs == 1
    });
    let health = runtime.health();
    assert_eq!(health.last_missing.len(), 1);
    assert_eq!(health.last_missing[0].blob, turned_away);
    let partition = handle.partition_of(b"bob");
    let lsn = if partition == handle.partition_of(b"ann") {
        Lsn(2)
    } else {
        Lsn(1)
    };
    assert_eq!(
        (health.last_missing[0].partition, health.last_missing[0].lsn),
        (partition, lsn)
    );
    assert!(health.is_ok());
    runtime.shutdown();
}

/// A blob store that keeps every blob it is given, and cannot stage.
struct Plain(MemBlobStore);

impl BlobStore for Plain {
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        self.0.begin()
    }

    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError> {
        self.0.write(id, data)
    }

    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError> {
        self.0.finish(id)
    }

    fn abort(&mut self, id: BlobWriteId) {
        self.0.abort(id)
    }

    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError> {
        self.0.contains(blob)
    }

    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        self.0.read(blob, offset, buf)
    }
}

#[test]
fn uploads_are_kept_for_good_unless_the_app_tracks_blobs_and_the_store_stages() {
    let clock = SimClock::new(WALL);
    let configure = |cfg: &mut zero_rs_runtime::RuntimeConfig| {
        cfg.blob_ttl = Duration::from_secs(1);
        cfg.sweep_every = Duration::from_secs(1);
    };
    // An application that does not say which blobs its facts name, with a
    // store that stages.
    let staging = MemBlobStore::new();
    let ledger = Runtime::builder(Ledger)
        .memory()
        .blobs(staging.clone())
        .clock(Arc::new(clock.clone()))
        .configure(configure)
        .start()
        .unwrap();
    // One that does, with a store that cannot stage.
    let plain = MemBlobStore::new();
    let inbox = Runtime::builder(Inbox)
        .memory()
        .blobs(Plain(plain.clone()))
        .clock(Arc::new(clock.clone()))
        .configure(configure)
        .start()
        .unwrap();
    let content = &b"kept for good"[..];
    let in_ledger = ledger.handle().store_blob(content).wait().unwrap();
    let in_inbox = inbox.handle().store_blob(content).wait().unwrap();
    assert!(staging.staged_blobs().is_empty(), "stored straight away");
    assert!(plain.staged_blobs().is_empty(), "stored straight away");
    clock.advance(3600 * SECOND);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        &ledger.handle().load_blob(in_ledger).wait().unwrap()[..],
        content
    );
    assert_eq!(
        &inbox.handle().load_blob(in_inbox).wait().unwrap()[..],
        content
    );
    ledger.shutdown();
    inbox.shutdown();
}

#[test]
fn past_the_bound_on_staged_blobs_an_upload_is_refused_as_overloaded() {
    let clock = SimClock::new(WALL);
    let store = MemBlobStore::with_config(BlobConfig {
        max_staged: 2,
        ..BlobConfig::default()
    })
    .unwrap();
    let runtime = inbox(Kept::new(1), &store, &clock, &Stamps::default());
    let handle = runtime.handle();
    let first = handle.store_blob(&b"first"[..]).wait().unwrap();
    handle.store_blob(&b"second"[..]).wait().unwrap();
    let refused = handle.store_blob(&b"third"[..]).wait().unwrap_err();
    assert_eq!(refused.code, RefusalCode::Overloaded, "{refused:?}");
    assert!(refused.retry_after_ms > 0);
    // Nothing in it counts the uploads staged: they are every tenant's.
    assert!(
        !refused.detail.contains(|c: char| c.is_ascii_digit()),
        "{refused:?}"
    );
    // Once a fact names one, it is no longer staged, and there is room.
    delivered(handle.command("ann", Command::Deliver(first)).wait());
    wait_for("the first upload to be pinned", || store.staged().0 == 1);
    handle.store_blob(&b"third"[..]).wait().unwrap();
    runtime.shutdown();
}

#[test]
fn after_a_restart_no_record_is_stamped_before_the_last_sweep_even_with_the_clock_behind() {
    let storage = Kept::new(1);
    let store = MemBlobStore::new();
    let clock = SimClock::new(WALL);
    let runtime = inbox(storage.clone(), &store, &clock, &Stamps::default());
    let blob = runtime
        .handle()
        .store_blob(&b"never delivered"[..])
        .wait()
        .unwrap();
    clock.advance(60 * SECOND);
    pass_until(&clock, "the upload to be swept", || {
        !store.contains(&blob).unwrap()
    });
    let swept = store.swept().unwrap();
    assert!(swept > Timestamp(WALL + TTL), "{swept:?}");
    runtime.shutdown();

    // The clock is now a minute behind the sweep.
    let behind = SimClock::new(WALL);
    let stamps = Stamps::default();
    let runtime = inbox(storage, &store, &behind, &stamps);
    let handle = runtime.handle();
    let late = handle
        .store_blob(&b"stored after the restart"[..])
        .wait()
        .unwrap();
    // Staged from the time of the sweep on, not from the clock's.
    let expires = expiry(&store, late).unwrap();
    assert!(expires >= Timestamp(swept.0 + TTL), "{expires:?}");
    delivered(handle.command("ann", Command::Deliver(late)).wait());
    wait_for("the record to reach the sink", || {
        !stamps.0.lock().unwrap().is_empty()
    });
    let (lsn, at) = stamps.0.lock().unwrap()[0];
    assert_eq!(lsn, Lsn(1));
    assert!(at >= swept, "stamped {at:?}, before the sweep at {swept:?}");
    wait_for("the upload to be pinned", || expiry(&store, late).is_none());
    runtime.shutdown();
}

fn keyed() -> MemBlobStore {
    MemBlobStore::with_config(BlobConfig {
        scope: BlobScope::TenantKeyed {
            secret: BlobSecret::new([7u8; 32]),
        },
        ..BlobConfig::default()
    })
    .unwrap()
}

#[test]
fn a_tenant_asking_for_another_tenants_blob_is_told_it_does_not_exist() {
    let store = keyed();
    let runtime = Runtime::builder(Ledger)
        .memory()
        .blobs(store.clone())
        .start()
        .unwrap();
    let handle = runtime.handle();
    let contract = &b"secret-contract"[..];
    let acme = handle.store_blob_for("acme", contract).wait().unwrap();
    assert_eq!(
        handle.store_blob_for("acme", contract).wait().unwrap(),
        acme,
        "the same content, the same name"
    );
    assert_eq!(store.len(), 1, "stored once for one tenant");
    let initech = handle.store_blob_for("initech", contract).wait().unwrap();
    assert_ne!(initech, acme);
    assert_eq!(store.len(), 2, "stored again for another tenant");

    // The name the content has where blobs are not kept apart: its SHA-256.
    let mut shared = MemBlobStore::new();
    let id = shared.begin().unwrap();
    shared.write(id, contract).unwrap();
    let sha = shared.finish(id).unwrap();

    let never = BlobRef {
        hash: [5; 32],
        len: contract.len() as u64,
    };
    let not_found = handle.load_blob_for("acme", never).wait().unwrap_err();
    assert_eq!(not_found.code, RefusalCode::NotFound);
    for (tenant, name) in [
        ("initech", acme),
        ("", acme),
        ("acme", initech),
        ("initech", sha),
        ("acme", sha),
        ("", sha),
    ] {
        assert_eq!(
            handle.load_blob_for(tenant, name).wait().unwrap_err(),
            not_found,
            "{tenant:?} asking for {name:?}"
        );
    }
    assert_eq!(
        &handle.load_blob_for("acme", acme).wait().unwrap()[..],
        contract
    );
    assert_eq!(
        &handle.load_blob_for("initech", initech).wait().unwrap()[..],
        contract
    );
    runtime.shutdown();
}
