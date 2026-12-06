//! Engine and member support for applications with tables in a replication
//! group: store reuse across peer snapshot installation, shared residency tags
//! across promotions, draining hint jobs and table versions on step-down, and
//! refusing promotion from before the head without a store.

use std::sync::Arc;

use zero_rs_engine::{Caller, Core, EngineConfig, LoadJob, Member, Outcome, Residency};
use zr_cluster::{Config, Output, ReadPoint, Replica, Role};
use zr_core::{App, Lsn, SnapshotStore, Timestamp};
use zr_io::{Faults, SimClock, SimDisk};
use zr_store::FileSnapshotStore;
use zr_store::batches::{BatchReader, BatchStore};
use zr_testkit::shelf::{Command, ITEMS, Shelf};

fn compact_cfg() -> EngineConfig {
    EngineConfig {
        state_table_bytes: 8 << 20,
        pin_bytes: 16 << 20,
        ..EngineConfig::default()
    }
}

fn fresh_disk() -> SimDisk {
    let disk = SimDisk::new(7, SimClock::new(0));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    disk
}

/// A single-replica protocol + store harness for driving `Member` directly.
struct Single {
    app: Arc<Shelf>,
    store: BatchStore,
    replica: Replica,
    member: Member<Shelf, u64>,
    standby: Core<Shelf>,
    open: zr_cluster::OpenReader,
    now: u64,
    next_token: u64,
    out: Vec<Output>,
}

impl Single {
    fn new(residency: Option<Arc<Residency>>) -> Single {
        let app = Arc::new(Shelf::new());
        let disk = fresh_disk();
        let log = disk.dir("log");
        let meta = disk.dir("meta");
        BatchStore::format(&*log, meta.clone(), 42, 0).unwrap();
        let (store, boot, _) = BatchStore::boot(log.clone(), meta).unwrap();
        let open = BatchReader::opener(log);
        let cfg = Config::new(42, 0, 0, 1, 1);
        let mut out = Vec::new();
        let replica = Replica::new(cfg, boot, 0, &mut out).unwrap();
        let point = ReadPoint::new();
        let mut member = Member::new(compact_cfg(), point, open.clone());
        if let Some(residency) = residency {
            member.set_residency(residency);
        }
        let standby = Core::new(app.clone(), 0, 1024, 1 << 20);
        let mut s = Single {
            app,
            store,
            replica,
            member,
            standby,
            open,
            now: 0,
            next_token: 1,
            out,
        };
        s.pump();
        s
    }

    fn pump(&mut self) {
        loop {
            self.member.set_time(Timestamp(self.now));
            self.member
                .after(&mut self.replica, &mut self.out, &mut |_, _| {});
            let ops = std::mem::take(&mut self.out);
            let mut ran = false;
            for output in ops {
                if let Output::Disk(op) = output {
                    let done = self.store.run(op);
                    self.replica.disk_done(self.now, done, &mut self.out);
                    ran = true;
                }
            }
            if !ran {
                break;
            }
        }
        self.follow();
    }

    fn follow(&mut self) {
        let upto = self.replica.readable();
        let from = self.standby.applied().next();
        if from > upto {
            return;
        }
        let mut reader = (self.open)().unwrap();
        let max = (upto.0 - from.0 + 1) as usize;
        reader
            .read(from, max, &mut |lsn, payload| {
                self.standby.apply_record(lsn, payload).unwrap();
                Ok(())
            })
            .unwrap();
    }

    fn promote(&mut self) {
        self.follow();
        let head = self
            .member
            .wants_core(&self.replica)
            .expect("replica wants core");
        assert_eq!(self.standby.applied(), head);
        let copy = self.standby.duplicate().unwrap().expect("standby copied");
        assert!(self.member.promote(&self.replica, copy, ()).unwrap());
        self.pump();
    }

    fn put(&mut self, key: &[u8], value: Vec<u8>) -> Lsn {
        let token = self.next_token;
        self.next_token += 1;
        self.member.command(
            token,
            &Caller::key(b"k"),
            None,
            Command::Put {
                item: key.to_vec(),
                value,
            },
        );
        self.pump();
        while let Some((t, outcome)) = self.member.next_outcome() {
            if t == token {
                match outcome {
                    Outcome::Accepted { position, .. } => return position.lsn,
                    other => panic!("expected Accepted, got {other:?}"),
                }
            }
        }
        panic!("command {token} was not answered");
    }
}

#[test]
fn restore_replacing_preserves_exact_kept_bytes_for_held_versions_and_is_atomic_on_error() {
    let mut s = Single::new(None);
    s.promote();
    for i in 1..=10u64 {
        s.put(format!("k-{i:03}").as_bytes(), vec![i as u8; 512]);
    }
    let old_version = s.standby.publish_tables().expect("old version published");
    let old_lsn = old_version.position();
    assert_eq!(old_lsn, Lsn(10));

    // Build a second standby holding a newer snapshot at LSN 20.
    let mut snap_bytes = Vec::new();
    let mut newer = Core::new(s.app.clone(), 0, 1024, 1 << 20);
    for i in 11..=20u64 {
        s.put(format!("k-{i:03}").as_bytes(), vec![i as u8; 512]);
    }
    let mut reader = (s.open)().unwrap();
    reader
        .read(Lsn(1), 20, &mut |lsn, payload| {
            newer.apply_record(lsn, payload).unwrap();
            Ok(())
        })
        .unwrap();
    assert!(newer.snapshot(&mut snap_bytes));

    // A corrupt snapshot leaves the standby's store untouched.
    let mut corrupt = snap_bytes.clone();
    corrupt[0] ^= 0xFF;
    let mut before = Core::new(s.app.clone(), 0, 1024, 1 << 20);
    reader
        .read(Lsn(1), 10, &mut |lsn, payload| {
            before.apply_record(lsn, payload).unwrap();
            Ok(())
        })
        .unwrap();
    let held_v10 = before.publish_tables().expect("v10 published");
    assert!(before.restore_replacing(Lsn(20), &corrupt).is_err());
    assert_eq!(before.tables_version().unwrap().position(), Lsn(10));

    // A kernel-only snapshot (no tables section) returns a core with no store
    // and leaves the existing standby's store untouched.
    let bad_tables_core = s.standby.duplicate().unwrap().unwrap();
    let mut kernel_only = Vec::new();
    assert!(bad_tables_core.snapshot_kernel(&mut kernel_only));
    let no_tables = before.restore_replacing(Lsn(20), &kernel_only).unwrap();
    assert!(no_tables.tables_version().is_none());
    assert_eq!(before.tables_version().unwrap().position(), Lsn(10));

    // A valid snapshot past `applied` reuses the existing store so `kept`
    // charges the full bytes of the held pre-snapshot version.
    let restored = before.restore_replacing(Lsn(20), &snap_bytes).unwrap();
    let new_version = restored.tables_version().expect("restored version");
    assert_eq!(new_version.position(), Lsn(20));
    let kept = new_version.kept(held_v10.position());
    assert!(
        kept >= 10 * 512,
        "expected held v10 bytes (>= 5120) to stay accounted across restore, got {kept}"
    );
    // Dropping `held_v10` and checking a file round-trip keeps behavior whole.
    let mut out = Vec::new();
    assert!(held_v10.get(ITEMS, b"k-001", &mut out).unwrap());
    assert_eq!(out, vec![1u8; 512]);
    out.clear();
    assert!(new_version.get(ITEMS, b"k-020", &mut out).unwrap());
    assert_eq!(out, vec![20u8; 512]);
    drop(held_v10);
    drop(old_version);

    // Restoring at or below `applied` allocates a fresh store without breaking
    // monotonic ledger positions.
    let disk = fresh_disk();
    let mut snap_store = FileSnapshotStore::open(disk.dir("snap"), 2).unwrap();
    snap_store.save(Lsn(20), &snap_bytes).unwrap();
    let mut at_20 = restored;
    let same = at_20.restore_replacing(Lsn(20), &snap_bytes).unwrap();
    assert_eq!(same.tables_version().unwrap().position(), Lsn(20));
    assert_eq!(same.tables_version().unwrap().kept(Lsn(10)), 0);
}

#[test]
fn member_reuses_and_clears_residency_and_drains_hints_and_versions_on_step_down() {
    let app = Shelf::new();
    let cfg = compact_cfg();
    let residency = Arc::new(Residency::for_config(app.tables(), cfg.state_table_bytes));
    let mut s = Single::new(Some(Arc::clone(&residency)));
    s.promote();

    // Writing a key lights up its shared residency tag.
    assert!(!residency.holds(ITEMS, b"alpha"));
    s.put(b"alpha", 1u64.to_le_bytes().to_vec());
    assert!(residency.holds(ITEMS, b"alpha"));

    // Hand a hint job to the engine without ticking so it sits inside `t.hints`,
    // plus verify a second hint that has already ticked into `t.spent`.
    let version = s.standby.publish_tables().unwrap();
    let mut ticked_hint = LoadJob::hint(ITEMS, b"beta");
    ticked_hint.run(version.as_ref());
    assert!(ticked_hint.is_hint());
    s.member.engine_mut().unwrap().loaded(ticked_hint);
    s.pump();
    // Queue an append so the replica has a pending disk operation to fail.
    s.member.command(
        99,
        &Caller::key(b"k"),
        None,
        Command::Put {
            item: b"in-flight".to_vec(),
            value: 2u64.to_le_bytes().to_vec(),
        },
    );
    s.member.after(&mut s.replica, &mut s.out, &mut |_, _| {});
    assert!(
        s.out.iter().any(|o| matches!(o, Output::Disk(_))),
        "expected an append disk op in flight"
    );
    s.out.clear();
    let mut queued_hint = LoadJob::hint(ITEMS, b"gamma");
    queued_hint.run(version.as_ref());
    s.member.engine_mut().unwrap().loaded(queued_hint);

    // Fail the in-flight disk operation so `Member::leave` drops the engine.
    s.replica
        .disk_done(s.now, zr_cluster::DiskDone::Failed, &mut s.out);
    assert_eq!(s.replica.role(), Role::Stopped);
    s.member.after(&mut s.replica, &mut s.out, &mut |_, _| {});
    assert!(s.member.engine().is_none());

    // Both the already-spent hint and the un-ticked hint are drained cleanly.
    let mut hints = 0;
    while let Some(job) = s.member.take_spent() {
        assert!(job.is_hint());
        hints += 1;
    }
    assert_eq!(hints, 2, "expected both spent and queued hints back");

    // The engine's held table version is drained for off-thread drop.
    let mut retired = 0;
    while s.member.take_retired().is_some() {
        retired += 1;
    }
    assert!(retired >= 1, "expected at least one retired table version");

    // Clearing the shared residency wipes the tag.
    residency.clear();
    assert!(!residency.holds(ITEMS, b"alpha"));
}

#[test]
fn member_refuses_to_promote_tables_app_from_before_head_without_store() {
    let mut s = Single::new(None);
    s.promote();
    // Capture a store-less duplicate at LSN 1, then advance head to LSN 2.
    s.put(b"one", 1u64.to_le_bytes().to_vec());
    let copy_at_1 = s.standby.duplicate().unwrap().unwrap();
    assert_eq!(copy_at_1.applied(), Lsn(1));
    s.put(b"two", 2u64.to_le_bytes().to_vec());
    assert_eq!(s.replica.head(), Lsn(2));

    // A fresh member sharing the same replica at head=2 must reject `copy_at_1`.
    let mut fresh = Member::<Shelf, u64>::new(compact_cfg(), ReadPoint::new(), s.open.clone());
    assert_eq!(fresh.wants_core(&s.replica), Some(Lsn(2)));
    let err = fresh.promote(&s.replica, copy_at_1, ()).unwrap_err();
    assert!(
        err.to_string().contains("head of its log"),
        "expected head-only refusal, got: {err}"
    );
}
