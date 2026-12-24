//! End-to-end tests for read-only directory verification, stopped and live
//! release-held backup, durable restore (including replicated superblock
//! `recovering` resealing), and cleanup of blank prepared segments above a gap.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use zero_rs_runtime::dir_tools::{
    BackupManifest, BackupOptions, DropPreparedOptions, PartitionKind, VerifyOptions, backup_dir,
    drop_prepared_above_gap, restore_dir, verify_dir,
};
use zero_rs_runtime::{DirStorage, Outcome, Runtime, RuntimeError};
use zr_base::crc32c;
use zr_blob::{BlobConfig, FileBlobStore};
use zr_core::{
    BlobStore, Log, Lsn, Projection, Records, StoreError, Submitted, Timestamp, ViewBatch,
    ViewRead, ViewReader, ViewStore,
};
use zr_engine::EngineError;
use zr_io::{Dir, ReadOnlyDir, StdDir, StdOptions};
use zr_state::merge::DeviceMeasureMode;
use zr_state::{DiskStoreConfig, Settings as StateSettings};
use zr_store::batches::{BATCH_AT, BatchStore, DOUBT_MARK, batch_file};
use zr_store::segments::{PARK_DIR, SegmentStore, Shape};
use zr_store::{
    DiskViewConfig, DiskViewStore, FileViewStore, ViewConfig, latest_intact_snapshot, verify_view,
};
use zr_testkit::ledger::{Command, Fact, Ledger, Query};
use zr_testkit::shelf::{
    Answer as ShelfAnswer, Command as ShelfCommand, Query as ShelfQuery, Shelf,
};
use zr_wal::batch::encode_batch;
use zr_wal::{
    LogSecret, SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, Superblock, SuperblockState, Wal, WalConfig,
    verify_superblock,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("zr-dir-tools-{tag}-{pid}-{n}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        restore_writable_tree(&self.path);
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn restore_writable_tree(root: &Path) {
    if let Ok(meta) = fs::symlink_metadata(root) {
        if meta.file_type().is_dir() {
            let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o755));
            if let Ok(entries) = fs::read_dir(root) {
                for entry in entries.flatten() {
                    restore_writable_tree(&entry.path());
                }
            }
        } else if meta.file_type().is_file() {
            let _ = fs::set_permissions(root, fs::Permissions::from_mode(0o644));
        }
    }
}

fn make_readonly_tree(root: &Path) {
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let p = entry.path();
        if entry.file_type().unwrap().is_dir() {
            make_readonly_tree(&p);
            fs::set_permissions(&p, fs::Permissions::from_mode(0o555)).unwrap();
        } else if entry.file_type().unwrap().is_file() {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o444)).unwrap();
        }
    }
    fs::set_permissions(root, fs::Permissions::from_mode(0o555)).unwrap();
}

/// Recursive snapshot of `(relative_path -> (mtime, bytes))` to prove zero writes.
fn tree_snapshot(root: &Path) -> BTreeMap<String, (SystemTime, Vec<u8>)> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, (SystemTime, Vec<u8>)>) {
        for entry in fs::read_dir(cur).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let ft = entry.file_type().unwrap();
            if ft.is_dir() {
                walk(base, &path, out);
            } else if ft.is_file() {
                let mtime = entry.metadata().unwrap().modified().unwrap();
                let mut bytes = Vec::new();
                fs::File::open(&path)
                    .unwrap()
                    .read_to_end(&mut bytes)
                    .unwrap();
                out.insert(rel, (mtime, bytes));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn flip_byte(path: &Path, offset: u64, mask: u8) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    let mut b = [0u8; 1];
    f.read_exact(&mut b).unwrap();
    b[0] ^= mask;
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(&b).unwrap();
    f.sync_all().unwrap();
}

fn copy_tree(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&from, &to);
        } else {
            fs::copy(&from, &to).unwrap();
        }
    }
}

fn populate_node(dir: &Path, accounts: &[(&str, u64)], snapshot_every: u64) {
    let storage = DirStorage::open(dir).unwrap().segment_size(64 * 1024);
    let rt = Runtime::builder(Ledger)
        .partitions(2)
        .configure(|c| c.snapshot_every = snapshot_every)
        .storage(storage)
        .start()
        .unwrap();
    let h = rt.handle();
    for &(acct, amount) in accounts {
        match h.command(acct, Command::Deposit(amount)).wait() {
            Outcome::Accepted { .. } => {}
            other => panic!("unexpected deposit outcome for {acct}: {other:?}"),
        }
    }
    rt.shutdown();

    // Add embedded blobs and view stores so full directory verification and backup cover all kinds.
    let blob_dir = StdDir::open(dir.join("blobs"), StdOptions::default()).unwrap();
    let mut blobs = FileBlobStore::open(blob_dir, BlobConfig::default()).unwrap();
    let wid = blobs.begin().unwrap();
    blobs.write(wid, &vec![0x33; 80_000]).unwrap();
    let _ = blobs.finish(wid).unwrap();
    drop(blobs);

    let p0_log = ReadOnlyDir::open(dir.join("p0000").join("log")).unwrap();
    let p0_wal = zr_wal::verify_wal(&*p0_log).unwrap();
    let p0_first = p0_wal.first_lsn.unwrap_or(Lsn(1));
    let p0_last = p0_wal.last_lsn.unwrap_or(Lsn::ZERO);
    let view_dir = StdDir::open(dir.join("views").join("p0000"), StdOptions::default()).unwrap();
    let mut view = FileViewStore::open(view_dir, ViewConfig::default()).unwrap();
    if p0_last >= Lsn(2) {
        let cp1 = Lsn(p0_first.0.saturating_sub(1).max(1).min(p0_last.0 - 1));
        let mut b1 = ViewBatch::new();
        b1.put(b"k1".to_vec(), b"v1".to_vec());
        view.commit(&b1, cp1).unwrap();
        view.compact().unwrap();
        let mut b2 = ViewBatch::new();
        b2.put(b"k2".to_vec(), b"v2".to_vec());
        view.commit(&b2, p0_last).unwrap();
    } else if p0_last == Lsn(1) {
        let mut b1 = ViewBatch::new();
        b1.put(b"k1".to_vec(), b"v1".to_vec());
        view.commit(&b1, Lsn(1)).unwrap();
        view.compact().unwrap();
    }
    view.close().unwrap();
}

#[test]
fn verify_clean_directory_never_writes_even_when_chmod_readonly() {
    let tmp = TempDir::new("verify-ro");
    let data = tmp.path().join("data");
    let mut deposits = Vec::new();
    for i in 0..40 {
        let acct = if i % 2 == 0 { "alice" } else { "bob" };
        deposits.push((acct, 10));
    }
    populate_node(&data, &deposits, 10);

    let before = tree_snapshot(&data);
    make_readonly_tree(&data);

    let report = verify_dir(&data, &VerifyOptions::default()).unwrap();
    assert!(report.is_clean(), "{}", report.render_text());
    assert_eq!(report.partitions, Some(2));
    assert_eq!(report.partition_reports.len(), 2);
    assert!(report.blobs.is_some());
    assert_eq!(report.views.len(), 1);
    assert!(report.render_text().starts_with("ok:"));
    assert!(report.render_json().contains("\"clean\":true"));

    restore_writable_tree(&data);
    let after = tree_snapshot(&data);
    assert_eq!(after, before, "verify_dir mutated the directory");
}

#[test]
fn verify_detects_real_0_2_0_fixture_clean() {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../zero-rs/tests/fixtures/0.2.0/data");
    if !fixture.exists() {
        return;
    }
    let tmp = TempDir::new("fixture-020");
    let copy = tmp.path().join("data");
    copy_tree(&fixture, &copy);
    let before = tree_snapshot(&copy);

    let report = verify_dir(&copy, &VerifyOptions::default()).unwrap();
    assert!(report.is_clean(), "{}", report.render_text());
    assert_eq!(report.partitions, Some(2));
    assert_eq!(tree_snapshot(&copy), before);
}

#[test]
fn verify_reports_every_injected_fault_by_name() {
    let tmp = TempDir::new("verify-faults");
    let base = tmp.path().join("base");
    let deposits: Vec<String> = (0..40).map(|i| format!("acct-{i}")).collect();
    let pairs: Vec<(&str, u64)> = deposits.iter().map(|s| (s.as_str(), 5)).collect();
    populate_node(&base, &pairs, 2);

    // 1. Missing/truncated `partitions` metadata.
    let d_meta = tmp.path().join("bad-meta");
    copy_tree(&base, &d_meta);
    fs::write(d_meta.join("partitions"), b"not-a-number\n").unwrap();
    let r = verify_dir(&d_meta, &VerifyOptions::default()).unwrap();
    assert!(!r.is_clean());
    assert!(r.findings.iter().any(|f| f.path == "partitions"));

    // 2. Corrupted WAL batch body.
    let d_wal = tmp.path().join("bad-wal");
    copy_tree(&base, &d_wal);
    let seg = first_matching(&d_wal.join("p0000/log"), ".seg");
    flip_byte(&seg, 64 + 48 + 8, 0xff);
    let r = verify_dir(&d_wal, &VerifyOptions::default()).unwrap();
    assert!(!r.is_clean());
    assert!(r.findings.iter().any(|f| f.path.starts_with("p0000/log/")));

    // 3. Corrupted snapshot payload.
    let d_snap = tmp.path().join("bad-snap");
    copy_tree(&base, &d_snap);
    let snap = first_matching(&d_snap.join("p0000/snap"), ".snap");
    flip_byte(&snap, 32, 0x01);
    let r = verify_dir(&d_snap, &VerifyOptions::default()).unwrap();
    assert!(!r.is_clean());
    assert!(r.findings.iter().any(|f| f.path.starts_with("p0000/snap/")));

    // 4. Corrupted view base and journal.
    let d_vbase = tmp.path().join("bad-vbase");
    copy_tree(&base, &d_vbase);
    let vbase = first_matching(&d_vbase.join("views/p0000"), ".base");
    flip_byte(&vbase, 48, 0x02);
    let r = verify_dir(&d_vbase, &VerifyOptions::default()).unwrap();
    assert!(!r.is_clean());
    assert!(r.findings.iter().any(|f| f.path.ends_with(".base")));

    let d_vjour = tmp.path().join("bad-vjour");
    copy_tree(&base, &d_vjour);
    let vjour = first_matching(&d_vjour.join("views/p0000"), ".journal");
    let jlen = fs::metadata(&vjour).unwrap().len();
    flip_byte(&vjour, jlen.saturating_sub(16), 0x80);
    let r = verify_dir(&d_vjour, &VerifyOptions::default()).unwrap();
    assert!(!r.is_clean());
    assert!(r.findings.iter().any(|f| f.path.ends_with(".journal")));

    // 5. Corrupted blob file.
    let d_blob = tmp.path().join("bad-blob");
    copy_tree(&base, &d_blob);
    let blob_file = find_any_blob(&d_blob.join("blobs"));
    flip_byte(&blob_file, 100, 0x40);
    let r = verify_dir(&d_blob, &VerifyOptions::default()).unwrap();
    assert!(!r.is_clean());
    assert!(r.findings.iter().any(|f| f.path.starts_with("blobs/")));

    // 6. Replica superblock (single copy vs both copies) and replica batch file.
    let d_rep = tmp.path().join("bad-replica");
    make_replica_dir(&d_rep);
    let r_ok = verify_dir(&d_rep, &VerifyOptions::default()).unwrap();
    assert!(r_ok.is_clean(), "{}", r_ok.render_text());

    flip_byte(
        &d_rep.join("p0000/replica/meta").join(SUPERBLOCK_TWIN_NAME),
        16,
        0x01,
    );
    let r_one = verify_dir(&d_rep, &VerifyOptions::default()).unwrap();
    assert!(
        r_one
            .findings
            .iter()
            .any(|f| f.path.ends_with(SUPERBLOCK_TWIN_NAME) && f.detail.contains("single")),
        "{}",
        r_one.render_text()
    );

    flip_byte(
        &d_rep.join("p0000/replica/meta").join(SUPERBLOCK_NAME),
        16,
        0x01,
    );
    let r_both = verify_dir(&d_rep, &VerifyOptions::default()).unwrap();
    assert!(
        r_both
            .findings
            .iter()
            .any(|f| f.detail.contains("both copies")),
        "{}",
        r_both.render_text()
    );

    // Restore both copies, corrupt replica batch body.
    flip_byte(
        &d_rep.join("p0000/replica/meta").join(SUPERBLOCK_TWIN_NAME),
        16,
        0x01,
    );
    flip_byte(
        &d_rep.join("p0000/replica/meta").join(SUPERBLOCK_NAME),
        16,
        0x01,
    );
    flip_byte(
        &d_rep.join("p0000/replica/batches").join(batch_file(1)),
        BATCH_AT + 50,
        0x04,
    );
    let r_batch = verify_dir(&d_rep, &VerifyOptions::default()).unwrap();
    assert!(
        r_batch
            .findings
            .iter()
            .any(|f| f.path.contains("replica/batches/")),
        "{}",
        r_batch.render_text()
    );
}

#[test]
fn backup_and_restore_round_trip_and_tamper_and_nonempty_refusals() {
    let tmp = TempDir::new("roundtrip");
    let src = tmp.path().join("src");
    let bak = tmp.path().join("bak");
    let dst = tmp.path().join("dst");

    let deposits = [
        ("alice", 100),
        ("bob", 250),
        ("alice", 50),
        ("carol", 75),
        ("bob", 25),
        ("dave", 400),
        ("alice", 10),
        ("carol", 15),
    ];
    populate_node(&src, &deposits, 3);

    let manifest = backup_dir(&src, &bak, &BackupOptions::default()).unwrap();
    assert_eq!(manifest.partitions, 2);
    assert!(!manifest.live);
    assert!(bak.join("manifest").is_file());

    // Refuse non-empty restore target without altering existing file.
    let occupied = tmp.path().join("occupied");
    fs::create_dir_all(&occupied).unwrap();
    fs::write(occupied.join("keep.txt"), b"do-not-touch").unwrap();
    assert!(restore_dir(&bak, &occupied).is_err());
    assert_eq!(
        fs::read(occupied.join("keep.txt")).unwrap(),
        b"do-not-touch"
    );

    // Clean restore succeeds, verifies clean, starts a real Runtime, and answers exact balances.
    let restored = restore_dir(&bak, &dst).unwrap();
    assert_eq!(restored.partitions, 2);
    assert!(restored.replicas_marked_recovering.is_empty());

    let vr = verify_dir(&dst, &VerifyOptions::default()).unwrap();
    assert!(vr.is_clean(), "{}", vr.render_text());

    let rt = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::open(&dst).unwrap().segment_size(64 * 1024))
        .start()
        .unwrap();
    let h = rt.handle();
    for (acct, want) in [("alice", 160), ("bob", 275), ("carol", 90), ("dave", 400)] {
        match h.query(acct, Query::Balance).wait() {
            Outcome::Answer { answer, .. } => assert_eq!(answer.0, want, "account {acct}"),
            other => panic!("unexpected query for {acct}: {other:?}"),
        }
    }
    // Restored runtime continues accepting new writes.
    assert!(matches!(
        h.command("alice", Command::Deposit(40)).wait(),
        Outcome::Accepted { .. }
    ));
    match h.query("alice", Query::Balance).wait() {
        Outcome::Answer { answer, .. } => assert_eq!(answer.0, 200),
        other => panic!("{other:?}"),
    }
    rt.shutdown();

    // Tampered backup data file is refused by restore_dir.
    let tampered = tmp.path().join("bak-tampered");
    copy_tree(&bak, &tampered);
    let any_seg = first_matching(&tampered.join("p0000/log"), ".seg");
    flip_byte(&any_seg, 70, 0x01);
    let err = restore_dir(&tampered, &tmp.path().join("dst-tampered")).unwrap_err();
    assert!(err.to_string().contains("checksum mismatch"), "{err}");

    // Tampered manifest is refused.
    let bad_manifest = tmp.path().join("bak-bad-manifest");
    copy_tree(&bak, &bad_manifest);
    let mut mtext = fs::read_to_string(bad_manifest.join("manifest")).unwrap();
    mtext = mtext.replace("mode stopped", "mode live");
    fs::write(bad_manifest.join("manifest"), mtext).unwrap();
    assert!(restore_dir(&bad_manifest, &tmp.path().join("dst-bad-manifest")).is_err());

    // Path traversal inside manifest is refused even with recomputed manifest SHA-256.
    let bad_path = BackupManifest {
        partitions: 1,
        routing: "none".to_string(),
        live: false,
        partition_entries: vec![],
        files: vec![zero_rs_runtime::dir_tools::ManifestFile {
            path: "../escape".to_string(),
            len: 0,
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
        }],
    }
    .encode();
    assert!(BackupManifest::decode(&bad_path).is_err());
}

#[test]
fn live_runtime_backup_holds_release_and_restores_exact_state() {
    let tmp = TempDir::new("live-backup");
    let src = tmp.path().join("src");
    let bak = tmp.path().join("bak");
    let dst = tmp.path().join("dst");

    let storage = DirStorage::open(&src).unwrap().segment_size(4096);
    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| c.snapshot_every = 4)
        .storage(storage)
        .start()
        .unwrap();
    let h = rt.handle();

    // Non-live backup refuses while Runtime holds the directory lock.
    let refused = backup_dir(&src, &bak, &BackupOptions::default());
    assert!(refused.is_err());
    assert_eq!(refused.unwrap_err().kind(), std::io::ErrorKind::WouldBlock);

    // Write enough commands to roll segments and save snapshots.
    for _ in 0..25 {
        assert!(matches!(
            h.command("alice", Command::Deposit(1)).wait(),
            Outcome::Accepted { .. }
        ));
    }

    // Hold release explicitly and confirm existing segments are NOT removed while more snapshots run.
    let hold = rt.hold_release();
    let segs_while_held: Vec<String> = fs::read_dir(src.join("p0000/log"))
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".seg"))
        .collect();
    let oldest_before = segs_while_held.iter().min().cloned().unwrap();

    for _ in 0..25 {
        assert!(matches!(
            h.command("alice", Command::Deposit(1)).wait(),
            Outcome::Accepted { .. }
        ));
    }
    // Give the follower thread a moment to run snapshot/release cycles while held.
    let deadline = Instant::now() + Duration::from_millis(150);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        src.join("p0000/log").join(&oldest_before).exists(),
        "oldest segment {oldest_before} was released while ReleaseHold was active"
    );
    drop(hold);

    // Take live backup through Runtime::backup (which acquires ReleaseHold internally).
    let manifest = rt.backup(&src, &bak, &BackupOptions::default()).unwrap();
    assert!(manifest.live);
    let expected_last = manifest.partition_entries[0].log_last.0;
    assert_eq!(expected_last, 50);

    // Write more commands AFTER the backup so live diverges from backup.
    for _ in 0..10 {
        assert!(matches!(
            h.command("alice", Command::Deposit(1)).wait(),
            Outcome::Accepted { .. }
        ));
    }
    rt.shutdown();

    // Restore backup and confirm the state matches the backup's position (50, not 60).
    restore_dir(&bak, &dst).unwrap();
    let vr = verify_dir(&dst, &VerifyOptions::default()).unwrap();
    assert!(vr.is_clean(), "{}", vr.render_text());

    let rt2 = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::open(&dst).unwrap().segment_size(4096))
        .start()
        .unwrap();
    match rt2.handle().query("alice", Query::Balance).wait() {
        Outcome::Answer { answer, .. } => assert_eq!(answer.0, 50),
        other => panic!("{other:?}"),
    }
    rt2.shutdown();
}

#[test]
fn restore_marks_replicated_superblock_recovering() {
    let tmp = TempDir::new("replica-restore");
    let src = tmp.path().join("src");
    let bak = tmp.path().join("bak");
    let dst = tmp.path().join("dst");
    make_replica_dir(&src);

    let manifest = backup_dir(&src, &bak, &BackupOptions::default()).unwrap();
    assert_eq!(manifest.partition_entries.len(), 1);
    assert_eq!(manifest.partition_entries[0].kind, PartitionKind::Replica);

    let report = restore_dir(&bak, &dst).unwrap();
    assert_eq!(report.replicas_marked_recovering, vec![0]);

    let meta_ro = ReadOnlyDir::open(dst.join("p0000/replica/meta")).unwrap();
    let sbr = verify_superblock(&*meta_ro).unwrap();
    assert!(sbr.is_clean(), "{:?}", sbr.findings);
    let (_, _, st, _) = sbr.active.expect("active copy");
    assert!(st.recovering, "restored replica MUST be recovering");
    assert_eq!(st.cluster_id, 77);
    assert_eq!(st.partition, 0);
    assert_eq!(st.view, 0);
    assert_eq!(st.voted_view, 0);
    assert_eq!(st.commit_lsn, st.base);

    let vr = verify_dir(&dst, &VerifyOptions::default()).unwrap();
    assert!(vr.is_clean(), "{}", vr.render_text());
}

#[test]
fn drop_prepared_above_gap_cleans_data_dir_partition() {
    let tmp = TempDir::new("gap");
    let data = tmp.path().join("data");
    fs::create_dir_all(data.join("p0000/log")).unwrap();
    fs::create_dir_all(data.join("p0000/snap")).unwrap();
    fs::write(data.join("partitions"), b"1\n").unwrap();

    // Format-1 segment 1 with one batch, missing segment 2, blank prepared segment 3.
    let seg_size = 4096u64;
    let mut seg = vec![0u8; seg_size as usize];
    seg[0..8].copy_from_slice(b"ZRWAL\0\0\x01");
    seg[8..16].copy_from_slice(&1u64.to_le_bytes());
    seg[16..24].copy_from_slice(&1u64.to_le_bytes());
    seg[24..32].copy_from_slice(&seg_size.to_le_bytes());
    let hcrc = crc32c(&seg[..60]);
    seg[60..64].copy_from_slice(&hcrc.to_le_bytes());
    let payload = b"fact-1";
    let mut body = (payload.len() as u32).to_le_bytes().to_vec();
    body.extend_from_slice(payload);
    let mut b = vec![0u8; 32];
    b[0..4].copy_from_slice(b"ZRB1");
    b[4..8].copy_from_slice(&1u32.to_le_bytes());
    b[8..16].copy_from_slice(&1u64.to_le_bytes());
    b[16..20].copy_from_slice(&(body.len() as u32).to_le_bytes());
    b[20..24].copy_from_slice(&crc32c(&body).to_le_bytes());
    let bcrc = crc32c(&b[..28]);
    b[28..32].copy_from_slice(&bcrc.to_le_bytes());
    b.extend_from_slice(&body);
    seg[64..64 + b.len()].copy_from_slice(&b);

    fs::write(data.join("p0000/log/0000000001.seg"), &seg).unwrap();
    fs::write(
        data.join("p0000/log/0000000003.seg"),
        vec![0u8; seg_size as usize],
    )
    .unwrap();

    let vr = verify_dir(&data, &VerifyOptions::default()).unwrap();
    assert!(!vr.is_clean());
    assert_eq!(vr.prepared_above_gap, vec![(0, 2, vec![3])]);
    assert!(vr.render_text().contains("drop-prepared-above-gap"));

    // Requires --partition on a data directory.
    assert!(drop_prepared_above_gap(&data, &DropPreparedOptions::default()).is_err());

    let done = drop_prepared_above_gap(&data, &DropPreparedOptions { partition: Some(0) }).unwrap();
    assert_eq!(done.removed_segments, vec![3]);
    assert!(!data.join("p0000/log/0000000003.seg").exists());

    let clean = verify_dir(&data, &VerifyOptions::default()).unwrap();
    assert!(clean.is_clean(), "{}", clean.render_text());
}

fn make_replica_dir(root: &Path) {
    fs::create_dir_all(root.join("p0000/replica/meta")).unwrap();
    fs::create_dir_all(root.join("p0000/replica/batches")).unwrap();
    fs::create_dir_all(root.join("p0000/replica/snap")).unwrap();
    fs::write(root.join("partitions"), b"1\n").unwrap();

    let meta = StdDir::open(root.join("p0000/replica/meta"), StdOptions::default()).unwrap();
    let log = StdDir::open(root.join("p0000/replica/batches"), StdOptions::default()).unwrap();
    let mut init = SuperblockState {
        cluster_id: 77,
        partition: 0,
        ..SuperblockState::default()
    };
    BatchStore::format(&*log, meta.clone(), 77, 0).unwrap();
    let (mut store, _, _) = BatchStore::boot(log, meta.clone()).unwrap();
    let mut recs = Records::new();
    recs.push(b"replica-record-1");
    let mut frame1 = Vec::new();
    let h1 = encode_batch(&mut frame1, Lsn(1), 3, 0, &recs);
    let _ = store.run(zr_cluster::DiskOp::Append {
        first: 1,
        frame: bytes::Bytes::from(frame1),
    });
    init.view = 3;
    init.voted_view = 4;
    init.commit_lsn = Lsn(1);
    init.commit_chain_hash = h1;
    let _ = store.run(zr_cluster::DiskOp::Superblock(init));
    drop(store);
    let sb = Superblock::open(meta).unwrap();
    assert!(!sb.state().recovering);
}

fn first_matching(dir: &Path, suffix: &str) -> PathBuf {
    let mut matches: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            let ok = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(suffix));
            ok.then_some(p)
        })
        .collect();
    matches.sort();
    matches.into_iter().next().expect("matching file exists")
}

fn find_any_blob(blobs_root: &Path) -> PathBuf {
    for entry in fs::read_dir(blobs_root).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_dir() {
            for f in fs::read_dir(entry.path()).unwrap() {
                let p = f.unwrap().path();
                if p.extension().is_some_and(|e| e == "blob") {
                    return p;
                }
            }
        }
    }
    panic!("no blob file found in {}", blobs_root.display());
}

fn sha256_file_entry(root: &Path, rel: &str) -> zero_rs_runtime::dir_tools::ManifestFile {
    let bytes = fs::read(root.join(rel)).unwrap();
    let mut h = zr_blob::StreamSha256::new();
    h.update(&bytes);
    zero_rs_runtime::dir_tools::ManifestFile {
        path: rel.to_string(),
        len: bytes.len() as u64,
        sha256: h.finish_hex(),
    }
}

fn sign_raw_manifest(body: &str) -> String {
    let mut h = zr_blob::StreamSha256::new();
    h.update(body.as_bytes());
    format!("{body}sha256 {}\n", h.finish_hex())
}

fn encode_doubt_mark(entries: &[u64]) -> Vec<u8> {
    let mut sector = [0u8; 512];
    sector[0..8].copy_from_slice(b"zr-doubt");
    sector[8..10].copy_from_slice(&1u16.to_le_bytes());
    sector[10..12].copy_from_slice(&(entries.len() as u16).to_le_bytes());
    for (i, &first) in entries.iter().enumerate() {
        let at = 16 + i * 8;
        sector[at..at + 8].copy_from_slice(&first.to_le_bytes());
    }
    let crc = zr_base::crc::crc32c_append(crc32c(&sector[..12]), &sector[16..512]);
    sector[12..16].copy_from_slice(&crc.to_le_bytes());
    let mut out = vec![0u8; 4096 + 512];
    out[0..512].copy_from_slice(&sector);
    out[4096..4096 + 512].copy_from_slice(&sector);
    out
}

#[test]
fn restore_checks_partitions_match_and_reseals_all_restored_replica_dirs() {
    let tmp = TempDir::new("restore-reseal-all");
    let src = tmp.path().join("src");
    make_replica_dir(&src);
    // Add a second active (recovering = false) replica superblock under p0001.
    let tmp_p1 = tmp.path().join("p1");
    make_replica_dir(&tmp_p1);
    copy_tree(&tmp_p1.join("p0000"), &src.join("p0001"));

    // 1. Mismatch between restored `partitions` file ("2") and manifest (`partitions: 1`) is refused.
    let bak_mismatch = tmp.path().join("bak-mismatch");
    copy_tree(&src, &bak_mismatch);
    fs::write(bak_mismatch.join("partitions"), b"2\n").unwrap();
    let m_mismatch = BackupManifest {
        partitions: 1,
        routing: "none".to_string(),
        live: false,
        partition_entries: vec![],
        files: vec![
            sha256_file_entry(&bak_mismatch, "partitions"),
            sha256_file_entry(&bak_mismatch, "p0000/replica/meta/superblock"),
            sha256_file_entry(&bak_mismatch, "p0000/replica/meta/superblock.1"),
            sha256_file_entry(&bak_mismatch, "p0001/replica/meta/superblock"),
            sha256_file_entry(&bak_mismatch, "p0001/replica/meta/superblock.1"),
        ],
    };
    fs::write(bak_mismatch.join("manifest"), m_mismatch.encode()).unwrap();
    let dst_mismatch = tmp.path().join("dst-mismatch");
    let err = restore_dir(&bak_mismatch, &dst_mismatch).unwrap_err();
    assert!(err.to_string().contains("does not match manifest"), "{err}");
    assert!(!dst_mismatch.exists(), "failed restore must roll back dst");

    // 2. Even when `partitions` is "1" matching manifest, an extra restored
    // `p0001/replica/meta` directory (outside `0..manifest.partitions` and
    // absent from `partition_entries`) MUST still be resealed `recovering = true`.
    let bak_extra = tmp.path().join("bak-extra");
    copy_tree(&src, &bak_extra);
    fs::write(bak_extra.join("partitions"), b"1\n").unwrap();
    let m_extra = BackupManifest {
        partitions: 1,
        routing: "none".to_string(),
        live: false,
        partition_entries: vec![],
        files: vec![
            sha256_file_entry(&bak_extra, "partitions"),
            sha256_file_entry(&bak_extra, "p0000/replica/meta/superblock"),
            sha256_file_entry(&bak_extra, "p0000/replica/meta/superblock.1"),
            sha256_file_entry(&bak_extra, "p0001/replica/meta/superblock"),
            sha256_file_entry(&bak_extra, "p0001/replica/meta/superblock.1"),
        ],
    };
    fs::write(bak_extra.join("manifest"), m_extra.encode()).unwrap();
    let dst_extra = tmp.path().join("dst-extra");
    let report = restore_dir(&bak_extra, &dst_extra).unwrap();
    assert_eq!(report.replicas_marked_recovering, vec![0, 1]);
    for pname in ["p0000", "p0001"] {
        let meta = StdDir::open(
            dst_extra.join(pname).join("replica/meta"),
            StdOptions::default(),
        )
        .unwrap();
        let sb = Superblock::open(meta).unwrap();
        assert!(sb.state().recovering, "{pname} must be marked recovering");
    }
}

#[test]
fn rejects_intermediate_symlinks_and_oversized_manifest() {
    let tmp = TempDir::new("symlinks");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"top-secret").unwrap();

    // 1. Intermediate symlink inside `backup` (`backup/p0000 -> outside`).
    let bak = tmp.path().join("bak");
    fs::create_dir_all(&bak).unwrap();
    fs::write(bak.join("partitions"), b"1\n").unwrap();
    symlink(&outside, bak.join("p0000")).unwrap();
    let mut h = zr_blob::StreamSha256::new();
    h.update(b"top-secret");
    let manifest = BackupManifest {
        partitions: 1,
        routing: "none".to_string(),
        live: false,
        partition_entries: vec![],
        files: vec![
            sha256_file_entry(&bak, "partitions"),
            zero_rs_runtime::dir_tools::ManifestFile {
                path: "p0000/secret.txt".to_string(),
                len: 10,
                sha256: h.finish_hex(),
            },
        ],
    };
    fs::write(bak.join("manifest"), manifest.encode()).unwrap();
    let dst = tmp.path().join("dst-sym");
    assert!(restore_dir(&bak, &dst).is_err());
    assert!(!dst.exists());

    // 2. Symlinked manifest is refused.
    let bak_m = tmp.path().join("bak-manifest-link");
    fs::create_dir_all(&bak_m).unwrap();
    symlink(bak.join("manifest"), bak_m.join("manifest")).unwrap();
    assert!(restore_dir(&bak_m, &tmp.path().join("dst-mlink")).is_err());

    // 3. Intermediate symlink inside `src` is refused by backup_dir.
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("p0000")).unwrap();
    fs::write(src.join("partitions"), b"1\n").unwrap();
    symlink(&outside, src.join("p0000/log")).unwrap();
    assert!(
        backup_dir(
            &src,
            &tmp.path().join("dst-src-sym"),
            &BackupOptions::default()
        )
        .is_err()
    );

    // 4. Oversized sparse manifest (> 64 MiB) is refused without unbounded read.
    let bak_big = tmp.path().join("bak-big");
    fs::create_dir_all(&bak_big).unwrap();
    let mf = fs::File::create(bak_big.join("manifest")).unwrap();
    mf.set_len((64 << 20) + 16).unwrap();
    drop(mf);
    let err = restore_dir(&bak_big, &tmp.path().join("dst-big")).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
}

#[test]
fn huge_partition_count_does_not_oom_or_stall() {
    let tmp = TempDir::new("huge-parts");
    let data = tmp.path().join("data");
    make_replica_dir(&data);
    fs::write(data.join("partitions"), format!("{}\n", u32::MAX)).unwrap();

    let started = Instant::now();
    let vr = verify_dir(&data, &VerifyOptions::default()).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!vr.is_clean());
    assert_eq!(vr.partitions, Some(u32::MAX));
    assert!(
        vr.findings
            .iter()
            .any(|f| f.path == "partitions" && f.detail.contains("additional partition")),
        "{}",
        vr.render_text()
    );

    let err = backup_dir(&data, &tmp.path().join("bak"), &BackupOptions::default()).unwrap_err();
    assert!(err.to_string().contains("p0001"), "{err}");

    // restore_dir with manifest.partitions == u32::MAX completes rapidly and still reseals p0000.
    let bak = tmp.path().join("bak-huge");
    copy_tree(&data, &bak);
    let manifest = BackupManifest {
        partitions: u32::MAX,
        routing: "none".to_string(),
        live: false,
        partition_entries: vec![],
        files: vec![
            sha256_file_entry(&bak, "partitions"),
            sha256_file_entry(&bak, "p0000/replica/meta/superblock"),
            sha256_file_entry(&bak, "p0000/replica/meta/superblock.1"),
        ],
    };
    fs::write(bak.join("manifest"), manifest.encode()).unwrap();
    let dst = tmp.path().join("dst-huge");
    let t0 = Instant::now();
    let rr = restore_dir(&bak, &dst).unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5));
    assert_eq!(rr.replicas_marked_recovering, vec![0]);
}

#[test]
fn rejects_nested_multilevel_symlink_and_external_store_destinations() {
    let tmp = TempDir::new("distinct");
    let src = tmp.path().join("src");
    let blobs = tmp.path().join("ext-blobs");
    let views = tmp.path().join("ext-views");
    populate_node(&src, &[("alice", 10)], 4);
    fs::create_dir_all(&blobs).unwrap();
    fs::create_dir_all(&views).unwrap();

    // Multi-level non-existent path inside src.
    let err = backup_dir(&src, &src.join("a/b/c"), &BackupOptions::default()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");

    // Symlink pointing to src with multi-level non-existent tail.
    let link = tmp.path().join("link-to-src");
    symlink(&src, &link).unwrap();
    let err = backup_dir(&src, &link.join("a/b/c"), &BackupOptions::default()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");

    // Destination inside explicit opts.blobs or opts.views.
    let opts = BackupOptions {
        blobs: Some(blobs.clone()),
        views: vec![views.clone()],
        ..BackupOptions::default()
    };
    let err_b = backup_dir(&src, &blobs.join("nested/bak"), &opts).unwrap_err();
    assert_eq!(err_b.kind(), std::io::ErrorKind::InvalidInput, "{err_b}");
    let err_v = backup_dir(&src, &views.join("nested/bak"), &opts).unwrap_err();
    assert_eq!(err_v.kind(), std::io::ErrorKind::InvalidInput, "{err_v}");

    // Valid nested backup creates & syncs intermediate ancestors cleanly.
    let bak = tmp.path().join("new-a/new-b/bak");
    backup_dir(&src, &bak, &BackupOptions::default()).unwrap();
    assert!(bak.join("manifest").is_file());

    // restore_dir into multi-level non-existent subdir of backup is refused.
    let err_r = restore_dir(&bak, &bak.join("x/y/z")).unwrap_err();
    assert_eq!(err_r.kind(), std::io::ErrorKind::InvalidInput, "{err_r}");

    // Failed restore into nested non-existent destination rolls back created ancestors.
    let bad_bak = tmp.path().join("bad-bak");
    copy_tree(&bak, &bad_bak);
    let any_seg = first_matching(&bad_bak.join("p0000/log"), ".seg");
    flip_byte(&any_seg, 70, 0x01);
    let nested_dst = tmp.path().join("roll-a/roll-b/dst");
    assert!(restore_dir(&bad_bak, &nested_dst).is_err());
    assert!(!tmp.path().join("roll-a").exists());
}

#[test]
fn drop_prepared_direct_log_dir_respects_enclosing_node_lock() {
    let tmp = TempDir::new("gap-lock");
    let data = tmp.path().join("data");
    fs::create_dir_all(data.join("p0000/log")).unwrap();
    fs::write(data.join("partitions"), b"1\n").unwrap();

    // Format-1 segment 1, missing segment 2, blank prepared segment 3.
    let seg_size = 4096u64;
    let mut seg = vec![0u8; seg_size as usize];
    seg[0..8].copy_from_slice(b"ZRWAL\0\0\x01");
    seg[8..16].copy_from_slice(&1u64.to_le_bytes());
    seg[16..24].copy_from_slice(&1u64.to_le_bytes());
    seg[24..32].copy_from_slice(&seg_size.to_le_bytes());
    let hcrc = crc32c(&seg[..60]);
    seg[60..64].copy_from_slice(&hcrc.to_le_bytes());
    fs::write(data.join("p0000/log/0000000001.seg"), &seg).unwrap();
    fs::write(
        data.join("p0000/log/0000000003.seg"),
        vec![0u8; seg_size as usize],
    )
    .unwrap();

    // Hold `<data>/lock` exclusively, then target `<data>/p0000/log` directly.
    let root_dir = StdDir::open(&data, StdOptions::default()).unwrap();
    let (guard, _) = root_dir.lock_anywhere("lock").unwrap();
    let guard = guard.expect("lock held");
    let err = drop_prepared_above_gap(&data.join("p0000/log"), &DropPreparedOptions::default())
        .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock, "{err}");
    assert!(data.join("p0000/log/0000000003.seg").exists());

    // Releasing the lock lets direct cleanup succeed.
    drop(guard);
    let done =
        drop_prepared_above_gap(&data.join("p0000/log"), &DropPreparedOptions::default()).unwrap();
    assert_eq!(done.removed_segments, vec![3]);
    assert!(!data.join("p0000/log/0000000003.seg").exists());
}

#[test]
fn backup_and_restore_handle_reused_segments_and_pooled_spare() {
    let tmp = TempDir::new("wal-reuse-backup");
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("p0000/log")).unwrap();
    fs::create_dir_all(src.join("p0000/snap")).unwrap();
    fs::write(src.join("partitions"), b"1\n").unwrap();

    let log_dir = StdDir::open(src.join("p0000/log"), StdOptions::default()).unwrap();
    let mut wal = Wal::open_with_secret(
        log_dir,
        WalConfig {
            segment_size: 8192,
            reuse_segments: 6,
            ..WalConfig::default()
        },
        LogSecret::new(0x0102_0304_aabb_ccdd),
    )
    .unwrap();
    let wal_append = |wal: &mut Wal, payload: &[u8]| -> Lsn {
        let mut recs = Records::new();
        recs.push(payload);
        zr_core::Log::begin_append(wal, &recs).unwrap();
        loop {
            if let Some(res) = zr_core::Log::poll_append(wal) {
                return res.unwrap();
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    for round in 0..32u8 {
        let mut payload = vec![0x42u8.wrapping_add(round); 2400];
        payload[0] = round;
        let lsn = wal_append(&mut wal, &payload);
        if round % 2 == 1 {
            zr_core::Log::release_before(&mut wal, lsn).unwrap();
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    // Wait briefly so background pool rename into `last_seq + 1` completes before close.
    std::thread::sleep(Duration::from_millis(50));
    let last = wal_append(&mut wal, b"tail");
    wal.close().unwrap();

    // Confirm segment reuse actually produced at least one kind-1 format-5 segment.
    let seg_files: Vec<PathBuf> = fs::read_dir(src.join("p0000/log"))
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            p.extension().is_some_and(|x| x == "seg").then_some(p)
        })
        .collect();
    assert!(
        seg_files.iter().any(|p| {
            let b = fs::read(p).unwrap();
            b.len() >= 64 && b[..8] == *b"ZRWAL\0\0\x05" && b[56] == 1
        }),
        "expected at least one recycled kind-1 format-5 segment"
    );

    // Add a snapshot covering the released log prefix.
    let snap_dir = StdDir::open(src.join("p0000/snap"), StdOptions::default()).unwrap();
    let mut snap_store = zr_store::FileSnapshotStore::open(snap_dir, 2).unwrap();
    zr_core::SnapshotStore::save(&mut snap_store, last, b"snap-state").unwrap();
    drop(snap_store);

    let vr = verify_dir(&src, &VerifyOptions::default()).unwrap();
    assert!(vr.is_clean(), "{}", vr.render_text());

    let bak_off = tmp.path().join("bak-off");
    backup_dir(&src, &bak_off, &BackupOptions::default()).unwrap();
    let dst_off = tmp.path().join("dst-off");
    restore_dir(&bak_off, &dst_off).unwrap();
    let vr_off = verify_dir(&dst_off, &VerifyOptions::default()).unwrap();
    assert!(vr_off.is_clean(), "{}", vr_off.render_text());

    // Also check two concurrent offline backups hold shared locks cleanly,
    // while an active exclusive lock refuses offline backup with WouldBlock.
    let bak_sh1 = tmp.path().join("bak-sh1");
    let bak_sh2 = tmp.path().join("bak-sh2");
    fs::write(src.join("lock"), b"").unwrap();
    let held_sh = StdDir::try_lock_shared_existing(&src, "lock")
        .unwrap()
        .expect("shared lock");
    backup_dir(&src, &bak_sh1, &BackupOptions::default()).unwrap();
    drop(held_sh);
    let src_std = StdDir::open(&src, StdOptions::default()).unwrap();
    let (held_ex, _) = src_std.lock_anywhere("lock").unwrap();
    let held_ex = held_ex.expect("exclusive lock");
    assert_eq!(
        backup_dir(&src, &bak_sh2, &BackupOptions::default())
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(held_ex);

    let bak_live = tmp.path().join("bak-live");
    backup_dir(
        &src,
        &bak_live,
        &BackupOptions {
            allow_live: true,
            ..BackupOptions::default()
        },
    )
    .unwrap();
    let dst_live = tmp.path().join("dst-live");
    restore_dir(&bak_live, &dst_live).unwrap();
    let vr_live = verify_dir(&dst_live, &VerifyOptions::default()).unwrap();
    assert!(vr_live.is_clean(), "{}", vr_live.render_text());
}

#[test]
fn live_replica_backup_refuses_legacy_copies_doubt_mark_and_flags_missing_snap() {
    let tmp = TempDir::new("replica-live-checks");
    let src = tmp.path().join("src");
    make_replica_dir(&src);

    // 1. Live replica backup copies `doubt.mark` when present.
    let mark_bytes = encode_doubt_mark(&[1]);
    fs::write(
        src.join("p0000/replica/batches").join(DOUBT_MARK),
        &mark_bytes,
    )
    .unwrap();
    let bak = tmp.path().join("bak-live");
    let m = backup_dir(
        &src,
        &bak,
        &BackupOptions {
            allow_live: true,
            ..BackupOptions::default()
        },
    )
    .unwrap();
    assert!(
        m.files
            .iter()
            .any(|f| f.path == format!("p0000/replica/batches/{DOUBT_MARK}")),
        "{:?}",
        m.files
    );
    let dst = tmp.path().join("dst-live");
    restore_dir(&bak, &dst).unwrap();
    assert_eq!(
        fs::read(dst.join("p0000/replica/batches").join(DOUBT_MARK)).unwrap(),
        mark_bytes
    );
    // Offline verify flags the non-empty doubt.mark.
    let vr_mark = verify_dir(&src, &VerifyOptions::default()).unwrap();
    assert!(
        vr_mark
            .findings
            .iter()
            .any(|f| f.path.ends_with(DOUBT_MARK))
    );
    fs::remove_file(src.join("p0000/replica/batches").join(DOUBT_MARK)).unwrap();

    // 2. Live replica backup refuses legacy `.batch` files with Unsupported.
    fs::write(
        src.join("p0000/replica/batches/00000000000000000002.batch"),
        b"legacy",
    )
    .unwrap();
    let err = backup_dir(
        &src,
        &tmp.path().join("bak-legacy"),
        &BackupOptions {
            allow_live: true,
            ..BackupOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "{err}");
    fs::remove_file(src.join("p0000/replica/batches/00000000000000000002.batch")).unwrap();

    // 3. Missing `p0000/replica/snap` when `superblock.base > 0` is flagged.
    let meta = StdDir::open(src.join("p0000/replica/meta"), StdOptions::default()).unwrap();
    let mut sb = Superblock::open(meta).unwrap();
    let mut st = *sb.state();
    st.base = Lsn(1);
    st.base_chain_hash = st.commit_chain_hash;
    sb.begin_write(&st, None).unwrap();
    while sb.write_step().unwrap().is_none() {}
    drop(sb);
    fs::remove_dir_all(src.join("p0000/replica/snap")).unwrap();
    let vr_nosnap = verify_dir(&src, &VerifyOptions::default()).unwrap();
    assert!(
        vr_nosnap.findings.iter().any(
            |f| f.path == "p0000/replica/snap" && f.detail.contains("released base position 1")
        ),
        "{}",
        vr_nosnap.render_text()
    );
}

#[test]
fn segment_replica_backup_and_restore_include_park_subdir() {
    let tmp = TempDir::new("replica-seg-park");
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("p0000/replica/meta")).unwrap();
    fs::create_dir_all(src.join("p0000/replica/batches")).unwrap();
    fs::create_dir_all(src.join("p0000/replica/snap")).unwrap();
    fs::write(src.join("partitions"), b"1\n").unwrap();

    let meta = StdDir::open(src.join("p0000/replica/meta"), StdOptions::default()).unwrap();
    let log = StdDir::open(src.join("p0000/replica/batches"), StdOptions::default()).unwrap();
    let shape = Shape::new(
        Shape::unit_for(log.write_unit()),
        16,
        LogSecret::new(0x1122_3344_5566_7788),
        55,
    )
    .unwrap();
    SegmentStore::format(&*log, meta.clone(), 55, 0).unwrap();
    let (mut store, _, _) = SegmentStore::boot(log, meta, shape).unwrap();

    let mut parent = 0u64;
    for first in 1..=3u64 {
        let mut recs = Records::new();
        recs.push(format!("seg-{first}").as_bytes());
        let mut frame = Vec::new();
        parent = encode_batch(&mut frame, Lsn(first), 1, parent, &recs);
        assert_eq!(
            store.run(zr_cluster::DiskOp::Append {
                first,
                frame: bytes::Bytes::from(frame),
            }),
            zr_cluster::DiskDone::Done
        );
    }
    // Remove batch 2 so batch 3 is moved into `batches/park/`.
    assert_eq!(
        store.run(zr_cluster::DiskOp::Remove { first: 2, last: 2 }),
        zr_cluster::DiskDone::Done
    );
    drop(store);

    let park_frame = format!("p0000/replica/batches/{PARK_DIR}/{}", batch_file(3));
    assert!(src.join(&park_frame).is_file());

    // Live backup copies `park/00000000000000000003.frame` (and re-verifies it).
    let bak = tmp.path().join("bak-seg");
    let manifest = backup_dir(
        &src,
        &bak,
        &BackupOptions {
            allow_live: true,
            ..BackupOptions::default()
        },
    )
    .unwrap();
    assert!(
        manifest.files.iter().any(|f| f.path == park_frame),
        "{:?}",
        manifest.files
    );
    let dst = tmp.path().join("dst-seg");
    let rr = restore_dir(&bak, &dst).unwrap();
    assert_eq!(rr.replicas_marked_recovering, vec![0]);
    assert!(dst.join(&park_frame).is_file());

    // Legacy `.batch` inside `park/` is refused even in live mode.
    fs::write(
        src.join(format!(
            "p0000/replica/batches/{PARK_DIR}/00000000000000000009.batch"
        )),
        b"legacy",
    )
    .unwrap();
    let err = backup_dir(
        &src,
        &tmp.path().join("bak-seg-legacy"),
        &BackupOptions {
            allow_live: true,
            ..BackupOptions::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::Unsupported, "{err}");
}

#[test]
fn manifest_saturates_total_bytes_and_rejects_duplicates_and_crlf() {
    let huge = BackupManifest {
        partitions: 1,
        routing: "none".to_string(),
        live: false,
        partition_entries: vec![],
        files: vec![
            zero_rs_runtime::dir_tools::ManifestFile {
                path: "a".to_string(),
                len: u64::MAX,
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
            },
            zero_rs_runtime::dir_tools::ManifestFile {
                path: "b".to_string(),
                len: 10,
                sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .to_string(),
            },
        ],
    };
    assert_eq!(huge.total_bytes(), u64::MAX);

    for bad_body in [
        "ZRBK 1\npartitions 1\npartitions 2\nrouting none\nmode stopped\n",
        "ZRBK 1\npartitions 1\nrouting none\nrouting none\nmode stopped\n",
        "ZRBK 1\npartitions 1\nrouting none\nmode stopped\nmode live\n",
        "ZRBK 1\npartitions 1\nrouting none\nmode stopped\npartition 0 kind single snapshot 0 log_first 0 log_last 0\npartition 0 kind single snapshot 0 log_first 0 log_last 0\n",
        "ZRBK 1\r\npartitions 1\r\nrouting none\r\nmode stopped\r\n",
    ] {
        let signed = sign_raw_manifest(bad_body);
        assert!(
            BackupManifest::decode(&signed).is_err(),
            "expected error for manifest:\n{bad_body:?}"
        );
    }
}

#[test]
fn prefix_partition_rule_survives_verify_backup_and_restore() {
    let tmp = TempDir::new("prefix-rule");
    let src = tmp.path().join("src");
    let bak = tmp.path().join("bak");
    let dst = tmp.path().join("dst");
    let seed = zr_core::RoutingSeed::from_bytes([21; 16]);
    let rule = zr_core::PartitionRule::prefix(0x1F, 2).unwrap();

    let storage = DirStorage::open(&src).unwrap().routing_seed(seed);
    let rt = Runtime::builder(Ledger)
        .partitions(2)
        .partition_rule(rule)
        .storage(storage)
        .start()
        .unwrap();
    let h = rt.handle();
    match h
        .command("acme\x1Froom-1\x1Fitem-a", Command::Deposit(17))
        .wait()
    {
        Outcome::Accepted { .. } => {}
        other => panic!("unexpected outcome: {other:?}"),
    }
    rt.shutdown();

    let expected_routing = format!("siphash-1-3 {:016x} (prefix 0x1f 2)", seed.fingerprint());
    let report = verify_dir(&src, &VerifyOptions::default()).unwrap();
    assert!(report.is_clean(), "{}", report.render_text());
    assert_eq!(report.partitions, Some(2));
    assert_eq!(report.routing.as_deref(), Some(expected_routing.as_str()));

    let manifest = backup_dir(&src, &bak, &BackupOptions::default()).unwrap();
    assert_eq!(manifest.partitions, 2);
    assert_eq!(manifest.routing, expected_routing);

    restore_dir(&bak, &dst).unwrap();
    let restored_report = verify_dir(&dst, &VerifyOptions::default()).unwrap();
    assert!(
        restored_report.is_clean(),
        "{}",
        restored_report.render_text()
    );
    assert_eq!(
        restored_report.routing.as_deref(),
        Some(expected_routing.as_str())
    );

    let err = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::open(&dst).unwrap())
        .start()
        .err()
        .expect("restored Prefix directory must refuse WholeKey")
        .to_string();
    assert!(err.contains("prefix 0x1f 2"), "{err}");
    assert!(err.contains("whole-key"), "{err}");

    let reopened = Runtime::builder(Ledger)
        .partitions(2)
        .partition_rule(rule)
        .storage(DirStorage::open(&dst).unwrap())
        .start()
        .unwrap();
    match reopened
        .handle()
        .query("acme\x1Froom-1\x1Fitem-a", Query::Balance)
        .wait()
    {
        Outcome::Answer { answer, .. } => assert_eq!(answer.0, 17),
        other => panic!("unexpected answer: {other:?}"),
    }
    reopened.shutdown();
}

#[test]
fn start_refuses_missing_partitions_file_beside_existing_data() {
    let tmp = TempDir::new("missing-partitions");

    for initial_partitions in [1u32, 4] {
        let data = tmp.path().join(format!("data-{initial_partitions}"));
        let rt = Runtime::builder(Ledger)
            .partitions(initial_partitions)
            .dir(&data)
            .start()
            .unwrap();
        let h = rt.handle();
        for acct in ["alice", "bob", "carol", "dave", "erin", "frank"] {
            match h.command(acct, Command::Deposit(10)).wait() {
                Outcome::Accepted { .. } => {}
                other => panic!("unexpected deposit outcome for {acct}: {other:?}"),
            }
        }
        rt.shutdown();

        fs::remove_file(data.join("partitions")).unwrap();

        let alt_partitions = if initial_partitions == 1 { 4 } else { 1 };
        for requested in [initial_partitions, alt_partitions] {
            match Runtime::builder(Ledger)
                .partitions(requested)
                .dir(&data)
                .start()
            {
                Err(RuntimeError::Storage(StoreError::Corrupt(msg))) => {
                    assert!(msg.contains("partitions"), "{msg}");
                }
                Ok(rt) => {
                    rt.shutdown();
                    panic!(
                        "unexpectedly started on data-{initial_partitions} without partitions \
                         (requested {requested})"
                    );
                }
                Err(other) => panic!("expected Corrupt storage error, got {other:?}"),
            }
            assert!(
                fs::symlink_metadata(data.join("partitions")).is_err(),
                "refused start must not write a new partitions file"
            );
        }

        // A dangling symlink at `partitions` must also be refused without overwriting it.
        symlink("nonexistent-partitions-target", data.join("partitions")).unwrap();
        match Runtime::builder(Ledger)
            .partitions(initial_partitions)
            .dir(&data)
            .start()
        {
            Err(RuntimeError::Storage(StoreError::Corrupt(msg))) => {
                assert!(msg.contains("partitions"), "{msg}");
            }
            Ok(rt) => {
                rt.shutdown();
                panic!("unexpectedly started with dangling symlink at partitions");
            }
            Err(other) => panic!("expected Corrupt storage error, got {other:?}"),
        }
        assert!(
            fs::symlink_metadata(data.join("partitions"))
                .unwrap()
                .file_type()
                .is_symlink(),
            "dangling symlink at partitions must not be replaced"
        );
    }

    // A non-regular directory entry at `partitions` in an otherwise empty directory is refused.
    let dir_entry = tmp.path().join("partitions-is-dir");
    fs::create_dir_all(dir_entry.join("partitions")).unwrap();
    match Runtime::builder(Ledger)
        .partitions(2)
        .dir(&dir_entry)
        .start()
    {
        Err(RuntimeError::Storage(StoreError::Corrupt(msg))) => {
            assert!(msg.contains("partitions"), "{msg}");
        }
        Ok(rt) => {
            rt.shutdown();
            panic!("unexpectedly started when partitions is a directory");
        }
        Err(other) => panic!("expected Corrupt storage error, got {other:?}"),
    }

    // Legitimate pre-created companion entries on a brand-new directory still start cleanly.
    let fresh = tmp.path().join("fresh-precreated");
    for subdir in ["blobs", "views", "sink"] {
        fs::create_dir_all(fresh.join(subdir)).unwrap();
    }
    for file in [
        "fleet.block",
        "fleet.block.1",
        "fleet.hints",
        "partitions.tmp",
    ] {
        fs::write(fresh.join(file), b"pre-existing").unwrap();
    }
    let rt = Runtime::builder(Ledger)
        .partitions(2)
        .dir(&fresh)
        .start()
        .unwrap();
    assert!(fresh.join("partitions").is_file());
    rt.shutdown();
}

struct BalancesProjection;

impl Projection<Ledger> for BalancesProjection {
    fn name(&self) -> &str {
        "balances"
    }

    fn project(
        &mut self,
        _lsn: Lsn,
        _at: Timestamp,
        _key: &[u8],
        _fact: &Fact,
        _out: &mut ViewBatch,
    ) {
        unreachable!("project_read handles every fact");
    }

    fn project_read(
        &mut self,
        view: &dyn ViewRead,
        _lsn: Lsn,
        _at: Timestamp,
        key: &[u8],
        fact: &Fact,
        out: &mut ViewBatch,
    ) -> Result<(), StoreError> {
        let current = match view.get(key)? {
            Some(bytes) if bytes.len() == 8 => u64::from_le_bytes(bytes.try_into().unwrap()),
            _ => 0,
        };
        match fact {
            Fact::Deposited(n) => {
                out.put(
                    key.to_vec(),
                    current.saturating_add(*n).to_le_bytes().to_vec(),
                );
            }
            Fact::Withdrawn(n) => {
                out.put(
                    key.to_vec(),
                    current.saturating_sub(*n).to_le_bytes().to_vec(),
                );
            }
            _ => {}
        }
        Ok(())
    }
}

struct PausableFileView {
    inner: FileViewStore,
    paused: Arc<AtomicBool>,
}

impl ViewStore for PausableFileView {
    fn checkpoint(&self) -> Lsn {
        self.inner.checkpoint()
    }

    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        self.inner.commit(batch, checkpoint)
    }

    fn commit_count(&self) -> Option<u64> {
        self.inner.commit_count()
    }

    fn submit(&mut self, batch: ViewBatch, checkpoint: Lsn) -> Result<Submitted, StoreError> {
        if self.paused.load(Ordering::Acquire) {
            return Ok(Submitted::Full(batch));
        }
        self.inner.submit(batch, checkpoint)
    }

    fn submit_if_count(
        &mut self,
        batch: ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<Option<Submitted>, StoreError> {
        if self.paused.load(Ordering::Acquire) {
            return Ok(Some(Submitted::Full(batch)));
        }
        self.inner.submit_if_count(batch, checkpoint, count)
    }

    fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
        self.inner.poll_durable()
    }

    fn set_catching_up(&mut self, catching_up: bool) -> Result<(), StoreError> {
        self.inner.set_catching_up(catching_up)
    }

    fn wait_durable(&mut self, timeout: Duration) {
        self.inner.wait_durable(timeout);
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.get(key)
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        self.inner.scan(prefix, visit)
    }

    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        self.inner.reader()
    }

    fn is_durable(&self) -> bool {
        self.inner.is_durable()
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        checkpoint: Lsn,
    ) -> Result<bool, StoreError> {
        self.inner.replace_all(entries, checkpoint)
    }
}

#[test]
fn verify_backup_and_start_refuse_view_checkpoint_ahead_of_log_end() {
    let tmp = TempDir::new("view-ahead");
    let data = tmp.path().join("data");

    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .dir(&data)
        .view({
            let views = data.join("views");
            move |p| {
                let dir = StdDir::open(views.join(format!("p{p:04}")), StdOptions::default())
                    .map_err(StoreError::Io)?;
                let store: Box<dyn ViewStore> =
                    Box::new(FileViewStore::open(dir, ViewConfig::default())?);
                let proj: Box<dyn Projection<Ledger>> = Box::new(BalancesProjection);
                Ok((proj, store))
            }
        })
        .start()
        .unwrap();
    let h = rt.handle();
    for acct in ["alice", "bob"] {
        match h.command(acct, Command::Deposit(10)).wait() {
            Outcome::Accepted { .. } => {}
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.view("balances").unwrap().checkpoint(0).unwrap() < Lsn(2) {
        assert!(Instant::now() < deadline, "view did not reach Lsn(2)");
        std::thread::sleep(Duration::from_millis(5));
    }
    rt.shutdown();

    // Advance the offline view to Lsn(9), well ahead of p0000/log's last Lsn(2).
    let vdir = StdDir::open(data.join("views/p0000"), StdOptions::default()).unwrap();
    let mut view = FileViewStore::open(vdir, ViewConfig::default()).unwrap();
    let mut ahead = ViewBatch::new();
    ahead.put(b"phantom".to_vec(), 999u64.to_le_bytes().to_vec());
    view.commit(&ahead, Lsn(9)).unwrap();
    view.close().unwrap();

    // 1. verify_dir must flag the view checkpoint ahead of the partition log end.
    let report = verify_dir(&data, &VerifyOptions::default()).unwrap();
    assert!(
        !report.is_clean(),
        "verify_dir should flag view checkpoint ahead of log end"
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.path == "views/p0000" && f.detail.contains("ahead")),
        "expected ahead finding in views/p0000, got: {:?}",
        report.findings
    );

    // 2. backup_dir must refuse to produce an inconsistent backup where view > log.last().
    let bak = tmp.path().join("bak");
    assert!(
        backup_dir(&data, &bak, &BackupOptions::default()).is_err(),
        "backup_dir should refuse view checkpoint ahead of log end"
    );

    // 3. Runtime::start must refuse to open a view ahead of log.last().
    let err = match Runtime::builder(Ledger)
        .partitions(1)
        .dir(&data)
        .view({
            let views = data.join("views");
            move |p| {
                let dir = StdDir::open(views.join(format!("p{p:04}")), StdOptions::default())
                    .map_err(StoreError::Io)?;
                let store: Box<dyn ViewStore> =
                    Box::new(FileViewStore::open(dir, ViewConfig::default())?);
                let proj: Box<dyn Projection<Ledger>> = Box::new(BalancesProjection);
                Ok((proj, store))
            }
        })
        .start()
    {
        Err(err) => err,
        Ok(rt) => {
            rt.shutdown();
            panic!("Runtime::start unexpectedly accepted a view checkpoint ahead of log.last()");
        }
    };
    match err {
        RuntimeError::Partition {
            partition: 0,
            error: EngineError::Snapshot(msg),
        } => {
            assert!(msg.contains("9") && msg.contains("2"), "{msg}");
        }
        other => panic!("expected EngineError::Snapshot for view ahead of log, got {other:?}"),
    }
}

#[test]
fn live_backup_with_compacting_file_views_restores_clean_and_matches_state() {
    let tmp = TempDir::new("live-view-backup");
    let src = tmp.path().join("src");

    let view_cfg = ViewConfig {
        compact_min_bytes: 256,
        compact_step_bytes: 128,
        ..ViewConfig::default()
    };
    let storage = DirStorage::open(&src).unwrap().segment_size(16 * 1024);
    let rt = Runtime::builder(Ledger)
        .partitions(2)
        .configure(|c| c.snapshot_every = 8)
        .storage(storage)
        .view({
            let views = src.join("views");
            let cfg = view_cfg.clone();
            move |p| {
                let dir = StdDir::open(views.join(format!("p{p:04}")), StdOptions::default())
                    .map_err(StoreError::Io)?;
                let store: Box<dyn ViewStore> = Box::new(FileViewStore::open(dir, cfg.clone())?);
                let proj: Box<dyn Projection<Ledger>> = Box::new(BalancesProjection);
                Ok((proj, store))
            }
        })
        .start()
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let writer_handle = rt.handle();
    let writer_stop = stop.clone();
    let writer = std::thread::spawn(move || {
        let mut seq = 0u64;
        while !writer_stop.load(Ordering::Relaxed) {
            let acct = format!("acct-{:02}", seq % 32);
            let _ = writer_handle
                .command(acct.as_str(), Command::Deposit(1))
                .wait();
            seq += 1;
        }
        seq
    });

    // Wait until both views have processed batches and started compacting.
    let warmup = Instant::now() + Duration::from_secs(5);
    while rt.handle().view("balances").unwrap().checkpoint(0).unwrap() < Lsn(12)
        || rt.handle().view("balances").unwrap().checkpoint(1).unwrap() < Lsn(12)
    {
        assert!(Instant::now() < warmup, "views did not warm up");
        std::thread::sleep(Duration::from_millis(5));
    }

    for round in 0..5 {
        let bak = tmp.path().join(format!("bak-{round}"));
        let dst = tmp.path().join(format!("dst-{round}"));
        rt.backup(&src, &bak, &BackupOptions::default()).unwrap();
        restore_dir(&bak, &dst).unwrap();

        let vr = verify_dir(&dst, &VerifyOptions::default()).unwrap();
        assert!(vr.is_clean(), "round {round}: {}", vr.render_text());

        for p in 0..2u32 {
            let v_ro = ReadOnlyDir::open(dst.join("views").join(format!("p{p:04}"))).unwrap();
            let v_rep = verify_view(&*v_ro).unwrap();
            assert!(
                v_rep.is_clean(),
                "round {round} p{p:04}: {:?}",
                v_rep.findings
            );
            let w_ro = ReadOnlyDir::open(dst.join(format!("p{p:04}/log"))).unwrap();
            let w_rep = zr_wal::verify_wal(&*w_ro).unwrap();
            let snap_ro = dst.join(format!("p{p:04}/snap"));
            let snap_last = if snap_ro.is_dir() {
                let s_ro = ReadOnlyDir::open(&snap_ro).unwrap();
                latest_intact_snapshot(&*s_ro)
                    .unwrap()
                    .map_or(Lsn::ZERO, |(l, _)| l)
            } else {
                Lsn::ZERO
            };
            let log_end = w_rep.last_lsn.unwrap_or(snap_last);
            let v_cp = v_rep.checkpoint.unwrap_or(Lsn::ZERO);
            assert!(
                v_cp <= log_end,
                "round {round} p{p:04}: copied view checkpoint {v_cp} exceeded copied log end {log_end}"
            );
        }

        let restored_rt = Runtime::builder(Ledger)
            .partitions(2)
            .configure(|c| c.snapshot_every = 8)
            .storage(DirStorage::open(&dst).unwrap().segment_size(16 * 1024))
            .view({
                let views = dst.join("views");
                let cfg = view_cfg.clone();
                move |p| {
                    let dir = StdDir::open(views.join(format!("p{p:04}")), StdOptions::default())
                        .map_err(StoreError::Io)?;
                    let store: Box<dyn ViewStore> =
                        Box::new(FileViewStore::open(dir, cfg.clone())?);
                    let proj: Box<dyn Projection<Ledger>> = Box::new(BalancesProjection);
                    Ok((proj, store))
                }
            })
            .start()
            .unwrap();
        let rh = restored_rt.handle();
        let mut last_pos = [Lsn::ZERO; 2];
        for i in 0..32u64 {
            let acct = format!("acct-{i:02}");
            match rh.command(acct.as_str(), Command::Deposit(3)).wait() {
                Outcome::Accepted { position, .. } => {
                    let p = position.partition as usize;
                    if position.lsn > last_pos[p] {
                        last_pos[p] = position.lsn;
                    }
                }
                other => panic!("unexpected restored deposit outcome: {other:?}"),
            }
        }
        let catch_deadline = Instant::now() + Duration::from_secs(5);
        while rh.view("balances").unwrap().checkpoint(0).unwrap() < last_pos[0]
            || rh.view("balances").unwrap().checkpoint(1).unwrap() < last_pos[1]
        {
            assert!(
                Instant::now() < catch_deadline,
                "restored views did not catch up"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let view_handle = rh.view("balances").unwrap();
        for i in 0..32u64 {
            let acct = format!("acct-{i:02}");
            let expected = match rh.query(acct.as_str(), Query::Balance).wait() {
                Outcome::Answer { answer, .. } => answer.0,
                other => panic!("unexpected query outcome: {other:?}"),
            };
            let p = rh.partition_of(acct.as_bytes());
            let got = view_handle
                .get(p, acct.as_bytes())
                .unwrap()
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                .unwrap_or(0);
            assert_eq!(
                got, expected,
                "round {round} account {acct}: view balance {got} != state balance {expected}"
            );
        }
        restored_rt.shutdown();
    }

    stop.store(true, Ordering::Relaxed);
    let _ = writer.join().unwrap();
    rt.shutdown();
}

#[test]
fn backup_and_restore_retain_log_segments_needed_by_lagging_view() {
    let tmp = TempDir::new("lagging-view-segments");
    let src = tmp.path().join("src");
    let paused = Arc::new(AtomicBool::new(false));

    let rt = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.snapshot_every = 4;
            c.snapshot_on_shutdown = false;
            c.shutdown_grace = Duration::from_millis(50);
        })
        .storage(DirStorage::open(&src).unwrap().segment_size(4096))
        .view({
            let views = src.join("views");
            let paused = paused.clone();
            move |p| {
                let dir = StdDir::open(views.join(format!("p{p:04}")), StdOptions::default())
                    .map_err(StoreError::Io)?;
                let inner = FileViewStore::open(dir, ViewConfig::default())?;
                let proj: Box<dyn Projection<Ledger>> = Box::new(BalancesProjection);
                let store: Box<dyn ViewStore> = Box::new(PausableFileView {
                    inner,
                    paused: paused.clone(),
                });
                Ok((proj, store))
            }
        })
        .start()
        .unwrap();
    let h = rt.handle();
    for i in 0..2u64 {
        let acct = format!("acct-{i:02}");
        assert!(matches!(
            h.command(acct.as_str(), Command::Deposit(10)).wait(),
            Outcome::Accepted { .. }
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while h.view("balances").unwrap().checkpoint(0).unwrap() < Lsn(2) {
        assert!(Instant::now() < deadline, "view did not reach Lsn(2)");
        std::thread::sleep(Duration::from_millis(5));
    }

    // Hold the view back at Lsn(2) while writing across multiple 4 KiB segments and snapshots.
    paused.store(true, Ordering::Release);
    for i in 0..48u64 {
        let acct = format!("acct-{:02}", i % 8);
        assert!(matches!(
            h.command(acct.as_str(), Command::Memo(vec![b'm'; 200]))
                .wait(),
            Outcome::Accepted { .. }
        ));
    }

    // Wait until a snapshot far ahead of the lagging view is durable on disk.
    let snap_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if src.join("p0000/snap").is_dir() {
            let s_ro = ReadOnlyDir::open(src.join("p0000/snap")).unwrap();
            if let Some((lsn, _)) = latest_intact_snapshot(&*s_ro).unwrap()
                && lsn >= Lsn(44)
            {
                break;
            }
        }
        assert!(
            Instant::now() < snap_deadline,
            "snapshot did not advance past Lsn(44)"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(h.view("balances").unwrap().checkpoint(0).unwrap() <= Lsn(4));

    let bak_live = tmp.path().join("bak-live");
    rt.backup(&src, &bak_live, &BackupOptions::default())
        .unwrap();
    drop(h);
    rt.shutdown();

    let bak_stopped = tmp.path().join("bak-stopped");
    backup_dir(&src, &bak_stopped, &BackupOptions::default()).unwrap();

    for (tag, bak) in [("live", &bak_live), ("stopped", &bak_stopped)] {
        let dst = tmp.path().join(format!("dst-{tag}"));
        restore_dir(bak, &dst).unwrap();
        let vr = verify_dir(&dst, &VerifyOptions::default()).unwrap();
        assert!(vr.is_clean(), "{tag}: {}", vr.render_text());

        let restored = Runtime::builder(Ledger)
            .partitions(1)
            .configure(|c| c.snapshot_every = 4)
            .storage(DirStorage::open(&dst).unwrap().segment_size(4096))
            .view({
                let views = dst.join("views");
                move |p| {
                    let dir = StdDir::open(views.join(format!("p{p:04}")), StdOptions::default())
                        .map_err(StoreError::Io)?;
                    let store: Box<dyn ViewStore> =
                        Box::new(FileViewStore::open(dir, ViewConfig::default())?);
                    let proj: Box<dyn Projection<Ledger>> = Box::new(BalancesProjection);
                    Ok((proj, store))
                }
            })
            .start()
            .unwrap_or_else(|e| panic!("{tag}: restored runtime failed to start: {e:?}"));
        let rh = restored.handle();
        let catch_deadline = Instant::now() + Duration::from_secs(5);
        while rh.view("balances").unwrap().checkpoint(0).unwrap() < Lsn(50) {
            assert!(
                Instant::now() < catch_deadline,
                "{tag}: lagging view did not catch up after restore"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let vh = rh.view("balances").unwrap();
        for i in 0..8u64 {
            let acct = format!("acct-{i:02}");
            let expected = match rh.query(acct.as_str(), Query::Balance).wait() {
                Outcome::Answer { answer, .. } => answer.0,
                other => panic!("unexpected query outcome: {other:?}"),
            };
            let got = vh
                .get(0, acct.as_bytes())
                .unwrap()
                .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
                .unwrap_or(0);
            assert_eq!(
                got, expected,
                "{tag} {acct}: view {got} != state {expected}"
            );
        }
        restored.shutdown();
    }
}

fn test_disk_state_config(table_bytes: u64, snapshot_every: u64) -> DiskStoreConfig {
    DiskStoreConfig {
        settings: StateSettings {
            block_size: 4096,
            table_bytes,
            snapshot_every,
            tier_ratio: 2,
            piece_bytes: 64 * 1024,
            ..StateSettings::default()
        },
        stated_device_rate: Some(6_000_000_000),
        device_measure: DeviceMeasureMode::Never,
        block_cache_bytes: Some(16 * 1024),
        cache_account_bytes: 16 * 1024,
        cache_shards: 1,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    }
}

fn count_files_with_suffix(dir: &Path, suffix: &str) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(|n| n.ends_with(suffix)))
        .count()
}

#[test]
fn disk_state_offline_backup_restore_and_verify_round_trip_after_log_release() {
    let tmp = TempDir::new("disk-state-offline");
    let src = tmp.path().join("src");
    let bak = tmp.path().join("bak");
    let dst = tmp.path().join("dst");

    let rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .configure(|cfg| {
            cfg.snapshot_every = 6;
            cfg.snapshot_on_shutdown = false;
            cfg.publish_gap = Duration::from_millis(1);
            cfg.publish_floor = Duration::from_millis(1);
            cfg.follower_idle = Duration::from_millis(1);
            cfg.engine.state_table_bytes = 4 * 1024;
            cfg.engine.pin_bytes = 0;
            cfg.disk_state = Some(test_disk_state_config(2 * 1024, 6));
        })
        .storage(DirStorage::open(&src).unwrap().segment_size(4096))
        .start()
        .unwrap();

    let h = rt.handle();
    let mut expected_items: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut expected_counters: BTreeMap<Vec<u8>, i128> = BTreeMap::new();

    for i in 0..80u64 {
        let key = format!("item-{i:03}").into_bytes();
        let mut val = vec![0u8; 180];
        val[..8].copy_from_slice(&(1000 + i).to_le_bytes());
        match h
            .command(
                key.clone(),
                ShelfCommand::Put {
                    item: key.clone(),
                    value: val.clone(),
                },
            )
            .wait()
        {
            Outcome::Accepted { .. } => {}
            other => panic!("unexpected Put outcome: {other:?}"),
        }
        expected_items.insert(key.clone(), val);

        let ckey = format!("cnt-{:02}", i % 10).into_bytes();
        match h
            .command(
                ckey.clone(),
                ShelfCommand::Add {
                    counter: ckey.clone(),
                    n: 7,
                },
            )
            .wait()
        {
            Outcome::Accepted { .. } => {}
            other => panic!("unexpected Add outcome: {other:?}"),
        }
        *expected_counters.entry(ckey).or_insert(0) += 7;
    }

    // Wait until p0000 has >= 2 sealed checkpoints and has released WAL segments (`first_lsn > 1`).
    let release_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let st_dir = src.join("p0000/state");
        let log_dir = src.join("p0000/log");
        let seals = count_files_with_suffix(&st_dir, ".seal");
        let first = ReadOnlyDir::open(&log_dir)
            .ok()
            .and_then(|d| zr_wal::verify_wal(&*d).ok())
            .and_then(|w| w.first_lsn)
            .unwrap_or(Lsn(1));
        if seals >= 2 && first > Lsn(1) {
            break;
        }
        assert!(
            Instant::now() < release_deadline,
            "timed out waiting for disk_state partition to seal and release first WAL segment"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // Append an uncheckpointed WAL tail (< snapshot_every = 6) and stop without a shutdown seal.
    for tail_i in 0..4u64 {
        let key = format!("tail-{tail_i:02}").into_bytes();
        let val = (9000 + tail_i).to_le_bytes().to_vec();
        match h
            .command(
                key.clone(),
                ShelfCommand::Put {
                    item: key.clone(),
                    value: val.clone(),
                },
            )
            .wait()
        {
            Outcome::Accepted { .. } => {}
            other => panic!("unexpected tail Put outcome: {other:?}"),
        }
        expected_items.insert(key, val);
    }
    drop(h);
    rt.shutdown();

    // Read-only verify_dir on chmod 0555/0444 must pass cleanly and mutate zero bytes.
    let before = tree_snapshot(&src);
    make_readonly_tree(&src);
    let src_report = verify_dir(&src, &VerifyOptions::default()).unwrap();
    restore_writable_tree(&src);
    assert!(src_report.is_clean(), "{}", src_report.render_text());
    assert_eq!(
        tree_snapshot(&src),
        before,
        "verify_dir mutated disk_state directory"
    );

    // Injecting a leftover `.tmp` or corrupting a `.run` in a copy must be flagged by verify_dir.
    let bad = tmp.path().join("bad-state");
    copy_tree(&src, &bad);
    fs::write(bad.join("p0000/state/orphan.tmp"), b"partial").unwrap();
    let bad_tmp_rep = verify_dir(&bad, &VerifyOptions::default()).unwrap();
    assert!(
        bad_tmp_rep
            .findings
            .iter()
            .any(|f| f.path == "p0000/state/orphan.tmp"),
        "expected orphan.tmp finding, got {:?}",
        bad_tmp_rep.findings
    );
    fs::remove_file(bad.join("p0000/state/orphan.tmp")).unwrap();
    let run_file = first_matching(&bad.join("p0000/state"), ".run");
    flip_byte(&run_file, 24, 0xff);
    let bad_run_rep = verify_dir(&bad, &VerifyOptions::default()).unwrap();
    assert!(
        bad_run_rep
            .findings
            .iter()
            .any(|f| f.path.starts_with("p0000/state/") && f.path.ends_with(".run")),
        "expected damaged .run finding, got {:?}",
        bad_run_rep.findings
    );

    // Offline backup + restore + verify_dir + Runtime restart.
    let manifest = backup_dir(&src, &bak, &BackupOptions::default()).unwrap();
    assert!(
        manifest
            .files
            .iter()
            .any(|f| f.path.starts_with("p0000/state/") && f.path.ends_with(".seal"))
    );
    assert!(
        manifest
            .files
            .iter()
            .any(|f| f.path.starts_with("p0000/state/") && f.path.ends_with(".intent"))
    );
    assert!(
        manifest
            .files
            .iter()
            .any(|f| f.path.starts_with("p0000/state/") && f.path.ends_with(".run"))
    );
    assert!(
        !manifest
            .files
            .iter()
            .any(|f| f.path.starts_with("state-device")),
        "node-local state-device must not be included in backup"
    );

    restore_dir(&bak, &dst).unwrap();
    let dst_report = verify_dir(&dst, &VerifyOptions::default()).unwrap();
    assert!(dst_report.is_clean(), "{}", dst_report.render_text());

    let restored = Runtime::builder(Shelf::new())
        .partitions(1)
        .configure(|cfg| {
            cfg.snapshot_every = 6;
            cfg.publish_gap = Duration::from_millis(1);
            cfg.publish_floor = Duration::from_millis(1);
            cfg.follower_idle = Duration::from_millis(1);
            cfg.engine.state_table_bytes = 4 * 1024;
            cfg.engine.pin_bytes = 0;
            cfg.disk_state = Some(test_disk_state_config(2 * 1024, 6));
        })
        .storage(DirStorage::open(&dst).unwrap().segment_size(4096))
        .start()
        .unwrap();
    let rh = restored.handle();
    for (key, want) in &expected_items {
        match rh.query(key.clone(), ShelfQuery::Item(key.clone())).wait() {
            Outcome::Answer {
                answer: ShelfAnswer::Value(got),
                ..
            } => assert_eq!(
                got.as_ref(),
                Some(want),
                "item {:?}",
                String::from_utf8_lossy(key)
            ),
            other => panic!("unexpected Item query outcome: {other:?}"),
        }
    }
    for (ckey, &want) in &expected_counters {
        match rh
            .query(ckey.clone(), ShelfQuery::Count(ckey.clone()))
            .wait()
        {
            Outcome::Answer {
                answer: ShelfAnswer::Count(got),
                ..
            } => assert_eq!(got, want, "counter {:?}", String::from_utf8_lossy(ckey)),
            other => panic!("unexpected Count query outcome: {other:?}"),
        }
    }
    restored.shutdown();
}

#[test]
fn live_backup_with_disk_state_holds_checkpoint_reclaim_and_restores_clean() {
    let tmp = TempDir::new("disk-state-live");
    let src = tmp.path().join("src");

    let rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .configure(|cfg| {
            cfg.snapshot_every = 4;
            cfg.publish_gap = Duration::from_millis(1);
            cfg.publish_floor = Duration::from_millis(1);
            cfg.follower_idle = Duration::from_millis(1);
            cfg.engine.state_table_bytes = 4 * 1024;
            cfg.engine.pin_bytes = 0;
            cfg.disk_state = Some(test_disk_state_config(1024, 4));
        })
        .storage(DirStorage::open(&src).unwrap().segment_size(4096))
        .start()
        .unwrap();

    // 1. Prove holding `ReleaseHold` defers unlinking across 3+ new checkpoint seals without stalling flushes,
    //    and dropping `ReleaseHold` sweeps deferred seals/intents/runs down to <= 2 kept seals.
    let state_dir = src.join("p0000/state");
    let hold = rt.hold_release();
    for i in 0..24u64 {
        let key = format!("held-{i:03}").into_bytes();
        let mut val = vec![0u8; 200];
        val[..8].copy_from_slice(&(i + 1).to_le_bytes());
        match rt
            .handle()
            .command(
                key.clone(),
                ShelfCommand::Put {
                    item: key,
                    value: val,
                },
            )
            .wait()
        {
            Outcome::Accepted { .. } => {}
            other => panic!("unexpected Put outcome: {other:?}"),
        }
    }
    let seal_deadline = Instant::now() + Duration::from_secs(10);
    while count_files_with_suffix(&state_dir, ".seal") < 4 {
        assert!(
            Instant::now() < seal_deadline,
            "expected >= 4 seals retained on disk while ReleaseHold is active (found {})",
            count_files_with_suffix(&state_dir, ".seal")
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(hold);

    let sweep_deadline = Instant::now() + Duration::from_secs(10);
    while count_files_with_suffix(&state_dir, ".seal") > 2 {
        assert!(
            Instant::now() < sweep_deadline,
            "deferred checkpoint seals were not reclaimed after ReleaseHold dropped (found {})",
            count_files_with_suffix(&state_dir, ".seal")
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // 2. Run live backups while a continuous writer thread drives 3+ new checkpoint seals.
    let stop = Arc::new(AtomicBool::new(false));
    let writer_h = rt.handle();
    let writer_stop = stop.clone();
    let writer = std::thread::spawn(move || {
        let mut seq = 0u64;
        while !writer_stop.load(Ordering::Relaxed) {
            let key = format!("live-{:02}", seq % 24).into_bytes();
            let mut val = vec![0u8; 180];
            val[..8].copy_from_slice(&seq.to_le_bytes());
            let _ = writer_h
                .command(
                    key.clone(),
                    ShelfCommand::Put {
                        item: key,
                        value: val,
                    },
                )
                .wait();
            seq += 1;
        }
        seq
    });

    for round in 0..3 {
        let bak = tmp.path().join(format!("bak-{round}"));
        let dst = tmp.path().join(format!("dst-{round}"));
        rt.backup(&src, &bak, &BackupOptions::default()).unwrap();
        restore_dir(&bak, &dst).unwrap();

        let vr = verify_dir(&dst, &VerifyOptions::default()).unwrap();
        assert!(vr.is_clean(), "round {round}: {}", vr.render_text());

        let restored = Runtime::builder(Shelf::new())
            .partitions(1)
            .configure(|cfg| {
                cfg.snapshot_every = 4;
                cfg.publish_gap = Duration::from_millis(1);
                cfg.publish_floor = Duration::from_millis(1);
                cfg.follower_idle = Duration::from_millis(1);
                cfg.engine.state_table_bytes = 4 * 1024;
                cfg.engine.pin_bytes = 0;
                cfg.disk_state = Some(test_disk_state_config(1024, 4));
            })
            .storage(DirStorage::open(&dst).unwrap().segment_size(4096))
            .start()
            .unwrap();
        let rh = restored.handle();
        for i in 0..24u64 {
            let key = format!("held-{i:03}").into_bytes();
            match rh.query(key.clone(), ShelfQuery::Item(key.clone())).wait() {
                Outcome::Answer {
                    answer: ShelfAnswer::Value(Some(v)),
                    ..
                } => {
                    let n = u64::from_le_bytes(v[..8].try_into().unwrap());
                    assert_eq!(n, i + 1, "round {round} held-{i:03}");
                }
                other => panic!("round {round} unexpected query for held-{i:03}: {other:?}"),
            }
        }
        let probe = b"post-restore-probe".to_vec();
        assert!(matches!(
            rh.command(probe.clone(), ShelfCommand::Bump { item: probe })
                .wait(),
            Outcome::Accepted { reply: 0, .. }
        ));
        restored.shutdown();
    }

    stop.store(true, Ordering::Relaxed);
    let _ = writer.join().unwrap();

    // Confirm `src` finishes reclaiming any deferred seals down to <= 2 after live backups return.
    let final_sweep = Instant::now() + Duration::from_secs(10);
    while count_files_with_suffix(&state_dir, ".seal") > 2 {
        assert!(
            Instant::now() < final_sweep,
            "src left > 2 seals after live backup returned"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    rt.shutdown();
}

fn small_disk_view_config(partition: u32, projection: &str) -> DiskViewConfig {
    DiskViewConfig {
        table_bytes: 128 * 1024,
        journal_segment_bytes: 64 * 16 * 1024,
        max_batch_bytes: 256 * 1024,
        block_bytes: 16 * 1024,
        run_bytes: 64 * 1024,
        partition,
        projection: projection.to_string(),
        cache_bytes: 0,
        open_files: 0,
        ..DiskViewConfig::default()
    }
}

type DiskViewFixture = (Lsn, Vec<(Vec<u8>, Vec<u8>)>);

fn build_node_with_disk_view(root: &Path) -> DiskViewFixture {
    let rt = Runtime::builder(Shelf::new())
        .partitions(1)
        .configure(|cfg| {
            cfg.snapshot_every = 100;
            cfg.publish_gap = Duration::from_millis(1);
            cfg.publish_floor = Duration::from_millis(1);
        })
        .storage(DirStorage::new(
            StdDir::open(root, StdOptions::default()).unwrap(),
        ))
        .start()
        .unwrap();
    let h = rt.handle();
    let mut last = Lsn::ZERO;
    for i in 0..24u64 {
        let key = format!("k/{i:03}").into_bytes();
        let val = vec![b'a' + (i % 26) as u8; 80];
        match h
            .command(
                key.clone(),
                ShelfCommand::Put {
                    item: key,
                    value: val,
                },
            )
            .wait()
        {
            Outcome::Accepted { position, .. } => last = position.lsn,
            other => panic!("unexpected command outcome: {other:?}"),
        }
    }
    rt.shutdown();

    let view_path = root.join("views").join("p0000");
    fs::create_dir_all(&view_path).unwrap();
    let vdir = StdDir::open(&view_path, StdOptions::default()).unwrap();
    let mut view = DiskViewStore::open_runs(vdir, small_disk_view_config(0, "shelf")).unwrap();
    let mut expected = Vec::new();
    // Commit one batch exceeding `table_bytes` (128 KiB) so stepping flushes at least one run.
    let mut puts = Vec::with_capacity(22);
    for i in 0..22u64 {
        let k = format!("k/{i:03}").into_bytes();
        let v = vec![b'a' + (i % 26) as u8; 6_500];
        puts.push((k.clone(), v.clone()));
        expected.push((k, v));
    }
    let mut cp = Lsn(22);
    view.commit(
        &ViewBatch {
            puts,
            deletes: Vec::new(),
        },
        cp,
    )
    .unwrap();
    // Trigger freeze by committing entry 23 (since the active table exceeds `table_bytes`),
    // then step until the frozen run is flushed.
    let k22 = b"k/022".to_vec();
    let v22 = vec![b'w'; 80];
    cp = Lsn(23);
    view.commit(
        &ViewBatch {
            puts: vec![(k22.clone(), v22.clone())],
            deletes: Vec::new(),
        },
        cp,
    )
    .unwrap();
    expected.push((k22, v22));
    for _ in 0..64 {
        if view.stats().level_runs.iter().sum::<u64>() >= 1 {
            break;
        }
        if view.step().unwrap() == 0 {
            break;
        }
    }
    assert!(
        view.stats().level_runs.iter().sum::<u64>() >= 1,
        "expected at least one flushed run"
    );
    // Commit one more small entry (and keep entry 23 as well) unflushed in the journal.
    let k23 = b"k/023".to_vec();
    let v23 = vec![b'x'; 80];
    cp = Lsn(24);
    view.commit(
        &ViewBatch {
            puts: vec![(k23.clone(), v23.clone())],
            deletes: Vec::new(),
        },
        cp,
    )
    .unwrap();
    expected.push((k23, v23));
    assert_eq!(cp, last);
    drop(view);
    (cp, expected)
}

#[test]
fn disk_view_backup_and_restore_preserves_flushed_runs_and_journal_entries() {
    let tmp = TempDir::new("dview-backup");
    let src = tmp.path().join("src");
    let bak = tmp.path().join("bak");
    let dst = tmp.path().join("dst");
    let (cp, expected) = build_node_with_disk_view(&src);

    let manifest = backup_dir(&src, &bak, &BackupOptions::default()).unwrap();
    assert!(
        manifest
            .files
            .iter()
            .any(|f| f.path.starts_with("views/p0000/MANIFEST-"))
    );
    assert!(manifest.files.iter().any(|f| f.path.ends_with(".run")));
    assert!(
        manifest
            .files
            .iter()
            .any(|f| f.path.starts_with("views/p0000/journal/") && f.path.ends_with(".jseg"))
    );

    restore_dir(&bak, &dst).unwrap();
    let vr = verify_dir(&dst, &VerifyOptions::default()).unwrap();
    assert!(vr.is_clean(), "{}", vr.render_text());
    assert_eq!(vr.views.len(), 1);
    assert_eq!(vr.views[0].report.checkpoint, Some(cp));
    assert!(vr.views[0].report.bases_checked >= 1);
    assert!(vr.views[0].report.journals_checked >= 1);
    assert!(vr.views[0].report.records_checked >= 2);

    let rdir = StdDir::open(dst.join("views").join("p0000"), StdOptions::default()).unwrap();
    let reopened = DiskViewStore::open_runs(rdir, small_disk_view_config(0, "shelf")).unwrap();
    assert_eq!(reopened.checkpoint(), cp);
    let reader = reopened.reader().unwrap();
    for (k, v) in expected {
        assert_eq!(reader.get(&k).unwrap().as_deref(), Some(v.as_slice()));
    }
}

fn flip_one_byte(path: &Path, offset: u64) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut b = [0u8; 1];
    file.read_exact(&mut b).unwrap();
    b[0] ^= 0xff;
    file.seek(SeekFrom::Start(offset)).unwrap();
    file.write_all(&b).unwrap();
    file.sync_all().unwrap();
}

#[test]
fn verify_dir_checks_disk_view_clean_corrupt_and_marked_without_writing() {
    let tmp = TempDir::new("dview-verify");
    let src = tmp.path().join("src");
    let (cp, _) = build_node_with_disk_view(&src);

    // 1. Clean embedded view.
    let clean = verify_dir(&src, &VerifyOptions::default()).unwrap();
    assert!(clean.is_clean(), "{}", clean.render_text());
    assert_eq!(clean.views.len(), 1);
    assert_eq!(clean.views[0].report.checkpoint, Some(cp));
    assert!(clean.views[0].report.bases_checked >= 1);
    assert!(clean.views[0].report.journals_checked >= 1);
    assert!(!src.join("views/p0000/DAMAGE").exists());

    // 2. Clean explicit `--view` (with no child entries added for `journal`).
    let ext = tmp.path().join("ext-dview");
    copy_tree(&src.join("views/p0000"), &ext);
    let opts = VerifyOptions {
        views: vec![ext.clone()],
        ..VerifyOptions::default()
    };
    let explicit = verify_dir(&src, &opts).unwrap();
    assert!(explicit.is_clean(), "{}", explicit.render_text());
    assert_eq!(explicit.views.len(), 2);

    // 3. Corrupted `.run` file reports finding without writing `DAMAGE`.
    let d_run = tmp.path().join("corrupt-run");
    copy_tree(&src, &d_run);
    let run_file = first_matching(&d_run.join("views/p0000"), ".run");
    flip_one_byte(&run_file, 16);
    let rep = verify_dir(&d_run, &VerifyOptions::default()).unwrap();
    assert!(!rep.is_clean(), "expected corrupt .run finding");
    assert!(!d_run.join("views/p0000/DAMAGE").exists());

    // 4. Corrupted `.jseg` file reports finding without writing `DAMAGE`.
    let d_jseg = tmp.path().join("corrupt-jseg");
    copy_tree(&src, &d_jseg);
    let jseg_file = first_matching(&d_jseg.join("views/p0000/journal"), ".jseg");
    flip_one_byte(&jseg_file, 16);
    let rep = verify_dir(&d_jseg, &VerifyOptions::default()).unwrap();
    assert!(!rep.is_clean(), "expected corrupt .jseg finding");
    assert!(!d_jseg.join("views/p0000/DAMAGE").exists());

    // 5. Corrupted `MANIFEST-*` file reports finding without writing `DAMAGE`.
    let d_man = tmp.path().join("corrupt-man");
    copy_tree(&src, &d_man);
    let man_file = fs::read_dir(d_man.join("views/p0000"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("MANIFEST-"))
        })
        .unwrap();
    flip_one_byte(&man_file, 16);
    let rep = verify_dir(&d_man, &VerifyOptions::default()).unwrap();
    assert!(!rep.is_clean(), "expected corrupt manifest finding");
    assert!(!d_man.join("views/p0000/DAMAGE").exists());

    // 6. `DAMAGE`-marked view reports DAMAGE finding without modifying directory.
    let d_mark = tmp.path().join("marked");
    copy_tree(&src, &d_mark);
    let mark_path = d_mark.join("views/p0000/DAMAGE");
    fs::write(&mark_path, b"marked").unwrap();
    let before = fs::read(&mark_path).unwrap();
    let rep = verify_dir(&d_mark, &VerifyOptions::default()).unwrap();
    assert!(!rep.is_clean());
    assert!(
        rep.findings.iter().any(|f| f.path.ends_with("/DAMAGE")),
        "expected DAMAGE finding, got {:?}",
        rep.findings
    );
    assert_eq!(fs::read(&mark_path).unwrap(), before);
}

#[test]
fn live_runtime_backup_during_group_commits_and_snapshot_install_verifies() {
    use std::collections::VecDeque;
    use std::sync::Mutex;
    use zero_rs_runtime::{GroupConfig, Inbound, PeerLinks, ReplicaConfig, Role};
    use zr_core::RoutingSeed;

    enum Slot {
        Waiting(VecDeque<(u16, bytes::Bytes)>),
        Running(Arc<dyn Inbound>),
        Stopped,
    }
    struct Mesh {
        slots: Mutex<Vec<Slot>>,
        cut: Mutex<Vec<bool>>,
    }
    struct MeshLink {
        me: u16,
        mesh: Arc<Mesh>,
    }
    impl PeerLinks for MeshLink {
        fn start(&self, inbound: Arc<dyn Inbound>) -> std::io::Result<()> {
            let waiting = {
                let mut slots = self.mesh.slots.lock().unwrap();
                let Slot::Waiting(w) = std::mem::replace(
                    &mut slots[usize::from(self.me)],
                    Slot::Running(inbound.clone()),
                ) else {
                    return Err(std::io::Error::other("started twice"));
                };
                w
            };
            for (v, m) in waiting {
                inbound.deliver(v, m);
            }
            Ok(())
        }
        fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
            Ok(())
        }
        fn send(&self, to: u16, version: u16, message: bytes::Bytes) -> bool {
            {
                let cut = self.mesh.cut.lock().unwrap();
                if cut[usize::from(self.me)] || cut[usize::from(to)] {
                    return false;
                }
            }
            let target = {
                let mut slots = self.mesh.slots.lock().unwrap();
                match &mut slots[usize::from(to)] {
                    Slot::Running(i) => i.clone(),
                    Slot::Waiting(w) if w.len() < 4096 => {
                        w.push_back((version, message));
                        return true;
                    }
                    _ => return false,
                }
            };
            target.deliver(version, message);
            true
        }
        fn stop(&self) {
            self.mesh.slots.lock().unwrap()[usize::from(self.me)] = Slot::Stopped;
        }
    }

    let tmp = TempDir::new("live-group-backup-287");
    let mesh = Arc::new(Mesh {
        slots: Mutex::new((0..3).map(|_| Slot::Waiting(VecDeque::new())).collect()),
        cut: Mutex::new(vec![false; 3]),
    });
    let dirs: Vec<PathBuf> = (0..3).map(|i| tmp.path().join(format!("n{i}"))).collect();
    for d in &dirs {
        fs::create_dir_all(d).unwrap();
    }
    let seed = RoutingSeed::from_bytes([0x28; 16]);
    let tune = |c: &mut ReplicaConfig| {
        c.heartbeat = 20_000_000;
        c.election_timeout = 300_000_000;
        c.request_timeout = 50_000_000;
        c.max_batches = 64;
        c.release_step = 2;
    };
    let nodes: Vec<Runtime<Ledger>> = (0..3u16)
        .map(|me| {
            let mut gcfg = GroupConfig::new(287, me, 3, seed)
                .with_segments()
                .with_segment_bytes(256 * 1024);
            gcfg.new_group = true;
            gcfg.tune = tune;
            let links: Arc<dyn PeerLinks> = Arc::new(MeshLink {
                me,
                mesh: mesh.clone(),
            });
            Runtime::builder(Ledger)
                .partitions(1)
                .storage(DirStorage::open(&dirs[usize::from(me)]).unwrap())
                .configure(|c| {
                    c.snapshot_every = 4;
                    c.snapshot_on_shutdown = false;
                    c.scrub_rate = 0;
                })
                .group(gcfg, links)
                .start()
                .unwrap()
        })
        .collect();

    let deadline = Instant::now() + Duration::from_secs(20);
    let primary = loop {
        assert!(Instant::now() < deadline, "no primary elected");
        if let Some(p) = (0..3).find(|&i| {
            nodes[i]
                .members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| a.consensus_role == Role::Primary)
        }) {
            break p;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let lagging = (primary + 2) % 3;
    let helper = (primary + 1) % 3;

    // Seed initial data, isolate `lagging`, and push quorum past multiple
    // snapshots so `lagging` must install a snapshot upon reconnect.
    for i in 0..4u64 {
        assert!(matches!(
            nodes[primary]
                .handle()
                .command(format!("init-{i}"), Command::Pad(2048))
                .wait(),
            Outcome::Accepted { .. }
        ));
    }
    mesh.cut.lock().unwrap()[lagging] = true;
    for i in 0..24u64 {
        assert!(matches!(
            nodes[primary]
                .handle()
                .command(format!("k-{i}"), Command::Pad(4096))
                .wait(),
            Outcome::Accepted { .. }
        ));
    }
    let dl = Instant::now() + Duration::from_secs(10);
    while Instant::now() < dl {
        let adv = nodes[primary]
            .members(0)
            .ok()
            .and_then(|pm| pm.active().cloned())
            .is_some_and(|a| a.held >= 20);
        if adv
            && nodes[helper]
                .members(0)
                .ok()
                .and_then(|pm| pm.active().cloned())
                .is_some_and(|a| a.held >= 20)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }

    // Reconnect `lagging` so it installs a snapshot while the primary keeps
    // committing concurrently with `Runtime::backup`.
    mesh.cut.lock().unwrap()[lagging] = false;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let h_primary = nodes[primary].handle();
    let writer = std::thread::spawn(move || {
        let mut seq = 0u64;
        while !stop_c.load(Ordering::Acquire) {
            let _ = h_primary
                .command(format!("live-{seq}"), Command::Pad(4096))
                .wait();
            seq += 1;
        }
    });
    let bak_primary = tmp.path().join("bak-primary");
    nodes[primary]
        .backup(&dirs[primary], &bak_primary, &BackupOptions::default())
        .expect("live backup on primary during commits must succeed");
    let bak_lagging = tmp.path().join("bak-lagging");
    let catch_dl = Instant::now() + Duration::from_secs(15);
    while Instant::now() < catch_dl {
        if nodes[lagging]
            .members(0)
            .ok()
            .and_then(|pm| pm.active().cloned())
            .is_some_and(|a| a.held >= 24)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    nodes[lagging]
        .backup(&dirs[lagging], &bak_lagging, &BackupOptions::default())
        .expect("live backup on lagging replica after snapshot install must succeed");
    stop.store(true, Ordering::Release);
    writer.join().unwrap();

    let vr_p = verify_dir(&bak_primary, &VerifyOptions::default()).unwrap();
    assert!(vr_p.is_clean(), "{}", vr_p.render_text());
    let vr_l = verify_dir(&bak_lagging, &VerifyOptions::default()).unwrap();
    assert!(vr_l.is_clean(), "{}", vr_l.render_text());

    for rt in nodes {
        rt.shutdown();
    }
}

#[test]
fn live_segment_backup_trims_torn_uncommitted_tail_gap() {
    let tmp = TempDir::new("replica-seg-torn-tail");
    let src = tmp.path().join("src");
    fs::create_dir_all(src.join("p0000/replica/meta")).unwrap();
    fs::create_dir_all(src.join("p0000/replica/batches")).unwrap();
    fs::create_dir_all(src.join("p0000/replica/snap")).unwrap();
    fs::write(src.join("partitions"), b"1\n").unwrap();

    let meta = StdDir::open(src.join("p0000/replica/meta"), StdOptions::default()).unwrap();
    let log = StdDir::open(src.join("p0000/replica/batches"), StdOptions::default()).unwrap();
    let unit = Shape::unit_for(log.write_unit());
    let shape = Shape::new(unit, 16, LogSecret::new(0x1122_3344_5566_7799), 56).unwrap();
    SegmentStore::format(&*log, meta.clone(), 56, 0).unwrap();
    let (mut store, _, _) = SegmentStore::boot(log, meta, shape).unwrap();

    let mut parent = 0u64;
    let mut hash_at_2 = 0u64;
    for first in 1..=4u64 {
        let mut recs = Records::new();
        recs.push(format!("seg-{first}").as_bytes());
        let mut frame = Vec::new();
        parent = encode_batch(&mut frame, Lsn(first), 1, parent, &recs);
        if first == 2 {
            hash_at_2 = parent;
        }
        assert_eq!(
            store.run(zr_cluster::DiskOp::Append {
                first,
                frame: bytes::Bytes::from(frame),
            }),
            zr_cluster::DiskDone::Done
        );
    }
    let sb = SuperblockState {
        cluster_id: 56,
        partition: 0,
        commit_lsn: Lsn(2),
        commit_chain_hash: hash_at_2,
        ..SuperblockState::default()
    };
    assert_eq!(
        store.run(zr_cluster::DiskOp::Superblock(sb)),
        zr_cluster::DiskDone::Done
    );
    drop(store);

    // Simulate non-atomic page copy tearing on an uncommitted batch: locate
    // batch 3's unit in `00000000000000000001.rseg` and zero it out while
    // leaving batch 4 intact after it.
    let seg_path = src.join("p0000/replica/batches/00000000000000000001.rseg");
    let seg_bytes = fs::read(&seg_path).unwrap();
    let layout =
        zr_wal::segments::Layout::new(unit, LogSecret::new(0x1122_3344_5566_7799)).unwrap();
    let scanned =
        zr_wal::segments::scan_segment(layout, 16, 1, seg_bytes.len() as u64, 0, |at, dst| {
            let start = at as usize;
            dst.copy_from_slice(&seg_bytes[start..start + dst.len()]);
            Ok::<(), std::io::Error>(())
        })
        .unwrap();
    let b3 = scanned
        .items
        .iter()
        .find(|it| matches!(it.kind, zr_wal::segments::ItemKind::Frame { header, .. } if header.first == Lsn(3)))
        .expect("batch 3 frame in segment 1");
    let mut f = OpenOptions::new().write(true).open(&seg_path).unwrap();
    f.seek(SeekFrom::Start(u64::from(b3.at) * u64::from(unit)))
        .unwrap();
    f.write_all(&vec![0u8; b3.units as usize * unit as usize])
        .unwrap();
    f.sync_all().unwrap();
    drop(f);

    let vr_src = verify_dir(&src, &VerifyOptions::default()).unwrap();
    assert!(
        vr_src
            .findings
            .iter()
            .any(|f| f.detail.contains("batch starts at 4, expected 3")),
        "{}",
        vr_src.render_text()
    );

    let bak = tmp.path().join("bak-torn");
    backup_dir(
        &src,
        &bak,
        &BackupOptions {
            allow_live: true,
            ..BackupOptions::default()
        },
    )
    .unwrap();
    let vr_bak = verify_dir(&bak, &VerifyOptions::default()).unwrap();
    assert!(vr_bak.is_clean(), "{}", vr_bak.render_text());
    assert!(
        vr_bak.render_text().contains("positions 1..=2"),
        "{}",
        vr_bak.render_text()
    );
}
