//! End-to-end tests for read-only directory verification, stopped and live
//! release-held backup, durable restore (including replicated superblock
//! `recovering` resealing), and cleanup of blank prepared segments above a gap.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

use zero_rs_runtime::dir_tools::{
    BackupManifest, BackupOptions, DropPreparedOptions, PartitionKind, VerifyOptions, backup_dir,
    drop_prepared_above_gap, restore_dir, verify_dir,
};
use zero_rs_runtime::{DirStorage, Outcome, Runtime};
use zr_base::crc32c;
use zr_blob::{BlobConfig, FileBlobStore};
use zr_core::{BlobStore, Lsn, Records, ViewBatch, ViewStore};
use zr_io::{ReadOnlyDir, StdDir, StdOptions};
use zr_store::batches::{BATCH_AT, BatchStore, batch_file};
use zr_store::{FileViewStore, ViewConfig};
use zr_testkit::ledger::{Command, Ledger, Query};
use zr_wal::batch::encode_batch;
use zr_wal::{
    SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, Superblock, SuperblockState, verify_superblock,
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

    let view_dir = StdDir::open(dir.join("views").join("p0000"), StdOptions::default()).unwrap();
    let mut view = FileViewStore::open(view_dir, ViewConfig::default()).unwrap();
    let mut b1 = ViewBatch::new();
    b1.put(b"k1".to_vec(), b"v1".to_vec());
    view.commit(&b1, Lsn(1)).unwrap();
    view.compact().unwrap();
    let mut b2 = ViewBatch::new();
    b2.put(b"k2".to_vec(), b"v2".to_vec());
    view.commit(&b2, Lsn(2)).unwrap();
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
