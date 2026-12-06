//! End-to-end tests of the `zr-ctl` binary's local directory commands:
//! `verify`, `backup`, `restore`, and `drop-prepared-above-gap`.

#![cfg(feature = "dir")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use zr_runtime::{DirStorage, Outcome, Runtime};
use zr_testkit::ledger::{Command, Ledger, Query};

const ZR_CTL: &str = env!("CARGO_BIN_EXE_zr-ctl");
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-ctl-dir-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_ctl(args: &[&str]) -> Output {
    Process::new(ZR_CTL).args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn tree_bytes(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(cur).unwrap() {
            let entry = entry.unwrap();
            let p = entry.path();
            let rel = p.strip_prefix(base).unwrap().to_string_lossy().into_owned();
            if entry.file_type().unwrap().is_dir() {
                walk(base, &p, out);
            } else if entry.file_type().unwrap().is_file() {
                out.insert(rel, fs::read(&p).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn flip(path: &Path, offset: u64, mask: u8) {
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

fn first_with_ext(dir: &Path, ext: &str) -> PathBuf {
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let p = e.ok()?.path();
            let ok = p
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s == ext);
            ok.then_some(p)
        })
        .collect();
    found.sort();
    found.into_iter().next().unwrap()
}

fn seed_dir(dir: &Path) {
    let storage = DirStorage::open(dir).unwrap().segment_size(64 * 1024);
    let rt = Runtime::builder(Ledger)
        .partitions(2)
        .configure(|c| c.snapshot_every = 2)
        .storage(storage)
        .start()
        .unwrap();
    let h = rt.handle();
    for (acct, amt) in [
        ("alice", 100),
        ("bob", 50),
        ("alice", 25),
        ("carol", 70),
        ("bob", 30),
        ("alice", 5),
        ("dave", 10),
        ("eve", 20),
        ("frank", 30),
        ("grace", 40),
    ] {
        assert!(matches!(
            h.command(acct, Command::Deposit(amt)).wait(),
            Outcome::Accepted { .. }
        ));
    }
    for i in 0..20 {
        let k = format!("user-{i}");
        assert!(matches!(
            h.command(k.as_str(), Command::Deposit(1)).wait(),
            Outcome::Accepted { .. }
        ));
    }
    rt.shutdown();
}

#[test]
fn cli_verify_backup_restore_end_to_end() {
    let tmp = TempDir::new("e2e");
    let data = tmp.path.join("data");
    let bak = tmp.path.join("bak");
    let restored = tmp.path.join("restored");
    seed_dir(&data);

    let before = tree_bytes(&data);

    // verify clean directory -> exit 0, zero writes.
    let out = run_ctl(&["verify", data.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert!(text(&out.stdout).contains("ok: directory is clean"));
    assert_eq!(tree_bytes(&data), before);

    // verify --json clean -> exit 0, single line JSON.
    let out_json = run_ctl(&["--json", "verify", data.to_str().unwrap()]);
    assert_eq!(out_json.status.code(), Some(0));
    let j = text(&out_json.stdout);
    assert!(j.contains("\"clean\":true"), "{j}");

    // backup -> exit 0.
    let out_bak = run_ctl(&["backup", data.to_str().unwrap(), bak.to_str().unwrap()]);
    assert_eq!(
        out_bak.status.code(),
        Some(0),
        "stderr: {}",
        text(&out_bak.stderr)
    );
    assert!(text(&out_bak.stdout).contains("ok: backup completed"));

    // restore -> exit 0, and restored dir starts a Runtime with exact state.
    let out_res = run_ctl(&["restore", bak.to_str().unwrap(), restored.to_str().unwrap()]);
    assert_eq!(
        out_res.status.code(),
        Some(0),
        "stderr: {}",
        text(&out_res.stderr)
    );
    assert!(text(&out_res.stdout).contains("ok: restore completed"));

    let rt = Runtime::builder(Ledger)
        .partitions(2)
        .storage(DirStorage::open(&restored).unwrap().segment_size(64 * 1024))
        .start()
        .unwrap();
    for (acct, want) in [("alice", 130), ("bob", 80), ("carol", 70)] {
        match rt.handle().query(acct, Query::Balance).wait() {
            Outcome::Answer { answer, .. } => assert_eq!(answer.0, want),
            other => panic!("{other:?}"),
        }
    }
    rt.shutdown();

    // restore into non-empty target -> exit 1.
    let out_nonempty = run_ctl(&["restore", bak.to_str().unwrap(), restored.to_str().unwrap()]);
    assert_eq!(out_nonempty.status.code(), Some(1));
    assert!(text(&out_nonempty.stderr).contains("not empty"));

    // tamper backup segment -> restore exits 1 and names checksum mismatch.
    let seg = first_with_ext(&bak.join("p0000/log"), "seg");
    flip(&seg, 70, 0x01);
    let out_tamper = run_ctl(&[
        "restore",
        bak.to_str().unwrap(),
        tmp.path.join("bad-restore").to_str().unwrap(),
    ]);
    assert_eq!(out_tamper.status.code(), Some(1));
    assert!(text(&out_tamper.stderr).contains("checksum mismatch"));

    // inject WAL damage -> verify exits 1 and names the damaged file.
    let dseg = first_with_ext(&data.join("p0000/log"), "seg");
    let dseg_name = dseg.file_name().unwrap().to_string_lossy().into_owned();
    flip(&dseg, 64 + 48 + 4, 0xff);
    let out_bad = run_ctl(&["verify", data.to_str().unwrap()]);
    assert_eq!(out_bad.status.code(), Some(1));
    let stdout = text(&out_bad.stdout);
    assert!(stdout.contains("damaged:"), "{stdout}");
    assert!(stdout.contains(&dseg_name), "{stdout}");
    // Also verify snapshot and metadata damage via CLI.
    let data2 = tmp.path.join("data2");
    seed_dir(&data2);
    let snap = first_with_ext(&data2.join("p0000/snap"), "snap");
    let snap_name = snap.file_name().unwrap().to_string_lossy().into_owned();
    flip(&snap, 32, 0x01);
    let out_snap = run_ctl(&["verify", data2.to_str().unwrap()]);
    assert_eq!(out_snap.status.code(), Some(1));
    assert!(text(&out_snap.stdout).contains(&snap_name));

    fs::remove_file(data2.join("partitions")).unwrap();
    let out_meta = run_ctl(&["verify", data2.to_str().unwrap()]);
    assert_eq!(out_meta.status.code(), Some(1));
    assert!(text(&out_meta.stdout).contains("partitions"));

    // Bare relative destination inside source (`.` -> `nested-bak`) is refused,
    // while bare relative sibling (`data` -> `bare-bak`) succeeds and syncs `.`.
    let rel_src = tmp.path.join("rel-src");
    seed_dir(&rel_src);
    let inside = Process::new(ZR_CTL)
        .current_dir(&rel_src)
        .args(["backup", ".", "nested-bak"])
        .output()
        .unwrap();
    assert_eq!(
        inside.status.code(),
        Some(1),
        "stderr: {}",
        text(&inside.stderr)
    );
    let sibling = Process::new(ZR_CTL)
        .current_dir(&tmp.path)
        .args(["backup", "rel-src", "bare-bak"])
        .output()
        .unwrap();
    assert_eq!(
        sibling.status.code(),
        Some(0),
        "stderr: {}",
        text(&sibling.stderr)
    );
    assert!(tmp.path.join("bare-bak/manifest").is_file());
}

#[test]
fn cli_drop_prepared_above_gap_works_on_0_2_0_shape() {
    let fixture =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../zero-rs/tests/fixtures/0.2.0/data");
    if !fixture.exists() {
        return;
    }
    let tmp = TempDir::new("gap-cli");
    let log = tmp.path.join("log");
    fs::create_dir_all(&log).unwrap();
    // Copy valid format-1 segment 3 from fixture (skipping segment 4) and add blank segment 5.
    let seg3_src = fixture.join("p0000/log/0000000003.seg");
    let seg_len = fs::metadata(&seg3_src).unwrap().len() as usize;
    fs::copy(&seg3_src, log.join("0000000003.seg")).unwrap();
    fs::write(log.join("0000000005.seg"), vec![0u8; seg_len]).unwrap();

    let out = run_ctl(&["drop-prepared-above-gap", log.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    assert!(text(&out.stdout).contains("0000000005.seg"));
    assert!(!log.join("0000000005.seg").exists());

    // Running a second time on clean log refuses with exit 1.
    let out2 = run_ctl(&["drop-prepared-above-gap", log.to_str().unwrap()]);
    assert_eq!(out2.status.code(), Some(1));
}

#[test]
fn cli_rejects_bad_directory_command_lines_with_exit_2() {
    for args in [
        &["verify"][..],
        &["verify", "a", "b"][..],
        &["backup", "only-one"][..],
        &["restore", "only-one"][..],
        &["drop-prepared-above-gap"][..],
        &["--addr", "127.0.0.1:9000", "verify", "/tmp"][..],
        &["--live", "verify", "/tmp"][..],
        &["--partition", "0", "verify", "/tmp"][..],
        &["--blobs", "/tmp", "health"][..],
        &["--partition", "abc", "drop-prepared-above-gap", "/tmp"][..],
    ] {
        let out = run_ctl(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {out:?}");
        assert!(text(&out.stderr).contains("usage: zr-ctl"), "{args:?}");
    }
}
