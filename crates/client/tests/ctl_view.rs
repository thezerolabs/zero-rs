//! End-to-end tests of `zr-ctl view` commands:
//! `status`, `check` (including `--clear-mark`), `backup`, `restore`
//! (paths `(a)`, `(b)`, `(c)` with `--peer`), `put-run` (path `(b')`), and
//! `rebuild` (path `(d)`), covering every repair path and refusal, peer-ahead
//! ordering guidance, and mutual `reads_only_through_step` declarations.

#![cfg(feature = "dir")]
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bytes::Bytes;
use zr_core::{
    IdemKey, Lsn, Projection, RefusalCode, RoutingSeed, Timestamp, ViewBatch, ViewStore,
};
use zr_runtime::view_tools::{
    Dir, DiskViewConfig, DiskViewHandle, DiskViewStore, LogSource, PEER_AHEAD_GUIDANCE, StdDir,
    StdOptions, ViewStatusOptions, view_status,
};
use zr_runtime::{
    Call, DirStorage, GroupConfig, Inbound, Outcome, PeerLinks, ReplicaConfig, Runtime,
    RuntimeConfig,
};
use zr_testkit::ledger::{Balance, Command, Fact, Ledger};

const ZR_CTL: &str = env!("CARGO_BIN_EXE_zr-ctl");
const PATIENCE: Duration = Duration::from_secs(25);
const SETTLE: Duration = Duration::from_secs(60);
const MS: u64 = 1_000_000;
const CLUSTER_ID: u64 = 17;
const GROUP_SEED: RoutingSeed = RoutingSeed::from_bytes([23; 16]);
const ONE_HOUR_NS: u64 = 3_600_000_000_000;
const ACCOUNTS: &[&str] = &["alice", "bob", "carol", "dave", "erin", "frank"];

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-ctl-view-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn sub(&self, name: &str) -> PathBuf {
        let p = self.path.join(name);
        fs::create_dir_all(&p).expect("create subdir");
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn run_ctl(args: &[&str]) -> Output {
    Process::new(ZR_CTL)
        .args(args)
        .output()
        .expect("spawn zr-ctl")
}

fn s(path: &Path) -> &str {
    path.to_str().expect("utf-8 temp path")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn wait_for(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !ready() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn dir_write_unit(path: &Path) -> usize {
    StdDir::open(path, StdOptions::default())
        .expect("open std dir")
        .write_unit()
}

fn small_cfg(
    unit: usize,
    cluster: u64,
    projection: &str,
    app_version: &str,
    reads_only_through_step: bool,
    secret: u64,
    filter_key: [u8; 16],
) -> DiskViewConfig {
    let u = unit as u64;
    DiskViewConfig {
        partition: 0,
        projection: projection.to_string(),
        app_version: app_version.to_string(),
        cluster,
        reads_only_through_step,
        journal_secret: secret,
        max_batch_bytes: (12 * unit).min(64 << 10),
        journal_segment_bytes: 19 * u,
        scan_page_bytes: 256,
        table_bytes: 1 << 10,
        block_bytes: unit,
        run_bytes: 4 * u,
        filter_bits: 10,
        filter_key,
        level0_runs: 2,
        level_ratio: 2,
        l0_stop: 8,
        step_bytes: unit,
        cache_bytes: 64 << 10,
        open_files: 8,
        ..DiskViewConfig::default()
    }
}

fn hex_16(bytes: &[u8; 16]) -> String {
    let mut out = String::with_capacity(32);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn flip_byte(path: &Path, offset: u64) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open file to flip byte");
    f.seek(SeekFrom::Start(offset)).expect("seek");
    let mut b = [0u8; 1];
    f.read_exact(&mut b).expect("read byte");
    b[0] ^= 0x01;
    f.seek(SeekFrom::Start(offset)).expect("seek back");
    f.write_all(&b).expect("write flipped byte");
    f.sync_all().expect("sync flipped file");
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(cur)
            .expect("read_dir")
            .map(|e| e.expect("entry"))
            .collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let p = entry.path();
            let rel = p
                .strip_prefix(base)
                .expect("strip_prefix")
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&p).expect("meta");
            if meta.file_type().is_dir() {
                out.insert(format!("{rel}/"), Vec::new());
                walk(base, &p, out);
            } else {
                out.insert(rel, fs::read(&p).expect("read file"));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn list_runs(dir: &Path) -> Vec<String> {
    let mut runs: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(|e| {
            let name = e.ok()?.file_name().into_string().ok()?;
            let stem = name.strip_suffix(".run")?;
            (stem.len() == 20 && stem.bytes().all(|b| b.is_ascii_digit())).then_some(name)
        })
        .collect();
    runs.sort();
    runs
}

fn parse_run_num(name: &str) -> u64 {
    name.strip_suffix(".run")
        .expect(".run")
        .parse::<u64>()
        .expect("u64 run")
}

fn parse_backup_gen_from_stdout(stdout: &str) -> u64 {
    for tok in stdout.split_whitespace() {
        if let Some(rest) = tok.strip_prefix("gen=") {
            return rest.parse::<u64>().expect("parse gen=");
        }
    }
    panic!("missing gen=<N> in stdout: {stdout}");
}

fn parse_chain_hash_from_stdout(stdout: &str) -> String {
    for tok in stdout.split_whitespace() {
        if let Some(rest) = tok.strip_prefix("chain_hash=") {
            return rest.trim_end_matches(')').to_string();
        }
    }
    panic!("missing chain_hash=<HEX> in stdout: {stdout}");
}

fn copy_dir_flat(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create dst");
    for entry in fs::read_dir(src).expect("read src") {
        let entry = entry.expect("entry");
        if entry.file_type().expect("ft").is_file() {
            fs::copy(entry.path(), dst.join(entry.file_name())).expect("copy file");
        }
    }
}

fn assert_json_object_line(stdout: &str) {
    assert!(
        stdout.ends_with('\n'),
        "expected trailing newline: {stdout}"
    );
    let line = stdout.trim_end_matches('\n');
    assert!(!line.contains('\n'), "expected single-line JSON: {stdout}");
    assert!(
        line.starts_with('{') && line.ends_with('}'),
        "expected JSON object: {line}"
    );
}

struct NamedAccounts {
    name: &'static str,
}

impl Projection<Ledger> for NamedAccounts {
    fn name(&self) -> &str {
        self.name
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        let account = String::from_utf8_lossy(key);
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
    }
}

struct AliceOnly;

impl Projection<Ledger> for AliceOnly {
    fn name(&self) -> &str {
        "alice_only"
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        if key == b"alice"
            && let Fact::Deposited(n) = fact
        {
            out.put("alice", format!("{lsn} +{n}"));
        }
    }
}

fn accept_deposit(rt: &Runtime<Ledger>, key: &str, amount: u64) -> Lsn {
    let outcome = rt
        .handle()
        .command(key, Command::Deposit(amount))
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("deposit timed out"));
    match outcome {
        Outcome::Accepted { position, .. } => position.lsn,
        other => panic!("expected accepted deposit, got {other:?}"),
    }
}

fn accept_remind(rt: &Runtime<Ledger>, key: &str, id: u64, note: Vec<u8>) -> Lsn {
    let outcome = rt
        .handle()
        .command(
            key,
            Command::Remind {
                id,
                after: ONE_HOUR_NS,
                note,
            },
        )
        .wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("remind timed out"));
    match outcome {
        Outcome::Accepted { position, .. } => position.lsn,
        other => panic!("expected accepted remind, got {other:?}"),
    }
}

fn start_single_node(
    data_dir: &Path,
    view_dir: &Path,
    cfg: &DiskViewConfig,
    seg_bytes: u64,
    snapshot_every: u64,
    name: &'static str,
) -> Runtime<Ledger> {
    let ddir = StdDir::open(data_dir, StdOptions::default()).expect("open data dir");
    let vdir = StdDir::open(view_dir, StdOptions::default()).expect("open view dir");
    let vc = cfg.clone();
    Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.snapshot_every = snapshot_every;
            c.follower_idle = Duration::from_millis(1);
            c.scrub_rate = 0;
            c.view_pin_bytes = 0;
        })
        .storage(DirStorage::new(ddir).segment_size(seg_bytes))
        .view(move |_| {
            let store = DiskViewStore::open_runs(vdir.clone(), vc.clone())?;
            Ok((Box::new(NamedAccounts { name }), Box::new(store)))
        })
        .start()
        .expect("start single-node runtime")
}

// ---------------------------------------------------------------------------
// Test 15: all local repair paths (a), (b), (b'), (d) and their refusals
// ---------------------------------------------------------------------------

#[test]
fn ctl_view_test15_all_local_paths_a_b_bprime_d_and_refusals() {
    let tmp = TempDir::new("test15");
    let data = tmp.sub("data");
    let view = tmp.sub("view");
    let unit = dir_write_unit(&view);
    let filter_key = *b"ctl-view-t15-key";
    let secret = 0x5544_3322_1100_aabb;
    let cfg = small_cfg(unit, 0, "accounts", "1", true, secret, filter_key);
    let seg_bytes = (4 * unit) as u64;

    // 1. Write enough records to flush at least one sorted run, keeping snapshot_every = 0
    // so segment 1 stays retained through paths (a), (b), (b'), and rebuild (d).
    let rt = start_single_node(&data, &view, &cfg, seg_bytes, 0, "accounts");
    let mut last = Lsn::ZERO;
    for id in 1..=32u64 {
        let acct = ACCOUNTS[(id as usize) % ACCOUNTS.len()];
        last = accept_remind(&rt, acct, id, vec![b'a'; 80]);
    }
    let vh = rt.handle().view("accounts").unwrap();
    wait_for("phase 1 caught up", || vh.checkpoint(0).unwrap() == last);
    drop(vh);
    rt.shutdown();
    let runs_at_bk1 = list_runs(&view);
    assert!(!runs_at_bk1.is_empty(), "expected finalized sorted run");

    // Take offline backup 1 with off-device copy via --to.
    let copy1 = tmp.path.join("copy1");
    let out = run_ctl(&[
        "view",
        "backup",
        s(&view),
        "--data",
        s(&data),
        "--to",
        s(&copy1),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let bk1_out = text(&out.stdout);
    let gen1 = parse_backup_gen_from_stdout(&bk1_out);
    let _hash1 = parse_chain_hash_from_stdout(&bk1_out);
    assert!(bk1_out.contains("copied_to:"), "{bk1_out}");
    assert!(copy1.join("BACKUP").is_file());

    // Write more records to produce a NEW run not named by backup 1.
    let rt = start_single_node(&data, &view, &cfg, seg_bytes, 0, "accounts");
    for id in 33..=72u64 {
        let acct = ACCOUNTS[(id as usize) % ACCOUNTS.len()];
        last = accept_remind(&rt, acct, id, vec![b'b'; 80]);
    }
    let vh = rt.handle().view("accounts").unwrap();
    wait_for("phase 2 caught up", || vh.checkpoint(0).unwrap() == last);
    drop(vh);
    rt.shutdown();
    let runs_after = list_runs(&view);
    let new_only = runs_after
        .iter()
        .find(|r| !runs_at_bk1.contains(r))
        .cloned()
        .expect("expected new sorted run outside backup 1");

    // Path (a) succeeds when damage is strictly in a run NOT named by backup 1.
    flip_byte(&view.join(&new_only), unit as u64);
    let chk = run_ctl(&["view", "check", s(&view)]);
    assert_eq!(chk.status.code(), Some(1), "stdout: {}", text(&chk.stdout));
    assert!(text(&chk.stdout).contains(&new_only));
    assert!(view.join("DAMAGE").is_file());

    let gen1_s = gen1.to_string();
    let st = run_ctl(&["view", "status", s(&view), "--data", s(&data)]);
    assert_eq!(st.status.code(), Some(1));
    let st_txt = text(&st.stdout);
    assert!(
        st_txt.contains("(a) own hard-linked backup — open"),
        "{st_txt}"
    );
    assert!(
        st_txt.contains("(d) rebuild from start of log — open"),
        "{st_txt}"
    );

    let res_a = run_ctl(&[
        "view",
        "restore",
        s(&view),
        "--backup",
        &gen1_s,
        "--data",
        s(&data),
    ]);
    assert_eq!(
        res_a.status.code(),
        Some(0),
        "stderr: {}",
        text(&res_a.stderr)
    );
    assert!(!view.join("DAMAGE").exists());

    // Restart and confirm the view catches back up to `last`.
    let rt = start_single_node(&data, &view, &cfg, seg_bytes, 0, "accounts");
    assert!(rt.health().is_ok());
    let vh = rt.handle().view("accounts").unwrap();
    wait_for("replayed after (a)", || vh.checkpoint(0).unwrap() == last);
    assert!(vh.get(0, b"reminder/000072").unwrap().is_some());
    drop(vh);
    rt.shutdown();

    // 2. Take backup 2 + off-device copy2, then rot a shared hard-linked run.
    let copy2 = tmp.path.join("copy2");
    let out = run_ctl(&[
        "view",
        "backup",
        s(&view),
        "--data",
        s(&data),
        "--to",
        s(&copy2),
    ]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let gen2 = parse_backup_gen_from_stdout(&text(&out.stdout));
    let gen2_s = gen2.to_string();
    let shared_run = list_runs(&copy2).into_iter().next().expect("shared run");
    let shared_num = parse_run_num(&shared_run);
    let shared_num_s = shared_num.to_string();
    flip_byte(&view.join(&shared_run), unit as u64);

    // Path (a) MUST refuse because backup 2 shares the rotted inode.
    let st_bad_a = run_ctl(&[
        "view",
        "status",
        s(&view),
        "--data",
        s(&data),
        "--from",
        s(&copy2),
        "--run",
        &shared_num_s,
    ]);
    let st_bad_txt = text(&st_bad_a.stdout);
    assert!(
        st_bad_txt.contains("(a) own hard-linked backup — refused: backup fails its check"),
        "{st_bad_txt}"
    );
    assert!(
        st_bad_txt.contains("(b) off-device backup copy — open"),
        "{st_bad_txt}"
    );
    assert!(
        st_bad_txt.contains("(b') single run replacement (put-run) — open"),
        "{st_bad_txt}"
    );

    let ref_a = run_ctl(&[
        "view",
        "restore",
        s(&view),
        "--backup",
        &gen2_s,
        "--data",
        s(&data),
    ]);
    assert_eq!(ref_a.status.code(), Some(1));
    assert!(
        text(&ref_a.stderr).contains("backup check failed"),
        "stderr: {}",
        text(&ref_a.stderr)
    );

    // 3. Path (b') `put-run` refusals and success (NO --data / --log needed!).
    let bad_run_ref = run_ctl(&["view", "put-run", s(&view), "--from", s(&copy2), "999999"]);
    assert_eq!(bad_run_ref.status.code(), Some(1));

    let bad_copy = tmp.path.join("copy2_bad");
    copy_dir_flat(&copy2, &bad_copy);
    flip_byte(&bad_copy.join(&shared_run), unit as u64);
    let corrupt_put = run_ctl(&[
        "view",
        "put-run",
        s(&view),
        "--from",
        s(&bad_copy),
        &shared_num_s,
    ]);
    assert_eq!(corrupt_put.status.code(), Some(1));

    let same_dir_put = run_ctl(&[
        "view",
        "put-run",
        s(&view),
        "--from",
        s(&view),
        &shared_num_s,
    ]);
    assert_eq!(same_dir_put.status.code(), Some(1));

    // Success using numeric run id, then again using `<20-digits>.run` filename.
    let ok_put = run_ctl(&[
        "view",
        "put-run",
        s(&view),
        "--from",
        s(&copy2),
        &shared_num_s,
    ]);
    assert_eq!(
        ok_put.status.code(),
        Some(0),
        "stderr: {}",
        text(&ok_put.stderr)
    );
    assert!(!view.join("DAMAGE").exists());

    flip_byte(&view.join(&shared_run), unit as u64);
    let ok_put_name = run_ctl(&[
        "view",
        "put-run",
        s(&view),
        "--from",
        s(&copy2),
        &shared_run,
        "--json",
    ]);
    assert_eq!(
        ok_put_name.status.code(),
        Some(0),
        "stderr: {}",
        text(&ok_put_name.stderr)
    );
    let put_json = text(&ok_put_name.stdout);
    assert_json_object_line(&put_json);
    assert!(
        put_json.contains("\"command\":\"view put-run\""),
        "{put_json}"
    );

    // 4. Path (b) off-device copy refusals + success (including rotted local manifest).
    flip_byte(&view.join(&shared_run), unit as u64);
    let _ = run_ctl(&["view", "check", s(&view)]);
    assert!(view.join("DAMAGE").is_file());

    for bad_args in [
        ["--replica", "9"],
        ["--projection", "wrong_name"],
        ["--cluster", "99"],
        ["--app-version", "2"],
        ["--filter-key", "00000000000000000000000000000000"],
        ["--journal-secret", "0xdeadbeef"],
    ] {
        let mut args = vec![
            "view",
            "restore",
            s(&view),
            "--from",
            s(&copy2),
            "--data",
            s(&data),
        ];
        args.extend(bad_args.iter().copied());
        let r = run_ctl(&args);
        assert_eq!(
            r.status.code(),
            Some(1),
            "expected refusal for {bad_args:?}, stdout: {}",
            text(&r.stdout)
        );
    }

    let ok_b = run_ctl(&[
        "view",
        "restore",
        s(&view),
        "--from",
        s(&copy2),
        "--data",
        s(&data),
    ]);
    assert_eq!(
        ok_b.status.code(),
        Some(0),
        "stderr: {}",
        text(&ok_b.stderr)
    );
    assert!(!view.join("DAMAGE").exists());

    // Corrupt local manifest: path (b) without --projection refuses; with explicit identity passes.
    let mf_name = fs::read_dir(&view)
        .unwrap()
        .filter_map(|e| {
            let n = e.ok()?.file_name().into_string().ok()?;
            n.starts_with("MANIFEST-").then_some(n)
        })
        .max()
        .expect("manifest");
    flip_byte(&view.join(&mf_name), 12);
    let ref_no_proj = run_ctl(&[
        "view",
        "restore",
        s(&view),
        "--from",
        s(&copy2),
        "--data",
        s(&data),
        "--partition",
        "0",
    ]);
    assert_eq!(ref_no_proj.status.code(), Some(1));
    assert!(
        text(&ref_no_proj.stderr).contains("--projection"),
        "{}",
        text(&ref_no_proj.stderr)
    );
    let fk_hex = hex_16(&filter_key);
    let sec_hex = format!("0x{secret:016x}");
    let ok_b_explicit = run_ctl(&[
        "view",
        "restore",
        s(&view),
        "--from",
        s(&copy2),
        "--data",
        s(&data),
        "--partition",
        "0",
        "--projection",
        "accounts",
        "--app-version",
        "1",
        "--filter-key",
        &fk_hex,
        "--journal-secret",
        &sec_hex,
    ]);
    assert_eq!(
        ok_b_explicit.status.code(),
        Some(0),
        "stderr: {}",
        text(&ok_b_explicit.stderr)
    );

    // 5. Path (d) `rebuild`: refuses unknown file, succeeds when log starts at 1,
    // and refuses leaving directory byte-identical once log releases its start.
    fs::write(view.join("notes.txt"), b"keep me").unwrap();
    let st_unknown = run_ctl(&["view", "status", s(&view), "--data", s(&data)]);
    assert!(
        text(&st_unknown.stdout).contains("(d)")
            && text(&st_unknown.stdout).contains("unrecognized file"),
        "status path (d) should match rebuild refusal:\n{}",
        text(&st_unknown.stdout)
    );
    let ref_unknown = run_ctl(&["view", "rebuild", s(&view), "--data", s(&data)]);
    assert_eq!(ref_unknown.status.code(), Some(1));
    assert!(
        text(&ref_unknown.stderr).contains("unrecognized file"),
        "{}",
        text(&ref_unknown.stderr)
    );
    fs::remove_file(view.join("notes.txt")).unwrap();

    // Mark view damaged and verify rebuild empties it completely.
    let run_to_rot = list_runs(&view).into_iter().next().unwrap();
    flip_byte(&view.join(&run_to_rot), unit as u64);
    assert_eq!(run_ctl(&["view", "check", s(&view)]).status.code(), Some(1));
    fs::write(view.join("DAMAGE.tmp"), b"stale").unwrap();

    let ok_d = run_ctl(&["view", "rebuild", s(&view), "--data", s(&data), "--json"]);
    assert_eq!(
        ok_d.status.code(),
        Some(0),
        "stderr: {}",
        text(&ok_d.stderr)
    );
    let d_json = text(&ok_d.stdout);
    assert_json_object_line(&d_json);
    assert!(d_json.contains("\"cleared_damage_mark\":true"), "{d_json}");
    let leftover: Vec<_> = fs::read_dir(&view)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n != "lock")
        .collect();
    assert!(
        leftover.is_empty(),
        "view dir must be empty except lock: {leftover:?}"
    );

    // Start with snapshots enabled so the rebuilt view replays from LSN 1 AND
    // subsequent writes release segment 1 (`0000000001.seg`).
    let rt = start_single_node(&data, &view, &cfg, seg_bytes, 4, "accounts");
    let vh = rt.handle().view("accounts").unwrap();
    wait_for("rebuilt view catches up from Lsn(1)", || {
        vh.checkpoint(0).unwrap() == last
    });
    assert!(vh.get(0, b"reminder/000001").unwrap().is_some());
    assert!(vh.get(0, b"reminder/000072").unwrap().is_some());
    for id in 73..=110u64 {
        let acct = ACCOUNTS[(id as usize) % ACCOUNTS.len()];
        last = accept_remind(&rt, acct, id, vec![b'c'; 80]);
    }
    wait_for("segment 1 released", || {
        vh.checkpoint(0).unwrap() == last && !data.join("p0000/log/0000000001.seg").exists()
    });
    drop(vh);
    rt.shutdown();

    let before_rel_rebuild = snapshot_tree(&view);
    let ref_d = run_ctl(&["view", "rebuild", s(&view), "--data", s(&data)]);
    assert_eq!(ref_d.status.code(), Some(1));
    assert!(
        text(&ref_d.stderr).contains("released its start"),
        "{}",
        text(&ref_d.stderr)
    );
    assert_eq!(snapshot_tree(&view), before_rel_rebuild);

    let st_rel = run_ctl(&[
        "view",
        "status",
        s(&view),
        "--data",
        s(&data),
        "--from",
        s(&copy1),
    ]);
    let st_rel_txt = text(&st_rel.stdout);
    assert!(
        st_rel_txt
            .contains("(d) rebuild from start of log — refused: the log has released its start"),
        "{st_rel_txt}"
    );
    assert!(
        st_rel_txt.contains("(b) off-device backup copy — refused:")
            && st_rel_txt.contains("no longer reaches"),
        "{st_rel_txt}"
    );

    // Path (b) from old copy1 whose P + 1 was released is also refused.
    let ref_b_rel = run_ctl(&[
        "view",
        "restore",
        s(&view),
        "--from",
        s(&copy1),
        "--data",
        s(&data),
    ]);
    assert_eq!(ref_b_rel.status.code(), Some(1));
    assert_eq!(snapshot_tree(&view), before_rel_rebuild);
}

// ---------------------------------------------------------------------------
// Test 17 (tool half): `zr-ctl view status` is strictly read-only and lists
// every refusal reason accurately
// ---------------------------------------------------------------------------

#[test]
fn ctl_view_test17_status_read_only_and_all_refusal_reasons() {
    let tmp = TempDir::new("test17");
    let data = tmp.sub("data");
    let view = tmp.sub("view");
    let unit = dir_write_unit(&view);
    let cfg = small_cfg(unit, 0, "accounts", "1", false, 0x77, *b"ctl-view-t17-key");

    let rt = start_single_node(&data, &view, &cfg, (4 * unit) as u64, 0, "accounts");
    let mut last = Lsn::ZERO;
    for id in 1..=30u64 {
        last = accept_remind(
            &rt,
            ACCOUNTS[(id as usize) % ACCOUNTS.len()],
            id,
            vec![b's'; 80],
        );
    }
    let vh = rt.handle().view("accounts").unwrap();
    wait_for("caught up", || vh.checkpoint(0).unwrap() == last);
    drop(vh);
    rt.shutdown();

    // Healthy status with no backup yet -> exit 0, `(a)` says `no backup`, `(c)` names missing declaration.
    let st_ok = run_ctl(&["view", "status", s(&view), "--data", s(&data)]);
    assert_eq!(
        st_ok.status.code(),
        Some(0),
        "stderr: {}",
        text(&st_ok.stderr)
    );
    let ok_txt = text(&st_ok.stdout);
    assert!(ok_txt.contains("damage_mark: none"), "{ok_txt}");
    assert!(ok_txt.contains("marks_cleared: 0"), "{ok_txt}");
    assert!(
        ok_txt.contains("(a) own hard-linked backup — refused: no backup"),
        "{ok_txt}"
    );
    assert!(
        ok_txt.contains("the view does not declare reads_only_through_step"),
        "{ok_txt}"
    );

    // Take an explicitly unanchored backup via --no-log + copy it off-device.
    let unanchored = tmp.path.join("unanchored");
    let bk = run_ctl(&[
        "view",
        "backup",
        s(&view),
        "--no-log",
        "--to",
        s(&unanchored),
    ]);
    assert_eq!(bk.status.code(), Some(0), "stderr: {}", text(&bk.stderr));
    assert!(
        text(&bk.stdout).contains("anchor: none"),
        "{}",
        text(&bk.stdout)
    );

    // Flip a byte in an UNMARKED run and verify `status` does NOT write DAMAGE or lock.
    let run_name = list_runs(&view).into_iter().next().unwrap();
    flip_byte(&view.join(&run_name), unit as u64);
    let view_before = snapshot_tree(&view);
    let st_ro = run_ctl(&[
        "--json",
        "view",
        "status",
        s(&view),
        "--log",
        s(&data.join("p0000/log")),
        "--from",
        s(&unanchored),
    ]);
    assert_eq!(
        st_ro.status.code(),
        Some(0),
        "unmarked view stays exit 0 without writing DAMAGE"
    );
    let ro_json = text(&st_ro.stdout);
    assert_json_object_line(&ro_json);
    assert!(ro_json.contains("no chain hash"), "{ro_json}");
    assert!(ro_json.contains("reads_only_through_step"), "{ro_json}");
    assert!(ro_json.contains("backup fails its check"), "{ro_json}");
    assert_eq!(
        snapshot_tree(&view),
        view_before,
        "status must be strictly read-only"
    );
    assert!(!view.join("DAMAGE").exists());

    // Now run `check` to write DAMAGE; `status` must exit 1 and print the exact mark text.
    assert_eq!(run_ctl(&["view", "check", s(&view)]).status.code(), Some(1));
    let st_marked = run_ctl(&[
        "view",
        "status",
        s(&view),
        "--data",
        s(&data),
        "--from",
        s(&unanchored),
    ]);
    assert_eq!(st_marked.status.code(), Some(1));
    let marked_txt = text(&st_marked.stdout);
    let expected_mark =
        DiskViewStore::damage_at(&*StdDir::open(&view, StdOptions::default()).unwrap(), &cfg)
            .unwrap()
            .expect("DAMAGE mark present");
    assert!(
        marked_txt.contains(&format!("damage_mark: {expected_mark}"))
            && marked_txt.contains(&run_name),
        "expected exact damage mark {expected_mark:?} in:\n{marked_txt}"
    );
    assert!(marked_txt.contains("UTC"), "{marked_txt}");
    assert!(marked_txt.contains("no chain hash"), "{marked_txt}");
    assert!(marked_txt.contains("clear_mark: available"), "{marked_txt}");
}

// ---------------------------------------------------------------------------
// Ruling S3: offline full check (`zr-ctl view check --clear-mark`)
// ---------------------------------------------------------------------------

#[test]
fn ctl_view_s3_offline_full_check_clears_transient_mark_and_keeps_bad_block_mark() {
    let tmp = TempDir::new("s3");
    let data = tmp.sub("data");
    let view = tmp.sub("view");
    let unit = dir_write_unit(&view);
    let cfg = small_cfg(unit, 0, "accounts", "1", true, 0x99, *b"ctl-view-s3-key!");

    let rt = start_single_node(&data, &view, &cfg, (4 * unit) as u64, 0, "accounts");
    let mut last = Lsn::ZERO;
    for id in 1..=32u64 {
        last = accept_remind(
            &rt,
            ACCOUNTS[(id as usize) % ACCOUNTS.len()],
            id,
            vec![b'm'; 80],
        );
    }
    let vh = rt.handle().view("accounts").unwrap();
    wait_for("caught up", || vh.checkpoint(0).unwrap() == last);
    drop(vh);
    rt.shutdown();

    // Save an anchored backup so we can also test cross-checking against a divergent WAL.
    let bk = run_ctl(&["view", "backup", s(&view), "--data", s(&data)]);
    assert_eq!(bk.status.code(), Some(0), "stderr: {}", text(&bk.stderr));
    let good_hash = parse_chain_hash_from_stdout(&text(&bk.stdout));
    let good_hash_u64 = u64::from_str_radix(&good_hash, 16).unwrap();
    let bad_hash = format!("{:016x}", good_hash_u64 ^ 0x1);

    // Produce a genuine DAMAGE mark, then restore the run's original intact bytes
    // (simulating a view marked by a transient read error whose bytes on disk are whole).
    let run_name = list_runs(&view).into_iter().next().unwrap();
    let run_path = view.join(&run_name);
    let intact_bytes = fs::read(&run_path).unwrap();
    flip_byte(&run_path, unit as u64);
    let mk = run_ctl(&["view", "check", s(&view)]);
    assert_eq!(mk.status.code(), Some(1));
    assert!(view.join("DAMAGE").is_file());
    fs::write(&run_path, &intact_bytes).unwrap();
    fs::write(view.join("DAMAGE.tmp"), b"leftover").unwrap();

    // Plain `check` (without --clear-mark) reports clean but MUST keep DAMAGE.
    let plain = run_ctl(&["view", "check", s(&view)]);
    assert_eq!(plain.status.code(), Some(0));
    assert!(
        text(&plain.stdout).contains("damage_mark: kept"),
        "{}",
        text(&plain.stdout)
    );
    assert!(view.join("DAMAGE").is_file());

    // Wrong --expect-chain-hash refuses and keeps DAMAGE.
    let wrong_hash = run_ctl(&[
        "view",
        "check",
        s(&view),
        "--clear-mark",
        "--data",
        s(&data),
        "--expect-chain-hash",
        &bad_hash,
    ]);
    assert_eq!(wrong_hash.status.code(), Some(1));
    assert!(view.join("DAMAGE").is_file());

    // Divergent WAL (different writes, same LSN range) refused by local backup anchor cross-check.
    let other_data = tmp.sub("other_data");
    let other_view = tmp.sub("other_view");
    let other_rt = start_single_node(
        &other_data,
        &other_view,
        &cfg,
        (4 * unit) as u64,
        0,
        "accounts",
    );
    for id in 1..=32u64 {
        let _ = accept_deposit(&other_rt, "alice", id + 500);
    }
    other_rt.shutdown();
    let div = run_ctl(&[
        "view",
        "check",
        s(&view),
        "--clear-mark",
        "--data",
        s(&other_data),
    ]);
    assert_eq!(div.status.code(), Some(1));
    assert!(
        text(&div.stderr).contains("differs from the partition log"),
        "{}",
        text(&div.stderr)
    );
    assert!(view.join("DAMAGE").is_file());

    // Empty log (commit 0 < view checkpoint) refuses and keeps DAMAGE.
    let empty_log = tmp.sub("empty_log");
    let ahead = run_ctl(&[
        "view",
        "check",
        s(&view),
        "--clear-mark",
        "--log",
        s(&empty_log),
    ]);
    assert_eq!(ahead.status.code(), Some(1));
    assert!(
        text(&ahead.stderr).contains("ahead"),
        "{}",
        text(&ahead.stderr)
    );
    assert!(view.join("DAMAGE").is_file());

    // Matching log clears both DAMAGE and DAMAGE.tmp, prints counts read, increments marks_cleared.
    let cleared = run_ctl(&[
        "view",
        "check",
        s(&view),
        "--clear-mark",
        "--data",
        s(&data),
        "--expect-chain-hash",
        &good_hash,
    ]);
    assert_eq!(
        cleared.status.code(),
        Some(0),
        "stderr: {}",
        text(&cleared.stderr)
    );
    let cl_txt = text(&cleared.stdout);
    assert!(cl_txt.contains("damage_mark: cleared"), "{cl_txt}");
    assert!(cl_txt.contains("marks_cleared: 1"), "{cl_txt}");
    assert!(
        cl_txt.contains("blocks:") && cl_txt.contains("B total"),
        "{cl_txt}"
    );
    assert!(cl_txt.contains(&good_hash), "{cl_txt}");
    assert!(!view.join("DAMAGE").exists());
    assert!(!view.join("DAMAGE.tmp").exists());

    // Re-running --clear-mark on an unmarked view refuses without incrementing marks_cleared.
    let again = run_ctl(&[
        "view",
        "check",
        s(&view),
        "--clear-mark",
        "--data",
        s(&data),
    ]);
    assert_eq!(again.status.code(), Some(1));
    assert!(
        text(&again.stderr).contains("no damage mark to clear"),
        "{}",
        text(&again.stderr)
    );

    // Runtime reports the cleared mark count in Health::view_marks_cleared.
    let rt2 = start_single_node(&data, &view, &cfg, (4 * unit) as u64, 0, "accounts");
    let h = rt2.health();
    assert!(h.is_ok(), "{h:?}");
    assert_eq!(h.view_marks_cleared, vec![(0, "accounts".to_string(), 1)]);
    rt2.shutdown();

    // Real bad block: `--clear-mark` MUST keep DAMAGE, exit 1, name the first finding,
    // and NOT increment marks_cleared.
    flip_byte(&run_path, unit as u64);
    let bad = run_ctl(&[
        "view",
        "check",
        s(&view),
        "--clear-mark",
        "--data",
        s(&data),
    ]);
    assert_eq!(bad.status.code(), Some(1));
    let bad_txt = text(&bad.stdout);
    assert!(
        bad_txt.contains("damaged:") && bad_txt.contains(&run_name),
        "{bad_txt}"
    );
    assert!(bad_txt.contains("marks_cleared: 1"), "{bad_txt}");
    assert!(view.join("DAMAGE").is_file());

    // Released checkpoint (`LogDoesNotReach`): transient mark still clears cleanly.
    let rel_data = tmp.sub("rel_data");
    let rel_acc = tmp.sub("rel_acc");
    let rel_alice = tmp.sub("rel_alice");
    let acc_cfg = small_cfg(unit, 0, "accounts", "1", true, 0xa1, *b"ctl-view-rel-a!!");
    let alice_cfg = small_cfg(unit, 0, "alice_only", "1", true, 0xa2, *b"ctl-view-rel-b!!");
    let ddir = StdDir::open(&rel_data, StdOptions::default()).unwrap();
    let adir = StdDir::open(&rel_acc, StdOptions::default()).unwrap();
    let ldir = StdDir::open(&rel_alice, StdOptions::default()).unwrap();
    let ac = acc_cfg.clone();
    let lc = alice_cfg.clone();
    let rt_rel = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.snapshot_every = 4;
            c.follower_idle = Duration::from_millis(1);
            c.scrub_rate = 0;
            c.view_pin_bytes = 0;
        })
        .storage(DirStorage::new(ddir).segment_size(unit as u64))
        .view(move |_| {
            Ok((
                Box::new(NamedAccounts { name: "accounts" }),
                Box::new(DiskViewStore::open_runs(adir.clone(), ac.clone())?),
            ))
        })
        .view(move |_| {
            Ok((
                Box::new(AliceOnly),
                Box::new(DiskViewStore::open_runs(ldir.clone(), lc.clone())?),
            ))
        })
        .start()
        .unwrap();
    let v_acc = rt_rel.handle().view("accounts").unwrap();
    let v_alice = rt_rel.handle().view("alice_only").unwrap();
    assert_eq!(accept_deposit(&rt_rel, "alice", 10), Lsn(1));
    wait_for("alice commits Lsn(1)", || {
        v_alice.checkpoint(0).unwrap() == Lsn(1)
    });
    let mut tip = Lsn(1);
    for id in 1..=20u64 {
        tip = accept_remind(&rt_rel, "bob", id, vec![b'r'; 40]);
    }
    wait_for("segment 1 released", || {
        v_acc.checkpoint(0).unwrap() == tip
            && v_alice.checkpoint(0).unwrap() == Lsn(1)
            && !rel_data.join("p0000/log/0000000001.seg").exists()
    });
    drop((v_acc, v_alice));
    rt_rel.shutdown();

    // Flush alice_only via backup (--no-log) to ensure a manifest exists, then simulate transient mark.
    let _ = run_ctl(&["view", "backup", s(&rel_alice), "--no-log"]);
    let mf = fs::read_dir(&rel_alice)
        .unwrap()
        .filter_map(|e| {
            let n = e.ok()?.file_name().into_string().ok()?;
            n.starts_with("MANIFEST-").then_some(n)
        })
        .max()
        .unwrap();
    let mf_bytes = fs::read(rel_alice.join(&mf)).unwrap();
    flip_byte(&rel_alice.join(&mf), 20);
    assert_eq!(
        run_ctl(&["view", "check", s(&rel_alice)]).status.code(),
        Some(1)
    );
    fs::write(rel_alice.join(&mf), &mf_bytes).unwrap();

    let rel_clear = run_ctl(&[
        "view",
        "check",
        s(&rel_alice),
        "--clear-mark",
        "--data",
        s(&rel_data),
        "--json",
    ]);
    assert_eq!(
        rel_clear.status.code(),
        Some(0),
        "stderr: {}",
        text(&rel_clear.stderr)
    );
    let rc_json = text(&rel_clear.stdout);
    assert_json_object_line(&rc_json);
    assert!(
        rc_json.contains("\"status\":\"log_does_not_reach\""),
        "{rc_json}"
    );
    assert!(rc_json.contains("\"mark_cleared\":true"), "{rc_json}");
    assert!(rc_json.contains("\"marks_cleared\":1"), "{rc_json}");
}

// ---------------------------------------------------------------------------
// In-process 3-node group network helper for S4, Test 15 (c), and Test 19
// ---------------------------------------------------------------------------

enum NodeLink {
    Waiting(VecDeque<(u16, Bytes)>),
    Running(Arc<dyn Inbound>),
    Stopped,
}

struct Net {
    nodes: Mutex<Vec<NodeLink>>,
}

impl Net {
    fn new(n: usize) -> Arc<Self> {
        Arc::new(Self {
            nodes: Mutex::new((0..n).map(|_| NodeLink::Waiting(VecDeque::new())).collect()),
        })
    }

    fn links(self: &Arc<Self>, me: u16) -> Arc<dyn PeerLinks> {
        Arc::new(NetLinks {
            me,
            net: Arc::clone(self),
        })
    }
}

struct NetLinks {
    me: u16,
    net: Arc<Net>,
}

impl PeerLinks for NetLinks {
    fn start(&self, inbound: Arc<dyn Inbound>) -> io::Result<()> {
        let waiting = {
            let mut nodes = lock(&self.net.nodes);
            let slot = &mut nodes[usize::from(self.me)];
            let prev = std::mem::replace(slot, NodeLink::Running(inbound.clone()));
            match prev {
                NodeLink::Waiting(w) => w,
                NodeLink::Stopped => VecDeque::new(),
                NodeLink::Running(_) => return Err(io::Error::other("started twice")),
            }
        };
        for (version, msg) in waiting {
            inbound.deliver(version, msg);
        }
        Ok(())
    }

    fn cluster(&self, _cluster_id: u64) -> Result<(), u64> {
        Ok(())
    }

    fn send(&self, to: u16, version: u16, message: Bytes) -> bool {
        let inbound = {
            let mut nodes = lock(&self.net.nodes);
            match nodes.get_mut(usize::from(to)) {
                Some(NodeLink::Running(inbound)) => inbound.clone(),
                Some(NodeLink::Waiting(w)) if w.len() < 4096 => {
                    w.push_back((version, message));
                    return true;
                }
                _ => return false,
            }
        };
        inbound.deliver(version, message);
        true
    }

    fn stop(&self) {
        lock(&self.net.nodes)[usize::from(self.me)] = NodeLink::Stopped;
    }
}

fn quick_tune(c: &mut ReplicaConfig) {
    c.heartbeat = 20 * MS;
    c.election_timeout = 300 * MS;
    c.request_timeout = 50 * MS;
    c.commit_every = 1;
    c.catch_up_room = Some(0);
}

fn wait_for_sb_commit(label: &str, view_dir: &Path, data_dir: &Path, expected: Lsn) {
    let opts = ViewStatusOptions {
        log: LogSource {
            data_dir: Some(data_dir.to_path_buf()),
            ..LogSource::default()
        },
        ..ViewStatusOptions::default()
    };
    wait_for(label, || {
        view_status(view_dir, &opts)
            .ok()
            .and_then(|r| r.log)
            .is_some_and(|l| !l.recovering && l.commit_lsn >= expected)
    });
}

fn answered<T>(call: Call<T>) -> T {
    call.wait_timeout(PATIENCE)
        .unwrap_or_else(|_| panic!("group call timed out"))
}

fn group_remind(nodes: &[&Runtime<Ledger>], key: &str, idem: u128, id: u64, note: Vec<u8>) -> Lsn {
    let deadline = Instant::now() + SETTLE;
    let mut at = 0usize;
    loop {
        assert!(Instant::now() < deadline, "no primary accepted remind");
        let outcome = answered(nodes[at].handle().command_once(
            key,
            IdemKey(idem),
            Command::Remind {
                id,
                after: ONE_HOUR_NS,
                note: note.clone(),
            },
        ));
        match outcome {
            Outcome::Accepted { position, .. } => return position.lsn,
            Outcome::Refused(r) => match r.code {
                RefusalCode::NotLeader => {
                    if let Some(leader) = r.leader
                        && usize::from(leader) < nodes.len()
                    {
                        at = usize::from(leader);
                    } else {
                        at = (at + 1) % nodes.len();
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                RefusalCode::Overloaded | RefusalCode::Unavailable | RefusalCode::TooEarly => {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => panic!("unexpected group refusal: {other:?} ({:?})", r.detail),
            },
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}

fn group_deposit(nodes: &[&Runtime<Ledger>], key: &str, idem: u128, amount: u64) -> Lsn {
    let deadline = Instant::now() + SETTLE;
    let mut at = 0usize;
    loop {
        assert!(Instant::now() < deadline, "no primary accepted deposit");
        let outcome = answered(nodes[at].handle().command_once(
            key,
            IdemKey(idem),
            Command::Deposit(amount),
        ));
        match outcome {
            Outcome::Accepted {
                position,
                reply: Balance(_),
                ..
            } => return position.lsn,
            Outcome::Refused(r) => match r.code {
                RefusalCode::NotLeader
                | RefusalCode::Overloaded
                | RefusalCode::Unavailable
                | RefusalCode::TooEarly => {
                    at = (at + 1) % nodes.len();
                    std::thread::sleep(Duration::from_millis(5));
                }
                other => panic!("unexpected group refusal: {other:?} ({:?})", r.detail),
            },
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// 3-node group: Test 15 (c) refusals, Ruling S4 peer-ahead text, Test 19
// mutual `reads_only_through_step` declaration, and group rebuild (d)
// ---------------------------------------------------------------------------

#[test]
fn ctl_view_group_peer_restore_s4_ahead_and_test19_declaration() {
    let tmp = TempDir::new("group");
    let unit = dir_write_unit(&tmp.path);
    let fk = *b"ctl-group-fk-19!";
    let net = Net::new(3);
    let data_dirs: Vec<PathBuf> = (0..3).map(|i| tmp.sub(&format!("node{i}"))).collect();
    let decl_dirs: Vec<PathBuf> = (0..3).map(|i| tmp.sub(&format!("decl{i}"))).collect();
    let undecl_dirs: Vec<PathBuf> = (0..3).map(|i| tmp.sub(&format!("undecl{i}"))).collect();
    let handles: Vec<Arc<Mutex<Option<DiskViewHandle>>>> =
        (0..3).map(|_| Arc::new(Mutex::new(None))).collect();

    let mut nodes: Vec<Option<Runtime<Ledger>>> = (0..3u16)
        .map(|me| {
            let idx = usize::from(me);
            let mut gcfg = GroupConfig::new(CLUSTER_ID, me, 3, GROUP_SEED);
            gcfg.new_group = true;
            gcfg.tune = quick_tune;
            let dd = StdDir::open(&data_dirs[idx], StdOptions::default()).unwrap();
            let vd = StdDir::open(&decl_dirs[idx], StdOptions::default()).unwrap();
            let vu = StdDir::open(&undecl_dirs[idx], StdOptions::default()).unwrap();
            let cfg_d = small_cfg(
                unit,
                CLUSTER_ID,
                "accounts",
                "1",
                true,
                100 + u64::from(me),
                fk,
            );
            let cfg_u = small_cfg(
                unit,
                CLUSTER_ID,
                "accounts",
                "1",
                false,
                200 + u64::from(me),
                fk,
            );
            let slot = Arc::clone(&handles[idx]);
            let rt = Runtime::builder(Ledger)
                .partitions(1)
                .configure(|c: &mut RuntimeConfig| {
                    c.snapshot_every = 0;
                    c.follower_idle = Duration::from_millis(1);
                    c.scrub_rate = 0;
                    c.view_pin_bytes = 0;
                })
                .storage(DirStorage::new(dd))
                .view(move |_| {
                    let store = DiskViewStore::open_runs(vd.clone(), cfg_d.clone())?;
                    *lock(&slot) = Some(store.handle());
                    Ok((
                        Box::new(NamedAccounts { name: "accounts" }),
                        Box::new(store),
                    ))
                })
                .view(move |_| {
                    let store = DiskViewStore::open_runs(vu.clone(), cfg_u.clone())?;
                    Ok((
                        Box::new(NamedAccounts { name: "undeclared" }),
                        Box::new(store),
                    ))
                })
                .group(gcfg, net.links(me))
                .start()
                .expect("start replica");
            Some(rt)
        })
        .collect();

    let mut base_lsn = Lsn::ZERO;
    for id in 1..=26u64 {
        let refs: Vec<&Runtime<Ledger>> = nodes.iter().filter_map(|n| n.as_ref()).collect();
        base_lsn = group_remind(
            &refs,
            ACCOUNTS[(id as usize) % ACCOUNTS.len()],
            u128::from(id),
            id,
            vec![b'g'; 80],
        );
    }
    wait_for("all 3 replicas caught up", || {
        (0..3).all(|i| {
            let rt = nodes[i].as_ref().unwrap();
            rt.handle().view("accounts").unwrap().checkpoint(0).unwrap() == base_lsn
                && rt
                    .handle()
                    .view("undeclared")
                    .unwrap()
                    .checkpoint(0)
                    .unwrap()
                    == base_lsn
        })
    });

    // Take peer backup on node 0 ONLINE while node 1 is caught up (S4 recommended order!).
    let peer_good = tmp.sub("peer_good");
    let h0 = lock(&handles[0]).clone().unwrap();
    let online_bk = h0
        .backup_to(StdDir::open(&peer_good, StdOptions::default()).unwrap(), 0)
        .expect("online peer backup");
    assert_eq!(online_bk.position, base_lsn);
    assert!(online_bk.anchor.is_some());

    // Stop node 1 once its durable superblock reaches `base_lsn`, while nodes 0
    // and 2 continue committing (putting peer ahead of node 1!).
    wait_for_sb_commit(
        "node 1 superblock at base_lsn",
        &decl_dirs[1],
        &data_dirs[1],
        base_lsn,
    );
    nodes[1].take().unwrap().shutdown();

    let mut ahead_lsn = base_lsn;
    for id in 27..=34u64 {
        let refs: Vec<&Runtime<Ledger>> = nodes.iter().filter_map(|n| n.as_ref()).collect();
        ahead_lsn = group_deposit(&refs, "alice", u128::from(id), id);
    }
    wait_for("node 0 catches up to ahead_lsn", || {
        nodes[0]
            .as_ref()
            .unwrap()
            .handle()
            .view("accounts")
            .unwrap()
            .checkpoint(0)
            .unwrap()
            == ahead_lsn
    });
    let peer_ahead = tmp.sub("peer_ahead");
    let ahead_bk = h0
        .backup_to(StdDir::open(&peer_ahead, StdOptions::default()).unwrap(), 0)
        .expect("online ahead backup");
    assert_eq!(ahead_bk.position, ahead_lsn);
    drop(h0);

    // Wait for node 0's superblock commit position to hit disk, then stop cleanly.
    wait_for_sb_commit(
        "node 0 superblock at ahead_lsn",
        &decl_dirs[0],
        &data_dirs[0],
        ahead_lsn,
    );
    nodes[0].take().unwrap().shutdown();
    nodes[2].take().unwrap().shutdown();

    // Verify offline `zr-ctl view backup` on node 0 reads the exact same anchor from BatchReader.
    let peer_off_decl = tmp.path.join("peer_off_decl");
    let bk0 = run_ctl(&[
        "view",
        "backup",
        s(&decl_dirs[0]),
        "--data",
        s(&data_dirs[0]),
        "--replica",
        "0",
        "--to",
        s(&peer_off_decl),
    ]);
    assert_eq!(bk0.status.code(), Some(0), "stderr: {}", text(&bk0.stderr));
    let off_hash = parse_chain_hash_from_stdout(&text(&bk0.stdout));
    assert_eq!(
        off_hash,
        format!("{:016x}", ahead_bk.anchor.unwrap().chain_hash)
    );

    // Take an offline backup of node 0's UNDECLARED view (at base_lsn or ahead_lsn? Wait: use node 1's
    // undeclared view at base_lsn so P <= node1.commit_lsn when testing Test 19's declaration refusal!).
    let peer_undecl = tmp.path.join("peer_undecl");
    let bku = run_ctl(&[
        "view",
        "backup",
        s(&undecl_dirs[1]),
        "--data",
        s(&data_dirs[1]),
        "--replica",
        "1",
        "--to",
        s(&peer_undecl),
    ]);
    assert_eq!(bku.status.code(), Some(0), "stderr: {}", text(&bku.stderr));

    // Take an unanchored backup of node 1's declared view via --no-log.
    let peer_no_anchor = tmp.path.join("peer_no_anchor");
    let bkn = run_ctl(&[
        "view",
        "backup",
        s(&decl_dirs[1]),
        "--no-log",
        "--replica",
        "0",
        "--to",
        s(&peer_no_anchor),
    ]);
    assert_eq!(bkn.status.code(), Some(0), "stderr: {}", text(&bkn.stderr));

    // Also build a tiny independent 1-node group with the same CLUSTER_ID/fk/identity
    // and different payload to get a genuine mismatched chain-hash anchor at `base_lsn`.
    let fork_data = tmp.sub("fork_data");
    let fork_view = tmp.sub("fork_view");
    let fork_net = Net::new(1);
    let mut fgcfg = GroupConfig::new(CLUSTER_ID, 0, 1, GROUP_SEED);
    fgcfg.new_group = true;
    fgcfg.tune = quick_tune;
    let fcfg = small_cfg(unit, CLUSTER_ID, "accounts", "1", true, 999, fk);
    let fdd = StdDir::open(&fork_data, StdOptions::default()).unwrap();
    let fvd = StdDir::open(&fork_view, StdOptions::default()).unwrap();
    let frt = Runtime::builder(Ledger)
        .partitions(1)
        .configure(|c| {
            c.snapshot_every = 0;
            c.follower_idle = Duration::from_millis(1);
            c.scrub_rate = 0;
            c.view_pin_bytes = 0;
        })
        .storage(DirStorage::new(fdd))
        .view(move |_| {
            Ok((
                Box::new(NamedAccounts { name: "accounts" }),
                Box::new(DiskViewStore::open_runs(fvd.clone(), fcfg.clone())?),
            ))
        })
        .group(fgcfg, fork_net.links(0))
        .start()
        .unwrap();
    let mut flsn = Lsn::ZERO;
    let mut seq = 1u64;
    while flsn < base_lsn {
        flsn = group_deposit(&[&frt], "carol", u128::from(seq) + 10_000, seq * 7);
        seq += 1;
    }
    assert_eq!(flsn, base_lsn);
    wait_for("fork caught up", || {
        frt.handle()
            .view("accounts")
            .unwrap()
            .checkpoint(0)
            .unwrap()
            == flsn
    });
    wait_for_sb_commit("fork superblock at flsn", &fork_view, &fork_data, flsn);
    frt.shutdown();
    let peer_wrong_hash = tmp.path.join("peer_wrong_hash");
    assert_eq!(
        run_ctl(&[
            "view",
            "backup",
            s(&fork_view),
            "--data",
            s(&fork_data),
            "--replica",
            "0",
            "--to",
            s(&peer_wrong_hash),
        ])
        .status
        .code(),
        Some(0)
    );

    // Rot a run on node 1's declared view and mark it damaged.
    let run1 = list_runs(&decl_dirs[1]).into_iter().next().unwrap();
    flip_byte(&decl_dirs[1].join(&run1), unit as u64);
    assert_eq!(
        run_ctl(&["view", "check", s(&decl_dirs[1])]).status.code(),
        Some(1)
    );
    let recv_before = snapshot_tree(&decl_dirs[1]);

    // --- Ruling S4: peer ahead of receiver's committed log ---
    let s4_err = run_ctl(&[
        "view",
        "restore",
        s(&decl_dirs[1]),
        "--from",
        s(&peer_ahead),
        "--peer",
        "--data",
        s(&data_dirs[1]),
    ]);
    assert_eq!(s4_err.status.code(), Some(1));
    let s4_msg = text(&s4_err.stderr);
    assert!(
        s4_msg.contains(PEER_AHEAD_GUIDANCE),
        "expected S4 guidance {PEER_AHEAD_GUIDANCE:?}, got: {s4_msg}"
    );
    assert_eq!(snapshot_tree(&decl_dirs[1]), recv_before);

    let s4_status = run_ctl(&[
        "view",
        "status",
        s(&decl_dirs[1]),
        "--from",
        s(&peer_ahead),
        "--data",
        s(&data_dirs[1]),
    ]);
    assert_eq!(s4_status.status.code(), Some(1));
    assert!(
        text(&s4_status.stdout).contains(PEER_AHEAD_GUIDANCE),
        "{}",
        text(&s4_status.stdout)
    );

    // --- Path (c) refusals (unanchored, wrong chain hash, each identity field) ---
    let no_anc = run_ctl(&[
        "view",
        "restore",
        s(&decl_dirs[1]),
        "--from",
        s(&peer_no_anchor),
        "--peer",
        "--data",
        s(&data_dirs[1]),
    ]);
    assert_eq!(no_anc.status.code(), Some(1));
    assert!(
        text(&no_anc.stderr).contains("no chain hash"),
        "{}",
        text(&no_anc.stderr)
    );
    assert_eq!(snapshot_tree(&decl_dirs[1]), recv_before);

    let bad_anc = run_ctl(&[
        "view",
        "restore",
        s(&decl_dirs[1]),
        "--from",
        s(&peer_wrong_hash),
        "--peer",
        "--data",
        s(&data_dirs[1]),
    ]);
    assert_eq!(bad_anc.status.code(), Some(1));
    assert!(
        text(&bad_anc.stderr).contains("differs from this replica's log"),
        "{}",
        text(&bad_anc.stderr)
    );
    assert_eq!(snapshot_tree(&decl_dirs[1]), recv_before);

    for (flag, val, needle) in [
        ("--cluster", "999", "cluster"),
        ("--cluster", "0", "cluster"),
        ("--partition", "1", "partition"),
        ("--projection", "other", "projection"),
        ("--app-version", "2", "app_version"),
        ("--app-version", "", "app_version"),
        (
            "--filter-key",
            "00000000000000000000000000000000",
            "filter_key",
        ),
    ] {
        let out = run_ctl(&[
            "view",
            "restore",
            s(&decl_dirs[1]),
            "--from",
            s(&peer_good),
            "--peer",
            "--data",
            s(&data_dirs[1]),
            flag,
            val,
        ]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected refusal for {flag}={val}"
        );
        assert!(
            text(&out.stderr).contains(needle),
            "expected {needle:?} for {flag}={val}, got: {}",
            text(&out.stderr)
        );
        assert_eq!(snapshot_tree(&decl_dirs[1]), recv_before);
    }

    // --- Test 19: mutual `reads_only_through_step` declaration ---
    // (1) Backup lacks declaration, receiver has it -> refused by name.
    let bk_no_decl = run_ctl(&[
        "view",
        "restore",
        s(&decl_dirs[1]),
        "--from",
        s(&peer_undecl),
        "--peer",
        "--data",
        s(&data_dirs[1]),
    ]);
    assert_eq!(bk_no_decl.status.code(), Some(1));
    assert!(
        text(&bk_no_decl.stderr)
            .contains("the peer backup does not declare reads_only_through_step"),
        "{}",
        text(&bk_no_decl.stderr)
    );
    assert_eq!(snapshot_tree(&decl_dirs[1]), recv_before);

    // (2) Backup has declaration, receiver lacks it -> refused by name.
    let undecl_before = snapshot_tree(&undecl_dirs[1]);
    let rx_no_decl = run_ctl(&[
        "view",
        "restore",
        s(&undecl_dirs[1]),
        "--from",
        s(&peer_good),
        "--peer",
        "--data",
        s(&data_dirs[1]),
    ]);
    assert_eq!(rx_no_decl.status.code(), Some(1));
    assert!(
        text(&rx_no_decl.stderr).contains("the view does not declare reads_only_through_step"),
        "{}",
        text(&rx_no_decl.stderr)
    );
    assert_eq!(snapshot_tree(&undecl_dirs[1]), undecl_before);

    // Also refused when operator explicitly passes --no-reads-only-through-step.
    let flag_no_decl = run_ctl(&[
        "view",
        "restore",
        s(&decl_dirs[1]),
        "--from",
        s(&peer_good),
        "--peer",
        "--data",
        s(&data_dirs[1]),
        "--no-reads-only-through-step",
    ]);
    assert_eq!(flag_no_decl.status.code(), Some(1));
    assert!(
        text(&flag_no_decl.stderr).contains("the view does not declare reads_only_through_step"),
        "{}",
        text(&flag_no_decl.stderr)
    );
    assert_eq!(snapshot_tree(&decl_dirs[1]), recv_before);

    // (3) Unreadable receiver manifest -> refused naming reads_only_through_step.
    let empty_rx = tmp.sub("empty_rx");
    let no_mf = run_ctl(&[
        "view",
        "restore",
        s(&empty_rx),
        "--from",
        s(&peer_good),
        "--peer",
        "--data",
        s(&data_dirs[1]),
        "--partition",
        "0",
    ]);
    assert_eq!(no_mf.status.code(), Some(1));
    assert!(
        text(&no_mf.stderr).contains("reads_only_through_step"),
        "{}",
        text(&no_mf.stderr)
    );

    // (4) Both backup AND receiver declare `reads_only_through_step`, P == commit_lsn, anchor matches -> OPEN & SUCCEEDS!
    let st_open_c = run_ctl(&[
        "view",
        "status",
        s(&decl_dirs[1]),
        "--from",
        s(&peer_good),
        "--data",
        s(&data_dirs[1]),
    ]);
    assert_eq!(st_open_c.status.code(), Some(1));
    assert!(
        text(&st_open_c.stdout).contains("(c) peer replica backup (--peer) — open"),
        "{}",
        text(&st_open_c.stdout)
    );

    let ok_c = run_ctl(&[
        "view",
        "restore",
        s(&decl_dirs[1]),
        "--from",
        s(&peer_good),
        "--peer",
        "--data",
        s(&data_dirs[1]),
        "--json",
    ]);
    assert_eq!(
        ok_c.status.code(),
        Some(0),
        "stderr: {}",
        text(&ok_c.stderr)
    );
    assert_json_object_line(&text(&ok_c.stdout));
    assert!(!decl_dirs[1].join("DAMAGE").exists());

    // Open restored view with node 1's own journal secret (101) to prove peer's journal secret (100) was NOT copied.
    let v1_dir = StdDir::open(&decl_dirs[1], StdOptions::default()).unwrap();
    let cfg1 = small_cfg(unit, CLUSTER_ID, "accounts", "1", true, 101, fk);
    let reopened = DiskViewStore::open_runs(v1_dir, cfg1).expect("open peer-restored view");
    assert_eq!(reopened.damage(), None);
    assert_eq!(reopened.checkpoint(), base_lsn);
    assert!(reopened.get(b"reminder/000026").unwrap().is_some());
    drop(reopened);

    // --- Group rebuild (d) succeeds when base == 0, refused once batch 1 is released ---
    let rb_ok = run_ctl(&[
        "view",
        "rebuild",
        s(&undecl_dirs[1]),
        "--data",
        s(&data_dirs[1]),
    ]);
    assert_eq!(
        rb_ok.status.code(),
        Some(0),
        "stderr: {}",
        text(&rb_ok.stderr)
    );
    let leftover: Vec<_> = fs::read_dir(&undecl_dirs[1])
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n != "lock")
        .collect();
    assert!(
        leftover.is_empty(),
        "view dir must be empty except lock: {leftover:?}"
    );

    let start_group_decl = |snapshot_every: u64, view_pin_bytes: Option<u64>| {
        let net = Net::new(3);
        let runtimes: Vec<Runtime<Ledger>> = (0..3u16)
            .map(|me| {
                let idx = usize::from(me);
                let mut gcfg = GroupConfig::new(CLUSTER_ID, me, 3, GROUP_SEED);
                gcfg.tune = quick_tune;
                let dd = StdDir::open(&data_dirs[idx], StdOptions::default()).unwrap();
                let vd = StdDir::open(&decl_dirs[idx], StdOptions::default()).unwrap();
                let cfg_d = small_cfg(
                    unit,
                    CLUSTER_ID,
                    "accounts",
                    "1",
                    true,
                    100 + u64::from(me),
                    fk,
                );
                Runtime::builder(Ledger)
                    .partitions(1)
                    .configure(|c| {
                        c.snapshot_every = snapshot_every;
                        c.follower_idle = Duration::from_millis(1);
                        c.scrub_rate = 0;
                        if let Some(pin) = view_pin_bytes {
                            c.view_pin_bytes = pin;
                        }
                    })
                    .storage(DirStorage::new(dd))
                    .view(move |_| {
                        Ok((
                            Box::new(NamedAccounts { name: "accounts" }),
                            Box::new(DiskViewStore::open_runs(vd.clone(), cfg_d.clone())?),
                        ))
                    })
                    .group(gcfg, net.links(me))
                    .start()
                    .expect("restart replica")
            })
            .collect();
        (net, runtimes)
    };

    // First restart with snapshot_every = 0 so node 1's peer-restored view at
    // `base_lsn` replays `27..=34` (`ahead_lsn`) before any peer snapshots and
    // releases batches `27..=34`.
    let (_net_catchup, nodes_catchup) = start_group_decl(0, Some(0));
    wait_for("node 1 peer-restored view catches up to ahead_lsn", || {
        nodes_catchup[1]
            .handle()
            .view("accounts")
            .unwrap()
            .checkpoint(0)
            .unwrap()
            == ahead_lsn
    });
    for n in nodes_catchup {
        n.shutdown();
    }

    // Now restart with snapshot_every = 4 (keeping default view pinning so node 1's
    // backup at `base_lsn = 26` and live checkpoint `>= 34` release `1..=25`
    // including batch 1 without out-of-ranging `35..=50`).
    let (_net2, nodes2) = start_group_decl(4, None);
    let refs2: Vec<&Runtime<Ledger>> = nodes2.iter().collect();
    let mut tip = ahead_lsn;
    for id in 35..=50u64 {
        tip = group_deposit(&refs2, "bob", u128::from(id), id);
    }
    wait_for("node 1 releases batch 1", || {
        nodes2[1]
            .handle()
            .view("accounts")
            .unwrap()
            .checkpoint(0)
            .unwrap()
            == tip
            && !data_dirs[1]
                .join("p0000/replica/batches/00000000000000000001.frame")
                .exists()
    });
    wait_for_sb_commit(
        "node 1 superblock at tip",
        &decl_dirs[1],
        &data_dirs[1],
        tip,
    );
    for n in nodes2 {
        n.shutdown();
    }

    let before_grp_rb = snapshot_tree(&decl_dirs[1]);
    let rb_ref = run_ctl(&[
        "view",
        "rebuild",
        s(&decl_dirs[1]),
        "--log",
        s(&data_dirs[1].join("p0000/replica/batches")),
    ]);
    assert_eq!(rb_ref.status.code(), Some(1));
    assert!(
        text(&rb_ref.stderr).contains("released its start"),
        "{}",
        text(&rb_ref.stderr)
    );
    assert_eq!(snapshot_tree(&decl_dirs[1]), before_grp_rb);
}

// ---------------------------------------------------------------------------
// Live node lock refusal, symlink refusal, help, in-process `ctl::run`, usage
// ---------------------------------------------------------------------------

#[test]
fn ctl_view_live_node_lock_symlinks_help_and_usage_errors() {
    let tmp = TempDir::new("misc");
    let data = tmp.sub("data");
    let view = tmp.sub("view");
    let unit = dir_write_unit(&view);
    let cfg = small_cfg(unit, 0, "accounts", "1", true, 0x42, *b"ctl-view-misc-k!");

    let rt = start_single_node(&data, &view, &cfg, (4 * unit) as u64, 0, "accounts");
    let _ = accept_deposit(&rt, "alice", 10);

    // While `rt` holds `<data>/lock`, mutating view commands MUST refuse with exit 1.
    for args in [
        ["view", "check", s(&view), "--data", s(&data)],
        ["view", "backup", s(&view), "--data", s(&data)],
        ["view", "rebuild", s(&view), "--data", s(&data)],
    ] {
        let out = run_ctl(&args);
        assert_eq!(out.status.code(), Some(1), "args={args:?}");
        assert!(
            text(&out.stderr).contains("locked by a running node"),
            "args={args:?}, stderr={}",
            text(&out.stderr)
        );
    }
    rt.shutdown();

    // Symlink view directory is refused.
    #[cfg(unix)]
    {
        let link = tmp.path.join("view-link");
        std::os::unix::fs::symlink(&view, &link).unwrap();
        let out = run_ctl(&["view", "status", s(&link)]);
        assert_eq!(out.status.code(), Some(1));
        assert!(
            text(&out.stderr).contains("not a real directory"),
            "{}",
            text(&out.stderr)
        );
    }

    // Help flags exit 0.
    for args in [
        &["--help"][..],
        &["view", "--help"][..],
        &["view", "-h"][..],
        &["view", "help"][..],
        &["view", "status", "--help"][..],
    ] {
        let out = run_ctl(args);
        assert_eq!(out.status.code(), Some(0), "help args={args:?}");
    }

    // In-process `zero_rs_client::ctl::run` works without spawning a subprocess.
    let mut out_buf = Vec::new();
    let mut err_buf = Vec::new();
    let code = zero_rs_client::ctl::run(
        ["view", "status", s(&view), "--data", s(&data)],
        &mut out_buf,
        &mut err_buf,
    );
    assert_eq!(code, 0, "stderr: {}", text(&err_buf));
    assert!(text(&out_buf).contains("repair_paths:"));

    // Replica `batches/` directory copied without adjacent `meta/` must refuse.
    let bare_batches = tmp.sub("bare_batches");
    fs::write(bare_batches.join("00000000000000000001.frame"), b"x").unwrap();
    let no_meta = run_ctl(&["view", "rebuild", s(&view), "--log", s(&bare_batches)]);
    assert_eq!(no_meta.status.code(), Some(1));
    assert!(
        text(&no_meta.stderr).contains("--replica-meta"),
        "{}",
        text(&no_meta.stderr)
    );

    // Invalid command lines exit 2 (USAGE).
    for bad in [
        &["view"][..],
        &["view", "bogus"][..],
        &["view", "status"][..],
        &["view", "status", "a", "b"][..],
        &["view", "check"][..],
        &["view", "check", s(&view), "--clear-mark"][..],
        &[
            "view",
            "check",
            s(&view),
            "--clear-mark",
            "--backup",
            "1",
            "--data",
            s(&data),
        ][..],
        &["view", "check", s(&view), "--expect-chain-hash", "deadbeef"][..],
        &["view", "backup", s(&view)][..],
        &["view", "backup", s(&view), "--no-log", "--data", s(&data)][..],
        &["view", "restore", s(&view), "--data", s(&data)][..],
        &[
            "view",
            "restore",
            s(&view),
            "--backup",
            "1",
            "--from",
            s(&view),
            "--data",
            s(&data),
        ][..],
        &[
            "view",
            "restore",
            s(&view),
            "--backup",
            "1",
            "--peer",
            "--data",
            s(&data),
        ][..],
        &[
            "view",
            "restore",
            s(&view),
            "--backup",
            "0",
            "--data",
            s(&data),
        ][..],
        &[
            "view",
            "restore",
            s(&view),
            "--from",
            s(&view),
            "--data",
            s(&data),
            "--filter-key",
            "not-hex",
        ][..],
        &[
            "view",
            "restore",
            s(&view),
            "--from",
            s(&view),
            "--data",
            s(&data),
            "--reads-only-through-step",
            "--no-reads-only-through-step",
        ][..],
        &["view", "put-run", s(&view)][..],
        &["view", "put-run", s(&view), "--from", s(&view)][..],
        &["view", "put-run", s(&view), "--from", s(&view), "0"][..],
        &["view", "rebuild", s(&view)][..],
        &[
            "view",
            "status",
            s(&view),
            "--data",
            s(&data),
            "--log",
            s(&data),
        ][..],
        &["view", "status", s(&view), "--replica-meta", s(&data)][..],
        &["--addr", "127.0.0.1:8080", "view", "status", s(&view)][..],
        &["--live", "view", "status", s(&view)][..],
        &["--partition", "0", "view", "status", s(&view)][..],
    ] {
        let out = run_ctl(bad);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for {bad:?}, got {:?}, stderr={}",
            out.status.code(),
            text(&out.stderr)
        );
    }
}

// ---------------------------------------------------------------------------
// Standalone DiskViewStore exclusive lock across processes (#458, #481)
// ---------------------------------------------------------------------------

#[test]
#[ignore = "child helper spawned by ctl_view_standalone_lock_blocks_cross_process"]
fn ctl_view_lock_child_open_runs() {
    let view_path = PathBuf::from(std::env::var_os("ZR_LOCK_CHILD_DIR").expect("child dir env"));
    let unit = dir_write_unit(&view_path);
    let cfg = small_cfg(unit, 0, "accounts", "1", true, 0x77, *b"ctl-view-lock-k!");
    let dir = StdDir::open(&view_path, StdOptions::default()).expect("open child view dir");
    match DiskViewStore::open_runs(dir, cfg) {
        Ok(store) => {
            drop(store);
            println!("open_ok");
        }
        Err(zr_core::StoreError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {
            println!("would_block");
        }
        Err(other) => panic!("unexpected open_runs error in child: {other}"),
    }
}

#[test]
fn ctl_view_standalone_lock_blocks_cross_process() {
    let tmp = TempDir::new("standalone-lock");
    let view = tmp.sub("view");
    let from_dir = tmp.sub("from");
    let unit = dir_write_unit(&view);
    let cfg = small_cfg(unit, 0, "accounts", "1", true, 0x77, *b"ctl-view-lock-k!");

    let dir = StdDir::open(&view, StdOptions::default()).unwrap();
    let mut store = DiskViewStore::open_runs(dir, cfg).unwrap();
    let mut batch = ViewBatch::new();
    batch.put(b"k1".to_vec(), vec![b'v'; 200]);
    store.commit(&batch, Lsn(1)).unwrap();
    store.backup_linked(0, None).unwrap();

    let runs = list_runs(&view);
    assert!(!runs.is_empty(), "expected at least one flushed run");
    let run_name = runs[0].clone();
    let run_num_s = parse_run_num(&run_name).to_string();
    fs::copy(view.join(&run_name), from_dir.join(&run_name)).unwrap();

    let run_child = || {
        Process::new(std::env::current_exe().expect("current_exe"))
            .args([
                "--ignored",
                "--exact",
                "ctl_view_lock_child_open_runs",
                "--nocapture",
            ])
            .env("ZR_LOCK_CHILD_DIR", &view)
            .output()
            .expect("spawn child test process")
    };

    let assert_blocked = |phase: &str| {
        let child = run_child();
        assert_eq!(
            child.status.code(),
            Some(0),
            "{phase}: child failed: stdout={} stderr={}",
            text(&child.stdout),
            text(&child.stderr)
        );
        assert!(
            text(&child.stdout).contains("would_block"),
            "{phase}: expected would_block, got stdout={}",
            text(&child.stdout)
        );

        for args in [
            vec![
                "view",
                "put-run",
                s(&view),
                "--from",
                s(&from_dir),
                &run_num_s,
            ],
            vec!["view", "backup", s(&view), "--no-log"],
        ] {
            let out = run_ctl(&args);
            assert_eq!(
                out.status.code(),
                Some(1),
                "{phase}: args={args:?}, stdout={}, stderr={}",
                text(&out.stdout),
                text(&out.stderr)
            );
            assert!(
                text(&out.stderr).contains("locked by a running node"),
                "{phase}: args={args:?}, stderr={}",
                text(&out.stderr)
            );
        }
    };

    // Held while store is open.
    assert_blocked("while store open");

    // Still held after store drops while a ViewReader outlives it.
    let reader = store.reader().expect("reader");
    drop(store);
    assert_blocked("while reader outlives store");

    // Released once both store and reader are dropped.
    drop(reader);
    let child = run_child();
    assert_eq!(
        child.status.code(),
        Some(0),
        "after drop: child failed: stdout={} stderr={}",
        text(&child.stdout),
        text(&child.stderr)
    );
    assert!(
        text(&child.stdout).contains("open_ok"),
        "after drop: expected open_ok, got stdout={}",
        text(&child.stdout)
    );
    let put_ok = run_ctl(&[
        "view",
        "put-run",
        s(&view),
        "--from",
        s(&from_dir),
        &run_num_s,
    ]);
    assert_eq!(
        put_ok.status.code(),
        Some(0),
        "put-run after drop failed: stderr={}",
        text(&put_ok.stderr)
    );
    let bk_ok = run_ctl(&["view", "backup", s(&view), "--no-log"]);
    assert_eq!(
        bk_ok.status.code(),
        Some(0),
        "backup --no-log after drop failed: stderr={}",
        text(&bk_ok.stderr)
    );
}
