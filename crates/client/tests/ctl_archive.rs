//! End-to-end binary tests for `zr-ctl archive {verify,head,compare,restore}`.
//!
//! Requires the `archive` feature (`--features archive` or `--all-features`).

#![cfg(feature = "archive")]
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use zr_archive::{
    Archive, ArchiveConfig, CutPolicy, DirSecondCopy, GENESIS_DIGEST, MANIFEST_FILE,
    MANIFEST_PAGE_MAX_SEGMENTS, MANIFEST_PAGE_TMP, MANIFEST_TMP, Manifest, ManifestPage,
    MemSecondCopy, RECORD_HEADER_LEN, SEGMENT_HEADER_LEN, SEGMENT_TRAILER_LEN, SealedPrefix,
    SecondCopyKey, SegmentMeta, compute_manifest_page_chain_digest, encode_manifest,
    encode_manifest_page, hex_digest, manifest_page_file_name, part_file_name, segment_file_name,
};
use zr_core::record::{RecordView, RecordWriter};
use zr_core::{IdemKey, Lsn, Timestamp};
use zr_io::{StdDir, StdOptions};

const ZR_CTL: &str = env!("CARGO_BIN_EXE_zr-ctl");
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("zr-ctl-archive-{tag}-{}-{n}", std::process::id()));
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

fn run_ctl(args: &[&str]) -> Output {
    Command::new(ZR_CTL)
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

fn assert_json_line(stdout: &str) {
    assert!(stdout.ends_with('\n'), "missing trailing newline: {stdout}");
    let line = stdout.trim_end_matches('\n');
    assert!(!line.contains('\n'), "expected single-line JSON: {stdout}");
    assert!(
        line.starts_with('{') && line.ends_with('}'),
        "expected JSON object: {line}"
    );
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut out = BTreeMap::new();
    let mut entries: Vec<_> = fs::read_dir(root)
        .expect("read_dir")
        .map(|e| e.expect("entry"))
        .collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        let meta = fs::symlink_metadata(entry.path()).expect("meta");
        if meta.file_type().is_file() {
            out.insert(name, fs::read(entry.path()).expect("read file"));
        } else {
            out.insert(format!("{name}/"), Vec::new());
        }
    }
    out
}

fn flip_byte(path: &Path, offset: u64, mask: u8) {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .expect("open file to flip");
    file.seek(SeekFrom::Start(offset)).expect("seek");
    let mut byte = [0u8; 1];
    file.read_exact(&mut byte).expect("read byte");
    byte[0] ^= mask;
    file.seek(SeekFrom::Start(offset)).expect("seek back");
    file.write_all(&byte).expect("write byte");
    file.sync_all().expect("sync file");
}

fn fixed_cfg(partition: u32, incarnation: u64, age_ns: u64) -> ArchiveConfig {
    // 3 records * (20 + 10) + 132 overhead = 222 B exact segment size.
    ArchiveConfig::new(
        partition,
        incarnation,
        CutPolicy {
            max_segment_bytes: 222,
            max_segment_age_ns: age_ns,
        },
        1024 * 1024,
    )
}

fn open_std_archive(path: &Path, cfg: ArchiveConfig) -> Archive {
    let dir = StdDir::open(path, StdOptions::default()).expect("open StdDir");
    Archive::open(dir, cfg).expect("open Archive")
}

fn populate_fixed(path: &Path, cfg: ArchiveConfig, count: u64) -> Archive {
    let mut arch = open_std_archive(path, cfg);
    for i in 1..=count {
        arch.append(Lsn(i), Timestamp(1_000 + i), &[i as u8; 10])
            .expect("append");
    }
    arch
}

fn plant_staging_files(dir: &Path) -> (String, PathBuf, PathBuf) {
    let part_name = part_file_name(Lsn(99));
    let tmp_path = dir.join(MANIFEST_TMP);
    let part_path = dir.join(&part_name);
    fs::write(&tmp_path, b"leftover-manifest-tmp").expect("write manifest.tmp");
    fs::write(&part_path, b"leftover-part-bytes").expect("write .part");
    (part_name, tmp_path, part_path)
}

fn decode_restored_stream(bytes: &[u8]) -> Vec<(Lsn, Timestamp, Vec<u8>)> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        assert!(
            bytes.len() - pos >= RECORD_HEADER_LEN,
            "truncated frame header at offset {pos}"
        );
        let lsn = Lsn(u64::from_le_bytes(
            bytes[pos..pos + 8].try_into().expect("lsn"),
        ));
        let ts = Timestamp(u64::from_le_bytes(
            bytes[pos + 8..pos + 16].try_into().expect("ts"),
        ));
        let len = u32::from_le_bytes(bytes[pos + 16..pos + 20].try_into().expect("len")) as usize;
        pos += RECORD_HEADER_LEN;
        assert!(
            bytes.len() - pos >= len,
            "truncated payload of {len} bytes at offset {pos}"
        );
        out.push((lsn, ts, bytes[pos..pos + len].to_vec()));
        pos += len;
    }
    out
}

fn has_restore_tmp(dir: &Path) -> bool {
    fs::read_dir(dir)
        .expect("read_dir")
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .any(|name| name.starts_with(".zr-restore-") && name.ends_with(".tmp"))
}

fn encode_record_view_payload(ts: Timestamp, seq: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let key = format!("acct-{seq}");
    let reply = format!("ok-{seq}");
    let mut w = RecordWriter::begin(
        &mut out,
        ts,
        Some(IdemKey(u128::from(seq))),
        None,
        key.as_bytes(),
        reply.as_bytes(),
    );
    w.fact(|buf| buf.extend_from_slice(&seq.to_le_bytes()));
    w.finish();
    out
}

#[test]
fn verify_clean_archive_human_and_json_and_explicit_flags_without_mutation() {
    let tmp = TempDir::new("verify-clean");
    let dir = tmp.sub("p3");
    let cfg = fixed_cfg(3, 9, 5_000_000_000);
    let arch = populate_fixed(&dir, cfg, 9);
    let expected_digest = hex_digest(&arch.head().digest);
    drop(arch);

    let (part_name, _, _) = plant_staging_files(&dir);
    let before = snapshot_tree(&dir);

    // Human output (auto-reads manifest parameters).
    let out = run_ctl(&["archive", "verify", "--dir", s(&dir)]);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", text(&out.stderr));
    let stdout = text(&out.stdout);
    assert!(stdout.contains("status=ok"), "{stdout}");
    assert!(stdout.contains("partition=3"), "{stdout}");
    assert!(stdout.contains("incarnation=9"), "{stdout}");
    assert!(stdout.contains("whole=true"), "{stdout}");
    assert!(stdout.contains("segments_checked=3"), "{stdout}");
    assert!(stdout.contains("bytes_checked=666"), "{stdout}");
    assert!(
        stdout.contains(&format!("digest={expected_digest}")),
        "{stdout}"
    );
    assert!(stdout.contains("staging=2"), "{stdout}");

    // JSON output (trailing --json and leading --json).
    for args in [
        &["archive", "verify", "--dir", s(&dir), "--json"][..],
        &["--json", "archive", "verify", "--dir", s(&dir)][..],
    ] {
        let jout = run_ctl(args);
        assert_eq!(
            jout.status.code(),
            Some(0),
            "stderr: {}",
            text(&jout.stderr)
        );
        let jtxt = text(&jout.stdout);
        assert_json_line(&jtxt);
        assert!(jtxt.contains("\"command\":\"archive verify\""), "{jtxt}");
        assert!(jtxt.contains("\"ok\":true"), "{jtxt}");
        assert!(jtxt.contains("\"whole\":true"), "{jtxt}");
        assert!(jtxt.contains("\"segments_checked\":3"), "{jtxt}");
        assert!(jtxt.contains("\"bytes_checked\":666"), "{jtxt}");
        assert!(
            jtxt.contains(&format!("\"digest\":\"{expected_digest}\"")),
            "{jtxt}"
        );
        assert!(jtxt.contains(&part_name), "{jtxt}");
        assert!(jtxt.contains(MANIFEST_TMP), "{jtxt}");
    }

    // Matching explicit flags pass.
    let ok_flags = run_ctl(&[
        "archive",
        "verify",
        "--dir",
        s(&dir),
        "--partition",
        "3",
        "--incarnation",
        "9",
        "--max-segment-bytes",
        "222",
        "--max-segment-age-ms",
        "5000",
    ]);
    assert_eq!(
        ok_flags.status.code(),
        Some(0),
        "stderr: {}",
        text(&ok_flags.stderr)
    );

    // Each mismatched explicit flag fails with exit 1.
    for bad in [
        ["--partition", "4"],
        ["--incarnation", "8"],
        ["--max-segment-bytes", "512"],
        ["--max-segment-age-ms", "1000"],
    ] {
        let res = run_ctl(&["archive", "verify", "--dir", s(&dir), bad[0], bad[1]]);
        assert_eq!(res.status.code(), Some(1), "expected mismatch for {bad:?}");
    }

    // Strictly read-only: zero files added, changed, or deleted (including temps).
    assert_eq!(snapshot_tree(&dir), before);
}

#[test]
fn verify_detects_payload_trailer_missing_orphan_and_corrupt_manifest_without_deleting_temps() {
    let tmp = TempDir::new("verify-damage");
    let dir = tmp.sub("p1");
    let cfg = fixed_cfg(1, 5, 0);
    drop(populate_fixed(&dir, cfg, 9));
    let (_, tmp_path, part_path) = plant_staging_files(&dir);

    let seg2_path = dir.join(segment_file_name(Lsn(4)));
    let seg2_good = fs::read(&seg2_path).expect("read seg2");

    // 1. Payload bit flip -> exact [4,6] digest_mismatch, temps intact.
    flip_byte(
        &seg2_path,
        (SEGMENT_HEADER_LEN + RECORD_HEADER_LEN + 2) as u64,
        0x01,
    );
    let snap = snapshot_tree(&dir);
    let out = run_ctl(&["archive", "verify", "--dir", s(&dir)]);
    assert_eq!(out.status.code(), Some(1));
    let txt = text(&out.stdout);
    assert!(txt.contains("status=failed"), "{txt}");
    assert!(txt.contains("range=[4,6] kind=digest_mismatch"), "{txt}");

    let jout = run_ctl(&["archive", "verify", "--dir", s(&dir), "--json"]);
    assert_eq!(jout.status.code(), Some(1));
    let jtxt = text(&jout.stdout);
    assert_json_line(&jtxt);
    assert!(jtxt.contains("\"ok\":false"), "{jtxt}");
    assert!(
        jtxt.contains("\"first_lsn\":4,\"last_lsn\":6,\"kind\":\"digest_mismatch\""),
        "{jtxt}"
    );
    assert!(tmp_path.is_file());
    assert!(part_path.is_file());
    assert_eq!(snapshot_tree(&dir), snap);

    // 2. Trailer digest bit flip -> exact [4,6] digest_mismatch.
    fs::write(&seg2_path, &seg2_good).expect("restore seg2");
    flip_byte(&seg2_path, (seg2_good.len() - 1) as u64, 0x80);
    let trl = run_ctl(&["archive", "verify", "--dir", s(&dir), "--json"]);
    assert_eq!(trl.status.code(), Some(1));
    assert!(
        text(&trl.stdout).contains("\"first_lsn\":4,\"last_lsn\":6,\"kind\":\"digest_mismatch\"")
    );

    // 3. Trailer magic bit flip -> exact [4,6] corrupt.
    fs::write(&seg2_path, &seg2_good).expect("restore seg2");
    flip_byte(
        &seg2_path,
        (seg2_good.len() - SEGMENT_TRAILER_LEN) as u64,
        0x04,
    );
    let tmagic = run_ctl(&["archive", "verify", "--dir", s(&dir), "--json"]);
    assert_eq!(tmagic.status.code(), Some(1));
    assert!(text(&tmagic.stdout).contains("\"first_lsn\":4,\"last_lsn\":6,\"kind\":\"corrupt\""));

    // 4. Missing local segment -> exact [4,6] missing_local.
    fs::remove_file(&seg2_path).expect("remove seg2");
    let miss = run_ctl(&["archive", "verify", "--dir", s(&dir), "--json"]);
    assert_eq!(miss.status.code(), Some(1));
    assert!(
        text(&miss.stdout).contains("\"first_lsn\":4,\"last_lsn\":6,\"kind\":\"missing_local\"")
    );

    // 5. Orphan seg-*.zra -> exit 1, reported without deleting orphan or temps.
    fs::write(&seg2_path, &seg2_good).expect("restore seg2");
    let orphan_name = segment_file_name(Lsn(50));
    let orphan_path = dir.join(&orphan_name);
    fs::write(&orphan_path, b"unreferenced-segment").expect("write orphan");
    let snap_orphan = snapshot_tree(&dir);
    let orph = run_ctl(&["archive", "verify", "--dir", s(&dir), "--json"]);
    assert_eq!(orph.status.code(), Some(1));
    let otxt = text(&orph.stdout);
    assert!(otxt.contains("\"ok\":false"), "{otxt}");
    assert!(
        otxt.contains(&format!("\"orphans\":[\"{orphan_name}\"]")),
        "{otxt}"
    );
    assert_eq!(snapshot_tree(&dir), snap_orphan);
    fs::remove_file(&orphan_path).expect("remove orphan");

    // 6. Corrupt manifest.zrm -> exit 1, temps preserved.
    flip_byte(&dir.join(MANIFEST_FILE), 16, 0x01);
    let bad_man = run_ctl(&["archive", "verify", "--dir", s(&dir)]);
    assert_eq!(bad_man.status.code(), Some(1));
    assert!(tmp_path.is_file());
    assert!(part_path.is_file());

    // 7. Missing manifest.zrm (empty dir and orphan-.zra dir) -> exit 1; missing dir -> exit 3.
    let empty_dir = tmp.sub("uninitialized");
    assert_eq!(
        run_ctl(&["archive", "verify", "--dir", s(&empty_dir)])
            .status
            .code(),
        Some(1)
    );
    fs::write(empty_dir.join(segment_file_name(Lsn(1))), b"orphan").expect("write");
    let no_man = run_ctl(&["archive", "verify", "--dir", s(&empty_dir)]);
    assert_eq!(no_man.status.code(), Some(1));
    assert!(text(&no_man.stderr).contains("closed segment files exist"));

    let missing_dir = tmp.path.join("does-not-exist");
    assert_eq!(
        run_ctl(&["archive", "verify", "--dir", s(&missing_dir)])
            .status
            .code(),
        Some(3)
    );
    assert!(!missing_dir.exists());
}

#[test]
fn verify_gapped_archive_fails_by_default_and_passes_with_allow_gaps() {
    let tmp = TempDir::new("verify-gaps");
    let src_dir = tmp.sub("src");
    let gap_dir = tmp.sub("gap");
    let cfg = fixed_cfg(2, 1, 0);
    let src = populate_fixed(&src_dir, cfg, 9);
    let seg2_digest = src.manifest().segments[1].digest;
    drop(src);

    let mut gapped = open_std_archive(&gap_dir, cfg);
    gapped
        .record_gap_with_head(Lsn(1), Lsn(6), Some(seg2_digest))
        .expect("record gap");
    for i in 7..=9u64 {
        gapped
            .append(Lsn(i), Timestamp(1_000 + i), &[i as u8; 10])
            .expect("append tail");
    }
    drop(gapped);

    // Without --allow-gaps -> exit 1.
    let strict = run_ctl(&["archive", "verify", "--dir", s(&gap_dir), "--json"]);
    assert_eq!(strict.status.code(), Some(1));
    let stxt = text(&strict.stdout);
    assert_json_line(&stxt);
    assert!(stxt.contains("\"ok\":false"), "{stxt}");
    assert!(stxt.contains("\"whole\":false"), "{stxt}");
    assert!(
        stxt.contains("\"first_lsn\":1,\"last_lsn\":6,\"kind\":\"gap\""),
        "{stxt}"
    );

    // With --allow-gaps -> exit 0 while still reporting whole=false and the gap span.
    let allowed = run_ctl(&[
        "archive",
        "verify",
        "--dir",
        s(&gap_dir),
        "--allow-gaps",
        "--json",
    ]);
    assert_eq!(allowed.status.code(), Some(0));
    let atxt = text(&allowed.stdout);
    assert_json_line(&atxt);
    assert!(atxt.contains("\"ok\":true"), "{atxt}");
    assert!(atxt.contains("\"allow_gaps\":true"), "{atxt}");
    assert!(atxt.contains("\"whole\":false"), "{atxt}");
    assert!(atxt.contains("\"segments_checked\":1"), "{atxt}");

    // Real segment damage still fails even when --allow-gaps is set.
    flip_byte(&gap_dir.join(segment_file_name(Lsn(7))), 90, 0x02);
    let damaged = run_ctl(&["archive", "verify", "--dir", s(&gap_dir), "--allow-gaps"]);
    assert_eq!(damaged.status.code(), Some(1));
}

#[test]
fn head_on_empty_multi_segment_evicted_and_gapped_archives_is_readonly() {
    let tmp = TempDir::new("head");
    let cfg = fixed_cfg(7, 42, 0);

    // 1. Empty initialized archive.
    let empty_dir = tmp.sub("empty");
    drop(open_std_archive(&empty_dir, cfg));
    let out = run_ctl(&["archive", "head", "--dir", s(&empty_dir), "--json"]);
    assert_eq!(out.status.code(), Some(0));
    let jtxt = text(&out.stdout);
    assert_json_line(&jtxt);
    assert!(jtxt.contains("\"command\":\"archive head\""), "{jtxt}");
    assert!(jtxt.contains("\"partition\":7"), "{jtxt}");
    assert!(jtxt.contains("\"incarnation\":42"), "{jtxt}");
    assert!(jtxt.contains("\"last_lsn\":0"), "{jtxt}");
    assert!(
        jtxt.contains(&format!("\"digest\":\"{}\"", hex_digest(&GENESIS_DIGEST))),
        "{jtxt}"
    );
    assert!(jtxt.contains("\"whole\":true"), "{jtxt}");
    assert!(jtxt.contains("\"segments\":0"), "{jtxt}");
    assert!(jtxt.contains("\"gaps\":0"), "{jtxt}");
    assert!(jtxt.contains("\"log_floor\":0"), "{jtxt}");
    assert!(jtxt.contains("\"local_bytes\":0"), "{jtxt}");

    // 2. Multi-segment archive (human + JSON) + staging files untouched.
    let full_dir = tmp.sub("full");
    let mut arch = populate_fixed(&full_dir, cfg, 9);
    let head_hex = hex_digest(&arch.head().digest);
    let seg2_digest = arch.manifest().segments[1].digest;
    drop(arch);
    plant_staging_files(&full_dir);
    let before = snapshot_tree(&full_dir);

    let hout = run_ctl(&["archive", "head", "--dir", s(&full_dir)]);
    assert_eq!(hout.status.code(), Some(0));
    let htxt = text(&hout.stdout);
    assert!(htxt.contains("last_lsn=9"), "{htxt}");
    assert!(htxt.contains(&format!("digest={head_hex}")), "{htxt}");
    assert!(htxt.contains("whole=true"), "{htxt}");
    assert!(htxt.contains("segments=3"), "{htxt}");
    assert!(htxt.contains("gaps=0"), "{htxt}");
    assert!(htxt.contains("log_floor=9"), "{htxt}");
    assert!(htxt.contains("local_bytes=666"), "{htxt}");
    assert_eq!(snapshot_tree(&full_dir), before);

    // 3. Evicted remote-only segment: whole=true, local_bytes reduced, verify counts unchecked.
    arch = open_std_archive(&full_dir, cfg);
    let remote = MemSecondCopy::new();
    arch.copy_and_verify(Lsn(1), &remote).expect("copy");
    arch.evict_local(Lsn(1)).expect("evict");
    drop(arch);

    let ehead = run_ctl(&["archive", "head", "--dir", s(&full_dir), "--json"]);
    assert_eq!(ehead.status.code(), Some(0));
    let etxt = text(&ehead.stdout);
    assert!(etxt.contains("\"whole\":true"), "{etxt}");
    assert!(etxt.contains("\"local_bytes\":444"), "{etxt}");
    assert!(etxt.contains("\"segments\":3"), "{etxt}");

    let ever = run_ctl(&["archive", "verify", "--dir", s(&full_dir), "--json"]);
    assert_eq!(ever.status.code(), Some(0));
    assert!(text(&ever.stdout).contains("\"remote_only_unchecked\":1"));

    // 4. Gapped archive.
    let gap_dir = tmp.sub("gap");
    let mut g = open_std_archive(&gap_dir, cfg);
    g.record_gap_with_head(Lsn(1), Lsn(6), Some(seg2_digest))
        .expect("gap");
    for i in 7..=9u64 {
        g.append(Lsn(i), Timestamp(1_000 + i), &[i as u8; 10])
            .expect("append");
    }
    drop(g);
    let ghead = run_ctl(&["archive", "head", "--dir", s(&gap_dir), "--json"]);
    assert_eq!(ghead.status.code(), Some(0));
    let gtxt = text(&ghead.stdout);
    assert!(gtxt.contains("\"whole\":false"), "{gtxt}");
    assert!(gtxt.contains("\"gaps\":1"), "{gtxt}");
    assert!(gtxt.contains("\"segments\":1"), "{gtxt}");
    assert!(gtxt.contains("\"log_floor\":9"), "{gtxt}");
}

#[test]
fn compare_covers_equal_ahead_behind_and_diverged() {
    let tmp = TempDir::new("compare");
    let cfg = fixed_cfg(5, 2, 0);
    let dir_a = tmp.sub("a");
    let dir_b = tmp.sub("b");
    let dir_short = tmp.sub("short");
    let dir_div = tmp.sub("div");
    let dir_other_part = tmp.sub("other-part");

    drop(populate_fixed(&dir_a, cfg, 9));
    drop(populate_fixed(&dir_b, cfg, 9));
    drop(populate_fixed(&dir_short, cfg, 6));

    let mut div = open_std_archive(&dir_div, cfg);
    for i in 1..=9u64 {
        let fill = if i == 9 { 0xFF } else { i as u8 };
        div.append(Lsn(i), Timestamp(1_000 + i), &[fill; 10])
            .expect("append div");
    }
    drop(div);

    drop(populate_fixed(&dir_other_part, fixed_cfg(6, 2, 0), 9));

    let snap_a = snapshot_tree(&dir_a);
    let snap_b = snapshot_tree(&dir_b);

    // Equal -> exit 0.
    let eq = run_ctl(&[
        "archive",
        "compare",
        "--a",
        s(&dir_a),
        "--b",
        s(&dir_b),
        "--json",
    ]);
    assert_eq!(eq.status.code(), Some(0));
    let eq_txt = text(&eq.stdout);
    assert_json_line(&eq_txt);
    assert!(
        eq_txt.contains("\"command\":\"archive compare\""),
        "{eq_txt}"
    );
    assert!(eq_txt.contains("\"status\":\"equal\""), "{eq_txt}");
    assert!(eq_txt.contains("\"delta_lsns\":0"), "{eq_txt}");

    // Ahead -> exit 0.
    let ahead = run_ctl(&["archive", "compare", "--a", s(&dir_a), "--b", s(&dir_short)]);
    assert_eq!(ahead.status.code(), Some(0));
    assert!(text(&ahead.stdout).contains("status=ahead delta_lsns=3"));

    // Behind -> exit 0.
    let behind = run_ctl(&[
        "archive",
        "compare",
        "--a",
        s(&dir_short),
        "--b",
        s(&dir_a),
        "--json",
    ]);
    assert_eq!(behind.status.code(), Some(0));
    let bh_txt = text(&behind.stdout);
    assert!(bh_txt.contains("\"status\":\"behind\""), "{bh_txt}");
    assert!(bh_txt.contains("\"delta_lsns\":3"), "{bh_txt}");

    // Diverged payload at equal LSN -> exit 1.
    let dv = run_ctl(&[
        "archive",
        "compare",
        "--a",
        s(&dir_a),
        "--b",
        s(&dir_div),
        "--json",
    ]);
    assert_eq!(dv.status.code(), Some(1));
    let dv_txt = text(&dv.stdout);
    assert_json_line(&dv_txt);
    assert!(dv_txt.contains("\"status\":\"diverged\""), "{dv_txt}");
    assert!(dv_txt.contains("\"delta_lsns\":null"), "{dv_txt}");

    // Diverged partition -> exit 1.
    let dp = run_ctl(&[
        "archive",
        "compare",
        "--a",
        s(&dir_a),
        "--b",
        s(&dir_other_part),
    ]);
    assert_eq!(dp.status.code(), Some(1));
    assert!(text(&dp.stdout).contains("status=diverged"));

    assert_eq!(snapshot_tree(&dir_a), snap_a);
    assert_eq!(snapshot_tree(&dir_b), snap_b);
}

#[test]
fn restore_full_slice_round_trip_overwrite_guards_and_refusals() {
    let tmp = TempDir::new("restore");
    let out_dir = tmp.sub("out");
    let dir = tmp.sub("arch");

    // Archive real RecordWriter payloads across multiple segments.
    let cfg = ArchiveConfig::new(
        2,
        11,
        CutPolicy {
            max_segment_bytes: 340,
            max_segment_age_ns: 0,
        },
        1024 * 1024,
    );
    let mut arch = open_std_archive(&dir, cfg);
    let mut expected = Vec::new();
    for i in 1..=9u64 {
        let ts = Timestamp(50_000 + i * 10);
        let payload = encode_record_view_payload(ts, i);
        arch.append(Lsn(i), ts, &payload).expect("append");
        expected.push((Lsn(i), ts, payload));
    }
    arch.flush_segment().expect("flush tail");
    assert!(arch.manifest().segments.len() >= 3);
    drop(arch);
    let before = snapshot_tree(&dir);

    // Full restore via --from 0.
    let full_out = out_dir.join("full.bin");
    let res = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&dir),
        "--from",
        "0",
        "--out",
        s(&full_out),
        "--json",
    ]);
    assert_eq!(res.status.code(), Some(0), "stderr: {}", text(&res.stderr));
    let jtxt = text(&res.stdout);
    assert_json_line(&jtxt);
    assert!(jtxt.contains("\"command\":\"archive restore\""), "{jtxt}");
    assert!(jtxt.contains("\"records\":9"), "{jtxt}");
    assert!(jtxt.contains("\"first_lsn\":1"), "{jtxt}");
    assert!(jtxt.contains("\"last_lsn\":9"), "{jtxt}");
    let decoded = decode_restored_stream(&fs::read(&full_out).expect("read full"));
    assert_eq!(decoded, expected);
    for (_, ts, raw) in &decoded {
        let view = RecordView::parse(raw).expect("valid RecordView");
        assert_eq!(view.at, *ts);
    }
    assert!(!has_restore_tmp(&out_dir));

    // Slice restore --from 2 --to 7.
    let slice_out = out_dir.join("slice.bin");
    let sres = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&dir),
        "--from",
        "2",
        "--to",
        "7",
        "--out",
        s(&slice_out),
    ]);
    assert_eq!(
        sres.status.code(),
        Some(0),
        "stderr: {}",
        text(&sres.stderr)
    );
    assert!(text(&sres.stdout).contains("records=6"));
    let slice_decoded = decode_restored_stream(&fs::read(&slice_out).expect("read slice"));
    assert_eq!(slice_decoded, expected[1..7].to_vec());

    // Past-end restore without --allow-short fails with exit 1, names head_lsn,
    // and leaves any existing --out file untouched (even with --force).
    let empty_out = out_dir.join("empty.bin");
    fs::write(&empty_out, b"keep-past-end").expect("sentinel");
    let eres_refused = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&dir),
        "--from",
        "100",
        "--out",
        s(&empty_out),
        "--force",
    ]);
    assert_eq!(eres_refused.status.code(), Some(1));
    let eres_err = text(&eres_refused.stderr);
    assert!(eres_err.contains("head_lsn=9"), "{eres_err}");
    assert!(eres_err.contains("--allow-short"), "{eres_err}");
    assert_eq!(
        fs::read(&empty_out).expect("read sentinel"),
        b"keep-past-end"
    );
    assert!(!has_restore_tmp(&out_dir));

    // Past-end restore WITH --allow-short produces empty 0-byte output and reports short=true.
    let eres = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&dir),
        "--from",
        "100",
        "--out",
        s(&empty_out),
        "--force",
        "--allow-short",
        "--json",
    ]);
    assert_eq!(
        eres.status.code(),
        Some(0),
        "stderr: {}",
        text(&eres.stderr)
    );
    let ejtxt = text(&eres.stdout);
    assert_json_line(&ejtxt);
    assert!(ejtxt.contains("\"head_lsn\":9"), "{ejtxt}");
    assert!(ejtxt.contains("\"short\":true"), "{ejtxt}");
    assert_eq!(fs::read(&empty_out).expect("read empty").len(), 0);

    // --to beyond head_lsn without --allow-short fails with exit 1, names head_lsn,
    // and leaves existing --out untouched even with --force.
    let short_to_out = out_dir.join("short-to.bin");
    fs::write(&short_to_out, b"keep-short-to").expect("sentinel");
    let to_refused = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&dir),
        "--from",
        "2",
        "--to",
        "25",
        "--out",
        s(&short_to_out),
        "--force",
    ]);
    assert_eq!(to_refused.status.code(), Some(1));
    let to_err = text(&to_refused.stderr);
    assert!(to_err.contains("head_lsn=9"), "{to_err}");
    assert!(to_err.contains("--allow-short"), "{to_err}");
    assert_eq!(
        fs::read(&short_to_out).expect("read sentinel"),
        b"keep-short-to"
    );
    assert!(!has_restore_tmp(&out_dir));

    // --to beyond head_lsn WITH --allow-short succeeds and reports head_lsn and short=true.
    let to_ok_text = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&dir),
        "--from",
        "2",
        "--to",
        "25",
        "--out",
        s(&short_to_out),
        "--force",
        "--allow-short",
    ]);
    assert_eq!(
        to_ok_text.status.code(),
        Some(0),
        "stderr: {}",
        text(&to_ok_text.stderr)
    );
    let to_txt = text(&to_ok_text.stdout);
    assert!(to_txt.contains("head_lsn=9"), "{to_txt}");
    assert!(to_txt.contains("short=true"), "{to_txt}");
    assert_eq!(
        decode_restored_stream(&fs::read(&short_to_out).expect("read short-to")),
        expected[1..9].to_vec()
    );

    let to_ok_json = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&dir),
        "--from",
        "2",
        "--to",
        "25",
        "--out",
        s(&short_to_out),
        "--force",
        "--allow-short",
        "--json",
    ]);
    assert_eq!(to_ok_json.status.code(), Some(0));
    let to_jtxt = text(&to_ok_json.stdout);
    assert_json_line(&to_jtxt);
    assert!(to_jtxt.contains("\"head_lsn\":9"), "{to_jtxt}");
    assert!(to_jtxt.contains("\"short\":true"), "{to_jtxt}");

    // Refuses overwriting existing --out without --force; succeeds with --force.
    fs::write(&slice_out, b"keep-original").expect("sentinel");
    let no_force = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&dir),
        "--from",
        "1",
        "--to",
        "2",
        "--out",
        s(&slice_out),
    ]);
    assert_eq!(no_force.status.code(), Some(1));
    assert_eq!(fs::read(&slice_out).expect("read"), b"keep-original");
    assert!(!has_restore_tmp(&out_dir));

    let with_force = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&dir),
        "--from",
        "1",
        "--to",
        "2",
        "--out",
        s(&slice_out),
        "--force",
    ]);
    assert_eq!(with_force.status.code(), Some(0));
    assert_eq!(
        decode_restored_stream(&fs::read(&slice_out).expect("read overwritten")),
        expected[0..2].to_vec()
    );

    // Existing directory as --out refused even with --force.
    let dir_target = tmp.sub("existing-dir-target");
    assert_eq!(
        run_ctl(&[
            "archive",
            "restore",
            "--dir",
            s(&dir),
            "--from",
            "1",
            "--out",
            s(&dir_target),
            "--force",
        ])
        .status
        .code(),
        Some(1)
    );

    // Source archive untouched throughout.
    assert_eq!(snapshot_tree(&dir), before);

    // Refuses crossing a gap, allows restoring strictly after it.
    let fixed = fixed_cfg(2, 11, 0);
    let peer_dir = tmp.sub("peer");
    let peer = populate_fixed(&peer_dir, fixed, 9);
    let seg2_digest = peer.manifest().segments[1].digest;
    drop(peer);

    let gap_dir = tmp.sub("gapped");
    let mut g = open_std_archive(&gap_dir, fixed);
    g.record_gap_with_head(Lsn(1), Lsn(6), Some(seg2_digest))
        .expect("gap");
    for i in 7..=9u64 {
        g.append(Lsn(i), Timestamp(1_000 + i), &[i as u8; 10])
            .expect("append");
    }
    drop(g);

    let gap_out = out_dir.join("gap.bin");
    assert_eq!(
        run_ctl(&[
            "archive",
            "restore",
            "--dir",
            s(&gap_dir),
            "--from",
            "1",
            "--out",
            s(&gap_out),
        ])
        .status
        .code(),
        Some(1)
    );
    assert!(!gap_out.exists());
    assert!(!has_restore_tmp(&out_dir));

    assert_eq!(
        run_ctl(&[
            "archive",
            "restore",
            "--dir",
            s(&gap_dir),
            "--from",
            "7",
            "--to",
            "9",
            "--out",
            s(&gap_out),
        ])
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        decode_restored_stream(&fs::read(&gap_out).expect("read tail")).len(),
        3
    );

    // Refuses evicted remote-only segment offline; allows restoring local tail.
    let evict_dir = tmp.sub("evicted");
    let mut ev = populate_fixed(&evict_dir, fixed, 6);
    let remote = MemSecondCopy::new();
    ev.copy_and_verify(Lsn(1), &remote).expect("copy");
    ev.evict_local(Lsn(1)).expect("evict");
    drop(ev);

    let ev_out = out_dir.join("ev.bin");
    assert_eq!(
        run_ctl(&[
            "archive",
            "restore",
            "--dir",
            s(&evict_dir),
            "--from",
            "1",
            "--out",
            s(&ev_out),
        ])
        .status
        .code(),
        Some(1)
    );
    assert!(!ev_out.exists());
    assert_eq!(
        run_ctl(&[
            "archive",
            "restore",
            "--dir",
            s(&evict_dir),
            "--from",
            "4",
            "--out",
            s(&ev_out),
        ])
        .status
        .code(),
        Some(0)
    );

    // Refuses bit-flipped segment AND refuses whole-file self-consistent substitute segment.
    let sub_dir = tmp.sub("substitute");
    drop(populate_fixed(&sub_dir, fixed, 3));
    let alt_dir = tmp.sub("alternate");
    let mut alt = open_std_archive(&alt_dir, fixed);
    for i in 1..=3u64 {
        alt.append(Lsn(i), Timestamp(1_000 + i), &[0xEE; 10])
            .expect("append alt");
    }
    drop(alt);
    let seg1_name = segment_file_name(Lsn(1));
    fs::copy(alt_dir.join(&seg1_name), sub_dir.join(&seg1_name)).expect("substitute seg1");

    let sub_out = out_dir.join("sub.bin");
    assert_eq!(
        run_ctl(&[
            "archive",
            "restore",
            "--dir",
            s(&sub_dir),
            "--from",
            "1",
            "--out",
            s(&sub_out),
        ])
        .status
        .code(),
        Some(1)
    );
    assert!(!sub_out.exists());
    assert!(!has_restore_tmp(&out_dir));

    // Bit-flipped payload in segment 2 of `dir` fails without writing output.
    let seg1_dir_path = dir.join(segment_file_name(Lsn(1)));
    flip_byte(&seg1_dir_path, 90, 0x01);
    let bad_out = out_dir.join("bad.bin");
    assert_eq!(
        run_ctl(&[
            "archive",
            "restore",
            "--dir",
            s(&dir),
            "--from",
            "1",
            "--out",
            s(&bad_out),
        ])
        .status
        .code(),
        Some(1)
    );
    assert!(!bad_out.exists());
    assert!(!has_restore_tmp(&out_dir));
}

#[test]
fn usage_errors_and_help_exit_codes() {
    let help = run_ctl(&["archive", "--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(text(&help.stdout).contains("zr-ctl archive"));
    assert!(text(&help.stdout).contains("--allow-short"));

    for bad_args in [
        &["archive"][..],
        &["archive", "nope"][..],
        &["archive", "verify"][..],
        &[
            "archive",
            "verify",
            "--dir",
            "/tmp",
            "--max-segment-bytes",
            "0",
        ][..],
        &["archive", "verify", "--dir", "/tmp", "--partition", "-1"][..],
        &["archive", "head"][..],
        &["archive", "head", "--dir", "/a", "--dir", "/b"][..],
        &["archive", "compare", "--a", "/a"][..],
        &[
            "archive", "restore", "--dir", "/a", "--from", "5", "--to", "4", "--out", "/tmp/x",
        ][..],
        &[
            "archive", "restore", "--dir", "/a", "--from", "0", "--to", "0", "--out", "/tmp/x",
        ][..],
        &["archive", "head", "--dir", "/a", "--unknown"][..],
    ] {
        let out = run_ctl(bad_args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected usage exit 2 for {bad_args:?}, got {:?}, stderr: {}",
            out.status.code(),
            text(&out.stderr)
        );
    }
}

#[test]
fn ctl_archive_head_verify_compare_and_restore_over_one_million_paged_segments() {
    let tmp = TempDir::new("paged-1m");
    let dir_a = tmp.sub("a");
    let dir_b = tmp.sub("b");
    let partition = 4u32;
    let incarnation = 9u64;
    let cut = CutPolicy {
        max_segment_bytes: 160,
        max_segment_age_ns: 0,
    };
    let cfg = ArchiveConfig::new(partition, incarnation, cut, 64 << 20);

    // Seed 977 full 1,024-entry sealed manifest pages = 1,000,448 evicted verified-remote segments.
    let page_count = 977u64;
    let sealed_segments = page_count * (MANIFEST_PAGE_MAX_SEGMENTS as u64);
    assert!(sealed_segments > 1_000_000);

    let mut prev_seg_digest = GENESIS_DIGEST;
    let mut prev_page_first = Lsn::ZERO;
    let mut prev_page_chain = GENESIS_DIGEST;
    let mut first_page_name = String::new();

    for page_idx in 0..page_count {
        let base_lsn = page_idx * (MANIFEST_PAGE_MAX_SEGMENTS as u64) + 1;
        let page_prev_seg = prev_seg_digest;
        let mut segs = Vec::with_capacity(MANIFEST_PAGE_MAX_SEGMENTS);
        for offset in 0..(MANIFEST_PAGE_MAX_SEGMENTS as u64) {
            let lsn = base_lsn + offset;
            let mut digest = [0u8; 32];
            digest[0..8].copy_from_slice(&lsn.to_le_bytes());
            digest[8..16].copy_from_slice(&lsn.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
            digest[31] = 0x5C;
            segs.push(SegmentMeta {
                first_lsn: Lsn(lsn),
                last_lsn: Lsn(lsn),
                record_count: 1,
                byte_len: 160,
                first_timestamp: Timestamp(10_000 + lsn),
                last_timestamp: Timestamp(10_000 + lsn),
                prev_digest: prev_seg_digest,
                digest,
                local: false,
                verified_remote: true,
            });
            prev_seg_digest = digest;
        }
        let first_lsn = Lsn(base_lsn);
        let last_lsn = Lsn(base_lsn + (MANIFEST_PAGE_MAX_SEGMENTS as u64) - 1);
        let chain_digest = compute_manifest_page_chain_digest(
            partition,
            incarnation,
            first_lsn,
            last_lsn,
            prev_page_first,
            &prev_page_chain,
            &page_prev_seg,
            &segs,
        );
        let page = ManifestPage {
            partition,
            incarnation,
            first_lsn,
            last_lsn,
            prev_page_first_lsn: prev_page_first,
            prev_page_chain_digest: prev_page_chain,
            prev_segment_digest: page_prev_seg,
            chain_digest,
            segments: segs,
        };
        let page_bytes = encode_manifest_page(&page).expect("encode manifest page");
        let fname = manifest_page_file_name(first_lsn, last_lsn);
        if page_idx == 0 {
            first_page_name.clone_from(&fname);
        }
        fs::write(dir_a.join(&fname), &page_bytes).expect("write page to dir_a");
        prev_page_first = first_lsn;
        prev_page_chain = chain_digest;
    }

    let seed_manifest = Manifest {
        partition,
        incarnation,
        cut_policy: cut,
        generation: sealed_segments,
        sealed: SealedPrefix {
            segment_count: sealed_segments,
            page_count,
            last_lsn: Lsn(sealed_segments),
            last_digest: prev_seg_digest,
            local_bytes: 0,
            head_page_first_lsn: prev_page_first,
            head_page_chain_digest: prev_page_chain,
        },
        segments: Vec::new(),
        gaps: Vec::new(),
    };
    let man_bytes = encode_manifest(&seed_manifest).expect("encode v2 seed manifest");
    fs::write(dir_a.join(MANIFEST_FILE), &man_bytes).expect("write v2 manifest");

    // Reopen via `StdDir` and append 70 real local 1-record segments (spilling 1 batch into
    // sealed page 978 and leaving active tail segments in `manifest.zrm`).
    let mut arch = open_std_archive(&dir_a, cfg);
    let extra = 70u64;
    for offset in 1..=extra {
        let lsn = sealed_segments + offset;
        assert_eq!(
            arch.append(Lsn(lsn), Timestamp(10_000 + lsn), &lsn.to_le_bytes())
                .expect("append local tail segment"),
            1
        );
    }
    let total_segments = sealed_segments + extra;
    let head_hex = hex_digest(&arch.head().digest);
    drop(arch);

    // Clone directory A to B for `zr-ctl archive compare`.
    for entry in fs::read_dir(&dir_a).expect("read dir_a") {
        let entry = entry.expect("entry");
        fs::copy(entry.path(), dir_b.join(entry.file_name())).expect("copy file");
    }

    // 1. `zr-ctl archive head --json` reports >1,000,000 segments, whole=true, and exact local_bytes.
    let head_out = run_ctl(&["archive", "head", "--dir", s(&dir_a), "--json"]);
    assert_eq!(head_out.status.code(), Some(0));
    let htxt = text(&head_out.stdout);
    assert_json_line(&htxt);
    assert!(
        htxt.contains(&format!("\"last_lsn\":{total_segments}")),
        "{htxt}"
    );
    assert!(
        htxt.contains(&format!("\"segments\":{total_segments}")),
        "{htxt}"
    );
    assert!(
        htxt.contains(&format!("\"digest\":\"{head_hex}\"")),
        "{htxt}"
    );
    assert!(htxt.contains("\"whole\":true"), "{htxt}");
    assert!(
        htxt.contains(&format!("\"local_bytes\":{}", extra * 160)),
        "{htxt}"
    );

    // 2. `zr-ctl archive compare --json` across two >1,000,000-segment directories reports equal.
    let cmp_out = run_ctl(&[
        "archive",
        "compare",
        "--a",
        s(&dir_a),
        "--b",
        s(&dir_b),
        "--json",
    ]);
    assert_eq!(cmp_out.status.code(), Some(0));
    assert!(text(&cmp_out.stdout).contains("\"status\":\"equal\""));

    // 3. `zr-ctl archive verify --json` verifies all 978 sealed manifest pages + 70 local segments.
    let ver_out = run_ctl(&["archive", "verify", "--dir", s(&dir_a), "--json"]);
    assert_eq!(
        ver_out.status.code(),
        Some(0),
        "stderr: {}",
        text(&ver_out.stderr)
    );
    let vtxt = text(&ver_out.stdout);
    assert_json_line(&vtxt);
    assert!(vtxt.contains("\"ok\":true"), "{vtxt}");
    assert!(
        vtxt.contains(&format!("\"segments_checked\":{extra}")),
        "{vtxt}"
    );
    assert!(
        vtxt.contains(&format!("\"remote_only_unchecked\":{sealed_segments}")),
        "{vtxt}"
    );

    // 4. `zr-ctl archive restore` jumps past the 977 evicted pages to `sealed_segments + 1`.
    let out_file = tmp.path.join("tail-restored.bin");
    let res_out = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&dir_a),
        "--from",
        &(sealed_segments + 1).to_string(),
        "--out",
        s(&out_file),
        "--json",
    ]);
    assert_eq!(
        res_out.status.code(),
        Some(0),
        "stderr: {}",
        text(&res_out.stderr)
    );
    let decoded = decode_restored_stream(&fs::read(&out_file).expect("read restored"));
    assert_eq!(decoded.len(), extra as usize);
    assert_eq!(decoded[0].0, Lsn(sealed_segments + 1));
    assert_eq!(decoded.last().unwrap().0, Lsn(total_segments));

    // 5. Orphan `mpage-*.zrm` fails `verify` with exit code 1 without deleting files.
    let orphan_page = manifest_page_file_name(Lsn(9_000_001), Lsn(9_000_010));
    let orphan_path = dir_a.join(&orphan_page);
    fs::write(&orphan_path, b"unreferenced-mpage").expect("write orphan mpage");
    let orph_out = run_ctl(&["archive", "verify", "--dir", s(&dir_a), "--json"]);
    assert_eq!(orph_out.status.code(), Some(1));
    assert!(
        text(&orph_out.stdout).contains(&orphan_page),
        "{}",
        text(&orph_out.stdout)
    );
    assert!(orphan_path.is_file());
    fs::remove_file(&orphan_path).expect("remove orphan mpage");

    // 6. Corrupt `mpage-*.zrm` fails `verify` with exit code 1 while preserving `mpage.tmp`.
    let mpage_tmp_path = dir_a.join(MANIFEST_PAGE_TMP);
    fs::write(&mpage_tmp_path, b"leftover-mpage-tmp").expect("write mpage.tmp");
    flip_byte(&dir_a.join(&first_page_name), 24, 0x01);
    let bad_page = run_ctl(&["archive", "verify", "--dir", s(&dir_a)]);
    assert_eq!(bad_page.status.code(), Some(1));
    assert!(mpage_tmp_path.is_file());
}

#[test]
fn end_to_end_evict_delete_all_local_rebuild_verify_and_restore_via_second_copy() {
    let tmp = TempDir::new("sc-rebuild-e2e");
    let sc_path = tmp.sub("second-copy");
    let sc = DirSecondCopy::open_local(&sc_path).expect("open DirSecondCopy");

    // 70 single-record segments exercises two-tier mpage-*.zrm paging (>64 segments).
    let cfg = ArchiveConfig::new(
        5,
        17,
        CutPolicy {
            max_segment_bytes: 200,
            max_segment_age_ns: 0,
        },
        4096,
    );
    let total = 70u64;
    let mut expected = Vec::new();
    let replica_dirs = [tmp.sub("r0"), tmp.sub("r1"), tmp.sub("r2")];
    for (idx, rdir) in replica_dirs.iter().enumerate() {
        let mut arch = open_std_archive(rdir, cfg);
        for i in 1..=total {
            let ts = Timestamp(10_000 + i * 10);
            let payload = vec![i as u8; 48];
            arch.append(Lsn(i), ts, &payload).expect("append");
            arch.copy_and_verify(Lsn(i), &sc).expect("copy_and_verify");
            if idx == 0 {
                expected.push((Lsn(i), ts, payload));
            }
        }
        // Evict oldest 66 segments from every member so only tail 4 remain local.
        for i in 1..=66u64 {
            arch.evict_local(Lsn(i)).expect("evict_local");
        }
        drop(arch);
    }

    // Confirm every local archive directory is gone before rebuilding.
    for rdir in &replica_dirs {
        fs::remove_dir_all(rdir).expect("delete local archive dir");
        assert!(!rdir.exists());
    }

    // 1. Rebuild WITH manifest.zrm present (metadata-only, read-only second copy).
    let rebuilt_with_manifest = tmp.path.join("rebuilt-with-manifest");
    let sc_snap_before = snapshot_tree(&sc_path.join(SecondCopyKey::partition_dir_name(5)));
    let reb = run_ctl(&[
        "archive",
        "rebuild",
        "--second-copy",
        s(&sc_path),
        "--dir",
        s(&rebuilt_with_manifest),
        "--partition",
        "5",
        "--json",
    ]);
    assert_eq!(reb.status.code(), Some(0), "stderr: {}", text(&reb.stderr));
    let rtxt = text(&reb.stdout);
    assert_json_line(&rtxt);
    assert!(rtxt.contains("\"command\":\"archive rebuild\""), "{rtxt}");
    assert!(rtxt.contains("\"used_remote_manifest\":true"), "{rtxt}");
    assert!(rtxt.contains("\"segments_verified\":70"), "{rtxt}");
    assert!(rtxt.contains("\"pages\":1"), "{rtxt}");
    assert!(rtxt.contains("\"whole\":true"), "{rtxt}");

    // Verify with --second-copy checks all 70 segments end to end.
    let ver = run_ctl(&[
        "archive",
        "verify",
        "--dir",
        s(&rebuilt_with_manifest),
        "--second-copy",
        s(&sc_path),
        "--json",
    ]);
    assert_eq!(ver.status.code(), Some(0), "stderr: {}", text(&ver.stderr));
    let vtxt = text(&ver.stdout);
    assert!(vtxt.contains("\"ok\":true"), "{vtxt}");
    assert!(vtxt.contains("\"segments_checked\":70"), "{vtxt}");
    assert!(vtxt.contains("\"remote_only_unchecked\":0"), "{vtxt}");

    // Restore without --second-copy fails because segments are remote-only.
    let out_offline = tmp.path.join("offline.bin");
    assert_eq!(
        run_ctl(&[
            "archive",
            "restore",
            "--dir",
            s(&rebuilt_with_manifest),
            "--from",
            "1",
            "--out",
            s(&out_offline),
        ])
        .status
        .code(),
        Some(1)
    );

    // Restore from LSN 1 with --second-copy recovers 100% of records verbatim.
    let out_remote = tmp.path.join("restored-remote.bin");
    let res = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&rebuilt_with_manifest),
        "--second-copy",
        s(&sc_path),
        "--from",
        "1",
        "--out",
        s(&out_remote),
        "--json",
    ]);
    assert_eq!(res.status.code(), Some(0), "stderr: {}", text(&res.stderr));
    assert!(text(&res.stdout).contains("\"records\":70"));
    assert_eq!(
        decode_restored_stream(&fs::read(&out_remote).expect("read restored")),
        expected
    );
    // Second copy was never mutated by rebuild, verify, or restore.
    assert_eq!(
        snapshot_tree(&sc_path.join(SecondCopyKey::partition_dir_name(5))),
        sc_snap_before
    );

    // 2. Delete manifest.zrm from second copy, rebuild with --hydrate from segments alone,
    //    and restore offline without --second-copy.
    fs::remove_file(
        sc_path
            .join(SecondCopyKey::partition_dir_name(5))
            .join(MANIFEST_FILE),
    )
    .expect("remove remote manifest.zrm");
    let rebuilt_hydrated = tmp.path.join("rebuilt-hydrated");
    let reb2 = run_ctl(&[
        "archive",
        "rebuild",
        "--second-copy",
        s(&sc_path),
        "--dir",
        s(&rebuilt_hydrated),
        "--partition",
        "5",
        "--hydrate",
        "--json",
    ]);
    assert_eq!(
        reb2.status.code(),
        Some(0),
        "stderr: {}",
        text(&reb2.stderr)
    );
    let r2txt = text(&reb2.stdout);
    assert!(r2txt.contains("\"used_remote_manifest\":false"), "{r2txt}");
    assert!(r2txt.contains("\"hydrated\":true"), "{r2txt}");
    assert!(r2txt.contains("\"segments_hydrated\":70"), "{r2txt}");

    let out_hydrated = tmp.path.join("restored-hydrated.bin");
    let res2 = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&rebuilt_hydrated),
        "--from",
        "1",
        "--out",
        s(&out_hydrated),
    ]);
    assert_eq!(
        res2.status.code(),
        Some(0),
        "stderr: {}",
        text(&res2.stderr)
    );
    assert_eq!(
        decode_restored_stream(&fs::read(&out_hydrated).expect("read hydrated")),
        expected
    );
}

#[test]
fn verify_and_restore_reject_1tib_sparse_second_copy_object() {
    let tmp = TempDir::new("sparse-1tib");
    let arch_dir = tmp.sub("arch");
    let sc_dir = tmp.sub("sc");

    let cfg = fixed_cfg(0, 1, 0);
    let mut archive = open_std_archive(&arch_dir, cfg);
    for seq in 1..=3u64 {
        archive
            .append(Lsn(seq), Timestamp(seq * 10), &[seq as u8; 10])
            .expect("append");
    }
    archive.flush_segment().expect("flush");

    let sc = DirSecondCopy::open_local(&sc_dir).expect("open sc");
    let key = archive.copy_and_verify(Lsn(1), &sc).expect("copy");
    archive.evict_local(Lsn(1)).expect("evict");
    drop(archive);

    // Replace the remote segment file with a 1 TiB sparse file (0 data blocks).
    let obj_path = sc_dir.join(key.object_name());
    let f = OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&obj_path)
        .expect("open remote obj");
    f.set_len(1u64 << 40).expect("set_len 1 TiB sparse");
    f.sync_all().expect("sync sparse");
    drop(f);

    let verify_out = run_ctl(&[
        "--json",
        "archive",
        "verify",
        "--dir",
        s(&arch_dir),
        "--second-copy",
        s(&sc_dir),
    ]);
    assert_eq!(verify_out.status.code(), Some(1));
    let vtxt = text(&verify_out.stdout);
    assert_json_line(&vtxt);
    assert!(vtxt.contains("\"kind\":\"remote_mismatch\""), "{vtxt}");

    let restore_path = tmp.path.join("out.bin");
    let restore_out = run_ctl(&[
        "archive",
        "restore",
        "--dir",
        s(&arch_dir),
        "--second-copy",
        s(&sc_dir),
        "--from",
        "1",
        "--out",
        s(&restore_path),
    ]);
    assert_eq!(restore_out.status.code(), Some(1));
    assert!(!restore_path.exists());
}
