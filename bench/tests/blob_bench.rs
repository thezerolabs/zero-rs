//! Subprocess CLI integration tests for `zr-bench blob`.

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "zr-bench-blob-it-{label}-{}-{seq}",
            std::process::id()
        ));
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

fn bench_bin() -> &'static str {
    env!("CARGO_BIN_EXE_zr-bench")
}

#[test]
fn cli_blob_help_exits_zero() {
    let out = Command::new(bench_bin())
        .args(["blob", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("usage: zr-bench blob"));
    assert!(stdout.contains("--verify-on-read"));
    assert!(stdout.contains("--read-back"));
    assert!(stdout.contains("--max-open-reads"));
    assert!(stdout.contains("--matrix"));
}

#[test]
fn cli_blob_mode_all_and_option_toggles_succeed_and_clean_up() {
    let tmp = TempDir::new("all");
    let dir_arg = tmp.path.to_string_lossy().into_owned();

    let out = Command::new(bench_bin())
        .args([
            "blob",
            "--mode",
            "all",
            "--size",
            "2048",
            "--blobs",
            "6",
            "--count",
            "6",
            "--warmup",
            "1",
            "--threads",
            "2",
            "--verify-on-read",
            "on",
            "--read-back",
            "off",
            "--max-open-reads",
            "1",
            "--path",
            &dir_arg,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("blob write:"));
    assert!(stdout.contains("blob read-seq:"));
    assert!(stdout.contains("blob read-interleaved:"));
    assert!(stdout.contains("blob read-random:"));
    assert!(stdout.contains("verify_on_read=on"));
    assert!(stdout.contains("read_back=off"));
    assert!(stdout.contains("max_open_reads=1"));
    assert!(stdout.contains("p50="));
    assert!(stdout.contains("p99="));
    assert!(stdout.contains("p99.9="));
    assert!(stdout.contains("ops/s"));
    assert!(stdout.contains("MiB/s"));
    assert_eq!(fs::read_dir(&tmp.path).unwrap().count(), 0);
}

#[test]
fn cli_blob_matrix_runs_all_pairs_and_cleans_up() {
    let tmp = TempDir::new("matrix");
    let dir_arg = tmp.path.to_string_lossy().into_owned();

    let out = Command::new(bench_bin())
        .args([
            "blob", "--matrix", "--size", "1024", "--blobs", "5", "--count", "4", "--warmup", "1",
            "--path", &dir_arg,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("=== blob matrix: read_back (write) ==="));
    assert!(stdout.contains("=== blob matrix: max_open_reads (4-blob working set) ==="));
    assert!(stdout.contains("=== blob matrix: verify_on_read (SHA-256 on open) ==="));
    assert!(stdout.contains("compare write:"));
    assert!(stdout.contains("compare read-interleaved:"));
    assert!(stdout.contains("compare read-random:"));
    assert_eq!(fs::read_dir(&tmp.path).unwrap().count(), 0);
}

#[test]
fn cli_blob_rejects_invalid_options() {
    let cases: &[&[&str]] = &[
        &["blob", "--unknown"],
        &["blob", "--mode", "invalid"],
        &["blob", "--max-open-reads", "0"],
        &["blob", "--threads", "0"],
        &["blob", "--count", "0"],
        &["blob", "--path", ""],
        &["blob", "--verify-on-read", "maybe"],
        &["blob", "--read-back", "nope"],
    ];
    for &bad in cases {
        let out = Command::new(bench_bin()).args(bad).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "args {bad:?} unexpectedly succeeded"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("blob:"), "args {bad:?} stderr: {stderr}");
    }
}
