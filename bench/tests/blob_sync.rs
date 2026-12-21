//! Tests for `zr-bench blob-sync` (`SeededBlobDir` + real `FileBlobStore` +
//! `BlobCopier` convergence to `BlobOutput::Whole`).

use std::process::Command;

use zero_rs_bench::blob_sync::run_blob_sync;

#[test]
fn cli_blob_sync_help_exits_zero() {
    let out = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args(["blob-sync", "--help"])
        .output()
        .expect("zr-bench blob-sync --help ran");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("usage: zr-bench blob-sync"));
    assert!(stdout.contains("--counts"));
}

#[test]
fn blob_sync_reaches_whole_in_256_dir_list_calls() {
    for count in [10_000usize, 100_000usize] {
        let res = run_blob_sync(count, 256).expect("blob-sync succeeded");
        assert!(res.reached_whole, "count={count}: did not reach Whole");
        assert_eq!(res.count, count);
        assert!(res.list_pages > 0, "count={count}: expected List pages");
        assert_eq!(
            res.dir_list_calls, 256,
            "count={count}: expected exactly 256 Dir::list() calls during sync, got {} (root={}, shard={})",
            res.dir_list_calls, res.root_list_calls, res.shard_list_calls
        );
    }
}
