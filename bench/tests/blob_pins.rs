//! Smoke tests for `zr-bench blob-pins`.

use std::process::Command;

use zero_rs_bench::blob_pins::run_blob_pins;

#[test]
fn cli_blob_pins_help_exits_zero() {
    let out = Command::new(env!("CARGO_BIN_EXE_zr-bench"))
        .args(["blob-pins", "--help"])
        .output()
        .expect("zr-bench blob-pins --help ran");
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("usage: zr-bench blob-pins"));
    assert!(stdout.contains("--count"));
    assert!(stdout.contains("--batch"));
    assert!(stdout.contains("--windows"));
}

#[test]
fn blob_pins_has_constant_bytes_per_pin_across_quartiles() {
    let res = run_blob_pins(16_384, 256, 4, None).expect("blob-pins succeeded");
    assert_eq!(res.count, 16_384);
    assert_eq!(res.windows.len(), 4);
    assert!(
        res.last_vs_first_bytes_ratio <= 1.05,
        "expected constant bytes/pin across quartiles, got ratio {:.4} (first={:.2}, last={:.2})",
        res.last_vs_first_bytes_ratio,
        res.windows[0].bytes_per_pin,
        res.windows[3].bytes_per_pin,
    );
    // Only the first step creates pins-0000000000.log via .log.tmp; every later
    // step appends with 1 write and 1 sync and zero directory syncs.
    assert_eq!(res.io.pin_creates, 1);
    assert_eq!(res.io.pin_renames, 1);
    assert_eq!(res.io.dir_syncs, 1);
    assert_eq!(res.io.pin_writes, 16_384 / 256);
    assert_eq!(res.io.pin_syncs, 16_384 / 256);
}
