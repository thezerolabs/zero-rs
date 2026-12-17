//! `zr-bench state-restart`: cold-cache restart-to-serving benchmark for a
//! `disk_state` partition whose logical state exceeds its `BlockCache` by a
//! configurable `--ratio` (default `10×`, `docs/STATE_STORE.md` row 7).
//!
//! ```text
//! zr-bench state-restart [--ratio 10] [--cache-mib 16] [--table-mib 16]
//!                        [--value-bytes 1024] [--snapshot-every 100000]
//!                        [--tail-records 0] [--sync os|full] [--dir PATH]
//! ```
//!
//! Phase 1 populates a single-partition [`Runtime`] over `disk_state` with
//! `Shelf` key-value items totalling `ratio * cache_bytes`, waits for run
//! flushes to drain, and shuts down with `snapshot_on_shutdown = true` so the
//! checkpoint covers the full `ratio × cache` dataset. When `--tail-records N`
//! (`N > 0`) is requested, Phase 1b reopens with `snapshot_on_shutdown = false`
//! and appends `N` additional WAL commands without sealing a newer checkpoint.
//! Phase 2 constructs a fresh [`Runtime`] with a cold [`BlockCache`](zr_state::cache::BlockCache)
//! and cold engine table cache and measures:
//! - `open_and_replay_ms`: `Runtime::start()` (`DiskStore::open` checkpoint
//!   footer checks + post-checkpoint WAL tail replay), and
//! - `restart_to_serving_ms`: total wall-clock elapsed until the reopened
//!   partition answers both a cold read-modify-write command (`Command::Bump`
//!   missing the engine table and block cache) and a fresh write command
//!   (`Command::Put`).

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use zr_core::{Lsn, RefusalCode};
use zr_io::{StdDir, StdOptions, SyncMode};
use zr_runtime::{Call, DirStorage, Handle, Outcome, Runtime, RuntimeConfig};
use zr_state::merge::DeviceMeasureMode;
use zr_state::{DiskStoreConfig, Settings};
use zr_testkit::shelf::{Answer, Command, Query, Shelf};

/// Max concurrent pipelined commands during dataset population.
const FILL_WINDOW: usize = 128;

/// Options for `zr-bench state-restart`.
#[derive(Clone, Debug)]
pub struct StateRestartOptions {
    /// Ratio of logical state payload bytes to `BlockCache` size (`>= 1`).
    pub ratio: u64,
    /// `BlockCache` capacity in MiB (`>= 1`).
    pub cache_mib: u64,
    /// `DiskStore` memtable flush threshold in MiB (`>= 1`).
    pub table_mib: u64,
    /// Payload size per item in bytes (`>= 16`).
    pub value_bytes: usize,
    /// `snapshot_every` configured on the timed restart instance.
    pub snapshot_every: u64,
    /// Uncheckpointed WAL tail commands appended past the sealed checkpoint.
    pub tail_records: u64,
    /// Filesystem sync mode.
    pub sync: SyncMode,
    /// Optional explicit directory (created for the run and removed on exit).
    pub dir: Option<PathBuf>,
}

impl Default for StateRestartOptions {
    fn default() -> Self {
        Self {
            ratio: 10,
            cache_mib: 16,
            table_mib: 16,
            value_bytes: 1024,
            snapshot_every: 100_000,
            tail_records: 0,
            sync: SyncMode::Os,
            dir: None,
        }
    }
}

/// Measured result of a `state-restart` run.
#[derive(Clone, Debug)]
pub struct StateRestartResult {
    /// Logical state payload bytes stored at checkpoint boundary.
    pub checkpoint_state_bytes: u64,
    /// Configured `BlockCache` capacity in bytes.
    pub cache_bytes: u64,
    /// Number of items covered by the sealed checkpoint.
    pub checkpoint_items: u64,
    /// Uncheckpointed WAL tail commands replayed during restart.
    pub tail_records: u64,
    /// `.run` files present on disk before restart.
    pub run_files: u64,
    /// Total `.run` bytes on disk before restart.
    pub run_bytes: u64,
    /// Time spent inside `Runtime::start()` (checkpoint open + WAL replay).
    pub open_and_replay: Duration,
    /// Total time from restart initiation until cold read-modify-write + write
    /// commands are accepted and served.
    pub restart_to_serving: Duration,
    /// Process `VmRSS` right after serving resumes (Linux only).
    pub rss_bytes: Option<u64>,
    /// Process `VmHWM` peak resident memory (Linux only).
    pub hwm_bytes: Option<u64>,
}

fn usage_text() -> &'static str {
    "\
Usage:
  zr-bench state-restart [--ratio 10] [--cache-mib 16] [--table-mib 16]
                         [--value-bytes 1024] [--snapshot-every 100000]
                         [--tail-records 0] [--sync os|full] [--dir PATH]
"
}

fn proc_status_bytes(field: &str) -> Option<u64> {
    let text = fs::read_to_string("/proc/self/status").ok()?;
    let kb = text.lines().find_map(|line| {
        let rest = line.strip_prefix(field)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse::<u64>().ok()
    })?;
    Some(kb * 1024)
}

fn count_run_files(root: &Path) -> (u64, u64) {
    fn walk(dir: &Path, acc: &mut (u64, u64)) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                walk(&path, acc);
            } else if path.extension().and_then(|s| s.to_str()) == Some("run") {
                acc.0 += 1;
                acc.1 += meta.len();
            }
        }
    }
    let mut acc = (0, 0);
    walk(root, &mut acc);
    acc
}

fn item_key(idx: u64) -> Vec<u8> {
    format!("item-{idx:08}").into_bytes()
}

fn patterned_value(seed: u64, len: usize) -> Vec<u8> {
    let mut out = vec![((seed & 0x7f) as u8) | 0x40; len];
    let head = seed.to_le_bytes();
    let take = head.len().min(len);
    out[..take].copy_from_slice(&head[..take]);
    out
}

fn make_disk_config(table_bytes: u64, snapshot_every: u64, cache_bytes: u64) -> DiskStoreConfig {
    DiskStoreConfig {
        settings: Settings {
            block_size: 16 * 1024,
            table_bytes,
            snapshot_every,
            tier_ratio: 6,
            ..Settings::default()
        },
        stated_device_rate: Some(2_000_000_000),
        device_measure: DeviceMeasureMode::Never,
        block_cache_bytes: Some(cache_bytes),
        cache_account_bytes: cache_bytes,
        cache_shards: 16,
        log_reserve_bytes: 0,
        ..DiskStoreConfig::default()
    }
}

fn tune_runtime(
    cfg: &mut RuntimeConfig,
    table_bytes: u64,
    snapshot_every: u64,
    cache_bytes: u64,
    snapshot_on_shutdown: bool,
) {
    cfg.snapshot_every = snapshot_every;
    cfg.snapshot_on_shutdown = snapshot_on_shutdown;
    cfg.publish_gap = Duration::from_millis(2);
    cfg.publish_floor = Duration::from_millis(1);
    cfg.follower_idle = Duration::from_millis(1);
    cfg.engine.state_table_bytes = (cache_bytes as usize).max(4 << 20);
    cfg.engine.pin_bytes = 0;
    cfg.disk_state = Some(make_disk_config(table_bytes, snapshot_every, cache_bytes));
}

fn submit_put_with_retry(handle: &Handle<Shelf>, idx: u64, value: &[u8]) -> Call<Outcome<Shelf>> {
    let key = item_key(idx);
    handle.command(
        key.clone(),
        Command::Put {
            item: key,
            value: value.to_vec(),
        },
    )
}

fn drain_one(
    handle: &Handle<Shelf>,
    idx: u64,
    call: Call<Outcome<Shelf>>,
    value_len: usize,
) -> Lsn {
    match call.wait() {
        Outcome::Accepted { position, .. } => position.lsn,
        Outcome::Refused(r) if r.code == RefusalCode::Overloaded => loop {
            thread::sleep(Duration::from_millis(2));
            let val = patterned_value(1_000 + idx, value_len);
            match submit_put_with_retry(handle, idx, &val).wait() {
                Outcome::Accepted { position, .. } => return position.lsn,
                Outcome::Refused(r2) if r2.code == RefusalCode::Overloaded => continue,
                other => panic!("unexpected retry outcome for item {idx}: {other:?}"),
            }
        },
        other => panic!("unexpected outcome for item {idx}: {other:?}"),
    }
}

fn populate_range(handle: &Handle<Shelf>, start_idx: u64, end_idx: u64, value_len: usize) -> Lsn {
    let mut pending: VecDeque<(u64, Call<Outcome<Shelf>>)> = VecDeque::with_capacity(FILL_WINDOW);
    let mut last_lsn = Lsn::ZERO;
    for idx in start_idx..end_idx {
        let val = patterned_value(1_000 + idx, value_len);
        pending.push_back((idx, submit_put_with_retry(handle, idx, &val)));
        if pending.len() >= FILL_WINDOW {
            let (done_idx, call) = pending.pop_front().expect("in-flight command");
            last_lsn = drain_one(handle, done_idx, call, value_len);
        }
    }
    while let Some((done_idx, call)) = pending.pop_front() {
        last_lsn = drain_one(handle, done_idx, call, value_len);
    }
    last_lsn
}

/// Executes the `state-restart` benchmark and returns the measured timings.
pub fn run_benchmark(opts: &StateRestartOptions) -> Result<StateRestartResult, String> {
    if opts.ratio == 0 {
        return Err("--ratio must be >= 1".to_string());
    }
    if opts.cache_mib == 0 {
        return Err("--cache-mib must be >= 1".to_string());
    }
    if opts.table_mib == 0 {
        return Err("--table-mib must be >= 1".to_string());
    }
    if opts.value_bytes < 16 {
        return Err("--value-bytes must be >= 16".to_string());
    }
    if opts.snapshot_every == 0 {
        return Err("--snapshot-every must be >= 1".to_string());
    }

    if opts.tail_records >= opts.snapshot_every {
        return Err(format!(
            "--tail-records ({}) must be < --snapshot-every ({}) so tail writes remain uncheckpointed",
            opts.tail_records, opts.snapshot_every
        ));
    }

    let cache_bytes = opts.cache_mib * (1024 * 1024);
    let table_bytes = opts.table_mib * (1024 * 1024);
    let target_state_bytes = cache_bytes
        .checked_mul(opts.ratio)
        .ok_or_else(|| "state size overflow".to_string())?;
    let val_u64 = opts.value_bytes as u64;
    let min_items = target_state_bytes.div_ceil(val_u64);
    let checkpoint_items = if opts.tail_records == 0 {
        min_items
    } else {
        min_items.div_ceil(opts.snapshot_every) * opts.snapshot_every
    };
    let checkpoint_state_bytes = checkpoint_items * val_u64;

    let temp_default = if opts.dir.is_none() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Some(std::env::temp_dir().join(format!(
            "zr-bench-state-restart-{}-{nanos}",
            std::process::id()
        )))
    } else {
        None
    };
    let root = opts
        .dir
        .clone()
        .unwrap_or_else(|| temp_default.clone().expect("temp dir"));
    if fs::symlink_metadata(&root).is_ok() {
        return Err(format!("--dir {} must not already exist", root.display()));
    }

    let std_opts = StdOptions {
        sync: opts.sync,
        ..StdOptions::default()
    };

    let res = (|| -> Result<StateRestartResult, String> {
        // Phase 1: Fill `checkpoint_items` (`>= ratio * cache_bytes`), ensure the
        // checkpoint boundary at `checkpoint_items` is sealed, and optionally
        // append `tail_records` (`< snapshot_every`) uncheckpointed WAL commands.
        let seal_on_shutdown = opts.tail_records == 0;
        let dir1 = StdDir::open(&root, std_opts)
            .map_err(|e| format!("failed to open {}: {e}", root.display()))?;
        let rt1 = Runtime::builder(Shelf::new())
            .partitions(1)
            .configure(|cfg| {
                tune_runtime(
                    cfg,
                    table_bytes,
                    opts.snapshot_every,
                    cache_bytes,
                    seal_on_shutdown,
                );
            })
            .storage(DirStorage::new(dir1))
            .start()
            .map_err(|e| format!("phase-1 runtime start failed: {e}"))?;
        let handle1 = rt1.handle();
        let cp_lsn = populate_range(&handle1, 0, checkpoint_items, opts.value_bytes);
        let _ = handle1
            .reader(0)
            .ok_or_else(|| "missing reader(0)".to_string())?
            .wait(cp_lsn, Duration::from_secs(120))
            .map_err(|e| format!("reader wait at checkpoint failed: {e:?}"))?;
        if opts.tail_records > 0 {
            let seal_deadline = Instant::now() + Duration::from_secs(120);
            while !rt1
                .disk_store_health(0)
                .is_some_and(|h| h.sealed_frontier > 0 && h.frozen_tables == 0)
            {
                if Instant::now() >= seal_deadline {
                    return Err("timed out waiting for checkpoint boundary seal".to_string());
                }
                thread::sleep(Duration::from_millis(5));
            }
            let _ = populate_range(
                &handle1,
                checkpoint_items,
                checkpoint_items + opts.tail_records,
                opts.value_bytes,
            );
        }
        drop(handle1);
        rt1.shutdown();

        let (run_files, run_bytes) = count_run_files(&root);

        // Phase 2: Cold-cache restart + cold command serving timer.
        let dir2 = StdDir::open(&root, std_opts)
            .map_err(|e| format!("failed to open {} for cold restart: {e}", root.display()))?;
        let t_restart = Instant::now();
        let rt2 = Runtime::builder(Shelf::new())
            .partitions(1)
            .configure(|cfg| {
                tune_runtime(cfg, table_bytes, opts.snapshot_every, cache_bytes, false);
            })
            .storage(DirStorage::new(dir2))
            .start()
            .map_err(|e| format!("cold restart runtime start failed: {e}"))?;
        let open_and_replay = t_restart.elapsed();

        let handle2 = rt2.handle();
        let cold_key = item_key(5.min(checkpoint_items - 1));
        match handle2
            .command(
                cold_key.clone(),
                Command::Bump {
                    item: cold_key.clone(),
                },
            )
            .wait()
        {
            Outcome::Accepted { reply, .. } => {
                let expected = 1_000 + 5.min(checkpoint_items - 1);
                if reply != expected {
                    return Err(format!(
                        "cold Bump reply mismatch: expected {expected}, got {reply}"
                    ));
                }
            }
            other => {
                return Err(format!(
                    "cold Bump after restart was not Accepted: {other:?}"
                ));
            }
        }

        let fresh_idx = checkpoint_items + opts.tail_records;
        let fresh_key = item_key(fresh_idx);
        let fresh_val = patterned_value(1_000 + fresh_idx, opts.value_bytes);
        match handle2
            .command(
                fresh_key.clone(),
                Command::Put {
                    item: fresh_key.clone(),
                    value: fresh_val.clone(),
                },
            )
            .wait()
        {
            Outcome::Accepted { .. } => {}
            other => {
                return Err(format!(
                    "cold Put after restart was not Accepted: {other:?}"
                ));
            }
        }
        let restart_to_serving = t_restart.elapsed();

        // Sanity-verify tail and cold query visibility.
        if opts.tail_records > 0 {
            let tail_probe = item_key(checkpoint_items + opts.tail_records - 1);
            match handle2
                .query(tail_probe.clone(), Query::Item(tail_probe.clone()))
                .wait()
            {
                Outcome::Answer {
                    answer: Answer::Value(Some(v)),
                    ..
                } => {
                    let want = patterned_value(
                        1_000 + checkpoint_items + opts.tail_records - 1,
                        opts.value_bytes,
                    );
                    if v != want {
                        return Err("replayed WAL tail value mismatch after restart".to_string());
                    }
                }
                other => {
                    return Err(format!(
                        "replayed WAL tail query failed after restart: {other:?}"
                    ));
                }
            }
        }

        let rss_bytes = proc_status_bytes("VmRSS");
        let hwm_bytes = proc_status_bytes("VmHWM");
        drop(handle2);
        rt2.shutdown();

        Ok(StateRestartResult {
            checkpoint_state_bytes,
            cache_bytes,
            checkpoint_items,
            tail_records: opts.tail_records,
            run_files,
            run_bytes,
            open_and_replay,
            restart_to_serving,
            rss_bytes,
            hwm_bytes,
        })
    })();

    let _ = fs::remove_dir_all(&root);
    res
}

/// CLI entry point for `zr-bench state-restart`.
pub fn run_cli<I: IntoIterator<Item = String>>(args: I) -> i32 {
    let mut opts = StateRestartOptions::default();
    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print!("{}", usage_text());
                return 0;
            }
            "--ratio" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --ratio");
                    return 2;
                };
                let Ok(n) = v.replace('_', "").parse::<u64>() else {
                    eprintln!("invalid --ratio: {v}");
                    return 2;
                };
                opts.ratio = n;
            }
            "--cache-mib" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --cache-mib");
                    return 2;
                };
                let Ok(n) = v.replace('_', "").parse::<u64>() else {
                    eprintln!("invalid --cache-mib: {v}");
                    return 2;
                };
                opts.cache_mib = n;
            }
            "--table-mib" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --table-mib");
                    return 2;
                };
                let Ok(n) = v.replace('_', "").parse::<u64>() else {
                    eprintln!("invalid --table-mib: {v}");
                    return 2;
                };
                opts.table_mib = n;
            }
            "--value-bytes" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --value-bytes");
                    return 2;
                };
                let Ok(n) = v.replace('_', "").parse::<usize>() else {
                    eprintln!("invalid --value-bytes: {v}");
                    return 2;
                };
                opts.value_bytes = n;
            }
            "--snapshot-every" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --snapshot-every");
                    return 2;
                };
                let Ok(n) = v.replace('_', "").parse::<u64>() else {
                    eprintln!("invalid --snapshot-every: {v}");
                    return 2;
                };
                opts.snapshot_every = n;
            }
            "--tail-records" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --tail-records");
                    return 2;
                };
                let Ok(n) = v.replace('_', "").parse::<u64>() else {
                    eprintln!("invalid --tail-records: {v}");
                    return 2;
                };
                opts.tail_records = n;
            }
            "--sync" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --sync");
                    return 2;
                };
                opts.sync = match v.as_str() {
                    "os" => SyncMode::Os,
                    "full" => SyncMode::Full,
                    _ => {
                        eprintln!("invalid --sync {v}; expected os or full");
                        return 2;
                    }
                };
            }
            "--dir" => {
                let Some(v) = it.next() else {
                    eprintln!("missing value for --dir");
                    return 2;
                };
                opts.dir = Some(PathBuf::from(v));
            }
            other => {
                eprintln!("unknown argument: {other}\n{}", usage_text());
                return 2;
            }
        }
    }

    match run_benchmark(&opts) {
        Ok(r) => {
            let actual_ratio = r.checkpoint_state_bytes as f64 / r.cache_bytes as f64;
            let open_ms = r.open_and_replay.as_secs_f64() * 1_000.0;
            let serve_ms = r.restart_to_serving.as_secs_f64() * 1_000.0;
            println!(
                "state-restart: ratio={actual_ratio:.2}x state_mib={:.2} cache_mib={:.2} checkpoint_items={} tail_records={} runs={} ({:.2} MiB)",
                r.checkpoint_state_bytes as f64 / (1024.0 * 1024.0),
                r.cache_bytes as f64 / (1024.0 * 1024.0),
                r.checkpoint_items,
                r.tail_records,
                r.run_files,
                r.run_bytes as f64 / (1024.0 * 1024.0),
            );
            println!(
                "  open_and_replay_ms={open_ms:.2} restart_to_serving_ms={serve_ms:.2} target_ms=2000.00 status={}",
                if serve_ms < 2_000.0 {
                    "within_target"
                } else {
                    "above_target"
                },
            );
            if let (Some(rss), Some(hwm)) = (r.rss_bytes, r.hwm_bytes) {
                println!(
                    "  vm_rss_mib={:.2} vm_hwm_mib={:.2}",
                    rss as f64 / (1024.0 * 1024.0),
                    hwm as f64 / (1024.0 * 1024.0),
                );
            }
            0
        }
        Err(err) => {
            eprintln!("state-restart failed: {err}");
            1
        }
    }
}
