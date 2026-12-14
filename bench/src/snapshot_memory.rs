//! `zr-bench snapshot-memory`: what one partition's state costs in resident
//! memory with snapshots on and with them off (D594).
//!
//! The application keeps `--entries` values of `--value-bytes` bytes each in
//! a map. With snapshots on (`snapshot_every` above zero, 100,000 by default)
//! a background follower keeps a second copy of the state and applies every
//! fact to it, which is where docs/SIZING.md takes its factor `f_snap = 2`
//! from. Run the case once with `--snapshots on` and once with
//! `--snapshots off`, each in a process of its own, and compare what each
//! process grew by against the payload it holds.
//!
//! ```text
//! zr-bench snapshot-memory --snapshots on --entries 1000000 --value-bytes 256 --dir /path
//! ```
//!
//! `--dir` is the data directory, made by the run and removed at its end; it
//! must not exist. `--snapshot-every N` sets the interval when snapshots are
//! on. Resident memory is read from `/proc/self/status`, so the numbers exist
//! on Linux only.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use zr_core::{
    App, ApplyCtx, CodecCtx, CodecError, DecideCtx, DecodeOutcome, PartitionId, QueryCtx,
    SnapshotCtx,
};
use zr_runtime::{Outcome, Runtime};

use crate::Args;

/// Commands in flight at once while the state is filled.
const WINDOW: usize = 4096;
/// The longest wait for resident memory to settle after the fill.
const SETTLE_LIMIT: Duration = Duration::from_secs(120);

/// A map from a number to a value: the state whose cost is measured.
pub struct Kv;

impl App for Kv {
    type Command = Vec<u8>;
    type Query = ();
    type Fact = Vec<u8>;
    type Reply = ();
    type Answer = u64;
    type Rejection = ();
    type State = HashMap<u64, Vec<u8>>;

    fn init(&self, _partition: PartitionId) -> HashMap<u64, Vec<u8>> {
        HashMap::new()
    }

    fn decide(
        &self,
        _state: &HashMap<u64, Vec<u8>>,
        command: &Vec<u8>,
        _ctx: &DecideCtx<'_>,
        facts: &mut Vec<Vec<u8>>,
    ) -> Result<(), ()> {
        if command.len() < 8 {
            return Err(());
        }
        facts.push(command.clone());
        Ok(())
    }

    fn apply(&self, state: &mut HashMap<u64, Vec<u8>>, fact: &Vec<u8>, _ctx: &mut ApplyCtx<'_>) {
        let mut key = [0u8; 8];
        key.copy_from_slice(&fact[..8]);
        state.insert(u64::from_le_bytes(key), fact[8..].to_vec());
    }

    fn query(&self, state: &HashMap<u64, Vec<u8>>, _query: &(), _ctx: &QueryCtx<'_>) -> u64 {
        state.len() as u64
    }

    fn encode_fact(&self, fact: &Vec<u8>, _ctx: &CodecCtx<'_>, out: &mut Vec<u8>) {
        out.extend_from_slice(fact);
    }

    fn decode_fact(
        &self,
        bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<Vec<u8>>, CodecError> {
        Ok(DecodeOutcome::Value(bytes.to_vec()))
    }

    fn encode_reply(&self, _reply: &(), _ctx: &CodecCtx<'_>, _out: &mut Vec<u8>) {}

    fn decode_reply(
        &self,
        _bytes: &[u8],
        _ctx: &CodecCtx<'_>,
    ) -> Result<DecodeOutcome<()>, CodecError> {
        Ok(DecodeOutcome::Value(()))
    }

    fn snapshot(
        &self,
        state: &HashMap<u64, Vec<u8>>,
        _ctx: SnapshotCtx,
        out: &mut Vec<u8>,
    ) -> bool {
        out.extend_from_slice(&(state.len() as u64).to_le_bytes());
        for (key, value) in state {
            out.extend_from_slice(&key.to_le_bytes());
            out.extend_from_slice(&(value.len() as u32).to_le_bytes());
            out.extend_from_slice(value);
        }
        true
    }

    fn restore(
        &self,
        bytes: &[u8],
        _ctx: SnapshotCtx,
    ) -> Result<HashMap<u64, Vec<u8>>, CodecError> {
        let mut at = 0usize;
        let mut take = |n: usize| -> Result<&[u8], CodecError> {
            let part = bytes.get(at..at + n).ok_or_else(CodecError::unsupported)?;
            at += n;
            Ok(part)
        };
        let count = u64::from_le_bytes(take(8)?.try_into().map_err(|_| CodecError::unsupported())?);
        let mut state = HashMap::with_capacity(usize::try_from(count).unwrap_or(0).min(1 << 24));
        for _ in 0..count {
            let key =
                u64::from_le_bytes(take(8)?.try_into().map_err(|_| CodecError::unsupported())?);
            let len =
                u32::from_le_bytes(take(4)?.try_into().map_err(|_| CodecError::unsupported())?);
            state.insert(key, take(len as usize)?.to_vec());
        }
        Ok(state)
    }
}

/// A figure of the process's memory from `/proc/self/status`, in bytes:
/// `VmRSS` (resident now) or `VmHWM` (the most it has been resident).
fn status(field: &str) -> Option<u64> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let kb = status.lines().find_map(|line| {
        let rest = line.strip_prefix(field)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse::<u64>().ok()
    })?;
    Some(kb * 1024)
}

fn resident() -> Option<u64> {
    status("VmRSS")
}

/// The files under folders named `snap` below `dir`, and their bytes: the
/// snapshots the run wrote.
fn snapshot_files(dir: &Path) -> (u64, u64) {
    fn walk(dir: &Path, in_snap: bool, out: &mut (u64, u64)) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                walk(&path, in_snap || entry.file_name() == "snap", out);
            } else if in_snap {
                out.0 += 1;
                out.1 += meta.len();
            }
        }
    }
    let mut out = (0, 0);
    walk(dir, false, &mut out);
    out
}

/// Resident memory once it stops growing: sampled every second until two
/// samples in a row differ by less than half a percent, for at most
/// [`SETTLE_LIMIT`].
fn settled() -> Option<u64> {
    let start = Instant::now();
    let mut last = resident()?;
    let mut calm = 0;
    while start.elapsed() < SETTLE_LIMIT && calm < 2 {
        thread::sleep(Duration::from_secs(1));
        let now = resident()?;
        calm = if now.abs_diff(last) * 200 < last.max(1) {
            calm + 1
        } else {
            0
        };
        last = now;
    }
    Some(last)
}

fn mib(bytes: u64) -> f64 {
    bytes as f64 / (1024.0 * 1024.0)
}

/// Runs the case `snapshot-memory` with the options in `args`.
pub fn run(args: &Args) {
    let number = |name: &str, default: u64| -> u64 {
        args.get(name).map_or(default, |v| {
            v.replace('_', "")
                .parse()
                .unwrap_or_else(|_| panic!("--{name} {v}: not a number"))
        })
    };
    let snapshots = match args.get("snapshots") {
        None | Some("on") => true,
        Some("off") => false,
        Some(other) => panic!("--snapshots {other}: say on or off"),
    };
    let entries = number("entries", 1_000_000);
    let value_bytes = usize::try_from(number("value-bytes", 256)).expect("--value-bytes");
    let every = if snapshots {
        number("snapshot-every", 100_000)
    } else {
        0
    };
    let dir = PathBuf::from(
        args.get("dir")
            .expect("--dir: the data directory to make and remove"),
    );
    assert!(
        fs::symlink_metadata(&dir).is_err(),
        "--dir {}: must not exist",
        dir.display()
    );

    let before = resident();
    let runtime = Runtime::builder(Kv)
        .partitions(1)
        .configure(|cfg| {
            cfg.snapshot_every = every;
            cfg.snapshot_on_shutdown = false;
        })
        .dir(&dir)
        .start()
        .unwrap_or_else(|e| panic!("the runtime did not start: {e}"));
    let handle = runtime.handle();

    let filling = Instant::now();
    let mut pending = VecDeque::with_capacity(WINDOW);
    let mut refused = 0u64;
    for i in 0..entries {
        let mut command = Vec::with_capacity(8 + value_bytes);
        command.extend_from_slice(&i.to_le_bytes());
        command.resize(8 + value_bytes, (i % 251) as u8);
        pending.push_back(handle.command(&i.to_le_bytes()[..], command));
        if pending.len() >= WINDOW {
            let out = pending.pop_front().expect("a command in flight").wait();
            refused += u64::from(!matches!(out, Outcome::Accepted { .. }));
        }
    }
    while let Some(call) = pending.pop_front() {
        refused += u64::from(!matches!(call.wait(), Outcome::Accepted { .. }));
    }
    let fill_secs = filling.elapsed().as_secs_f64();
    let held = match handle.query(&0u64.to_le_bytes()[..], ()).wait() {
        Outcome::Answer { answer, .. } => answer,
        _ => panic!("the count query was not answered"),
    };
    let after = settled();
    let peak = status("VmHWM");
    let (snap_files, snap_bytes) = snapshot_files(&dir);
    drop(handle);
    drop(runtime);
    if let Err(e) = fs::remove_dir_all(&dir) {
        eprintln!("{}: not removed: {e}", dir.display());
    }

    let payload = held * (8 + value_bytes as u64);
    println!(
        "snapshot-memory: snapshots {} (snapshot_every {every}); {held} entries of {value_bytes} B \
         held ({refused} refused); filled in {fill_secs:.1} s; {snap_files} snapshot files, \
         {:.1} MiB",
        if snapshots { "on" } else { "off" },
        mib(snap_bytes),
    );
    match (before, after) {
        (Some(before), Some(after)) => {
            let grew = after.saturating_sub(before);
            println!(
                "resident before {:.1} MiB, after {:.1} MiB, grew {:.1} MiB; payload {:.1} MiB; \
                 grew/payload {:.2}; peak resident {}",
                mib(before),
                mib(after),
                mib(grew),
                mib(payload),
                grew as f64 / payload.max(1) as f64,
                peak.map_or("unknown".to_string(), |p| format!("{:.1} MiB", mib(p))),
            );
        }
        _ => println!("resident memory: unknown on this system (Linux only)"),
    }
}
