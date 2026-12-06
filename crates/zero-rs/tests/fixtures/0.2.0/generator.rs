//! Writes the data directory of the upgrade fixtures with zero-rs 0.2.0, and
//! has zero-rs 0.2.0 read a data directory back.
//!
//! This file is built against the release, not against the workspace that
//! keeps it: `make.sh`, beside it, copies a tree of the tag `v0.2.0`, adds
//! this file there as the example `upgrade_fixtures` of the `zero-rs`
//! crate, and builds it with the features `sinks` and `testkit`. Cargo does
//! not take it for a target of this workspace, as it lies two directories
//! below `tests/` and is not named `main.rs`.
//!
//! ```text
//! upgrade_fixtures write <new data directory> <directory for the records>
//! upgrade_fixtures read <data directory> [<what its writer read from it>]
//! ```
//!
//! `write` runs the sample ledger in this process, with no client and no
//! server, over a data directory that holds every store 0.2.0 can write
//! there: the partition count, each partition's log in segments of the
//! smallest size and its snapshots, a map view in a directory per
//! partition, a file blob store, and one JSON Lines sink for every
//! partition. It sends a fixed list of commands in two runs of the runtime.
//! The first takes snapshots, and goes on until the log has been released
//! from its start; the second takes none, so that the commands it sends are
//! in the log alone. Each run stops cleanly. It then writes three records:
//! `commands.txt` (each command and what it was answered),
//! `expected.txt` (what the stores hold, as 0.2.0 answered for it), and
//! `read-by-0.2.0.txt` (what `read` gives for a copy of the directory). It
//! fails if the directory does not have the shape the fixtures are for.
//!
//! `read` opens each store of a data directory on its own, as 0.2.0 does,
//! and prints one line for each: what it read, or the error it gave, so that
//! a store this release refuses does not hide what it makes of the others.
//! It changes what it opens (a log is given a segment ahead, a sink cuts a
//! torn end), so it is run on a copy. Given the lines in which a later build
//! wrote what it read from the directory (the upgrade test of the `zero-rs`
//! crate writes them), it also compares each store it read with them, and
//! fails if one differs: a store this release opens and reads otherwise
//! than its writer is misread, where one it refuses is not. Last, it opens
//! another copy with a runtime of this release, as an application would,
//! with every store but the sink, and prints whether it opened or what it
//! refused with; given the lines, it asks the runtime for each balance in
//! them, and fails if one differs.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs::blob::{BlobConfig, FileBlobStore};
use zero_rs::engine::Core;
use zero_rs::io::{Dir, StdDir, StdOptions};
use zero_rs::sinks::{JsonlConfig, JsonlSink, Shared};
use zero_rs::store::{DEFAULT_KEEP, FileSnapshotStore, FileViewStore, ViewConfig};
use zero_rs::testkit::Ledger;
use zero_rs::testkit::ledger::{Answer, Fact, Query, State};
use zero_rs::wal::{Wal, WalConfig};
use zero_rs::{
    App, BlobRef, BlobStore, DirStorage, EngineConfig, Handle, IdemKey, Log, Lsn, Outcome,
    PartitionId, Projection, Runtime, Sink, SnapshotStore, Storage, StoreError, Timestamp,
    ViewBatch, ViewStore, hash64,
};

/// The number of partitions.
const PARTITIONS: u32 = 2;
/// The size of a log segment: the smallest a log takes.
const SEGMENT: u64 = 4096;
/// A snapshot every this many records, in the first run.
const SNAPSHOT_EVERY: u64 = 40;
/// The name of the view, which is also the name of its files.
const VIEW: &str = "balances";
/// The journal of the view is compacted once it holds this many bytes, so
/// that the directory holds a base file and a journal after it.
const VIEW_COMPACT_BYTES: u64 = 4096;
/// The name of the sink, which begins each of its files' names.
const SINK: &str = "facts";
/// A file of the sink is closed at this size, so that there are several and
/// the newest one's header lists both partitions.
const SINK_FILE_BYTES: u64 = 8192;
/// The blobs stored: the length of each and the seed of its bytes, by run.
const BLOBS: [(u32, usize, u64); 4] = [(1, 1, 1), (1, 4096, 2), (1, 70_000, 3), (2, 300, 4)];
/// How long a wait for the followers may take before the run fails.
const WAIT: Duration = Duration::from_secs(60);

/// The view: for each account, its last deposit or withdrawal and the
/// position of its record. A withdrawal of nothing removes the account.
///
/// It keeps nothing between facts, so a fact given again asks for the same
/// change. The test of this build has the same projection.
struct Balances;

impl Projection<Ledger> for Balances {
    fn name(&self) -> &str {
        VIEW
    }

    fn project(&mut self, lsn: Lsn, _at: Timestamp, key: &[u8], fact: &Fact, out: &mut ViewBatch) {
        match fact {
            Fact::Deposited(amount) => out.put(key, format!("deposited {amount} at {}", lsn.0)),
            Fact::Withdrawn(0) => out.delete(key),
            Fact::Withdrawn(amount) => out.put(key, format!("withdrew {amount} at {}", lsn.0)),
            _ => {}
        }
    }
}

/// The bytes of a blob: a xorshift sequence from `seed`.
fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// A digest of a run of records: each record's position and bytes, chained.
fn digest(records: &[(Lsn, Vec<u8>)]) -> u64 {
    let mut d = 0u64;
    for (lsn, payload) in records {
        let mut buf = Vec::with_capacity(16 + payload.len());
        buf.extend_from_slice(&d.to_le_bytes());
        buf.extend_from_slice(&lsn.0.to_le_bytes());
        buf.extend_from_slice(payload);
        d = hash64(&buf);
    }
    d
}

fn text(e: impl Display) -> String {
    e.to_string()
}

fn std_dir(path: &Path) -> Result<Arc<dyn Dir>, StoreError> {
    let dir: Arc<dyn Dir> = StdDir::open(path, StdOptions::default()).map_err(StoreError::Io)?;
    Ok(dir)
}

fn view_config() -> ViewConfig {
    ViewConfig {
        compact_min_bytes: VIEW_COMPACT_BYTES,
        ..ViewConfig::default()
    }
}

fn sink_config(dir: &Path) -> JsonlConfig {
    let mut config = JsonlConfig::new(dir.join("sink"));
    config.name = SINK.to_string();
    config.max_file_bytes = SINK_FILE_BYTES;
    config
}

fn partition_dir(dir: &Path, partition: PartitionId) -> PathBuf {
    dir.join(format!("p{partition:04}"))
}

/// One command to send.
struct Step {
    key: String,
    idem: Option<u128>,
    name: &'static str,
    body: String,
}

fn step(key: &str, name: &'static str, body: impl Display) -> Step {
    Step {
        key: key.to_string(),
        idem: None,
        name,
        body: body.to_string(),
    }
}

fn accounts() -> impl Iterator<Item = String> {
    (0..12).map(|a| format!("acct-{a:02}"))
}

/// The commands of the first run. Accounts named `early-` are used only at
/// its start, so by its end their records have been released and their
/// balances are in the snapshots alone.
fn first_run() -> Vec<Step> {
    let mut steps = Vec::new();
    for e in 0..4u64 {
        let key = format!("early-{e}");
        steps.push(step(&key, "deposit", 1000 + e));
        steps.push(step(&key, "withdraw", 1));
    }
    steps.push(step("gone-0", "deposit", 5));
    steps.push(step("gone-0", "withdraw", 0));
    for i in 0..360u64 {
        let key = format!("acct-{:02}", i % 12);
        if i % 17 == 3 {
            steps.push(Step {
                idem: Some((1 << 120) + u128::from(i)),
                ..step(&key, "deposit", i % 97 + 1)
            });
        } else if i % 9 == 8 {
            steps.push(step(&key, "pad", 1 + i * 37 % 200));
        } else if i % 29 == 28 {
            steps.push(step(&key, "withdraw", 0));
        } else if i % 11 == 10 {
            steps.push(step(&key, "withdraw", i % 50));
        } else if i % 23 == 5 {
            // A reminder an hour away, forgotten at once: its facts are
            // in the log, and no timer is left to fire later.
            steps.push(step(&key, "remind", format!("{i} 3600000 note-{i}")));
            steps.push(step(&key, "forget", i));
        } else {
            steps.push(step(&key, "deposit", i % 97 + 1));
        }
    }
    // The last record of each partition changes the view, so that the view
    // records it as its checkpoint.
    for key in accounts() {
        steps.push(step(&key, "deposit", 1));
    }
    steps
}

/// The commands of the second run, which takes no snapshots.
fn second_run() -> Vec<Step> {
    let mut steps = Vec::new();
    steps.push(step("gone-1", "deposit", 5));
    steps.push(step("gone-1", "withdraw", 0));
    for i in 0..40u64 {
        let key = format!("acct-{:02}", i * 5 % 12);
        if i == 13 {
            steps.push(step(
                &key,
                "remind",
                format!("{} 3600000 later-{i}", 1000 + i),
            ));
            steps.push(step(&key, "forget", 1000 + i));
        } else if i == 21 {
            // Turned down: no record.
            steps.push(step(&key, "withdraw", 1_000_000_000_000u64));
        } else if i % 10 == 4 {
            steps.push(Step {
                idem: Some((2 << 120) + u128::from(i)),
                ..step(&key, "deposit", i + 1)
            });
        } else if i % 7 == 2 {
            steps.push(step(&key, "pad", 1 + i * 53 % 300));
        } else if i % 6 == 5 {
            steps.push(step(&key, "withdraw", i % 7));
        } else {
            steps.push(step(&key, "deposit", i + 1));
        }
    }
    for key in accounts() {
        steps.push(step(&key, "deposit", 2));
    }
    steps
}

/// What the runs learn as they go.
#[derive(Default)]
struct Seen {
    commands: Vec<String>,
    once: Vec<String>,
    last: BTreeMap<PartitionId, Lsn>,
    positions: BTreeMap<String, Vec<Lsn>>,
    keys: BTreeSet<String>,
    blobs: Vec<(BlobRef, u64)>,
}

fn start(dir: &Path, snapshot_every: u64) -> Result<(Runtime<Ledger>, Shared<JsonlSink>), String> {
    let storage = DirStorage::open(dir).map_err(text)?.segment_size(SEGMENT);
    let sink = Shared::new(JsonlSink::open(sink_config(dir)).map_err(text)?);
    let blobs = FileBlobStore::open(
        std_dir(&dir.join("blobs")).map_err(text)?,
        BlobConfig::default(),
    )
    .map_err(text)?;
    let views = dir.join("views");
    let shared = sink.clone();
    let runtime = Runtime::builder(Ledger)
        .partitions(PARTITIONS)
        .configure(|c| {
            c.snapshot_every = snapshot_every;
            c.snapshot_on_shutdown = false;
        })
        .storage(storage)
        .blobs(blobs)
        .view(move |partition| {
            let store =
                FileViewStore::open(std_dir(&partition_dir(&views, partition))?, view_config())?;
            let projection: Box<dyn Projection<Ledger>> = Box::new(Balances);
            let store: Box<dyn ViewStore> = Box::new(store);
            Ok((projection, store))
        })
        .sink(move |_| Box::new(shared.clone()))
        .start()
        .map_err(text)?;
    Ok((runtime, sink))
}

fn send(handle: &Handle<Ledger>, run: u32, steps: &[Step], seen: &mut Seen) -> Result<(), String> {
    for s in steps {
        let command = Ledger
            .decode_command(s.name, s.body.as_bytes())
            .map_err(text)?;
        let key = s.key.clone().into_bytes();
        let call = match s.idem {
            Some(idem) => handle.command_once(key, IdemKey(idem), command),
            None => handle.command(key, command),
        };
        let said = match call.wait() {
            Outcome::Accepted {
                position,
                reply,
                duplicate,
            } => {
                if duplicate {
                    return Err(format!("{} {}: answered as a repeat", s.key, s.name));
                }
                let last = seen.last.entry(position.partition).or_insert(Lsn(0));
                *last = (*last).max(position.lsn);
                seen.positions
                    .entry(s.key.clone())
                    .or_default()
                    .push(position.lsn);
                if let Some(idem) = s.idem {
                    seen.once.push(format!(
                        "once {} {idem:032x} {} {} {} {} {}",
                        s.key, s.name, s.body, reply.0, position.partition, position.lsn.0
                    ));
                }
                format!(
                    "accepted at {}:{}, balance {}",
                    position.partition, position.lsn.0, reply.0
                )
            }
            Outcome::Rejected(rejection) => format!("rejected: {rejection:?}"),
            Outcome::Refused(refusal) => return Err(format!("{}: refused: {refusal}", s.key)),
            _ => return Err(format!("{}: an outcome a command does not have", s.key)),
        };
        seen.keys.insert(s.key.clone());
        let idem = match s.idem {
            Some(idem) => format!("{idem:032x}"),
            None => "-".to_string(),
        };
        seen.commands.push(format!(
            "{run} {} {idem} {} {} -> {said}",
            s.key, s.name, s.body
        ));
    }
    Ok(())
}

fn store_blobs(handle: &Handle<Ledger>, run: u32, seen: &mut Seen) -> Result<(), String> {
    for (r, len, seed) in BLOBS {
        if r != run {
            continue;
        }
        let blob = handle.store_blob(pattern(len, seed)).wait().map_err(text)?;
        seen.blobs.push((blob, seed));
    }
    Ok(())
}

/// Waits for `done`, looking every few milliseconds, for at most [`WAIT`].
fn wait_for(what: &str, mut done: impl FnMut() -> Result<bool, String>) -> Result<(), String> {
    let start = Instant::now();
    while !done()? {
        if start.elapsed() > WAIT {
            return Err(format!("{what}: not within {WAIT:?}"));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

/// Whether the view and the sink have every record up to the last one sent.
fn followed(
    handle: &Handle<Ledger>,
    sink: &Shared<JsonlSink>,
    seen: &Seen,
) -> Result<bool, String> {
    let view = handle.view(VIEW).ok_or("the runtime has no view")?;
    for (&partition, &last) in &seen.last {
        if view.checkpoint(partition).map_err(text)? < last {
            return Ok(false);
        }
        let at = sink
            .with(|s| s.position(partition))
            .map_err(text)?
            .map_err(text)?;
        if at < last {
            return Ok(false);
        }
    }
    Ok(true)
}

fn write(dir: &Path, records: &Path) -> Result<(), String> {
    if dir.exists() {
        return Err(format!("{}: is there already", dir.display()));
    }
    let mut seen = Seen::default();

    // The first run: snapshots, and a log released from its start.
    let (runtime, sink) = start(dir, SNAPSHOT_EVERY)?;
    let handle = runtime.handle();
    send(&handle, 1, &first_run(), &mut seen)?;
    store_blobs(&handle, 1, &mut seen)?;
    wait_for("the view and the sink follow the first run", || {
        followed(&handle, &sink, &seen)
    })?;
    wait_for("the log is released from its start", || {
        Ok((0..PARTITIONS).all(|p| {
            !partition_dir(dir, p)
                .join("log")
                .join("0000000001.seg")
                .exists()
        }))
    })?;
    drop(handle);
    runtime.shutdown();
    drop(sink);

    // The second run: no snapshots, so its records are in the log alone.
    let (runtime, sink) = start(dir, 0)?;
    let handle = runtime.handle();
    send(&handle, 2, &second_run(), &mut seen)?;
    store_blobs(&handle, 2, &mut seen)?;
    wait_for("the view and the sink follow the second run", || {
        followed(&handle, &sink, &seen)
    })?;

    // What 0.2.0 answers for the directory, before it stops.
    let mut expected = vec![
        "# What zero-rs 0.2.0 answered for the data directory beside this file.".to_string(),
        format!("partitions {PARTITIONS}"),
        format!("segment-size {SEGMENT}"),
    ];
    for key in &seen.keys {
        let partition = handle.partition_of(key.as_bytes());
        let balance = answer(&handle, key, Query::Balance)?;
        expected.push(format!("account {key} {partition} {balance}"));
    }
    for partition in 0..PARTITIONS {
        let key = seen
            .keys
            .iter()
            .find(|key| handle.partition_of(key.as_bytes()) == partition)
            .ok_or("a partition with no account")?;
        expected.push(format!(
            "total {partition} {}",
            answer(&handle, key, Query::Total)?
        ));
        let last = seen
            .last
            .get(&partition)
            .ok_or("a partition with no record")?;
        expected.push(format!("last {partition} {}", last.0));
    }
    let view = handle.view(VIEW).ok_or("the runtime has no view")?;
    for partition in 0..PARTITIONS {
        let checkpoint = view.checkpoint(partition).map_err(text)?;
        expected.push(format!("view {partition} {}", checkpoint.0));
        let mut entries = Vec::new();
        view.scan(partition, b"", |key, value| {
            entries.push(format!(
                "entry {partition} {} {}",
                String::from_utf8_lossy(key),
                String::from_utf8_lossy(value)
            ));
            true
        })
        .map_err(text)?;
        expected.extend(entries);
    }
    for (blob, seed) in &seen.blobs {
        let bytes = handle.load_blob(*blob).wait().map_err(text)?;
        if bytes[..] != pattern(blob.len as usize, *seed)[..] {
            return Err(format!("blob {}: read back other bytes", blob.hex()));
        }
        expected.push(format!("blob {} {} {seed}", blob.hex(), blob.len));
    }
    for partition in 0..PARTITIONS {
        let at = sink
            .with(|s| s.position(partition))
            .map_err(text)?
            .map_err(text)?;
        expected.push(format!("sink {partition} {}", at.0));
    }
    for key in seen.keys.iter().filter(|key| key.starts_with("early-")) {
        expected.push(format!("early {key}"));
    }
    expected.extend(seen.once.iter().cloned());
    drop(view);
    drop(handle);
    runtime.shutdown();
    drop(sink);

    // What 0.2.0 reads back from a copy, and the shape the fixtures need.
    let copy = records.join("read-copy");
    if copy.exists() {
        fs::remove_dir_all(&copy).map_err(text)?;
    }
    copy_dir(dir, &copy)?;
    let read = read_all(&copy);
    fs::remove_dir_all(&copy).map_err(text)?;
    for partition in 0..PARTITIONS {
        let log = read.logs.get(&partition).ok_or("a log was not read")?;
        let last = seen.last[&partition];
        if log.last != last {
            return Err(format!(
                "p{partition}: the log ends at {}, not {}",
                log.last.0, last.0
            ));
        }
        let segments = segments(dir, partition)?;
        if segments.len() < 3 || segments[0] == 1 {
            return Err(format!(
                "p{partition}: segments {segments:?}; the fixture needs several, released from the start"
            ));
        }
        let snapshot = read
            .snapshots
            .get(&partition)
            .ok_or("a partition with no snapshot")?;
        if *snapshot >= last || *snapshot < log.first {
            return Err(format!(
                "p{partition}: the snapshot is at {} and the log holds {} to {}",
                snapshot.0, log.first.0, last.0
            ));
        }
        expected.push(format!(
            "log {partition} first {} last {} records {} digest {:016x}",
            log.first.0, log.last.0, log.records, log.digest
        ));
        expected.push(format!("snapshot {partition} {}", snapshot.0));
        expected.push(format!(
            "segments {partition} {}",
            segments
                .iter()
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
                .join(" ")
        ));
        let views = partition_dir(&dir.join("views"), partition);
        let names = names_in(&views)?;
        if !names.iter().any(|n| n.ends_with(".base"))
            || !names.iter().any(|n| n.ends_with(".journal"))
        {
            return Err(format!(
                "p{partition}: the view holds {names:?}, not a base and a journal"
            ));
        }
    }
    for (key, positions) in seen
        .positions
        .iter()
        .filter(|(key, _)| key.starts_with("early-"))
    {
        let partition = read
            .partition_of
            .get(key)
            .copied()
            .unwrap_or_else(|| zero_rs::partition_of(key.as_bytes(), PARTITIONS));
        let first = read.logs[&partition].first;
        if positions.iter().any(|lsn| *lsn >= first) {
            return Err(format!(
                "{key}: a record at {positions:?} is still in the log from {}",
                first.0
            ));
        }
    }
    if names_in(&dir.join("sink"))?.len() < 2 {
        return Err("the sink has a single file".into());
    }
    if read.failed {
        return Err(format!(
            "0.2.0 did not read its own directory back:\n{}",
            read.lines.join("\n")
        ));
    }

    fs::create_dir_all(records).map_err(text)?;
    let mut commands = vec![
        "# The commands sent: run, key, idempotency key, command, body, and the answer."
            .to_string(),
    ];
    commands.extend(seen.commands);
    put(&records.join("commands.txt"), &commands)?;
    put(&records.join("expected.txt"), &expected)?;
    let mut lines = vec!["# What the read mode of the generator, built from 0.2.0, read from a copy of the data directory.".to_string()];
    lines.extend(read.lines);
    put(&records.join("read-by-0.2.0.txt"), &lines)?;
    Ok(())
}

fn answer(handle: &Handle<Ledger>, key: &str, query: Query) -> Result<u64, String> {
    match handle.query(key.as_bytes().to_vec(), query).wait() {
        Outcome::Answer {
            answer: Answer(n), ..
        } => Ok(n),
        Outcome::Refused(refusal) => Err(format!("{key}: refused: {refusal}")),
        _ => Err(format!("{key}: an outcome a query does not have")),
    }
}

fn put(path: &Path, lines: &[String]) -> Result<(), String> {
    let mut text = lines.join("\n");
    text.push('\n');
    fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))
}

fn names_in(dir: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(text)?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

/// The numbers of a partition's log segments, in order.
fn segments(dir: &Path, partition: PartitionId) -> Result<Vec<u64>, String> {
    let names = names_in(&partition_dir(dir, partition).join("log"))?;
    Ok(names
        .iter()
        .filter_map(|n| n.strip_suffix(".seg"))
        .filter_map(|n| n.parse().ok())
        .collect())
}

fn copy_dir(from: &Path, to: &Path) -> Result<(), String> {
    fs::create_dir_all(to).map_err(text)?;
    for entry in fs::read_dir(from).map_err(text)? {
        let entry = entry.map_err(text)?;
        let target = to.join(entry.file_name());
        if entry.file_type().map_err(text)?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), &target).map_err(text)?;
        }
    }
    Ok(())
}

/// What `read` found in one partition's log.
struct LogRead {
    first: Lsn,
    last: Lsn,
    records: usize,
    digest: u64,
}

/// Each account and its balance.
type Accounts = BTreeMap<String, u64>;

/// What `read` found, and the lines it printed.
#[derive(Default)]
struct ReadBack {
    lines: Vec<String>,
    failed: bool,
    logs: BTreeMap<PartitionId, LogRead>,
    snapshots: BTreeMap<PartitionId, Lsn>,
    partition_of: BTreeMap<String, PartitionId>,
    /// The state in each partition's newest snapshot, and its position.
    snapshot_states: BTreeMap<PartitionId, (Lsn, Accounts)>,
    /// The state from the snapshot and the log after it.
    states: BTreeMap<PartitionId, Accounts>,
    /// The view's checkpoint and entries.
    views: BTreeMap<PartitionId, (Lsn, BTreeMap<String, String>)>,
    /// Each blob's name, length and digest of its bytes.
    blobs: Option<BTreeSet<(String, u64, u64)>>,
    /// The sink's position in each partition.
    sink: Option<BTreeMap<PartitionId, Lsn>>,
}

impl ReadBack {
    /// Runs `read`, and prints its lines under `what`, or the error or panic
    /// it ended in.
    fn store<T>(
        &mut self,
        what: &str,
        read: impl FnOnce(&mut Vec<String>) -> Result<T, String>,
    ) -> Option<T> {
        let mut lines = Vec::new();
        let result = catch_unwind(AssertUnwindSafe(|| read(&mut lines)));
        match result {
            Ok(Ok(value)) => {
                let mut lines = lines.into_iter();
                if let Some(head) = lines.next() {
                    self.lines.push(format!("{what}: ok {head}"));
                }
                self.lines
                    .extend(lines.map(|line| format!("{what} {line}")));
                Some(value)
            }
            Ok(Err(error)) => {
                self.lines.push(format!("{what}: refused: {error}"));
                self.failed = true;
                None
            }
            Err(panic) => {
                let why = panic
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_default();
                self.lines.push(format!("{what}: panicked: {why}"));
                self.failed = true;
                None
            }
        }
    }
}

fn read_all(dir: &Path) -> ReadBack {
    let mut back = ReadBack::default();
    back.store("partitions", |out| {
        let mut storage = DirStorage::open(dir).map_err(text)?;
        storage.check_partitions(PARTITIONS).map_err(text)?;
        out.push(format!("{PARTITIONS}"));
        Ok(())
    });
    let config = EngineConfig::default();
    let app = Arc::new(Ledger);
    for partition in 0..PARTITIONS {
        let at = partition_dir(dir, partition);
        let snapshot = back.store(&format!("p{partition} snapshot"), |out| {
            let mut store =
                FileSnapshotStore::open(std_dir(&at.join("snap")).map_err(text)?, DEFAULT_KEEP)
                    .map_err(text)?;
            let held = store.held();
            let latest = store.latest().map_err(text)?.ok_or("no snapshot")?;
            let core = Core::restore(
                app.clone(),
                partition,
                config.idem_entries,
                config.idem_bytes,
                latest.0,
                &latest.1,
            )
            .map_err(text)?;
            out.push(format!(
                "at {}, of {} held, {} accounts",
                latest.0.0,
                held.len(),
                core.state().accounts.len()
            ));
            let balances = balances_of(core.state());
            Ok((latest, balances))
        });
        let snapshot = snapshot.map(|(latest, balances)| {
            back.snapshots.insert(partition, latest.0);
            back.snapshot_states.insert(partition, (latest.0, balances));
            latest
        });
        let records = back.store(&format!("p{partition} log"), |out| {
            let wal = Wal::open(
                std_dir(&at.join("log")).map_err(text)?,
                WalConfig {
                    segment_size: SEGMENT,
                },
            )
            .map_err(text)?;
            let (first, last) = (wal.first(), wal.last());
            let mut reader = wal.reader().map_err(text)?;
            let mut records = Vec::new();
            let mut from = first;
            while from <= last {
                let next = reader
                    .read(from, 256, &mut |lsn, payload| {
                        records.push((lsn, payload.to_vec()));
                        Ok(())
                    })
                    .map_err(text)?;
                if next == from {
                    break;
                }
                from = next;
            }
            out.push(format!(
                "first {} last {} records {} digest {:016x}",
                first.0,
                last.0,
                records.len(),
                digest(&records)
            ));
            Ok((first, last, records))
        });
        if let Some((first, last, records)) = records {
            back.logs.insert(
                partition,
                LogRead {
                    first,
                    last,
                    records: records.len(),
                    digest: digest(&records),
                },
            );
            read_state(
                &mut back,
                partition,
                snapshot.as_ref(),
                first,
                last,
                &records,
            );
        }
        let view = back.store(&format!("p{partition} view"), |out| {
            let store = FileViewStore::open(
                std_dir(&partition_dir(&dir.join("views"), partition)).map_err(text)?,
                view_config(),
            )
            .map_err(text)?;
            let mut entries = BTreeMap::new();
            store
                .scan(b"", &mut |key, value| {
                    entries.insert(
                        String::from_utf8_lossy(key).into_owned(),
                        String::from_utf8_lossy(value).into_owned(),
                    );
                    true
                })
                .map_err(text)?;
            out.push(format!(
                "checkpoint {}, {} entries",
                store.checkpoint().0,
                entries.len()
            ));
            for (key, value) in &entries {
                out.push(format!("entry {key} {value}"));
            }
            Ok((store.checkpoint(), entries))
        });
        if let Some(view) = view {
            back.views.insert(partition, view);
        }
    }
    back.blobs = back.store("blobs", |out| {
        let root = dir.join("blobs");
        let store = FileBlobStore::open(std_dir(&root).map_err(text)?, BlobConfig::default())
            .map_err(text)?;
        let mut found = Vec::new();
        for shard in names_in(&root)? {
            if !root.join(&shard).is_dir() {
                continue;
            }
            for name in names_in(&root.join(&shard))? {
                let Some((hex, len)) = name.strip_suffix(".blob").and_then(|n| n.split_once('-'))
                else {
                    continue;
                };
                let Some(blob) = len.parse().ok().and_then(|len| BlobRef::from_hex(hex, len))
                else {
                    continue;
                };
                found.push(blob);
            }
        }
        out.push(format!("{} blobs", found.len()));
        let mut read = BTreeSet::new();
        for blob in found {
            if !store.contains(&blob).map_err(text)? {
                return Err(format!("blob {}: not found by the store", blob.hex()));
            }
            let mut bytes = vec![0u8; blob.len as usize];
            let mut at = 0;
            while at < bytes.len() {
                let n = store
                    .read(&blob, at as u64, &mut bytes[at..])
                    .map_err(text)?;
                if n == 0 {
                    return Err(format!("blob {}: ends at {at}", blob.hex()));
                }
                at += n;
            }
            out.push(format!(
                "blob {} {} digest {:016x}",
                blob.hex(),
                blob.len,
                hash64(&bytes)
            ));
            read.insert((blob.hex(), blob.len, hash64(&bytes)));
        }
        Ok(read)
    });
    back.sink = back.store("sink", |out| {
        let mut sink = JsonlSink::open(sink_config(dir)).map_err(text)?;
        let mut positions = BTreeMap::new();
        for partition in 0..PARTITIONS {
            positions.insert(partition, sink.position(partition).map_err(text)?);
        }
        let shown: Vec<String> = positions
            .iter()
            .map(|(partition, at)| format!("{partition}:{}", at.0))
            .collect();
        out.push(format!("positions {}", shown.join(" ")));
        Ok(positions)
    });
    back
}

/// The ledger's state in a partition: its newest snapshot, if it has one,
/// with the records of its log after it applied.
fn read_state(
    back: &mut ReadBack,
    partition: PartitionId,
    snapshot: Option<&(Lsn, Vec<u8>)>,
    first: Lsn,
    last: Lsn,
    records: &[(Lsn, Vec<u8>)],
) {
    let config = EngineConfig::default();
    let app = Arc::new(Ledger);
    let state = back.store(&format!("p{partition} state"), |out| {
        let mut core = match snapshot {
            Some((lsn, bytes)) => Core::restore(
                app.clone(),
                partition,
                config.idem_entries,
                config.idem_bytes,
                *lsn,
                bytes,
            )
            .map_err(text)?,
            None if first.0 <= 1 => Core::new(
                app.clone(),
                partition,
                config.idem_entries,
                config.idem_bytes,
            ),
            None => {
                return Err(format!(
                    "the log starts at {} and there is no snapshot",
                    first.0
                ));
            }
        };
        for (lsn, payload) in records {
            if *lsn > core.applied() {
                core.apply_record(*lsn, payload).map_err(text)?;
            }
        }
        if core.applied() != last {
            return Err(format!(
                "applied up to {}, not {}",
                core.applied().0,
                last.0
            ));
        }
        let state = core.state();
        out.push(format!(
            "applied {}, {} accounts, total {}, padded {}",
            core.applied().0,
            state.accounts.len(),
            state.total(),
            state.padded
        ));
        let balances = balances_of(state);
        for (account, balance) in &balances {
            out.push(format!("balance {account} {balance}"));
        }
        Ok(balances)
    });
    if let Some(balances) = state {
        for key in balances.keys() {
            back.partition_of.insert(key.clone(), partition);
        }
        back.states.insert(partition, balances);
    }
}

fn balances_of(state: &State) -> Accounts {
    state
        .accounts
        .iter()
        .map(|(account, balance)| (String::from_utf8_lossy(account).into_owned(), *balance))
        .collect()
}

/// What a build of zero-rs read from a directory it wrote, in the lines that
/// the upgrade test of that build leaves beside the directory: `last`,
/// `account`, `entry` and `blob`.
#[derive(Default)]
struct Wrote {
    last: BTreeMap<PartitionId, Lsn>,
    accounts: BTreeMap<PartitionId, Accounts>,
    entries: BTreeMap<PartitionId, BTreeMap<String, String>>,
    blobs: BTreeSet<(String, u64, u64)>,
}

impl Wrote {
    fn load(path: &Path) -> Result<Wrote, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let mut wrote = Wrote::default();
        for line in text.lines().filter(|line| !line.is_empty()) {
            let bad = || format!("{}: {line:?}", path.display());
            let w: Vec<&str> = line.splitn(4, ' ').collect();
            let number = |i: usize| -> Result<u64, String> {
                w.get(i).and_then(|s| s.parse().ok()).ok_or_else(bad)
            };
            match w[0] {
                "last" => {
                    wrote
                        .last
                        .insert(number(1)? as PartitionId, Lsn(number(2)?));
                }
                "total" => {}
                "account" => {
                    wrote
                        .accounts
                        .entry(number(2)? as PartitionId)
                        .or_default()
                        .insert(w[1].to_string(), number(3)?);
                }
                "entry" => {
                    let (Some(key), Some(value)) = (w.get(2), w.get(3)) else {
                        return Err(bad());
                    };
                    wrote
                        .entries
                        .entry(number(1)? as PartitionId)
                        .or_default()
                        .insert(key.to_string(), value.to_string());
                }
                "blob" => {
                    let parts: Vec<&str> = line.split(' ').collect();
                    let [_, hex, len, "digest", digest] = parts[..] else {
                        return Err(bad());
                    };
                    let len = len.parse().map_err(|_| bad())?;
                    let digest = u64::from_str_radix(digest, 16).map_err(|_| bad())?;
                    wrote.blobs.insert((hex.to_string(), len, digest));
                }
                _ => return Err(bad()),
            }
        }
        Ok(wrote)
    }
}

/// Compares what this release read with what the build that wrote the
/// directory read: one line for each store this release read, which says
/// whether it agrees. A store this release refused has nothing to compare.
/// Returns the lines and whether any store was misread.
fn compare(back: &ReadBack, wrote: &Wrote) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    let mut misread = false;
    // `Some(agrees)` for a store that was compared, `None` for one that
    // could not be, with why.
    let mut say = |what: String, verdict: Option<bool>, detail: String| match verdict {
        Some(true) => lines.push(format!("compare {what}: agrees")),
        Some(false) => {
            misread = true;
            lines.push(format!("compare {what}: MISREAD {detail}"));
        }
        None => lines.push(format!("compare {what}: not compared, {detail}")),
    };
    let none = BTreeMap::new();
    for (&partition, &last) in &wrote.last {
        let accounts = wrote.accounts.get(&partition).unwrap_or(&none);
        if let Some(log) = back.logs.get(&partition) {
            say(
                format!("p{partition} log"),
                Some(log.last == last),
                format!("it ends at {}, not {}", log.last.0, last.0),
            );
        }
        if let Some(state) = back.states.get(&partition) {
            say(
                format!("p{partition} state"),
                Some(state == accounts),
                format!("{state:?}, not {accounts:?}"),
            );
        }
        if let Some((at, state)) = back.snapshot_states.get(&partition) {
            let verdict = (*at == last).then_some(state == accounts);
            let detail = match verdict {
                None => format!(
                    "it was taken at {}, before the last record, {}",
                    at.0, last.0
                ),
                Some(_) => format!("{state:?}, not {accounts:?}"),
            };
            say(format!("p{partition} snapshot"), verdict, detail);
        }
        if let Some((checkpoint, entries)) = back.views.get(&partition) {
            let expected = wrote.entries.get(&partition).cloned().unwrap_or_default();
            say(
                format!("p{partition} view"),
                Some(*checkpoint == last && *entries == expected),
                format!(
                    "checkpoint {} and {entries:?}, not {} and {expected:?}",
                    checkpoint.0, last.0
                ),
            );
        }
        if let Some(sink) = &back.sink {
            let at = sink.get(&partition).copied().unwrap_or(Lsn(0));
            say(
                format!("p{partition} sink"),
                Some(at == last),
                format!("at {}, not {}", at.0, last.0),
            );
        }
    }
    if let Some(blobs) = &back.blobs {
        say(
            "blobs".to_string(),
            Some(*blobs == wrote.blobs),
            format!("{blobs:?}, not {:?}", wrote.blobs),
        );
    }
    (lines, misread)
}

/// Copies the directory beside itself for `open_runtime`, before `read_all`
/// changes it.
fn runtime_copy(dir: &Path) -> Result<PathBuf, String> {
    let copy = dir.with_extension("runtime");
    let _ = fs::remove_dir_all(&copy);
    copy_dir(dir, &copy)?;
    Ok(copy)
}

/// Opens the copy that `runtime_copy` made with a runtime of this release,
/// as an application would, with every store but the sink (whose files
/// `read` reads on their own), and asks it for each balance the writer read.
/// Returns the lines it printed, and whether a balance it answered differs.
fn open_runtime(copy: Result<PathBuf, String>, wrote: Option<&Wrote>) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    let copy = match copy {
        Ok(copy) => copy,
        Err(e) => {
            lines.push(format!("runtime: not tried, the copy failed: {e}"));
            return (lines, true);
        }
    };
    let started = (|| -> Result<Runtime<Ledger>, String> {
        let storage = DirStorage::open(&copy).map_err(text)?.segment_size(SEGMENT);
        let blobs = FileBlobStore::open(
            std_dir(&copy.join("blobs")).map_err(text)?,
            BlobConfig::default(),
        )
        .map_err(text)?;
        let views = copy.join("views");
        Runtime::builder(Ledger)
            .partitions(PARTITIONS)
            .configure(|c| {
                c.snapshot_every = 0;
                c.snapshot_on_shutdown = false;
            })
            .storage(storage)
            .blobs(blobs)
            .view(move |partition| {
                let store = FileViewStore::open(
                    std_dir(&partition_dir(&views, partition))?,
                    view_config(),
                )?;
                let projection: Box<dyn Projection<Ledger>> = Box::new(Balances);
                let store: Box<dyn ViewStore> = Box::new(store);
                Ok((projection, store))
            })
            .start()
            .map_err(text)
    })();
    let runtime = match started {
        Ok(runtime) => runtime,
        Err(e) => {
            lines.push(format!("runtime: refused: {e}"));
            return (lines, false);
        }
    };
    let handle = runtime.handle();
    let (mut answered, mut misread) = (0, false);
    for (key, balance) in wrote
        .iter()
        .flat_map(|wrote| wrote.accounts.values())
        .flatten()
    {
        match answer(&handle, key, Query::Balance) {
            Ok(n) if n == *balance => answered += 1,
            Ok(n) => {
                misread = true;
                lines.push(format!(
                    "runtime: MISREAD the balance of {key}: {n}, not {balance}"
                ));
            }
            Err(e) => {
                misread = true;
                lines.push(format!("runtime: MISREAD {e}"));
            }
        }
    }
    lines.push(format!(
        "runtime: opened; {answered} balances answered as the writer read them"
    ));
    drop(handle);
    runtime.shutdown();
    (lines, misread)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.get(1).map(String::as_str) {
        Some("write") if args.len() == 4 => write(Path::new(&args[2]), Path::new(&args[3])),
        Some("read") if args.len() == 3 || args.len() == 4 => {
            let dir = Path::new(&args[2]);
            let copy = runtime_copy(dir);
            let back = read_all(dir);
            for line in &back.lines {
                println!("{line}");
            }
            let wrote = match args.get(3) {
                None => Ok(None),
                Some(wrote) => Wrote::load(Path::new(wrote)).map(Some),
            };
            wrote.and_then(|wrote| {
                let (mut lines, mut misread) = match &wrote {
                    Some(wrote) => compare(&back, wrote),
                    None => (Vec::new(), false),
                };
                let (opened, differs) = open_runtime(copy, wrote.as_ref());
                lines.extend(opened);
                misread |= differs;
                for line in &lines {
                    println!("{line}");
                }
                if misread {
                    Err("this release misread a store it did not refuse".to_string())
                } else {
                    Ok(())
                }
            })
        }
        _ => Err(
            "usage: upgrade_fixtures write <new data directory> <records directory> \
             | read <data directory> [<what the writer read from it>]"
                .into(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("upgrade_fixtures: {error}");
            ExitCode::FAILURE
        }
    }
}
