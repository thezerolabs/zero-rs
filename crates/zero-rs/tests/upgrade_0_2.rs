//! Data directories that zero-rs 0.2.0 wrote, opened by this build.
//!
//! `fixtures/0.2.0/data` beside this file is a data directory written by the
//! release 0.2.0: the partitions file, two partitions' logs in segments of
//! the smallest size, released from their start, with their snapshots, a map
//! view in a directory per partition, a file blob store and a JSON Lines
//! sink. `generator.rs` there is the program that wrote it, and `make.sh`
//! there builds it against 0.2.0 and runs it: they say how. `commands.txt`
//! holds the commands it sent, and `expected.txt` what 0.2.0 answered for
//! the directory before it stopped.
//!
//! Each test opens a copy. The first reads everything 0.2.0 recorded back
//! with this build, sends new commands, opens the directory again and reads
//! the old and the new back. The others change one file of a copy to a later
//! version of its format than this build reads, and check that this build
//! refuses it and names the version.
//!
//! Run alone with `cargo test -p zero-rs --test upgrade_0_2`.
//!
//! With `ZR_UPGRADE_KEEP` set to a directory, the first test also leaves
//! there, for the release before to read with `make.sh read`: `upgraded`,
//! the copy as this build left it; `opened`, a copy that this build opened
//! and stopped with nothing appended; `fresh`, a directory of the same
//! layout that this build wrote from nothing; and for each, what this build
//! reads from it (`upgraded.txt`, `opened.txt`, `fresh.txt`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs::base::crc32c;
use zero_rs::blob::{BlobConfig, FileBlobStore};
use zero_rs::engine::Core;
use zero_rs::io::{Dir, StdDir, StdOptions};
use zero_rs::store::{DEFAULT_KEEP, FileSnapshotStore, FileViewStore, ViewConfig};
use zero_rs::wal::{Wal, WalConfig};
use zero_rs::{
    App, BlobRef, BlobStore, DirStorage, EngineConfig, Handle, IdemKey, Log, Lsn, Outcome,
    PartitionId, Position, Projection, Runtime, RuntimeError, Sink, SnapshotStore, Timestamp,
    ViewBatch, ViewStore, hash64,
};
use zr_sinks::{JsonlConfig, JsonlSink, Shared};
use zr_testkit::Ledger;
use zr_testkit::ledger::{Answer, Balance, Fact, Query};

/// The name of the view, and of its files. As the generator names it.
const VIEW: &str = "balances";
/// The size at which the view's journal is compacted. As the generator has it.
const VIEW_COMPACT_BYTES: u64 = 4096;
/// The name of the sink, which begins its files' names. As the generator has it.
const SINK: &str = "facts";
/// The size at which a file of the sink is closed. As the generator has it.
const SINK_FILE_BYTES: u64 = 8192;
/// The longest the view and the sink may take to follow.
const WAIT: Duration = Duration::from_secs(30);
/// The first bytes of a log segment of format 1, which 0.2.0 writes.
const FORMAT_1: &[u8; 8] = b"ZRWAL\0\0\x01";
/// The first bytes of a log segment of format 5, which this build writes.
const FORMAT_5: &[u8; 8] = b"ZRWAL\0\0\x05";

/// The view of the fixtures: for each account, its last deposit or
/// withdrawal and the position of its record. A withdrawal of nothing
/// removes the account. The generator has the same projection.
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

/// The bytes of a blob: a xorshift sequence from `seed`, as the generator
/// makes them.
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

/// A digest of a run of records, chained as the generator chains it.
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

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/0.2.0")
}

fn number<T: FromStr>(word: &str, line: &str) -> T {
    word.parse()
        .unwrap_or_else(|_| panic!("expected.txt: {word:?} is not a number, in {line:?}"))
}

/// A command whose answer 0.2.0 remembered under an idempotency key.
#[derive(Clone, Debug)]
struct Once {
    key: String,
    idem: u128,
    name: String,
    body: String,
    reply: u64,
    position: Position,
}

/// What a directory holds that a runtime answers for.
#[derive(Clone, Debug, Default)]
struct Holds {
    /// Each account's partition and balance.
    accounts: BTreeMap<String, (PartitionId, u64)>,
    totals: BTreeMap<PartitionId, u64>,
    last: BTreeMap<PartitionId, Lsn>,
    entries: BTreeMap<PartitionId, BTreeMap<String, String>>,
    /// Each blob, and the seed of its bytes.
    blobs: Vec<(BlobRef, u64)>,
    once: Vec<Once>,
}

impl Holds {
    fn empty(partitions: u32) -> Holds {
        let mut holds = Holds::default();
        for p in 0..partitions {
            holds.totals.insert(p, 0);
            holds.last.insert(p, Lsn(0));
            holds.entries.insert(p, BTreeMap::new());
        }
        holds
    }

    /// The lines of what this holds, which `make.sh read` is compared with.
    fn lines(&self) -> String {
        let mut out = String::new();
        for (p, last) in &self.last {
            let _ = writeln!(out, "last {p} {}", last.0);
            let _ = writeln!(out, "total {p} {}", self.totals[p]);
        }
        for (key, (p, balance)) in &self.accounts {
            let _ = writeln!(out, "account {key} {p} {balance}");
        }
        for (p, entries) in &self.entries {
            for (key, value) in entries {
                let _ = writeln!(out, "entry {p} {key} {value}");
            }
        }
        for (blob, seed) in &self.blobs {
            let bytes = pattern(blob.len as usize, *seed);
            let _ = writeln!(
                out,
                "blob {} {} digest {:016x}",
                blob.hex(),
                blob.len,
                hash64(&bytes)
            );
        }
        out
    }
}

/// One partition's log, as 0.2.0 read it back.
#[derive(Debug)]
struct LogLine {
    first: Lsn,
    last: Lsn,
    records: usize,
    digest: u64,
}

/// What `expected.txt` says.
#[derive(Debug, Default)]
struct Expected {
    partitions: u32,
    segment_size: u64,
    holds: Holds,
    views: BTreeMap<PartitionId, Lsn>,
    sinks: BTreeMap<PartitionId, Lsn>,
    logs: BTreeMap<PartitionId, LogLine>,
    snapshots: BTreeMap<PartitionId, Lsn>,
    segments: BTreeMap<PartitionId, Vec<u64>>,
    early: Vec<String>,
}

impl Expected {
    fn load() -> Expected {
        let path = fixtures().join("expected.txt");
        let text = fs::read_to_string(&path).unwrap_or_else(|e| {
            panic!("{}: {e}; the fixtures of 0.2.0 are missing", path.display())
        });
        let mut x = Expected::default();
        for line in text
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let w: Vec<&str> = line.split(' ').collect();
            let p = |i: usize| -> PartitionId { number(w[i], line) };
            let lsn = |i: usize| Lsn(number(w[i], line));
            match w[0] {
                "partitions" => x.partitions = number(w[1], line),
                "segment-size" => x.segment_size = number(w[1], line),
                "account" => {
                    x.holds
                        .accounts
                        .insert(w[1].to_string(), (p(2), number(w[3], line)));
                }
                "total" => {
                    x.holds.totals.insert(p(1), number(w[2], line));
                }
                "last" => {
                    x.holds.last.insert(p(1), lsn(2));
                }
                "view" => {
                    x.views.insert(p(1), lsn(2));
                    x.holds.entries.entry(p(1)).or_default();
                }
                "entry" => {
                    let mut parts = line.splitn(4, ' ').skip(1);
                    let (Some(at), Some(key), Some(value)) =
                        (parts.next(), parts.next(), parts.next())
                    else {
                        panic!("expected.txt: {line:?}");
                    };
                    x.holds
                        .entries
                        .entry(number(at, line))
                        .or_default()
                        .insert(key.to_string(), value.to_string());
                }
                "blob" => {
                    let blob = BlobRef::from_hex(w[1], number(w[2], line))
                        .unwrap_or_else(|| panic!("expected.txt: {line:?}"));
                    x.holds.blobs.push((blob, number(w[3], line)));
                }
                "sink" => {
                    x.sinks.insert(p(1), lsn(2));
                }
                "early" => x.early.push(w[1].to_string()),
                "once" => x.holds.once.push(Once {
                    key: w[1].to_string(),
                    idem: u128::from_str_radix(w[2], 16)
                        .unwrap_or_else(|_| panic!("expected.txt: {line:?}")),
                    name: w[3].to_string(),
                    body: w[4].to_string(),
                    reply: number(w[5], line),
                    position: Position {
                        partition: p(6),
                        lsn: lsn(7),
                    },
                }),
                "log" => {
                    x.logs.insert(
                        p(1),
                        LogLine {
                            first: lsn(3),
                            last: lsn(5),
                            records: number(w[7], line),
                            digest: u64::from_str_radix(w[9], 16)
                                .unwrap_or_else(|_| panic!("expected.txt: {line:?}")),
                        },
                    );
                }
                "snapshot" => {
                    x.snapshots.insert(p(1), lsn(2));
                }
                "segments" => {
                    let numbers = w[2..].iter().map(|s| number(s, line)).collect();
                    x.segments.insert(p(1), numbers);
                }
                other => {
                    panic!("expected.txt: a line of a kind this test does not know, {other:?}")
                }
            }
        }
        assert_eq!(x.partitions, 2, "expected.txt names two partitions");
        for p in 0..x.partitions {
            for (what, has) in [
                ("total", x.holds.totals.contains_key(&p)),
                ("last", x.holds.last.contains_key(&p)),
                ("view", x.views.contains_key(&p)),
                ("sink", x.sinks.contains_key(&p)),
                ("log", x.logs.contains_key(&p)),
                ("snapshot", x.snapshots.contains_key(&p)),
                ("segments", x.segments.contains_key(&p)),
            ] {
                assert!(has, "expected.txt has no line {what} for partition {p}");
            }
        }
        x
    }
}

/// A directory of the test's own, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path =
            std::env::temp_dir().join(format!("zr-upgrade-0-2-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    /// A copy of the fixture's data directory, at `name` in this directory.
    fn copy(&self, name: &str) -> PathBuf {
        let to = self.0.join(name);
        copy_fixture(&to);
        to
    }
}

/// Copies the fixture's data directory to `to`, as 0.2.0 left it: with the
/// 256 directories of the blob store, the empty ones too, which the
/// repository does not keep.
fn copy_fixture(to: &Path) {
    copy_dir(&fixtures().join("data"), to);
    for shard in 0..=255u8 {
        fs::create_dir_all(to.join("blobs").join(format!("{shard:02x}"))).unwrap();
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap_or_else(|e| panic!("{}: {e}", from.display())) {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn std_dir(path: &Path) -> Arc<dyn Dir> {
    StdDir::open(path, StdOptions::default()).unwrap()
}

/// Every file and directory under a directory, by its path from there: a
/// file with its bytes, a directory with none.
type Tree = BTreeMap<PathBuf, Option<Vec<u8>>>;

fn tree(dir: &Path) -> Tree {
    fn walk(root: &Path, rel: &Path, out: &mut Tree) {
        for entry in fs::read_dir(root.join(rel)).unwrap() {
            let entry = entry.unwrap();
            let path = rel.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                out.insert(path.clone(), None);
                walk(root, &path, out);
            } else {
                out.insert(path, Some(fs::read(entry.path()).unwrap()));
            }
        }
    }
    let mut out = Tree::new();
    walk(dir, Path::new(""), &mut out);
    out
}

/// The paths that differ from one tree to the other, and how.
fn changes(before: &Tree, after: &Tree) -> Vec<String> {
    let mut out = Vec::new();
    for (path, was) in before {
        match after.get(path) {
            None => out.push(format!("{} removed", path.display())),
            Some(now) if now != was => out.push(format!("{} changed", path.display())),
            Some(_) => {}
        }
    }
    for path in after.keys().filter(|path| !before.contains_key(*path)) {
        out.push(format!("{} added", path.display()));
    }
    out
}

/// Checks that `after` is `before` but for the runtime's lock file, `lock`,
/// empty, which the runtime takes before it reads anything and which 0.2.0,
/// opening its files by name, never reads; and for what the sink adds when
/// this build opens it on 0.2.0's files for the first time: its lock file, empty,
/// and the file it begins at once because the newest of 0.2.0's files has no
/// checksums, which holds its header alone, padded with spaces to `unit`, the
/// write unit of the sink's directory (D504). Those two are written when the
/// sink opens, before the runtime starts.
fn assert_unchanged_but_the_sink(before: &Tree, after: &Tree, unit: usize, what: &str) {
    let sink = Path::new("sink");
    let lock = sink.join(format!("{SINK}.lock"));
    let newest = before
        .keys()
        .filter_map(|path| {
            let name = path.strip_prefix(sink).ok()?.to_str()?;
            name.strip_prefix(&format!("{SINK}-"))?
                .strip_suffix(".jsonl")?
                .parse::<u64>()
                .ok()
        })
        .max()
        .expect("the files of 0.2.0's sink");
    let begun = sink.join(format!("{SINK}-{:06}.jsonl", newest + 1));
    let mut rest = after.clone();
    let runtime_lock = Path::new("lock");
    if !before.contains_key(runtime_lock) {
        assert_eq!(
            rest.remove(runtime_lock),
            Some(Some(Vec::new())),
            "{what}: the runtime's lock file"
        );
    }
    if !before.contains_key(&lock) {
        assert_eq!(
            rest.remove(&lock),
            Some(Some(Vec::new())),
            "{what}: the sink's lock file"
        );
    }
    if !before.contains_key(&begun) {
        let header = rest
            .remove(&begun)
            .flatten()
            .unwrap_or_else(|| panic!("{what}: the sink began no file {}", begun.display()));
        let header = String::from_utf8(header).unwrap();
        assert!(
            header.starts_with("{\"positions\":[")
                && header.contains(",\"crc32c\":\"")
                && header.ends_with('\n')
                && header
                    .trim_end_matches('\n')
                    .trim_end_matches(' ')
                    .ends_with("\"}")
                && header.lines().count() == 1
                && header.len().is_multiple_of(unit),
            "{what}: the file the sink began holds {header:?}, not one header padded to {unit} bytes"
        );
    }
    assert_eq!(
        changes(before, &rest),
        Vec::<String>::new(),
        "{what}: this build changed what 0.2.0 wrote"
    );
}

fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn log_dir(data: &Path, p: PartitionId) -> PathBuf {
    data.join(format!("p{p:04}")).join("log")
}

/// The numbers of a partition's log segments, in order.
fn segments(data: &Path, p: PartitionId) -> Vec<u64> {
    names_in(&log_dir(data, p))
        .iter()
        .filter_map(|n| n.strip_suffix(".seg")?.parse().ok())
        .collect()
}

fn segment_bytes(data: &Path, p: PartitionId, seq: u64) -> Vec<u8> {
    fs::read(log_dir(data, p).join(format!("{seq:010}.seg"))).unwrap()
}

/// The first eight bytes of a log segment: its magic and its format.
fn segment_magic(data: &Path, p: PartitionId, seq: u64) -> [u8; 8] {
    segment_bytes(data, p, seq)[..8].try_into().unwrap()
}

/// Every record of a partition's log, read with this build's log alone.
fn read_log(data: &Path, p: PartitionId, segment_size: u64) -> (Lsn, Lsn, Vec<(Lsn, Vec<u8>)>) {
    let wal = Wal::open(
        std_dir(&log_dir(data, p)),
        WalConfig {
            segment_size,
            ..WalConfig::default()
        },
    )
    .unwrap_or_else(|e| panic!("p{p}: this build does not open the log: {e}"));
    let (first, last) = (wal.first(), wal.last());
    let mut reader = wal.reader().unwrap();
    let mut records = Vec::new();
    let mut from = first;
    while from <= last {
        let next = reader
            .read(from, 256, &mut |lsn, payload| {
                records.push((lsn, payload.to_vec()));
                Ok(())
            })
            .unwrap_or_else(|e| {
                panic!("p{p}: this build does not read the log at {}: {e}", from.0)
            });
        assert!(
            next > from,
            "p{p}: the log stops at {} before its last, {}",
            from.0,
            last.0
        );
        from = next;
    }
    (first, last, records)
}

/// When a runtime takes snapshots.
#[derive(Clone, Copy)]
enum Snapshots {
    /// Never, so that it opens from 0.2.0's snapshot and replays what follows.
    Never,
    /// When it stops.
    OnShutdown,
    /// Every this many records, and when it stops.
    Every(u64),
}

/// A runtime of this build over a data directory, with the stores and the
/// settings of the generator.
struct Open {
    runtime: Runtime<Ledger>,
    handle: Handle<Ledger>,
    sink: Shared<JsonlSink>,
    partitions: u32,
}

fn sink_config(dir: &Path) -> JsonlConfig {
    let mut config = JsonlConfig::new(dir.join("sink"));
    config.name = SINK.to_string();
    config.max_file_bytes = SINK_FILE_BYTES;
    config
}

impl Open {
    fn start(dir: &Path, x: &Expected, snapshots: Snapshots) -> Result<Open, RuntimeError> {
        let storage = DirStorage::open(dir).unwrap().segment_size(x.segment_size);
        let sink = Shared::new(JsonlSink::open(sink_config(dir)).unwrap());
        let blobs =
            FileBlobStore::open(std_dir(&dir.join("blobs")), BlobConfig::default()).unwrap();
        let views = dir.join("views");
        let shared = sink.clone();
        let runtime = Runtime::builder(Ledger)
            .partitions(x.partitions)
            .configure(|c| {
                (c.snapshot_every, c.snapshot_on_shutdown) = match snapshots {
                    Snapshots::Never => (0, false),
                    Snapshots::OnShutdown => (100_000, true),
                    Snapshots::Every(n) => (n, true),
                };
            })
            .storage(storage)
            .blobs(blobs)
            .view(move |p| {
                let config = ViewConfig {
                    compact_min_bytes: VIEW_COMPACT_BYTES,
                    ..ViewConfig::default()
                };
                let dir = StdDir::open(views.join(format!("p{p:04}")), StdOptions::default())
                    .map_err(zero_rs::StoreError::Io)?;
                let store: Box<dyn ViewStore> = Box::new(FileViewStore::open(dir, config)?);
                let projection: Box<dyn Projection<Ledger>> = Box::new(Balances);
                Ok((projection, store))
            })
            .sink(move |_| Box::new(shared.clone()))
            .start()?;
        let handle = runtime.handle();
        Ok(Open {
            runtime,
            handle,
            sink,
            partitions: x.partitions,
        })
    }

    fn stop(self) {
        drop(self.handle);
        self.runtime.shutdown();
    }

    fn answer(&self, key: &str, query: Query) -> (u64, Position) {
        match self.handle.query(key.as_bytes(), query).wait() {
            Outcome::Answer {
                answer: Answer(n),
                position,
            } => (n, position),
            outcome => panic!("{key}: {query:?} answered {outcome:?}"),
        }
    }

    fn sink_at(&self, p: PartitionId) -> Lsn {
        self.sink
            .with(|s| s.position(p))
            .unwrap()
            .unwrap_or_else(|e| panic!("the sink's position in p{p}: {e}"))
    }

    /// Waits for the view and the sink to reach the last record of each
    /// partition.
    fn follow(&self, holds: &Holds, when: &str) {
        let view = self.handle.view(VIEW).expect("the runtime has the view");
        let start = Instant::now();
        loop {
            let behind: Vec<String> = holds
                .last
                .iter()
                .filter_map(|(&p, &last)| {
                    let (seen, sunk) = (view.checkpoint(p).unwrap(), self.sink_at(p));
                    (seen < last || sunk < last)
                        .then(|| format!("p{p}: last {}, view {}, sink {}", last.0, seen.0, sunk.0))
                })
                .collect();
            if behind.is_empty() {
                return;
            }
            assert!(
                start.elapsed() < WAIT,
                "{when}: the view or the sink did not follow within {WAIT:?}: {behind:?}"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Checks everything the runtime answers for against `holds`.
    fn check(&self, holds: &Holds, when: &str) {
        for (key, &(p, balance)) in &holds.accounts {
            assert_eq!(
                self.handle.partition_of(key.as_bytes()),
                p,
                "{when}: the partition of {key}"
            );
            let (found, at) = self.answer(key, Query::Balance);
            assert_eq!(found, balance, "{when}: the balance of {key}");
            assert_eq!(
                at,
                Position {
                    partition: p,
                    lsn: holds.last[&p]
                },
                "{when}: {key}"
            );
        }
        for (&p, &total) in &holds.totals {
            let Some((key, _)) = holds.accounts.iter().find(|(_, (q, _))| *q == p) else {
                continue;
            };
            assert_eq!(
                self.answer(key, Query::Total).0,
                total,
                "{when}: the total of p{p}"
            );
        }
        self.follow(holds, when);
        let view = self.handle.view(VIEW).expect("the runtime has the view");
        for (&p, entries) in &holds.entries {
            assert_eq!(
                view.checkpoint(p).unwrap(),
                holds.last[&p],
                "{when}: the view's checkpoint in p{p}"
            );
            let mut found = BTreeMap::new();
            view.scan(p, b"", |key, value| {
                found.insert(
                    String::from_utf8_lossy(key).into_owned(),
                    String::from_utf8_lossy(value).into_owned(),
                );
                true
            })
            .unwrap();
            assert_eq!(&found, entries, "{when}: the view's entries in p{p}");
        }
        for (&p, &last) in &holds.last {
            assert_eq!(self.sink_at(p), last, "{when}: the sink's position in p{p}");
        }
        for (blob, seed) in &holds.blobs {
            let bytes = self
                .handle
                .load_blob(*blob)
                .wait()
                .unwrap_or_else(|r| panic!("{when}: blob {}: {r}", blob.hex()));
            assert!(
                bytes[..] == pattern(blob.len as usize, *seed)[..],
                "{when}: blob {} reads back other bytes",
                blob.hex()
            );
        }
        for once in &holds.once {
            let command = Ledger
                .decode_command(&once.name, once.body.as_bytes())
                .unwrap();
            let outcome = self
                .handle
                .command_once(once.key.as_bytes(), IdemKey(once.idem), command)
                .wait();
            match outcome {
                Outcome::Accepted {
                    position,
                    reply: Balance(reply),
                    duplicate: true,
                } => assert_eq!(
                    (position, reply),
                    (once.position, once.reply),
                    "{when}: the repeat of {once:?}"
                ),
                outcome => panic!("{when}: the repeat of {once:?} was answered {outcome:?}"),
            }
        }
    }

    /// Sends a command that is to be accepted, and keeps in `holds` what it
    /// changes.
    fn send(&self, holds: &mut Holds, key: &str, name: &str, body: &str, idem: Option<u128>) {
        let command = Ledger.decode_command(name, body.as_bytes()).unwrap();
        let outcome = match idem {
            Some(idem) => self
                .handle
                .command_once(key.as_bytes(), IdemKey(idem), command),
            None => self.handle.command(key.as_bytes(), command),
        }
        .wait();
        let Outcome::Accepted {
            position,
            reply: Balance(balance),
            duplicate: false,
        } = outcome
        else {
            panic!("{key} {name} {body}: answered {outcome:?}");
        };
        let p = position.partition;
        assert!(p < self.partitions);
        assert!(
            position.lsn > holds.last[&p],
            "{key} {name} {body}: at {} after {}",
            position.lsn.0,
            holds.last[&p].0
        );
        holds.last.insert(p, position.lsn);
        let before = holds.accounts.get(key).map_or(0, |(_, b)| *b);
        holds.accounts.insert(key.to_string(), (p, balance));
        let total = holds.totals.entry(p).or_insert(0);
        *total = *total - before + balance;
        let entries = holds.entries.entry(p).or_default();
        let lsn = position.lsn.0;
        match (name, body) {
            ("deposit", n) => {
                entries.insert(key.to_string(), format!("deposited {n} at {lsn}"));
            }
            ("withdraw", "0") => {
                entries.remove(key);
            }
            ("withdraw", n) => {
                entries.insert(key.to_string(), format!("withdrew {n} at {lsn}"));
            }
            _ => {}
        }
        if let Some(idem) = idem {
            holds.once.push(Once {
                key: key.to_string(),
                idem,
                name: name.to_string(),
                body: body.to_string(),
                reply: balance,
                position,
            });
        }
    }

    fn store_blob(&self, holds: &mut Holds, len: usize, seed: u64) {
        let blob = self
            .handle
            .store_blob(pattern(len, seed))
            .wait()
            .unwrap_or_else(|r| panic!("a blob of {len} bytes: {r}"));
        holds.blobs.push((blob, seed));
    }
}

#[test]
fn a_data_directory_of_0_2_0_opens_reads_back_takes_new_records_and_opens_again() {
    let x = Expected::load();
    let scratch = Scratch::new("open");

    // What 0.2.0 left: logs of format 1 in several segments, released from
    // their start, with a segment made ahead, and in each partition a
    // snapshot within what its log holds, so that a balance comes from the
    // snapshot and the records after.
    let data = scratch.copy("data");
    for p in 0..x.partitions {
        let (log, segs) = (&x.logs[&p], &x.segments[&p]);
        assert_eq!(&segments(&data, p), segs, "the segments of p{p}");
        assert!(
            segs.len() >= 3 && segs[0] > 1 && log.first > Lsn(1),
            "p{p}: {log:?} in {segs:?}"
        );
        assert!(
            x.snapshots[&p] >= log.first && x.snapshots[&p] < log.last,
            "p{p}: {log:?}"
        );
        assert_eq!(log.last, x.holds.last[&p], "p{p}");
        assert_eq!(
            x.views[&p], log.last,
            "p{p}: the view of 0.2.0 had followed"
        );
        assert_eq!(
            x.sinks[&p], log.last,
            "p{p}: the sink of 0.2.0 had followed"
        );
        // Each segment is of format 1 but the last, which 0.2.0 made ahead
        // of need and left as it made it: zeros, with no header.
        let (ahead, written) = segs.split_last().unwrap();
        for seq in written {
            assert_eq!(
                &segment_magic(&data, p, *seq),
                FORMAT_1,
                "p{p}: segment {seq}"
            );
        }
        assert!(
            segment_bytes(&data, p, *ahead).iter().all(|&b| b == 0),
            "p{p}: segment {ahead}, made ahead, holds only zeros"
        );
    }
    for key in &x.early {
        assert!(x.holds.accounts.contains_key(key), "{key}");
    }

    // This build's log reads every record 0.2.0 wrote, byte for byte.
    let raw = scratch.copy("raw");
    for p in 0..x.partitions {
        let (first, last, records) = read_log(&raw, p, x.segment_size);
        let log = &x.logs[&p];
        assert_eq!(
            (first, last, records.len()),
            (log.first, log.last, log.records),
            "p{p}"
        );
        assert_eq!(digest(&records), log.digest, "p{p}: the records read back");
    }

    // A runtime of this build answers what 0.2.0 answered. Stopped with
    // nothing appended, it leaves every file as it found it aside from the
    // sink header, its lock files, and the run book written once on open
    // (which 0.2.0, opening its files by name, never reads), with the logs'
    // records of a close in order and the snapshots among them.
    let mut holds = x.holds.clone();
    let before = tree(&data);
    let open = Open::start(&data, &x, Snapshots::Never)
        .unwrap_or_else(|e| panic!("this build does not open the directory of 0.2.0: {e}"));
    open.check(&holds, "opened");
    open.stop();
    let unit = std_dir(&data.join("sink")).write_unit();
    let mut after = tree(&data);
    let runs = after
        .remove(Path::new("runs"))
        .flatten()
        .expect("opened and stopped: the runtime wrote no run book");
    let want_len = 16 + (8 + 17 * x.partitions as usize) + 4;
    assert_eq!(runs.len(), want_len, "opened and stopped: run book length");
    let (body, trailer) = runs.split_at(runs.len() - 4);
    assert_eq!(&body[0..4], b"ZRUN", "opened and stopped: run book magic");
    assert_eq!(body[4], 1, "opened and stopped: run book version");
    assert_eq!(
        &body[5..8],
        &[0, 0, 0],
        "opened and stopped: run book reserved bytes"
    );
    assert_eq!(
        u32::from_le_bytes(body[8..12].try_into().unwrap()),
        x.partitions,
        "opened and stopped: run book partition count"
    );
    assert_eq!(
        u32::from_le_bytes(body[12..16].try_into().unwrap()),
        1,
        "opened and stopped: run book entry count"
    );
    assert_eq!(
        u32::from_le_bytes(trailer.try_into().unwrap()),
        crc32c(body),
        "opened and stopped: run book checksum"
    );
    assert_unchanged_but_the_sink(&before, &after, unit, "opened and stopped");
    let open = Open::start(&data, &x, Snapshots::Never)
        .unwrap_or_else(|e| panic!("this build does not open the directory again: {e}"));
    open.check(&holds, "opened and stopped, then opened again");

    // New commands. The last of each partition changes the view, so that
    // the view's checkpoint reaches it.
    let old: Vec<String> = holds.accounts.keys().cloned().collect();
    open.send(&mut holds, "acct-00", "pad", "150", None);
    open.send(&mut holds, "acct-01", "deposit", "3", Some(3 << 120));
    open.send(&mut holds, "late-0", "deposit", "11", None);
    open.send(&mut holds, "late-0", "withdraw", "0", None);
    open.store_blob(&mut holds, 5000, 5);
    for key in &old {
        open.send(&mut holds, key, "deposit", "7", None);
    }
    open.check(&holds, "after new commands");
    open.stop();

    // The log: the records 0.2.0 wrote are read as they were, followed by
    // the new ones, which are in segments of this build's format.
    let mixed = scratch.0.join("mixed");
    copy_dir(&data, &mixed);
    for p in 0..x.partitions {
        let (first, last, records) = read_log(&mixed, p, x.segment_size);
        let log = &x.logs[&p];
        assert_eq!((first, last), (log.first, holds.last[&p]), "p{p}");
        assert_eq!(
            digest(&records[..log.records]),
            log.digest,
            "p{p}: the records of 0.2.0"
        );
        let now = segments(&data, p);
        let old = &x.segments[&p];
        for seq in &old[..old.len() - 1] {
            assert_eq!(
                &segment_magic(&data, p, *seq),
                FORMAT_1,
                "p{p}: segment {seq}"
            );
        }
        assert!(
            now.iter()
                .any(|seq| segment_magic(&data, p, *seq) == *FORMAT_5),
            "p{p}: no segment of format 5 in {now:?}"
        );
        // Nothing went into a segment of 0.2.0, whose batches are not padded:
        // each is as 0.2.0 left it. Every batch of this build's segments is
        // padded to the write unit of the log's directory, so the next one
        // starts on it, but not past the end of its segment, after which the
        // next one starts a segment of its own (D294, D502). Where the unit
        // is larger than a segment, as a page of 16 KiB is larger than the
        // segments of 4 KiB here, each batch is padded to the segment's end.
        let fixture = fixtures().join("data");
        for seq in &old[..old.len() - 1] {
            assert!(
                segment_bytes(&data, p, *seq) == segment_bytes(&fixture, p, *seq),
                "p{p}: segment {seq} of 0.2.0 was written to"
            );
        }
        let unit = std_dir(&log_dir(&data, p)).write_unit();
        let size = usize::try_from(x.segment_size).unwrap();
        let mut padded = 0;
        for seq in now
            .iter()
            .filter(|seq| segment_magic(&data, p, **seq) == *FORMAT_5)
        {
            let segment = segment_bytes(&data, p, *seq);
            for (at, len, pad) in batches_of_format_3(&segment) {
                let end = (at + len - pad).next_multiple_of(unit).min(size);
                assert_eq!(
                    at + len,
                    end,
                    "p{p}: the batch at {at} of segment {seq} is not padded to the unit {unit} \
                     or to the segment's end at {size}"
                );
                padded += 1;
            }
        }
        assert!(padded > 0, "p{p}: no batch of this build's format");
    }

    // Opened again, it answers for the old and the new.
    let open = Open::start(&data, &x, Snapshots::OnShutdown)
        .unwrap_or_else(|e| panic!("this build does not open the directory again: {e}"));
    open.check(&holds, "opened again");
    open.stop();

    keep(&data, &holds, &x);
}

/// A directory of 0.2.0 keeps no routing seed: this build places each of
/// its keys where 0.2.0 placed it, and leaves the file that records its
/// partitions as 0.2.0 wrote it, so that 0.2.0 can still open it.
#[test]
fn a_data_directory_of_0_2_0_places_every_key_where_0_2_0_did_and_keeps_its_file_of_partitions() {
    let x = Expected::load();
    let scratch = Scratch::new("placed");
    let data = scratch.copy("data");
    let written = fs::read(data.join("partitions")).unwrap();
    assert_eq!(
        written,
        format!("{}\n", x.partitions).as_bytes(),
        "the file 0.2.0 wrote"
    );
    let runtime = start_bare(&data, &x);
    assert_eq!(
        fs::read(data.join("partitions")).unwrap(),
        written,
        "the file of partitions, once this build has opened the directory"
    );
    let handle = runtime.handle();
    // Each account where 0.2.0 left it, with its balance.
    for (key, &(p, balance)) in &x.holds.accounts {
        assert_eq!(
            handle.partition_of(key.as_bytes()),
            p,
            "the partition of {key}"
        );
        assert_eq!(balance_of(&handle, key), balance, "the balance of {key}");
    }
    // Each command 0.2.0 accepted, at the partition it was accepted at.
    let commands = fs::read_to_string(fixtures().join("commands.txt")).unwrap();
    let mut accepted = 0;
    for line in commands.lines().filter(|l| !l.starts_with('#')) {
        let Some((_, at)) = line.split_once(" -> accepted at ") else {
            continue;
        };
        let key = line
            .split(' ')
            .nth(1)
            .unwrap_or_else(|| panic!("commands.txt: {line:?}"));
        let p: PartitionId = number(at.split(':').next().unwrap_or(""), line);
        assert_eq!(
            handle.partition_of(key.as_bytes()),
            p,
            "commands.txt: {line}"
        );
        accepted += 1;
    }
    assert!(
        accepted >= 400,
        "commands.txt holds {accepted} accepted commands"
    );
    runtime.shutdown();
    assert_eq!(
        fs::read(data.join("partitions")).unwrap(),
        written,
        "the file of partitions, once this build has stopped"
    );
}

/// Leaves, for the release before to read, the directory this build has
/// upgraded, the fixture as this build leaves it after an open with nothing
/// appended, and one it writes from nothing, if `ZR_UPGRADE_KEEP` names a
/// directory.
fn keep(upgraded: &Path, holds: &Holds, x: &Expected) {
    let Some(to) = std::env::var_os("ZR_UPGRADE_KEEP") else {
        return;
    };
    let to = PathBuf::from(to);
    fs::create_dir_all(&to).unwrap();
    let _ = fs::remove_dir_all(to.join("upgraded"));
    copy_dir(upgraded, &to.join("upgraded"));
    fs::write(to.join("upgraded.txt"), holds.lines()).unwrap();

    // The fixture as this build leaves it when it opens it, answers, and
    // stops, with nothing appended.
    let opened = to.join("opened");
    let _ = fs::remove_dir_all(&opened);
    copy_fixture(&opened);
    let open = Open::start(&opened, x, Snapshots::Never).unwrap();
    open.check(&x.holds, "opened with nothing appended");
    open.stop();
    fs::write(to.join("opened.txt"), x.holds.lines()).unwrap();

    // A directory of the same layout, written by this build alone: several
    // segments, snapshots, a view compacted at least once, blobs and a sink
    // of several files.
    let fresh = to.join("fresh");
    let _ = fs::remove_dir_all(&fresh);
    let open = Open::start(&fresh, x, Snapshots::Every(40)).unwrap();
    let mut holds = Holds::empty(x.partitions);
    for i in 0..300u64 {
        let key = format!("acct-{:02}", i % 12);
        let amount = (i % 97 + 1).to_string();
        match i % 10 {
            3 => open.send(
                &mut holds,
                &key,
                "deposit",
                &amount,
                Some((4 << 120) + u128::from(i)),
            ),
            8 => open.send(
                &mut holds,
                &key,
                "pad",
                &(1 + i * 37 % 200).to_string(),
                None,
            ),
            _ => open.send(&mut holds, &key, "deposit", &amount, None),
        }
    }
    open.send(&mut holds, "gone-0", "deposit", "5", None);
    open.send(&mut holds, "gone-0", "withdraw", "0", None);
    for (len, seed) in [(1, 1), (4096, 2), (70_000, 3)] {
        open.store_blob(&mut holds, len, seed);
    }
    for a in 0..12 {
        open.send(&mut holds, &format!("acct-{a:02}"), "deposit", "1", None);
    }
    open.check(&holds, "a directory of this build");
    open.stop();
    fs::write(to.join("fresh.txt"), holds.lines()).unwrap();
}

/// Copies the fixture to a directory of its own, `name`, changes it with
/// `change`, and opens it with this build: returns what the open refused
/// with.
///
/// A refusal changes nothing: every file is as it was, but for what the sink
/// adds when it opens, before the runtime starts, which it adds once. The
/// open that refuses has written nothing before, the record of the close in
/// order of each log among it.
fn refused(name: &str, change: impl FnOnce(&Path)) -> String {
    let x = Expected::load();
    let scratch = Scratch::new(name);
    let data = scratch.copy("data");
    change(&data);
    let before = tree(&data);
    let refusal = || match Open::start(&data, &x, Snapshots::Never) {
        Ok(open) => {
            open.stop();
            panic!("this build opened a directory that holds a later version of a format");
        }
        Err(e) => e.to_string(),
    };
    let said = refusal();
    let after = tree(&data);
    let unit = std_dir(&data.join("sink")).write_unit();
    assert_unchanged_but_the_sink(&before, &after, unit, name);
    assert_eq!(refusal(), said, "{name}: refused again");
    assert_eq!(
        changes(&after, &tree(&data)),
        Vec::<String>::new(),
        "{name}: refused again, this build changed what it had left"
    );
    said
}

/// The newest file in `dir` whose name ends with `suffix`.
fn newest(dir: &Path, suffix: &str) -> PathBuf {
    let name = names_in(dir)
        .into_iter()
        .rfind(|n| n.ends_with(suffix))
        .unwrap_or_else(|| panic!("{}: no file {suffix}", dir.display()));
    dir.join(name)
}

/// Changes the file at `path` with `change`.
fn patch(path: &Path, change: impl FnOnce(&mut Vec<u8>)) {
    let mut bytes = fs::read(path).unwrap();
    change(&mut bytes);
    fs::write(path, bytes).unwrap();
}

fn set_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

/// Writes at `upto` the CRC-32C of the bytes before it, as each header has
/// one.
fn seal(bytes: &mut [u8], upto: usize) {
    let crc = crc32c(&bytes[..upto]);
    set_u32(bytes, upto, crc);
}

// The log's segments of a later format are refused, with the format named,
// by `crates/wal/tests/unknown_format.rs`, and a record of a later version by
// `crates/core/tests/record_scope.rs`. A close record of another version is
// not taken for one, and the log is then read as after a crash.

#[test]
fn a_view_journal_of_a_later_version_is_refused_and_named() {
    let said = refused("refused-journal", |data| {
        // Version 2 is this build's own (D503): 3 is the next.
        let journal = newest(&data.join("views/p0000"), ".journal");
        patch(&journal, |b| {
            set_u32(b, 4, 3);
            seal(b, 16);
        });
    });
    assert!(
        said.contains("format version 3; this code reads versions 1 and 2"),
        "{said}"
    );
}

#[test]
fn a_view_base_of_a_later_version_is_refused_and_named() {
    let said = refused("refused-base", |data| {
        let base = newest(&data.join("views/p0001"), ".base");
        patch(&base, |b| {
            set_u32(b, 4, 3);
            seal(b, 44);
        });
    });
    assert!(
        said.contains("format version 3; this code reads versions 1 and 2"),
        "{said}"
    );
}

#[test]
fn a_snapshot_file_of_a_later_version_is_refused_and_named() {
    let said = refused("refused-snapshot", |data| {
        let snap = newest(&data.join("p0000/snap"), ".snap");
        patch(&snap, |b| {
            set_u32(b, 4, 2);
            seal(b, 28);
        });
    });
    assert!(
        said.contains("has format version 2; this code reads version 1"),
        "{said}"
    );
}

#[test]
fn a_partition_snapshot_of_a_later_version_is_refused_and_named() {
    let said = refused("refused-payload", |data| {
        let snap = newest(&data.join("p0001/snap"), ".snap");
        patch(&snap, |b| {
            // The payload after the file's header of 32 bytes: its magic
            // ends with its version, and its own CRC-32C ends it.
            assert_eq!(
                &b[32..40],
                b"ZRSNAP\0\x02",
                "a partition's snapshot of version 2"
            );
            b[39] = 7;
            let end = b.len() - 4;
            let crc = crc32c(&b[32..end]);
            set_u32(b, end, crc);
            let crc = crc32c(&b[32..]);
            set_u32(b, 24, crc);
            seal(b, 28);
        });
    });
    assert!(
        said.contains("format version 7; this code reads versions 2 to 6"),
        "{said}"
    );
}

#[test]
fn a_blob_file_of_a_later_version_is_refused_and_named() {
    let x = Expected::load();
    let scratch = Scratch::new("refused-blob");
    let data = scratch.copy("data");
    let (blob, _) = *x
        .holds
        .blobs
        .iter()
        .find(|(blob, _)| blob.len == 4096)
        .expect("a blob of 4096 bytes");
    let hex = blob.hex();
    let file = data
        .join("blobs")
        .join(&hex[..2])
        .join(format!("{hex}-{}.blob", blob.len));
    patch(&file, |b| {
        set_u32(b, 4, 2);
        seal(b, 48);
    });
    let before = tree(&data);
    let store = FileBlobStore::open(std_dir(&data.join("blobs")), BlobConfig::default()).unwrap();
    let mut buf = vec![0u8; 4096];
    let said = match store.read(&blob, 0, &mut buf) {
        Ok(n) => panic!("this build read {n} bytes of a blob file of a later version"),
        Err(e) => e.to_string(),
    };
    drop(store);
    assert_eq!(
        changes(&before, &tree(&data)),
        Vec::<String>::new(),
        "the blob store changed the directory it refused a file of"
    );
    assert!(
        said.contains("has format version 2; this code reads version 1"),
        "{said}"
    );
}

/// What 0.2.0 read of one partition's state, restored from the newest
/// snapshot and replayed with its own engine, as `read-by-0.2.0.txt` says.
#[derive(Debug, Default)]
struct StateRead {
    applied: Lsn,
    accounts: usize,
    total: u64,
    padded: u64,
    balances: BTreeMap<String, u64>,
}

/// The state lines of `read-by-0.2.0.txt`: `p0 state: ok applied 185, 8
/// accounts, total 7755, padded 1081`, then `p0 state balance acct-00 1393`
/// for each account.
fn read_by_0_2_0() -> BTreeMap<PartitionId, StateRead> {
    let path = fixtures().join("read-by-0.2.0.txt");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let mut states: BTreeMap<PartitionId, StateRead> = BTreeMap::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let w: Vec<&str> = line
            .split([' ', ','])
            .filter(|word| !word.is_empty())
            .collect();
        let Some(p) = w
            .first()
            .and_then(|word| word.strip_prefix('p')?.parse().ok())
        else {
            continue;
        };
        let state = states.entry(p).or_default();
        match w[1..] {
            [
                "state:",
                "ok",
                "applied",
                applied,
                accounts,
                "accounts",
                "total",
                total,
                "padded",
                padded,
            ] => {
                state.applied = Lsn(number(applied, line));
                state.accounts = number(accounts, line);
                state.total = number(total, line);
                state.padded = number(padded, line);
            }
            ["state", "balance", key, balance] => {
                state
                    .balances
                    .insert(key.to_string(), number(balance, line));
            }
            _ => {}
        }
    }
    states
}

/// A partition's state as this build's engine makes it: restored from the
/// newest snapshot of the partition and replayed with `records` after it, up
/// to `upto`. Returns the position of the snapshot too.
fn replayed(
    data: &Path,
    p: PartitionId,
    records: &[(Lsn, Vec<u8>)],
    upto: Lsn,
) -> (Lsn, Core<Ledger>) {
    let mut store = FileSnapshotStore::open(
        std_dir(&data.join(format!("p{p:04}")).join("snap")),
        DEFAULT_KEEP,
    )
    .unwrap();
    let (at, bytes) = store
        .latest()
        .unwrap_or_else(|e| panic!("p{p}: this build does not read the snapshot: {e}"))
        .unwrap_or_else(|| panic!("p{p}: no snapshot"));
    let config = EngineConfig::default();
    let mut core = Core::restore(
        Arc::new(Ledger),
        p,
        config.idem_entries,
        config.idem_bytes,
        at,
        &bytes,
    )
    .unwrap_or_else(|e| {
        panic!(
            "p{p}: this build does not restore the snapshot at {}: {e}",
            at.0
        )
    });
    for (lsn, payload) in records {
        if *lsn > core.applied() && *lsn <= upto {
            core.apply_record(*lsn, payload).unwrap_or_else(|e| {
                panic!("p{p}: this build does not apply record {}: {e}", lsn.0)
            });
        }
    }
    assert_eq!(core.applied(), upto, "p{p}: the records replayed");
    (at, core)
}

#[test]
fn the_whole_state_of_each_partition_reads_back_as_0_2_0_read_it() {
    let x = Expected::load();
    let scratch = Scratch::new("state");
    let data = scratch.copy("data");
    let read = read_by_0_2_0();

    // 0.2.0's read has no line for the reminders. They come from the
    // commands: each was set for an hour and, but the ones never forgotten,
    // forgotten at once, so none came due, and those never forgotten are
    // the timers pending.
    let commands = fs::read_to_string(fixtures().join("commands.txt")).unwrap();
    let (mut set, mut pending) = (0, BTreeSet::new());
    for line in commands.lines().filter(|l| l.contains(" -> accepted ")) {
        let w: Vec<&str> = line.split(' ').collect();
        match w[3] {
            "remind" => {
                assert_eq!(w[5], "3600000", "{line}");
                set += 1;
                pending.insert((w[1], w[4]));
            }
            "forget" => {
                pending.remove(&(w[1], w[4]));
            }
            _ => {}
        }
    }
    assert!(set > 0, "commands.txt sets no reminder");

    let mut timers = 0;
    for p in 0..x.partitions {
        let snap = data.join(format!("p{p:04}")).join("snap");
        let files = names_in(&snap);
        let (_, _, records) = read_log(&data, p, x.segment_size);
        let (at, core) = replayed(&data, p, &records, x.logs[&p].last);
        assert_eq!(
            at, x.snapshots[&p],
            "p{p}: the snapshot restored is not the newest"
        );
        assert_eq!(
            names_in(&snap),
            files,
            "p{p}: reading the newest snapshot passed over a file or removed one"
        );
        let state = core.state();
        let by = read
            .get(&p)
            .unwrap_or_else(|| panic!("read-by-0.2.0.txt: no state of p{p}"));
        assert_eq!(
            (
                core.applied(),
                state.accounts.len(),
                state.total(),
                state.padded
            ),
            (by.applied, by.accounts, by.total, by.padded),
            "p{p}: applied, accounts, total and padded, against 0.2.0's read"
        );
        let balances: BTreeMap<String, u64> = state
            .accounts
            .iter()
            .map(|(key, balance)| (String::from_utf8_lossy(key).into_owned(), *balance))
            .collect();
        assert_eq!(balances, by.balances, "p{p}: the balances");
        for (key, (at, balance)) in &x.holds.accounts {
            if *at == p {
                assert_eq!(state.balance(key.as_bytes()), *balance, "p{p}: {key}");
            }
        }
        assert_eq!(
            (state.reminded, state.last_note.as_slice()),
            (0, &b""[..]),
            "p{p}: a reminder came due"
        );
        timers += core.timers();
    }
    assert_eq!(timers, pending.len(), "the timers pending");
}

/// A runtime of this build over a data directory with its logs, its
/// snapshots and its blobs, and no view or sink.
fn start_bare(dir: &Path, x: &Expected) -> Runtime<Ledger> {
    let storage = DirStorage::open(dir).unwrap().segment_size(x.segment_size);
    let blobs = FileBlobStore::open(std_dir(&dir.join("blobs")), BlobConfig::default()).unwrap();
    Runtime::builder(Ledger)
        .partitions(x.partitions)
        .configure(|c| (c.snapshot_every, c.snapshot_on_shutdown) = (0, false))
        .storage(storage)
        .blobs(blobs)
        .start()
        .unwrap_or_else(|e| panic!("this build does not open the directory: {e}"))
}

fn balance_of(handle: &Handle<Ledger>, key: &str) -> u64 {
    match handle.query(key.as_bytes(), Query::Balance).wait() {
        Outcome::Answer {
            answer: Answer(n), ..
        } => n,
        outcome => panic!("{key}: answered {outcome:?}"),
    }
}

/// The batches of a log segment of format 1, after its header of 64 bytes:
/// where each starts, its length, and how many records it holds.
fn batches_of_format_1(segment: &[u8]) -> Vec<(usize, usize, u64)> {
    let u32_at = |at: usize| u32::from_le_bytes(segment[at..at + 4].try_into().unwrap());
    let mut batches = Vec::new();
    let mut at = 64;
    while at + 32 <= segment.len() && &segment[at..at + 4] == b"ZRB1" {
        let len = 32 + u32_at(at + 16) as usize;
        batches.push((at, len, u64::from(u32_at(at + 4))));
        at += len;
    }
    batches
}

/// The batches of a log segment of format 3, after its header of 64 bytes:
/// where each starts, its length, padding included, and the length of its
/// padding. The length of the padding is the high half of the flags in
/// bytes 40 to 44 of a batch's header of 48 bytes.
fn batches_of_format_3(segment: &[u8]) -> Vec<(usize, usize, usize)> {
    let u32_at = |at: usize| u32::from_le_bytes(segment[at..at + 4].try_into().unwrap());
    let mut batches = Vec::new();
    let mut at = 64;
    while at + 48 <= segment.len() && &segment[at..at + 4] == b"ZRB3" {
        let pad = (u32_at(at + 40) >> 16) as usize;
        let len = 48 + u32_at(at + 32) as usize + pad;
        batches.push((at, len, pad));
        at += len;
    }
    batches
}

#[test]
fn a_data_directory_of_0_2_0_whose_logs_were_not_closed_in_order_opens_as_after_a_crash() {
    let x = Expected::load();
    let scratch = Scratch::new("crash");
    let data = scratch.copy("data");
    for p in 0..x.partitions {
        fs::remove_file(log_dir(&data, p).join("closed")).unwrap();
    }
    let open = Open::start(&data, &x, Snapshots::Never)
        .unwrap_or_else(|e| panic!("this build does not open the directory: {e}"));
    open.check(&x.holds, "opened as after a crash");
    open.stop();
    for p in 0..x.partitions {
        let (first, last, records) = read_log(&data, p, x.segment_size);
        let log = &x.logs[&p];
        assert_eq!(
            (first, last, records.len()),
            (log.first, log.last, log.records),
            "p{p}"
        );
        assert_eq!(digest(&records), log.digest, "p{p}: the records read back");
    }
}

#[test]
fn a_last_batch_of_0_2_0_torn_in_its_write_is_dropped_and_nothing_before_it() {
    // What a crash leaves when it cuts the last write of a log short: the
    // sectors of the batch it did not reach as the segment had them, zeros,
    // and no record of a close. The batch was never acknowledged, and the
    // view and the sink, which follow only what is durable, never saw it;
    // so the directory is opened without them.
    let x = Expected::load();
    let scratch = Scratch::new("torn");
    let raw = scratch.copy("raw");
    let data = scratch.copy("data");
    let mut ends = BTreeMap::new();
    for p in 0..x.partitions {
        let (_, _, records) = read_log(&raw, p, x.segment_size);
        let log = &x.logs[&p];
        assert_eq!(records.len(), log.records, "p{p}");
        let segs = &x.segments[&p];
        let last = segs[segs.len() - 2];
        let path = log_dir(&data, p).join(format!("{last:010}.seg"));
        let mut segment = fs::read(&path).unwrap();
        let &(start, len, count) = batches_of_format_1(&segment)
            .last()
            .unwrap_or_else(|| panic!("p{p}: no batch in segment {last}"));
        let from = start + 32 + (len - 32) / 2;
        assert!(
            segment[from..start + len].iter().any(|&b| b != 0),
            "p{p}: the half of the last batch to be lost is zeros already"
        );
        segment[from..start + len].fill(0);
        fs::write(&path, &segment).unwrap();
        fs::remove_file(log_dir(&data, p).join("closed")).unwrap();
        let end = Lsn(log.last.0 - count);
        assert!(
            x.snapshots[&p] <= end,
            "p{p}: the newest snapshot is past the batch that is torn"
        );
        let kept = records.len() - count as usize;
        ends.insert(p, (end, records[..kept].to_vec()));
    }

    // Each balance is what this build's engine makes of the records before
    // the torn batch.
    let runtime = start_bare(&data, &x);
    let handle = runtime.handle();
    for (p, (end, records)) in &ends {
        let (_, core) = replayed(&raw, *p, records, *end);
        let state = core.state();
        for (key, (at, _)) in &x.holds.accounts {
            if at == p {
                assert_eq!(
                    balance_of(&handle, key),
                    state.balance(key.as_bytes()),
                    "p{p}: {key}"
                );
            }
        }
    }
    // The next record takes the position of the first one dropped.
    let mut added: BTreeMap<PartitionId, Vec<u8>> = BTreeMap::new();
    for (key, (p, _)) in &x.holds.accounts {
        if added.contains_key(p) {
            continue;
        }
        let command = Ledger.decode_command("deposit", b"1").unwrap();
        let Outcome::Accepted { position, .. } = handle.command(key.as_bytes(), command).wait()
        else {
            panic!("{key}: a deposit after the torn batch was not accepted");
        };
        assert_eq!(
            position,
            Position {
                partition: *p,
                lsn: ends[p].0.next(),
            },
            "{key}"
        );
        added.insert(*p, key.as_bytes().to_vec());
    }
    assert_eq!(added.len(), x.partitions as usize);
    drop(handle);
    runtime.shutdown();

    // The log holds every record before the torn batch, as 0.2.0 wrote it,
    // and the one appended after.
    for (p, (end, records)) in &ends {
        let (first, last, now) = read_log(&data, *p, x.segment_size);
        assert_eq!((first, last), (x.logs[p].first, end.next()), "p{p}");
        assert_eq!(
            digest(&now[..records.len()]),
            digest(records),
            "p{p}: the records before the torn batch"
        );
    }
}
