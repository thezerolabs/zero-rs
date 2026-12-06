//! A model of a view's compaction when it is spread over commits, on a
//! simulated disk that is crashed at every step.
//!
//! The model is a small store of its own with the simplest encoding that
//! will do. What it holds to is the order of the steps that change the
//! disk, which is the order `FileViewStore` follows:
//!
//! * A compaction writes the base file of the next generation under its
//!   temporary name, a part with each commit. A part is a page of entries
//!   copied from the map, from the key after the last one copied. Unless
//!   the page was the last, the commit's own batch follows it in the file,
//!   because the batch may change keys that were copied already. Read in
//!   order, the parts give the map as it was when the last page was copied.
//! * Until then every commit goes to the journal of the old generation as
//!   it always did, so the old generation stays whole and a crash loses
//!   nothing: opening removes the temporary file.
//! * With the last page the file is synced and renamed and the directory is
//!   synced; the journal of the new generation is created, synced and
//!   renamed and the directory is synced again; the files of the old
//!   generation are removed. The commit's batch then goes to the new
//!   journal.
//! * A page is as long as the step and the commit's batch together, so that
//!   the entries left to copy shrink by a step with each commit, whatever
//!   the commits add.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::ops::Bound;
use std::sync::Arc;

use zr_base::{Rng, crc32c};
use zr_io::{Dir, File, SimClock, SimDisk};
use zr_testkit::stores::IoSteps;

const DIR: &str = "view";
/// The bytes of a journal's header, which is its generation.
const HEADER: u64 = 8;

/// What a view holds.
#[derive(Clone, Default, PartialEq, Eq)]
struct Map {
    entries: BTreeMap<u8, Vec<u8>>,
    checkpoint: u64,
}

/// The changes of one commit.
#[derive(Clone, Default)]
struct Batch {
    puts: Vec<(u8, Vec<u8>)>,
    deletes: Vec<u8>,
}

impl Map {
    fn apply(&mut self, batch: &Batch, checkpoint: u64) {
        for (key, value) in &batch.puts {
            self.entries.insert(*key, value.clone());
        }
        for key in &batch.deletes {
            self.entries.remove(key);
        }
        self.checkpoint = checkpoint;
    }

    fn describe(&self) -> String {
        let bytes: usize = self.entries.values().map(Vec::len).sum();
        format!(
            "{} entries of {bytes} bytes at checkpoint {}",
            self.entries.len(),
            self.checkpoint
        )
    }
}

/// What an entry counts for in a page.
fn entry_size(value: &[u8]) -> u64 {
    9 + value.len() as u64
}

/// A batch and its checkpoint as they are written, in a journal and in a
/// base file alike: the length of the body, its checksum, and the body.
fn encode(batch: &Batch, checkpoint: u64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&checkpoint.to_le_bytes());
    body.extend_from_slice(&(batch.puts.len() as u32).to_le_bytes());
    body.extend_from_slice(&(batch.deletes.len() as u32).to_le_bytes());
    for (key, value) in &batch.puts {
        body.push(*key);
        body.extend_from_slice(&(value.len() as u32).to_le_bytes());
        body.extend_from_slice(value);
    }
    body.extend_from_slice(&batch.deletes);
    let mut record = Vec::with_capacity(8 + body.len());
    record.extend_from_slice(&(body.len() as u32).to_le_bytes());
    record.extend_from_slice(&crc32c(&body).to_le_bytes());
    record.extend_from_slice(&body);
    record
}

fn number(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// The record at the start of `bytes`, if a whole one is there: its batch,
/// its checkpoint, and how many bytes it takes.
fn decode(bytes: &[u8]) -> Option<(Batch, u64, usize)> {
    let len = number(bytes, 0)? as usize;
    let crc = number(bytes, 4)?;
    let body = bytes.get(8..8 + len)?;
    if crc32c(body) != crc {
        return None;
    }
    let checkpoint = u64::from_le_bytes(body.get(0..8)?.try_into().ok()?);
    let puts = number(body, 8)?;
    let deletes = number(body, 12)? as usize;
    let mut at = 16;
    let mut batch = Batch::default();
    for _ in 0..puts {
        let key = *body.get(at)?;
        let value_len = number(body, at + 1)? as usize;
        let value = body.get(at + 5..at + 5 + value_len)?;
        batch.puts.push((key, value.to_vec()));
        at += 5 + value_len;
    }
    batch.deletes = body.get(at..at + deletes)?.to_vec();
    (at + deletes == body.len()).then_some((batch, checkpoint, 8 + len))
}

fn read_all(file: &dyn File) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; file.len()? as usize];
    let mut at = 0;
    while at < bytes.len() {
        let read = file.read_at(at as u64, &mut bytes[at..])?;
        if read == 0 {
            bytes.truncate(at);
        }
        at += read;
    }
    Ok(bytes)
}

fn base_name(generation: u64) -> String {
    format!("{generation:04}.base")
}

fn journal_name(generation: u64) -> String {
    format!("{generation:04}.journal")
}

fn temp_name(name: &str) -> String {
    format!("{name}.tmp")
}

fn temp_files(disk: &SimDisk) -> Vec<String> {
    let names = disk.dir(DIR).list().expect("list");
    names
        .into_iter()
        .filter(|name| name.ends_with(".tmp"))
        .collect()
}

fn padded_len(len: usize, unit: usize) -> usize {
    len.next_multiple_of(unit)
}

/// Creates the journal of `generation` with its header padded to the
/// directory's write unit, synced, under its name. The caller syncs the
/// directory.
fn create_journal(dir: &dyn Dir, generation: u64) -> io::Result<(Box<dyn File>, u64)> {
    let name = journal_name(generation);
    let mut header = vec![0u8; padded_len(HEADER as usize, dir.write_unit())];
    header[..8].copy_from_slice(&generation.to_le_bytes());
    let mut file = dir.create(&temp_name(&name))?;
    file.write_at(0, &header)?;
    file.sync()?;
    dir.rename(&temp_name(&name), &name)?;
    Ok((file, header.len() as u64))
}

/// The base file of the next generation while it is written.
struct Copying {
    file: Box<dyn File>,
    len: u64,
    /// The last key copied.
    cursor: Option<u8>,
    pages: u64,
}

impl Copying {
    /// Copies the next page of `map` into the file: the entries from the
    /// key after the last one copied, until they come to `limit` bytes.
    /// Returns whether no entry is left to copy.
    fn page(&mut self, map: &Map, limit: u64) -> io::Result<bool> {
        let from = match self.cursor {
            Some(key) => Bound::Excluded(key),
            None => Bound::Unbounded,
        };
        let mut page = Batch::default();
        let mut size = 0;
        for (key, value) in map.entries.range((from, Bound::Unbounded)) {
            page.puts.push((*key, value.clone()));
            self.cursor = Some(*key);
            size += entry_size(value);
            if size >= limit {
                break;
            }
        }
        let part = encode(&page, map.checkpoint);
        self.file.write_at(self.len, &part)?;
        self.len += part.len() as u64;
        self.pages += 1;
        let left = match self.cursor {
            Some(key) => map
                .entries
                .range((Bound::Excluded(key), Bound::Unbounded))
                .next()
                .is_some(),
            None => false,
        };
        Ok(!left)
    }
}

/// The model store.
struct Sketch {
    dir: Arc<dyn Dir>,
    /// How much of the map a commit copies, beside its own batch's length.
    step: u64,
    /// The length of the journal from which a compaction begins.
    due: u64,
    map: Map,
    generation: u64,
    journal: Box<dyn File>,
    /// Current padded write offset in `journal`, aligned to the write unit.
    journal_len: u64,
    /// Unpadded header and record bytes in `journal`, checked against `due`.
    journal_bytes: u64,
    copying: Option<Copying>,
    /// Whether the last page of a compaction has been written and the
    /// steps that follow it have not all been taken.
    finishing: bool,
    /// The compactions that ended after more than one page.
    spread: u64,
    /// The parts of the base file that opening read.
    parts_opened: u64,
}

impl Sketch {
    fn open(dir: Arc<dyn Dir>, step: u64, due: u64) -> io::Result<Sketch> {
        let mut bases = BTreeSet::new();
        let mut journals = BTreeSet::new();
        for name in dir.list()? {
            if name.ends_with(".tmp") {
                dir.remove(&name)?;
            } else if let Some(generation) = name.strip_suffix(".base") {
                bases.insert(generation.parse::<u64>().expect("a generation"));
            } else if let Some(generation) = name.strip_suffix(".journal") {
                journals.insert(generation.parse::<u64>().expect("a generation"));
            }
        }
        let newest = bases.last().copied();
        let generation = newest.unwrap_or(0);
        assert!(
            journals.last().is_none_or(|&journal| journal <= generation),
            "a journal has its name before its base file is durable"
        );
        let mut map = Map::default();
        let mut parts_opened = 0;
        if newest.is_some() {
            let bytes = read_all(&*dir.open(&base_name(generation))?)?;
            let mut at = 0;
            while at < bytes.len() {
                let (batch, checkpoint, len) =
                    decode(&bytes[at..]).expect("a base file that has its name is whole");
                assert!(checkpoint >= map.checkpoint);
                map.apply(&batch, checkpoint);
                at += len;
                parts_opened += 1;
            }
        }
        let unit = dir.write_unit();
        let header_len = padded_len(HEADER as usize, unit);
        let (journal, journal_len, journal_bytes) = if journals.contains(&generation) {
            let mut file = dir.open(&journal_name(generation))?;
            let bytes = read_all(&*file)?;
            assert!(
                bytes.len() >= header_len && bytes[..8] == generation.to_le_bytes(),
                "a journal that has its name has its header"
            );
            let mut at = header_len;
            let mut journal_bytes = HEADER;
            while at < bytes.len() {
                let Some((batch, checkpoint, len)) = decode(&bytes[at..]) else {
                    break;
                };
                let step = padded_len(len, unit);
                if at + step > bytes.len() {
                    break;
                }
                assert!(checkpoint >= map.checkpoint);
                map.apply(&batch, checkpoint);
                at += step;
                journal_bytes += len as u64;
            }
            if at < bytes.len() {
                // A tail torn by a crash.
                file.set_len(at as u64)?;
                file.sync()?;
            }
            (file, at as u64, journal_bytes)
        } else {
            if newest.is_some() {
                // The base file is durable before the journal has its name.
                dir.sync()?;
            }
            let (file, len) = create_journal(&*dir, generation)?;
            (file, len, HEADER)
        };
        dir.sync()?;
        for &old in bases.range(..generation) {
            let _ = dir.remove(&base_name(old));
        }
        for &old in journals.range(..generation) {
            let _ = dir.remove(&journal_name(old));
        }
        Ok(Sketch {
            dir,
            step,
            due,
            map,
            generation,
            journal,
            journal_len,
            journal_bytes,
            copying: None,
            finishing: false,
            spread: 0,
            parts_opened,
        })
    }

    fn commit(&mut self, batch: &Batch, checkpoint: u64) -> io::Result<()> {
        let record = encode(batch, checkpoint);
        if self.copying.is_none() && self.journal_bytes >= self.due {
            let name = temp_name(&base_name(self.generation + 1));
            self.copying = Some(Copying {
                file: self.dir.create(&name)?,
                len: 0,
                cursor: None,
                pages: 0,
            });
        }
        if let Some(copying) = &mut self.copying {
            // The batch adds at most its own length to what is left to
            // copy, so what is left shrinks by a step at least.
            if copying.page(&self.map, self.step + record.len() as u64)? {
                self.finish()?;
            } else {
                // The batch may change what was copied already.
                copying.file.write_at(copying.len, &record)?;
                copying.len += record.len() as u64;
                copying.file.sync()?;
            }
        }
        let record_len = record.len() as u64;
        let mut padded = record;
        padded.resize(padded_len(padded.len(), self.dir.write_unit()), 0);
        self.journal.write_at(self.journal_len, &padded)?;
        self.journal.sync()?;
        self.journal_len += padded.len() as u64;
        self.journal_bytes += record_len;
        self.map.apply(batch, checkpoint);
        Ok(())
    }

    /// Gives the base file its name and moves to the next generation.
    fn finish(&mut self) -> io::Result<()> {
        let Some(mut copying) = self.copying.take() else {
            return Ok(());
        };
        self.finishing = true;
        let next = self.generation + 1;
        copying.file.sync()?;
        drop(copying.file);
        self.dir
            .rename(&temp_name(&base_name(next)), &base_name(next))?;
        // The base file is durable before the journal has its name.
        self.dir.sync()?;
        let (journal, journal_len) = create_journal(&*self.dir, next)?;
        self.dir.sync()?;
        let old = self.generation;
        self.generation = next;
        self.journal = journal;
        self.journal_len = journal_len;
        self.journal_bytes = HEADER;
        if old > 0 {
            let _ = self.dir.remove(&base_name(old));
        }
        let _ = self.dir.remove(&journal_name(old));
        self.finishing = false;
        if copying.pages > 1 {
            self.spread += 1;
        }
        Ok(())
    }
}

/// Checks what a store holds against what it may hold: the state after the
/// last acknowledged batch, or that state with the batch that was cut short
/// applied whole. Returns the state found, and whether it includes the
/// batch in doubt.
fn settle(found: Map, acked: Map, in_doubt: Option<Map>, what: &str) -> (Map, bool) {
    if in_doubt.as_ref() == Some(&found) {
        return (found, true);
    }
    if found == acked {
        return (found, false);
    }
    panic!(
        "{what}: the store holds {}; with every acknowledged batch it would hold {}, and with \
         the batch in doubt as well {}",
        found.describe(),
        acked.describe(),
        in_doubt.map_or("(no batch was in doubt)".to_string(), |map| map.describe())
    );
}

const SEEDS: u64 = 8;
const STEP: u64 = 300;
const DUE: u64 = 2500;
const COMMITS: usize = 18;
const COMMITS_AFTER: usize = 10;

fn next_batch(rng: &mut Rng, model: &Map) -> (Batch, u64) {
    let mut batch = Batch::default();
    for _ in 0..1 + rng.below(3) {
        let len = if rng.below(5) == 0 {
            rng.below(1500)
        } else {
            rng.below(400)
        };
        let mut value = vec![0u8; len as usize];
        rng.fill(&mut value);
        batch.puts.push((rng.below(16) as u8, value));
    }
    for _ in 0..rng.below(2) {
        batch.deletes.push(rng.below(16) as u8);
    }
    (batch, model.checkpoint + 1 + rng.below(2))
}

/// What the crash runs came across, to check that they reached every part
/// of a compaction.
#[derive(Default)]
struct Tally {
    crashes: u64,
    /// Crashes after a first page and before the last.
    while_copying: u64,
    /// The kinds of the steps that a crash fell on in the commit that
    /// wrote the last page.
    kinds_while_finishing: BTreeSet<String>,
    /// After such a crash, the openings that found the old generation and
    /// those that found the new one.
    opened_old: u64,
    opened_new: u64,
    in_doubt_survived: u64,
    in_doubt_lost: u64,
    /// The compactions that ended after more than one page.
    spread: u64,
    /// The openings that read a base file of more than one part.
    spread_bases_opened: u64,
}

/// Where a crash fell.
struct Crashed {
    /// The generation when the commit that was cut short began.
    generation: u64,
    /// Whether that commit had written the last page of a compaction.
    finishing: bool,
    /// The pages written of a compaction that had not come to its last.
    pages: u64,
}

/// Runs the scenario of `seed`, crashed at step `at` if one is given. It
/// then opens what is on the disk, checks it, commits some more, crashes
/// the disk again and checks what opens. Returns how many steps the first
/// part took.
fn run(seed: u64, at: Option<u64>, tally: &mut Tally) -> u64 {
    let what = format!("seed {seed}, crashed at step {at:?}");
    let disk = SimDisk::new(seed, SimClock::new(0));
    let steps = match at {
        Some(at) => {
            let disk = disk.clone();
            IoSteps::crash_at(at, move || disk.crash())
        }
        None => IoSteps::new(),
    };
    let mut rng = Rng::new(seed.wrapping_mul(7919).wrapping_add(1));
    let mut acked = Map::default();
    let mut in_doubt = None;
    let mut crashed = None;
    match Sketch::open(steps.wrap(disk.dir(DIR)), STEP, DUE) {
        Err(e) => assert!(
            steps.crashed(),
            "{what}: opening failed without a crash: {e}"
        ),
        Ok(mut store) => {
            for _ in 0..COMMITS {
                let (batch, checkpoint) = next_batch(&mut rng, &acked);
                let generation = store.generation;
                match store.commit(&batch, checkpoint) {
                    Ok(()) => acked.apply(&batch, checkpoint),
                    Err(e) => {
                        assert!(
                            steps.crashed(),
                            "{what}: a commit failed without a crash: {e}"
                        );
                        let mut next = acked.clone();
                        next.apply(&batch, checkpoint);
                        in_doubt = Some(next);
                        crashed = Some(Crashed {
                            generation,
                            finishing: store.finishing || store.generation != generation,
                            pages: store.copying.as_ref().map_or(0, |copying| copying.pages),
                        });
                        break;
                    }
                }
            }
            assert!(
                store.map == acked,
                "{what}: the store answers with something other than the acknowledged batches"
            );
            tally.spread += store.spread;
        }
    }
    let taken = steps.count();
    match at {
        Some(at) => {
            assert!(steps.crashed(), "{what}: the run took fewer steps");
            tally.crashes += 1;
            if let Some(crashed) = &crashed
                && crashed.finishing
            {
                let kind = format!("{:?}", steps.trace()[at as usize - 1]);
                tally.kinds_while_finishing.insert(kind);
            }
        }
        None => disk.crash(),
    }

    let mut store = Sketch::open(disk.dir(DIR), STEP, DUE)
        .unwrap_or_else(|e| panic!("{what}: opening after the crash failed: {e}"));
    assert_eq!(temp_files(&disk), Vec::<String>::new(), "{what}");
    let had_doubt = in_doubt.is_some();
    let (mut model, was_in_doubt) = settle(store.map.clone(), acked, in_doubt, &what);
    if was_in_doubt {
        tally.in_doubt_survived += 1;
    } else if had_doubt {
        tally.in_doubt_lost += 1;
    }
    if let Some(crashed) = &crashed {
        if crashed.finishing {
            if store.generation == crashed.generation {
                tally.opened_old += 1;
            } else {
                assert_eq!(store.generation, crashed.generation + 1, "{what}");
                tally.opened_new += 1;
            }
        } else {
            // Until its last page is written a compaction changes nothing
            // that opening looks at.
            assert_eq!(store.generation, crashed.generation, "{what}");
            if crashed.pages > 0 {
                tally.while_copying += 1;
            }
        }
    }
    if store.parts_opened > 1 {
        tally.spread_bases_opened += 1;
    }

    // The store carries on from there, through another compaction.
    for _ in 0..COMMITS_AFTER {
        let (batch, checkpoint) = next_batch(&mut rng, &model);
        store
            .commit(&batch, checkpoint)
            .unwrap_or_else(|e| panic!("{what}: a commit after the crash failed: {e}"));
        model.apply(&batch, checkpoint);
    }
    tally.spread += store.spread;
    drop(store);
    disk.crash();
    let store = Sketch::open(disk.dir(DIR), STEP, DUE)
        .unwrap_or_else(|e| panic!("{what}: opening at the end failed: {e}"));
    assert!(
        store.map == model,
        "{what}: at the end the store holds {}, not {}",
        store.map.describe(),
        model.describe()
    );
    assert_eq!(temp_files(&disk), Vec::<String>::new(), "{what}");
    if store.parts_opened > 1 {
        tally.spread_bases_opened += 1;
    }
    taken
}

#[test]
fn a_crash_at_every_step_of_a_compaction_spread_over_commits_loses_nothing() {
    let mut tally = Tally::default();
    let mut steps = 0;
    for seed in 0..SEEDS {
        let taken = run(seed, None, &mut tally);
        for at in 1..=taken {
            run(seed, Some(at), &mut tally);
        }
        steps += taken;
    }
    assert_eq!(tally.crashes, steps);
    assert!(
        tally.while_copying > 0,
        "no crash fell between the first page of a compaction and its last"
    );
    for kind in ["Write", "FileSync", "Rename", "DirSync", "Create", "Remove"] {
        assert!(
            tally.kinds_while_finishing.contains(kind),
            "no crash fell on a {kind} after the last page of a compaction: {:?}",
            tally.kinds_while_finishing
        );
    }
    assert!(
        tally.opened_old > 0 && tally.opened_new > 0,
        "after a crash at the end of a compaction, {} openings found the old generation and {} \
         the new one",
        tally.opened_old,
        tally.opened_new
    );
    assert!(
        tally.in_doubt_survived > 0 && tally.in_doubt_lost > 0,
        "batches cut short by a crash should sometimes survive ({}) and sometimes not ({})",
        tally.in_doubt_survived,
        tally.in_doubt_lost
    );
    assert!(
        tally.spread >= SEEDS,
        "{} compactions took more than one commit, fewer than one a seed",
        tally.spread
    );
    assert!(
        tally.spread_bases_opened > 0,
        "no opening read a base file that a spread compaction wrote"
    );
}

#[test]
fn a_compaction_ends_although_every_commit_adds_more_than_a_step_ahead_of_it() {
    // A compaction begins once the journal holds twenty commits.
    const DUE: u64 = 40_000;
    let disk = SimDisk::new(3, SimClock::new(0));
    let mut store = Sketch::open(disk.dir(DIR), STEP, DUE).expect("open");
    let mut model = Map::default();
    let mut since_due = 0;
    // Keys in ascending order: every put is ahead of what has been copied.
    // Each commit puts two entries of a thousand bytes, more than a step,
    // so a page of a step alone, which is one such entry, would fall
    // further behind with every commit. A page of the step and the batch
    // is three of them, and the forty entries the compaction began with
    // are caught up with in under forty commits.
    for commit in 0..100u64 {
        let mut batch = Batch::default();
        for key in [2 * commit, 2 * commit + 1] {
            batch.puts.push((key as u8, vec![key as u8; 1000]));
        }
        let due = store.copying.is_some() || store.journal_bytes >= DUE;
        store.commit(&batch, commit + 1).expect("commit");
        model.apply(&batch, commit + 1);
        if store.generation > 0 {
            break;
        }
        if due {
            since_due += 1;
        }
        assert!(
            since_due <= 45,
            "after {since_due} commits the compaction has not ended"
        );
    }
    assert_eq!(store.generation, 1);
    assert!(
        store.spread == 1,
        "the compaction took more than one commit"
    );
    assert!(store.map == model);
    drop(store);
    disk.crash();
    let store = Sketch::open(disk.dir(DIR), STEP, DUE).expect("open again");
    assert_eq!(store.generation, 1);
    assert!(store.parts_opened > 1);
    assert!(store.map == model);
}
