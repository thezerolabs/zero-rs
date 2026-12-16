//! Two-step checkpoint persistence: write the intent at the boundary, write the
//! seal once the sealed frontier `F` reaches that boundary, keep two counted
//! seals, and always remove and sync an evicted seal before removing any run
//! file that only it names.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::io;

use zr_io::Dir;

use crate::format::{BOUNDARY_MAX, FileId, FormatError};
use crate::levels::{Levels, remove_seal_before_files};
use crate::listing::{self, Intent, SEAL_HASH_LEN, Seal};
use crate::run::{self, Reads};

/// Default maximum frozen memtables waiting to flush (`frozen_max`).
pub const DEFAULT_FROZEN_MAX: usize = 2;

/// Default soft admission threshold on runs owed (`l0_max`).
pub const DEFAULT_L0_MAX: u64 = 4;

/// Default hard standby wait threshold on runs owed (`l0_hard`).
pub const DEFAULT_L0_HARD: u64 = 16;

/// Number of recent `(boundary, seal_hash)` pairs kept in [`SealRing`].
pub const SEAL_RING_CAP: usize = 64;

/// Upper bound on a checkpoint intent or seal file read into memory (64 MiB).
pub const MAX_CHECKPOINT_FILE_BYTES: u64 = 64 << 20;

/// Minimum log room factor for the disk-backed store: `3 + l0_max` (`7` at the
/// default `l0_max = 4`).
pub fn disk_log_room_factor(l0_max: u64) -> u64 {
    3u64.saturating_add(l0_max)
}

/// Checks that the log holds at least `(3 + l0_max) * snapshot_every` records
/// across `max_batches` (assuming at least `min_records_per_batch.max(1)`
/// records per batch).
pub fn check_disk_log_room(
    max_batches: u64,
    snapshot_every: u64,
    l0_max: u64,
    min_records_per_batch: u64,
) -> Result<(), String> {
    if snapshot_every == 0 {
        return Err(
            "an application with tables needs snapshots: snapshot_every is 0, and \
             without a checkpoint the log could never be released"
                .to_string(),
        );
    }
    let factor = disk_log_room_factor(l0_max);
    let per_batch = min_records_per_batch.max(1);
    let need_records = u128::from(snapshot_every).saturating_mul(u128::from(factor));
    let need_batches = need_records.div_ceil(u128::from(per_batch));
    if u128::from(max_batches) >= need_batches {
        return Ok(());
    }
    let max_snap =
        u128::from(max_batches).saturating_mul(u128::from(per_batch)) / u128::from(factor);
    Err(format!(
        "the log's room is too small for the store on disk: max_batches is {max_batches} \
         (at {per_batch} records/batch) and must cover (3 + l0_max) = {factor} x \
         snapshot_every ({snapshot_every}); raise max_batches to {need_batches} or more, \
         or lower snapshot_every to {max_snap} or less"
    ))
}

/// Canonical file name of the checkpoint intent at `boundary`.
pub fn intent_file_name(boundary: u64) -> String {
    format!("cp-{boundary:016x}.intent")
}

/// Temporary file name used while writing and reading back an intent.
pub fn intent_temp_name(boundary: u64) -> String {
    format!("cp-{boundary:016x}.intent.tmp")
}

/// Canonical file name of the checkpoint seal at `boundary`.
pub fn seal_file_name(boundary: u64) -> String {
    format!("cp-{boundary:016x}.seal")
}

/// Temporary file name used while writing and reading back a seal.
pub fn seal_temp_name(boundary: u64) -> String {
    format!("cp-{boundary:016x}.seal.tmp")
}

fn parse_checkpoint_name(name: &str, suffix: &str) -> Option<u64> {
    let mid = name.strip_prefix("cp-")?.strip_suffix(suffix)?;
    if mid.len() != 16
        || !mid
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    let b = u64::from_str_radix(mid, 16).ok()?;
    (1..=BOUNDARY_MAX).contains(&b).then_some(b)
}

/// Parses a canonical checkpoint intent file name into its 1-based boundary number.
pub fn parse_intent_file_name(name: &str) -> Option<u64> {
    parse_checkpoint_name(name, ".intent")
}

/// Parses a canonical checkpoint seal file name into its 1-based boundary number.
pub fn parse_seal_file_name(name: &str) -> Option<u64> {
    parse_checkpoint_name(name, ".seal")
}

/// Errors produced when persisting or reading checkpoint intent and seal files.
#[derive(Debug)]
pub enum CheckpointError {
    /// Operating-system or simulated disk I/O error.
    Io(io::Error),
    /// Header, checksum, or payload format error.
    Format(FormatError),
    /// Read-back after writing did not match the bytes written.
    ReadBack {
        /// Final target file name.
        name: String,
        /// Human-readable reason.
        reason: String,
    },
    /// Checkpoint file exceeded [`MAX_CHECKPOINT_FILE_BYTES`].
    TooLarge {
        /// File name.
        name: String,
        /// Observed length in bytes.
        len: u64,
        /// Configured upper bound.
        limit: u64,
    },
}

impl From<io::Error> for CheckpointError {
    fn from(e: io::Error) -> CheckpointError {
        CheckpointError::Io(e)
    }
}

impl From<FormatError> for CheckpointError {
    fn from(e: FormatError) -> CheckpointError {
        CheckpointError::Format(e)
    }
}

impl fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CheckpointError::Io(e) => write!(f, "checkpoint I/O error: {e}"),
            CheckpointError::Format(e) => write!(f, "checkpoint format error: {e}"),
            CheckpointError::ReadBack { name, reason } => {
                write!(f, "checkpoint {name} failed read-back: {reason}")
            }
            CheckpointError::TooLarge { name, len, limit } => {
                write!(f, "checkpoint {name} length {len} exceeds limit {limit}")
            }
        }
    }
}

impl std::error::Error for CheckpointError {}

/// Inventory of checkpoint files currently present in a partition directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckpointListing {
    /// Intent boundary numbers, sorted ascending.
    pub intents: Vec<u64>,
    /// Seal boundary numbers, sorted ascending.
    pub seals: Vec<u64>,
    /// Unfinished `*.tmp` files left behind by an interrupted write.
    pub temps: Vec<String>,
}

/// Scans `dir` for canonical checkpoint intents, seals, and leftover `*.tmp` files.
pub fn list_checkpoints(dir: &dyn Dir) -> io::Result<CheckpointListing> {
    let mut listing = CheckpointListing::default();
    for name in dir.list()? {
        if let Some(b) = parse_intent_file_name(&name) {
            listing.intents.push(b);
        } else if let Some(b) = parse_seal_file_name(&name) {
            listing.seals.push(b);
        } else if name.ends_with(".tmp") {
            listing.temps.push(name);
        }
    }
    listing.intents.sort_unstable();
    listing.seals.sort_unstable();
    listing.temps.sort();
    Ok(listing)
}

/// Removes leftover `*.tmp` files in `dir` and syncs the directory if any were removed.
pub fn remove_stale_temps(dir: &dyn Dir) -> io::Result<usize> {
    let temps: Vec<String> = dir
        .list()?
        .into_iter()
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    let mut removed = 0usize;
    for name in temps {
        match dir.remove(&name) {
            Ok(()) => removed += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if removed > 0 {
        dir.sync()?;
    }
    Ok(removed)
}

/// Writes `framed` under `temp`, syncs it, reads it back whole using `reads`, verifies exact byte
/// equality plus `verify(payload)`, renames `temp` to `final_name`, and syncs `dir`.
fn write_framed_atomic(
    dir: &dyn Dir,
    temp: &str,
    final_name: &str,
    framed: &[u8],
    reads: Reads,
    verify: impl FnOnce(&[u8]) -> Result<(), FormatError>,
) -> Result<(), CheckpointError> {
    if dir.exists(temp)? {
        dir.remove(temp)?;
    }
    let mut file = dir.create(temp)?;
    let write_res = file.write_at(0, framed).and_then(|()| file.sync());
    drop(file);
    if let Err(err) = write_res {
        let _ = dir.remove(temp);
        return Err(CheckpointError::Io(err));
    }
    let check_res = (|| -> Result<(), CheckpointError> {
        let rf = dir.open(temp)?;
        let len = rf.len()?;
        if len != framed.len() as u64 {
            return Err(CheckpointError::ReadBack {
                name: final_name.to_string(),
                reason: format!("length {len} differs from written {}", framed.len()),
            });
        }
        let mut back = vec![0u8; framed.len()];
        run::read_exact(&*rf, 0, &mut back, reads).map_err(|e| CheckpointError::ReadBack {
            name: final_name.to_string(),
            reason: e.to_string(),
        })?;
        if back != framed {
            return Err(CheckpointError::ReadBack {
                name: final_name.to_string(),
                reason: "bytes read back differ from bytes written".to_string(),
            });
        }
        let (_, payload) = listing::read_file(&back)?;
        verify(payload)?;
        Ok(())
    })();
    if let Err(err) = check_res {
        let _ = dir.remove(temp);
        return Err(err);
    }
    if let Err(err) = dir.rename(temp, final_name) {
        let _ = dir.remove(temp);
        return Err(CheckpointError::Io(err));
    }
    dir.sync()?;
    Ok(())
}

fn read_framed(dir: &dyn Dir, name: &str, reads: Reads) -> Result<(u64, Vec<u8>), CheckpointError> {
    let file = dir.open(name)?;
    let len = file.len()?;
    if len < listing::FILE_HEADER as u64 {
        return Err(CheckpointError::Format(FormatError::Damaged {
            what: "a checkpoint file",
            why: "it is shorter than its header",
        }));
    }
    if len > MAX_CHECKPOINT_FILE_BYTES {
        return Err(CheckpointError::TooLarge {
            name: name.to_string(),
            len,
            limit: MAX_CHECKPOINT_FILE_BYTES,
        });
    }
    let len_usize = usize::try_from(len).map_err(|_| CheckpointError::TooLarge {
        name: name.to_string(),
        len,
        limit: MAX_CHECKPOINT_FILE_BYTES,
    })?;
    let mut buf = vec![0u8; len_usize];
    run::read_exact(&*file, 0, &mut buf, reads)?;
    let (pos, payload) = listing::read_file(&buf)?;
    Ok((pos, payload.to_vec()))
}

/// Persists `intent` atomically in `dir` and reads it back whole before renaming.
pub fn write_intent(
    dir: &dyn Dir,
    intent: &Intent,
    reads: Reads,
) -> Result<String, CheckpointError> {
    let payload = intent.encode()?;
    let framed = listing::file_bytes(intent.position, &payload);
    let temp = intent_temp_name(intent.boundary);
    let name = intent_file_name(intent.boundary);
    write_framed_atomic(dir, &temp, &name, &framed, reads, |back_payload| {
        let decoded = Intent::decode(back_payload)?;
        if decoded.boundary != intent.boundary || decoded.position != intent.position {
            return Err(FormatError::Damaged {
                what: "an intent",
                why: "read-back boundary or position differs",
            });
        }
        Ok(())
    })?;
    Ok(name)
}

/// Persists `seal` atomically in `dir`, reads it back whole, and returns `(file_name, seal_hash)`.
pub fn write_seal(
    dir: &dyn Dir,
    seal: &Seal,
    reads: Reads,
) -> Result<(String, [u8; SEAL_HASH_LEN]), CheckpointError> {
    let payload = seal.encode()?;
    let hash = listing::seal_hash(&payload);
    let framed = listing::file_bytes(seal.position, &payload);
    let temp = seal_temp_name(seal.boundary);
    let name = seal_file_name(seal.boundary);
    write_framed_atomic(dir, &temp, &name, &framed, reads, |back_payload| {
        let decoded = Seal::decode(back_payload)?;
        if decoded.boundary != seal.boundary || decoded.position != seal.position {
            return Err(FormatError::Damaged {
                what: "a seal",
                why: "read-back boundary or position differs",
            });
        }
        Ok(())
    })?;
    Ok((name, hash))
}

/// Reads and validates the intent file for `boundary` from `dir`.
pub fn read_intent(dir: &dyn Dir, boundary: u64, reads: Reads) -> Result<Intent, CheckpointError> {
    let name = intent_file_name(boundary);
    let (pos, payload) = read_framed(dir, &name, reads)?;
    let intent = Intent::decode(&payload)?;
    if intent.boundary != boundary || intent.position != pos {
        return Err(CheckpointError::Format(FormatError::Damaged {
            what: "an intent",
            why: "its header position or file name does not match its payload",
        }));
    }
    Ok(intent)
}

/// Reads and validates the seal file for `boundary` from `dir`, returning `(seal, seal_hash)`.
pub fn read_seal(
    dir: &dyn Dir,
    boundary: u64,
    reads: Reads,
) -> Result<(Seal, [u8; SEAL_HASH_LEN]), CheckpointError> {
    let name = seal_file_name(boundary);
    let (pos, payload) = read_framed(dir, &name, reads)?;
    let seal = Seal::decode(&payload)?;
    if seal.boundary != boundary || seal.position != pos {
        return Err(CheckpointError::Format(FormatError::Damaged {
            what: "a seal",
            why: "its header position or file name does not match its payload",
        }));
    }
    let hash = listing::seal_hash(&payload);
    Ok((seal, hash))
}

/// Outcome of comparing a peer's reported `(boundary, seal_hash)` against [`SealRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealCompare {
    /// Local seal hash matched the peer's report.
    Match,
    /// Local seal hash differed from the peer's report at the same boundary.
    Mismatch {
        /// Local 16-byte seal hash prefix.
        local: [u8; SEAL_HASH_LEN],
        /// Peer-reported 16-byte seal hash prefix.
        remote: [u8; SEAL_HASH_LEN],
    },
    /// Boundary is outside the 64-seal ring (too old or not yet sealed locally).
    Uncompared,
}

/// Bounded ring of the last [`SEAL_RING_CAP`] (64) `(boundary, seal_hash)` pairs for replica
/// cross-checking.
#[derive(Clone, Debug, Default)]
pub struct SealRing {
    entries: VecDeque<(u64, [u8; SEAL_HASH_LEN])>,
    uncompared: u64,
    mismatches: u64,
}

impl SealRing {
    /// Creates an empty seal hash ring.
    pub fn new() -> SealRing {
        SealRing::default()
    }

    /// Records `(boundary, hash)`, replacing an existing entry for `boundary` or evicting the
    /// oldest entry once past [`SEAL_RING_CAP`].
    pub fn record(&mut self, boundary: u64, hash: [u8; SEAL_HASH_LEN]) {
        if let Some(entry) = self.entries.iter_mut().find(|(b, _)| *b == boundary) {
            entry.1 = hash;
            return;
        }
        if self.entries.len() == SEAL_RING_CAP {
            self.entries.pop_front();
        }
        self.entries.push_back((boundary, hash));
    }

    /// Looks up the recorded seal hash for `boundary`, if still in the ring.
    pub fn get(&self, boundary: u64) -> Option<[u8; SEAL_HASH_LEN]> {
        self.entries
            .iter()
            .find(|(b, _)| *b == boundary)
            .map(|(_, h)| *h)
    }

    /// Compares a peer's `(boundary, remote)` against the ring, updating counters.
    pub fn compare(&mut self, boundary: u64, remote: [u8; SEAL_HASH_LEN]) -> SealCompare {
        match self.get(boundary) {
            Some(local) if local == remote => SealCompare::Match,
            Some(local) => {
                self.mismatches = self.mismatches.saturating_add(1);
                SealCompare::Mismatch { local, remote }
            }
            None => {
                self.uncompared = self.uncompared.saturating_add(1);
                SealCompare::Uncompared
            }
        }
    }

    /// Number of peer seal reports that fell outside the ring.
    pub fn uncompared_reports(&self) -> u64 {
        self.uncompared
    }

    /// Number of peer seal reports whose hash differed from the local seal.
    pub fn mismatch_reports(&self) -> u64 {
        self.mismatches
    }

    /// Number of entries currently stored in the ring.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the ring is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Summary returned when a checkpoint seal finishes read-back and starts counting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CountedSealOutcome {
    /// Boundary number of the newly counted checkpoint.
    pub boundary: u64,
    /// Log position of the newly counted checkpoint.
    pub position: u64,
    /// Canonical seal file name.
    pub seal_name: String,
    /// First 16 bytes of SHA-256 over the seal payload.
    pub seal_hash: [u8; SEAL_HASH_LEN],
    /// Boundary evicted when more than two seals were kept (its seal was removed and synced
    /// before any run file in `removed_runs`).
    pub evicted_boundary: Option<u64>,
    /// Run files unlinked after the seal removal was synced.
    pub removed_runs: Vec<FileId>,
    /// Updated log release floor (older kept seal position, or `0` while fewer than two seals
    /// are kept).
    pub floor: u64,
}

/// Coordinates on-disk intent/seal persistence, strict seal-before-files eviction, floor
/// calculation, and the 64-seal hash ring.
#[derive(Clone, Debug, Default)]
pub struct CheckpointManager {
    ring: SealRing,
    newest_hash: Option<(u64, [u8; SEAL_HASH_LEN])>,
    reclaim_held: bool,
    deferred_reclaim: bool,
}

impl CheckpointManager {
    /// Creates a fresh checkpoint manager.
    pub fn new() -> CheckpointManager {
        CheckpointManager::default()
    }

    /// Seeds the ring from validated seals discovered at startup (ascending by boundary).
    pub fn seed_kept_seals(&mut self, seals: &[(Seal, [u8; SEAL_HASH_LEN])]) {
        for (seal, hash) in seals {
            self.ring.record(seal.boundary, *hash);
            if self.newest_hash.is_none_or(|(b, _)| seal.boundary >= b) {
                self.newest_hash = Some((seal.boundary, *hash));
            }
        }
    }

    /// Writes and reads back a checkpoint intent at its boundary.
    pub fn save_intent(
        &self,
        dir: &dyn Dir,
        intent: &Intent,
        reads: Reads,
    ) -> Result<String, CheckpointError> {
        write_intent(dir, intent, reads)
    }

    /// Writes and reads back `seal`; once verified, records it as counted in `levels`, removes
    /// and syncs any evicted third seal (and stale checkpoint files below the older kept seal)
    /// strictly before unlinking any obsolete `.run` files, and returns the updated floor.
    pub fn save_and_count_seal(
        &mut self,
        dir: &dyn Dir,
        levels: &mut Levels,
        seal: Seal,
        extra_pinned: &BTreeSet<FileId>,
        reads: Reads,
    ) -> Result<CountedSealOutcome, CheckpointError> {
        let boundary = seal.boundary;
        let position = seal.position;
        let (seal_name, hash) = write_seal(dir, &seal, reads)?;
        let evicted = levels.record_counted_seal(seal);
        self.ring.record(boundary, hash);
        if self.newest_hash.is_none_or(|(b, _)| boundary >= b) {
            self.newest_hash = Some((boundary, hash));
        }

        if self.reclaim_held {
            self.deferred_reclaim = true;
            let floor = Self::floor(levels);
            return Ok(CountedSealOutcome {
                boundary,
                position,
                seal_name,
                seal_hash: hash,
                evicted_boundary: evicted.map(|e| e.boundary),
                removed_runs: Vec::new(),
                floor,
            });
        }

        let on_disk_names = dir.list()?;
        let on_disk_runs: Vec<FileId> = on_disk_names
            .iter()
            .filter_map(|n| FileId::parse_file_name(n))
            .collect();
        let obsolete = levels.reclaimable_files(on_disk_runs, extra_pinned);

        // Remove any evicted seal (plus any orphan seals strictly below the oldest kept seal)
        // and sync the directory BEFORE removing any run file that only they named.
        let mut removed_extra_cp = false;
        let oldest_kept = levels.kept_seals().first().map(|s| s.boundary);
        if let Some(oldest) = oldest_kept {
            for name in &on_disk_names {
                if let Some(sb) = parse_seal_file_name(name)
                    && sb < oldest
                    && evicted.as_ref().is_none_or(|e| e.boundary != sb)
                    && dir.exists(name)?
                {
                    dir.remove(name)?;
                    removed_extra_cp = true;
                }
            }
            for name in &on_disk_names {
                if let Some(ib) = parse_intent_file_name(name)
                    && ib < oldest
                    && evicted.as_ref().is_none_or(|e| e.boundary != ib)
                    && dir.exists(name)?
                {
                    dir.remove(name)?;
                    removed_extra_cp = true;
                }
            }
        }

        if let Some(ref ev) = evicted {
            let ev_seal = seal_file_name(ev.boundary);
            let ev_intent = intent_file_name(ev.boundary);
            remove_seal_before_files(dir, &ev_seal, Some(&ev_intent), &obsolete)?;
        } else {
            if removed_extra_cp {
                dir.sync()?;
            }
            if !obsolete.is_empty() {
                for id in &obsolete {
                    let rname = id.file_name();
                    if dir.exists(&rname)? {
                        dir.remove(&rname)?;
                    }
                }
                dir.sync()?;
            }
        }
        self.deferred_reclaim = false;

        let floor = Self::floor(levels);
        Ok(CountedSealOutcome {
            boundary,
            position,
            seal_name,
            seal_hash: hash,
            evicted_boundary: evicted.map(|e| e.boundary),
            removed_runs: obsolete,
            floor,
        })
    }

    /// Removes only the evicted seal and intent and syncs the directory without removing obsolete
    /// run files (for crash-order tests verifying recovery between seal removal and file removal).
    pub fn remove_seal_only(dir: &dyn Dir, boundary: u64) -> io::Result<()> {
        let sname = seal_file_name(boundary);
        let iname = intent_file_name(boundary);
        remove_seal_before_files(dir, &sname, Some(&iname), &[])
    }

    /// Log release floor: position of the older kept sealed checkpoint when two seals are kept,
    /// or `0` when fewer than two sealed checkpoints exist (so step 3 fallback always has the log).
    pub fn floor(levels: &Levels) -> u64 {
        let kept = levels.kept_seals();
        if kept.len() >= 2 { kept[0].position } else { 0 }
    }

    /// Newest counted `(boundary, seal_hash)` persisted by this manager.
    pub fn newest_sealed(&self) -> Option<(u64, [u8; SEAL_HASH_LEN])> {
        self.newest_hash
    }

    /// Read-only access to the 64-seal comparison ring.
    pub fn ring(&self) -> &SealRing {
        &self.ring
    }

    /// Mutable access to the 64-seal comparison ring.
    pub fn ring_mut(&mut self) -> &mut SealRing {
        &mut self.ring
    }

    pub(crate) fn is_reclaim_held(&self) -> bool {
        self.reclaim_held
    }

    pub(crate) fn set_reclaim_held_flag(&mut self, held: bool) {
        self.reclaim_held = held;
    }

    pub(crate) fn set_reclaim_held(
        &mut self,
        held: bool,
        dir: &dyn Dir,
        levels: &Levels,
        extra_pinned: &BTreeSet<FileId>,
    ) -> io::Result<Vec<FileId>> {
        self.reclaim_held = held;
        if held || !self.deferred_reclaim {
            return Ok(Vec::new());
        }
        self.sweep_unheld(dir, levels, extra_pinned)
    }

    pub(crate) fn sweep_unheld(
        &mut self,
        dir: &dyn Dir,
        levels: &Levels,
        extra_pinned: &BTreeSet<FileId>,
    ) -> io::Result<Vec<FileId>> {
        let on_disk_names = dir.list()?;
        let on_disk_runs: Vec<FileId> = on_disk_names
            .iter()
            .filter_map(|n| FileId::parse_file_name(n))
            .collect();
        let obsolete = levels.reclaimable_files(on_disk_runs, extra_pinned);

        // Remove deferred old `.seal` and `.intent` files strictly below the oldest kept seal
        // and sync `dir` BEFORE unlinking any obsolete `.run` files and syncing `dir`.
        let mut removed_cp = false;
        if let Some(oldest) = levels.kept_seals().first().map(|s| s.boundary) {
            for name in &on_disk_names {
                if let Some(sb) = parse_seal_file_name(name)
                    && sb < oldest
                    && dir.exists(name)?
                {
                    dir.remove(name)?;
                    removed_cp = true;
                }
            }
            for name in &on_disk_names {
                if let Some(ib) = parse_intent_file_name(name)
                    && ib < oldest
                    && dir.exists(name)?
                {
                    dir.remove(name)?;
                    removed_cp = true;
                }
            }
        }
        if removed_cp {
            dir.sync()?;
        }

        let mut removed_runs = Vec::with_capacity(obsolete.len());
        if !obsolete.is_empty() {
            for id in obsolete {
                let rname = id.file_name();
                if dir.exists(&rname)? {
                    dir.remove(&rname)?;
                }
                removed_runs.push(id);
            }
            dir.sync()?;
        }

        self.deferred_reclaim = false;
        Ok(removed_runs)
    }
}
