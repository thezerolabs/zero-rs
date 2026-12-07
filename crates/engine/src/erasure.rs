//! Persistent unbounded pending-erasure tracking (`pending_erasures.bin`).
//!
//! When a replica skips an erased fact at position `p` whose key was tombstoned
//! by an erasure record at `q` (`p.partition == q.partition && p.lsn < q.lsn`),
//! the engine records `(q.lsn, placement_key)` here. When replay reaches `q`,
//! the record at `q` must contain at least one fact for which `App::erases`
//! names every placement key pending for `q`, or the replica stops with a named
//! error.
//!
//! Pending erasures have no hard cap on entry count. When attached to a
//! directory, newly discovered pairs buffer in memory up to a configurable
//! spill threshold and flush to sorted on-disk runs merged with the companion
//! `pending_erasures.bin` file so archive restores with `>= 1,000,000`
//! concurrent pending erasures finish in bounded RAM.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use zr_base::crc::{crc32c, crc32c_append};
use zr_core::{CodecError, Lsn, StoreError};

use crate::error::EngineError;

/// Companion filename stored beside a partition checkpoint.
pub const PENDING_ERASURES_FILE: &str = "pending_erasures.bin";

/// Atomic staging filename replaced over [`PENDING_ERASURES_FILE`].
pub const PENDING_ERASURES_TMP: &str = "pending_erasures.bin.tmp";

/// Header magic (`8` bytes).
pub const PENDING_HEADER_MAGIC: [u8; 8] = *b"ZRPE0001";

/// Trailer magic (`8` bytes).
pub const PENDING_TRAILER_MAGIC: [u8; 8] = *b"ZRPEND01";

/// Binary format version (`u32` little-endian).
pub const PENDING_FORMAT_VERSION: u32 = 1;

/// Fixed header length in bytes (`8` magic + `4` version + `8` checkpoint LSN + `4` CRC-32C).
pub const PENDING_HEADER_LEN: usize = 24;

/// Fixed trailer length in bytes (`8` magic + `8` entry count + `4` rolling CRC + `4` CRC-32C).
pub const PENDING_TRAILER_LEN: usize = 24;

/// Minimum valid file length: an empty header + trailer (`48` bytes).
pub const PENDING_MIN_FILE_LEN: u64 = (PENDING_HEADER_LEN + PENDING_TRAILER_LEN) as u64;

/// Fixed bytes per entry excluding the placement key: `2` key_len + `8` LSN + `4` CRC-32C.
const ENTRY_OVERHEAD: usize = 2 + 8 + 4;

/// Default in-memory buffer limit (`8 MiB`) before spilling a sorted run to disk.
pub const DEFAULT_SPILL_THRESHOLD_BYTES: usize = 8 << 20;

/// Buffered I/O capacity for streaming reads and writes (`64 KiB`).
const IO_BUF_BYTES: usize = 64 << 10;

fn corrupt(msg: impl Into<String>) -> EngineError {
    EngineError::Store(StoreError::Corrupt(format!(
        "pending_erasures.bin: {}",
        msg.into()
    )))
}

fn io_err(err: io::Error) -> EngineError {
    EngineError::Store(StoreError::Io(err))
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let handle = File::open(dir)?;
    match handle.sync_all() {
        Ok(()) => Ok(()),
        // Some filesystems disallow fsync on directory descriptors; ignore EINVAL/EBADF
        // only when the OS reports the directory handle is non-syncable.
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
        Err(e) => Err(e),
    }
}

fn encode_header(checkpoint_lsn: Lsn) -> [u8; PENDING_HEADER_LEN] {
    let mut hdr = [0u8; PENDING_HEADER_LEN];
    hdr[0..8].copy_from_slice(&PENDING_HEADER_MAGIC);
    hdr[8..12].copy_from_slice(&PENDING_FORMAT_VERSION.to_le_bytes());
    hdr[12..20].copy_from_slice(&checkpoint_lsn.0.to_le_bytes());
    let crc = crc32c(&hdr[0..20]);
    hdr[20..24].copy_from_slice(&crc.to_le_bytes());
    hdr
}

fn encode_trailer(entry_count: u64, rolling_crc: u32) -> [u8; PENDING_TRAILER_LEN] {
    let mut trl = [0u8; PENDING_TRAILER_LEN];
    trl[0..8].copy_from_slice(&PENDING_TRAILER_MAGIC);
    trl[8..16].copy_from_slice(&entry_count.to_le_bytes());
    trl[16..20].copy_from_slice(&rolling_crc.to_le_bytes());
    let crc = crc32c(&trl[0..20]);
    trl[20..24].copy_from_slice(&crc.to_le_bytes());
    trl
}

fn write_entry<W: Write>(
    writer: &mut W,
    lsn: Lsn,
    key: &[u8],
    scratch: &mut Vec<u8>,
    rolling_crc: &mut u32,
) -> Result<(), EngineError> {
    let key_len = u16::try_from(key.len()).map_err(|_| {
        corrupt(format!(
            "placement key length {} exceeds u16::MAX",
            key.len()
        ))
    })?;
    scratch.clear();
    scratch.reserve(ENTRY_OVERHEAD + key.len());
    scratch.extend_from_slice(&key_len.to_le_bytes());
    scratch.extend_from_slice(&lsn.0.to_le_bytes());
    scratch.extend_from_slice(key);
    let entry_crc = crc32c(scratch);
    scratch.extend_from_slice(&entry_crc.to_le_bytes());
    *rolling_crc = crc32c_append(*rolling_crc, scratch);
    writer.write_all(scratch).map_err(io_err)
}

/// Validates a `pending_erasures.bin` file from start to end against
/// `expected_checkpoint_lsn`, returning the verified entry count.
pub fn validate_pending_erasures_file(
    path: &Path,
    expected_checkpoint_lsn: Lsn,
) -> Result<u64, EngineError> {
    let file = File::open(path).map_err(io_err)?;
    let file_len = file.metadata().map_err(io_err)?.len();
    if file_len < PENDING_MIN_FILE_LEN {
        return Err(corrupt(format!(
            "file truncated: length {file_len} is below minimum {PENDING_MIN_FILE_LEN}"
        )));
    }
    let mut reader = BufReader::with_capacity(IO_BUF_BYTES, file);
    let mut hdr = [0u8; PENDING_HEADER_LEN];
    reader.read_exact(&mut hdr).map_err(io_err)?;
    if hdr[0..8] != PENDING_HEADER_MAGIC {
        return Err(corrupt("invalid header magic"));
    }
    let version = u32::from_le_bytes([hdr[8], hdr[9], hdr[10], hdr[11]]);
    if version != PENDING_FORMAT_VERSION {
        return Err(corrupt(format!("unsupported version {version}")));
    }
    let checkpoint_lsn = Lsn(u64::from_le_bytes([
        hdr[12], hdr[13], hdr[14], hdr[15], hdr[16], hdr[17], hdr[18], hdr[19],
    ]));
    let stored_hdr_crc = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
    if crc32c(&hdr[0..20]) != stored_hdr_crc {
        return Err(corrupt("header checksum mismatch"));
    }
    if checkpoint_lsn != expected_checkpoint_lsn {
        return Err(corrupt(format!(
            "checkpoint lsn {} does not match expected {}",
            checkpoint_lsn.0, expected_checkpoint_lsn.0
        )));
    }

    let entries_end = file_len - PENDING_TRAILER_LEN as u64;
    let mut pos = PENDING_HEADER_LEN as u64;
    let mut count = 0u64;
    let mut rolling_crc = 0u32;
    let mut prev_lsn: Option<Lsn> = None;
    let mut prev_key: Vec<u8> = Vec::new();
    let mut raw: Vec<u8> = Vec::new();

    while pos < entries_end {
        if entries_end - pos < ENTRY_OVERHEAD as u64 {
            return Err(corrupt("truncated entry before trailer"));
        }
        let mut prefix = [0u8; 10];
        reader.read_exact(&mut prefix).map_err(io_err)?;
        let key_len = u16::from_le_bytes([prefix[0], prefix[1]]) as usize;
        let erased_at = Lsn(u64::from_le_bytes([
            prefix[2], prefix[3], prefix[4], prefix[5], prefix[6], prefix[7], prefix[8], prefix[9],
        ]));
        let entry_len = (ENTRY_OVERHEAD + key_len) as u64;
        if entries_end - pos < entry_len {
            return Err(corrupt("entry length runs past trailer boundary"));
        }
        raw.clear();
        raw.resize(ENTRY_OVERHEAD + key_len, 0);
        raw[..10].copy_from_slice(&prefix);
        reader.read_exact(&mut raw[10..]).map_err(io_err)?;
        let crc_off = 10 + key_len;
        let stored_crc = u32::from_le_bytes([
            raw[crc_off],
            raw[crc_off + 1],
            raw[crc_off + 2],
            raw[crc_off + 3],
        ]);
        if crc32c(&raw[..crc_off]) != stored_crc {
            return Err(corrupt(format!("entry {count} checksum mismatch")));
        }
        if erased_at <= checkpoint_lsn {
            return Err(corrupt(format!(
                "entry {count} erased_at_lsn {} is not greater than checkpoint_lsn {}",
                erased_at.0, checkpoint_lsn.0
            )));
        }
        let key = &raw[10..crc_off];
        if let Some(last_lsn) = prev_lsn {
            let ordered = match erased_at.cmp(&last_lsn) {
                std::cmp::Ordering::Greater => true,
                std::cmp::Ordering::Equal => key > prev_key.as_slice(),
                std::cmp::Ordering::Less => false,
            };
            if !ordered {
                return Err(corrupt(format!(
                    "entry {count} is out of strict ascending (erased_at_lsn, placement_key) order"
                )));
            }
        }
        prev_lsn = Some(erased_at);
        prev_key.clear();
        prev_key.extend_from_slice(key);
        rolling_crc = crc32c_append(rolling_crc, &raw);
        pos += entry_len;
        count += 1;
    }

    let mut trl = [0u8; PENDING_TRAILER_LEN];
    reader.read_exact(&mut trl).map_err(io_err)?;
    if trl[0..8] != PENDING_TRAILER_MAGIC {
        return Err(corrupt("invalid trailer magic"));
    }
    let stored_trl_crc = u32::from_le_bytes([trl[20], trl[21], trl[22], trl[23]]);
    if crc32c(&trl[0..20]) != stored_trl_crc {
        return Err(corrupt("trailer checksum mismatch"));
    }
    let stored_count = u64::from_le_bytes([
        trl[8], trl[9], trl[10], trl[11], trl[12], trl[13], trl[14], trl[15],
    ]);
    if stored_count != count {
        return Err(corrupt(format!(
            "trailer entry_count {stored_count} does not match read count {count}"
        )));
    }
    let stored_rolling = u32::from_le_bytes([trl[16], trl[17], trl[18], trl[19]]);
    if stored_rolling != rolling_crc {
        return Err(corrupt("trailer rolling checksum mismatch"));
    }
    Ok(count)
}

/// Streaming cursor over a validated sorted `ZRPE0001` file (either the
/// companion `pending_erasures.bin` or a temporary spill run).
struct RunCursor {
    path: PathBuf,
    /// When `true`, this is a temporary spill file removed on drop/compaction.
    ephemeral: bool,
    reader: BufReader<File>,
    pos: u64,
    entries_end: u64,
    head: Option<(Lsn, Vec<u8>)>,
}

impl RunCursor {
    fn open_validated(path: PathBuf, ephemeral: bool) -> Result<RunCursor, EngineError> {
        let mut file = File::open(&path).map_err(io_err)?;
        let file_len = file.metadata().map_err(io_err)?.len();
        if file_len < PENDING_MIN_FILE_LEN {
            return Err(corrupt("run file truncated"));
        }
        file.seek(SeekFrom::Start(PENDING_HEADER_LEN as u64))
            .map_err(io_err)?;
        let mut cursor = RunCursor {
            path,
            ephemeral,
            reader: BufReader::with_capacity(IO_BUF_BYTES, file),
            pos: PENDING_HEADER_LEN as u64,
            entries_end: file_len - PENDING_TRAILER_LEN as u64,
            head: None,
        };
        cursor.advance()?;
        Ok(cursor)
    }

    fn advance(&mut self) -> Result<(), EngineError> {
        if self.pos >= self.entries_end {
            self.head = None;
            return Ok(());
        }
        if self.entries_end - self.pos < ENTRY_OVERHEAD as u64 {
            return Err(corrupt("truncated run entry"));
        }
        let mut prefix = [0u8; 10];
        self.reader.read_exact(&mut prefix).map_err(io_err)?;
        let key_len = u16::from_le_bytes([prefix[0], prefix[1]]) as usize;
        let lsn = Lsn(u64::from_le_bytes([
            prefix[2], prefix[3], prefix[4], prefix[5], prefix[6], prefix[7], prefix[8], prefix[9],
        ]));
        let entry_len = (ENTRY_OVERHEAD + key_len) as u64;
        if self.entries_end - self.pos < entry_len {
            return Err(corrupt("run entry extends past trailer"));
        }
        let mut rest = vec![0u8; key_len + 4];
        self.reader.read_exact(&mut rest).map_err(io_err)?;
        let stored_crc = u32::from_le_bytes([
            rest[key_len],
            rest[key_len + 1],
            rest[key_len + 2],
            rest[key_len + 3],
        ]);
        let mut crc = crc32c(&prefix);
        crc = crc32c_append(crc, &rest[..key_len]);
        if crc != stored_crc {
            return Err(corrupt("run entry checksum mismatch"));
        }
        rest.truncate(key_len);
        self.pos += entry_len;
        self.head = Some((lsn, rest));
        Ok(())
    }

    fn head_lsn(&self) -> Option<Lsn> {
        self.head.as_ref().map(|(lsn, _)| *lsn)
    }

    fn take_head(&mut self) -> Result<Option<(Lsn, Vec<u8>)>, EngineError> {
        let item = self.head.take();
        if item.is_some() {
            self.advance()?;
        }
        Ok(item)
    }
}

impl Drop for RunCursor {
    fn drop(&mut self) {
        if self.ephemeral {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Unbounded sorted set of pending `(erased_at_lsn, placement_key)` erasure
/// expectations, with optional disk-backed sorted-run spilling and streaming
/// k-way merge into `pending_erasures.bin`.
pub struct PendingErasures {
    mem: BTreeSet<(Lsn, Box<[u8]>)>,
    mem_bytes: usize,
    spill_dir: Option<PathBuf>,
    spill_threshold_bytes: usize,
    next_spill_id: u64,
    runs: Vec<RunCursor>,
    spills: u64,
}

impl Default for PendingErasures {
    fn default() -> Self {
        Self::new()
    }
}

impl PendingErasures {
    /// Creates an empty in-memory pending-erasure tracker (no disk spilling).
    pub fn new() -> PendingErasures {
        PendingErasures {
            mem: BTreeSet::new(),
            mem_bytes: 0,
            spill_dir: None,
            spill_threshold_bytes: DEFAULT_SPILL_THRESHOLD_BYTES,
            next_spill_id: 0,
            runs: Vec::new(),
            spills: 0,
        }
    }

    /// Creates an empty tracker attached to `dir`, spilling sorted runs to disk
    /// whenever the in-memory buffer reaches `spill_threshold_bytes`.
    pub fn with_spill_dir(dir: PathBuf, spill_threshold_bytes: usize) -> PendingErasures {
        PendingErasures {
            mem: BTreeSet::new(),
            mem_bytes: 0,
            spill_dir: Some(dir),
            spill_threshold_bytes: spill_threshold_bytes.max(1),
            next_spill_id: 0,
            runs: Vec::new(),
            spills: 0,
        }
    }

    /// Opens `pending_erasures.bin` in `dir` alongside a checkpoint at
    /// `checkpoint_lsn`, removing any leftover temporary or spill files and
    /// validating every header, entry, ordering rule, and CRC-32C checksum.
    ///
    /// If `pending_erasures.bin` does not exist in `dir`, returns an empty
    /// tracker attached to `dir`.
    pub fn open_companion(
        dir: &Path,
        checkpoint_lsn: Lsn,
        spill_threshold_bytes: usize,
    ) -> Result<PendingErasures, EngineError> {
        cleanup_leftovers(dir)?;
        let mut pending = PendingErasures::with_spill_dir(dir.to_path_buf(), spill_threshold_bytes);
        let path = dir.join(PENDING_ERASURES_FILE);
        if path.exists() {
            let count = validate_pending_erasures_file(&path, checkpoint_lsn)?;
            if count > 0 {
                let cursor = RunCursor::open_validated(path, false)?;
                pending.runs.push(cursor);
            }
        }
        Ok(pending)
    }

    /// Attaches a spill directory and threshold to an existing tracker.
    pub fn set_spill_dir(&mut self, dir: PathBuf, spill_threshold_bytes: usize) {
        self.spill_dir = Some(dir);
        self.spill_threshold_bytes = spill_threshold_bytes.max(1);
    }

    /// Whether no pending erasure is currently tracked in memory or on disk.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.mem.is_empty() && self.runs.iter().all(|r| r.head.is_none())
    }

    /// Earliest `erased_at_lsn` among all tracked pending erasures, if any.
    #[inline]
    pub fn next_due(&self) -> Option<Lsn> {
        let mut earliest = self.mem.first().map(|(lsn, _)| *lsn);
        for run in &self.runs {
            if let Some(lsn) = run.head_lsn() {
                earliest = Some(earliest.map_or(lsn, |cur| cur.min(lsn)));
            }
        }
        earliest
    }

    /// Number of disk spill runs flushed so far (for diagnostics and tests).
    pub fn spill_count(&self) -> u64 {
        self.spills
    }

    /// Current byte size of the in-memory buffer.
    pub fn mem_bytes(&self) -> usize {
        self.mem_bytes
    }

    /// Clones in-memory state when no disk runs are active; fails if disk runs
    /// exist (disk-backed restores must be loaded via `open_companion`).
    pub(crate) fn clone_in_memory(&self) -> PendingErasures {
        PendingErasures {
            mem: self.mem.clone(),
            mem_bytes: self.mem_bytes,
            spill_dir: self.spill_dir.clone(),
            spill_threshold_bytes: self.spill_threshold_bytes,
            next_spill_id: 0,
            runs: Vec::new(),
            spills: 0,
        }
    }

    /// Records that a fact under `placement_key` was skipped because an erasure
    /// record at `erased_at` tombstoned its key.
    pub fn insert(&mut self, erased_at: Lsn, placement_key: &[u8]) -> Result<(), EngineError> {
        if u16::try_from(placement_key.len()).is_err() {
            return Err(corrupt(format!(
                "placement key length {} exceeds u16::MAX",
                placement_key.len()
            )));
        }
        let entry = (erased_at, Box::<[u8]>::from(placement_key));
        if self.mem.insert(entry) {
            self.mem_bytes = self
                .mem_bytes
                .saturating_add(ENTRY_OVERHEAD + placement_key.len());
            if self.spill_dir.is_some() && self.mem_bytes >= self.spill_threshold_bytes {
                self.spill_mem()?;
            }
        }
        Ok(())
    }

    /// Verifies that every pending erasure due at or before `lsn` is satisfied
    /// by `erased_in_record` (the placement keys returned by `App::erases` for
    /// facts in record `lsn`), and consumes those due entries on success.
    ///
    /// On error (an overdue expectation below `lsn`, or a pending placement key
    /// at `lsn` not named by `erased_in_record`), restores any popped entries
    /// and returns a named [`EngineError::Record`] so the replica stops.
    pub fn verify_and_consume(
        &mut self,
        partition: u32,
        lsn: Lsn,
        erased_in_record: &[&[u8]],
    ) -> Result<usize, EngineError> {
        let Some(first) = self.next_due() else {
            return Ok(0);
        };
        if first > lsn {
            return Ok(0);
        }
        if first < lsn {
            return Err(EngineError::Record {
                lsn,
                error: CodecError::new(format!(
                    "missed pending erasure expected at partition {partition} lsn {} before reaching lsn {}",
                    first.0, lsn.0
                )),
            });
        }
        // Collect all distinct placement keys due at `lsn` from `mem` and all runs.
        let mut popped: BTreeSet<Box<[u8]>> = BTreeSet::new();
        while let Some((head_lsn, _)) = self.mem.first() {
            if *head_lsn != lsn {
                break;
            }
            if let Some((_, key)) = self.mem.pop_first() {
                self.mem_bytes = self.mem_bytes.saturating_sub(ENTRY_OVERHEAD + key.len());
                popped.insert(key);
            }
        }
        for run in &mut self.runs {
            while run.head_lsn() == Some(lsn) {
                if let Some((_, key)) = run.take_head()? {
                    popped.insert(key.into_boxed_slice());
                }
            }
        }
        // Check every pending placement key against the erasure facts in this record.
        for expected_pk in &popped {
            let matched = erased_in_record
                .iter()
                .any(|actual| *actual == expected_pk.as_ref());
            if !matched {
                // Restore popped expectations into `mem` so nothing is lost on error.
                for key in popped {
                    let cost = ENTRY_OVERHEAD + key.len();
                    if self.mem.insert((lsn, key)) {
                        self.mem_bytes = self.mem_bytes.saturating_add(cost);
                    }
                }
                return Err(EngineError::Record {
                    lsn,
                    error: CodecError::new(format!(
                        "missing erasure fact at partition {partition} lsn {}: record does not erase expected placement key",
                        lsn.0
                    )),
                });
            }
        }
        self.runs.retain(|r| r.head.is_some());
        Ok(popped.len())
    }

    /// Streams all remaining pending erasures (merged and deduplicated across
    /// memory and any spill runs) atomically into `dir/pending_erasures.bin`
    /// for `checkpoint_lsn`, syncs the file and parent directory, and compacts
    /// active spill runs onto the new companion file.
    pub fn write_companion(&mut self, dir: &Path, checkpoint_lsn: Lsn) -> Result<u64, EngineError> {
        if let Some(first) = self.next_due()
            && first <= checkpoint_lsn
        {
            return Err(corrupt(format!(
                "cannot persist pending erasure at lsn {} <= checkpoint_lsn {}",
                first.0, checkpoint_lsn.0
            )));
        }
        let tmp_path = dir.join(PENDING_ERASURES_TMP);
        let final_path = dir.join(PENDING_ERASURES_FILE);
        let _ = fs::remove_file(&tmp_path);

        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(io_err)?;
        let mut writer = BufWriter::with_capacity(IO_BUF_BYTES, file);
        let hdr = encode_header(checkpoint_lsn);
        writer.write_all(&hdr).map_err(io_err)?;

        // K-way merge across `mem` (source 0) and `runs` (sources 1..=runs.len()).
        // Each heap entry is Reverse<(lsn, key, source_index)>.
        let mut heap: BinaryHeap<Reverse<(Lsn, Vec<u8>, usize)>> = BinaryHeap::new();
        let mem_taken = std::mem::take(&mut self.mem);
        self.mem_bytes = 0;
        let mut mem_iter = mem_taken.into_iter();
        if let Some((lsn, key)) = mem_iter.next() {
            heap.push(Reverse((lsn, key.into_vec(), 0)));
        }
        let mut old_runs = std::mem::take(&mut self.runs);
        for (idx, run) in old_runs.iter_mut().enumerate() {
            if let Some((lsn, key)) = run.take_head()? {
                heap.push(Reverse((lsn, key, idx + 1)));
            }
        }

        let mut count = 0u64;
        let mut rolling_crc = 0u32;
        let mut prev: Option<(Lsn, Vec<u8>)> = None;
        let mut scratch = Vec::new();

        while let Some(Reverse((lsn, key, src))) = heap.pop() {
            // Refill from the source we popped.
            if src == 0 {
                if let Some((next_lsn, next_key)) = mem_iter.next() {
                    heap.push(Reverse((next_lsn, next_key.into_vec(), 0)));
                }
            } else if let Some((next_lsn, next_key)) = old_runs[src - 1].take_head()? {
                heap.push(Reverse((next_lsn, next_key, src)));
            }

            // Deduplicate identical `(lsn, key)` across runs/memory.
            if let Some((last_lsn, last_key)) = &prev
                && *last_lsn == lsn
                && *last_key == key
            {
                continue;
            }
            if lsn <= checkpoint_lsn {
                let _ = fs::remove_file(&tmp_path);
                return Err(corrupt(format!(
                    "cannot persist pending erasure at lsn {} <= checkpoint_lsn {}",
                    lsn.0, checkpoint_lsn.0
                )));
            }
            write_entry(&mut writer, lsn, &key, &mut scratch, &mut rolling_crc)?;
            count += 1;
            prev = Some((lsn, key));
        }

        let trl = encode_trailer(count, rolling_crc);
        writer.write_all(&trl).map_err(io_err)?;
        writer.flush().map_err(io_err)?;
        let file = writer.into_inner().map_err(|e| io_err(e.into_error()))?;
        file.sync_all().map_err(io_err)?;
        drop(file);

        fs::rename(&tmp_path, &final_path).map_err(io_err)?;
        sync_dir(dir).map_err(io_err)?;

        // Drop old runs (closing old descriptors and deleting temporary spill files).
        drop(old_runs);

        if count > 0 {
            let cursor = RunCursor::open_validated(final_path, false)?;
            self.runs.push(cursor);
        }
        Ok(count)
    }

    fn spill_mem(&mut self) -> Result<(), EngineError> {
        let Some(dir) = self.spill_dir.clone() else {
            return Ok(());
        };
        if self.mem.is_empty() {
            return Ok(());
        }
        let id = self.next_spill_id;
        self.next_spill_id = self.next_spill_id.saturating_add(1);
        let tmp_path = dir.join(format!("pending_erasures.spill-{id:010}.tmp"));
        let run_path = dir.join(format!("pending_erasures.spill-{id:010}.bin"));
        let _ = fs::remove_file(&tmp_path);

        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)
            .map_err(io_err)?;
        let mut writer = BufWriter::with_capacity(IO_BUF_BYTES, file);
        // Spill runs use checkpoint_lsn = 0 in their header since they hold
        // strictly positive LSNs discovered during replay.
        writer
            .write_all(&encode_header(Lsn::ZERO))
            .map_err(io_err)?;
        let mut count = 0u64;
        let mut rolling_crc = 0u32;
        let mut scratch = Vec::new();
        for (lsn, key) in std::mem::take(&mut self.mem) {
            write_entry(&mut writer, lsn, &key, &mut scratch, &mut rolling_crc)?;
            count += 1;
        }
        self.mem_bytes = 0;
        writer
            .write_all(&encode_trailer(count, rolling_crc))
            .map_err(io_err)?;
        writer.flush().map_err(io_err)?;
        drop(writer);
        fs::rename(&tmp_path, &run_path).map_err(io_err)?;
        let cursor = RunCursor::open_validated(run_path, true)?;
        self.runs.push(cursor);
        self.spills = self.spills.saturating_add(1);
        Ok(())
    }
}

fn cleanup_leftovers(dir: &Path) -> Result<(), EngineError> {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err(e)),
    };
    for entry in entries {
        let entry = entry.map_err(io_err)?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str == PENDING_ERASURES_TMP
            || (name_str.starts_with("pending_erasures.spill-")
                && (name_str.ends_with(".tmp") || name_str.ends_with(".bin")))
        {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zr-pending-erasure-unit-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn empty_companion_is_48_bytes_and_validates() {
        let dir = temp_dir("empty");
        let mut pe = PendingErasures::with_spill_dir(dir.clone(), 4096);
        assert_eq!(pe.write_companion(&dir, Lsn(5)).unwrap(), 0);
        let path = dir.join(PENDING_ERASURES_FILE);
        assert_eq!(fs::metadata(&path).unwrap().len(), 48);
        assert_eq!(validate_pending_erasures_file(&path, Lsn(5)).unwrap(), 0);
        // Wrong checkpoint_lsn fails closed.
        assert!(validate_pending_erasures_file(&path, Lsn(6)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spill_merge_and_corruption_fail_closed() {
        let dir = temp_dir("spill");
        // Small threshold forces multiple sorted spill runs.
        let mut pe = PendingErasures::with_spill_dir(dir.clone(), 128);
        for i in (10..60u64).rev() {
            pe.insert(Lsn(i), format!("scope-{i:04}").as_bytes())
                .unwrap();
        }
        // Duplicate insert is deduplicated across runs.
        pe.insert(Lsn(25), b"scope-0025").unwrap();
        assert!(pe.spill_count() >= 2);
        assert_eq!(pe.write_companion(&dir, Lsn(5)).unwrap(), 50);

        // Leave a bogus .tmp file; open_companion removes it and validates companion.
        fs::write(dir.join(PENDING_ERASURES_TMP), b"partial").unwrap();
        let mut reopened = PendingErasures::open_companion(&dir, Lsn(5), 128).unwrap();
        assert!(!dir.join(PENDING_ERASURES_TMP).exists());
        assert_eq!(reopened.next_due(), Some(Lsn(10)));

        // Missing erasure at lsn 10 fails closed and preserves expectation.
        assert!(
            reopened
                .verify_and_consume(0, Lsn(10), &[b"wrong"])
                .is_err()
        );
        assert_eq!(reopened.next_due(), Some(Lsn(10)));
        assert_eq!(
            reopened
                .verify_and_consume(0, Lsn(10), &[b"scope-0010"])
                .unwrap(),
            1
        );
        assert_eq!(reopened.next_due(), Some(Lsn(11)));

        // Corrupting any byte in pending_erasures.bin fails closed.
        let path = dir.join(PENDING_ERASURES_FILE);
        let good = fs::read(&path).unwrap();
        for flip in [0, 12, 23, 25, good.len() - 24, good.len() - 1] {
            let mut bad = good.clone();
            bad[flip] ^= 0x01;
            fs::write(&path, &bad).unwrap();
            assert!(
                validate_pending_erasures_file(&path, Lsn(5)).is_err(),
                "flip at offset {flip} must fail"
            );
        }
        // Truncating or appending a byte fails closed.
        fs::write(&path, &good[..good.len() - 1]).unwrap();
        assert!(validate_pending_erasures_file(&path, Lsn(5)).is_err());
        let mut extra = good;
        extra.push(0);
        fs::write(&path, &extra).unwrap();
        assert!(validate_pending_erasures_file(&path, Lsn(5)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
