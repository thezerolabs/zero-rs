//! Isolated damage tracking, parity/trailer repair routing, bounded multi-range
//! filter/index reads (at most 20 ranges per call with one independent result
//! per range), and startup footer reads with buffers of their own.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

use zr_io::{AlignedBuf, Dir};

use crate::block::{self, BlockKind, RangeBlock};
use crate::cache::{BlockCache, Class};
use crate::footer::{self, Footer};
use crate::format::{FileId, FormatError, Parity, Settings};
use crate::listing::{DamageCheck, DamageMark, SealedFile};
use crate::merge::DeviceCounters;
use crate::parity::Layout;
use crate::run::{self, READ_TRIES, Reads};
use crate::scrub::{self, RunScrubOutcome, ScrubMode};

/// Maximum ranges issued in a single grouped read call (`zr_io` limit).
pub const MAX_READ_RANGES: usize = 20;

/// Reusable pool of up to [`MAX_READ_RANGES`] aligned block buffers belonging to one loader.
///
/// Startup footer reads intentionally do not borrow from this pool; see
/// [`read_footers_with_own_buffers`].
#[derive(Debug)]
pub struct LoaderPool {
    block_size: usize,
    align: usize,
    bufs: Vec<AlignedBuf>,
}

impl LoaderPool {
    /// Allocates a pool holding `MAX_READ_RANGES` buffers of `block_size` bytes aligned to
    /// `align.max(1)`.
    pub fn new(block_size: usize, align: usize) -> LoaderPool {
        let bs = block_size.max(1);
        let a = align.max(1);
        let a = if a.is_power_of_two() && bs.is_multiple_of(a) {
            a
        } else {
            1
        };
        let bufs = (0..MAX_READ_RANGES)
            .map(|_| AlignedBuf::new(bs, a))
            .collect();
        LoaderPool {
            block_size: bs,
            align: a,
            bufs,
        }
    }

    /// Block size each pooled buffer holds.
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    /// Buffer memory alignment in bytes.
    pub fn align(&self) -> usize {
        self.align
    }

    /// Number of pooled buffers (always [`MAX_READ_RANGES`]).
    pub fn capacity(&self) -> usize {
        self.bufs.len()
    }
}

/// Request for one pinned block (a filter part or an index block) in a grouped lookup read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartReadReq {
    /// Run file identifier.
    pub file: FileId,
    /// Block slot inside the run file.
    pub slot: u32,
    /// Expected CRC-32C named by the file's footer.
    pub expected_crc: u32,
    /// Expected block kind (`BlockKind::Filter` or `BlockKind::Index`).
    pub expected_kind: BlockKind,
}

/// One isolated damaged or unreadable range produced by a grouped read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RangeDamage {
    /// Run file containing the bad block.
    pub file: FileId,
    /// Damaged block slot.
    pub slot: u32,
    /// Classification of the failed check.
    pub check: DamageCheck,
    /// Human-readable diagnostic description.
    pub reason: String,
}

impl RangeDamage {
    /// Converts this range failure into its persistable [`DamageMark`].
    pub fn mark(&self) -> DamageMark {
        DamageMark {
            file: self.file,
            block: self.slot,
            check: self.check,
        }
    }
}

/// Outcome of [`read_parts_grouped`]. Valid ranges are always returned even when another range in
/// the same batch failed I/O or checksum verification.
#[derive(Clone, Debug, Default)]
pub struct GroupedReadOutcome {
    /// Verified blocks returned from disk, preserving request order within each batch.
    pub blocks: Vec<(FileId, u32, Arc<[u8]>)>,
    /// Isolated ranges that failed I/O (after [`READ_TRIES`] attempts) or integrity checks.
    pub damaged: Vec<RangeDamage>,
    /// Number of multi-range `Dir` calls issued (including retries of failed subsets).
    pub batches_issued: usize,
    /// Total bytes read successfully from disk across verified blocks.
    pub bytes_read: u64,
}

fn issue_dir_ranges(
    dir: &dyn Dir,
    reads: Reads,
    reqs: &mut [(&str, u64, &mut [u8])],
) -> io::Result<Vec<io::Result<usize>>> {
    match reads {
        Reads::Direct => dir.read_direct_ranges(reqs),
        Reads::ThroughCache => dir.read_ranges(reqs),
    }
}

fn verify_part_block(buf: &[u8], req: PartReadReq) -> Result<(), RangeDamage> {
    let header = match block::check(buf, req.file, req.slot) {
        Ok(h) => h,
        Err(FormatError::Misplaced { .. }) => {
            return Err(RangeDamage {
                file: req.file,
                slot: req.slot,
                check: DamageCheck::Misplaced,
                reason: "block header names another file or slot".to_string(),
            });
        }
        Err(err) => {
            return Err(RangeDamage {
                file: req.file,
                slot: req.slot,
                check: DamageCheck::Checksum,
                reason: err.to_string(),
            });
        }
    };
    if block::trailer_crc(buf) != req.expected_crc {
        return Err(RangeDamage {
            file: req.file,
            slot: req.slot,
            check: DamageCheck::Named,
            reason: format!(
                "block crc {:#010x} differs from footer crc {:#010x}",
                block::trailer_crc(buf),
                req.expected_crc
            ),
        });
    }
    if header.kind != req.expected_kind {
        return Err(RangeDamage {
            file: req.file,
            slot: req.slot,
            check: DamageCheck::Rules,
            reason: format!(
                "expected block kind {:?}, found {:?}",
                req.expected_kind, header.kind
            ),
        });
    }
    Ok(())
}

/// Reads `requests` in chunks of at most [`MAX_READ_RANGES`] (20) ranges per call using `pool`'s
/// buffers, retrying only ranges that suffer transient I/O errors up to [`READ_TRIES`] (3) times.
///
/// Each range is checked independently against its frame checksum, file/slot header, footer
/// CRC-32C, and expected [`BlockKind`]. Valid blocks are admitted into `cache` (if provided) as
/// [`Class::Part`] and returned in [`GroupedReadOutcome::blocks`]. Any damaged or unreadable range
/// is returned in [`GroupedReadOutcome::damaged`] without discarding the other ranges.
pub fn read_parts_grouped(
    dir: &dyn Dir,
    requests: &[PartReadReq],
    pool: &mut LoaderPool,
    reads: Reads,
    cache: Option<&BlockCache>,
) -> io::Result<GroupedReadOutcome> {
    let mut outcome = GroupedReadOutcome::default();
    let bs = pool.block_size;
    for chunk in requests.chunks(MAX_READ_RANGES) {
        let names: Vec<String> = chunk.iter().map(|r| r.file.file_name()).collect();
        let mut pending: Vec<usize> = (0..chunk.len()).collect();
        let mut tries = vec![0u32; chunk.len()];

        while !pending.is_empty() {
            let mut next_pending = Vec::new();
            let results = {
                let mut refs: Vec<(&str, u64, &mut [u8])> = Vec::with_capacity(pending.len());
                let mut iter = pool.bufs.iter_mut();
                for &idx in &pending {
                    let Some(abuf) = iter.next() else {
                        return Err(io::Error::other("loader buffer pool exhausted"));
                    };
                    let off = u64::from(chunk[idx].slot) * bs as u64;
                    refs.push((names[idx].as_str(), off, &mut abuf.as_mut_slice()[..bs]));
                }
                outcome.batches_issued += 1;
                issue_dir_ranges(dir, reads, &mut refs)?
            };

            for (pos, res) in results.into_iter().enumerate() {
                let idx = pending[pos];
                let req = chunk[idx];
                match res {
                    Ok(n) if n == bs => {
                        let slice = &pool.bufs[pos].as_slice()[..bs];
                        match verify_part_block(slice, req) {
                            Ok(()) => {
                                let arc: Arc<[u8]> = Arc::from(slice);
                                if let Some(c) = cache {
                                    c.insert(Class::Part, req.file, req.slot, arc.clone());
                                }
                                outcome.bytes_read = outcome.bytes_read.saturating_add(bs as u64);
                                outcome.blocks.push((req.file, req.slot, arc));
                            }
                            Err(dmg) => outcome.damaged.push(dmg),
                        }
                    }
                    Ok(n) => {
                        outcome.damaged.push(RangeDamage {
                            file: req.file,
                            slot: req.slot,
                            check: DamageCheck::Read,
                            reason: format!("short read of {n} bytes (expected {bs})"),
                        });
                    }
                    Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                        return Err(err);
                    }
                    Err(err) => {
                        tries[idx] += 1;
                        if tries[idx] < READ_TRIES && err.kind() != io::ErrorKind::NotFound {
                            next_pending.push(idx);
                        } else {
                            outcome.damaged.push(RangeDamage {
                                file: req.file,
                                slot: req.slot,
                                check: DamageCheck::Read,
                                reason: err.to_string(),
                            });
                        }
                    }
                }
            }
            pending = next_pending;
        }
    }
    Ok(outcome)
}

/// Verified footer, range deletions, layout, and hash read during startup with dedicated buffers.
#[derive(Clone, Debug)]
pub struct OpenedFooter {
    /// Sealed file entry validated against disk.
    pub sealed: SealedFile,
    /// Decoded footer.
    pub footer: Footer,
    /// Computed parity/trailer layout.
    pub layout: Layout,
    /// Range deletions read from the file's range blocks.
    pub ranges: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Failure reading or validating a single sealed file's footer during startup.
#[derive(Clone, Debug)]
pub struct FooterReadError {
    /// The sealed file entry that failed.
    pub sealed: SealedFile,
    /// Block slot associated with the failure (`0` for missing or wrong-length file).
    pub block: u32,
    /// Whether the file exists on disk (false means missing, so local parity repair cannot run).
    pub present: bool,
    /// Check classification.
    pub check: DamageCheck,
    /// Diagnostic reason.
    pub reason: String,
}

/// Reads and verifies the footers, range blocks, and index+footer SHA-256 hashes of `files` in
/// batches of up to [`MAX_READ_RANGES`] (20) ranges using freshly allocated buffers of its own
/// (never a loader's [`LoaderPool`]).
pub fn read_footers_with_own_buffers(
    dir: &dyn Dir,
    files: &[SealedFile],
    block_size: usize,
    parity: Parity,
    reads: Reads,
) -> io::Result<Vec<Result<OpenedFooter, FooterReadError>>> {
    let unit = match reads {
        Reads::Direct => dir.write_unit().max(1),
        Reads::ThroughCache => 1,
    };
    let align = if unit.is_power_of_two() && block_size.is_multiple_of(unit) {
        unit
    } else {
        1
    };
    let mut own_bufs: Vec<AlignedBuf> = (0..files.len().min(MAX_READ_RANGES))
        .map(|_| AlignedBuf::new(block_size, align))
        .collect();
    let mut results: Vec<Result<OpenedFooter, FooterReadError>> = Vec::with_capacity(files.len());

    for chunk in files.chunks(MAX_READ_RANGES) {
        // Pre-check file presence, length, and layout per file independently.
        let mut names = Vec::with_capacity(chunk.len());
        let mut layouts: Vec<Result<Layout, FooterReadError>> = Vec::with_capacity(chunk.len());
        let mut batch_indices = Vec::with_capacity(chunk.len());

        for (i, sf) in chunk.iter().enumerate() {
            let name = sf.id.file_name();
            let check = match dir.open(&name) {
                Ok(f) => match f.len() {
                    Ok(len) if len == sf.len => {
                        Layout::for_file(len, block_size, parity).map_err(|e| FooterReadError {
                            sealed: *sf,
                            block: 0,
                            present: true,
                            check: DamageCheck::Rules,
                            reason: e.to_string(),
                        })
                    }
                    Ok(len) => Err(FooterReadError {
                        sealed: *sf,
                        block: 0,
                        present: true,
                        check: DamageCheck::Rules,
                        reason: format!("file length {len} differs from sealed length {}", sf.len),
                    }),
                    Err(e) => Err(FooterReadError {
                        sealed: *sf,
                        block: 0,
                        present: true,
                        check: DamageCheck::Read,
                        reason: e.to_string(),
                    }),
                },
                Err(e) => Err(FooterReadError {
                    sealed: *sf,
                    block: 0,
                    present: e.kind() != io::ErrorKind::NotFound,
                    check: DamageCheck::Read,
                    reason: e.to_string(),
                }),
            };
            if check.is_ok() {
                batch_indices.push(i);
            }
            names.push(name);
            layouts.push(check);
        }

        // Batch-read the last content block (footer tail) of all valid-length files in this chunk.
        let mut last_blocks: Vec<Option<Vec<u8>>> = vec![None; chunk.len()];
        let mut last_errs: Vec<Option<FooterReadError>> = vec![None; chunk.len()];
        let mut pending = batch_indices;
        let mut tries = vec![0u32; chunk.len()];
        while !pending.is_empty() {
            let mut next_pending = Vec::new();
            let batch_res = {
                let mut reqs: Vec<(&str, u64, &mut [u8])> = Vec::with_capacity(pending.len());
                let mut biter = own_bufs.iter_mut();
                for &idx in &pending {
                    let Some(abuf) = biter.next() else {
                        return Err(io::Error::other("startup footer buffer exhausted"));
                    };
                    let Ok(ref layout) = layouts[idx] else {
                        continue;
                    };
                    let last_slot = layout.content() - 1;
                    let off = u64::from(last_slot) * block_size as u64;
                    reqs.push((
                        names[idx].as_str(),
                        off,
                        &mut abuf.as_mut_slice()[..block_size],
                    ));
                }
                issue_dir_ranges(dir, reads, &mut reqs)?
            };
            for (pos, res) in batch_res.into_iter().enumerate() {
                let idx = pending[pos];
                let sf = chunk[idx];
                let last_slot = layouts[idx].as_ref().map_or(0, |l| l.content() - 1);
                match res {
                    Ok(n) if n == block_size => {
                        last_blocks[idx] = Some(own_bufs[pos].as_slice()[..block_size].to_vec());
                    }
                    Ok(n) => {
                        last_errs[idx] = Some(FooterReadError {
                            sealed: sf,
                            block: last_slot,
                            present: true,
                            check: DamageCheck::Read,
                            reason: format!(
                                "short footer read of {n} bytes (expected {block_size})"
                            ),
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::Unsupported => return Err(e),
                    Err(e) => {
                        tries[idx] += 1;
                        if tries[idx] < READ_TRIES && e.kind() != io::ErrorKind::NotFound {
                            next_pending.push(idx);
                        } else {
                            last_errs[idx] = Some(FooterReadError {
                                sealed: sf,
                                block: last_slot,
                                present: e.kind() != io::ErrorKind::NotFound,
                                check: DamageCheck::Read,
                                reason: e.to_string(),
                            });
                        }
                    }
                }
            }
            pending = next_pending;
        }

        // Complete decoding footer, verifying index+footer SHA-256 hash, and reading range blocks.
        for (i, sf) in chunk.iter().enumerate() {
            let layout = match &layouts[i] {
                Ok(l) => *l,
                Err(err) => {
                    results.push(Err(err.clone()));
                    continue;
                }
            };
            if let Some(err) = last_errs[i].take() {
                results.push(Err(err));
                continue;
            }
            let Some(last_buf) = last_blocks[i].take() else {
                results.push(Err(FooterReadError {
                    sealed: *sf,
                    block: layout.content() - 1,
                    present: true,
                    check: DamageCheck::Read,
                    reason: "missing footer tail block".to_string(),
                }));
                continue;
            };
            let decoded = finish_opening_footer(
                dir, &names[i], *sf, layout, &last_buf, block_size, parity, reads,
            );
            results.push(decoded);
        }
    }

    Ok(results)
}

#[allow(
    clippy::too_many_arguments,
    reason = "private helper sharing unpacked chunk fields during startup footer verification"
)]
fn finish_opening_footer(
    dir: &dyn Dir,
    name: &str,
    sf: SealedFile,
    layout: Layout,
    last_buf: &[u8],
    bs: usize,
    parity: Parity,
    reads: Reads,
) -> Result<OpenedFooter, FooterReadError> {
    let last_slot = layout.content() - 1;
    let fcount = Footer::blocks_named(last_buf, sf.id, last_slot).map_err(|e| FooterReadError {
        sealed: sf,
        block: last_slot,
        present: true,
        check: check_kind(&e),
        reason: e.to_string(),
    })?;
    if fcount > layout.content() {
        return Err(FooterReadError {
            sealed: sf,
            block: last_slot,
            present: true,
            check: DamageCheck::Rules,
            reason: "footer block count exceeds file content blocks".to_string(),
        });
    }
    let first_footer = layout.content() - fcount;
    let file = dir.open(name).map_err(|e| FooterReadError {
        sealed: sf,
        block: first_footer,
        present: e.kind() != io::ErrorKind::NotFound,
        check: DamageCheck::Read,
        reason: e.to_string(),
    })?;

    let footer_bytes = if fcount == 1 {
        last_buf.to_vec()
    } else {
        let mut fb = vec![0u8; fcount as usize * bs];
        run::read_exact(&*file, u64::from(first_footer) * bs as u64, &mut fb, reads).map_err(
            |e| FooterReadError {
                sealed: sf,
                block: first_footer,
                present: true,
                check: DamageCheck::Read,
                reason: e.to_string(),
            },
        )?;
        fb
    };
    let footer = Footer::read_blocks(&footer_bytes, bs, sf.id, first_footer).map_err(|e| {
        FooterReadError {
            sealed: sf,
            block: first_footer,
            present: true,
            check: check_kind(&e),
            reason: e.to_string(),
        }
    })?;
    if footer.parity != parity {
        return Err(FooterReadError {
            sealed: sf,
            block: first_footer,
            present: true,
            check: DamageCheck::Rules,
            reason: "footer parity differs from store settings".to_string(),
        });
    }

    // Verify SHA-256 over the contiguous index + footer blocks against the seal's hash.
    let first_idx = footer.first_index_slot();
    if first_idx > first_footer {
        return Err(FooterReadError {
            sealed: sf,
            block: first_footer,
            present: true,
            check: DamageCheck::Rules,
            reason: "footer index slot exceeds footer start".to_string(),
        });
    }
    let idx_count = (first_footer - first_idx) as usize;
    let mut idx_and_footer = vec![0u8; (idx_count + fcount as usize) * bs];
    if idx_count > 0 {
        run::read_exact(
            &*file,
            u64::from(first_idx) * bs as u64,
            &mut idx_and_footer[..idx_count * bs],
            reads,
        )
        .map_err(|e| FooterReadError {
            sealed: sf,
            block: first_idx,
            present: true,
            check: DamageCheck::Read,
            reason: e.to_string(),
        })?;
    }
    idx_and_footer[idx_count * bs..].copy_from_slice(&footer_bytes);
    if footer::footer_hash(&idx_and_footer) != sf.footer_hash {
        return Err(FooterReadError {
            sealed: sf,
            block: first_idx,
            present: true,
            check: DamageCheck::Named,
            reason: "index and footer hash differs from seal".to_string(),
        });
    }

    // Read range-deletion blocks with a dedicated single-block buffer.
    let range_cap = usize::try_from(footer.counts.ranges)
        .unwrap_or(usize::MAX)
        .min(1_024);
    let mut ranges = Vec::with_capacity(range_cap);
    let mut rbuf = vec![0u8; bs];
    for (r, &crc) in footer.range_crcs.iter().enumerate() {
        let slot = footer.data_blocks + r as u32;
        run::read_exact(&*file, u64::from(slot) * bs as u64, &mut rbuf, reads).map_err(|e| {
            FooterReadError {
                sealed: sf,
                block: slot,
                present: true,
                check: DamageCheck::Read,
                reason: e.to_string(),
            }
        })?;
        if block::trailer_crc(&rbuf) != crc {
            return Err(FooterReadError {
                sealed: sf,
                block: slot,
                present: true,
                check: DamageCheck::Named,
                reason: "range deletion block checksum differs from footer".to_string(),
            });
        }
        let rb = RangeBlock::parse(&rbuf, sf.id, slot).map_err(|e| FooterReadError {
            sealed: sf,
            block: slot,
            present: true,
            check: check_kind(&e),
            reason: e.to_string(),
        })?;
        ranges.extend(rb.iter().map(|(s, e)| (s.to_vec(), e.to_vec())));
    }
    if ranges.len() as u64 != footer.counts.ranges {
        return Err(FooterReadError {
            sealed: sf,
            block: footer.data_blocks,
            present: true,
            check: DamageCheck::Rules,
            reason: "range deletion count differs from footer".to_string(),
        });
    }

    Ok(OpenedFooter {
        sealed: sf,
        footer,
        layout,
        ranges,
    })
}

fn check_kind(err: &FormatError) -> DamageCheck {
    match err {
        FormatError::Misplaced { .. } => DamageCheck::Misplaced,
        FormatError::Damaged { why, .. } if why.contains("checksum is not") => DamageCheck::Named,
        FormatError::Damaged { why, .. } if why.contains("checksum") => DamageCheck::Checksum,
        _ => DamageCheck::Rules,
    }
}

/// In-memory index of active `.damage` mark files for a partition.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DamageTracker {
    marks: BTreeMap<(FileId, u32), DamageCheck>,
}

impl DamageTracker {
    /// Creates an empty tracker.
    pub fn new() -> DamageTracker {
        DamageTracker::default()
    }

    /// Loads existing `*.damage` marks from `dir`.
    pub fn load(dir: &dyn Dir) -> io::Result<DamageTracker> {
        let mut tracker = DamageTracker::new();
        for mark in scrub::read_damage_marks(dir)? {
            tracker.marks.insert((mark.file, mark.block), mark.check);
        }
        Ok(tracker)
    }

    /// Inserts `mark` in memory and persists it atomically to `dir`.
    pub fn record_and_persist(&mut self, dir: &dyn Dir, mark: DamageMark) -> io::Result<()> {
        scrub::write_damage_mark(dir, mark)?;
        self.marks.insert((mark.file, mark.block), mark.check);
        Ok(())
    }

    /// Inserts `mark` in memory without touching disk (for read-only inspection).
    pub fn record_in_memory(&mut self, mark: DamageMark) {
        self.marks.insert((mark.file, mark.block), mark.check);
    }

    /// Removes all marks for `file` from both `dir` and memory.
    pub fn clear_and_remove(&mut self, dir: &dyn Dir, file: FileId) -> io::Result<usize> {
        let removed = scrub::clear_damage_marks(dir, file)?;
        self.marks.retain(|&(f, _), _| f != file);
        Ok(removed)
    }

    /// Removes all marks for `file` in memory after an external scrubber has cleared `.damage`
    /// marks on disk.
    pub fn clear_in_memory(&mut self, file: FileId) {
        self.marks.retain(|&(f, _), _| f != file);
    }

    /// Whether `file` has any standing damage mark.
    pub fn is_file_damaged(&self, file: FileId) -> bool {
        self.marks.keys().any(|&(f, _)| f == file)
    }

    /// Whether `(file, block)` specifically has a standing damage mark.
    pub fn is_block_damaged(&self, file: FileId, block: u32) -> bool {
        self.marks.contains_key(&(file, block))
    }

    /// Every damaged [`FileId`] currently marked.
    pub fn damaged_files(&self) -> BTreeSet<FileId> {
        self.marks.keys().map(|&(f, _)| f).collect()
    }

    /// All standing damage marks, ordered by `(file, block)`.
    pub fn marks(&self) -> Vec<DamageMark> {
        self.marks
            .iter()
            .map(|(&(file, block), &check)| DamageMark { file, block, check })
            .collect()
    }

    /// Whether no damage marks are currently standing.
    pub fn is_empty(&self) -> bool {
        self.marks.is_empty()
    }
}

/// Resolution produced when routing a damaged block or range through the fallback ladder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepairDisposition {
    /// File was already whole on re-verification or rebuilt whole from its own parity/trailer
    /// (temp file + read-back + rename); its damage marks were cleared.
    Repaired {
        /// Run file identifier.
        file: FileId,
        /// Block slots rebuilt from parity (empty if transient read failure cleared).
        blocks: Vec<u32>,
        /// Bytes written during rebuild.
        bytes_written: u64,
    },
    /// Local parity could not rebuild the file, and the replica belongs to a group: mark
    /// persisted so the file can be fetched from a peer and verified against its seal hash.
    NeedsPeer {
        /// Run file identifier.
        file: FileId,
        /// Standing damage mark identifying the failing block and check.
        mark: DamageMark,
        /// Diagnostic reason.
        reason: String,
    },
    /// Local parity could not rebuild the file on a single node: mark persisted and the partition
    /// must stop serving commands touching it (or fail startup).
    Unrecoverable {
        /// Run file identifier.
        file: FileId,
        /// Standing damage mark identifying the failing block and check.
        mark: DamageMark,
        /// Diagnostic reason.
        reason: String,
    },
}

/// Context passed to [`handle_damaged_range`].
pub struct RepairContext<'a> {
    /// Partition store directory.
    pub dir: &'a dyn Dir,
    /// Fixed store settings (block size and parity).
    pub settings: &'a Settings,
    /// Expected SHA-256 hash of the file's index and footer blocks, when known from a seal/meta.
    pub expected_footer_hash: Option<&'a [u8; 32]>,
    /// Direct or cached read mode.
    pub reads: Reads,
    /// Whether this node is part of a replicated group (enables peer fetch fallback).
    pub in_group: bool,
    /// Optional device write counter credited on rebuild writes.
    pub counters: Option<&'a DeviceCounters>,
}

/// Routes a single damaged range through the fallback ladder:
/// 1. Persists its [`DamageMark`].
/// 2. Attempts whole-file parity/trailer repair via [`scrub::scrub_run`] (never writes in place).
/// 3. Clears marks on success, or returns [`RepairDisposition::NeedsPeer`] /
///    [`RepairDisposition::Unrecoverable`] on failure.
pub fn handle_damaged_range(
    damage: &RangeDamage,
    ctx: RepairContext<'_>,
    tracker: &mut DamageTracker,
) -> io::Result<RepairDisposition> {
    let initial_mark = damage.mark();
    tracker.record_and_persist(ctx.dir, initial_mark)?;

    let outcome = scrub::scrub_run(
        ctx.dir,
        damage.file,
        ctx.settings.block_size as usize,
        ctx.settings.parity,
        ctx.expected_footer_hash,
        ctx.reads,
        ScrubMode::VerifyAndRepair,
        true,
        ctx.counters,
    )?;

    match outcome {
        RunScrubOutcome::Clean { .. } => {
            let _ = tracker.clear_and_remove(ctx.dir, damage.file)?;
            Ok(RepairDisposition::Repaired {
                file: damage.file,
                blocks: Vec::new(),
                bytes_written: 0,
            })
        }
        RunScrubOutcome::Repaired {
            blocks,
            bytes_written,
            ..
        } => {
            let _ = tracker.clear_and_remove(ctx.dir, damage.file)?;
            Ok(RepairDisposition::Repaired {
                file: damage.file,
                blocks,
                bytes_written,
            })
        }
        RunScrubOutcome::Damaged { marks, reason, .. } => {
            let primary = marks.first().copied().unwrap_or(initial_mark);
            for m in marks {
                tracker.record_in_memory(m);
            }
            if ctx.in_group {
                Ok(RepairDisposition::NeedsPeer {
                    file: damage.file,
                    mark: primary,
                    reason,
                })
            } else {
                Ok(RepairDisposition::Unrecoverable {
                    file: damage.file,
                    mark: primary,
                    reason,
                })
            }
        }
    }
}
