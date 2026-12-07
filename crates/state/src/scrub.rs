//! Paced per-device scrub of run files and checkpoint files, parity repair, and damage marks.
//!
//! One [`Scrubber`] serves a store device at [`DEFAULT_SCRUB_RATE`] (32 MiB/s by default),
//! walking each partition's listed run files and kept checkpoint intent/seal files in turn, one
//! file per [`Scrubber::step`] call.
//!
//! Verification runs in bounded memory (at most ~4 MiB of striped parity accumulators regardless
//! of file size), reading past the page cache with [`READ_TRIES`](crate::run::READ_TRIES) retries
//! on transient read errors, and checks:
//!
//! - every content block's frame (CRC-32C, version, kind, file id, slot),
//! - every parity block against its striped group's recomputed XOR (and RAID-6 Q for `14+2`),
//! - the trailer's frames, layout fields, zero padding, and listed footer/parity CRCs,
//! - the footer's canonical encoding and optional expected SHA-256 hash (`footer_hash`),
//! - every index block's CRC against the footer, canonical parse, and every data/large block's
//!   CRC against the index,
//! - every range-deletion block and filter part's CRC against the footer and canonical parse, and
//! - every data block and large entry's canonical encoding.
//!
//! In [`ScrubMode::VerifyAndRepair`], any damaged run is repaired via [`crate::run::repair`]
//! (rebuilt whole under a temporary name, read back from the device, renamed, directory synced —
//! never written in place). When damage cannot be repaired (or in [`ScrubMode::VerifyOnly`]),
//! exact [`DamageMark`] files are persisted without modifying or silently clearing the run.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;

use zr_core::Nanos;
use zr_io::Dir;

use crate::block::{self, BlockKind, DataBlock, RangeBlock};
use crate::filter::FilterPart;
use crate::footer::Footer;
use crate::format::{FileId, FormatError, Parity, Settings};
use crate::index::IndexBlock;
use crate::listing::{self, DamageCheck, DamageMark, Intent, Seal, SealedFile};
use crate::merge::{DeviceCounters, Pacer};
use crate::parity::{self, Layout, Trailer};
use crate::run::{self, Reads, RunError};

/// Default per-device scrub read rate: 32 MiB/s across all partitions on the device.
pub const DEFAULT_SCRUB_RATE: u64 = 32 << 20;

/// Hard cap on parity accumulator memory during streaming verification (4 MiB per parity plane).
const MAX_PARITY_BAND_BYTES: usize = 4 << 20;

/// Exact on-disk byte length of a `ZRSS`-framed `.damage` mark file (`32 + 24 = 56` bytes).
const DAMAGE_MARK_FILE_LEN: usize = listing::FILE_HEADER + listing::DAMAGE_MARK_LEN;

/// Maximum checkpoint intent/seal file length loaded by [`scrub_checkpoint`] (64 MiB).
const MAX_CHECKPOINT_FILE_BYTES: u64 = 64 << 20;

/// Maximum content blocks tracked in per-block verification metadata (`1 Mi` blocks).
const MAX_CONTENT_META_BLOCKS: u32 = 1 << 20;

/// Maximum trailer buffer allocation during [`verify_run`] (16 MiB).
const MAX_TRAILER_BYTES: usize = 16 << 20;

/// Maximum footer buffer allocation during [`verify_run`] (16 MiB).
const MAX_FOOTER_BYTES: usize = 16 << 20;

/// Maximum multi-block large entry allocation during [`verify_run`] (128 MiB).
const MAX_LARGE_ENTRY_BYTES: usize = 128 << 20;

/// Whether the scrub automatically repairs recoverable damage or only verifies and reports marks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ScrubMode {
    /// Attempt parity/trailer repair via temporary file rebuild and rename; write damage marks
    /// only if repair fails.
    #[default]
    VerifyAndRepair,
    /// Do not rewrite damaged runs; report exact damage marks (and write them when
    /// `persist_marks` is enabled).
    VerifyOnly,
}

/// Outcome of scrubbing a single run file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunScrubOutcome {
    /// Every block, parity group, trailer, footer, index, filter, and range block passed.
    Clean {
        /// Run file id.
        id: FileId,
        /// Bytes read from disk.
        bytes_read: u64,
    },
    /// Damage was found and rebuilt whole from parity (or regenerated trailer) via temp+rename.
    Repaired {
        /// Run file id.
        id: FileId,
        /// Block slots rebuilt, ascending.
        blocks: Vec<u32>,
        /// Bytes read during verification.
        bytes_read: u64,
        /// Bytes written during repair rebuild.
        bytes_written: u64,
    },
    /// Damage was found and could not be repaired (or mode is [`ScrubMode::VerifyOnly`]).
    Damaged {
        /// Run file id.
        id: FileId,
        /// Exact damage marks per damaged block (ordered by slot).
        marks: Vec<DamageMark>,
        /// Human-readable reason (including unrepairable parity group or I/O error).
        reason: String,
        /// Bytes read during verification.
        bytes_read: u64,
        /// Bytes written by a repair attempt that still failed post-repair verification (`0` when
        /// no rewrite was performed).
        bytes_written: u64,
    },
}

/// Kind of checkpoint file scrubbed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointKind {
    /// Intent file (`ZRIN`).
    Intent,
    /// Seal file (`ZRSL`).
    Seal,
}

/// Outcome of scrubbing a single checkpoint intent or seal file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckpointScrubOutcome {
    /// Header, payload checksum, and canonical payload decoding all passed.
    Clean {
        /// File name in the partition directory.
        name: String,
        /// Intent or seal.
        kind: CheckpointKind,
        /// Bytes read.
        bytes_read: u64,
    },
    /// File is missing, unreadable, truncated, or failed checksum/decode verification.
    Damaged {
        /// File name in the partition directory.
        name: String,
        /// Intent or seal.
        kind: CheckpointKind,
        /// Failure detail.
        reason: String,
        /// Bytes read.
        bytes_read: u64,
    },
}

/// Persists `mark` atomically in `dir` (`ZRSS`-framed `.tmp`, sync, rename to
/// [`DamageMark::file_name`], directory sync), removing the `.tmp` file if writing, syncing, or
/// renaming fails.
pub fn write_damage_mark(dir: &dyn Dir, mark: DamageMark) -> io::Result<()> {
    let name = mark.file_name();
    let temp = format!("{name}.tmp");
    if dir.exists(&temp)? {
        dir.remove(&temp)?;
    }
    let bytes = listing::file_bytes(0, &mark.encode());
    let mut file = dir.create(&temp)?;
    let write_res = file.write_at(0, &bytes).and_then(|()| file.sync());
    drop(file);
    if let Err(err) = write_res {
        let _ = dir.remove(&temp);
        return Err(err);
    }
    if let Err(err) = dir.rename(&temp, &name) {
        let _ = dir.remove(&temp);
        return Err(err);
    }
    dir.sync()
}

/// Reads and verifies all `*.damage` files present in `dir`, returning valid marks sorted by
/// `(file, block)`.
pub fn read_damage_marks(dir: &dyn Dir) -> io::Result<Vec<DamageMark>> {
    let mut names = dir.list()?;
    names.sort();
    let mut marks = Vec::new();
    for name in names {
        if !name.ends_with(".damage") {
            continue;
        }
        let file = dir.open(&name)?;
        let raw_len = file.len()?;
        if raw_len != DAMAGE_MARK_FILE_LEN as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "damage mark {name} has unexpected length {raw_len} (expected {DAMAGE_MARK_FILE_LEN})"
                ),
            ));
        }
        let mut buf = [0u8; DAMAGE_MARK_FILE_LEN];
        let mut done = 0;
        while done < DAMAGE_MARK_FILE_LEN {
            let n = file.read_at(done as u64, &mut buf[done..])?;
            if n == 0 {
                break;
            }
            done += n;
        }
        if done != DAMAGE_MARK_FILE_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("damage mark {name} ended early"),
            ));
        }
        let (_, payload) = listing::read_file(&buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let mark = DamageMark::decode(payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        marks.push(mark);
    }
    marks.sort_by_key(|m| (m.file, m.block));
    Ok(marks)
}

/// Removes every `*.damage` mark belonging to `run_id` in `dir` and syncs the directory if any
/// mark was removed.
pub fn clear_damage_marks(dir: &dyn Dir, run_id: FileId) -> io::Result<usize> {
    let prefix = format!("{:016x}-", run_id.get());
    let mut removed = 0usize;
    for name in dir.list()? {
        if name.starts_with(&prefix) && name.ends_with(".damage") {
            dir.remove(&name)?;
            removed += 1;
        }
    }
    if removed > 0 {
        dir.sync()?;
    }
    Ok(removed)
}

fn check_from_format_error(err: &FormatError) -> DamageCheck {
    match err {
        FormatError::Misplaced { .. } => DamageCheck::Misplaced,
        FormatError::Damaged { why, .. } if why.contains("checksum is not") => DamageCheck::Named,
        FormatError::Damaged { why, .. } if why.contains("checksum") => DamageCheck::Checksum,
        _ => DamageCheck::Rules,
    }
}

fn record_mark(marks: &mut BTreeMap<u32, DamageCheck>, slot: u32, check: DamageCheck) {
    // Keep the highest-precedence (first-detected root-cause) classification for a slot.
    marks.entry(slot).or_insert(check);
}

/// Verifies a run file streamingly in bounded memory, returning `(marks, bytes_read)`.
///
/// An empty `marks` vector proves every block frame, parity group, trailer, footer (and optional
/// `expected_footer_hash`), index block, data/large block CRC and canonical parse, range block,
/// and filter part passed.
pub fn verify_run(
    dir: &dyn Dir,
    id: FileId,
    block_size: usize,
    parity: Parity,
    expected_footer_hash: Option<&[u8; 32]>,
    reads: Reads,
) -> (Vec<DamageMark>, u64) {
    let (marks, bytes_read, _) =
        verify_run_inner(dir, id, block_size, parity, expected_footer_hash, reads);
    (marks, bytes_read)
}

/// Runs streaming verification and additionally reports `preserve_parity`: true when a valid-frame
/// content block failed named-checksum or structural rules (or a parity mismatch occurred while
/// the parity block's CRC still agreed with a sound trailer), so frame-only local repair must not
/// overwrite healthy parity with XOR of a corrupt content block.
fn verify_run_inner(
    dir: &dyn Dir,
    id: FileId,
    block_size: usize,
    parity: Parity,
    expected_footer_hash: Option<&[u8; 32]>,
    reads: Reads,
) -> (Vec<DamageMark>, u64, bool) {
    let mut marks: BTreeMap<u32, DamageCheck> = BTreeMap::new();
    let mut bytes_read = 0u64;
    let name = id.file_name();
    let file = match dir.open(&name) {
        Ok(f) => f,
        Err(_) => {
            return (
                vec![DamageMark {
                    file: id,
                    block: 0,
                    check: DamageCheck::Read,
                }],
                0,
                false,
            );
        }
    };
    let len = match file.len() {
        Ok(l) => l,
        Err(_) => {
            return (
                vec![DamageMark {
                    file: id,
                    block: 0,
                    check: DamageCheck::Read,
                }],
                0,
                false,
            );
        }
    };
    let layout = match Layout::for_file(len, block_size, parity) {
        Ok(l) => l,
        Err(_) => {
            return (
                vec![DamageMark {
                    file: id,
                    block: 0,
                    check: DamageCheck::Rules,
                }],
                0,
                true,
            );
        }
    };
    let bs = layout.block_size();
    let content = layout.content();
    let groups = layout.groups();
    let parity_count = layout.parity_blocks();
    let trailer_first = layout.trailer_first();
    let trailer_count = layout.trailer();

    let (Ok(content_usize), Ok(parity_usize), Some(trailer_bytes)) = (
        usize::try_from(content),
        usize::try_from(parity_count),
        usize::try_from(trailer_count)
            .ok()
            .and_then(|n| n.checked_mul(bs))
            .filter(|&n| n <= MAX_TRAILER_BYTES),
    ) else {
        return (
            vec![DamageMark {
                file: id,
                block: 0,
                check: DamageCheck::Rules,
            }],
            0,
            true,
        );
    };
    if content > MAX_CONTENT_META_BLOCKS {
        return (
            vec![DamageMark {
                file: id,
                block: 0,
                check: DamageCheck::Rules,
            }],
            0,
            true,
        );
    }

    // 1. Read and check trailer blocks.
    let mut trailer_buf = vec![0u8; trailer_bytes];
    let mut trailer_read_ok = true;
    for t in 0..trailer_count {
        let slot = trailer_first + t;
        let dst = &mut trailer_buf[t as usize * bs..(t as usize + 1) * bs];
        if run::read_exact(&*file, u64::from(slot) * bs as u64, dst, reads).is_err() {
            record_mark(&mut marks, slot, DamageCheck::Read);
            trailer_read_ok = false;
        } else {
            bytes_read += bs as u64;
            if let Err(e) = block::check(dst, id, slot) {
                record_mark(&mut marks, slot, check_from_format_error(&e));
                trailer_read_ok = false;
            }
        }
    }
    let trailer = if trailer_read_ok {
        match Trailer::read(&trailer_buf, &layout, id) {
            Ok(t) => Some(t),
            Err(e) => {
                let kind = check_from_format_error(&e);
                for slot in trailer_first..layout.blocks() {
                    record_mark(&mut marks, slot, kind);
                }
                None
            }
        }
    } else {
        None
    };

    // 2. Read and check parity & every content block frame in bounded bands (`<= 4 MiB` per plane).
    let band_groups = ((MAX_PARITY_BAND_BYTES / bs).max(1) as u32).min(groups);
    let mut p_buf = vec![0u8; band_groups as usize * bs];
    let mut q_buf =
        (parity == Parity::FourteenPlusTwo).then(|| vec![0u8; band_groups as usize * bs]);
    let mut row_buf = vec![0u8; band_groups as usize * bs];
    let mut whole_group = vec![true; band_groups as usize];
    let mut parity_block = vec![0u8; bs];
    let mut parity_crcs = vec![0u32; parity_usize];

    let mut content_kinds: Vec<Option<(BlockKind, u16, u32)>> = vec![None; content_usize];

    let mut first_g = 0u32;
    while first_g < groups {
        let count = band_groups.min(groups - first_g);
        let n_bytes = count as usize * bs;
        p_buf[..n_bytes].fill(0);
        if let Some(ref mut q) = q_buf {
            q[..n_bytes].fill(0);
        }
        whole_group[..count as usize].fill(true);

        let rows = (content - first_g).div_ceil(groups);
        for row in (0..rows).rev() {
            let start_slot = first_g + row * groups;
            let end_slot = (start_slot + count).min(content);
            let span_slots = (end_slot - start_slot) as usize;
            let span = &mut row_buf[..span_slots * bs];
            let bulk_ok =
                run::read_exact(&*file, u64::from(start_slot) * bs as u64, span, reads).is_ok();
            if bulk_ok {
                bytes_read += (span_slots * bs) as u64;
            }
            for i in 0..span_slots {
                let slot = start_slot + i as u32;
                let g_off = (layout.group_of(slot) - first_g) as usize;
                let blk = &mut span[i * bs..(i + 1) * bs];
                if !bulk_ok {
                    if run::read_exact(&*file, u64::from(slot) * bs as u64, blk, reads).is_err() {
                        record_mark(&mut marks, slot, DamageCheck::Read);
                        whole_group[g_off] = false;
                        continue;
                    }
                    bytes_read += bs as u64;
                }
                match block::check(blk, id, slot) {
                    Ok(h) => {
                        content_kinds[slot as usize] =
                            Some((h.kind, h.count, block::trailer_crc(blk)));
                        // Canonical check for single-block data, range, and filter blocks while
                        // the bytes are already in cache.
                        let parse_res = match h.kind {
                            BlockKind::Data => DataBlock::parse(blk, id, slot).map(|_| ()),
                            BlockKind::Ranges => RangeBlock::parse(blk, id, slot).map(|_| ()),
                            BlockKind::Filter => FilterPart::parse(blk, id, slot).map(|_| ()),
                            BlockKind::Index => IndexBlock::parse(blk, id, slot).map(|_| ()),
                            BlockKind::Large
                            | BlockKind::LargeNext
                            | BlockKind::Footer
                            | BlockKind::Trailer => Ok(()),
                        };
                        if let Err(e) = parse_res {
                            record_mark(&mut marks, slot, check_from_format_error(&e));
                            whole_group[g_off] = false;
                        }
                    }
                    Err(e) => {
                        record_mark(&mut marks, slot, check_from_format_error(&e));
                        whole_group[g_off] = false;
                    }
                }
                parity::xor_into(&mut p_buf[g_off * bs..(g_off + 1) * bs], blk);
                if let Some(ref mut q) = q_buf {
                    let q_slot = &mut q[g_off * bs..(g_off + 1) * bs];
                    parity::times_two(q_slot);
                    parity::xor_into(q_slot, blk);
                }
            }
        }

        for i in 0..count as usize {
            let g = first_g + i as u32;
            let (ps, qs) = layout.parity_of(g);
            let sum_p = &p_buf[i * bs..(i + 1) * bs];
            let sum_q = q_buf.as_deref().map(|q| &q[i * bs..(i + 1) * bs]);
            for (slot, expected) in std::iter::once((ps, sum_p)).chain(qs.zip(sum_q)) {
                if run::read_exact(
                    &*file,
                    u64::from(slot) * bs as u64,
                    &mut parity_block,
                    reads,
                )
                .is_err()
                {
                    record_mark(&mut marks, slot, DamageCheck::Read);
                    continue;
                }
                bytes_read += bs as u64;
                let crc = parity::parity_crc(&parity_block);
                parity_crcs[(slot - content) as usize] = crc;
                let bad = match (&trailer, whole_group[i]) {
                    (_, true) => parity_block.as_slice() != expected,
                    (Some(t), false) => crc != t.parity_crcs[(slot - content) as usize],
                    (None, false) => false,
                };
                if bad {
                    record_mark(&mut marks, slot, DamageCheck::Parity);
                }
            }
        }

        first_g += count;
    }

    // 3. Verify trailer agreement against sound footer, index, and parity blocks.
    if let Some(ref t) = trailer {
        let footer_ok = (t.footer_first..content)
            .zip(&t.footer_crcs)
            .all(|(s, &crc)| {
                marks.contains_key(&s)
                    || content_kinds[s as usize].is_some_and(|(k, c, got)| {
                        k == BlockKind::Footer && u32::from(c) == t.footer_count && got == crc
                    })
            });
        let parity_ok = (content..trailer_first)
            .zip(t.parity_crcs.iter().zip(&parity_crcs))
            .all(|(s, (listed, taken))| marks.contains_key(&s) || listed == taken);
        let is_index =
            |s: u32| content_kinds[s as usize].is_some_and(|(k, _, _)| k == BlockKind::Index);
        let before = t.index_first.checked_sub(1);
        let index_ok = (t.index_first..t.footer_first)
            .all(|s| marks.contains_key(&s) || is_index(s))
            && before.is_none_or(|s| marks.contains_key(&s) || !is_index(s));
        if !(footer_ok && parity_ok && index_ok) {
            for slot in trailer_first..layout.blocks() {
                record_mark(&mut marks, slot, DamageCheck::Named);
            }
        }
    }

    // 4. Verify footer decode, footer hash, named CRCs in footer and index, and large entries.
    if let Some((BlockKind::Footer, f_count, _)) = content_kinds[(content - 1) as usize] {
        let f_count = u32::from(f_count);
        if f_count > 0 && f_count <= content {
            let f_first = content - f_count;
            let all_footer_sound = (f_first..content).all(|s| !marks.contains_key(&s));
            if all_footer_sound {
                if let Some(f_bytes) = usize::try_from(f_count)
                    .ok()
                    .and_then(|n| n.checked_mul(bs))
                    .filter(|&n| n <= MAX_FOOTER_BYTES)
                {
                    let mut f_buf = vec![0u8; f_bytes];
                    let footer_read_ok = if run::read_exact(
                        &*file,
                        u64::from(f_first) * bs as u64,
                        &mut f_buf,
                        reads,
                    )
                    .is_ok()
                    {
                        bytes_read += f_buf.len() as u64;
                        true
                    } else if f_count == 1 {
                        record_mark(&mut marks, f_first, DamageCheck::Read);
                        false
                    } else {
                        let mut all_ok = true;
                        for i in 0..f_count {
                            let slot = f_first + i;
                            let dst = &mut f_buf[i as usize * bs..(i as usize + 1) * bs];
                            if run::read_exact(&*file, u64::from(slot) * bs as u64, dst, reads)
                                .is_err()
                            {
                                record_mark(&mut marks, slot, DamageCheck::Read);
                                all_ok = false;
                            } else {
                                bytes_read += bs as u64;
                            }
                        }
                        all_ok
                    };
                    if footer_read_ok {
                        match Footer::read_blocks(&f_buf, bs, id, f_first) {
                            Ok(footer) => {
                                if footer.parity != parity {
                                    record_mark(&mut marks, f_first, DamageCheck::Rules);
                                }
                                verify_footer_links(
                                    &*file,
                                    &footer,
                                    &f_buf,
                                    &content_kinds,
                                    expected_footer_hash,
                                    reads,
                                    &mut marks,
                                    &mut bytes_read,
                                );
                            }
                            Err(e) => {
                                record_mark(&mut marks, f_first, check_from_format_error(&e));
                            }
                        }
                    }
                } else {
                    record_mark(&mut marks, content - 1, DamageCheck::Rules);
                }
            }
        } else {
            record_mark(&mut marks, content - 1, DamageCheck::Rules);
        }
    } else if !marks.contains_key(&(content - 1)) {
        record_mark(&mut marks, content - 1, DamageCheck::Rules);
    }

    let has_logical_content_damage = marks.iter().any(|(&slot, &check)| {
        slot < content && matches!(check, DamageCheck::Named | DamageCheck::Rules)
    });
    let parity_matches_trailer = trailer.as_ref().is_some_and(|t| {
        marks.iter().any(|(&slot, &check)| {
            check == DamageCheck::Parity
                && (content..trailer_first).contains(&slot)
                && parity_crcs[(slot - content) as usize]
                    == t.parity_crcs[(slot - content) as usize]
        })
    });
    let preserve_parity = has_logical_content_damage || parity_matches_trailer;

    let out = marks
        .into_iter()
        .map(|(block, check)| DamageMark {
            file: id,
            block,
            check,
        })
        .collect();
    (out, bytes_read, preserve_parity)
}

#[allow(clippy::too_many_arguments)]
fn verify_footer_links(
    file: &dyn zr_io::File,
    footer: &Footer,
    footer_blocks: &[u8],
    content_kinds: &[Option<(BlockKind, u16, u32)>],
    expected_footer_hash: Option<&[u8; 32]>,
    reads: Reads,
    marks: &mut BTreeMap<u32, DamageCheck>,
    bytes_read: &mut u64,
) {
    let bs = footer.block_size as usize;
    let id = footer.id;

    // Range deletion block CRCs.
    for (r, &want_crc) in footer.range_crcs.iter().enumerate() {
        let Some(slot) = u32::try_from(r)
            .ok()
            .and_then(|off| footer.data_blocks.checked_add(off))
        else {
            record_mark(marks, footer.first_footer_slot(), DamageCheck::Rules);
            break;
        };
        let Some(entry_kind) = content_kinds.get(slot as usize) else {
            record_mark(marks, footer.first_footer_slot(), DamageCheck::Rules);
            continue;
        };
        if let Some((k, _, got)) = *entry_kind {
            if k != BlockKind::Ranges {
                record_mark(marks, slot, DamageCheck::Rules);
            } else if got != want_crc {
                record_mark(marks, slot, DamageCheck::Named);
            }
        }
    }

    // Filter part CRCs.
    for p in &footer.parts {
        let Some(entry_kind) = content_kinds.get(p.slot as usize) else {
            record_mark(marks, footer.first_footer_slot(), DamageCheck::Rules);
            continue;
        };
        if let Some((k, _, got)) = *entry_kind {
            if k != BlockKind::Filter {
                record_mark(marks, p.slot, DamageCheck::Rules);
            } else if got != p.crc {
                record_mark(marks, p.slot, DamageCheck::Named);
            }
        }
    }

    // Index block CRCs, running SHA-256 over index + footer blocks, and data/large block CRCs.
    use sha2::{Digest, Sha256};
    let mut hasher = expected_footer_hash.map(|_| Sha256::new());
    let mut idx_buf = vec![0u8; bs];
    let mut large_start: Option<(u32, u32)> = None;
    let mut prev_index_skipped = false;

    for d in &footer.index {
        let Some(entry_kind) = content_kinds.get(d.slot as usize) else {
            record_mark(marks, footer.first_footer_slot(), DamageCheck::Rules);
            hasher = None;
            large_start = None;
            prev_index_skipped = true;
            continue;
        };
        if let Some((k, _, got)) = *entry_kind {
            if k != BlockKind::Index {
                record_mark(marks, d.slot, DamageCheck::Rules);
                hasher = None;
                large_start = None;
                prev_index_skipped = true;
                continue;
            }
            if got != d.crc {
                record_mark(marks, d.slot, DamageCheck::Named);
            }
        } else {
            hasher = None;
            large_start = None;
            prev_index_skipped = true;
            continue;
        }
        if run::read_exact(file, u64::from(d.slot) * bs as u64, &mut idx_buf, reads).is_err() {
            record_mark(marks, d.slot, DamageCheck::Read);
            hasher = None;
            large_start = None;
            prev_index_skipped = true;
            continue;
        }
        *bytes_read += bs as u64;
        if let Some(ref mut h) = hasher {
            h.update(&idx_buf);
        }
        let Ok(ib) = IndexBlock::parse(&idx_buf, id, d.slot) else {
            record_mark(marks, d.slot, DamageCheck::Rules);
            large_start = None;
            prev_index_skipped = true;
            continue;
        };
        for entry in ib.iter() {
            if entry.slot >= footer.data_blocks || (entry.slot as usize) >= content_kinds.len() {
                record_mark(marks, d.slot, DamageCheck::Rules);
                large_start = None;
                prev_index_skipped = false;
                continue;
            }
            if let Some((k, _, got)) = content_kinds[entry.slot as usize] {
                if k != entry.kind {
                    record_mark(marks, entry.slot, DamageCheck::Rules);
                } else if got != entry.crc {
                    record_mark(marks, entry.slot, DamageCheck::Named);
                }
            }
            match entry.kind {
                BlockKind::Large => {
                    prev_index_skipped = false;
                    if let Some((ls, cnt)) = large_start.take() {
                        verify_large_entry(
                            file,
                            id,
                            bs,
                            ls,
                            cnt,
                            footer.data_blocks,
                            reads,
                            marks,
                            bytes_read,
                        );
                    }
                    large_start = Some((entry.slot, 1));
                }
                BlockKind::LargeNext => {
                    if prev_index_skipped {
                        continue;
                    }
                    let updated = large_start.and_then(|(ls, cnt)| {
                        if ls.checked_add(cnt) == Some(entry.slot) {
                            cnt.checked_add(1).map(|n| (ls, n))
                        } else {
                            None
                        }
                    });
                    if let Some(state) = updated {
                        large_start = Some(state);
                    } else {
                        record_mark(marks, d.slot, DamageCheck::Rules);
                        large_start = None;
                    }
                }
                _ => {
                    prev_index_skipped = false;
                    if let Some((ls, cnt)) = large_start.take() {
                        verify_large_entry(
                            file,
                            id,
                            bs,
                            ls,
                            cnt,
                            footer.data_blocks,
                            reads,
                            marks,
                            bytes_read,
                        );
                    }
                }
            }
        }
    }
    if let Some((ls, cnt)) = large_start.take() {
        verify_large_entry(
            file,
            id,
            bs,
            ls,
            cnt,
            footer.data_blocks,
            reads,
            marks,
            bytes_read,
        );
    }

    if let (Some(mut h), Some(want)) = (hasher, expected_footer_hash) {
        h.update(footer_blocks);
        let got: [u8; 32] = h.finalize().into();
        if got != *want {
            record_mark(marks, footer.first_footer_slot(), DamageCheck::Named);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn verify_large_entry(
    file: &dyn zr_io::File,
    id: FileId,
    bs: usize,
    first_slot: u32,
    count: u32,
    data_blocks: u32,
    reads: Reads,
    marks: &mut BTreeMap<u32, DamageCheck>,
    bytes_read: &mut u64,
) {
    let Some(end_slot) = first_slot.checked_add(count) else {
        record_mark(marks, first_slot, DamageCheck::Rules);
        return;
    };
    if end_slot > data_blocks {
        record_mark(marks, first_slot, DamageCheck::Rules);
        return;
    }
    if (first_slot..end_slot).any(|s| marks.contains_key(&s)) {
        return;
    }
    let Some(buf_len) = usize::try_from(count)
        .ok()
        .and_then(|c| c.checked_mul(bs))
        .filter(|&n| n <= MAX_LARGE_ENTRY_BYTES)
    else {
        record_mark(marks, first_slot, DamageCheck::Rules);
        return;
    };
    let mut buf = vec![0u8; buf_len];
    if run::read_exact(file, u64::from(first_slot) * bs as u64, &mut buf, reads).is_err() {
        record_mark(marks, first_slot, DamageCheck::Read);
        return;
    }
    *bytes_read += buf.len() as u64;
    if let Err(e) = block::read_large(&buf, bs, id, first_slot) {
        record_mark(marks, first_slot, check_from_format_error(&e));
    }
}

/// Scrubs one run file in `dir`, optionally repairing recoverable damage via [`crate::run::repair`]
/// and writing/clearing [`DamageMark`] files when `persist_marks` is true.
///
/// Propagates I/O errors encountered while writing or clearing `.damage` mark files so a failed
/// mark persistence stops cleanly instead of silently hiding damage. Refuses frame-only local
/// repair whenever a valid-frame content block failed named-checksum or structural rules (or a
/// parity block still matches a sound trailer), so healthy parity is never overwritten with a
/// corrupt content block.
#[allow(clippy::too_many_arguments)]
pub fn scrub_run(
    dir: &dyn Dir,
    id: FileId,
    block_size: usize,
    parity: Parity,
    expected_footer_hash: Option<&[u8; 32]>,
    reads: Reads,
    mode: ScrubMode,
    persist_marks: bool,
    counters: Option<&DeviceCounters>,
) -> io::Result<RunScrubOutcome> {
    let (marks, bytes_read, preserve_parity) =
        verify_run_inner(dir, id, block_size, parity, expected_footer_hash, reads);
    if marks.is_empty() {
        if persist_marks {
            clear_damage_marks(dir, id)?;
        }
        return Ok(RunScrubOutcome::Clean { id, bytes_read });
    }

    if mode == ScrubMode::VerifyAndRepair {
        if preserve_parity {
            if persist_marks {
                for &m in &marks {
                    write_damage_mark(dir, m)?;
                }
            }
            return Ok(RunScrubOutcome::Damaged {
                id,
                marks,
                reason: "content block failed named checksum or structural rules; refusing frame-only repair to preserve parity".to_string(),
                bytes_read,
                bytes_written: 0,
            });
        }
        match run::repair(dir, id, block_size, parity, expected_footer_hash, reads) {
            Ok(rebuilt) if !rebuilt.is_empty() => {
                // Re-verify the repaired file to confirm named CRCs & footer hash are now clean.
                let (after, extra_read) =
                    verify_run(dir, id, block_size, parity, expected_footer_hash, reads);
                let written = dir.open(&id.file_name()).and_then(|f| f.len()).unwrap_or(0);
                if let Some(c) = counters {
                    c.add_written(written);
                }
                if after.is_empty() {
                    if persist_marks {
                        clear_damage_marks(dir, id)?;
                    }
                    return Ok(RunScrubOutcome::Repaired {
                        id,
                        blocks: rebuilt,
                        bytes_read: bytes_read.saturating_add(extra_read),
                        bytes_written: written,
                    });
                }
                if persist_marks {
                    for &m in &after {
                        write_damage_mark(dir, m)?;
                    }
                }
                return Ok(RunScrubOutcome::Damaged {
                    id,
                    marks: after,
                    reason: "repaired file still failed structural verification".to_string(),
                    bytes_read: bytes_read.saturating_add(extra_read),
                    bytes_written: written,
                });
            }
            Ok(_) => {
                // `run::repair` found no frame/parity/trailer mismatch, meaning a logical/named
                // CRC or footer-hash check failed with self-consistent frames and parity.
                if persist_marks {
                    for &m in &marks {
                        write_damage_mark(dir, m)?;
                    }
                }
                return Ok(RunScrubOutcome::Damaged {
                    id,
                    marks,
                    reason:
                        "file frames and parity match, but named checksums or footer hash disagree"
                            .to_string(),
                    bytes_read,
                    bytes_written: 0,
                });
            }
            Err(err) => {
                if persist_marks {
                    for &m in &marks {
                        write_damage_mark(dir, m)?;
                    }
                }
                return Ok(RunScrubOutcome::Damaged {
                    id,
                    marks,
                    reason: format_run_error(&err),
                    bytes_read,
                    bytes_written: 0,
                });
            }
        }
    }

    if persist_marks {
        for &m in &marks {
            write_damage_mark(dir, m)?;
        }
    }
    Ok(RunScrubOutcome::Damaged {
        id,
        marks,
        reason: "damage detected in verify-only mode".to_string(),
        bytes_read,
        bytes_written: 0,
    })
}

fn format_run_error(err: &RunError) -> String {
    err.to_string()
}

/// Scrubs a single checkpoint intent or seal file (`ZRSS`-framed) read past the page cache.
pub fn scrub_checkpoint(
    dir: &dyn Dir,
    name: &str,
    kind: CheckpointKind,
    reads: Reads,
) -> CheckpointScrubOutcome {
    let file = match dir.open(name) {
        Ok(f) => f,
        Err(e) => {
            return CheckpointScrubOutcome::Damaged {
                name: name.to_string(),
                kind,
                reason: e.to_string(),
                bytes_read: 0,
            };
        }
    };
    let len = match file.len() {
        Ok(l) => l,
        Err(e) => {
            return CheckpointScrubOutcome::Damaged {
                name: name.to_string(),
                kind,
                reason: e.to_string(),
                bytes_read: 0,
            };
        }
    };
    if len < listing::FILE_HEADER as u64 {
        return CheckpointScrubOutcome::Damaged {
            name: name.to_string(),
            kind,
            reason: "checkpoint file is shorter than its header".to_string(),
            bytes_read: 0,
        };
    }
    if len > MAX_CHECKPOINT_FILE_BYTES {
        return CheckpointScrubOutcome::Damaged {
            name: name.to_string(),
            kind,
            reason: format!(
                "checkpoint file length {len} exceeds maximum allowed {MAX_CHECKPOINT_FILE_BYTES}"
            ),
            bytes_read: 0,
        };
    }
    let Ok(len_usize) = usize::try_from(len) else {
        return CheckpointScrubOutcome::Damaged {
            name: name.to_string(),
            kind,
            reason: format!("checkpoint file length {len} exceeds addressable memory"),
            bytes_read: 0,
        };
    };
    let mut buf = vec![0u8; len_usize];
    if let Err(e) = run::read_exact(&*file, 0, &mut buf, reads) {
        return CheckpointScrubOutcome::Damaged {
            name: name.to_string(),
            kind,
            reason: e.to_string(),
            bytes_read: 0,
        };
    }
    let decoded = listing::read_file(&buf).and_then(|(_, payload)| match kind {
        CheckpointKind::Intent => Intent::decode(payload).map(|_| ()),
        CheckpointKind::Seal => Seal::decode(payload).map(|_| ()),
    });
    match decoded {
        Ok(()) => CheckpointScrubOutcome::Clean {
            name: name.to_string(),
            kind,
            bytes_read: len,
        },
        Err(e) => CheckpointScrubOutcome::Damaged {
            name: name.to_string(),
            kind,
            reason: e.to_string(),
            bytes_read: len,
        },
    }
}

/// Files of one partition queued for a device-wide scrub pass.
#[derive(Clone)]
pub struct PartitionScrubTarget {
    /// Partition identifier.
    pub partition: u64,
    /// Partition store directory.
    pub dir: Arc<dyn Dir>,
    /// Store settings (block size and parity).
    pub settings: Settings,
    /// Listed run files to verify (each with its expected `footer_hash`).
    pub runs: Vec<SealedFile>,
    /// Kept checkpoint intent file names.
    pub intents: Vec<String>,
    /// Kept checkpoint seal file names.
    pub seals: Vec<String>,
}

/// One completed item within a device scrub pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScrubItemOutcome {
    /// A run file was scrubbed.
    Run {
        /// Owning partition.
        partition: u64,
        /// Outcome for the run.
        outcome: RunScrubOutcome,
    },
    /// A checkpoint intent or seal file was scrubbed.
    Checkpoint {
        /// Owning partition.
        partition: u64,
        /// Outcome for the checkpoint file.
        outcome: CheckpointScrubOutcome,
    },
}

/// Summary of one full scrub pass across all partitions on a device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScrubStats {
    /// Complete passes finished across all registered targets.
    pub passes_completed: u64,
    /// Run files inspected.
    pub runs_checked: u64,
    /// Run files found undamaged.
    pub runs_clean: u64,
    /// Run files repaired from parity / trailer rebuild.
    pub runs_repaired: u64,
    /// Individual block slots repaired.
    pub blocks_repaired: u64,
    /// Run files with unrepairable (or verify-only) damage.
    pub runs_damaged: u64,
    /// Checkpoint files (intent + seal) inspected.
    pub checkpoints_checked: u64,
    /// Checkpoint files found damaged.
    pub checkpoints_damaged: u64,
    /// Total bytes read by the scrub.
    pub bytes_read: u64,
    /// Total bytes written by parity repairs.
    pub bytes_written: u64,
}

/// Result of one [`Scrubber::step`] call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScrubStep {
    /// Scrub is paused (for example while a background device rate run executes).
    Paused,
    /// Rate pacer requires waiting this many nanoseconds before checking the next file.
    Wait(Nanos),
    /// One file was verified (and repaired if applicable).
    Checked(ScrubItemOutcome),
    /// All queued items across all partitions in the current pass have finished.
    PassComplete(ScrubStats),
}

enum WorkItem {
    Run(usize, SealedFile),
    Checkpoint(usize, CheckpointKind, String),
}

/// Paced, single-file-stepped device-wide scrubber shared across every partition on a store
/// device.
pub struct Scrubber {
    pacer: Pacer,
    reads: Reads,
    mode: ScrubMode,
    persist_marks: bool,
    paused: bool,
    paused_for_background_run: bool,
    counters: Option<Arc<DeviceCounters>>,
    targets: Vec<PartitionScrubTarget>,
    queue: Vec<WorkItem>,
    cursor: usize,
    pass_active: bool,
    stats: ScrubStats,
}

impl Scrubber {
    /// Creates a device scrubber paced at `rate_bps` (pass [`DEFAULT_SCRUB_RATE`] for 32 MiB/s,
    /// or `0` for unpaced tests).
    pub fn new(
        rate_bps: u64,
        reads: Reads,
        mode: ScrubMode,
        persist_marks: bool,
        counters: Option<Arc<DeviceCounters>>,
    ) -> Scrubber {
        Scrubber {
            pacer: Pacer::new(rate_bps),
            reads,
            mode,
            persist_marks,
            paused: false,
            paused_for_background_run: false,
            counters,
            targets: Vec::new(),
            queue: Vec::new(),
            cursor: 0,
            pass_active: false,
            stats: ScrubStats::default(),
        }
    }

    /// Loads `targets` and starts a new pass visiting each partition in turn.
    pub fn start_pass(&mut self, targets: Vec<PartitionScrubTarget>) {
        self.queue.clear();
        for (idx, t) in targets.iter().enumerate() {
            for r in &t.runs {
                self.queue.push(WorkItem::Run(idx, *r));
            }
            for name in &t.intents {
                self.queue.push(WorkItem::Checkpoint(
                    idx,
                    CheckpointKind::Intent,
                    name.clone(),
                ));
            }
            for name in &t.seals {
                self.queue.push(WorkItem::Checkpoint(
                    idx,
                    CheckpointKind::Seal,
                    name.clone(),
                ));
            }
        }
        self.targets = targets;
        self.cursor = 0;
        self.pass_active = true;
    }

    /// Pauses the scrubber until [`Scrubber::resume`] is called.
    pub fn pause(&mut self) {
        self.paused = true;
    }

    /// Resumes a scrubber paused by [`Scrubber::pause`]. Does not clear a pause
    /// held by an active background device rate run.
    pub fn resume(&mut self) {
        self.paused = false;
    }

    /// Pauses the scrubber for a background device rate run without altering
    /// any explicit operator pause.
    pub fn pause_for_background_run(&mut self) {
        self.paused_for_background_run = true;
    }

    /// Releases the pause taken for a background device rate run.
    pub fn resume_from_background_run(&mut self) {
        self.paused_for_background_run = false;
    }

    /// Whether the scrubber is currently paused for a background device rate run.
    pub fn is_paused_for_background_run(&self) -> bool {
        self.paused_for_background_run
    }

    /// Whether the scrubber is currently paused for any reason.
    pub fn is_paused(&self) -> bool {
        self.paused || self.paused_for_background_run
    }

    /// Updates the device scrub rate limit in bytes per second.
    pub fn set_rate_bps(&mut self, rate_bps: u64) {
        self.pacer.set_rate_bps(rate_bps);
    }

    /// Cumulative statistics across all steps run so far.
    pub fn stats(&self) -> ScrubStats {
        self.stats
    }

    /// Executes at most one file check at monotonic time `now`, propagating I/O errors from
    /// persisting or clearing `.damage` marks.
    pub fn step(&mut self, now: Nanos) -> io::Result<ScrubStep> {
        if self.is_paused() {
            return Ok(ScrubStep::Paused);
        }
        if self.cursor >= self.queue.len() {
            if self.pass_active {
                self.stats.passes_completed += 1;
                self.targets.clear();
                self.queue.clear();
                self.cursor = 0;
                self.pass_active = false;
            }
            return Ok(ScrubStep::PassComplete(self.stats));
        }
        let wait = self.pacer.wait_at(now);
        if wait > 0 {
            return Ok(ScrubStep::Wait(wait));
        }

        match &self.queue[self.cursor] {
            WorkItem::Run(t_idx, sf) => {
                let t_idx = *t_idx;
                let sf = *sf;
                let target = &self.targets[t_idx];
                let partition = target.partition;
                let outcome = scrub_run(
                    &*target.dir,
                    sf.id,
                    target.settings.block_size as usize,
                    target.settings.parity,
                    Some(&sf.footer_hash),
                    self.reads,
                    self.mode,
                    self.persist_marks,
                    self.counters.as_deref(),
                )?;
                self.cursor += 1;
                self.stats.runs_checked += 1;
                let read = match &outcome {
                    RunScrubOutcome::Clean { bytes_read, .. } => {
                        self.stats.runs_clean += 1;
                        *bytes_read
                    }
                    RunScrubOutcome::Repaired {
                        blocks,
                        bytes_read,
                        bytes_written,
                        ..
                    } => {
                        self.stats.runs_repaired += 1;
                        self.stats.blocks_repaired += blocks.len() as u64;
                        self.stats.bytes_written =
                            self.stats.bytes_written.saturating_add(*bytes_written);
                        *bytes_read
                    }
                    RunScrubOutcome::Damaged {
                        bytes_read,
                        bytes_written,
                        ..
                    } => {
                        self.stats.runs_damaged += 1;
                        self.stats.bytes_written =
                            self.stats.bytes_written.saturating_add(*bytes_written);
                        *bytes_read
                    }
                };
                self.stats.bytes_read = self.stats.bytes_read.saturating_add(read);
                let _ = self.pacer.reserve(now, read);
                Ok(ScrubStep::Checked(ScrubItemOutcome::Run {
                    partition,
                    outcome,
                }))
            }
            WorkItem::Checkpoint(t_idx, kind, name) => {
                let target = &self.targets[*t_idx];
                let partition = target.partition;
                let outcome = scrub_checkpoint(&*target.dir, name, *kind, self.reads);
                self.cursor += 1;
                self.stats.checkpoints_checked += 1;
                let read = match &outcome {
                    CheckpointScrubOutcome::Clean { bytes_read, .. } => *bytes_read,
                    CheckpointScrubOutcome::Damaged { bytes_read, .. } => {
                        self.stats.checkpoints_damaged += 1;
                        *bytes_read
                    }
                };
                self.stats.bytes_read = self.stats.bytes_read.saturating_add(read);
                let _ = self.pacer.reserve(now, read);
                Ok(ScrubStep::Checked(ScrubItemOutcome::Checkpoint {
                    partition,
                    outcome,
                }))
            }
        }
    }
}
