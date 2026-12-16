//! Startup recovery ladder and replay flush-file adoption.
//!
//! At startup the store walks the ordered fallback steps:
//! 1. Newest sealed checkpoint (intent and seal whole, every listed run whole
//!    with matching length and footer hash, checked using dedicated footer
//!    buffers in batches of at most 20 ranges).
//! 2. Local whole-file parity or trailer rebuild for any damaged run whose
//!    parity groups can reconstruct it (never writing in place).
//! 3. Older sealed checkpoint, relying on log replay and file adoption for
//!    boundaries after it.
//! 4. In a replicated group, request peer repair for missing/unrepairable runs.
//! 5. On a single node, refuse to serve and name the exact file and block.
//!
//! Recorded format settings and merge rule version are always verified first;
//! a mismatch immediately refuses startup without touching any file.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::Arc;

use zr_io::Dir;

use crate::cache;
use crate::checkpoint::{self, CheckpointError};
use crate::damage::{self, DamageTracker, OpenedFooter};
use crate::footer::Footer;
use crate::format::{FileId, FormatError, Settings};
use crate::levels::{FileMeta, Levels};
use crate::listing::{DamageMark, Intent, SEAL_HASH_LEN, Seal, SealedFile};
use crate::merge::DeviceCounters;
use crate::parity::Layout;
use crate::rule;
use crate::run::{self, FileBlocks, Reads, Run, RunError};
use crate::scrub::{self, RunScrubOutcome, ScrubMode};

/// Which step of the recovery ladder opened the store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryStep {
    /// No sealed checkpoint exists yet (fresh store or crash before the first seal).
    Empty,
    /// Step 1: newest sealed checkpoint and every listed file passed untouched.
    NewestClean,
    /// Step 2: newest sealed checkpoint opened after local parity/trailer repair.
    NewestRepaired,
    /// Step 3: fell back to an older sealed checkpoint whose files passed untouched.
    FallbackClean,
    /// Step 3 + Step 2: fell back to an older sealed checkpoint and repaired one or more runs.
    FallbackRepaired,
}

/// Run file that could not be recovered locally and requires fetching from a peer (step 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRepairFile {
    /// Sealed descriptor (id, level, length, expected index+footer SHA-256 hash).
    pub sealed: SealedFile,
    /// Primary failing block slot (`0` if the file is missing or wrong length).
    pub block: u32,
    /// Human-readable reason.
    pub reason: String,
}

/// Failure returned when the recovery ladder cannot open a partition store.
#[derive(Debug)]
pub enum LadderError {
    /// Directory or fatal I/O failure.
    Io(io::Error),
    /// Configured settings or merge rule version do not match a recorded checkpoint seal.
    /// Startup is refused immediately without falling back or modifying any file.
    SettingsMismatch(FormatError),
    /// Step 4 (replicated group): local parity and older checkpoints could not recover these runs.
    NeedsPeerRepair {
        /// Boundary of the checkpoint needing peer repair.
        boundary: u64,
        /// Missing or unrepairable files with their expected seal hashes.
        files: Vec<PeerRepairFile>,
    },
    /// Step 5 (single node): unrecoverable damage; partition must not serve.
    Unrecoverable {
        /// Boundary of the failing checkpoint (`0` if no seal could be decoded).
        boundary: u64,
        /// Failing file id (`None` if every seal/intent file itself was corrupt).
        file: Option<FileId>,
        /// Failing block slot (`0` for checkpoint metadata or missing file).
        block: u32,
        /// Human-readable diagnostic description.
        reason: String,
    },
}

impl From<io::Error> for LadderError {
    fn from(e: io::Error) -> LadderError {
        LadderError::Io(e)
    }
}

impl fmt::Display for LadderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LadderError::Io(e) => write!(f, "recovery I/O error: {e}"),
            LadderError::SettingsMismatch(e) => {
                write!(f, "recorded store settings do not match configuration: {e}")
            }
            LadderError::NeedsPeerRepair { boundary, files } => write!(
                f,
                "checkpoint at boundary {boundary} requires peer repair for {} file(s)",
                files.len()
            ),
            LadderError::Unrecoverable {
                boundary,
                file: Some(id),
                block,
                reason,
            } => write!(
                f,
                "unrecoverable damage at boundary {boundary} in file {id} block {block}: {reason}"
            ),
            LadderError::Unrecoverable {
                boundary,
                file: None,
                reason,
                ..
            } => write!(
                f,
                "unrecoverable checkpoint damage at boundary {boundary}: {reason}"
            ),
        }
    }
}

impl std::error::Error for LadderError {}

/// Coalesced half-open `[start, end)` range deletions verified for a single run file.
pub type RunRanges = Vec<(Vec<u8>, Vec<u8>)>;

/// Verified checkpoint state loaded at startup.
#[derive(Clone, Debug)]
pub struct RecoveredCheckpoint {
    /// Selected checkpoint seal.
    pub seal: Seal,
    /// First 16 bytes of SHA-256 over the seal payload.
    pub seal_hash: [u8; SEAL_HASH_LEN],
    /// Companion post-plan intent for the same boundary and position.
    pub intent: Intent,
    /// Decoded footers of every live file in `seal`, keyed by [`FileId`].
    pub footers: BTreeMap<FileId, Footer>,
    /// Verified file layouts of every live file in `seal`, keyed by [`FileId`].
    pub layouts: BTreeMap<FileId, Layout>,
    /// Verified range deletions of every live file in `seal`, keyed by [`FileId`].
    pub ranges: BTreeMap<FileId, RunRanges>,
    /// Total filter and index bytes declared across all live footers (for initial cache sizing).
    pub declared_part_bytes: u64,
}

/// Complete outcome of [`recover`].
#[derive(Debug)]
pub struct RecoveredStore {
    /// Recovery ladder step that succeeded.
    pub step: RecoveryStep,
    /// Reconstructed [`Levels`] seeded with up to two valid kept seals.
    pub levels: Levels,
    /// Selected checkpoint details, or `None` when starting empty/unsealed.
    pub checkpoint: Option<RecoveredCheckpoint>,
    /// Up to two valid kept `(seal, seal_hash)` pairs ordered ascending by boundary.
    pub kept_seals: Vec<(Seal, [u8; SEAL_HASH_LEN])>,
    /// Files rebuilt from parity/trailer during step 2 (`(file_id, rebuilt_slots)`).
    pub repaired_files: Vec<(FileId, Vec<u32>)>,
    /// Reason a newer sealed checkpoint was skipped when falling back (step 3).
    pub fallback_reason: Option<String>,
    /// Standing `.damage` marks loaded or recorded during startup.
    pub damage_tracker: DamageTracker,
    /// Count of leftover `*.tmp` files removed on open.
    pub stale_temps_removed: usize,
}

/// Options controlling [`recover`].
#[derive(Clone, Copy, Debug)]
pub struct RecoveryOptions<'a> {
    /// Read mode (`Direct` or `ThroughCache`).
    pub reads: Reads,
    /// Whether this replica belongs to a group (step 4 peer repair vs step 5 single-node stop).
    pub in_group: bool,
    /// Whether recovery may clean stale `*.tmp` files, persist `.damage` marks, and repair files.
    pub read_only: bool,
    /// Optional device write counter credited when step 2 repairs a damaged run.
    pub counters: Option<&'a DeviceCounters>,
}

/// Executes the startup recovery ladder against `dir` and `configured` settings.
pub fn recover(
    dir: &dyn Dir,
    configured: &Settings,
    opts: RecoveryOptions<'_>,
) -> Result<RecoveredStore, LadderError> {
    recover_up_to_boundary(dir, configured, opts, None).map(|(rec, _)| rec)
}

pub(crate) fn recover_up_to_boundary(
    dir: &dyn Dir,
    configured: &Settings,
    opts: RecoveryOptions<'_>,
    max_boundary: Option<u64>,
) -> Result<(RecoveredStore, u64), LadderError> {
    configured
        .validate()
        .map_err(LadderError::SettingsMismatch)?;
    rule::check_version(configured.rule_version).map_err(LadderError::SettingsMismatch)?;

    let listing = checkpoint::list_checkpoints(dir)?;
    let highest_on_disk = listing
        .seals
        .last()
        .copied()
        .unwrap_or(0)
        .max(listing.intents.last().copied().unwrap_or(0));

    // First verify that NO intact seal or intent file disagrees with `configured` settings before
    // we touch any temporary file, repair any run, or drop down the ladder.
    let mut decoded_seals = Vec::with_capacity(listing.seals.len());
    for &boundary in listing.seals.iter().rev() {
        let res = checkpoint::read_seal(dir, boundary, opts.reads);
        if let Ok((ref seal, _)) = res {
            rule::check_version(seal.settings.rule_version)
                .map_err(LadderError::SettingsMismatch)?;
            seal.settings
                .compare_allowing_added_tables(configured)
                .map_err(LadderError::SettingsMismatch)?;
        }
        if max_boundary.is_none_or(|cap| boundary <= cap) {
            decoded_seals.push((boundary, res));
        }
    }
    let mut decoded_intents: BTreeMap<u64, Result<Intent, CheckpointError>> = BTreeMap::new();
    for &boundary in &listing.intents {
        let res = checkpoint::read_intent(dir, boundary, opts.reads);
        if let Ok(ref intent) = res {
            rule::check_version(intent.settings.rule_version)
                .map_err(LadderError::SettingsMismatch)?;
            intent
                .settings
                .compare_allowing_added_tables(configured)
                .map_err(LadderError::SettingsMismatch)?;
        }
        decoded_intents.insert(boundary, res);
    }

    let stale_temps_removed = if opts.read_only {
        0
    } else {
        match checkpoint::remove_stale_temps(dir) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => 0,
            Err(e) => return Err(LadderError::Io(e)),
        }
    };

    let mut damage_tracker = DamageTracker::load(dir).unwrap_or_default();

    if decoded_seals.is_empty() {
        let levels = Levels::new(configured.clone()).map_err(LadderError::SettingsMismatch)?;
        return Ok((
            RecoveredStore {
                step: RecoveryStep::Empty,
                levels,
                checkpoint: None,
                kept_seals: Vec::new(),
                repaired_files: Vec::new(),
                fallback_reason: None,
                damage_tracker,
                stale_temps_removed,
            },
            highest_on_disk,
        ));
    }

    let bs = configured.block_size as usize;
    let mut fallback_reason: Option<String> = None;
    let mut first_peer_failure: Option<(u64, Vec<PeerRepairFile>)> = None;
    let mut first_meta_failure: Option<(u64, String)> = None;

    for (cand_idx, (boundary, seal_res)) in decoded_seals.iter().enumerate() {
        let is_newest = cand_idx == 0;
        let (seal, seal_hash) = match seal_res {
            Ok((s, h)) => (s.clone(), *h),
            Err(err) => {
                let msg = format!("seal at boundary {boundary} is unreadable or damaged: {err}");
                if is_newest {
                    fallback_reason = Some(msg.clone());
                }
                if first_meta_failure.is_none() {
                    first_meta_failure = Some((*boundary, msg));
                }
                continue;
            }
        };

        let intent_res = match decoded_intents.remove(boundary) {
            Some(r) => r,
            None => checkpoint::read_intent(dir, *boundary, opts.reads),
        };
        let intent = match intent_res {
            Ok(int) => {
                rule::check_version(int.settings.rule_version)
                    .map_err(LadderError::SettingsMismatch)?;
                int.settings
                    .compare_allowing_added_tables(configured)
                    .map_err(LadderError::SettingsMismatch)?;
                if int.boundary != seal.boundary || int.position != seal.position {
                    let msg = format!(
                        "intent at boundary {boundary} does not match seal boundary/position"
                    );
                    if is_newest {
                        fallback_reason = Some(msg.clone());
                    }
                    if first_meta_failure.is_none() {
                        first_meta_failure = Some((*boundary, msg));
                    }
                    continue;
                }
                int
            }
            Err(err) => {
                let msg = format!("intent at boundary {boundary} is unreadable or damaged: {err}");
                if is_newest {
                    fallback_reason = Some(msg.clone());
                }
                if first_meta_failure.is_none() {
                    first_meta_failure = Some((*boundary, msg));
                }
                continue;
            }
        };

        // Read every listed file's footer using dedicated startup buffers (batches <= 20 ranges).
        let opened_list = damage::read_footers_with_own_buffers(
            dir,
            &seal.files,
            bs,
            configured.parity,
            opts.reads,
        )?;

        let mut repaired_files: Vec<(FileId, Vec<u32>)> = Vec::new();
        let mut unrepairable: Vec<PeerRepairFile> = Vec::new();
        let mut verified: Vec<OpenedFooter> = Vec::with_capacity(seal.files.len());

        for entry in opened_list {
            match entry {
                Ok(of) => verified.push(of),
                Err(ferr) => {
                    // Step 2: attempt local parity/trailer rebuild when the file is present and
                    // opened writable.
                    let repaired = if ferr.present && !opts.read_only {
                        let scrub_res = scrub::scrub_run(
                            dir,
                            ferr.sealed.id,
                            bs,
                            configured.parity,
                            Some(&ferr.sealed.footer_hash),
                            opts.reads,
                            ScrubMode::VerifyAndRepair,
                            true,
                            opts.counters,
                        )?;
                        match scrub_res {
                            RunScrubOutcome::Repaired { blocks, .. } => {
                                let _ = damage_tracker.clear_and_remove(dir, ferr.sealed.id);
                                repaired_files.push((ferr.sealed.id, blocks));
                                true
                            }
                            RunScrubOutcome::Clean { .. } => {
                                let _ = damage_tracker.clear_and_remove(dir, ferr.sealed.id);
                                true
                            }
                            RunScrubOutcome::Damaged { marks, .. } => {
                                for m in marks {
                                    damage_tracker.record_in_memory(m);
                                }
                                false
                            }
                        }
                    } else {
                        if ferr.present {
                            damage_tracker.record_in_memory(DamageMark {
                                file: ferr.sealed.id,
                                block: ferr.block,
                                check: ferr.check,
                            });
                        }
                        false
                    };

                    if repaired {
                        let recheck = damage::read_footers_with_own_buffers(
                            dir,
                            &[ferr.sealed],
                            bs,
                            configured.parity,
                            opts.reads,
                        )?;
                        match recheck.into_iter().next() {
                            Some(Ok(of)) => verified.push(of),
                            Some(Err(err2)) => unrepairable.push(PeerRepairFile {
                                sealed: err2.sealed,
                                block: err2.block,
                                reason: err2.reason,
                            }),
                            None => unrepairable.push(PeerRepairFile {
                                sealed: ferr.sealed,
                                block: ferr.block,
                                reason: ferr.reason,
                            }),
                        }
                    } else {
                        if ferr.present && !opts.read_only {
                            let _ = damage_tracker.record_and_persist(
                                dir,
                                DamageMark {
                                    file: ferr.sealed.id,
                                    block: ferr.block,
                                    check: ferr.check,
                                },
                            );
                        }
                        unrepairable.push(PeerRepairFile {
                            sealed: ferr.sealed,
                            block: ferr.block,
                            reason: ferr.reason,
                        });
                    }
                }
            }
        }

        if !unrepairable.is_empty() {
            let msg = format!(
                "checkpoint at boundary {boundary} has {} unrepairable/missing file(s), first {}",
                unrepairable.len(),
                unrepairable[0].sealed.id
            );
            if is_newest {
                fallback_reason = Some(msg);
            }
            if first_peer_failure.is_none() {
                first_peer_failure = Some((*boundary, unrepairable));
            }
            continue;
        }

        // Build `FileMeta` for each verified run file while preserving its already-verified
        // footer, layout, and range deletions so callers never re-read or lose range tombstones.
        let mut metas = Vec::with_capacity(verified.len());
        let mut footers = BTreeMap::new();
        let mut layouts = BTreeMap::new();
        let mut ranges = BTreeMap::new();
        let mut meta_err: Option<PeerRepairFile> = None;
        for of in verified {
            match build_meta_from_dir(dir, &of, bs, opts.reads) {
                Ok(meta) => {
                    let id = of.sealed.id;
                    footers.insert(id, of.footer);
                    layouts.insert(id, of.layout);
                    ranges.insert(id, of.ranges);
                    metas.push(meta);
                }
                Err(reason) => {
                    meta_err = Some(PeerRepairFile {
                        sealed: of.sealed,
                        block: of.footer.first_index_slot(),
                        reason,
                    });
                    break;
                }
            }
        }
        if let Some(bad) = meta_err {
            if is_newest {
                fallback_reason = Some(format!(
                    "checkpoint at boundary {boundary} failed reading index hints for {}: {}",
                    bad.sealed.id, bad.reason
                ));
            }
            if first_peer_failure.is_none() {
                first_peer_failure = Some((*boundary, vec![bad]));
            }
            continue;
        }

        let mut levels = match Levels::from_checkpoint(&seal, &intent, metas, configured) {
            Ok(lv) => lv,
            Err(err) => {
                let msg = format!("checkpoint at boundary {boundary} failed list rebuild: {err}");
                if is_newest {
                    fallback_reason = Some(msg.clone());
                }
                if first_meta_failure.is_none() {
                    first_meta_failure = Some((*boundary, msg));
                }
                continue;
            }
        };

        // Also seed the immediate previous valid seal (if any) so `kept_seals` holds up to two
        // counted seals and `floor()` / eviction work seamlessly after restart.
        let mut kept_seals: Vec<(Seal, [u8; SEAL_HASH_LEN])> = Vec::with_capacity(2);
        for (_, prev_res) in decoded_seals.iter().skip(cand_idx + 1) {
            if let Ok((prev_seal, prev_hash)) = prev_res {
                kept_seals.push((prev_seal.clone(), *prev_hash));
                let _ = levels.record_counted_seal(prev_seal.clone());
                break;
            }
        }
        kept_seals.push((seal.clone(), seal_hash));
        let _ = levels.record_counted_seal(seal.clone());

        let declared_part_bytes = cache::declared_by(footers.values());
        let step = match (is_newest, repaired_files.is_empty()) {
            (true, true) => RecoveryStep::NewestClean,
            (true, false) => RecoveryStep::NewestRepaired,
            (false, true) => RecoveryStep::FallbackClean,
            (false, false) => RecoveryStep::FallbackRepaired,
        };

        return Ok((
            RecoveredStore {
                step,
                levels,
                checkpoint: Some(RecoveredCheckpoint {
                    seal,
                    seal_hash,
                    intent,
                    footers,
                    layouts,
                    ranges,
                    declared_part_bytes,
                }),
                kept_seals,
                repaired_files,
                fallback_reason,
                damage_tracker,
                stale_temps_removed,
            },
            highest_on_disk,
        ));
    }

    // No sealed checkpoint could be recovered locally: step 4 (group) or step 5 (single node).
    if let Some((boundary, files)) = first_peer_failure {
        if opts.in_group {
            return Err(LadderError::NeedsPeerRepair { boundary, files });
        }
        let first = &files[0];
        return Err(LadderError::Unrecoverable {
            boundary,
            file: Some(first.sealed.id),
            block: first.block,
            reason: first.reason.clone(),
        });
    }

    let (boundary, reason) = first_meta_failure.unwrap_or_else(|| {
        (
            0,
            "every checkpoint file on disk was damaged or unreadable".to_string(),
        )
    });
    Err(LadderError::Unrecoverable {
        boundary,
        file: None,
        block: 0,
        reason,
    })
}

fn build_meta_from_dir(
    dir: &dyn Dir,
    of: &OpenedFooter,
    bs: usize,
    reads: Reads,
) -> Result<FileMeta, String> {
    let file = dir
        .open(&of.sealed.id.file_name())
        .map_err(|e| e.to_string())?;
    let blocks = FileBlocks::new(&*file, bs, reads);
    let run = Run::from_parts(of.footer.clone(), of.layout, of.ranges.clone());
    FileMeta::from_run(&run, &blocks, of.sealed.level, of.sealed.footer_hash)
        .map_err(|e| e.to_string())
}

/// Adopted flushed run returned by [`adopt_flush_run`].
#[derive(Clone, Debug)]
pub struct AdoptedFlush {
    /// Verified metadata matching the existing file on disk.
    pub meta: FileMeta,
    /// Verified footer of the adopted file.
    pub footer: Footer,
    /// Verified parity/trailer layout matching the adopted file on disk.
    pub layout: Layout,
    /// Filter parts and index blocks read from the adopted file so they can enter the cache.
    pub pinned: Vec<(u32, Arc<[u8]>)>,
}

/// Checks whether the flushed run `FileId(boundary, 0, 0)` already exists whole on disk and
/// matches `expected_footer`, `expected_len`, and `expected_footer_hash` (id, level 0, last flag,
/// empty inputs, log span, counts, key span, byte length, and index+footer SHA-256). Returns
/// `Ok(Some(...))` when it can be adopted without rewriting.
pub fn adopt_flush_run(
    dir: &dyn Dir,
    boundary: u64,
    expected_footer: &Footer,
    expected_len: u64,
    expected_footer_hash: &[u8; 32],
    settings: &Settings,
    reads: Reads,
) -> Result<Option<AdoptedFlush>, RunError> {
    let id = FileId::new(boundary, 0, 0)?;
    let name = id.file_name();
    if !dir.exists(&name).map_err(RunError::Io)? {
        return Ok(None);
    }
    let bs = settings.block_size as usize;
    let (marks, _) = scrub::verify_run(dir, id, bs, settings.parity, None, reads);
    if !marks.is_empty() {
        return Ok(None);
    }
    let file = dir.open(&name).map_err(RunError::Io)?;
    let len = file.len().map_err(RunError::Io)?;
    if len != expected_len {
        return Ok(None);
    }
    let blocks = FileBlocks::new(&*file, bs, reads);
    let run = Run::open(&blocks, id, len, bs, settings.parity)?;
    let found = run.footer();
    let matches = found.id == id
        && found.level == 0
        && found.last
        && found.inputs.is_empty()
        && found.first_position == expected_footer.first_position
        && found.last_position == expected_footer.last_position
        && found.first_key == expected_footer.first_key
        && found.last_key == expected_footer.last_key
        && found.counts == expected_footer.counts;
    if !matches {
        return Ok(None);
    }
    let fhash = run.footer_hash(&blocks)?;
    if fhash != *expected_footer_hash {
        return Ok(None);
    }
    let meta = FileMeta::from_run(&run, &blocks, 0, fhash)?;
    let layout = *run.layout();
    let mut pinned = Vec::with_capacity(found.parts.len() + found.index.len());
    let mut buf = vec![0u8; bs];
    for p in &found.parts {
        run::read_exact(&*file, u64::from(p.slot) * bs as u64, &mut buf, reads)
            .map_err(RunError::Io)?;
        pinned.push((p.slot, Arc::from(buf.as_slice())));
    }
    for d in &found.index {
        run::read_exact(&*file, u64::from(d.slot) * bs as u64, &mut buf, reads)
            .map_err(RunError::Io)?;
        pinned.push((d.slot, Arc::from(buf.as_slice())));
    }
    Ok(Some(AdoptedFlush {
        meta,
        footer: found.clone(),
        layout,
        pinned,
    }))
}
