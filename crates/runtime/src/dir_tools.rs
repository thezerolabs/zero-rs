//! Offline and release-held tools for a data directory: read-only verification,
//! consistent streaming backup with a checksummed manifest, durable restore
//! (resealing replicated group superblocks as recovering), and cleanup of blank
//! prepared segments left above a gap by an earlier build.
//!
//! All large files are streamed through fixed-size 64 KiB buffers so memory use
//! stays bounded regardless of segment, snapshot, view, or blob sizes.
//! [`verify_dir`] opens every file strictly read-only through [`ReadOnlyDir`]
//! and never writes, creates, locks, truncates, or repairs any file.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use zr_blob::{BlobReport, StreamSha256, verify_blobs};
use zr_core::{Lsn, PartitionRule, RoutingSeed};
use zr_io::{Dir, DirLock, ReadOnlyDir, StdDir, StdOptions};
use zr_store::batches::{
    DOUBT_MARK, batch_of, inspect_batch_file, legacy_batch_of, verify_batches,
};
use zr_store::segments::{PARK_DIR, segment_of, verify_segments};
use zr_store::{
    CheckFileKind, DiskViewConfig, DiskViewStore, ReplicaLogReport, SnapshotReport, StoreFinding,
    ViewReport, latest_intact_snapshot, verify_snapshots, verify_view,
};
use zr_wal::{
    CopyStatus, LogSecret, SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, StoreKind, SuperblockReport,
    SuperblockState, WalReport, list_headed_segments, mark_superblock_recovering,
    scan_copied_segment, verify_superblock, verify_wal,
};

use crate::storage::{
    RUNS_FILE, RUNS_TMP, parse_partition_dir_name, read_partitions_file, verify_runs_file,
};

const COPY_BUF: usize = 64 * 1024;
const MANIFEST_NAME: &str = "manifest";
const MANIFEST_TMP: &str = "manifest.tmp";
const MANIFEST_HEADER: &str = "ZRBK 1";
const MAX_MANIFEST_BYTES: u64 = 64 << 20;
const MAX_REPORTED_MISSING_PARTITIONS: usize = 64;
const LOCK_NAME: &str = "lock";
const PARTITIONS_NAME: &str = "partitions";
const PARTITIONS_TMP: &str = "partitions.tmp";
const MAX_VIEW_DEPTH: usize = 4;

/// A single verification finding located by path and byte offset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirFinding {
    /// Relative path (or explicit store label) of the affected file or directory.
    pub path: String,
    /// Byte offset where the issue was found, or `0` for file/metadata issues.
    pub offset: u64,
    /// Human-readable description of the damage or anomaly.
    pub detail: String,
}

impl DirFinding {
    fn new(path: impl Into<String>, offset: u64, detail: impl Into<String>) -> Self {
        Self {
            path: path.into(),
            offset,
            detail: detail.into(),
        }
    }
}

/// Options for [`verify_dir`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    /// Explicit blob store directory to verify instead of `<dir>/blobs`.
    pub blobs: Option<PathBuf>,
    /// Additional view store directories (or parent directories of views) to verify.
    pub views: Vec<PathBuf>,
    /// Set to `true` when verifying a tenant-keyed blob store without the tenant secret.
    pub keyed_blobs: bool,
}

/// Verification summary for one replicated partition (`p<NNNN>/replica`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReplicaVerifyReport {
    /// Superblock verification report, if `replica/meta` existed.
    pub superblock: Option<SuperblockReport>,
    /// Log store kind inspected (`BatchFiles` or `Segments`).
    pub store: StoreKind,
    /// Replica log verification report, if `replica/batches` existed.
    pub log: Option<ReplicaLogReport>,
    /// Replica snapshot verification report, if `replica/snap` existed.
    pub snapshots: Option<SnapshotReport>,
}

/// Verification summary for one partition directory (`p<NNNN>`).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PartitionVerifyReport {
    /// Zero-based partition index.
    pub partition: u32,
    /// Single-node WAL verification report, if `p<NNNN>/log` existed.
    pub wal: Option<WalReport>,
    /// Single-node snapshot verification report, if `p<NNNN>/snap` existed.
    pub snapshots: Option<SnapshotReport>,
    /// Replicated group state report, if `p<NNNN>/replica` existed.
    pub replica: Option<ReplicaVerifyReport>,
}

/// Verification summary for one view store directory.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct NamedViewReport {
    /// Relative path or label of the view directory.
    pub label: String,
    /// View store verification summary.
    pub report: ViewReport,
}

/// Complete read-only verification report returned by [`verify_dir`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VerifyReport {
    /// Declared partition count from `partitions`, if readable and valid.
    pub partitions: Option<u32>,
    /// Routing descriptor (`none` or `siphash-1-3 <fingerprint>`), never the raw seed.
    pub routing: Option<String>,
    /// Per-partition verification reports, sorted by partition id.
    pub partition_reports: Vec<PartitionVerifyReport>,
    /// Blob store report (`label`, report), if a blob directory was checked.
    pub blobs: Option<(String, BlobReport)>,
    /// View store reports, in deterministic sorted order.
    pub views: Vec<NamedViewReport>,
    /// Partitions whose WAL has blank prepared segment(s) above a gap: `(partition, missing, prepared_seqs)`.
    pub prepared_above_gap: Vec<(u32, u64, Vec<u64>)>,
    /// Flattened list of every finding across metadata, partitions, blobs, and views.
    pub findings: Vec<DirFinding>,
}

impl VerifyReport {
    /// Returns `true` when zero findings were detected across the directory.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }

    /// Formats the report as concise, human-readable lines.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        if self.is_clean() {
            let _ = writeln!(out, "ok: directory is clean");
        } else {
            let n = self.findings.len();
            let noun = if n == 1 { "finding" } else { "findings" };
            let _ = writeln!(out, "damaged: {n} {noun}");
        }
        match (self.partitions, &self.routing) {
            (Some(count), Some(routing)) => {
                let _ = writeln!(out, "partitions: {count} (routing: {routing})");
            }
            _ => {
                let _ = writeln!(out, "partitions: unavailable");
            }
        }
        for p in &self.partition_reports {
            let _ = writeln!(out, "partition p{:04}:", p.partition);
            if let Some(wal) = &p.wal {
                let fmts = format_list(&wal.formats);
                let range = format_range(wal.first_lsn, wal.last_lsn);
                let state = if wal.closed { "closed" } else { "unclosed" };
                let _ = writeln!(
                    out,
                    "  log: {} segments ({} prepared), {} batches, {} records, positions {range}, \
                     formats [{fmts}], {state}, {} bytes",
                    wal.segments_checked,
                    wal.prepared_segments,
                    wal.batches_checked,
                    wal.records_checked,
                    wal.bytes_checked
                );
            }
            if let Some(snap) = &p.snapshots {
                let latest = snap
                    .latest
                    .map_or_else(|| "none".to_string(), |l| l.0.to_string());
                let _ = writeln!(
                    out,
                    "  snapshots: {} checked, latest {latest}, {} bytes",
                    snap.snapshots_checked, snap.bytes_checked
                );
            }
            if let Some(rep) = &p.replica {
                if let Some(sb) = &rep.superblock {
                    match sb.active {
                        Some((slot, generation, st, store)) => {
                            let file = if slot == 0 {
                                SUPERBLOCK_NAME
                            } else {
                                SUPERBLOCK_TWIN_NAME
                            };
                            let _ = writeln!(
                                out,
                                "  replica superblock: active {file} gen {generation}, cluster {}, \
                                 view {}, voted {}, commit {}, base {}, recovering {}, store {}",
                                st.cluster_id,
                                st.view,
                                st.voted_view,
                                st.commit_lsn.0,
                                st.base.0,
                                st.recovering,
                                store_label(store)
                            );
                        }
                        None => {
                            let _ = writeln!(out, "  replica superblock: no intact copy");
                        }
                    }
                }
                if let Some(rlog) = &rep.log {
                    let range = format_range(rlog.first_lsn, rlog.last_lsn);
                    let _ = writeln!(
                        out,
                        "  replica log ({}): {} files, {} batches, {} records, positions {range}, \
                         {} bytes",
                        store_label(rep.store),
                        rlog.files_checked,
                        rlog.batches_checked,
                        rlog.records_checked,
                        rlog.bytes_checked
                    );
                }
                if let Some(rsnap) = &rep.snapshots {
                    let latest = rsnap
                        .latest
                        .map_or_else(|| "none".to_string(), |l| l.0.to_string());
                    let _ = writeln!(
                        out,
                        "  replica snapshots: {} checked, latest {latest}, {} bytes",
                        rsnap.snapshots_checked, rsnap.bytes_checked
                    );
                }
            }
        }
        if let Some((label, blobs)) = &self.blobs {
            let _ = writeln!(
                out,
                "blobs ({label}): {} blobs, {} staged, {} pinned marks, swept {}, {} bytes",
                blobs.blobs_checked,
                blobs.staged_checked,
                blobs.pinned_marks_checked,
                if blobs.swept_checked { "ok" } else { "absent" },
                blobs.bytes_checked
            );
        }
        for v in &self.views {
            let generation = v
                .report
                .generation
                .map_or_else(|| "none".to_string(), |g| g.to_string());
            let cp = v
                .report
                .checkpoint
                .map_or_else(|| "none".to_string(), |l| l.0.to_string());
            let _ = writeln!(
                out,
                "view ({}): gen {generation}, checkpoint {cp}, {} bases, {} journals, {} records, {} bytes",
                v.label,
                v.report.bases_checked,
                v.report.journals_checked,
                v.report.records_checked,
                v.report.bytes_checked
            );
        }
        if !self.findings.is_empty() {
            let _ = writeln!(out, "findings:");
            for f in &self.findings {
                if f.offset > 0 {
                    let _ = writeln!(out, "  {} (offset {}): {}", f.path, f.offset, f.detail);
                } else {
                    let _ = writeln!(out, "  {}: {}", f.path, f.detail);
                }
            }
        }
        for (part, missing, segs) in &self.prepared_above_gap {
            let list = segs
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "note: partition {part} has blank prepared segment(s) [{list}] above missing \
                 segment {missing}; only if you know this node last ran an earlier build stopped \
                 while opening, run `zr-ctl drop-prepared-above-gap --partition {part} <dir>`"
            );
        }
        out
    }

    /// Formats the report as a single line of JSON.
    pub fn render_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"status\":");
        push_json_str(&mut out, if self.is_clean() { "ok" } else { "damaged" });
        out.push_str(",\"clean\":");
        out.push_str(if self.is_clean() { "true" } else { "false" });
        out.push_str(",\"partitions\":");
        match self.partitions {
            Some(c) => {
                let _ = write!(out, "{c}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"routing\":");
        match &self.routing {
            Some(r) => push_json_str(&mut out, r),
            None => out.push_str("null"),
        }
        out.push_str(",\"partition_reports\":[");
        for (i, p) in self.partition_reports.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{{\"partition\":{}", p.partition);
            if let Some(wal) = &p.wal {
                let _ = write!(
                    out,
                    ",\"log\":{{\"segments\":{},\"prepared\":{},\"batches\":{},\"records\":{},\"bytes\":{},\"first\":{},\"last\":{},\"closed\":{}}}",
                    wal.segments_checked,
                    wal.prepared_segments,
                    wal.batches_checked,
                    wal.records_checked,
                    wal.bytes_checked,
                    json_opt_lsn(wal.first_lsn),
                    json_opt_lsn(wal.last_lsn),
                    wal.closed
                );
            }
            if let Some(snap) = &p.snapshots {
                let _ = write!(
                    out,
                    ",\"snapshots\":{{\"checked\":{},\"latest\":{},\"bytes\":{}}}",
                    snap.snapshots_checked,
                    json_opt_lsn(snap.latest),
                    snap.bytes_checked
                );
            }
            if let Some(rep) = &p.replica {
                out.push_str(",\"replica\":{\"store\":");
                push_json_str(&mut out, store_label(rep.store));
                if let Some(sb) = &rep.superblock {
                    match sb.active {
                        Some((_, generation, st, _)) => {
                            let _ = write!(
                                out,
                                ",\"superblock\":{{\"generation\":{generation},\"cluster\":{},\"view\":{},\"voted_view\":{},\"commit\":{},\"base\":{},\"recovering\":{}}}",
                                st.cluster_id,
                                st.view,
                                st.voted_view,
                                st.commit_lsn.0,
                                st.base.0,
                                st.recovering
                            );
                        }
                        None => out.push_str(",\"superblock\":null"),
                    }
                }
                if let Some(rlog) = &rep.log {
                    let _ = write!(
                        out,
                        ",\"log\":{{\"files\":{},\"batches\":{},\"records\":{},\"bytes\":{},\"first\":{},\"last\":{}}}",
                        rlog.files_checked,
                        rlog.batches_checked,
                        rlog.records_checked,
                        rlog.bytes_checked,
                        json_opt_lsn(rlog.first_lsn),
                        json_opt_lsn(rlog.last_lsn)
                    );
                }
                if let Some(rsnap) = &rep.snapshots {
                    let _ = write!(
                        out,
                        ",\"snapshots\":{{\"checked\":{},\"latest\":{},\"bytes\":{}}}",
                        rsnap.snapshots_checked,
                        json_opt_lsn(rsnap.latest),
                        rsnap.bytes_checked
                    );
                }
                out.push('}');
            }
            out.push('}');
        }
        out.push_str("],\"blobs\":");
        match &self.blobs {
            Some((label, b)) => {
                out.push_str("{\"path\":");
                push_json_str(&mut out, label);
                let _ = write!(
                    out,
                    ",\"blobs\":{},\"staged\":{},\"pinned_marks\":{},\"swept\":{},\"bytes\":{}}}",
                    b.blobs_checked,
                    b.staged_checked,
                    b.pinned_marks_checked,
                    b.swept_checked,
                    b.bytes_checked
                );
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"views\":[");
        for (i, v) in self.views.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"path\":");
            push_json_str(&mut out, &v.label);
            let _ = write!(
                out,
                ",\"generation\":{},\"checkpoint\":{},\"bases\":{},\"journals\":{},\"records\":{},\"bytes\":{}}}",
                json_opt_u64(v.report.generation),
                json_opt_lsn(v.report.checkpoint),
                v.report.bases_checked,
                v.report.journals_checked,
                v.report.records_checked,
                v.report.bytes_checked
            );
        }
        out.push_str("],\"findings\":[");
        for (i, f) in self.findings.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str("{\"path\":");
            push_json_str(&mut out, &f.path);
            let _ = write!(out, ",\"offset\":{},\"detail\":", f.offset);
            push_json_str(&mut out, &f.detail);
            out.push('}');
        }
        out.push_str("]}\n");
        out
    }
}

/// Verifies a stopped node's data directory strictly read-only.
///
/// Opens every file with read-only permissions through [`ReadOnlyDir`] and
/// never writes, creates, locks, renames, removes, syncs, or repairs anything.
pub fn verify_dir(root: &Path, opts: &VerifyOptions) -> io::Result<VerifyReport> {
    ensure_real_dir(root)?;
    let ro_root = ReadOnlyDir::open(root)?;
    let mut report = VerifyReport::default();

    if ro_root.exists(PARTITIONS_TMP)? {
        report.findings.push(DirFinding::new(
            PARTITIONS_TMP,
            0,
            "leftover temporary partitions metadata file",
        ));
    }

    match read_partitions_file(&*ro_root) {
        Ok(Some((count, seed, rule))) => {
            if count == 0 {
                report.findings.push(DirFinding::new(
                    PARTITIONS_NAME,
                    0,
                    "partitions metadata records 0 partitions",
                ));
            } else {
                report.partitions = Some(count);
                report.routing = Some(routing_label(seed, rule));
            }
        }
        Ok(None) => {
            report.findings.push(DirFinding::new(
                PARTITIONS_NAME,
                0,
                "missing partitions metadata file",
            ));
        }
        Err(e) => {
            report.findings.push(DirFinding::new(
                PARTITIONS_NAME,
                0,
                format!("corrupt or unsupported partitions metadata: {e}"),
            ));
        }
    }

    if ro_root.exists(RUNS_TMP)? {
        report.findings.push(DirFinding::new(
            RUNS_TMP,
            0,
            "leftover temporary runs metadata file",
        ));
    }
    if let Some(why) = verify_runs_file(&*ro_root, report.partitions)? {
        report.findings.push(DirFinding::new(RUNS_FILE, 0, why));
    }

    let mut discovered_parts = BTreeSet::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if let Some(id) = parse_partition_dir_name(&name) {
            let ft = entry.file_type()?;
            if ft.is_dir() {
                discovered_parts.insert(id);
            } else {
                report.findings.push(DirFinding::new(
                    name,
                    0,
                    "partition entry is not a directory",
                ));
            }
        }
    }

    if let Some(count) = report.partitions {
        let present_in_range = discovered_parts.range(..count).count() as u64;
        let missing_total = u64::from(count).saturating_sub(present_in_range);
        if missing_total > 0 {
            let mut emitted = 0usize;
            let mut cursor = 0u64;
            for &id in discovered_parts.range(..count) {
                let id_u64 = u64::from(id);
                while cursor < id_u64 && emitted < MAX_REPORTED_MISSING_PARTITIONS {
                    report.findings.push(DirFinding::new(
                        format!("p{cursor:04}"),
                        0,
                        "partition directory is missing",
                    ));
                    cursor += 1;
                    emitted += 1;
                }
                if emitted >= MAX_REPORTED_MISSING_PARTITIONS {
                    break;
                }
                cursor = id_u64 + 1;
            }
            while cursor < u64::from(count) && emitted < MAX_REPORTED_MISSING_PARTITIONS {
                report.findings.push(DirFinding::new(
                    format!("p{cursor:04}"),
                    0,
                    "partition directory is missing",
                ));
                cursor += 1;
                emitted += 1;
            }
            let omitted = missing_total.saturating_sub(emitted as u64);
            if omitted > 0 {
                report.findings.push(DirFinding::new(
                    PARTITIONS_NAME,
                    0,
                    format!(
                        "{omitted} additional partition directories are missing \
                         (configured count is {count})"
                    ),
                ));
            }
        }
        for &id in discovered_parts.range(count..) {
            report.findings.push(DirFinding::new(
                format!("p{id:04}"),
                0,
                format!("unexpected partition directory (configured count is {count})"),
            ));
        }
    }

    let mut state_latest_by_part: BTreeMap<u32, Lsn> = BTreeMap::new();
    for id in discovered_parts {
        let pname = format!("p{id:04}");
        let Some(pdir) = ro_root.open_subdir(&pname)? else {
            report
                .findings
                .push(DirFinding::new(pname, 0, "partition directory is missing"));
            continue;
        };

        let wal_dir = pdir.open_subdir("log")?;
        let snap_dir = pdir.open_subdir("snap")?;
        let state_dir = pdir.open_subdir("state")?;
        let rep_dir = pdir.open_subdir("replica")?;

        if wal_dir.is_none() && rep_dir.is_none() {
            report.findings.push(DirFinding::new(
                &pname,
                0,
                "partition directory has neither log nor replica subdirectory",
            ));
        }

        let wal = if let Some(ldir) = wal_dir {
            let wr = verify_wal(&*ldir)?;
            for f in &wr.findings {
                report.findings.push(DirFinding::new(
                    format!("{pname}/log/{}", f.file),
                    f.offset,
                    f.detail.clone(),
                ));
            }
            if let Some(missing) = wr.missing_below_prepared
                && !wr.prepared_above_gap.is_empty()
            {
                report
                    .prepared_above_gap
                    .push((id, missing, wr.prepared_above_gap.clone()));
            }
            Some(wr)
        } else {
            None
        };

        let snapshots = if let Some(sdir) = snap_dir {
            let sr = verify_snapshots(&*sdir)?;
            for f in &sr.findings {
                report.findings.push(DirFinding::new(
                    format!("{pname}/snap/{}", f.file),
                    f.offset,
                    f.detail.clone(),
                ));
            }
            Some(sr)
        } else {
            None
        };

        let disk_state = if let Some(st_dir) = state_dir {
            let ds = verify_disk_state(&*st_dir, &format!("{pname}/state"))?;
            report.findings.extend(ds.findings.iter().cloned());
            if let Some(&latest) = ds.intact_positions.last() {
                state_latest_by_part.insert(id, Lsn(latest));
            }
            Some(ds)
        } else {
            None
        };

        // Ensure an intact snapshot or disk-state sealed checkpoint covers any released log prefix.
        if let Some(wr) = &wal
            && let Some(first) = wr.first_lsn
            && first.0 > 1
        {
            let snap_covered = snapshots
                .as_ref()
                .is_some_and(|sr| sr.positions.iter().any(|&p| p >= first.0 - 1));
            let state_covered = disk_state
                .as_ref()
                .is_some_and(|ds| ds.intact_positions.iter().any(|&p| p >= first.0 - 1));
            if !snap_covered && !state_covered {
                let target = if disk_state.is_some() && snapshots.is_none() {
                    format!("{pname}/state")
                } else {
                    format!("{pname}/snap")
                };
                report.findings.push(DirFinding::new(
                    target,
                    0,
                    format!(
                        "no intact snapshot covers released log prefix (log starts at position {})",
                        first.0
                    ),
                ));
            }
        }

        if let Some(wr) = &wal
            && let Some(ds) = &disk_state
            && let Some(state_cp) = ds.max_seal_position
            && state_cp > 0
        {
            let wal_last = wr.last_lsn.map_or(0, |l| l.0);
            if state_cp > wal_last {
                report.findings.push(DirFinding::new(
                    format!("{pname}/state"),
                    0,
                    format!(
                        "disk-state checkpoint {state_cp} is ahead of partition {pname} log end {wal_last}"
                    ),
                ));
            }
        }

        let replica = if let Some(rdir) = rep_dir {
            let superblock = if let Some(mdir) = rdir.open_subdir("meta")? {
                let sbr = verify_superblock(&*mdir)?;
                for f in &sbr.findings {
                    report.findings.push(DirFinding::new(
                        format!("{pname}/replica/meta/{}", f.file),
                        f.offset,
                        f.detail.clone(),
                    ));
                }
                Some(sbr)
            } else {
                report.findings.push(DirFinding::new(
                    format!("{pname}/replica/meta"),
                    0,
                    "replica meta (superblock) directory is missing",
                ));
                None
            };

            let active_state = superblock
                .as_ref()
                .and_then(|s| s.active.map(|(_, _, st, _)| st));
            let active_store = superblock
                .as_ref()
                .and_then(|s| s.active.map(|(_, _, _, kind)| kind));

            let (store_kind, rlog) = if let Some(bdir) = rdir.open_subdir("batches")? {
                let has_rseg = bdir.list()?.iter().any(|n| segment_of(n).is_some());
                let kind = active_store.unwrap_or(if has_rseg {
                    StoreKind::Segments
                } else {
                    StoreKind::BatchFiles
                });
                let lr = match kind {
                    StoreKind::BatchFiles => verify_batches(&*bdir, active_state.as_ref())?,
                    StoreKind::Segments => verify_segments(&*bdir, active_state.as_ref())?,
                };
                for f in &lr.findings {
                    report.findings.push(DirFinding::new(
                        format!("{pname}/replica/batches/{}", f.file),
                        f.offset,
                        f.detail.clone(),
                    ));
                }
                (kind, Some(lr))
            } else {
                report.findings.push(DirFinding::new(
                    format!("{pname}/replica/batches"),
                    0,
                    "replica batches directory is missing",
                ));
                (active_store.unwrap_or(StoreKind::BatchFiles), None)
            };

            let rsnap = if let Some(sdir) = rdir.open_subdir("snap")? {
                let sr = verify_snapshots(&*sdir)?;
                for f in &sr.findings {
                    report.findings.push(DirFinding::new(
                        format!("{pname}/replica/snap/{}", f.file),
                        f.offset,
                        f.detail.clone(),
                    ));
                }
                Some(sr)
            } else {
                None
            };

            if let Some(st) = active_state
                && st.base.0 > 0
                && rsnap
                    .as_ref()
                    .is_none_or(|sr| sr.latest.is_none_or(|l| l.0 < st.base.0))
            {
                report.findings.push(DirFinding::new(
                    format!("{pname}/replica/snap"),
                    0,
                    format!(
                        "no intact replica snapshot covers released base position {}",
                        st.base.0
                    ),
                ));
            }

            Some(ReplicaVerifyReport {
                superblock,
                store: store_kind,
                log: rlog,
                snapshots: rsnap,
            })
        } else {
            None
        };

        report.partition_reports.push(PartitionVerifyReport {
            partition: id,
            wal,
            snapshots,
            replica,
        });
    }

    // Blobs: explicit path or embedded `<root>/blobs`.
    let blob_target = match &opts.blobs {
        Some(path) => Some((path.display().to_string(), path.clone())),
        None => {
            let embedded = root.join("blobs");
            match fs::symlink_metadata(&embedded) {
                Ok(m) if m.file_type().is_dir() => Some(("blobs".to_string(), embedded)),
                Ok(_) => {
                    report.findings.push(DirFinding::new(
                        "blobs",
                        0,
                        "blobs entry is not a directory",
                    ));
                    None
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            }
        }
    };
    if let Some((label, path)) = blob_target {
        ensure_real_dir(&path)?;
        let bdir = ReadOnlyDir::open(&path)?;
        let br = verify_blobs(&*bdir, opts.keyed_blobs)?;
        for f in &br.findings {
            report.findings.push(DirFinding::new(
                format!("{label}/{}", f.file),
                f.offset,
                f.detail.clone(),
            ));
        }
        report.blobs = Some((label, br));
    }

    // Views: embedded `<root>/views` plus any explicit `--view` paths.
    let mut view_dirs: Vec<(String, PathBuf, Option<u32>)> = Vec::new();
    let embedded_views = root.join("views");
    match fs::symlink_metadata(&embedded_views) {
        Ok(m) if m.file_type().is_dir() => {
            let mut raw = Vec::new();
            collect_view_dirs(&embedded_views, "views", 0, &mut raw)?;
            for (label, path) in raw {
                let mapped =
                    resolve_view_partition(&embedded_views, &path, false, report.partitions);
                view_dirs.push((label, path, mapped));
            }
        }
        Ok(_) => {
            report.findings.push(DirFinding::new(
                "views",
                0,
                "views entry is not a directory",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    for vpath in &opts.views {
        let label = vpath.display().to_string();
        let mut raw = Vec::new();
        collect_view_dirs(vpath, &label, 0, &mut raw)?;
        if raw.is_empty() {
            // Verify explicitly named empty view dir as well.
            let _ = ReadOnlyDir::open(vpath)?;
            let mapped = resolve_view_partition(vpath, vpath, true, report.partitions);
            view_dirs.push((label, vpath.clone(), mapped));
        } else {
            for (vlabel, path) in raw {
                let mapped = resolve_view_partition(vpath, &path, true, report.partitions);
                view_dirs.push((vlabel, path, mapped));
            }
        }
    }
    view_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    for (label, path, mapped_part) in view_dirs {
        let vdir = ReadOnlyDir::open(&path)?;
        let (vr, mapped_part) = if is_disk_view_dir(&path)? {
            let vr = verify_disk_view_dir(&*vdir)?;
            let mapped = mapped_part.or_else(|| read_disk_view_partition(&*vdir));
            (vr, mapped)
        } else {
            (verify_view(&*vdir)?, mapped_part)
        };
        for f in &vr.findings {
            report.findings.push(DirFinding::new(
                format!("{label}/{}", f.file),
                f.offset,
                f.detail.clone(),
            ));
        }
        if let Some(cp) = vr.checkpoint
            && cp > Lsn::ZERO
            && let Some(pid) = mapped_part
            && let Some(p_rep) = report.partition_reports.iter().find(|p| p.partition == pid)
            && p_rep.replica.is_none()
            && let Some(wal) = &p_rep.wal
        {
            let state_latest = state_latest_by_part.get(&pid).copied().unwrap_or(Lsn::ZERO);
            let snap_latest = p_rep
                .snapshots
                .as_ref()
                .and_then(|s| s.latest)
                .unwrap_or(Lsn::ZERO)
                .max(state_latest);
            let effective_last = wal.last_lsn.map_or(snap_latest, |l| l.max(snap_latest));
            if cp > effective_last {
                report.findings.push(DirFinding::new(
                    &label,
                    0,
                    format!(
                        "view checkpoint {} is ahead of partition p{pid:04} log end {}",
                        cp.0, effective_last.0
                    ),
                ));
            }
            let effective_first = wal.first_lsn.unwrap_or_else(|| {
                if snap_latest > Lsn::ZERO {
                    snap_latest.next()
                } else {
                    Lsn(1)
                }
            });
            if cp.next() < effective_first {
                report.findings.push(DirFinding::new(
                    &label,
                    0,
                    format!(
                        "view checkpoint {} is behind partition p{pid:04} log start {}",
                        cp.0, effective_first.0
                    ),
                ));
            }
        }
        report.views.push(NamedViewReport { label, report: vr });
    }

    Ok(report)
}

/// Options for [`backup_dir`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackupOptions {
    /// Explicit blob store directory to include instead of `<src>/blobs`.
    pub blobs: Option<PathBuf>,
    /// Additional view directories to include alongside `<src>/views`.
    pub views: Vec<PathBuf>,
    /// Permit backing up a directory locked by a running node (the caller
    /// should hold [`ReleaseHold`](crate::ReleaseHold) while running).
    pub allow_live: bool,
    /// Set to `true` when backing up a stopped tenant-keyed blob store without
    /// the tenant secret.
    pub keyed_blobs: bool,
}

/// Whether a partition entry in a [`BackupManifest`] is standalone or replicated.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PartitionKind {
    /// Single-node WAL + snapshots (`p<NNNN>/{log,snap}`).
    Single,
    /// Replicated group partition (`p<NNNN>/replica/{meta,batches,snap}`).
    Replica,
}

/// Recorded backup position and layout for one partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartitionBackup {
    /// Zero-based partition id.
    pub partition: u32,
    /// Standalone or replicated partition.
    pub kind: PartitionKind,
    /// Position of the snapshot included in the backup (`0` if none).
    pub snapshot: Lsn,
    /// First log record position included in the backup (`0` if none).
    pub log_first: Lsn,
    /// Last log record position included in the backup (`0` if none).
    pub log_last: Lsn,
    /// Replica base position (meaningful when `kind == PartitionKind::Replica`).
    pub base: Lsn,
    /// Replica base chain hash (meaningful when `kind == PartitionKind::Replica`).
    pub base_chain_hash: u64,
    /// Replica log store kind.
    pub store: StoreKind,
    /// Replica cluster identifier (`0` for single-node partitions).
    pub cluster_id: u64,
}

/// One file recorded in a [`BackupManifest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestFile {
    /// Relative POSIX path inside the backup directory.
    pub path: String,
    /// Exact byte length of the file.
    pub len: u64,
    /// Lowercase 64-character SHA-256 hex digest of the file.
    pub sha256: String,
}

/// Self-checksummed manifest written to `<backup>/manifest` by [`backup_dir`]
/// and verified by [`restore_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupManifest {
    /// Partition count from `partitions`.
    pub partitions: u32,
    /// Routing descriptor (`none` or `siphash-1-3 <fingerprint>`).
    pub routing: String,
    /// Whether the backup was taken in `live` mode or `stopped` mode.
    pub live: bool,
    /// Per-partition snapshot and log positions.
    pub partition_entries: Vec<PartitionBackup>,
    /// All copied files with byte lengths and SHA-256 digests, sorted by path.
    pub files: Vec<ManifestFile>,
}

impl BackupManifest {
    /// Encodes the manifest with its trailing `sha256` integrity line.
    pub fn encode(&self) -> String {
        let mut body = String::new();
        let _ = writeln!(body, "{MANIFEST_HEADER}");
        let _ = writeln!(body, "partitions {}", self.partitions);
        let _ = writeln!(body, "routing {}", self.routing);
        let _ = writeln!(body, "mode {}", if self.live { "live" } else { "stopped" });
        for p in &self.partition_entries {
            match p.kind {
                PartitionKind::Single => {
                    let _ = writeln!(
                        body,
                        "partition {} kind single snapshot {} log_first {} log_last {}",
                        p.partition, p.snapshot.0, p.log_first.0, p.log_last.0
                    );
                }
                PartitionKind::Replica => {
                    let _ = writeln!(
                        body,
                        "partition {} kind replica snapshot {} log_first {} log_last {} base {} \
                         base_hash {:016x} store {} cluster {}",
                        p.partition,
                        p.snapshot.0,
                        p.log_first.0,
                        p.log_last.0,
                        p.base.0,
                        p.base_chain_hash,
                        store_label(p.store),
                        p.cluster_id
                    );
                }
            }
        }
        let mut sorted = self.files.clone();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        for f in &sorted {
            let _ = writeln!(body, "file {} {} {}", f.len, f.sha256, f.path);
        }
        let mut hasher = StreamSha256::new();
        hasher.update(body.as_bytes());
        let digest = hasher.finish_hex();
        let _ = writeln!(body, "sha256 {digest}");
        body
    }

    /// Decodes and verifies a manifest's format and trailing SHA-256 digest.
    pub fn decode(text: &str) -> io::Result<Self> {
        let bad =
            |msg: &str| io::Error::new(io::ErrorKind::InvalidData, format!("manifest: {msg}"));
        if text.contains('\r') {
            return Err(bad("must use LF line endings only"));
        }
        let Some(without_nl) = text.strip_suffix('\n') else {
            return Err(bad("missing trailing newline"));
        };
        let Some(last_nl) = without_nl.rfind('\n') else {
            return Err(bad("truncated manifest"));
        };
        let body = &text[..=last_nl];
        let trailer = &without_nl[last_nl + 1..];
        let Some(expected_hash) = trailer.strip_prefix("sha256 ") else {
            return Err(bad("missing trailing sha256 line"));
        };
        if !is_hex64(expected_hash) {
            return Err(bad("malformed trailing sha256 digest"));
        }
        let mut hasher = StreamSha256::new();
        hasher.update(body.as_bytes());
        let actual_hash = hasher.finish_hex();
        if actual_hash != expected_hash {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "manifest checksum mismatch (expected {expected_hash}, found {actual_hash})"
                ),
            ));
        }

        let mut lines = body.strip_suffix('\n').unwrap_or(body).split('\n');
        if lines.next() != Some(MANIFEST_HEADER) {
            return Err(bad("unsupported or missing header (expected `ZRBK 1`)"));
        }
        let mut partitions = None;
        let mut routing = None;
        let mut live = None;
        let mut partition_entries = Vec::new();
        let mut seen_partitions = BTreeSet::new();
        let mut files = Vec::new();
        let mut seen_paths = BTreeSet::new();

        for line in lines {
            if let Some(rest) = line.strip_prefix("partitions ") {
                if partitions.is_some() {
                    return Err(bad("duplicate partitions line"));
                }
                let n: u32 = rest.parse().map_err(|_| bad("invalid partition count"))?;
                if n == 0 {
                    return Err(bad("partition count must be at least 1"));
                }
                partitions = Some(n);
            } else if let Some(rest) = line.strip_prefix("routing ") {
                if routing.is_some() {
                    return Err(bad("duplicate routing line"));
                }
                if rest.is_empty() {
                    return Err(bad("empty routing line"));
                }
                routing = Some(rest.to_string());
            } else if let Some(rest) = line.strip_prefix("mode ") {
                if live.is_some() {
                    return Err(bad("duplicate mode line"));
                }
                live = Some(match rest {
                    "live" => true,
                    "stopped" => false,
                    _ => return Err(bad("unknown backup mode")),
                });
            } else if let Some(rest) = line.strip_prefix("partition ") {
                let entry = parse_partition_line(rest)?;
                let key = (
                    entry.partition,
                    matches!(entry.kind, PartitionKind::Replica),
                );
                if !seen_partitions.insert(key) {
                    return Err(bad("duplicate partition entry"));
                }
                partition_entries.push(entry);
            } else if let Some(rest) = line.strip_prefix("file ") {
                let mut parts = rest.splitn(3, ' ');
                let (Some(len_s), Some(sha), Some(path)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    return Err(bad("malformed file entry"));
                };
                let len: u64 = len_s.parse().map_err(|_| bad("invalid file length"))?;
                if !is_hex64(sha) {
                    return Err(bad("invalid file sha256 digest"));
                }
                validate_rel_path(path)?;
                if !seen_paths.insert(path.to_string()) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("manifest: duplicate file entry {path}"),
                    ));
                }
                files.push(ManifestFile {
                    path: path.to_string(),
                    len,
                    sha256: sha.to_string(),
                });
            } else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("manifest: unrecognized line {line:?}"),
                ));
            }
        }

        Ok(BackupManifest {
            partitions: partitions.ok_or_else(|| bad("missing partitions line"))?,
            routing: routing.ok_or_else(|| bad("missing routing line"))?,
            live: live.ok_or_else(|| bad("missing mode line"))?,
            partition_entries,
            files,
        })
    }

    /// Total bytes across all copied data files in the manifest (saturating at
    /// `u64::MAX`).
    pub fn total_bytes(&self) -> u64 {
        self.files
            .iter()
            .fold(0u64, |acc, f| acc.saturating_add(f.len))
    }

    /// Formats a human-readable summary of the backup.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let mode = if self.live { "live" } else { "stopped" };
        let _ = writeln!(
            out,
            "ok: backup completed ({mode}, {} partitions, routing {}, {} files, {} bytes)",
            self.partitions,
            self.routing,
            self.files.len(),
            self.total_bytes()
        );
        for p in &self.partition_entries {
            let kind = match p.kind {
                PartitionKind::Single => "single",
                PartitionKind::Replica => "replica",
            };
            let _ = writeln!(
                out,
                "  p{:04} ({kind}): snapshot {}, log {}..={}",
                p.partition, p.snapshot.0, p.log_first.0, p.log_last.0
            );
        }
        out
    }

    /// Formats a single-line JSON summary of the backup.
    pub fn render_json(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"status\":\"ok\",\"mode\":{},\"partitions\":{},\"routing\":",
            if self.live { "\"live\"" } else { "\"stopped\"" },
            self.partitions
        );
        push_json_str(&mut out, &self.routing);
        let _ = write!(
            out,
            ",\"files\":{},\"bytes\":{},\"partition_entries\":[",
            self.files.len(),
            self.total_bytes()
        );
        for (i, p) in self.partition_entries.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let kind = match p.kind {
                PartitionKind::Single => "single",
                PartitionKind::Replica => "replica",
            };
            let _ = write!(
                out,
                "{{\"partition\":{},\"kind\":\"{kind}\",\"snapshot\":{},\"log_first\":{},\"log_last\":{},\"base\":{}}}",
                p.partition, p.snapshot.0, p.log_first.0, p.log_last.0, p.base.0
            );
        }
        out.push_str("]}\n");
        out
    }
}

/// Summary returned by [`restore_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RestoreReport {
    /// Number of partitions described by the restored manifest.
    pub partitions: u32,
    /// Number of data files copied, verified, and synced.
    pub files_restored: usize,
    /// Total bytes copied and verified.
    pub bytes_restored: u64,
    /// Partition ids whose replica superblocks were resealed with `recovering = true`.
    pub replicas_marked_recovering: Vec<u32>,
    /// Verified manifest read from the backup.
    pub manifest: BackupManifest,
}

impl RestoreReport {
    /// Formats a human-readable summary of the restore.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "ok: restore completed ({} partitions, {} files, {} bytes)",
            self.partitions, self.files_restored, self.bytes_restored
        );
        if !self.replicas_marked_recovering.is_empty() {
            let ids = self
                .replicas_marked_recovering
                .iter()
                .map(|p| format!("p{p:04}"))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(
                out,
                "  replicas marked recovering (safe group rejoin): {ids}"
            );
        }
        out
    }

    /// Formats a single-line JSON summary of the restore.
    pub fn render_json(&self) -> String {
        let mut out = String::new();
        let _ = write!(
            out,
            "{{\"status\":\"ok\",\"partitions\":{},\"files\":{},\"bytes\":{},\"replicas_marked_recovering\":[",
            self.partitions, self.files_restored, self.bytes_restored
        );
        for (i, p) in self.replicas_marked_recovering.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{p}");
        }
        out.push_str("]}\n");
        out
    }
}

/// Options for [`drop_prepared_above_gap`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DropPreparedOptions {
    /// Partition index when targeting a node data directory containing `partitions`.
    pub partition: Option<u32>,
}

/// Summary returned by [`drop_prepared_above_gap`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DropPreparedReport {
    /// Partition index, when run against a node data directory.
    pub partition: Option<u32>,
    /// Log directory path cleaned.
    pub log_dir: PathBuf,
    /// Removed blank prepared segment sequence numbers (in removal order, highest first).
    pub removed_segments: Vec<u64>,
}

impl DropPreparedReport {
    /// Formats a human-readable summary.
    pub fn render_text(&self) -> String {
        let segs = self
            .removed_segments
            .iter()
            .map(|s| format!("{s:010}.seg"))
            .collect::<Vec<_>>()
            .join(", ");
        match self.partition {
            Some(p) => {
                format!("ok: partition p{p:04}: removed blank prepared segment(s): {segs}\n")
            }
            None => format!("ok: removed blank prepared segment(s): {segs}\n"),
        }
    }

    /// Formats a single-line JSON summary.
    pub fn render_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\"status\":\"ok\",\"partition\":");
        match self.partition {
            Some(p) => {
                let _ = write!(out, "{p}");
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"removed_segments\":[");
        for (i, s) in self.removed_segments.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let _ = write!(out, "{s}");
        }
        out.push_str("]}\n");
        out
    }
}

/// Removes blank prepared segment(s) left above a missing segment by an earlier
/// build that stopped while opening.
///
/// Refuses without changing any file if the directory is locked by a running
/// node, does not have the exact prepared-above-gap shape, has any other damage,
/// or contains any non-zero byte in a segment above the gap.
pub fn drop_prepared_above_gap(
    path: &Path,
    opts: &DropPreparedOptions,
) -> io::Result<DropPreparedReport> {
    ensure_real_dir(path)?;
    let ro = ReadOnlyDir::open(path)?;
    let mut held_locks: Vec<DirLock> = Vec::new();
    let (partition, log_dir) = if ro.exists(PARTITIONS_NAME)? {
        held_locks.push(acquire_exclusive_node_lock(path)?);
        let part = opts.partition.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "pass --partition N when running drop-prepared-above-gap on a data directory",
            )
        })?;
        let part_dir = path.join(format!("p{part:04}"));
        let pmeta = fs::symlink_metadata(&part_dir)?;
        if !pmeta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("partition p{part:04} directory does not exist"),
            ));
        }
        let candidate = part_dir.join("log");
        let meta = fs::symlink_metadata(&candidate)?;
        if !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("partition p{part:04} log directory does not exist"),
            ));
        }
        (Some(part), candidate)
    } else {
        if opts.partition.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--partition applies only to a node data directory containing a `partitions` file",
            ));
        }
        // Hold any local or enclosing node `lock` across cleanup so a direct
        // `<data>/p0000/log` invocation cannot mutate a live node's WAL.
        let mut lock_dirs: Vec<PathBuf> = Vec::new();
        let canon = fs::canonicalize(path)?;
        if path_entry_exists(&canon.join(LOCK_NAME))? {
            lock_dirs.push(canon.clone());
        }
        if let Some(parent) = canon.parent() {
            if path_entry_exists(&parent.join(LOCK_NAME))? {
                lock_dirs.push(parent.to_path_buf());
            }
            if let Some(grand) = parent.parent() {
                let is_partition_log = canon.file_name().and_then(|n| n.to_str()) == Some("log")
                    && parent
                        .file_name()
                        .and_then(|n| n.to_str())
                        .and_then(parse_partition_dir_name)
                        .is_some();
                if path_entry_exists(&grand.join(LOCK_NAME))?
                    || (is_partition_log && path_entry_exists(&grand.join(PARTITIONS_NAME))?)
                {
                    lock_dirs.push(grand.to_path_buf());
                }
            }
        }
        for ldir in lock_dirs {
            held_locks.push(acquire_exclusive_node_lock(&ldir)?);
        }
        (None, path.to_path_buf())
    };

    let dir = StdDir::open(&log_dir, StdOptions::default())?;
    let removed_segments = zr_wal::drop_prepared_above_gap(&*dir)?;
    drop(held_locks);
    Ok(DropPreparedReport {
        partition,
        log_dir,
        removed_segments,
    })
}

/// Copies a consistent backup of `src` into fresh (or empty) directory `dst`
/// and writes a self-checksummed `manifest`.
///
/// Refuses to run against a locked source directory unless `opts.allow_live` is
/// `true` (for live backups, hold [`ReleaseHold`](crate::ReleaseHold) via
/// [`Runtime::backup`](crate::Runtime::backup) or
/// [`Handle::backup`](crate::Handle::backup)). Holds a shared lock on an
/// existing `<src>/lock` file throughout offline backups. Refuses to write into
/// a non-empty `dst` or a `dst` overlapping `src`, `opts.blobs`, or `opts.views`.
pub fn backup_dir(src: &Path, dst: &Path, opts: &BackupOptions) -> io::Result<BackupManifest> {
    ensure_real_dir(src)?;
    let ro_src = ReadOnlyDir::open(src)?;
    let _shared_lock = if !opts.allow_live {
        StdDir::try_lock_shared_existing(src, LOCK_NAME).map_err(|e| {
            if e.kind() == io::ErrorKind::WouldBlock {
                io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "source directory is locked by a running node; stop the node or acquire a \
                     release hold and pass --live",
                )
            } else {
                e
            }
        })?
    } else {
        None
    };

    ensure_distinct_paths(src, dst)?;
    if let Some(blobs) = &opts.blobs {
        ensure_real_dir(blobs)?;
        ensure_distinct_paths(blobs, dst)?;
    }
    for view in &opts.views {
        ensure_real_dir(view)?;
        ensure_distinct_paths(view, dst)?;
    }

    let mut staging = TargetDir::prepare(dst)?;
    let result = backup_into(src, &ro_src, &mut staging, opts);
    match result {
        Ok(manifest) => {
            staging.sync_root_and_ancestors()?;
            Ok(manifest)
        }
        Err(e) => {
            staging.rollback();
            Err(e)
        }
    }
}

fn backup_into(
    src: &Path,
    ro_src: &ReadOnlyDir,
    dst: &mut TargetDir,
    opts: &BackupOptions,
) -> io::Result<BackupManifest> {
    let Some((count, seed, rule)) = read_partitions_file(ro_src).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid partitions metadata: {e}"),
        )
    })?
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source directory is missing `partitions` metadata",
        ));
    };
    if count == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "source directory records 0 partitions",
        ));
    }

    // Pre-check partition directory presence in O(|dir|) so a corrupt/huge
    // partition count never spins looping through missing ids.
    let mut discovered = BTreeSet::new();
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        if let Ok(name) = entry.file_name().into_string()
            && let Some(id) = parse_partition_dir_name(&name)
            && entry.file_type()?.is_dir()
        {
            discovered.insert(id);
        }
    }
    if (discovered.range(..count).count() as u64) < u64::from(count) {
        let mut missing = 0u32;
        for &id in discovered.range(..count) {
            if id != missing {
                break;
            }
            missing = id.saturating_add(1);
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("partition directory p{missing:04} is missing"),
        ));
    }

    let routing = routing_label(seed, rule);
    let mut buf = vec![0u8; COPY_BUF];
    let mut files = Vec::new();
    let mut partition_entries = Vec::new();

    files.push(copy_file_hashed(
        src,
        PARTITIONS_NAME,
        dst,
        PARTITIONS_NAME,
        &mut buf,
    )?);
    if ro_src.exists(RUNS_FILE)? {
        files.push(copy_file_hashed(src, RUNS_FILE, dst, RUNS_FILE, &mut buf)?);
    }

    // Views: copy embedded `<src>/views` and any explicit `--view` directories
    // BEFORE partition logs so under live writes every copied partition log
    // covers at least the checkpoint of every copied view.
    let mut views_by_partition: BTreeMap<u32, Vec<(String, Lsn)>> = BTreeMap::new();
    let embedded_views = src.join("views");
    match fs::symlink_metadata(&embedded_views) {
        Ok(m) if m.file_type().is_dir() => {
            let mut vdirs = Vec::new();
            collect_view_dirs(&embedded_views, "views", 0, &mut vdirs)?;
            for (rel, vpath) in vdirs {
                let cp = backup_view_dir(&vpath, &rel, dst, opts.allow_live, &mut buf, &mut files)?;
                if cp > Lsn::ZERO
                    && let Some(pid) =
                        resolve_view_partition(&embedded_views, &vpath, false, Some(count))
                    && pid < count
                {
                    views_by_partition.entry(pid).or_default().push((rel, cp));
                }
            }
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "source views entry is not a directory",
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    for (idx, vpath) in opts.views.iter().enumerate() {
        let prefix = format!("views/ext-{idx:02}");
        let mut vdirs = Vec::new();
        collect_view_dirs(vpath, &prefix, 0, &mut vdirs)?;
        for (rel, dir_path) in vdirs {
            let cp = backup_view_dir(&dir_path, &rel, dst, opts.allow_live, &mut buf, &mut files)?;
            if cp > Lsn::ZERO
                && let Some(pid) = resolve_view_partition(vpath, &dir_path, true, Some(count))
                && pid < count
            {
                views_by_partition.entry(pid).or_default().push((rel, cp));
            }
        }
    }

    for id in 0..count {
        let pname = format!("p{id:04}");
        let pdir = ro_src.open_subdir(&pname)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("partition directory {pname} is missing"),
            )
        })?;
        let has_log = pdir.open_subdir("log")?.is_some();
        let has_rep = pdir.open_subdir("replica")?.is_some();
        if !has_log && !has_rep {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("partition {pname} has neither log nor replica directory"),
            ));
        }

        if has_log {
            let part_views = views_by_partition.get(&id).map_or(&[][..], Vec::as_slice);
            let required_last = part_views
                .iter()
                .map(|&(_, cp)| cp)
                .max()
                .unwrap_or(Lsn::ZERO);
            let entry = backup_single_partition(
                src,
                id,
                &pname,
                &*pdir,
                dst,
                opts.allow_live,
                part_views,
                required_last,
                &mut buf,
                &mut files,
            )?;
            partition_entries.push(entry);
        }

        if has_rep {
            let entry = backup_replica_partition(
                src,
                id,
                &pname,
                &*pdir,
                dst,
                opts.allow_live,
                &mut buf,
                &mut files,
            )?;
            partition_entries.push(entry);
        }
    }

    // Blobs: explicit `--blobs` or embedded `<src>/blobs`.
    let blob_src = match &opts.blobs {
        Some(p) => Some(p.clone()),
        None => {
            let p = src.join("blobs");
            match fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_dir() => Some(p),
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "source blobs entry is not a directory",
                    ));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            }
        }
    };
    if let Some(bsrc) = blob_src {
        backup_blobs(
            &bsrc,
            dst,
            opts.allow_live,
            opts.keyed_blobs,
            &mut buf,
            &mut files,
        )?;
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = BackupManifest {
        partitions: count,
        routing,
        live: opts.allow_live,
        partition_entries,
        files,
    };
    // Sync every subdirectory holding copied files BEFORE atomically
    // publishing `manifest`, so a crash after rename cannot leave `manifest`
    // referencing an unsynced subdirectory entry.
    dst.sync_subdirs()?;

    let encoded = manifest.encode();
    let tmp_path = dst.root.join(MANIFEST_TMP);
    dst.note_file(tmp_path.clone());
    let mut mf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    mf.write_all(encoded.as_bytes())?;
    mf.sync_all()?;
    drop(mf);
    let final_path = dst.root.join(MANIFEST_NAME);
    dst.note_file(final_path.clone());
    fs::rename(&tmp_path, final_path)?;
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
fn backup_single_partition(
    src: &Path,
    partition: u32,
    pname: &str,
    pdir: &dyn Dir,
    dst: &mut TargetDir,
    live: bool,
    part_views: &[(String, Lsn)],
    required_last: Lsn,
    buf: &mut [u8],
    files: &mut Vec<ManifestFile>,
) -> io::Result<PartitionBackup> {
    // Copy newest intact, non-unsynced snapshot FIRST (under release hold in live mode,
    // log segments at and after this snapshot cannot be removed while we copy the log).
    let mut snap_lsn = Lsn::ZERO;
    if let Some(sdir) = pdir.open_subdir("snap")? {
        if !live {
            let sr = verify_snapshots(&*sdir)?;
            if !sr.is_clean() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{pname}/snap is damaged: {}", sr.findings[0].detail),
                ));
            }
        }
        let attempts = if live { 3 } else { 1 };
        let mut picked = None;
        for _ in 0..attempts {
            let Some((lsn, name)) = latest_intact_snapshot(&*sdir)? else {
                break;
            };
            let rel = format!("{pname}/snap/{name}");
            match open_file_under_no_symlinks(src, &rel) {
                Ok((file, _)) => {
                    picked = Some((lsn, rel, file));
                    break;
                }
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
        if let Some((lsn, rel, file)) = picked {
            let entry = copy_open_file_hashed(file, dst, &rel, buf)?;
            let dst_snap_ro = ReadOnlyDir::open(dst.root.join(pname).join("snap"))?;
            let sr = verify_snapshots(&*dst_snap_ro)?;
            if !sr.is_clean() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("copied snapshot {rel} failed verification"),
                ));
            }
            files.push(entry);
            let pending_rel = format!("{pname}/snap/{}", zr_engine::PENDING_ERASURES_FILE);
            if let Ok((pfile, _)) = open_file_under_no_symlinks(src, &pending_rel) {
                let pentry = copy_open_file_hashed(pfile, dst, &pending_rel, buf)?;
                let dst_snap_path = dst.root.join(pname).join("snap");
                let dst_pending = dst_snap_path.join(zr_engine::PENDING_ERASURES_FILE);
                let dst_snap_dir: Arc<dyn Dir> =
                    StdDir::open(&dst_snap_path, StdOptions::default())?;
                match zr_engine::validate_pending_erasures_file(
                    &*dst_snap_dir,
                    zr_engine::PENDING_ERASURES_FILE,
                    lsn,
                ) {
                    Ok(_) => files.push(pentry),
                    Err(_) if live => {
                        let _ = std::fs::remove_file(&dst_pending);
                    }
                    Err(e) => {
                        let p_ro = zr_engine::PendingErasures::open_companion(
                            Arc::clone(&dst_snap_dir),
                            lsn,
                            zr_engine::DEFAULT_SPILL_THRESHOLD_BYTES,
                        );
                        if p_ro.is_ok() {
                            files.push(pentry);
                        } else {
                            let _ = std::fs::remove_file(&dst_pending);
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("copied {pending_rel} failed verification: {e}"),
                            ));
                        }
                    }
                }
            }
            snap_lsn = lsn;
        }
    }

    let mut state_cp_lsn = Lsn::ZERO;
    if let Some(st_dir) = pdir.open_subdir("state")? {
        state_cp_lsn = backup_disk_state_dir(src, pname, &*st_dir, dst, live, buf, files)?;
    }
    let checkpoint_lsn = snap_lsn.max(state_cp_lsn);

    let ldir = pdir.open_subdir("log")?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{pname}/log directory is missing"),
        )
    })?;
    if !live {
        let wr = verify_wal(&*ldir)?;
        if !wr.is_clean() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{pname}/log/{} is damaged: {}",
                    wr.findings[0].file, wr.findings[0].detail
                ),
            ));
        }
    }

    let headed = list_headed_segments(&*ldir, live)?;
    // Keep every WAL segment retained on the node so older snapshots and any
    // lagging views, sinks, or blob-pin followers remain covered after restore.
    let keep = &headed[..];

    let mut log_first: Option<Lsn> = None;
    let mut log_last: Option<Lsn> = None;

    if !keep.is_empty() {
        let log_dst_path = dst.ensure_subdir(&format!("{pname}/log"))?;
        let dst_std_log = StdDir::open(&log_dst_path, StdOptions::default())?;

        let mut prev: Option<(Lsn, u8, u64)> = None;
        let mut secret: Option<LogSecret> = None;
        let min_needed_last = checkpoint_lsn.max(required_last);

        for (idx, (summary, name)) in keep.iter().enumerate() {
            let is_last = idx + 1 == keep.len();
            let rel = format!("{pname}/log/{name}");
            let mut entry = copy_file_hashed(src, &rel, dst, &rel, buf)?;

            let mut dst_file = dst_std_log.open(name)?;
            let scanned = match scan_copied_segment(&mut *dst_file, summary.seq, prev, secret, live)
            {
                Ok(s) => s,
                Err(e) if live && !is_last => {
                    // Segment may have finished rolling right while we copied; re-copy once sealed.
                    drop(dst_file);
                    entry = overwrite_file_hashed(src, &rel, &dst.root.join(&rel), &rel, buf)?;
                    dst_file = dst_std_log.open(name)?;
                    scan_copied_segment(&mut *dst_file, summary.seq, prev, secret, false)
                        .map_err(|_| e)?
                }
                Err(e) => return Err(e),
            };

            // If a non-last segment was copied before its final live batches rolled into
            // keep[idx + 1], re-copy it (retrying if still below min_needed_last), or stop
            // cleanly at this prefix once min_needed_last is already covered.
            let mut final_scanned = scanned;
            if live && !is_last {
                let next_first = keep[idx + 1].0.first;
                let got_next = match final_scanned.last_lsn {
                    Some(l) => Lsn(l.0.checked_add(1).ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{rel}: batch position overflows"),
                        )
                    })?),
                    None => final_scanned.header_first,
                };
                if got_next < next_first {
                    drop(dst_file);
                    let mut got_after = got_next;
                    for attempt in 0..3 {
                        entry = overwrite_file_hashed(src, &rel, &dst.root.join(&rel), &rel, buf)?;
                        let mut retry_file = dst_std_log.open(name)?;
                        final_scanned =
                            scan_copied_segment(&mut *retry_file, summary.seq, prev, secret, true)?;
                        if final_scanned.trimmed {
                            retry_file.sync()?;
                            drop(retry_file);
                            entry = hash_file(&dst.root, &rel, buf)?;
                        } else {
                            retry_file.sync()?;
                            drop(retry_file);
                        }
                        got_after = match final_scanned.last_lsn {
                            Some(l) => Lsn(l.0.checked_add(1).ok_or_else(|| {
                                io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("{rel}: batch position overflows"),
                                )
                            })?),
                            None => final_scanned.header_first,
                        };
                        if got_after >= next_first
                            || final_scanned.last_lsn.unwrap_or(checkpoint_lsn) >= min_needed_last
                        {
                            break;
                        }
                        if attempt < 2 {
                            std::thread::yield_now();
                        }
                    }
                    if let Some(l) = final_scanned.last_lsn {
                        if log_first.is_none() {
                            log_first = Some(final_scanned.header_first);
                        }
                        log_last = Some(l);
                    }
                    files.push(entry);
                    if got_after < next_first {
                        // Stop at this consistent segment prefix (checked against snap_lsn and
                        // part_views below).
                        break;
                    }
                    prev = Some((
                        got_after,
                        final_scanned.format,
                        final_scanned.end_chain_hash,
                    ));
                    if secret.is_none() {
                        secret = final_scanned.secret;
                    }
                    continue;
                }
            }

            if final_scanned.trimmed {
                dst_file.sync()?;
                drop(dst_file);
                entry = hash_file(&dst.root, &rel, buf)?;
            } else {
                drop(dst_file);
            }

            if let Some(l) = final_scanned.last_lsn {
                if log_first.is_none() {
                    log_first = Some(final_scanned.header_first);
                }
                log_last = Some(l);
            }
            let next_lsn = match final_scanned.last_lsn {
                Some(l) => Lsn(l.0.checked_add(1).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{rel}: batch position overflows"),
                    )
                })?),
                None => final_scanned.header_first,
            };
            prev = Some((next_lsn, final_scanned.format, final_scanned.end_chain_hash));
            if secret.is_none() {
                secret = final_scanned.secret;
            }
            files.push(entry);
        }
    }

    if checkpoint_lsn.0 > 0 {
        if let Some(first) = log_first
            && checkpoint_lsn
                .0
                .checked_add(1)
                .is_some_and(|next| first.0 > next)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{pname}: log starts at {}, past snapshot {} (was release hold active?)",
                    first.0, checkpoint_lsn.0
                ),
            ));
        }
        let effective_last = log_last.unwrap_or(checkpoint_lsn);
        if effective_last.0 < checkpoint_lsn.0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{pname}: copied log ends at {}, before snapshot {}",
                    effective_last.0, checkpoint_lsn.0
                ),
            ));
        }
    }

    if !part_views.is_empty() {
        let effective_last = log_last.unwrap_or(checkpoint_lsn);
        let effective_first = log_first
            .or_else(|| keep.first().map(|(s, _)| s.first))
            .unwrap_or_else(|| checkpoint_lsn.next());
        for (vlabel, view_cp) in part_views {
            if view_cp.0 == 0 {
                continue;
            }
            if view_cp.next() < effective_first {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{pname}: log starts at {}, past view {vlabel:?} checkpoint {}",
                        effective_first.0, view_cp.0
                    ),
                ));
            }
            if effective_last < *view_cp {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{pname}: copied log ends at {}, before view {vlabel:?} checkpoint {}",
                        effective_last.0, view_cp.0
                    ),
                ));
            }
        }
    }

    Ok(PartitionBackup {
        partition,
        kind: PartitionKind::Single,
        snapshot: checkpoint_lsn,
        log_first: log_first.unwrap_or(Lsn::ZERO),
        log_last: log_last.unwrap_or(checkpoint_lsn),
        base: Lsn::ZERO,
        base_chain_hash: 0,
        store: StoreKind::BatchFiles,
        cluster_id: 0,
    })
}

struct DiskStateVerifySummary {
    intact_positions: Vec<u64>,
    max_seal_position: Option<u64>,
    findings: Vec<DirFinding>,
}

fn verify_disk_state(st_dir: &dyn Dir, prefix: &str) -> io::Result<DiskStateVerifySummary> {
    use zr_state::checkpoint::{
        intent_file_name, parse_intent_file_name, parse_seal_file_name, read_intent, read_seal,
        seal_file_name,
    };
    use zr_state::run::Reads;
    use zr_state::scrub::{read_damage_marks, verify_run};
    use zr_state::{FileId, Parity, Settings};

    let mut findings = Vec::new();
    let mut names = st_dir.list()?;
    names.sort();

    let mut seal_bounds = Vec::new();
    let mut intent_bounds = BTreeSet::new();
    let mut on_disk_runs = BTreeSet::new();
    let mut saw_damage = false;

    for name in &names {
        if name.ends_with(".tmp") {
            findings.push(DirFinding::new(
                format!("{prefix}/{name}"),
                0,
                "leftover temporary disk-state file",
            ));
        } else if name.ends_with(".damage") {
            saw_damage = true;
        } else if let Some(b) = parse_seal_file_name(name) {
            seal_bounds.push(b);
        } else if let Some(b) = parse_intent_file_name(name) {
            intent_bounds.insert(b);
        } else if let Some(id) = FileId::parse_file_name(name) {
            on_disk_runs.insert(id);
        } else {
            findings.push(DirFinding::new(
                format!("{prefix}/{name}"),
                0,
                "unexpected file in disk-state directory",
            ));
        }
    }

    if saw_damage {
        match read_damage_marks(st_dir) {
            Ok(marks) => {
                for m in marks {
                    findings.push(DirFinding::new(
                        format!("{prefix}/{}", m.file_name()),
                        0,
                        format!(
                            "standing damage mark for run {} block {} ({:?})",
                            m.file, m.block, m.check
                        ),
                    ));
                }
            }
            Err(e) => {
                findings.push(DirFinding::new(
                    prefix,
                    0,
                    format!("corrupt damage mark in disk-state directory: {e}"),
                ));
            }
        }
    }

    let mut decoded_intents = BTreeMap::new();
    let mut prev_intent_settings: Option<Settings> = None;

    for &b in &intent_bounds {
        let iname = intent_file_name(b);
        let ipath = format!("{prefix}/{iname}");
        match read_intent(st_dir, b, Reads::ThroughCache) {
            Ok(intent) => {
                if let Err(e) = zr_state::rule::check_version(intent.settings.rule_version) {
                    findings.push(DirFinding::new(
                        &ipath,
                        0,
                        format!("unsupported merge rule version: {e}"),
                    ));
                }
                if let Err(e) = intent.settings.validate() {
                    findings.push(DirFinding::new(
                        &ipath,
                        0,
                        format!("invalid checkpoint intent settings: {e}"),
                    ));
                }
                if let Some(ref prev) = prev_intent_settings
                    && let Err(e) = prev.compare_allowing_added_tables(&intent.settings)
                {
                    findings.push(DirFinding::new(
                        &ipath,
                        0,
                        format!("checkpoint intent settings differ from store: {e}"),
                    ));
                }
                prev_intent_settings = Some(intent.settings.clone());
                if intent.position > 0 && intent.small.is_empty() {
                    findings.push(DirFinding::new(
                        &ipath,
                        0,
                        "checkpoint intent is missing kernel state",
                    ));
                }
                decoded_intents.insert(b, intent);
            }
            Err(e) => {
                findings.push(DirFinding::new(
                    ipath,
                    0,
                    format!("corrupt checkpoint intent: {e}"),
                ));
            }
        }
    }

    seal_bounds.sort_unstable();
    let mut verified_runs: BTreeMap<(FileId, u64, [u8; 32]), bool> = BTreeMap::new();
    let mut checked_run_ids = BTreeSet::new();
    let mut intact_positions = Vec::new();
    let mut max_seal_position: Option<u64> = None;
    let mut prev_seal_settings: Option<Settings> = None;

    for b in seal_bounds {
        let sname = seal_file_name(b);
        let spath = format!("{prefix}/{sname}");
        let (seal, _) = match read_seal(st_dir, b, Reads::ThroughCache) {
            Ok(pair) => pair,
            Err(e) => {
                findings.push(DirFinding::new(
                    spath,
                    0,
                    format!("corrupt checkpoint seal: {e}"),
                ));
                continue;
            }
        };
        max_seal_position = Some(max_seal_position.map_or(seal.position, |m| m.max(seal.position)));
        let mut seal_ok = true;

        if let Err(e) = zr_state::rule::check_version(seal.settings.rule_version) {
            findings.push(DirFinding::new(
                &spath,
                0,
                format!("unsupported merge rule version: {e}"),
            ));
            seal_ok = false;
        }
        if let Err(e) = seal.settings.validate() {
            findings.push(DirFinding::new(
                &spath,
                0,
                format!("invalid checkpoint seal settings: {e}"),
            ));
            seal_ok = false;
        }
        if let Some(ref prev) = prev_seal_settings
            && let Err(e) = prev.compare_allowing_added_tables(&seal.settings)
        {
            findings.push(DirFinding::new(
                &spath,
                0,
                format!("checkpoint seal settings differ from store: {e}"),
            ));
            seal_ok = false;
        }
        prev_seal_settings = Some(seal.settings.clone());

        match decoded_intents.get(&b) {
            None => {
                findings.push(DirFinding::new(
                    format!("{prefix}/{}", intent_file_name(b)),
                    0,
                    format!("missing or unreadable companion intent for seal at boundary {b}"),
                ));
                seal_ok = false;
            }
            Some(intent) => {
                if intent.boundary != seal.boundary || intent.position != seal.position {
                    findings.push(DirFinding::new(
                        &spath,
                        0,
                        "companion intent boundary or position does not match seal",
                    ));
                    seal_ok = false;
                }
                if let Err(e) = intent.settings.compare(&seal.settings) {
                    findings.push(DirFinding::new(
                        &spath,
                        0,
                        format!("companion intent settings do not match seal: {e}"),
                    ));
                    seal_ok = false;
                }
                if seal.position > 0 && intent.small.is_empty() {
                    seal_ok = false;
                }
            }
        }

        for sf in &seal.files {
            checked_run_ids.insert(sf.id);
            let key = (sf.id, sf.len, sf.footer_hash);
            let run_ok = if let Some(&ok) = verified_runs.get(&key) {
                ok
            } else {
                let rname = sf.id.file_name();
                let rpath = format!("{prefix}/{rname}");
                let ok = match st_dir.open(&rname).and_then(|f| f.len()) {
                    Err(e) => {
                        findings.push(DirFinding::new(
                            rpath,
                            0,
                            format!("missing or unreadable sealed run file: {e}"),
                        ));
                        false
                    }
                    Ok(len) if len != sf.len => {
                        findings.push(DirFinding::new(
                            rpath,
                            0,
                            format!(
                                "sealed run file length {len} differs from seal's {}",
                                sf.len
                            ),
                        ));
                        false
                    }
                    Ok(_) => {
                        let (marks, _) = verify_run(
                            st_dir,
                            sf.id,
                            seal.settings.block_size as usize,
                            seal.settings.parity,
                            Some(&sf.footer_hash),
                            Reads::ThroughCache,
                        );
                        if marks.is_empty() {
                            true
                        } else {
                            for m in marks {
                                findings.push(DirFinding::new(
                                    &rpath,
                                    0,
                                    format!("damaged run block {} ({:?})", m.block, m.check),
                                ));
                            }
                            false
                        }
                    }
                };
                verified_runs.insert(key, ok);
                ok
            };
            if !run_ok {
                seal_ok = false;
            }
        }

        if seal_ok {
            intact_positions.push(seal.position);
        }
    }

    let ref_settings = prev_seal_settings.or(prev_intent_settings);
    for id in on_disk_runs {
        if checked_run_ids.contains(&id) {
            continue;
        }
        let rname = id.file_name();
        let rpath = format!("{prefix}/{rname}");
        if let Some(ref settings) = ref_settings {
            let (marks, _) = verify_run(
                st_dir,
                id,
                settings.block_size as usize,
                settings.parity,
                None,
                Reads::ThroughCache,
            );
            for m in marks {
                findings.push(DirFinding::new(
                    &rpath,
                    0,
                    format!("damaged unsealed run block {} ({:?})", m.block, m.check),
                ));
            }
        } else {
            let len = match st_dir.open(&rname).and_then(|f| f.len()) {
                Ok(l) => l,
                Err(e) => {
                    findings.push(DirFinding::new(
                        rpath,
                        0,
                        format!("unreadable unsealed run file: {e}"),
                    ));
                    continue;
                }
            };
            let mut valid_any = false;
            'probe: for bs in [4096usize, 8192, 16384, 32768, 65536] {
                for parity in [Parity::OneInSixteen, Parity::FourteenPlusTwo] {
                    if zr_state::parity::Layout::for_file(len, bs, parity).is_ok()
                        && verify_run(st_dir, id, bs, parity, None, Reads::ThroughCache)
                            .0
                            .is_empty()
                    {
                        valid_any = true;
                        break 'probe;
                    }
                }
            }
            if !valid_any {
                findings.push(DirFinding::new(
                    rpath,
                    0,
                    "damaged or unrecognized unsealed run file",
                ));
            }
        }
    }

    intact_positions.sort_unstable();
    Ok(DiskStateVerifySummary {
        intact_positions,
        max_seal_position,
        findings,
    })
}

fn backup_disk_state_dir(
    src: &Path,
    pname: &str,
    st_dir: &dyn Dir,
    dst: &mut TargetDir,
    live: bool,
    buf: &mut [u8],
    files: &mut Vec<ManifestFile>,
) -> io::Result<Lsn> {
    use zr_state::checkpoint::{
        CheckpointError, intent_file_name, list_checkpoints, read_intent, read_seal, seal_file_name,
    };
    use zr_state::run::Reads;

    if !live {
        let ds = verify_disk_state(st_dir, &format!("{pname}/state"))?;
        if !ds.findings.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {}", ds.findings[0].path, ds.findings[0].detail),
            ));
        }
    }

    let max_attempts = if live { 3 } else { 1 };
    for attempt in 0..max_attempts {
        let listing = list_checkpoints(st_dir)?;
        if listing.seals.is_empty() {
            return Ok(Lsn::ZERO);
        }

        let mut selected = Vec::with_capacity(2);
        for &boundary in listing.seals.iter().rev() {
            let (seal, _) = match read_seal(st_dir, boundary, Reads::ThroughCache) {
                Ok(pair) => pair,
                Err(CheckpointError::Io(e)) if live && e.kind() == io::ErrorKind::NotFound => {
                    continue;
                }
                Err(e) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{pname}/state/{}: {e}", seal_file_name(boundary)),
                    ));
                }
            };
            let intent = match read_intent(st_dir, boundary, Reads::ThroughCache) {
                Ok(int) => int,
                Err(CheckpointError::Io(e)) if live && e.kind() == io::ErrorKind::NotFound => {
                    continue;
                }
                Err(e) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{pname}/state/{}: {e}", intent_file_name(boundary)),
                    ));
                }
            };
            if zr_state::rule::check_version(seal.settings.rule_version).is_err()
                || zr_state::rule::check_version(intent.settings.rule_version).is_err()
                || seal.settings.validate().is_err()
                || intent.settings.validate().is_err()
                || intent.boundary != seal.boundary
                || intent.position != seal.position
                || intent.settings.compare(&seal.settings).is_err()
                || (seal.position > 0 && intent.small.is_empty())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{pname}/state: checkpoint seal and intent at boundary {boundary} do not match"
                    ),
                ));
            }
            selected.push((seal, intent));
            if selected.len() == 2 {
                break;
            }
        }

        if selected.is_empty() {
            if live && attempt + 1 < max_attempts {
                std::thread::yield_now();
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{pname}/state: listed checkpoint seals vanished during backup"),
            ));
        }

        let mut names_to_copy = Vec::new();
        let mut run_ids = BTreeSet::new();
        for (seal, _) in selected.iter().rev() {
            names_to_copy.push(intent_file_name(seal.boundary));
            names_to_copy.push(seal_file_name(seal.boundary));
            for sf in &seal.files {
                run_ids.insert(sf.id);
            }
        }
        for id in run_ids {
            names_to_copy.push(id.file_name());
        }

        let mut copied_entries = Vec::with_capacity(names_to_copy.len());
        let mut vanished = false;
        for name in &names_to_copy {
            let rel = format!("{pname}/state/{name}");
            match copy_file_hashed(src, &rel, dst, &rel, buf) {
                Ok(entry) => copied_entries.push(entry),
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => {
                    vanished = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        if vanished {
            for entry in &copied_entries {
                let _ = fs::remove_file(join_rel(&dst.root, &entry.path));
            }
            if attempt + 1 < max_attempts {
                std::thread::yield_now();
            }
            continue;
        }

        let dst_st_ro = ReadOnlyDir::open(dst.root.join(pname).join("state"))?;
        let dst_ds = verify_disk_state(&*dst_st_ro, &format!("{pname}/state"))?;
        if !dst_ds.findings.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "copied disk-state failed verification: {}: {}",
                    dst_ds.findings[0].path, dst_ds.findings[0].detail
                ),
            ));
        }

        let newest_cp = Lsn(selected[0].0.position);
        files.extend(copied_entries);
        return Ok(newest_cp);
    }

    Err(io::Error::other(format!(
        "{pname}/state: checkpoint files changed repeatedly during live backup (is ReleaseHold active?)"
    )))
}

#[allow(clippy::too_many_arguments)]
fn backup_replica_partition(
    src: &Path,
    partition: u32,
    pname: &str,
    pdir: &dyn Dir,
    dst: &mut TargetDir,
    live: bool,
    buf: &mut [u8],
    files: &mut Vec<ManifestFile>,
) -> io::Result<PartitionBackup> {
    let rdir = pdir.open_subdir("replica")?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{pname}/replica directory is missing"),
        )
    })?;
    let mdir = rdir.open_subdir("meta")?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{pname}/replica/meta directory is missing"),
        )
    })?;

    // Inspect and copy superblock file(s), retrying if live writes advance
    // the twin across different generations while copying.
    let copy_names = [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME];
    let sb_attempts = if live { 16 } else { 1 };
    let mut chosen: Option<(SuperblockState, StoreKind)> = None;
    let mut saw_src_active = false;
    for attempt in 0..sb_attempts {
        let sbr = verify_superblock(&*mdir)?;
        if !live && !sbr.is_clean() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{pname}/replica/meta is damaged: {}",
                    sbr.findings[0].detail
                ),
            ));
        }
        if !matches!(sbr.active, Some((_, generation, _, _)) if generation > 0) {
            if live && attempt + 1 < sb_attempts {
                std::thread::yield_now();
            }
            continue;
        }
        saw_src_active = true;
        for cname in copy_names {
            let rel = format!("{pname}/replica/meta/{cname}");
            let _ = fs::remove_file(join_rel(&dst.root, &rel));
        }
        let mut copied_sb = Vec::with_capacity(copy_names.len());
        let mut vanished = false;
        for (slot, cname) in copy_names.iter().enumerate() {
            if matches!(sbr.copies[slot], CopyStatus::Whole { .. }) {
                let rel = format!("{pname}/replica/meta/{cname}");
                match copy_file_hashed(src, &rel, dst, &rel, buf) {
                    Ok(entry) => copied_sb.push(entry),
                    Err(e) if live && e.kind() == io::ErrorKind::NotFound => {
                        vanished = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if vanished {
            if attempt + 1 < sb_attempts {
                std::thread::yield_now();
            }
            continue;
        }
        let dst_meta_path = dst.root.join(pname).join("replica").join("meta");
        let dst_meta_ro = ReadOnlyDir::open(&dst_meta_path)?;
        let dst_sbr = verify_superblock(&*dst_meta_ro)?;
        if dst_sbr.is_clean()
            && let Some((_, generation, st, kind)) = dst_sbr.active
            && generation > 0
        {
            files.extend(copied_sb);
            chosen = Some((st, kind));
            break;
        }
        if live
            && attempt + 1 == sb_attempts
            && let Some((slot, generation, st, kind)) = dst_sbr.active
            && generation > 0
        {
            let win_name = copy_names[slot];
            let twin_name = copy_names[1 - slot];
            let win_rel = format!("{pname}/replica/meta/{win_name}");
            let twin_rel = format!("{pname}/replica/meta/{twin_name}");
            let _ = fs::remove_file(join_rel(&dst.root, &twin_rel));
            let (win_file, _) = open_file_under_no_symlinks(&dst.root, &win_rel)?;
            let twin_entry = copy_open_file_hashed(win_file, dst, &twin_rel, buf)?;
            let recheck = verify_superblock(&*dst_meta_ro)?;
            if !recheck.is_clean() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "{pname}/replica/meta failed verification after stabilizing twin: {}",
                        recheck
                            .findings
                            .first()
                            .map_or("unknown finding", |f| f.detail.as_str())
                    ),
                ));
            }
            let win_entry = copied_sb
                .into_iter()
                .find(|e| e.path == win_rel)
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{win_rel}: winning superblock entry missing"),
                    )
                })?;
            let entries = if slot == 0 {
                [win_entry, twin_entry]
            } else {
                [twin_entry, win_entry]
            };
            files.extend(entries);
            chosen = Some((st, kind));
            break;
        }
        if live && attempt + 1 < sb_attempts {
            std::thread::yield_now();
        }
    }
    let (sb_state, store_kind) = chosen.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            if saw_src_active {
                format!("{pname}/replica/meta changed while copying")
            } else {
                format!("{pname}/replica/meta has no intact superblock copy")
            },
        )
    })?;
    let attempts = if live { 3 } else { 1 };

    // Copy newest intact replica snapshot if present.
    let mut snap_lsn = Lsn::ZERO;
    if let Some(sdir) = rdir.open_subdir("snap")? {
        if !live {
            let sr = verify_snapshots(&*sdir)?;
            if !sr.is_clean() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{pname}/replica/snap is damaged: {}", sr.findings[0].detail),
                ));
            }
        }
        let mut picked = None;
        for _ in 0..attempts {
            let Some((lsn, name)) = latest_intact_snapshot(&*sdir)? else {
                break;
            };
            let rel = format!("{pname}/replica/snap/{name}");
            match open_file_under_no_symlinks(src, &rel) {
                Ok((f, _)) => {
                    picked = Some((lsn, rel, f));
                    break;
                }
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
        if let Some((lsn, rel, file)) = picked {
            let entry = copy_open_file_hashed(file, dst, &rel, buf)?;
            let dst_snap_ro = ReadOnlyDir::open(dst.root.join(pname).join("replica").join("snap"))?;
            let sr = verify_snapshots(&*dst_snap_ro)?;
            if !sr.is_clean() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("copied replica snapshot {rel} failed verification"),
                ));
            }
            files.push(entry);
            let pending_rel = format!("{pname}/replica/snap/{}", zr_engine::PENDING_ERASURES_FILE);
            if let Ok((pfile, _)) = open_file_under_no_symlinks(src, &pending_rel) {
                let pentry = copy_open_file_hashed(pfile, dst, &pending_rel, buf)?;
                let dst_snap_path = dst.root.join(pname).join("replica").join("snap");
                let dst_pending = dst_snap_path.join(zr_engine::PENDING_ERASURES_FILE);
                let dst_snap_dir: Arc<dyn Dir> =
                    StdDir::open(&dst_snap_path, StdOptions::default())?;
                match zr_engine::validate_pending_erasures_file(
                    &*dst_snap_dir,
                    zr_engine::PENDING_ERASURES_FILE,
                    lsn,
                ) {
                    Ok(_) => files.push(pentry),
                    Err(_) if live => {
                        let _ = std::fs::remove_file(&dst_pending);
                    }
                    Err(e) => {
                        let p_ro = zr_engine::PendingErasures::open_companion(
                            Arc::clone(&dst_snap_dir),
                            lsn,
                            zr_engine::DEFAULT_SPILL_THRESHOLD_BYTES,
                        );
                        if p_ro.is_ok() {
                            files.push(pentry);
                        } else {
                            let _ = std::fs::remove_file(&dst_pending);
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("copied {pending_rel} failed verification: {e}"),
                            ));
                        }
                    }
                }
            }
            snap_lsn = lsn;
        }
    }

    let bdir = rdir.open_subdir("batches")?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{pname}/replica/batches directory is missing"),
        )
    })?;
    let dst_batches_path = dst.ensure_subdir(&format!("{pname}/replica/batches"))?;

    match store_kind {
        StoreKind::BatchFiles => {
            if !live {
                let lr = verify_batches(&*bdir, Some(&sb_state))?;
                if !lr.is_clean() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{pname}/replica/batches/{} is damaged: {}",
                            lr.findings[0].file, lr.findings[0].detail
                        ),
                    ));
                }
            }
            let mut entries = bdir.list()?;
            entries.sort_unstable();
            if let Some(legacy) = entries.iter().find(|n| legacy_batch_of(n).is_some()) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!(
                        "{pname}/replica/batches/{legacy}: legacy layout-1 batch file is \
                         unsupported (expected .frame)"
                    ),
                ));
            }
            // Copy `doubt.mark` when present so recovery on restore preserves
            // directory-sync doubt tracking.
            if entries.iter().any(|n| n == DOUBT_MARK) {
                let rel = format!("{pname}/replica/batches/{DOUBT_MARK}");
                match copy_file_hashed(src, &rel, dst, &rel, buf) {
                    Ok(entry) => files.push(entry),
                    Err(e) if live && e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e),
                }
            }
            let mut batch_names: Vec<(u64, String)> = entries
                .into_iter()
                .filter_map(|n| batch_of(&n).map(|f| (f, n)))
                .filter(|(f, _)| *f > sb_state.base.0)
                .collect();
            batch_names.sort_unstable();

            let mut contiguous = Vec::new();
            let mut expect_first = sb_state.base.0.checked_add(1);
            let mut expect_parent = sb_state.base_chain_hash;
            for (first, name) in batch_names {
                let Some(want_first) = expect_first else {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{pname}/replica/batches/{name}: batch position overflows"),
                    ));
                };
                if first != want_first {
                    if live {
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{pname}/replica/batches: missing batch at {want_first}"),
                    ));
                }
                let file = match bdir.open(&name) {
                    Ok(f) => f,
                    Err(e) if live && e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e),
                };
                match inspect_batch_file(&*file, first)? {
                    Ok(h) if h.parent == expect_parent => {
                        let Some(last) = h
                            .count
                            .checked_sub(1)
                            .and_then(|d| h.first.0.checked_add(u64::from(d)))
                        else {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("{pname}/replica/batches/{name}: batch position overflows"),
                            ));
                        };
                        let hash = h.hash();
                        contiguous.push((name, h.first, Lsn(last), expect_parent, hash));
                        expect_first = last.checked_add(1);
                        expect_parent = hash;
                    }
                    Ok(_) | Err(_) if live => break,
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{pname}/replica/batches/{name}: chain mismatch"),
                        ));
                    }
                    Err((_, why)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{pname}/replica/batches/{name}: {why}"),
                        ));
                    }
                }
            }

            // Trim batches strictly ending at or before snap_lsn, advancing effective base.
            let mut effective_base = sb_state.base;
            let mut effective_base_hash = sb_state.base_chain_hash;
            let mut skip = 0usize;
            if snap_lsn.0 > sb_state.base.0 {
                for (idx, (_, _, last, _, hash)) in contiguous.iter().enumerate() {
                    if last.0 <= snap_lsn.0 {
                        effective_base = *last;
                        effective_base_hash = *hash;
                        skip = idx + 1;
                    } else {
                        break;
                    }
                }
            }

            let retained = &contiguous[skip..];
            let dst_batches_ro = ReadOnlyDir::open(&dst_batches_path)?;
            for (name, first, _, parent, hash) in retained {
                let rel = format!("{pname}/replica/batches/{name}");
                let entry = copy_file_hashed(src, &rel, dst, &rel, buf)?;
                // Re-verify the copied file in `dst` to close any source
                // inspect-then-copy race (e.g. concurrent replace/overwrite).
                let copied_file = dst_batches_ro.open(name)?;
                match inspect_batch_file(&*copied_file, first.0)? {
                    Ok(ch) if ch.first == *first && ch.parent == *parent && ch.hash() == *hash => {}
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{rel} changed while copying"),
                        ));
                    }
                    Err((_, why)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("copied batch {rel} failed verification: {why}"),
                        ));
                    }
                }
                files.push(entry);
            }
            let log_first = retained.first().map_or(Lsn::ZERO, |x| x.1);
            let log_last = retained.last().map_or(effective_base, |x| x.2);

            Ok(PartitionBackup {
                partition,
                kind: PartitionKind::Replica,
                snapshot: snap_lsn,
                log_first,
                log_last,
                base: effective_base,
                base_chain_hash: effective_base_hash,
                store: StoreKind::BatchFiles,
                cluster_id: sb_state.cluster_id,
            })
        }
        StoreKind::Segments => {
            let (kept_seg_entries, mut log_first, mut log_last) = if !live {
                let lr = verify_segments(&*bdir, Some(&sb_state))?;
                if !lr.is_clean() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{pname}/replica/batches/{} is damaged: {}",
                            lr.findings[0].file, lr.findings[0].detail
                        ),
                    ));
                }
                let mut segs: Vec<(u64, String)> = bdir
                    .list()?
                    .into_iter()
                    .filter_map(|n| segment_of(&n).map(|s| (s, n)))
                    .collect();
                segs.sort_unstable();
                let mut entries = Vec::with_capacity(segs.len());
                for (_, name) in segs {
                    let rel = format!("{pname}/replica/batches/{name}");
                    entries.push(copy_file_hashed(src, &rel, dst, &rel, buf)?);
                }
                (entries, lr.first_lsn, lr.last_lsn)
            } else {
                let mut verified_segs = None;
                let mut last_err = None;
                for attempt in 0..3 {
                    if attempt > 0 {
                        for entry in fs::read_dir(&dst_batches_path)? {
                            let entry = entry?;
                            if entry.file_type()?.is_file() {
                                let _ = fs::remove_file(entry.path());
                            }
                        }
                    }
                    let mut segs: Vec<(u64, String)> = bdir
                        .list()?
                        .into_iter()
                        .filter_map(|n| segment_of(&n).map(|s| (s, n)))
                        .collect();
                    segs.sort_unstable();
                    if !segs.is_empty() {
                        segs = filter_live_segments(&*bdir, segs, &sb_state)?;
                    }
                    let mut copied = Vec::with_capacity(segs.len());
                    for (seq, name) in segs {
                        let rel = format!("{pname}/replica/batches/{name}");
                        match copy_file_hashed(src, &rel, dst, &rel, buf) {
                            Ok(entry) => copied.push((seq, name, entry)),
                            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                            Err(e) => return Err(e),
                        }
                    }
                    let sanitized = sanitize_live_segments(
                        dst,
                        &dst_batches_path,
                        pname,
                        copied,
                        &sb_state,
                        buf,
                    )?;
                    let dst_batches_ro = ReadOnlyDir::open(&dst_batches_path)?;
                    let dst_lr = verify_segments(&*dst_batches_ro, Some(&sb_state))?;
                    if dst_lr.is_clean() {
                        verified_segs = Some((sanitized, dst_lr.first_lsn, dst_lr.last_lsn));
                        break;
                    }
                    last_err = Some(format!(
                        "{pname}/replica/batches/{} failed live backup verification: {}",
                        dst_lr.findings[0].file, dst_lr.findings[0].detail
                    ));
                    if attempt + 1 < 3 {
                        std::thread::yield_now();
                    }
                }
                verified_segs.ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        last_err.unwrap_or_else(|| {
                            format!("{pname}/replica/batches failed live backup verification")
                        }),
                    )
                })?
            };
            files.extend(kept_seg_entries);
            if let Some(park_dir) = bdir.open_subdir(PARK_DIR)? {
                let mut park_entries = park_dir.list()?;
                park_entries.sort_unstable();
                if let Some(legacy) = park_entries.iter().find(|n| legacy_batch_of(n).is_some()) {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        format!(
                            "{pname}/replica/batches/{PARK_DIR}/{legacy}: legacy layout-1 batch \
                             file is unsupported (expected .frame)"
                        ),
                    ));
                }
                let mut dst_park_ro: Option<std::sync::Arc<ReadOnlyDir>> = None;
                for name in park_entries {
                    let rel = format!("{pname}/replica/batches/{PARK_DIR}/{name}");
                    if name == DOUBT_MARK {
                        match copy_file_hashed(src, &rel, dst, &rel, buf) {
                            Ok(entry) => files.push(entry),
                            Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
                            Err(e) => return Err(e),
                        }
                    } else if let Some(first) = batch_of(&name) {
                        if live && first <= sb_state.base.0 {
                            continue;
                        }
                        let entry = match copy_file_hashed(src, &rel, dst, &rel, buf) {
                            Ok(entry) => entry,
                            Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
                            Err(e) => return Err(e),
                        };
                        let ro = match &dst_park_ro {
                            Some(ro) => ro,
                            None => {
                                let p = dst.root.join(pname).join("replica/batches").join(PARK_DIR);
                                dst_park_ro.insert(ReadOnlyDir::open(p)?)
                            }
                        };
                        let copied_file = ro.open(&name)?;
                        match inspect_batch_file(&*copied_file, first)? {
                            Ok(h) => {
                                if h.count > 0
                                    && let Some(last) = h
                                        .count
                                        .checked_sub(1)
                                        .and_then(|d| h.first.0.checked_add(u64::from(d)))
                                        .map(Lsn)
                                {
                                    if log_first.is_none_or(|f| h.first < f) {
                                        log_first = Some(h.first);
                                    }
                                    if log_last.is_none_or(|l| last > l) {
                                        log_last = Some(last);
                                    }
                                }
                            }
                            Err((_, why)) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!("copied parked batch {rel} failed verification: {why}"),
                                ));
                            }
                        }
                        files.push(entry);
                    }
                }
            }
            Ok(PartitionBackup {
                partition,
                kind: PartitionKind::Replica,
                snapshot: snap_lsn,
                log_first: log_first.unwrap_or(Lsn::ZERO),
                log_last: log_last.unwrap_or(sb_state.base),
                base: sb_state.base,
                base_chain_hash: sb_state.base_chain_hash,
                store: StoreKind::Segments,
                cluster_id: sb_state.cluster_id,
            })
        }
    }
}

/// Drops leading `.rseg` segments whose batches are already strictly below
/// `sb.base` (or end at `sb.base` with a superseded chain hash while newer
/// segments exist above `sb.base`) so a live backup taken while physical
/// segment unlinks are deferred under `ReleaseHold` passes `verify_segments`.
fn filter_live_segments(
    bdir: &dyn Dir,
    segs: Vec<(u64, String)>,
    sb: &SuperblockState,
) -> io::Result<Vec<(u64, String)>> {
    use zr_wal::segments::{ItemKind, Layout, MIN_SEGMENT_UNITS, ReplicaSegment, scan_segment};

    if sb.base.0 == 0 {
        return Ok(segs);
    }
    let mut layout_info: Option<(Layout, u32, u64)> = None;
    for &(seq, ref name) in &segs {
        let file = match bdir.open(name) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        let len = file.len()?;
        if len < 64 {
            continue;
        }
        let mut head = [0u8; 64];
        if !read_exact_file(&*file, 0, &mut head)? || head.iter().all(|&b| b == 0) {
            continue;
        }
        let Some((hdr, unit, secret)) = ReplicaSegment::inspect(&head) else {
            continue;
        };
        if hdr.seq != seq || len < u64::from(unit) || !hdr.size.is_multiple_of(u64::from(unit)) {
            continue;
        }
        let Some(layout) = Layout::new(unit, secret) else {
            continue;
        };
        let Ok(seg_units) = u32::try_from(hdr.size / u64::from(unit)) else {
            continue;
        };
        if seg_units < MIN_SEGMENT_UNITS {
            continue;
        }
        let mut first_unit = vec![0u8; unit as usize];
        if !read_exact_file(&*file, 0, &mut first_unit)? {
            continue;
        }
        if ReplicaSegment::decode(&first_unit, layout).is_some_and(|d| d.seq == seq) {
            layout_info = Some((layout, seg_units, hdr.size));
            break;
        }
    }
    let Some((layout, seg_units, seg_bytes)) = layout_info else {
        return Ok(segs);
    };

    struct SegSummary {
        max_last: Option<u64>,
        superseded_base: bool,
        has_above_base: bool,
    }

    let mut summaries = Vec::with_capacity(segs.len());
    let mut any_above_base = false;
    for &(seq, ref name) in &segs {
        let file = match bdir.open(name) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                summaries.push(SegSummary {
                    max_last: None,
                    superseded_base: false,
                    has_above_base: false,
                });
                continue;
            }
            Err(e) => return Err(e),
        };
        let len = file.len()?.min(seg_bytes);
        let Ok(scan) = scan_segment(layout, seg_units, seq, len, 0, |at, dst| {
            if !read_exact_file(&*file, at, dst)? {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            Ok(())
        }) else {
            return Ok(segs);
        };
        let mut max_last: Option<u64> = None;
        let mut superseded_base = false;
        let mut has_above_base = false;
        for item in &scan.items {
            if let ItemKind::Frame {
                header,
                mark,
                whole: true,
            } = &item.kind
            {
                let Some(last) = header
                    .count
                    .checked_sub(1)
                    .and_then(|d| header.first.0.checked_add(u64::from(d)))
                else {
                    return Ok(segs);
                };
                max_last = Some(max_last.map_or(last, |prev| prev.max(last)));
                if last > sb.base.0 {
                    has_above_base = true;
                } else if last == sb.base.0 {
                    let hash = zr_wal::batch::batch_header_hash_for(header, *mark);
                    if hash != sb.base_chain_hash {
                        superseded_base = true;
                    }
                }
            }
        }
        any_above_base |= has_above_base;
        summaries.push(SegSummary {
            max_last,
            superseded_base,
            has_above_base,
        });
    }

    let mut drop_prefix = 0usize;
    for summary in &summaries {
        let Some(max_last) = summary.max_last else {
            break;
        };
        if max_last < sb.base.0
            || (max_last == sb.base.0
                && !summary.has_above_base
                && summary.superseded_base
                && any_above_base)
        {
            drop_prefix += 1;
        } else {
            break;
        }
    }
    Ok(segs.into_iter().skip(drop_prefix).collect())
}

/// Sanitizes copied live `.rseg` files in `dst_batches_path` so uncommitted
/// tail tearing (for example, a zeroed unit followed by a later batch frame
/// observed across non-atomic page copies) is trimmed back to the last intact
/// contiguous prefix before `verify_segments` checks the backup.
fn sanitize_live_segments(
    dst: &TargetDir,
    dst_batches_path: &Path,
    pname: &str,
    copied: Vec<(u64, String, ManifestFile)>,
    sb: &SuperblockState,
    buf: &mut [u8],
) -> io::Result<Vec<ManifestFile>> {
    use zr_wal::segments::{ItemKind, Layout, MIN_SEGMENT_UNITS, ReplicaSegment, scan_segment};

    if copied.is_empty() {
        return Ok(Vec::new());
    }
    let dst_ro = ReadOnlyDir::open(dst_batches_path)?;
    let mut layout_info: Option<(Layout, u32, u64)> = None;
    for &(seq, ref name, _) in &copied {
        let file = dst_ro.open(name)?;
        let len = file.len()?;
        if len < 64 {
            continue;
        }
        let mut head = [0u8; 64];
        if !read_exact_file(&*file, 0, &mut head)? || head.iter().all(|&b| b == 0) {
            continue;
        }
        let Some((hdr, unit, secret)) = ReplicaSegment::inspect(&head) else {
            continue;
        };
        if hdr.seq != seq || len < u64::from(unit) || !hdr.size.is_multiple_of(u64::from(unit)) {
            continue;
        }
        let Some(layout) = Layout::new(unit, secret) else {
            continue;
        };
        let Ok(seg_units) = u32::try_from(hdr.size / u64::from(unit)) else {
            continue;
        };
        if seg_units < MIN_SEGMENT_UNITS {
            continue;
        }
        let mut first_unit = vec![0u8; unit as usize];
        if !read_exact_file(&*file, 0, &mut first_unit)? {
            continue;
        }
        if ReplicaSegment::decode(&first_unit, layout).is_some_and(|d| d.seq == seq) {
            layout_info = Some((layout, seg_units, hdr.size));
            break;
        }
    }

    let Some((layout, seg_units, seg_bytes)) = layout_info else {
        let mut kept = Vec::new();
        for (_, name, entry) in copied {
            let full = dst_batches_path.join(&name);
            if kept.is_empty() && file_is_all_zero(&*dst_ro.open(&name)?, buf)? {
                kept.push(entry);
            } else {
                let _ = fs::remove_file(&full);
            }
        }
        return Ok(kept);
    };

    let mut kept = Vec::with_capacity(copied.len());
    let mut prev_seq: Option<u64> = None;
    let mut want_first: u64 = sb.base.0.saturating_add(1);
    let mut want_parent: u64 = sb.base_chain_hash;
    let mut seg_frames: BTreeMap<u64, (zr_wal::BatchHeader, zr_wal::batch::BatchMark)> =
        BTreeMap::new();
    let mut cut_remaining = false;

    for (seq, name, mut entry) in copied {
        let full = dst_batches_path.join(&name);
        if cut_remaining || prev_seq.is_some_and(|ps| ps.checked_add(1) != Some(seq)) {
            let _ = fs::remove_file(&full);
            cut_remaining = true;
            continue;
        }
        let file = dst_ro.open(&name)?;
        if file.len()? != seg_bytes {
            let _ = fs::remove_file(&full);
            cut_remaining = true;
            continue;
        }
        let Ok(scan) = scan_segment(layout, seg_units, seq, seg_bytes, 0, |at, out| {
            if !read_exact_file(&*file, at, out)? {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            Ok(())
        }) else {
            let _ = fs::remove_file(&full);
            cut_remaining = true;
            continue;
        };
        drop(file);
        if scan.is_zero() {
            if prev_seq.is_none() {
                kept.push(entry);
            } else {
                let _ = fs::remove_file(&full);
            }
            cut_remaining = true;
            continue;
        }
        if scan
            .header
            .as_ref()
            .is_none_or(|h| h.cluster_id != sb.cluster_id)
        {
            let _ = fs::remove_file(&full);
            cut_remaining = true;
            continue;
        }
        prev_seq = Some(seq);
        let mut keep_end_unit: u32 = 1;
        let mut saw_zero_gap = false;
        let mut cut_in_seg = false;
        for item in &scan.items {
            match &item.kind {
                ItemKind::Zero => saw_zero_gap = true,
                ItemKind::Other => {
                    cut_in_seg = true;
                    break;
                }
                ItemKind::Mark(m) => {
                    let covered = want_first.saturating_sub(1);
                    if saw_zero_gap || m.through > covered {
                        cut_in_seg = true;
                        break;
                    }
                    keep_end_unit = item.at.saturating_add(item.units);
                }
                ItemKind::Frame {
                    header,
                    mark,
                    whole,
                } => {
                    if !whole || header.count == 0 {
                        cut_in_seg = true;
                        break;
                    }
                    let Some(last) = header.first.0.checked_add(u64::from(header.count - 1)) else {
                        cut_in_seg = true;
                        break;
                    };
                    let first = header.first.0;
                    let hash = zr_wal::batch::batch_header_hash_for(header, *mark);
                    if first <= sb.base.0 {
                        if last > sb.base.0
                            || (sb.base.0 > 0 && last == sb.base.0 && hash != sb.base_chain_hash)
                            || seg_frames
                                .get(&first)
                                .is_some_and(|(eh, em)| eh != header || em != mark)
                        {
                            cut_in_seg = true;
                            break;
                        }
                        seg_frames.insert(first, (*header, *mark));
                        keep_end_unit = item.at.saturating_add(item.units);
                        saw_zero_gap = false;
                    } else {
                        if first != want_first || header.parent != want_parent {
                            cut_in_seg = true;
                            break;
                        }
                        seg_frames.insert(first, (*header, *mark));
                        want_first = last.saturating_add(1);
                        want_parent = hash;
                        keep_end_unit = item.at.saturating_add(item.units);
                        saw_zero_gap = false;
                    }
                }
            }
        }
        if cut_in_seg {
            let from = u64::from(keep_end_unit) * layout.unit() as u64;
            if from < seg_bytes {
                zero_fill_file(&full, from, seg_bytes, buf)?;
            }
            let rel = format!("{pname}/replica/batches/{name}");
            entry = hash_file(&dst.root, &rel, buf)?;
            cut_remaining = true;
        }
        kept.push(entry);
    }
    Ok(kept)
}

fn file_is_all_zero(file: &dyn zr_io::File, buf: &mut [u8]) -> io::Result<bool> {
    let len = file.len()?;
    let mut at = 0u64;
    while at < len {
        let want = (len - at).min(buf.len() as u64) as usize;
        if !read_exact_file(file, at, &mut buf[..want])? {
            return Ok(false);
        }
        if buf[..want].iter().any(|&b| b != 0) {
            return Ok(false);
        }
        at += want as u64;
    }
    Ok(true)
}

fn zero_fill_file(path: &Path, from: u64, to: u64, buf: &mut [u8]) -> io::Result<()> {
    buf.fill(0);
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.seek(SeekFrom::Start(from))?;
    let mut at = from;
    while at < to {
        let want = (to - at).min(buf.len() as u64) as usize;
        file.write_all(&buf[..want])?;
        at += want as u64;
    }
    file.sync_all()
}

fn read_exact_file(file: &dyn zr_io::File, offset: u64, buf: &mut [u8]) -> io::Result<bool> {
    let mut read = 0usize;
    while read < buf.len() {
        match file.read_at(offset.saturating_add(read as u64), &mut buf[read..]) {
            Ok(0) => return Ok(false),
            Ok(n) => read += n,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn backup_blobs(
    bsrc: &Path,
    dst: &mut TargetDir,
    live: bool,
    keyed: bool,
    buf: &mut [u8],
    files: &mut Vec<ManifestFile>,
) -> io::Result<()> {
    ensure_real_dir(bsrc)?;
    let ro = ReadOnlyDir::open(bsrc)?;
    if !live {
        let br = verify_blobs(&*ro, keyed)?;
        if !br.is_clean() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "blobs/{} is damaged: {}",
                    br.findings[0].file, br.findings[0].detail
                ),
            ));
        }
    }
    let mut top = ro.list()?;
    top.sort_unstable();
    for name in top {
        if name.ends_with(".tmp") {
            continue;
        }
        if name == "swept.time"
            || (name.starts_with("pinned-") && name.ends_with(".lsn"))
            || (name.starts_with("staged-") && name.ends_with(".blob"))
        {
            let rel = format!("blobs/{name}");
            match copy_file_hashed(bsrc, &name, dst, &rel, buf) {
                Ok(entry) => files.push(entry),
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
    }
    for shard in 0u16..256 {
        let sname = format!("{shard:02x}");
        let Some(sub) = ro.open_subdir(&sname)? else {
            continue;
        };
        let mut names = sub.list()?;
        names.sort_unstable();
        for name in names {
            if !name.ends_with(".blob") {
                continue;
            }
            let src_rel = format!("{sname}/{name}");
            let dst_rel = format!("blobs/{sname}/{name}");
            match copy_file_hashed(bsrc, &src_rel, dst, &dst_rel, buf) {
                Ok(entry) => files.push(entry),
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn parse_view_data_file(name: &str) -> Option<(u64, bool)> {
    let rest = name.strip_prefix("view-")?;
    let (digits, is_base) = if let Some(d) = rest.strip_suffix(".base") {
        (d, true)
    } else {
        (rest.strip_suffix(".journal")?, false)
    };
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((digits.parse().ok()?, is_base))
}

fn backup_view_dir(
    vsrc: &Path,
    rel_prefix: &str,
    dst: &mut TargetDir,
    live: bool,
    buf: &mut [u8],
    files: &mut Vec<ManifestFile>,
) -> io::Result<Lsn> {
    ensure_real_dir(vsrc)?;
    if is_disk_view_dir(vsrc)? {
        return backup_disk_view_dir(vsrc, rel_prefix, dst, live, buf, files);
    }
    let ro = ReadOnlyDir::open(vsrc)?;
    if !live {
        let vr = verify_view(&*ro)?;
        if !vr.is_clean() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{rel_prefix}/{} is damaged: {}",
                    vr.findings[0].file, vr.findings[0].detail
                ),
            ));
        }
    }
    let max_attempts = if live { 5 } else { 1 };
    for attempt in 0..max_attempts {
        let names = ro.list()?;
        if !live && names.iter().any(|n| n == "view.unsynced") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: view directory has unsettled names (view.unsynced)"),
            ));
        }
        let mut bases = BTreeSet::new();
        let mut journals = BTreeSet::new();
        for name in &names {
            if let Some((g, is_base)) = parse_view_data_file(name) {
                if is_base {
                    bases.insert(g);
                } else {
                    journals.insert(g);
                }
            }
        }
        let max_gen = bases
            .last()
            .copied()
            .into_iter()
            .chain(journals.last().copied())
            .max();
        let Some(g) = max_gen else {
            return Ok(Lsn::ZERO);
        };
        if g > 0 && !bases.contains(&g) {
            if live && attempt + 1 < max_attempts {
                std::thread::yield_now();
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: base file for generation {g} is missing"),
            ));
        }
        let mut to_copy = Vec::with_capacity(2);
        if bases.contains(&g) {
            to_copy.push(format!("view-{g:020}.base"));
        }
        if journals.contains(&g) {
            to_copy.push(format!("view-{g:020}.journal"));
        }
        let mut copied_entries = Vec::with_capacity(to_copy.len());
        let mut vanished = false;
        for name in &to_copy {
            let rel = format!("{rel_prefix}/{name}");
            match copy_file_hashed(vsrc, name, dst, &rel, buf) {
                Ok(entry) => copied_entries.push(entry),
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => {
                    vanished = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        if vanished {
            for entry in &copied_entries {
                let _ = fs::remove_file(join_rel(&dst.root, &entry.path));
            }
            if attempt + 1 < max_attempts {
                std::thread::yield_now();
            }
            continue;
        }

        let dst_view_path = join_rel(&dst.root, rel_prefix);
        let cp = if live {
            let dst_std = StdDir::open(&dst_view_path, StdOptions::default())?;
            let (cp, trimmed) = zr_store::scan_copied_view(&*dst_std, true)?;
            drop(dst_std);
            if let Some(jname) = trimmed {
                let jrel = format!("{rel_prefix}/{jname}");
                let rehashed = hash_file(&dst.root, &jrel, buf)?;
                if let Some(slot) = copied_entries.iter_mut().find(|e| e.path == jrel) {
                    *slot = rehashed;
                }
            }
            cp
        } else {
            let dst_ro = ReadOnlyDir::open(&dst_view_path)?;
            let (cp, _) = zr_store::scan_copied_view(&*dst_ro, false)?;
            cp
        };
        files.extend(copied_entries);
        return Ok(cp);
    }
    Err(io::Error::other(format!(
        "{rel_prefix}: view generation compacted repeatedly during backup; retry"
    )))
}

/// Restores a fresh node directory at `dst` from a verified `backup` created by
/// [`backup_dir`].
///
/// Refuses to overwrite a non-empty `dst`. Validates the manifest checksum,
/// rejects unsafe paths or symlinks, streams every file in 64 KiB chunks while
/// verifying its exact length and SHA-256 digest, syncs every copied file,
/// reseals every replicated partition's format-4 two-file superblock with
/// `recovering = true`, and syncs all subdirectories, `dst`, and `dst`'s parent
/// directory when newly created.
pub fn restore_dir(backup: &Path, dst: &Path) -> io::Result<RestoreReport> {
    ensure_real_dir(backup)?;
    let (manifest_file, mmeta) = open_file_under_no_symlinks_inner(backup, MANIFEST_NAME, true)?;
    if mmeta.len() > MAX_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "backup manifest is {} bytes, exceeding limit of {MAX_MANIFEST_BYTES}",
                mmeta.len()
            ),
        ));
    }
    let mut raw_manifest = Vec::new();
    manifest_file
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut raw_manifest)?;
    if raw_manifest.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("backup manifest exceeds limit of {MAX_MANIFEST_BYTES} bytes"),
        ));
    }
    let manifest_text = String::from_utf8(raw_manifest).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "backup manifest is not valid UTF-8",
        )
    })?;
    let manifest = BackupManifest::decode(&manifest_text)?;

    ensure_distinct_paths(backup, dst)?;

    // Pre-validate every source path (including every intermediate prefix
    // component for symlinks) before touching `dst`.
    for f in &manifest.files {
        validate_rel_path(&f.path)?;
        let (_, meta) = open_file_under_no_symlinks(backup, &f.path).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!(
                    "backup file {} is missing, unsafe, or unreadable: {e}",
                    f.path
                ),
            )
        })?;
        if meta.len() != f.len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "backup file {} length mismatch (expected {} bytes, found {})",
                    f.path,
                    f.len,
                    meta.len()
                ),
            ));
        }
    }

    let mut staging = TargetDir::prepare(dst)?;
    let res = (|| -> io::Result<RestoreReport> {
        let mut buf = vec![0u8; COPY_BUF];
        let mut bytes_restored = 0u64;

        for f in &manifest.files {
            let copied = copy_file_hashed(backup, &f.path, &mut staging, &f.path, &mut buf)?;
            if copied.len != f.len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "backup file {} changed size while copying (expected {}, copied {})",
                        f.path, f.len, copied.len
                    ),
                ));
            }
            if copied.sha256 != f.sha256 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "backup file {} checksum mismatch (expected {}, found {})",
                        f.path, f.sha256, copied.sha256
                    ),
                ));
            }
            bytes_restored = bytes_restored.saturating_add(copied.len);
        }

        // Verify the restored `partitions` metadata parses and matches the manifest.
        let ro_dst = ReadOnlyDir::open(&staging.root)?;
        let (restored_count, restored_seed, restored_rule) = read_partitions_file(&*ro_dst)
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("restored `partitions` metadata is invalid: {e}"),
                )
            })?
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "restored backup is missing `partitions` metadata",
                )
            })?;
        if restored_count != manifest.partitions {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "restored `partitions` count ({restored_count}) does not match manifest ({})",
                    manifest.partitions
                ),
            ));
        }
        let restored_routing = routing_label(restored_seed, restored_rule);
        if restored_routing != manifest.routing {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "restored `partitions` routing ({restored_routing}) does not match manifest ({})",
                    manifest.routing
                ),
            ));
        }

        // Ensure empty partition directories expected by manifest entries exist.
        let mut replica_bases: BTreeMap<u32, (Lsn, u64)> = BTreeMap::new();
        for p in &manifest.partition_entries {
            let pname = format!("p{:04}", p.partition);
            match p.kind {
                PartitionKind::Single => {
                    staging.ensure_subdir(&format!("{pname}/log"))?;
                    staging.ensure_subdir(&format!("{pname}/snap"))?;
                }
                PartitionKind::Replica => {
                    staging.ensure_subdir(&format!("{pname}/replica/batches"))?;
                    staging.ensure_subdir(&format!("{pname}/replica/snap"))?;
                    replica_bases.insert(p.partition, (p.base, p.base_chain_hash));
                }
            }
        }

        // Scan EVERY restored `p*/replica/meta` directory (never looping
        // `0..manifest.partitions`), so neither a mismatched manifest partition
        // count nor a huge `manifest.partitions` can bypass resealing or stall.
        let mut p_entries = Vec::new();
        for entry in fs::read_dir(&staging.root)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.starts_with('p') && entry.file_type()?.is_dir() {
                p_entries.push(name);
            }
        }
        p_entries.sort();

        let mut replicas_marked = Vec::new();
        for pname in p_entries {
            let rep_path = staging.root.join(&pname).join("replica");
            if !fs::symlink_metadata(&rep_path).is_ok_and(|m| m.file_type().is_dir()) {
                continue;
            }
            let meta_path = rep_path.join("meta");
            if !fs::symlink_metadata(&meta_path).is_ok_and(|m| m.file_type().is_dir()) {
                continue;
            }
            let parsed_id = parse_partition_dir_name(&pname);
            let meta_dir = StdDir::open(&meta_path, StdOptions::default())?;
            let override_base = parsed_id.and_then(|id| replica_bases.get(&id).copied());
            mark_superblock_recovering(meta_dir, override_base).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("failed to mark {pname}/replica/meta superblock as recovering: {e}"),
                )
            })?;
            staging.note_file(meta_path.join(SUPERBLOCK_NAME));
            staging.note_file(meta_path.join(SUPERBLOCK_TWIN_NAME));
            staging.created_dirs.insert(meta_path);
            if let Some(id) = parsed_id {
                replicas_marked.push(id);
            }
        }
        replicas_marked.sort_unstable();

        staging.sync_all_dirs()?;
        Ok(RestoreReport {
            partitions: manifest.partitions,
            files_restored: manifest.files.len(),
            bytes_restored,
            replicas_marked_recovering: replicas_marked,
            manifest,
        })
    })();

    match res {
        Ok(report) => Ok(report),
        Err(e) => {
            staging.rollback();
            Err(e)
        }
    }
}

/// Manages a fresh or empty destination directory, syncing every created
/// directory and newly created ancestor on success and cleaning up tracked
/// paths on failure.
struct TargetDir {
    root: PathBuf,
    created_root: bool,
    created_ancestors: Vec<PathBuf>,
    existing_parent: Option<PathBuf>,
    created_dirs: BTreeSet<PathBuf>,
    created_files: Vec<PathBuf>,
}

impl TargetDir {
    fn prepare(dst: &Path) -> io::Result<Self> {
        let normalized: PathBuf = dst.components().collect();
        if normalized.as_os_str().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination directory path is empty",
            ));
        }
        match fs::symlink_metadata(&normalized) {
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "destination {} exists and is not a directory",
                            dst.display()
                        ),
                    ));
                }
                if fs::read_dir(&normalized)?.next().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "destination directory {} is not empty; refusing to overwrite",
                            dst.display()
                        ),
                    ));
                }
                Ok(Self {
                    root: normalized,
                    created_root: false,
                    created_ancestors: Vec::new(),
                    existing_parent: None,
                    created_dirs: BTreeSet::new(),
                    created_files: Vec::new(),
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let mut missing = Vec::new();
                let mut cur = normalized.clone();
                let existing_parent = loop {
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    format!(
                                        "destination ancestor {} is a symbolic link",
                                        cur.display()
                                    ),
                                ));
                            }
                            if !meta.file_type().is_dir() {
                                return Err(io::Error::new(
                                    io::ErrorKind::AlreadyExists,
                                    format!(
                                        "destination ancestor {} exists and is not a directory",
                                        cur.display()
                                    ),
                                ));
                            }
                            break Some(cur);
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            missing.push(cur.clone());
                            match cur.parent() {
                                Some(p) if !p.as_os_str().is_empty() => {
                                    cur = p.to_path_buf();
                                }
                                Some(_) => break Some(PathBuf::from(".")),
                                None => break None,
                            }
                        }
                        Err(err) => return Err(err),
                    }
                };
                if let Some(ref ep) = existing_parent {
                    let meta = fs::metadata(ep)?;
                    if !meta.is_dir() {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!(
                                "destination ancestor {} exists and is not a directory",
                                ep.display()
                            ),
                        ));
                    }
                }
                missing.reverse();
                let mut created = Vec::with_capacity(missing.len());
                for dir in missing {
                    if let Err(err) = fs::create_dir(&dir) {
                        for made in created.iter().rev() {
                            let _ = fs::remove_dir(made);
                        }
                        return Err(err);
                    }
                    created.push(dir);
                }
                // `created` ends with `normalized` (`self.root`).
                let _ = created.pop();
                Ok(Self {
                    root: normalized,
                    created_root: true,
                    created_ancestors: created,
                    existing_parent,
                    created_dirs: BTreeSet::new(),
                    created_files: Vec::new(),
                })
            }
            Err(e) => Err(e),
        }
    }

    fn note_file(&mut self, path: PathBuf) {
        self.created_files.push(path);
    }

    fn ensure_subdir(&mut self, rel: &str) -> io::Result<PathBuf> {
        validate_rel_path(rel)?;
        let mut cur = self.root.clone();
        for comp in rel.split('/') {
            cur.push(comp);
            if !self.created_dirs.contains(&cur) {
                match fs::symlink_metadata(&cur) {
                    Ok(m) if m.file_type().is_dir() => {}
                    Ok(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            format!("{} exists and is not a directory", cur.display()),
                        ));
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&cur)?;
                    }
                    Err(e) => return Err(e),
                }
                self.created_dirs.insert(cur.clone());
            }
        }
        Ok(cur)
    }

    fn sync_subdirs(&self) -> io::Result<()> {
        let mut dirs: Vec<&PathBuf> = self.created_dirs.iter().collect();
        dirs.sort_by_key(|d| {
            (
                std::cmp::Reverse(d.components().count()),
                std::cmp::Reverse(d.as_os_str().len()),
            )
        });
        for d in dirs {
            sync_dir_path(d)?;
        }
        Ok(())
    }

    fn sync_root_and_ancestors(&self) -> io::Result<()> {
        sync_dir_path(&self.root)?;
        for anc in self.created_ancestors.iter().rev() {
            sync_dir_path(anc)?;
        }
        if self.created_root
            && let Some(ref parent) = self.existing_parent
        {
            let target = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent.as_path()
            };
            let canon = fs::canonicalize(target)?;
            sync_dir_path(&canon)?;
        }
        Ok(())
    }

    fn sync_all_dirs(&self) -> io::Result<()> {
        self.sync_subdirs()?;
        self.sync_root_and_ancestors()
    }

    fn rollback(&self) {
        if self.created_root {
            let _ = fs::remove_dir_all(&self.root);
            for anc in self.created_ancestors.iter().rev() {
                let _ = fs::remove_dir(anc);
            }
        } else {
            for f in self.created_files.iter().rev() {
                let _ = fs::remove_file(f);
            }
            let _ = fs::remove_file(self.root.join(MANIFEST_TMP));
            let _ = fs::remove_file(self.root.join(MANIFEST_NAME));
            let mut dirs: Vec<&PathBuf> = self.created_dirs.iter().collect();
            dirs.sort_by_key(|d| {
                (
                    std::cmp::Reverse(d.components().count()),
                    std::cmp::Reverse(d.as_os_str().len()),
                )
            });
            for d in dirs {
                let _ = fs::remove_dir(d);
            }
        }
    }
}

fn sync_dir_path(path: &Path) -> io::Result<()> {
    let target = if path.as_os_str().is_empty() {
        Path::new(".")
    } else {
        path
    };
    let dir = StdDir::open_dir_nofollow(target)?;
    dir.sync_all()
}

fn ensure_real_dir(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a real directory", path.display()),
        ));
    }
    Ok(())
}

fn path_entry_exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn acquire_exclusive_node_lock(dir: &Path) -> io::Result<DirLock> {
    let lock_path = dir.join(LOCK_NAME);
    match fs::symlink_metadata(&lock_path) {
        Ok(m) if !m.file_type().is_file() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{} is not a regular file", lock_path.display()),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let std_dir = StdDir::open(dir, StdOptions::default())?;
    let (lock, _) = std_dir.lock_anywhere(LOCK_NAME).map_err(|e| {
        if e.kind() == io::ErrorKind::WouldBlock {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "directory is locked by a running node; stop the node first",
            )
        } else {
            e
        }
    })?;
    lock.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "directory could not be locked exclusively",
        )
    })
}

fn open_file_under_no_symlinks(root: &Path, rel: &str) -> io::Result<(fs::File, fs::Metadata)> {
    open_file_under_no_symlinks_inner(root, rel, false)
}

fn open_file_under_no_symlinks_inner(
    root: &Path,
    rel: &str,
    allow_manifest: bool,
) -> io::Result<(fs::File, fs::Metadata)> {
    ensure_real_dir(root)?;
    if !allow_manifest || rel != MANIFEST_NAME {
        validate_rel_path(rel)?;
    }
    let root_canon = fs::canonicalize(root)?;
    let parts: Vec<&str> = rel.split('/').collect();
    let mut cur = root.to_path_buf();
    let mut expected_parent_canon = root_canon;
    for &comp in &parts[..parts.len() - 1] {
        cur.push(comp);
        let meta = fs::symlink_metadata(&cur)?;
        if !meta.file_type().is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("path component {comp:?} in {rel:?} is not a real directory"),
            ));
        }
        expected_parent_canon.push(comp);
    }
    if fs::canonicalize(&cur)? != expected_parent_canon {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("parent directory of {rel:?} traversed a symbolic link"),
        ));
    }
    let leaf = parts[parts.len() - 1];
    let parent_path = cur.clone();
    cur.push(leaf);
    let lmeta = fs::symlink_metadata(&cur)?;
    if !lmeta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a regular file", cur.display()),
        ));
    }
    let file = StdDir::open_readonly_nofollow(&cur)?;
    let fmeta = file.metadata()?;
    if !fmeta.file_type().is_file()
        || fmeta.dev() != lmeta.dev()
        || fmeta.ino() != lmeta.ino()
        || fs::canonicalize(&parent_path)? != expected_parent_canon
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} changed while opening", cur.display()),
        ));
    }
    Ok((file, fmeta))
}

fn copy_file_hashed(
    src_root: &Path,
    src_rel: &str,
    dst: &mut TargetDir,
    dst_rel: &str,
    buf: &mut [u8],
) -> io::Result<ManifestFile> {
    let (src_file, _) = open_file_under_no_symlinks(src_root, src_rel)?;
    copy_open_file_hashed(src_file, dst, dst_rel, buf)
}

fn copy_open_file_hashed(
    mut src_file: fs::File,
    dst: &mut TargetDir,
    rel: &str,
    buf: &mut [u8],
) -> io::Result<ManifestFile> {
    if let Some((parent, _)) = rel.rsplit_once('/') {
        dst.ensure_subdir(parent)?;
    }
    let out_path = join_rel(&dst.root, rel);
    dst.note_file(out_path.clone());
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out_path)?;
    let mut hasher = StreamSha256::new();
    let mut total = 0u64;
    loop {
        let n = match src_file.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        out.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total = total.checked_add(n as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{rel}: size overflow"))
        })?;
    }
    out.sync_all()?;
    Ok(ManifestFile {
        path: rel.to_string(),
        len: total,
        sha256: hasher.finish_hex(),
    })
}

fn overwrite_file_hashed(
    src_root: &Path,
    src_rel: &str,
    dst_path: &Path,
    rel: &str,
    buf: &mut [u8],
) -> io::Result<ManifestFile> {
    let (mut src_file, _) = open_file_under_no_symlinks(src_root, src_rel)?;
    let mut out = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(dst_path)?;
    let mut hasher = StreamSha256::new();
    let mut total = 0u64;
    loop {
        let n = match src_file.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        out.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        total = total.checked_add(n as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{rel}: size overflow"))
        })?;
    }
    out.sync_all()?;
    Ok(ManifestFile {
        path: rel.to_string(),
        len: total,
        sha256: hasher.finish_hex(),
    })
}

fn hash_file(root: &Path, rel: &str, buf: &mut [u8]) -> io::Result<ManifestFile> {
    let (mut file, _) = open_file_under_no_symlinks(root, rel)?;
    let mut hasher = StreamSha256::new();
    let mut total = 0u64;
    loop {
        let n = match file.read(buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
        total = total.checked_add(n as u64).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, format!("{rel}: size overflow"))
        })?;
    }
    Ok(ManifestFile {
        path: rel.to_string(),
        len: total,
        sha256: hasher.finish_hex(),
    })
}

fn resolve_path_with_tail(path: &Path) -> io::Result<PathBuf> {
    let abs = if path.as_os_str().is_empty() {
        std::env::current_dir()?
    } else if path.is_relative() {
        std::env::current_dir()?.join(path)
    } else {
        path.to_path_buf()
    };
    let comps: Vec<Component<'_>> = abs.components().collect();
    let mut existing_len = 0usize;
    let mut prefix = PathBuf::new();
    for (idx, comp) in comps.iter().enumerate() {
        prefix.push(comp.as_os_str());
        match fs::symlink_metadata(&prefix) {
            Ok(_) => existing_len = idx + 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => break,
            Err(e) => return Err(e),
        }
    }
    let existing_prefix: PathBuf = if existing_len == 0 {
        PathBuf::from(".")
    } else {
        comps[..existing_len].iter().collect()
    };
    let mut resolved = fs::canonicalize(&existing_prefix)?;
    for comp in &comps[existing_len..] {
        match comp {
            Component::Normal(s) => resolved.push(s),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = resolved.pop();
            }
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    Ok(resolved)
}

fn ensure_distinct_paths(src: &Path, dst: &Path) -> io::Result<()> {
    let src_resolved = resolve_path_with_tail(src)?;
    let dst_resolved = resolve_path_with_tail(dst)?;
    if dst_resolved == src_resolved
        || dst_resolved.starts_with(&src_resolved)
        || src_resolved.starts_with(&dst_resolved)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination directory cannot be the same as, inside, or contain a source directory",
        ));
    }
    Ok(())
}

fn validate_rel_path(rel: &str) -> io::Result<()> {
    let bad = |why: &str| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid manifest path {rel:?}: {why}"),
        )
    };
    if rel.is_empty() {
        return Err(bad("empty path"));
    }
    if rel.starts_with('/') || rel.ends_with('/') || rel.contains("//") || rel.contains('\\') {
        return Err(bad("must be a clean relative path separated by `/`"));
    }
    if rel.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(bad("contains control characters"));
    }
    if rel == MANIFEST_NAME || rel == MANIFEST_TMP {
        return Err(bad("cannot reference manifest file"));
    }
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(s) if !s.is_empty() => {}
            _ => return Err(bad("contains traversal or non-normal component")),
        }
    }
    Ok(())
}

fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut out = root.to_path_buf();
    for part in rel.split('/') {
        out.push(part);
    }
    out
}

fn is_jseg_name(name: &str) -> bool {
    name.strip_suffix(".jseg")
        .is_some_and(|digits| digits.len() == 20 && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn dir_has_jseg(dir: &Path) -> io::Result<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(".jseg"))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn parse_state_run_tmp_name(name: &str) -> Option<zr_state::FileId> {
    let digits = name.strip_suffix(".tmp")?;
    if digits.len() != 16
        || !digits
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return None;
    }
    zr_state::FileId::from_u64(u64::from_str_radix(digits, 16).ok()?).ok()
}

fn is_state_checkpoint_tmp_name(name: &str) -> bool {
    name.strip_suffix(".tmp").is_some_and(|base| {
        zr_state::checkpoint::parse_intent_file_name(base).is_some()
            || zr_state::checkpoint::parse_seal_file_name(base).is_some()
    })
}

fn is_state_disk_view_file(name: &str) -> bool {
    zr_state::checkpoint::parse_intent_file_name(name).is_some()
        || zr_state::checkpoint::parse_seal_file_name(name).is_some()
        || is_state_checkpoint_tmp_name(name)
        || parse_state_run_tmp_name(name).is_some()
        || name.ends_with(".damage")
}

/// Returns `true` when `entry_path` sits directly inside a partition's
/// `p*/state/` directory (and not inside `views/p*/state/`).
fn is_partition_state_dir(entry_path: &Path) -> bool {
    let Some(parent) = entry_path.parent() else {
        return false;
    };
    if parent.file_name().and_then(|n| n.to_str()) != Some("state") {
        return false;
    }
    let Some(grandparent) = parent.parent() else {
        return false;
    };
    let Some(gp_name) = grandparent.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if parse_partition_dir_name(gp_name).is_none() {
        return false;
    }
    grandparent
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
        != Some("views")
}

fn has_disk_view_manifest_marker(names: &[String]) -> bool {
    names.iter().any(|n| {
        zr_store::dview::manifest::parse_manifest_name(n).is_some()
            || zr_store::dview::manifest::is_zero_manifest_name(n)
            || (n.starts_with("MANIFEST-") && n.ends_with(".unsynced"))
    })
}

fn has_state_disk_view_marker(names: &[String]) -> bool {
    names
        .iter()
        .any(|n| is_state_disk_view_file(n) || zr_state::FileId::parse_file_name(n).is_some())
}

fn is_state_disk_view_dir(dir: &dyn Dir) -> io::Result<bool> {
    let names = dir.list()?;
    Ok(!has_disk_view_manifest_marker(&names) && has_state_disk_view_marker(&names))
}

fn is_disk_view_entry(name: &str, is_file: bool, is_dir: bool, path: &Path) -> io::Result<bool> {
    if is_file {
        if zr_store::dview::manifest::parse_manifest_name(name).is_some()
            || zr_store::dview::manifest::is_zero_manifest_name(name)
            || (name.starts_with("MANIFEST-") && name.ends_with(".unsynced"))
            || zr_store::dview::run::parse_run_name(name).is_some()
            || zr_store::dview::run::parse_run_tmp_name(name).is_some()
            || matches!(name, "DAMAGE" | "DAMAGE.tmp" | "MARKS_CLEARED" | "BACKUPS")
        {
            return Ok(true);
        }
        if !is_partition_state_dir(path)
            && (name.ends_with(".run") || is_state_disk_view_file(name))
        {
            return Ok(true);
        }
    } else if is_dir {
        if name == "BACKUPS" {
            return Ok(true);
        }
        if name == "journal" && dir_has_jseg(path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn is_disk_view_dir(dir: &Path) -> io::Result<bool> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let ft = entry.file_type()?;
        if is_disk_view_entry(&name, ft.is_file(), ft.is_dir(), &entry.path())? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Decoded subset of `StateBack`'s `ZRVSMETA` v1 metadata inside `Intent::small`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct StateViewMeta {
    partition: u32,
    journal_secret: u64,
    epoch: u64,
    seq: u64,
    unit_bytes: u32,
}

impl StateViewMeta {
    const MAGIC: &'static [u8; 8] = b"ZRVSMETA";
    const VERSION: u32 = 1;
    const FIXED: usize = 8 + 4 + 8 + 8 + 8 + 16 + 4 + 4 + 4;

    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < Self::FIXED + 8 || &raw[..8] != Self::MAGIC {
            return None;
        }
        let body_len = raw.len() - 4;
        let stored_crc = u32::from_le_bytes(raw[body_len..].try_into().ok()?);
        if zr_base::crc32c(&raw[..body_len]) != stored_crc {
            return None;
        }
        let body = &raw[..body_len];
        let version = u32::from_le_bytes(body[8..12].try_into().ok()?);
        if version != Self::VERSION {
            return None;
        }
        let partition_u64 = u64::from_le_bytes(body[12..20].try_into().ok()?);
        let partition = u32::try_from(partition_u64).ok()?;
        let journal_secret = u64::from_le_bytes(body[28..36].try_into().ok()?);
        let epoch = u64::from_le_bytes(body[36..44].try_into().ok()?);
        let seq = u64::from_le_bytes(body[44..52].try_into().ok()?);
        let unit_bytes = u32::from_le_bytes(body[52..56].try_into().ok()?);
        if unit_bytes == 0 || body[57..60] != [0, 0, 0] {
            return None;
        }
        let mut pos = 60;
        let name_len = u32::from_le_bytes(body[pos..pos + 4].try_into().ok()?) as usize;
        pos += 4;
        let name_end = pos.checked_add(name_len)?;
        if name_end + 4 > body.len() {
            return None;
        }
        let _ = std::str::from_utf8(&body[pos..name_end]).ok()?;
        pos = name_end;
        let ver_len = u32::from_le_bytes(body[pos..pos + 4].try_into().ok()?) as usize;
        pos += 4;
        let ver_end = pos.checked_add(ver_len)?;
        if ver_end != body.len() {
            return None;
        }
        let _ = std::str::from_utf8(&body[pos..ver_end]).ok()?;
        Some(Self {
            partition,
            journal_secret,
            epoch,
            seq,
            unit_bytes,
        })
    }
}

fn read_highest_state_view_meta(dir: &dyn Dir) -> io::Result<Option<StateViewMeta>> {
    use zr_state::checkpoint::{parse_seal_file_name, read_intent};
    use zr_state::run::Reads;

    let Some(highest) = dir
        .list()?
        .iter()
        .filter_map(|n| parse_seal_file_name(n))
        .max()
    else {
        return Ok(None);
    };
    match read_intent(dir, highest, Reads::ThroughCache) {
        Ok(intent) => Ok(StateViewMeta::decode(&intent.small)),
        Err(_) => Ok(None),
    }
}

fn read_disk_view_partition(dir: &dyn Dir) -> Option<u32> {
    if is_state_disk_view_dir(dir).ok()? {
        read_highest_state_view_meta(dir)
            .ok()
            .flatten()
            .map(|m| m.partition)
    } else {
        read_highest_dview_manifest(dir)
            .ok()
            .flatten()
            .map(|(_, m)| m.identity.partition)
    }
}

fn read_dview_manifest(
    dir: &dyn Dir,
    generation: u64,
) -> io::Result<zr_store::dview::manifest::Manifest> {
    let mname = zr_store::dview::manifest::manifest_file_name(generation);
    let file = dir.open(&mname)?;
    let len = file.len()?;
    if len < zr_store::dview::manifest::MANIFEST_HEADER_BYTES as u64
        || len > zr_store::dview::manifest::MAX_MANIFEST_BYTES
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{mname}: invalid manifest size {len}"),
        ));
    }
    let len_usize = usize::try_from(len).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{mname}: manifest size overflow"),
        )
    })?;
    let mut raw = vec![0u8; len_usize];
    let mut offset = 0usize;
    while offset < len_usize {
        let n = file.read_at(offset as u64, &mut raw[offset..])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{mname}: unexpected end of manifest"),
            ));
        }
        offset += n;
    }
    zr_store::dview::manifest::Manifest::decode(&raw, Some(generation))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{mname}: {e}")))
}

fn read_highest_dview_manifest(
    dir: &dyn Dir,
) -> io::Result<Option<(u64, zr_store::dview::manifest::Manifest)>> {
    let mut manifests: Vec<u64> = dir
        .list()?
        .iter()
        .filter_map(|n| zr_store::dview::manifest::parse_manifest_name(n))
        .collect();
    manifests.sort_unstable();
    let Some(&generation) = manifests.last() else {
        return Ok(None);
    };
    let manifest = read_dview_manifest(dir, generation)?;
    Ok(Some((generation, manifest)))
}

fn parse_jseg_seq(name: &str) -> Option<u64> {
    let digits = name.strip_suffix(".jseg")?;
    if digits.len() != 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seq: u64 = digits.parse().ok()?;
    (seq > 0).then_some(seq)
}

fn read_file_exact_at(file: &dyn zr_io::File, offset: u64, out: &mut [u8]) -> io::Result<()> {
    let mut done = 0usize;
    while done < out.len() {
        let n = file.read_at(offset + done as u64, &mut out[done..])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "unexpected end of file",
            ));
        }
        done += n;
    }
    Ok(())
}

fn validate_dview_journal_record(record: &[u8]) -> Option<Lsn> {
    const RECORD_FIXED: usize = 16;
    if record.len() < RECORD_FIXED {
        return None;
    }
    let checkpoint = u64::from_le_bytes(record[0..8].try_into().ok()?);
    let puts = u32::from_le_bytes(record[8..12].try_into().ok()?);
    let deletes = u32::from_le_bytes(record[12..16].try_into().ok()?);
    let mut rest = &record[RECORD_FIXED..];
    for _ in 0..puts {
        if rest.len() < 8 {
            return None;
        }
        let key = u32::from_le_bytes(rest[0..4].try_into().ok()?) as usize;
        let value = u32::from_le_bytes(rest[4..8].try_into().ok()?) as usize;
        rest = &rest[8..];
        if rest.len() < key || rest.len() - key < value {
            return None;
        }
        rest = &rest[key + value..];
    }
    for _ in 0..deletes {
        if rest.len() < 4 {
            return None;
        }
        let key = u32::from_le_bytes(rest[0..4].try_into().ok()?) as usize;
        rest = &rest[4..];
        if rest.len() < key {
            return None;
        }
        rest = &rest[key..];
    }
    rest.is_empty().then_some(Lsn(checkpoint))
}

struct StateJournalWalk {
    epoch: u64,
    after: u64,
    kept: Option<zr_wal::BatchHeader>,
    hash: u64,
    suspect: Option<(u64, u64)>,
}

impl StateJournalWalk {
    fn pos(&self) -> Option<u64> {
        self.kept.map(|h| h.first.0)
    }

    fn top(&self) -> u64 {
        self.pos().unwrap_or(0).max(self.after)
    }

    fn doubt(&mut self, file: u64, unit: u32) {
        if self.suspect.is_none() {
            self.suspect = Some((file, u64::from(unit)));
        }
    }

    fn broken(&mut self, file: u64, unit: u32) -> (u64, u64) {
        self.suspect.take().unwrap_or((file, u64::from(unit)))
    }

    fn item(
        &mut self,
        file: u64,
        item: &zr_wal::segments::Item,
        whole: bool,
    ) -> Result<bool, (u64, u64)> {
        use zr_wal::segments::ItemKind;

        match &item.kind {
            ItemKind::Zero => Ok(false),
            ItemKind::Other => {
                self.doubt(file, item.at);
                Ok(false)
            }
            ItemKind::Mark(mark) => {
                let past = mark.through > self.top();
                let other = self.kept.is_some_and(|kept| {
                    mark.through == kept.first.0
                        && mark.through > self.after
                        && mark.hash != self.hash
                });
                if past || other {
                    return Err(self.broken(file, item.at));
                }
                Ok(false)
            }
            ItemKind::Frame { header, .. } => self.frame(file, item.at, header, whole),
        }
    }

    fn frame(
        &mut self,
        file: u64,
        unit: u32,
        header: &zr_wal::BatchHeader,
        whole: bool,
    ) -> Result<bool, (u64, u64)> {
        let seq = header.first.0;
        if header.view != self.epoch || header.count != 1 {
            return Err(self.broken(file, unit));
        }
        if !whole {
            if seq > self.top().saturating_add(1) {
                return Err(self.broken(file, unit));
            }
            self.doubt(file, unit);
            return Ok(false);
        }
        let pos = self.pos();
        let next = pos.is_some_and(|p| p.checked_add(1) == Some(seq));
        let keep = if next && header.parent == self.hash {
            true
        } else if self.kept.as_ref() == Some(header) {
            false
        } else if seq <= self.after {
            pos.is_none_or(|p| seq > p)
        } else if seq.checked_sub(1) == Some(self.after)
            && ((pos.is_none_or(|p| p < self.after) && (self.after > 0 || header.parent == 0))
                || (pos == Some(self.after) && header.parent == 0))
        {
            true
        } else {
            return Err(self.broken(file, unit));
        };
        if keep {
            self.kept = Some(*header);
            self.hash = header.hash();
            self.suspect = None;
        }
        Ok(keep)
    }
}

struct StateJournalCheck {
    segments_read: u64,
    records_read: u64,
    bytes_read: u64,
    last_checkpoint: Lsn,
    finding: Option<StoreFinding>,
}

fn verify_state_journal_read_only(
    vdir: &dyn Dir,
    meta: StateViewMeta,
    base_checkpoint: Lsn,
) -> io::Result<StateJournalCheck> {
    use zr_store::segments::Shape;
    use zr_wal::LogSecret;
    use zr_wal::batch::BATCH_HEADER;
    use zr_wal::segments::{
        ItemKind, Layout, MIN_SEGMENT_UNITS, ReplicaSegment, check_replica_frame, scan_segment,
    };

    const MAX_SEGMENT_BYTES: u64 = 1 << 40;

    let mut out = StateJournalCheck {
        segments_read: 0,
        records_read: 0,
        bytes_read: 0,
        last_checkpoint: base_checkpoint,
        finding: None,
    };
    let Some(jdir) = vdir.open_subdir("journal")? else {
        if meta.seq > 0 {
            out.finding = Some(StoreFinding {
                file: "journal".to_string(),
                offset: 0,
                detail: "journal directory is missing while checkpoint covers journal records"
                    .to_string(),
            });
        }
        return Ok(out);
    };
    let mut numbers: Vec<u64> = jdir
        .list()?
        .iter()
        .filter_map(|n| parse_jseg_seq(n))
        .collect();
    numbers.sort_unstable();
    if numbers.is_empty() {
        if meta.seq > 0 {
            out.finding = Some(StoreFinding {
                file: "journal".to_string(),
                offset: 0,
                detail: "journal has no segments while checkpoint covers journal records"
                    .to_string(),
            });
        }
        return Ok(out);
    }
    let Some(layout) = Layout::new(
        Shape::unit_for(meta.unit_bytes as usize),
        LogSecret::new(meta.journal_secret),
    ) else {
        out.finding = Some(StoreFinding {
            file: "journal".to_string(),
            offset: 0,
            detail: format!("invalid journal unit size {}", meta.unit_bytes),
        });
        return Ok(out);
    };
    let unit = layout.unit();
    let unit_u64 = unit as u64;
    let mut inferred_seg_bytes: Option<u64> = None;
    let mut walk = StateJournalWalk {
        epoch: meta.epoch,
        after: meta.seq,
        kept: None,
        hash: 0,
        suspect: None,
    };
    let mut head = vec![0u8; unit];
    let mut frame = Vec::new();
    let mut holding = 0u64;

    for seq in numbers {
        let name = format!("{seq:020}.jseg");
        let label = format!("journal/{name}");
        let file = jdir.open(&name)?;
        let len = file.len()?;
        if len > MAX_SEGMENT_BYTES {
            out.finding = Some(StoreFinding {
                file: label,
                offset: 0,
                detail: "journal segment exceeds maximum allowed size".to_string(),
            });
            return Ok(out);
        }
        let mut nonzero_bad_head = false;
        if len >= unit_u64 {
            read_file_exact_at(&*file, 0, &mut head)?;
            out.bytes_read = out.bytes_read.saturating_add(unit_u64);
            if ReplicaSegment::foreign(&head, layout) {
                out.finding = Some(StoreFinding {
                    file: label,
                    offset: 0,
                    detail: "journal segment header does not match view secret or unit size"
                        .to_string(),
                });
                return Ok(out);
            }
            if let Some(hdr) = ReplicaSegment::decode(&head, layout) {
                let valid_size = hdr.size.is_multiple_of(unit_u64)
                    && hdr.size >= u64::from(MIN_SEGMENT_UNITS).saturating_mul(unit_u64)
                    && hdr.size <= MAX_SEGMENT_BYTES
                    && u32::try_from(hdr.size / unit_u64).is_ok();
                if hdr.seq != seq {
                    out.finding = Some(StoreFinding {
                        file: label,
                        offset: 0,
                        detail: "journal segment header sequence does not match file name"
                            .to_string(),
                    });
                    return Ok(out);
                }
                if !valid_size {
                    out.finding = Some(StoreFinding {
                        file: label,
                        offset: 0,
                        detail: "journal segment header declares an invalid segment size"
                            .to_string(),
                    });
                    return Ok(out);
                }
                if let Some(expected) = inferred_seg_bytes {
                    if hdr.size != expected {
                        out.finding = Some(StoreFinding {
                            file: label,
                            offset: 0,
                            detail: "journal segment size disagrees with other segments"
                                .to_string(),
                        });
                        return Ok(out);
                    }
                } else {
                    inferred_seg_bytes = Some(hdr.size);
                }
                if hdr.cluster_id != meta.epoch {
                    out.finding = Some(StoreFinding {
                        file: label,
                        offset: 0,
                        detail: "journal segment epoch does not match view epoch".to_string(),
                    });
                    return Ok(out);
                }
                if len != hdr.size {
                    out.finding = Some(StoreFinding {
                        file: label,
                        offset: 0,
                        detail: "journal segment file length does not match its header".to_string(),
                    });
                    return Ok(out);
                }
            } else if head.iter().any(|&b| b != 0) {
                nonzero_bad_head = true;
            }
        } else if len > 0 {
            let short = len as usize;
            read_file_exact_at(&*file, 0, &mut head[..short])?;
            out.bytes_read = out.bytes_read.saturating_add(len);
            if head[..short].iter().any(|&b| b != 0) {
                out.finding = Some(StoreFinding {
                    file: label,
                    offset: 0,
                    detail: "truncated journal segment header contains nonzero bytes".to_string(),
                });
                return Ok(out);
            }
        }

        let scan_units = inferred_seg_bytes
            .and_then(|b| u32::try_from(b / unit_u64).ok())
            .unwrap_or_else(|| len.div_ceil(unit_u64).min(u64::from(u32::MAX)) as u32);
        let mut scan_bytes = 0u64;
        let scanned = scan_segment(layout, scan_units, seq, len, u64::MAX, |offset, buf| {
            read_file_exact_at(&*file, offset, buf)?;
            scan_bytes = scan_bytes.saturating_add(buf.len() as u64);
            io::Result::Ok(())
        })?;
        out.bytes_read = out.bytes_read.saturating_add(scan_bytes);

        if scanned.header.is_none() {
            let mut has_other = false;
            let mut top: Option<u64> = None;
            for item in &scanned.items {
                match &item.kind {
                    ItemKind::Zero => {}
                    ItemKind::Other => has_other = true,
                    ItemKind::Mark(mark) => top = top.max(Some(mark.through)),
                    ItemKind::Frame { header, .. } => top = top.max(Some(header.first.0)),
                }
            }
            let bad = nonzero_bad_head
                || match top {
                    None => has_other,
                    Some(t) => t > meta.seq,
                };
            if bad {
                out.finding = Some(StoreFinding {
                    file: label,
                    offset: 0,
                    detail: "journal segment header is missing or corrupt".to_string(),
                });
                return Ok(out);
            }
            out.segments_read = out.segments_read.saturating_add(1);
            continue;
        }

        let mut seg_holds = false;
        for item in &scanned.items {
            let mut whole = true;
            if let ItemKind::Frame { header, .. } = &item.kind {
                let Some(frame_len) = (item.units as usize).checked_mul(unit) else {
                    out.finding = Some(StoreFinding {
                        file: label,
                        offset: u64::from(item.at) * unit_u64,
                        detail: "journal frame length overflows memory".to_string(),
                    });
                    return Ok(out);
                };
                frame.resize(frame_len, 0);
                let at = u64::from(item.at) * unit_u64;
                read_file_exact_at(&*file, at, &mut frame)?;
                out.bytes_read = out.bytes_read.saturating_add(frame_len as u64);
                whole = check_replica_frame(&frame, layout).as_ref() == Some(header);
            }
            let kept = match walk.item(seq, item, whole) {
                Ok(k) => k,
                Err((bad_seq, bad_unit)) => {
                    out.finding = Some(StoreFinding {
                        file: format!("journal/{bad_seq:020}.jseg"),
                        offset: bad_unit * unit_u64,
                        detail: "journal record or mark failed verification".to_string(),
                    });
                    return Ok(out);
                }
            };
            if let ItemKind::Frame { header, .. } = &item.kind
                && kept
                && header.first.0 > meta.seq
            {
                let parsed = usize::try_from(header.body_len)
                    .ok()
                    .and_then(|n| BATCH_HEADER.checked_add(n))
                    .and_then(|end| frame.get(BATCH_HEADER + 4..end))
                    .and_then(validate_dview_journal_record);
                match parsed {
                    Some(at) if at >= out.last_checkpoint => {
                        out.last_checkpoint = at;
                        out.records_read = out.records_read.saturating_add(1);
                    }
                    _ => {
                        out.finding = Some(StoreFinding {
                            file: label,
                            offset: u64::from(item.at) * unit_u64,
                            detail: "journal record payload is corrupt or checkpoint regressed"
                                .to_string(),
                        });
                        return Ok(out);
                    }
                }
            }
            if !matches!(item.kind, ItemKind::Zero) {
                seg_holds = true;
            }
        }
        if seg_holds {
            holding = holding.saturating_add(1);
        }
        out.segments_read = out.segments_read.saturating_add(1);
    }

    if holding == 0 && meta.seq > 0 {
        out.finding = Some(StoreFinding {
            file: "journal".to_string(),
            offset: 0,
            detail: "journal holds no records while checkpoint covers journal records".to_string(),
        });
    } else if let Some((bad_seq, bad_unit)) = walk.suspect {
        out.finding = Some(StoreFinding {
            file: format!("journal/{bad_seq:020}.jseg"),
            offset: bad_unit * unit_u64,
            detail: "journal tail contains a corrupt or torn record".to_string(),
        });
    }
    Ok(out)
}

fn verify_state_disk_view_dir(vdir: &dyn Dir) -> io::Result<ViewReport> {
    use zr_state::checkpoint::{
        intent_file_name, parse_intent_file_name, parse_seal_file_name, read_intent, read_seal,
        seal_file_name,
    };
    use zr_state::run::Reads;
    use zr_state::scrub::{read_damage_marks, verify_run};
    use zr_state::{FileId, Settings};

    let mut vr = ViewReport::default();
    if vdir.exists("DAMAGE")? || vdir.exists("DAMAGE.tmp")? {
        vr.findings.push(StoreFinding {
            file: "DAMAGE".to_string(),
            offset: 0,
            detail: "DAMAGE mark is present".to_string(),
        });
    }

    let mut names = vdir.list()?;
    names.sort();

    let mut seal_bounds = Vec::new();
    let mut intent_bounds = BTreeSet::new();
    let mut on_disk_runs = BTreeSet::new();
    let mut saw_damage = false;

    for name in &names {
        if matches!(
            name.as_str(),
            "DAMAGE" | "DAMAGE.tmp" | "MARKS_CLEARED" | "BACKUPS" | LOCK_NAME
        ) {
            continue;
        }
        if name == "journal" || zr_store::dview::parse_backup_dir_name(name).is_some() {
            if vdir.open_subdir(name)?.is_some() {
                continue;
            }
            vr.findings.push(StoreFinding {
                file: name.clone(),
                offset: 0,
                detail: "unexpected non-directory entry in state-backed view directory".to_string(),
            });
        } else if is_state_checkpoint_tmp_name(name) || parse_state_run_tmp_name(name).is_some() {
            vr.findings.push(StoreFinding {
                file: name.clone(),
                offset: 0,
                detail: "leftover temporary state-backed view file".to_string(),
            });
        } else if name.ends_with(".damage") {
            saw_damage = true;
        } else if let Some(b) = parse_seal_file_name(name) {
            seal_bounds.push(b);
        } else if let Some(b) = parse_intent_file_name(name) {
            intent_bounds.insert(b);
        } else if let Some(id) = FileId::parse_file_name(name) {
            on_disk_runs.insert(id);
        } else {
            vr.findings.push(StoreFinding {
                file: name.clone(),
                offset: 0,
                detail: "unexpected entry in state-backed view directory".to_string(),
            });
        }
    }

    if saw_damage {
        match read_damage_marks(vdir) {
            Ok(marks) => {
                for m in marks {
                    vr.findings.push(StoreFinding {
                        file: m.file_name(),
                        offset: 0,
                        detail: format!(
                            "standing damage mark for run {} block {} ({:?})",
                            m.file, m.block, m.check
                        ),
                    });
                }
            }
            Err(e) => {
                vr.findings.push(StoreFinding {
                    file: "DAMAGE".to_string(),
                    offset: 0,
                    detail: format!("corrupt damage mark in state-backed view directory: {e}"),
                });
            }
        }
    }

    let mut decoded_intents = BTreeMap::new();
    let mut prev_intent_settings: Option<Settings> = None;
    for &b in &intent_bounds {
        let iname = intent_file_name(b);
        if let Ok(len) = vdir.open(&iname).and_then(|f| f.len()) {
            vr.bytes_checked = vr.bytes_checked.saturating_add(len);
        }
        match read_intent(vdir, b, Reads::ThroughCache) {
            Ok(intent) => {
                if let Err(e) = zr_state::rule::check_version(intent.settings.rule_version) {
                    vr.findings.push(StoreFinding {
                        file: iname.clone(),
                        offset: 0,
                        detail: format!("unsupported merge rule version: {e}"),
                    });
                }
                if let Err(e) = intent.settings.validate() {
                    vr.findings.push(StoreFinding {
                        file: iname.clone(),
                        offset: 0,
                        detail: format!("invalid checkpoint intent settings: {e}"),
                    });
                }
                if let Some(ref prev) = prev_intent_settings
                    && let Err(e) = prev.compare_allowing_added_tables(&intent.settings)
                {
                    vr.findings.push(StoreFinding {
                        file: iname.clone(),
                        offset: 0,
                        detail: format!("checkpoint intent settings differ from view: {e}"),
                    });
                }
                prev_intent_settings = Some(intent.settings.clone());
                match StateViewMeta::decode(&intent.small) {
                    Some(meta) => {
                        decoded_intents.insert(b, (intent, meta));
                    }
                    None => {
                        vr.findings.push(StoreFinding {
                            file: iname,
                            offset: 0,
                            detail: "checkpoint intent is missing valid ZRVSMETA view metadata"
                                .to_string(),
                        });
                    }
                }
            }
            Err(e) => {
                vr.findings.push(StoreFinding {
                    file: iname,
                    offset: 0,
                    detail: format!("corrupt checkpoint intent: {e}"),
                });
            }
        }
    }

    seal_bounds.sort_unstable();
    let Some(&highest_boundary) = seal_bounds.last() else {
        vr.findings.push(StoreFinding {
            file: "cp.seal".to_string(),
            offset: 0,
            detail: "state-backed view directory has no checkpoint seal".to_string(),
        });
        return Ok(vr);
    };
    vr.generation = Some(highest_boundary);

    let mut verified_runs: BTreeMap<(FileId, u64, [u8; 32]), ()> = BTreeMap::new();
    let mut checked_run_ids = BTreeSet::new();
    let mut prev_seal_settings: Option<Settings> = None;
    let mut highest_pair: Option<(Lsn, StateViewMeta)> = None;

    for b in seal_bounds {
        let sname = seal_file_name(b);
        if let Ok(len) = vdir.open(&sname).and_then(|f| f.len()) {
            vr.bytes_checked = vr.bytes_checked.saturating_add(len);
        }
        let (seal, _) = match read_seal(vdir, b, Reads::ThroughCache) {
            Ok(pair) => pair,
            Err(e) => {
                vr.findings.push(StoreFinding {
                    file: sname,
                    offset: 0,
                    detail: format!("corrupt checkpoint seal: {e}"),
                });
                continue;
            }
        };
        if let Err(e) = zr_state::rule::check_version(seal.settings.rule_version) {
            vr.findings.push(StoreFinding {
                file: sname.clone(),
                offset: 0,
                detail: format!("unsupported merge rule version: {e}"),
            });
        }
        if let Err(e) = seal.settings.validate() {
            vr.findings.push(StoreFinding {
                file: sname.clone(),
                offset: 0,
                detail: format!("invalid checkpoint seal settings: {e}"),
            });
        }
        if let Some(ref prev) = prev_seal_settings
            && let Err(e) = prev.compare_allowing_added_tables(&seal.settings)
        {
            vr.findings.push(StoreFinding {
                file: sname.clone(),
                offset: 0,
                detail: format!("checkpoint seal settings differ from view: {e}"),
            });
        }
        prev_seal_settings = Some(seal.settings.clone());

        match decoded_intents.get(&b) {
            None => {
                vr.findings.push(StoreFinding {
                    file: intent_file_name(b),
                    offset: 0,
                    detail: format!(
                        "missing or unreadable companion intent for seal at boundary {b}"
                    ),
                });
            }
            Some((intent, meta)) => {
                if intent.boundary != seal.boundary || intent.position != seal.position {
                    vr.findings.push(StoreFinding {
                        file: sname.clone(),
                        offset: 0,
                        detail: "companion intent boundary or position does not match seal"
                            .to_string(),
                    });
                }
                if let Err(e) = intent.settings.compare(&seal.settings) {
                    vr.findings.push(StoreFinding {
                        file: sname.clone(),
                        offset: 0,
                        detail: format!("companion intent settings do not match seal: {e}"),
                    });
                }
                if b == highest_boundary {
                    highest_pair = Some((Lsn(seal.position), *meta));
                }
            }
        }

        for sf in &seal.files {
            checked_run_ids.insert(sf.id);
            let key = (sf.id, sf.len, sf.footer_hash);
            if verified_runs.contains_key(&key) {
                continue;
            }
            let rname = sf.id.file_name();
            match vdir.open(&rname).and_then(|f| f.len()) {
                Err(e) => {
                    vr.findings.push(StoreFinding {
                        file: rname,
                        offset: 0,
                        detail: format!("missing or unreadable sealed run file: {e}"),
                    });
                }
                Ok(len) if len != sf.len => {
                    vr.findings.push(StoreFinding {
                        file: rname,
                        offset: 0,
                        detail: format!(
                            "sealed run file length {len} differs from seal's {}",
                            sf.len
                        ),
                    });
                }
                Ok(_) => {
                    let (marks, bytes_read) = verify_run(
                        vdir,
                        sf.id,
                        seal.settings.block_size as usize,
                        seal.settings.parity,
                        Some(&sf.footer_hash),
                        Reads::ThroughCache,
                    );
                    vr.bases_checked = vr.bases_checked.saturating_add(1);
                    vr.bytes_checked = vr.bytes_checked.saturating_add(bytes_read);
                    for m in marks {
                        vr.findings.push(StoreFinding {
                            file: rname.clone(),
                            offset: 0,
                            detail: format!("damaged run block {} ({:?})", m.block, m.check),
                        });
                    }
                }
            }
            verified_runs.insert(key, ());
        }
    }

    let ref_settings = prev_seal_settings.or(prev_intent_settings);
    for id in on_disk_runs {
        if checked_run_ids.contains(&id) {
            continue;
        }
        let rname = id.file_name();
        if let Some(ref settings) = ref_settings {
            let (marks, bytes_read) = verify_run(
                vdir,
                id,
                settings.block_size as usize,
                settings.parity,
                None,
                Reads::ThroughCache,
            );
            vr.bases_checked = vr.bases_checked.saturating_add(1);
            vr.bytes_checked = vr.bytes_checked.saturating_add(bytes_read);
            for m in marks {
                vr.findings.push(StoreFinding {
                    file: rname.clone(),
                    offset: 0,
                    detail: format!("damaged unsealed run block {} ({:?})", m.block, m.check),
                });
            }
        }
    }

    if let Some((seal_cp, meta)) = highest_pair {
        let jc = verify_state_journal_read_only(vdir, meta, seal_cp)?;
        vr.journals_checked = jc.segments_read;
        vr.records_checked = jc.records_read;
        vr.bytes_checked = vr.bytes_checked.saturating_add(jc.bytes_read);
        if let Some(f) = jc.finding {
            vr.findings.push(f);
        }
        if vr.findings.is_empty() {
            vr.checkpoint = Some(jc.last_checkpoint);
        }
    }
    Ok(vr)
}

fn verify_disk_view_dir(vdir: &dyn Dir) -> io::Result<ViewReport> {
    if is_state_disk_view_dir(vdir)? {
        return verify_state_disk_view_dir(vdir);
    }
    let mut vr = ViewReport::default();
    match DiskViewStore::check_dir_read_only(vdir) {
        Ok(cr) => {
            vr.bases_checked = cr.runs_read;
            vr.journals_checked = cr.journal_segments_read;
            vr.records_checked = cr.journal_records_read;
            vr.bytes_checked = cr.total_bytes_read;
            vr.generation = (cr.manifest_generation > 0).then_some(cr.manifest_generation);
            vr.checkpoint = (cr.is_clean() && !cr.already_marked).then_some(cr.checkpoint);
            if cr.already_marked {
                vr.findings.push(StoreFinding {
                    file: "DAMAGE".to_string(),
                    offset: 0,
                    detail: "DAMAGE mark is present".to_string(),
                });
            }
            if let Some(f) = cr.first_finding {
                vr.findings.push(StoreFinding {
                    file: f.file,
                    offset: 0,
                    detail: f.detail,
                });
            }
        }
        Err(e) => {
            if vdir.exists("DAMAGE")? || vdir.exists("DAMAGE.tmp")? {
                vr.findings.push(StoreFinding {
                    file: "DAMAGE".to_string(),
                    offset: 0,
                    detail: "DAMAGE mark is present".to_string(),
                });
            }
            vr.findings.push(StoreFinding {
                file: "MANIFEST".to_string(),
                offset: 0,
                detail: e.to_string(),
            });
        }
    }
    Ok(vr)
}

fn dview_config_from_manifest(
    manifest: &zr_store::dview::manifest::Manifest,
    view_path: &Path,
) -> io::Result<DiskViewConfig> {
    let mut cfg = DiskViewConfig::default();
    cfg.block_bytes = manifest.header.block_bytes as usize;
    cfg.run_bytes = cfg.run_bytes.max(cfg.block_bytes as u64);
    cfg.filter_key = manifest.header.filter_key;
    let mut secret = [0u8; 8];
    secret.copy_from_slice(&manifest.header.journal_secret[..8]);
    cfg.journal_secret = u64::from_le_bytes(secret);
    cfg.partition = manifest.identity.partition;
    cfg.projection = manifest.identity.name.clone();
    cfg.app_version = manifest.identity.app_version.clone();
    cfg.cluster = manifest.identity.cluster;
    cfg.reads_only_through_step = manifest.identity.declared != 0;
    cfg.step_bytes = cfg.step_bytes.max(manifest.header.unit_bytes as usize);
    cfg.cache_bytes = 0;
    cfg.open_files = 0;
    let jdir = view_path.join("journal");
    if let Ok(entries) = fs::read_dir(&jdir) {
        let mut first_len = None;
        for entry in entries {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if entry.file_type()?.is_file() && is_jseg_name(&name) {
                first_len = Some(entry.metadata()?.len());
                break;
            }
        }
        if let Some(seg_bytes) = first_len {
            cfg.journal_segment_bytes = seg_bytes;
            let headroom = 4u64.saturating_mul(u64::from(manifest.header.unit_bytes));
            let max_batch = seg_bytes.saturating_sub(headroom).min(usize::MAX as u64) as usize;
            cfg.max_batch_bytes = cfg.max_batch_bytes.min(max_batch);
        }
    }
    Ok(cfg)
}

fn collect_and_hash_dview_files(
    dst: &mut TargetDir,
    rel_prefix: &str,
    buf: &mut [u8],
) -> io::Result<Vec<ManifestFile>> {
    let view_path = join_rel(&dst.root, rel_prefix);
    let mut out = Vec::new();
    let mut top_names = Vec::new();
    for entry in fs::read_dir(&view_path)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name != LOCK_NAME && entry.file_type()?.is_file() {
            top_names.push(name);
        }
    }
    top_names.sort();
    for name in top_names {
        let rel = format!("{rel_prefix}/{name}");
        dst.note_file(join_rel(&dst.root, &rel));
        out.push(hash_file(&dst.root, &rel, buf)?);
    }
    let jpath = view_path.join("journal");
    match fs::symlink_metadata(&jpath) {
        Ok(m) if m.file_type().is_dir() => {
            dst.ensure_subdir(&format!("{rel_prefix}/journal"))?;
            let mut jnames = Vec::new();
            for entry in fs::read_dir(&jpath)? {
                let entry = entry?;
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                if entry.file_type()?.is_file() {
                    jnames.push(name);
                }
            }
            jnames.sort();
            for name in jnames {
                let rel = format!("{rel_prefix}/journal/{name}");
                dst.note_file(join_rel(&dst.root, &rel));
                out.push(hash_file(&dst.root, &rel, buf)?);
            }
        }
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}/journal is not a directory"),
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(out)
}

fn backup_state_disk_view_dir(
    vsrc: &Path,
    rel_prefix: &str,
    ro: &dyn Dir,
    dst: &mut TargetDir,
    live: bool,
    buf: &mut [u8],
    files: &mut Vec<ManifestFile>,
) -> io::Result<Lsn> {
    use zr_state::checkpoint::{
        CheckpointError, intent_file_name, parse_seal_file_name, read_intent, read_seal,
        seal_file_name,
    };
    use zr_state::run::Reads;

    if !live {
        let vr = verify_state_disk_view_dir(ro)?;
        if !vr.is_clean() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{rel_prefix}/{} is damaged: {}",
                    vr.findings[0].file, vr.findings[0].detail
                ),
            ));
        }
    }
    let max_attempts = if live { 5 } else { 1 };
    for attempt in 0..max_attempts {
        let names = ro.list()?;
        if names
            .iter()
            .any(|n| n == "DAMAGE" || n == "DAMAGE.tmp" || n.ends_with(".damage"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: damage mark is present"),
            ));
        }
        if !live
            && names
                .iter()
                .any(|n| is_state_checkpoint_tmp_name(n) || parse_state_run_tmp_name(n).is_some())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: state-backed view directory has leftover temporary file"),
            ));
        }
        let mut seal_bounds: Vec<u64> = names
            .iter()
            .filter_map(|n| parse_seal_file_name(n))
            .collect();
        seal_bounds.sort_unstable();
        let Some(&boundary) = seal_bounds.last() else {
            if live && attempt + 1 < max_attempts {
                std::thread::yield_now();
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: state-backed disk view has no valid checkpoint seal"),
            ));
        };
        let (seal, _) = match read_seal(ro, boundary, Reads::ThroughCache) {
            Ok(pair) => pair,
            Err(CheckpointError::Io(e)) if live && e.kind() == io::ErrorKind::NotFound => {
                if attempt + 1 < max_attempts {
                    std::thread::yield_now();
                    continue;
                }
                return Err(e);
            }
            Err(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{rel_prefix}/{}: {e}", seal_file_name(boundary)),
                ));
            }
        };
        let intent = match read_intent(ro, boundary, Reads::ThroughCache) {
            Ok(int) => int,
            Err(CheckpointError::Io(e)) if live && e.kind() == io::ErrorKind::NotFound => {
                if attempt + 1 < max_attempts {
                    std::thread::yield_now();
                    continue;
                }
                return Err(e);
            }
            Err(e) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{rel_prefix}/{}: {e}", intent_file_name(boundary)),
                ));
            }
        };
        if zr_state::rule::check_version(seal.settings.rule_version).is_err()
            || zr_state::rule::check_version(intent.settings.rule_version).is_err()
            || seal.settings.validate().is_err()
            || intent.settings.validate().is_err()
            || intent.boundary != seal.boundary
            || intent.position != seal.position
            || intent.settings.compare(&seal.settings).is_err()
            || StateViewMeta::decode(&intent.small).is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{rel_prefix}: checkpoint seal and intent at boundary {boundary} are invalid or mismatched"
                ),
            ));
        }

        let mut to_copy: Vec<String> = Vec::with_capacity(2 + seal.files.len() + 1);
        to_copy.push(intent_file_name(boundary));
        to_copy.push(seal_file_name(boundary));
        for sf in &seal.files {
            to_copy.push(sf.id.file_name());
        }
        if names.iter().any(|n| n == "MARKS_CLEARED") {
            to_copy.push("MARKS_CLEARED".to_string());
        }
        let mut journal_files: Vec<String> = Vec::new();
        let jsrc = vsrc.join("journal");
        match fs::symlink_metadata(&jsrc) {
            Ok(m) if m.file_type().is_dir() => {
                for entry in fs::read_dir(&jsrc)? {
                    let entry = entry?;
                    let Ok(name) = entry.file_name().into_string() else {
                        continue;
                    };
                    if entry.file_type()?.is_file() && is_jseg_name(&name) {
                        journal_files.push(name);
                    }
                }
                journal_files.sort();
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{rel_prefix}/journal is not a directory"),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let mut copied_entries: Vec<ManifestFile> =
            Vec::with_capacity(to_copy.len() + journal_files.len());
        let mut vanished = false;
        for name in &to_copy {
            let rel = format!("{rel_prefix}/{name}");
            match copy_file_hashed(vsrc, name, dst, &rel, buf) {
                Ok(entry) => copied_entries.push(entry),
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => {
                    vanished = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        if !vanished && !journal_files.is_empty() {
            dst.ensure_subdir(&format!("{rel_prefix}/journal"))?;
            for name in &journal_files {
                let src_rel = format!("journal/{name}");
                let dst_rel = format!("{rel_prefix}/journal/{name}");
                match copy_file_hashed(vsrc, &src_rel, dst, &dst_rel, buf) {
                    Ok(entry) => copied_entries.push(entry),
                    Err(e) if live && e.kind() == io::ErrorKind::NotFound => {
                        vanished = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if vanished {
            for entry in &copied_entries {
                let _ = fs::remove_file(join_rel(&dst.root, &entry.path));
            }
            if attempt + 1 < max_attempts {
                std::thread::yield_now();
            }
            continue;
        }

        let dst_view_path = join_rel(&dst.root, rel_prefix);
        let dst_ro = ReadOnlyDir::open(&dst_view_path)?;
        let dst_vr = verify_state_disk_view_dir(&*dst_ro)?;
        if !dst_vr.is_clean() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{rel_prefix}/{} in backup copy is damaged: {}",
                    dst_vr.findings[0].file, dst_vr.findings[0].detail
                ),
            ));
        }
        files.extend(copied_entries);
        return Ok(dst_vr.checkpoint.unwrap_or(Lsn(seal.position)));
    }
    Err(io::Error::other(format!(
        "{rel_prefix}: state-backed disk view checkpoint changed repeatedly during backup; retry"
    )))
}

fn backup_disk_view_dir(
    vsrc: &Path,
    rel_prefix: &str,
    dst: &mut TargetDir,
    live: bool,
    buf: &mut [u8],
    files: &mut Vec<ManifestFile>,
) -> io::Result<Lsn> {
    let ro = ReadOnlyDir::open(vsrc)?;
    if is_state_disk_view_dir(&*ro)? {
        return backup_state_disk_view_dir(vsrc, rel_prefix, &*ro, dst, live, buf, files);
    }
    if !live {
        let cr = DiskViewStore::check_dir_read_only(&*ro).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: disk view check failed: {e}"),
            )
        })?;
        if cr.already_marked {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}/DAMAGE: DAMAGE mark is present"),
            ));
        }
        if let Some(f) = cr.first_finding {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}/{} is damaged: {}", f.file, f.detail),
            ));
        }
    }
    let max_attempts = if live { 5 } else { 1 };
    for attempt in 0..max_attempts {
        let names = ro.list()?;
        if names.iter().any(|n| n == "DAMAGE" || n == "DAMAGE.tmp") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: DAMAGE mark is present"),
            ));
        }
        if !live
            && names
                .iter()
                .any(|n| n.starts_with("MANIFEST-") && n.ends_with(".unsynced"))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: view directory has unsettled manifest (.unsynced)"),
            ));
        }
        let mut manifests: Vec<u64> = names
            .iter()
            .filter_map(|n| zr_store::dview::manifest::parse_manifest_name(n))
            .collect();
        manifests.sort_unstable();
        let Some(&generation) = manifests.last() else {
            let has_artifacts = names.iter().any(|n| {
                zr_store::dview::manifest::is_zero_manifest_name(n)
                    || n.ends_with(".run")
                    || n == "DAMAGE"
                    || n == "DAMAGE.tmp"
            });
            if !has_artifacts {
                return Ok(Lsn::ZERO);
            }
            if live && attempt + 1 < max_attempts {
                std::thread::yield_now();
                continue;
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: disk view has artifacts but no valid manifest"),
            ));
        };
        let mname = zr_store::dview::manifest::manifest_file_name(generation);
        let manifest = match read_dview_manifest(&*ro, generation) {
            Ok(m) => m,
            Err(e) if live && e.kind() == io::ErrorKind::NotFound => {
                if attempt + 1 < max_attempts {
                    std::thread::yield_now();
                    continue;
                }
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let mut to_copy: Vec<String> = Vec::with_capacity(1 + manifest.runs.len() + 1);
        to_copy.push(mname);
        for run in &manifest.runs {
            to_copy.push(zr_store::dview::run::run_file_name(run.meta.header.run));
        }
        if names.iter().any(|n| n == "MARKS_CLEARED") {
            to_copy.push("MARKS_CLEARED".to_string());
        }
        let mut journal_files: Vec<String> = Vec::new();
        let jsrc = vsrc.join("journal");
        match fs::symlink_metadata(&jsrc) {
            Ok(m) if m.file_type().is_dir() => {
                for entry in fs::read_dir(&jsrc)? {
                    let entry = entry?;
                    let Ok(name) = entry.file_name().into_string() else {
                        continue;
                    };
                    if entry.file_type()?.is_file() && is_jseg_name(&name) {
                        journal_files.push(name);
                    }
                }
                journal_files.sort();
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{rel_prefix}/journal is not a directory"),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        let mut copied_entries: Vec<ManifestFile> =
            Vec::with_capacity(to_copy.len() + journal_files.len());
        let mut vanished = false;
        for name in &to_copy {
            let rel = format!("{rel_prefix}/{name}");
            match copy_file_hashed(vsrc, name, dst, &rel, buf) {
                Ok(entry) => copied_entries.push(entry),
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => {
                    vanished = true;
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        if !vanished && !journal_files.is_empty() {
            dst.ensure_subdir(&format!("{rel_prefix}/journal"))?;
            for name in &journal_files {
                let src_rel = format!("journal/{name}");
                let dst_rel = format!("{rel_prefix}/journal/{name}");
                match copy_file_hashed(vsrc, &src_rel, dst, &dst_rel, buf) {
                    Ok(entry) => copied_entries.push(entry),
                    Err(e) if live && e.kind() == io::ErrorKind::NotFound => {
                        vanished = true;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if vanished {
            for entry in &copied_entries {
                let _ = fs::remove_file(join_rel(&dst.root, &entry.path));
            }
            if attempt + 1 < max_attempts {
                std::thread::yield_now();
            }
            continue;
        }

        let dst_view_path = join_rel(&dst.root, rel_prefix);
        let dst_ro = ReadOnlyDir::open(&dst_view_path)?;
        let mut cr = DiskViewStore::check_dir_read_only(&*dst_ro).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: backup copy verification failed: {e}"),
            )
        })?;
        drop(dst_ro);
        if live
            && !cr.already_marked
            && cr
                .first_finding
                .as_ref()
                .is_some_and(|f| f.kind == CheckFileKind::Journal)
        {
            let cfg = dview_config_from_manifest(&manifest, &dst_view_path)?;
            let dst_std = StdDir::open(&dst_view_path, StdOptions::default())?;
            let view = DiskViewStore::open_runs(dst_std, cfg).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{rel_prefix}: failed settling live backup copy: {e}"),
                )
            })?;
            drop(view);
            match fs::remove_file(dst_view_path.join(LOCK_NAME)) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            copied_entries = collect_and_hash_dview_files(dst, rel_prefix, buf)?;
            let dst_ro = ReadOnlyDir::open(&dst_view_path)?;
            cr = DiskViewStore::check_dir_read_only(&*dst_ro).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{rel_prefix}: settled backup copy verification failed: {e}"),
                )
            })?;
        }
        if cr.already_marked {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{rel_prefix}: copied backup has DAMAGE mark"),
            ));
        }
        if let Some(f) = cr.first_finding {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{rel_prefix}/{} in backup copy is damaged: {}",
                    f.file, f.detail
                ),
            ));
        }
        files.extend(copied_entries);
        return Ok(cr.checkpoint);
    }
    Err(io::Error::other(format!(
        "{rel_prefix}: disk view manifest compacted repeatedly during backup; retry"
    )))
}

fn collect_view_dirs(
    dir: &Path,
    label: &str,
    depth: usize,
    out: &mut Vec<(String, PathBuf)>,
) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a directory", dir.display()),
        ));
    }
    let mut has_file_view = false;
    let mut has_disk_view = false;
    let mut subdirs = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let ft = entry.file_type()?;
        if ft.is_file() {
            if name == "view.open"
                || name == "view.unsynced"
                || (name.starts_with("view-")
                    && (name.ends_with(".base")
                        || name.ends_with(".journal")
                        || name.ends_with(".tmp")))
            {
                has_file_view = true;
            }
            if is_disk_view_entry(&name, true, false, &entry.path())? {
                has_disk_view = true;
            }
        } else if ft.is_dir() {
            if is_disk_view_entry(&name, false, true, &entry.path())? {
                has_disk_view = true;
            }
            if depth < MAX_VIEW_DEPTH {
                subdirs.push((name, entry.path()));
            }
        }
    }
    if has_file_view || has_disk_view {
        out.push((label.to_string(), dir.to_path_buf()));
    }
    if has_disk_view {
        return Ok(());
    }
    subdirs.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, path) in subdirs {
        collect_view_dirs(&path, &format!("{label}/{name}"), depth + 1, out)?;
    }
    Ok(())
}

/// Maps a discovered view directory to its owning partition id by inspecting
/// only path components inside `base` (and `base`'s own final directory name
/// when `allow_base_name` is set, never parent directories above `base`),
/// defaulting to partition `0` on a single-partition directory (`partitions == Some(1)`).
fn resolve_view_partition(
    base: &Path,
    view_dir: &Path,
    allow_base_name: bool,
    partitions: Option<u32>,
) -> Option<u32> {
    if let Ok(rel) = view_dir.strip_prefix(base) {
        for comp in rel.components().rev() {
            if let Component::Normal(os) = comp
                && let Some(s) = os.to_str()
                && let Some(id) = parse_partition_dir_name(s)
            {
                return Some(id);
            }
        }
    }
    if allow_base_name
        && let Some(s) = base.file_name().and_then(|n| n.to_str())
        && let Some(id) = parse_partition_dir_name(s)
    {
        return Some(id);
    }
    (partitions == Some(1)).then_some(0)
}

fn parse_partition_line(rest: &str) -> io::Result<PartitionBackup> {
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("manifest: malformed partition line {rest:?}"),
        )
    };
    let w: Vec<&str> = rest.split_whitespace().collect();
    if w.len() == 9
        && w[1] == "kind"
        && w[2] == "single"
        && w[3] == "snapshot"
        && w[5] == "log_first"
        && w[7] == "log_last"
    {
        return Ok(PartitionBackup {
            partition: w[0].parse().map_err(|_| bad())?,
            kind: PartitionKind::Single,
            snapshot: Lsn(w[4].parse().map_err(|_| bad())?),
            log_first: Lsn(w[6].parse().map_err(|_| bad())?),
            log_last: Lsn(w[8].parse().map_err(|_| bad())?),
            base: Lsn::ZERO,
            base_chain_hash: 0,
            store: StoreKind::BatchFiles,
            cluster_id: 0,
        });
    }
    if w.len() == 17
        && w[1] == "kind"
        && w[2] == "replica"
        && w[3] == "snapshot"
        && w[5] == "log_first"
        && w[7] == "log_last"
        && w[9] == "base"
        && w[11] == "base_hash"
        && w[13] == "store"
        && w[15] == "cluster"
    {
        let store = match w[14] {
            "batches" => StoreKind::BatchFiles,
            "segments" => StoreKind::Segments,
            _ => return Err(bad()),
        };
        return Ok(PartitionBackup {
            partition: w[0].parse().map_err(|_| bad())?,
            kind: PartitionKind::Replica,
            snapshot: Lsn(w[4].parse().map_err(|_| bad())?),
            log_first: Lsn(w[6].parse().map_err(|_| bad())?),
            log_last: Lsn(w[8].parse().map_err(|_| bad())?),
            base: Lsn(w[10].parse().map_err(|_| bad())?),
            base_chain_hash: u64::from_str_radix(w[12], 16).map_err(|_| bad())?,
            store,
            cluster_id: w[16].parse().map_err(|_| bad())?,
        });
    }
    Err(bad())
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn routing_label(seed: RoutingSeed, rule: PartitionRule) -> String {
    let base = if seed.is_none() {
        "none".to_string()
    } else {
        format!("siphash-1-3 {:016x}", seed.fingerprint())
    };
    if rule == PartitionRule::WholeKey {
        base
    } else {
        format!("{base} ({rule})")
    }
}

fn store_label(kind: StoreKind) -> &'static str {
    match kind {
        StoreKind::BatchFiles => "batches",
        StoreKind::Segments => "segments",
    }
}

fn format_list(formats: &[u8]) -> String {
    formats
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

fn format_range(first: Option<Lsn>, last: Option<Lsn>) -> String {
    match (first, last) {
        (Some(a), Some(b)) => format!("{}..={}", a.0, b.0),
        _ => "empty".to_string(),
    }
}

fn json_opt_lsn(v: Option<Lsn>) -> String {
    v.map_or_else(|| "null".to_string(), |l| l.0.to_string())
}

fn json_opt_u64(v: Option<u64>) -> String {
    v.map_or_else(|| "null".to_string(), |n| n.to_string())
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom};
    use std::sync::atomic::{AtomicU64, Ordering};
    use zr_core::{ViewBatch, ViewStore};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "zero-rs-dir-tools-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn small_state_view_config(partition: u32, projection: &str) -> DiskViewConfig {
        DiskViewConfig {
            table_bytes: 128 * 1024,
            journal_segment_bytes: 64 * 16 * 1024,
            max_batch_bytes: 256 * 1024,
            block_bytes: 16 * 1024,
            run_bytes: 64 * 1024,
            partition,
            projection: projection.to_string(),
            cache_bytes: 0,
            open_files: 0,
            ..DiskViewConfig::default()
        }
    }

    type StateViewFixture = (Lsn, Vec<(Vec<u8>, Vec<u8>)>);

    fn build_state_view_dir(view_path: &Path) -> StateViewFixture {
        fs::create_dir_all(view_path).unwrap();
        let vdir = StdDir::open(view_path, StdOptions::default()).unwrap();
        let mut view =
            DiskViewStore::open_state(vdir, small_state_view_config(0, "shelf")).unwrap();
        let mut expected = Vec::new();
        let mut puts = Vec::with_capacity(22);
        for i in 0..22u64 {
            let k = format!("k/{i:03}").into_bytes();
            let v = vec![b'a' + (i % 26) as u8; 6_500];
            puts.push((k.clone(), v.clone()));
            expected.push((k, v));
        }
        view.commit(
            &ViewBatch {
                puts,
                deletes: Vec::new(),
            },
            Lsn(22),
        )
        .unwrap();
        let k22 = b"k/022".to_vec();
        let v22 = vec![b'w'; 80];
        view.commit(
            &ViewBatch {
                puts: vec![(k22.clone(), v22.clone())],
                deletes: Vec::new(),
            },
            Lsn(23),
        )
        .unwrap();
        expected.push((k22, v22));
        for _ in 0..64 {
            if view.stats().level_runs.iter().sum::<u64>() >= 1 {
                break;
            }
            if view.step().unwrap() == 0 {
                break;
            }
        }
        assert!(
            view.stats().level_runs.iter().sum::<u64>() >= 1,
            "expected at least one flushed state-backed run"
        );
        let k23 = b"k/023".to_vec();
        let v23 = vec![b'x'; 80];
        let cp = Lsn(24);
        view.commit(
            &ViewBatch {
                puts: vec![(k23.clone(), v23.clone())],
                deletes: Vec::new(),
            },
            cp,
        )
        .unwrap();
        expected.push((k23, v23));
        drop(view);
        (cp, expected)
    }

    fn snapshot_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
        fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let ft = entry.file_type().unwrap();
                if ft.is_dir() {
                    walk(base, &path, out);
                } else if ft.is_file() {
                    let rel = path
                        .strip_prefix(base)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(root, root, &mut out);
        out
    }

    fn copy_tree(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&from, &to);
            } else {
                fs::copy(&from, &to).unwrap();
            }
        }
    }

    fn first_matching(dir: &Path, suffix: &str) -> PathBuf {
        let mut matches: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(suffix))
            })
            .collect();
        matches.sort();
        matches.into_iter().next().unwrap()
    }

    fn flip_byte(path: &Path, offset: u64) {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        let mut b = [0u8; 1];
        file.read_exact(&mut b).unwrap();
        b[0] ^= 0xff;
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&b).unwrap();
        file.sync_all().unwrap();
    }

    #[test]
    fn state_back_is_disk_view_entry_distinguishes_views_from_partition_state() {
        let tmp = TempDir::new("state-detect");
        let state_dir = tmp.path().join("p0000/state");
        let view_dir = tmp.path().join("views/p0000");
        let named_state_view = tmp.path().join("views/p0001/state");
        let ext_view = tmp.path().join("ext-view");
        for d in [&state_dir, &view_dir, &named_state_view, &ext_view] {
            fs::create_dir_all(d).unwrap();
        }
        let valid_id = zr_state::FileId::new(1, 0, 1).unwrap();
        let run_name = valid_id.file_name();
        let stem = run_name.strip_suffix(".run").unwrap();
        let tmp_name = format!("{stem}.tmp");
        let dmg_name = format!("{stem}-00000000.damage");
        let sample_names = [
            "cp-0000000000000001.intent",
            "cp-0000000000000001.seal",
            "cp-0000000000000001.intent.tmp",
            "cp-0000000000000001.seal.tmp",
            run_name.as_str(),
            tmp_name.as_str(),
            dmg_name.as_str(),
        ];
        for name in sample_names {
            assert!(
                !is_disk_view_entry(name, true, false, &state_dir.join(name)).unwrap(),
                "{name} in p0000/state must not be treated as a disk view"
            );
            assert!(
                is_disk_view_entry(name, true, false, &view_dir.join(name)).unwrap(),
                "{name} in views/p0000 must be treated as a disk view"
            );
            assert!(
                is_disk_view_entry(name, true, false, &named_state_view.join(name)).unwrap(),
                "{name} in views/p0001/state must be treated as a disk view"
            );
            assert!(
                is_disk_view_entry(name, true, false, &ext_view.join(name)).unwrap(),
                "{name} in explicit view dir must be treated as a disk view"
            );
            fs::write(state_dir.join(name), b"x").unwrap();
            fs::write(view_dir.join(name), b"x").unwrap();
        }
        assert!(!is_disk_view_dir(&state_dir).unwrap());
        assert!(is_disk_view_dir(&view_dir).unwrap());

        assert!(
            is_disk_view_entry(
                "MANIFEST-00000000000000000001",
                true,
                false,
                &state_dir.join("MANIFEST-00000000000000000001"),
            )
            .unwrap()
        );
        assert!(is_disk_view_entry("DAMAGE", true, false, &state_dir.join("DAMAGE")).unwrap());
    }

    #[test]
    fn state_back_verify_is_read_only_and_detects_corruption() {
        let tmp = TempDir::new("state-verify");
        let view_path = tmp.path().join("views/p0000");
        let (cp, _) = build_state_view_dir(&view_path);
        assert!(is_disk_view_dir(&view_path).unwrap());

        let before = snapshot_tree(&view_path);
        let ro = ReadOnlyDir::open(&view_path).unwrap();
        assert_eq!(read_disk_view_partition(&*ro), Some(0));
        let vr = verify_disk_view_dir(&*ro).unwrap();
        assert!(vr.is_clean(), "unexpected findings: {:?}", vr.findings);
        assert_eq!(vr.checkpoint, Some(cp));
        assert!(vr.generation.is_some());
        assert!(vr.bases_checked >= 1);
        assert!(vr.journals_checked >= 1);
        assert!(vr.records_checked >= 1);
        assert!(vr.bytes_checked > 0);
        assert_eq!(
            snapshot_tree(&view_path),
            before,
            "verify_disk_view_dir mutated state-backed view directory"
        );

        let corrupt_run = tmp.path().join("corrupt-run");
        copy_tree(&view_path, &corrupt_run);
        flip_byte(&first_matching(&corrupt_run, ".run"), 16);
        let snap = snapshot_tree(&corrupt_run);
        let vr = verify_disk_view_dir(&*ReadOnlyDir::open(&corrupt_run).unwrap()).unwrap();
        assert!(!vr.is_clean());
        assert_eq!(vr.checkpoint, None);
        assert_eq!(snapshot_tree(&corrupt_run), snap);

        let corrupt_seal = tmp.path().join("corrupt-seal");
        copy_tree(&view_path, &corrupt_seal);
        flip_byte(&first_matching(&corrupt_seal, ".seal"), 16);
        let snap = snapshot_tree(&corrupt_seal);
        let vr = verify_disk_view_dir(&*ReadOnlyDir::open(&corrupt_seal).unwrap()).unwrap();
        assert!(!vr.is_clean());
        assert_eq!(snapshot_tree(&corrupt_seal), snap);

        let corrupt_intent = tmp.path().join("corrupt-intent");
        copy_tree(&view_path, &corrupt_intent);
        flip_byte(&first_matching(&corrupt_intent, ".intent"), 16);
        let snap = snapshot_tree(&corrupt_intent);
        let vr = verify_disk_view_dir(&*ReadOnlyDir::open(&corrupt_intent).unwrap()).unwrap();
        assert!(!vr.is_clean());
        assert_eq!(snapshot_tree(&corrupt_intent), snap);

        let corrupt_jseg = tmp.path().join("corrupt-jseg");
        copy_tree(&view_path, &corrupt_jseg);
        flip_byte(&first_matching(&corrupt_jseg.join("journal"), ".jseg"), 16);
        let snap = snapshot_tree(&corrupt_jseg);
        let vr = verify_disk_view_dir(&*ReadOnlyDir::open(&corrupt_jseg).unwrap()).unwrap();
        assert!(!vr.is_clean());
        assert_eq!(snapshot_tree(&corrupt_jseg), snap);

        let marked_state = tmp.path().join("marked-state");
        copy_tree(&view_path, &marked_state);
        fs::write(
            marked_state.join("0000000000001000-00000000.damage"),
            b"bad",
        )
        .unwrap();
        let snap = snapshot_tree(&marked_state);
        let vr = verify_disk_view_dir(&*ReadOnlyDir::open(&marked_state).unwrap()).unwrap();
        assert!(!vr.is_clean());
        assert_eq!(snapshot_tree(&marked_state), snap);

        let marked_front = tmp.path().join("marked-front");
        copy_tree(&view_path, &marked_front);
        fs::write(marked_front.join("DAMAGE"), b"bad").unwrap();
        let snap = snapshot_tree(&marked_front);
        let vr = verify_disk_view_dir(&*ReadOnlyDir::open(&marked_front).unwrap()).unwrap();
        assert!(!vr.is_clean());
        assert_eq!(snapshot_tree(&marked_front), snap);
    }

    #[test]
    fn state_back_backup_copies_files_and_reopens_cleanly() {
        let tmp = TempDir::new("state-backup");
        let view_path = tmp.path().join("views/p0000");
        let (cp, expected) = build_state_view_dir(&view_path);
        let src_before = snapshot_tree(&view_path);

        let dst_root = tmp.path().join("bak");
        let mut target = TargetDir::prepare(&dst_root).unwrap();
        let mut buf = vec![0u8; COPY_BUF];
        let mut files = Vec::new();
        let got_cp = backup_view_dir(
            &view_path,
            "views/p0000",
            &mut target,
            false,
            &mut buf,
            &mut files,
        )
        .unwrap();
        assert_eq!(got_cp, cp);
        assert_eq!(snapshot_tree(&view_path), src_before);
        assert!(files.iter().any(|f| f.path.ends_with(".intent")));
        assert!(files.iter().any(|f| f.path.ends_with(".seal")));
        assert!(files.iter().any(|f| f.path.ends_with(".run")));
        assert!(
            files
                .iter()
                .any(|f| f.path.starts_with("views/p0000/journal/") && f.path.ends_with(".jseg"))
        );
        assert!(!files.iter().any(|f| f.path.contains("MANIFEST-")));

        let bak_view = dst_root.join("views/p0000");
        let reopened = DiskViewStore::open_state(
            StdDir::open(&bak_view, StdOptions::default()).unwrap(),
            small_state_view_config(0, "shelf"),
        )
        .unwrap();
        assert_eq!(reopened.checkpoint(), cp);
        let reader = reopened.reader().unwrap();
        for (k, v) in expected {
            assert_eq!(reader.get(&k).unwrap().as_deref(), Some(v.as_slice()));
        }

        let bad_run = tmp.path().join("bad-run");
        copy_tree(&view_path, &bad_run);
        flip_byte(&first_matching(&bad_run, ".run"), 16);
        let mut target_bad = TargetDir::prepare(&tmp.path().join("bak-bad")).unwrap();
        let mut bad_files = Vec::new();
        assert!(
            backup_view_dir(
                &bad_run,
                "views/p0000",
                &mut target_bad,
                false,
                &mut buf,
                &mut bad_files,
            )
            .is_err()
        );

        let bad_mark = tmp.path().join("bad-mark");
        copy_tree(&view_path, &bad_mark);
        fs::write(bad_mark.join("0000000000001000-00000000.damage"), b"bad").unwrap();
        let mut target_mark = TargetDir::prepare(&tmp.path().join("bak-mark")).unwrap();
        let mut mark_files = Vec::new();
        assert!(
            backup_view_dir(
                &bad_mark,
                "views/p0000",
                &mut target_mark,
                false,
                &mut buf,
                &mut mark_files,
            )
            .is_err()
        );
    }

    #[test]
    fn state_back_rejects_non_zrvsmeta_intent_in_views_dir() {
        use zr_state::checkpoint::{write_intent, write_seal};
        use zr_state::listing::{Intent, Seal};
        use zr_state::run::Reads;
        use zr_state::{Settings, TableSettings};

        let tmp = TempDir::new("state-non-meta");
        let view_dir = tmp.path().join("views/p0000");
        fs::create_dir_all(&view_dir).unwrap();
        let dir = StdDir::open(&view_dir, StdOptions::default()).unwrap();
        let settings = Settings {
            tables: vec![TableSettings::records(0)],
            ..Settings::default()
        };
        let intent = Intent {
            settings: settings.clone(),
            boundary: 1,
            position: 5,
            places: Vec::new(),
            merges: Vec::new(),
            files: Vec::new(),
            pieces: Vec::new(),
            small: b"kernel-state-not-view-meta".to_vec(),
        };
        let seal = Seal {
            settings,
            boundary: 1,
            position: 5,
            files: Vec::new(),
        };
        write_intent(&*dir, &intent, Reads::ThroughCache).unwrap();
        write_seal(&*dir, &seal, Reads::ThroughCache).unwrap();

        assert!(is_disk_view_dir(&view_dir).unwrap());
        let ro = ReadOnlyDir::open(&view_dir).unwrap();
        assert_eq!(read_disk_view_partition(&*ro), None);
        let vr = verify_disk_view_dir(&*ro).unwrap();
        assert!(!vr.is_clean());
        assert!(vr.findings.iter().any(|f| f.detail.contains("ZRVSMETA")));

        let mut target = TargetDir::prepare(&tmp.path().join("bak")).unwrap();
        let mut buf = vec![0u8; COPY_BUF];
        let mut files = Vec::new();
        assert!(
            backup_view_dir(
                &view_dir,
                "views/p0000",
                &mut target,
                false,
                &mut buf,
                &mut files,
            )
            .is_err()
        );
    }
}
