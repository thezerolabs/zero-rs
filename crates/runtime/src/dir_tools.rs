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
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use zr_blob::{BlobReport, StreamSha256, verify_blobs};
use zr_core::{Lsn, RoutingSeed};
use zr_io::{Dir, ReadOnlyDir, StdDir, StdOptions};
use zr_store::batches::{batch_of, inspect_batch_file, verify_batches};
use zr_store::segments::{segment_of, verify_segments};
use zr_store::{
    ReplicaLogReport, SnapshotReport, ViewReport, latest_intact_snapshot, verify_snapshots,
    verify_view,
};
use zr_wal::{
    CopyStatus, LogSecret, SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME, StoreKind, SuperblockReport,
    SuperblockState, WalReport, list_segments, mark_superblock_recovering, read_segment_header,
    scan_copied_segment, verify_superblock, verify_wal,
};

use crate::storage::read_partitions_file;

const COPY_BUF: usize = 64 * 1024;
const MANIFEST_NAME: &str = "manifest";
const MANIFEST_TMP: &str = "manifest.tmp";
const MANIFEST_HEADER: &str = "ZRBK 1";
const MAX_MANIFEST_BYTES: u64 = 64 << 20;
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
pub struct NamedViewReport {
    /// Relative path or label of the view directory.
    pub label: String,
    /// View store verification summary.
    pub report: ViewReport,
}

/// Complete read-only verification report returned by [`verify_dir`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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
        Ok(Some((count, seed))) => {
            if count == 0 {
                report.findings.push(DirFinding::new(
                    PARTITIONS_NAME,
                    0,
                    "partitions metadata records 0 partitions",
                ));
            } else {
                report.partitions = Some(count);
                report.routing = Some(routing_label(seed));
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

    let mut to_check = BTreeSet::new();
    if let Some(count) = report.partitions {
        for id in 0..count {
            to_check.insert(id);
        }
        for &id in &discovered_parts {
            if id >= count {
                report.findings.push(DirFinding::new(
                    format!("p{id:04}"),
                    0,
                    format!("unexpected partition directory (configured count is {count})"),
                ));
                to_check.insert(id);
            }
        }
    } else {
        to_check.extend(&discovered_parts);
    }

    for id in to_check {
        let pname = format!("p{id:04}");
        let Some(pdir) = ro_root.open_subdir(&pname)? else {
            report
                .findings
                .push(DirFinding::new(pname, 0, "partition directory is missing"));
            continue;
        };

        let wal_dir = pdir.open_subdir("log")?;
        let snap_dir = pdir.open_subdir("snap")?;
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

        // Ensure an intact snapshot covers any released log prefix.
        if let Some(wr) = &wal
            && let Some(first) = wr.first_lsn
            && first.0 > 1
        {
            let covered = snapshots
                .as_ref()
                .is_some_and(|sr| sr.positions.iter().any(|&p| p >= first.0 - 1));
            if !covered {
                report.findings.push(DirFinding::new(
                    format!("{pname}/snap"),
                    0,
                    format!(
                        "no intact snapshot covers released log prefix (log starts at position {})",
                        first.0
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
                && let Some(sr) = &rsnap
                && sr.latest.is_none_or(|l| l.0 < st.base.0)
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
    let mut view_dirs = Vec::new();
    let embedded_views = root.join("views");
    match fs::symlink_metadata(&embedded_views) {
        Ok(m) if m.file_type().is_dir() => {
            collect_view_dirs(&embedded_views, "views", 0, &mut view_dirs)?;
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
        let before = view_dirs.len();
        collect_view_dirs(vpath, &label, 0, &mut view_dirs)?;
        if view_dirs.len() == before {
            // Verify explicitly named empty view dir as well.
            let _ = ReadOnlyDir::open(vpath)?;
            view_dirs.push((label, vpath.clone()));
        }
    }
    view_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    for (label, path) in view_dirs {
        let vdir = ReadOnlyDir::open(&path)?;
        let vr = verify_view(&*vdir)?;
        for f in &vr.findings {
            report.findings.push(DirFinding::new(
                format!("{label}/{}", f.file),
                f.offset,
                f.detail.clone(),
            ));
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

        let mut lines = body.lines();
        if lines.next() != Some(MANIFEST_HEADER) {
            return Err(bad("unsupported or missing header (expected `ZRBK 1`)"));
        }
        let mut partitions = None;
        let mut routing = None;
        let mut live = None;
        let mut partition_entries = Vec::new();
        let mut files = Vec::new();
        let mut seen_paths = BTreeSet::new();

        for line in lines {
            if let Some(rest) = line.strip_prefix("partitions ") {
                let n: u32 = rest.parse().map_err(|_| bad("invalid partition count"))?;
                if n == 0 {
                    return Err(bad("partition count must be at least 1"));
                }
                partitions = Some(n);
            } else if let Some(rest) = line.strip_prefix("routing ") {
                if rest.is_empty() {
                    return Err(bad("empty routing line"));
                }
                routing = Some(rest.to_string());
            } else if let Some(rest) = line.strip_prefix("mode ") {
                live = Some(match rest {
                    "live" => true,
                    "stopped" => false,
                    _ => return Err(bad("unknown backup mode")),
                });
            } else if let Some(rest) = line.strip_prefix("partition ") {
                partition_entries.push(parse_partition_line(rest)?);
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

    /// Total bytes across all copied data files in the manifest.
    pub fn total_bytes(&self) -> u64 {
        self.files.iter().map(|f| f.len).sum()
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
    let ro = ReadOnlyDir::open(path)?;
    let (partition, log_dir) = if ro.exists(PARTITIONS_NAME)? {
        if StdDir::is_locked(path, LOCK_NAME)? {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "directory is locked by a running node; stop the node first",
            ));
        }
        let part = opts.partition.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "pass --partition N when running drop-prepared-above-gap on a data directory",
            )
        })?;
        let candidate = path.join(format!("p{part:04}")).join("log");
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
        (None, path.to_path_buf())
    };

    let dir = StdDir::open(&log_dir, StdOptions::default())?;
    let removed_segments = zr_wal::drop_prepared_above_gap(&*dir)?;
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
/// [`Handle::backup`](crate::Handle::backup)). Refuses to write into a
/// non-empty `dst`.
pub fn backup_dir(src: &Path, dst: &Path, opts: &BackupOptions) -> io::Result<BackupManifest> {
    let ro_src = ReadOnlyDir::open(src)?;
    if !opts.allow_live && StdDir::is_locked(src, LOCK_NAME)? {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "source directory is locked by a running node; stop the node or acquire a release \
             hold and pass --live",
        ));
    }

    ensure_distinct_paths(src, dst)?;
    let mut staging = TargetDir::prepare(dst)?;
    let result = backup_into(src, &ro_src, &mut staging, opts);
    match result {
        Ok(manifest) => {
            staging.sync_all_dirs()?;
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
    let Some((count, seed)) = read_partitions_file(ro_src).map_err(|e| {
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
    let routing = routing_label(seed);
    let mut buf = vec![0u8; COPY_BUF];
    let mut files = Vec::new();
    let mut partition_entries = Vec::new();

    files.push(copy_file_hashed(
        &src.join(PARTITIONS_NAME),
        dst,
        PARTITIONS_NAME,
        &mut buf,
    )?);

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
            let entry = backup_single_partition(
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

    // Views: embedded `<src>/views` and any explicit `--view` directories.
    let embedded_views = src.join("views");
    match fs::symlink_metadata(&embedded_views) {
        Ok(m) if m.file_type().is_dir() => {
            let mut vdirs = Vec::new();
            collect_view_dirs(&embedded_views, "views", 0, &mut vdirs)?;
            for (rel, vpath) in vdirs {
                backup_view_dir(&vpath, &rel, dst, opts.allow_live, &mut buf, &mut files)?;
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
            backup_view_dir(&dir_path, &rel, dst, opts.allow_live, &mut buf, &mut files)?;
        }
    }

    files.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = BackupManifest {
        partitions: count,
        routing,
        live: opts.allow_live,
        partition_entries,
        files,
    };
    let encoded = manifest.encode();
    let tmp_path = dst.root.join(MANIFEST_TMP);
    let mut mf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)?;
    mf.write_all(encoded.as_bytes())?;
    mf.sync_all()?;
    drop(mf);
    fs::rename(&tmp_path, dst.root.join(MANIFEST_NAME))?;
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
        let snap_src_root = src.join(pname).join("snap");
        let attempts = if live { 3 } else { 1 };
        let mut picked = None;
        for _ in 0..attempts {
            let Some((lsn, name)) = latest_intact_snapshot(&*sdir)? else {
                break;
            };
            let full = snap_src_root.join(&name);
            match fs::File::open(&full) {
                Ok(file) => {
                    picked = Some((lsn, name, file));
                    break;
                }
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
        if let Some((lsn, name, file)) = picked {
            let rel = format!("{pname}/snap/{name}");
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
            snap_lsn = lsn;
        }
    }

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

    let mut headed = Vec::new();
    for (seq, name) in list_segments(&*ldir)? {
        let file = match ldir.open(&name) {
            Ok(f) => f,
            Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if let Some(summary) = read_segment_header(&*file, seq)? {
            headed.push((summary, name));
        }
    }
    if headed.is_empty() {
        return Ok(PartitionBackup {
            partition,
            kind: PartitionKind::Single,
            snapshot: snap_lsn,
            log_first: Lsn::ZERO,
            log_last: snap_lsn,
            base: Lsn::ZERO,
            base_chain_hash: 0,
            store: StoreKind::BatchFiles,
            cluster_id: 0,
        });
    }

    // Keep only segments starting from the snapshot position (same boundary as release_before).
    let mut start_idx = 0;
    if snap_lsn.0 > 0 {
        while start_idx + 1 < headed.len() && headed[start_idx + 1].0.first.0 <= snap_lsn.0 + 1 {
            start_idx += 1;
        }
    }
    let keep = &headed[start_idx..];

    let log_dst_path = dst.ensure_subdir(&format!("{pname}/log"))?;
    let dst_std_log = StdDir::open(&log_dst_path, StdOptions::default())?;
    let log_src_path = src.join(pname).join("log");

    let mut prev: Option<(Lsn, u8, u64)> = None;
    let mut secret: Option<LogSecret> = None;
    let mut log_first: Option<Lsn> = None;
    let mut log_last: Option<Lsn> = None;

    for (idx, (summary, name)) in keep.iter().enumerate() {
        let is_last = idx + 1 == keep.len();
        let rel = format!("{pname}/log/{name}");
        let mut entry = copy_file_hashed(&log_src_path.join(name), dst, &rel, buf)?;

        let mut dst_file = dst_std_log.open(name)?;
        let scanned = match scan_copied_segment(&mut *dst_file, summary.seq, prev, secret, live) {
            Ok(s) => s,
            Err(e) if live && !is_last => {
                // Segment may have finished rolling right while we copied; re-copy once sealed.
                drop(dst_file);
                entry = overwrite_file_hashed(
                    &log_src_path.join(name),
                    &dst.root.join(&rel),
                    &rel,
                    buf,
                )?;
                dst_file = dst_std_log.open(name)?;
                scan_copied_segment(&mut *dst_file, summary.seq, prev, secret, false)
                    .map_err(|_| e)?
            }
            Err(e) => return Err(e),
        };

        // If a non-last segment was copied before its final live batches rolled into keep[idx + 1],
        // re-copy it once (now sealed), or stop cleanly here if it already covers snap_lsn.
        let mut final_scanned = scanned;
        if live && !is_last {
            let next_first = keep[idx + 1].0.first;
            let got_next = final_scanned
                .last_lsn
                .map_or(final_scanned.header_first, |l| Lsn(l.0 + 1));
            if got_next < next_first {
                drop(dst_file);
                entry = overwrite_file_hashed(
                    &log_src_path.join(name),
                    &dst.root.join(&rel),
                    &rel,
                    buf,
                )?;
                let mut retry_file = dst_std_log.open(name)?;
                final_scanned =
                    scan_copied_segment(&mut *retry_file, summary.seq, prev, secret, true)?;
                if final_scanned.trimmed {
                    retry_file.sync()?;
                    drop(retry_file);
                    entry = hash_file(&dst.root.join(&rel), &rel, buf)?;
                } else {
                    retry_file.sync()?;
                    drop(retry_file);
                }
                let got_after = final_scanned
                    .last_lsn
                    .map_or(final_scanned.header_first, |l| Lsn(l.0 + 1));
                if let Some(l) = final_scanned.last_lsn {
                    if log_first.is_none() {
                        log_first = Some(final_scanned.header_first);
                    }
                    log_last = Some(l);
                }
                files.push(entry);
                if got_after < next_first {
                    // Stop at this consistent segment prefix.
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
            entry = hash_file(&dst.root.join(&rel), &rel, buf)?;
        } else {
            drop(dst_file);
        }

        if let Some(l) = final_scanned.last_lsn {
            if log_first.is_none() {
                log_first = Some(final_scanned.header_first);
            }
            log_last = Some(l);
        }
        let next_lsn = final_scanned
            .last_lsn
            .map_or(final_scanned.header_first, |l| Lsn(l.0 + 1));
        prev = Some((next_lsn, final_scanned.format, final_scanned.end_chain_hash));
        if secret.is_none() {
            secret = final_scanned.secret;
        }
        files.push(entry);
    }

    if snap_lsn.0 > 0 {
        if let Some(first) = log_first
            && first.0 > snap_lsn.0 + 1
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{pname}: log starts at {}, past snapshot {} (was release hold active?)",
                    first.0, snap_lsn.0
                ),
            ));
        }
        let effective_last = log_last.unwrap_or(snap_lsn);
        if effective_last.0 < snap_lsn.0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{pname}: copied log ends at {}, before snapshot {}",
                    effective_last.0, snap_lsn.0
                ),
            ));
        }
    }

    Ok(PartitionBackup {
        partition,
        kind: PartitionKind::Single,
        snapshot: snap_lsn,
        log_first: log_first.unwrap_or(Lsn::ZERO),
        log_last: log_last.unwrap_or(snap_lsn),
        base: Lsn::ZERO,
        base_chain_hash: 0,
        store: StoreKind::BatchFiles,
        cluster_id: 0,
    })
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

    // Inspect and copy superblock file(s).
    let meta_src = src.join(pname).join("replica").join("meta");
    let attempts = if live { 3 } else { 1 };
    let mut chosen: Option<(SuperblockReport, SuperblockState, StoreKind)> = None;
    for _ in 0..attempts {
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
        if let Some((_, generation, st, kind)) = sbr.active
            && generation > 0
        {
            chosen = Some((sbr, st, kind));
            break;
        }
    }
    let (sbr, sb_state, store_kind) = chosen.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{pname}/replica/meta has no intact superblock copy"),
        )
    })?;

    let copy_names = [SUPERBLOCK_NAME, SUPERBLOCK_TWIN_NAME];
    for (slot, cname) in copy_names.iter().enumerate() {
        if matches!(sbr.copies[slot], CopyStatus::Whole { .. }) {
            let rel = format!("{pname}/replica/meta/{cname}");
            files.push(copy_file_hashed(&meta_src.join(cname), dst, &rel, buf)?);
        }
    }
    // Verify at least one copied superblock file is whole in dst.
    let dst_meta_ro = ReadOnlyDir::open(dst.root.join(pname).join("replica").join("meta"))?;
    let dst_sbr = verify_superblock(&*dst_meta_ro)?;
    if dst_sbr.active.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{pname}/replica/meta changed while copying"),
        ));
    }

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
        let snap_src = src.join(pname).join("replica").join("snap");
        let mut picked = None;
        for _ in 0..attempts {
            let Some((lsn, name)) = latest_intact_snapshot(&*sdir)? else {
                break;
            };
            match fs::File::open(snap_src.join(&name)) {
                Ok(f) => {
                    picked = Some((lsn, name, f));
                    break;
                }
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
        if let Some((lsn, name, file)) = picked {
            let rel = format!("{pname}/replica/snap/{name}");
            files.push(copy_open_file_hashed(file, dst, &rel, buf)?);
            snap_lsn = lsn;
        }
    }

    let bdir = rdir.open_subdir("batches")?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{pname}/replica/batches directory is missing"),
        )
    })?;
    let batch_src = src.join(pname).join("replica").join("batches");
    let _ = dst.ensure_subdir(&format!("{pname}/replica/batches"))?;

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
            let mut batch_names: Vec<(u64, String)> = bdir
                .list()?
                .into_iter()
                .filter_map(|n| batch_of(&n).map(|f| (f, n)))
                .filter(|(f, _)| *f > sb_state.base.0)
                .collect();
            batch_names.sort_unstable();

            let mut contiguous = Vec::new();
            let mut expect_first = sb_state.base.0 + 1;
            let mut expect_parent = sb_state.base_chain_hash;
            for (first, name) in batch_names {
                if first != expect_first {
                    if live {
                        break;
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{pname}/replica/batches: missing batch at {expect_first}"),
                    ));
                }
                let file = match bdir.open(&name) {
                    Ok(f) => f,
                    Err(e) if live && e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e),
                };
                match inspect_batch_file(&*file, first)? {
                    Ok(h) if h.parent == expect_parent => {
                        let last = h.first.0 + u64::from(h.count) - 1;
                        let hash = h.hash();
                        contiguous.push((name, h.first, Lsn(last), hash));
                        expect_first = last + 1;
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
                for (idx, (_, _, last, hash)) in contiguous.iter().enumerate() {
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
            for (name, _, _, _) in retained {
                let rel = format!("{pname}/replica/batches/{name}");
                files.push(copy_file_hashed(&batch_src.join(name), dst, &rel, buf)?);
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
            let lr = verify_segments(&*bdir, Some(&sb_state))?;
            if !live && !lr.is_clean() {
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
            for (_, name) in segs {
                let rel = format!("{pname}/replica/batches/{name}");
                files.push(copy_file_hashed(&batch_src.join(&name), dst, &rel, buf)?);
            }
            Ok(PartitionBackup {
                partition,
                kind: PartitionKind::Replica,
                snapshot: snap_lsn,
                log_first: lr.first_lsn.unwrap_or(Lsn::ZERO),
                log_last: lr.last_lsn.unwrap_or(sb_state.base),
                base: sb_state.base,
                base_chain_hash: sb_state.base_chain_hash,
                store: StoreKind::Segments,
                cluster_id: sb_state.cluster_id,
            })
        }
    }
}

fn backup_blobs(
    bsrc: &Path,
    dst: &mut TargetDir,
    live: bool,
    keyed: bool,
    buf: &mut [u8],
    files: &mut Vec<ManifestFile>,
) -> io::Result<()> {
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
            match copy_file_hashed(&bsrc.join(&name), dst, &rel, buf) {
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
            let rel = format!("blobs/{sname}/{name}");
            match copy_file_hashed(&bsrc.join(&sname).join(&name), dst, &rel, buf) {
                Ok(entry) => files.push(entry),
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

fn backup_view_dir(
    vsrc: &Path,
    rel_prefix: &str,
    dst: &mut TargetDir,
    live: bool,
    buf: &mut [u8],
    files: &mut Vec<ManifestFile>,
) -> io::Result<()> {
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
    let mut names = ro.list()?;
    names.sort_unstable();
    for name in names {
        if name.starts_with("view-") && (name.ends_with(".base") || name.ends_with(".journal")) {
            let rel = format!("{rel_prefix}/{name}");
            match copy_file_hashed(&vsrc.join(&name), dst, &rel, buf) {
                Ok(entry) => files.push(entry),
                Err(e) if live && e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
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
    let manifest_path = backup.join(MANIFEST_NAME);
    let mmeta = fs::symlink_metadata(&manifest_path)?;
    if !mmeta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "backup manifest is not a regular file",
        ));
    }
    if mmeta.len() > MAX_MANIFEST_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "backup manifest is {} bytes, exceeding limit of {MAX_MANIFEST_BYTES}",
                mmeta.len()
            ),
        ));
    }
    let manifest_text = fs::read_to_string(&manifest_path)?;
    let manifest = BackupManifest::decode(&manifest_text)?;

    ensure_distinct_paths(backup, dst)?;

    // Pre-validate every source path before touching `dst`.
    for f in &manifest.files {
        validate_rel_path(&f.path)?;
        let src_file = join_rel(backup, &f.path);
        let meta = fs::symlink_metadata(&src_file).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("backup file {} is missing or unreadable: {e}", f.path),
            )
        })?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("backup entry {} is not a regular file", f.path),
            ));
        }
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
            let src_file = join_rel(backup, &f.path);
            let copied = copy_file_hashed(&src_file, &mut staging, &f.path, &mut buf)?;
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
            bytes_restored += copied.len;
        }

        // Ensure empty partition directories expected by partitions exist and reseal
        // every replicated partition's superblock with `recovering = true`.
        let mut replicas_marked = Vec::new();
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
        // Also scan for any restored `p<NNNN>/replica/meta` directory even if omitted
        // from partition_entries, so a replicated superblock can never come back active.
        for id in 0..manifest.partitions {
            let rel_meta = format!("p{id:04}/replica/meta");
            let meta_path = staging.root.join(&rel_meta);
            if fs::symlink_metadata(&meta_path).is_ok_and(|m| m.file_type().is_dir()) {
                let meta_dir = StdDir::open(&meta_path, StdOptions::default())?;
                let override_base = replica_bases.get(&id).copied();
                mark_superblock_recovering(meta_dir, override_base).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("failed to mark {rel_meta} superblock as recovering: {e}"),
                    )
                })?;
                replicas_marked.push(id);
            }
        }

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
/// directory on success and cleaning up on failure.
struct TargetDir {
    root: PathBuf,
    created_root: bool,
    created_dirs: BTreeSet<PathBuf>,
}

impl TargetDir {
    fn prepare(dst: &Path) -> io::Result<Self> {
        match fs::symlink_metadata(dst) {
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
                if fs::read_dir(dst)?.next().is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        format!(
                            "destination directory {} is not empty; refusing to overwrite",
                            dst.display()
                        ),
                    ));
                }
                Ok(Self {
                    root: dst.to_path_buf(),
                    created_root: false,
                    created_dirs: BTreeSet::new(),
                })
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir_all(dst)?;
                Ok(Self {
                    root: dst.to_path_buf(),
                    created_root: true,
                    created_dirs: BTreeSet::new(),
                })
            }
            Err(e) => Err(e),
        }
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

    fn sync_all_dirs(&self) -> io::Result<()> {
        let mut dirs: Vec<&PathBuf> = self.created_dirs.iter().collect();
        dirs.sort_by_key(|d| std::cmp::Reverse(d.as_os_str().len()));
        for d in dirs {
            sync_dir_path(d)?;
        }
        sync_dir_path(&self.root)?;
        if self.created_root
            && let Some(parent) = self.root.parent()
            && !parent.as_os_str().is_empty()
        {
            sync_dir_path(parent)?;
        }
        Ok(())
    }

    fn rollback(&self) {
        if self.created_root {
            let _ = fs::remove_dir_all(&self.root);
        } else if let Ok(entries) = fs::read_dir(&self.root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    let _ = fs::remove_dir_all(p);
                } else {
                    let _ = fs::remove_file(p);
                }
            }
        }
    }
}

fn sync_dir_path(path: &Path) -> io::Result<()> {
    let dir = fs::File::open(path)?;
    dir.sync_all()
}

fn copy_file_hashed(
    src_path: &Path,
    dst: &mut TargetDir,
    rel: &str,
    buf: &mut [u8],
) -> io::Result<ManifestFile> {
    let meta = fs::symlink_metadata(src_path)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not a regular file", src_path.display()),
        ));
    }
    let src_file = fs::File::open(src_path)?;
    copy_open_file_hashed(src_file, dst, rel, buf)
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
        total += n as u64;
    }
    out.sync_all()?;
    Ok(ManifestFile {
        path: rel.to_string(),
        len: total,
        sha256: hasher.finish_hex(),
    })
}

fn overwrite_file_hashed(
    src_path: &Path,
    dst_path: &Path,
    rel: &str,
    buf: &mut [u8],
) -> io::Result<ManifestFile> {
    let mut src_file = fs::File::open(src_path)?;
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
        total += n as u64;
    }
    out.sync_all()?;
    Ok(ManifestFile {
        path: rel.to_string(),
        len: total,
        sha256: hasher.finish_hex(),
    })
}

fn hash_file(path: &Path, rel: &str, buf: &mut [u8]) -> io::Result<ManifestFile> {
    let mut file = fs::File::open(path)?;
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
        total += n as u64;
    }
    Ok(ManifestFile {
        path: rel.to_string(),
        len: total,
        sha256: hasher.finish_hex(),
    })
}

fn ensure_distinct_paths(src: &Path, dst: &Path) -> io::Result<()> {
    let src_canon = fs::canonicalize(src)?;
    if let Ok(dst_canon) = fs::canonicalize(dst)
        && (dst_canon == src_canon || dst_canon.starts_with(&src_canon))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "destination directory cannot be the same as or inside the source directory",
        ));
    }
    if let Some(parent) = dst.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(parent_canon) = fs::canonicalize(parent)
        && let Some(leaf) = dst.file_name()
    {
        let resolved = parent_canon.join(leaf);
        if resolved == src_canon || resolved.starts_with(&src_canon) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "destination directory cannot be the same as or inside the source directory",
            ));
        }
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
    let mut has_view_files = false;
    let mut subdirs = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let ft = entry.file_type()?;
        if ft.is_file() {
            if name == "view.open"
                || (name.starts_with("view-")
                    && (name.ends_with(".base")
                        || name.ends_with(".journal")
                        || name.ends_with(".tmp")))
            {
                has_view_files = true;
            }
        } else if ft.is_dir() && depth < MAX_VIEW_DEPTH {
            subdirs.push((name, entry.path()));
        }
    }
    if has_view_files {
        out.push((label.to_string(), dir.to_path_buf()));
    }
    subdirs.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, path) in subdirs {
        collect_view_dirs(&path, &format!("{label}/{name}"), depth + 1, out)?;
    }
    Ok(())
}

fn parse_partition_dir_name(name: &str) -> Option<u32> {
    let digits = name.strip_prefix('p')?;
    if digits.len() < 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id: u32 = digits.parse().ok()?;
    (format!("p{id:04}") == name).then_some(id)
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

fn routing_label(seed: RoutingSeed) -> String {
    if seed.is_none() {
        "none".to_string()
    } else {
        format!("siphash-1-3 {:016x}", seed.fingerprint())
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
