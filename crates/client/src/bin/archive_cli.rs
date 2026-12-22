//! Offline `zr-ctl archive` operator commands: `verify`, `head`, `compare`,
//! `restore`, and `rebuild`.
//!
//! All source archive and `--second-copy` reads go strictly through
//! [`zr_io::ReadOnlyDir`] / [`zr_archive::DirSecondCopy::open_read_only`] and
//! [`zr_archive`] decoders/verifiers so inspecting, comparing, restoring, or
//! rebuilding never creates files in source directories, modifies
//! `manifest.zrm`, or removes leftover `*.part`, `manifest.tmp`, or orphan
//! `seg-*.zra` files.
//!
//! Exit codes match `zr-ctl` conventions:
//! - `0`: clean / healthy / command succeeded (`compare`: `equal`, `ahead`, or `behind`).
//! - `1`: damaged, missing, corrupt manifest/segment, orphan `.zra`, unfilled
//!   gaps (unless `--allow-gaps`), identity/policy mismatch, `compare`
//!   `diverged`, `restore` refusal (gap, damage, remote-only segment without
//!   `--second-copy`, or existing output without `--force`), or `rebuild`
//!   refusal (non-empty target, gaps without `--allow-gaps`, or corruption).
//! - `2`: invalid command line.
//! - `3`: filesystem I/O error opening directories or writing/syncing output.

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use zr_archive::{
    Archive, ArchiveError, ArchiveHead, DamageKind, DamageSpan, DirSecondCopy, GENESIS_DIGEST,
    HeadComparison, MANIFEST_FILE, MANIFEST_PAGE_MAX_SEGMENTS, MANIFEST_PAGE_TMP, MANIFEST_TMP,
    MAX_MANIFEST_BYTES, Manifest, PART_EXT, RECORD_HEADER_LEN, RebuildConfig, SEGMENT_EXT,
    SEGMENT_PREFIX, STREAM_READ_BUF_LEN, SecondCopy, SecondCopyKey, SegmentMeta, VerifiedSegment,
    compare_heads, decode_manifest, encode_record_header, hex_digest,
    parse_manifest_page_file_name, read_dir_manifest_page, read_segment_records_from_bytes,
    segment_file_name, stream_verified_file_records, verify_dir_manifest_pages,
    verify_segment_bytes, verify_segment_file, verify_segment_file_with_buf,
};
use zr_core::{Lsn, PartitionId};
use zr_io::{Dir, File, ReadOnlyDir, StdDir, StdOptions};

/// Clean / healthy / succeeded.
pub(crate) const EXIT_OK: i32 = 0;
/// Damaged, corrupt, gapped (without `--allow-gaps`), diverged, or refused.
pub(crate) const EXIT_UNWELL: i32 = 1;
/// Invalid command-line flags or arguments.
pub(crate) const EXIT_USAGE: i32 = 2;
/// Underlying filesystem I/O error.
pub(crate) const EXIT_IO: i32 = 3;

const ARCHIVE_USAGE: &str = "\
usage: zr-ctl [--json] archive verify --dir <PATH> [--second-copy <PATH>]
              [--partition <N>] [--incarnation <N>]
              [--max-segment-bytes <N>] [--max-segment-age-ms <N>]
              [--allow-gaps] [--json]
       zr-ctl [--json] archive head --dir <PATH> [--json]
       zr-ctl [--json] archive compare --a <DIR_A> --b <DIR_B> [--json]
       zr-ctl [--json] archive restore --dir <PATH> [--second-copy <PATH>]
              --from <LSN> [--to <LSN>] --out <FILE> [--force] [--allow-short] [--json]
       zr-ctl [--json] archive rebuild --second-copy <PATH> --dir <PATH>
              --partition <N> [--hydrate] [--allow-gaps] [--json]";

const ARCHIVE_HELP: &str = "\
zr-ctl archive: inspect, verify, compare, restore, and rebuild a partition archive directory.

All source archive and --second-copy reads open directories strictly read-only and never
mutate manifest.zrm or delete leftover *.part, manifest.tmp, or orphan seg-*.zra files.

commands:
  verify   stream-verify every local (and with --second-copy, evicted remote) closed
           segment SHA-256 and chain link, checking for gaps and orphan files
  head     print the manifest chain head, wholeness, log_floor, and local_bytes
  compare  compare chain heads of two partition archive directories
  restore  stream verified records in [from, to] to a length-prefixed LE binary
           file (u64 lsn, u64 timestamp_ns, u32 payload_len, payload); fails if
           the archive ends before the requested range unless --allow-short is set
  rebuild  rebuild manifest.zrm (plus mpage-*.zrm and optionally .zra files with
           --hydrate) into an empty --dir from --second-copy alone

exit status:
  0  ok / clean (compare: equal, ahead, or behind)
  1  damaged, corrupt, gap (without --allow-gaps), orphan .zra, diverged, or refused
  2  wrong command line
  3  I/O error
";

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

enum Command {
    Help,
    Verify(VerifyArgs),
    Head { dir: PathBuf, json: bool },
    Compare { a: PathBuf, b: PathBuf, json: bool },
    Restore(RestoreArgs),
    Rebuild(RebuildArgs),
}

struct VerifyArgs {
    dir: PathBuf,
    second_copy: Option<PathBuf>,
    partition: Option<PartitionId>,
    incarnation: Option<u64>,
    max_segment_bytes: Option<u64>,
    max_segment_age_ns: Option<u64>,
    allow_gaps: bool,
    json: bool,
}

struct RestoreArgs {
    dir: PathBuf,
    second_copy: Option<PathBuf>,
    from: Lsn,
    to: Option<Lsn>,
    out: PathBuf,
    force: bool,
    allow_short: bool,
    json: bool,
}

struct RebuildArgs {
    second_copy: PathBuf,
    dir: PathBuf,
    partition: PartitionId,
    hydrate: bool,
    allow_gaps: bool,
    json: bool,
}

enum LoadError {
    Io(String),
    Corrupt(String),
}

impl LoadError {
    fn exit_code(&self) -> i32 {
        match self {
            LoadError::Io(_) => EXIT_IO,
            LoadError::Corrupt(_) => EXIT_UNWELL,
        }
    }

    fn message(&self) -> &str {
        match self {
            LoadError::Io(msg) | LoadError::Corrupt(msg) => msg,
        }
    }
}

struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        TempFileGuard { path: Some(path) }
    }

    fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn defuse(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

struct VerifySummary {
    head: ArchiveHead,
    generation: u64,
    log_floor: Lsn,
    local_bytes: u64,
    segments_checked: usize,
    bytes_checked: u64,
    remote_only_unchecked: usize,
    orphans: Vec<String>,
    staging_files: Vec<String>,
    damage: Vec<DamageSpan>,
    allow_gaps: bool,
    ok: bool,
}

/// Entry point for `zr-ctl archive ...`.
pub(crate) fn run(
    args: &[OsString],
    pre_json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    match parse_args(args, pre_json) {
        Ok(Command::Help) => {
            let _ = write!(out, "{ARCHIVE_USAGE}\n\n{ARCHIVE_HELP}");
            EXIT_OK
        }
        Ok(Command::Verify(cfg)) => run_verify(&cfg, out, err),
        Ok(Command::Head { dir, json }) => run_head(&dir, json, out, err),
        Ok(Command::Compare { a, b, json }) => run_compare(&a, &b, json, out, err),
        Ok(Command::Restore(cfg)) => run_restore(&cfg, out, err),
        Ok(Command::Rebuild(cfg)) => run_rebuild(&cfg, out, err),
        Err(msg) => {
            let _ = writeln!(err, "error: {msg}\n{ARCHIVE_USAGE}");
            EXIT_USAGE
        }
    }
}

fn parse_args(args: &[OsString], pre_json: bool) -> Result<Command, String> {
    let Some(first) = args.first() else {
        return Err("missing archive subcommand".into());
    };
    let Some(sub) = first.to_str() else {
        return Err("archive subcommand must be valid UTF-8".into());
    };
    match sub {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "verify" => parse_verify(&args[1..], pre_json),
        "head" => parse_head(&args[1..], pre_json),
        "compare" => parse_compare(&args[1..], pre_json),
        "restore" => parse_restore(&args[1..], pre_json),
        "rebuild" => parse_rebuild(&args[1..], pre_json),
        other => Err(format!("unknown archive subcommand '{other}'")),
    }
}

fn parse_verify(args: &[OsString], pre_json: bool) -> Result<Command, String> {
    let mut dir: Option<PathBuf> = None;
    let mut second_copy: Option<PathBuf> = None;
    let mut partition: Option<PartitionId> = None;
    let mut incarnation: Option<u64> = None;
    let mut max_segment_bytes: Option<u64> = None;
    let mut max_segment_age_ns: Option<u64> = None;
    let mut allow_gaps = false;
    let mut json = pre_json;

    let mut i = 0usize;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("--json") => {
                reject_inline("--json", inline_val)?;
                json = true;
            }
            Some("--allow-gaps") => {
                reject_inline("--allow-gaps", inline_val)?;
                allow_gaps = true;
            }
            Some("--dir") => {
                let val = take_value("--dir", inline_val, args, &mut i)?;
                set_once(&mut dir, PathBuf::from(val), "--dir")?;
            }
            Some("--second-copy") => {
                let val = take_value("--second-copy", inline_val, args, &mut i)?;
                set_once(&mut second_copy, PathBuf::from(val), "--second-copy")?;
            }
            Some("--partition") => {
                let val = take_utf8_value("--partition", inline_val, args, &mut i)?;
                let parsed = parse_strict_u32(val, "--partition")?;
                set_once(&mut partition, parsed, "--partition")?;
            }
            Some("--incarnation") => {
                let val = take_utf8_value("--incarnation", inline_val, args, &mut i)?;
                let parsed = parse_strict_u64(val, "--incarnation")?;
                set_once(&mut incarnation, parsed, "--incarnation")?;
            }
            Some("--max-segment-bytes") => {
                let val = take_utf8_value("--max-segment-bytes", inline_val, args, &mut i)?;
                let parsed = parse_strict_u64(val, "--max-segment-bytes")?;
                if parsed == 0 {
                    return Err("--max-segment-bytes must be non-zero".into());
                }
                set_once(&mut max_segment_bytes, parsed, "--max-segment-bytes")?;
            }
            Some("--max-segment-age-ms") => {
                let val = take_utf8_value("--max-segment-age-ms", inline_val, args, &mut i)?;
                let ms = parse_strict_u64(val, "--max-segment-age-ms")?;
                let ns = ms
                    .checked_mul(1_000_000)
                    .ok_or_else(|| "--max-segment-age-ms overflows u64 nanoseconds".to_string())?;
                set_once(&mut max_segment_age_ns, ns, "--max-segment-age-ms")?;
            }
            _ => {
                return Err(format!(
                    "unexpected argument '{}' for 'archive verify'",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    let dir = dir.ok_or_else(|| "missing required --dir <PATH>".to_string())?;
    Ok(Command::Verify(VerifyArgs {
        dir,
        second_copy,
        partition,
        incarnation,
        max_segment_bytes,
        max_segment_age_ns,
        allow_gaps,
        json,
    }))
}

fn parse_head(args: &[OsString], pre_json: bool) -> Result<Command, String> {
    let mut dir: Option<PathBuf> = None;
    let mut json = pre_json;

    let mut i = 0usize;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("--json") => {
                reject_inline("--json", inline_val)?;
                json = true;
            }
            Some("--dir") => {
                let val = take_value("--dir", inline_val, args, &mut i)?;
                set_once(&mut dir, PathBuf::from(val), "--dir")?;
            }
            _ => {
                return Err(format!(
                    "unexpected argument '{}' for 'archive head'",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    let dir = dir.ok_or_else(|| "missing required --dir <PATH>".to_string())?;
    Ok(Command::Head { dir, json })
}

fn parse_compare(args: &[OsString], pre_json: bool) -> Result<Command, String> {
    let mut a: Option<PathBuf> = None;
    let mut b: Option<PathBuf> = None;
    let mut json = pre_json;

    let mut i = 0usize;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("--json") => {
                reject_inline("--json", inline_val)?;
                json = true;
            }
            Some("--a") => {
                let val = take_value("--a", inline_val, args, &mut i)?;
                set_once(&mut a, PathBuf::from(val), "--a")?;
            }
            Some("--b") => {
                let val = take_value("--b", inline_val, args, &mut i)?;
                set_once(&mut b, PathBuf::from(val), "--b")?;
            }
            _ => {
                return Err(format!(
                    "unexpected argument '{}' for 'archive compare'",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    let a = a.ok_or_else(|| "missing required --a <DIR_A>".to_string())?;
    let b = b.ok_or_else(|| "missing required --b <DIR_B>".to_string())?;
    Ok(Command::Compare { a, b, json })
}

fn parse_restore(args: &[OsString], pre_json: bool) -> Result<Command, String> {
    let mut dir: Option<PathBuf> = None;
    let mut second_copy: Option<PathBuf> = None;
    let mut from: Option<u64> = None;
    let mut to: Option<u64> = None;
    let mut out: Option<PathBuf> = None;
    let mut force = false;
    let mut allow_short = false;
    let mut json = pre_json;

    let mut i = 0usize;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("--json") => {
                reject_inline("--json", inline_val)?;
                json = true;
            }
            Some("--force") => {
                reject_inline("--force", inline_val)?;
                force = true;
            }
            Some("--allow-short") => {
                reject_inline("--allow-short", inline_val)?;
                allow_short = true;
            }
            Some("--dir") => {
                let val = take_value("--dir", inline_val, args, &mut i)?;
                set_once(&mut dir, PathBuf::from(val), "--dir")?;
            }
            Some("--second-copy") => {
                let val = take_value("--second-copy", inline_val, args, &mut i)?;
                set_once(&mut second_copy, PathBuf::from(val), "--second-copy")?;
            }
            Some("--from") => {
                let val = take_utf8_value("--from", inline_val, args, &mut i)?;
                let parsed = parse_strict_u64(val, "--from")?;
                set_once(&mut from, parsed, "--from")?;
            }
            Some("--to") => {
                let val = take_utf8_value("--to", inline_val, args, &mut i)?;
                let parsed = parse_strict_u64(val, "--to")?;
                set_once(&mut to, parsed, "--to")?;
            }
            Some("--out") => {
                let val = take_value("--out", inline_val, args, &mut i)?;
                set_once(&mut out, PathBuf::from(val), "--out")?;
            }
            _ => {
                return Err(format!(
                    "unexpected argument '{}' for 'archive restore'",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    let dir = dir.ok_or_else(|| "missing required --dir <PATH>".to_string())?;
    let from_raw = from.ok_or_else(|| "missing required --from <LSN>".to_string())?;
    let out = out.ok_or_else(|| "missing required --out <FILE>".to_string())?;
    if out.as_os_str().is_empty() || out.file_name().is_none() {
        return Err("--out must name a file path".into());
    }
    let start = if from_raw == 0 { Lsn(1) } else { Lsn(from_raw) };
    let to_lsn = match to {
        Some(raw) => {
            if raw == 0 || Lsn(raw) < start {
                return Err(format!(
                    "--to ({raw}) must be greater than or equal to start LSN {}",
                    start.0
                ));
            }
            Some(Lsn(raw))
        }
        None => None,
    };

    Ok(Command::Restore(RestoreArgs {
        dir,
        second_copy,
        from: start,
        to: to_lsn,
        out,
        force,
        allow_short,
        json,
    }))
}

fn parse_rebuild(args: &[OsString], pre_json: bool) -> Result<Command, String> {
    let mut second_copy: Option<PathBuf> = None;
    let mut dir: Option<PathBuf> = None;
    let mut partition: Option<PartitionId> = None;
    let mut hydrate = false;
    let mut allow_gaps = false;
    let mut json = pre_json;

    let mut i = 0usize;
    while i < args.len() {
        let (flag, inline_val) = split_flag(&args[i]);
        match flag {
            Some("-h" | "--help") => return Ok(Command::Help),
            Some("--json") => {
                reject_inline("--json", inline_val)?;
                json = true;
            }
            Some("--hydrate") => {
                reject_inline("--hydrate", inline_val)?;
                hydrate = true;
            }
            Some("--allow-gaps") => {
                reject_inline("--allow-gaps", inline_val)?;
                allow_gaps = true;
            }
            Some("--second-copy") => {
                let val = take_value("--second-copy", inline_val, args, &mut i)?;
                set_once(&mut second_copy, PathBuf::from(val), "--second-copy")?;
            }
            Some("--dir") => {
                let val = take_value("--dir", inline_val, args, &mut i)?;
                set_once(&mut dir, PathBuf::from(val), "--dir")?;
            }
            Some("--partition") => {
                let val = take_utf8_value("--partition", inline_val, args, &mut i)?;
                let parsed = parse_strict_u32(val, "--partition")?;
                set_once(&mut partition, parsed, "--partition")?;
            }
            _ => {
                return Err(format!(
                    "unexpected argument '{}' for 'archive rebuild'",
                    args[i].to_string_lossy()
                ));
            }
        }
        i += 1;
    }

    let second_copy =
        second_copy.ok_or_else(|| "missing required --second-copy <PATH>".to_string())?;
    let dir = dir.ok_or_else(|| "missing required --dir <PATH>".to_string())?;
    let partition = partition.ok_or_else(|| "missing required --partition <N>".to_string())?;

    Ok(Command::Rebuild(RebuildArgs {
        second_copy,
        dir,
        partition,
        hydrate,
        allow_gaps,
        json,
    }))
}

fn split_flag(arg: &OsStr) -> (Option<&str>, Option<&str>) {
    let Some(text) = arg.to_str() else {
        return (None, None);
    };
    if let Some((flag, value)) = text.split_once('=')
        && flag.starts_with("--")
    {
        return (Some(flag), Some(value));
    }
    (Some(text), None)
}

fn reject_inline(flag: &str, inline_val: Option<&str>) -> Result<(), String> {
    if inline_val.is_some() {
        return Err(format!("{flag} does not take a value"));
    }
    Ok(())
}

fn take_value<'a>(
    flag: &str,
    inline_val: Option<&'a str>,
    args: &'a [OsString],
    index: &mut usize,
) -> Result<&'a OsStr, String> {
    if let Some(val) = inline_val {
        if val.is_empty() {
            return Err(format!("{flag} requires a non-empty value"));
        }
        return Ok(OsStr::new(val));
    }
    let next = *index + 1;
    let Some(val) = args.get(next) else {
        return Err(format!("missing value for {flag}"));
    };
    if val.is_empty() {
        return Err(format!("{flag} requires a non-empty value"));
    }
    *index = next;
    Ok(val.as_os_str())
}

fn take_utf8_value<'a>(
    flag: &str,
    inline_val: Option<&'a str>,
    args: &'a [OsString],
    index: &mut usize,
) -> Result<&'a str, String> {
    let raw = take_value(flag, inline_val, args, index)?;
    raw.to_str()
        .ok_or_else(|| format!("value for {flag} must be valid UTF-8"))
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate flag {flag}"));
    }
    *slot = Some(value);
    Ok(())
}

fn parse_strict_u64(text: &str, flag: &str) -> Result<u64, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid unsigned integer '{text}' for {flag}"));
    }
    text.parse::<u64>()
        .map_err(|_| format!("integer out of range '{text}' for {flag}"))
}

fn parse_strict_u32(text: &str, flag: &str) -> Result<u32, String> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid unsigned integer '{text}' for {flag}"));
    }
    text.parse::<u32>()
        .map_err(|_| format!("integer out of range '{text}' for {flag}"))
}

fn open_and_load_manifest(path: &Path) -> Result<(ReadOnlyDirHandle, Manifest), LoadError> {
    let dir = ReadOnlyDir::open(path).map_err(|e| {
        LoadError::Io(format!(
            "cannot open archive directory {}: {e}",
            path.display()
        ))
    })?;
    let label = path.display().to_string();
    let (entries, manifest) = open_manifest_from_dir(dir.as_ref(), &label)?;
    Ok((ReadOnlyDirHandle { dir, entries }, manifest))
}

fn open_manifest_from_dir(
    dir: &dyn Dir,
    label: &str,
) -> Result<(Vec<String>, Manifest), LoadError> {
    let mut entries = dir
        .list()
        .map_err(|e| LoadError::Io(format!("cannot list archive directory {label}: {e}")))?;
    entries.sort();

    let has_manifest = dir
        .exists(MANIFEST_FILE)
        .map_err(|e| LoadError::Io(format!("cannot probe {MANIFEST_FILE}: {e}")))?;
    if !has_manifest {
        let has_segments = entries
            .iter()
            .any(|name| parse_segment_file_name(name).is_some());
        if has_segments {
            return Err(LoadError::Corrupt(format!(
                "{MANIFEST_FILE} is missing while closed segment files exist in {label}"
            )));
        }
        return Err(LoadError::Corrupt(format!(
            "{MANIFEST_FILE} not found in {label}"
        )));
    }

    let file = dir
        .open(MANIFEST_FILE)
        .map_err(|e| LoadError::Io(format!("cannot open {MANIFEST_FILE}: {e}")))?;
    let len = file
        .len()
        .map_err(|e| LoadError::Io(format!("cannot stat {MANIFEST_FILE}: {e}")))?;
    if len > MAX_MANIFEST_BYTES {
        return Err(LoadError::Corrupt(format!(
            "{MANIFEST_FILE} length {len} exceeds maximum {MAX_MANIFEST_BYTES}"
        )));
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| LoadError::Corrupt(format!("{MANIFEST_FILE} length {len} exceeds usize")))?;
    let mut bytes = vec![0u8; len_usize];
    read_exact_file(file.as_ref(), &mut bytes, MANIFEST_FILE)?;
    let manifest =
        decode_manifest(&bytes).map_err(|e| LoadError::Corrupt(format!("{MANIFEST_FILE}: {e}")))?;

    Ok((entries, manifest))
}

struct ReadOnlyDirHandle {
    dir: std::sync::Arc<ReadOnlyDir>,
    entries: Vec<String>,
}

fn read_exact_file(file: &dyn File, mut buf: &mut [u8], label: &str) -> Result<(), LoadError> {
    let mut offset = 0u64;
    while !buf.is_empty() {
        let n = file
            .read_at(offset, buf)
            .map_err(|e| LoadError::Io(format!("cannot read {label}: {e}")))?;
        if n == 0 {
            return Err(LoadError::Corrupt(format!(
                "unexpected end of file in {label} at offset {offset}"
            )));
        }
        if n > buf.len() {
            return Err(LoadError::Corrupt(format!(
                "{label} read returned more bytes than requested"
            )));
        }
        offset = offset
            .checked_add(n as u64)
            .ok_or_else(|| LoadError::Corrupt(format!("{label} read offset overflow")))?;
        buf = &mut buf[n..];
    }
    Ok(())
}

fn parse_segment_file_name(name: &str) -> Option<Lsn> {
    let rest = name
        .strip_prefix(SEGMENT_PREFIX)?
        .strip_suffix(SEGMENT_EXT)?;
    if rest.len() != 20 || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<u64>().ok().map(Lsn)
}

fn manifest_head(manifest: &Manifest) -> ArchiveHead {
    let (last_lsn, digest) = manifest.segments.last().map_or(
        (manifest.sealed.last_lsn, manifest.sealed.last_digest),
        |s| (s.last_lsn, s.digest),
    );
    let segment_count = usize::try_from(manifest.total_segment_count()).unwrap_or(usize::MAX);
    ArchiveHead {
        partition: manifest.partition,
        incarnation: manifest.incarnation,
        last_lsn,
        digest,
        is_whole: manifest.is_whole(),
        segment_count,
        gap_count: manifest.gaps.len(),
    }
}

fn manifest_log_floor(manifest: &Manifest) -> Lsn {
    manifest
        .segments
        .last()
        .map_or(manifest.sealed.last_lsn, |s| s.last_lsn)
}

fn classify_load_archive_err(err: ArchiveError) -> LoadError {
    match err {
        ArchiveError::Io(io_err) | ArchiveError::StorageFull(io_err) => {
            LoadError::Io(io_err.to_string())
        }
        other => LoadError::Corrupt(other.to_string()),
    }
}

fn run_verify(cfg: &VerifyArgs, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let second_copy = match &cfg.second_copy {
        Some(sc_path) => match DirSecondCopy::open_read_only(sc_path) {
            Ok(sc) => Some(sc),
            Err(sc_err) => {
                let _ = writeln!(
                    err,
                    "error: cannot open second copy directory {}: {sc_err}",
                    sc_path.display()
                );
                return EXIT_IO;
            }
        },
        None => None,
    };

    let (handle, manifest) = match open_and_load_manifest(&cfg.dir) {
        Ok(loaded) => loaded,
        Err(load_err) => {
            let _ = writeln!(err, "error: {}", load_err.message());
            return load_err.exit_code();
        }
    };

    if let Some(expected) = cfg.partition
        && manifest.partition != expected
    {
        let _ = writeln!(
            err,
            "error: manifest partition {} != expected {expected}",
            manifest.partition
        );
        return EXIT_UNWELL;
    }
    if let Some(expected) = cfg.incarnation
        && manifest.incarnation != expected
    {
        let _ = writeln!(
            err,
            "error: manifest incarnation {} != expected {expected}",
            manifest.incarnation
        );
        return EXIT_UNWELL;
    }
    if let Some(expected) = cfg.max_segment_bytes
        && manifest.cut_policy.max_segment_bytes != expected
    {
        let _ = writeln!(
            err,
            "error: manifest max_segment_bytes {} != expected {expected}",
            manifest.cut_policy.max_segment_bytes
        );
        return EXIT_UNWELL;
    }
    if let Some(expected) = cfg.max_segment_age_ns
        && manifest.cut_policy.max_segment_age_ns != expected
    {
        let _ = writeln!(
            err,
            "error: manifest max_segment_age_ns {} != expected {expected}",
            manifest.cut_policy.max_segment_age_ns
        );
        return EXIT_UNWELL;
    }

    let page_refs = match verify_dir_manifest_pages(handle.dir.as_ref(), &handle.entries, &manifest)
    {
        Ok(refs) => refs,
        Err(page_err) => {
            let load_err = classify_load_archive_err(page_err);
            let _ = writeln!(err, "error: {}", load_err.message());
            return load_err.exit_code();
        }
    };

    let mut damage = Vec::new();
    for gap in &manifest.gaps {
        damage.push(DamageSpan {
            first_lsn: gap.first_lsn,
            last_lsn: gap.last_lsn,
            kind: DamageKind::Gap,
            detail: format!("unfilled gap span {}..={}", gap.first_lsn, gap.last_lsn),
        });
    }

    let mut segments_checked = 0usize;
    let mut bytes_checked = 0u64;
    let mut remote_only_unchecked = 0usize;
    let mut prev_seg: Option<SegmentMeta> = None;
    let mut local_sealed_lsns: Vec<Lsn> = Vec::new();

    for page_ref in &page_refs {
        let page = match read_dir_manifest_page(handle.dir.as_ref(), page_ref, &manifest) {
            Ok(p) => p,
            Err(page_err) => {
                let load_err = classify_load_archive_err(page_err);
                let _ = writeln!(err, "error: {}", load_err.message());
                return load_err.exit_code();
            }
        };
        for &meta in &page.segments {
            if meta.local {
                local_sealed_lsns.push(meta.first_lsn);
            }
            verify_cli_segment_meta(
                handle.dir.as_ref(),
                second_copy.as_ref(),
                &manifest,
                meta,
                &mut prev_seg,
                &mut segments_checked,
                &mut bytes_checked,
                &mut remote_only_unchecked,
                &mut damage,
            );
        }
    }

    for &meta in &manifest.segments {
        verify_cli_segment_meta(
            handle.dir.as_ref(),
            second_copy.as_ref(),
            &manifest,
            meta,
            &mut prev_seg,
            &mut segments_checked,
            &mut bytes_checked,
            &mut remote_only_unchecked,
            &mut damage,
        );
    }

    let referenced_pages: BTreeSet<&str> = page_refs.iter().map(|p| p.file_name.as_str()).collect();
    let mut orphans = Vec::new();
    let mut staging_files = Vec::new();
    for name in &handle.entries {
        if name == MANIFEST_TMP || name == MANIFEST_PAGE_TMP || name.ends_with(PART_EXT) {
            staging_files.push(name.clone());
        } else if parse_manifest_page_file_name(name).is_some() {
            if !referenced_pages.contains(name.as_str()) {
                orphans.push(name.clone());
            }
        } else if let Some(first_lsn) = parse_segment_file_name(name) {
            let referenced_local = if first_lsn <= manifest.sealed.last_lsn {
                local_sealed_lsns.binary_search(&first_lsn).is_ok()
            } else {
                manifest
                    .segments
                    .binary_search_by_key(&first_lsn, |s| s.first_lsn)
                    .ok()
                    .is_some_and(|idx| manifest.segments[idx].local)
            };
            if !referenced_local {
                orphans.push(name.clone());
            }
        }
    }

    damage.sort_by_key(|span| (span.first_lsn, span.last_lsn));
    let has_non_gap_damage = damage.iter().any(|span| span.kind != DamageKind::Gap);
    let ok =
        !has_non_gap_damage && orphans.is_empty() && (cfg.allow_gaps || manifest.gaps.is_empty());

    let summary = VerifySummary {
        head: manifest_head(&manifest),
        generation: manifest.generation,
        log_floor: manifest_log_floor(&manifest),
        local_bytes: manifest.local_bytes(),
        segments_checked,
        bytes_checked,
        remote_only_unchecked,
        orphans,
        staging_files,
        damage,
        allow_gaps: cfg.allow_gaps,
        ok,
    };

    if cfg.json {
        let line = render_verify_json(&summary);
        let _ = writeln!(out, "{line}");
    } else {
        let _ = write!(out, "{}", render_verify_text(&summary));
    }

    if summary.ok { EXIT_OK } else { EXIT_UNWELL }
}

#[allow(clippy::too_many_arguments)]
fn verify_cli_segment_meta(
    dir: &dyn Dir,
    second_copy: Option<&DirSecondCopy>,
    manifest: &Manifest,
    meta: SegmentMeta,
    prev_seg: &mut Option<SegmentMeta>,
    segments_checked: &mut usize,
    bytes_checked: &mut u64,
    remote_only_unchecked: &mut usize,
    damage: &mut Vec<DamageSpan>,
) {
    if meta.first_lsn == Lsn(1) && meta.prev_digest != GENESIS_DIGEST {
        damage.push(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::BrokenChain,
            detail: "genesis segment manifest prev_digest is non-zero".into(),
        });
    } else if let Some(prev) = *prev_seg
        && prev.last_lsn.0.checked_add(1) == Some(meta.first_lsn.0)
        && meta.prev_digest != prev.digest
    {
        damage.push(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::BrokenChain,
            detail: format!(
                "manifest prev_digest at LSN {} does not equal predecessor digest ending at {}",
                meta.first_lsn, prev.last_lsn
            ),
        });
    }

    if meta.local {
        let name = segment_file_name(meta.first_lsn);
        match dir.open(&name) {
            Ok(file) => {
                match verify_segment_file(
                    file.as_ref(),
                    Some(manifest.partition),
                    Some(manifest.incarnation),
                ) {
                    Ok(verified) => {
                        if let Some(span) =
                            check_verified_against_meta(&meta, prev_seg.as_ref(), &verified)
                        {
                            damage.push(span);
                        } else {
                            *segments_checked += 1;
                            *bytes_checked = bytes_checked.saturating_add(meta.byte_len);
                        }
                    }
                    Err(verify_err) => {
                        damage.push(classify_verify_error(&meta, verify_err));
                    }
                }
            }
            Err(open_err) if open_err.kind() == io::ErrorKind::NotFound => {
                damage.push(DamageSpan {
                    first_lsn: meta.first_lsn,
                    last_lsn: meta.last_lsn,
                    kind: DamageKind::MissingLocal,
                    detail: format!("local segment file {name} is missing"),
                });
            }
            Err(open_err) => {
                damage.push(DamageSpan {
                    first_lsn: meta.first_lsn,
                    last_lsn: meta.last_lsn,
                    kind: DamageKind::IoError,
                    detail: format!("failed opening {name}: {open_err}"),
                });
            }
        }
    } else if meta.verified_remote {
        if let Some(sc) = second_copy {
            let key = SecondCopyKey {
                partition: manifest.partition,
                first_lsn: meta.first_lsn,
                digest: meta.digest,
            };
            match sc.get_bounded(&key, meta.byte_len) {
                Ok(bytes) => {
                    match verify_segment_bytes(
                        &bytes,
                        Some(manifest.partition),
                        Some(manifest.incarnation),
                    ) {
                        Ok(verified) => {
                            if let Some(span) =
                                check_verified_against_meta(&meta, prev_seg.as_ref(), &verified)
                            {
                                damage.push(DamageSpan {
                                    kind: DamageKind::RemoteMismatch,
                                    ..span
                                });
                            } else {
                                *segments_checked += 1;
                                *bytes_checked = bytes_checked.saturating_add(meta.byte_len);
                            }
                        }
                        Err(verify_err) => {
                            damage.push(DamageSpan {
                                first_lsn: meta.first_lsn,
                                last_lsn: meta.last_lsn,
                                kind: DamageKind::RemoteMismatch,
                                detail: format!(
                                    "remote segment {} failed verification: {verify_err}",
                                    key.object_name()
                                ),
                            });
                        }
                    }
                }
                Err(get_err @ ArchiveError::Corrupt(_)) => {
                    damage.push(DamageSpan {
                        first_lsn: meta.first_lsn,
                        last_lsn: meta.last_lsn,
                        kind: DamageKind::RemoteMismatch,
                        detail: format!(
                            "remote segment {} failed size bound: {get_err}",
                            key.object_name()
                        ),
                    });
                }
                Err(get_err) => {
                    damage.push(DamageSpan {
                        first_lsn: meta.first_lsn,
                        last_lsn: meta.last_lsn,
                        kind: DamageKind::MissingRemote,
                        detail: format!(
                            "failed reading remote segment {}: {get_err}",
                            key.object_name()
                        ),
                    });
                }
            }
        } else {
            *remote_only_unchecked += 1;
        }
    } else {
        damage.push(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::Lost,
            detail: format!(
                "segment {}..={} has neither a local copy nor a verified second copy",
                meta.first_lsn, meta.last_lsn
            ),
        });
    }

    *prev_seg = Some(meta);
}

fn check_verified_against_meta(
    meta: &SegmentMeta,
    prev_seg: Option<&SegmentMeta>,
    verified: &VerifiedSegment,
) -> Option<DamageSpan> {
    if let Some(prev) = prev_seg
        && prev.last_lsn.0.checked_add(1) == Some(meta.first_lsn.0)
        && verified.header.prev_digest != prev.digest
    {
        return Some(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::BrokenChain,
            detail: format!(
                "segment prev_digest at LSN {} does not equal predecessor digest ending at {}",
                meta.first_lsn, prev.last_lsn
            ),
        });
    }
    if verified.header.first_lsn == Lsn(1) && verified.header.prev_digest != GENESIS_DIGEST {
        return Some(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::BrokenChain,
            detail: "genesis segment on-disk prev_digest is non-zero".into(),
        });
    }
    if verified.trailer.digest != meta.digest {
        return Some(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::DigestMismatch,
            detail: format!(
                "segment at LSN {} on-disk digest differs from manifest",
                meta.first_lsn
            ),
        });
    }
    if !meta.matches_verified(verified) {
        return Some(DamageSpan {
            first_lsn: meta.first_lsn,
            last_lsn: meta.last_lsn,
            kind: DamageKind::Corrupt,
            detail: format!(
                "segment at LSN {} on-disk metadata differs from manifest",
                meta.first_lsn
            ),
        });
    }
    None
}

fn classify_verify_error(meta: &SegmentMeta, err: ArchiveError) -> DamageSpan {
    let kind = match &err {
        ArchiveError::DigestMismatch { .. } => DamageKind::DigestMismatch,
        ArchiveError::Io(_) | ArchiveError::StorageFull(_) => DamageKind::IoError,
        _ => DamageKind::Corrupt,
    };
    DamageSpan {
        first_lsn: meta.first_lsn,
        last_lsn: meta.last_lsn,
        kind,
        detail: err.to_string(),
    }
}

fn damage_kind_str(kind: DamageKind) -> &'static str {
    match kind {
        DamageKind::Gap => "gap",
        DamageKind::MissingLocal => "missing_local",
        DamageKind::DigestMismatch => "digest_mismatch",
        DamageKind::Corrupt => "corrupt",
        DamageKind::BrokenChain => "broken_chain",
        DamageKind::MissingRemote => "missing_remote",
        DamageKind::RemoteMismatch => "remote_mismatch",
        DamageKind::Lost => "lost",
        DamageKind::IoError => "io_error",
        _ => "unknown",
    }
}

fn render_verify_text(s: &VerifySummary) -> String {
    let mut out = String::new();
    let status = if s.ok { "ok" } else { "failed" };
    let _ = writeln!(
        out,
        "status={status} partition={} incarnation={} generation={} whole={} \
         segments_checked={} bytes_checked={} remote_only_unchecked={} \
         last_lsn={} digest={} log_floor={} local_bytes={} gaps={} orphans={} staging={} damage={}",
        s.head.partition,
        s.head.incarnation,
        s.generation,
        s.head.is_whole,
        s.segments_checked,
        s.bytes_checked,
        s.remote_only_unchecked,
        s.head.last_lsn.0,
        hex_digest(&s.head.digest),
        s.log_floor.0,
        s.local_bytes,
        s.head.gap_count,
        s.orphans.len(),
        s.staging_files.len(),
        s.damage.len()
    );
    for orphan in &s.orphans {
        let _ = writeln!(out, "orphan file={orphan}");
    }
    for span in &s.damage {
        let _ = writeln!(
            out,
            "damage range=[{},{}] kind={} detail={}",
            span.first_lsn.0,
            span.last_lsn.0,
            damage_kind_str(span.kind),
            span.detail
        );
    }
    out
}

fn render_verify_json(s: &VerifySummary) -> String {
    let mut out = String::from("{\"command\":\"archive verify\",");
    let _ = write!(
        out,
        "\"ok\":{},\"allow_gaps\":{},\"whole\":{},\"generation\":{},\"log_floor\":{},\
         \"local_bytes\":{},\"segments_checked\":{},\"bytes_checked\":{},\
         \"remote_only_unchecked\":{},\"head\":",
        s.ok,
        s.allow_gaps,
        s.head.is_whole,
        s.generation,
        s.log_floor.0,
        s.local_bytes,
        s.segments_checked,
        s.bytes_checked,
        s.remote_only_unchecked,
    );
    push_head_json(&mut out, &s.head);
    out.push_str(",\"orphans\":[");
    for (i, name) in s.orphans.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, name);
    }
    out.push_str("],\"staging_files\":[");
    for (i, name) in s.staging_files.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(&mut out, name);
    }
    out.push_str("],\"damage\":[");
    for (i, span) in s.damage.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"first_lsn\":{},\"last_lsn\":{},\"kind\":\"{}\",\"detail\":",
            span.first_lsn.0,
            span.last_lsn.0,
            damage_kind_str(span.kind)
        );
        push_json_str(&mut out, &span.detail);
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn run_head(dir: &Path, json: bool, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let (_, manifest) = match open_and_load_manifest(dir) {
        Ok(loaded) => loaded,
        Err(load_err) => {
            let _ = writeln!(err, "error: {}", load_err.message());
            return load_err.exit_code();
        }
    };
    let head = manifest_head(&manifest);
    let log_floor = manifest_log_floor(&manifest);
    let local_bytes = manifest.local_bytes();
    let digest_hex = hex_digest(&head.digest);

    if json {
        let mut line = String::from("{\"command\":\"archive head\",");
        let _ = write!(
            line,
            "\"partition\":{},\"incarnation\":{},\"generation\":{},\"last_lsn\":{},\
             \"digest\":\"{digest_hex}\",\"whole\":{},\"segments\":{},\"gaps\":{},\
             \"log_floor\":{},\"local_bytes\":{}}}",
            head.partition,
            head.incarnation,
            manifest.generation,
            head.last_lsn.0,
            head.is_whole,
            head.segment_count,
            head.gap_count,
            log_floor.0,
            local_bytes
        );
        let _ = writeln!(out, "{line}");
    } else {
        let _ = writeln!(
            out,
            "partition={} incarnation={} generation={} last_lsn={} digest={digest_hex} \
             whole={} segments={} gaps={} log_floor={} local_bytes={}",
            head.partition,
            head.incarnation,
            manifest.generation,
            head.last_lsn.0,
            head.is_whole,
            head.segment_count,
            head.gap_count,
            log_floor.0,
            local_bytes
        );
    }
    EXIT_OK
}

fn run_compare(
    dir_a: &Path,
    dir_b: &Path,
    json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let (_, manifest_a) = match open_and_load_manifest(dir_a) {
        Ok(loaded) => loaded,
        Err(load_err) => {
            let _ = writeln!(err, "error (--a): {}", load_err.message());
            return load_err.exit_code();
        }
    };
    let (_, manifest_b) = match open_and_load_manifest(dir_b) {
        Ok(loaded) => loaded,
        Err(load_err) => {
            let _ = writeln!(err, "error (--b): {}", load_err.message());
            return load_err.exit_code();
        }
    };

    let head_a = manifest_head(&manifest_a);
    let head_b = manifest_head(&manifest_b);
    let cmp = compare_heads(&head_a, &head_b);
    let (status, delta_lsns, code) = match cmp {
        HeadComparison::Equal => ("equal", Some(0u64), EXIT_OK),
        HeadComparison::Ahead { delta_lsns } => ("ahead", Some(delta_lsns), EXIT_OK),
        HeadComparison::Behind { delta_lsns } => ("behind", Some(delta_lsns), EXIT_OK),
        HeadComparison::Diverged => ("diverged", None, EXIT_UNWELL),
    };

    if json {
        let mut line = String::from("{\"command\":\"archive compare\",");
        let _ = write!(line, "\"status\":\"{status}\",\"delta_lsns\":");
        match delta_lsns {
            Some(delta) => {
                let _ = write!(line, "{delta}");
            }
            None => line.push_str("null"),
        }
        line.push_str(",\"a\":");
        push_head_json(&mut line, &head_a);
        line.push_str(",\"b\":");
        push_head_json(&mut line, &head_b);
        line.push('}');
        let _ = writeln!(out, "{line}");
    } else {
        match delta_lsns {
            Some(delta) => {
                let _ = writeln!(out, "status={status} delta_lsns={delta}");
            }
            None => {
                let _ = writeln!(out, "status={status}");
            }
        }
        let _ = writeln!(
            out,
            "a partition={} incarnation={} last_lsn={} digest={} whole={} segments={} gaps={}",
            head_a.partition,
            head_a.incarnation,
            head_a.last_lsn.0,
            hex_digest(&head_a.digest),
            head_a.is_whole,
            head_a.segment_count,
            head_a.gap_count
        );
        let _ = writeln!(
            out,
            "b partition={} incarnation={} last_lsn={} digest={} whole={} segments={} gaps={}",
            head_b.partition,
            head_b.incarnation,
            head_b.last_lsn.0,
            hex_digest(&head_b.digest),
            head_b.is_whole,
            head_b.segment_count,
            head_b.gap_count
        );
    }

    code
}

fn run_restore(cfg: &RestoreArgs, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let second_copy = match &cfg.second_copy {
        Some(sc_path) => match DirSecondCopy::open_read_only(sc_path) {
            Ok(sc) => Some(sc),
            Err(sc_err) => {
                let _ = writeln!(
                    err,
                    "error: cannot open second copy directory {}: {sc_err}",
                    sc_path.display()
                );
                return EXIT_IO;
            }
        },
        None => None,
    };

    let dir: Arc<dyn Dir> = match ReadOnlyDir::open(&cfg.dir) {
        Ok(dir) => dir,
        Err(open_err) => {
            let _ = writeln!(
                err,
                "error: cannot open archive directory {}: {open_err}",
                cfg.dir.display()
            );
            return EXIT_IO;
        }
    };

    let sc_ref = second_copy.as_ref().map(|sc| sc as &dyn SecondCopy);
    run_restore_with_dirs(cfg, dir, sc_ref, out, err)
}

fn run_restore_with_dirs(
    cfg: &RestoreArgs,
    dir: Arc<dyn Dir>,
    second_copy: Option<&dyn SecondCopy>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    match fs::symlink_metadata(&cfg.out) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                let _ = writeln!(
                    err,
                    "error: output path {} is a directory",
                    cfg.out.display()
                );
                return EXIT_UNWELL;
            }
            if !cfg.force {
                let _ = writeln!(
                    err,
                    "error: output file {} already exists; pass --force to overwrite",
                    cfg.out.display()
                );
                return EXIT_UNWELL;
            }
        }
        Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {}
        Err(meta_err) => {
            let _ = writeln!(
                err,
                "error: cannot inspect output path {}: {meta_err}",
                cfg.out.display()
            );
            return EXIT_IO;
        }
    }

    let dir_label = cfg.dir.display().to_string();
    let (entries, manifest) = match open_manifest_from_dir(dir.as_ref(), &dir_label) {
        Ok(loaded) => loaded,
        Err(load_err) => {
            let _ = writeln!(err, "error: {}", load_err.message());
            return load_err.exit_code();
        }
    };

    let page_refs = match verify_dir_manifest_pages(dir.as_ref(), &entries, &manifest) {
        Ok(refs) => refs,
        Err(page_err) => {
            let load_err = classify_load_archive_err(page_err);
            let _ = writeln!(err, "error: {}", load_err.message());
            return load_err.exit_code();
        }
    };

    if let Some(gap) = manifest
        .gaps
        .iter()
        .find(|gap| gap.last_lsn >= cfg.from && cfg.to.is_none_or(|end| gap.first_lsn <= end))
    {
        let _ = writeln!(
            err,
            "error: cannot restore across unfilled gap {}..={}",
            gap.first_lsn, gap.last_lsn
        );
        return EXIT_UNWELL;
    }

    let mut selected = Vec::new();
    let mut prev_chain: Option<(Lsn, [u8; 32])> = None;

    let mut collect_meta = |meta: SegmentMeta| -> Result<bool, (i32, String)> {
        if meta.last_lsn < cfg.from {
            return Ok(true);
        }
        if let Some(end) = cfg.to
            && meta.first_lsn > end
        {
            return Ok(false);
        }
        if let Some((prev_last, prev_digest)) = prev_chain
            && (prev_last.0.checked_add(1) != Some(meta.first_lsn.0)
                || meta.prev_digest != prev_digest)
        {
            return Err((
                EXIT_UNWELL,
                format!(
                    "broken archive chain before segment at LSN {}",
                    meta.first_lsn
                ),
            ));
        }
        if !meta.local && !(meta.verified_remote && second_copy.is_some()) {
            let reason = if meta.verified_remote {
                "evicted to second copy (unavailable offline; pass --second-copy)"
            } else {
                "neither local nor verified in second copy"
            };
            return Err((
                EXIT_UNWELL,
                format!("segment {}..={} is {reason}", meta.first_lsn, meta.last_lsn),
            ));
        }
        prev_chain = Some((meta.last_lsn, meta.digest));
        selected.push(meta);
        Ok(true)
    };

    if cfg.from <= manifest.sealed.last_lsn {
        let start_page = page_refs.partition_point(|p| p.last_lsn < cfg.from);
        for page_ref in &page_refs[start_page..] {
            if let Some(end) = cfg.to
                && page_ref.first_lsn > end
            {
                break;
            }
            let page = match read_dir_manifest_page(dir.as_ref(), page_ref, &manifest) {
                Ok(p) => p,
                Err(page_err) => {
                    let load_err = classify_load_archive_err(page_err);
                    let _ = writeln!(err, "error: {}", load_err.message());
                    return load_err.exit_code();
                }
            };
            let start_seg = page.segments.partition_point(|s| s.last_lsn < cfg.from);
            for &meta in &page.segments[start_seg..] {
                match collect_meta(meta) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err((code, msg)) => {
                        let _ = writeln!(err, "error: {msg}");
                        return code;
                    }
                }
            }
        }
    }

    let start_inline = manifest.segments.partition_point(|s| s.last_lsn < cfg.from);
    for &meta in &manifest.segments[start_inline..] {
        match collect_meta(meta) {
            Ok(true) => {}
            Ok(false) => break,
            Err((code, msg)) => {
                let _ = writeln!(err, "error: {msg}");
                return code;
            }
        }
    }

    let head = manifest_head(&manifest);
    let head_lsn = (head.last_lsn.0 > 0).then_some(head.last_lsn);
    let range_short = head_lsn.is_none()
        || head_lsn < Some(cfg.from)
        || cfg.to.is_some_and(|end| head_lsn < Some(end));
    if !cfg.allow_short && range_short {
        let head_disp = head_lsn.map_or_else(|| "empty".to_string(), |lsn| lsn.0.to_string());
        let to_disp = cfg
            .to
            .map_or_else(|| "end".to_string(), |lsn| lsn.0.to_string());
        let _ = writeln!(
            err,
            "error: requested range {}..={to_disp} extends past archive head_lsn={head_disp}; \
             pass --allow-short to allow a short restore",
            cfg.from.0
        );
        return EXIT_UNWELL;
    }

    let (parent_dir, tmp_file, mut guard) = match create_temp_output(&cfg.out) {
        Ok(created) => created,
        Err(io_err) => {
            let _ = writeln!(
                err,
                "error: cannot create temporary output file for {}: {io_err}",
                cfg.out.display()
            );
            return EXIT_IO;
        }
    };

    let mut writer = BufWriter::with_capacity(STREAM_READ_BUF_LEN, tmp_file);
    let mut seg_buf = vec![0u8; STREAM_READ_BUF_LEN];
    let mut records_written = 0u64;
    let mut bytes_written = 0u64;
    let mut first_written: Option<Lsn> = None;
    let mut last_written: Option<Lsn> = None;

    for meta in selected {
        let mut emit_record = |record: zr_archive::ArchivedRecord| -> Result<(), ArchiveError> {
            if let Some(end) = cfg.to
                && record.position.lsn > end
            {
                return Ok(());
            }
            let payload_len_u32 = u32::try_from(record.payload.len())
                .map_err(|_| ArchiveError::Corrupt("restored record payload exceeds u32".into()))?;
            let rec_hdr =
                encode_record_header(record.position.lsn, record.timestamp, payload_len_u32);
            writer.write_all(&rec_hdr).map_err(ArchiveError::from_io)?;
            writer
                .write_all(&record.payload)
                .map_err(ArchiveError::from_io)?;
            records_written = records_written.saturating_add(1);
            bytes_written = bytes_written
                .saturating_add((RECORD_HEADER_LEN as u64) + u64::from(payload_len_u32));
            if first_written.is_none() {
                first_written = Some(record.position.lsn);
            }
            last_written = Some(record.position.lsn);
            Ok(())
        };

        if meta.local {
            let name = segment_file_name(meta.first_lsn);
            let file = match dir.open(&name) {
                Ok(file) => file,
                Err(open_err) if open_err.kind() == io::ErrorKind::NotFound => {
                    let _ = writeln!(err, "error: local segment file {name} is missing");
                    return EXIT_UNWELL;
                }
                Err(open_err) => {
                    let _ = writeln!(err, "error: cannot open segment file {name}: {open_err}");
                    return EXIT_IO;
                }
            };

            // Pass 1: verify full segment SHA-256 and match against manifest entry
            // so a self-consistent substitute file cannot slip through.
            let verified = match verify_segment_file_with_buf(
                file.as_ref(),
                Some(manifest.partition),
                Some(manifest.incarnation),
                &mut seg_buf,
            ) {
                Ok(verified) => verified,
                Err(verify_err) => {
                    let code = match verify_err {
                        ArchiveError::Io(_) | ArchiveError::StorageFull(_) => EXIT_IO,
                        _ => EXIT_UNWELL,
                    };
                    let _ = writeln!(err, "error: segment {name}: {verify_err}");
                    return code;
                }
            };
            if verified.trailer.digest != meta.digest || !meta.matches_verified(&verified) {
                let _ = writeln!(
                    err,
                    "error: segment {name} digest or metadata does not match manifest"
                );
                return EXIT_UNWELL;
            }

            // Pass 2: stream records while re-hashing the whole segment so any
            // mid-pass mutation fails closed before `publish_output` / `guard.defuse()`.
            if let Err(stream_err) = stream_verified_file_records(
                file.as_ref(),
                &verified,
                cfg.from,
                &mut seg_buf,
                &mut emit_record,
            ) {
                let code = match stream_err {
                    ArchiveError::Io(_) | ArchiveError::StorageFull(_) => EXIT_IO,
                    _ => EXIT_UNWELL,
                };
                let _ = writeln!(err, "error: restore failed at segment {name}: {stream_err}");
                return code;
            }
        } else {
            let Some(sc) = second_copy else {
                let _ = writeln!(
                    err,
                    "error: segment {}..={} is evicted to second copy (pass --second-copy)",
                    meta.first_lsn, meta.last_lsn
                );
                return EXIT_UNWELL;
            };
            let key = SecondCopyKey {
                partition: manifest.partition,
                first_lsn: meta.first_lsn,
                digest: meta.digest,
            };
            let bytes = match sc.get_bounded(&key, meta.byte_len) {
                Ok(bytes) => bytes,
                Err(get_err) => {
                    let code = match get_err {
                        ArchiveError::Io(_) | ArchiveError::StorageFull(_) => EXIT_IO,
                        _ => EXIT_UNWELL,
                    };
                    let _ = writeln!(
                        err,
                        "error: failed fetching remote segment {}: {get_err}",
                        key.object_name()
                    );
                    return code;
                }
            };
            let verified = match verify_segment_bytes(
                &bytes,
                Some(manifest.partition),
                Some(manifest.incarnation),
            ) {
                Ok(verified) => verified,
                Err(verify_err) => {
                    let code = match verify_err {
                        ArchiveError::Io(_) | ArchiveError::StorageFull(_) => EXIT_IO,
                        _ => EXIT_UNWELL,
                    };
                    let _ = writeln!(
                        err,
                        "error: remote segment {}: {verify_err}",
                        key.object_name()
                    );
                    return code;
                }
            };
            if verified.trailer.digest != meta.digest || !meta.matches_verified(&verified) {
                let _ = writeln!(
                    err,
                    "error: remote segment {} digest or metadata does not match manifest",
                    key.object_name()
                );
                return EXIT_UNWELL;
            }
            if let Err(stream_err) = read_segment_records_from_bytes(
                &bytes,
                cfg.from,
                Some(manifest.partition),
                Some(manifest.incarnation),
                &mut emit_record,
            ) {
                let code = match stream_err {
                    ArchiveError::Io(_) | ArchiveError::StorageFull(_) => EXIT_IO,
                    _ => EXIT_UNWELL,
                };
                let _ = writeln!(
                    err,
                    "error: restore failed at remote segment {}: {stream_err}",
                    key.object_name()
                );
                return code;
            }
        }
    }

    let short = records_written == 0
        || head_lsn < Some(cfg.from)
        || cfg.to.is_some_and(|end| last_written < Some(end));
    if !cfg.allow_short
        && (records_written == 0 || cfg.to.is_some_and(|end| last_written < Some(end)))
    {
        let head_disp = head_lsn.map_or_else(|| "empty".to_string(), |lsn| lsn.0.to_string());
        let last_disp = last_written.map_or_else(|| "none".to_string(), |lsn| lsn.0.to_string());
        let _ = writeln!(
            err,
            "error: restore ended short at last_lsn={last_disp} (head_lsn={head_disp}); \
             pass --allow-short to publish partial output"
        );
        return EXIT_UNWELL;
    }

    if let Err(flush_err) = writer.flush() {
        let _ = writeln!(err, "error: failed flushing output file: {flush_err}");
        return EXIT_IO;
    }
    let tmp_file = match writer.into_inner() {
        Ok(file) => file,
        Err(into_err) => {
            let _ = writeln!(
                err,
                "error: failed flushing output buffer: {}",
                into_err.error()
            );
            return EXIT_IO;
        }
    };
    if let Err(sync_err) = tmp_file.sync_all() {
        let _ = writeln!(err, "error: failed syncing output file: {sync_err}");
        return EXIT_IO;
    }
    drop(tmp_file);

    let Some(tmp_path) = guard.path().map(Path::to_path_buf) else {
        let _ = writeln!(err, "error: internal missing temporary output path");
        return EXIT_IO;
    };
    if let Err((code, msg)) = publish_output(&tmp_path, &cfg.out, cfg.force) {
        let _ = writeln!(err, "error: {msg}");
        return code;
    }
    guard.defuse();

    if let Err(sync_err) = sync_parent_dir(&parent_dir) {
        let _ = writeln!(
            err,
            "error: failed syncing output directory {}: {sync_err}",
            parent_dir.display()
        );
        return EXIT_IO;
    }

    if cfg.json {
        let mut line = String::from("{\"command\":\"archive restore\",");
        let _ = write!(
            line,
            "\"partition\":{},\"incarnation\":{},\"from\":{},\"to\":",
            manifest.partition, manifest.incarnation, cfg.from.0
        );
        push_opt_lsn(&mut line, cfg.to);
        let _ = write!(
            line,
            ",\"records\":{records_written},\"bytes\":{bytes_written},\"first_lsn\":"
        );
        push_opt_lsn(&mut line, first_written);
        line.push_str(",\"last_lsn\":");
        push_opt_lsn(&mut line, last_written);
        line.push_str(",\"head_lsn\":");
        push_opt_lsn(&mut line, head_lsn);
        let _ = write!(line, ",\"short\":{short},\"out\":");
        push_json_str(&mut line, &cfg.out.to_string_lossy());
        line.push('}');
        let _ = writeln!(out, "{line}");
    } else {
        let to_disp = cfg
            .to
            .map_or_else(|| "end".to_string(), |lsn| lsn.0.to_string());
        let first_disp = first_written.map_or(0, |lsn| lsn.0);
        let last_disp = last_written.map_or(0, |lsn| lsn.0);
        let head_disp = head_lsn.map_or_else(|| "empty".to_string(), |lsn| lsn.0.to_string());
        let _ = writeln!(
            out,
            "partition={} incarnation={} from={} to={to_disp} records={records_written} \
             bytes={bytes_written} first_lsn={first_disp} last_lsn={last_disp} \
             head_lsn={head_disp} short={short} out={}",
            manifest.partition,
            manifest.incarnation,
            cfg.from.0,
            cfg.out.display()
        );
    }

    EXIT_OK
}

fn run_rebuild(cfg: &RebuildArgs, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    let sc = match DirSecondCopy::open_read_only(&cfg.second_copy) {
        Ok(sc) => sc,
        Err(sc_err) => {
            let _ = writeln!(
                err,
                "error: cannot open second copy directory {}: {sc_err}",
                cfg.second_copy.display()
            );
            return EXIT_IO;
        }
    };

    let mut created_dir = false;
    match fs::symlink_metadata(&cfg.dir) {
        Ok(meta) => {
            if !meta.is_dir() {
                let _ = writeln!(
                    err,
                    "error: rebuild target {} is not a directory",
                    cfg.dir.display()
                );
                return EXIT_UNWELL;
            }
        }
        Err(meta_err) if meta_err.kind() == io::ErrorKind::NotFound => {
            if let Err(mk_err) = fs::create_dir_all(&cfg.dir) {
                let _ = writeln!(
                    err,
                    "error: cannot create rebuild target directory {}: {mk_err}",
                    cfg.dir.display()
                );
                return EXIT_IO;
            }
            created_dir = true;
        }
        Err(meta_err) => {
            let _ = writeln!(
                err,
                "error: cannot inspect rebuild target directory {}: {meta_err}",
                cfg.dir.display()
            );
            return EXIT_IO;
        }
    }

    let dir = match StdDir::open(&cfg.dir, StdOptions::default()) {
        Ok(dir) => dir,
        Err(open_err) => {
            if created_dir {
                let _ = fs::remove_dir(&cfg.dir);
            }
            let _ = writeln!(
                err,
                "error: cannot open rebuild target directory {}: {open_err}",
                cfg.dir.display()
            );
            return EXIT_IO;
        }
    };

    let rebuild_cfg = RebuildConfig {
        partition: cfg.partition,
        hydrate_segments: cfg.hydrate,
        allow_gaps: cfg.allow_gaps,
        max_entries_per_manifest_page: MANIFEST_PAGE_MAX_SEGMENTS,
    };
    let report = match Archive::rebuild_from_second_copy(dir, rebuild_cfg, &sc) {
        Ok(report) => report,
        Err(rebuild_err) => {
            if created_dir {
                let _ = fs::remove_dir(&cfg.dir);
            }
            let load_err = classify_load_archive_err(rebuild_err);
            let _ = writeln!(err, "error: {}", load_err.message());
            return load_err.exit_code();
        }
    };

    if cfg.json {
        let mut line = String::from("{\"command\":\"archive rebuild\",\"ok\":true,");
        let _ = write!(
            line,
            "\"used_remote_manifest\":{},\"hydrated\":{},\"allow_gaps\":{},\
             \"segments_verified\":{},\"bytes_verified\":{},\
             \"segments_hydrated\":{},\"local_bytes_hydrated\":{},\
             \"pages\":{},\"trailing_recovered\":{},\"head\":",
            report.used_remote_manifest,
            cfg.hydrate,
            cfg.allow_gaps,
            report.segments_verified,
            report.bytes_verified,
            report.segments_hydrated,
            report.local_bytes_hydrated,
            report.pages_written,
            report.trailing_segments_recovered,
        );
        push_head_json(&mut line, &report.head);
        line.push('}');
        let _ = writeln!(out, "{line}");
    } else {
        let _ = writeln!(
            out,
            "status=ok partition={} incarnation={} last_lsn={} digest={} whole={} \
             used_remote_manifest={} segments_verified={} bytes_verified={} \
             hydrated={} segments_hydrated={} local_bytes_hydrated={} \
             pages={} trailing_recovered={} gaps={}",
            report.head.partition,
            report.head.incarnation,
            report.head.last_lsn.0,
            hex_digest(&report.head.digest),
            report.head.is_whole,
            report.used_remote_manifest,
            report.segments_verified,
            report.bytes_verified,
            cfg.hydrate,
            report.segments_hydrated,
            report.local_bytes_hydrated,
            report.pages_written,
            report.trailing_segments_recovered,
            report.gaps.len(),
        );
    }
    EXIT_OK
}

fn create_temp_output(out_path: &Path) -> io::Result<(PathBuf, fs::File, TempFileGuard)> {
    let parent = match out_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let pid = std::process::id();
    for _ in 0..64 {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".zr-restore-{pid}-{seq}.tmp");
        let tmp_path = parent.join(tmp_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
        {
            Ok(file) => return Ok((parent, file, TempFileGuard::new(tmp_path))),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not allocate unique temporary output file",
    ))
}

fn publish_output(tmp_path: &Path, out_path: &Path, force: bool) -> Result<(), (i32, String)> {
    if force {
        fs::rename(tmp_path, out_path).map_err(|e| {
            (
                EXIT_IO,
                format!("cannot replace output file {}: {e}", out_path.display()),
            )
        })?;
        return Ok(());
    }

    match fs::hard_link(tmp_path, out_path) {
        Ok(()) => {
            let _ = fs::remove_file(tmp_path);
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err((
            EXIT_UNWELL,
            format!(
                "output file {} already exists; pass --force to overwrite",
                out_path.display()
            ),
        )),
        Err(e) if e.kind() == io::ErrorKind::Unsupported => {
            if fs::symlink_metadata(out_path).is_ok() {
                return Err((
                    EXIT_UNWELL,
                    format!(
                        "output file {} already exists; pass --force to overwrite",
                        out_path.display()
                    ),
                ));
            }
            fs::rename(tmp_path, out_path).map_err(|re| {
                (
                    EXIT_IO,
                    format!("cannot finalize output file {}: {re}", out_path.display()),
                )
            })
        }
        Err(e) => Err((
            EXIT_IO,
            format!("cannot publish output file {}: {e}", out_path.display()),
        )),
    }
}

fn sync_parent_dir(parent: &Path) -> io::Result<()> {
    let dir = fs::File::open(parent)?;
    match dir.sync_all() {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::InvalidInput
                    | io::ErrorKind::Unsupported
                    | io::ErrorKind::PermissionDenied
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(e),
    }
}

fn push_head_json(out: &mut String, head: &ArchiveHead) {
    let _ = write!(
        out,
        "{{\"partition\":{},\"incarnation\":{},\"last_lsn\":{},\"digest\":\"{}\",\
         \"whole\":{},\"segments\":{},\"gaps\":{}}}",
        head.partition,
        head.incarnation,
        head.last_lsn.0,
        hex_digest(&head.digest),
        head.is_whole,
        head.segment_count,
        head.gap_count
    );
}

fn push_opt_lsn(out: &mut String, value: Option<Lsn>) {
    match value {
        Some(lsn) => {
            let _ = write!(out, "{}", lsn.0);
        }
        None => out.push_str("null"),
    }
}

fn push_json_str(out: &mut String, text: &str) {
    out.push('"');
    for ch in text.chars() {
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

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn parse_strict_integers_and_flags() {
        assert_eq!(parse_strict_u64("0", "--from").unwrap(), 0);
        assert_eq!(parse_strict_u64("42", "--from").unwrap(), 42);
        assert!(parse_strict_u64("", "--from").is_err());
        assert!(parse_strict_u64("+42", "--from").is_err());
        assert!(parse_strict_u64("-1", "--from").is_err());
        assert!(parse_strict_u64("1_000", "--from").is_err());
        assert!(parse_strict_u32("4294967296", "--partition").is_err());
    }

    #[test]
    fn parse_verify_supports_inline_equals_and_checks_overflow() {
        let cmd = parse_args(
            &os(&[
                "verify",
                "--dir=/tmp/arch",
                "--partition=3",
                "--incarnation",
                "9",
                "--max-segment-bytes=4096",
                "--max-segment-age-ms=250",
                "--allow-gaps",
            ]),
            true,
        )
        .unwrap();
        match cmd {
            Command::Verify(v) => {
                assert_eq!(v.dir, PathBuf::from("/tmp/arch"));
                assert_eq!(v.partition, Some(3));
                assert_eq!(v.incarnation, Some(9));
                assert_eq!(v.max_segment_bytes, Some(4096));
                assert_eq!(v.max_segment_age_ns, Some(250_000_000));
                assert!(v.allow_gaps);
                assert!(v.json);
            }
            _ => panic!("expected verify command"),
        }

        // Zero max-segment-bytes rejected.
        assert!(
            parse_args(
                &os(&["verify", "--dir", "/tmp/arch", "--max-segment-bytes", "0"]),
                false
            )
            .is_err()
        );
        // Age ms overflow to u64 ns rejected.
        assert!(
            parse_args(
                &os(&[
                    "verify",
                    "--dir",
                    "/tmp/arch",
                    "--max-segment-age-ms",
                    "18446744073709551615"
                ]),
                false
            )
            .is_err()
        );
        // Duplicate flag rejected.
        assert!(parse_args(&os(&["head", "--dir", "/a", "--dir", "/b"]), false).is_err());
    }

    #[test]
    fn parse_restore_normalizes_zero_from_and_rejects_inverted_to() {
        let cmd = parse_args(
            &os(&[
                "restore", "--dir", "/a", "--from", "0", "--to", "5", "--out", "out.bin",
            ]),
            false,
        )
        .unwrap();
        match cmd {
            Command::Restore(r) => {
                assert_eq!(r.from, Lsn(1));
                assert_eq!(r.to, Some(Lsn(5)));
                assert!(!r.force);
            }
            _ => panic!("expected restore command"),
        }
        assert!(
            parse_args(
                &os(&[
                    "restore", "--dir", "/a", "--from", "0", "--to", "0", "--out", "out.bin"
                ]),
                false
            )
            .is_err()
        );
        assert!(
            parse_args(
                &os(&[
                    "restore", "--dir", "/a", "--from", "10", "--to", "9", "--out", "out.bin"
                ]),
                false
            )
            .is_err()
        );
        assert!(
            parse_args(
                &os(&["restore", "--dir", "/a", "--from", "1", "--out", "/"]),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn json_string_escaping_handles_control_chars_and_quotes() {
        let mut s = String::new();
        push_json_str(&mut s, "a\"b\\c\n\r\t\x01");
        assert_eq!(s, "\"a\\\"b\\\\c\\n\\r\\t\\u0001\"");
    }

    #[test]
    fn parse_segment_file_name_requires_20_ascii_digits() {
        assert_eq!(
            parse_segment_file_name("seg-00000000000000000001.zra"),
            Some(Lsn(1))
        );
        assert_eq!(parse_segment_file_name("seg-1.zra"), None);
        assert_eq!(
            parse_segment_file_name("seg-00000000000000000001.part"),
            None
        );
        assert_eq!(parse_segment_file_name("manifest.zrm"), None);
    }

    #[test]
    fn parse_rebuild_and_second_copy_flags() {
        let cmd = parse_args(
            &os(&[
                "rebuild",
                "--second-copy=/sc",
                "--dir",
                "/rebuilt",
                "--partition=4",
                "--hydrate",
                "--allow-gaps",
            ]),
            true,
        )
        .unwrap();
        match cmd {
            Command::Rebuild(r) => {
                assert_eq!(r.second_copy, PathBuf::from("/sc"));
                assert_eq!(r.dir, PathBuf::from("/rebuilt"));
                assert_eq!(r.partition, 4);
                assert!(r.hydrate);
                assert!(r.allow_gaps);
                assert!(r.json);
            }
            _ => panic!("expected rebuild command"),
        }
        assert!(
            parse_args(
                &os(&["rebuild", "--second-copy", "/sc", "--dir", "/rebuilt"]),
                false
            )
            .is_err()
        );
        let verify_cmd = parse_args(
            &os(&["verify", "--dir", "/a", "--second-copy", "/sc"]),
            false,
        )
        .unwrap();
        match verify_cmd {
            Command::Verify(v) => assert_eq!(v.second_copy, Some(PathBuf::from("/sc"))),
            _ => panic!("expected verify command"),
        }
        let restore_cmd = parse_args(
            &os(&[
                "restore",
                "--dir",
                "/a",
                "--second-copy=/sc",
                "--from",
                "1",
                "--out",
                "out.bin",
            ]),
            false,
        )
        .unwrap();
        match restore_cmd {
            Command::Restore(r) => assert_eq!(r.second_copy, Some(PathBuf::from("/sc"))),
            _ => panic!("expected restore command"),
        }
    }

    #[test]
    fn help_and_usage_exit_codes() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(&os(&["--help"]), false, &mut out, &mut err), EXIT_OK);
        assert!(String::from_utf8_lossy(&out).contains("zr-ctl archive"));
        assert!(err.is_empty());

        out.clear();
        err.clear();
        assert_eq!(run(&os(&["bogus"]), false, &mut out, &mut err), EXIT_USAGE);
        assert!(String::from_utf8_lossy(&err).contains("unknown archive subcommand"));
    }

    #[test]
    fn restore_fails_closed_and_cleans_temp_on_mid_pass_segment_mutation() {
        use std::sync::Mutex;
        use std::sync::atomic::AtomicUsize;
        use zr_archive::{ArchiveConfig, CutPolicy};
        use zr_core::Timestamp;
        use zr_io::{DirLock, Pending, SimClock, SimDisk};

        struct MutatingFile {
            data: Arc<Mutex<Vec<u8>>>,
            opens: usize,
            reads: Arc<AtomicUsize>,
            mutate_at: usize,
            swap_to: Option<Vec<u8>>,
        }

        impl File for MutatingFile {
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
                let n = self.reads.fetch_add(1, Ordering::SeqCst);
                let mut bytes = self.data.lock().unwrap();
                if n == self.mutate_at {
                    if let Some(alt) = &self.swap_to {
                        assert_eq!(alt.len(), bytes.len());
                        bytes.copy_from_slice(alt);
                    } else {
                        let off = zr_archive::SEGMENT_HEADER_LEN + zr_archive::RECORD_HEADER_LEN;
                        bytes[off] ^= 0x01;
                    }
                }
                let start = offset as usize;
                if start >= bytes.len() {
                    return Ok(0);
                }
                let take = (bytes.len() - start).min(buf.len());
                buf[..take].copy_from_slice(&bytes[start..start + take]);
                Ok(take)
            }
            fn write_at(&mut self, _offset: u64, _buf: &[u8]) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
            fn len(&self) -> io::Result<u64> {
                Ok(self.data.lock().unwrap().len() as u64)
            }
            fn set_len(&mut self, _len: u64) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
            fn sync(&mut self) -> io::Result<()> {
                let _ = self.opens;
                Ok(())
            }
            fn begin_write_sync(&mut self, _offset: u64, _buf: zr_io::IoBuf) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }
            fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, io::Result<()>)> {
                None
            }
            fn write_unit(&self) -> usize {
                1
            }
        }

        struct MutatingDir {
            inner: Arc<dyn Dir>,
            target_seg: String,
            seg_data: Arc<Mutex<Vec<u8>>>,
            reads: Arc<AtomicUsize>,
            mutate_at: usize,
            swap_to: Option<Vec<u8>>,
        }

        impl Dir for MutatingDir {
            fn list(&self) -> io::Result<Vec<String>> {
                self.inner.list()
            }
            fn exists(&self, name: &str) -> io::Result<bool> {
                self.inner.exists(name)
            }
            fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
                if name == self.target_seg {
                    Ok(Box::new(MutatingFile {
                        data: Arc::clone(&self.seg_data),
                        opens: 1,
                        reads: Arc::clone(&self.reads),
                        mutate_at: self.mutate_at,
                        swap_to: self.swap_to.clone(),
                    }))
                } else {
                    self.inner.open(name)
                }
            }
            fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
                self.inner.create(name)
            }
            fn remove(&self, name: &str) -> io::Result<()> {
                self.inner.remove(name)
            }
            fn rename(&self, from: &str, to: &str) -> io::Result<()> {
                self.inner.rename(from, to)
            }
            fn sync(&self) -> io::Result<()> {
                self.inner.sync()
            }
            fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
                self.inner.subdir(name)
            }
            fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn Pending> {
                self.inner.begin_prepare(name, len)
            }
            fn lock(&self, name: &str) -> io::Result<Option<DirLock>> {
                self.inner.lock(name)
            }
            fn lock_anywhere(&self, name: &str) -> io::Result<(Option<DirLock>, Option<String>)> {
                self.inner.lock_anywhere(name)
            }
            fn write_unit(&self) -> usize {
                self.inner.write_unit()
            }
        }

        let tmp_dir = std::env::temp_dir().join(format!(
            "zr-archive-cli-midpass-{}-{}",
            std::process::id(),
            TEMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let disk = SimDisk::new(473, SimClock::new(0));
        let arch_dir = disk.dir("arch");
        let cfg = ArchiveConfig::new(
            0,
            1,
            CutPolicy {
                max_segment_bytes: 512,
                max_segment_age_ns: 0,
            },
            1024 * 1024,
        );
        let mut archive = Archive::open(Arc::clone(&arch_dir), cfg).unwrap();
        archive.append(Lsn(1), Timestamp(10), b"rec-00001").unwrap();
        archive.append(Lsn(2), Timestamp(20), b"rec-00002").unwrap();
        archive.flush_segment().unwrap();
        let seg_name = segment_file_name(Lsn(1));
        let seg_bytes = {
            let f = arch_dir.open(&seg_name).unwrap();
            let mut b = vec![0u8; f.len().unwrap() as usize];
            let n = f.read_at(0, &mut b).unwrap();
            assert_eq!(n, b.len());
            b
        };

        // Build an equal-length valid substitute segment for the swap case.
        let disk_alt = SimDisk::new(474, SimClock::new(0));
        let mut alt_archive = Archive::open(disk_alt.dir("alt"), cfg).unwrap();
        alt_archive
            .append(Lsn(1), Timestamp(10), b"ALT-00001")
            .unwrap();
        alt_archive
            .append(Lsn(2), Timestamp(20), b"ALT-00002")
            .unwrap();
        alt_archive.flush_segment().unwrap();
        let alt_bytes = {
            let f = disk_alt.dir("alt").open(&seg_name).unwrap();
            let mut b = vec![0u8; f.len().unwrap() as usize];
            let n = f.read_at(0, &mut b).unwrap();
            assert_eq!(n, b.len());
            b
        };
        assert_eq!(alt_bytes.len(), seg_bytes.len());

        for swap_to in [None, Some(alt_bytes)] {
            let out_path = tmp_dir.join(if swap_to.is_some() {
                "swapped.bin"
            } else {
                "flipped.bin"
            });
            // Pass 1 takes 1 read_at (file fits in 64 KiB buffer); Pass 2 starts at read index 1.
            let dir: Arc<dyn Dir> = Arc::new(MutatingDir {
                inner: Arc::clone(&arch_dir),
                target_seg: seg_name.clone(),
                seg_data: Arc::new(Mutex::new(seg_bytes.clone())),
                reads: Arc::new(AtomicUsize::new(0)),
                mutate_at: 1,
                swap_to,
            });
            let rcfg = RestoreArgs {
                dir: PathBuf::from("arch"),
                second_copy: None,
                from: Lsn(1),
                to: None,
                out: out_path.clone(),
                force: false,
                allow_short: false,
                json: false,
            };
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run_restore_with_dirs(&rcfg, dir, None, &mut out, &mut err);
            assert_eq!(code, EXIT_UNWELL, "err={}", String::from_utf8_lossy(&err));
            assert!(!out_path.exists());
            let leftovers: Vec<_> = fs::read_dir(&tmp_dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(".zr-restore-"))
                .collect();
            assert!(leftovers.is_empty(), "leftover temps: {leftovers:?}");
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
