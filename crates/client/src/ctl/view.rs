//! Offline `zr-ctl view` commands for stopped disk-backed views:
//! `status`, `check` (including `--clear-mark`), `backup`, `restore`
//! (paths `(a)`, `(b)`, `(c)` with `--peer`), `put-run` (path `(b')`), and
//! `rebuild` (path `(d)`).

use std::fmt::Write as _;
use std::io::Write;
use std::path::{Path, PathBuf};

use zr_runtime::view_tools::{
    BackupRecord, CheckLogOutcome, CheckReport, LogAnchor, LogSource, LogSummary, ManifestSummary,
    PathStatus, RestoreReport, RestoreSource, ViewBackupOptions, ViewBackupOutcome,
    ViewCheckOptions, ViewCheckOutcome, ViewConfigOverrides, ViewPutRunOptions, ViewRebuildOptions,
    ViewRebuildOutcome, ViewRestoreOptions, ViewStatusOptions, ViewStatusReport, ViewToolError,
    view_backup, view_check, view_put_run, view_rebuild, view_restore, view_status,
};

use super::{NO_ANSWER, OK, UNWELL, USAGE, parse_strict_u64};

const VIEW_USAGE: &str = "\
usage: zr-ctl [--json] view status <DIR> [--data DIR | --log DIR] [--from DIR]
              [--backup GEN] [--run RUN] [--partition N] [--replica R] [--replica-meta DIR]
       zr-ctl [--json] view check <DIR> [--backup GEN]
              [--clear-mark (--data DIR | --log DIR) [--expect-chain-hash HEX]]
              [--partition N] [--replica-meta DIR]
       zr-ctl [--json] view backup <DIR> (--data DIR | --log DIR | --no-log)
              [--partition N] [--replica R] [--replica-meta DIR] [--to DST]
              [--journal-segment-bytes N] [--max-batch-bytes N]
       zr-ctl [--json] view restore <DIR> (--backup GEN | --from DIR [--peer])
              (--data DIR | --log DIR) [--partition N] [--replica R] [--replica-meta DIR]
              [--cluster N] [--projection NAME] [--app-version VER]
              [--filter-key HEX32] [--journal-secret HEX_OR_U64]
              [--reads-only-through-step | --no-reads-only-through-step]
              [--journal-segment-bytes N] [--max-batch-bytes N]
              [--block-bytes N] [--run-bytes N]
       zr-ctl [--json] view put-run <DIR> --from DIR <RUN> [--data DIR]
       zr-ctl [--json] view rebuild <DIR> (--data DIR | --log DIR)
              [--partition N] [--replica-meta DIR]";

const VIEW_HELP: &str = "\
zr-ctl view: inspect, verify, back up, restore, and rebuild a stopped disk-backed view.

commands:
  status   strictly read-only inspection of any damage mark, marks_cleared count,
           local backups, and whether repair paths (a), (b), (b'), (c), and (d) are
           open or refused (never writes a mark)
  check    full uncached check of manifest, every block of every run, journal, and
           MARKS_CLEARED; writes DAMAGE on finding; with --clear-mark, removes
           DAMAGE and DAMAGE.tmp only if the whole view is clean and its checkpoint
           passes log chain-hash verification (increments MARKS_CLEARED)
  backup   take an offline hard-linked backup after flushing both tables, recording
           the partition log batch anchor at P (optional --to copies off-device)
  restore  repair a stopped view from its own backup (--backup GEN, path (a)), an
           off-device copy (--from DIR, path (b)), or a peer replica backup
           (--from DIR --peer, path (c))
  put-run  replace one damaged run file from an off-device copy (path (b')); keeps
           the view's own position with no partition log needed
  rebuild  empty a stopped view directory so the next node start rebuilds from
           position 1 (path (d)); refused once the log has released its start

exit status: 0 ok / clean / healthy; 1 damaged, marked, or refused;
             2 wrong command line; 3 I/O error
";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Subcommand {
    Status,
    Check,
    Backup,
    Restore,
    PutRun,
    Rebuild,
}

enum ParsedView {
    Help,
    Status {
        dir: PathBuf,
        json: bool,
        opts: ViewStatusOptions,
    },
    Check {
        dir: PathBuf,
        json: bool,
        opts: ViewCheckOptions,
    },
    Backup {
        dir: PathBuf,
        json: bool,
        opts: ViewBackupOptions,
    },
    Restore {
        dir: PathBuf,
        json: bool,
        opts: ViewRestoreOptions,
    },
    PutRun {
        dir: PathBuf,
        json: bool,
        opts: ViewPutRunOptions,
    },
    Rebuild {
        dir: PathBuf,
        json: bool,
        opts: ViewRebuildOptions,
    },
}

/// Executes `zr-ctl view <args...>`, writing output to `out` and errors to `err`.
pub(super) fn run_view(
    args: &[String],
    json_before: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let parsed = match parse_view_args(args, json_before) {
        Ok(p) => p,
        Err(why) => {
            let _ = writeln!(err, "zr-ctl view: {why}\n{VIEW_USAGE}");
            return USAGE;
        }
    };

    let outcome: Result<(String, i32), ViewToolError> = match parsed {
        ParsedView::Help => {
            let text = format!("{VIEW_USAGE}\n\n{VIEW_HELP}");
            Ok((text, OK))
        }
        ParsedView::Status { dir, json, opts } => view_status(&dir, &opts).map(|report| {
            let code = if report.is_healthy() { OK } else { UNWELL };
            let text = if json {
                render_status_json(&dir, &report)
            } else {
                render_status_text(&dir, &report)
            };
            (text, code)
        }),
        ParsedView::Check { dir, json, opts } => view_check(&dir, &opts).map(|res| {
            let code = if res.report.is_clean() { OK } else { UNWELL };
            let text = if json {
                render_check_json(&dir, &res)
            } else {
                render_check_text(&dir, &res)
            };
            (text, code)
        }),
        ParsedView::Backup { dir, json, opts } => view_backup(&dir, &opts).map(|res| {
            let text = if json {
                render_backup_json(&dir, &res)
            } else {
                render_backup_text(&dir, &res)
            };
            (text, OK)
        }),
        ParsedView::Restore { dir, json, opts } => view_restore(&dir, &opts).map(|report| {
            let text = if json {
                render_restore_json("view restore", &dir, &report)
            } else {
                render_restore_text(&dir, &report)
            };
            (text, OK)
        }),
        ParsedView::PutRun { dir, json, opts } => view_put_run(&dir, &opts).map(|report| {
            let text = if json {
                render_restore_json("view put-run", &dir, &report)
            } else {
                render_restore_text(&dir, &report)
            };
            (text, OK)
        }),
        ParsedView::Rebuild { dir, json, opts } => view_rebuild(&dir, &opts).map(|res| {
            let text = if json {
                render_rebuild_json(&dir, &res)
            } else {
                render_rebuild_text(&dir, &res)
            };
            (text, OK)
        }),
    };

    match outcome {
        Ok((text, code)) => match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
            Ok(()) => code,
            Err(e) => {
                let _ = writeln!(err, "zr-ctl view: could not write the answer: {e}");
                NO_ANSWER
            }
        },
        Err(ViewToolError::Refused(why) | ViewToolError::Corrupt(why)) => {
            let _ = writeln!(err, "zr-ctl view: {why}");
            UNWELL
        }
        Err(ViewToolError::Usage(why)) => {
            let _ = writeln!(err, "zr-ctl view: {why}\n{VIEW_USAGE}");
            USAGE
        }
        Err(ViewToolError::Io(e)) => {
            let _ = writeln!(err, "zr-ctl view: {e}");
            NO_ANSWER
        }
    }
}

fn take_val(
    flag: &str,
    inline: Option<&str>,
    iter: &mut std::slice::Iter<'_, String>,
) -> Result<String, String> {
    match inline {
        Some(v) => Ok(v.to_string()),
        None => iter
            .next()
            .cloned()
            .ok_or_else(|| format!("{flag} takes a value")),
    }
}

fn parse_view_args(args: &[String], json_before: bool) -> Result<ParsedView, String> {
    let mut iter = args.iter();
    let mut json = json_before;
    let mut sub: Option<Subcommand> = None;
    let mut after_double_dash = false;
    let mut positionals: Vec<String> = Vec::new();

    let mut data_dir: Option<PathBuf> = None;
    let mut log_dir: Option<PathBuf> = None;
    let mut replica_meta: Option<PathBuf> = None;
    let mut from_dir: Option<PathBuf> = None;
    let mut copy_to: Option<PathBuf> = None;
    let mut partition: Option<u32> = None;
    let mut replica: Option<u64> = None;
    let mut backup_gen: Option<u64> = None;
    let mut run_flag: Option<u64> = None;
    let mut peer = false;
    let mut clear_mark = false;
    let mut no_log = false;
    let mut expect_chain_hash: Option<u64> = None;

    let mut cluster: Option<u64> = None;
    let mut projection: Option<String> = None;
    let mut app_version: Option<String> = None;
    let mut filter_key: Option<[u8; 16]> = None;
    let mut journal_secret: Option<u64> = None;
    let mut reads_only_true = false;
    let mut reads_only_false = false;
    let mut journal_segment_bytes: Option<u64> = None;
    let mut max_batch_bytes: Option<usize> = None;
    let mut block_bytes: Option<usize> = None;
    let mut run_bytes: Option<u64> = None;

    while let Some(arg) = iter.next() {
        if after_double_dash {
            positionals.push(arg.clone());
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            continue;
        }
        let (name, inline) = match arg.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v)),
            _ => (arg.as_str(), None),
        };
        match name {
            "-h" | "--help" if inline.is_none() => return Ok(ParsedView::Help),
            "help" if sub.is_none() && inline.is_none() => return Ok(ParsedView::Help),
            "--json" if inline.is_none() => json = true,
            "status" if sub.is_none() && inline.is_none() => sub = Some(Subcommand::Status),
            "check" if sub.is_none() && inline.is_none() => sub = Some(Subcommand::Check),
            "backup" if sub.is_none() && inline.is_none() => sub = Some(Subcommand::Backup),
            "restore" if sub.is_none() && inline.is_none() => sub = Some(Subcommand::Restore),
            "put-run" if sub.is_none() && inline.is_none() => sub = Some(Subcommand::PutRun),
            "rebuild" if sub.is_none() && inline.is_none() => sub = Some(Subcommand::Rebuild),
            "--data" => set_once(
                &mut data_dir,
                PathBuf::from(take_val(name, inline, &mut iter)?),
                name,
            )?,
            "--log" => set_once(
                &mut log_dir,
                PathBuf::from(take_val(name, inline, &mut iter)?),
                name,
            )?,
            "--replica-meta" => set_once(
                &mut replica_meta,
                PathBuf::from(take_val(name, inline, &mut iter)?),
                name,
            )?,
            "--from" => set_once(
                &mut from_dir,
                PathBuf::from(take_val(name, inline, &mut iter)?),
                name,
            )?,
            "--to" => set_once(
                &mut copy_to,
                PathBuf::from(take_val(name, inline, &mut iter)?),
                name,
            )?,
            "--partition" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_strict_u64(&raw)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| {
                        format!("--partition {raw}: give a non-negative 32-bit integer")
                    })?;
                set_once(&mut partition, val, name)?;
            }
            "--replica" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_strict_u64(&raw)
                    .ok_or_else(|| format!("--replica {raw}: give a non-negative integer"))?;
                set_once(&mut replica, val, name)?;
            }
            "--backup" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_nonzero_u64(&raw).ok_or_else(|| {
                    format!("--backup {raw}: give a positive manifest generation")
                })?;
                set_once(&mut backup_gen, val, name)?;
            }
            "--run" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_run_arg(&raw).ok_or_else(|| {
                    format!("--run {raw}: give a positive run number or <20-digits>.run")
                })?;
                set_once(&mut run_flag, val, name)?;
            }
            "--peer" if inline.is_none() => peer = true,
            "--clear-mark" if inline.is_none() => clear_mark = true,
            "--no-log" if inline.is_none() => no_log = true,
            "--expect-chain-hash" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_hex_u64(&raw).ok_or_else(|| {
                    format!("--expect-chain-hash {raw}: give up to 16 hexadecimal digits")
                })?;
                set_once(&mut expect_chain_hash, val, name)?;
            }
            "--cluster" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_strict_u64(&raw)
                    .ok_or_else(|| format!("--cluster {raw}: give a non-negative integer"))?;
                set_once(&mut cluster, val, name)?;
            }
            "--projection" => set_once(&mut projection, take_val(name, inline, &mut iter)?, name)?,
            "--app-version" => {
                set_once(&mut app_version, take_val(name, inline, &mut iter)?, name)?
            }
            "--filter-key" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_hex_16(&raw).ok_or_else(|| {
                    format!("--filter-key {raw}: give exactly 32 hexadecimal characters")
                })?;
                set_once(&mut filter_key, val, name)?;
            }
            "--journal-secret" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_secret_u64(&raw).ok_or_else(|| {
                    "--journal-secret: give a decimal u64 or 0x-prefixed hexadecimal u64"
                        .to_string()
                })?;
                set_once(&mut journal_secret, val, name)?;
            }
            "--reads-only-through-step" if inline.is_none() => reads_only_true = true,
            "--no-reads-only-through-step" if inline.is_none() => reads_only_false = true,
            "--journal-segment-bytes" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_nonzero_u64(&raw).ok_or_else(|| {
                    format!("--journal-segment-bytes {raw}: give a positive byte count")
                })?;
                set_once(&mut journal_segment_bytes, val, name)?;
            }
            "--max-batch-bytes" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_nonzero_u64(&raw)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| {
                        format!("--max-batch-bytes {raw}: give a positive byte count")
                    })?;
                set_once(&mut max_batch_bytes, val, name)?;
            }
            "--block-bytes" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_nonzero_u64(&raw)
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| format!("--block-bytes {raw}: give a positive byte count"))?;
                set_once(&mut block_bytes, val, name)?;
            }
            "--run-bytes" => {
                let raw = take_val(name, inline, &mut iter)?;
                let val = parse_nonzero_u64(&raw)
                    .ok_or_else(|| format!("--run-bytes {raw}: give a positive byte count"))?;
                set_once(&mut run_bytes, val, name)?;
            }
            _ if sub.is_some() && !arg.starts_with('-') => positionals.push(arg.clone()),
            _ => return Err(format!("{arg}: not understood")),
        }
    }

    let sub = sub.ok_or(
        "say what view command to run: status, check, backup, restore, put-run, or rebuild",
    )?;

    if data_dir.is_some() && log_dir.is_some() {
        return Err("pass either --data <DIR> or --log <DIR>, not both".into());
    }
    if replica_meta.is_some() && log_dir.is_none() {
        return Err("--replica-meta requires --log <DIR>".into());
    }
    if reads_only_true && reads_only_false {
        return Err(
            "pass either --reads-only-through-step or --no-reads-only-through-step, not both"
                .into(),
        );
    }

    let reads_only_through_step = if reads_only_true {
        Some(true)
    } else if reads_only_false {
        Some(false)
    } else {
        None
    };

    let has_identity_overrides = cluster.is_some()
        || projection.is_some()
        || app_version.is_some()
        || filter_key.is_some()
        || journal_secret.is_some()
        || reads_only_through_step.is_some()
        || block_bytes.is_some()
        || run_bytes.is_some();
    let has_journal_sizing = journal_segment_bytes.is_some() || max_batch_bytes.is_some();

    if has_identity_overrides && sub != Subcommand::Restore {
        return Err(
            "--cluster, --projection, --app-version, --filter-key, --journal-secret, \
             --reads-only-through-step, --block-bytes, and --run-bytes are only for restore"
                .into(),
        );
    }
    if has_journal_sizing && !matches!(sub, Subcommand::Backup | Subcommand::Restore) {
        return Err(
            "--journal-segment-bytes and --max-batch-bytes are only for backup and restore".into(),
        );
    }
    if peer && sub != Subcommand::Restore {
        return Err("--peer is only for restore".into());
    }
    if clear_mark && sub != Subcommand::Check {
        return Err("--clear-mark is only for check".into());
    }
    if expect_chain_hash.is_some() && !(sub == Subcommand::Check && clear_mark) {
        return Err("--expect-chain-hash requires check --clear-mark".into());
    }
    if no_log && sub != Subcommand::Backup {
        return Err("--no-log is only for backup".into());
    }
    if copy_to.is_some() && sub != Subcommand::Backup {
        return Err("--to is only for backup".into());
    }
    if run_flag.is_some() && sub != Subcommand::Status {
        return Err("--run is only for status (pass <RUN> positionally to put-run)".into());
    }

    let log = LogSource {
        data_dir,
        log_dir,
        replica_meta,
        partition,
    };
    let overrides = ViewConfigOverrides {
        cluster,
        partition,
        projection,
        app_version,
        filter_key,
        journal_secret,
        reads_only_through_step,
        journal_segment_bytes,
        max_batch_bytes,
        block_bytes,
        run_bytes,
    };

    match sub {
        Subcommand::Status => {
            let dir = one_dir(positionals, "status requires <DIR>")?;
            Ok(ParsedView::Status {
                dir,
                json,
                opts: ViewStatusOptions {
                    log,
                    from_dir,
                    backup_generation: backup_gen,
                    run_number: run_flag,
                    replica: replica.unwrap_or(0),
                },
            })
        }
        Subcommand::Check => {
            if from_dir.is_some() || replica.is_some() {
                return Err("--from and --replica cannot be used with check".into());
            }
            if clear_mark && backup_gen.is_some() {
                return Err("--clear-mark cannot be combined with --backup".into());
            }
            if clear_mark && log.data_dir.is_none() && log.log_dir.is_none() {
                return Err("check --clear-mark requires --data <DIR> or --log <DIR>".into());
            }
            let dir = one_dir(positionals, "check requires <DIR>")?;
            Ok(ParsedView::Check {
                dir,
                json,
                opts: ViewCheckOptions {
                    clear_mark,
                    backup_generation: backup_gen,
                    log,
                    expect_chain_hash,
                },
            })
        }
        Subcommand::Backup => {
            if from_dir.is_some() || backup_gen.is_some() {
                return Err("--from and --backup cannot be used with backup".into());
            }
            if no_log && (log.data_dir.is_some() || log.log_dir.is_some()) {
                return Err("--no-log cannot be combined with --data or --log".into());
            }
            if !no_log && log.data_dir.is_none() && log.log_dir.is_none() {
                return Err(
                    "backup requires --data <DIR> or --log <DIR> (or pass --no-log)".into(),
                );
            }
            let dir = one_dir(positionals, "backup requires <DIR>")?;
            Ok(ParsedView::Backup {
                dir,
                json,
                opts: ViewBackupOptions {
                    log,
                    no_log,
                    replica: replica.unwrap_or(0),
                    copy_to,
                    overrides,
                },
            })
        }
        Subcommand::Restore => {
            if log.data_dir.is_none() && log.log_dir.is_none() {
                return Err("restore requires --data <DIR> or --log <DIR>".into());
            }
            let source = match (backup_gen, from_dir, peer) {
                (Some(_), Some(_), _) => {
                    return Err(
                        "restore accepts either --backup <GEN> or --from <DIR>, not both".into(),
                    );
                }
                (Some(_), None, true) => {
                    return Err(
                        "--peer requires --from <DIR> and cannot be used with --backup".into(),
                    );
                }
                (Some(g), None, false) => RestoreSource::OwnBackup(g),
                (None, Some(path), false) => RestoreSource::OffDeviceCopy(path),
                (None, Some(path), true) => RestoreSource::PeerCopy(path),
                (None, None, _) => {
                    return Err("restore requires --backup <GEN> or --from <DIR> [--peer]".into());
                }
            };
            let dir = one_dir(positionals, "restore requires <DIR>")?;
            Ok(ParsedView::Restore {
                dir,
                json,
                opts: ViewRestoreOptions {
                    source,
                    log,
                    replica: replica.unwrap_or(0),
                    overrides,
                },
            })
        }
        Subcommand::PutRun => {
            if log.log_dir.is_some()
                || log.replica_meta.is_some()
                || log.partition.is_some()
                || backup_gen.is_some()
                || replica.is_some()
            {
                return Err(
                    "put-run accepts only --from <DIR> (and optional --data <DIR> for node lock)"
                        .into(),
                );
            }
            let from_dir = from_dir.ok_or("put-run requires --from <DIR>")?;
            if positionals.len() != 2 {
                return Err("put-run requires <DIR> and <RUN>".into());
            }
            let mut it = positionals.into_iter();
            let dir = PathBuf::from(it.next().ok_or("put-run requires <DIR>")?);
            let run_raw = it.next().ok_or("put-run requires <RUN>")?;
            let run_number = parse_run_arg(&run_raw).ok_or_else(|| {
                format!("put-run: {run_raw}: give a positive run number or <20-digits>.run")
            })?;
            Ok(ParsedView::PutRun {
                dir,
                json,
                opts: ViewPutRunOptions {
                    from_dir,
                    run_number,
                    data_dir: log.data_dir,
                },
            })
        }
        Subcommand::Rebuild => {
            if from_dir.is_some() || backup_gen.is_some() || replica.is_some() {
                return Err("--from, --backup, and --replica cannot be used with rebuild".into());
            }
            if log.data_dir.is_none() && log.log_dir.is_none() {
                return Err("rebuild requires --data <DIR> or --log <DIR>".into());
            }
            let dir = one_dir(positionals, "rebuild requires <DIR>")?;
            Ok(ParsedView::Rebuild {
                dir,
                json,
                opts: ViewRebuildOptions { log },
            })
        }
    }
}

fn one_dir(positionals: Vec<String>, msg: &str) -> Result<PathBuf, String> {
    if positionals.len() != 1 {
        return Err(msg.to_string());
    }
    positionals
        .into_iter()
        .next()
        .map(PathBuf::from)
        .ok_or_else(|| msg.to_string())
}

fn set_once<T>(slot: &mut Option<T>, val: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("{flag} was given more than once"));
    }
    *slot = Some(val);
    Ok(())
}

fn parse_nonzero_u64(raw: &str) -> Option<u64> {
    parse_strict_u64(raw).filter(|&v| v > 0)
}

fn parse_run_arg(raw: &str) -> Option<u64> {
    if let Some(stem) = raw.strip_suffix(".run") {
        if stem.len() == 20 && stem.bytes().all(|b| b.is_ascii_digit()) {
            return stem.parse::<u64>().ok().filter(|&v| v > 0);
        }
        return None;
    }
    parse_nonzero_u64(raw)
}

fn parse_hex_u64(raw: &str) -> Option<u64> {
    let hex = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

fn parse_secret_u64(raw: &str) -> Option<u64> {
    if raw.starts_with("0x") || raw.starts_with("0X") {
        parse_hex_u64(raw)
    } else {
        parse_strict_u64(raw)
    }
}

fn parse_hex_16(raw: &str) -> Option<[u8; 16]> {
    let hex = raw
        .strip_prefix("0x")
        .or_else(|| raw.strip_prefix("0X"))
        .unwrap_or(raw);
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let pair = hex.get(i * 2..i * 2 + 2)?;
        *slot = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Text renderers
// ---------------------------------------------------------------------------

fn render_status_text(dir: &Path, r: &ViewStatusReport) -> String {
    let mut out = String::new();
    let state = if r.is_healthy() { "healthy" } else { "damaged" };
    let _ = writeln!(out, "view: {} ({state})", dir.display());
    match (&r.damage_mark, &r.damage_mark_error) {
        (Some(mark), _) => {
            let _ = writeln!(out, "damage_mark: {mark}");
        }
        (None, Some(err)) => {
            let _ = writeln!(out, "damage_mark: unreadable ({err})");
        }
        (None, None) => {
            let _ = writeln!(out, "damage_mark: none");
        }
    }
    if r.has_damage_tmp {
        let _ = writeln!(out, "damage_tmp: present");
    }
    match &r.marks_cleared {
        Ok(n) => {
            let _ = writeln!(out, "marks_cleared: {n}");
        }
        Err(err) => {
            let _ = writeln!(out, "marks_cleared: corrupt ({err})");
        }
    }
    match (&r.manifest, &r.manifest_error) {
        (Some(m), _) => {
            let _ = writeln!(
                out,
                "manifest: gen {} position {} epoch {} journal_seq {} cluster {} partition {} \
                 projection {:?} app_version {:?} reads_only_through_step={} unit={} block={} \
                 runs={}",
                m.generation,
                m.position,
                m.journal_epoch,
                m.journal_seq,
                m.cluster,
                m.partition,
                m.projection,
                m.app_version,
                m.reads_only_through_step,
                m.unit_bytes,
                m.block_bytes,
                m.run_count
            );
        }
        (None, Some(err)) => {
            let _ = writeln!(out, "manifest: unavailable ({err})");
        }
        (None, None) => {
            let _ = writeln!(out, "manifest: none");
        }
    }
    if let Some(err) = &r.local_backups_error {
        let _ = writeln!(out, "local_backups: unreadable ({err})");
    } else if r.local_backups.is_empty() {
        let _ = writeln!(out, "local_backups: none");
    } else {
        let _ = writeln!(out, "local_backups: {}", r.local_backups.len());
        for bk in &r.local_backups {
            match bk.anchor {
                Some(a) => {
                    let _ = writeln!(
                        out,
                        "  backup-{:020}: position {} replica {} anchor first={} count={} \
                         chain_hash={:016x}",
                        bk.generation, bk.position, bk.replica, a.first, a.count, a.chain_hash
                    );
                }
                None => {
                    let _ = writeln!(
                        out,
                        "  backup-{:020}: position {} replica {} anchor=none",
                        bk.generation, bk.position, bk.replica
                    );
                }
            }
        }
    }
    match (&r.log, &r.log_error) {
        (Some(log), _) => {
            let first = log
                .first_lsn
                .map_or_else(|| "none".to_string(), |l| l.to_string());
            let _ = writeln!(
                out,
                "log: {} first={} start={} commit={} base={} recovering={} retains_start={}",
                log.kind.as_str(),
                first,
                log.log_start,
                log.commit_lsn,
                log.base_lsn,
                log.recovering,
                log.retains_start
            );
        }
        (None, Some(err)) => {
            let _ = writeln!(out, "log: unavailable ({err})");
        }
        (None, None) => {
            let _ = writeln!(out, "log: not supplied");
        }
    }
    let _ = writeln!(out, "repair_paths:");
    for p in &r.paths {
        let verdict = if p.open { "open" } else { "refused" };
        let detail = p.reasons.join("; ");
        let _ = writeln!(out, "  ({}) {} — {verdict}: {detail}", p.code, p.label);
    }
    if r.clear_mark_applicable {
        let _ = writeln!(
            out,
            "clear_mark: available via `zr-ctl view check <DIR> --clear-mark (--data|--log)` if \
             all files pass a full uncached check"
        );
    }
    out
}

fn render_check_text(dir: &Path, res: &ViewCheckOutcome) -> String {
    let mut out = String::new();
    if let Some(g) = res.backup_generation {
        let _ = writeln!(out, "backup: {}/backup-{g:020}", dir.display());
    } else {
        let _ = writeln!(out, "view: {}", dir.display());
    }
    let _ = writeln!(out, "{}", res.report);
    if res.report.mark_written {
        let _ = writeln!(out, "damage_mark: written");
    } else if res.mark_cleared {
        let _ = writeln!(out, "damage_mark: cleared");
    } else if res.report.already_marked {
        let _ = writeln!(out, "damage_mark: kept (present)");
    } else {
        let _ = writeln!(out, "damage_mark: none");
    }
    if let Some(n) = res.marks_cleared {
        let _ = writeln!(out, "marks_cleared: {n}");
    }
    match res.log_outcome {
        CheckLogOutcome::NotChecked => {}
        CheckLogOutcome::ChainHashMatched { checkpoint, anchor } => {
            let _ = writeln!(
                out,
                "log_check: matched checkpoint {checkpoint} (batch first={}, count={}, \
                 chain_hash={:016x})",
                anchor.first, anchor.count, anchor.chain_hash
            );
        }
        CheckLogOutcome::LogReleased {
            checkpoint,
            log_start,
        } => {
            let _ = writeln!(
                out,
                "log_check: log does not reach checkpoint {checkpoint} (log starts at {log_start})"
            );
        }
        CheckLogOutcome::UnchainedFormat1 { checkpoint } => {
            let _ = writeln!(
                out,
                "log_check: checkpoint {checkpoint} is in a legacy format-1 segment (no chain hash)"
            );
        }
    }
    out
}

fn render_backup_text(dir: &Path, res: &ViewBackupOutcome) -> String {
    let mut out = String::new();
    let b = &res.result;
    let bk_name = b.dir_name.as_deref().unwrap_or("(copy)");
    let _ = writeln!(
        out,
        "backup ok: {}/{bk_name} gen={} position={} replica={} epoch={} journal_seq={} runs={}",
        dir.display(),
        b.generation,
        b.position,
        b.replica,
        b.journal_epoch,
        b.journal_seq,
        b.runs
    );
    match b.anchor {
        Some(a) => {
            let _ = writeln!(
                out,
                "anchor: first={} count={} chain_hash={:016x}",
                a.first, a.count, a.chain_hash
            );
        }
        None => {
            let note = res
                .anchor_note
                .as_deref()
                .unwrap_or("backup carries no chain hash");
            let _ = writeln!(out, "anchor: none ({note})");
        }
    }
    if let Some(dst) = &res.copied_to {
        let _ = writeln!(out, "copied_to: {}", dst.display());
    }
    out
}

fn render_restore_text(dir: &Path, report: &RestoreReport) -> String {
    format!("view: {}\n{report}\n", dir.display())
}

fn render_rebuild_text(dir: &Path, res: &ViewRebuildOutcome) -> String {
    format!(
        "rebuilt view directory {}: removed {} file(s) and {} dir(s); cleared_damage_mark={}; \
         log {} retains position 1 (commit {}); start the node to replay from position 1\n",
        dir.display(),
        res.files_removed,
        res.dirs_removed,
        res.cleared_damage_mark,
        res.log.kind.as_str(),
        res.log.commit_lsn
    )
}

// ---------------------------------------------------------------------------
// JSON renderers (RFC 8259 string escaping, single compact line + '\n')
// ---------------------------------------------------------------------------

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

fn push_opt_str(out: &mut String, s: Option<&str>) {
    match s {
        Some(v) => push_json_str(out, v),
        None => out.push_str("null"),
    }
}

fn push_anchor_json(out: &mut String, anchor: Option<LogAnchor>) {
    match anchor {
        None => out.push_str("null"),
        Some(a) => {
            let _ = write!(
                out,
                "{{\"first\":{},\"count\":{},\"chain_hash\":\"{:016x}\"}}",
                a.first.0, a.count, a.chain_hash
            );
        }
    }
}

fn push_backup_record_json(out: &mut String, bk: &BackupRecord) {
    let _ = write!(
        out,
        "{{\"generation\":{},\"dir_name\":\"backup-{:020}\",\"replica\":{},\"position\":{},\
         \"journal_epoch\":{},\"journal_seq\":{},\"anchor\":",
        bk.generation, bk.generation, bk.replica, bk.position.0, bk.journal_epoch, bk.journal_seq
    );
    push_anchor_json(out, bk.anchor);
    out.push('}');
}

fn push_manifest_json(out: &mut String, m: Option<&ManifestSummary>) {
    let Some(m) = m else {
        out.push_str("null");
        return;
    };
    let _ = write!(
        out,
        "{{\"generation\":{},\"position\":{},\"journal_epoch\":{},\"journal_seq\":{},\
         \"partition\":{},\"cluster\":{},\"projection\":",
        m.generation, m.position.0, m.journal_epoch, m.journal_seq, m.partition, m.cluster
    );
    push_json_str(out, &m.projection);
    out.push_str(",\"app_version\":");
    push_json_str(out, &m.app_version);
    let _ = write!(
        out,
        ",\"reads_only_through_step\":{},\"unit_bytes\":{},\"block_bytes\":{},\"run_count\":{}}}",
        m.reads_only_through_step, m.unit_bytes, m.block_bytes, m.run_count
    );
}

fn push_log_json(out: &mut String, log: Option<&LogSummary>) {
    let Some(l) = log else {
        out.push_str("null");
        return;
    };
    let _ = write!(out, "{{\"kind\":\"{}\",\"first_lsn\":", l.kind.as_str());
    match l.first_lsn {
        Some(f) => {
            let _ = write!(out, "{}", f.0);
        }
        None => out.push_str("null"),
    }
    let _ = write!(
        out,
        ",\"log_start\":{},\"commit_lsn\":{},\"base_lsn\":{},\"recovering\":{},\
         \"retains_start\":{}}}",
        l.log_start.0, l.commit_lsn.0, l.base_lsn.0, l.recovering, l.retains_start
    );
}

fn push_check_report_json(out: &mut String, r: &CheckReport) {
    let _ = write!(
        out,
        "{{\"clean\":{},\"manifest_generation\":{},\"manifest_position\":{},\"checkpoint\":{},\
         \"journal_epoch\":{},\"journal_seq\":{},\"manifests_read\":{},\"manifest_bytes_read\":{},\
         \"runs_read\":{},\"blocks_read\":{},\"data_blocks_read\":{},\"index_blocks_read\":{},\
         \"filter_blocks_read\":{},\"entries_read\":{},\"deletes_read\":{},\"run_bytes_read\":{},\
         \"journal_segments_read\":{},\"journal_records_read\":{},\"journal_bytes_read\":{},\
         \"total_bytes_read\":{},\"already_marked\":{},\"mark_written\":{},\"first_finding\":",
        r.is_clean(),
        r.manifest_generation,
        r.manifest_position.0,
        r.checkpoint.0,
        r.journal_epoch,
        r.journal_seq,
        r.manifests_read,
        r.manifest_bytes_read,
        r.runs_read,
        r.blocks_read,
        r.data_blocks_read,
        r.index_blocks_read,
        r.filter_blocks_read,
        r.entries_read,
        r.deletes_read,
        r.run_bytes_read,
        r.journal_segments_read,
        r.journal_records_read,
        r.journal_bytes_read,
        r.total_bytes_read,
        r.already_marked,
        r.mark_written
    );
    match &r.first_finding {
        None => out.push_str("null"),
        Some(f) => {
            out.push_str("{\"kind\":");
            push_json_str(out, &f.kind.to_string());
            out.push_str(",\"file\":");
            push_json_str(out, &f.file);
            let _ = write!(
                out,
                ",\"file_number\":{},\"unit\":{},\"first_lsn\":{},\"last_lsn\":{},\
                 \"expected_crc\":\"{:08x}\",\"found_crc\":\"{:08x}\",\"detail\":",
                f.file_number, f.unit, f.first_lsn.0, f.last_lsn.0, f.expected_crc, f.found_crc
            );
            push_json_str(out, &f.detail);
            out.push('}');
        }
    }
    out.push('}');
}

fn push_path_status_json(out: &mut String, p: &PathStatus) {
    out.push_str("{\"code\":");
    push_json_str(out, p.code);
    out.push_str(",\"label\":");
    push_json_str(out, p.label);
    let _ = write!(out, ",\"open\":{},\"reasons\":[", p.open);
    for (i, reason) in p.reasons.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_json_str(out, reason);
    }
    out.push_str("]}");
}

fn render_status_json(dir: &Path, r: &ViewStatusReport) -> String {
    let mut out = String::from("{\"command\":\"view status\",\"dir\":");
    push_json_str(&mut out, &dir.display().to_string());
    let _ = write!(out, ",\"healthy\":{},\"damage_mark\":", r.is_healthy());
    push_opt_str(&mut out, r.damage_mark.as_deref());
    out.push_str(",\"damage_mark_error\":");
    push_opt_str(&mut out, r.damage_mark_error.as_deref());
    let _ = write!(
        out,
        ",\"has_damage_tmp\":{},\"marks_cleared\":",
        r.has_damage_tmp
    );
    match &r.marks_cleared {
        Ok(n) => {
            let _ = write!(out, "{n},\"marks_cleared_error\":null");
        }
        Err(err) => {
            out.push_str("null,\"marks_cleared_error\":");
            push_json_str(&mut out, err);
        }
    }
    out.push_str(",\"manifest\":");
    push_manifest_json(&mut out, r.manifest.as_ref());
    out.push_str(",\"manifest_error\":");
    push_opt_str(&mut out, r.manifest_error.as_deref());
    out.push_str(",\"local_backups\":[");
    for (i, bk) in r.local_backups.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_backup_record_json(&mut out, bk);
    }
    out.push_str("],\"local_backups_error\":");
    push_opt_str(&mut out, r.local_backups_error.as_deref());
    out.push_str(",\"log\":");
    push_log_json(&mut out, r.log.as_ref());
    out.push_str(",\"log_error\":");
    push_opt_str(&mut out, r.log_error.as_deref());
    out.push_str(",\"paths\":[");
    for (i, p) in r.paths.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        push_path_status_json(&mut out, p);
    }
    let _ = writeln!(
        out,
        "],\"clear_mark_applicable\":{}}}",
        r.clear_mark_applicable
    );
    out
}

fn render_check_json(dir: &Path, res: &ViewCheckOutcome) -> String {
    let mut out = String::from("{\"command\":\"view check\",\"dir\":");
    push_json_str(&mut out, &dir.display().to_string());
    out.push_str(",\"backup_generation\":");
    match res.backup_generation {
        Some(g) => {
            let _ = write!(out, "{g}");
        }
        None => out.push_str("null"),
    }
    let _ = write!(
        out,
        ",\"mark_cleared\":{},\"marks_cleared\":",
        res.mark_cleared
    );
    match res.marks_cleared {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"log_check\":");
    match res.log_outcome {
        CheckLogOutcome::NotChecked => out.push_str("null"),
        CheckLogOutcome::ChainHashMatched { checkpoint, anchor } => {
            let _ = write!(
                out,
                "{{\"status\":\"chain_hash_matched\",\"checkpoint\":{},\"anchor\":",
                checkpoint.0
            );
            push_anchor_json(&mut out, Some(anchor));
            out.push('}');
        }
        CheckLogOutcome::LogReleased {
            checkpoint,
            log_start,
        } => {
            let _ = write!(
                out,
                "{{\"status\":\"log_does_not_reach\",\"checkpoint\":{},\"log_start\":{}}}",
                checkpoint.0, log_start.0
            );
        }
        CheckLogOutcome::UnchainedFormat1 { checkpoint } => {
            let _ = write!(
                out,
                "{{\"status\":\"unchained_format1\",\"checkpoint\":{}}}",
                checkpoint.0
            );
        }
    }
    out.push_str(",\"report\":");
    push_check_report_json(&mut out, &res.report);
    out.push_str("}\n");
    out
}

fn render_backup_json(dir: &Path, res: &ViewBackupOutcome) -> String {
    let b = &res.result;
    let mut out = String::from("{\"command\":\"view backup\",\"dir\":");
    push_json_str(&mut out, &dir.display().to_string());
    let _ = write!(out, ",\"generation\":{},\"dir_name\":", b.generation);
    push_opt_str(&mut out, b.dir_name.as_deref());
    let _ = write!(
        out,
        ",\"replica\":{},\"position\":{},\"journal_epoch\":{},\"journal_seq\":{},\"runs\":{},\
         \"anchor\":",
        b.replica, b.position.0, b.journal_epoch, b.journal_seq, b.runs
    );
    push_anchor_json(&mut out, b.anchor);
    out.push_str(",\"anchor_note\":");
    push_opt_str(&mut out, res.anchor_note.as_deref());
    out.push_str(",\"copied_to\":");
    let copied = res.copied_to.as_ref().map(|p| p.display().to_string());
    push_opt_str(&mut out, copied.as_deref());
    out.push_str("}\n");
    out
}

fn render_restore_json(command: &str, dir: &Path, report: &RestoreReport) -> String {
    let mut out = String::from("{\"command\":");
    push_json_str(&mut out, command);
    out.push_str(",\"dir\":");
    push_json_str(&mut out, &dir.display().to_string());
    out.push_str(",\"path\":");
    push_json_str(&mut out, &report.path.to_string());
    let _ = write!(
        out,
        ",\"source_generation\":{},\"restored_generation\":{},\"position\":{},\"new_epoch\":{},\
         \"runs_restored\":{},\"marks_cleared_reset\":{},\"check\":",
        report.source_generation,
        report.restored_generation,
        report.position.0,
        report.new_epoch,
        report.runs_restored,
        report.marks_cleared_reset
    );
    push_check_report_json(&mut out, &report.check);
    out.push_str("}\n");
    out
}

fn render_rebuild_json(dir: &Path, res: &ViewRebuildOutcome) -> String {
    let mut out = String::from("{\"command\":\"view rebuild\",\"dir\":");
    push_json_str(&mut out, &dir.display().to_string());
    let _ = write!(
        out,
        ",\"files_removed\":{},\"dirs_removed\":{},\"cleared_damage_mark\":{},\"log\":",
        res.files_removed, res.dirs_removed, res.cleared_damage_mark
    );
    push_log_json(&mut out, Some(&res.log));
    out.push_str("}\n");
    out
}
