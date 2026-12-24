//! Checks that `docs/OPERATIONS.md` covers every refusal code, startup error
//! code, health entry, Prometheus metric family, in-process counter field,
//! operator HTTP endpoint, `zr-ctl` subcommand, and required runbook procedure.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use zero_rs_server::{EdgeStats, Latency, ProtocolStats, Refused, ServerHealth};
use zr_core::{RefusalCode, ScrubDamage, TenantUse};
use zr_gateway::GatewayStats;
use zr_runtime::{
    BreachWindow, DiskCalls, DiskStats, DroppedMessage, EngineStats, FollowerKind, FollowerLag,
    GroupStats, HandOffs, Health, LinkStats, MissingBlob, PartitionStats, RuntimeErrorCode,
};
use zr_web::error::{refusal_name, refusal_status};

/// Workspace root when running inside the repository checkout.
const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

/// Reads a file relative to the workspace root, returning `None` only when this
/// crate is built standalone outside the workspace (for example, `cargo package`).
fn workspace_root() -> Option<&'static Path> {
    let root = Path::new(WORKSPACE);
    root.join("crates/server/src/metrics.rs")
        .is_file()
        .then_some(root)
}

fn read_workspace(root: &Path, rel: &str) -> String {
    let path = root.join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn read_doc(root: &Path) -> String {
    read_workspace(root, "docs/OPERATIONS.md")
}

/// Returns the part of a Rust source file before its trailing `#[cfg(test)] mod tests`.
fn production_source(src: &str) -> &str {
    src.split("\n#[cfg(test)]\nmod tests").next().unwrap_or(src)
}

/// Asserts that `token` appears wrapped in backticks in `docs/OPERATIONS.md`,
/// avoiding false matches against substrings inside ordinary prose.
fn assert_backticked(doc: &str, token: &str, context: &str) {
    let needle = format!("`{token}`");
    assert!(
        doc.contains(&needle),
        "docs/OPERATIONS.md is missing {context} {needle}"
    );
}

/// Extracts every `pub <field>:` declared inside `pub struct <name> { ... }`.
fn extract_pub_struct_fields(src: &str, struct_name: &str) -> Vec<String> {
    let header = format!("pub struct {struct_name} {{");
    let start = src
        .find(&header)
        .unwrap_or_else(|| panic!("could not locate `{header}`"));
    let body = &src[start + header.len()..];
    let end = body
        .find("\n}")
        .unwrap_or_else(|| panic!("could not locate closing brace of `{header}`"));
    let mut fields = Vec::new();
    for line in body[..end].lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pub ")
            && let Some((name, _)) = rest.split_once(':')
        {
            let name = name.trim();
            if !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            {
                fields.push(name.to_string());
            }
        }
    }
    assert!(
        !fields.is_empty(),
        "parsed zero pub fields for `{struct_name}`"
    );
    fields
}

/// Extracts every escaped JSON object key (`\"<key>\":`) emitted inside
/// `fn health_json(...)`.
fn extract_health_json_keys(src: &str) -> BTreeSet<String> {
    let start = src
        .find("fn health_json(")
        .expect("could not locate `fn health_json(`");
    let body = &src[start..];
    let end = body
        .find("\n}")
        .expect("could not locate end of `health_json`");
    let bytes = &body.as_bytes()[..end];
    let mut keys = BTreeSet::new();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'\\' && bytes[i + 1] == b'"' {
            let key_start = i + 2;
            let mut j = key_start;
            while j < bytes.len()
                && (bytes[j].is_ascii_lowercase() || bytes[j].is_ascii_digit() || bytes[j] == b'_')
            {
                j += 1;
            }
            if j > key_start
                && j + 2 < bytes.len()
                && bytes[j] == b'\\'
                && bytes[j + 1] == b'"'
                && bytes[j + 2] == b':'
            {
                keys.insert(body[key_start..j].to_string());
                i = j + 3;
                continue;
            }
        }
        i += 1;
    }
    keys
}

/// Extracts quoted plain-identifier literals starting with `prefix` from
/// non-comment lines of `src`.
fn extract_quoted_tokens(src: &str, prefix: &str, allow_hyphen: bool) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for line in src.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        let bytes = trimmed.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            // Skip char literals such as `'"'` so they cannot invert string quote parity.
            if bytes[i] == b'\'' {
                if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    i += 4;
                    continue;
                }
                if i + 2 < bytes.len() && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                    i += 3;
                    continue;
                }
            }
            if bytes[i] == b'"' && (i == 0 || bytes[i - 1] != b'\\') {
                let start = i + 1;
                let mut j = start;
                while j < bytes.len() {
                    if bytes[j] == b'\\' {
                        j = (j + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[j] == b'"' {
                        break;
                    }
                    j += 1;
                }
                if j < bytes.len() {
                    let candidate = &trimmed[start..j];
                    if let Some(rest) = candidate.strip_prefix(prefix)
                        && !rest.is_empty()
                        && rest.bytes().all(|b| {
                            b.is_ascii_lowercase()
                                || b.is_ascii_digit()
                                || b == b'_'
                                || (allow_hyphen && b == b'-')
                        })
                    {
                        out.insert(candidate.to_string());
                    }
                    i = j + 1;
                    continue;
                }
                break;
            }
            i += 1;
        }
    }
    out
}

/// Finds the first `"zr_<ident>"` argument passed to each call of `fn_name(`.
fn extract_latency_prefixes(src: &str, fn_name: &str) -> BTreeSet<String> {
    let needle = format!("{fn_name}(");
    let mut prefixes = BTreeSet::new();
    let mut rest = src;
    while let Some(pos) = rest.find(&needle) {
        let after = &rest[pos + needle.len()..];
        if let Some(close) = after.find(')') {
            let call_args = &after[..close];
            let tokens = extract_quoted_tokens(call_args, "zr_", false);
            if let Some(first) = tokens.into_iter().next() {
                prefixes.insert(first);
            }
        }
        rest = after;
    }
    prefixes
}

/// Extracts every Prometheus metric family emitted by `crates/server/src/metrics.rs`.
fn extract_metric_families(src: &str) -> BTreeSet<String> {
    let prod = production_source(src);
    let mut latency_prefixes = extract_latency_prefixes(prod, "render_thread_latency");
    latency_prefixes.extend(extract_latency_prefixes(prod, "render_merged_latency"));
    let mut families = BTreeSet::new();
    for prefix in &latency_prefixes {
        families.insert(format!("{prefix}_samples_total"));
        families.insert(format!("{prefix}_nanoseconds"));
        families.insert(format!("{prefix}_max_nanoseconds"));
    }
    for token in extract_quoted_tokens(prod, "zr_", false) {
        if !latency_prefixes.contains(&token) {
            families.insert(token);
        }
    }
    families
}

/// Exhaustive map of every `RefusalCode` variant so adding a variant fails to
/// compile until it is covered here and in `docs/OPERATIONS.md`.
fn refusal_doc_name(code: RefusalCode) -> &'static str {
    match code {
        RefusalCode::Overloaded => "Overloaded",
        RefusalCode::Stopped => "Stopped",
        RefusalCode::Unauthorized => "Unauthorized",
        RefusalCode::Forbidden => "Forbidden",
        RefusalCode::TooLarge => "TooLarge",
        RefusalCode::BadMessage => "BadMessage",
        RefusalCode::TooEarly => "TooEarly",
        RefusalCode::RateLimited => "RateLimited",
        RefusalCode::NotFound => "NotFound",
        RefusalCode::Unsupported => "Unsupported",
        RefusalCode::ShuttingDown => "ShuttingDown",
        RefusalCode::Internal => "Internal",
        RefusalCode::NotLeader => "NotLeader",
        RefusalCode::PositionLost => "PositionLost",
        RefusalCode::NotCaughtUp => "NotCaughtUp",
        RefusalCode::Damaged => "Damaged",
        RefusalCode::Unavailable => "Unavailable",
        RefusalCode::Moved => "Moved",
        RefusalCode::Unknown => "Unknown",
        _ => panic!("undocumented RefusalCode variant: {code:?}"),
    }
}

/// Exhaustive map of every `RuntimeErrorCode` variant so adding a startup error
/// code fails to compile until it is covered here and in `docs/OPERATIONS.md`.
fn runtime_error_doc_name(code: RuntimeErrorCode) -> &'static str {
    match code {
        RuntimeErrorCode::Config => "Config",
        RuntimeErrorCode::Storage => "Storage",
        RuntimeErrorCode::Log => "Log",
        RuntimeErrorCode::Partition => "Partition",
        RuntimeErrorCode::Behind => "Behind",
        RuntimeErrorCode::Thread => "Thread",
        RuntimeErrorCode::Pin => "Pin",
        RuntimeErrorCode::StorageInUse => "StorageInUse",
        RuntimeErrorCode::StorageNotLocal => "StorageNotLocal",
        RuntimeErrorCode::Cluster => "Cluster",
    }
}

/// Exhaustive map of every `FollowerKind` variant so adding a follower kind
/// fails to compile until it is covered here and in `docs/OPERATIONS.md`.
fn follower_kind_doc_name(kind: FollowerKind) -> &'static str {
    match kind {
        FollowerKind::Snapshot => "Snapshot",
        FollowerKind::View => "View",
        FollowerKind::Sink => "Sink",
        FollowerKind::BlobPins => "BlobPins",
    }
}

/// `#192`: a server built without `ServerBuilder::checks` admits every
/// caller, and the table of surfaces says so for the application's listeners.
#[test]
fn the_surfaces_table_says_application_listeners_are_open_until_checks_are_installed() {
    let Some(root) = workspace_root() else {
        return;
    };
    let server = read_workspace(root, "crates/server/src/server.rs");
    assert!(
        production_source(&server).contains("checks: Box::new(|_, _| Checks::new()),"),
        "Server::builder no longer starts with the empty lineup; update docs/OPERATIONS.md and this test"
    );
    let doc = read_doc(root);
    let row = doc
        .lines()
        .find(|line| line.starts_with("| Application listeners"))
        .expect("docs/OPERATIONS.md's surfaces table has a row for the application's listeners");
    assert!(
        row.contains("None unless checks are installed"),
        "the application listeners row must say they authenticate nobody until checks are installed: {row}"
    );
    assert!(doc.contains("**A server is open until checks are installed.**"));
}

#[test]
fn every_refusal_code_and_startup_error_code_is_documented() {
    let Some(root) = workspace_root() else {
        return;
    };
    let doc = read_doc(root);

    let mut refusal_count = 0usize;
    for row in RefusalCode::REGISTRY {
        let Some(code) = row.code else {
            continue;
        };
        refusal_count += 1;
        let name = refusal_doc_name(code);
        assert_eq!(row.name, name);
        assert_eq!(code as u8, row.byte);
        let http_name = refusal_name(code);
        let http_status = refusal_status(code);
        assert_backticked(&doc, name, "RefusalCode variant");
        assert_backticked(&doc, http_name, "HTTP refusal error name");
        let table_prefix = format!(
            "| `{}` | `{name}` | `{http_name}` | `{http_status}` |",
            row.byte
        );
        assert!(
            doc.contains(&table_prefix),
            "docs/OPERATIONS.md is missing RefusalCode table row prefix: {table_prefix}"
        );
    }
    assert!(
        refusal_count >= 18,
        "unexpected refusal count: {refusal_count}"
    );

    let mut startup_count = 0usize;
    for row in RuntimeErrorCode::REGISTRY {
        startup_count += 1;
        let name = runtime_error_doc_name(row.code);
        assert_eq!(row.name, name);
        assert_eq!(row.code as u16, row.number);
        let table_prefix = format!("| `{}` | `{name}` |", row.number);
        assert!(
            doc.contains(&table_prefix),
            "docs/OPERATIONS.md is missing RuntimeErrorCode table row prefix: {table_prefix}"
        );
    }
    assert!(
        startup_count >= 10,
        "unexpected startup error count: {startup_count}"
    );
}

#[test]
fn every_health_entry_and_field_is_documented() {
    let Some(root) = workspace_root() else {
        return;
    };
    let doc = read_doc(root);

    assert_backticked(&doc, "GET /healthz", "health endpoint");
    for status in ["ok", "degraded", "stopped"] {
        assert_backticked(&doc, status, "health status");
    }

    let health_rs = read_workspace(root, "crates/server/src/health.rs");
    let json_keys = extract_health_json_keys(production_source(&health_rs));
    assert!(
        json_keys.len() >= 37,
        "expected at least 37 /healthz JSON keys, parsed {}",
        json_keys.len()
    );
    for key in &json_keys {
        assert_backticked(&doc, key, "/healthz JSON key");
    }

    // Compile-time check for every known `zr_runtime::Health` field plus source
    // extraction because `Health` is `#[non_exhaustive]`.
    let health = Health::default();
    let _ = (
        &health.partitions,
        &health.stopped,
        &health.followers,
        &health.missing_blobs,
        &health.last_missing,
        &health.sweep_error,
        &health.watch_error,
        &health.storage_not_local,
        &health.run_book,
        &health.blob_workers,
        &health.refused,
        &health.log_damage,
        &health.blob_damage,
        &health.last_blob_damage,
        &health.stalled,
        &health.left_running,
        &health.windows,
        &health.stuck_timers,
        &health.peers_refused,
        &health.unknown_messages,
        &health.unreadable_messages,
        &health.last_dropped,
        &health.follower_lag,
        &health.command_latency,
        &health.blobs_whole,
        &health.blobs_wanted,
        &health.storage_watermark,
        &health.storage_watermark_evictions,
        &health.storage_watermark_reclaimed_bytes,
        &health.incarnation_changes,
        &health.incarnation_changes_auto,
        &health.incarnation_changes_operator,
        &health.last_incarnation_changes,
    );
    let runtime_rs = read_workspace(root, "crates/runtime/src/runtime.rs");
    let health_fields = extract_pub_struct_fields(production_source(&runtime_rs), "Health");
    assert!(
        health_fields.len() >= 26,
        "expected at least 26 Health fields, parsed {}",
        health_fields.len()
    );
    for field in &health_fields {
        assert_backticked(&doc, field, "Health field");
    }

    // Exhaustive destructuring of non-`#[non_exhaustive]` helper structs.
    for m in &health.last_missing {
        let MissingBlob {
            partition: _,
            lsn: _,
            blob: _,
        } = m;
    }
    for field in ["partition", "lsn", "blob"] {
        assert_backticked(&doc, field, "MissingBlob field");
    }

    for (_, d) in &health.log_damage {
        let ScrubDamage {
            unit: _,
            offset: _,
            why: _,
            expected: _,
            found: _,
        } = d;
    }
    for field in ["unit", "offset", "why", "expected", "found"] {
        assert_backticked(&doc, field, "ScrubDamage field");
    }

    for w in &health.windows {
        let BreachWindow {
            partition: _,
            nanos: _,
            breaches: _,
        } = w;
    }
    for field in ["partition", "nanos", "breaches"] {
        assert_backticked(&doc, field, "BreachWindow field");
    }

    for d in &health.last_dropped {
        let d: &DroppedMessage = d;
        let _ = (&d.from, &d.version, &d.error);
    }
    let shared_rs = read_workspace(root, "crates/runtime/src/shared.rs");
    for field in extract_pub_struct_fields(production_source(&shared_rs), "DroppedMessage") {
        assert_backticked(&doc, &field, "DroppedMessage field");
    }

    for f in &health.follower_lag {
        let FollowerLag {
            partition: _,
            kind: _,
            follower: _,
            records: _,
            bytes: _,
            since_progress: _,
            slow: _,
            cut: _,
        } = f;
    }
    for field in [
        "partition",
        "kind",
        "follower",
        "records",
        "bytes",
        "since_progress",
        "slow",
        "cut",
    ] {
        assert_backticked(&doc, field, "FollowerLag field");
    }

    for kind in [
        FollowerKind::Snapshot,
        FollowerKind::View,
        FollowerKind::Sink,
        FollowerKind::BlobPins,
    ] {
        assert_backticked(&doc, follower_kind_doc_name(kind), "FollowerKind variant");
        assert!(
            doc.contains(kind.as_str()),
            "docs/OPERATIONS.md is missing FollowerKind label `{}`",
            kind.as_str()
        );
    }

    let ServerHealth {
        edges: _,
        udp: _,
        dead: _,
        request_latency: _,
    } = ServerHealth::default();
    for field in ["edges", "udp", "dead", "request_latency"] {
        assert_backticked(&doc, field, "ServerHealth field");
    }
}

#[test]
fn every_prometheus_metric_family_is_documented() {
    let Some(root) = workspace_root() else {
        return;
    };
    let doc = read_doc(root);

    assert_backticked(&doc, "GET /metrics", "metrics endpoint");

    let metrics_rs = read_workspace(root, "crates/server/src/metrics.rs");
    let families = extract_metric_families(&metrics_rs);
    assert!(
        families.len() >= 64,
        "expected at least 64 Prometheus metric families, parsed {}",
        families.len()
    );
    for family in &families {
        assert_backticked(&doc, family, "Prometheus metric family");
    }

    for protocol in ["h1", "h2", "h3", "ws", "zr1", "mqtt", "smtp", "smtps"] {
        assert_backticked(&doc, protocol, "protocol label");
    }
    for reason in ["too_large", "too_early", "bookkeeping", "checks", "backend"] {
        assert_backticked(&doc, reason, "gateway refusal reason label");
    }
    for reason in ["budget", "share", "replies"] {
        assert_backticked(&doc, reason, "memory refusal reason label");
    }
    for quantile in ["0.5", "0.99", "0.999"] {
        assert_backticked(&doc, quantile, "latency quantile label");
    }
    for scope in ["public", "peer", "clients"] {
        assert!(
            doc.contains(&format!("\"{scope}\"")),
            "docs/OPERATIONS.md is missing TLS scope label \"{scope}\""
        );
    }
}

#[test]
fn every_in_process_stats_field_is_documented() {
    let Some(root) = workspace_root() else {
        return;
    };
    let doc = read_doc(root);

    let PartitionStats {
        engine: _,
        queued: _,
        queue_capacity: _,
        queue_refused: _,
        group: _,
        scrub_passes: _,
        scrub_bytes: _,
        scrub_damage: _,
        stalls: _,
        resubmits: _,
        resubmit_pause: _,
        followers: _,
        latency: _,
    } = PartitionStats::default();
    for field in [
        "engine",
        "queued",
        "queue_capacity",
        "queue_refused",
        "group",
        "scrub_passes",
        "scrub_bytes",
        "scrub_damage",
        "stalls",
        "resubmits",
        "resubmit_pause",
        "followers",
        "latency",
    ] {
        assert_backticked(&doc, field, "PartitionStats field");
    }

    let EngineStats {
        commands: _,
        accepted: _,
        rejected: _,
        duplicates: _,
        queries: _,
        signals: _,
        refused: _,
        records: _,
        batches: _,
        pushes: _,
        lagged: _,
        catch_up_damaged: _,
        timers_fired: _,
        timers_dropped: _,
        gathers: _,
        gather_timeouts: _,
        misses: _,
        direct_reads: _,
        loads: _,
        loads_dropped: _,
        table_refusals: _,
        evicted: _,
        limit_breaches: _,
        limit_rebuilds: _,
        window_nanos: _,
        timer_retries: _,
        timers_stuck: _,
        key_subscription_refusals: _,
        timer_refusals: _,
        publish_topic_mismatches: _,
        parked: _,
        waiting: _,
        subscriptions: _,
        remembered: _,
        timers: _,
        max_timers: _,
        max_timer_bytes: _,
        assigned: _,
        durable: _,
        stopped: _,
    } = EngineStats::default();
    for field in [
        "commands",
        "accepted",
        "rejected",
        "duplicates",
        "queries",
        "signals",
        "refused",
        "records",
        "batches",
        "pushes",
        "lagged",
        "catch_up_damaged",
        "timers_fired",
        "timers_dropped",
        "gathers",
        "gather_timeouts",
        "misses",
        "direct_reads",
        "loads",
        "loads_dropped",
        "table_refusals",
        "evicted",
        "limit_breaches",
        "limit_rebuilds",
        "window_nanos",
        "timer_retries",
        "timers_stuck",
        "key_subscription_refusals",
        "timer_refusals",
        "publish_topic_mismatches",
        "parked",
        "waiting",
        "subscriptions",
        "remembered",
        "timers",
        "max_timers",
        "max_timer_bytes",
        "assigned",
        "durable",
        "stopped",
    ] {
        assert_backticked(&doc, field, "EngineStats field");
    }

    let edge = EdgeStats::default();
    for p in &edge.protocols {
        let ProtocolStats {
            name: _,
            open: _,
            requests: _,
        } = p;
    }
    let EdgeStats {
        gateway: _,
        connections: _,
        address_refused: _,
        udp_read_errors: _,
        dead: _,
        protocols: _,
        closed_at_limit: _,
        accept_errors: _,
        steering_dropped: _,
        closed_untrusted: _,
        pool_blocks_in_use: _,
        pool_blocks_peak: _,
        pool_read_pauses: _,
        connection_panics: _,
        link_bytes: _,
        latency: _,
    } = edge;
    for field in [
        "gateway",
        "connections",
        "address_refused",
        "udp_read_errors",
        "dead",
        "protocols",
        "name",
        "open",
        "requests",
        "closed_at_limit",
        "accept_errors",
        "steering_dropped",
        "closed_untrusted",
        "pool_blocks_in_use",
        "pool_blocks_peak",
        "pool_read_pauses",
        "connection_panics",
        "link_bytes",
        "latency",
    ] {
        assert_backticked(&doc, field, "EdgeStats/ProtocolStats field");
    }

    let GatewayStats {
        routed: _,
        too_large: _,
        too_early: _,
        bookkeeping: _,
        checks: _,
        backend: _,
        dropped: _,
    } = GatewayStats::default();
    for field in [
        "routed",
        "too_large",
        "too_early",
        "bookkeeping",
        "checks",
        "backend",
        "dropped",
    ] {
        assert_backticked(&doc, field, "GatewayStats field");
    }

    let Refused {
        full: _,
        share: _,
        replies: _,
    } = Refused::default();
    for field in ["full", "share", "replies"] {
        assert_backticked(&doc, field, "Refused field");
    }

    let GroupStats {
        disk: _,
        hand: _,
        incarnation_changes: _,
        incarnation_changes_auto: _,
        incarnation_changes_operator: _,
    } = GroupStats::default();
    for field in [
        "disk",
        "hand",
        "incarnation_changes",
        "incarnation_changes_auto",
        "incarnation_changes_operator",
    ] {
        assert_backticked(&doc, field, "GroupStats field");
    }

    let DiskStats {
        appends: _,
        append_calls: _,
        append: _,
        steps: _,
        unplaced: _,
        others: _,
        other_calls: _,
        other: _,
        reader_lists: _,
        uncopied: _,
        retried: _,
        segments: _,
    } = DiskStats::default();
    for field in [
        "appends",
        "append_calls",
        "append",
        "steps",
        "unplaced",
        "others",
        "other_calls",
        "other",
        "reader_lists",
        "uncopied",
        "retried",
        "segments",
    ] {
        assert_backticked(&doc, field, "DiskStats field");
    }
    let stats_rs = read_workspace(root, "crates/runtime/src/stats.rs");
    let seg_fields = extract_pub_struct_fields(production_source(&stats_rs), "SegmentDiskStats");
    assert_eq!(
        seg_fields.len(),
        24,
        "expected 24 SegmentDiskStats fields, parsed {}",
        seg_fields.len()
    );
    for field in &seg_fields {
        assert_backticked(&doc, field, "SegmentDiskStats field");
    }

    let DiskCalls {
        creates: _,
        writes: _,
        file_syncs: _,
        dir_syncs: _,
        write_syncs: _,
        prepares: _,
        lists: _,
        durable_writes: _,
    } = DiskCalls::default();
    for field in [
        "creates",
        "writes",
        "file_syncs",
        "dir_syncs",
        "write_syncs",
        "prepares",
        "lists",
        "durable_writes",
    ] {
        assert_backticked(&doc, field, "DiskCalls field");
    }

    let HandOffs {
        rounds: _,
        sent: _,
        unsent: _,
        delivered: _,
        undelivered: _,
        woken_by_readers: _,
        disk_given: _,
        disk_woken: _,
        disk_done: _,
        woken_by_disk: _,
        sleeps: _,
        disk_queue: _,
        disk_wake: _,
        done_wait: _,
        wake: _,
    } = HandOffs::default();
    for field in [
        "rounds",
        "sent",
        "unsent",
        "delivered",
        "undelivered",
        "woken_by_readers",
        "disk_given",
        "disk_woken",
        "disk_done",
        "woken_by_disk",
        "sleeps",
        "disk_queue",
        "disk_wake",
        "done_wait",
        "wake",
    ] {
        assert_backticked(&doc, field, "HandOffs field");
    }

    let Latency {
        count: _,
        p50: _,
        p99: _,
        p999: _,
        max: _,
    } = Latency::default();
    for field in ["count", "p50", "p99", "p999", "max"] {
        assert_backticked(&doc, field, "Latency field");
    }

    let link = LinkStats::default();
    let _ = (
        link.sent,
        link.received,
        link.dropped,
        link.stale,
        link.connects,
        link.failed,
        link.refused,
        link.refused_per_address,
        link.abandoned,
        link.misplaced,
        link.taken_into_reserve,
        link.inbound,
        link.inbound_unproven,
        link.versions_refused,
        link.skipped,
        link.direct_send_attempts,
        link.direct_send_hits,
        link.direct_send_partial,
        link.direct_send_fallbacks,
        link.direct_send_contended,
        link.direct_send_queued,
        link.reader_wakes_coalesced,
        link.busy_poll_applied,
        link.busy_poll_unset,
        link.rdma_peers,
        link.rdma_sent,
        link.rdma_received,
        link.rdma_switches,
        link.rdma_fallbacks,
        link.rdma_resent,
        link.rdma_lost,
        link.rdma_required_unmet,
    );
    let links_rs = read_workspace(root, "crates/runtime/src/links.rs");
    for field in extract_pub_struct_fields(production_source(&links_rs), "LinkStats") {
        assert_backticked(&doc, &field, "LinkStats field");
    }

    let tenant = TenantUse::default();
    let _ = (tenant.staged, tenant.staged_bytes, tenant.added_bytes);
    let store_rs = read_workspace(root, "crates/core/src/store.rs");
    for field in extract_pub_struct_fields(production_source(&store_rs), "TenantUse") {
        assert_backticked(&doc, &field, "TenantUse field");
    }
}

#[test]
fn every_admin_endpoint_and_ctl_subcommand_is_documented() {
    let Some(root) = workspace_root() else {
        return;
    };
    let doc = read_doc(root);

    let admin_rs = read_workspace(root, "crates/server/src/admin.rs");
    let routes = extract_quoted_tokens(production_source(&admin_rs), "/admin/", true);
    assert!(
        routes.len() >= 5,
        "expected at least 5 /admin/ routes, parsed {}",
        routes.len()
    );
    for route in &routes {
        assert_backticked(&doc, route, "admin HTTP route");
    }

    let ctl_rs = read_workspace(root, "crates/client/src/ctl.rs");
    let prod_ctl = production_source(&ctl_rs);
    let mut subcommands = BTreeSet::new();
    for line in prod_ctl.lines() {
        let trimmed = line.trim();
        if let Some(after_quote) = trimmed.strip_prefix('"')
            && let Some((name, _)) = after_quote.split_once("\" if command.is_none() =>")
        {
            subcommands.insert(name.to_string());
        }
    }
    assert!(
        subcommands.len() >= 11,
        "expected at least 11 zr-ctl subcommands, parsed {}",
        subcommands.len()
    );
    for sub in &subcommands {
        assert_backticked(&doc, sub, "zr-ctl subcommand");
    }
}

#[test]
fn every_required_runbook_procedure_has_a_heading() {
    let Some(root) = workspace_root() else {
        return;
    };
    let doc = read_doc(root);

    let required = [
        "### Partition halted after a failed write or sync",
        "### Full disk",
        "### Stalled storage device",
        "### Failing or lagging follower or sink",
        "### Rebuilding a view",
        "### Lost or damaged replica",
        "### Rotating certificates, revocation lists, token keys, tokens, and seal keys",
        "### Graceful shutdown and draining connections",
        "### Cold-segment scrubbing and snapshot-covered damage",
        "### Backup and restore",
        "### Upgrading from 0.2.0 to 0.3.1 and rolling back",
        "### Blob storage and shared-store operations",
    ];
    for heading in required {
        assert!(
            doc.lines().any(|line| line == heading),
            "docs/OPERATIONS.md is missing required runbook heading: {heading}"
        );
    }
}

#[test]
fn the_documented_charge_for_quic_memory_follows_the_defaults() {
    let Some(root) = workspace_root() else {
        return;
    };
    let sizing = read_workspace(root, "docs/SIZING.md");
    let defaults = zero_rs_server::ServerConfig::default();
    let quic = &defaults.quic;
    let (each, stream) = (quic.connection_memory(), quic.stream_memory());
    // One client with its three control streams and one request, and one
    // that opens every stream it may.
    let client = each + 4 * stream;
    let streams = (quic.max_bidi_streams + quic.max_uni_streams) as usize;
    let most = each + streams * stream;
    let part = defaults.quic_part();
    assert_eq!(
        defaults.memory_budget,
        1 << 30,
        "the figures are for each GiB"
    );
    for figure in [
        format!("`{} KiB`", each >> 10),
        format!("`{} KiB`", stream >> 10),
        format!("`{} MiB`", part >> 20),
        format!("`{} KiB` base", client >> 10),
        format!(
            "`{},{:03}` clients per GiB",
            (part / client) / 1000,
            (part / client) % 1000
        ),
        format!(
            "`{} KiB` base (`{},{:03}`",
            most >> 10,
            (part / most) / 1000,
            (part / most) % 1000
        ),
        format!("`{} KiB` each", quic.receive_window >> 10),
        format!("`{}`, `{}`", quic.max_bidi_streams, quic.max_uni_streams),
        format!("`{}` handshakes", quic.retry_above.unwrap_or(0)),
        "M_conn".to_string(),
        "M_stream".to_string(),
        "QuicConfig::connection_memory".to_string(),
        "QuicConfig::stream_memory".to_string(),
    ] {
        assert!(
            sizing.contains(&figure),
            "docs/SIZING.md does not give what QUIC is charged: {figure} is missing"
        );
    }
    assert_eq!(each, 64 << 10, "the documented M_conn is 64 KiB");
    assert_eq!(stream, 1 << 10, "the documented M_stream is 1 KiB");
    let config = read_workspace(root, "crates/server/src/config.rs");
    for phrase in [
        "[`QuicConfig::connection_memory`], 64 KiB with the defaults",
        "[`QuicConfig::stream_memory`], 1 KiB",
    ] {
        assert!(
            config.contains(phrase),
            "the documentation of memory_budget does not say what QUIC is charged: {phrase}"
        );
    }
}

#[test]
fn the_documentation_of_memory_budget_names_everything_charged_to_it() {
    let Some(root) = workspace_root() else {
        return;
    };
    let config = read_workspace(root, "crates/server/src/config.rs");
    let rustdoc = config
        .split("pub memory_budget: usize,")
        .next()
        .and_then(|before| before.rsplit("pub max_connections_per_address").next())
        .expect("the memory_budget field is documented");
    let sizing = read_workspace(root, "docs/SIZING.md");
    let section = sizing
        .split("### What `memory_budget` counts")
        .nth(1)
        .and_then(|after| after.split("\n### ").next())
        .expect("docs/SIZING.md has a section on what memory_budget counts");
    // Each of these is charged to the budget by a carrier, a binding, a
    // session table, a link or an edge.
    for charged in [
        "bodies of requests still arriving",
        "the head kept with",
        "part of a header section",
        "web binding keeps",
        "event stream",
        "WebSocket messages",
        "native frames",
        "MQTT packets",
        "content of mail",
        "password it connected with",
        "PUBACK",
        "client identifier",
        "filters of its subscriptions",
        "MQTT session that is kept",
        "key of each subscription",
        "output waiting",
        "TCP",
        "shared-memory links",
        "buffer_pool",
        "head of an HTTP/1.1 request",
        "QUIC holds",
    ] {
        for (name, text) in [
            ("the rustdoc of memory_budget", rustdoc),
            ("docs/SIZING.md", section),
        ] {
            let text = text
                .replace("///", "")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            assert!(
                text.contains(charged),
                "{name} does not name what is charged to the budget: {charged:?} is missing"
            );
        }
    }
}

#[test]
fn protocols_doc_matches_conformance_results_files() {
    let Some(root) = workspace_root() else {
        return;
    };
    let doc = read_workspace(root, "docs/PROTOCOLS.md");
    for stale in [
        "last result is a skip",
        "6.9.2/2 was skipped",
        "(h2spec is not installed)",
        "results/http2.txt`: skipped",
        "results/http3.txt`: skipped",
        "results/websocket.txt`: skipped",
        "results/mqtt.txt`: skipped",
    ] {
        assert!(
            !doc.contains(stale),
            "docs/PROTOCOLS.md must not contain stale conformance claim: {stale}"
        );
    }
    assert!(
        doc.contains("/q/balance?key=h2spec"),
        "docs/PROTOCOLS.md must mention /q/balance?key=h2spec for HTTP/2 h2spec"
    );
    assert!(
        doc.contains("/echo"),
        "docs/PROTOCOLS.md must mention /echo for Autobahn WebSocket"
    );
    assert!(
        doc.contains("scripts/conformance/websocket-expected-failures.txt"),
        "docs/PROTOCOLS.md must reference websocket-expected-failures.txt"
    );
    for proto in [
        "http1",
        "http2",
        "http3",
        "websocket",
        "mqtt",
        "smtp",
        "jmap",
    ] {
        let script = format!("scripts/conformance/{proto}.sh");
        let results_rel = format!("scripts/conformance/results/{proto}.txt");
        assert!(
            doc.contains(&script),
            "docs/PROTOCOLS.md must reference {script}"
        );
        assert!(
            doc.contains(&results_rel),
            "docs/PROTOCOLS.md must reference {results_rel}"
        );
        let results = read_workspace(root, &results_rel);
        for field in ["date:", "commit:", "tool:", "result:"] {
            assert!(
                results.lines().any(|l| l.starts_with(field)),
                "{results_rel} is missing {field} header"
            );
        }
        let result_line = results
            .lines()
            .find(|l| l.starts_with("result:"))
            .expect("result line checked above");
        assert!(
            result_line.contains("failed 0") && !result_line.contains("skipped"),
            "{results_rel} does not record a passing run: {result_line}"
        );
        let passed: usize = result_line
            .split("passed ")
            .nth(1)
            .and_then(|s| s.split(',').next())
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        assert!(
            passed > 0,
            "{results_rel} must record at least one passed case: {result_line}"
        );
    }
}

/// Extracts every admin route path matched by `Route::from_path` in
/// `crates/server/src/admin.rs`.
fn extract_admin_routes(admin_rs: &str) -> BTreeSet<String> {
    let mut consts = std::collections::BTreeMap::new();
    for line in admin_rs.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("pub(crate) const ")
            .or_else(|| trimmed.strip_prefix("const "))
            && let Some((name, after)) = rest.split_once(": &str = \"")
            && let Some((value, _)) = after.split_once("\";")
            && value.starts_with("/admin/")
        {
            consts.insert(name.trim().to_string(), value.to_string());
        }
    }
    let start = admin_rs
        .find("fn from_path(")
        .expect("could not locate `fn from_path(` in admin.rs");
    let body = &admin_rs[start..];
    let end = body
        .find("\n    }\n")
        .expect("could not locate end of `from_path`");
    let from_path = &body[..end];
    let mut routes = BTreeSet::new();
    for line in from_path.lines() {
        let trimmed = line.trim();
        if let Some((pat, _)) = trimmed.split_once(" => Some(Route::")
            && let Some(path) = consts.get(pat.trim())
        {
            routes.insert(path.clone());
        }
    }
    if from_path.contains("MEMBERS_PREFIX") {
        routes.insert("/admin/members/<partition>".to_string());
    }
    if from_path.contains("COMMANDS_PREFIX") {
        routes.insert("/admin/commands/<id>".to_string());
    }
    if from_path.contains("Some(\"placement\")") {
        routes.insert("/admin/placement".to_string());
    }
    routes
}

/// Returns the contiguous `///` doc comment lines immediately preceding `anchor`.
fn doc_comment_before(src: &str, anchor: &str) -> String {
    let pos = src
        .find(anchor)
        .unwrap_or_else(|| panic!("could not locate `{anchor}`"));
    let prefix = src[..pos].trim_end_matches([' ', '\t']);
    let mut lines = Vec::new();
    for line in prefix.lines().rev() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("///") {
            lines.push(trimmed);
        } else {
            break;
        }
    }
    lines.reverse();
    assert!(!lines.is_empty(), "no rustdoc found before `{anchor}`");
    lines.join("\n")
}

#[test]
fn admin_routes_match_rustdoc_of_admin_listeners_and_listen_with_admin() {
    let Some(root) = workspace_root() else {
        return;
    };
    let admin_rs = read_workspace(root, "crates/server/src/admin.rs");
    let config_rs = read_workspace(root, "crates/server/src/config.rs");
    let server_rs = read_workspace(root, "crates/server/src/server.rs");

    let routes = extract_admin_routes(&admin_rs);
    assert_eq!(
        routes.len(),
        20,
        "expected 20 admin routes from Route::from_path, got {routes:?}"
    );

    let admin_module_doc: String = admin_rs
        .lines()
        .take_while(|line| line.starts_with("//!"))
        .collect::<Vec<_>>()
        .join("\n");
    let config_doc = doc_comment_before(&config_rs, "pub admin_listeners: Vec<usize>,");
    let builder_doc = doc_comment_before(&server_rs, "pub fn listen_with_admin(");

    for route in &routes {
        assert!(
            admin_module_doc.contains(route),
            "crates/server/src/admin.rs module doc is missing route {route}"
        );
        assert!(
            config_doc.contains(route),
            "ServerConfig::admin_listeners rustdoc is missing route {route}"
        );
        assert!(
            builder_doc.contains(route),
            "ServerBuilder::listen_with_admin rustdoc is missing route {route}"
        );
    }
}
