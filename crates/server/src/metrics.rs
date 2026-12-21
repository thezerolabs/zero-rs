//! `GET /metrics`: the counters of every partition and every edge, in the
//! Prometheus text format (D454, D455).
//!
//! Nothing here asks a partition or an edge anything. The partitions' and
//! the edges' counters are read from what each last published, and the
//! memory figures from the server's budget, so the answer comes at once
//! however busy they are.

use std::fmt::Write;
use std::sync::Arc;

use zr_base::{CachePadded, Histogram, Latency};
use zr_core::PartitionId;
use zr_gateway::{Budget, ConnInfo, GatewayStats, Refused, Reply};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step};
use zr_runtime::{
    ArchiveFollowerStats, FollowerLag, GroupPartitionMetrics, PartitionStats,
    StorageWatermarkLevel, StorageWatermarkStats,
};

use crate::admin::Certificates;
use crate::stats::{EdgeBlock, EdgeCounts, Label};

/// The content type of the text format, version 0.0.4.
pub(crate) const CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

type PartitionsFn = Box<dyn Fn() -> (Vec<PartitionStats>, Latency) + Send + Sync>;
type WatermarkFn = Box<dyn Fn() -> Option<(StorageWatermarkStats, u64, u64)> + Send + Sync>;
type ArchivesFn = Box<dyn Fn() -> Vec<(PartitionId, ArchiveFollowerStats, bool)> + Send + Sync>;
type GroupFn = Arc<dyn Fn() -> Vec<GroupPartitionMetrics> + Send + Sync>;

/// Answers `GET /metrics`.
pub(crate) struct MetricsBinding {
    partitions: PartitionsFn,
    watermark: WatermarkFn,
    archives: ArchivesFn,
    group: GroupFn,
    edges: Arc<[CachePadded<EdgeBlock>]>,
    budget: Budget,
    /// The certificates in use, for when they and their lists end.
    certificates: Arc<Certificates>,
}

impl MetricsBinding {
    pub(crate) fn new(
        partitions: impl Fn() -> (Vec<PartitionStats>, Latency) + Send + Sync + 'static,
        watermark: impl Fn() -> Option<(StorageWatermarkStats, u64, u64)> + Send + Sync + 'static,
        archives: impl Fn() -> Vec<(PartitionId, ArchiveFollowerStats, bool)> + Send + Sync + 'static,
        group: GroupFn,
        edges: Arc<[CachePadded<EdgeBlock>]>,
        budget: Budget,
        certificates: Arc<Certificates>,
    ) -> MetricsBinding {
        MetricsBinding {
            partitions: Box::new(partitions),
            watermark: Box::new(watermark),
            archives: Box::new(archives),
            group,
            edges,
            budget,
            certificates,
        }
    }

    /// When the certificates and lists in use end, read now.
    fn tls_times(&self) -> TlsTimes {
        let certificates = &self.certificates;
        let peer = certificates.peer();
        TlsTimes {
            now: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
            ends: [
                (
                    "public",
                    certificates.public().map(|certs| certs.not_after()),
                ),
                ("peer", peer.map(|peer| peer.not_after())),
            ]
            .into_iter()
            .filter_map(|(scope, end)| Some((scope, end?)))
            .collect(),
            next_updates: [
                (
                    "clients",
                    certificates.clients().and_then(|c| c.next_update()),
                ),
                ("peer", peer.and_then(|peer| peer.next_update())),
            ]
            .into_iter()
            .filter_map(|(scope, next)| Some((scope, next?)))
            .collect(),
            peer_closed: peer.map(|peer| peer.closed_untrusted()),
        }
    }
}

/// When the certificates and revocation lists in use end, and how many
/// links to the group a reload closed, for one scrape.
#[derive(Clone, Debug, Default)]
pub(crate) struct TlsTimes {
    /// Now, in seconds since the Unix epoch.
    pub(crate) now: u64,
    /// When the certificate of each scope in use ends, in seconds since
    /// the Unix epoch: `public`, the server's own, and `peer`, the links'.
    pub(crate) ends: Vec<(&'static str, u64)>,
    /// The earliest next update of the lists of each scope that has lists:
    /// `clients`, those of the client roots, and `peer`, the links'.
    pub(crate) next_updates: Vec<(&'static str, u64)>,
    /// How many links a reload closed because their peer's certificate was
    /// no longer trusted; `None` without links.
    pub(crate) peer_closed: Option<u64>,
}

/// Writes the families of [`TlsTimes`]. The days a certificate has left
/// and the seconds to a list's next update are less than none once it has
/// ended, or once a stale list is taken.
pub(crate) fn render_tls(out: &mut String, tls: &TlsTimes) {
    if !tls.ends.is_empty() {
        header(
            out,
            "zr_tls_certificate_days_left",
            GAUGE,
            "Days until the certificate in use ends.",
        );
        for &(scope, end) in &tls.ends {
            let left = (end as f64 - tls.now as f64) / 86_400.0;
            let _ = writeln!(
                out,
                "zr_tls_certificate_days_left{{scope=\"{scope}\"}} {left:.3}"
            );
        }
    }
    if !tls.next_updates.is_empty() {
        header(
            out,
            "zr_tls_crl_next_update_seconds",
            GAUGE,
            "Seconds until the earliest next update of the revocation lists in use.",
        );
        for &(scope, next) in &tls.next_updates {
            let left = i128::from(next) - i128::from(tls.now);
            let _ = writeln!(
                out,
                "zr_tls_crl_next_update_seconds{{scope=\"{scope}\"}} {left}"
            );
        }
    }
    if let Some(closed) = tls.peer_closed {
        header(
            out,
            "zr_peer_links_closed_untrusted_total",
            COUNTER,
            "Links to the group a reload closed: their peer's certificate was no longer trusted.",
        );
        let _ = writeln!(out, "zr_peer_links_closed_untrusted_total {closed}");
    }
}

/// Writes the storage capacity watermark families when
/// `RuntimeConfig::storage_watermark` is enabled.
pub(crate) fn render_storage_watermark(
    out: &mut String,
    watermark: Option<(StorageWatermarkStats, u64, u64)>,
) {
    let Some((wm, evictions, reclaimed_bytes)) = watermark else {
        return;
    };
    let level_num = match wm.level {
        StorageWatermarkLevel::Normal => 0u64,
        StorageWatermarkLevel::Warn => 1,
        StorageWatermarkLevel::Shed => 2,
    };
    header(
        out,
        "zr_storage_watermark_level",
        GAUGE,
        "Current storage watermark operating level (0 normal, 1 warn, 2 shed).",
    );
    let _ = writeln!(out, "zr_storage_watermark_level {level_num}");
    header(
        out,
        "zr_storage_watermark_used_bytes",
        GAUGE,
        "Most recently observed storage consumption in bytes.",
    );
    let _ = writeln!(out, "zr_storage_watermark_used_bytes {}", wm.used_bytes);
    header(
        out,
        "zr_storage_watermark_total_bytes",
        GAUGE,
        "Configured total monitored storage capacity in bytes.",
    );
    let _ = writeln!(out, "zr_storage_watermark_total_bytes {}", wm.total_bytes);
    header(
        out,
        "zr_storage_watermark_usage_percent",
        GAUGE,
        "Most recently observed storage utilization percentage (0..=100).",
    );
    let _ = writeln!(out, "zr_storage_watermark_usage_percent {}", wm.usage_pct);
    header(
        out,
        "zr_storage_watermark_warn_transitions_total",
        COUNTER,
        "Transitions into the storage warning watermark level.",
    );
    let _ = writeln!(
        out,
        "zr_storage_watermark_warn_transitions_total {}",
        wm.warn_transitions
    );
    header(
        out,
        "zr_storage_watermark_shed_transitions_total",
        COUNTER,
        "Transitions into the storage shedding watermark level.",
    );
    let _ = writeln!(
        out,
        "zr_storage_watermark_shed_transitions_total {}",
        wm.shed_transitions
    );
    header(
        out,
        "zr_storage_watermark_recovery_transitions_total",
        COUNTER,
        "Downward recoveries from higher storage watermark levels.",
    );
    let _ = writeln!(
        out,
        "zr_storage_watermark_recovery_transitions_total {}",
        wm.recovery_transitions
    );
    header(
        out,
        "zr_storage_watermark_shed_total",
        COUNTER,
        "External client writes shed at or above the storage shedding watermark.",
    );
    let _ = writeln!(
        out,
        "zr_storage_watermark_shed_total {}",
        wm.non_critical_shed
    );
    header(
        out,
        "zr_storage_watermark_evictions_total",
        COUNTER,
        "Cached-blob eviction passes triggered by storage watermark transitions.",
    );
    let _ = writeln!(out, "zr_storage_watermark_evictions_total {evictions}");
    header(
        out,
        "zr_storage_watermark_reclaimed_bytes_total",
        COUNTER,
        "Cumulative bytes reclaimed by storage watermark cached-blob evictions.",
    );
    let _ = writeln!(
        out,
        "zr_storage_watermark_reclaimed_bytes_total {reclaimed_bytes}"
    );
}

/// Writes per-partition archive quota and counter families when
/// `GroupConfig::with_archive` is enabled.
pub(crate) fn render_archive(
    out: &mut String,
    archives: &[(PartitionId, ArchiveFollowerStats, bool)],
) {
    if archives.is_empty() {
        return;
    }
    header(
        out,
        "zr_archive_local_bytes",
        GAUGE,
        "Bytes of closed local archive segments retained on disk.",
    );
    for &(partition, ref stats, _) in archives {
        let _ = writeln!(
            out,
            "zr_archive_local_bytes{{partition=\"{partition}\"}} {}",
            stats.local_bytes
        );
    }
    header(
        out,
        "zr_archive_local_max_bytes",
        GAUGE,
        "Configured local byte bound (archive_local_max) for the partition archive.",
    );
    for &(partition, ref stats, _) in archives {
        let _ = writeln!(
            out,
            "zr_archive_local_max_bytes{{partition=\"{partition}\"}} {}",
            stats.local_max_bytes
        );
    }
    header(
        out,
        "zr_archive_overloaded",
        GAUGE,
        "1 while this primary partition refuses commands with Overloaded cause archive, 0 otherwise.",
    );
    for &(partition, _, overloaded) in archives {
        let _ = writeln!(
            out,
            "zr_archive_overloaded{{partition=\"{partition}\"}} {}",
            u64::from(overloaded)
        );
    }
    header(
        out,
        "zr_archive_segments_closed_total",
        COUNTER,
        "Closed archive segments durably committed to manifest.zrm.",
    );
    for &(partition, ref stats, _) in archives {
        let _ = writeln!(
            out,
            "zr_archive_segments_closed_total{{partition=\"{partition}\"}} {}",
            stats.segments_closed
        );
    }
    header(
        out,
        "zr_archive_segments_evicted_total",
        COUNTER,
        "Remote-verified closed archive segments evicted from local disk.",
    );
    for &(partition, ref stats, _) in archives {
        let _ = writeln!(
            out,
            "zr_archive_segments_evicted_total{{partition=\"{partition}\"}} {}",
            stats.segments_evicted
        );
    }
}

/// Numeric encoding of [`GroupPartitionMetrics::role`] for `zr_group_role`.
fn group_role_code(role: &str) -> u64 {
    match role {
        "stopped" => 0,
        "recovering" => 1,
        "view_change" => 2,
        "backup" => 3,
        "primary" => 4,
        _ => 0,
    }
}

/// Writes per-partition replication group gauges when active group partitions
/// are present.
pub(crate) fn render_group(out: &mut String, group: &[GroupPartitionMetrics]) {
    if group.is_empty() {
        return;
    }
    header(
        out,
        "zr_group_role",
        GAUGE,
        "Current consensus role for this group partition (0 stopped, 1 recovering, 2 view_change, 3 backup, 4 primary).",
    );
    for g in group {
        let _ = writeln!(
            out,
            "zr_group_role{{partition=\"{}\"}} {}",
            g.partition,
            group_role_code(g.role)
        );
    }
    header(
        out,
        "zr_group_view",
        GAUGE,
        "Current consensus view for this group partition.",
    );
    for g in group {
        let _ = writeln!(
            out,
            "zr_group_view{{partition=\"{}\"}} {}",
            g.partition, g.view
        );
    }
    header(
        out,
        "zr_group_commit_lsn",
        GAUGE,
        "Current committed log position for this group partition.",
    );
    for g in group {
        let _ = writeln!(
            out,
            "zr_group_commit_lsn{{partition=\"{}\"}} {}",
            g.partition, g.commit_lsn
        );
    }
    header(
        out,
        "zr_group_replica_lag_records",
        GAUGE,
        "Records this replica trails the primary's commit hint by (0 on primary).",
    );
    for g in group {
        let _ = writeln!(
            out,
            "zr_group_replica_lag_records{{partition=\"{}\"}} {}",
            g.partition, g.replica_lag_records
        );
    }
    if group.iter().any(|g| !g.member_acks.is_empty()) {
        header(
            out,
            "zr_group_member_ack_lsn",
            GAUGE,
            "Latest durable log position acknowledged by each voting member as observed by the primary.",
        );
        for g in group {
            for &(member, lsn) in &g.member_acks {
                let _ = writeln!(
                    out,
                    "zr_group_member_ack_lsn{{partition=\"{}\",member=\"{member}\"}} {lsn}",
                    g.partition
                );
            }
        }
    }
}

impl HttpBinding for MetricsBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        head.path_str() == "/metrics"
    }

    /// `/metrics` takes no body, so a body sent to it is refused at its
    /// head rather than kept while it arrives.
    fn body_limit(&self, _head: &HttpRequest) -> Option<usize> {
        Some(0)
    }

    fn start(&self, request: HttpRequest, _conn: &ConnInfo) -> Step {
        let method = request.method_str();
        if method != "GET" && method != "HEAD" {
            return Step::Respond(
                HttpResponse::json(
                    405,
                    "{\"error\":\"methodnotallowed\",\"detail\":\"use GET\"}",
                )
                .header("allow", "GET, HEAD"),
            );
        }
        let (partitions, command_latency) = (self.partitions)();
        let mut merged_edge = Histogram::new();
        let edges: Vec<EdgeCounts> = self
            .edges
            .iter()
            .map(|edge| edge.load_into(&mut merged_edge))
            .collect();
        let request_latency = merged_edge.summary();
        let memory = Memory {
            held: self.budget.used(),
            limit: self.budget.limit(),
            refused: self.budget.refused(),
        };
        let mut text = render(
            &partitions,
            command_latency,
            &edges,
            request_latency,
            memory,
        );
        render_tls(&mut text, &self.tls_times());
        render_storage_watermark(&mut text, (self.watermark)());
        render_archive(&mut text, &(self.archives)());
        render_group(&mut text, &(self.group)());
        Step::Respond(
            HttpResponse::new(200)
                .header("content-type", CONTENT_TYPE)
                .header("cache-control", "no-store")
                .body(text),
        )
    }

    fn resume(&self, _state: State, _reply: Reply) -> Step {
        Step::Respond(HttpResponse::json(
            500,
            "{\"error\":\"internal\",\"detail\":\"\"}",
        ))
    }
}

/// What the connections hold, against the budget.
#[derive(Copy, Clone, Debug)]
pub(crate) struct Memory {
    pub(crate) held: usize,
    pub(crate) limit: Option<usize>,
    /// What the connections were refused for want of it.
    pub(crate) refused: Refused,
}

/// A family of samples, one per partition or per edge.
struct Family<T> {
    name: &'static str,
    kind: &'static str,
    help: &'static str,
    value: fn(&T) -> u64,
}

const COUNTER: &str = "counter";
const GAUGE: &str = "gauge";

/// Every partition family, in the order they are written. The names of
/// counters end in `_total`.
const PARTITION: &[Family<PartitionStats>] = &[
    Family {
        name: "zr_partition_commands_total",
        kind: COUNTER,
        help: "Commands offered to the engine.",
        value: |p| p.engine.commands,
    },
    Family {
        name: "zr_partition_accepted_total",
        kind: COUNTER,
        help: "Commands accepted, not counting duplicates.",
        value: |p| p.engine.accepted,
    },
    Family {
        name: "zr_partition_rejected_total",
        kind: COUNTER,
        help: "Commands the application rejected.",
        value: |p| p.engine.rejected,
    },
    Family {
        name: "zr_partition_duplicates_total",
        kind: COUNTER,
        help: "Commands answered from the idempotency table.",
        value: |p| p.engine.duplicates,
    },
    Family {
        name: "zr_partition_queries_total",
        kind: COUNTER,
        help: "Queries answered.",
        value: |p| p.engine.queries,
    },
    Family {
        name: "zr_partition_signals_total",
        kind: COUNTER,
        help: "Signals passed on.",
        value: |p| p.engine.signals,
    },
    Family {
        name: "zr_partition_refused_total",
        kind: COUNTER,
        help: "Requests the engine refused. Those refused at a full queue are in zr_partition_queue_refused_total.",
        value: |p| p.engine.refused,
    },
    Family {
        name: "zr_partition_records_total",
        kind: COUNTER,
        help: "Records written to the log.",
        value: |p| p.engine.records,
    },
    Family {
        name: "zr_partition_batches_total",
        kind: COUNTER,
        help: "Batches made durable.",
        value: |p| p.engine.batches,
    },
    Family {
        name: "zr_partition_pushes_total",
        kind: COUNTER,
        help: "Items queued for subscribers.",
        value: |p| p.engine.pushes,
    },
    Family {
        name: "zr_partition_lagged_total",
        kind: COUNTER,
        help: "Subscribers dropped for lagging.",
        value: |p| p.engine.lagged,
    },
    Family {
        name: "zr_partition_catch_up_damaged_total",
        kind: COUNTER,
        help: "Subscribers whose catch-up ended because the log was damaged or a record could not be decoded.",
        value: |p| p.engine.catch_up_damaged,
    },
    Family {
        name: "zr_partition_timers_fired_total",
        kind: COUNTER,
        help: "Timers fired.",
        value: |p| p.engine.timers_fired,
    },
    Family {
        name: "zr_partition_timers_dropped_total",
        kind: COUNTER,
        help: "Timers whose command was dropped because its record could never fit.",
        value: |p| p.engine.timers_dropped,
    },
    Family {
        name: "zr_partition_waiting",
        kind: GAUGE,
        help: "Outcomes of requests waiting for the disk.",
        value: |p| p.engine.waiting as u64,
    },
    Family {
        name: "zr_partition_subscriptions",
        kind: GAUGE,
        help: "Subscriptions held.",
        value: |p| p.engine.subscriptions as u64,
    },
    Family {
        name: "zr_partition_remembered",
        kind: GAUGE,
        help: "Commands remembered for idempotency.",
        value: |p| p.engine.remembered as u64,
    },
    Family {
        name: "zr_partition_timers",
        kind: GAUGE,
        help: "Timers set.",
        value: |p| p.engine.timers as u64,
    },
    Family {
        name: "zr_partition_assigned_lsn",
        kind: GAUGE,
        help: "The last position given to a record.",
        value: |p| p.engine.assigned.0,
    },
    Family {
        name: "zr_partition_durable_lsn",
        kind: GAUGE,
        help: "The last position known durable.",
        value: |p| p.engine.durable.0,
    },
    Family {
        name: "zr_partition_stopped",
        kind: GAUGE,
        help: "1 once the partition has stopped, 0 while it serves.",
        value: |p| u64::from(p.engine.stopped),
    },
    Family {
        name: "zr_partition_queued",
        kind: GAUGE,
        help: "Requests waiting in the partition's queue for its engine to take them.",
        value: |p| p.queued as u64,
    },
    Family {
        name: "zr_partition_queue_capacity",
        kind: GAUGE,
        help: "The most requests the partition's queue holds.",
        value: |p| p.queue_capacity as u64,
    },
    Family {
        name: "zr_partition_queue_refused_total",
        kind: COUNTER,
        help: "Requests refused as overloaded because the partition's queue was full.",
        value: |p| p.queue_refused,
    },
    Family {
        name: "zr_partition_scrub_damage_total",
        kind: COUNTER,
        help: "Damage the scrub found in the partition's log, each counted once. Health lists the latest.",
        value: |p| p.scrub_damage,
    },
    Family {
        name: "zr_partition_stalls_total",
        kind: COUNTER,
        help: "Writes to the partition's log found outstanding for longer than stall_after.",
        value: |p| p.stalls,
    },
    Family {
        name: "zr_partition_resubmits_total",
        kind: COUNTER,
        help: "Submissions of the partition's log to the kernel made again after it refused them.",
        value: |p| p.resubmits,
    },
    Family {
        name: "zr_partition_resubmit_pause_microseconds_total",
        kind: COUNTER,
        help: "Microseconds the partition's log paused before it made a refused submission again.",
        value: |p| u64::try_from(p.resubmit_pause.as_micros()).unwrap_or(u64::MAX),
    },
    Family {
        name: "zr_partition_incarnation_changes_total",
        kind: COUNTER,
        help: "Incarnation changes decided by this partition's replica as view-change collector.",
        value: |p| p.group.as_ref().map_or(0, |g| g.incarnation_changes),
    },
    Family {
        name: "zr_partition_incarnation_changes_auto_total",
        kind: COUNTER,
        help: "Incarnation changes decided automatically by this partition's replica.",
        value: |p| p.group.as_ref().map_or(0, |g| g.incarnation_changes_auto),
    },
    Family {
        name: "zr_partition_incarnation_changes_operator_total",
        kind: COUNTER,
        help: "Incarnation changes decided under the operator accept_loss quorum by this partition's replica.",
        value: |p| {
            p.group
                .as_ref()
                .map_or(0, |g| g.incarnation_changes_operator)
        },
    },
    Family {
        name: "zr_partition_dir_sync_retries_total",
        kind: COUNTER,
        help: "Single-batch directory syncs retried once via doubt.mark and a fresh temporary file.",
        value: |p| p.group.as_ref().map_or(0, |g| g.disk.retried),
    },
];

/// A reason the gateway refuses, as `zr_gateway_refused_total` labels it,
/// and where the gateway counts it.
type Reason = (&'static str, fn(&GatewayStats) -> u64);

/// The gateway's reasons to refuse.
const REASONS: &[Reason] = &[
    ("too_large", |g| g.too_large),
    ("too_early", |g| g.too_early),
    ("bookkeeping", |g| g.bookkeeping),
    ("checks", |g| g.checks),
    ("backend", |g| g.backend),
];

/// Writes the `# HELP` and `# TYPE` lines of a family.
fn header(out: &mut String, name: &str, kind: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {kind}");
}

/// Writes a Prometheus label value escaped for the text format.
fn write_label(out: &mut String, value: &str) {
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
}

/// Writes one per-follower gauge sample.
fn write_follower(out: &mut String, name: &str, f: &FollowerLag, value: u64) {
    let _ = write!(
        out,
        "{name}{{partition=\"{}\",kind=\"{}\",follower=\"",
        f.partition,
        f.kind.as_str()
    );
    write_label(out, &f.follower);
    let _ = writeln!(out, "\"}} {value}");
}

/// Writes per-thread latency families: sample count, quantile gauges
/// (`0.5`, `0.99`, `0.999`), and maximum in nanoseconds.
fn render_thread_latency<T>(
    out: &mut String,
    prefix: &str,
    label: &str,
    what: &str,
    items: &[T],
    latency: fn(&T) -> Latency,
) {
    let samples = format!("{prefix}_samples_total");
    header(
        out,
        &samples,
        COUNTER,
        &format!("{what} recorded in this {label}'s latency histogram."),
    );
    for (i, item) in items.iter().enumerate() {
        let _ = writeln!(out, "{samples}{{{label}=\"{i}\"}} {}", latency(item).count);
    }
    let quantiles = format!("{prefix}_nanoseconds");
    header(
        out,
        &quantiles,
        GAUGE,
        &format!("{what} latency quantiles in nanoseconds for this {label}."),
    );
    for (i, item) in items.iter().enumerate() {
        let summary = latency(item);
        for (q, value) in [
            ("0.5", summary.p50),
            ("0.99", summary.p99),
            ("0.999", summary.p999),
        ] {
            let _ = writeln!(
                out,
                "{quantiles}{{{label}=\"{i}\",quantile=\"{q}\"}} {value}"
            );
        }
    }
    let max = format!("{prefix}_max_nanoseconds");
    header(
        out,
        &max,
        GAUGE,
        &format!("Maximum {what} latency in nanoseconds for this {label}."),
    );
    for (i, item) in items.iter().enumerate() {
        let _ = writeln!(out, "{max}{{{label}=\"{i}\"}} {}", latency(item).max);
    }
}

/// Writes server-wide merged latency families: sample count, quantile gauges
/// (`0.5`, `0.99`, `0.999`), and maximum in nanoseconds.
fn render_merged_latency(out: &mut String, prefix: &str, what: &str, summary: Latency) {
    let samples = format!("{prefix}_samples_total");
    header(
        out,
        &samples,
        COUNTER,
        &format!("{what} recorded across all threads."),
    );
    let _ = writeln!(out, "{samples} {}", summary.count);
    let quantiles = format!("{prefix}_nanoseconds");
    header(
        out,
        &quantiles,
        GAUGE,
        &format!("Merged {what} latency quantiles in nanoseconds across all threads."),
    );
    for (q, value) in [
        ("0.5", summary.p50),
        ("0.99", summary.p99),
        ("0.999", summary.p999),
    ] {
        let _ = writeln!(out, "{quantiles}{{quantile=\"{q}\"}} {value}");
    }
    let max = format!("{prefix}_max_nanoseconds");
    header(
        out,
        &max,
        GAUGE,
        &format!("Maximum {what} latency in nanoseconds across all threads."),
    );
    let _ = writeln!(out, "{max} {}", summary.max);
}

/// The text for one scrape. Caller-supplied follower names are escaped with
/// [`write_label`].
pub(crate) fn render(
    partitions: &[PartitionStats],
    command_latency: Latency,
    edges: &[EdgeCounts],
    request_latency: Latency,
    memory: Memory,
) -> String {
    let mut out = String::with_capacity(8192 + 2048 * partitions.len() + 4096 * edges.len());
    for family in PARTITION {
        header(&mut out, family.name, family.kind, family.help);
        for (i, partition) in partitions.iter().enumerate() {
            let value = (family.value)(partition);
            let _ = writeln!(out, "{}{{partition=\"{i}\"}} {value}", family.name);
        }
    }
    if partitions.iter().any(|p| !p.followers.is_empty()) {
        let name = "zr_follower_lag_records";
        header(
            &mut out,
            name,
            GAUGE,
            "Durable records behind the end of the partition's log.",
        );
        for partition in partitions {
            for f in &partition.followers {
                write_follower(&mut out, name, f, f.records);
            }
        }
        if partitions
            .iter()
            .any(|p| p.followers.iter().any(|f| f.bytes.is_some()))
        {
            let name = "zr_follower_lag_bytes";
            header(
                &mut out,
                name,
                GAUGE,
                "Bytes of log storage holding durable records behind the follower.",
            );
            for partition in partitions {
                for f in &partition.followers {
                    if let Some(bytes) = f.bytes {
                        write_follower(&mut out, name, f, bytes);
                    }
                }
            }
        }
        let name = "zr_follower_since_progress_milliseconds";
        header(
            &mut out,
            name,
            GAUGE,
            "Milliseconds since the follower last made progress.",
        );
        for partition in partitions {
            for f in &partition.followers {
                let ms = u64::try_from(f.since_progress.as_millis()).unwrap_or(u64::MAX);
                write_follower(&mut out, name, f, ms);
            }
        }
        let name = "zr_follower_slow";
        header(
            &mut out,
            name,
            GAUGE,
            "1 while the follower has made no progress for follower_slow_after with durable records ahead, 0 otherwise.",
        );
        for partition in partitions {
            for f in &partition.followers {
                write_follower(&mut out, name, f, u64::from(f.slow));
            }
        }
        let name = "zr_follower_cut";
        header(
            &mut out,
            name,
            GAUGE,
            "1 once a sink passed max_follower_lag_bytes and stopped holding the log back, 0 otherwise.",
        );
        for partition in partitions {
            for f in &partition.followers {
                write_follower(&mut out, name, f, u64::from(f.cut));
            }
        }
    }
    render_thread_latency(
        &mut out,
        "zr_partition_command_latency",
        "partition",
        "Answered commands",
        partitions,
        |p| p.latency,
    );
    render_merged_latency(
        &mut out,
        "zr_command_latency",
        "answered command",
        command_latency,
    );

    let name = "zr_edge_connections";
    let help =
        "Connections the edge holds, TCP and HTTP/3, those still in their handshake included.";
    header(&mut out, name, GAUGE, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.connections);
    }
    let name = "zr_edge_open";
    let help = "Connections open, by the protocol they chose. For ws, the WebSockets open, whose HTTP connections are counted under their own versions too.";
    header(&mut out, name, GAUGE, help);
    for (i, edge) in edges.iter().enumerate() {
        for label in Label::ALL {
            let value = edge.open[label.at()];
            let protocol = label.name();
            let _ = writeln!(
                out,
                "{name}{{edge=\"{i}\",protocol=\"{protocol}\"}} {value}"
            );
        }
    }
    let name = "zr_edge_requests_total";
    let help = "Messages and blob requests the gateway routed, by the protocol of the connection they came on. What a WebSocket sent counts for ws.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        for label in Label::ALL {
            let value = edge.requests[label.at()];
            let protocol = label.name();
            let _ = writeln!(
                out,
                "{name}{{edge=\"{i}\",protocol=\"{protocol}\"}} {value}"
            );
        }
    }

    let name = "zr_edge_address_refused_total";
    let help = "Connections closed as soon as they were taken in because their address already held as many as it may.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.address_refused);
    }
    let name = "zr_edge_udp_read_errors_total";
    let help = "Reads of the edge's UDP sockets that failed.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.udp_read_errors);
    }
    let name = "zr_edge_closed_at_limit_total";
    let help = "TCP connections closed as soon as they were taken in, with nothing sent, because the edge held as many connections as each edge may or its table had no free slot.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.closed_at_limit);
    }
    let name = "zr_edge_accept_errors_total";
    let help = "Tries to accept on the edge's listeners that failed (each retry and each pending network error counted), and accepted sockets the edge could not open, register or put in its table.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.accept_errors);
    }
    let name = "zr_edge_steering_dropped_total";
    let help = "Datagrams of HTTP/3 connections that another edge holds, dropped instead of being passed on to it.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.steering_dropped);
    }
    let name = "zr_edge_closed_untrusted_total";
    let help = "Connections closed because a reload brought client roots or revocation lists that refuse their client's certificate.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.closed_untrusted);
    }
    let name = "zr_edge_connection_panics_total";
    let help = "Connections dropped because serving, delivering, closing, or encoding outcomes for them panicked.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.connection_panics);
    }
    let name = "zr_edge_link_bytes";
    let help = "Bytes currently held in TCP transport links on this edge.";
    header(&mut out, name, GAUGE, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.link_bytes);
    }
    let name = "zr_edge_died_total";
    let help = "Times the edge's thread died, by a panic or because its poll failed. A dead edge is not started again, so 0 or 1.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", u64::from(edge.dead));
    }
    render_thread_latency(
        &mut out,
        "zr_edge_request_latency",
        "edge",
        "Answered requests",
        edges,
        |e| e.latency,
    );
    render_merged_latency(
        &mut out,
        "zr_request_latency",
        "answered request",
        request_latency,
    );

    let name = "zr_gateway_routed_total";
    let help = "Messages and blob requests the gateway handed to the partitions.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.gateway.routed);
    }
    let name = "zr_gateway_refused_total";
    let help = "Messages and blob requests the gateway refused, by why: too_large, too_early, bookkeeping, checks, or backend, for a full partition queue or a message the application cannot read.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        for (reason, value) in REASONS {
            let value = value(&edge.gateway);
            let _ = writeln!(out, "{name}{{edge=\"{i}\",reason=\"{reason}\"}} {value}");
        }
    }
    let name = "zr_gateway_dropped_total";
    let help = "Pushes and notices dropped because their subscription was unknown.";
    header(&mut out, name, COUNTER, help);
    for (i, edge) in edges.iter().enumerate() {
        let _ = writeln!(out, "{name}{{edge=\"{i}\"}} {}", edge.gateway.dropped);
    }

    let name = "zr_memory_held_bytes";
    let help = "Bytes the connections hold for their clients, against the memory budget.";
    header(&mut out, name, GAUGE, help);
    let _ = writeln!(out, "{name} {}", memory.held);
    if let Some(limit) = memory.limit {
        let name = "zr_memory_budget_bytes";
        let help = "The most bytes the connections may hold together for their clients.";
        header(&mut out, name, GAUGE, help);
        let _ = writeln!(out, "{name} {limit}");
    }
    let name = "zr_memory_refused_total";
    let help = "What the connections were refused for want of memory, by why: budget, for growth past the memory budget; share, for growth past one connection's share of it; replies, for answers that were not queued because their connection had no room for them.";
    header(&mut out, name, COUNTER, help);
    let Refused {
        full,
        share,
        replies,
    } = memory.refused;
    for (reason, value) in [("budget", full), ("share", share), ("replies", replies)] {
        let _ = writeln!(out, "{name}{{reason=\"{reason}\"}} {value}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use zr_core::Lsn;
    use zr_runtime::{EngineStats, GroupStats};

    /// The value of the one sample with this name and these labels.
    fn sample(text: &str, series: &str) -> u64 {
        let found: Vec<_> = text
            .lines()
            .filter_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            .collect();
        assert_eq!(found.len(), 1, "{series}: {found:?}");
        found[0].parse().unwrap()
    }

    fn partition(base: u64) -> PartitionStats {
        PartitionStats {
            engine: EngineStats {
                commands: base + 1,
                accepted: base + 2,
                rejected: base + 3,
                duplicates: base + 4,
                queries: base + 5,
                signals: base + 6,
                refused: base + 7,
                records: base + 8,
                batches: base + 9,
                pushes: base + 10,
                lagged: base + 11,
                catch_up_damaged: base + 37,
                timers_fired: base + 12,
                timers_dropped: base + 13,
                gathers: base + 23,
                gather_timeouts: base + 24,
                misses: base + 25,
                direct_reads: base + 26,
                loads: base + 27,
                loads_dropped: base + 28,
                table_refusals: base + 29,
                evicted: base + 30,
                limit_breaches: base + 32,
                limit_rebuilds: base + 33,
                window_nanos: base + 34,
                timer_retries: base + 35,
                timers_stuck: base + 36,
                key_subscription_refusals: base + 37,
                timer_refusals: base + 38,
                publish_topic_mismatches: base + 41,
                parked: base as usize + 31,
                waiting: base as usize + 14,
                subscriptions: base as usize + 15,
                remembered: base as usize + 16,
                timers: base as usize + 17,
                max_timers: base as usize + 39,
                max_timer_bytes: base as usize + 40,
                assigned: Lsn(base + 18),
                durable: Lsn(base + 19),
                stopped: base > 0,
            },
            queued: base as usize + 20,
            queue_capacity: base as usize + 21,
            queue_refused: base + 22,
            group: Some(Box::new(GroupStats {
                disk: zr_runtime::DiskStats {
                    retried: base + 45,
                    ..zr_runtime::DiskStats::default()
                },
                incarnation_changes: base + 42,
                incarnation_changes_auto: base + 43,
                incarnation_changes_operator: base + 44,
                ..GroupStats::default()
            })),
            scrub_passes: base + 25,
            scrub_bytes: base + 26,
            scrub_damage: base + 27,
            stalls: base + 28,
            resubmits: base + 29,
            resubmit_pause: Duration::from_micros(base + 30),
            followers: Vec::new(),
            latency: Latency {
                count: base + 50,
                p50: base + 51,
                p99: base + 52,
                p999: base + 53,
                max: base + 54,
            },
        }
    }

    fn edge(base: u64) -> EdgeCounts {
        EdgeCounts {
            gateway: GatewayStats {
                routed: base + 1,
                too_large: base + 2,
                too_early: base + 3,
                bookkeeping: base + 4,
                checks: base + 5,
                backend: base + 6,
                dropped: base + 7,
            },
            connections: base + 8,
            open: std::array::from_fn(|i| base + 10 + i as u64),
            requests: std::array::from_fn(|i| base + 20 + i as u64),
            address_refused: base + 30,
            udp_read_errors: base + 31,
            closed_at_limit: base + 32,
            accept_errors: base + 33,
            steering_dropped: base + 34,
            closed_untrusted: base + 35,
            pool_blocks_in_use: 0,
            pool_blocks_peak: 0,
            pool_read_pauses: 0,
            connection_panics: base + 36,
            link_bytes: base + 37,
            // An edge made from 200 or more is a dead one.
            dead: base >= 200,
            latency: Latency {
                count: base + 60,
                p50: base + 61,
                p99: base + 62,
                p999: base + 63,
                max: base + 64,
            },
        }
    }

    #[test]
    fn every_counter_is_written_where_it_belongs() {
        let memory = Memory {
            held: 4096,
            limit: Some(1 << 30),
            refused: Refused {
                full: 40,
                share: 41,
                replies: 42,
            },
        };
        let cmd_merged = Latency {
            count: 200,
            p50: 101,
            p99: 152,
            p999: 153,
            max: 154,
        };
        let req_merged = Latency {
            count: 320,
            p50: 161,
            p99: 262,
            p999: 263,
            max: 264,
        };
        let text = render(
            &[partition(0), partition(100)],
            cmd_merged,
            &[edge(0), edge(200)],
            req_merged,
            memory,
        );
        let p = |name: &str, i: u32| sample(&text, &format!("{name}{{partition=\"{i}\"}}"));
        let expected = [
            ("zr_partition_commands_total", 1),
            ("zr_partition_accepted_total", 2),
            ("zr_partition_rejected_total", 3),
            ("zr_partition_duplicates_total", 4),
            ("zr_partition_queries_total", 5),
            ("zr_partition_signals_total", 6),
            ("zr_partition_refused_total", 7),
            ("zr_partition_records_total", 8),
            ("zr_partition_batches_total", 9),
            ("zr_partition_pushes_total", 10),
            ("zr_partition_lagged_total", 11),
            ("zr_partition_catch_up_damaged_total", 37),
            ("zr_partition_timers_fired_total", 12),
            ("zr_partition_timers_dropped_total", 13),
            ("zr_partition_waiting", 14),
            ("zr_partition_subscriptions", 15),
            ("zr_partition_remembered", 16),
            ("zr_partition_timers", 17),
            ("zr_partition_assigned_lsn", 18),
            ("zr_partition_durable_lsn", 19),
            ("zr_partition_queued", 20),
            ("zr_partition_queue_capacity", 21),
            ("zr_partition_queue_refused_total", 22),
            ("zr_partition_scrub_damage_total", 27),
            ("zr_partition_stalls_total", 28),
            ("zr_partition_resubmits_total", 29),
            ("zr_partition_resubmit_pause_microseconds_total", 30),
            ("zr_partition_incarnation_changes_total", 42),
            ("zr_partition_incarnation_changes_auto_total", 43),
            ("zr_partition_incarnation_changes_operator_total", 44),
            ("zr_partition_dir_sync_retries_total", 45),
        ];
        assert_eq!(expected.len() + 1, PARTITION.len());
        for (name, value) in expected {
            assert_eq!(p(name, 0), value, "{name}");
            assert_eq!(p(name, 1), value + 100, "{name}");
        }
        assert_eq!(p("zr_partition_stopped", 0), 0);
        assert_eq!(p("zr_partition_stopped", 1), 1);
        for (i, base) in [(0, 0), (1, 100)] {
            assert_eq!(
                p("zr_partition_command_latency_samples_total", i),
                base + 50
            );
            for (q, offset) in [("0.5", 51), ("0.99", 52), ("0.999", 53)] {
                let series = format!(
                    "zr_partition_command_latency_nanoseconds{{partition=\"{i}\",quantile=\"{q}\"}}"
                );
                assert_eq!(sample(&text, &series), base + offset);
            }
            assert_eq!(
                p("zr_partition_command_latency_max_nanoseconds", i),
                base + 54
            );
        }
        assert_eq!(sample(&text, "zr_command_latency_samples_total"), 200);
        assert_eq!(
            sample(&text, "zr_command_latency_nanoseconds{quantile=\"0.5\"}"),
            101
        );
        assert_eq!(
            sample(&text, "zr_command_latency_nanoseconds{quantile=\"0.99\"}"),
            152
        );
        assert_eq!(
            sample(&text, "zr_command_latency_nanoseconds{quantile=\"0.999\"}"),
            153
        );
        assert_eq!(sample(&text, "zr_command_latency_max_nanoseconds"), 154);

        for (i, base) in [(0, 0), (1, 200)] {
            let e = |series: &str| sample(&text, &series.replace("EDGE", &i.to_string()));
            assert_eq!(e("zr_gateway_routed_total{edge=\"EDGE\"}"), base + 1);
            for (reason, offset) in [
                ("too_large", 2),
                ("too_early", 3),
                ("bookkeeping", 4),
                ("checks", 5),
                ("backend", 6),
            ] {
                let series =
                    format!("zr_gateway_refused_total{{edge=\"EDGE\",reason=\"{reason}\"}}");
                assert_eq!(e(&series), base + offset, "{reason}");
            }
            assert_eq!(e("zr_gateway_dropped_total{edge=\"EDGE\"}"), base + 7);
            assert_eq!(e("zr_edge_connections{edge=\"EDGE\"}"), base + 8);
            for (at, protocol) in ["h1", "h2", "h3", "ws", "zr1", "mqtt", "smtp", "smtps"]
                .into_iter()
                .enumerate()
            {
                let labels = format!("{{edge=\"EDGE\",protocol=\"{protocol}\"}}");
                assert_eq!(e(&format!("zr_edge_open{labels}")), base + 10 + at as u64);
                let requests = e(&format!("zr_edge_requests_total{labels}"));
                assert_eq!(requests, base + 20 + at as u64);
            }
            let refused = e("zr_edge_address_refused_total{edge=\"EDGE\"}");
            assert_eq!(refused, base + 30);
            let failed = e("zr_edge_udp_read_errors_total{edge=\"EDGE\"}");
            assert_eq!(failed, base + 31);
            let at_limit = e("zr_edge_closed_at_limit_total{edge=\"EDGE\"}");
            assert_eq!(at_limit, base + 32);
            let accepts = e("zr_edge_accept_errors_total{edge=\"EDGE\"}");
            assert_eq!(accepts, base + 33);
            let steering = e("zr_edge_steering_dropped_total{edge=\"EDGE\"}");
            assert_eq!(steering, base + 34);
            let untrusted = e("zr_edge_closed_untrusted_total{edge=\"EDGE\"}");
            assert_eq!(untrusted, base + 35);
            let conn_panics = e("zr_edge_connection_panics_total{edge=\"EDGE\"}");
            assert_eq!(conn_panics, base + 36);
            let link_bytes = e("zr_edge_link_bytes{edge=\"EDGE\"}");
            assert_eq!(link_bytes, base + 37);
            assert_eq!(e("zr_edge_died_total{edge=\"EDGE\"}"), i);
            assert_eq!(
                e("zr_edge_request_latency_samples_total{edge=\"EDGE\"}"),
                base + 60
            );
            for (q, offset) in [("0.5", 61), ("0.99", 62), ("0.999", 63)] {
                let series = format!(
                    "zr_edge_request_latency_nanoseconds{{edge=\"EDGE\",quantile=\"{q}\"}}"
                );
                assert_eq!(e(&series), base + offset);
            }
            assert_eq!(
                e("zr_edge_request_latency_max_nanoseconds{edge=\"EDGE\"}"),
                base + 64
            );
        }
        assert_eq!(sample(&text, "zr_request_latency_samples_total"), 320);
        assert_eq!(
            sample(&text, "zr_request_latency_nanoseconds{quantile=\"0.5\"}"),
            161
        );
        assert_eq!(
            sample(&text, "zr_request_latency_nanoseconds{quantile=\"0.99\"}"),
            262
        );
        assert_eq!(
            sample(&text, "zr_request_latency_nanoseconds{quantile=\"0.999\"}"),
            263
        );
        assert_eq!(sample(&text, "zr_request_latency_max_nanoseconds"), 264);
        assert_eq!(sample(&text, "zr_memory_held_bytes"), 4096);
        assert_eq!(sample(&text, "zr_memory_budget_bytes"), 1 << 30);
        for (reason, value) in [("budget", 40), ("share", 41), ("replies", 42)] {
            let series = format!("zr_memory_refused_total{{reason=\"{reason}\"}}");
            assert_eq!(sample(&text, &series), value, "{reason}");
        }
    }

    #[test]
    fn the_text_is_well_formed() {
        let memory = Memory {
            held: 0,
            limit: None,
            refused: Refused::default(),
        };
        let text = render(
            &[partition(0)],
            Latency::default(),
            &[edge(0), edge(1)],
            Latency::default(),
            memory,
        );
        assert!(text.ends_with('\n'));
        assert!(!text.contains("zr_memory_budget_bytes"));
        let mut families = Vec::new();
        let mut current = "";
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let (name, help) = rest.split_once(' ').unwrap();
                assert!(!help.is_empty(), "{name}");
                assert!(!families.contains(&name), "{name} twice");
                families.push(name);
                current = name;
                continue;
            }
            if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest.split_once(' ').unwrap();
                assert_eq!(name, current);
                assert!(kind == COUNTER || kind == GAUGE, "{line}");
                assert_eq!(kind == COUNTER, name.ends_with("_total"), "{line}");
                continue;
            }
            // Every sample belongs to the family whose header came last, so
            // each family's samples are together.
            let (series, value) = line.rsplit_once(' ').unwrap();
            let name = series.split('{').next().unwrap();
            assert_eq!(name, current, "{line}");
            assert!(value.parse::<u64>().is_ok(), "{line}");
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{name}"
            );
        }
        assert_eq!(families.len(), PARTITION.len() + 29);
    }

    #[test]
    fn follower_lag_families_are_rendered_with_escaped_labels() {
        use zr_runtime::FollowerKind;

        let mut p0 = partition(0);
        p0.followers = vec![
            FollowerLag {
                partition: 0,
                kind: FollowerKind::Snapshot,
                follower: "snapshots".to_string(),
                records: 3,
                bytes: Some(16_384),
                since_progress: Duration::from_millis(45),
                slow: false,
                cut: false,
            },
            FollowerLag {
                partition: 0,
                kind: FollowerKind::Sink,
                follower: "a\"b\\c\nd".to_string(),
                records: 99,
                bytes: None,
                since_progress: Duration::from_millis(2500),
                slow: true,
                cut: true,
            },
        ];
        let memory = Memory {
            held: 0,
            limit: None,
            refused: Refused::default(),
        };
        let text = render(
            &[p0],
            Latency::default(),
            &[edge(0)],
            Latency::default(),
            memory,
        );
        let snap = "{partition=\"0\",kind=\"snapshot\",follower=\"snapshots\"}";
        let sink = "{partition=\"0\",kind=\"sink\",follower=\"a\\\"b\\\\c\\nd\"}";
        assert_eq!(sample(&text, &format!("zr_follower_lag_records{snap}")), 3);
        assert_eq!(
            sample(&text, &format!("zr_follower_lag_bytes{snap}")),
            16_384
        );
        assert_eq!(
            sample(
                &text,
                &format!("zr_follower_since_progress_milliseconds{snap}")
            ),
            45
        );
        assert_eq!(sample(&text, &format!("zr_follower_slow{snap}")), 0);
        assert_eq!(sample(&text, &format!("zr_follower_cut{snap}")), 0);

        assert_eq!(sample(&text, &format!("zr_follower_lag_records{sink}")), 99);
        assert!(!text.contains(&format!("zr_follower_lag_bytes{sink}")));
        assert_eq!(
            sample(
                &text,
                &format!("zr_follower_since_progress_milliseconds{sink}")
            ),
            2500
        );
        assert_eq!(sample(&text, &format!("zr_follower_slow{sink}")), 1);
        assert_eq!(sample(&text, &format!("zr_follower_cut{sink}")), 1);
    }

    #[test]
    fn render_archive_emits_quota_and_segment_families_only_when_configured() {
        let mut empty = String::new();
        render_archive(&mut empty, &[]);
        assert!(empty.is_empty());

        let mut s0 = ArchiveFollowerStats::default();
        s0.local_bytes = 9_600;
        s0.local_max_bytes = 10_000;
        s0.segments_closed = 4;
        s0.segments_evicted = 1;
        let mut s1 = ArchiveFollowerStats::default();
        s1.local_bytes = 1_200;
        s1.local_max_bytes = 10_000;
        s1.segments_closed = 1;
        let mut out = String::new();
        render_archive(&mut out, &[(0, s0, true), (1, s1, false)]);
        assert_eq!(
            sample(&out, "zr_archive_local_bytes{partition=\"0\"}"),
            9_600
        );
        assert_eq!(
            sample(&out, "zr_archive_local_max_bytes{partition=\"0\"}"),
            10_000
        );
        assert_eq!(sample(&out, "zr_archive_overloaded{partition=\"0\"}"), 1);
        assert_eq!(
            sample(&out, "zr_archive_segments_closed_total{partition=\"0\"}"),
            4
        );
        assert_eq!(
            sample(&out, "zr_archive_segments_evicted_total{partition=\"0\"}"),
            1
        );
        assert_eq!(
            sample(&out, "zr_archive_local_bytes{partition=\"1\"}"),
            1_200
        );
        assert_eq!(sample(&out, "zr_archive_overloaded{partition=\"1\"}"), 0);
    }

    #[test]
    fn render_group_emits_families_only_when_present() {
        let mut empty = String::new();
        render_group(&mut empty, &[]);
        assert!(empty.is_empty());

        let backup = GroupPartitionMetrics {
            partition: 0,
            role: "backup",
            view: 3,
            commit_lsn: 41,
            held_lsn: 39,
            replica_lag_records: 2,
            member_acks: Vec::new(),
        };
        let mut backup_out = String::new();
        render_group(&mut backup_out, std::slice::from_ref(&backup));
        assert_eq!(sample(&backup_out, "zr_group_role{partition=\"0\"}"), 3);
        assert_eq!(sample(&backup_out, "zr_group_view{partition=\"0\"}"), 3);
        assert_eq!(
            sample(&backup_out, "zr_group_commit_lsn{partition=\"0\"}"),
            41
        );
        assert_eq!(
            sample(&backup_out, "zr_group_replica_lag_records{partition=\"0\"}"),
            2
        );
        assert!(!backup_out.contains("zr_group_member_ack_lsn"));

        let primary = GroupPartitionMetrics {
            partition: 1,
            role: "primary",
            view: 5,
            commit_lsn: 99,
            held_lsn: 99,
            replica_lag_records: 0,
            member_acks: vec![(0, 99), (1, 98), (2, 97)],
        };
        let mut out = String::new();
        render_group(&mut out, &[backup, primary]);
        assert_eq!(sample(&out, "zr_group_role{partition=\"1\"}"), 4);
        assert_eq!(
            sample(
                &out,
                "zr_group_member_ack_lsn{partition=\"1\",member=\"0\"}"
            ),
            99
        );
        assert_eq!(
            sample(
                &out,
                "zr_group_member_ack_lsn{partition=\"1\",member=\"2\"}"
            ),
            97
        );
    }
}
