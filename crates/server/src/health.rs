//! `GET /healthz`: whether every partition is serving, and what the server's
//! own threads say of themselves.

use std::sync::{Arc, Mutex, PoisonError};

use zr_base::Latency;
use zr_gateway::{ConnInfo, Reply};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step};
use zr_runtime::{Health, IncarnationCause, StorageWatermarkLevel};
use zr_web::error::json_string;

/// What one edge thread says of itself. The edge writes it when it changes,
/// and whoever asks for the server's health reads it.
#[derive(Debug, Default)]
pub(crate) struct EdgeHealth {
    /// The UDP sockets whose reads keep failing: the place of each one's
    /// listener in the configuration, and the last error.
    pub(crate) udp: Vec<(usize, String)>,
    /// Why its thread ended, if it ended in any other way than by the
    /// server stopping. It is written for the edge once its thread is over.
    pub(crate) dead: Option<String>,
}

/// How a server's own threads are doing: what [`Server::health`] gives.
///
/// The runtime's health, [`zr_runtime::Health`], tells of the partitions.
/// This tells of the edge threads that serve the connections.
///
/// [`Server::health`]: crate::Server::health
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerHealth {
    /// The number of edge threads the server was started with.
    pub edges: usize,
    /// The UDP sockets whose reads have failed for a second or more with
    /// none that worked between: the edge, the place of the socket's
    /// listener in [`ServerConfig::listeners`], and the last error. The
    /// socket is tried again, so an entry goes when a read works.
    ///
    /// [`ServerConfig::listeners`]: crate::ServerConfig::listeners
    pub udp: Vec<(usize, usize, String)>,
    /// The edge threads that have died, each with why: a panic's message,
    /// or the error of a poll that failed. A dead edge is not started
    /// again. The connections it held are closed and its listeners with
    /// them.
    pub dead: Vec<(usize, String)>,
    /// Merged request latency summary in nanoseconds across all edge threads,
    /// from each request's first byte read to its answer's last byte written.
    pub request_latency: Latency,
}

impl ServerHealth {
    /// Whether every edge thread is alive and no UDP socket's reads keep
    /// failing.
    pub fn is_ok(&self) -> bool {
        self.udp.is_empty() && self.dead.is_empty()
    }

    /// Reads what every edge last wrote of itself.
    pub(crate) fn read(edges: &[Mutex<EdgeHealth>]) -> ServerHealth {
        let mut health = ServerHealth {
            edges: edges.len(),
            ..ServerHealth::default()
        };
        for (edge, slot) in edges.iter().enumerate() {
            // An edge holds the lock only to put a value in, so a poisoned
            // one still holds what was last written whole.
            let said = slot.lock().unwrap_or_else(PoisonError::into_inner);
            for (listener, error) in &said.udp {
                health.udp.push((edge, *listener, error.clone()));
            }
            if let Some(reason) = &said.dead {
                health.dead.push((edge, reason.clone()));
            }
        }
        health
    }

    /// Reads what every edge last wrote of itself and appends any dead
    /// partition residents under indices `edges.len() + partition`.
    pub(crate) fn read_with_residents(
        edges: &[Mutex<EdgeHealth>],
        residents: &[Mutex<Option<String>>],
    ) -> ServerHealth {
        let mut health = ServerHealth::read(edges);
        let base = edges.len();
        for (partition, slot) in residents.iter().enumerate() {
            if let Some(reason) = slot.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
                health.dead.push((base + partition, reason.clone()));
            }
        }
        health
    }
}

/// Answers `GET /healthz` from the runtime's health and the server's own:
/// 200 while every partition is serving and every edge thread is alive, 503
/// once a partition has stopped or an edge has died, since neither starts
/// again. The body lists what has stopped, which followers are failing, the
/// numbers of the blob workers whose store panicked, the damage the scrub
/// found (in the logs in full, in the blob store as a count), what the open
/// of each log cut off at this start, how many peers it refused for placing
/// keys otherwise, the UDP sockets whose reads
/// keep failing, and the edges that have died (DX11111).
///
/// The answer comes from an edge that is alive, so a server whose every
/// edge has died answers nothing: its ports refuse connections.
pub(crate) struct HealthBinding {
    health: Box<dyn Fn() -> Health + Send + Sync>,
    edges: Arc<[Mutex<EdgeHealth>]>,
    residents: Arc<[Mutex<Option<String>>]>,
    full: bool,
}

impl HealthBinding {
    pub(crate) fn new(
        health: impl Fn() -> Health + Send + Sync + 'static,
        edges: Arc<[Mutex<EdgeHealth>]>,
        residents: Arc<[Mutex<Option<String>>]>,
        full: bool,
    ) -> HealthBinding {
        HealthBinding {
            health: Box::new(health),
            edges,
            residents,
            full,
        }
    }
}

/// Whether a part of the server has stopped for good: a partition, or an
/// edge thread. Then the status is `stopped` and the answer is a 503.
fn stopped(health: &Health, server: &ServerHealth) -> bool {
    !health.stopped.is_empty() || !server.dead.is_empty()
}

/// The body for a health report. When `full` is `false`, free-form error,
/// warning, panic, follower, and log-damage detail strings are omitted or
/// replaced with `"redacted"` while preserving the top-level JSON schema.
pub(crate) fn health_json(health: &Health, server: &ServerHealth, full: bool) -> String {
    let status = if stopped(health, server) {
        "stopped"
    } else if health.is_ok() && server.is_ok() {
        "ok"
    } else {
        "degraded"
    };
    let mut out = String::with_capacity(160);
    out.push_str("{\"status\":\"");
    out.push_str(status);
    out.push_str("\",\"partitions\":");
    out.push_str(&health.partitions.to_string());
    out.push_str(",\"stopped\":[");
    for (i, (partition, reason)) in health.stopped.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"partition\":");
        out.push_str(&partition.to_string());
        if full {
            out.push_str(",\"reason\":");
            json_string(&mut out, reason);
        }
        out.push('}');
    }
    // A partition whose write has been outstanding past `stall_after`:
    // the runtime is degraded, not stopped, while it waits.
    out.push_str("],\"stalled\":[");
    for (i, (partition, waited)) in health.stalled.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"partition\":");
        out.push_str(&partition.to_string());
        out.push_str(",\"waited_ms\":");
        out.push_str(&waited.as_millis().to_string());
        out.push('}');
    }
    // The threads a shutdown left running that have not ended: each holds
    // the storage until it does.
    out.push_str("],\"left_running\":");
    out.push_str(&health.left_running.to_string());
    out.push_str(",\"followers\":[");
    for (i, (partition, follower, error)) in health.followers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"partition\":");
        out.push_str(&partition.to_string());
        if full {
            out.push_str(",\"follower\":");
            json_string(&mut out, follower);
            out.push_str(",\"error\":");
            json_string(&mut out, error);
        }
        out.push('}');
    }
    out.push_str("],\"follower_lag\":[");
    for (i, lag) in health.follower_lag.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"partition\":");
        out.push_str(&lag.partition.to_string());
        out.push_str(",\"kind\":\"");
        out.push_str(lag.kind.as_str());
        out.push_str("\",\"follower\":");
        json_string(&mut out, &lag.follower);
        out.push_str(",\"records\":");
        out.push_str(&lag.records.to_string());
        out.push_str(",\"bytes\":");
        match lag.bytes {
            Some(bytes) => out.push_str(&bytes.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"since_progress_ms\":");
        out.push_str(&lag.since_progress.as_millis().to_string());
        out.push_str(",\"slow\":");
        out.push_str(if lag.slow { "true" } else { "false" });
        out.push_str(",\"cut\":");
        out.push_str(if lag.cut { "true" } else { "false" });
        out.push('}');
    }
    out.push_str("],\"without_primary\":[");
    for (i, (partition, waited)) in health.without_primary.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"partition\":");
        out.push_str(&partition.to_string());
        out.push_str(",\"without_primary_ms\":");
        out.push_str(&waited.as_millis().to_string());
        out.push('}');
    }
    out.push_str("],\"log_retention_warnings\":[");
    for (i, (partition, warning)) in health.log_retention_warnings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"partition\":");
        out.push_str(&partition.to_string());
        if full {
            out.push_str(",\"warning\":");
            json_string(&mut out, warning);
        }
        out.push('}');
    }
    // Only the count of missing blobs: under shared naming a blob's name is
    // all it takes to read it, so the names are not shown.
    out.push_str("],\"missing_blobs\":");
    out.push_str(&health.missing_blobs.to_string());
    out.push_str(",\"sweep_error\":");
    match &health.sweep_error {
        Some(error) if full => json_string(&mut out, error),
        Some(_) => out.push_str("\"redacted\""),
        None => out.push_str("null"),
    }
    out.push_str(",\"watch_error\":");
    match &health.watch_error {
        Some(error) if full => json_string(&mut out, error),
        Some(_) => out.push_str("\"redacted\""),
        None => out.push_str("null"),
    }
    // Only the numbers of the blob workers whose store panicked: what a
    // store said as it panicked may hold the name of a blob, and is read
    // from the runtime's own health.
    out.push_str(",\"blob_workers\":[");
    for (i, (worker, _)) in health.blob_workers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&worker.to_string());
    }
    // What the scrub found: in the logs, each damage in full on private
    // listeners (partition id only on public listeners); in the blob store,
    // only how many, since a blob's name may be all it takes to read it.
    out.push_str("],\"scrub\":{\"log\":[");
    for (i, (partition, damage)) in health.log_damage.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"partition\":");
        out.push_str(&partition.to_string());
        if full {
            out.push_str(",\"segment\":");
            json_string(&mut out, &damage.unit);
            out.push_str(",\"offset\":");
            out.push_str(&damage.offset.to_string());
            out.push_str(",\"why\":");
            json_string(&mut out, &damage.why);
            out.push_str(",\"expected\":");
            json_string(&mut out, &damage.expected);
            out.push_str(",\"found\":");
            json_string(&mut out, &damage.found);
        }
        out.push('}');
    }
    out.push_str("],\"blobs\":");
    out.push_str(&health.blob_damage.to_string());
    // What the open of each log cut off at this start beyond a batch it took
    // for a torn write, with the positions: with writes in flight, damage at
    // rest to an acknowledged batch looks the same. A warning that stands
    // until the next start, and leaves the runtime ok.
    out.push_str("},\"log_cut\":[");
    for (i, (partition, cut)) in health.log_cut.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"partition\":");
        out.push_str(&partition.to_string());
        out.push_str(",\"at\":");
        out.push_str(&cut.at().0.to_string());
        out.push_str(",\"batches\":");
        out.push_str(&cut.batches().to_string());
        out.push_str(",\"first\":");
        out.push_str(&cut.first().0.to_string());
        out.push_str(",\"last\":");
        out.push_str(&cut.last().0.to_string());
        out.push('}');
    }
    // A storage allowed where its locks may not keep out another machine:
    // a warning that stands while the runtime runs, and leaves it ok.
    out.push_str("],\"storage_not_local\":");
    match &health.storage_not_local {
        Some(kind) => json_string(&mut out, kind),
        None => out.push_str("null"),
    }
    // Only how many peers were refused for placing keys otherwise: each is
    // named by its address, which is not for whoever can reach this port.
    // The names are in the runtime's own health.
    out.push_str(",\"peers_refused\":");
    out.push_str(&health.peers_refused.len().to_string());
    if let Some(wm) = &health.storage_watermark {
        let level = match wm.level {
            StorageWatermarkLevel::Normal => "normal",
            StorageWatermarkLevel::Warn => "warn",
            StorageWatermarkLevel::Shed => "shed",
        };
        out.push_str(",\"storage_watermark\":{\"level\":\"");
        out.push_str(level);
        out.push_str("\",\"used_bytes\":");
        out.push_str(&wm.used_bytes.to_string());
        out.push_str(",\"total_bytes\":");
        out.push_str(&wm.total_bytes.to_string());
        out.push_str(",\"usage_pct\":");
        out.push_str(&wm.usage_pct.to_string());
        out.push_str(",\"warn_transitions\":");
        out.push_str(&wm.warn_transitions.to_string());
        out.push_str(",\"shed_transitions\":");
        out.push_str(&wm.shed_transitions.to_string());
        out.push_str(",\"recovery_transitions\":");
        out.push_str(&wm.recovery_transitions.to_string());
        out.push_str(",\"non_critical_shed\":");
        out.push_str(&wm.non_critical_shed.to_string());
        out.push_str(",\"evictions\":");
        out.push_str(&health.storage_watermark_evictions.to_string());
        out.push_str(",\"reclaimed_bytes\":");
        out.push_str(&health.storage_watermark_reclaimed_bytes.to_string());
        out.push('}');
    }
    out.push_str(",\"incarnation_changes\":");
    out.push_str(&health.incarnation_changes.to_string());
    out.push_str(",\"incarnation_changes_auto\":");
    out.push_str(&health.incarnation_changes_auto.to_string());
    out.push_str(",\"incarnation_changes_operator\":");
    out.push_str(&health.incarnation_changes_operator.to_string());
    out.push_str(",\"last_incarnation_changes\":[");
    for (i, change) in health.last_incarnation_changes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let cause = match change.cause {
            IncarnationCause::Automatic => "automatic",
            IncarnationCause::Operator => "operator",
        };
        out.push_str("{\"partition\":");
        out.push_str(&change.partition.to_string());
        out.push_str(",\"view\":");
        out.push_str(&change.view.to_string());
        out.push_str(",\"incarnation\":");
        out.push_str(&change.incarnation.to_string());
        out.push_str(",\"boundary\":");
        out.push_str(&change.boundary.0.to_string());
        out.push_str(",\"boundary_hash\":");
        out.push_str(&change.boundary_hash.to_string());
        out.push_str(",\"decided_at\":");
        out.push_str(&change.decided_at.to_string());
        out.push_str(",\"cause\":\"");
        out.push_str(cause);
        out.push_str("\"}");
    }
    out.push(']');
    out.push_str(",\"dir_sync_retries\":");
    out.push_str(&health.dir_sync_retries.to_string());
    out.push_str(",\"edges\":");
    out.push_str(&server.edges.to_string());
    out.push_str(",\"udp\":[");
    for (i, (edge, listener, error)) in server.udp.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"edge\":");
        out.push_str(&edge.to_string());
        out.push_str(",\"listener\":");
        out.push_str(&listener.to_string());
        if full {
            out.push_str(",\"error\":");
            json_string(&mut out, error);
        }
        out.push('}');
    }
    out.push_str("],\"dead_edges\":[");
    for (i, (edge, reason)) in server.dead.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"edge\":");
        out.push_str(&edge.to_string());
        if full {
            out.push_str(",\"reason\":");
            json_string(&mut out, reason);
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

impl HttpBinding for HealthBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        head.path_str() == "/healthz"
    }

    /// `/healthz` takes no body. It is mounted on every listener with no
    /// check of the caller, so a body sent to it is refused at its head
    /// rather than kept while it arrives.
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
        let health = (self.health)();
        let server = ServerHealth::read_with_residents(&self.edges, &self.residents);
        let status = if stopped(&health, &server) { 503 } else { 200 };
        Step::Respond(
            HttpResponse::json(status, health_json(&health, &server, self.full))
                .header("cache-control", "no-store"),
        )
    }

    fn resume(&self, _state: State, _reply: Reply) -> Step {
        Step::Respond(HttpResponse::json(
            500,
            "{\"error\":\"internal\",\"detail\":\"\"}",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn serving() -> Health {
        let mut health = Health::default();
        health.partitions = 2;
        health
    }

    #[test]
    fn a_blob_worker_whose_store_panicked_is_given_by_number_in_the_body() {
        let server = ServerHealth {
            edges: 1,
            ..ServerHealth::default()
        };
        let mut health = serving();
        health
            .blob_workers
            .push((2, "the store said \"no\"".to_string()));
        health.blob_workers.push((3, "gone".to_string()));
        assert!(!health.is_ok());
        let body = health_json(&health, &server, true);
        assert!(body.starts_with("{\"status\":\"degraded\","), "{body}");
        assert!(
            body.contains(",\"blob_workers\":[2,3],\"scrub\":"),
            "{body}"
        );
        assert!(!body.contains("the store said"), "{body}");
    }

    #[test]
    fn the_peers_refused_for_placing_keys_otherwise_are_counted_and_not_named() {
        let server = ServerHealth {
            edges: 1,
            ..ServerHealth::default()
        };
        let mut health = serving();
        for at in ["10.0.0.3", "10.0.0.4"] {
            health.peers_refused.push(format!(
                "replica 2 at {at} places keys over 8 partitions with no routing seed, and this \
                 node over 4 partitions with no routing seed"
            ));
        }
        // The rest of the group goes on without such a peer.
        assert!(health.is_ok());
        let body = health_json(&health, &server, true);
        assert!(body.starts_with("{\"status\":\"ok\","), "{body}");
        assert!(
            body.contains(
                ",\"blobs\":0},\"log_cut\":[],\"storage_not_local\":null,\"peers_refused\":2,\
                 \"incarnation_changes\":0,\"incarnation_changes_auto\":0,\
                 \"incarnation_changes_operator\":0,\"last_incarnation_changes\":[],\
                 \"dir_sync_retries\":0,\"edges\":1,"
            ),
            "{body}"
        );
        // Where the group's replicas are is not told to whoever asks.
        assert!(!body.contains("10.0.0."), "{body}");
    }

    #[test]
    fn a_stalled_partition_makes_the_server_degraded_and_says_how_long_it_has_waited() {
        let server = ServerHealth {
            edges: 1,
            ..ServerHealth::default()
        };
        let mut health = serving();
        health
            .stalled
            .push((1, std::time::Duration::from_micros(2_345_678)));
        assert!(!health.is_ok());
        assert!(!stopped(&health, &server));
        let body = health_json(&health, &server, true);
        assert!(body.starts_with("{\"status\":\"degraded\","), "{body}");
        assert!(
            body.contains(",\"stopped\":[],\"stalled\":[{\"partition\":1,\"waited_ms\":2345}],"),
            "{body}"
        );
    }

    #[test]
    fn the_threads_a_shutdown_left_running_are_counted_in_the_body() {
        let server = ServerHealth {
            edges: 1,
            ..ServerHealth::default()
        };
        let mut health = serving();
        health.left_running = 2;
        assert!(!health.is_ok());
        assert!(!stopped(&health, &server));
        let body = health_json(&health, &server, true);
        assert!(body.starts_with("{\"status\":\"degraded\","), "{body}");
        assert!(
            body.contains(",\"stalled\":[],\"left_running\":2,\"followers\":[],"),
            "{body}"
        );
    }

    /// The watch of stalls, once it is not running, says why in the body:
    /// the server is degraded, as no stall would be listed.
    #[test]
    fn the_watch_not_running_makes_the_server_degraded_and_says_why() {
        let server = ServerHealth {
            edges: 1,
            ..ServerHealth::default()
        };
        let mut health = serving();
        health.watch_error = Some("left running at shutdown".to_string());
        assert!(!health.is_ok());
        assert!(!stopped(&health, &server));
        let body = health_json(&health, &server, true);
        assert!(body.starts_with("{\"status\":\"degraded\","), "{body}");
        assert!(
            body.contains(
                ",\"sweep_error\":null,\"watch_error\":\"left running at shutdown\",\"blob_workers\":["
            ),
            "{body}"
        );
    }

    /// What the open of a log cut off beyond a batch it took for a torn
    /// write is given in the body with its positions, a warning that leaves
    /// the server ok.
    #[test]
    fn a_cut_the_open_of_a_log_made_is_given_with_its_positions_in_the_body() {
        let server = ServerHealth {
            edges: 1,
            ..ServerHealth::default()
        };
        let mut health = serving();
        health.log_cut.push((
            1,
            zr_core::OpenCut::new(zr_core::Lsn(7), 2, zr_core::Lsn(8), zr_core::Lsn(9)),
        ));
        assert!(health.is_ok());
        let body = health_json(&health, &server, true);
        assert!(body.starts_with("{\"status\":\"ok\","), "{body}");
        assert!(
            body.contains(
                ",\"scrub\":{\"log\":[],\"blobs\":0},\"log_cut\":[{\"partition\":1,\"at\":7,\"batches\":2,\"first\":8,\"last\":9}],\"storage_not_local\":null,"
            ),
            "{body}"
        );
    }

    /// A storage allowed where its locks may not keep out another machine
    /// is named in the body, a standing warning that leaves the server ok.
    #[test]
    fn a_storage_allowed_where_its_lock_may_not_keep_out_another_machine_is_named_in_the_body() {
        let server = ServerHealth {
            edges: 1,
            ..ServerHealth::default()
        };
        let mut health = serving();
        health.storage_not_local = Some("fuse".to_string());
        assert!(health.is_ok());
        let body = health_json(&health, &server, true);
        assert!(body.starts_with("{\"status\":\"ok\","), "{body}");
        assert!(
            body.contains(
                ",\"scrub\":{\"log\":[],\"blobs\":0},\"log_cut\":[],\"storage_not_local\":\"fuse\",\
                 \"peers_refused\":0,\"incarnation_changes\":0,\"incarnation_changes_auto\":0,\
                 \"incarnation_changes_operator\":0,\"last_incarnation_changes\":[],\
                 \"dir_sync_retries\":0,\"edges\":1,"
            ),
            "{body}"
        );
    }

    #[test]
    fn the_body_tells_of_the_partitions_and_of_the_servers_own_threads() {
        let server = ServerHealth {
            edges: 3,
            ..ServerHealth::default()
        };
        assert_eq!(
            health_json(&serving(), &server, true),
            "{\"status\":\"ok\",\"partitions\":2,\"stopped\":[],\"stalled\":[],\"left_running\":0,\
             \"followers\":[],\"follower_lag\":[],\"without_primary\":[],\
             \"log_retention_warnings\":[],\
             \"missing_blobs\":0,\"sweep_error\":null,\"watch_error\":null,\"blob_workers\":[],\
             \"scrub\":{\"log\":[],\"blobs\":0},\"log_cut\":[],\"storage_not_local\":null,\
             \"peers_refused\":0,\"incarnation_changes\":0,\"incarnation_changes_auto\":0,\
             \"incarnation_changes_operator\":0,\"last_incarnation_changes\":[],\
             \"dir_sync_retries\":0,\"edges\":3,\"udp\":[],\"dead_edges\":[]}"
        );
    }

    #[test]
    fn an_edge_that_has_died_makes_the_server_stopped() {
        let server = ServerHealth {
            edges: 2,
            udp: Vec::new(),
            dead: vec![(1, "the edge panicked: \"oops\"".to_string())],
            request_latency: Latency::default(),
        };
        assert!(!server.is_ok());
        assert!(stopped(&serving(), &server));
        let body = health_json(&serving(), &server, true);
        assert_eq!(
            body,
            "{\"status\":\"stopped\",\"partitions\":2,\"stopped\":[],\"stalled\":[],\"left_running\":0,\
             \"followers\":[],\"follower_lag\":[],\"without_primary\":[],\
             \"log_retention_warnings\":[],\
             \"missing_blobs\":0,\"sweep_error\":null,\"watch_error\":null,\"blob_workers\":[],\
             \"scrub\":{\"log\":[],\"blobs\":0},\"log_cut\":[],\"storage_not_local\":null,\
             \"peers_refused\":0,\"incarnation_changes\":0,\"incarnation_changes_auto\":0,\
             \"incarnation_changes_operator\":0,\"last_incarnation_changes\":[],\
             \"dir_sync_retries\":0,\"edges\":2,\"udp\":[],\
             \"dead_edges\":[{\"edge\":1,\"reason\":\"the edge panicked: \\\"oops\\\"\"}]}"
        );
        // A UDP socket whose reads fail does not stop a server, and neither
        // does a server with nothing to say.
        let failing = ServerHealth {
            edges: 2,
            udp: vec![(0, 1, "gone".to_string())],
            dead: Vec::new(),
            request_latency: Latency::default(),
        };
        assert!(!stopped(&serving(), &failing));
        assert!(!stopped(&serving(), &ServerHealth::default()));
        let mut health = serving();
        health.stopped.push((1, "it panicked".to_string()));
        assert!(stopped(&health, &ServerHealth::default()));
    }

    #[test]
    fn a_udp_socket_whose_reads_keep_failing_makes_the_server_degraded() {
        let server = ServerHealth {
            edges: 2,
            udp: vec![
                (0, 1, "no \"buffer\" space".to_string()),
                (1, 1, "gone".to_string()),
            ],
            dead: Vec::new(),
            request_latency: Latency::default(),
        };
        assert!(!server.is_ok());
        let body = health_json(&serving(), &server, true);
        assert!(body.starts_with("{\"status\":\"degraded\","), "{body}");
        assert!(
            body.ends_with(
                ",\"edges\":2,\"udp\":[{\"edge\":0,\"listener\":1,\"error\":\"no \\\"buffer\\\" \
                 space\"},{\"edge\":1,\"listener\":1,\"error\":\"gone\"}],\"dead_edges\":[]}"
            ),
            "{body}"
        );
        // A partition that has stopped still says more.
        let mut health = serving();
        health.stopped.push((1, "it panicked".to_string()));
        let body = health_json(&health, &server, true);
        assert!(body.starts_with("{\"status\":\"stopped\","), "{body}");
    }

    #[test]
    fn what_every_edge_wrote_is_read_in_the_order_of_the_edges() {
        let edges: Arc<[Mutex<EdgeHealth>]> = (0..3).map(|_| Mutex::default()).collect();
        assert_eq!(
            ServerHealth::read(&edges),
            ServerHealth {
                edges: 3,
                ..ServerHealth::default()
            }
        );
        edges[2].lock().unwrap().udp.push((4, "late".to_string()));
        edges[0].lock().unwrap().udp.push((4, "early".to_string()));
        let health = ServerHealth::read(&edges);
        assert_eq!(
            health.udp,
            [(0, 4, "early".to_string()), (2, 4, "late".to_string())]
        );
        assert!(health.dead.is_empty());
        edges[1].lock().unwrap().dead = Some("its poll failed".to_string());
        let health = ServerHealth::read(&edges);
        assert_eq!(health.dead, [(1, "its poll failed".to_string())]);
        assert!(!health.is_ok());
    }

    #[test]
    fn follower_lag_is_rendered_and_slow_follower_makes_server_degraded() {
        use std::time::Duration;
        use zr_runtime::{FollowerKind, FollowerLag};

        let server = ServerHealth {
            edges: 1,
            ..ServerHealth::default()
        };
        let mut health = serving();
        health.follower_lag.push(FollowerLag {
            partition: 0,
            kind: FollowerKind::Snapshot,
            follower: "snapshots".to_string(),
            records: 0,
            bytes: Some(0),
            since_progress: Duration::from_millis(12),
            slow: false,
            cut: false,
        });
        health.follower_lag.push(FollowerLag {
            partition: 0,
            kind: FollowerKind::Sink,
            follower: "export\"a".to_string(),
            records: 42,
            bytes: None,
            since_progress: Duration::from_millis(1500),
            slow: true,
            cut: true,
        });
        assert!(!health.is_ok());
        assert!(!stopped(&health, &server));
        let body = health_json(&health, &server, true);
        assert!(body.starts_with("{\"status\":\"degraded\","), "{body}");
        assert!(
            body.contains(
                "\"follower_lag\":[{\"partition\":0,\"kind\":\"snapshot\",\"follower\":\"snapshots\",\
                 \"records\":0,\"bytes\":0,\"since_progress_ms\":12,\"slow\":false,\"cut\":false},\
                 {\"partition\":0,\"kind\":\"sink\",\"follower\":\"export\\\"a\",\"records\":42,\
                 \"bytes\":null,\"since_progress_ms\":1500,\"slow\":true,\"cut\":true}]"
            ),
            "{body}"
        );
    }

    #[test]
    fn without_primary_degrades_and_log_retention_warnings_stay_ok() {
        use std::time::Duration;

        let server = ServerHealth {
            edges: 1,
            ..ServerHealth::default()
        };
        let mut warn = serving();
        warn.log_retention_warnings
            .push((1, "retention \"tight\"".to_string()));
        assert!(warn.is_ok());
        let warn_body = health_json(&warn, &server, true);
        assert!(warn_body.starts_with("{\"status\":\"ok\","), "{warn_body}");
        assert!(
            warn_body.contains(
                "\"without_primary\":[],\"log_retention_warnings\":[{\"partition\":1,\"warning\":\"retention \\\"tight\\\"\"}],"
            ),
            "{warn_body}"
        );

        let mut no_primary = serving();
        no_primary
            .without_primary
            .push((0, Duration::from_millis(1234)));
        assert!(!no_primary.is_ok());
        assert!(!stopped(&no_primary, &server));
        let body = health_json(&no_primary, &server, true);
        assert!(body.starts_with("{\"status\":\"degraded\","), "{body}");
        assert!(
            body.contains("\"without_primary\":[{\"partition\":0,\"without_primary_ms\":1234}],"),
            "{body}"
        );
    }

    #[test]
    fn redacted_health_json_keeps_schema_and_strips_free_form_strings() {
        let mut health = serving();
        health.stopped.push((0, "secret panic detail".to_string()));
        health.followers.push((
            1,
            "secret-follower".to_string(),
            "secret follower error".to_string(),
        ));
        health
            .log_retention_warnings
            .push((2, "secret retention warning".to_string()));
        health.sweep_error = Some("secret sweep error".to_string());
        health.watch_error = Some("secret watch error".to_string());
        health.log_damage.push((
            3,
            zr_core::ScrubDamage {
                unit: "seg-secret".to_string(),
                offset: 42,
                why: "secret why".to_string(),
                expected: "secret expected".to_string(),
                found: "secret found".to_string(),
            },
        ));
        let server = ServerHealth {
            edges: 2,
            udp: vec![(0, 1, "secret udp error".to_string())],
            dead: vec![(1, "secret edge panic".to_string())],
            request_latency: Latency::default(),
        };
        let body = health_json(&health, &server, false);
        assert!(!body.contains("secret"), "{body}");
        assert!(body.contains("\"stopped\":[{\"partition\":0}]"), "{body}");
        assert!(body.contains("\"followers\":[{\"partition\":1}]"), "{body}");
        assert!(
            body.contains("\"log_retention_warnings\":[{\"partition\":2}]"),
            "{body}"
        );
        assert!(body.contains("\"sweep_error\":\"redacted\""), "{body}");
        assert!(body.contains("\"watch_error\":\"redacted\""), "{body}");
        assert!(
            body.contains("\"scrub\":{\"log\":[{\"partition\":3}],\"blobs\":0}"),
            "{body}"
        );
        assert!(
            body.contains("\"udp\":[{\"edge\":0,\"listener\":1}]"),
            "{body}"
        );
        assert!(body.contains("\"dead_edges\":[{\"edge\":1}]"), "{body}");
    }
}
