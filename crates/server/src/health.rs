//! `GET /healthz`: whether every partition is serving, and what the server's
//! own threads say of themselves.

use std::sync::{Mutex, PoisonError};

use zr_gateway::{ConnInfo, Reply};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step};
use zr_runtime::Health;
use zr_web::error::json_string;

/// What one edge thread says of itself. The edge writes it when it changes,
/// and whoever asks for the server's health reads it.
#[derive(Debug, Default)]
pub(crate) struct EdgeHealth {
    /// The UDP sockets whose reads keep failing: the place of each one's
    /// listener in the configuration, and the last error.
    pub(crate) udp: Vec<(usize, String)>,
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
}

impl ServerHealth {
    /// Whether no UDP socket's reads keep failing.
    pub fn is_ok(&self) -> bool {
        self.udp.is_empty()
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
        }
        health
    }
}

/// Answers `GET /healthz` from the runtime's health: 200 while every
/// partition is serving, 503 once one has stopped. The body lists what has
/// stopped and which followers are failing.
pub(crate) struct HealthBinding {
    health: Box<dyn Fn() -> Health + Send + Sync>,
}

impl HealthBinding {
    pub(crate) fn new(health: impl Fn() -> Health + Send + Sync + 'static) -> HealthBinding {
        HealthBinding {
            health: Box::new(health),
        }
    }
}

/// The body for a health report.
pub(crate) fn health_json(health: &Health) -> String {
    let status = if !health.stopped.is_empty() {
        "stopped"
    } else if health.is_ok() {
        "ok"
    } else {
        "degraded"
    };
    let mut out = String::with_capacity(96);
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
        out.push_str(",\"reason\":");
        json_string(&mut out, reason);
        out.push('}');
    }
    out.push_str("],\"followers\":[");
    for (i, (partition, follower, error)) in health.followers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"partition\":");
        out.push_str(&partition.to_string());
        out.push_str(",\"follower\":");
        json_string(&mut out, follower);
        out.push_str(",\"error\":");
        json_string(&mut out, error);
        out.push('}');
    }
    // Only the count of missing blobs: under shared naming a blob's name is
    // all it takes to read it, so the names are not shown.
    out.push_str("],\"missing_blobs\":");
    out.push_str(&health.missing_blobs.to_string());
    out.push_str(",\"sweep_error\":");
    match &health.sweep_error {
        Some(error) => json_string(&mut out, error),
        None => out.push_str("null"),
    }
    out.push('}');
    out
}

impl HttpBinding for HealthBinding {
    fn matches(&self, head: &HttpRequest) -> bool {
        head.path_str() == "/healthz"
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
        let status = if health.stopped.is_empty() { 200 } else { 503 };
        Step::Respond(
            HttpResponse::json(status, health_json(&health)).header("cache-control", "no-store"),
        )
    }

    fn resume(&self, _state: State, _reply: Reply) -> Step {
        Step::Respond(HttpResponse::json(
            500,
            "{\"error\":\"internal\",\"detail\":\"\"}",
        ))
    }
}
