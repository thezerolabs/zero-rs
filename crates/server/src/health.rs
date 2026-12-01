//! `GET /healthz`: whether every partition is serving.

use zr_gateway::{ConnInfo, Reply};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, State, Step};
use zr_runtime::Health;
use zr_web::error::json_string;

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
