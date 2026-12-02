//! What a JMAP request holds while its calls wait on the engine, and what
//! of it the memory budget sees.

use std::sync::Arc;

use bytes::Bytes;
use zero_rs_jmap::{JmapBinding, JmapConfig};
use zr_core::{Lsn, Position};
use zr_gateway::testing::Recorder;
use zr_gateway::{Budget, ConnInfo, Outbound, Reply};
use zr_http::{HttpHandler, HttpRequest, Version};
use zr_web::{GatewayHandler, Router, WebLimits};

#[test]
fn a_request_of_sixteen_calls_that_waits_on_the_engine_is_counted_by_the_budget() {
    let binding = Arc::new(JmapBinding::new(JmapConfig::default()));
    let router = Arc::new(Router::new().mount(binding));
    let mut handler = GatewayHandler::new(router, WebLimits::default(), ConnInfo::memory(1));
    let mut gateway = Recorder::new();
    gateway.budget = Budget::new(1 << 30);
    // Sixteen calls, each with arguments of 64 KiB.
    let padding = "x".repeat(64 * 1024);
    let calls: Vec<String> = (0..16)
        .map(|i| format!(r#"["Foo/set",{{"accountId":"A1","pad":"{padding}"}},"c{i}"]"#))
        .collect();
    let body = format!(
        r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[{}]}}"#,
        calls.join(",")
    );
    let mut request = HttpRequest::new(Version::H2, "POST", "/jmap/api");
    request.headers.push("content-type", "application/json");
    request.body = Bytes::from(body);
    let body_len = request.body.len();
    let mut out = Vec::new();
    handler.request(1, request, &mut gateway, &mut out);
    // The engine answers fifteen calls, each with 64 KiB, and not the last.
    let answer = Bytes::from(format!(r#"{{"pad":"{padding}"}}"#));
    let at = Position {
        partition: 0,
        lsn: Lsn(1),
    };
    let mut replies = 0;
    for _ in 0..15 {
        let message = gateway.messages.pop().expect("a call waits on the engine");
        let reply = Reply::Accepted {
            position: at,
            body: answer.clone(),
        };
        replies += answer.len();
        let outbound = Outbound {
            request: message.request,
            reply,
        };
        handler.outbound(outbound, &mut gateway, &mut out);
    }
    assert_eq!(gateway.messages.len(), 1, "the last call waits");
    assert!(out.is_empty(), "nothing is answered yet");
    let used = gateway.budget.used();
    assert!(
        used >= body_len + replies,
        "the budget counts {used} bytes while the request holds {body_len} of body and \
         {replies} of replies"
    );
}
