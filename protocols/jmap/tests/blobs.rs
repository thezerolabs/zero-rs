//! The URLs the Session object announces besides the API endpoint: upload,
//! download and the event source.

mod support;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use serde_json::{Value, json};
use support::*;
use zero_rs_jmap::{JmapBinding, JmapConfig, SESSION_QUERY};
use zr_core::{BlobRef, IdemDomain, IdemKey, PartitionId, Refusal, RefusalCode};
use zr_gateway::{
    BLOB_LOAD, BLOB_STORE, Backend, Check, CheckCtx, Checks, ConnInfo, ConnState, Gateway, Limits,
    Message, Outbound, Reply, RequestId, Slot, Verdict,
};
use zr_http::{HttpBinding, HttpHandler, HttpOut, HttpRequest, HttpResponse, Step};
use zr_web::{GatewayHandler, Router, WebLimits};

/// What the binding asked for on the way to its response.
#[derive(Debug, Default)]
struct Asked {
    stored: Vec<(Bytes, Bytes)>,
    loaded: Vec<(BlobRef, Bytes)>,
}

/// Runs an exchange in which the binding may store and load blobs.
/// `answer` is shown what was asked and gives the reply.
fn run(
    binding: &JmapBinding,
    request: HttpRequest,
    mut answer: impl FnMut(&Asked) -> Reply,
) -> (HttpResponse, Asked) {
    let mut asked = Asked::default();
    let mut step = binding.start(request, &ConnInfo::memory(1));
    loop {
        step = match step {
            Step::Respond(response) => return (response, asked),
            Step::StoreBlob {
                data,
                credential,
                state,
            } => {
                asked.stored.push((data, credential));
                let reply = answer(&asked);
                binding.resume(state, reply)
            }
            Step::LoadBlob {
                blob,
                credential,
                state,
            } => {
                asked.loaded.push((blob, credential));
                let reply = answer(&asked);
                binding.resume(state, reply)
            }
            _ => panic!("a blob is stored or loaded, and nothing else"),
        };
    }
}

/// A blob of `len` bytes.
fn blob(len: u64) -> BlobRef {
    BlobRef {
        hash: [0xab; 32],
        len,
    }
}

/// How the binding writes the id of `blob`.
fn blob_id(blob: &BlobRef) -> String {
    format!("{}-{}", blob.hex(), blob.len)
}

/// A URL template of the Session object with its variables filled in.
fn expand(template: &str, values: &[(&str, &str)]) -> String {
    let mut url = template.to_string();
    for (name, value) in values {
        url = url.replace(&format!("{{{name}}}"), value);
    }
    url
}

/// The Session object of the server under test.
fn session(binding: &JmapBinding) -> Value {
    json(&shared_session(binding, request("GET", "/jmap/session")))
}

#[test]
fn every_url_of_the_session_is_answered() {
    let binding = binding();
    let session = session(&binding);
    let id = blob_id(&blob(5));
    let download = expand(
        session["downloadUrl"].as_str().unwrap(),
        &[
            ("accountId", "A1"),
            ("blobId", &id),
            ("name", "a.txt"),
            ("type", "text/plain"),
        ],
    );
    let upload = expand(
        session["uploadUrl"].as_str().unwrap(),
        &[("accountId", "A1")],
    );
    let events = expand(
        session["eventSourceUrl"].as_str().unwrap(),
        &[("types", "*"), ("closeafter", "no"), ("ping", "0")],
    );
    for (method, url) in [("GET", &download), ("POST", &upload)] {
        let request = request(method, url);
        assert!(binding.matches(&request), "{method} {url}");
        let (response, _) = run(&binding, request, |_| Reply::Blob {
            blob: blob(5),
            body: Bytes::from_static(b"hello"),
        });
        assert_ne!(response.status, 404, "{method} {url}: {response:?}");
    }
    // The event source is answered with a stream of events, which begins
    // with its caller judged rather than with a response: here, with no
    // account to subscribe to, as the Session query.
    let request = request("GET", &events);
    assert!(binding.matches(&request), "GET {events}");
    match binding.start(request, &ConnInfo::memory(1)) {
        Step::Judge { message, .. } => assert_eq!(message.name_str(), SESSION_QUERY),
        _ => panic!("GET {events} is not judged first"),
    }
}

#[test]
fn an_upload_stores_the_body_as_a_blob_and_says_what_it_stored() {
    let binding = binding();
    let mut request = request("POST", "/jmap/upload/A1/");
    request.headers.push("content-type", "image/png");
    request.headers.push("authorization", "Bearer t0ken");
    request.body = Bytes::from_static(b"\x89PNG and more");
    let stored = blob(13);
    let (response, asked) = run(&binding, request, |_| Reply::BlobStored { blob: stored });
    assert_eq!(asked.stored.len(), 1);
    assert_eq!(&asked.stored[0].0[..], b"\x89PNG and more");
    assert_eq!(&asked.stored[0].1[..], b"t0ken");
    assert_eq!(response.status, 201);
    assert_eq!(
        response.headers.get_str("content-type"),
        Some("application/json")
    );
    assert_eq!(
        json(&response),
        json!({
            "accountId": "A1",
            "blobId": blob_id(&stored),
            "type": "image/png",
            "size": 13,
        })
    );
}

#[test]
fn an_upload_without_a_content_type_is_stored_as_bytes() {
    let (response, _) = run(&binding(), request("POST", "/jmap/upload/A%2F1/"), |_| {
        Reply::BlobStored { blob: blob(0) }
    });
    assert_eq!(response.status, 201);
    let body = json(&response);
    assert_eq!(body["type"], "application/octet-stream");
    assert_eq!(body["accountId"], "A/1");
}

#[test]
fn a_download_loads_the_blob_it_names() {
    let binding = binding();
    let wanted = blob(5);
    let url = format!(
        "/jmap/download/A1/{}/the%20report.pdf?accept=application/pdf",
        blob_id(&wanted)
    );
    let mut request = request("GET", &url);
    request.headers.push("authorization", "Bearer t0ken");
    let (response, asked) = run(&binding, request, |_| Reply::Blob {
        blob: wanted,
        body: Bytes::from_static(b"%PDF-"),
    });
    assert_eq!(asked.loaded, [(wanted, Bytes::from_static(b"t0ken"))]);
    assert_eq!(response.status, 200);
    assert_eq!(&response.body[..], b"%PDF-");
    assert_eq!(
        response.headers.get_str("content-type"),
        Some("application/pdf")
    );
    let disposition = response.headers.get_str("content-disposition").unwrap();
    assert!(disposition.starts_with("attachment"), "{disposition}");
    assert!(disposition.contains("the%20report.pdf"), "{disposition}");
}

#[test]
fn a_download_of_what_is_no_blob_id_is_not_found() {
    let binding = binding();
    for url in [
        "/jmap/download/A1/b1/name",
        "/jmap/download/A1//name",
        "/jmap/download/A1",
        "/jmap/download/",
    ] {
        let (response, asked) = run(&binding, request("GET", url), |_| unreachable!());
        assert_eq!(response.status, 404, "{url}");
        assert!(asked.loaded.is_empty());
        problem(&response);
    }
}

#[test]
fn a_refused_blob_is_an_http_error() {
    let binding = binding();
    let url = format!("/jmap/download/A1/{}/n", blob_id(&blob(5)));
    for (code, status) in [
        (RefusalCode::Unauthorized, 401),
        (RefusalCode::Forbidden, 403),
        (RefusalCode::NotFound, 404),
        (RefusalCode::TooLarge, 413),
        (RefusalCode::TooEarly, 425),
        (RefusalCode::RateLimited, 429),
        (RefusalCode::Overloaded, 503),
        (RefusalCode::Internal, 500),
    ] {
        for request in [request("GET", &url), request("POST", "/jmap/upload/A1/")] {
            let (response, _) = run(&binding, request, |_| refused(code, "no"));
            assert_eq!(response.status, status, "{code:?}");
            assert_eq!(problem(&response)["detail"], "no");
        }
    }
}

#[test]
fn each_route_takes_its_own_methods() {
    let binding = binding();
    let url = format!("/jmap/download/A1/{}/n", blob_id(&blob(5)));
    let (response, _) = run(&binding, request("POST", &url), |_| unreachable!());
    assert_eq!(response.status, 405);
    let (response, _) = run(
        &binding,
        request("GET", "/jmap/upload/A1/"),
        |_| unreachable!(),
    );
    assert_eq!(response.status, 405);
}

#[test]
fn the_event_source_is_answered_as_not_served() {
    // Without a topic to subscribe to, the binding has no event source.
    let binding = JmapBinding::new(JmapConfig {
        state_topic: String::new(),
        ..config()
    });
    let (response, _) = run(
        &binding,
        request("GET", "/jmap/eventsource/"),
        |_| unreachable!(),
    );
    assert_eq!(response.status, 501);
    problem(&response);
}

#[derive(Default)]
struct BlobBackend {
    blobs: BTreeMap<([u8; 32], u64), Bytes>,
    replies: Vec<(RequestId, Reply)>,
}

impl Backend for BlobBackend {
    fn partition_of(&self, _key: &[u8]) -> PartitionId {
        0
    }

    fn derive_idem(&self, _domain: IdemDomain, _input: &[u8]) -> IdemKey {
        IdemKey(0)
    }

    fn route(&mut self, _conn: u64, _message: Message) -> Result<(), Refusal> {
        unreachable!("no non-blob messages are routed in this test")
    }

    fn drop_subscription(&mut self, _conn: u64, _request: RequestId, _key: Bytes) {}

    fn store_blob(
        &mut self,
        _conn: u64,
        request: RequestId,
        _tenant: Bytes,
        data: Bytes,
    ) -> Result<(), Refusal> {
        let stored = blob(data.len() as u64);
        self.blobs.insert((stored.hash, stored.len), data);
        self.replies
            .push((request, Reply::BlobStored { blob: stored }));
        Ok(())
    }

    fn load_blob(
        &mut self,
        _conn: u64,
        request: RequestId,
        _tenant: Bytes,
        blob: BlobRef,
    ) -> Result<(), Refusal> {
        let reply = match self.blobs.get(&(blob.hash, blob.len)) {
            Some(body) => Reply::Blob {
                blob,
                body: body.clone(),
            },
            None => Reply::Refused(Refusal::new(RefusalCode::NotFound, "missing")),
        };
        self.replies.push((request, reply));
        Ok(())
    }
}

struct AccountBlobCheck {
    seen: Arc<Mutex<Vec<(String, Bytes, Bytes)>>>,
    refs: Arc<Mutex<BTreeMap<String, BTreeSet<String>>>>,
}

impl Check for AccountBlobCheck {
    fn name(&self) -> &'static str {
        "account-blob"
    }

    fn check(&mut self, message: &mut Message, _ctx: &CheckCtx<'_>) -> Verdict {
        let name = message.name_str().to_string();
        self.seen.lock().unwrap().push((
            name.clone(),
            message.key.clone(),
            message.payload.clone(),
        ));
        if message.credential.as_ref() != b"tok-U" {
            return Verdict::Refuse(Refusal::new(RefusalCode::Unauthorized, "unknown caller"));
        }
        message.principal = Bytes::from_static(b"U");
        let allowed_account = message.key.as_ref() == b"A";
        match name.as_str() {
            BLOB_STORE if !allowed_account => {
                Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "wrong account"))
            }
            BLOB_LOAD => {
                let id = std::str::from_utf8(&message.payload).unwrap_or("");
                let referenced = allowed_account
                    && self
                        .refs
                        .lock()
                        .unwrap()
                        .get("A")
                        .is_some_and(|set| set.contains(id));
                if referenced {
                    Verdict::Pass
                } else {
                    Verdict::Refuse(Refusal::new(RefusalCode::Forbidden, "blob not in account"))
                }
            }
            _ => Verdict::Pass,
        }
    }
}

fn serve_once(
    handler: &mut GatewayHandler,
    gateway: &mut Gateway<BlobBackend>,
    conn: &mut ConnState,
    stream: u64,
    req: HttpRequest,
) -> HttpResponse {
    let head = HttpRequest {
        body: Bytes::new(),
        ..req.clone()
    };
    let mut out = Vec::new();
    {
        let mut dispatch = gateway.conn(conn);
        if let Some(response) = handler.head(stream, &head, &mut dispatch) {
            return response;
        }
        handler.request(stream, req, &mut dispatch, &mut out);
    }
    let pending = std::mem::take(&mut gateway.backend_mut().replies);
    for (req_id, reply) in pending {
        let mut outbound = Outbound::new(req_id, reply);
        if gateway.outgoing(conn, &mut outbound) {
            let mut dispatch = gateway.conn(conn);
            handler.outbound(outbound, &mut dispatch, &mut out);
        }
    }
    match out.into_iter().next().expect("a single response") {
        HttpOut::Response { response, .. } => response,
        other => panic!("expected HttpOut::Response, got {other:?}"),
    }
}

#[test]
fn gateway_blob_checks_see_account_key_and_canonical_blob_id() {
    let blob_a = BlobRef {
        hash: [0x11; 32],
        len: 5,
    };
    let blob_b = BlobRef {
        hash: [0x22; 32],
        len: 4,
    };
    let id_a = blob_id(&blob_a);
    let id_b = blob_id(&blob_b);

    let mut backend = BlobBackend::default();
    backend
        .blobs
        .insert((blob_a.hash, blob_a.len), Bytes::from_static(b"alpha"));
    backend
        .blobs
        .insert((blob_b.hash, blob_b.len), Bytes::from_static(b"beta"));

    let seen = Arc::new(Mutex::new(Vec::new()));
    let refs = Arc::new(Mutex::new(BTreeMap::from([
        ("A".to_string(), BTreeSet::from([id_a.clone()])),
        ("B".to_string(), BTreeSet::from([id_b.clone()])),
    ])));

    let mut gateway = Gateway::new(
        backend,
        Checks::new().with(
            Slot::Authenticate,
            Box::new(AccountBlobCheck {
                seen: seen.clone(),
                refs,
            }),
        ),
        Limits::default(),
    );
    let mut conn = ConnState::new(ConnInfo::memory(1));
    let router = Router::new().mount(Arc::new(binding()));
    let mut handler =
        GatewayHandler::new(Arc::new(router), WebLimits::default(), ConnInfo::memory(1));

    let authed = |method: &str, url: &str, body: &'static [u8]| {
        let mut req = request(method, url);
        req.headers.push("authorization", "Bearer tok-U");
        req.body = Bytes::from_static(body);
        req
    };

    // Upload to account A passes with key == "A"; upload to B is refused with key == "B".
    let res = serve_once(
        &mut handler,
        &mut gateway,
        &mut conn,
        1,
        authed("POST", "/jmap/upload/A/", b"new"),
    );
    assert_eq!(res.status, 201, "{res:?}");
    let res = serve_once(
        &mut handler,
        &mut gateway,
        &mut conn,
        2,
        authed("POST", "/jmap/upload/B/", b"nope"),
    );
    assert_eq!(res.status, 403, "{res:?}");

    // Download blob A from account A passes with key == "A" and payload == id_a.
    let res = serve_once(
        &mut handler,
        &mut gateway,
        &mut conn,
        3,
        authed("GET", &format!("/jmap/download/A/{id_a}/x"), b""),
    );
    assert_eq!(res.status, 200, "{res:?}");
    assert_eq!(&res.body[..], b"alpha");

    // Download blob B from account A is refused even though U may access account A.
    let res = serve_once(
        &mut handler,
        &mut gateway,
        &mut conn,
        4,
        authed("GET", &format!("/jmap/download/A/{id_b}/x"), b""),
    );
    assert_eq!(res.status, 403, "{res:?}");

    // Download blob B from account B is refused with key == "B" and payload == id_b.
    let res = serve_once(
        &mut handler,
        &mut gateway,
        &mut conn,
        5,
        authed("GET", &format!("/jmap/download/B/{id_b}/x"), b""),
    );
    assert_eq!(res.status, 403, "{res:?}");

    // Percent-encoded account id is decoded before reaching the check.
    let res = serve_once(
        &mut handler,
        &mut gateway,
        &mut conn,
        6,
        authed("GET", &format!("/jmap/download/A%2F1/{id_a}/x"), b""),
    );
    assert_eq!(res.status, 403, "{res:?}");

    let blob_checks: Vec<_> = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|(name, _, _)| name == BLOB_STORE || name == BLOB_LOAD)
        .cloned()
        .collect();
    assert_eq!(
        blob_checks,
        vec![
            (
                BLOB_STORE.to_string(),
                Bytes::from_static(b"A"),
                Bytes::new()
            ),
            (
                BLOB_STORE.to_string(),
                Bytes::from_static(b"B"),
                Bytes::new()
            ),
            (
                BLOB_LOAD.to_string(),
                Bytes::from_static(b"A"),
                Bytes::from(id_a.clone()),
            ),
            (
                BLOB_LOAD.to_string(),
                Bytes::from_static(b"A"),
                Bytes::from(id_b.clone()),
            ),
            (
                BLOB_LOAD.to_string(),
                Bytes::from_static(b"B"),
                Bytes::from(id_b),
            ),
            (
                BLOB_LOAD.to_string(),
                Bytes::from_static(b"A/1"),
                Bytes::from(id_a),
            ),
        ]
    );
}
