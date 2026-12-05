//! The URLs the Session object announces besides the API endpoint: upload,
//! download and the event source.

mod support;

use bytes::Bytes;
use serde_json::{Value, json};
use support::*;
use zero_rs_jmap::{JmapBinding, JmapConfig, SESSION_QUERY};
use zr_core::{BlobRef, RefusalCode};
use zr_gateway::{ConnInfo, Reply};
use zr_http::{HttpBinding, HttpRequest, HttpResponse, Step};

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
