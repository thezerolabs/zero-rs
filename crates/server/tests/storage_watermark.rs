//! End-to-end `Server` storage watermark test (`#174` / `D-041-8`):
//! - builds `Runtime` + `Server` (`listen_with_metrics`) with `ManualDiskUsage`
//!   and `EvictableBlobCache`;
//! - crosses `80%` -> evicts cached blobs and reports `"level":"warn"` on
//!   `GET /healthz` (HTTP `200`, `"status":"ok"`);
//! - crosses `90%` -> external client commands and blob uploads over `Server`
//!   receive `Overloaded` (`503` / `RefusalCode::Overloaded`) naming the
//!   shedding watermark, `GET /healthz` returns HTTP `200` `"status":"degraded"`
//!   with `"storage_watermark":{"level":"shed",...}`, and `GET /metrics`
//!   reports `zr_storage_watermark_*` gauges and counters;
//! - drops below `88%` -> `/healthz` recovers, `/metrics` increments
//!   `zr_storage_watermark_recovery_transitions_total`, and client writes over
//!   the server succeed again.

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use zero_rs_server::{Protocol, Server};
use zr_base::{KeyScopeId, NamespaceId};
use zr_blob::{BlobCacheEvictor, EvictableBlobCache, FileBlobStore};
use zr_client::{Client, Reply};
use zr_core::RefusalCode;
use zr_io::{Faults, SimClock, SimDisk};
use zr_runtime::{
    DirStorage, ManualDiskUsage, Runtime, RuntimeWatermarkConfig, StorageWatermarkLevel,
};
use zr_testkit::Ledger;

const PATIENCE: Duration = Duration::from_secs(15);

fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !cond() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn http_get(addr: SocketAddr, target: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "GET {target} HTTP/1.1\r\nhost: localhost\r\nconnection: close\r\n\r\n"
    )
    .unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .unwrap();

    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let trimmed = line.trim_end();
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = Some(v.trim().parse().unwrap());
        }
    }
    let mut body = Vec::new();
    if let Some(n) = content_len {
        body.resize(n, 0);
        reader.read_exact(&mut body).unwrap();
    } else {
        reader.read_to_end(&mut body).unwrap();
    }
    (status, String::from_utf8(body).unwrap())
}

fn http_post(addr: SocketAddr, target: &str, body: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    write!(
        stream,
        "POST {target} HTTP/1.1\r\nhost: localhost\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .unwrap();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line.trim_end().is_empty() {
            break;
        }
    }
    let mut resp = String::new();
    reader.read_to_string(&mut resp).unwrap();
    (status, resp)
}

fn metric_value(metrics: &str, name: &str) -> u64 {
    let vals: Vec<&str> = metrics
        .lines()
        .filter_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .collect();
    assert_eq!(vals.len(), 1, "expected 1 sample for {name} in:\n{metrics}");
    vals[0].parse().expect("u64 metric sample")
}

#[test]
fn server_watermark_refuses_writes_at_90_pct_reports_healthz_and_metrics_and_recovers_below_88_pct()
{
    const TOTAL_BYTES: u64 = 10_000_000;
    let disk = SimDisk::new(0x0174_0200, SimClock::new(1_700_000_000_000_000_000));
    disk.set_faults(Faults {
        latency: (0, 0),
        ..Faults::default()
    });
    let cache = Arc::new(EvictableBlobCache::open(disk.dir("blob_cache")));
    cache
        .put_cached(
            NamespaceId::new(1),
            KeyScopeId::new(1),
            1,
            &vec![0xaa; 65_536],
        )
        .expect("seed cached blob");

    let usage = Arc::new(ManualDiskUsage::new(TOTAL_BYTES, 5_000_000)); // 50% Normal
    let blob_store = FileBlobStore::new(disk.dir("blobs")).unwrap();

    let runtime = Runtime::builder(Ledger)
        .partitions(1)
        .storage(DirStorage::new(disk.dir("data")))
        .blobs(blob_store)
        .configure(|c| {
            c.scrub_rate = 0;
        })
        .storage_watermark(
            RuntimeWatermarkConfig::new()
                .with_total_bytes(TOTAL_BYTES)
                .with_poll_interval(Duration::from_millis(15)),
        )
        .disk_usage_source(Arc::clone(&usage) as Arc<dyn zr_runtime::DiskUsageSource>)
        .blob_cache_evictor(Arc::clone(&cache) as Arc<dyn BlobCacheEvictor>)
        .start()
        .expect("start runtime");

    let local = || "127.0.0.1:0".parse().unwrap();
    let server = Server::builder(&runtime)
        .listen_with_metrics(Protocol::Http, local())
        .listen(Protocol::Native, local())
        .start()
        .expect("start server");
    let addrs = server.addrs();
    let http_addr = addrs[0].1;
    let native_addr = addrs[1].1;

    let mut client = Client::connect(native_addr).expect("connect native client");
    match client
        .command("deposit", "acct-srv", "10")
        .expect("baseline cmd")
    {
        Reply::Accepted { .. } => {}
        other => panic!("expected baseline command accepted, got {other:?}"),
    }

    // 1. Cross 80% -> evict cached blob & report `"level":"warn"` with HTTP 200 `"ok"`.
    usage.set_used(8_200_000); // 82%
    wait_for("runtime enters Warn and evicts cached blob", || {
        runtime
            .health()
            .storage_watermark
            .is_some_and(|wm| wm.level == StorageWatermarkLevel::Warn)
            && runtime.health().storage_watermark_evictions >= 1
    });
    let (st_warn, body_warn) = http_get(http_addr, "/healthz");
    assert_eq!(st_warn, 200);
    assert!(body_warn.contains("\"status\":\"ok\""), "{body_warn}");
    assert!(
        body_warn.contains("\"storage_watermark\":{\"level\":\"warn\""),
        "{body_warn}"
    );

    // 2. Cross 90% -> commands and blob uploads over Server get Overloaded
    //    watermark refusal; `/healthz` returns HTTP 200 `"degraded"` with
    //    `"level":"shed"`; `/metrics` reports `zr_storage_watermark_*`.
    usage.set_used(9_300_000); // 93%
    wait_for("runtime enters Shed", || {
        runtime
            .health()
            .storage_watermark
            .is_some_and(|wm| wm.level == StorageWatermarkLevel::Shed)
    });

    match client
        .command("deposit", "acct-srv", "10")
        .expect("native cmd under Shed")
    {
        Reply::Refused(refusal) => {
            assert_eq!(refusal.code, RefusalCode::Overloaded);
            assert!(
                refusal.detail.contains("shedding watermark"),
                "expected watermark detail, got {:?}",
                refusal.detail
            );
        }
        other => panic!("expected Overloaded refusal over native protocol, got {other:?}"),
    }

    let (cmd_http_status, cmd_http_body) = http_post(http_addr, "/c/deposit?key=acct-srv", b"10");
    assert_eq!(cmd_http_status, 503, "{cmd_http_body}");
    assert!(
        cmd_http_body.contains("shedding watermark"),
        "expected watermark refusal over HTTP, got {cmd_http_body}"
    );

    let (blob_http_status, blob_http_body) = http_post(http_addr, "/blobs", &[0xbb; 1024]);
    assert_eq!(blob_http_status, 503, "{blob_http_body}");
    assert!(
        blob_http_body.contains("shedding watermark"),
        "expected blob watermark refusal over HTTP, got {blob_http_body}"
    );

    // Reads over Server continue succeeding under Shed!
    match client
        .query("balance", "acct-srv", "")
        .expect("native query under Shed")
    {
        Reply::Answer { body, .. } => assert_eq!(body.as_ref(), b"10"),
        other => panic!("expected query answer under Shed, got {other:?}"),
    }

    let (st_shed, body_shed) = http_get(http_addr, "/healthz");
    assert_eq!(
        st_shed, 200,
        "Shed must report HTTP 200 degraded (not 503 stopped): {body_shed}"
    );
    assert!(body_shed.contains("\"status\":\"degraded\""), "{body_shed}");
    assert!(
        body_shed.contains("\"storage_watermark\":{\"level\":\"shed\""),
        "{body_shed}"
    );

    let (m_status, metrics_text) = http_get(http_addr, "/metrics");
    assert_eq!(m_status, 200);
    assert_eq!(metric_value(&metrics_text, "zr_storage_watermark_level"), 2);
    assert_eq!(
        metric_value(&metrics_text, "zr_storage_watermark_used_bytes"),
        9_300_000
    );
    assert_eq!(
        metric_value(&metrics_text, "zr_storage_watermark_total_bytes"),
        TOTAL_BYTES
    );
    assert_eq!(
        metric_value(&metrics_text, "zr_storage_watermark_usage_percent"),
        93
    );
    assert!(metric_value(&metrics_text, "zr_storage_watermark_warn_transitions_total") >= 1);
    assert!(metric_value(&metrics_text, "zr_storage_watermark_shed_transitions_total") >= 1);
    assert!(metric_value(&metrics_text, "zr_storage_watermark_shed_total") >= 3);
    assert!(metric_value(&metrics_text, "zr_storage_watermark_evictions_total") >= 1);
    assert!(metric_value(&metrics_text, "zr_storage_watermark_reclaimed_bytes_total") > 0);

    // 3. Drop below 88% (to 70% < 78%) -> `/healthz` recovers to `"ok"` and writes resume!
    usage.set_used(7_000_000);
    wait_for("runtime recovers to Normal below 78%", || {
        runtime
            .health()
            .storage_watermark
            .is_some_and(|wm| wm.level == StorageWatermarkLevel::Normal)
    });

    let (st_ok, body_ok) = http_get(http_addr, "/healthz");
    assert_eq!(st_ok, 200);
    assert!(body_ok.contains("\"status\":\"ok\""), "{body_ok}");
    assert!(
        body_ok.contains("\"storage_watermark\":{\"level\":\"normal\""),
        "{body_ok}"
    );

    let (_, metrics_after) = http_get(http_addr, "/metrics");
    assert_eq!(
        metric_value(&metrics_after, "zr_storage_watermark_level"),
        0
    );
    assert!(
        metric_value(
            &metrics_after,
            "zr_storage_watermark_recovery_transitions_total"
        ) >= 1
    );

    match client
        .command("deposit", "acct-srv", "15")
        .expect("native cmd after recovery")
    {
        Reply::Accepted { .. } => {}
        other => panic!("expected command accepted after recovery, got {other:?}"),
    }
    match client
        .query("balance", "acct-srv", "")
        .expect("native query after recovery")
    {
        Reply::Answer { body, .. } => assert_eq!(body.as_ref(), b"25"),
        other => panic!("expected balance 25, got {other:?}"),
    }

    server.shutdown();
    runtime.shutdown();
}
