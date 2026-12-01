//! A server running the sample ledger, to try clients against.
//!
//! ```text
//! zr-ledger [--http 127.0.0.1:8080] [--https 127.0.0.1:8443]
//!           [--h3 127.0.0.1:8443] [--native 127.0.0.1:7070] [--mqtt 127.0.0.1:1883]
//!           [--smtp 127.0.0.1:2525] [--smtps 127.0.0.1:4465] [--metrics 127.0.0.1:9090]
//!           [--partitions 4] [--edges 2] [--dir PATH] [--seconds N]
//! ```
//!
//! Each listener is opened only when its option is given; with none, HTTP
//! and the native protocol are opened on their default addresses. HTTPS,
//! HTTP/3 and SMTPS use a self-signed certificate for `localhost`; HTTP/3
//! listens on UDP, so it can share a port number with HTTPS. `--metrics`
//! opens one more HTTP listener, the only one that also serves the
//! counters, at `/metrics`. Without `--dir` everything is kept in memory.
//! It runs until it is killed, or for `--seconds`.
//!
//! ```text
//! curl -d 5 'http://127.0.0.1:8080/c/deposit?key=alice'
//! curl 'http://127.0.0.1:8080/q/balance?key=alice'
//! curl -N 'http://127.0.0.1:8080/sub?key=alice'
//! curl -k --http3-only 'https://localhost:8443/q/balance?key=alice'
//! zr-ctl --addr 127.0.0.1:9090 stats
//! ```

use std::net::SocketAddr;
use std::time::Duration;

use zero_rs_bench::Args;
use zr_blob::MemBlobStore;
use zr_runtime::Runtime;
use zr_server::{Protocol, Server, TlsSettings};
use zr_testkit::Ledger;

fn addr(text: &str) -> SocketAddr {
    text.parse()
        .unwrap_or_else(|_| panic!("{text}: not an address"))
}

fn main() {
    let args = Args::parse();
    let builder = Runtime::builder(Ledger)
        .partitions(args.num("partitions", 4))
        .blobs(MemBlobStore::new());
    let builder = match args.get("dir") {
        Some(dir) => builder.dir(dir),
        None => builder.memory(),
    };
    let runtime = builder.start().expect("the runtime did not start");

    let mut listeners = Vec::new();
    for (option, protocol) in [
        ("http", Protocol::Http),
        ("https", Protocol::Https),
        ("h3", Protocol::Http3),
        ("native", Protocol::Native),
        ("mqtt", Protocol::Mqtt),
        ("smtp", Protocol::Smtp),
        ("smtps", Protocol::Smtps),
    ] {
        if let Some(text) = args.get(option) {
            listeners.push((protocol, addr(text)));
        }
    }
    if listeners.is_empty() {
        listeners.push((Protocol::Http, addr("127.0.0.1:8080")));
        listeners.push((Protocol::Native, addr("127.0.0.1:7070")));
    }
    let mut builder = Server::builder(&runtime).configure(|c| c.edges = args.num("edges", 2));
    if listeners.iter().any(|(p, _)| p.needs_tls()) {
        builder = builder.tls(TlsSettings::self_signed(&["localhost"]).expect("a certificate"));
    }
    for (protocol, at) in &listeners {
        builder = builder.listen(*protocol, *at);
    }
    if let Some(text) = args.get("metrics") {
        builder = builder.listen_with_metrics(Protocol::Http, addr(text));
    }
    let server = builder.start().expect("the server did not start");
    let counters = &server.config().metrics_listeners;
    for (i, (protocol, at)) in server.addrs().iter().enumerate() {
        if counters.contains(&i) {
            println!("{protocol:?} on {at}, with /metrics");
        } else {
            println!("{protocol:?} on {at}");
        }
    }
    match args.get("seconds") {
        Some(_) => std::thread::sleep(Duration::from_secs_f64(args.num("seconds", 0.0))),
        None => loop {
            std::thread::park();
        },
    }
    server.shutdown();
    runtime.shutdown();
}
