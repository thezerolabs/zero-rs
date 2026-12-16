//! End-to-end TLS 1.3 hybrid post-quantum (`X25519MLKEM768`) initial handshake
//! and stateless 256-bit PSK `fast_resume` (skipping ML-KEM) reconnect test
//! between `zero-rs-client` and `zero-rs-server` (`#201`).

#![forbid(unsafe_code)]

use std::time::Duration;

use rcgen::generate_simple_self_signed;
use zero_rs_server::{Protocol, Server, TlsSettings};
use zr_client::rustls::NamedGroup;
use zr_client::rustls::RootCertStore;
use zr_client::rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use zr_client::{Client, Reply, TlsSessionCache};
use zr_runtime::Runtime;
use zr_testkit::Ledger;

fn localhost_tls_pair() -> (TlsSettings, RootCertStore) {
    let certified =
        generate_simple_self_signed(vec!["localhost".to_string()]).expect("self-signed cert");
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()));
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).expect("add root cert");
    let tls = TlsSettings::new(vec![cert_der], key_der);
    (tls, roots)
}

#[test]
fn client_reconnect_to_server_resumes_stateless_psk_without_mlkem_and_falls_back_on_server_restart()
{
    let (tls, roots) = localhost_tls_pair();
    let rt = Runtime::builder(Ledger)
        .memory()
        .partitions(1)
        .start()
        .expect("start runtime");

    // Disable stateful ServerSessionMemoryCache (`with_session_cache_size(0)`) while
    // keeping stateless 256-bit `Aes256GcmTicketer` tickets enabled (`with_stateless_tickets(true)`)
    // so resumption is proven to go through the server's stateless 256-bit ticketer!
    let tls_stateless_only = tls.with_session_cache_size(0).with_stateless_tickets(true);
    let server = Server::builder(&rt)
        .tls(tls_stateless_only)
        .listen(Protocol::Https, "127.0.0.1:0".parse().unwrap())
        .configure(|c| {
            c.edges = 1;
            c.max_connections = 64;
            // Short idle timeout to also test in-place automatic reconnect on one `Client`.
            c.wire.idle_timeout = 250_000_000;
        })
        .start()
        .expect("start server");
    let addr = server.addr(Protocol::Https).expect("https addr");

    let cache = TlsSessionCache::new();

    // 1. Initial connection performs a full hybrid PQ handshake (`X25519MLKEM768`)
    //    and stores the server's stateless 256-bit PSK tickets in `cache`.
    let mut c1 = Client::connect_tls_with_cache(addr, "localhost", roots.clone(), &cache)
        .expect("initial TLS connect");
    assert_eq!(c1.tls_resumed(), Some(false));
    assert_eq!(
        c1.tls_negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768),
        "initial handshake must negotiate hybrid post-quantum X25519MLKEM768"
    );
    match c1
        .command("deposit", "acct-psk", "10")
        .expect("deposit over c1")
    {
        Reply::Accepted { body, .. } => assert_eq!(body.as_ref(), b"10"),
        other => panic!("unexpected c1 reply: {other:?}"),
    }
    drop(c1);

    // 2. Reconnect sharing `cache`: resumes statelessly via `fast_resume` (256-bit PSK
    //    + classical X25519), negotiating NO `X25519MLKEM768` key exchange!
    let mut c2 = Client::connect_tls_with_cache(addr, "localhost", roots.clone(), &cache)
        .expect("resumed TLS reconnect");
    c2.set_reconnect(Some(Duration::from_secs(5)))
        .expect("enable automatic reconnect on c2");
    assert_eq!(
        c2.tls_resumed(),
        Some(true),
        "second handshake must resume stateless PSK session"
    );
    assert_ne!(
        c2.tls_negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768),
        "resumed handshake must skip ML-KEM (got {:?})",
        c2.tls_negotiated_kx_group()
    );
    match c2
        .query("balance", "acct-psk", "")
        .expect("query over resumed c2")
    {
        Reply::Answer { body, .. } => assert_eq!(body.as_ref(), b"10"),
        other => panic!("unexpected c2 query reply: {other:?}"),
    }

    // 3. Let `c2` sit past the server's 250 ms wire idle timeout so the server closes
    //    the socket, then issue a query on `c2`: `Client`'s built-in automatic reconnect
    //    also resumes statelessly without offering `X25519MLKEM768`!
    std::thread::sleep(Duration::from_millis(450));
    match c2
        .query("balance", "acct-psk", "")
        .expect("auto-reconnecting query on c2")
    {
        Reply::Answer { body, .. } => assert_eq!(body.as_ref(), b"10"),
        other => panic!("unexpected auto-reconnected c2 reply: {other:?}"),
    }
    assert_eq!(c2.tls_resumed(), Some(true));
    assert_ne!(
        c2.tls_negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    drop(c2);
    server.shutdown();

    // 4. Start a fresh `Server` instance (drawing a brand-new `Aes256GcmTicketer` key,
    //    invalidating previously cached tickets). Reconnecting with the same `cache`
    //    must detect the rejected ticket on `fast_resume`, abort before completing any
    //    classical full handshake (D599), and fall back automatically to `initial_pq`
    //    (`X25519MLKEM768`)!
    let (tls2, roots2) = localhost_tls_pair();
    // Test with the same CA/cert so `cache` hits the existing `Settings` and attempts
    // `fast_resume` first against a server with a different ticketer key:
    let _ = (tls2, roots2);
    let (tls_same_ca, _) = {
        // Re-start a new server with a newly generated cert? No — use a shared CA so
        // `roots` stays identical while `Aes256GcmTicketer` draws a new random key!
        localhost_tls_pair()
    };
    let _ = tls_same_ca;

    // Build a 2-server same-CA sub-check so `roots` matches `cache` identically:
    let ca_cert = generate_simple_self_signed(vec!["localhost".to_string()]).expect("shared cert");
    let cert_der = CertificateDer::from(ca_cert.cert.der().to_vec());
    let key_bytes = ca_cert.key_pair.serialize_der();
    let mut shared_roots = RootCertStore::empty();
    shared_roots.add(cert_der.clone()).unwrap();
    let fresh_cache = TlsSessionCache::new();

    let srv_a = Server::builder(&rt)
        .tls(TlsSettings::new(
            vec![cert_der.clone()],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_bytes.clone())),
        ))
        .listen(Protocol::Https, "127.0.0.1:0".parse().unwrap())
        .configure(|c| {
            c.edges = 1;
            c.max_connections = 64;
        })
        .start()
        .expect("start srv_a");
    let addr_a = srv_a.addr(Protocol::Https).unwrap();
    let mut ca1 =
        Client::connect_tls_with_cache(addr_a, "localhost", shared_roots.clone(), &fresh_cache)
            .expect("connect srv_a");
    assert_eq!(ca1.tls_resumed(), Some(false));
    assert_eq!(
        ca1.tls_negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    let _ = ca1.query("balance", "acct-psk", "").unwrap();
    drop(ca1);
    srv_a.shutdown();

    // `srv_b` uses the exact same certificate/key (so `shared_roots` and `fresh_cache`
    // hold a ticket for `"localhost"`), but draws a fresh random `Aes256GcmTicketer` key.
    let srv_b = Server::builder(&rt)
        .tls(TlsSettings::new(
            vec![cert_der],
            PrivateKeyDer::from(PrivatePkcs8KeyDer::from(key_bytes)),
        ))
        .listen(Protocol::Https, "127.0.0.1:0".parse().unwrap())
        .configure(|c| {
            c.edges = 1;
            c.max_connections = 64;
        })
        .start()
        .expect("start srv_b");
    let addr_b = srv_b.addr(Protocol::Https).unwrap();
    let mut cb1 =
        Client::connect_tls_with_cache(addr_b, "localhost", shared_roots.clone(), &fresh_cache)
            .expect("fallback to full hybrid PQ handshake on ticket rejection");
    assert_eq!(cb1.tls_resumed(), Some(false));
    assert_eq!(
        cb1.tls_negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768),
        "ticket miss must fall back to hybrid PQ X25519MLKEM768, never classical X25519"
    );
    match cb1.query("balance", "acct-psk", "").unwrap() {
        Reply::Answer { body, .. } => assert_eq!(body.as_ref(), b"10"),
        other => panic!("unexpected cb1 reply: {other:?}"),
    }
    drop(cb1);

    // Subsequent reconnect to `srv_b` now resumes `srv_b`'s newly issued ticket!
    let cb2 = Client::connect_tls_with_cache(addr_b, "localhost", shared_roots, &fresh_cache)
        .expect("resumed reconnect to srv_b");
    assert_eq!(cb2.tls_resumed(), Some(true));
    assert_ne!(
        cb2.tls_negotiated_kx_group(),
        Some(NamedGroup::X25519MLKEM768)
    );
    drop(cb2);

    srv_b.shutdown();
    rt.shutdown();
}
