//! Verifies that `TlsLink::reclaim_idle` and `TlsClientLink::reclaim_idle`
//! release `rustls`'s grown deframer buffer and any empty wrapper capacity
//! after 60,000-byte and 65,536-byte exchanges each way, returning idle heap
//! usage to within 4 KiB per link of a fresh post-handshake connection while
//! making zero allocations when called after small messages.
//!
//! Single-test binary because `#[global_allocator]` counts live heap bytes
//! process-wide.

#![forbid(unsafe_code)]

use zero_rs_transport::pki_types::PrivateKeyDer;
use zero_rs_transport::{ByteLink, TlsClientLink, TlsLink, insecure_client_config, server_config};
use zr_base::alloc::Counting;
use zr_gateway::{ConnInfo, Connection, Read, StreamId};

#[global_allocator]
static ALLOCATOR: Counting = Counting::keeping_bytes();

fn carry(a: &mut dyn ByteLink, b: &mut dyn ByteLink, wire: &mut Vec<u8>) {
    loop {
        wire.clear();
        let from_a = a.take_output(wire, usize::MAX);
        if from_a > 0 {
            b.feed(wire, 0);
        }
        wire.clear();
        let from_b = b.take_output(wire, usize::MAX);
        if from_b > 0 {
            a.feed(wire, 0);
        }
        if from_a + from_b == 0 {
            break;
        }
    }
}

fn send_all(
    from: &mut dyn ByteLink,
    to: &mut dyn ByteLink,
    payload: &[u8],
    wire: &mut Vec<u8>,
    sink: &mut [u8],
) {
    let mut sent = 0;
    let mut got = 0;
    while got < payload.len() {
        if sent < payload.len() {
            sent += from
                .write(StreamId::SINGLE, &payload[sent..])
                .expect("write succeeds");
        }
        wire.clear();
        let moved = from.take_output(wire, usize::MAX);
        if moved > 0 {
            to.feed(wire, 0);
        }
        loop {
            match to.read(StreamId::SINGLE, sink) {
                Ok(Read::Data(n)) => {
                    assert_eq!(&sink[..n], &payload[got..got + n]);
                    got += n;
                }
                Ok(Read::Blocked) => break,
                other => panic!("unexpected read result: {other:?}"),
            }
        }
        while from.poll_event().is_some() {}
        while to.poll_event().is_some() {}
    }
    assert_eq!(sent, payload.len());
    assert_eq!(from.buffered(), 0);
    assert_eq!(to.buffered(), 0);
}

#[test]
fn idle_tls_links_reclaim_buffer_memory_after_large_exchanges() {
    const PAIRS: usize = 16;
    const LINKS: usize = PAIRS * 2;

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let srv_cfg = server_config(
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        &[],
        false,
    )
    .unwrap();
    let cli_cfg = insecure_client_config(&[]);

    let payload_65k: Vec<u8> = (0..65_536).map(|i| (i * 29 + 3) as u8).collect();
    let mut wire = Vec::with_capacity(128 * 1024);
    let mut sink = vec![0u8; 16 * 1024];

    let mut pairs = Vec::with_capacity(PAIRS);
    for i in 0..PAIRS {
        let mut s = TlsLink::new(srv_cfg.clone(), ConnInfo::memory(i as u64 * 2 + 1)).unwrap();
        let mut c = TlsClientLink::new(
            cli_cfg.clone(),
            "localhost",
            ConnInfo::memory(i as u64 * 2 + 2),
        )
        .unwrap();
        carry(&mut c, &mut s, &mut wire);
        // Exchange one tiny 4-byte ping so post-handshake TLS 1.3 tickets and
        // steady-state tables are already settled before sampling the baseline.
        send_all(&mut c, &mut s, b"ping", &mut wire, &mut sink);
        send_all(&mut s, &mut c, b"pong", &mut wire, &mut sink);
        c.reclaim_idle();
        s.reclaim_idle();
        pairs.push((c, s));
    }

    let fresh_bytes = ALLOCATOR.bytes();

    for (size, min_drop_per_link) in [(60_000usize, 12 * 1024), (65_536usize, 24 * 1024)] {
        let slice = &payload_65k[..size];
        for (c, s) in &mut pairs {
            send_all(c, s, slice, &mut wire, &mut sink);
            send_all(s, c, slice, &mut wire, &mut sink);
        }
        let before_reclaim = ALLOCATOR.bytes();
        for (c, s) in &mut pairs {
            c.reclaim_idle();
            s.reclaim_idle();
        }
        let after_reclaim = ALLOCATOR.bytes();
        let dropped = before_reclaim.saturating_sub(after_reclaim);
        let retained_over_fresh = after_reclaim.saturating_sub(fresh_bytes);
        println!(
            "size={size}: fresh={fresh_bytes} before={before_reclaim} after={after_reclaim} \
             dropped/link={} over_fresh/link={}",
            dropped / LINKS,
            retained_over_fresh / LINKS,
        );
        assert!(
            dropped >= LINKS * min_drop_per_link,
            "size={size}: expected reclaim of at least {min_drop_per_link} B/link, got {} B/link",
            dropped / LINKS
        );
        assert!(
            retained_over_fresh <= LINKS * 4096,
            "size={size}: expected idle retention <= 4096 B/link over fresh, got {} B/link",
            retained_over_fresh / LINKS
        );
    }

    // Small steady-state messages must not trigger deframer growth or any
    // allocation inside reclaim_idle().
    let small = [0x55u8; 64];
    for (c, s) in &mut pairs {
        send_all(c, s, &small, &mut wire, &mut sink);
        send_all(s, c, &small, &mut wire, &mut sink);
    }
    ALLOCATOR.start_here();
    for (c, s) in &mut pairs {
        c.reclaim_idle();
        s.reclaim_idle();
    }
    let reclaim_allocs = ALLOCATOR.stop();
    assert_eq!(
        reclaim_allocs, 0,
        "reclaim_idle must not allocate on steady-state small messages"
    );
}
