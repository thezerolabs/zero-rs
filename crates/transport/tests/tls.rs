//! TLS links joined in memory: a client link and a server link with a wire
//! between them that moves bytes the way an event loop would.

mod common;

use std::sync::Arc;

use bytes::Bytes;
use common::{
    READABLE, Receiver, Sender, WRITABLE, Wire, events, identity, pattern, read_available,
};
use zero_rs_transport::rustls;
use zero_rs_transport::{
    ByteLink, CertTable, Crls, LinkLimits, ServerCerts, TlsClientLink, TlsLink, TlsProfile,
    TlsSessionResumptionConfig, client_config, insecure_client_config, mutual_server_config,
    server_config, server_config_from, server_config_from_with_resumption,
    server_config_with_resumption,
};
use zr_base::Rng;
use zr_gateway::{
    CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId, StreamKind,
    Transport,
};

const S: StreamId = StreamId::SINGLE;
const H2: &[u8] = b"h2";
const HTTP1: &[u8] = b"http/1.1";

/// The most early data the client link sends on a server allowance of
/// 16 KiB: one record whose encrypted form fits the allowance twice.
const EARLY_ROOM: usize = 8 * 1024 - 17;

/// A server configuration and a client configuration that trusts it.
struct Setup {
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
}

/// The server prefers h2; the client lists http/1.1 first.
fn setup(early_data: bool) -> Setup {
    let (chain, key) = identity();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();
    Setup {
        server: server_config(chain, key, &[H2, HTTP1], early_data).unwrap(),
        client: client_config(roots, &[HTTP1, H2]),
    }
}

fn links(setup: &Setup, limits: LinkLimits) -> (TlsClientLink, TlsLink) {
    let client = TlsClientLink::with_limits(
        setup.client.clone(),
        "localhost",
        ConnInfo::memory(1),
        limits,
    )
    .unwrap();
    let server = TlsLink::with_limits(setup.server.clone(), ConnInfo::memory(2), limits).unwrap();
    (client, server)
}

/// A client and a server that have finished their handshake.
fn connected(setup: &Setup, limits: LinkLimits) -> (TlsClientLink, TlsLink, Wire) {
    let (mut client, mut server) = links(setup, limits);
    let mut wire = Wire::new();
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut client), vec![ConnEvent::Connected]);
    assert_eq!(events(&mut server), vec![ConnEvent::Connected]);
    (client, server, wire)
}

fn closed_by_peer() -> ConnEvent {
    ConnEvent::Closed {
        reason: CloseReason::Peer {
            code: 0,
            reason: Bytes::new(),
        },
    }
}

fn failed(reason: &str) -> ConnEvent {
    ConnEvent::Closed {
        reason: CloseReason::Failed(reason.to_string()),
    }
}

/// The reason of a failed close, if the events hold one.
fn failure(events: &[ConnEvent]) -> Option<&str> {
    events.iter().find_map(|event| match event {
        ConnEvent::Closed {
            reason: CloseReason::Failed(why),
        } => Some(why.as_str()),
        _ => None,
    })
}

/// Takes everything a link wants to send.
fn drain(link: &mut dyn ByteLink) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rounds = 0;
    while link.has_output() {
        rounds += 1;
        assert!(rounds < 10_000, "a link that never runs out of output");
        link.take_output(&mut out, 4096);
    }
    out
}

#[test]
fn the_handshake_picks_the_servers_first_choice_among_the_clients_offers() {
    let setup = setup(false);
    let (mut client, mut server) = links(&setup, LinkLimits::default());
    // The client speaks first.
    assert!(client.has_output());
    assert!(!server.has_output());
    assert!(client.info().alpn.is_empty());
    assert!(server.info().server_name.is_empty());

    let mut wire = Wire::new();
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut client), vec![ConnEvent::Connected]);
    assert_eq!(events(&mut server), vec![ConnEvent::Connected]);
    for info in [client.info(), server.info()] {
        assert_eq!(info.alpn.as_ref(), H2);
        assert_eq!(info.server_name, "localhost");
        assert_eq!(info.transport, Transport::Tls);
        assert!(info.is_secure());
    }
    assert_eq!(client.info().id, 1);
    assert_eq!(server.info().id, 2);
    assert!(!client.is_multi_stream() && !server.is_multi_stream());
    assert!(!client.in_early_data() && !server.in_early_data());
    assert!(!client.is_resumed() && !server.is_resumed());
    assert!(!client.early_data_accepted());
    assert!(!client.has_output() && !server.has_output());
    assert!(!client.wants_shutdown() && !server.wants_shutdown());
    assert!(!client.read_paused() && !server.read_paused());
}

#[test]
fn bytes_cross_in_both_directions() {
    let setup = setup(false);
    let (mut client, mut server, mut wire) = connected(&setup, LinkLimits::default());
    assert_eq!(client.write(S, b"ping"), Ok(4));
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut server), vec![READABLE]);
    assert_eq!(
        read_available(&mut server, S),
        (b"ping".to_vec(), Ok(Read::Blocked))
    );
    assert_eq!(server.write(S, b"pong"), Ok(4));
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut client), vec![READABLE]);
    assert_eq!(
        read_available(&mut client, S),
        (b"pong".to_vec(), Ok(Read::Blocked))
    );
    assert!(events(&mut client).is_empty());
    assert!(events(&mut server).is_empty());
    // What crossed the wire was not the plaintext.
    assert!(wire.moved[0] > 4 && wire.moved[1] > 4);
}

#[test]
fn a_write_larger_than_the_send_buffer_goes_through_in_pieces() {
    for client_sends in [true, false] {
        let setup = setup(false);
        let (mut client, mut server, mut wire) = connected(&setup, LinkLimits::default());
        let data = pattern(1024 * 1024, 21);
        let (from, to): (&mut dyn ByteLink, &mut dyn ByteLink) = if client_sends {
            (&mut client, &mut server)
        } else {
            (&mut server, &mut client)
        };

        // The first write takes exactly what the send buffer holds.
        let first = from.write(S, &data).unwrap();
        assert_eq!(first, LinkLimits::DEFAULT);
        assert_eq!(from.write(S, &data[first..]), Ok(0));
        assert!(events(from).is_empty());

        // Draining it reports writable once; then the rest goes the same way.
        let mut sender = Sender::new(S, data[first..].to_vec(), false);
        sender.pump(from);
        assert_eq!(sender.sent(), 0);
        let mut receiver = Receiver::new(S);
        let mut rounds = 0;
        while receiver.data.len() < data.len() {
            rounds += 1;
            assert!(
                rounds < 1_000,
                "the transfer stalled at {} bytes",
                receiver.data.len()
            );
            if client_sends {
                wire.run(from, to);
            } else {
                wire.run(to, from);
            }
            for event in events(from) {
                assert_eq!(event, WRITABLE);
                sender.on_event(from, &event);
            }
            for event in events(to) {
                receiver.on_event(to, &event);
            }
        }
        assert!(sender.done());
        assert!(
            sender.stalls >= 2,
            "the sender was cut short only {} times",
            sender.stalls
        );
        assert_eq!(receiver.data, data);
        assert!(!receiver.ended);
    }
}

#[test]
fn a_reader_that_stops_reading_pauses_the_socket_and_then_the_writer() {
    let setup = setup(false);
    let limits = LinkLimits {
        recv: 32 * 1024,
        send: 16 * 1024,
    };
    let (mut client, mut server, mut wire) = connected(&setup, limits);
    let data = pattern(600 * 1024, 22);
    let mut sender = Sender::new(S, data.clone(), true);

    // Nobody reads on the server: bytes pile up there and then on the client.
    let mut rounds = 0;
    loop {
        sender.pump(&mut client);
        wire.run(&mut client, &mut server);
        let mut woke = false;
        for event in events(&mut client) {
            woke = true;
            sender.on_event(&mut client, &event);
        }
        if !woke {
            break;
        }
        rounds += 1;
        assert!(rounds < 1_000);
    }
    assert!(server.read_paused());
    assert!(client.has_output());
    assert!(!sender.done());
    // What is held is bounded by the limits, the few records the TLS engine
    // keeps and one chunk of the wire, far below what was to be sent.
    assert!(
        sender.sent() >= limits.recv + limits.send,
        "{} held",
        sender.sent()
    );
    assert!(sender.sent() <= 160 * 1024, "{} held", sender.sent());

    // Once the server reads, everything arrives and the end of the stream follows.
    let mut receiver = Receiver::new(S);
    let mut rounds = 0;
    while !receiver.ended {
        rounds += 1;
        assert!(
            rounds < 10_000,
            "the transfer stalled at {} bytes",
            receiver.data.len()
        );
        for event in events(&mut server) {
            receiver.on_event(&mut server, &event);
        }
        wire.run(&mut client, &mut server);
        for event in events(&mut client) {
            sender.on_event(&mut client, &event);
        }
    }
    assert!(sender.done());
    assert_eq!(receiver.data, data);
    assert!(!server.read_paused());
    // The client ended its stream inside TLS; the socket stays as it is.
    assert!(!client.wants_write_shutdown());
    assert!(!client.wants_shutdown());
}

#[test]
fn close_sends_a_tls_close_and_the_peer_sees_a_clean_end() {
    let setup = setup(false);
    let (mut client, mut server, mut wire) = connected(&setup, LinkLimits::default());
    assert_eq!(client.write(S, b"bye"), Ok(3));
    client.close(0, b"done");
    client.close(0, b"again");
    assert_eq!(
        events(&mut client),
        vec![ConnEvent::Closed {
            reason: CloseReason::Local
        }]
    );
    assert!(client.has_output());
    assert!(!client.wants_shutdown());
    assert_eq!(client.write(S, b"late"), Err(StreamError::Closed));

    wire.run(&mut client, &mut server);
    assert!(client.wants_shutdown());
    assert_eq!(events(&mut server), vec![READABLE, closed_by_peer()]);
    assert_eq!(
        read_available(&mut server, S),
        (b"bye".to_vec(), Ok(Read::End))
    );
    assert_eq!(server.read(S, &mut [0u8; 8]), Ok(Read::End));
    assert_eq!(server.write(S, b"late"), Err(StreamError::Closed));
    // The server answered with its own TLS close and is done too.
    assert!(wire.moved[1] > 0);
    assert!(server.wants_shutdown());
    assert!(events(&mut client).is_empty());
    assert!(events(&mut server).is_empty());
}

#[test]
fn finish_ends_one_direction_and_the_other_still_works() {
    let setup = setup(false);
    let (mut client, mut server, mut wire) = connected(&setup, LinkLimits::default());
    assert_eq!(client.write(S, b"request"), Ok(7));
    assert_eq!(client.finish(S), Ok(()));
    assert_eq!(client.write(S, b"more"), Err(StreamError::Finished));
    assert_eq!(client.finish(S), Err(StreamError::Finished));
    wire.run(&mut client, &mut server);

    // The server sees the end of the stream, not a closed connection.
    assert_eq!(events(&mut server), vec![READABLE]);
    assert_eq!(
        read_available(&mut server, S),
        (b"request".to_vec(), Ok(Read::End))
    );
    assert!(!server.wants_shutdown());
    assert!(!client.wants_shutdown());
    assert_eq!(server.write(S, b"response"), Ok(8));
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut client), vec![READABLE]);
    assert_eq!(
        read_available(&mut client, S),
        (b"response".to_vec(), Ok(Read::Blocked))
    );

    // When the server ends its side as well, both sockets can go.
    assert_eq!(server.finish(S), Ok(()));
    wire.run(&mut client, &mut server);
    assert!(client.wants_shutdown());
    assert!(server.wants_shutdown());
    assert_eq!(events(&mut client), vec![READABLE, closed_by_peer()]);
    assert_eq!(read_available(&mut client, S), (Vec::new(), Ok(Read::End)));
    assert_eq!(events(&mut server), vec![closed_by_peer()]);
}

#[test]
fn a_socket_that_ends_without_a_tls_close_is_a_failure() {
    let setup = setup(false);

    // After the handshake: the stream may have been cut short.
    let (mut client, mut server, mut wire) = connected(&setup, LinkLimits::default());
    assert_eq!(client.write(S, b"partial"), Ok(7));
    wire.run(&mut client, &mut server);
    server.feed_eof();
    server.feed_eof();
    assert_eq!(
        events(&mut server),
        vec![READABLE, failed("connection ended without a TLS close")]
    );
    assert_eq!(
        read_available(&mut server, S),
        (b"partial".to_vec(), Err(StreamError::Closed))
    );
    assert!(server.wants_shutdown());

    // During the handshake.
    let (mut client, mut server) = links(&setup, LinkLimits::default());
    Wire::new().run_one_way(&mut client, &mut server);
    server.feed_eof();
    assert_eq!(
        events(&mut server),
        vec![failed("connection ended during the TLS handshake")]
    );
    assert_eq!(server.read(S, &mut [0u8; 8]), Err(StreamError::Closed));
}

#[test]
fn reset_stop_and_a_close_with_a_code_end_without_a_tls_close() {
    let setup = setup(false);
    for case in 0..3 {
        let (mut client, mut server, mut wire) = connected(&setup, LinkLimits::default());
        assert_eq!(client.write(S, b"data"), Ok(4));
        match case {
            0 => client.reset(S, 9),
            1 => client.stop(S, 9),
            _ => client.close(9, b"gone wrong"),
        }
        assert_eq!(
            events(&mut client),
            vec![ConnEvent::Closed {
                reason: CloseReason::Local
            }]
        );
        wire.run(&mut client, &mut server);
        assert!(client.wants_shutdown());
        // TLS cannot carry the code, so the peer sees a stream cut short.
        assert_eq!(
            events(&mut server),
            vec![READABLE, failed("connection ended without a TLS close")]
        );
        assert_eq!(
            read_available(&mut server, S),
            (b"data".to_vec(), Err(StreamError::Closed))
        );
    }
}

#[test]
fn a_failed_socket_closes_the_link_and_drops_its_output() {
    let setup = setup(false);
    let (mut client, _server, _wire) = connected(&setup, LinkLimits::default());
    assert_eq!(client.write(S, b"never sent"), Ok(10));
    assert!(client.has_output());
    client.fail("connection reset by peer");
    client.fail("again");
    assert_eq!(
        events(&mut client),
        vec![failed("connection reset by peer")]
    );
    assert!(!client.has_output());
    assert_eq!(client.take_output(&mut Vec::new(), 1024), 0);
    assert!(client.wants_shutdown());
    assert_eq!(client.read(S, &mut [0u8; 8]), Err(StreamError::Closed));
}

#[test]
fn a_single_stream_cannot_open_more_and_knows_only_stream_zero() {
    let setup = setup(false);
    let (mut client, mut server, _wire) = connected(&setup, LinkLimits::default());
    for link in [&mut client as &mut dyn ByteLink, &mut server] {
        assert_eq!(link.open(StreamKind::Bi), Err(StreamError::Unsupported));
        assert_eq!(link.open(StreamKind::Uni), Err(StreamError::Unsupported));
        assert_eq!(link.write(StreamId(4), b"x"), Err(StreamError::Unknown));
        assert_eq!(
            link.read(StreamId(1), &mut [0u8; 4]),
            Err(StreamError::Unknown)
        );
        assert_eq!(link.finish(StreamId(2)), Err(StreamError::Unknown));
        assert_eq!(link.read(S, &mut []), Ok(Read::Blocked));
        assert_eq!(link.write(S, b""), Ok(0));
        link.close(0, b"");
        assert_eq!(link.open(StreamKind::Bi), Err(StreamError::Closed));
        assert_eq!(link.read(S, &mut [0u8; 4]), Err(StreamError::Closed));
        assert_eq!(link.read(S, &mut []), Err(StreamError::Closed));
        assert_eq!(link.write(S, b"x"), Err(StreamError::Closed));
        assert_eq!(link.finish(S), Err(StreamError::Closed));
    }
}

#[test]
fn bytes_written_before_the_handshake_are_sent_after_it() {
    let setup = setup(false);
    let (mut client, mut server) = links(&setup, LinkLimits::default());
    assert_eq!(client.write(S, b"hello"), Ok(5));
    assert_eq!(client.finish(S), Ok(()));
    assert_eq!(server.write(S, b"welcome"), Ok(7));
    assert!(events(&mut client).is_empty());
    assert!(events(&mut server).is_empty());

    let mut wire = Wire::new();
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut server), vec![ConnEvent::Connected, READABLE]);
    assert_eq!(
        read_available(&mut server, S),
        (b"hello".to_vec(), Ok(Read::End))
    );
    assert_eq!(events(&mut client), vec![ConnEvent::Connected, READABLE]);
    assert_eq!(
        read_available(&mut client, S),
        (b"welcome".to_vec(), Ok(Read::Blocked))
    );
    // Nothing was early data: the client had no session to resume.
    assert!(!client.early_data_accepted());
    assert!(!server.in_early_data());
}

#[test]
fn a_tls_error_closes_the_link_with_the_alert_queued_for_the_peer() {
    let setup = setup(false);
    let (mut client, mut server, mut wire) = connected(&setup, LinkLimits::default());
    // A record that claims to be application data and cannot be decrypted.
    let mut record = vec![0x17, 0x03, 0x03, 0x00, 0x20];
    record.extend_from_slice(&pattern(32, 23));
    server.feed(&record, 0);
    let seen = events(&mut server);
    assert_eq!(seen.len(), 1, "{seen:?}");
    let why = failure(&seen).expect("a failed close");
    assert!(why.starts_with("TLS error: "), "{why}");
    assert!(server.has_output(), "the alert is waiting to be sent");
    assert!(!server.wants_shutdown());
    assert_eq!(server.read(S, &mut [0u8; 8]), Err(StreamError::Closed));
    assert_eq!(server.write(S, b"x"), Err(StreamError::Closed));
    // More input changes nothing.
    server.feed(&record, 0);
    assert!(events(&mut server).is_empty());

    // The alert reaches the client, which fails in turn.
    wire.run(&mut client, &mut server);
    assert!(server.wants_shutdown());
    let seen = events(&mut client);
    assert_eq!(seen.len(), 1, "{seen:?}");
    let why = failure(&seen).expect("a failed close");
    assert!(why.starts_with("TLS error: "), "{why}");
}

/// Feeds a link garbage until it gives up, then checks how it ended.
fn feed_garbage(link: &mut dyn ByteLink, rng: &mut Rng) {
    let mut seen = Vec::new();
    let mut chunk = [0u8; 3000];
    for _ in 0..64 {
        let n = rng.range(1, chunk.len() as u64) as usize;
        rng.fill(&mut chunk[..n]);
        link.feed(&chunk[..n], rng.next_u64());
        seen.extend(events(link));
        if !seen.is_empty() {
            break;
        }
        assert!(!link.read_paused());
    }
    if seen.is_empty() {
        // Garbage that happened to look like the start of a long record.
        link.feed_eof();
        seen.extend(events(link));
    }
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(failure(&seen).is_some(), "{seen:?}");
    assert!(drain(link).len() < 64 * 1024);
    assert!(link.wants_shutdown());
    assert_eq!(link.read(S, &mut [0u8; 16]), Err(StreamError::Closed));
    assert_eq!(link.write(S, b"x"), Err(StreamError::Closed));
    link.feed(&chunk, 0);
    link.feed_eof();
    assert!(events(link).is_empty());
}

#[test]
fn garbage_fed_to_a_server_fails_the_connection_and_never_panics() {
    let setup = setup(true);
    let mut rng = Rng::new(0x6a7b);
    for seed in 0..300 {
        let mut server = TlsLink::new(setup.server.clone(), ConnInfo::memory(seed)).unwrap();
        feed_garbage(&mut server, &mut rng);
    }
    // The same after a handshake.
    for _ in 0..50 {
        let (_client, mut server, _wire) = connected(&setup, LinkLimits::default());
        feed_garbage(&mut server, &mut rng);
    }
}

#[test]
fn garbage_fed_to_a_client_fails_the_connection_and_never_panics() {
    let config = insecure_client_config(&[H2]);
    let mut rng = Rng::new(0x3c4d);
    for seed in 0..300 {
        let mut client =
            TlsClientLink::new(config.clone(), "localhost", ConnInfo::memory(seed)).unwrap();
        feed_garbage(&mut client, &mut rng);
    }
    let setup = setup(false);
    for _ in 0..50 {
        let (mut client, _server, _wire) = connected(&setup, LinkLimits::default());
        feed_garbage(&mut client, &mut rng);
    }
}

#[test]
fn a_damaged_handshake_fails_or_still_carries_the_bytes_intact() {
    let setup = setup(false);
    let mut rng = Rng::new(0x9e1f);
    let mut failures = 0;
    for _ in 0..300 {
        let (mut client, mut server) = links(&setup, LinkLimits::default());
        // One bit of the handshake is flipped on its way, in either direction.
        let damaged = rng.below(2) as usize;
        let at = rng.below(200) as usize;
        let mut passed = [0usize; 2];
        let mut buf = Vec::new();
        for _ in 0..64 {
            let mut moved = false;
            for dir in 0..2 {
                let (from, to): (&mut dyn ByteLink, &mut dyn ByteLink) = if dir == 0 {
                    (&mut client, &mut server)
                } else {
                    (&mut server, &mut client)
                };
                while from.has_output() {
                    buf.clear();
                    let n = from.take_output(&mut buf, 512);
                    if dir == damaged && at >= passed[dir] && at < passed[dir] + n {
                        buf[at - passed[dir]] ^= 1 << rng.below(8);
                    }
                    passed[dir] += n;
                    to.feed(&buf, 0);
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }
        let mut seen = [events(&mut client), events(&mut server)];
        let both_connected = seen
            .iter()
            .all(|events| events.contains(&ConnEvent::Connected));
        let any_failed = seen.iter().any(|events| failure(events).is_some());
        if both_connected && !any_failed {
            // The flipped bit was one TLS does not protect or never sent.
            assert_eq!(client.write(S, b"still intact"), Ok(12));
            Wire::new().run(&mut client, &mut server);
            assert_eq!(
                read_available(&mut server, S),
                (b"still intact".to_vec(), Ok(Read::Blocked))
            );
            continue;
        }
        failures += 1;
        // Whoever is still waiting learns the outcome when the socket ends.
        client.feed_eof();
        server.feed_eof();
        seen[0].extend(events(&mut client));
        seen[1].extend(events(&mut server));
        for events in &seen {
            assert!(
                matches!(events.last(), Some(ConnEvent::Closed { .. })),
                "a link left hanging: {events:?}"
            );
        }
        // Nothing readable was made up on the way.
        for link in [&mut client as &mut dyn ByteLink, &mut server] {
            let (data, _) = read_available(link, S);
            assert!(data.is_empty());
        }
    }
    assert!(
        failures > 250,
        "only {failures} of 300 damaged handshakes failed"
    );
}

#[test]
fn a_resumed_connection_carries_early_data() {
    let setup = setup(true);
    // The first connection does a full handshake and leaves the client a
    // session to resume.
    let (client, server, _wire) = connected(&setup, LinkLimits::default());
    assert!(!client.is_resumed() && !server.is_resumed());

    let (mut client, mut server) = links(&setup, LinkLimits::default());
    let mut wire = Wire::new();
    // Written before a single byte reached the server.
    assert_eq!(client.write(S, b"GET /early"), Ok(10));
    assert!(events(&mut client).is_empty());
    assert!(!client.in_early_data());

    // The client's first flight alone: the server can already read.
    wire.run_one_way(&mut client, &mut server);
    assert_eq!(events(&mut server), vec![READABLE]);
    assert!(server.in_early_data());
    assert!(server.is_resumed());
    assert_eq!(server.info().alpn.as_ref(), H2);
    assert_eq!(server.info().server_name, "localhost");
    assert_eq!(
        read_available(&mut server, S),
        (b"GET /early".to_vec(), Ok(Read::Blocked))
    );
    assert!(server.in_early_data());
    // And it can answer before the handshake has finished.
    assert_eq!(server.write(S, b"early answer"), Ok(12));

    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut server), vec![ConnEvent::Connected]);
    assert!(!server.in_early_data());
    assert_eq!(events(&mut client), vec![ConnEvent::Connected, READABLE]);
    assert!(client.early_data_accepted());
    assert!(client.is_resumed());
    assert_eq!(
        read_available(&mut client, S),
        (b"early answer".to_vec(), Ok(Read::Blocked))
    );

    // After the handshake the stream simply goes on.
    assert_eq!(client.write(S, b" and more"), Ok(9));
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut server), vec![READABLE]);
    assert_eq!(
        read_available(&mut server, S),
        (b" and more".to_vec(), Ok(Read::Blocked))
    );
    assert!(!server.in_early_data());
}

#[test]
fn early_data_stops_at_the_servers_allowance_and_the_rest_follows() {
    let setup = setup(true);
    let _first = connected(&setup, LinkLimits::default());

    let (mut client, mut server) = links(&setup, LinkLimits::default());
    let mut wire = Wire::new();
    let request = pattern(50_000, 24);
    let mut sender = Sender::new(S, request.clone(), true);
    sender.pump(&mut client);
    assert_eq!(sender.sent(), EARLY_ROOM);
    assert_eq!(client.write(S, b"x"), Ok(0));

    wire.run_one_way(&mut client, &mut server);
    assert_eq!(events(&mut server), vec![READABLE]);
    assert!(server.in_early_data());
    let mut receiver = Receiver::new(S);
    receiver.on_event(&mut server, &READABLE);
    assert_eq!(receiver.data, request[..EARLY_ROOM]);
    assert!(server.in_early_data());

    let mut rounds = 0;
    while !receiver.ended {
        rounds += 1;
        assert!(
            rounds < 100,
            "the transfer stalled at {} bytes",
            receiver.data.len()
        );
        wire.run(&mut client, &mut server);
        for event in events(&mut client) {
            sender.on_event(&mut client, &event);
        }
        for event in events(&mut server) {
            receiver.on_event(&mut server, &event);
        }
    }
    assert!(client.early_data_accepted());
    assert!(!server.in_early_data());
    assert_eq!(receiver.data, request);
}

#[test]
fn early_data_the_server_turns_down_is_sent_again_after_the_handshake() {
    let setup = setup(true);
    let _first = connected(&setup, LinkLimits::default());

    // The remembered session spoke h2. This client now offers only http/1.1,
    // and a server may not take early data for a different protocol.
    let mut other = (*setup.client).clone();
    other.alpn_protocols = vec![HTTP1.to_vec()];
    let mut client = TlsClientLink::new(Arc::new(other), "localhost", ConnInfo::memory(3)).unwrap();
    let mut server = TlsLink::new(setup.server.clone(), ConnInfo::memory(4)).unwrap();
    let mut wire = Wire::new();
    let request = pattern(50_000, 25);
    let mut sender = Sender::new(S, request.clone(), true);
    sender.pump(&mut client);
    assert_eq!(sender.sent(), EARLY_ROOM);

    // The server skips what it cannot accept: nothing to read yet.
    wire.run_one_way(&mut client, &mut server);
    assert!(events(&mut server).is_empty());
    assert!(!server.in_early_data());
    assert_eq!(server.read(S, &mut [0u8; 16]), Ok(Read::Blocked));

    let mut receiver = Receiver::new(S);
    let mut seen = Vec::new();
    let mut rounds = 0;
    while !receiver.ended {
        rounds += 1;
        assert!(
            rounds < 100,
            "the transfer stalled at {} bytes",
            receiver.data.len()
        );
        wire.run(&mut client, &mut server);
        for event in events(&mut client) {
            sender.on_event(&mut client, &event);
        }
        for event in events(&mut server) {
            receiver.on_event(&mut server, &event);
            seen.push(event);
        }
    }
    assert_eq!(seen.first(), Some(&ConnEvent::Connected));
    assert!(!client.early_data_accepted());
    assert!(client.is_resumed());
    assert_eq!(server.info().alpn.as_ref(), HTTP1);
    // Every byte arrived once and in order, the early ones included.
    assert_eq!(receiver.data, request);
}

#[test]
fn early_data_written_in_pieces_leaves_as_one_record() {
    let setup = setup(true);
    let mut sizes = Vec::new();
    for pieces in [1usize, 5] {
        let _first = connected(&setup, LinkLimits::default());
        let (mut client, mut server) = links(&setup, LinkLimits::default());
        let request = pattern(1_000, 27);
        for piece in request.chunks(request.len() / pieces) {
            assert_eq!(client.write(S, piece), Ok(piece.len()));
        }
        let mut wire = Wire::new();
        wire.run_one_way(&mut client, &mut server);
        sizes.push(wire.moved[0]);
        assert_eq!(events(&mut server), vec![READABLE]);
        assert!(server.in_early_data());
        assert_eq!(read_available(&mut server, S), (request, Ok(Read::Blocked)));

        // Once the first flight has left, what is written waits for the
        // handshake and arrives after it.
        assert_eq!(client.write(S, b"later"), Ok(0));
        wire.run(&mut client, &mut server);
        assert_eq!(events(&mut client), vec![ConnEvent::Connected, WRITABLE]);
        assert!(client.early_data_accepted());
        assert_eq!(client.write(S, b"later"), Ok(5));
        wire.run(&mut client, &mut server);
        assert_eq!(events(&mut server), vec![ConnEvent::Connected, READABLE]);
        assert_eq!(
            read_available(&mut server, S),
            (b"later".to_vec(), Ok(Read::Blocked))
        );
    }
    // Five writes cost no more bytes on the wire than one.
    assert_eq!(sizes[0], sizes[1]);
}

#[test]
fn early_data_can_follow_a_hello_that_has_already_left() {
    let setup = setup(true);
    let _first = connected(&setup, LinkLimits::default());

    let (mut client, mut server) = links(&setup, LinkLimits::default());
    let hello = drain(&mut client);
    assert!(!client.has_output());
    assert_eq!(client.write(S, b"a little later"), Ok(14));
    // The link has output again although the TLS engine was given nothing yet.
    assert!(client.has_output());
    server.feed(&hello, 0);
    let early = drain(&mut client);
    server.feed(&early, 0);
    assert_eq!(events(&mut server), vec![READABLE]);
    assert!(server.in_early_data());
    assert_eq!(
        read_available(&mut server, S),
        (b"a little later".to_vec(), Ok(Read::Blocked))
    );

    Wire::new().run(&mut client, &mut server);
    assert_eq!(events(&mut client), vec![ConnEvent::Connected]);
    assert_eq!(events(&mut server), vec![ConnEvent::Connected]);
    assert!(client.early_data_accepted());
}

#[test]
fn early_data_held_when_the_handshake_finishes_is_sent_as_ordinary_data() {
    let setup = setup(true);
    let _first = connected(&setup, LinkLimits::default());

    let (mut client, mut server) = links(&setup, LinkLimits::default());
    let hello = drain(&mut client);
    server.feed(&hello, 0);
    let answer = drain(&mut server);
    // The carrier writes, but the server's answer arrives before the event
    // loop takes output again.
    assert_eq!(client.write(S, b"too late to be early"), Ok(20));
    client.feed(&answer, 0);
    assert_eq!(events(&mut client), vec![ConnEvent::Connected]);
    assert!(!client.early_data_accepted());

    Wire::new().run(&mut client, &mut server);
    assert_eq!(events(&mut server), vec![ConnEvent::Connected, READABLE]);
    assert!(!server.in_early_data());
    assert_eq!(
        read_available(&mut server, S),
        (b"too late to be early".to_vec(), Ok(Read::Blocked))
    );
}

#[test]
fn early_data_waits_for_a_reader_with_a_small_buffer() {
    let setup = setup(true);
    let limits = LinkLimits {
        recv: 1000,
        send: 64 * 1024,
    };
    let _first = connected(&setup, limits);

    let (mut client, mut server) = links(&setup, limits);
    let mut wire = Wire::new();
    let request = pattern(8_000, 26);
    assert_eq!(client.write(S, &request), Ok(request.len()));
    assert_eq!(client.finish(S), Ok(()));

    // The handshake cannot pass the early data the reader has not taken.
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut server), vec![READABLE]);
    assert!(server.in_early_data());

    let mut receiver = Receiver::new(S);
    receiver.on_event(&mut server, &READABLE);
    let mut rounds = 0;
    while !receiver.ended {
        rounds += 1;
        assert!(
            rounds < 100,
            "the transfer stalled at {} bytes",
            receiver.data.len()
        );
        wire.run(&mut client, &mut server);
        for event in events(&mut server) {
            receiver.on_event(&mut server, &event);
        }
    }
    assert_eq!(receiver.data, request);
    assert!(!server.in_early_data());
    assert!(client.early_data_accepted());
}

#[test]
fn a_server_without_early_data_makes_resuming_clients_wait_for_the_handshake() {
    let setup = setup(false);
    let _first = connected(&setup, LinkLimits::default());

    let (mut client, mut server) = links(&setup, LinkLimits::default());
    let mut wire = Wire::new();
    assert_eq!(client.write(S, b"not early"), Ok(9));
    wire.run_one_way(&mut client, &mut server);
    assert!(events(&mut server).is_empty());
    assert!(!server.in_early_data());
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut server), vec![ConnEvent::Connected, READABLE]);
    assert!(client.is_resumed() && server.is_resumed());
    assert!(!client.early_data_accepted());
    assert_eq!(
        read_available(&mut server, S),
        (b"not early".to_vec(), Ok(Read::Blocked))
    );
}

#[test]
fn a_tls_1_2_client_is_served_too() {
    let (chain, key) = identity();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();
    let server_cfg = server_config(chain, key, &[H2, HTTP1], true).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![HTTP1.to_vec()];

    let mut client =
        TlsClientLink::new(Arc::new(client_cfg), "localhost", ConnInfo::memory(1)).unwrap();
    let mut server = TlsLink::new(server_cfg, ConnInfo::memory(2)).unwrap();
    let mut wire = Wire::new();
    assert_eq!(client.write(S, b"before"), Ok(6));
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut client), vec![ConnEvent::Connected]);
    assert_eq!(events(&mut server), vec![ConnEvent::Connected, READABLE]);
    assert_eq!(server.info().alpn.as_ref(), HTTP1);
    assert_eq!(client.info().alpn.as_ref(), HTTP1);
    assert!(!server.in_early_data());
    assert_eq!(
        read_available(&mut server, S),
        (b"before".to_vec(), Ok(Read::Blocked))
    );

    assert_eq!(server.write(S, b"after"), Ok(5));
    server.close(0, b"");
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut client), vec![READABLE, closed_by_peer()]);
    assert_eq!(
        read_available(&mut client, S),
        (b"after".to_vec(), Ok(Read::End))
    );
}

#[test]
fn a_client_that_trusts_nothing_refuses_the_server_and_an_insecure_one_accepts_it() {
    let (chain, key) = identity();
    let server_cfg = server_config(chain, key, &[H2], false).unwrap();

    let strict = client_config(rustls::RootCertStore::empty(), &[H2]);
    let mut client = TlsClientLink::new(strict, "localhost", ConnInfo::memory(1)).unwrap();
    let mut server = TlsLink::new(server_cfg.clone(), ConnInfo::memory(2)).unwrap();
    Wire::new().run(&mut client, &mut server);
    let why = events(&mut client);
    assert!(
        failure(&why).is_some_and(|why| why.starts_with("TLS error: ")),
        "{why:?}"
    );
    // The client's alert told the server.
    let why = events(&mut server);
    assert!(
        failure(&why).is_some_and(|why| why.starts_with("TLS error: ")),
        "{why:?}"
    );

    let trusting = insecure_client_config(&[H2]);
    let mut client = TlsClientLink::new(trusting, "localhost", ConnInfo::memory(1)).unwrap();
    let mut server = TlsLink::new(server_cfg, ConnInfo::memory(2)).unwrap();
    Wire::new().run(&mut client, &mut server);
    assert_eq!(events(&mut client), vec![ConnEvent::Connected]);
    assert_eq!(events(&mut server), vec![ConnEvent::Connected]);
}

#[test]
fn a_client_and_server_with_no_protocol_in_common_do_not_connect() {
    let (chain, key) = identity();
    let server_cfg = server_config(chain, key, &[H2], false).unwrap();
    let config = insecure_client_config(&[b"smtp"]);
    let mut client = TlsClientLink::new(config, "localhost", ConnInfo::memory(1)).unwrap();
    let mut server = TlsLink::new(server_cfg, ConnInfo::memory(2)).unwrap();
    Wire::new().run(&mut client, &mut server);
    for link in [&mut client as &mut dyn ByteLink, &mut server] {
        let seen = events(link);
        assert!(failure(&seen).is_some(), "{seen:?}");
        assert!(!seen.contains(&ConnEvent::Connected));
    }
}

#[test]
fn random_use_keeps_the_stream_intact_and_never_panics() {
    // One setup for every round, so later rounds resume the sessions of
    // earlier ones and what a client writes first travels as early data.
    let setup = setup(true);
    for seed in 0..200u64 {
        let mut rng = Rng::new(0x715 + seed);
        let limits = LinkLimits {
            recv: rng.range(1, 40_000) as usize,
            send: rng.range(1, 40_000) as usize,
        };
        let (mut client, mut server) = links(&setup, limits);
        let mut wire = Wire::new();
        wire.chunk = rng.range(1, 5_000) as usize;
        // What each side wrote, and what the other side read of it.
        let mut written = [Vec::new(), Vec::new()];
        let mut read = [Vec::new(), Vec::new()];
        let mut over = [false, false];
        for _ in 0..500 {
            let side = rng.below(2) as usize;
            let link: &mut dyn ByteLink = if side == 0 { &mut client } else { &mut server };
            match rng.below(16) {
                0..=4 => {
                    let data = pattern(rng.below(6_000) as usize, rng.next_u64());
                    if let Ok(taken) = link.write(S, &data) {
                        assert!(taken <= data.len());
                        written[side].extend_from_slice(&data[..taken]);
                    }
                }
                5..=8 => {
                    let mut buf = vec![0u8; rng.below(5_000) as usize];
                    if let Ok(Read::Data(n)) = link.read(S, &mut buf) {
                        assert!(n > 0 && n <= buf.len());
                        read[1 - side].extend_from_slice(&buf[..n]);
                    }
                }
                9..=12 => {
                    wire.step(&mut client, &mut server);
                }
                13 => {
                    for event in events(link) {
                        assert!(!over[side], "an event after the close: {event:?}");
                        over[side] = matches!(event, ConnEvent::Closed { .. });
                    }
                }
                14 => {
                    if rng.chance(1, 8) {
                        match rng.below(6) {
                            0 => link.close(rng.below(2), b"bye"),
                            1 => link.reset(S, 3),
                            2 => link.fail("broken pipe"),
                            3 => link.feed_eof(),
                            _ => {
                                let _ = link.finish(S);
                            }
                        }
                    }
                }
                _ => {
                    let _ = link.open(StreamKind::Bi);
                    let _ = link.read(StreamId(3), &mut [0u8; 8]);
                    let _ = link.write(StreamId(7), b"x");
                }
            }
            for dir in 0..2 {
                assert!(
                    written[dir].starts_with(&read[dir]),
                    "seed {seed}: bytes arrived that were not sent, or out of order"
                );
            }
        }
    }
}

#[test]
fn a_quiet_run_delivers_everything_whatever_the_limits() {
    let setup = setup(true);
    for seed in 0..60u64 {
        let mut rng = Rng::new(0x2f0 + seed);
        let limits = LinkLimits {
            recv: rng.range(1, 20_000) as usize,
            send: rng.range(1, 20_000) as usize,
        };
        let (mut client, mut server) = links(&setup, limits);
        let mut wire = Wire::new();
        wire.chunk = rng.range(1, 9_000) as usize;
        let up = pattern(rng.below(120_000) as usize, seed);
        let down = pattern(rng.below(120_000) as usize, seed + 1_000);
        let mut senders = [
            Sender::new(S, up.clone(), true),
            Sender::new(S, down.clone(), true),
        ];
        let mut receivers = [Receiver::new(S), Receiver::new(S)];
        senders[0].pump(&mut client);
        senders[1].pump(&mut server);
        let mut rounds = 0;
        while !(receivers[0].ended && receivers[1].ended) {
            rounds += 1;
            assert!(rounds < 200_000, "seed {seed} stalled");
            wire.step(&mut client, &mut server);
            for event in events(&mut client) {
                senders[0].on_event(&mut client, &event);
                receivers[0].on_event(&mut client, &event);
            }
            for event in events(&mut server) {
                senders[1].on_event(&mut server, &event);
                receivers[1].on_event(&mut server, &event);
            }
        }
        assert_eq!(receivers[1].data, up, "seed {seed}");
        assert_eq!(receivers[0].data, down, "seed {seed}");
        wire.run(&mut client, &mut server);
        assert!(client.wants_shutdown() && server.wants_shutdown());
    }
}

#[test]
fn tls_1_3_only_builders_reject_tls_1_2_while_server_config_from_accepts_it() {
    let (chain, key) = identity();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(chain[0].clone()).unwrap();

    let tls12_provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls12_cfg = rustls::ClientConfig::builder_with_provider(tls12_provider)
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
    tls12_cfg.alpn_protocols = vec![HTTP1.to_vec()];
    let tls12_cfg = Arc::new(tls12_cfg);

    let entropy = zr_base::SimRng::new(0x0371_1200);
    let resumption = TlsSessionResumptionConfig::default();
    let certs = Arc::new(ServerCerts::new(
        CertTable::new(chain.clone(), key.clone_key()).unwrap(),
    ));

    let srv_resumption = server_config_with_resumption(
        chain.clone(),
        key.clone_key(),
        &[H2, HTTP1],
        TlsProfile::HybridPq,
        &resumption,
        &entropy,
    )
    .unwrap();
    let srv_from_resumption = server_config_from_with_resumption(
        certs.clone(),
        None,
        &[H2, HTTP1],
        TlsProfile::HybridPq,
        &resumption,
        &entropy,
    )
    .unwrap();
    let srv_mutual =
        mutual_server_config(chain, key, roots, Crls::default(), &[H2, HTTP1]).unwrap();

    for (label, srv_cfg) in [
        ("server_config_with_resumption", srv_resumption),
        ("server_config_from_with_resumption", srv_from_resumption),
        ("mutual_server_config", srv_mutual),
    ] {
        let mut client =
            TlsClientLink::new(tls12_cfg.clone(), "localhost", ConnInfo::memory(1)).unwrap();
        let mut server = TlsLink::new(srv_cfg, ConnInfo::memory(2)).unwrap();
        let mut wire = Wire::new();
        wire.run(&mut client, &mut server);
        let cli_events = events(&mut client);
        let srv_events = events(&mut server);
        assert!(
            !cli_events.contains(&ConnEvent::Connected),
            "{label} should reject TLS 1.2 client, got client events {cli_events:?}"
        );
        assert!(
            !srv_events.contains(&ConnEvent::Connected),
            "{label} should reject TLS 1.2 client, got server events {srv_events:?}"
        );
    }

    let srv_from = server_config_from(certs, None, &[H2, HTTP1], false).unwrap();
    let mut client = TlsClientLink::new(tls12_cfg, "localhost", ConnInfo::memory(1)).unwrap();
    let mut server = TlsLink::new(srv_from, ConnInfo::memory(2)).unwrap();
    let mut wire = Wire::new();
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut client), vec![ConnEvent::Connected]);
    assert_eq!(events(&mut server), vec![ConnEvent::Connected]);
    assert_eq!(
        server.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2)
    );
}
