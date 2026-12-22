//! QUIC between endpoints joined in memory: the handshake, streams of both
//! kinds from both sides, flow control, reset and stop, close, the idle
//! timeout, a wire that loses datagrams, early data, and datagrams that are
//! not QUIC at all. No socket is opened and the clock is the tests' own.

mod common;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use bytes::Bytes;
use common::quic::{
    CLIENT, MS, Net, SEC, SERVER, Sink, Tls, connected, establish, exchange, settle,
};
use common::{events, pattern, read_available};
use zero_rs_transport::{LONGEST_DATAGRAM, QuicConfig, QuicEndpoint};
use zr_base::Rng;
use zr_gateway::{
    Budget, CloseReason, ConnEvent, Connection, Read, StreamError, StreamKind, Transport,
};

/// Settings with windows far smaller than the transfers of these tests.
fn small_windows() -> QuicConfig {
    QuicConfig {
        stream_receive_window: 16 * 1024,
        receive_window: 24 * 1024,
        send_window: 32 * 1024,
        ..QuicConfig::default()
    }
}

#[test]
fn a_handshake_tells_each_side_about_the_other() {
    let (_tls, mut net, client, server) = connected(QuicConfig::default(), QuicConfig::default());
    let (client_addr, server_addr) = (net.addrs[CLIENT], net.addrs[SERVER]);

    let conn = net.conn(CLIENT, client);
    assert!(conn.is_multi_stream());
    assert!(!conn.in_early_data());
    let info = conn.info().clone();
    assert_eq!(info.transport, Transport::Quic);
    assert_eq!((info.peer, info.local), (server_addr, client_addr));
    assert_eq!(&info.alpn[..], b"h3");
    assert_eq!(info.server_name, "localhost");

    let conn = net.conn(SERVER, server);
    assert!(conn.is_multi_stream());
    assert!(!conn.in_early_data());
    conn.set_id(77);
    let info = conn.info().clone();
    assert_eq!(info.id, 77);
    assert_eq!(info.transport, Transport::Quic);
    assert_eq!((info.peer, info.local), (client_addr, server_addr));
    assert_eq!(&info.alpn[..], b"h3");
    assert_eq!(info.server_name, "localhost");

    // The connection carries bytes both ways.
    exchange(&mut net, client, server, b"ping", b"pong");
    assert_eq!(net.ends[CLIENT].connections(), 1);
    assert_eq!(net.ends[SERVER].connections(), 1);
}

#[test]
fn both_sides_open_streams_of_both_kinds() {
    let (_tls, mut net, client, server) = connected(QuicConfig::default(), QuicConfig::default());

    // Each side opens a two-way and a one-way stream and writes on both.
    let conn = net.conn(CLIENT, client);
    let c_bi = conn.open(StreamKind::Bi).unwrap();
    let c_uni = conn.open(StreamKind::Uni).unwrap();
    assert_eq!(
        (c_bi.kind(), c_uni.kind()),
        (StreamKind::Bi, StreamKind::Uni)
    );
    assert!(c_bi.client_initiated() && c_uni.client_initiated());
    assert_eq!(conn.write(c_bi, b"client asks"), Ok(11));
    conn.finish(c_bi).unwrap();
    assert_eq!(conn.write(c_uni, b"client tells"), Ok(12));
    conn.finish(c_uni).unwrap();

    let conn = net.conn(SERVER, server);
    let s_bi = conn.open(StreamKind::Bi).unwrap();
    let s_uni = conn.open(StreamKind::Uni).unwrap();
    assert_eq!(
        (s_bi.kind(), s_uni.kind()),
        (StreamKind::Bi, StreamKind::Uni)
    );
    assert!(!s_bi.client_initiated() && !s_uni.client_initiated());
    assert_eq!(conn.write(s_bi, b"server asks"), Ok(11));
    conn.finish(s_bi).unwrap();
    assert_eq!(conn.write(s_uni, b"server tells"), Ok(12));
    conn.finish(s_uni).unwrap();

    // Each side answers on the two-way stream the other one opened.
    let mut sinks = [Sink::default(), Sink::default()];
    net.run_until("every stream to end", |net| {
        for side in [CLIENT, SERVER] {
            let sink = &mut sinks[side];
            net.pump(side, |_, conn, event| {
                sink.on_event(conn, event);
                if let ConnEvent::Opened {
                    stream,
                    kind: StreamKind::Bi,
                } = event
                {
                    assert_eq!(conn.write(*stream, b"answer"), Ok(6));
                    conn.finish(*stream).unwrap();
                }
            });
        }
        sinks.iter().all(|sink| sink.ended.len() == 3)
    });

    let [at_client, at_server] = &sinks;
    assert_eq!(at_server.data[&c_bi.0], b"client asks");
    assert_eq!(at_server.data[&c_uni.0], b"client tells");
    assert_eq!(at_server.data[&s_bi.0], b"answer");
    assert_eq!(at_client.data[&s_bi.0], b"server asks");
    assert_eq!(at_client.data[&s_uni.0], b"server tells");
    assert_eq!(at_client.data[&c_bi.0], b"answer");

    // Each side heard of the other's streams, once, before anything else
    // about them.
    assert_eq!(at_server.opened(StreamKind::Bi), [c_bi.0]);
    assert_eq!(at_server.opened(StreamKind::Uni), [c_uni.0]);
    assert_eq!(at_client.opened(StreamKind::Bi), [s_bi.0]);
    assert_eq!(at_client.opened(StreamKind::Uni), [s_uni.0]);
    at_client.check_announcements(true);
    at_server.check_announcements(false);

    // Streams that are over are not kept.
    settle(&mut net, 200 * MS);
    assert_eq!(net.conn(CLIENT, client).open_streams(), 0);
    assert_eq!(net.conn(SERVER, server).open_streams(), 0);
    assert_eq!(
        net.conn(SERVER, server).write(c_bi, b"more"),
        Err(StreamError::Unknown)
    );
}

#[test]
fn a_transfer_larger_than_the_windows_goes_through_in_both_directions() {
    let (_tls, mut net, client, server) = connected(small_windows(), small_windows());
    let up = pattern(300 * 1024, 1);
    let down = pattern(280 * 1024, 2);

    // Both sides write on only when told they can, and read only when told
    // there is something to read.
    let took = exchange(&mut net, client, server, &up, &down);

    // Neither side could hand over its bytes in one go, or read them in one.
    assert!(
        took.stalls[0] > 1 && took.stalls[1] > 1,
        "stalls {:?}",
        took.stalls
    );
    assert!(
        took.wakeups[0] > 1 && took.wakeups[1] > 1,
        "wakeups {:?}",
        took.wakeups
    );
}

#[test]
fn reset_and_stop_reach_the_peer_with_their_codes() {
    let (_tls, mut net, client, server) = connected(QuicConfig::default(), QuicConfig::default());

    // The client begins two requests and finishes neither.
    let conn = net.conn(CLIENT, client);
    let dropped = conn.open(StreamKind::Bi).unwrap();
    let refused = conn.open(StreamKind::Bi).unwrap();
    assert_eq!(conn.write(dropped, b"half a request"), Ok(14));
    assert_eq!(conn.write(refused, b"an unwanted request"), Ok(19));

    let mut at_server = Sink::default();
    net.run_until("both requests at the server", |net| {
        net.pump(SERVER, |_, conn, event| at_server.on_event(conn, event));
        at_server.data.len() == 2
    });
    assert_eq!(at_server.data[&dropped.0], b"half a request");
    assert_eq!(at_server.data[&refused.0], b"an unwanted request");

    // The client gives up the first; the server will not hear the second.
    net.conn(CLIENT, client).reset(dropped, 7);
    net.conn(SERVER, server).stop(refused, 9);

    let mut at_client = Sink::default();
    net.run_until("the reset and the stop to arrive", |net| {
        net.pump(CLIENT, |_, conn, event| at_client.on_event(conn, event));
        net.pump(SERVER, |_, conn, event| at_server.on_event(conn, event));
        at_client.events.contains(&ConnEvent::Stopped {
            stream: refused,
            code: 9,
        }) && at_server.events.contains(&ConnEvent::Reset {
            stream: dropped,
            code: 7,
        })
    });
    settle(&mut net, 200 * MS);

    // Each was told once, and the calls answer with the peer's code.
    assert_eq!(
        at_client.events,
        [ConnEvent::Stopped {
            stream: refused,
            code: 9
        }]
    );
    let resets = at_server
        .events
        .iter()
        .filter(|e| matches!(e, ConnEvent::Reset { .. }));
    assert_eq!(resets.count(), 1);
    let conn = net.conn(SERVER, server);
    assert_eq!(conn.read(dropped, &mut [0; 16]), Err(StreamError::Reset(7)));
    assert_eq!(conn.read(refused, &mut [0; 16]), Err(StreamError::Unknown));
    let conn = net.conn(CLIENT, client);
    assert_eq!(conn.write(refused, b"more"), Err(StreamError::Stopped(9)));
    assert_eq!(conn.finish(refused), Err(StreamError::Stopped(9)));

    // The other direction of both streams still works.
    let conn = net.conn(SERVER, server);
    for stream in [dropped, refused] {
        assert_eq!(conn.write(stream, b"sorry"), Ok(5));
        conn.finish(stream).unwrap();
    }
    net.run_until("the answers", |net| {
        net.pump(CLIENT, |_, conn, event| at_client.on_event(conn, event));
        at_client.ended.len() == 2
    });
    assert_eq!(at_client.data[&dropped.0], b"sorry");
    assert_eq!(at_client.data[&refused.0], b"sorry");
}

#[test]
fn close_reaches_the_peer_with_its_code_and_reason() {
    let (_tls, mut net, client, server) = connected(QuicConfig::default(), QuicConfig::default());
    let stream = net.conn(CLIENT, client).open(StreamKind::Bi).unwrap();

    // The side that closes is told at once, and can do nothing more.
    let conn = net.conn(CLIENT, client);
    conn.close(42, b"bye");
    assert_eq!(
        events(conn),
        [ConnEvent::Closed {
            reason: CloseReason::Local
        }]
    );
    assert_eq!(conn.open(StreamKind::Bi), Err(StreamError::Closed));
    assert_eq!(conn.write(stream, b"too late"), Err(StreamError::Closed));
    assert_eq!(conn.finish(stream), Err(StreamError::Closed));

    // The peer is told why, once; then both endpoints let the connection go.
    let mut at_server = Vec::new();
    net.run_until("both sides to let go", |net| {
        assert!(net.take(CLIENT).is_empty(), "the closed side was told more");
        at_server.extend(net.take(SERVER));
        net.gone[CLIENT].len() == 1 && net.gone[SERVER].len() == 1
    });
    let reason = CloseReason::Peer {
        code: 42,
        reason: Bytes::from_static(b"bye"),
    };
    assert_eq!(at_server, [(server, ConnEvent::Closed { reason })]);
    assert_eq!(net.gone[CLIENT], [client]);
    assert_eq!(net.gone[SERVER], [server]);
    for side in [CLIENT, SERVER] {
        assert_eq!(net.ends[side].connections(), 0);
        assert_eq!(net.ends[side].next_timeout(), None);
    }
    assert!(net.ends[SERVER].conn(server).is_none());
}

#[test]
fn a_close_right_after_the_last_answer_still_delivers_the_answer() {
    let (_tls, mut net, client, _) = connected(QuicConfig::default(), QuicConfig::default());
    let answer = pattern(200 * 1024, 5);

    let conn = net.conn(CLIENT, client);
    let stream = conn.open(StreamKind::Bi).unwrap();
    assert_eq!(conn.write(stream, b"request"), Ok(7));
    conn.finish(stream).unwrap();

    let mut at_client = Sink::default();
    let mut at_server = Vec::new();
    net.run_until("the close to arrive", |net| {
        net.pump(SERVER, |_, conn, event| {
            at_server.push(event.clone());
            if *event
                == (ConnEvent::Opened {
                    stream,
                    kind: StreamKind::Bi,
                })
            {
                // The answer fits the client's windows, so all of it is
                // taken; the carrier finishes and closes without waiting.
                assert_eq!(conn.write(stream, &answer), Ok(answer.len()));
                conn.finish(stream).unwrap();
                conn.close(0x100, b"done");
            }
        });
        net.pump(CLIENT, |_, conn, event| at_client.on_event(conn, event));
        matches!(at_client.events.last(), Some(ConnEvent::Closed { .. }))
    });

    assert!(
        at_client.data[&stream.0] == answer,
        "the answer did not arrive whole"
    );
    assert!(at_client.ended.contains(&stream.0));
    let reason = CloseReason::Peer {
        code: 0x100,
        reason: Bytes::from_static(b"done"),
    };
    assert_eq!(at_client.events.last(), Some(&ConnEvent::Closed { reason }));
    assert_eq!(
        at_server,
        [
            ConnEvent::Opened {
                stream,
                kind: StreamKind::Bi
            },
            ConnEvent::Closed {
                reason: CloseReason::Local
            },
        ]
    );
}

/// How long a server that closes right after an answer holds on to a client
/// that has vanished.
fn held_for_a_vanished_client(cfg: QuicConfig) -> u64 {
    let (_tls, mut net, _, server) = connected(QuicConfig::default(), cfg);
    settle(&mut net, 300 * MS);

    // No datagram arrives any more, and nothing is removed behind the
    // test's back.
    net.cut = true;
    net.reap = false;
    let conn = net.conn(SERVER, server);
    let stream = conn.open(StreamKind::Uni).unwrap();
    assert_eq!(conn.write(stream, b"unheard"), Ok(7));
    conn.finish(stream).unwrap();
    conn.close(0x100, b"");
    let start = net.now;
    net.run_until("the server to let go", |net| {
        net.take(SERVER);
        net.ends[SERVER].is_drained(server)
    });
    net.now - start
}

#[test]
fn a_close_waits_a_limited_time_for_a_peer_that_is_gone() {
    // With no acknowledgement at all, the wait is `close_linger_idle`.
    let cfg = QuicConfig::default();
    let quiet = cfg.close_linger_idle;
    assert!(quiet < cfg.close_linger);
    let held = held_for_a_vanished_client(cfg);
    assert!((quiet..quiet + SEC).contains(&held), "held for {held} ns");

    // However patient that setting is, the wait ends after `close_linger`.
    let cfg = QuicConfig {
        close_linger: 2 * SEC,
        close_linger_idle: 60 * SEC,
        ..QuicConfig::default()
    };
    let held = held_for_a_vanished_client(cfg);
    assert!((2 * SEC..3 * SEC).contains(&held), "held for {held} ns");
}

#[test]
fn a_connection_with_no_datagrams_times_out() {
    let idle = 2 * SEC;
    let cfg = QuicConfig {
        idle_timeout: Some(idle),
        ..QuicConfig::default()
    };
    let tls = Tls::new();
    let mut net = Net::pair(&tls, cfg.clone(), cfg);
    let start = net.now;
    let (client, server) = establish(&mut net, &tls);

    // The last datagrams of the handshake go through; nobody is told
    // anything meanwhile.
    settle(&mut net, 300 * MS);

    // From here on no datagram arrives anywhere. Only time passes.
    net.cut = true;
    let mut closed = [None, None];
    net.run_until("both sides to give up", |net| {
        for side in [CLIENT, SERVER] {
            for (_, event) in net.take(side) {
                assert_eq!(
                    event,
                    ConnEvent::Closed {
                        reason: CloseReason::TimedOut
                    }
                );
                assert!(closed[side].replace(net.now).is_none(), "told twice");
            }
        }
        closed.iter().all(Option::is_some)
    });
    for at in closed {
        let waited = at.unwrap() - start;
        assert!(waited >= idle, "gave up after only {waited} ns");
        assert!(waited < idle + SEC, "gave up only after {waited} ns");
    }

    // A connection that timed out has nothing left to send or wait for.
    assert_eq!(net.gone[CLIENT], [client]);
    assert_eq!(net.gone[SERVER], [server]);
    assert_eq!(net.next_wake(), None);
}

/// Makes a connection and moves bytes both ways over a wire that `spoil`
/// has made unreliable. The datagrams of the handshake suffer with the rest.
fn transfer_over_a_bad_wire(seed: u64, spoil: impl FnOnce(&mut Net)) {
    let cfg = QuicConfig {
        stream_receive_window: 32 * 1024,
        receive_window: 64 * 1024,
        send_window: 64 * 1024,
        ..QuicConfig::default()
    };
    let tls = Tls::new();
    let mut net = Net::pair(&tls, cfg.clone(), cfg);
    spoil(&mut net);
    let (client, server) = establish(&mut net, &tls);
    let up = pattern(200 * 1024, seed);
    let down = pattern(150 * 1024, seed + 100);
    exchange(&mut net, client, server, &up, &down);
    assert!(
        net.lost > 10,
        "seed {seed}: only {} datagrams were spoiled",
        net.lost
    );
}

#[test]
fn transfers_complete_over_a_wire_that_loses_datagrams() {
    for seed in [11, 12, 13] {
        // One datagram in ten never arrives.
        transfer_over_a_bad_wire(seed, |net| net.loss = Some((Rng::new(seed), 10)));
    }
}

#[test]
fn transfers_complete_over_a_wire_that_damages_datagrams() {
    for seed in [21, 22, 23] {
        // One datagram in ten arrives with one bit flipped.
        transfer_over_a_bad_wire(seed, |net| net.damage = Some((Rng::new(seed), 10)));
    }
}

#[test]
fn a_returning_client_sends_early_data_and_the_server_says_so() {
    let tls = Tls::new();
    let mut net = Net::pair(&tls, QuicConfig::default(), QuicConfig::default());

    // The first visit leaves the client with a ticket.
    let (first, _) = establish(&mut net, &tls);
    settle(&mut net, 200 * MS);
    net.conn(CLIENT, first).close(0, b"");
    net.run_until("the first visit to end", |net| {
        net.take(CLIENT);
        net.take(SERVER);
        net.ends[CLIENT].connections() == 0 && net.ends[SERVER].connections() == 0
    });

    // On the second visit the client asks before any datagram has gone out.
    let to = net.addrs[SERVER];
    let second = net.ends[CLIENT]
        .connect(net.now, tls.client.clone(), to, "localhost")
        .unwrap();
    let conn = net.conn(CLIENT, second);
    let stream = conn.open(StreamKind::Bi).unwrap();
    assert_eq!(conn.write(stream, b"early request"), Ok(13));
    conn.finish(stream).unwrap();

    // The server reads the request, and answers it, before the handshake is
    // through. It says so for as long as that is the case.
    let mut at_server = Vec::new();
    let mut request = Vec::new();
    let mut at_client = Sink::default();
    net.run_until("the answer and the end of the handshake", |net| {
        net.pump(SERVER, |_, conn, event| {
            at_server.push((event.clone(), conn.in_early_data()));
            if *event == (ConnEvent::Readable { stream }) {
                let (data, last) = read_available(conn, stream);
                request.extend_from_slice(&data);
                assert_eq!(last, Ok(Read::End));
                assert!(
                    conn.in_early_data(),
                    "the request was read as if it were safe"
                );
                assert_eq!(conn.write(stream, b"early answer"), Ok(12));
                conn.finish(stream).unwrap();
            }
        });
        net.pump(CLIENT, |_, conn, event| at_client.on_event(conn, event));
        at_client.ended.contains(&stream.0) && at_server.contains(&(ConnEvent::Connected, false))
    });

    assert_eq!(request, b"early request");
    assert_eq!(
        at_server,
        [
            (
                ConnEvent::Opened {
                    stream,
                    kind: StreamKind::Bi
                },
                true
            ),
            (ConnEvent::Readable { stream }, true),
            (ConnEvent::Connected, false),
        ]
    );
    let accepted = net.accepted[SERVER][1];
    assert!(!net.conn(SERVER, accepted).in_early_data());

    // The client's early data was accepted: nothing it sent is taken back.
    assert_eq!(at_client.events[0], ConnEvent::Connected);
    assert!(
        at_client
            .events
            .iter()
            .all(|event| matches!(event, ConnEvent::Connected | ConnEvent::Readable { .. }))
    );
    assert_eq!(at_client.data[&stream.0], b"early answer");
    assert!(!net.conn(CLIENT, second).in_early_data());
}

#[test]
fn datagrams_that_are_not_quic_do_no_harm() {
    let tls = Tls::new();
    let cfg = QuicConfig {
        max_connections: 8,
        idle_timeout: Some(SEC),
        ..QuicConfig::default()
    };
    let mut net = Net::new();
    let server = net.add(QuicEndpoint::new(cfg, Some(tls.server.clone()), [7; 32]).unwrap());
    let to = net.addrs[server];
    let mut rng = Rng::new(0x5eed);
    let stranger = |rng: &mut Rng| {
        let ip = Ipv4Addr::new(192, 0, 2, rng.range(1, 6) as u8);
        SocketAddr::new(IpAddr::V4(ip), rng.range(1, 4) as u16)
    };

    // Answers to strangers wait in a queue that does not grow without end:
    // a thousand datagrams of a version nobody speaks get a few answers.
    for _ in 0..1000 {
        let mut data = vec![0u8; 1200];
        rng.fill(&mut data);
        data[0] |= 0x80;
        data[1..5].copy_from_slice(&0xface_b00c_u32.to_be_bytes());
        data[5] = 8;
        data[14] = 8;
        let peer = stranger(&mut rng);
        net.ends[server].handle_datagram(net.now, peer, None, None, &data);
    }
    let mut answers = 0;
    let mut buf = Vec::new();
    while net.ends[server].poll_transmit(net.now, &mut buf).is_some() {
        answers += 1;
        buf.clear();
    }
    assert_eq!(answers, 256);

    // The first datagrams of real clients, to be damaged below. There are
    // more clients than the server has room for.
    let mut clients = QuicEndpoint::new(QuicConfig::default(), None, [8; 32]).unwrap();
    for _ in 0..24 {
        clients
            .connect(net.now, tls.new_client(), to, "localhost")
            .unwrap();
    }
    let mut real = Vec::new();
    while clients.poll_transmit(net.now, &mut buf).is_some() {
        real.push(std::mem::take(&mut buf));
    }
    assert!(real.len() >= 24);

    let mut over = BTreeSet::new();
    let mut most = 0;
    let mut drive = |net: &mut Net| {
        net.pump(server, |handle, _, event| {
            assert!(
                !over.contains(&handle),
                "{event:?} after the connection was over"
            );
            if matches!(event, ConnEvent::Closed { .. }) {
                over.insert(handle);
            }
        });
    };
    for _ in 0..4000 {
        let mut data = vec![0u8; rng.below(1500) as usize];
        rng.fill(&mut data);
        match rng.below(8) {
            // Bytes of no meaning at all, sometimes none.
            0 => {}
            // The long header of this version of QUIC, then nonsense.
            1 if data.len() > 5 => {
                data[0] |= 0xc0;
                data[1..5].copy_from_slice(&1u32.to_be_bytes());
            }
            // The long header of some other version.
            2 if data.len() > 5 => data[0] |= 0x80,
            // What looks like a packet of a connection nobody has.
            3 if !data.is_empty() => data[0] = (data[0] & 0x7f) | 0x40,
            // More than a datagram can hold.
            4 if rng.chance(1, 20) => data.resize(70_000, 0xaa),
            // A real first datagram with some bits flipped.
            5 => {
                data = real[rng.below(real.len() as u64) as usize].clone();
                for _ in 0..rng.range(1, 8) {
                    let bit = rng.below(data.len() as u64 * 8) as usize;
                    data[bit / 8] ^= 1 << (bit % 8);
                }
            }
            // A real first datagram cut short.
            6 => {
                data = real[rng.below(real.len() as u64) as usize].clone();
                data.truncate(rng.below(data.len() as u64) as usize);
            }
            // A real first datagram with something after it, within the
            // longest datagram the endpoint takes.
            _ => {
                let mut whole = real[rng.below(real.len() as u64) as usize].clone();
                let room = usize::from(LONGEST_DATAGRAM).saturating_sub(whole.len());
                whole.extend_from_slice(&data[..data.len().min(300).min(room)]);
                data = whole;
            }
        }
        let peer = stranger(&mut rng);
        let ecn = [None, Some(0), Some(1), Some(2), Some(3), Some(200)][rng.below(6) as usize];
        let local = rng.chance(1, 2).then_some(to.ip());
        net.ends[server].handle_datagram(net.now, peer, local, ecn, &data);
        most = most.max(net.ends[server].connections());
        if rng.chance(1, 4) {
            drive(&mut net);
            net.flush();
        }
        if rng.chance(1, 10) {
            net.now += rng.range(1, 400) * MS;
            net.deliver();
        }
    }

    // The server held as many connections as it has room for, and no more.
    assert_eq!(most, 8);

    // What was begun and never carried on is given up, and nothing stays.
    net.run_for(60 * SEC, &mut drive);
    assert!(!over.is_empty(), "no connection was ever begun");
    assert_eq!(net.ends[server].connections(), 0);
    assert_eq!(net.next_wake(), None);
}

/// The first flight of a new connection from `flood`, which is never
/// carried on: what a client sends that does not wait for an answer, or
/// that gave an address that is not its own.
fn first_flight(
    flood: &mut QuicEndpoint,
    client: &std::sync::Arc<zero_rs_transport::rustls::ClientConfig>,
    now: u64,
    to: SocketAddr,
) -> Vec<Vec<u8>> {
    flood.connect(now, client.clone(), to, "localhost").unwrap();
    let mut datagrams = Vec::new();
    let mut buf = Vec::new();
    while flood.poll_transmit(now, &mut buf).is_some() {
        datagrams.push(std::mem::take(&mut buf));
    }
    assert!(!datagrams.is_empty());
    datagrams
}

/// An address of its own for each of the first 65 536 strangers.
fn stranger(i: usize) -> SocketAddr {
    let ip = Ipv4Addr::new(198, 51, (i >> 8) as u8, i as u8);
    SocketAddr::new(IpAddr::V4(ip), 40_000)
}

/// Whether a datagram is a Retry of QUIC version 1: a long header of type
/// three.
fn is_retry(datagram: &[u8]) -> bool {
    datagram.len() > 5 && datagram[0] & 0xf0 == 0xf0 && datagram[1..5] == 1u32.to_be_bytes()
}

#[test]
fn past_a_thousand_handshakes_a_new_client_proves_its_address_first() {
    let tls = Tls::new();
    let mut net = Net::pair(&tls, QuicConfig::default(), QuicConfig::default());
    let to = net.addrs[SERVER];
    let mut flood = QuicEndpoint::new(QuicConfig::default(), None, [9; 32]).unwrap();
    let client = tls.new_client();

    // A thousand handshakes begun from addresses that never answer, as a
    // flood with forged source addresses begins them, are taken in.
    for i in 0..1024 {
        for datagram in first_flight(&mut flood, &client, net.now, to) {
            net.ends[SERVER].handle_datagram(net.now, stranger(i), Some(to.ip()), None, &datagram);
        }
    }
    assert_eq!(net.ends[SERVER].connections(), 1024);
    net.take(SERVER);
    net.flush();

    // The next one is asked to prove its address, and nothing is kept for
    // it until it does. Hybrid PQ ClientHello (`X25519MLKEM768`) spans two
    // QUIC Initial datagrams, so the stateless Retry path replies with one
    // Retry packet per Initial datagram.
    let flight = first_flight(&mut flood, &client, net.now, to);
    assert!(!flight.is_empty());
    for datagram in &flight {
        net.ends[SERVER].handle_datagram(net.now, stranger(1024), Some(to.ip()), None, datagram);
    }
    assert_eq!(
        net.ends[SERVER].connections(),
        1024,
        "a client was taken in before it proved its address"
    );
    let mut answers = Vec::new();
    let mut buf = Vec::new();
    while let Some(t) = net.ends[SERVER].poll_transmit(net.now, &mut buf) {
        if t.peer == stranger(1024) {
            answers.push(buf[buf.len() - t.len..].to_vec());
        }
        buf.clear();
    }
    assert_eq!(answers.len(), 1, "{answers:?}");
    for answer in &answers {
        assert!(is_retry(answer), "{:x?}", &answer[..8]);
    }

    // A client that can answer goes through the Retry and gets in, past
    // the handshakes in progress.
    let made = net.ends[CLIENT]
        .connect(net.now, tls.client.clone(), to, "localhost")
        .unwrap();
    net.flush();
    net.now += net.latency;
    net.deliver();
    assert_eq!(net.ends[SERVER].connections(), 1024);
    let mut connected = false;
    net.run_until("the handshake through a Retry", |net| {
        net.take(SERVER);
        if let Some(conn) = net.ends[CLIENT].conn(made) {
            while let Some(event) = conn.poll_event() {
                assert_eq!(event, ConnEvent::Connected);
                connected = true;
            }
        }
        while net.ends[CLIENT].poll_ready().is_some() {}
        connected
    });
    assert_eq!(net.ends[SERVER].connections(), 1025);
}

/// What `end` has to send now, as datagrams: those to `peer` are kept, the
/// rest dropped.
fn sent_to(end: &mut QuicEndpoint, now: u64, peer: SocketAddr) -> Vec<Vec<u8>> {
    let mut datagrams = Vec::new();
    let mut buf = Vec::new();
    while let Some(t) = end.poll_transmit(now, &mut buf) {
        if t.peer == peer {
            let size = t.segment_size.unwrap_or(t.len);
            datagrams.extend(buf.chunks(size).map(<[u8]>::to_vec));
        }
        buf.clear();
    }
    datagrams
}

/// How many clients the test below sends through a Retry. The server draws
/// the ID of each Retry at random, with no look at the IDs it has in use,
/// and the client comes back to that ID. Each client it has taken in holds
/// six IDs of the server's: the one the Retry gave and five issued to it.
/// So the 6,000 Retries meet about 3 * 6,000^2 / 2^b IDs in use, for IDs
/// with `b` random bits: 6.4 for the protocol library's own 24, so a run
/// misses at least one client 998 times in 1,000, and 4e-7 for 48.
const THROUGH_A_RETRY: usize = 6_000;

#[test]
fn a_client_that_answers_its_retry_is_taken_in_however_many_connections_are_held() {
    let tls = Tls::new();
    let always = QuicConfig {
        retry_above: Some(0),
        ..QuicConfig::default()
    };
    let mut server = QuicEndpoint::new(always, Some(tls.server.clone()), [2; 32]).unwrap();
    let to = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 4433);
    server.set_local_addr(to);
    let mut clients = QuicEndpoint::new(QuicConfig::default(), None, [3; 32]).unwrap();
    let client = tls.new_client();
    let now = 5 * SEC;

    for i in 0..THROUGH_A_RETRY {
        let from = stranger(i);
        let made = clients
            .connect(now, client.clone(), to, "localhost")
            .unwrap();
        let initial = sent_to(&mut clients, now, to);
        assert!(!initial.is_empty());
        for datagram in &initial {
            server.handle_datagram(now, from, Some(to.ip()), None, datagram);
        }
        let retry = sent_to(&mut server, now, from);
        assert_eq!(
            retry.len(),
            1,
            "client {i} got {} answers for {} initial datagrams",
            retry.len(),
            initial.len()
        );
        for pkt in &retry {
            assert!(is_retry(pkt), "{:x?}", &pkt[..8]);
        }
        assert_eq!(server.connections(), i, "client {i} was taken in at once");

        // The client comes back with its token, to the ID the Retry gave.
        clients.handle_datagram(now, to, None, None, &retry[0]);
        for datagram in sent_to(&mut clients, now, to) {
            server.handle_datagram(now, from, Some(to.ip()), None, &datagram);
        }
        assert_eq!(
            server.connections(),
            i + 1,
            "client {i} answered its Retry and was not taken in"
        );

        // The server's answer is never read, so what it took in stays a
        // handshake in progress and keeps its IDs. The client is let go
        // without a word to the server.
        sent_to(&mut server, now, from);
        clients.remove(made);
        sent_to(&mut clients, now, to);
    }
}

#[test]
fn a_client_asked_for_a_retry_every_time_still_sends_early_data() {
    let tls = Tls::new();
    let always = QuicConfig {
        retry_above: Some(0),
        ..QuicConfig::default()
    };
    let mut net = Net::pair(&tls, QuicConfig::default(), always);

    // The first visit goes through a Retry and leaves the client with a
    // ticket.
    let (first, _) = establish(&mut net, &tls);
    settle(&mut net, 200 * MS);
    net.conn(CLIENT, first).close(0, b"");
    net.run_until("the first visit to end", |net| {
        net.take(CLIENT);
        net.take(SERVER);
        net.ends[CLIENT].connections() == 0 && net.ends[SERVER].connections() == 0
    });

    // On the second visit the early data is turned away with the first
    // datagram and sent again after the Retry.
    let to = net.addrs[SERVER];
    let second = net.ends[CLIENT]
        .connect(net.now, tls.client.clone(), to, "localhost")
        .unwrap();
    let conn = net.conn(CLIENT, second);
    let stream = conn.open(StreamKind::Bi).unwrap();
    assert_eq!(conn.write(stream, b"early request"), Ok(13));
    conn.finish(stream).unwrap();
    net.flush();
    net.now += net.latency;
    net.deliver();
    assert_eq!(net.ends[SERVER].connections(), 0, "no Retry was asked for");

    let mut request = Vec::new();
    let mut early = None;
    let mut at_client = Sink::default();
    net.run_until("the answer", |net| {
        net.pump(SERVER, |_, conn, event| {
            if *event == (ConnEvent::Readable { stream }) {
                early.get_or_insert(conn.in_early_data());
                let (data, last) = read_available(conn, stream);
                request.extend_from_slice(&data);
                assert_eq!(last, Ok(Read::End));
                assert_eq!(conn.write(stream, b"answer"), Ok(6));
                conn.finish(stream).unwrap();
            }
        });
        net.pump(CLIENT, |_, conn, event| at_client.on_event(conn, event));
        at_client.ended.contains(&stream.0)
    });
    assert_eq!(request, b"early request");
    assert_eq!(early, Some(true), "the request did not come as early data");
    assert_eq!(at_client.data[&stream.0], b"answer");
}

#[test]
fn a_lowered_limit_refuses_new_clients_and_keeps_the_ones_held() {
    let tls = Tls::new();
    let mut net = Net::pair(&tls, QuicConfig::default(), QuicConfig::default());
    let (held, _) = establish(&mut net, &tls);

    net.ends[SERVER].set_max_connections(1);
    let to = net.addrs[SERVER];
    let refused = net.ends[CLIENT]
        .connect(net.now, tls.client.clone(), to, "localhost")
        .unwrap();
    let mut closed = false;
    net.run_until("the refusal", |net| {
        net.take(SERVER);
        for (handle, event) in net.take(CLIENT) {
            assert_eq!(handle, refused, "{event:?}");
            assert!(matches!(event, ConnEvent::Closed { .. }), "{event:?}");
            closed = true;
        }
        closed
    });
    assert_eq!(net.ends[SERVER].connections(), 1);
    assert!(net.conn(CLIENT, held).open(StreamKind::Bi).is_ok());

    // The client side is held to its limit as well.
    net.ends[CLIENT].set_max_connections(1);
    assert!(
        net.ends[CLIENT]
            .connect(net.now, tls.client.clone(), to, "localhost")
            .is_err()
    );

    // The limit never goes past the configured one, and room comes back
    // when it is raised.
    net.ends[SERVER].set_max_connections(usize::MAX);
    net.ends[CLIENT].set_max_connections(usize::MAX);
    establish(&mut net, &tls);
    assert_eq!(net.ends[SERVER].connections(), 2);
}

#[test]
fn trailing_initial_fragment_after_refusal_does_not_leak_connection_slot() {
    let tls = Tls::new();
    let mut net = Net::pair(&tls, QuicConfig::default(), QuicConfig::default());
    let (_held, _) = establish(&mut net, &tls);

    // Fill the server to its connection limit and start a second PQ handshake
    // whose ClientHello spans multiple Initial datagrams.
    net.ends[SERVER].set_max_connections(1);
    let to = net.addrs[SERVER];
    let refused = net.ends[CLIENT]
        .connect(net.now, tls.client.clone(), to, "localhost")
        .unwrap();
    let mut flight = Vec::new();
    loop {
        let mut buf = Vec::new();
        let Some(tx) = net.ends[CLIENT].poll_transmit(net.now, &mut buf) else {
            break;
        };
        flight.push((tx, buf));
    }
    assert!(
        flight.len() >= 2,
        "expected multi-datagram PQ ClientHello, got {} datagram(s)",
        flight.len()
    );

    // Deliver only the first Initial datagram while full -> server refuses it.
    let (t0, b0) = &flight[0];
    let from = net.addrs[CLIENT];
    net.ends[SERVER].handle_datagram(net.now, from, None, t0.ecn, &b0[..t0.len]);
    assert_eq!(net.ends[SERVER].connections(), 1);

    // Free room on the server BEFORE the trailing Initial fragment(s) arrive.
    net.ends[SERVER].set_max_connections(2);
    for (t, b) in &flight[1..] {
        net.ends[SERVER].handle_datagram(net.now, from, None, t.ecn, &b[..t.len]);
    }
    assert_eq!(
        net.ends[SERVER].connections(),
        1,
        "trailing Initial fragment of an already-refused handshake must not open a zombie slot"
    );

    // Deliver the server's refusal back to the refused client attempt.
    let mut closed = false;
    net.run_until("refused handshake closes", |net| {
        net.take(SERVER);
        for (handle, event) in net.take(CLIENT) {
            assert_eq!(handle, refused, "{event:?}");
            assert!(matches!(event, ConnEvent::Closed { .. }), "{event:?}");
            closed = true;
        }
        closed
    });

    // A genuinely fresh connection immediately takes the freed slot.
    establish(&mut net, &tls);
    assert_eq!(net.ends[SERVER].connections(), 2);
}

#[test]
fn trailing_initial_fragment_after_retry_does_not_leak_connection_slot() {
    let tls = Tls::new();
    let server_cfg = QuicConfig {
        retry_above: Some(1),
        ..QuicConfig::default()
    };
    let mut net = Net::pair(&tls, QuicConfig::default(), server_cfg);
    let to = net.addrs[SERVER];
    let from = net.addrs[CLIENT];

    // Start handshake 1 and deliver its Initial flight so active handshakes == retry_above (1).
    let first = net.ends[CLIENT]
        .connect(net.now, tls.client.clone(), to, "localhost")
        .unwrap();
    for datagram in sent_to(&mut net.ends[CLIENT], net.now, to) {
        net.ends[SERVER].handle_datagram(net.now, from, None, None, &datagram);
    }
    assert_eq!(net.ends[SERVER].connections(), 1);
    let first_reply = sent_to(&mut net.ends[SERVER], net.now, from);
    assert!(!first_reply.is_empty());

    // Start handshake 2 (multi-datagram PQ ClientHello).
    let second = net.ends[CLIENT]
        .connect(net.now, tls.client.clone(), to, "localhost")
        .unwrap();
    let mut flight = Vec::new();
    loop {
        let mut buf = Vec::new();
        let Some(tx) = net.ends[CLIENT].poll_transmit(net.now, &mut buf) else {
            break;
        };
        flight.push((tx, buf));
    }
    assert!(
        flight.len() >= 2,
        "expected multi-datagram PQ ClientHello, got {} datagram(s)",
        flight.len()
    );

    // Deliver only fragment 1 while active handshakes == retry_above -> Retry emitted.
    let (t0, b0) = &flight[0];
    net.ends[SERVER].handle_datagram(net.now, from, None, t0.ecn, &b0[..t0.len]);
    let retries = sent_to(&mut net.ends[SERVER], net.now, from);
    assert_eq!(retries.len(), 1, "expected a single Retry for fragment 1");
    assert!(is_retry(&retries[0]), "{:x?}", &retries[0][..8]);
    assert_eq!(net.ends[SERVER].connections(), 1);

    // Complete handshake 1 so active handshakes drops below retry_above (0 < 1).
    for datagram in &first_reply {
        net.ends[CLIENT].handle_datagram(net.now, to, None, None, datagram);
    }
    let mut first_connected = false;
    net.run_until("first handshake completes", |net| {
        if net
            .take(CLIENT)
            .iter()
            .any(|(h, ev)| *h == first && matches!(ev, ConnEvent::Connected))
        {
            first_connected = true;
        }
        let _ = net.take(SERVER);
        first_connected
    });
    assert_eq!(net.ends[SERVER].connections(), 1);

    // Deliver trailing fragment(s) of handshake 2's pre-Retry flight -> must be ignored.
    for (t, b) in &flight[1..] {
        net.ends[SERVER].handle_datagram(net.now, from, None, t.ecn, &b[..t.len]);
    }
    assert_eq!(
        net.ends[SERVER].connections(),
        1,
        "trailing Initial fragment after Retry must not open a zombie slot"
    );

    // Deliver the Retry back to handshake 2 and confirm its validated return completes.
    net.ends[CLIENT].handle_datagram(net.now, to, None, None, &retries[0]);
    let mut second_connected = false;
    net.run_until("retried handshake completes", |net| {
        for (h, ev) in net.take(CLIENT) {
            if h == second && matches!(ev, ConnEvent::Connected) {
                second_connected = true;
            }
        }
        let _ = net.take(SERVER);
        second_connected
    });
    assert_eq!(net.ends[SERVER].connections(), 2);
}

#[test]
fn what_a_client_may_have_held_is_charged_to_the_budget_and_refused_past_it() {
    const REFUSED: u64 = 0x10b;
    let tls = Tls::new();
    let config = QuicConfig::default();
    let (each, stream) = (config.connection_memory(), config.stream_memory());
    // Room for one connection with one stream, not for a second of either.
    let budget = Budget::new(each + stream + stream / 2);
    let mut net = Net::pair(&tls, config.clone(), config);
    net.ends[SERVER].set_budget(budget.clone(), REFUSED);
    let (client, server) = establish(&mut net, &tls);
    assert_eq!(budget.used(), each);

    // The client's first stream is charged; its second is refused before
    // the server hears of it.
    let conn = net.conn(CLIENT, client);
    let kept = conn.open(StreamKind::Bi).unwrap();
    let refused = conn.open(StreamKind::Bi).unwrap();
    assert_eq!(conn.write(kept, b"kept"), Ok(4));
    assert_eq!(conn.write(refused, b"refused"), Ok(7));
    let (mut at_client, mut at_server) = (Sink::default(), Sink::default());
    net.run_until("the refusal", |net| {
        net.pump(CLIENT, |_, conn, event| at_client.on_event(conn, event));
        net.pump(SERVER, |_, conn, event| at_server.on_event(conn, event));
        let reset = at_client.reset.get(&refused.0) == Some(&REFUSED)
            || at_client.events.contains(&ConnEvent::Reset {
                stream: refused,
                code: REFUSED,
            });
        at_client.events.contains(&ConnEvent::Stopped {
            stream: refused,
            code: REFUSED,
        }) && reset
            && at_server.data.contains_key(&kept.0)
    });
    assert_eq!(at_server.opened(StreamKind::Bi), [kept.0]);
    assert_eq!(budget.used(), each + stream);
    assert_eq!(budget.refused().full, 1);

    // So is a second connection.
    let to = net.addrs[SERVER];
    let second = net.ends[CLIENT]
        .connect(net.now, tls.client.clone(), to, "localhost")
        .unwrap();
    let mut closed = false;
    net.run_until("the second connection's refusal", |net| {
        net.take(SERVER);
        for (handle, event) in net.take(CLIENT) {
            closed |= handle == second && matches!(event, ConnEvent::Closed { .. });
        }
        closed
    });
    assert_eq!(net.ends[SERVER].connections(), 1);
    assert_eq!(budget.used(), each + stream);
    assert_eq!(budget.refused().full, 2);

    // A stream's charge goes back once all its data is in, the
    // connection's once it is gone.
    net.conn(CLIENT, client).finish(kept).unwrap();
    net.run_until("the end of the stream", |net| {
        net.pump(SERVER, |_, conn, event| at_server.on_event(conn, event));
        at_server.ended.contains(&kept.0)
    });
    assert_eq!(budget.used(), each);
    net.conn(SERVER, server).close(0, b"done");
    net.run_until("the budget back", |net| {
        net.take(CLIENT);
        net.take(SERVER);
        budget.used() == 0
    });
}

#[test]
fn connection_and_stream_memory_match_dynamic_model() {
    let base = QuicConfig::default();
    assert_eq!(base.connection_memory(), 64 << 10);
    assert_eq!(base.stream_memory(), 1 << 10);

    let at_512 = QuicConfig {
        max_bidi_streams: 200,
        max_uni_streams: 112,
        ..QuicConfig::default()
    };
    assert_eq!(at_512.connection_memory(), 64 << 10);

    let past_512 = QuicConfig {
        max_bidi_streams: 256,
        max_uni_streams: 100,
        ..QuicConfig::default()
    };
    assert_eq!(past_512.connection_memory(), (64 << 10) + (612 - 512) * 32);
}

#[test]
fn small_exchanges_stay_within_the_local_quantum() {
    let tls = Tls::new();
    let config = QuicConfig::default();
    let (each, stream_mem) = (config.connection_memory(), config.stream_memory());
    let budget = Budget::new(each + stream_mem + 1024);
    let mut net = Net::pair(&tls, config.clone(), config);
    net.ends[SERVER].set_budget(budget.clone(), 0x10b);
    let (client, server) = establish(&mut net, &tls);
    assert_eq!(budget.used(), each);

    let up = pattern(8 * 1024, 3);
    let down = pattern(8 * 1024, 4);
    exchange(&mut net, client, server, &up, &down);
    assert_eq!(budget.used(), each);
    assert_eq!(budget.refused().full, 0);
}

#[test]
fn unordered_drain_holds_connection_flow_control_and_charges_dynamic_bytes() {
    let tls = Tls::new();
    let config = QuicConfig {
        stream_receive_window: 24 * 1024,
        receive_window: 24 * 1024,
        send_window: 256 * 1024,
        ..QuicConfig::default()
    };
    let (each, stream_mem) = (config.connection_memory(), config.stream_memory());
    let budget = Budget::new(4 << 20);
    let mut net = Net::pair(&tls, config.clone(), config);
    net.ends[SERVER].set_budget(budget.clone(), 0x10b);
    let (client, server) = establish(&mut net, &tls);

    // Send 1 byte (dropped) followed by as much data as the peer's MAX_DATA
    // allows while the server never calls `read()`.
    let stream = net.conn(CLIENT, client).open(StreamKind::Bi).unwrap();
    assert_eq!(net.conn(CLIENT, client).write(stream, &[0]), Ok(1));
    net.cut = true;
    net.flush();
    net.cut = false;

    let payload = pattern(128 * 1024, 9);
    let mut sent = 0usize;
    net.run_for(500 * MS, |net| {
        if sent < payload.len()
            && let Ok(n) = net.conn(CLIENT, client).write(stream, &payload[sent..])
        {
            sent += n;
        }
        net.take(CLIENT);
        // Server intentionally never reads from `stream`.
        while let Some(h) = net.ends[SERVER].poll_accept() {
            net.accepted[SERVER].push(h);
        }
        while let Some(h) = net.ends[SERVER].poll_ready() {
            if let Some(c) = net.ends[SERVER].conn(h) {
                while c.poll_event().is_some() {}
            }
        }
    });
    // The client must stay hard-capped at `receive_window` (24 KiB) even
    // though the server drained unordered into `StreamRecvBuf`.
    assert!(
        sent <= 24 * 1024,
        "client sent {sent} bytes past 24 KiB receive_window without server reading"
    );
    assert!(
        budget.used() > each + stream_mem,
        "expected dynamic charge above base, got {}",
        budget.used()
    );

    // Closing the connection releases every byte back to zero.
    net.conn(SERVER, server).close(0, b"done");
    net.run_until("budget released", |net| {
        net.take(CLIENT);
        net.take(SERVER);
        budget.used() == 0
    });
}

#[test]
fn buffered_bytes_release_and_flow_control_advances_once_read() {
    let tls = Tls::new();
    let config = QuicConfig {
        stream_receive_window: 24 * 1024,
        receive_window: 24 * 1024,
        send_window: 256 * 1024,
        ..QuicConfig::default()
    };
    let (each, stream_mem) = (config.connection_memory(), config.stream_memory());
    let budget = Budget::new(4 << 20);
    let mut net = Net::pair(&tls, config.clone(), config);
    net.ends[SERVER].set_budget(budget.clone(), 0x10b);
    let (client, server) = establish(&mut net, &tls);

    // Fill the entire 24 KiB window in order while the server pauses reading.
    let stream = net.conn(CLIENT, client).open(StreamKind::Bi).unwrap();
    let up = pattern(64 * 1024, 17);
    let mut sent = net.conn(CLIENT, client).write(stream, &up).unwrap();
    assert_eq!(sent, 24 * 1024);

    net.run_for(100 * MS, |net| {
        if let Ok(n) = net.conn(CLIENT, client).write(stream, &up[sent..]) {
            sent += n;
        }
        net.take(CLIENT);
        while let Some(h) = net.ends[SERVER].poll_accept() {
            net.accepted[SERVER].push(h);
        }
        while let Some(h) = net.ends[SERVER].poll_ready() {
            if let Some(c) = net.ends[SERVER].conn(h) {
                while c.poll_event().is_some() {}
            }
        }
    });
    assert_eq!(
        sent,
        24 * 1024,
        "MAX_DATA leaked past 24 KiB before app read"
    );
    assert!(budget.used() > each + stream_mem);

    // Now drain the stream on the server and let the rest of the 64 KiB arrive.
    let mut got = Vec::new();
    let mut finished = false;
    net.run_until("full 64 KiB transfer after server starts reading", |net| {
        if sent < up.len() {
            if let Ok(n) = net.conn(CLIENT, client).write(stream, &up[sent..]) {
                sent += n;
            }
            if sent == up.len() && !finished {
                net.conn(CLIENT, client).finish(stream).unwrap();
                finished = true;
            }
        }
        let (chunk, _) = read_available(net.conn(SERVER, server), stream);
        got.extend_from_slice(&chunk);
        net.take(CLIENT);
        net.take(SERVER);
        got.len() == up.len()
    });
    assert!(got == up);
    assert_eq!(budget.used(), each);
}

#[test]
fn adjacent_out_of_order_pieces_coalesce_and_excess_gaps_refuse_stream() {
    let tls = Tls::new();
    let config = QuicConfig {
        stream_receive_window: 256 * 1024,
        receive_window: 256 * 1024,
        send_window: 256 * 1024,
        ..QuicConfig::default()
    };
    let (each, stream_mem) = (config.connection_memory(), config.stream_memory());
    let budget = Budget::new(4 << 20);
    let mut net = Net::pair(&tls, config.clone(), config);
    net.ends[SERVER].set_budget(budget.clone(), 0x10b);
    let (client, server) = establish(&mut net, &tls);

    // Stream 1: 1,500 adjacent 1-byte pieces behind a missing byte 0 coalesce
    // into one segment well inside the 16 KiB local quantum.
    let coalesced = net.conn(CLIENT, client).open(StreamKind::Bi).unwrap();
    assert_eq!(net.conn(CLIENT, client).write(coalesced, &[0]), Ok(1));
    net.cut = true;
    net.flush();
    net.cut = false;
    for b in 1..=1500u16 {
        assert_eq!(net.conn(CLIENT, client).write(coalesced, &[b as u8]), Ok(1));
        net.flush();
        net.now += net.latency;
        net.deliver();
        net.take(SERVER);
    }
    assert_eq!(budget.used(), each + stream_mem);

    // Stream 2: 1,025 non-adjacent stride-2 gaps exceed MAX_STREAM_GAPS
    // (1,024) and cleanly refuse the offending stream while the connection
    // remains usable. Use a raw quinn-proto client with an uncapped congestion
    // window so 1,030 odd-offset 1-byte packets can be sent without waiting on
    // ACKs (mirroring quic_memory.rs).
    struct Open;
    impl quinn_proto::congestion::Controller for Open {
        fn on_congestion_event(
            &mut self,
            _: std::time::Instant,
            _: std::time::Instant,
            _: bool,
            _: u64,
        ) {
        }
        fn on_mtu_update(&mut self, _: u16) {}
        fn window(&self) -> u64 {
            1 << 40
        }
        fn clone_box(&self) -> Box<dyn quinn_proto::congestion::Controller> {
            Box::new(Open)
        }
        fn initial_window(&self) -> u64 {
            1 << 40
        }
        fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
            self
        }
    }
    impl quinn_proto::congestion::ControllerFactory for Open {
        fn build(
            self: std::sync::Arc<Self>,
            _: std::time::Instant,
            _: u16,
        ) -> Box<dyn quinn_proto::congestion::Controller> {
            Box::new(Open)
        }
    }
    let mut raw_ep = quinn_proto::Endpoint::new(
        std::sync::Arc::new(quinn_proto::EndpointConfig::default()),
        None,
        false,
        None,
    );
    let crypto = quinn_proto::crypto::rustls::QuicClientConfig::try_from(tls.new_client()).unwrap();
    let mut client_cfg = quinn_proto::ClientConfig::new(std::sync::Arc::new(crypto));
    let mut transport = quinn_proto::TransportConfig::default();
    transport.congestion_controller_factory(std::sync::Arc::new(Open));
    transport.send_window(4 << 20);
    transport.initial_rtt(std::time::Duration::from_millis(1));
    client_cfg.transport_config(std::sync::Arc::new(transport));
    let raw_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9)), 45_000);
    let server_addr = net.addrs[SERVER];
    let server_ip = server_addr.ip();
    let start_instant = std::time::Instant::now();
    let (raw_ch, mut raw_conn) = raw_ep
        .connect(start_instant, client_cfg, server_addr, "localhost")
        .unwrap();
    let mut raw_server = None;
    let mut tx_buf = Vec::new();
    let mut resp_buf = Vec::new();
    let mut raw_connected = false;
    for step in 0..20u64 {
        let inst = start_instant + std::time::Duration::from_millis(step);
        let now = net.now + step * MS;
        while let Some(tx) = raw_conn.poll_transmit(inst, 1, &mut tx_buf) {
            let data = tx_buf[..tx.size].to_vec();
            tx_buf.clear();
            net.ends[SERVER].handle_datagram(now, raw_addr, Some(server_ip), None, &data);
        }
        while let Some(h) = net.ends[SERVER].poll_accept() {
            raw_server = Some(h);
        }
        while let Some(tx) = net.ends[SERVER].poll_transmit(now, &mut tx_buf) {
            let data = tx_buf[tx_buf.len() - tx.len..].to_vec();
            tx_buf.clear();
            resp_buf.clear();
            if let Some(quinn_proto::DatagramEvent::ConnectionEvent(_, ev)) = raw_ep.handle(
                inst,
                server_addr,
                None,
                None,
                bytes::BytesMut::from(&data[..]),
                &mut resp_buf,
            ) {
                raw_conn.handle_event(ev);
            }
            while let Some(ev) = raw_conn.poll_endpoint_events() {
                if let Some(ev) = raw_ep.handle_event(raw_ch, ev) {
                    raw_conn.handle_event(ev);
                }
            }
        }
        while let Some(ev) = raw_conn.poll() {
            if matches!(ev, quinn_proto::Event::Connected) {
                raw_connected = true;
            }
        }
        net.take(SERVER);
        if raw_connected
            && let Some(h) = raw_server
            && net.ends[SERVER].conn(h).is_some_and(|c| c.is_established())
        {
            net.now = now;
            break;
        }
    }
    assert!(raw_connected);
    let raw_server = raw_server.unwrap();
    assert!(net.ends[SERVER].conn(raw_server).unwrap().is_established());
    let gapped = raw_conn.streams().open(quinn_proto::Dir::Bi).unwrap();
    let mut inst = start_instant + std::time::Duration::from_millis(50);
    let gapped_id = zr_gateway::StreamId(u64::from(gapped));
    let mut saw_reset = false;
    let mut sent_gaps = 0usize;
    for _ in 0..1_030 {
        inst += std::time::Duration::from_millis(1);
        if raw_conn.send_stream(gapped).write(&[0]).is_err() {
            break;
        }
        while raw_conn.poll_transmit(inst, 1, &mut tx_buf).is_some() {
            tx_buf.clear();
        }
        if raw_conn.send_stream(gapped).write(&[1]).is_err() {
            break;
        }
        while let Some(tx) = raw_conn.poll_transmit(inst, 1, &mut tx_buf) {
            let data = tx_buf[..tx.size].to_vec();
            tx_buf.clear();
            sent_gaps += 1;
            net.ends[SERVER].handle_datagram(net.now, raw_addr, Some(server_ip), None, &data);
        }
        for (h, ev) in net.take(SERVER) {
            if h == raw_server
                && ev
                    == (ConnEvent::Reset {
                        stream: gapped_id,
                        code: 0x10b,
                    })
            {
                saw_reset = true;
            }
        }
        while net.ends[SERVER]
            .poll_transmit(net.now, &mut tx_buf)
            .is_some()
        {
            tx_buf.clear();
        }
    }
    assert!(
        saw_reset,
        "expected Reset(0x10b) after > 1,024 gaps (sent_gaps={sent_gaps})"
    );
    assert_eq!(
        net.conn(SERVER, raw_server).read(gapped_id, &mut [0; 8]),
        Err(StreamError::Unknown)
    );

    // Original connection stays healthy for a subsequent stream.
    exchange(&mut net, client, server, b"still", b"alive");
}

#[test]
fn excess_crypto_frames_are_charged_and_refused_past_budget() {
    let tls = Tls::new();
    let config = QuicConfig::default();
    let each = config.connection_memory();
    // Room for the connection plus a handful of excess CRYPTO frames, far less
    // than 2,000 frames (which would charge ~560 KiB).
    let budget = Budget::new(each + 64 * 1024);
    let mut server = QuicEndpoint::new(config, Some(tls.server.clone()), [7; 32]).unwrap();
    let to: SocketAddr = "10.0.0.2:4433".parse().unwrap();
    let from: SocketAddr = "10.0.0.1:40000".parse().unwrap();
    server.set_local_addr(to);
    server.set_budget(budget.clone(), 0x10b);

    let dcid = 0x0102_0304_0506_0708_u64.to_be_bytes();
    let scid = 0x1112_1314_1516_1718_u64.to_be_bytes();
    let suite =
        zero_rs_transport::rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()
            .and_then(|s| s.quic_suite())
            .unwrap();
    let keys = suite
        .keys(
            &dcid,
            zero_rs_transport::rustls::Side::Client,
            zero_rs_transport::rustls::quic::Version::V1,
        )
        .local;
    let initial = |pn: u64, frames: &[u8], pad_to: usize| {
        let mut out = Vec::with_capacity(1472);
        let len = 4 + frames.len() + 16;
        out.push(0xc3);
        out.extend_from_slice(&1u32.to_be_bytes());
        out.push(8);
        out.extend_from_slice(&dcid);
        out.push(8);
        out.extend_from_slice(&scid);
        out.push(0);
        out.extend_from_slice(&(0x4000 | len as u16).to_be_bytes());
        let at = out.len();
        out.extend_from_slice(&(pn as u32).to_be_bytes());
        let payload = out.len();
        out.extend_from_slice(frames);
        let (head, body) = out.split_at_mut(payload);
        let tag = keys.packet.encrypt_in_place(pn, head, body).unwrap();
        out.extend_from_slice(tag.as_ref());
        let sample = out[at + 4..at + 20].to_vec();
        let (head, number) = out.split_at_mut(at);
        keys.header
            .encrypt_in_place(&sample, &mut head[0], &mut number[..4])
            .unwrap();
        if out.len() < pad_to {
            out.resize(pad_to, 0);
        }
        out
    };

    let now = 5 * SEC;
    server.handle_datagram(now, from, Some(to.ip()), None, &initial(0, &[0x01], 1200));
    assert_eq!(server.connections(), 1);
    assert_eq!(budget.used(), each);

    let mut grew = false;
    let mut refused = false;
    for offset in 1..=600u16 {
        let at = 0x4000 | offset;
        let [hi, lo] = at.to_be_bytes();
        let pkt = initial(u64::from(offset), &[0x06, hi, lo, 0x01, 0x16], 1200);
        server.handle_datagram(now, from, Some(to.ip()), None, &pkt);
        if budget.used() > each {
            grew = true;
        }
        if budget.refused().full > 0 {
            refused = true;
            break;
        }
    }
    assert!(grew, "excess CRYPTO frames never grew dynamic charge");
    assert!(refused, "excess CRYPTO frames never tripped budget refusal");
    assert!(budget.used() <= each + 64 * 1024);
}

#[test]
fn outbound_send_unacked_is_charged_and_released_on_finish_or_reset() {
    let tls = Tls::new();
    let config = QuicConfig {
        receive_window: 256 * 1024,
        stream_receive_window: 256 * 1024,
        send_window: 256 * 1024,
        ..QuicConfig::default()
    };
    let (each, stream_mem) = (config.connection_memory(), config.stream_memory());
    // Room for connection + 1 stream + 16 KiB quantum + 32 KiB extra outbound.
    let budget = Budget::new(each + stream_mem + 32 * 1024);
    let mut net = Net::pair(&tls, config.clone(), config);
    net.ends[SERVER].set_budget(budget.clone(), 0x10b);
    let (client, server) = establish(&mut net, &tls);

    let stream = net.conn(CLIENT, client).open(StreamKind::Bi).unwrap();
    assert_eq!(net.conn(CLIENT, client).write(stream, b"go"), Ok(2));
    net.run_until("server sees and reads stream", |net| {
        let mut saw = false;
        net.pump(SERVER, |_, conn, event| {
            if matches!(event, ConnEvent::Opened { .. } | ConnEvent::Readable { .. }) {
                let _ = read_available(conn, stream);
                saw = true;
            }
        });
        saw
    });
    assert_eq!(budget.used(), each + stream_mem);

    // Cut the wire so the server's write remains unacknowledged.
    net.cut = true;
    let payload = vec![b'z'; 96 * 1024];
    let first = net.conn(SERVER, server).write(stream, &payload).unwrap();
    assert_eq!(first, 48 * 1024);
    assert_eq!(budget.used(), each + stream_mem + 32 * 1024);
    // Additional write with budget full returns Ok(0) and marks waiting.
    assert_eq!(net.conn(SERVER, server).write(stream, b"more"), Ok(0));
    assert!(budget.refused().full >= 1);

    // Resetting the send half frees send_unacked and shrinks dynamic charge.
    net.conn(SERVER, server).reset(stream, 1);
    assert_eq!(budget.used(), each + stream_mem);
    // Stop receiving on stream 1 so its stream charge returns too.
    net.conn(SERVER, server).stop(stream, 0);
    assert_eq!(budget.used(), each);

    // Restoring the wire and finishing releases cleanly back to zero on close.
    net.cut = false;
    let second = net.conn(CLIENT, client).open(StreamKind::Bi).unwrap();
    assert_eq!(net.conn(CLIENT, client).write(second, b"ok"), Ok(2));
    net.conn(CLIENT, client).finish(second).unwrap();
    let mut at_server = Sink::default();
    net.run_until("second stream opened", |net| {
        net.pump(SERVER, |_, conn, event| at_server.on_event(conn, event));
        at_server.ended.contains(&second.0)
    });
    let reply = vec![b'r'; 40 * 1024];
    assert_eq!(
        net.conn(SERVER, server).write(second, &reply),
        Ok(reply.len())
    );
    net.conn(SERVER, server).finish(second).unwrap();
    assert!(budget.used() > each);
    let mut at_client = Sink::default();
    net.run_until("server sees Finished ACK", |net| {
        net.pump(CLIENT, |_, conn, event| at_client.on_event(conn, event));
        net.take(SERVER);
        at_client.ended.contains(&second.0) && budget.used() == each
    });
}

#[test]
fn five_thousand_single_stream_clients_fit_in_384_mib_budget() {
    let tls = Tls::new();
    let cfg = QuicConfig {
        receive_window: 256 * 1024,
        send_window: 256 * 1024,
        max_bidi_streams: 32,
        max_uni_streams: 8,
        retry_above: None,
        ..QuicConfig::default()
    };
    let budget = Budget::with_reserve(1 << 30, 256 << 20).share(384 << 20);
    let mut server = QuicEndpoint::new(cfg.clone(), Some(tls.server.clone()), [1; 32]).unwrap();
    let server_addr: SocketAddr = "10.0.0.2:4433".parse().unwrap();
    server.set_local_addr(server_addr);
    server.set_budget(budget.clone(), 0x10b);
    let mut client = QuicEndpoint::new(cfg.clone(), None, [2; 32]).unwrap();

    const CLIENTS: usize = 5_000;
    let mut now = 5 * SEC;
    let mut buf = Vec::new();
    for i in 0..CLIENTS {
        let from = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(10, 1, (i >> 8) as u8, i as u8)),
            40_000,
        );
        let ch = client
            .connect(now, tls.client.clone(), server_addr, "localhost")
            .unwrap();
        for _ in 0..8 {
            while let Some(tx) = client.poll_transmit(now, &mut buf) {
                let data = buf[buf.len() - tx.len..].to_vec();
                buf.clear();
                server.handle_datagram(now, from, Some(server_addr.ip()), tx.ecn, &data);
            }
            while server.poll_accept().is_some() {}
            while let Some(tx) = server.poll_transmit(now, &mut buf) {
                let data = buf[buf.len() - tx.len..].to_vec();
                buf.clear();
                client.handle_datagram(now, server_addr, None, tx.ecn, &data);
            }
            while let Some(h) = client.poll_ready() {
                if let Some(c) = client.conn(h) {
                    while c.poll_event().is_some() {}
                }
            }
            while let Some(h) = server.poll_ready() {
                if let Some(s) = server.conn(h) {
                    while s.poll_event().is_some() {}
                }
            }
            now += 1_000;
        }
        if let Some(c) = client.conn(ch) {
            for _ in 0..3 {
                let s = c.open(StreamKind::Uni).unwrap();
                let _ = c.write(s, &[0x00]);
            }
            let b = c.open(StreamKind::Bi).unwrap();
            let _ = c.write(b, &[0x01]);
        }
        while let Some(tx) = client.poll_transmit(now, &mut buf) {
            let data = buf[buf.len() - tx.len..].to_vec();
            buf.clear();
            server.handle_datagram(now, from, Some(server_addr.ip()), tx.ecn, &data);
        }
        while let Some(h) = server.poll_ready() {
            if let Some(s) = server.conn(h) {
                while s.poll_event().is_some() {}
            }
        }
        client.remove(ch);
        while client.poll_transmit(now, &mut buf).is_some() {
            buf.clear();
        }
    }
    assert_eq!(server.connections(), CLIENTS);
    assert_eq!(budget.refused().full, 0);
    assert_eq!(
        budget.used(),
        CLIENTS * (cfg.connection_memory() + 4 * cfg.stream_memory())
    );
}
