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
use zero_rs_transport::{QuicConfig, QuicEndpoint};
use zr_base::Rng;
use zr_gateway::{CloseReason, ConnEvent, Connection, Read, StreamError, StreamKind, Transport};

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
            // A real first datagram with something after it.
            _ => {
                let mut whole = real[rng.below(real.len() as u64) as usize].clone();
                whole.extend_from_slice(&data[..data.len().min(300)]);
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
