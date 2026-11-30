//! Plain TCP links joined in memory.

mod common;

use common::{READABLE, Receiver, Sender, WRITABLE, Wire, events, pattern, read_available};
use zero_rs_transport::{ByteLink, LinkLimits, TcpLink};
use zr_base::Rng;
use zr_gateway::{
    CloseReason, ConnEvent, ConnInfo, Connection, Read, StreamError, StreamId, StreamKind,
};

const S: StreamId = StreamId::SINGLE;

fn pair(limits: LinkLimits) -> (TcpLink, TcpLink) {
    (
        TcpLink::with_limits(ConnInfo::memory(1), limits),
        TcpLink::with_limits(ConnInfo::memory(2), limits),
    )
}

#[test]
fn bytes_cross_in_both_directions() {
    let (mut client, mut server) = pair(LinkLimits::default());
    let mut wire = Wire::new();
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
    assert_eq!(wire.moved, [4, 4]);
}

#[test]
fn a_write_larger_than_the_send_buffer_goes_through_in_pieces() {
    let (mut client, mut server) = pair(LinkLimits::default());
    let mut wire = Wire::new();
    let data = pattern(1024 * 1024, 11);

    // The first write takes exactly what the send buffer holds.
    let first = client.write(S, &data).unwrap();
    assert_eq!(first, LinkLimits::DEFAULT);
    assert_eq!(client.write(S, &data[first..]), Ok(0));
    assert!(events(&mut client).is_empty());

    // Draining it reports writable once; then the rest goes the same way.
    let mut sender = Sender::new(S, data[first..].to_vec(), false);
    sender.pump(&mut client);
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
        wire.run(&mut client, &mut server);
        for event in events(&mut client) {
            assert_eq!(event, WRITABLE);
            sender.on_event(&mut client, &event);
        }
        for event in events(&mut server) {
            receiver.on_event(&mut server, &event);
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

#[test]
fn a_reader_that_stops_reading_pauses_the_socket_and_then_the_writer() {
    let limits = LinkLimits {
        recv: 32 * 1024,
        send: 16 * 1024,
    };
    let (mut client, mut server) = pair(limits);
    let mut wire = Wire::new();
    let data = pattern(600 * 1024, 12);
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
    // What is held is bounded: the server's receive buffer, one chunk past
    // its pause mark, and the client's send buffer.
    assert!(
        sender.sent() <= limits.recv + wire.chunk + limits.send,
        "{} held",
        sender.sent()
    );
    assert!(sender.sent() >= limits.recv + limits.send);
    assert_eq!(client.write(S, b"more"), Ok(0));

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
    assert!(client.wants_write_shutdown());
    assert!(!client.wants_shutdown());
}

#[test]
fn half_close_still_lets_the_other_side_answer() {
    let (mut client, mut server) = pair(LinkLimits::default());
    let mut wire = Wire::new();
    assert_eq!(client.write(S, b"request"), Ok(7));
    assert_eq!(client.finish(S), Ok(()));
    assert_eq!(client.write(S, b"more"), Err(StreamError::Finished));
    wire.run(&mut client, &mut server);

    assert_eq!(events(&mut server), vec![READABLE]);
    assert_eq!(
        read_available(&mut server, S),
        (b"request".to_vec(), Ok(Read::End))
    );
    assert!(!server.wants_shutdown());
    assert_eq!(server.write(S, b"response"), Ok(8));
    assert_eq!(server.finish(S), Ok(()));
    wire.run(&mut client, &mut server);

    assert_eq!(events(&mut client), vec![READABLE]);
    assert_eq!(
        read_available(&mut client, S),
        (b"response".to_vec(), Ok(Read::End))
    );
    // Both directions ended: both sockets can go, and nobody was told the
    // connection closed, because nobody closed it.
    assert!(client.wants_shutdown());
    assert!(server.wants_shutdown());
    assert!(events(&mut client).is_empty());
    assert!(events(&mut server).is_empty());
}

#[test]
fn close_delivers_what_was_written_and_ends_the_peers_stream() {
    let (mut client, mut server) = pair(LinkLimits::default());
    let mut wire = Wire::new();
    assert_eq!(client.write(S, b"last words"), Ok(10));
    client.close(0, b"done");
    assert_eq!(
        events(&mut client),
        vec![ConnEvent::Closed {
            reason: CloseReason::Local
        }]
    );
    assert!(!client.wants_shutdown());
    wire.run(&mut client, &mut server);
    assert!(client.wants_shutdown());

    assert_eq!(events(&mut server), vec![READABLE]);
    assert_eq!(
        read_available(&mut server, S),
        (b"last words".to_vec(), Ok(Read::End))
    );
    // The server's answer has nowhere to go; a real socket would report a
    // reset, which the event loop passes on.
    server.fail("connection reset by peer");
    assert_eq!(
        events(&mut server),
        vec![ConnEvent::Closed {
            reason: CloseReason::Failed("connection reset by peer".into())
        }]
    );
    assert!(server.wants_shutdown());
    assert_eq!(server.write(S, b"late"), Err(StreamError::Closed));
}

#[test]
fn events_are_reported_once_until_the_reader_or_writer_catches_up() {
    let limits = LinkLimits {
        recv: 1024,
        send: 8,
    };
    let (mut client, mut server) = pair(limits);
    let mut wire = Wire::new();

    assert_eq!(client.write(S, b"0123456789"), Ok(8));
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut client), vec![WRITABLE]);
    assert_eq!(events(&mut server), vec![READABLE]);

    // More data and more room raise nothing while the first reports stand.
    assert_eq!(client.write(S, b"89"), Ok(2));
    wire.run(&mut client, &mut server);
    assert!(events(&mut client).is_empty());
    assert!(events(&mut server).is_empty());

    let mut buf = [0u8; 4];
    assert_eq!(server.read(S, &mut buf), Ok(Read::Data(4)));
    assert_eq!(client.write(S, b"abc"), Ok(3));
    wire.run(&mut client, &mut server);
    assert!(events(&mut server).is_empty());

    assert_eq!(
        read_available(&mut server, S),
        (b"456789abc".to_vec(), Ok(Read::Blocked))
    );
    assert_eq!(client.write(S, b"d"), Ok(1));
    wire.run(&mut client, &mut server);
    assert_eq!(events(&mut server), vec![READABLE]);
    assert!(events(&mut client).is_empty());
}

#[test]
fn a_single_stream_cannot_open_more_and_knows_only_stream_zero() {
    let (mut client, _server) = pair(LinkLimits::default());
    assert_eq!(client.open(StreamKind::Bi), Err(StreamError::Unsupported));
    assert_eq!(client.open(StreamKind::Uni), Err(StreamError::Unsupported));
    assert_eq!(client.write(StreamId(4), b"x"), Err(StreamError::Unknown));
    assert_eq!(
        client.read(StreamId(1), &mut [0u8; 4]),
        Err(StreamError::Unknown)
    );
    assert_eq!(client.finish(StreamId(2)), Err(StreamError::Unknown));
    client.stop(S, 5);
    assert_eq!(
        events(&mut client),
        vec![ConnEvent::Closed {
            reason: CloseReason::Local
        }]
    );
    assert_eq!(client.open(StreamKind::Bi), Err(StreamError::Closed));
}

/// Checks what must hold whatever was done to a link.
fn check_bounds(link: &TcpLink, limits: LinkLimits, held_output: usize) {
    assert!(
        held_output <= limits.send.max(1),
        "{held_output} bytes of output held"
    );
    if link.wants_shutdown() {
        assert!(!link.has_output());
    }
}

#[test]
fn random_calls_never_panic_and_never_hold_more_than_the_limits() {
    for seed in 0..200u64 {
        let mut rng = Rng::new(0x7c9 + seed);
        let limits = LinkLimits {
            recv: rng.below(4096) as usize,
            send: rng.below(4096) as usize,
        };
        let mut link = TcpLink::with_limits(ConnInfo::memory(seed), limits);
        let mut held_output = 0usize;
        let mut closed_seen = false;
        let mut chunk = vec![0u8; 100 * 1024];
        for _ in 0..400 {
            match rng.below(12) {
                0..=2 => {
                    let n = rng.below(3000) as usize;
                    rng.fill(&mut chunk[..n]);
                    link.feed(&chunk[..n], rng.next_u64());
                }
                3 => {
                    // A feed far past any limit.
                    let n = rng.range(60 * 1024, 100 * 1024) as usize;
                    link.feed(&chunk[..n], 0);
                }
                4 | 5 => {
                    let n = rng.below(5000) as usize;
                    let stream = StreamId(rng.below(2) * 4);
                    if let Ok(taken) = link.write(stream, &chunk[..n]) {
                        assert!(taken <= n);
                        held_output += taken;
                    }
                }
                6 | 7 => {
                    let mut buf = vec![0u8; rng.below(3000) as usize];
                    let stream = StreamId(rng.below(2) * 4);
                    if let Ok(Read::Data(n)) = link.read(stream, &mut buf) {
                        assert!(n > 0 && n <= buf.len());
                    }
                }
                8 => {
                    let mut out = Vec::new();
                    let max = rng.below(6000) as usize;
                    let n = link.take_output(&mut out, max);
                    assert_eq!(n, out.len());
                    assert!(n <= max);
                    held_output -= n;
                }
                9 => match rng.below(6) {
                    0 => link.feed_eof(),
                    1 => link.fail("broken pipe"),
                    2 => link.close(rng.below(3), b"bye"),
                    3 => link.reset(S, 1),
                    4 => link.stop(S, 2),
                    _ => {
                        let _ = link.finish(S);
                    }
                },
                10 => {
                    let _ = link.open(StreamKind::Bi);
                }
                _ => {
                    for event in events(&mut link) {
                        assert!(!closed_seen, "an event after the close: {event:?}");
                        closed_seen = matches!(event, ConnEvent::Closed { .. });
                    }
                }
            }
            if !link.has_output() {
                held_output = 0;
            }
            check_bounds(&link, limits, held_output);
        }
    }
}
