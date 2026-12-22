//! Tests of client-side promise negotiation, kept `Replicated` answers,
//! incarnation-change loss events, `wait_durable`, `boundaries`, and
//! `PositionLost` / `NotCaughtUp` errors.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use zero_rs_client::{
    Client, ClientConfig, ClientError, ClientEvent, Incarnation, Kind, Lsn, Mark, Message,
    Outbound, OutboundExt, Place, Position, Promise, Promised, Refusal, RefusalCode, Reply,
};
use zr_gateway::codec::{decode_message_promised, encode_promised};
use zr_wire::PREFACE;
use zr_wire::frame::{
    self, CAP_PROMISE, CAPABILITIES, ClientHello, MESSAGE, OUTBOUND, PING, ServerHello,
};

fn read_frame(stream: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 4];
    match stream.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return None,
        Err(error) => panic!("read frame header: {error}"),
    }
    let len = u32::from_le_bytes(hdr) as usize;
    assert!(len >= 1, "zero-length frame");
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).unwrap();
    let kind = body[0];
    let payload = body.split_off(1);
    Some((kind, payload))
}

fn read_message(stream: &mut TcpStream) -> Option<Message> {
    let (kind, payload) = read_frame(stream)?;
    assert_eq!(kind, MESSAGE, "expected MESSAGE frame, got {kind}");
    Some(decode_message_promised(&Bytes::from(payload)).expect("valid gateway message"))
}

fn write_promised(stream: &mut TcpStream, outbound: &Outbound) {
    let mut body = Vec::new();
    encode_promised(outbound, &mut body);
    let len = u32::try_from(1 + body.len()).expect("frame fits u32");
    stream.write_all(&len.to_le_bytes()).unwrap();
    stream.write_all(&[OUTBOUND]).unwrap();
    stream.write_all(&body).unwrap();
    stream.flush().unwrap();
}

fn accept_hello(stream: &mut TcpStream, capabilities: u32) -> ClientHello {
    let mut preface = [0u8; 4];
    stream.read_exact(&mut preface).unwrap();
    assert_eq!(preface, PREFACE);
    let (kind, body) = read_frame(stream).expect("client hello");
    assert_eq!(kind, PING);
    let hello = ClientHello::parse(&body).expect("valid client hello");
    let mut server_hello = ServerHello::new();
    server_hello.capabilities = capabilities;
    let mut out = Vec::new();
    frame::put_server_hello(&mut out, &server_hello).unwrap();
    stream.write_all(&out).unwrap();
    stream.flush().unwrap();
    hello
}

fn promised_accepted(request: u64, lsn: u64, incarnation: u32, durable_through: u64) -> Outbound {
    Outbound {
        request,
        reply: Reply::Accepted {
            position: Position {
                partition: 0,
                lsn: Lsn(lsn),
            },
            body: Bytes::from_static(b"ok"),
        },
        promised: Some(Promised {
            incarnation,
            durable_through: Lsn(durable_through),
        }),
    }
}

fn promised_answer(request: u64, lsn: u64, incarnation: u32, durable_through: u64) -> Outbound {
    Outbound {
        request,
        reply: Reply::Answer {
            position: Position {
                partition: 0,
                lsn: Lsn(lsn),
            },
            body: Bytes::from_static(b"val"),
        },
        promised: Some(Promised {
            incarnation,
            durable_through: Lsn(durable_through),
        }),
    }
}

fn refusal_of(
    code: RefusalCode,
    retry_after_ms: u32,
    incarnation: Option<u32>,
    boundary: Option<Lsn>,
    detail: &str,
) -> Refusal {
    let mut refusal = Refusal::new(code, detail);
    refusal.retry_after_ms = retry_after_ms;
    refusal.incarnation = incarnation;
    refusal.boundary = boundary;
    refusal
}

#[test]
fn client_hello_advertises_cap_promise() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut s1, _) = listener.accept().unwrap();
        let h1 = accept_hello(&mut s1, CAPABILITIES | CAP_PROMISE);
        assert_ne!(h1.capabilities & CAP_PROMISE, 0);

        let (mut s2, _) = listener.accept().unwrap();
        let h2 = accept_hello(&mut s2, CAPABILITIES & !CAP_PROMISE);
        assert_ne!(h2.capabilities & CAP_PROMISE, 0);
    });

    let c1 = Client::connect(addr).unwrap();
    assert!(c1.supports_promises());
    drop(c1);

    let c2 = Client::connect(addr).unwrap();
    assert!(!c2.supports_promises());
    drop(c2);

    server.join().unwrap();
}

#[test]
fn the_client_reports_every_replicated_answer_above_the_boundary_as_lost_and_no_other() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let boundary_calls = Arc::new(AtomicUsize::new(0));
    let calls_srv = Arc::clone(&boundary_calls);

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accept_hello(&mut stream, CAPABILITIES | CAP_PROMISE);

        // 1. Durable command at LSN 1 (durable_through = 1) -> not kept.
        let m1 = read_message(&mut stream).unwrap();
        assert_eq!(m1.promise, None);
        write_promised(&mut stream, &promised_accepted(m1.request, 1, 0, 1));

        // 2. Replicated commands at LSNs 2 (<= H_0), 3 (== H_0), 4 (> H_0), 6 (> H_0).
        for lsn in [2u64, 3, 4, 6] {
            let m = read_message(&mut stream).unwrap();
            assert_eq!(m.promise, Some(Promise::Replicated));
            write_promised(&mut stream, &promised_accepted(m.request, lsn, 0, 1));
        }

        // 3. Opt-in memory-point query answers: LSN 1 (durable, not kept) and LSN 5 (> H_0, kept).
        let q1 = read_message(&mut stream).unwrap();
        assert_eq!(q1.promise, Some(Promise::Replicated));
        write_promised(&mut stream, &promised_answer(q1.request, 1, 0, 1));
        let q2 = read_message(&mut stream).unwrap();
        assert_eq!(q2.promise, Some(Promise::Replicated));
        write_promised(&mut stream, &promised_answer(q2.request, 5, 0, 1));

        // 4. First reply in incarnation 1 triggers exactly one boundaries call.
        let m_inc1 = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m_inc1.request, 4, 1, 4));

        let b_req = read_message(&mut stream).unwrap();
        assert_eq!(b_req.kind, Kind::Boundaries);
        assert_eq!(b_req.after_incarnation, None);
        assert_eq!(b_req.key.as_ref(), b"k0");
        calls_srv.fetch_add(1, Ordering::SeqCst);
        write_promised(
            &mut stream,
            &Outbound::new(
                b_req.request,
                Reply::Boundaries {
                    boundaries: vec![(0, Lsn(3))],
                },
            ),
        );

        // 5. Second reply in incarnation 1 must NOT trigger another boundaries call.
        let m_inc1_b = read_message(&mut stream).unwrap();
        assert_eq!(m_inc1_b.kind, Kind::Command);
        write_promised(&mut stream, &promised_accepted(m_inc1_b.request, 5, 1, 5));
    });

    let mut client = Client::connect(addr).unwrap();
    let r1 = client
        .call_with(Message::command(0, "op", "k0", ""), Promise::Durable)
        .unwrap();
    assert_eq!(r1.promise(), Some(Promise::Durable));
    assert_eq!(r1.incarnation(), Some(0));
    assert_eq!(client.kept_answers(), 0);

    for _ in [2u64, 3, 4, 6] {
        let r = client
            .call_with(Message::command(0, "op", "k0", ""), Promise::Replicated)
            .unwrap();
        assert_eq!(r.promise(), Some(Promise::Replicated));
        assert_eq!(r.incarnation(), Some(0));
        assert_eq!(r.durable_through(), Some(Lsn(1)));
    }
    assert_eq!(client.kept_answers(), 4);

    let qa = client
        .call_with(Message::query(0, "get", "k0", ""), Promise::Replicated)
        .unwrap();
    assert_eq!(qa.promise(), Some(Promise::Durable));
    assert_eq!(client.kept_answers(), 4);

    let qb = client
        .call_with(Message::query(0, "get", "k0", ""), Promise::Replicated)
        .unwrap();
    assert_eq!(qb.promise(), Some(Promise::Replicated));
    assert_eq!(client.kept_answers(), 5);
    assert!(client.poll_event().is_none());

    // Reply in incarnation 1 resolves boundaries once and preserves last_request.
    let id_inc1 = client
        .send_with(Message::command(0, "op", "k0", ""), Promise::Durable)
        .unwrap();
    let out_inc1 = client.recv().unwrap();
    assert_eq!(out_inc1.request, id_inc1);
    assert_eq!(out_inc1.incarnation(), Some(1));
    assert_eq!(out_inc1.durable_through(), Some(Lsn(4)));
    assert_eq!(client.last_request(), id_inc1);
    assert_eq!(boundary_calls.load(Ordering::SeqCst), 1);
    assert_eq!(client.kept_answers(), 0);

    let events = client.take_events();
    assert_eq!(
        events,
        vec![
            ClientEvent::Lost {
                incarnation: 0,
                boundary: Lsn(3),
                lsn: Lsn(4),
            },
            ClientEvent::Lost {
                incarnation: 0,
                boundary: Lsn(3),
                lsn: Lsn(5),
            },
            ClientEvent::Lost {
                incarnation: 0,
                boundary: Lsn(3),
                lsn: Lsn(6),
            },
        ]
    );

    let r_next = client
        .call_with(Message::command(0, "op", "k0", ""), Promise::Durable)
        .unwrap();
    assert_eq!(r_next.incarnation(), Some(1));
    assert_eq!(boundary_calls.load(Ordering::SeqCst), 1);
    assert!(client.take_events().is_empty());

    drop(client);
    server.join().unwrap();
}

#[test]
fn multi_incarnation_jump_checks_each_kept_answer_against_its_own_boundary() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accept_hello(&mut stream, CAPABILITIES | CAP_PROMISE);

        // Kept in inc 0: LSN 2 (kept, <= 2) and LSN 4 (lost, > 2).
        for lsn in [2u64, 4] {
            let m = read_message(&mut stream).unwrap();
            write_promised(&mut stream, &promised_accepted(m.request, lsn, 0, 1));
        }

        // Send a replicated reply in inc 1 (LSN 5, durable_through 3): resolves inc 0 first.
        let m1 = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m1.request, 5, 1, 3));
        let b1 = read_message(&mut stream).unwrap();
        assert_eq!(b1.kind, Kind::Boundaries);
        assert_eq!(b1.after_incarnation, None);
        write_promised(
            &mut stream,
            &Outbound::new(
                b1.request,
                Reply::Boundaries {
                    boundaries: vec![(0, Lsn(2))],
                },
            ),
        );

        // Another kept reply in inc 1 at LSN 7 (lost above H_1 = 6).
        let m2 = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m2.request, 7, 1, 3));

        // Jump straight to inc 3; client requests since = Some(0).
        let m3 = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m3.request, 9, 3, 9));
        let b2 = read_message(&mut stream).unwrap();
        assert_eq!(b2.kind, Kind::Boundaries);
        assert_eq!(b2.after_incarnation, Some(0));
        write_promised(
            &mut stream,
            &Outbound::new(
                b2.request,
                Reply::Boundaries {
                    boundaries: vec![(1, Lsn(6)), (2, Lsn(8))],
                },
            ),
        );
    });

    let mut client = Client::connect(addr).unwrap();
    for _ in 0..2 {
        client
            .call_with(Message::command(0, "op", "k", ""), Promise::Replicated)
            .unwrap();
    }
    assert_eq!(client.kept_answers(), 2);

    // Inc 1 reply keeps LSN 5 (durable_through = 3) and resolves inc 0.
    client
        .call_with(Message::command(0, "op", "k", ""), Promise::Replicated)
        .unwrap();
    assert_eq!(client.kept_answers(), 1);
    assert_eq!(
        client.take_events(),
        vec![ClientEvent::Lost {
            incarnation: 0,
            boundary: Lsn(2),
            lsn: Lsn(4),
        }]
    );

    client
        .call_with(Message::command(0, "op", "k", ""), Promise::Replicated)
        .unwrap();
    assert_eq!(client.kept_answers(), 2);

    // Jump to inc 3 resolves inc 1 against H_1 = 6 (LSN 5 kept, LSN 7 lost).
    client
        .call_with(Message::command(0, "op", "k", ""), Promise::Durable)
        .unwrap();
    assert_eq!(client.kept_answers(), 0);
    assert_eq!(
        client.take_events(),
        vec![ClientEvent::Lost {
            incarnation: 1,
            boundary: Lsn(6),
            lsn: Lsn(7),
        }]
    );

    drop(client);
    server.join().unwrap();
}

#[test]
fn the_client_forgets_a_replicated_answer_once_the_durable_point_passes_it() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accept_hello(&mut stream, CAPABILITIES | CAP_PROMISE);

        // 200 replicated replies in incarnation 0, all with durable_through = 0.
        for lsn in 1u64..=200 {
            let m = read_message(&mut stream).unwrap();
            write_promised(&mut stream, &promised_accepted(m.request, lsn, 0, 0));
        }

        // Advance durable_through to 50, then 150 via wrapped query replies.
        for through in [50u64, 150] {
            let q = read_message(&mut stream).unwrap();
            write_promised(
                &mut stream,
                &promised_answer(q.request, through, 0, through),
            );
        }

        // Advance to 190 via wait_durable in incarnation 0.
        let w = read_message(&mut stream).unwrap();
        assert_eq!(w.kind, Kind::WaitDurable);
        assert_eq!(w.after_incarnation, Some(0));
        write_promised(
            &mut stream,
            &Outbound::new(
                w.request,
                Reply::Durable {
                    incarnation: 0,
                    position: Position {
                        partition: 0,
                        lsn: Lsn(190),
                    },
                },
            ),
        );

        // Final barrier at 200 clears the remaining 10 kept entries.
        let q = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_answer(q.request, 200, 0, 200));

        // Ensure an incarnation-1 barrier does NOT prune an incarnation-0 entry.
        let m_old = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m_old.request, 205, 0, 200));
        let m_new = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m_new.request, 300, 1, 300));
        let b = read_message(&mut stream).unwrap();
        assert_eq!(b.kind, Kind::Boundaries);
        write_promised(
            &mut stream,
            &Outbound::new(
                b.request,
                Reply::Boundaries {
                    boundaries: vec![(0, Lsn(202))],
                },
            ),
        );
    });

    let mut client = Client::connect(addr).unwrap();
    for lsn in 1usize..=200 {
        client
            .call_with(Message::command(0, "op", "k", ""), Promise::Replicated)
            .unwrap();
        assert_eq!(client.kept_answers(), lsn);
    }

    client
        .call_with(Message::query(0, "q", "k", ""), Promise::Durable)
        .unwrap();
    assert_eq!(client.kept_answers(), 150);

    client
        .call_with(Message::query(0, "q", "k", ""), Promise::Durable)
        .unwrap();
    assert_eq!(client.kept_answers(), 50);

    client.wait_durable(Incarnation(0), Lsn(190)).unwrap();
    assert_eq!(client.kept_answers(), 10);

    client
        .call_with(Message::query(0, "q", "k", ""), Promise::Durable)
        .unwrap();
    assert_eq!(client.kept_answers(), 0);
    assert!(client.take_events().is_empty());

    // A barrier in incarnation 1 (300) must not prune LSN 205 of incarnation 0.
    client
        .call_with(Message::command(0, "op", "k", ""), Promise::Replicated)
        .unwrap();
    assert_eq!(client.kept_answers(), 1);
    client
        .call_with(Message::command(0, "op", "k", ""), Promise::Durable)
        .unwrap();
    assert_eq!(client.kept_answers(), 0);
    assert_eq!(
        client.take_events(),
        vec![ClientEvent::Lost {
            incarnation: 0,
            boundary: Lsn(202),
            lsn: Lsn(205),
        }]
    );

    drop(client);
    server.join().unwrap();
}

#[test]
fn reconnect_preserves_kept_answers_and_sends_after_incarnation_on_resume() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        // First connection: accept a replicated command (LSN 9, durable 2) and a
        // subscription receiving a push at LSN 5 in incarnation 0, then drop.
        let (mut s1, _) = listener.accept().unwrap();
        accept_hello(&mut s1, CAPABILITIES | CAP_PROMISE);

        let cmd = read_message(&mut s1).unwrap();
        write_promised(&mut s1, &promised_accepted(cmd.request, 9, 0, 2));

        let sub = read_message(&mut s1).unwrap();
        assert_eq!(sub.kind, Kind::Subscribe);
        write_promised(
            &mut s1,
            &Outbound {
                request: sub.request,
                reply: Reply::Subscribed {
                    mark: Mark::whole(Position {
                        partition: 0,
                        lsn: Lsn(2),
                    }),
                },
                promised: Some(Promised {
                    incarnation: 0,
                    durable_through: Lsn(2),
                }),
            },
        );
        write_promised(
            &mut s1,
            &Outbound {
                request: sub.request,
                reply: Reply::Push {
                    topic: Bytes::from_static(b"t"),
                    place: Place::whole(Position {
                        partition: 0,
                        lsn: Lsn(5),
                    }),
                    body: Bytes::from_static(b"ev"),
                },
                promised: Some(Promised {
                    incarnation: 0,
                    durable_through: Lsn(2),
                }),
            },
        );
        // Wait until client issues the next query, then drop the socket abruptly.
        let _ = read_message(&mut s1);
        drop(s1);

        // Second connection: server must see resumed subscribe carrying
        // `after_incarnation == Some(0)` at LSN 5, plus replayed query in inc 1.
        let (mut s2, _) = listener.accept().unwrap();
        accept_hello(&mut s2, CAPABILITIES | CAP_PROMISE);

        let mut saw_resume = false;
        let mut saw_query = false;
        while !(saw_resume && saw_query) {
            let msg = read_message(&mut s2).unwrap();
            match msg.kind {
                Kind::Subscribe => {
                    assert_eq!(msg.after_incarnation, Some(0));
                    assert_eq!(msg.after_position().map(|p| p.lsn), Some(Lsn(5)));
                    saw_resume = true;
                    write_promised(
                        &mut s2,
                        &Outbound {
                            request: msg.request,
                            reply: Reply::Subscribed {
                                mark: Mark::whole(Position {
                                    partition: 0,
                                    lsn: Lsn(5),
                                }),
                            },
                            promised: Some(Promised {
                                incarnation: 1,
                                durable_through: Lsn(6),
                            }),
                        },
                    );
                }
                Kind::Query => {
                    saw_query = true;
                    write_promised(&mut s2, &promised_answer(msg.request, 6, 1, 6));
                }
                other => panic!("unexpected message on reconnect: {other:?}"),
            }
        }

        // Client still holds LSN 9 from incarnation 0 across reconnect, so it
        // asks for boundaries once.
        let b = read_message(&mut s2).unwrap();
        assert_eq!(b.kind, Kind::Boundaries);
        write_promised(
            &mut s2,
            &Outbound::new(
                b.request,
                Reply::Boundaries {
                    boundaries: vec![(0, Lsn(6))],
                },
            ),
        );
    });

    let mut client = Client::connect(addr).unwrap();
    client.set_reconnect(Some(Duration::from_secs(5))).unwrap();

    client
        .call_with(Message::command(0, "op", "t", ""), Promise::Replicated)
        .unwrap();
    assert_eq!(client.kept_answers(), 1);

    let sub_req = client
        .send_with(Message::subscribe(0, "t"), Promise::Replicated)
        .unwrap();
    let sub_out = client.recv().unwrap();
    assert_eq!(sub_out.request, sub_req);
    assert!(matches!(sub_out.reply, Reply::Subscribed { .. }));
    let push_out = client.recv().unwrap();
    assert_eq!(push_out.request, sub_req);
    assert!(matches!(push_out.reply, Reply::Push { .. }));

    // Triggers drop, transparent reconnect, resume with after_incarnation = 0,
    // and loss detection for LSN 9 kept before the disconnect.
    let ans = client
        .call_with(Message::query(0, "q", "t", ""), Promise::Durable)
        .unwrap();
    assert_eq!(ans.incarnation(), Some(1));
    assert_eq!(client.kept_answers(), 0);
    assert_eq!(
        client.take_events(),
        vec![ClientEvent::Lost {
            incarnation: 0,
            boundary: Lsn(6),
            lsn: Lsn(9),
        }]
    );

    drop(client);
    server.join().unwrap();
}

#[test]
fn send_with_call_with_wait_durable_boundaries_and_refusal_errors() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accept_hello(&mut stream, CAPABILITIES | CAP_PROMISE);

        // 1. query_after_in: refuse NotCaughtUp twice (5 ms hint), then answer.
        for _ in 0..2 {
            let q = read_message(&mut stream).unwrap();
            assert_eq!(q.kind, Kind::Query);
            assert_eq!(q.after_incarnation, Some(2));
            assert_eq!(q.promise, Some(Promise::Replicated));
            write_promised(
                &mut stream,
                &Outbound::new(
                    q.request,
                    Reply::Refused(refusal_of(
                        RefusalCode::NotCaughtUp,
                        5,
                        Some(1),
                        None,
                        "behind",
                    )),
                ),
            );
        }
        let q = read_message(&mut stream).unwrap();
        assert_eq!(q.after_incarnation, Some(2));
        write_promised(&mut stream, &promised_answer(q.request, 10, 2, 10));

        // 2. subscribe_after_in sends after_incarnation and leaves memory-point clear for Durable.
        let s = read_message(&mut stream).unwrap();
        assert_eq!(s.kind, Kind::Subscribe);
        assert_eq!(s.after_incarnation, Some(2));
        assert_eq!(s.promise, None);
        write_promised(
            &mut stream,
            &Outbound {
                request: s.request,
                reply: Reply::Subscribed {
                    mark: Mark::whole(Position {
                        partition: 0,
                        lsn: Lsn(10),
                    }),
                },
                promised: Some(Promised {
                    incarnation: 2,
                    durable_through: Lsn(10),
                }),
            },
        );

        // 3. wait_durable refused with PositionLost.
        let w = read_message(&mut stream).unwrap();
        assert_eq!(w.kind, Kind::WaitDurable);
        assert_eq!(w.after_incarnation, Some(0));
        write_promised(
            &mut stream,
            &Outbound::new(
                w.request,
                Reply::Refused(refusal_of(
                    RefusalCode::PositionLost,
                    0,
                    Some(0),
                    Some(Lsn(4)),
                    "lost",
                )),
            ),
        );

        // 4. boundaries(None) and boundaries(Some(0)).
        let b1 = read_message(&mut stream).unwrap();
        assert_eq!(b1.kind, Kind::Boundaries);
        assert_eq!(b1.after_incarnation, None);
        write_promised(
            &mut stream,
            &Outbound::new(
                b1.request,
                Reply::Boundaries {
                    boundaries: vec![(0, Lsn(4)), (1, Lsn(8))],
                },
            ),
        );
        let b2 = read_message(&mut stream).unwrap();
        assert_eq!(b2.kind, Kind::Boundaries);
        assert_eq!(b2.after_incarnation, Some(0));
        write_promised(
            &mut stream,
            &Outbound::new(
                b2.request,
                Reply::Boundaries {
                    boundaries: vec![(1, Lsn(8))],
                },
            ),
        );

        // 5. Exhaust retries on NotCaughtUp (initial send + 8 retries = 9 frames).
        for _ in 0..9 {
            let m = read_message(&mut stream).unwrap();
            write_promised(
                &mut stream,
                &Outbound::new(
                    m.request,
                    Reply::Refused(refusal_of(
                        RefusalCode::NotCaughtUp,
                        0,
                        Some(2),
                        None,
                        "still behind",
                    )),
                ),
            );
        }
    });

    let stream = TcpStream::connect(addr).unwrap();
    let mut client = Client::from_stream(stream, ClientConfig::default()).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let started = Instant::now();
    let ans = client
        .query_after_in(
            "get",
            "k",
            "",
            Position {
                partition: 0,
                lsn: Lsn(10),
            },
            2,
            Promise::Replicated,
        )
        .unwrap();
    assert!(started.elapsed() >= Duration::from_millis(8));
    assert_eq!(ans.incarnation(), Some(2));
    assert_eq!(ans.promise(), Some(Promise::Durable));

    let (_sub_id, sub_reply) = client
        .subscribe_after_in(
            "k",
            Position {
                partition: 0,
                lsn: Lsn(10),
            },
            2,
            Promise::Durable,
        )
        .unwrap();
    assert_eq!(sub_reply.incarnation(), Some(2));

    let err = client.wait_durable(Incarnation(0), Lsn(7)).unwrap_err();
    let ce = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ClientError>())
        .expect("PositionLost carries ClientError");
    assert_eq!(
        ce,
        &ClientError::PositionLost {
            incarnation: 0,
            boundary: Lsn(4),
        }
    );
    assert!(!ce.is_fatal());

    // Connection remains usable after non-fatal PositionLost.
    assert_eq!(
        client.boundaries(None).unwrap(),
        vec![(0, Lsn(4)), (1, Lsn(8))]
    );
    assert_eq!(client.boundaries(Some(0)).unwrap(), vec![(1, Lsn(8))]);

    let err = client.wait_durable(Incarnation(5), Lsn(1)).unwrap_err();
    let ce = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ClientError>())
        .expect("NotCaughtUp carries ClientError");
    assert_eq!(
        ce,
        &ClientError::NotCaughtUp {
            incarnation: 2,
            retry_after_ms: 0,
        }
    );
    assert!(!ce.is_fatal());

    drop(client);
    server.join().unwrap();
}

#[test]
fn manual_boundaries_with_since_does_not_hide_earlier_kept_answers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accept_hello(&mut stream, CAPABILITIES | CAP_PROMISE);

        // Kept replicated answer in incarnation 0 at LSN 5 (durable 1).
        let m0 = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m0.request, 5, 0, 1));

        // Caller manually asks boundaries(Some(0)), skipping incarnation 0 while
        // revealing incarnation 2 via (1, 8).
        let b1 = read_message(&mut stream).unwrap();
        assert_eq!(b1.kind, Kind::Boundaries);
        assert_eq!(b1.after_incarnation, Some(0));
        write_promised(
            &mut stream,
            &Outbound::new(
                b1.request,
                Reply::Boundaries {
                    boundaries: vec![(1, Lsn(8))],
                },
            ),
        );

        // Client must immediately fetch with `since = None` (0 - 1 underflows to None)
        // to resolve the kept incarnation-0 answer rather than skipping past it.
        let b2 = read_message(&mut stream).unwrap();
        assert_eq!(b2.kind, Kind::Boundaries);
        assert_eq!(b2.after_incarnation, None);
        write_promised(
            &mut stream,
            &Outbound::new(
                b2.request,
                Reply::Boundaries {
                    boundaries: vec![(0, Lsn(3)), (1, Lsn(8))],
                },
            ),
        );

        // Next reply in incarnation 2 must trigger no additional boundaries call.
        let m2 = read_message(&mut stream).unwrap();
        assert_eq!(m2.kind, Kind::Command);
        write_promised(&mut stream, &promised_accepted(m2.request, 9, 2, 9));
    });

    let mut client = Client::connect(addr).unwrap();
    client
        .call_with(Message::command(0, "op", "k", ""), Promise::Replicated)
        .unwrap();
    assert_eq!(client.kept_answers(), 1);

    let manual = client.boundaries(Some(0)).unwrap();
    assert_eq!(manual, vec![(1, Lsn(8))]);
    assert_eq!(client.kept_answers(), 0);
    assert_eq!(
        client.take_events(),
        vec![ClientEvent::Lost {
            incarnation: 0,
            boundary: Lsn(3),
            lsn: Lsn(5),
        }]
    );

    client
        .call_with(Message::command(0, "op", "k", ""), Promise::Durable)
        .unwrap();
    assert!(client.take_events().is_empty());

    drop(client);
    server.join().unwrap();
}

#[test]
fn resolve_boundaries_refusal_and_timeout_preserve_reply_and_retry_later() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accept_hello(&mut stream, CAPABILITIES | CAP_PROMISE);

        // Kept replicated answer in incarnation 0 at LSN 6 (durable 1).
        let m0 = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m0.request, 6, 0, 1));

        // 1. Reply in inc 1 triggers boundaries #1; refuse it with Overloaded.
        let m1 = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m1.request, 4, 1, 4));
        let b1 = read_message(&mut stream).unwrap();
        assert_eq!(b1.kind, Kind::Boundaries);
        write_promised(
            &mut stream,
            &Outbound::new(
                b1.request,
                Reply::Refused(refusal_of(RefusalCode::Overloaded, 10, None, None, "busy")),
            ),
        );

        // 2. Next pipelined reply triggers boundaries #2; withhold answer so client
        //    hits read_timeout (30 ms) without dropping m2's reply.
        let m2 = read_message(&mut stream).unwrap();
        assert_eq!(m2.kind, Kind::Command);
        write_promised(&mut stream, &promised_accepted(m2.request, 5, 1, 5));
        let b2 = read_message(&mut stream).unwrap();
        assert_eq!(b2.kind, Kind::Boundaries);

        // 3. Third command triggers boundaries #3; answer cleanly to resolve LSN 6.
        let m3 = read_message(&mut stream).unwrap();
        assert_eq!(m3.kind, Kind::Command);
        write_promised(&mut stream, &promised_accepted(m3.request, 6, 1, 6));
        let b3 = read_message(&mut stream).unwrap();
        assert_eq!(b3.kind, Kind::Boundaries);
        assert_eq!(b3.after_incarnation, None);
        write_promised(
            &mut stream,
            &Outbound::new(
                b3.request,
                Reply::Boundaries {
                    boundaries: vec![(0, Lsn(4))],
                },
            ),
        );
    });

    let mut client = Client::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    client
        .call_with(Message::command(0, "op", "k", ""), Promise::Replicated)
        .unwrap();
    assert_eq!(client.kept_answers(), 1);

    {
        let mut pipe = client.pipeline(4);
        let id1 = pipe.send(Message::command(0, "op", "k", "")).unwrap();
        assert_eq!(pipe.in_flight(), 1);
        let out1 = pipe.recv().unwrap();
        assert_eq!(out1.request, id1);
        assert_eq!(pipe.in_flight(), 0);
    }

    client
        .set_read_timeout(Some(Duration::from_millis(80)))
        .unwrap();
    {
        let mut pipe = client.pipeline(4);
        let id2 = pipe.send(Message::command(0, "op", "k", "")).unwrap();
        let out2 = pipe.recv().unwrap();
        assert_eq!(out2.request, id2);
        assert_eq!(pipe.in_flight(), 0);
    }
    assert_eq!(client.kept_answers(), 1);
    assert!(client.take_events().is_empty());

    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let r3 = client
        .call_with(Message::command(0, "op", "k", ""), Promise::Durable)
        .unwrap();
    assert_eq!(r3.incarnation(), Some(1));
    assert_eq!(client.kept_answers(), 0);
    assert_eq!(
        client.take_events(),
        vec![ClientEvent::Lost {
            incarnation: 0,
            boundary: Lsn(4),
            lsn: Lsn(6),
        }]
    );

    drop(client);
    server.join().unwrap();
}

#[test]
fn not_caught_up_returns_immediately_when_hint_exceeds_read_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let seen_srv = Arc::clone(&seen);

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accept_hello(&mut stream, CAPABILITIES | CAP_PROMISE);
        while let Some(msg) = read_message(&mut stream) {
            seen_srv.fetch_add(1, Ordering::SeqCst);
            write_promised(
                &mut stream,
                &Outbound::new(
                    msg.request,
                    Reply::Refused(refusal_of(
                        RefusalCode::NotCaughtUp,
                        5_000,
                        Some(1),
                        None,
                        "far behind",
                    )),
                ),
            );
        }
    });

    let mut client = Client::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    let started = Instant::now();
    let err = client.wait_durable(Incarnation(2), Lsn(1)).unwrap_err();
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(500),
        "hint >= remaining read_timeout should return immediately, took {elapsed:?}"
    );
    let ce = err
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<ClientError>())
        .expect("NotCaughtUp carries ClientError");
    assert_eq!(
        ce,
        &ClientError::NotCaughtUp {
            incarnation: 1,
            retry_after_ms: 5_000,
        }
    );
    assert_eq!(seen.load(Ordering::SeqCst), 1);

    drop(client);
    server.join().unwrap();
}

#[test]
fn public_request_methods_report_documented_refusal_shapes_and_error_kinds() {
    use std::io;
    use zero_rs_client::AffineClient;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            accept_hello(&mut stream, CAPABILITIES | CAP_PROMISE);
            while let Some(msg) = read_message(&mut stream) {
                let refusal = match msg.kind {
                    zero_rs_client::Kind::WaitDurable if msg.after_incarnation == Some(0) => {
                        refusal_of(
                            RefusalCode::PositionLost,
                            0,
                            Some(0),
                            Some(Lsn(3)),
                            "lost in closed incarnation",
                        )
                    }
                    zero_rs_client::Kind::WaitDurable if msg.after_incarnation == Some(9) => {
                        refusal_of(
                            RefusalCode::NotCaughtUp,
                            750,
                            Some(2),
                            None,
                            "behind requested incarnation",
                        )
                    }
                    zero_rs_client::Kind::WaitDurable => {
                        refusal_of(RefusalCode::Overloaded, 250, None, None, "wait list full")
                    }
                    zero_rs_client::Kind::Boundaries => {
                        refusal_of(RefusalCode::Forbidden, 0, None, None, "boundaries denied")
                    }
                    _ => refusal_of(RefusalCode::Overloaded, 125, None, None, "partition busy"),
                };
                write_promised(
                    &mut stream,
                    &Outbound::new(msg.request, Reply::Refused(refusal)),
                );
            }
        }
    });

    // 1. Plain `Client`: `command`, `query`, `signal`, `subscribe`, and `call`
    //    return `Ok(Reply::Refused)`, while `wait_durable*` and `boundaries*`
    //    return `io::ErrorKind::Other` carrying a non-fatal `ClientError`.
    let mut client = Client::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    for reply in [
        client.command("put", "k", "v").unwrap(),
        client.query("get", "k", "").unwrap(),
        client.signal("ping", "k", "").unwrap(),
        client.subscribe("k").unwrap().1,
    ] {
        let Reply::Refused(r) = reply else {
            panic!("expected Ok(Reply::Refused), got {reply:?}");
        };
        assert_eq!(r.code, RefusalCode::Overloaded);
        assert_eq!(r.retry_after_ms, 125);
    }

    let lost_err = client.wait_durable(Incarnation(0), Lsn(5)).unwrap_err();
    assert_eq!(lost_err.kind(), io::ErrorKind::Other);
    let lost_ce = lost_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ClientError>())
        .expect("PositionLost carries ClientError");
    assert_eq!(
        lost_ce,
        &ClientError::PositionLost {
            incarnation: 0,
            boundary: Lsn(3),
        }
    );
    assert!(!lost_ce.is_fatal());

    let ncu_err = client.wait_durable(Incarnation(9), Lsn(1)).unwrap_err();
    assert_eq!(ncu_err.kind(), io::ErrorKind::Other);
    let ncu_ce = ncu_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ClientError>())
        .expect("NotCaughtUp carries ClientError");
    assert_eq!(
        ncu_ce,
        &ClientError::NotCaughtUp {
            incarnation: 2,
            retry_after_ms: 750,
        }
    );
    assert!(!ncu_ce.is_fatal());

    let wd_err = client
        .wait_durable_on("k", 0, Incarnation(2), Lsn(5))
        .unwrap_err();
    assert_eq!(wd_err.kind(), io::ErrorKind::Other);
    let wd_ce = wd_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ClientError>())
        .expect("wait_durable_on refusal must carry typed ClientError");
    assert!(!wd_ce.is_fatal());
    let ClientError::Refused(wd_ref) = wd_ce else {
        panic!("expected ClientError::Refused, got {wd_ce:?}");
    };
    assert_eq!(wd_ref.code, RefusalCode::Overloaded);
    assert_eq!(wd_ref.retry_after_ms, 250);

    let b_err = client.boundaries(None).unwrap_err();
    assert_eq!(b_err.kind(), io::ErrorKind::Other);
    let b_ce = b_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ClientError>())
        .expect("boundaries refusal must carry typed ClientError");
    assert!(!b_ce.is_fatal());
    let ClientError::Refused(b_ref) = b_ce else {
        panic!("expected ClientError::Refused, got {b_ce:?}");
    };
    assert_eq!(b_ref.code, RefusalCode::Forbidden);
    drop(client);

    // 2. `AffineClient`: identical contract across `command`, `query`,
    //    `wait_durable_on`, and `boundaries_on`.
    let mut affine = AffineClient::connect(addr).unwrap();
    affine
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let Reply::Refused(ar) = affine.command("put", "k", "v").unwrap() else {
        panic!("expected Ok(Reply::Refused) from AffineClient::command");
    };
    assert_eq!(ar.code, RefusalCode::Overloaded);
    assert_eq!(ar.retry_after_ms, 125);

    let awd_err = affine
        .wait_durable_on("k", 0, Incarnation(2), Lsn(5))
        .unwrap_err();
    assert_eq!(awd_err.kind(), io::ErrorKind::Other);
    match awd_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ClientError>())
    {
        Some(ClientError::Refused(r)) => {
            assert_eq!(r.code, RefusalCode::Overloaded);
            assert_eq!(r.retry_after_ms, 250);
        }
        other => panic!("expected ClientError::Refused, got {other:?}"),
    }

    let ab_err = affine.boundaries_on("k", 0, None).unwrap_err();
    assert_eq!(ab_err.kind(), io::ErrorKind::Other);
    match ab_err
        .get_ref()
        .and_then(|e| e.downcast_ref::<ClientError>())
    {
        Some(ClientError::Refused(r)) => assert_eq!(r.code, RefusalCode::Forbidden),
        other => panic!("expected ClientError::Refused, got {other:?}"),
    }
    drop(affine);

    server.join().unwrap();
}

#[test]
fn command_batch_and_pipeline_make_room_do_not_hang_across_nested_boundary_resolution() {
    use zero_rs_client::{BatchCmd, FrameLimits};
    use zr_wire::frame::{ClientFrame, Direction, FrameDecoder};

    fn read_client_frame(stream: &mut TcpStream) -> Option<ClientFrame> {
        let mut hdr = [0u8; 4];
        match stream.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return None,
            Err(e) => panic!("read frame header: {e}"),
        }
        let len = u32::from_le_bytes(hdr) as usize;
        let mut raw = Vec::with_capacity(4 + len);
        raw.extend_from_slice(&hdr);
        raw.resize(4 + len, 0);
        stream.read_exact(&mut raw[4..]).unwrap();
        let mut dec = FrameDecoder::new(Direction::ToServer, FrameLimits::default());
        let mut slice: &[u8] = &raw;
        let frame = dec.decode(&mut slice).unwrap().expect("complete frame");
        Some(ClientFrame::parse(frame).expect("parse client frame"))
    }

    // 1. `Client::command_batch` of 3 commands across an incarnation jump.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accept_hello(&mut stream, CAPABILITIES | CAP_PROMISE);

        // Kept Replicated answer in incarnation 0 at LSN 5 (durable 1).
        let m0 = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m0.request, 5, 0, 1));

        // Batch of 3 commands: answer all 3 in incarnation 1 BEFORE reading Boundaries!
        let Some(ClientFrame::MessageBatch { messages, .. }) = read_client_frame(&mut stream)
        else {
            panic!("expected MessageBatch");
        };
        assert_eq!(messages.len(), 3);
        write_promised(
            &mut stream,
            &promised_accepted(messages[0].request, 6, 1, 6),
        );
        write_promised(
            &mut stream,
            &promised_accepted(messages[1].request, 7, 1, 7),
        );
        write_promised(
            &mut stream,
            &promised_accepted(messages[2].request, 8, 1, 8),
        );

        let bmsg = read_message(&mut stream).expect("client must request Boundaries");
        assert_eq!(bmsg.kind, Kind::Boundaries);
        write_promised(
            &mut stream,
            &Outbound::new(
                bmsg.request,
                Reply::Boundaries {
                    boundaries: vec![(0, Lsn(3))],
                },
            ),
        );
    });

    let mut client = Client::connect(addr).unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    let kept = client
        .call_with(Message::command(0, "put", "k", "v0"), Promise::Replicated)
        .unwrap();
    assert_eq!(kept.reply.position().map(|p| p.lsn), Some(Lsn(5)));

    let started = Instant::now();
    let batch_replies = client
        .command_batch(&[
            BatchCmd::new("put", "k", "v1"),
            BatchCmd::new("put", "k", "v2"),
            BatchCmd::new("put", "k", "v3"),
        ])
        .expect("command_batch must return all 3 replies without timing out");
    assert!(started.elapsed() < Duration::from_millis(120));
    let lsns: Vec<Lsn> = batch_replies
        .iter()
        .map(|r| r.position().unwrap().lsn)
        .collect();
    assert_eq!(lsns, vec![Lsn(6), Lsn(7), Lsn(8)]);
    let events = client.take_events();
    assert_eq!(
        events.len(),
        1,
        "kept answer above boundary must be reported Lost"
    );
    assert!(matches!(
        events[0],
        ClientEvent::Lost { incarnation: 0, .. }
    ));
    drop(client);
    server.join().unwrap();

    // 2. `Pipeline::make_room` when `resolve_boundaries` during `Pipeline::recv`
    //    already moved the remaining in-flight reply into `client.inbox`.
    let listener2 = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let server2 = thread::spawn(move || {
        let (mut stream, _) = listener2.accept().unwrap();
        accept_hello(&mut stream, CAPABILITIES | CAP_PROMISE);

        let m0 = read_message(&mut stream).unwrap();
        write_promised(&mut stream, &promised_accepted(m0.request, 5, 0, 1));

        let p1 = read_message(&mut stream).unwrap();
        let p2 = read_message(&mut stream).unwrap();
        // Send both replies in incarnation 1 before answering Boundaries!
        write_promised(&mut stream, &promised_accepted(p1.request, 6, 1, 6));
        write_promised(&mut stream, &promised_accepted(p2.request, 7, 1, 7));

        let bmsg = read_message(&mut stream).expect("Boundaries request during p1 recv");
        assert_eq!(bmsg.kind, Kind::Boundaries);
        write_promised(
            &mut stream,
            &Outbound::new(
                bmsg.request,
                Reply::Boundaries {
                    boundaries: vec![(0, Lsn(3))],
                },
            ),
        );

        let Some(ClientFrame::MessageBatch { messages, .. }) = read_client_frame(&mut stream)
        else {
            panic!("expected second batch after make_room");
        };
        assert_eq!(messages.len(), 2);
        write_promised(
            &mut stream,
            &promised_accepted(messages[0].request, 8, 1, 8),
        );
        write_promised(
            &mut stream,
            &promised_accepted(messages[1].request, 9, 1, 9),
        );
    });

    let mut client2 = Client::connect(addr2).unwrap();
    client2
        .set_read_timeout(Some(Duration::from_millis(150)))
        .unwrap();
    client2
        .call_with(Message::command(0, "put", "k", "v0"), Promise::Replicated)
        .unwrap();
    {
        let mut pipe = client2.pipeline(2);
        let id1 = pipe.send(Message::command(0, "put", "k", "v1")).unwrap();
        let id2 = pipe.send(Message::command(0, "put", "k", "v2")).unwrap();
        let out1 = pipe.recv().unwrap();
        assert_eq!(out1.request, id1);
        // `p2` is now already in `client2.inbox`; `send_batch` of 2 messages
        // calls `make_room(2)` (`most = 0`) and must count `p2` in `inbox`
        // instead of hanging on the socket.
        let mut next_two = [
            Message::command(0, "put", "k", "v3"),
            Message::command(0, "put", "k", "v4"),
        ];
        pipe.send_batch(&mut next_two)
            .expect("Pipeline::make_room must count answers already moved into inbox");
        let out2 = pipe.recv().unwrap();
        assert_eq!(out2.request, id2);
        let out3 = pipe.recv().unwrap();
        let out4 = pipe.recv().unwrap();
        assert_eq!(out3.request, next_two[0].request);
        assert_eq!(out4.request, next_two[1].request);
    }
    assert_eq!(client2.take_events().len(), 1);
    drop(client2);
    server2.join().unwrap();
}
