//! The forms of the gateway's encoding that a client that reads promises
//! uses: a reply wrapped with where its partition stood, the answers to a
//! wait durable and to a boundaries request, the two refusals of a
//! position, and a message's promise and the incarnation of its "after";
//! and what a peer that does not read promises makes of a message.

use bytes::Bytes;
use zero_rs_gateway::codec::{
    check_promised, decode_message, decode_message_promised, decode_outbound, encode_message,
    encode_message_promised, encode_outbound, encode_promised, refusable_request,
    refusable_request_promised, unknown_outbound,
};
use zero_rs_gateway::message::Promised;
use zero_rs_gateway::{Kind, Message, Outbound, Reply};
use zr_core::{BlobRef, IdemKey, Lsn, Position, Promise, Refusal};

fn pos(partition: u32, lsn: u64) -> Position {
    Position {
        partition,
        lsn: Lsn(lsn),
    }
}

fn encoded(o: &Outbound, promised: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    if promised {
        encode_promised(o, &mut buf);
    } else {
        encode_outbound(o, &mut buf);
    }
    buf
}

fn message_bytes(m: &Message, promised: bool) -> Vec<u8> {
    let mut buf = Vec::new();
    if promised {
        encode_message_promised(m, &mut buf);
    } else {
        encode_message(m, &mut buf);
    }
    buf
}

/// Every reply that names a position.
fn positioned() -> Vec<Reply> {
    vec![
        Reply::Accepted {
            position: pos(1, 9),
            body: Bytes::from_static(b"ok"),
        },
        Reply::Answer {
            position: pos(0, 0),
            body: Bytes::new(),
        },
        Reply::Subscribed {
            mark: zr_core::Mark::whole(pos(7, u64::MAX)),
        },
        Reply::Push {
            topic: "room-9".into(),
            place: zr_core::Place::untold(pos(2, 5)),
            body: "hi".into(),
        },
        Reply::Lagged {
            topic: "room-9".into(),
            position: pos(2, 6),
        },
        Reply::Withheld {
            position: pos(4, 12),
            len: 1 << 20,
        },
        Reply::ReplyErased {
            position: pos(4, 13),
        },
    ]
}

/// Every reply that names none.
fn unpositioned() -> Vec<Reply> {
    let blob = BlobRef {
        hash: [9u8; 32],
        len: 4,
    };
    vec![
        Reply::Rejected {
            body: Bytes::from_static(b"insufficient funds"),
        },
        Reply::Signalled,
        Reply::Unsubscribed,
        Reply::Refused(Refusal::overloaded(25)),
        Reply::Refused(Refusal::position_lost(3, Lsn(41))),
        Reply::Refused(Refusal::position_lost(u32::MAX, Lsn(u64::MAX))),
        Reply::Refused(Refusal::not_caught_up(4, 20)),
        Reply::BlobStored { blob },
        Reply::Blob {
            blob,
            body: "data".into(),
        },
        Reply::Durable {
            incarnation: 2,
            position: pos(3, 77),
        },
        Reply::Boundaries { boundaries: vec![] },
        Reply::Boundaries {
            boundaries: vec![(1, Lsn(10)), (2, Lsn(25)), (u32::MAX, Lsn(u64::MAX))],
        },
    ]
}

/// Each cut of `buf` short of its end, and `buf` with a byte more, is not
/// an outbound.
fn only_whole(buf: &[u8]) {
    for cut in 0..buf.len() {
        assert!(
            decode_outbound(&Bytes::copy_from_slice(&buf[..cut])).is_err(),
            "{buf:?} cut at {cut}"
        );
    }
    let mut longer = buf.to_vec();
    longer.push(0);
    assert!(decode_outbound(&Bytes::from(longer)).is_err(), "{buf:?}");
}

/// The requests only a client that reads promises sends, and the promise
/// and the incarnation on the others.
fn new_requests() -> Vec<Message> {
    let mut wait = Message::new(Kind::WaitDurable, 21);
    wait.after = Some(zero_rs_gateway::After::Position(pos(3, 77)));
    wait.after_incarnation = Some(2);
    wait.promise = None;
    let mut boundaries = Message::new(Kind::Boundaries, 22);
    boundaries.after = Some(zero_rs_gateway::After::Position(pos(3, 0)));
    boundaries.after_incarnation = Some(u32::MAX);
    boundaries.promise = None;
    let mut all = Message::new(Kind::Boundaries, 23);
    all.after = Some(zero_rs_gateway::After::Position(pos(3, 0)));
    all.promise = None;
    let mut command = Message::command(24, "deposit", "acct-1", "5").with_idem(IdemKey(7));
    command.promise = Some(Promise::Replicated);
    let mut query = Message::query(25, "balance", "acct-1", "").with_after(pos(1, 40));
    query.after_incarnation = Some(1);
    query.promise = Some(Promise::Replicated);
    let mut subscribe = Message::subscribe(26, "acct-1");
    subscribe.promise = Some(Promise::Replicated);
    let mut default = Message::command(27, "deposit", "acct-1", "5");
    default.promise = None;
    vec![wait, boundaries, all, command, query, subscribe, default]
}

#[test]
fn a_promised_reply_and_each_new_request_round_trip_and_each_reply_decodes_from_its_own_bytes() {
    let stood = [
        None,
        Some(Promised {
            incarnation: 3,
            durable_through: Lsn(1),
        }),
        Some(Promised {
            incarnation: u32::MAX,
            durable_through: Lsn(u64::MAX),
        }),
    ];
    for reply in positioned() {
        let position = reply.position().expect("it names a position");
        for promised in stood {
            let o = Outbound {
                request: 1 << 40,
                reply: reply.clone(),
                promised,
            };
            // Wrapped, with where the partition stood: as given, or, if not
            // given, incarnation 0 and durable through its own position.
            let buf = encoded(&o, true);
            assert_eq!(buf[0], 14, "{o:?}");
            let got = decode_outbound(&Bytes::from(buf.clone())).unwrap();
            let want = promised.unwrap_or(Promised {
                incarnation: 0,
                durable_through: position.lsn,
            });
            assert_eq!(
                got,
                Outbound {
                    promised: Some(want),
                    ..o.clone()
                }
            );
            let promise = if position.lsn > want.durable_through {
                Promise::Replicated
            } else {
                Promise::Durable
            };
            assert_eq!(got.promise(), Some(promise), "{o:?}");
            assert_eq!(unknown_outbound(&buf), None);
            only_whole(&buf);
            // Never wrapped where promises are not read, and read back with
            // nothing about where the partition stood.
            let plain = encoded(&o, false);
            assert_ne!(plain[0], 14);
            assert_eq!(
                decode_outbound(&Bytes::from(plain)).unwrap(),
                Outbound::new(o.request, reply.clone())
            );
        }
    }
    for reply in unpositioned() {
        assert_eq!(reply.position(), None, "{reply:?}");
        let o = Outbound {
            request: 5,
            reply,
            promised: Some(Promised {
                incarnation: 1,
                durable_through: Lsn(1),
            }),
        };
        // The same bytes either way: only a reply that names a position is
        // wrapped.
        let buf = encoded(&o, true);
        assert_eq!(buf, encoded(&o, false), "{o:?}");
        let got = decode_outbound(&Bytes::from(buf.clone())).unwrap();
        assert_eq!(got, Outbound::new(o.request, o.reply.clone()));
        assert_eq!(got.promise(), None);
        only_whole(&buf);
    }

    // The new tags and codes, byte by byte.
    let durable = Outbound::new(
        3,
        Reply::Durable {
            incarnation: 2,
            position: pos(1, 9),
        },
    );
    assert_eq!(
        encoded(&durable, true),
        [15, 3, 2, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]
    );
    let boundaries = Outbound::new(
        3,
        Reply::Boundaries {
            boundaries: vec![(1, Lsn(10)), (2, Lsn(25))],
        },
    );
    assert_eq!(
        encoded(&boundaries, true),
        [
            16, 3, 2, 1, 10, 0, 0, 0, 0, 0, 0, 0, 2, 25, 0, 0, 0, 0, 0, 0, 0
        ]
    );
    let lost = Outbound::new(3, Reply::Refused(Refusal::position_lost(3, Lsn(41))));
    let mut want = vec![9, 3, 14, 0, 0, 0, 0];
    let detail = "the position is above the last its incarnation kept";
    want.push(detail.len() as u8);
    want.extend_from_slice(detail.as_bytes());
    want.extend_from_slice(&[3, 41, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(encoded(&lost, true), want);
    let behind = Outbound::new(3, Reply::Refused(Refusal::not_caught_up(4, 20)));
    let buf = encoded(&behind, true);
    assert_eq!(&buf[..7], [9, 3, 15, 20, 0, 0, 0]);
    assert_eq!(buf.last(), Some(&4));
    let accepted = Outbound {
        request: 3,
        reply: Reply::Accepted {
            position: pos(1, 9),
            body: "ok".into(),
        },
        promised: Some(Promised {
            incarnation: 2,
            durable_through: Lsn(8),
        }),
    };
    assert_eq!(
        encoded(&accepted, true),
        [
            14, 3, 2, 8, 1, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 2, b'o', b'k'
        ]
    );
    assert_eq!(
        decode_outbound(&Bytes::from(encoded(&accepted, true)))
            .unwrap()
            .promise(),
        Some(Promise::Replicated),
        "position 9 is above the durable point 8"
    );

    // A wrapper around a tag this version does not know is a reply of that
    // tag; around one that names no position, or around a wrapper, it is a
    // body that cannot be read.
    let unknown = [14u8, 0x81, 1, 2, 8, 19, 1, 2, 3];
    assert!(decode_outbound(&Bytes::copy_from_slice(&unknown)).is_err());
    assert_eq!(unknown_outbound(&unknown), Some((19, 129)));
    for inner in [2u8, 4, 6, 9, 10, 11, 14, 15, 16] {
        let mut buf = vec![14u8, 3, 2, 8, inner];
        buf.extend_from_slice(&encoded(&Outbound::new(3, Reply::Signalled), false)[2..]);
        assert!(
            decode_outbound(&Bytes::from(buf.clone())).is_err(),
            "{inner}"
        );
        assert_eq!(unknown_outbound(&buf), None, "{inner}");
    }
    // An incarnation is at most 32 bits, in the wrapper and in the replies
    // and refusals that carry one.
    let mut over = vec![14u8, 3];
    over.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x10]);
    over.extend_from_slice(&[8, 1, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert!(decode_outbound(&Bytes::from(over)).is_err());
    let mut over = vec![15u8, 3, 0x80, 0x80, 0x80, 0x80, 0x10];
    over.extend_from_slice(&[1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
    assert!(decode_outbound(&Bytes::from(over)).is_err());
    // A count of boundaries over what the bytes hold sets nothing aside.
    let mut many = vec![16u8, 3];
    many.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0x0f]);
    many.extend_from_slice(&[1, 10, 0, 0, 0, 0, 0, 0, 0]);
    assert!(decode_outbound(&Bytes::from(many)).is_err());

    // Each new request, and the promise and incarnation on the others.
    for m in new_requests() {
        let buf = message_bytes(&m, true);
        assert_eq!(
            decode_message_promised(&Bytes::from(buf.clone())).unwrap(),
            m
        );
        assert_eq!(refusable_request_promised(&buf), None, "{m:?}");
        for cut in 0..buf.len() {
            assert!(
                decode_message_promised(&Bytes::copy_from_slice(&buf[..cut])).is_err(),
                "{m:?} cut at {cut}"
            );
        }
        let mut longer = buf.clone();
        longer.push(0);
        assert!(decode_message_promised(&Bytes::from(longer)).is_err());
        // A flag of a later version is skipped, with what it brings after
        // the incarnation.
        let mut later = buf.clone();
        later[1] |= 0x40;
        later.extend_from_slice(b"a field of a later version");
        assert_eq!(decode_message_promised(&Bytes::from(later)).unwrap(), m);
    }
    // A promise of durable is sent as no promise: the partition's default,
    // and the reply says which it reached.
    let mut durable = Message::command(9, "deposit", "acct-1", "5");
    durable.promise = Some(Promise::Durable);
    let got = decode_message_promised(&Bytes::from(message_bytes(&durable, true))).unwrap();
    assert_eq!(got.promise, None);
    // An incarnation over 32 bits cannot be read.
    let mut m = Message::query(9, "balance", "acct-1", "").with_after(pos(1, 1));
    m.after_incarnation = Some(1);
    let mut buf = message_bytes(&m, true);
    buf.pop();
    buf.extend_from_slice(&[0x80, 0x80, 0x80, 0x80, 0x10]);
    assert!(decode_message_promised(&Bytes::from(buf.clone())).is_err());
    assert_eq!(refusable_request_promised(&buf), None);
    // Kinds and flags this version does not know are refused alone.
    let mut unknown = message_bytes(&Message::command(8, "n", "k", "p"), true);
    unknown[0] = 8;
    assert!(decode_message_promised(&Bytes::from(unknown.clone())).is_err());
    assert_eq!(refusable_request_promised(&unknown), Some(8));
    unknown[0] = 1;
    unknown[1] |= 0x08;
    assert_eq!(refusable_request_promised(&unknown), Some(8));

    // What each kind needs is checked apart from the bytes: a message that
    // lacks it is read, and refused alone.
    for m in new_requests() {
        assert_eq!(check_promised(&m), Ok(()), "{m:?}");
    }
    let mut no_incarnation = Message::new(Kind::WaitDurable, 1);
    no_incarnation.after = Some(zero_rs_gateway::After::Position(pos(3, 77)));
    let mut no_position = Message::new(Kind::WaitDurable, 2);
    no_position.after_incarnation = Some(2);
    let mut past_zero = Message::new(Kind::Boundaries, 3);
    past_zero.after = Some(zero_rs_gateway::After::Position(pos(3, 7)));
    let no_partition = Message::new(Kind::Boundaries, 4);
    let mut stray = Message::query(5, "balance", "acct-1", "");
    stray.after_incarnation = Some(1);
    for m in [no_incarnation, no_position, past_zero, no_partition, stray] {
        assert!(check_promised(&m).is_err(), "{m:?}");
        let buf = message_bytes(&m, true);
        // Without flag bit 4 it asks for no promise of its own.
        let mut read = m.clone();
        read.promise = None;
        assert_eq!(decode_message_promised(&Bytes::from(buf)).unwrap(), read);
    }
}

#[test]
fn a_message_is_built_durable_and_a_request_without_the_promise_capability_is_handed_on_as_durable()
{
    let built = [
        Message::new(Kind::WaitDurable, 1),
        Message::new(Kind::Boundaries, 2),
        Message::command(3, "deposit", "acct-1", "5"),
        Message::query(4, "balance", "acct-1", ""),
        Message::signal(5, "typing", "room-9", "x"),
        Message::subscribe(6, "room-9"),
        Message::unsubscribe(6, "room-9"),
        Message::store_blob(7),
        Message::load_blob(8),
    ];
    for m in &built {
        assert_eq!(m.promise, Some(Promise::Durable), "{m:?}");
        assert_eq!(m.after_incarnation, None, "{m:?}");
    }

    for m in new_requests() {
        let mut as_durable = m.clone();
        as_durable.promise = Some(Promise::Durable);
        as_durable.after_incarnation = None;
        // Without the capability neither bit is set, nothing follows the
        // payload, and the promise asked for does not reach the wire.
        let plain = message_bytes(&m, false);
        assert_eq!(plain, message_bytes(&as_durable, false), "{m:?}");
        assert_eq!(plain[1] & 0x30, 0, "{m:?}");
        // A peer that does not read promises takes a message with either
        // bit as durable, and skips the incarnation.
        let promised = message_bytes(&m, true);
        match m.kind {
            Kind::WaitDurable | Kind::Boundaries => {
                // A kind it does not know: refused alone.
                assert!(decode_message(&Bytes::from(promised.clone())).is_err());
                assert_eq!(refusable_request(&promised), Some(m.request));
                assert!(decode_message(&Bytes::from(plain.clone())).is_err());
                assert_eq!(refusable_request(&plain), Some(m.request));
            }
            _ => {
                assert_eq!(
                    decode_message(&Bytes::from(promised.clone())).unwrap(),
                    as_durable,
                    "{m:?}"
                );
                assert_eq!(refusable_request(&promised), None);
                assert_eq!(decode_message(&Bytes::from(plain)).unwrap(), as_durable);
            }
        }
    }
    // Bit 4 alone brings nothing and is skipped as well.
    let mut buf = message_bytes(&Message::command(9, "deposit", "acct-1", "5"), false);
    buf[1] |= 0x10;
    let got = decode_message(&Bytes::from(buf)).unwrap();
    assert_eq!(got.promise, Some(Promise::Durable));
}
