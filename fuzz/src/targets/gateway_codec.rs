//! `fuzz_gateway_codec`: the binary form of gateway messages and replies,
//! [`zr_gateway::codec`], which the native protocol and the WebSocket
//! binding both carry.
//!
//! Arbitrary bytes are decoded as a message and as an outbound. Whatever
//! decodes must encode to bytes that decode to the same value, and encoding
//! that value again must give the same bytes: the codec reads back all it
//! writes, and writes one form for each value. Values built from the input
//! must survive an encoding and a decoding unchanged. Every run counts its
//! allocations and holds them to a bound that grows with the input
//! (D462).
//!
//! One run in eight puts a gateway behind the codec: see [`bookkeeping`].

use bytes::Bytes;
use zr_core::{BlobRef, IdemKey, Lsn, Position, Refusal, RefusalCode, RefusalRoute};
use zr_gateway::codec::{
    decode_message, decode_outbound, decode_outbound_fields, decode_outbound_hint_only,
    encode_message, encode_outbound, encode_outbound_hint_only, encode_promised,
};
use zr_gateway::{
    Budget, Checks, ConnInfo, ConnState, Dispatch, Gateway, Kind, Limits, Message, Outbound, Reply,
};

use crate::edge::{Waiting, write_answer as answer, write_push};
use crate::input::{Input, Script};
use crate::values::{self, Narrow, NarrowClient, narrow_byte, write_refusal};
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 4,
};

/// The allocations a run of the bookkeeping may make, for each byte of
/// input. There a byte of input stands for a whole request, and the message
/// it is, the refusal or the answer it gets and what the gateway keeps for
/// it are all allocated for it.
const BOOKKEEPING_ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 8,
};

/// Runs one input.
pub fn run(data: &[u8]) {
    let units = data.len() as u64;
    let (kept, allocations) = counted(|| {
        let mut input = Input::new(data);
        // One first byte in eight picks the run added last, and the others
        // pick as they did when there were four.
        let first = input.byte();
        if first % 8 == 4 {
            bookkeeping(&mut input);
            return true;
        }
        match first % 4 {
            0 => message_bytes(input.rest()),
            1 => outbound_bytes(input.rest()),
            2 => message_value(&mut input),
            _ => outbound_value(&mut input),
        }
        false
    });
    if kept {
        BOOKKEEPING_ALLOCATIONS.check("gateway bookkeeping allocations", allocations, units);
    } else {
        ALLOCATIONS.check("gateway codec allocations", allocations, units);
    }
}

/// The step of [`bookkeeping`] by which the carrier lets go of a
/// subscription.
const DROP: u8 = 5;
/// The step that submits a message decoded from bytes of the input.
const DECODED: u8 = 6;
/// The step that submits a request of [`NarrowClient::ask`].
const ASK: u8 = 7;

/// The gateway's bookkeeping of one connection's subscriptions, with the
/// codec on both sides of it and no carrier.
///
/// The connection sends messages, decoded from bytes of the input or built
/// from it and taken through the codec, and requests for blobs. Behind the
/// gateway is the backend the edges use ([`Waiting`]), and what it answers,
/// pushes and ends goes through the codec as well before the gateway is
/// given it. After every step:
///
/// - the subscriptions the gateway counts for the connection must agree
///   with what the backend was told ([`Waiting::agrees_with`]);
/// - the server's budget must be charged the keys of those subscriptions
///   and nothing else, whenever no unsubscribe waits for its answer.
///
/// When the connection closes the backend must be left with no
/// subscription, and the budget with nothing charged.
///
/// All of it holds whatever request ids the connection uses, and it uses
/// them every way: the requests built here go back to the ids of earlier
/// subscribes ([`NarrowClient`]), and a message decoded from the input
/// carries any id at all.
fn bookkeeping(input: &mut Input<'_>) {
    let flags = input.byte();
    // Room for every key, or for a few bytes of them.
    let room = match flags & 1 {
        0 => 1 << 20,
        _ => usize::from(input.byte()),
    };
    let limits = match flags & 2 {
        0 => Limits::default(),
        _ => Limits {
            max_in_flight: 3,
            max_subscriptions: 2,
            ..Limits::default()
        },
    };
    let budget = Budget::new(room);
    let mut gateway =
        Gateway::new(Waiting::default(), Checks::new(), limits).with_budget(budget.clone());
    let mut state = ConnState::new(ConnInfo::memory(1));
    let mut client = NarrowClient::default();
    while !input.is_empty() {
        match input.byte() % 8 {
            0 | 1 => {
                if let Some(out) = gateway.backend_mut().answer(input) {
                    let mut out = through_codec(out);
                    gateway.outgoing(&mut state, &mut out);
                }
            }
            2 => {
                if let Some(out) = gateway.backend_mut().push(input) {
                    let mut out = through_codec(out);
                    gateway.outgoing(&mut state, &mut out);
                }
            }
            3 => {
                if let Some((request, refusal)) = gateway.backend_mut().end(input)
                    && let Some(out) = gateway.ended(&mut state, request, refusal)
                {
                    through_codec(out);
                }
            }
            4 => gateway.backend_mut().refuse_all(input.bool()),
            DROP => {
                let request = client.subscribed(input.byte());
                gateway.conn(&mut state).drop_subscription(request);
            }
            DECODED => {
                if let Ok(message) = decode_message(&Bytes::copy_from_slice(input.piece())) {
                    client.saw(message.request);
                    let _ = gateway.conn(&mut state).submit(message);
                }
            }
            _ => {
                let asked = client.ask(input.byte());
                let mut conn = gateway.conn(&mut state);
                let _ = match asked {
                    Narrow::Message(message) => {
                        let mut bytes = Vec::new();
                        encode_message(&message, &mut bytes);
                        let read = decode_message(&Bytes::from(bytes))
                            .expect("a message built here reads back");
                        assert_eq!(read, *message);
                        conn.submit(read)
                    }
                    Narrow::Store(request) => {
                        conn.store_blob(Message::store_blob(request), Bytes::from_static(b"blob"))
                    }
                    Narrow::Load(request) => conn.load_blob(Message::load_blob(request), BLOB),
                };
            }
        }
        let told = gateway
            .backend()
            .agrees_with("gateway bookkeeping", state.subscriptions());
        if told.ending == 0 {
            assert_eq!(
                budget.used(),
                told.key_bytes,
                "the budget is charged {} bytes for {} subscriptions whose keys are {} bytes",
                budget.used(),
                state.subscriptions(),
                told.key_bytes
            );
        }
    }
    gateway.closed(&mut state);
    let left = gateway.backend().left();
    assert_eq!(
        left, 0,
        "the backend is left with {left} subscriptions after the connection closed"
    );
    assert_eq!(
        budget.used(),
        0,
        "the budget is charged after the connection closed"
    );
}

/// The blob a connection of [`bookkeeping`] asks for.
const BLOB: BlobRef = BlobRef {
    hash: [7; 32],
    len: 4,
};

/// Takes something the backend made through the codec, as it travels to the
/// edge that holds the connection.
fn through_codec(out: Outbound) -> Outbound {
    let mut bytes = Vec::new();
    encode_outbound(&out, &mut bytes);
    let read = decode_outbound(&Bytes::from(bytes)).expect("what the backend sends reads back");
    assert_eq!(read, out);
    read
}

fn message_bytes(bytes: &[u8]) {
    let Ok(message) = decode_message(&Bytes::copy_from_slice(bytes)) else {
        return;
    };
    let mut once = Vec::new();
    encode_message(&message, &mut once);
    let again = decode_message(&Bytes::from(once.clone())).expect("a written message reads back");
    assert_eq!(again, message);
    let mut twice = Vec::new();
    encode_message(&again, &mut twice);
    assert_eq!(once, twice, "one message, two encodings");
}

fn write_outbound(outbound: &Outbound, out: &mut Vec<u8>) {
    if outbound.promised.is_some() {
        encode_promised(outbound, out);
    } else {
        encode_outbound(outbound, out);
    }
}

fn outbound_bytes(bytes: &[u8]) {
    let raw = Bytes::copy_from_slice(bytes);
    let Ok(outbound) = decode_outbound(&raw) else {
        // Strict code-13 decoders may only narrow decode_outbound.
        assert!(decode_outbound_hint_only(&raw).is_err());
        assert!(decode_outbound_fields(&raw).is_err());
        return;
    };
    let is_not_leader = matches!(
        &outbound.reply,
        Reply::Refused(r) if r.code == RefusalCode::NotLeader
    );
    if is_not_leader {
        let hint_only = decode_outbound_hint_only(&raw);
        let fields = decode_outbound_fields(&raw);
        assert_ne!(
            hint_only.is_ok(),
            fields.is_ok(),
            "a valid code-13 outbound must be either hint-only or TLV field-block"
        );
        if let Ok(h) = hint_only {
            assert_eq!(h, outbound);
        }
        if let Ok(f) = fields {
            assert_eq!(f, outbound);
        }
        let mut hint = Vec::new();
        encode_outbound_hint_only(&outbound, &mut hint);
        let hint_back = decode_outbound_hint_only(&Bytes::from(hint))
            .expect("a written hint-only outbound reads back");
        if let (Reply::Refused(want), Reply::Refused(got)) = (&outbound.reply, &hint_back.reply) {
            assert_eq!((got.code, got.leader), (want.code, want.leader));
        }
    }
    let mut once = Vec::new();
    write_outbound(&outbound, &mut once);
    let once_bytes = Bytes::from(once.clone());
    let again = if is_not_leader {
        assert!(decode_outbound_hint_only(&once_bytes).is_err());
        decode_outbound_fields(&once_bytes).expect("a written code-13 outbound carries TLV fields")
    } else {
        decode_outbound(&once_bytes).expect("a written outbound reads back")
    };
    assert_eq!(again, outbound);
    let mut twice = Vec::new();
    write_outbound(&again, &mut twice);
    assert_eq!(once, twice, "one outbound, two encodings");
}

fn message_value(input: &mut Input<'_>) {
    let message = values::message(input);
    let mut out = Vec::new();
    encode_message(&message, &mut out);
    let back = decode_message(&Bytes::from(out)).expect("a message built here reads back");
    assert_eq!(back, message);
}

fn outbound_value(input: &mut Input<'_>) {
    let outbound = Outbound {
        request: input.u64(),
        reply: values::reply(input),
        promised: None,
    };
    let mut out = Vec::new();
    encode_outbound(&outbound, &mut out);
    let back = decode_outbound(&Bytes::from(out)).expect("an outbound built here reads back");
    assert_eq!(back, outbound);
}

/// The seed inputs: the messages and replies of the codec's own tests, as
/// bytes and as values.
pub fn seeds() -> Vec<Vec<u8>> {
    let position = Position {
        partition: 3,
        lsn: Lsn(77),
    };
    let mut command = Message::new(Kind::Command, 7);
    command.name = Bytes::from_static(b"deposit");
    command.key = Bytes::from_static(b"acct-1");
    command.payload = Bytes::from_static(b"100");
    command.credential = Bytes::from_static(b"tok");
    command.idem = Some(IdemKey(0x1234_5678_9abc_def0));
    let mut query = Message::new(Kind::Query, 8);
    query.name = Bytes::from_static(b"balance");
    query.key = Bytes::from_static(b"acct-1");
    query.after = Some(zr_gateway::After::Position(position));
    let mut subscribe = Message::new(Kind::Subscribe, 9);
    subscribe.key = Bytes::from_static(b"room");
    let mut subscribe_mark = Message::new(Kind::Subscribe, 10);
    subscribe_mark.key = Bytes::from_static(b"room");
    subscribe_mark.after = Some(zr_gateway::After::Mark(Box::new(
        zr_core::Mark::index(position, 1).with_run(zr_core::Run {
            kind: zr_core::RunKind::Strict,
            id: 42,
            floor: Lsn(1),
            hash: 0x1234,
        }),
    )));
    let replies = [
        Reply::Accepted {
            position,
            body: Bytes::from_static(b"100"),
        },
        Reply::Rejected {
            body: Bytes::from_static(b"insufficient"),
        },
        Reply::Answer {
            position,
            body: Bytes::from_static(b"42"),
        },
        Reply::Signalled,
        Reply::Subscribed {
            mark: zr_core::Mark::whole(position),
        },
        Reply::Subscribed {
            mark: zr_core::Mark::index(position, 2).with_run(zr_core::Run {
                kind: zr_core::RunKind::ViewRelaxed,
                id: 7,
                floor: Lsn(1),
                hash: 99,
            }),
        },
        Reply::Unsubscribed,
        Reply::Push {
            topic: Bytes::from_static(b"room"),
            place: zr_core::Place::untold(position),
            body: Bytes::from_static(b"hello"),
        },
        Reply::Push {
            topic: Bytes::from_static(b"room"),
            place: zr_core::Place::index(position, 3),
            body: Bytes::from_static(b"hello-indexed"),
        },
        Reply::Lagged {
            topic: Bytes::from_static(b"room"),
            position,
        },
        Reply::Refused(Refusal::overloaded(250)),
        Reply::BlobStored {
            blob: BlobRef {
                hash: [0xab; 32],
                len: 5,
            },
        },
        Reply::Blob {
            blob: BlobRef {
                hash: [0xcd; 32],
                len: 3,
            },
            body: Bytes::from_static(b"abc"),
        },
        Reply::Withheld {
            position,
            len: 70_000,
        },
    ];
    let mut seeds = Vec::new();
    for message in [&command, &query, &subscribe, &subscribe_mark] {
        let mut bytes = vec![0];
        encode_message(message, &mut bytes);
        seeds.push(bytes);
    }
    for (i, reply) in replies.into_iter().enumerate() {
        let mut bytes = vec![1];
        encode_outbound(
            &Outbound {
                request: i as u64,
                reply,
                promised: None,
            },
            &mut bytes,
        );
        seeds.push(bytes);
    }
    seeds.push(
        Script::new()
            .byte(2)
            .byte(3)
            .byte(0)
            .u64(5)
            .piece(b"deposit")
            .piece(b"acct-1")
            .piece(b"tok")
            .piece(b"100")
            .u64(1)
            .u64(2)
            .u32(3)
            .u64(77)
            .build(),
    );
    seeds.push(
        Script::new()
            .byte(3)
            .u64(4)
            .byte(6)
            .piece(b"room")
            .u32(3)
            .u64(77)
            .piece(b"hello")
            .build(),
    );
    seeds.extend(bookkeeping_seeds(&subscribe));
    seeds
}

/// Writes the step by which the connection of [`bookkeeping`] asks for
/// `what`, one of the constants of [`Narrow`], under a new request id if
/// `id` is 0 and else under the id of its last subscribe, of the one before
/// or of the one before that, as `id` is 1, 2 or 3.
fn ask(script: &mut Script, what: u8, id: u8, other: bool) {
    script.byte(ASK).byte(narrow_byte(what, id, other));
}

/// Writes the step by which the backend refuses the first request waiting.
fn refuse(script: &mut Script, code: RefusalCode) {
    script.byte(0).byte(0).byte(7);
    write_refusal(script, code, "no", 0);
}

/// The seeds of [`bookkeeping`]: what the gateway's tests do to a
/// subscription and its request id. `subscribe` is a subscribe to send as
/// the bytes of a message.
fn bookkeeping_seeds(subscribe: &Message) -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();

    // A subscription, and everything else asked under its id while it
    // lasts; then its end, and a subscribe under the id again, which is
    // refused; then one under a new id with the other key, for a
    // subscription that lags, and a query under the id it leaves.
    let mut script = Script::new();
    script.byte(4).byte(0);
    ask(&mut script, Narrow::SUBSCRIBE, 0, false);
    answer(&mut script, Some(Kind::Subscribe), b"");
    for what in [
        Narrow::QUERY,
        Narrow::COMMAND,
        Narrow::SUBSCRIBE_UNDER,
        Narrow::STORE,
        Narrow::LOAD,
    ] {
        ask(&mut script, what, 1, false);
    }
    write_push(&mut script, b"pushed");
    ask(&mut script, Narrow::UNSUBSCRIBE, 1, false);
    answer(&mut script, Some(Kind::Unsubscribe), b"");
    ask(&mut script, Narrow::SUBSCRIBE_UNDER, 1, true);
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    answer(&mut script, Some(Kind::Subscribe), b"");
    script.byte(2).byte(0).byte(7).u16(3);
    ask(&mut script, Narrow::QUERY, 1, false);
    answer(&mut script, Some(Kind::Query), b"42");
    seeds.push(script.build());

    // Subscriptions the server ends: one with nothing waiting, one while
    // its unsubscribe waits, which is then refused, and one whose
    // unsubscribe is refused though the server had not ended it.
    let mut script = Script::new();
    script.byte(4).byte(0);
    for _ in 0..2 {
        ask(&mut script, Narrow::SUBSCRIBE, 0, false);
        answer(&mut script, Some(Kind::Subscribe), b"");
    }
    script.byte(3).byte(0);
    write_refusal(&mut script, RefusalCode::Stopped, "stopped", 0);
    ask(&mut script, Narrow::UNSUBSCRIBE, 1, false);
    script.byte(3).byte(0);
    write_refusal(&mut script, RefusalCode::Stopped, "stopped", 0);
    refuse(&mut script, RefusalCode::Stopped);
    ask(&mut script, Narrow::SUBSCRIBE, 0, false);
    answer(&mut script, Some(Kind::Subscribe), b"");
    ask(&mut script, Narrow::UNSUBSCRIBE, 1, false);
    refuse(&mut script, RefusalCode::Stopped);
    seeds.push(script.build());

    // The two ways a client had of leaving the backend with a subscription
    // the gateway had forgotten, both refused now: a subscribe under the id
    // of a query that waits for its answer, and one under the id of a
    // subscription that lagged while its unsubscribe waits. Then a
    // subscription the carrier lets go of before it is answered, and one
    // that is refused at once because the backend takes nothing.
    let mut script = Script::new();
    script.byte(4).byte(2);
    ask(&mut script, Narrow::SUBSCRIBE, 0, false);
    refuse(&mut script, RefusalCode::Stopped);
    ask(&mut script, Narrow::QUERY, 1, false);
    ask(&mut script, Narrow::SUBSCRIBE_UNDER, 1, false);
    answer(&mut script, Some(Kind::Query), b"42");
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    answer(&mut script, Some(Kind::Subscribe), b"");
    ask(&mut script, Narrow::UNSUBSCRIBE, 1, true);
    script.byte(2).byte(0).byte(7).u16(3);
    ask(&mut script, Narrow::SUBSCRIBE_UNDER, 1, true);
    answer(&mut script, Some(Kind::Unsubscribe), b"");
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    script.byte(DROP).byte(1);
    answer(&mut script, Some(Kind::Subscribe), b"");
    script.byte(4).byte(1);
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    script.byte(4).byte(0);
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    ask(&mut script, Narrow::UNSUBSCRIBE, 1, true);
    answer(&mut script, Some(Kind::Subscribe), b"");
    answer(&mut script, Some(Kind::Unsubscribe), b"");
    seeds.push(script.build());

    // A budget with room for six bytes of keys: a key of five fits, a
    // second does not, a key of one does; and a subscribe that arrives as
    // the bytes of a message once the first has gone.
    let mut script = Script::new();
    script.byte(4).byte(1).byte(6);
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    ask(&mut script, Narrow::SUBSCRIBE, 0, true);
    ask(&mut script, Narrow::SUBSCRIBE, 0, false);
    answer(&mut script, Some(Kind::Subscribe), b"");
    answer(&mut script, Some(Kind::Subscribe), b"");
    script.byte(DROP).byte(3);
    let mut bytes = Vec::new();
    encode_message(subscribe, &mut bytes);
    script.byte(DECODED).piece(&bytes);
    answer(&mut script, Some(Kind::Subscribe), b"");
    seeds.push(script.build());

    // Appended seeds for RefusalCode::Moved (code 18) and NotLeader (code 13)
    // in hint-only, empty TLV, full TLV (ids 1..=7 with repeated id 5),
    // unknown-field-skipping, and out-of-order forms. Keeping these at the end
    // leaves earlier seed indices untouched.
    let moved_none = Outbound::new(20, Reply::Refused(Refusal::moved(None, "moved")));
    let moved_part = Outbound::new(21, Reply::Refused(Refusal::moved(Some(7), "moved")));
    let nl_plain = Outbound::new(22, Reply::Refused(Refusal::not_leader(Some(1), "backup")));
    let nl_full = Outbound::new(
        23,
        Reply::Refused(
            Refusal::not_leader(Some(1), "backup")
                .with_partition(5)
                .with_route(
                    RefusalRoute::default()
                        .with_address("n1:7")
                        .with_epoch(9)
                        .with_view(2)
                        .with_members(vec![(0, "n0:7".into()), (1, String::new())])
                        .with_own(true)
                        .with_count(3),
                ),
        ),
    );
    for out in [&moved_none, &moved_part, &nl_plain, &nl_full] {
        let mut bytes = vec![1];
        encode_outbound(out, &mut bytes);
        seeds.push(bytes);
    }
    let mut nl_hint = vec![1];
    encode_outbound_hint_only(&nl_plain, &mut nl_hint);
    seeds.push(nl_hint);
    // Code 13 TLV with unknown ids (0, 8, 99) and explicit count == 0.
    seeds.push(vec![
        1, 9, 24, 13, 0, 0, 0, 0, 0, 1, 17, 0, 2, 0xaa, 0xbb, 3, 1, 5, 7, 1, 0, 8, 3, 1, 2, 3, 99,
        0,
    ]);
    // Code 13 TLV with out-of-order field ids (4 before 3).
    seeds.push(vec![1, 9, 25, 13, 0, 0, 0, 0, 0, 1, 6, 4, 1, 1, 3, 1, 1]);

    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client of [`bookkeeping`] is of use only while the gateway takes
    /// a good share of its subscribes and refuses a share. Every byte it can
    /// be given is asked once here, with everything answered as it comes.
    #[test]
    fn the_narrow_client_has_subscribes_taken_and_subscribes_refused() {
        let mut gateway = Gateway::new(Waiting::default(), Checks::new(), Limits::default());
        let mut state = ConnState::new(ConnInfo::memory(1));
        let mut client = NarrowClient::default();
        let (mut taken, mut not_new, mut refused) = (0u64, 0u64, 0u64);
        for i in 0..=255u8 {
            // Every byte once, in an order that mixes what is asked.
            let asked = client.ask(i.wrapping_mul(91).wrapping_add(7));
            let mut conn = gateway.conn(&mut state);
            match asked {
                Narrow::Message(message) if message.kind == Kind::Subscribe => {
                    match conn.submit(*message) {
                        Ok(()) => taken += 1,
                        Err(refusal) => {
                            assert_eq!(refusal.code, RefusalCode::BadMessage, "{refusal:?}");
                            refused += 1;
                            not_new += u64::from(refusal.detail.contains("greater than"));
                        }
                    }
                }
                Narrow::Message(message) => {
                    let _ = conn.submit(*message);
                }
                Narrow::Store(request) => {
                    let _ =
                        conn.store_blob(Message::store_blob(request), Bytes::from_static(b"blob"));
                }
                Narrow::Load(request) => {
                    let _ = conn.load_blob(Message::load_blob(request), BLOB);
                }
            }
            while let Some(mut out) = gateway.backend_mut().answer(&mut Input::new(&[])) {
                gateway.outgoing(&mut state, &mut out);
            }
            gateway
                .backend()
                .agrees_with("the narrow client", state.subscriptions());
        }
        // 64 of the 256 bytes ask for a subscription: 32 under a new id
        // whatever else they say, and 32 under the id they name, which is a
        // new one for 8 of them and for those that name a subscribe that
        // has not been made yet.
        assert_eq!(taken + refused, 64);
        assert_eq!(gateway.backend().subscribes, taken);
        assert!(taken >= 40, "{taken} subscribes taken");
        assert!(refused >= 12, "{refused} subscribes refused");
        assert!(
            not_new >= 1,
            "{not_new} subscribes refused for an id that was not new"
        );
    }

    #[test]
    fn promised_outbound_bytes_round_trip() {
        let position = Position {
            partition: 3,
            lsn: Lsn(77),
        };
        let cases = [
            Outbound {
                request: 255,
                reply: Reply::Accepted {
                    position,
                    body: Bytes::from_static(b"ok"),
                },
                promised: Some(zr_gateway::message::Promised {
                    incarnation: 0,
                    durable_through: Lsn(0),
                }),
            },
            Outbound {
                request: 639,
                reply: Reply::Subscribed {
                    mark: zr_core::Mark::whole(position),
                },
                promised: Some(zr_gateway::message::Promised {
                    incarnation: 1,
                    durable_through: Lsn(1),
                }),
            },
        ];
        for outbound in cases {
            let mut bytes = Vec::new();
            encode_promised(&outbound, &mut bytes);
            outbound_bytes(&bytes);
        }
        // Non-canonical tag 13 (whole fact, no run) wrapped in tag 14.
        let mut non_canonical = vec![14, 1, 2, 3, 13];
        non_canonical.extend_from_slice(&3u32.to_le_bytes());
        non_canonical.extend_from_slice(&77u64.to_le_bytes());
        non_canonical.extend_from_slice(&[0, 0]);
        outbound_bytes(&non_canonical);
    }

    #[test]
    fn moved_and_not_leader_tlv_fuzz_paths() {
        for seed in seeds() {
            run(&seed);
        }
        // Invalid TLV forms and out-of-range Moved partition must be rejected cleanly.
        let invalids: &[&[u8]] = &[
            // Duplicate field 1
            &[1, 9, 1, 13, 0, 0, 0, 0, 0, 1, 4, 1, 0, 1, 0],
            // Duplicate unknown field 8
            &[1, 9, 1, 13, 0, 0, 0, 0, 0, 1, 4, 8, 0, 8, 0],
            // Partition length 3 (must be 4)
            &[1, 9, 1, 13, 0, 0, 0, 0, 0, 1, 5, 2, 3, 0, 0, 0],
            // Non-empty own field 6
            &[1, 9, 1, 13, 0, 0, 0, 0, 0, 1, 3, 6, 1, 0],
            // Invalid UTF-8 in field 1
            &[1, 9, 1, 13, 0, 0, 0, 0, 0, 1, 3, 1, 1, 0xff],
            // Moved partition u32::MAX + 2 (out of range)
            &[1, 9, 1, 18, 0, 0, 0, 0, 0, 0x81, 0x80, 0x80, 0x80, 0x10],
        ];
        for bad in invalids {
            run(bad);
        }
    }
}
