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
//! (DX0853).

use bytes::Bytes;
use zr_core::{BlobRef, IdemKey, Lsn, Position, Refusal};
use zr_gateway::codec::{decode_message, decode_outbound, encode_message, encode_outbound};
use zr_gateway::{Kind, Message, Outbound, Reply};

use crate::input::{Input, Script};
use crate::values;
use crate::work::{Linear, counted};

/// The allocations one run may make, for each byte of input.
const ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 4,
};

/// Runs one input.
pub fn run(data: &[u8]) {
    let ((), allocations) = counted(|| {
        let mut input = Input::new(data);
        match input.byte() % 4 {
            0 => message_bytes(input.rest()),
            1 => outbound_bytes(input.rest()),
            2 => message_value(&mut input),
            _ => outbound_value(&mut input),
        }
    });
    ALLOCATIONS.check("gateway codec allocations", allocations, data.len() as u64);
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

fn outbound_bytes(bytes: &[u8]) {
    let Ok(outbound) = decode_outbound(&Bytes::copy_from_slice(bytes)) else {
        return;
    };
    let mut once = Vec::new();
    encode_outbound(&outbound, &mut once);
    let again = decode_outbound(&Bytes::from(once.clone())).expect("a written outbound reads back");
    assert_eq!(again, outbound);
    let mut twice = Vec::new();
    encode_outbound(&again, &mut twice);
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
    query.after = Some(position);
    let mut subscribe = Message::new(Kind::Subscribe, 9);
    subscribe.key = Bytes::from_static(b"room");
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
        Reply::Subscribed { position },
        Reply::Unsubscribed,
        Reply::Push {
            topic: Bytes::from_static(b"room"),
            position,
            body: Bytes::from_static(b"hello"),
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
    ];
    let mut seeds = Vec::new();
    for message in [&command, &query, &subscribe] {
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
    seeds
}
