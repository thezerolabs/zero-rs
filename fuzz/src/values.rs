//! Gateway messages and replies built from a fuzz input, for the targets
//! that carry them.

use bytes::Bytes;
use zr_core::{BlobRef, IdemKey, Lsn, Position, Refusal, RefusalCode};
use zr_gateway::{Kind, Message, Reply};

use crate::input::{Input, Script};

/// One of the five kinds.
pub fn kind(b: u8) -> Kind {
    match b % 5 {
        0 => Kind::Command,
        1 => Kind::Query,
        2 => Kind::Signal,
        3 => Kind::Subscribe,
        _ => Kind::Unsubscribe,
    }
}

/// A position anywhere.
pub fn position(input: &mut Input<'_>) -> Position {
    Position {
        partition: input.u32(),
        lsn: Lsn(input.u64()),
    }
}

/// Bytes, as a piece of the input.
pub fn bytes(input: &mut Input<'_>) -> Bytes {
    Bytes::copy_from_slice(input.piece())
}

/// A message: a byte of flags, the kind, the request id, the name, the key,
/// the credential and the payload, and then an idempotency key and a
/// position if the flags ask for them.
pub fn message(input: &mut Input<'_>) -> Message {
    let flags = input.byte();
    let mut message = Message::new(kind(input.byte()), input.u64());
    message.name = Bytes::from(String::from_utf8_lossy(input.piece()).into_owned());
    message.key = bytes(input);
    message.credential = bytes(input);
    message.payload = bytes(input);
    if flags & 1 != 0 {
        message.idem = Some(IdemKey(
            u128::from(input.u64()) << 64 | u128::from(input.u64()),
        ));
    }
    if flags & 2 != 0 {
        message.after = Some(position(input));
    }
    message
}

/// Writes `message` as [`message`] reads it. Every field must fit a piece.
pub fn write_message(script: &mut Script, message: &Message) {
    let flags = u8::from(message.idem.is_some()) | u8::from(message.after.is_some()) << 1;
    script
        .byte(flags)
        .byte(match message.kind {
            Kind::Command => 0,
            Kind::Query => 1,
            Kind::Signal => 2,
            Kind::Subscribe => 3,
            Kind::Unsubscribe => 4,
        })
        .u64(message.request)
        .piece(&message.name)
        .piece(&message.key)
        .piece(&message.credential)
        .piece(&message.payload);
    if let Some(idem) = message.idem {
        script.u64((idem.0 >> 64) as u64).u64(idem.0 as u64);
    }
    if let Some(after) = message.after {
        script.u32(after.partition).u64(after.lsn.0);
    }
}

/// A refusal of any kind, with a detail and a time to retry after.
pub fn refusal(input: &mut Input<'_>) -> Refusal {
    let code = RefusalCode::from_u8(input.byte() % 12 + 1).expect("codes run from 1 to 12");
    let mut refusal = Refusal::new(code, String::from_utf8_lossy(input.piece()).into_owned());
    refusal.retry_after_ms = input.u32();
    refusal
}

/// A blob reference: up to 32 bytes of hash, the rest zero, and a length.
pub fn blob(input: &mut Input<'_>) -> BlobRef {
    let mut hash = [0u8; 32];
    let given = input.take(32);
    hash[..given.len()].copy_from_slice(given);
    BlobRef {
        hash,
        len: input.u64(),
    }
}

/// A reply of any of the eleven kinds.
pub fn reply(input: &mut Input<'_>) -> Reply {
    match input.byte() % 11 {
        0 => Reply::Accepted {
            position: position(input),
            body: bytes(input),
        },
        1 => Reply::Rejected { body: bytes(input) },
        2 => Reply::Answer {
            position: position(input),
            body: bytes(input),
        },
        3 => Reply::Signalled,
        4 => Reply::Subscribed {
            position: position(input),
        },
        5 => Reply::Unsubscribed,
        6 => Reply::Push {
            topic: bytes(input),
            position: position(input),
            body: bytes(input),
        },
        7 => Reply::Lagged {
            topic: bytes(input),
            position: position(input),
        },
        8 => Reply::BlobStored { blob: blob(input) },
        9 => Reply::Blob {
            blob: blob(input),
            body: bytes(input),
        },
        _ => Reply::Refused(refusal(input)),
    }
}
