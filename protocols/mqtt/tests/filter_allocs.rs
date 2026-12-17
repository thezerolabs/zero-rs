//! A SUBSCRIBE or an UNSUBSCRIBE with far too many topic filters costs the
//! decoder no more than one with a single filter too many: it stops where
//! the first one too many begins and builds nothing for the rest. The
//! allocator counts for the whole process, so this binary holds this one
//! test only.

use std::hint::black_box;

use zero_rs_mqtt::codec::{DecodeError, Decoder, Packet};
use zr_base::alloc::Counting;

#[global_allocator]
static ALLOCATOR: Counting = Counting::new();

/// The most filters the limited decoder of this test takes in one packet:
/// what a connection may hold by default.
const LIMIT: usize = 256;

/// A packet from its first byte and its body.
fn raw(first: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![first];
    let mut len = body.len();
    loop {
        let mut byte = (len % 128) as u8;
        len /= 128;
        if len > 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if len == 0 {
            break;
        }
    }
    out.extend_from_slice(body);
    out
}

/// A SUBSCRIBE with `n` filters, each asked for at QoS 1.
fn subscribe(n: usize) -> Vec<u8> {
    let mut body = vec![0, 1];
    for i in 0..n {
        let filter = format!("t/key-{i:05}");
        body.extend_from_slice(&(filter.len() as u16).to_be_bytes());
        body.extend_from_slice(filter.as_bytes());
        body.push(1);
    }
    raw(0x82, &body)
}

/// An UNSUBSCRIBE with `n` filters.
fn unsubscribe(n: usize) -> Vec<u8> {
    let mut body = vec![0, 1];
    for i in 0..n {
        let filter = format!("t/key-{i:05}");
        body.extend_from_slice(&(filter.len() as u16).to_be_bytes());
        body.extend_from_slice(filter.as_bytes());
    }
    raw(0xa2, &body)
}

/// How many filters a packet was decoded with, or why it was refused.
type Outcome = Result<usize, DecodeError>;

/// Gives the whole of `bytes` to `decoder` in one piece. Returns how many
/// allocations decoding made, and what came of it. The packet is let go
/// of only after the count is taken.
fn decode(mut decoder: Decoder, bytes: &[u8]) -> (u64, Outcome) {
    ALLOCATOR.start();
    let decoded = black_box(decoder.decode(black_box(bytes)));
    let allocations = ALLOCATOR.stop();
    let outcome = decoded.map(|(used, packet)| {
        assert_eq!(used, bytes.len());
        match packet {
            Some(Packet::Subscribe(subscribe)) => subscribe.requests.len(),
            Some(Packet::Unsubscribe(unsubscribe)) => unsubscribe.filters.len(),
            other => panic!("not a SUBSCRIBE or an UNSUBSCRIBE: {other:?}"),
        }
    });
    (allocations, outcome)
}

fn limited() -> Decoder {
    Decoder::new(usize::MAX).with_max_filters(LIMIT)
}

fn unlimited() -> Decoder {
    Decoder::new(usize::MAX)
}

/// The fewest allocations of three decodes of `bytes` with a fresh decoder
/// from `make`, and the outcome. The allocator counts every thread of the
/// process, so the test harness's own threads may allocate during one
/// measurement under load; the decoder's own count is the least seen.
fn fewest(make: fn() -> Decoder, bytes: &[u8]) -> (u64, Outcome) {
    let (mut least, outcome) = decode(make(), bytes);
    for _ in 0..2 {
        let (count, again) = decode(make(), bytes);
        assert_eq!(again, outcome);
        least = least.min(count);
    }
    (least, outcome)
}

#[test]
fn filters_past_the_limit_are_not_built() {
    for packet in [subscribe, unsubscribe] {
        // As many as are allowed are decoded, every one.
        let (at_limit, outcome) = fewest(limited, &packet(LIMIT));
        assert_eq!(outcome, Ok(LIMIT));

        // One too many is refused, and so are ten thousand, for exactly
        // what the one too many cost: the list of filters stopped growing
        // at the limit, however many more the packet held.
        let (one_over, outcome) = fewest(limited, &packet(LIMIT + 1));
        assert_eq!(outcome, Err(DecodeError::TooManyFilters));
        let (far_over, outcome) = fewest(limited, &packet(10_000));
        assert_eq!(outcome, Err(DecodeError::TooManyFilters));
        assert_eq!(far_over, one_over);
        assert_eq!(far_over, at_limit);

        // The count can tell the two apart: a decoder with no limit builds
        // all ten thousand, and its list grows several times more.
        let (all, outcome) = fewest(unlimited, &packet(10_000));
        assert_eq!(outcome, Ok(10_000));
        assert!(all > far_over, "{all} against {far_over}");
        let (few, outcome) = fewest(unlimited, &packet(LIMIT + 1));
        assert_eq!(outcome, Ok(LIMIT + 1));
        assert!(all > few, "{all} against {few}");
    }
}
