//! `fuzz_shm_ring`: live [`zr_io::shm::ShmSender`] and
//! [`zr_io::shm::ShmReceiver`] driven over [`zr_io::shm::HeapShm`].
//!
//! Arbitrary bytes drive three modes selected by the first byte:
//! - Mode 0: raw-poked [`HeapShm`] drained via live [`ShmReceiver::try_read`]
//!   and differentially compared against [`zr_io::shm::decode_single_ring`].
//! - Mode 1: interleaved duplex [`ShmSender::try_write`],
//!   [`ShmReceiver::try_read`], and [`ShmSender::close`] with optional
//!   mid-flight header and ring-byte pokes (asserting exact FIFO while untainted
//!   and zero panics/OOB/infinite loops when tainted).
//! - Mode 2: wrap-boundary focus placing indices at `cap - 3`, `cap - 2`,
//!   `cap - 1`, `cap`, and near `u64::MAX` to stress split-header and
//!   split-payload ring wrap-around through the live reader and writer.

use zr_io::shm::{FRAME_HEADER_LEN, HeapShm, ReadStatus, ShmError, decode_single_ring};

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

/// Longest input accepted by `fuzz_shm_ring` (matches `scripts/fuzz.sh`).
const MAX_INPUT_BYTES: usize = 65_536;

/// Maximum scripted steps executed in modes 1 and 2.
const MAX_SCRIPT_STEPS: usize = 64;

/// Per-input heap allocation bound (D462).
const ALLOCATIONS: Linear = Linear {
    base: 64,
    per_unit: 4,
};

/// Runs one `fuzz_shm_ring` input.
pub fn run(data: &[u8]) {
    if data.is_empty() || data.len() > MAX_INPUT_BYTES {
        return;
    }
    let units = data.len() as u64;
    let (_, allocations) = counted(|| {
        let mut input = Input::new(data);
        match input.byte() % 3 {
            0 => fuzz_raw_poked_diff(&mut input),
            1 => fuzz_live_duplex(&mut input),
            _ => fuzz_wrap_boundaries(&mut input),
        }
    });
    ALLOCATIONS.check("shm ring allocations", allocations, units);
}

fn cap_from_byte(b: u8) -> usize {
    1usize << (4 + (b % 5)) // 16..=256 bytes
}

fn max_frame_for(cap: usize, hint: u8) -> usize {
    let ceiling = cap - FRAME_HEADER_LEN;
    1 + (usize::from(hint) % ceiling)
}

/// Mode 0: poke arbitrary header indices and ring bytes into `HeapShm`, drain
/// through live `ShmReceiver::try_read`, and compare against `decode_single_ring`.
fn fuzz_raw_poked_diff(input: &mut Input<'_>) {
    let cap = cap_from_byte(input.byte());
    let max_frame = max_frame_for(cap, input.byte());
    let head = input.u64();
    let tail = input.u64();
    let closed = input.u64();
    let src = input.rest();

    let mut ring_snapshot = vec![0u8; cap];
    let copy_len = src.len().min(cap);
    ring_snapshot[..copy_len].copy_from_slice(&src[..copy_len]);

    let (shm, _tx, _rx) = HeapShm::pair_at(cap, max_frame, head).expect("valid heap shm");
    shm.poke_u64(shm.head_offset(), head);
    shm.poke_u64(shm.tail_offset(), tail);
    shm.poke_u64(shm.closed_offset(), closed);
    shm.poke_slice(shm.ring_offset(), &ring_snapshot);

    let mut rx = shm.receiver_at(head);
    let max_frames = cap / FRAME_HEADER_LEN;
    let oracle = decode_single_ring(head, tail, closed, max_frame, &ring_snapshot, max_frames);

    let mut live_frames = Vec::new();
    let mut buf = Vec::new();
    let mut live_closed = None;
    let mut live_err = None;
    for _ in 0..=max_frames {
        match rx.try_read(&mut buf) {
            Ok(ReadStatus::Frame) => {
                assert!(buf.len() <= max_frame);
                live_frames.push(buf.clone());
            }
            Ok(ReadStatus::Empty) => {
                live_closed = Some(false);
                break;
            }
            Ok(ReadStatus::Closed) => {
                live_closed = Some(true);
                break;
            }
            Err(err) => {
                assert!(rx.is_faulted());
                live_err = Some(err);
                break;
            }
        }
    }

    match oracle {
        Ok(dec) => {
            assert!(
                live_err.is_none(),
                "live receiver rejected valid snapshot: {live_err:?}"
            );
            assert_eq!(live_closed, Some(dec.closed));
            assert_eq!(live_frames, dec.frames);
        }
        Err(_) => {
            assert!(
                matches!(live_err, Some(ShmError::Protocol(_))),
                "live receiver accepted invalid snapshot: frames={live_frames:?} closed={live_closed:?}"
            );
        }
    }
}

/// Mode 1: interleaved duplex `ShmSender::try_write`, `ShmReceiver::try_read`,
/// and `close`, with mid-flight adversarial pokes.
fn fuzz_live_duplex(input: &mut Input<'_>) {
    let cap = cap_from_byte(input.byte());
    let max_frame = max_frame_for(cap, input.byte());
    let start = u64::from(input.u16());
    let (shm, mut tx, mut rx) = HeapShm::pair_at(cap, max_frame, start).expect("valid heap shm");

    let mut expected: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let mut tainted = false;
    let mut closed_tx = false;
    let mut out = Vec::new();

    for _ in 0..MAX_SCRIPT_STEPS {
        if input.is_empty() {
            break;
        }
        match input.byte() % 7 {
            0 | 1 => {
                let piece = input.piece();
                match tx.try_write(piece) {
                    Ok(true) if !tainted => expected.push_back(piece.to_vec()),
                    Ok(true) | Ok(false) => {}
                    Err(ShmError::FrameTooLarge { len, max }) => {
                        assert!(len > max && max == max_frame);
                    }
                    Err(ShmError::Closed) => assert!(closed_tx),
                    Err(ShmError::Protocol(_)) => assert!(tainted && tx.is_faulted()),
                    Err(other) => panic!("unexpected shm write error: {other:?}"),
                }
            }
            2 | 3 => match rx.try_read(&mut out) {
                Ok(ReadStatus::Frame) => {
                    assert!(out.len() <= max_frame);
                    if !tainted {
                        let want = expected.pop_front().expect("frame without matching write");
                        assert_eq!(out, want);
                    }
                }
                Ok(ReadStatus::Empty) => {
                    if !tainted {
                        assert!(expected.is_empty());
                    }
                }
                Ok(ReadStatus::Closed) => {
                    if !tainted {
                        assert!(closed_tx && expected.is_empty());
                    }
                }
                Err(ShmError::Protocol(_)) => assert!(tainted && rx.is_faulted()),
                Err(other) => panic!("unexpected shm read error: {other:?}"),
            },
            4 => {
                tx.close();
                closed_tx = true;
            }
            5 => {
                // Poke a ring data byte mid-flight.
                tainted = true;
                let off = shm.ring_offset() + (usize::from(input.u16()) & (cap - 1));
                let cur = shm.peek(off);
                shm.poke(off, cur ^ input.byte().max(1));
            }
            _ => {
                // Poke a header control word mid-flight.
                tainted = true;
                let target = match input.byte() % 3 {
                    0 => shm.head_offset(),
                    1 => shm.tail_offset(),
                    _ => shm.closed_offset(),
                };
                let val = match input.byte() % 4 {
                    0 => u64::MAX,
                    1 => shm.peek_u64(target).wrapping_add(1),
                    2 => shm.peek_u64(target).wrapping_sub(1),
                    _ => input.u64(),
                };
                shm.poke_u64(target, val);
            }
        }
    }
}

/// Mode 2: wrap-boundary focus covering `cap - 3`, `cap - 2`, `cap - 1`, `cap`,
/// and near `u64::MAX` index wrap.
fn fuzz_wrap_boundaries(input: &mut Input<'_>) {
    let cap = cap_from_byte(input.byte());
    let max_frame = max_frame_for(cap, input.byte());
    let start = match input.byte() % 6 {
        0 => (cap - 3) as u64,
        1 => (cap - 2) as u64,
        2 => (cap - 1) as u64,
        3 => cap as u64,
        4 => u64::MAX - (cap as u64 / 2),
        _ => u64::MAX - 2,
    };

    let (_shm, mut tx, mut rx) = HeapShm::pair_at(cap, max_frame, start).expect("valid heap shm");
    let mut expected: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
    let mut out = Vec::new();
    let mut overflow_seen = false;

    for _ in 0..MAX_SCRIPT_STEPS {
        if input.is_empty() {
            break;
        }
        let op = input.byte() % 3;
        if op < 2 {
            let raw = input.piece();
            let capped_len = raw.len().min(max_frame);
            let payload = &raw[..capped_len];
            match tx.try_write(payload) {
                Ok(true) => expected.push_back(payload.to_vec()),
                Ok(false) => {}
                Err(ShmError::Protocol(_)) => {
                    // Near `u64::MAX`, checked_add must latch faulted instead of wrapping.
                    assert!(start > u64::MAX - (cap as u64) * 2 && tx.is_faulted());
                    overflow_seen = true;
                    break;
                }
                Err(other) => panic!("unexpected wrap write error: {other:?}"),
            }
        } else {
            match rx.try_read(&mut out) {
                Ok(ReadStatus::Frame) => {
                    let want = expected.pop_front().expect("extra frame at wrap boundary");
                    assert_eq!(out, want);
                }
                Ok(ReadStatus::Empty) => assert!(expected.is_empty()),
                Err(other) => panic!("unexpected wrap read error: {other:?}"),
                Ok(ReadStatus::Closed) => panic!("unexpected close before close()"),
            }
        }
    }

    if !overflow_seen {
        tx.close();
        loop {
            match rx.try_read(&mut out).expect("drain wrap ring") {
                ReadStatus::Frame => {
                    let want = expected.pop_front().expect("extra frame on drain");
                    assert_eq!(out, want);
                }
                ReadStatus::Closed => {
                    assert!(expected.is_empty());
                    break;
                }
                ReadStatus::Empty => panic!("closed ring returned Empty"),
            }
        }
    }
}

/// Deterministic starting corpus covering raw-poked valid/invalid mappings,
/// duplex wrap-around, adversarial pokes, and `u64::MAX` index edges.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();

    // 1. Mode 0: valid 16-byte ring with 2+2 split header and wrapped payload.
    let mut small = [0u8; 16];
    let payload = b"abcde";
    let hdr = (payload.len() as u32).to_le_bytes();
    for (i, &b) in hdr.iter().chain(payload.iter()).enumerate() {
        small[(14 + i) & 15] = b;
    }
    let tail = 14u64 + (FRAME_HEADER_LEN + payload.len()) as u64;
    seeds.push(
        Script::new()
            .byte(0)
            .byte(0) // cap = 16
            .byte(11) // max_frame = 12
            .u64(14)
            .u64(tail)
            .u64(1)
            .raw(&small)
            .build(),
    );

    // 2. Mode 0: tail < head.
    seeds.push(
        Script::new()
            .byte(0)
            .byte(0)
            .byte(11)
            .u64(10)
            .u64(9)
            .u64(0)
            .raw(&small)
            .build(),
    );

    // 3. Mode 0: tail - head > cap.
    seeds.push(
        Script::new()
            .byte(0)
            .byte(0)
            .byte(11)
            .u64(0)
            .u64(17)
            .u64(0)
            .raw(&small)
            .build(),
    );

    // 4. Mode 0: invalid closed flag (2).
    seeds.push(
        Script::new()
            .byte(0)
            .byte(0)
            .byte(11)
            .u64(14)
            .u64(tail)
            .u64(2)
            .raw(&small)
            .build(),
    );

    // 5. Mode 0: u32::MAX frame length.
    let mut huge = [0u8; 16];
    huge[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    seeds.push(
        Script::new()
            .byte(0)
            .byte(0)
            .byte(11)
            .u64(0)
            .u64(8)
            .u64(0)
            .raw(&huge)
            .build(),
    );

    // 6. Mode 0: truncated 2-byte header near u64::MAX.
    seeds.push(
        Script::new()
            .byte(0)
            .byte(0)
            .byte(11)
            .u64(u64::MAX - 2)
            .u64(u64::MAX)
            .u64(0)
            .raw(&huge)
            .build(),
    );

    // 7. Mode 1: clean duplex wrap-around + close.
    let mut s = Script::new();
    s.byte(1)
        .byte(1) // cap = 32
        .byte(19) // max_frame = 20
        .u16(30) // 2+2 header wrap
        .byte(0)
        .piece(b"alpha")
        .byte(0)
        .piece(b"beta")
        .byte(2)
        .byte(0)
        .piece(b"gamma")
        .byte(4)
        .byte(2)
        .byte(2)
        .byte(2);
    seeds.push(s.build());

    // 8. Mode 1: mid-flight ring and header pokes.
    let mut s = Script::new();
    s.byte(1)
        .byte(0) // cap = 16
        .byte(9)
        .u16(0)
        .byte(0)
        .piece(b"ok")
        .byte(5)
        .u16(0)
        .byte(0xff)
        .byte(6)
        .byte(1)
        .byte(0)
        .byte(2)
        .byte(6)
        .byte(2)
        .byte(1)
        .byte(2);
    seeds.push(s.build());

    // 9. Mode 2: cap - 2 header split and wrapped payload.
    let mut s = Script::new();
    s.byte(2)
        .byte(0) // cap = 16
        .byte(11) // max_frame = 12
        .byte(1) // start = cap - 2 = 14
        .byte(0)
        .piece(b"wrap!")
        .byte(2)
        .byte(0)
        .piece(b"xyz")
        .byte(2);
    seeds.push(s.build());

    // 10. Mode 2: cap - 3 header split.
    let mut s = Script::new();
    s.byte(2)
        .byte(0) // cap = 16
        .byte(11)
        .byte(0) // start = cap - 3 = 13
        .byte(0)
        .piece(b"123456")
        .byte(2);
    seeds.push(s.build());

    // 11. Mode 2: u64::MAX - 2 overflow guard.
    let mut s = Script::new();
    s.byte(2)
        .byte(0)
        .byte(11)
        .byte(5) // start = u64::MAX - 2
        .byte(0)
        .piece(b"edge");
    seeds.push(s.build());

    // 12. Mode 2: cap - 1 header split.
    let mut s = Script::new();
    s.byte(2)
        .byte(1) // cap = 32
        .byte(19)
        .byte(2) // start = cap - 1 = 31
        .byte(0)
        .piece(b"split-payload-wrap")
        .byte(2);
    seeds.push(s.build());

    seeds
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert_eq!(corpus.len(), 12);
        for seed in &corpus {
            run(seed);
        }
    }

    #[test]
    fn empty_and_oversized_inputs_do_not_panic() {
        run(&[]);
        run(&[0]);
        run(&[1]);
        run(&[2]);
        let big = vec![0x5a; MAX_INPUT_BYTES + 256];
        run(&big);
    }

    #[test]
    fn wrap_around_header_2_plus_2_and_payload_split_via_live_ring() {
        // cap = 16, max_frame = 12, start = cap - 2 = 14:
        // header spans bytes [14, 15, 0, 1] and payload "abcdef" spans [2..8].
        let mut s = Script::new();
        s.byte(2)
            .byte(0) // cap = 16
            .byte(11) // max_frame = 12
            .byte(1) // start = cap - 2
            .byte(0)
            .piece(b"abcdef")
            .byte(2)
            .byte(0)
            .piece(b"123456789")
            .byte(2);
        run(&s.build());

        // Also check Mode 0 differential decoding on a 2+2 split header + wrapped payload.
        let mut ring = [0u8; 16];
        let payload = b"01234567";
        let hdr = (payload.len() as u32).to_le_bytes();
        for (i, &b) in hdr.iter().chain(payload.iter()).enumerate() {
            ring[(14 + i) & 15] = b;
        }
        let tail = 14u64 + (FRAME_HEADER_LEN + payload.len()) as u64;
        let input = Script::new()
            .byte(0)
            .byte(0) // cap = 16
            .byte(11) // max_frame = 12
            .u64(14)
            .u64(tail)
            .u64(0)
            .raw(&ring)
            .build();
        run(&input);
    }
}
