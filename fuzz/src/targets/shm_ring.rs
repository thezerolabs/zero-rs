//! `fuzz_shm_ring`: untrusted shared-memory ring header and frame reader
//! ([`zr_io::shm`]).
//!
//! Arbitrary bytes drive three modes selected by the first byte:
//! - Mode 0: full mapping image decoded with [`zr_io::shm::decode_ring_from_bytes`];
//!   every valid image must satisfy capacity/size invariants and round-trip when
//!   re-encoded into a fresh mapping image.
//! - Mode 1: compact power-of-two single-ring snapshot (`8..=4096` bytes) decoded
//!   with [`zr_io::shm::decode_single_ring`] and cross-checked against an
//!   independent byte-by-byte wrap-around oracle.
//! - Mode 2: scripted SPSC write/read and adversarial corruption sequence
//!   (oversized lengths, `u32::MAX`, `tail < head`, `tail - head > cap`, bad
//!   `closed` flags, and mid-ring byte flips) verifying zero panics and strict
//!   rejection of every malformed state.

use zr_io::shm::{
    FRAME_HEADER_LEN, HEADER_SIZE, MAX_RING_CAP, META_SIZE, MIN_RING_CAP, OFFSET_C2S_CLOSED,
    OFFSET_C2S_HEAD, OFFSET_C2S_TAIL, OFFSET_RESERVED_START, OFFSET_S2C_CLOSED, OFFSET_S2C_HEAD,
    OFFSET_S2C_TAIL, ShmError, decode_ring_from_bytes, decode_single_ring, encode_header,
    mapping_size,
};

use crate::input::{Input, Script};
use crate::work::{Linear, counted};

/// Longest input accepted by `fuzz_shm_ring` (matches `scripts/fuzz.sh`).
const MAX_INPUT_BYTES: usize = 65_536;

/// Maximum frames decoded from one single-ring snapshot per iteration.
const MAX_FRAMES: usize = 1024;

/// Maximum steps executed in scripted mode 2.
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
            0 => fuzz_full_image(input.rest()),
            1 => fuzz_single_ring(&mut input),
            _ => fuzz_script(&mut input),
        }
    });
    ALLOCATIONS.check("shm ring allocations", allocations, units);
}

fn write_wrap(ring: &mut [u8], pos: &mut u64, data: &[u8]) {
    let cap = ring.len();
    let mask = (cap - 1) as u64;
    for &b in data {
        ring[(*pos & mask) as usize] = b;
        *pos = pos.wrapping_add(1);
    }
}

fn put_frame(ring: &mut [u8], pos: &mut u64, payload: &[u8]) {
    let hdr = (payload.len() as u32).to_le_bytes();
    write_wrap(ring, pos, &hdr);
    write_wrap(ring, pos, payload);
}

fn read_wrap_oracle(ring: &[u8], pos: u64, len: usize) -> Vec<u8> {
    let cap = ring.len();
    let mask = (cap - 1) as u64;
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        out.push(ring[(pos.wrapping_add(i as u64) & mask) as usize]);
    }
    out
}

/// Independent reference decoder checking every boundary rule byte-by-byte.
fn oracle_single_ring(
    head: u64,
    tail: u64,
    closed: u64,
    max_frame: usize,
    ring: &[u8],
    max_frames: usize,
) -> Option<(bool, Vec<Vec<u8>>)> {
    let cap = ring.len();
    if !(FRAME_HEADER_LEN..=MAX_RING_CAP).contains(&cap) || !cap.is_power_of_two() {
        return None;
    }
    let ceiling = cap - FRAME_HEADER_LEN;
    if (max_frame == 0 && ceiling > 0) || max_frame > ceiling || u32::try_from(max_frame).is_err() {
        return None;
    }
    let is_closed = match closed {
        0 => false,
        1 => true,
        _ => return None,
    };
    let diff = tail.checked_sub(head)?;
    if diff > cap as u64 {
        return None;
    }
    let mut avail = diff as usize;
    let mut pos = head;
    let mut frames = Vec::new();
    while avail > 0 {
        if frames.len() >= max_frames || avail < FRAME_HEADER_LEN {
            return None;
        }
        let mask = (cap - 1) as u64;
        let hb = [
            ring[(pos & mask) as usize],
            ring[(pos.wrapping_add(1) & mask) as usize],
            ring[(pos.wrapping_add(2) & mask) as usize],
            ring[(pos.wrapping_add(3) & mask) as usize],
        ];
        let len = u32::from_le_bytes(hb) as usize;
        if len > max_frame || FRAME_HEADER_LEN.checked_add(len)? > avail {
            return None;
        }
        let p_pos = pos.checked_add(FRAME_HEADER_LEN as u64)?;
        let next = p_pos.checked_add(len as u64)?;
        let payload = if len == 0 {
            Vec::new()
        } else {
            read_wrap_oracle(ring, p_pos, len)
        };
        frames.push(payload);
        pos = next;
        avail -= FRAME_HEADER_LEN + len;
    }
    Some((is_closed, frames))
}

fn fuzz_full_image(bytes: &[u8]) {
    let Ok(decoded) = decode_ring_from_bytes(bytes) else {
        return;
    };
    let h = decoded.header;
    assert!(h.cap.is_power_of_two() && (MIN_RING_CAP..=MAX_RING_CAP).contains(&h.cap));
    assert!((1..=h.cap - FRAME_HEADER_LEN).contains(&h.max_frame));
    assert_eq!(mapping_size(h.cap), Some(bytes.len()));

    for ring in [&decoded.c2s, &decoded.s2c] {
        assert!(ring.tail >= ring.head);
        let used = (ring.tail - ring.head) as usize;
        assert!(used <= h.cap);
        let encoded_sum: usize = ring
            .frames
            .iter()
            .map(|f| {
                assert!(f.len() <= h.max_frame);
                FRAME_HEADER_LEN + f.len()
            })
            .sum();
        assert_eq!(encoded_sum, used);
    }

    // Re-encode the decoded frames into a fresh image and verify round-trip.
    let mut rebuilt = vec![0u8; bytes.len()];
    let meta = encode_header(h.cap, h.max_frame).expect("valid decoded header re-encodes");
    rebuilt[0..META_SIZE].copy_from_slice(&meta);

    let mut c2s_tail = 0u64;
    for f in &decoded.c2s.frames {
        put_frame(
            &mut rebuilt[HEADER_SIZE..HEADER_SIZE + h.cap],
            &mut c2s_tail,
            f,
        );
    }
    rebuilt[OFFSET_C2S_TAIL..OFFSET_C2S_TAIL + 8].copy_from_slice(&c2s_tail.to_le_bytes());
    rebuilt[OFFSET_C2S_CLOSED..OFFSET_C2S_CLOSED + 8]
        .copy_from_slice(&(u64::from(decoded.c2s.closed)).to_le_bytes());

    let mut s2c_tail = 0u64;
    for f in &decoded.s2c.frames {
        put_frame(&mut rebuilt[HEADER_SIZE + h.cap..], &mut s2c_tail, f);
    }
    rebuilt[OFFSET_S2C_TAIL..OFFSET_S2C_TAIL + 8].copy_from_slice(&s2c_tail.to_le_bytes());
    rebuilt[OFFSET_S2C_CLOSED..OFFSET_S2C_CLOSED + 8]
        .copy_from_slice(&(u64::from(decoded.s2c.closed)).to_le_bytes());

    let again = decode_ring_from_bytes(&rebuilt).expect("rebuilt image decodes");
    assert_eq!(again.header, decoded.header);
    assert_eq!(again.c2s.frames, decoded.c2s.frames);
    assert_eq!(again.c2s.closed, decoded.c2s.closed);
    assert_eq!(again.s2c.frames, decoded.s2c.frames);
    assert_eq!(again.s2c.closed, decoded.s2c.closed);
}

fn fuzz_single_ring(input: &mut Input<'_>) {
    let shift = 3 + (input.byte() % 10); // 8..=4096 bytes
    let cap = 1usize << shift;
    let max_frame = usize::from(input.u16());
    let head = input.u64();
    let tail = input.u64();
    let closed = input.u64();
    let src = input.rest();
    let mut ring = vec![0u8; cap];
    let copy_len = src.len().min(cap);
    ring[..copy_len].copy_from_slice(&src[..copy_len]);

    let got = decode_single_ring(head, tail, closed, max_frame, &ring, MAX_FRAMES);
    let want = oracle_single_ring(head, tail, closed, max_frame, &ring, MAX_FRAMES);
    match (got, want) {
        (Ok(decoded), Some((w_closed, w_frames))) => {
            assert_eq!(decoded.closed, w_closed);
            assert_eq!(decoded.head, head);
            assert_eq!(decoded.tail, tail);
            assert_eq!(decoded.frames, w_frames);
        }
        (Err(_), None) => {}
        (g, w) => panic!("single-ring decoder disagreed with oracle: got={g:?}, want={w:?}"),
    }
}

fn fuzz_script(input: &mut Input<'_>) {
    let shift = 4 + (input.byte() % 6); // 16..=512 bytes
    let cap = 1usize << shift;
    let max_frame = (cap - FRAME_HEADER_LEN).min(1 + usize::from(input.byte()));
    let mut ring = vec![0u8; cap];
    let mut head = u64::from(input.u16());
    let mut tail = head;
    let mut closed = 0u64;
    let mut expected: Vec<Vec<u8>> = Vec::new();
    let mut poisoned = false;

    for _ in 0..MAX_SCRIPT_STEPS {
        if input.is_empty() {
            break;
        }
        match input.byte() % 6 {
            0 | 1 => {
                // Legitimate producer append if space permits.
                let piece = input.piece();
                let need = FRAME_HEADER_LEN + piece.len();
                let used = tail.saturating_sub(head) as usize;
                if !poisoned && closed == 0 && piece.len() <= max_frame && used + need <= cap {
                    put_frame(&mut ring, &mut tail, piece);
                    expected.push(piece.to_vec());
                }
            }
            2 => {
                // Verify snapshot decodes cleanly (when unpoisoned) and drain.
                let res = decode_single_ring(head, tail, closed, max_frame, &ring, MAX_FRAMES);
                if !poisoned {
                    let dec = res.expect("unpoisoned ring must decode cleanly");
                    assert_eq!(dec.frames, expected);
                    assert_eq!(dec.closed, closed == 1);
                    head = tail;
                    expected.clear();
                } else if let Ok(dec) = res {
                    for f in &dec.frames {
                        assert!(f.len() <= max_frame);
                    }
                    head = tail;
                }
            }
            3 => {
                // Adversarial corruption of tail or closed flag.
                poisoned = true;
                match input.byte() % 4 {
                    0 => tail = head.saturating_sub(1),
                    1 => tail = head.saturating_add(cap as u64 + 1),
                    2 => closed = 2 + u64::from(input.byte()),
                    _ => {
                        let mut p = head;
                        write_wrap(&mut ring, &mut p, &u32::MAX.to_le_bytes());
                        if tail == head {
                            tail = head.saturating_add(FRAME_HEADER_LEN as u64);
                        }
                    }
                }
                let res = decode_single_ring(head, tail, closed, max_frame, &ring, MAX_FRAMES);
                if tail < head || tail - head > cap as u64 || closed > 1 {
                    assert!(matches!(res, Err(ShmError::Protocol(_))));
                }
            }
            4 => {
                // Flip a random ring byte (TOCTOU simulation).
                poisoned = true;
                let idx = usize::from(input.u16()) & (cap - 1);
                ring[idx] ^= input.byte().max(1);
                let _ = decode_single_ring(head, tail, closed, max_frame, &ring, MAX_FRAMES);
                head = tail;
            }
            _ => {
                // Clean close.
                if closed == 0 {
                    closed = 1;
                }
            }
        }
    }
}

/// Deterministic starting corpus covering valid wrap-around mappings, empty and
/// closed rings, header corruption, index lies, and adversarial scripts.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = Vec::new();

    // 1. Valid 4 KiB-per-ring mapping image with wrap-around on c2s and closed s2c.
    let cap = MIN_RING_CAP;
    let total = mapping_size(cap).expect("min ring size fits");
    let mut img = vec![0u8; total];
    img[0..META_SIZE].copy_from_slice(&encode_header(cap, 512).expect("valid header"));
    let c2s_head = (cap - 2) as u64;
    let mut c2s_tail = c2s_head;
    put_frame(
        &mut img[HEADER_SIZE..HEADER_SIZE + cap],
        &mut c2s_tail,
        b"wrap-frame",
    );
    put_frame(&mut img[HEADER_SIZE..HEADER_SIZE + cap], &mut c2s_tail, b"");
    img[OFFSET_C2S_HEAD..OFFSET_C2S_HEAD + 8].copy_from_slice(&c2s_head.to_le_bytes());
    img[OFFSET_C2S_TAIL..OFFSET_C2S_TAIL + 8].copy_from_slice(&c2s_tail.to_le_bytes());
    let mut s2c_tail = 0u64;
    put_frame(&mut img[HEADER_SIZE + cap..], &mut s2c_tail, b"hello");
    img[OFFSET_S2C_TAIL..OFFSET_S2C_TAIL + 8].copy_from_slice(&s2c_tail.to_le_bytes());
    img[OFFSET_S2C_CLOSED..OFFSET_S2C_CLOSED + 8].copy_from_slice(&1u64.to_le_bytes());
    seeds.push(Script::new().byte(0).raw(&img).build());

    // 2. Empty open valid mapping image.
    let mut empty = vec![0u8; total];
    empty[0..META_SIZE].copy_from_slice(&encode_header(cap, 1024).expect("valid header"));
    seeds.push(Script::new().byte(0).raw(&empty).build());

    // 3. Corrupted reserved padding in full mapping image.
    let mut bad_pad = empty.clone();
    bad_pad[OFFSET_RESERVED_START] = 1;
    seeds.push(Script::new().byte(0).raw(&bad_pad).build());

    // 4. Short truncated header in mode 0.
    seeds.push(Script::new().byte(0).raw(&empty[..32]).build());

    // 5. Mode 1: valid 16-byte single ring with header+payload wrap-around.
    let mut small = [0u8; 16];
    let mut t = 14u64;
    put_frame(&mut small, &mut t, b"abcde");
    put_frame(&mut small, &mut t, b"");
    seeds.push(
        Script::new()
            .byte(1)
            .byte(1) // shift 4 -> 16
            .u16(12)
            .u64(14)
            .u64(t)
            .u64(0)
            .raw(&small)
            .build(),
    );

    // 6. Mode 1: tail < head.
    seeds.push(
        Script::new()
            .byte(1)
            .byte(1)
            .u16(12)
            .u64(10)
            .u64(9)
            .u64(0)
            .raw(&small)
            .build(),
    );

    // 7. Mode 1: tail - head > cap.
    seeds.push(
        Script::new()
            .byte(1)
            .byte(1)
            .u16(12)
            .u64(0)
            .u64(17)
            .u64(0)
            .raw(&small)
            .build(),
    );

    // 8. Mode 1: u32::MAX frame length.
    let mut huge = [0u8; 16];
    huge[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
    seeds.push(
        Script::new()
            .byte(1)
            .byte(1)
            .u16(12)
            .u64(0)
            .u64(8)
            .u64(0)
            .raw(&huge)
            .build(),
    );

    // 9. Mode 1: invalid closed flag (2).
    seeds.push(
        Script::new()
            .byte(1)
            .byte(1)
            .u16(12)
            .u64(14)
            .u64(t)
            .u64(2)
            .raw(&small)
            .build(),
    );

    // 10. Mode 1: truncated 2-byte header right at the u64::MAX index ceiling.
    seeds.push(
        Script::new()
            .byte(1)
            .byte(1)
            .u16(12)
            .u64(u64::MAX - 2)
            .u64(u64::MAX)
            .u64(0)
            .raw(&huge)
            .build(),
    );

    // 11. Mode 2: valid write/read wrap-around script followed by close.
    let mut s = Script::new();
    s.byte(2)
        .byte(1) // cap = 32
        .byte(20) // max_frame = 21
        .u16(29) // near wrap boundary
        .byte(0)
        .piece(b"alpha")
        .byte(0)
        .piece(b"beta")
        .byte(2)
        .byte(0)
        .piece(b"gamma")
        .byte(5)
        .byte(2);
    seeds.push(s.build());

    // 12. Mode 2: adversarial length and index corruption script.
    let mut s = Script::new();
    s.byte(2)
        .byte(0) // cap = 16
        .byte(10)
        .u16(0)
        .byte(0)
        .piece(b"ok")
        .byte(4)
        .u16(0)
        .byte(0xff)
        .byte(3)
        .byte(3)
        .byte(3)
        .byte(0)
        .byte(3)
        .byte(1)
        .byte(3)
        .byte(2)
        .byte(1);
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
    fn malformed_headers_and_wrap_around_oracle() {
        let mut ring = [0u8; 8];
        ring[6] = 2;
        ring[7] = 0;
        ring[0] = 0;
        ring[1] = 0;
        ring[2] = b'o';
        ring[3] = b'k';
        let dec = decode_single_ring(6, 12, 0, 4, &ring, 8).unwrap();
        assert_eq!(dec.frames, vec![b"ok".to_vec()]);
        let oracle = oracle_single_ring(6, 12, 0, 4, &ring, 8).unwrap();
        assert_eq!(oracle.1, dec.frames);
    }
}
