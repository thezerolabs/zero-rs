//! Pieces shared by the HTTP carriers.
//!
//! HPACK and QPACK use the same static Huffman code for strings. It lives
//! here; the two compression formats live with their carriers. So does
//! [`SlidingCount`], which the carriers count resets with.
//!
//! The checks a request has to pass are in [`request`]: HTTP/2 and HTTP/3
//! take theirs from [`request::request_head`], and HTTP/1.1 the ones it
//! shares with them. The format of the `date` field is in [`date`].
//!
//! # Features
//!
//! * `conformance`, off by default, builds the module `conformance`: a table
//!   of inputs that the three versions refuse or take alike, which the tests
//!   of each carrier run. It is test data, not part of what the carriers
//!   use, and only their tests turn it on.

#![forbid(unsafe_code)]

#[cfg(feature = "conformance")]
pub mod conformance;
mod count;
pub mod date;
pub mod request;
mod table;

pub use count::SlidingCount;

use std::fmt;
use std::sync::OnceLock;

use table::CODES;

/// A Huffman-coded string could not be decoded.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HuffmanError {
    /// The string contains the end-of-string symbol.
    EndOfString,
    /// The padding after the last symbol is longer than seven bits or is not
    /// all ones.
    Padding,
}

impl fmt::Display for HuffmanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HuffmanError::EndOfString => f.write_str("end-of-string symbol in Huffman data"),
            HuffmanError::Padding => f.write_str("bad Huffman padding"),
        }
    }
}

impl std::error::Error for HuffmanError {}

/// The number of bytes `input` takes when Huffman-coded.
pub fn encoded_len(input: &[u8]) -> usize {
    let bits: u64 = input.iter().map(|&b| CODES[b as usize].1 as u64).sum();
    bits.div_ceil(8) as usize
}

/// Appends the Huffman coding of `input` to `out`.
pub fn encode(input: &[u8], out: &mut Vec<u8>) {
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        let (code, len) = CODES[b as usize];
        acc = (acc << len) | code as u64;
        bits += len as u32;
        while bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    if bits > 0 {
        // Pad with the most significant bits of the end-of-string code: ones.
        out.push(((acc << (8 - bits)) as u8) | (0xff >> bits));
    }
}

/// Number of internal nodes in the full binary tree for 257 symbols (`0..=255`
/// plus the 30-bit end-of-string marker).
const INTERNAL_NODES: usize = 256;

/// Child-slot tag distinguishing a symbol leaf from an internal node index.
const LEAF: u16 = 0x8000;

/// Entry bit indicating that a 4-bit nibble completed a symbol.
///
/// Internal nodes are numbered in breadth-first order so depths `0..=3` occupy
/// states `0..15`. Because the shortest code in RFC 7541, Appendix B is five
/// bits, a nibble emits at most one symbol and leaves `0..=3` trailing bits,
/// which always land in a state below `15`. An emitting entry packs
/// `EMIT | (symbol << 4) | next_state`.
const EMIT: u16 = 0x8000;

/// Sentinel entry for a nibble that completes symbol 256 (end-of-string).
///
/// Distinct from every non-emitting entry (`0..=255`) and every emitting entry
/// (`>= EMIT`).
const EOS: u16 = 0x0100;

/// Nibble-at-a-time state machine for RFC 7541, Appendix B.
///
/// Aligned to 64 bytes so each 32-byte state row lies within one half of a
/// single cache line.
#[repr(C, align(64))]
struct Table {
    transitions: [[u16; 16]; INTERNAL_NODES],
    /// Bit `s` is set when state `s` is reached from the root by `0..=7`
    /// consecutive `1` bits (valid end-of-input padding per RFC 7541,
    /// section 5.2).
    accept: [u64; 4],
}

fn build_tree() -> [[u16; 2]; INTERNAL_NODES] {
    let mut nodes = [[0u16; 2]; INTERNAL_NODES];
    let mut len = 1usize;
    for (sym, &(code, code_len)) in CODES.iter().enumerate() {
        assert!(code_len >= 5, "Huffman code shorter than five bits");
        let mut at = 0usize;
        for i in (0..code_len).rev() {
            let bit = ((code >> i) & 1) as usize;
            if i == 0 {
                assert_eq!(nodes[at][bit], 0, "duplicate Huffman leaf");
                nodes[at][bit] = LEAF | sym as u16;
            } else {
                if nodes[at][bit] == 0 {
                    assert!(
                        len < INTERNAL_NODES,
                        "Huffman tree exceeds 256 internal nodes"
                    );
                    nodes[at][bit] = len as u16;
                    len += 1;
                }
                at = nodes[at][bit] as usize;
            }
        }
    }
    assert_eq!(
        len, INTERNAL_NODES,
        "Huffman tree must have 256 internal nodes"
    );
    nodes
}

fn build_table() -> Table {
    let raw = build_tree();

    // Number internal nodes in breadth-first order so depths 0..=3 occupy
    // states 0..15 (4 bits after an emit) and the hot shallow states pack into
    // the first cache lines of the table.
    let mut old_to_new = [0u8; INTERNAL_NODES];
    let mut queue = [(0u16, 0u8, false); INTERNAL_NODES];
    let mut head = 0usize;
    let mut tail = 1usize;
    queue[0] = (0, 0, true);

    let mut accept = [0u64; 4];
    while head < tail {
        let (old, depth, all_ones) = queue[head];
        let new = head as u8;
        old_to_new[old as usize] = new;
        if all_ones && depth <= 7 {
            accept[(new >> 6) as usize] |= 1u64 << (new & 63);
        }
        head += 1;
        for (bit, &child) in raw[old as usize].iter().enumerate() {
            assert_ne!(child, 0, "incomplete Huffman internal node");
            if child < LEAF {
                assert!(tail < INTERNAL_NODES, "Huffman tree queue overflow");
                queue[tail] = (child, depth + 1, all_ones && bit == 1);
                tail += 1;
            }
        }
    }
    assert_eq!(tail, INTERNAL_NODES, "Huffman tree must be connected");

    let mut bfs = [[0u16; 2]; INTERNAL_NODES];
    for (dst_pair, entry) in bfs.iter_mut().zip(queue.iter()) {
        let old = entry.0 as usize;
        for (dst, &child) in dst_pair.iter_mut().zip(raw[old].iter()) {
            *dst = if child >= LEAF {
                child
            } else {
                u16::from(old_to_new[child as usize])
            };
        }
    }

    let mut transitions = [[0u16; 16]; INTERNAL_NODES];
    for (state, row) in transitions.iter_mut().enumerate() {
        for (nibble, slot) in row.iter_mut().enumerate() {
            let mut at = state;
            let mut emitted: Option<u8> = None;
            let mut is_eos = false;
            for shift in (0..4u8).rev() {
                let bit = (nibble >> shift) & 1;
                let next = bfs[at][bit];
                if next >= LEAF {
                    let sym = next & !LEAF;
                    if sym == 256 {
                        assert!(emitted.is_none(), "end-of-string cannot follow an emit");
                        is_eos = true;
                        break;
                    }
                    assert!(emitted.is_none(), "nibble emitted more than one symbol");
                    emitted = Some(sym as u8);
                    at = 0;
                } else {
                    at = next as usize;
                }
            }
            *slot = if is_eos {
                EOS
            } else if let Some(sym) = emitted {
                assert!(at < 15, "post-emit state must lie at depth 0..=3");
                EMIT | (u16::from(sym) << 4) | at as u16
            } else {
                assert!(at < INTERNAL_NODES, "state index out of range");
                at as u16
            };
        }
    }

    Table {
        transitions,
        accept,
    }
}

fn decode_table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(build_table)
}

fn tree() -> &'static [[u16; 2]; INTERNAL_NODES] {
    static TREE: OnceLock<[[u16; 2]; INTERNAL_NODES]> = OnceLock::new();
    TREE.get_or_init(build_tree)
}

#[inline(always)]
fn step(
    transitions: &[[u16; 16]; INTERNAL_NODES],
    state: u8,
    nibble: u8,
    out: &mut Vec<u8>,
) -> Result<u8, HuffmanError> {
    let entry = transitions[state as usize][(nibble & 0x0f) as usize];
    if entry >= EMIT {
        out.push((entry >> 4) as u8);
        Ok((entry & 0x0f) as u8)
    } else if entry == EOS {
        Err(HuffmanError::EndOfString)
    } else {
        Ok(entry as u8)
    }
}

/// Appends the decoding of the Huffman-coded `input` to `out`.
///
/// On an error, `out` may hold part of the string.
pub fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), HuffmanError> {
    if input.is_empty() {
        return Ok(());
    }
    let tbl = decode_table();
    let transitions = &tbl.transitions;
    out.reserve(input.len());
    let mut state = 0u8;
    for &byte in input {
        state = step(transitions, state, byte >> 4, out)?;
        state = step(transitions, state, byte & 0x0f, out)?;
    }
    if (tbl.accept[(state >> 6) as usize] >> (state & 63)) & 1 == 0 {
        return Err(HuffmanError::Padding);
    }
    Ok(())
}

/// Appends the decoding of the Huffman-coded `input` to `out`, one bit at a
/// time.
///
/// On an error, `out` may hold part of the string. Kept as the reference oracle
/// for differential tests and fuzz targets.
#[doc(hidden)]
pub fn decode_bits(input: &[u8], out: &mut Vec<u8>) -> Result<(), HuffmanError> {
    let nodes = tree();
    let mut at = 0usize;
    let mut pending = 0u32;
    let mut ones = true;
    for &byte in input {
        for i in (0..8).rev() {
            let bit = ((byte >> i) & 1) as usize;
            let next = nodes[at][bit];
            pending += 1;
            ones &= bit == 1;
            if next >= LEAF {
                let sym = next & !LEAF;
                if sym == 256 {
                    return Err(HuffmanError::EndOfString);
                }
                out.push(sym as u8);
                at = 0;
                pending = 0;
                ones = true;
            } else {
                at = next as usize;
            }
        }
    }
    if pending > 7 || !ones {
        return Err(HuffmanError::Padding);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The Huffman-coded strings of RFC 7541, Appendix C.4 and C.6.
    const VECTORS: &[(&str, &str)] = &[
        ("www.example.com", "f1e3 c2e5 f23a 6ba0 ab90 f4ff"),
        ("no-cache", "a8eb 1064 9cbf"),
        ("custom-key", "25a8 49e9 5ba9 7d7f"),
        ("custom-value", "25a8 49e9 5bb8 e8b4 bf"),
        ("302", "6402"),
        ("private", "aec3 771a 4b"),
        (
            "Mon, 21 Oct 2013 20:13:21 GMT",
            "d07a be94 1054 d444 a820 0595 040b 8166 e082 a62d 1bff",
        ),
        (
            "https://www.example.com",
            "9d29 ad17 1863 c78f 0b97 c8e9 ae82 ae43 d3",
        ),
        ("307", "640e ff"),
        ("gzip", "9bd9 ab"),
        (
            "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
            "94e7 821d d7f2 e6c7 b335 dfdf cd5b 3960 d5af 2708 7f36 72c1 ab27 0fb5 291f 9587 3160 65c0 03ed 4ee5 b106 3d50 07",
        ),
    ];

    #[test]
    fn rfc_vectors_encode_and_decode() {
        for (plain, coded) in VECTORS {
            let coded = hex(coded);
            let mut enc = Vec::new();
            encode(plain.as_bytes(), &mut enc);
            assert_eq!(enc, coded, "encoding {plain:?}");
            assert_eq!(encoded_len(plain.as_bytes()), coded.len());
            let mut dec = Vec::new();
            decode(&coded, &mut dec).unwrap();
            assert_eq!(dec, plain.as_bytes(), "decoding {plain:?}");
        }
    }

    #[test]
    fn every_byte_value_round_trips() {
        let all: Vec<u8> = (0..=255u8).collect();
        for chunk in [&all[..], &all[..1], &all[200..], &[][..]] {
            let mut enc = Vec::new();
            encode(chunk, &mut enc);
            let mut dec = Vec::new();
            decode(&enc, &mut dec).unwrap();
            assert_eq!(dec, chunk);
        }
        for b in 0..=255u8 {
            let mut enc = Vec::new();
            encode(&[b, b], &mut enc);
            let mut dec = Vec::new();
            decode(&enc, &mut dec).unwrap();
            assert_eq!(dec, [b, b]);
        }
    }

    #[test]
    fn bad_padding_and_end_of_string_are_errors() {
        // '0' is 00000 (five bits); padding of zeros is not allowed.
        assert_eq!(decode(&[0x00], &mut Vec::new()), Err(HuffmanError::Padding));
        // A whole byte of padding is too long.
        assert_eq!(
            decode(&[0x07, 0xff], &mut Vec::new()),
            Err(HuffmanError::Padding)
        );
        // Thirty one-bits are the end-of-string symbol.
        assert_eq!(
            decode(&[0xff, 0xff, 0xff, 0xff], &mut Vec::new()),
            Err(HuffmanError::EndOfString)
        );
        // Seven bits of ones after a symbol are fine.
        let mut out = Vec::new();
        decode(&[0x07], &mut out).unwrap();
        assert_eq!(out, b"0");
    }

    #[test]
    fn garbage_never_panics() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x % 24) as usize;
            let bytes: Vec<u8> = (0..len)
                .map(|i| (x >> ((i % 8) * 8)) as u8 ^ i as u8)
                .collect();
            let _ = decode(&bytes, &mut Vec::new());
        }
    }

    fn assert_matches_oracle(input: &[u8], fast: &mut Vec<u8>, slow: &mut Vec<u8>) {
        fast.clear();
        slow.clear();
        let r_fast = decode(input, fast);
        let r_slow = decode_bits(input, slow);
        assert_eq!(r_fast, r_slow, "status mismatch for {input:02x?}");
        assert_eq!(
            fast.as_slice(),
            slow.as_slice(),
            "output mismatch for {input:02x?}"
        );
    }

    fn push_symbol_bits(sym: usize, bits: &mut Vec<u8>) {
        let (code, len) = CODES[sym];
        for i in (0..len).rev() {
            bits.push(((code >> i) & 1) as u8);
        }
    }

    fn pack_bits(bits: &[u8], pad_bit: u8, out: &mut Vec<u8>) {
        out.clear();
        let mut chunks = bits.chunks_exact(8);
        for chunk in &mut chunks {
            out.push(chunk.iter().fold(0u8, |acc, &b| (acc << 1) | b));
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut last = rem.iter().fold(0u8, |acc, &b| (acc << 1) | b);
            for _ in rem.len()..8 {
                last = (last << 1) | pad_bit;
            }
            out.push(last);
        }
    }

    #[test]
    fn table_layout_and_transition_counts() {
        let tbl = decode_table();
        assert_eq!(std::mem::align_of::<Table>(), 64);
        assert_eq!(std::mem::size_of_val(&tbl.transitions), 8_192);
        assert_eq!(std::mem::size_of::<Table>(), 8_256);

        let accept_count: u32 = tbl.accept.iter().map(|w| w.count_ones()).sum();
        assert_eq!(accept_count, 8);

        let mut emit = 0usize;
        let mut no_emit = 0usize;
        let mut eos = 0usize;
        let mut max_post_emit = 0u16;
        for row in &tbl.transitions {
            for &entry in row {
                if entry >= EMIT {
                    emit += 1;
                    max_post_emit = max_post_emit.max(entry & 0x0f);
                } else if entry == EOS {
                    eos += 1;
                } else {
                    assert!(entry < EOS);
                    no_emit += 1;
                }
            }
        }
        assert_eq!(emit, 3_840);
        assert_eq!(no_emit, 241);
        assert_eq!(eos, 15);
        assert_eq!(max_post_emit, 14);
    }

    #[test]
    fn matches_oracle_for_all_zero_one_and_two_byte_inputs() {
        let mut fast = Vec::new();
        let mut slow = Vec::new();
        assert_matches_oracle(&[], &mut fast, &mut slow);
        for b0 in 0..=255u8 {
            assert_matches_oracle(&[b0], &mut fast, &mut slow);
        }
        for b0 in 0..=255u8 {
            for b1 in 0..=255u8 {
                assert_matches_oracle(&[b0, b1], &mut fast, &mut slow);
            }
        }
    }

    #[test]
    fn matches_oracle_across_every_state_and_nibble_alignment() {
        // Symbols '0' (len 5), ' ' (len 6), and ':' (len 7) produce every bit
        // length residue mod 8.
        const RESIDUE_PREFIX: [&[usize]; 8] = [
            &[],
            &[48, 48, 58],
            &[48, 48],
            &[48, 32],
            &[32, 32],
            &[48],
            &[32],
            &[58],
        ];
        for (residue, syms) in RESIDUE_PREFIX.iter().enumerate() {
            let total: usize = syms.iter().map(|&s| CODES[s].1 as usize).sum();
            assert_eq!(total % 8, residue);
        }

        // Collect the unique root-to-node bit path for every internal node.
        let raw = build_tree();
        let mut paths: Vec<Vec<u8>> = vec![Vec::new(); INTERNAL_NODES];
        let mut queue = vec![0usize];
        let mut head = 0usize;
        while head < queue.len() {
            let node = queue[head];
            head += 1;
            for (bit, &child) in raw[node].iter().enumerate() {
                if child < LEAF {
                    let mut path = paths[node].clone();
                    path.push(bit as u8);
                    let child_idx = child as usize;
                    paths[child_idx] = path;
                    queue.push(child_idx);
                }
            }
        }
        assert_eq!(queue.len(), INTERNAL_NODES);

        let mut bits = Vec::new();
        let mut input = Vec::new();
        let mut fast = Vec::new();
        let mut slow = Vec::new();
        for path in &paths {
            for target_mod8 in [0usize, 4] {
                let need = (target_mod8 + 8 - (path.len() % 8)) % 8;
                for nibble in 0..16u8 {
                    bits.clear();
                    for &sym in RESIDUE_PREFIX[need] {
                        push_symbol_bits(sym, &mut bits);
                    }
                    bits.extend_from_slice(path);
                    assert_eq!(bits.len() % 8, target_mod8);
                    for shift in (0..4u8).rev() {
                        bits.push((nibble >> shift) & 1);
                    }
                    pack_bits(&bits, 1, &mut input);
                    assert_matches_oracle(&input, &mut fast, &mut slow);
                    if target_mod8 == 0 {
                        pack_bits(&bits, 0, &mut input);
                        assert_matches_oracle(&input, &mut fast, &mut slow);
                    }
                }
            }
        }
    }

    #[test]
    fn eos_and_padding_boundaries_match_oracle() {
        let mut fast = Vec::new();
        let mut slow = Vec::new();

        for len in 1..=6usize {
            let input = vec![0xffu8; len];
            assert_matches_oracle(&input, &mut fast, &mut slow);
            let expected = if len <= 3 {
                Err(HuffmanError::Padding)
            } else {
                Err(HuffmanError::EndOfString)
            };
            assert_eq!(decode(&input, &mut Vec::new()), expected, "len {len}");
        }

        for b in [0x00u8, 0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x7f, 0xff] {
            assert_matches_oracle(&[b], &mut fast, &mut slow);
        }

        for last in 0..=255u8 {
            assert_matches_oracle(&[0xff, 0xff, 0xff, last], &mut fast, &mut slow);
        }

        let mut bits = Vec::new();
        let mut input = Vec::new();
        for (sym, &(_, len)) in CODES[..256].iter().enumerate() {
            let sym_len = len as usize;
            let pad = (8 - (sym_len % 8)) % 8;

            for extra_bytes in 0..=4usize {
                let ones = pad + extra_bytes * 8;
                bits.clear();
                push_symbol_bits(sym, &mut bits);
                bits.resize(sym_len + ones, 1);
                assert!(bits.len().is_multiple_of(8));
                pack_bits(&bits, 1, &mut input);
                assert_matches_oracle(&input, &mut fast, &mut slow);
                let expected = if ones <= 7 {
                    Ok(())
                } else if ones < 30 {
                    Err(HuffmanError::Padding)
                } else {
                    Err(HuffmanError::EndOfString)
                };
                fast.clear();
                assert_eq!(decode(&input, &mut fast), expected);
                assert_eq!(fast, [sym as u8]);
            }

            for ones in 0..=30usize {
                bits.clear();
                push_symbol_bits(sym, &mut bits);
                bits.resize(sym_len + ones, 1);
                bits.push(0);
                for pad_bit in [0u8, 1] {
                    pack_bits(&bits, pad_bit, &mut input);
                    assert_matches_oracle(&input, &mut fast, &mut slow);
                    if ones == 30 {
                        fast.clear();
                        assert_eq!(decode(&input, &mut fast), Err(HuffmanError::EndOfString));
                        assert_eq!(fast, [sym as u8]);
                    }
                }
            }
        }
    }

    #[test]
    fn preserves_existing_output_prefix() {
        let cases: &[&[u8]] = &[
            &[],
            &[0x07],
            &[0x00],
            &[0x07, 0xff],
            &[0xff, 0xff, 0xff, 0xff],
            &[0x07, 0xff, 0xff, 0xff, 0xff],
        ];
        for &input in cases {
            let mut fast = b"prefix:".to_vec();
            let mut slow = b"prefix:".to_vec();
            assert_eq!(decode(input, &mut fast), decode_bits(input, &mut slow));
            assert_eq!(fast, slow);
            assert!(fast.starts_with(b"prefix:"));
        }
    }

    #[test]
    fn prng_differential_sweep_matches_oracle() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next_u64 = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let mut input = Vec::with_capacity(64);
        let mut fast = Vec::new();
        let mut slow = Vec::new();
        for idx in 0..100_000usize {
            let len = (next_u64() % 65) as usize;
            input.clear();
            let mode = idx % 10;
            let mut word = 0u64;
            for i in 0..len {
                if i.is_multiple_of(8) {
                    word = next_u64();
                }
                let mut b = (word >> ((i % 8) * 8)) as u8;
                if mode == 8 {
                    b |= 0xf0;
                } else if mode == 9 {
                    b |= 0xfe;
                }
                input.push(b);
            }
            assert_matches_oracle(&input, &mut fast, &mut slow);
        }
    }
}
