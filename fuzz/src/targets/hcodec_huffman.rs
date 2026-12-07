//! `fuzz_hcodec_huffman`: differential target comparing `zr_hcodec`'s
//! nibble-at-a-time Huffman state table ([`zr_hcodec::decode`]) against the
//! retained bit-by-bit reference oracle (`zr_hcodec::decode_bits`).
//!
//! Two modes are selected by the first byte:
//!
//! 0. Raw Huffman bytes: both decoders must return the exact same
//!    `Result<(), HuffmanError>` (`Ok`, `EndOfString`, or `Padding`). On `Ok`,
//!    the output bytes must match, stay within the 8/5 shortest-code bound,
//!    and re-encode to the exact input bytes. Appending onto a non-empty buffer
//!    must preserve the prefix on both `Ok` and `Err`.
//! 1. Plaintext encoded with [`zr_hcodec::encode`] and optionally mutated (bit
//!    flip, truncation, or trailing padding byte), ensuring valid bitstreams
//!    of every byte value (including 30-bit codes) round-trip and near-valid
//!    mutated bitstreams yield identical outcomes across both decoders.

use crate::input::{Input, Script, hex};
use crate::work::{Linear, counted};

/// Hard cap on input slice length so even synthetic oversized calls stay
/// bounded in memory and allocation doublings.
const MAX_INPUT_BYTES: usize = 16 * 1024;

/// Allocation ceiling covering exponential `Vec` growth across both decoders,
/// re-encoding, and prefix-preservation checks.
const ALLOCATIONS: Linear = Linear {
    base: 128,
    per_unit: 0,
};

const PREFIX: &[u8] = b"pre:";

fn diff_decode(coded: &[u8]) {
    let mut fast = Vec::new();
    let mut slow = Vec::new();
    let fast_res = zr_hcodec::decode(coded, &mut fast);
    let slow_res = zr_hcodec::decode_bits(coded, &mut slow);
    assert_eq!(
        fast_res, slow_res,
        "Huffman result mismatch for {coded:02x?}: nibble={fast_res:?}, oracle={slow_res:?}"
    );
    if fast_res.is_ok() {
        assert_eq!(
            fast, slow,
            "Huffman output mismatch for {coded:02x?}: nibble={fast:02x?}, oracle={slow:02x?}"
        );
        assert!(
            fast.len() * 5 <= coded.len() * 8,
            "{} bytes decoded from {}",
            fast.len(),
            coded.len()
        );
        let mut again = Vec::new();
        zr_hcodec::encode(&fast, &mut again);
        assert_eq!(again.len(), zr_hcodec::encoded_len(&fast));
        assert_eq!(again, coded, "decoded string must re-encode identically");
    }

    let mut prefixed = PREFIX.to_vec();
    let pre_res = zr_hcodec::decode(coded, &mut prefixed);
    assert_eq!(pre_res, fast_res, "prefixed decode result diverged");
    assert_eq!(
        &prefixed[..PREFIX.len()],
        PREFIX,
        "decode overwrote existing buffer prefix"
    );
    if pre_res.is_ok() {
        assert_eq!(
            &prefixed[PREFIX.len()..],
            fast.as_slice(),
            "prefixed decode output diverged"
        );
    }
}

fn encode_and_mutate(input: &mut Input<'_>) {
    let action = input.byte() % 4;
    let pos = usize::from(input.u16());
    let arg = input.byte();
    let plain = input.rest();

    let mut coded = Vec::new();
    zr_hcodec::encode(plain, &mut coded);
    assert_eq!(coded.len(), zr_hcodec::encoded_len(plain));
    diff_decode(&coded);

    let mut decoded = Vec::new();
    zr_hcodec::decode(&coded, &mut decoded).expect("encoded plaintext decodes");
    assert_eq!(decoded, plain);

    match action {
        0 => {}
        1 if !coded.is_empty() => {
            let at = pos % coded.len();
            coded[at] ^= arg | 1;
            diff_decode(&coded);
        }
        2 if !coded.is_empty() => {
            let new_len = pos % coded.len();
            coded.truncate(new_len);
            diff_decode(&coded);
        }
        _ => {
            coded.push(arg);
            diff_decode(&coded);
        }
    }
}

/// Runs one `fuzz_hcodec_huffman` input.
pub fn run(data: &[u8]) {
    let bounded = &data[..data.len().min(MAX_INPUT_BYTES)];
    let ((), allocations) = counted(|| {
        if bounded.is_empty() {
            diff_decode(&[]);
            return;
        }
        let mut input = Input::new(bounded);
        if input.byte().is_multiple_of(2) {
            diff_decode(input.rest());
        } else {
            encode_and_mutate(&mut input);
        }
    });
    ALLOCATIONS.check(
        "hcodec huffman diff allocations",
        allocations,
        bounded.len() as u64,
    );
}

/// Deterministic seed inputs: empty, RFC 7541 Appendix C vectors, padding and
/// end-of-string boundaries, all 256 byte values encoded, 30-bit rare symbol
/// sequences, and encode-and-mutate scripts.
pub fn seeds() -> Vec<Vec<u8>> {
    let mut seeds = vec![Vec::new(), vec![0]];

    // Mode 0: valid RFC 7541 Appendix C.4 / C.6 Huffman strings.
    for coded in [
        "f1e3 c2e5 f23a 6ba0 ab90 f4ff",
        "a8eb 1064 9cbf",
        "25a8 49e9 5bb8 e8b4 bf",
        "6402",
        "aec3 771a 4b",
        "d07a be94 1054 d444 a820 0595 040b 8166 e082 a62d 1bff",
        "9d29 ad17 1863 c78f 0b97 c8e9 ae82 ae43 d3",
        "640e ff",
        "9bd9 ab",
    ] {
        seeds.push(Script::new().byte(0).raw(&hex(coded)).build());
    }

    // Mode 0: padding and EOS boundary bytes.
    for raw in [
        &[0x00u8][..],
        &[0x1f],
        &[0x7f],
        &[0xfe],
        &[0xff],
        &[0xff, 0xff],
        &[0xff, 0xff, 0xff],
        &[0xff, 0xff, 0xff, 0xfb],
        &[0xff, 0xff, 0xff, 0xfc],
        &[0xff, 0xff, 0xff, 0xfd],
        &[0xff, 0xff, 0xff, 0xfe],
        &[0xff, 0xff, 0xff, 0xff],
    ] {
        seeds.push(Script::new().byte(0).raw(raw).build());
    }

    // Mode 0: encoded all-bytes vector (covers every 5..=30 bit code and state).
    let every_byte: Vec<u8> = (0..=255).collect();
    let mut all_coded = Vec::new();
    zr_hcodec::encode(&every_byte, &mut all_coded);
    seeds.push(Script::new().byte(0).raw(&all_coded).build());

    // Mode 1: clean, flipped, truncated, and trailing-byte mutations over ASCII
    // and 30-bit rare bytes.
    let rare = b"\x00\x0a\x0d\x16\x7f\x80\xfe\xff";
    for (action, pos, arg, plain) in [
        (0u8, 0u16, 0u8, &b"www.example.com"[..]),
        (1, 3, 0x80, &b"application/json"[..]),
        (2, 5, 0, rare.as_slice()),
        (3, 0, 0xff, rare.as_slice()),
        (3, 0, 0x00, &b"GET /index.html"[..]),
        (1, 0, 0x01, every_byte.as_slice()),
    ] {
        seeds.push(
            Script::new()
                .byte(1)
                .byte(action)
                .u16(pos)
                .byte(arg)
                .raw(plain)
                .build(),
        );
    }

    seeds
}

#[cfg(test)]
mod tests {
    use zr_hcodec::HuffmanError;

    use super::*;

    #[test]
    fn every_seed_runs_clean() {
        let corpus = seeds();
        assert!(!corpus.is_empty());
        for (i, seed) in corpus.iter().enumerate() {
            assert!(
                seed.len() <= 4096,
                "seed {i} is {} bytes, above target max_len 4096",
                seed.len()
            );
            run(seed);
        }
    }

    #[test]
    fn eos_and_padding_errors_match_oracle() {
        let mut fast = Vec::new();
        let mut slow = Vec::new();
        assert_eq!(
            zr_hcodec::decode(&[0xff, 0xff, 0xff, 0xfc], &mut fast),
            Err(HuffmanError::EndOfString)
        );
        assert_eq!(
            zr_hcodec::decode_bits(&[0xff, 0xff, 0xff, 0xfc], &mut slow),
            Err(HuffmanError::EndOfString)
        );
        fast.clear();
        slow.clear();
        assert_eq!(
            zr_hcodec::decode(&[0xff], &mut fast),
            Err(HuffmanError::Padding)
        );
        assert_eq!(
            zr_hcodec::decode_bits(&[0xff], &mut slow),
            Err(HuffmanError::Padding)
        );
    }

    #[test]
    fn all_single_byte_inputs_match_oracle() {
        for b in 0..=u8::MAX {
            run(&[0, b]);
        }
        let big = vec![0x5a; MAX_INPUT_BYTES + 256];
        run(&big);
    }
}
