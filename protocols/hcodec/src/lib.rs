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

/// The decoding tree. Each node has a child for bit 0 and a child for bit 1.
/// A child at or above `LEAF` is a symbol.
struct Tree {
    nodes: Vec<[u16; 2]>,
}

const LEAF: u16 = 0x8000;

fn tree() -> &'static Tree {
    static TREE: OnceLock<Tree> = OnceLock::new();
    TREE.get_or_init(|| {
        let mut nodes: Vec<[u16; 2]> = vec![[0, 0]];
        for (sym, &(code, len)) in CODES.iter().enumerate() {
            let mut at = 0usize;
            for i in (0..len).rev() {
                let bit = ((code >> i) & 1) as usize;
                if i == 0 {
                    nodes[at][bit] = LEAF | sym as u16;
                } else {
                    if nodes[at][bit] == 0 {
                        nodes.push([0, 0]);
                        nodes[at][bit] = (nodes.len() - 1) as u16;
                    }
                    at = nodes[at][bit] as usize;
                }
            }
        }
        Tree { nodes }
    })
}

/// Appends the decoding of the Huffman-coded `input` to `out`.
///
/// On an error, `out` may hold part of the string.
pub fn decode(input: &[u8], out: &mut Vec<u8>) -> Result<(), HuffmanError> {
    let nodes = &tree().nodes;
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
}
