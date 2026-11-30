//! Base64 with the URL-safe alphabet and no padding (RFC 4648, section 5).
//!
//! Decoding is strict: every text has at most one decoding and every byte
//! string exactly one encoding. Padding, characters outside the alphabet,
//! impossible lengths and non-zero unused bits are all errors. That is what
//! makes a change to any character of a token detectable.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The length of the encoding of `n` bytes.
pub(crate) const fn encoded_len(n: usize) -> usize {
    n / 3 * 4
        + match n % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        }
}

/// Appends the encoding of `input` to `out`.
pub(crate) fn encode(input: &[u8], out: &mut String) {
    out.reserve(encoded_len(input.len()));
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(b2 & 0x3f) as usize] as char);
        }
    }
}

/// The six bits a character stands for, if it is in the alphabet.
fn value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Decodes `input` into the front of `out` and returns the number of bytes
/// written. Returns `None` if `input` is not a canonical encoding or does not
/// fit in `out`.
pub(crate) fn decode(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let tail = input.len() % 4;
    let len = input.len() / 4 * 3
        + match tail {
            0 => 0,
            2 => 1,
            3 => 2,
            _ => return None,
        };
    if len > out.len() {
        return None;
    }
    let (quads, rest) = input.as_chunks::<4>();
    let mut at = 0;
    for quad in quads {
        let a = value(quad[0])?;
        let b = value(quad[1])?;
        let c = value(quad[2])?;
        let d = value(quad[3])?;
        out[at] = (a << 2) | (b >> 4);
        out[at + 1] = (b << 4) | (c >> 2);
        out[at + 2] = (c << 6) | d;
        at += 3;
    }
    match *rest {
        [] => {}
        [a, b] => {
            let a = value(a)?;
            let b = value(b)?;
            if b & 0x0f != 0 {
                return None;
            }
            out[at] = (a << 2) | (b >> 4);
            at += 1;
        }
        [a, b, c] => {
            let a = value(a)?;
            let b = value(b)?;
            let c = value(c)?;
            if c & 0x03 != 0 {
                return None;
            }
            out[at] = (a << 2) | (b >> 4);
            out[at + 1] = (b << 4) | (c >> 2);
            at += 2;
        }
        _ => return None,
    }
    Some(at)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(input: &[u8]) -> String {
        let mut s = String::new();
        encode(input, &mut s);
        s
    }

    fn dec(input: &str) -> Option<Vec<u8>> {
        let mut out = vec![0u8; input.len()];
        let n = decode(input.as_bytes(), &mut out)?;
        out.truncate(n);
        Some(out)
    }

    #[test]
    fn matches_the_rfc_examples_without_padding() {
        // RFC 4648, section 10, with the padding removed.
        let cases: [(&str, &str); 7] = [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, text) in cases {
            assert_eq!(enc(plain.as_bytes()), text);
            assert_eq!(dec(text).as_deref(), Some(plain.as_bytes()));
            assert_eq!(encoded_len(plain.len()), text.len());
        }
    }

    #[test]
    fn uses_the_url_safe_characters() {
        assert_eq!(enc(&[0xfb, 0xff, 0xbf]), "-_-_");
        assert_eq!(dec("-_-_"), Some(vec![0xfb, 0xff, 0xbf]));
        assert_eq!(dec("+/+/"), None);
    }

    #[test]
    fn round_trips_every_length_and_byte_value() {
        let all: Vec<u8> = (0..=255u8).collect();
        for len in 0..=all.len() {
            let text = enc(&all[..len]);
            assert_eq!(text.len(), encoded_len(len));
            assert_eq!(dec(&text).as_deref(), Some(&all[..len]));
        }
    }

    #[test]
    fn rejects_padding_and_foreign_characters() {
        for text in [
            "Zg==",
            "Zm8=",
            "Zm9v=",
            "Zm 9v",
            "Zm9v\n",
            "Zm9v.",
            "Zm9\u{e9}",
        ] {
            assert_eq!(dec(text), None, "{text:?} decoded");
        }
    }

    #[test]
    fn rejects_impossible_lengths() {
        assert_eq!(dec("Z"), None);
        assert_eq!(dec("Zm9vY"), None);
    }

    #[test]
    fn rejects_unused_bits_that_are_not_zero() {
        // "Zg" is the only encoding of "f". The next three carry the same
        // byte and also set some of the four bits that no byte uses.
        assert_eq!(dec("Zg").as_deref(), Some(&b"f"[..]));
        for text in ["Zh", "Zi", "Zv"] {
            assert_eq!(dec(text), None, "{text:?} decoded");
        }
        // The character after "v" starts the next byte value instead.
        assert_eq!(dec("Zw").as_deref(), Some(&b"g"[..]));
        // "Zm8" is the only encoding of "fo"; two bits are unused there.
        assert_eq!(dec("Zm8").as_deref(), Some(&b"fo"[..]));
        for text in ["Zm9", "Zm-", "Zm_"] {
            assert_eq!(dec(text), None, "{text:?} decoded");
        }
    }

    #[test]
    fn refuses_output_that_does_not_fit() {
        let mut small = [0u8; 2];
        assert_eq!(decode(b"Zm9v", &mut small), None);
        let mut exact = [0u8; 3];
        assert_eq!(decode(b"Zm9v", &mut exact), Some(3));
        assert_eq!(&exact, b"foo");
    }

    #[test]
    fn every_text_has_at_most_one_decoding() {
        // Every two-character text: 4096 of them, 256 byte values. Exactly
        // 256 may decode, one per byte.
        let mut seen = [false; 256];
        let mut count = 0;
        for a in ALPHABET {
            for b in ALPHABET {
                let text = [*a, *b];
                let mut out = [0u8; 1];
                if decode(&text, &mut out) == Some(1) {
                    assert!(!seen[out[0] as usize], "two encodings of {}", out[0]);
                    seen[out[0] as usize] = true;
                    count += 1;
                }
            }
        }
        assert_eq!(count, 256);
    }
}
