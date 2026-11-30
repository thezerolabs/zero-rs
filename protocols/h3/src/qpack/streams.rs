//! The peer's QPACK encoder and decoder streams (RFC 9204, sections 4.3 and
//! 4.4), as seen by an endpoint whose dynamic table capacity is zero in both
//! directions.
//!
//! The instructions are checked and then dropped: with no dynamic table
//! there is nothing for them to change.

use std::fmt;

use super::prefix::IntReader;

/// The peer's encoder sent an instruction that an endpoint with a dynamic
/// table capacity of zero cannot accept. This is a connection error of type
/// `QPACK_ENCODER_STREAM_ERROR`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EncoderStreamError;

impl fmt::Display for EncoderStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QPACK encoder instruction needs a dynamic table")
    }
}

impl std::error::Error for EncoderStreamError {}

/// Checks the instructions the peer's encoder sends on its encoder stream.
///
/// The encoder may set the capacity of the dynamic table, to no more than
/// was advertised, which is zero. It may not insert or duplicate an entry,
/// because no entry fits a table of capacity zero.
#[derive(Clone, Debug, Default)]
pub struct EncoderStream;

impl EncoderStream {
    /// A checker at the start of the stream.
    pub const fn new() -> EncoderStream {
        EncoderStream
    }

    /// Checks the next bytes of the stream, however they were split.
    pub fn feed(&mut self, input: &[u8]) -> Result<(), EncoderStreamError> {
        for &byte in input {
            match byte {
                // Set Dynamic Table Capacity (001xxxxx) to zero. It is one
                // byte long, so the next byte starts a new instruction.
                0x20 => {}
                // Set Dynamic Table Capacity to anything else: a prefix of
                // all ones already means 31 or more.
                0x21..=0x3f => return Err(EncoderStreamError),
                // Insert with Name Reference (1xxxxxxx), Insert with Literal
                // Name (01xxxxxx) and Duplicate (000xxxxx).
                _ => return Err(EncoderStreamError),
            }
        }
        Ok(())
    }
}

/// The peer's decoder sent an instruction that cannot be right, because this
/// endpoint never uses the dynamic table. This is a connection error of type
/// `QPACK_DECODER_STREAM_ERROR`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DecoderStreamError;

impl fmt::Display for DecoderStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("QPACK decoder instruction acknowledges what was never sent")
    }
}

impl std::error::Error for DecoderStreamError {}

/// Checks the instructions the peer's decoder sends on its decoder stream.
///
/// This endpoint never inserts into the dynamic table and never sends a
/// field section that depends on it. So a Section Acknowledgment or an
/// Insert Count Increment acknowledges something that was never sent, and
/// both are errors. A Stream Cancellation is harmless and is ignored.
#[derive(Clone, Debug, Default)]
pub struct DecoderStream {
    /// The stream id of a Stream Cancellation that is still arriving.
    cancellation: Option<IntReader>,
}

impl DecoderStream {
    /// A checker at the start of the stream.
    pub const fn new() -> DecoderStream {
        DecoderStream { cancellation: None }
    }

    /// Checks the next bytes of the stream, however they were split.
    pub fn feed(&mut self, input: &[u8]) -> Result<(), DecoderStreamError> {
        for &byte in input {
            if let Some(reader) = &mut self.cancellation {
                match reader.advance(byte) {
                    Ok(Some(_stream)) => self.cancellation = None,
                    Ok(None) => {}
                    Err(_) => return Err(DecoderStreamError),
                }
                continue;
            }
            match byte {
                // Stream Cancellation: 01 stream-id(6+).
                0x40..=0x7f => {
                    let mut reader = IntReader::new();
                    if reader.begin(byte, 6).is_none() {
                        self.cancellation = Some(reader);
                    }
                }
                // Section Acknowledgment (1xxxxxxx): there is no section
                // with a non-zero Required Insert Count to acknowledge.
                // Insert Count Increment (00xxxxxx): zero is never legal,
                // and anything else is more than was inserted.
                _ => return Err(DecoderStreamError),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::prefix::{MAX_INT, encode_int};
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(|b| !b.is_ascii_whitespace())
            .map(|b| (b as char).to_digit(16).unwrap() as u8)
            .collect();
        digits
            .chunks(2)
            .map(|pair| pair[0] << 4 | pair[1])
            .collect()
    }

    #[test]
    fn the_encoder_may_only_set_the_capacity_to_zero() {
        let mut stream = EncoderStream::new();
        assert_eq!(stream.feed(&[]), Ok(()));
        assert_eq!(stream.feed(&[0x20]), Ok(()));
        assert_eq!(stream.feed(&[0x20, 0x20, 0x20]), Ok(()));
        for byte in 0..=255u8 {
            let outcome = EncoderStream::new().feed(&[byte]);
            assert_eq!(outcome.is_ok(), byte == 0x20, "{byte:#04x}");
        }
        // A good instruction does not excuse the bad one after it.
        assert_eq!(stream.feed(&[0x20, 0x21]), Err(EncoderStreamError));
    }

    #[test]
    fn the_encoder_stream_examples_of_rfc_9204_are_refused() {
        // B.2: Set Dynamic Table Capacity to 220.
        assert_eq!(
            EncoderStream::new().feed(&hex("3fbd01")),
            Err(EncoderStreamError)
        );
        // B.2: Insert with Name Reference, ":authority: www.example.com".
        assert_eq!(
            EncoderStream::new().feed(&hex("c00f 7777 772e 6578 616d 706c 652e 636f 6d")),
            Err(EncoderStreamError)
        );
        // B.3: Insert with Literal Name, "custom-key: custom-value".
        assert_eq!(
            EncoderStream::new().feed(&hex(
                "4a63 7573 746f 6d2d 6b65 790c 6375 7374 6f6d 2d76 616c 7565"
            )),
            Err(EncoderStreamError)
        );
        // B.4: Duplicate.
        assert_eq!(
            EncoderStream::new().feed(&hex("02")),
            Err(EncoderStreamError)
        );
    }

    #[test]
    fn the_decoder_stream_examples_of_rfc_9204_are_judged() {
        // B.2: Section Acknowledgment for stream 4.
        assert_eq!(
            DecoderStream::new().feed(&hex("84")),
            Err(DecoderStreamError)
        );
        // B.3: Insert Count Increment by 1.
        assert_eq!(
            DecoderStream::new().feed(&hex("01")),
            Err(DecoderStreamError)
        );
        // B.5: Stream Cancellation for stream 8.
        assert_eq!(DecoderStream::new().feed(&hex("48")), Ok(()));
    }

    #[test]
    fn the_decoder_may_only_cancel_streams() {
        for byte in 0..=255u8 {
            let outcome = DecoderStream::new().feed(&[byte]);
            assert_eq!(
                outcome.is_ok(),
                (0x40..=0x7f).contains(&byte),
                "{byte:#04x}"
            );
        }
        // An Insert Count Increment of zero is an error like any other.
        assert_eq!(DecoderStream::new().feed(&[0x00]), Err(DecoderStreamError));
    }

    #[test]
    fn a_cancellation_may_be_split_anywhere() {
        let mut wire = Vec::new();
        for stream in [0u64, 8, 62, 63, 64, 1 << 20, MAX_INT] {
            encode_int(stream, 6, 0x40, &mut wire);
        }
        for cut in 0..=wire.len() {
            let mut stream = DecoderStream::new();
            assert_eq!(stream.feed(&wire[..cut]), Ok(()));
            assert_eq!(stream.feed(&wire[cut..]), Ok(()));
            // The stream is between instructions, so the next one is judged
            // by its first byte.
            assert_eq!(stream.feed(&[0x80]), Err(DecoderStreamError));
        }
        let mut stream = DecoderStream::new();
        for byte in &wire {
            assert_eq!(stream.feed(std::slice::from_ref(byte)), Ok(()));
        }
    }

    #[test]
    fn a_cancellation_of_an_impossible_stream_is_an_error() {
        let mut wire = Vec::new();
        encode_int(MAX_INT + 1, 6, 0x40, &mut wire);
        assert_eq!(DecoderStream::new().feed(&wire), Err(DecoderStreamError));
        // Bytes inside a cancellation are not taken for instructions.
        let mut stream = DecoderStream::new();
        assert_eq!(stream.feed(&[0x7f, 0x80, 0x81, 0x00]), Ok(()));
        assert_eq!(stream.feed(&[0x7f]), Ok(()));
        assert_eq!(stream.feed(&[0x80; 16]), Err(DecoderStreamError));
    }

    #[test]
    fn pseudo_random_input_never_panics() {
        let mut state = 0x1234_5678_9abc_def1u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..5_000 {
            let input: Vec<u8> = (0..next() % 32).map(|_| next() as u8).collect();
            let _ = EncoderStream::new().feed(&input);
            let mut decoder = DecoderStream::new();
            for chunk in input.chunks(3) {
                if decoder.feed(chunk).is_err() {
                    break;
                }
            }
        }
    }
}
