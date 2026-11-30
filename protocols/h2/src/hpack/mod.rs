//! HPACK, the header compression of HTTP/2 (RFC 7541).
//!
//! A [`Decoder`] turns the header blocks of one direction of a connection
//! into header lists, and an [`Encoder`] does the reverse. Both keep state
//! between blocks, so every block must pass through them, in order, even when
//! its content is going to be thrown away.
//!
//! The decoder implements the whole format: the static table, the dynamic
//! table with eviction and size updates, and every representation. The
//! encoder is deliberately simple: it uses the static table and Huffman
//! coding and never adds to the dynamic table, which costs some compression
//! and saves all of the state.

mod decoder;
mod encoder;
#[cfg(test)]
mod examples;
mod primitive;
mod static_table;
mod table;

use std::fmt;

pub use decoder::Decoder;
pub use encoder::Encoder;
pub use primitive::{decode_integer, decode_string, encode_integer, encode_string};
pub use zr_hcodec::HuffmanError;

/// The size of the dynamic table before either side says otherwise (RFC 9113
/// section 6.5.2).
pub const DEFAULT_TABLE_SIZE: usize = 4096;

/// What a header field adds to the size of a table or of a header list
/// beyond its name and value (RFC 7541 section 4.1).
pub const FIELD_OVERHEAD: usize = 32;

/// Why a header block could not be decoded.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The block ends in the middle of a field.
    Truncated,
    /// An integer is larger, or longer, than this implementation accepts.
    IntegerOverflow,
    /// A field refers to index zero, which names nothing.
    ZeroIndex,
    /// A field refers to an index beyond the end of the tables.
    UnknownIndex,
    /// A Huffman coded string is invalid.
    Huffman(HuffmanError),
    /// A dynamic table size update came after the first field of a block.
    LateSizeUpdate,
    /// A dynamic table size update asks for more than the limit allows.
    SizeUpdateTooLarge,
    /// The limit was lowered and the block does not begin with the size
    /// update that must follow.
    MissingSizeUpdate,
    /// The header list is larger than the limit given to the decoder.
    ///
    /// This is the one error that leaves the decoder usable: the whole block
    /// was processed and the dynamic table is as the peer expects it. Only
    /// the fields beyond the limit were dropped.
    ListTooLarge,
}

impl DecodeError {
    /// Whether the decoder has lost track of the peer's state, so that no
    /// later block can be decoded. True for everything but
    /// [`DecodeError::ListTooLarge`].
    pub fn is_fatal(&self) -> bool {
        !matches!(self, DecodeError::ListTooLarge)
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Truncated => f.write_str("header block ends inside a field"),
            DecodeError::IntegerOverflow => f.write_str("integer too large"),
            DecodeError::ZeroIndex => f.write_str("index zero"),
            DecodeError::UnknownIndex => f.write_str("index beyond the tables"),
            DecodeError::Huffman(e) => write!(f, "invalid Huffman coding: {e}"),
            DecodeError::LateSizeUpdate => {
                f.write_str("table size update after the start of a block")
            }
            DecodeError::SizeUpdateTooLarge => f.write_str("table size update above the limit"),
            DecodeError::MissingSizeUpdate => f.write_str("required table size update missing"),
            DecodeError::ListTooLarge => f.write_str("header list too large"),
        }
    }
}

impl std::error::Error for DecodeError {}
