//! The write-ahead log: one append-only log per partition, in preallocated
//! segment files.
//!
//! # What it promises
//!
//! * [`Log::poll_append`](zr_core::Log::poll_append) reports success only
//!   after the batch has been written and synced. A batch is written with one
//!   write, so it is in the log whole or not at all.
//! * After a write or a sync fails, the log stops for good. The sync is never
//!   retried.
//! * Opening a log cuts off a torn last batch and wipes whatever follows it.
//!   Damage anywhere else is reported and never skipped.
//!
//! # Telling a torn write from damage
//!
//! A crash can cut the last write short. The log assumes what disks and
//! file systems provide: each 512-byte sector a write touched ends up new or
//! old, never a mixture, and a write that fails part of the way leaves some
//! first part of itself. Because segments are filled with zeros before use
//! and the tail is wiped at every open that does not follow a close in order,
//! the part of a batch that was not written is zero, and so is everything
//! after the batch. A last batch that
//! fits that picture is cut off quietly; it was never acknowledged. A batch
//! that fails its checks in any other way, or that is followed by more
//! data, held acknowledged records, and opening or reading the log reports
//! it. The one case that cannot be told apart is damage confined to the
//! body of the very last batch, which looks exactly like a torn write.
//!
//! # On disk
//!
//! A log is a directory of segment files named `NNNNNNNNNN.seg` by sequence
//! number. Every segment is created at its full size, filled with zeros and
//! synced before it is used, so that appending changes no file metadata. The
//! next segment is prepared ahead of time, away from the writer.
//!
//! A segment starts with a 64-byte header, all integers little-endian:
//!
//! | bytes | content |
//! |---|---|
//! | 0..8 | magic `ZRWAL\0\0` and format version 1 |
//! | 8..16 | sequence number |
//! | 16..24 | position of the segment's first record |
//! | 24..32 | size of the segment in bytes |
//! | 32..60 | zero |
//! | 60..64 | CRC-32C of bytes 0..60 |
//!
//! The header is written together with the segment's first batch, in the same
//! write. Batches follow one another with no gaps. A batch never spans
//! segments. Each batch is a 32-byte header and a body:
//!
//! | bytes | content |
//! |---|---|
//! | 0..4 | magic `ZRB1` |
//! | 4..8 | number of records |
//! | 8..16 | position of the first record |
//! | 16..20 | length of the body in bytes |
//! | 20..24 | CRC-32C of the body |
//! | 24..28 | zero |
//! | 28..32 | CRC-32C of bytes 0..28 |
//!
//! The body is the records in order, each a 4-byte length and the payload.
//! The first 32 zero bytes where a batch header would be mark the end of the
//! data in a segment.
//!
//! A close in order ([`zr_core::Log::close`]) leaves a file named `closed`,
//! synced with its directory, that says where the log ended (D201):
//!
//! | bytes | content |
//! |---|---|
//! | 0..8 | magic `ZRWALC\0` and format version 1 |
//! | 8..16 | sequence number of the last segment |
//! | 16..24 | offset where the next batch would have gone in it |
//! | 24..32 | position of the last record, or zero |
//! | 32..40 | size of the next segment, prepared and synced, or zero |
//! | 40..44 | CRC-32C of bytes 0..40 |
//!
//! An open that finds the log ending exactly there takes the end of the last
//! segment, and the segment prepared after it, as they are, instead of
//! wiping the tail and preparing again. The file is removed, and the removal
//! synced, before the open returns, so that it can describe only a log that
//! nothing was appended to since. A dropped log that was not closed is
//! opened as after a crash.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod format;
mod reader;
mod wal;

pub use reader::WalReader;
pub use wal::{Wal, WalConfig};
