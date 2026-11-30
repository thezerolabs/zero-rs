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
//! and the tail is wiped at every open, the part of a batch that was not
//! written is zero, and so is everything after the batch. A last batch that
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

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod format;
mod reader;
mod wal;

pub use reader::WalReader;
pub use wal::{Wal, WalConfig};
