//! zero-rs state: the store of a partition's tables.
//!
//! The store on disk keeps a partition's tables in run files, sorted and
//! written once, each named by its place ([`FileId`]). A run file is a row
//! of checked blocks: data blocks in key order ([`block`]), blocks of range
//! deletions, a filter for each table cut into parts ([`filter`]), an index
//! ([`index`]) and a footer ([`footer`]) that names every block's checksum,
//! with the settings fixed when the store was formatted ([`format`](mod@format)).
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod block;
pub mod cache;
pub mod filter;
pub mod footer;
pub mod format;
pub mod index;
pub mod listing;
pub mod parity;
pub mod run;

pub use format::{FORMAT_VERSION, FileId, FormatError, Parity, Settings, TableSettings};
