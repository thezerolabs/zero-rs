//! Blobs kept as files, one file per blob.
//!
//! # Layout
//!
//! The store's directory holds 256 subdirectories named `00` to `ff`. A
//! blob kept for good lives in the subdirectory named after the first two
//! hex digits of its name, in a file called `<name>-<length>.blob`: the
//! name as 64 lowercase hex digits, a dash, and the length of the content
//! in decimal. The name is the SHA-256 of the content, or under tenant
//! keying a name derived from it (see [`crate::scope`]).
//!
//! A blob being written is a file called `write-<id>.tmp` in the store's
//! own directory, where `<id>` is the number of the write as twenty decimal
//! digits. It is laid out as a blob file from its first byte on. When it is
//! complete it is given its final name in its subdirectory as a second
//! name, a hard link, and then loses its first name. A blob that replaces a
//! damaged copy is given the second name `incoming.tmp` and renamed over
//! the copy.
//!
//! A staged blob is a file called `staged-<expires>-<name>-<length>.blob`
//! in the store's own directory, where `<expires>` is its expiry in
//! nanoseconds since the Unix epoch, as twenty decimal digits. See Staging.
//!
//! How far the blobs named in each partition's log have been pinned is in a
//! file called `pinned-<partition>.lsn` in the store's own directory, with
//! the partition as ten decimal digits: the ASCII letters `ZRPN`, the
//! format version `1` as four bytes, the position as eight bytes, and the
//! CRC-32C of those sixteen bytes as four bytes, all little-endian. It is
//! replaced through a file called `pinned-<partition>.tmp`.
//!
//! The latest time a sweep has removed staged blobs before is in a file
//! called `swept.time` in the store's own directory, laid out the same way
//! with the letters `ZRSW` and the time in nanoseconds since the Unix epoch.
//! It is replaced through a file called `swept.tmp`.
//!
//! A time no earlier than the expiry of any upload the store has staged or
//! found kept already is in a file called `expiry.time`, laid out the same
//! way with the letters `ZREX`, or the latest time there is, `2^64 - 1`, if
//! a fact may name a blob of the store with no recorded pin. It is replaced
//! through `expiry.tmp`. A blob whose last recorded pin an erasure released
//! is marked by an empty file called `released-<until>-<name>-<length>.mark`
//! in the store's own directory, where `<until>` is the time it is held
//! until, as twenty decimal digits. See Erasure.
//!
//! The store touches no other file.
//!
//! The blob is written in the store's directory because its name, and so
//! its subdirectory, is not known until the last byte has been hashed. It is
//! linked into the subdirectory rather than moved there so that its first
//! name stays until the subdirectory has been synced: as long as it is
//! there, a finish may have been cut short (see Opening). The store
//! therefore needs a directory that can link files, see
//! [`Dir::link_into`].
//!
//! # Format
//!
//! All numbers are little-endian. A blob file is a 52-byte header followed
//! by the content in chunks.
//!
//! | Bytes  | Field                                 |
//! |--------|---------------------------------------|
//! | 0..4   | magic, the ASCII letters `ZRBL`       |
//! | 4..8   | format version, `1`                   |
//! | 8..16  | length of the content in bytes        |
//! | 16..48 | SHA-256 of the content                |
//! | 48..52 | CRC-32C of bytes 0..48                |
//!
//! The content is cut into chunks of 65536 bytes; the last chunk holds what
//! is left and an empty blob has no chunk. Each chunk is stored as its bytes
//! followed by four bytes: the CRC-32C of the header's checksum (4 bytes),
//! the index of the chunk counted from zero (8 bytes), and the chunk's
//! bytes. Covering the header's checksum and the index ties every chunk to
//! its blob and to its place in it.
//!
//! A blob file is therefore exactly `52 + length + 4 * chunks` bytes long,
//! and content byte `i` is at `52 + i + 4 * (i / 65536)`.
//!
//! # Writing
//!
//! `write` puts each piece of content where it belongs in the file, and
//! feeds the hash. `finish` reads the content back, checking that it reads
//! back as it was written, and writes the checksum of each chunk and then
//! the header, which need the hash. It syncs the file, links it into the
//! right subdirectory under its final name, syncs the subdirectory and
//! removes the file's first name. Only then does it return the name. Every
//! byte of the file is written once. If a file of that name is already
//! there and reads back intact from end to end, the new copy is dropped; a
//! damaged one is replaced by the new copy, by a rename, so that a crash
//! leaves one or the other.
//!
//! With [`BlobConfig::read_back`] turned off, `finish` does not read the
//! content again: `write` keeps the CRC-32C of each chunk as it was given,
//! and `finish` works the checksum stored after each chunk out from that.
//! The file comes out the same, byte for byte. Bytes that changed on their
//! way into the file are then found when the blob is read, by the checksum
//! of their chunk, and no longer before the blob is named.
//!
//! # Reading
//!
//! `read` checks the length of the file and its header against the name it
//! was asked for, and the checksum of every chunk it returns bytes from. A
//! file that is shorter or longer than its name says, a header that does
//! not match the name, and a chunk that fails its checksum are
//! [`StoreError::Corrupt`]. A blob that is not there is
//! [`StoreError::NotFound`]. The files read last stay open, as many as
//! [`BlobConfig::max_open_reads`] for each handle, so reading a blob piece
//! by piece opens it once, and so does reading a few blobs in turn.
//!
//! The hash is not computed again when a blob is read, unless
//! [`BlobConfig::verify_on_read`] is set. The checksums catch damage; they
//! do not catch a file that someone wrote on purpose with other content
//! and checksums to match.
//!
//! With the setting, a handle reads a blob through from its first byte to
//! its last the first time it reads from a file it has opened, works out
//! the SHA-256 of the content and compares it with the one the name stands
//! for, before it returns any byte. A file whose content is not what its
//! name says is then [`StoreError::Corrupt`]. `contains` does not read the
//! content. The check is of the file as the handle found it: bytes changed
//! while the handle keeps the file open are checked by the checksums
//! alone. Storing the same content again then also replaces a copy whose
//! content is not what its name says, as it replaces a damaged one.
//!
//! # Staging
//!
//! [`BlobStore::finish_staged`] completes a blob as `finish` does, but then
//! renames its file to its staged name and syncs the store's directory,
//! instead of giving it its final name. A staged blob is read like any
//! other. If the blob is kept for good already, the new copy is dropped; if
//! it is staged already, the new copy is dropped and the staged one keeps
//! the later of the two expiries, by a rename. The staged blobs are
//! bounded in number and in bytes ([`BlobConfig::max_staged`],
//! [`BlobConfig::max_staged_bytes`]); a blob that does not fit is refused
//! with [`StoreError::Full`] before its bytes are read back.
//!
//! Under tenant keying the staged blobs of one tenant can be bounded too
//! ([`BlobConfig::max_staged_per_tenant`],
//! [`BlobConfig::max_staged_bytes_per_tenant`]), so that one tenant that
//! fills its part does not keep the others out. See Tenants below.
//!
//! [`BlobStore::pin`] keeps staged blobs for good. It links each one into
//! its subdirectory under its final name, syncs each subdirectory once, and
//! then removes the staged names. A blob kept for good already is left as
//! it is, so the same blobs can be pinned again.
//! [`BlobStore::keep_staged`] pins every staged blob, a batch at a time.
//!
//! [`BlobStore::sweep`] removes the staged names of blobs whose expiry has
//! passed, those with the earliest expiry first. Before it removes any, it
//! records the time it was given in `swept.time`, unless a later time is
//! recorded there already, and syncs the store's directory;
//! [`BlobStore::swept`] reads it back. A removal that a crash undoes is
//! done again by a later sweep.
//!
//! A sweep also removes the file of a blob being written that belongs to
//! no handle any more: one that a handle gave up and could not remove.
//!
//! While one handle changes a staged blob, the others wait to read it or
//! to change it.
//!
//! # Erasure
//!
//! [`BlobStore::pin_for_key`] records, for each blob it pins, the partition
//! and the placement key of the fact that named it, in an append-only
//! `write_unit`-aligned delta log `pins-<partition>.log` (`ZRPL` / `ZRPB`)
//! periodically compacted into `pins-<partition>.bin` (`ZRPK`).
//! [`BlobStore::release_placement_key_at`] drops
//! the pins recorded under an erased placement key. A blob whose last
//! recorded pin it drops is not removed then: it is marked as released,
//! held until the later of the erasure's time and the time in
//! `expiry.time`, which is no earlier than the expiry of any upload of it
//! answered so far. A sweep past that time removes it. A fact pinned
//! meanwhile that names it keeps it for good again, and so does a copy of
//! it kept for good; an upload of it holds it until the upload's expiry at
//! least. `expiry.time` is raised before an upload is answered, to 60 s
//! past its expiry, so that it is replaced about once a minute at most.
//!
//! A release marks blobs as released only while every fact that named a
//! blob of the store has had its pin recorded. A store that held nothing
//! when its first upload or copy came starts so, and writes `expiry.time`
//! then. It stops for good, and keeps for good every blob released so far,
//! once a blob is kept for good with no recorded pin: by `finish`, by
//! [`BlobStore::pin`], or by [`BlobStore::keep_staged`], which a runtime
//! calls when records were released from the log unpinned. `expiry.time`
//! then holds `2^64 - 1`; a store that has no `expiry.time` and holds blobs
//! is taken the same way, as one written by an earlier version is, and no
//! release removes any of its blobs.
//!
//! A crash in the middle of a release leaves the blob kept for good, or
//! released with its pins still recorded, which keeps it too; one in the
//! middle of a sweep leaves the blob kept, or gone with its mark left,
//! which the next opening removes.
//!
//! # Tenants
//!
//! Under [tenant keying](crate::scope) the store counts, for each tenant,
//! the blobs staged for it and the bytes of new blobs it has kept for good
//! by `finish`; [`FileBlobStore::tenant_use`] reads them. A tenant stands in
//! the counts for its key, not its name. Under shared naming a blob is no
//! tenant's: the same content stored by two tenants is one blob, and
//! nothing is counted for any tenant.
//!
//! A staged blob counts for the tenant that staged it, until it is pinned,
//! swept or kept for good instead. A blob found staged when the store is
//! opened counts for no tenant, since its name does not say whose it is;
//! it counts towards the limits for every tenant together until it
//! expires.
//!
//! [`BlobConfig::max_added_bytes_per_tenant`] bounds the bytes a tenant
//! adds by `finish`: the bytes of blobs the store did not hold before. It
//! is meant for a store that does not stage, where every upload is kept
//! for good and blobs are never removed. The count is kept in memory and
//! starts again from nothing each time the store is opened, since a name
//! does not say whose blob it is: the limit bounds what a tenant adds while
//! the store is open, not what it holds. Blobs pinned from staging do not
//! count. With no such limit, nothing is counted. A blob past the limit is
//! refused with [`StoreError::Invalid`], not [`StoreError::Full`], since
//! trying again does not succeed until the store is opened again.
//!
//! The store counts what at most [`BlobConfig::max_counted_tenants`]
//! tenants add while it is open: about 100 bytes each, about 6.1 MiB in all at
//! the default of 65,536. A tenant it does not count yet is refused in the
//! same way once it counts that many. A tenant is counted from its first
//! finish of a new blob that is not empty, and stops being counted when
//! its count falls back to nothing, as it does when the bytes of every
//! blob it was finishing turned out to be there already. A count does not
//! fall once a blob is in place, so a tenant counted stays counted until
//! the store is opened again.
//!
//! # Opening
//!
//! Opening obtains the 256 subdirectories, removes temporary files left
//! behind and syncs the store's directory. If a blob being written was left
//! behind, a `finish` may have been cut short between its link and the
//! sync of its subdirectory, so every subdirectory is synced. A staged blob
//! whose final name is there too was pinned by a pin cut short before it
//! removed the staged name: its subdirectory is synced and the staged name
//! removed. Every other staged blob is staged again, until the expiry in
//! its name. A `swept.time` that is damaged is [`StoreError::Corrupt`]: the
//! time it held cannot be known, and the runtime needs it after a restart.
//! An `expiry.time` that is damaged is written again with `2^64 - 1`, so
//! that no blob is removed by a release from then on. A released mark whose
//! blob file is gone is removed, and so is every released mark of a store
//! whose `expiry.time` is missing or holds `2^64 - 1`.
//! After opening, every blob the store reports as held is durable.
//!
//! # Handles
//!
//! [`FileBlobStore::handle`] gives another handle onto the same store, for
//! another thread to use at the same time. The handles share the store's
//! limits, the numbering of writes and the stop described under Failures. A
//! write belongs to the handle that began it, and each handle keeps its own
//! files open for reading: the [`BlobConfig::max_open_reads`] blobs it read
//! last, each with its last chunk in memory, so that reads of a few blobs
//! in turn open each file once.
//!
//! A finish gives a name in a subdirectory and then syncs the subdirectory,
//! and until that sync has ended no handle looks a blob up by that name, so
//! no handle reports a blob before its name is durable. The other names in
//! the subdirectory are looked up meanwhile.
//! The syncs of one subdirectory come one after another, and a finish
//! whose name a sync begun after it was given has covered does not sync
//! again. When two handles finish the same content at once, both return
//! its name and it is stored once.
//!
//! A handle that is dropped removes the files of its writes in progress,
//! as `abort` does, unless the store has stopped. A finish that a panic cut
//! short leaves its file until the store is opened again, because its first
//! name is what tells the next opening that a finish may have been cut
//! short. If the panic came after the finish gave the blob its name and
//! before the sync of the subdirectory ended, the store stops, because
//! nothing can vouch for that name any more.
//!
//! # Failures
//!
//! When a storage operation of `begin`, `write`, a finish, `pin`, `sweep`
//! or `save_pinned` fails, the store stops, on every handle: that call and
//! every later one of those return an error, `contains` returns an error
//! because the store can no longer vouch for what is durable, and no new
//! name is given. Out-of-space (`ENOSPC` / `EDQUOT`) while creating or
//! writing an unnamed temporary upload file (`write-*.tmp`) before its sync
//! is the exception: that upload is aborted with [`StoreError::Full`] and
//! the store stays open. `read` keeps working. Opening the store again
//! starts from what the directory really holds.

use std::cell::RefCell;
use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::ops::Bound;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

use sha2::{Digest, Sha256};
use zr_base::crc::crc32c_append;
use zr_base::crc32c;
use zr_core::{
    BlobPin, BlobRef, BlobStat, BlobStore, BlobWriteId, Lsn, PartitionId, Scrub, ScrubDamage,
    ScrubStep, StoreError, Timestamp,
};
use zr_io::{Dir, File, check_write_unit};

use crate::crc::Zeros;
use crate::pins::{
    BlobKey, PIN_LOG_COMPACT_MIN_BYTES, PIN_LOG_COMPACT_RATIO, PartitionPinSet, PinLogOp,
    check_placement_key_len, decode_entries, encode_entries, encode_pin_batch_into,
    encode_pin_log_header, replay_pin_log,
};
use crate::scope::{BlobScope, Namer};

/// The largest blob the store's format is meant for: 1 TiB.
/// [`BlobConfig::max_blob`] cannot be set higher.
pub const MAX_BLOB_BYTES: u64 = 1 << 40;

/// The highest [`BlobConfig::max_counted_tenants`] a store takes: about 100
/// bytes each, about 1.5 GiB in all.
const MAX_COUNTED_TENANTS: usize = 1 << 24;

/// Why a blob of `len` bytes may not be added for a tenant that has added
/// `added` bytes under the limit `limit`, if it may not: `counted` says
/// whether the store counts the tenant already, among the `tenants` it
/// counts of the `most` it may.
pub(crate) fn past_added(
    limit: u64,
    added: u64,
    len: u64,
    counted: bool,
    (tenants, most): (usize, usize),
) -> Option<String> {
    if len == 0 {
        return None;
    }
    if len > limit - added.min(limit) {
        return Some(format!(
            "the tenant has added {added} bytes since the store was opened, and may add {limit}"
        ));
    }
    if !counted && tenants >= most {
        return Some(format!(
            "the store counts what {most} tenants add while it is open, the most it counts"
        ));
    }
    None
}

const MAGIC: [u8; 4] = *b"ZRBL";
const VERSION: u32 = 1;
const HEADER: usize = 52;
/// The number of content bytes that share one checksum.
const CHUNK: usize = 65536;
/// The name a new blob file is given in its subdirectory when it replaces a
/// damaged one, until it is renamed over it. Opening removes a file of this
/// name.
const INCOMING: &str = "incoming.tmp";
const SHARDS: usize = 256;
const PINNED_MAGIC: [u8; 4] = *b"ZRPN";
const SWEPT_MAGIC: [u8; 4] = *b"ZRSW";
const JOINED_MAGIC: [u8; 4] = *b"ZRJN";
const SYNC_MAGIC: [u8; 4] = *b"ZRSY";
/// The format version of the files that record how far pinning and
/// sweeping have got.
const MARK_VERSION: u32 = 1;
/// The length of each of those files.
const MARK_LEN: usize = 20;
/// The file that records the latest time a sweep removed blobs before.
const SWEPT: &str = "swept.time";
const SWEPT_TMP: &str = "swept.tmp";
/// The file written once this store serves a replication group as whole.
const JOINED: &str = "joined.mark";
const JOINED_TMP: &str = "joined.tmp";
const EXPIRY_MAGIC: [u8; 4] = *b"ZREX";
/// The file that holds a time no earlier than the expiry of any upload the
/// store has staged or found kept already, or the latest time there is if a
/// fact may name a blob of the store with no recorded pin.
const EXPIRY: &str = "expiry.time";
const EXPIRY_TMP: &str = "expiry.tmp";
/// How far past an upload's expiry `expiry.time` is set when it has to be
/// raised, so that it is replaced about once a minute at most: 60 s.
const EXPIRY_SLACK: u64 = 60_000_000_000;
/// The most staged blobs [`BlobStore::keep_staged`] pins at once.
const KEEP_BATCH: usize = 1024;

/// Limits of a blob store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobConfig {
    /// The largest blob accepted, in bytes. Default 64 MiB; at most
    /// [`MAX_BLOB_BYTES`].
    pub max_blob: u64,
    /// The largest number of blobs being written at once. Default 64; at
    /// least 1. Each one holds a file open.
    pub max_open_writes: usize,
    /// The most blob files one handle keeps open for reading between
    /// calls. Default 4; at least 1. Each one holds a file open and up to
    /// 64 KiB of memory, for every handle onto the store (DX20005).
    pub max_open_reads: usize,
    /// How blobs are named: in one space for everyone, the default, or in a
    /// space for each tenant. See [`crate::scope`].
    pub scope: BlobScope,
    /// The most blobs staged at once. Default 65536; at least 1.
    pub max_staged: usize,
    /// The most bytes of content staged at once. Default 16 GiB. A blob
    /// larger than this is never staged, so it should be at least
    /// `max_blob`.
    pub max_staged_bytes: u64,
    /// Whether the SHA-256 of a blob's content is worked out again when a
    /// handle first reads from a file it has opened, before any byte of
    /// it is returned, and when the same content is stored again over a
    /// copy that is there. Default `false`: a read then checks the
    /// CRC-32C of each chunk and nothing more (DX20003). See Reading in
    /// [`crate::file`]. The store in memory keeps no files and takes no
    /// notice of it.
    pub verify_on_read: bool,
    /// Whether a finish reads the written bytes back and checks them
    /// against what `write` was given, before it names the blob. Default
    /// `true`. When it is `false` the bytes are not read again: the
    /// checksum stored after each chunk is worked out from the chunk as it
    /// was given to `write`, for 4 bytes of memory for each 64 KiB of a
    /// blob being written, and bytes that changed on their way into the
    /// file are found when the blob is read instead (DX20006). The store
    /// in memory keeps no files and takes no notice of it.
    pub read_back: bool,
    /// Under tenant keying, the most blobs one tenant may have staged at
    /// once, besides [`BlobConfig::max_staged`] for every tenant together.
    /// Default `None`: no limit for one tenant but that one. At least 1
    /// when set. See Staging in [`crate::file`].
    pub max_staged_per_tenant: Option<usize>,
    /// Under tenant keying, the most bytes of content one tenant may have
    /// staged at once, besides [`BlobConfig::max_staged_bytes`] for every
    /// tenant together. Default `None`: no limit for one tenant but that
    /// one.
    pub max_staged_bytes_per_tenant: Option<u64>,
    /// Under tenant keying, the most bytes of new blobs that one tenant may
    /// have kept for good by `finish` since the store was opened. Default
    /// `None`: no limit, and nothing counted. Under [`BlobScope::Shared`]
    /// nothing is counted and this limit is ignored. The count starts again from
    /// nothing each time the store is opened, so a blob past the limit is
    /// refused with [`StoreError::Invalid`]. See Tenants in
    /// [`crate::file`].
    pub max_added_bytes_per_tenant: Option<u64>,
    /// Under [`BlobConfig::max_added_bytes_per_tenant`], the most tenants
    /// whose added bytes the store counts while it is open. A tenant not
    /// counted yet is refused with [`StoreError::Invalid`] once the store
    /// counts this many, until the store is opened again. Default 65,536;
    /// at least 1 and at most 16,777,216, for about 100 bytes of memory each.
    /// See Tenants in [`crate::file`].
    pub max_counted_tenants: usize,
}

impl Default for BlobConfig {
    fn default() -> BlobConfig {
        BlobConfig {
            max_blob: 64 * 1024 * 1024,
            max_open_writes: 64,
            max_open_reads: 4,
            scope: BlobScope::Shared,
            max_staged: 65_536,
            max_staged_bytes: 16 << 30,
            verify_on_read: false,
            read_back: true,
            max_staged_per_tenant: None,
            max_staged_bytes_per_tenant: None,
            max_added_bytes_per_tenant: None,
            max_counted_tenants: 65_536,
        }
    }
}

impl BlobConfig {
    /// Checks that the limits are ones a store can work with.
    pub(crate) fn check(&self) -> Result<(), StoreError> {
        if self.max_blob > MAX_BLOB_BYTES {
            return Err(StoreError::Invalid(format!(
                "max_blob is {}, over the format's limit of {MAX_BLOB_BYTES}",
                self.max_blob
            )));
        }
        if self.max_open_writes == 0 {
            return Err(StoreError::Invalid(
                "max_open_writes must be at least 1".into(),
            ));
        }
        if self.max_open_reads == 0 {
            return Err(StoreError::Invalid(
                "max_open_reads must be at least 1".into(),
            ));
        }
        if self.max_staged == 0 {
            return Err(StoreError::Invalid("max_staged must be at least 1".into()));
        }
        if self.max_staged_per_tenant == Some(0) {
            return Err(StoreError::Invalid(
                "max_staged_per_tenant must be at least 1 when it is set".into(),
            ));
        }
        if !(1..=MAX_COUNTED_TENANTS).contains(&self.max_counted_tenants) {
            return Err(StoreError::Invalid(format!(
                "max_counted_tenants is {}, and must be from 1 to {MAX_COUNTED_TENANTS}",
                self.max_counted_tenants
            )));
        }
        self.scope.check().map_err(StoreError::Invalid)
    }
}

/// What a blob store counts for one tenant, under tenant keying: see
/// Tenants in [`crate::file`]. The bytes a tenant adds are counted only
/// under [`BlobConfig::max_added_bytes_per_tenant`].
pub use zr_core::TenantUse;

/// Why a blob of `len` bytes cannot be staged within `limits`, if it
/// cannot, when `staged` blobs of their length added up are staged, and
/// `tenant` of them for its tenant under tenant keying.
pub(crate) fn no_room(
    limits: &BlobConfig,
    staged: (usize, u64),
    tenant: Option<(usize, u64)>,
    len: u64,
) -> Option<String> {
    let (count, bytes) = staged;
    let room = limits.max_staged_bytes - bytes.min(limits.max_staged_bytes);
    if count >= limits.max_staged || len > room {
        return Some(format!(
            "{count} blobs of {bytes} bytes are staged, and the limits are {} blobs and {} bytes",
            limits.max_staged, limits.max_staged_bytes
        ));
    }
    let (count, bytes) = tenant?;
    let past_count = limits.max_staged_per_tenant.is_some_and(|max| count >= max);
    let past_bytes = limits
        .max_staged_bytes_per_tenant
        .is_some_and(|max| len > max - bytes.min(max));
    (past_count || past_bytes).then(|| {
        format!(
            "{count} blobs of {bytes} bytes are staged for the tenant, and the limits for one \
             tenant are {} blobs and {} bytes",
            shown(limits.max_staged_per_tenant),
            shown(limits.max_staged_bytes_per_tenant)
        )
    })
}

/// A limit as a refusal shows it.
fn shown<T: std::fmt::Display>(limit: Option<T>) -> String {
    limit.map_or_else(|| "no limit".to_string(), |limit| limit.to_string())
}

fn stopped() -> StoreError {
    StoreError::Io(io::Error::other(
        "the blob store stopped after an earlier storage error and must be opened again",
    ))
}

/// Whether `e` reports that storage has no space or quota left (`ENOSPC` / `EDQUOT`).
fn is_space_full(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded
    )
}

fn write_temp_err(e: io::Error) -> PublishError {
    if is_space_full(&e) {
        PublishError::Full(e.to_string())
    } else {
        PublishError::Io(e)
    }
}

fn unknown(id: BlobWriteId) -> StoreError {
    StoreError::Invalid(format!("no blob write {} is in progress", id.0))
}

/// Fills `buf` from `file` starting at `offset`. Returns `false` if the file
/// ends before `buf` is full.
fn read_full(file: &dyn File, mut offset: u64, mut buf: &mut [u8]) -> io::Result<bool> {
    while !buf.is_empty() {
        let n = file.read_at(offset, buf)?.min(buf.len());
        if n == 0 {
            return Ok(false);
        }
        offset += n as u64;
        buf = &mut buf[n..];
    }
    Ok(true)
}

/// Removes a file. A file that is already gone is not an error.
fn remove_if_present(dir: &dyn Dir, name: &str) -> io::Result<()> {
    match dir.remove(name) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

fn le_u32(bytes: &[u8], at: usize) -> u32 {
    let mut raw = [0u8; 4];
    raw.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(raw)
}

fn blob_name(blob: &BlobRef) -> String {
    format!("{}-{}.blob", blob.hex(), blob.len)
}

fn corrupt_name(blob: &BlobRef) -> String {
    format!("{}-{}.corrupt", blob.hex(), blob.len)
}

fn corrupt_staged_name(expires: Timestamp, blob: &BlobRef) -> String {
    format!(
        "corrupt-staged-{:020}-{}-{}.corrupt",
        expires.0,
        blob.hex(),
        blob.len
    )
}

fn parse_corrupt_staged(name: &str) -> Option<(Timestamp, BlobRef)> {
    let rest = name
        .strip_prefix("corrupt-staged-")?
        .strip_suffix(".corrupt")?;
    let (expires, rest) = rest.split_at_checked(20)?;
    let (hex, len) = rest.strip_prefix('-')?.split_at_checked(64)?;
    let len = len.strip_prefix('-')?;
    if !expires.bytes().all(|b| b.is_ascii_digit()) || !len.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let expires = Timestamp(expires.parse().ok()?);
    let blob = BlobRef::from_hex(hex, len.parse().ok()?)?;
    if blob.len > MAX_BLOB_BYTES {
        return None;
    }
    (corrupt_staged_name(expires, &blob) == name).then_some((expires, blob))
}

fn write_name(id: u64) -> String {
    format!("write-{id:020}.tmp")
}

fn is_write_name(name: &str) -> bool {
    name.strip_prefix("write-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|digits| digits.len() == 20 && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// The number of the write in a name [`is_write_name`] accepts, or `None`
/// if the digits stand for more than any write is numbered.
fn write_id(name: &str) -> Option<u64> {
    name.strip_prefix("write-")?
        .strip_suffix(".tmp")?
        .parse()
        .ok()
}

/// The name of the file of `blob` while it is staged until `expires`.
fn staged_name(expires: Timestamp, blob: &BlobRef) -> String {
    format!("staged-{:020}-{}-{}.blob", expires.0, blob.hex(), blob.len)
}

/// The expiry and the blob of a staged file, from its name. Only names
/// [`staged_name`] gives are taken, and only for blobs no longer than
/// [`MAX_BLOB_BYTES`], as every blob the store writes is (D480).
fn parse_staged(name: &str) -> Option<(Timestamp, BlobRef)> {
    let rest = name.strip_prefix("staged-")?.strip_suffix(".blob")?;
    let (expires, rest) = rest.split_at_checked(20)?;
    let (hex, len) = rest.strip_prefix('-')?.split_at_checked(64)?;
    let len = len.strip_prefix('-')?;
    if !expires.bytes().all(|b| b.is_ascii_digit()) || !len.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let expires = Timestamp(expires.parse().ok()?);
    let blob = BlobRef::from_hex(hex, len.parse().ok()?)?;
    if blob.len > MAX_BLOB_BYTES {
        return None;
    }
    (staged_name(expires, &blob) == name).then_some((expires, blob))
}

/// The name of the file that marks `blob` as released by an erasure and
/// held until `until`.
fn released_name(until: Timestamp, blob: &BlobRef) -> String {
    format!("released-{:020}-{}-{}.mark", until.0, blob.hex(), blob.len)
}

/// The time and the blob of a released mark, from its name. Only names
/// [`released_name`] gives are taken.
fn parse_released(name: &str) -> Option<(Timestamp, BlobRef)> {
    let rest = name.strip_prefix("released-")?.strip_suffix(".mark")?;
    let (until, rest) = rest.split_at_checked(20)?;
    let (hex, len) = rest.strip_prefix('-')?.split_at_checked(64)?;
    let len = len.strip_prefix('-')?;
    if !until.bytes().all(|b| b.is_ascii_digit()) || !len.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let until = Timestamp(until.parse().ok()?);
    let blob = BlobRef::from_hex(hex, len.parse().ok()?)?;
    if blob.len > MAX_BLOB_BYTES {
        return None;
    }
    (released_name(until, &blob) == name).then_some((until, blob))
}

fn pinned_name(partition: PartitionId) -> String {
    format!("pinned-{partition:010}.lsn")
}

fn pinned_tmp(partition: PartitionId) -> String {
    format!("pinned-{partition:010}.tmp")
}

fn pin_keys_name(partition: PartitionId) -> String {
    format!("pins-{partition:010}.bin")
}

fn pin_keys_tmp(partition: PartitionId) -> String {
    format!("pins-{partition:010}.tmp")
}

fn pin_log_name(partition: PartitionId) -> String {
    format!("pins-{partition:010}.log")
}

fn pin_log_tmp(partition: PartitionId) -> String {
    format!("pins-{partition:010}.log.tmp")
}

fn sync_name(partition: PartitionId) -> String {
    format!("sync-{partition:010}.lsn")
}

fn sync_tmp(partition: PartitionId) -> String {
    format!("sync-{partition:010}.tmp")
}

/// What a file of [`MARK_LEN`] bytes holds.
enum Mark {
    Missing,
    Holds(u64),
    Version(u32),
    Damaged,
}

fn unsupported_mark_version(name: &str, found: u32) -> StoreError {
    StoreError::Corrupt(format!(
        "{name} has format version {found}; this code reads version {MARK_VERSION}"
    ))
}

/// Reads the number in the file `name` of `dir`, which [`write_mark`]
/// wrote with `magic`.
///
/// Validates length, magic, and CRC-32C before checking format version so a
/// corrupted file always reports [`Mark::Damaged`] rather than
/// [`Mark::Version`].
fn read_mark(dir: &dyn Dir, name: &str, magic: [u8; 4]) -> Result<Mark, StoreError> {
    let file = match dir.open(name) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Mark::Missing),
        Err(e) => return Err(e.into()),
    };
    let mut bytes = [0u8; MARK_LEN];
    if file.len()? != MARK_LEN as u64 || !read_full(&*file, 0, &mut bytes)? {
        return Ok(Mark::Damaged);
    }
    if bytes[0..4] != magic || le_u32(&bytes, 16) != crc32c(&bytes[..16]) {
        return Ok(Mark::Damaged);
    }
    let version = le_u32(&bytes, 4);
    if version != MARK_VERSION {
        return Ok(Mark::Version(version));
    }
    let mut value = [0u8; 8];
    value.copy_from_slice(&bytes[8..16]);
    Ok(Mark::Holds(u64::from_le_bytes(value)))
}

/// Replaces the file `name` of `dir` durably with one that holds `value`:
/// writes and syncs `tmp`, renames it, and syncs the directory.
fn write_mark(dir: &dyn Dir, tmp: &str, name: &str, magic: [u8; 4], value: u64) -> io::Result<()> {
    let mut bytes = [0u8; MARK_LEN];
    bytes[0..4].copy_from_slice(&magic);
    bytes[4..8].copy_from_slice(&MARK_VERSION.to_le_bytes());
    bytes[8..16].copy_from_slice(&value.to_le_bytes());
    let crc = crc32c(&bytes[..16]);
    bytes[16..20].copy_from_slice(&crc.to_le_bytes());
    remove_if_present(dir, tmp)?;
    let mut file = dir.create(tmp)?;
    file.write_at(0, &bytes)?;
    file.sync()?;
    drop(file);
    dir.rename(tmp, name)?;
    dir.sync()
}

fn is_pinned_tmp(name: &str) -> bool {
    name.strip_prefix("pinned-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|digits| digits.len() == 10 && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn is_pin_keys_tmp(name: &str) -> bool {
    name.strip_prefix("pins-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|digits| digits.len() == 10 && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn is_pin_log_tmp(name: &str) -> bool {
    name.strip_prefix("pins-")
        .and_then(|rest| rest.strip_suffix(".log.tmp"))
        .is_some_and(|digits| digits.len() == 10 && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn parse_pin_keys_name(name: &str) -> Option<PartitionId> {
    let digits = name.strip_prefix("pins-")?.strip_suffix(".bin")?;
    if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<PartitionId>().ok()
}

fn parse_pin_log_name(name: &str) -> Option<PartitionId> {
    let digits = name.strip_prefix("pins-")?.strip_suffix(".log")?;
    if digits.len() != 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<PartitionId>().ok()
}

fn write_atomic_bytes(dir: &dyn Dir, tmp: &str, name: &str, bytes: &[u8]) -> io::Result<()> {
    remove_if_present(dir, tmp)?;
    let mut file = dir.create(tmp)?;
    file.write_at(0, bytes)?;
    file.sync()?;
    drop(file);
    dir.rename(tmp, name)?;
    dir.sync()
}

fn read_all_bytes(dir: &dyn Dir, name: &str) -> Result<Option<Vec<u8>>, StoreError> {
    let file = match dir.open(name) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let len = usize::try_from(file.len()?)
        .map_err(|_| StoreError::Corrupt(format!("{name} is too large to read into memory")))?;
    let mut bytes = vec![0u8; len];
    if !read_full(&*file, 0, &mut bytes)? {
        return Err(StoreError::Corrupt(format!("{name} was truncated")));
    }
    Ok(Some(bytes))
}

fn is_sync_tmp(name: &str) -> bool {
    name.strip_prefix("sync-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|digits| digits.len() == 10 && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn is_sync_name(name: &str) -> bool {
    name.strip_prefix("sync-")
        .and_then(|rest| rest.strip_suffix(".lsn"))
        .is_some_and(|digits| digits.len() == 10 && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// The number of chunks a blob of `len` bytes is stored in.
fn chunk_count(len: u64) -> u64 {
    len.div_ceil(CHUNK as u64)
}

/// The length of the file that holds a blob of `len` bytes. `len` is at
/// most [`MAX_BLOB_BYTES`], so this cannot overflow.
fn file_len(len: u64) -> u64 {
    HEADER as u64 + len + 4 * chunk_count(len)
}

/// Where content byte `at` is in a blob file.
fn file_offset(at: u64) -> u64 {
    HEADER as u64 + at + 4 * (at / CHUNK as u64)
}

/// The name of the subdirectory that holds a blob.
fn shard_name(blob: &BlobRef) -> String {
    format!("{:02x}", blob.hash[0])
}

fn header(blob: &BlobRef) -> [u8; HEADER] {
    let mut header = [0u8; HEADER];
    header[0..4].copy_from_slice(&MAGIC);
    header[4..8].copy_from_slice(&VERSION.to_le_bytes());
    header[8..16].copy_from_slice(&blob.len.to_le_bytes());
    header[16..48].copy_from_slice(&blob.hash);
    let crc = crc32c(&header[..48]);
    header[48..52].copy_from_slice(&crc.to_le_bytes());
    header
}

/// The checksum stored after chunk `index` of the blob whose header has the
/// checksum `header_crc`.
fn chunk_crc(header_crc: u32, index: u64, data: &[u8]) -> u32 {
    let mut prefix = [0u8; 12];
    prefix[0..4].copy_from_slice(&header_crc.to_le_bytes());
    prefix[4..12].copy_from_slice(&index.to_le_bytes());
    crc32c_append(crc32c(&prefix), data)
}

/// What the header `found` of the file of the blob named `name` says the
/// content is, and the header the file should have; or what is wrong with
/// it, and the header it should have.
///
/// The header holds the content's own hash, which a tenant's name is
/// derived from: with the tenant's `namer`, the name is checked against it.
/// Without a namer, under tenant keying, only that the header is whole and
/// is one for a blob of the name's length.
fn check_header(
    found: &[u8; HEADER],
    name: &BlobRef,
    namer: Option<&Namer>,
) -> Result<(BlobRef, [u8; HEADER]), (String, [u8; HEADER])> {
    let content = match namer {
        Some(Namer::Shared) => *name,
        Some(Namer::Keyed(_)) | None => {
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&found[16..48]);
            BlobRef {
                hash,
                len: name.len,
            }
        }
    };
    let expected = header(&content);
    if *found != expected || namer.is_some_and(|namer| namer.name(&content) != *name) {
        let what = if found[0..4] != MAGIC || le_u32(found, 48) != crc32c(&found[..48]) {
            "is damaged".to_string()
        } else if le_u32(found, 4) != VERSION {
            format!(
                "has format version {}; this code reads version {VERSION}",
                le_u32(found, 4)
            )
        } else {
            "does not match the file's name".to_string()
        };
        return Err((what, expected));
    }
    Ok((content, expected))
}

/// What a chunk read from a blob file was.
enum Chunk {
    Whole,
    /// The file ends inside it.
    Short,
    /// It fails its checksum: the one stored after it, and the one it has.
    Bad {
        stored: u32,
        found: u32,
    },
}

/// Reads chunk `index` of the file `file` of a blob of `len` bytes, whose
/// header has the checksum `header_crc`, into `frame`, followed by its
/// checksum, and checks it. `frame` is resized to fit, and allocates only
/// if it is shorter than a chunk and its checksum.
fn read_chunk(
    file: &dyn File,
    len: u64,
    header_crc: u32,
    index: u64,
    frame: &mut Vec<u8>,
) -> io::Result<Chunk> {
    let start = index * CHUNK as u64;
    let size = (len - start).min(CHUNK as u64) as usize;
    frame.resize(size + 4, 0);
    let at = HEADER as u64 + index * (CHUNK as u64 + 4);
    if !read_full(file, at, frame)? {
        return Ok(Chunk::Short);
    }
    let (data, stored) = frame.split_at(size);
    let stored = le_u32(stored, 0);
    let found = chunk_crc(header_crc, index, data);
    Ok(if stored == found {
        Chunk::Whole
    } else {
        Chunk::Bad { stored, found }
    })
}

/// What is kept of the content given to `write`, for the finish to
/// complete the file with.
enum Written {
    /// The CRC-32C of the content so far, to check what reads back
    /// against.
    Whole(u32),
    /// For a finish that does not read back: the CRC-32C of each whole
    /// chunk so far, and of the part of the next one.
    Chunks { whole: Vec<u32>, part: u32 },
}

impl Written {
    fn new(read_back: bool) -> Written {
        if read_back {
            Written::Whole(0)
        } else {
            Written::Chunks {
                whole: Vec::new(),
                part: 0,
            }
        }
    }

    /// Takes in the next bytes of the content, which lie in one chunk and
    /// reach its end if `ends_chunk`.
    fn take(&mut self, piece: &[u8], ends_chunk: bool) {
        match self {
            Written::Whole(crc) => *crc = crc32c_append(*crc, piece),
            Written::Chunks { whole, part } => {
                *part = crc32c_append(*part, piece);
                if ends_chunk {
                    whole.push(*part);
                    *part = 0;
                }
            }
        }
    }
}

/// A blob being written.
struct Writing {
    file: Box<dyn File>,
    len: u64,
    hasher: Sha256,
    /// What the finish completes the file with.
    given: Written,
    /// Names the blob, in the space of the tenant it is written for.
    namer: Namer,
}

/// A blob file open for reading, with one of its chunks in memory.
struct OpenBlob {
    blob: BlobRef,
    file: Box<dyn File>,
    header_crc: u32,
    /// The SHA-256 of the content, from the header, which was checked
    /// against the name.
    hash: [u8; 32],
    /// Whether the content has been hashed through this file and found to
    /// be what `hash` says.
    verified: bool,
    /// The chunk in memory, followed by its four checksum bytes.
    frame: Vec<u8>,
    /// The index of the chunk in `frame`, once it has been checked.
    loaded: Option<u64>,
    /// How many blob files had been replaced when this one was opened.
    replaced: u64,
}

impl OpenBlob {
    /// Brings chunk `index` into `frame` and checks it.
    fn load(&mut self, index: u64) -> Result<(), StoreError> {
        if self.loaded == Some(index) {
            return Ok(());
        }
        self.loaded = None;
        let chunk = read_chunk(
            &*self.file,
            self.blob.len,
            self.header_crc,
            index,
            &mut self.frame,
        )?;
        match chunk {
            Chunk::Whole => {}
            Chunk::Short => {
                return Err(StoreError::Corrupt(format!(
                    "the file of blob {} ends inside chunk {index}",
                    self.blob
                )));
            }
            Chunk::Bad { .. } => {
                return Err(StoreError::Corrupt(format!(
                    "chunk {index} of blob {} fails its checksum",
                    self.blob
                )));
            }
        }
        self.loaded = Some(index);
        Ok(())
    }

    /// Reads the content from its first byte to its last, checking every
    /// chunk, and checks that its SHA-256 is the one the name stands for.
    fn verify(&mut self) -> Result<(), StoreError> {
        let mut hasher = Sha256::new();
        for index in 0..chunk_count(self.blob.len) {
            self.load(index)?;
            hasher.update(&self.frame[..self.frame.len() - 4]);
        }
        let found: [u8; 32] = hasher.finalize().into();
        if found != self.hash {
            return Err(StoreError::Corrupt(format!(
                "the content of blob {} does not hash to its name",
                self.blob
            )));
        }
        self.verified = true;
        Ok(())
    }
}

/// Why a finished blob could not be put in place.
enum PublishError {
    /// A storage operation failed: the store stops.
    Io(io::Error),
    /// The content did not read back as written: this blob is lost, the
    /// store carries on.
    Damaged(String),
    /// The blob would take the staged blobs past their limits: it is
    /// dropped, the store carries on.
    Full(String),
    /// The blob would take what its tenant has added past its limit, which
    /// does not come back while the store is open: it is dropped, the store
    /// carries on.
    PastLimit(String),
    /// The store has stopped, after a failure on another handle.
    Stopped,
}

impl From<io::Error> for PublishError {
    fn from(e: io::Error) -> PublishError {
        PublishError::Io(e)
    }
}

/// What a finish found under the name of its blob.
enum Found {
    Nothing,
    /// The blob, whole from the first byte to the last.
    Whole,
    /// A file that is damaged or could not be read.
    Damaged,
}

/// A staged blob, as the handles know it.
struct StagedBlob {
    expires: Timestamp,
    /// A handle is changing the blob's files: staging, renaming, pinning
    /// or removing it. The others wait for it before they touch them.
    busy: bool,
    /// Whether this staged entry has already been synced to disk at least once.
    durable: bool,
    /// The key of the tenant it counts for, under tenant keying. A blob
    /// found staged when the store was opened counts for none.
    tenant: Option<[u8; 32]>,
}

/// The staged blobs, by name.
#[derive(Default)]
struct Staged {
    blobs: HashMap<BlobRef, StagedBlob>,
    /// Durable staged entries ordered by `(hash, len)` for `O(log N + page)` listing.
    durable: BTreeMap<([u8; 32], u64), Timestamp>,
    /// The length of the content of every blob in `blobs`, added up.
    bytes: u64,
    /// For each tenant with a blob in `blobs` that counts for it, by the
    /// tenant's key: how many, and their length added up.
    tenants: HashMap<[u8; 32], (usize, u64)>,
    /// Quarantined staged files in `root` awaiting replacement or sweep.
    quarantined: HashMap<BlobRef, Timestamp>,
}

impl Staged {
    fn remove(&mut self, blob: &BlobRef) {
        let Some(staged) = self.blobs.remove(blob) else {
            return;
        };
        if staged.durable {
            self.durable.remove(&(blob.hash, blob.len));
        }
        self.bytes -= blob.len;
        if let Some(key) = staged.tenant
            && let Entry::Occupied(mut entry) = self.tenants.entry(key)
        {
            let (count, bytes) = entry.get_mut();
            *count -= 1;
            *bytes -= blob.len;
            if *count == 0 {
                entry.remove();
            }
        }
    }

    /// Why the blob `name` cannot be staged for the tenant of key `tenant`
    /// within `limits`, if it cannot.
    fn no_room(
        &self,
        name: &BlobRef,
        tenant: Option<&[u8; 32]>,
        limits: &BlobConfig,
    ) -> Option<String> {
        let counted = tenant.map(|key| self.tenants.get(key).copied().unwrap_or_default());
        no_room(limits, (self.blobs.len(), self.bytes), counted, name.len)
    }

    /// Enters the blob `name` as staged until `expires`, busy, for the
    /// tenant of key `tenant`.
    fn add(&mut self, name: &BlobRef, expires: Timestamp, tenant: Option<&[u8; 32]>) {
        self.blobs.insert(
            *name,
            StagedBlob {
                expires,
                busy: true,
                durable: false,
                tenant: tenant.copied(),
            },
        );
        self.bytes += name.len;
        if let Some(key) = tenant {
            let (count, bytes) = self.tenants.entry(*key).or_default();
            *count += 1;
            *bytes += name.len;
        }
    }

    /// Ends the change a handle was making to `blob`.
    fn settle(&mut self, blob: &BlobRef) {
        if let Some(staged) = self.blobs.get_mut(blob) {
            staged.busy = false;
        }
    }
}

/// Mutation delta count at which a shard's cached name index compacts back into `base`.
const SHARD_NAMES_COMPACT_THRESHOLD: usize = 4096;

/// Lazily populated sorted permanent-blob index for one shard.
struct ShardNames {
    /// Sorted, deduplicated `(hash, len)` entries from the initial listing or last compaction.
    base: Vec<([u8; 32], u64)>,
    /// Keys added since `base` was built.
    added: BTreeSet<([u8; 32], u64)>,
    /// Keys removed since `base` was built.
    removed: HashSet<([u8; 32], u64)>,
}

impl ShardNames {
    fn insert(&mut self, blob: &BlobRef) {
        let key = (blob.hash, blob.len);
        self.removed.remove(&key);
        if self.base.binary_search(&key).is_err() {
            self.added.insert(key);
        }
        self.maybe_compact();
    }

    fn remove(&mut self, blob: &BlobRef) {
        let key = (blob.hash, blob.len);
        self.added.remove(&key);
        if self.base.binary_search(&key).is_ok() {
            self.removed.insert(key);
        }
        self.maybe_compact();
    }

    fn maybe_compact(&mut self) {
        if self.added.len() + self.removed.len() >= SHARD_NAMES_COMPACT_THRESHOLD {
            self.compact();
        }
    }

    fn compact(&mut self) {
        let removed = std::mem::take(&mut self.removed);
        let added = std::mem::take(&mut self.added);
        let old_base = std::mem::take(&mut self.base);
        let mut next =
            Vec::with_capacity(old_base.len().saturating_sub(removed.len()) + added.len());
        let mut bi = old_base
            .into_iter()
            .filter(|k| !removed.contains(k))
            .peekable();
        let mut ai = added
            .into_iter()
            .filter(|k| !removed.contains(k))
            .peekable();
        loop {
            match (bi.peek(), ai.peek()) {
                (Some(b), Some(a)) => match b.cmp(a) {
                    std::cmp::Ordering::Less => next.push(bi.next().unwrap()),
                    std::cmp::Ordering::Greater => next.push(ai.next().unwrap()),
                    std::cmp::Ordering::Equal => {
                        next.push(bi.next().unwrap());
                        ai.next();
                    }
                },
                (Some(_), None) => {
                    next.extend(bi);
                    break;
                }
                (None, Some(_)) => {
                    next.extend(ai);
                    break;
                }
                (None, None) => break,
            }
        }
        self.base = next;
    }
}

/// The names given in one subdirectory.
#[derive(Default)]
struct Names {
    /// How many names have been given in it.
    given: u64,
    /// The names given there whose sync has not ended. A blob is not looked
    /// up by one of these: see [`Shared::names_for`].
    unsynced: HashSet<BlobRef>,
    /// Permanent blobs quarantined as `<hex>-<len>.corrupt` in this
    /// subdirectory awaiting cleanup once a verified replacement is synced.
    quarantined: HashSet<BlobRef>,
    /// Lazily populated sorted index of permanent blobs in this subdirectory.
    listed: Option<ShardNames>,
}

/// The names one handle has given in a subdirectory and that still wait
/// for the subdirectory's sync. When it is dropped they stop waiting,
/// whatever became of the sync; and unless the sync succeeded the store is
/// stopped by then, here if nowhere else, as when the handle panics in
/// between: the names may never have been synced.
struct Unsynced<'a> {
    shared: &'a Shared,
    index: usize,
    names: Vec<BlobRef>,
    /// Whether a sync that covers the names has succeeded.
    durable: bool,
}

impl<'a> Unsynced<'a> {
    fn none(shared: &'a Shared, index: usize) -> Unsynced<'a> {
        Unsynced {
            shared,
            index,
            names: Vec::new(),
            durable: false,
        }
    }

    /// Syncs the subdirectory for the names entered, the last of which
    /// made the count of names given there `upto`. Called with the names
    /// of the subdirectory not held.
    fn sync(&mut self, upto: u64) -> Result<(), PublishError> {
        self.shared.sync_names(self.index, upto)?;
        self.durable = true;
        Ok(())
    }
}

impl Drop for Unsynced<'_> {
    fn drop(&mut self) {
        if self.names.is_empty() {
            return;
        }
        if !self.durable {
            // Before the names can be looked up.
            self.shared.stop();
        }
        let mut names = self.shared.names_write(self.index);
        for name in &self.names {
            names.unsynced.remove(name);
        }
        drop(names);
        // With the mutex held, so that a handle about to wait is not missed.
        let _waiting = self.shared.naming();
        self.shared.named.notify_all();
    }
}

/// What the handles onto one store share.
struct Shared {
    root: Arc<dyn Dir>,
    /// The subdirectories `00` to `ff`, by first byte of the hash.
    shards: Vec<Arc<dyn Dir>>,
    /// For each subdirectory, the names given in it. A finish holds it for
    /// writing while it gives a name, and enters the name as waiting for
    /// the subdirectory's sync; a blob is looked up by name while it is
    /// held for reading and the name is not waiting, so that no handle
    /// finds a name before it is durable (DX20004).
    names: Vec<RwLock<Names>>,
    /// For each subdirectory, how many of the names given in it the last
    /// sync that succeeded covers. Held across every sync of the
    /// subdirectory, so that they come one after another.
    synced: Vec<Mutex<u64>>,
    /// Held to wait for a name's sync to end, and to signal `named`.
    naming: Mutex<()>,
    /// Signalled whenever names stop waiting for their sync.
    named: Condvar,
    config: BlobConfig,
    next_id: AtomicU64,
    /// The writes in progress, on every handle.
    open_writes: AtomicUsize,
    /// The numbers of the writes whose file a handle may still finish or
    /// remove. A write is entered before its file is created and leaves
    /// once its handle is done with the file's first name, so a file named
    /// as a write's whose number is not here belongs to no handle.
    writing: Mutex<BTreeSet<u64>>,
    /// Whether a handle gave a write up and could not remove its file. A
    /// sweep then looks for such files (DX20002).
    strays: AtomicBool,
    handles: AtomicUsize,
    failed: AtomicBool,
    /// How many blob files a new copy has replaced or a sweep has removed,
    /// and how many staged blobs a new copy has been kept for good beside.
    /// A handle that keeps a file open opens it again when this has moved.
    replaced: AtomicU64,
    /// The staged blobs. Every file name of a staged blob is changed by a
    /// handle that has marked it busy, so the lock alone keeps them still.
    staged: Mutex<Staged>,
    /// Signalled whenever a staged blob stops being busy.
    settled: Condvar,
    /// The time recorded in `swept.time`. Held while it is replaced.
    swept: Mutex<u64>,
    /// Per-partition placement-key pin sets and append-only delta log handles.
    /// Map lock is a leaf lookup; per-partition mutexes serialize updates to
    /// one partition's `pins-<p>.log` / `pins-<p>.bin` without blocking others.
    pin_partitions: Mutex<HashMap<PartitionId, Arc<Mutex<PartitionPins>>>>,
    /// Cross-partition committed pin refcounts and in-flight pin claims.
    /// Pure in-memory leaf lock except in `sweep_released`, where it guards
    /// shard unlinks (`pin_refs` -> `swept` / `names_write`).
    pin_refs: Mutex<PinRefs>,
    /// The blobs an erasure released, each with the time it is held until,
    /// mirrored durably in `released-*.mark`. A sweep past that time removes
    /// it, unless it has been pinned again. Held while a mark changes. Taken
    /// after a partition's pin mutex, never before it, and never while a
    /// staged blob is held busy.
    released: Mutex<HashMap<BlobRef, Timestamp>>,
    /// The time in `expiry.time`. Held while it is replaced, and taken after
    /// `released`, never before it.
    expiry: Mutex<Expiry>,
    /// Under tenant keying and a limit on the bytes a tenant adds, the
    /// bytes each tenant has added by `finish` since the store was opened,
    /// by the tenant's key: for at most [`BlobConfig::max_counted_tenants`]
    /// tenants.
    added: Mutex<HashMap<[u8; 32], Added>>,
    /// Serializes durable `joined.mark` writes and quarantine removals across handles.
    joined: Mutex<()>,
}

/// Per-partition placement-key pin state and open delta log handle.
struct PartitionPins {
    set: PartitionPinSet,
    log_file: Option<Box<dyn File>>,
    log_len: u64,
    log_unit: usize,
}

impl PartitionPins {
    fn new(log_unit: usize) -> Self {
        Self {
            set: PartitionPinSet::default(),
            log_file: None,
            log_len: 0,
            log_unit,
        }
    }

    fn append_and_maybe_compact(
        &mut self,
        root: &dyn Dir,
        partition: PartitionId,
        ops: &[PinLogOp<'_>],
    ) -> Result<(), StoreError> {
        if ops.is_empty() {
            return Ok(());
        }
        let log_name = pin_log_name(partition);
        if let Some(file) = self.log_file.as_mut() {
            let mut buf = Vec::new();
            encode_pin_batch_into(self.log_len, self.log_unit, ops, &mut buf)?;
            file.write_at(self.log_len, &buf)?;
            file.sync()?;
            self.log_len += buf.len() as u64;
        } else {
            let mut buf = encode_pin_log_header(self.log_unit)?;
            let batch_offset = buf.len() as u64;
            encode_pin_batch_into(batch_offset, self.log_unit, ops, &mut buf)?;
            let tmp = pin_log_tmp(partition);
            write_atomic_bytes(root, &tmp, &log_name, &buf)?;
            self.log_len = buf.len() as u64;
            self.log_file = Some(root.open(&log_name)?);
        }
        let live = self.set.live_encoded_bytes();
        if self.log_len >= PIN_LOG_COMPACT_MIN_BYTES
            && self.log_len >= PIN_LOG_COMPACT_RATIO.saturating_mul(live)
        {
            self.compact(root, partition)?;
        }
        Ok(())
    }

    fn compact(&mut self, root: &dyn Dir, partition: PartitionId) -> Result<(), StoreError> {
        let encoded = self.set.encode();
        write_atomic_bytes(
            root,
            &pin_keys_tmp(partition),
            &pin_keys_name(partition),
            &encoded,
        )?;
        self.log_file = None;
        remove_if_present(root, &pin_log_name(partition))?;
        root.sync()?;
        self.log_len = 0;
        self.log_unit = check_write_unit(root.write_unit())?;
        Ok(())
    }
}

/// Cross-partition committed pin refcounts and in-flight pin claims.
#[derive(Default)]
struct PinRefs {
    refcounts: HashMap<BlobKey, usize>,
    in_flight: HashMap<BlobKey, usize>,
}

impl PinRefs {
    fn pin_count(&self, blob: &BlobRef) -> usize {
        self.refcounts
            .get(&(blob.hash, blob.len))
            .copied()
            .unwrap_or(0)
    }

    fn in_flight_count(&self, blob: &BlobRef) -> usize {
        self.in_flight
            .get(&(blob.hash, blob.len))
            .copied()
            .unwrap_or(0)
    }
}

/// RAII guard keeping `in_flight` refcount claims alive while `pin_inner`
/// and delta-log persistence run outside `pin_refs` and partition locks.
struct InFlightPins<'a> {
    pin_refs: &'a Mutex<PinRefs>,
    claimed: Vec<BlobKey>,
}

impl<'a> InFlightPins<'a> {
    fn acquire(pin_refs: &'a Mutex<PinRefs>, groups: &[(&[u8], &[BlobRef])]) -> Self {
        let mut claimed = Vec::new();
        for &(_, blobs) in groups {
            for blob in blobs {
                claimed.push((blob.hash, blob.len));
            }
        }
        if !claimed.is_empty() {
            let mut refs = pin_refs.lock().unwrap_or_else(|e| e.into_inner());
            for &key in &claimed {
                *refs.in_flight.entry(key).or_insert(0) += 1;
            }
        }
        Self { pin_refs, claimed }
    }

    fn commit_and_release(mut self, newly_added: Vec<BlobKey>) {
        if newly_added.is_empty() && self.claimed.is_empty() {
            return;
        }
        let mut refs = self.pin_refs.lock().unwrap_or_else(|e| e.into_inner());
        for key in newly_added {
            *refs.refcounts.entry(key).or_insert(0) += 1;
        }
        for key in self.claimed.drain(..) {
            crate::pins::dec_ref(&mut refs.in_flight, key);
        }
    }
}

impl Drop for InFlightPins<'_> {
    fn drop(&mut self) {
        if self.claimed.is_empty() {
            return;
        }
        let mut refs = self.pin_refs.lock().unwrap_or_else(|e| e.into_inner());
        for key in self.claimed.drain(..) {
            crate::pins::dec_ref(&mut refs.in_flight, key);
        }
    }
}

/// What `expiry.time` holds. The latest time there is, [`HELD_FOR_GOOD`],
/// says that a fact may name a blob of the store with no recorded pin, so
/// that no release may remove one.
enum Expiry {
    /// The store had no `expiry.time` when it was opened: it is found out
    /// the first time it is needed. `root_empty` says whether the store's
    /// directory held no staged blob and no pin table then.
    Unknown { root_empty: bool },
    /// Found out to hold nothing, and the file not written yet: as 0.
    Fresh,
    /// The time in the file, or [`HELD_FOR_GOOD`] for a store without the
    /// file that has blobs in it.
    Known(u64),
}

/// The time in `expiry.time` of a store that may hold blobs named with no
/// recorded pin: a released blob would be held for good.
const HELD_FOR_GOOD: u64 = u64::MAX;

/// The bytes one tenant has added by `finish` since the store was opened.
#[derive(Default)]
struct Added {
    /// Of blobs put in place.
    bytes: u64,
    /// Of blobs being put in place now, which may turn out to be there
    /// already.
    pending: u64,
}

/// The bytes a finish counts as pending for its tenant while it puts its
/// blob in place. When it is dropped they stop being pending, and are
/// counted as added if `added` says the store now holds them: so a finish
/// that panics in between gives them back rather than shrink what the
/// tenant may add until the store is opened again. A tenant left with
/// nothing counted is no longer kept.
struct Pending<'a> {
    shared: &'a Shared,
    tenant: [u8; 32],
    bytes: u64,
    added: bool,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let mut added = self.shared.added();
        if let Some(counted) = added.get_mut(&self.tenant) {
            // It may run as a panic unwinds, where a second panic would
            // abort, so the count is not trusted to be in step.
            counted.pending = counted.pending.saturating_sub(self.bytes);
            if self.added {
                counted.bytes = counted.bytes.saturating_add(self.bytes);
            }
            if counted.bytes == 0 && counted.pending == 0 {
                added.remove(&self.tenant);
            }
        }
    }
}

impl Shared {
    fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    fn stop(&self) {
        self.failed.store(true, Ordering::SeqCst);
    }

    fn names_read(&self, index: usize) -> RwLockReadGuard<'_, Names> {
        self.names[index].read().unwrap_or_else(|e| e.into_inner())
    }

    fn names_write(&self, index: usize) -> RwLockWriteGuard<'_, Names> {
        self.names[index].write().unwrap_or_else(|e| e.into_inner())
    }

    fn naming(&self) -> MutexGuard<'_, ()> {
        self.naming.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Holds the names of subdirectory `index` for reading, once `name` is
    /// not waiting for the subdirectory's sync there: it was never given,
    /// or the sync that followed has ended. Every lookup of a blob by name
    /// goes through this, so a name it finds is durable unless the store
    /// has stopped, which the caller checks with the names held.
    fn names_for(&self, index: usize, name: &BlobRef) -> RwLockReadGuard<'_, Names> {
        loop {
            let names = self.names_read(index);
            if !names.unsynced.contains(name) {
                return names;
            }
            drop(names);
            let waiting = self.naming();
            // Looked at again with the mutex held: the handle that ends
            // the wait takes the name off first and the mutex after, so
            // its signal is not missed.
            let still = self.names_read(index).unsynced.contains(name);
            if still {
                drop(self.named.wait(waiting).unwrap_or_else(|e| e.into_inner()));
            }
        }
    }

    /// Syncs subdirectory `index`, unless a sync that succeeded covers its
    /// first `upto` names already. The syncs of one subdirectory come one
    /// after another, and none is trusted once the store has stopped: a
    /// file system reports a directory it could not write once, to one
    /// sync, and a later sync that succeeds says nothing about a name
    /// given before the failure. Nor is one made after a sync that died: the
    /// handle it died in stops the store, but the mutex is free before
    /// that, and whoever takes it next finds it poisoned and stops the
    /// store there.
    fn sync_names(&self, index: usize, upto: u64) -> Result<(), PublishError> {
        let mut synced = match self.synced[index].lock() {
            Ok(synced) => synced,
            Err(_) => {
                self.stop();
                return Err(PublishError::Stopped);
            }
        };
        if self.failed() {
            return Err(PublishError::Stopped);
        }
        if *synced >= upto {
            return Ok(());
        }
        // Every name given before the sync begins is covered by it.
        let given = self.names_read(index).given;
        match self.shards[index].sync() {
            Ok(()) => {
                *synced = given;
                Ok(())
            }
            Err(e) => {
                // Before the next sync of the subdirectory can begin.
                self.stop();
                Err(e.into())
            }
        }
    }

    fn staged(&self) -> MutexGuard<'_, Staged> {
        self.staged.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn added(&self) -> MutexGuard<'_, HashMap<[u8; 32], Added>> {
        self.added.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn writing(&self) -> MutexGuard<'_, BTreeSet<u64>> {
        self.writing.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Removes the first name of write `id`, which its handle has given up
    /// or finished, and takes the write off the list of those in progress.
    /// Best effort: a name that cannot be removed is left for a sweep, or
    /// for the next opening.
    fn discard_write(&self, id: u64) {
        if remove_if_present(&*self.root, &write_name(id)).is_err() {
            self.strays.store(true, Ordering::SeqCst);
        }
        self.writing().remove(&id);
    }

    /// Removes the files of writes that belong to no handle, at most `max`
    /// of them, if a handle left one behind. Best effort, as the removal
    /// that left them was: one that stays is looked for again by the next
    /// sweep.
    fn remove_strays(&self, max: usize) {
        if !self.strays.swap(false, Ordering::SeqCst) {
            return;
        }
        let Ok(listed) = self.root.list() else {
            self.strays.store(true, Ordering::SeqCst);
            return;
        };
        let mut removed = 0;
        for name in listed.iter().filter(|name| is_write_name(name)) {
            // A write's number is entered before its file is created and no
            // number is used twice, so a file whose number is not entered
            // now is never written or named again.
            if write_id(name).is_some_and(|id| self.writing().contains(&id)) {
                continue;
            }
            if removed == max || remove_if_present(&*self.root, name).is_err() {
                self.strays.store(true, Ordering::SeqCst);
                break;
            }
            removed += 1;
        }
    }

    fn swept(&self) -> MutexGuard<'_, u64> {
        self.swept.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits until some staged blob stops being busy.
    fn wait<'a>(&self, staged: MutexGuard<'a, Staged>) -> MutexGuard<'a, Staged> {
        self.settled.wait(staged).unwrap_or_else(|e| e.into_inner())
    }

    /// Gives the file `from`, in the store's directory, the name of `blob`
    /// in its subdirectory, over what `found` says is there. The name is
    /// not durable until the subdirectory is synced. `names` is the names
    /// of that subdirectory, held for writing.
    fn give_name(
        &self,
        blob: &BlobRef,
        from: &str,
        found: &Found,
        names: &mut Names,
    ) -> io::Result<()> {
        let shard = &*self.shards[blob.hash[0] as usize];
        let name = blob_name(blob);
        if let Found::Nothing = found {
            self.root.link_into(from, &shard_name(blob), &name)?;
        } else {
            // The copy there is damaged, or could not be read. The new one
            // replaces it in one step, so that a crash leaves one or the
            // other under the name: the old one may be whole after all.
            self.root.link_into(from, &shard_name(blob), INCOMING)?;
            shard.rename(INCOMING, &name)?;
            self.replaced.fetch_add(1, Ordering::SeqCst);
        }
        names.given += 1;
        if let Some(listed) = &mut names.listed {
            listed.insert(blob);
        }
        Ok(())
    }

    /// Whether `blob` is kept for good: whether its final name is there.
    fn in_place(&self, blob: &BlobRef) -> io::Result<bool> {
        let index = blob.hash[0] as usize;
        let _names = self.names_for(index, blob);
        self.shards[index].exists(&blob_name(blob))
    }

    fn pin_refs(&self) -> MutexGuard<'_, PinRefs> {
        self.pin_refs.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn partition_pins(&self, partition: PartitionId) -> io::Result<Arc<Mutex<PartitionPins>>> {
        let mut map = self
            .pin_partitions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get(&partition) {
            return Ok(Arc::clone(entry));
        }
        let unit = check_write_unit(self.root.write_unit())?;
        let entry = Arc::new(Mutex::new(PartitionPins::new(unit)));
        map.insert(partition, Arc::clone(&entry));
        Ok(entry)
    }

    fn existing_partition_pins(&self, partition: PartitionId) -> Option<Arc<Mutex<PartitionPins>>> {
        self.pin_partitions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&partition)
            .cloned()
    }

    fn released(&self) -> MutexGuard<'_, HashMap<BlobRef, Timestamp>> {
        self.released.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn expiry(&self) -> MutexGuard<'_, Expiry> {
        self.expiry.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The time in `expiry.time`, found out first if the store had none
    /// when it was opened: a store that held nothing then starts with 0,
    /// written by the first upload or copy; any other has blobs a fact may
    /// name with no recorded pin.
    fn known_expiry(&self, expiry: &mut Expiry) -> io::Result<u64> {
        if let Expiry::Unknown { root_empty } = *expiry {
            *expiry = if root_empty && Shared::holds_nothing(&self.shards)? {
                Expiry::Fresh
            } else {
                Expiry::Known(HELD_FOR_GOOD)
            };
        }
        Ok(match *expiry {
            Expiry::Known(value) => value,
            Expiry::Fresh | Expiry::Unknown { .. } => 0,
        })
    }

    /// Before a blob is added by an upload or a copy: raises the time in
    /// `expiry.time` durably to `expires` or later, so that a release holds
    /// a blob at least until the expiry of an upload about to be answered.
    /// It is set [`EXPIRY_SLACK`] past it, so that it is replaced seldom.
    fn cover_expiry(&self, expires: Timestamp) -> io::Result<()> {
        let mut expiry = self.expiry();
        let mark = self.known_expiry(&mut expiry)?;
        let fresh = matches!(*expiry, Expiry::Fresh);
        if mark >= expires.0 && !fresh {
            return Ok(());
        }
        let value = if mark >= expires.0 {
            mark
        } else {
            expires
                .0
                .saturating_add(EXPIRY_SLACK)
                .min(HELD_FOR_GOOD - 1)
        };
        write_mark(&*self.root, EXPIRY_TMP, EXPIRY, EXPIRY_MAGIC, value)?;
        *expiry = Expiry::Known(value);
        Ok(())
    }

    /// Records that a fact may name a blob of the store with no recorded
    /// pin: no release holds a blob to be removed any more, and the blobs
    /// released already are kept for good. The time is written to
    /// `expiry.time` if the file is there; a store without it that has
    /// blobs in it is taken so when it is opened again, and `durable` writes
    /// it anyway, for a store that may hold nothing yet.
    fn unrecord(&self, durable: bool) -> io::Result<()> {
        let mut released = self.released();
        let mut expiry = self.expiry();
        let write = match *expiry {
            Expiry::Known(HELD_FOR_GOOD) => return Ok(()),
            Expiry::Known(_) => true,
            Expiry::Fresh | Expiry::Unknown { .. } => durable,
        };
        if write {
            write_mark(&*self.root, EXPIRY_TMP, EXPIRY, EXPIRY_MAGIC, HELD_FOR_GOOD)?;
        }
        *expiry = Expiry::Known(HELD_FOR_GOOD);
        drop(expiry);
        if released.is_empty() {
            return Ok(());
        }
        for (blob, until) in std::mem::take(&mut *released) {
            remove_if_present(&*self.root, &released_name(until, &blob))?;
        }
        self.root.sync()
    }

    /// Holds `blob` until `expires` at least, if an erasure released it,
    /// so that a sweep leaves it for an upload answered with that expiry.
    fn hold_released(&self, blob: &BlobRef, expires: Timestamp) -> io::Result<()> {
        let mut released = self.released();
        let Some(until) = released.get(blob).copied() else {
            return Ok(());
        };
        if until >= expires {
            return Ok(());
        }
        self.root
            .rename(&released_name(until, blob), &released_name(expires, blob))?;
        self.root.sync()?;
        released.insert(*blob, expires);
        Ok(())
    }

    /// Keeps for good again each blob of `blobs` an erasure released.
    fn keep_released<'b>(&self, blobs: impl IntoIterator<Item = &'b BlobRef>) -> io::Result<()> {
        let mut released = self.released();
        if released.is_empty() {
            return Ok(());
        }
        let mut changed = false;
        for blob in blobs {
            if let Some(until) = released.remove(blob) {
                remove_if_present(&*self.root, &released_name(until, blob))?;
                changed = true;
            }
        }
        if changed {
            self.root.sync()?;
        }
        Ok(())
    }

    /// Whether no subdirectory holds a file: no blob is kept for good.
    fn holds_nothing(shards: &[Arc<dyn Dir>]) -> io::Result<bool> {
        for shard in shards {
            if !shard.list()?.is_empty() {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// Takes one of the places that `taken` counts, if fewer than `max` are
/// taken. If none is left, returns how many are taken.
fn take_place(taken: &AtomicUsize, max: usize) -> Result<usize, usize> {
    taken.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
        (n < max).then_some(n + 1)
    })
}

/// A [`BlobStore`] that keeps each blob as a file under a directory.
///
/// The module documentation describes the layout, the file format, what a
/// crash or a damaged file leads to, and what the handles onto one store
/// share.
pub struct FileBlobStore {
    shared: Arc<Shared>,
    /// The writes begun on this handle and neither finished nor aborted.
    writes: BTreeMap<u64, Writing>,
    /// The blob files read last, kept open: at most `max_open_reads`, the
    /// one used last at the end.
    open: RefCell<Vec<OpenBlob>>,
    /// Scratch space for the part of a blob file being written or checked.
    frame: Vec<u8>,
}

impl FileBlobStore {
    /// Opens the store in `dir` with the default [`BlobConfig`].
    pub fn new(dir: Arc<dyn Dir>) -> Result<FileBlobStore, StoreError> {
        FileBlobStore::open(dir, BlobConfig::default())
    }

    /// Opens the store in `dir`.
    ///
    /// A `max_blob` over [`MAX_BLOB_BYTES`], a `max_open_writes` or
    /// `max_staged` of zero and a secret that is too short are
    /// [`StoreError::Invalid`]. Temporary files left by a crash are removed,
    /// and the staged blobs are found again. The limits apply to new blobs
    /// only: blobs already stored are read whatever their size, and blobs
    /// already staged stay staged even past the limits on staging.
    pub fn open(dir: Arc<dyn Dir>, config: BlobConfig) -> Result<FileBlobStore, StoreError> {
        config.check()?;
        let listed = dir.list()?;
        // Check mark format versions before creating subdirectories, removing
        // temporary or staged files, replaying pin logs, or rewriting marks.
        let swept_mark = read_mark(&*dir, SWEPT, SWEPT_MAGIC)?;
        if let Mark::Version(found) = swept_mark {
            return Err(unsupported_mark_version(SWEPT, found));
        }
        let expiry_mark = read_mark(&*dir, EXPIRY, EXPIRY_MAGIC)?;
        if let Mark::Version(found) = expiry_mark {
            return Err(unsupported_mark_version(EXPIRY, found));
        }
        let left_over: Vec<&String> = listed
            .iter()
            .filter(|name| {
                is_write_name(name)
                    || is_pinned_tmp(name)
                    || is_pin_keys_tmp(name)
                    || is_pin_log_tmp(name)
                    || is_sync_tmp(name)
                    || *name == SWEPT_TMP
                    || *name == JOINED_TMP
                    || *name == EXPIRY_TMP
            })
            .collect();
        // A blob being written still there means a finish may have been cut
        // short after its link, before the sync of its subdirectory.
        let unsettled = listed.iter().any(|name| is_write_name(name));
        let mut synced = [false; SHARDS];
        let mut shards = Vec::with_capacity(SHARDS);
        for (index, synced) in synced.iter_mut().enumerate() {
            let shard = dir.subdir(&format!("{index:02x}"))?;
            let stale = shard.exists(INCOMING)?;
            if stale {
                remove_if_present(&*shard, INCOMING)?;
            }
            if stale || unsettled {
                shard.sync()?;
                *synced = true;
            }
            shards.push(shard);
        }
        let mut found: Vec<(Timestamp, BlobRef, &String)> = listed
            .iter()
            .filter_map(|name| parse_staged(name).map(|(expires, blob)| (expires, blob, name)))
            .collect();
        // The latest expiry of a blob first, so that it is the one kept.
        found.sort_by_key(|(expires, _, _)| std::cmp::Reverse(*expires));
        let mut staged = Staged::default();
        for (expires, blob, name) in found {
            let index = blob.hash[0] as usize;
            if shards[index].exists(&blob_name(&blob))? {
                // Pinned by a pin cut short before it removed the staged
                // name, perhaps before the sync of the subdirectory too.
                if !synced[index] {
                    shards[index].sync()?;
                    synced[index] = true;
                }
                remove_if_present(&*dir, name)?;
            } else if let Entry::Vacant(entry) = staged.blobs.entry(blob) {
                // Each is at most MAX_BLOB_BYTES long, so only more than
                // 2^24 of them can add up past what a count holds (D480).
                staged.bytes = staged.bytes.checked_add(blob.len).ok_or_else(|| {
                    StoreError::Corrupt(
                        "the staged blobs add up to more bytes than can be counted".to_string(),
                    )
                })?;
                // Its name does not say whose it is, so it counts for no
                // tenant until it expires.
                entry.insert(StagedBlob {
                    expires,
                    busy: false,
                    durable: true,
                    tenant: None,
                });
                staged.durable.insert((blob.hash, blob.len), expires);
            } else {
                remove_if_present(&*dir, name)?;
            }
        }
        for name in left_over {
            remove_if_present(&*dir, name)?;
        }
        let mut found_corrupt_staged: Vec<(Timestamp, BlobRef, &String)> = listed
            .iter()
            .filter_map(|name| {
                parse_corrupt_staged(name).map(|(expires, blob)| (expires, blob, name))
            })
            .collect();
        found_corrupt_staged.sort_by_key(|(expires, _, _)| std::cmp::Reverse(*expires));
        for (expires, blob, name) in found_corrupt_staged {
            let index = blob.hash[0] as usize;
            if shards[index].exists(&blob_name(&blob))?
                || staged.blobs.contains_key(&blob)
                || staged.quarantined.contains_key(&blob)
            {
                remove_if_present(&*dir, name)?;
            } else {
                staged.quarantined.insert(blob, expires);
            }
        }
        let dir_unit = check_write_unit(dir.write_unit())?;
        let mut pin_partition_ids = BTreeSet::new();
        for name in &listed {
            if let Some(partition) = parse_pin_keys_name(name).or_else(|| parse_pin_log_name(name))
            {
                pin_partition_ids.insert(partition);
            }
        }
        let mut pin_partitions = HashMap::new();
        let mut pin_refs = PinRefs::default();
        for partition in pin_partition_ids {
            let mut set = PartitionPinSet::default();
            let bin_name = pin_keys_name(partition);
            if let Some(bytes) = read_all_bytes(&*dir, &bin_name)? {
                set = PartitionPinSet::from_entries(decode_entries(&bytes)?);
            }
            let log_name = pin_log_name(partition);
            let mut log_file = None;
            let mut log_len = 0u64;
            let mut log_unit = dir_unit;
            if let Some(bytes) = read_all_bytes(&*dir, &log_name)? {
                let replay = replay_pin_log(&bytes, &mut set)?;
                if replay.unit < dir_unit {
                    write_atomic_bytes(&*dir, &pin_keys_tmp(partition), &bin_name, &set.encode())?;
                    remove_if_present(&*dir, &log_name)?;
                    dir.sync()?;
                } else {
                    let mut file = dir.open(&log_name)?;
                    if replay.valid_len < bytes.len() as u64 {
                        file.set_len(replay.valid_len)?;
                        file.sync()?;
                    }
                    log_len = replay.valid_len;
                    log_unit = replay.unit;
                    log_file = Some(file);
                }
            }
            for &(_, hash, len) in set.entries() {
                *pin_refs.refcounts.entry((hash, len)).or_insert(0) += 1;
            }
            if !set.is_empty() || log_file.is_some() {
                pin_partitions.insert(
                    partition,
                    Arc::new(Mutex::new(PartitionPins {
                        set,
                        log_file,
                        log_len,
                        log_unit,
                    })),
                );
            }
        }
        let swept = match swept_mark {
            Mark::Missing => 0,
            Mark::Holds(at) => at,
            Mark::Version(found) => return Err(unsupported_mark_version(SWEPT, found)),
            Mark::Damaged => {
                return Err(StoreError::Corrupt(format!(
                    "{SWEPT} is damaged, so the latest time blobs were swept before is not known"
                )));
            }
        };
        // A store without `expiry.time` finds out what it holds the first
        // time it needs to. A damaged time is not known, so no release
        // removes a blob from then on.
        let expiry = match expiry_mark {
            Mark::Holds(at) => Expiry::Known(at),
            Mark::Version(found) => return Err(unsupported_mark_version(EXPIRY, found)),
            Mark::Missing => Expiry::Unknown {
                root_empty: !listed.iter().any(|name| {
                    parse_staged(name).is_some()
                        || parse_pin_keys_name(name).is_some()
                        || parse_pin_log_name(name).is_some()
                }),
            },
            Mark::Damaged => {
                write_mark(&*dir, EXPIRY_TMP, EXPIRY, EXPIRY_MAGIC, HELD_FOR_GOOD)?;
                Expiry::Known(HELD_FOR_GOOD)
            }
        };
        // A released blob whose file is gone was removed by a sweep cut
        // short; its mark goes, so that it cannot stand for a copy stored
        // again later. A store whose releases hold nothing holds none.
        let holds = matches!(expiry, Expiry::Known(at) if at != HELD_FOR_GOOD);
        let mut released = HashMap::new();
        let mut marks: Vec<(Timestamp, BlobRef, &String)> = listed
            .iter()
            .filter_map(|name| parse_released(name).map(|(until, blob)| (until, blob, name)))
            .collect();
        marks.sort_by_key(|(until, _, _)| std::cmp::Reverse(*until));
        for (until, blob, name) in marks {
            let index = blob.hash[0] as usize;
            if holds && !released.contains_key(&blob) && shards[index].exists(&blob_name(&blob))? {
                released.insert(blob, until);
            } else {
                remove_if_present(&*dir, name)?;
            }
        }
        dir.sync()?;
        Ok(FileBlobStore::with(Arc::new(Shared {
            root: dir,
            shards,
            names: (0..SHARDS).map(|_| RwLock::new(Names::default())).collect(),
            synced: (0..SHARDS).map(|_| Mutex::new(0)).collect(),
            naming: Mutex::new(()),
            named: Condvar::new(),
            config,
            next_id: AtomicU64::new(1),
            open_writes: AtomicUsize::new(0),
            writing: Mutex::new(BTreeSet::new()),
            strays: AtomicBool::new(false),
            handles: AtomicUsize::new(1),
            failed: AtomicBool::new(false),
            replaced: AtomicU64::new(0),
            staged: Mutex::new(staged),
            settled: Condvar::new(),
            swept: Mutex::new(swept),
            pin_partitions: Mutex::new(pin_partitions),
            pin_refs: Mutex::new(pin_refs),
            released: Mutex::new(released),
            expiry: Mutex::new(expiry),
            added: Mutex::new(HashMap::new()),
            joined: Mutex::new(()),
        })))
    }

    fn with(shared: Arc<Shared>) -> FileBlobStore {
        FileBlobStore {
            shared,
            writes: BTreeMap::new(),
            open: RefCell::new(Vec::new()),
            frame: Vec::new(),
        }
    }

    /// Another handle onto the same store, for another thread to use at the
    /// same time, or `None` if the store has as many handles as it allows
    /// writes in progress ([`BlobConfig::max_open_writes`]): so each handle
    /// can have a write in progress at the same time as the others.
    ///
    /// The module documentation describes what the handles share.
    pub fn handle(&self) -> Option<FileBlobStore> {
        take_place(&self.shared.handles, self.shared.config.max_open_writes).ok()?;
        Some(FileBlobStore::with(self.shared.clone()))
    }

    /// The limits the store was opened with.
    pub fn config(&self) -> &BlobConfig {
        &self.shared.config
    }

    /// The number of writes begun, on any handle, and neither finished nor
    /// aborted nor left behind by a handle that was dropped.
    pub fn open_writes(&self) -> usize {
        self.shared.open_writes.load(Ordering::SeqCst)
    }

    /// Whether a storage operation has failed, on this handle or another,
    /// so that the store refuses every further change until it is opened
    /// again.
    pub fn is_failed(&self) -> bool {
        self.shared.failed()
    }

    /// The number of blobs staged, and the length of their content added
    /// up, counting those being staged now.
    pub fn staged(&self) -> (usize, u64) {
        let staged = self.shared.staged();
        (staged.blobs.len(), staged.bytes)
    }

    /// The staged blobs, each with its expiry, in no particular order.
    pub fn staged_blobs(&self) -> Vec<(BlobRef, Timestamp)> {
        let staged = self.shared.staged();
        staged
            .blobs
            .iter()
            .map(|(blob, staged)| (*blob, staged.expires))
            .collect()
    }

    /// What the store counts for `tenant` under tenant keying: see
    /// [`TenantUse`]. Under shared naming a blob is no tenant's, and every
    /// count is 0.
    pub fn tenant_use(&self, tenant: &[u8]) -> TenantUse {
        let Some(key) = self.shared.config.scope.namer(tenant).key() else {
            return TenantUse::default();
        };
        let (staged, staged_bytes) = self
            .shared
            .staged()
            .tenants
            .get(&key)
            .copied()
            .unwrap_or_default();
        let mut used = TenantUse::default();
        used.staged = staged;
        used.staged_bytes = staged_bytes;
        used.added_bytes = self.shared.added().get(&key).map_or(0, |added| added.bytes);
        used
    }

    /// Whether `file` holds `blob`, checked from the first byte to the last:
    /// its length, its header and the checksum of every chunk, and with
    /// [`BlobConfig::verify_on_read`] the SHA-256 of the content too. A file
    /// that cannot be read counts as not holding it.
    fn intact(&mut self, file: &dyn File, blob: &BlobRef) -> bool {
        if !matches!(file.len(), Ok(len) if len == file_len(blob.len)) {
            return false;
        }
        let expected = header(blob);
        let mut found = [0u8; HEADER];
        if !matches!(read_full(file, 0, &mut found), Ok(true)) || found != expected {
            return false;
        }
        let header_crc = le_u32(&expected, 48);
        let mut hasher = self.shared.config.verify_on_read.then(Sha256::new);
        let mut at = HEADER as u64;
        for index in 0..chunk_count(blob.len) {
            let size = (blob.len - index * CHUNK as u64).min(CHUNK as u64) as usize;
            self.frame.resize(size + 4, 0);
            if !matches!(read_full(file, at, &mut self.frame), Ok(true)) {
                return false;
            }
            let (data, stored) = self.frame.split_at(size);
            if le_u32(stored, 0) != chunk_crc(header_crc, index, data) {
                return false;
            }
            if let Some(hasher) = hasher.as_mut() {
                hasher.update(data);
            }
            at += self.frame.len() as u64;
        }
        hasher.is_none_or(|hasher| <[u8; 32]>::from(hasher.finalize()) == blob.hash)
    }

    /// What is under the name `name` of the content `content` now, with
    /// the count of names given in its subdirectory at the time.
    fn look(&mut self, name: &BlobRef, content: &BlobRef) -> Result<(Found, u64), PublishError> {
        let shared = self.shared.clone();
        let index = name.hash[0] as usize;
        let file_name = blob_name(name);
        let (file, given) = {
            let names = shared.names_for(index, name);
            if shared.failed() {
                return Err(PublishError::Stopped);
            }
            if !shared.shards[index].exists(&file_name)? {
                return Ok((Found::Nothing, names.given));
            }
            (shared.shards[index].open(&file_name), names.given)
        };
        // The file is open, so it is read through without holding up the
        // lookups in its subdirectory. A name given there meanwhile shows in
        // the count.
        let found = match file {
            Ok(file) if self.intact(&*file, content) => Found::Whole,
            _ => Found::Damaged,
        };
        Ok((found, given))
    }

    /// Completes the file `written` of the content `content`, of which
    /// `given` was kept: writes the checksum of each chunk and the header,
    /// and syncs it. Unless the store was told not to read back, it reads
    /// the bytes back first and checks them against the checksum of the
    /// content given to `write`.
    fn complete(
        &mut self,
        content: &BlobRef,
        written: &mut dyn File,
        given: &Written,
    ) -> Result<(), PublishError> {
        let head = header(content);
        let header_crc = le_u32(&head, 48);
        let mut done = 0;
        match given {
            Written::Whole(written_crc) => {
                let mut check = 0;
                for index in 0..chunk_count(content.len) {
                    let size = (content.len - done).min(CHUNK as u64) as usize;
                    let at = file_offset(done);
                    self.frame.resize(size, 0);
                    if !read_full(written, at, &mut self.frame)? {
                        return Err(PublishError::Damaged(format!(
                            "the written bytes of blob {content} end after {done} bytes"
                        )));
                    }
                    check = crc32c_append(check, &self.frame);
                    let crc = chunk_crc(header_crc, index, &self.frame);
                    written
                        .write_at(at + size as u64, &crc.to_le_bytes())
                        .map_err(write_temp_err)?;
                    done += size as u64;
                }
                if check != *written_crc {
                    return Err(PublishError::Damaged(format!(
                        "the written bytes of blob {content} did not read back as they were \
                         written"
                    )));
                }
            }
            Written::Chunks { whole, part } => {
                // The checksum stored after a chunk covers twelve bytes and
                // then the chunk: it is worked out from the checksum of
                // each, with no need of the chunk's bytes (DX20006).
                let after_a_chunk = Zeros::of(CHUNK as u64);
                for index in 0..chunk_count(content.len) {
                    let size = (content.len - done).min(CHUNK as u64);
                    let before = chunk_crc(header_crc, index, &[]);
                    let crc = match whole.get(index as usize) {
                        Some(chunk) => after_a_chunk.join(before, *chunk),
                        None => Zeros::of(size).join(before, *part),
                    };
                    written
                        .write_at(file_offset(done) + size, &crc.to_le_bytes())
                        .map_err(write_temp_err)?;
                    done += size;
                }
            }
        }
        written.write_at(0, &head).map_err(write_temp_err)?;
        written.sync()?;
        Ok(())
    }

    /// Gives the complete file `from` the final name `name` of the content
    /// `content`, durably, over what `found` says is there when the
    /// subdirectory's count was `given`. Returns whether the name was given
    /// where nothing was before: whether the store holds more bytes.
    fn place(
        &mut self,
        name: &BlobRef,
        content: &BlobRef,
        from: &str,
        mut found: Found,
        mut given: u64,
    ) -> Result<bool, PublishError> {
        let shared = self.shared.clone();
        let index = name.hash[0] as usize;
        loop {
            // Declared before the names are held, so that it is dropped
            // after them.
            let mut unsynced = Unsynced::none(&shared, index);
            let mut names = shared.names_write(index);
            if shared.failed() {
                return Err(PublishError::Stopped);
            }
            if names.given == given {
                // No name has been given in the subdirectory since the look,
                // so what it found is still there. The name is entered as
                // waiting for its sync before it is given, so that a handle
                // that dies in between leaves no name that passes for
                // durable.
                names.unsynced.insert(*name);
                unsynced.names.push(*name);
                if let Err(e) = shared.give_name(name, from, &found, &mut names) {
                    // Before another finish can give a name there.
                    shared.stop();
                    return Err(e.into());
                }
                let upto = names.given;
                drop(names);
                // The subdirectory is synced with its names free for
                // others to look up and to give (DX20004).
                let added = matches!(found, Found::Nothing);
                unsynced.sync(upto)?;
                let had_corrupt = shared.names_write(index).quarantined.remove(name);
                if had_corrupt {
                    let _ = remove_if_present(&*shared.shards[index], &corrupt_name(name));
                }
                let old_corrupt_staged = shared.staged().quarantined.remove(name);
                if let Some(old_exp) = old_corrupt_staged {
                    let _ = remove_if_present(&*shared.root, &corrupt_staged_name(old_exp, name));
                }
                return Ok(added);
            }
            drop(names);
            // Another finish has given a name there, perhaps this one.
            (found, given) = self.look(name, content)?;
            if let Found::Whole = found {
                return Ok(false);
            }
        }
    }

    /// Completes the file `written` of the content `content`, written by
    /// write `id`, and puts it in place under its final name `name`,
    /// durably. `kept` is what was kept of the content written to it.
    /// Returns whether the store holds more bytes for it: `false` when the
    /// blob was there already, whole or damaged.
    fn publish(
        &mut self,
        name: &BlobRef,
        content: &BlobRef,
        id: u64,
        written: &mut dyn File,
        kept: &Written,
    ) -> Result<bool, PublishError> {
        let (found, given) = self.look(name, content)?;
        if let Found::Whole = found {
            return Ok(false);
        }
        self.complete(content, written, kept)?;
        let added = self.place(name, content, &write_name(id), found, given)?;
        if self.shared.staged().blobs.contains_key(name) {
            // A handle may hold the staged copy open, and it may be damaged:
            // the new copy is the one to read from now on (D477).
            self.shared.replaced.fetch_add(1, Ordering::SeqCst);
        }
        Ok(added)
    }

    /// Puts the blob in place as [`FileBlobStore::publish`] does, for the
    /// tenant of key `tenant`, and counts the bytes it adds for the tenant
    /// under [`BlobConfig::max_added_bytes_per_tenant`]. A blob that would
    /// take what the tenant has added past that limit, or that is for a
    /// tenant not counted yet when the store counts its most, is dropped
    /// with [`PublishError::PastLimit`], unless it is there already. The
    /// bytes are counted as pending before the file is completed, so that
    /// two finishes for one tenant at once cannot both pass the limit, and
    /// they are settled even if the finish panics.
    fn publish_for(
        &mut self,
        tenant: &[u8; 32],
        name: &BlobRef,
        content: &BlobRef,
        id: u64,
        written: &mut dyn File,
        kept: &Written,
    ) -> Result<(), PublishError> {
        let shared = self.shared.clone();
        let Some(limit) = shared.config.max_added_bytes_per_tenant else {
            return self.publish(name, content, id, written, kept).map(|_| ());
        };
        let mut added = shared.added();
        let counted = added.get(tenant);
        let taken = counted.map_or(0, |counted| counted.bytes.saturating_add(counted.pending));
        let tenants = (added.len(), shared.config.max_counted_tenants);
        if let Some(why) = past_added(limit, taken, name.len, counted.is_some(), tenants) {
            drop(added);
            // A blob that is there already adds nothing.
            if shared.in_place(name)? {
                return self.publish(name, content, id, written, kept).map(|_| ());
            }
            return Err(PublishError::PastLimit(why));
        }
        added.entry(*tenant).or_default().pending += name.len;
        drop(added);
        let mut pending = Pending {
            shared: &shared,
            tenant: *tenant,
            bytes: name.len,
            added: false,
        };
        let published = self.publish(name, content, id, written, kept);
        pending.added = matches!(published, Ok(true));
        drop(pending);
        published.map(|_| ())
    }

    /// Completes the file `written` as [`FileBlobStore::publish`] does, and
    /// stages it under `name` until `expires`, durably, for the tenant of
    /// key `tenant`. A blob kept for good already stays so; one staged
    /// already keeps the later expiry, and the tenant it counts for.
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one finished write, as publish takes them, its expiry and its tenant"
    )]
    fn stage(
        &mut self,
        name: &BlobRef,
        content: &BlobRef,
        id: u64,
        written: &mut dyn File,
        kept: &Written,
        expires: Timestamp,
        tenant: Option<&[u8; 32]>,
    ) -> Result<(), PublishError> {
        self.stage_with_expiry(name, content, id, written, kept, expires, tenant)
            .map(|_| ())
    }

    /// As [`FileBlobStore::stage`], returning `Ok(None)` when the blob is kept
    /// for good and `Ok(Some(until))` when staged until `until` (`>= expires`).
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one finished write, as publish takes them, its expiry and its tenant"
    )]
    fn stage_with_expiry(
        &mut self,
        name: &BlobRef,
        content: &BlobRef,
        id: u64,
        written: &mut dyn File,
        kept: &Written,
        expires: Timestamp,
        tenant: Option<&[u8; 32]>,
    ) -> Result<Option<Timestamp>, PublishError> {
        let shared = self.shared.clone();
        let mut staged = shared.staged();
        let before = loop {
            if shared.failed() {
                return Err(PublishError::Stopped);
            }
            match staged.blobs.get_mut(name) {
                Some(blob) if blob.busy => staged = shared.wait(staged),
                Some(blob) => {
                    blob.busy = true;
                    break Some(blob.expires);
                }
                None => break None,
            }
        };
        if before.is_none() {
            if let Some(full) = staged.no_room(name, tenant, &shared.config) {
                drop(staged);
                // A blob kept for good already needs no room.
                if shared.in_place(name)? {
                    return self.publish(name, content, id, written, kept).map(|_| None);
                }
                return Err(PublishError::Full(full));
            }
            staged.add(name, expires, tenant);
        }
        drop(staged);
        let outcome = match before {
            Some(before) => self
                .restage_write(name, content, id, written, kept, before, expires)
                .map(Some),
            None => self.stage_new(name, content, id, written, kept, expires),
        };
        let mut old_corrupt_staged = None;
        let mut staged = shared.staged();
        match (&outcome, before) {
            (Ok(Some(until)), _) => {
                if let Some(blob) = staged.blobs.get_mut(name) {
                    blob.expires = *until;
                    blob.busy = false;
                    blob.durable = true;
                }
                staged.durable.insert((name.hash, name.len), *until);
                old_corrupt_staged = staged.quarantined.remove(name);
            }
            (Ok(None), _) => {
                staged.remove(name);
                old_corrupt_staged = staged.quarantined.remove(name);
            }
            (Err(_), None) => staged.remove(name),
            (Err(_), Some(_)) => staged.settle(name),
        }
        drop(staged);
        shared.settled.notify_all();
        if let Some(old_exp) = old_corrupt_staged {
            let _ = remove_if_present(&*shared.root, &corrupt_staged_name(old_exp, name));
        }
        outcome
    }

    /// The part of [`FileBlobStore::stage`] for a blob that is not staged,
    /// marked busy by this handle: returns the expiry it is staged until,
    /// or `None` if it is kept for good instead.
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one finished write, as publish takes them, and its expiry"
    )]
    fn stage_new(
        &mut self,
        name: &BlobRef,
        content: &BlobRef,
        id: u64,
        written: &mut dyn File,
        kept: &Written,
        expires: Timestamp,
    ) -> Result<Option<Timestamp>, PublishError> {
        let (found, given) = self.look(name, content)?;
        if let Found::Whole = found {
            return Ok(None);
        }
        self.complete(content, written, kept)?;
        if let Found::Damaged = found {
            // The damaged copy is kept for good: the new one takes its place
            // there, as a finish does.
            self.place(name, content, &write_name(id), found, given)?;
            return Ok(None);
        }
        let root = &*self.shared.root;
        root.rename(&write_name(id), &staged_name(expires, name))?;
        root.sync()?;
        Ok(Some(expires))
    }

    /// The part of [`FileBlobStore::stage`] for a blob staged already until
    /// `before`, marked busy by this handle: returns the expiry it is
    /// staged until now. A staged copy that is damaged is replaced by the
    /// new one.
    #[allow(
        clippy::too_many_arguments,
        reason = "the parts of one finished write, as publish takes them, and two expiries"
    )]
    fn restage_write(
        &mut self,
        name: &BlobRef,
        content: &BlobRef,
        id: u64,
        written: &mut dyn File,
        kept: &Written,
        before: Timestamp,
        expires: Timestamp,
    ) -> Result<Timestamp, PublishError> {
        let shared = self.shared.clone();
        let root = &*shared.root;
        let later = before.max(expires);
        let old = staged_name(before, name);
        let whole = match root.open(&old) {
            Ok(file) => self.intact(&*file, content),
            Err(_) => false,
        };
        if whole {
            if later != before {
                root.rename(&old, &staged_name(later, name))?;
                root.sync()?;
            }
            return Ok(later);
        }
        self.complete(content, written, kept)?;
        // In one step under the old expiry, so that a crash leaves one copy
        // or the other; under a new one, a crash may leave both, and opening
        // keeps the later.
        root.rename(&write_name(id), &staged_name(later, name))?;
        if later != before {
            remove_if_present(root, &old)?;
        }
        shared.replaced.fetch_add(1, Ordering::SeqCst);
        root.sync()?;
        Ok(later)
    }

    /// Ends a finish once the file of write `id` is closed: removes its
    /// first name unless the store stopped, and turns `outcome` into what
    /// the caller is told.
    fn settle_write(&self, id: u64, outcome: Result<(), PublishError>) -> Result<(), StoreError> {
        // Best effort: a first name that stays is removed by a sweep, or at
        // the next open. When the store has stopped the name stays, and
        // the next open sees by it that a finish may have been cut short.
        let first_name = || self.shared.discard_write(id);
        match outcome {
            Ok(()) => {
                first_name();
                Ok(())
            }
            Err(PublishError::Damaged(what)) => {
                first_name();
                Err(StoreError::Corrupt(what))
            }
            Err(PublishError::Full(what)) => {
                first_name();
                Err(StoreError::Full(what))
            }
            Err(PublishError::PastLimit(what)) => {
                first_name();
                Err(StoreError::Invalid(what))
            }
            Err(PublishError::Stopped) => Err(stopped()),
            Err(PublishError::Io(e)) => {
                self.shared.stop();
                Err(e.into())
            }
        }
    }

    /// Opens the file of the blob named `name`: its final file, or else its
    /// staged one. When the store must `vouch` that the blob is durable, a
    /// stopped store fails.
    fn find(&self, name: &BlobRef, vouch: bool) -> Result<Box<dyn File>, StoreError> {
        let shared = &*self.shared;
        let index = name.hash[0] as usize;
        let file_name = blob_name(name);
        let in_place = || {
            // The name is not waiting for the sync of its subdirectory, so
            // if it is found it is durable.
            let _names = shared.names_for(index, name);
            if vouch && shared.failed() {
                return Err(stopped());
            }
            match shared.shards[index].open(&file_name) {
                Ok(file) => Ok(Some(file)),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(StoreError::from(e)),
            }
        };
        if let Some(file) = in_place()? {
            return Ok(file);
        }
        let mut staged = shared.staged();
        loop {
            if vouch && shared.failed() {
                return Err(stopped());
            }
            match staged.blobs.get(name) {
                Some(blob) if blob.busy => staged = shared.wait(staged),
                Some(blob) => match shared.root.open(&staged_name(blob.expires, name)) {
                    Ok(file) => return Ok(file),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => break,
                    Err(e) => return Err(e.into()),
                },
                None => break,
            }
        }
        drop(staged);
        // A pin may have moved it into place meanwhile.
        in_place()?.ok_or(StoreError::NotFound)
    }

    /// Checks the length and header of an already-opened blob file and returns
    /// its content SHA-256.
    fn header_sha256(
        file: &dyn File,
        name: &BlobRef,
        shared_scope: bool,
    ) -> Result<[u8; 32], StoreError> {
        let file_name = blob_name(name);
        let len = file.len()?;
        let expected_len = file_len(name.len);
        if len != expected_len {
            let how = if len < expected_len {
                "shorter"
            } else {
                "longer"
            };
            return Err(StoreError::Corrupt(format!(
                "blob file {file_name} is {len} bytes, {how} than the {expected_len} bytes its \
                 name stands for"
            )));
        }
        let mut found = [0u8; HEADER];
        if !read_full(file, 0, &mut found)? {
            return Err(StoreError::Corrupt(format!(
                "blob file {file_name} ends inside its header"
            )));
        }
        let namer = shared_scope.then_some(Namer::Shared);
        let (content, _) = check_header(&found, name, namer.as_ref()).map_err(|(what, _)| {
            StoreError::Corrupt(format!("the header of blob file {file_name} {what}"))
        })?;
        Ok(content.hash)
    }

    /// Opens the file of the blob named `name` and checks its length and
    /// header: when `namer` is `Some`, the header must be the one of the
    /// content `namer` gives that name to. `vouch` is as for
    /// [`FileBlobStore::find`].
    fn open_blob(
        &self,
        name: &BlobRef,
        namer: Option<&Namer>,
        vouch: bool,
        replaced: u64,
    ) -> Result<OpenBlob, StoreError> {
        if name.len > MAX_BLOB_BYTES {
            return Err(StoreError::NotFound);
        }
        let file_name = blob_name(name);
        let file = self.find(name, vouch)?;
        let len = file.len()?;
        let expected_len = file_len(name.len);
        if len != expected_len {
            let how = if len < expected_len {
                "shorter"
            } else {
                "longer"
            };
            return Err(StoreError::Corrupt(format!(
                "blob file {file_name} is {len} bytes, {how} than the {expected_len} bytes its \
                 name stands for"
            )));
        }
        let mut found = [0u8; HEADER];
        if !read_full(&*file, 0, &mut found)? {
            return Err(StoreError::Corrupt(format!(
                "blob file {file_name} ends inside its header"
            )));
        }
        let (content, expected) = check_header(&found, name, namer).map_err(|(what, _)| {
            StoreError::Corrupt(format!("the header of blob file {file_name} {what}"))
        })?;
        Ok(OpenBlob {
            blob: *name,
            file,
            header_crc: le_u32(&expected, 48),
            hash: content.hash,
            verified: false,
            frame: Vec::new(),
            loaded: None,
            replaced,
        })
    }

    /// Runs `f` on the open file of the blob named `name`, opening it
    /// unless it is one of those the handle has open and no file has been
    /// replaced or removed since. `namer` and `vouch` are as for
    /// [`FileBlobStore::open_blob`]. When the handle has as many files open
    /// as it keeps, the one used longest ago is closed for the new one; a
    /// blob that cannot be opened closes none.
    fn with_blob<R>(
        &self,
        name: &BlobRef,
        namer: Option<&Namer>,
        vouch: bool,
        f: impl FnOnce(&mut OpenBlob) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        let mut open = self.open.borrow_mut();
        let replaced = self.shared.replaced.load(Ordering::SeqCst);
        // A file replaced or removed since one of these was opened may be
        // that one's.
        open.retain(|blob| blob.replaced == replaced);
        match open.iter().position(|blob| blob.blob == *name) {
            // The one used last goes to the end.
            Some(at) => {
                if let Some(namer) = namer {
                    let content = BlobRef {
                        hash: open[at].hash,
                        len: open[at].blob.len,
                    };
                    if namer.name(&content) != *name {
                        return Err(StoreError::Corrupt(format!(
                            "the header of blob file {} does not match the file's name",
                            blob_name(name)
                        )));
                    }
                }
                open[at..].rotate_left(1);
            }
            None => {
                let mut blob = self.open_blob(name, namer, vouch, replaced)?;
                if open.len() >= self.shared.config.max_open_reads {
                    // Its buffer serves the new one.
                    blob.frame = open.remove(0).frame;
                }
                open.push(blob);
            }
        }
        match open.last_mut() {
            Some(blob) => f(blob),
            None => Err(StoreError::NotFound),
        }
    }

    /// Reads bytes of `blob` starting at `offset` into `buf`, verifying header
    /// derivation against `namer` when `Some`.
    fn read_with_namer(
        &self,
        blob: &BlobRef,
        namer: Option<&Namer>,
        vouch: bool,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StoreError> {
        let verify = self.shared.config.verify_on_read;
        self.with_blob(blob, namer, vouch, |open| {
            if verify && !open.verified {
                open.verify()?;
            }
            if offset >= blob.len {
                return Ok(0);
            }
            let want = (blob.len - offset).min(buf.len() as u64) as usize;
            let mut done = 0;
            while done < want {
                let pos = offset + done as u64;
                let within = (pos % CHUNK as u64) as usize;
                open.load(pos / CHUNK as u64)?;
                let data = &open.frame[..open.frame.len() - 4];
                let n = (data.len() - within).min(want - done);
                buf[done..done + n].copy_from_slice(&data[within..within + n]);
                done += n;
            }
            Ok(want)
        })
    }

    /// Marks each blob of `orphans` whose committed pin count is still zero as
    /// released, held until the later of `at` and the time in
    /// `expiry.time`, unless that is [`HELD_FOR_GOOD`]. Called holding the
    /// releasing partition's pin mutex.
    fn hold_orphans(&self, orphans: &[BlobRef], at: Timestamp) -> io::Result<()> {
        let shared = &*self.shared;
        let mut released = shared.released();
        let mark = shared.known_expiry(&mut shared.expiry())?;
        if mark == HELD_FOR_GOOD {
            return Ok(());
        }
        let until = Timestamp(at.0.max(mark));
        let mut changed = false;
        for blob in orphans {
            if shared.pin_refs().pin_count(blob) != 0 || !shared.in_place(blob)? {
                continue;
            }
            match released.get(blob).copied() {
                Some(held) if held >= until => {}
                Some(held) => {
                    shared
                        .root
                        .rename(&released_name(held, blob), &released_name(until, blob))?;
                    released.insert(*blob, until);
                    changed = true;
                }
                None => {
                    let name = released_name(until, blob);
                    remove_if_present(&*shared.root, &name)?;
                    drop(shared.root.create(&name)?);
                    released.insert(*blob, until);
                    changed = true;
                }
            }
        }
        if changed {
            shared.root.sync()?;
        }
        Ok(())
    }

    /// Removes at most `max` released blobs held until before `before`,
    /// those held until the earliest first and, among equals, in the order
    /// of their names, and returns how many it removed. A blob pinned again
    /// meanwhile is kept for good instead, and one with an in-flight pin is
    /// skipped so a later sweep handles it. Called holding no staged blob
    /// busy and no partition pin mutex.
    fn sweep_released(&self, before: Timestamp, max: usize) -> io::Result<usize> {
        let shared = &*self.shared;
        let mut released = shared.released();
        let mut due: Vec<(Timestamp, BlobRef)> = released
            .iter()
            .filter(|(_, until)| **until < before)
            .map(|(blob, until)| (*until, *blob))
            .collect();
        if due.is_empty() || max == 0 {
            return Ok(0);
        }
        let order = |(until, blob): &(Timestamp, BlobRef)| (*until, blob.hash, blob.len);
        if due.len() > max {
            due.select_nth_unstable_by_key(max, order);
            due.truncate(max);
        }
        due.sort_unstable_by_key(order);
        let mut gone = Vec::new();
        let mut clear_marks = Vec::new();
        let mut touched = BTreeSet::new();
        {
            let refs = shared.pin_refs();
            for &(until, blob) in &due {
                let count = refs.pin_count(&blob);
                if count == 0 && refs.in_flight_count(&blob) == 0 {
                    gone.push((until, blob));
                    clear_marks.push((until, blob));
                } else if count > 0 {
                    clear_marks.push((until, blob));
                }
            }
            if !gone.is_empty() {
                let mut swept = shared.swept();
                if *swept < before.0 {
                    write_mark(&*shared.root, SWEPT_TMP, SWEPT, SWEPT_MAGIC, before.0)?;
                    *swept = before.0;
                }
            }
            for &(_, blob) in &gone {
                let shard = blob.hash[0] as usize;
                let mut names = shared.names_write(shard);
                remove_if_present(&*shared.shards[shard], &blob_name(&blob))?;
                if let Some(listed) = &mut names.listed {
                    listed.remove(&blob);
                }
                touched.insert(shard);
            }
        }
        // Each subdirectory is synced before the marks go, so that a crash
        // does not leave for good a blob that was to go. A mark left beside
        // no file is removed when the store is opened again.
        for shard in touched {
            let _sync = shared.synced[shard]
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            shared.shards[shard].sync()?;
        }
        if !gone.is_empty() {
            shared.replaced.fetch_add(1, Ordering::SeqCst);
        }
        for &(until, blob) in &clear_marks {
            remove_if_present(&*shared.root, &released_name(until, &blob))?;
            released.remove(&blob);
        }
        if !gone.is_empty() || !clear_marks.is_empty() {
            shared.root.sync()?;
        }
        Ok(gone.len())
    }

    /// Keeps the blobs for good, as [`BlobStore::pin`] does, without
    /// recording that a blob may be named with no recorded pin: for
    /// `pin_for_key`, which records the pins, and `keep_staged`.
    fn pin_inner(&mut self, blobs: &[BlobRef], out: &mut Vec<BlobPin>) -> Result<(), StoreError> {
        let shared = self.shared.clone();
        let start = out.len();
        out.resize(start + blobs.len(), BlobPin::Missing);
        let mut pending: Vec<usize> = (0..blobs.len()).collect();
        let mut claimed: Vec<(usize, Timestamp)> = Vec::new();
        let mut unstaged: Vec<usize> = Vec::new();
        while !pending.is_empty() {
            claimed.clear();
            unstaged.clear();
            let mut staged = shared.staged();
            loop {
                if shared.failed() {
                    return Err(stopped());
                }
                let mut deferred = Vec::new();
                for at in pending.drain(..) {
                    match staged.blobs.get_mut(&blobs[at]) {
                        // Busy with another handle, or claimed already for
                        // the same name earlier in `blobs`.
                        Some(blob) if blob.busy => deferred.push(at),
                        Some(blob) => {
                            blob.busy = true;
                            claimed.push((at, blob.expires));
                        }
                        None => unstaged.push(at),
                    }
                }
                pending = deferred;
                if !claimed.is_empty() || !unstaged.is_empty() || pending.is_empty() {
                    break;
                }
                // Waits holding no claim, so that two handles pinning the
                // same blobs cannot wait for each other.
                staged = shared.wait(staged);
            }
            drop(staged);
            let pinned = self.pin_claimed(blobs, &mut claimed);
            let mut staged = shared.staged();
            for &(at, _) in &claimed {
                if pinned.is_ok() {
                    staged.remove(&blobs[at]);
                } else {
                    staged.settle(&blobs[at]);
                }
            }
            drop(staged);
            shared.settled.notify_all();
            pinned?;
            for &(at, _) in &claimed {
                out[start + at] = BlobPin::Pinned;
            }
            for &at in &unstaged {
                out[start + at] = match shared.in_place(&blobs[at]) {
                    Ok(true) => BlobPin::Kept,
                    Ok(false) => BlobPin::Missing,
                    Err(e) => {
                        shared.stop();
                        return Err(e.into());
                    }
                };
            }
        }
        Ok(())
    }

    /// Pins the staged blobs `claimed` holds, each an index into `blobs`
    /// and the expiry of its staged file, all marked busy by this handle:
    /// gives each its final name, syncs each subdirectory once, and then
    /// removes the staged names.
    fn pin_claimed(
        &self,
        blobs: &[BlobRef],
        claimed: &mut [(usize, Timestamp)],
    ) -> Result<(), StoreError> {
        let shared = &*self.shared;
        claimed.sort_by_key(|(at, _)| blobs[*at].hash[0]);
        for group in claimed.chunk_by(|a, b| blobs[a.0].hash[0] == blobs[b.0].hash[0]) {
            let index = blobs[group[0].0].hash[0] as usize;
            let shard = &*shared.shards[index];
            // Declared before the names are held, so that it is dropped
            // after them.
            let mut unsynced = Unsynced::none(shared, index);
            let mut names = loop {
                let names = shared.names_write(index);
                // A name of the group that another handle gave and that
                // still waits for its sync is waited for: found in place
                // now, it would pass for durable.
                let waiting = group
                    .iter()
                    .map(|&(at, _)| &blobs[at])
                    .find(|blob| names.unsynced.contains(blob));
                match waiting {
                    None => break names,
                    Some(blob) => {
                        drop(names);
                        drop(shared.names_for(index, blob));
                    }
                }
            };
            if shared.failed() {
                return Err(stopped());
            }
            let linked = (|| {
                for &(at, expires) in group {
                    let blob = &blobs[at];
                    let file_name = blob_name(blob);
                    // A copy kept for good already stays as it is: the
                    // sync that followed its name has ended.
                    if !shard.exists(&file_name)? {
                        names.unsynced.insert(*blob);
                        unsynced.names.push(*blob);
                        shared.root.link_into(
                            &staged_name(expires, blob),
                            &shard_name(blob),
                            &file_name,
                        )?;
                        names.given += 1;
                        if let Some(listed) = &mut names.listed {
                            listed.insert(blob);
                        }
                    }
                }
                Ok::<(), io::Error>(())
            })();
            if let Err(e) = linked {
                shared.stop();
                return Err(e.into());
            }
            let upto = names.given;
            drop(names);
            if !unsynced.names.is_empty() {
                match unsynced.sync(upto) {
                    Ok(()) => {}
                    Err(PublishError::Io(e)) => return Err(e.into()),
                    Err(_) => return Err(stopped()),
                }
            }
        }
        for &(at, expires) in claimed.iter() {
            // Best effort: a staged name that stays while the final one is
            // there is removed when the store is opened again.
            let blob = &blobs[at];
            let _ = remove_if_present(&*shared.root, &staged_name(expires, blob));
            let shard_idx = blob.hash[0] as usize;
            let had_corrupt = shared.names_write(shard_idx).quarantined.remove(blob);
            if had_corrupt {
                let _ = remove_if_present(&*shared.shards[shard_idx], &corrupt_name(blob));
            }
        }
        Ok(())
    }
}

impl Drop for FileBlobStore {
    /// Removes the files of the writes in progress on this handle, as
    /// `abort` does, so that a thread that dies in the middle of a store
    /// leaves nothing behind (DX20001). It syncs nothing, and a file it
    /// cannot remove is left for a sweep. A store that has stopped is left
    /// as it is: what is there is removed when the store is opened again.
    fn drop(&mut self) {
        let shared = &*self.shared;
        let writes = std::mem::take(&mut self.writes);
        shared.open_writes.fetch_sub(writes.len(), Ordering::SeqCst);
        shared.handles.fetch_sub(1, Ordering::SeqCst);
        for (id, writing) in writes {
            drop(writing.file);
            if !shared.failed() {
                shared.discard_write(id);
            }
        }
    }
}

impl BlobStore for FileBlobStore {
    /// Starts a new blob, for the empty tenant: see
    /// [`BlobStore::begin_for`].
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
        self.begin_for(b"")
    }

    /// Appends `data` to a blob being written.
    ///
    /// An id that is not in progress on this handle is
    /// [`StoreError::Invalid`]. So is a write that would take the blob past
    /// `max_blob`; that blob is then abandoned, as if aborted, so that it
    /// cannot be finished with a piece missing.
    fn write(&mut self, id: BlobWriteId, data: &[u8]) -> Result<(), StoreError> {
        if self.shared.failed() {
            return Err(stopped());
        }
        let max = self.shared.config.max_blob;
        let Some(writing) = self.writes.get_mut(&id.0) else {
            return Err(unknown(id));
        };
        if data.len() as u64 > max - writing.len.min(max) {
            self.abort(id);
            return Err(StoreError::Invalid(format!(
                "the blob would pass the limit of {max} bytes; the write is abandoned"
            )));
        }
        if data.is_empty() {
            return Ok(());
        }
        // Each piece goes where it will stay: around the checksums of the
        // chunks, which `finish` fills in.
        let mut at = writing.len;
        let mut rest = data;
        while !rest.is_empty() {
            let room = CHUNK - (at % CHUNK as u64) as usize;
            let (piece, tail) = rest.split_at(room.min(rest.len()));
            if let Err(e) = writing.file.write_at(file_offset(at), piece) {
                if is_space_full(&e) {
                    self.abort(id);
                    return Err(StoreError::Full(e.to_string()));
                }
                self.shared.stop();
                return Err(e.into());
            }
            at += piece.len() as u64;
            writing.given.take(piece, at % CHUNK as u64 == 0);
            rest = tail;
        }
        writing.hasher.update(data);
        writing.len += data.len() as u64;
        Ok(())
    }

    /// Makes the blob durable under its name, kept for good, and returns
    /// the name.
    ///
    /// An id that is not in progress on this handle is
    /// [`StoreError::Invalid`]. If the written bytes do not read back as
    /// they were written, the blob is dropped with [`StoreError::Corrupt`]
    /// and the store carries on. Under tenant keying, a blob that would
    /// take what its tenant has added past
    /// [`BlobConfig::max_added_bytes_per_tenant`] is dropped with
    /// [`StoreError::Invalid`], unless the store holds it already: the
    /// count does not come back while the store is open.
    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError> {
        if self.shared.failed() {
            return Err(stopped());
        }
        let Some(mut writing) = self.writes.remove(&id.0) else {
            return Err(unknown(id));
        };
        let content = BlobRef {
            hash: writing.hasher.finalize().into(),
            len: writing.len,
        };
        let name = writing.namer.name(&content);
        let file = &mut *writing.file;
        // A blob kept for good by `finish` may be named by a fact with no
        // recorded pin, so no release may remove it.
        let published = match self.shared.unrecord(false) {
            Err(e) => Err(PublishError::Io(e)),
            Ok(()) => match writing.namer.key() {
                Some(tenant) => {
                    self.publish_for(&tenant, &name, &content, id.0, file, &writing.given)
                }
                None => self
                    .publish(&name, &content, id.0, file, &writing.given)
                    .map(|_| ()),
            },
        };
        drop(writing.file);
        // The file of the write is closed, so its place is free.
        self.shared.open_writes.fetch_sub(1, Ordering::SeqCst);
        self.settle_write(id.0, published).map(|()| name)
    }

    /// Abandons a blob being written and removes what was written. An id
    /// that is not in progress on this handle is ignored.
    fn abort(&mut self, id: BlobWriteId) {
        if let Some(writing) = self.writes.remove(&id.0) {
            self.shared.open_writes.fetch_sub(1, Ordering::SeqCst);
            drop(writing.file);
            if !self.shared.failed() {
                self.shared.discard_write(id.0);
            }
        }
    }

    /// Whether the store holds the blob durably, for the empty tenant: see
    /// [`BlobStore::contains_for`].
    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError> {
        self.contains_for(b"", blob)
    }

    /// Reads from a blob, for the empty tenant: see
    /// [`BlobStore::read_for`].
    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        self.read_for(b"", blob, offset, buf)
    }

    /// Another handle, from [`FileBlobStore::handle`].
    fn share(&self) -> Option<Box<dyn BlobStore>> {
        Some(Box::new(self.handle()?))
    }

    /// A scrub of every blob file in the store's subdirectories, which
    /// reads through handles of its own and takes none of the store's
    /// locks. Staged blobs are not read.
    fn scrubber(&self) -> Option<Box<dyn Scrub>> {
        Some(Box::new(BlobScrub::new(self.shared.clone())))
    }

    /// Starts a new blob, to be named in `tenant`'s space under tenant
    /// keying. More writes in progress than `max_open_writes`, counted over
    /// every handle, is [`StoreError::Invalid`].
    fn begin_for(&mut self, tenant: &[u8]) -> Result<BlobWriteId, StoreError> {
        let shared = &*self.shared;
        if shared.failed() {
            return Err(stopped());
        }
        if let Err(open) = take_place(&shared.open_writes, shared.config.max_open_writes) {
            return Err(StoreError::Invalid(format!(
                "{open} blob writes are already in progress, the limit"
            )));
        }
        let id = shared.next_id.fetch_add(1, Ordering::SeqCst);
        // Entered before the file is there, so that no sweep takes the
        // file for one that belongs to no handle.
        shared.writing().insert(id);
        let file = match shared.root.create(&write_name(id)) {
            Ok(file) => file,
            Err(e) => {
                shared.writing().remove(&id);
                shared.open_writes.fetch_sub(1, Ordering::SeqCst);
                if is_space_full(&e) {
                    return Err(StoreError::Full(e.to_string()));
                }
                shared.stop();
                return Err(e.into());
            }
        };
        self.writes.insert(
            id,
            Writing {
                file,
                len: 0,
                hasher: Sha256::new(),
                given: Written::new(shared.config.read_back),
                namer: shared.config.scope.namer(tenant),
            },
        );
        Ok(BlobWriteId(id))
    }

    /// Whether the store holds the blob durably for `tenant`, kept for good
    /// or staged. A file under the blob's name whose length or header is
    /// wrong is [`StoreError::Corrupt`]. Under tenant keying, a name that
    /// is not one of the tenant's is not held, and is turned away before
    /// the disk is looked at.
    fn contains_for(&self, tenant: &[u8], blob: &BlobRef) -> Result<bool, StoreError> {
        if self.shared.failed() {
            return Err(stopped());
        }
        let namer = self.shared.config.scope.namer(tenant);
        if !namer.admits(blob) {
            return Ok(false);
        }
        match self.with_blob(blob, Some(&namer), true, |_| Ok(())) {
            Ok(()) => Ok(true),
            Err(StoreError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Reads from a blob the store holds for `tenant` at `offset`. Fills
    /// `buf` unless the blob ends first, and returns 0 at or past the end.
    /// Under tenant keying, a name that is not one of the tenant's is
    /// [`StoreError::NotFound`], as a name the store does not hold is.
    fn read_for(
        &self,
        tenant: &[u8],
        blob: &BlobRef,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, StoreError> {
        let namer = self.shared.config.scope.namer(tenant);
        if !namer.admits(blob) {
            return Err(StoreError::NotFound);
        }
        self.read_with_namer(blob, Some(&namer), false, offset, buf)
    }

    /// Yes: see the module documentation.
    fn stages(&self) -> bool {
        true
    }

    /// Makes the blob durable as a staged blob until `expires`, and returns
    /// its name. See the module documentation.
    ///
    /// As for `finish`, an id that is not in progress on this handle is
    /// [`StoreError::Invalid`], and bytes that did not read back as written
    /// are [`StoreError::Corrupt`]. A blob that would take the staged blobs
    /// past [`BlobConfig::max_staged`] or [`BlobConfig::max_staged_bytes`],
    /// or under tenant keying would take its tenant's staged blobs past
    /// [`BlobConfig::max_staged_per_tenant`] or
    /// [`BlobConfig::max_staged_bytes_per_tenant`], is dropped with
    /// [`StoreError::Full`], unless it is kept for good already.
    fn finish_staged(
        &mut self,
        id: BlobWriteId,
        expires: Timestamp,
    ) -> Result<BlobRef, StoreError> {
        if self.shared.failed() {
            return Err(stopped());
        }
        let Some(mut writing) = self.writes.remove(&id.0) else {
            return Err(unknown(id));
        };
        let content = BlobRef {
            hash: writing.hasher.finalize().into(),
            len: writing.len,
        };
        let name = writing.namer.name(&content);
        let tenant = writing.namer.key();
        // Before the upload is answered, a release must hold the blob at
        // least until its expiry, whether it is staged, found kept or
        // released already.
        let covered = self
            .shared
            .cover_expiry(expires)
            .and_then(|()| self.shared.hold_released(&name, expires));
        let staged = match covered {
            Err(e) => Err(PublishError::Io(e)),
            Ok(()) => self.stage(
                &name,
                &content,
                id.0,
                &mut *writing.file,
                &writing.given,
                expires,
                tenant.as_ref(),
            ),
        };
        drop(writing.file);
        self.shared.open_writes.fetch_sub(1, Ordering::SeqCst);
        self.settle_write(id.0, staged).map(|()| name)
    }

    /// Keeps the blobs for good. See the module documentation. A blob being
    /// changed by another handle is waited for. A blob kept for good with
    /// no recorded pin may be named by a fact whose pin is not recorded, so
    /// from then on no release removes a blob.
    fn pin(&mut self, blobs: &[BlobRef], out: &mut Vec<BlobPin>) -> Result<(), StoreError> {
        if self.shared.failed() {
            return Err(stopped());
        }
        if let Err(e) = self.shared.unrecord(false) {
            self.shared.stop();
            return Err(e.into());
        }
        self.pin_inner(blobs, out)
    }

    fn pin_for_key(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
        blobs: &[BlobRef],
        out: &mut Vec<BlobPin>,
    ) -> Result<(), StoreError> {
        self.pin_batch_for_keys(partition, &[(placement_key, blobs)], out)
    }

    fn pin_batch_for_keys(
        &mut self,
        partition: PartitionId,
        groups: &[(&[u8], &[BlobRef])],
        out: &mut Vec<BlobPin>,
    ) -> Result<(), StoreError> {
        let shared = self.shared.clone();
        if shared.failed() {
            return Err(stopped());
        }
        for &(pk, blobs) in groups {
            if !blobs.is_empty() {
                check_placement_key_len(pk)?;
            }
        }
        let owned_flat;
        let all_blobs: &[BlobRef] = if let &[(_, only)] = groups {
            only
        } else {
            let mut flat = Vec::new();
            for &(_, blobs) in groups {
                flat.extend_from_slice(blobs);
            }
            owned_flat = flat;
            &owned_flat
        };
        if all_blobs.is_empty() {
            return Ok(());
        }
        // Keep in-flight claims across `pin_inner` and delta-log persistence
        // so `pin_inner` shard promotion/sync runs outside partition locks
        // without racing against `release_placement_key_at` or `sweep_released`.
        let in_flight = InFlightPins::acquire(&shared.pin_refs, groups);
        let start = out.len();
        self.pin_inner(all_blobs, out)?;
        if shared.failed() {
            return Err(stopped());
        }
        let partition_lock = match shared.partition_pins(partition) {
            Ok(lock) => lock,
            Err(e) => {
                shared.stop();
                return Err(e.into());
            }
        };
        let mut pins = partition_lock.lock().unwrap_or_else(|e| e.into_inner());
        if shared.failed() {
            return Err(stopped());
        }
        let mut cursor = 0usize;
        let mut newly_added = Vec::new();
        let mut added_blobs = Vec::new();
        let mut group_ranges = Vec::new();
        for &(pk, blobs) in groups {
            let group_start = added_blobs.len();
            for (blob, found) in blobs
                .iter()
                .zip(&out[start + cursor..start + cursor + blobs.len()])
            {
                if matches!(found, BlobPin::Pinned | BlobPin::Kept) && pins.set.insert(pk, *blob)? {
                    newly_added.push((blob.hash, blob.len));
                    added_blobs.push(*blob);
                }
            }
            if added_blobs.len() > group_start {
                group_ranges.push((pk, group_start, added_blobs.len()));
            }
            cursor += blobs.len();
        }
        if !group_ranges.is_empty() {
            let ops: Vec<PinLogOp<'_>> = group_ranges
                .iter()
                .map(|&(pk, gstart, gend)| PinLogOp::InsertGroup {
                    key: pk,
                    blobs: &added_blobs[gstart..gend],
                })
                .collect();
            if let Err(e) = pins.append_and_maybe_compact(&*shared.root, partition, &ops) {
                shared.stop();
                return Err(e);
            }
        }
        // Promote newly added pins into `refcounts` and release `in_flight`
        // under one lock so `refcounts + in_flight` never dips to zero.
        in_flight.commit_and_release(newly_added);
        // Clear any released mark while holding this partition's mutex so a
        // later release on the same partition cannot be undone.
        let named = all_blobs
            .iter()
            .zip(&out[start..])
            .filter(|(_, found)| matches!(found, BlobPin::Pinned | BlobPin::Kept))
            .map(|(blob, _)| blob);
        if let Err(e) = shared.keep_released(named) {
            shared.stop();
            return Err(e.into());
        }
        Ok(())
    }

    fn release_placement_key(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
    ) -> Result<usize, StoreError> {
        self.release_placement_key_at(partition, placement_key, Timestamp(0))
    }

    /// Releases the pins recorded under the placement key. A blob whose
    /// last pin is released stays where it is, marked as released until
    /// the later of `at` and the time in `expiry.time`; a sweep past that
    /// time removes it. See the module documentation.
    fn release_placement_key_at(
        &mut self,
        partition: PartitionId,
        placement_key: &[u8],
        at: Timestamp,
    ) -> Result<usize, StoreError> {
        let shared = &*self.shared;
        if shared.failed() {
            return Err(stopped());
        }
        let Some(partition_lock) = shared.existing_partition_pins(partition) else {
            return Ok(0);
        };
        let mut pins = partition_lock.lock().unwrap_or_else(|e| e.into_inner());
        if shared.failed() {
            return Err(stopped());
        }
        let removed_blobs = pins.set.release_key(placement_key);
        if removed_blobs.is_empty() {
            return Ok(0);
        }
        let removed = removed_blobs.len();
        let mut orphans = Vec::new();
        {
            let mut refs = shared.pin_refs();
            for blob in &removed_blobs {
                if crate::pins::dec_ref(&mut refs.refcounts, (blob.hash, blob.len)) {
                    orphans.push(*blob);
                }
            }
        }
        // The marks first: a crash before the delta log is written leaves the
        // pins in place, and the release is done again from the log.
        if !orphans.is_empty()
            && let Err(e) = self.hold_orphans(&orphans, at)
        {
            shared.stop();
            return Err(e.into());
        }
        if let Err(e) = pins.append_and_maybe_compact(
            &*shared.root,
            partition,
            &[PinLogOp::ReleaseKey { key: placement_key }],
        ) {
            shared.stop();
            return Err(e);
        }
        Ok(removed)
    }

    fn pin_entries_snapshot(&self, partition: PartitionId) -> Result<Vec<u8>, StoreError> {
        let Some(partition_lock) = self.shared.existing_partition_pins(partition) else {
            return Ok(encode_entries(&BTreeSet::new()));
        };
        let pins = partition_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(pins.set.encode())
    }

    /// Pins every blob staged when it is called, a batch at a time. See the
    /// module documentation.
    fn keep_staged(&mut self) -> Result<usize, StoreError> {
        if self.shared.failed() {
            return Err(stopped());
        }
        // Records released unpinned may name any blob the store holds, or
        // one it is yet to copy.
        if let Err(e) = self.shared.unrecord(true) {
            self.shared.stop();
            return Err(e.into());
        }
        let mut staged: Vec<BlobRef> = self.shared.staged().blobs.keys().copied().collect();
        // In the order of their names, not the map's, so that the same
        // store does the same operations every time.
        staged.sort_unstable_by_key(|blob| (blob.hash, blob.len));
        let mut kept = 0;
        let mut found = Vec::with_capacity(KEEP_BATCH);
        for batch in staged.chunks(KEEP_BATCH) {
            found.clear();
            self.pin_inner(batch, &mut found)?;
            kept += found.iter().filter(|pin| **pin == BlobPin::Pinned).count();
        }
        Ok(kept)
    }

    /// Removes at most `max` staged blobs whose expiry is before `before`.
    /// See the module documentation.
    fn sweep(&mut self, before: Timestamp, max: usize) -> Result<usize, StoreError> {
        let shared = self.shared.clone();
        if shared.failed() {
            return Err(stopped());
        }
        shared.remove_strays(max);
        let mut claimed: Vec<(BlobRef, Timestamp)> = Vec::new();
        {
            let mut staged = shared.staged();
            claimed.extend(
                staged
                    .blobs
                    .iter()
                    .filter(|(_, staged)| !staged.busy && staged.expires < before)
                    .map(|(blob, staged)| (*blob, staged.expires)),
            );
            // The earliest expiry first, then in the order of their names:
            // never in the map's order, so that the same store removes the
            // same blobs every time. Only the batch is sorted, so that a
            // sweep that leaves many for the next one does not sort them all
            // each time.
            let order = |(blob, expires): &(BlobRef, Timestamp)| (*expires, blob.hash, blob.len);
            if claimed.len() > max {
                claimed.select_nth_unstable_by_key(max, order);
                claimed.truncate(max);
            }
            claimed.sort_unstable_by_key(order);
            for (blob, _) in &claimed {
                if let Some(staged) = staged.blobs.get_mut(blob) {
                    staged.busy = true;
                }
            }
        }
        let mut removed = 0;
        let mut failure = None;
        if !claimed.is_empty() {
            let mut swept = shared.swept();
            if *swept < before.0 {
                match write_mark(&*shared.root, SWEPT_TMP, SWEPT, SWEPT_MAGIC, before.0) {
                    Ok(()) => *swept = before.0,
                    Err(e) => failure = Some(e),
                }
            }
        }
        for (blob, expires) in claimed.iter().take_while(|_| failure.is_none()) {
            match remove_if_present(&*shared.root, &staged_name(*expires, blob)) {
                Ok(()) => removed += 1,
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            }
        }
        if removed > 0 {
            // After the removals, so that a handle that opens a file again
            // finds it gone.
            shared.replaced.fetch_add(1, Ordering::SeqCst);
        }
        let mut expired_corrupt = Vec::new();
        let mut staged = shared.staged();
        for (at, (blob, _)) in claimed.iter().enumerate() {
            if at < removed {
                staged.remove(blob);
            } else {
                staged.settle(blob);
            }
        }
        staged.quarantined.retain(|blob, expires| {
            if *expires < before {
                expired_corrupt.push((*blob, *expires));
                false
            } else {
                true
            }
        });
        drop(staged);
        shared.settled.notify_all();
        for (blob, expires) in expired_corrupt {
            let _ = remove_if_present(&*shared.root, &corrupt_staged_name(expires, &blob));
        }
        // The released blobs once no staged blob is held busy any more.
        if failure.is_none() && removed < max {
            match self.sweep_released(before, max - removed) {
                Ok(gone) => removed += gone,
                Err(e) => failure = Some(e),
            }
        }
        if let Some(e) = failure {
            shared.stop();
            return Err(e.into());
        }
        Ok(removed)
    }

    /// Reads the position from `pinned-<partition>.lsn`. A file that is
    /// missing, or damaged, reads as zero: pinning again from the start of
    /// the log changes nothing that is pinned. An unsupported format version
    /// fails with [`StoreError::Corrupt`] naming the file and version.
    fn pinned(&self, partition: PartitionId) -> Result<Lsn, StoreError> {
        let name = pinned_name(partition);
        match read_mark(&*self.shared.root, &name, PINNED_MAGIC)? {
            Mark::Holds(lsn) => Ok(Lsn(lsn)),
            Mark::Version(found) => Err(unsupported_mark_version(&name, found)),
            Mark::Missing | Mark::Damaged => Ok(Lsn::ZERO),
        }
    }

    /// Replaces `pinned-<partition>.lsn` durably: writes and syncs
    /// `pinned-<partition>.tmp`, renames it, and syncs the store's
    /// directory.
    fn save_pinned(&mut self, partition: PartitionId, upto: Lsn) -> Result<(), StoreError> {
        let shared = &*self.shared;
        if shared.failed() {
            return Err(stopped());
        }
        let saved = write_mark(
            &*shared.root,
            &pinned_tmp(partition),
            &pinned_name(partition),
            PINNED_MAGIC,
            upto.0,
        );
        if let Err(e) = saved {
            shared.stop();
            return Err(e.into());
        }
        Ok(())
    }

    /// The time in `swept.time`, or zero if there is none.
    fn swept(&self) -> Result<Timestamp, StoreError> {
        Ok(Timestamp(*self.shared.swept()))
    }

    /// What the store counts for `tenant`, as
    /// [`FileBlobStore::tenant_use`] tells it.
    fn tenant_use(&self, tenant: &[u8]) -> Option<TenantUse> {
        Some(FileBlobStore::tenant_use(self, tenant))
    }

    /// Inspects whether `blob` is held durably, returning its content SHA-256
    /// and whether it is staged (`Some(expires)`) or kept for good (`None`).
    fn stat(&self, blob: &BlobRef) -> Result<Option<BlobStat>, StoreError> {
        let shared = &*self.shared;
        if shared.failed() {
            return Err(stopped());
        }
        if blob.len > MAX_BLOB_BYTES {
            return Ok(None);
        }
        let is_shared = matches!(shared.config.scope, BlobScope::Shared);
        let index = blob.hash[0] as usize;
        let file_name = blob_name(blob);
        let check_shard = || -> Result<Option<BlobStat>, StoreError> {
            let file = {
                let _names = shared.names_for(index, blob);
                if shared.failed() {
                    return Err(stopped());
                }
                match shared.shards[index].open(&file_name) {
                    Ok(file) => Some(file),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.into()),
                }
            };
            match file {
                Some(file) => Ok(Some(BlobStat {
                    sha256: Self::header_sha256(&*file, blob, is_shared)?,
                    staged: None,
                })),
                None => Ok(None),
            }
        };
        if let Some(stat) = check_shard()? {
            return Ok(Some(stat));
        }
        let staged_file = {
            let mut staged = shared.staged();
            loop {
                if shared.failed() {
                    return Err(stopped());
                }
                match staged.blobs.get(blob) {
                    Some(entry) if entry.busy => staged = shared.wait(staged),
                    Some(entry) => {
                        let expires = entry.expires;
                        match shared.root.open(&staged_name(expires, blob)) {
                            Ok(file) => break Some((file, expires)),
                            Err(e) if e.kind() == io::ErrorKind::NotFound => break None,
                            Err(e) => return Err(e.into()),
                        }
                    }
                    None => break None,
                }
            }
        };
        if let Some((file, expires)) = staged_file {
            return Ok(Some(BlobStat {
                sha256: Self::header_sha256(&*file, blob, is_shared)?,
                staged: Some(expires),
            }));
        }
        // A concurrent pin may have moved it from staged into its shard.
        check_shard()
    }

    /// Reads raw bytes of `blob` starting at `offset` with no tenant check.
    fn read_raw(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        if self.shared.failed() {
            return Err(stopped());
        }
        let namer = matches!(self.shared.config.scope, BlobScope::Shared).then_some(Namer::Shared);
        self.read_with_namer(blob, namer.as_ref(), true, offset, buf)
    }

    /// Checks written length and SHA-256 against `name` and `sha256`, then
    /// publishes or stages the body durably under `name`.
    fn finish_copy(
        &mut self,
        id: BlobWriteId,
        name: BlobRef,
        sha256: [u8; 32],
        expires: Option<Timestamp>,
    ) -> Result<Option<Timestamp>, StoreError> {
        if self.shared.failed() {
            return Err(stopped());
        }
        let Some(mut writing) = self.writes.remove(&id.0) else {
            return Err(unknown(id));
        };
        let actual_hash: [u8; 32] = writing.hasher.finalize().into();
        let is_shared = matches!(self.shared.config.scope, BlobScope::Shared);
        if writing.len != name.len || actual_hash != sha256 || (is_shared && name.hash != sha256) {
            drop(writing.file);
            self.shared.open_writes.fetch_sub(1, Ordering::SeqCst);
            self.shared.discard_write(id.0);
            return Err(StoreError::Invalid(format!(
                "copied blob {name} did not match its length or SHA-256"
            )));
        }
        let content = BlobRef {
            hash: sha256,
            len: name.len,
        };
        // A copy kept for good keeps a released blob for good again; a
        // staged copy holds it until its expiry, as an upload does.
        let covered = match expires {
            None => self
                .shared
                .cover_expiry(Timestamp(0))
                .and_then(|()| self.shared.keep_released([&name])),
            Some(until) => self
                .shared
                .cover_expiry(until)
                .and_then(|()| self.shared.hold_released(&name, until)),
        };
        let outcome = match (covered, expires) {
            (Err(e), _) => Err(PublishError::Io(e)),
            (Ok(()), None) => self
                .publish(&name, &content, id.0, &mut *writing.file, &writing.given)
                .map(|_| None),
            (Ok(()), Some(until)) => self.stage_with_expiry(
                &name,
                &content,
                id.0,
                &mut *writing.file,
                &writing.given,
                until,
                None,
            ),
        };
        drop(writing.file);
        self.shared.open_writes.fetch_sub(1, Ordering::SeqCst);
        let settled = match outcome {
            Ok(effective) => self.settle_write(id.0, Ok(())).map(|()| effective),
            Err(e) => self.settle_write(id.0, Err(e)).map(|()| None),
        };
        if matches!(settled, Ok(None)) {
            // If a non-busy staged copy exists beside the newly durable permanent
            // copy, clean it up so staged capacity is released promptly.
            let old = {
                let mut staged = self.shared.staged();
                match staged.blobs.get_mut(&name) {
                    Some(entry) if !entry.busy => {
                        entry.busy = true;
                        Some(entry.expires)
                    }
                    _ => None,
                }
            };
            if let Some(old_exp) = old {
                let _ = remove_if_present(&*self.shared.root, &staged_name(old_exp, &name));
                self.shared.staged().remove(&name);
                self.shared.settled.notify_all();
            }
        }
        settled
    }

    /// Verifies a locally held copy of `name` and extends its staged expiry to
    /// at least `expires` (or promotes it to permanent when `expires` is
    /// `None`) in place without rewriting or re-transferring its bytes.
    fn restage(
        &mut self,
        name: &BlobRef,
        expected_sha256: Option<[u8; 32]>,
        expires: Option<Timestamp>,
    ) -> Result<Option<BlobStat>, StoreError> {
        let shared = self.shared.clone();
        if shared.failed() {
            return Err(stopped());
        }
        if name.len > MAX_BLOB_BYTES {
            return Ok(None);
        }
        let is_shared = matches!(shared.config.scope, BlobScope::Shared);
        let index = name.hash[0] as usize;
        let file_name = blob_name(name);
        let check_shard = |this: &mut FileBlobStore| -> Result<Option<BlobStat>, StoreError> {
            let file = {
                let _names = shared.names_for(index, name);
                if shared.failed() {
                    return Err(stopped());
                }
                match shared.shards[index].open(&file_name) {
                    Ok(file) => Some(file),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                    Err(e) => return Err(e.into()),
                }
            };
            let Some(file) = file else {
                return Ok(None);
            };
            let sha256 = Self::header_sha256(&*file, name, is_shared)?;
            if expected_sha256.is_some_and(|exp| exp != sha256) {
                return Err(StoreError::Invalid(format!(
                    "blob {name} did not match expected SHA-256"
                )));
            }
            let content = BlobRef {
                hash: sha256,
                len: name.len,
            };
            if !this.intact(&*file, &content) {
                return Err(StoreError::Corrupt(format!(
                    "blob file {file_name} is damaged"
                )));
            }
            drop(file);
            let covered = match expires {
                None => shared
                    .cover_expiry(Timestamp(0))
                    .and_then(|()| shared.keep_released([name])),
                Some(until) => shared
                    .cover_expiry(until)
                    .and_then(|()| shared.hold_released(name, until)),
            };
            if let Err(e) = covered {
                shared.stop();
                return Err(e.into());
            }
            Ok(Some(BlobStat {
                sha256,
                staged: None,
            }))
        };
        if let Some(stat) = check_shard(self)? {
            return Ok(Some(stat));
        }

        let claimed = {
            let mut staged = shared.staged();
            loop {
                if shared.failed() {
                    return Err(stopped());
                }
                match staged.blobs.get_mut(name) {
                    Some(entry) if entry.busy => staged = shared.wait(staged),
                    Some(entry) => {
                        entry.busy = true;
                        break Some(entry.expires);
                    }
                    None => break None,
                }
            }
        };
        let settle = || {
            let mut staged = shared.staged();
            staged.settle(name);
            drop(staged);
            shared.settled.notify_all();
        };
        if let Some(before) = claimed {
            let old_name = staged_name(before, name);
            let file = match shared.root.open(&old_name) {
                Ok(file) => Some(file),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    let mut staged = shared.staged();
                    staged.remove(name);
                    drop(staged);
                    shared.settled.notify_all();
                    None
                }
                Err(e) => {
                    settle();
                    return Err(e.into());
                }
            };
            if let Some(file) = file {
                let sha256 = match Self::header_sha256(&*file, name, is_shared) {
                    Ok(sha) => sha,
                    Err(e) => {
                        drop(file);
                        settle();
                        return Err(e);
                    }
                };
                if expected_sha256.is_some_and(|exp| exp != sha256) {
                    drop(file);
                    settle();
                    return Err(StoreError::Invalid(format!(
                        "blob {name} did not match expected SHA-256"
                    )));
                }
                let content = BlobRef {
                    hash: sha256,
                    len: name.len,
                };
                if !self.intact(&*file, &content) {
                    drop(file);
                    settle();
                    return Err(StoreError::Corrupt(format!(
                        "staged blob file {old_name} is damaged"
                    )));
                }
                drop(file);
                let covered = match expires {
                    None => shared
                        .cover_expiry(Timestamp(0))
                        .and_then(|()| shared.keep_released([name])),
                    Some(until) => shared
                        .cover_expiry(until)
                        .and_then(|()| shared.hold_released(name, until)),
                };
                if let Err(e) = covered {
                    shared.stop();
                    settle();
                    return Err(e.into());
                }
                match expires {
                    Some(until) => {
                        let later = before.max(until);
                        if later != before {
                            let renamed = shared
                                .root
                                .rename(&old_name, &staged_name(later, name))
                                .and_then(|()| shared.root.sync());
                            if let Err(e) = renamed {
                                shared.stop();
                                settle();
                                return Err(e.into());
                            }
                        }
                        {
                            let mut staged = shared.staged();
                            if let Some(entry) = staged.blobs.get_mut(name) {
                                entry.expires = later;
                                entry.busy = false;
                                entry.durable = true;
                            }
                            staged.durable.insert((name.hash, name.len), later);
                        }
                        shared.settled.notify_all();
                        return Ok(Some(BlobStat {
                            sha256,
                            staged: Some(later),
                        }));
                    }
                    None => {
                        let mut claimed_slice = [(0usize, before)];
                        if let Err(e) =
                            self.pin_claimed(std::slice::from_ref(name), &mut claimed_slice)
                        {
                            settle();
                            return Err(e);
                        }
                        let mut staged = shared.staged();
                        staged.remove(name);
                        drop(staged);
                        shared.settled.notify_all();
                        return Ok(Some(BlobStat {
                            sha256,
                            staged: None,
                        }));
                    }
                }
            }
        }
        // A concurrent pin may have moved it from staged into its shard.
        check_shard(self)
    }

    /// Lists up to `max` durable blobs strictly after `after` in canonical
    /// `(hash, len)` order.
    fn names(
        &self,
        after: Option<&BlobRef>,
        max: usize,
        out: &mut Vec<(BlobRef, Option<Timestamp>)>,
    ) -> Result<bool, StoreError> {
        let shared = &*self.shared;
        if shared.failed() {
            return Err(stopped());
        }
        // Snapshot at most `max + 1` durable staged entries strictly after `after`
        // before scanning shards so a concurrent pin (which syncs the shard before
        // removing from `staged`) can never be missed in both.
        let after_key = after.map(|a| (a.hash, a.len));
        let staged_lower = after_key.map_or(Bound::Unbounded, Bound::Excluded);
        let staged_snap: Vec<(BlobRef, Timestamp)> = {
            let staged = shared.staged();
            if shared.failed() {
                return Err(stopped());
            }
            staged
                .durable
                .range((staged_lower, Bound::Unbounded))
                .take(max.saturating_add(1))
                .map(|(&(hash, len), &expires)| (BlobRef { hash, len }, expires))
                .collect()
        };
        let start_shard = after_key.map_or(0, |a| usize::from(a.0[0]));
        let mut si = 0usize;
        let mut added = 0usize;
        for shard in start_shard..SHARDS {
            let read = shared.names_read(shard);
            if shared.failed() {
                return Err(stopped());
            }
            if read.listed.is_some() {
                if emit_shard_names(
                    &read,
                    shard,
                    after_key,
                    max,
                    &staged_snap,
                    &mut si,
                    out,
                    &mut added,
                ) {
                    return Ok(false);
                }
                continue;
            }
            drop(read);
            let mut write = shared.names_write(shard);
            if shared.failed() {
                return Err(stopped());
            }
            ensure_listed(shared, shard, &mut write)?;
            if emit_shard_names(
                &write,
                shard,
                after_key,
                max,
                &staged_snap,
                &mut si,
                out,
                &mut added,
            ) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn scope_check(&self) -> u64 {
        self.shared.config.scope.check_value()
    }

    fn admits_for(&self, tenant: &[u8], blob: &BlobRef) -> bool {
        self.shared.config.scope.namer(tenant).admits(blob)
    }

    /// Reads `joined.mark`. A missing or damaged mark reads as `false` so the
    /// caller conservatively performs wholeness sync against peers. An
    /// unsupported format version fails with [`StoreError::Corrupt`] naming
    /// the file and version.
    fn joined(&self) -> Result<bool, StoreError> {
        match read_mark(&*self.shared.root, JOINED, JOINED_MAGIC)? {
            Mark::Holds(_) => Ok(true),
            Mark::Version(found) => Err(unsupported_mark_version(JOINED, found)),
            Mark::Missing | Mark::Damaged => Ok(false),
        }
    }

    /// Writes and syncs `joined.mark` durably.
    fn mark_joined(&mut self) -> Result<(), StoreError> {
        let shared = &*self.shared;
        if shared.failed() {
            return Err(stopped());
        }
        let _guard = shared.joined.lock().unwrap_or_else(|e| e.into_inner());
        if shared.failed() {
            return Err(stopped());
        }
        if let Err(e) = write_mark(&*shared.root, JOINED_TMP, JOINED, JOINED_MAGIC, 1) {
            shared.stop();
            return Err(e.into());
        }
        Ok(())
    }

    /// Reads `sync-<partition>.lsn`. A damaged mark or unsupported format
    /// version fails with [`StoreError::Corrupt`] so an unfinished sync is
    /// never skipped.
    fn sync_mark(&self, partition: PartitionId) -> Result<Option<Lsn>, StoreError> {
        let name = sync_name(partition);
        match read_mark(&*self.shared.root, &name, SYNC_MAGIC)? {
            Mark::Missing => Ok(None),
            Mark::Holds(lsn) => Ok(Some(Lsn(lsn))),
            Mark::Version(found) => Err(unsupported_mark_version(&name, found)),
            Mark::Damaged => Err(StoreError::Corrupt(format!(
                "{name} is damaged, so the pending sync position is not known"
            ))),
        }
    }

    /// Replaces `sync-<partition>.lsn` durably.
    fn save_sync_mark(&mut self, partition: PartitionId, upto: Lsn) -> Result<(), StoreError> {
        let shared = &*self.shared;
        if shared.failed() {
            return Err(stopped());
        }
        let saved = write_mark(
            &*shared.root,
            &sync_tmp(partition),
            &sync_name(partition),
            SYNC_MAGIC,
            upto.0,
        );
        if let Err(e) = saved {
            shared.stop();
            return Err(e.into());
        }
        Ok(())
    }

    /// Removes `sync-<partition>.lsn` and syncs the store's root directory.
    fn clear_sync_mark(&mut self, partition: PartitionId) -> Result<(), StoreError> {
        let shared = &*self.shared;
        if shared.failed() {
            return Err(stopped());
        }
        let name = sync_name(partition);
        if let Err(e) = remove_if_present(&*shared.root, &name).and_then(|()| shared.root.sync()) {
            shared.stop();
            return Err(e.into());
        }
        Ok(())
    }

    /// Quarantines any permanent or staged copy of `blob` in place and removes
    /// `joined.mark` so a crash before peer repair completes restarts in
    /// not-whole sync mode.
    fn quarantine(&mut self, blob: &BlobRef) -> Result<Option<Option<Timestamp>>, StoreError> {
        let shared = self.shared.clone();
        if shared.failed() {
            return Err(stopped());
        }
        if blob.len > MAX_BLOB_BYTES {
            return Ok(None);
        }

        // 1. Quarantine permanent copy in its shard under `names_write` + `Unsynced`.
        let index = blob.hash[0] as usize;
        let shard = &*shared.shards[index];
        let file_name = blob_name(blob);
        let mut quarantined_perm = false;
        {
            let mut unsynced = Unsynced::none(&shared, index);
            let mut names = loop {
                let names = shared.names_write(index);
                if !names.unsynced.contains(blob) {
                    break names;
                }
                drop(names);
                drop(shared.names_for(index, blob));
            };
            if shared.failed() {
                return Err(stopped());
            }
            let exists = match shard.exists(&file_name) {
                Ok(exists) => exists,
                Err(e) => {
                    shared.stop();
                    return Err(e.into());
                }
            };
            if exists {
                names.unsynced.insert(*blob);
                unsynced.names.push(*blob);
                match shard.rename(&file_name, &corrupt_name(blob)) {
                    Ok(()) => {
                        names.quarantined.insert(*blob);
                        if let Some(listed) = &mut names.listed {
                            listed.remove(blob);
                        }
                        names.given += 1;
                        let upto = names.given;
                        shared.replaced.fetch_add(1, Ordering::SeqCst);
                        drop(names);
                        match unsynced.sync(upto) {
                            Ok(()) => quarantined_perm = true,
                            Err(PublishError::Io(e)) => return Err(e.into()),
                            Err(_) => return Err(stopped()),
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        names.unsynced.remove(blob);
                        unsynced.names.clear();
                    }
                    Err(e) => {
                        shared.stop();
                        return Err(e.into());
                    }
                }
            }
        }

        // 2. Quarantine staged copy in `root` under `shared.staged` busy claim.
        let claimed_staged = {
            let mut staged = shared.staged();
            loop {
                if shared.failed() {
                    return Err(stopped());
                }
                match staged.blobs.get_mut(blob) {
                    Some(entry) if entry.busy => staged = shared.wait(staged),
                    Some(entry) => {
                        entry.busy = true;
                        break Some(entry.expires);
                    }
                    None => break None,
                }
            }
        };
        let mut quarantined_staged = None;
        let mut root_joined_cleared = false;
        if let Some(expires) = claimed_staged {
            let old_name = staged_name(expires, blob);
            let bad_name = corrupt_staged_name(expires, blob);
            let io_res = (|| -> io::Result<bool> {
                match shared.root.rename(&old_name, &bad_name) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                    Err(e) => return Err(e),
                }
                let _guard = shared.joined.lock().unwrap_or_else(|e| e.into_inner());
                remove_if_present(&*shared.root, JOINED)?;
                shared.root.sync()?;
                Ok(true)
            })();
            match io_res {
                Ok(true) => {
                    shared.replaced.fetch_add(1, Ordering::SeqCst);
                    let mut staged = shared.staged();
                    staged.remove(blob);
                    let prev_corrupt = staged.quarantined.insert(*blob, expires);
                    drop(staged);
                    shared.settled.notify_all();
                    if let Some(prev_exp) = prev_corrupt
                        && prev_exp != expires
                    {
                        let _ =
                            remove_if_present(&*shared.root, &corrupt_staged_name(prev_exp, blob));
                    }
                    quarantined_staged = Some(expires);
                    root_joined_cleared = true;
                }
                Ok(false) => {
                    let mut staged = shared.staged();
                    staged.remove(blob);
                    drop(staged);
                    shared.settled.notify_all();
                }
                Err(e) => {
                    shared.stop();
                    let mut staged = shared.staged();
                    staged.settle(blob);
                    drop(staged);
                    shared.settled.notify_all();
                    return Err(e.into());
                }
            }
        }

        if quarantined_perm && !root_joined_cleared {
            let _guard = shared.joined.lock().unwrap_or_else(|e| e.into_inner());
            if let Err(e) =
                remove_if_present(&*shared.root, JOINED).and_then(|()| shared.root.sync())
            {
                shared.stop();
                return Err(e.into());
            }
        }

        if quarantined_perm {
            Ok(Some(None))
        } else if let Some(expires) = quarantined_staged {
            Ok(Some(Some(expires)))
        } else {
            Ok(None)
        }
    }
}

/// The blob of a file name [`blob_name`] gives, found in subdirectory
/// `shard`: `None` for any other name, and for a blob that does not belong
/// in that subdirectory.
fn parse_blob_name(name: &str, shard: usize) -> Option<BlobRef> {
    let (hex, len) = name.strip_suffix(".blob")?.split_at_checked(64)?;
    let len = len.strip_prefix('-')?;
    if !len.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let blob = BlobRef::from_hex(hex, len.parse().ok()?)?;
    (blob.len <= MAX_BLOB_BYTES && usize::from(blob.hash[0]) == shard && blob_name(&blob) == name)
        .then_some(blob)
}

fn parse_corrupt_name(name: &str, shard: usize) -> Option<BlobRef> {
    let (hex, len) = name.strip_suffix(".corrupt")?.split_at_checked(64)?;
    let len = len.strip_prefix('-')?;
    if !len.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let blob = BlobRef::from_hex(hex, len.parse().ok()?)?;
    (blob.len <= MAX_BLOB_BYTES
        && usize::from(blob.hash[0]) == shard
        && corrupt_name(&blob) == name)
        .then_some(blob)
}

fn ensure_listed(shared: &Shared, shard: usize, names: &mut Names) -> io::Result<()> {
    if names.listed.is_some() {
        return Ok(());
    }
    let mut base = Vec::new();
    let mut found_corrupt = Vec::new();
    for fname in shared.shards[shard].list()? {
        if let Some(cblob) = parse_corrupt_name(&fname, shard) {
            found_corrupt.push(cblob);
            continue;
        }
        let Some(blob) = parse_blob_name(&fname, shard) else {
            continue;
        };
        base.push((blob.hash, blob.len));
    }
    base.sort_unstable();
    base.dedup();
    if !found_corrupt.is_empty() {
        for cblob in found_corrupt {
            if base.binary_search(&(cblob.hash, cblob.len)).is_ok()
                && !names.unsynced.contains(&cblob)
            {
                let _ = remove_if_present(&*shared.shards[shard], &corrupt_name(&cblob));
            } else {
                names.quarantined.insert(cblob);
            }
        }
    }
    names.listed = Some(ShardNames {
        base,
        added: BTreeSet::new(),
        removed: HashSet::new(),
    });
    Ok(())
}

type AddedKeyIter<'a> =
    std::iter::Peekable<std::iter::Copied<std::collections::btree_set::Range<'a, ([u8; 32], u64)>>>;

fn next_listed_key(
    listed: &ShardNames,
    unsynced: &HashSet<BlobRef>,
    bi: &mut usize,
    ai: &mut AddedKeyIter<'_>,
) -> Option<([u8; 32], u64)> {
    loop {
        let b = listed.base.get(*bi).copied();
        let a = ai.peek().copied();
        let key = match (b, a) {
            (Some(bk), Some(ak)) => match bk.cmp(&ak) {
                std::cmp::Ordering::Less => {
                    *bi += 1;
                    bk
                }
                std::cmp::Ordering::Greater => ai.next().unwrap(),
                std::cmp::Ordering::Equal => {
                    *bi += 1;
                    ai.next();
                    bk
                }
            },
            (Some(bk), None) => {
                *bi += 1;
                bk
            }
            (None, Some(_)) => ai.next().unwrap(),
            (None, None) => return None,
        };
        if listed.removed.contains(&key) {
            continue;
        }
        let blob = BlobRef {
            hash: key.0,
            len: key.1,
        };
        if unsynced.contains(&blob) {
            continue;
        }
        return Some(key);
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "merges shard name index with bounded staged snapshot into caller output buffer"
)]
fn emit_shard_names(
    names: &Names,
    shard: usize,
    after: Option<([u8; 32], u64)>,
    max: usize,
    staged_snap: &[(BlobRef, Timestamp)],
    si: &mut usize,
    out: &mut Vec<(BlobRef, Option<Timestamp>)>,
    added: &mut usize,
) -> bool {
    let Some(listed) = &names.listed else {
        return false;
    };
    let start_idx = match after {
        Some(a) if usize::from(a.0[0]) == shard => match listed.base.binary_search(&a) {
            Ok(i) => i + 1,
            Err(i) => i,
        },
        _ => 0,
    };
    let lower = match after {
        Some(a) if usize::from(a.0[0]) == shard => Bound::Excluded(a),
        _ => Bound::Unbounded,
    };
    let mut bi = start_idx;
    let mut ai = listed
        .added
        .range((lower, Bound::Unbounded))
        .copied()
        .peekable();
    while let Some(&(blob, _)) = staged_snap.get(*si) {
        if usize::from(blob.hash[0]) < shard {
            *si += 1;
        } else {
            break;
        }
    }
    let mut cur_perm = next_listed_key(listed, &names.unsynced, &mut bi, &mut ai);
    loop {
        let cur_staged = staged_snap
            .get(*si)
            .copied()
            .filter(|(b, _)| usize::from(b.hash[0]) == shard);
        let (blob, staged) = match (cur_perm, cur_staged) {
            (Some(pk), Some((sb, exp))) => match pk.cmp(&(sb.hash, sb.len)) {
                std::cmp::Ordering::Less => {
                    cur_perm = next_listed_key(listed, &names.unsynced, &mut bi, &mut ai);
                    (
                        BlobRef {
                            hash: pk.0,
                            len: pk.1,
                        },
                        None,
                    )
                }
                std::cmp::Ordering::Equal => {
                    cur_perm = next_listed_key(listed, &names.unsynced, &mut bi, &mut ai);
                    *si += 1;
                    (
                        BlobRef {
                            hash: pk.0,
                            len: pk.1,
                        },
                        None,
                    )
                }
                std::cmp::Ordering::Greater => {
                    *si += 1;
                    (sb, Some(exp))
                }
            },
            (Some(pk), None) => {
                cur_perm = next_listed_key(listed, &names.unsynced, &mut bi, &mut ai);
                (
                    BlobRef {
                        hash: pk.0,
                        len: pk.1,
                    },
                    None,
                )
            }
            (None, Some((sb, exp))) => {
                *si += 1;
                (sb, Some(exp))
            }
            (None, None) => return false,
        };
        if *added < max {
            out.push((blob, staged));
            *added += 1;
        } else {
            return true;
        }
    }
}

/// How many damaged blob files a scrub remembers, so as not to report them
/// again. One more forgets the earliest found.
const REMEMBERED: usize = 64;

/// The scrub of a [`FileBlobStore`]: each blob file in the subdirectories,
/// in the order of their names, read from end to end a step at a time and
/// checked as a read checks it: its length, its header against its name,
/// each chunk against its checksum, and the content against its SHA-256.
///
/// It takes none of the store's locks and opens the files itself. A file
/// removed or replaced while it reads is passed over, not reported: a
/// damaged chunk is read again from the file under the name before it is.
struct BlobScrub {
    shared: Arc<Shared>,
    /// The namer the names are checked with: none under tenant keying,
    /// where a scrub knows no tenant.
    namer: Option<Namer>,
    /// The subdirectory being walked.
    shard: usize,
    /// Its blob files, in the order of their names.
    names: Vec<String>,
    /// The next of `names` to read.
    next: usize,
    /// Whether `names` holds what is left of `shard`.
    listed: bool,
    /// The blob being read.
    at: Option<Scrubbing>,
    /// A chunk and its checksum: made with the scrubber.
    frame: Vec<u8>,
    /// Blob files found damaged, by subdirectory and name, with the count of
    /// replaced files when each was: not reported again, and not read again
    /// until a file is replaced.
    damaged: Vec<(usize, String, u64)>,
}

/// A blob file being read.
struct Scrubbing {
    name: String,
    blob: BlobRef,
    file: Box<dyn File>,
    header_crc: u32,
    /// The SHA-256 of the content, from the header.
    hash: [u8; 32],
    /// The next chunk.
    index: u64,
    hasher: Sha256,
    /// How many files had been replaced when it was opened.
    replaced: u64,
}

/// What a step found when it looked for the next blob file.
enum NextBlob {
    Opened(Scrubbing),
    /// A pass has ended.
    End,
    /// The file is gone, or was found damaged before.
    Passed,
    /// Removed before it could be opened.
    Gone,
    Damaged(ScrubDamage),
}

impl BlobScrub {
    fn new(shared: Arc<Shared>) -> BlobScrub {
        let namer = match shared.config.scope {
            BlobScope::Shared => Some(Namer::Shared),
            BlobScope::TenantKeyed { .. } => None,
        };
        BlobScrub {
            shared,
            namer,
            shard: 0,
            names: Vec::new(),
            next: 0,
            listed: false,
            at: None,
            frame: Vec::with_capacity(CHUNK + 4),
            damaged: Vec::with_capacity(REMEMBERED),
        }
    }

    fn unit(&self, name: &str) -> String {
        format!("{:02x}/{name}", self.shard)
    }

    fn damage(
        &mut self,
        name: &str,
        offset: u64,
        why: String,
        expected: String,
        found: String,
    ) -> Option<ScrubDamage> {
        let replaced = self.shared.replaced.load(Ordering::SeqCst);
        let shard = self.shard;
        if let Some(known) = self
            .damaged
            .iter_mut()
            .find(|(at, known, _)| *at == shard && known == name)
        {
            known.2 = replaced;
            return None;
        }
        if self.damaged.len() == REMEMBERED {
            self.damaged.remove(0);
        }
        self.damaged.push((shard, name.to_string(), replaced));
        Some(ScrubDamage {
            unit: self.unit(name),
            offset,
            why,
            expected,
            found,
        })
    }

    /// Opens the next blob file and checks its length and its header.
    fn next_blob(&mut self, out: &mut ScrubStep) -> NextBlob {
        while self.next == self.names.len() {
            if self.listed {
                self.shard += 1;
                self.listed = false;
            }
            if self.shard == SHARDS {
                self.shard = 0;
                return NextBlob::End;
            }
            let shard = self.shard;
            self.listed = true;
            match self.shared.shards[shard].list() {
                Ok(mut names) => {
                    names.retain(|name| parse_blob_name(name, shard).is_some());
                    names.sort_unstable();
                    self.names = names;
                    self.next = 0;
                }
                Err(e) => {
                    return NextBlob::Damaged(ScrubDamage {
                        unit: format!("{shard:02x}"),
                        offset: 0,
                        why: format!("the directory could not be listed: {e}"),
                        expected: String::new(),
                        found: String::new(),
                    });
                }
            }
        }
        let name = std::mem::take(&mut self.names[self.next]);
        self.next += 1;
        let Some(blob) = parse_blob_name(&name, self.shard) else {
            return NextBlob::Passed;
        };
        let replaced = self.shared.replaced.load(Ordering::SeqCst);
        let shard = self.shard;
        if self
            .damaged
            .iter()
            .any(|(at, known, when)| *at == shard && *known == name && *when == replaced)
        {
            return NextBlob::Passed;
        }
        let file = match self.shared.shards[shard].open(&name) {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return NextBlob::Gone,
            Err(e) => return self.unreadable(&name, 0, &e),
        };
        let len = match file.len() {
            Ok(len) => len,
            Err(e) => return self.unreadable(&name, 0, &e),
        };
        let expected_len = file_len(blob.len);
        if len != expected_len {
            let how = if len < expected_len {
                "shorter"
            } else {
                "longer"
            };
            let why = format!(
                "the file is {len} bytes, {how} than the {expected_len} bytes its name stands for"
            );
            return self.damaged(&name, 0, why, String::new(), String::new());
        }
        let mut found = [0u8; HEADER];
        match read_full(&*file, 0, &mut found) {
            Ok(true) => {}
            Ok(false) => {
                let why = "the file ends inside its header".to_string();
                return self.damaged(&name, 0, why, String::new(), String::new());
            }
            Err(e) => return self.unreadable(&name, 0, &e),
        }
        let (content, expected) = match check_header(&found, &blob, self.namer.as_ref()) {
            Ok(checked) => checked,
            Err((what, expected)) => {
                let why = format!("the header {what}");
                return self.damaged(&name, 0, why, hex(&expected), hex(&found));
            }
        };
        out.checked += HEADER as u64;
        NextBlob::Opened(Scrubbing {
            name,
            blob,
            file,
            header_crc: le_u32(&expected, 48),
            hash: content.hash,
            index: 0,
            hasher: Sha256::new(),
            replaced,
        })
    }

    fn damaged(
        &mut self,
        name: &str,
        offset: u64,
        why: String,
        expected: String,
        found: String,
    ) -> NextBlob {
        match self.damage(name, offset, why, expected, found) {
            Some(damage) => NextBlob::Damaged(damage),
            None => NextBlob::Passed,
        }
    }

    fn unreadable(&mut self, name: &str, offset: u64, e: &io::Error) -> NextBlob {
        let why = format!("the file could not be read: {e}");
        self.damaged(name, offset, why, String::new(), String::new())
    }

    /// Whether chunk `index` of the file under `name` now is whole, or the
    /// file is gone: whether what was read was a file replaced or removed
    /// since.
    fn changed(&mut self, name: &str, blob: &BlobRef, header_crc: u32, index: u64) -> bool {
        let file = match self.shared.shards[self.shard].open(name) {
            Ok(file) => file,
            Err(e) => return e.kind() == io::ErrorKind::NotFound,
        };
        matches!(
            read_chunk(&*file, blob.len, header_crc, index, &mut self.frame),
            Ok(Chunk::Whole)
        )
    }

    /// Reads and checks the next chunk of the blob being read, or its hash
    /// once every chunk is read.
    fn next_chunk(&mut self, out: &mut ScrubStep) -> Option<ScrubDamage> {
        let at = self.at.as_mut()?;
        let index = at.index;
        if index == chunk_count(at.blob.len) {
            let found: [u8; 32] = at.hasher.finalize_reset().into();
            let at = self.at.take()?;
            if found == at.hash {
                let shard = self.shard;
                self.damaged
                    .retain(|(known_at, known, _)| *known_at != shard || *known != at.name);
                return None;
            }
            // Read through one file from end to end: unless it was replaced
            // or removed since, the file under the name is damaged.
            let gone = !matches!(self.shared.shards[self.shard].exists(&at.name), Ok(true));
            if gone || self.shared.replaced.load(Ordering::SeqCst) != at.replaced {
                out.skipped += 1;
                return None;
            }
            return self.damage(
                &at.name,
                HEADER as u64,
                "the content does not hash to its name".to_string(),
                hex(&at.hash),
                hex(&found),
            );
        }
        let read = read_chunk(
            &*at.file,
            at.blob.len,
            at.header_crc,
            index,
            &mut self.frame,
        );
        let offset = HEADER as u64 + index * (CHUNK as u64 + 4);
        let (why, expected, found) = match read {
            Ok(Chunk::Whole) => {
                let size = self.frame.len() - 4;
                at.hasher.update(&self.frame[..size]);
                at.index += 1;
                out.checked += self.frame.len() as u64;
                return None;
            }
            Ok(Chunk::Short) => (
                format!("the file ends inside chunk {index}"),
                String::new(),
                String::new(),
            ),
            Ok(Chunk::Bad { stored, found }) => (
                format!("chunk {index} fails its checksum"),
                format!("{stored:08x}"),
                format!("{found:08x}"),
            ),
            Err(e) => (
                format!("the file could not be read: {e}"),
                String::new(),
                String::new(),
            ),
        };
        let at = self.at.take()?;
        if self.changed(&at.name, &at.blob, at.header_crc, index) {
            out.skipped += 1;
            return None;
        }
        self.damage(&at.name, offset, why, expected, found)
    }
}

impl Scrub for BlobScrub {
    fn step(&mut self, max_bytes: u64) -> ScrubStep {
        let mut out = ScrubStep::default();
        loop {
            if self.at.is_none() {
                match self.next_blob(&mut out) {
                    NextBlob::Opened(blob) => self.at = Some(blob),
                    NextBlob::End => {
                        out.passed = true;
                        return out;
                    }
                    NextBlob::Passed => {}
                    NextBlob::Gone => out.skipped += 1,
                    NextBlob::Damaged(damage) => {
                        out.damage = Some(damage);
                        return out;
                    }
                }
            } else if let Some(damage) = self.next_chunk(&mut out) {
                out.damage = Some(damage);
                return out;
            }
            if out.checked >= max_bytes {
                return out;
            }
        }
    }
}

/// `bytes` in hexadecimal.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(2 * bytes.len());
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// A single issue reported while verifying a blob store directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobFinding {
    /// Relative path inside the blob store directory (for example `ab/<hash>-<len>.blob`).
    pub file: String,
    /// Byte offset where the issue was observed, or `0` for whole-file issues.
    pub offset: u64,
    /// Human-readable description of the issue.
    pub detail: String,
}

impl BlobFinding {
    fn new(file: impl Into<String>, offset: u64, detail: impl Into<String>) -> Self {
        Self {
            file: file.into(),
            offset,
            detail: detail.into(),
        }
    }
}

/// Summary produced by [`verify_blobs`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct BlobReport {
    /// Number of committed blob files verified across shard subdirectories.
    pub blobs_checked: u64,
    /// Number of staged blob files verified in the root directory.
    pub staged_checked: u64,
    /// Number of `pinned-<partition>.lsn` mark files verified.
    pub pinned_marks_checked: u64,
    /// Whether `swept.time` was present and verified intact.
    pub swept_checked: bool,
    /// Total bytes read and checked.
    pub bytes_checked: u64,
    /// Findings detected; empty means the blob store directory is clean.
    pub findings: Vec<BlobFinding>,
}

impl BlobReport {
    /// Returns `true` when no damage or anomaly was found.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

fn is_pinned_name(name: &str) -> bool {
    name.strip_prefix("pinned-")
        .and_then(|rest| rest.strip_suffix(".lsn"))
        .is_some_and(|digits| digits.len() == 10 && digits.bytes().all(|b| b.is_ascii_digit()))
}

/// Verifies every blob, staged blob, and mark file in `dir` strictly read-only
/// in bounded memory.
///
/// Missing shard subdirectories (`00`..`ff`) are skipped without being created
/// (using [`Dir::open_subdir`]). Every blob file is checked for exact length,
/// 52-byte header checksum (and content-hash-to-filename match unless `keyed`
/// is `true` for tenant-keyed stores), every 64 KiB chunk CRC-32C, and full
/// streamed SHA-256 of the content against the header's digest.
pub fn verify_blobs(dir: &dyn Dir, keyed: bool) -> io::Result<BlobReport> {
    let mut report = BlobReport::default();
    let mut names = dir.list()?;
    names.sort_unstable();
    let namer = (!keyed).then_some(Namer::Shared);
    let mut frame = Vec::new();

    for name in names {
        if name == SWEPT {
            match read_mark(dir, &name, SWEPT_MAGIC) {
                Ok(Mark::Holds(_)) => {
                    report.swept_checked = true;
                    report.bytes_checked += MARK_LEN as u64;
                }
                Ok(Mark::Damaged) => {
                    report.findings.push(BlobFinding::new(
                        name,
                        0,
                        "swept.time mark is damaged or truncated",
                    ));
                }
                Ok(Mark::Version(found)) => {
                    let msg = unsupported_mark_version(&name, found).to_string();
                    report.findings.push(BlobFinding::new(name, 0, msg));
                }
                Ok(Mark::Missing) => {}
                Err(StoreError::Io(e)) => return Err(e),
                Err(other) => report
                    .findings
                    .push(BlobFinding::new(name, 0, other.to_string())),
            }
        } else if name == JOINED {
            match read_mark(dir, &name, JOINED_MAGIC) {
                Ok(Mark::Holds(_)) => {
                    report.bytes_checked += MARK_LEN as u64;
                }
                Ok(Mark::Damaged) => {
                    report.findings.push(BlobFinding::new(
                        name,
                        0,
                        "joined.mark is damaged or truncated",
                    ));
                }
                Ok(Mark::Version(found)) => {
                    let msg = unsupported_mark_version(&name, found).to_string();
                    report.findings.push(BlobFinding::new(name, 0, msg));
                }
                Ok(Mark::Missing) => {}
                Err(StoreError::Io(e)) => return Err(e),
                Err(other) => report
                    .findings
                    .push(BlobFinding::new(name, 0, other.to_string())),
            }
        } else if name == EXPIRY {
            match read_mark(dir, &name, EXPIRY_MAGIC) {
                Ok(Mark::Holds(_)) => {
                    report.bytes_checked += MARK_LEN as u64;
                }
                Ok(Mark::Damaged) => {
                    let what = format!("{name} is damaged or truncated");
                    report.findings.push(BlobFinding::new(name, 0, what));
                }
                Ok(Mark::Version(found)) => {
                    let msg = unsupported_mark_version(&name, found).to_string();
                    report.findings.push(BlobFinding::new(name, 0, msg));
                }
                Ok(Mark::Missing) => {}
                Err(StoreError::Io(e)) => return Err(e),
                Err(other) => report
                    .findings
                    .push(BlobFinding::new(name, 0, other.to_string())),
            }
        } else if name.starts_with("released-") && name.ends_with(".mark") {
            if parse_released(&name).is_none() {
                report.findings.push(BlobFinding::new(
                    name,
                    0,
                    "malformed released mark filename",
                ));
            }
        } else if name == SWEPT_TMP
            || name == JOINED_TMP
            || name == EXPIRY_TMP
            || name == INCOMING
            || is_write_name(&name)
            || is_pinned_tmp(&name)
            || is_pin_keys_tmp(&name)
            || is_pin_log_tmp(&name)
            || is_sync_tmp(&name)
        {
            report.findings.push(BlobFinding::new(
                name,
                0,
                "leftover temporary blob store file",
            ));
        } else if parse_pin_keys_name(&name).is_some() {
            match read_all_bytes(dir, &name) {
                Ok(Some(bytes)) => match decode_entries(&bytes) {
                    Ok(_) => {
                        report.pinned_marks_checked += 1;
                        report.bytes_checked += bytes.len() as u64;
                    }
                    Err(other) => {
                        report
                            .findings
                            .push(BlobFinding::new(name, 0, other.to_string()))
                    }
                },
                Ok(None) => {}
                Err(StoreError::Io(e)) => return Err(e),
                Err(other) => report
                    .findings
                    .push(BlobFinding::new(name, 0, other.to_string())),
            }
        } else if parse_pin_log_name(&name).is_some() {
            match read_all_bytes(dir, &name) {
                Ok(Some(bytes)) => match replay_pin_log(&bytes, &mut PartitionPinSet::default()) {
                    Ok(info) if info.valid_len == bytes.len() as u64 => {
                        report.pinned_marks_checked += 1;
                        report.bytes_checked += bytes.len() as u64;
                    }
                    Ok(info) => report.findings.push(BlobFinding::new(
                        name,
                        info.valid_len,
                        "pin log has a torn or corrupt tail",
                    )),
                    Err(other) => {
                        report
                            .findings
                            .push(BlobFinding::new(name, 0, other.to_string()))
                    }
                },
                Ok(None) => {}
                Err(StoreError::Io(e)) => return Err(e),
                Err(other) => report
                    .findings
                    .push(BlobFinding::new(name, 0, other.to_string())),
            }
        } else if is_sync_name(&name) {
            match read_mark(dir, &name, SYNC_MAGIC) {
                Ok(Mark::Holds(_)) => {
                    report.bytes_checked += MARK_LEN as u64;
                }
                Ok(Mark::Damaged) => {
                    report.findings.push(BlobFinding::new(
                        name,
                        0,
                        "sync mark is damaged or truncated",
                    ));
                }
                Ok(Mark::Version(found)) => {
                    let msg = unsupported_mark_version(&name, found).to_string();
                    report.findings.push(BlobFinding::new(name, 0, msg));
                }
                Ok(Mark::Missing) => {}
                Err(StoreError::Io(e)) => return Err(e),
                Err(other) => report
                    .findings
                    .push(BlobFinding::new(name, 0, other.to_string())),
            }
        } else if is_pinned_name(&name) {
            match read_mark(dir, &name, PINNED_MAGIC) {
                Ok(Mark::Holds(_)) => {
                    report.pinned_marks_checked += 1;
                    report.bytes_checked += MARK_LEN as u64;
                }
                Ok(Mark::Damaged) => {
                    report.findings.push(BlobFinding::new(
                        name,
                        0,
                        "pinned mark is damaged or truncated",
                    ));
                }
                Ok(Mark::Version(found)) => {
                    let msg = unsupported_mark_version(&name, found).to_string();
                    report.findings.push(BlobFinding::new(name, 0, msg));
                }
                Ok(Mark::Missing) => {}
                Err(StoreError::Io(e)) => return Err(e),
                Err(other) => report
                    .findings
                    .push(BlobFinding::new(name, 0, other.to_string())),
            }
        } else if name.starts_with("staged-") && name.ends_with(".blob") {
            let Some((_, blob)) = parse_staged(&name) else {
                report
                    .findings
                    .push(BlobFinding::new(name, 0, "malformed staged blob filename"));
                continue;
            };
            report.staged_checked += 1;
            verify_one_blob(
                dir,
                &name,
                &name,
                &blob,
                namer.as_ref(),
                &mut frame,
                &mut report.bytes_checked,
                &mut report.findings,
            )?;
        }
    }

    for shard in 0..SHARDS {
        let shard_name = format!("{shard:02x}");
        let Some(sub) = dir.open_subdir(&shard_name)? else {
            continue;
        };
        let mut files = sub.list()?;
        files.sort_unstable();
        for name in files {
            let rel = format!("{shard_name}/{name}");
            if name == INCOMING || name.ends_with(".tmp") {
                report.findings.push(BlobFinding::new(
                    rel,
                    0,
                    "leftover temporary file in blob shard",
                ));
                continue;
            }
            if !name.ends_with(".blob") {
                continue;
            }
            let Some(blob) = parse_blob_name(&name, shard) else {
                report.findings.push(BlobFinding::new(
                    rel,
                    0,
                    "malformed or misplaced blob filename in shard",
                ));
                continue;
            };
            report.blobs_checked += 1;
            verify_one_blob(
                &*sub,
                &name,
                &rel,
                &blob,
                namer.as_ref(),
                &mut frame,
                &mut report.bytes_checked,
                &mut report.findings,
            )?;
        }
    }

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn verify_one_blob(
    dir: &dyn Dir,
    name: &str,
    label: &str,
    blob: &BlobRef,
    namer: Option<&Namer>,
    frame: &mut Vec<u8>,
    bytes_checked: &mut u64,
    findings: &mut Vec<BlobFinding>,
) -> io::Result<()> {
    let file = dir.open(name)?;
    let len = file.len()?;
    let expected_len = file_len(blob.len);
    if len != expected_len {
        let how = if len < expected_len {
            "shorter"
        } else {
            "longer"
        };
        findings.push(BlobFinding::new(
            label,
            0,
            format!("blob is {len} bytes, {how} than the {expected_len} bytes its name declares"),
        ));
        return Ok(());
    }
    let mut found = [0u8; HEADER];
    if !read_full(&*file, 0, &mut found)? {
        findings.push(BlobFinding::new(label, 0, "blob ends inside its header"));
        return Ok(());
    }
    *bytes_checked += HEADER as u64;
    let (content, expected) = match check_header(&found, blob, namer) {
        Ok(checked) => checked,
        Err((what, _)) => {
            findings.push(BlobFinding::new(label, 0, format!("blob header {what}")));
            return Ok(());
        }
    };
    let header_crc = le_u32(&expected, 48);
    let mut hasher = Sha256::new();
    let chunks = chunk_count(blob.len);
    for index in 0..chunks {
        let offset = HEADER as u64 + index * (CHUNK as u64 + 4);
        match read_chunk(&*file, blob.len, header_crc, index, frame)? {
            Chunk::Whole => {
                let size = frame.len() - 4;
                hasher.update(&frame[..size]);
                *bytes_checked += frame.len() as u64;
            }
            Chunk::Short => {
                findings.push(BlobFinding::new(
                    label,
                    offset,
                    format!("blob ends inside chunk {index}"),
                ));
                return Ok(());
            }
            Chunk::Bad { stored, found } => {
                findings.push(BlobFinding::new(
                    label,
                    offset,
                    format!(
                        "blob chunk {index} fails its checksum (expected {stored:08x}, found {found:08x})"
                    ),
                ));
                return Ok(());
            }
        }
    }
    let digest: [u8; 32] = hasher.finalize().into();
    if digest != content.hash {
        findings.push(BlobFinding::new(
            label,
            HEADER as u64,
            format!(
                "blob content SHA-256 mismatch (expected {}, found {})",
                hex(&content.hash),
                hex(&digest)
            ),
        ));
    }
    Ok(())
}

/// Incremental SHA-256 hasher for streaming file checksums in bounded memory.
#[derive(Clone, Default)]
pub struct StreamSha256 {
    inner: Sha256,
}

impl StreamSha256 {
    /// Creates a new incremental SHA-256 hasher.
    pub fn new() -> Self {
        Self {
            inner: Sha256::new(),
        }
    }

    /// Feeds `data` into the digest.
    pub fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    /// Finalizes and returns the 32-byte digest.
    pub fn finish(self) -> [u8; 32] {
        self.inner.finalize().into()
    }

    /// Finalizes and returns the digest as 64 lowercase hexadecimal characters.
    pub fn finish_hex(self) -> String {
        hex(&self.finish())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    use zr_base::Rng;
    use zr_io::{SimClock, SimDisk};

    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn disk() -> SimDisk {
        SimDisk::new(31, SimClock::new(0))
    }

    fn pattern(len: usize, seed: u64) -> Vec<u8> {
        let mut bytes = vec![0u8; len];
        Rng::new(seed).fill(&mut bytes);
        bytes
    }

    fn put(store: &mut FileBlobStore, content: &[u8]) -> BlobRef {
        let id = store.begin().unwrap();
        for piece in content.chunks(10_000) {
            store.write(id, piece).unwrap();
        }
        store.finish(id).unwrap()
    }

    fn get(store: &FileBlobStore, blob: &BlobRef) -> Vec<u8> {
        let mut out = vec![0u8; blob.len as usize + 10];
        let n = store.read(blob, 0, &mut out).unwrap();
        out.truncate(n);
        out
    }

    /// The names in the store's directory but `expiry.time`.
    fn listed(dir: &Arc<dyn Dir>) -> Vec<String> {
        let mut names = dir.list().unwrap();
        names.retain(|name| name != EXPIRY);
        names
    }

    fn shard_path(blob: &BlobRef) -> String {
        format!("b/{}", &blob.hex()[..2])
    }

    #[test]
    fn names_follow_the_hash_and_the_length() {
        let blob = BlobRef::from_hex(ABC, 3).unwrap();
        assert_eq!(blob_name(&blob), format!("{ABC}-3.blob"));
        assert_eq!(write_name(7), "write-00000000000000000007.tmp");
        assert!(is_write_name(&write_name(7)));
        assert!(is_write_name(&write_name(u64::MAX)));
        for other in [
            "",
            "write-7.tmp",
            "write-00000000000000000007",
            "write-0000000000000000000x.tmp",
            "incoming.tmp",
            "notes.txt",
        ] {
            assert!(!is_write_name(other), "{other:?}");
        }
    }

    #[test]
    fn file_lengths_count_one_checksum_per_chunk() {
        assert_eq!(chunk_count(0), 0);
        assert_eq!(chunk_count(1), 1);
        assert_eq!(chunk_count(65536), 1);
        assert_eq!(chunk_count(65537), 2);
        assert_eq!(file_len(0), 52);
        assert_eq!(file_len(3), 52 + 3 + 4);
        assert_eq!(file_len(65536), 52 + 65536 + 4);
        assert_eq!(file_len(65537), 52 + 65537 + 8);
        assert!(file_len(MAX_BLOB_BYTES) > MAX_BLOB_BYTES);
    }

    #[test]
    fn a_blob_file_is_laid_out_as_documented() {
        let disk = disk();
        let mut store = FileBlobStore::new(disk.dir("b")).unwrap();
        let content = pattern(CHUNK + 100, 5);
        let blob = put(&mut store, &content);
        let file = disk
            .read_file(&shard_path(&blob), &blob_name(&blob))
            .unwrap();
        assert_eq!(file.len() as u64, file_len(blob.len));
        assert_eq!(&file[0..4], b"ZRBL");
        assert_eq!(file[4..8], 1u32.to_le_bytes());
        assert_eq!(file[8..16], (content.len() as u64).to_le_bytes());
        assert_eq!(file[16..48], blob.hash);
        assert_eq!(file[48..52], crc32c(&file[..48]).to_le_bytes());
        let header_crc = crc32c(&file[..48]);
        let first = &file[52..52 + CHUNK];
        assert_eq!(first, &content[..CHUNK]);
        let mut covered = Vec::new();
        covered.extend_from_slice(&header_crc.to_le_bytes());
        covered.extend_from_slice(&0u64.to_le_bytes());
        covered.extend_from_slice(first);
        assert_eq!(
            file[52 + CHUNK..52 + CHUNK + 4],
            crc32c(&covered).to_le_bytes()
        );
        let second_at = 52 + CHUNK + 4;
        let second = &file[second_at..second_at + 100];
        assert_eq!(second, &content[CHUNK..]);
        let mut covered = Vec::new();
        covered.extend_from_slice(&header_crc.to_le_bytes());
        covered.extend_from_slice(&1u64.to_le_bytes());
        covered.extend_from_slice(second);
        assert_eq!(file[second_at + 100..], crc32c(&covered).to_le_bytes());
    }

    /// A directory that adds up the bytes written to its files and to the
    /// files of its subdirectories.
    struct Counting {
        inner: Arc<dyn Dir>,
        written: Arc<AtomicU64>,
    }

    impl Counting {
        fn file(&self, inner: Box<dyn File>) -> Box<dyn File> {
            Box::new(CountingFile {
                inner,
                written: self.written.clone(),
            })
        }
    }

    impl Dir for Counting {
        fn list(&self) -> io::Result<Vec<String>> {
            self.inner.list()
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn exists(&self, name: &str) -> io::Result<bool> {
            self.inner.exists(name)
        }

        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(self.file(self.inner.open(name)?))
        }

        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(self.file(self.inner.create(name)?))
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.inner.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }

        fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
            self.inner.link_into(name, subdir, to)
        }

        fn sync(&self) -> io::Result<()> {
            self.inner.sync()
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            Ok(Arc::new(Counting {
                inner: self.inner.subdir(name)?,
                written: self.written.clone(),
            }))
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
            self.inner.begin_prepare(name, len)
        }

        fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
            self.inner.lock(name)
        }

        fn lock_anywhere(
            &self,
            name: &str,
        ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
    }

    struct CountingFile {
        inner: Box<dyn File>,
        written: Arc<AtomicU64>,
    }

    impl File for CountingFile {
        fn len(&self) -> io::Result<u64> {
            self.inner.len()
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read_at(offset, buf)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.written.fetch_add(data.len() as u64, Ordering::SeqCst);
            self.inner.write_at(offset, data)
        }

        fn sync(&mut self) -> io::Result<()> {
            self.inner.sync()
        }

        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.inner.set_len(len)
        }

        fn begin_write_sync(&mut self, offset: u64, buf: zr_io::IoBuf) -> io::Result<()> {
            self.written.fetch_add(buf.len() as u64, Ordering::SeqCst);
            self.inner.begin_write_sync(offset, buf)
        }

        fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, io::Result<()>)> {
            self.inner.poll_write_sync()
        }
    }

    #[test]
    fn each_byte_of_a_blob_is_written_once() {
        let disk = disk();
        let written = Arc::new(AtomicU64::new(0));
        let dir = Arc::new(Counting {
            inner: disk.dir("b"),
            written: written.clone(),
        });
        let mut store = FileBlobStore::new(dir).unwrap();
        for len in [3 * CHUNK + 500, CHUNK, CHUNK - 1, 1, 0] {
            let content = pattern(len, len as u64);
            let before = written.load(Ordering::SeqCst);
            let blob = put(&mut store, &content);
            let bytes = written.load(Ordering::SeqCst) - before;
            assert_eq!(
                bytes,
                file_len(blob.len),
                "a blob of {len} bytes, whose file is {} bytes long, took {bytes} bytes of writes",
                file_len(blob.len)
            );
            assert_eq!(get(&store, &blob), content);
            assert_eq!(
                disk.read_file(&shard_path(&blob), &blob_name(&blob))
                    .map(|file| file.len() as u64),
                Some(file_len(blob.len))
            );
        }
    }

    /// A directory whose new files count how often they are read from,
    /// and change one bit of the next piece of content written to one of
    /// them while `garble` is set. The files a store creates are those of
    /// its writes in progress.
    struct Drafts {
        inner: Arc<dyn Dir>,
        reads: Arc<AtomicU64>,
        garble: Arc<AtomicBool>,
    }

    impl Drafts {
        fn over(inner: Arc<dyn Dir>) -> Drafts {
            Drafts {
                inner,
                reads: Arc::new(AtomicU64::new(0)),
                garble: Arc::new(AtomicBool::new(false)),
            }
        }
    }

    impl Dir for Drafts {
        fn list(&self) -> io::Result<Vec<String>> {
            self.inner.list()
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn exists(&self, name: &str) -> io::Result<bool> {
            self.inner.exists(name)
        }

        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.inner.open(name)
        }

        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            Ok(Box::new(Draft {
                inner: self.inner.create(name)?,
                reads: self.reads.clone(),
                garble: self.garble.clone(),
            }))
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.inner.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }

        fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
            self.inner.link_into(name, subdir, to)
        }

        fn sync(&self) -> io::Result<()> {
            self.inner.sync()
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            self.inner.subdir(name)
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
            self.inner.begin_prepare(name, len)
        }

        fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
            self.inner.lock(name)
        }

        fn lock_anywhere(
            &self,
            name: &str,
        ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
    }

    struct Draft {
        inner: Box<dyn File>,
        reads: Arc<AtomicU64>,
        garble: Arc<AtomicBool>,
    }

    impl File for Draft {
        fn len(&self) -> io::Result<u64> {
            self.inner.len()
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.read_at(offset, buf)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            // The content lies after the header, and is written before any
            // checksum.
            let content = offset >= HEADER as u64 && !data.is_empty();
            if content && self.garble.swap(false, Ordering::SeqCst) {
                let mut changed = data.to_vec();
                changed[0] ^= 0x04;
                return self.inner.write_at(offset, &changed);
            }
            self.inner.write_at(offset, data)
        }

        fn sync(&mut self) -> io::Result<()> {
            self.inner.sync()
        }

        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.inner.set_len(len)
        }

        fn begin_write_sync(&mut self, offset: u64, buf: zr_io::IoBuf) -> io::Result<()> {
            self.inner.begin_write_sync(offset, buf)
        }

        fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, io::Result<()>)> {
            self.inner.poll_write_sync()
        }
    }

    #[test]
    fn a_finish_that_does_not_read_back_writes_the_same_file_and_reads_nothing() {
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 7] {
            let content = pattern(len, len as u64 + 90);
            let chunks = chunk_count(len as u64);
            let mut files = Vec::new();
            let mut staged_files = Vec::new();
            for read_back in [true, false] {
                let what = format!("{len} bytes, read back {read_back}");
                let disk = disk();
                let drafts = Drafts::over(disk.dir("b"));
                let reads = drafts.reads.clone();
                let config = BlobConfig {
                    read_back,
                    ..BlobConfig::default()
                };
                let mut store = FileBlobStore::open(Arc::new(drafts), config).unwrap();

                // A finish that reads back reads each chunk once, whether
                // it stages the blob
                let other: Vec<u8> = content.iter().map(|byte| byte ^ 0x5a).collect();
                let staged = stage(&mut store, b"", &other, 77).unwrap();
                assert_eq!(staged, content_ref(&other), "{what}");
                let read = reads.load(Ordering::SeqCst);
                assert_eq!(read, if read_back { chunks } else { 0 }, "{what}");
                assert_eq!(get(&store, &staged), other, "{what}");
                staged_files.push(
                    disk.read_file("b", &staged_name(Timestamp(77), &staged))
                        .expect("the file of the staged blob"),
                );

                // or keeps it for good.
                let blob = put(&mut store, &content);
                assert_eq!(blob, content_ref(&content), "{what}");
                let read = reads.load(Ordering::SeqCst) - read;
                assert_eq!(read, if read_back { chunks } else { 0 }, "{what}");
                assert_eq!(get(&store, &blob), content, "{what}");
                files.push(
                    disk.read_file(&shard_path(&blob), &blob_name(&blob))
                        .expect("the file of the blob"),
                );
            }
            assert!(files[0] == files[1], "{len} bytes");
            assert_eq!(files[0].len() as u64, file_len(len as u64));
            assert!(staged_files[0] == staged_files[1], "{len} bytes, staged");
            assert_eq!(staged_files[0].len() as u64, file_len(len as u64));
        }
    }

    #[test]
    fn content_changed_on_its_way_into_the_file_fails_the_finish_that_reads_back() {
        let disk = disk();
        let drafts = Drafts::over(disk.dir("b"));
        let garble = drafts.garble.clone();
        let mut store = FileBlobStore::new(Arc::new(drafts)).unwrap();
        let content = pattern(2 * CHUNK + 30, 95);
        let blob = content_ref(&content);

        garble.store(true, Ordering::SeqCst);
        let id = store.begin().unwrap();
        store.write(id, &content).unwrap();
        assert!(!garble.load(Ordering::SeqCst), "a write was changed");
        match store.finish(id) {
            Err(StoreError::Corrupt(what)) => {
                assert!(what.contains("did not read back"), "{what}")
            }
            other => panic!("the finish returned {other:?}"),
        }
        // No name was given, and the file is gone.
        assert!(!store.contains(&blob).unwrap());
        assert_eq!(disk.read_file(&shard_path(&blob), &blob_name(&blob)), None);
        assert!(
            disk.dir("b")
                .list()
                .unwrap()
                .iter()
                .all(|name| !name.ends_with(".tmp"))
        );

        // The store goes on, and takes the content when it is given again.
        assert_eq!(put(&mut store, &content), blob);
        assert_eq!(get(&store, &blob), content);
    }

    #[test]
    fn without_reading_back_content_changed_on_its_way_into_the_file_is_found_when_read() {
        let disk = disk();
        let drafts = Drafts::over(disk.dir("b"));
        let garble = drafts.garble.clone();
        let config = BlobConfig {
            read_back: false,
            ..BlobConfig::default()
        };
        let mut store = FileBlobStore::open(Arc::new(drafts), config).unwrap();
        let content = pattern(2 * CHUNK + 30, 95);

        // The finish does not see it: the blob gets its name.
        garble.store(true, Ordering::SeqCst);
        let blob = put(&mut store, &content);
        assert!(!garble.load(Ordering::SeqCst), "a write was changed");
        assert_eq!(blob, content_ref(&content));
        assert!(store.contains(&blob).unwrap());

        // The checksum stored after the chunk is that of the bytes the
        // store was given, so the chunk that changed is never returned.
        let mut buf = [0u8; 16];
        match store.read(&blob, 0, &mut buf) {
            Err(StoreError::Corrupt(what)) => assert!(what.contains("chunk 0"), "{what}"),
            other => panic!("reading the changed chunk returned {other:?}"),
        }
        assert_eq!(store.read(&blob, CHUNK as u64, &mut buf).unwrap(), 16);
        assert_eq!(buf, content[CHUNK..CHUNK + 16]);

        // Storing the content again replaces the copy, as it replaces any
        // damaged one.
        assert_eq!(put(&mut store, &content), blob);
        assert_eq!(get(&store, &blob), content);
    }

    #[test]
    fn known_hashes_name_the_blobs() {
        let disk = disk();
        let mut store = FileBlobStore::new(disk.dir("b")).unwrap();
        let empty = put(&mut store, b"");
        assert_eq!(empty, BlobRef::from_hex(EMPTY, 0).unwrap());
        let abc = put(&mut store, b"abc");
        assert_eq!(abc, BlobRef::from_hex(ABC, 3).unwrap());
        assert!(disk.dir("b/e3").exists(&format!("{EMPTY}-0.blob")).unwrap());
        assert!(disk.dir("b/ba").exists(&format!("{ABC}-3.blob")).unwrap());
        assert_eq!(get(&store, &empty), b"");
        assert_eq!(get(&store, &abc), b"abc");
    }

    #[test]
    fn limits_are_enforced_without_stopping_the_store() {
        let disk = disk();
        let dir = disk.dir("b");
        let config = BlobConfig {
            max_blob: 10,
            max_open_writes: 2,
            ..BlobConfig::default()
        };
        let mut store = FileBlobStore::open(dir.clone(), config.clone()).unwrap();
        assert_eq!(store.config(), &config);
        let first = store.begin().unwrap();
        let second = store.begin().unwrap();
        assert!(matches!(store.begin(), Err(StoreError::Invalid(_))));
        assert_eq!(store.open_writes(), 2);
        store.write(first, b"12345").unwrap();
        store.write(first, b"67890").unwrap();
        store.write(first, b"").unwrap();
        store.write(second, b"123456").unwrap();
        assert!(matches!(
            store.write(second, b"78901"),
            Err(StoreError::Invalid(_))
        ));
        assert_eq!(store.open_writes(), 1, "the oversized write is abandoned");
        assert!(matches!(
            store.write(second, b"7"),
            Err(StoreError::Invalid(_))
        ));
        assert!(matches!(store.finish(second), Err(StoreError::Invalid(_))));
        assert!(!store.is_failed());
        let blob = store.finish(first).unwrap();
        assert_eq!(get(&store, &blob), b"1234567890");
        assert_eq!(dir.list().unwrap(), Vec::<String>::new());
        assert!(matches!(
            store.write(BlobWriteId(99), b"x"),
            Err(StoreError::Invalid(_))
        ));
        store.abort(BlobWriteId(99));
    }

    #[test]
    fn limits_a_store_cannot_work_with_are_refused() {
        let disk = disk();
        let too_large = BlobConfig {
            max_blob: MAX_BLOB_BYTES + 1,
            ..BlobConfig::default()
        };
        assert!(matches!(
            FileBlobStore::open(disk.dir("b"), too_large),
            Err(StoreError::Invalid(_))
        ));
        let no_writes = BlobConfig {
            max_open_writes: 0,
            ..BlobConfig::default()
        };
        assert!(matches!(
            FileBlobStore::open(disk.dir("b"), no_writes),
            Err(StoreError::Invalid(_))
        ));
        let no_reads = BlobConfig {
            max_open_reads: 0,
            ..BlobConfig::default()
        };
        assert!(matches!(
            FileBlobStore::open(disk.dir("b"), no_reads),
            Err(StoreError::Invalid(_))
        ));
        let defaults = BlobConfig::default();
        assert_eq!(defaults.max_blob, 64 * 1024 * 1024);
        assert_eq!(defaults.max_open_writes, 64);
        assert_eq!(defaults.max_open_reads, 4);
    }

    #[test]
    fn the_same_content_is_stored_once() {
        let disk = disk();
        let mut store = FileBlobStore::new(disk.dir("b")).unwrap();
        let content = pattern(100_000, 9);
        let blob = put(&mut store, &content);
        let syncs = disk.stats().syncs;
        assert_eq!(put(&mut store, &content), blob);
        assert_eq!(
            disk.stats().syncs,
            syncs,
            "the second copy is dropped, not written"
        );
        assert_eq!(get(&store, &blob), content);
    }

    #[test]
    fn a_damaged_blob_is_replaced_by_a_new_copy() {
        let disk = disk();
        let mut store = FileBlobStore::new(disk.dir("b")).unwrap();
        let content = pattern(150_000, 13);
        let blob = put(&mut store, &content);
        assert_eq!(get(&store, &blob), content);
        assert!(disk.corrupt(&shard_path(&blob), &blob_name(&blob), 70_000, 0x10));
        let mut buf = vec![0u8; 10];
        // The first chunk is in memory and still good; the second is damaged.
        assert!(matches!(
            store.read(&blob, 70_000, &mut buf),
            Err(StoreError::Corrupt(_))
        ));
        assert_eq!(put(&mut store, &content), blob);
        assert_eq!(get(&store, &blob), content);
        assert_eq!(store.read(&blob, 70_000, &mut buf).unwrap(), 10);
        assert_eq!(buf, content[70_000..70_010]);
    }

    #[test]
    fn reads_cross_chunks_and_stop_at_the_end() {
        let disk = disk();
        let mut store = FileBlobStore::new(disk.dir("b")).unwrap();
        let content = pattern(3 * CHUNK + 77, 17);
        let blob = put(&mut store, &content);
        let mut buf = vec![0u8; 2 * CHUNK + 10];
        let n = store.read(&blob, CHUNK as u64 - 5, &mut buf).unwrap();
        assert_eq!(n, buf.len());
        assert_eq!(buf, content[CHUNK - 5..3 * CHUNK + 5]);
        let n = store.read(&blob, 3 * CHUNK as u64, &mut buf).unwrap();
        assert_eq!(n, 77);
        assert_eq!(buf[..77], content[3 * CHUNK..]);
        assert_eq!(store.read(&blob, blob.len, &mut buf).unwrap(), 0);
        assert_eq!(store.read(&blob, u64::MAX, &mut buf).unwrap(), 0);
        assert_eq!(store.read(&blob, 0, &mut []).unwrap(), 0);
    }

    #[test]
    fn a_blob_that_was_never_stored_is_not_found() {
        let disk = disk();
        let mut store = FileBlobStore::new(disk.dir("b")).unwrap();
        put(&mut store, b"something");
        let missing = BlobRef {
            hash: [7; 32],
            len: 5,
        };
        let huge = BlobRef {
            hash: [7; 32],
            len: u64::MAX,
        };
        for blob in [missing, huge] {
            assert!(!store.contains(&blob).unwrap());
            assert!(matches!(
                store.read(&blob, 0, &mut [0u8; 4]),
                Err(StoreError::NotFound)
            ));
        }
    }

    #[test]
    fn an_aborted_write_leaves_no_file() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let id = store.begin().unwrap();
        store.write(id, b"abc").unwrap();
        assert_eq!(dir.list().unwrap(), vec![write_name(1)]);
        store.abort(id);
        assert_eq!(dir.list().unwrap(), Vec::<String>::new());
        assert!(!store.contains(&BlobRef::from_hex(ABC, 3).unwrap()).unwrap());
        assert_eq!(store.open_writes(), 0);
    }

    #[test]
    fn opening_removes_temporary_files_and_keeps_blobs() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let blob = put(&mut store, b"kept");
        let id = store.begin().unwrap();
        store.write(id, b"left behind").unwrap();
        // As a process that was killed leaves it: a handle that is dropped
        // removes what it was writing.
        std::mem::forget(store);
        drop(disk.dir("b/3c").create(INCOMING).unwrap());
        drop(dir.create("unrelated.txt").unwrap());
        let before = disk.stats().dir_syncs;
        let store = FileBlobStore::new(dir.clone()).unwrap();
        assert_eq!(dir.list().unwrap(), vec!["unrelated.txt".to_string()]);
        assert!(!disk.dir("b/3c").exists(INCOMING).unwrap());
        assert_eq!(get(&store, &blob), b"kept");
        assert_eq!(
            disk.stats().dir_syncs - before,
            257,
            "a write left behind means every subdirectory is synced"
        );
        drop(store);
        let before = disk.stats().dir_syncs;
        FileBlobStore::new(dir).unwrap();
        assert_eq!(
            disk.stats().dir_syncs - before,
            1,
            "nothing left behind means only the store's directory is synced"
        );
    }

    #[test]
    fn a_worker_that_panics_during_a_store_leaves_no_temporary_file() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let mut worker = store.handle().unwrap();
        let died = std::thread::spawn(move || {
            let id = worker.begin().unwrap();
            worker.write(id, &pattern(100_000, 41)).unwrap();
            if worker.open_writes() == 1 {
                // The worker dies here, with the blob half stored.
                std::panic::resume_unwind(Box::new("the worker failed"));
            }
        })
        .join();
        assert!(died.is_err());
        assert_eq!(store.open_writes(), 0);
        store.sweep(Timestamp(0), 16).unwrap();
        assert_eq!(
            dir.list().unwrap(),
            Vec::<String>::new(),
            "what the worker was writing is gone after one sweep"
        );
        let blob = put(&mut store, b"the store carries on");
        assert_eq!(get(&store, &blob), b"the store carries on");
    }

    #[test]
    fn a_dropped_handle_removes_its_own_writes_and_no_others() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut first = FileBlobStore::new(dir.clone()).unwrap();
        let mut second = first.handle().unwrap();
        let mine = first.begin().unwrap();
        first.write(mine, b"mine").unwrap();
        let theirs = second.begin().unwrap();
        second.write(theirs, &pattern(70_000, 43)).unwrap();
        let also_theirs = second.begin().unwrap();
        let syncs = disk.stats();
        drop(second);
        assert_eq!(dir.list().unwrap(), vec![write_name(mine.0)]);
        assert_eq!(disk.stats(), syncs, "a drop syncs nothing");
        assert_eq!(first.open_writes(), 1);
        assert_ne!(theirs, also_theirs);
        let blob = first.finish(mine).unwrap();
        assert_eq!(get(&first, &blob), b"mine");
        assert_eq!(dir.list().unwrap(), Vec::<String>::new());
    }

    #[test]
    fn a_handle_dropped_after_the_store_stopped_leaves_the_disk_alone() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut first = FileBlobStore::new(dir.clone()).unwrap();
        let mut second = first.handle().unwrap();
        let waiting = second.begin().unwrap();
        second.write(waiting, b"never finished").unwrap();
        let id = first.begin().unwrap();
        first.write(id, b"lost").unwrap();
        disk.fail_next_syncs(1);
        assert!(matches!(first.finish(id), Err(StoreError::Io(_))));
        assert!(second.is_failed());
        let mut left = dir.list().unwrap();
        left.sort();
        assert_eq!(left, vec![write_name(waiting.0), write_name(id.0)]);
        drop(second);
        drop(first);
        let mut after = dir.list().unwrap();
        after.sort();
        assert_eq!(
            after, left,
            "the files of a stopped store stay for the next opening to see"
        );
        let store = FileBlobStore::new(dir.clone()).unwrap();
        assert_eq!(dir.list().unwrap(), Vec::<String>::new());
        assert_eq!(store.open_writes(), 0);
    }

    /// A directory whose `remove` fails while `stuck` is set, and that
    /// counts how often it is listed, how many files are opened in it and
    /// in its subdirectories and how often they are read from, and how
    /// often its subdirectories are synced. With a gate, every sync of a
    /// subdirectory waits there to be told how it ends.
    #[derive(Clone)]
    struct Watched {
        inner: Arc<dyn Dir>,
        stuck: Arc<AtomicBool>,
        lists: Arc<AtomicU64>,
        opens: Arc<AtomicU64>,
        reads: Arc<AtomicU64>,
        /// Whether this is one of the subdirectories.
        below: bool,
        syncs_below: Arc<AtomicU64>,
        gate: Option<Arc<Gate>>,
    }

    impl Watched {
        fn over(inner: Arc<dyn Dir>) -> Watched {
            Watched {
                inner,
                stuck: Arc::new(AtomicBool::new(false)),
                lists: Arc::new(AtomicU64::new(0)),
                opens: Arc::new(AtomicU64::new(0)),
                reads: Arc::new(AtomicU64::new(0)),
                below: false,
                syncs_below: Arc::new(AtomicU64::new(0)),
                gate: None,
            }
        }

        /// Over `inner`, with a gate, and the test's end of the gate.
        fn gated(inner: Arc<dyn Dir>) -> (Watched, Gatekeeper) {
            let (arrive, arrived) = mpsc::channel();
            let (verdicts, verdict) = mpsc::channel();
            let mut watched = Watched::over(inner);
            watched.gate = Some(Arc::new(Gate {
                arrive: Mutex::new(arrive),
                verdict: Mutex::new(verdict),
            }));
            let keeper = Gatekeeper {
                arrived,
                verdicts,
                syncs: watched.syncs_below.clone(),
            };
            (watched, keeper)
        }
    }

    /// How a sync that waits at a [`Gate`] ends.
    enum Verdict {
        /// The directory is synced.
        Pass,
        /// The sync fails, and the directory is not synced.
        Fail,
        /// The thread that asked for the sync panics.
        Panic,
    }

    /// Where the syncs of the subdirectories wait to be told how they end.
    struct Gate {
        arrive: Mutex<mpsc::Sender<()>>,
        verdict: Mutex<mpsc::Receiver<Verdict>>,
    }

    /// The test's end of a [`Gate`].
    struct Gatekeeper {
        arrived: mpsc::Receiver<()>,
        verdicts: mpsc::Sender<Verdict>,
        syncs: Arc<AtomicU64>,
    }

    impl Gatekeeper {
        /// Waits for a sync to arrive at the gate.
        fn arrival(&self) {
            self.arrived
                .recv_timeout(WAIT)
                .expect("a sync of a subdirectory arrives");
        }

        /// Whether a sync arrives at the gate soon.
        fn arrives_soon(&self) -> bool {
            self.arrived.recv_timeout(SOON).is_ok()
        }

        /// Tells the sync that waits at the gate, or the next to arrive,
        /// how it ends.
        fn end(&self, verdict: Verdict) {
            self.verdicts.send(verdict).expect("the gate is there");
        }

        /// How many syncs of a subdirectory have been asked for.
        fn syncs(&self) -> u64 {
            self.syncs.load(Ordering::SeqCst)
        }
    }

    struct WatchedFile {
        inner: Box<dyn File>,
        reads: Arc<AtomicU64>,
    }

    impl File for WatchedFile {
        fn len(&self) -> io::Result<u64> {
            self.inner.len()
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.read_at(offset, buf)
        }

        fn write_at(&mut self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.inner.write_at(offset, data)
        }

        fn sync(&mut self) -> io::Result<()> {
            self.inner.sync()
        }

        fn set_len(&mut self, len: u64) -> io::Result<()> {
            self.inner.set_len(len)
        }

        fn begin_write_sync(&mut self, offset: u64, buf: zr_io::IoBuf) -> io::Result<()> {
            self.inner.begin_write_sync(offset, buf)
        }

        fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, io::Result<()>)> {
            self.inner.poll_write_sync()
        }
    }

    impl Dir for Watched {
        fn list(&self) -> io::Result<Vec<String>> {
            self.lists.fetch_add(1, Ordering::SeqCst);
            self.inner.list()
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn exists(&self, name: &str) -> io::Result<bool> {
            self.inner.exists(name)
        }

        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            let inner = self.inner.open(name)?;
            self.opens.fetch_add(1, Ordering::SeqCst);
            Ok(Box::new(WatchedFile {
                inner,
                reads: self.reads.clone(),
            }))
        }

        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.inner.create(name)
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            if self.stuck.load(Ordering::SeqCst) {
                return Err(io::Error::other("the file cannot be removed now"));
            }
            self.inner.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }

        fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
            self.inner.link_into(name, subdir, to)
        }

        fn sync(&self) -> io::Result<()> {
            if self.below {
                self.syncs_below.fetch_add(1, Ordering::SeqCst);
                if let Some(gate) = &self.gate {
                    gate.arrive
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .send(())
                        .expect("the test is there");
                    let told = gate
                        .verdict
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .recv()
                        .expect("the test says how the sync ends");
                    match told {
                        Verdict::Pass => {}
                        Verdict::Fail => {
                            return Err(io::Error::other("the directory could not be synced"));
                        }
                        // Without the message a panic prints.
                        Verdict::Panic => std::panic::resume_unwind(Box::new(
                            "the thread died in the sync of the directory",
                        )),
                    }
                }
            }
            self.inner.sync()
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            Ok(Arc::new(Watched {
                inner: self.inner.subdir(name)?,
                below: true,
                ..self.clone()
            }))
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
            self.inner.begin_prepare(name, len)
        }

        fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
            self.inner.lock(name)
        }

        fn lock_anywhere(
            &self,
            name: &str,
        ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
    }

    #[test]
    fn the_hash_is_worked_out_once_for_each_file_a_handle_opens() {
        let disk = disk();
        let watched = Watched::over(disk.dir("b"));
        let reads = watched.reads.clone();
        let count = || reads.load(Ordering::SeqCst);
        let config = BlobConfig {
            verify_on_read: true,
            max_open_reads: 1,
            ..BlobConfig::default()
        };
        let mut store = FileBlobStore::open(Arc::new(watched), config).unwrap();
        let content = pattern(5 * CHUNK + 100, 53);
        let blob = put(&mut store, &content);
        let small = put(&mut store, b"in one chunk");
        let mut buf = [0u8; 10];

        // Asking whether the blob is held reads its header and no more.
        let before = count();
        assert!(store.contains(&blob).unwrap());
        assert_eq!(count() - before, 1);

        // The first read goes through all six chunks, and then reads the
        // one it was asked for.
        let before = count();
        assert_eq!(store.read(&blob, 0, &mut buf).unwrap(), 10);
        assert_eq!(buf, content[..10]);
        assert_eq!(count() - before, 6 + 1);

        // Later reads through the same open file read the chunk they are
        // asked for, once.
        let before = count();
        for chunk in (0..6).rev() {
            let at = chunk * CHUNK + 50;
            assert_eq!(store.read(&blob, at as u64, &mut buf).unwrap(), 10);
            assert_eq!(buf, content[at..at + 10]);
            assert_eq!(store.read(&blob, at as u64 + 10, &mut buf).unwrap(), 10);
        }
        assert_eq!(count() - before, 6);

        // A blob of one chunk is read once, header apart: the chunk that was
        // hashed is the one returned.
        let before = count();
        assert_eq!(get(&store, &small), b"in one chunk");
        assert_eq!(count() - before, 1 + 1);

        // Coming back to the first blob opens its file again, and the hash
        // is worked out again.
        let before = count();
        assert_eq!(store.read(&blob, 0, &mut buf).unwrap(), 10);
        assert_eq!(count() - before, 1 + 6 + 1);
    }

    #[test]
    fn a_handle_keeps_open_the_files_it_read_last() {
        let disk = disk();
        let watched = Watched::over(disk.dir("b"));
        let (opens, reads) = (watched.opens.clone(), watched.reads.clone());
        let opened = || opens.load(Ordering::SeqCst);
        let config = BlobConfig {
            max_open_reads: 2,
            ..BlobConfig::default()
        };
        let mut store = FileBlobStore::open(Arc::new(watched), config).unwrap();
        let contents: Vec<Vec<u8>> = (0..3)
            .map(|i| pattern(CHUNK + 1000 + i, 60 + i as u64))
            .collect();
        let blobs: Vec<BlobRef> = contents
            .iter()
            .map(|content| put(&mut store, content))
            .collect();
        let check = |store: &FileBlobStore, i: usize| {
            let mut buf = [0u8; 16];
            let at = CHUNK + 100;
            assert_eq!(store.read(&blobs[i], at as u64, &mut buf).unwrap(), 16);
            assert_eq!(buf, contents[i][at..at + 16]);
        };

        // Two blobs read in turn are opened once each, and each keeps its
        // last chunk in memory: nothing more is read.
        let before = opened();
        check(&store, 0);
        check(&store, 1);
        assert_eq!(opened() - before, 2);
        let read = reads.load(Ordering::SeqCst);
        for _ in 0..5 {
            check(&store, 0);
            assert!(store.contains(&blobs[1]).unwrap());
            check(&store, 1);
        }
        assert_eq!(opened() - before, 2);
        assert_eq!(reads.load(Ordering::SeqCst), read);

        // A third takes the place of the one used longest ago, the first.
        check(&store, 2);
        assert_eq!(opened() - before, 3);
        check(&store, 1);
        assert_eq!(opened() - before, 3, "the second stayed open");
        check(&store, 0);
        assert_eq!(opened() - before, 4, "the first was closed for the third");
        check(&store, 1);
        assert_eq!(
            opened() - before,
            4,
            "the second stayed open: the third was closed for the first"
        );
        check(&store, 2);
        assert_eq!(opened() - before, 5);

        // A blob that is not there closes none of them.
        let missing = content_ref(b"never stored");
        let before = opened();
        assert!(!store.contains(&missing).unwrap());
        let mut buf = [0u8; 4];
        assert!(matches!(
            store.read(&missing, 0, &mut buf),
            Err(StoreError::NotFound)
        ));
        check(&store, 1);
        check(&store, 2);
        assert_eq!(opened() - before, 0);

        // Once a file has been replaced, any of them may be the one, so
        // each is opened again when it is next read.
        assert!(disk.corrupt(&shard_path(&blobs[0]), &blob_name(&blobs[0]), 60_000, 0x10));
        assert_eq!(put(&mut store, &contents[0]), blobs[0]);
        let before = opened();
        check(&store, 1);
        check(&store, 2);
        assert_eq!(opened() - before, 2);
        check(&store, 1);
        check(&store, 2);
        assert_eq!(opened() - before, 2);
        check(&store, 0);
    }

    #[test]
    fn a_file_a_handle_keeps_open_is_hashed_once() {
        let disk = disk();
        let watched = Watched::over(disk.dir("b"));
        let reads = watched.reads.clone();
        let count = || reads.load(Ordering::SeqCst);
        let config = BlobConfig {
            verify_on_read: true,
            ..BlobConfig::default()
        };
        let mut store = FileBlobStore::open(Arc::new(watched), config).unwrap();
        let contents: Vec<Vec<u8>> = (0..4)
            .map(|i| pattern(2 * CHUNK + 50 + i, 70 + i as u64))
            .collect();
        let blobs: Vec<BlobRef> = contents
            .iter()
            .map(|content| put(&mut store, content))
            .collect();
        let mut buf = [0u8; 8];

        // The first read of each reads its header, hashes its three chunks
        // and reads the one asked for.
        let before = count();
        for (content, blob) in contents.iter().zip(&blobs) {
            assert_eq!(store.read(blob, 0, &mut buf).unwrap(), 8);
            assert_eq!(buf, content[..8]);
        }
        assert_eq!(count() - before, 4 * (1 + 3 + 1));

        // Coming back to each of the four, none is opened or hashed again.
        let before = count();
        for _ in 0..3 {
            for (content, blob) in contents.iter().zip(&blobs) {
                assert_eq!(store.read(blob, 3, &mut buf).unwrap(), 8);
                assert_eq!(buf, content[3..11]);
            }
        }
        assert_eq!(count() - before, 0);
    }

    #[test]
    fn a_sweep_removes_the_files_no_handle_could_remove() {
        let disk = disk();
        let watched = Watched::over(disk.dir("b"));
        let stuck = watched.stuck.clone();
        let lists = watched.lists.clone();
        let dir: Arc<dyn Dir> = Arc::new(watched);
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let mut worker = store.handle().unwrap();
        let listed = lists.load(Ordering::SeqCst);
        assert_eq!(store.sweep(Timestamp(0), 16).unwrap(), 0);
        assert_eq!(
            lists.load(Ordering::SeqCst),
            listed,
            "a sweep does not list the directory while nothing was left behind"
        );

        // Three writes are given up while their files cannot be removed: one
        // by a drop, one by an abort, one by a finish of content the store
        // holds already.
        let held = put(&mut store, b"held already");
        let dropped = worker.begin().unwrap();
        worker.write(dropped, &pattern(70_000, 47)).unwrap();
        let aborted = store.begin().unwrap();
        store.write(aborted, b"given up").unwrap();
        let again = store.begin().unwrap();
        store.write(again, b"held already").unwrap();
        stuck.store(true, Ordering::SeqCst);
        drop(worker);
        store.abort(aborted);
        assert_eq!(store.finish(again).unwrap(), held);
        assert!(!store.is_failed());
        assert_eq!(store.open_writes(), 0);
        let mut left = dir.list().unwrap();
        left.sort();
        assert_eq!(
            left,
            vec![
                write_name(dropped.0),
                write_name(aborted.0),
                write_name(again.0)
            ]
        );

        // A sweep that still cannot remove them leaves them for the next.
        assert_eq!(store.sweep(Timestamp(0), 16).unwrap(), 0);
        let mut still = dir.list().unwrap();
        still.sort();
        assert_eq!(still, left);

        // A write in progress is not one of them, and neither is any other
        // file.
        stuck.store(false, Ordering::SeqCst);
        let live = store.begin().unwrap();
        store.write(live, b"still being written").unwrap();
        drop(dir.create("unrelated.txt").unwrap());
        assert_eq!(store.sweep(Timestamp(0), 2).unwrap(), 0);
        assert_eq!(
            dir.list().unwrap().len(),
            3,
            "a sweep removes no more of them than it was asked to"
        );
        assert_eq!(store.sweep(Timestamp(0), 2).unwrap(), 0);
        let mut after = dir.list().unwrap();
        after.sort();
        assert_eq!(after, vec!["unrelated.txt".to_string(), write_name(live.0)]);
        let listed = lists.load(Ordering::SeqCst);
        assert_eq!(store.sweep(Timestamp(0), 2).unwrap(), 0);
        assert_eq!(
            lists.load(Ordering::SeqCst),
            listed,
            "nothing is left, so the next sweep does not look"
        );
        let blob = store.finish(live).unwrap();
        assert_eq!(get(&store, &blob), b"still being written");
        assert_eq!(get(&store, &held), b"held already");
    }

    #[test]
    fn a_failed_finish_stops_the_store() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let kept = put(&mut store, b"kept");
        let id = store.begin().unwrap();
        store.write(id, b"lost").unwrap();
        let other = store.begin().unwrap();
        disk.fail_next_syncs(1);
        assert!(matches!(store.finish(id), Err(StoreError::Io(_))));
        assert!(store.is_failed());
        let before = disk.stats();
        assert!(matches!(store.begin(), Err(StoreError::Io(_))));
        assert!(matches!(store.write(other, b"x"), Err(StoreError::Io(_))));
        assert!(matches!(store.finish(other), Err(StoreError::Io(_))));
        assert!(matches!(store.contains(&kept), Err(StoreError::Io(_))));
        store.abort(other);
        assert_eq!(
            disk.stats(),
            before,
            "a stopped store leaves the disk alone"
        );
        assert_eq!(get(&store, &kept), b"kept", "reads still work");
        drop(store);
        let store = FileBlobStore::new(dir).unwrap();
        assert!(store.contains(&kept).unwrap());
        assert_eq!(get(&store, &kept), b"kept");
    }

    #[test]
    fn gathered_bytes_that_changed_are_not_published() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let content = pattern(1000, 23);
        let id = store.begin().unwrap();
        store.write(id, &content).unwrap();
        assert!(disk.corrupt("b", &write_name(id.0), 500, 0x01));
        assert!(matches!(store.finish(id), Err(StoreError::Corrupt(_))));
        assert!(!store.is_failed());
        assert_eq!(dir.list().unwrap(), Vec::<String>::new());
        // The store carries on, and the same content can be stored after all.
        let blob = put(&mut store, &content);
        assert_eq!(get(&store, &blob), content);
        assert!(!disk.dir(&shard_path(&blob)).exists(INCOMING).unwrap());
    }

    #[test]
    fn a_store_gives_as_many_handles_as_writes_it_allows_at_once() {
        let disk = disk();
        let config = BlobConfig {
            max_blob: 1 << 20,
            max_open_writes: 3,
            ..BlobConfig::default()
        };
        let store = FileBlobStore::open(disk.dir("b"), config).unwrap();
        let second = store.handle().expect("a second handle");
        let third = second.handle().expect("a third handle");
        assert!(
            store.handle().is_none(),
            "three handles for three writes at once"
        );
        assert!(third.share().is_none());
        drop(second);
        assert!(
            third.share().is_some(),
            "a dropped handle makes room for another"
        );
    }

    #[test]
    fn handles_share_the_blobs_the_numbering_and_the_limit() {
        let disk = disk();
        let dir = disk.dir("b");
        let config = BlobConfig {
            max_blob: 1 << 20,
            max_open_writes: 2,
            ..BlobConfig::default()
        };
        let mut first = FileBlobStore::open(dir.clone(), config).unwrap();
        let mut second = first.handle().unwrap();
        let shared = put(&mut first, b"shared");
        assert!(second.contains(&shared).unwrap());
        assert_eq!(get(&second, &shared), b"shared");
        let mine = first.begin().unwrap();
        let theirs = second.begin().unwrap();
        assert_ne!(mine, theirs);
        assert_eq!(second.open_writes(), 2);
        assert!(
            matches!(first.begin(), Err(StoreError::Invalid(_))),
            "the limit counts the writes of every handle"
        );
        assert!(
            matches!(second.write(mine, b"x"), Err(StoreError::Invalid(_))),
            "a write belongs to the handle that began it"
        );
        assert!(matches!(second.finish(mine), Err(StoreError::Invalid(_))));
        second.abort(mine);
        second.write(theirs, b"left behind").unwrap();
        drop(second);
        assert_eq!(
            first.open_writes(),
            1,
            "a dropped handle gives up the places of its writes"
        );
        first.write(mine, b"mine").unwrap();
        let blob = first.finish(mine).unwrap();
        assert_eq!(get(&first, &blob), b"mine");
        assert_eq!(
            dir.list().unwrap(),
            Vec::<String>::new(),
            "what a dropped handle was writing is removed when it is dropped"
        );
        drop(first);
        let store = FileBlobStore::new(dir.clone()).unwrap();
        assert_eq!(dir.list().unwrap(), Vec::<String>::new());
        assert_eq!(get(&store, &shared), b"shared");
    }

    #[test]
    fn a_failure_on_one_handle_stops_every_handle() {
        let disk = disk();
        let mut first = FileBlobStore::new(disk.dir("b")).unwrap();
        let mut second = first.handle().unwrap();
        let kept = put(&mut second, b"kept");
        assert!(first.contains(&kept).unwrap());
        let other = second.begin().unwrap();
        let id = first.begin().unwrap();
        first.write(id, b"lost").unwrap();
        disk.fail_next_syncs(1);
        assert!(matches!(first.finish(id), Err(StoreError::Io(_))));
        assert!(second.is_failed());
        let before = disk.stats();
        assert!(matches!(second.begin(), Err(StoreError::Io(_))));
        assert!(matches!(second.write(other, b"x"), Err(StoreError::Io(_))));
        assert!(matches!(second.finish(other), Err(StoreError::Io(_))));
        assert!(matches!(second.contains(&kept), Err(StoreError::Io(_))));
        assert!(
            matches!(first.contains(&kept), Err(StoreError::Io(_))),
            "nor for a blob the handle has open"
        );
        second.abort(other);
        let mut third = second.handle().expect("a third handle");
        assert!(
            matches!(third.begin(), Err(StoreError::Io(_))),
            "a new handle onto a stopped store is stopped too"
        );
        assert_eq!(
            disk.stats(),
            before,
            "a stopped store leaves the disk alone, on every handle"
        );
        assert_eq!(get(&second, &kept), b"kept", "reads still work");
        assert_eq!(get(&third, &kept), b"kept", "reads still work");
    }

    #[test]
    fn a_handle_reads_the_copy_another_handle_put_in_place_of_a_damaged_one() {
        let disk = disk();
        let mut first = FileBlobStore::new(disk.dir("b")).unwrap();
        let second = first.handle().unwrap();
        let content = pattern(150_000, 14);
        let blob = put(&mut first, &content);
        assert_eq!(get(&second, &blob), content);
        assert!(disk.corrupt(&shard_path(&blob), &blob_name(&blob), 70_000, 0x10));
        let mut buf = vec![0u8; 10];
        assert!(matches!(
            second.read(&blob, 70_000, &mut buf),
            Err(StoreError::Corrupt(_))
        ));
        assert_eq!(put(&mut first, &content), blob);
        assert_eq!(
            second.read(&blob, 70_000, &mut buf).unwrap(),
            10,
            "the handle that kept the damaged copy open opens the new one"
        );
        assert_eq!(buf, content[70_000..70_010]);
    }

    fn content_ref(content: &[u8]) -> BlobRef {
        BlobRef {
            hash: Sha256::digest(content).into(),
            len: content.len() as u64,
        }
    }

    fn stage(
        store: &mut FileBlobStore,
        tenant: &[u8],
        content: &[u8],
        expires: u64,
    ) -> Result<BlobRef, StoreError> {
        let id = store.begin_for(tenant)?;
        for piece in content.chunks(10_000) {
            store.write(id, piece)?;
        }
        store.finish_staged(id, Timestamp(expires))
    }

    fn put_for(store: &mut FileBlobStore, tenant: &[u8], content: &[u8]) -> BlobRef {
        let id = store.begin_for(tenant).unwrap();
        for piece in content.chunks(10_000) {
            store.write(id, piece).unwrap();
        }
        store.finish(id).unwrap()
    }

    fn get_for(
        store: &FileBlobStore,
        tenant: &[u8],
        blob: &BlobRef,
    ) -> Result<Vec<u8>, StoreError> {
        let mut out = vec![0u8; blob.len as usize + 10];
        let n = store.read_for(tenant, blob, 0, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    fn pin_all(store: &mut FileBlobStore, blobs: &[BlobRef]) -> Vec<BlobPin> {
        let mut out = Vec::new();
        store.pin(blobs, &mut out).unwrap();
        out
    }

    fn sorted(mut names: Vec<String>) -> Vec<String> {
        names.sort();
        names
    }

    /// How long a test waits for what must happen.
    const WAIT: Duration = Duration::from_secs(30);
    /// How long a test waits to see that something has not happened yet.
    const SOON: Duration = Duration::from_millis(200);

    /// Runs `f` on another thread, and gives where its result arrives.
    fn on_a_thread<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> mpsc::Receiver<T> {
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = done.send(f());
        });
        result
    }

    /// Stores `content` through a new handle onto `store`, on another
    /// thread.
    fn store_on_a_thread(
        store: &FileBlobStore,
        content: &[u8],
    ) -> mpsc::Receiver<Result<BlobRef, StoreError>> {
        let mut handle = store.handle().expect("a handle");
        let content = content.to_vec();
        on_a_thread(move || {
            let id = handle.begin()?;
            handle.write(id, &content)?;
            handle.finish(id)
        })
    }

    /// Asks a new handle onto `store`, on another thread, whether the store
    /// holds `blob`.
    fn ask_on_a_thread(
        store: &FileBlobStore,
        blob: &BlobRef,
    ) -> mpsc::Receiver<Result<bool, StoreError>> {
        let handle = store.handle().expect("a handle");
        let blob = *blob;
        on_a_thread(move || handle.contains(&blob))
    }

    /// Whether nothing has arrived yet where the result of a thread will.
    fn still_waiting<T>(result: &mpsc::Receiver<T>) -> bool {
        matches!(
            result.recv_timeout(SOON),
            Err(mpsc::RecvTimeoutError::Timeout)
        )
    }

    /// Waits until `f` holds.
    fn eventually(what: &str, f: impl Fn() -> bool) {
        let start = Instant::now();
        while !f() {
            assert!(start.elapsed() < WAIT, "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// `count` contents whose blobs fall in one subdirectory, each with the
    /// name of its blob.
    fn in_one_subdirectory(count: usize) -> Vec<(Vec<u8>, BlobRef)> {
        let mut found: Vec<(Vec<u8>, BlobRef)> = Vec::new();
        for i in 0u32.. {
            let content = format!("content number {i}").into_bytes();
            let blob = content_ref(&content);
            if found
                .first()
                .is_none_or(|(_, first)| first.hash[0] == blob.hash[0])
            {
                found.push((content, blob));
                if found.len() == count {
                    break;
                }
            }
        }
        found
    }

    /// A store on a new disk whose subdirectories are synced through a
    /// gate.
    fn gated() -> (SimDisk, FileBlobStore, Gatekeeper) {
        let disk = disk();
        let (watched, gate) = Watched::gated(disk.dir("b"));
        let store = FileBlobStore::new(Arc::new(watched)).unwrap();
        (disk, store, gate)
    }

    #[test]
    fn blobs_are_looked_up_and_stored_while_another_name_in_their_subdirectory_is_synced() {
        let (disk, mut store, gate) = gated();
        let blobs = in_one_subdirectory(3);
        let (first, second, third) = (&blobs[0], &blobs[1], &blobs[2]);
        let shard = disk.dir(&shard_path(&first.1));

        gate.end(Verdict::Pass);
        assert_eq!(put(&mut store, &first.0), first.1);
        gate.arrival();

        // The second blob has its name, and the sync of the subdirectory
        // is held up.
        let storing = store_on_a_thread(&store, &second.0);
        gate.arrival();
        assert!(shard.exists(&blob_name(&second.1)).unwrap());

        // Meanwhile the first blob is found and read.
        let reader = store.handle().unwrap();
        let blob = first.1;
        let read = on_a_thread(move || (reader.contains(&blob).unwrap(), get(&reader, &blob)));
        assert_eq!(
            read.recv_timeout(WAIT)
                .expect("a blob is looked up while another name is synced"),
            (true, first.0.clone())
        );

        // A third blob is given its name, and waits for a sync of its own.
        let also_storing = store_on_a_thread(&store, &third.0);
        eventually("a name is given while another name is synced", || {
            shard.exists(&blob_name(&third.1)).unwrap()
        });

        // The second blob is not found before its sync has ended, by a
        // handle that asks for it or by one that stores it again.
        let asking = ask_on_a_thread(&store, &second.1);
        let again = store_on_a_thread(&store, &second.0);
        assert!(
            still_waiting(&asking),
            "a name is not found before its sync has ended"
        );
        assert!(still_waiting(&again));
        assert!(still_waiting(&storing));
        assert!(still_waiting(&also_storing));
        assert_eq!(disk.durable_names(&shard_path(&first.1)).len(), 1);

        gate.end(Verdict::Pass);
        assert_eq!(storing.recv_timeout(WAIT).unwrap().unwrap(), second.1);
        assert!(asking.recv_timeout(WAIT).unwrap().unwrap());
        assert_eq!(again.recv_timeout(WAIT).unwrap().unwrap(), second.1);

        // The third name was given after that sync began, so it is synced
        // again before the blob is reported.
        gate.arrival();
        assert!(still_waiting(&also_storing));
        gate.end(Verdict::Pass);
        assert_eq!(also_storing.recv_timeout(WAIT).unwrap().unwrap(), third.1);
        assert_eq!(gate.syncs(), 3);
        assert!(!gate.arrives_soon());
        for (content, blob) in &blobs {
            assert_eq!(get(&store, blob), *content);
        }
        let mut left = disk.dir("b").list().unwrap();
        left.retain(|name| is_write_name(name));
        assert_eq!(left, Vec::<String>::new());
    }

    #[test]
    fn finishes_that_wait_for_a_sync_of_their_subdirectory_share_the_next_one() {
        let (disk, store, gate) = gated();
        let blobs = in_one_subdirectory(3);
        let path = shard_path(&blobs[0].1);
        let shard = disk.dir(&path);

        let first = store_on_a_thread(&store, &blobs[0].0);
        gate.arrival();
        let second = store_on_a_thread(&store, &blobs[1].0);
        let third = store_on_a_thread(&store, &blobs[2].0);
        eventually("two names are given while another is synced", || {
            shard.exists(&blob_name(&blobs[1].1)).unwrap()
                && shard.exists(&blob_name(&blobs[2].1)).unwrap()
        });
        assert_eq!(disk.durable_names(&path), Vec::<String>::new());

        gate.end(Verdict::Pass);
        assert_eq!(first.recv_timeout(WAIT).unwrap().unwrap(), blobs[0].1);

        // One sync, begun after both names were given, covers both.
        gate.arrival();
        assert!(still_waiting(&second));
        assert!(still_waiting(&third));
        gate.end(Verdict::Pass);
        assert_eq!(second.recv_timeout(WAIT).unwrap().unwrap(), blobs[1].1);
        assert_eq!(third.recv_timeout(WAIT).unwrap().unwrap(), blobs[2].1);
        assert_eq!(
            gate.syncs(),
            2,
            "the subdirectory is synced twice for three names"
        );
        assert!(!gate.arrives_soon());
        let mut durable = disk.durable_names(&path);
        durable.sort();
        let mut names: Vec<String> = blobs.iter().map(|(_, blob)| blob_name(blob)).collect();
        names.sort();
        assert_eq!(durable, names, "each name was durable when it was reported");

        // And they are there after a crash.
        drop(store);
        disk.crash();
        let store = FileBlobStore::new(disk.dir("b")).unwrap();
        for (content, blob) in &blobs {
            assert!(store.contains(blob).unwrap());
            assert_eq!(get(&store, blob), *content);
        }
    }

    #[test]
    fn a_finish_does_not_trust_a_sync_that_follows_one_that_failed() {
        let (disk, mut store, gate) = gated();
        let blobs = in_one_subdirectory(2);
        let path = shard_path(&blobs[0].1);
        let shard = disk.dir(&path);

        let first = store_on_a_thread(&store, &blobs[0].0);
        gate.arrival();
        let second = store_on_a_thread(&store, &blobs[1].0);
        eventually("a name is given while another is synced", || {
            shard.exists(&blob_name(&blobs[1].1)).unwrap()
        });
        let asking = ask_on_a_thread(&store, &blobs[0].1);
        assert!(still_waiting(&asking));

        // The directory could not be synced. A file system says so once:
        // a sync of it that came next could succeed, and would say nothing
        // of the second name.
        gate.end(Verdict::Fail);
        assert!(matches!(
            first.recv_timeout(WAIT).unwrap(),
            Err(StoreError::Io(_))
        ));
        assert!(matches!(
            second.recv_timeout(WAIT).unwrap(),
            Err(StoreError::Io(_))
        ));
        assert!(
            matches!(asking.recv_timeout(WAIT).unwrap(), Err(StoreError::Io(_))),
            "a name whose sync failed is not reported"
        );
        assert!(store.is_failed());
        assert_eq!(
            gate.syncs(),
            1,
            "no sync is asked for after one that failed"
        );
        assert!(!gate.arrives_soon());
        assert_eq!(disk.durable_names(&path), Vec::<String>::new());
        assert!(matches!(store.begin(), Err(StoreError::Io(_))));

        // The first names stay, for the next opening to see that the
        // finishes may have been cut short.
        let mut left = disk.dir("b").list().unwrap();
        left.retain(|name| is_write_name(name));
        left.sort();
        assert_eq!(left, vec![write_name(1), write_name(2)]);

        drop(store);
        disk.crash();
        let store = FileBlobStore::new(disk.dir("b")).unwrap();
        for (content, blob) in &blobs {
            if store.contains(blob).unwrap() {
                assert_eq!(get(&store, blob), *content);
            }
        }
    }

    #[test]
    fn a_finish_that_dies_before_its_name_is_synced_stops_the_store() {
        let (disk, mut store, gate) = gated();
        let blobs = in_one_subdirectory(2);
        let path = shard_path(&blobs[0].1);

        let first = store_on_a_thread(&store, &blobs[0].0);
        gate.arrival();
        let asking = ask_on_a_thread(&store, &blobs[0].1);
        let second = store_on_a_thread(&store, &blobs[1].0);
        eventually("a name is given while another is synced", || {
            disk.dir(&path).exists(&blob_name(&blobs[1].1)).unwrap()
        });
        assert!(still_waiting(&asking));

        gate.end(Verdict::Panic);
        assert!(
            matches!(
                first.recv_timeout(WAIT),
                Err(mpsc::RecvTimeoutError::Disconnected)
            ),
            "the thread of the finish died"
        );
        assert!(
            matches!(asking.recv_timeout(WAIT).unwrap(), Err(StoreError::Io(_))),
            "a name that may never have been synced is not reported"
        );
        assert!(matches!(
            second.recv_timeout(WAIT).unwrap(),
            Err(StoreError::Io(_))
        ));
        assert!(store.is_failed());
        assert_eq!(gate.syncs(), 1);
        assert!(matches!(store.begin(), Err(StoreError::Io(_))));
        assert!(matches!(
            store.contains(&blobs[0].1),
            Err(StoreError::Io(_))
        ));
    }

    #[test]
    fn no_sync_of_a_subdirectory_follows_one_that_died() {
        let (_disk, store, gate) = gated();
        let index = 7;

        // A sync of the subdirectory dies with its mutex held. The handle
        // it dies in stops the store, but only once the mutex is free.
        let dying = store.shared.clone();
        let died = std::thread::spawn(move || {
            let _held = dying.synced[index].lock().unwrap();
            // Without the message a panic prints.
            std::panic::resume_unwind(Box::new("the thread died in the sync"))
        })
        .join();
        assert!(died.is_err());

        // Another handle that waited for the mutex takes it before the
        // store is stopped. A sync of its own would end well, and would
        // say nothing of the names the dead one was for.
        gate.end(Verdict::Pass);
        assert!(matches!(
            store.shared.sync_names(index, 1),
            Err(PublishError::Stopped)
        ));
        assert_eq!(gate.syncs(), 0, "no sync was made after the one that died");
        assert!(store.is_failed());
    }

    #[test]
    fn a_pin_waits_for_the_sync_of_a_name_another_handle_gave() {
        let (disk, mut store, gate) = gated();
        let content = b"staged, then stored for good while it is pinned".to_vec();
        let blob = stage(&mut store, b"", &content, 100).unwrap();
        assert_eq!(
            gate.syncs(),
            0,
            "a staged blob has no name in a subdirectory"
        );

        // Another handle stores the same content for good: it has its
        // name, and the sync of the subdirectory is held up.
        let storing = store_on_a_thread(&store, &content);
        gate.arrival();

        let mut pinner = store.handle().unwrap();
        let pinning = on_a_thread(move || {
            let mut out = Vec::new();
            pinner.pin(&[blob], &mut out).map(|()| out)
        });
        assert!(
            still_waiting(&pinning),
            "a pin does not report a name before its sync has ended"
        );

        gate.end(Verdict::Pass);
        assert_eq!(storing.recv_timeout(WAIT).unwrap().unwrap(), blob);
        assert_eq!(
            pinning.recv_timeout(WAIT).unwrap().unwrap(),
            vec![BlobPin::Pinned]
        );
        assert_eq!(gate.syncs(), 1, "the name was there, so the pin gave none");
        assert_eq!(store.staged(), (0, 0));
        assert_eq!(
            disk.durable_names(&shard_path(&blob)),
            vec![blob_name(&blob)]
        );
        assert_eq!(get(&store, &blob), content);
    }

    #[test]
    fn a_pin_reports_no_name_whose_sync_failed_on_another_handle() {
        let (_disk, mut store, gate) = gated();
        let content = b"staged, then stored for good while it is pinned".to_vec();
        let blob = stage(&mut store, b"", &content, 100).unwrap();
        let storing = store_on_a_thread(&store, &content);
        gate.arrival();
        let mut pinner = store.handle().unwrap();
        let pinning = on_a_thread(move || {
            let mut out = Vec::new();
            pinner.pin(&[blob], &mut out).map(|()| out)
        });
        assert!(still_waiting(&pinning));

        gate.end(Verdict::Fail);
        assert!(matches!(
            storing.recv_timeout(WAIT).unwrap(),
            Err(StoreError::Io(_))
        ));
        assert!(matches!(
            pinning.recv_timeout(WAIT).unwrap(),
            Err(StoreError::Io(_))
        ));
        assert_eq!(gate.syncs(), 1);
        assert_eq!(
            store.staged(),
            (1, content.len() as u64),
            "the blob stays staged when its pin fails"
        );
    }

    #[test]
    fn staged_names_carry_the_expiry_the_name_and_the_length() {
        let blob = BlobRef::from_hex(ABC, 3).unwrap();
        let name = staged_name(Timestamp(42), &blob);
        assert_eq!(name, format!("staged-00000000000000000042-{ABC}-3.blob"));
        assert_eq!(parse_staged(&name), Some((Timestamp(42), blob)));
        let last = staged_name(Timestamp(u64::MAX), &blob);
        assert_eq!(parse_staged(&last), Some((Timestamp(u64::MAX), blob)));
        assert!(!is_write_name(&name));
        for other in [
            String::new(),
            format!("staged-42-{ABC}-3.blob"),
            format!("staged-00000000000000000042-{ABC}-03.blob"),
            format!("staged-00000000000000000042-{ABC}-3.tmp"),
            format!("staged-00000000000000000042-{ABC}.blob"),
            format!("staged-0000000000000000004x-{ABC}-3.blob"),
            format!("staged-99999999999999999999-{ABC}-3.blob"),
            format!("staged-00000000000000000042-{}-3.blob", ABC.to_uppercase()),
            format!("{ABC}-3.blob"),
            write_name(7),
        ] {
            assert_eq!(parse_staged(&other), None, "{other:?}");
        }
        assert_eq!(pinned_name(3), "pinned-0000000003.lsn");
        assert_eq!(pinned_tmp(3), "pinned-0000000003.tmp");
        assert!(is_pinned_tmp(&pinned_tmp(u32::MAX)));
        for other in [
            "pinned-3.tmp",
            "pinned-0000000003.lsn",
            "pinned-000000000x.tmp",
        ] {
            assert!(!is_pinned_tmp(other), "{other:?}");
        }
    }

    #[test]
    fn a_staged_blob_is_read_until_a_sweep_after_its_expiry() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        assert!(store.stages());
        let content = pattern(CHUNK + 10, 21);
        let before = disk.stats().dir_syncs;
        let blob = stage(&mut store, b"", &content, 1_000).unwrap();
        assert_eq!(blob, content_ref(&content));
        assert_eq!(
            disk.stats().dir_syncs,
            before + 2,
            "the store's directory is synced, for `expiry.time` and for the staged name, and no subdirectory"
        );
        assert_eq!(listed(&dir), vec![staged_name(Timestamp(1_000), &blob)]);
        assert!(
            !disk
                .dir(&shard_path(&blob))
                .exists(&blob_name(&blob))
                .unwrap()
        );
        assert!(store.contains(&blob).unwrap());
        assert_eq!(get(&store, &blob), content);
        assert_eq!(store.staged(), (1, content.len() as u64));
        assert_eq!(store.staged_blobs(), vec![(blob, Timestamp(1_000))]);
        assert_eq!(
            store.sweep(Timestamp(1_000), 10).unwrap(),
            0,
            "only a blob whose expiry is before the time given is swept"
        );
        assert_eq!(get(&store, &blob), content);
        assert_eq!(store.sweep(Timestamp(1_001), 10).unwrap(), 1);
        assert_eq!(
            listed(&dir),
            vec![SWEPT.to_string()],
            "the staged file is gone, and the time of the sweep is recorded"
        );
        assert_eq!(store.swept().unwrap(), Timestamp(1_001));
        assert!(!store.contains(&blob).unwrap());
        assert!(matches!(
            store.read(&blob, 0, &mut [0u8; 4]),
            Err(StoreError::NotFound)
        ));
        assert_eq!(store.staged(), (0, 0));
        assert_eq!(store.sweep(Timestamp(u64::MAX), 10).unwrap(), 0);
    }

    #[test]
    fn a_sweep_removes_no_more_than_it_is_asked_to() {
        let disk = disk();
        let mut store = FileBlobStore::new(disk.dir("b")).unwrap();
        // Staged out of the order of their expiries.
        for at in [3u64, 0, 4, 1, 2] {
            stage(&mut store, b"", &at.to_le_bytes(), 100 + at).unwrap();
        }
        let late = stage(&mut store, b"", b"late", 1_000).unwrap();
        // Those with the earliest expiry go first.
        let left = |store: &FileBlobStore| {
            let mut left: Vec<u64> = store
                .staged_blobs()
                .into_iter()
                .map(|(_, expires)| expires.0)
                .collect();
            left.sort_unstable();
            left
        };
        assert_eq!(store.sweep(Timestamp(500), 2).unwrap(), 2);
        assert_eq!(left(&store), [102, 103, 104, 1_000]);
        assert_eq!(store.sweep(Timestamp(500), 2).unwrap(), 2);
        assert_eq!(left(&store), [104, 1_000]);
        assert_eq!(store.sweep(Timestamp(500), 2).unwrap(), 1);
        assert_eq!(store.sweep(Timestamp(500), 2).unwrap(), 0);
        assert_eq!(store.staged_blobs(), vec![(late, Timestamp(1_000))]);
    }

    #[test]
    fn a_pinned_blob_is_kept_for_good() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let staged = stage(&mut store, b"", b"staged", 1_000).unwrap();
        let kept = put(&mut store, b"kept");
        let unknown = BlobRef {
            hash: [7; 32],
            len: 5,
        };
        let before = disk.stats().dir_syncs;
        assert_eq!(
            pin_all(&mut store, &[staged, kept, unknown, staged]),
            vec![
                BlobPin::Pinned,
                BlobPin::Kept,
                BlobPin::Missing,
                BlobPin::Kept
            ]
        );
        assert_eq!(
            disk.stats().dir_syncs,
            before + 1,
            "one subdirectory is synced"
        );
        assert_eq!(
            listed(&dir),
            Vec::<String>::new(),
            "the staged name is gone"
        );
        assert!(
            disk.dir(&shard_path(&staged))
                .exists(&blob_name(&staged))
                .unwrap()
        );
        assert_eq!(store.staged(), (0, 0));
        assert_eq!(store.sweep(Timestamp(u64::MAX), 10).unwrap(), 0);
        assert_eq!(get(&store, &staged), b"staged");
        assert_eq!(
            pin_all(&mut store, &[staged]),
            vec![BlobPin::Kept],
            "pinning again changes nothing"
        );
        drop(store);
        disk.crash();
        let dir = disk.dir("b");
        let store = FileBlobStore::new(dir.clone()).unwrap();
        assert_eq!(get(&store, &staged), b"staged");
        assert_eq!(listed(&dir), Vec::<String>::new());
    }

    #[test]
    fn staging_a_blob_kept_already_leaves_it_kept() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let kept = put(&mut store, b"kept");
        assert_eq!(stage(&mut store, b"", b"kept", 1_000).unwrap(), kept);
        assert_eq!(dir.list().unwrap(), Vec::<String>::new());
        assert_eq!(store.staged(), (0, 0));
        assert_eq!(store.sweep(Timestamp(u64::MAX), 10).unwrap(), 0);
        assert_eq!(get(&store, &kept), b"kept");
    }

    #[test]
    fn staging_again_keeps_the_later_expiry() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let blob = stage(&mut store, b"", b"twice", 1_000).unwrap();
        assert_eq!(stage(&mut store, b"", b"twice", 3_000).unwrap(), blob);
        assert_eq!(listed(&dir), vec![staged_name(Timestamp(3_000), &blob)]);
        assert_eq!(stage(&mut store, b"", b"twice", 2_000).unwrap(), blob);
        assert_eq!(listed(&dir), vec![staged_name(Timestamp(3_000), &blob)]);
        assert_eq!(store.staged(), (1, 5));
        assert_eq!(store.sweep(Timestamp(3_000), 10).unwrap(), 0);
        assert_eq!(store.sweep(Timestamp(3_001), 10).unwrap(), 1);
    }

    #[test]
    fn a_damaged_staged_copy_is_replaced_by_staging_its_content_again() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let content = pattern(100_000, 22);
        let blob = stage(&mut store, b"", &content, 1_000).unwrap();
        assert!(disk.corrupt("b", &staged_name(Timestamp(1_000), &blob), 70_000, 0x04));
        assert!(matches!(
            store.read(&blob, 69_000, &mut [0u8; 2_000]),
            Err(StoreError::Corrupt(_))
        ));
        assert_eq!(stage(&mut store, b"", &content, 500).unwrap(), blob);
        assert_eq!(listed(&dir), vec![staged_name(Timestamp(1_000), &blob)]);
        assert_eq!(
            get(&store, &blob),
            content,
            "the new copy, under the old expiry"
        );
        assert!(disk.corrupt("b", &staged_name(Timestamp(1_000), &blob), 10, 0x04));
        assert_eq!(stage(&mut store, b"", &content, 2_000).unwrap(), blob);
        assert_eq!(listed(&dir), vec![staged_name(Timestamp(2_000), &blob)]);
        assert_eq!(
            get(&store, &blob),
            content,
            "the new copy, under the new expiry"
        );
    }

    #[test]
    fn staged_names_of_blobs_longer_than_any_are_not_the_stores() {
        // Found by fuzzing: staged names of blobs never written, of 2^64 - 1
        // bytes and more than 2^63, left in the store's directory while it
        // was closed. The store added up their lengths as it opened, past
        // what a count holds.
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let blob = stage(&mut store, b"", b"first", 1_000).unwrap();
        drop(store);
        let mut names = Vec::new();
        for (fill, len) in [
            (0xab, u64::MAX),
            (0xcd, (1 << 63) + 5),
            (0xef, MAX_BLOB_BYTES + 1),
        ] {
            let name = staged_name(
                Timestamp(7),
                &BlobRef {
                    hash: [fill; 32],
                    len,
                },
            );
            dir.create(&name).unwrap().sync().unwrap();
            names.push(name);
        }
        dir.sync().unwrap();
        let store = FileBlobStore::new(dir.clone()).unwrap();
        assert_eq!(store.staged(), (1, 5), "only the blob staged is staged");
        assert_eq!(get(&store, &blob), b"first");
        for name in &names {
            assert!(dir.exists(name).unwrap(), "the store leaves {name} alone");
        }
    }

    #[test]
    fn a_handle_that_read_a_damaged_staged_copy_reads_the_copy_kept_for_good() {
        // Found by fuzzing: a staged blob of five bytes, damaged while the
        // store was closed and read once after it opened again, which kept
        // its staged copy open. Written again and kept for good, it still
        // read from that copy.
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let blob = stage(&mut store, b"", b"first", 1_000).unwrap();
        drop(store);
        let staged = staged_name(Timestamp(1_000), &blob);
        assert!(disk.corrupt("b", &staged, HEADER as u64 + 2, 0x04));
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        assert!(matches!(
            store.read(&blob, 0, &mut [0u8; 100]),
            Err(StoreError::Corrupt(_))
        ));
        assert_eq!(put(&mut store, b"first"), blob);
        assert_eq!(get(&store, &blob), b"first");
        assert_eq!(store.staged(), (1, 5), "it stays staged as well");
        assert!(store.contains(&blob).unwrap());
    }

    #[test]
    fn staging_is_bounded_by_count_and_by_bytes() {
        let disk = disk();
        let dir = disk.dir("b");
        let config = BlobConfig {
            max_staged: 2,
            max_staged_bytes: 10,
            ..BlobConfig::default()
        };
        let mut store = FileBlobStore::open(dir.clone(), config).unwrap();
        let six = stage(&mut store, b"", b"123456", 1_000).unwrap();
        assert!(
            matches!(
                stage(&mut store, b"", b"12345", 1_000),
                Err(StoreError::Full(_))
            ),
            "past the bytes"
        );
        let four = stage(&mut store, b"", b"1234", 1_000).unwrap();
        assert!(
            matches!(stage(&mut store, b"", b"", 1_000), Err(StoreError::Full(_))),
            "past the count"
        );
        assert_eq!(store.staged(), (2, 10));
        assert!(!store.is_failed());
        assert_eq!(store.open_writes(), 0);
        // Staging a staged blob again, or one kept for good, takes no room.
        assert_eq!(stage(&mut store, b"", b"1234", 2_000).unwrap(), four);
        let kept = put(&mut store, b"kept for good");
        assert_eq!(
            stage(&mut store, b"", b"kept for good", 1_000).unwrap(),
            kept
        );
        assert_eq!(
            sorted(listed(&dir)),
            sorted(vec![
                staged_name(Timestamp(1_000), &six),
                staged_name(Timestamp(2_000), &four)
            ]),
            "a blob refused leaves no file"
        );
        // Pinning and sweeping make room.
        assert_eq!(pin_all(&mut store, &[six]), vec![BlobPin::Pinned]);
        stage(&mut store, b"", b"12345", 1_000).unwrap();
        assert_eq!(store.sweep(Timestamp(1_001), 10).unwrap(), 1);
        stage(&mut store, b"", b"", 1_000).unwrap();
        assert_eq!(store.staged(), (2, 4));
    }

    #[test]
    fn opening_finds_the_staged_blobs_again() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let first = stage(&mut store, b"", b"first", 1_000).unwrap();
        let second = stage(&mut store, b"", b"second", 2_000).unwrap();
        let pinned = stage(&mut store, b"", b"pinned", 3_000).unwrap();
        drop(store);
        // A pin cut short after it gave the final name, and a second staging
        // cut short after it gave the later name.
        dir.link_into(
            &staged_name(Timestamp(3_000), &pinned),
            &shard_name(&pinned),
            &blob_name(&pinned),
        )
        .unwrap();
        let bytes = disk
            .read_file("b", &staged_name(Timestamp(1_000), &first))
            .unwrap();
        let mut file = dir.create(&staged_name(Timestamp(5_000), &first)).unwrap();
        file.write_at(0, &bytes).unwrap();
        file.sync().unwrap();
        drop(file);
        dir.sync().unwrap();
        let before = disk.stats().dir_syncs;
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        assert_eq!(
            disk.stats().dir_syncs,
            before + 2,
            "the subdirectory of the pinned blob, and the store's directory"
        );
        assert_eq!(
            sorted(listed(&dir)),
            sorted(vec![
                staged_name(Timestamp(5_000), &first),
                staged_name(Timestamp(2_000), &second)
            ])
        );
        let mut found = store.staged_blobs();
        found.sort_by_key(|(_, expires)| *expires);
        assert_eq!(
            found,
            vec![(second, Timestamp(2_000)), (first, Timestamp(5_000))]
        );
        assert_eq!(store.staged(), (2, 11));
        assert_eq!(get(&store, &first), b"first");
        assert_eq!(get(&store, &second), b"second");
        assert_eq!(get(&store, &pinned), b"pinned");
        assert_eq!(pin_all(&mut store, &[pinned]), vec![BlobPin::Kept]);
        assert_eq!(store.sweep(Timestamp(4_000), 10).unwrap(), 1);
        assert!(!store.contains(&second).unwrap());
        assert!(store.contains(&first).unwrap());
    }

    #[test]
    fn the_pinned_position_is_kept_per_partition_and_damage_reads_as_zero() {
        let disk = disk();
        let mut store = FileBlobStore::new(disk.dir("b")).unwrap();
        assert_eq!(store.pinned(0).unwrap(), Lsn::ZERO);
        store.save_pinned(0, Lsn(42)).unwrap();
        store.save_pinned(7, Lsn(9)).unwrap();
        store.save_pinned(0, Lsn(43)).unwrap();
        assert_eq!(store.pinned(0).unwrap(), Lsn(43));
        assert_eq!(store.pinned(7).unwrap(), Lsn(9));
        assert_eq!(store.pinned(1).unwrap(), Lsn::ZERO);
        let file = disk.read_file("b", &pinned_name(0)).unwrap();
        assert_eq!(file.len(), MARK_LEN);
        assert_eq!(&file[0..4], b"ZRPN");
        assert_eq!(file[4..8], 1u32.to_le_bytes());
        assert_eq!(file[8..16], 43u64.to_le_bytes());
        assert_eq!(file[16..20], crc32c(&file[..16]).to_le_bytes());
        drop(store);
        disk.crash();
        let dir = disk.dir("b");
        drop(dir.create(&pinned_tmp(0)).unwrap());
        let store = FileBlobStore::new(dir.clone()).unwrap();
        assert!(
            !dir.exists(&pinned_tmp(0)).unwrap(),
            "a file left by a save cut short is removed"
        );
        assert_eq!(store.pinned(0).unwrap(), Lsn(43));
        assert_eq!(store.pinned(7).unwrap(), Lsn(9));
        assert!(disk.corrupt("b", &pinned_name(7), 9, 0x01));
        assert_eq!(store.pinned(7).unwrap(), Lsn::ZERO);
    }

    #[test]
    fn a_failed_pin_stops_the_store() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::new(dir.clone()).unwrap();
        let kept = put(&mut store, b"kept");
        let staged = stage(&mut store, b"", b"staged", 1_000).unwrap();
        // The staged file goes behind the store's back, so that the link
        // fails.
        dir.remove(&staged_name(Timestamp(1_000), &staged)).unwrap();
        let mut out = Vec::new();
        assert!(matches!(
            store.pin(&[staged], &mut out),
            Err(StoreError::Io(_))
        ));
        assert!(store.is_failed());
        assert!(matches!(
            store.pin(&[kept], &mut out),
            Err(StoreError::Io(_))
        ));
        assert!(matches!(
            store.sweep(Timestamp(u64::MAX), 1),
            Err(StoreError::Io(_))
        ));
        assert!(matches!(
            store.save_pinned(0, Lsn(1)),
            Err(StoreError::Io(_))
        ));
        assert!(matches!(
            stage(&mut store, b"", b"x", 1),
            Err(StoreError::Io(_))
        ));
        assert_eq!(get(&store, &kept), b"kept", "reads still work");
        drop(store);
        let store = FileBlobStore::new(dir).unwrap();
        assert_eq!(store.staged(), (0, 0));
        assert_eq!(get(&store, &kept), b"kept");
    }

    fn keyed(secret: u8) -> BlobConfig {
        BlobConfig {
            scope: BlobScope::TenantKeyed {
                secret: crate::BlobSecret::new([secret; 32]),
            },
            ..BlobConfig::default()
        }
    }

    #[test]
    fn tenant_keyed_names_keep_the_tenants_apart() {
        let disk = disk();
        let dir = disk.dir("b");
        let mut store = FileBlobStore::open(dir.clone(), keyed(3)).unwrap();
        let shared = content_ref(b"secret-contract");
        let a = put_for(&mut store, b"tenant-a", b"secret-contract");
        let b = put_for(&mut store, b"tenant-b", b"secret-contract");
        assert_ne!(a, b);
        assert_ne!(a, shared);
        assert_eq!(a.len, 15);
        assert_eq!(
            put_for(&mut store, b"tenant-a", b"secret-contract"),
            a,
            "within a tenant the same content has one name"
        );
        assert!(disk.dir(&shard_path(&a)).exists(&blob_name(&a)).unwrap());
        assert!(
            disk.dir(&shard_path(&b)).exists(&blob_name(&b)).unwrap(),
            "across tenants it is stored twice"
        );
        assert!(
            !disk
                .dir(&shard_path(&shared))
                .exists(&blob_name(&shared))
                .unwrap()
        );
        assert_eq!(
            get_for(&store, b"tenant-a", &a).unwrap(),
            b"secret-contract"
        );
        assert!(store.contains_for(b"tenant-a", &a).unwrap());
        for (tenant, name) in [
            (&b"tenant-b"[..], a),
            (b"tenant-a", b),
            (b"", a),
            (b"tenant-a", shared),
            (b"tenant-b", shared),
        ] {
            assert!(!store.contains_for(tenant, &name).unwrap());
            assert!(matches!(
                get_for(&store, tenant, &name),
                Err(StoreError::NotFound)
            ));
        }
        assert!(
            matches!(store.read(&a, 0, &mut [0u8; 4]), Err(StoreError::NotFound)),
            "a call without a tenant acts for the empty tenant"
        );
        let draft = stage(&mut store, b"tenant-a", b"draft", 1_000).unwrap();
        assert!(store.contains_for(b"tenant-a", &draft).unwrap());
        assert!(!store.contains_for(b"tenant-b", &draft).unwrap());
        assert_eq!(pin_all(&mut store, &[draft]), vec![BlobPin::Pinned]);
        drop(store);
        let store = FileBlobStore::open(dir.clone(), keyed(3)).unwrap();
        assert_eq!(
            get_for(&store, b"tenant-b", &b).unwrap(),
            b"secret-contract"
        );
        assert_eq!(get_for(&store, b"tenant-a", &draft).unwrap(), b"draft");
        drop(store);
        let other = FileBlobStore::open(dir, keyed(4)).unwrap();
        assert!(
            !other.contains_for(b"tenant-a", &a).unwrap(),
            "under another secret the old names reach nothing"
        );
    }

    /// A directory that counts the lookups in it and in its subdirectories.
    struct Looking {
        inner: Arc<dyn Dir>,
        looks: Arc<AtomicU64>,
    }

    impl Looking {
        fn look(&self) {
            self.looks.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Dir for Looking {
        fn list(&self) -> io::Result<Vec<String>> {
            self.look();
            self.inner.list()
        }

        fn write_unit(&self) -> usize {
            self.inner.write_unit()
        }

        fn exists(&self, name: &str) -> io::Result<bool> {
            self.look();
            self.inner.exists(name)
        }

        fn open(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.look();
            self.inner.open(name)
        }

        fn create(&self, name: &str) -> io::Result<Box<dyn File>> {
            self.inner.create(name)
        }

        fn remove(&self, name: &str) -> io::Result<()> {
            self.inner.remove(name)
        }

        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.inner.rename(from, to)
        }

        fn link_into(&self, name: &str, subdir: &str, to: &str) -> io::Result<()> {
            self.inner.link_into(name, subdir, to)
        }

        fn sync(&self) -> io::Result<()> {
            self.inner.sync()
        }

        fn subdir(&self, name: &str) -> io::Result<Arc<dyn Dir>> {
            Ok(Arc::new(Looking {
                inner: self.inner.subdir(name)?,
                looks: self.looks.clone(),
            }))
        }

        fn begin_prepare(&self, name: &str, len: u64) -> Box<dyn zr_io::Pending> {
            self.inner.begin_prepare(name, len)
        }

        fn lock(&self, name: &str) -> std::io::Result<Option<zr_io::DirLock>> {
            self.inner.lock(name)
        }

        fn lock_anywhere(
            &self,
            name: &str,
        ) -> std::io::Result<(Option<zr_io::DirLock>, Option<String>)> {
            self.inner.lock_anywhere(name)
        }
    }

    #[test]
    fn a_tenant_keyed_store_turns_names_away_without_looking_at_the_disk() {
        let disk = disk();
        let looks = Arc::new(AtomicU64::new(0));
        let dir = Arc::new(Looking {
            inner: disk.dir("b"),
            looks: looks.clone(),
        });
        let mut store = FileBlobStore::open(dir, keyed(3)).unwrap();
        let a = put_for(&mut store, b"tenant-a", b"secret-contract");
        let draft = stage(&mut store, b"tenant-a", b"draft", 1_000).unwrap();
        let made_up = BlobRef {
            hash: [9; 32],
            len: 15,
        };
        let shared = content_ref(b"secret-contract");
        let before = looks.load(Ordering::SeqCst);
        for (tenant, name) in [
            (&b"tenant-b"[..], a),
            (b"tenant-b", draft),
            (b"tenant-b", made_up),
            (b"tenant-b", shared),
            (b"tenant-a", made_up),
            (b"tenant-a", shared),
        ] {
            assert!(!store.contains_for(tenant, &name).unwrap());
            assert!(matches!(
                store.read_for(tenant, &name, 0, &mut [0u8; 4]),
                Err(StoreError::NotFound)
            ));
        }
        assert_eq!(
            looks.load(Ordering::SeqCst),
            before,
            "nothing was looked up"
        );
        assert_eq!(
            get_for(&store, b"tenant-a", &a).unwrap(),
            b"secret-contract"
        );
        assert!(looks.load(Ordering::SeqCst) > before);
    }

    #[test]
    fn a_tenant_keyed_read_checks_the_header_against_the_name() {
        let disk = disk();
        let mut store = FileBlobStore::open(disk.dir("b"), keyed(3)).unwrap();
        let x = put_for(&mut store, b"a", b"x");
        let y = put_for(&mut store, b"a", b"y");
        drop(store);
        // The file of one blob of the tenant under the name of another.
        let bytes = disk.read_file(&shard_path(&y), &blob_name(&y)).unwrap();
        let shard = disk.dir(&shard_path(&x));
        shard.remove(&blob_name(&x)).unwrap();
        let mut file = shard.create(&blob_name(&x)).unwrap();
        file.write_at(0, &bytes).unwrap();
        file.sync().unwrap();
        drop(file);
        shard.sync().unwrap();
        let store = FileBlobStore::open(disk.dir("b"), keyed(3)).unwrap();
        assert!(matches!(
            store.contains_for(b"a", &x),
            Err(StoreError::Corrupt(_))
        ));
        assert!(matches!(
            get_for(&store, b"a", &x),
            Err(StoreError::Corrupt(_))
        ));
        assert_eq!(get_for(&store, b"a", &y).unwrap(), b"y");
    }

    #[test]
    fn handles_stage_pin_and_sweep_the_same_blobs_at_once() {
        let disk = disk();
        let dir = disk.dir("b");
        let store = FileBlobStore::new(dir.clone()).unwrap();
        let contents: Vec<Vec<u8>> = (0..6u64)
            .map(|at| pattern(1_000 + (at as usize * 70_000) % 150_000, at))
            .collect();
        let names: Vec<BlobRef> = contents
            .iter()
            .map(|content| content_ref(content))
            .collect();
        let workers: Vec<_> = (0..4u64)
            .map(|worker| {
                let mut handle = store.handle().unwrap();
                let contents = contents.clone();
                let names = names.clone();
                std::thread::spawn(move || {
                    let mut rng = Rng::new(worker);
                    for round in 0..60u64 {
                        let at = rng.below(contents.len() as u64) as usize;
                        match rng.below(3) {
                            0 => {
                                let blob =
                                    stage(&mut handle, b"", &contents[at], 1_000 + round).unwrap();
                                assert_eq!(blob, names[at]);
                            }
                            1 => {
                                let pick = [names[at], names[(at + 1) % names.len()], names[at]];
                                let mut out = Vec::new();
                                handle.pin(&pick, &mut out).unwrap();
                                assert_eq!(out.len(), 3);
                            }
                            _ => {
                                handle.sweep(Timestamp(1_000 + round / 2), 2).unwrap();
                            }
                        }
                        let mut buf = vec![0u8; contents[at].len()];
                        match handle.read(&names[at], 0, &mut buf) {
                            Ok(n) => assert!(n == buf.len() && buf == contents[at]),
                            Err(StoreError::NotFound) => {}
                            Err(e) => panic!("a read found {e}"),
                        }
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().unwrap();
        }
        assert!(!store.is_failed());
        let staged: Vec<String> = store
            .staged_blobs()
            .iter()
            .map(|(blob, expires)| staged_name(*expires, blob))
            .collect();
        let found: Vec<String> = dir
            .list()
            .unwrap()
            .into_iter()
            .filter(|name| parse_staged(name).is_some())
            .collect();
        assert_eq!(
            sorted(found),
            sorted(staged),
            "the staged blobs are the staged files"
        );
        assert_eq!(
            dir.list()
                .unwrap()
                .iter()
                .filter(|name| is_write_name(name))
                .count(),
            0
        );
        for (blob, content) in names.iter().zip(&contents) {
            if let Ok(true) = store.contains(blob) {
                assert_eq!(get(&store, blob), *content);
            }
        }
    }

    /// A file whose thread dies in its sync, as a finish completes it.
    struct DiesInSync;

    impl File for DiesInSync {
        fn len(&self) -> io::Result<u64> {
            Ok(0)
        }

        fn write_unit(&self) -> usize {
            zr_io::MIN_WRITE_UNIT
        }

        fn read_at(&self, _offset: u64, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }

        fn write_at(&mut self, _offset: u64, _data: &[u8]) -> io::Result<()> {
            Ok(())
        }

        fn sync(&mut self) -> io::Result<()> {
            // Without the message a panic prints.
            std::panic::resume_unwind(Box::new("the thread died in the sync"))
        }

        fn set_len(&mut self, _len: u64) -> io::Result<()> {
            Ok(())
        }

        fn begin_write_sync(&mut self, _offset: u64, _buf: zr_io::IoBuf) -> io::Result<()> {
            Err(io::Error::other("not used"))
        }

        fn poll_write_sync(&mut self) -> Option<(zr_io::IoBuf, io::Result<()>)> {
            None
        }
    }

    #[test]
    fn a_finish_that_dies_before_its_name_is_given_gives_back_what_it_counted_for_its_tenant() {
        let disk = disk();
        let mut config = keyed(3);
        config.max_added_bytes_per_tenant = Some(100);
        let store = FileBlobStore::open(disk.dir("b"), config).unwrap();
        let namer = store.shared.config.scope.namer(b"a");
        let tenant = namer.key().unwrap();
        let content = content_ref(&[1u8; 60]);
        let name = namer.name(&content);
        let mut dying = store.handle().unwrap();
        let died = std::thread::spawn(move || {
            let kept = Written::new(false);
            dying.publish_for(&tenant, &name, &content, 1, &mut DiesInSync, &kept)
        })
        .join();
        assert!(died.is_err(), "the thread of the finish died");
        assert!(
            !store.is_failed(),
            "no name was given, so the store goes on"
        );
        // Through another handle, the tenant may still add up to its limit.
        let mut other = store.handle().unwrap();
        let id = other.begin_for(b"a").unwrap();
        other.write(id, &[2u8; 100]).unwrap();
        let kept = other.finish(id);
        assert!(kept.is_ok(), "{kept:?}");
        assert_eq!(store.tenant_use(b"a").added_bytes, 100);
    }

    #[test]
    fn what_tenants_add_is_counted_only_under_a_limit_and_for_at_most_so_many_tenants() {
        let disk = disk();
        let mut store = FileBlobStore::open(disk.dir("free"), keyed(3)).unwrap();
        put_for(&mut store, b"a", b"not counted");
        assert!(
            store.shared.added().is_empty(),
            "nothing is counted with no limit"
        );

        let mut config = keyed(3);
        config.max_added_bytes_per_tenant = Some(100);
        let mut store = FileBlobStore::open(disk.dir("limited"), config).unwrap();
        put_for(&mut store, b"a", b"counted");
        // Other tenants add bytes until the store counts as many tenants as
        // it may.
        {
            let mut added = store.shared.added();
            for n in 0..65_535u64 {
                let mut key = [0xffu8; 32];
                key[..8].copy_from_slice(&n.to_le_bytes());
                added.insert(
                    key,
                    Added {
                        bytes: 1,
                        pending: 0,
                    },
                );
            }
        }
        // A tenant counted already goes on; a new one is refused, and told
        // why, and is not counted.
        put_for(&mut store, b"a", b"counted again");
        let id = store.begin_for(b"b").unwrap();
        store.write(id, b"new").unwrap();
        let refused = store.finish(id);
        assert!(
            matches!(&refused, Err(StoreError::Invalid(why)) if why.contains("65536 tenants")),
            "{refused:?}"
        );
        assert_eq!(store.shared.added().len(), 65_536);
        assert!(!store.is_failed());
    }

    #[test]
    fn a_tenant_left_with_nothing_counted_is_not_kept_among_the_counted() {
        let disk = disk();
        let mut config = keyed(3);
        config.max_added_bytes_per_tenant = Some(100);
        let mut store = FileBlobStore::open(disk.dir("b"), config.clone()).unwrap();
        // An empty blob adds nothing.
        put_for(&mut store, b"a", b"");
        assert!(store.shared.added().is_empty());
        // A blob refused past the limit adds nothing.
        let id = store.begin_for(b"a").unwrap();
        store.write(id, &[1u8; 101]).unwrap();
        let refused = store.finish(id);
        assert!(
            matches!(&refused, Err(StoreError::Invalid(_))),
            "{refused:?}"
        );
        assert!(store.shared.added().is_empty());
        put_for(&mut store, b"a", b"kept");
        assert_eq!(store.shared.added().len(), 1);
        // Once the store is opened again, a blob that is there already adds
        // nothing, and the tenant whose count it took up for a while is
        // let go again.
        drop(store);
        let mut store = FileBlobStore::open(disk.dir("b"), config).unwrap();
        put_for(&mut store, b"a", b"kept");
        assert!(store.shared.added().is_empty());
        assert_eq!(store.tenant_use(b"a").added_bytes, 0);
    }

    #[test]
    fn the_most_tenants_counted_is_a_setting_within_bounds() {
        let disk = disk();
        for most in [0, (1 << 24) + 1] {
            let mut config = keyed(3);
            config.max_counted_tenants = most;
            let refused = FileBlobStore::open(disk.dir("b"), config).err();
            assert!(
                matches!(&refused, Some(StoreError::Invalid(why)) if why.contains("max_counted_tenants")),
                "{most}: {refused:?}"
            );
        }
        let mut config = keyed(3);
        config.max_added_bytes_per_tenant = Some(100);
        config.max_counted_tenants = 2;
        let mut store = FileBlobStore::open(disk.dir("b"), config).unwrap();
        put_for(&mut store, b"a", b"first");
        put_for(&mut store, b"b", b"second");
        let id = store.begin_for(b"c").unwrap();
        store.write(id, b"third").unwrap();
        let refused = store.finish(id);
        assert!(
            matches!(&refused, Err(StoreError::Invalid(why)) if why.contains("counts what 2 tenants add")),
            "{refused:?}"
        );
        // A tenant counted already goes on.
        put_for(&mut store, b"a", b"again");
        assert_eq!(store.shared.added().len(), 2);
    }

    #[test]
    fn replication_methods_and_marks_persist_and_verify_cleanly() {
        let disk = SimDisk::new(71, SimClock::new(0));
        let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        assert!(!store.shared_by_group());
        assert_eq!(store.scope_check(), 0);
        assert!(!store.joined().unwrap());
        store.mark_joined().unwrap();
        assert!(store.joined().unwrap());
        store.save_sync_mark(3, Lsn(99)).unwrap();
        assert_eq!(store.sync_mark(3).unwrap(), Some(Lsn(99)));

        let w1 = store.begin().unwrap();
        store.write(w1, b"alpha-permanent").unwrap();
        let b1 = store.finish(w1).unwrap();
        let st1 = store.stat(&b1).unwrap().unwrap();
        assert_eq!(st1.staged, None);

        let w2 = store.begin().unwrap();
        store.write(w2, b"beta-staged").unwrap();
        let b2 = store.finish_staged(w2, Timestamp(700)).unwrap();
        let st2 = store.stat(&b2).unwrap().unwrap();
        assert_eq!(st2.staged, Some(Timestamp(700)));

        // Reopen and verify marks and names survived durably.
        drop(store);
        let report = verify_blobs(disk.dir("b").as_ref(), false).unwrap();
        assert!(report.is_clean(), "{:?}", report.findings);

        let mut reopened = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        assert!(reopened.joined().unwrap());
        assert_eq!(reopened.sync_mark(3).unwrap(), Some(Lsn(99)));
        reopened.clear_sync_mark(3).unwrap();
        assert_eq!(reopened.sync_mark(3).unwrap(), None);

        // Copy into a second FileBlobStore; mismatch must fail Invalid without
        // stopping the store.
        let disk2 = SimDisk::new(72, SimClock::new(0));
        let mut dst = FileBlobStore::open(disk2.dir("b"), BlobConfig::default()).unwrap();
        let bad = dst.begin().unwrap();
        dst.write(bad, b"corrupted-alpha").unwrap();
        assert!(matches!(
            dst.finish_copy(bad, b1, st1.sha256, None),
            Err(StoreError::Invalid(_))
        ));
        assert!(dst.stat(&b1).unwrap().is_none());

        let mut raw = vec![0u8; b1.len as usize];
        assert_eq!(reopened.read_raw(&b1, 0, &mut raw).unwrap(), raw.len());
        let ok = dst.begin().unwrap();
        dst.write(ok, &raw).unwrap();
        assert_eq!(dst.finish_copy(ok, b1, st1.sha256, None).unwrap(), None);

        let s_copy = dst.begin().unwrap();
        dst.write(s_copy, b"beta-staged").unwrap();
        assert_eq!(
            dst.finish_copy(s_copy, b2, st2.sha256, Some(Timestamp(700)))
                .unwrap(),
            Some(Timestamp(700))
        );
        // Promoting via permanent finish_copy overrides staged expiry.
        let p_copy = dst.begin().unwrap();
        dst.write(p_copy, b"beta-staged").unwrap();
        assert_eq!(dst.finish_copy(p_copy, b2, st2.sha256, None).unwrap(), None);

        let mut listed = Vec::new();
        let end = dst.names(None, 16, &mut listed).unwrap();
        assert!(end);
        assert_eq!(listed.len(), 2);
        assert!(listed.iter().all(|(_, staged)| staged.is_none()));
        assert!(
            verify_blobs(disk2.dir("b").as_ref(), false)
                .unwrap()
                .is_clean()
        );
    }

    #[test]
    fn pin_for_key_and_release_placement_key_serialize_cleanly_across_threads() {
        for round in 0..16u64 {
            let disk = SimDisk::new(500 + round, SimClock::new(0));
            let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
            let id = store.begin().unwrap();
            let payload = format!("shared-payload-{round}");
            store.write(id, payload.as_bytes()).unwrap();
            let blob = store.finish_staged(id, Timestamp(10_000)).unwrap();

            let mut pinned = Vec::new();
            store.pin_for_key(0, b"t1", &[blob], &mut pinned).unwrap();
            assert_eq!(pinned, vec![BlobPin::Pinned]);

            let mut h_pin = store.handle().unwrap();
            let mut h_rel = store.handle().unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let b1 = Arc::clone(&barrier);
            let b2 = Arc::clone(&barrier);

            let t_pin = std::thread::spawn(move || {
                b1.wait();
                let mut out = Vec::new();
                h_pin.pin_for_key(1, b"t2", &[blob], &mut out).unwrap();
                out[0]
            });
            let t_rel = std::thread::spawn(move || {
                b2.wait();
                h_rel.release_placement_key(0, b"t1").unwrap()
            });

            let pin_res = t_pin.join().unwrap();
            let released = t_rel.join().unwrap();
            assert_eq!(released, 1);

            match pin_res {
                BlobPin::Kept | BlobPin::Pinned => {
                    assert!(
                        store.contains(&blob).unwrap(),
                        "blob reported Kept must remain present (round {round})"
                    );
                    let mut got = vec![0u8; payload.len()];
                    assert_eq!(store.read(&blob, 0, &mut got).unwrap(), payload.len());
                    assert_eq!(got, payload.as_bytes());
                }
                BlobPin::Missing => {
                    panic!("a release removed a blob a pin found in place (round {round})");
                }
            }
            assert!(
                verify_blobs(disk.dir("b").as_ref(), false)
                    .unwrap()
                    .is_clean()
            );
        }
    }

    /// Sweeps with a horizon past every expiry there is.
    const FAR: Timestamp = Timestamp(u64::MAX);

    #[test]
    fn a_release_keeps_a_blob_an_upload_was_answered_for_before_it() {
        let disk = disk();
        let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        let blob = stage(&mut store, b"", b"named twice", 10_000).unwrap();
        let mut out = Vec::new();
        store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
        assert_eq!(out, vec![BlobPin::Pinned]);
        // Another upload of the same content is answered before the release.
        assert_eq!(
            stage(&mut store, b"", b"named twice", 20_000).unwrap(),
            blob
        );
        assert_eq!(store.release_placement_key(0, b"k1").unwrap(), 1);
        // Its fact is pinned after the release.
        out.clear();
        store.pin_for_key(0, b"k2", &[blob], &mut out).unwrap();
        assert!(matches!(out[0], BlobPin::Kept | BlobPin::Pinned), "{out:?}");
        assert_eq!(get(&store, &blob), b"named twice");
        store.sweep(FAR, 16).unwrap();
        assert_eq!(get(&store, &blob), b"named twice");
        assert!(
            verify_blobs(disk.dir("b").as_ref(), false)
                .unwrap()
                .is_clean()
        );
    }

    #[test]
    fn a_release_keeps_the_blobs_of_a_store_that_did_not_record_every_pin() {
        let disk = disk();
        let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        let blob = stage(&mut store, b"", b"older than the pins", 10_000).unwrap();
        let mut out = Vec::new();
        store.pin_for_key(0, b"k0", &[blob], &mut out).unwrap();
        assert_eq!(out, vec![BlobPin::Pinned]);
        drop(store);
        // As a store written by an earlier version, whose facts named blobs
        // with no record of their pins.
        let root = disk.dir("b");
        let _ = root.remove("expiry.time");
        let _ = remove_if_present(&*root, &pin_keys_name(0));
        let _ = remove_if_present(&*root, &pin_log_name(0));
        let mut store = FileBlobStore::open(root, BlobConfig::default()).unwrap();
        out.clear();
        store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
        assert_eq!(out, vec![BlobPin::Kept]);
        assert_eq!(store.release_placement_key(0, b"k1").unwrap(), 1);
        store.sweep(FAR, 16).unwrap();
        assert_eq!(get(&store, &blob), b"older than the pins");
        drop(store);
        let store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        assert_eq!(get(&store, &blob), b"older than the pins");
    }

    #[test]
    fn a_release_keeps_blobs_kept_with_keep_staged() {
        let disk = disk();
        let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        let blob = stage(&mut store, b"", b"kept unpinned", 10_000).unwrap();
        assert_eq!(store.keep_staged().unwrap(), 1);
        let mut out = Vec::new();
        store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
        assert_eq!(out, vec![BlobPin::Kept]);
        assert_eq!(store.release_placement_key(0, b"k1").unwrap(), 1);
        store.sweep(FAR, 16).unwrap();
        assert_eq!(get(&store, &blob), b"kept unpinned");
    }

    #[test]
    fn a_release_keeps_a_blob_kept_for_good_by_finish_or_pin() {
        for how in ["finish", "pin"] {
            let disk = disk();
            let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
            let blob = stage(&mut store, b"", b"kept for good", 10_000).unwrap();
            let mut out = Vec::new();
            store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
            assert_eq!(out, vec![BlobPin::Pinned]);
            if how == "finish" {
                assert_eq!(put(&mut store, b"kept for good"), blob);
            } else {
                out.clear();
                store.pin(&[blob], &mut out).unwrap();
                assert_eq!(out, vec![BlobPin::Kept]);
            }
            assert_eq!(store.release_placement_key(0, b"k1").unwrap(), 1);
            store.sweep(FAR, 16).unwrap();
            assert_eq!(get(&store, &blob), b"kept for good", "{how}");
        }
    }

    /// The names of the released marks in the store's directory.
    fn released_marks(disk: &SimDisk) -> Vec<String> {
        let mut names: Vec<String> = disk
            .dir("b")
            .list()
            .unwrap()
            .into_iter()
            .filter(|name| name.starts_with("released-"))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_released_blob_is_swept_once_the_time_it_is_held_until_has_passed() {
        let disk = disk();
        let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        let blob = stage(&mut store, b"", b"erased content", 1_000).unwrap();
        let mut out = Vec::new();
        store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
        assert_eq!(out, vec![BlobPin::Pinned]);
        // Held until the later of the erasure's time and the latest expiry
        // of an upload, rounded up.
        let at = 5_000_000_000_000;
        assert_eq!(
            store
                .release_placement_key_at(0, b"k1", Timestamp(at))
                .unwrap(),
            1
        );
        assert_eq!(
            released_marks(&disk),
            vec![released_name(Timestamp(at), &blob)]
        );
        assert!(
            verify_blobs(disk.dir("b").as_ref(), false)
                .unwrap()
                .is_clean()
        );
        drop(store);
        let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        assert_eq!(store.sweep(Timestamp(at), 16).unwrap(), 0);
        assert_eq!(get(&store, &blob), b"erased content");
        assert_eq!(store.sweep(Timestamp(at + 1), 16).unwrap(), 1);
        assert!(!store.contains(&blob).unwrap());
        assert_eq!(store.swept().unwrap(), Timestamp(at + 1));
        assert!(released_marks(&disk).is_empty());
        assert!(
            verify_blobs(disk.dir("b").as_ref(), false)
                .unwrap()
                .is_clean()
        );
    }

    #[test]
    fn an_upload_answered_after_a_release_holds_the_blob_until_its_expiry() {
        let disk = disk();
        let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        let blob = stage(&mut store, b"", b"uploaded again", 1_000).unwrap();
        let mut out = Vec::new();
        store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
        store
            .release_placement_key_at(0, b"k1", Timestamp(10))
            .unwrap();
        let held = 1_000 + EXPIRY_SLACK;
        assert_eq!(
            released_marks(&disk),
            vec![released_name(Timestamp(held), &blob)]
        );
        // Answered after the release, with a later expiry.
        let later = held + 1_000;
        assert_eq!(
            stage(&mut store, b"", b"uploaded again", later).unwrap(),
            blob
        );
        assert_eq!(
            released_marks(&disk),
            vec![released_name(Timestamp(later), &blob)]
        );
        assert_eq!(store.sweep(Timestamp(held + 1), 16).unwrap(), 0);
        out.clear();
        store.pin_for_key(1, b"k2", &[blob], &mut out).unwrap();
        assert_eq!(out, vec![BlobPin::Kept]);
        assert!(released_marks(&disk).is_empty());
        store.sweep(FAR, 16).unwrap();
        assert_eq!(get(&store, &blob), b"uploaded again");
    }

    #[test]
    fn a_released_mark_without_its_blob_is_removed_at_open() {
        let disk = disk();
        let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        let blob = stage(&mut store, b"", b"cut short", 1_000).unwrap();
        let mut out = Vec::new();
        store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
        store
            .release_placement_key_at(0, b"k1", Timestamp(10))
            .unwrap();
        drop(store);
        // As a sweep cut short after it removed the blob's file.
        disk.dir(&shard_path(&blob))
            .remove(&blob_name(&blob))
            .unwrap();
        let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        assert!(released_marks(&disk).is_empty());
        // The same content stored again and named is not taken for the
        // released copy.
        assert_eq!(stage(&mut store, b"", b"cut short", 2_000).unwrap(), blob);
        out.clear();
        store.pin_for_key(0, b"k2", &[blob], &mut out).unwrap();
        assert_eq!(out, vec![BlobPin::Pinned]);
        store.sweep(FAR, 16).unwrap();
        assert_eq!(get(&store, &blob), b"cut short");
    }

    #[test]
    fn a_store_written_by_an_earlier_version_opens_and_releases_nothing() {
        let disk = disk();
        let mut store = FileBlobStore::open(disk.dir("b"), BlobConfig::default()).unwrap();
        let blob = stage(&mut store, b"", b"from 0.3.1", 1_000).unwrap();
        let mut out = Vec::new();
        store.pin_for_key(0, b"k1", &[blob], &mut out).unwrap();
        drop(store);
        let root = disk.dir("b");
        root.remove(EXPIRY).unwrap();
        let mut store = FileBlobStore::open(root.clone(), BlobConfig::default()).unwrap();
        stage(&mut store, b"", b"another", 2_000).unwrap();
        assert!(!root.exists(EXPIRY).unwrap());
        assert_eq!(
            store
                .release_placement_key_at(0, b"k1", Timestamp(10))
                .unwrap(),
            1
        );
        assert!(released_marks(&disk).is_empty());
        store.sweep(FAR, 16).unwrap();
        assert_eq!(get(&store, &blob), b"from 0.3.1");
        assert!(verify_blobs(root.as_ref(), false).unwrap().is_clean());
        // A store that holds nothing when its first upload comes records
        // the time, and releases.
        let fresh = disk.dir("c");
        let mut store = FileBlobStore::open(fresh.clone(), BlobConfig::default()).unwrap();
        stage(&mut store, b"", b"new", 1_000).unwrap();
        assert!(matches!(
            read_mark(&*fresh, EXPIRY, EXPIRY_MAGIC).unwrap(),
            Mark::Holds(at) if at == 1_000 + EXPIRY_SLACK
        ));
    }

    #[test]
    fn quarantine_moves_permanent_and_staged_blobs_aside_clears_joined_and_cleans_up_on_repair() {
        let disk = disk();
        let root = disk.dir("b");
        let mut store = FileBlobStore::open(root.clone(), BlobConfig::default()).unwrap();
        store.mark_joined().unwrap();
        assert!(store.joined().unwrap());

        let perm_body = b"permanent-corrupt-body";
        let perm = put(&mut store, perm_body);
        let perm_shard = disk.dir(&shard_path(&perm));
        assert!(perm_shard.exists(&blob_name(&perm)).unwrap());

        assert_eq!(store.quarantine(&perm).unwrap(), Some(None));
        assert_eq!(store.quarantine(&perm).unwrap(), None);
        assert!(!store.joined().unwrap());
        assert!(store.stat(&perm).unwrap().is_none());
        assert!(!perm_shard.exists(&blob_name(&perm)).unwrap());
        assert!(perm_shard.exists(&corrupt_name(&perm)).unwrap());

        // Repairing the permanent blob via finish_copy removes the `.corrupt` file.
        let wid = store.begin().unwrap();
        store.write(wid, perm_body).unwrap();
        assert_eq!(store.finish_copy(wid, perm, perm.hash, None).unwrap(), None);
        assert!(store.stat(&perm).unwrap().is_some());
        assert!(!perm_shard.exists(&corrupt_name(&perm)).unwrap());

        // Quarantine a staged blob, confirm `joined.mark` is cleared, and confirm
        // replacement cleans up `corrupt-staged-*`.
        store.mark_joined().unwrap();
        assert!(store.joined().unwrap());
        let staged_body = b"staged-corrupt-body";
        let st = stage(&mut store, b"", staged_body, 5_000).unwrap();
        assert!(root.exists(&staged_name(Timestamp(5_000), &st)).unwrap());

        assert_eq!(store.quarantine(&st).unwrap(), Some(Some(Timestamp(5_000))));
        assert!(!store.joined().unwrap());
        assert!(store.stat(&st).unwrap().is_none());
        assert!(!root.exists(&staged_name(Timestamp(5_000), &st)).unwrap());
        assert!(
            root.exists(&corrupt_staged_name(Timestamp(5_000), &st))
                .unwrap()
        );

        let wid2 = store.begin().unwrap();
        store.write(wid2, staged_body).unwrap();
        assert_eq!(
            store
                .finish_copy(wid2, st, st.hash, Some(Timestamp(6_000)))
                .unwrap(),
            Some(Timestamp(6_000))
        );
        assert!(
            !root
                .exists(&corrupt_staged_name(Timestamp(5_000), &st))
                .unwrap()
        );
        assert_eq!(get(&store, &st), staged_body);
    }

    #[test]
    fn later_version_marks_are_refused_naming_version_and_left_untouched() {
        fn encode_mark_with_version(magic: [u8; 4], version: u32, value: u64) -> [u8; MARK_LEN] {
            let mut bytes = [0u8; MARK_LEN];
            bytes[0..4].copy_from_slice(&magic);
            bytes[4..8].copy_from_slice(&version.to_le_bytes());
            bytes[8..16].copy_from_slice(&value.to_le_bytes());
            let crc = crc32c(&bytes[..16]);
            bytes[16..20].copy_from_slice(&crc.to_le_bytes());
            bytes
        }

        fn write_raw(dir: &dyn Dir, name: &str, bytes: &[u8]) {
            let _ = remove_if_present(dir, name);
            let mut file = dir.create(name).unwrap();
            file.write_at(0, bytes).unwrap();
            file.sync().unwrap();
            drop(file);
            dir.sync().unwrap();
        }

        fn read_raw(dir: &dyn Dir, name: &str) -> Vec<u8> {
            let file = dir.open(name).unwrap();
            let mut bytes = vec![0u8; file.len().unwrap() as usize];
            assert!(read_full(&*file, 0, &mut bytes).unwrap());
            bytes
        }

        for version in [2u32, 0u32] {
            // 1. SWEPT and EXPIRY refuse open before touching subdirs or temp files.
            for (name, magic) in [(SWEPT, SWEPT_MAGIC), (EXPIRY, EXPIRY_MAGIC)] {
                let clock = SimClock::new(0);
                let disk = SimDisk::new(901 + u64::from(version), clock);
                let root = disk.dir("b");
                let raw = encode_mark_with_version(magic, version, 1234);
                write_raw(&*root, name, &raw);
                write_raw(&*root, SWEPT_TMP, b"keep-me");
                let err = match FileBlobStore::open(Arc::clone(&root), BlobConfig::default()) {
                    Ok(_) => panic!("expected open to refuse {name} version {version}"),
                    Err(err) => err,
                };
                match err {
                    StoreError::Corrupt(msg) => {
                        assert!(msg.contains(name), "msg={msg}");
                        assert!(msg.contains(&format!("version {version}")), "msg={msg}");
                        assert!(
                            msg.contains(&format!("version {MARK_VERSION}")),
                            "msg={msg}"
                        );
                    }
                    other => panic!("expected Corrupt for {name} v{version}, got {other:?}"),
                }
                assert_eq!(read_raw(&*root, name), raw);
                assert!(root.exists(SWEPT_TMP).unwrap());
                assert!(root.list_subdirs().unwrap().is_empty());

                let report = verify_blobs(&*root, false).unwrap();
                assert!(
                    report.findings.iter().any(|f| f.file == name
                        && f.detail.contains(&format!("version {version}"))),
                    "findings={:?}",
                    report.findings
                );
            }

            // 2. pinned, joined, and sync_mark refuse unsupported versions cleanly.
            let clock = SimClock::new(0);
            let disk = SimDisk::new(905 + u64::from(version), clock);
            let root = disk.dir("b");
            let store = FileBlobStore::open(Arc::clone(&root), BlobConfig::default()).unwrap();

            let p_name = pinned_name(0);
            let s_name = sync_name(0);
            let p_raw = encode_mark_with_version(PINNED_MAGIC, version, 7);
            let j_raw = encode_mark_with_version(JOINED_MAGIC, version, 1);
            let s_raw = encode_mark_with_version(SYNC_MAGIC, version, 9);
            write_raw(&*root, &p_name, &p_raw);
            write_raw(&*root, JOINED, &j_raw);
            write_raw(&*root, &s_name, &s_raw);

            match store.pinned(0) {
                Err(StoreError::Corrupt(msg)) => {
                    assert!(msg.contains(&p_name) && msg.contains(&format!("version {version}")));
                }
                other => panic!("expected Corrupt from pinned v{version}, got {other:?}"),
            }
            match store.joined() {
                Err(StoreError::Corrupt(msg)) => {
                    assert!(msg.contains(JOINED) && msg.contains(&format!("version {version}")));
                }
                other => panic!("expected Corrupt from joined v{version}, got {other:?}"),
            }
            match store.sync_mark(0) {
                Err(StoreError::Corrupt(msg)) => {
                    assert!(msg.contains(&s_name) && msg.contains(&format!("version {version}")));
                }
                other => panic!("expected Corrupt from sync_mark v{version}, got {other:?}"),
            }

            assert_eq!(read_raw(&*root, &p_name), p_raw);
            assert_eq!(read_raw(&*root, JOINED), j_raw);
            assert_eq!(read_raw(&*root, &s_name), s_raw);

            let report = verify_blobs(&*root, false).unwrap();
            for name in [p_name.as_str(), JOINED, s_name.as_str()] {
                assert!(
                    report.findings.iter().any(|f| f.file == name
                        && f.detail.contains(&format!("version {version}"))),
                    "missing finding for {name} v{version}: {:?}",
                    report.findings
                );
            }
        }

        // 3. Bit-flip CRC damage on a version-2 mark remains Mark::Damaged.
        let clock = SimClock::new(0);
        let disk = SimDisk::new(920, clock);
        let root = disk.dir("b");
        let mut flipped = encode_mark_with_version(SWEPT_MAGIC, 2, 1234);
        flipped[10] ^= 0x40;
        write_raw(&*root, SWEPT, &flipped);
        assert!(matches!(
            read_mark(&*root, SWEPT, SWEPT_MAGIC).unwrap(),
            Mark::Damaged
        ));
    }
}
