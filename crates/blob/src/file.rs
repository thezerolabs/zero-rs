//! Blobs kept as files, one file per blob.
//!
//! # Layout
//!
//! The store's directory holds 256 subdirectories named `00` to `ff`. A
//! blob lives in the subdirectory named after the first two hex digits of
//! its hash, in a file called `<hash>-<length>.blob`: the SHA-256 of the
//! content as 64 lowercase hex digits, a dash, and the length of the content
//! in decimal.
//!
//! A blob being written is a file called `write-<id>.tmp` in the store's
//! own directory, where `<id>` is the number of the write as twenty decimal
//! digits. It is laid out as a blob file from its first byte on. When it is
//! complete it is given its final name in its subdirectory as a second
//! name, a hard link, and then loses its first name. A blob that replaces a
//! damaged copy is given the second name `incoming.tmp` and renamed over
//! the copy. The store touches no other file.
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
//! # Reading
//!
//! `read` checks the length of the file and its header against the name it
//! was asked for, and the checksum of every chunk it returns bytes from. A
//! file that is shorter or longer than its name says, a header that does
//! not match the name, and a chunk that fails its checksum are
//! [`StoreError::Corrupt`]. A blob that is not there is
//! [`StoreError::NotFound`]. The file read last stays open, so reading a
//! blob piece by piece opens it once.
//!
//! The hash is not computed again when a blob is read. The checksums catch
//! damage; they do not catch a file that someone wrote on purpose with
//! other content and checksums to match.
//!
//! # Opening
//!
//! Opening obtains the 256 subdirectories, removes temporary files left
//! behind and syncs the store's directory. If a blob being written was left
//! behind, a `finish` may have been cut short between its link and the
//! sync of its subdirectory, so every subdirectory is synced. After opening,
//! every blob the store reports as held is durable.
//!
//! # Handles
//!
//! [`FileBlobStore::handle`] gives another handle onto the same store, for
//! another thread to use at the same time. The handles share the store's
//! limits, the numbering of writes and the stop described under Failures. A
//! write belongs to the handle that began it, and each handle keeps its own
//! file open for reading. A finish gives a name in a subdirectory and syncs
//! the subdirectory while no other handle looks a blob up there, so no
//! handle reports a blob before its name is durable. When two handles
//! finish the same content at once, both return its name and it is stored
//! once.
//!
//! # Failures
//!
//! When a storage operation of `begin`, `write` or `finish` fails, the
//! store stops, on every handle: that call and every later `begin`, `write`
//! and `finish` return an error, `contains` returns an error because the
//! store can no longer vouch for what is durable, and no new name is given.
//! `read` keeps working. Opening the store again starts from what the
//! directory really holds.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use sha2::{Digest, Sha256};
use zr_base::crc::crc32c_append;
use zr_base::crc32c;
use zr_core::{BlobRef, BlobStore, BlobWriteId, StoreError};
use zr_io::{Dir, File};

/// The largest blob the store's format is meant for: 1 TiB.
/// [`BlobConfig::max_blob`] cannot be set higher.
pub const MAX_BLOB_BYTES: u64 = 1 << 40;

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

/// Limits of a blob store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlobConfig {
    /// The largest blob accepted, in bytes. Default 64 MiB; at most
    /// [`MAX_BLOB_BYTES`].
    pub max_blob: u64,
    /// The largest number of blobs being written at once. Default 64; at
    /// least 1. Each one holds a file open.
    pub max_open_writes: usize,
}

impl Default for BlobConfig {
    fn default() -> BlobConfig {
        BlobConfig {
            max_blob: 64 * 1024 * 1024,
            max_open_writes: 64,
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
        Ok(())
    }
}

fn stopped() -> StoreError {
    StoreError::Io(io::Error::other(
        "the blob store stopped after an earlier storage error and must be opened again",
    ))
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

fn staging_name(id: u64) -> String {
    format!("write-{id:020}.tmp")
}

fn is_staging_name(name: &str) -> bool {
    name.strip_prefix("write-")
        .and_then(|rest| rest.strip_suffix(".tmp"))
        .is_some_and(|digits| digits.len() == 20 && digits.bytes().all(|b| b.is_ascii_digit()))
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

/// A blob being written.
struct Staging {
    file: Box<dyn File>,
    len: u64,
    hasher: Sha256,
    /// CRC-32C of the content written so far, to check what reads back
    /// against.
    crc: u32,
}

/// A blob file open for reading, with one of its chunks in memory.
struct OpenBlob {
    blob: BlobRef,
    file: Box<dyn File>,
    header_crc: u32,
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
        let start = index * CHUNK as u64;
        let size = (self.blob.len - start).min(CHUNK as u64) as usize;
        self.frame.resize(size + 4, 0);
        let at = HEADER as u64 + index * (CHUNK as u64 + 4);
        if !read_full(&*self.file, at, &mut self.frame)? {
            return Err(StoreError::Corrupt(format!(
                "the file of blob {} ends inside chunk {index}",
                self.blob
            )));
        }
        let (data, stored) = self.frame.split_at(size);
        if le_u32(stored, 0) != chunk_crc(self.header_crc, index, data) {
            return Err(StoreError::Corrupt(format!(
                "chunk {index} of blob {} fails its checksum",
                self.blob
            )));
        }
        self.loaded = Some(index);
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

/// What the handles onto one store share.
struct Shared {
    root: Arc<dyn Dir>,
    /// The subdirectories `00` to `ff`, by first byte of the hash.
    shards: Vec<Arc<dyn Dir>>,
    /// For each subdirectory, how many names have been given in it. A finish
    /// holds it for writing from before it gives a name until the
    /// subdirectory is synced, and a blob is looked up by name while it is
    /// held for reading, so that no handle finds a name before it is
    /// durable.
    names: Vec<RwLock<u64>>,
    config: BlobConfig,
    next_id: AtomicU64,
    /// The writes in progress, on every handle.
    open_writes: AtomicUsize,
    handles: AtomicUsize,
    failed: AtomicBool,
    /// How many blob files a new copy has replaced. A handle that keeps a
    /// file open opens it again when this has moved.
    replaced: AtomicU64,
}

impl Shared {
    fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    fn stop(&self) {
        self.failed.store(true, Ordering::SeqCst);
    }

    fn names_read(&self, index: usize) -> RwLockReadGuard<'_, u64> {
        self.names[index].read().unwrap_or_else(|e| e.into_inner())
    }

    fn names_write(&self, index: usize) -> RwLockWriteGuard<'_, u64> {
        self.names[index].write().unwrap_or_else(|e| e.into_inner())
    }

    /// Gives the file of write `id` the name of `blob` in its subdirectory,
    /// over what `found` says is there, and syncs the subdirectory. `names`
    /// is the count of that subdirectory, held for writing.
    fn give_name(&self, blob: &BlobRef, id: u64, found: &Found, names: &mut u64) -> io::Result<()> {
        let shard = &*self.shards[blob.hash[0] as usize];
        let name = blob_name(blob);
        let staged = staging_name(id);
        if let Found::Nothing = found {
            self.root.link_into(&staged, &shard_name(blob), &name)?;
        } else {
            // The copy there is damaged, or could not be read. The new one
            // replaces it in one step, so that a crash leaves one or the
            // other under the name: the old one may be whole after all.
            self.root.link_into(&staged, &shard_name(blob), INCOMING)?;
            shard.rename(INCOMING, &name)?;
            self.replaced.fetch_add(1, Ordering::SeqCst);
        }
        *names += 1;
        shard.sync()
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
    writes: BTreeMap<u64, Staging>,
    /// The blob file read last, kept open.
    open: RefCell<Option<OpenBlob>>,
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
    /// A `max_blob` over [`MAX_BLOB_BYTES`] and a `max_open_writes` of zero
    /// are [`StoreError::Invalid`]. Temporary files left by a crash are
    /// removed. The limits apply to new blobs only: blobs already stored are
    /// read whatever their size.
    pub fn open(dir: Arc<dyn Dir>, config: BlobConfig) -> Result<FileBlobStore, StoreError> {
        config.check()?;
        let left_over: Vec<String> = dir
            .list()?
            .into_iter()
            .filter(|name| is_staging_name(name))
            .collect();
        // A blob being written still there means a finish may have been cut
        // short after its link, before the sync of its subdirectory.
        let unsettled = !left_over.is_empty();
        let mut shards = Vec::with_capacity(SHARDS);
        for index in 0..SHARDS {
            let shard = dir.subdir(&format!("{index:02x}"))?;
            let stale = shard.exists(INCOMING)?;
            if stale {
                remove_if_present(&*shard, INCOMING)?;
            }
            if stale || unsettled {
                shard.sync()?;
            }
            shards.push(shard);
        }
        for name in &left_over {
            remove_if_present(&*dir, name)?;
        }
        dir.sync()?;
        Ok(FileBlobStore::with(Arc::new(Shared {
            root: dir,
            shards,
            names: (0..SHARDS).map(|_| RwLock::new(0)).collect(),
            config,
            next_id: AtomicU64::new(1),
            open_writes: AtomicUsize::new(0),
            handles: AtomicUsize::new(1),
            failed: AtomicBool::new(false),
            replaced: AtomicU64::new(0),
        })))
    }

    fn with(shared: Arc<Shared>) -> FileBlobStore {
        FileBlobStore {
            shared,
            writes: BTreeMap::new(),
            open: RefCell::new(None),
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

    /// Whether `file` holds `blob`, checked from the first byte to the last.
    /// A file that cannot be read counts as not holding it.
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
            at += self.frame.len() as u64;
        }
        true
    }

    /// What is under the name of `blob` now, with the count of names given
    /// in its subdirectory at the time.
    fn look(&mut self, blob: &BlobRef) -> Result<(Found, u64), PublishError> {
        let shared = self.shared.clone();
        let index = blob.hash[0] as usize;
        let name = blob_name(blob);
        let (file, given) = {
            let names = shared.names_read(index);
            if shared.failed() {
                return Err(PublishError::Stopped);
            }
            if !shared.shards[index].exists(&name)? {
                return Ok((Found::Nothing, *names));
            }
            (shared.shards[index].open(&name), *names)
        };
        // The file is open, so it is read through without holding up the
        // lookups in its subdirectory. A name given there meanwhile shows in
        // the count.
        let found = match file {
            Ok(file) if self.intact(&*file, blob) => Found::Whole,
            _ => Found::Damaged,
        };
        Ok((found, given))
    }

    /// Completes the file `staged` of `blob`, written by write `id`, and
    /// puts it in place under its final name, durably. `staged_crc` is the
    /// checksum of the content written to it.
    fn publish(
        &mut self,
        blob: &BlobRef,
        id: u64,
        staged: &mut dyn File,
        staged_crc: u32,
    ) -> Result<(), PublishError> {
        let (mut found, mut given) = self.look(blob)?;
        if let Found::Whole = found {
            return Ok(());
        }
        let head = header(blob);
        let header_crc = le_u32(&head, 48);
        let mut done = 0;
        let mut check = 0;
        for index in 0..chunk_count(blob.len) {
            let size = (blob.len - done).min(CHUNK as u64) as usize;
            let at = file_offset(done);
            self.frame.resize(size, 0);
            if !read_full(staged, at, &mut self.frame)? {
                return Err(PublishError::Damaged(format!(
                    "the written bytes of blob {blob} end after {done} bytes"
                )));
            }
            check = crc32c_append(check, &self.frame);
            let crc = chunk_crc(header_crc, index, &self.frame);
            staged.write_at(at + size as u64, &crc.to_le_bytes())?;
            done += size as u64;
        }
        if check != staged_crc {
            return Err(PublishError::Damaged(format!(
                "the written bytes of blob {blob} did not read back as they were written"
            )));
        }
        staged.write_at(0, &head)?;
        staged.sync()?;
        let shared = self.shared.clone();
        let index = blob.hash[0] as usize;
        loop {
            let mut names = shared.names_write(index);
            if shared.failed() {
                return Err(PublishError::Stopped);
            }
            if *names == given {
                // No name has been given in the subdirectory since the look,
                // so what it found is still there.
                if let Err(e) = shared.give_name(blob, id, &found, &mut names) {
                    // Before another finish can give a name there.
                    shared.stop();
                    return Err(e.into());
                }
                return Ok(());
            }
            drop(names);
            // Another finish has given a name there, perhaps this one.
            (found, given) = self.look(blob)?;
            if let Found::Whole = found {
                return Ok(());
            }
        }
    }

    /// Opens the file of `blob` and checks its length and header. When the
    /// store must `vouch` that the blob is durable, a stopped store fails.
    fn open_blob(
        &self,
        blob: &BlobRef,
        vouch: bool,
        replaced: u64,
    ) -> Result<OpenBlob, StoreError> {
        if blob.len > MAX_BLOB_BYTES {
            return Err(StoreError::NotFound);
        }
        let name = blob_name(blob);
        let index = blob.hash[0] as usize;
        let opened = {
            // No finish is giving a name in the subdirectory meanwhile, so a
            // name found is durable.
            let _names = self.shared.names_read(index);
            if vouch && self.shared.failed() {
                return Err(stopped());
            }
            self.shared.shards[index].open(&name)
        };
        let file = match opened {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(StoreError::NotFound),
            Err(e) => return Err(e.into()),
        };
        let len = file.len()?;
        let expected_len = file_len(blob.len);
        if len != expected_len {
            let how = if len < expected_len {
                "shorter"
            } else {
                "longer"
            };
            return Err(StoreError::Corrupt(format!(
                "blob file {name} is {len} bytes, {how} than the {expected_len} bytes its name \
                 stands for"
            )));
        }
        let expected = header(blob);
        let mut found = [0u8; HEADER];
        if !read_full(&*file, 0, &mut found)? {
            return Err(StoreError::Corrupt(format!(
                "blob file {name} ends inside its header"
            )));
        }
        if found != expected {
            let what = if found[0..4] != MAGIC || le_u32(&found, 48) != crc32c(&found[..48]) {
                "is damaged".to_string()
            } else if le_u32(&found, 4) != VERSION {
                format!(
                    "has format version {}; this code reads version {VERSION}",
                    le_u32(&found, 4)
                )
            } else {
                "does not match the file's name".to_string()
            };
            return Err(StoreError::Corrupt(format!(
                "the header of blob file {name} {what}"
            )));
        }
        Ok(OpenBlob {
            blob: *blob,
            file,
            header_crc: le_u32(&expected, 48),
            frame: Vec::new(),
            loaded: None,
            replaced,
        })
    }

    /// Runs `f` on the open file of `blob`, opening it unless it is the one
    /// already open and no file has been replaced since. `vouch` is as for
    /// [`FileBlobStore::open_blob`].
    fn with_blob<R>(
        &self,
        blob: &BlobRef,
        vouch: bool,
        f: impl FnOnce(&mut OpenBlob) -> Result<R, StoreError>,
    ) -> Result<R, StoreError> {
        let mut slot = self.open.borrow_mut();
        let replaced = self.shared.replaced.load(Ordering::SeqCst);
        if slot
            .as_ref()
            .is_none_or(|open| open.blob != *blob || open.replaced != replaced)
        {
            *slot = None;
            *slot = Some(self.open_blob(blob, vouch, replaced)?);
        }
        match slot.as_mut() {
            Some(open) => f(open),
            None => Err(StoreError::NotFound),
        }
    }
}

impl Drop for FileBlobStore {
    /// Changes nothing on the disk. What the writes in progress on this
    /// handle wrote is removed when the store is opened again.
    fn drop(&mut self) {
        self.shared
            .open_writes
            .fetch_sub(self.writes.len(), Ordering::SeqCst);
        self.shared.handles.fetch_sub(1, Ordering::SeqCst);
    }
}

impl BlobStore for FileBlobStore {
    /// Starts a new blob. More writes in progress than `max_open_writes`,
    /// counted over every handle, is [`StoreError::Invalid`].
    fn begin(&mut self) -> Result<BlobWriteId, StoreError> {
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
        let file = match shared.root.create(&staging_name(id)) {
            Ok(file) => file,
            Err(e) => {
                shared.open_writes.fetch_sub(1, Ordering::SeqCst);
                shared.stop();
                return Err(e.into());
            }
        };
        self.writes.insert(
            id,
            Staging {
                file,
                len: 0,
                hasher: Sha256::new(),
                crc: 0,
            },
        );
        Ok(BlobWriteId(id))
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
        let Some(staging) = self.writes.get_mut(&id.0) else {
            return Err(unknown(id));
        };
        if data.len() as u64 > max - staging.len.min(max) {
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
        let mut at = staging.len;
        let mut rest = data;
        while !rest.is_empty() {
            let room = CHUNK - (at % CHUNK as u64) as usize;
            let (piece, tail) = rest.split_at(room.min(rest.len()));
            if let Err(e) = staging.file.write_at(file_offset(at), piece) {
                self.shared.stop();
                return Err(e.into());
            }
            at += piece.len() as u64;
            rest = tail;
        }
        staging.hasher.update(data);
        staging.crc = crc32c_append(staging.crc, data);
        staging.len += data.len() as u64;
        Ok(())
    }

    /// Makes the blob durable under its name and returns the name.
    ///
    /// An id that is not in progress on this handle is
    /// [`StoreError::Invalid`]. If the written bytes do not read back as
    /// they were written, the blob is dropped with [`StoreError::Corrupt`]
    /// and the store carries on.
    fn finish(&mut self, id: BlobWriteId) -> Result<BlobRef, StoreError> {
        if self.shared.failed() {
            return Err(stopped());
        }
        let Some(mut staging) = self.writes.remove(&id.0) else {
            return Err(unknown(id));
        };
        let blob = BlobRef {
            hash: staging.hasher.finalize().into(),
            len: staging.len,
        };
        let published = self.publish(&blob, id.0, &mut *staging.file, staging.crc);
        drop(staging.file);
        // The file of the write is closed, so its place is free.
        self.shared.open_writes.fetch_sub(1, Ordering::SeqCst);
        match published {
            Ok(()) => {
                // Best effort: a first name that stays is removed at the
                // next open.
                let _ = remove_if_present(&*self.shared.root, &staging_name(id.0));
                Ok(blob)
            }
            Err(PublishError::Damaged(what)) => {
                let _ = remove_if_present(&*self.shared.root, &staging_name(id.0));
                Err(StoreError::Corrupt(what))
            }
            Err(PublishError::Stopped) => Err(stopped()),
            Err(PublishError::Io(e)) => {
                self.shared.stop();
                Err(e.into())
            }
        }
    }

    /// Abandons a blob being written and removes what was written. An id
    /// that is not in progress on this handle is ignored.
    fn abort(&mut self, id: BlobWriteId) {
        if let Some(staging) = self.writes.remove(&id.0) {
            self.shared.open_writes.fetch_sub(1, Ordering::SeqCst);
            drop(staging.file);
            if !self.shared.failed() {
                let _ = remove_if_present(&*self.shared.root, &staging_name(id.0));
            }
        }
    }

    /// Whether the store holds the blob durably. A file under the blob's
    /// name whose length or header is wrong is [`StoreError::Corrupt`].
    fn contains(&self, blob: &BlobRef) -> Result<bool, StoreError> {
        if self.shared.failed() {
            return Err(stopped());
        }
        match self.with_blob(blob, true, |_| Ok(())) {
            Ok(()) => Ok(true),
            Err(StoreError::NotFound) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Reads from a stored blob at `offset`. Fills `buf` unless the blob
    /// ends first, and returns 0 at or past the end.
    fn read(&self, blob: &BlobRef, offset: u64, buf: &mut [u8]) -> Result<usize, StoreError> {
        self.with_blob(blob, false, |open| {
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

    /// Another handle, from [`FileBlobStore::handle`].
    fn share(&self) -> Option<Box<dyn BlobStore>> {
        Some(Box::new(self.handle()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn shard_path(blob: &BlobRef) -> String {
        format!("b/{}", &blob.hex()[..2])
    }

    #[test]
    fn names_follow_the_hash_and_the_length() {
        let blob = BlobRef::from_hex(ABC, 3).unwrap();
        assert_eq!(blob_name(&blob), format!("{ABC}-3.blob"));
        assert_eq!(staging_name(7), "write-00000000000000000007.tmp");
        assert!(is_staging_name(&staging_name(7)));
        assert!(is_staging_name(&staging_name(u64::MAX)));
        for other in [
            "",
            "write-7.tmp",
            "write-00000000000000000007",
            "write-0000000000000000000x.tmp",
            "incoming.tmp",
            "notes.txt",
        ] {
            assert!(!is_staging_name(other), "{other:?}");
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
    }

    struct CountingFile {
        inner: Box<dyn File>,
        written: Arc<AtomicU64>,
    }

    impl File for CountingFile {
        fn len(&self) -> io::Result<u64> {
            self.inner.len()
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
        let defaults = BlobConfig::default();
        assert_eq!(defaults.max_blob, 64 * 1024 * 1024);
        assert_eq!(defaults.max_open_writes, 64);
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
        assert_eq!(dir.list().unwrap(), vec![staging_name(1)]);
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
        drop(store);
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
        assert!(disk.corrupt("b", &staging_name(id.0), 500, 0x01));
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
            vec![staging_name(theirs.0)],
            "what a dropped handle was writing stays until the store is opened again"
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
}
