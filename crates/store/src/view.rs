//! A key-value view held in memory and made durable by a journal.
//!
//! The whole view lives in a sorted map. Every committed batch is first
//! appended to a journal file and synced; only then does the map change.
//! When the journal has grown large compared with the live data, the map is
//! written out as a new base file and a new, empty journal is started: in
//! one step when the view is small, and otherwise over the commits that
//! follow, a bounded part with each of them. Batches handed over to be
//! written in the background are compacted over the groups they go out in,
//! with every write and sync in flight between calls.
//!
//! # Files
//!
//! The store's state has a generation number, which goes up by one at each
//! compaction. A number `<G>` in a file name is the generation as twenty
//! decimal digits, padded with zeros.
//!
//! * `view-<G>.base` holds every entry and the checkpoint as they were when
//!   generation `G` began. Generation 0 has no base file: it began empty,
//!   with checkpoint zero.
//! * `view-<G>.journal` holds the batches committed during generation `G`,
//!   in order.
//! * `view-<G>.base.tmp` and `view-<G>.journal.tmp` are files being written.
//!   Each gets its final name only after it has been synced. A base file
//!   that is written over several commits or groups keeps its temporary
//!   name through all of them.
//! * `view.open`, the mark, is an empty file that every open makes before it
//!   changes anything and that a clean stop removes: see Opening and
//!   Stopping.
//!
//! The store touches no other file in its directory. All numbers in the
//! files are little-endian.
//!
//! # Journal format
//!
//! A journal file is a 24-byte header followed by records. Each record
//! starts on a multiple of the journal's write unit, which the header holds,
//! and is followed by zeros up to the next one; the header is alone in the
//! first unit, followed by zeros too. The unit is the write unit of the
//! directory's files when the journal was created (`Dir::write_unit`): the
//! largest span of the file a write may rewrite. So a record is never
//! written into a unit that holds part of an earlier one, and a crash that
//! tears the record being written cannot reach a record already
//! acknowledged (D501).
//!
//! | Bytes  | Field                                 |
//! |--------|---------------------------------------|
//! | 0..4   | magic, the ASCII letters `ZRVJ`       |
//! | 4..8   | format version, `2`                   |
//! | 8..16  | generation                            |
//! | 16..20 | write unit in bytes, a power of two   |
//! | 20..24 | CRC-32C of bytes 0..20                |
//!
//! Version 1, which 0.2.0 wrote, has a 20-byte header without the unit (the
//! checksum is at 16..20, over bytes 0..16) and its records follow one
//! another with nothing between them. It is read, and never appended to: see
//! Opening.
//!
//! A record is one committed batch, or one group of submitted batches (see
//! Submitting): a 16-byte header and a payload.
//!
//! | Bytes  | Field                                                         |
//! |--------|---------------------------------------------------------------|
//! | 0..4   | magic, the ASCII letters `ZRVR`                               |
//! | 4..8   | payload length in bytes, at most [`MAX_BATCH_BYTES`]          |
//! | 8..12  | CRC-32C of the payload                                        |
//! | 12..16 | CRC-32C of: the generation (8 bytes), the offset of this      |
//! |        | record in the file (8 bytes), then bytes 0..12 of this header |
//!
//! Because the header checksum covers the generation and the offset, bytes
//! that were a record somewhere else are not taken for a record here.
//!
//! A copy is a record that an open writes after a stop that was not clean
//! (see Opening). Its header is a record's, with the magic `ZRVC`, and its
//! payload, of at most [`MAX_BATCH_BYTES`] and 8 bytes, is the offset of
//! the record whose batch it holds (8 bytes) followed by that record's
//! payload. A copy of a copy names the record the first one copied.
//!
//! The payload is:
//!
//! | Bytes  | Field                                                         |
//! |--------|---------------------------------------------------------------|
//! | 0..8   | checkpoint of the batch                                       |
//! | 8..12  | number of puts                                                |
//! | 12..16 | number of deletes                                             |
//! | ..     | each put: key length (4 bytes), value length (4 bytes), key,  |
//! |        | value                                                         |
//! | ..     | each delete: key length (4 bytes), key                        |
//!
//! Puts and deletes are in the order the batch gave them, and replaying a
//! record applies its puts and then its deletes, as a commit does.
//!
//! # Base format
//!
//! A base file is a 48-byte header followed by the entries, in one of two
//! forms. Version 1 holds the entries themselves, and is what a compaction
//! done in one step writes. Version 2 holds parts, and is what a compaction
//! spread over several commits writes. Both are read.
//!
//! | Bytes  | Field                                                  |
//! |--------|--------------------------------------------------------|
//! | 0..4   | magic, the ASCII letters `ZRVB`                        |
//! | 4..8   | format version, `1` or `2`                             |
//! | 8..16  | generation                                             |
//! | 16..24 | checkpoint                                             |
//! | 24..32 | number of entries (version 1) or of parts (version 2)  |
//! | 32..40 | length in bytes of everything after the header         |
//! | 40..44 | CRC-32C of everything after the header                 |
//! | 44..48 | CRC-32C of bytes 0..44                                 |
//!
//! In version 1, each entry is the key length (4 bytes), the value length
//! (4 bytes), the key and the value. Entries are in strictly ascending order
//! of their keys, compared byte by byte.
//!
//! In version 2, each part is a length (4 bytes) followed by that many
//! bytes, laid out as the payload of a journal record. A part holds either
//! entries copied from the map, as puts in ascending order of their keys,
//! or a batch that was committed while the file was being written. The
//! entries of the file are what an empty view holds after every part has
//! been applied to it in order, as records are replayed, and the checkpoint
//! of the last part is the one in the header.
//!
//! # Committing
//!
//! A commit is one record, written with the zeros that pad it to the
//! journal's unit in one write at the end of the journal, and followed by
//! one sync. The map and the checkpoint change only after
//! the sync has succeeded, so a commit that returns an error has changed
//! nothing that can be read. A batch that is empty and repeats the current
//! checkpoint changes nothing and writes nothing.
//!
//! The map is shared with the store's readers (see `ViewStore::reader`),
//! which read it from other threads under a read lock. A commit takes the
//! write lock only to change the map once the sync has succeeded, and a
//! compaction only reads the map, so no read waits for a write or a sync.
//! Under the write lock, a put of a key that is already there copies its
//! value into the buffer the map holds, when it fits; only a key that is
//! new is given buffers of its own.
//!
//! # Reading
//!
//! `get` copies the value under the read lock. `scan` copies the entries
//! it is to visit a page at a time. Under the read lock it copies entries
//! in key order until they come to [`ViewConfig::scan_page_bytes`], one at
//! least; it lets the lock go, calls the visitor with each entry of the
//! page, and takes the lock again to go on from the key after the last
//! one. The visitor never runs under the lock: no commit waits for it,
//! however long it takes, and it may read the view it is scanning.
//!
//! A page is the view as it was at one moment, between two commits. A scan
//! of more than one page is not: a batch committed while the visitor works
//! through a page shows in the pages after it and not in those before. A
//! scan still visits keys in ascending order, each once at most, and every
//! entry it visits was durable when it was copied.
//!
//! # Submitting
//!
//! `ViewStore::submit` hands a batch over without waiting for it to be
//! durable. The store writes the batches it is given so in groups, one write
//! and sync in flight at a time, through the journal's asynchronous
//! write-and-sync (`File::begin_write_sync`):
//!
//! * A batch taken when no write is in flight goes out at once, alone.
//!   Batches taken while one is wait for it.
//! * `ViewStore::poll_durable` collects the write once it is done, and the
//!   batches that waited go out together as the next group. The batches of
//!   the group whose write is done are applied to the map one at a time,
//!   each whole and with its checkpoint under one hold of the write lock,
//!   and at most [`ViewConfig::max_apply_entries`] entries in one call, but
//!   for a batch that alone holds more: the calls that follow apply the
//!   rest. A batch counts as durable once it is applied.
//! * A group is one record, written with its padding in one write at the end
//!   of the journal and followed by one sync, as a commit's is. Its payload
//!   is laid out as any record's: its checkpoint is that of its last batch,
//!   then come the puts of every batch, in order, and then their deletes,
//!   less each delete of a key that a later batch of the group puts. Replayed
//!   like any record, it leaves every key as the batches applied one after
//!   another leave it. A group holds as many of the oldest batches waiting
//!   as fit in a record of [`ViewConfig::max_batch_bytes`].
//! * What a commit does before its record, the move off a retired journal
//!   and the steps of a compaction, a group does before its record too, when
//!   it is about to go out. No write is in flight then, and such a group
//!   waits until every record written has been applied, so a compaction
//!   copies the map with every group before it. The parts a step copies go
//!   out in flight with the group, and its end comes over the calls after
//!   it (see Compaction, Over groups).
//! * While the caller says it is catching up (`ViewStore::set_catching_up`),
//!   far behind what it follows and with more batches to hand over at once,
//!   the batches that wait are held back, even with no write in flight,
//!   until they come to half of [`ViewConfig::max_pending_bytes`]. They then
//!   go out as one group, and the next half fills while it is written: one
//!   write and one sync for many batches, where each would otherwise go out
//!   nearly alone. Once the caller says it is not, what waits goes out as
//!   soon as no write is in flight. A held-back batch is like any other that
//!   waits: durable, applied
//!   and read only once the sync of its group is done, and written out
//!   first by a commit or a compaction.
//! * The store holds batches, waiting and being written, up to
//!   [`ViewConfig::max_pending_bytes`]; a batch that would take it over is
//!   given back, unless the store holds nothing, and what is held back goes
//!   out then, so that room is made for it.
//! * Nothing in `submit`, `poll_durable` or `set_catching_up` waits for a
//!   write or a sync, of a file or of the directory, and none of them
//!   begins more than one sync of the directory. There is one exception,
//!   made once: the move off a retired journal (see Opening) is made by
//!   the first group as a commit makes it, on the caller's thread.
//!   `commit` and `compact` wait, as they always have.
//! * A batch taken counts as a commit (`ViewStore::commit_count`) as it is
//!   taken, not once it is durable, and `ViewStore::submit_if_count` takes a
//!   batch only at the count it is given. A step that hands over its batch
//!   while those before it are being written thus reads a count that holds
//!   them, and a batch worked out over a view that something else has
//!   committed to since is not taken.
//!
//! So a batch is read only once the sync of its group has succeeded, as a
//! committed one is, and after a crash the journal holds every group whole
//! or not at all: only the last record can be torn, and a torn record is
//! cut off when the store is opened. A commit, and a call to
//! [`FileViewStore::compact`], first waits for every batch taken before it,
//! so batches committed and submitted are applied in the order they were
//! given. These calls, `poll_durable` and `wait_durable` are made on the
//! thread that submitted: a file written through `io_uring` gives the
//! outcome of a write only to the thread that began it.
//!
//! # Compaction
//!
//! Before a commit appends its record, it checks the journal. The journal
//! is due for compaction when the records in it take at least
//! `compact_min_bytes`, and at least `compact_ratio` times the size of the
//! live entries. What the commit then does depends on that size.
//!
//! ## In one step
//!
//! If the live entries take no more than
//! [`ViewConfig::compact_step_bytes`], the store first moves to the next
//! generation:
//!
//! 1. the base file of the new generation is written under its temporary
//!    name, synced and renamed, and the directory is synced;
//! 2. the journal of the new generation, holding only its header, is
//!    written under its temporary name, synced and renamed, and the
//!    directory is synced;
//! 3. the files of the old generation are removed.
//!
//! The directory is synced after each rename, and not once after both, so
//! that the journal of a generation never has its name before the base file
//! of that generation is durable. Nothing then depends on the order in
//! which a file system saves changes to a directory that were not synced.
//!
//! ## Over several commits
//!
//! If the live entries take more, the commit that finds the journal due
//! creates the base file of the next generation under its temporary name.
//! That commit, and each one after it until the file is whole, takes the
//! compaction a step further before it appends its record:
//!
//! 1. It copies the entries that follow the last one copied, in key order,
//!    into the file, in parts of about 1 MiB, until it has copied as much
//!    as `compact_step_bytes` and the size of its own batch together, or
//!    until no entry is left.
//! 2. If entries are left, it writes its own batch into the file as one
//!    more part and syncs the file. Then it appends its record to the
//!    journal as every commit does: the journal of the old generation takes
//!    every batch until the compaction has ended.
//! 3. If no entry is left, the file holds the view as it is. Its header is
//!    written, and the store moves to the next generation as in a
//!    compaction of one step, from the sync of the base file on. The record
//!    of this commit is the first in the new journal.
//!
//! Why the file is right: the copy goes through the keys once, in order,
//! so every key is in one part of copied entries at most, with the value
//! the map held for it when that part was copied. A batch committed after
//! that is in the file as a later part. Applying the parts in order
//! therefore gives, for every key up to the last one copied, what the map
//! holds for it now, and once no key is left that is the whole map. Where a
//! batch touches a key the copy has not reached, the copy finds the key as
//! the batch left it.
//!
//! A commit copies the size of its own batch on top of the step, so that a
//! compaction ends whatever the batches add ahead of it: with each commit,
//! what is left to copy shrinks by the step at least. It costs this: while
//! a compaction is under way a commit writes its batch twice and syncs two
//! files, and the base file is larger than the entries by the batches
//! committed meanwhile. A compaction is never done on another thread; the
//! store does nothing between two calls. [`FileViewStore::compact`] takes a
//! compaction that is under way to its end in one call.
//!
//! ## Over groups
//!
//! Batches handed over with `submit` go out in groups, and a group that
//! finds the journal due begins a compaction spread over groups, however
//! small the view: so a view no larger than a step is copied by that group
//! alone, into a base file of version 2. Each group takes the compaction a
//! step further before its record, as a commit does, copying up to
//! `compact_step_bytes` (64 MiB at most) and its own size. The parts it
//! copies and the group itself, as one more part, go out as one write and
//! sync of the base file, in flight together with the group's record in
//! the journal, which is begun last. The batches of the group are durable,
//! applied and read once both have landed; until then no group follows.
//!
//! Once a group finds no entry left to copy, the file holds the view, and
//! no group goes out until the store has moved to the next generation: the
//! batches handed over meanwhile wait, and count against
//! `max_pending_bytes`. The calls that poll the store, `poll_durable` and
//! `commit` and `compact` through it, take the move a stage further, each
//! as far as what has landed allows, beginning one sync of the directory at
//! most and never waiting for one:
//!
//! 1. once the parts are durable, the header of the base file is written and
//!    synced, and the journal of the next generation, holding only its
//!    header, is created under its temporary name, written and synced, both
//!    in flight at once;
//! 2. once both have landed, the base file is renamed, and a sync of the
//!    directory begins;
//! 3. once it has landed, the journal is renamed, and a second sync of the
//!    directory begins;
//! 4. once that has landed, the store moves to the next generation, removes
//!    the files of the old one, and sends what waits.
//!
//! The order on the disk is that of a compaction in one step, so a crash at
//! any point opens as the old generation, whose journal holds every group,
//! or as the new one, whose base file holds them too. So, once the last
//! group's writes have landed, four polls with each one's writes landed
//! before it take the store to the next generation, and the fourth sends
//! what waits.
//!
//! # Opening
//!
//! Opening decides which files count from their names alone. Temporary
//! files are removed. The generation is the highest one that has a base
//! file, or 0 if there is no base file. The state is that base file with
//! that generation's journal replayed on top. If that journal does not
//! exist, a compaction stopped between steps 1 and 2: the directory is
//! synced, as step 1 does, and an empty journal is created. A journal of a
//! higher generation than any base file means a base file has been lost,
//! which is [`StoreError::Corrupt`]. Before a compaction gives a new base
//! or journal its final name (or an open creates a missing journal), it
//! creates `view.unsynced`, and removes it only after the directory sync
//! covering the journal's name succeeds. An open that finds `view.unsynced`
//! treats the newest generation's names as in doubt: it writes and syncs
//! that generation's base and journal anew, removes `view.unsynced` and
//! syncs the directory before removing any file of a lower generation. A
//! crash at any step of a compaction, even after an earlier failed directory
//! sync and reopen, therefore opens as the old generation or as the new one,
//! and both hold the same entries.
//!
//! A compaction spread over several commits that had not come to its end
//! leaves only a temporary file. It is removed like any other, the store
//! opens as the old generation, whose journal holds every batch, and the
//! compaction starts again from the first key when a commit next finds the
//! journal due.
//!
//! Replaying the journal stops at the first record that is incomplete or
//! fails a checksum. What follows it, at places where a record can start,
//! says what the damage is:
//!
//! * A whole copy, with nothing but damaged copies between: the damage is a
//!   write that a failed sync did not save, or a copy that an open could
//!   not sync, and the copy stands for it. It must name the damaged record,
//!   unless that one's header says it is a copy, or the last whole record
//!   before it, whose batch it must then hold: a copy written after a copy
//!   that a failed sync did not save can find the bytes that copy was
//!   written over. Replaying goes on from the copy.
//! * The header of the record of a batch, whole or not: the damage is in
//!   the middle of the journal, and opening fails with
//!   [`StoreError::Corrupt`].
//! * Neither: it is a tail torn by a crash. The batch was never
//!   acknowledged, and the file is cut back to where that record starts.
//!
//! The zeros after a record that the record of a batch follows are
//! checked, since they were synced with it; those before a copy and those
//! after the last record are not, since a write whose sync failed, or that
//! a crash tore, may have left them otherwise. Where those after the last
//! record are damaged, or the file stops before their end, the open writes
//! them again before anything goes after them. A copy right after the
//! record it names, or after another copy of it, must hold the same batch,
//! and is not applied again. A copy anywhere else, a damaged base file, a
//! damaged journal header, a record that cannot be parsed and a checkpoint
//! that goes backwards are [`StoreError::Corrupt`].
//!
//! Then, before it cuts or writes a journal or creates one, opening makes
//! the mark, unless it is there; a directory that refuses an empty file refuses the open, naming
//! the view. A clean stop removes the mark (see Stopping), so finding it
//! means that the store before stopped otherwise: its process died, or a
//! write or a sync failed. A record whose sync failed without a crash still
//! looks whole in the cache, but the failed sync may not have saved it, and
//! a later sync does not write it again: the system no longer counts it as
//! changed. Only the last record can be in that state, because nothing is
//! appended after a failure. So an open that finds the mark writes a copy of
//! the last record after the end of the journal, padded to the unit, and
//! syncs the journal (D514). It never writes over a record. The copy needs
//! room: on a full disk the open is refused, naming the view, until there
//! is room. An open that finds no mark writes nothing into the journal but
//! damaged or missing zeros after the last record, and syncs it only to
//! make them or a cut durable: the store before stopped cleanly, or a crash
//! of the machine has emptied the cache since, and what the open read is on
//! the device.
//!
//! A journal laid out on a unit smaller than the directory's, which is
//! every journal of version 1, is replayed and then retired: it takes no
//! more records, copies included. Opening it writes its last record again
//! in place, the same bytes, with the zeros after it (in a journal not laid
//! out on units, together with the file header when it is the first
//! record), whether or not it finds the mark, and syncs it, as 0.2.0 does
//! (D514). It writes nothing else into it, so a store that is opened and
//! stopped cleanly with nothing committed leaves its files as it found
//! them, and one that refuses to open leaves them so too. The first
//! commit moves the store to the next generation before it writes anything,
//! as a compaction in one step does, so the journal's records are in the
//! new base file and every record from then on goes into a journal laid out
//! on the directory's unit. A journal laid out on a larger unit keeps it,
//! which is also a multiple of the directory's.
//!
//! One case is knowingly decided on the safe side. If a batch carries, at
//! exactly the right place, bytes that form a record header for that place,
//! and a crash tears that batch's record, the leftover bytes look like a
//! record after a damaged one and opening reports corruption instead of
//! cutting the tail. Nothing is lost by that: the files stay as they are.
//! A view can be rebuilt from the log only while the log still holds its
//! first record, and once there are snapshots the start of the log can be
//! released.
//!
//! # Failures
//!
//! When a storage operation of a commit, a compaction or a group fails, the
//! store stops: that call and every later `commit`, `compact`, `submit` and
//! `poll_durable` return an error and the store does not touch the disk
//! again. The batches it held and had not made durable are never applied.
//! Reads keep answering from the map, which holds exactly the batches known
//! to be durable. Opening the store again starts from what the files really
//! hold, and finds the mark.
//!
//! # Stopping
//!
//! [`FileViewStore::close`] stops the store cleanly: it makes every batch
//! taken by `submit` durable and applied, removes the mark and syncs the
//! directory, so that the next open writes nothing into the journal.
//! Dropping the store does the same, but for the waiting: a store dropped
//! with a write in flight keeps the mark. A store that has failed keeps it,
//! as does one that can no longer reach its journal. A stop is clean only
//! because every storage error stops the store before it writes again: a
//! store that has not failed has had every write it made synced.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io;
use std::ops::Bound;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use zr_base::crc::crc32c_append;
use zr_base::crc32c;
use zr_core::{Lsn, StoreError, Submitted, ViewBatch, ViewReader, ViewStore};
use zr_io::{Dir, File};

use crate::util::{
    Reader, le_u32, le_u64, no_room, out_of_memory, parse_number, read_full, remove_if_present,
    stopped, zeroed,
};

/// The largest batch the journal format can hold, measured as the payload of
/// its record: 1 GiB. [`ViewConfig::max_batch_bytes`] cannot be set higher.
pub const MAX_BATCH_BYTES: usize = 1 << 30;

const BASE_MAGIC: [u8; 4] = *b"ZRVB";
const JOURNAL_MAGIC: [u8; 4] = *b"ZRVJ";
const RECORD_MAGIC: [u8; 4] = *b"ZRVR";
/// The magic of a copy of a record, which an open writes after a stop that
/// was not clean.
const COPY_MAGIC: [u8; 4] = *b"ZRVC";
/// The bytes of a copy's payload before the payload it copies: the offset
/// of the record whose batch it holds.
const COPY_PREFIX: usize = 8;
/// The mark: an empty file that every open makes before it changes anything
/// and that a clean stop removes.
const MARK_NAME: &str = "view.open";
/// Empty mark created before renaming a new base or journal file into place
/// and removed only after the directory sync covering the journal rename
/// succeeds. While present, the newest generation's directory entries are
/// treated as in doubt at open.
pub(crate) const UNSYNCED_MARK_NAME: &str = "view.unsynced";
const VERSION: u32 = 1;
/// The version of a base file that holds parts.
const BASE_VERSION_PARTS: u32 = 2;
/// The version of a journal whose records start on its write unit, which
/// its header holds: the version written.
const JOURNAL_VERSION: u32 = 2;
/// The version of a journal whose records follow one another with nothing
/// between them, as 0.2.0 wrote: read, and never appended to.
const JOURNAL_VERSION_UNPADDED: u32 = 1;
const BASE_HEADER: usize = 48;
const JOURNAL_HEADER: usize = 24;
/// The header of a journal of version 1.
const JOURNAL_HEADER_UNPADDED: usize = 20;
const RECORD_HEADER: usize = 16;
/// The part of a record's payload before its puts: checkpoint and counts.
const RECORD_FIXED: usize = 16;
/// How much of a file is read at a time while opening.
const READ_BUFFER: usize = 256 * 1024;
/// How much of a base file is gathered before it is written out, and so
/// the size of a part of copied entries.
const WRITE_BUFFER: usize = 1024 * 1024;
/// The longest a call that must wait for a write in flight waits at a time
/// before it asks again, should the file not wake it.
const DRAIN_WAIT: Duration = Duration::from_millis(10);
/// The most a group copies of the live entries into the next base file,
/// on top of its own size, whatever [`ViewConfig::compact_step_bytes`]
/// says: the parts a group sends out are held in memory until their write
/// lands, so this bounds that memory.
const GROUP_STEP_CAP: u64 = 64 * 1024 * 1024;

/// Limits and compaction settings of a [`FileViewStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ViewConfig {
    /// The longest key a batch may put or delete, in bytes. Default 4096.
    pub max_key_bytes: usize,
    /// The longest value a batch may put, in bytes. Default 16 MiB.
    pub max_value_bytes: usize,
    /// The largest batch, measured as the payload of its journal record: 16
    /// bytes, plus 8 bytes and the key and value for each put, plus 4 bytes
    /// and the key for each delete. Default 64 MiB; at most
    /// [`MAX_BATCH_BYTES`].
    pub max_batch_bytes: usize,
    /// The journal is not compacted while its records take fewer bytes than
    /// this. Default 1 MiB.
    pub compact_min_bytes: u64,
    /// The journal is compacted once its records take at least this many
    /// times the size of the live entries, where an entry counts as 8 bytes
    /// plus its key and value. Default 2. With 0, `compact_min_bytes` alone
    /// decides.
    pub compact_ratio: u32,
    /// The most a scan copies out of the map at a time, where an entry
    /// counts as 8 bytes plus its key and value; an entry larger than this
    /// is copied on its own. The visitor is called between the copies and
    /// never under the store's lock, and a scan whose entries fit in one
    /// page sees the view as it was at one moment: see the module
    /// documentation. Default 64 KiB. With 0, every page is one entry.
    pub scan_page_bytes: usize,
    /// How much of the live entries a commit copies into the next base file
    /// while a compaction is under way, on top of the size of its own
    /// batch, where an entry counts as 8 bytes plus its key and value. A
    /// view whose live entries take no more than this is compacted in one
    /// step, by the commit that finds the journal due, into a base file of
    /// format version 1. A larger view is compacted over the commits that
    /// follow, into a base file of format version 2: see the module
    /// documentation. Default 1 MiB. With 0, a commit copies little more
    /// than the size of its batch. With `u64::MAX`, every compaction a
    /// commit begins is done in one step.
    ///
    /// A group of batches handed over with [`ViewStore::submit`] copies as
    /// much, and 64 MiB at most, on top of its own size, and always into a
    /// base file of version 2, however small the view: see the module
    /// documentation, Compaction, Over groups.
    pub compact_step_bytes: u64,
    /// The most the store holds of batches handed to it with
    /// [`ViewStore::submit`] and not yet durable and applied, measured as
    /// `max_batch_bytes` measures a batch. A batch that would take it over
    /// is given back ([`Submitted::Full`]), unless the store holds nothing:
    /// a batch is always taken then. While the caller catches up, the
    /// batches that wait go out once they come to half of this, so it also
    /// sets how large a group is then. Default 8 MiB.
    pub max_pending_bytes: usize,
    /// The most entries, puts and deletes, that one call applies to the map
    /// of batches whose write and sync are done, an empty batch counting as
    /// one. A batch is applied whole, so one that holds more is applied
    /// alone. The rest are applied by the calls that follow, and until then
    /// they are neither read nor counted durable, as if their write were
    /// still on its way. It bounds how long [`ViewStore::poll_durable`]
    /// keeps its thread, and the map's write lock, however large the group
    /// whose write is done. Default 2,048.
    pub max_apply_entries: usize,
}

impl Default for ViewConfig {
    fn default() -> ViewConfig {
        ViewConfig {
            max_key_bytes: 4096,
            max_value_bytes: 16 * 1024 * 1024,
            max_batch_bytes: 64 * 1024 * 1024,
            compact_min_bytes: 1024 * 1024,
            compact_ratio: 2,
            scan_page_bytes: 64 * 1024,
            compact_step_bytes: 1024 * 1024,
            max_pending_bytes: 8 * 1024 * 1024,
            max_apply_entries: 2048,
        }
    }
}

/// What a file name in the directory is.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Kind {
    Base,
    Journal,
    Temp,
}

fn base_name(generation: u64) -> String {
    format!("view-{generation:020}.base")
}

fn journal_name(generation: u64) -> String {
    format!("view-{generation:020}.journal")
}

fn temp_name(name: &str) -> String {
    format!("{name}.tmp")
}

/// The generation and kind of a file name the store owns, or `None` for any
/// other name.
fn parse_name(name: &str) -> Option<(u64, Kind)> {
    let rest = name.strip_prefix("view-")?;
    let (rest, temp) = match rest.strip_suffix(".tmp") {
        Some(rest) => (rest, true),
        None => (rest, false),
    };
    let (digits, kind) = if let Some(digits) = rest.strip_suffix(".base") {
        (digits, Kind::Base)
    } else {
        (rest.strip_suffix(".journal")?, Kind::Journal)
    };
    let generation = parse_number(digits)?;
    Some((generation, if temp { Kind::Temp } else { kind }))
}

/// The size an entry counts for: what it takes in a base file.
fn entry_size(key: usize, value: usize) -> u64 {
    8 + key as u64 + value as u64
}

/// The entries and the checkpoint.
#[derive(Default)]
struct State {
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    checkpoint: u64,
    /// The sum of [`entry_size`] over the entries.
    live_bytes: u64,
}

/// Entries copied out of the map, for a scan to visit outside the lock.
#[derive(Default)]
struct Page {
    /// The keys and values, one after the other.
    bytes: Vec<u8>,
    /// The length of each entry's key and of its value.
    lens: Vec<(usize, usize)>,
    /// The sum of [`entry_size`] over the entries.
    size: u64,
}

impl State {
    /// Puts `value` under `key`. For a key that is already there the value
    /// is copied into the buffer the map holds, when it fits and fills at
    /// least half of it, so that no buffer stays much longer than its
    /// value; otherwise the entry gets a buffer of the value's length.
    fn put(&mut self, key: &[u8], value: &[u8]) {
        self.live_bytes += entry_size(key.len(), value.len());
        match self.entries.get_mut(key) {
            Some(old) => {
                self.live_bytes -= entry_size(key.len(), old.len());
                if value.len() <= old.capacity() && old.capacity() / 2 <= value.len() {
                    old.clear();
                    old.extend_from_slice(value);
                } else {
                    *old = value.to_vec();
                }
            }
            None => {
                self.entries.insert(key.to_vec(), value.to_vec());
            }
        }
    }

    fn delete(&mut self, key: &[u8]) {
        if let Some(old) = self.entries.remove(key) {
            self.live_bytes -= entry_size(key.len(), old.len());
        }
    }

    /// Replaces the content of `page` with the next entries whose keys
    /// start with `prefix`, in key order: from the first of them, or from
    /// the one after `after`, a key with that prefix. Entries are taken
    /// until one more would take the page over `limit` bytes, counted by
    /// [`entry_size`], and one is taken in any case. Returns whether an
    /// entry with the prefix follows the last one taken.
    fn page(&self, prefix: &[u8], after: Option<&[u8]>, limit: u64, page: &mut Page) -> bool {
        page.bytes.clear();
        page.lens.clear();
        page.size = 0;
        let from = match after {
            Some(key) => Bound::Excluded(key),
            None => Bound::Included(prefix),
        };
        for (key, value) in self.entries.range::<[u8], _>((from, Bound::Unbounded)) {
            if !key.starts_with(prefix) {
                break;
            }
            let size = entry_size(key.len(), value.len());
            if !page.lens.is_empty() && page.size.saturating_add(size) > limit {
                return true;
            }
            page.bytes.extend_from_slice(key);
            page.bytes.extend_from_slice(value);
            page.lens.push((key.len(), value.len()));
            page.size += size;
        }
        false
    }
}

/// The state as the store and its readers share it.
type Shared = Arc<RwLock<State>>;

fn read(state: &RwLock<State>) -> RwLockReadGuard<'_, State> {
    state
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write(state: &RwLock<State>) -> RwLockWriteGuard<'_, State> {
    state
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Calls `visit` with the entries of `state` whose keys start with
/// `prefix`, in key order, until it returns `false`. The entries are
/// copied under the read lock a page of at most `limit` bytes at a time,
/// and `visit` is called outside the lock: see the module documentation.
fn scan_pages(
    state: &RwLock<State>,
    limit: usize,
    prefix: &[u8],
    visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
) {
    let mut page = Page::default();
    // The last key visited, once a page has been visited.
    let mut last = Vec::new();
    let mut started = false;
    loop {
        let after = started.then_some(&last[..]);
        let more = read(state).page(prefix, after, limit as u64, &mut page);
        let mut at = 0;
        let mut last_key = 0..0;
        for &(key_len, value_len) in &page.lens {
            let value_at = at + key_len;
            last_key = at..value_at;
            at = value_at + value_len;
            if !visit(&page.bytes[last_key.clone()], &page.bytes[value_at..at]) {
                return;
            }
        }
        if !more {
            return;
        }
        last.clear();
        last.extend_from_slice(&page.bytes[last_key]);
        started = true;
    }
}

fn journal_header(generation: u64, unit: u64) -> [u8; JOURNAL_HEADER] {
    let mut header = [0u8; JOURNAL_HEADER];
    header[0..4].copy_from_slice(&JOURNAL_MAGIC);
    header[4..8].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
    header[8..16].copy_from_slice(&generation.to_le_bytes());
    header[16..20].copy_from_slice(&(unit as u32).to_le_bytes());
    let crc = crc32c(&header[..20]);
    header[20..24].copy_from_slice(&crc.to_le_bytes());
    header
}

/// How the records of a journal lie in its file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout {
    /// Each record starts on a multiple of this, and is followed by zeros
    /// up to the next one: the write unit the journal was created with, or
    /// 1 for a journal of version 1.
    unit: u64,
    /// The offset of the first record.
    start: u64,
}

impl Layout {
    /// The layout of a new journal on a directory whose write unit is
    /// `unit`: the header alone in the first unit.
    fn new(unit: u64) -> Layout {
        Layout {
            unit,
            start: (JOURNAL_HEADER as u64).next_multiple_of(unit),
        }
    }

    /// Where the record after one that ends at `end` starts.
    fn next(&self, end: u64) -> u64 {
        end.next_multiple_of(self.unit)
    }
}

/// The write unit of the files of `dir`, if the journal format can pad to
/// it: what a new journal of the store is laid out with (D501).
fn unit_of(dir: &dyn Dir) -> io::Result<u64> {
    Ok(zr_io::check_write_unit(dir.write_unit())? as u64)
}

/// The checksum in a record header, over the generation, the record's
/// offset and the first twelve bytes of the header.
fn record_header_crc(generation: u64, offset: u64, start: &[u8]) -> u32 {
    let crc = crc32c(&generation.to_le_bytes());
    let crc = crc32c_append(crc, &offset.to_le_bytes());
    crc32c_append(crc, start)
}

/// Replaces the content of `buf` with the record for `batch`, as it is
/// written at `offset` of the journal of `generation`.
fn encode_record(
    buf: &mut Vec<u8>,
    generation: u64,
    offset: u64,
    batch: &ViewBatch,
    checkpoint: u64,
) {
    buf.clear();
    buf.extend_from_slice(&[0u8; RECORD_HEADER]);
    buf.extend_from_slice(&checkpoint.to_le_bytes());
    buf.extend_from_slice(&(batch.puts.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(batch.deletes.len() as u32).to_le_bytes());
    for (key, value) in &batch.puts {
        buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
        buf.extend_from_slice(key);
        buf.extend_from_slice(value);
    }
    for key in &batch.deletes {
        buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
        buf.extend_from_slice(key);
    }
    finish_record(buf, generation, offset);
}

/// Fills in the header of the record in `buf`, whose payload follows the
/// room left for the header.
fn finish_record(buf: &mut [u8], generation: u64, offset: u64) {
    let payload_len = (buf.len() - RECORD_HEADER) as u32;
    let payload_crc = crc32c(&buf[RECORD_HEADER..]);
    buf[0..4].copy_from_slice(&RECORD_MAGIC);
    buf[4..8].copy_from_slice(&payload_len.to_le_bytes());
    buf[8..12].copy_from_slice(&payload_crc.to_le_bytes());
    let crc = record_header_crc(generation, offset, &buf[..12]);
    buf[12..16].copy_from_slice(&crc.to_le_bytes());
}

/// Fills in the header of the copy in `buf`, whose payload follows the room
/// left for the header, as it is written at `offset` of the journal of
/// `generation`: a record's, with the magic of a copy.
fn encode_copy(buf: &mut [u8], generation: u64, offset: u64) {
    let payload_len = (buf.len() - RECORD_HEADER) as u32;
    let payload_crc = crc32c(&buf[RECORD_HEADER..]);
    buf[0..4].copy_from_slice(&COPY_MAGIC);
    buf[4..8].copy_from_slice(&payload_len.to_le_bytes());
    buf[8..12].copy_from_slice(&payload_crc.to_le_bytes());
    let crc = record_header_crc(generation, offset, &buf[..12]);
    buf[12..16].copy_from_slice(&crc.to_le_bytes());
}

/// A batch taken by [`ViewStore::submit`] and not yet applied, with its
/// checkpoint and its size as a record's payload.
struct Pending {
    batch: ViewBatch,
    checkpoint: u64,
    size: usize,
}

/// Encodes the batches of `group`, oldest first, as one record with the
/// checkpoint of the last of them, laid out as a record of one batch is:
/// the puts of every batch in order, then their deletes, less each delete of
/// a key that a later batch of the group puts.
///
/// Replayed, the record leaves every key as the batches applied one after
/// another leave it. A key no batch touches is left alone. A key whose last
/// batch to touch it deletes it: that delete is kept, as no later batch
/// puts the key, and it comes after every put, so the key is gone. A key
/// whose last batch to touch it puts it and does not delete it: every
/// delete of it is dropped, as that batch puts it later, and the last put
/// of it in the record is that batch's last, so it holds that value.
fn encode_group(buf: &mut Vec<u8>, generation: u64, offset: u64, group: &[Pending]) {
    let checkpoint = group.last().map_or(0, |pending| pending.checkpoint);
    let puts: usize = group.iter().map(|pending| pending.batch.puts.len()).sum();
    buf.clear();
    buf.extend_from_slice(&[0u8; RECORD_HEADER]);
    buf.extend_from_slice(&checkpoint.to_le_bytes());
    buf.extend_from_slice(&(puts as u32).to_le_bytes());
    // The number of deletes kept, filled in once they are written.
    buf.extend_from_slice(&0u32.to_le_bytes());
    for pending in group {
        for (key, value) in &pending.batch.puts {
            buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
            buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
            buf.extend_from_slice(key);
            buf.extend_from_slice(value);
        }
    }
    let put = last_puts(group);
    let mut deletes = 0u32;
    for (index, pending) in group.iter().enumerate() {
        for key in &pending.batch.deletes {
            let put_later = put
                .as_ref()
                .and_then(|last| last.get(key.as_slice()))
                .is_some_and(|&last| last > index);
            if put_later {
                continue;
            }
            buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
            buf.extend_from_slice(key);
            deletes += 1;
        }
    }
    buf[RECORD_HEADER + 12..RECORD_HEADER + 16].copy_from_slice(&deletes.to_le_bytes());
    finish_record(buf, generation, offset);
}

/// For each key that a batch of `group` other than the last deletes, the
/// index of the last batch that puts it, or 0 when only the first does or
/// none: a delete of the key in a batch before that index is undone by the
/// put. None when no batch but the last deletes anything, which is when no
/// delete can be undone, and the usual case.
fn last_puts(group: &[Pending]) -> Option<HashMap<&[u8], usize>> {
    let earlier = &group[..group.len().saturating_sub(1)];
    if earlier
        .iter()
        .all(|pending| pending.batch.deletes.is_empty())
    {
        return None;
    }
    let mut last = HashMap::new();
    for pending in earlier {
        for key in &pending.batch.deletes {
            last.insert(key.as_slice(), 0);
        }
    }
    for (index, pending) in group.iter().enumerate().skip(1) {
        for (key, _) in &pending.batch.puts {
            if let Some(at) = last.get_mut(key.as_slice()) {
                *at = index;
            }
        }
    }
    Some(last)
}

/// Applies the payload of a record to `state`. The error says what is wrong
/// with the payload, as the end of a sentence about the record.
fn apply_record(payload: &[u8], state: &mut State) -> Result<(), String> {
    if payload.len() < RECORD_FIXED {
        return Err("is too short for a checkpoint and counts".into());
    }
    let checkpoint = le_u64(payload, 0);
    let puts = le_u32(payload, 8);
    let deletes = le_u32(payload, 12);
    if checkpoint < state.checkpoint {
        return Err(format!(
            "moves the checkpoint back from {} to {checkpoint}",
            state.checkpoint
        ));
    }
    let mut rest = &payload[RECORD_FIXED..];
    for _ in 0..puts {
        if rest.len() < 8 {
            return Err("ends inside its puts".into());
        }
        let key_len = le_u32(rest, 0) as usize;
        let value_len = le_u32(rest, 4) as usize;
        rest = &rest[8..];
        if key_len > rest.len() || value_len > rest.len() - key_len {
            return Err("has a put longer than the record".into());
        }
        let (key, tail) = rest.split_at(key_len);
        let (value, tail) = tail.split_at(value_len);
        state.put(key, value);
        rest = tail;
    }
    for _ in 0..deletes {
        if rest.len() < 4 {
            return Err("ends inside its deletes".into());
        }
        let key_len = le_u32(rest, 0) as usize;
        rest = &rest[4..];
        if key_len > rest.len() {
            return Err("has a delete longer than the record".into());
        }
        let (key, tail) = rest.split_at(key_len);
        state.delete(key);
        rest = tail;
    }
    if !rest.is_empty() {
        return Err("has bytes after its last delete".into());
    }
    state.checkpoint = checkpoint;
    Ok(())
}

/// The kind of a record of the journal, by its magic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecordKind {
    /// The record of a batch, or of a group of batches, as a commit writes.
    Batch,
    /// A copy of a record, as an open writes after a stop that was not
    /// clean: its payload is the offset of the record copied and then that
    /// record's payload.
    Copy,
}

/// The kind of record whose header is `header`, if it is the header of one
/// at `offset` of the journal of `generation`: its magic is one of the two
/// and its checksum fits.
fn record_kind(header: &[u8], generation: u64, offset: u64) -> Option<RecordKind> {
    let kind = if header[0..4] == RECORD_MAGIC {
        RecordKind::Batch
    } else if header[0..4] == COPY_MAGIC {
        RecordKind::Copy
    } else {
        return None;
    };
    (le_u32(header, 12) == record_header_crc(generation, offset, &header[..12])).then_some(kind)
}

/// A record read whole.
#[derive(Clone, Copy, Debug)]
struct Whole {
    kind: RecordKind,
    /// Its length, header included.
    total: u64,
    /// The checksum of its payload.
    crc: u32,
}

/// Reads the record that `reader` stands at, which is at `offset` of the
/// journal, into `payload`. Returns its kind, its whole length and the
/// checksum of its payload, or `None` if no intact record starts there.
fn read_record(
    reader: &mut Reader<'_>,
    generation: u64,
    offset: u64,
    payload: &mut Vec<u8>,
) -> Result<Option<Whole>, StoreError> {
    let mut header = [0u8; RECORD_HEADER];
    if !reader.read(&mut header)? {
        return Ok(None);
    }
    let Some(kind) = record_kind(&header, generation, offset) else {
        return Ok(None);
    };
    let most = match kind {
        RecordKind::Batch => MAX_BATCH_BYTES,
        RecordKind::Copy => MAX_BATCH_BYTES + COPY_PREFIX,
    };
    let len = le_u32(&header, 4) as usize;
    if len > most || len as u64 > reader.remaining() {
        return Ok(None);
    }
    payload.clear();
    payload.try_reserve(len).map_err(|_| out_of_memory(len))?;
    payload.resize(len, 0);
    let crc = le_u32(&header, 8);
    if !reader.read(payload)? || crc32c(payload) != crc {
        return Ok(None);
    }
    Ok(Some(Whole {
        kind,
        total: (RECORD_HEADER + len) as u64,
        crc,
    }))
}

/// The kind of record whose header is at `offset` of the file, if one is.
fn record_kind_at(
    file: &dyn File,
    generation: u64,
    offset: u64,
    len: u64,
) -> io::Result<Option<RecordKind>> {
    let mut header = [0u8; RECORD_HEADER];
    if len.saturating_sub(offset) < RECORD_HEADER as u64 || !read_full(file, offset, &mut header)? {
        return Ok(None);
    }
    Ok(record_kind(&header, generation, offset))
}

/// Looks for the header of a record of this journal, of either kind, at any
/// multiple of `step` in `from..len`, where a record of its layout can
/// start, and returns the offset of the first one.
///
/// A header counts when its magic is one of the two and its checksum fits the
/// generation and the offset it is found at. Each offset costs a comparison
/// and, where the magic matches, one small checksum, so the search is linear
/// in the bytes searched whatever they hold.
fn find_record_header(
    file: &dyn File,
    generation: u64,
    from: u64,
    len: u64,
    step: u64,
) -> io::Result<Option<u64>> {
    let mut window = Vec::new();
    let mut at = from;
    while len.saturating_sub(at) >= RECORD_HEADER as u64 {
        let size = (len - at).min(READ_BUFFER as u64) as usize;
        window.resize(size, 0);
        if !read_full(file, at, &mut window)? {
            // The file ends sooner than its length said: nothing more to find.
            return Ok(None);
        }
        let starts = size - RECORD_HEADER + 1;
        for i in 0..starts {
            if !(at + i as u64).is_multiple_of(step) {
                continue;
            }
            let header = &window[i..i + RECORD_HEADER];
            if record_kind(header, generation, at + i as u64).is_some() {
                return Ok(Some(at + i as u64));
            }
        }
        at += starts as u64;
    }
    Ok(None)
}

/// Creates the journal of `generation`, laid out on the write unit `unit`,
/// with only its header, synced, under its final name: the header and the
/// zeros after it up to the first record, which starts on the next unit.
/// The caller syncs the directory.
fn create_journal(dir: &dyn Dir, generation: u64, unit: u64) -> io::Result<Box<dyn File>> {
    let name = journal_name(generation);
    let temp = temp_name(&name);
    let mut file = dir.create(&temp)?;
    file.write_at(0, &journal_start(generation, unit))?;
    file.sync()?;
    dir.rename(&temp, &name)?;
    Ok(file)
}

/// What a new journal of `generation` on a directory whose write unit is
/// `unit` starts with: its header, and the zeros after it up to the first
/// record, which starts on the next unit.
fn journal_start(generation: u64, unit: u64) -> Vec<u8> {
    let mut first = vec![0u8; Layout::new(unit).start as usize];
    first[..JOURNAL_HEADER].copy_from_slice(&journal_header(generation, unit));
    first
}

/// Reads the header of the journal `name` of `generation`, of either
/// version, and gives the layout of its records.
fn read_journal_header(
    file: &dyn File,
    len: u64,
    generation: u64,
    corrupt: &dyn Fn(String) -> StoreError,
) -> Result<Layout, StoreError> {
    let mut header = [0u8; JOURNAL_HEADER];
    let short = || corrupt("the file is shorter than its header".into());
    if len < JOURNAL_HEADER_UNPADDED as u64
        || !read_full(file, 0, &mut header[..JOURNAL_HEADER_UNPADDED])?
    {
        return Err(short());
    }
    if header[0..4] != JOURNAL_MAGIC {
        return Err(corrupt("the header is damaged".into()));
    }
    let version = le_u32(&header, 4);
    let layout = match version {
        JOURNAL_VERSION_UNPADDED => {
            if le_u32(&header, 16) != crc32c(&header[..16]) {
                return Err(corrupt("the header is damaged".into()));
            }
            Layout {
                unit: 1,
                start: JOURNAL_HEADER_UNPADDED as u64,
            }
        }
        JOURNAL_VERSION => {
            if len < JOURNAL_HEADER as u64 || !read_full(file, 0, &mut header)? {
                return Err(short());
            }
            if le_u32(&header, 20) != crc32c(&header[..20]) {
                return Err(corrupt("the header is damaged".into()));
            }
            let unit = le_u32(&header, 16) as usize;
            if zr_io::check_write_unit(unit).is_err() {
                return Err(corrupt(format!(
                    "the header gives a write unit of {unit} bytes, which is not a power of two \
                     of at most {} bytes",
                    zr_io::MAX_WRITE_UNIT
                )));
            }
            let layout = Layout::new(unit as u64);
            if len < layout.start {
                return Err(corrupt(format!(
                    "the file is {len} bytes long, shorter than the {} bytes before its first \
                     record",
                    layout.start
                )));
            }
            // The zeros after the header were synced with it, before the
            // journal had its name, and nothing writes there since.
            let mut padding = vec![0u8; (layout.start - JOURNAL_HEADER as u64) as usize];
            if !read_full(file, JOURNAL_HEADER as u64, &mut padding)?
                || padding.iter().any(|&b| b != 0)
            {
                return Err(corrupt("the padding after the header is damaged".into()));
            }
            layout
        }
        _ => {
            return Err(corrupt(format!(
                "format version {version}; this code reads versions {JOURNAL_VERSION_UNPADDED} \
                 and {JOURNAL_VERSION}"
            )));
        }
    };
    if le_u64(&header, 8) != generation {
        return Err(corrupt(format!(
            "the header says generation {}",
            le_u64(&header, 8)
        )));
    }
    Ok(layout)
}

/// What [`open_journal`] found.
struct OpenedJournal {
    file: Box<dyn File>,
    /// Where the next record would go.
    end: u64,
    layout: Layout,
    /// Whether the journal is laid out on a unit smaller than `unit`, the
    /// directory's: it then takes no more records, and the store moves to
    /// the next generation before it commits anything (D501).
    retired: bool,
    /// Whether the file goes on after `end` with a tail torn by a crash.
    torn: bool,
    /// Where the zeros after the last record start, when the file holds
    /// them damaged or stops before their end: the open writes them again.
    pad: Option<u64>,
    /// The last record replayed.
    last: Option<Last>,
}

/// The last whole record that replaying a journal applied.
#[derive(Clone, Copy, Debug)]
struct Last {
    offset: u64,
    kind: RecordKind,
    /// Its length, header included.
    total: u64,
    /// The offset of the record whose batch it holds: its own, or the one
    /// that a copy names.
    original: u64,
    /// The checksum of the batch it holds.
    crc: u32,
}

/// What a copy after the damaged record at `at` may name: the damaged
/// record, unless its header says it was a copy, or the record before it.
/// A copy of that record stands where the damage is, or a later copy of it
/// was written after a copy there that a failed sync did not save, which
/// can leave the bytes that copy was written over.
struct Damage {
    at: u64,
    names: [Option<u64>; 2],
}

/// Looks past the damaged record at `end` for a whole copy, which an open
/// wrote after it and which then stands for it, skipping damaged copies.
/// Returns where the copy is, with its payload in `payload`, or `None` when
/// no record follows, which is a tail torn by a crash. The header of a
/// record of a batch after the damage is [`StoreError::Corrupt`]: the
/// damage is in the middle of the journal.
fn copy_after_damage(
    file: &dyn File,
    generation: u64,
    layout: Layout,
    end: u64,
    len: u64,
    payload: &mut Vec<u8>,
    corrupt: &dyn Fn(String) -> StoreError,
) -> Result<Option<(u64, Whole)>, StoreError> {
    let mut from = layout.next(end + 1);
    while let Some(found) = find_record_header(file, generation, from, len, layout.unit)? {
        if record_kind_at(file, generation, found, len)? == Some(RecordKind::Batch) {
            return Err(corrupt(format!(
                "the record at offset {end} is damaged and another record follows it at offset \
                 {found}"
            )));
        }
        let mut reader = Reader::new(file, len, found, READ_BUFFER);
        if let Some(whole) = read_record(&mut reader, generation, found, payload)? {
            return Ok(Some((found, whole)));
        }
        from = layout.next(found + 1);
    }
    Ok(None)
}

/// Opens the journal of `generation` and replays it onto `state`, reading
/// only: what it writes is left to [`repair_journal`], which the caller
/// calls once the mark is made. `unit` is the write unit of the directory.
/// See the module documentation, Opening.
fn open_journal(
    dir: &dyn Dir,
    generation: u64,
    unit: u64,
    state: &mut State,
) -> Result<OpenedJournal, StoreError> {
    let name = journal_name(generation);
    let corrupt = |what: String| StoreError::Corrupt(format!("journal {name}: {what}"));
    let file = dir.open(&name)?;
    let len = file.len()?;
    let layout = read_journal_header(&*file, len, generation, &corrupt)?;

    let mut end = layout.start;
    let mut last: Option<Last> = None;
    let mut torn = false;
    // The record before `end`, if the zeros after it are damaged or the
    // file stops before their end.
    let mut unpadded: Option<u64> = None;
    {
        let mut reader = Reader::new(&*file, len, end, READ_BUFFER);
        let mut payload = Vec::new();
        let mut padding = Vec::new();
        while end < len {
            let (at, whole, damage) = match read_record(&mut reader, generation, end, &mut payload)?
            {
                Some(whole) => (end, whole, None),
                None => {
                    let found = copy_after_damage(
                        &*file,
                        generation,
                        layout,
                        end,
                        len,
                        &mut payload,
                        &corrupt,
                    )?;
                    let Some((at, whole)) = found else {
                        torn = true;
                        break;
                    };
                    let before = last.map(|last| last.original);
                    let names = match record_kind_at(&*file, generation, end, len)? {
                        Some(RecordKind::Copy) => [before, None],
                        _ => [Some(end), before],
                    };
                    reader = Reader::new(&*file, len, at + whole.total, READ_BUFFER);
                    (at, whole, Some(Damage { at: end, names }))
                }
            };
            if let Some(before) = unpadded
                && whole.kind == RecordKind::Batch
            {
                // The zeros before the record of a batch were synced with
                // the record before them, and nothing has written there
                // since.
                return Err(corrupt(format!(
                    "the padding after the record at offset {before} is damaged"
                )));
            }
            last = Some(match whole.kind {
                RecordKind::Batch => {
                    apply_record(&payload, state)
                        .map_err(|what| corrupt(format!("the record at offset {at} {what}")))?;
                    Last {
                        offset: at,
                        kind: RecordKind::Batch,
                        total: whole.total,
                        original: at,
                        crc: whole.crc,
                    }
                }
                RecordKind::Copy => {
                    if payload.len() < COPY_PREFIX {
                        return Err(corrupt(format!(
                            "the copy at offset {at} is too short to name a record"
                        )));
                    }
                    let named = le_u64(&payload, 0);
                    let batch = &payload[COPY_PREFIX..];
                    let crc = crc32c(batch);
                    // The record it follows, if that holds the batch it
                    // copies: the record it names, or another copy of it.
                    let follows = last.filter(|last| last.original == named);
                    match &damage {
                        None if follows.is_none() => {
                            return Err(corrupt(format!(
                                "the copy at offset {at} names offset {named}, not the record \
                                 before it"
                            )));
                        }
                        Some(damage) if !damage.names.contains(&Some(named)) => {
                            return Err(corrupt(format!(
                                "the record at offset {} is damaged, and the copy after it at \
                                 offset {at} names offset {named}",
                                damage.at
                            )));
                        }
                        _ => {}
                    }
                    match follows {
                        // The batch is applied already.
                        Some(follows) if follows.crc != crc => {
                            return Err(corrupt(format!(
                                "the copy at offset {at} holds another batch than the record \
                                 at offset {named}"
                            )));
                        }
                        Some(_) => {}
                        // It stands for the damaged record it names.
                        None => apply_record(batch, state)
                            .map_err(|what| corrupt(format!("the copy at offset {at} {what}")))?,
                    }
                    Last {
                        offset: at,
                        kind: RecordKind::Copy,
                        total: whole.total,
                        original: named,
                        crc,
                    }
                }
            });
            // The zeros after the record, as far as the file holds them.
            // They count only before the record of a batch: before a copy,
            // and after the last record, a write whose sync failed or that
            // a crash tore may have left them otherwise.
            let next = layout.next(at + whole.total);
            padding.resize((next.min(len) - at - whole.total) as usize, 0);
            let zeros =
                next <= len && reader.read(&mut padding)? && padding.iter().all(|&b| b == 0);
            unpadded = (!zeros).then_some(at);
            end = next;
        }
    }
    Ok(OpenedJournal {
        file,
        end,
        layout,
        // A journal on a smaller unit takes no more records: the first
        // commit moves the store to the next generation.
        retired: layout.unit < unit,
        torn,
        pad: last
            .filter(|_| unpadded.is_some())
            .map(|last| last.offset + last.total),
        last,
    })
}

/// Makes what [`open_journal`] read durable before the store gives it out,
/// once the mark is made: cuts off a torn tail, writes the zeros after the
/// last record again where they are damaged or missing, writes the last
/// record again and syncs the journal. The record goes after the journal's
/// end as a copy when the store before stopped otherwise than cleanly
/// (`unclean`), and in place, the same bytes, in a retired journal, which
/// takes no copy.
/// See the module documentation, Opening.
fn repair_journal(
    opened: &mut OpenedJournal,
    generation: u64,
    unclean: bool,
) -> Result<(), StoreError> {
    let name = journal_name(generation);
    let changed = || {
        StoreError::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("journal {name} changed while it was being opened"),
        ))
    };
    let full = |e: io::Error| {
        if no_room(&e) {
            StoreError::Io(io::Error::new(
                e.kind(),
                format!(
                    "the view cannot be opened: its last record must be written again after a \
                     stop that was not clean, and the disk has no room for it ({e}); make room \
                     and start again"
                ),
            ))
        } else {
            StoreError::Io(e)
        }
    };
    let OpenedJournal {
        file,
        end,
        layout,
        retired,
        torn,
        pad,
        last,
    } = opened;
    if *torn {
        file.set_len(*end)?;
    }
    let copy_bytes = |last: Last, file: &dyn File, at: u64| -> Result<Vec<u8>, StoreError> {
        // A copy of a copy holds its payload as it is, which names the
        // record the first copy copied.
        let prefix = match last.kind {
            RecordKind::Batch => COPY_PREFIX,
            RecordKind::Copy => 0,
        };
        let size = RECORD_HEADER + prefix + (last.total as usize - RECORD_HEADER);
        let mut bytes = zeroed((layout.next(at + size as u64) - at) as usize)?;
        bytes[RECORD_HEADER..RECORD_HEADER + prefix]
            .copy_from_slice(&last.original.to_le_bytes()[..prefix]);
        if !read_full(
            file,
            last.offset + RECORD_HEADER as u64,
            &mut bytes[RECORD_HEADER + prefix..size],
        )? || le_u64(&bytes, RECORD_HEADER) != last.original
            || crc32c(&bytes[RECORD_HEADER + COPY_PREFIX..size]) != last.crc
        {
            return Err(changed());
        }
        encode_copy(&mut bytes[..size], generation, at);
        Ok(bytes)
    };
    let copied = last.is_some() && !*retired && (unclean || pad.is_some());
    let mut synced = false;
    let wrote = match (*last, *pad) {
        (Some(last), _) if *retired => {
            // The record and the zeros after it, from where it starts: in a
            // journal laid out on units, its own units and nothing else. In
            // one that is not, the file header too when it is the first.
            let from = if layout.unit == 1 && last.offset == layout.start {
                0
            } else {
                last.offset
            };
            let mut bytes = zeroed((*end - from) as usize)?;
            let held = (last.offset + last.total - from) as usize;
            if !read_full(&**file, from, &mut bytes[..held])? {
                return Err(changed());
            }
            file.write_at(from, &bytes)?;
            true
        }
        (Some(last), _) if unclean => {
            // Never write into the last record's own unit before its copy is
            // durable: replay accepts any padding before a copy record, and
            // the copy itself ends in clean zeros before the next batch.
            let bytes = copy_bytes(last, &**file, *end)?;
            file.write_at(*end, &bytes).map_err(full)?;
            *end += bytes.len() as u64;
            true
        }
        (Some(last), Some(from)) => {
            // Trailing zeros after a clean stop were damaged or shortened at
            // rest. Save a durable copy past `end` before repairing those
            // zeros in place so a power cut cannot tear the only copy of the
            // last record, then trim the temporary copy once repaired.
            let bytes = copy_bytes(last, &**file, *end)?;
            file.write_at(*end, &bytes).map_err(full)?;
            file.sync().map_err(full)?;
            file.write_at(from, &zeroed((*end - from) as usize)?)?;
            file.sync()?;
            file.set_len(*end)?;
            file.sync()?;
            synced = true;
            true
        }
        _ => false,
    };
    if (*torn || wrote) && !synced {
        file.sync()
            .map_err(|e| if copied { full(e) } else { StoreError::Io(e) })?;
    }
    Ok(())
}

/// The header of a base file. `count` is the number of entries or of
/// parts, as `version` has it.
fn base_header(
    version: u32,
    generation: u64,
    checkpoint: u64,
    count: u64,
    body_len: u64,
    body_crc: u32,
) -> [u8; BASE_HEADER] {
    let mut header = [0u8; BASE_HEADER];
    header[0..4].copy_from_slice(&BASE_MAGIC);
    header[4..8].copy_from_slice(&version.to_le_bytes());
    header[8..16].copy_from_slice(&generation.to_le_bytes());
    header[16..24].copy_from_slice(&checkpoint.to_le_bytes());
    header[24..32].copy_from_slice(&count.to_le_bytes());
    header[32..40].copy_from_slice(&body_len.to_le_bytes());
    header[40..44].copy_from_slice(&body_crc.to_le_bytes());
    let header_crc = crc32c(&header[..44]);
    header[44..48].copy_from_slice(&header_crc.to_le_bytes());
    header
}

/// Writes the base file of `generation` from `state`, synced, under its
/// final name. The caller syncs the directory. `buf` is scratch space.
fn write_base(dir: &dyn Dir, generation: u64, state: &State, buf: &mut Vec<u8>) -> io::Result<()> {
    ensure_unsynced_mark(dir)?;
    let name = base_name(generation);
    let temp = temp_name(&name);
    let mut file = dir.create(&temp)?;
    let mut offset = BASE_HEADER as u64;
    let mut crc = 0;
    buf.clear();
    for (key, value) in &state.entries {
        buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
        buf.extend_from_slice(&(value.len() as u32).to_le_bytes());
        buf.extend_from_slice(key);
        buf.extend_from_slice(value);
        if buf.len() >= WRITE_BUFFER {
            crc = crc32c_append(crc, buf);
            file.write_at(offset, buf)?;
            offset += buf.len() as u64;
            buf.clear();
        }
    }
    if !buf.is_empty() {
        crc = crc32c_append(crc, buf);
        file.write_at(offset, buf)?;
        offset += buf.len() as u64;
        buf.clear();
    }
    let header = base_header(
        VERSION,
        generation,
        state.checkpoint,
        state.entries.len() as u64,
        offset - BASE_HEADER as u64,
        crc,
    );
    file.write_at(0, &header)?;
    file.sync()?;
    drop(file);
    dir.rename(&temp, &name)
}

fn ensure_unsynced_mark(dir: &dyn Dir) -> io::Result<()> {
    if !dir.exists(UNSYNCED_MARK_NAME)? {
        drop(dir.create(UNSYNCED_MARK_NAME)?);
    }
    Ok(())
}

/// A compaction spread over several commits or groups: the base file of
/// the next generation as far as it is written, under its temporary name.
struct Compacting {
    file: Box<dyn File>,
    /// The length of the file once the parts in `out` are written in it,
    /// which is where the next part goes.
    len: u64,
    /// The CRC-32C of the parts, those in `out` with them.
    crc: u32,
    /// How many parts there are, those in `out` with them.
    parts: u64,
    /// The checkpoint of the last part.
    checkpoint: u64,
    /// The last key copied, once one has been.
    last: Option<Vec<u8>>,
    /// Parts not yet written, which go at `len` less their length. While
    /// their write is in flight, the buffer is with the file.
    out: Vec<u8>,
    /// Whether a write and sync of parts, sent out with a group, is in
    /// flight.
    writing: bool,
    /// Whether every entry is copied, so that the file waits only for the
    /// parts in flight, its header and its name. No group goes out from
    /// then until the store has moved to the next generation.
    copied: bool,
    /// The end of the compaction, once it has begun.
    finish: Option<Finish>,
}

impl Compacting {
    fn new(file: Box<dyn File>) -> Compacting {
        Compacting {
            file,
            len: BASE_HEADER as u64,
            crc: 0,
            parts: 0,
            checkpoint: 0,
            last: None,
            out: Vec::new(),
            writing: false,
            copied: false,
            finish: None,
        }
    }

    /// Adds to `out` a part that holds the entries of `state` after the
    /// last one copied, in key order: entries are taken until they come to
    /// `want` bytes, counted by [`entry_size`], and one in any case if there
    /// is one. Returns their size and whether an entry follows them.
    fn gather(&mut self, state: &State, want: u64) -> io::Result<(u64, bool)> {
        let start = self.out.len();
        let out = &mut self.out;
        // The length of the part, and of its payload the checkpoint and the
        // counts of puts and deletes; the length and the puts are set below.
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&state.checkpoint.to_le_bytes());
        out.extend_from_slice(&[0u8; 8]);
        let from = match &self.last {
            Some(key) => Bound::Excluded(&key[..]),
            None => Bound::Unbounded,
        };
        let mut puts = 0u64;
        let mut size = 0u64;
        let mut more = false;
        let mut end = None;
        for (key, value) in state.entries.range::<[u8], _>((from, Bound::Unbounded)) {
            if puts > 0 && size >= want {
                more = true;
                break;
            }
            out.extend_from_slice(&(key.len() as u32).to_le_bytes());
            out.extend_from_slice(&(value.len() as u32).to_le_bytes());
            out.extend_from_slice(key);
            out.extend_from_slice(value);
            puts += 1;
            size += entry_size(key.len(), value.len());
            end = Some(key);
        }
        let (Ok(payload), Ok(puts)) = (u32::try_from(out.len() - start - 4), u32::try_from(puts))
        else {
            out.truncate(start);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "an entry is too large for a part of a base file",
            ));
        };
        out[start..start + 4].copy_from_slice(&payload.to_le_bytes());
        out[start + 12..start + 16].copy_from_slice(&puts.to_le_bytes());
        if let Some(key) = end {
            let last = self.last.get_or_insert_with(Vec::new);
            last.clear();
            last.extend_from_slice(key);
        }
        self.added(start, state.checkpoint);
        Ok((size, more))
    }

    /// Counts the part at `start` of `out`, to its end, whose checkpoint is
    /// `checkpoint`.
    fn added(&mut self, start: usize, checkpoint: u64) {
        self.crc = crc32c_append(self.crc, &self.out[start..]);
        self.len += (self.out.len() - start) as u64;
        self.parts += 1;
        self.checkpoint = checkpoint;
    }

    /// Adds to `out` the record in `record`, its header and its payload with
    /// no padding after it, as a part of its own: the length of its
    /// payload, which the record's header holds, and the payload. The part's
    /// checkpoint is the record's.
    fn add_record(&mut self, record: &[u8]) -> Result<(), StoreError> {
        let payload = &record[RECORD_HEADER..];
        self.out
            .try_reserve(4 + payload.len())
            .map_err(|_| out_of_memory(4 + payload.len()))?;
        let start = self.out.len();
        self.out.extend_from_slice(&record[4..8]);
        self.out.extend_from_slice(payload);
        self.added(start, le_u64(payload, 0));
        Ok(())
    }

    /// Writes the parts in `out` into the file, on this thread, with no
    /// sync.
    fn write_out(&mut self) -> io::Result<()> {
        if !self.out.is_empty() {
            let at = self.len - self.out.len() as u64;
            self.file.write_at(at, &self.out)?;
            self.out.clear();
        }
        Ok(())
    }

    /// Begins writing the parts in `out` into the file and syncing it,
    /// without waiting for either.
    fn begin_write(&mut self) -> io::Result<()> {
        let at = self.len - self.out.len() as u64;
        let out = std::mem::take(&mut self.out);
        self.file.begin_write_sync(at, out)?;
        self.writing = true;
        Ok(())
    }

    /// Copies the entries of `state` that follow the last one copied, part
    /// by part, until `limit` bytes of them are copied, counted by
    /// [`entry_size`], or none is left. A part is added in any case, so that
    /// the file ends with the checkpoint of the moment. With `write`, each
    /// part is written into the file as it is gathered; without, the parts
    /// are left in `out`. Returns whether none is left.
    ///
    /// The map is read under the read lock a part at a time. Only the store
    /// changes it, and the store is here, so it is the same map for every
    /// part of one call.
    fn copy(&mut self, state: &RwLock<State>, limit: u64, write: bool) -> io::Result<bool> {
        let mut copied = 0u64;
        loop {
            let want = (limit - copied).min(WRITE_BUFFER as u64);
            let (size, more) = self.gather(&read(state), want)?;
            if write {
                self.write_out()?;
            }
            copied = copied.saturating_add(size);
            if !more {
                return Ok(true);
            }
            if copied >= limit {
                return Ok(false);
            }
        }
    }
}

/// How far the end of a compaction whose entries are all copied has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// The header of the base file, and the start of the next journal
    /// under its temporary name, are being written and synced.
    Sealing,
    /// The base file has its name, and the directory is being synced.
    NamingBase,
    /// The journal has its name too, and the directory is being synced.
    NamingJournal,
}

/// The end of a compaction whose entries are all copied, taken a stage
/// further by each call that polls the store, so that none of them waits
/// for a write or a sync (see the module documentation, Compaction).
struct Finish {
    stage: Stage,
    /// The journal of the next generation.
    journal: Box<dyn File>,
    /// Whether the write and sync of the base file's header is in flight.
    header: bool,
    /// Whether the write and sync of the journal's start is in flight.
    start: bool,
    /// The sync of the directory begun last, once one has been.
    sync: Option<Box<dyn zr_io::Pending>>,
    /// Its outcome, when a wait has found it landed and no poll has yet
    /// taken it in.
    synced: Option<io::Result<()>>,
}

impl Finish {
    /// The outcome of the sync of the directory begun last, once it has
    /// landed.
    fn landed(&mut self) -> Option<io::Result<()>> {
        self.synced.take().or_else(|| self.sync.as_mut()?.poll())
    }
}

/// Reads the base file of `generation`. Any damage is an error.
fn load_base(dir: &dyn Dir, generation: u64) -> Result<State, StoreError> {
    let name = base_name(generation);
    let corrupt = |what: String| StoreError::Corrupt(format!("base file {name}: {what}"));
    let file = dir.open(&name)?;
    let len = file.len()?;
    let mut header = [0u8; BASE_HEADER];
    if len < BASE_HEADER as u64 || !read_full(&*file, 0, &mut header)? {
        return Err(corrupt("the file is shorter than its header".into()));
    }
    if header[0..4] != BASE_MAGIC || le_u32(&header, 44) != crc32c(&header[..44]) {
        return Err(corrupt("the header is damaged".into()));
    }
    let version = le_u32(&header, 4);
    if version != VERSION && version != BASE_VERSION_PARTS {
        return Err(corrupt(format!(
            "format version {version}; this code reads versions {VERSION} and \
             {BASE_VERSION_PARTS}"
        )));
    }
    if le_u64(&header, 8) != generation {
        return Err(corrupt(format!(
            "the header says generation {}",
            le_u64(&header, 8)
        )));
    }
    let count = le_u64(&header, 24);
    let body_len = le_u64(&header, 32);
    if body_len != len - BASE_HEADER as u64 {
        return Err(corrupt(format!(
            "the header says {body_len} bytes of entries, the file holds {}",
            len - BASE_HEADER as u64
        )));
    }
    if version == BASE_VERSION_PARTS {
        return load_parts(&*file, len, &header, &corrupt);
    }
    if count > body_len / 8 {
        return Err(corrupt(format!(
            "the header says {count} entries, more than {body_len} bytes can hold"
        )));
    }

    let mut state = State {
        checkpoint: le_u64(&header, 16),
        ..State::default()
    };
    let mut reader = Reader::new(&*file, len, BASE_HEADER as u64, READ_BUFFER);
    let mut crc = 0;
    for index in 0..count {
        let mut lens = [0u8; 8];
        if !reader.read(&mut lens)? {
            return Err(corrupt(format!("the file ends before entry {index}")));
        }
        let key_len = le_u32(&lens, 0) as u64;
        let value_len = le_u32(&lens, 4) as u64;
        if key_len + value_len > reader.remaining() {
            return Err(corrupt(format!("entry {index} is longer than the file")));
        }
        let mut key = zeroed(key_len as usize)?;
        let mut value = zeroed(value_len as usize)?;
        if !reader.read(&mut key)? || !reader.read(&mut value)? {
            return Err(corrupt(format!("the file ends inside entry {index}")));
        }
        crc = crc32c_append(crc, &lens);
        crc = crc32c_append(crc, &key);
        crc = crc32c_append(crc, &value);
        if let Some((previous, _)) = state.entries.last_key_value()
            && key <= *previous
        {
            return Err(corrupt(format!("entry {index} is out of key order")));
        }
        state.live_bytes += entry_size(key.len(), value.len());
        state.entries.insert(key, value);
    }
    if reader.remaining() != 0 {
        return Err(corrupt(format!(
            "{} bytes follow the last entry",
            reader.remaining()
        )));
    }
    if crc != le_u32(&header, 40) {
        return Err(corrupt("the entries fail their checksum".into()));
    }
    Ok(state)
}

/// Reads the parts of a base file of version 2, of `len` bytes, whose
/// `header` has been checked. Any damage is an error, made by `corrupt`
/// from what is wrong.
fn load_parts(
    file: &dyn File,
    len: u64,
    header: &[u8; BASE_HEADER],
    corrupt: &dyn Fn(String) -> StoreError,
) -> Result<State, StoreError> {
    let count = le_u64(header, 24);
    let body_len = len - BASE_HEADER as u64;
    // A part is its length and at least a checkpoint and two counts.
    if count > body_len / (4 + RECORD_FIXED as u64) {
        return Err(corrupt(format!(
            "the header says {count} parts, more than {body_len} bytes can hold"
        )));
    }
    let mut state = State::default();
    let mut reader = Reader::new(file, len, BASE_HEADER as u64, READ_BUFFER);
    let mut crc = 0;
    let mut payload = Vec::new();
    for index in 0..count {
        let mut prefix = [0u8; 4];
        if !reader.read(&mut prefix)? {
            return Err(corrupt(format!("the file ends before part {index}")));
        }
        let part_len = le_u32(&prefix, 0) as u64;
        if part_len > reader.remaining() {
            return Err(corrupt(format!("part {index} is longer than the file")));
        }
        let part_len = part_len as usize;
        payload.clear();
        payload
            .try_reserve(part_len)
            .map_err(|_| out_of_memory(part_len))?;
        payload.resize(part_len, 0);
        if !reader.read(&mut payload)? {
            return Err(corrupt(format!("the file ends inside part {index}")));
        }
        crc = crc32c_append(crc, &prefix);
        crc = crc32c_append(crc, &payload);
        apply_record(&payload, &mut state)
            .map_err(|what| corrupt(format!("part {index} {what}")))?;
    }
    if reader.remaining() != 0 {
        return Err(corrupt(format!(
            "{} bytes follow the last part",
            reader.remaining()
        )));
    }
    if crc != le_u32(header, 40) {
        return Err(corrupt("the parts fail their checksum".into()));
    }
    if state.checkpoint != le_u64(header, 16) {
        return Err(corrupt(format!(
            "the header says checkpoint {}, the parts end at {}",
            le_u64(header, 16),
            state.checkpoint
        )));
    }
    Ok(state)
}

/// The parts of a commit that the tests time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Everything that comes before the record is made, and the part a
    /// compaction under way writes and syncs: the move off a retired
    /// journal, the start of a compaction and its step.
    Compaction,
    /// The record made in the store's buffer, with its padding.
    Encode,
    /// The journal's write and its sync.
    WriteSync,
    /// The wait for the write lock, behind readers.
    LockWait,
    /// The batch applied to the map under the write lock.
    Apply,
}

/// What one call of `submit` or `poll_durable` did, in the tests: the work
/// that bounds how long the call keeps its thread.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
struct Work {
    /// The entries applied to the map, an empty batch counting as one.
    applied: usize,
    /// The bytes of the records encoded.
    encoded: usize,
    /// The bytes compaction wrote to a base file: a part copied from the
    /// map, or a whole base file written in one step.
    compacted: u64,
    /// Whether the map was read to write a file while a batch whose write
    /// was done waited to be applied.
    read_behind: bool,
}

/// Times the parts of each commit in the tests of this crate, and is
/// nothing otherwise.
#[derive(Default)]
struct Marks {
    /// When the last part ended.
    #[cfg(test)]
    last: Option<std::time::Instant>,
    /// The time of each part of the last commit, in the order of [`Phase`].
    #[cfg(test)]
    spent: [std::time::Duration; 5],
}

impl Marks {
    /// A commit begins.
    fn start(&mut self) {
        #[cfg(test)]
        {
            self.spent = Default::default();
            self.last = Some(std::time::Instant::now());
        }
    }

    /// `phase` of the commit has just ended: the time since the last mark
    /// is counted to it.
    fn mark(&mut self, phase: Phase) {
        let _ = phase;
        #[cfg(test)]
        {
            let now = std::time::Instant::now();
            if let Some(last) = self.last {
                self.spent[phase as usize] += now - last;
            }
            self.last = Some(now);
        }
    }
}

/// A [`ViewStore`] that keeps the view in memory and makes it durable with
/// a journal and base files in a directory.
///
/// The module documentation describes the files, their formats, compaction,
/// and what a crash or a damaged file leads to.
pub struct FileViewStore {
    dir: Arc<dyn Dir>,
    config: ViewConfig,
    /// Changed only by this store, and only under the write lock.
    state: Shared,
    generation: u64,
    journal: Box<dyn File>,
    /// The length of the journal file, which is where the next record goes.
    journal_len: u64,
    /// How the journal's records lie in its file.
    layout: Layout,
    /// The write unit of the directory, which a new journal is laid out on.
    unit: u64,
    /// Scratch space for the record or base file being written.
    buf: Vec<u8>,
    /// The compaction under way, when one is spread over commits or groups,
    /// and its end.
    compaction: Option<Compacting>,
    /// The journal is laid out on a unit smaller than the directory's, as
    /// every journal of version 1 is: it takes no record, and the next
    /// commit moves the store to the next generation first.
    retired: bool,
    /// Set by every error of a write, a sync or another storage operation,
    /// before the store writes again: a store that has not failed has had
    /// every write it made synced, which is what lets it stop cleanly.
    failed: bool,
    /// The commits this store has taken since it was opened.
    commits: u64,
    /// Batches taken by `submit` that wait for the write in flight, oldest
    /// first. None waits while no write is in flight, unless the store has
    /// failed.
    waiting: VecDeque<Pending>,
    /// The batches of the group whose record is being written and synced,
    /// oldest first: empty when no write is in flight. While one is, the
    /// store's buffer is with the file.
    flying: Vec<Pending>,
    /// Where the journal ends once the write in flight is done.
    flying_end: u64,
    /// The batches of groups whose write and sync are done and that are not
    /// yet applied, oldest first. Nothing that reads the map to write a
    /// file, the move off a retired journal or a step of compaction, runs
    /// while one is here.
    done: VecDeque<Pending>,
    /// The size of the batches in `waiting`, `flying` and `done`, as
    /// `max_pending_bytes` counts them.
    held: usize,
    /// The size of the batches in `waiting`, counted as `held` counts them.
    waiting_bytes: usize,
    /// Whether the caller is catching up (`ViewStore::set_catching_up`):
    /// the batches that wait are then held back until they come to half of
    /// `max_pending_bytes`.
    catching_up: bool,
    /// What the last call of `submit` or `poll_durable` did, in the tests.
    #[cfg(test)]
    work: Work,
    /// Where the last commit spent its time, in the tests.
    marks: Marks,
    /// The mark is there for this store to remove at a clean stop.
    marked: bool,
    /// Whether the write and sync of the group in flight has landed in the
    /// journal and been taken in, while parts sent out with it are still
    /// in flight.
    journal_landed: bool,
}

impl FileViewStore {
    /// Opens the store in `dir` with the default [`ViewConfig`].
    pub fn new(dir: Arc<dyn Dir>) -> Result<FileViewStore, StoreError> {
        FileViewStore::open(dir, ViewConfig::default())
    }

    /// Opens the store in `dir`, reading back what its files hold, and makes
    /// the mark, which [`FileViewStore::close`] or a clean drop removes.
    ///
    /// A `max_batch_bytes` over [`MAX_BATCH_BYTES`] is
    /// [`StoreError::Invalid`]. Damage other than a torn tail of the journal,
    /// or than a record that a copy after it stands for, is
    /// [`StoreError::Corrupt`]. A directory that refuses the mark, and a disk
    /// with no room for the copy that an open after a stop that was not
    /// clean writes, are [`StoreError::Io`] that names the view, and leave
    /// every record as it was. The limits of `config` apply to new batches
    /// only: entries already stored are read whatever their size.
    pub fn open(dir: Arc<dyn Dir>, config: ViewConfig) -> Result<FileViewStore, StoreError> {
        if config.max_batch_bytes > MAX_BATCH_BYTES {
            return Err(StoreError::Invalid(format!(
                "max_batch_bytes is {}, over the format's limit of {MAX_BATCH_BYTES}",
                config.max_batch_bytes
            )));
        }
        let mut bases = BTreeSet::new();
        let mut journals = BTreeSet::new();
        let mut unclean = false;
        let mut in_doubt = false;
        for name in dir.list()? {
            unclean |= name == MARK_NAME;
            in_doubt |= name == UNSYNCED_MARK_NAME;
            match parse_name(&name) {
                Some((generation, Kind::Base)) => {
                    bases.insert(generation);
                }
                Some((generation, Kind::Journal)) => {
                    journals.insert(generation);
                }
                Some((_, Kind::Temp)) => remove_if_present(&*dir, &name)?,
                None => {}
            }
        }
        let newest_base = bases.last().copied();
        let mut generation = newest_base.unwrap_or(0);
        if let Some(&newest) = journals.last()
            && newest > generation
        {
            return Err(StoreError::Corrupt(format!(
                "journal {} has no base file; the newest base file is of generation \
                     {generation}",
                journal_name(newest)
            )));
        }
        let unit = unit_of(&*dir)?;
        let mut state = match newest_base {
            Some(generation) => load_base(&*dir, generation)?,
            None => State::default(),
        };
        let replayed = if journals.contains(&generation) {
            Some(open_journal(&*dir, generation, unit, &mut state)?)
        } else {
            None
        };
        if let Some(opened) = &replayed
            && opened.retired
            && generation == u64::MAX
        {
            return Err(StoreError::Invalid(format!(
                "journal {} is laid out on a write unit of {} bytes, less than the directory's \
                 {unit}, and the store is at its last generation, so it cannot move to a new one",
                journal_name(generation),
                opened.layout.unit
            )));
        }
        // Nothing is changed before the mark is made: an open refused for
        // what the files hold leaves them as they were.
        if !unclean {
            dir.create(MARK_NAME).map_err(|e| {
                StoreError::Io(io::Error::new(
                    e.kind(),
                    format!(
                        "the view cannot be opened: its directory refuses an empty file, which \
                         every open makes as its mark ({e})"
                    ),
                ))
            })?;
        }
        let mut buf = Vec::new();
        let opened = if in_doubt {
            // An earlier directory sync failed or did not finish while base or
            // journal names were in flight. Re-create the active generation's
            // files under fresh renames and sync the directory before removing
            // `view.unsynced` or any file of an older generation.
            drop(replayed);
            let doubt_io = |e: io::Error| {
                StoreError::Io(io::Error::new(
                    e.kind(),
                    format!("the view cannot settle its directory names at open ({e})"),
                ))
            };
            ensure_unsynced_mark(&*dir).map_err(doubt_io)?;
            if newest_base.is_none() && state.entries.is_empty() && state.checkpoint == 0 {
                let layout = Layout::new(unit);
                let file = create_journal(&*dir, 0, unit).map_err(doubt_io)?;
                dir.sync().map_err(doubt_io)?;
                remove_if_present(&*dir, UNSYNCED_MARK_NAME).map_err(doubt_io)?;
                dir.sync().map_err(doubt_io)?;
                OpenedJournal {
                    file,
                    end: layout.start,
                    layout,
                    retired: false,
                    torn: false,
                    pad: None,
                    last: None,
                }
            } else {
                generation = generation.saturating_add(1);
                write_base(&*dir, generation, &state, &mut buf).map_err(doubt_io)?;
                dir.sync().map_err(doubt_io)?;
                let layout = Layout::new(unit);
                let file = create_journal(&*dir, generation, unit).map_err(doubt_io)?;
                dir.sync().map_err(doubt_io)?;
                remove_if_present(&*dir, UNSYNCED_MARK_NAME).map_err(doubt_io)?;
                dir.sync().map_err(doubt_io)?;
                OpenedJournal {
                    file,
                    end: layout.start,
                    layout,
                    retired: false,
                    torn: false,
                    pad: None,
                    last: None,
                }
            }
        } else {
            let mut created_journal = false;
            let opened = match replayed {
                Some(mut opened) => {
                    repair_journal(&mut opened, generation, unclean)?;
                    opened
                }
                None => {
                    if newest_base.is_some() {
                        // As in a compaction: the base file is durable before
                        // the journal gets its name.
                        dir.sync()?;
                    }
                    ensure_unsynced_mark(&*dir)?;
                    created_journal = true;
                    let layout = Layout::new(unit);
                    OpenedJournal {
                        file: create_journal(&*dir, generation, unit)?,
                        end: layout.start,
                        layout,
                        retired: false,
                        torn: false,
                        pad: None,
                        last: None,
                    }
                }
            };
            // The mark, as well as the journal.
            dir.sync()?;
            if created_journal {
                let _ = remove_if_present(&*dir, UNSYNCED_MARK_NAME);
            }
            opened
        };
        // Superseded files are removed on a best-effort basis: one that stays
        // is ignored by every later open and removed by one of them.
        for &old in bases.range(..generation) {
            let _ = remove_if_present(&*dir, &base_name(old));
        }
        for &old in journals.range(..generation) {
            let _ = remove_if_present(&*dir, &journal_name(old));
        }
        Ok(FileViewStore {
            dir,
            config,
            state: Arc::new(RwLock::new(state)),
            generation,
            journal: opened.file,
            journal_len: opened.end,
            layout: opened.layout,
            unit,
            buf,
            compaction: None,
            retired: opened.retired,
            failed: false,
            commits: 0,
            waiting: VecDeque::new(),
            flying: Vec::new(),
            flying_end: 0,
            done: VecDeque::new(),
            held: 0,
            waiting_bytes: 0,
            catching_up: false,
            #[cfg(test)]
            work: Work::default(),
            marks: Marks::default(),
            marked: true,
            journal_landed: false,
        })
    }

    /// Stops the store cleanly: makes every batch taken by
    /// [`ViewStore::submit`] durable and applied, on this thread, which must
    /// be the one that submitted them, then removes the mark and syncs the
    /// directory, so that the next open writes nothing into the journal.
    /// See the module documentation, Stopping.
    ///
    /// A store that has failed, or that fails here, keeps the mark, and the
    /// next open writes its last record again: the error says why.
    pub fn close(mut self) -> Result<(), StoreError> {
        if self.failed {
            return Err(stopped("view"));
        }
        self.drain()?;
        self.marked = false;
        remove_if_present(&*self.dir, MARK_NAME)?;
        self.dir.sync()?;
        Ok(())
    }

    /// The limits and compaction settings the store was opened with.
    pub fn config(&self) -> &ViewConfig {
        &self.config
    }

    /// The current generation: the number of compactions since the store
    /// was first created.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The bytes the records in the current journal take, with the zeros
    /// that pad each to the journal's write unit.
    pub fn journal_bytes(&self) -> u64 {
        self.journal_len - self.layout.start
    }

    /// The size of the live entries, where an entry counts as 8 bytes plus
    /// its key and value. A compaction writes this much at least.
    pub fn live_bytes(&self) -> u64 {
        read(&self.state).live_bytes
    }

    /// The number of entries.
    pub fn len(&self) -> usize {
        read(&self.state).entries.len()
    }

    /// Whether the view has no entries.
    pub fn is_empty(&self) -> bool {
        read(&self.state).entries.is_empty()
    }

    /// Whether a storage operation has failed, so that the store refuses
    /// every further `commit` and `compact` until it is opened again.
    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// Whether a compaction spread over several commits or groups is under
    /// way: the base file of the next generation is being written, and each
    /// commit or group adds to it, or its end, the move to the next
    /// generation, is on its way.
    pub fn is_compacting(&self) -> bool {
        self.compaction.is_some()
    }

    /// Compacts now, whatever the size of the journal and of the view, and
    /// in this one call. A compaction that is under way is taken to its
    /// end. Otherwise the entries are written as the base file of the next
    /// generation in one step, and a new journal is started.
    ///
    /// Batches taken by [`ViewStore::submit`] are first made durable and
    /// applied, on this thread, which must be the one that submitted them.
    pub fn compact(&mut self) -> Result<(), StoreError> {
        if self.failed {
            return Err(stopped("view"));
        }
        let was = self.generation;
        self.drain()?;
        if self.generation > was && self.journal_bytes() == 0 && self.compaction.is_none() {
            return Ok(());
        }
        if self.generation == u64::MAX {
            return Err(StoreError::Invalid(
                "the store is at its last generation and cannot be compacted".into(),
            ));
        }
        let compacted = if self.compaction.is_some() {
            self.compaction_step(u64::MAX)
        } else {
            self.next_generation()
        };
        if let Err(e) = compacted {
            self.failed = true;
            return Err(e.into());
        }
        Ok(())
    }

    /// Whether the journal has grown enough to be compacted before the next
    /// record is appended.
    fn compaction_due(&self) -> bool {
        let records = self.journal_bytes();
        let live = read(&self.state).live_bytes;
        let relative = (self.config.compact_ratio as u64).saturating_mul(live);
        records > 0
            && records >= self.config.compact_min_bytes.max(relative)
            && self.generation < u64::MAX
    }

    /// Moves to the next generation in one step. The caller has checked
    /// there is one.
    fn next_generation(&mut self) -> io::Result<()> {
        let next = self.generation + 1;
        // Readers share the read lock, so they go on while the base file is
        // written and synced.
        write_base(&*self.dir, next, &read(&self.state), &mut self.buf)?;
        self.start_generation(next)
    }

    /// Begins a compaction spread over commits: creates the base file of
    /// the next generation under its temporary name, with nothing in it
    /// yet. The caller has checked there is a next generation.
    fn begin_compaction(&mut self) -> io::Result<()> {
        let temp = temp_name(&base_name(self.generation + 1));
        let file = self.dir.create(&temp)?;
        self.compaction = Some(Compacting::new(file));
        Ok(())
    }

    /// Takes the compaction under way a step further, on this thread:
    /// copies entries into its file until `limit` bytes of them are copied
    /// or none is left. If none is left, the file gets its header and its
    /// name and the store moves to the next generation. When this fails the
    /// compaction is given up, and the caller stops the store. Nothing of
    /// the compaction is in flight: the caller has drained the store.
    fn compaction_step(&mut self, limit: u64) -> io::Result<()> {
        let Some(mut compaction) = self.compaction.take() else {
            return Ok(());
        };
        #[cfg(test)]
        let before = compaction.len;
        let finished = compaction.copy(&self.state, limit, true)?;
        #[cfg(test)]
        {
            self.work.compacted += compaction.len - before;
        }
        if !finished {
            self.compaction = Some(compaction);
            return Ok(());
        }
        let next = self.generation + 1;
        ensure_unsynced_mark(&*self.dir)?;
        let header = base_header(
            BASE_VERSION_PARTS,
            next,
            compaction.checkpoint,
            compaction.parts,
            compaction.len - BASE_HEADER as u64,
            compaction.crc,
        );
        compaction.file.write_at(0, &header)?;
        compaction.file.sync()?;
        drop(compaction);
        let name = base_name(next);
        self.dir.rename(&temp_name(&name), &name)?;
        self.start_generation(next)
    }

    /// Moves to generation `next`, whose base file has just been synced and
    /// given its name: makes the name durable, starts the journal and
    /// removes the files of the generation before.
    fn start_generation(&mut self, next: u64) -> io::Result<()> {
        // The base file is durable before the journal gets its name: a
        // journal is never found without the base file it builds on.
        self.dir.sync()?;
        ensure_unsynced_mark(&*self.dir)?;
        let journal = create_journal(&*self.dir, next, self.unit)?;
        self.dir.sync()?;
        let _ = remove_if_present(&*self.dir, UNSYNCED_MARK_NAME);
        self.switch(next, journal);
        Ok(())
    }

    /// Moves to generation `next`, whose base file and `journal` have their
    /// names, durably, and removes the files of the generation before.
    fn switch(&mut self, next: u64, journal: Box<dyn File>) {
        let old = self.generation;
        self.generation = next;
        self.journal = journal;
        self.layout = Layout::new(self.unit);
        self.journal_len = self.layout.start;
        self.retired = false;
        // Best effort, as at open.
        if old > 0 {
            let _ = remove_if_present(&*self.dir, &base_name(old));
        }
        let _ = remove_if_present(&*self.dir, &journal_name(old));
    }

    /// Whether a compaction has copied every entry and its end is to come:
    /// no group goes out until the store has moved to the next generation.
    fn finishing(&self) -> bool {
        self.compaction.as_ref().is_some_and(|c| c.copied)
    }

    /// Takes the end of a compaction whose entries are all copied a stage
    /// further, once nothing is in flight but its own writes and syncs: it
    /// begins the end, and goes on from a stage whose writes or sync have
    /// landed. It begins one sync of the directory at most, and stops
    /// there, so that no call waits for one. Any failure stops the store.
    fn advance(&mut self) -> Result<(), StoreError> {
        if self.failed || !self.flying.is_empty() || !self.finishing() {
            return Ok(());
        }
        let advanced = self.finish_stage();
        if advanced.is_err() {
            self.failed = true;
        }
        advanced.map_err(Into::into)
    }

    /// The work of [`FileViewStore::advance`]: the order of a compaction in
    /// one step, from the header of the base file on, with the writes and
    /// the syncs in flight between the calls.
    fn finish_stage(&mut self) -> io::Result<()> {
        let next = self.generation + 1;
        let compaction = self
            .compaction
            .as_mut()
            .expect("a compaction whose entries are copied");
        if compaction.finish.is_none() {
            // The parts are durable. The header goes in, and the journal of
            // the next generation is started under its temporary name, both
            // in flight at once.
            let header = base_header(
                BASE_VERSION_PARTS,
                next,
                compaction.checkpoint,
                compaction.parts,
                compaction.len - BASE_HEADER as u64,
                compaction.crc,
            );
            compaction.file.begin_write_sync(0, header.to_vec())?;
            let mut journal = self.dir.create(&temp_name(&journal_name(next)))?;
            journal.begin_write_sync(0, journal_start(next, self.unit))?;
            compaction.finish = Some(Finish {
                stage: Stage::Sealing,
                journal,
                header: true,
                start: true,
                sync: None,
                synced: None,
            });
        }
        let finish = compaction.finish.as_mut().expect("begun");
        match finish.stage {
            Stage::Sealing => {
                if finish.header
                    && let Some((_, result)) = compaction.file.poll_write_sync()
                {
                    finish.header = false;
                    result?;
                }
                if finish.start
                    && let Some((_, result)) = finish.journal.poll_write_sync()
                {
                    finish.start = false;
                    result?;
                }
                if finish.header || finish.start {
                    return Ok(());
                }
                ensure_unsynced_mark(&*self.dir)?;
                let name = base_name(next);
                self.dir.rename(&temp_name(&name), &name)?;
                // The base file is durable before the journal gets its
                // name: a journal is never found without the base file it
                // builds on.
                finish.sync = Some(self.dir.begin_sync());
                finish.stage = Stage::NamingBase;
            }
            Stage::NamingBase => {
                let Some(synced) = finish.landed() else {
                    return Ok(());
                };
                synced?;
                let name = journal_name(next);
                self.dir.rename(&temp_name(&name), &name)?;
                finish.sync = Some(self.dir.begin_sync());
                finish.stage = Stage::NamingJournal;
            }
            Stage::NamingJournal => {
                let Some(synced) = finish.landed() else {
                    return Ok(());
                };
                synced?;
                let _ = remove_if_present(&*self.dir, UNSYNCED_MARK_NAME);
                let finish = self
                    .compaction
                    .take()
                    .and_then(|compaction| compaction.finish)
                    .expect("begun");
                self.switch(next, finish.journal);
            }
        }
        Ok(())
    }

    /// Checks `batch` against the limits and returns the size of its record
    /// payload.
    fn check(&self, batch: &ViewBatch) -> Result<usize, StoreError> {
        let config = &self.config;
        let key_too_long = |key: &[u8]| {
            StoreError::Invalid(format!(
                "a key of {} bytes is over the limit of {} bytes",
                key.len(),
                config.max_key_bytes
            ))
        };
        let mut size = RECORD_FIXED as u64;
        for (key, value) in &batch.puts {
            if key.len() > config.max_key_bytes {
                return Err(key_too_long(key));
            }
            if value.len() > config.max_value_bytes {
                return Err(StoreError::Invalid(format!(
                    "a value of {} bytes is over the limit of {} bytes",
                    value.len(),
                    config.max_value_bytes
                )));
            }
            size = size.saturating_add(entry_size(key.len(), value.len()));
        }
        for key in &batch.deletes {
            if key.len() > config.max_key_bytes {
                return Err(key_too_long(key));
            }
            size = size.saturating_add(4 + key.len() as u64);
        }
        if size > config.max_batch_bytes as u64 {
            return Err(StoreError::Invalid(format!(
                "a batch of {size} bytes is over the limit of {} bytes",
                config.max_batch_bytes
            )));
        }
        Ok(size as usize)
    }

    /// The checkpoint of the newest batch taken: the last one waiting, being
    /// written or waiting to be applied, or else the map's.
    fn newest_taken(&self) -> u64 {
        match self
            .waiting
            .back()
            .or(self.flying.last())
            .or(self.done.back())
        {
            Some(pending) => pending.checkpoint,
            None => read(&self.state).checkpoint,
        }
    }

    /// Whether the store holds batches taken by `submit` that are not yet
    /// durable and applied.
    fn holds_taken(&self) -> bool {
        !self.waiting.is_empty() || !self.flying.is_empty() || !self.done.is_empty()
    }

    /// Whether the batches that wait are held back, to go out in a larger
    /// group: the caller is catching up, and they come to less than half of
    /// what the store may hold. The other half is room for the batches the
    /// caller hands over while that group is written.
    fn holding_back(&self) -> bool {
        self.catching_up && self.waiting_bytes < self.config.max_pending_bytes / 2
    }

    /// Whether the next group, before its record, reads the map to write a
    /// file: to move off a retired journal, or for a step of compaction.
    fn map_work_due(&self) -> bool {
        self.retired || self.compaction.is_some() || self.compaction_due()
    }

    /// Sends the batches that wait out as one group, if no write is in
    /// flight, no compaction is coming to its end, and the group need not
    /// read the map before its record or every batch written is applied.
    /// Any failure stops the store: the batches it held are never applied.
    fn send(&mut self) -> Result<(), StoreError> {
        if !self.flying.is_empty() || self.waiting.is_empty() || self.finishing() {
            return Ok(());
        }
        if !self.done.is_empty() && self.map_work_due() {
            return Ok(());
        }
        let sent = self.send_group();
        if sent.is_err() {
            self.failed = true;
        }
        sent
    }

    /// Takes the oldest batches that wait, as many as fit in one record of
    /// `max_batch_bytes`, and begins writing and syncing them as one
    /// record. First comes the move off a retired journal, as a commit
    /// makes it, and the step of a compaction, which read the map, and which
    /// run here, with every record written applied. The step's parts go out
    /// in flight too, with the group as one more part after them, and the
    /// journal's write is begun last: a call that fails sent no group.
    fn send_group(&mut self) -> Result<(), StoreError> {
        let limit = self.config.max_batch_bytes;
        // The payload of the group, before deletes are dropped: the fixed
        // part once, and each batch's puts and deletes.
        let mut size = 0;
        let mut count = 0;
        for pending in &self.waiting {
            let more = if count == 0 {
                pending.size
            } else {
                pending.size - RECORD_FIXED
            };
            if count > 0 && size + more > limit {
                break;
            }
            size += more;
            count += 1;
        }
        let sent: usize = self.waiting.iter().take(count).map(|p| p.size).sum();
        self.waiting_bytes -= sent;
        self.flying.extend(self.waiting.drain(..count));
        #[cfg(test)]
        if !self.done.is_empty() && self.map_work_due() {
            self.work.read_behind = true;
        }
        if self.retired {
            #[cfg(test)]
            {
                self.work.compacted += read(&self.state).live_bytes;
            }
            self.next_generation()?;
        }
        if self.compaction.is_none() && self.compaction_due() {
            // However small the view, it is copied as a compaction spread
            // over groups, so that its writes, its syncs and its end are in
            // flight while the caller goes on: a view no larger than a step
            // is copied by this group alone.
            self.begin_compaction()?;
        }
        if let Some(compaction) = &mut self.compaction {
            let step = self.config.compact_step_bytes.clamp(1, GROUP_STEP_CAP);
            #[cfg(test)]
            let before = compaction.len;
            compaction.copied =
                compaction.copy(&self.state, step.saturating_add(size as u64), false)?;
            #[cfg(test)]
            {
                self.work.compacted += compaction.len - before;
            }
        }
        let padded = RECORD_HEADER + size + self.layout.unit as usize - 1;
        self.buf.clear();
        self.buf
            .try_reserve(padded)
            .map_err(|_| out_of_memory(padded))?;
        encode_group(
            &mut self.buf,
            self.generation,
            self.journal_len,
            &self.flying,
        );
        if let Some(compaction) = &mut self.compaction {
            // As in a commit, the group goes into the base file as a part of
            // its own, after the entries copied for it. Its write and the
            // journal's are in flight together: the base file is not
            // finished until both have landed.
            compaction.add_record(&self.buf)?;
            compaction.begin_write()?;
        }
        let end = self.journal_len + self.buf.len() as u64;
        self.buf
            .resize((self.layout.next(end) - self.journal_len) as usize, 0);
        let buf = std::mem::take(&mut self.buf);
        #[cfg(test)]
        {
            self.work.encoded += buf.len();
        }
        self.flying_end = self.journal_len + buf.len() as u64;
        self.journal.begin_write_sync(self.journal_len, buf)?;
        Ok(())
    }

    /// Takes in the writes in flight, once all of them have landed: the
    /// batches of the group wait to be applied. An error of a write or its
    /// sync stops the store, and none of the batches it held is applied.
    fn collect(&mut self) -> Result<(), StoreError> {
        if self.flying.is_empty() {
            return Ok(());
        }
        match self.landed() {
            Ok(true) => {}
            Ok(false) => return Ok(()),
            Err(e) => {
                self.failed = true;
                return Err(e.into());
            }
        }
        self.journal_landed = false;
        self.journal_len = self.flying_end;
        self.done.extend(self.flying.drain(..));
        Ok(())
    }

    /// Whether the writes of the group in flight have landed: its record in
    /// the journal and, while a compaction is under way, the parts sent out
    /// with it. Each is taken in as it lands.
    fn landed(&mut self) -> io::Result<bool> {
        if !self.journal_landed {
            let Some((buf, result)) = self.journal.poll_write_sync() else {
                return Ok(false);
            };
            self.buf = buf;
            if self.buf.capacity() > WRITE_BUFFER {
                self.buf = Vec::new();
            }
            result?;
            self.journal_landed = true;
        }
        if let Some(compaction) = &mut self.compaction
            && compaction.writing
        {
            let Some((mut out, result)) = compaction.file.poll_write_sync() else {
                return Ok(false);
            };
            compaction.writing = false;
            out.clear();
            // The buffer is kept for the next group's parts, unless one
            // larger than a step has made it so.
            let keep =
                self.config.compact_step_bytes.clamp(1, GROUP_STEP_CAP) as usize + 2 * WRITE_BUFFER;
            if out.capacity() <= keep {
                compaction.out = out;
            }
            result?;
        }
        Ok(true)
    }

    /// Applies the oldest batches whose write and sync are done, one at a
    /// time, each whole and with its checkpoint under one hold of the write
    /// lock, until `limit` entries are applied: at least one batch, and no
    /// batch that would take the entries past `limit` after the first.
    fn apply_done(&mut self, limit: usize) {
        let mut applied = 0usize;
        while let Some(pending) = self.done.front() {
            let entries = (pending.batch.puts.len() + pending.batch.deletes.len()).max(1);
            if applied > 0 && applied.saturating_add(entries) > limit {
                break;
            }
            let pending = self.done.pop_front().expect("looked at");
            let mut state = write(&self.state);
            for (key, value) in &pending.batch.puts {
                state.put(key, value);
            }
            for key in &pending.batch.deletes {
                state.delete(key);
            }
            state.checkpoint = pending.checkpoint;
            drop(state);
            self.held -= pending.size;
            applied = applied.saturating_add(entries);
        }
        #[cfg(test)]
        {
            self.work.applied += applied;
        }
    }

    /// Waits until every batch taken by `submit` is durable and applied,
    /// and the end of a compaction whose entries are all copied is done.
    /// Called on the thread that submitted them.
    fn drain(&mut self) -> Result<(), StoreError> {
        loop {
            self.collect()?;
            self.apply_done(usize::MAX);
            self.advance()?;
            // Nothing waits to be applied now, so whatever waits goes out,
            // once no compaction is coming to its end.
            self.send()?;
            if self.flying.is_empty() && self.waiting.is_empty() && !self.finishing() {
                return Ok(());
            }
            self.wait_for(DRAIN_WAIT);
        }
    }

    /// Waits for what the next poll is to take in: the writes of the group
    /// in flight, or the writes or the sync of the stage the end of a
    /// compaction is at, one at a time, until it may have landed or for
    /// `timeout`. Returns at once when there is none, or when it has landed
    /// already.
    fn wait_for(&mut self, timeout: Duration) {
        // Batches whose write is done and that wait to be applied are work
        // for the next poll: there is nothing to wait for.
        if self.failed || !self.done.is_empty() {
            return;
        }
        if !self.flying.is_empty() {
            if !self.journal_landed {
                self.journal.wait_write_sync(timeout);
            } else if let Some(compaction) = &mut self.compaction
                && compaction.writing
            {
                compaction.file.wait_write_sync(timeout);
            }
            return;
        }
        let Some(compaction) = &mut self.compaction else {
            return;
        };
        let Some(finish) = &mut compaction.finish else {
            return;
        };
        match finish.stage {
            Stage::Sealing => {
                if finish.header {
                    compaction.file.wait_write_sync(timeout);
                } else if finish.start {
                    finish.journal.wait_write_sync(timeout);
                }
            }
            Stage::NamingBase | Stage::NamingJournal => {
                if finish.synced.is_some() {
                    return;
                }
                let Some(sync) = &mut finish.sync else {
                    return;
                };
                match sync.poll() {
                    Some(synced) => finish.synced = Some(synced),
                    None => sync.wait(timeout),
                }
            }
        }
    }
}

impl Drop for FileViewStore {
    /// Removes the mark if the stop is clean: the store has not failed, no
    /// write is in flight, and its journal can still be reached, which it
    /// cannot after its process has died in the simulator. Otherwise the
    /// mark stays, and the next open writes the last record again.
    fn drop(&mut self) {
        if self.marked
            && !self.failed
            && self.flying.is_empty()
            && !self.finishing()
            && self.journal.len().is_ok()
            && remove_if_present(&*self.dir, MARK_NAME).is_ok()
        {
            let _ = self.dir.sync();
        }
    }
}

impl ViewStore for FileViewStore {
    fn checkpoint(&self) -> Lsn {
        Lsn(read(&self.state).checkpoint)
    }

    /// Applies `batch` and moves the checkpoint, durably and as one.
    ///
    /// A checkpoint below the current one, a key or value over its limit and
    /// a batch over its limit are [`StoreError::Invalid`]; none of them
    /// stops the store or changes anything. The checkpoint may stay where it
    /// is. When this returns an error, nothing that can be read has changed.
    ///
    /// Batches taken by [`ViewStore::submit`] are first made durable and
    /// applied, on this thread, which must be the one that submitted them;
    /// a checkpoint behind the newest of them is [`StoreError::Invalid`].
    fn commit(&mut self, batch: &ViewBatch, checkpoint: Lsn) -> Result<(), StoreError> {
        if self.failed {
            return Err(stopped("view"));
        }
        if self.holds_taken() || self.finishing() {
            let newest = self.newest_taken();
            if checkpoint.0 < newest {
                return Err(StoreError::Invalid(format!(
                    "a commit at checkpoint {checkpoint} is behind the newest batch taken, at \
                     {newest}"
                )));
            }
            self.check(batch)?;
            self.drain()?;
        }
        let current = read(&self.state).checkpoint;
        if checkpoint.0 < current {
            return Err(StoreError::Invalid(format!(
                "a commit at checkpoint {checkpoint} is behind the current checkpoint {current}"
            )));
        }
        let size = self.check(batch)?;
        if batch.is_empty() && checkpoint.0 == current {
            self.commits += 1;
            return Ok(());
        }
        self.marks.start();
        if self.retired {
            // No record goes into a unit that holds one already
            // acknowledged: the store moves to a journal laid out on the
            // directory's unit before its first record, in one step, so that
            // no compaction spread over commits adds records to the retired
            // journal (D501, D503).
            if let Err(e) = self.next_generation() {
                self.failed = true;
                return Err(e.into());
            }
        }
        if self.compaction.is_none() && self.compaction_due() {
            // A view no larger than a step is written out here and now; a
            // larger one a step at a time, by this commit and later ones.
            let small = read(&self.state).live_bytes <= self.config.compact_step_bytes;
            let begun = if small {
                self.next_generation()
            } else {
                self.begin_compaction()
            };
            if let Err(e) = begun {
                self.failed = true;
                return Err(e.into());
            }
        }
        if self.compaction.is_some() {
            // The size of the batch on top of the step: whatever the batch
            // adds ahead of the copy, less is left to copy after this.
            let step = self.config.compact_step_bytes.max(1);
            if let Err(e) = self.compaction_step(step.saturating_add(size as u64)) {
                self.failed = true;
                return Err(e.into());
            }
        }
        self.marks.mark(Phase::Compaction);
        self.buf.clear();
        // The record, and the zeros after it up to the next unit.
        let padded = RECORD_HEADER + size + self.layout.unit as usize - 1;
        self.buf
            .try_reserve(padded)
            .map_err(|_| out_of_memory(padded))?;
        encode_record(
            &mut self.buf,
            self.generation,
            self.journal_len,
            batch,
            checkpoint.0,
        );
        self.marks.mark(Phase::Encode);
        if let Some(compaction) = &mut self.compaction {
            // Entries are left to copy. The batch goes into the base file as
            // a part of its own, after the entries copied so far and before
            // its record goes into the journal: the length of its payload,
            // which the record's header holds, and the payload.
            compaction.add_record(&self.buf)?;
            let written = compaction.write_out().and_then(|()| compaction.file.sync());
            if let Err(e) = written {
                self.failed = true;
                return Err(e.into());
            }
            self.marks.mark(Phase::Compaction);
        }
        let end = self.journal_len + self.buf.len() as u64;
        self.buf
            .resize((self.layout.next(end) - self.journal_len) as usize, 0);
        self.marks.mark(Phase::Encode);
        let written = self
            .journal
            .write_at(self.journal_len, &self.buf)
            .and_then(|()| self.journal.sync());
        if let Err(e) = written {
            self.failed = true;
            return Err(e.into());
        }
        self.journal_len += self.buf.len() as u64;
        self.marks.mark(Phase::WriteSync);
        // Readers wait while the map changes. A put of a key that is there
        // copies its value into the map's buffer; no put is copied twice.
        let mut state = write(&self.state);
        self.marks.mark(Phase::LockWait);
        for (key, value) in &batch.puts {
            state.put(key, value);
        }
        for key in &batch.deletes {
            state.delete(key);
        }
        state.checkpoint = checkpoint.0;
        drop(state);
        self.marks.mark(Phase::Apply);
        self.commits += 1;
        if self.buf.capacity() > WRITE_BUFFER {
            self.buf = Vec::new();
        }
        Ok(())
    }

    /// The commits this store has taken since it was opened, a batch taken
    /// by `submit` as it is taken. A store opened on the same directory
    /// while this one is open would write the same files, and its commits
    /// would not be counted here: one store at a time writes a view.
    fn commit_count(&self) -> Option<u64> {
        Some(self.commits)
    }

    /// Takes `batch` to be written in the background (see the module
    /// documentation, Submitting).
    ///
    /// A checkpoint behind the newest batch taken, a key or value over its
    /// limit and a batch over its limit are [`StoreError::Invalid`], and
    /// change nothing. A batch that would take what the store holds over
    /// [`ViewConfig::max_pending_bytes`] is given back, unless the store
    /// holds nothing; what is held back for a caller catching up then goes
    /// out. When no write is in flight, the batch goes out at once, unless
    /// the caller is catching up and the batches that wait come to less than
    /// half of `max_pending_bytes`: after a move off a retired journal or a
    /// step of compaction, when one is due, done here as a commit does
    /// them.
    fn submit(&mut self, batch: ViewBatch, checkpoint: Lsn) -> Result<Submitted, StoreError> {
        if self.failed {
            return Err(stopped("view"));
        }
        #[cfg(test)]
        {
            self.work = Work::default();
        }
        let newest = self.newest_taken();
        if checkpoint.0 < newest {
            return Err(StoreError::Invalid(format!(
                "a batch at checkpoint {checkpoint} is behind the newest batch taken, at {newest}"
            )));
        }
        let size = self.check(&batch)?;
        if batch.is_empty() && checkpoint.0 == newest {
            // Counted, as such a commit is.
            self.commits += 1;
            return Ok(Submitted::Taken);
        }
        if self.held > 0 && self.held.saturating_add(size) > self.config.max_pending_bytes {
            // What is held back goes out now, so that the store makes room
            // for the caller's next try.
            self.send()?;
            return Ok(Submitted::Full(batch));
        }
        self.held += size;
        self.waiting_bytes += size;
        self.waiting.push_back(Pending {
            batch,
            checkpoint: checkpoint.0,
            size,
        });
        if !self.holding_back() {
            self.send()?;
        }
        // Counted as it is taken, so that the next batch is handed over at
        // a count that holds it.
        self.commits += 1;
        Ok(Submitted::Taken)
    }

    /// As `submit`, if the count of commits is `count`; nothing else
    /// writes this store, so `&mut self` keeps any other commit from coming
    /// between the two.
    fn submit_if_count(
        &mut self,
        batch: ViewBatch,
        checkpoint: Lsn,
        count: u64,
    ) -> Result<Option<Submitted>, StoreError> {
        if self.commits != count {
            return Ok(None);
        }
        self.submit(batch, checkpoint).map(Some)
    }

    /// Collects the write in flight, if it is done; applies batches whose
    /// write is done, one at a time and up to
    /// [`ViewConfig::max_apply_entries`] entries; and sends those that wait
    /// out as the next group, unless they are held back for a caller
    /// catching up. An error of the write or its sync stops the store, and
    /// none of the batches it held is applied.
    fn poll_durable(&mut self) -> Result<Lsn, StoreError> {
        if self.failed {
            return Err(stopped("view"));
        }
        #[cfg(test)]
        {
            self.work = Work::default();
        }
        self.collect()?;
        self.apply_done(self.config.max_apply_entries);
        self.advance()?;
        if !self.holding_back() {
            self.send()?;
        }
        Ok(self.checkpoint())
    }

    /// While the caller is catching up, the batches that wait are held back
    /// until they come to half of [`ViewConfig::max_pending_bytes`], and
    /// then go out as one group; once it is not, they go out now, if no
    /// write is in flight (see the module documentation, Submitting).
    fn set_catching_up(&mut self, catching_up: bool) -> Result<(), StoreError> {
        if self.failed {
            return Err(stopped("view"));
        }
        #[cfg(test)]
        {
            self.work = Work::default();
        }
        self.catching_up = catching_up;
        if !catching_up {
            self.send()?;
        }
        Ok(())
    }

    /// Waits for the writes of the group in flight, or for those or the
    /// sync of the stage the end of a compaction is at, whichever the next
    /// poll is to take in.
    fn wait_durable(&mut self, timeout: Duration) {
        self.wait_for(timeout);
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(read(&self.state).entries.get(key).cloned())
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        scan_pages(&self.state, self.config.scan_page_bytes, prefix, visit);
        Ok(())
    }

    /// A reader that shares the store's map. It answers from the batches
    /// known to be durable, also while a commit writes, syncs or compacts,
    /// and after the store has failed or been dropped. Its scans go a page
    /// at a time, as the store's own do.
    fn reader(&self) -> Option<Arc<dyn ViewReader>> {
        Some(Arc::new(FileViewReader {
            state: self.state.clone(),
            scan_page_bytes: self.config.scan_page_bytes,
        }))
    }

    fn is_durable(&self) -> bool {
        true
    }

    fn replace_all(
        &mut self,
        entries: &[(Vec<u8>, Vec<u8>)],
        checkpoint: Lsn,
    ) -> Result<bool, StoreError> {
        if self.failed {
            return Err(stopped("view"));
        }
        if self.holds_taken() || self.finishing() {
            let newest = self.newest_taken();
            if checkpoint.0 < newest {
                return Err(StoreError::Invalid(format!(
                    "a replace at checkpoint {checkpoint} is behind the newest batch taken, at \
                     {newest}"
                )));
            }
            self.drain()?;
        }
        let current = read(&self.state).checkpoint;
        if checkpoint.0 < current {
            return Err(StoreError::Invalid(format!(
                "a replace at checkpoint {checkpoint} is behind the current checkpoint {current}"
            )));
        }
        for (key, value) in entries {
            if key.len() > self.config.max_key_bytes {
                return Err(StoreError::Invalid(format!(
                    "a key of {} bytes is over the limit of {} bytes",
                    key.len(),
                    self.config.max_key_bytes
                )));
            }
            if value.len() > self.config.max_value_bytes {
                return Err(StoreError::Invalid(format!(
                    "a value of {} bytes is over the limit of {} bytes",
                    value.len(),
                    self.config.max_value_bytes
                )));
            }
        }
        if self.generation == u64::MAX {
            return Err(StoreError::Invalid(
                "the store is at its last generation and cannot be compacted".into(),
            ));
        }
        let mut next_state = State::default();
        for (key, value) in entries {
            next_state.put(key, value);
        }
        next_state.checkpoint = checkpoint.0;
        let next = self.generation + 1;
        if self.compaction.take().is_some() {
            let _ = remove_if_present(&*self.dir, &temp_name(&base_name(next)));
        }
        let written = write_base(&*self.dir, next, &next_state, &mut self.buf)
            .and_then(|()| self.start_generation(next));
        if let Err(e) = written {
            self.failed = true;
            return Err(e.into());
        }
        *write(&self.state) = next_state;
        self.commits += 1;
        if self.buf.capacity() > WRITE_BUFFER {
            self.buf = Vec::new();
        }
        Ok(true)
    }
}

/// Reads a [`FileViewStore`] from other threads.
struct FileViewReader {
    state: Shared,
    scan_page_bytes: usize,
}

impl ViewReader for FileViewReader {
    fn checkpoint(&self) -> Lsn {
        Lsn(read(&self.state).checkpoint)
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(read(&self.state).entries.get(key).cloned())
    }

    fn scan(
        &self,
        prefix: &[u8],
        visit: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<(), StoreError> {
        scan_pages(&self.state, self.scan_page_bytes, prefix, visit);
        Ok(())
    }
}

/// Summary produced by [`verify_view`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ViewReport {
    /// Number of base files (`view-<G>.base`) checked.
    pub bases_checked: u64,
    /// Number of journal files (`view-<G>.journal`) checked.
    pub journals_checked: u64,
    /// Number of journal records (`ZRVR` / `ZRVC`) checked.
    pub records_checked: u64,
    /// Number of damaged journal records (and skipped damaged copies) superseded
    /// by a following valid `ZRVC` copy record (D514).
    pub superseded_records: u64,
    /// Total bytes read and checked.
    pub bytes_checked: u64,
    /// Highest generation present in the directory, if any.
    pub generation: Option<u64>,
    /// Checkpoint reached by the highest clean generation, if any.
    pub checkpoint: Option<Lsn>,
    /// Whether `view.open` mark is present (unclean stop).
    pub open_mark: bool,
    /// Findings detected; empty means the view directory is clean.
    pub findings: Vec<crate::util::StoreFinding>,
}

impl ViewReport {
    /// Returns `true` when no damage or anomaly was found.
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Verifies every base file and journal file in a [`FileViewStore`] directory
/// strictly read-only in bounded memory.
///
/// Base files of versions 1 and 2 and journal files of versions 1 and 2 are
/// streamed without materializing the in-memory map. Flags leftover `.tmp`
/// files, `view.open` marks, missing base files for generations above 0,
/// checksum failures, key-order errors, checkpoint regressions, framing errors,
/// damaged padding, and truncated or corrupt tails.
pub fn verify_view(dir: &dyn Dir) -> io::Result<ViewReport> {
    use crate::util::StoreFinding;
    use std::collections::BTreeSet;

    let mut report = ViewReport::default();
    let mut names = dir.list()?;
    names.sort_unstable();

    let mut bases = BTreeSet::new();
    let mut journals = BTreeSet::new();
    for name in &names {
        if name == MARK_NAME {
            report.open_mark = true;
            report.findings.push(StoreFinding::new(
                name,
                0,
                "view.open mark is present (view was not closed cleanly)",
            ));
            continue;
        }
        if name == UNSYNCED_MARK_NAME {
            report.findings.push(StoreFinding::new(
                name,
                0,
                "view.unsynced mark is present (directory sync left generation names in doubt)",
            ));
            continue;
        }
        let Some((generation, kind)) = parse_name(name) else {
            continue;
        };
        match kind {
            Kind::Temp => {
                report
                    .findings
                    .push(StoreFinding::new(name, 0, "leftover temporary view file"));
            }
            Kind::Base => {
                bases.insert(generation);
            }
            Kind::Journal => {
                journals.insert(generation);
            }
        }
    }

    let mut gens = BTreeSet::new();
    gens.extend(&bases);
    gens.extend(&journals);
    report.generation = gens.iter().next_back().copied();

    let mut base_checkpoints = BTreeMap::new();
    let mut buf = vec![0u8; 64 * 1024];

    for &g in &bases {
        let name = base_name(g);
        report.bases_checked += 1;
        match verify_base_streaming(dir, &name, g, &mut buf, &mut report.bytes_checked)? {
            Ok(cp) => {
                base_checkpoints.insert(g, cp);
            }
            Err((offset, detail)) => {
                report
                    .findings
                    .push(StoreFinding::new(name, offset, detail));
            }
        }
    }

    for &g in &journals {
        let name = journal_name(g);
        if g > 0 && !bases.contains(&g) {
            report.findings.push(StoreFinding::new(
                base_name(g),
                0,
                format!("base file for generation {g} is missing beside {name}"),
            ));
        }
        report.journals_checked += 1;
        let start_cp = base_checkpoints.get(&g).copied().unwrap_or(0);
        match verify_journal_streaming(
            dir,
            &name,
            g,
            start_cp,
            &mut buf,
            &mut report.records_checked,
            &mut report.superseded_records,
            &mut report.bytes_checked,
        )? {
            Ok(end_cp) => {
                if report.generation == Some(g) {
                    report.checkpoint = Some(Lsn(end_cp));
                }
            }
            Err((offset, detail)) => {
                report
                    .findings
                    .push(StoreFinding::new(name, offset, detail));
            }
        }
    }

    if let Some(latest_g) = report.generation
        && report.checkpoint.is_none()
        && let Some(&cp) = base_checkpoints.get(&latest_g)
    {
        report.checkpoint = Some(Lsn(cp));
    }

    Ok(report)
}

/// Scans a copied single-generation [`FileViewStore`] directory in bounded memory.
///
/// In `!live` mode, runs [`verify_view`] strictly read-only and fails if any
/// finding is present. In `live` mode, verifies `view-<g>.base` (when `g > 0`
/// or present) and walks `view-<g>.journal`; if the tail is a torn record or
/// incomplete/non-zero trailing unit padding after the last valid record (with
/// no valid later record header), zero-pads and resizes the journal to the unit
/// boundary, syncs it, and returns `Ok((checkpoint, Some(journal_name)))`.
#[doc(hidden)]
pub fn scan_copied_view(dir: &dyn Dir, live: bool) -> io::Result<(Lsn, Option<String>)> {
    if !live {
        let vr = verify_view(dir)?;
        if !vr.is_clean() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {}", vr.findings[0].file, vr.findings[0].detail),
            ));
        }
        return Ok((vr.checkpoint.unwrap_or(Lsn::ZERO), None));
    }

    let mut bases = BTreeSet::new();
    let mut journals = BTreeSet::new();
    for name in dir.list()? {
        if name == MARK_NAME || name == UNSYNCED_MARK_NAME {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("copied view directory unexpectedly contains {name} mark"),
            ));
        }
        let Some((generation, kind)) = parse_name(&name) else {
            continue;
        };
        match kind {
            Kind::Temp => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("copied view directory contains temporary file {name}"),
                ));
            }
            Kind::Base => {
                bases.insert(generation);
            }
            Kind::Journal => {
                journals.insert(generation);
            }
        }
    }

    let mut gens = BTreeSet::new();
    gens.extend(&bases);
    gens.extend(&journals);
    let Some(&generation) = gens.iter().next() else {
        return Ok((Lsn::ZERO, None));
    };
    if gens.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "copied view directory holds multiple generations",
        ));
    }
    if generation > 0 && !bases.contains(&generation) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("base file for generation {generation} is missing"),
        ));
    }

    let mut buf = vec![0u8; 64 * 1024];
    let mut bytes_checked = 0u64;
    let mut checkpoint = 0u64;

    if bases.contains(&generation) {
        let bname = base_name(generation);
        match verify_base_streaming(dir, &bname, generation, &mut buf, &mut bytes_checked)? {
            Ok(cp) => checkpoint = cp,
            Err((offset, detail)) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{bname} at {offset}: {detail}"),
                ));
            }
        }
    }

    if !journals.contains(&generation) {
        return Ok((Lsn(checkpoint), None));
    }

    let jname = journal_name(generation);
    let mut file = dir.open(&jname)?;
    let len = file.len()?;
    let corrupt = |what: String| StoreError::Corrupt(what);
    let layout = match read_journal_header(&*file, len, generation, &corrupt) {
        Ok(layout) => layout,
        Err(StoreError::Io(e)) => return Err(e),
        Err(other) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{jname}: {other}"),
            ));
        }
    };

    let mut at = layout.start;
    let mut last_original: Option<(u64, u32)> = None;
    let mut unpadded: Option<(u64, u64, String)> = None;

    while at < len {
        let mut hdr = [0u8; RECORD_HEADER];
        let mut damaged: Option<String> = None;
        let mut fatal: Option<String> = None;
        let mut valid_batch: Option<(u64, u32, u64)> = None;
        let mut valid_copy: Option<(u64, u64, u32, Result<u64, String>)> = None;

        if len - at < RECORD_HEADER as u64 || !read_full(&*file, at, &mut hdr)? {
            damaged = Some(format!("journal record header at offset {at} is truncated"));
        } else if let Some(kind) = record_kind(&hdr, generation, at) {
            let most = match kind {
                RecordKind::Batch => MAX_BATCH_BYTES as u64,
                RecordKind::Copy => (MAX_BATCH_BYTES + COPY_PREFIX) as u64,
            };
            let payload_len = u64::from(le_u32(&hdr, 4));
            let stored_crc = le_u32(&hdr, 8);
            let payload_at = at + RECORD_HEADER as u64;
            if payload_len > most || payload_len > len - payload_at {
                damaged = Some(format!(
                    "journal record at offset {at} declares {payload_len} bytes past file end or limit"
                ));
            } else {
                match kind {
                    RecordKind::Batch => {
                        let mut crc = 0u32;
                        let res = stream_check_record_payload(
                            &*file,
                            payload_at,
                            payload_len,
                            checkpoint,
                            &mut buf,
                            &mut crc,
                            &mut bytes_checked,
                        )?;
                        if crc != stored_crc {
                            damaged = Some(format!(
                                "journal record at offset {at} fails its checksum (expected {stored_crc:08x}, found {crc:08x})"
                            ));
                        } else {
                            match res {
                                Ok(next_cp) => {
                                    valid_batch = Some((next_cp, crc, payload_at + payload_len));
                                }
                                Err(why) => {
                                    fatal = Some(format!("journal record at offset {at} {why}"));
                                }
                            }
                        }
                    }
                    RecordKind::Copy => {
                        if payload_len < COPY_PREFIX as u64 {
                            fatal = Some(format!(
                                "copy record at offset {at} is too short to name a record"
                            ));
                        } else {
                            let mut prefix = [0u8; COPY_PREFIX];
                            if !read_full(&*file, payload_at, &mut prefix)? {
                                damaged = Some(format!(
                                    "copy record at offset {at} ended inside its prefix"
                                ));
                            } else {
                                let named = le_u64(&prefix, 0);
                                let inner_at = payload_at + COPY_PREFIX as u64;
                                let inner_len = payload_len - COPY_PREFIX as u64;
                                let mut full_crc = crc32c(&prefix);
                                let mut inner_crc = 0u32;
                                let res = stream_check_record_payload(
                                    &*file,
                                    inner_at,
                                    inner_len,
                                    0,
                                    &mut buf,
                                    &mut inner_crc,
                                    &mut bytes_checked,
                                )?;
                                if !stream_crc_range(
                                    &*file,
                                    inner_at,
                                    inner_len,
                                    &mut buf,
                                    &mut full_crc,
                                    &mut 0,
                                )? {
                                    damaged = Some(format!(
                                        "copy record at offset {at} ended unexpectedly"
                                    ));
                                } else if full_crc != stored_crc {
                                    damaged = Some(format!(
                                        "copy record at offset {at} fails its checksum (expected {stored_crc:08x}, found {full_crc:08x})"
                                    ));
                                } else {
                                    valid_copy =
                                        Some((named, payload_at + payload_len, inner_crc, res));
                                }
                            }
                        }
                    }
                }
            }
        } else {
            damaged = Some(format!("journal record at offset {at} is damaged or torn"));
        }

        if let Some(why) = fatal {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{jname}: {why}"),
            ));
        }

        let rec_end = if let Some((next_cp, crc, rec_end)) = valid_batch {
            if let Some((_, _, why)) = unpadded.take() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{jname}: {why}"),
                ));
            }
            checkpoint = next_cp;
            last_original = Some((at, crc));
            rec_end
        } else if let Some((named, rec_end, inner_crc, inner_res)) = valid_copy {
            // Non-zero padding before a Copy is allowed (D514).
            unpadded = None;
            if let Err(why) = inner_res {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{jname}: copy record at offset {at} {why}"),
                ));
            }
            match last_original {
                Some((orig_off, orig_crc)) if orig_off == named && orig_crc == inner_crc => {}
                Some((orig_off, _)) if orig_off == named => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{jname}: copy record at offset {at} holds different payload than record at {named}"
                        ),
                    ));
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{jname}: copy record at offset {at} does not match the preceding record (names {named})"
                        ),
                    ));
                }
            }
            rec_end
        } else {
            let why = damaged.unwrap_or_default();
            match stream_copy_after_damage(
                &*file,
                generation,
                layout,
                at,
                len,
                &mut buf,
                &mut bytes_checked,
            )? {
                Ok(Some(copy)) => {
                    let before = last_original.map(|(orig, _)| orig);
                    let names = match record_kind_at(&*file, generation, at, len)? {
                        Some(RecordKind::Copy) => [before, None],
                        _ => [Some(at), before],
                    };
                    if !names.contains(&Some(copy.named)) {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "{jname}: the record at offset {at} is damaged, and the copy after it at offset {} names offset {}",
                                copy.at, copy.named
                            ),
                        ));
                    }
                    let follows = last_original.filter(|(orig, _)| *orig == copy.named);
                    match follows {
                        Some((_, orig_crc)) if orig_crc != copy.inner_crc => {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "{jname}: copy record at offset {} holds different payload than record at {}",
                                    copy.at, copy.named
                                ),
                            ));
                        }
                        Some(_) => {}
                        None => match copy.inner_cp {
                            Ok(next_cp) if next_cp < checkpoint => {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "{jname}: copy record at offset {} moves checkpoint back from {checkpoint} to {next_cp}",
                                        copy.at
                                    ),
                                ));
                            }
                            Ok(next_cp) => checkpoint = next_cp,
                            Err(inner_why) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    format!(
                                        "{jname}: copy record at offset {} {inner_why}",
                                        copy.at
                                    ),
                                ));
                            }
                        },
                    }
                    last_original = Some((copy.named, copy.inner_crc));
                    unpadded = None;
                    at = copy.at;
                    copy.at + copy.total
                }
                Ok(None) => {
                    if let Some((prev_end, prev_next, _)) = unpadded.take()
                        && prev_next > prev_end
                    {
                        let zeros = vec![0u8; (prev_next - prev_end) as usize];
                        file.write_at(prev_end, &zeros)?;
                    }
                    file.set_len(at)?;
                    file.sync()?;
                    return Ok((Lsn(checkpoint), Some(jname)));
                }
                Err((_, follow_why)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("{jname}: {why}; {follow_why}"),
                    ));
                }
            }
        };

        let next = layout.next(rec_end);
        let pad_truncated = next > len;
        let pad_nonzero = if pad_truncated {
            None
        } else {
            first_nonzero_range(
                &*file,
                rec_end,
                next - rec_end,
                &mut buf,
                &mut bytes_checked,
            )?
        };
        if pad_truncated {
            if next > rec_end {
                let zeros = vec![0u8; (next - rec_end) as usize];
                file.write_at(rec_end, &zeros)?;
            }
            file.set_len(next)?;
            file.sync()?;
            return Ok((Lsn(checkpoint), Some(jname)));
        }
        if let Some(nz) = pad_nonzero {
            unpadded = Some((
                rec_end,
                next,
                format!("padding after record at offset {at} is non-zero at offset {nz}"),
            ));
        }
        at = next;
    }

    if let Some((prev_end, prev_next, _)) = unpadded {
        if prev_next > prev_end {
            let zeros = vec![0u8; (prev_next - prev_end) as usize];
            file.write_at(prev_end, &zeros)?;
        }
        file.set_len(prev_next)?;
        file.sync()?;
        return Ok((Lsn(checkpoint), Some(jname)));
    }

    Ok((Lsn(checkpoint), None))
}

fn verify_base_streaming(
    dir: &dyn Dir,
    name: &str,
    generation: u64,
    buf: &mut [u8],
    bytes_checked: &mut u64,
) -> io::Result<Result<u64, (u64, String)>> {
    let file = dir.open(name)?;
    let len = file.len()?;
    let mut header = [0u8; BASE_HEADER];
    if len < BASE_HEADER as u64 || !read_full(&*file, 0, &mut header)? {
        return Ok(Err((0, "base file is shorter than its header".to_string())));
    }
    *bytes_checked += BASE_HEADER as u64;
    if header[0..4] != BASE_MAGIC || le_u32(&header, 44) != crc32c(&header[..44]) {
        return Ok(Err((0, "base file header is damaged".to_string())));
    }
    let version = le_u32(&header, 4);
    if version != VERSION && version != BASE_VERSION_PARTS {
        return Ok(Err((
            4,
            format!(
                "base format version {version}; this code reads versions {VERSION} and \
                 {BASE_VERSION_PARTS}"
            ),
        )));
    }
    let hdr_gen = le_u64(&header, 8);
    if hdr_gen != generation {
        return Ok(Err((
            8,
            format!("base header says generation {hdr_gen}, filename says {generation}"),
        )));
    }
    let header_cp = le_u64(&header, 16);
    let count = le_u64(&header, 24);
    let body_len = le_u64(&header, 32);
    let stored_crc = le_u32(&header, 40);
    if body_len != len - BASE_HEADER as u64 {
        return Ok(Err((
            32,
            format!(
                "base header declares {body_len} body bytes, file holds {}",
                len - BASE_HEADER as u64
            ),
        )));
    }

    let mut at = BASE_HEADER as u64;
    let mut crc = 0u32;

    if version == VERSION {
        if count > body_len / 8 {
            return Ok(Err((
                24,
                format!("base header says {count} entries, more than {body_len} bytes can hold"),
            )));
        }
        let mut prev_key: Option<(u64, u64)> = None;
        let mut prev_inline = Vec::new();
        let mut cur_inline = Vec::new();
        for index in 0..count {
            if len - at < 8 {
                return Ok(Err((at, format!("base file ends before entry {index}"))));
            }
            let mut lens = [0u8; 8];
            if !read_full(&*file, at, &mut lens)? {
                return Ok(Err((at, format!("base file ends before entry {index}"))));
            }
            crc = crc32c_append(crc, &lens);
            *bytes_checked += 8;
            at += 8;
            let key_len = u64::from(le_u32(&lens, 0));
            let val_len = u64::from(le_u32(&lens, 4));
            let Some(kv_len) = key_len.checked_add(val_len) else {
                return Ok(Err((at, format!("entry {index} length overflows"))));
            };
            if kv_len > len - at {
                return Ok(Err((at, format!("entry {index} is longer than the file"))));
            }
            let key_off = at;
            const INLINE_CAP: u64 = 4096;
            if key_len <= INLINE_CAP {
                cur_inline.resize(key_len as usize, 0);
                if !read_full(&*file, at, &mut cur_inline)? {
                    return Ok(Err((at, format!("base file ends inside entry {index}"))));
                }
                crc = crc32c_append(crc, &cur_inline);
                *bytes_checked += key_len;
                at += key_len;
                if let Some((poff, plen)) = prev_key {
                    let ordered = if plen <= INLINE_CAP {
                        prev_inline.as_slice() < cur_inline.as_slice()
                    } else {
                        compare_file_ranges(&*file, poff, plen, key_off, key_len)?
                            == std::cmp::Ordering::Less
                    };
                    if !ordered {
                        return Ok(Err((key_off, format!("entry {index} is out of key order"))));
                    }
                }
                std::mem::swap(&mut prev_inline, &mut cur_inline);
            } else {
                if !stream_crc_range(&*file, at, key_len, buf, &mut crc, bytes_checked)? {
                    return Ok(Err((at, format!("base file ends inside entry {index}"))));
                }
                at += key_len;
                if let Some((poff, plen)) = prev_key
                    && compare_file_ranges(&*file, poff, plen, key_off, key_len)?
                        != std::cmp::Ordering::Less
                {
                    return Ok(Err((key_off, format!("entry {index} is out of key order"))));
                }
                prev_inline.clear();
            }
            prev_key = Some((key_off, key_len));
            if !stream_crc_range(&*file, at, val_len, buf, &mut crc, bytes_checked)? {
                return Ok(Err((at, format!("base file ends inside entry {index}"))));
            }
            at += val_len;
        }
        if at != len {
            return Ok(Err((
                at,
                format!("{} trailing bytes follow last entry", len - at),
            )));
        }
        if crc != stored_crc {
            return Ok(Err((
                BASE_HEADER as u64,
                format!(
                    "base entries fail their checksum (expected {stored_crc:08x}, found {crc:08x})"
                ),
            )));
        }
        return Ok(Ok(header_cp));
    }

    // Version 2: parts, each formatted as a u32 length + journal record payload.
    if count > body_len / (4 + RECORD_FIXED as u64) {
        return Ok(Err((
            24,
            format!("base header says {count} parts, more than {body_len} bytes can hold"),
        )));
    }
    let mut checkpoint = 0u64;
    for index in 0..count {
        if len - at < 4 {
            return Ok(Err((at, format!("base file ends before part {index}"))));
        }
        let mut prefix = [0u8; 4];
        if !read_full(&*file, at, &mut prefix)? {
            return Ok(Err((at, format!("base file ends before part {index}"))));
        }
        crc = crc32c_append(crc, &prefix);
        *bytes_checked += 4;
        at += 4;
        let part_len = u64::from(le_u32(&prefix, 0));
        if part_len > len - at {
            return Ok(Err((at, format!("part {index} is longer than the file"))));
        }
        match stream_check_record_payload(
            &*file,
            at,
            part_len,
            checkpoint,
            buf,
            &mut crc,
            bytes_checked,
        )? {
            Ok(next_cp) => checkpoint = next_cp,
            Err(why) => return Ok(Err((at, format!("part {index} {why}")))),
        }
        at += part_len;
    }
    if at != len {
        return Ok(Err((
            at,
            format!("{} trailing bytes follow last part", len - at),
        )));
    }
    if crc != stored_crc {
        return Ok(Err((
            BASE_HEADER as u64,
            format!("base parts fail their checksum (expected {stored_crc:08x}, found {crc:08x})"),
        )));
    }
    if checkpoint != header_cp {
        return Ok(Err((
            16,
            format!("base header says checkpoint {header_cp}, parts end at {checkpoint}"),
        )));
    }
    Ok(Ok(header_cp))
}

struct FoundCopy {
    at: u64,
    total: u64,
    named: u64,
    inner_crc: u32,
    inner_cp: Result<u64, String>,
    skipped_copies: u64,
}

/// Scans past a damaged record at `end` in bounded memory looking for a
/// CRC-valid `ZRVC` copy record (D514), matching `copy_after_damage`.
fn stream_copy_after_damage(
    file: &dyn File,
    generation: u64,
    layout: Layout,
    end: u64,
    len: u64,
    buf: &mut [u8],
    bytes_checked: &mut u64,
) -> io::Result<Result<Option<FoundCopy>, (u64, String)>> {
    let mut from = layout.next(end + 1);
    let mut skipped = 0u64;
    while let Some(found) = find_record_header(file, generation, from, len, layout.unit)? {
        if record_kind_at(file, generation, found, len)? == Some(RecordKind::Batch) {
            return Ok(Err((
                found,
                format!(
                    "the record at offset {end} is damaged and another record follows it at offset {found}"
                ),
            )));
        }
        let mut hdr = [0u8; RECORD_HEADER];
        if !read_full(file, found, &mut hdr)? {
            skipped += 1;
            from = layout.next(found + 1);
            continue;
        }
        *bytes_checked += RECORD_HEADER as u64;
        let payload_len = u64::from(le_u32(&hdr, 4));
        let stored_crc = le_u32(&hdr, 8);
        let payload_at = found + RECORD_HEADER as u64;
        if payload_len < COPY_PREFIX as u64
            || payload_len > (MAX_BATCH_BYTES + COPY_PREFIX) as u64
            || payload_len > len - payload_at
        {
            skipped += 1;
            from = layout.next(found + 1);
            continue;
        }
        let mut prefix = [0u8; COPY_PREFIX];
        if !read_full(file, payload_at, &mut prefix)? {
            skipped += 1;
            from = layout.next(found + 1);
            continue;
        }
        *bytes_checked += COPY_PREFIX as u64;
        let named = le_u64(&prefix, 0);
        let inner_at = payload_at + COPY_PREFIX as u64;
        let inner_len = payload_len - COPY_PREFIX as u64;
        let mut full_crc = crc32c(&prefix);
        let mut inner_crc = 0u32;
        let inner_cp = stream_check_record_payload(
            file,
            inner_at,
            inner_len,
            0,
            buf,
            &mut inner_crc,
            bytes_checked,
        )?;
        if !stream_crc_range(file, inner_at, inner_len, buf, &mut full_crc, &mut 0)?
            || full_crc != stored_crc
        {
            skipped += 1;
            from = layout.next(found + 1);
            continue;
        }
        return Ok(Ok(Some(FoundCopy {
            at: found,
            total: RECORD_HEADER as u64 + payload_len,
            named,
            inner_crc,
            inner_cp,
            skipped_copies: skipped,
        })));
    }
    Ok(Ok(None))
}

#[allow(clippy::too_many_arguments)]
fn verify_journal_streaming(
    dir: &dyn Dir,
    name: &str,
    generation: u64,
    start_cp: u64,
    buf: &mut [u8],
    records_checked: &mut u64,
    superseded_records: &mut u64,
    bytes_checked: &mut u64,
) -> io::Result<Result<u64, (u64, String)>> {
    let file = dir.open(name)?;
    let len = file.len()?;
    let corrupt = |what: String| StoreError::Corrupt(what);
    let layout = match read_journal_header(&*file, len, generation, &corrupt) {
        Ok(layout) => layout,
        Err(StoreError::Corrupt(why)) => return Ok(Err((0, why))),
        Err(StoreError::Io(e)) => return Err(e),
        Err(other) => return Ok(Err((0, other.to_string()))),
    };
    *bytes_checked += layout.start;

    let mut at = layout.start;
    let mut checkpoint = start_cp;
    let mut last_original: Option<(u64, u32)> = None;
    let mut unpadded: Option<(u64, String)> = None;

    while at < len {
        let mut hdr = [0u8; RECORD_HEADER];
        let mut damaged: Option<(u64, String)> = None;
        let mut valid_batch: Option<(u64, u32, u64)> = None;
        let mut valid_copy: Option<(u64, u64, u32, Result<u64, String>)> = None;

        if len - at < RECORD_HEADER as u64 {
            damaged = Some((
                at,
                format!("journal record header at offset {at} is truncated"),
            ));
        } else if !read_full(&*file, at, &mut hdr)? {
            damaged = Some((
                at,
                format!("journal ended inside record header at offset {at}"),
            ));
        } else {
            *bytes_checked += RECORD_HEADER as u64;
            let Some(kind) = record_kind(&hdr, generation, at) else {
                let orig_why = format!("journal record at offset {at} is damaged or torn");
                match stream_copy_after_damage(
                    &*file,
                    generation,
                    layout,
                    at,
                    len,
                    buf,
                    bytes_checked,
                )? {
                    Ok(Some(copy)) => {
                        let before = last_original.map(|(orig, _)| orig);
                        let names = [Some(at), before];
                        if !names.contains(&Some(copy.named)) {
                            return Ok(Err((
                                copy.at,
                                format!(
                                    "the record at offset {at} is damaged, and the copy after it at offset {} names offset {}",
                                    copy.at, copy.named
                                ),
                            )));
                        }
                        let follows = last_original.filter(|(orig, _)| *orig == copy.named);
                        match follows {
                            Some((_, orig_crc)) if orig_crc != copy.inner_crc => {
                                return Ok(Err((
                                    copy.at,
                                    format!(
                                        "copy record at offset {} holds different payload than record at {}",
                                        copy.at, copy.named
                                    ),
                                )));
                            }
                            Some(_) => {}
                            None => match copy.inner_cp {
                                Ok(next_cp) if next_cp < checkpoint => {
                                    return Ok(Err((
                                        copy.at,
                                        format!(
                                            "copy record at offset {} moves checkpoint back from {checkpoint} to {next_cp}",
                                            copy.at
                                        ),
                                    )));
                                }
                                Ok(next_cp) => checkpoint = next_cp,
                                Err(why) => {
                                    return Ok(Err((
                                        copy.at,
                                        format!("copy record at offset {} {why}", copy.at),
                                    )));
                                }
                            },
                        }
                        last_original = Some((copy.named, copy.inner_crc));
                        *superseded_records += 1 + copy.skipped_copies;
                        *records_checked += 1;
                        unpadded = None;
                        let rec_end = copy.at + copy.total;
                        let next = layout.next(rec_end);
                        if next > len {
                            return Ok(Err((
                                rec_end,
                                format!(
                                    "padding after record at offset {} is truncated ({len} < {next})",
                                    copy.at
                                ),
                            )));
                        }
                        if let Some(nz) = first_nonzero_range(
                            &*file,
                            rec_end,
                            next - rec_end,
                            buf,
                            bytes_checked,
                        )? {
                            unpadded = Some((
                                nz,
                                format!(
                                    "padding after record at offset {} is non-zero at offset {nz}",
                                    copy.at
                                ),
                            ));
                        }
                        at = next;
                        continue;
                    }
                    Ok(None) => return Ok(Err((at, orig_why))),
                    Err((follow_off, follow_why)) => {
                        return Ok(Err((follow_off, format!("{orig_why}; {follow_why}"))));
                    }
                }
            };
            let most = match kind {
                RecordKind::Batch => MAX_BATCH_BYTES as u64,
                RecordKind::Copy => (MAX_BATCH_BYTES + COPY_PREFIX) as u64,
            };
            let payload_len = u64::from(le_u32(&hdr, 4));
            let stored_crc = le_u32(&hdr, 8);
            let payload_at = at + RECORD_HEADER as u64;
            if payload_len > most || payload_len > len - payload_at {
                damaged = Some((
                    at,
                    format!(
                        "journal record at offset {at} declares {payload_len} bytes past file end or limit"
                    ),
                ));
            } else {
                match kind {
                    RecordKind::Batch => {
                        let mut crc = 0u32;
                        let res = stream_check_record_payload(
                            &*file,
                            payload_at,
                            payload_len,
                            checkpoint,
                            buf,
                            &mut crc,
                            bytes_checked,
                        )?;
                        if crc != stored_crc {
                            damaged = Some((
                                at,
                                format!(
                                    "journal record at offset {at} fails its checksum (expected {stored_crc:08x}, found {crc:08x})"
                                ),
                            ));
                        } else {
                            match res {
                                Ok(next_cp) => {
                                    valid_batch = Some((next_cp, crc, payload_at + payload_len));
                                }
                                Err(why) => {
                                    return Ok(Err((
                                        at,
                                        format!("journal record at offset {at} {why}"),
                                    )));
                                }
                            }
                        }
                    }
                    RecordKind::Copy => {
                        if payload_len < COPY_PREFIX as u64 {
                            return Ok(Err((
                                at,
                                format!("copy record at offset {at} is too short to name a record"),
                            )));
                        }
                        let mut prefix = [0u8; COPY_PREFIX];
                        if !read_full(&*file, payload_at, &mut prefix)? {
                            damaged = Some((
                                payload_at,
                                format!("copy record at offset {at} ended inside its prefix"),
                            ));
                        } else {
                            *bytes_checked += COPY_PREFIX as u64;
                            let named = le_u64(&prefix, 0);
                            let inner_at = payload_at + COPY_PREFIX as u64;
                            let inner_len = payload_len - COPY_PREFIX as u64;
                            let mut full_crc = crc32c(&prefix);
                            let mut inner_crc = 0u32;
                            let res = stream_check_record_payload(
                                &*file,
                                inner_at,
                                inner_len,
                                0,
                                buf,
                                &mut inner_crc,
                                bytes_checked,
                            )?;
                            if !stream_crc_range(
                                &*file,
                                inner_at,
                                inner_len,
                                buf,
                                &mut full_crc,
                                &mut 0,
                            )? {
                                damaged = Some((
                                    inner_at,
                                    format!("copy record at offset {at} ended unexpectedly"),
                                ));
                            } else if full_crc != stored_crc {
                                damaged = Some((
                                    at,
                                    format!(
                                        "copy record at offset {at} fails its checksum (expected {stored_crc:08x}, found {full_crc:08x})"
                                    ),
                                ));
                            } else {
                                valid_copy =
                                    Some((named, payload_at + payload_len, inner_crc, res));
                            }
                        }
                    }
                }
            }
        }

        let rec_end = if let Some((next_cp, crc, rec_end)) = valid_batch {
            if let Some((off, why)) = unpadded.take() {
                return Ok(Err((off, why)));
            }
            checkpoint = next_cp;
            last_original = Some((at, crc));
            rec_end
        } else if let Some((named, rec_end, inner_crc, inner_res)) = valid_copy {
            unpadded = None;
            if let Err(why) = inner_res {
                return Ok(Err((at, format!("copy record at offset {at} {why}"))));
            }
            match last_original {
                Some((orig_off, orig_crc)) if orig_off == named && orig_crc == inner_crc => {}
                Some((orig_off, _)) if orig_off == named => {
                    return Ok(Err((
                        at,
                        format!(
                            "copy record at offset {at} holds different payload than record at {named}"
                        ),
                    )));
                }
                _ => {
                    return Ok(Err((
                        at,
                        format!(
                            "copy record at offset {at} does not match the preceding record (names {named})"
                        ),
                    )));
                }
            }
            rec_end
        } else {
            let (off, orig_why) = damaged.unwrap();
            match stream_copy_after_damage(&*file, generation, layout, at, len, buf, bytes_checked)?
            {
                Ok(Some(copy)) => {
                    let before = last_original.map(|(orig, _)| orig);
                    let names = match record_kind_at(&*file, generation, at, len)? {
                        Some(RecordKind::Copy) => [before, None],
                        _ => [Some(at), before],
                    };
                    if !names.contains(&Some(copy.named)) {
                        return Ok(Err((
                            copy.at,
                            format!(
                                "the record at offset {at} is damaged, and the copy after it at offset {} names offset {}",
                                copy.at, copy.named
                            ),
                        )));
                    }
                    let follows = last_original.filter(|(orig, _)| *orig == copy.named);
                    match follows {
                        Some((_, orig_crc)) if orig_crc != copy.inner_crc => {
                            return Ok(Err((
                                copy.at,
                                format!(
                                    "copy record at offset {} holds different payload than record at {}",
                                    copy.at, copy.named
                                ),
                            )));
                        }
                        Some(_) => {}
                        None => match copy.inner_cp {
                            Ok(next_cp) if next_cp < checkpoint => {
                                return Ok(Err((
                                    copy.at,
                                    format!(
                                        "copy record at offset {} moves checkpoint back from {checkpoint} to {next_cp}",
                                        copy.at
                                    ),
                                )));
                            }
                            Ok(next_cp) => checkpoint = next_cp,
                            Err(why) => {
                                return Ok(Err((
                                    copy.at,
                                    format!("copy record at offset {} {why}", copy.at),
                                )));
                            }
                        },
                    }
                    last_original = Some((copy.named, copy.inner_crc));
                    *superseded_records += 1 + copy.skipped_copies;
                    unpadded = None;
                    at = copy.at;
                    copy.at + copy.total
                }
                Ok(None) => return Ok(Err((off, orig_why))),
                Err((follow_off, follow_why)) => {
                    return Ok(Err((follow_off, format!("{orig_why}; {follow_why}"))));
                }
            }
        };

        *records_checked += 1;
        let next = layout.next(rec_end);
        if next > len {
            return Ok(Err((
                rec_end,
                format!("padding after record at offset {at} is truncated ({len} < {next})"),
            )));
        }
        if let Some(nz) = first_nonzero_range(&*file, rec_end, next - rec_end, buf, bytes_checked)?
        {
            unpadded = Some((
                nz,
                format!("padding after record at offset {at} is non-zero at offset {nz}"),
            ));
        }
        at = next;
    }

    if let Some((off, why)) = unpadded {
        return Ok(Err((off, why)));
    }

    Ok(Ok(checkpoint))
}

fn stream_check_record_payload(
    file: &dyn File,
    start: u64,
    len: u64,
    min_checkpoint: u64,
    buf: &mut [u8],
    crc: &mut u32,
    bytes_checked: &mut u64,
) -> io::Result<Result<u64, String>> {
    if len < RECORD_FIXED as u64 {
        // Still finish CRC over available bytes so caller sees CRC errors clearly.
        let _ = stream_crc_range(file, start, len, buf, crc, bytes_checked)?;
        return Ok(Err("is too short for a checkpoint and counts".to_string()));
    }
    let mut fixed = [0u8; RECORD_FIXED];
    if !read_full(file, start, &mut fixed)? {
        return Ok(Err("ended unexpectedly".to_string()));
    }
    *crc = crc32c_append(*crc, &fixed);
    *bytes_checked += RECORD_FIXED as u64;
    let checkpoint = le_u64(&fixed, 0);
    let puts = le_u32(&fixed, 8);
    let deletes = le_u32(&fixed, 12);
    let end = start + len;
    let mut at = start + RECORD_FIXED as u64;
    let mut err: Option<String> = if checkpoint < min_checkpoint {
        Some(format!(
            "moves checkpoint back from {min_checkpoint} to {checkpoint}"
        ))
    } else {
        None
    };

    for _ in 0..puts {
        if err.is_some() {
            break;
        }
        if end - at < 8 {
            err = Some("ends inside its puts".to_string());
            break;
        }
        let mut lens = [0u8; 8];
        if !read_full(file, at, &mut lens)? {
            return Ok(Err("ended unexpectedly".to_string()));
        }
        *crc = crc32c_append(*crc, &lens);
        *bytes_checked += 8;
        at += 8;
        let klen = u64::from(le_u32(&lens, 0));
        let vlen = u64::from(le_u32(&lens, 4));
        let Some(total) = klen.checked_add(vlen) else {
            err = Some("has a put whose length overflows".to_string());
            break;
        };
        if total > end - at {
            err = Some("has a put longer than the record".to_string());
            break;
        }
        if !stream_crc_range(file, at, total, buf, crc, bytes_checked)? {
            return Ok(Err("ended unexpectedly".to_string()));
        }
        at += total;
    }

    for _ in 0..deletes {
        if err.is_some() {
            break;
        }
        if end - at < 4 {
            err = Some("ends inside its deletes".to_string());
            break;
        }
        let mut kl = [0u8; 4];
        if !read_full(file, at, &mut kl)? {
            return Ok(Err("ended unexpectedly".to_string()));
        }
        *crc = crc32c_append(*crc, &kl);
        *bytes_checked += 4;
        at += 4;
        let klen = u64::from(le_u32(&kl, 0));
        if klen > end - at {
            err = Some("has a delete longer than the record".to_string());
            break;
        }
        if !stream_crc_range(file, at, klen, buf, crc, bytes_checked)? {
            return Ok(Err("ended unexpectedly".to_string()));
        }
        at += klen;
    }

    if at < end {
        if !stream_crc_range(file, at, end - at, buf, crc, bytes_checked)? {
            return Ok(Err("ended unexpectedly".to_string()));
        }
        if err.is_none() {
            err = Some("has bytes after its last delete".to_string());
        }
    }

    Ok(match err {
        Some(why) => Err(why),
        None => Ok(checkpoint),
    })
}

fn stream_crc_range(
    file: &dyn File,
    mut at: u64,
    mut rem: u64,
    buf: &mut [u8],
    crc: &mut u32,
    bytes_checked: &mut u64,
) -> io::Result<bool> {
    while rem > 0 {
        let want = rem.min(buf.len() as u64) as usize;
        if !read_full(file, at, &mut buf[..want])? {
            return Ok(false);
        }
        *crc = crc32c_append(*crc, &buf[..want]);
        *bytes_checked += want as u64;
        at += want as u64;
        rem -= want as u64;
    }
    Ok(true)
}

fn first_nonzero_range(
    file: &dyn File,
    mut at: u64,
    mut rem: u64,
    buf: &mut [u8],
    bytes_checked: &mut u64,
) -> io::Result<Option<u64>> {
    while rem > 0 {
        let want = rem.min(buf.len() as u64) as usize;
        if !read_full(file, at, &mut buf[..want])? {
            return Ok(Some(at));
        }
        *bytes_checked += want as u64;
        if let Some(pos) = buf[..want].iter().position(|&b| b != 0) {
            return Ok(Some(at + pos as u64));
        }
        at += want as u64;
        rem -= want as u64;
    }
    Ok(None)
}

fn compare_file_ranges(
    file: &dyn File,
    a_off: u64,
    a_len: u64,
    b_off: u64,
    b_len: u64,
) -> io::Result<std::cmp::Ordering> {
    let common = a_len.min(b_len);
    let mut done = 0u64;
    let mut ba = [0u8; 4096];
    let mut bb = [0u8; 4096];
    while done < common {
        let want = (common - done).min(ba.len() as u64) as usize;
        let _ = read_full(file, a_off + done, &mut ba[..want])?;
        let _ = read_full(file, b_off + done, &mut bb[..want])?;
        let ord = ba[..want].cmp(&bb[..want]);
        if ord != std::cmp::Ordering::Equal {
            return Ok(ord);
        }
        done += want as u64;
    }
    Ok(a_len.cmp(&b_len))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zr_io::{SimClock, SimDisk};

    fn disk() -> SimDisk {
        SimDisk::new(21, SimClock::new(0))
    }

    fn names(dir: &Arc<dyn Dir>) -> Vec<String> {
        let mut names = dir.list().unwrap();
        names.sort();
        names
    }

    fn batch(puts: &[(&str, &str)], deletes: &[&str]) -> ViewBatch {
        let mut batch = ViewBatch::new();
        for (key, value) in puts {
            batch.put(*key, *value);
        }
        for key in deletes {
            batch.delete(*key);
        }
        batch
    }

    fn entries(store: &FileViewStore) -> Vec<(String, String)> {
        let mut found = Vec::new();
        store
            .scan(b"", &mut |key, value| {
                found.push((
                    String::from_utf8(key.to_vec()).unwrap(),
                    String::from_utf8(value.to_vec()).unwrap(),
                ));
                true
            })
            .unwrap();
        found
    }

    fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
        entries
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn names_carry_the_generation_and_parse_back() {
        assert_eq!(base_name(3), "view-00000000000000000003.base");
        assert_eq!(journal_name(3), "view-00000000000000000003.journal");
        assert_eq!(
            temp_name(&base_name(3)),
            "view-00000000000000000003.base.tmp"
        );
        for generation in [0, 1, 77, u64::MAX] {
            assert_eq!(
                parse_name(&base_name(generation)),
                Some((generation, Kind::Base))
            );
            assert_eq!(
                parse_name(&journal_name(generation)),
                Some((generation, Kind::Journal))
            );
            assert_eq!(
                parse_name(&temp_name(&base_name(generation))),
                Some((generation, Kind::Temp))
            );
            assert_eq!(
                parse_name(&temp_name(&journal_name(generation))),
                Some((generation, Kind::Temp))
            );
        }
        for other in [
            "",
            "view-",
            "view-3.base",
            "view-00000000000000000003",
            "view-00000000000000000003.tmp",
            "view-00000000000000000003.base.bak",
            "view-00000000000000000003.journal.tmp.tmp",
            "view-99999999999999999999.base",
            "snap-00000000000000000003.base",
        ] {
            assert_eq!(parse_name(other), None, "{other:?}");
        }
    }

    #[test]
    fn a_record_is_laid_out_as_documented() {
        let mut buf = Vec::new();
        encode_record(&mut buf, 7, 20, &batch(&[("k", "vv")], &["d"]), 0x0102);
        assert_eq!(&buf[0..4], b"ZRVR");
        let payload = buf[16..].to_vec();
        assert_eq!(buf[4..8], (payload.len() as u32).to_le_bytes());
        assert_eq!(buf[8..12], crc32c(&payload).to_le_bytes());
        let mut covered = Vec::new();
        covered.extend_from_slice(&7u64.to_le_bytes());
        covered.extend_from_slice(&20u64.to_le_bytes());
        covered.extend_from_slice(&buf[0..12]);
        assert_eq!(buf[12..16], crc32c(&covered).to_le_bytes());
        let mut expected = Vec::new();
        expected.extend_from_slice(&0x0102u64.to_le_bytes());
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&2u32.to_le_bytes());
        expected.extend_from_slice(b"kvv");
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(b"d");
        assert_eq!(payload, expected);

        let header = journal_header(7, 4096);
        assert_eq!(&header[0..4], b"ZRVJ");
        assert_eq!(header[4..8], 2u32.to_le_bytes());
        assert_eq!(header[8..16], 7u64.to_le_bytes());
        assert_eq!(header[16..20], 4096u32.to_le_bytes());
        assert_eq!(header[20..24], crc32c(&header[..20]).to_le_bytes());
        assert_eq!(Layout::new(4096).start, 4096);
        assert_eq!(Layout::new(4096).next(4097), 8192);
        assert_eq!(Layout::new(1).start, JOURNAL_HEADER as u64);
    }

    #[test]
    fn a_record_header_is_tied_to_its_place() {
        let mut buf = Vec::new();
        encode_record(&mut buf, 7, 20, &batch(&[("k", "v")], &[]), 1);
        let stored = le_u32(&buf, 12);
        assert_eq!(stored, record_header_crc(7, 20, &buf[..12]));
        assert_ne!(stored, record_header_crc(7, 21, &buf[..12]));
        assert_ne!(stored, record_header_crc(8, 20, &buf[..12]));
    }

    #[test]
    fn a_payload_that_does_not_parse_is_refused() {
        let mut buf = Vec::new();
        encode_record(&mut buf, 0, 20, &batch(&[("key", "value")], &["gone"]), 9);
        let good = buf[RECORD_HEADER..].to_vec();
        let mut state = State::default();
        apply_record(&good, &mut state).unwrap();
        assert_eq!(state.checkpoint, 9);
        assert_eq!(state.entries.len(), 1);

        for cut in 0..good.len() {
            assert!(
                apply_record(&good[..cut], &mut State::default()).is_err(),
                "cut at {cut}"
            );
        }
        let mut longer = good.clone();
        longer.push(0);
        assert!(apply_record(&longer, &mut State::default()).is_err());
        let mut many_puts = good.clone();
        many_puts[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(apply_record(&many_puts, &mut State::default()).is_err());
        let mut many_deletes = good.clone();
        many_deletes[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(apply_record(&many_deletes, &mut State::default()).is_err());
        let mut long_key = good.clone();
        long_key[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(apply_record(&long_key, &mut State::default()).is_err());
        let mut long_value = good.clone();
        long_value[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(apply_record(&long_value, &mut State::default()).is_err());

        let mut ahead = State {
            checkpoint: 10,
            ..State::default()
        };
        assert!(apply_record(&good, &mut ahead).is_err());
    }

    #[test]
    fn live_bytes_follow_puts_and_deletes() {
        let mut state = State::default();
        state.put(b"a", b"12345");
        state.put(b"bb", b"");
        assert_eq!(state.live_bytes, (8 + 1 + 5) + (8 + 2));
        state.put(b"a", b"1");
        assert_eq!(state.live_bytes, (8 + 1 + 1) + (8 + 2));
        state.delete(b"missing");
        state.delete(b"bb");
        assert_eq!(state.live_bytes, 8 + 1 + 1);
        state.delete(b"a");
        assert_eq!(state.live_bytes, 0);
    }

    #[test]
    fn a_record_header_is_found_wherever_it_lies() {
        let disk = disk();
        let dir = disk.dir("v");
        for target in [
            100u64,
            READ_BUFFER as u64 - 20,
            READ_BUFFER as u64 - 15,
            READ_BUFFER as u64 - 8,
            READ_BUFFER as u64,
            2 * READ_BUFFER as u64 - 31,
            2 * READ_BUFFER as u64 + 5,
        ] {
            let name = format!("f{target}");
            let mut file = dir.create(&name).unwrap();
            let mut record = Vec::new();
            encode_record(&mut record, 4, target, &ViewBatch::new(), 1);
            // Magic numbers that are not headers must not stop the search.
            file.write_at(40, &RECORD_MAGIC).unwrap();
            file.write_at(target, &record).unwrap();
            let len = file.len().unwrap();
            assert_eq!(
                find_record_header(&*file, 4, 1, len, 1).unwrap(),
                Some(target),
                "target {target}"
            );
            assert_eq!(
                find_record_header(&*file, 4, target, len, 1).unwrap(),
                Some(target)
            );
            assert_eq!(
                find_record_header(&*file, 4, target + 1, len, 1).unwrap(),
                None
            );
            assert_eq!(find_record_header(&*file, 5, 1, len, 1).unwrap(), None);
            assert_eq!(
                find_record_header(&*file, 4, 1, target + 15, 1).unwrap(),
                None,
                "a header cut short is not a header"
            );
            assert_eq!(
                find_record_header(&*file, 4, len + 10, len, 1).unwrap(),
                None
            );
            // In a journal laid out on units, a record starts on one.
            assert_eq!(
                find_record_header(&*file, 4, 1, len, 64).unwrap(),
                target.is_multiple_of(64).then_some(target),
                "target {target}"
            );
        }
    }

    #[test]
    fn a_new_store_is_empty_and_has_a_journal() {
        let disk = disk();
        let dir = disk.dir("v");
        let store = FileViewStore::new(dir.clone()).unwrap();
        assert_eq!(store.checkpoint(), Lsn::ZERO);
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);
        assert_eq!(store.generation(), 0);
        assert_eq!(store.journal_bytes(), 0);
        assert_eq!(store.live_bytes(), 0);
        assert_eq!(store.config(), &ViewConfig::default());
        assert_eq!(names(&dir), vec![journal_name(0), MARK_NAME.to_string()]);
        // The header alone in the first write unit of the disk's files.
        let mut first = journal_header(0, 4096).to_vec();
        first.resize(4096, 0);
        assert_eq!(disk.read_file("v", &journal_name(0)).unwrap(), first);
    }

    #[test]
    fn commits_survive_reopening_without_compaction() {
        let disk = disk();
        let dir = disk.dir("v");
        let mut store = FileViewStore::new(dir.clone()).unwrap();
        store
            .commit(&batch(&[("a", "1"), ("b", "2")], &[]), Lsn(3))
            .unwrap();
        store.commit(&batch(&[("c", "3")], &["a"]), Lsn(4)).unwrap();
        assert_eq!(store.live_bytes(), 2 * (8 + 1 + 1));
        let journal_bytes = store.journal_bytes();
        drop(store);
        let store = FileViewStore::new(dir).unwrap();
        assert_eq!(store.checkpoint(), Lsn(4));
        assert_eq!(entries(&store), pairs(&[("b", "2"), ("c", "3")]));
        assert_eq!(store.generation(), 0);
        assert_eq!(store.journal_bytes(), journal_bytes);
        assert_eq!(store.live_bytes(), 2 * (8 + 1 + 1));
    }

    #[test]
    fn an_empty_batch_at_the_current_checkpoint_writes_nothing() {
        let disk = disk();
        let mut store = FileViewStore::new(disk.dir("v")).unwrap();
        store.commit(&batch(&[("a", "1")], &[]), Lsn(3)).unwrap();
        let before = (disk.stats(), store.journal_bytes());
        store.commit(&ViewBatch::new(), Lsn(3)).unwrap();
        assert_eq!((disk.stats(), store.journal_bytes()), before);
        store.commit(&ViewBatch::new(), Lsn(4)).unwrap();
        assert!(store.journal_bytes() > before.1);
        assert_eq!(store.checkpoint(), Lsn(4));
    }

    #[test]
    fn limits_are_enforced_without_stopping_the_store() {
        let disk = disk();
        let config = ViewConfig {
            max_key_bytes: 4,
            max_value_bytes: 8,
            max_batch_bytes: 64,
            ..ViewConfig::default()
        };
        let mut store = FileViewStore::open(disk.dir("v"), config).unwrap();
        store
            .commit(&batch(&[("key4", "value888")], &["del4"]), Lsn(1))
            .unwrap();
        let refused = [
            batch(&[("key45", "v")], &[]),
            batch(&[("k", "value8889")], &[]),
            batch(&[], &["del45"]),
            // 16 + 3 * (8 + 4 + 8) = 76 bytes.
            batch(
                &[
                    ("key1", "value888"),
                    ("key2", "value888"),
                    ("key3", "value888"),
                ],
                &[],
            ),
        ];
        for batch in &refused {
            assert!(matches!(
                store.commit(batch, Lsn(2)),
                Err(StoreError::Invalid(_))
            ));
        }
        // 16 + 2 * (8 + 4 + 8) + (4 + 4) = 64 bytes: exactly the limit.
        store
            .commit(
                &batch(&[("key1", "value888"), ("key2", "value888")], &["key4"]),
                Lsn(2),
            )
            .unwrap();
        assert!(!store.is_failed());
        assert_eq!(store.checkpoint(), Lsn(2));
        assert_eq!(
            entries(&store),
            pairs(&[("key1", "value888"), ("key2", "value888")])
        );
        assert!(matches!(
            store.commit(&ViewBatch::new(), Lsn(1)),
            Err(StoreError::Invalid(_))
        ));
    }

    #[test]
    fn a_batch_limit_over_the_format_limit_is_refused() {
        let disk = disk();
        let config = ViewConfig {
            max_batch_bytes: MAX_BATCH_BYTES + 1,
            ..ViewConfig::default()
        };
        assert!(matches!(
            FileViewStore::open(disk.dir("v"), config),
            Err(StoreError::Invalid(_))
        ));
    }

    #[test]
    fn compaction_moves_to_the_next_generation_and_keeps_everything() {
        let disk = disk();
        let dir = disk.dir("v");
        let mut store = FileViewStore::new(dir.clone()).unwrap();
        store
            .commit(&batch(&[("a", "1"), ("b", "2"), ("c", "3")], &[]), Lsn(5))
            .unwrap();
        store
            .commit(&batch(&[("b", "two")], &["c"]), Lsn(6))
            .unwrap();
        store.compact().unwrap();
        assert_eq!(store.generation(), 1);
        assert_eq!(store.journal_bytes(), 0);
        assert_eq!(
            names(&dir),
            vec![base_name(1), journal_name(1), MARK_NAME.to_string()]
        );
        store.commit(&batch(&[("d", "4")], &[]), Lsn(7)).unwrap();
        store.compact().unwrap();
        assert_eq!(
            names(&dir),
            vec![base_name(2), journal_name(2), MARK_NAME.to_string()]
        );
        store.commit(&batch(&[], &["a"]), Lsn(8)).unwrap();
        let expected = pairs(&[("b", "two"), ("d", "4")]);
        assert_eq!(entries(&store), expected);
        drop(store);
        let store = FileViewStore::new(dir).unwrap();
        assert_eq!(store.generation(), 2);
        assert_eq!(store.checkpoint(), Lsn(8));
        assert_eq!(entries(&store), expected);
        assert_eq!(store.live_bytes(), (8 + 1 + 3) + (8 + 1 + 1));
    }

    #[test]
    fn the_journal_is_compacted_when_it_outgrows_the_live_data() {
        let disk = disk();
        let dir = disk.dir("v");
        let config = ViewConfig {
            compact_min_bytes: 200,
            compact_ratio: 3,
            ..ViewConfig::default()
        };
        let mut store = FileViewStore::open(dir.clone(), config).unwrap();
        let value = "x".repeat(40);
        let mut generations = Vec::new();
        for round in 0..60u64 {
            // The same few keys over and over: the journal grows, the live
            // data does not.
            let key = format!("key-{}", round % 3);
            store
                .commit(&batch(&[(&key, &value)], &[]), Lsn(round + 1))
                .unwrap();
            generations.push(store.generation());
            // A record takes a write unit, 4096 bytes, here.
            let threshold = 200.max(3 * store.live_bytes());
            assert!(
                store.journal_bytes() < threshold + 4096,
                "the journal stays near its threshold"
            );
        }
        assert!(store.generation() >= 3, "compaction ran several times");
        assert!(generations.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(store.len(), 3);
        assert_eq!(
            names(&dir),
            vec![
                base_name(store.generation()),
                journal_name(store.generation()),
                MARK_NAME.to_string()
            ]
        );
        let generation = store.generation();
        drop(store);
        let store = FileViewStore::new(dir).unwrap();
        assert_eq!(store.generation(), generation);
        assert_eq!(store.checkpoint(), Lsn(60));
        assert_eq!(store.len(), 3);
        assert_eq!(store.get(b"key-2").unwrap(), Some(value.into_bytes()));
    }

    #[test]
    fn opening_removes_temporary_and_superseded_files_only() {
        let disk = disk();
        let dir = disk.dir("v");
        let mut store = FileViewStore::new(dir.clone()).unwrap();
        store.commit(&batch(&[("a", "1")], &[]), Lsn(1)).unwrap();
        store.compact().unwrap();
        store.compact().unwrap();
        drop(store);
        for name in [
            temp_name(&base_name(3)),
            temp_name(&journal_name(3)),
            temp_name(&journal_name(0)),
            journal_name(0),
            base_name(1),
            journal_name(1),
            "unrelated.txt".to_string(),
        ] {
            drop(dir.create(&name).unwrap());
        }
        let store = FileViewStore::new(dir.clone()).unwrap();
        assert_eq!(store.generation(), 2);
        assert_eq!(entries(&store), pairs(&[("a", "1")]));
        assert_eq!(
            names(&dir),
            vec![
                "unrelated.txt".to_string(),
                base_name(2),
                journal_name(2),
                MARK_NAME.to_string()
            ]
        );
    }

    #[test]
    fn a_base_without_its_journal_gets_a_new_journal() {
        let disk = disk();
        let dir = disk.dir("v");
        let mut store = FileViewStore::new(dir.clone()).unwrap();
        store.commit(&batch(&[("a", "1")], &[]), Lsn(4)).unwrap();
        store.compact().unwrap();
        drop(store);
        dir.remove(&journal_name(1)).unwrap();
        let mut store = FileViewStore::new(dir.clone()).unwrap();
        assert_eq!(store.generation(), 1);
        assert_eq!(store.checkpoint(), Lsn(4));
        assert_eq!(entries(&store), pairs(&[("a", "1")]));
        assert_eq!(
            names(&dir),
            vec![base_name(1), journal_name(1), MARK_NAME.to_string()]
        );
        store.commit(&batch(&[("b", "2")], &[]), Lsn(5)).unwrap();
        drop(store);
        let store = FileViewStore::new(dir).unwrap();
        assert_eq!(entries(&store), pairs(&[("a", "1"), ("b", "2")]));
    }

    #[test]
    fn a_journal_without_its_base_is_corrupt() {
        let disk = disk();
        let dir = disk.dir("v");
        let mut store = FileViewStore::new(dir.clone()).unwrap();
        store.commit(&batch(&[("a", "1")], &[]), Lsn(4)).unwrap();
        store.compact().unwrap();
        drop(store);
        dir.remove(&base_name(1)).unwrap();
        assert!(matches!(
            FileViewStore::new(dir),
            Err(StoreError::Corrupt(_))
        ));
    }

    #[test]
    fn a_failed_commit_stops_the_store_and_changes_nothing() {
        let disk = disk();
        let dir = disk.dir("v");
        let mut store = FileViewStore::new(dir.clone()).unwrap();
        store.commit(&batch(&[("a", "1")], &[]), Lsn(1)).unwrap();
        disk.fail_next_syncs(1);
        assert!(matches!(
            store.commit(&batch(&[("b", "2")], &[]), Lsn(2)),
            Err(StoreError::Io(_))
        ));
        assert!(store.is_failed());
        assert_eq!(store.checkpoint(), Lsn(1));
        assert_eq!(entries(&store), pairs(&[("a", "1")]));
        let before = disk.stats();
        assert!(matches!(
            store.commit(&batch(&[("c", "3")], &[]), Lsn(3)),
            Err(StoreError::Io(_))
        ));
        assert!(matches!(store.compact(), Err(StoreError::Io(_))));
        assert_eq!(
            disk.stats(),
            before,
            "a stopped store leaves the disk alone"
        );
        assert_eq!(store.get(b"a").unwrap(), Some(b"1".to_vec()));
    }

    fn compact_always() -> ViewConfig {
        ViewConfig {
            compact_min_bytes: 0,
            compact_ratio: 0,
            ..ViewConfig::default()
        }
    }

    /// The checkpoint and every entry, as a reader sees them.
    fn read_back(reader: &dyn ViewReader) -> (Lsn, Vec<(String, String)>) {
        let mut found = Vec::new();
        reader
            .scan(b"", &mut |key, value| {
                found.push((
                    String::from_utf8(key.to_vec()).unwrap(),
                    String::from_utf8(value.to_vec()).unwrap(),
                ));
                true
            })
            .unwrap();
        (reader.checkpoint(), found)
    }

    #[test]
    fn a_reader_shows_what_is_durable_through_failures_and_after_the_store() {
        // A failed sync of a plain commit, then of a commit that compacts.
        for config in [ViewConfig::default(), compact_always()] {
            let disk = disk();
            let mut store = FileViewStore::open(disk.dir("v"), config).unwrap();
            let reader = store.reader().expect("a file view store has a reader");
            store
                .commit(&batch(&[("a", "1"), ("b", "2")], &[]), Lsn(1))
                .unwrap();
            let durable = (Lsn(1), pairs(&[("a", "1"), ("b", "2")]));
            assert_eq!(read_back(&*reader), durable);
            disk.fail_next_syncs(1);
            assert!(matches!(
                store.commit(&batch(&[("c", "3")], &["a"]), Lsn(2)),
                Err(StoreError::Io(_))
            ));
            assert!(store.is_failed());
            assert_eq!(read_back(&*reader), durable);
            assert_eq!(reader.get(b"a").unwrap(), Some(b"1".to_vec()));
            assert_eq!(reader.get(b"c").unwrap(), None);
            drop(store);
            assert_eq!(read_back(&*reader), durable);
        }
    }

    #[test]
    fn a_reader_never_sees_part_of_a_batch() {
        let disk = disk();
        let config = ViewConfig {
            compact_min_bytes: 2048,
            compact_ratio: 0,
            ..ViewConfig::default()
        };
        let mut store = FileViewStore::open(disk.dir("v"), config).unwrap();
        let reader = store.reader().expect("a file view store has a reader");
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started = Arc::new(std::sync::Barrier::new(2));
        let watcher = {
            let done = done.clone();
            let started = started.clone();
            std::thread::spawn(move || {
                started.wait();
                let mut reads = 0u64;
                let mut last = 0u64;
                while !done.load(std::sync::atomic::Ordering::SeqCst) || reads == 0 {
                    // Every batch puts the same value, its checkpoint, under
                    // all ten keys.
                    let mut values = Vec::new();
                    reader
                        .scan(b"k/", &mut |_, value| {
                            values.push(u64::from_le_bytes(value.try_into().unwrap()));
                            true
                        })
                        .unwrap();
                    if let Some(&first) = values.first() {
                        assert_eq!(values.len(), 10, "a batch was seen in part");
                        assert!(values.iter().all(|&v| v == first), "{values:?}");
                        assert!(first >= last, "the view went back from {last} to {first}");
                        last = first;
                    }
                    reads += 1;
                }
                reads
            })
        };
        started.wait();
        for checkpoint in 1..=300u64 {
            let mut batch = ViewBatch::new();
            for k in 0..10 {
                batch.put(format!("k/{k}"), checkpoint.to_le_bytes());
            }
            store.commit(&batch, Lsn(checkpoint)).unwrap();
        }
        done.store(true, std::sync::atomic::Ordering::SeqCst);
        let reads = watcher.join().expect("the reader saw every batch whole");
        assert!(reads > 0);
        assert!(store.generation() > 10, "the store did not compact");
    }

    #[test]
    fn a_put_over_a_key_that_is_there_writes_into_the_buffer_the_map_holds() {
        let mut state = State::default();
        state.put(b"k", &[1u8; 100]);
        let buffer = state.entries[b"k".as_slice()].as_ptr();
        state.put(b"k", &[2u8; 100]);
        state.put(b"k", &[3u8; 60]);
        assert_eq!(state.entries[b"k".as_slice()].as_ptr(), buffer);
        assert_eq!(state.entries[b"k".as_slice()], vec![3u8; 60]);
        // A value under half the buffer gets a buffer of its own length,
        state.put(b"k", &[4u8; 10]);
        assert_eq!(state.entries[b"k".as_slice()].capacity(), 10);
        // and so does one that does not fit.
        state.put(b"k", &[5u8; 500]);
        assert_eq!(state.entries[b"k".as_slice()], vec![5u8; 500]);
        assert_eq!(state.live_bytes, entry_size(1, 500));
        assert_eq!(state.entries.len(), 1);
    }

    #[test]
    fn puts_and_deletes_in_any_order_keep_the_live_bytes_and_no_oversized_buffer() {
        let mut state = State::default();
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut rng = zr_base::Rng::new(5);
        for round in 0..3000u32 {
            let key = format!("k{}", rng.below(12)).into_bytes();
            if rng.below(5) == 0 {
                state.delete(&key);
                model.remove(&key);
            } else {
                let value = vec![round as u8; rng.below(300) as usize];
                state.put(&key, &value);
                model.insert(key, value);
            }
            assert!(state.entries == model, "round {round}");
            let recount: u64 = state
                .entries
                .iter()
                .map(|(key, value)| entry_size(key.len(), value.len()))
                .sum();
            assert_eq!(state.live_bytes, recount, "round {round}");
            assert!(
                state
                    .entries
                    .values()
                    .all(|value| value.capacity() <= 2 * value.len() + 1),
                "round {round}"
            );
        }
    }

    #[test]
    fn a_commit_completes_while_the_visitor_of_a_scan_waits() {
        use std::sync::mpsc;
        use std::time::Duration;

        let disk = disk();
        let mut store = FileViewStore::new(disk.dir("v")).unwrap();
        store
            .commit(&batch(&[("a", "1"), ("b", "2")], &[]), Lsn(1))
            .unwrap();
        let reader = store.reader().expect("a file view store has a reader");
        let (entered, has_entered) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let scanning = std::thread::spawn(move || {
            let mut seen = Vec::new();
            let mut waited_out = false;
            reader
                .scan(b"", &mut |key, _| {
                    if seen.is_empty() {
                        entered.send(()).unwrap();
                        // Until the commit has returned or, if no commit can
                        // be made meanwhile, for long enough to show it.
                        waited_out = released.recv_timeout(Duration::from_secs(3)).is_err();
                    }
                    seen.push(key.to_vec());
                    true
                })
                .unwrap();
            (seen, waited_out)
        });
        has_entered.recv().unwrap();
        store.commit(&batch(&[("c", "3")], &["b"]), Lsn(2)).unwrap();
        let _ = release.send(());
        let (seen, waited_out) = scanning.join().unwrap();
        assert!(!waited_out, "the commit waited for the visitor of the scan");
        assert_eq!(
            seen,
            vec![b"a".to_vec(), b"b".to_vec()],
            "a scan that fits in one page shows the view as it was at one moment"
        );
        assert_eq!(store.checkpoint(), Lsn(2));
        assert_eq!(entries(&store), pairs(&[("a", "1"), ("c", "3")]));
    }

    fn paged(scan_page_bytes: usize) -> ViewConfig {
        ViewConfig {
            scan_page_bytes,
            ..ViewConfig::default()
        }
    }

    #[test]
    fn a_page_holds_one_entry_at_least_and_stops_at_its_limit() {
        let mut state = State::default();
        // They count for 11, 9, 19 and 10 bytes.
        for (key, value) in [("a", "12"), ("b", ""), ("c", "1234567890"), ("d", "1")] {
            state.put(key.as_bytes(), value.as_bytes());
        }
        let mut page = Page::default();
        assert!(state.page(b"", None, 20, &mut page));
        assert_eq!(page.lens, vec![(1, 2), (1, 0)]);
        assert_eq!(page.bytes, b"a12b");
        assert_eq!(page.size, 20);
        // An entry over the limit is taken alone.
        assert!(state.page(b"", Some(b"b".as_slice()), 5, &mut page));
        assert_eq!(page.lens, vec![(1, 10)]);
        assert_eq!(page.bytes, b"c1234567890");
        assert!(!state.page(b"", Some(b"c".as_slice()), 5, &mut page));
        assert_eq!(page.bytes, b"d1");
        assert!(!state.page(b"", Some(b"d".as_slice()), 5, &mut page));
        assert!(page.lens.is_empty() && page.bytes.is_empty() && page.size == 0);
        // Only keys with the prefix are taken.
        assert!(!state.page(b"b", None, 1000, &mut page));
        assert_eq!(page.bytes, b"b");
        assert!(!state.page(b"bb", None, 1000, &mut page));
        assert!(page.lens.is_empty());
    }

    #[test]
    fn a_scan_visits_every_entry_once_in_key_order_whatever_the_size_of_a_page() {
        for page in [0, 1, 9, 10, 25, 100, 1000, usize::MAX] {
            let disk = disk();
            let mut store = FileViewStore::open(disk.dir("v"), paged(page)).unwrap();
            let reader = store.reader().expect("a file view store has a reader");
            let mut batch = ViewBatch::new();
            let mut expected = Vec::new();
            for i in 0..40usize {
                let key = format!("{}/{i:02}", ["a", "b", "c"][i % 3]);
                let value = "x".repeat(i * 7 % 23);
                batch.put(key.clone(), value.clone());
                expected.push((key, value));
            }
            expected.sort();
            store.commit(&batch, Lsn(1)).unwrap();
            assert_eq!(entries(&store), expected, "pages of {page} bytes");
            assert_eq!(read_back(&*reader), (Lsn(1), expected.clone()));

            let with_b: Vec<_> = expected
                .iter()
                .filter(|(key, _)| key.starts_with("b/"))
                .cloned()
                .collect();
            let mut found = Vec::new();
            reader
                .scan(b"b/", &mut |key, value| {
                    found.push((
                        String::from_utf8(key.to_vec()).unwrap(),
                        String::from_utf8(value.to_vec()).unwrap(),
                    ));
                    true
                })
                .unwrap();
            assert_eq!(found, with_b, "pages of {page} bytes");

            // A visitor that says stop is not called again.
            for stop in 1..=expected.len() {
                let mut visited = 0;
                store
                    .scan(b"", &mut |_, _| {
                        visited += 1;
                        visited < stop
                    })
                    .unwrap();
                assert_eq!(visited, stop, "pages of {page} bytes");
            }
        }
    }

    #[test]
    fn a_scan_of_several_pages_shows_a_batch_committed_meanwhile_in_its_later_pages() {
        let disk = disk();
        // Every page holds one entry.
        let mut store = FileViewStore::open(disk.dir("v"), paged(0)).unwrap();
        store
            .commit(
                &batch(&[("a", "1"), ("b", "1"), ("c", "1"), ("e", "1")], &[]),
                Lsn(1),
            )
            .unwrap();
        let reader = store.reader().expect("a file view store has a reader");
        let mut seen = Vec::new();
        reader
            .scan(b"", &mut |key, value| {
                // The visitor is not under the lock: it can read the view it
                // is scanning, and a commit made meanwhile does not wait.
                assert_eq!(reader.get(key).unwrap().as_deref(), Some(value));
                if key == b"b" {
                    store
                        .commit(
                            &batch(&[("a", "2"), ("d", "2"), ("e", "2")], &["c"]),
                            Lsn(2),
                        )
                        .unwrap();
                }
                seen.push((
                    String::from_utf8(key.to_vec()).unwrap(),
                    String::from_utf8(value.to_vec()).unwrap(),
                ));
                true
            })
            .unwrap();
        // What was visited before the batch is as it was, and what comes
        // after it in key order is as the batch left it.
        assert_eq!(
            seen,
            pairs(&[("a", "1"), ("b", "1"), ("d", "2"), ("e", "2")])
        );
        assert_eq!(
            entries(&store),
            pairs(&[("a", "2"), ("b", "1"), ("d", "2"), ("e", "2")])
        );
    }

    #[test]
    fn a_scan_starts_at_the_prefix_and_stops_after_it() {
        let disk = disk();
        let mut store = FileViewStore::new(disk.dir("v")).unwrap();
        store
            .commit(
                &batch(
                    &[
                        ("a", "0"),
                        ("b/1", "1"),
                        ("b/2", "2"),
                        ("b0", "3"),
                        ("c", "4"),
                    ],
                    &[],
                ),
                Lsn(1),
            )
            .unwrap();
        let mut seen = Vec::new();
        store
            .scan(b"b/", &mut |key, _| {
                seen.push(key.to_vec());
                true
            })
            .unwrap();
        assert_eq!(seen, vec![b"b/1".to_vec(), b"b/2".to_vec()]);
        let mut count = 0;
        store
            .scan(b"", &mut |_, _| {
                count += 1;
                count < 2
            })
            .unwrap();
        assert_eq!(count, 2);
    }

    /// Settings under which a journal is due for compaction as soon as it
    /// holds a record, and a compaction copies `step` bytes with a commit.
    fn stepping(step: u64) -> ViewConfig {
        ViewConfig {
            compact_min_bytes: 1,
            compact_ratio: 0,
            compact_step_bytes: step,
            ..ViewConfig::default()
        }
    }

    /// Fills a new store in `dir` with `count` entries that each count for
    /// 100 bytes, under the keys `key-00`, `key-01` and so on, committed as
    /// one batch at checkpoint 1 and not compacted. Returns the entries.
    fn hundreds(dir: &Arc<dyn Dir>, count: usize) -> BTreeMap<String, String> {
        let quiet = ViewConfig {
            compact_min_bytes: u64::MAX,
            ..ViewConfig::default()
        };
        let mut store = FileViewStore::open(dir.clone(), quiet).unwrap();
        let mut batch = ViewBatch::new();
        let mut held = BTreeMap::new();
        for n in 0..count {
            let key = format!("key-{n:02}");
            let value = "v".repeat(86);
            batch.put(key.clone(), value.clone());
            held.insert(key, value);
        }
        store.commit(&batch, Lsn(1)).unwrap();
        assert_eq!(store.live_bytes(), 100 * count as u64);
        held
    }

    fn listed(held: &BTreeMap<String, String>) -> Vec<(String, String)> {
        held.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
    }

    fn bytes_of(dir: &Arc<dyn Dir>, name: &str) -> Vec<u8> {
        let file = dir.open(name).unwrap();
        let mut bytes = vec![0u8; file.len().unwrap() as usize];
        assert!(read_full(&*file, 0, &mut bytes).unwrap());
        bytes
    }

    #[test]
    fn a_view_larger_than_a_step_is_compacted_over_several_commits() {
        let disk = disk();
        let dir = disk.dir("v");
        let mut held = hundreds(&dir, 40);
        let mut store = FileViewStore::open(dir.clone(), stepping(1000)).unwrap();
        let value = |letter: &str| letter.repeat(86);

        // A batch of one put takes 116 bytes, so a commit copies 1116 bytes
        // of entries at least, which is twelve of them. The first batch
        // puts a key that the commit has just copied.
        store
            .commit(&batch(&[("key-00", &value("a"))], &[]), Lsn(2))
            .unwrap();
        held.insert("key-00".into(), value("a"));
        assert!(store.is_compacting());
        assert_eq!(store.generation(), 0);
        assert_eq!(
            names(&dir),
            vec![
                journal_name(0),
                temp_name(&base_name(1)),
                MARK_NAME.to_string()
            ]
        );
        // The second puts a key the copy has not reached, and the third
        // deletes one it has not reached.
        store
            .commit(&batch(&[("key-30", &value("b"))], &[]), Lsn(3))
            .unwrap();
        held.insert("key-30".into(), value("b"));
        store
            .commit(&batch(&[("key-05", &value("c"))], &["key-39"]), Lsn(4))
            .unwrap();
        held.insert("key-05".into(), value("c"));
        held.remove("key-39");
        assert!(store.is_compacting());
        assert_eq!(store.generation(), 0);
        assert_eq!(listed(&held), entries(&store));

        // Thirty-six entries are copied and three are left. The fourth
        // commit copies them and ends the compaction, and its own record is
        // the first of the new journal.
        store
            .commit(&batch(&[("key-40", &value("d"))], &[]), Lsn(5))
            .unwrap();
        held.insert("key-40".into(), value("d"));
        assert!(!store.is_compacting());
        assert_eq!(store.generation(), 1);
        // The record and the zeros that pad it to the write unit.
        assert_eq!(store.journal_bytes(), 4096);
        assert_eq!(
            names(&dir),
            vec![base_name(1), journal_name(1), MARK_NAME.to_string()]
        );
        assert_eq!(listed(&held), entries(&store));

        // The base file holds seven parts: the entries each of the four
        // commits copied, and the batches of the first three.
        let base = bytes_of(&dir, &base_name(1));
        assert_eq!(le_u32(&base, 4), BASE_VERSION_PARTS);
        assert_eq!(le_u64(&base, 16), 4, "the checkpoint the copy ended at");
        assert_eq!(le_u64(&base, 24), 7);
        let copied = 3 * (4 + RECORD_FIXED + 1200) + (4 + RECORD_FIXED + 300);
        let batches = (4 + 116) + (4 + 116) + (4 + 126);
        assert_eq!(base.len(), BASE_HEADER + copied + batches);

        drop(store);
        let store = FileViewStore::open(dir, stepping(1000)).unwrap();
        assert_eq!(store.generation(), 1);
        assert_eq!(store.checkpoint(), Lsn(5));
        assert_eq!(listed(&held), entries(&store));
        assert_eq!(store.live_bytes(), 4000);
    }

    #[test]
    fn a_compaction_cut_short_starts_again_and_compact_takes_it_to_its_end() {
        let disk = disk();
        let dir = disk.dir("v");
        let mut held = hundreds(&dir, 40);
        let mut store = FileViewStore::open(dir.clone(), stepping(1000)).unwrap();
        store
            .commit(&batch(&[("key-07", "short")], &[]), Lsn(2))
            .unwrap();
        held.insert("key-07".into(), "short".into());
        // A batch that only moves the checkpoint takes a step as well.
        store.commit(&ViewBatch::new(), Lsn(3)).unwrap();
        assert!(store.is_compacting());
        drop(store);

        // Only a temporary file is left of it, and opening removes that.
        assert!(names(&dir).contains(&temp_name(&base_name(1))));
        let mut store = FileViewStore::open(dir.clone(), stepping(1000)).unwrap();
        assert_eq!(names(&dir), vec![journal_name(0), MARK_NAME.to_string()]);
        assert_eq!(store.generation(), 0);
        assert!(!store.is_compacting());
        assert_eq!(store.checkpoint(), Lsn(3));
        assert_eq!(listed(&held), entries(&store));

        // The next commit begins it again, and `compact` ends it.
        store.commit(&batch(&[], &["key-20"]), Lsn(4)).unwrap();
        held.remove("key-20");
        assert!(store.is_compacting());
        store.compact().unwrap();
        assert!(!store.is_compacting());
        assert_eq!(store.generation(), 1);
        assert_eq!(store.journal_bytes(), 0);
        assert_eq!(
            names(&dir),
            vec![base_name(1), journal_name(1), MARK_NAME.to_string()]
        );
        let base = bytes_of(&dir, &base_name(1));
        assert_eq!(le_u32(&base, 4), BASE_VERSION_PARTS);
        assert_eq!(le_u64(&base, 16), 4);
        assert_eq!(listed(&held), entries(&store));

        // With none under way, `compact` writes the entries in one step,
        // whatever they take.
        store.compact().unwrap();
        assert!(!store.is_compacting());
        assert_eq!(store.generation(), 2);
        assert_eq!(le_u32(&bytes_of(&dir, &base_name(2)), 4), VERSION);
        drop(store);
        let store = FileViewStore::open(dir, stepping(1000)).unwrap();
        assert_eq!(store.generation(), 2);
        assert_eq!(store.checkpoint(), Lsn(4));
        assert_eq!(listed(&held), entries(&store));
    }

    #[test]
    fn a_view_no_larger_than_a_step_is_compacted_in_one_step() {
        let disk = disk();
        let dir = disk.dir("v");
        let mut held = hundreds(&dir, 40);
        // The live entries take 4000 bytes, which is exactly a step.
        let mut store = FileViewStore::open(dir.clone(), stepping(4000)).unwrap();
        store
            .commit(&batch(&[("key-00", &"w".repeat(86))], &[]), Lsn(2))
            .unwrap();
        held.insert("key-00".into(), "w".repeat(86));
        assert!(!store.is_compacting());
        assert_eq!(store.generation(), 1);
        assert_eq!(
            names(&dir),
            vec![base_name(1), journal_name(1), MARK_NAME.to_string()]
        );
        let base = bytes_of(&dir, &base_name(1));
        assert_eq!(le_u32(&base, 4), VERSION);
        assert_eq!(le_u64(&base, 24), 40);
        assert_eq!(base.len(), BASE_HEADER + 4000);

        // This batch makes them one byte more, after its commit has
        // compacted in one step once again.
        store
            .commit(&batch(&[("key-00", &"w".repeat(87))], &[]), Lsn(3))
            .unwrap();
        held.insert("key-00".into(), "w".repeat(87));
        assert_eq!(store.generation(), 2);
        assert_eq!(le_u32(&bytes_of(&dir, &base_name(2)), 4), VERSION);
        assert_eq!(store.live_bytes(), 4001);

        // The next compaction is therefore of the other kind, though a step
        // and a batch together are enough to end it in the commit it begins
        // in.
        store
            .commit(&batch(&[("key-01", &"x".repeat(86))], &[]), Lsn(4))
            .unwrap();
        held.insert("key-01".into(), "x".repeat(86));
        assert!(!store.is_compacting());
        assert_eq!(store.generation(), 3);
        let base = bytes_of(&dir, &base_name(3));
        assert_eq!(le_u32(&base, 4), BASE_VERSION_PARTS);
        assert_eq!(le_u64(&base, 24), 1);
        drop(store);
        let store = FileViewStore::open(dir, stepping(4000)).unwrap();
        assert_eq!(store.generation(), 3);
        assert_eq!(store.checkpoint(), Lsn(4));
        assert_eq!(listed(&held), entries(&store));
    }

    #[test]
    fn a_compaction_ends_although_every_commit_puts_more_than_a_step_ahead_of_it() {
        // Every batch puts three new entries of 100 bytes after every key
        // there is, and takes 316 bytes. With a step of 100 a commit copies
        // five entries, and with no step at all four: one more than its
        // batch adds.
        for (step, expected) in [(100, 14), (0, 27)] {
            let disk = disk();
            let dir = disk.dir("v");
            let mut held = hundreds(&dir, 30);
            let mut store = FileViewStore::open(dir.clone(), stepping(step)).unwrap();
            let mut commits = 0u64;
            while store.generation() == 0 {
                assert!(commits < 60, "step {step}: no end after {commits} commits");
                let mut batch = ViewBatch::new();
                for n in 0..3 {
                    let key = format!("zzz-{:02}", commits * 3 + n);
                    batch.put(key.clone(), "n".repeat(86));
                    held.insert(key, "n".repeat(86));
                }
                commits += 1;
                store.commit(&batch, Lsn(1 + commits)).unwrap();
                assert_eq!(store.is_compacting(), store.generation() == 0);
            }
            assert_eq!(commits, expected, "step {step}");
            assert_eq!(store.generation(), 1);
            assert_eq!(
                le_u32(&bytes_of(&dir, &base_name(1)), 4),
                BASE_VERSION_PARTS
            );
            assert_eq!(listed(&held), entries(&store));
            drop(store);
            let store = FileViewStore::open(dir, stepping(step)).unwrap();
            assert_eq!(store.checkpoint(), Lsn(1 + commits));
            assert_eq!(listed(&held), entries(&store));
        }
    }

    #[test]
    fn a_compaction_ends_with_a_part_of_no_entries_when_the_rest_is_deleted() {
        let disk = disk();
        let dir = disk.dir("v");
        let held = hundreds(&dir, 40);
        let mut store = FileViewStore::open(dir.clone(), stepping(1000)).unwrap();
        // The first commit begins the compaction, and its batch deletes
        // every entry, copied or not.
        let mut all = ViewBatch::new();
        for key in held.keys() {
            all.delete(key.clone());
        }
        store.commit(&all, Lsn(2)).unwrap();
        assert!(store.is_compacting());
        assert!(store.is_empty());
        // Nothing is left to copy, and the next commit ends the compaction.
        store.commit(&ViewBatch::new(), Lsn(3)).unwrap();
        assert!(!store.is_compacting());
        assert_eq!(store.generation(), 1);
        let base = bytes_of(&dir, &base_name(1));
        assert_eq!(le_u32(&base, 4), BASE_VERSION_PARTS);
        assert_eq!(le_u64(&base, 16), 2);
        assert_eq!(le_u64(&base, 24), 3);
        drop(store);
        let store = FileViewStore::open(dir, stepping(1000)).unwrap();
        assert_eq!(store.generation(), 1);
        assert_eq!(store.checkpoint(), Lsn(3));
        assert!(store.is_empty());
        assert_eq!(store.live_bytes(), 0);
    }

    /// How many entries the timed test feeds its view: a few thousand, to
    /// check that it works; a million with `ZR_TIMING`; or as many as
    /// `ZR_VIEW_COMMIT_ENTRIES` says.
    fn timed_entries() -> u64 {
        if let Some(entries) = std::env::var("ZR_VIEW_COMMIT_ENTRIES")
            .ok()
            .and_then(|text| text.parse().ok())
        {
            return entries;
        }
        if std::env::var_os("ZR_TIMING").is_some() {
            return 1_000_000;
        }
        16_384
    }

    /// Feeds a view on a directory of the operating system the benchmark's
    /// load: steps of 1,024 records, each putting a value of 200 bytes under
    /// a key of 32, at random or in key order, while a reader looks keys up
    /// and scans pages of the view. Prints the ten longest commits and where
    /// each spent its time. It asserts nothing about time, only
    /// that the parts add up to no more than the whole.
    #[test]
    fn the_longest_commits_are_told_apart_by_where_they_spent_their_time() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};
        use zr_base::Rng;
        use zr_io::{StdDir, StdOptions};

        const STEP: u64 = 1024;
        let entries = timed_entries();
        for ordered in [false, true] {
            let order = if ordered { "in order" } else { "at random" };
            let path = std::env::temp_dir().join(format!(
                "zr-view-commit-{}-{}",
                std::process::id(),
                u8::from(ordered)
            ));
            let _ = std::fs::remove_dir_all(&path);
            let dir: Arc<dyn Dir> = StdDir::open(&path, StdOptions::default()).unwrap();
            let mut store = FileViewStore::new(dir).unwrap();
            let reader = store.reader().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let looking = {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut rng = Rng::new(7);
                    let mut key = [0u8; 32];
                    let mut reads = 0u64;
                    while !stop.load(Ordering::Relaxed) {
                        rng.fill(&mut key);
                        let _ = reader.get(&key);
                        let mut visited = 0;
                        let _ = reader.scan(&key[..1], &mut |_, _| {
                            visited += 1;
                            visited < 300
                        });
                        reads += 1;
                    }
                    reads
                })
            };
            let mut rng = Rng::new(u64::from(ordered));
            let mut timed = Vec::new();
            let mut batch = ViewBatch::new();
            let mut index = 0u64;
            for step in 1..=entries.div_ceil(STEP) {
                batch.clear();
                for _ in 0..STEP.min(entries - index) {
                    let mut key = vec![0u8; 32];
                    if ordered {
                        key[..8].copy_from_slice(&index.to_be_bytes());
                    } else {
                        rng.fill(&mut key);
                    }
                    let mut value = vec![0u8; 200];
                    rng.fill(&mut value);
                    batch.puts.push((key, value));
                    index += 1;
                }
                let began = Instant::now();
                store.commit(&batch, Lsn(step)).unwrap();
                timed.push((began.elapsed(), store.marks.spent));
            }
            stop.store(true, Ordering::Relaxed);
            let reads = looking.join().unwrap();
            for (whole, parts) in &timed {
                let sum: Duration = parts.iter().sum();
                assert!(
                    sum <= *whole,
                    "parts {parts:?} add up to more than {whole:?}"
                );
            }
            timed.sort_by_key(|(whole, _)| std::cmp::Reverse(*whole));
            let us = |d: Duration| d.as_secs_f64() * 1e6;
            eprintln!(
                "{entries} entries {order}, {} commits, {} generations, {reads} reads beside; \
                 the longest, in us: whole = compaction + encode + write and sync + lock wait \
                 + apply",
                timed.len(),
                store.generation()
            );
            for (whole, parts) in timed.iter().take(10) {
                eprintln!(
                    "  {:.0} = {:.0} + {:.0} + {:.0} + {:.0} + {:.0}",
                    us(*whole),
                    us(parts[Phase::Compaction as usize]),
                    us(parts[Phase::Encode as usize]),
                    us(parts[Phase::WriteSync as usize]),
                    us(parts[Phase::LockWait as usize]),
                    us(parts[Phase::Apply as usize]),
                );
            }
            drop(store);
            let _ = std::fs::remove_dir_all(&path);
        }
    }

    /// Submits `batch` at `checkpoint`, which the store must take.
    fn take(store: &mut FileViewStore, batch: ViewBatch, checkpoint: u64) {
        match store.submit(batch, Lsn(checkpoint)) {
            Ok(Submitted::Taken) => {}
            Ok(Submitted::Full(_)) => panic!("the batch at {checkpoint} was given back"),
            Err(e) => panic!("the batch at {checkpoint} was refused: {e}"),
        }
    }

    /// Everything a reader shows, with its checkpoint, read under one hold
    /// of the read lock.
    fn shown(store: &FileViewStore) -> (u64, BTreeMap<Vec<u8>, Vec<u8>>) {
        let state = read(&store.state);
        (state.checkpoint, state.entries.clone())
    }

    #[test]
    fn a_poll_applies_whole_batches_up_to_its_limit_and_compacts_only_once_every_batch_written_is_applied()
     {
        use zr_base::Rng;
        let (mut partial, mut generations) = (0, 0);
        for seed in 0..48u64 {
            let clock = SimClock::new(0);
            let disk = SimDisk::new(seed, clock.clone());
            let config = ViewConfig {
                max_apply_entries: 8,
                compact_min_bytes: 600,
                compact_ratio: 1,
                compact_step_bytes: [0, 300, 5000][(seed % 3) as usize],
                ..ViewConfig::default()
            };
            let mut store = FileViewStore::open(disk.dir("view"), config.clone()).unwrap();
            let mut rng = Rng::new(seed);
            let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
            // What the view holds at each checkpoint.
            let mut states = BTreeMap::from([(0u64, model.clone())]);
            let mut checkpoint = 0u64;
            for round in 0..10 {
                // One batch goes out alone; those after it wait, and go out
                // as one group of up to a hundred entries.
                for _ in 0..rng.range(1, 25) {
                    let mut batch = ViewBatch::new();
                    for _ in 0..rng.below(5) {
                        let key = format!("k{:02}", rng.below(30)).into_bytes();
                        let value = format!("v{}", rng.below(1000)).into_bytes();
                        model.insert(key.clone(), value.clone());
                        batch.put(key, value);
                    }
                    for _ in 0..rng.below(2) {
                        let key = format!("k{:02}", rng.below(30)).into_bytes();
                        model.remove(&key);
                        batch.delete(key);
                    }
                    checkpoint += 1;
                    states.insert(checkpoint, model.clone());
                    take(&mut store, batch, checkpoint);
                    assert!(store.work.applied <= config.max_apply_entries);
                    assert!(
                        !store.work.read_behind,
                        "seed {seed}: the map was read behind"
                    );
                }
                let mut polls = 0;
                while store.holds_taken() {
                    polls += 1;
                    assert!(polls < 1000, "seed {seed}, round {round}: never applied");
                    clock.advance(1_000_000_000);
                    store.poll_durable().unwrap();
                    let work = store.work;
                    assert!(
                        work.applied <= config.max_apply_entries,
                        "seed {seed}, round {round}: one poll applied {} entries",
                        work.applied
                    );
                    assert!(
                        !work.read_behind,
                        "seed {seed}, round {round}: the map was read to write a file while a \
                         batch whose write was done waited to be applied"
                    );
                    assert!(
                        work.compacted
                            <= config.compact_step_bytes.max(1) + work.encoded as u64 + 1024,
                        "seed {seed}, round {round}: one poll compacted {} bytes",
                        work.compacted
                    );
                    if !store.done.is_empty() {
                        partial += 1;
                    }
                    // Whatever a reader shows is the view at a checkpoint:
                    // every batch whole, or none of it.
                    let (at, entries) = shown(&store);
                    assert!(
                        states[&at] == entries,
                        "seed {seed}, round {round}: the view at checkpoint {at} is not whole"
                    );
                }
                assert_eq!(store.checkpoint(), Lsn(checkpoint));
            }
            generations += store.generation();
            disk.crash();
            drop(store);
            let store = FileViewStore::open(disk.dir("view"), config).unwrap();
            assert_eq!(store.checkpoint(), Lsn(checkpoint), "seed {seed}");
            assert!(
                shown(&store).1 == model,
                "seed {seed}: replayed, the view differs"
            );
        }
        assert!(
            partial > 0,
            "no poll left batches whose write was done to the next"
        );
        assert!(generations > 0, "nothing was compacted");
    }

    #[test]
    fn a_commit_or_a_compaction_while_batches_whose_write_is_done_wait_to_be_applied_keeps_them() {
        for compacting in [false, true] {
            let clock = SimClock::new(0);
            let disk = SimDisk::new(5, clock.clone());
            let config = ViewConfig {
                max_apply_entries: 1,
                ..ViewConfig::default()
            };
            let mut store = FileViewStore::open(disk.dir("view"), config.clone()).unwrap();
            for checkpoint in 1..=6u64 {
                take(
                    &mut store,
                    batch(&[(&format!("k{checkpoint}"), "v")], &[]),
                    checkpoint,
                );
            }
            // The first batch's write is done and it is applied; the five
            // after it go out together.
            clock.advance(1_000_000_000);
            store.poll_durable().unwrap();
            assert_eq!(store.checkpoint(), Lsn(1));
            // Their write is done, and one of them is applied.
            clock.advance(1_000_000_000);
            store.poll_durable().unwrap();
            assert_eq!(store.checkpoint(), Lsn(2));
            assert_eq!(
                store.done.len(),
                4,
                "four batches written wait to be applied"
            );
            let mut want: Vec<(String, String)> = (1..=6)
                .map(|n| (format!("k{n}"), "v".to_string()))
                .collect();
            let at = if compacting {
                store.compact().unwrap();
                6
            } else {
                store.commit(&batch(&[("k7", "v")], &[]), Lsn(7)).unwrap();
                want.push(("k7".to_string(), "v".to_string()));
                7
            };
            assert_eq!(store.checkpoint(), Lsn(at));
            assert_eq!(entries(&store), want);
            disk.crash();
            drop(store);
            let store = FileViewStore::open(disk.dir("view"), config).unwrap();
            assert_eq!(store.checkpoint(), Lsn(at), "compacting: {compacting}");
            assert_eq!(entries(&store), want, "compacting: {compacting}");
        }
    }

    #[test]
    fn scan_copied_view_trims_live_torn_tail_and_rejects_interior_corruption() {
        let disk = disk();
        let dir = disk.dir("view");
        let mut store = FileViewStore::open(dir.clone(), ViewConfig::default()).unwrap();
        store.commit(&batch(&[("a", "1")], &[]), Lsn(2)).unwrap();
        store.compact().unwrap();
        store.commit(&batch(&[("b", "2")], &[]), Lsn(5)).unwrap();
        store.commit(&batch(&[("c", "3")], &[]), Lsn(8)).unwrap();
        store.close().unwrap();

        assert_eq!(scan_copied_view(&*dir, false).unwrap(), (Lsn(8), None));
        assert_eq!(scan_copied_view(&*dir, true).unwrap(), (Lsn(8), None));

        let jname = journal_name(1);
        let unit = dir.write_unit() as u64;
        // Record 1 (Lsn 5) is in unit 1 (`unit..2*unit`), Record 2 (Lsn 8) in unit 2 (`2*unit..3*unit`).
        // 1. Torn trailing bytes appended past `3*unit` are trimmed in live mode, rejected in !live.
        {
            let mut f = dir.open(&jname).unwrap();
            f.write_at(3 * unit, &[0xAA; 11]).unwrap();
            f.sync().unwrap();
        }
        assert!(scan_copied_view(&*dir, false).is_err());
        assert_eq!(
            scan_copied_view(&*dir, true).unwrap(),
            (Lsn(8), Some(jname.clone()))
        );
        assert!(verify_view(&*dir).unwrap().is_clean());

        // 2. Non-zero trailing unit padding inside Record 2's unit is zero-padded in live mode.
        {
            let mut f = dir.open(&jname).unwrap();
            f.write_at(3 * unit - 4, &[0x7F; 4]).unwrap();
            f.sync().unwrap();
        }
        assert!(scan_copied_view(&*dir, false).is_err());
        assert_eq!(
            scan_copied_view(&*dir, true).unwrap(),
            (Lsn(8), Some(jname.clone()))
        );
        assert!(verify_view(&*dir).unwrap().is_clean());

        // 3. Corruption in Record 1 BEFORE valid Record 2 is rejected even in live mode.
        {
            let mut f = dir.open(&jname).unwrap();
            f.write_at(unit + 20, &[0xFF; 4]).unwrap();
            f.sync().unwrap();
        }
        assert!(scan_copied_view(&*dir, true).is_err());

        // 4. Truncated Record 2 payload (no later record) rolls back cleanly to Record 1 once Record 1 is restored.
        let dir2 = disk.dir("view2");
        let mut store2 = FileViewStore::open(dir2.clone(), ViewConfig::default()).unwrap();
        store2.commit(&batch(&[("a", "1")], &[]), Lsn(2)).unwrap();
        store2.commit(&batch(&[("b", "2")], &[]), Lsn(5)).unwrap();
        store2.close().unwrap();
        let j0 = journal_name(0);
        {
            let mut f = dir2.open(&j0).unwrap();
            f.set_len(2 * unit + 10).unwrap();
            f.sync().unwrap();
        }
        assert_eq!(scan_copied_view(&*dir2, true).unwrap(), (Lsn(2), Some(j0)));
        assert!(verify_view(&*dir2).unwrap().is_clean());
    }
}
