# Formats on disk

Every file zero-rs writes and reads back, with its version, the releases
that read and write it, and where its code is. "0.2" is zero-rs 0.2.0, the
only release so far. "This version" is what the repository holds now, after
0.2, not released yet. The layout of each format is in the documentation of
the code named in its row; this page does not repeat it.

## At a glance

| Format | Files | Version | 0.2 | This version | Code |
|---|---|---|---|---|---|
| Log segment | `NNNNNNNNNN.seg` | 1: `ZRWAL\0\0` and 1, batches `ZRB1` | writes, reads | reads, never writes | `crates/wal/src/format.rs`, layout in `crates/wal/src/lib.rs` |
| Log segment | `NNNNNNNNNN.seg` | 2: batches `ZRB2` | refuses | reads, never writes | as above |
| Log segment | `NNNNNNNNNN.seg` | 3: the log's secret in the header, batches `ZRB3`, sealed | refuses | writes, reads | as above |
| A replica's log segment | `<seq>.rseg` | 4: `ZRWAL\0\0` and 4, marks `ZRM4` | none | writes, reads; nothing uses it yet | `crates/wal/src/format.rs` (`segments`), `crates/store/src/segments.rs` |
| Close record | `closed` | 1: `ZRWALC\0` and 1 | writes, reads | writes, reads | `crates/wal/src/format.rs` |
| Copy of the log's end | `settle`, `settle.new` | 1: `ZRWALS\0` and 1 | none | writes, reads | `crates/wal/src/format.rs` |
| Superblock | `superblock`, `superblock.new` | 1, 2 and 3: `ZRSUP\0\0` and the version, in each of two copies, one per write unit | none | writes, reads | `crates/wal/src/superblock.rs`, form in [A replica](#a-replica) |
| Superblock mark | `superblock.unsynced`, empty | none | none | writes, reads | `crates/wal/src/superblock.rs` |
| A replica's batch file | `<first>.batch` | the batch in format 2, after a sector that holds its persist record | none | writes, reads | `crates/store/src/batches.rs`, `crates/wal/src/batch.rs` |
| Snapshot file | `snap-<P>.snap`, `snap-<P>.tmp` | 1: `ZRSS` | writes, reads | writes, reads | `crates/store/src/snapshot.rs` |
| Snapshot mark | `snap-<P>.unsynced`, empty | none | none | writes, reads | `crates/store/src/snapshot.rs` |
| A partition's snapshot | the payload of a snapshot file | 2 and 3: `ZRSNAP\0` and the version; 3 while the partition remembers an idempotency key with its scope | writes and reads 2, refuses 3 | writes, reads both | `crates/engine/src/part.rs` |
| Record | the payload of a log record | 1 and 2, its first byte; 2 for a command with an idempotency key and its scope | writes, reads 1 | writes, reads both | `crates/core/src/record.rs` |
| View journal | `view-<G>.journal`, `view-<G>.journal.tmp` | 1: `ZRVJ`, records `ZRVR` | writes, reads | reads, never appends to | `crates/store/src/view.rs` |
| View journal | as above | 2: the write unit in the header, records on units, copies `ZRVC` | refuses | writes, reads | as above |
| View mark | `view.open`, empty | none | none | writes, reads | `crates/store/src/view.rs` |
| View base | `view-<G>.base`, `view-<G>.base.tmp` | 1 and 2: `ZRVB` | writes and reads 1, refuses 2 | writes, reads both | `crates/store/src/view.rs` |
| Blob file | `<name>-<length>.blob` in `00` to `ff`; `write-<id>.tmp`, `incoming.tmp` | 1: `ZRBL` | writes, reads | writes, reads | `crates/blob/src/file.rs` |
| Staged blob | `staged-<expires>-<name>-<length>.blob` | a blob file, 1 | none | writes, reads | `crates/blob/src/file.rs` |
| Pin mark | `pinned-<partition>.lsn`, `pinned-<partition>.tmp` | 1: `ZRPN` | none | writes, reads | `crates/blob/src/file.rs` |
| Sweep mark | `swept.time`, `swept.tmp` | 1: `ZRSW` | none | writes, reads | `crates/blob/src/file.rs` |
| JSON Lines export | `<name>-<number>.jsonl`, `<name>-<number>.jsonl.tmp`, `<name>.lock` | none; in this version every line ends with its `crc32c` | writes, reads its newest file's header; refuses an export this version has opened | reads both forms, writes lines with checksums | `ext/sinks/src/jsonl.rs` |
| Sealed envelope | the sealed bytes of a fact, a reply or a snapshot | 1, its first byte | writes, reads | writes, reads | `ext/seal/src/envelope.rs` |
| Partition count | `partitions`, `partitions.tmp` | none: the count in decimal and a line feed; then, when the directory has a routing seed, `seed siphash-1-3 ` and the seed's 16 bytes in 32 lowercase hex digits and a line feed, written with the count in one write | writes and reads the count; refuses a seed line as damage | writes, reads both; leaves a count alone as it is; refuses another routing scheme by name | `crates/runtime/src/storage.rs` |
| Storage lock | `lock`, empty | none: held by an exclusive lock (`flock`) while a runtime's threads run | none | makes, locks | `crates/runtime/src/storage.rs` |

Numbers in file names are decimal and padded with zeros: ten digits for a
log segment, twenty for a replica's segment, a batch's first position, a
snapshot's position, a view's generation, a write's number and a staged
blob's expiry, ten for a partition in a pin mark, and at least six for a
JSON Lines file.

## Where the files are

A runtime that keeps its data in a directory (`DirStorage`) writes the
partition count at the top, with the empty file `lock`, which it holds
locked from its start until the last of its threads has ended, and gives
each partition a directory
`p<NNNN>`, the partition in four digits. In it, `log` holds the partition's
log segments and close record, and `snap` its snapshot files. A partition
that is a replica of a replication group has `replica` too, which holds
`batches` (a file per batch), `meta` (the superblock) and `snap` (the
replica's snapshot files) (D359). A view, a blob store and a JSON Lines
sink each write in the directory they are given.

## The log

The log of a partition is a directory of segments, each made at its full
size, filled with zeros, before it is written. Every segment starts with a
64-byte header, whose bytes 0 to 8 are `ZRWAL\0\0` and the segment's format,
and whose CRC-32C is in bytes 60 to 64 in every format so far.

- **Format 1** is what 0.2 writes.
- **Format 2** was written by builds after 0.2 and before format 3, and
  never by a release. The batches a replica keeps, a file each, are of
  format 2 still.
- **Format 3** is what this version writes. Each batch is padded with
  zeros to the write unit of the log's files, on every path, so that the
  next batch starts on a unit (D501, D502); the padding's length is in the
  batch header (D401). Padding that is not zero is damage, except in the last
  batch of the log, which an open keeps and whose padding it writes as
  zeros (D512).
- **Format 4** is the format of a replica's log in segments, in files
  named `.rseg`. The store that writes it is in this version; nothing
  uses that store yet.

Every batch header of formats 1 to 3 begins with `ZRB` and the digit of
its format, as every segment header begins with `ZRWAL\0\0`. A later
format keeps both stems: where a batch or a segment starts on the write
unit, this version takes bytes that begin otherwise, and that do not pass
their checksum with the magic put back, for noise that a crash left in the
batch being written, and cuts the log there (D510).

This version reads segments of formats 1, 2 and 3, each by the rules of its
format, and writes only format 3: the first append to a log whose last
segment is of an earlier format starts a segment of format 3 (D293, D294).
A `.seg` file of format 4, or of any other format it does not know, whose
header's checksum holds, is reported with the format found and the formats
this version reads, and left as it is.

A segment of format 3 whose batches end off the unit, as those of builds
before every batch was padded do on paths without direct writes, takes no
more batches: the next opens a new segment (D402). So no append goes into a
unit that holds a batch written before it, in a log of any age.

0.2 reads format 1 only. It refuses a segment of format 2 or 3 as one with
a damaged header, so from the first such segment on it cannot open the log.
A segment of either that holds nothing but its header it takes, one time in
256, for a segment never written, as it would a header of format 1 cut
short.

A segment's header says how large the segment is, and the log fills each
segment to that size. Every new segment is made at the size the log is
opened with. The largest batch is what a segment of that size holds, and
segments of different sizes live in one log.

The close record `closed` is written by a close in order. 0.2 removes it at
the next open. This version removes it before anything is next written to
the log: at the open if the open writes (after a crash, say, or to prepare
a segment), and otherwise at the first append, before its batch. So an open
that has nothing else to write, and then appends nothing or is refused by a
later check, leaves it as it was, and a close with nothing appended keeps
it when it holds what that close would write. This version empties the
record and syncs it before it removes it, so that a removal a failed sync
of the directory loses brings back no record. Its layout is the same in 0.2
and in this version, whatever the format of the segments (D201, D295). In
this version it also marks how far the log reached: everything up to its
last position was durable when it was written, so a log whose segments end
below it is refused, where 0.2 opens it short.

The copy `settle` is written by an open that writes the end of the last
segment again (D133), before it starts, and removed by the same open once
those writes are durable, emptied and synced first as the close record is.
It is never written over in place: it is written as `settle.new`, synced,
renamed to `settle`, and the directory synced. An open that puts a copy
back makes it durable anew so first, since a copy whose sync failed can read
back whole from the cache while the disk does not hold it. A `settle.new`
that a crash left is never read as a copy, and is removed.
It holds the segment's sequence number, the offset of the copy in it and
its length, a CRC-32C of what follows the 40-byte head, a CRC-32C of the 36
bytes before it, then the segment's 64-byte header and the bytes: from the
start of the unit the last batch starts in to the end of that batch. An
open that finds a whole copy puts it back where it was, and syncs it,
before it reads the log; one that is not whole is a copy whose write did
not finish, made before anything was written again, and is removed (D511).
0.2 ignores the file, so after a crash open the log once with this version
before 0.2 runs on it: 0.2 can cut the batch the copy holds and write over
it, and this version would put the copy back over what 0.2 wrote.

## What an open refuses, and what to do

Four refusals of this version come from files that a person, an earlier
build or a later one can leave. Each leaves the directory as it is, and the
open refuses again until the files change.

- **"segment N+1 is missing below segment N+2, which is prepared and holds
  no record: either a written segment was lost, or a build before this one
  was stopped while it removed prepared segments".** The files cannot tell
  the two apart. 0.2 prepares segment N+2 before it writes into N+1, and
  after a crash there its next open removes both, the lower first; stopped
  between the two removals, it leaves N+2 above a gap, with no record lost.
  This version never leaves that shape. When the node last ran an earlier
  build and was stopped while it opened the log, remove the file of segment
  N+2: the log then opens with every record, and the next append starts
  segment N+1 afresh. If that is not known, segment N+1 may have held
  records, and a log opened without it ends before records it answered
  for: do not remove the file. In a replication group, rebuild the node
  from its peers; a node on its own restores its log from a backup.
- **"the log ends at position E and was closed in order at position C".**
  The segments end below the record of a close in order, which no crash
  does: a segment was damaged, or older segment files were put back beside
  a newer record. Restore segments together with the `closed` file of the
  same copy, or remove `closed` if the copy holds none; the log then opens
  as the copy has it.
- **"the copy `settle` that an open made of the end of segment N does not
  belong to the segment of that name: segment files were put back beside
  it".** An open of this version stopped while it wrote the end of the log
  again, and the segment it copied is missing, shorter than the copy, or
  has another header. Restore segments together with the `settle` file of
  the same copy, or remove `settle` if the copy holds none; the log then
  opens as the copy has it.
- **"segment N is of format F, and this build reads formats 1, 2 and 3".**
  A later build wrote the segment. Open the log with a build that reads that
  format.

## A replica

What a replica keeps is new in this version, and 0.2 neither reads nor
writes any of it (D317).

- **The superblock** is the file `superblock` in `meta`. Its exact form,
  integers little-endian (D515, D516):
  - The file is `2 * U` bytes long, where `U` is the write unit of its
    directory (`Dir::write_unit`, a power of two of at most 65,536 bytes;
    512 where it is smaller). Copy 0 is bytes `0..512` and copy 1 bytes
    `U..U + 512`; every other byte is zero.
  - A copy: `0..8` the magic `ZRSUP\0\0` and its version, 1 for a log never
    released, 2 for one released, 3 for a replica that is recovering;
    `8..16` the generation; `16..24` the cluster; `24..28` the partition;
    `28..32` zero; `32..40` the view; `40..48` the highest view voted in;
    `48..56` the highest position known to be committed; `56..64` the
    chain hash there; `64..72` the last position released and `72..80` the
    chain hash there, in versions 2 and 3 only; then zeros to `508`, and
    `508..512` the CRC-32C of bytes `0..508`. A copy is whole when its
    magic is one of these three, its checksum holds, the bytes its version
    gives no meaning to are zero, a version 2 copy records a release, and
    its generation is even in copy 0 and odd in copy 1.
  - The copy of generation `g` is copy `g % 2`. A write of it makes the
    mark, the empty file `superblock.unsynced`, unless it is there; writes
    the whole of its unit, `U` bytes at `(g % 2) * U`; syncs the file; and
    removes the mark. Neither change to the directory is synced. No
    generation follows `u64::MAX` (D473).
  - An open takes the whole copy of the higher generation, and refuses a
    file in which neither copy is whole (D300). It never writes over a copy.
    A file of this form with no mark beside it is synced and nothing is
    written to it; a `superblock.new` a crash left is removed, and an empty
    one is made and removed, so that a directory that refuses an empty file,
    which every write makes as its mark, is found at the start: the open is
    then refused, naming the superblock, as it is when the mark cannot be
    made. With the mark, the file is made again in this form, from the
    copies as read, and the mark then removed; on a disk with no room for
    that, the open is refused with the error of a full disk, naming the
    superblock, nothing is written and the mark is left. A file `2 * H`
    bytes long, `H` a power of two from 512 to 65,536 other than `U`, or of
    1,024 bytes, copies side by side, as development builds before this
    form laid it out, stops the open as unsupported, naming the superblock,
    and is left as it is, when a copy's magic starts either half: no release
    holds one. With no such magic it holds no copy, and is reported as two
    damaged copies. A file of any other length is refused.
  - A superblock is made, new or again, with the mark made first if it is
    not there, as `superblock.new`, removed first if a crash left one,
    written whole, synced, renamed over `superblock`, and the directory
    synced; then the mark is removed. A making whose sync of the directory
    fails so leaves the mark, and the next open makes the file again. A new
    one holds generation 0 in copy 0, all its fields zero and of version 1,
    and zeros in copy 1.
- **Batch files** hold one batch each, at byte 512, in format 2 of the
  log's batches. The sector before it holds the persist record, a copy of
  the batch's header written once the batch is durable. A snapshot
  received from a peer is written to `received.part` in the snapshot
  directory until it is checked.
- **Segments of format 4** are the same log in files made ahead and written
  in place, in units of 4,096 to 65,536 bytes, with marks between batches.
  The store that writes them is in the repository; nothing uses it yet.

## Snapshots and views

A snapshot file is version 1 in 0.2 and in this version. The empty mark
`snap-<P>.unsynced`, which stands beside a snapshot whose name a crash may
undo, is new in this version; 0.2 does not look at it.

The payload of a partition's snapshot is version 2 in 0.2. This version
writes version 3 while the partition remembers an idempotency key with its
scope, which every command with a key leaves while `EngineConfig::idem_scope`
is on, as it is by default, and version 2 otherwise; it reads both, and
refuses a payload of any other version with the version it has and the
versions it reads. 0.2 refuses version 3 with "not a snapshot of this
version", which names neither version.

A record is version 1 in 0.2. This version writes version 2 for a command
with an idempotency key while `idem_scope` is on, and version 1 for every
other, and reads both. 0.2 never meets a record of version 2 in a log: such
records are only in segments of format 3, which it refuses first.

A view's journal is version 1 in 0.2 and version 2 in this version, which
starts each record on the write unit of the view's directory and holds the
unit in its header (D503). This version reads a journal of version 1, or of
version 2 on a smaller unit, and appends nothing to it: the first commit
moves the view to the next generation, a new base and a journal of version
2. An open with nothing committed leaves it as it was. From then on 0.2
cannot open the view; it names the journal's version.

A journal of version 2 holds copies among its records. An open that finds
the empty mark `view.open`, which every open makes and a clean stop
removes, writes a copy of the last record after the journal's end: the
record's header with the magic `ZRVC`, and a payload of the offset of the
record copied and then that record's payload (D514). The mark is new in
this version; 0.2 does not look at it, and never meets a copy, since it
refuses the journals that hold them.

A view's base is version 1 when a compaction is done in one step, in 0.2
and in this version, and version 2 when this version spreads a compaction
over several commits. 0.2 refuses a base of version 2, and names its
version.

## Blobs

A blob file is version 1 in 0.2 and in this version, with the same layout,
names and directories. This version adds staged blobs, kept in the store's
own directory under a name that carries their expiry, and two marks there:
how far each partition's log has had its blobs pinned (`ZRPN`), and the
latest time a sweep removed staged blobs before (`ZRSW`). 0.2 does not look
at any of them.

## Exports and sealed bytes

A JSON Lines file has no version. Its first line is a header that lists
each partition's last position delivered before the file, and every other
line is one committed record. In this version every line, the header
too, ends with the member `crc32c`, and the header and the last line of
each batch end with spaces before their line feed, as many as it takes for
the file to end on the write unit of its directory, 4 KiB at least (D504).
A reader takes such spaces as padding only in a file whose lines carry
checksums and only where the line ends on a multiple of 4 KiB. Files
without it, as 0.2 writes them, are read as they are, and when the sink
opens on one it begins the next file at once, rather than add to it. 0.2
reads its newest file's header at a start, so it refuses an export once
this version has opened it: "does not begin with a header this sink
wrote".

The sealed envelope is version 1 in both: the version byte, a key id, a
nonce, the ciphertext and a tag, with the version, the kind of item and the
key id as additional authenticated data.

## Tested against 0.2

`crates/zero-rs/tests/fixtures/0.2.0/` holds a data directory that zero-rs
0.2.0 wrote, with every store it can write: logs released from their start,
snapshots, map views with a compacted journal, blobs of one and of several
chunks, and a JSON Lines export. `crates/zero-rs/tests/upgrade_0_2.rs`
opens a copy with this version on every commit: it reads every record back,
checks every answer against what 0.2.0 answered, writes to it, and opens it
again. `make.sh` beside the fixtures builds 0.2.0 from its tag, offline,
and with `against` has it read three directories this version leaves: one
upgraded from the fixtures, the fixtures as this version leaves them when
it opens them and stops with nothing appended and no snapshot taken at the
stop, and one written from nothing. It reads each store on its own, and
then opens the directory with a runtime of 0.2.0. The nightly run
(`scripts/nightly.sh upgrade`) does this. What 0.2.0 does with each store
of a directory this version wrote to:

| Format | 0.2.0 on a directory this version wrote to |
|---|---|
| Partition count | reads it |
| Log segment of format 3 | refuses the log: "segment N has a damaged header" |
| A partition's snapshot, 2 | reads it, and it agrees |
| A partition's snapshot, 3 | refuses it: "not a snapshot of this version" |
| View journal, view base of version 1 | reads them, and they agree |
| Blob file | reads it, and it agrees |
| JSON Lines export | refuses it, its newest file being one this version began |

Opened and stopped that way, the fixtures are as 0.2.0 left them, byte
for byte, but for the runtime's lock file, `lock`, which this version adds
empty and 0.2.0 never reads, and for the export: this version adds its lock
file and begins a new file of it, with its header alone. 0.2.0 then opens the log, reads the
snapshots and the views, and its runtime answers every balance as before
(D294); it refuses the export, whose newest file is the one this version
began.

Not exercised: a view base of version 2, and the close record, since the
open of the log fails first. A record of version 2 cannot be reached: every
record this version writes lies in a segment of format 3, which 0.2
refuses.
