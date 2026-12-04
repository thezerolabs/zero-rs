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
| Superblock | `superblock`, `superblock.new` | 1, 2 and 3: `ZRSUP\0\0` and the version | none | writes, reads | `crates/wal/src/superblock.rs` |
| A replica's batch file | `<first>.batch` | the batch in format 2, after a sector that holds its persist record | none | writes, reads | `crates/store/src/batches.rs`, `crates/wal/src/batch.rs` |
| Snapshot file | `snap-<P>.snap`, `snap-<P>.tmp` | 1: `ZRSS` | writes, reads | writes, reads | `crates/store/src/snapshot.rs` |
| Snapshot mark | `snap-<P>.unsynced`, empty | none | none | writes, reads | `crates/store/src/snapshot.rs` |
| A partition's snapshot | the payload of a snapshot file | 2: `ZRSNAP\0` and 2 | writes, reads | writes, reads | `crates/engine/src/part.rs` |
| Record | the payload of a log record | 1, its first byte | writes, reads | writes, reads | `crates/core/src/record.rs` |
| View journal | `view-<G>.journal`, `view-<G>.journal.tmp` | 1: `ZRVJ`, records `ZRVR` | writes, reads | writes, reads | `crates/store/src/view.rs` |
| View base | `view-<G>.base`, `view-<G>.base.tmp` | 1 and 2: `ZRVB` | writes and reads 1, refuses 2 | writes, reads both | `crates/store/src/view.rs` |
| Blob file | `<name>-<length>.blob` in `00` to `ff`; `write-<id>.tmp`, `incoming.tmp` | 1: `ZRBL` | writes, reads | writes, reads | `crates/blob/src/file.rs` |
| Staged blob | `staged-<expires>-<name>-<length>.blob` | a blob file, 1 | none | writes, reads | `crates/blob/src/file.rs` |
| Pin mark | `pinned-<partition>.lsn`, `pinned-<partition>.tmp` | 1: `ZRPN` | none | writes, reads | `crates/blob/src/file.rs` |
| Sweep mark | `swept.time`, `swept.tmp` | 1: `ZRSW` | none | writes, reads | `crates/blob/src/file.rs` |
| JSON Lines export | `<name>-<number>.jsonl`, `<name>-<number>.jsonl.tmp` | none | writes, reads its newest file's header | the same | `ext/sinks/src/jsonl.rs` |
| Sealed envelope | the sealed bytes of a fact, a reply or a snapshot | 1, its first byte | writes, reads | writes, reads | `ext/seal/src/envelope.rs` |
| Partition count | `partitions`, `partitions.tmp` | none: the count in decimal and a line feed | writes, reads | writes, reads | `crates/runtime/src/storage.rs` |

Numbers in file names are decimal and padded with zeros: ten digits for a
log segment, twenty for a replica's segment, a batch's first position, a
snapshot's position, a view's generation, a write's number and a staged
blob's expiry, ten for a partition in a pin mark, and at least six for a
JSON Lines file.

## Where the files are

A runtime that keeps its data in a directory (`DirStorage`) writes the
partition count at the top, and gives each partition a directory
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
- **Format 3** is what this version writes.
- **Format 4** is the format of a replica's log in segments, in files
  named `.rseg`. The store that writes it is in this version; nothing
  uses that store yet.

This version reads segments of formats 1, 2 and 3, each by the rules of its
format, and writes only format 3: the first append to a log whose last
segment is of an earlier format starts a segment of format 3 (D293, D294).
A `.seg` file of format 4, or of any other format it does not know, whose
header's checksum holds, is reported with the format found and the formats
this version reads, and left as it is.

0.2 reads format 1 only. It refuses a segment of format 2 or 3 as one with
a damaged header, so from the first such segment on it cannot open the log.
A segment of either that holds nothing but its header it takes, one time in
256, for a segment never written, as it would a header of format 1 cut
short.

A segment's header says how large the segment is, and the log fills each
segment to that size. Every new segment is made at the size the log is
opened with. The largest batch is what a segment of that size holds, and
segments of different sizes live in one log.

The close record `closed` is written by a close in order and removed by the
next open, before its first append. This version empties the record and
syncs it before it removes it, so that a removal a failed sync of the
directory loses brings back no record. Its layout is the same in 0.2 and in
this version, whatever the format of the segments (D201, D295). In this
version it also marks how far the log reached: everything up to its last
position was durable when it was written, so a log whose segments end below
it is refused, where 0.2 opens it short.

## What an open refuses, and what to do

Three refusals of this version come from files that a person, an earlier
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
- **"segment N is of format F, and this build reads formats 1, 2 and 3".**
  A later build wrote the segment. Open the log with a build that reads that
  format.

## A replica

What a replica keeps is new in this version, and 0.2 neither reads nor
writes any of it (D317).

- **The superblock** is a file of two copies of 512 bytes, written in
  turn. It is made as `superblock.new` and renamed once it is durable. A
  copy is of version 1 while the replica's log has never been released, 2
  once it has, and 3 while the replica recovers. This version reads all
  three; a copy of another version is taken for one a crash tore, as a
  copy whose checksum fails is.
- **Batch files** hold one batch each, at byte 512, in format 2 of the
  log's batches. The sector before it holds the persist record, a copy of
  the batch's header written once the batch is durable. The record takes
  two other forms, each a sector of four bytes, the batch's first position
  in 8 bytes, little-endian, and zeros, whole only in the file named by
  that position (D498 to D500):
  - `ZRRM`, a batch removed. A removal or a truncation writes it, and
    zeros over the batch's header, in one write, and syncs the file before
    the file's name goes. A start takes out a file so marked wherever it
    lies.
  - `ZRKP`, a file kept. A start writes it over a record of zeros when it
    keeps the file as a batch it cannot read, because a file not marked
    follows it, and every later start keeps the file wherever it lies.

  A start reports only what it has made durable, so two starts in a row
  find the same log, or the first fails: a file it takes out it marks
  again and syncs first, it syncs the directory after every name that
  goes, and if any call fails it reports nothing. One case is not covered
  yet: a batch whose write a failed sync may have lost, which a start
  finds whole in the machine's cache and reports (D499). A snapshot
  received from a peer is written to `received.part` in the snapshot
  directory until it is checked.
- **Segments of format 4** are the same log in files made ahead and written
  in place, in units of 4,096 to 65,536 bytes, with marks between batches.
  The store that writes them is in the repository; nothing uses it yet.

## Snapshots and views

A snapshot file is version 1 in 0.2 and in this version. The empty mark
`snap-<P>.unsynced`, which stands beside a snapshot whose name a crash may
undo, is new in this version; 0.2 does not look at it. The payload of a
partition's snapshot is version 2 in both, and only version 2 is read.

A view's journal is version 1 in both. A view's base is version 1 when a
compaction is done in one step, in 0.2 and in this version, and version 2
when this version spreads a compaction over several commits. 0.2 refuses a
base of version 2, and names its version.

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
line is one committed record. It is the same in 0.2 and in this version.

The sealed envelope is version 1 in both: the version byte, a key id, a
nonce, the ciphertext and a tag, with the version, the kind of item and the
key id as additional authenticated data.
