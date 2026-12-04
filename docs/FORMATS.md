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
| Superblock | `superblock`, `superblock.1`, `superblock.new` | 4: `ZRSUP\0\0` and 4; 1, 2 and 3 are refused | none | writes and reads 4 | `crates/wal/src/superblock.rs`, layout below |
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

- **The superblock** is two files, `superblock` and `superblock.1`, each
  one copy of 12,288 bytes in version 4: the copies of even generations
  in the first, of odd ones in the second. A write that changes anything
  but the commit point goes to both in turn, each synced before the next.
  `superblock` is made as `superblock.new` and renamed once it is durable.
  Its layout and its rules are below.
- **Batch files** hold one batch each, at byte 512, in format 2 of the
  log's batches. The sector before it holds the persist record, a copy of
  the batch's header written once the batch is durable. A snapshot
  received from a peer is written to `received.part` in the snapshot
  directory until it is checked.
- **Segments of format 4** are the same log in files made ahead and written
  in place, in units of 4,096 to 65,536 bytes, with marks between batches.
  The store that writes them is in the repository; nothing uses it yet.

### The superblock, version 4

Its layout is given here as well as in its code, since a field keeps its
place for good once a release writes it. A copy is three blocks of 4,096
bytes, and every integer is little-endian. Every write writes every byte
of a copy, so the table says when a field's value changes; every other
write writes the value held. "A pair" is a write to both copies in turn,
the older first, each synced before the next; "one copy" is a write of the
commit point alone, to the older copy. The value comes from the wal
(`crates/wal`), the replica (`crates/cluster`), the store (`crates/store`)
or the group code (`crates/cluster`, through the area given to
`begin_write`).

| Bytes | Size | Content | Its value changes | From | This version, when it is not as here |
|---|---|---|---|---|---|
| 0..8 | 8 | magic `ZRSUP\0\0`, version 4 at byte 7 | never | wal | refuses another version (below) |
| 8..16 | u64 | generation: even in `superblock`, odd in `superblock.1` | at every write: one more than the last | wal | |
| 16..24 | u64 | cluster | at the format, or at the first write after the superblock is made again | replica | |
| 24..28 | u32 | partition | as the cluster | replica | |
| 28 | u8 | the store: 0 batch files, 1 segments | by a pair: at the format, and at the next write after the store moves; 0 when made again | store | refuses the start above 1 |
| 29, bit 0 | bit | recovering: the replica lost what it knew of its views and has not caught up | by a pair: set at a start that does not trust the superblock, written with every write while set, cleared by the write that takes a view as the log view | replica | |
| 29, bit 1 | bit | `exposed`: the replica acknowledged from memory | placed; no code writes it yet. By a pair: set before the first acknowledgement from memory; cleared when clean, by the last write of a clean shutdown, by an adopting write, or with a new incarnation | replica | refuses the start when set |
| 29, bits 2..8 | 6 bits | zero | never | | refuses the start when set |
| 30 | u8 | `q_rec`: the smallest quorum acknowledged under while `exposed` | placed; no code writes it yet. By a pair: set with `exposed`, lowered before the first acknowledgement under a smaller quorum, 0 when `exposed` is cleared | replica | refuses the start when not 0 |
| 31 | u8 | zero | never | | refuses the start when not 0 |
| 32..40 | u64 | the log view | by a pair, at a new log view, and when `recovering` is set | replica | |
| 40..48 | u64 | the highest view voted in | by a pair, at a vote, and when `recovering` is set | replica | |
| 48..56 | u64 | the highest position known to be committed | by one copy when nothing else changes; otherwise with the pair | replica | |
| 56..64 | u64 | the chain hash at that position | with 48..56 | replica | |
| 64..72 | u64 | the last position released, 0 when none | by a pair, at a release and at a snapshot installed | replica | |
| 72..80 | u64 | the chain hash at that position, 0 when none | with 64..72 | replica | |
| 80..84 | u32 | L, the length of the group area: 0 to 8,192 | by a pair given a group area | wal | refuses the start above 8,192; `open` refuses it above 0 |
| 84..88 | u32 | `incarnation` | placed; no code writes it yet. By every pair that sets the log view, whoever writes it (a new primary, a backup that takes the view, a replica that recovers): the incarnation of the replica's own log at its head, which goes down when a truncate cut an incarnation entry. A record for the operator and for builds without the code: the replica never reads it back to decide | replica | refuses the start when not 0 |
| 88..96 | u64 | `incarnation_at`: when the incarnation was decided, in milliseconds since the Unix epoch by the wall clock; 0 = never | placed; no code writes it yet. With `incarnation`, in the same pair: the decision time of the log's incarnation at its head. Never read back to decide. It is the decision time of `incarnation` (84..88), written with it as one pair. Carried unchanged while `incarnation` moves on, it would be stale, and fields written as one pair belong in one area class | replica | refuses the start when not 0 |
| 96..2048 | 1,952 | the rest of the area that must be understood: zero, no field yet | never yet | | refuses the start when a byte is set |
| 2048..2192 | 144 | the give-up record (below) | placed; no code writes it yet. By the pair of a view change in which the replica gives up its view for a reason the store gives | replica, for the store | carries it unchanged |
| 2192..4092 | 1,900 | the rest of the carried area: zero, no field yet | never yet | | carries it unchanged |
| 4092..4096 | u32 | CRC-32C of 0..4092 and then 4096..12,288 | at every write | wal | |
| 4096..4096+L | L | the group area, which the wal does not read | by a pair given one | group code | `open` refuses it; `open_with_area` hands it up whole |
| 4096+L..12,288 | 8,192 − L | zero | never | wal | refuses the start when a byte is set |

The give-up record: 2048..2056 the view of the newest batch in the
replica's log when it last gave up its view for being behind, 0 for never;
2056..2064 the view in which it last gave up for damage, 0 for never; 2064
the number of ids used in the list, 0 to 15; 2065 flags, bit 0 when more
damaged files were given up for than the list holds, the other bits 0;
2066..2072 zero; 2072..2192 the list, 15 u64 ids of the damaged files
given up for.

**Whole.** A copy is whole when its file is 12,288 bytes long, its magic
says version 4, its CRC matches and its generation is of its file's
parity. An open reads both files, takes the whole copy of the highest
generation, syncs the directory, so that a name a write made is not
forgotten at a crash, and writes the copy to both files before it returns.
At generation 0, and when the next generation would pass the last, the
open writes nothing: a superblock made again stays at generation 0. With
`superblock` missing and no whole copy in the twin, the open makes a new
superblock at generation 0. When no copy is whole and `superblock` is
there, the open fails and writes nothing; the replica then recovers from
its peers.

**Later fields.** A later field takes the next free offset of one of the
two areas, aligned to 8 bytes, and keeps it. Its value 0 means what a build
without it does. A field goes in the carried area, 2048..4092, only if a
build that ignores it stays safe and it stays true when carried unchanged
while the other fields move on; a build carries the bytes of that area it
does not know into every write. Any other field goes in the area that must
be understood, 88..2048, and a build refuses the start when a byte it does
not know is set there. Every change of a field of either area is a pair.

**Refused.** Both files are read before anything is written, and the open
fails with an error of kind `Unsupported`, writing nothing, when either
holds:
- a whole copy with something this version does not understand, as the
  last column says;
- a copy of a later version: magic `ZRSUP\0\0`, a version byte above 4, and
  a CRC at 4092 that matches every other byte of a file whose length is a
  multiple of 4,096. Run a build that reads it;
- a `superblock` of 1,024 bytes holding a copy of version 1, 2 or 3, which
  development builds before this one wrote. Remove the replica's
  directory, then start the replica without `new_group`, so that it
  recovers from its peers.

**What stays in every later version**, so that any build tells a version it
does not read from damage: the two names, one copy in each; a file length
that is a multiple of 4,096; the magic at 0..8 and the version at byte 7;
the generation at 8..16 and its parity; the CRC at 4092..4096 over every
other byte of the file; and the two areas for later fields, with their
bounds and rules. A later version may change anything else.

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
