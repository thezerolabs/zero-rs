# Formats on disk

Every file zero-rs writes and reads back, with its version, the releases
that read and write it, and where its code is. "0.2" is zero-rs 0.2.0; "0.3.1"
is zero-rs 0.3.1 (the release that superseded 0.3.0); "This version" is the
current 0.4.x series (0.4.0 and the development branch after it). The layout of
each format is in the documentation of the code or subsystem guide named in its
row; this page does not repeat it. (In-flight wire, delta-sync, and shared-memory
handshake frame magics `ZRW1`, `ZRHI`, `ZRDS`, `ZRSHM001`, and `ZRSHMHS1` are
transport headers rather than durable files; see [WIRE.md](WIRE.md).)

## At a glance

| Format | Files | Version | 0.2 | 0.3.1 | This version | Code |
|---|---|---|---|---|---|---|
| Log segment | `NNNNNNNNNN.seg` | 1: `ZRWAL\0\0` and 1, batches `ZRB1` | writes, reads | reads, never writes | reads, never writes | `crates/wal/src/format.rs`, layout in `crates/wal/src/lib.rs` |
| Log segment | `NNNNNNNNNN.seg` | 2: batches `ZRB2` | refuses | reads, never writes | reads, never writes | as above |
| Log segment | `NNNNNNNNNN.seg` | 3: the log's secret in the header, batches `ZRB3` (`ZRB3seal`), sealed | refuses | reads, never writes | reads, never writes | as above |
| A replica's log segment | `<seq>.rseg` (`<seq>.rpool` while pooled) | 4: `ZRWAL\0\0` and 4, marks `ZRM4` (`ZRM4seal`) | none | writes, reads (`GroupConfig::with_segments`, D538) | writes, reads (`GroupConfig::with_segments`) | `crates/wal/src/format.rs` (`segments`), `crates/store/src/segments.rs` |
| Log segment | `NNNNNNNNNN.seg` (`NNNNNNNNNN.pool` while pooled) | 5: format 3 header with kind byte at offset 56 (`0` fresh `ZRB3`, `1` reused `ZRB5seal` / `ZRB5magc` at offset 44..48) | refuses | writes, reads | writes, reads | `crates/wal/src/format.rs`, layout in `crates/wal/src/lib.rs` |
| Close record | `closed` | 1: `ZRWALC\0` and 1 | writes, reads | writes, reads | writes, reads | `crates/wal/src/format.rs` |
| Copy of the log's end | `settle`, `settle.new` | 1: `ZRWALS\0` and 1 | none | writes, reads | writes, reads | `crates/wal/src/format.rs` |
| Log idle high-water mark | `idle` | 1: two-slot ping-pong `ZRWALI\0` and 1 (`ZRI1seal`), removed on clean close | none | none (ignores) | writes, reads (`writes_in_flight > 1`, D662) | `crates/wal/src/format.rs`, `crates/wal/src/wal.rs` |
| Log archive seal mark | `archived`, `archived.tmp` | 1: `ZRWALA\0` and 1 | none | none (ignores) | writes, reads (`Wal::archive_active_segment`) | `crates/wal/src/format.rs`, `crates/wal/src/wal.rs` |
| WORM sealed WAL segment | `c<cluster>-p<partition>/c<cluster>-p<partition>-<seq>.wseg` (legacy `NNNNNNNNNN.wseg`), `tmp-*.part` | 1: `ZRWS\0\0\0` and 1, trailer `ZRW$` (`SealedWalSegment`); unkeyed integrity checks guard against accidental corruption, not file-rewrite adversaries | none | writes, reads (library API) | writes, reads (library API) | `crates/wal/src/archive_hook.rs` |
| Causal WAL / delta frames | payload / stream frames | `ZREN` causal envelope; `ZRDB` / `ZRDR` delta-stream batch and record frames | none | writes, reads (library API) | writes, reads (library API) | `crates/wal/src/envelope.rs`, `crates/wal/src/delta_stream.rs` |
| Superblock | `superblock`, `superblock.1`, `superblock.new` | 4: `ZRSUP\0\0` and 4 (`ZRWV`, `ZRSS`, `ZRRF` carried records), one copy in each file; 1, 2 and 3 are refused | none | writes and reads 4 (`ZRWV` carried) | writes and reads 4 (`ZRWV`, `ZRSS`, `ZRRF`) | `crates/wal/src/superblock.rs`, layout in [The superblock, version 4](#the-superblock-version-4) |
| Superblock mark | `superblock.unsynced`, empty | none | none | writes, reads | writes, reads | `crates/wal/src/superblock.rs` |
| A replica's batch file | `<first>.batch` | the batch in format 2, after a sector that holds its persist record | none | writes, reads | writes, reads | `crates/store/src/batches.rs`, `crates/wal/src/batch.rs` |
| Snapshot file | `snap-<P>.snap`, `snap-<P>.tmp`, `received.part` | 1: `ZRSS` | writes, reads | writes, reads | writes, reads | `crates/store/src/snapshot.rs` |
| Snapshot mark | `snap-<P>.unsynced`, empty | none | none | writes, reads | writes, reads | `crates/store/src/snapshot.rs` |
| A partition's snapshot | the payload of a snapshot file | 2..=6: `ZRSNAP\0` and version (`2` base, `3` scoped idem, `4` tables, `5` incarnation boundaries, `6` read-only fence) | writes and reads 2, refuses 3+ | writes, reads 2..=5 | writes, reads 2..=6 | `crates/engine/src/part.rs` |
| Record | the payload of a log record | 1 and 2, its first byte; 2 for a command with an idempotency key and its scope | writes, reads 1 | writes, reads both | writes, reads both | `crates/core/src/record.rs` |
| View journal | `view-<G>.journal`, `view-<G>.journal.tmp` | 1: `ZRVJ`, records `ZRVR` | writes, reads | reads, never appends to | reads, never appends to | `crates/store/src/view.rs` |
| View journal | as above | 2: the write unit in the header, records on units, copies `ZRVC` | refuses | writes, reads | writes, reads | as above |
| View marks | `view.open`, `view.unsynced`, empty | none | none | writes, reads `view.open` | writes, reads both (`view.unsynced` added in D658) | `crates/store/src/view.rs` |
| View base | `view-<G>.base`, `view-<G>.base.tmp` | 1 and 2: `ZRVB` | writes and reads 1, refuses 2 | writes, reads both | writes, reads both | `crates/store/src/view.rs` |
| Disk view store (`DiskViewStore`) | `MANIFEST-<G>`, `CURRENT`, `<id>.run`, `<seq>.jseg`, `MARKS_CLEARED`, `DAMAGE`, `BACKUP`, `BACKUPS` | 1: manifest `ZRVM`, run `ZRVN` (blocks `ZRVK`), marks `ZRVC` / `ZRVD`, backup `ZRVB` / `ZRVI` | none | writes, reads | writes, reads (random `journal_secret` in D603) | `crates/store/src/dview/` |
| Disk view store (`StateBack`) | `cp-<boundary>.intent`, `cp-<boundary>.seal`, `<id>.run`, `<seq>.jseg`, `*.damage`, `MARKS_CLEARED`, `DAMAGE` | 1: `Intent::small` metadata `ZRVSMETA` (with `zero-rs-state` `ZRSS` / `ZRIN` / `ZRSL` / `ZRSF` / `ZRDM` files) | none | none | writes, reads (`D814`) | `crates/store/src/dview/state_back.rs` |
| Raw block store | raw block device / file | 1: super-table `ZRSTAB\0\0`, block frames `ZRBLK\0\0\0` | none | writes, reads (library API) | writes, reads (library API) | `crates/store/src/block/format.rs` |
| Table state store (`MemStore` / `DiskStore`) | `ZRMEMST1` snapshot section; `p<NNNN>/state/` listings, `<id>.run`, checkpoint, `standalone.jnl`, `incoming/` | 1: listing `ZRSS` (`ZRIN` intent, `ZRSL` seal, `ZRDV` device, `ZRDM` damage), run footer `ZRSF`, checkpoint `ZRDSKCP1`, standalone journal `ZRDJ`, transfer `ZRTP`, sealed block `ZRS2` | none | writes, reads (`DiskStore` single-node; `ZRTP` / `ZRS2` library APIs) | writes, reads (store-scoped cache in D637, table additions in D661, standalone journal `ZRDJ` in D734) | `crates/state/src/`, [STATE_STORE.md](STATE_STORE.md) |
| Partition archive | `manifest.zrm`, `manifest.tmp`, `mpage-<first>-<last>.zrm`, `seg-<lsn>.zra`, `.part` | 1 / 2: segments `ZRASEG01` + trailer `ZRAE`; manifest `ZRAMAN01` (v1 in 0.3.1, v2 paged with `ZRAMPG01` / `ZRAMPG01-CHAIN` in D650) | none | writes, reads v1 | writes, reads v1 and v2 | `crates/archive/src/format.rs`, [ARCHIVE.md](ARCHIVE.md) |
| Blob file | `<name>-<length>.blob` in `00` to `ff`; `write-<id>.tmp`, `incoming.tmp`, `.corrupt` | 1: `ZRBL` (and off-WAL library envelope `ZROB`) | writes, reads | writes, reads | writes, reads (quarantines `.corrupt` in D654) | `crates/blob/src/file.rs`, `crates/blob/src/off_wal.rs` |
| Off-WAL evictable cache pins | `pinned_blobs.bin`, `pinned_blobs.tmp` | 1: `ZROP` | none | none | writes, reads (library API) | `crates/blob/src/watermark.rs` |
| Staged blob | `staged-<expires>-<name>-<length>.blob` | a blob file, 1 | none | writes, reads | writes, reads | `crates/blob/src/file.rs` |
| Blob pin & sync marks | `pinned-<partition>.lsn` (`ZRPN`), `joined.mark` (`ZRJN`), `sync-<partition>.lsn` (`ZRSY`), `pins-<partition>.bin` (`ZRPK`) | 1: `ZRPN`, `ZRJN`, `ZRSY`, `ZRPK` | none | writes, reads | writes, reads | `crates/blob/src/file.rs`, `crates/blob/src/pins.rs` |
| Blob pin delta log | `pins-<partition>.log` (`ZRPL`), `pins-<partition>.log.tmp` | 1: `ZRPL`, batch frames `ZRPB` | none | none | writes, reads | `crates/blob/src/file.rs`, `crates/blob/src/pins.rs` |
| Sweep mark | `swept.time`, `swept.tmp` | 1: `ZRSW` | none | writes, reads | writes, reads | `crates/blob/src/file.rs` |
| Upload expiry mark | `expiry.time`, `expiry.tmp` | 1: `ZREX` | none | none | writes, reads | `crates/blob/src/file.rs` |
| Released blob mark | `released-<until>-<name>-<length>.mark`, empty | none | none | none | writes, reads | `crates/blob/src/file.rs` |
| JSON Lines export | `<name>-<number>.jsonl`, `<name>-<number>.jsonl.tmp`, `<name>.lock` | none; in 0.3.1+ every line ends with its `crc32c` | writes, reads its newest file's header; refuses an export 0.3.1+ has opened | reads both forms, writes lines with checksums | reads both forms, writes lines with checksums | `ext/sinks/src/jsonl.rs` |
| Sealed envelope & erasure files | sealed fact/reply/snapshot bytes; `ZRE1` erased fact (v1 45 B legacy, v2 81 B HMAC-SHA256 authenticated); Layer-2 `FLAG_HAS_SCOPE_MAC` (+32 B HMAC-SHA256); `ZRTB0001` key tombstones; `salts.zrs` / `salts.zrs.tmp` (`ZRSSALT1`); `pending_erasures.bin` (`ZRPE0001` / `ZRPEND01`); `erasure_gate.bin` (`ZREG0001` v1, `ZREG0002` v2) | envelopes 1, 2, and 3; `ZRE1`, `ZRTB0001`, `ZRSSALT1`, `ZRPE0001`, `ZREG0001` v1, `ZREG0002` v2 (adds `max_erasure_lsn`, `max_destroyed_lsn`) | writes and reads envelope 1, refuses 2 and 3 | reads 1 and 2, writes 2; `ZRE1` v1, `ZRTB0001`, `ZRPE0001` | reads 1 (within per-key/partition cut-offs), 2, and 3, writes 3; authenticated `ZRE1` v2 and `FLAG_HAS_SCOPE_MAC`; runtime `erasure_gate.bin` (reads `ZREG0001` and `ZREG0002`, writes `ZREG0002`, D656, D837) and durable per-record salt store `salts.zrs` (`ZRSSALT1`) | `ext/seal/src/`, `crates/engine/src/erasure.rs`, `crates/runtime/src/erasure.rs`, [ERASURE.md](ERASURE.md) |
| Partition count & rule | `partitions`, `partitions.tmp` | decimal count, optional `seed siphash-1-3 <32 hex>`, and optional `rule prefix <sep_hex> <fields>` | writes and reads the count; refuses extra lines as damage | writes, reads count, seed, and prefix rule | writes, reads count, seed, and prefix rule | `crates/runtime/src/storage.rs` |
| Run book | `runs`, `runs.tmp` | 1: `ZRUN` | none | writes, reads | writes, reads | `crates/runtime/src/storage.rs` |
| Learner move & fleet files | `learner.move`, `fleet.block`, `fleet.block.1`, `fleet.hints` | 1: `ZRMOVE\0\x01`, `ZRFLTB01`, `ZRFHNT01` | none | writes, reads (`fleet.*` library API) | writes, reads | `crates/runtime/src/group.rs`, `crates/runtime/src/fleet.rs`, [PLACEMENT.md](PLACEMENT.md) |
| Causal delta sync cursors | `delta_cursors.bin`, `delta_cursors.tmp` | 1: `ZRDSC001` | none | none | writes, reads | `crates/runtime/src/delta_sync.rs` |
| Runtime namespace migration envelopes | `NamespaceMigrating` snapshot/record payloads; `RuntimeNamespaceImage` export frames | 1: snapshot `ZRNS0001`, image `ZRNSIMG1`, fact `ZRNF`, reply `ZRNR` | none | none | writes, reads | `crates/runtime/src/ns_migration.rs` |
| Engine disk timer record payload | `timer:<fire_ms><id>` value envelope in `aux/p<NNNN>-timers-*` | 1: `ZRET0001` | none | none | writes, reads (falls back to raw `TimerRecord` payload when absent) | `crates/engine/src/timers.rs` |
| Storage lock | `lock`, empty | none: held by an exclusive lock (`flock`) while a runtime's threads run | none | makes, locks | makes, locks | `crates/runtime/src/storage.rs` |

Numbers in file names are decimal and padded with zeros: ten digits for a
log segment, twenty for a replica's segment, a batch's first position, a
snapshot's position, a view's generation, a write's number, a staged
blob's expiry and a released blob's time, ten for a partition in a pin
mark, and at least six for a JSON Lines file.

## Where the files are

A runtime that keeps its data in a directory (`DirStorage`) writes `partitions`
(with its optional routing seed and prefix rule lines), the run book `runs`
(`ZRUN`), and the empty file `lock` (held locked from start until the last
thread ends) at the top, plus `fleet.block` / `fleet.block.1` (`ZRFLTB01`) and
`fleet.hints` (`ZRFHNT01`) when fleet state is persisted, and gives
each partition a directory
`p<NNNN>`, the partition in four digits. In it, `log` holds the partition's
log segments, `closed`, `settle`, and `idle`; `snap` holds its snapshot files
(and `pending_erasures.bin` when offline/standby erasures are persisted);
`state` holds `DiskStore` listings, sorted runs, `checkpoint`, and `incoming/`
transfers when `disk_state` is enabled; and `erasure_gate.bin` (`ZREG0002`,
also reading `ZREG0001`) records durable cryptographic erasure progress. A partition
that is a replica of a replication group has `replica` too, which holds
`batches` (a file per batch) or `segments` (`.rseg` and pooled `.rpool` under
`GroupConfig::with_segments`), `meta` (the superblock and `learner.move` while
joining as a learner), and `snap` (the replica's snapshot files and
`received.part`) (D359). A view (`FileViewStore` or `DiskViewStore`), a
partition archive (`manifest.zrm`, `mpage-*.zrm`, `seg-*.zra`), a blob store,
and a JSON Lines sink each write in the directory they are given.

## The log

The log of a partition is a directory of segments, each made at its full
size, filled with zeros, before it is written. Every segment starts with a
64-byte header, whose bytes 0 to 8 are `ZRWAL\0\0` and the segment's format,
and whose CRC-32C is in bytes 60 to 64 in every format so far; every batch
links to its predecessor via SipHash-2-4 under the fixed 16-byte public key
`ZRCHAIN2ZRCHAIN2` (`crates/base/src/chain.rs`).

- **Format 1** is what 0.2 writes.
- **Format 2** was written by builds after 0.2 and before format 3, and
  never by a release. The batches a replica keeps, a file each, are of
  format 2 still.
- **Format 3** was written by builds after format 2 and before format 5, and
  never by a release. Each batch is padded with
  zeros to the write unit of the log's files, on every path, so that the
  next batch starts on a unit (D501, D502); the padding's length is in the
  batch header (D401). Padding that is not zero is damage, except in the last
  batch of the log, which an open keeps and whose padding it writes as
  zeros (D512).
- **Format 4** is the format of a replica's log in segments (`SegmentStore`,
  enabled via `GroupConfig::with_segments`, D538), in files named
  `<seq:020>.rseg` with marks `ZRM4` (`ZRM4seal`). Released format-4 segments
  kept for reuse (`DEFAULT_REPLICA_REUSE_SEGMENTS = 4`) are pooled as
  `<seq:020>.rpool`.
- **Format 5** is what this version writes. Its 64-byte segment header keeps
  format 3's layout with format version 5 in byte 7, a segment kind byte at
  byte 56 (`0` for a zero-filled segment, `1` for a segment renamed in from
  the release pool), and reserved zero bytes in `57..60`. Kind 0 uses format
  3's batch headers (`ZRB3` at `0..4`, seal under `secret || ZRB3seal` at
  `44..48`) and zero-after-tail rules. Kind 1 puts the low 32 bits of the
  SipHash-2-4 seal (under `secret || ZRB5seal`, covering segment sequence
  number and bytes `4..48`) at `0..4` and the non-zero per-segment batch
  magic (from `secret || ZRB5magc` over the segment sequence number) at
  `44..48`; bytes after its last batch may belong to an earlier life of the
  segment rather than zeros. Released format-5 segments kept for reuse are
  renamed to `NNNNNNNNNN.pool`.

Every batch header of formats 1 to 3 begins with `ZRB` and the digit of its
format (and format 5 kind 0 uses `ZRB3`), as every segment header begins with
`ZRWAL\0\0`.
Where a batch or a segment starts on the write unit, in formats 1 to 3 and
format 5 kind 0, this version takes bytes that begin otherwise, and that do not
pass their checksum with the magic put back, for noise that a crash left in the
batch being written, and cuts the log there (D510).

This version reads segments of formats 1, 2, 3 and 5, each by the rules of its
format, and writes only format 5: the first append to a log whose last
segment is of an earlier format starts a segment of format 5 (D293, D294).
Earlier formats (1, 2 and 3) are never pooled for reuse.
A `.seg` file of format 4, or of any other format it does not know, whose
header's checksum holds, is reported with the format found and the formats
this version reads, and left as it is.

A segment of format 3 or 5 whose batches end off the unit, as those of builds
before every batch was padded do on paths without direct writes, takes no
more batches: the next opens a new segment (D402). So no append goes into a
unit that holds a batch written before it, in a log of any age.

0.2 reads format 1 only. It refuses a segment of format 2, 3 or 5 as one with
a damaged header, so from the first such segment on it cannot open the log.
A segment of any of them that holds nothing but its header followed by zeros
it takes, one time in 256, for a segment never written, as it would a header
of format 1 cut short; a reused kind-1 segment holds an earlier life after its
header and is always refused by 0.2.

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
- **"segment N is of format F, and this build reads formats 1, 2, 3 and 5".**
  A later build wrote the segment. Open the log with a build that reads that
  format.

## A replica

What a replica keeps is new in this version, and 0.2 neither reads nor
writes any of it (D317).

- **The superblock** is two files in `meta`, `superblock` and
  `superblock.1`, each one copy in version 4: the copies of even
  generations in the first, of odd ones in the second. A write that changes
  anything but the commit point goes to both in turn, the older first, each
  synced before the next. Every write makes the mark, the empty file
  `superblock.unsynced`, first, and removes it after its last sync; neither
  change to the directory is synced (D516). A file is made anew as
  `superblock.new`, synced, and renamed over its name. Its layout and its
  rules are below.
- **Batch files** hold one batch each, at byte 512, in format 2 of the
  log's batches. The sector before it holds the persist record, a copy of
  the batch's header written once the batch is durable. A snapshot
  received from a peer is written to `received.part` in the snapshot
  directory until it is checked.
- **Segments of format 4** (`GroupConfig::with_segments`, D538) store the same
  replica log in preallocated `<seq:020>.rseg` files written in place in units
  of 4,096 to 65,536 bytes, with `ZRM4` marks between batches and released
  segments pooled for reuse as `<seq:020>.rpool`.

### The superblock, version 4

Its layout is given here as well as in its code, since a field keeps its
place for good once a release writes it. A copy is three blocks of 4,096
bytes, and every integer is little-endian. Each file is one copy rounded
up with zeros to the write unit of its directory (`Dir::write_unit`, a
power of two of at most 65,536 bytes): 12,288 bytes for a unit of up to
4,096, and 16,384, 32,768 or 65,536 bytes for a larger one. Every write
writes every byte of a file, so the table says when a field's value
changes; every other write writes the value held. "A pair" is a write to
both copies in turn, the older first, each synced before the next; "one
copy" is a write of the commit point alone, to the older copy, made only
while the other copy is whole and holds every other field as held, and
the replica is not recovering. The value comes from the wal
(`crates/wal`), the replica (`crates/cluster`), the store (`crates/store`)
or the group code (`crates/cluster`, through the area given to
`begin_write`).

| Bytes | Size | Content | Its value changes | From | This version, when it is not as here |
|---|---|---|---|---|---|
| 0..8 | 8 | magic `ZRSUP\0\0`, version 4 at byte 7 | never | wal | refuses another version (below) |
| 8..16 | u64 | generation: even in `superblock`, odd in `superblock.1` | at every write: one more than the last; none follows `u64::MAX` (D473) | wal | |
| 16..24 | u64 | cluster | at the format, or at the first write after the superblock is made again | replica | |
| 24..28 | u32 | partition | as the cluster | replica | |
| 28 | u8 | the store: 0 batch files, 1 segments | by a pair: at the format, and at the next write after the store moves; 0 when made again, 1 when made again holding the secret of a log in segments (D629). A start takes the store from a copy above generation 0 only; at generation 0, from the log's file names | store | refuses the start above 1 |
| 29, bit 0 | bit | recovering: the replica lost what it knew of its views and has not caught up | by a pair: set at a start that does not trust the superblock, written by a pair with every write while set, cleared by the write that takes a view as the log view | replica | |
| 29, bit 1 | bit | `exposed`: the replica acknowledged from memory (`MemoryAcks::On`) | by a pair: set together with `q_rec > 0` before the first acknowledgement from memory; cleared (with `q_rec = 0`) when clean, at clean shutdown, by an adopting write, or with a new incarnation | replica | refuses the start when `exposed != (q_rec != 0)` |
| 29, bits 2..8 | 6 bits | zero | never | | refuses the start when set |
| 30 | u8 | `q_rec`: the smallest quorum acknowledged under while `exposed` | by a pair: set non-zero with `exposed`, lowered before the first acknowledgement under a smaller quorum, `0` when `exposed` is `false` | replica | refuses the start when `(q_rec != 0) != exposed` |
| 31 | u8 | zero | never | | refuses the start when not 0 |
| 32..40 | u64 | the log view | by a pair, at a new log view, and when `recovering` is set | replica | |
| 40..48 | u64 | the highest view voted in | by a pair, at a vote, and when `recovering` is set | replica | |
| 48..56 | u64 | the highest position known to be committed | by one copy when nothing else changes; otherwise with the pair | replica | |
| 56..64 | u64 | the chain hash at that position | with 48..56 | replica | |
| 64..72 | u64 | the last position released, 0 when none | by a pair, at a release and at a snapshot installed | replica | |
| 72..80 | u64 | the chain hash at that position, 0 when none | with 64..72 | replica | |
| 80..84 | u32 | L, the length of the group area: 0 to 8,192 | by a pair given a group area | wal | refuses the start above 8,192; `open` refuses it above 0 |
| 84..88 | u32 | `incarnation` | by every pair that sets the log view (new primary, backup taking a view, or recovery): the incarnation of the replica's own log at its head, which decreases if a truncate cut an incarnation entry. Recorded for operators and older builds; replicas derive the authoritative incarnation from their log and base snapshot list | replica | accepted (`0` or non-zero) |
| 88..96 | u64 | `incarnation_at`: when `incarnation` was decided, in milliseconds since the Unix epoch by the wall clock; `0` when `incarnation == 0` | written with `incarnation` in the same pair (`0` whenever `incarnation == 0`); never read back to decide | replica | refuses the start when `incarnation == 0` and `incarnation_at != 0` |
| 96..2048 | 1,952 | the rest of the area that must be understood: zero, no field yet | never yet | | refuses the start when a byte is set |
| 2048..2060 | 12 | the wire versions of the replica's group: magic `ZRWV`, the lowest version it takes (`u16`), the version it sends (`u16`), and a CRC-32C of those 8 bytes; zero when none is recorded, which means 1 and 1 | by a pair, at a step of a rolling upgrade (`Superblock::write_wire_versions`, from `crates/cluster`) | replica | carries it unchanged |
| 2060..2192 | 132 | zero, no field yet | never yet | | carries it unchanged |
| 2192..2208 | 16 | the secret of a replica's log in segments: magic `ZRSS`, the secret (`u64`), and a CRC-32C of those 12 bytes; zero when none is recorded | once, at the first start of a replica whose log in segments holds nothing yet, before its first segment is written: by a pair into a superblock that is trusted (D602); into one that is not, or none, as on a replica started without a format, by making it again at generation 0 with the record, so that a start still does not trust it (D629); and the same ways at a start that reads the secret from a segment header and finds none recorded, as after the superblock was made again under a written log or on a log 0.3.1 wrote (D629) | group code | carries it unchanged; a build without it reads the secret from the segment headers alone |
| 2208..2352 | 144 | the give-up record (below) | placed; no code writes it yet. By the pair of a view change in which the replica gives up its view for a reason the store gives | replica, for the store | carries it unchanged |
| 2352..2376 | 24 | the read-only write fence: magic `ZRRF`, flags (`u8`, bit 0 = `fenced`, bits 1..8 zero), 7 zero bytes, `current_epoch` (`u64` LE), and a CRC-32C of those 20 bytes (`u32` LE); all-zeros when unfenced at epoch 0 and no `ZRRF` record has been written yet | by a pair whenever a committed `SYSTEM_KIND_READ_ONLY_FENCE` (`254`) transition or peer snapshot install changes `(current_epoch, fenced)` (`SuperblockState::read_only_fence`) | replica | carries it unchanged |
| 2376..4092 | 1,716 | the rest of the carried area: zero, no field yet | never yet | | carries it unchanged |
| 4092..4096 | u32 | CRC-32C of 0..4092 and then 4096 to the end of the file | at every write | wal | |
| 4096..4096+L | L | the group area, which the wal does not read | by a pair given one | group code | `open` refuses it; `open_with_area` hands it up whole |
| 4096+L..the end of the file | 8,192 − L, and the zeros to the end of the file | zero | never | wal | refuses the start when a byte is set |

The give-up record: 2208..2216 the view of the newest batch in the
replica's log when it last gave up its view for being behind, 0 for never;
2216..2224 the view in which it last gave up for damage, 0 for never; 2224
the number of ids used in the list, 0 to 15; 2225 flags, bit 0 when more
damaged files were given up for than the list holds, the other bits 0;
2226..2232 zero; 2232..2352 the list, 15 u64 ids of the damaged files
given up for. It was placed at 2048..2192 before, over the place the wire
versions took first in the code; since no code writes it, no superblock
holds it there, and it takes the next free place (D631). No two records
the code writes overlap: the wire versions at 2048..2060, the secret at
2192..2208, and the read-only fence at 2352..2376.

**Whole.** A copy is whole when its file is one of those four lengths, its
magic says version 4, its CRC matches and its generation is of its file's
parity. An open reads both files and takes the whole copy of the highest
generation, `t`, and never writes over it: a write over it cut short by a
crash could leave the only copy of the newest generation as noise. A
`superblock.new` that a crash or a failure left is removed first.

- With no mark beside the files, every copy written since the last crash
  was synced, and every file made since then ended in a good sync of the
  directory. The open makes and removes an empty `superblock.new`, so that
  a directory that refuses an empty file, which every write makes as its
  mark, is found at the start, and syncs the directory and the file of the
  copy taken. When the other copy is not whole, or does not hold all that
  the copy taken holds but the commit point and its hash (every field a
  replica relies on, the store's byte, the group area and the carried
  area), the open writes the copy taken's state at `t + 1` over the other
  file, under a mark of its own made in place of the empty file; otherwise
  it writes nothing.
- With the mark, a write began and its last sync did not succeed: the copy
  it wrote may be in the cache and not on the disk, and after a sync of the
  directory that failed, so may the name of a file. The open writes over
  neither file. It makes the file of the copy taken anew, holding the bytes
  read, then the other anew, holding the copy taken's state at `t + 1`,
  each as `superblock.new`, synced, renamed over its name and the directory
  synced, and then removes the mark. On a disk with no room for that, the
  open is refused with the error of a full disk, naming the superblock, and
  the mark is left: it never gives out a copy the disk may not hold.
- At generation 0, and when the next generation would pass the last, the
  open writes nothing at `t + 1`: a superblock made again stays at
  generation 0, and the first write from generation 0 makes `superblock.1`
  anew even when a file of that name holding no whole copy is already
  there, so that a name left in doubt by a failed directory sync is synced
  before `superblock` is written over. No open writes a file for its length
  alone: a file of another of the four lengths, as a directory of another
  write unit left it, is made anew at the directory's length by the next
  write to it.
- With `superblock` missing and no whole copy in `superblock.1`, the open
  makes a new superblock at generation 0, all its fields zero: with the
  mark made first, as `superblock.new`, synced, renamed, the directory
  synced, then the mark removed. A making whose sync of the directory
  fails leaves the mark, and the next open makes the files again. When no
  copy is whole and `superblock` is there, the open fails and writes
  nothing (D300); the replica then recovers from its peers.
- An open in a directory that refuses an empty file is refused with an
  error that names the superblock, and writes nothing.

**Later fields.** A later field takes the next free offset of one of the
two areas, aligned to 8 bytes, and keeps it. Its value 0 means what a build
without it does. A field goes in the carried area, 2048..4092, only if a
build that ignores it stays safe and it stays true when carried unchanged
while the other fields move on; a build carries the bytes of that area it
does not know into every write. Any other field goes in the area that must
be understood, 88..2048, and a build refuses the start when a byte it does
not know is set there. Every change of a field of either area is a pair.

**Refused.** Both files are read before anything is written, and the open
fails with an error of kind `Unsupported`, writing nothing and leaving
both files as they are, when either holds:

- a whole copy with something this version does not understand, as the
  last column says;
- a copy of a later version: magic `ZRSUP\0\0`, a version byte above 4, and
  a CRC at 4092 that matches every other byte of a file whose length is a
  multiple of 4,096. Run a build that reads it;
- in `superblock`, a copy of formats 1, 2 or 3, which development builds
  before this one wrote, in any layout they had: a copy of 512 bytes at the
  start of the file or at half its length, the file 1,024 bytes long or
  two write units of 512 to 65,536 bytes. Remove the replica's directory,
  then start the replica without `new_group`, so that it recovers from its
  peers.

**What stays in every later version**, so that any build tells a version it
does not read from damage: the two names, one copy in each; a file length
that is a multiple of 4,096; the magic at 0..8 and the version at byte 7;
the generation at 8..16 and its parity; the CRC at 4092..4096 over every
other byte of the file; and the two areas for later fields, with their
bounds and rules. A later version may change anything else.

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
records are only in segments of format 3 or 5, which it refuses first.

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

A store that stages also keeps a time no earlier than the expiry of any
upload it has answered (`ZREX`), or `2^64 - 1` once a fact may name one of
its blobs with no recorded pin, and an empty mark for each blob an erasure
released, whose name carries the time it is held until. A store that 0.3.1
wrote has neither; this version takes one without `expiry.time` that holds
blobs as one whose blobs no erasure removes, and writes nothing for it.
0.3.1 ignores both.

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

The sealed envelope is version 1 in 0.2, version 2 in 0.3.1, and version 3
in 0.4.1+, all with the same 17-byte header and 16-byte authentication tag
(`33` bytes overhead: the version byte, a big-endian `u32` key id, a 12-byte
nonce, the ciphertext and a tag):

- **Version 1** (`0.2`) authenticates the version byte, the kind of item
  (`Fact`, `Reply` or `Snapshot`), and the key id as additional authenticated
  data.
- **Version 2** (`0.3.1`) binds each item to its storage context via canonical
  little-endian additional authenticated data: the ASCII domain tag
  (`zr-seal-fact-v2`, `zr-seal-reply-v2` or `zr-seal-snap-v2`), the `key_id`
  (`u32`), `partition` (`u32`), `lsn` (`u64`), and — for facts and replies —
  `key_len` (`u32`) followed by the routing key bytes (see
  [ERASURE.md](ERASURE.md)). Moving a version-2 fact, reply or snapshot to
  another partition, position, domain or routing key fails authentication.
- **Version 3** (`0.4.1+`, D830) extends version-2 context binding inside each
  record: `zr-seal-fact-v3` appends `fact_index` (`u32`) and `fact_count`
  (`u32`) before `key_len`, requiring `fact_index < fact_count`, so repeating,
  reordering, or dropping a sealed fact inside a record fails authentication.
  Replies and snapshots use `zr-seal-reply-v3` and `zr-seal-snap-v3`.

This version writes version 3 by default and reads versions 3, 2, and 1
(preserving upgrades from 0.2 and 0.3.1 data directories). `KeyRing` supports
per-key/per-partition version-1 LSN cut-offs (`set_v1_cutoff`) and strict mode
(`new_strict` / `forbid_v1` / `forbid_key_v1`, `Sealed::seeded_by_os_strict`,
D833) so upgraded keys stop accepting pasted version-1 items above the upgrade
point. 0.2 reads version 1 only and 0.3.1 reads versions 1 and 2 only.

For multi-scope Layer-2 sealed records (`ext/seal/src/multi_scope.rs`, D831),
every newly sealed record sets `FLAG_HAS_SCOPE_MAC` (`0x02`) and appends a
32-byte HMAC-SHA256 tag under a per-`(namespace, scope, generation, alg)`
`record_mac_key` verified before consulting the salt store or withholding
state, and erased-record markers use `ZRE1` version 2 (`81` bytes: magic,
version `2`, `namespace_id`, `key_scope`, `key_gen`, `record_id`, and 32-byte
HMAC-SHA256); legacy unauthenticated 45-byte `ZRE1` version-1 markers are
rejected with an authentication error.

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
| Log segment of format 3 or 5 | refuses the log: "segment N has a damaged header" |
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
record this version writes lies in a segment of format 5, which 0.2
refuses.
