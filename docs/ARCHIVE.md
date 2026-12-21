# Hash-chained immutable partition archive

This document records the design for the per-partition, hash-chained,
immutable record archive implemented in `crates/archive/` (`zero-rs-archive`,
`#![forbid(unsafe_code)]`). Decisions named `Dn` refer to
[DECISIONS.md](DECISIONS.md).

`crates/archive/` implements the immutable segment writer and reader, the
atomic SHA-256-checked two-tier manifest (`manifest.zrm` and `mpage-*.zrm`),
deterministic size- and record-timestamp-based segment cutting, local disk
bound tracking (`ArchiveQuota` / `ArchiveHealth`), the `SecondCopy` abstraction
with mandatory read-back digest verification prior to local eviction, gap-span
tracking and peer segment repair, and `verify` / `head` / `restore` helpers
over `zr_io::{Dir, File}`. Runtime follower wiring (`PartitionArchive` in
`crates/runtime/src/archive.rs`, configured with `GroupConfig::with_archive`),
the log-release pin on `log_floor`, peer protocol segment fetch/reply tags
(`Body::ARCHIVE_SEG_REQUEST_TAG` and `Body::ARCHIVE_SEG_REPLY_TAG`), scheduled
7-day scrub integration, `GET /metrics` archive quota gauges
(`zr_archive_local_bytes`, `zr_archive_local_max_bytes`,
`zr_archive_overloaded`), and `zr-ctl archive` (`head`, `verify`, `compare`,
`restore`, `rebuild`) are all built and live (see [OPERATIONS.md](OPERATIONS.md)).

## 1. Numbers

Every figure below carries its provenance mark: **M** measured, **D** derived
from format or protocol rules, **A** assumption, **E** estimated from
assumptions and derivations, and **T** design target. Estimates and targets are
**not** benchmark claims until measured and recorded in
[BENCHMARKS.md](BENCHMARKS.md); any missed target reopens the decision behind
it.

### 1.1 Throughput, latency, and format overhead

| Item | Figure | Provenance | Notes |
|---|---|---|---|
| Command-path overhead on the partition thread | 0 extra allocations and 0 extra wakes (`on == off`) | **T** | Archiving runs strictly off the partition thread, reading committed records from the log. |
| Sustained archive write throughput per partition | `>= 300 MiB/s` | **T** | Hardware SHA-256 typically exceeds `1 GiB/s` per core (**A**; general figure, not measured here). |
| Headroom against 400,000 sealed records/s (~180 B each) | ~69 MiB/s (`4.4x` headroom below 300 MiB/s target) | **E** | Assumes 180 B average record size (**A**). |
| Short burst (1,800,000 records/s for `<= 0.3 s`) | ~310 MiB/s peak; falls `<= 3 MiB` behind and catches up within `1 s` | **E** | Derived from burst duration and 300 MiB/s target drain rate. |
| Archive commit lag (p99 at 100 MiB/s log rate) | `<= 1 s` behind durable commit | **T** | Measured off the partition thread. |
| Verification / scrub throughput per core | `>= 1 GiB/s` (~1.1 hours per 4 TB archive on one core) | **T** / **E** | Single streaming read pass with a fixed 64 KiB read buffer. |
| Default periodic scrub cadence | Every 7 days (local segments + manifest page chain by default) | **T** | Bounds how long silent local corruption goes undetected without re-downloading evicted `SecondCopy` history (`ArchiveFollowerConfig::scrub_remote = false` by default; opt in via `with_scrub_remote(true)` or explicit `ScrubNow`). |
| Restore apply rate per thread | `0.5–0.8 M` records/s (3 writes) or `0.43–0.65 M` records/s (5 writes) | **E** | Bounded by replica apply speed (see [STATE_STORE.md](STATE_STORE.md)). |
| Segment framing overhead | 132 bytes per segment (`64` B header + `68` B trailer) + 20 bytes per record | **D** | Zero per-log batch header or secret framing stored in the archive. |
| Manifest overhead | Active `manifest.zrm` `<= 7,424` B (`88` B v1 / `192` B v2 fixed + `<= 64 × 113` B active segments + `48` B/gap) + sealed `mpage-*.zrm` pages (`184` B fixed + `<= 1,024 × 113` B = `<= 115,896` B/page) | **D** | `O(1)` per-close metadata I/O (`~5.6 KiB`/close amortized across 64-segment batch spills) past `1,000,000` segments (`D650`; `zr-bench archive-manifest`). |

### 1.2 Storage and transfer sizing

| Workload assumption (**A**) | Rate | Daily volume | Time to 95% of 4 TB local archive (no second copy) | Refetch per archived day at 64 MiB/s | Second-copy egress (1 member) |
|---|---|---|---|---|---|
| 100,000 commands/s × 200 B | 20 MB/s (**D**) | ~1.7 TB/day (**E**) | ~53 hours (**E**) | ~7 hours (**E**) | ~160 Mbit/s (**E**) |
| 800,000 records/s × 180 B (node total) | 144 MB/s (**D**) | ~12.4 TB/day (**E**) | ~7.3 hours (**E**) | ~2.1 days (**E** — slower than ingest; rebuild from second copy or raise bulk limit) | ~1.15 Gbit/s (**E**) |

Deployments at either rate require a configured second copy; without one,
`archive_local_max` bounds total retained history and writes pause once the
95% threshold is reached.

## Summary of decisions

| Topic | Decision | Verification test |
|---|---|---|
| Every member archives identical bytes ([Section 2](#2-what-the-archive-holds-and-why-every-member-writes-it)) | Store `(lsn, timestamp_ns, len, RecordView bytes)` with zero per-log batch secret framing; every replica writes independently. | Two replicas fed the same records under different batch sizes and wall clocks produce byte-for-byte identical segments and SHA-256 chain heads. |
| Segment & manifest formats ([Section 3](#3-segment-and-manifest-binary-formats)) | Immutable `seg-<lsn:020>.zra` (`ZRASEG01` header, contiguous record frames, `ZRAE` trailer + SHA-256) and atomic `manifest.zrm` (`ZRAMAN01` + entries + gaps + SHA-256). | Golden byte format tests; flipped header/payload/trailer/manifest bits rejected; truncated and trailing bytes rejected; segment/manifest decoders fuzzed. |
| Deterministic cuts ([Section 4](#4-deterministic-segment-cut-rules)) | Cut strictly on `max_segment_bytes` and record-timestamp `max_segment_age_ns`, both stored in the manifest. | Size-cut, record-age-cut, and flat/out-of-order timestamp tests; single oversized record gets its own segment. |
| Log release & local bound ([Section 5](#5-log-release-pin-and-local-disk-bound)) | Log never released past `log_floor` (newest closed segment). `archive_local_max`: `Degraded` at `>= 80%`, primary `Overloaded` (cause `archive`) at `>= 95%`. | Quota boundary transitions (`< 80%`, `80%`, `95%`); `log_floor` tracks only closed segments; backup health/refusal & leader preference integration tests. |
| Second copy & eviction ([Section 6](#6-second-copy-and-local-eviction-rule)) | Evict local segment only after `put`, full `get` read-back, SHA-256 match, and durable `verified_remote = true` manifest commit; commit `local = false` before removing file. | Forged read-back rejected; uncopied segment refuses eviction; verified copy allows eviction while `is_whole()` remains true; crash at every step leaves segment in at least one store. |
| Gaps, damage, & repair ([Section 7](#7-damage-detection-gap-spans-and-peer-repair)) | Record skipped checkpoint spans as `GapSpan` (`!is_whole()`); repair validates full SHA-256 and chain links (`prev_digest` / `end_digest`) before adopting and clearing gap. | Tampered repair rejected; valid repair replaces damaged file or fills gap and restores `is_whole()`; missing/corrupt ranges reported verbatim. |
| Crash & fail-stop ([Section 8](#8-crash-recovery-fail-stop-and-commit-point)) | Stage via `.part`, sync file, rename, sync dir, then write `manifest.tmp`, sync, rename, sync dir. Any write/sync failure latches stopped without retry. Follow durable commit under memory acknowledgement. | Simulated disk write/sync/dir-sync failure latches stopped with zero retries; leftover `.part` / `manifest.tmp` cleaned on reopen; memory-ack restart test. |
| Erasure & tools ([Section 9](#9-erasure-immutability-and-operator-tools)) | Segments are never rewritten; sealed facts are erased by key destruction; routing keys stay plain. `verify`, `head`, `compare_heads`, and `restore` operate directly on verified segments. | `restore_records(from_lsn)` matches original record stream across local and verified remote segments; `compare_heads` detects equality, lag, and divergence. |

## 2. What the archive holds and why every member writes it

The archive holds **every committed record** of a partition, in strict LSN
order: each record's `Lsn`, its `Timestamp` (nanoseconds), and its raw
`RecordView` payload bytes.

- **No log batch framing:** WAL batch headers carry a per-log secret unique to
  each member. Omitting batch framing ensures archived bytes contain no
  member-local secret and are identical across replicas.
- **Not a fact sink:** export sinks receive decoded/extracted facts only and
  can drop behind under sink-lag bounds that release the log. A partition
  restore requires complete records (idempotency keys, replies, timer markers,
  routing keys, and facts) with zero gaps.
- **Sealed payloads remain sealed:** facts and replies written through `Sealed`
  are archived in ciphertext, exactly as committed in the log.
- **Written on every member:** every replica builds its own archive from the
  same committed records using the same framing and deterministic cut policy,
  so every member writes identical bytes and identical SHA-256 chain heads.
  Comparing heads across members detects silent tampering, every segment is
  replicated across members immediately, and primary failover requires no
  archive hand-off.

## 3. Segment and manifest binary formats

All multi-byte integers are little-endian. All file names are single path
components safe for `zr_io::Dir`.

- Closed segment file: `seg-{first_lsn:020}.zra`
- Staged segment temp file: `seg-{first_lsn:020}.part`
- Active manifest file: `manifest.zrm`
- Staged manifest temp file: `manifest.tmp`
- Sealed manifest page file: `mpage-{first_lsn:020}-{last_lsn:020}.zrm`
- Staged manifest page temp file: `mpage.tmp`

### 3.1 Immutable segment layout (`seg-<first_lsn:020>.zra`)

```text
Header (64 bytes):
  0..8    magic:        b"ZRASEG01"
  8..12   version:      u32 = 1
  12..16  partition:    u32
  16..24  incarnation:  u64 (group life identifier; 0 when unused)
  24..32  first_lsn:    u64 (>= 1)
  32..64  prev_digest:  [u8; 32] (SHA-256 of preceding segment, or [0; 32] at genesis)

Records (1 or more, strictly contiguous lsn = first_lsn + i):
  0..8    lsn:          u64
  8..16   timestamp_ns: u64
  16..20  payload_len:  u32 (<= MAX_RECORD_BYTES)
  20..20+n payload:     [u8; payload_len] (raw RecordView bytes)

Trailer (68 bytes):
  0..4    magic:              b"ZRAE"
  4..12   record_count:       u64 (>= 1; equals last_lsn - first_lsn + 1)
  12..20  last_lsn:           u64
  20..28  first_timestamp_ns: u64 (timestamp of record 0)
  28..36  last_timestamp_ns:  u64 (timestamp of record count - 1)
  36..68  digest:             [u8; 32] (SHA-256 over all preceding bytes)
```

The digest hashes every byte from offset `0` up to `file_len - 32` in one
streaming SHA-256 pass, binding the header, `prev_digest`, every framed record,
and the trailer metadata. Once closed and renamed to `.zra`, a segment is never
modified in place.

### 3.2 Active manifest layout (`manifest.zrm`)

`manifest.zrm` encodes canonical `version = 1` (56-byte header) whenever
`sealed.segment_count == 0`, and canonical `version = 2` (160-byte header =
56-byte base header + 104-byte `SealedPrefix`) whenever
`sealed.segment_count > 0` (`decode_manifest` rejects `version = 2` with
`sealed.segment_count == 0` so every `Manifest` has a unique byte encoding).
Once the contiguous gap-free prefix of closed segments exceeds
`ACTIVE_MANIFEST_MAX_SEGMENTS` (`64`), batches of `64` segments spill into
sealed `mpage-*.zrm` pages while keeping at least the newest closed segment in
`manifest.zrm`.

```text
Base header (56 bytes, v1 and v2):
  0..8    magic:              b"ZRAMAN01"
  8..12   version:            u32 = 1 (sealed.segment_count == 0) or 2 (sealed.segment_count > 0)
  12..16  partition:          u32
  16..24  incarnation:        u64
  24..32  max_segment_bytes:  u64
  32..40  max_segment_age_ns: u64
  40..44  segment_count:      u32 (inline tail segments; <= 64 after page spill, bounded by MAX_MANIFEST_SEGMENTS for v1 upgrade)
  44..48  gap_count:          u32 (bounded by MAX_MANIFEST_GAPS)
  48..56  generation:         u64 (strictly increasing per durable update)

SealedPrefix extension (104 bytes, present iff version == 2, offsets 56..160):
  56..64   sealed_segment_count:   u64 (> 0)
  64..72   sealed_page_count:      u64 (> 0)
  72..80   sealed_last_lsn:        u64
  80..112  sealed_last_digest:     [u8; 32]
  112..120 sealed_local_bytes:     u64
  120..128 head_page_first_lsn:    u64
  128..160 head_page_chain_digest: [u8; 32]

Segment entries (segment_count × 113 bytes, strictly ascending by first_lsn):
  0..8    first_lsn:          u64
  8..16   last_lsn:           u64
  16..24  record_count:       u64
  24..32  byte_len:           u64
  32..40  first_timestamp_ns: u64
  40..48  last_timestamp_ns:  u64
  48..80  prev_digest:        [u8; 32]
  80..112 digest:             [u8; 32]
  112     flags:              u8 (bit 0 = local, bit 1 = verified_remote; bits 2..8 must be 0)

Gap span entries (gap_count × 48 bytes, strictly ascending by first_lsn, disjoint from sealed prefix and segments):
  0..8    first_lsn:          u64 (>= 1, inclusive)
  8..16   last_lsn:           u64 (>= first_lsn, inclusive)
  16..48  end_digest:         [u8; 32] (expected digest of segment ending at last_lsn, or [0; 32] if unknown)

Trailer (32 bytes):
  0..32   manifest_digest:    [u8; 32] (SHA-256 over all preceding manifest bytes)
```

### 3.3 Sealed manifest page layout (`mpage-<first_lsn:020>-<last_lsn:020>.zrm`)

Each sealed manifest page stores `1..=1,024` (`MANIFEST_PAGE_MAX_SEGMENTS`)
contiguous closed segments (`<= 115,896` bytes). Spilled 64-segment batches
coalesce copy-on-write into the tail sealed page until it reaches `1,024`
entries, then start a new page.

```text
Header (152 bytes):
  0..8     magic:                  b"ZRAMPG01"
  8..12    version:                u32 = 1
  12..16   partition:              u32
  16..24   incarnation:            u64
  24..32   first_lsn:              u64
  32..40   last_lsn:               u64
  40..44   segment_count:          u32 (1..=1024)
  44..48   reserved:               u32 = 0
  48..56   prev_page_first_lsn:    u64 (0 for genesis page starting at LSN 1)
  56..88   prev_page_chain_digest: [u8; 32] ([0; 32] for genesis page)
  88..120  prev_segment_digest:    [u8; 32] ([0; 32] at genesis)
  120..152 chain_digest:           [u8; 32] (immutable SHA-256 over identity, predecessor links, and bytes 0..112 of each segment entry)

Segment entries (segment_count × 113 bytes): same 113-byte layout as manifest.zrm

Trailer (32 bytes):
  0..32    file_digest:            [u8; 32] (SHA-256 over all preceding page bytes, including mutable flags)
```

Because `chain_digest` hashes only the 112 immutable bytes (`0..112`) of each
segment entry (excluding the mutable `flags` byte), updating `verified_remote`
or `local` on an older sealed page updates only that page's `file_digest` and
`manifest.sealed.local_bytes` without cascading across newer sealed pages.

Decoders treat every byte read from disk or from a peer as untrusted: magic,
version, reserved flag bits, strict ordering, non-overlap, exact file length,
checked integer arithmetic, and allocation bounds are enforced before trusting
any field.

## 4. Deterministic segment cut rules

A directory fixes `CutPolicy { max_segment_bytes, max_segment_age_ns }` in its
manifest header. Reopening with a different policy fails with a configuration
error so replicas cannot silently diverge.

When appending record `(lsn, ts, payload)` with framed size
`rec_bytes = 20 + payload.len()`:

1. If an open staging segment holds at least one record (first record timestamp
   `first_ts`, current total size including 64-byte header and 68-byte trailer
   `cur_bytes`), close that open segment **before** writing the new record if:
   - `cur_bytes.saturating_add(rec_bytes) > max_segment_bytes`, **or**
   - `max_segment_age_ns > 0 && ts.saturating_sub(first_ts) >= max_segment_age_ns`.
2. Append `(lsn, ts, payload)` to the open staging segment.
3. If `cur_bytes >= max_segment_bytes` after appending (for example, an exact
   size match or a single record larger than `max_segment_bytes`), close the
   segment immediately.

Using `saturating_sub` guarantees that flat or out-of-order record timestamps
never panic or force spurious cuts. No wall-clock time, batch boundary, or
memory buffer size influences segment boundaries.

## 5. Log release pin and local disk bound

- **Log waits for the archive:** the partition's log release floor is clamped
  to `log_floor()`, which equals `last_lsn` of the newest **closed** segment
  (`Lsn::ZERO` when none is closed). Unclosed staging `.part` records never
  advance `log_floor()`. Unlike export sinks, the archive is never skipped to
  free log space.
- **`archive_local_max`:** bounds total bytes of closed local `.zra` segments
  (accounted beside `log_reserve` in the node's disk account without consuming
  `log_reserve`). Thresholds use exact integer arithmetic (`u128`):
  - `< 80%`: `ArchiveHealth::Ok`.
  - `>= 80%` and `< 95%`: `ArchiveHealth::Degraded` (health cause `archive`).
  - `>= 95%`: `ArchiveHealth::Full` (primary refuses new commands with
    `Overloaded`, cause `archive`).
- **Stalled log polling or background repair (`ArchiveFollowerHealth::Stalled`):**
  if `poll_from_log` encounters a non-transient log reader error or pending
  gap/segment repairs remain unhealed after exhausting candidate peers and any
  configured `SecondCopy`, `PartitionArchive::health()` reports
  `ArchiveFollowerHealth::Stalled` (cause `archive`, surfaced in
  `Health::followers` prefixed with `stalled:`) without triggering primary
  command refusal. The stall clears automatically as soon as log polling or
  segment repair makes progress.
- **Backups:** a backup reports `degraded` at 80% and `full` at 95% in its own
  health (cause `archive`). `PrepareOk` carries no archive field; the primary
  does not directly refuse for a backup's archive threshold. If a backup's
  archive cannot write, its log pin stops advancing; once its disk account runs
  out of room for more log, the backup stops acknowledging and falls behind, and
  the primary pauses writes once fewer than `f` backups remain current. No data
  is lost and no disk fills.
- **Leader preference, no step-down:** a node whose archive is `Full` sets a
  boolean `archive_full` capacity mark on its placement node record so
  `preferred_leaders` ranks it last when selecting a leader (without altering
  `PrepareOk`). A primary never triggers an automatic step-down solely because
  its archive is full.
- **No second copy configured:** without a second copy, `archive_local_max` is
  the archive's entire capacity bound. At 95%, the primary refuses writes until
  an operator expands storage or configures a second copy.

## 6. Second copy and local eviction rule

A second copy (`SecondCopy`, such as an object store) is optional. Objects are
content- and position-addressed by `(partition, first_lsn, digest)`:

```text
p{partition:06}/seg-{first_lsn:020}-{digest_hex}.zra
```

Because every replica writes byte-identical segments with identical digests,
any member may upload a segment idempotently. Both `MemSecondCopy` and
`DirSecondCopy` (over `zr_io::Dir`) enforce WORM immutability on segment
objects: re-putting byte-identical content succeeds idempotently, while
attempting to overwrite an existing key with different bytes returns
`Err(ArchiveError::SecondCopy(_))`. `DirSecondCopy` publishes segments into
`p{partition:06}/seg-{first_lsn:020}-{digest_hex}.zra` via temporary staging,
`sync`, and race-safe `Dir::link_into`, and supports `SecondCopy::list`
(sorted by `(first_lsn, object_name)`).

A closed segment may leave local disk **only** after every step below succeeds:

1. Verify the local segment's SHA-256 matches its manifest entry before upload
   (never upload corrupted local bytes).
2. Upload the segment to `SecondCopy`.
3. **Read the segment back whole** from `SecondCopy` and verify its byte length
   and full segment SHA-256 match the manifest entry.
4. Upload a remote-normalized `manifest.zrm` snapshot (with
   `sealed.local_bytes = 0` and `local = false, verified_remote = true` for
   all remote-verified inline entries) via `SecondCopy::put_manifest`.
   Backends store `p{partition:06}/manifest.zrm` monotonically so a lagging
   replica never regresses a newer remote head.
5. Durably record `FLAG_VERIFIED_REMOTE` (`verified_remote = true`) in
   local `manifest.zrm` (`manifest.tmp` + sync + rename + dir sync).
6. To evict locally (`evict_local`), **first** durably persist `manifest.zrm`
   with `FLAG_LOCAL` cleared (`local = false`, `verified_remote = true`), **then**
   remove the local `.zra` file and sync the directory.

Ordering manifest update before file deletion guarantees that a crash at any
point leaves the segment in at least one verified location (either both remote
and local, or remote with an unreferenced local file).

### 6.1 Rebuilding from the second copy alone

`Archive::rebuild_from_second_copy` (and `zr-ctl archive rebuild`) restores a
partition archive directory strictly from a `SecondCopy` backend into an empty
target directory:

- Combines any uploaded `manifest.zrm` (`get_manifest`) with the full sorted
  object listing (`list`) so trailing segments past a stale manifest — or an
  entire partition with no remote manifest — are recovered.
- Fetches and cryptographically verifies every segment (`first_lsn`, `digest`,
  `incarnation`, `prev_digest` SHA-256 chain, non-overlap, and agreement with
  any uploaded manifest entries).
- Synthesizes `GapSpan`s for missing LSN ranges and fails closed unless
  `allow_gaps` is enabled.
- Writes two-tier `mpage-*.zrm` pages and `manifest.zrm` (and optionally
  hydrates local `.zra` files when `hydrate_segments` / `--hydrate` is set) so
  `Archive::open`, `zr-ctl archive verify --second-copy`, and
  `zr-ctl archive restore --second-copy` succeed immediately.

**Definition of whole (`is_whole`):** an archive is whole if and only if
`manifest.gaps` is empty and every closed segment across both sealed
`mpage-*.zrm` pages and active `manifest.segments` is present locally
(`local == true`) or verified in the second copy (`verified_remote == true`).

## 7. Damage detection, gap spans, and peer repair

- **Survivability:** a closed segment survives as long as at least one cluster
  member or the configured second copy holds a verified copy.
- **Peer repair transport:** when fetching a missing or damaged segment from a
  peer, the member sends a segment-request message in the peer link's control
  class and receives the segment reply in the bulk class under the bulk
  transfer limit (two optional peer protocol tags under the peer version rule;
  a peer that does not recognize the tags drops the request and the member asks
  another peer or the second copy).
- **Checkpoint-installed members (`GapSpan`, `D649`):** a member installed
  from a peer checkpoint (or opened behind `reader.first()`) reconciles its
  archive against the partition log's earliest retained position `log_first`
  (`Archive::reconcile_log_first`, and on `LogError::OutOfRange`). If
  `log_first <= expected_next_lsn`, no needed records were released and any open
  `.part` staging segment stays intact; if `log_first > expected_next_lsn`, any
  open `.part` staging segment is discarded (`Archive::discard_open_segment`) so
  it cannot create a non-deterministic segment cut, and a trailing unknown
  `GapSpan` through `log_first - 1` is recorded (or coalesced in place). The
  requester probes peers for the segment covering `gap.last_lsn` first (falling
  back to `gap.first_lsn` on the same peer if the peer's covering tail segment
  is still an open `.part`), installs the covering or straddling right-edge
  segment so live archiving and local WAL truncation resume immediately on the
  exact quorum SHA-256 chain, and backfills any left remainder gap in reverse
  order (`prev_digest` -> `end_digest`). Peers with a configured `SecondCopy`
  also serve verified remote-only (`!local && verified_remote`) segments via
  `PartitionArchive::handle_peer_request_with_remote`. Until every gap span is
  filled, `is_whole()` returns `false`.
- **Verification on install (`install_repaired_segment`):** every candidate
  segment fetched from a peer or second copy is parsed and verified end to end
  (magic, version, partition, incarnation, contiguous record LSNs, record count,
  timestamps, full SHA-256, optional expected digest, `prev_digest` continuity
  with the predecessor, and `end_digest`/successor `prev_digest` continuity)
  before being staged to `.part`, synced, atomically renamed to `.zra`,
  dir-synced, and recorded in `manifest.zrm`. Tampered or mismatched bytes are
  rejected with zero on-disk mutation.
- **Unrecoverable loss:** any span held by neither a member nor a verified
  second copy is reported by `verify_archive` with its exact `[first_lsn,
  last_lsn]` bounds and failure reason.

## 8. Crash recovery, fail-stop, and commit point

- **Write sequence for closing a segment (and copy-on-write page spill):**
  write trailer -> `file.sync()` -> `dir.rename(part, zra)` -> `dir.sync()` ->
  (when active prefix exceeds 64 segments: write `mpage.tmp` -> `mpage.sync()`
  -> `dir.rename("mpage.tmp", "mpage-<first>-<new_last>.zrm")` -> `dir.sync()`)
  -> write `manifest.tmp` -> `tmp.sync()` ->
  `dir.rename("manifest.tmp", "manifest.zrm")` -> `dir.sync()` -> (if a
  coalesced page superseded `mpage-<first>-<old_last>.zrm`, remove the old page
  file and `dir.sync()`).
- **Fail-stop without retry:** if any write, `file.sync()`, `rename()`,
  `remove()`, or `dir.sync()` fails, the `Archive` latches `stopped` with the
  error message and refuses all subsequent mutations (`ArchiveError::Stopped`).
  A failed sync is never retried in the hope of a different answer.
  `io::ErrorKind::StorageFull` is surfaced distinctly as
  `ArchiveError::StorageFull` while still latching stopped.
- **Reopen validation and cleanup:** on open, `manifest.zrm` and the entire
  linked `mpage-*.zrm` chain are decoded and verified **before** removing any
  crash artifacts; if validation fails, `Archive::open` fails closed as
  `ArchiveError::Corrupt` without deleting `.part` or `.tmp` files. Once
  validation succeeds, leftover `*.part`, `manifest.tmp`, and `mpage.tmp` files
  are removed along with any superseded `mpage-*.zrm` or unreferenced
  `seg-*.zra` files (and any `0.3.1` v1 manifest with `> 64` inline segments
  automatically spills into `mpage-*.zrm` pages) and the directory is synced. If
  `manifest.zrm` is absent while any `seg-*.zra` or `mpage-*.zrm` file exists,
  opening fails as corrupt rather than discarding segments. Closed segments
  referenced by the last durable `manifest.zrm` remain intact; the log replays
  any records after `log_floor()`.
- **Commit point under memory acknowledgement:** when a group acknowledges
  commands from memory before disk sync, the archive follows only the durable
  majority commit point (`durable_commit`). It therefore never archives a
  record that a cluster restart can drop.

## 9. Erasure immutability and operator tools

- **Immutability and erasure:** archived segments are never rewritten or edited.
  Erasable values are stored sealed under per-scope keys and erased by
  destroying those keys (see the sealing and erasure design record in
  `docs/ERASURE.md`). Unsealed facts stay in the archive indefinitely, and
  routing keys remain in plain text in every record.
- **Tools:**
  - **Verify (`verify_archive`):** streams every segment in the manifest (local,
    and optionally remote when evicted), validates every byte's SHA-256 and
    every `prev_digest` chain link, and returns a `VerifyReport` listing all
    checked segments, checked bytes, chain head, and exact damaged or missing
    `[first_lsn, last_lsn]` spans.
  - **Head (`head`, `compare_heads`):** returns `(last_lsn, digest, is_whole,
    segment_count, gap_count)` for external anchoring or cross-replica
    comparison (`Equal`, `Ahead`, `Behind`, `Diverged`).
  - **Restore (`restore_each`, `restore_records`):** streams verified
    `(Position, Timestamp, payload)` records from any `from_lsn` across closed
    segments (local or verified second copy), refusing to cross gaps or
    damaged segments.
  - **CLI (`zr-ctl archive`):** `verify` and `restore` accept read-only
    `--second-copy <PATH>` (via `DirSecondCopy::open_read_only`) to verify or
    stream evicted remote-only segments, and `rebuild --second-copy <PATH>
    --dir <PATH> --partition <N> [--hydrate] [--allow-gaps] [--json]` rebuilds
    a missing local archive directory from the second copy alone.

## 10. `docs/GUARANTEES.md` touchpoints

Staged clarifications to apply to [GUARANTEES.md](GUARANTEES.md) once the
runtime wires the archive into log release and overload refusals:

- **Log retention:** "The log is kept from the snapshot before the newest one,
  and never released past the slowest view, sink, or closed archive segment."
- **Completeness:** "With the archive enabled, every committed record is in a
  closed archive segment or still in the log on every member that reports a
  whole archive."
- **Overload refusal:** `Overloaded` includes cause `archive` when a primary's
  local archive reaches 95% of `archive_local_max` (without a second copy,
  writes remain refused until storage is expanded or a second copy is enabled).
- **Erasure boundary:** archived segments are immutable; sealed values are
  erased by destroying their keys, while unsealed facts and routing keys remain
  in the archive.
