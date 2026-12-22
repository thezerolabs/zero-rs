# Disk-backed partition state store

This document records the design for storing a partition's key-ordered state
when that state exceeds memory, alongside the application's in-memory
`App::State`. Decisions named `Dn` refer to [DECISIONS.md](DECISIONS.md).

The application table contract (`App::tables`, `TableId`, `TableKind`,
`TableSpec`, `StateRead`, `StateWrite`, `KeyRange`, `ReadSet`, `NotLoaded`, and
`limits`) is implemented in `crates/core/src/state.rs` (`zero-rs-core`). The
storage crate `crates/state/` (`zero-rs-state`, `#![forbid(unsafe_code)]`)
implements `MemStore`, `DiskStore`, run/block/filter/index/footer/parity
formats, checkpoints (`CheckpointManager`, `SealRing`), the two-half
`BlockCache`, recovery ladder (`ladder`), lazy-levelling merge rule (`rule`,
`levels`, `merge`), background `scrub`, and cross-thread readers (`Readers`,
`Reader`, `View`, `DiskSnapshot`, `ExportAwareDir`, `ExportLease`, and
`ViewPool`). End-to-end streaming transfer and view-backend unification follow
the design recorded here.

## 1. Numbers

Every figure below carries its provenance mark: **M** measured baseline
(without the disk-backed state store), **D** derived from format or merge
rules, **A** assumption, **E** estimated from assumptions and derivations, and
**T** design target. Targets and estimates are **not** benchmark claims until
measured and recorded in [BENCHMARKS.md](BENCHMARKS.md); any missed target
reopens the decision behind it.

### 1.1 Per-path throughput, latency, and bounds

*Per core* means per partition thread for commands, per follower thread for
`apply`, and per reader thread for cross-thread reads. *Per node* scales with
the cores assigned to that work until the bound in the last column is reached.

| Path | Throughput per core | Per node | p50 | p99 | p99.9 | What bounds it |
|---|---|---|---|---|---|---|
| **1. In-memory command** (data resident), until decided | Baseline: 1.49–1.95 M/s at 256 in flight (`2.29 M/s` on current Linux KVM host), engine alone (M, Linux). With 5 store ops: **measured `641,053/s` engine alone (`234,596/s` cross-thread `Handle`) — misses `1.0–1.3 M/s` estimate** (M, [BENCHMARKS.md](BENCHMARKS.md); CoW `Tree` write-cost gap tracked in `#519`). Burst holds for ~2 tables (~185,000 model commands), then at flush rate up to `l0_max` (280k–560k more, E), then merge rate ([Section 1.2](#12-sustained-throughput-and-the-three-design-choices)) | × partition cores while standby keeps up | Baseline 1.3–1.8 µs (M); store adds **measured `+1.24 µs` engine alone** (M, [BENCHMARKS.md](BENCHMARKS.md); misses `0.3–0.4 µs` CPU-cached T / `<= 1 µs` DRAM E; `#519`) | Baseline 4.05 µs in-memory log (M); store adds **measured `+4.55 µs` engine alone** (M, [BENCHMARKS.md](BENCHMARKS.md); misses `<= 2 µs` T; `#519`) | Store adds **measured `+20.54 µs` engine alone** (M, [BENCHMARKS.md](BENCHMARKS.md); misses `<= 10 µs` T; `#519`) | CPU and processor caches (`Arc` CoW path-cloning + per-entry `Vec<u8>` allocations; `#519`) |
| **1b. In-memory command**, until acknowledged (durable) | 753,612–999,574/s across 4 partitions (`fdatasync`, without store, M) | Same | 229 µs–1.1 ms (M, without store) | 2.8–3.9 ms (M, without store) | 7–10 ms (M, without store) | Log sync (~190 µs baseline, M) plus group RTT. Paced merges, read-backs, checkpoints, and scrub share the device unless log is separated |
| **2a. Cold in engine table, hit in store memory tables** | Path 1 minus one tree descent: +0.3–0.5 µs (E, 64 MiB tree) | Same as path 1 | Path 1 + 0.3–0.5 µs (E) | Path 1 + 2 µs (T) | Same as path 1 | CPU |
| **2b. Cold in engine table, hit in block cache** | 250,000–300,000/s (E: two `decide` runs, park, two thread hops, 3–4 µs) | Bounded by loader threads | 5–20 µs until decided (E) | 100 µs (T) | 1 ms (T) | Cross-thread hand-over and wakeups |
| **2c. Cold / on-disk command** | Same CPU cost as 2b | 100,000–400,000 reads/s per device (E: 80 µs median assumed, 8–32 in flight) | 100–150 µs until decided (E) | 1 ms (T) | 5 ms (T) | One device read while filter parts and index blocks stay resident; without them, up to 10–19 extra small reads at 100 GiB under lazy levelling |
| **3. Replica apply and replay** | **Measured `98,535 records/s` of 3 writes (`~3,383 ns/write`; standalone `store_write_cost`: `5,335 ns` new key / `4,534 ns` overwrite at `1M` records) — misses `0.5–0.8 M records/s` (`250–400 ns/write`) estimate/target** (M, [BENCHMARKS.md](BENCHMARKS.md); tracked in `#519`) | × follower threads | **Measured `~10.15 µs/record`** (M, [BENCHMARKS.md](BENCHMARKS.md); misses `1.2–1.5 µs/record` E; `#519`) | 10 µs (T) | Wait at `frozen_max` or `l0_hard`: ms to s (never on partition thread) | CPU (`Arc` CoW `Tree` node cloning; `#519`), then flush (133k–266k model commands/s, E: 91–183 MiB/s), then merge rate ([Section 1.2](#12-sustained-throughput-and-the-three-design-choices)) |
| **4. Cross-thread committed read, in memory** | 0.8–1.6 M/s via cached block; higher for memory tables (E) | × reader threads | 0.2–0.4 µs in tables; 0.7–1.6 µs in cached block (10–19 filter probes of 30–40 ns, E; target <= 0.5 µs, T) | 3 µs (T) | 50 µs (T) | CPU (filter probes + tree/block search) |
| **4b. Cross-thread committed read, on disk** | Bounded by device (as 2c) | As 2c | ~100 µs (E, from 80 µs A) | 1 ms (T) | 5 ms (T) | One device read (with filters/index resident) |
| **5. Range scan (1,000 records), in memory** | 7,700–16,700 scans/s (E: 60–130 ns/record over 10–19 cursor sources) | × reader threads | 60–130 µs (E) | 300 µs (T) | 1 ms (T) | CPU merging cursor |
| **5b. Range scan (1,000 records), cold** | Bounded by device | Shared device I/O | 0.5–0.9 ms (E: 10–19 parallel first reads, up to 24 while runs are owed, then 15 × 16 KiB sequential reads) | 3 ms (T) | 10 ms (T) | One first read per overlapping run (filters do not prune ranges) |
| **5c. Range scan (1,000 records), inside `decide` (resident)** | 25,000–50,000/s (E: 20–40 ns/record) | × partition cores | 20–40 µs (E) | 100 µs (T) | — | CPU (capped at 4,096 records per call) |
| **6. Flush (64 MiB table) and checkpoint** | 1 flush per 64 MiB logical writes; 1 checkpoint per `snapshot_every` records | Background checkpoint thread | 0.35–0.7 s per flush (E: 0.2–0.4 s encode/filter/parity at 150–300 MB/s, 0.07–0.15 s write 68 MiB, 0.03–0.07 s read-back, 3 syncs) + small part on checkpoints | Path 1 p99 within 10% while checkpoint runs (T) | — | Sequential writes, direct read-back, and syncs |
| **7. Restart (state 10× cache)** | — | — | Serving in < 2 s at default `snapshot_every = 100,000` (T; E: <= 0.2 s footer checks + 0.13–0.2 s replay; 1.3–2 s at 1,000,000; **measured `116.27–121.61 ms` at `0` WAL tail records and `629.11–649.03 ms` at `99,999` worst-case WAL tail records via `zr-bench state-restart --ratio 10`**, M, [BENCHMARKS.md](BENCHMARKS.md); dedicated NVMe `--sync full` run tracked in `#520`) | 2× replay on fallback to older checkpoint | — | Replay of log after newest sealed checkpoint; engine table starts cold |
| **8. Catch-up of a replica** | — | — | Body: `store_bytes / r` — for 100 GiB, ~27 min at 64 MiB/s, ~100 s at 1 GB/s, or 72–143 s under adaptive `r` (E); plus tail replay at rate `a` | — | — | Transfer rate limit and network, then receiver apply/flush/merge rate ([Section 9](#9-snapshots-resumable-catch-up-and-cluster-changes)) |
| **9. Serving after view change** | — | — | 1–1.5 s while backups keep up (E: election + pipeline apply) | 2–2.5 s for 1 partition; 3–4 s for 4 partitions promoted together (E; 4–6 s if > 1 view change/min exhausts 10 s merge hold) | — | Apply of `<= store_lag_max` (128 MiB) + pipeline (64 MiB) + at most 2 flushes; **merges are off this path** |

For cross-thread point reads in a cached block (path 4), the 0.7–1.6 µs
estimate under lazy levelling exceeds a 0.5 µs median target; per-memory-table
filters and a version-scoped reader record cache are held in reserve if
benchmarks miss that target. Taking a `View` handle targets <= 100 ns (E:
20–60 ns reusing an active hold, 50–100 ns claiming a new reader slot).

### 1.2 Sustained throughput and the three design choices

Sustained write throughput of an ordered on-disk store is governed by write
amplification, read-back, and merge I/O. The table below assumes a **100 GiB
store that is already full and uniformly overwritten**, 3 replicas, 240-byte
entries (**A**), 16 KiB blocks, 1 GB/s combined sequential read + write device
rate `B` (**A**), 300 MB/s single-core merge encode (**A**), >= 10 GB/s XOR and
CRC (**A**), and 15+1 parity (`× 16/15` = +6.7%, **D**).

Three design choices determine the sustained rate:

1. **Merge policy — lazy levelling in pieces at `T = 6` (`T = 5` measured beside it).**
   Level 0 holds flushed runs; intermediate levels are tiered; the last level is
   levelled (one run cut into 64 MiB files). `T = 5` has 8 merge writes and 29.2
   device bytes per changed byte (with ~7% more peak disk space and the same 19
   peak runs) and becomes the default if benchmarks measure it at least 3%
   faster than `T = 6`.

   | Metric (100 GiB full, uniform overwrite) | Levelled (ratio 10) | Tiered (ratio 6) | **Lazy levelling (`T = 6`, chosen)** |
   |---|---|---|---|
   | Merge writes per changed byte | 18.5–35 (D) | 4 (D) | **9** (D: 1 per 3 tiered levels + 6 at last) |
   | Total write amp `W` (log + flush + merges) | 20.5–37 | 6 | **11** |
   | Device bytes / changed byte (parity + read-back) | 61.1–112.8 (E) | ~16 (E) | **32.3** (E: log 1 + writes 10.67 + merge reads 10 + read-back 10.67) |
   | Entries/s per 1 GB/s device | 36,900–68,200 (E) | ~265,000 (E) | **129,000** (E) |
   | Entries/s per merge core (read-back overlapped) | 27,400–51,900 (E) | ~240,000 (E) | **106,700** (85,600 unoverlapped, E) |
   | Runs probed on a point lookup | 4–8 | up to 25 | **~10 mid-cycle, 19 peak** |
   | Wasted reads on absent key (filters resident) | 0.03–0.07 (10 b/key) | ~0.2 | **0.012–0.017** (E: 10 b/key last level, 16 above) |
   | Filter memory (% of state, 240 B entries) | 0.52% (E) | 0.52% stored | **0.59–0.66%** (0.93–1.0% with index, E) |
   | Peak space on disk (with 15+1 parity) | 1.19× (E) | up to 6× | **1.17–1.28×** (E) |

   Tiered compaction is rejected for up to 6× space overhead on overwritten
   keys. Levelled compaction uses 1.9–3.5× more device bandwidth. Lazy levelling
   combines near-levelled space and point-read efficiency (with +6 filter bits
   per key on upper levels) with a 3× reduction in write amplification.

2. **Direct read-back — kept for every run.** Every written run is read back
   whole from the device (past the OS page cache) before any checkpoint lists
   it. Skipping read-back on levels 0 and 1 (relying on the next merge to verify
   them) would save only `2.13 / 32.3 = 6.6%` of device traffic (3.3% for L0
   alone), while forcing the log to retain 13–19 × `snapshot_every` records
   instead of 7 × `snapshot_every` — exceeding default `max_batches`
   (`1,048,576`) at one record per batch.

3. **Who merges — every replica independently.** Having one primary merge and
   ship merged runs would save merge reads on backups (`22.3` vs `32.3` device
   bytes per changed byte, raising a 3-replica node's throughput by **26%** from
   129,000 to 162,800 entries/s, **E**), at the cost of **~1.9 Gb/s of extra
   network bandwidth each way** per node (**E**) while still requiring merge
   cores on every node for failover. Crucially, a wrong merge (software defect
   or memory bit-flip before checksumming) would propagate to every replica with
   a valid transport hash. Independent deterministic merging lets replicas
   compare checkpoint seal hashes and repair discrepancies from peers.

**Scaling across device rates** (100 GiB full, uniform overwrite, 3 replicas,
lazy levelling at `T = 6`, combined log + store device, **E**). A *blind*
command writes 3 entries (2 reaching disk: 46,512 device bytes/client command
at a node); a *model* command adds 2 cold 16 KiB primary reads (79,280 device
bytes/client command).

| Device rate `B` | Merge threads `max(2, ceil(1.2 * min(B, L) / 1 GB/s))` | Client commands/s per node (blind / model) |
|---|---|---|
| 1 GB/s (baseline **A**) | 2 | **21,500 / 12,600** (E) |
| 3 GB/s | 4 | **64,500 / 37,800** (E) |
| 6 GB/s | 8 | **129,000 / 75,700** (E) |

Putting the log on a separate device frees `1 / 32.3` (~3%) of the store device
and isolates log syncs from merges. The default is one shared device. The daily
background scrub averages ~3% of a 1 GB/s device. For workloads with
time-ordered or hot keys (e.g., appending transfer records or active messaging
rooms), non-overlapping files move without rewriting and amplification drops to
~2–3×.

**Measuring and lowering `B`.** Each store device stores its rate `B` in a
node-local `device` record file (never shared in seals):

- Operators may specify `device_rate` explicitly (replacing any recorded `B`,
  recommended on virtual disks or host write-back caches below 1 GB/s).
- Otherwise, formatting a device's first store directory runs a **10-minute
  unbroken measurement** over a ring of up to 64 GiB (writing 0.2–1.3 TB at
  1–6 GB/s, **E**), recording the lowest 60 s window as `B`.
- Under `MeasureConfig::quick` (`MeasureConfig::quick_default`, or if the
  `device` record is missing/corrupt at start),
  the node starts immediately with a **provisional `B <= 1 GB/s`** and
  schedules the 10-minute run in the background during quiet windows (reporting
  `device_record_missing` when absent/damaged, never refusing startup).
- If a drive slows over its lifetime while merges are backlogged, the store
  records a lowered effective rate `L` (at most once per hour, set to the 10th
  percentile of at least 30 counted windows over 6 hours; never raised
  automatically). Merge write pacing targets `0.5 * min(B, L)`. Health surfaces
  `device_rate_provisional_binds` (provisional `B`) and `device_rate_binds`
  (explicit `B` or lowered `L` throttling merge threads for >= 50% of a
  backlogged window).

### 1.3 Where microseconds at p99 hold, and where they do not

- **Hold (memory only):** deciding resident commands (path 1, decision time),
  resident `query` on the partition thread, in-memory cross-thread reads (path
  4), and replica `apply` between boundaries (path 3).
- **Do not hold (device or network):** durable acknowledgements (log sync +
  quorum RTT), any cold miss on disk (paths 2c, 4b, 5b), warm-up immediately
  after restart or promotion (filling 1M hot records takes ~3–10 s at
  100k–400k reads/s, **E**), checkpoints, restarts, catch-ups, and view-change
  standby catch-up (path 9).

Correctness of `DiskStore` point reads, absent-key lookups, ordered range
scans, and crash/reopen recovery is currently checked by seeded differential
tests against the in-tree `RefStore` oracle (`crates/state/tests/state_store_diff.rs`).
Comparative differential testing and dedicated-hardware benchmarks against
`redb` (a copy-on-write B+ tree) at state sizes 1×, 10×, and 100× the cache
(covering log sync p99 under merges, cold reads/scans, merge CPU budget, and
cold-vs-warm `apply`) have not yet been run and are tracked as uninstrumented
follow-up work in issue #517 (see [BENCHMARKS.md](BENCHMARKS.md)).

## 2. Storage structure and on-disk layout

### 2.1 One log

The partition's fact log is durable, ordered, and replicated. The state store
keeps **no write-ahead log of its own**: after a crash, state is the newest
sealed checkpoint plus the facts after its position. The store never calls
`fsync` on the command path; it syncs only on background checkpoint and merge
threads. Because facts carry everything `apply` writes, writes are blind.

### 2.2 Candidate comparison and choice

Evaluated at **100 GiB**, 240-byte entries, uniform random keys, covering point
reads/writes, absent-key checks, ordered range scans, running totals, and state
larger than memory (figures **D** / **E**):

| Criterion | CoW B+ tree (4 KiB / 16 KiB pages) | **Sorted runs in levels (chosen)** | Hash index over a log |
|---|---|---|---|
| Device reads to ingest 64 MiB at 100 GiB | 279,000 leaf reads **inside `apply` on every replica** (22 s at QD 1; 0.7–1.4 s at QD 16–32) | **0 inside `apply` on any replica** (sequential merge reads run later off-path) | 0 |
| Write amplification (log + store) | 32 / 78 | **11** (lazy levelling `T = 6`; 11.7 with parity) | 2–3 |
| Sustained intake (entries/s per 1 GB/s device) | 12,500 (QD 1); 134,000 (QD 32, writes alone) | **129,000** (including parity, merge reads, and read-back) | Bounded by log cleaning |
| Cold lookup, key present | 1 read (inner pages resident: 2.4 / 0.6 GiB) | **1 read** (filters + index resident: 0.89–0.91 GiB) | 1 read (full index resident) |
| Cold lookup, key absent | 1 read | **0.012–0.017 reads** (filters resident); 10–19 without filters | 0 (full index resident) |
| Cold scan, 1,000,000 entries | 6.8 s aged at QD 1; 0.21–0.42 s at QD 16–32 | **0.34–0.36 s** (sequential across runs) | Not supported (no key order) |
| Cold scan, 1,000 entries | 4.8 ms aged QD 1; 0.3–0.5 ms QD 16 | **0.5–0.9 ms** (10–19 parallel first reads) | Not supported |
| Space on disk | ~1.5× (pages ~2/3 full) | **1.17–1.28×** (with 15+1 parity) | 1–2× with cleaning |
| Memory scaling with key count | Inner pages | Filter parts + index (0.93–1.0% full; up to ~2.1% at 20 b/key) | **Every key** (~7 GiB at 447M × 16 B; ~11% for transfer history) |
| Snapshot read at a position | Page root + deferred page free | Immutable list of files | Log offset |
| Transfer to lagging replica | Pages of a mutating file | Immutable files; skip already-held files | Log segments |

On representative workloads (a ledger checking absent transfer IDs, appending
transfers, and updating two account balances; messaging rooms appending and
scanning per-room history in order):

- **Hash index over a log** is rejected: no ordered range scans for room or
  account histories, and RAM grows linearly with every historical key forever.
- **CoW B+ tree** is rejected on the **deciding fact**: on a tree, every
  replica's `apply` must read every uncached leaf it modifies (e.g., both
  account balances on a transfer), placing random device reads directly on the
  apply path and competing with command loads.
- **Declined hybrids:** buffered B-trees (same deferred leaf reads and page
  reclamation with more complexity), separated value logs (values here are
  small; destroys range-scan locality), and in-place page updates stamped with
  LSN (writes overwrite live data, vulnerable to torn/misdirected writes).

**Decision: sorted runs in levels, lazy levelling in pieces at `T = 6`, with no
separate log.** A **blind write never waits on the disk**; a fact on a
`.read_by_apply()` table may wait at most one read on a follower thread. Beyond
that, the standby waits only at two bounded caps: `frozen_max` (2 tables
awaiting flush) and `l0_hard` (16 owed runs).

**Known costs:** cold range scans issue a first read per overlapping run
(10–19 at 100 GiB); a range read merges the runs and memtables as it goes
and stops at the first row past its limit, reading each file a piece at a
time from where it last stopped (32 entries first, doubling to 4,096 entries
or 256 KiB; in reverse, from 1 block back doubling to 16, found through the
file's index), so what one call reads and holds follows the rows it returns,
not what is left of the table (D627); one-read cold lookups require filters and index in RAM;
background merges, read-backs, and parity consume continuous sequential I/O;
and blind counter additions (`add`) must be summed across runs until merged.

### 2.3 Deterministic lazy levelling in pieces

Implemented in `crates/state/src/rule.rs`, `levels.rs`, and `merge.rs`. Files
are a pure function of the committed fact log and the settings fixed at format
so **every replica produces byte-identical run files and checkpoint seals**
(verified by checksum, never merely assumed):

- **Boundaries.** Numbered from `1` (`0` means none). The standby freezes its
  active table when logical key+value bytes reach `table_bytes` (64 MiB — a
  *flush*), when log position crosses a multiple of `snapshot_every` (default
  100,000 — a *checkpoint*), or when `apply` calls `StateWrite::boundary()`.
  Shutdown does not shift boundaries.
- **Level sizing.** Level 0 holds flushed runs (`DEFAULT_TIER_RATIO = 6`).
  Below level 0 are `n = max(1, ceil(log_T(V / (T^2 * table_bytes))))` tiered
  levels (3 at 100 GiB: targets 474 MiB, 2.78 GiB, 16.7 GiB), above one
  levelled last level of size `V`. Level 0 merges into level 1 at `T` runs;
  each tiered level merges down upon reaching its target; the deepest tiered
  level triggers a **sweep** rewriting the last level.
- **Parallel piece merging.** Every merge is cut deterministically by key range
  into independent pieces reading at most `DEFAULT_PIECE_BYTES = 256 MiB` and
  writing 64 MiB output files (`DEFAULT_FILE_BYTES`, at most `MAX_PIECES_PER_BOUNDARY
  = 255` pieces chosen per boundary, capped at `BUDGET_MULTIPLIER = 16` times
  flushed bytes; ranges cut before `FILE_CUT_LIMIT = 4_000` so each piece writes
  at most `MAX_FILES_PER_PIECE = 4_095` files). Free merge threads on the device
  write pieces of a merge **in parallel**, while installation advances the
  merge's cursor strictly **in key order** (inputs are read only at/above the
  cursor, outputs only below, ensuring counter operands are summed exactly
  once). Early-finished pieces held awaiting a lower piece are bounded on disk
  to `merge_threads * piece_bytes` per device (0.5 GiB at 2 threads, 2 GiB at 8;
  retaining the previous count while in-flight pieces drain after `L` lowers).
- **Zero-rewrite moves.** An input file overlapping no other input in a piece's
  key range moves directly to the output level without rewriting.
- **Append-only tables.** Tables marked `.appended()` merge tiered even through
  the last level (~5 writes/entry vs 11, at the cost of up to `T` runs per
  level on reads). The store warns in health if more than 1% of a marked table's
  merged entries cancel via overwrite or deletion.

### 2.4 On-disk layout (`crates/state/src/format.rs`)

Each partition's store lives in one directory accessed via `zero-rs-io`'s `Dir`
and `File`:

- **Deterministic `FileId(u64)`.** Packed as
  `(boundary: 44 bits) << 20 | (job: 8 bits) << 12 | (file_index: 12 bits)`
  (flush is `job = 0`; merge pieces start at `1`; written as 16 hex digits
  `<id>.run`). At 10,000 boundaries/s, `2^44` boundaries lasts ~55 years; if
  exhausted, the partition refuses commands.
- **Run files (`<id>.run`, `FORMAT_VERSION = 1`, no compression).** Written
  once past the OS page cache using fixed-size blocks (`BLOCK_SIZE_DEFAULT =
  16 KiB`, configurable `4 KiB..=64 KiB`). Unused trailing bytes in every block
  frame are zeroed so files are byte-identical across replicas. Every block
  starts with its `FileId` and block number to detect misdirected writes:
  - *Data blocks:* key-ordered entries (2-byte `TableId` prefix followed by key;
    values larger than one block span dedicated large-entry blocks). Entries are
    puts, point deletions, range deletions, or counter additions. Within one run
    each key appears once, and point entries override covering range deletions;
    newer runs override older runs.
  - *Range-deletion blocks.*
  - *Partitioned filter blocks:* per-table filters split into 16 KiB blocks
    (<= 13,107 keys at 10 bits/key, <= 6,553 at 20 bits/key), so an uncached
    filter costs one small read. Upper levels add `UPPER_LEVEL_BITS = 6` bits
    per key above the table's configured `filter_bits` (`0..=20`, default `10`).
  - *Index blocks:* last key, slot offset, length, and CRC-32C for each data
    and large-entry block.
  - *Footer blocks:* magic, format version, `FileId`, level, boundary, `(boundary,
    job)`, file index + last-file mark, source input IDs, LSN span, key bounds,
    counts, range-deletion/filter/index block lists with CRC-32Cs, and parity
    layout. The **footer hash** recorded in a checkpoint seal is SHA-256 over
    the contiguous index and footer blocks (~200 KiB for a 64 MiB run, **E**).
  - *Striped parity blocks:* `PARITY_GROUP = 16`. Default
    `Parity::OneInSixteen` (15 data + 1 XOR, **6.7%** overhead) covers data,
    range-deletion, filter, index, **and footer** blocks, striped across `G`
    groups (`g, g + G, g + 2G, ...`; 256 groups in 64 MiB rebuilds any single
    block or contiguous 4 MiB burst). Optional `Parity::FourteenPlusTwo` (14+2,
    P and Q, **14.3%** overhead) for single-device nodes rebuilds any two blocks
    per group. Group geometry follows purely from file length and block size.
  - *Trailer block(s):* fixed last slot(s) after parity and outside every parity
    group (not covered by the seal's SHA-256). Lists index and footer locations,
    footer block CRC-32Cs, and every parity block's CRC-32C (~1.1 KiB for a
    64 MiB run, **E**), enabling block-by-block validation when resuming a peer
    transfer inside parity blocks. If damaged, the trailer is deterministically
    rebuilt from the file's content into a temp file and atomically renamed
    before asking a peer.
- **Checkpoint files:** two files per checkpoint — **intent** and **seal**
  ([Section 5](#5-checkpoints-fault-detection-recovery-ladder-and-log-release)).
- **Damage mark:** names the damaged file, block, and failed check.
- **`incoming/`:** partial runs and progress note for an active transfer.
- **`device`:** per-device rate record (`B`, provisional flag, background-run
  bytes written, lowered rate `L`).

Format-defining settings (block size, `table_bytes`, `snapshot_every`,
`tier_ratio`, `piece_bytes`, parity shape, merge rule version, and per-table
`kind`, `filter_bits`, and `appended`) are fixed at format and recorded in every
checkpoint seal. A startup or transfer whose configuration disagrees is refused
with an error naming the mismatched setting.

### 2.5 Two-table in-memory split

Keeping the engine and standby separate (D340, D341) ensures nothing
uncommitted ever enters the store — eliminating rollback logic, protecting
readers from uncommitted speculative state, and requiring zero locks on the
partition thread:

- **Standby store (sole writer, follower thread).** Applies committed records
  into its active reference-counted copy-on-write ordered tree (`MemStore` /
  `DiskStore`). Publishes immutable `Version` / `DiskVersion` snapshots
  (position, active tree root, frozen tables, run list) at least every
  `publish_gap` (2 ms) while dirty, or immediately for waiting readers capped at
  `publish_floor` (100 µs). Publishing uses a try-lock so the standby never
  blocks behind a reader; versions cross to and from the partition thread over
  bounded queues in `zero-rs-base` so the partition thread neither locks nor
  frees them.
- **Engine table (private to partition thread).** Fixed-size arena and indexes
  reserved and touched at startup. Its hash index and the treap that orders
  each table read by range hash keys under a secret drawn once per process, so
  chosen keys cannot crowd one slot or line up as one path (D611). Holds:
  - *Pinned writes:* every write made above `R` (the newest published version
    received by the engine).
  - *Clean entries:* loaded records and writes at or below `R` (evictable).
  - *Known-gap marks:* indicating empty key intervals so resident ranges can be
    served locally.
  - *Pinned range deletions:* `range_slots` (default 1,024) tracking
    `delete_range` operations above `R` so covered keys read as absent.
  - *Counter operand ring:* derived (`engine.pin_bytes / 512` =
    262,144 slots) tracking blind `add` deltas above `R`.
- **Load validity rule.** A record loaded from published version `X` installs
  into the engine table only when `X >= R` and nothing is currently resident for
  that key (loads below `R` are dropped and re-requested; at the start of each
  turn, pending loads install before advancing `R`, and loaders stamp absent
  keys with the newest published version). Any write between `X` and the engine
  head is guaranteed still pinned, so a loaded value never overwrites a newer
  write.

## 3. Application interface

`App::State` remains unchanged for in-memory application state. An application
that declares no tables uses an internal `NoTables` stub and sees zero overhead
or API breakage.

### 3.1 Core types (`crates/core/src/state.rs`)

- **`App::tables(&self) -> &[TableSpec]`** (empty by default, read once at
  start). `TableSpec` is `#[non_exhaustive]`, built via
  `TableSpec::records(id, name)` or `TableSpec::counters(id, name, count)` with
  optional `.point_only()`, `.read_by_apply()`, `.filter_bits(0..=20)`, and
  `.appended()`. `TableId(u16)` values `>= KERNEL_TABLES` (`0xFF00`) are
  reserved for internal kernel tables. New tables may be added across restarts;
  removing a recorded table or changing its kind, `filter_bits`, or `appended`
  flag refuses startup.
  - `TableKind::Records`: arbitrary byte slices per key.
  - `TableKind::Counters`: 1 to 4 wrapping 128-bit signed integers (`i128`) per
    key, updated blindly via `StateWrite::add`. Because addition wraps, grouping
    and order across merges produce identical sums.
- **`StateRead`** (passed as `&dyn StateRead` in `DecideCtx.store` and
  `QueryCtx.store` — trait object rather than type parameter to keep `App`
  signatures simple and decoupled from storage internals):
  - `get(table, key) -> Result<Option<&[u8]>, NotLoaded>`
  - `count(table, key, out: &mut [i128]) -> Result<bool, NotLoaded>`
  - `range(table, KeyRange, limit, visit) -> Result<bool, NotLoaded>` (forward
    or reverse; returns `true` when exhausted)
  - `want(table, key)` (records a key to prefetch without returning a value)
  Makes no allocation, takes no lock, and issues no syscall (checked by
  `crates/engine/tests/resident_store_contract.rs`).
- **`NotLoaded`:** returned on a cache miss. The engine records the miss itself
  and discards whatever that `decide` or `query` invocation returns.
- **`StateWrite`** (passed as `&mut dyn StateWrite` in `ApplyCtx.store` — no
  fallible returns, no general reads, zero disk I/O):
  - `put(table, key, value)`, `delete(table, key)`, `delete_range(table, from, to)`
  - `add(table, key, deltas: &[i128])`
  - `named(table, key) -> Option<&[u8]>` (reads only keys declared by
    `App::apply_reads`; calling `named` on an undeclared key is an application
    bug and panics)
  - `boundary()` (requests a deterministic flush/checkpoint boundary after this
    record)
- **`App::prefetch` / `App::prefetch_query`:** optional hints populating a
  `ReadSet`, invoked on the edge thread and once on the partition thread after a
  miss. Wrong hints affect only latency.
- **`App::apply_reads`:** required schema declaration naming up to 8 keys per
  fact (point reads only, in `.read_by_apply()` tables) that `apply` may read
  via `StateWrite::named`, ensuring replicas and replay preload them before
  calling `apply`.

### 3.2 Per-record limits and refusal rule

Limits are defined in `zero_rs_core::state::limits` (and may only increase in
future releases so older records remain replayable; internal format `KEY_MAX` is
2,048 bytes to leave room for prefixing):

| Limit | Constant | Value |
|---|---|---|
| Key length | `KEY_BYTES` | 1,024 bytes |
| Value length | `VALUE_BYTES` | 1 MiB |
| Records per `range` call | `RANGE_RECORDS` | 4,096 |
| Written key + value bytes per record | `RECORD_BYTES` | 8 MiB |
| Written entries per record (puts + deletes + adds) | `RECORD_ENTRIES` | 4,096 |
| Range deletions per record | `RECORD_RANGE_DELETIONS` | 16 |
| Named keys per fact (`apply_reads`) | `FACT_NAMED` | 8 |
| Distinct named keys per record | `RECORD_NAMED` | 64 |
| Counter integers per key | max counter count | 4 (`i128` each) |

**Exceeding a limit refuses `TooLarge` rather than panicking** (preventing a
single oversized command from knocking replicas out of a group under D356):

1. `apply_reads` counts are checked before `apply`; overflow refuses `TooLarge`
   with zero state mutation.
2. Write limits are counted live inside `apply`; on first breach, further writes
   are dropped (never overflowing reserved room), the command is refused
   `TooLarge` naming the limit and count, and the record is **never logged**.
3. The engine seals its prior clean batch, refuses parked commands `Overloaded`,
   and rebuilds from the standby once at the head (staying in the group; counted
   in `limit_rebuilds`).
4. A partition-level 60 s ring (1,024 entries) remembers breaching commands by
   routing + idempotency key (or payload hash) and refuses retries immediately.
   During the 60 s window following a breach, `apply` runs through a
   pre-reserved single-record **overlay** so distinct breaching commands discard
   only the overlay and refresh `App::State` without rebuilding the warm table.

## 4. Cold commands, parking, and determinism

### 4.1 Edge prefetch and miss handling

After decoding a command, the edge thread runs `App::prefetch` and checks a
4 MiB per-partition array of atomic **residency tags** (written on engine table
install/evict). For keys whose tag is absent, it sends a bounded, droppable hint
to the loader pool (8 threads by default).

On the partition thread, each command proceeds as follows:

1. **Per-key chain check.** If any command is parked and this routing key has a
   chain, query the **idempotency table first**. A repeat of an already-decided
   command never waits behind a chain and releases its stored reply once the
   original record is durable (D38, D161). All other requests for that key join
   the tail of its FIFO chain. (When nothing is parked, this is one branch on a
   counter.)
2. **Idempotency** check on a command's first turn.
3. **Pre-reserved room check.** Confirm the engine table holds free room for one
   max-limit record ([Section 7.2](#72-eviction-and-refusal-never-collapse)) and
   the current batch can accept another entry; otherwise refuse `Overloaded`
   before calling `decide`.
4. **Run hook and `decide`.** Execute `before_decide` and `decide` with a miss
   recorder. If **no miss** occurs: validate `apply_reads` limits, apply facts
   to the engine table, timers, and `App::State`, and append the record to the
   batch (holding the reply until durable). If the encoded record does not fit
   the remaining batch room (D38), discard the run and keep the command at the
   head of its chain without counting against the 8-run cap.
5. **On miss.** Discard everything returned (nothing was applied). First try a
   lock-free **direct read** against the engine's held published version `R`:
   search memory tables newest-first, and if absent, probe resident filters of
   all overlapping runs (10–19 at 100 GiB). If every missed point key is
   resolved (value, deletion, or proven absent by resident filters), re-run
   `decide` immediately in the same turn. Otherwise, park the command under its
   routing key, call `prefetch` once to batch known hints, and submit load
   requests to the loaders. Loaded entries stay pinned for the parked command
   inside `engine.parked_commands_bytes` (so dependent multi-key reads never lose earlier keys).
6. **Turn start.** Install completed loads before advancing `R`. Re-run up to 64
   ready chain heads (oldest first) before new arrivals.
7. **Run limit.** A command unresolved after **8 runs** is refused `Overloaded`.

### 4.2 Bounds and the six causes of `Overloaded`

| Bound | Default | On breach |
|---|---|---|
| Parked commands per partition (`engine.parked_commands_max`) | 4,096 | Refuse new command `Overloaded` |
| Parked commands per tenant (`engine.parked_per_tenant`, via `DecideCtx::tenant`) | 1,024 | Refuse new command `Overloaded` |
| Bytes of parked commands + pinned loads (`engine.parked_commands_bytes`) | 64 MiB | Refuse new command `Overloaded` |
| Loads in flight per partition (`engine.loads_max`) | 1,024 | Refuse new command `Overloaded` |
| Misses recorded in one `decide` run | 256 | Later misses caught on next run |
| `decide` runs per command | 8 | Refuse command `Overloaded` |

Already-parked commands are never refused by new arrivals, and `apply` never
refuses. With tables, `Overloaded` has **six** distinct causes (all immediate,
never deciding anything, never blocking repeats of already-decided commands):

1. Any parked-command or in-flight-load bound above.
2. Standby lag exhausting engine `pin_bytes`, the derived counter operand ring (`pin_bytes / 512`), or `range_slots`.
3. A command exceeding 8 `decide` runs.
4. A load exceeding `engine.load_wait_ms` (default 2,000 ms; failed reads retry
   3 times; checksum failures enter the recovery ladder).
5. Runs owed (`d` = max of primary's owed runs and the `f`-th best counted
   backup's): unrestricted for `d <= 2`, paced to the slower store's retire rate
   for `2 < d <= l0_max` (4), refused past `l0_max`, or refused when fewer than
   `f` backups are within `store_lag_max` (128 MiB).
6. A partition move requested with `MoveMode::Now` pacing that partition's
   intake above `w_p` (counted as `transfer_paced`).

### 4.3 Order, idempotency, timers, and replies

- **Order.** Commands for **one routing key** strictly preserve arrival order
  (FIFO chain). Across **different keys**, a parked command may be decided after
  commands that arrived later; every committed record still receives a single
  total log order, and published items emit in log order. Queries join their
  key's chain and park on miss, preserving the rule that a `query` sees every
  command the partition has decided.
- **Idempotency.** A retry of a command already decided hits the idempotency
  table before the chain and waits only for durability of the original record. A
  retry arriving while the first copy is still parked finds no entry, joins the
  chain behind it, and receives the stored reply once the first copy runs. The
  idempotency window starts at decision time.
- **Timers.** Each `set` assigns a monotonic in-memory `stamp` kept beside the
  timer (never persisted; fresh stamps are assigned on restore). A parked timer
  command carries `(id, stamp)`. Before recording its facts, the engine verifies
  that the timer is still set with that exact stamp — if cancelled or re-set,
  the stale parked command is dropped silently. While parked, `fire_timers`
  skips a timer **only** if its current stamp matches the parked command's
  stamp, so re-set timers and later timers fire on time. On a bound or after 8
  runs, a timer command is dropped and retried after `timer_retry` (10 ms);
  health flags any timer retried 100 consecutive times. A timer command whose
  `apply` breaks a limit of one record (3.2) is recorded as fired with nothing
  else and counted in `timers_dropped` (D72): the copy of the state is taken at
  a position past that record, so the timer does not fire again after the copy
  or after a restart.
- **Replies and leaving.** Parked commands have no reply until decided and
  synced. On step-down, stop, or shutdown, parked commands receive the same
  answer as undecided inbox requests and their loads are dropped.

### 4.4 Determinism across replicas and the simulator

Every record logged contains the exact facts and reply that `decide` produces
against the **complete state** at that record's log position, regardless of what
was cached in memory:

1. Every resident entry exposed by `StateRead` equals the complete state's value
   at the engine's position (by the `X >= R` installation rule).
2. A missed run discards all effects (no facts, replies, state writes,
   idempotency entries, timers, or hook outputs). The recorded run's hook and
   `decide` execute against the final position and timestamp.
3. Cache residency affects only *when* the primary schedules a command across
   distinct keys (just like arrival timing) or whether a bound refuses it.
   Replicas **never** call `decide`; they replay committed facts with `apply`,
   whose inputs (`fact`, `App::State`, and preloaded `named` records) are
   identical everywhere.
4. In the simulator, loaders, flushes, checkpoints, and merges are deterministic
   seed-scheduled steps, verified against a full-map oracle that re-runs hook +
   `decide` on every logged record and application rejection.

## 5. Checkpoints, fault detection, recovery ladder, and log release

### 5.1 Two-file checkpoints: intent and seal

Implemented in `crates/state/src/checkpoint.rs`. Using the existing 32-byte
checksummed snapshot framing (`crates/store/src/snapshot.rs`: magic, version,
LSN, payload length, payload CRC-32C, header CRC-32C, temp-file write + mark +
rename + dir sync + read-back), a checkpoint consists of **two** small files
(estimated ~320 KiB intent and ~64 KiB seal for 1,600 runs at 100 GiB, plus the
small part):

- **Flushes vs. checkpoints.** A `table_bytes` (64 MiB) boundary writes only the
  L0 run file and installs it immediately (freeing the frozen table once no
  version holds it). A `snapshot_every` boundary (or `StateWrite::boundary()`)
  is a flush **plus** the small part (`App::State`, idempotency table, timers)
  and checkpoint files. `snapshot_on_shutdown` is ignored for table
  applications so boundaries stay strictly determined by log position. To keep
  small-part writes below 10% of device write bandwidth `W` at record rate `r`,
  size `snapshot_every >= 10 * S * r / W`.
- **Intent file** (written at boundary `k`): table descriptors, boundary number
  and LSN, merge rule version and in-progress merge cursors, known files +
  pending piece IDs `(b, j)` chosen at or before `k`, and the small part bytes.
- **Seal file** (written once every piece chosen at or before `k` is installed
  and read back): format settings, boundary number and LSN, merge rule version,
  and every file of the list at `k` in `FileId` order with `(id, level, length,
  footer_sha256)`. Contains **zero node-local fields** (no timestamp, node ID,
  or small part, since `App::State` serialization may vary), so seals are
  **byte-identical across replicas**.

**A checkpoint counts (for log release, restart, peer comparison, and transfer)
only once its seal has been read back whole from the device.** Two sealed
checkpoints are kept. When pruning an older checkpoint, its **seal is removed
and the directory synced before removing any run file** that only it referenced,
ensuring startup never reads a seal pointing at intentionally deleted files.

### 5.2 Direct I/O writes, read-back, and fault matrix

Every store file write and read bypasses the OS page cache (`O_DIRECT` on Linux
under both `io_uring` and `std_fs`; `F_NOCACHE` on macOS). A run is written
under a temporary name with striped parity and trailer, synced, **read back
whole from the device** (verifying every block, footer hash, and trailer against
computed parity; overlapped with writing the next file), renamed to `<id>.run`,
and directory-synced before any list names it. The simulated disk models both
direct medium reads and a seeded volatile drive cache that may drop recently
written blocks on crash. Where `Dir::direct()` is unavailable (e.g., `tmpfs`),
startup refuses unless the development-only `read_back_through_cache` flag is
explicitly enabled (reported at start and in stats).

Repairs **never write in place**: repaired files are built under a temp name,
read back directly, and atomically renamed over the damaged file.

| Fault | Detection | Response |
|---|---|---|
| Torn checkpoint file | Temp name + header/payload CRC-32C | Fall back to older sealed checkpoint + log |
| Torn run file | Temp name + direct read-back | Rewrite from log after crash; failed live read-back stops replica while log still covers it |
| Lost directory entry on crash | Missing listed file on open | 5-step recovery ladder |
| Silent bit rot | Block CRC-32C on read, merge, or scrub | Parity repair (ladder step 2), else peer fetch |
| Misdirected write | Embedded `(FileId, block_no)` header + index CRC-32C + read-back | Parity repair (ladder step 2), else peer fetch |
| Lost write | Direct read-back before any list names the run | Rebuilt from log; post-read-back loss caught by scrub/reads and parity/peer |
| Failed read | I/O error | Retry 3 times, then treat as rot (ladder) |
| Failed write or sync | I/O error | Stop replica immediately without retry (D41, D350), including on a single node |
| Full disk (`ENOSPC` / low free) | Pre-write account vs `log_reserve` (default >= 4 GiB) | Delete temp file and wait; store never consumes `log_reserve`. Refusal, not damage |
| Device stall | — | Same backpressure chain; partition thread never blocks |

A per-device **background scrub** (`scrub_rate` default `32 MiB/s`, ~22 hours
for 2.4 TiB across 24 × 100 GiB partitions, **E**) reads past the page cache
across all partitions on the device in turn, repairing damaged blocks from
parity immediately and pausing during any 10-minute background `B` measurement.

### 5.3 Five-step recovery ladder (`crates/state/src/ladder.rs`)

At startup and whenever damage is detected, the first applicable step runs:

1. **Newest sealed checkpoint whole.** Intent, seal, and every listed file pass
   length and footer-hash checks (1,600 parallel reads at 100 GiB, < 0.2 s,
   **E**); replay log after its LSN.
2. **Local parity repair.** Rebuild a damaged trailer in place first (temp file
   + rename), or repair any run where each 16-block group lost at most 1 block
   (2 blocks under `FourteenPlusTwo`).
3. **Older sealed checkpoint + log replay.** Replay writes the same boundaries
   and merge pieces deterministically; any whole file already present under its
   expected `FileId` with matching footer (`boundary`, `job`, `index`, inputs,
   first key; piece complete through its last-file mark) is adopted without
   rewriting.
4. **Peer file fetch (in a group).** Fetch damaged run files by `(id, length,
   footer_hash)` from a peer ([Section 9](#9-snapshots-resumable-catch-up-and-cluster-changes)).
   Moves neither end of the log.
5. **Single-node stop.** If unrecoverable on a single node (e.g., >= 2 damaged
   blocks in one 15+1 group of a file shared by both checkpoints), stop serving
   the partition and name the file and block.

When damage is discovered, a small **damage mark** file is persisted so restarts
know immediately. While active, reads touching other blocks proceed, loads
touching damaged blocks fail after `engine.load_wait_ms`, and merges needing the
file wait until repaired.

### 5.4 Log release floor and range-deletion erasure

- **Log floor (D48).** The store reports the LSN of the **older of the two
  kept sealed checkpoints** as `upto` to `Replica::release` (composed via `min`
  with view, sink, and archive floors). Log holds for catching-up peers remain
  inside cluster `release()`, not in the store's floor; the store's transfer pin
  holds run files only.
- **Startup room check (restating D487).** Because a checkpoint waits for its
  merge pieces while at most `l0_max` runs are owed on a steady primary, startup
  requires `max_batches >= (3 + l0_max) * snapshot_every` — **`7 × 100,000 =
  700,000 <= 1,048,576`** at defaults (safe even at 1 record/batch; operators
  may declare a minimum records-per-batch floor to shrink `max_batches`).
  Immediately after a view change, a promoted primary inheriting up to 9 owed
  runs can temporarily span 11–13 stretches (refusing appends via D320 at
  1 record/batch, fitting easily at >= 20 records/batch, **E**).
- **Range-deletion physical erasure.** At the boundary containing a
  `delete_range`, files wholly inside the range are dropped immediately with
  zero rewrites. Partially overlapping boundary files (<= 2 per run, ~40 files /
  ~2.5 GiB across 19 runs, **E**) are scheduled ahead of all other merge pieces.
  After the **third sealed checkpoint** following the fact, no store file holds
  any byte of the deleted range (except files still pinned by an active view,
  export, or transfer, and cached blocks until evicted).
- **Cryptographic-erasure replica convergence.** Because deterministic run files
  require every replica to apply identical facts, a live group member whose
  local replay would cross a cryptographically erased placement key (where
  `App::decode_fact` returns `DecodeOutcome::Erased { by }`) does not replay
  across the erasure position `q`; it converges by installing a peer sealed
  checkpoint at or past `q` via [Section 9.1](#91-streaming-sealed-checkpoints)
  (see [ERASURE.md](ERASURE.md), Section 8).

## 6. Cross-thread reads at a committed position

Implemented in `crates/state/src/reader.rs` and `crates/state/src/reader/{disk_view,pool}.rs`.

### 6.1 Shared holds and lock-free revocation

- Every published version represents a **committed** position (durable on one
  node; group-committed on a replica). Uncommitted reads are never offered.
- A query calls `Reader::view()`, `Reader::wait(at, timeout)` (default 250 ms,
  returning `Behind` on timeout; wakes via an atomic minimum waited LSN so
  read-your-writes passes the `Lsn` from `Accepted` — 20–200 µs typical lag
  **E**, 1 ms p99 **T**), or `Reader::checkpoint_view(export)` to obtain a
  `View` (`Send + Sync + Clone`). All clones share **one hold** (one version and
  one committed LSN across all threads and streams of a query).
- If the newest version has not changed since the last hold, `view()` reuses it
  without allocation; a new hold occupies a fixed reader slot array.
- Each hold carries one atomic word packing `(calls_in_flight, view_count,
  revoked)`. Calls enter with a **compare-and-swap** incrementing
  `calls_in_flight` that fails if `revoked` is set (`Expired`). On exit, if
  `calls_in_flight` hits `0` with `revoked` set, the last finishing call drops
  the version. No call runs user callbacks (`View::scan` fills a caller-supplied
  `Page`), so a call lasts at most one page.
- **Revocation never waits.** Housekeeping (run on follower and checkpoint
  threads, scanning slots on publish and at most once per `view_check = 10 ms`)
  simply sets `revoked` — dropping the version immediately if idle, or letting
  the last in-flight call release it. The partition thread touches zero reader
  state. Backups expose the exact same `Reader` interface at their committed
  position.

### 6.2 Hold lifetimes and the per-device `ViewPool`

| View kind | Holds | Default hold limit | Resource budget |
|---|---|---|---|
| **Fresh view** (`view` / `wait`) | Memory tables + runs | `DEFAULT_VIEW_HOLD` (`30 s`) | `view_bytes` (`256 MiB` RAM/partition) + device `ViewPool` |
| **Checkpoint view** (`checkpoint_view(false)`) | Runs only (at newest installed boundary) | `DEFAULT_SCAN_HOLD` (`600 s` / 10 min) | Device `ViewPool` |
| **Explicit export** (`checkpoint_view(true)`) | Runs only via hard links in `exports/` (`ExportAwareDir`) | `DEFAULT_EXPORT_HOLD` (`3,600 s` / 1 hour) | Per-partition `export_bytes` (default 10% of store) |

Each store device maintains **one shared `ViewPool`** (`view_pool_bytes`) for
all retired run files held by fresh and checkpoint views across every partition
on that device:

- **Default size:** **`14.0 GiB` per `GB/s` of `min(B, L)`** (`14.0`, `41.9`,
  and `83.8 GiB` at `1`, `3`, and `6 GB/s`, **E**): `30 s` multiplied by the
  merge write pace `0.5 * min(B, L)` (`476.8 MiB/s per GB/s`). Sizing from the
  pace rather than steady device-bound writes preserves the full 30 s hold even
  when a provisional/explicit `B` or lowered `L` binds (and avoids reserving
  per-partition budgets like `8 × 55.2 = 442 GiB` on an 8-partition 6 GB/s
  drive).
- **Fair-share eviction order (`ViewPool::enforce`).** A partition's share is
  `view_pool_bytes / active_partitions_with_views`:
  1. Views older than **30 s** (checkpoint views past the fresh-view guarantee)
     yield first, starting with the partition furthest past its share.
  2. Only when none remain older than 30 s do younger views yield, again from
     the partition furthest past its share. Unpaced retirements (range-deletion
     drops and files retired before a checkpoint view opened) therefore fall on
     their own partition, never a neighbour within its share.
  3. **Promote to export before revoking.** The yielding partition's oldest view
     hard-links its retired files into `exports/` under `export_bytes` (counted
     as `views_made_exports`) and keeps reading — **retaining its original
     `deadline()` (`view_hold` or `scan_hold`), never extending to
     `export_hold`**. An explicit export is refused at start if `export_bytes`
     is full, and a promoted view never displaces an explicit export.
  4. If `export_bytes` cannot fit the files, the hold is revoked
     (`views_revoked_for_budget`). The next call on any clone returns
     `Expired { position, reason, last_key }`, where `last_key` is tracked **per
     clone/stream** so parallel scan streams resume independently on a new view.

### 6.3 Reader API and DataFusion boundary

`View` exposes `position()`, `deadline()`, `get(table, key, out)`,
`count(table, key, out)`, `scan(table, range, after, page)`,
`splits(table, range, parts, out)` (partitioning a range into roughly equal
chunks from last-level index blocks), and `estimate(table, range)` (row and byte
estimates from index/footer counts, targeting within **2×** for ranges >= 1 MiB,
**T**).

A **DataFusion table provider** lives in a layer above `zero-rs-state` (which
has zero Arrow or DataFusion dependencies): it acquires one `View` per query,
pushes key predicates into `KeyRange`, calls `estimate` for planning and
`splits` for parallelism, passes a `View` clone to each stream on the query
thread pool, and drains `scan` page by page without touching any partition
thread.

## 7. Memory accounting, eviction, and refusal

### 7.1 Memory and disk accounts

Every component has an explicit owner and fixed limit. When
`RuntimeConfig::max_state_memory_bytes` (`Builder::max_state_memory_bytes`) is
set, startup verifies via `RuntimeConfig::estimated_state_memory_bytes` that the
sum across all partitions and node pools fits the configured memory limit and
refuses with `RuntimeError::Config` before opening storage or any partition.
Direct I/O keeps store blocks out of the OS page cache (no double caching), and
fixed partition structures are pre-allocated and **touched at startup** so the
partition thread takes zero minor page faults under load.

| Scope & component | Setting / constant | Default | Owner thread |
|---|---|---|---|
| **Node ceiling (optional):** summed tables memory cap | `max_state_memory_bytes` | `None` (unchecked unless configured) | Startup check |
| **Partition:** engine table arena + indexes | `engine.state_table_bytes` | 256 MiB (reserved) | Partition |
| **Partition:** pinned portion of engine table | `engine.pin_bytes` | 128 MiB (within `state_table_bytes`) | Partition |
| **Partition:** counter operand ring | Derived (`engine.pin_bytes / 512`) | 262,144 slots (~16 MiB) | Partition |
| **Partition:** pinned range deletions | `engine.range_slots` | 1,024 (~2 MiB max) | Partition |
| **Partition:** parked commands + loads | `engine.parked_commands_bytes` | 64 MiB (reserved) | Partition |
| **Partition:** post-breach overlay (60 s window) | Fixed (1 max record) | 8 MiB + 4,096 entries (reserved) | Partition |
| **Partition:** residency tags | Fixed | 4 MiB | Partition write / edge read |
| **Partition:** standby active table (`disk_state`) | `disk_state.settings.table_bytes` | 64 MiB logical (~1.5× RAM, **E**) | Follower |
| **Partition:** frozen tables awaiting flush (`disk_state`) | `disk_state.frozen_max` | 2 (`DEFAULT_FROZEN_MAX`) | Follower / checkpoint |
| **Partition:** reader-held memory beyond head | `readers.view_bytes` | 256 MiB | Readers |
| **Partition:** staged `apply_reads` records | Per-record read set (no separate cap) | Bounded by 1 record's reads | Follower |
| **Node:** sharded `BlockCache` (16 shards, `disk_state`) | `disk_state.block_cache_bytes` / `disk_state.cache_account_bytes` | `1 GiB` (grown up to `2 ×` declared filter + index bytes within `cache_account_bytes`) | Loaders / readers |
| **Node:** loader pool | `loaders` | 8 threads (~2.5 MiB pooled 16 KiB buffers, **E**) | Loaders |
| **Device:** merge threads | `disk_state.explicit_merge_threads` / `default_merge_threads_max` | `max(2, ceil(1.2 * min(B, L) / 1 GB/s))` (~260 MiB/thread, **E**; capped at half of shared cores) | Merge |
| **Device:** background scrub | `scrub_rate` | 32 MiB/s (1 scrub/device) | Follower / scrub |

Defaults total **~0.8 GiB per partition** (plus the `1 GiB` shared `BlockCache`
under `disk_state`; enforce a node-wide cap via `max_state_memory_bytes`, with a
minimum practical footprint ~200 MiB using 16 MiB tables).

**Disk budget (for live state `V`, **E**):** levels with 15+1 parity
(`1.17–1.28 V`), superseded runs named by the two kept checkpoints (~1.3 GiB at
default `snapshot_every`, scaling with `snapshot_every`), active merge output +
early held pieces (`2 × merge_threads × piece_bytes`, keeping old count while
draining after `L` drops), owed L0 runs (`<= l0_hard`, ~1 GiB), one per-device
`view_pool_bytes` (`14.0 GiB per GB/s` of `min(B, L)`), `export_bytes` (`0.1 V`),
source `transfer_pin_bytes` (`0.5 V`), receiver incoming copy (up to `2 V` until
install), and the log plus `log_reserve` (default `>= 4 GiB`). At rest a node
uses ~`1.2–1.3 V` plus the log; a source during active catch-up plans ~`2.0 V`
at 1 GB/s (or ~`2.0 V` per partition for 8 partitions sharing a 6 GB/s pool).

### 7.2 Eviction and refusal, never collapse

- **Engine table clock — `apply` never evicts.** Before every `decide`, the
  engine guarantees free room for one max-limit record (8 MiB arena, 4,096 index
  slots, 4,096 ring slots, 16 range slots). Inserts inside `apply` draw solely
  from that reserve. After each record, the clock evicts clean (unpinned)
  entries matching what the record consumed (inspecting <= 256 entries per
  eviction, clearing adjacent known-gap marks). If a pre-`decide` check cannot
  restore full room, the command is refused `Overloaded`. Hinted/background
  loads never consume the reserve.
- **Two-half `BlockCache` (`crates/state/src/cache.rs`).** Sharded across
  `DEFAULT_CACHE_SHARDS = 16` shards, split into two independently
  clock-evicted halves:
  - *Pinned half:* holds filter parts and index blocks of every level
    (prefetched on run install so a new file's first lookup reads no disk). At
    the default `2 × footer bytes`, all live filter and index blocks fit inside
    this half (~2.2% of state for 240 B entries at 10 b/key, **E**).
  - *Data half:* holds data blocks; its clock **never** evicts a filter part or
    index block. When configured above default, data blocks may optionally
    borrow unused room in the pinned half and yield first when filters arrive.
  - *One identity per store (D637):* the partitions of a node share the
    cache, and their run files' ids repeat, since each partition counts its
    boundaries from 1. Each store takes a handle of its own at open
    (`BlockCache::for_store`), whose identity the cache never gives again, and
    every block is held under (identity, file id, place); a store finds only
    its own blocks. A block taken from the cache is used only when the
    checksum its trailer carries is the one the footer or index names for it
    (a compare, nothing computed); one that carries another leaves the cache
    and is read again. The filter parts and index blocks of a run file that is
    unlinked leave the cache with it; its data blocks are left to the data
    clock.
- **Memory tables** are never evicted; they flush at deterministic boundaries.

| Resource at limit | System behavior |
|---|---|
| No pre-reserved room for 1 max record (or `pin_bytes` / ring / ranges full) | Refuse `Overloaded` before `decide`, naming what is full |
| Engine table full with clean entries | Clock-evict between records (never inside `apply`) |
| Parked command / tenant / byte / load cap | Refuse new command `Overloaded` |
| `frozen_max` (2) tables awaiting flush | Follower waits for flush; engine then refuses `Overloaded` at `pin_bytes` |
| `l0_hard` (16) owed runs on a replica | Standby pauses intake for merges (health reports); primary already refuses past `l0_max` (4) |
| `BlockCache` full | Clock-evict within appropriate half; uncacheable reads use caller buffer |
| View lifetime or `ViewPool` full | Promote oldest eligible view to export (same deadline); revoke `Expired` if `export_bytes` full |
| Disk free approaching `log_reserve` | Release transfer/export/view pins, pause merge pieces and flushes, refuse `Overloaded`; log reserve untouched |

Unbounded memory growth, refusal inside `apply`, and heap allocation on the
partition thread after warm-up never occur.

## 8. One backend for state and views

**Decision: one shared sorted-run backend** serves both partition state
(`zero-rs-state`) and disk-backed views (`DiskViewStore` in
`crates/store/src/dview/`).

Views need the exact same primitives: key-ordered runs, blind batched writes at
an LSN, position checkpoints, cross-thread reads, fault tolerance with parity
and scrub, and bounded merge/cache budgets. Maintaining one backend avoids two
on-disk formats to fuzz and harden and lets one block cache and one per-device
merge budget govern the whole node. Front-end differences stay cleanly above the
`Back` trait seam:

- A view store keeps its own write-ahead journal (its projected batches differ
  from the fact log) and flushes on journal thresholds; the state store has no
  journal and flushes at deterministic fact-log boundaries.
- Cross-replica identical files are required for state-store peer repair; view
  stores need not rely on them.

*Current repository status (D814, #330):* `crates/store/src/dview/` now ships
`StateBack` (`crates/store/src/dview/state_back.rs`) unifying `DiskViewStore`
directly over `zero-rs-state` sorted runs, alongside `MemBack` and the legacy
standalone `RunBack` (`DiskViewStore::open_runs`):

- `DiskViewStore::open_state_with_resources` accepts a node-wide
  `StateViewResources` sharing one `zr_state::cache::BlockCache`, merge
  `Pacer`, and `DeviceCounters` across views (`DiskViewStore::open_state`
  creates a per-view `StateViewResources` sized from `DiskViewConfig`).
- Runs use `Parity::OneInSixteen` (15+1 XOR parity self-heal) with
  `scrub_run` in `VerifyAndRepair` mode, `write_run_sync`
  (`crates/state/src/run.rs`) for deterministic single-thread `IoSteps` crash
  testing, and `Reads::Direct` -> `Reads::ThroughCache` fallback on
  `io::ErrorKind::Unsupported`.
- Both `dview_front` and `dview_faults` pass over `state_back`
  (`StateRunsUnderTest`), alongside `crates/store/tests/state_back.rs`.

### 8.1 Streaming namespace migration (D811, #346)

`crates/state/src/ns_migration.rs` and `crates/runtime/src/ns_migration.rs`
implement bounded-memory per-`NamespaceId` migration over `StateStore`,
`DiskTimerWheel`, and `TtlIdempotencyStore`:

- **Two-pass streaming export:** `export_namespace_snapshot_stream` and
  `export_namespace_snapshot_stream_with_budget` page across a pinned
  `StateVersion` (`DEFAULT_EXPORT_PAGE_BYTES = 256 KiB`,
  `DEFAULT_EXPORT_PAGE_ENTRIES = 256`) without buffering the full snapshot in
  RAM.
- **Bounded-batch import & invisible-until-complete marker:**
  `NamespaceBatchImporter`, `NamespaceImportOptions`,
  `import_namespace_snapshot_stream`, `TtlIdempotencyStore::import_batch`, and
  `NamespacePartition::import_namespace_stream` commit bounded batches
  (`DEFAULT_IMPORT_BATCH_BYTES = 512 KiB`,
  `DEFAULT_IMPORT_BATCH_ENTRIES = 1_024`) while persisting a durable
  `__zr_ns_meta__:importing:<ns:16BE>` marker (`NS_IMPORT_MARKER_PREFIX`,
  `NS_IMPORT_MARKER_LEN = 41`, `is_namespace_importing`,
  `NamespaceMigrationError::ImportInProgress`). `DiskTimerWheel` caches the
  importing set (`importing_namespaces`, `refresh_importing_namespaces`,
  `is_namespace_importing`) and `NamespacePartition` suppresses reads and timer
  firing until the verified trailer and delta replay clear the marker.
- **`O(N_tenant)` bounded purge:** `TtlIdempotencyStore::purge_namespace` /
  `purge_namespace_bounded` (`DEFAULT_IDEM_PURGE_BATCH = 512`,
  `DEFAULT_TIMER_PURGE_BATCH = 512`) delete only the dropped namespace's keys
  without scanning other tenants' `idem_exp:` ranges, decrementing Bloom and
  `ram_overflow_count` strictly for deleted `idem_ram:` overflow keys.

## 9. Snapshots, resumable catch-up, and cluster changes

> **Status (D815, #173):** Replicated `disk_state` streaming sealed-checkpoint
> catch-up (§9.1) is now **wired end to end** across `Replica`, `zr-xfer`,
> `zr-follow`, and `GroupPart`:
> - `crates/cluster/src/disk.rs` and `replica.rs` add non-FIFO `SnapId`,
>   `SnapOp`, `SnapWriteOutcome`, `SnapInstallOutcome`, and `SnapDone` via
>   `Replica::set_streaming_snapshots`, `set_resumed_transfer_hint`,
>   `take_snap_ops`, and `snap_done` (keeping `zr_cluster::Output` unchanged).
> - `crates/runtime/src/group.rs` runs a node-wide `TransferWorkerPool`
>   (`TRANSFER_WORKERS = 2`, `zr-xfer-<k>`) calling `serve_snap_chunk` /
>   `write_snap_chunk`, while `zr-follow-<k>` executes install/cancel/seal,
>   `xfer.sync_store_position(&ds.store)`, `step_housekeeping` lease expiry, and
>   `SweepHoldSink` updates.
> - Startup validates `check_disk_log_room(max_batches, snap_every, dc.l0_max, 1)`;
>   D376 boot recovery (`open_group_disk_standby`) clears corrupt checkpoint
>   metadata while preserving intact `.run` files and sets
>   `need_peer_snapshot = true`; live `NeedsPeer` / install failures reset
>   `newest` via `reset_newest(Lsn::ZERO, ...)`; and `GroupPart` hands
>   `copied.disk_version` to `engine.take_version` (retiring the previous
>   version).
> - Receiver seal-hash anchoring (D757) and lease-bounded transfer pins / sweep
>   holds (D758) apply throughout. **Still unimplemented:** single-file peer
>   repair (§9.3, fetching an individual damaged `.run` file without streaming a
>   checkpoint) has no runtime/cluster wiring yet.

### 9.1 Streaming sealed checkpoints

`App::snapshot` and `App::restore` remain unchanged and cover `App::State` (the
small part). Tables have no monolithic snapshot; a lagging replica or move
target receives a **sealed checkpoint as one logical byte stream**:

1. **Stream order.** Seal -> intent -> run files in **sweep order** (last-level
   files starting at the active sweep cursor and wrapping round, then tiered
   levels from deepest up to level 0). Every replica holding that checkpoint
   serves the exact same byte stream. Sending last-level files ahead of the
   sweep lets the source release replaced files as the receiver passes them
   whenever the stream outpaces the sweep.
2. **Framing and disk reservation.** Sent in 1 MiB chunks in windows of 4 (D367,
   D368). Table streams carry **no fixed 16 GiB cap** (unlike in-memory file
   snapshots). Before byte 0, the receiver reserves the total stream size in its
   per-disk reservation ledger against free space minus reserves (`log_reserve`,
   merges, one checkpoint); upon reading the seal (which arrives first), it
   validates fixed format settings (refusing on mismatch) and shrinks the
   reservation to only the runs it does not already hold whole. Running out of
   space returns `Refused` (never stopping the replica).
3. **Skip held files and resume.** Because files are identical across replicas,
   the receiver marks every run it already holds with matching `(id, length,
   footer_hash)` in its `incoming/` progress note (protecting them from local
   merges) and requests the next non-held offset. Partial files survive receiver
   restarts, timeouts, and source changes; switching to a newer checkpoint keeps
   every run common to both seals.
4. **Block-by-block and install verification.** Before sending any byte, the
   source reads and validates the run's contiguous index + footer + trailer
   (checking each block against its CRC list so mid-file source switches
   complete cleanly). On file completion, the receiver validates every block,
   footer hash, and trailer; corruption re-requests at most one 64 MiB file. At
   install, all listed runs are re-verified, moved into place, and
   directory-synced; intent is saved, then **saving the seal is the atomic
   install commit point** (before it, the prior checkpoint stays intact).
5. **Source pin.** Renewable `transfer_hold` (60 s) lease up to
   `transfer_pin_max` (1 hour). Each file is unpinned as soon as the receiver
   advances past its offset. Pins do not outlive a source restart (the receiver
   re-requests the newest checkpoint and keeps matching files).

### 9.2 Rate rule, convergence, and move modes

- **Transfer rate `r`:** `max(512 MiB/s, min(min(B, L), link_rate) / 4)` at
  each end (running at the lesser end's rate: e.g., 715 MiB/s on 3 GB/s,
  745 MiB/s on 6 GB/s over 25 Gb/s, 1,430 MiB/s over 100 Gb/s, **E**). To
  protect log sync p99, all transfer reads on a device together keep at most
  `max(one piece, min(B, L) * transfer_queue_time)` bytes in flight (250 µs
  default).
- **Convergence under load.** A catch-up finishes (body time `T_x = S / r` plus
  install `T_i`, then log tail) when: (1) log written during `T_x + T_i` fits
  the source's log hold room `H - A_0` (default `H = 786,368` batches) and byte
  cap `B_c` (`16 GiB`, binding above ~21.3 KiB/batch); (2) source pin disk stays
  within `transfer_pin_bytes` (`0.5 V`; inside the conditions, the pin may hold
  overlapping sweep pieces for at most `T_x` and `transfer_pin_max`); and (3)
  tail fetch rate `u` and receiver sustainable rate `a = min(path_3, flush,
  merge_cores, device_share)` (`29.5 MiB/s` log per unshared `1 GB/s` device at
  uniform keys, **E**) exceed source log growth `w`. Outside these conditions,
  the replica stays behind and reports why.
- **Move modes.** `MoveMode::WhenAble` (default) waits up to `move_wait`
  (1 hour) without pacing the partition. `MoveMode::Now` paces **that partition
  alone** to `w_p` during body, install, and (if `w >= a`) tail, terminating at
  the first of completion, end time, `transfer_pin_max`, view change, or
  restart. Within `transfer_pin_max` (1 hour) at full device rate, `now` moves
  up to ~740 GiB (3 GB/s), ~760 GiB (6 GB/s, 25 Gb/s link), or ~1,050 GiB
  (6 GB/s, 100 Gb/s link) (**E**); larger hot stores require `when_able` under
  lower load, higher `transfer_pin_max`, or multi-round delta transfers.

### 9.3 Single-file peer repair

To repair a damaged run unrecoverable by local parity (ladder step 4), a
replica — **primary or backup** — fetches only the named file `(id, length,
footer_hash)` into `incoming/`, verifies hash and direct read-back, and renames
it over the damaged file. Neither end of the log moves, and views/sinks stay
untouched. If no peer still holds that run, a **backup** may fetch a peer's
newest checkpoint at or above its own standby LSN (still without moving log
bounds); a primary never installs a peer checkpoint (D372, D376, D377). If a
primary's damage is not repaired within `repair_max = max(10 s, 2 * bytes / r)`,
it gives up its view once for that damaged `FileId`.

### 9.4 Touchpoints in `crates/cluster`

1. **Resumable non-sequential transfer offsets** (hard requirement for
   multi-round shrinking catch-ups): `SnapWrite` response returns the next
   desired offset (skipping held files); startup reports interrupted transfers;
   streaming stores omit the fixed 16 GiB snapshot cap.
2. **Serving a pinned non-newest checkpoint:** answer `SnapRead` for the
   requested `lsn` while the store holds its pin (already largely supported;
   verified jointly with log holds).
3. **Log hold kept in cluster `release()`:** no store-floor transfer hold. A
   lost round that skipped already-held runs is exempted from inter-round wait
   backoff (since every round opens at byte 0 to read the seal first).
4. **Named-file repair fetch:** request runs by `(id, length, footer_hash)`
   (control class request, bulk class response) without moving log bounds.
5. **49-byte store status tail in `PrepareOk` (peer version 2):** little-endian
   `applied: u64` (`0..8`), `runs_owed: u64` (`8..16`), `sealed_boundary: u64`
   (`16..24`), `sealed_position: u64` (`24..32`), `seal_hash: [u8; 16]`
   (`32..48`, first 16 bytes of SHA-256 of seal payload), `flags: u8` (`48`:
   bit 0 receiving checkpoint, bit 1 partition has tables). All-zero means no
   tables (backward compatible with version 1). Primaries compare backup
   `seal_hash` against a 64-entry `SealRing` (`SEAL_RING_CAP = 64`) of recent
   seals, flagging any byte difference in health (older reports are counted as
   uncompared, never as mismatches).
6. **Bounded primary step-down with reason:** driver may trigger view change
   for `behind` (> `store_lag_max + pipeline` or reaching `l0_hard`) or
   `damage` (past `repair_max`), **at most once per cause** and never when alone
   or when every heard peer already led since the newest batch's view. Persisted
   in superblock format 4 (bytes `2208..2352`, placed and not yet written: `behind_view: u64`,
   `damage_view: u64`, `damage_count: u8`, `flags: u8`, 6 zero bytes,
   `damage_files: [u64; 15]`) inside the existing two-copy `start_view_change`
   write.
7. **Optional move log room sizing:** raising the move hold window on a source
   (12–41 GiB at 100 GiB, **E**) reduces how deeply `MoveMode::Now` must pace.

## 10. `unsafe` policy

**Zero `unsafe` code in `zero-rs-state`.** Both `crates/state/src/lib.rs` and
`crates/engine/src/lib.rs` enforce `#![forbid(unsafe_code)]`. All `unsafe` stays
confined to `zero-rs-base` (bounded cross-thread queues verified under `loom`)
and `zero-rs-io` (Miri-checked direct I/O descriptors and the public `AlignedBuf`
pool, handling unaligned offsets for `O_DIRECT` on Linux and `F_NOCACHE` on
macOS).

Instead of unsafe tricks, `zero-rs-state` uses single-owner tables, arena and
block byte slices indexed by integer offset (bounds checks cost <= 3% of a
scan, **E**), standard-library `Arc` for published versions, and an atomic CAS
word guarding a `RwLock` so readers never meet a writer. Removing that lock
would save only ~20 ns on a 200–1,200 ns read (**E**); pointer-linked tables
would be reconsidered (inside `zero-rs-base` under `loom` and Miri) only if
benchmarks prove index checks miss path 1 targets.

## 11. Touchpoints with `docs/GUARANTEES.md`

| # | Area in [GUARANTEES.md](GUARANTEES.md) | Effect for partitions with tables |
|---|---|---|
| 1 | `query` sees every decided command, held until durable | **Kept** verbatim (`query` stays on partition thread). |
| 2 | Cross-thread `Reader` | **New, narrower than `query`:** reads one committed position (reported by `View::position()`), monotonic per reader on one replica, shared across all threads of one `View`. Read-your-writes uses `wait(at, timeout)`. |
| 3 | Read-after-write by position | **Extended:** `Reader::wait(position, timeout)` matches existing `after`. |
| 4 | Command ordering within a partition | **Kept with cross-key caveat:** single log order and per-key arrival order remain exact; commands for *different* keys may decide ahead of a parked cold command. |
| 5 | Rebuilding a damaged newest snapshot (D48) | **Narrowed on one node (to hardware physics):** damaged intent/seal or files unique to newest checkpoint rebuild from older checkpoint + log; every run is direct-read-back before log release and carries parity (15+1 or 14+2). Multi-block same-group failure in a shared run is fetched from a peer in a group, or stops a single node naming file and block. `read_back_through_cache` weakens lost-write detection and is flagged at start. |
| 6 | Releasing committed batches behind older snapshot | **Reworded:** "snapshot" becomes sealed checkpoint (all listed runs + seal read back directly); peer catch-up holds live in cluster `release()`. |
| 7 | Lagging replica recovery via snapshot | **Reworded / improved:** transfers intent + seal + missing runs; per-file and pre-install verification; resumes after interruption. |
| 8 | Periodic standby snapshots (`snapshot_every`) | **Reworded:** checkpoints fall on multiples of `snapshot_every` or `boundary()`; `table_bytes` flushes write no small part; none at shutdown. |
| 9 | Log does not fill for want of a snapshot (D486–D488) | **Narrowed:** checkpoints wait for merge pieces and disk space. Startup requires `max_batches >= (3 + l0_max) * snapshot_every` (7× default); sustained device shortfall or a promoted primary carrying up to 9 owed runs at 1 record/batch may refuse appends via D320. |
| 10 | Post-release damaged snapshot recovery (D376) | **Gained (in a group):** primary or backup fetches the named damaged run from a peer without moving either end of the log. |
| 11 | Views/sinks not auto-rebuilt from a peer (D380) | **Kept** unchanged. |
| 12 | Running without snapshots | **New refusal:** applications declaring tables refuse to start with snapshots disabled. |
| 13 | Causes of `Overloaded` | **Six table causes documented** ([Section 4.2](#42-bounds-and-the-six-causes-of-overloaded)); all immediate with nothing decided. |
| 14 | Failed write/sync stops replica without retry (D41, D350) | **Narrowed on a single node:** failed background write/sync of a run, merge, or checkpoint stops a single node as well as a group replica. |
| 15 | Repeats of durable commands answer immediately | **Kept:** idempotency table is queried *before* joining a parked key chain; only retries of an undecided parked command wait behind that command. |
| 16 | Timer firing (`App::on_timer`) | **New text:** parked timer commands decide once data loads only if the same timer `(id, stamp)` is still set; cancelled or replaced timers never fire; never lost or refused. |
| 17 | Physical erasure of `delete_range` | **New:** gone from store files after 3 sealed checkpoints plus active view, export, or transfer holds (subject to disk space, damage marks, cache eviction, `incoming/`, and offline replicas). |
| 18 | Catch-up convergence and moves under steady load | **Narrowed in words:** completes only while transfer outpaces load ([Section 9.2](#92-rate-rule-convergence-and-move-modes)); otherwise stays behind and reports why. Primary is unpaced except for an in-condition sweep hold or an explicit `MoveMode::Now` move (pacing that partition alone, capped at `transfer_pin_max`, ~740–1,050 GiB at full device rate without delta rounds). |
| 19 | Serving time after view change | **New, bounded:** expressed in settings (`(1 + f)` election timeouts + max of applying `<= store_lag_max` and flushing memory tables; refuses `Overloaded` meanwhile; estimated 2–2.5 s single partition, 3–4 s for 4 partitions once measured). |
