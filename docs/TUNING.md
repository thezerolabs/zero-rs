# Tuning

How zero-rs trades processors and memory for latency, what the host is
assumed to provide, and what it costs. The decisions named here as `DX12nnn`
are in [DX_DECISIONS.md](DX_DECISIONS.md) (sequential `D<n>` rows are in
[DECISIONS.md](DECISIONS.md)).

Everything below says what the code does. Where a part was not run on a host
set up as described, it says so.

## Two profiles

A runtime runs in one of two profiles, `zero_rs_runtime::Profile`.

- **`Frugal`**, the default. A partition with nothing to do looks again
  `spin` times (2 000 by default) and then sleeps: it parks, naps, or waits
  in its io_uring ring, until a command, a completion or a timer wakes it.
  A sender that finds it asleep wakes it with a system call. An edge thread
  of the server waits in the system for at most 100 ms when it has nothing
  to do. No memory setting is on. This is what the code did before the
  profiles were added (DX12111).
- **`Latency`**. A partition never sleeps: after a turn with no work it
  calls `std::hint::spin_loop()` and turns again, looking at its queue, its
  ring (or, in a replication group, its peer and disk inbox), and its timers
  each time. Both single-node partitions and replicas of a group support this
  profile. Its sleep counts (`Handle::sleeps`, and for a group replica its
  hand sleep count in `GroupStats`) stay at zero, and no sender ever has to
  wake it. An edge thread polls its sockets without waiting and never tells
  its port it sleeps. Every memory setting is on. The logs go through the
  page cache, as in the frugal profile: writing them past it (`direct_io`)
  is a setting of its own, off in both profiles (see "What was run").

Choosing one:

```rust
let runtime = Runtime::builder(app)
    .dir(path)
    .profile(Profile::Latency)
    .configure(|cfg| cfg.pin_from = Some(2))
    .start()?;
```

`Builder::profile`, `RuntimeConfig::for_profile` and
`RuntimeConfig::set_profile` set the profile together with the settings it
chooses (the table below). A setting changed after that keeps the change.
`RuntimeConfig::default()` is the frugal profile.

In the frugal profile, pin the partitions (`pin_from`) with durable writes
through io_uring only after measuring: there, the kernel's threads that
sync a partition's log run on the partition's one processor (see "Threads
that are not pinned"), and one caller with durable writes had twice the
median of unpinned partitions on the build server. The pinning itself was
not shown to cost anything: with `--uring off` the ranges of pinned and
unpinned partitions overlapped, and they overlapped once those threads were
kept off (see "What was run"); overlapping ranges show no difference, not
that there is none. The latency profile keeps them off. With durable writes
the latency profile is not shown to help either.

A server follows the profile of the runtime it serves unless
`ServerConfig::profile` says otherwise. The bench takes
`zr-bench <mode> --profile latency --pin-from N`, and for a run with a
server (`network`, `h3`, `all`) `--edge-pin-from E` as well, which pins the
server's edges from processor `E` and puts their processors in the
runtime's `keep_off`; a run that starts no server (`closed`, `open`) pins
no edge and keeps nothing off for one. `--prefault on|off` overrides the
profile's choice of `prefault`, and `--direct-io on|off` sets `direct_io`,
which no profile sets. In `zr-bench cluster`, `--pin-from N` pins
node `n`'s partitions from processor `N + n * partitions`.

### What the latency profile refuses

It takes a processor for each partition and each edge, and leaves at least
one for the runtime's threads that are not pinned, so it refuses to start,
before anything is opened, where it cannot have them:

| Where | Refused with |
| :--- | :--- |
| `RuntimeConfig::pin_from` not set | `RuntimeError::Config` |
| A system that cannot pin a thread (any but Linux) | `RuntimeError::Pin` |
| A latency edge with `ServerConfig::pin_from` not set, on a system that cannot pin, on a processor a partition is pinned to, or on one the runtime's `keep_off` does not name | `ServerError::Config` |
| A partition pinned to a processor `RuntimeConfig::keep_off` names | `RuntimeError::Pin` |
| The partitions' processors and those `keep_off` names take every processor the runtime may run on, leaving none for its threads that are not pinned | `RuntimeError::Config`, which says how many processors are needed and how many it may run on |
| A latency edge over a frugal runtime whose `Health::refused` names `keep_off` (its threads that are not pinned share the processors `keep_off` names, the edges' among them) | `ServerError::Config`, with the same two counts |

In either profile, a partition's processor outside the set the starting
thread may run on, or numbered 1 024 or more, refuses the start with
`RuntimeError::Pin`, and a pin the system refuses does too (DX12104). On a
system that cannot pin, the frugal profile starts its partitions unpinned
and names `pin_from` in `Health::refused` (DX12105).

## The settings

| Setting | Frugal | Latency | What it does | Where the system refuses it | Does a refusal stop a latency start? |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `RuntimeConfig::profile` | `Frugal` | `Latency` | Whether partitions sleep. | | |
| `RuntimeConfig::pin_from` | not set | must be set | Pins partition `i` to processor `pin_from + i`. | A processor the process may not run on; any system but Linux. | Yes |
| `ServerConfig::pin_from` | not set | must be set | Pins edge `i` to processor `pin_from + i`. | As above. | Yes |
| `RuntimeConfig::keep_off` | empty | must hold the edges' processors | Processors the runtime's threads that are not pinned keep off, as they keep off the partitions'. `ServerConfig::edge_cores` gives the edges'. | | Yes: for a latency edge it does not name, or over a runtime that could not keep to it (a `ServerError::Config`), and where it and the partitions leave no processor for the threads that are not pinned (a `RuntimeError::Config`) |
| `RuntimeConfig::call_spin` | 0 | 50 µs | How long a caller waiting for an answer looks for it before it sleeps. Every call a `Handle` gives out carries it, and `Call::wait` spends it on the caller's processor; an answer that comes meanwhile wakes nobody (DX12114, revisited). Only `Call::wait` spends it: `Call::wait_timeout`, `.await`, and a subscription's `recv` and `recv_timeout` do not. | | |
| `RuntimeConfig::huge_pages` | off | on | Offers huge pages to each region of the process's private writable memory that spans 2 MiB or more, at the end of the start, before it is touched. | Transparent huge pages missing or `never`; any system but Linux. | No |
| `RuntimeConfig::prefault` | off | on | Touches every page of the process's private writable memory at the end of the start (queues, slabs, staging buffers, the threads' stacks, the heap), what an edge port adds when it is opened, and, on each edge's thread as it starts, the whole regions that hold its read buffers and its stack. | Linux before 5.14; any system but Linux. | No |
| `RuntimeConfig::lock_memory` | off | on | Locks all of the process's memory, now and as it grows. | A finite limit on locked memory without `CAP_IPC_LOCK`; any system but Linux. | No |
| `RuntimeConfig::local_memory` | off | on | Spawns and pins each partition's thread first, allocates its state and queue (and, on a single node, opens its log and snapshot store) inside that pinned thread, and touches there the newly mapped memory together with the thread's stack. Hooks, views, sinks, follower standbys, and (for a replica of a group) batch disk stores are created on the starting thread, so threads they spawn are not left on a partition's processor and unpinned workers do not place their memory there. Without it, single-node hooks are made once the partition's log and snapshots are open. | No `pin_from`; Linux before 5.14 (touching only); any system but Linux. | No |
| `RuntimeConfig::direct_io` | off | off | Off in both profiles: measured on one virtual machine's disk only, it showed no lower tail in the latency profile (see "What was run"), so it is for the application to try on its own storage. Writes the partitions' logs past the page cache: each batch, padded to the file system's alignment, in one write that is its own sync (`O_DIRECT`, `RWF_DSYNC`), on io_uring (D401, D404). The log builds each batch in memory on the alignment such a write needs, which the write is made from without a copy (`File::begin_write_sync_from`, `File::direct_mem_align`; `StdStats::direct_staged` counts the copies made otherwise, `StdStats::padding_bytes` the padding). Found by trying as the runtime starts: its storage makes a file in its directory, writes one aligned block to it that way, and removes it (`Storage::write_direct`, `Dir::direct`). The snapshots still go through the page cache. `zr-bench --direct-io on\|off` sets it. | A storage that does not say how (only `DirStorage` on a `StdDir` does), files not written through io_uring, a file system that does not say how direct writes must be aligned (`statx` with `STATX_DIOALIGN`, Linux 6.1) or refuses the write, a replica of a group; any system but Linux. | No |

Each refused setting is named, with why, in `Health::refused`, and the
runtime starts and serves; a refusal does not make `Health::is_ok` false.
`zr-bench` prints each one at the start (`refused lock_memory: ...`). Only
pinning, and a processor left for the threads that are not pinned, stop a
latency start: spinning without a processor of its own, or beside threads
that take turns with it, does harm, which none of the memory refusals does
(DX12121, DX12209).

A server's edge, which starts after the runtime, looks on its own thread,
where `huge_pages` or `prefault` is on, for the regions of memory that hold
its working space for reads (through which the bytes of every connection it
holds pass, and HTTP/3's datagrams) and its thread's stack, then offers huge
pages to them where `huge_pages` is on and touches them where `prefault` is
(DX12203). Each region is taken whole, not only the buffer in it: for the
working space, the allocator's region or the heap that holds it, with
whatever else is there; for the stack, all of it. Memory that comes after
that (a log's next segment, a connection's own buffers, a map that grows)
is not touched; where `lock_memory` is taken, the system faults it in as it
is mapped (DX12119).

### Threads that are not pinned

With `pin_from` set, in either profile, the threads the runtime starts
without a processor of their own (those that write and sync a log where
io_uring is not used, those that prepare a log's next file, the followers,
the blob workers, the stall watch, and in a replication group each
partition's disk thread and TCP peer link threads, including inbound reader
threads) are kept off the partitions' processors and share the rest. Where
every processor the process may run on has a partition, the frugal profile
starts, they share all of them, and `Health::refused` names `pin_from`; the
latency profile refuses that start.

The kernel has threads of its own for a partition's io_uring rings
(`iou-wrk-<the partition thread's id>`), which run each data sync of its
log and the write linked before it. They may run where the thread that
made the ring may: a pinned partition's one processor. In the latency
profile, where that thread never sleeps, they waited there about one second
in eighteen; each ring of a partition in the latency profile asks the
kernel, as it is made, to keep them to the processors the runtime's other
threads keep to (`IORING_REGISTER_IOWQ_AFF`; DX12401, DX12403). Where the
kernel refuses, they stay where they were; `StdStats::ring_workers_kept`
and `ring_workers_refused` count the rings that asked, and `zr-bench`
prints both. The frugal profile asks nothing, so a pinned frugal partition
still shares its processor with them (DX12404, DX12406).

The runtime is started before the server, so it is told the edges'
processors at its start: `RuntimeConfig::keep_off`, which
`ServerConfig::edge_cores` gives. Its unpinned threads then keep off those
too, and so do the partitions' threads where the partitions are not pinned.
A latency edge on a processor `keep_off` does not name refuses the server's
start; a frugal one does not. Where nothing is left once the partitions'
processors and those of `keep_off` are taken out, the latency profile
refuses to start (`RuntimeError::Config`, with how many processors it needs
and how many it may run on); the frugal profile starts, its threads share
the processors of `keep_off`, `Health::refused` names `keep_off`, and a
latency edge over it refuses the server's start, since those threads would
take turns with the edge (DX12202, DX12209). A processor in `keep_off` that
the process may not run on anyway is passed over; with no partition pinned
and only such processors named, the threads start as without `keep_off`
(DX12211).

```rust
let server = ServerConfig { edges: 2, pin_from: Some(6), ..ServerConfig::default() };
let runtime = Runtime::builder(app)
    .dir(path)
    .profile(Profile::Latency)
    .configure(|cfg| {
        cfg.pin_from = Some(2);
        cfg.keep_off = server.edge_cores();
    })
    .start()?;
```

## The host

The runtime changes no setting of the system. The latency profile assumes a
host set up as below; none of this was run on such a host (see the last
section).

- **Processors set aside.** The processors given to partitions and edges
  should run nothing else: kept from the scheduler's general use (for
  example `isolcpus=` on the kernel's command line), with the periodic tick
  stopped while one thread runs there (`nohz_full=`) and deferred kernel
  work moved off them (`rcu_nocbs=`). The runtime pins only within the set
  of processors the thread that starts it may run on, so start the process
  with a set that holds the set-aside processors (for example under
  `taskset -c`), or the pins are refused.
- **Interrupts.** Device interrupts, and the interrupts of the network
  card's queues, should go to processors that no partition or edge is
  pinned to (`/proc/irq/*/smp_affinity`, and the configuration of
  `irqbalance` where it runs).
- **The processor's governor.** A spinning thread keeps its processor busy,
  so it does not enter an idle state; the governor still sets its clock.
  The `performance` governor keeps the clock high. On a virtual machine this
  is the host's setting, not the guest's.
- **Transparent huge pages.** `huge_pages` needs the mode `madvise` or
  `always` (`/sys/kernel/mm/transparent_hugepage/enabled`); with `never` it
  is refused. With `always`, large regions are given huge pages anyway.
  Where the system compacts memory for a region on its first touch, that
  wait comes at the start under `prefault`, not on a command.
- **Locked memory.** `lock_memory` needs `ulimit -l unlimited` (for a
  service, `LimitMEMLOCK=infinity`) or the capability `CAP_IPC_LOCK`. Under
  a finite limit it is refused: memory locked as it grows would make every
  allocation past the limit fail (DX12120). The host must have the memory
  to keep all of the process resident.
- **Memory nodes.** `local_memory` matters on a host with more than one
  memory node: a page goes to the node of the processor that first touches
  it. Choose `pin_from` so the partitions fall on the node's processors
  where their memory should be.

## What it costs

- **A processor for each partition and each latency edge, all the time.**
  Each is at full use whether there is load or not. A runtime with `N`
  partitions served by `E` edges in the latency profile takes `N + E`
  processors, and the threads that are not pinned share what is left, which
  must be one processor at least.
- **Memory.** `prefault` makes every page of the process's private writable
  memory resident at the start, including the unused parts of the threads'
  stacks and anything else the process has reserved; two runtimes in one
  process each touch all of it. `huge_pages` backs the regions it is given
  with 2 MiB pages, so what they hold in memory is counted in 2 MiB steps.
  `lock_memory` keeps all of it resident for the life of the process.
  Measured on the Linux build server (4 partitions in memory,
  `zr-bench closed`): about 85 MB resident once started in the frugal
  profile, about 102 MB in the latency profile with `prefault`, and about
  85 MB in the latency profile with `prefault` off, which then grew to about
  104 MB in half of the runs.
- **Start time.** `prefault` and `local_memory` add the touching of the
  process's memory, and opening each partition sequentially inside its own
  pinned thread before the runtime begins serving, to the start. Not
  measured.
- **Nothing on the path of a command.** No setting adds an allocation, a
  lock or a system call to a command's path.

## What was run

Run on a Linux build server, a shared virtual machine with no processor set
aside (kernel 6.8, 12 processors, one memory node, transparent huge pages
`madvise`, a limit on locked memory of 6 166 320 KiB, not root): the
profile's tests (in the latency profile, partitions on memory, on io_uring
and on helper threads never slept; in the frugal profile every partition had
parked after a second without load), and the memory settings (`prefault`,
`huge_pages` and `local_memory` taken; `lock_memory` refused, as it should
be under a finite limit).

A timing comparison was run there too, in 8 interleaved rounds, against a
build that has neither the profiles nor the reply without a system call. On a
shared machine with no processor set aside, these figures are not a claim
of a gain:

- With default settings, nothing told the build with these changes from the
  one without: in every row, the ranges over the rounds overlapped.
- In the latency profile, one caller in memory had a lower p99.9 (13.6 to
  29.7 µs, against 31.2 to 79.9 µs without the changes), and no clear
  difference at p99.
- In the latency profile, one caller with durable writes had a higher p99:
  1 999 to 3 211 µs, against 393 to 1 638 µs with default settings. The
  kernel's threads that sync the log were waiting on the partition's
  processor behind its thread, which never sleeps (DX12401). They are now
  kept off it (DX12403), which repairs that: `/proc` shows them allowed only
  on the other processors, and a test checks it. It is kept as that repair,
  not for a speed shown. A second comparison of 8 interleaved rounds gave
  p99 590 to 2 556 µs (median 1 524), against 2 490 to 2 818 µs (median
  2 654) before: below the whole of the earlier range in 7 rounds of 8 and
  inside it in one (DX12405). At p99.9 it did not improve: 1 901 to
  5 243 µs against 3 867 to 4 063 µs, above all of the earlier range in 3
  rounds. Nor is the latency profile shown to match the default: with
  default settings at the same build p99 was 516 to 1 507 µs in that
  comparison, and the latency profile's was above that whole range in 4
  rounds of 8. The fix was measured with the logs written through the
  page cache only.
- In the frugal profile with the partitions pinned, one caller with durable
  writes had twice the median: 401 to 770 µs, against 176 to 377 µs
  unpinned. The figures point to the same cause: in the second comparison
  the median was 434 to 786 µs pinned, 434 to 557 µs with the threads of
  DX12110 let back onto the partitions' processors (so not DX12110), 217 to
  770 µs (217 to 320 µs in 6 rounds of 8) with the kernel's threads kept
  off, and 209 to 451 µs unpinned; with `--uring off`, 250 to 524 µs pinned
  against 209 to 369 µs unpinned, ranges that overlap (DX12406). The frugal
  profile is left as it is.
- With the logs written past the page cache (`direct_io`) in the latency
  profile, against the same build through the page cache, 8 interleaved
  rounds (DX12412): every range overlapped, at one caller and with 4 × 64
  callers, at p99 and at p99.9. One caller: p99 655 to 2 687 µs (median
  1 770) past it, 836 to 3 277 µs (median 1 475) through it; p99.9 1 901
  to 4 981 µs (median 3 801) and 2 294 to 6 423 µs (median 3 375). 4 × 64:
  p99 2 687 to 5 636 µs (median 3 015) and 2 556 to 9 175 µs (median
  3 441); p99.9 4 325 to 9 175 µs (median 5 898) and 4 850 to 22 020 µs
  (median 7 143). So `direct_io` is off in both profiles (DX12415). This
  was one disk, the server's virtual one (no polled queues, write cache
  write-back), under one kernel, 6.8.
- Polled completions (`IORING_SETUP_IOPOLL`) and a kernel thread polling
  the submissions (`IORING_SETUP_SQPOLL`) were tried on that disk too, and
  are not used (DX12410, DX12411).

These figures come from one virtual machine, one disk and one kernel.
Whether the profile's settings are kept, and whether `direct_io` should be
on anywhere by default, is decided by a run on a machine with processors
set aside and NVMe storage (`TODO.md`, "Measure on real hardware").

Not run: a host with processors set aside, interrupts moved or a governor
set; transparent huge pages `always` or `never`; the lock taken (no limit,
or the capability); more than one memory node, so the placement of each
partition's memory was not seen; any system but Linux, where nothing can be
pinned, the latency profile refuses to start and every memory setting is
refused.

## Replica log and file systems

A replicated partition can keep its log in one file per batch (the default in
`GroupConfig::new`) or in pre-written, fixed-size format-4 segment files
(`GroupConfig::with_segments`). Existing directories always auto-detect their
store kind from the superblock when reopened.

A new log in segments is sealed under a secret drawn at random at its first
start, unless `GroupConfig::with_segment_secret` gives one. The secret is
recorded in the superblock before the first segment is written, on a
replica started without a format or whose superblock was made again too,
and in every segment header; a start that finds it in a header and not in
the superblock records it there (D629). A log written by 0.3.1 keeps the secret it was
written with, which 0.3.1 derived from the cluster id, the partition and
the routing key. To give such a log a random secret, rebuild the replica
from its peers on an empty directory, one replica at a time
([OPERATIONS.md](OPERATIONS.md), "Lost or damaged replica", option A)
(D602).

With the segment store enabled:

- Each new segment file is written through with zeros and synced ahead of the
  append path so appends land inside allocated, initialized space rather than
  extending the file or converting unwritten extents.
- Released segments can be zero-filled in place and held as pooled files
  (`GroupConfig::with_reuse_segments`) so future segment rolls rename an
  already-initialized file instead of creating a new one and discarding
  extents.
- Steady-state appends use data-only durable writes
  (`GroupConfig::with_data_sync_writes`, enabled by default for segments) and
  coalesce contiguous queued appends with shared completion marks
  (`GroupConfig::with_group_appends`, enabled by default for segments),
  acknowledging only the unbroken durable prefix and stopping without retry on
  any write or sync error. A lone steady-state batch performs two durable
  writes (frame write and covering mark) and zero directory syncs once the
  next segment is ready. Readers use the store's in-memory segment index and
  never list the log directory.

### In-place vs copy-on-write file systems

Correctness never depends on the file system's allocation strategy: segment
recovery relies only on explicit segment headers, hash-chained frames,
completion marks, and durable flushes. Latency and write amplification do
depend on how the file system handles data-only overwrites of initialized
space:

- **ext4 and XFS (in-place update file systems).** Writing over pre-written,
  zero-filled blocks inside a fixed-size segment file avoids file-size growth
  and unwritten-extent conversion, so data-only durability avoids committing
  a metadata journal transaction on steady-state appends once the next segment
  is prepared. *Not yet measured on target NVMe or server hardware*; verify on
  the deployment machine by running `zr-bench cluster` with
  `ZR_BENCH_STORE=segments` and inspecting the reported segment counters and
  `/proc/fs/jbd2` ext4 journal commit count delta (reported as `n/a` when not
  running on ext4 or when `/proc/fs/jbd2` is unreadable).
- **btrfs, ZFS, and APFS (copy-on-write file systems).** Copy-on-write file
  systems never overwrite live blocks in place: every write allocates new
  blocks and updates metadata trees (and intent logs where present). Pre-filling
  and reusing segment files therefore does **not** eliminate metadata commit
  work on btrfs, ZFS, or APFS, though segment indexing still removes per-batch
  file creation and reader directory listings and correctness is unaffected.

### Durability paths by platform and backend

- **Linux with `io_uring` and direct I/O (`GroupConfig::with_segment_direct_io(true)`).**
  Aligned asynchronous writes into a direct-opened file (`direct_align() > 1`)
  issue a single `O_DIRECT` + `RWF_DSYNC` operation from aligned memory without
  a separate sync barrier. Unaligned writes or unsupported filesystems fall
  back cleanly to cached writes.
- **Linux with `io_uring` through the page cache.** Asynchronous writes submit
  a write linked with a data-only sync (`fdatasync` / `IORING_FSYNC_DATASYNC`).
- **Linux without `io_uring` (standard filesystem backend).** Writes go through
  the standard positional write path followed by `fdatasync` (or full device
  sync when explicitly configured).
- **macOS.** Data durability goes through full-flush semantics (`F_FULLFSYNC`),
  never bare `fsync`, to flush volatile drive write caches; directory syncs
  follow the same rule. Because macOS runs on APFS and issues full flushes,
  per-append latency is governed by `F_FULLFSYNC` and APFS copy-on-write
  metadata commits rather than in-place `RWF_DSYNC`.

### Storage capacity watermarks (`RuntimeConfig::storage_watermark`)

Enable `Builder::storage_watermark(RuntimeWatermarkConfig::new())` in
production deployments to reserve the final `10%` of device capacity for
consensus replication, snapshots, WAL/replica log release, staged-blob sweeps,
and crash recovery:

- At `warn_pct` (`80%` default), `zr-watch` triggers registered
  `Builder::blob_cache_evictor` caches (`EvictableBlobCache`) down toward
  `evict_target_pct` (`70%` default) while keeping external writes open.
- At `shed_pct` (`90%` default), external client commands and client blob
  uploads are shed immediately with `RefusalCode::Overloaded` (`HTTP 503` with
  retry hint) and `/healthz` reports HTTP `200` `"status": "degraded"` until
  disk utilization drops below `shed_pct - hysteresis_pct` (`88%` default).
- Omit `total_bytes` on `DirStorage::open` paths to derive capacity
  automatically from `statfs` / `statvfs`, or set `with_total_bytes(...)` when
  enforcing a smaller sub-volume quota.

## Intake fairness and priority admission (`drr` and `priority_admission`)

Each partition (both single-node partitions and replication-group replicas)
accepts incoming requests through its bounded intake ring (`request_queue`,
default `16_384`) and dispatches up to `intake_burst` (default `1_024`) items
per turn.

Admission limits at the shared intake queue run before requests reach a
partition:

- `edge_share` caps how many slots of a partition's `request_queue` a single
  edge port may occupy at once, reserving headroom so one busy edge cannot
  lock out other edges. Unset, each port gets an even part of the queue:
  `7_168` slots with one port and `4_778` with two, at the default
  `request_queue`.
- `tenant_share` caps how many of those slots one tenant's requests from a
  single edge port may occupy at once. It is counted per edge port, not over
  the whole queue: with `E` ports, a tenant may have `E` times as many. Unset
  (the default), one tenant alone may hold half of the port's share: `3_584`
  slots with one port, and `2_389` on each port with two. A value below that
  half lowers the bound.

A request past either bound is refused as `Overloaded`. A service whose checks
give every request the same tenant therefore has only half of each port's
share. To give it the whole share, set `tenant_share` at or above the share,
for example to `request_queue`.

Once a partition pulls requests from its intake ring, optional staging queues
govern fair ordering and burst capacity:

- **`RuntimeConfig::drr` (`DrrConfig`).** Stages requests in per-namespace
  Deficit Round-Robin queues using `default_quantum` (default `4`),
  `max_namespaces` (default `256`), and `per_namespace_cap` (standalone default
  `256`). When `per_namespace_cap` is left at the default (`256`) and
  `request_queue` exceeds it, the runtime raises `per_namespace_cap` to
  `request_queue` and sizes the shared item slab to
  `request_queue + max(request_queue / 4, 256)` (`20_480` at the default
  `16_384`). Of the requests that `edge_share` and `tenant_share` let into the
  intake ring, a single active tenant can therefore stage a full
  `request_queue` with zero `Overloaded` refusals from the staging queues,
  while a flooding tenant beyond `request_queue` hits `per_namespace_cap` and
  leaves reserved slab slots for quiet tenants. Setting an explicit non-default `per_namespace_cap` preserves
  that exact cap and bounds the slab to
  `min(max_namespaces * per_namespace_cap, max(request_queue, per_namespace_cap))`.
- **`RuntimeConfig::priority_admission` (`PriorityAdmissionConfig`).** Separates
  latency-sensitive `Online` traffic from `BackgroundCatchUp` work (capped at
  `background_ceiling_pct`, default `30%`, whenever online work is present or
  unconditionally when `strict_cap` is `true`). Its defaults match
  `RuntimeConfig::default()`:
  - `tick_budget`: `DEFAULT_TICK_BUDGET` (`1_024`, matching `intake_burst`).
    When left at `DEFAULT_TICK_BUDGET` and `intake_burst` is larger, each tick
    allows up to `intake_burst` items while preserving `background_ceiling_pct`.
    An explicit non-default `tick_budget` caps dispatch at
    `min(tick_budget, intake_burst)`.
  - `max_online_queue` and `max_background_queue`: `16_384` each (matching
    `request_queue`). When left at the default and `request_queue` differs, the
    runtime aligns them to `request_queue`.
  - Per-tenant DRR fairness is always active inside `priority_admission`
    (deriving `online_drr` and `background_drr` from `cfg.drr` when set, or
    `DrrConfig::default()` otherwise). When a class's `per_namespace_cap` is at
    the default (`256`) and its queue size is at least `256`, the runtime sets
    `per_namespace_cap` to that queue size and adds `max(queue / 4, 256)`
    headroom to the class slab so a single flooding tenant cannot starve quiet
    tenants in the same class. Explicit small caps (such as `max_online_queue: 1`
    or `per_namespace_cap: 16`) are preserved verbatim without added headroom.

In both modes, each partition pulls up to
`max(request_queue, intake_burst * 4, 64)` requests from its intake ring per
turn into the staging queue so bursts up to `request_queue` stage immediately
for fair scheduling, while `Unsubscribe` and `Drop` bypass queue-capacity
refusals so subscriptions always close cleanly.
