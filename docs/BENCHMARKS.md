# Benchmarks

Measured on 30 November 2026 with a release build of commit `a95fd7d`, on
two machines: natively on a Mac, not in a container, and on a Linux server.
The section [Since 0.2.0](#since-020) gives the figures of the work since
that release, measured on 1 December 2026; the rest of this document
gives 0.2.0's, which were not measured again. The section [0.3.0](#030)
says which of 0.3.0's figures were measured, and where the others will be.

| | Mac | Linux server |
|---|---|---|
| Machine | Apple M1: 4 performance and 4 efficiency cores, 16 GB | AMD EPYC, 12 virtual CPUs of a KVM guest, 47 GiB |
| System | macOS 26.6.2, Apple M1 internal SSD, APFS (`F_FULLFSYNC` flushes drive cache, power-loss safe; `fsync` leaves drive cache unflushed, not power-loss safe) | Linux 6.8, ext4 on a KVM virtual disk reporting a write-back cache (`fdatasync` / `fsync` host cache flush and power-loss semantics unknown) |
| Build | Rust 1.100.1, the release profile: `opt-level = 3`, thin LTO, one codegen unit | Rust 1.100.0, the same profile |
| Load | the sample ledger, 10 000 keys, 4 partitions, 5 s for each case | the same |
| Background | other applications kept 0.6 to 1.2 cores busy on average, at most 6.0 for a moment; the load average was 2.8 to 6.3 | the rest of the machine kept 0.2 to 0.5 cores busy on average, at most 0.5, and the hypervisor reported no steal |

On each machine every case of `zr-bench all` ran twice, the durable ones in
the order `full`, `os`, `full`, `os`; the other cases ran once. Each durable
run had a new, empty directory, and none was deleted until the whole set had
run. The tables give the first round; the output of every run is at the end.
Some cases then ran again, alone: the open loop at 1,000,000/s on both
machines, and on the Mac the edge threads.

On the Mac the two rounds differed by at most 15% in throughput (256
commands on their way in memory, 1,985,798 against 1,727,616/s, while other
applications briefly kept up to 6 cores busy) and 19% in the median (one
network client with full flushes, 5.0 against 4.2 ms).
On the Linux server the cases with the log in memory differed by up to 42%
in throughput (one network client), and the durable ones by up to 4.5
times: see [below](#a-durable-log-synced-with-fdatasync).

## What the cases measure

- **closed, 4 × 64**: four threads keep 64 commands each on their way, 256
  in all. Throughput under load.
- **closed, 1 × 1**: one caller sends one command at a time. The latency of
  a single command.
- **open**: commands are sent at a fixed rate, whatever the answers do, so
  a slow answer cannot hold back the next command and hide its own delay.
  Latency at a given load. The commands are dealt in turn to two sending
  threads (`--senders`, D245), since on the Linux server one thread cannot
  send 1,000,000 a second.
- **network**: clients of the native protocol over loopback TCP, each with
  one command on its way, against a server with one edge thread, or four.
  Since 0.2.0, `--depth N` keeps N commands on each client's way, and
  `--batch N` sends them N to a frame (D267). With `--rate R`, runs in
  open-loop mode sending on a fixed schedule regardless of replies: latency
  is measured from each command's scheduled `due` time, with accepted-only
  percentiles reported alongside refused, unanswered, and unsent counts.
- **HTTP/3**: HTTP/3 clients over loopback UDP, each with one request on its
  way, against a server with one edge thread, or four. With `--rate R`, runs
  in open-loop mode from scheduled `due` time, reporting accepted-only
  percentiles plus refused, unanswered, and unsent counts.
- **allocations**: heap allocations per command, on every thread, while one
  caller keeps 64 commands on their way. In 0.2.0 the count included the
  caller's own: the key it formatted for each command. Since then the
  caller writes its keys on the stack and allocates nothing while it is
  counted, which starts once the runtime is warm (D252, D253).
- **cluster** (since 0.2.0): a group of three replicas in one process,
  talking over loopback TCP, with 4 partitions. `--threads` callers keep
  `--depth` commands each on their way; with `--dir`, each replica keeps
  its log on disk. With `--rate R`, runs in open-loop mode (2 sender threads
  by default) from scheduled `due` time, reporting accepted-only percentiles
  plus refused, unanswered, and unsent counts.

**Coordinated omission:** Closed-loop runs pause new sends while existing
commands wait on a stall, so their latency percentiles describe only the
bounded commands already in flight during the stall and exclude commands an
open stream at the same offered rate would have queued behind it. At high
in-flight depth, mean closed-loop latency is fixed by Little's law
(`in_flight / rate`), not by service tail latency. Use `--rate R` open-loop
runs (measured from scheduled `due` time) to capture stall-induced queueing
delay.

Latency in current `zr-bench` (since commit `49e76129`, 2 December 2026,
recorded in [0.3.0](#030)) runs from the moment a command is submitted (before
`handle.command` is handed over), or for the open loop from the moment it was
due, to the moment its answer arrives. In the earlier `0.2.0` (`a95fd7d`,
30 November 2026) and [Since 0.2.0](#since-020) (`46f3cf3` / `eab2d4b`,
1 December 2026) runs, `zr-bench closed` started its per-command timer *after*
`handle.command` returned, omitting queue hand-over time (open-loop and network
cases already timed from due time or client send).
"Commands/s" counts accepted commands only (and "latency" records only
accepted commands); "failed" / "refused" counts those refused, rejected, or
unanswered, whose completion times are kept separately in
`Report::refused_latency`. Any run with `failed > 0` (`!report.comparable()`)
is printed with `[not comparable]`. Prior to `0.4.1`, `zr-bench` counted
refused replies in "commands/s" and folded them into the latency histogram, so
historical rows below with non-zero refusals are not comparable with
accepted-only runs.

## Open-loop network, HTTP/3, group, and blob-sync (0.4.1)

Measured on **20 December 2026** on a **shared Linux 6.8 KVM guest (12 vCPU,
47 GiB RAM, ext4 on QEMU virtual SSD with write-back cache, not power-loss
safe; `ulimit -S -n 524288`, `ZR_BENCH_STORE=segments`, commit `aa209d6d` +
Batch 6)**. Host `uptime` one-minute load averages ranged from `0.43` at the
start of the session to `8.56` during the separate-process run. As on earlier
shared-VPS runs, `fdatasync` on a virtual disk with a write-back cache is not
power-loss safe. Open-loop rows measure latency from each command's scheduled
`due` time (accepted-only percentiles; rows with refused replies are marked
`[not comparable]`).

### Blob name-list sync (`zr-bench blob-sync`, `#254`, D800)

| blobs | wall time | ns/blob | `List` pages | `Dir::list()` calls (shard / root) | `whole` |
|--:|--:|--:|--:|---|---|
| `1,000,000` | `2,400.124 ms` | `2,400.1` | `7,811` | `256` (`256` / `0`) | `true` |
| `10,000,000` | `27,676.825 ms` | `2,767.7` | `78,123` | `256` (`256` / `0`) | `true` |

The per-blob cost ratio over a `10×` scale increase is `1.15×`, confirming
linear `O(N)` scaling with constant `256` shard `Dir::list()` calls and `0`
root listings.

### Native network (`memory`, 4 partitions, 10,000 keys, 5 s)

Host one-minute load: `0.43` (closed-loop reference), `4.85` (open-loop).

*Closed-loop reference — note: closed-loop percentiles exclude commands a stall
would have delayed:*

| clients / shape | cmds | rate | failed | p50 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| `1 client, d1` | `2,657` | `530/s` | `0` | `966.7 µs` | `17.30 ms` | `37.75 ms` | `79.85 ms` |
| `16 clients, d1` | `31,277` | `6,240/s` | `0` | `1.31 ms` | `20.97 ms` | `79.69 ms` | `150.12 ms` |
| `1 client, d64b64` | `108,032` | `21,598/s` | `0` | `1.28 ms` | `18.87 ms` | `71.30 ms` | `74.38 ms` |
| `16 clients, d64b64` | `467,840` | `93,496/s` | `0` | `4.33 ms` | `67.11 ms` | `115.34 ms` | `138.91 ms` |

*Open-loop `--clients 16` (`16 clients` phase; latency from due time; `0`
unanswered, `0` unsent):*

| target rate / shape | cmds | rate | failed | p50 | p99 | p99.9 | max | 1-client phase |
|---|--:|--:|--:|--:|--:|--:|--:|---|
| `1,500/s` (d1) | `7,500` | `1,470/s` | `0` | `20.97 ms` | `184.55 ms` | `260.05 ms` | `307.16 ms` | `1,500/s`, p50 `4.72 ms`, p99 `42.99 ms`, p99.9 `58.72 ms` |
| `3,000/s` (d1) | `15,000` | `2,992/s` | `0` | `12.85 ms` | `130.02 ms` | `184.55 ms` | `221.29 ms` | `2,995/s`, p50 `5.24 ms`, p99 `163.58 ms`, p99.9 `218.10 ms` |
| `4,500/s` (d1) | `22,500` | `4,489/s` | `0` | `13.11 ms` | `163.58 ms` | `218.10 ms` | `245.06 ms` | `4,500/s`, p50 `3.60 ms`, p99 `47.19 ms`, p99.9 `66.06 ms` |
| `25,000/s` (b64) | `125,000` | `24,967/s` | `0` | `18.35 ms` | `603.98 ms` | `671.09 ms` | `710.50 ms` | `24,994/s`, p50 `4.33 ms`, p99 `138.41 ms`, p99.9 `159.38 ms` |
| `50,000/s` (b64) | `250,000` | `49,821/s` | `0` | `10.49 ms` | `121.63 ms` | `226.49 ms` | `292.52 ms` | `49,959/s`, p50 `10.22 ms`, p99 `327.16 ms`, p99.9 `352.32 ms` |
| `70,000/s` (b64) | `350,000` | `68,884/s` | `0` | `31.98 ms` | `419.43 ms` | `461.37 ms` | `497.54 ms` | `62,631/s`, p50 `13.37 ms`, p99 `528.48 ms`, p99.9 `587.20 ms` |

### HTTP/3 (`memory`, 4 partitions, 10,000 keys, 5 s)

Host one-minute load: `0.43` (closed-loop reference), `4.85` (open-loop).

*Closed-loop reference — note: closed-loop percentiles exclude commands a stall
would have delayed:*

| clients | cmds | rate | failed | p50 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| `1 client` | `3,023` | `605/s` | `0` | `917.5 µs` | `13.89 ms` | `38.80 ms` | `83.27 ms` |
| `16 clients` | `6,389` | `1,272/s` | `0` | `7.34 ms` | `83.89 ms` | `184.55 ms` | `209.22 ms` |

*Open-loop (`16 clients` phase; latency from due time; `0` failed, `0`
unanswered, `0` unsent):*

| target rate | cmds | rate | p50 | p99 | p99.9 | max | 1-client phase |
|---|--:|--:|--:|--:|--:|--:|---|
| `300/s` | `1,500` | `300/s` | `21.50 ms` | `201.33 ms` | `285.21 ms` | `285.45 ms` | p50 `3.47 ms`, p99 `61.87 ms`, p99.9 `71.30 ms` |
| `600/s` | `3,000` | `600/s` | `31.46 ms` | `264.24 ms` | `301.99 ms` | `310.36 ms` | p50 `4.00 ms`, p99 `83.89 ms`, p99.9 `111.15 ms` |
| `900/s` | `4,500` | `891/s` | `27.26 ms` | `209.72 ms` | `335.54 ms` | `370.33 ms` | p50 `4.72 ms`, p99 `69.21 ms`, p99.9 `85.98 ms` |

### 3-node in-process replication group (`zr-bench cluster`, `ZR_BENCH_STORE=segments`, 4 partitions, plain TCP peer links, 10,000 keys, 5 s)

Host one-minute load: `0.43` (closed-loop reference), `5.22` (open-loop).
Open-loop uses 2 sender threads. For `--sync full`, `fdatasync` /
write-and-sync ran on `io_uring` against the virtual disk with write-back
cache (not power-loss safe).

*Closed-loop reference — note: closed-loop percentiles exclude commands a stall
would have delayed:*

| mode | shape | rate | p50 | p99 | p99.9 |
|---|---|--:|--:|--:|--:|
| default (no `--sync full`) | `16 × 1,024` | `432,783/s` | `22.02 ms` | `230.69 ms` | `402.65 ms` |
| default (no `--sync full`) | `1 × 1` | `146/s` | `2.69 ms` | `67.11 ms` | `142.49 ms` |
| `--sync full` (`io_uring`) | `16 × 1,024` | `326,444/s` | `35.65 ms` | `188.74 ms` | `327.16 ms` |
| `--sync full` (`io_uring`) | `1 × 1` | `107/s` | `3.08 ms` | `73.40 ms` | `149.47 ms` |

*Open-loop (latency from due time; `0` unanswered, `0` unsent):*

| mode | target rate | cmds / acked | rate | failed / refused | p50 | p99 | p99.9 | max |
|---|--:|--:|--:|---|--:|--:|--:|--:|
| default | `100,000/s` | `500,000` | `99,584/s` | `0` | `25.69 ms` | `419.43 ms` | `469.76 ms` | `482.17 ms` |
| default | `200,000/s` | `980,166` acked | `190,111/s` | `19,834` `Overloaded` refused `[not comparable]` | `637.53 ms` | `2,483.03 ms` | `2,595.79 ms` | `2,595.79 ms` |
| default | `320,000/s` | `1,600,000` | `317,662/s` | `0` | `38.80 ms` | `671.09 ms` | `788.53 ms` | `824.15 ms` |
| `--sync full` | `80,000/s` | `400,000` | `79,132/s` | `0` | `12.58 ms` | `205.52 ms` | `268.44 ms` | `284.21 ms` |
| `--sync full` | `160,000/s` | `800,000` | `159,770/s` | `0` | `13.37 ms` | `130.02 ms` | `176.16 ms` | `192.48 ms` |
| `--sync full` | `240,000/s` | `1,200,000` | `239,267/s` | `0` | `20.45 ms` | `570.43 ms` | `637.53 ms` | `642.29 ms` |

### 3-node separate-process group (`zr-bench drive`, 3 `zr-bench node` processes, `ZR_BENCH_STORE=segments`, `--sync full`, 4 partitions, 16 threads, 10,000 keys, 5 s)

Host one-minute load: `8.56` (`fdatasync` on virtual disk with write-back
cache, not power-loss safe).

*Closed-loop reference — note: closed-loop percentiles exclude commands a stall
would have delayed:*

| shape | cmds | rate | failed | p50 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| `16 × 256` | `165,905` | `31,430/s` | `0` | `117.44 ms` | `352.32 ms` | `360.71 ms` | `377.23 ms` |
| `1 × 1` | `118` | `23/s` | `0` | `27.79 ms` | `171.97 ms` | `339.25 ms` | `339.25 ms` |

*Open-loop (latency from due time; `0` failed, `0` unanswered, `0` unsent):*

| target rate | cmds | rate | p50 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|
| `20,000/s` | `100,000` | `19,616/s` | `77.59 ms` | `285.21 ms` | `335.54 ms` | `397.56 ms` |
| `40,000/s` | `200,000` | `39,492/s` | `77.59 ms` | `318.77 ms` | `385.88 ms` | `412.82 ms` |
| `60,000/s` | `300,000` | `59,593/s` | `106.95 ms` | `419.43 ms` | `478.15 ms` | `511.34 ms` |

### 3-node quorum compare writer (`zr-bench compare --level quorum`, 1 partition, 1 writer key, 100 B payload, `sync=full` on `io_uring`, `batches` store, 5 s after 1 s warm-up, grace 10 s)

Host one-minute load: `5.22`. Note: `compare` printed the `batches` store path;
virtual disk with write-back cache, not power-loss safe. Latency is measured
from scheduled due time.

| target rate | acked | refused | unanswered | unsent | `behind_max` | p50 | p99 | p99.9 | max |
|---|--:|---|--:|--:|--:|--:|--:|--:|--:|
| `15,000/s` | `75,000` | `0` | `0` | `0` | `48.50 ms` | `31.98 ms` | `239.08 ms` | `276.82 ms` | `278.52 ms` |
| `30,000/s` | `150,000` | `0` | `0` | `0` | `25.21 ms` | `27.26 ms` | `188.74 ms` | `222.30 ms` | `223.79 ms` |
| `45,000/s` | `217,552` | `7,448` `Overloaded` `[not comparable]` | `0` | `0` | `37.08 ms` | `33.55 ms` | `620.76 ms` | `654.31 ms` | `656.49 ms` |

### Blob placement-key pin log (`zr-bench blob-pins`, 0.4.1, D813, #211)

Release build on Linux (in-memory root overlay with 256 synthetic read-only
shards, `count=1,000,000` pins under distinct 24-byte placement keys,
`batch=1,024`, 4 windows; `fdatasync` / `fsync` counts recorded via the root
overlay):

| window | end pin | elapsed | pins/s | ns/pin | bytes/pin | writes/step | syncs/step |
|---|--:|--:|--:|--:|--:|--:|--:|
| 1/4 | `250,000` | `413.6 ms` | `604,459/s` | `1,654.4` | `72.02` | `1.00` | `1.00` |
| 2/4 | `500,000` | `443.3 ms` | `563,929/s` | `1,773.3` | `72.01` | `1.00` | `1.00` |
| 3/4 | `750,000` | `387.9 ms` | `644,571/s` | `1,551.4` | `72.01` | `1.00` | `1.00` |
| 4/4 | `1,000,000` | `650.1 ms` | `384,586/s` | `2,600.2` | `72.01` | `1.00` | `1.00` |
| total | `1,000,000` | `1,894.8 ms` | `527,754/s` | `1,894.8` | `72.01` | `980` writes | `980` syncs |

- `last_vs_first_bytes_ratio=0.9998`, `pin_creates=1`, `pin_renames=1`, and
  `dir_syncs=1` across all `1,000,000` pins (replacing `O(N)` full `pins-<p>.bin`
  rewrites with two syncs per placement-key group).

### Structured operational `EventSink` command-path check (0.4.1, D810, #269)

`EventSink` has zero call sites on the hot command, query, publish, or
TCP/QUIC read/write paths (cold transition branches check a single `Option`
field). On the contended Linux host (`load average 2.64–3.01`), `zr-bench closed
--partitions 4 --threads 4 --depth 64` ran cleanly in memory (`110,703/s` in
`3.07 s` and `96,648/s` in `2.03 s`, `0` failed); a quiet-host A/B run remains
to be recorded alongside the next full release baseline.

## 0.3.0

All 0.3.0 measurements below were taken on **8 December 2026 (UTC)** on the
**shared Linux KVM build server backed by an SSD-backed virtual disk
(`QEMU HARDDISK`, ext4) — not dedicated reference hardware**. Other work
shared the host throughout every batch, with one-minute load averages between
`4.74` and `27.91`, `RLIMIT_MEMLOCK` capped at `6,166,320 KiB` (so
`lock_memory` was refused), and a virtual disk in place of a dedicated NVMe
drive.

Read the tables in two categories:

- **Counts and resident memory** (allocations per command, per-connection
  resident memory, segment write/directory-sync/listing counters, ext4
  journal commit counts, direct-send hit rates, and queue caps) do not depend
  on host speed and hold as reported.
- **Throughputs, latencies, and processor timings** reflect heavy shared-host
  contention and virtual-disk variance; they are recorded here for
  transparency alongside their batch load averages, with every noisy spread,
  regression, and failure flagged explicitly, and do **not** replace quiet
  reference-hardware figures in [Since 0.2.0](#since-020). Dedicated-hardware
  and uninstrumented items are listed at the end of this section.

| | Shared Linux KVM build server (not reference hardware) |
|---|---|
| Machine | AMD EPYC (family 23, model 1), 12 virtual CPUs of a KVM guest, one thread a core, 8 MiB L3, 47 GiB (`48,174 MiB`), no swap |
| System | Linux `6.8.0-151-generic`, `QEMU HARDDISK` 400G (`ROTA=0`, KVM virtual disk with write-back cache; `--sync full` uses `fdatasync` and `--sync os` uses `fsync`, host cache flush and power-loss durability unknown), ext4 (`rw,relatime,discard,errors=remount-ro,commit=30`) |
| Limits | `ulimit -n 524288`, `RLIMIT_MEMLOCK = 6,166,320 KiB` (`lock_memory` refused) |
| Build | Rust 1.100.0, release profile (`opt-level = 3`, thin LTO, one codegen unit) |
| Commits | 0.3.0 tip `d7934849` (and `6c7ab3cd` for batch `01`), against 0.2.0 (`975ab37`) and an earlier 0.3.0 replication baseline (`d8022b2f`, before direct peer sends and reader wake coalescing) |

Each batch ran one command at a time, using a new empty directory for every
durable run (removed afterwards) and alternating build/arm order across rounds
in every A/B comparison. The raw output of every batch was kept outside the
repository and is not reproduced verbatim here.

| batch | commits | UTC window (8 Dec 2026) | 1-min load, start → end (min..max) | scope |
|---|---|---|---|---|
| `01` | `6c7ab3cd` | 12:26–12:30 | `5.26` → `13.38` (`5.08–13.38`) | single-node `allocs`, 20k `tls`/`ws`/`mqtt`/`sub` RSS |
| `30` | `d7934849` | 18:24–18:40 | `10.64` → `7.84` (`4.74–10.64`) | `group_allocs`, `batch_allocs`, hand-off count, `allocs`, 60 s 1-part cluster, 20k `http1`, 100k `plain`, 10k 60k/65k give-back (plain & TLS) |
| `20` | `975ab37` vs `d7934849` | 18:40–18:48 | `6.02` → `9.26` (`5.83–11.44`) | 4 alternating rounds: `closed` mem/full/os, `open` 1M/100k, `network` 4e×16c |
| `21` | `d7934849` | 18:48–19:01 | `7.47` → `9.61` (`7.47–13.32`) | 4 alternating rounds: `frugal` vs `latency` (mem/open/full/`--direct-io on`), `network` d1 & d64b64 (`base`/`shm`/`affine`/`tls`/`spin 0`), `tenant`, `--idle-seconds 5` |
| `22` | `d8022b2f` vs `d7934849` | 19:01–19:23 | `7.48` → `13.29` (`7.48–22.79`) | 3-node `cluster`: mem plain & TLS, durable 1×1 (`batches` vs `segments`, step breakdown, ext4 `jbd2`, `DATA_SYNC=off`, `REUSE=2`), durable 16×1024 (`group=on/off`), 2-part group `latency`, 20 s idle 3-node CPU |
| `23` | `d7934849` | 19:24–19:28 | `8.49` → `25.81` (`6.36–27.91`) | 2 runs each: `store-write`, `rdma-pingpong --software` & `--seal-cpu`, `blob --matrix`, `scoped --case all`, `view`, single-host 3/6/9-node fleet |
| `24` | `d7934849` | 19:29–19:43 | `16.24` → `6.44` (`6.44–21.94`) | `bulk_heartbeat`, `fleet_bulk`, `log::tests::`, 20k TLS handshakes, 20k busy & pings, 10k sub delivery, 20k storms (`32` & `256`), 100k idle sweep |

### Allocations per command (single-node and replicated)

Single-node `zr-bench allocs` (one caller keeping 64 commands on their way,
counted after a warm-up over 10,000 keys) stayed at `0.00` heap allocations per
command across every run in memory and on disk (io_uring, deferred task
running, page cache):

| host | commit | log | run 1 | run 2 |
|---|---|---|--:|--:|
| Shared KVM VPS (batch `01`) | `6c7ab3cd` | memory | `208` / `84,582`: `0.00` | `187` / `69,946`: `0.00` |
| Shared KVM VPS (batch `01`) | `6c7ab3cd` | `--sync full` | `0` / `20,595`: `0.00` | `0` / `19,173`: `0.00` |
| Shared KVM VPS (batch `01`) | `6c7ab3cd` | `--sync os` | `1` / `14,691`: `0.00` | `0` / `10,774`: `0.00` |
| Shared KVM VPS (batch `30`) | `d7934849` | memory | `4` / `24,717`: `0.00` | — |
| Shared KVM VPS (batch `30`) | `d7934849` | `--sync full` | `0` / `6,142`: `0.00` | — |

Replicated allocations (`group_allocs` and `batch_allocs`, batch `30`,
`d7934849`) stayed constant across short (`1,500` batches), long (`20,000`
batches), and post-release logs, though above zero per command:

| test | scope | measured allocations |
|---|---|---|
| `group_allocs` (primary) | short / long / post-release | `2,165` (`2.165/cmd`) / `2,163` (`2.163/cmd`) / `2,164` (`2.164/cmd`) |
| `group_allocs` (backup) | short / long / post-release | `165` (`0.165/cmd`) / `163` (`0.163/cmd`) / `164` (`0.164/cmd`) |
| `group_allocs` (3-node runtime) | short (`45` rounds) / long (`56` rounds) | `3,119` (`1.560/cmd`, `69.31/round`) / `3,808` (`1.904/cmd`, `68.00/round`); `0` dropped, `0` waits |
| `batch_allocs` | `1,000` batches (primary + backup) | `2,342` (pinned bound `4,404`) |

### Core A/B: 0.2.0 (`975ab37`) against 0.3.0 (`d7934849`)

Four alternating rounds on the shared KVM VPS with the virtual SSD (batch `20`,
1-min load `6.02 → 9.26`, range `5.83–11.44`). Medians and min–max ranges
across the 4 rounds. *Note: closed-loop rows (`closed`, `network`) pause sends
during stalls, so their percentiles exclude commands a stall would have
delayed:*

| case | 0.2.0 (`975ab37`) throughput (med, range) | 0.3.0 (`d7934849`) throughput (med, range) | 0.2.0 p50 / p99 (med) | 0.3.0 p50 / p99 (med) |
|---|--:|--:|--:|--:|
| `closed` mem, `4 × 64` | `67,840/s` (`56,378–120,912`) | `44,062/s` (`41,079–84,556`) | `1,491.0 µs` / `33.8 ms` | `2,687.0 µs` / `43.5 ms` |
| `closed` mem, `1 × 1` | `1,458/s` (`1,125–5,119`) | `1,060/s` (`1,011–1,577`) | `158.7 µs` / `8.7 ms` | `299.0 µs` / `11.5 ms` |
| `open 1,000,000/s` (2 senders) `[not comparable]` | `948,875/s` (`816k–995k`; `1.15M–2.15M` refused) | `982,219/s` (`936k–991k`; `0.49M–2.36M` refused) | `482.3 ms` / `1.43 s` | `46.7 ms` / `465.6 ms` |
| `open 100,000/s` (2 senders) | `98.1k–99.9k/s` (`0` failed) | `98.0k–100.0k/s` (`0` failed) | `3.54 ms` / `211.8 ms` | `5.77 ms` / `156.2 ms` |
| `network` 4e×16c d1, 1 client | `458/s` (`393–555`) | `394/s` (`245–488`) | `852.0 µs` / `20.7 ms` | `991.2 µs` / `27.5 ms` |
| `network` 4e×16c d1, 16 clients | `4,760/s` (`2,853–5,667`) | `2,915/s` (`1,760–3,758`) | `1,278.0 µs` / `34.3 ms` | `2,342.9 µs` / `55.1 ms` |
| `closed --sync full`, `4 × 64` | `12,475/s` (`3,573–15,117`, `4.23×` spread) | `7,878/s` (`4,773–11,035`, `2.31×` spread) | `9.96 ms` / `167.8 ms` | `18.7 ms` / `211.8 ms` |
| `closed --sync full`, `1 × 1` | `134/s` (`99–270`) | `154/s` (`53–252`) | `2.75 ms` / `93.8 ms` | `2.75 ms` / `66.1 ms` |
| `closed --sync os`, `4 × 64` | `7,187/s` (`4,440–10,950`) | `10,048/s` (`3,839–19,698`) | `17.6 ms` / `335.5 ms` | `12.3 ms` / `216.0 ms` |
| `closed --sync os`, `1 × 1` | `120/s` (`51–198`) | `181/s` (`79–239`) | `2.75 ms` / `144.7 ms` | `2.24 ms` / `81.8 ms` |

**Caveats and regressions on the contended host:** In-memory `closed` and
`network` medians were 25–39% lower than 0.2.0 (`closed 4 × 64` also ran ~45×
slower than the quiet Linux server in [Since 0.2.0](#since-020)), and
`closed --sync full` still showed a `2.31×` round-to-round spread on the
virtual disk (`127.8–133.1 B/record` padding at `4 × 64`, `4,010.9–4,011.4
B/record` at `1 × 1`). Conversely, `--sync os` showed higher medians (with
wide round-to-round spread). The historical `open 1,000,000/s` row is
`[not comparable]`: `0.2.0` (`1.15M–2.15M` refused) and `0.3.0` (`0.49M–2.36M`
refused) were both heavily overloaded, and pre-`0.4.1` `zr-bench` counted
refused replies in throughput and latency, so the earlier conclusion that
`open 1,000,000/s` "improved markedly" is withdrawn. Re-measured with
accepted-only `zr-bench` on the same shared KVM VPS (`4` rounds, `5 s` each,
1-min load `2.33 → 3.77`), `open 1,000,000/s` (2 senders) accepted
`981,263/s` median (`968,040–994,565/s`) with `18,581–131,505` `Overloaded`
refusals (`[not comparable]`) and accepted-only `p50 6.82 ms` / `p99 163.6 ms`.
Re-run on dedicated Linux and macOS machines to separate genuine changes
(including keyed SipHash-1-3 routing) from hypervisor contention.

### Profiles and direct I/O (`d7934849`)

Four alternating rounds comparing `--profile frugal` against `--profile
latency --pin-from 0` (and `--direct-io on` with `--sync full`) on the shared
KVM VPS (batch `21`, 1-min load `7.47 → 9.61`, range `7.47–13.32`). `lock_memory`
was refused in every latency run under the `6,166,320 KiB` `RLIMIT_MEMLOCK`
cap, and cores were **not** isolated from other workloads. *Note: closed-loop
rows (`closed`) exclude commands a stall would have delayed:*

| case (4 rounds each) | `frugal` med throughput (range) | `latency --pin-from 0` med throughput (range) | `frugal` p50 / p99 (med) | `latency` p50 / p99 (med) | notes |
|---|--:|--:|--:|--:|---|
| `closed` mem, `1 × 1` | `997/s` (`827–1,519`) | `6,566/s` (`2,499–10,225`) | `340.0 µs` / `12.3 ms` | **`7.3 µs`** / `4.06 ms` | `0` parked sleeps in latency (`6.8–7.7 µs` p50) |
| `closed` mem, `4 × 64` | `32,016/s` (`11.8k–52.9k`) | `27,824/s` (`5.5k–56.8k`) | — | — | `0` parked sleeps in latency |
| `open 100,000/s` (2 senders) | `96.2k–100.0k/s` | `94.0k–99.8k/s` | `10.8 ms` / `213.9 ms` | `14.3 ms` / **`520.1 ms`** | **regressed** on unisolated vCPUs (p99.9 `662.7` vs `255.9 ms`) |
| `closed --sync full`, `4 × 64` (buffered) | `4,482/s` | `8,098/s` | — | — | virtual disk, page cache |
| `closed --sync full`, `1 × 1` (buffered) | — | — | `4.88 ms` / `320.9 ms` | `3.96 ms` / `145.8 ms` | overlapping ranges (`41.9–637.5 ms` p99 in latency) |
| `closed --sync full --direct-io on`, `4 × 64` | — | `9,370/s` (`5,384–22,015`) | — | — | `0` copy writes (`100%` direct); padding `143.3–149.7 B/rec` |
| `closed --sync full --direct-io on`, `1 × 1` | — | — | — | `1.93 ms` / `60.3 ms` | `0` copy writes; p99 `33.0–94.4 ms`; padding `4,010.9–4,011.2 B/rec` |

- **Sleeping behaviour:** `Profile::Latency` recorded **`0` parked sleeps** in
  all 16 single-node runs (versus `537–9,678` in `Profile::Frugal`). During
  5-second idle holds (`--idle-seconds 5`, 2 runs), `Profile::Frugal` parked
  `359–361` times and used `157.0` and `252.1 ms` of CPU (`3.141%` and `5.041%`
  of wall time).
- **Regression flag:** On unisolated virtual CPUs, spinning partition threads
  in `Profile::Latency` competed directly with the `open 100,000/s` sender
  threads, more than doubling p99 (`520.1` vs `213.9 ms`). Dedicated isolated
  cores and `ulimit -l unlimited` are required to measure `Profile::Latency`
  as intended.

### Network variants and `tenant` (`d7934849`)

Four alternating rounds per arm on the shared KVM VPS (batch `21`, 4 edges,
1 and 16 clients, in memory; plus 2 rounds of `tenant` with a 36 B tenant ID).
*Note: closed-loop percentiles exclude commands a stall would have delayed:*

| workload & arm | 1 client med throughput (p50 / p99) | 16 clients med throughput (p50 / p99) | 16c server CPU (µs/cmd, range) |
|---|--:|--:|--:|
| d1 `base` (`--link tcp --affine off`) | `348/s` (`1,048.5 µs` / `30.9 ms`) | `2,396/s` (`2,883.6 µs` / `77.1 ms`) | `443–1,219` |
| d1 `--affine on` (`0` hand-offs, `0` wake-ups, `0%` foreign) | `356/s` (`1,261.6 µs` / `30.4 ms`) | `3,738/s` (`1,007.6 µs` / `49.8 ms`) | `483–859` |
| d1 `--spin 0` | `497/s` (`745.5 µs` / `23.1 ms`) | `2,827/s` (`1,851.4 µs` / `64.5 ms`) | `381–545` |
| d1 `--spin 0 --affine on` | `478/s` (`548.8 µs` / `32.2 ms`) | `3,830/s` (`1,089.5 µs` / `66.1 ms`) | `148–333` |
| d1 `--tls on` | `369/s` (`1,007.6 µs`) | `2,529/s` (`2,555.9 µs`) | — |
| d64b64 `base` | `9,266/s` | `55,601/s` (`35.9k–89.1k`; p50 `6.16 ms`) | `22.6–43.1` |
| d64b64 `--affine on` | `5,493/s` | `40,787/s` (`31.1k–87.0k`; p50 `6.36 ms`) | `27.5–68.7` |
| d64b64 `--tls on` | `7,486/s` | `39,820/s` (`22.8k–65.9k`; p50 `10.75 ms`) | `31.1–60.6` |
| `tenant` (36 B, 2 rounds) | `323–341/s` (`1,081.3 µs` / `29.9–31.5 ms`) | `1,943–2,837/s` (`1.84–3.34 ms` / `54.5–61.9 ms`) | — |

- **`--affine on`:** Recorded `0` hand-offs, `0` wake-ups, and `0.000%`
  foreign traffic across all 8 runs. With `--spin 0`, `--affine on` beat
  non-affine at p50 in all 4 rounds (`499.7–655.4` vs `688.1–802.8 µs` at 1
  client; `786.4–1,310.7` vs `1,671.2–2,752.5 µs` at 16 clients) and cut
  16-client CPU (`148–333` vs `381–545 µs/cmd`), while p99 overlapped and
  d64b64 throughput had a lower median (`40,787` vs `55,601/s`).
- **Failed arm (`--link shm`):** All 8 `--link shm` runs (4 × d1, 4 × d64b64)
  exited at startup (exit code 101) before measuring any traffic because
  `zr-bench network --link shm` leaves `max_connections` at `100,000` per edge
  across 4 edges (2 descriptors per shared-memory connection + 12 = `800,012`
  required against the host's `524,288` soft limit). Raising the soft limit
  to `1,048,576` resolved this; see the `0.4.1` breakdown table below (`D903`).

### Three-node cluster (`d8022b2f` against `d7934849`)

Three replicas in one process over loopback TCP, 4 partitions (batch `22`,
1-min load `7.48 → 13.29`, range `7.48–22.79`, virtual SSD; plus the 60 s
1-partition run in batch `30` and link/log tests in batch `24`).

**In-memory plain and TLS (4 alternating rounds each; *closed-loop percentiles
exclude commands a stall would have delayed*):**

| mode | `d8022b2f` 16×1024 med (range) | `d7934849` 16×1024 med (range) | `d8022b2f` 1×1 med (p50) | `d7934849` 1×1 med (p50) | direct sends / coalesced reader wakes (`d7934849`) |
|---|--:|--:|--:|--:|---|
| plain TCP | `170,954/s` (`158.5k–236.2k`) | `160,805/s` (`142.8k–419.3k`) | `50/s` (`6.62 ms`) | `31/s` (**`13.76 ms`**, 1 `NotLeader` in r1) | `84.3–85.6%` (`5,840–12,387` / `6,927–14,474`, `0` partial); `1,048–1,621` coalesced |
| TLS | `130,450/s` (`88.7k–374.9k`) | `165,667/s` (`114.8k–342.3k`) | `56/s` (`5.41 ms`) | `37/s` (**`11.53 ms`**) | `66.1–73.1%` (`4,596–7,003` / `6,461–10,600`, `0` partial); `961–1,286` coalesced |

- **Regressions and gaps flagged:** Under shared-VPS load up to `22.79`,
  in-memory `1 × 1` median p50 was roughly double the earlier `d8022b2f`
  baseline for both plain (`13.76` vs `6.62 ms`) and TLS (`11.53` vs
  `5.41 ms`), despite direct-send hit rates of `84–86%` plain and `66–73%` TLS.
  In addition, `zr-bench cluster` printed `0` for per-command processor time
  (`times`), and an idle 3-node group (`zr-bench node` × 3 over 20 s, 2 rounds)
  consumed `3,355` and `3,428` CPU ticks (`1.68–1.71` cores) at `d7934849`
  versus `3,047` and `3,314` ticks (`1.52–1.66` cores) at `d8022b2f` (~6.6%
  higher). Both gaps are closed by `schedstat` per-command CPU reporting in
  `zr-bench cluster` below (`D906`).

**Durable 1 × 1 (`--sync full`, 2 × 20 s loops, 4 alternating rounds + 2 extra rounds; *closed-loop percentiles exclude commands a stall would have delayed*):**

| configuration | loop 1 / loop 2 med p50 | append start-to-end p50 | step breakdown (p50) | durable writes / dir syncs per batch | ext4 `jbd2` commits per batch (txns) |
|---|--:|--:|---|---|---|
| `d8022b2f` `batches` | `68.2` / `79.7 ms` | `46.1–62.9 ms` | — | — | `1.31–1.37` |
| `d7934849` `batches` | `57.7` / `58.7 ms` | `33.6–58.7 ms` | 1st file sync `15.7–27.3 ms`, 1st dir sync `9.4–18.9 ms`, creation `73.7 µs`, write `28.7 µs` | `1.00` file + `1.00` dir | `1.31–1.36` (`618–1,655` txns / 20 s) |
| `d7934849` `segments` | **`39.1` / `40.9 ms`** (`0.68–0.70×` tip `batches`) | `11.5–27.3 ms` | 1st write-and-sync `6.3–13.6 ms`, 2nd `3.9–7.9 ms`, `0` steady creations/dir syncs | **`1.99–2.00`** / **`0`** (`0` dir listings) | **`0.00–0.01`** (L2 `0–8`, L3 `1, 1, 1, 1` vs idle `1`/40 s) |
| `segments` `DATA_SYNC=off` (2 rounds) | `29.4–29.9` / `11.3–31.5 ms` | `5.8–16.8 ms` | 1st sync `2.6–7.9 ms`, 2nd `2.0–5.2 ms` | `1.99–2.00` / `0` | `0.00` |
| `segments` `REUSE=2` (2 rounds) | `20.4–38.8` / `33.0–39.8 ms` | — | `segments_reused = 0` | `1.99–2.00` / `0` | `0.00` (`1–3` txns) |

- **ext4 journal elimination and virtual-disk caveat:** Against an idle ext4
  root baseline of `1` transaction per 40 s (`/proc/fs/jbd2/sda1-8/info`),
  `segments` cut ext4 journal commits by more than 99% — to exactly `1`
  transaction per 20 s in every loop-3 run (`0.00/batch`, matching the idle
  filesystem) and `0` in loop 2 whenever no new segment was prepared. Each 20 s
  loop appended `657–1,806` replica batches (`8,601` across all 4 rounds),
  below 10,000 in a single run on the contended virtual disk, and `1 × 1` p50
  was `0.68–0.70×` of tip `batches` (`0.51–0.57×` of `d8022b2f`).

**Durable 16 × 1,024 (`--sync full`, 4 alternating rounds; *closed-loop percentiles exclude commands a stall would have delayed*):**

| store | throughput med (range) | p50 / p99 (med) | failed | durable writes/batch | ext4 `jbd2`/batch |
|---|--:|--:|--:|--:|--:|
| `d7934849` `batches` | `54,962/s` (`28.2k–82.7k`) | `268.4 ms` / — | `1,334` (r3) | — | `0.46–0.57` |
| `d7934849` `segments` (`group=on`) | **`69,304/s`** (`45.7k–141.1k`, +26%) | `158.3 ms` / `713.0 ms` | `0` | `1.94–1.99` (`frame_writes < frames`) | `0.01–0.04` |
| `d7934849` `segments` (`group=off`) | `69,428/s` (`56.0k–121.5k`) | `159.4 ms` / `1,055.4 ms` | `0` | `2.00–2.01` | `0.01–0.04` |

**Group latency profile, 60 s run, and link/log timing tests:**

- **2-partition group `latency` (`--partitions 2 --profile latency --pin-from 0`, 2 rounds, batch `22`):**
  `0.00` partition sleeps per round (versus `4.46–10.76` in `frugal`), `1 × 1`
  p50 `2.56–3.41 ms` (versus `4.85–11.80 ms` in `frugal`), `16 × 1,024`
  `231.2k–335.0k/s` (versus `239.1k–269.1k/s` in `frugal`).
- **1-partition 60 s in-memory run (`--threads 4 --depth 64 --seconds 60`, batch `30`):**
  `1,449,222` commands (`24,111/s`, `0` failed), committing `12,403` primary
  rounds (`37,209` replica appends; did not reach `1 << 20` batches in 60 s on
  the contended host).
- **Peer link and log release tests (batch `24`, `d7934849`):**
  - `bulk_heartbeat` (200 heartbeats behind full-rate 1 MiB chunks):
    `direct_send=true` p50 **`1.591 ms`**, p99 **`101.289 ms`**, **`600.9 MiB/s`**
    bulk (versus `direct_send=false` `4.607 ms` / `126.922 ms` / `208.6 MiB/s`),
    with exact queue bounds (`32.5/33.6 MiB` bulk, `8.3/8.4 MiB` control,
    `64/64` protocol heartbeats ahead of `0/31` bulk).
  - `fleet_bulk`: `direct_send=true` non-moving p50 `0.152 ms` / p99
    `45.121 ms`, shared-bulk p50 `0.118 ms` / p99 `43.002 ms`, `217.0 MiB/s`
    aggregate (versus `direct_send=false` `0.445/99.710 ms`, `0.593/182.077 ms`,
    `119.9 MiB/s`); move meter held `[25.0, 24.8] MiB/s` across two learners
    (`48.2 MiB/s` aggregate) and `17.9 MiB/s` under a 16 MiB/s cap, with `0`
    copies dropped or restarted.
  - `log::tests::`: releasing the first quarter (`262,144`) of a `1,048,576`-entry
    log took **`11,196 ns` (`11.2 µs`)**; trimming the full log took `19.59 ms`
    (holding `262,144`) and `15.95 ms` (holding `0`).

### Connections held, by protocol and post-exchange give-back

`scripts/connections.sh COUNT KIND` (one edge thread, default 1 GiB memory
budget, 4 holder threads, loopback, 10 s silent hold, probe every second, and
a 5 s busy check before and after; batches `01` at `6c7ab3cd` and `30` at
`d7934849`). Kernel socket `Slab` is excluded because other host workloads
shared the machine. *Note: `busy` percentiles are closed-loop and exclude
commands a stall would have delayed:*

| kind | carrier | commit | held | server RSS, none held | server RSS, held | bytes/conn, fresh | 10 s later | probe | busy (with N held) |
|---|---|---|--:|--:|--:|--:|--:|---|---|
| native protocol | plain TCP | `d7934849` | `100,000` | `40,896 kB` | `224,264 kB` | **`1,878`** | **`1,878`** | `159` ok, `0` failed | `910/s`, p99 `11.0 ms`, `0` failed |
| HTTP/1.1 | plain TCP | `d7934849` | `20,000` | `41,008 kB` | `174,900 kB` | **`6,855`** | **`6,855`** | `48` ok, `0` failed | `386/s`, p99 `21.3 ms`, `0` failed |
| native protocol | TLS 1.3 | `6c7ab3cd` | `20,000` | `42,600 kB` | `235,816 kB` | **`9,893`** | **`9,893`** | `65` ok, `0` failed | `6,572/s`, p99 `2.15 ms`, `0` failed |
| WebSocket | plain TCP | `6c7ab3cd` | `20,000` | `41,192 kB` | `186,152 kB` | **`7,422`** | **`7,422`** | `40` ok, `0` failed | `1,773/s`, p99 `4.47 ms`, `0` failed |
| MQTT 3.1.1 | plain TCP | `6c7ab3cd` | `20,000` | `40,560 kB` | `77,892 kB` | **`1,911`** | **`1,911`** | `37` ok, `0` failed | `704/s`, p99 `14.2 ms`, `0` failed |
| native + 1 subscription | plain TCP | `6c7ab3cd` | `20,000` | `40,928 kB` | `109,452 kB` | **`3,508`** | **`3,508`** | `40` ok, `0` failed | `6,810/s`, p99 `1.32 ms`, `0` failed |

**Post-exchange buffer give-back (10,000 held, `buffer_pool = 0`, 10 s silent hold, batch `30`, `d7934849`):**

| carrier | exchange each way | fresh B/conn | after exchange & 10 s idle | delta vs fresh | prior pre-give-back (`b3ad0f2`) | reduction |
|---|--:|--:|--:|--:|--:|--:|
| plain TCP | `60,000 B` | `1,971 B` | **`1,962 B`** | `-9 B` | `241,847 B` | `-99.2%` |
| plain TCP | `65,536 B` | `1,966 B` | **`2,038 B`** | `+72 B` | `133,162 B` | `-98.5%` |
| TLS 1.3 | `60,000 B` | `10,038 B` | **`16,367 B`** | **`+6,329 B`** | `192,985 B` | `-91.5%` |
| TLS 1.3 | `65,536 B` | `10,038 B` | **`16,848 B`** | **`+6,810 B`** | `228,729 B` | `-92.6%` |

- **TLS give-back miss flagged:** Plain TCP give-back returned idle RSS to
  within `72 B` of fresh (well inside `fresh + 4 KiB`). TLS 1.3 idle reclaim
  cut post-exchange RSS by more than 91%, from `193–229 kB` down to
  `16.4–16.8 kB`, but still retained **`+6,329 B` and `+6,810 B` above fresh**,
  missing the `fresh + 4,096 B` target by `2.2–2.7 KiB/conn`.

**Contended-host connection timings (batch `24`, `d7934849`, 1-min load `6.44–21.94`):**

- **TLS 1.3 ECDSA P-256 handshakes (`2 × 20,000`, 4 threads):** full
  `864.0–1,229.0 µs` server CPU (`499–797/s`), resumed `986.5–1,240.0 µs`
  (`590–757/s`, `19,996–19,997` resumed), `0` failed (4–6× slower than the
  quiet Linux server at `b3ad0f2` due to host load).
- **Busy traffic & keep-alive pings beside 20,000 held (4 busy connections, 10 s):**
  busy `1,372–1,788/s` with `0` held vs `1,446–1,486/s` with `20,000` held;
  `40,000` pings took `159.8–197.5 µs` server CPU per ping.
- **10,000-subscriber fan-out (`--kind sub`):** `10/10` publishes delivered,
  p50 `287.8 ms`, p99 `476.5 ms`, `33.8 µs/delivery`; **anomaly flagged:**
  `9,942` of `10,000` connections remained open at teardown (`exit 2`).
- **20,000-connection reconnect storms:** `storm 32` plain `8.69 s` (1 edge) /
  `9.08 s` (4 edges), TLS `27.47 s` (1 edge) / `19.23 s` (4 edges), `0` failed;
  `storm 256 --storm-retries 20` (1 edge, past default 128 backlog) plain
  `5.21 s` (`228.0 µs/conn` CPU) and TLS `14.32 s` (`634.5 µs/conn` CPU), `0`
  refusals.
- **100,000-connection idle sweep (`--idle-timeout 60`): FAILED (`exit 2`).**
  Under shared-VPS contention, opening 100,000 connections took `153.21 s` —
  more than `2.5×` the 60 s idle timeout — so `76,340` held connections and the
  4 busy connections closed before the sweep phase began (`0` busy requests,
  `4` failed).

### Storage, software RDMA, blobs, views, scoped workloads, and single-host fleet (`d7934849`)

Two runs each on the shared KVM VPS with the virtual SSD (batch `23`, 1-min
load `8.49 → 25.81`, range `6.36–27.91`).

**`store-write` (4 KiB × 500, virtual SSD):**

- `dsync` (`O_DIRECT + RWF_DSYNC`): `701.2` and `247.1 writes/s` (`2.7` and
  `1.0 MiB/s`), p50 `540.67` and `966.65 µs`, p99 `13.63` and `63.96 ms`,
  `500/500` direct (`0` staged, `0` refused).
- `iopoll` skipped (`nvme.poll_queues` absent); `passthrough` skipped (no
  destructible `/dev/ngXnY` NVMe namespace).

**`rdma-pingpong --software` (SoftRoCE `zrrxe0`, 64 B × 1,000, `0` fallbacks, `0` lost) and `--seal-cpu` (*closed-loop RTT percentiles exclude commands a stall would have delayed*):**

| mode / metric | run 1 | run 2 |
|---|--:|--:|
| `event` unsealed RTT p50 / p99 | `802.82 µs` / `24.64 ms` | `720.89 µs` / `22.54 ms` |
| `event` sealed RTT p50 / p99 | `835.58 µs` / `45.09 ms` | `720.89 µs` / `23.59 ms` |
| `busy` unsealed RTT p50 / p99 | `124.93 µs` / `33.03 ms` | `143.36 µs` / `12.85 ms` |
| `busy` sealed RTT p50 / p99 | `129.02 µs` / `32.51 ms` | `155.65 µs` / `14.16 ms` |
| `--seal-cpu` seal / open / combined | `122.1` / `116.0` / `238.1 ns/frag` (`499.7 MiB/s`) | `156.1` / `118.1` / `274.3 ns/frag` (`390.9 MiB/s`) |
| `--seal-cpu` `recv_lock` | `11.5 ns/op` | `13.1 ns/op` |

**`blob --matrix` (64 KiB × 200, virtual SSD):**

- `read_back` on vs off: write p50 `9.18` / `10.22 ms` (`1.00×` in both runs),
  rate `74.1 → 68.7` and `52.4 → 43.4 ops/s`.
- `max_open_reads` 1 → 4 (4-blob working set): interleaved read p50
  `17.92 → 0.81 µs` and `14.34 → 0.86 µs` (`22×–340×` rate); random read p50
  `13.82 → 0.81 µs` and `12.29 → 0.91 µs` (`10×–17×` rate).
- `verify_on_read` off → on (8-blob working set): interleaved p50
  `14.59 → 52.22 µs` and `16.89 → 59.39 µs` (`3.5×–3.6×`); random p50
  `13.05 → 50.17 µs` and `14.59 → 52.22 µs` (`3.6×–3.8×`).

**`view` (1,000,000 records × 300 B, 240 B entries; *closed-loop `get` percentiles exclude commands a stall would have delayed*):**

| store & log | take-in (rec/s) | get p50 (ns) | scan (rec/s) | RSS (B/entry) | warm open |
|---|--:|--:|--:|--:|--:|
| `map`, memory log | `163,400` / `85,310` | `2,943` / `2,495` | `2.99M` / `3.02M` | `352` / `350` | `3.420 s` / `3.535 s` |
| `mem`, memory log | `261,950` / `255,497` | `2,751` / `2,175` | `7.61M` / `3.44M` | `334` / `334` | — |
| `map`, disk log | `159,585` / `141,180` | `2,815` / `2,815` | `5.16M` / `4.01M` | `348` / `351` | `3.145 s` / `4.581 s` |

**`scoped --case all --seconds 1.0 --partitions 4` (2 runs; *closed-loop percentiles exclude commands a stall would have delayed*):**

| case | run 1 | run 2 |
|---|---|---|
| `[1]` whole-key vs prefix (4 parts, mem) | whole `558/s` (p50 `540.7 µs`), prefix `908/s` (`426.0 µs`) | whole `1,601/s` (`311.3 µs`), prefix `1,922/s` (`151.6 µs`) |
| `[2]` publish default / off-key (0 sub → `0.00 allocs`) | `3.68M` / `4.08M facts/s` | `5.07M` / `4.40M facts/s` |
| `[2]` publish default / off-key (1 sub → `2.00 allocs`) | `1.79M` / `2.17M facts/s` | `1.96M` / `2.21M facts/s` |
| `[3]` catch-up unsealed / AES-256-GCM sealed | `128.2` / `255.5 MiB/s` | `449.8` / `252.1 MiB/s` |
| `[4]` archive ingest / upload / verify | `5.5 MiB/s` (`18.4k rec/s`) / `9.9` / `312.6 MiB/s` | `7.2 MiB/s` (`24.2k rec/s`) / `27.7` / `411.9 MiB/s` |
| `[5]` erasure pass (1k / 10k / 100k timers) | `0.141` / `1.234` / `28.411 ms` | `0.103` / `1.759` / `27.659 ms` |
| `[6]` admission `App::admit` (admit / refuse) | `3.14M/s` (`0.29 µs`) / `5.66M/s` (`0.13 µs`) | `2.74M/s` (`0.29 µs`) / `6.05M/s` (`0.13 µs`) |
| `[7]` fan-out 1 / 100 / 1k / 10k subs (part µs/item) | `0.4` / `7.3` / `62.8` / `3,810.8` | `0.4` / `9.0` / `66.4` / `645.4` |
| `[7]` fan-out 1 / 100 / 1k / 10k subs (socket p50) | `319.5 µs` / `3.01 ms` / `5.11 ms` / `9.44 ms` | `393.2 µs` / `2.95 ms` / `2.82 ms` / `9.96 ms` |

**`scoped --case observer --seconds 3.0` (`WalObserver` hot-path commit latency, 1 partition, 2 runs on the Linux KVM host; *closed-loop percentiles exclude commands a stall would have delayed*):**

| mode | run 1 (`cmd/s`, p50 / p99) | run 2 (`cmd/s`, p50 / p99) |
|---|---|---|
| `mem/none` (no observer) | `38,338/s`, `4.99` / `327.68 µs` (`0` dropped) | `54,878/s`, `4.61` / `204.80 µs` (`0` dropped) |
| `mem/active` (worker draining 4,096-slot tap) | `32,072/s`, `5.50` / `352.25 µs` (`0` dropped) | `38,147/s`, `5.63` / `319.49 µs` (`0` dropped) |
| `mem/stalled` (unpolled 16-slot tap, `try_drop_if_full`) | `55,022/s`, `4.86` / `172.03 µs` (`27,633` dropped) | `65,318/s`, `4.86` / `167.94 µs` (`32,711` dropped) |
| `disk/none` (`SyncMode::Os` virtual SSD, no observer) | `1,585/s`, `483.33 µs` / `3.01 ms` (`0` dropped) | `1,246/s`, `638.98 µs` / `3.34 ms` (`0` dropped) |
| `disk/active` (`SyncMode::Os` virtual SSD, active worker) | `838/s`, `901.12 µs` / `5.64 ms` (`0` dropped) | `994/s`, `770.05 µs` / `4.72 ms` (`0` dropped) |
| `disk/stalled` (`SyncMode::Os` virtual SSD, stalled tap) | `888/s`, `835.58 µs` / `5.24 ms` (`492` dropped) | `959/s`, `835.58 µs` / `4.85 ms` (`528` dropped) |

**`scoped --case drr --seconds 2.0` (50 quiet tenants sharing 1 `Runtime` partition under a 102.5k cmd/s rate-limited 1-tenant flood, 2 runs on the Linux KVM host; *quiet-tenant closed-loop percentiles exclude commands a stall would have delayed*):**

| mode | run 1 (quiet p50 / p99 / worst-tenant p99; flood) | run 2 (quiet p50 / p99 / worst-tenant p99; flood) |
|---|---|---|
| `drr=off (fifo)` | `94.21 µs` / `5.24 ms` / `8.55 ms` (`1,238/0` quiet ok/refused; `102,561/s` flood ok, `0` shed) | `75.78 µs` / `7.21 ms` / `73.25 ms` (`1,087/0` quiet ok/refused; `102,518/s` flood ok, `0` shed) |
| `drr=on (q=2,cap=32)` | `58.37 µs` / `5.11 ms` / `6.02 ms` (`1,646/0` quiet ok/refused; `80,921/s` flood ok, `21,610` shed) | `120.83 µs` / `5.37 ms` / `9.65 ms` (`1,213/0` quiet ok/refused; `69,144/s` flood ok, `33,492` shed) |

**`scoped --case timer-storm` (50,000 simultaneous `t_0` durable timers on 1 `Runtime` partition with `200 µs/tick` monotonic clock budget, 2 runs on the Linux KVM host; *live OLTP closed-loop percentiles exclude commands a stall would have delayed*):**

| run | storm drain (`timers/s`, fired / dup) | live OLTP p50 / p99 / max (ops) |
|---|---|---|
| run 1 | `29.48 ms` (`1,695,917 timers/s`, `50,000/50,000` fired, `0` dup) | `458.75 µs` / `2.23 ms` / `2.23 ms` (`48` ops) |
| run 2 | `29.78 ms` (`1,679,171 timers/s`, `50,000/50,000` fired, `0` dup) | `434.18 µs` / `1.31 ms` / `1.31 ms` (`64` ops) |

**`scoped --case seal --seconds 1.0 --partitions 4` (`MultiScopeKeyRing` `seal_record_into` / `open_record` and 10-scope withholding ratio on the 12-vCPU Linux KVM host, `D893`):**

| case | latency | throughput | allocations |
|---|--:|--:|--:|
| `seal_into 64B no-salt` | `2,335.8 ns/op` | `428,114 ops/s` | `0.00 allocs/op` |
| `open 64B no-salt` | `1,599.6 ns/op` | `625,161 ops/s` | `1.00 allocs/op` |
| `seal_into 64B mem-salt` | `2,184.2 ns/op` | `457,837 ops/s` | `0.00 allocs/op` |
| `open 64B mem-salt` | `1,624.7 ns/op` | `615,493 ops/s` | `1.00 allocs/op` |
| `seal_into 256B no-salt` | `2,962.3 ns/op` | `337,570 ops/s` | `0.00 allocs/op` |
| `open 256B no-salt` | `2,555.3 ns/op` | `391,337 ops/s` | `1.00 allocs/op` |
| `seal_into 256B mem-salt` | `2,274.9 ns/op` | `439,581 ops/s` | `0.00 allocs/op` |
| `open 256B mem-salt` | `1,817.2 ns/op` | `550,304 ops/s` | `1.00 allocs/op` |
| `10-scope healthy ratio` | — | baseline `401,943 ops/s` / withheld `442,969 ops/s` (`1.102×`) | — |

**In-memory table store write cost and Path 1 / Path 3 measurements (`ZR_TABLES_TIMING=1 ZR_TABLES_ROUNDS=5 --release`, 5-round medians on the 12-vCPU Linux KVM host; target gap tracked in `#519`; *closed-loop latency percentiles exclude commands a stall would have delayed*):**

| workload | measured median (5-round range) | `STATE_STORE.md` target / estimate | status |
|---|---|---|---|
| `zero-rs-state` `store_write_cost` (`1M` new keys into `1M` records, publish every `1,000`) | `5,335 ns/write` (`4,972`–`5,523 ns`; `~1,741 ns` publish; `1,505 ns` read; `1,234 ns` at `62.5k` records; `2,049 ns` unpublished) | `<= 400 ns/write` (`T`) | **missed** (`#519`) |
| `zero-rs-state` `store_write_cost` (`1M` overwrites in `1M` records, publish every `1,000`) | `4,534 ns/write` (`4,204`–`4,765 ns`; `~1,571 ns` publish) | `<= 400 ns/write` (`T`) | **missed** (`#519`) |
| `zero-rs-engine` `path_1_the_engine_alone_with_the_stores_five_operations` (`256` in flight, 1 thread) | no table: `2,287,131/s` (`437 ns/cmd`); 5 store ops: `641,053/s` (`583,822`–`652,122/s`, `1,560 ns/cmd`, store `+1,123 ns`); rebuild window: `497,656/s` (`0.775×`) | `1.0–1.3 M/s` (`E`) | **missed** (`#519`) |
| `zero-rs-engine` `path_1` 1-at-a-time store latency delta (`200,000` cmds/arm/round) | `p50 +1.24 µs` (`1.18`–`1.28 µs`), `p99 +4.55 µs` (`3.37`–`4.71 µs`), `p99.9 +20.54 µs` (`17.50`–`55.79 µs`) | `p50 +0.3–1.0 µs` (`E`), `p99 +<= 2 µs` (`T`), `p99.9 +<= 10 µs` (`T`) | **missed** (`#519`) |
| `zero-rs-runtime` `path_1_with_the_stores_five_operations` (cross-thread `Handle`, `256` in flight) | no table: `533,773/s` (`399,648`–`665,039/s`; 1-at-a-time `p50 5.78 µs`, `p99 365.67 µs`); 5 store ops: `234,596/s` (`161,211`–`267,927/s`; 1-at-a-time `p50 16.26 µs`, `p99 497.37 µs`; store delta `p50 +9.95 µs`, `p99 +81.84 µs`) | — (cross-thread `Handle` baseline) | measured |
| `zero-rs-engine` `path_3_records_of_three_writes_a_second` (`1M` records × 3 writes, publish every `1,000`) | `98,535 records/s` (`98,009`–`101,917 records/s`; `~10,149 ns/record`, `~3,383 ns/write`) | `0.5–0.8 M records/s` (`E`), `<= 400 ns/write` (`T`) | **missed** (`#519`) |

**`state-restart --ratio 10 --cache-mib 16 --table-mib 16 --value-bytes 1024 --snapshot-every 100000 --sync os` (`disk_state` cold-cache restart at >= `10×` `BlockCache`, 2 runs on the 12-vCPU Linux KVM host; reference-NVMe `--sync full` run tracked in `#520`):**

| workload | state / on-disk footprint | run 1 (`open_and_replay` / `restart_to_serving`, `VmRSS` / `VmHWM`) | run 2 (`open_and_replay` / `restart_to_serving`, `VmRSS` / `VmHWM`) | `STATE_STORE.md` target |
|---|---|---|---|---|
| `--tail-records 0` (checkpointed seal, `0` post-checkpoint WAL records) | `160.00 MiB` (`10.00×` `16 MiB` cache; `163,840 × 1 KiB` items across `11` `.run` files = `185.88 MiB`) | `108.09 ms` / **`121.61 ms`** (`151.12` / `168.68 MiB`) | `106.37 ms` / **`116.27 ms`** (`152.63` / `169.12 MiB`) | `< 2,000 ms` (`T`) — **met** |
| `--tail-records 99999` (worst-case uncheckpointed WAL tail at default `snapshot_every = 100,000`) | `195.31 MiB` checkpointed (`12.21×` `16 MiB` cache; `200,000 × 1 KiB` items + `99,999` WAL tail records across `20` `.run` files = `336.81 MiB`) | `623.27 ms` / **`629.11 ms`** (`182.73` / `182.79 MiB`) | `641.73 ms` / **`649.03 ms`** (`184.15` / `184.23 MiB`) | `< 2,000 ms` (`T`) — **met** |

**`promotion --state-mib 1|100|500 --sync os` (3-node VSR `Runtime` standby promotion over loopback TCP at default `heartbeat = 50 ms` / `election_timeout = 500 ms`, 2 runs on the 12-vCPU Linux KVM host; multi-host / NVMe `--sync full` run tracked in `#520`):**

| state size | view transition | run 1 (`time_to_first_answer`, `VmRSS` before -> after, peak `VmHWM`) | run 2 (`time_to_first_answer`, `VmRSS` before -> after, peak `VmHWM`) |
|---|---|---|---|
| `1 MiB` | `1 -> 2` (`1` view change) | **`669.67 ms`** (`28.26 -> 26.12 MiB`, `VmHWM 27.88 MiB`) | **`527.17 ms`** (`28.35 -> 25.96 MiB`, `VmHWM 27.75 MiB`) |
| `100 MiB` | `1 -> 2` (`1` view change) | **`1,054.27 ms`** (`423.82 -> 321.51 MiB`, `VmHWM 423.12 MiB`) | **`864.85 ms`** (`424.23 -> 321.91 MiB`, `VmHWM 423.50 MiB`) |
| `500 MiB` | `1 -> 2` (`1` view change) | **`1,562.20 ms`** (`2,024.12 -> 1,521.87 MiB`, `VmHWM 2,023.62 MiB`) | **`1,875.79 ms`** (`2,024.18 -> 1,521.88 MiB`, `VmHWM 2,023.75 MiB`) |

**`EngineTtlIdem<DiskStore>` process resident memory across `1,000,000` (CI) and `10,000,000` unique keys (`crates/sim/tests/sched_timers_idem.rs`, `StdDir` `SyncMode::Os` on the 12-vCPU Linux KVM host, `/proc/self/status` `VmRSS`/`VmHWM` including `DiskStore` memtables, `BlockCache`, and `10`-bit/key per-run filters):**

| run | configuration | spilled / on-disk `.run` footprint | `estimated_ram_bytes` | Bloom O(1) negative reject rate | process `VmRSS` (`0` -> `20%` -> `100%`) | peak process `VmHWM` |
|---|---|---|---|---|---|---|
| `1,000,000` keys (CI, `test` `opt-level = 1`) | `ram_cap = 2,048`, `4 MiB` CountingBloom (`4 × 1,048,576`), `8 MiB` `table_bytes`, `4 MiB` `BlockCache` | `997,952` spilled across `95` `.run` files (`878.36 MiB` on disk) | `4.23 MiB` | `843 / 1,000` (`84.3%`) | `~5.8 MiB` -> `78.23 MiB` (`200k`) -> **`108.56 MiB`** (`1M`) | **`111.60 MiB`** (`12.7%` of on-disk) |
| `10,000,000` keys (`#[ignore]`, `--release`) | `ram_cap = 4,096`, `64 MiB` CountingBloom (`4 × 16,777,216`), `16 MiB` `table_bytes`, `16 MiB` `BlockCache` | `9,995,904` spilled across `733` `.run` files (`13,814.19 MiB` = `13.49 GiB` on disk) | `64.47 MiB` | `956 / 1,000` (`95.6%`) | `5.80 MiB` -> `238.72 MiB` (`2M`) -> **`517.72 MiB`** (`10M`) | **`536.89 MiB`** (`~54 B/key`, `< 3.9%` of on-disk) |
| `Engine` `1,000,000` keys (CI, `crates/engine/tests/ttl_idem.rs`) | `Engine` + `DiskStore` spillover (`ram_cap = 2,048`, `4 MiB` CountingBloom, `8 MiB` `table_bytes`, `4 MiB` `BlockCache`, `idem_entries = 64`) | `997,952` spilled across `95` `.run` files (`877.70 MiB` on disk, `17.50 s`) | `~4.2 MiB` | CountingBloom + `DiskStore` filter fast path | `~5.8 MiB` -> `72.34 MiB` (`200k`) -> **`102.33 MiB`** (`1M`) | **`105.41 MiB`** (`12.0%` of on-disk) |
| `Engine` `10,000,000` keys (`#[ignore]`, `--release`, `crates/engine/tests/ttl_idem.rs`) | `Engine` + `DiskStore` spillover (`ram_cap = 4,096`, `64 MiB` CountingBloom, `16 MiB` `table_bytes`, `16 MiB` `BlockCache`, `idem_entries = 64`) | `9,995,904` spilled across `733` `.run` files (`13,813.27 MiB` = `13.49 GiB` on disk, `411.08 s`) | `~64.5 MiB` | CountingBloom + `DiskStore` filter fast path | `~5.8 MiB` -> `240.32 MiB` (`2M`) -> **`515.85 MiB`** (`10M`) | **`535.00 MiB`** (`~54 B/key`, `< 3.9%` of on-disk) |

**Idle Linux `kTLS` + `io_uring` `UringRecvRing` TLS 1.3 (`X25519MLKEM768`) + WebSocket server per-connection memory across `1,000` live connections (`crates/server/tests/ktls_uring_ws.rs`, external helper client process so server heap and `/proc/self/status` `VmRSS` measure server memory alone, Linux `6.8.0-151-generic` on the 12-vCPU KVM host, D754):**

| profile | `ktls_active` / `uring_armed` / `tls_slab_pooled` | server heap delta (`1,000` conns) | server heap / conn | server `VmRSS` delta (`1,000` conns) | server `VmRSS` / conn | target (`< 4–8 KiB/conn`) |
|---|---|---|---|---|---|---|
| `--release` (`opt-level = 3`, thin LTO) | `1,000` / `1,000` / `0` (`128 × 4 KiB` shared `ProvidedBufPool`) | `2,922,944 B` (`31,077,022 -> 33,999,966 B`) | **`2,922 B`** (`2.85 KiB`) | `3,188 KiB` (`43,264 -> 46,452 KiB`) | **`3,264 B`** (`3.19 KiB`) | **met** (`< 4 KiB`) |
| `test` (`opt-level = 1`, debug) | `1,000` / `1,000` / `0` (`128 × 4 KiB` shared `ProvidedBufPool`) | `2,931,104 B` (`31,077,236 -> 34,008,340 B`) | **`2,931 B`** (`2.86 KiB`) | `3,196 KiB` (`50,696 -> 53,892 KiB`) | **`3,272 B`** (`3.20 KiB`) | **met** (`< 4 KiB`) |

**Single-host fleet smoke (`node --placement ring:3` + `drive`, in memory, NO SCALE CLAIM):**

Running 3, 6, and 9 nodes plus `drive` simultaneously on one 12-vCPU shared KVM
guest drove host load to `27.91` and triggered heavy `NotLeader` churn. These
figures verify multi-node routing only and make **no claim of horizontal
scale**:

| fleet (in memory, one host) | 16 × 1,024 run 1 / run 2 (`NotLeader`) | 1 × 1 run 1 / run 2 (`NotLeader`) |
|---|--:|--:|
| `n = 3` (`4` partitions) | `73,392/s` (`8,145`) / `122,186/s` (`8,145`) | `56/s` (`72`) / `52/s` (`67`) |
| `n = 6` (`8` partitions) | `38,245/s` (`50,862`) / `52,154/s` (`2,041`) | `52/s` (`51`) / `22/s` (`1`) |
| `n = 9` (`12` partitions) | `42,447/s` (`11,530`) / `32,361/s` (`11,671`) | `24/s` (`18`) / `11/s` (`14`) |

### 0.4.1 targeted A/Bs, breakdowns, and scale runs

Measured on the 12-vCPU Linux KVM host in `--release` mode (`ulimit -n 1048576`,
1-min load averages noted per suite; *closed-loop percentiles exclude commands a
stall would have delayed*). These runs close the deferred measurement, A/B, and
harness gaps recorded prior to `0.4.1` (`D899–D907`).

**Keyed hash micro-benchmark (`zr-bench scoped --case hash --seconds 1.0`, load `1.74 → 1.68`, `D899`, `#354`):**

| key bytes | `hash64` (`ns/key`, `Mkeys/s`) | `siphash13` (`ns/key`, `Mkeys/s`) | `siphash24_128` (`ns/key`, `Mkeys/s`) |
|---:|---:|---:|---:|
| `16` | `6.27` (`159.38`) | `14.19` (`70.47`) | `18.03` (`55.45`) |
| `64` | `34.94` (`28.62`) | `21.46` (`46.59`) | `30.93` (`32.33`) |
| `256` | `209.68` (`4.77`) | `49.65` (`20.14`) | `81.38` (`12.29`) |

`SipHash-1-3` adds `7.9 ns` on 16-byte keys while running faster than FNV-1a at
64 B (`1.6×`) and 256 B (`4.2×`); both `SipHash-1-3` routing and
`SipHash-2-4-128` idempotency derivation are kept.

**Always-on latency histograms A/B (`--histograms on` vs `off`, 8 interleaved rounds each, load `1.32 → 3.7`, `D900`, `#355`):**

| row (`#6`) | `on` med rate (`p50` / `p99` µs) | `off` med rate (`p50` / `p99` µs) | delta rate (`on` wins) | delta `p50` / `p99` |
|---|---:|---:|---:|---:|
| `closed` mem, `4 × 64` | `1,437,406/s` (`106.5` / `4,063.2`) | `1,415,234/s` (`108.5` / `4,063.2`) | `+1.57%` (`4/8`) | `-1.93%` / `0.00%` |
| `closed` mem, `1 × 1` | `96,522/s` (`4.5` / `34.3`) | `96,398/s` (`4.5` / `35.3`) | `+0.13%` (`6/8`) | `-1.10%` / `-2.83%` |
| `closed` dir (`--sync full`), `4 × 64` | `183,222/s` (`1,376.3` / `2,588.7`) | `181,786/s` (`1,376.3` / `2,588.7`) | `+0.79%` (`5/8`) | `0.00%` / `0.00%` |
| `closed` dir (`--sync full`), `1 × 1` | `6,000/s` (`121.8` / `1,179.6`) | `6,000/s` (`123.9` / `1,179.6`) | `0.00%` (`3/8`) | `-1.65%` / `0.00%` |
| `network` tcp, `1` client | `16,744/s` (`53.8` / `102.4`) | `16,874/s` (`51.2` / `112.6`) | `-0.77%` (`4/8`) | `+4.98%` / `-9.06%` |
| `network` tcp, `16` clients | `87,732/s` (`100.4` / `3,932.2`) | `88,085/s` (`102.4` / `3,932.2`) | `-0.40%` (`4/8`) | `-1.95%` / `0.00%` |

All six rows are flat within noise; always-on `AtomicHistogram` (`latency_histograms = true` default) is kept.

**Edge-thread `schedstat` CPU per request (`zr-bench network --partitions 4 --edges 4 --clients 16`, in memory, load `1.05 → 5.62`, `D901`, `#380`):**

| workload | rate (`cmd/s`) | partition CPU (`µs/cmd`) | edge CPU (`µs/cmd`; user / sys ms) |
|---|---:|---:|---:|
| `depth 1`, `1` client | `17,540` | `128.15` | `24.47` (`360` / `1,780`) |
| `depth 1`, `16` clients | `90,315` | `27.69` | **`20.10`** (`1,580` / `7,470`, `82%` sys) |
| `depth 64`, `1` client (unbatched) | `319,070` | `6.42` | `1.82` |
| `depth 64`, `16` clients (unbatched) | `1,303,631` | `1.46` | **`1.79`** (`6,250` / `5,390`) |
| `depth 64, batch 64`, `1` client | `355,641` | `7.99` | `1.42` |
| `depth 64, batch 64`, `16` clients | `1,369,932` | `1.55` | `1.52` (`6,450` / `3,930`) |
| open loop `50,000/s`, `16` clients | `49,928` | `20.98` | `12.51` (`3,126.86 ms` / 5 s) |
| open loop `100,000/s`, `16` clients | `99,942` | `8.75` | `7.65` (`3,823.72 ms` / 5 s) |
| open loop `150,000/s`, `16` clients | `149,883` | `5.57` | `5.88` (`4,407.77 ms` / 5 s) |
| idle (`16` silent conns, `3.00 s`) | `0` | `7.93 ms` | `5.19 ms` (`1.73 ms/s`, `0.437%` total core) |

The `11.2×` drop from `20.10 µs/req` (`depth 1`) to `1.79 µs/req` (unbatched
`depth 64`) comes from **pipelining depth** amortizing kernel `epoll`/socket
wake-ups, not frame batching (`batch 64` trims a further `15%` to `1.52 µs/req`).
The 16-client open-loop sweep fits `~0.50` cores fixed wake-up cost across 4
edges plus `~2.57 µs/req` incremental.

**Single-node WAL Part C flags A/B (`ext4` buffered `io_uring`, `--sync full`, 8 interleaved rounds each, `D902`, `#402`):**

| arm | loop | treatment med rate (`p50` / `p99` µs) | baseline med rate (`p50` / `p99` µs) | delta rate (wins) | delta `p50` / `p99` |
|---|---|---:|---:|---:|---:|
| `--writes-in-flight 4` vs `1` | `4 × 64` | `98,206/s` (`2,752.5` / `4,325.4`) | `184,084/s` (`1,376.3` / `2,555.9`) | **`-46.65%`** (`0/8`) | `+99.99%` / `+69.23%` |
| `--writes-in-flight 4` vs `1` | `1 × 1` | `5,998/s` (`122.9` / `1,179.6`) | `6,000/s` (`122.9` / `1,179.6`) | `-0.03%` (`3/8`) | `0.00%` / `0.00%` |
| `--reuse-segments 4` vs `0` (`512 B`) | `4 × 64` | `159,308/s` (`1,556.5` / `3,178.5`) | `159,622/s` (`1,540.1` / `3,080.2`) | `-0.20%` (`4/8`) | `+1.06%` / `+3.19%` |
| `--reuse-segments 4` vs `0` (`512 B`) | `1 × 1` | `5,974/s` (`118.8` / `1,179.6`) | `5,973/s` (`135.2` / `1,179.6`) | `+0.02%` (`3/8`) | `-12.13%` / `0.00%` |

Defaults remain `log_writes_in_flight = 1` (decisive on buffered `ext4`) and
`log_reuse_segments = 0` (opt-in pooling exposed via `RuntimeConfig::log_reuse_segments`).

**Per-stamp network latency breakdown (`zr-bench network --features latency-breakdown --partitions 4 --edges 4 --depth 1 --seconds 5`, `D903`, `#403`):**

| step | `tcp 1c` mean (µs, %) | `tcp 16c` mean (µs, %) | `affine 1c` mean (µs, %) | `affine 16c` mean (µs, %) | `shm 1c` mean (µs, %) | `shm 16c` mean (µs, %) |
|---|---:|---:|---:|---:|---:|---:|
| `read->decode` | `1.64` (`4.2%`) | `3.74` (`2.7%`) | `2.04` (`8.7%`) | `2.17` (`2.5%`) | `0.73` (`2.5%`) | `0.86` (`0.7%`) |
| `decode->enqueue` | `0.20` (`0.5%`) | `0.19` (`0.1%`) | `0.09` (`0.4%`) | `0.08` (`0.1%`) | `0.18` (`0.6%`) | `0.16` (`0.1%`) |
| `enqueue->dequeue_part` | `6.70` (`17.2%`) | `50.80` (`36.0%`) | `0.68` (`2.9%`) | `2.67` (`3.1%`) | `4.96` (`16.7%`) | `47.23` (`40.3%`) |
| `dequeue_part->engine` | `9.12` (`23.4%`) | `42.78` (`30.3%`) | `8.76` (`37.5%`) | `61.12` (`71.2%`) | `8.68` (`29.3%`) | `44.50` (`38.0%`) |
| `engine->reply_enqueue` | `0.23` (`0.6%`) | `0.21` (`0.2%`) | `0.12` (`0.5%`) | `0.09` (`0.1%`) | `0.23` (`0.8%`) | `0.21` (`0.2%`) |
| `reply_enqueue->dequeue_edge` | `10.36` (`26.5%`) | `19.03` (`13.5%`) | `0.31` (`1.3%`) | `0.67` (`0.8%`) | `10.19` (`34.4%`) | `12.84` (`11.0%`) |
| `dequeue_edge->encode` | `0.59` (`1.5%`) | `0.66` (`0.5%`) | `0.28` (`1.2%`) | `0.32` (`0.4%`) | `0.56` (`1.9%`) | `0.65` (`0.6%`) |
| `encode->write` | `10.20` (`26.1%`) | `23.64` (`16.8%`) | `11.05` (`47.4%`) | `18.72` (`21.8%`) | `4.10` (`13.8%`) | `10.66` (`9.1%`) |
| **total (`p50` / `p99` µs; rate)** | **`39.04`** (`31.74` / `71.68`; `15,749/s`) | **`141.05`** (`67.58` / `3,932.16`; `85,859/s`) | **`23.33`** (`17.92` / `54.27`; `24,169/s`) | **`85.84`** (`53.25` / **`208.90`**; `116,219/s`) | **`29.63`** (`23.04` / `60.41`; `21,399/s`) | **`117.11`** (`49.15` / `3,735.55`; `108,540/s`) |

Cross-thread hand-off (`enqueue->dequeue_part` + `reply_enqueue->dequeue_edge`:
`43.7%` at `1c`, `49.5%` at `16c`) dominates socket I/O (`read->decode` +
`encode->write`: `30.3%` at `1c`, `19.5%` at `16c`), validating the priority of
Part B (`--affine on`, `0` hand-offs, `-40%` `1c` mean, **`18.8×` lower `16c` p99**),
Part C (`spin` tuning, `0.437%` idle), and Part D (opt-in `--link shm`, `-24%` `1c` / `-17%` `16c` mean).

**3-node `max_batches` scale & `SegmentReader` seek benchmarks (`D905`, `#445`, `#466`, load `1.68 → 2.12`):**

- `zr-bench scoped --case log-limit`: 3-node group with default `max_batches = 1,048,576` committed **`1,100,000` batches in `2.02 s` with `0` refusals**. Cold `SegmentStore::boot` + `Replica::new` restart (4,096 retained batches): Depth A (`100,000` released) **`p50 19.31 ms` / `p99 19.73 ms`**; Depth B (`1,100,000` released) **`p50 18.28 ms` / `p99 18.69 ms`**.
- `zr-bench scoped --case segment-seek` (`StdDir`, `SyncMode::Os`, `10,000` random seeks):

| batches | segments | seeks | mean (µs) | `p50` (µs) | `p99` (µs) | `dir_lists` |
|---:|---:|---:|---:|---:|---:|---:|
| `1,000` | `3` | `10,000` | `2.27` | `1.85` | `7.93` | `0` |
| `100,000` | `106` | `10,000` | `8.42` | `8.06` | `17.41` | `0` |
| `1,000,000` | `1,043` | `10,000` | `9.15` | `9.21` | `17.41` | `0` |

**RM-23 `cluster` `schedstat` CPU A/B (`--direct-send on` vs `off`, 8 interleaved rounds each, load `3.15 → 3.42`, `D906`, `#446`):**

| mode (`direct-send` hit %) | metric | `on` med (range) | `off` med (range) | delta |
|---|---|---:|---:|---:|
| memory (`72.4%` vs `0.0%`) | `4 × 64` rate / `p50` | `218,005.5/s` / `1,081.3 µs` | `238,657.0/s` / `974.9 µs` | `-8.65%` / `+10.92%` |
| memory | `4 × 64` replica CPU (`µs/cmd`) | `45.47` (`44.32–48.91`) | `42.32` (`40.87–46.54`) | `+7.44%` (`<= +10%`) |
| memory | `1 × 1` replica CPU (`µs/cmd`) | `1,811.10` (`1,634.86–1,851.39`) | `1,892.31` (`1,804.22–1,950.85`) | `-4.29%` |
| memory | idle replica CPU (`ms/s`) | `550.68` (`482.90–591.36`) | `548.66` (`539.00–582.92`) | `+0.37%` |
| durable `--sync full` (`93.2%` vs `0.0%`) | `4 × 64` rate / `p50` | `53,219.0/s` / `4,718.6 µs` | `52,181.0/s` / `4,849.7 µs` | `+1.99%` / `-2.70%` |
| durable | `4 × 64` replica CPU (`µs/cmd`) | `139.16` (`134.97–146.63`) | `144.75` (`143.49–150.38`) | `-3.86%` |
| durable | `1 × 1` replica CPU (`µs/cmd`) | `4,106.10` (`3,810.71–4,509.58`) | `4,290.14` (`4,121.97–4,503.51`) | `-4.29%` |
| durable | idle replica CPU (`ms/s`) | `525.84` (`484.17–566.29`) | `547.63` (`488.60–590.14`) | `-3.98%` |

**Background scrub 3-way cost & `16 MiB/s` confirmation (`scrub_cost`, 64 MiB direct-write log, 2 s loop, 8 interleaved rounds, `D907`, `#450`):**

| suite / arm | med rate | `p50` µs (delta) | `p99` µs (delta) | `p99.9` µs | scrub bytes read (med) |
|---|---:|---:|---:|---:|---:|
| 3-way `absent` (compiled out) | `10,462/s` | `92.7` (`+0.00%`) | `161.7` (`+0.00%`) | `508.0` | `0` |
| 3-way `off` (`rate = 0`) | `10,366/s` | `93.3` (`+0.65%`) | `154.4` (`-4.51%`) | `470.5` | `0` |
| 3-way `on` (`32 MiB/s`) | `10,162/s` | `95.0` (**`+2.48%`**) | `152.9` (`-5.41%`) | `489.6` | `67,491,840` |
| confirm `off` (`rate = 0`, load `1.65`) | `9,942/s` | `96.8` (`+0.00%`) | `162.2` (`+0.00%`) | `529.2` | `0` |
| confirm `on` (**`16 MiB/s`** default) | `10,192/s` | `95.0` (`-1.81%`) | `157.6` (`-2.84%`) | `482.3` | `33,585,152` |

Under `#66`'s `2%`/`5%` rule, `off` passes (`+0.65%` / `-4.51%`) while `32 MiB/s`
exceeded `2%` at `p50` (`+2.48%`), so `RuntimeConfig::scrub_rate` default was
lowered to **`16 MiB/s`**, confirmed at `-1.81%` `p50` and `-2.84%` `p99`.

**Admission, router, and one-pass parity checks (`zr-bench scoped`, load `1.74 → 1.68`, `D907`, `#452`, `#469`):**

- `App::admit` (`#452`, target `<= 200 ns`): `admit` **`172.2 ns/op`** (`5.81M ops/s`, `p50 0.17 µs`, `p99 0.22 µs`); `refuse` `94.8 ns/op` (`10.55M ops/s`).
- `Partitioner::route_for` (`#452`, 64 partitions, 32-entry exception map, target `<= 30 ns`): `wholekey` default `14.53 ns`, hit `10.26 ns`, miss `18.82 ns`; `prefix` default `14.79 ns`, hit `11.79 ns`, miss `20.32 ns`.
- One-pass `zr_state::parity::find_damage` vs two-pass frame + `mismatched` (8 interleaved rounds, `#469`):

| scheme (image size) | one-pass med (`GiB/s`) | two-pass med (`GiB/s`) | delta | one-pass wins |
|---|---:|---:|---:|---:|
| `OneInSixteen` (`16.0 MiB`) | `1.019 ms` (`15.35`) | `1.006 ms` (`15.55`) | `+1.35%` | `5/8` |
| `OneInSixteen` (`64.1 MiB`) | `7.162 ms` (`8.74`) | `9.477 ms` (`6.60`) | **`-24.43%`** | **`8/8`** |
| `FourteenPlusTwo` (`17.2 MiB`) | `2.020 ms` (`8.30`) | `2.208 ms` (`7.59`) | **`-8.51%`** | **`8/8`** |
| `FourteenPlusTwo` (`68.6 MiB`) | `11.468 ms` (`5.85`) | `14.989 ms` (`4.47`) | **`-23.49%`** | **`8/8`** |

### Not measured on reference hardware, and uninstrumented items

The following still require dedicated hardware or missing benchmark
instruments before reference 0.3.0 speed or scaling claims can be made:

- **Dedicated quiet hardware:** quiet Linux and macOS 0.3.0 A/B runs, isolated
  cores with `ulimit -l unlimited` and NUMA for `Profile::Latency` and
  `--affine on`, dedicated NVMe drives for `--direct-io on`, `store-write
  iopoll`/`passthrough` (`/dev/ngXnY`), and ext4 + XFS segment runs (`>10,000`
  batches per loop), real RDMA NICs, separate physical machines for 3/6/9-node
  fleet scaling (`scripts/machines.sh`), dedicated hosts for `1,000,000`
  and `10,000,000` held connections, and dedicated NVMe `--sync full`
  runs of `state-restart --ratio 10` and `promotion --state-mib 1|100|500` (#520).
- **Uninstrumented or blocked in `zr-bench`:** `cluster --memory-acks on`,
  `connections --buffer-pool` and blocks-in-use counter,
  snapshots-on vs snapshots-off RSS,
  `redb` comparison (#517), 100-kill failover / quorum-read harnesses,
  100 B / 1 KiB `--idem on`, and 30-minute soak runs.

### Reproducing

```text
cargo build --locked --release -p zero-rs-bench
target/release/zr-bench allocs
target/release/zr-bench allocs --dir DIR --sync full
target/release/zr-bench allocs --dir DIR --sync os
target/release/zr-bench closed
target/release/zr-bench closed --profile latency --pin-from 0 --dir DIR --sync full --direct-io on
target/release/zr-bench open --rate 1000000 --senders 2
target/release/zr-bench network --edges 4 --clients 16 --depth 1 --affine on --spin 0
target/release/zr-bench cluster --dir DIR --sync full --threads 16 --depth 1024
target/release/zr-bench store-write --backend all --path DIR
target/release/zr-bench rdma-pingpong --software --mode busy --sealed
target/release/zr-bench rdma-pingpong --seal-cpu
target/release/zr-bench blob --matrix --path DIR
target/release/zr-bench view --store map --log disk --dir DIR
target/release/zr-bench scoped --case all --seconds 1.0 --partitions 4
target/release/zr-bench scoped --case observer --seconds 3.0
target/release/zr-bench scoped --case drr --seconds 2.0
target/release/zr-bench scoped --case timer-storm
target/release/zr-bench scoped --case seal --seconds 1.0 --partitions 4
target/release/zr-bench state-restart --ratio 10 --sync os --dir DIR
target/release/zr-bench state-restart --ratio 10 --tail-records 99999 --sync os --dir DIR
target/release/zr-bench promotion --state-mib 1 --sync os --dir DIR
target/release/zr-bench promotion --state-mib 100 --sync os --dir DIR
target/release/zr-bench promotion --state-mib 500 --sync os --dir DIR
CONNECTIONS_BIN=target/release/zr-bench scripts/connections.sh 100000 plain
CONNECTIONS_BIN=target/release/zr-bench scripts/connections.sh 20000 http1
CONNECTIONS_BIN=target/release/zr-bench scripts/connections.sh 20000 tls
CONNECTIONS_BIN=target/release/zr-bench scripts/connections.sh 20000 ws
CONNECTIONS_BIN=target/release/zr-bench scripts/connections.sh 20000 mqtt
CONNECTIONS_BIN=target/release/zr-bench scripts/connections.sh 20000 sub
```

Give each durable run a new, empty directory. `scripts/connections.sh` needs
an open-file limit of at least twice the count, plus 256.

## Since 0.2.0

Measured on 1 December 2026 (UTC) on the same two machines, with release
builds of the work since 0.2.0 at commit `46f3cf3`, and at `eab2d4b` where
named, against 0.2.0 (`975ab37`). `eab2d4b` changes only the helper thread
that writes the log where io_uring is not used (D489). One run at a time:
the cases that compare two builds ran in rounds, the order turning from one
round to the next, and each durable run had a new, empty directory. On the
Linux server the rest of the machine kept 0.16 to 0.78 cores busy on
average during a run, 1.60 at most in any second, and each run waited for
a one-minute load of 4 or less. On the Mac other processes kept 0.92 to
2.89 cores busy on average during a run, 4.93 at most.
The tables come from each run's own output, which is not reproduced here.
D490 to D496 set the figures against the roadmap's criteria (see D888 and
`TODO.md` for the latency and NVMe parts of D491–D494 that remain open
pending dedicated hardware).

### Allocations per command

`zr-bench allocs`, after a warm-up over 10,000 keys.

| machine | commit | log | run 1 | run 2 |
|---|---|---|--:|--:|
| Linux server | 46f3cf3 | memory | 2,123 for 3,898,167: 0.00 | 2,538 for 4,671,888: 0.00 |
| Linux server | 46f3cf3 | `--sync full` | 105 for 481,452: 0.00 | 110 for 406,112: 0.00 |
| Linux server | 46f3cf3 | `--sync os` | 106 for 411,457: 0.00 | 107 for 428,291: 0.00 |
| Mac | 46f3cf3 | memory | 859 for 1,547,884: 0.00 | 867 for 1,491,075: 0.00 |
| Mac | 46f3cf3 | `--sync full` | 48 for 6,280: 0.01 | 52 for 6,538: 0.01 |
| Mac | 46f3cf3 | `--sync os` | 6,357 for 663,618: 0.01 | 7,442 for 777,913: 0.01 |
| Mac | eab2d4b | memory | 615 for 1,038,802: 0.00 | 961 for 1,646,280: 0.00 |
| Mac | eab2d4b | `--sync full` | 0 for 6,822: 0.00 | 0 for 6,082: 0.00 |
| Mac | eab2d4b | `--sync os` | 156 for 729,465: 0.00 | 112 for 343,933: 0.00 |

### The log in memory

The closed loop, four rounds. Latency in µs. *Note: closed-loop percentiles
exclude commands a stall would have delayed.*

On the Linux server:

| round | 0.2.0, 4 × 64 | p50 | p99 | now, 4 × 64 | p50 | p99 | 0.2.0, 1 × 1 | p50 | p99 | now, 1 × 1 | p50 | p99 |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 (0.2.0 first) | 1,750,562 | 124.9 | 409.6 | 3,274,480 | 60.4 | 254.0 | 278,253 | 1.2 | 20.0 | 496,265 | 1.5 | 3.9 |
| 2 (now first) | 1,930,618 | 116.7 | 303.1 | 3,019,521 | 67.6 | 278.5 | 220,092 | 1.6 | 20.0 | 460,765 | 1.7 | 3.6 |
| 3 (0.2.0 first) | 2,000,445 | 110.6 | 294.9 | 3,070,343 | 67.6 | 278.5 | 197,170 | 1.8 | 22.0 | 415,430 | 1.8 | 4.6 |
| 4 (now first) | 1,902,209 | 114.7 | 335.9 | 2,976,722 | 67.6 | 286.7 | 231,898 | 1.6 | 20.0 | 432,661 | 1.8 | 4.2 |

On the Mac (*closed-loop percentiles exclude commands a stall would have
delayed*):

| round | 0.2.0, 4 × 64 | p50 | p99 | now, 4 × 64 | p50 | p99 | 0.2.0, 1 × 1 | p50 | p99 | now, 1 × 1 | p50 | p99 |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 (0.2.0 first) | 1,756,453 | 127.0 | 491.5 | 2,241,895 | 106.5 | 294.9 | 143,303 | 2.0 | 81.9 | 324,255 | 1.6 | 29.7 |
| 2 (now first) | 1,505,191 | 131.1 | 917.5 | 2,060,948 | 110.6 | 426.0 | 223,994 | 2.0 | 41.0 | 344,425 | 1.6 | 25.6 |
| 3 (0.2.0 first) | 1,772,110 | 127.0 | 434.2 | 1,946,548 | 108.5 | 589.8 | 207,912 | 2.0 | 48.1 | 253,242 | 1.6 | 44.0 |
| 4 (now first) | 1,798,300 | 122.9 | 442.4 | 2,194,045 | 108.5 | 311.3 | 244,779 | 2.0 | 32.3 | 311,662 | 1.6 | 30.2 |

### The native protocol, one command on each client's way

Sixteen clients and one client, against four edge threads, four rounds.
Latency in µs. *Note: closed-loop percentiles exclude commands a stall would
have delayed.*

On the Linux server:

| round | 0.2.0, 16 clients | p50 | p99 | now, 16 clients | p50 | p99 | 0.2.0, 1 client | p99 | now, 1 client | p99 |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 (0.2.0 first) | 183,719 | 73.7 | 286.7 | 202,558 | 69.6 | 221.2 | 15,988 | 249.9 | 18,027 | 155.6 |
| 2 (now first) | 193,725 | 71.7 | 241.7 | 191,263 | 69.6 | 303.1 | 18,865 | 143.4 | 19,847 | 147.5 |
| 3 (0.2.0 first) | 186,572 | 73.7 | 245.8 | 197,356 | 69.6 | 278.5 | 20,001 | 135.2 | 18,252 | 167.9 |
| 4 (now first) | 184,106 | 73.7 | 278.5 | 185,373 | 73.7 | 262.1 | 18,447 | 135.2 | 18,675 | 155.6 |
| mean, and median p99 | 187,030 | | 262.1 | 194,138 | | 270.3 | 18,325 | 139.3 | 18,700 | 155.6 |

On the Mac (*closed-loop percentiles exclude commands a stall would have
delayed*):

| round | 0.2.0, 16 clients | p50 | p99 | now, 16 clients | p50 | p99 | 0.2.0, 1 client | p99 | now, 1 client | p99 |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 (0.2.0 first) | 103,758 | 116.7 | 852.0 | 111,243 | 122.9 | 557.1 | 23,060 | 139.3 | 17,839 | 225.3 |
| 2 (now first) | 107,471 | 114.7 | 802.8 | 136,642 | 98.3 | 458.8 | 23,706 | 124.9 | 27,832 | 86.0 |
| 3 (0.2.0 first) | 75,418 | 135.2 | 1,441.8 | 70,402 | 135.2 | 1,507.3 | 23,945 | 120.8 | 20,798 | 184.3 |
| 4 (now first) | 123,385 | 108.5 | 589.8 | 115,836 | 110.6 | 573.4 | 19,641 | 147.5 | 26,994 | 92.2 |
| mean, and median p99 | 102,508 | | 827.4 | 108,531 | | 565.2 | 22,588 | 132.1 | 23,366 | 138.2 |

### The native protocol, many commands on each client's way

Sixteen clients against four edge threads, each with `--depth` commands on
its way, sent in batches of `--batch` or one at a time. Latency in µs. *Note:
closed-loop percentiles exclude commands a stall would have delayed.*

On the Linux server, depths 8 to 32 ran after the rest, the same night:

| run | depth | batch | commands/s | failed | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 | 8 | 8 | 547,576 | 0 | 139.3 | 286.7 | 770.0 | 4,849.7 | 7,283.0 |
| 2 | 8 | 8 | 509,688 | 0 | 120.8 | 311.3 | 933.9 | 4,849.7 | 7,996.5 |
| 1 | 16 | 16 | 723,113 | 0 | 159.7 | 442.4 | 1,146.9 | 5,636.1 | 8,541.5 |
| 2 | 16 | 16 | 869,317 | 0 | 131.1 | 352.3 | 901.1 | 5,374.0 | 7,727.7 |
| 1 | 32 | 32 | 1,132,992 | 0 | 208.9 | 524.3 | 1,278.0 | 5,898.2 | 25,666.3 |
| 2 | 32 | 32 | 1,329,975 | 0 | 213.0 | 434.2 | 1,015.8 | 5,505.0 | 7,458.8 |
| 1 | 64 | none | 2,476,197 | 0 | 303.1 | 655.4 | 4,456.4 | 6,291.5 | 8,231.8 |
| 2 | 64 | none | 2,303,240 | 0 | 344.1 | 688.1 | 4,587.5 | 6,422.5 | 10,155.5 |
| 3 | 64 | none | 2,138,049 | 0 | 294.9 | 950.3 | 4,456.4 | 6,422.5 | 11,589.4 |
| 4 | 64 | none | 2,178,086 | 0 | 360.4 | 770.0 | 4,587.5 | 6,291.5 | 9,425.7 |
| 1 | 64 | 64 | 2,385,708 | 0 | 249.9 | 491.5 | 1,474.6 | 5,636.1 | 11,033.7 |
| 2 | 64 | 64 | 2,024,966 | 0 | 286.7 | 573.4 | 1,835.0 | 6,029.3 | 11,942.6 |
| 3 | 64 | 64 | 1,885,464 | 0 | 335.9 | 622.6 | 1,900.5 | 6,422.5 | 9,223.0 |
| 4 | 64 | 64 | 2,074,810 | 0 | 270.3 | 540.7 | 1,572.9 | 6,422.5 | 9,700.7 |

On the Mac, depths 8 to 32 at `eab2d4b` (*closed-loop percentiles exclude
commands a stall would have delayed*):

| run | depth | batch | commands/s | failed | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 | 8 | 8 | 431,349 | 0 | 188.4 | 360.4 | 950.3 | 2,555.9 | 49,788.7 |
| 2 | 8 | 8 | 348,128 | 0 | 192.5 | 385.0 | 1,343.5 | 8,388.6 | 216,606.2 |
| 1 | 16 | 16 | 620,654 | 0 | 241.7 | 499.7 | 1,835.0 | 5,111.8 | 37,376.7 |
| 2 | 16 | 16 | 689,189 | 0 | 254.0 | 573.4 | 1,081.3 | 2,293.8 | 41,313.8 |
| 1 | 32 | 32 | 1,046,157 | 0 | 311.3 | 671.7 | 1,736.7 | 5,374.0 | 62,096.4 |
| 2 | 32 | 32 | 1,034,916 | 0 | 311.3 | 704.5 | 1,703.9 | 5,111.8 | 14,093.9 |
| 1 | 64 | none | 1,665,182 | 0 | 507.9 | 1,114.1 | 2,490.4 | 4,718.6 | 8,393.2 |
| 2 | 64 | none | 1,315,518 | 0 | 557.1 | 1,441.8 | 4,980.7 | 9,961.5 | 72,268.7 |
| 3 | 64 | none | 1,316,817 | 0 | 483.3 | 1,540.1 | 4,980.7 | 15,204.4 | 92,128.9 |
| 4 | 64 | none | 1,158,451 | 0 | 655.4 | 1,605.6 | 5,111.8 | 10,747.9 | 30,182.2 |
| 1 | 64 | 64 | 1,524,876 | 0 | 442.4 | 1,015.8 | 2,555.9 | 8,912.9 | 43,803.2 |
| 2 | 64 | 64 | 1,724,411 | 0 | 393.2 | 884.7 | 1,867.8 | 4,456.4 | 10,988.5 |
| 3 | 64 | 64 | 1,212,346 | 0 | 483.3 | 1,146.9 | 4,325.4 | 15,466.5 | 51,159.0 |
| 4 | 64 | 64 | 1,735,973 | 0 | 393.2 | 786.4 | 2,031.6 | 5,242.9 | 22,225.7 |

### A durable log on the Linux server

`closed --dir DIR --sync full` (`fdatasync` on the KVM virtual disk with a
write-back cache; host cache flush and power-loss durability unknown), 16 rounds of five runs: 0.2.0, and the
work since with rings set up as in 0.2.0 and no bell
(`--direct-io off --ring plain --bell off`), by default, with
`--direct-io on`, and with `--bell off`. Round 1 ran them in the order of
the columns below, and each round after started one column further on:
round 2 with plain rings, round 3 by default, and so on. The disk was
synced and the directories removed after each round.

4 × 64, commands/s:

| round | 0.2.0 | plain rings, no bell | default | `--direct-io on` | `--bell off` |
|---|--:|--:|--:|--:|--:|
| 1 | 640,942 | 843,700 | 607,886 | 533,461 | 206,497 |
| 2 | 179,572 | 557,722 | 187,745 | 194,677 | 176,652 |
| 3 | 177,702 | 188,402 | 543,730 | 209,245 | 174,408 |
| 4 | 184,450 | 182,169 | 185,171 | 490,398 | 182,754 |
| 5 | 180,272 | 350,756 | 207,186 | 205,865 | 562,165 |
| 6 | 460,648 | 299,041 | 506,269 | 423,095 | 203,637 |
| 7 | 211,714 | 551,352 | 521,788 | 455,637 | 455,568 |
| 8 | 368,327 | 378,886 | 552,719 | 218,439 | 232,385 |
| 9 | 377,582 | 369,090 | 210,981 | 497,516 | 218,680 |
| 10 | 224,619 | 225,740 | 384,709 | 343,393 | 545,788 |
| 11 | 500,810 | 217,461 | 212,916 | 191,803 | 222,662 |
| 12 | 221,042 | 474,267 | 296,011 | 243,385 | 545,391 |
| 13 | 200,022 | 213,414 | 468,107 | 277,282 | 208,309 |
| 14 | 192,589 | 217,201 | 368,851 | 509,009 | 214,082 |
| 15 | 222,192 | 195,360 | 210,612 | 218,851 | 549,806 |
| 16 | 562,490 | 218,390 | 206,581 | 209,924 | 226,453 |
| mean | 306,561 | 342,684 | 354,454 | 326,374 | 307,827 |
| lowest | 177,702 | 182,169 | 185,171 | 191,803 | 174,408 |
| highest | 640,942 | 843,700 | 607,886 | 533,461 | 562,165 |
| highest ÷ lowest | 3.61 | 4.63 | 3.28 | 2.78 | 3.22 |

1 × 1, p99 in µs (*closed-loop percentiles exclude commands a stall would have delayed*):

| round | 0.2.0 | plain rings, no bell | default | `--direct-io on` | `--bell off` |
|---|--:|--:|--:|--:|--:|
| 1 | 376.8 | 401.4 | 434.2 | 466.9 | 475.1 |
| 2 | 393.2 | 426.0 | 483.3 | 368.6 | 385.0 |
| 3 | 426.0 | 360.4 | 589.8 | 401.4 | 368.6 |
| 4 | 368.6 | 368.6 | 557.1 | 442.4 | 376.8 |
| 5 | 393.2 | 622.6 | 589.8 | 589.8 | 401.4 |
| 6 | 639.0 | 802.8 | 852.0 | 589.8 | 434.2 |
| 7 | 540.7 | 516.1 | 835.6 | 639.0 | 442.4 |
| 8 | 491.5 | 516.1 | 589.8 | 704.5 | 557.1 |
| 9 | 557.1 | 442.4 | 458.8 | 507.9 | 639.0 |
| 10 | 688.1 | 589.8 | 434.2 | 409.6 | 573.4 |
| 11 | 507.9 | 639.0 | 442.4 | 589.8 | 589.8 |
| 12 | 466.9 | 606.2 | 884.7 | 655.4 | 622.6 |
| 13 | 606.2 | 450.6 | 507.9 | 524.3 | 393.2 |
| 14 | 720.9 | 507.9 | 671.7 | 606.2 | 557.1 |
| 15 | 426.0 | 499.7 | 589.8 | 557.1 | 491.5 |
| 16 | 540.7 | 458.8 | 639.0 | 655.4 | 466.9 |
| median | 499.7 | 503.8 | 589.8 | 573.5 | 471.0 |
| mean | 508.9 | 513.0 | 597.5 | 544.3 | 485.9 |
| lowest | 368.6 | 360.4 | 434.2 | 368.6 | 368.6 |
| highest | 720.9 | 802.8 | 884.7 | 704.5 | 639.0 |

1 × 1, p50 in µs (*closed-loop percentiles exclude commands a stall would have delayed*):

| round | 0.2.0 | plain rings, no bell | default | `--direct-io on` | `--bell off` |
|---|--:|--:|--:|--:|--:|
| 1 | 172.0 | 172.0 | 192.5 | 188.4 | 196.6 |
| 2 | 184.3 | 176.1 | 196.6 | 159.7 | 167.9 |
| 3 | 180.2 | 159.7 | 213.0 | 147.5 | 167.9 |
| 4 | 163.8 | 167.9 | 204.8 | 176.1 | 172.0 |
| 5 | 159.7 | 200.7 | 200.7 | 200.7 | 176.1 |
| 6 | 229.4 | 249.9 | 258.0 | 184.3 | 180.2 |
| 7 | 200.7 | 196.6 | 254.0 | 229.4 | 208.9 |
| 8 | 196.6 | 200.7 | 217.1 | 233.5 | 217.1 |
| 9 | 217.1 | 188.4 | 188.4 | 204.8 | 217.1 |
| 10 | 225.3 | 221.2 | 184.3 | 163.8 | 217.1 |
| 11 | 208.9 | 196.6 | 192.5 | 213.0 | 208.9 |
| 12 | 188.4 | 217.1 | 278.5 | 213.0 | 221.2 |
| 13 | 213.0 | 188.4 | 204.8 | 188.4 | 180.2 |
| 14 | 208.9 | 213.0 | 233.5 | 200.7 | 192.5 |
| 15 | 180.2 | 200.7 | 221.2 | 192.5 | 204.8 |
| 16 | 221.2 | 192.5 | 208.9 | 213.0 | 192.5 |
| median | 198.6 | 196.6 | 206.9 | 196.6 | 194.6 |
| mean | 196.9 | 196.3 | 215.6 | 194.3 | 195.1 |
| lowest | 159.7 | 159.7 | 184.3 | 147.5 | 167.9 |
| highest | 229.4 | 249.9 | 278.5 | 233.5 | 221.2 |

By its place in the round, a run made 529,217 commands/s with 4 × 64 on
average in the first place (median 544,759), and 236,587 to 303,307 in the
other four (medians 212,564 to 219,328), whichever build or variant ran
there.

A second session the same night, 8 rounds of four runs in an order that
turns, no 0.2.0. Latency in µs (*closed-loop percentiles exclude commands a
stall would have delayed*):

| variant | 1 × 1, commands/s, mean | p50, median | p99, median | p99, lowest | p99, highest | 4 × 64, commands/s, median |
|---|--:|--:|--:|--:|--:|--:|
| default | 3,732 | 251.9 | 802.8 | 516.1 | 966.7 | 471,076 |
| `--bell off` | 3,676 | 249.9 | 761.9 | 557.1 | 1,441.8 | 440,826 |
| `--direct-io on` | 4,135 | 221.2 | 737.2 | 442.4 | 1,310.7 | 419,094 |
| `--direct-io on --bell off` | 3,257 | 266.2 | 819.2 | 655.4 | 1,867.8 | 260,212 |

### Shared full flushes on the Mac

`closed --partitions 4 --dir DIR --sync full` (`F_FULLFSYNC` on the Apple M1
internal SSD, flushing the drive cache; power-loss safe), with `--shared-flush on`,
with `--shared-flush off`, and 0.2.0, 4 × 64, commands/s. Eight rounds at
`46f3cf3`:

| round | 0.2.0 | not shared | shared |
|---|--:|--:|--:|
| 1 | 11,697 | 12,070 | 32,877 |
| 2 | 12,217 | 11,480 | 29,672 |
| 3 | 12,190 | 11,576 | 32,244 |
| 4 | 11,909 | 12,604 | 34,117 |
| 5 | 10,833 | 12,225 | 32,201 |
| 6 | 11,894 | 11,889 | 31,956 |
| 7 | 11,287 | 12,342 | 32,324 |
| 8 | 11,887 | 12,131 | 32,127 |
| mean | 11,739 | 12,040 | 32,190 |
| lowest | 10,833 | 11,480 | 29,672 |
| highest | 12,217 | 12,604 | 34,117 |
| highest ÷ lowest | 1.13 | 1.10 | 1.15 |

Two rounds at `eab2d4b`:

| round | 0.2.0 | not shared | shared |
|---|--:|--:|--:|
| 1 | 10,422 | 10,927 | 32,490 |
| 2 | 11,916 | 12,127 | 31,470 |
| mean | 11,169 | 11,527 | 31,980 |
| lowest | 10,422 | 10,927 | 31,470 |
| highest | 11,916 | 12,127 | 32,490 |
| highest ÷ lowest | 1.14 | 1.11 | 1.03 |

### A group of three replicas

`cluster --partitions 4 --threads T --depth D`, in memory and with
`--dir DIR --sync full` (`fdatasync` on the Linux server's KVM virtual disk with
a write-back cache; host cache flush and power-loss durability unknown), on the Linux server, two runs each. The three
replicas run in one process and talk over loopback TCP. Each row gives T
callers with D commands on their way each, then one caller with one
command at a time. Latency in µs. *Note: closed-loop percentiles exclude
commands a stall would have delayed:*

| callers | storage | run | commands/s | failed | p50 | p99 | p99.9 | one caller: commands/s | p50 | p99 |
|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 4 × 64 | memory | 1 | 211,105 | 0 | 1,114.1 | 3,538.9 | 9,699.3 | 3,237 | 208.9 | 1,114.1 |
| 4 × 64 | memory | 2 | 173,172 | 0 | 1,310.7 | 4,718.6 | 14,155.8 | 2,877 | 229.4 | 1,376.3 |
| 4 × 64 | `--sync full` | 1 | 48,537 | 0 | 5,111.8 | 8,912.9 | 34,603.0 | 671 | 1,441.8 | 2,818.0 |
| 4 × 64 | `--sync full` | 2 | 33,835 | 0 | 7,209.0 | 14,417.9 | 37,748.7 | 542 | 1,671.2 | 4,718.6 |
| 4 × 256 | memory | 1 | 672,480 | 0 | 1,376.3 | 4,063.2 | 7,340.0 | 3,174 | 213.0 | 1,179.6 |
| 4 × 256 | memory | 2 | 563,449 | 0 | 1,671.2 | 4,587.5 | 9,699.3 | 3,113 | 208.9 | 1,245.2 |
| 4 × 256 | `--sync full` | 1 | 149,574 | 0 | 6,553.6 | 18,350.1 | 42,991.6 | 618 | 1,572.9 | 3,145.7 |
| 4 × 256 | `--sync full` | 2 | 151,274 | 0 | 6,553.6 | 12,320.8 | 42,991.6 | 591 | 1,605.6 | 3,735.6 |
| 8 × 512 | memory | 1 | 1,503,391 | 0 | 2,555.9 | 5,767.2 | 9,699.3 | 2,933 | 237.6 | 1,278.0 |
| 8 × 512 | memory | 2 | 1,417,528 | 0 | 2,752.5 | 6,291.5 | 9,699.3 | 2,623 | 245.8 | 1,638.4 |
| 8 × 512 | `--sync full` | 1 | 565,371 | 0 | 6,553.6 | 25,690.1 | 33,030.1 | 671 | 1,409.0 | 3,080.2 |
| 8 × 512 | `--sync full` | 2 | 512,505 | 0 | 7,209.0 | 28,835.8 | 51,380.2 | 593 | 1,605.6 | 3,670.0 |
| 16 × 1024 | memory | 1 | 2,686,394 | 0 | 5,898.2 | 10,747.9 | 15,466.5 | 3,056 | 225.3 | 1,245.2 |
| 16 × 1024 | memory | 2 | 2,472,069 | 0 | 6,422.5 | 12,320.8 | 15,990.8 | 3,307 | 196.6 | 1,245.2 |
| 16 × 1024 | `--sync full` | 1 | 1,168,415 | 0 | 13,107.2 | 35,651.6 | 54,526.0 | 423 | 2,031.6 | 6,815.7 |
| 16 × 1024 | `--sync full` | 2 | 1,386,874 | 0 | 11,010.0 | 25,165.8 | 38,797.3 | 582 | 1,605.6 | 3,932.2 |

### Reading these numbers

- With the log in memory the engine does more with the same machine. On
  average over four rounds, the Linux server answered 3,085,266 commands/s
  with 256 on their way, against 1,895,958 for 0.2.0, and 451,280 one at a
  time, against 231,853; the median p99 of a single command was 4.05 µs
  against 20.0. The Mac answered 2,110,859 against 1,708,014, and 308,396
  against 204,997 one at a time.
- Allocations per command are 0.00 on both machines, in memory and on
  disk, at `eab2d4b` on the Mac (0.01 on disk before D489) and at
  `46f3cf3` on the Linux server: at most one allocation in about 1,700
  commands (D490). 0.2.0 made 7.00 to 10.42 per command, 2 of them the
  benchmark's own keys (D253).
- With one command on each client's way the native protocol makes as many
  commands a second as 0.2.0, or a few percent more (D491). With many on
  their way it passes 1,000,000 commands/s from a depth of 32 on both
  machines, and makes 1,885,464 to 2,385,708 on the Linux server at a
  depth of 64 in batches of 64. But then each command waits for the others
  ahead of it: 1,024 on their way at 2,092,737/s is 489 µs on average
  (D492).
- On the Linux server a durable log's figures are set by its virtual disk.
  The first run after the disk is synced is about 2.5 times as fast as
  the ones after it (medians), for 0.2.0 as much as for the work since
  (D494). The bell made single commands slower in the first session and
  not in the second (D495).
- On the Mac four partitions that share their full flushes make 2.7 to
  2.9 times what 0.2.0 makes, about four writes for each flush (D496).
- A group of three replicas on one machine passes 500,000 durable commands
  a second with 4,096 commands on their way, at a p50 of about 7 ms (D493).

## The Mac

### The log in memory: the engine alone

Latency in µs. *Note: closed-loop rows (`closed`, `network`, `HTTP/3`) exclude
commands a stall would have delayed.*

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 1,985,798 | 0 | 112.6 | 200.7 | 319.5 | 933.9 | 3,359.4 |
| closed, 1 × 1 | 282,475 | 0 | 2.2 | 2.4 | 23.0 | 60.4 | 949.9 |
| open, 100,000/s | 100,000 | 0 | 3.4 | 22.5 | 1,835.0 | 6,946.8 | 11,217.5 |
| open, 1,000,000/s | 999,977 | 0 | 30.7 | 102.4 | 483.3 | 1,114.1 | 2,513.0 |
| open, 1,000,000/s, one sending thread | 999,993 | 0 | 18.9 | 127.0 | 1,671.2 | 6,684.7 | 12,234.5 |
| network, 1 client | 26,003 | 0 | 33.8 | 63.5 | 94.2 | 139.3 | 1,600.0 |
| network, 16 clients | 99,469 | 0 | 135.2 | 294.9 | 450.6 | 884.7 | 3,884.8 |
| network, 16 clients, 4 edges | 119,131 | 0 | 114.7 | 241.7 | 385.0 | 819.2 | 9,014.8 |
| HTTP/3, 1 client | 21,252 | 0 | 43.0 | 69.6 | 90.1 | 143.4 | 952.0 |
| HTTP/3, 16 clients | 71,157 | 0 | 204.8 | 335.9 | 507.9 | 753.7 | 2,220.0 |
| HTTP/3, 16 clients, 4 edges | 68,630 | 0 | 204.8 | 360.4 | 557.1 | 1,146.9 | 3,062.5 |

Allocations: 10.42 per command.

At 1,000,000/s the open loop kept its rate from two sending threads and
from one, and one gives the lower median: 18.9 against 30.7 µs in the set.
In three more runs of each, one thread gave medians of 16.9 to 42.0 µs, one
of these runs with 2,611 commands refused as overloaded while other
applications kept up to 5.8 cores busy, and two threads gave 30.2 to
35.8 µs with none refused. Four partitions and two senders are more busy
threads than the M1's four performance cores. The output of these runs is
[at the end](#the-mac-runs-repeated-after-the-set).

With four edge threads the sixteen native clients got 1.20 times as much as
with one, and 1.05 and 1.10 times in two more pairs of runs; the previous
version of this page measured 1.55 in one. HTTP/3 gets the same with four
as with one, since on macOS the first edge thread serves HTTP/3 (D119).

### A durable log flushed with `F_FULLFSYNC`

`--sync full`, the default when the log is on disk, on the Apple M1 internal
SSD. On macOS a plain
`fsync` hands the data to the drive, which may keep it in its volatile cache
(not power-loss safe);
`F_FULLFSYNC` also makes the drive write its cache to the medium, so an
acknowledged command is power-loss safe. One such flush takes about
4.3 ms on this machine (the median of the 1 × 1 case), and it is the
floor of every latency in this table.

Latency in ms. *Note: closed-loop rows (`closed`, `network`) exclude
commands a stall would have delayed.*

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 12,502 | 0 | 19.9 | 25.2 | 32.0 | 44.0 | 44.9 |
| closed, 1 × 1 | 221 | 0 | 4.3 | 5.2 | 6.2 | 14.2 | 14.2 |
| open, 100,000/s | 99,703 | 0 | 19.9 | 30.4 | 44.0 | 71.3 | 83.2 |
| open, 300,000/s | 298,633 | 0 | 22.5 | 32.0 | 43.0 | 53.5 | 61.6 |
| open, 1,000,000/s | 995,677 | 0 | 25.2 | 34.6 | 48.2 | 67.1 | 80.1 |
| network, 1 client | 208 | 0 | 5.0 | 5.4 | 9.2 | 13.4 | 14.0 |
| network, 16 clients | 898 | 0 | 17.8 | 23.6 | 29.9 | 34.6 | 38.4 |

Allocations: 9.06 per command.

No rate tried was past the limit of the durable log: at 1,000,000/s, the
highest, all 5,000,000 commands were accepted, at a median of 25.2 ms.
Group commit is what makes this possible: each flush acknowledges every
command written before it, so the batches grow with the load.

#### Partitions and full flushes

A full flush empties the cache of the whole drive, so the flushes of
several partitions wait for one another. Under the closed load, more
partitions give less (*closed-loop percentiles exclude commands a stall would
have delayed*):

| partitions | commands/s | p50 | p99 |
|--:|--:|--:|--:|
| 1 | 26,632 | 9.4 | 16.0 |
| 2 | 14,360 | 17.8 | 25.7 |
| 4 | 12,502 | 19.9 | 32.0 |

Latency in ms. Under the open load the batches grow instead, which is how
four partitions answer 995,677 commands/s. Apple documents that a full
flush also persists what was `fsync`ed on the same device before it, so
one full flush could serve every partition (D142).

### A durable log synced with `fsync`

`--sync os` (`fsync` on the Apple M1 internal SSD). The data reaches the drive
but may remain in its volatile write cache: it survives a crash of the process
or operating system, **not** a loss of power (not power-loss safe).

Latency in µs. *Note: closed-loop rows (`closed`, `network`) exclude
commands a stall would have delayed.*

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 982,569 | 0 | 217.1 | 344.1 | 1,376.3 | 3,211.3 | 6,720.4 |
| closed, 1 × 1 | 24,485 | 0 | 31.7 | 67.6 | 102.4 | 147.5 | 1,610.5 |
| open, 100,000/s | 99,995 | 0 | 84.0 | 368.6 | 2,293.8 | 6,946.8 | 11,972.0 |
| network, 1 client | 16,601 | 0 | 50.2 | 86.0 | 163.8 | 999.4 | 4,665.5 |
| network, 16 clients | 64,236 | 0 | 225.3 | 376.8 | 606.2 | 1,933.3 | 18,784.1 |

Allocations: 9.01 per command.

## The Linux server

### The log in memory

Latency in µs. *Note: closed-loop rows (`closed`, `network`, `HTTP/3`) exclude
commands a stall would have delayed.*

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 1,490,014 | 0 | 135.2 | 188.4 | 983.0 | 5,767.2 | 10,311.5 |
| closed, 1 × 1 | 184,787 | 0 | 1.8 | 3.3 | 22.5 | 147.5 | 5,975.2 |
| open, 100,000/s | 100,000 | 0 | 3.3 | 5.1 | 524.3 | 4,587.5 | 6,140.2 |
| open, 1,000,000/s | 999,992 | 2,426 | 254.0 | 20,447.2 | 55,574.5 | 77,594.6 | 96,088.1 |
| open, 1,000,000/s, one sending thread | 718,261 | 2,691 | 989,855.7 | 2,550,136.8 | 3,019,898.9 | 3,087,007.7 | 3,094,350.1 |
| network, 1 client | 12,147 | 0 | 55.3 | 127.0 | 557.1 | 1,114.1 | 4,840.2 |
| network, 16 clients | 58,243 | 0 | 229.4 | 376.8 | 1,179.6 | 3,407.9 | 11,359.4 |
| network, 16 clients, 4 edges | 158,721 | 0 | 81.9 | 143.4 | 466.9 | 2,162.7 | 19,048.9 |
| HTTP/3, 1 client | 15,489 | 0 | 54.3 | 94.2 | 200.7 | 639.0 | 5,652.9 |
| HTTP/3, 16 clients | 57,082 | 0 | 270.3 | 360.4 | 589.8 | 1,736.7 | 8,657.5 |
| HTTP/3, 16 clients, 4 edges | 150,785 | 0 | 90.1 | 151.6 | 368.6 | 1,933.3 | 11,677.3 |

Allocations: 8.35 per command.

At 1,000,000 commands a second the open loop now sends from two threads
(D245). In the set it kept the rate, 999,992/s, but 2,426 commands, 0.05%,
were refused as overloaded, and the median was 254 µs; in three runs alone
after the set it kept the rate with nothing refused, at medians of 12.8 to
17.4 µs. From one sending thread it fell behind, in the set and in three
runs alone: 718,261 to 909,229/s, ending 0.50 to 1.96 s late, with medians
of 10.2 ms to 1.78 s, and 2,691 commands refused in the set. So the single
sending thread set the limit that the previous version of this page left
unexplained. The refusals in the set's run from two threads mean that the
queues of the partitions filled for moments; the three runs alone did not
repeat them. The output of the runs alone is
[at the end](#the-linux-server-runs-repeated-after-the-set).

Each edge thread has a socket of its own and serves HTTP/3 (D210, D211),
so with four edge threads the sixteen clients get 2.7 times as much as with
one over the native protocol (2.1 against the second round's one edge), and
2.6 times as much over HTTP/3.

### A durable log synced with `fdatasync`

`--sync full`, the default, is `fdatasync` on Linux (D28): it waits until
the data, and what is needed to read it back, reach the device and asks the
device to flush its cache. The device here is a KVM virtual disk reporting a
write-back cache, whose host hypervisor flush policy is unknown (not verified
power-loss safe).

Latency in µs. *Note: closed-loop rows (`closed`, `network`) exclude
commands a stall would have delayed.*

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 753,612 | 0 | 294.9 | 450.6 | 1,278.0 | 3,407.9 | 11,115.4 |
| closed, 1 × 1 | 4,613 | 0 | 188.4 | 311.3 | 688.1 | 2,621.4 | 7,100.7 |
| open, 100,000/s | 99,993 | 0 | 229.4 | 622.6 | 2,818.0 | 9,961.5 | 16,505.5 |
| open, 300,000/s | 299,912 | 0 | 1,048.6 | 1,769.5 | 3,473.4 | 7,077.9 | 10,989.5 |
| open, 1,000,000/s | 999,574 | 0 | 1,146.9 | 1,802.2 | 3,932.2 | 9,961.5 | 14,839.6 |
| network, 1 client | 3,742 | 0 | 258.0 | 368.6 | 540.7 | 1,146.9 | 7,269.3 |
| network, 16 clients | 32,996 | 0 | 311.3 | 1,409.0 | 1,966.1 | 2,818.0 | 10,071.9 |

Allocations: 7.00 per command.

Every rate tried was accepted in full. At 1,000,000/s, sent from two
threads, the median was 1.1 ms and the p99 3.9 ms, and two runs of that
case alone after the set kept the rate as well, 999,915 and 999,966/s, at
medians of 426 and 242 µs. Sent from one thread, in the previous version of
this page, one of two such runs fell behind its rate.

These throughputs varied from one run to the next far more than on the Mac.
With 256 commands on their way, the closed loop gave 753,612/s in the first
round and 167,520/s in the second, and with `--sync os` 165,270/s and
173,197/s; the median of the open loop at 100,000/s went from 229 µs to
983 µs. One command at a time held at 3,332 to 5,992 commands/s, with
medians of 135 to 238 µs, in every durable run. The rest of the machine
was quiet throughout. The swing does not come from how a partition waits
for its disk: with and without the latch that keeps a partition from
waiting in its ring while requests arrive (D188), the first round gave
605,443 and 475,623/s and every later round 165,108 to 174,856/s (D243).
Earlier sessions on this server measured 167,013 to 744,575/s for the same
closed loop over 16 runs. Read these throughputs as a range.

#### Partitions

*Note: closed-loop percentiles exclude commands a stall would have delayed.*

| partitions | commands/s | p50 | p99 |
|--:|--:|--:|--:|
| 1 | 814,774 | 286.7 | 835.6 |
| 2 | 446,504 | 376.8 | 2,424.8 |
| 4 | 753,612 | 294.9 | 1,278.0 |

Latency in µs. The spread between the runs above is wider than the
differences between these, so they do not show how partitions share the
disk on Linux.

### A durable log synced with `fsync`

`--sync os`, a plain `fsync` on the Linux server's KVM virtual disk (write-back
cache; host hypervisor flush and power-loss semantics unknown, not verified
power-loss safe). On Linux `fsync` issues the same virtual-disk cache flush as
`fdatasync` plus file metadata, so on this guest it has the same host-dependent
durability as `fdatasync` and costs about the same.

Latency in µs. *Note: closed-loop rows (`closed`, `network`) exclude
commands a stall would have delayed.*

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 165,270 | 0 | 1,507.3 | 2,228.2 | 3,276.8 | 6,029.3 | 14,240.3 |
| closed, 1 × 1 | 4,635 | 0 | 196.6 | 303.1 | 540.7 | 1,507.3 | 3,899.4 |
| open, 100,000/s | 99,963 | 0 | 933.9 | 1,572.9 | 3,604.5 | 10,485.8 | 20,413.9 |
| network, 1 client | 2,842 | 0 | 319.5 | 507.9 | 1,114.1 | 2,621.4 | 12,314.2 |
| network, 16 clients | 19,369 | 0 | 639.0 | 1,638.4 | 2,949.1 | 4,849.7 | 9,850.7 |

Allocations: 7.00 per command.

## Reading the numbers

- The engine alone answers a single command in 2.0 to 2.2 µs at the
  median on the Mac and 1.3 to 1.8 µs on the Linux server, and 1,727,616
  to 1,985,798 and 1,490,014 to 1,945,198 commands/s with 256 on their way.
- With a durable log the device and sync call set both latency and power-loss
  safety: about 4.3 ms for `F_FULLFSYNC` on the Mac's internal SSD (power-loss
  safe) versus 31 to 32 µs for macOS `fsync` (drive cache unflushed, not
  power-loss safe), and about 190 µs for `fdatasync` or `fsync` on the Linux
  server's KVM virtual disk with a write-back cache (host flush and power-loss
  semantics unknown). Group commit keeps the
  throughput: one flush acknowledges every command written before it, so
  of 1,000,000 commands a second the Mac's full flushes took 995,677/s.
- On macOS the full flushes of the partitions wait for one another, so
  under a closed load one partition does more than four (D142).
- On Linux every edge thread has a socket of its own and serves HTTP/3
  (D210, D211): four edge threads give sixteen clients 2.1 to 2.7 times
  what one gives over the native protocol and 2.6 times over HTTP/3. On
  macOS the edge threads share one socket per TCP listener and the first
  serves HTTP/3, so four give the native protocol 1.05 to 1.20 times as
  much and HTTP/3 the same.
- At 1,000,000 commands a second on the Linux server it was the open
  loop's single sending thread that fell behind: from two threads, now the
  default (D245), the loop kept that rate with either log, though one of
  four runs in memory had 0.05% of its commands refused as overloaded. On
  the Mac either keeps the rate, and one thread gives the lower median,
  17 to 19 µs against 30 to 36 µs, when other work does not disturb it.
- Allocations per command with the log in memory, 10.42 on the
  Mac and 8.35 on the Linux server (0.00 since, see
  [Since 0.2.0](#since-020)), are the clearest target
  for the allocator work that Rust 1.100 makes possible (D124). There are
  fewer with a durable log (9.06 and 7.00),
  where the batches are larger, which suggests that some are made once per
  batch rather than once per command.

## Reproducing

```text
cargo build --release -p zero-rs-bench
target/release/zr-bench all
target/release/zr-bench all --dir DIR --sync full
target/release/zr-bench all --dir DIR --sync os
target/release/zr-bench closed --partitions 1 --dir DIR --sync full
target/release/zr-bench open --rate 300000 --dir DIR --sync full
target/release/zr-bench open --rate 1000000 --senders 1
target/release/zr-bench network --edges 4 --clients 16
target/release/zr-bench h3 --edges 4 --clients 16
```

Since 0.2.0:

```text
target/release/zr-bench allocs --dir DIR --sync full
target/release/zr-bench network --edges 4 --clients 16 --depth 64 --batch 64
target/release/zr-bench closed --dir DIR --sync full --bell off
target/release/zr-bench closed --dir DIR --sync full --direct-io on
target/release/zr-bench closed --dir DIR --sync full --direct-io off --ring plain --bell off
target/release/zr-bench closed --partitions 4 --dir DIR --sync full --shared-flush on
target/release/zr-bench cluster --partitions 4 --threads 8 --depth 512 --dir DIR --sync full
```

Give each run a new, empty directory on the disk being measured.

## A group on separate machines

**Not yet run on real machines.** Nothing in this section has been
measured. It has been run with three processes on one machine, at sizes of
a fraction of a second, to see that it works, and no figure of it is in any
table of this document. The commands are written out so that the first run
on real machines has nothing left to work out.

`cluster` runs its three replicas in one process. `node` is one of those
replicas as a process of its own, so that a group can be put on three
machines with a network between them. No node takes an order about the
benchmark from another machine: someone starts each node on its machine,
and it runs until it is killed or for `--stop-after` seconds from its
start. A node that stops after its set time prints what its storage and
its links did; a node that is killed prints nothing more.

The nodes can be started in any order. Each listens for the others at
once, and starts its replicas only when all of them listen, so that the
group forms as the group of `cluster` does.

In the commands below `A`, `B` and `C` stand for the addresses of the
three machines on the network the replicas are to use, `7100` for the port
of their links and `7200` for the port of the native protocol. `DIR` is a
new, empty directory on the disk being measured, on each machine; leave
out `--dir DIR --sync full` for logs in memory. The options of a node can
also be put in a file, one to a line, and given with `--config FILE`.
Where two groups run at once and could reach each other's ports, give
each its own `--cluster-id N`, the same on every node of a group: a node
drops the messages of another group. For links over TLS, give each node `--tls-names NAME,NAME,NAME --tls-ca FILE
--tls-cert FILE --tls-key FILE`: the name of every replica, the group's
certificate authority, and the node's own certificate and key.

Each run of `cluster` starts a new group. For figures to set beside its
table, start the three nodes anew, with new directories, for each case.

### Callers on another machine, over the native protocol

On machine A, and on B and C with `--id 1` and `--id 2` and their own
address after `--listen`:

```text
target/release/zr-bench node --id 0 --peers A:7100,B:7100,C:7100 --listen A:7200 --partitions 4 --dir DIR --sync full --stop-after 600
```

Then on the machine of the callers, one of these for each case:

```text
target/release/zr-bench drive --nodes A:7200,B:7200,C:7200 --partitions 4 --threads 4 --depth 64
target/release/zr-bench drive --nodes A:7200,B:7200,C:7200 --partitions 4 --threads 4 --depth 256
target/release/zr-bench drive --nodes A:7200,B:7200,C:7200 --partitions 4 --threads 8 --depth 512
target/release/zr-bench drive --nodes A:7200,B:7200,C:7200 --partitions 4 --threads 16 --depth 1024
target/release/zr-bench drive --nodes A:7200,B:7200,C:7200 --partitions 4 --threads 16 --rate 20000
target/release/zr-bench drive --nodes A:7200,B:7200,C:7200 --partitions 4 --threads 16 --rate 40000
target/release/zr-bench drive --nodes A:7200,B:7200,C:7200 --partitions 4 --threads 16 --rate 60000
```

`drive` asks the nodes which of them is the primary of each partition and
prints it, then prints the case, and then one caller with one command at a
time, in the lines of `cluster`. With `--rate <R>`, `drive` runs in open-loop
mode and latency runs from each command's scheduled `due` time (accepted-only
percentiles, plus refused, unanswered, and unsent counts). Each caller has a
connection of its own to
the primary, and `--partitions` must be what the nodes were given. A
node's server reads its connections on one thread unless the node is given
`--edges N`. What the storage and the links of each node did is printed by
that node when its `--stop-after` is over, so give the nodes time enough
for the run.

### Callers in the primary's process

On machine A, and on B and C with `--id 1` and `--id 2`, with the same
case on all three:

```text
target/release/zr-bench node --id 0 --peers A:7100,B:7100,C:7100 --partitions 4 --dir DIR --sync full --stop-after 600 --callers on --threads 4 --depth 64
```

No machine can be told beforehand that it will be the primary, so every
node is given the case. When the group has formed, the node that is the
primary of every partition runs the case on its own runtime, as the
callers of `cluster` run in the process of its group: it prints the case,
then one caller with one command at a time, then what its storage and its
links did, and stops. The other two print which node the primaries are on,
and print their storage and their links when their set time is over. Where
the primaries have come to be on more than one node, no node runs the
case: every node says so, and the three are to be killed and started
again.

### What the links take

Two ends of a link with no runtime behind them, on two of the machines:

```text
target/release/zr-bench link --id 1 --peers A:7100,B:7100 --stop-after 120
target/release/zr-bench link --id 0 --peers A:7100,B:7100 --seconds 5
```

The first, on B, sends back what it is asked to. The second, on A, sends
B one message at a time and prints how long each took to come back. The
message has 15 bytes, the smallest a link carries over TLS. With the four
options of TLS the round trip goes over TLS.

### Every case from one command on each machine

`scripts/machines.sh` runs all of the cases of this section from one
command on each machine (the same list of addresses, `--build NAME=PATH`
once for each build, `--rounds N`, `--start-at`, and for a server its
`--id` and `--dir`; for the client `--role client`). It starts only
processes of its own machine, with no ssh and no port of its own, and keeps
the machines in step by a schedule: each case has a slot of one length from
`--start-at`, a server starts its nodes at the slot's start and the client
starts `drive` `--lead` seconds later, so that the clocks of the machines
must agree to within 1 s: the margin is the 3 s (`--gap`) between the end
of a case's nodes and the end of its slot, `--lead` does not widen it, and
the script cannot detect a difference between clocks, so they are checked
before the run. No latency uses two machines' clocks. A case that one
machine finds broken is printed as failed there and the next slot starts on
time.

In each round, for each build (in the opposite order every second round),
it runs: `closed --dir DIR --sync full`, `allocs` with the log in memory
and on disk, and `network` at depth 1 and at depth 64 in batches of 64, all
on server 0; the round trip of `link` between servers 0 and 1; and the
group from both placements, durable and in memory, at 1 x 1, 4 x 64,
4 x 256, 8 x 512 and 16 x 1,024, each with a new directory. The output of
every case is kept whole in a file, and the verdict printed for it is ok
only when the process ended with status 0 and every line of its output was
one the commands print, in the number expected. It prints as skipped, and
does not run, the durable write of 4 KiB timed by the benchmark's own loop,
failover with the replicas on separate machines, and the breakdown of one
durable replicated command, for which `zr-bench` has no command; and every
case of a build that has no `node` command.

### What is measured where

Every latency is measured in the process that waits for the answer, from
just before it hands the command or the message over to just after it has
the answer, on that machine's clock alone. No figure is the difference
between the clocks of two machines.

These commands do not measure how long a group takes to answer again after
the machine of a primary fails, nor how the latency of one durable command
divides between the disk, the link and the engine.

## Connections held

What one held connection of the native protocol costs a server: resident
memory over plain TCP and over TLS, the processor time of making one and of
a ping, what many held ones take from a few busy ones, and how long 50,000
take to come back at once. Measured on 2 December 2026 on the Linux server
of the table at the top, which other work shared. Both ends of every
connection were on that machine, over the loopback interface: a server with
one edge thread, unless a table says otherwise, and a holder that opens the
connections and keeps them, two processes of `zr-bench connections`,
release builds. The figures are for the connections that were held, and are
no claim for more. One run each, unless more are shown.

### Resident memory over plain TCP

The runs were made with the commit that became `b3ad0f2`; the two differ
only in the counters of a group's replica. The machine's one-minute load
was 0.3 to 2.7 before a run.

A figure is the server's resident memory (`VmRSS` in `/proc/<pid>/status`)
with N connections held, less that with none, over N. A fresh connection is
set up and has had one request of 4 bytes answered. The kernel's memory for
the sockets is not in the figures: for the whole machine, with both ends of
every connection on it, `Slab` in `/proc/meminfo` grew by about 8.5 kB for
each connection held.

| Connections held | Fresh | After one request of 65,536 bytes and its answer of as many on each | The same 20 s later |
|--:|--:|--:|--:|
| 10,000 | 1,639 bytes | 133,162 bytes | 133,162 bytes |
| 50,000 | 1,608 bytes | 133,368 bytes | 133,368 bytes |
| 100,000 | 1,603 bytes | 133,238 bytes | 133,238 bytes |

One run each. The three lie on one line in both states: the line through
the first and the last gives the server's memory at 50,000 within 0.1%.

What a connection keeps depends on the size of what it carried. With 10,000
held, one run each:

| Request and answer, each | Resident memory a connection, after it | More than a fresh connection |
|--:|--:|--:|
| 60,000 bytes | 241,847 bytes | 240,201 bytes |
| 65,000 bytes | 261,874 bytes | 260,228 bytes |
| 65,536 bytes | 133,162 bytes | 131,523 bytes |

A connection keeps four times what it carried each way, up to a request and
an answer just under 64 KiB, after which it keeps about 262 kB. After ones
of exactly 65,536 bytes it keeps two times 64 KiB. None of it was given
back in the 20 s a connection was watched. Larger requests were not
measured.

The largest of these was held by 50,000 connections as well, in a later
run: after 65,000 bytes each way a connection kept 261,773 bytes, and the
server's resident memory was 13.1 GB. That run and every figure below were
made with later builds, which differ from the commit named above only in
`bench`.

### Resident memory over TLS

The same server takes the native protocol over TLS when it is given
`--cert`: TLS 1.3 with `TLS13_AES_256_GCM_SHA384` and X25519, a certificate
for `localhost` signed by its own ECDSA P-256 key. The figures are counted
as above.

| Connections held | Fresh | After 60,000 bytes each way | After 65,536 bytes each way |
|--:|--:|--:|--:|
| 10,000 | 10,343 and 10,362 bytes | 192,985 bytes | 228,729 bytes |
| 50,000 | 10,186 and 10,189 bytes | 192,644 bytes | 227,496 bytes |
| 100,000 | 10,163 bytes | not held | not held |

A fresh connection over TLS costs the server about 8.6 kB more than one
over plain TCP. After an exchange the two do not move alike: over TLS the
larger exchange keeps more, 228 kB against 193 kB, and over plain TCP it
keeps less, 133 kB against 242 kB. Nothing was given back in the 20 s a
connection was watched, and the two rungs agree within 0.6%.

The exchanges were not made at 100,000. A client of zero-rs that is dropped
says in TLS that it is leaving, so over TLS the holder keeps every client,
and a client kept 126 to 137 kB of the holder's resident memory after such
an exchange (29 kB before it). With both ends on one machine, 100,000
connections would have taken 32 to 36 GB of the 36 GB it had available.

### Processor time

The server's processor time is its user and system time in
`/proc/<pid>/stat`, read before and after and divided by what was done in
between. The runs were made at different times of the day, the later ones
while no other measurement, build or test was at work on the machine.

| What the server did | Its processor time for one | Runs |
|---|--:|--:|
| Took a connection over plain TCP | 98 to 151 µs | 19 |
| Took a connection over TLS | 314 to 347 µs | 7 |
| A handshake of TLS alone, in full | 178 to 217 µs, mean 194 | 6 |
| A handshake of TLS alone, resumed | 175 to 207 µs, mean 188 | 6 |
| Answered a ping, with 10,000 held | 19.6 and 21.5 µs | 2 |
| Answered a ping, with 50,000 held | 22.4 and 23.5 µs | 2 |
| Answered a ping, with 99,996 held | 21.2 to 22.9 µs | 7 |

To take a connection the server accepts it, sets the protocol up and
answers one request of 4 bytes; over TLS a handshake in full comes first.
The holder made them from 4 threads, 10,000 to 100,000 in a run, at 9,758
to 18,690 a second over plain TCP and 3,435 to 4,167 over TLS.

A handshake alone is a connection made and ended as soon as the handshake
is over and the server's session tickets are read, 20,000 in a run from 4
threads. In 0.3.x a client of zero-rs built its TLS settings anew for every
connection and so resumed no session; those earlier classical-ECDHE runs were
made with the TLS library itself and one store of sessions for all of them.
The twelve runs alternated, full and resumed, six against each of two
servers. Under classical ECDHE alone, a resumed handshake cost the server what
a full one did, to within what the runs could tell: the means differed by 3%,
and runs of one kind by up to 22%. In TLS 1.3 a resumed handshake still
exchanges keys, and what it saved a classical-ECDHE server was one signature
with an ECDSA P-256 key. A server with an RSA key was not measured in 0.2.0;
see below for 0.4.1 RSA-2048 vs ECDSA P-256 figures (`D904`, `#404`). Nine runs
earlier in the day gave 195 to 252 µs in full, six of them, and 193 to 231 µs
resumed.

Starting in 0.4.1 (D746), `Server` defaults to hybrid post-quantum
`TlsProfile::HybridPq` (`X25519MLKEM768` + `TLS13_AES_256_GCM_SHA384`) with
stateless 256-bit `Aes256GcmTicketer` tickets, and `zero-rs-client` reuses its
session cache across in-place reconnects and across connections sharing a
`TlsSessionCache` (performing a full `X25519MLKEM768` initial handshake and
switching to X25519 + 256-bit PSK `fast_resume` once a ticket is cached,
falling back to `X25519MLKEM768` on ticket rejection). Four alternating
`--release` runs of `zr-bench connections --handshakes 4000 --threads 4` on
16 December 2026 (Linux x86_64 shared build server, load `4.26–4.76`;
reference bare-metal NVMe/host validation tracked in `#520`) measured:

| Mode | Resumed | Negotiated key exchange | Wall time (`4,000` handshakes) | Throughput | Server CPU / handshake (total; user / sys) |
|---|--:|---|--:|--:|--:|
| `--resume 0` (run 1) | `0 / 4,000` | `X25519MLKEM768` | `2.15 s` | `1,859 / s` | `440.0 µs` (`230.0 / 210.0 µs`) |
| `--resume 1` (run 1) | `3,996 / 4,000` | `X25519` (+ 256-bit PSK) | `1.69 s` | `2,361 / s` | `352.5 µs` (`170.0 / 182.5 µs`) |
| `--resume 0` (run 2) | `0 / 4,000` | `X25519MLKEM768` | `2.33 s` | `1,714 / s` | `482.5 µs` (`245.0 / 237.5 µs`) |
| `--resume 1` (run 2) | `3,996 / 4,000` | `X25519` (+ 256-bit PSK) | `1.56 s` | `2,563 / s` | `335.0 µs` (`155.0 / 180.0 µs`) |

**RSA-2048 vs ECDSA P-256 (`zr-bench connections --tls-key rsa-2048|ecdsa-p256 --threads 4`, 3 interleaved rounds each, Linux KVM host, load `1.62 → 1.70`, `D904`, `#404`):**

| Key type | Mode (`handshakes`, resumed) | Negotiated key exchange | Med throughput | Server CPU / handshake med (range; user / sys) |
|---|---|---|---:|---:|
| `rsa-2048` | full (`2,000`, `0`) | `X25519MLKEM768` | `1,523 / s` | **`650.0 µs`** (`645–670 µs`; `555.0 / 100.0 µs`) |
| `rsa-2048` | resumed (`5,000`, `4,996`) | `X25519` (+ 256-bit PSK) | `5,745 / s` | **`166.0 µs`** (`162–174 µs`; `80.0 / 86.0 µs`, `3.9×` reduction) |
| `ecdsa-p256` | full (`2,000`, `0`) | `X25519MLKEM768` | `4,911 / s` | `195.0 µs` (`185–195 µs`; `105.0 / 85.0 µs`) |
| `ecdsa-p256` | resumed (`5,000`, `4,996`) | `X25519` (+ 256-bit PSK) | `5,901 / s` | `162.0 µs` (`160–164 µs`; `80.0 / 82.0 µs`) |

A ping costs the server the same whatever it holds. Every held connection
sent one in turn, 200,000 to 500,000 in a run from 4 threads, and had its
answer in 72 to 84 µs at the median and 144 to 320 µs at p99. Four more
runs with 99,996 held gave 25.4 to 29.8 µs: three beside a build or
another benchmark, one in a run of the slow kind described below. A client
pings by itself only while a call waits for the server; one that is left
unused sends nothing and is closed after a minute, unless the program
calls `Client::ping` on it. A program that pings each of 100,000 unused
clients every 20 s gives the server 5,000 pings a second, a ninth of one
processor.

Held connections that said nothing cost the server the same processor time
whether there were 10,000 of them or 100,000: it used 15 to 20 ms a second
with either.

### A few busy connections beside those held

Four connections each sent requests of 4 bytes one at a time for 10 s,
first with no other connection open, then beside 99,996 held ones that
said nothing: 100,000 in all, the most one edge takes while
`ServerConfig::max_connections` is left at its default. The same server
process and the same four connections both times, and between the making
of the 99,996 and the second measurement a wait of 15 to 75 s. Each run
had the machine to itself. Latency in µs. *Note: closed-loop percentiles
exclude commands a stall would have delayed.*

| Wait | Held | Requests/s | p50 | p90 | p99 | p99.9 |
|--:|--:|--:|--:|--:|--:|--:|
| 15 s | none | 54,633 | 54.3 | 94.2 | 477.4 | 1,260.6 |
| | 99,996 | 64,634 | 53.5 | 79.0 | 189.3 | 720.9 |
| 30 s | none | 64,677 | 53.1 | 81.5 | 210.8 | 741.5 |
| | 99,996 | 67,316 | 51.7 | 76.7 | 161.5 | 677.2 |
| 45 s | none | 34,768 | 59.1 | 215.4 | 948.4 | 2,159.0 |
| | 99,996 | 54,551 | 54.8 | 99.5 | 424.1 | 1,159.9 |
| 75 s | none | 66,836 | 53.4 | 78.0 | 152.7 | 589.9 |
| | 99,996 | 55,181 | 55.0 | 87.5 | 432.1 | 1,535.2 |

The held connections took nothing from the busy ones that this measurement
can show: with none held it gave 34,768 to 66,836 requests a second, and
with 99,996 held 54,551 to 67,316. Every held connection was still open at
the end of each run and answered a ping. The spread is the measurement's
own on this machine. It has a slow kind: the run of 34,768 above had none
held and nothing else at work on the machine. What makes a run slow was
not found. Seven more pairs were taken earlier in the day, when other work
shared the machine at times. With nothing else seen at work they gave
63,333 to 73,272 with none held and 55,430 and 62,582 with 99,996 held,
and the slow kind once in each state: 40,816 with none held, 27,376 with
99,996. Beside another benchmark both states gave 47,811 to 56,637. While
all processors were busy with a build both fell alike, to 34,445 to 39,910
a second with a p99 over 1 ms: with 99,996 held, with 1,000 held and with
none.

### All connections back at once

50,000 held connections were ended at once and made again by 32 threads of
the holder, each with one request of 4 bytes answered and, over TLS, a
handshake in full. The time is from the first connection ended to the last
one back, so the server is still clearing the old ones away when the new
ones arrive. Two runs each.

| Carrier | Edge threads | All 50,000 back after | Server's processor time for each |
|---|--:|--:|--:|
| plain TCP | 1 | 3.52 and 3.59 s | 78.0 and 80.6 µs |
| plain TCP | 4 | 2.05 and 1.61 s | 133.0 and 112.0 µs |
| TLS | 1 | 10.87 and 13.15 s | 251.8 and 275.8 µs |
| TLS | 4 | 5.42 and 4.49 s | 360.8 and 304.2 µs |

With one edge thread the server's processor time over the storm was a
little more than the time that passed: the one thread was the limit, not
the holder. With four over TLS the holder's 32 threads used 5 processors
of the 12 that both ends shared, and the server 3.3. No connection was
refused: the threads are fewer than the 128 connections a listener lets
wait.

### Running it

Raise the limit on open files in the shell and start the two processes,
the server first. `A` stands for the addresses, as many as the count needs
at 20,000 a listening address: `127.14.0.1:24101,...,127.14.0.1:24108`.

```text
ulimit -n 400000
target/release/zr-bench connections --listen A --idle-timeout 3600 --stop-after 420
target/release/zr-bench connections --to A --server-pid PID --count 100000 --exchange 65536 --threads 4 --settle 5 --hold 20 --stop-after 400
```

Over TLS both are given `--cert FILE`: the server writes its certificate
there and the holder trusts it. `--edges 4` gives the server four edge
threads. The other measurements are options of the holder:

```text
--cert FILE --handshakes 20000 --threads 4               handshakes alone, in full
--cert FILE --handshakes 20000 --resume 1 --threads 4    the same, resumed
--count 99996 --busy 4 --busy-seconds 10 --pings 2 --threads 4 --settle 5 --hold 10
--count 50000 --storm 32 --threads 4 --settle 5
```

The server listens at eight addresses because one address of a machine
reaches one listening address over no more connections than it has local
ports. The native protocol closes a connection that has sent nothing for a
minute, and a connection that is only held sends nothing, so the server of
the measurement is told to wait an hour.

## Snapshot memory

What a partition's state costs in resident memory with snapshots on
(`snapshot_every` 100,000, the default) and with them off (0), the factor
docs/SIZING.md calls `f_snap` (D594, issue #467). Measured on 14 December
2026 on the Linux server of the table at the top (Linux 6.8, 12 cores,
48 GiB), which other work shared, with `zr-bench snapshot-memory` at
`35608552`, a release build, one partition on a data folder. Each line is
one run in a process of its own. The application keeps a map from an 8-byte
number to a 256-byte value, filled by one command per entry; "payload" is
264 bytes an entry. "Grew" is `VmRSS` once it stopped growing after the
fill, less `VmRSS` before the runtime started; "peak" is `VmHWM`. Every
run with snapshots on had written snapshots: two kept in each, 486 MiB in
all at 1,000,000 entries and 997 MiB at 2,000,000.

| Entries | Snapshots | Grew | Grew / payload | Peak resident |
|---|---|---|---|---|
| 1,000,000 | off | 341.5 MiB | 1.36 | 356.5 MiB |
| 1,000,000 | on | 685.4 MiB | 2.72 | 944.1 MiB |
| 2,000,000 | off | 665.9 MiB | 1.32 | 693.2 MiB |
| 2,000,000 | on | 1,336.3 MiB | 2.65 | 1,850.4 MiB |

- **With snapshots on, the state costs 2.01 times what it costs with them
  off,** at both sizes. Per million entries the cost grows by 324 MiB off
  and 651 MiB on. That is the second copy the snapshot follower keeps.
- **The peak is higher, about 2.65 times off's peak,** because the follower
  holds the encoded state while it writes a snapshot. docs/SIZING.md now
  says to leave room for that.
- **A map costs more than its payload, about 1.3 to 1.4 times:** that is the
  map and its allocations, not the engine, and an application's own layout
  sets it.

To run it:

```text
zr-bench snapshot-memory --snapshots off --entries 1000000 --value-bytes 256 --dir /path/a
zr-bench snapshot-memory --snapshots on --entries 1000000 --value-bytes 256 --dir /path/b
```

## Output

### The Mac

```text
=== memory-1: zr-bench all
zero-rs 0.2.0: 4 partitions, storage memory
closed loop: 4 threads x 64 on their way, 10000 keys
  9929243 commands in 5.00 s: 1985798/s, 0 failed
  latency µs: min 14.8  p50 112.6  p90 200.7  p99 319.5  p99.9 933.9  max 3359.4
closed loop: 1 threads x 1 on their way, 10000 keys
  1412396 commands in 5.00 s: 282475/s, 0 failed
  latency µs: min 0.2  p50 2.2  p90 2.4  p99 23.0  p99.9 60.4  max 949.9
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.00 s: 100000/s, 0 failed
  latency µs: min 0.9  p50 3.4  p90 22.5  p99 1835.0  p99.9 6946.8  max 11217.5
allocations: one caller x 64 on their way, 10000 keys
  11353098 allocations for 1089340 commands: 10.42 per command
network: 1 native clients, one command each on its way, 10000 keys
  130018 commands in 5.00 s: 26003/s, 0 failed
  latency µs: min 15.5  p50 33.8  p90 63.5  p99 94.2  p99.9 139.3  max 1600.0
network: 16 native clients, one command each on its way, 10000 keys
  497373 commands in 5.00 s: 99469/s, 0 failed
  latency µs: min 17.7  p50 135.2  p90 294.9  p99 450.6  p99.9 884.7  max 3884.8

=== memory-2: zr-bench all
zero-rs 0.2.0: 4 partitions, storage memory
closed loop: 4 threads x 64 on their way, 10000 keys
  8736450 commands in 5.06 s: 1727616/s, 0 failed
  latency µs: min 15.2  p50 120.8  p90 204.8  p99 335.9  p99.9 2424.8  max 143929.0
closed loop: 1 threads x 1 on their way, 10000 keys
  1326412 commands in 5.00 s: 265277/s, 0 failed
  latency µs: min 0.2  p50 2.0  p90 2.4  p99 23.0  p99.9 77.8  max 39269.4
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.00 s: 100000/s, 0 failed
  latency µs: min 0.9  p50 3.3  p90 9.0  p99 86.0  p99.9 442.4  max 1291.8
allocations: one caller x 64 on their way, 10000 keys
  7786227 allocations for 767957 commands: 10.14 per command
network: 1 native clients, one command each on its way, 10000 keys
  134886 commands in 5.00 s: 26977/s, 0 failed
  latency µs: min 15.9  p50 32.3  p90 61.4  p99 94.2  p99.9 147.5  max 1667.2
network: 16 native clients, one command each on its way, 10000 keys
  503459 commands in 5.00 s: 100686/s, 0 failed
  latency µs: min 19.7  p50 143.4  p90 254.0  p99 458.8  p99.9 1212.4  max 4627.6

=== full-1: zr-bench all --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  62713 commands in 5.02 s: 12502/s, 0 failed
  latency µs: min 8105.7  p50 19922.9  p90 25165.8  p99 31981.6  p99.9 44040.2  max 44904.5
closed loop: 1 threads x 1 on their way, 10000 keys
  1105 commands in 5.01 s: 221/s, 0 failed
  latency µs: min 3475.8  p50 4325.4  p90 5242.9  p99 6160.4  p99.9 14155.8  max 14203.1
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.01 s: 99703/s, 0 failed
  latency µs: min 4250.5  p50 19922.9  p90 30408.7  p99 44040.2  p99.9 71303.2  max 83220.8
allocations: one caller x 64 on their way, 10000 keys
  54400 allocations for 6002 commands: 9.06 per command
network: 1 native clients, one command each on its way, 10000 keys
  1042 commands in 5.00 s: 208/s, 0 failed
  latency µs: min 3928.2  p50 4980.7  p90 5374.0  p99 9175.0  p99.9 13369.3  max 14039.7
network: 16 native clients, one command each on its way, 10000 keys
  4505 commands in 5.02 s: 898/s, 0 failed
  latency µs: min 5154.3  p50 17825.8  p90 23593.0  p99 29884.4  p99.9 34603.0  max 38391.8

=== os-1: zr-bench all --dir DIR --sync os
zero-rs 0.2.0: 4 partitions, storage DIR, sync Os
closed loop: 4 threads x 64 on their way, 10000 keys
  4913479 commands in 5.00 s: 982569/s, 0 failed
  latency µs: min 32.8  p50 217.1  p90 344.1  p99 1376.3  p99.9 3211.3  max 6720.4
closed loop: 1 threads x 1 on their way, 10000 keys
  122426 commands in 5.00 s: 24485/s, 0 failed
  latency µs: min 0.3  p50 31.7  p90 67.6  p99 102.4  p99.9 147.5  max 1610.5
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.00 s: 99995/s, 0 failed
  latency µs: min 23.7  p50 84.0  p90 368.6  p99 2293.8  p99.9 6946.8  max 11972.0
allocations: one caller x 64 on their way, 10000 keys
  6943631 allocations for 770600 commands: 9.01 per command
network: 1 native clients, one command each on its way, 10000 keys
  83005 commands in 5.00 s: 16601/s, 0 failed
  latency µs: min 39.3  p50 50.2  p90 86.0  p99 163.8  p99.9 999.4  max 4665.5
network: 16 native clients, one command each on its way, 10000 keys
  321205 commands in 5.00 s: 64236/s, 0 failed
  latency µs: min 57.7  p50 225.3  p90 376.8  p99 606.2  p99.9 1933.3  max 18784.1

=== full-2: zr-bench all --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  60362 commands in 5.03 s: 12011/s, 0 failed
  latency µs: min 3914.1  p50 20971.5  p90 27263.0  p99 32505.9  p99.9 42866.3  max 42866.3
closed loop: 1 threads x 1 on their way, 10000 keys
  1105 commands in 5.01 s: 221/s, 0 failed
  latency µs: min 3593.1  p50 4194.3  p90 5242.9  p99 6946.8  p99.9 13107.2  max 14128.3
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.02 s: 99550/s, 0 failed
  latency µs: min 4175.3  p50 19922.9  p90 29884.4  p99 40894.5  p99.9 53477.4  max 67099.8
allocations: one caller x 64 on their way, 10000 keys
  60724 allocations for 6728 commands: 9.03 per command
network: 1 native clients, one command each on its way, 10000 keys
  1107 commands in 5.00 s: 221/s, 0 failed
  latency µs: min 3803.3  p50 4194.3  p90 5242.9  p99 5374.0  p99.9 14268.1  max 14268.1
network: 16 native clients, one command each on its way, 10000 keys
  4648 commands in 5.03 s: 925/s, 0 failed
  latency µs: min 4636.3  p50 17825.8  p90 23068.7  p99 28835.8  p99.9 37748.7  max 37824.3

=== os-2: zr-bench all --dir DIR --sync os
zero-rs 0.2.0: 4 partitions, storage DIR, sync Os
closed loop: 4 threads x 64 on their way, 10000 keys
  4825052 commands in 5.00 s: 964954/s, 0 failed
  latency µs: min 20.7  p50 213.0  p90 360.4  p99 1441.8  p99.9 3145.7  max 6565.7
closed loop: 1 threads x 1 on their way, 10000 keys
  128736 commands in 5.00 s: 25747/s, 0 failed
  latency µs: min 12.7  p50 31.2  p90 60.4  p99 96.3  p99.9 135.2  max 6573.9
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.00 s: 99999/s, 0 failed
  latency µs: min 23.5  p50 77.8  p90 196.6  p99 1376.3  p99.9 12058.6  max 24549.2
allocations: one caller x 64 on their way, 10000 keys
  7181917 allocations for 797095 commands: 9.01 per command
network: 1 native clients, one command each on its way, 10000 keys
  90033 commands in 5.00 s: 18006/s, 0 failed
  latency µs: min 39.1  p50 49.2  p90 67.6  p99 135.2  p99.9 417.8  max 2696.7
network: 16 native clients, one command each on its way, 10000 keys
  332634 commands in 5.00 s: 66523/s, 0 failed
  latency µs: min 51.6  p50 221.2  p90 360.4  p99 507.9  p99.9 1015.8  max 8727.7

=== full-partitions-1: zr-bench closed --partitions 1 --dir DIR --sync full
zero-rs 0.2.0: 1 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  133378 commands in 5.01 s: 26632/s, 0 failed
  latency µs: min 4773.7  p50 9437.2  p90 11534.3  p99 15990.8  p99.9 27787.3  max 28289.1
closed loop: 1 threads x 1 on their way, 10000 keys
  1080 commands in 5.00 s: 216/s, 0 failed
  latency µs: min 3864.3  p50 4325.4  p90 5242.9  p99 8126.5  p99.9 14417.9  max 16554.5

=== full-partitions-2: zr-bench closed --partitions 2 --dir DIR --sync full
zero-rs 0.2.0: 2 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  72034 commands in 5.02 s: 14360/s, 0 failed
  latency µs: min 5226.2  p50 17825.8  p90 19922.9  p99 25690.1  p99.9 34634.5  max 34634.5
closed loop: 1 threads x 1 on their way, 10000 keys
  1107 commands in 5.00 s: 221/s, 0 failed
  latency µs: min 3819.8  p50 4325.4  p90 5242.9  p99 6422.5  p99.9 13369.3  max 20734.9

=== full-rate-300k: zr-bench open --rate 300000 --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
open loop: 300000/s from 2 threads, 10000 keys
  1500000 commands in 5.02 s: 298633/s, 0 failed
  latency µs: min 4555.3  p50 22544.4  p90 31981.6  p99 42991.6  p99.9 53477.4  max 61648.3

=== full-rate-1m: zr-bench open --rate 1000000 --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.02 s: 995677/s, 0 failed
  latency µs: min 4872.8  p50 25165.8  p90 34603.0  p99 48234.5  p99.9 67108.9  max 80082.9

=== memory-rate-1m: zr-bench open --rate 1000000
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999977/s, 0 failed
  latency µs: min 0.9  p50 30.7  p90 102.4  p99 483.3  p99.9 1114.1  max 2513.0

=== memory-rate-1m-1sender: zr-bench open --rate 1000000 --senders 1
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.00 s: 999993/s, 0 failed
  latency µs: min 0.9  p50 18.9  p90 127.0  p99 1671.2  p99.9 6684.7  max 12234.5

=== network-edges-4: zr-bench network --edges 4 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
network: 1 native clients, one command each on its way, 10000 keys
  138687 commands in 5.00 s: 27737/s, 0 failed
  latency µs: min 16.1  p50 31.7  p90 59.4  p99 86.0  p99.9 116.7  max 1673.2
network: 16 native clients, one command each on its way, 10000 keys
  595688 commands in 5.00 s: 119131/s, 0 failed
  latency µs: min 17.6  p50 114.7  p90 241.7  p99 385.0  p99.9 819.2  max 9014.8

=== h3-edges-1: zr-bench h3 --edges 1 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
h3: 1 HTTP/3 clients, one request each on its way, 10000 keys
  106261 commands in 5.00 s: 21252/s, 0 failed
  latency µs: min 26.5  p50 43.0  p90 69.6  p99 90.1  p99.9 143.4  max 952.0
h3: 16 HTTP/3 clients, one request each on its way, 10000 keys
  355822 commands in 5.00 s: 71157/s, 0 failed
  latency µs: min 30.5  p50 204.8  p90 335.9  p99 507.9  p99.9 753.7  max 2220.0

=== h3-edges-4: zr-bench h3 --edges 4 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
h3: 1 HTTP/3 clients, one request each on its way, 10000 keys
  106863 commands in 5.00 s: 21372/s, 0 failed
  latency µs: min 26.4  p50 43.0  p90 69.6  p99 94.2  p99.9 139.3  max 718.6
h3: 16 HTTP/3 clients, one request each on its way, 10000 keys
  343179 commands in 5.00 s: 68630/s, 0 failed
  latency µs: min 30.6  p50 204.8  p90 360.4  p99 557.1  p99.9 1146.9  max 3062.5
finished 2026-11-30 13:57:13 UTC
```

### The Linux server

```text
=== memory-1: zr-bench all
zero-rs 0.2.0: 4 partitions, storage memory
closed loop: 4 threads x 64 on their way, 10000 keys
  7451506 commands in 5.00 s: 1490014/s, 0 failed
  latency µs: min 27.1  p50 135.2  p90 188.4  p99 983.0  p99.9 5767.2  max 10311.5
closed loop: 1 threads x 1 on their way, 10000 keys
  923948 commands in 5.00 s: 184787/s, 0 failed
  latency µs: min 0.1  p50 1.8  p90 3.3  p99 22.5  p99.9 147.5  max 5975.2
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.00 s: 100000/s, 0 failed
  latency µs: min 0.8  p50 3.3  p90 5.1  p99 524.3  p99.9 4587.5  max 6140.2
allocations: one caller x 64 on their way, 10000 keys
  12224891 allocations for 1464152 commands: 8.35 per command
network: 1 native clients, one command each on its way, 10000 keys
  60753 commands in 5.00 s: 12147/s, 0 failed
  latency µs: min 28.8  p50 55.3  p90 127.0  p99 557.1  p99.9 1114.1  max 4840.2
network: 16 native clients, one command each on its way, 10000 keys
  291254 commands in 5.00 s: 58243/s, 0 failed
  latency µs: min 29.6  p50 229.4  p90 376.8  p99 1179.6  p99.9 3407.9  max 11359.4

=== memory-2: zr-bench all
zero-rs 0.2.0: 4 partitions, storage memory
closed loop: 4 threads x 64 on their way, 10000 keys
  9726656 commands in 5.00 s: 1945198/s, 0 failed
  latency µs: min 24.5  p50 112.6  p90 147.5  p99 352.3  p99.9 4980.7  max 10782.1
closed loop: 1 threads x 1 on their way, 10000 keys
  1234970 commands in 5.00 s: 246989/s, 0 failed
  latency µs: min 0.1  p50 1.3  p90 2.8  p99 20.5  p99.9 38.9  max 6456.0
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.00 s: 100000/s, 0 failed
  latency µs: min 0.8  p50 3.3  p90 5.2  p99 950.3  p99.9 4980.7  max 6307.5
allocations: one caller x 64 on their way, 10000 keys
  9566170 allocations for 1134561 commands: 8.43 per command
network: 1 native clients, one command each on its way, 10000 keys
  85956 commands in 5.00 s: 17191/s, 0 failed
  latency µs: min 28.4  p50 48.1  p90 84.0  p99 196.6  p99.9 753.7  max 5409.0
network: 16 native clients, one command each on its way, 10000 keys
  379462 commands in 5.00 s: 75881/s, 0 failed
  latency µs: min 29.9  p50 200.7  p90 258.0  p99 368.6  p99.9 1310.7  max 5516.2

=== full-1: zr-bench all --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  3768686 commands in 5.00 s: 753612/s, 0 failed
  latency µs: min 55.3  p50 294.9  p90 450.6  p99 1278.0  p99.9 3407.9  max 11115.4
closed loop: 1 threads x 1 on their way, 10000 keys
  23065 commands in 5.00 s: 4613/s, 0 failed
  latency µs: min 75.5  p50 188.4  p90 311.3  p99 688.1  p99.9 2621.4  max 7100.7
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.00 s: 99993/s, 0 failed
  latency µs: min 71.6  p50 229.4  p90 622.6  p99 2818.0  p99.9 9961.5  max 16505.5
allocations: one caller x 64 on their way, 10000 keys
  3182743 allocations for 454758 commands: 7.00 per command
network: 1 native clients, one command each on its way, 10000 keys
  18713 commands in 5.00 s: 3742/s, 0 failed
  latency µs: min 113.2  p50 258.0  p90 368.6  p99 540.7  p99.9 1146.9  max 7269.3
network: 16 native clients, one command each on its way, 10000 keys
  165038 commands in 5.00 s: 32996/s, 0 failed
  latency µs: min 108.1  p50 311.3  p90 1409.0  p99 1966.1  p99.9 2818.0  max 10071.9

=== os-1: zr-bench all --dir DIR --sync os
zero-rs 0.2.0: 4 partitions, storage DIR, sync Os
closed loop: 4 threads x 64 on their way, 10000 keys
  826737 commands in 5.00 s: 165270/s, 0 failed
  latency µs: min 152.7  p50 1507.3  p90 2228.2  p99 3276.8  p99.9 6029.3  max 14240.3
closed loop: 1 threads x 1 on their way, 10000 keys
  23175 commands in 5.00 s: 4635/s, 0 failed
  latency µs: min 76.0  p50 196.6  p90 303.1  p99 540.7  p99.9 1507.3  max 3899.4
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.00 s: 99963/s, 0 failed
  latency µs: min 69.7  p50 933.9  p90 1572.9  p99 3604.5  p99.9 10485.8  max 20413.9
allocations: one caller x 64 on their way, 10000 keys
  617747 allocations for 88262 commands: 7.00 per command
network: 1 native clients, one command each on its way, 10000 keys
  14211 commands in 5.00 s: 2842/s, 0 failed
  latency µs: min 120.1  p50 319.5  p90 507.9  p99 1114.1  p99.9 2621.4  max 12314.2
network: 16 native clients, one command each on its way, 10000 keys
  96884 commands in 5.00 s: 19369/s, 0 failed
  latency µs: min 138.6  p50 639.0  p90 1638.4  p99 2949.1  p99.9 4849.7  max 9850.7

=== full-2: zr-bench all --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  837874 commands in 5.00 s: 167520/s, 0 failed
  latency µs: min 105.8  p50 1540.1  p90 2031.6  p99 2818.0  p99.9 6160.4  max 10354.4
closed loop: 1 threads x 1 on their way, 10000 keys
  23713 commands in 5.00 s: 4742/s, 0 failed
  latency µs: min 83.0  p50 192.5  p90 294.9  p99 516.1  p99.9 1376.3  max 4131.7
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.00 s: 99985/s, 0 failed
  latency µs: min 82.8  p50 983.0  p90 1736.7  p99 3276.8  p99.9 5898.2  max 9223.8
allocations: one caller x 64 on their way, 10000 keys
  615274 allocations for 87884 commands: 7.00 per command
network: 1 native clients, one command each on its way, 10000 keys
  14009 commands in 5.00 s: 2802/s, 0 failed
  latency µs: min 120.8  p50 327.7  p90 483.3  p99 1081.3  p99.9 3538.9  max 10619.3
network: 16 native clients, one command each on its way, 10000 keys
  98235 commands in 5.00 s: 19642/s, 0 failed
  latency µs: min 120.5  p50 639.0  p90 1605.6  p99 2490.4  p99.9 5242.9  max 15551.5

=== os-2: zr-bench all --dir DIR --sync os
zero-rs 0.2.0: 4 partitions, storage DIR, sync Os
closed loop: 4 threads x 64 on their way, 10000 keys
  866822 commands in 5.00 s: 173197/s, 0 failed
  latency µs: min 83.4  p50 1441.8  p90 2228.2  p99 4194.3  p99.9 11010.0  max 14694.5
closed loop: 1 threads x 1 on their way, 10000 keys
  16660 commands in 5.00 s: 3332/s, 0 failed
  latency µs: min 84.2  p50 237.6  p90 491.5  p99 1179.6  p99.9 2555.9  max 9482.5
open loop: 100000/s from 2 threads, 10000 keys
  500000 commands in 5.00 s: 99954/s, 0 failed
  latency µs: min 71.4  p50 884.7  p90 1540.1  p99 3080.2  p99.9 9699.3  max 12625.4
allocations: one caller x 64 on their way, 10000 keys
  612866 allocations for 87560 commands: 7.00 per command
network: 1 native clients, one command each on its way, 10000 keys
  14266 commands in 5.00 s: 2853/s, 0 failed
  latency µs: min 115.2  p50 327.7  p90 491.5  p99 999.4  p99.9 2490.4  max 8932.5
network: 16 native clients, one command each on its way, 10000 keys
  96677 commands in 5.00 s: 19328/s, 0 failed
  latency µs: min 125.5  p50 606.2  p90 1671.2  p99 2555.9  p99.9 7864.3  max 16917.5

=== full-partitions-1: zr-bench closed --partitions 1 --dir DIR --sync full
zero-rs 0.2.0: 1 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  4074255 commands in 5.00 s: 814774/s, 0 failed
  latency µs: min 144.6  p50 286.7  p90 426.0  p99 835.6  p99.9 2818.0  max 6404.9
closed loop: 1 threads x 1 on their way, 10000 keys
  29763 commands in 5.00 s: 5952/s, 0 failed
  latency µs: min 72.1  p50 135.2  p90 233.5  p99 1179.6  p99.9 1409.0  max 6691.9

=== full-partitions-2: zr-bench closed --partitions 2 --dir DIR --sync full
zero-rs 0.2.0: 2 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  2232892 commands in 5.00 s: 446504/s, 0 failed
  latency µs: min 108.7  p50 376.8  p90 1376.3  p99 2424.8  p99.9 4456.4  max 12308.8
closed loop: 1 threads x 1 on their way, 10000 keys
  29961 commands in 5.00 s: 5992/s, 0 failed
  latency µs: min 76.3  p50 147.5  p90 233.5  p99 393.2  p99.9 1278.0  max 5302.7

=== full-rate-300k: zr-bench open --rate 300000 --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
open loop: 300000/s from 2 threads, 10000 keys
  1500000 commands in 5.00 s: 299912/s, 0 failed
  latency µs: min 95.5  p50 1048.6  p90 1769.5  p99 3473.4  p99.9 7077.9  max 10989.5

=== full-rate-1m: zr-bench open --rate 1000000 --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999574/s, 0 failed
  latency µs: min 95.8  p50 1146.9  p90 1802.2  p99 3932.2  p99.9 9961.5  max 14839.6

=== memory-rate-1m: zr-bench open --rate 1000000
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999992/s, 2426 failed (Overloaded 2426)
  latency µs: min 0.4  p50 254.0  p90 20447.2  p99 55574.5  p99.9 77594.6  max 96088.1

=== memory-rate-1m-1sender: zr-bench open --rate 1000000 --senders 1
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s, 10000 keys
  5000000 commands in 6.96 s: 718261/s, 2691 failed (Overloaded 2691)
  latency µs: min 1.3  p50 989855.7  p90 2550136.8  p99 3019898.9  p99.9 3087007.7  max 3094350.1

=== network-edges-4: zr-bench network --edges 4 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
network: 1 native clients, one command each on its way, 10000 keys
  90984 commands in 5.00 s: 18196/s, 0 failed
  latency µs: min 28.0  p50 46.1  p90 79.9  p99 172.0  p99.9 655.4  max 4928.2
network: 16 native clients, one command each on its way, 10000 keys
  793689 commands in 5.00 s: 158721/s, 0 failed
  latency µs: min 21.6  p50 81.9  p90 143.4  p99 466.9  p99.9 2162.7  max 19048.9

=== h3-edges-1: zr-bench h3 --edges 1 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
h3: 1 HTTP/3 clients, one request each on its way, 10000 keys
  77451 commands in 5.00 s: 15489/s, 0 failed
  latency µs: min 31.4  p50 54.3  p90 94.2  p99 200.7  p99.9 639.0  max 5652.9
h3: 16 HTTP/3 clients, one request each on its way, 10000 keys
  285477 commands in 5.00 s: 57082/s, 0 failed
  latency µs: min 36.3  p50 270.3  p90 360.4  p99 589.8  p99.9 1736.7  max 8657.5

=== h3-edges-4: zr-bench h3 --edges 4 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
h3: 1 HTTP/3 clients, one request each on its way, 10000 keys
  74677 commands in 5.00 s: 14935/s, 0 failed
  latency µs: min 31.5  p50 56.3  p90 100.4  p99 196.6  p99.9 540.7  max 4588.9
h3: 16 HTTP/3 clients, one request each on its way, 10000 keys
  754202 commands in 5.00 s: 150785/s, 0 failed
  latency µs: min 25.9  p50 90.1  p90 151.6  p99 368.6  p99.9 1933.3  max 11677.3
```

### The Mac: runs repeated after the set

Run after the set with the same binary, one after another: the open loop at
1,000,000/s in memory from one sending thread and from two, in turn, then
sixteen network clients against one edge thread and against four, in turn.

```text
=== again-memory-1m-senders-1-1: zr-bench open --rate 1000000 --senders 1
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.00 s: 999979/s, 0 failed
  latency µs: min 0.9  p50 18.4  p90 122.9  p99 499.7  p99.9 1179.6  max 3617.4

=== again-memory-1m-senders-2-1: zr-bench open --rate 1000000
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999990/s, 0 failed
  latency µs: min 0.9  p50 33.8  p90 155.6  p99 1212.4  p99.9 8912.9  max 17009.4

=== again-memory-1m-senders-1-2: zr-bench open --rate 1000000 --senders 1
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.00 s: 999995/s, 2611 failed (Overloaded 2611)
  latency µs: min 0.8  p50 42.0  p90 115343.4  p99 318767.1  p99.9 343932.9  max 354201.6

=== again-memory-1m-senders-2-2: zr-bench open --rate 1000000
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999991/s, 0 failed
  latency µs: min 0.8  p50 30.2  p90 104.4  p99 483.3  p99.9 2621.4  max 8417.3

=== again-memory-1m-senders-1-3: zr-bench open --rate 1000000 --senders 1
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.00 s: 999976/s, 0 failed
  latency µs: min 0.8  p50 16.9  p90 112.6  p99 434.2  p99.9 835.6  max 2317.8

=== again-memory-1m-senders-2-3: zr-bench open --rate 1000000
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999986/s, 0 failed
  latency µs: min 0.9  p50 35.8  p90 159.7  p99 5111.8  p99.9 13369.3  max 21084.7

=== again-network-edges-1-1: zr-bench network --edges 1 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
network: 1 native clients, one command each on its way, 10000 keys
  136413 commands in 5.00 s: 27282/s, 0 failed
  latency µs: min 16.1  p50 32.3  p90 60.4  p99 88.1  p99.9 127.0  max 770.2
network: 16 native clients, one command each on its way, 10000 keys
  537670 commands in 5.00 s: 107524/s, 0 failed
  latency µs: min 17.6  p50 131.1  p90 254.0  p99 401.4  p99.9 606.2  max 2594.4

=== again-network-edges-4-1: zr-bench network --edges 4 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
network: 1 native clients, one command each on its way, 10000 keys
  137940 commands in 5.00 s: 27588/s, 0 failed
  latency µs: min 16.1  p50 32.3  p90 59.4  p99 86.0  p99.9 114.7  max 789.5
network: 16 native clients, one command each on its way, 10000 keys
  563351 commands in 5.00 s: 112664/s, 0 failed
  latency µs: min 16.9  p50 106.5  p90 254.0  p99 540.7  p99.9 1540.1  max 19406.3

=== again-network-edges-1-2: zr-bench network --edges 1 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
network: 1 native clients, one command each on its way, 10000 keys
  121508 commands in 5.00 s: 24301/s, 0 failed
  latency µs: min 16.0  p50 33.8  p90 65.5  p99 120.8  p99.9 450.6  max 36695.7
network: 16 native clients, one command each on its way, 10000 keys
  447078 commands in 5.00 s: 89411/s, 0 failed
  latency µs: min 17.0  p50 139.3  p90 311.3  p99 688.1  p99.9 2883.6  max 23209.5

=== again-network-edges-4-2: zr-bench network --edges 4 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
network: 1 native clients, one command each on its way, 10000 keys
  61743 commands in 5.00 s: 12348/s, 0 failed
  latency µs: min 17.0  p50 55.3  p90 124.9  p99 450.6  p99.9 2621.4  max 29655.8
network: 16 native clients, one command each on its way, 10000 keys
  492574 commands in 5.00 s: 98504/s, 0 failed
  latency µs: min 17.7  p50 120.8  p90 278.5  p99 802.8  p99.9 3145.7  max 85627.5
finished 2026-11-30 13:59:25 UTC
```

### The Linux server: runs repeated after the set

Run after the set in the same job with the same binary, one after another:
the open loop at 1,000,000/s in memory from one sending thread and from
two, in turn, then twice with a durable log, each run in a new directory.

```text
=== again-memory-1m-senders-1-1: zr-bench open --rate 1000000 --senders 1
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.50 s: 909229/s, 0 failed
  latency µs: min 0.9  p50 369098.8  p90 822083.6  p99 1056964.6  p99.9 1140850.7  max 1149659.8

=== again-memory-1m-senders-2-1: zr-bench open --rate 1000000
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999998/s, 0 failed
  latency µs: min 0.7  p50 17.4  p90 1703.9  p99 6553.6  p99.9 11010.0  max 15774.8

=== again-memory-1m-senders-1-2: zr-bench open --rate 1000000 --senders 1
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s, 10000 keys
  5000000 commands in 6.89 s: 725253/s, 0 failed
  latency µs: min 424.6  p50 1778384.9  p90 2550136.8  p99 2885681.2  p99.9 2976575.5  max 2976575.5

=== again-memory-1m-senders-2-2: zr-bench open --rate 1000000
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999999/s, 0 failed
  latency µs: min 0.7  p50 12.8  p90 1146.9  p99 5767.2  p99.9 10747.9  max 14845.3

=== again-memory-1m-senders-1-3: zr-bench open --rate 1000000 --senders 1
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.57 s: 897491/s, 0 failed
  latency µs: min 0.7  p50 10223.6  p90 452984.8  p99 805306.4  p99.9 855638.0  max 874333.2

=== again-memory-1m-senders-2-3: zr-bench open --rate 1000000
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999991/s, 0 failed
  latency µs: min 0.8  p50 17.4  p90 1310.7  p99 6029.3  p99.9 9175.0  max 12300.0

=== again-full-1m-1: zr-bench open --rate 1000000 --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999915/s, 0 failed
  latency µs: min 84.8  p50 426.0  p90 2293.8  p99 15728.6  p99.9 24641.5  max 35280.7

=== again-full-1m-2: zr-bench open --rate 1000000 --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
open loop: 1000000/s from 2 threads, 10000 keys
  5000000 commands in 5.00 s: 999966/s, 0 failed
  latency µs: min 85.4  p50 241.7  p90 499.7  p99 2621.4  p99.9 6291.5  max 16670.2
finished 2026-11-30 13:56:42 UTC
```
