# Benchmarks

Measured on 30 November 2026 with a release build of commit `a95fd7d`, on
two machines: natively on a Mac, not in a container, and on a Linux server.
The section [Since 0.2.0](#since-020) gives the figures of the work since
that release, measured on 1 December 2026; the rest of this document
gives 0.2.0's, which were not measured again. The section [0.3.0](#030)
says which of 0.3.0's figures were measured, and where the others will be.

Raw output: `bench/results/0.2.0/mac.txt`, `bench/results/0.2.0/linux.txt`.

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

Measured on **24 December 2026** on the **shared Linux 6.8 KVM guest (12 vCPU,
47 GiB RAM, ext4 on QEMU virtual SSD with write-back cache, not power-loss
safe; `ulimit -n 1048576`, `ZR_BENCH_STORE=segments`, commit `bceef336`)**. Host
one-minute load averages ranged from `2.07` to `13.74` across the suite. As on
earlier shared-VPS runs, `fdatasync` on a virtual disk with a write-back cache
is not power-loss safe. Open-loop rows measure latency from each command's
scheduled `due` time (accepted-only percentiles; rows with refused replies are
marked `[not comparable]`).

### Blob name-list sync (`zr-bench blob-sync`, `#254`, D800)

Raw output: `bench/results/0.4.1/open-loop-blob-sync.txt` (1-min load `2.29 → 2.07`).

| blobs | wall time | ns/blob | `List` pages | `Dir::list()` calls (shard / root) | `whole` |
|--:|--:|--:|--:|---|---|
| `1,000,000` | `1,381.323 ms` | `1,381.3` | `7,811` | `256` (`256` / `0`) | `true` |
| `10,000,000` | `14,431.424 ms` | `1,443.1` | `78,123` | `256` (`256` / `0`) | `true` |

The per-blob cost ratio over a `10×` scale increase is `1.04×`, confirming
linear `O(N)` scaling with constant `256` shard `Dir::list()` calls and `0`
root listings.

### Native network (`memory`, 4 partitions, 10,000 keys, 5 s)

Raw output: `bench/results/0.4.1/open-loop-network.txt` (1-min load `2.07 → 8.15`).

*Closed-loop reference — note: closed-loop percentiles exclude commands a stall
would have delayed:*

| clients / shape | cmds | rate | failed | p50 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| `1 client, d1` | `97,072` | `19,414/s` | `0` | `44.0 µs` | `92.2 µs` | `1.31 ms` | `5.07 ms` |
| `16 clients, d1` | `440,374` | `88,066/s` | `0` | `98.3 µs` | `3.80 ms` | `4.59 ms` | `8.55 ms` |
| `1 client, d64b64` | `1,811,136` | `362,083/s` | `0` | `110.6 µs` | `254.0 µs` | `4.33 ms` | `8.32 ms` |
| `16 clients, d64b64` | `7,217,600` | `1,442,360/s` | `0` | `335.9 µs` | `4.72 ms` | `6.03 ms` | `10.40 ms` |

*Open-loop `--clients 16` (`16 clients` phase; latency from due time; `0`
unanswered, `0` unsent):*

Raw output: `bench/results/0.4.1/open-loop-network.txt`.

| target rate / shape | cmds | rate | failed | p50 | p99 | p99.9 | max | 1-client phase |
|---|--:|--:|--:|--:|--:|--:|--:|---|
| `1,500/s` (d1) | `7,500` | `1,500/s` | `0` | `79.9 µs` | `557.1 µs` | `4.06 ms` | `4.46 ms` | `1,500/s`, p50 `59.4 µs`, p99 `966.7 µs`, p99.9 `3.80 ms` |
| `3,000/s` (d1) | `15,000` | `3,000/s` | `0` | `71.7 µs` | `5.50 ms` | `9.70 ms` | `16.00 ms` | `3,000/s`, p50 `61.4 µs`, p99 `1.38 ms`, p99.9 `4.13 ms` |
| `4,500/s` (d1) | `22,500` | `4,500/s` | `0` | `62.5 µs` | `6.68 ms` | `11.80 ms` | `14.10 ms` | `4,500/s`, p50 `60.4 µs`, p99 `2.23 ms`, p99.9 `4.19 ms` |
| `25,000/s` (b64) | `125,000` | `24,996/s` | `0` | `1.08 ms` | `9.96 ms` | `14.42 ms` | `23.11 ms` | `25,000/s`, p50 `54.3 µs`, p99 `3.74 ms`, p99.9 `4.46 ms` |
| `50,000/s` (b64) | `250,000` | `49,983/s` | `0` | `1.70 ms` | `12.58 ms` | `17.83 ms` | `23.63 ms` | `49,999/s`, p50 `54.3 µs`, p99 `4.06 ms`, p99.9 `5.11 ms` |
| `70,000/s` (b64) | `350,000` | `69,914/s` | `0` | `1.77 ms` | `19.40 ms` | `26.21 ms` | `35.97 ms` | `70,000/s`, p50 `54.3 µs`, p99 `4.33 ms`, p99.9 `5.64 ms` |

### HTTP/3 (`memory`, 4 partitions, 10,000 keys, 5 s)

Raw output: `bench/results/0.4.1/open-loop-h3.txt` (1-min load `8.15 → 3.95`).

*Closed-loop reference — note: closed-loop percentiles exclude commands a stall
would have delayed:*

| clients | cmds | rate | failed | p50 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| `1 client` | `78,068` | `15,613/s` | `0` | `57.3 µs` | `116.7 µs` | `1.08 ms` | `5.00 ms` |
| `16 clients` | `430,641` | `86,088/s` | `0` | `106.5 µs` | `3.80 ms` | `4.59 ms` | `9.37 ms` |

*Open-loop (`16 clients` phase; latency from due time; `0` failed, `0`
unanswered, `0` unsent):*

Raw output: `bench/results/0.4.1/open-loop-h3.txt`.

| target rate | cmds | rate | p50 | p99 | p99.9 | max | 1-client phase |
|---|--:|--:|--:|--:|--:|--:|---|
| `300/s` | `1,500` | `300/s` | `167.9 µs` | `426.0 µs` | `2.10 ms` | `3.19 ms` | p50 `122.9 µs`, p99 `409.6 µs`, p99.9 `1.57 ms` |
| `600/s` | `3,000` | `600/s` | `143.4 µs` | `393.2 µs` | `2.69 ms` | `4.37 ms` | p50 `116.7 µs`, p99 `557.1 µs`, p99.9 `4.06 ms` |
| `900/s` | `4,500` | `900/s` | `143.4 µs` | `483.3 µs` | `4.33 ms` | `4.61 ms` | p50 `110.6 µs`, p99 `704.5 µs`, p99.9 `4.46 ms` |

### 3-node in-process replication group (`zr-bench cluster`, `ZR_BENCH_STORE=segments`, 4 partitions, plain TCP peer links, 10,000 keys, 5 s)

Raw output: `bench/results/0.4.1/open-loop-cluster.txt` (1-min load `3.95 → 13.74`).
Open-loop uses 2 sender threads. For `--sync full`, `fdatasync` /
write-and-sync ran on `io_uring` against the virtual disk with write-back
cache (not power-loss safe).

*Closed-loop reference — note: closed-loop percentiles exclude commands a stall
would have delayed:*

| mode | shape | rate | p50 | p99 | p99.9 |
|---|---|--:|--:|--:|--:|
| default (no `--sync full`) | `16 × 1,024` | `2,903,827/s` | `5.37 ms` | `11.27 ms` | `15.99 ms` |
| default (no `--sync full`) | `1 × 1` | `3,537/s` | `155.6 µs` | `1.11 ms` | `1.74 ms` |
| `--sync full` (`io_uring`) | `16 × 1,024` | `1,852,010/s` | `8.26 ms` | `18.35 ms` | `33.03 ms` |
| `--sync full` (`io_uring`) | `1 × 1` | `1,420/s` | `606.2 µs` | `1.83 ms` | `2.69 ms` |

*Open-loop (latency from due time; `0` failed, `0` unanswered, `0` unsent):*

Raw output: `bench/results/0.4.1/open-loop-cluster.txt`.

| mode | target rate | cmds / acked | rate | failed / refused | p50 | p99 | p99.9 | max |
|---|--:|--:|--:|---|--:|--:|--:|--:|
| default | `100,000/s` | `500,000` | `99,928/s` | `0` | `1.08 ms` | `5.11 ms` | `7.60 ms` | `12.17 ms` |
| default | `200,000/s` | `1,000,000` | `199,953/s` | `0` | `999.4 µs` | `5.11 ms` | `14.68 ms` | `23.49 ms` |
| default | `320,000/s` | `1,600,000` | `319,863/s` | `0` | `1.05 ms` | `6.55 ms` | `16.78 ms` | `33.96 ms` |
| `--sync full` | `80,000/s` | `400,000` | `79,932/s` | `0` | `3.08 ms` | `11.27 ms` | `18.35 ms` | `26.67 ms` |
| `--sync full` | `160,000/s` | `800,000` | `159,928/s` | `0` | `3.01 ms` | `11.01 ms` | `29.88 ms` | `37.86 ms` |
| `--sync full` | `240,000/s` | `1,200,000` | `239,866/s` | `0` | `3.28 ms` | `15.20 ms` | `39.85 ms` | `54.29 ms` |

### 3-node separate-process group (`zr-bench drive`, 3 `zr-bench node` processes, `ZR_BENCH_STORE=segments`, `--sync full`, 4 partitions, 16 threads, 10,000 keys, 5 s)

Raw output: `bench/results/0.4.1/open-loop-drive.txt` (1-min load `13.74 → 7.21`;
`fdatasync` on virtual disk with write-back cache, not power-loss safe).

*Closed-loop reference — note: closed-loop percentiles exclude commands a stall
would have delayed:*

| shape | cmds | rate | failed | p50 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| `16 × 256` | `2,587,353` | `516,791/s` | `0` | `7.34 ms` | `26.74 ms` | `33.55 ms` | `34.61 ms` |
| `1 × 1` | `4,562` | `912/s` | `0` | `1.05 ms` | `2.03 ms` | `2.69 ms` | `2.93 ms` |

*Open-loop (latency from due time; `0` failed, `0` unanswered, `0` unsent):*

Raw output: `bench/results/0.4.1/open-loop-drive.txt`.

| target rate | cmds | rate | p50 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|
| `20,000/s` | `100,000` | `19,931/s` | `15.73 ms` | `45.09 ms` | `61.87 ms` | `76.16 ms` |
| `40,000/s` | `200,000` | `39,798/s` | `17.83 ms` | `62.91 ms` | `92.27 ms` | `115.03 ms` |
| `60,000/s` | `300,000` | `59,024/s` | `20.97 ms` | `754.97 ms` | `889.19 ms` | `922.52 ms` |

### 3-node quorum compare writer (`zr-bench compare --level quorum`, 1 partition, 1 writer key, 100 B payload, `sync=full` on `io_uring`, `batches` store, 5 s after 1 s warm-up, grace 10 s)

Raw output: `bench/results/0.4.1/open-loop-compare.txt` (1-min load `7.21 → 7.22`).
Note: `compare` used the `batches` store path (plain disk-thread calls on the
virtual disk with write-back cache, not power-loss safe). Latency is measured
from scheduled due time.

| target rate | acked | refused | unanswered | unsent | `behind_max` | p50 | p99 | p99.9 | max |
|---|--:|---|--:|--:|--:|--:|--:|--:|--:|
| `15,000/s` | `75,000` | `0` | `0` | `0` | `1.32 ms` | `1.41 ms` | `3.74 ms` | `19.92 ms` | `22.94 ms` |
| `30,000/s` | `150,000` | `0` | `0` | `0` | `63.6 µs` | `1.51 ms` | `3.60 ms` | `18.35 ms` | `23.28 ms` |
| `45,000/s` | `225,000` | `0` | `0` | `0` | `358.9 µs` | `1.38 ms` | `23.59 ms` | `69.21 ms` | `72.35 ms` |

### Blob placement-key pin log (`zr-bench blob-pins`, 0.4.1, D813, #211)

Raw output: `bench/results/0.4.1/open-loop-blob-pins.txt` (1-min load `7.22`).
Release build on Linux (in-memory root overlay with 256 synthetic read-only
shards, `count=1,000,000` pins under distinct 24-byte placement keys,
`batch=1,024`, 4 windows; `fdatasync` / `fsync` counts recorded via the root
overlay):

| window | end pin | elapsed | pins/s | ns/pin | bytes/pin | writes/step | syncs/step |
|---|--:|--:|--:|--:|--:|--:|--:|
| 1/4 | `250,000` | `193.060 ms` | `1,294,934/s` | `772.2` | `72.02` | `1.00` | `1.00` |
| 2/4 | `500,000` | `219.927 ms` | `1,136,743/s` | `879.7` | `72.01` | `1.00` | `1.00` |
| 3/4 | `750,000` | `192.262 ms` | `1,300,311/s` | `769.0` | `72.01` | `1.00` | `1.00` |
| 4/4 | `1,000,000` | `292.701 ms` | `854,114/s` | `1,170.8` | `72.01` | `1.00` | `1.00` |
| total | `1,000,000` | `897.956 ms` | `1,113,641/s` | `898.0` | `72.01` | `980` writes | `980` syncs |

- `last_vs_first_bytes_ratio=0.9998`, `pin_creates=1`, `pin_renames=1`, and
  `dir_syncs=1` across all `1,000,000` pins (replacing `O(N)` full `pins-<p>.bin`
  rewrites with two syncs per placement-key group).

### Structured operational `EventSink` command-path check (0.4.1, D810, #269)

Raw output: `bench/results/0.4.1/open-loop-blob-pins.txt`.
`EventSink` has zero call sites on the hot command, query, publish, or
TCP/QUIC read/write paths (cold transition branches check a single `Option`
field). On the Linux KVM host (1-min load `7.22 → 6.27`), `zr-bench closed
--partitions 4 --threads 4 --depth 64` ran cleanly in memory (`1,427,720/s` in
`3.00 s` and `1,404,464/s` in `2.00 s`, `0` failed; `1 × 1` `92,927/s` and
`100,410/s`); a quiet-host A/B run remains to be recorded alongside the next
full release baseline.

## 0.3.0

All 0.3.0 measurements below were re-run and archived on **24 December 2026
(UTC)** on the **shared Linux KVM build server backed by an SSD-backed virtual
disk (`QEMU HARDDISK`, ext4) — not dedicated reference hardware**. Other work
shared the host throughout the batches, with one-minute load averages between
`0.35` and `17.04` (`ulimit -n 1048576`, `RLIMIT_MEMLOCK` capped at
`6,166,320 KiB`, so `lock_memory` was refused), and a virtual disk in place of
a dedicated NVMe drive.

Read the tables in two categories:

- **Counts and resident memory** (allocations per command, per-connection
  resident memory, segment write/directory-sync/listing counters, ext4
  journal commit counts, direct-send hit rates, and queue caps) do not depend
  on host speed and hold as reported.
- **Throughputs, latencies, and processor timings** reflect shared-host
  variance and virtual-disk write-back caching; they are recorded here for
  transparency alongside their batch load averages, with every spread and
  caveat flagged explicitly, and do **not** replace quiet reference-hardware
  figures in [Since 0.2.0](#since-020). Dedicated-hardware and uninstrumented
  items are listed at the end of this section.

Raw output: `bench/results/0.3.0/header.txt`.

| | Shared Linux KVM build server (not reference hardware) |
|---|---|
| Machine | AMD EPYC (family 23, model 1), 12 virtual CPUs of a KVM guest, one thread a core, 8 MiB L3, 47 GiB, no swap |
| System | Linux `6.8.0-151-generic`, `QEMU HARDDISK` 400G (`ROTA=0`, KVM virtual disk with write-back cache; `--sync full` uses `fdatasync` and `--sync os` uses `fsync`, host cache flush and power-loss durability unknown), ext4 (`rw,relatime,discard,errors=remount-ro,commit=30`) |
| Limits | `ulimit -n 1048576` (`524288` tested once in `link-shm-ulimit-check`), `RLIMIT_MEMLOCK = 6,166,320 KiB` (`lock_memory` refused) |
| Build | Rust 1.100.0, release profile (`opt-level = 3`, thin LTO, one codegen unit) |
| Commits | 0.3.0 tip `d7934849`, against 0.2.0 (`975ab37`), an earlier 0.3.0 replication baseline (`d8022b2f`, before direct peer sends and reader wake coalescing), and `0.4.1` `bceef336` for accepted-only `open 1,000,000/s` |

Each batch ran one command at a time, using a new empty directory for every
durable run (removed afterwards) and alternating build/arm order across rounds
in every A/B comparison. The sanitized raw output of every batch is archived
under `bench/results/0.3.0/*.txt`.

Raw output: `bench/results/0.3.0/header.txt`.

| batch file | commits | UTC window (24 Dec 2026) | 1-min load, start → end (min..max) | scope |
|---|---|---|---|---|
| `allocs.txt` | `d7934849` | 03:37:18–03:37:37 | `5.83` → `5.77` (`5.57–5.83`) | 2 rounds each single-node `allocs` (mem, `full`, `os`), `group_allocs`, `batch_allocs` |
| `core-ab.txt` | `975ab37` vs `d7934849` (+ `bceef336`) | 03:37:37–03:45:16 | `5.77` → `5.16` (`4.54–6.66`) | 4 alternating rounds: `closed` mem/full/os, `open` 1M/100k, `network` 4e×16c, plus `0.4.1` accepted-only `open` 1M |
| `profiles-and-direct-io.txt` | `d7934849` | 03:45:16–03:49:56 | `5.16` → `4.69` (`4.69–6.44`) | 4 alternating rounds: `frugal` vs `latency` (mem/open/full/`--direct-io on`), `--idle-seconds 5` |
| `network-variants-and-tenant.txt` | `d7934849` | 03:49:56–03:56:16 | `4.69` → `5.50` (`4.21–6.02`) | 4 rounds: `network` d1 & d64b64 (`base`/`affine`/`tls`/`spin 0`), `tenant`, `link-shm-ulimit-check` |
| `cluster-ab.txt` | `d8022b2f` vs `d7934849` | 03:56:16–04:28:07 | `5.50` → `1.75` (`1.75–16.87`) | 3-node `cluster`: mem plain & TLS, durable 1×1 (`batches` vs `segments`, `DATA_SYNC=off`, `REUSE=2`), durable 16×1024 (`group=on/off`), 2-part `latency`, 60 s 1-part, 20 s idle, `bulk_heartbeat`, `fleet_bulk`, `log::tests::` |
| `connections-protocols-and-giveback.txt` | `d7934849` | 04:28:07–04:35:22 | `1.75` → `15.85` (`0.35–15.85`) | 100k `plain`, 20k `http1`/`tls`/`ws`/`mqtt`/`sub`, 10k 60k/65k give-back (plain & TLS), 20k TLS handshakes, 20k busy & pings, 10k sub delivery, 20k storms (`32` & `256`) |
| `storage-rdma-blob-view-scoped-fleet.txt` | `d7934849` | 04:35:22–04:37:23 | `15.85` → `17.04` (`8.37–17.04`) | 2 runs each: `store-write`, `rdma-pingpong --software` & `--seal-cpu`, `blob --matrix`, `view`, `scoped --case all`, single-host 3/6/9-node fleet |

### Allocations per command (single-node and replicated)

Single-node `zr-bench allocs` (one caller keeping 64 commands on their way,
counted after a warm-up over 10,000 keys) stayed at `0.00` heap allocations per
command on disk and `0.01` in memory (io_uring, deferred task running, page
cache; raw output: `bench/results/0.3.0/allocs.txt`):

| host | commit | log | run 1 | run 2 |
|---|---|---|--:|--:|
| Shared KVM VPS (`allocs.txt`) | `d7934849` | memory | `6,312` / `1,160,171`: `0.01` | `5,605` / `1,006,274`: `0.01` |
| Shared KVM VPS (`allocs.txt`) | `d7934849` | `--sync full` | `269` / `518,411`: `0.00` | `268` / `512,795`: `0.00` |
| Shared KVM VPS (`allocs.txt`) | `d7934849` | `--sync os` | `272` / `504,452`: `0.00` | `265` / `528,913`: `0.00` |

Replicated allocations (`group_allocs` and `batch_allocs`, `d7934849`, raw
output: `bench/results/0.3.0/allocs.txt`) stayed constant across short (`1,500`
batches), long (`20,000` batches), and post-release logs, though above zero per
command:

| test | scope | measured allocations |
|---|---|---|
| `group_allocs` (primary) | short / long / post-release | `2,165` (`2.165/cmd`) / `2,163` (`2.163/cmd`) / `2,164` (`2.164/cmd`) |
| `group_allocs` (backup) | short / long / post-release | `165` (`0.165/cmd`) / `163` (`0.163/cmd`) / `164` (`0.164/cmd`) |
| `group_allocs` (3-node runtime) | short (`63` rounds) / long (`63` rounds) | `4,018` (`2.009/cmd`, `63.78/round`) / `4,002` (`2.001/cmd`, `63.52/round`); `0` waits |
| `batch_allocs` | `1,000` batches (primary + backup) | `2,342` (pinned bound `4,404`) |

### Core A/B: 0.2.0 (`975ab37`) against 0.3.0 (`d7934849`)

Four alternating rounds on the shared KVM VPS with the virtual SSD (raw output:
`bench/results/0.3.0/core-ab.txt`, 1-min load `4.54–6.66`, `0` failed across
all runs). Medians and min–max ranges across the 4 rounds. *Note: closed-loop
rows (`closed`, `network`) pause sends during stalls, so their percentiles
exclude commands a stall would have delayed:*

| case | 0.2.0 (`975ab37`) throughput (med, range) | 0.3.0 (`d7934849`) throughput (med, range) | 0.2.0 p50 / p99 (med) | 0.3.0 p50 / p99 (med) |
|---|--:|--:|--:|--:|
| `closed` mem, `4 × 64` | `2,089,371/s` (`2,028,462–2,161,587`) | `1,501,648/s` (`1,371,580–1,742,740`, `-28.1%`) | `109.5 µs` / `247.8 µs` | `98.3 µs` / `4,030.4 µs` |
| `closed` mem, `1 × 1` | `237,228/s` (`190,697–279,522`) | `83,438/s` (`61,702–101,824`, `-64.8%`) | `1.5 µs` / `18.9 µs` | `4.2 µs` / `35.3 µs` |
| `open 1,000,000/s` (2 senders) | `999,857/s` (`999,715–999,995`, `0` failed) | `999,992/s` (`999,676–999,994`, `0` failed) | `10.6 µs` / `5,439.5 µs` | `147.5 µs` / `6,094.9 µs` |
| `open 100,000/s` (2 senders) | `100,000/s` (`0` failed) | `100,000/s` (`0` failed) | `3.2 µs` / `25.6 µs` | `5.5 µs` / `4,063.2 µs` |
| `network` 4e×16c d1, 1 client | `20,312/s` (`18,767–22,511`) | `20,294/s` (`17,390–21,121`) | `47.7 µs` / `87.0 µs` | `42.0 µs` / `90.1 µs` |
| `network` 4e×16c d1, 16 clients | `209,638/s` (`205,548–218,618`) | `100,803/s` (`97,060–103,823`, `-51.9%`) | `68.6 µs` / `192.5 µs` | `83.0 µs` / `3,801.1 µs` |
| `closed --sync full`, `4 × 64` | `980,028/s` (`940,036–988,946`) | `869,590/s` (`848,019–887,935`) | `241.7 µs` / `712.7 µs` | `274.4 µs` / `852.0 µs` |
| `closed --sync full`, `1 × 1` | `8,666/s` (`7,771–8,748`) | `8,380/s` (`7,268–8,818`) | `108.5 µs` / `215.1 µs` | `112.6 µs` / `249.9 µs` |
| `closed --sync os`, `4 × 64` | `268,065/s` (`235,743–371,422`) | `462,466/s` (`406,788–472,157`) | `1,343.5 µs` / `2,555.9 µs` | `286.7 µs` / `1,835.0 µs` |
| `closed --sync os`, `1 × 1` | `5,998/s` (`5,996–5,999`) | `5,987/s` (`5,983–5,994`) | `118.8 µs` / `1,179.6 µs` | `123.9 µs` / `1,179.6 µs` |

**Caveats and regressions on the contended host:** In-memory `closed` medians
were `28.1%` (`4 × 64`) and `64.8%` (`1 × 1`) lower than `0.2.0`, and
16-client `network` median was `51.9%` lower (with `p99` jumping into the
`3.8–4.1 ms` range across `closed 4 × 64`, `open 100k`, and `network 16c`),
while `closed --sync full` padding held at `109.0–111.1 B/record` (`4 × 64`)
and `4,010.1 B/record` (`1 × 1`). Conversely, `closed --sync os 4 × 64` rose
from `268,065/s` to `462,466/s`. In the same batch with accepted-only `0.4.1`
`zr-bench` (`bceef336`, 4 rounds, `0` failed), `open 1,000,000/s` (2 senders)
accepted `999,762/s` median (`999,058–999,995/s`, p50 `137.2 µs` / p99
`6,225.9 µs`). Re-run on dedicated Linux and macOS machines to separate
genuine changes (including keyed SipHash-1-3 routing and clock placement) from
hypervisor contention.

### Profiles and direct I/O (`d7934849`)

Four alternating rounds comparing `--profile frugal` against `--profile
latency --pin-from 0` (and `--direct-io on` with `--sync full`) on the shared
KVM VPS (raw output: `bench/results/0.3.0/profiles-and-direct-io.txt`, 1-min
load `4.69–6.44`). `lock_memory` was refused in every latency run under the
`6,166,320 KiB` `RLIMIT_MEMLOCK` cap, and cores were **not** isolated from
other workloads. *Note: closed-loop rows (`closed`) exclude commands a stall
would have delayed:*

| case (4 rounds each) | `frugal` med throughput (range) | `latency --pin-from 0` med throughput (range) | `frugal` p50 / p99 (med) | `latency` p50 / p99 (med) | notes |
|---|--:|--:|--:|--:|---|
| `closed` mem, `1 × 1` | `110,454/s` (`104,270–113,765`) | `113,690/s` (`112,277–120,156`) | `4.0 µs` / `33.0 µs` | `4.0 µs` / `23.3 µs` | `0` parked sleeps in latency |
| `closed` mem, `4 × 64` | `1,536,367/s` (`1,508,600–1,755,851`) | `1,730,878/s` (`1,721,093–1,869,736`) | `96.2 µs` / `3,997.7 µs` | `80.9 µs` / `3,997.7 µs` | `0` parked sleeps in latency |
| `open 100,000/s` (2 senders) | `100,000/s` (`0` failed) | `99,989/s` (`99,943–100,000`, `0` failed) | `5.4 µs` / `3,997.7 µs` | `5.2 µs` / `3,997.7 µs` | p99.9 `5,701.6` vs `4,980.8 µs` |
| `closed --sync full`, `4 × 64` (buffered) | `690,718/s` (`686,034–861,025`) | `651,285/s` (`644,396–803,125`) | `278.5 µs` / `1,523.7 µs` | `286.7 µs` / `1,638.4 µs` | virtual disk, page cache |
| `closed --sync full`, `1 × 1` (buffered) | `5,974/s` (`5,969–8,581`) | `5,971/s` (`5,964–8,107`) | `116.8 µs` / `1,179.6 µs` | `119.8 µs` / `1,179.6 µs` | p99 `213.0–1,179.6 µs` |
| `closed --sync full --direct-io on`, `4 × 64` | — | `160,566/s` (`159,163–412,641`) | — | `1,441.8 µs` / `2,523.2 µs` | `0` copy writes (`100%` direct); pad `112.0–114.8 B/rec` |
| `closed --sync full --direct-io on`, `1 × 1` | — | `5,992/s` (`5,990–5,998`) | — | `114.7 µs` / `917.5 µs` | `0` copy writes; pad `4,010.1 B/rec` |

- **Sleeping behaviour:** `Profile::Latency` recorded **`0` parked sleeps** in
  all 16 single-node runs (versus `4,869–26,684` in `Profile::Frugal`). During
  5-second idle holds (`--idle-seconds 5`, 2 runs), `Profile::Frugal` parked
  `396` times and used `14.29 ms` (`0.286%` of wall) and `14.61 ms` (`0.292%`
  of wall) `[schedstat]`.
- **Direct I/O and isolation note:** `O_DIRECT` + `fdatasync` on the virtual
  SSD delivered `160,566/s` median (`4 × 64`, `0` copy writes) versus
  `651,285/s` buffered. Dedicated isolated cores and `ulimit -l unlimited` are
  required to measure `Profile::Latency` as intended.

### Network variants and `tenant` (`d7934849`)

Four alternating rounds per arm on the shared KVM VPS (raw output:
`bench/results/0.3.0/network-variants-and-tenant.txt`, 1-min load `4.21–6.02`,
4 edges, 1 and 16 clients, in memory; plus 2 rounds of `tenant` with a 36 B
tenant ID). *Note: closed-loop percentiles exclude commands a stall would have
delayed:*

| workload & arm | 1 client med throughput (p50 / p99) | 16 clients med throughput (p50 / p99) | 16c server CPU (µs/cmd, range) |
|---|--:|--:|--:|
| d1 `base` (`--link tcp --affine off`) | `18,501/s` (`48.7 µs` / `93.2 µs`) | `99,650/s` (`83.0 µs` / `3,833.8 µs`) | `40.36–42.25` |
| d1 `--affine on` (`0` hand-offs, `0` wake-ups, `0%` foreign) | `25,244/s` (`32.5 µs` / `71.7 µs`) | `124,256/s` (`81.9 µs` / `1,359.9 µs`) | `23.76–24.17` |
| d1 `--spin 0` | `18,123/s` (`47.7 µs` / `93.2 µs`) | `125,186/s` (`87.0 µs` / `528.3 µs`) | `23.25–28.28` |
| d1 `--spin 0 --affine on` | `25,692/s` (`31.8 µs` / `78.8 µs`) | `124,882/s` (`81.9 µs` / `696.3 µs`) | `20.44–21.83` |
| d1 `--tls on` | `18,110/s` (`48.1 µs` / `97.3 µs`) | `96,830/s` (`86.0 µs` / `3,833.8 µs`) | `43.14–44.21` |
| d64b64 `base` | `374,938/s` (`104.5 µs` / `237.6 µs`) | `1,488,574/s` (`331.8 µs` / `4,456.4 µs`) | `2.63–2.87` |
| d64b64 `--affine on` | `570,238/s` (`75.8 µs` / `141.4 µs`) | `1,702,429/s` (`372.7 µs` / `4,325.4 µs`) | `1.92–2.01` |
| d64b64 `--tls on` | `372,028/s` (`106.5 µs` / `241.7 µs`) | `1,462,880/s` (`335.9 µs` / `4,456.4 µs`) | `2.83–2.88` |
| `tenant` (36 B, 2 rounds) | `19,316/s` (`45.0 µs` / `93.2 µs`) | `97,080/s` (`91.2 µs` / `3,833.8 µs`) | — |

- **`--affine on`:** Recorded `0` hand-offs, `0` wake-ups, and `0.000%`
  foreign traffic across all affine runs, cutting 16-client CPU from
  `40.36–42.25` to `23.76–24.17 µs/cmd` (`d1`), `23.25–28.28` to
  `20.44–21.83 µs/cmd` (`d1 --spin 0`), and `2.63–2.87` to
  `1.92–2.01 µs/cmd` (`d64b64`) while raising `d64b64` 1-client throughput from
  `374,938/s` to `570,238/s` and 16-client throughput from `1,488,574/s` to
  `1,702,429/s`.
- **Startup descriptor refusal check (`link-shm-ulimit-check`):** Running
  `zr-bench network --link shm` under `ulimit -n 524288` intentionally exited
  with code `101` before measuring traffic because `max_connections = 100,000`
  per edge across 4 edges requires `800,012` descriptors against `524,288`.
  Raising the soft limit to `1,048,576` resolves this; see the `0.4.1`
  breakdown table below (`D903`).

### Three-node cluster (`d8022b2f` against `d7934849`)

Three replicas in one process over loopback TCP, 4 partitions (raw output:
`bench/results/0.3.0/cluster-ab.txt`, 1-min load `1.75–16.87`, virtual SSD).

**In-memory plain and TLS (4 alternating rounds each; `0` failed on all runs;
*closed-loop percentiles exclude commands a stall would have delayed*):**

| mode | `d8022b2f` 16×1024 med (range) | `d7934849` 16×1024 med (range) | `d8022b2f` 1×1 med (p50) | `d7934849` 1×1 med (p50) | direct sends (`d7934849`) |
|---|--:|--:|--:|--:|---|
| plain TCP | `3,395,386/s` (`3.39M–3.48M`) | `3,348,685/s` (`3.25M–3.54M`) | `4,728/s` (`141.4 µs`) | `4,672/s` (`126.0 µs`) | `88.2–89.0%` (`0` partial) |
| TLS | `3,336,420/s` (`3.24M–3.39M`) | `3,377,739/s` (`3.24M–3.44M`) | `4,667/s` (`143.4 µs`) | `4,536/s` (`137.2 µs`) | `79.3–79.7%` (`0` partial) |

- **Idle 3-node CPU (`20 s`, 2 rounds each):** `d8022b2f` used `443` and `450`
  CPU ticks (`hz=100`); `d7934849` used `498` and `510` CPU ticks. Per-command
  `schedstat` CPU reporting in `zr-bench cluster` is added in `0.4.1` (`D906`).

**Durable 1 × 1 (`--sync full`, 2 × 20 s loops, 4 alternating rounds + 2 extra
rounds; `0` failed; raw output: `bench/results/0.3.0/cluster-ab.txt`;
*closed-loop percentiles exclude commands a stall would have delayed*):**

| configuration | loop 1 / loop 2 med p50 | append start-to-end p50 | step breakdown (p50) | durable writes / file syncs / dir syncs per batch | ext4 `jbd2` commits per batch |
|---|--:|--:|---|---|---|
| `d8022b2f` `batches` | `2.03` / `2.03 ms` | `0.85–2.10 ms` | 1st file sync `393.2–720.9 µs`, 1st dir sync `294.9–655.4 µs` | `1.00` / `1.00` / `1.00` | `0.41–1.30` |
| `d7934849` `batches` | `2.03` / `2.05 ms` | `1.31–1.97 ms` | 1st file sync `524.3–1,310.7 µs`, 1st dir sync `294.9–589.8 µs`, creation `30.7–49.2 µs`, write `6.7–9.2 µs` | `1.00` / `1.00` / `1.00` | `0.48–1.33` (`738–42,662` txns) |
| `d7934849` `segments` | **`0.69` / `0.84 ms`** (`0.34–0.41×` tip `batches`) | `0.36–0.52 ms` | 1st write-and-sync `180.2–196.6 µs`, 2nd `163.8–180.2 µs`, `0` steady dir syncs | **`1.98–1.99`** / **`0.00`** / **`0.00`** (`0` dir listings) | **`0.00–0.01`** |
| `segments` `DATA_SYNC=off` (2 rounds) | `1.38` / `1.38 ms` | `0.23–1.31 ms` | `fsync` `106.5–122.9 µs` | `2.00` / `2.00` / `0.00` | `0.00–0.01` |
| `segments` `REUSE=2` (2 rounds) | `0.84` / `0.81 ms` | `0.36–0.49 ms` | `segments_reused = 0`, 1st `180.2–213.0 µs`, 2nd `163.8–180.2 µs` | `1.99` / `0.00` / `0.00` | `0.00–0.01` |

- **ext4 journal elimination:** `segments` cut ext4 journal commits per batch
  from `0.48–1.33` (`batches`) to `0.00–0.01`, eliminated steady-state
  directory syncs and directory listings (`0`), and lowered `1 × 1` median p50
  to `0.69 / 0.84 ms` (`0.34–0.41×` tip `batches`).

**Durable 16 × 1,024 (`--sync full`, 4 alternating rounds; `0` failed; raw
output: `bench/results/0.3.0/cluster-ab.txt`; *closed-loop percentiles exclude
commands a stall would have delayed*):**

| store | throughput med (range) | p50 / p99 (med) | failed | durable writes/batch | ext4 `jbd2`/batch |
|---|--:|--:|--:|--:|--:|
| `d7934849` `batches` | `1,625,434/s` (`1.61M–1.68M`) | `9.7 ms` / `18.9 ms` | `0` | `1.00` | `0.48–1.32` |
| `d7934849` `segments` (`group=on`) | `1,310,059/s` (`1.30M–1.31M`) | `11.0 ms` / `27.8 ms` | `0` | `1.97` (`frame_writes < frames`) | `0.00–0.06` |
| `d7934849` `segments` (`group=off`) | `1,316,946/s` (`1.31M–1.32M`) | `11.3 ms` / `27.8 ms` | `0` | `2.02` | `0.00–0.06` |

**Group latency profile, 60 s run, and link/log timing tests (raw output:
`bench/results/0.3.0/cluster-ab.txt`):**

- **2-partition group `latency` (`--partitions 2 --profile latency --pin-from 0`, 2 rounds):**
  `frugal` `16 × 1,024` `3,828,797` and `3,950,181/s` (`1 × 1` `11,982` and
  `12,193/s`, p50 `77.8 µs`); `latency` `16 × 1,024` `3,461,460` and
  `3,375,341/s` (`1 × 1` `7,893` and `8,271/s`, p50 `120.8` and `118.8 µs`).
- **1-partition 60 s run (`--threads 4 --depth 64 --seconds 60`):**
  `68,352,504` commands (`1,139,199/s`, `0` failed, `537,100` rounds) at
  `4 × 64` and `656,010` commands (`10,933/s`, `0` failed, `656,010` rounds) at
  `1 × 1`, with `4,799,002 / 4,799,203` direct sends.
- **Peer link and log release tests (`d7934849`):**
  - `bulk_heartbeat` (200 heartbeats behind full-rate 1 MiB chunks):
    `direct_send=true` p50 **`0.170 ms`**, p99 **`0.883 ms`**, **`4,445.3 MiB/s`**
    bulk (versus `direct_send=false` `0.198 ms` / `0.369 ms` / `3,894.8 MiB/s`),
    with exact queue bounds (`32.5/33.6 MiB` bulk, `8.3/8.4 MiB` control,
    `64/64` protocol heartbeats ahead of `0/31` bulk).
  - `fleet_bulk`: `direct_send=true` non-moving p50 `0.033 ms` / p99 `0.075 ms`,
    shared-bulk p50 `0.026 ms` / p99 `0.250 ms`, `254.9 MiB/s` aggregate (versus
    `direct_send=false` `0.059/0.112 ms`, `0.046/0.204 ms`, `253.1 MiB/s`); move
    meter held `[67.4, 65.3] MiB/s` across two learners (`130.5 MiB/s`
    aggregate) and `18.2 MiB/s` under a 16 MiB/s cap, with `0` copies dropped or
    restarted.
  - `log::tests::`: releasing the first quarter (`262,144`) of a `1,048,576`-entry
    log took **`8,432 ns` (`8.4 µs`)**; trimming the full log took `5.71 ms`
    (holding `262,144`) and `8.43 ms` (holding `0`).

### Connections held, by protocol and post-exchange give-back

`scripts/connections.sh COUNT KIND` (one edge thread, default 1 GiB memory
budget, 4 holder threads, loopback, 10 s silent hold, probe every second, and
a 5 s busy check before and after; `d7934849`; raw output:
`bench/results/0.3.0/connections-protocols-and-giveback.txt`). Kernel socket
`Slab` is excluded because other host workloads shared the machine. *Note:
`busy` percentiles are closed-loop and exclude commands a stall would have
delayed:*

| kind | carrier | commit | held | server RSS, none held | server RSS, held | bytes/conn, fresh | 10 s later | probe | busy (with N held) |
|---|---|---|--:|--:|--:|--:|--:|---|---|
| native protocol | plain TCP | `d7934849` | `100,000` | `40,612 kB` | `223,916 kB` | **`1,877`** | **`1,877`** | `27` ok, `0` failed | `27,039/s`, p99 `60.2 µs`, `0` failed |
| HTTP/1.1 | plain TCP | `d7934849` | `20,000` | `40,568 kB` | `174,392 kB` | **`6,852`** | **`6,852`** | `24` ok, `0` failed | `23,238/s`, p99 `71.3 µs`, `0` failed |
| native protocol | TLS 1.3 | `d7934849` | `20,000` | `42,080 kB` | `235,240 kB` | **`9,890`** | **`9,890`** | `28` ok, `0` failed | `29,953/s`, p99 `60.1 µs`, `0` failed |
| WebSocket | plain TCP | `d7934849` | `20,000` | `40,280 kB` | `185,208 kB` | **`7,420`** | **`7,420`** | `24` ok, `0` failed | `26,149/s`, p99 `63.1 µs`, `0` failed |
| MQTT 3.1.1 | plain TCP | `d7934849` | `20,000` | `40,396 kB` | `77,684 kB` | **`1,909`** | **`1,909`** | `25` ok, `0` failed | `21,890/s`, p99 `76.2 µs`, `0` failed |
| native + 1 subscription | plain TCP | `d7934849` | `20,000` | `40,332 kB` | `108,908 kB` | **`3,511`** | **`3,511`** | `25` ok, `0` failed | `27,576/s`, p99 `59.5 µs`, `0` failed |

**Post-exchange buffer give-back (10,000 held, `buffer_pool = 0`, 10 s silent
hold, `d7934849`, raw output: `bench/results/0.3.0/connections-protocols-and-giveback.txt`):**

| carrier | exchange each way | fresh B/conn | after exchange & 10 s idle | delta vs fresh | prior pre-give-back (`9506dc51`) | reduction |
|---|--:|--:|--:|--:|--:|--:|
| plain TCP | `60,000 B` | `1,889 B` | **`1,888 B`** | `-1 B` | `241,797 B` | `-99.2%` |
| plain TCP | `65,536 B` | `1,898 B` | **`1,962 B`** | `+64 B` | `132,943 B` | `-98.5%` |
| TLS 1.3 | `60,000 B` | `10,020 B` | **`15,636 B`** | **`+5,616 B`** | `193,052 B` | `-91.9%` |
| TLS 1.3 | `65,536 B` | `10,009 B` | **`17,011 B`** | **`+7,002 B`** | `227,328 B` | `-92.5%` |

- **TLS give-back miss flagged:** Plain TCP give-back returned idle RSS to
  within `64 B` of fresh (well inside `fresh + 4 KiB`). TLS 1.3 idle reclaim
  cut post-exchange RSS by `91.9–92.5%`, from `193–227 kB` down to
  `15.6–17.0 kB`, but still retained **`+5,616 B` and `+7,002 B` above fresh**,
  missing the `fresh + 4,096 B` target by `1.5–2.9 KiB/conn`.

**Connection timings (`d7934849`, raw output:
`bench/results/0.3.0/connections-protocols-and-giveback.txt`):**

- **TLS 1.3 ECDSA P-256 handshakes (`2 × 20,000`, 4 threads):** full
  `153.5` and `154.0 µs` server CPU (`6,524–6,544/s`), resumed `153.5` and
  `157.5 µs` (`6,366–6,508/s`, `19,996` resumed), `0` failed.
- **Busy traffic & keep-alive pings beside 20,000 held (4 busy connections, 10 s):**
  busy `24.5 µs/req` with `0` held vs `25.8 µs/req` with `20,000` held;
  `40,000` pings took `18.0 µs` server CPU per ping (p50 `68.7 µs`, p99
  `98.3 µs`, `0` failed).
- **10,000-subscriber fan-out (`--kind sub`):** `10/10` publishes delivered
  (`100,000` pushes in `1.60 s`, `0` failed), p50 `155.7 ms`, p99 `163.5 ms`,
  `16.2 µs/delivery`.
- **20,000-connection reconnect storms:** `storm 32` plain `2.56 s`
  (`83.0 µs/conn`, 1 edge) / `1.77 s` (`107.0 µs/conn`, 4 edges), TLS `4.52 s`
  (`213.0 µs/conn`, 1 edge) / `2.64 s` (`261.0 µs/conn`, 4 edges); `storm 256
  --storm-retries 20` (1 edge, past default 128 backlog) plain `2.52 s`
  (`76.0 µs/conn`) and TLS `4.49 s` (`195.0 µs/conn`).
- **100,000-connection idle sweep:** not re-run in the 24 December 2026 archive
  batch.

### Storage, software RDMA, blobs, views, scoped workloads, and single-host fleet (`d7934849`)

Two runs each on the shared KVM VPS with the virtual SSD (raw output:
`bench/results/0.3.0/storage-rdma-blob-view-scoped-fleet.txt`, 1-min load
`8.37–17.04`).

**`store-write` (4 KiB × 500, virtual SSD):**

- `dsync` (`O_DIRECT + RWF_DSYNC`): `11,140.7` and `11,082.0 writes/s` (`43.5`
  and `43.3 MiB/s`), p50 `92.16` and `88.06 µs`, p99 `126.97 µs`, `500/500`
  direct (`0` staged, `0` refused).
- `iopoll` skipped (`nvme.poll_queues` absent); `passthrough` skipped (no
  destructible `/dev/ngXnY` NVMe namespace).

**`rdma-pingpong --software` (SoftRoCE `zrrxe0`, 64 B × 1,000, `0` fallbacks,
`0` lost) and `--seal-cpu` (raw output:
`bench/results/0.3.0/storage-rdma-blob-view-scoped-fleet.txt`; *closed-loop RTT
percentiles exclude commands a stall would have delayed*):**

| mode / metric | run 1 | run 2 |
|---|--:|--:|
| `event` unsealed RTT p50 / p99 | `278.53 µs` / `557.05 µs` | `278.53 µs` / `557.05 µs` |
| `event` sealed RTT p50 / p99 | `278.53 µs` / `557.05 µs` | `278.53 µs` / `557.05 µs` |
| `busy` unsealed RTT p50 / p99 | `25.09 µs` / `51.20 µs` | `29.18 µs` / `41.98 µs` |
| `busy` sealed RTT p50 / p99 | `22.53 µs` / `38.91 µs` | `30.72 µs` / `43.01 µs` |
| `--seal-cpu` seal / open / combined | `82.9` / `94.2` / `177.1 ns/frag` (`736.6 MiB/s`) | `82.8` / `96.2` / `178.9 ns/frag` (`737.4 MiB/s`) |
| `--seal-cpu` `recv_lock` | `9.5 ns/op` | `10.4 ns/op` |

**`blob --matrix` (64 KiB × 200, virtual SSD):**

- `read_back` on vs off: write p50 `655.36 → 655.36 µs` (`1.00×`, `1,496.0 →
  1,480.3 ops/s`) and `704.51 → 688.13 µs` (`0.98×`, `1,402.1 → 1,442.7 ops/s`).
- `max_open_reads` 1 → 4 (4-blob working set): interleaved read p50 `10.75 →
  0.67 µs` (`14.99×` rate) and `10.75 → 0.67 µs` (`15.39×` rate); random read
  p50 `10.75 → 0.67 µs` (`9.24×` rate) and `11.01 → 0.73 µs` (`7.61×` rate).
- `verify_on_read` off → on (8-blob working set): interleaved p50 `10.75 →
  40.96 µs` (`3.81×`) and `11.01 → 41.98 µs` (`3.81×`); random p50 `10.75 →
  40.96 µs` (`3.81×`) and `10.75 → 40.96 µs` (`3.81×`).

**`view` (1,000,000 records × 300 B, 240 B entries; raw output:
`bench/results/0.3.0/storage-rdma-blob-view-scoped-fleet.txt`; *closed-loop
`get` percentiles exclude commands a stall would have delayed*):**

| store & log | take-in (rec/s) | get p50 (ns) | scan (rec/s) | RSS (B/entry) | warm open |
|---|--:|--:|--:|--:|--:|
| `map`, memory log | `592,257` / `619,085` | `1,087` / `1,151` | `12.61M` / `12.85M` | `350` / `351` | `0.962 s` / `0.926 s` |
| `mem`, memory log | `846,598` / `882,316` | `1,087` / `1,119` | `16.47M` / `16.15M` | `334` / `334` | — |
| `map`, disk log | `558,373` / `571,471` | `1,247` / `1,087` | `12.79M` / `12.90M` | `350` / `351` | `0.984 s` / `0.916 s` |

**`scoped --case all --seconds 1.0 --partitions 4` (2 runs; raw output:
`bench/results/0.3.0/storage-rdma-blob-view-scoped-fleet.txt`; *closed-loop
percentiles exclude commands a stall would have delayed*):**

| case | run 1 | run 2 |
|---|---|---|
| `[1]` whole-key vs prefix (4 parts, mem) | whole `98,484/s` (p50 `4.5 µs`), prefix `97,791/s` (`4.6 µs`) | whole `123,930/s` (`3.3 µs`), prefix `108,684/s` (`3.9 µs`) |
| `[2]` publish default / off-key (0 sub → `0.00 allocs`) | `8.88M` / `8.92M facts/s` | `9.00M` / `8.95M facts/s` |
| `[2]` publish default / off-key (1 sub → `2.00 allocs`) | `3.74M` / `3.80M facts/s` | `3.72M` / `3.80M facts/s` |
| `[3]` catch-up unsealed / AES-256-GCM sealed | `664.0` / `390.3 MiB/s` | `779.0` / `394.5 MiB/s` |
| `[4]` archive ingest / upload / verify | `69.0 MiB/s` (`232.4k rec/s`) / `273.5` / `1,432.0 MiB/s` | `72.7 MiB/s` (`244.9k rec/s`) / `272.2` / `1,391.2 MiB/s` |
| `[5]` erasure pass (1k / 10k / 100k timers) | `0.064` / `0.609` / `9.835 ms` | `0.055` / `7.419` / `10.447 ms` |
| `[6]` admission `App::admit` (admit / refuse) | `5.45M/s` (`0.18 µs`) / `10.33M/s` (`0.10 µs`) | `5.47M/s` (`0.18 µs`) / `10.12M/s` (`0.10 µs`) |
| `[7]` fan-out 1 / 100 / 1k / 10k subs (part µs/item) | `0.3` / `5.1` / `50.2` / `499.8` | `0.3` / `5.0` / `49.6` / `500.7` |
| `[7]` fan-out 1 / 100 / 1k / 10k subs (socket p50) | `23.0 µs` / `208.9 µs` / `385.0 µs` / `2.23 ms` | `41.0 µs` / `204.8 µs` / `483.3 µs` / `2.69 ms` |

**`scoped --case observer --seconds 3.0` (`WalObserver` hot-path commit latency, 1 partition, 2 runs on the Linux KVM host; raw output: `bench/results/0.4.1/scoped-observer.txt`; *closed-loop percentiles exclude commands a stall would have delayed*):**

| mode | run 1 (`cmd/s`, p50 / p99) | run 2 (`cmd/s`, p50 / p99) |
|---|---|---|
| `mem/none` (no observer) | `38,338/s`, `4.99` / `327.68 µs` (`0` dropped) | `54,878/s`, `4.61` / `204.80 µs` (`0` dropped) |
| `mem/active` (worker draining 4,096-slot tap) | `32,072/s`, `5.50` / `352.25 µs` (`0` dropped) | `38,147/s`, `5.63` / `319.49 µs` (`0` dropped) |
| `mem/stalled` (unpolled 16-slot tap, `try_drop_if_full`) | `55,022/s`, `4.86` / `172.03 µs` (`27,633` dropped) | `65,318/s`, `4.86` / `167.94 µs` (`32,711` dropped) |
| `disk/none` (`SyncMode::Os` virtual SSD, no observer) | `1,585/s`, `483.33 µs` / `3.01 ms` (`0` dropped) | `1,246/s`, `638.98 µs` / `3.34 ms` (`0` dropped) |
| `disk/active` (`SyncMode::Os` virtual SSD, active worker) | `838/s`, `901.12 µs` / `5.64 ms` (`0` dropped) | `994/s`, `770.05 µs` / `4.72 ms` (`0` dropped) |
| `disk/stalled` (`SyncMode::Os` virtual SSD, stalled tap) | `888/s`, `835.58 µs` / `5.24 ms` (`492` dropped) | `959/s`, `835.58 µs` / `4.85 ms` (`528` dropped) |

**`scoped --case drr --seconds 2.0` (50 quiet tenants sharing 1 `Runtime` partition under a 102.5k cmd/s rate-limited 1-tenant flood, 2 runs on the Linux KVM host; raw output: `bench/results/0.4.1/scoped-drr-and-timer-storm.txt`; *quiet-tenant closed-loop percentiles exclude commands a stall would have delayed*):**

| mode | run 1 (quiet p50 / p99 / worst-tenant p99; flood) | run 2 (quiet p50 / p99 / worst-tenant p99; flood) |
|---|---|---|
| `drr=off (fifo)` | `94.21 µs` / `5.24 ms` / `8.55 ms` (`1,238/0` quiet ok/refused; `102,561/s` flood ok, `0` shed) | `75.78 µs` / `7.21 ms` / `73.25 ms` (`1,087/0` quiet ok/refused; `102,518/s` flood ok, `0` shed) |
| `drr=on (q=2,cap=32)` | `58.37 µs` / `5.11 ms` / `6.02 ms` (`1,646/0` quiet ok/refused; `80,921/s` flood ok, `21,610` shed) | `120.83 µs` / `5.37 ms` / `9.65 ms` (`1,213/0` quiet ok/refused; `69,144/s` flood ok, `33,492` shed) |

**`scoped --case timer-storm` (50,000 simultaneous `t_0` durable timers on 1 `Runtime` partition with `200 µs/tick` monotonic clock budget, 2 runs on the Linux KVM host; raw output: `bench/results/0.4.1/scoped-drr-and-timer-storm.txt`; *live OLTP closed-loop percentiles exclude commands a stall would have delayed*):**

| run | storm drain (`timers/s`, fired / dup) | live OLTP p50 / p99 / max (ops) |
|---|---|---|
| run 1 | `29.48 ms` (`1,695,917 timers/s`, `50,000/50,000` fired, `0` dup) | `458.75 µs` / `2.23 ms` / `2.23 ms` (`48` ops) |
| run 2 | `29.78 ms` (`1,679,171 timers/s`, `50,000/50,000` fired, `0` dup) | `434.18 µs` / `1.31 ms` / `1.31 ms` (`64` ops) |

**`scoped --case seal --seconds 1.0 --partitions 4` (`MultiScopeKeyRing` `seal_record_into` / `open_record` and 10-scope withholding ratio on the 12-vCPU Linux KVM host, `D893`; raw output: `bench/results/0.4.1/scoped-seal.txt`):**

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

**In-memory table store write cost and Path 1 / Path 3 measurements (`ZR_TABLES_TIMING=1 ZR_TABLES_ROUNDS=5 --release`, 5-round medians on the 12-vCPU Linux KVM host; raw output: `bench/results/0.4.1/state-tables-timing.txt`; target gap tracked in `#519`; *closed-loop latency percentiles exclude commands a stall would have delayed*):**

| workload | measured median (5-round range) | `STATE_STORE.md` target / estimate | status |
|---|---|---|---|
| `zero-rs-state` `store_write_cost` (`1M` new keys into `1M` records, publish every `1,000`) | `5,335 ns/write` (`4,972`–`5,523 ns`; `~1,741 ns` publish; `1,505 ns` read; `1,234 ns` at `62.5k` records; `2,049 ns` unpublished) | `<= 400 ns/write` (`T`) | **missed** (`#519`) |
| `zero-rs-state` `store_write_cost` (`1M` overwrites in `1M` records, publish every `1,000`) | `4,534 ns/write` (`4,204`–`4,765 ns`; `~1,571 ns` publish) | `<= 400 ns/write` (`T`) | **missed** (`#519`) |
| `zero-rs-engine` `path_1_the_engine_alone_with_the_stores_five_operations` (`256` in flight, 1 thread) | no table: `2,287,131/s` (`437 ns/cmd`); 5 store ops: `641,053/s` (`583,822`–`652,122/s`, `1,560 ns/cmd`, store `+1,123 ns`); rebuild window: `497,656/s` (`0.775×`) | `1.0–1.3 M/s` (`E`) | **missed** (`#519`) |
| `zero-rs-engine` `path_1` 1-at-a-time store latency delta (`200,000` cmds/arm/round) | `p50 +1.24 µs` (`1.18`–`1.28 µs`), `p99 +4.55 µs` (`3.37`–`4.71 µs`), `p99.9 +20.54 µs` (`17.50`–`55.79 µs`) | `p50 +0.3–1.0 µs` (`E`), `p99 +<= 2 µs` (`T`), `p99.9 +<= 10 µs` (`T`) | **missed** (`#519`) |
| `zero-rs-runtime` `path_1_with_the_stores_five_operations` (cross-thread `Handle`, `256` in flight) | no table: `533,773/s` (`399,648`–`665,039/s`; 1-at-a-time `p50 5.78 µs`, `p99 365.67 µs`); 5 store ops: `234,596/s` (`161,211`–`267,927/s`; 1-at-a-time `p50 16.26 µs`, `p99 497.37 µs`; store delta `p50 +9.95 µs`, `p99 +81.84 µs`) | — (cross-thread `Handle` baseline) | measured |
| `zero-rs-engine` `path_3_records_of_three_writes_a_second` (`1M` records × 3 writes, publish every `1,000`) | `98,535 records/s` (`98,009`–`101,917 records/s`; `~10,149 ns/record`, `~3,383 ns/write`) | `0.5–0.8 M records/s` (`E`), `<= 400 ns/write` (`T`) | **missed** (`#519`) |

**`state-restart --ratio 10 --cache-mib 16 --table-mib 16 --value-bytes 1024 --snapshot-every 100000 --sync os` (`disk_state` cold-cache restart at >= `10×` `BlockCache`, 2 runs on the 12-vCPU Linux KVM host; raw output: `bench/results/0.4.1/state-restart-and-promotion.txt`; reference-NVMe `--sync full` run tracked in `#520`):**

| workload | state / on-disk footprint | run 1 (`open_and_replay` / `restart_to_serving`, `VmRSS` / `VmHWM`) | run 2 (`open_and_replay` / `restart_to_serving`, `VmRSS` / `VmHWM`) | `STATE_STORE.md` target |
|---|---|---|---|---|
| `--tail-records 0` (checkpointed seal, `0` post-checkpoint WAL records) | `160.00 MiB` (`10.00×` `16 MiB` cache; `163,840 × 1 KiB` items across `11` `.run` files = `185.88 MiB`) | `108.09 ms` / **`121.61 ms`** (`151.12` / `168.68 MiB`) | `106.37 ms` / **`116.27 ms`** (`152.63` / `169.12 MiB`) | `< 2,000 ms` (`T`) — **met** |
| `--tail-records 99999` (worst-case uncheckpointed WAL tail at default `snapshot_every = 100,000`) | `195.31 MiB` checkpointed (`12.21×` `16 MiB` cache; `200,000 × 1 KiB` items + `99,999` WAL tail records across `20` `.run` files = `336.81 MiB`) | `623.27 ms` / **`629.11 ms`** (`182.73` / `182.79 MiB`) | `641.73 ms` / **`649.03 ms`** (`184.15` / `184.23 MiB`) | `< 2,000 ms` (`T`) — **met** |

**`promotion --state-mib 1|100|500 --sync os` (3-node VSR `Runtime` standby promotion over loopback TCP at default `heartbeat = 50 ms` / `election_timeout = 500 ms`, 2 runs on the 12-vCPU Linux KVM host; raw output: `bench/results/0.4.1/state-restart-and-promotion.txt`; multi-host / NVMe `--sync full` run tracked in `#520`):**

| state size | view transition | run 1 (`time_to_first_answer`, `VmRSS` before -> after, peak `VmHWM`) | run 2 (`time_to_first_answer`, `VmRSS` before -> after, peak `VmHWM`) |
|---|---|---|---|
| `1 MiB` | `1 -> 2` (`1` view change) | **`669.67 ms`** (`28.26 -> 26.12 MiB`, `VmHWM 27.88 MiB`) | **`527.17 ms`** (`28.35 -> 25.96 MiB`, `VmHWM 27.75 MiB`) |
| `100 MiB` | `1 -> 2` (`1` view change) | **`1,054.27 ms`** (`423.82 -> 321.51 MiB`, `VmHWM 423.12 MiB`) | **`864.85 ms`** (`424.23 -> 321.91 MiB`, `VmHWM 423.50 MiB`) |
| `500 MiB` | `1 -> 2` (`1` view change) | **`1,562.20 ms`** (`2,024.12 -> 1,521.87 MiB`, `VmHWM 2,023.62 MiB`) | **`1,875.79 ms`** (`2,024.18 -> 1,521.88 MiB`, `VmHWM 2,023.75 MiB`) |

**`EngineTtlIdem<DiskStore>` process resident memory across `1,000,000` (CI) and `10,000,000` unique keys (`crates/sim/tests/sched_timers_idem.rs`, `StdDir` `SyncMode::Os` on the 12-vCPU Linux KVM host, `/proc/self/status` `VmRSS`/`VmHWM` including `DiskStore` memtables, `BlockCache`, and `10`-bit/key per-run filters; raw output: `bench/results/0.4.1/ttl-idempotency-rss.txt`):**

| run | configuration | spilled / on-disk `.run` footprint | `estimated_ram_bytes` | Bloom O(1) negative reject rate | process `VmRSS` (`0` -> `20%` -> `100%`) | peak process `VmHWM` |
|---|---|---|---|---|---|---|
| `1,000,000` keys (CI, `test` `opt-level = 1`) | `ram_cap = 2,048`, `4 MiB` CountingBloom (`4 × 1,048,576`), `8 MiB` `table_bytes`, `4 MiB` `BlockCache` | `997,952` spilled across `95` `.run` files (`878.36 MiB` on disk) | `4.23 MiB` | `843 / 1,000` (`84.3%`) | `~5.8 MiB` -> `78.23 MiB` (`200k`) -> **`108.56 MiB`** (`1M`) | **`111.60 MiB`** (`12.7%` of on-disk) |
| `10,000,000` keys (`#[ignore]`, `--release`) | `ram_cap = 4,096`, `64 MiB` CountingBloom (`4 × 16,777,216`), `16 MiB` `table_bytes`, `16 MiB` `BlockCache` | `9,995,904` spilled across `733` `.run` files (`13,814.19 MiB` = `13.49 GiB` on disk) | `64.47 MiB` | `956 / 1,000` (`95.6%`) | `5.80 MiB` -> `238.72 MiB` (`2M`) -> **`517.72 MiB`** (`10M`) | **`536.89 MiB`** (`~54 B/key`, `< 3.9%` of on-disk) |
| `Engine` `1,000,000` keys (CI, `crates/engine/tests/ttl_idem.rs`) | `Engine` + `DiskStore` spillover (`ram_cap = 2,048`, `4 MiB` CountingBloom, `8 MiB` `table_bytes`, `4 MiB` `BlockCache`, `idem_entries = 64`) | `997,952` spilled across `95` `.run` files (`877.70 MiB` on disk, `17.50 s`) | `~4.2 MiB` | CountingBloom + `DiskStore` filter fast path | `~5.8 MiB` -> `72.34 MiB` (`200k`) -> **`102.33 MiB`** (`1M`) | **`105.41 MiB`** (`12.0%` of on-disk) |
| `Engine` `10,000,000` keys (`#[ignore]`, `--release`, `crates/engine/tests/ttl_idem.rs`) | `Engine` + `DiskStore` spillover (`ram_cap = 4,096`, `64 MiB` CountingBloom, `16 MiB` `table_bytes`, `16 MiB` `BlockCache`, `idem_entries = 64`) | `9,995,904` spilled across `733` `.run` files (`13,813.27 MiB` = `13.49 GiB` on disk, `411.08 s`) | `~64.5 MiB` | CountingBloom + `DiskStore` filter fast path | `~5.8 MiB` -> `240.32 MiB` (`2M`) -> **`515.85 MiB`** (`10M`) | **`535.00 MiB`** (`~54 B/key`, `< 3.9%` of on-disk) |

**Idle Linux `kTLS` + `io_uring` `UringRecvRing` TLS 1.3 (`X25519MLKEM768`) + WebSocket server per-connection memory across `1,000` live connections (`crates/server/tests/ktls_uring_ws.rs`, external helper client process so server heap and `/proc/self/status` `VmRSS` measure server memory alone, Linux `6.8.0-151-generic` on the 12-vCPU KVM host, D754; raw output: `bench/results/0.4.1/ktls-uring-ws-rss.txt`):**

| profile | `ktls_active` / `uring_armed` / `tls_slab_pooled` | server heap delta (`1,000` conns) | server heap / conn | server `VmRSS` delta (`1,000` conns) | server `VmRSS` / conn | target (`< 4–8 KiB/conn`) |
|---|---|---|---|---|---|---|
| `--release` (`opt-level = 3`, thin LTO) | `1,000` / `1,000` / `0` (`128 × 4 KiB` shared `ProvidedBufPool`) | `2,922,944 B` (`31,077,022 -> 33,999,966 B`) | **`2,922 B`** (`2.85 KiB`) | `3,188 KiB` (`43,264 -> 46,452 KiB`) | **`3,264 B`** (`3.19 KiB`) | **met** (`< 4 KiB`) |
| `test` (`opt-level = 1`, debug) | `1,000` / `1,000` / `0` (`128 × 4 KiB` shared `ProvidedBufPool`) | `2,931,104 B` (`31,077,236 -> 34,008,340 B`) | **`2,931 B`** (`2.86 KiB`) | `3,196 KiB` (`50,696 -> 53,892 KiB`) | **`3,272 B`** (`3.20 KiB`) | **met** (`< 4 KiB`) |

**Single-host fleet smoke (`node --placement ring:3` + `drive`, in memory, NO SCALE CLAIM; raw output: `bench/results/0.3.0/storage-rdma-blob-view-scoped-fleet.txt`):**

Running 3, 6, and 9 nodes plus `drive` simultaneously on one 12-vCPU shared KVM
guest drove host load to `17.04` and triggered `NotLeader` churn. These figures
verify multi-node routing only and make **no claim of horizontal scale**:

| fleet (in memory, one host) | 16 × 1,024 run 1 / run 2 (`NotLeader`) | 1 × 1 run 1 / run 2 (`NotLeader`) |
|---|--:|--:|
| `n = 3` (`4` partitions) | `1,262,550/s` (`8,128`) / `874,498/s` (`8,145`) | `5,434/s` (`2`) / `5,003/s` (`5,444`) |
| `n = 6` (`8` partitions) | `649,292/s` (`6,290`) / `652,474/s` (`401,158`) | `3,801/s` (`4,154`) / `3,342/s` (`1,893`) |
| `n = 9` (`12` partitions) | `509,990/s` (`1,032,449`) / `479,067/s` (`11,671`) | `3,915/s` (`7,826`) / `2,844/s` (`1,124`) |

### 0.4.1 targeted A/Bs, breakdowns, and scale runs

Measured on the 12-vCPU Linux KVM host in `--release` mode (`ulimit -n 1048576`,
1-min load averages noted per suite; *closed-loop percentiles exclude commands a
stall would have delayed*). These runs close the deferred measurement, A/B, and
harness gaps recorded prior to `0.4.1` (`D899–D907`).

**Keyed hash micro-benchmark (`zr-bench scoped --case hash --seconds 1.0`, load `1.74 → 1.68`, `D899`, `#354`; raw output: `bench/results/0.4.1/scoped-hash-admit-router-parity.txt`):**

| key bytes | `hash64` (`ns/key`, `Mkeys/s`) | `siphash13` (`ns/key`, `Mkeys/s`) | `siphash24_128` (`ns/key`, `Mkeys/s`) |
|---:|---:|---:|---:|
| `16` | `6.27` (`159.38`) | `14.19` (`70.47`) | `18.03` (`55.45`) |
| `64` | `34.94` (`28.62`) | `21.46` (`46.59`) | `30.93` (`32.33`) |
| `256` | `209.68` (`4.77`) | `49.65` (`20.14`) | `81.38` (`12.29`) |

`SipHash-1-3` adds `7.9 ns` on 16-byte keys while running faster than FNV-1a at
64 B (`1.6×`) and 256 B (`4.2×`); both `SipHash-1-3` routing and
`SipHash-2-4-128` idempotency derivation are kept.

**Always-on latency histograms A/B (`--histograms on` vs `off`, 8 interleaved rounds each, load `1.32 → 3.7`, `D900`, `#355`; raw output: `bench/results/0.4.1/histograms-ab.txt`):**

| row (`#6`) | `on` med rate (`p50` / `p99` µs) | `off` med rate (`p50` / `p99` µs) | delta rate (`on` wins) | delta `p50` / `p99` |
|---|---:|---:|---:|---:|
| `closed` mem, `4 × 64` | `1,437,406/s` (`106.5` / `4,063.2`) | `1,415,234/s` (`108.5` / `4,063.2`) | `+1.57%` (`4/8`) | `-1.93%` / `0.00%` |
| `closed` mem, `1 × 1` | `96,522/s` (`4.5` / `34.3`) | `96,398/s` (`4.5` / `35.3`) | `+0.13%` (`6/8`) | `-1.10%` / `-2.83%` |
| `closed` dir (`--sync full`), `4 × 64` | `183,222/s` (`1,376.3` / `2,588.7`) | `181,786/s` (`1,376.3` / `2,588.7`) | `+0.79%` (`5/8`) | `0.00%` / `0.00%` |
| `closed` dir (`--sync full`), `1 × 1` | `6,000/s` (`121.8` / `1,179.6`) | `6,000/s` (`123.9` / `1,179.6`) | `0.00%` (`3/8`) | `-1.65%` / `0.00%` |
| `network` tcp, `1` client | `16,744/s` (`53.8` / `102.4`) | `16,874/s` (`51.2` / `112.6`) | `-0.77%` (`4/8`) | `+4.98%` / `-9.06%` |
| `network` tcp, `16` clients | `87,732/s` (`100.4` / `3,932.2`) | `88,085/s` (`102.4` / `3,932.2`) | `-0.40%` (`4/8`) | `-1.95%` / `0.00%` |

All six rows are flat within noise; always-on `AtomicHistogram` (`latency_histograms = true` default) is kept.

**Edge-thread `schedstat` CPU per request (`zr-bench network --partitions 4 --edges 4 --clients 16`, in memory, load `1.05 → 5.62`, `D901`, `#380`; raw output: `bench/results/0.4.1/network-cpu-and-breakdown.txt`):**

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

**Single-node WAL Part C flags A/B (`ext4` buffered `io_uring`, `--sync full`, 8 interleaved rounds each, `D902`, `#402`; raw output: `bench/results/0.4.1/wal-flags-ab.txt`):**

| arm | loop | treatment med rate (`p50` / `p99` µs) | baseline med rate (`p50` / `p99` µs) | delta rate (wins) | delta `p50` / `p99` |
|---|---|---:|---:|---:|---:|
| `--writes-in-flight 4` vs `1` | `4 × 64` | `98,206/s` (`2,752.5` / `4,325.4`) | `184,084/s` (`1,376.3` / `2,555.9`) | **`-46.65%`** (`0/8`) | `+99.99%` / `+69.23%` |
| `--writes-in-flight 4` vs `1` | `1 × 1` | `5,998/s` (`122.9` / `1,179.6`) | `6,000/s` (`122.9` / `1,179.6`) | `-0.03%` (`3/8`) | `0.00%` / `0.00%` |
| `--reuse-segments 4` vs `0` (`512 B`) | `4 × 64` | `159,308/s` (`1,556.5` / `3,178.5`) | `159,622/s` (`1,540.1` / `3,080.2`) | `-0.20%` (`4/8`) | `+1.06%` / `+3.19%` |
| `--reuse-segments 4` vs `0` (`512 B`) | `1 × 1` | `5,974/s` (`118.8` / `1,179.6`) | `5,973/s` (`135.2` / `1,179.6`) | `+0.02%` (`3/8`) | `-12.13%` / `0.00%` |

Defaults remain `log_writes_in_flight = 1` (decisive on buffered `ext4`) and
`log_reuse_segments = 0` (opt-in pooling exposed via `RuntimeConfig::log_reuse_segments`).

**Per-stamp network latency breakdown (`zr-bench network --features latency-breakdown --partitions 4 --edges 4 --depth 1 --seconds 5`, `D903`, `#403`; raw output: `bench/results/0.4.1/network-cpu-and-breakdown.txt`):**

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

**3-node `max_batches` scale & `SegmentReader` seek benchmarks (`D905`, `#445`, `#466`, load `1.68 → 2.12`; raw output: `bench/results/0.4.1/segment-seek-and-log-limit.txt`):**

- `zr-bench scoped --case log-limit`: 3-node group with default `max_batches = 1,048,576` committed **`1,100,000` batches in `2.02 s` with `0` refusals**. Cold `SegmentStore::boot` + `Replica::new` restart (4,096 retained batches): Depth A (`100,000` released) **`p50 19.31 ms` / `p99 19.73 ms`**; Depth B (`1,100,000` released) **`p50 18.28 ms` / `p99 18.69 ms`**.
- `zr-bench scoped --case segment-seek` (`StdDir`, `SyncMode::Os`, `10,000` random seeks):

| batches | segments | seeks | mean (µs) | `p50` (µs) | `p99` (µs) | `dir_lists` |
|---:|---:|---:|---:|---:|---:|---:|
| `1,000` | `3` | `10,000` | `2.27` | `1.85` | `7.93` | `0` |
| `100,000` | `106` | `10,000` | `8.42` | `8.06` | `17.41` | `0` |
| `1,000,000` | `1,043` | `10,000` | `9.15` | `9.21` | `17.41` | `0` |

**RM-23 `cluster` `schedstat` CPU A/B (`--direct-send on` vs `off`, 8 interleaved rounds each, load `3.15 → 3.42`, `D906`, `#446`; raw output: `bench/results/0.4.1/cluster-direct-send-cpu-ab.txt`):**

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

**Background scrub 3-way cost & `16 MiB/s` confirmation (`scrub_cost`, 64 MiB direct-write log, 2 s loop, 8 interleaved rounds, `D907`, `#450`; raw output: `bench/results/0.4.1/scrub-cost-ab.txt`):**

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
- One-pass `zr_state::parity::find_damage` vs two-pass frame + `mismatched` (8 interleaved rounds, `#469`; raw output: `bench/results/0.4.1/scoped-hash-admit-router-parity.txt`):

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

Linux server rows were measured on 1 December 2026 (UTC) with release builds of
the work since 0.2.0 at commit `46f3cf3`, and at `eab2d4b` where named, against
0.2.0 (`975ab37`), preserving their original raw outputs under
`bench/results/since-0.2.0/linux-{roadmap,extra,bell}.txt`. Mac rows were
re-measured on 24 December 2026 (UTC) on the same Apple M1 16 GB macOS 26.6.2
machine at those same commits (`975ab37`, `46f3cf3`, `eab2d4b`) under
`bench/results/since-0.2.0/mac-{allocs,memory-and-network,shared-flush}.txt`
(load average `2.33–43.44` while settling from earlier desktop work). `eab2d4b`
changes only the helper thread that writes the log where io_uring is not used
(D489). One run at a time: the cases that compare two builds ran in rounds,
the order turning from one round to the next, and each durable run had a new,
empty directory. On the Linux server the rest of the machine kept 0.16 to 0.78
cores busy on average during a run, 1.60 at most in any second, and each run
waited for a one-minute load of 4 or less. D490 to D496 set the figures
against the roadmap's criteria (see D888 and `TODO.md` for the latency and NVMe
parts of D491–D494 that remain open pending dedicated hardware).

### Allocations per command

`zr-bench allocs`, after a warm-up over 10,000 keys. Raw output:
`bench/results/since-0.2.0/linux-roadmap.txt` (Linux server),
`bench/results/since-0.2.0/mac-allocs.txt` (Mac, 24 December 2026).

| machine | commit | log | run 1 | run 2 |
|---|---|---|--:|--:|
| Linux server | 46f3cf3 | memory | 2,123 for 3,898,167: 0.00 | 2,538 for 4,671,888: 0.00 |
| Linux server | 46f3cf3 | `--sync full` | 105 for 481,452: 0.00 | 110 for 406,112: 0.00 |
| Linux server | 46f3cf3 | `--sync os` | 106 for 411,457: 0.00 | 107 for 428,291: 0.00 |
| Mac | 46f3cf3 | memory | 939 for 1,579,839: 0.00 | 901 for 1,575,439: 0.00 |
| Mac | 46f3cf3 | `--sync full` | 54 for 6,249: 0.01 | 49 for 5,769: 0.01 |
| Mac | 46f3cf3 | `--sync os` | 7,572 for 787,277: 0.01 | 6,595 for 686,253: 0.01 |
| Mac | eab2d4b | memory | 908 for 1,536,470: 0.00 | 897 for 1,600,134: 0.00 |
| Mac | eab2d4b | `--sync full` | 0 for 6,534: 0.00 | 0 for 6,542: 0.00 |
| Mac | eab2d4b | `--sync os` | 156 for 780,550: 0.00 | 157 for 720,474: 0.00 |

### The log in memory

The closed loop, four rounds. Latency in µs. *Note: closed-loop percentiles
exclude commands a stall would have delayed.*

On the Linux server (raw output: `bench/results/since-0.2.0/linux-roadmap.txt`):

| round | 0.2.0, 4 × 64 | p50 | p99 | now, 4 × 64 | p50 | p99 | 0.2.0, 1 × 1 | p50 | p99 | now, 1 × 1 | p50 | p99 |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 (0.2.0 first) | 1,750,562 | 124.9 | 409.6 | 3,274,480 | 60.4 | 254.0 | 278,253 | 1.2 | 20.0 | 496,265 | 1.5 | 3.9 |
| 2 (now first) | 1,930,618 | 116.7 | 303.1 | 3,019,521 | 67.6 | 278.5 | 220,092 | 1.6 | 20.0 | 460,765 | 1.7 | 3.6 |
| 3 (0.2.0 first) | 2,000,445 | 110.6 | 294.9 | 3,070,343 | 67.6 | 278.5 | 197,170 | 1.8 | 22.0 | 415,430 | 1.8 | 4.6 |
| 4 (now first) | 1,902,209 | 114.7 | 335.9 | 2,976,722 | 67.6 | 286.7 | 231,898 | 1.6 | 20.0 | 432,661 | 1.8 | 4.2 |

On the Mac (raw output: `bench/results/since-0.2.0/mac-memory-and-network.txt`,
24 December 2026; *closed-loop percentiles exclude commands a stall would have
delayed*):

| round | 0.2.0, 4 × 64 | p50 | p99 | now, 4 × 64 | p50 | p99 | 0.2.0, 1 × 1 | p50 | p99 | now, 1 × 1 | p50 | p99 |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 (0.2.0 first) | 1,765,484 | 122.9 | 589.8 | 2,083,931 | 112.6 | 368.6 | 278,851 | 2.0 | 25.1 | 353,009 | 1.6 | 24.1 |
| 2 (now first) | 1,774,133 | 122.9 | 483.3 | 2,072,721 | 110.6 | 417.8 | 274,492 | 2.0 | 26.1 | 370,343 | 1.6 | 23.0 |
| 3 (0.2.0 first) | 1,756,191 | 127.0 | 491.5 | 2,137,264 | 104.4 | 409.6 | 258,982 | 2.0 | 29.2 | 253,083 | 1.6 | 51.2 |
| 4 (now first) | 1,615,652 | 135.2 | 557.1 | 1,560,236 | 139.3 | 639.0 | 138,339 | 2.0 | 98.3 | 191,178 | 2.0 | 84.0 |

### The native protocol, one command on each client's way

Sixteen clients and one client, against four edge threads, four rounds.
Latency in µs. *Note: closed-loop percentiles exclude commands a stall would
have delayed.*

On the Linux server (raw output: `bench/results/since-0.2.0/linux-roadmap.txt`):

| round | 0.2.0, 16 clients | p50 | p99 | now, 16 clients | p50 | p99 | 0.2.0, 1 client | p99 | now, 1 client | p99 |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 (0.2.0 first) | 183,719 | 73.7 | 286.7 | 202,558 | 69.6 | 221.2 | 15,988 | 249.9 | 18,027 | 155.6 |
| 2 (now first) | 193,725 | 71.7 | 241.7 | 191,263 | 69.6 | 303.1 | 18,865 | 143.4 | 19,847 | 147.5 |
| 3 (0.2.0 first) | 186,572 | 73.7 | 245.8 | 197,356 | 69.6 | 278.5 | 20,001 | 135.2 | 18,252 | 167.9 |
| 4 (now first) | 184,106 | 73.7 | 278.5 | 185,373 | 73.7 | 262.1 | 18,447 | 135.2 | 18,675 | 155.6 |
| mean, and median p99 | 187,030 | | 262.1 | 194,138 | | 270.3 | 18,325 | 139.3 | 18,700 | 155.6 |

On the Mac (raw output: `bench/results/since-0.2.0/mac-memory-and-network.txt`,
24 December 2026; *closed-loop percentiles exclude commands a stall would have
delayed*):

| round | 0.2.0, 16 clients | p50 | p99 | now, 16 clients | p50 | p99 | 0.2.0, 1 client | p99 | now, 1 client | p99 |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 (0.2.0 first) | 115,246 | 118.8 | 655.4 | 108,944 | 108.5 | 688.1 | 26,167 | 100.4 | 25,525 | 104.4 |
| 2 (now first) | 117,952 | 102.4 | 671.7 | 101,830 | 135.2 | 475.1 | 26,035 | 102.4 | 25,442 | 110.6 |
| 3 (0.2.0 first) | 102,329 | 108.5 | 655.4 | 118,654 | 94.2 | 802.8 | 25,944 | 102.4 | 12,335 | 393.2 |
| 4 (now first) | 62,900 | 116.7 | 1,900.5 | 96,540 | 147.5 | 655.4 | 17,413 | 196.6 | 20,932 | 127.0 |
| mean, and median p99 | 99,607 | | 663.5 | 106,492 | | 671.8 | 23,890 | 102.4 | 21,058 | 118.8 |

### The native protocol, many commands on each client's way

Sixteen clients against four edge threads, each with `--depth` commands on
its way, sent in batches of `--batch` or one at a time. Latency in µs. *Note:
closed-loop percentiles exclude commands a stall would have delayed.*

On the Linux server, depths 8 to 32 ran after the rest, the same night (raw
output: `bench/results/since-0.2.0/linux-extra.txt` for depths 8–32,
`bench/results/since-0.2.0/linux-roadmap.txt` for depth 64):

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

On the Mac, depths 8 to 32 at `eab2d4b` and depth 64 at `46f3cf3` (raw output:
`bench/results/since-0.2.0/mac-memory-and-network.txt`, 24 December 2026;
*closed-loop percentiles exclude commands a stall would have delayed*):

| run | depth | batch | commands/s | failed | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| 1 | 8 | 8 | 355,358 | 0 | 188.4 | 442.4 | 1,474.6 | 5,505.0 | 24,991.8 |
| 2 | 8 | 8 | 242,357 | 0 | 368.6 | 720.9 | 2,359.3 | 8,388.6 | 58,869.8 |
| 1 | 16 | 16 | 563,955 | 0 | 294.9 | 573.4 | 1,802.2 | 6,553.6 | 27,605.2 |
| 2 | 16 | 16 | 427,437 | 0 | 258.0 | 671.7 | 3,211.3 | 15,204.4 | 102,013.1 |
| 1 | 32 | 32 | 838,477 | 0 | 434.2 | 917.5 | 2,818.0 | 7,340.0 | 14,041.5 |
| 2 | 32 | 32 | 1,074,656 | 0 | 352.3 | 655.4 | 1,409.0 | 2,818.0 | 15,542.7 |
| 1 | 64 | none | 1,031,758 | 0 | 589.8 | 1,966.1 | 7,471.1 | 31,981.6 | 57,609.6 |
| 2 | 64 | none | 946,203 | 0 | 466.9 | 2,359.3 | 8,912.9 | 25,165.8 | 160,909.4 |
| 3 | 64 | none | 1,165,661 | 0 | 639.0 | 1,507.3 | 5,242.9 | 14,417.9 | 57,040.5 |
| 4 | 64 | none | 1,060,366 | 0 | 606.2 | 1,867.8 | 6,946.8 | 20,447.2 | 60,730.4 |
| 1 | 64 | 64 | 1,575,812 | 0 | 401.4 | 786.4 | 2,293.8 | 7,995.4 | 23,156.0 |
| 2 | 64 | 64 | 1,445,146 | 0 | 475.1 | 1,032.2 | 2,359.3 | 6,422.5 | 25,997.0 |
| 3 | 64 | 64 | 1,149,948 | 0 | 573.4 | 1,278.0 | 3,670.0 | 11,534.3 | 33,256.3 |
| 4 | 64 | 64 | 1,501,541 | 0 | 499.7 | 884.7 | 2,064.4 | 6,553.6 | 59,635.6 |

### A durable log on the Linux server

`closed --dir DIR --sync full` (`fdatasync` on the KVM virtual disk with a
write-back cache; host cache flush and power-loss durability unknown), 16 rounds of five runs: 0.2.0, and the
work since with rings set up as in 0.2.0 and no bell
(`--direct-io off --ring plain --bell off`), by default, with
`--direct-io on`, and with `--bell off`. Round 1 ran them in the order of
the columns below, and each round after started one column further on:
round 2 with plain rings, round 3 by default, and so on. The disk was
synced and the directories removed after each round. Raw output:
`bench/results/since-0.2.0/linux-roadmap.txt`.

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

1 × 1, p99 in µs (raw output: `bench/results/since-0.2.0/linux-roadmap.txt`;
*closed-loop percentiles exclude commands a stall would have delayed*):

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

1 × 1, p50 in µs (raw output: `bench/results/since-0.2.0/linux-roadmap.txt`;
*closed-loop percentiles exclude commands a stall would have delayed*):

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
turns, no 0.2.0. Latency in µs (raw output:
`bench/results/since-0.2.0/linux-bell.txt`; *closed-loop percentiles exclude
commands a stall would have delayed*):

| variant | 1 × 1, commands/s, mean | p50, median | p99, median | p99, lowest | p99, highest | 4 × 64, commands/s, median |
|---|--:|--:|--:|--:|--:|--:|
| default | 3,732 | 251.9 | 802.8 | 516.1 | 966.7 | 471,076 |
| `--bell off` | 3,676 | 249.9 | 761.9 | 557.1 | 1,441.8 | 440,826 |
| `--direct-io on` | 4,135 | 221.2 | 737.2 | 442.4 | 1,310.7 | 419,094 |
| `--direct-io on --bell off` | 3,257 | 266.2 | 819.2 | 655.4 | 1,867.8 | 260,212 |

### Shared full flushes on the Mac

`closed --partitions 4 --dir DIR --sync full` (`F_FULLFSYNC` on the Apple M1
internal SSD, flushing the drive cache; power-loss safe), with `--shared-flush on`,
with `--shared-flush off`, and 0.2.0, 4 × 64, commands/s. Raw output:
`bench/results/since-0.2.0/mac-shared-flush.txt` (24 December 2026). Eight
rounds at `46f3cf3`:

| round | 0.2.0 | not shared | shared |
|---|--:|--:|--:|
| 1 | 12,292 | 12,313 | 31,157 |
| 2 | 7,903 | 10,746 | 29,838 |
| 3 | 12,652 | 12,191 | 31,970 |
| 4 | 12,568 | 12,511 | 32,013 |
| 5 | 12,589 | 12,906 | 19,950 |
| 6 | 12,652 | 12,589 | 32,263 |
| 7 | 12,795 | 12,296 | 32,955 |
| 8 | 12,142 | 10,379 | 31,351 |
| mean | 11,949 | 11,991 | 30,187 |
| lowest | 7,903 | 10,379 | 19,950 |
| highest | 12,795 | 12,906 | 32,955 |
| highest ÷ lowest | 1.62 | 1.24 | 1.65 |

Two rounds at `eab2d4b` (raw output:
`bench/results/since-0.2.0/mac-shared-flush.txt`, 24 December 2026):

| round | 0.2.0 | not shared | shared |
|---|--:|--:|--:|
| 1 | 12,947 | 12,792 | 32,231 |
| 2 | 11,466 | 12,697 | 32,505 |
| mean | 12,206 | 12,744 | 32,368 |
| lowest | 11,466 | 12,697 | 32,231 |
| highest | 12,947 | 12,792 | 32,505 |
| highest ÷ lowest | 1.13 | 1.01 | 1.01 |

### A group of three replicas

`cluster --partitions 4 --threads T --depth D`, in memory and with
`--dir DIR --sync full` (`fdatasync` on the Linux server's KVM virtual disk with
a write-back cache; host cache flush and power-loss durability unknown), on the
Linux server, two runs each. Raw output:
`bench/results/since-0.2.0/linux-roadmap.txt`. The three replicas run in one
process and talk over loopback TCP. Each row gives T callers with D commands on
their way each, then one caller with one command at a time. Latency in µs.
*Note: closed-loop percentiles exclude commands a stall would have delayed:*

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
  against 20.0. The Mac (24 December 2026) answered 1,963,538 against 1,727,865,
  and 291,903 against 237,666 one at a time.
- Allocations per command are 0.00 on both machines, in memory and on
  disk, at `eab2d4b` on the Mac (0.01 on disk before D489) and at
  `46f3cf3` on the Linux server: at most one allocation in about 1,700
  commands (D490). 0.2.0 made 7.00 to 10.42 per command, 2 of them the
  benchmark's own keys (D253).
- With one command on each client's way the native protocol makes as many
  commands a second as 0.2.0, or a few percent more (D491). With many on
  their way it passes 1,000,000 commands/s from a depth of 32 on both
  machines (second run on the Mac), and makes 1,885,464 to 2,385,708 on the
  Linux server at a depth of 64 in batches of 64. But then each command waits
  for the others ahead of it: 1,024 on their way at 2,092,737/s is 489 µs on
  average (D492).
- On the Linux server a durable log's figures are set by its virtual disk.
  The first run after the disk is synced is about 2.5 times as fast as
  the ones after it (medians), for 0.2.0 as much as for the work since
  (D494). The bell made single commands slower in the first session and
  not in the second (D495).
- On the Mac four partitions that share their full flushes make 2.5 to
  2.7 times what 0.2.0 makes, about four writes for each flush (D496).
- A group of three replicas on one machine passes 500,000 durable commands
  a second with 4,096 commands on their way, at a p50 of about 7 ms (D493).

## The Mac

### The log in memory: the engine alone

Raw output: `bench/results/0.2.0/mac.txt`. Latency in µs. *Note: closed-loop rows (`closed`, `network`, `HTTP/3`) exclude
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

Latency in ms. Raw output: `bench/results/0.2.0/mac.txt`. *Note: closed-loop rows (`closed`, `network`) exclude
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

Raw output: `bench/results/0.2.0/mac.txt`. A full flush empties the cache of the whole drive, so the flushes of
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

`--sync os` (`fsync` on the Apple M1 internal SSD). Raw output:
`bench/results/0.2.0/mac.txt`. The data reaches the drive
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

Raw output: `bench/results/0.2.0/linux.txt`. Latency in µs. *Note: closed-loop rows (`closed`, `network`, `HTTP/3`) exclude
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

`--sync full`, the default, is `fdatasync` on Linux (D28). Raw output:
`bench/results/0.2.0/linux.txt`. It waits until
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

Raw output: `bench/results/0.2.0/linux.txt`. *Note: closed-loop percentiles exclude commands a stall would have delayed.*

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
power-loss safe). Raw output: `bench/results/0.2.0/linux.txt`. On Linux `fsync` issues the same virtual-disk cache flush as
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
take to come back at once. Re-run and archived on **24 December 2026** on the
Linux server of the table at the top, which other work shared. Both ends of
every connection were on that machine, over the loopback interface: a server
with one edge thread, unless a table says otherwise, and a holder that opens
the connections and keeps them, two processes of `zr-bench connections`,
release builds. The figures are for the connections that were held, and are
no claim for more. One run each, unless more are shown.

### Resident memory over plain TCP

The runs were made at commit `9506dc51` (which matches `b3ad0f2` in library,
server, and transport code and adds only `zr-bench connections` options). The
machine's one-minute load was `0.42` to `6.27` across the runs. Raw output:
`bench/results/connections-held/plain-rss.txt`.

A figure is the server's resident memory (`VmRSS` in `/proc/<pid>/status`)
with N connections held, less that with none, over N. A fresh connection is
set up and has had one request of 4 bytes answered. The kernel's memory for
the sockets is not in the figures: for the whole machine, with both ends of
every connection on it, `Slab` in `/proc/meminfo` grew by `7.55` to `8.27 KiB`
(`8.22 KiB` at 100,000 plain; `7.44` to `8.19 KiB` over TLS) for each
connection held.

| Connections held | Fresh | After one request of 65,536 bytes and its answer of as many on each | The same 20 s later |
|--:|--:|--:|--:|
| 10,000 | 1,617 bytes | 132,943 bytes | 132,943 bytes |
| 50,000 | 1,601 bytes | 132,811 bytes | 132,811 bytes |
| 100,000 | 1,598 bytes | 132,966 bytes | 132,966 bytes |

One run each. The three lie on one line in both states: the line through
the first and the last gives the server's memory at 50,000 within 0.2%.

What a connection keeps depends on the size of what it carried. With 10,000
held, one run each (raw output: `bench/results/connections-held/plain-rss.txt`):

| Request and answer, each | Resident memory a connection, after it | More than a fresh connection |
|--:|--:|--:|
| 60,000 bytes | 241,797 bytes | 240,187 bytes |
| 65,000 bytes | 261,829 bytes | 260,213 bytes |
| 65,536 bytes | 132,943 bytes | 131,326 bytes |

A connection keeps four times what it carried each way, up to a request and
an answer just under 64 KiB, after which it keeps about 262 kB. After ones
of exactly 65,536 bytes it keeps two times 64 KiB. None of it was given
back in the 20 s a connection was watched. Larger requests were not
measured.

The largest of these was held by 50,000 connections as well: after 65,000
bytes each way a connection kept `261,784` bytes (fresh `1,598` bytes).

### Resident memory over TLS

The same server takes the native protocol over TLS when it is given
`--cert`: TLS 1.3 with `TLS13_AES_256_GCM_SHA384` and X25519, a certificate
for `localhost` signed by its own ECDSA P-256 key. The figures are counted
as above (1-min load `0.31–1.00`; raw output:
`bench/results/connections-held/tls-rss.txt`).

| Connections held | Fresh | After 60,000 bytes each way | After 65,536 bytes each way |
|--:|--:|--:|--:|
| 10,000 | 10,329 and 10,331 bytes | 193,052 bytes | 227,328 bytes |
| 50,000 | 10,186 and 10,184 bytes | 192,876 bytes | 227,540 bytes |
| 100,000 | 10,162 bytes | not held | not held |

A fresh connection over TLS costs the server about 8.6 kB more than one
over plain TCP. After an exchange the two do not move alike: over TLS the
larger exchange keeps more, 227–228 kB against 193 kB, and over plain TCP it
keeps less, 133 kB against 242 kB. Nothing was given back in the 20 s a
connection was watched, and the two rungs agree within 0.2%.

The exchanges were not made at 100,000. A client of zero-rs that is dropped
says in TLS that it is leaving, so over TLS the holder keeps every client,
and a client kept 126 to 137 kB of the holder's resident memory after such
an exchange (29 kB before it). With both ends on one machine, 100,000
connections would have taken 32 to 36 GB of the 36 GB it had available.

### Processor time

The server's processor time is its user and system time in
`/proc/<pid>/stat`, read before and after and divided by what was done in
between. Raw output: `bench/results/connections-held/handshakes-and-pings.txt`
(plus accept timings across `bench/results/connections-held/plain-rss.txt`,
`bench/results/connections-held/tls-rss.txt`,
`bench/results/connections-held/busy-beside-held.txt`, and
`bench/results/connections-held/storm-50k.txt`).

| What the server did | Its processor time for one | Runs |
|---|--:|--:|
| Took a connection over plain TCP | 78.8 to 97.0 µs | 21 |
| Took a connection over TLS | 243.0 to 299.8 µs | 9 |
| A handshake of TLS alone, in full | 150.0 to 180.5 µs, mean 158.2 | 6 |
| A handshake of TLS alone, resumed | 145.0 to 157.0 µs, mean 150.9 | 6 |
| Answered a ping, with 10,000 held | 18.5 and 19.2 µs | 2 |
| Answered a ping, with 50,000 held | 19.1 and 18.8 µs | 2 |
| Answered a ping, with 99,996 held | 17.3 to 18.9 µs | 7 |

To take a connection the server accepts it, sets the protocol up and
answers one request of 4 bytes; over TLS a handshake in full comes first.
The holder made them from 4 threads, 10,000 to 100,000 in a run, at `17,622`
to `27,485` a second over plain TCP and `4,966` to `7,202` over TLS.

A handshake alone is a connection made and ended as soon as the handshake
is over and the server's session tickets are read, 20,000 in a run from 4
threads. In 0.3.x a client of zero-rs built its TLS settings anew for every
connection and so resumed no session; those earlier classical-ECDHE runs were
made with the TLS library itself and one store of sessions for all of them.
The twelve runs alternated, full and resumed, six against each of two
servers. Under classical ECDHE alone, a resumed handshake cost the server what
a full one did, to within what the runs could tell: the means differed by 4.6%,
and runs of one kind by up to 20%. In TLS 1.3 a resumed handshake still
exchanges keys, and what it saved a classical-ECDHE server was one signature
with an ECDSA P-256 key. A server with an RSA key was not measured in 0.2.0;
see below for 0.4.1 RSA-2048 vs ECDSA P-256 figures (`D904`, `#404`).

Starting in 0.4.1 (D746), `Server` defaults to hybrid post-quantum
`TlsProfile::HybridPq` (`X25519MLKEM768` + `TLS13_AES_256_GCM_SHA384`) with
stateless 256-bit `Aes256GcmTicketer` tickets, and `zero-rs-client` reuses its
session cache across in-place reconnects and across connections sharing a
`TlsSessionCache` (performing a full `X25519MLKEM768` initial handshake and
switching to X25519 + 256-bit PSK `fast_resume` once a ticket is cached,
falling back to `X25519MLKEM768` on ticket rejection). Four alternating
`--release` runs of `zr-bench connections --handshakes 4000 --threads 4` on
16 December 2026 (Linux x86_64 shared build server, load `4.26–4.76`;
reference bare-metal NVMe/host validation tracked in `#520`; raw output:
`bench/results/0.4.1/tls-hybrid-pq-resumption.txt`) measured:

| Mode | Resumed | Negotiated key exchange | Wall time (`4,000` handshakes) | Throughput | Server CPU / handshake (total; user / sys) |
|---|--:|---|--:|--:|--:|
| `--resume 0` (run 1) | `0 / 4,000` | `X25519MLKEM768` | `2.15 s` | `1,859 / s` | `440.0 µs` (`230.0 / 210.0 µs`) |
| `--resume 1` (run 1) | `3,996 / 4,000` | `X25519` (+ 256-bit PSK) | `1.69 s` | `2,361 / s` | `352.5 µs` (`170.0 / 182.5 µs`) |
| `--resume 0` (run 2) | `0 / 4,000` | `X25519MLKEM768` | `2.33 s` | `1,714 / s` | `482.5 µs` (`245.0 / 237.5 µs`) |
| `--resume 1` (run 2) | `3,996 / 4,000` | `X25519` (+ 256-bit PSK) | `1.56 s` | `2,563 / s` | `335.0 µs` (`155.0 / 180.0 µs`) |

**RSA-2048 vs ECDSA P-256 (`zr-bench connections --tls-key rsa-2048|ecdsa-p256 --threads 4`, 3 interleaved rounds each, Linux KVM host, load `1.62 → 1.70`, `D904`, `#404`; raw output: `bench/results/0.4.1/tls-rsa2048-vs-ecdsa.txt`):**

| Key type | Mode (`handshakes`, resumed) | Negotiated key exchange | Med throughput | Server CPU / handshake med (range; user / sys) |
|---|---|---|---:|---:|
| `rsa-2048` | full (`2,000`, `0`) | `X25519MLKEM768` | `1,523 / s` | **`650.0 µs`** (`645–670 µs`; `555.0 / 100.0 µs`) |
| `rsa-2048` | resumed (`5,000`, `4,996`) | `X25519` (+ 256-bit PSK) | `5,745 / s` | **`166.0 µs`** (`162–174 µs`; `80.0 / 86.0 µs`, `3.9×` reduction) |
| `ecdsa-p256` | full (`2,000`, `0`) | `X25519MLKEM768` | `4,911 / s` | `195.0 µs` (`185–195 µs`; `105.0 / 85.0 µs`) |
| `ecdsa-p256` | resumed (`5,000`, `4,996`) | `X25519` (+ 256-bit PSK) | `5,901 / s` | `162.0 µs` (`160–164 µs`; `80.0 / 82.0 µs`) |

A ping costs the server the same whatever it holds. Every held connection
sent one in turn, `199,992` to `200,000` in a run from 4 threads, and had its
answer in `66.0` to `73.4 µs` at the median and `101.8` to `114.3 µs` at p99
(`0` failed). A client pings by itself only while a call waits for the server;
one that is left unused sends nothing and is closed after a minute, unless the
program calls `Client::ping` on it. A program that pings each of 100,000
unused clients every 20 s gives the server 5,000 pings a second, about an
eleventh of one processor at `18.5 µs` per ping.

Held connections that said nothing cost the server the same processor time
whether there were 10,000 of them or 99,996: it used `10` to `16 ms/s` across
`5 s` holds (`50–80 ms` in `5.03–5.28 s`), and `10.6` to `11.0 ms/s` over the
`15–75 s` silent waits at `99,996` held (`160 ms / 15.08 s`,
`330 ms / 30.08 s`, `490 ms / 45.08 s`, `800 ms / 75.08 s`).

### A few busy connections beside those held

Four connections each sent requests of 4 bytes one at a time for 10 s,
first with no other connection open, then beside 99,996 held ones that
said nothing: 100,000 in all, the most one edge takes while
`ServerConfig::max_connections` is left at its default. The same server
process and the same four connections both times, and between the making
of the 99,996 and the second measurement a wait of 15 to 75 s (1-min load
`0.74–2.23`, `0` failed; raw output:
`bench/results/connections-held/busy-beside-held.txt`). Latency in µs.
*Note: closed-loop percentiles exclude commands a stall would have delayed.*

| Wait | Held | Requests/s | p50 | p90 | p99 | p99.9 |
|--:|--:|--:|--:|--:|--:|--:|
| 15 s | none | 83,187 | 46.3 | 55.2 | 73.4 | 161.4 |
| | 99,996 | 78,618 | 49.0 | 58.8 | 75.8 | 129.7 |
| 30 s | none | 81,544 | 47.2 | 56.5 | 73.0 | 149.1 |
| | 99,996 | 80,863 | 47.4 | 57.5 | 75.7 | 131.8 |
| 45 s | none | 83,974 | 45.4 | 56.0 | 74.8 | 135.9 |
| | 99,996 | 77,891 | 49.1 | 58.4 | 77.9 | 166.8 |
| 75 s | none | 80,527 | 47.5 | 58.4 | 76.6 | 141.0 |
| | 99,996 | 71,360 | 51.6 | 69.4 | 113.3 | 186.4 |

With none held the four connections ran at `80,527` to `83,974` requests a
second, and with 99,996 held at `71,360` to `80,863` (within `0.8–11.4%`,
lowest at the `75 s` wait). Every held connection was still open at the end
of each run and answered a ping (`0` failed).

### All connections back at once

50,000 held connections were ended at once and made again by 32 threads of
the holder, each with one request of 4 bytes answered and, over TLS, a
handshake in full. The time is from the first connection ended to the last
one back, so the server is still clearing the old ones away when the new
ones arrive. Two runs each (1-min load `1.46–5.83`; raw output:
`bench/results/connections-held/storm-50k.txt`).

| Carrier | Edge threads | All 50,000 back after | Server's processor time for each |
|---|--:|--:|--:|
| plain TCP | 1 | 3.28 and 3.25 s | 73.2 and 72.2 µs |
| plain TCP | 4 | 1.44 and 1.42 s | 89.4 and 86.6 µs |
| TLS | 1 | 9.01 and 9.05 s | 209.0 and 209.6 µs |
| TLS | 4 | 4.00 and 3.71 s | 287.4 and 265.6 µs |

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
docs/SIZING.md calls `f_snap` (D594, issue #467). Re-run and archived on
**24 December 2026** on the Linux server of the table at the top (Linux 6.8,
12 cores, 47 GiB), which other work shared (1-min load `0.10–0.44`), with
`zr-bench snapshot-memory` at `bceef336`, a release build, one partition on
a data folder. Each line is one run in a process of its own. Raw output:
`bench/results/0.4.1/snapshot-memory.txt`. The application keeps a map from an
8-byte number to a 256-byte value, filled by one command per entry; "payload"
is 264 bytes an entry. "Grew" is `VmRSS` once it stopped growing after the
fill, less `VmRSS` before the runtime started; "peak" is `VmHWM`. Every run
with snapshots on had written snapshots: `3` files kept in each (`485.6 MiB`
at `1,000,000` entries and `996.8 MiB` at `2,000,000`).

| Entries | Snapshots | Grew | Grew / payload | Peak resident |
|---|---|---|---|---|
| 1,000,000 | off | 341.8 MiB | 1.36 | 356.8 MiB |
| 1,000,000 | on | 686.7 MiB | 2.73 | 945.8 MiB |
| 2,000,000 | off | 667.3 MiB | 1.33 | 694.1 MiB |
| 2,000,000 | on | 1,337.8 MiB | 2.66 | 1,852.3 MiB |

- **With snapshots on, the state costs `2.01×` (`1,000,000`) and `2.00×`
  (`2,000,000`) what it costs with them off.** Per million entries the cost
  grows by `325.5 MiB` off and `651.1 MiB` on. That is the second copy the
  snapshot follower keeps.
- **The peak is higher, `2.65–2.67×` off's peak,** because the follower holds
  the encoded state while it writes a snapshot. `docs/SIZING.md` now says to
  leave room for that.
- **A map costs more than its payload, about `1.33–1.36×`:** that is the map
  and its allocations, not the engine, and an application's own layout sets
  it.

To run it:

```text
zr-bench snapshot-memory --snapshots off --entries 1000000 --value-bytes 256 --dir /path/a
zr-bench snapshot-memory --snapshots on --entries 1000000 --value-bytes 256 --dir /path/b
```

## Output

All sanitized raw benchmark output files are archived under `bench/results/`
(absolute host paths, usernames, and hostnames scrubbed; no source changes
between the archived runs and this commit):

- `bench/results/0.2.0/`: `mac.txt`, `linux.txt`
- `bench/results/since-0.2.0/`: `linux-roadmap.txt`, `linux-extra.txt`,
  `linux-bell.txt`, `mac-allocs.txt`, `mac-memory-and-network.txt`,
  `mac-shared-flush.txt`
- `bench/results/connections-held/`: `plain-rss.txt`, `tls-rss.txt`,
  `handshakes-and-pings.txt`, `busy-beside-held.txt`, `storm-50k.txt`
- `bench/results/0.3.0/`: `header.txt`, `allocs.txt`, `core-ab.txt`,
  `profiles-and-direct-io.txt`, `network-variants-and-tenant.txt`,
  `cluster-ab.txt`, `connections-protocols-and-giveback.txt`,
  `storage-rdma-blob-view-scoped-fleet.txt`
- `bench/results/0.4.1/`: `cluster-direct-send-cpu-ab.txt`,
  `histograms-ab.txt`, `ktls-uring-ws-rss.txt`,
  `network-cpu-and-breakdown.txt`, `open-loop-blob-pins.txt`,
  `open-loop-blob-sync.txt`, `open-loop-cluster.txt`, `open-loop-compare.txt`,
  `open-loop-drive.txt`, `open-loop-h3.txt`, `open-loop-network.txt`,
  `scoped-drr-and-timer-storm.txt`, `scoped-hash-admit-router-parity.txt`,
  `scoped-observer.txt`, `scoped-seal.txt`, `scrub-cost-ab.txt`,
  `segment-seek-and-log-limit.txt`, `snapshot-memory.txt`,
  `state-restart-and-promotion.txt`, `state-tables-timing.txt`,
  `tls-hybrid-pq-resumption.txt`, `tls-rsa2048-vs-ecdsa.txt`,
  `ttl-idempotency-rss.txt`, `wal-flags-ab.txt`
