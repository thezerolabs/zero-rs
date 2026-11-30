# Benchmarks

Measured on 30 November 2026 with a release build of commit `dbd2d44`, on
two machines: natively on a Mac, not in a container, and on a Linux server.

| | Mac | Linux server |
|---|---|---|
| Machine | Apple M1: 4 performance and 4 efficiency cores, 16 GB | AMD EPYC, 12 virtual CPUs of a KVM guest, 47 GiB |
| System | macOS 26.6.2, internal SSD, APFS | Linux 6.8, ext4 on a virtual disk that reports a write-back cache |
| Build | Rust 1.100.1, the release profile: `opt-level = 3`, thin LTO, one codegen unit | Rust 1.100.0, the same profile |
| Load | the sample ledger, 10 000 keys, 4 partitions, 5 s for each case | the same |
| Background | other applications kept 0.3 to 0.9 cores busy on average, at most 2.6; the load average was 3.6 to 7.0 | the rest of the machine kept 0.1 to 0.4 cores busy on average, at most 0.6, and the hypervisor reported no steal |

On each machine every case of `zr-bench all` ran twice, the durable ones in
the order `full`, `os`, `full`, `os`; the other cases ran once. Each durable
run had a new, empty directory, and none was deleted until the whole set had
run. The tables give the first round; the output of every run is at the end.

On the Mac the two rounds differed by at most 4.2% in throughput and 16% in
the median (sixteen network clients, 152 against 131 µs).
On the Linux server the cases with the log in memory differed by up to 34%
in throughput (one caller, one command at a time), and the durable ones by
more than three times: see [below](#a-durable-log-synced-with-fdatasync).

## What the cases measure

- **closed, 4 × 64**: four threads keep 64 commands each on their way, 256
  in all. Throughput under load.
- **closed, 1 × 1**: one caller sends one command at a time. The latency of
  a single command.
- **open**: commands are sent at a fixed rate, whatever the answers do, so
  a slow answer cannot hold back the next command and hide its own delay.
  Latency at a given load.
- **network**: clients of the native protocol over loopback TCP, each with
  one command on its way, against a server with one edge thread, or four.
- **HTTP/3**: HTTP/3 clients over loopback UDP, each with one request on its
  way, against a server with one edge thread, or four.
- **allocations**: heap allocations per command, on every thread, while one
  caller keeps 64 commands on their way. The count includes the caller's
  own: the key it formats for each command.

Latency runs from the moment a command is submitted, or for the open loop
from the moment it was due, to the moment its answer arrives.
"Commands/s" counts every command answered; "refused" counts those
answered with a refusal, such as "overloaded" when a bounded queue is full.

## The Mac

### The log in memory: the engine alone

Latency in µs.

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 2,067,306 | 0 | 110.6 | 192.5 | 286.7 | 884.7 | 2,990.5 |
| closed, 1 × 1 | 280,912 | 0 | 2.2 | 2.6 | 21.0 | 77.8 | 1,597.4 |
| open, 100,000/s | 100,000 | 0 | 1.6 | 12.3 | 180.2 | 1,441.8 | 3,970.4 |
| open, 1,000,000/s | 999,992 | 0 | 15.9 | 112.6 | 466.9 | 884.7 | 2,194.9 |
| network, 1 client | 28,980 | 0 | 29.2 | 57.3 | 84.0 | 106.5 | 711.4 |
| network, 16 clients | 87,284 | 0 | 151.6 | 335.9 | 524.3 | 1,376.3 | 4,666.6 |
| network, 16 clients, 4 edges | 135,304 | 0 | 96.3 | 204.8 | 368.6 | 884.7 | 10,871.6 |
| HTTP/3, 1 client | 21,606 | 0 | 43.0 | 69.6 | 81.9 | 139.3 | 721.5 |
| HTTP/3, 16 clients | 73,486 | 0 | 200.7 | 319.5 | 458.8 | 557.1 | 1,187.7 |
| HTTP/3, 16 clients, 4 edges | 73,336 | 0 | 204.8 | 311.3 | 450.6 | 573.4 | 1,260.8 |

Allocations: 10.68 per command.

With four edge threads the sixteen native clients get 1.55 times as much as
with one. HTTP/3 gets the same with four as with one, since on macOS the
first edge thread serves HTTP/3 (D119).

### A durable log flushed with `F_FULLFSYNC`

`--sync full`, the default when the log is on disk. On macOS a plain
`fsync` hands the data to the drive, which may keep it in its cache;
`F_FULLFSYNC` also makes the drive write its cache to the medium, so an
acknowledged command survives a loss of power. One such flush takes about
4.3 ms on this machine (the median of the 1 × 1 case), and it is the
floor of every latency in this table.

Latency in ms.

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 12,482 | 0 | 21.0 | 25.7 | 28.8 | 31.5 | 32.5 |
| closed, 1 × 1 | 217 | 0 | 4.3 | 5.2 | 6.0 | 14.2 | 22.5 |
| open, 100,000/s | 99,617 | 0 | 14.4 | 22.0 | 36.7 | 61.9 | 72.9 |
| open, 300,000/s | 298,925 | 0 | 19.4 | 28.8 | 40.9 | 58.7 | 67.2 |
| open, 1,000,000/s | 995,630 | 0 | 22.0 | 30.9 | 40.9 | 50.3 | 56.2 |
| network, 1 client | 207 | 0 | 5.1 | 5.2 | 6.3 | 14.9 | 21.8 |
| network, 16 clients | 895 | 0 | 17.8 | 24.1 | 29.4 | 36.7 | 38.0 |

Allocations: 9.04 per command.

No rate tried was past the limit of the durable log: at 1,000,000/s, the
highest, all 5,000,000 commands were accepted, at a median of 22.0 ms.
Group commit is what makes this possible: each flush acknowledges every
command written before it, so the batches grow with the load.

#### Partitions and full flushes

A full flush empties the cache of the whole drive, so the flushes of
several partitions wait for one another. Under the closed load, more
partitions give less:

| partitions | commands/s | p50 | p99 |
|--:|--:|--:|--:|
| 1 | 27,521 | 9.4 | 14.4 |
| 2 | 13,516 | 18.9 | 24.1 |
| 4 | 12,482 | 21.0 | 28.8 |

Latency in ms. Under the open load the batches grow instead, which is how
four partitions answer 995,630 commands/s. Apple documents that a full
flush also persists what was `fsync`ed on the same device before it, so
one full flush could serve every partition (D142).

### A durable log synced with `fsync`

`--sync os`. The data reaches the drive but may still be in its cache: it
survives a crash of the process or of the system, not a loss of power.

Latency in µs.

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 966,377 | 0 | 213.0 | 352.3 | 1,474.6 | 3,342.3 | 20,159.5 |
| closed, 1 × 1 | 24,540 | 0 | 31.7 | 69.6 | 100.4 | 237.6 | 1,908.7 |
| open, 100,000/s | 99,998 | 0 | 81.9 | 147.5 | 688.1 | 3,473.4 | 8,300.3 |
| network, 1 client | 18,923 | 0 | 49.2 | 59.4 | 114.7 | 286.7 | 2,199.5 |
| network, 16 clients | 67,449 | 0 | 221.2 | 360.4 | 491.5 | 671.7 | 3,991.9 |

Allocations: 9.01 per command.

## The Linux server

### The log in memory

Latency in µs.

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 1,827,843 | 0 | 122.9 | 151.6 | 335.9 | 5,111.8 | 5,923.1 |
| closed, 1 × 1 | 280,008 | 0 | 1.2 | 2.6 | 20.0 | 35.8 | 5,752.0 |
| open, 100,000/s | 100,000 | 0 | 2.8 | 4.5 | 172.0 | 4,980.7 | 9,462.6 |
| open, 1,000,000/s | 992,631 | 54,505 | 56,623.1 | 264,241.2 | 402,653.2 | 444,596.2 | 457,457.9 |
| network, 1 client | 19,911 | 0 | 45.1 | 69.6 | 127.0 | 417.8 | 1,768.7 |
| network, 16 clients | 75,325 | 0 | 200.7 | 270.3 | 376.8 | 1,310.7 | 9,801.5 |
| network, 16 clients, 4 edges | 158,877 | 0 | 81.9 | 139.3 | 507.9 | 2,228.2 | 12,463.0 |
| HTTP/3, 1 client | 14,025 | 0 | 58.4 | 102.4 | 278.5 | 884.7 | 5,587.5 |
| HTTP/3, 16 clients | 58,232 | 0 | 270.3 | 352.3 | 524.3 | 1,441.8 | 6,804.9 |
| HTTP/3, 16 clients, 4 edges | 137,008 | 0 | 94.2 | 184.3 | 434.2 | 2,097.2 | 5,200.3 |

Allocations: 8.50 per command.

At 1,000,000 commands a second the open loop fell behind on this machine:
54,505 commands, 1.1%, were refused as overloaded, and the median was
56.6 ms. Three later runs of this case alone, first in a job of their own
on the quiet machine, fell behind too: 838,592 to 909,710/s, ending 0.5 to 1.0 s
late, with medians of 294 to 856 ms and nothing refused. So did a run in an
earlier session, at an earlier commit. At 500,000/s two runs kept up, with
medians of 7.6 and 4.0 µs. The open loop sends every command and takes
every answer on a single thread, so these runs do not show whether the
engine or that thread sets the limit: the cause has not been established.
The Mac answers 1,000,000/s at a median of 15.9 µs. The output of the later
runs is [at the end](#the-linux-server-the-open-loop-alone).

Each edge thread has a socket of its own and serves HTTP/3 (D210, D211),
so with four edge threads the sixteen clients get 2.1 times as much as with
one over the native protocol, and 2.4 times as much over HTTP/3.

### A durable log synced with `fdatasync`

`--sync full`, the default, is `fdatasync` on Linux (D28): it waits until
the data, and what is needed to read it back, are on the disk, and tells the
disk to write its cache to the medium. The disk here is a virtual one, so
how durable a flush is depends on the host.

Latency in µs.

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 571,196 | 0 | 344.1 | 786.4 | 1,769.5 | 3,276.8 | 12,103.5 |
| closed, 1 × 1 | 4,968 | 0 | 184.3 | 286.7 | 507.9 | 1,343.5 | 8,114.4 |
| open, 100,000/s | 99,995 | 0 | 229.4 | 499.7 | 2,293.8 | 6,815.7 | 10,215.3 |
| open, 300,000/s | 299,912 | 0 | 966.7 | 1,507.3 | 2,490.4 | 6,160.4 | 10,974.6 |
| open, 1,000,000/s | 999,669 | 0 | 1,441.8 | 92,274.7 | 192,938.0 | 222,298.1 | 234,417.1 |
| network, 1 client | 2,937 | 0 | 311.3 | 483.3 | 1,081.3 | 3,473.4 | 10,391.0 |
| network, 16 clients | 37,933 | 0 | 335.9 | 704.5 | 1,638.4 | 3,276.8 | 10,782.9 |

Allocations: 7.00 per command.

Every rate tried was accepted in full. At 1,000,000/s the median was 1.4 ms
but the p90 92 ms. Two later runs of that case alone went 999,817/s at a
median of 107 ms, and 740,697/s over 6.75 s, behind its rate: on this
machine 1,000,000/s is past the limit of the open loop with either log.

These throughputs varied from one run to the next far more than on the Mac.
With 256 commands on their way, the closed loop gave 571,196/s in the first
round and 174,557/s in the second, and with `--sync os` 402,047/s and
167,710/s; the median of the open loop at 100,000/s went from 229 µs to
983 µs. One command at a time held at 4,667 to 6,172 commands/s, with
medians of 135 to 197 µs, in every durable run. The rest of the machine
was quiet throughout. An earlier session on this server, at an earlier
commit, measured 167,013 to 744,575/s for the same closed loop over 16
runs. Read these throughputs as a range.

#### Partitions

| partitions | commands/s | p50 | p99 |
|--:|--:|--:|--:|
| 1 | 777,667 | 286.7 | 1,376.3 |
| 2 | 398,429 | 352.3 | 1,802.2 |
| 4 | 571,196 | 344.1 | 1,769.5 |

Latency in µs. The spread between the runs above is wider than the
differences between these, so they do not show how partitions share the
disk on Linux.

### A durable log synced with `fsync`

`--sync os`, a plain `fsync`. On Linux it also tells the disk to write its
cache, and it writes the file's metadata as well, so here it is as durable
as `fdatasync` and costs about the same.

Latency in µs.

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 402,047 | 0 | 319.5 | 1,638.4 | 2,490.4 | 3,866.6 | 15,315.0 |
| closed, 1 × 1 | 4,667 | 0 | 196.6 | 294.9 | 516.1 | 1,441.8 | 9,352.1 |
| open, 100,000/s | 99,887 | 0 | 868.4 | 1,441.8 | 2,097.2 | 5,767.2 | 9,404.0 |
| network, 1 client | 3,558 | 0 | 270.3 | 393.2 | 655.4 | 1,638.4 | 7,185.0 |
| network, 16 clients | 17,872 | 0 | 720.9 | 1,671.2 | 2,883.6 | 7,995.4 | 49,969.4 |

Allocations: 7.00 per command.

## Reading the numbers

- The engine alone answers a single command in 2.2 µs at the median on
  the Mac and 1.2 µs on the Linux server, and 2,067,306 and 1,827,843
  commands/s with 256 on their way.
- With a durable log the disk sets the latency: about 4.3 ms for a full
  flush on the Mac and 31.7 µs for an `fsync`, and about 184 µs for an
  `fdatasync` on the Linux server's virtual disk. Group commit keeps the
  throughput: one flush acknowledges every command written before it, so
  of 1,000,000 commands a second the Mac's full flushes took 995,630/s.
- On macOS the full flushes of the partitions wait for one another, so
  under a closed load one partition does more than four (D142).
- On Linux every edge thread has a socket of its own and serves HTTP/3
  (D210, D211): four edge threads give sixteen clients 2.1 times what one
  gives over the native protocol and 2.4 times over HTTP/3. On macOS the
  edge threads share one socket per TCP listener and the first serves
  HTTP/3, so four give the native protocol 1.55 times as much and HTTP/3
  the same.
- The Linux server's open loop kept up with 500,000 commands a second but
  not always with 1,000,000, with either log; the Mac kept up with
  1,000,000. Whether the engine or the benchmark's single sending thread
  sets that limit has not been established.
- Allocations per command with the log in memory, 10.68 on the
  Mac and 8.50 on the Linux server, are the clearest target
  for the allocator work that Rust 1.100 makes possible (D124). There are
  fewer with a durable log (9.04 and 7.00),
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
target/release/zr-bench network --edges 4 --clients 16
target/release/zr-bench h3 --edges 4 --clients 16
```

Give each run a new, empty directory on the disk being measured.

## Output

### The Mac

```text
=== memory-1: zr-bench all
zero-rs 0.2.0: 4 partitions, storage memory
closed loop: 4 threads x 64 on their way, 10000 keys
  10336788 commands in 5.00 s: 2067306/s, 0 failed
  latency µs: min 15.3  p50 110.6  p90 192.5  p99 286.7  p99.9 884.7  max 2990.5
closed loop: 1 threads x 1 on their way, 10000 keys
  1404577 commands in 5.00 s: 280912/s, 0 failed
  latency µs: min 0.2  p50 2.2  p90 2.6  p99 21.0  p99.9 77.8  max 1597.4
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 100000/s, 0 failed
  latency µs: min 0.9  p50 1.6  p90 12.3  p99 180.2  p99.9 1441.8  max 3970.4
allocations: one caller x 64 on their way, 10000 keys
  11679991 allocations for 1094009 commands: 10.68 per command
network: 1 native clients, one command each on its way, 10000 keys
  144903 commands in 5.00 s: 28980/s, 0 failed
  latency µs: min 16.5  p50 29.2  p90 57.3  p99 84.0  p99.9 106.5  max 711.4
network: 16 native clients, one command each on its way, 10000 keys
  436542 commands in 5.00 s: 87284/s, 0 failed
  latency µs: min 16.1  p50 151.6  p90 335.9  p99 524.3  p99.9 1376.3  max 4666.6

=== memory-2: zr-bench all
zero-rs 0.2.0: 4 partitions, storage memory
closed loop: 4 threads x 64 on their way, 10000 keys
  10347417 commands in 5.00 s: 2069423/s, 0 failed
  latency µs: min 15.4  p50 112.6  p90 192.5  p99 278.5  p99.9 852.0  max 7022.6
closed loop: 1 threads x 1 on their way, 10000 keys
  1450527 commands in 5.00 s: 290102/s, 0 failed
  latency µs: min 0.2  p50 2.2  p90 2.6  p99 13.3  p99.9 46.1  max 3378.4
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 100000/s, 0 failed
  latency µs: min 0.9  p50 1.4  p90 10.8  p99 31.7  p99.9 376.8  max 1106.3
allocations: one caller x 64 on their way, 10000 keys
  11838773 allocations for 1110624 commands: 10.66 per command
network: 1 native clients, one command each on its way, 10000 keys
  141261 commands in 5.00 s: 28252/s, 0 failed
  latency µs: min 15.9  p50 31.2  p90 57.3  p99 84.0  p99.9 112.6  max 715.6
network: 16 native clients, one command each on its way, 10000 keys
  450900 commands in 5.00 s: 90173/s, 0 failed
  latency µs: min 19.2  p50 131.1  p90 262.1  p99 417.8  p99.9 3801.1  max 103345.0

=== full-1: zr-bench all --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  62687 commands in 5.02 s: 12482/s, 0 failed
  latency µs: min 4012.8  p50 20971.5  p90 25690.1  p99 28835.8  p99.9 31457.3  max 32514.0
closed loop: 1 threads x 1 on their way, 10000 keys
  1086 commands in 5.00 s: 217/s, 0 failed
  latency µs: min 3922.9  p50 4325.4  p90 5242.9  p99 6029.3  p99.9 14155.8  max 22488.6
open loop: 100000/s, 10000 keys
  500000 commands in 5.02 s: 99617/s, 0 failed
  latency µs: min 3992.0  p50 14417.9  p90 22020.1  p99 36700.2  p99.9 61866.0  max 72866.9
allocations: one caller x 64 on their way, 10000 keys
  60834 allocations for 6730 commands: 9.04 per command
network: 1 native clients, one command each on its way, 10000 keys
  1033 commands in 5.00 s: 207/s, 0 failed
  latency µs: min 3948.2  p50 5111.8  p90 5242.9  p99 6291.5  p99.9 14942.2  max 21755.4
network: 16 native clients, one command each on its way, 10000 keys
  4485 commands in 5.01 s: 895/s, 0 failed
  latency µs: min 4599.8  p50 17825.8  p90 24117.2  p99 29360.1  p99.9 36700.2  max 37973.6

=== os-1: zr-bench all --dir DIR --sync os
zero-rs 0.2.0: 4 partitions, storage DIR, sync Os
closed loop: 4 threads x 64 on their way, 10000 keys
  4832058 commands in 5.00 s: 966377/s, 0 failed
  latency µs: min 17.1  p50 213.0  p90 352.3  p99 1474.6  p99.9 3342.3  max 20159.5
closed loop: 1 threads x 1 on their way, 10000 keys
  122704 commands in 5.00 s: 24540/s, 0 failed
  latency µs: min 11.8  p50 31.7  p90 69.6  p99 100.4  p99.9 237.6  max 1908.7
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 99998/s, 0 failed
  latency µs: min 24.0  p50 81.9  p90 147.5  p99 688.1  p99.9 3473.4  max 8300.3
allocations: one caller x 64 on their way, 10000 keys
  7147590 allocations for 793282 commands: 9.01 per command
network: 1 native clients, one command each on its way, 10000 keys
  94614 commands in 5.00 s: 18923/s, 0 failed
  latency µs: min 38.8  p50 49.2  p90 59.4  p99 114.7  p99.9 286.7  max 2199.5
network: 16 native clients, one command each on its way, 10000 keys
  337274 commands in 5.00 s: 67449/s, 0 failed
  latency µs: min 52.2  p50 221.2  p90 360.4  p99 491.5  p99.9 671.7  max 3991.9

=== full-2: zr-bench all --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  61314 commands in 5.02 s: 12214/s, 0 failed
  latency µs: min 4047.3  p50 20447.2  p90 26214.4  p99 31457.3  p99.9 42991.6  max 48634.1
closed loop: 1 threads x 1 on their way, 10000 keys
  1061 commands in 5.00 s: 212/s, 0 failed
  latency µs: min 3780.6  p50 4587.5  p90 5242.9  p99 7340.0  p99.9 13893.6  max 13911.7
open loop: 100000/s, 10000 keys
  500000 commands in 5.02 s: 99695/s, 0 failed
  latency µs: min 4254.7  p50 14417.9  p90 22020.1  p99 34603.0  p99.9 47185.9  max 63364.7
allocations: one caller x 64 on their way, 10000 keys
  59611 allocations for 6589 commands: 9.05 per command
network: 1 native clients, one command each on its way, 10000 keys
  1063 commands in 5.00 s: 213/s, 0 failed
  latency µs: min 3745.2  p50 5111.8  p90 5242.9  p99 6029.3  p99.9 14680.1  max 16627.9
network: 16 native clients, one command each on its way, 10000 keys
  4592 commands in 5.02 s: 915/s, 0 failed
  latency µs: min 4551.4  p50 17825.8  p90 23068.7  p99 28311.6  p99.9 34002.9  max 34002.9

=== os-2: zr-bench all --dir DIR --sync os
zero-rs 0.2.0: 4 partitions, storage DIR, sync Os
closed loop: 4 threads x 64 on their way, 10000 keys
  4813252 commands in 5.00 s: 962598/s, 0 failed
  latency µs: min 22.0  p50 213.0  p90 352.3  p99 1572.9  p99.9 3276.8  max 6770.1
closed loop: 1 threads x 1 on their way, 10000 keys
  127829 commands in 5.00 s: 25566/s, 0 failed
  latency µs: min 11.6  p50 31.2  p90 62.5  p99 94.2  p99.9 120.8  max 977.0
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 99999/s, 0 failed
  latency µs: min 23.4  p50 79.9  p90 143.4  p99 278.5  p99.9 1343.5  max 3480.3
allocations: one caller x 64 on their way, 10000 keys
  7125922 allocations for 790868 commands: 9.01 per command
network: 1 native clients, one command each on its way, 10000 keys
  91975 commands in 5.00 s: 18395/s, 0 failed
  latency µs: min 38.9  p50 49.2  p90 64.5  p99 127.0  p99.9 294.9  max 2836.5
network: 16 native clients, one command each on its way, 10000 keys
  337701 commands in 5.00 s: 67535/s, 0 failed
  latency µs: min 60.8  p50 217.1  p90 360.4  p99 507.9  p99.9 1032.2  max 4244.6

=== full-partitions-1: zr-bench closed --partitions 1 --dir DIR --sync full
zero-rs 0.2.0: 1 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  137738 commands in 5.00 s: 27521/s, 0 failed
  latency µs: min 4988.2  p50 9437.2  p90 10485.8  p99 14417.9  p99.9 26505.3  max 26505.3
closed loop: 1 threads x 1 on their way, 10000 keys
  1092 commands in 5.00 s: 218/s, 0 failed
  latency µs: min 3884.6  p50 4325.4  p90 5242.9  p99 6291.5  p99.9 13107.2  max 13599.8

=== full-partitions-2: zr-bench closed --partitions 2 --dir DIR --sync full
zero-rs 0.2.0: 2 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  67830 commands in 5.02 s: 13516/s, 0 failed
  latency µs: min 8568.6  p50 18874.4  p90 21495.8  p99 24117.2  p99.9 37748.7  max 37823.4
closed loop: 1 threads x 1 on their way, 10000 keys
  1031 commands in 5.00 s: 206/s, 0 failed
  latency µs: min 3702.0  p50 5111.8  p90 5242.9  p99 8257.5  p99.9 15204.4  max 16523.0

=== full-rate-300k: zr-bench open --rate 300000 --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
open loop: 300000/s, 10000 keys
  1500151 commands in 5.02 s: 298925/s, 0 failed
  latency µs: min 4021.4  p50 19398.7  p90 28835.8  p99 40894.5  p99.9 58720.3  max 67191.5

=== full-rate-1m: zr-bench open --rate 1000000 --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.02 s: 995630/s, 0 failed
  latency µs: min 4971.2  p50 22020.1  p90 30933.0  p99 40894.5  p99.9 50331.6  max 56245.8

=== memory-rate-1m: zr-bench open --rate 1000000
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.00 s: 999992/s, 0 failed
  latency µs: min 0.9  p50 15.9  p90 112.6  p99 466.9  p99.9 884.7  max 2194.9

=== network-edges-4: zr-bench network --edges 4 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
network: 1 native clients, one command each on its way, 10000 keys
  142248 commands in 5.00 s: 28449/s, 0 failed
  latency µs: min 16.2  p50 31.2  p90 57.3  p99 81.9  p99.9 104.4  max 772.4
network: 16 native clients, one command each on its way, 10000 keys
  676563 commands in 5.00 s: 135304/s, 0 failed
  latency µs: min 17.8  p50 96.3  p90 204.8  p99 368.6  p99.9 884.7  max 10871.6

=== h3-edges-1: zr-bench h3 --edges 1 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
h3: 1 HTTP/3 clients, one request each on its way, 10000 keys
  108032 commands in 5.00 s: 21606/s, 0 failed
  latency µs: min 26.5  p50 43.0  p90 69.6  p99 81.9  p99.9 139.3  max 721.5
h3: 16 HTTP/3 clients, one request each on its way, 10000 keys
  367456 commands in 5.00 s: 73486/s, 0 failed
  latency µs: min 52.1  p50 200.7  p90 319.5  p99 458.8  p99.9 557.1  max 1187.7

=== h3-edges-4: zr-bench h3 --edges 4 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
h3: 1 HTTP/3 clients, one request each on its way, 10000 keys
  107879 commands in 5.00 s: 21576/s, 0 failed
  latency µs: min 26.9  p50 43.0  p90 69.6  p99 79.9  p99.9 127.0  max 1363.5
h3: 16 HTTP/3 clients, one request each on its way, 10000 keys
  366701 commands in 5.00 s: 73336/s, 0 failed
  latency µs: min 40.0  p50 204.8  p90 311.3  p99 450.6  p99.9 573.4  max 1260.8
finished 2026-11-30 11:56:46 UTC
```

### The Linux server

```text
=== memory-1: zr-bench all
zero-rs 0.2.0: 4 partitions, storage memory
closed loop: 4 threads x 64 on their way, 10000 keys
  9139835 commands in 5.00 s: 1827843/s, 0 failed
  latency µs: min 22.9  p50 122.9  p90 151.6  p99 335.9  p99.9 5111.8  max 5923.1
closed loop: 1 threads x 1 on their way, 10000 keys
  1400096 commands in 5.00 s: 280008/s, 0 failed
  latency µs: min 0.1  p50 1.2  p90 2.6  p99 20.0  p99.9 35.8  max 5752.0
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 100000/s, 0 failed
  latency µs: min 0.7  p50 2.8  p90 4.5  p99 172.0  p99.9 4980.7  max 9462.6
allocations: one caller x 64 on their way, 10000 keys
  9963599 allocations for 1172199 commands: 8.50 per command
network: 1 native clients, one command each on its way, 10000 keys
  99559 commands in 5.00 s: 19911/s, 0 failed
  latency µs: min 28.2  p50 45.1  p90 69.6  p99 127.0  p99.9 417.8  max 1768.7
network: 16 native clients, one command each on its way, 10000 keys
  376679 commands in 5.00 s: 75325/s, 0 failed
  latency µs: min 27.1  p50 200.7  p90 270.3  p99 376.8  p99.9 1310.7  max 9801.5

=== memory-2: zr-bench all
zero-rs 0.2.0: 4 partitions, storage memory
closed loop: 4 threads x 64 on their way, 10000 keys
  8456877 commands in 5.00 s: 1691256/s, 0 failed
  latency µs: min 30.2  p50 127.0  p90 163.8  p99 475.1  p99.9 5374.0  max 8938.8
closed loop: 1 threads x 1 on their way, 10000 keys
  1045266 commands in 5.00 s: 209049/s, 0 failed
  latency µs: min 0.1  p50 1.7  p90 3.1  p99 21.0  p99.9 38.9  max 5311.6
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 100000/s, 0 failed
  latency µs: min 0.7  p50 2.4  p90 4.2  p99 42.0  p99.9 4194.3  max 6046.3
allocations: one caller x 64 on their way, 10000 keys
  15095078 allocations for 1802924 commands: 8.37 per command
network: 1 native clients, one command each on its way, 10000 keys
  89146 commands in 5.00 s: 17829/s, 0 failed
  latency µs: min 28.4  p50 47.1  p90 79.9  p99 172.0  p99.9 737.3  max 11009.6
network: 16 native clients, one command each on its way, 10000 keys
  328745 commands in 5.00 s: 65740/s, 0 failed
  latency µs: min 31.3  p50 233.5  p90 303.1  p99 499.7  p99.9 1474.6  max 5984.1

=== full-1: zr-bench all --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  2856249 commands in 5.00 s: 571196/s, 0 failed
  latency µs: min 30.5  p50 344.1  p90 786.4  p99 1769.5  p99.9 3276.8  max 12103.5
closed loop: 1 threads x 1 on their way, 10000 keys
  24843 commands in 5.00 s: 4968/s, 0 failed
  latency µs: min 75.3  p50 184.3  p90 286.7  p99 507.9  p99.9 1343.5  max 8114.4
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 99995/s, 0 failed
  latency µs: min 74.4  p50 229.4  p90 499.7  p99 2293.8  p99.9 6815.7  max 10215.3
allocations: one caller x 64 on their way, 10000 keys
  1864805 allocations for 266425 commands: 7.00 per command
network: 1 native clients, one command each on its way, 10000 keys
  14684 commands in 5.00 s: 2937/s, 0 failed
  latency µs: min 113.6  p50 311.3  p90 483.3  p99 1081.3  p99.9 3473.4  max 10391.0
network: 16 native clients, one command each on its way, 10000 keys
  189702 commands in 5.00 s: 37933/s, 0 failed
  latency µs: min 115.9  p50 335.9  p90 704.5  p99 1638.4  p99.9 3276.8  max 10782.9

=== os-1: zr-bench all --dir DIR --sync os
zero-rs 0.2.0: 4 partitions, storage DIR, sync Os
closed loop: 4 threads x 64 on their way, 10000 keys
  2010793 commands in 5.00 s: 402047/s, 0 failed
  latency µs: min 102.5  p50 319.5  p90 1638.4  p99 2490.4  p99.9 3866.6  max 15315.0
closed loop: 1 threads x 1 on their way, 10000 keys
  23338 commands in 5.00 s: 4667/s, 0 failed
  latency µs: min 77.0  p50 196.6  p90 294.9  p99 516.1  p99.9 1441.8  max 9352.1
open loop: 100000/s, 10000 keys
  500000 commands in 5.01 s: 99887/s, 0 failed
  latency µs: min 82.7  p50 868.4  p90 1441.8  p99 2097.2  p99.9 5767.2  max 9404.0
allocations: one caller x 64 on their way, 10000 keys
  611908 allocations for 87433 commands: 7.00 per command
network: 1 native clients, one command each on its way, 10000 keys
  17789 commands in 5.00 s: 3558/s, 0 failed
  latency µs: min 111.0  p50 270.3  p90 393.2  p99 655.4  p99.9 1638.4  max 7185.0
network: 16 native clients, one command each on its way, 10000 keys
  89381 commands in 5.00 s: 17872/s, 0 failed
  latency µs: min 130.8  p50 720.9  p90 1671.2  p99 2883.6  p99.9 7995.4  max 49969.4

=== full-2: zr-bench all --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  873058 commands in 5.00 s: 174557/s, 0 failed
  latency µs: min 130.9  p50 1540.1  p90 1998.8  p99 2752.5  p99.9 3670.0  max 6281.9
closed loop: 1 threads x 1 on their way, 10000 keys
  27218 commands in 5.00 s: 5443/s, 0 failed
  latency µs: min 72.4  p50 167.9  p90 258.0  p99 401.4  p99.9 1245.2  max 4670.0
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 99961/s, 0 failed
  latency µs: min 75.2  p50 983.0  p90 1638.4  p99 3407.9  p99.9 7733.2  max 12888.7
allocations: one caller x 64 on their way, 10000 keys
  620558 allocations for 88662 commands: 7.00 per command
network: 1 native clients, one command each on its way, 10000 keys
  11943 commands in 5.00 s: 2388/s, 0 failed
  latency µs: min 124.3  p50 376.8  p90 606.2  p99 1441.8  p99.9 2949.1  max 4209.8
network: 16 native clients, one command each on its way, 10000 keys
  102279 commands in 5.00 s: 20446/s, 0 failed
  latency µs: min 129.6  p50 557.1  p90 1638.4  p99 2555.9  p99.9 4194.3  max 13055.0

=== os-2: zr-bench all --dir DIR --sync os
zero-rs 0.2.0: 4 partitions, storage DIR, sync Os
closed loop: 4 threads x 64 on their way, 10000 keys
  838703 commands in 5.00 s: 167710/s, 0 failed
  latency µs: min 115.4  p50 1540.1  p90 1998.8  p99 2752.5  p99.9 6291.5  max 13596.5
closed loop: 1 threads x 1 on their way, 10000 keys
  27747 commands in 5.00 s: 5549/s, 0 failed
  latency µs: min 0.6  p50 163.8  p90 249.9  p99 385.0  p99.9 1179.6  max 4523.8
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 99981/s, 0 failed
  latency µs: min 86.4  p50 999.4  p90 1703.9  p99 7340.0  p99.9 14942.2  max 19713.1
allocations: one caller x 64 on their way, 10000 keys
  634216 allocations for 90596 commands: 7.00 per command
network: 1 native clients, one command each on its way, 10000 keys
  18580 commands in 5.00 s: 3716/s, 0 failed
  latency µs: min 98.5  p50 262.1  p90 368.6  p99 557.1  p99.9 1212.4  max 3425.7
network: 16 native clients, one command each on its way, 10000 keys
  89293 commands in 5.00 s: 17851/s, 0 failed
  latency µs: min 118.6  p50 671.7  p90 1703.9  p99 2293.8  p99.9 3997.7  max 8239.8

=== full-partitions-1: zr-bench closed --partitions 1 --dir DIR --sync full
zero-rs 0.2.0: 1 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  3888567 commands in 5.00 s: 777667/s, 0 failed
  latency µs: min 136.5  p50 286.7  p90 450.6  p99 1376.3  p99.9 2359.3  max 23714.0
closed loop: 1 threads x 1 on their way, 10000 keys
  30861 commands in 5.00 s: 6172/s, 0 failed
  latency µs: min 76.8  p50 139.3  p90 221.2  p99 557.1  p99.9 1376.3  max 4005.0

=== full-partitions-2: zr-bench closed --partitions 2 --dir DIR --sync full
zero-rs 0.2.0: 2 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  1992286 commands in 5.00 s: 398429/s, 0 failed
  latency µs: min 87.6  p50 352.3  p90 1507.3  p99 1802.2  p99.9 3473.4  max 17602.8
closed loop: 1 threads x 1 on their way, 10000 keys
  30000 commands in 5.00 s: 6000/s, 0 failed
  latency µs: min 66.6  p50 135.2  p90 213.0  p99 1212.4  p99.9 1310.7  max 3076.6

=== full-rate-300k: zr-bench open --rate 300000 --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
open loop: 300000/s, 10000 keys
  1500151 commands in 5.00 s: 299912/s, 0 failed
  latency µs: min 79.3  p50 966.7  p90 1507.3  p99 2490.4  p99.9 6160.4  max 10974.6

=== full-rate-1m: zr-bench open --rate 1000000 --dir DIR --sync full
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.00 s: 999669/s, 0 failed
  latency µs: min 122.3  p50 1441.8  p90 92274.7  p99 192938.0  p99.9 222298.1  max 234417.1

=== memory-rate-1m: zr-bench open --rate 1000000
zero-rs 0.2.0: 4 partitions, storage memory
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.04 s: 992631/s, 54505 failed (Overloaded 54505)
  latency µs: min 0.4  p50 56623.1  p90 264241.2  p99 402653.2  p99.9 444596.2  max 457457.9

=== network-edges-4: zr-bench network --edges 4 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
network: 1 native clients, one command each on its way, 10000 keys
  99872 commands in 5.00 s: 19974/s, 0 failed
  latency µs: min 28.2  p50 43.0  p90 71.7  p99 135.2  p99.9 483.3  max 7963.2
network: 16 native clients, one command each on its way, 10000 keys
  794549 commands in 5.00 s: 158877/s, 0 failed
  latency µs: min 22.9  p50 81.9  p90 139.3  p99 507.9  p99.9 2228.2  max 12463.0

=== h3-edges-1: zr-bench h3 --edges 1 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
h3: 1 HTTP/3 clients, one request each on its way, 10000 keys
  70134 commands in 5.00 s: 14025/s, 0 failed
  latency µs: min 31.7  p50 58.4  p90 102.4  p99 278.5  p99.9 884.7  max 5587.5
h3: 16 HTTP/3 clients, one request each on its way, 10000 keys
  291218 commands in 5.00 s: 58232/s, 0 failed
  latency µs: min 29.8  p50 270.3  p90 352.3  p99 524.3  p99.9 1441.8  max 6804.9

=== h3-edges-4: zr-bench h3 --edges 4 --clients 16
zero-rs 0.2.0: 4 partitions, storage memory
h3: 1 HTTP/3 clients, one request each on its way, 10000 keys
  61597 commands in 5.00 s: 12319/s, 0 failed
  latency µs: min 33.9  p50 63.5  p90 124.9  p99 360.4  p99.9 950.3  max 4992.0
h3: 16 HTTP/3 clients, one request each on its way, 10000 keys
  685158 commands in 5.00 s: 137008/s, 0 failed
  latency µs: min 25.4  p50 94.2  p90 184.3  p99 434.2  p99.9 2097.2  max 5200.3
finished 2026-11-30 11:54:52 UTC
```

### The Linux server: the open loop alone

Run after the set, one after another in a job of their own, with nothing
else running and the same binary; each durable run in a new directory.

```text
=== memory open 1M, run 1
  5000000 commands in 5.96 s: 838592/s, 0 failed
  latency µs: min 65.1  p50 855638.0  p90 1241514.0  p99 1543503.9  p99.9 1644167.2  max 1645381.7
=== memory open 1M, run 2
  5000000 commands in 5.89 s: 848474/s, 0 failed
  latency µs: min 0.8  p50 293601.3  p90 1006633.0  p99 1275068.4  p99.9 1368299.6  max 1368299.6
=== memory open 1M, run 3
  5000000 commands in 5.50 s: 909710/s, 0 failed
  latency µs: min 22.9  p50 738197.5  p90 1040187.4  p99 1207959.6  p99.9 1269457.5  max 1269457.5
=== full open 1M, run 1
  5000000 commands in 5.00 s: 999817/s, 0 failed
  latency µs: min 83.0  p50 106954.8  p90 394264.6  p99 511705.1  p99.9 570425.3  max 572097.7
=== full open 1M, run 2
  5000000 commands in 6.75 s: 740697/s, 0 failed
  latency µs: min 201.8  p50 1375731.7  p90 2147483.6  p99 2415919.1  p99.9 2483028.0  max 2486059.4
=== memory open 500k, run 1
  2500000 commands in 5.00 s: 500000/s, 0 failed
  latency µs: min 0.8  p50 7.6  p90 163.8  p99 7077.9  p99.9 34603.0  max 40660.9
=== memory open 500k, run 2
  2500000 commands in 5.00 s: 500000/s, 0 failed
  latency µs: min 0.8  p50 4.0  p90 25.1  p99 4849.7  p99.9 7602.2  max 11217.3
```
