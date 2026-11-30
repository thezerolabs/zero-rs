# Benchmarks

Measured on 30 November 2026 with a release build of commit `a95fd7d`, on
two machines: natively on a Mac, not in a container, and on a Linux server.

| | Mac | Linux server |
|---|---|---|
| Machine | Apple M1: 4 performance and 4 efficiency cores, 16 GB | AMD EPYC, 12 virtual CPUs of a KVM guest, 47 GiB |
| System | macOS 26.6.2, internal SSD, APFS | Linux 6.8, ext4 on a virtual disk that reports a write-back cache |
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

`--sync full`, the default when the log is on disk. On macOS a plain
`fsync` hands the data to the drive, which may keep it in its cache;
`F_FULLFSYNC` also makes the drive write its cache to the medium, so an
acknowledged command survives a loss of power. One such flush takes about
4.3 ms on this machine (the median of the 1 × 1 case), and it is the
floor of every latency in this table.

Latency in ms.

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
partitions give less:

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

`--sync os`. The data reaches the drive but may still be in its cache: it
survives a crash of the process or of the system, not a loss of power.

Latency in µs.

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

Latency in µs.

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
the data, and what is needed to read it back, are on the disk, and tells the
disk to write its cache to the medium. The disk here is a virtual one, so
how durable a flush is depends on the host.

Latency in µs.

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

| partitions | commands/s | p50 | p99 |
|--:|--:|--:|--:|
| 1 | 814,774 | 286.7 | 835.6 |
| 2 | 446,504 | 376.8 | 2,424.8 |
| 4 | 753,612 | 294.9 | 1,278.0 |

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
- With a durable log the disk sets the latency: about 4.3 ms for a full
  flush on the Mac and 31 to 32 µs for an `fsync`, and about 190 µs for an
  `fdatasync` on the Linux server's virtual disk. Group commit keeps the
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
  Mac and 8.35 on the Linux server, are the clearest target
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

Give each run a new, empty directory on the disk being measured.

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
