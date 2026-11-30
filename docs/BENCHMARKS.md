# Benchmarks

Measured natively on a Mac, not in a container, with a release build, on
30 November 2026.

| | |
|---|---|
| Machine | Apple M1: 4 performance and 4 efficiency cores, 16 GB |
| System | macOS 26.6.2, internal SSD, APFS |
| Build | Rust 1.100.1, the release profile: `opt-level = 3`, thin LTO, one codegen unit |
| Load | the sample ledger, 10 000 keys, 4 partitions, 5 s for each case |
| Background | other applications were running and at times used one to two cores; the load average was 5 to 7 |

Every case of `zr-bench all` ran twice; the cases of other partitions and
rates ran once. Between the two rounds throughput differed by at most
13% and the median by at most 8%; the far tails (p99 and
beyond) moved more, as they do on a desktop machine. The tables give the
first round; the output of both is at the end.

An earlier session on the same build of the engine, with less running
beside it, measured the closed-loop cases up to 18% higher and the
network cases up to 33% higher, the network cases being the ones
with the most threads. Its open loop fell behind its own rate when many
commands were waiting, which is fixed (D143), so only this session is
given here.

## What the cases measure

- **closed, 4 × 64**: four threads keep 64 commands each on their way, 256
  in all. Throughput under load.
- **closed, 1 × 1**: one caller sends one command at a time. The latency of
  a single command.
- **open**: commands are sent at a fixed rate, whatever the answers do, so
  a slow answer cannot hold back the next command and hide its own delay.
  Latency at a given load.
- **network**: clients of the native protocol over loopback TCP, each with
  one command on its way.
- **allocations**: heap allocations per command, on every thread, while one
  caller keeps 64 commands on their way. The count includes the caller's
  own: the key it formats for each command.

Latency runs from the moment a command is submitted, or for the open loop
from the moment it was due, to the moment its answer arrives.
"Commands/s" counts every command answered; "refused" counts those
answered with a refusal, such as "overloaded" when a bounded queue is full.

## The log in memory: the engine alone

Latency in µs.

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 1,987,803 | 0 | 112.6 | 204.8 | 311.3 | 884.7 | 3,095.2 |
| closed, 1 × 1 | 290,950 | 0 | 2.1 | 2.4 | 19.5 | 59.4 | 1,409.4 |
| open, 100,000/s | 100,000 | 0 | 1.4 | 11.0 | 47.1 | 385.0 | 1,173.6 |
| open, 1,000,000/s | 999,997 | 0 | 18.9 | 143.4 | 852.0 | 4,980.7 | 7,268.4 |
| network, 1 client | 25,149 | 0 | 34.8 | 65.5 | 102.4 | 163.8 | 3,932.7 |
| network, 16 clients | 95,813 | 0 | 143.4 | 294.9 | 458.8 | 753.7 | 2,695.8 |

Allocations: 10.32 per command.

## A durable log flushed with `F_FULLFSYNC`

`--sync full`, the default when the log is on disk. On macOS a plain
`fsync` hands the data to the drive, which may keep it in its cache;
`F_FULLFSYNC` also makes the drive write its cache to the medium, so an
acknowledged command survives a loss of power. One such flush takes about
4.5 ms on this machine (the median of the 1 × 1 case), and it is the
floor of every latency in this table.

Latency in ms.

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 12,075 | 0 | 21.0 | 26.2 | 44.0 | 66.1 | 66.8 |
| closed, 1 × 1 | 214 | 0 | 4.5 | 5.2 | 7.2 | 22.5 | 27.2 |
| open, 100,000/s | 99,669 | 0 | 16.5 | 27.3 | 37.7 | 46.1 | 55.0 |
| open, 300,000/s | 298,604 | 0 | 20.4 | 28.8 | 39.8 | 52.4 | 58.2 |
| open, 1,000,000/s | 995,005 | 0 | 24.1 | 34.6 | 53.5 | 75.5 | 85.9 |
| network, 1 client | 216 | 0 | 4.5 | 5.2 | 6.4 | 14.2 | 22.3 |
| network, 16 clients | 907 | 0 | 17.8 | 23.6 | 34.6 | 43.0 | 62.8 |

Allocations: 9.05 per command.

No rate tried was past the limit of the durable log: at 1,000,000/s, the
highest, 5,000,000 of the 5,000,000 commands were accepted, at a median of
24.1 ms. Group commit is what makes this possible: each flush
acknowledges every command written before it, so the batches grow with the
load.

### Partitions and full flushes

A full flush empties the cache of the whole drive, so the flushes of
several partitions wait for one another. Under the closed load, more
partitions give less:

| partitions | commands/s | p50 | p99 |
|--:|--:|--:|--:|
| 1 | 28,643 | 8.7 | 13.4 |
| 2 | 14,653 | 17.8 | 25.7 |
| 4 | 12,075 | 21.0 | 44.0 |

Latency in ms. Under the open load the batches grow instead, which is how
four partitions answer 995,005 commands/s. Apple documents that a full flush
also persists what was `fsync`ed on the same device before it, so one
full flush could serve every partition (D142).

## A durable log synced with `fsync`

`--sync os`. The data reaches the drive but may still be in its cache: it
survives a crash of the process or of the system, not a loss of power.

Latency in µs.

| case | commands/s | refused | p50 | p90 | p99 | p99.9 | max |
|---|--:|--:|--:|--:|--:|--:|--:|
| closed, 4 × 64 | 885,511 | 0 | 225.3 | 417.8 | 1,572.9 | 2,687.0 | 7,630.4 |
| closed, 1 × 1 | 23,050 | 0 | 32.3 | 75.8 | 114.7 | 217.1 | 6,701.3 |
| open, 100,000/s | 99,999 | 0 | 92.2 | 188.4 | 835.6 | 3,473.4 | 12,985.7 |
| network, 1 client | 15,227 | 0 | 52.2 | 100.4 | 204.8 | 770.0 | 3,605.2 |
| network, 16 clients | 56,639 | 0 | 254.0 | 434.2 | 786.4 | 2,162.7 | 6,463.4 |

Allocations: 9.01 per command.

## Reading the numbers

- The engine alone answers a single command in 2.1 µs at the median, and
  1,987,803 commands/s with 256 on their way.
- With a durable log the drive sets the latency: about 4.5 ms for a full
  flush, 32.3 µs for an `fsync`. Group commit keeps the throughput: one
  flush acknowledges every command written before it, so with full flushes
  the log accepted 995,005 commands/s with 5,000,000 offered over five seconds.
- On macOS the full flushes of the partitions wait for one another, so
  under a closed load one partition does more than four (D142).
- Allocations per command, 10.32 with the log in memory, are the clearest
  target for the allocator work that Rust 1.100 makes possible (D124).
  There are fewer with a durable log, where the batches are larger, which
  suggests that some are made once per batch rather than once per command.

## Reproducing

```text
cargo build --release -p zero-rs-bench
target/release/zr-bench all
target/release/zr-bench all --dir DIR --sync full
target/release/zr-bench all --dir DIR --sync os
target/release/zr-bench closed --partitions 1 --dir DIR --sync full
target/release/zr-bench open --rate 300000 --dir DIR --sync full
```

Give each run a new, empty directory on the disk being measured.

## Output

### The log in memory, first and second round

```text
zero-rs 0.2.0: 4 partitions, storage memory
closed loop: 4 threads x 64 on their way, 10000 keys
  9939471 commands in 5.00 s: 1987803/s, 0 failed
  latency µs: min 15.5  p50 112.6  p90 204.8  p99 311.3  p99.9 884.7  max 3095.2
closed loop: 1 threads x 1 on their way, 10000 keys
  1454767 commands in 5.00 s: 290950/s, 0 failed
  latency µs: min 0.1  p50 2.1  p90 2.4  p99 19.5  p99.9 59.4  max 1409.4
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 100000/s, 0 failed
  latency µs: min 0.8  p50 1.4  p90 11.0  p99 47.1  p99.9 385.0  max 1173.6
allocations: one caller x 64 on their way, 10000 keys
  10375603 allocations for 1005387 commands: 10.32 per command
network: 1 native clients, one command each on its way, 10000 keys
  125746 commands in 5.00 s: 25149/s, 0 failed
  latency µs: min 15.1  p50 34.8  p90 65.5  p99 102.4  p99.9 163.8  max 3932.7
network: 16 native clients, one command each on its way, 10000 keys
  479101 commands in 5.00 s: 95813/s, 0 failed
  latency µs: min 16.3  p50 143.4  p90 294.9  p99 458.8  p99.9 753.7  max 2695.8
```

```text
zero-rs 0.2.0: 4 partitions, storage memory
closed loop: 4 threads x 64 on their way, 10000 keys
  9455998 commands in 5.00 s: 1891012/s, 0 failed
  latency µs: min 15.9  p50 122.9  p90 208.9  p99 303.1  p99.9 901.1  max 1602.2
closed loop: 1 threads x 1 on their way, 10000 keys
  1529424 commands in 5.00 s: 305880/s, 0 failed
  latency µs: min 0.2  p50 2.0  p90 2.2  p99 17.9  p99.9 49.2  max 894.8
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 100000/s, 0 failed
  latency µs: min 0.8  p50 1.4  p90 12.5  p99 131.1  p99.9 1310.7  max 3874.3
allocations: one caller x 64 on their way, 10000 keys
  12069147 allocations for 1144199 commands: 10.55 per command
network: 1 native clients, one command each on its way, 10000 keys
  120505 commands in 5.00 s: 24100/s, 0 failed
  latency µs: min 16.4  p50 35.8  p90 69.6  p99 110.6  p99.9 196.6  max 5637.6
network: 16 native clients, one command each on its way, 10000 keys
  415946 commands in 5.00 s: 83184/s, 0 failed
  latency µs: min 17.5  p50 151.6  p90 360.4  p99 688.1  p99.9 1474.6  max 5946.9
```

### `F_FULLFSYNC`, first and second round

```text
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  60571 commands in 5.02 s: 12075/s, 0 failed
  latency µs: min 5008.3  p50 20971.5  p90 26214.4  p99 44040.2  p99.9 66060.3  max 66764.0
closed loop: 1 threads x 1 on their way, 10000 keys
  1069 commands in 5.00 s: 214/s, 0 failed
  latency µs: min 3478.8  p50 4456.4  p90 5242.9  p99 7209.0  p99.9 22544.4  max 27193.1
open loop: 100000/s, 10000 keys
  500000 commands in 5.02 s: 99669/s, 0 failed
  latency µs: min 3861.1  p50 16515.1  p90 27263.0  p99 37748.7  p99.9 46137.3  max 55006.2
allocations: one caller x 64 on their way, 10000 keys
  59163 allocations for 6537 commands: 9.05 per command
network: 1 native clients, one command each on its way, 10000 keys
  1080 commands in 5.00 s: 216/s, 0 failed
  latency µs: min 3557.6  p50 4456.4  p90 5242.9  p99 6422.5  p99.9 14155.8  max 22286.8
network: 16 native clients, one command each on its way, 10000 keys
  4547 commands in 5.01 s: 907/s, 0 failed
  latency µs: min 4467.3  p50 17825.8  p90 23593.0  p99 34603.0  p99.9 42991.6  max 62784.2
```

```text
zero-rs 0.2.0: 4 partitions, storage DIR, sync Full
closed loop: 4 threads x 64 on their way, 10000 keys
  63147 commands in 5.02 s: 12588/s, 0 failed
  latency µs: min 8120.2  p50 20971.5  p90 25690.1  p99 31981.6  p99.9 38797.3  max 38806.7
closed loop: 1 threads x 1 on their way, 10000 keys
  1091 commands in 5.00 s: 218/s, 0 failed
  latency µs: min 3514.8  p50 4325.4  p90 5242.9  p99 7209.0  p99.9 13048.5  max 13048.5
open loop: 100000/s, 10000 keys
  500000 commands in 5.02 s: 99675/s, 0 failed
  latency µs: min 4690.2  p50 15204.4  p90 23593.0  p99 37748.7  p99.9 59768.8  max 70338.7
allocations: one caller x 64 on their way, 10000 keys
  61091 allocations for 6761 commands: 9.04 per command
network: 1 native clients, one command each on its way, 10000 keys
  1077 commands in 5.00 s: 215/s, 0 failed
  latency µs: min 3401.7  p50 4456.4  p90 5242.9  p99 6291.5  p99.9 14155.8  max 14967.2
network: 16 native clients, one command each on its way, 10000 keys
  4718 commands in 5.02 s: 940/s, 0 failed
  latency µs: min 4709.3  p50 16777.2  p90 22544.4  p99 29884.4  p99.9 38797.3  max 42598.4
```

### `F_FULLFSYNC`: one and two partitions, and higher rates

```text
== partitions 1
closed loop: 4 threads x 64 on their way, 10000 keys
  143387 commands in 5.01 s: 28643/s, 0 failed
  latency µs: min 4034.3  p50 8650.8  p90 10223.6  p99 13369.3  p99.9 18611.9  max 18611.9
closed loop: 1 threads x 1 on their way, 10000 keys
  1106 commands in 5.00 s: 221/s, 0 failed
  latency µs: min 3523.1  p50 4194.3  p90 5242.9  p99 6291.5  p99.9 13107.2  max 14011.2
== partitions 2
closed loop: 4 threads x 64 on their way, 10000 keys
  73500 commands in 5.02 s: 14653/s, 0 failed
  latency µs: min 5039.2  p50 17825.8  p90 18874.4  p99 25690.1  p99.9 34603.0  max 34646.8
closed loop: 1 threads x 1 on their way, 10000 keys
  1098 commands in 5.00 s: 220/s, 0 failed
  latency µs: min 3885.7  p50 4325.4  p90 5242.9  p99 6291.5  p99.9 13107.2  max 15200.4
== full, rate 300000
open loop: 300000/s, 10000 keys
  1500151 commands in 5.02 s: 298604/s, 0 failed
  latency µs: min 4111.1  p50 20447.2  p90 28835.8  p99 39845.9  p99.9 52428.8  max 58165.7
== full, rate 1000000
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.03 s: 995005/s, 0 failed
  latency µs: min 4206.8  p50 24117.2  p90 34603.0  p99 53477.4  p99.9 75497.5  max 85924.9
== memory, rate 1000000
open loop: 1000000/s, 10000 keys
  5000000 commands in 5.00 s: 999997/s, 0 failed
  latency µs: min 0.8  p50 18.9  p90 143.4  p99 852.0  p99.9 4980.7  max 7268.4
```

### `fsync`, first and second round

```text
zero-rs 0.2.0: 4 partitions, storage DIR, sync Os
closed loop: 4 threads x 64 on their way, 10000 keys
  4427721 commands in 5.00 s: 885511/s, 0 failed
  latency µs: min 29.3  p50 225.3  p90 417.8  p99 1572.9  p99.9 2687.0  max 7630.4
closed loop: 1 threads x 1 on their way, 10000 keys
  115253 commands in 5.00 s: 23050/s, 0 failed
  latency µs: min 11.3  p50 32.3  p90 75.8  p99 114.7  p99.9 217.1  max 6701.3
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 99999/s, 0 failed
  latency µs: min 24.4  p50 92.2  p90 188.4  p99 835.6  p99.9 3473.4  max 12985.7
allocations: one caller x 64 on their way, 10000 keys
  6956069 allocations for 771998 commands: 9.01 per command
network: 1 native clients, one command each on its way, 10000 keys
  76138 commands in 5.00 s: 15227/s, 0 failed
  latency µs: min 39.6  p50 52.2  p90 100.4  p99 204.8  p99.9 770.0  max 3605.2
network: 16 native clients, one command each on its way, 10000 keys
  283213 commands in 5.00 s: 56639/s, 0 failed
  latency µs: min 53.1  p50 254.0  p90 434.2  p99 786.4  p99.9 2162.7  max 6463.4
```

```text
zero-rs 0.2.0: 4 partitions, storage DIR, sync Os
closed loop: 4 threads x 64 on their way, 10000 keys
  4408158 commands in 5.00 s: 881593/s, 0 failed
  latency µs: min 22.1  p50 221.2  p90 417.8  p99 1671.2  p99.9 2621.4  max 11052.0
closed loop: 1 threads x 1 on their way, 10000 keys
  105538 commands in 5.00 s: 21107/s, 0 failed
  latency µs: min 0.5  p50 33.8  p90 81.9  p99 135.2  p99.9 245.8  max 1892.5
open loop: 100000/s, 10000 keys
  500000 commands in 5.00 s: 99999/s, 0 failed
  latency µs: min 25.4  p50 94.2  p90 270.3  p99 2818.0  p99.9 6815.7  max 8967.8
allocations: one caller x 64 on their way, 10000 keys
  7087153 allocations for 786537 commands: 9.01 per command
network: 1 native clients, one command each on its way, 10000 keys
  83909 commands in 5.00 s: 16782/s, 0 failed
  latency µs: min 39.4  p50 51.2  p90 90.1  p99 147.5  p99.9 221.2  max 5572.8
network: 16 native clients, one command each on its way, 10000 keys
  290802 commands in 5.00 s: 58157/s, 0 failed
  latency µs: min 50.6  p50 241.7  p90 417.8  p99 884.7  p99.9 2064.4  max 4568.8
```
