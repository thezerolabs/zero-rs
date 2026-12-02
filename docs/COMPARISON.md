# zero-rs beside other systems, on one machine

**None of the runs on this page has been made.** They need a machine that
the project does not have yet, and they are listed in [`TODO.md`](../TODO.md)
under "Measure on real hardware". Until they are made every cell of the
tables below says "not yet run", and nothing in this repository says how
zero-rs compares with any other system.

When they are made, this page gives each run's figures with its raw output,
whichever system comes first, and says what each system's acknowledgement
promises, since the promises are not the same.

## The method

Every system runs one load, written out in
[`bench/compare/README.md`](../bench/compare/README.md), and is measured the
same way:

- one writer thread sends every message, in order, to one stream: one log,
  one partition, one topic with one partition;
- message `n` has exactly `S` bytes: `n` in its first eight, least
  significant byte first, and `0xAB` in the rest; compression is off;
- message `n` is due `n × 1,000,000,000 / R` nanoseconds after the start,
  and is handed over then or as soon after as the writer can, never
  before; the writer never waits for an acknowledgement, and never skips or
  thins its schedule when it falls behind;
- each message is handed over once: one the client turns down is counted as
  refused and not offered again;
- each message's latency runs from when it was due to when the driver has
  its acknowledgement, so the time it waited behind others is in it;
- a system that runs a handler for each message runs the same decide step:
  add 1 to a counter and keep the message;
- after `W` seconds of warm-up, the run is the next `T × R` messages; then
  the writer goes on for at most `G` seconds more, and each message of the
  run is acknowledged, refused, unanswered or unsent. What was not
  acknowledged is **missed**. A run that missed anything is not ranked
  against one that missed nothing, and its percentiles describe only the
  messages that were acknowledged.

### The levels

| Level | Nodes | An acknowledgement means |
|---|---|---|
| `none` | 1 | The system has taken the message in its order and, where it has a handler, run the decide step. It has not waited for any disk. |
| `disk` | 1 | The message is on the node's disk: written, and followed by a flush of the file to the device that had returned. One flush may cover many messages. |
| `quorum` | 3 | A majority of three nodes, two at least, each have the message on disk as `disk` defines it. |

For `disk` and `quorum` the device must keep what a flush has returned for:
the machine section says how its write cache is set.

### The runs

Each system makes every run it can of this list:

- messages of 100 and of 1,024 bytes;
- 10,000, 100,000 and 1,000,000 messages a second;
- 1,800 seconds, after 60 seconds of warm-up, with at most 30 seconds of
  grace;
- each level the system can run.

A system that cannot keep up with a rate still runs it, and its row shows
what it missed.

### How the runs are made

`bench/compare/run.sh` makes them, one at a time, on the one machine:

```text
bench/compare/run.sh --list                  # what would run, and what would be skipped
bench/compare/run.sh --self-check            # the checks of the drivers' shared code
COMPARE_CPUS=2-15 bench/compare/run.sh --data /mnt/under-test/compare
```

With no options it makes the whole list on zero-rs and on every other system
whose install it finds through the variables each driver's README names,
and prints `compare: <system>: skipped: <what is missing>` for each one it
does not find. Each run's whole output goes to
`target/compare/<system>-<level>-<S>-<R>-<T>.txt`, after a head that names
the date, the machine, the commit and the nodes. Each run's data goes to a
new folder under `--data`, which must be on the device under test. The
three nodes of `quorum` all run on this one machine, on ports of the
loopback interface. Each driver, with the configuration it runs each
level with, is in a folder of its own under [`bench/compare/`](../bench/compare/).

## The machine

To be filled in when the runs are made.

| | |
|---|---|
| Hardware: processor, cores, memory | |
| The device under test, and its volatile write cache (off, flushed by a flush, or protected against loss of power) | |
| Kernel | |
| File system | |
| Mount options | |
| CPU governor | |
| Cores set aside for the test, and which runs used them | |
| JDK | |
| The commit of zero-rs | |
| The date of the runs | |

## The results

One table for each size and rate of the list. Each row is one system at one
level. The times are in nanoseconds, from the run's `compare ` line;
**missed** is refused, unanswered and unsent together; **length** is the
run's `T`, after its warm-up. **Cores** are the writer's (`COMPARE_CPUS`)
and, for a system with processes of its own, theirs (`COMPARE_AERON_CPUS`,
`COMPARE_REDPANDA_CPUS`, `COMPARE_TIGERBEETLE_CPUS`), as the head of the
run's output gives them (`processors:` and `system's processes:`). zero-rs
runs its writer, its runtime and, at `quorum`, all three nodes in one
process on the writer's cores alone, as Chronicle Queue and the Disruptor
run in the writer's process; Redpanda, TigerBeetle and Aeron run their
processes on cores of their own when their variable is set, and on the
writer's when it is not.

zero-rs's writer runs in the primary's process at every level, `disk` and
`quorum` included, so its acknowledgement crosses no socket; at `quorum`
the three nodes talk over TCP on the loopback interface, but the writer
does not. Every other row but Chronicle Queue's and the Disruptor's
includes the client's hop to the system and back: over TCP or UDP on the
loopback interface, or for Aeron over shared memory through a media driver
to another process. Rows of different transport are not like for like.

At `none`, zero-rs has two rows. The first keeps its log in memory and
writes nothing to a disk, as Aeron and the Disruptor do at `none`. The
second, "zero-rs, log on disk" (the run `zero-rs-dir`, `storage=dir` on its
line), keeps its log in the run's data folder with relaxed durability: it
acknowledges before the disk and writes and flushes the log after, as
Chronicle Queue and Redpanda write to a disk at `none` without waiting for
it. Set it beside those two.

How each system waits for work, which shows in its tails:

- every writer, zero-rs's too, never sleeps: between messages it spins;
- zero-rs: `zr-bench compare`'s defaults: a partition whose write is under
  way sleeps in its log until the write ends or a sender rings its bell
  (`--bell on`);
- Aeron: with `COMPARE_AERON_CPUS` set, every thread of its processes
  spins (its driver's `low-latency.properties`); without, Aeron's defaults,
  which back off and park. The line's `idle` says which;
- the Disruptor: its handler thread spins (`BusySpinWaitStrategy`);
- Chronicle Queue: the append runs on the writer's thread, so nothing else
  waits;
- Redpanda: pinned with `--cpuset` when `COMPARE_REDPANDA_CPUS` is set,
  else run with `--overprovisioned`, which polls less;
- TigerBeetle: its replicas' own defaults; it has no such setting.

### 100 bytes, 10,000 a second

| System | Level | Transport | Nodes | Cores | p50 | p99 | p99.9 | p99.99 | max | missed | length |
|---|---|---|---|---|---|---|---|---|---|---|---|
| zero-rs | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs, log on disk | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `disk` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `quorum` | `inproc`, nodes over `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, IPC | `none` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, UDP | `none` | `udp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Archive | `disk` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Cluster | `quorum` | `udp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Chronicle Queue | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `none` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `disk` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `quorum` | `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| LMAX Disruptor | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |

### 100 bytes, 100,000 a second

| System | Level | Transport | Nodes | Cores | p50 | p99 | p99.9 | p99.99 | max | missed | length |
|---|---|---|---|---|---|---|---|---|---|---|---|
| zero-rs | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs, log on disk | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `disk` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `quorum` | `inproc`, nodes over `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, IPC | `none` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, UDP | `none` | `udp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Archive | `disk` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Cluster | `quorum` | `udp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Chronicle Queue | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `none` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `disk` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `quorum` | `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| LMAX Disruptor | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |

### 100 bytes, 1,000,000 a second

| System | Level | Transport | Nodes | Cores | p50 | p99 | p99.9 | p99.99 | max | missed | length |
|---|---|---|---|---|---|---|---|---|---|---|---|
| zero-rs | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs, log on disk | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `disk` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `quorum` | `inproc`, nodes over `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, IPC | `none` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, UDP | `none` | `udp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Archive | `disk` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Cluster | `quorum` | `udp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Chronicle Queue | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `none` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `disk` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `quorum` | `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| LMAX Disruptor | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |

### 1,024 bytes, 10,000 a second

| System | Level | Transport | Nodes | Cores | p50 | p99 | p99.9 | p99.99 | max | missed | length |
|---|---|---|---|---|---|---|---|---|---|---|---|
| zero-rs | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs, log on disk | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `disk` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `quorum` | `inproc`, nodes over `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, IPC | `none` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, UDP | `none` | `udp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Archive | `disk` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Cluster | `quorum` | `udp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Chronicle Queue | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `none` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `disk` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `quorum` | `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| LMAX Disruptor | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |

### 1,024 bytes, 100,000 a second

| System | Level | Transport | Nodes | Cores | p50 | p99 | p99.9 | p99.99 | max | missed | length |
|---|---|---|---|---|---|---|---|---|---|---|---|
| zero-rs | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs, log on disk | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `disk` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `quorum` | `inproc`, nodes over `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, IPC | `none` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, UDP | `none` | `udp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Archive | `disk` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Cluster | `quorum` | `udp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Chronicle Queue | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `none` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `disk` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `quorum` | `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| LMAX Disruptor | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |

### 1,024 bytes, 1,000,000 a second

| System | Level | Transport | Nodes | Cores | p50 | p99 | p99.9 | p99.99 | max | missed | length |
|---|---|---|---|---|---|---|---|---|---|---|---|
| zero-rs | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs, log on disk | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `disk` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| zero-rs | `quorum` | `inproc`, nodes over `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, IPC | `none` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron, UDP | `none` | `udp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Archive | `disk` | `ipc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Aeron Cluster | `quorum` | `udp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Chronicle Queue | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `none` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `disk` | `tcp` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| Redpanda | `quorum` | `tcp` | 3 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |
| LMAX Disruptor | `none` | `inproc` | 1 | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run | not yet run |

## What each acknowledgement promises

In each system's own terms, as its driver's README gives it. Each README
names, under "Documentation followed", the pages and the version its
settings follow. They were named from memory of each system's documentation
and none was opened, so what each page says of the version is not checked;
each is to be opened and checked before any figure is published.

| System | Level | The acknowledgement |
|---|---|---|
| zero-rs | `none` | The command was decided and its record is in the log, which is kept in memory. Nothing is written to a disk. |
| zero-rs, log on disk | `none` | The command was decided and its record handed to the log on disk, with relaxed durability: the acknowledgement does not wait for the write or the flush, which follow (`--sync full`). |
| zero-rs | `disk` | The record is in the log on disk, with strict durability and `--sync full`, and a flush that covers it has returned. |
| zero-rs | `quorum` | The primary of a group of three has decided the command, and a majority of the three nodes have its record on disk, each with a flush that has returned. |
| Aeron, IPC and UDP | `none` | The subscriber in another process has taken the message from its subscription, in the stream's order, and run the decide step, and its reply has come back on a second stream. Aeron writes nothing to a disk. |
| Aeron Archive | `disk` | The archive's recording of the stream has passed the end of the message, with the archive set to force each write to the device. |
| Aeron Cluster | `quorum` | The clustered service has run the decide step on the message, which the cluster gives a service only once a majority of its members have the message in their logs; its reply has come back to the client. Each member's archive forces its log to the device. |
| Chronicle Queue | `none` | The appender has written the message into the queue, a file mapped into memory, in order. The operating system writes it to the disk later. |
| Redpanda | `none` | The partition's leader has the record in its log (`acks=1`). It has not waited for the disk. |
| Redpanda | `disk` | `acks=all` on a topic with one replica: the broker has the record in its log, flushed to its disk. |
| Redpanda | `quorum` | `acks=all` on a topic with three replicas on three brokers: a majority of them have the record in their logs, each flushed to its disk. |
| LMAX Disruptor | `none` | The one handler thread has run the decide step on the message, taken from the ring in its order. Nothing is written to a disk. |

Each driver's README gives the configuration behind each row, and says
under "Not checked here" what in it has not yet been tried against the
system.

### Whether the three nodes shared one machine

Yes, for every system: the runner runs the three nodes of `quorum` on the
one machine, on ports of the loopback interface that it chooses (zero-rs
runs its three nodes in its one process, on ports it takes itself). A row
of `quorum` here is not a measure of a network.

## Rows a system cannot run

| System | Level or run | Why |
|---|---|---|
| zero-rs, log on disk | `disk`, `quorum` | zero-rs keeps its log on disk at those levels already, with a flush before each acknowledgement: those are the rows of zero-rs. |
| Aeron, IPC and UDP | `disk`, `quorum` | Aeron itself keeps nothing on a disk. `disk` is Aeron Archive, recording the IPC stream on the node that has it; `quorum` is Aeron Cluster. |
| Aeron Archive | `none`, `quorum` | `none` is Aeron without the archive; `quorum` is Aeron Cluster. Archive over UDP is not run: a local recording of a UDP stream is made from the publisher's own buffers, so its figures would be those of IPC. |
| Aeron Cluster | `none`, `disk` | A cluster has three members and a log on each; one member is not a cluster. |
| Chronicle Queue | `disk` | Not run: the driver has no flush of each write that it can rely on. Whether the open-source builder of 5.25 has one (a sync mode) has not been checked; if it has, this row changes. |
| Chronicle Queue | `quorum` | Replication is not in the open-source queue. |
| LMAX Disruptor | `disk`, `quorum` | The Disruptor is a ring in memory, in one process. |
| TigerBeetle | every run of the list | A transfer is 128 bytes with fixed fields; the bytes a client may choose freely are its user data, 28 bytes in all. Messages of 100 and 1,024 bytes do not fit, and the load is not bent: TigerBeetle has no row. Its driver runs `disk` and `quorum` with messages of 8 to 28 bytes, which are not runs of the list. |
| TigerBeetle | `none` | Every TigerBeetle replica writes to its data file before it replies. |

## The raw output

Not yet run. When the runs are made, every `compare ` line goes here as it
was printed, with the head of its output file.
