# One load, on any system

This folder holds one load shape, written out so that a driver for any
system that takes messages in order can be written from this page alone, and
so that the figures of two drivers can be set side by side. The driver for
zero-rs is part of `zr-bench` ([below](#the-zero-rs-driver)). A driver for
another system belongs in a folder of its own beside this page, with the
configuration files it ran with.

A driver that cannot run a level, or cannot keep to a rule below, says so
and does not run that level. The load is never bent to suit a system.

## The shape

**One writer.** One thread sends every message, in order, to one stream of
the system: one log, one partition, one topic with one partition. Nothing
else writes to the system during a run. Where the system wants a key with
each message, every message has the same key.

**Messages of a fixed size.** Message `n`, counted from 0, has a payload of
exactly `S` bytes, and `S` is at least 8: the first eight bytes are `n`,
least significant byte first, and every other byte is `0xAB`. Whatever the
system adds around the payload is its own. Compression is off, in the
system and in its client: this payload would compress to almost nothing.

**A fixed rate, whatever the answers do.** At `R` messages a second, message
`n` is due `n × 1,000,000,000 / R` nanoseconds, rounded down, after the
start of the run, by a clock that never goes back. The writer hands message
`n` to the system at that time, or as soon after it as it can, and never
before. It does not wait for an acknowledgement before it sends the next
message. When it falls behind its schedule it does not skip a message and
does not thin the schedule: it sends what is late as fast as it can, and
each of those messages is still timed from when it was due.

**Each message is handed over once.** If the system's client blocks, the
writer is blocked, and falls behind. If the client turns the message down,
the message is not offered again: it is counted as refused.

**One acknowledgement for each message.** The system acknowledges every
message by itself, at the level being measured ([the levels](#the-levels)).
The system and its client may gather messages into batches as the system's
own documentation recommends for that level, as long as the writer hands
the messages over one at a time, each when it is due, and takes one
acknowledgement for each.

**Latency from when the message was due.** The latency of message `n` is
the time from when it was due to when the driver has taken its
acknowledgement: the clock is read after the acknowledgement is in the
driver's hands. A message that was sent late, or that waited behind
others, has all of that wait in its latency.

Taking acknowledgements never waits for sending, and sending never waits
for acknowledgements. A driver that does both on one thread looks for
acknowledgements at least once for every 64 messages it sends, and never
sleeps. A driver with two threads sends on one and takes acknowledgements
on the other. A driver that looks for acknowledgements in a loop reads the
clock for an acknowledgement in the same pass of the loop that found it.

**The decide step.** A system that runs a handler for each message runs
this one: add 1 to a 64-bit counter kept for the stream, and keep the
message. A system that only stores messages stores them.

**A warm-up, then the run.** The writer first sends for `W` seconds at the
same rate, on the same schedule: the run is messages `W × R` and after,
and the messages before those are sent, acknowledged and left out of every
figure. The run is the next `T × R` messages, rounded down. A published
run has `T` of 1,800 seconds or more.

**The end of a run.** After the last message was due, the writer goes on
for at most `G` seconds, 30 unless the run says otherwise: it sends what it
is behind with and takes the acknowledgements still on their way. Then it
stops. A message of the run is then one of four things:

- **acknowledged**: the system acknowledged it, and its latency was
  recorded, however long it took;
- **refused**: the system or its client turned it down;
- **unanswered**: it was handed over, and no acknowledgement had come when
  the writer stopped;
- **unsent**: the writer had not yet handed it over when it stopped.

What was **missed** is everything but the acknowledged: the refused, the
unanswered and the unsent together. The percentiles of a run that missed
anything describe only the messages that were acknowledged, so a page that
publishes them gives the missed count beside them, and does not rank that
run against one that missed nothing.

## The levels

Each level is a promise that an acknowledgement makes. A driver runs a
level only if the system, set up as its documentation says, makes that
promise; the page that publishes the figures says in the system's own terms
what its acknowledgement promises.

| Level | Nodes | An acknowledgement means |
|---|---|---|
| `none` | 1 | The system has taken the message in its order and, where it has a handler, run the decide step. It has not waited for any disk. The system may write the message to disk afterwards, or never: the driver says which. |
| `disk` | 1 | The message is on the node's disk: it was written, and the write was followed by a flush of the file to the device (`fdatasync` or `fsync` on Linux, `F_FULLFSYNC` on macOS, or a file opened so that every write is such a flush) that had returned. One flush may cover many messages. |
| `quorum` | 3 | A majority of three nodes, two at least, each have the message on disk as `disk` defines it. The page says whether the three nodes shared one machine. |

For `disk` and `quorum` the device must keep what a flush has returned for:
its volatile write cache is off, or is flushed by the flush, or is
protected against loss of power. The page names the device and says which.

## The runs

A run is named by its level, the size `S`, the rate `R` and the length `T`.
The runs every driver makes, so that there is a row to compare:

- sizes of 100 and 1,024 bytes;
- rates of 10,000, 100,000 and 1,000,000 messages a second;
- 1,800 seconds, after a warm-up of 60 seconds;
- each level the system can run.

A system that cannot keep up with a rate at a level still runs it, and the
run shows what was missed.

The driver and the system run on one machine. Where the machine has cores
set aside for the test, the writer's thread and the system's threads are
pinned to cores of their own, and the page says which. A driver may run the
system in its own process or reach it over the loopback interface, as the
system is meant to be used; the output says which, since the two are not
the same thing.

## The output

Every driver prints, for each run, one line that starts with `compare ` and
holds these fields in this order, each as `name=value`, with one space
between fields and no space inside a value. A driver may print other lines
around it, and may add fields of its own after `max_ns`; a reader of the
line ignores fields it does not know.

| Field | Value |
|---|---|
| `system` | The system's name. |
| `version` | The version of the system that ran. |
| `level` | `none`, `disk` or `quorum`. |
| `nodes` | How many nodes the system ran: 1, or 3 for `quorum`. |
| `transport` | How the writer reached the system: `inproc` (the system ran in the writer's process), `ipc` (another process on the machine, over shared memory or a local socket), `udp` or `tcp` (over the loopback interface). |
| `payload` | `S`, in bytes. |
| `rate` | `R`, in messages a second. |
| `seconds` | `T`. |
| `warmup` | `W`, in seconds. |
| `scheduled` | The messages of the run: `T × R`, rounded down. |
| `acked` | The messages acknowledged. |
| `refused` | The messages refused. |
| `unanswered` | The messages unanswered. |
| `unsent` | The messages unsent. |
| `missed` | `refused + unanswered + unsent`, which is `scheduled - acked`. |
| `behind_max_ns` | The furthest the writer was behind its schedule when it handed a message of the run over: the largest time from when a message was due to just before it was handed over. |
| `count` | The number of latencies recorded, which is `acked`. |
| `mean_ns` | The mean of the recorded latencies. |
| `p50_ns` | The median: the smallest recorded latency that half of them do not exceed. |
| `p99_ns` | The same for 99%. |
| `p99.9_ns` | The same for 99.9%. |
| `p99.99_ns` | The same for 99.99%. |
| `max_ns` | The largest recorded latency. |

Every time is in nanoseconds, as a whole number. The mean and the maximum
are exact. A percentile may come from a histogram, if the figure it gives
is never more than 1/32 of the true one away from it, which is about 3%; it
is never an average of the percentiles of parts of the run.

The page that publishes a run gives this line as it was printed.

## The zero-rs driver

```text
zr-bench compare --level none|disk|quorum [--payload 100] [--rate 100000]
                 [--seconds 1800] [--warmup 60] [--grace 30] [--dir PATH]
                 [--sync full|os] [--uring on|off]
                 [--ring deferred|single|coop|plain] [--direct-io on|off]
                 [--shared-flush on|off] [--bell on|off]
```

The options it leaves out are the first run of the list above: 100 bytes at
100,000 a second for 1,800 seconds, after 60 seconds of warm-up.
`--duration` is another name for `--seconds`.

The writer is one thread of the process that runs zero-rs, so the transport
is `inproc`. The system is a runtime with one partition that runs the
sample ledger. Each message is the ledger's `memo` command for the account
`writer`, with the message as its payload: deciding it adds 1 to the
account's balance, and its record keeps the payload. The acknowledgement
is the command's outcome, which the writer's thread takes between sends.

| Level | What runs | What the acknowledgement promises |
|---|---|---|
| `none`, without `--dir` | One runtime whose log is kept in memory. | The command was decided and its record is in the log in memory. Nothing is written to a disk. |
| `none`, with `--dir` | One runtime with its log in `PATH`, with relaxed durability. | The command was decided. Its record is written to `PATH` and flushed, and the acknowledgement waits for neither, so a crash can lose a command that was acknowledged. |
| `disk` | One runtime with its log in `PATH`, with strict durability and `--sync full`. | The record is in the log on disk and a flush that covers it has returned. |
| `quorum` | A replication group of three nodes in the one process, node `n` with its log in `PATH/node<n>`, a file for each batch of records, the replicas talking over TCP on the loopback interface. The writer sends to the primary. | The primary has decided the command, and a majority of the three nodes have its record on disk, each with a flush that has returned. |

`disk` and `quorum` need `--dir`, and refuse `--sync os`, which leaves the
flush to the operating system. The options after `--dir` say how the log is
written, as they do for the other runs of `zr-bench`, and are refused
without it. `--bell` is for the one runtime of `none` and `disk`, and is
refused for `quorum`, whose nodes are started as `zr-bench cluster` starts
them. A directory that a run left is taken up where that run ended.

The percentiles come from a histogram with 32 buckets to each power of two,
which gives the top of the bucket a latency fell in: never under the true
figure, and never more than 1/32 over it.

A message that a node refuses because it is not the primary is counted as
refused, and the writer sends what follows to the node the refusal names. A
node that stops being the primary refuses every message it still holds, so
none is left without an answer. While the primary moves, an acknowledgement
from the new primary is taken, and timed, only after the refusals of the
old one that were handed over before it.

Each message is made, a buffer of `S` bytes, on the writer's thread just
before it is handed over, and after the clock was read for how far behind
the writer is. At rates one thread cannot keep, the writer falls behind:
`behind_max_ns` and `unsent` show it, and such a run measures the driver
and not zero-rs.

After `max_ns` the line carries three fields of its own: `durability`
(`strict` or `relaxed`), `storage` (`memory` or `dir`) and `sync` (`full`,
`os`, or `none` for a log in memory).

The driver has no writer outside the process. A run of zero-rs over its
native protocol, with the writer as a client on the loopback interface, is
not built: the client the repository has sends and receives on one thread
with blocking calls, and cannot keep a schedule while it waits.
