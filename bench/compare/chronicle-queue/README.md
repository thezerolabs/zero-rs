# Chronicle Queue

The load of [the shape](../README.md) at `none`, on Chronicle Queue: the
writer appends each message to one queue, a set of files mapped into the
writer's process, and the return of the append is the acknowledgement. The
line says `transport=inproc`. Chronicle Queue stores messages and runs no
handler, so there is no decide step: it stores them.

Written for Chronicle Queue 5.25 (open source), and a JDK 17 or later.

## Build and run, offline

Nothing is fetched. The owner puts Chronicle Queue's jar and the jars it
needs (Chronicle Core, Bytes, Wire, Threads, Affinity, and what they need
in turn, such as JNA and SLF4J) on the machine, and names them, one by one
or as a folder:

```text
COMPARE_CHRONICLE_JARS=/opt/chronicle/lib/*
COMPARE_JAVA_HOME=/opt/jdk-21     # or JAVA_HOME, or java and javac on the PATH
bench/compare/run.sh --system chronicle-queue
```

`driver.sh build` compiles `Main.java` and the shared code with
`javac --release 17`; `driver.sh run` starts the JVM with
`../common/jvm.options` and this folder's `jvm.options`, which opens to
Chronicle the JDK modules its documentation lists for Java 17. The queue is
made in the run's data folder (`COMPARE_DATA/queue`), which the runner
empties before each run, and which must be on the device under test. The
version on the line is read from the name of the `chronicle-queue` jar.

## What it runs

| Level | Runs | The acknowledgement promises |
|---|---|---|
| `none` | every size and rate of the list | The appender has written the message into the queue's current file, mapped into memory, as the next excerpt, in order; the document is closed and the write is visible to any tailer. The operating system writes the page to the disk later. |
| `disk` | not run | The driver has no flush of each write that it can rely on: what reaches the disk is left to the operating system. Whether the open-source builder of 5.25 has one (a sync mode) has not been checked; see "Not checked here". |
| `quorum` | not run | Replication is not in the open-source queue. |

The configuration is the queue's defaults, as its documentation's first
example builds a queue: `SingleChronicleQueueBuilder.single(path).build()`,
one appender on the writer's thread, the default roll cycle (daily), and
each message written as one document of `S` bytes. A run of 1,024 bytes at
1,000,000 a second writes about 1.9 TB into the data folder; the device
needs the room. The fields of its own on the line are `storage` and
`roll`.

## The rules, line by line

Every rule of the shape, and the lines that keep it. The first rows are
kept by the shared code (`../common/`); the rest by this driver.

| Rule | Kept by |
|---|---|
| One writer: one thread sends every message, in order | `common/Writer.java:19-56`: one loop, on the calling thread; `next` counts up from 0 (line 40) |
| Message `n` is `S` bytes, `n` least significant byte first, then `0xAB`; `S` is 8 or more | `common/Message.java:25` and `:32`; `common/Shape.java:32` |
| Message `n` is due `n × 1,000,000,000 / R` ns after the start, rounded down, by a clock that never goes back | `common/Shape.java:63`; `common/Run.java:47-49`; the clock is `System.nanoTime()`, `common/Writer.java:20`, `:25`, `:43` |
| Handed over when due, or as soon after as it can, and never before | `common/Writer.java:27` (`due - now <= 0`) |
| No wait for an acknowledgement before the next message; no skip and no thinning when behind | `common/Writer.java:27-44`: every message due is sent in turn, with `next` and `due` moving by one (`:40`, `:42`); `poll` (`:45`) takes what has come and does not wait |
| Each message handed over once; one turned down is refused and not offered again | `common/Writer.java:31-40`: one `send` for each `n`, a refusal counted at `:38`, then `next++`; `common/Run.java:74-83` |
| Latency from when the message was due | `common/Run.java:59` (`now - due(n)`); where `now` is read is in this driver's rows below |
| On one thread: a look for acknowledgements every 64 messages at most, and never a sleep | `common/Writer.java:11`, `:27` (`burst < BURST`), `:45`, `:52` (`Thread.onSpinWait`) |
| Warm-up of `W × R` messages, left out of every figure; then `T × R` | `common/Shape.java:74`, `:79`; `common/Run.java:57`, `:79` (`n >= warm`) |
| The end: at most `G` after the last message was due; the four outcomes | `common/Run.java:43`, `:91-95`; `common/Writer.java:46-51`; an answer after the stop is not counted, `common/Run.java:53`, `:75` |
| `behind_max_ns`: from when a message was due to just before it was handed over | `common/Writer.java:28-30` |
| The line: 23 fields in the README's order, no space in a value | `common/Run.java:106-140` |
| Percentiles never under the true figure, never more than 1/32 over | `common/Histogram.java:97`, `:102`; checked by `common/SelfCheck.java` |
| One stream, one writer: one queue, one appender | `Main.java:41-42` |
| Compression off | nothing is compressed: the bytes are written as they are (`Main.java:55`) |
| Each message handed over once; a client that blocks blocks the writer | `Main.java:53-56`: one document for each message; an append that waits holds the writer up; an exception is counted as refused by the shared writer |
| One acknowledgement for each message, at `none` | `Main.java:58`: the return of each append |
| The clock read once the acknowledgement is in hand | `Main.java:58`: `System.nanoTime()` once the document is closed |
| Taking acknowledgements never waits for sending, nor sending for them | the acknowledgement is the end of the send itself; `poll` does nothing (`Main.java:63`) |
| The decide step | none: the queue stores the messages, and runs no handler |
| `none` only | `Main.java:30`; `driver.sh:27-36` |
| The line says `transport=inproc` | `Main.java:70` |

## Documentation followed

The pages each setting and call here follows, for the open-source Chronicle
Queue 5.25. They are named as remembered: none was opened while this driver
was written, so neither the pages nor what they say for 5.25 is checked,
and each is to be opened and checked against 5.25 before any figure is
published.

| Page | What here follows it |
|---|---|
| Chronicle Queue's README and its getting-started guide (`github.com/OpenHFT/Chronicle-Queue`, the README and the `docs` folder) | `Main.java`: `SingleChronicleQueueBuilder.single(path).build()`, the appender, `writingDocument()`, the default roll cycle (daily) |
| Chronicle's page on running with Java 17 and later (the same repository's docs) | `jvm.options`: the `--add-exports` and `--add-opens` |
| The same docs on the builder's options | that the driver sets none, and whether a sync mode exists (not followed: see `disk` above) |

## Not checked here

This driver has not been compiled or run: the machine it was written on had
no JDK it could use and no Chronicle jars. These were written from memory
of the 5.2x API and documentation and are not checked against 5.25:

- `SingleChronicleQueueBuilder.single(String).build()` in
  `net.openhft.chronicle.queue.impl.single`, and `ChronicleQueue` being
  `AutoCloseable`;
- `queue.acquireAppender()` at `Main.java:42`: 5.25 may have deprecated or
  removed it in favour of `queue.createAppender()`, whose appender the
  caller closes. If so, line 42 becomes `try (ExcerptAppender appender =
  queue.createAppender())` around the run. Which of the two 5.25 has is not
  known here, so the line keeps `acquireAppender()` until the first compile;
- `appender.writingDocument()` returning a
  `net.openhft.chronicle.wire.DocumentContext` that is `AutoCloseable`, and
  `document.wire().bytes().write(byte[])`;
- the list of `--add-exports` and `--add-opens` in `jvm.options`, which
  is the list its documentation gives for Java 17 as remembered;
- whether 5.25's open-source builder has a setting that flushes each write
  to the device (an `msync` of the mapped file) before the append returns,
  such as a sync mode. If it has, `disk` can be run with it, and the row
  above changes;
- the jar's file name, `chronicle-queue-5.25.<n>.jar`, from which the
  version is read.
