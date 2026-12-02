# The LMAX Disruptor

The load of [the shape](../README.md) at `none`, on the LMAX Disruptor:
the writer publishes each message into one ring in its own process, and one
handler thread takes each message from the ring in its order, runs the
decide step on it, and acknowledges it. The line says `transport=inproc`.

Written for the LMAX Disruptor 4.0.0, and a JDK 17 or later.

## Build and run, offline

Nothing is fetched. The owner puts the Disruptor's jar on the machine and
names it:

```text
COMPARE_DISRUPTOR_JARS=/opt/disruptor/disruptor-4.0.0.jar
COMPARE_JAVA_HOME=/opt/jdk-21     # or JAVA_HOME, or java and javac on the PATH
bench/compare/run.sh --system disruptor
```

`run.sh` calls `driver.sh build`, which compiles `Main.java` and the
shared code with `javac --release 17` against that jar, then
`driver.sh run disruptor none` for each run. The version on the line is
read from the jar's file name.

## What it runs

| Level | Runs | The acknowledgement promises |
|---|---|---|
| `none` | every size and rate of the list | The one handler thread has taken the message from the ring, in the order it was published, and run the decide step on it: the counter is 1 higher and the message is in the memory the step keeps. Nothing is written to a disk. |
| `disk` | not run | The Disruptor is a ring in memory, in one process, and has no disk. |
| `quorum` | not run | It has no replicas. |

The configuration, as the Disruptor's user guide describes for one
producer and the least latency where a core can be given to the handler:
a ring of 65,536 slots, `ProducerType.SINGLE`, `BusySpinWaitStrategy`, the
handler on a daemon thread of its own, and each slot made once with `S`
bytes of `0xAB`, into which the writer puts the number of each message. A
full ring makes `next()` wait for a slot: the writer is blocked, falls
behind, and nothing is refused. The fields of its own on the line are
`wait`, `producer`, `ring` and `claim`.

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
| One stream, one writer: one ring with one producer and one handler | `Main.java:67-69` |
| Compression off | nothing in the Disruptor compresses |
| A client that blocks blocks the writer; nothing re-offered | `Main.java:81`: `ring.next()` waits for a free slot, and each message is published once (`:85`) |
| One acknowledgement for each message, at `none` | `Main.java:51`: once for each event, after the decide step |
| The clock read once the acknowledgement is in hand | `Main.java:51`: the handler reads `System.nanoTime()` as it acknowledges, on its own thread |
| Taking acknowledgements never waits for sending, nor sending for them | the handler acknowledges on its own thread (`Main.java:42-53`, `:74-75`); the writer's `poll` does nothing (`:90`) |
| The decide step: add 1 to a 64-bit counter, keep the message | `Main.java:49-50`; `../common/Decide.java:27` |
| `none` only | `Main.java:58`; `driver.sh:27` |
| The line says `transport=inproc` | `Main.java:97` |

## Documentation followed

The pages each setting and call here follows, for the Disruptor 4.0.0. They
are named as remembered: none was opened while this driver was written, so
neither the pages nor what they say for 4.0.0 is checked, and each is to be
opened and checked against 4.0.0 before any figure is published.

| Page | What here follows it |
|---|---|
| The Disruptor's user guide (`lmax-exchange.github.io/disruptor`), "Getting Started" | `Main.java`: the ring made through the DSL, the handler, and publishing with `next`, `get` and `publish` |
| The same guide, "Basic Tuning Options" | `ProducerType.SINGLE` for one producer, and `BusySpinWaitStrategy` where a core can be given to the handler |
| The Disruptor's Javadoc, 4.0.0 | the calls listed under "Not checked here" |

## Not checked here

This driver has not been compiled or run: the machine it was written on had
no JDK it could use and no Disruptor jar. These calls were written from
memory of the 4.0 API and are not checked against it:

- `new Disruptor<>(EventFactory<T>, int, ThreadFactory, ProducerType, WaitStrategy)`
  in `com.lmax.disruptor.dsl`, with a lambda as the `EventFactory`;
- `com.lmax.disruptor.util.DaemonThreadFactory.INSTANCE`;
- `disruptor.handleEventsWith(EventHandler<? super T>...)`, and
  `EventHandler.onEvent(T event, long sequence, boolean endOfBatch)` with no
  checked exception in its signature as this driver declares it;
- `disruptor.start()` returning the `RingBuffer<T>`, and `ring.next()`,
  `ring.get(long)`, `ring.publish(long)`, `disruptor.halt()`;
- that the user guide's advice for one producer and the least latency is
  `ProducerType.SINGLE` with `BusySpinWaitStrategy`, as written above;
- the jar's file name, `disruptor-4.0.0.jar`, from which the version is read.
