# The code the drivers share

Every driver in this folder's siblings is Java, and keeps the load of
[the shape](../README.md) through the code here, so that the rules are
written once:

| File | What it keeps |
|---|---|
| `Shape.java` | The run: `S`, `R`, `T`, `W`, `G` and the level, from a command line with the zero-rs driver's options and defaults. When message `n` is due: `n × 1,000,000,000 / R` nanoseconds, rounded down. The messages of the warm-up and of the run: `W × R` and `T × R`, rounded down. |
| `Args.java` | The command line: `--name value`, each name once, and an unknown name refused. |
| `Level.java` | `none`, `disk`, `quorum`, and how many nodes each runs. |
| `Message.java` | Message `n`: `S` bytes, `n` least significant byte first, then `0xAB`. |
| `Writer.java` | The one writer: hands message `n` over when it is due or as soon after as it can, never before, by `System.nanoTime()`; never waits for an acknowledgement; never skips or thins the schedule; never sleeps; looks for acknowledgements after at most 64 messages; measures how far behind it is just before each hand-over; goes on for at most `G` after the last message was due, and stops as soon as every message has its answer. |
| `Target.java` | What a driver gives the writer: `send(n)`, which hands message `n` over once, and `poll(run)`, which takes the acknowledgements that have come. What counts as a refusal is written there. |
| `Run.java` | The four outcomes of each message, the latency of each acknowledged one from when it was due, and the `compare ` line, with the README's 23 fields in its order. Acknowledgements may come on any thread. One that comes after the writer stopped is not counted. |
| `Histogram.java` | The latencies: 32 buckets to each power of two, as the zero-rs driver keeps them. A percentile is never under the true figure and never more than 1/32 over it; the count, the mean and the maximum are exact. |
| `Decide.java` | The decide step for a system that runs a handler: a 64-bit counter, and the message kept in memory (the latest 256 MiB of them). |
| `SelfCheck.java`, `self-check.sh` | The checks of all of the above, against exact arithmetic and against made-up systems: `bench/compare/run.sh --self-check`. |
| `lib.sh` | What each `driver.sh` shares: finding a JDK 17 or later and a system's jars, compiling, starting JVMs with `jvm.options`, pinning a system's own processes to the cores a variable names, and stopping those processes however the driver ends. |
| `jvm.options` | The JVM options of every Java system, the same for each. |

## What a refusal is

Each client says "not now" in its own way, and the shape says that a
message the client turns down is refused and not offered again. Every
driver keeps one rule:

- A call that waits until the system has room blocks the writer, which
  falls behind. The message is handed over when the call returns.
- An answer that the message was not taken, for any reason, including that
  there is no room now (Aeron's `BACK_PRESSURED`), is a refusal. The message is counted as refused, under the client's own word
  for why, and not offered again.
- The one exception is an answer that the client did not look at the
  message at all, because it was busy with its own upkeep, and that asks to
  be called again at once: Aeron's `ADMIN_ACTION`. The driver calls again
  at once. The message has not been handed over, and the writer is held up
  as by a call that blocks.

This is the zero-rs driver's rule too: every outcome but an acceptance,
`Overloaded` among them, counts as refused, and is not sent again.

## How a driver is run

`run.sh` calls `<folder>/driver.sh` with one of five commands, and gives a
run's shape in variables:

```text
driver.sh find <system>                    exit 0, or print what is missing, exit 1
driver.sh version <system>                 print the version found
driver.sh can <system> <level> <payload>   exit 0, or print why not, exit 1
driver.sh build <system>                   compile into $COMPARE_CLASSES/<folder>
driver.sh run <system> <level>             make one run

COMPARE_PAYLOAD COMPARE_RATE COMPARE_SECONDS COMPARE_WARMUP COMPARE_GRACE
COMPARE_DATA   a new, empty folder for the run's data, on the device under test
COMPARE_PORTS  24 free ports on the loopback interface, separated by spaces
COMPARE_LOGS   a folder for the logs of the system's own processes
COMPARE_CLASSES  where the build put the classes
```

A driver whose system runs in processes of its own (brokers, replicas, a
media driver, cluster members) starts them for the run, and stops them
however the run ends: TERM, then KILL after 60 s. A run in which one of
them ended before the writer did fails. Where the machine has cores set
aside for the test, a variable of the driver's (`COMPARE_REDPANDA_CPUS`,
`COMPARE_TIGERBEETLE_CPUS`, `COMPARE_AERON_CPUS`) names a core, or a list
of cores as `taskset` takes it, for each of those processes, apart from
the writer's (the runner's `COMPARE_CPUS`).

A JDK is found from `COMPARE_JAVA_HOME`, else `JAVA_HOME`, else the `PATH`.
The drivers are compiled with `javac --release 17` and no build tool, from
the jars each driver's README names: nothing is downloaded.

## Not checked here

This code was written on a machine with no JDK it could use, and has not
been compiled or run. The first `run.sh --self-check` on a machine with a
JDK 17 or later is its first check; until then every Java file here and in
the drivers is unchecked.
