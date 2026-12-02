# TigerBeetle

The load of [the shape](../README.md) on TigerBeetle, at `disk` and
`quorum`: each message is one request that creates one transfer, with the
message in the transfer's user data, and the completion of that request is
its acknowledgement. The replicas are separate processes on the same
machine, reached over TCP on the loopback interface: the line says
`transport=tcp`.

Written for TigerBeetle 0.16, its Java client of the same version, and a
JDK 17 or later. The writer is written in Java, with TigerBeetle's Java
client, so that it shares its loop, its message and its histogram with the
other drivers (`../common/`).

**It runs none of the list's runs.** A transfer carries 28 bytes of user
data (`user_data_128`, `user_data_64`, `user_data_32`), and the list's
messages are of 100 and 1,024 bytes. The shape is not bent to fit: a
message is not split over transfers, nor cut short. The driver runs
messages of 8 to 28 bytes, at any rate, as a run the list does not name:

```text
bench/compare/run.sh --system tigerbeetle --payload 28
```

Such a run is not a row of the comparison's tables; the page says so.

## Build and run, offline

Nothing is fetched. The owner puts the `tigerbeetle` program and its Java
client's jar on the machine, and names them:

```text
COMPARE_TIGERBEETLE=/opt/tigerbeetle/tigerbeetle
COMPARE_TIGERBEETLE_JARS=/opt/tigerbeetle/tigerbeetle-java-0.16.<n>.jar
COMPARE_JAVA_HOME=/opt/jdk-21     # or JAVA_HOME, or java and javac on the PATH
bench/compare/run.sh --system tigerbeetle --payload 28
```

`driver.sh build` compiles `Main.java` and the shared code with
`javac --release 17`. `driver.sh run`:

1. formats a data file for each replica in the run's data folder
   (`COMPARE_DATA/0_<i>.tigerbeetle`), which must be on the device under
   test, with `tigerbeetle format --cluster=0 --replica=<i> --replica-count=<1 or 3>`;
2. starts each replica with `tigerbeetle start --addresses=<all of them> <file>`,
   on the ports the runner chose (`COMPARE_PORTS`: replica `i` takes the
   `i+1`th), with its output in the run's logs; under `taskset -c <core>`
   when `COMPARE_TIGERBEETLE_CPUS` names a core for each, separated by
   spaces, apart from the writer's (the runner's `COMPARE_CPUS`);
   otherwise not pinned, on the cores the run has;
3. runs the writer, which makes the two accounts (waiting up to 180 s for
   the cluster to answer) and then starts the schedule;
4. stops the replicas (TERM, then KILL after 60 s) however the run ends,
   and fails the run if a replica ended before the writer did.

The version on the line is the one `tigerbeetle version` prints.

## What it runs

| Level | Replicas | Runs | The acknowledgement promises |
|---|---|---|---|
| `none` | | not run | TigerBeetle answers a request only once it is durable; it has no setting that answers before. |
| `disk` | 1 | messages of 8 to 28 bytes, not the list's | The transfer is created: the request's prepare is written to the replica's write-ahead log in its data file, durably (direct I/O, and a flush that returned), and executed. |
| `quorum` | 3 | messages of 8 to 28 bytes, not the list's | The transfer is created: the primary has the prepare durably in its log, as for `disk`, from a replication quorum of the three (two), and has executed it. The three replicas share one machine. |

The configuration is TigerBeetle's defaults: the only options are the
cluster, the replica, the replica count, the addresses and the data file.

**The decide step, in TigerBeetle's own terms.** TigerBeetle runs its own
state machine, not a handler: the writer's account (1) and the stream's
account (2) are made before the run, and each message is a transfer of 1
from the writer's account to the stream's, so that the stream's account
counts the messages (its credits) and the transfer, with the message in
its user data, is kept.

Each message is its own request of one transfer, with the id `n + 1`. The
client may gather the requests in flight into one message to the cluster,
which the shape allows: the writer hands each message over by itself, when
it is due, and takes one acknowledgement for each. The fields of its own
on the line are `replicas`, `transfers_per_request` and `user_data`.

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
| One stream, one writer: every transfer from one account to one account, in one cluster | `Main.java:39-40`, `:65`; `driver.sh:50-88` (one cluster, made for the run) |
| The message, whole, in the transfer | `Main.java:53` (no message over 28 bytes); `Main.java:79`, `:88-90`: its bytes, in order, in `user_data_128`, `user_data_64` and `user_data_32`, the rest of the 28 bytes zero |
| Compression off | TigerBeetle has none: a transfer is a fixed 128 bytes |
| Each message handed over once; a client that blocks blocks the writer | `Main.java:93`: one request for each message; a call that waits holds the writer up; a transfer the cluster does not create is refused under its result's name (`:100`), and a failed request under its exception's (`:95`) |
| One acknowledgement for each message | `Main.java:93-102`: one future for each request, completed once |
| The clock read once the acknowledgement is in hand | `Main.java:97`: `System.nanoTime()` once the future has completed with the cluster's answer |
| Taking acknowledgements never waits for sending, nor sending for them | two threads: the writer sends on its own, the client's thread completes the futures (`Main.java:93`); `poll` does nothing (`Main.java:107`) |
| The decide step | in TigerBeetle's terms: a transfer of 1 to the stream's account, which counts the messages, and the transfer kept (`Main.java:82-87`) |
| The levels | `Main.java:49` (no `none`), `:60`; `driver.sh:43-45` (one replica, or three for `quorum`), `:63` (the replica count) |
| No message of more than 28 bytes is run | `Main.java:53`; `driver.sh:109-112` |
| The line says `transport=tcp`, and `nodes` the replicas | `Main.java:114` |

## Documentation followed

The pages each setting and call here follows, for TigerBeetle 0.16 and its
Java client. They are named as remembered: none was opened while this
driver was written, so neither the pages nor what they say for 0.16 is
checked, and each is to be opened and checked against 0.16 before any
figure is published.

| Page | What here follows it |
|---|---|
| TigerBeetle's documentation (`docs.tigerbeetle.com`), its pages on running a cluster: `tigerbeetle format` and `tigerbeetle start` | `driver.sh`: the data file of each replica and the options each command is given |
| TigerBeetle's documentation, the reference for accounts and for transfers | the two accounts and the transfer of 1 for each message, with the message in its user data |
| TigerBeetle's documentation, the Java client's page (also the README of `src/clients/java` in its repository) | `Main.java`: the client, the batches and the asynchronous calls |
| TigerBeetle's documentation, its pages on requests and their batching | the client gathering the requests in flight |

## Not checked here

This driver has not been compiled or run: the machine it was written on had
no JDK it could use and no TigerBeetle. These were written from memory of
TigerBeetle's documentation and Java client and are not checked against
0.16:

- the Java client's calls: `new Client(byte[] clusterID, String[] addresses)`
  and that it is `AutoCloseable`; `UInt128.asBytes(long)`;
  `AccountBatch(int)` and `TransferBatch(int)` with `add()`,
  `setId(long, long)`, `setDebitAccountId(long)`,
  `setCreditAccountId(long)`, `setAmount(long)`, `setLedger(int)`,
  `setCode(int)`, `setUserData128(long, long)`, `setUserData64(long)` and
  `setUserData32(int)`; `createAccountsAsync` and `createTransfersAsync`
  returning a `CompletableFuture` of a result batch that holds only the
  failures, with `getLength()`, `next()` and `getResult()`, an enum;
- whether the 0.16 client limits the requests in flight and throws when the
  limit is passed (older clients took a `concurrencyMax`); if it does, a
  message over the limit is counted as refused, under the exception's name;
- whether `Client.close()` waits for the requests still in flight when the
  run stops;
- the program's commands and options: `format --cluster=0 --replica=<i>
  --replica-count=<n> <file>`, `start --addresses=<list> <file>`, and the
  output of `tigerbeetle version`;
- that a replica runs without `--development` on the device under test
  (direct I/O, `io_uring`), and how much memory each replica takes by
  default, three of them on one machine;
- that a reply means what the levels table says: that a replica's write to
  its log is durable before it acknowledges the prepare, and that with
  three replicas the primary replies once two of them have.
